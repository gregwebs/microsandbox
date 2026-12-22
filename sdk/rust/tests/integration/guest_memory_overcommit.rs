//! Integration test for the guest's default virtual-memory overcommit policy
//! (gregwebs/agent-vm#763).
//!
//! Requires KVM (or libkrun on macOS); `#[msb_test]` marks it `#[ignore]`. Run it via:
//!
//!     cargo nextest run -p microsandbox --test guest_memory_overcommit --run-ignored=only
//!
//! `MSB_KRUN_KERNEL_CMDLINE` must be unset: msb_krun appends it after the runtime's own
//! kernel words, so it could fake or mask the policy under test.
//!
//! Each guest probe is collected by draining exec events into buffers owned outside the
//! observation future, and every probe keeps the streams that produced its value, so a failed
//! guard still reports that probe's own output. The collector is exercised without a VM by the
//! tests at the end of this file, which drive it through a scripted stream opener.

use std::{collections::VecDeque, fmt, future::Future, time::Duration};

use microsandbox::{ExecEvent, ExecHandle, MicrosandboxResult, Sandbox};
use test_utils::msb_test;
use tokio::time::{Instant, timeout, timeout_at};

const IMAGE: &str = "mirror.gcr.io/library/python:3.12-alpine";
/// Boot and maximum memory, pinned: agent-vm's fresh-launch geometry, with no monitor to grow it.
const BOOT_MIB: u32 = 512;
/// Bound the guest by observed MemTotal, not by an exact expected value. With 512 MiB requested,
/// x86_64 KVM direct boot lays out a 16 MiB low RAM region and a 512 MiB region after the kernel
/// image; subtracting about 11.3 MiB of kernel image bytes gives 529100 KiB (fork CI job
/// 141046598967). macOS/HVF arm64 lays out RAM contiguously and reported 491288 KiB. The bound is
/// twice the request.
const SMALL_GUEST_BOUND_KIB: u64 = 2 * BOOT_MIB as u64 * 1024;
/// oxc's fixed-size allocator arena: a 4 GiB block, 2 GiB of alignment slack and one page.
const MAPPING_BYTES: u64 = 6 * 1024 * 1024 * 1024 + 4096;
/// The unprivileged identity the probe must run as. `.user()` only requests it, so the probe
/// reads its own credentials back and reports them; `PROBE_USER` and `MAPPING_PROBE` must agree.
const PROBE_UID: u32 = 65534;
const PROBE_GID: u32 = 65534;
const PROBE_USER: &str = "65534:65534";
/// Raw bytes kept per probe stream, so a chatty probe cannot grow the failure record. A probe
/// whose stdout reaches this bound is treated as unreadable, never as a valid prefix.
const OUTPUT_LIMIT: usize = 8 * 1024;
/// Characters of a finished probe's output kept in a later failure record.
const OBSERVATION_LIMIT: usize = 240;
/// Budgets are cooperative deadlines, not a hard wall clock: nextest terminates a test at 180 s
/// (`.config/nextest.toml`: 60 s × 3). Create 75 s, one absolute observation deadline of 45 s
/// shared by every probe, and cleanup 5 + 20 + 10 + 10 = 45 s sum to 165 s, so the cleanup
/// attempt starts inside that limit even when a probe stalls. A deadline can stop an await; it
/// cannot preempt a thread blocked in synchronous code, so cleanup is attempted, never
/// guaranteed. That is why this test never promises a hard teardown.
const CREATE_DEADLINE: Duration = Duration::from_secs(75);
const OBSERVE_DEADLINE: Duration = Duration::from_secs(45);
const LOOKUP_DEADLINE: Duration = Duration::from_secs(5);
const STOP_DEADLINE: Duration = Duration::from_secs(20);
const KILL_DEADLINE: Duration = Duration::from_secs(10);
const REMOVE_DEADLINE: Duration = Duration::from_secs(10);

/// One private anonymous read/write mapping, like oxc's; touches nothing, writes no sysctl. It
/// reports the identity it actually runs as, so a request that was not honoured cannot pass for
/// an unprivileged mapping.
const MAPPING_PROBE: &str = "\
import errno, mmap, os, sys
n = int(sys.argv[1])
uid, gid, euid, egid = os.getuid(), os.getgid(), os.geteuid(), os.getegid()
if (uid, gid, euid, egid) != (65534, 65534, 65534, 65534):
    print('bad identity', uid, gid, euid, egid, file=sys.stderr)
    sys.exit(2)
try:
    m = mmap.mmap(-1, n, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS,
                  prot=mmap.PROT_READ | mmap.PROT_WRITE)
except OSError as e:
    print('err', e.errno, errno.errorcode.get(e.errno, '?'))
    sys.exit(1)
print('ok', uid, gid, len(m))
";

/// What the guest reported: each value with the probe and streams that produced it, plus the
/// mapping probe's own result.
#[derive(Debug)]
struct Observed {
    policy: Probe<String>,
    cmdline: Probe<Vec<String>>,
    meminfo: Probe<MemInfo>,
    mapping: MappingObserved,
}

/// The two `/proc/meminfo` fields the guards need, in KiB.
#[derive(Debug)]
struct MemInfo {
    mem_total_kib: u64,
    swap_total_kib: u64,
}

/// A probe's parsed value and the streams that produced it, kept together so a failed guard can
/// still name the probe and print its own output.
#[derive(Debug)]
struct Probe<T> {
    label: &'static str,
    value: T,
    diagnostics: Diagnostics,
}

/// One probe's streams rendered for a later failure: bounded, escaped, truncation marked.
#[derive(Debug)]
struct Diagnostics {
    stdout: String,
    stderr: String,
}

/// The mapping probe's exit status and raw streams, preserved for the final assertion.
struct MappingObserved {
    exit_code: i32,
    stdout: Vec<u8>,
    stdout_truncated: bool,
    stderr: Vec<u8>,
    stderr_truncated: bool,
}

/// One probe's bounded raw streams and terminal state.
///
/// The probe owns this, so the future a deadline cancels cannot take the bytes with it: a
/// stalled probe still reports what arrived.
#[derive(Debug, Default)]
struct Capture {
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    stdout_truncated: bool,
    stderr_truncated: bool,
    exit: Option<i32>,
    spawn_failure: Option<String>,
    stdin_failure: Option<String>,
}

/// A probe that finished, kept so a later failure still reports what already passed.
#[derive(Debug)]
struct Observation {
    label: &'static str,
    stdout: String,
}

/// Drives every guest probe inside one absolute observation deadline.
struct Collector<'a, S: Sessions> {
    sessions: &'a S,
    deadline: Instant,
    completed: Vec<Observation>,
}

/// A source of exec events: a real [`ExecHandle`], or a scripted session when testing.
trait Events {
    /// The next event, or `None` once the session ended.
    fn next_event(&mut self) -> impl Future<Output = Option<ExecEvent>>;
}

/// Opens one probe's exec session: the sandbox in production, a script when testing the collector.
trait Sessions {
    /// The session type this opener returns.
    type Session: Events;

    /// Open the shell probe `script`.
    fn open_shell(&self, script: &str) -> impl Future<Output = MicrosandboxResult<Self::Session>>;

    /// Open the Python probe `probe` with `length` and `user`, exactly as the live test does.
    fn open_python(
        &self,
        probe: &str,
        length: u64,
        user: &str,
    ) -> impl Future<Output = MicrosandboxResult<Self::Session>>;
}

/// The production opener: every probe is a streaming exec in the sandbox under test.
struct SandboxSessions<'a> {
    sandbox: &'a Sandbox,
}

impl Events for ExecHandle {
    fn next_event(&mut self) -> impl Future<Output = Option<ExecEvent>> {
        self.recv()
    }
}

impl Sessions for SandboxSessions<'_> {
    type Session = ExecHandle;

    fn open_shell(&self, script: &str) -> impl Future<Output = MicrosandboxResult<ExecHandle>> {
        self.sandbox.shell_stream(script.to_owned())
    }

    fn open_python(
        &self,
        probe: &str,
        length: u64,
        user: &str,
    ) -> impl Future<Output = MicrosandboxResult<ExecHandle>> {
        let args = ["-c".to_owned(), probe.to_owned(), length.to_string()];
        self.sandbox.exec_stream_with("python3", move |options| {
            options.args(args).user(user.to_owned())
        })
    }
}

impl fmt::Debug for MappingObserved {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MappingObserved")
            .field("exit_code", &self.exit_code)
            .field("stdout", &render(&self.stdout, self.stdout_truncated))
            .field("stderr", &render(&self.stderr, self.stderr_truncated))
            .finish()
    }
}

impl Capture {
    /// Record one event; `true` means the session is over.
    fn absorb(&mut self, event: ExecEvent) -> bool {
        match event {
            ExecEvent::Started { pid: _ } => false,
            ExecEvent::Stdout(data) => {
                append_bounded(&mut self.stdout, &mut self.stdout_truncated, &data);
                false
            }
            ExecEvent::Stderr(data) => {
                append_bounded(&mut self.stderr, &mut self.stderr_truncated, &data);
                false
            }
            ExecEvent::Exited { code } => {
                self.exit = Some(code);
                true
            }
            ExecEvent::Failed(payload) => {
                self.spawn_failure = Some(format!("{:?}: {}", payload.kind, payload.message));
                true
            }
            // Non-terminal: the session may still produce output and an exit event.
            ExecEvent::StdinError(error) => {
                self.stdin_failure = Some(format!("{} ({:?})", error.message, error.errno));
                false
            }
        }
    }

    /// This probe's terminal state and captured streams, for a failure record.
    fn describe(&self) -> String {
        let exit = match self.exit {
            Some(code) => format!("exit {code}"),
            None => "no exit event".to_owned(),
        };
        let spawn = match &self.spawn_failure {
            Some(failure) => format!(", failed to spawn ({failure})"),
            None => String::new(),
        };
        let stdin = match &self.stdin_failure {
            Some(failure) => format!(", a stdin write failed ({failure})"),
            None => String::new(),
        };
        format!(
            "{exit}{spawn}{stdin}; stdout `{}`; stderr: {}",
            render(&self.stdout, self.stdout_truncated),
            stderr_note(&self.stderr, self.stderr_truncated)
        )
    }
}

impl Diagnostics {
    /// Render a probe's streams for a later guard failure.
    fn of(capture: &Capture) -> Self {
        Self {
            stdout: format!("`{}`", render(&capture.stdout, capture.stdout_truncated)),
            stderr: stderr_note(&capture.stderr, capture.stderr_truncated),
        }
    }
}

impl<T> Probe<T> {
    fn new(label: &'static str, value: T, diagnostics: Diagnostics) -> Self {
        Self {
            label,
            value,
            diagnostics,
        }
    }

    /// This probe's guard verdict, with the probe's own streams attached.
    fn rejected(&self, problem: impl fmt::Display) -> String {
        format!(
            "probe `{}` failed a guard: {problem}; captured stdout {}; stderr: {}",
            self.label, self.diagnostics.stdout, self.diagnostics.stderr
        )
    }
}

impl MappingObserved {
    /// The mapping guard, with the probe's own streams attached.
    ///
    /// A truncated stdout cannot be compared with the expected line, so it fails here instead of
    /// validating a prefix; only the complete, whitespace-trimmed stream can pass.
    fn guard(&self) -> Result<(), String> {
        let expected = format!("ok {PROBE_UID} {PROBE_GID} {MAPPING_BYTES}");
        if self.stdout_truncated {
            return Err(format!(
                "unprivileged mapping probe failed (uid/gid {PROBE_USER}, {MAPPING_BYTES} bytes): \
                 stdout reached the {OUTPUT_LIMIT}-byte capture bound, so it cannot be compared \
                 with `{expected}`; captured stdout `{}`; stderr: {}",
                render(&self.stdout, true),
                stderr_note(&self.stderr, self.stderr_truncated)
            ));
        }
        if self.exit_code != 0 || self.stdout != expected.as_bytes() {
            return Err(format!(
                "unprivileged mapping probe failed (uid/gid {PROBE_USER}, {MAPPING_BYTES} bytes): \
                 exit {} stdout `{}` stderr {}",
                self.exit_code,
                render(&self.stdout, false),
                stderr_note(&self.stderr, self.stderr_truncated)
            ));
        }
        Ok(())
    }
}

impl Observation {
    fn new(label: &'static str, stdout: &str) -> Self {
        Self {
            label,
            stdout: bounded_snapshot(stdout),
        }
    }
}

impl<'a, S: Sessions> Collector<'a, S> {
    fn new(sessions: &'a S) -> Self {
        Self {
            sessions,
            deadline: Instant::now() + OBSERVE_DEADLINE,
            completed: Vec::new(),
        }
    }

    /// Run one shell probe and return its stdout with the streams that produced it.
    async fn shell(&mut self, label: &'static str, script: &str) -> Result<Probe<String>, String> {
        let (text, capture) = self.shell_capture(label, script).await?;
        let probe = Probe::new(label, text, Diagnostics::of(&capture));
        self.completed.push(Observation::new(label, &probe.value));
        Ok(probe)
    }

    /// Run one shell probe and parse its stdout, attaching its own output to a parse failure.
    async fn shell_parsed<T>(
        &mut self,
        label: &'static str,
        script: &str,
        parse: impl FnOnce(&str) -> Result<T, String>,
    ) -> Result<Probe<T>, String> {
        let (text, capture) = self.shell_capture(label, script).await?;
        let value = parse(&text).map_err(|problem| {
            self.failure(
                label,
                &capture,
                &format!("stdout could not be parsed: {problem}"),
            )
        })?;
        let probe = Probe::new(label, value, Diagnostics::of(&capture));
        self.completed.push(Observation::new(label, &text));
        Ok(probe)
    }

    /// Run one shell probe to the end of its session, returning its stdout and capture.
    async fn shell_capture(
        &mut self,
        label: &'static str,
        script: &str,
    ) -> Result<(String, Capture), String> {
        let sessions = self.sessions;
        let mut capture = Capture::default();
        self.drain(label, &mut capture, sessions.open_shell(script))
            .await?;

        let code = match exit_status(&capture) {
            Ok(code) => code,
            Err(stage) => return Err(self.failure(label, &capture, &stage)),
        };
        if code != 0 {
            return Err(self.failure(label, &capture, &format!("exited {code}")));
        }
        if capture.stdout_truncated {
            return Err(self.failure(label, &capture, &truncated_stage()));
        }

        let text = match std::str::from_utf8(&capture.stdout) {
            Ok(text) => text.trim().to_owned(),
            Err(error) => {
                let stage = format!("stdout was not valid UTF-8 at byte {}", error.valid_up_to());
                return Err(self.failure(label, &capture, &stage));
            }
        };
        Ok((text, capture))
    }

    /// Run the mapping probe, keeping its exit status, raw streams and truncation state.
    async fn mapping(&mut self, label: &'static str) -> Result<MappingObserved, String> {
        let sessions = self.sessions;
        let mut capture = Capture::default();
        self.drain(
            label,
            &mut capture,
            sessions.open_python(MAPPING_PROBE, MAPPING_BYTES, PROBE_USER),
        )
        .await?;

        let exit_code = match exit_status(&capture) {
            Ok(code) => code,
            Err(stage) => return Err(self.failure(label, &capture, &stage)),
        };
        let mapping = MappingObserved {
            exit_code,
            stdout: trim_ascii_whitespace(&capture.stdout).to_vec(),
            stdout_truncated: capture.stdout_truncated,
            stderr: capture.stderr.clone(),
            stderr_truncated: capture.stderr_truncated,
        };
        let reported = String::from_utf8_lossy(&mapping.stdout).into_owned();
        self.completed.push(Observation::new(label, &reported));
        Ok(mapping)
    }

    /// Drain one probe's session inside the shared deadline.
    async fn drain(
        &self,
        label: &'static str,
        capture: &mut Capture,
        open: impl Future<Output = MicrosandboxResult<S::Session>>,
    ) -> Result<(), String> {
        let outcome = within_deadline(self.deadline, async {
            let mut session = open
                .await
                .map_err(|error| format!("could not open the exec stream: {error}"))?;
            drain_events(&mut session, capture).await;
            Ok(())
        })
        .await;

        outcome.map_err(|stage| self.failure(label, capture, &stage))
    }

    /// The failure record for `label`, given what it captured and what already completed.
    fn failure(&self, label: &'static str, capture: &Capture, stage: &str) -> String {
        failure_record(label, capture, stage, &self.completed)
    }
}

#[msb_test]
async fn guest_maps_more_address_space_than_its_memory() {
    assert!(
        std::env::var_os("MSB_KRUN_KERNEL_CMDLINE").is_none(),
        "unset MSB_KRUN_KERNEL_CMDLINE: it is appended after the runtime's kernel words"
    );
    let name = format!("guest-overcommit-{}", std::process::id());
    let created = timeout(
        CREATE_DEADLINE,
        Sandbox::builder(&name)
            .image(IMAGE)
            .cpus(1)
            .memory(BOOT_MIB)
            .max_memory(BOOT_MIB)
            .create(),
    )
    .await;
    let sandbox = match created {
        Ok(Ok(sandbox)) => sandbox,
        Ok(Err(error)) => panic!(
            "create sandbox: {error}; cleanup: {:?}",
            cleanup(&name).await
        ),
        // A timed-out create may have left a record behind; clean it up by name before failing.
        Err(_) => panic!(
            "create sandbox: timed out after {CREATE_DEADLINE:?}; cleanup: {:?}",
            cleanup(&name).await
        ),
    };

    // `observe` enforces its own single absolute deadline; cleanup stays outside it.
    let observed = observe(&SandboxSessions { sandbox: &sandbox }).await;
    let cleaned = cleanup(&name).await;
    drop(sandbox);
    eprintln!("observed: {observed:?}\ncleanup: {cleaned:?}");

    if let Err(message) = finish(observed, cleaned) {
        panic!("{message}");
    }
}

/// Every guest probe under one absolute observation deadline.
async fn observe(sessions: &impl Sessions) -> Result<Observed, String> {
    let mut collector = Collector::new(sessions);

    // The first exec reads the policy, so nothing earlier could have changed it.
    let policy = collector
        .shell("policy", "cat /proc/sys/vm/overcommit_memory")
        .await?;
    let cmdline = collector
        .shell_parsed("cmdline", "cat /proc/cmdline", overcommit_words)
        .await?;
    let meminfo = collector
        .shell_parsed(
            "meminfo",
            "awk '/^(MemTotal|SwapTotal):/{print $1, $2}' /proc/meminfo",
            parse_meminfo,
        )
        .await?;
    let mapping = collector.mapping("mapping").await?;

    Ok(Observed {
        policy,
        cmdline,
        meminfo,
        mapping,
    })
}

/// The `sysctl.vm.overcommit_memory=` words of `/proc/cmdline`, in order.
fn overcommit_words(cmdline: &str) -> Result<Vec<String>, String> {
    Ok(cmdline
        .split_ascii_whitespace()
        .filter(|word| word.starts_with("sysctl.vm.overcommit_memory="))
        .map(str::to_owned)
        .collect())
}

/// `MemTotal` and `SwapTotal` in KiB, both required.
fn parse_meminfo(text: &str) -> Result<MemInfo, String> {
    let field = |key: &str| -> Result<u64, String> {
        text.lines()
            .find_map(|line| line.strip_prefix(key))
            .and_then(|value| value.trim().parse().ok())
            .ok_or_else(|| format!("no {key}"))
    };
    Ok(MemInfo {
        mem_total_kib: field("MemTotal:")?,
        swap_total_kib: field("SwapTotal:")?,
    })
}

/// Check every guard, returning all failures with the probe and streams behind each one.
///
/// A `Result`, not asserts: the caller combines it with the cleanup result, so a bad mapping
/// exit code cannot be concealed by a cleanup error, nor the reverse.
fn validate(observed: &Observed) -> Result<(), String> {
    let mut failures = Vec::new();

    if observed.policy.value != "1" {
        failures.push(observed.policy.rejected(format!(
            "first exec must see mode 1: read `{}`",
            observed.policy.value
        )));
    }
    if observed.cmdline.value != ["sysctl.vm.overcommit_memory=1"] {
        failures.push(
            observed
                .cmdline
                .rejected(format!("command line carries {:?}", observed.cmdline.value)),
        );
    }

    let meminfo = &observed.meminfo;
    if meminfo.value.mem_total_kib == 0 || meminfo.value.mem_total_kib > SMALL_GUEST_BOUND_KIB {
        failures.push(meminfo.rejected(format!(
            "small-guest bound: observed MemTotal {} KiB must be at most {SMALL_GUEST_BOUND_KIB} KiB \
             (twice the {BOOT_MIB} MiB request; MemTotal is kernel accounting, not the request)",
            meminfo.value.mem_total_kib
        )));
    }
    if meminfo.value.swap_total_kib != 0 {
        failures.push(meminfo.rejected(format!(
            "guard: SwapTotal must be 0, read {}",
            meminfo.value.swap_total_kib
        )));
    }
    if meminfo.value.mem_total_kib.saturating_mul(1024) >= MAPPING_BYTES {
        failures.push(meminfo.rejected(format!(
            "present-memory guard: the {MAPPING_BYTES}-byte mapping must be larger than the guest's \
             observed MemTotal {} KiB",
            meminfo.value.mem_total_kib
        )));
    }

    if let Err(failure) = observed.mapping.guard() {
        failures.push(failure);
    }

    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("; "))
    }
}

/// The live caller's decision: a probe failure and a cleanup failure are both reported.
fn finish(observed: Result<Observed, String>, cleanup: Result<(), String>) -> Result<(), String> {
    let validation = observed.and_then(|observed| validate(&observed));
    require_success(validation, cleanup)
}

/// Combine the probe and cleanup results so neither failure conceals the other.
fn require_success(
    validation: Result<(), String>,
    cleanup: Result<(), String>,
) -> Result<(), String> {
    match (validation, cleanup) {
        (Ok(()), Ok(())) => Ok(()),
        (Ok(()), Err(cleanup)) => Err(format!("cleanup failed: {cleanup}")),
        (Err(validation), Ok(())) => Err(format!("guest probe failed: {validation}")),
        (Err(validation), Err(cleanup)) => Err(format!(
            "guest probe failed: {validation}; cleanup also failed: {cleanup}"
        )),
    }
}

/// One failed probe: the stage that stopped it, its own streams and what already succeeded.
fn failure_record(
    label: &str,
    capture: &Capture,
    stage: &str,
    completed: &[Observation],
) -> String {
    let mut record = format!("probe `{label}` {stage}; {}", capture.describe());
    if completed.is_empty() {
        record.push_str("; no earlier probe had completed");
    } else {
        for observation in completed {
            record.push_str(&format!(
                "; earlier {} -> `{}`",
                observation.label, observation.stdout
            ));
        }
    }
    record
}

/// The stage for a shell probe whose stdout cannot be read in full.
fn truncated_stage() -> String {
    format!("stdout reached the {OUTPUT_LIMIT}-byte capture bound, so it cannot be parsed")
}

/// The session's exit code, or the stage that stopped it reporting one.
fn exit_status(capture: &Capture) -> Result<i32, String> {
    if let Some(failure) = &capture.spawn_failure {
        return Err(format!("failed to spawn ({failure})"));
    }
    capture
        .exit
        .ok_or_else(|| "the stream ended without an exit event".to_owned())
}

/// Poll `work` until it finishes or the observation deadline elapses.
async fn within_deadline<T>(
    deadline: Instant,
    work: impl Future<Output = Result<T, String>>,
) -> Result<T, String> {
    match timeout_at(deadline, work).await {
        Ok(result) => result,
        Err(_) => Err(format!(
            "did not finish before the {OBSERVE_DEADLINE:?} observation deadline"
        )),
    }
}

/// Drain one session until it ends or reports a terminal event.
async fn drain_events(source: &mut impl Events, capture: &mut Capture) {
    while let Some(event) = source.next_event().await {
        if capture.absorb(event) {
            return;
        }
    }
}

/// Keep at most `OUTPUT_LIMIT` bytes of a stream; extra bytes are dropped and marked.
fn append_bounded(buffer: &mut Vec<u8>, truncated: &mut bool, data: &[u8]) {
    let room = OUTPUT_LIMIT.saturating_sub(buffer.len());
    if data.len() > room {
        *truncated = true;
    }
    buffer.extend_from_slice(&data[..data.len().min(room)]);
}

/// Captured bytes for a message: control characters escaped, invalid UTF-8 named, truncation
/// marked, so the record never claims more than arrived.
fn render(bytes: &[u8], truncated: bool) -> String {
    let mut rendered = String::with_capacity(bytes.len());
    match std::str::from_utf8(bytes) {
        Ok(text) => escape_controls(&mut rendered, text),
        Err(error) => {
            rendered.push_str(&format!("<invalid UTF-8 at byte {}> ", error.valid_up_to()));
            escape_controls(&mut rendered, &String::from_utf8_lossy(bytes));
        }
    }
    if truncated {
        rendered.push_str(&format!("... (truncated at {OUTPUT_LIMIT} bytes)"));
    }
    rendered
}

/// Captured stderr for a message, saying so explicitly when nothing arrived.
fn stderr_note(bytes: &[u8], truncated: bool) -> String {
    if bytes.is_empty() {
        "<nothing arrived>".to_owned()
    } else {
        format!("`{}`", render(bytes, truncated))
    }
}

/// Append `text` with its control characters escaped, so a record stays one line.
fn escape_controls(rendered: &mut String, text: &str) {
    for character in text.chars() {
        match character {
            '\n' => rendered.push_str("\\n"),
            '\r' => rendered.push_str("\\r"),
            '\t' => rendered.push_str("\\t"),
            character if character.is_control() => {
                rendered.push_str(&format!("\\u{{{:x}}}", character as u32));
            }
            character => rendered.push(character),
        }
    }
}

/// A finished probe's output for a later failure record, bounded.
fn bounded_snapshot(text: &str) -> String {
    let text = text.trim();
    if text.chars().count() <= OBSERVATION_LIMIT {
        return text.to_owned();
    }
    let mut snapshot: String = text.chars().take(OBSERVATION_LIMIT).collect();
    snapshot.push_str("...");
    snapshot
}

/// The mapping probe's stdout without surrounding ASCII whitespace, as raw bytes.
fn trim_ascii_whitespace(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|byte| !byte.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|byte| !byte.is_ascii_whitespace())
        .map_or(start, |index| index + 1);
    &bytes[start..end.max(start)]
}

/// By name, bounded and checked: every failure is returned, never swallowed, and remove is still
/// attempted after a failed stop. One path serves both a created sandbox and a failed create.
async fn cleanup(name: &str) -> Result<(), String> {
    let handle = match timeout(LOOKUP_DEADLINE, Sandbox::get(name)).await {
        Ok(Ok(handle)) => handle,
        Ok(Err(error)) => return Err(format!("look up {name}: {error}")),
        Err(_) => return Err(format!("look up {name}: timed out")),
    };
    let mut failures = Vec::new();

    match timeout(STOP_DEADLINE, handle.stop()).await {
        Ok(Ok(())) => {}
        stopped => {
            failures.push(match stopped {
                Ok(Err(error)) => format!("stop: {error}"),
                _ => "stop: timed out".to_owned(),
            });
            match timeout(KILL_DEADLINE, handle.kill()).await {
                Ok(Ok(())) => {}
                Ok(Err(error)) => failures.push(format!("kill: {error}")),
                Err(_) => failures.push("kill: timed out".to_owned()),
            }
        }
    }

    match timeout(REMOVE_DEADLINE, Sandbox::remove(name)).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => failures.push(format!("remove: {error}")),
        Err(_) => failures.push("remove: timed out".to_owned()),
    }

    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("; "))
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use microsandbox::protocol::exec::{ExecFailed, ExecFailureKind};
    use std::cell::RefCell;

    use super::*;

    /// Virtual time a scripted probe spends before its first event, so the shared deadline can be
    /// seen being consumed by an earlier probe.
    const FIRST_PROBE_DELAY: Duration = Duration::from_secs(30);

    /// A scripted exec session: a fixed event list, delivered after an optional delay, then
    /// either an end or a stall that never yields again.
    struct ScriptedSession {
        delay: Option<Duration>,
        events: VecDeque<ExecEvent>,
        stall: bool,
    }

    /// A scripted opener: one session per probe, in `observe`'s order.
    struct ScriptedSessions {
        sessions: RefCell<VecDeque<ScriptedSession>>,
    }

    impl ScriptedSession {
        /// These events at once, then the session ends.
        fn ending(events: Vec<ExecEvent>) -> Self {
            Self {
                delay: None,
                events: events.into(),
                stall: false,
            }
        }

        /// These events after `delay` of (paused) time, then the session ends.
        fn after(delay: Duration, events: Vec<ExecEvent>) -> Self {
            Self {
                delay: Some(delay),
                ..Self::ending(events)
            }
        }

        /// These events at once, then the session never ends.
        fn stalling(events: Vec<ExecEvent>) -> Self {
            Self {
                stall: true,
                ..Self::ending(events)
            }
        }
    }

    impl ScriptedSessions {
        fn new(sessions: Vec<ScriptedSession>) -> Self {
            Self {
                sessions: RefCell::new(sessions.into()),
            }
        }
    }

    impl Events for ScriptedSession {
        async fn next_event(&mut self) -> Option<ExecEvent> {
            if let Some(delay) = self.delay.take() {
                tokio::time::sleep(delay).await;
            }
            if let Some(event) = self.events.pop_front() {
                return Some(event);
            }
            if self.stall {
                return std::future::pending().await;
            }
            None
        }
    }

    impl Sessions for ScriptedSessions {
        type Session = ScriptedSession;

        async fn open_shell(&self, _script: &str) -> MicrosandboxResult<ScriptedSession> {
            Ok(self.next_session())
        }

        async fn open_python(
            &self,
            _probe: &str,
            _length: u64,
            _user: &str,
        ) -> MicrosandboxResult<ScriptedSession> {
            Ok(self.next_session())
        }
    }

    impl ScriptedSessions {
        fn next_session(&self) -> ScriptedSession {
            self.sessions
                .borrow_mut()
                .pop_front()
                .expect("one scripted session per probe")
        }
    }

    fn stdout(bytes: &'static [u8]) -> ExecEvent {
        ExecEvent::Stdout(Bytes::from_static(bytes))
    }

    fn stderr(bytes: &'static [u8]) -> ExecEvent {
        ExecEvent::Stderr(Bytes::from_static(bytes))
    }

    fn exited(code: i32) -> ExecEvent {
        ExecEvent::Exited { code }
    }

    /// The probes a healthy run needs, with a scripted mapping session supplied by the caller.
    fn healthy_sessions(mapping: ScriptedSession) -> ScriptedSessions {
        ScriptedSessions::new(vec![
            ScriptedSession::ending(vec![stdout(b"1\n"), exited(0)]),
            ScriptedSession::ending(vec![
                stdout(b"BOOT_IMAGE=/vmlinuz sysctl.vm.overcommit_memory=1\n"),
                exited(0),
            ]),
            ScriptedSession::ending(vec![stdout(b"MemTotal: 491288\nSwapTotal: 0\n"), exited(0)]),
            mapping,
        ])
    }

    /// A stalled probe keeps the shared deadline's remaining budget, its own stderr, and what
    /// already passed — driven through the real collector, not a helper.
    #[tokio::test(start_paused = true)]
    async fn stalled_probe_keeps_stderr_and_earlier_observations() {
        let sessions = ScriptedSessions::new(vec![
            ScriptedSession::after(FIRST_PROBE_DELAY, vec![stdout(b"1\n"), exited(0)]),
            ScriptedSession::stalling(vec![stderr(b"Traceback: boom\n")]),
        ]);
        let start = Instant::now();
        let mut collector = Collector::new(&sessions);

        let policy = collector
            .shell("policy", "cat /proc/sys/vm/overcommit_memory")
            .await
            .expect("the first probe completes");
        assert_eq!(policy.value, "1");

        let failure = collector
            .shell("cmdline", "cat /proc/cmdline")
            .await
            .expect_err("a stalled probe fails");

        assert!(failure.contains("probe `cmdline`"), "{failure}");
        assert!(failure.contains("observation deadline"), "{failure}");
        assert!(failure.contains("Traceback: boom\\n"), "{failure}");
        assert!(failure.contains("no exit event"), "{failure}");
        assert!(failure.contains("earlier policy -> `1`"), "{failure}");
        // The first probe spent 30 s of the one 45 s deadline; a per-call reset would reach 75 s.
        assert!(
            start.elapsed() <= OBSERVE_DEADLINE,
            "the observation deadline restarted per probe: {:?} elapsed",
            start.elapsed()
        );

        // What the live test records when a guard fails: the probe keeps its own streams.
        let probe = Probe::new(
            "policy",
            policy.value,
            Diagnostics::of(&Capture {
                stdout: b"1\n".to_vec(),
                stderr: b"warn\n".to_vec(),
                ..Capture::default()
            }),
        );
        assert!(probe.rejected("guard example").contains("warn"));
    }

    /// A spawn failure and a stream that closes without an exit event both fail through the real
    /// collector, naming the stage and keeping the probe's stderr.
    #[tokio::test]
    async fn failed_and_closed_probes_name_the_stage() {
        let sessions =
            ScriptedSessions::new(vec![ScriptedSession::ending(vec![stderr(b"sh: killed\n")])]);
        let failure = Collector::new(&sessions)
            .shell("policy", "cat /proc/sys/vm/overcommit_memory")
            .await
            .expect_err("a stream without an exit event fails");
        assert!(failure.contains("probe `policy`"), "{failure}");
        assert!(
            failure.contains("the stream ended without an exit event"),
            "{failure}"
        );
        assert!(failure.contains("sh: killed"), "{failure}");
        assert!(
            failure.contains("no earlier probe had completed"),
            "{failure}"
        );

        let sessions = ScriptedSessions::new(vec![
            ScriptedSession::ending(vec![stdout(b"1\n"), exited(0)]),
            ScriptedSession::ending(vec![
                stderr(b"bad \xff\xfe bytes"),
                ExecEvent::Failed(ExecFailed {
                    kind: ExecFailureKind::NotFound,
                    errno: Some(2),
                    errno_name: Some("ENOENT".to_owned()),
                    message: "python3: not found".to_owned(),
                    stage: Some("execvp".to_owned()),
                }),
            ]),
        ]);
        let mut collector = Collector::new(&sessions);
        collector
            .shell("policy", "cat /proc/sys/vm/overcommit_memory")
            .await
            .expect("the first probe completes");
        let failure = collector
            .shell("cmdline", "cat /proc/cmdline")
            .await
            .expect_err("a spawn failure fails");
        assert!(failure.contains("probe `cmdline`"), "{failure}");
        assert!(failure.contains("failed to spawn"), "{failure}");
        assert!(failure.contains("python3: not found"), "{failure}");
        assert!(failure.contains("invalid UTF-8 at byte 4"), "{failure}");
        assert!(failure.contains("bad "), "{failure}");
        assert!(failure.contains(" bytes"), "{failure}");
        assert!(failure.contains("earlier policy -> `1`"), "{failure}");
    }

    /// An exit-0 probe whose value fails a guard still reports its own stderr.
    #[tokio::test]
    async fn failed_guard_carries_the_probe_stderr() {
        let sessions = ScriptedSessions::new(vec![
            ScriptedSession::ending(vec![stdout(b"1\n"), exited(0)]),
            ScriptedSession::ending(vec![
                stdout(b"BOOT_IMAGE=/vmlinuz sysctl.vm.overcommit_memory=1\n"),
                exited(0),
            ]),
            ScriptedSession::ending(vec![
                stdout(b"MemTotal: 1048577\nSwapTotal: 0\n"),
                stderr(b"meminfo warning\n"),
                exited(0),
            ]),
            ScriptedSession::ending(vec![stdout(b"ok 65534 65534 6442455040\n"), exited(0)]),
        ]);
        let observed = observe(&sessions).await.expect("every probe exits 0");

        let failure = validate(&observed).expect_err("the bound rejects the guest");
        assert!(
            failure.contains("probe `meminfo` failed a guard"),
            "{failure}"
        );
        assert!(failure.contains("small-guest bound"), "{failure}");
        assert!(failure.contains("meminfo warning"), "{failure}");
    }

    /// The mapping's exit status, streams and truncation state survive the transfer, invalid
    /// UTF-8 keeps its readable bytes, and the live caller reports probe and cleanup failures.
    #[tokio::test]
    async fn mapping_failure_is_reported_with_cleanup() {
        let sessions = healthy_sessions(ScriptedSession::ending(vec![
            stderr(b"before \xff\xfe after"),
            stdout(b"err 12 ENOMEM\n"),
            exited(1),
        ]));
        let observed = observe(&sessions).await.expect("the probes all ran");

        assert_eq!(observed.mapping.exit_code, 1);
        assert_eq!(observed.mapping.stdout, b"err 12 ENOMEM".to_vec());
        assert!(!observed.mapping.stdout_truncated);
        assert_eq!(observed.mapping.stderr, b"before \xff\xfe after".to_vec());

        let message = finish(Ok(observed), Err("remove: busy".to_owned()))
            .expect_err("the mapping and cleanup both fail");
        assert!(
            message.contains("unprivileged mapping probe failed"),
            "{message}"
        );
        assert!(
            message.contains("exit 1 stdout `err 12 ENOMEM`"),
            "{message}"
        );
        assert!(message.contains("invalid UTF-8 at byte 7"), "{message}");
        assert!(message.contains("before "), "{message}");
        assert!(message.contains(" after"), "{message}");
        assert!(
            message.contains("cleanup also failed: remove: busy"),
            "{message}"
        );
    }

    /// A truncated success line is rejected on both paths instead of validating a prefix.
    #[tokio::test]
    async fn truncated_success_output_is_rejected() {
        let mut padded_mapping =
            format!("ok {PROBE_UID} {PROBE_GID} {MAPPING_BYTES}\n").into_bytes();
        padded_mapping.resize(OUTPUT_LIMIT, b' ');
        padded_mapping.extend_from_slice(b"tail\n");

        let sessions = healthy_sessions(ScriptedSession::ending(vec![
            ExecEvent::Stdout(Bytes::from(padded_mapping)),
            exited(0),
        ]));
        let observed = observe(&sessions).await.expect("the probes all ran");
        assert!(observed.mapping.stdout_truncated);
        let failure = observed
            .mapping
            .guard()
            .expect_err("a truncated stream cannot be compared");
        assert!(
            failure.contains("reached the 8192-byte capture bound"),
            "{failure}"
        );
        assert!(failure.contains("truncated at 8192 bytes"), "{failure}");

        let mut padded_policy = b"1\n".to_vec();
        padded_policy.resize(OUTPUT_LIMIT, b' ');
        padded_policy.extend_from_slice(b"tail\n");
        let sessions = ScriptedSessions::new(vec![ScriptedSession::ending(vec![
            ExecEvent::Stdout(Bytes::from(padded_policy)),
            exited(0),
        ])]);
        let failure = Collector::new(&sessions)
            .shell("policy", "cat /proc/sys/vm/overcommit_memory")
            .await
            .expect_err("a truncated stream cannot be parsed");
        assert!(
            failure.contains("reached the 8192-byte capture bound"),
            "{failure}"
        );
    }

    /// A healthy run validates, and a granted mapping by the wrong identity does not.
    #[tokio::test]
    async fn mapping_must_report_the_unprivileged_identity() {
        let healthy = healthy_sessions(ScriptedSession::ending(vec![
            stdout(b"ok 65534 65534 6442455040\n"),
            exited(0),
        ]));
        let observed = observe(&healthy).await.expect("the probes all ran");
        assert_eq!(validate(&observed), Ok(()));

        let root = healthy_sessions(ScriptedSession::ending(vec![
            stdout(b"ok 0 0 6442455040\n"),
            exited(0),
        ]));
        let observed = observe(&root).await.expect("the probes all ran");
        let failure = validate(&observed).expect_err("the identity guard rejects root");
        assert!(
            failure.contains("unprivileged mapping probe failed"),
            "{failure}"
        );
        assert!(failure.contains("stdout `ok 0 0 "), "{failure}");
        assert!(failure.contains("stderr <nothing arrived>"), "{failure}");
        assert!(!failure.contains("ENOMEM"), "{failure}");
    }

    /// A probe failure and a cleanup failure are both reported, in either combination.
    #[test]
    fn probe_and_cleanup_failures_are_both_reported() {
        let both = require_success(
            Err("probe detail".to_owned()),
            Err("remove: busy".to_owned()),
        )
        .expect_err("both fail");
        assert!(both.contains("guest probe failed: probe detail"), "{both}");
        assert!(both.contains("cleanup also failed: remove: busy"), "{both}");

        let cleanup_only =
            require_success(Ok(()), Err("remove: busy".to_owned())).expect_err("cleanup fails");
        assert_eq!(cleanup_only, "cleanup failed: remove: busy");
    }
}
