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
//! observation future, so a probe that stalls or fails still reports its own stderr. The
//! collector is exercised without a VM by the tests at the end of this file.

use std::{fmt, future::Future, time::Duration};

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
/// Raw bytes kept per probe stream, so a chatty probe cannot grow the failure record.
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

/// What the guest reported, plus the mapping probe's own result.
#[derive(Debug)]
struct Observed {
    policy: String,
    cmdline_overcommit: Vec<String>,
    mem_total_kib: u64,
    swap_total_kib: u64,
    mapping: MappingObserved,
}

/// The mapping probe's exit status and raw streams, preserved for the final assertion.
struct MappingObserved {
    exit_code: i32,
    stdout: Vec<u8>,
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
struct Collector<'a> {
    sandbox: &'a Sandbox,
    deadline: Instant,
    completed: Vec<Observation>,
}

/// A source of exec events: a real [`ExecHandle`], or a channel when testing the collector.
trait Events {
    /// The next event, or `None` once the session ended.
    fn next_event(&mut self) -> impl Future<Output = Option<ExecEvent>>;
}

impl Events for ExecHandle {
    fn next_event(&mut self) -> impl Future<Output = Option<ExecEvent>> {
        self.recv()
    }
}

impl fmt::Debug for MappingObserved {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MappingObserved")
            .field("exit_code", &self.exit_code)
            .field("stdout", &render(&self.stdout, false))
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

impl Observation {
    fn new(label: &'static str, stdout: &str) -> Self {
        Self {
            label,
            stdout: bounded_snapshot(stdout),
        }
    }
}

impl<'a> Collector<'a> {
    fn new(sandbox: &'a Sandbox) -> Self {
        Self {
            sandbox,
            deadline: Instant::now() + OBSERVE_DEADLINE,
            completed: Vec::new(),
        }
    }

    /// Run one shell probe and return its stdout.
    async fn shell(&mut self, label: &'static str, script: &str) -> Result<String, String> {
        let (text, _capture) = self.shell_capture(label, script).await?;
        self.completed.push(Observation::new(label, &text));
        Ok(text)
    }

    /// Run one shell probe and parse its stdout, attaching its own output to a parse failure.
    async fn shell_parsed<T>(
        &mut self,
        label: &'static str,
        script: &str,
        parse: impl FnOnce(&str) -> Result<T, String>,
    ) -> Result<T, String> {
        let (text, capture) = self.shell_capture(label, script).await?;
        let parsed = parse(&text).map_err(|problem| {
            self.failure(
                label,
                &capture,
                &format!("stdout could not be parsed: {problem}"),
            )
        })?;
        self.completed.push(Observation::new(label, &text));
        Ok(parsed)
    }

    /// Run one shell probe to the end of its session, returning its stdout and capture.
    async fn shell_capture(
        &mut self,
        label: &'static str,
        script: &str,
    ) -> Result<(String, Capture), String> {
        let sandbox = self.sandbox;
        let mut capture = Capture::default();
        self.drain(label, &mut capture, sandbox.shell_stream(script.to_owned()))
            .await?;

        let code = match exit_status(&capture) {
            Ok(code) => code,
            Err(stage) => return Err(self.failure(label, &capture, &stage)),
        };
        if code != 0 {
            return Err(self.failure(label, &capture, &format!("exited {code}")));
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

    /// Run the mapping probe, keeping its exit status and raw streams for the assertion.
    async fn mapping(&mut self, label: &'static str) -> Result<MappingObserved, String> {
        let sandbox = self.sandbox;
        let mut capture = Capture::default();
        let open = sandbox.exec_stream_with("python3", |options| {
            options
                .args(["-c", MAPPING_PROBE, &MAPPING_BYTES.to_string()])
                .user(PROBE_USER)
        });
        self.drain(label, &mut capture, open).await?;

        let exit_code = match exit_status(&capture) {
            Ok(code) => code,
            Err(stage) => return Err(self.failure(label, &capture, &stage)),
        };
        let mapping = MappingObserved {
            exit_code,
            stdout: trim_ascii_whitespace(&capture.stdout).to_vec(),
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
        open: impl Future<Output = MicrosandboxResult<ExecHandle>>,
    ) -> Result<(), String> {
        let outcome = within_deadline(self.deadline, async {
            let mut handle = open
                .await
                .map_err(|error| format!("could not open the exec stream: {error}"))?;
            drain_events(&mut handle, capture).await;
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
    let observed = observe(&sandbox).await;
    let cleaned = cleanup(&name).await;
    drop(sandbox);
    eprintln!("observed: {observed:?}\ncleanup: {cleaned:?}");

    let validation = observed.and_then(|observed| validate(&observed));
    if let Err(message) = require_success(validation, cleaned) {
        panic!("{message}");
    }
}

/// Every guest probe under one absolute observation deadline.
async fn observe(sandbox: &Sandbox) -> Result<Observed, String> {
    let mut collector = Collector::new(sandbox);

    // The first exec reads the policy, so nothing earlier could have changed it.
    let policy = collector
        .shell("policy", "cat /proc/sys/vm/overcommit_memory")
        .await?;
    let cmdline = collector.shell("cmdline", "cat /proc/cmdline").await?;
    let (mem_total_kib, swap_total_kib) = collector
        .shell_parsed(
            "meminfo",
            "awk '/^(MemTotal|SwapTotal):/{print $1, $2}' /proc/meminfo",
            parse_meminfo,
        )
        .await?;
    let mapping = collector.mapping("mapping").await?;

    Ok(Observed {
        policy,
        cmdline_overcommit: cmdline
            .split_ascii_whitespace()
            .filter(|word| word.starts_with("sysctl.vm.overcommit_memory="))
            .map(str::to_owned)
            .collect(),
        mem_total_kib,
        swap_total_kib,
        mapping,
    })
}

/// `MemTotal` and `SwapTotal` in KiB, both required.
fn parse_meminfo(text: &str) -> Result<(u64, u64), String> {
    let field = |key: &str| -> Result<u64, String> {
        text.lines()
            .find_map(|line| line.strip_prefix(key))
            .and_then(|value| value.trim().parse().ok())
            .ok_or_else(|| format!("no {key}"))
    };
    Ok((field("MemTotal:")?, field("SwapTotal:")?))
}

/// Check every guard, returning all failures with the probes' own diagnostics.
///
/// A `Result`, not asserts: the caller combines it with the cleanup result, so a bad mapping
/// exit code cannot be concealed by a cleanup error, nor the reverse.
fn validate(observed: &Observed) -> Result<(), String> {
    let mut failures = Vec::new();
    if observed.policy != "1" {
        failures.push(format!(
            "first exec must see mode 1: read `{}`",
            observed.policy
        ));
    }
    if observed.cmdline_overcommit != ["sysctl.vm.overcommit_memory=1"] {
        failures.push(format!("cmdline words: {:?}", observed.cmdline_overcommit));
    }
    if observed.mem_total_kib == 0 || observed.mem_total_kib > SMALL_GUEST_BOUND_KIB {
        failures.push(format!(
            "small-guest bound: observed MemTotal {} KiB must be at most {SMALL_GUEST_BOUND_KIB} KiB \
             (twice the {BOOT_MIB} MiB request; MemTotal is kernel accounting, not the request)",
            observed.mem_total_kib
        ));
    }
    if observed.swap_total_kib != 0 {
        failures.push(format!(
            "guard: SwapTotal must be 0, read {}",
            observed.swap_total_kib
        ));
    }
    if observed.mem_total_kib.saturating_mul(1024) >= MAPPING_BYTES {
        failures.push(format!(
            "present-memory guard: the {MAPPING_BYTES}-byte mapping must be larger than the guest's \
             observed MemTotal {} KiB",
            observed.mem_total_kib
        ));
    }
    let mapping = &observed.mapping;
    let expected = format!("ok {PROBE_UID} {PROBE_GID} {MAPPING_BYTES}");
    if mapping.exit_code != 0 || mapping.stdout != expected.as_bytes() {
        failures.push(format!(
            "unprivileged mapping probe failed (uid/gid {PROBE_USER}, {MAPPING_BYTES} bytes): \
             exit {} stdout `{}` stderr {}",
            mapping.exit_code,
            render(&mapping.stdout, false),
            stderr_note(&mapping.stderr, mapping.stderr_truncated)
        ));
    }
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("; "))
    }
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

    match timeout(REMOVE_DEADLINE, handle.remove()).await {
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
    use tokio::sync::mpsc;

    use super::*;

    impl Events for mpsc::UnboundedReceiver<ExecEvent> {
        fn next_event(&mut self) -> impl Future<Output = Option<ExecEvent>> {
            self.recv()
        }
    }

    /// A probe that stalls past the deadline keeps its stderr and what already passed.
    #[tokio::test(start_paused = true)]
    async fn stalled_probe_keeps_stderr_and_earlier_observations() {
        let (sender, mut events) = mpsc::unbounded_channel();
        sender.send(ExecEvent::Started { pid: 7 }).unwrap();
        sender
            .send(ExecEvent::Stderr(Bytes::from_static(b"Traceback: boom\n")))
            .unwrap();

        let mut capture = Capture::default();
        let deadline = Instant::now() + OBSERVE_DEADLINE;
        let stage = within_deadline(deadline, async {
            drain_events(&mut events, &mut capture).await;
            Ok(())
        })
        .await
        .unwrap_err();

        let completed = [Observation::new("policy", "1")];
        let record = failure_record("mapping", &capture, &stage, &completed);
        assert!(record.contains("probe `mapping`"), "{record}");
        assert!(record.contains("observation deadline"), "{record}");
        assert!(record.contains("Traceback: boom\\n"), "{record}");
        assert!(record.contains("no exit event"), "{record}");
        assert!(record.contains("earlier policy -> `1`"), "{record}");
    }

    /// Invalid UTF-8 followed by a spawn failure is reported, escaped, not panicked on.
    #[tokio::test]
    async fn failed_probe_reports_escaped_bytes() {
        let (sender, mut events) = mpsc::unbounded_channel();
        sender
            .send(ExecEvent::Stderr(Bytes::from_static(b"bad \xff\xfe bytes")))
            .unwrap();
        sender
            .send(ExecEvent::Failed(ExecFailed {
                kind: ExecFailureKind::NotFound,
                errno: Some(2),
                errno_name: Some("ENOENT".to_owned()),
                message: "python3: not found".to_owned(),
                stage: Some("execvp".to_owned()),
            }))
            .unwrap();
        drop(sender);

        let mut capture = Capture::default();
        drain_events(&mut events, &mut capture).await;

        let stage = exit_status(&capture).unwrap_err();
        let record = failure_record("mapping", &capture, &stage, &[]);
        assert!(record.contains("failed to spawn"), "{record}");
        assert!(record.contains("python3: not found"), "{record}");
        assert!(record.contains("invalid UTF-8 at byte 4"), "{record}");
        assert!(
            record.contains("no earlier probe had completed"),
            "{record}"
        );
    }

    /// A stream that ends without an exit event fails with a named stage and its stderr.
    #[tokio::test]
    async fn closed_stream_without_exit_names_the_stage() {
        let (sender, mut events) = mpsc::unbounded_channel();
        sender
            .send(ExecEvent::Stderr(Bytes::from_static(b"sh: killed\n")))
            .unwrap();
        drop(sender);

        let mut capture = Capture::default();
        drain_events(&mut events, &mut capture).await;

        let stage = exit_status(&capture).unwrap_err();
        assert_eq!(stage, "the stream ended without an exit event");
        let record = failure_record("cmdline", &capture, &stage, &[]);
        assert!(record.contains("sh: killed"), "{record}");
        assert!(record.contains("no exit event"), "{record}");
    }

    /// A probe failure and a cleanup failure are both reported, in either combination.
    #[test]
    fn probe_and_cleanup_failures_are_both_reported() {
        let both = require_success(
            Err("probe detail".to_owned()),
            Err("remove: busy".to_owned()),
        )
        .unwrap_err();
        assert!(both.contains("guest probe failed: probe detail"), "{both}");
        assert!(both.contains("cleanup also failed: remove: busy"), "{both}");

        let cleanup_only = require_success(Ok(()), Err("remove: busy".to_owned())).unwrap_err();
        assert_eq!(cleanup_only, "cleanup failed: remove: busy");
    }

    /// An otherwise healthy observation whose mapping probe reported `stdout`.
    fn observed_reporting(stdout: String) -> Observed {
        Observed {
            policy: "1".to_owned(),
            cmdline_overcommit: vec!["sysctl.vm.overcommit_memory=1".to_owned()],
            mem_total_kib: 491288,
            swap_total_kib: 0,
            mapping: MappingObserved {
                exit_code: 0,
                stdout: stdout.into_bytes(),
                stderr: Vec::new(),
                stderr_truncated: false,
            },
        }
    }

    /// A granted mapping whose identity was not honoured fails as a probe failure, not `ENOMEM`.
    #[test]
    fn mapping_must_report_the_unprivileged_identity() {
        let healthy = observed_reporting(format!("ok {PROBE_UID} {PROBE_GID} {MAPPING_BYTES}"));
        assert_eq!(validate(&healthy), Ok(()));

        let root = observed_reporting(format!("ok 0 0 {MAPPING_BYTES}"));
        let failure = validate(&root).unwrap_err();
        assert!(
            failure.contains("unprivileged mapping probe failed"),
            "{failure}"
        );
        assert!(failure.contains("stdout `ok 0 0 "), "{failure}");
        assert!(failure.contains("stderr <nothing arrived>"), "{failure}");
        assert!(!failure.contains("ENOMEM"), "{failure}");
    }
}
