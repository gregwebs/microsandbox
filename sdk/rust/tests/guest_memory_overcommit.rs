//! Integration test for the guest's default virtual-memory overcommit policy
//! (gregwebs/agent-vm#763).
//!
//! Requires KVM (or libkrun on macOS); `#[msb_test]` marks it `#[ignore]`. Run it via:
//!
//!     cargo nextest run -p microsandbox --test guest_memory_overcommit --run-ignored=only
//!
//! `MSB_KRUN_KERNEL_CMDLINE` must be unset: msb_krun appends it after the runtime's own
//! kernel words, so it could fake or mask the policy under test.

use std::time::Duration;

use microsandbox::Sandbox;
use test_utils::msb_test;
use tokio::time::timeout;

const IMAGE: &str = "mirror.gcr.io/library/python:3.12-alpine";
/// Boot and maximum memory, pinned: agent-vm's fresh-launch geometry, with no monitor to grow it.
const BOOT_MIB: u32 = 512;
/// Small-guest bound on the observed MemTotal: twice the request. MemTotal is the kernel's
/// accounting, not the requested size, so no exact figure is asserted. It lands either side of
/// the request: 491288 KiB on macOS/HVF, and 529100 KiB on Linux/KVM in fork CI job 141046598967,
/// where `msb_krun_arch` 0.1.42 `x86_64::arch_memory_regions` appends the kernel-image region to
/// the requested size and Linux frees that region after boot. A guest booted at GiB scale still
/// fails this bound.
const SMALL_GUEST_BOUND_KIB: u64 = 2 * BOOT_MIB as u64 * 1024;
/// oxc's fixed-size allocator arena: a 4 GiB block, 2 GiB of alignment slack and one page.
const MAPPING_BYTES: u64 = 6 * 1024 * 1024 * 1024 + 4096;
/// Unprivileged, so the probe cannot depend on root.
const PROBE_USER: &str = "65534:65534";
/// Budgets: nextest terminates a test at 180 s (`.config/nextest.toml`: 60 s × 3). Create 75 s,
/// observe 45 s and cleanup 5 + 20 + 10 + 10 = 45 s sum to 165 s, so cleanup finishes inside
/// that limit even when a probe stalls.
const CREATE_DEADLINE: Duration = Duration::from_secs(75);
const OBSERVE_DEADLINE: Duration = Duration::from_secs(45);
const LOOKUP_DEADLINE: Duration = Duration::from_secs(5);
const STOP_DEADLINE: Duration = Duration::from_secs(20);
const KILL_DEADLINE: Duration = Duration::from_secs(10);
const REMOVE_DEADLINE: Duration = Duration::from_secs(10);

/// One private anonymous read/write mapping, like oxc's; touches nothing, writes no sysctl.
const MAPPING_PROBE: &str = "\
import errno, mmap, sys
n = int(sys.argv[1])
try:
    m = mmap.mmap(-1, n, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS,
                  prot=mmap.PROT_READ | mmap.PROT_WRITE)
except OSError as e:
    print('err', e.errno, errno.errorcode.get(e.errno, '?'))
    sys.exit(1)
print('ok', len(m))
";

#[derive(Debug)]
struct Observed {
    policy: String,
    cmdline_overcommit: Vec<String>,
    mem_total_kib: u64,
    swap_total_kib: u64,
    mapping_code: i32,
    mapping_stdout: String,
    mapping_stderr: String,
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

    let observed = match timeout(OBSERVE_DEADLINE, observe(&sandbox)).await {
        Ok(result) => result,
        Err(_) => Err(format!(
            "guest probes did not finish within {OBSERVE_DEADLINE:?}"
        )),
    };
    let cleaned = cleanup(&name).await;
    drop(sandbox);
    eprintln!("observed: {observed:?}\ncleanup: {cleaned:?}");

    let observed = match (observed, cleaned) {
        (Ok(observed), Ok(())) => observed,
        (Ok(_), Err(cleanup)) => panic!("cleanup failed: {cleanup}"),
        (Err(probe), Ok(())) => panic!("guest probe failed: {probe}"),
        (Err(probe), Err(cleanup)) => {
            panic!("guest probe failed: {probe}; cleanup also failed: {cleanup}")
        }
    };
    assert_eq!(
        observed.policy, "1",
        "first exec must see mode 1: {observed:?}"
    );
    assert_eq!(
        observed.cmdline_overcommit,
        ["sysctl.vm.overcommit_memory=1"],
        "{observed:?}"
    );
    assert!(
        observed.mem_total_kib > 0 && observed.mem_total_kib <= SMALL_GUEST_BOUND_KIB,
        "small-guest bound: observed MemTotal {} KiB must be at most {SMALL_GUEST_BOUND_KIB} KiB \
         (twice the {BOOT_MIB} MiB request; MemTotal is kernel accounting, not the request)",
        observed.mem_total_kib
    );
    assert_eq!(observed.swap_total_kib, 0, "guard: SwapTotal must be 0");
    assert!(
        observed.mem_total_kib * 1024 < MAPPING_BYTES,
        "present-memory guard: the {MAPPING_BYTES}-byte mapping must be larger than the guest's \
         observed MemTotal {} KiB",
        observed.mem_total_kib
    );
    assert!(
        observed.mapping_code == 0 && observed.mapping_stdout == format!("ok {MAPPING_BYTES}"),
        "mapping larger than the guest's memory was refused: exit {} stdout `{}` stderr `{}`",
        observed.mapping_code,
        observed.mapping_stdout,
        observed.mapping_stderr
    );
}

/// Every probe must exit 0 except the mapping, whose status and errno are part of the result.
async fn observe(sandbox: &Sandbox) -> Result<Observed, String> {
    // The first exec reads the policy, so nothing earlier could have changed it.
    let policy = read(sandbox, "cat /proc/sys/vm/overcommit_memory").await?;
    let cmdline = read(sandbox, "cat /proc/cmdline").await?;
    let meminfo = read(
        sandbox,
        "awk '/^(MemTotal|SwapTotal):/{print $1, $2}' /proc/meminfo",
    )
    .await?;
    let field = |key: &str| -> Result<u64, String> {
        meminfo
            .lines()
            .find_map(|line| line.strip_prefix(key))
            .and_then(|value| value.trim().parse().ok())
            .ok_or_else(|| format!("no {key} in {meminfo:?}"))
    };
    let mapping = sandbox
        .exec_with("python3", |e| {
            e.args(["-c", MAPPING_PROBE, &MAPPING_BYTES.to_string()])
                .user(PROBE_USER)
        })
        .await
        .map_err(|e| format!("mapping probe did not run: {e}"))?;
    Ok(Observed {
        policy: policy.trim().to_owned(),
        cmdline_overcommit: cmdline
            .split_ascii_whitespace()
            .filter(|word| word.starts_with("sysctl.vm.overcommit_memory="))
            .map(str::to_owned)
            .collect(),
        mem_total_kib: field("MemTotal:")?,
        swap_total_kib: field("SwapTotal:")?,
        mapping_code: mapping.status().code,
        mapping_stdout: mapping.stdout().unwrap_or_default().trim().to_owned(),
        mapping_stderr: mapping.stderr().unwrap_or_default(),
    })
}

async fn read(sandbox: &Sandbox, script: &str) -> Result<String, String> {
    let out = sandbox
        .shell(script)
        .await
        .map_err(|e| format!("`{script}`: {e}"))?;
    if !out.status().success {
        return Err(format!(
            "`{script}` exited {}: {}",
            out.status().code,
            out.stderr().unwrap_or_default()
        ));
    }
    out.stdout().map_err(|e| format!("`{script}`: {e}"))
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
