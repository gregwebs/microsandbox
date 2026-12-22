//! Live coverage for the generation-14 auto-publish idle exemption.
//!
//! Auto-publish polls `/proc/net/tcp{,6}` with `FsMaintenance`. Those polls
//! must not refresh the guest's idle timer, or enabling auto-publish would keep
//! every idle sandbox alive forever.

use std::time::Duration;

use microsandbox::sandbox::SandboxTerminationReason;
use microsandbox::{NetworkPolicy, Sandbox};
use test_utils::msb_test;

//--------------------------------------------------------------------------------------------------
// Functions
//--------------------------------------------------------------------------------------------------

async fn remove_sandbox(name: &str) {
    if let Ok(handle) = Sandbox::get(name).await {
        let _ = handle.stop().await;
    }
    let _ = Sandbox::remove(name).await;
}

#[msb_test]
async fn auto_publish_polling_does_not_refresh_idle_timeout() {
    let name = format!("auto-publish-idle-{:016x}", rand::random::<u64>());
    let _sandbox = Sandbox::builder(&name)
        .image("mirror.gcr.io/library/alpine")
        .cpus(1)
        .memory(256)
        .idle_timeout(Duration::from_secs(5))
        .max_duration(Duration::from_secs(60))
        .network(|network| network.policy(NetworkPolicy::allow_all()).auto_publish())
        .create()
        .await
        .unwrap();

    let result = tokio::time::timeout(Duration::from_secs(40), async {
        loop {
            let record = Sandbox::get_for_control(&name).await.unwrap();
            if let Some(exit) = record.terminal_exit().await.unwrap() {
                break exit;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    })
    .await;

    remove_sandbox(&name).await;

    let exit = result.expect("auto-publish polling must not prevent idle timeout");
    assert_eq!(exit.reason, Some(SandboxTerminationReason::IdleTimeout));
}
