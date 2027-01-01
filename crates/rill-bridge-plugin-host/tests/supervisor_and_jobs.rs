use std::time::Duration;

use rill_bridge_api::{JobState, PluginManifest, RuntimeId};
use rill_bridge_plugin_host::{BackoffPolicy, JobManager, PluginSupervisor, SupervisorState};

#[test]
fn backoff_policy_grows_exponentially_and_caps() {
    let policy = BackoffPolicy {
        base_delay: Duration::from_millis(100),
        max_delay: Duration::from_millis(500),
        ..BackoffPolicy::default()
    };
    assert_eq!(policy.delay_for_attempt(0), Duration::ZERO);
    assert_eq!(policy.delay_for_attempt(1), Duration::from_millis(100));
    assert_eq!(policy.delay_for_attempt(2), Duration::from_millis(200));
    assert_eq!(policy.delay_for_attempt(3), Duration::from_millis(400));
    assert_eq!(policy.delay_for_attempt(4), Duration::from_millis(500));
    assert_eq!(policy.delay_for_attempt(10), Duration::from_millis(500));
}

#[tokio::test]
async fn circuit_breaker_disables_repeatedly_failing_plugin_and_resets() {
    let tmp = tempfile::tempdir().unwrap();
    let policy = BackoffPolicy {
        max_failures: 2,
        failure_window: Duration::from_secs(60),
        startup_timeout: Duration::from_millis(500),
        ..BackoffPolicy::default()
    };
    let supervisor = PluginSupervisor::new(tmp.path().join("run"), policy).unwrap();

    let manifest = PluginManifest::parse_toml(
        r#"
id = "crashing"
version = "0.1.0"
entrypoint = "bin/does-not-exist"
capabilities = ["core"]

[protocol]
min = 1
max = 1
"#,
    )
    .unwrap();
    let id = RuntimeId::parse("crashing").unwrap();
    supervisor.register_manifest(manifest, tmp.path()).unwrap();

    // Registered lazily — still Stopped until first ensure_started.
    assert_eq!(
        supervisor.status(&id).await.unwrap().state,
        SupervisorState::Stopped
    );

    // First failure -> Degraded
    assert!(supervisor.ensure_started(&id, None).await.is_err());
    let s1 = supervisor.status(&id).await.unwrap();
    assert_eq!(s1.state, SupervisorState::Degraded);
    assert_eq!(s1.failure_count, 1);

    // Second failure -> Disabled (circuit breaker tripped)
    assert!(supervisor.ensure_started(&id, None).await.is_err());
    let s2 = supervisor.status(&id).await.unwrap();
    assert_eq!(s2.state, SupervisorState::Disabled);
    assert_eq!(s2.failure_count, 2);

    // Resetting clears the circuit breaker back to Stopped.
    supervisor.reset_disabled(&id).await.unwrap();
    let s3 = supervisor.status(&id).await.unwrap();
    assert_eq!(s3.state, SupervisorState::Stopped);
    assert_eq!(s3.failure_count, 0);
}

#[tokio::test]
async fn job_manager_runs_concurrently_without_blocking() {
    let manager = JobManager::new();

    let slow = manager.spawn_job("slow-vm-boot", None, |ctx| async move {
        ctx.report_progress(10, "booting slow VM");
        tokio::time::sleep(Duration::from_secs(5)).await;
        Ok("done".to_owned())
    });

    let fast = manager.spawn_job("fast-launch", None, |ctx| async move {
        ctx.report_progress(50, "launching app");
        tokio::time::sleep(Duration::from_millis(10)).await;
        Ok("launched".to_owned())
    });

    // Fast job completes while slow job is still running.
    for _ in 0..50 {
        if let Some(info) = manager.get_job(&fast.job_id)
            && info.state == JobState::Succeeded
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    assert_eq!(
        manager.get_job(&fast.job_id).unwrap().state,
        JobState::Succeeded
    );
    assert_eq!(manager.get_job(&fast.job_id).unwrap().progress_percent, 100);
    assert_ne!(
        manager.get_job(&slow.job_id).unwrap().state,
        JobState::Succeeded
    );

    // Cancelling the slow job transitions it cleanly to Cancelled.
    assert_eq!(manager.cancel_job(&slow.job_id), Some(true));
    for _ in 0..50 {
        if let Some(info) = manager.get_job(&slow.job_id)
            && info.state == JobState::Cancelled
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        manager.get_job(&slow.job_id).unwrap().state,
        JobState::Cancelled
    );
}

#[tokio::test]
async fn job_manager_enforces_deadline() {
    let manager = JobManager::new();

    let timed = manager.spawn_job(
        "bounded-op",
        Some(Duration::from_millis(50)),
        |_ctx| async move {
            tokio::time::sleep(Duration::from_secs(5)).await;
            Ok("too late".to_owned())
        },
    );

    for _ in 0..50 {
        if let Some(info) = manager.get_job(&timed.job_id)
            && info.state == JobState::DeadlineExceeded
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        manager.get_job(&timed.job_id).unwrap().state,
        JobState::DeadlineExceeded
    );
}
