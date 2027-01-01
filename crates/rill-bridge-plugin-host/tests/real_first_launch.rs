use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;

use rill_bridge_api::{AppId, PluginPermission, RuntimeId};
use rill_bridge_plugin_host::{
    LaunchPolicy, SandboxMode, bwrap_available, is_pid_alive, spawn_launch_plan,
    systemd_run_available,
};
use rill_bridge_proto::v1::{LaunchPlan, LaunchPlanMount};

#[test]
fn real_first_launch_with_prefix_bwrap_and_optional_scope() {
    if !bwrap_available() {
        eprintln!("skipping: bwrap not installed on host");
        return;
    }

    let tmp = tempfile::tempdir().unwrap();
    let prefix = tmp.path().join("runtimes/wine/demo-app");
    fs::create_dir_all(&prefix).unwrap();
    let log_path = tmp.path().join("logs/first-launch.log");

    let runner = PathBuf::from("/usr/bin/sleep");
    let plan = LaunchPlan {
        command: runner.to_string_lossy().into_owned(),
        args: vec!["5".to_owned()],
        env: Default::default(),
        working_dir: String::new(),
        mounts: vec![LaunchPlanMount {
            host_path: prefix.to_string_lossy().into_owned(),
            target_path: prefix.to_string_lossy().into_owned(),
            read_only: false,
        }],
        requested_permissions: Vec::new(),
    };

    let policy = LaunchPolicy::new(
        BTreeSet::from([runner]),
        BTreeSet::<PluginPermission>::new(),
        vec![tmp.path().to_path_buf()],
    );

    let use_scope =
        systemd_run_available() && std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some();
    let result = spawn_launch_plan(
        &plan,
        &policy,
        &[],
        Some(&log_path),
        "first-launch-test",
        &AppId::parse("demo-app").unwrap(),
        &RuntimeId::parse("wine").unwrap(),
        use_scope,
        SandboxMode::Required,
    );

    match result {
        Ok(session) => {
            let pid = session.pid.expect("spawned session must record PID");
            assert!(is_pid_alive(pid), "launched app PID {pid} should be alive");
            let _ = std::process::Command::new("kill")
                .args(["-9", &pid.to_string()])
                .status();
        }
        Err(err) => {
            let log = fs::read_to_string(&log_path).unwrap_or_default();
            // In unprivileged CI/container environments user namespaces may be blocked.
            if log.contains("uid map") || log.contains("Operation not permitted") {
                eprintln!("skipping bwrap assertion due to container userns restriction: {log}");
                return;
            }
            panic!("real first launch failed: {err}\nstderr log:\n{log}");
        }
    }
}
