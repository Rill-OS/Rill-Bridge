//! Decoupled application lifetime helpers (`systemd-run --user --scope`, `bwrap` app
//! sandboxing, per-session stderr logging, PID start-time verification, and reattach).

use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use chrono::Utc;
use rill_bridge_api::{AppId, BridgeError, BridgeResult, RuntimeId, SessionRecord, SessionState};
use rill_bridge_proto::v1::runtime_core_client::RuntimeCoreClient;
use rill_bridge_proto::v1::{LaunchPlan, LaunchPlanMount, ReattachRequest};

use crate::launch_plan::{LaunchPolicy, validate_launch_plan};
use crate::sandbox::{build_app_bwrap_args, bwrap_available};
use crate::supervisor::{SandboxMode, connect_unix_socket};

/// Generates a deterministic, safe systemd scope unit name for a session ID.
pub fn unit_name_for_session(session_id: &str) -> String {
    let sanitized: String = session_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '-'
            }
        })
        .collect();
    format!("rill-app-{sanitized}.scope")
}

/// Builds explicit arguments for `systemd-run` without shell interpolation.
pub fn build_systemd_scope_args(
    unit_name: &str,
    executable: &Path,
    app_args: &[String],
) -> Vec<String> {
    let mut args = vec![
        "--user".to_owned(),
        "--scope".to_owned(),
        format!("--unit={unit_name}"),
        "--quiet".to_owned(),
        "--".to_owned(),
        executable.to_string_lossy().into_owned(),
    ];
    args.extend(app_args.iter().cloned());
    args
}

/// Returns `true` when `systemd-run` is present on `PATH`.
pub fn systemd_run_available() -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|dir| dir.join("systemd-run").is_file())
}

/// Reads the Linux kernel process start time (field 22 of `/proc/<pid>/stat`, in clock ticks).
///
/// Comparing this value alongside the PID prevents false matches after PID reuse.
pub fn read_proc_start_time(pid: u32) -> Option<u64> {
    if pid == 0 {
        return None;
    }
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rparen = stat.rfind(')')?;
    let after_comm = stat.get(rparen + 2..)?;
    let start_str = after_comm.split_whitespace().nth(19)?;
    start_str.parse::<u64>().ok()
}

/// Returns `true` when `pid` is alive **and** (if `expected_start_time` is provided)
/// has the exact same kernel start time, preventing PID reuse spoofing.
pub fn is_pid_alive_verified(pid: u32, expected_start_time: Option<u64>) -> bool {
    let Some(actual) = read_proc_start_time(pid) else {
        return false;
    };
    match expected_start_time {
        Some(expected) => actual == expected,
        None => true,
    }
}

/// Backwards-compatible wrapper checking whether `pid` exists in `/proc`.
pub fn is_pid_alive(pid: u32) -> bool {
    read_proc_start_time(pid).is_some()
}

/// Validates a plugin-provided [`LaunchPlan`] against `policy` (managed roots only!),
/// appends host-controlled mounts afterwards (`host_mounts`), wraps the app in `bwrap`
/// and `systemd-run --user --scope` according to settings, logs stderr to a per-session
/// file, and verifies the process did not immediately exit before reporting `Running`.
#[allow(clippy::too_many_arguments)]
pub fn spawn_launch_plan(
    plan: &LaunchPlan,
    policy: &LaunchPolicy,
    host_mounts: &[LaunchPlanMount],
    log_path: Option<&Path>,
    session_id: &str,
    app_id: &AppId,
    runtime_id: &RuntimeId,
    use_systemd_scope: bool,
    sandbox_mode: SandboxMode,
) -> BridgeResult<SessionRecord> {
    // Validate ONLY plugin-supplied mounts/env/command/permissions against managed roots.
    validate_launch_plan(plan, policy).map_err(|violation| BridgeError::LaunchFailed {
        app_id: app_id.clone(),
        message: violation.to_string(),
        stderr: None,
    })?;

    // Combine validated plugin mounts with host-owned mounts (e.g. read-only .exe & prefix).
    let mut effective_mounts = plan.mounts.clone();
    for hm in host_mounts {
        if !effective_mounts.iter().any(|m| m.host_path == hm.host_path) {
            effective_mounts.push(hm.clone());
        }
    }

    let (inner_cmd, inner_args) = match sandbox_mode {
        SandboxMode::Required => {
            if !bwrap_available() {
                return Err(BridgeError::LaunchFailed {
                    app_id: app_id.clone(),
                    message: "bwrap is required for app sandboxing but was not found on PATH (pass --no-sandbox to opt out)".to_owned(),
                    stderr: None,
                });
            }
            let home = std::env::var_os("HOME").map(PathBuf::from);
            let args = build_app_bwrap_args(
                Path::new(&plan.command),
                &plan.args,
                &effective_mounts,
                &policy.approved_permissions,
                home.as_deref(),
            );
            ("bwrap".to_owned(), args)
        }
        SandboxMode::IfAvailable if bwrap_available() => {
            let home = std::env::var_os("HOME").map(PathBuf::from);
            let args = build_app_bwrap_args(
                Path::new(&plan.command),
                &plan.args,
                &effective_mounts,
                &policy.approved_permissions,
                home.as_deref(),
            );
            ("bwrap".to_owned(), args)
        }
        SandboxMode::IfAvailable | SandboxMode::Disabled => {
            (plan.command.clone(), plan.args.clone())
        }
    };

    let unit_name = unit_name_for_session(session_id);
    let mut cmd = if use_systemd_scope {
        if !systemd_run_available() {
            return Err(BridgeError::LaunchFailed {
                app_id: app_id.clone(),
                message: "systemd-run is required for scope isolation but was not found on PATH (pass --no-scope to opt out)".to_owned(),
                stderr: None,
            });
        }
        let mut c = Command::new("systemd-run");
        c.args(build_systemd_scope_args(
            &unit_name,
            Path::new(&inner_cmd),
            &inner_args,
        ));
        c
    } else {
        let mut c = Command::new(&inner_cmd);
        c.args(&inner_args);
        c
    };

    // Scrub inherited host env so secrets/API keys never leak into apps.
    cmd.env_clear();
    for key in [
        "PATH", "HOME", "LANG", "LC_ALL", "LC_CTYPE", "TERM", "TZ", "USER", "LOGNAME",
    ] {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
    // systemd-run --user needs the user session bus; bwrap strips DBUS_SESSION_BUS_ADDRESS
    // (and XDG_RUNTIME_DIR unless Audio/Wayland is approved) before executing the app.
    if use_systemd_scope {
        for key in ["XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"] {
            if let Some(val) = std::env::var_os(key) {
                cmd.env(key, val);
            }
        }
    }
    if policy
        .approved_permissions
        .contains(&rill_bridge_api::PluginPermission::DisplayX11)
    {
        for key in ["DISPLAY", "XAUTHORITY"] {
            if let Some(val) = std::env::var_os(key) {
                cmd.env(key, val);
            }
        }
    }
    if policy
        .approved_permissions
        .contains(&rill_bridge_api::PluginPermission::DisplayWayland)
        && let Some(val) = std::env::var_os("WAYLAND_DISPLAY")
    {
        cmd.env("WAYLAND_DISPLAY", val);
    }
    if policy
        .approved_permissions
        .contains(&rill_bridge_api::PluginPermission::Audio)
    {
        if let Some(val) = std::env::var_os("PULSE_SERVER") {
            cmd.env("PULSE_SERVER", val);
        }
        if let Some(val) = std::env::var_os("XDG_RUNTIME_DIR") {
            cmd.env("XDG_RUNTIME_DIR", val);
        }
    } else if policy
        .approved_permissions
        .contains(&rill_bridge_api::PluginPermission::DisplayWayland)
        && let Some(val) = std::env::var_os("XDG_RUNTIME_DIR")
    {
        cmd.env("XDG_RUNTIME_DIR", val);
    }

    cmd.envs(&plan.env)
        .stdin(Stdio::null())
        .stdout(Stdio::null());

    // Capture stderr to a per-session log file so early crashes are visible and diagnosable.
    let owned_log_path = log_path
        .map(Path::to_path_buf)
        .unwrap_or_else(|| std::env::temp_dir().join(format!("rill-session-{session_id}.log")));
    if let Some(parent) = owned_log_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    match OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(&owned_log_path)
    {
        Ok(file) => {
            cmd.stderr(Stdio::from(file));
        }
        Err(_) => {
            cmd.stderr(Stdio::null());
        }
    }

    if !plan.working_dir.trim().is_empty() {
        cmd.current_dir(&plan.working_dir);
    }

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    let mut child = cmd.spawn().map_err(|e| BridgeError::LaunchFailed {
        app_id: app_id.clone(),
        message: format!(
            "failed to spawn app from LaunchPlan '{}': {e}",
            plan.command
        ),
        stderr: None,
    })?;

    // Check briefly that the process didn't immediately crash (e.g. missing bwrap mount or scope error).
    let probe_start = Instant::now();
    while probe_start.elapsed() < Duration::from_millis(120) {
        if let Ok(Some(status)) = child.try_wait() {
            if !status.success() {
                let stderr = fs::read_to_string(&owned_log_path)
                    .ok()
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty());
                return Err(BridgeError::LaunchFailed {
                    app_id: app_id.clone(),
                    message: format!(
                        "process exited immediately with status {status} (log: {})",
                        owned_log_path.display()
                    ),
                    stderr,
                });
            }
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }

    let pid = child.id();
    std::mem::forget(child);

    Ok(SessionRecord {
        session_id: session_id.to_owned(),
        app_id: app_id.clone(),
        runtime_id: runtime_id.clone(),
        unit_name,
        pid: Some(pid),
        state: SessionState::Running,
        started_at: Utc::now(),
        ended_at: None,
        exit_code: None,
    })
}

/// Summary of reattaching a single host-owned session to a restarted plugin.
#[derive(Debug, Clone)]
pub struct ReattachOutcome {
    pub session_id: String,
    pub attached: bool,
    pub message: String,
}

/// Sends `RuntimeCore::Reattach` for every active session belonging to a restarted plugin.
pub async fn reattach_active_sessions(
    socket_path: &Path,
    sessions: &[SessionRecord],
) -> Result<Vec<ReattachOutcome>, String> {
    let channel = connect_unix_socket(socket_path).await?;
    let mut client = RuntimeCoreClient::new(channel);
    let mut outcomes = Vec::with_capacity(sessions.len());

    for session in sessions {
        // The host runs outside the plugin's `--unshare-pid` namespace, so PID liveness
        // must be verified here rather than inside the sandboxed plugin.
        if let Some(pid) = session.pid
            && !is_pid_alive(pid)
        {
            outcomes.push(ReattachOutcome {
                session_id: session.session_id.clone(),
                attached: false,
                message: format!("host check: pid {pid} is not alive; cannot reattach"),
            });
            continue;
        }

        let resp = client
            .reattach(ReattachRequest {
                session_id: session.session_id.clone(),
                app_id: session.app_id.as_str().to_owned(),
                unit_name: session.unit_name.clone(),
                pid: session.pid.unwrap_or(0),
            })
            .await;

        match resp {
            Ok(r) => {
                let inner = r.into_inner();
                outcomes.push(ReattachOutcome {
                    session_id: session.session_id.clone(),
                    attached: inner.attached,
                    message: inner.message,
                });
            }
            Err(status) => {
                outcomes.push(ReattachOutcome {
                    session_id: session.session_id.clone(),
                    attached: false,
                    message: format!("reattach RPC failed: {status}"),
                });
            }
        }
    }

    Ok(outcomes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rill_bridge_api::PluginPermission;
    use std::collections::BTreeSet;

    #[test]
    fn builds_safe_scope_unit_and_args() {
        let unit = unit_name_for_session("sess/42 foo");
        assert_eq!(unit, "rill-app-sess-42-foo.scope");

        let args = build_systemd_scope_args(
            &unit,
            Path::new("/home/user/apps/demo.exe"),
            &["--flag".to_owned(), "value with spaces".to_owned()],
        );
        assert_eq!(args[0], "--user");
        assert_eq!(args[1], "--scope");
        assert_eq!(args[2], "--unit=rill-app-sess-42-foo.scope");
        assert_eq!(args[4], "--");
        assert_eq!(args[5], "/home/user/apps/demo.exe");
        assert_eq!(args[6], "--flag");
        assert_eq!(args[7], "value with spaces");
    }

    #[test]
    fn pid_start_time_detects_pid_reuse() {
        let my_pid = std::process::id();
        let actual = read_proc_start_time(my_pid).expect("own /proc/<pid>/stat must be readable");
        assert!(is_pid_alive_verified(my_pid, Some(actual)));
        assert!(!is_pid_alive_verified(my_pid, Some(actual.wrapping_add(1))));
        assert!(!is_pid_alive_verified(999_999_999, None));
    }

    #[test]
    fn immediate_failure_returns_error_with_stderr_log() {
        let tmp = tempfile::tempdir().unwrap();
        let log_path = tmp.path().join("fail.log");
        let plan = LaunchPlan {
            command: "/usr/bin/false".to_owned(),
            args: Vec::new(),
            env: Default::default(),
            working_dir: String::new(),
            mounts: Vec::new(),
            requested_permissions: Vec::new(),
        };
        let policy = LaunchPolicy::new(
            BTreeSet::from([PathBuf::from("/usr/bin/false")]),
            BTreeSet::<PluginPermission>::new(),
            vec![tmp.path().to_path_buf()],
        );
        let err = spawn_launch_plan(
            &plan,
            &policy,
            &[],
            Some(&log_path),
            "fail-sess",
            &AppId::parse("fail-app").unwrap(),
            &RuntimeId::parse("reference").unwrap(),
            false,
            SandboxMode::Disabled,
        )
        .unwrap_err();
        assert!(matches!(err, BridgeError::LaunchFailed { .. }));
    }
}
