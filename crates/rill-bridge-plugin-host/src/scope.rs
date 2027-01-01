//! Decoupled application lifetime helpers (`systemd-run --user --scope`, `bwrap` app
//! sandboxing, per-session stderr logging, PID start-time verification, and reattach).

use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use chrono::Utc;
use rill_bridge_api::{AppId, BridgeError, BridgeResult, RuntimeId, SessionRecord, SessionState};
use rill_bridge_proto::v1::runtime_core_client::RuntimeCoreClient;
use rill_bridge_proto::v1::{LaunchPlan, LaunchPlanMount, ReattachRequest};

use crate::launch_plan::{LaunchPolicy, resolve_effective_mounts, validate_launch_plan};
use crate::sandbox::{OverlayMount, build_app_bwrap_args_with_overlays, bwrap_available};
use crate::supervisor::{SandboxMode, connect_unix_socket};

/// Maximum size of a single per-session stderr log before rotating to `.1`.
pub const MAX_LOG_BYTES: u64 = 2 * 1024 * 1024;
/// Maximum number of bytes read back from stderr for an early-exit diagnostic error.
pub const MAX_DIAGNOSTIC_BYTES: usize = 16 * 1024;

/// Validates a session ID so it can never cause path traversal in log or unit paths.
pub fn validate_session_id(session_id: &str) -> BridgeResult<()> {
    if session_id.is_empty() || session_id.len() > 128 {
        return Err(BridgeError::Internal {
            message: format!(
                "invalid session ID '{session_id}': length must be between 1 and 128 characters"
            ),
        });
    }
    if session_id.contains("..") {
        return Err(BridgeError::Internal {
            message: format!("invalid session ID '{session_id}': must not contain '..'"),
        });
    }
    let bytes = session_id.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(BridgeError::Internal {
            message: format!(
                "invalid session ID '{session_id}': must start with an ASCII letter or digit"
            ),
        });
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(BridgeError::Internal {
            message: format!(
                "invalid session ID '{session_id}': may only contain ASCII letters, digits, '-', '_', and '.'"
            ),
        });
    }
    Ok(())
}

/// Rotates `log_path` to `<log_path>.1` when it exceeds `MAX_LOG_BYTES`.
fn rotate_log_if_needed(log_path: &Path) {
    if let Ok(meta) = fs::symlink_metadata(log_path)
        && meta.is_file()
        && meta.len() > MAX_LOG_BYTES
    {
        let rotated = log_path.with_extension("log.1");
        let _ = fs::rename(log_path, rotated);
    }
}

/// Reads at most the tail `MAX_DIAGNOSTIC_BYTES` from a session log file without
/// ever loading the entire file into memory.
fn read_bounded_diagnostic(log_path: &Path) -> Option<String> {
    let mut file = fs::File::open(log_path).ok()?;
    let len = file.metadata().ok()?.len();
    let read_len = len.min(MAX_DIAGNOSTIC_BYTES as u64) as usize;
    if read_len == 0 {
        return None;
    }
    let start = len.saturating_sub(read_len as u64);
    file.seek(SeekFrom::Start(start)).ok()?;
    let mut buf = vec![0u8; read_len];
    let n = file.read(&mut buf).ok()?;
    let text = String::from_utf8_lossy(&buf[..n]).trim().to_owned();
    (!text.is_empty()).then_some(text)
}

/// Opens a secure log file (`0600`, `O_NOFOLLOW` on Unix) without following symlinks.
fn open_secure_log_file(path: &Path) -> std::io::Result<fs::File> {
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        const O_NOFOLLOW: i32 = 0o400000;
        opts.mode(0o600).custom_flags(O_NOFOLLOW);
    }
    opts.open(path)
}

/// Streams a child's stderr pipe into `log_path` using fixed 4 KiB buffers, rotating
/// live once `max_bytes` is reached so runaway output cannot fill disk or RAM.
fn spawn_bounded_log_pump(
    mut reader: impl Read + Send + 'static,
    log_path: PathBuf,
    max_bytes: u64,
) {
    let _ = std::thread::Builder::new()
        .name("rill-log-pump".to_owned())
        .spawn(move || {
            let mut file = match open_secure_log_file(&log_path) {
                Ok(f) => f,
                Err(_) => return,
            };
            let mut written: u64 = 0;
            let mut buf = [0u8; 4096];
            while let Ok(n) = reader.read(&mut buf) {
                if n == 0 {
                    break;
                }
                if written.saturating_add(n as u64) > max_bytes {
                    let _ = file.flush();
                    drop(file);
                    let rotated = log_path.with_extension("log.1");
                    let _ = fs::rename(&log_path, rotated);
                    file = match open_secure_log_file(&log_path) {
                        Ok(f) => f,
                        Err(_) => return,
                    };
                    written = 0;
                }
                if file.write_all(&buf[..n]).is_err() {
                    break;
                }
                written = written.saturating_add(n as u64);
            }
        });
}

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

/// Reads the Linux kernel boot ID (`/proc/sys/kernel/random/boot_id`).
pub fn read_boot_id() -> Option<String> {
    fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

/// Reads the transient systemd user scope `InvocationID` via `systemctl --user show`.
pub fn read_scope_invocation_id(unit_name: &str) -> Option<String> {
    let output = Command::new("systemctl")
        .args(["--user", "show", "-p", "InvocationID", "--value", unit_name])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let val = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    (!val.is_empty() && val.chars().any(|c| c != '0')).then_some(val)
}

/// Verifies a session is the **exact** same live process/scope instance recorded at launch.
///
/// Checks in order:
/// 1. Boot identity (`boot_id` matches current kernel boot)
/// 2. PID + kernel process start time (`/proc/<pid>/stat` field 22)
/// 3. systemd scope `InvocationID` (when recorded)
///
/// Never relies solely on bare PID existence.
pub fn verify_session_identity(session: &SessionRecord) -> Result<(), String> {
    if let Some(expected_boot) = &session.boot_id {
        let current_boot =
            read_boot_id().ok_or_else(|| "cannot read current kernel boot_id".to_owned())?;
        if &current_boot != expected_boot {
            return Err(format!(
                "boot_id mismatch (session recorded under {expected_boot}, current boot is {current_boot})"
            ));
        }
    }

    let pid = session
        .pid
        .ok_or_else(|| "session has no recorded PID".to_owned())?;
    if session.process_start_time.is_none() && session.scope_invocation_id.is_none() {
        return Err(
            "session lacks both process_start_time and scope_invocation_id; refusing PID-only match"
                .to_owned(),
        );
    }

    if let Some(expected_start) = session.process_start_time {
        let actual_start =
            read_proc_start_time(pid).ok_or_else(|| format!("pid {pid} is not alive"))?;
        if actual_start != expected_start {
            return Err(format!(
                "pid {pid} start_time mismatch (expected {expected_start}, got {actual_start}); PID was reused"
            ));
        }
    }

    if let Some(expected_inv) = &session.scope_invocation_id {
        let actual_inv = read_scope_invocation_id(&session.unit_name)
            .ok_or_else(|| format!("systemd scope '{}' is not active", session.unit_name))?;
        if &actual_inv != expected_inv {
            return Err(format!(
                "scope '{}' InvocationID mismatch (expected {expected_inv}, got {actual_inv})",
                session.unit_name
            ));
        }
    }

    Ok(())
}

/// Stops a host-tracked session **only** after verifying its identity.
/// Returns `Ok(true)` if a live process/scope was signaled or stopped, `Ok(false)` if already gone.
pub fn stop_session(session: &SessionRecord, force: bool) -> BridgeResult<bool> {
    if let Err(reason) = verify_session_identity(session) {
        tracing::warn!(session_id = %session.session_id, reason = %reason, "refusing to signal unverified/stale session");
        return Ok(false);
    }

    if session.scope_invocation_id.is_some() {
        let mut args = vec!["--user".to_owned()];
        if force {
            args.extend(["kill".to_owned(), "-s".to_owned(), "SIGKILL".to_owned()]);
        } else {
            args.push("stop".to_owned());
        }
        args.push(session.unit_name.clone());
        let status = Command::new("systemctl")
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| BridgeError::io("invoking systemctl --user to stop session scope", e))?;
        return Ok(status.success());
    }

    if let Some(pid) = session.pid {
        let sig = if force { "-KILL" } else { "-TERM" };
        let status = Command::new("kill")
            .args([sig, &pid.to_string()])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|e| BridgeError::io("sending signal to session PID", e))?;
        return Ok(status.success());
    }

    Ok(false)
}

/// Backwards-compatible wrapper checking whether `pid` exists in `/proc`.
pub fn is_pid_alive(pid: u32) -> bool {
    read_proc_start_time(pid).is_some()
}

/// Callback invoked on a background reaper thread when a launched application exits naturally.
pub type ExitCallback = Box<dyn FnOnce(Option<i32>) + Send + 'static>;

/// Validates a plugin-provided [`LaunchPlan`] against `policy` (managed roots only!),
/// merges mounts with authoritative host precedence ([`resolve_effective_mounts`]),
/// wraps the app in `bwrap` and `systemd-run --user --scope` according to settings,
/// streams stderr through a bounded rotating log pump, and reaps the child asynchronously
/// (no `std::mem::forget(child)`).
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
    spawn_launch_plan_with_exit(
        plan,
        policy,
        host_mounts,
        log_path,
        session_id,
        app_id,
        runtime_id,
        use_systemd_scope,
        sandbox_mode,
        None,
    )
}

/// Same as [`spawn_launch_plan`], with an optional exit callback fired when the child
/// process terminates naturally and is reaped.
#[allow(clippy::too_many_arguments)]
pub fn spawn_launch_plan_with_exit(
    plan: &LaunchPlan,
    policy: &LaunchPolicy,
    host_mounts: &[LaunchPlanMount],
    log_path: Option<&Path>,
    session_id: &str,
    app_id: &AppId,
    runtime_id: &RuntimeId,
    use_systemd_scope: bool,
    sandbox_mode: SandboxMode,
    on_exit: Option<ExitCallback>,
) -> BridgeResult<SessionRecord> {
    spawn_launch_plan_with_overlays(
        plan,
        policy,
        host_mounts,
        &[],
        log_path,
        session_id,
        app_id,
        runtime_id,
        use_systemd_scope,
        sandbox_mode,
        on_exit,
    )
}

/// Canonical launch path supporting host-validated kernel OverlayFS mounts
/// (`--overlay-src` / `--overlay`) alongside standard bind mounts.
#[allow(clippy::too_many_arguments)]
pub fn spawn_launch_plan_with_overlays(
    plan: &LaunchPlan,
    policy: &LaunchPolicy,
    host_mounts: &[LaunchPlanMount],
    overlays: &[OverlayMount],
    log_path: Option<&Path>,
    session_id: &str,
    app_id: &AppId,
    runtime_id: &RuntimeId,
    use_systemd_scope: bool,
    sandbox_mode: SandboxMode,
    on_exit: Option<ExitCallback>,
) -> BridgeResult<SessionRecord> {
    // Validate session ID before constructing any log path or systemd unit name.
    validate_session_id(session_id)?;

    // Validate ONLY plugin-supplied mounts/env/command/permissions against managed roots.
    validate_launch_plan(plan, policy).map_err(|violation| BridgeError::LaunchFailed {
        app_id: app_id.clone(),
        message: violation.to_string(),
        stderr: None,
    })?;

    // Merge with authoritative host mount precedence (rejects overlaps & rw weakening).
    let effective_mounts = resolve_effective_mounts(&plan.mounts, host_mounts).map_err(|v| {
        BridgeError::LaunchFailed {
            app_id: app_id.clone(),
            message: v.to_string(),
            stderr: None,
        }
    })?;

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
            let args = build_app_bwrap_args_with_overlays(
                Path::new(&plan.command),
                &plan.args,
                &effective_mounts,
                overlays,
                policy.approved_permissions(),
                home.as_deref(),
            );
            ("bwrap".to_owned(), args)
        }
        SandboxMode::IfAvailable if bwrap_available() => {
            let home = std::env::var_os("HOME").map(PathBuf::from);
            let args = build_app_bwrap_args_with_overlays(
                Path::new(&plan.command),
                &plan.args,
                &effective_mounts,
                overlays,
                policy.approved_permissions(),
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
        .approved_permissions()
        .contains(&rill_bridge_api::PluginPermission::DisplayX11)
    {
        for key in ["DISPLAY", "XAUTHORITY"] {
            if let Some(val) = std::env::var_os(key) {
                cmd.env(key, val);
            }
        }
    }
    if policy
        .approved_permissions()
        .contains(&rill_bridge_api::PluginPermission::DisplayWayland)
        && let Some(val) = std::env::var_os("WAYLAND_DISPLAY")
    {
        cmd.env("WAYLAND_DISPLAY", val);
    }
    if policy
        .approved_permissions()
        .contains(&rill_bridge_api::PluginPermission::Audio)
    {
        if let Some(val) = std::env::var_os("PULSE_SERVER") {
            cmd.env("PULSE_SERVER", val);
        }
        if let Some(val) = std::env::var_os("XDG_RUNTIME_DIR") {
            cmd.env("XDG_RUNTIME_DIR", val);
        }
    } else if policy
        .approved_permissions()
        .contains(&rill_bridge_api::PluginPermission::DisplayWayland)
        && let Some(val) = std::env::var_os("XDG_RUNTIME_DIR")
    {
        cmd.env("XDG_RUNTIME_DIR", val);
    }

    cmd.envs(&plan.env)
        .stdin(Stdio::null())
        .stdout(Stdio::null());

    // Stream stderr through a bounded rotating log pump (mode 0600, O_NOFOLLOW).
    let owned_log_path = log_path
        .map(Path::to_path_buf)
        .unwrap_or_else(|| std::env::temp_dir().join(format!("rill-session-{session_id}.log")));
    if let Some(parent) = owned_log_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    rotate_log_if_needed(&owned_log_path);
    cmd.stderr(Stdio::piped());

    if !plan.working_dir.trim().is_empty() {
        cmd.current_dir(&plan.working_dir);
    }

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }

    // Hold any acquired OverlayFS workdir locks for the exact lifetime of the child process.
    // Fail closed if any lock file cannot be opened or is already held.
    let mut overlay_lock_files: Vec<fs::File> = Vec::with_capacity(overlays.len());
    for ov in overlays {
        let ov_root = ov
            .work_dir
            .parent()
            .ok_or_else(|| BridgeError::LaunchFailed {
                app_id: app_id.clone(),
                message: format!(
                    "overlay workdir '{}' has no parent directory for lock acquisition",
                    ov.work_dir.display()
                ),
                stderr: None,
            })?;
        let lock_path = ov_root.join(".overlay.lock");
        let lock_file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)
            .map_err(|e| BridgeError::LaunchFailed {
                app_id: app_id.clone(),
                message: format!("failed to open overlay lock '{}': {e}", lock_path.display()),
                stderr: None,
            })?;
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::io::AsRawFd;
            let fd = lock_file.as_raw_fd();
            unsafe extern "C" {
                fn flock(fd: i32, operation: i32) -> i32;
            }
            let rc = unsafe {
                flock(fd, 2 /* LOCK_EX */ | 4 /* LOCK_NB */)
            };
            if rc != 0 {
                return Err(BridgeError::LaunchFailed {
                    app_id: app_id.clone(),
                    message: format!(
                        "overlay workdir '{}' is already locked by another active session",
                        ov_root.display()
                    ),
                    stderr: None,
                });
            }
        }
        overlay_lock_files.push(lock_file);
    }

    let mut child = cmd.spawn().map_err(|e| BridgeError::LaunchFailed {
        app_id: app_id.clone(),
        message: format!(
            "failed to spawn app from LaunchPlan '{}': {e}",
            plan.command
        ),
        stderr: None,
    })?;

    if let Some(stderr_pipe) = child.stderr.take() {
        spawn_bounded_log_pump(stderr_pipe, owned_log_path.clone(), MAX_LOG_BYTES);
    }

    // Check briefly that the process didn't immediately crash (e.g. missing bwrap mount or scope error).
    let probe_start = Instant::now();
    while probe_start.elapsed() < Duration::from_millis(120) {
        if let Ok(Some(status)) = child.try_wait() {
            if !status.success() {
                std::thread::sleep(Duration::from_millis(10));
                let stderr = read_bounded_diagnostic(&owned_log_path);
                return Err(BridgeError::LaunchFailed {
                    app_id: app_id.clone(),
                    message: format!(
                        "process exited immediately with status {status} (log: {})",
                        owned_log_path.display()
                    ),
                    stderr,
                });
            }
            if let Some(cb) = on_exit {
                cb(status.code());
            }
            return Ok(SessionRecord {
                session_id: session_id.to_owned(),
                app_id: app_id.clone(),
                runtime_id: runtime_id.clone(),
                unit_name,
                pid: Some(child.id()),
                process_start_time: None,
                boot_id: read_boot_id(),
                scope_invocation_id: None,
                state: SessionState::Stopped,
                started_at: Utc::now(),
                ended_at: Some(Utc::now()),
                exit_code: status.code(),
            });
        }
        std::thread::sleep(Duration::from_millis(15));
    }

    let pid = child.id();
    let process_start_time = read_proc_start_time(pid);
    let boot_id = read_boot_id();
    let scope_invocation_id = if use_systemd_scope {
        read_scope_invocation_id(&unit_name)
    } else {
        None
    };

    // Reap the child asynchronously on a dedicated waiter thread instead of mem::forget(child).
    let _ = std::thread::Builder::new()
        .name("rill-child-reaper".to_owned())
        .spawn(move || {
            let _hold_overlay_locks = overlay_lock_files;
            let exit_code = child.wait().ok().and_then(|s| s.code());
            if let Some(cb) = on_exit {
                cb(exit_code);
            }
        });

    Ok(SessionRecord {
        session_id: session_id.to_owned(),
        app_id: app_id.clone(),
        runtime_id: runtime_id.clone(),
        unit_name,
        pid: Some(pid),
        process_start_time,
        boot_id,
        scope_invocation_id,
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
        // The host runs outside the plugin's `--unshare-pid` namespace and verifies
        // full session identity (boot_id + process_start_time + scope InvocationID).
        if let Err(reason) = verify_session_identity(session) {
            outcomes.push(ReattachOutcome {
                session_id: session.session_id.clone(),
                attached: false,
                message: format!("host identity check failed: {reason}"),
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

    #[test]
    fn stale_or_pid_only_session_identity_never_signals_process() {
        let my_pid = std::process::id();
        let actual_start = read_proc_start_time(my_pid).unwrap();
        let actual_boot = read_boot_id().unwrap();

        let base = SessionRecord {
            session_id: "id-test".to_owned(),
            app_id: AppId::parse("test-app").unwrap(),
            runtime_id: RuntimeId::parse("wine").unwrap(),
            unit_name: "rill-app-id-test.scope".to_owned(),
            pid: Some(my_pid),
            process_start_time: Some(actual_start),
            boot_id: Some(actual_boot),
            scope_invocation_id: None,
            state: SessionState::Running,
            started_at: Utc::now(),
            ended_at: None,
            exit_code: None,
        };
        assert!(verify_session_identity(&base).is_ok());

        // Wrong boot_id must be rejected and stop_session must refuse to signal us.
        let wrong_boot = SessionRecord {
            boot_id: Some("00000000-0000-0000-0000-000000000000".to_owned()),
            ..base.clone()
        };
        assert!(verify_session_identity(&wrong_boot).is_err());
        assert!(!stop_session(&wrong_boot, true).unwrap());

        // Wrong start_time (simulating PID reuse) must be rejected.
        let wrong_start = SessionRecord {
            process_start_time: Some(actual_start.wrapping_add(99)),
            ..base.clone()
        };
        assert!(verify_session_identity(&wrong_start).is_err());
        assert!(!stop_session(&wrong_start, true).unwrap());

        // Missing both start_time and scope_invocation_id (PID-only) must be rejected.
        let pid_only = SessionRecord {
            process_start_time: None,
            scope_invocation_id: None,
            ..base
        };
        assert!(verify_session_identity(&pid_only).is_err());
        assert!(!stop_session(&pid_only, true).unwrap());
    }

    #[test]
    fn rejects_path_traversal_session_ids() {
        assert!(validate_session_id("valid-sess_1.0").is_ok());
        for bad in [
            "",
            "../evil",
            "a/b",
            "a\\b",
            "-leading",
            "has space",
            "a..b",
        ] {
            assert!(
                validate_session_id(bad).is_err(),
                "expected {bad:?} to fail"
            );
        }
        assert!(validate_session_id(&"a".repeat(129)).is_err());
    }

    #[test]
    fn natural_exit_fires_callback_without_mem_forget() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };

        let tmp = tempfile::tempdir().unwrap();
        let log_path = tmp.path().join("exit.log");
        let plan = LaunchPlan {
            command: "/usr/bin/true".to_owned(),
            args: Vec::new(),
            env: Default::default(),
            working_dir: String::new(),
            mounts: Vec::new(),
            requested_permissions: Vec::new(),
        };
        let policy = LaunchPolicy::new(
            BTreeSet::from([PathBuf::from("/usr/bin/true")]),
            BTreeSet::<PluginPermission>::new(),
            vec![tmp.path().to_path_buf()],
        );
        let exited = Arc::new(AtomicBool::new(false));
        let exited_cb = exited.clone();
        let rec = spawn_launch_plan_with_exit(
            &plan,
            &policy,
            &[],
            Some(&log_path),
            "natural-exit-sess",
            &AppId::parse("exit-app").unwrap(),
            &RuntimeId::parse("reference").unwrap(),
            false,
            SandboxMode::Disabled,
            Some(Box::new(move |code| {
                if code == Some(0) {
                    exited_cb.store(true, Ordering::SeqCst);
                }
            })),
        )
        .unwrap();

        for _ in 0..50 {
            if exited.load(Ordering::SeqCst) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            exited.load(Ordering::SeqCst),
            "expected exit callback to fire with code 0"
        );
        assert!(rec.pid.is_some());
    }

    #[test]
    fn bounded_log_pump_rotates_during_execution() {
        let tmp = tempfile::tempdir().unwrap();
        let log_path = tmp.path().join("pump.log");
        let payload = vec![b'x'; 25_000];
        let cursor = std::io::Cursor::new(payload);
        spawn_bounded_log_pump(cursor, log_path.clone(), 8_192);

        for _ in 0..100 {
            if log_path.with_extension("log.1").exists() && log_path.exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            log_path.with_extension("log.1").exists(),
            "expected rotated pump.log.1"
        );
        assert!(
            log_path.exists(),
            "expected recreated active pump.log after rotation"
        );
        let current_len = fs::metadata(&log_path).unwrap().len();
        assert!(
            current_len <= 8_192,
            "active log exceeded max_bytes: {current_len}"
        );
    }

    #[test]
    #[ignore = "benchmark: 1000 lightweight launch/exit cycles + RSS + zombie count"]
    fn benchmark_1000_launch_exit_cycles() {
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };

        fn read_rss_kb() -> u64 {
            fs::read_to_string("/proc/self/status")
                .ok()
                .and_then(|s| {
                    s.lines()
                        .find(|l| l.starts_with("VmRSS:"))
                        .and_then(|l| l.split_whitespace().nth(1))
                        .and_then(|n| n.parse::<u64>().ok())
                })
                .unwrap_or(0)
        }

        let tmp = tempfile::tempdir().unwrap();
        let policy = LaunchPolicy::new(
            BTreeSet::from([PathBuf::from("/usr/bin/true")]),
            BTreeSet::<PluginPermission>::new(),
            vec![tmp.path().to_path_buf()],
        );
        let plan = LaunchPlan {
            command: "/usr/bin/true".to_owned(),
            args: Vec::new(),
            env: Default::default(),
            working_dir: String::new(),
            mounts: Vec::new(),
            requested_permissions: Vec::new(),
        };
        let app_id = AppId::parse("bench-app").unwrap();
        let rt_id = RuntimeId::parse("reference").unwrap();

        let rss_before = read_rss_kb();
        let reaped = Arc::new(AtomicUsize::new(0));
        let start = Instant::now();
        for i in 0..1000 {
            let reaped_cb = reaped.clone();
            let log_path = tmp.path().join("bench.log");
            let sid = format!("bench-{i}");
            spawn_launch_plan_with_exit(
                &plan,
                &policy,
                &[],
                Some(&log_path),
                &sid,
                &app_id,
                &rt_id,
                false,
                SandboxMode::Disabled,
                Some(Box::new(move |_| {
                    reaped_cb.fetch_add(1, Ordering::Relaxed);
                })),
            )
            .unwrap();
        }
        let elapsed = start.elapsed();
        for _ in 0..200 {
            if reaped.load(Ordering::Relaxed) == 1000 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let rss_after = read_rss_kb();
        println!(
            "BENCH_1000: elapsed={:?} avg_ms={:.3} reaped={} rss_before_kb={} rss_after_kb={} rss_delta_kb={}",
            elapsed,
            elapsed.as_secs_f64() * 1000.0 / 1000.0,
            reaped.load(Ordering::Relaxed),
            rss_before,
            rss_after,
            rss_after as i64 - rss_before as i64
        );
        assert_eq!(reaped.load(Ordering::Relaxed), 1000);
    }
}
