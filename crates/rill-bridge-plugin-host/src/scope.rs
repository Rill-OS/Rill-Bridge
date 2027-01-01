//! Decoupled application lifetime helpers (`systemd-run --user --scope` + reattach).
//!
//! By launching applications inside their own systemd user scope (cgroup) rather than as
//! child processes of a plugin, a plugin crash will not terminate running apps. Once the
//! supervisor restarts the plugin, [`reattach_active_sessions`] replays host-tracked
//! sessions from SQLite via `RuntimeCore::Reattach`.

use std::path::Path;

use rill_bridge_api::SessionRecord;
use rill_bridge_proto::v1::ReattachRequest;
use rill_bridge_proto::v1::runtime_core_client::RuntimeCoreClient;

use crate::supervisor::connect_unix_socket;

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
}
