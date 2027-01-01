//! Host-side validation policy for plugin-supplied [`LaunchPlan`] messages.
//!
//! A sandboxed plugin MUST NOT be able to escape its sandbox by returning an arbitrary
//! `command` (like `/bin/sh`), injecting `LD_PRELOAD`, requesting unapproved mounts, or
//! asking for extra permissions. Every `LaunchPlan` passes through [`validate_launch_plan`]
//! before the host ever builds a `bwrap` / `systemd-run` invocation.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use rill_bridge_api::{PluginPermission, ensure_within_managed_root};
use rill_bridge_proto::v1::{LaunchPlan, Permission as ProtoPermission};

/// Environment variable names that can hijack process loading or shell execution.
const DANGEROUS_ENV_KEYS: &[&str] = &[
    "LD_PRELOAD",
    "LD_AUDIT",
    "LD_LIBRARY_PATH",
    "LD_DEBUG",
    "LD_DYNAMIC_WEAK",
    "BASH_ENV",
    "ENV",
    "SHELLOPTS",
    "BASHOPTS",
    "PS4",
    "IFS",
    "NODE_OPTIONS",
    "PYTHONSTARTUP",
    "PYTHONPATH",
    "PERL5OPT",
    "RUBYOPT",
    "GCONV_PATH",
    "WINELOADER",
    "WINESERVER",
    "WINEDLLPATH",
];

/// Host-enforced allowlist and boundary policy applied to every plugin `LaunchPlan`.
#[derive(Debug, Clone)]
pub struct LaunchPolicy {
    /// Exact runner executables permitted for this plugin (e.g. `/usr/bin/wine`).
    /// An empty allowlist denies every command (fail closed).
    pub approved_runners: BTreeSet<PathBuf>,
    /// Permissions explicitly approved for this plugin in SQLite.
    pub approved_permissions: BTreeSet<PluginPermission>,
    /// Managed host directory roots that `LaunchPlanMount.host_path` entries must stay inside.
    pub approved_mount_roots: Vec<PathBuf>,
}

impl LaunchPolicy {
    pub fn new(
        approved_runners: BTreeSet<PathBuf>,
        approved_permissions: BTreeSet<PluginPermission>,
        approved_mount_roots: Vec<PathBuf>,
    ) -> Self {
        Self {
            approved_runners,
            approved_permissions,
            approved_mount_roots,
        }
    }
}

/// Structured reason the host rejected a plugin's `LaunchPlan`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaunchPlanViolation {
    EmptyCommand,
    UnapprovedRunner { command: PathBuf },
    DangerousEnvVar { key: String },
    InvalidEnvValue { key: String, reason: String },
    UnapprovedPermission { permission: PluginPermission },
    UnknownPermission { raw: i32 },
    UnapprovedMount { host_path: PathBuf, reason: String },
}

impl std::fmt::Display for LaunchPlanViolation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::EmptyCommand => f.write_str("LaunchPlan command must not be empty"),
            Self::UnapprovedRunner { command } => {
                write!(
                    f,
                    "LaunchPlan command '{}' is not in the host's approved runner allowlist",
                    command.display()
                )
            }
            Self::DangerousEnvVar { key } => {
                write!(f, "LaunchPlan environment variable '{key}' is forbidden")
            }
            Self::InvalidEnvValue { key, reason } => {
                write!(
                    f,
                    "LaunchPlan environment variable '{key}' is invalid: {reason}"
                )
            }
            Self::UnapprovedPermission { permission } => {
                write!(
                    f,
                    "LaunchPlan requests unapproved permission '{permission}'"
                )
            }
            Self::UnknownPermission { raw } => {
                write!(f, "LaunchPlan contains unknown permission enum value {raw}")
            }
            Self::UnapprovedMount { host_path, reason } => {
                write!(
                    f,
                    "LaunchPlan mount '{}' was rejected: {reason}",
                    host_path.display()
                )
            }
        }
    }
}

/// Validates a plugin's `LaunchPlan` against `policy` and fails closed on any violation.
pub fn validate_launch_plan(
    plan: &LaunchPlan,
    policy: &LaunchPolicy,
) -> Result<(), LaunchPlanViolation> {
    let raw_cmd = plan.command.trim();
    if raw_cmd.is_empty() {
        return Err(LaunchPlanViolation::EmptyCommand);
    }
    let cmd_path = PathBuf::from(raw_cmd);
    if !cmd_path.is_absolute() || !policy.approved_runners.contains(&cmd_path) {
        return Err(LaunchPlanViolation::UnapprovedRunner { command: cmd_path });
    }

    for (key, value) in &plan.env {
        if key.is_empty() || key.contains('\0') || key.contains('=') {
            return Err(LaunchPlanViolation::InvalidEnvValue {
                key: key.clone(),
                reason: "invalid environment key".to_owned(),
            });
        }
        if value.contains('\0') {
            return Err(LaunchPlanViolation::InvalidEnvValue {
                key: key.clone(),
                reason: "environment value contains NUL byte".to_owned(),
            });
        }
        let upper = key.to_ascii_uppercase();
        if DANGEROUS_ENV_KEYS.contains(&upper.as_str()) {
            return Err(LaunchPlanViolation::DangerousEnvVar { key: key.clone() });
        }
    }

    for &raw_perm in &plan.requested_permissions {
        let perm = map_proto_permission(raw_perm)
            .ok_or(LaunchPlanViolation::UnknownPermission { raw: raw_perm })?;
        if !policy.approved_permissions.contains(&perm) {
            return Err(LaunchPlanViolation::UnapprovedPermission { permission: perm });
        }
    }

    for mount in &plan.mounts {
        let host_path = Path::new(&mount.host_path);
        if mount.host_path.trim().is_empty() || !host_path.is_absolute() {
            return Err(LaunchPlanViolation::UnapprovedMount {
                host_path: host_path.to_path_buf(),
                reason: "mount host_path must be an absolute path".to_owned(),
            });
        }
        let allowed = policy
            .approved_mount_roots
            .iter()
            .any(|root| ensure_within_managed_root(host_path, root).is_ok());
        if !allowed {
            return Err(LaunchPlanViolation::UnapprovedMount {
                host_path: host_path.to_path_buf(),
                reason: "host_path is outside all approved mount roots".to_owned(),
            });
        }
        // Prevent mounting an approved file over /usr/bin/wine, /lib, /etc, etc.
        if !mount.target_path.trim().is_empty() && Path::new(&mount.target_path) != host_path {
            return Err(LaunchPlanViolation::UnapprovedMount {
                host_path: host_path.to_path_buf(),
                reason: format!(
                    "target_path '{}' must match host_path (remapping over other paths is forbidden)",
                    mount.target_path
                ),
            });
        }
    }

    Ok(())
}

/// Converts a protobuf `Permission` enum value into [`PluginPermission`].
pub fn map_proto_permission(raw: i32) -> Option<PluginPermission> {
    match ProtoPermission::try_from(raw).ok()? {
        ProtoPermission::Unspecified => None,
        ProtoPermission::Network => Some(PluginPermission::Network),
        ProtoPermission::Gpu => Some(PluginPermission::Gpu),
        ProtoPermission::Audio => Some(PluginPermission::Audio),
        ProtoPermission::HomeRead => Some(PluginPermission::HomeRead),
        ProtoPermission::HomeWrite => Some(PluginPermission::HomeWrite),
        ProtoPermission::DisplayX11 => Some(PluginPermission::DisplayX11),
        ProtoPermission::DisplayWayland => Some(PluginPermission::DisplayWayland),
        ProtoPermission::Usb => Some(PluginPermission::Usb),
        ProtoPermission::SystemdScope => Some(PluginPermission::SystemdScope),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rill_bridge_proto::v1::LaunchPlanMount;

    fn base_policy(root: &Path) -> LaunchPolicy {
        LaunchPolicy::new(
            BTreeSet::from([PathBuf::from("/usr/bin/wine")]),
            BTreeSet::from([PluginPermission::Audio, PluginPermission::SystemdScope]),
            vec![root.to_path_buf()],
        )
    }

    fn base_plan() -> LaunchPlan {
        LaunchPlan {
            command: "/usr/bin/wine".to_owned(),
            args: vec!["/tmp/app.exe".to_owned()],
            env: [("WINEDEBUG".to_owned(), "-all".to_owned())]
                .into_iter()
                .collect(),
            working_dir: String::new(),
            mounts: Vec::new(),
            requested_permissions: vec![ProtoPermission::SystemdScope as i32],
        }
    }

    #[test]
    fn accepts_valid_plan_with_approved_runner_and_permissions() {
        let tmp = tempfile::tempdir().unwrap();
        let prefix = tmp.path().join("my-app");
        std::fs::create_dir_all(&prefix).unwrap();

        let mut plan = base_plan();
        plan.mounts.push(LaunchPlanMount {
            host_path: prefix.to_string_lossy().into_owned(),
            target_path: prefix.to_string_lossy().into_owned(),
            read_only: false,
        });

        assert!(validate_launch_plan(&plan, &base_policy(tmp.path())).is_ok());
    }

    #[test]
    fn refuses_bin_sh_runner_escape() {
        let tmp = tempfile::tempdir().unwrap();
        let mut plan = base_plan();
        plan.command = "/bin/sh".to_owned();
        plan.args = vec!["-c".to_owned(), "id".to_owned()];

        let err = validate_launch_plan(&plan, &base_policy(tmp.path())).unwrap_err();
        assert!(matches!(err, LaunchPlanViolation::UnapprovedRunner { .. }));
    }

    #[test]
    fn refuses_ld_preload_env_injection() {
        let tmp = tempfile::tempdir().unwrap();
        let mut plan = base_plan();
        plan.env
            .insert("LD_PRELOAD".to_owned(), "/tmp/evil.so".to_owned());

        let err = validate_launch_plan(&plan, &base_policy(tmp.path())).unwrap_err();
        assert!(
            matches!(err, LaunchPlanViolation::DangerousEnvVar { ref key } if key == "LD_PRELOAD")
        );
    }

    #[test]
    fn refuses_unapproved_mount_outside_managed_root() {
        let tmp = tempfile::tempdir().unwrap();
        let mut plan = base_plan();
        plan.mounts.push(LaunchPlanMount {
            host_path: "/etc/shadow".to_owned(),
            target_path: "/etc/shadow".to_owned(),
            read_only: true,
        });

        let err = validate_launch_plan(&plan, &base_policy(tmp.path())).unwrap_err();
        assert!(matches!(err, LaunchPlanViolation::UnapprovedMount { .. }));
    }

    #[test]
    fn refuses_extra_unapproved_permission() {
        let tmp = tempfile::tempdir().unwrap();
        let mut plan = base_plan();
        plan.requested_permissions
            .push(ProtoPermission::Network as i32);

        let err = validate_launch_plan(&plan, &base_policy(tmp.path())).unwrap_err();
        assert!(matches!(
            err,
            LaunchPlanViolation::UnapprovedPermission {
                permission: PluginPermission::Network
            }
        ));
    }

    #[test]
    fn refuses_mount_remapping_over_approved_runner() {
        let tmp = tempfile::tempdir().unwrap();
        let fake_runner = tmp.path().join("fake-wine");
        std::fs::write(&fake_runner, b"not wine").unwrap();

        let mut plan = base_plan();
        plan.mounts.push(LaunchPlanMount {
            host_path: fake_runner.to_string_lossy().into_owned(),
            target_path: "/usr/bin/wine".to_owned(),
            read_only: true,
        });

        let err = validate_launch_plan(&plan, &base_policy(tmp.path())).unwrap_err();
        assert!(matches!(err, LaunchPlanViolation::UnapprovedMount { .. }));
    }

    #[test]
    fn refuses_wine_hijack_env_vars() {
        let tmp = tempfile::tempdir().unwrap();
        for key in ["WINELOADER", "WINESERVER", "WINEDLLPATH"] {
            let mut plan = base_plan();
            plan.env.insert(key.to_owned(), "/tmp/evil".to_owned());
            let err = validate_launch_plan(&plan, &base_policy(tmp.path())).unwrap_err();
            assert!(
                matches!(err, LaunchPlanViolation::DangerousEnvVar { key: ref k } if k == key),
                "expected {key} to be rejected"
            );
        }
    }
}
