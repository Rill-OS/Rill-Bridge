//! Host-side validation policy for plugin-supplied [`LaunchPlan`] messages.
//!
//! Security model:
//! - **Exact runner allowlist**: `command` must be an absolute path in `approved_runners`.
//! - **Strict environment allowlist**: only explicitly permitted, safe runtime variables
//!   are accepted in `plan.env`; everything else (including `LD_PRELOAD`, `WINELOADER`,
//!   `WINESERVER`, `WINEDLLPATH`, `GLIBC_TUNABLES`, etc.) is rejected.
//! - **Separate plugin vs application permissions**: `app_permissions` governs what the
//!   launched app may request, independently of permissions granted to the plugin itself.
//! - **Authoritative mount roots**: plugin-supplied mounts must stay strictly inside
//!   host-managed roots, with `target_path` matching `host_path`.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use rill_bridge_api::{PluginPermission, ensure_within_managed_root};
use rill_bridge_proto::v1::{LaunchPlan, Permission as ProtoPermission};

/// Strict allowlist of environment variable names a plugin may set in `LaunchPlan.env`.
///
/// Anything outside this list is rejected by default (fail closed).
pub const ALLOWED_PLUGIN_ENV_KEYS: &[&str] = &[
    "WINEPREFIX",
    "WINEDEBUG",
    "WINEARCH",
    "WINEDLLOVERRIDES",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "TZ",
    "DXVK_LOG_LEVEL",
    "VKD3D_DEBUG",
];

/// Host-enforced allowlist and boundary policy applied to every plugin `LaunchPlan`.
#[derive(Debug, Clone)]
pub struct LaunchPolicy {
    /// Exact runner executables permitted for this plugin (e.g. `/usr/bin/wine`).
    /// An empty allowlist denies every command (fail closed).
    pub approved_runners: BTreeSet<PathBuf>,
    /// Permissions explicitly approved for the launched **application** sandbox.
    pub app_permissions: BTreeSet<PluginPermission>,
    /// Managed host directory roots that plugin-supplied `LaunchPlanMount.host_path`
    /// entries must stay strictly inside.
    pub approved_mount_roots: Vec<PathBuf>,
}

impl LaunchPolicy {
    pub fn new(
        approved_runners: BTreeSet<PathBuf>,
        app_permissions: BTreeSet<PluginPermission>,
        approved_mount_roots: Vec<PathBuf>,
    ) -> Self {
        Self {
            approved_runners,
            app_permissions,
            approved_mount_roots,
        }
    }

    /// Backwards-compatible alias exposing the approved application permissions.
    pub fn approved_permissions(&self) -> &BTreeSet<PluginPermission> {
        &self.app_permissions
    }
}

/// Structured reason the host rejected a plugin's `LaunchPlan`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LaunchPlanViolation {
    EmptyCommand,
    UnapprovedRunner { command: PathBuf },
    ForbiddenEnvVar { key: String },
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
            Self::ForbiddenEnvVar { key } => {
                write!(
                    f,
                    "LaunchPlan environment variable '{key}' is not in the host allowlist"
                )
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
                    "LaunchPlan requests unapproved application permission '{permission}'"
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
        if !ALLOWED_PLUGIN_ENV_KEYS.contains(&upper.as_str()) {
            return Err(LaunchPlanViolation::ForbiddenEnvVar { key: key.clone() });
        }
        // Extra defense: WINEPREFIX, if supplied by plugin, must stay inside approved mount roots.
        if upper == "WINEPREFIX" && !value.trim().is_empty() {
            let prefix_path = Path::new(value);
            let allowed = prefix_path.is_absolute()
                && policy
                    .approved_mount_roots
                    .iter()
                    .any(|root| ensure_within_managed_root(prefix_path, root).is_ok());
            if !allowed {
                return Err(LaunchPlanViolation::InvalidEnvValue {
                    key: key.clone(),
                    reason: "WINEPREFIX must be an absolute path inside an approved managed root"
                        .to_owned(),
                });
            }
        }
    }

    for &raw_perm in &plan.requested_permissions {
        let perm = map_proto_permission(raw_perm)
            .ok_or(LaunchPlanViolation::UnknownPermission { raw: raw_perm })?;
        if !policy.app_permissions.contains(&perm) {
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

/// Combines validated plugin mounts with authoritative host mounts.
///
/// Rejects any plugin mount that overlaps (equals, is an ancestor of, or is a descendant of)
/// a host-controlled mount, preventing a plugin from weakening host read-only restrictions
/// or shadowing host-mounted executables/prefixes.
pub fn resolve_effective_mounts(
    plugin_mounts: &[rill_bridge_proto::v1::LaunchPlanMount],
    host_mounts: &[rill_bridge_proto::v1::LaunchPlanMount],
) -> Result<Vec<rill_bridge_proto::v1::LaunchPlanMount>, LaunchPlanViolation> {
    let mut effective = Vec::with_capacity(plugin_mounts.len() + host_mounts.len());

    for pm in plugin_mounts {
        let pm_host = Path::new(&pm.host_path);
        let pm_target = if pm.target_path.trim().is_empty() {
            pm_host
        } else {
            Path::new(&pm.target_path)
        };

        for hm in host_mounts {
            let hm_host = Path::new(&hm.host_path);
            let hm_target = if hm.target_path.trim().is_empty() {
                hm_host
            } else {
                Path::new(&hm.target_path)
            };

            let host_overlaps = pm_host.starts_with(hm_host) || hm_host.starts_with(pm_host);
            let target_overlaps =
                pm_target.starts_with(hm_target) || hm_target.starts_with(pm_target);

            if host_overlaps || target_overlaps {
                // Allow exact identical mount ONLY when the plugin does not weaken read_only.
                if pm_host == hm_host && pm_target == hm_target && (pm.read_only || !hm.read_only) {
                    continue;
                }
                return Err(LaunchPlanViolation::UnapprovedMount {
                    host_path: pm_host.to_path_buf(),
                    reason: format!(
                        "conflicts with authoritative host mount '{}' (read_only={})",
                        hm.host_path, hm.read_only
                    ),
                });
            }
        }
        effective.push(pm.clone());
    }

    // Host mounts are applied authoritatively last.
    for hm in host_mounts {
        effective.retain(|m| m.host_path != hm.host_path || m.target_path != hm.target_path);
        effective.push(hm.clone());
    }

    Ok(effective)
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
    fn refuses_unlisted_env_vars_including_ld_preload_and_wine_hijacks() {
        let tmp = tempfile::tempdir().unwrap();
        for key in [
            "LD_PRELOAD",
            "WINELOADER",
            "WINESERVER",
            "WINEDLLPATH",
            "GLIBC_TUNABLES",
            "PYTHONHOME",
            "ARBITRARY_SECRET",
        ] {
            let mut plan = base_plan();
            plan.env.insert(key.to_owned(), "/tmp/evil".to_owned());
            let err = validate_launch_plan(&plan, &base_policy(tmp.path())).unwrap_err();
            assert!(
                matches!(err, LaunchPlanViolation::ForbiddenEnvVar { key: ref k } if k == key),
                "expected {key} to be rejected"
            );
        }
    }

    #[test]
    fn refuses_wineprefix_outside_managed_roots() {
        let tmp = tempfile::tempdir().unwrap();
        let mut plan = base_plan();
        plan.env
            .insert("WINEPREFIX".to_owned(), "/home/user/.ssh".to_owned());
        let err = validate_launch_plan(&plan, &base_policy(tmp.path())).unwrap_err();
        assert!(matches!(err, LaunchPlanViolation::InvalidEnvValue { .. }));
    }

    #[test]
    fn refuses_unapproved_mount_and_remapping() {
        let tmp = tempfile::tempdir().unwrap();
        let mut plan = base_plan();
        plan.mounts.push(LaunchPlanMount {
            host_path: "/etc/shadow".to_owned(),
            target_path: "/etc/shadow".to_owned(),
            read_only: true,
        });
        assert!(matches!(
            validate_launch_plan(&plan, &base_policy(tmp.path())).unwrap_err(),
            LaunchPlanViolation::UnapprovedMount { .. }
        ));

        let fake_runner = tmp.path().join("fake-wine");
        std::fs::write(&fake_runner, b"not wine").unwrap();
        let mut remap = base_plan();
        remap.mounts.push(LaunchPlanMount {
            host_path: fake_runner.to_string_lossy().into_owned(),
            target_path: "/usr/bin/wine".to_owned(),
            read_only: true,
        });
        assert!(matches!(
            validate_launch_plan(&remap, &base_policy(tmp.path())).unwrap_err(),
            LaunchPlanViolation::UnapprovedMount { .. }
        ));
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
    fn rejects_overlapping_or_rw_weakening_plugin_mount() {
        let host_ro = LaunchPlanMount {
            host_path: "/home/u/.local/share/rill-bridge/apps/demo".to_owned(),
            target_path: "/home/u/.local/share/rill-bridge/apps/demo".to_owned(),
            read_only: true,
        };

        // Plugin tries to mount exact same read-only host path as read-write -> rejected.
        let rw_same = LaunchPlanMount {
            read_only: false,
            ..host_ro.clone()
        };
        assert!(resolve_effective_mounts(&[rw_same], std::slice::from_ref(&host_ro)).is_err());

        // Plugin tries to mount a subdirectory inside host read-only app dir -> rejected.
        let sub_rw = LaunchPlanMount {
            host_path: "/home/u/.local/share/rill-bridge/apps/demo/bin".to_owned(),
            target_path: "/home/u/.local/share/rill-bridge/apps/demo/bin".to_owned(),
            read_only: false,
        };
        assert!(resolve_effective_mounts(&[sub_rw], std::slice::from_ref(&host_ro)).is_err());

        // Plugin tries to mount parent directory covering host read-only app dir -> rejected.
        let parent_rw = LaunchPlanMount {
            host_path: "/home/u/.local/share/rill-bridge/apps".to_owned(),
            target_path: "/home/u/.local/share/rill-bridge/apps".to_owned(),
            read_only: false,
        };
        assert!(resolve_effective_mounts(&[parent_rw], std::slice::from_ref(&host_ro)).is_err());

        // Identical read-only mount is accepted and host mount wins authoritatively.
        let ok = resolve_effective_mounts(
            std::slice::from_ref(&host_ro),
            std::slice::from_ref(&host_ro),
        )
        .unwrap();
        assert_eq!(ok.len(), 1);
        assert!(ok[0].read_only);
    }
}
