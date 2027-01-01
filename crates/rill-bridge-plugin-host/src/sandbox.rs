//! Bubblewrap (`bwrap`) sandboxing helper for out-of-process runtime plugins.
//!
//! Translates explicitly approved [`PluginPermission`] values into least-privilege
//! namespace and bind-mount arguments with no shell interpolation.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use rill_bridge_api::PluginPermission;
use rill_bridge_proto::v1::LaunchPlanMount;

/// Mounts the minimal read-only OS runtime tree into a `bwrap` sandbox, handling both
/// merged-`/usr` symlinks (`/bin -> usr/bin`, `/sbin -> usr/sbin`, `/lib* -> usr/lib*`)
/// and split-`/usr` layouts so `#!/bin/sh` launchers (like Debian/Ubuntu Wine) work.
fn push_base_os_mounts(args: &mut Vec<String>) {
    args.extend(["--ro-bind".to_owned(), "/usr".to_owned(), "/usr".to_owned()]);

    for name in ["bin", "sbin", "lib", "lib64"] {
        let root_path = format!("/{name}");
        let host = Path::new(&root_path);
        match fs::symlink_metadata(host) {
            Ok(meta) if meta.file_type().is_symlink() => {
                if let Ok(target) = fs::read_link(host) {
                    args.extend([
                        "--symlink".to_owned(),
                        target.to_string_lossy().into_owned(),
                        root_path,
                    ]);
                }
            }
            Ok(_) => {
                args.extend(["--ro-bind-try".to_owned(), root_path.clone(), root_path]);
            }
            Err(_) => {}
        }
    }

    args.extend([
        "--ro-bind-try".to_owned(),
        "/etc".to_owned(),
        "/etc".to_owned(),
        "--proc".to_owned(),
        "/proc".to_owned(),
        "--dev".to_owned(),
        "/dev".to_owned(),
        "--tmpfs".to_owned(),
        "/tmp".to_owned(),
    ]);
}

/// Returns `true` when `bwrap` (bubblewrap) is installed on `PATH`.
pub fn bwrap_available() -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|dir| dir.join("bwrap").is_file())
}

/// Computes the read-only runtime installation root to bind-mount for an approved
/// runner executable located outside `/usr` (e.g. `<prefix>/bin/wine` -> `<prefix>`).
///
/// Returns `None` for runners already visible through the base `/usr` mount or for
/// relative/shallow paths (never mounts `/` or top-level directories blindly).
pub fn runtime_install_root(runner: &Path) -> Option<PathBuf> {
    if !runner.is_absolute() {
        return None;
    }
    let canonical = fs::canonicalize(runner).unwrap_or_else(|_| runner.to_path_buf());
    if canonical.starts_with("/usr/") {
        return None;
    }
    let parent = canonical.parent()?;
    let root = if parent.file_name().and_then(|n| n.to_str()) == Some("bin") {
        parent.parent().unwrap_or(parent)
    } else {
        parent
    };
    // Refuse '/' and shallow top-level directories (e.g. '/home', '/opt').
    if root.components().count() < 4 {
        return None;
    }
    root.is_dir().then(|| root.to_path_buf())
}

/// Builds an explicit `bwrap` argument list for running a plugin inside a sandbox
/// tailored strictly to its approved permissions.
pub fn build_bwrap_args(
    entrypoint: &Path,
    socket_path: &Path,
    plugin_dir: &Path,
    approved_permissions: &BTreeSet<PluginPermission>,
    home_dir: Option<&Path>,
) -> Vec<String> {
    build_bwrap_args_with_options(
        entrypoint,
        socket_path,
        plugin_dir,
        approved_permissions,
        home_dir,
        &[],
        &[],
    )
}

/// Extended variant of [`build_bwrap_args`] that also attaches read-only host mounts
/// (for approved external runtime installations such as custom Wine prefixes) and
/// explicit host-validated CLI arguments passed to the plugin entrypoint.
pub fn build_bwrap_args_with_options(
    entrypoint: &Path,
    socket_path: &Path,
    plugin_dir: &Path,
    approved_permissions: &BTreeSet<PluginPermission>,
    home_dir: Option<&Path>,
    extra_ro_mounts: &[PathBuf],
    extra_plugin_args: &[String],
) -> Vec<String> {
    let mut args = vec![
        "--die-with-parent".to_owned(),
        "--new-session".to_owned(),
        "--unshare-pid".to_owned(),
        "--unshare-ipc".to_owned(),
        "--unshare-uts".to_owned(),
    ];

    if !approved_permissions.contains(&PluginPermission::Network) {
        args.push("--unshare-net".to_owned());
    }

    // Minimal read-only OS runtime environment (includes /bin and /sbin for #!/bin/sh wrappers).
    push_base_os_mounts(&mut args);

    // Plugin directory is mounted read-only.
    let plugin_str = plugin_dir.to_string_lossy().into_owned();
    args.extend(["--ro-bind".to_owned(), plugin_str.clone(), plugin_str]);

    // Approved external runtime installations (e.g. Rill-Wine dev builds) are mounted read-only.
    for mount_path in extra_ro_mounts {
        let p = mount_path.to_string_lossy().into_owned();
        args.extend(["--ro-bind".to_owned(), p.clone(), p]);
    }

    // Only the socket parent directory is mounted writable for gRPC-over-UDS IPC.
    if let Some(sock_parent) = socket_path.parent()
        && !sock_parent.as_os_str().is_empty()
    {
        let sock_dir_str = sock_parent.to_string_lossy().into_owned();
        args.extend(["--bind".to_owned(), sock_dir_str.clone(), sock_dir_str]);
    }

    if let Some(home) = home_dir {
        let home_str = home.to_string_lossy().into_owned();
        if approved_permissions.contains(&PluginPermission::HomeWrite) {
            args.extend(["--bind-try".to_owned(), home_str.clone(), home_str]);
        } else if approved_permissions.contains(&PluginPermission::HomeRead) {
            args.extend(["--ro-bind-try".to_owned(), home_str.clone(), home_str]);
        }
    }

    if approved_permissions.contains(&PluginPermission::Gpu) {
        args.extend([
            "--dev-bind-try".to_owned(),
            "/dev/dri".to_owned(),
            "/dev/dri".to_owned(),
        ]);
    }

    args.push("--".to_owned());
    args.push(entrypoint.to_string_lossy().into_owned());
    args.push("--socket".to_owned());
    args.push(socket_path.to_string_lossy().into_owned());
    args.extend(extra_plugin_args.iter().cloned());
    args
}

/// Host-validated kernel OverlayFS mount passed directly to Bubblewrap
/// (`--overlay-src <lower> --overlay <upper> <work> <merged>`).
/// Enables zero-root, zero-FUSE shared runtime storage on `ext4`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverlayMount {
    pub lower_dir: PathBuf,
    pub upper_dir: PathBuf,
    pub work_dir: PathBuf,
    pub merged_target: PathBuf,
}

impl OverlayMount {
    pub fn to_bwrap_args(&self) -> Vec<String> {
        vec![
            "--overlay-src".to_owned(),
            self.lower_dir.to_string_lossy().into_owned(),
            "--overlay".to_owned(),
            self.upper_dir.to_string_lossy().into_owned(),
            self.work_dir.to_string_lossy().into_owned(),
            self.merged_target.to_string_lossy().into_owned(),
        ]
    }
}

/// Builds an explicit `bwrap` argument list for running an **application** inside its own
/// sandbox derived strictly from approved permissions and validated `LaunchPlanMount` entries.
pub fn build_app_bwrap_args(
    command: &Path,
    app_args: &[String],
    mounts: &[LaunchPlanMount],
    approved_permissions: &BTreeSet<PluginPermission>,
    home_dir: Option<&Path>,
) -> Vec<String> {
    build_app_bwrap_args_with_overlays(
        command,
        app_args,
        mounts,
        &[],
        approved_permissions,
        home_dir,
    )
}

/// Extended variant of [`build_app_bwrap_args`] that also mounts host-validated
/// kernel OverlayFS layers (shared read-only lower + private writable upper/work).
pub fn build_app_bwrap_args_with_overlays(
    command: &Path,
    app_args: &[String],
    mounts: &[LaunchPlanMount],
    overlays: &[OverlayMount],
    approved_permissions: &BTreeSet<PluginPermission>,
    home_dir: Option<&Path>,
) -> Vec<String> {
    let mut args = vec![
        "--new-session".to_owned(),
        "--unshare-pid".to_owned(),
        "--unshare-ipc".to_owned(),
        "--unshare-uts".to_owned(),
        // Strip systemd session bus inside the app sandbox (systemd-run outside bwrap still sees it).
        "--unsetenv".to_owned(),
        "DBUS_SESSION_BUS_ADDRESS".to_owned(),
    ];

    if !approved_permissions.contains(&PluginPermission::Audio)
        && !approved_permissions.contains(&PluginPermission::DisplayWayland)
    {
        args.extend(["--unsetenv".to_owned(), "XDG_RUNTIME_DIR".to_owned()]);
    }

    if !approved_permissions.contains(&PluginPermission::Network) {
        args.push("--unshare-net".to_owned());
    }

    push_base_os_mounts(&mut args);

    for mount in mounts {
        let flag = if mount.read_only {
            "--ro-bind"
        } else {
            "--bind"
        };
        let target = if mount.target_path.is_empty() {
            &mount.host_path
        } else {
            &mount.target_path
        };
        args.push(flag.to_owned());
        args.push(mount.host_path.clone());
        args.push(target.clone());
    }

    for overlay in overlays {
        args.extend(overlay.to_bwrap_args());
    }

    if let Some(home) = home_dir {
        let home_str = home.to_string_lossy().into_owned();
        if approved_permissions.contains(&PluginPermission::HomeWrite) {
            args.extend(["--bind-try".to_owned(), home_str.clone(), home_str]);
        } else if approved_permissions.contains(&PluginPermission::HomeRead) {
            args.extend(["--ro-bind-try".to_owned(), home_str.clone(), home_str]);
        }
    }

    if approved_permissions.contains(&PluginPermission::Gpu) {
        args.extend([
            "--dev-bind-try".to_owned(),
            "/dev/dri".to_owned(),
            "/dev/dri".to_owned(),
        ]);
    }

    // Display & audio sockets are mounted ONLY when explicitly approved by the user.
    if approved_permissions.contains(&PluginPermission::DisplayX11) {
        args.extend([
            "--ro-bind-try".to_owned(),
            "/tmp/.X11-unix".to_owned(),
            "/tmp/.X11-unix".to_owned(),
        ]);
        if let Some(xauth) = std::env::var_os("XAUTHORITY").filter(|v| !v.is_empty()) {
            let xauth_str = xauth.to_string_lossy().into_owned();
            args.extend(["--ro-bind-try".to_owned(), xauth_str.clone(), xauth_str]);
        }
    }

    if let Some(xdg_runtime) = std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
        let rt_dir = Path::new(&xdg_runtime);
        if approved_permissions.contains(&PluginPermission::DisplayWayland)
            && let Some(wl) = std::env::var_os("WAYLAND_DISPLAY").filter(|v| !v.is_empty())
        {
            let wl_path = rt_dir.join(wl).to_string_lossy().into_owned();
            args.extend(["--bind-try".to_owned(), wl_path.clone(), wl_path]);
        }
        if approved_permissions.contains(&PluginPermission::Audio) {
            let pulse = rt_dir.join("pulse").to_string_lossy().into_owned();
            let pipewire = rt_dir.join("pipewire-0").to_string_lossy().into_owned();
            args.extend(["--ro-bind-try".to_owned(), pulse.clone(), pulse]);
            args.extend(["--bind-try".to_owned(), pipewire.clone(), pipewire]);
        }
    }

    args.push("--".to_owned());
    args.push(command.to_string_lossy().into_owned());
    args.extend(app_args.iter().cloned());
    args
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_install_root_handles_usr_shallow_and_custom_prefix() {
        assert_eq!(runtime_install_root(Path::new("/usr/bin/wine")), None);
        assert_eq!(runtime_install_root(Path::new("wine")), None);
        assert_eq!(runtime_install_root(Path::new("/opt/wine")), None);
        // Existing directory check: use a deep temp dir with bin/wine
        let base = std::env::temp_dir()
            .join("rill-bridge-test-prefix-unit")
            .join("rill-wine-11.23");
        let bin = base.join("bin");
        let _ = fs::create_dir_all(&bin);
        let runner = bin.join("wine");
        let _ = fs::write(&runner, b"");
        let got = runtime_install_root(&runner);
        assert_eq!(got.as_deref(), Some(base.as_path()));
        let _ = fs::remove_dir_all(base.parent().unwrap());
    }

    #[test]
    fn default_sandbox_denies_network_gpu_and_home() {
        let args = build_bwrap_args(
            Path::new("/opt/plugins/demo/bin/plugin"),
            Path::new("/run/user/1000/rill-bridge/demo.sock"),
            Path::new("/opt/plugins/demo"),
            &BTreeSet::new(),
            Some(Path::new("/home/alice")),
        );
        assert!(args.contains(&"--unshare-net".to_owned()));
        assert!(!args.contains(&"/dev/dri".to_owned()));
        assert!(!args.contains(&"/home/alice".to_owned()));
    }

    #[test]
    fn approved_permissions_grant_only_matching_capabilities() {
        let perms = BTreeSet::from([
            PluginPermission::Network,
            PluginPermission::Gpu,
            PluginPermission::HomeRead,
        ]);
        let args = build_bwrap_args(
            Path::new("/opt/plugins/demo/bin/plugin"),
            Path::new("/run/user/1000/rill-bridge/demo.sock"),
            Path::new("/opt/plugins/demo"),
            &perms,
            Some(Path::new("/home/alice")),
        );
        assert!(!args.contains(&"--unshare-net".to_owned()));
        assert!(args.contains(&"/dev/dri".to_owned()));
        assert!(args.contains(&"--ro-bind-try".to_owned()));
        assert!(args.contains(&"/home/alice".to_owned()));
    }

    #[test]
    fn app_sandbox_mounts_x11_only_when_display_x11_approved() {
        let without = build_app_bwrap_args(
            Path::new("/usr/bin/wine"),
            &["/tmp/app.exe".to_owned()],
            &[],
            &BTreeSet::new(),
            None,
        );
        assert!(!without.contains(&"/tmp/.X11-unix".to_owned()));

        let with_x11 = build_app_bwrap_args(
            Path::new("/usr/bin/wine"),
            &["/tmp/app.exe".to_owned()],
            &[],
            &BTreeSet::from([PluginPermission::DisplayX11]),
            None,
        );
        assert!(with_x11.contains(&"/tmp/.X11-unix".to_owned()));
    }
}
