//! Bubblewrap (`bwrap`) sandboxing helper for out-of-process runtime plugins.
//!
//! Translates explicitly approved [`PluginPermission`] values into least-privilege
//! namespace and bind-mount arguments with no shell interpolation.

use std::collections::BTreeSet;
use std::path::Path;

use rill_bridge_api::PluginPermission;

/// Returns `true` when `bwrap` (bubblewrap) is installed on `PATH`.
pub fn bwrap_available() -> bool {
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|dir| dir.join("bwrap").is_file())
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

    // Minimal read-only OS runtime environment.
    for (flag, src, dst) in [
        ("--ro-bind", "/usr", "/usr"),
        ("--ro-bind-try", "/lib", "/lib"),
        ("--ro-bind-try", "/lib64", "/lib64"),
        ("--ro-bind-try", "/etc", "/etc"),
    ] {
        args.push(flag.to_owned());
        args.push(src.to_owned());
        args.push(dst.to_owned());
    }

    args.extend([
        "--proc".to_owned(),
        "/proc".to_owned(),
        "--dev".to_owned(),
        "/dev".to_owned(),
        "--tmpfs".to_owned(),
        "/tmp".to_owned(),
    ]);

    // Plugin directory is mounted read-only.
    let plugin_str = plugin_dir.to_string_lossy().into_owned();
    args.extend(["--ro-bind".to_owned(), plugin_str.clone(), plugin_str]);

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
    args
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
