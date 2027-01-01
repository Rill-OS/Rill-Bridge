use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use serde::Serialize;
use tracing_subscriber::EnvFilter;

use rill_bridge_api::{
    AppId, BridgeError, BridgeResult, CheckStatus, ImportRequest, RemoveOptions, RuntimeId,
};
use rill_bridge_core::{BridgeConfig, BridgeService};

#[derive(Debug, Parser)]
#[command(
    name = "rill-bridge",
    version,
    about = "Universal application runtime management CLI for Rill OS"
)]
struct Cli {
    /// Emit machine-readable JSON output
    #[arg(long, global = true)]
    json: bool,

    /// Override the Rill Bridge data directory (defaults to XDG_DATA_HOME/rill-bridge)
    #[arg(long, global = true, env = "RILL_BRIDGE_DATA_DIR")]
    data_dir: Option<PathBuf>,

    /// Override the Rill Bridge daemon Unix socket (defaults to $XDG_RUNTIME_DIR/rill-bridge/bridge.sock)
    #[arg(long, global = true, env = "RILL_BRIDGE_SOCKET")]
    socket: Option<PathBuf>,

    /// Override the Wine runner executable (defaults to 'wine' or RILL_BRIDGE_WINE_RUNNER)
    #[arg(long, global = true, env = "RILL_BRIDGE_WINE_RUNNER")]
    wine_runner: Option<PathBuf>,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Run health checks for directories, SQLite registry, and runtime backends
    Doctor,

    /// List registered runtime backends and their availability
    Runtimes {
        /// Include capability matrix for each runtime
        #[arg(long)]
        capabilities: bool,
    },

    /// Inspect an executable file using actual binary headers
    Inspect {
        /// Path to the executable file
        path: PathBuf,
    },

    /// End-to-end installer command: inspect, prepare env, run installer in canonical bwrap, discover & register app
    Install {
        installer: PathBuf,
        #[arg(long)]
        id: Option<String>,
        /// Optional silent/extra arguments passed to the installer (e.g. --installer-arg /S)
        #[arg(long = "installer-arg")]
        installer_args: Vec<String>,
        /// Explicitly allow replacing an existing installation with the same app id
        #[arg(long)]
        reinstall: bool,
        /// Explicitly suppress Wine Mono/Gecko first-run download prompts
        #[arg(long)]
        disable_mono_gecko: bool,
        /// Disable launching the native rill-wine-setup progress dialog
        #[arg(long)]
        no_ui: bool,
        /// Optional path to the rill-wine-setup helper binary
        #[arg(long)]
        setup_ui_bin: Option<PathBuf>,
    },

    /// Import and register a portable application (single executable or directory)
    Import {
        /// Path to the portable executable or application directory
        path: PathBuf,

        /// Relative path to the entry executable when importing a directory
        #[arg(long)]
        exe: Option<PathBuf>,

        /// Unique application identifier (e.g. my-app)
        #[arg(long)]
        id: String,

        /// Optional display name
        #[arg(long)]
        name: Option<String>,

        /// Optional application version string
        #[arg(long, name = "app-version")]
        app_version: Option<String>,

        /// Explicit runtime identifier (auto-detected if omitted)
        #[arg(long)]
        runtime: Option<String>,

        /// Register the executable in place without copying it into managed storage
        #[arg(long)]
        no_copy: bool,

        /// Register metadata without preparing the runtime environment immediately
        #[arg(long)]
        skip_env: bool,
    },

    /// List all registered applications
    List,

    /// Show detailed information about a registered application
    Info {
        /// Registered application identifier
        id: String,
    },

    /// Launch a registered application through the canonical plugin-host pipeline
    Launch {
        /// Registered application identifier
        id: String,

        /// Path to the runtime plugin manifest (optional when rill-bridged is running)
        #[arg(long)]
        manifest: Option<PathBuf>,

        /// Plugin root directory containing the relative entrypoint (optional when rill-bridged is running)
        #[arg(long)]
        plugin_dir: Option<PathBuf>,

        /// Explicitly approved runner executable(s) allowed in the plugin's LaunchPlan
        #[arg(long = "allow-runner")]
        allow_runners: Vec<PathBuf>,

        /// Optional session identifier (auto-generated if omitted)
        #[arg(long)]
        session_id: Option<String>,

        /// Explicitly suppress Wine Mono/Gecko first-run download prompts
        #[arg(long)]
        disable_mono_gecko: bool,

        /// Opt out of systemd-run --user --scope isolation
        #[arg(long)]
        no_scope: bool,

        /// Opt out of bubblewrap sandbox wrapping for both plugin and app
        #[arg(long)]
        no_sandbox: bool,

        /// Extra arguments forwarded to the application
        #[arg(last = true)]
        args: Vec<String>,
    },

    /// Stop a running host-tracked session (verifies boot_id, start_time, and scope InvocationID)
    Stop {
        /// Session identifier reported by `launch` or `sessions`
        session_id: String,

        /// Force kill (SIGKILL) instead of graceful stop (SIGTERM / systemctl stop)
        #[arg(long)]
        force: bool,
    },

    /// Unregister an application and optionally purge Rill-managed data
    Remove {
        /// Registered application identifier
        id: String,

        /// Delete Rill-managed application copy and runtime environment (e.g. Wine prefix)
        #[arg(long)]
        purge_data: bool,
    },

    /// Manage out-of-process runtime plugins (manifest inspection, trust approval, launch)
    Plugin {
        #[command(subcommand)]
        action: PluginCommands,
    },

    /// View or modify per-application permission and sandbox policies via rill-bridged
    Permissions {
        #[command(subcommand)]
        action: PermissionCommands,
    },

    /// Grant, revoke, or inspect persisted Unified AppFS folder grants for an application
    Appfs {
        #[command(subcommand)]
        action: AppfsCommands,
    },

    /// List active host-tracked sessions (optionally filtered by runtime)
    Sessions {
        /// Optional runtime plugin identifier (e.g. reference, wine)
        runtime: Option<String>,
    },

    /// Stream structured application lifecycle events from rill-bridged
    Events,
}

#[derive(Debug, Subcommand)]
enum PluginCommands {
    /// Inspect and validate a plugin manifest without executing the plugin
    Inspect {
        /// Path to plugin.toml
        manifest: PathBuf,
    },

    /// Compute SHA-256 and approve a plugin's requested permissions and runners in SQLite
    Approve {
        /// Path to plugin.toml
        manifest: PathBuf,

        /// Plugin root directory containing the relative entrypoint
        #[arg(long)]
        plugin_dir: PathBuf,

        /// Approved runner executable path(s) persisted for daemon launches
        #[arg(long = "allow-runner")]
        allow_runners: Vec<PathBuf>,
    },

    /// Launch an executable via an approved plugin's declarative LaunchPlan
    Launch {
        /// Path to plugin.toml
        manifest: PathBuf,

        /// Plugin root directory containing the relative entrypoint
        #[arg(long)]
        plugin_dir: PathBuf,

        /// Application ID to record on the session
        #[arg(long)]
        app_id: String,

        /// Session ID to record in SQLite
        #[arg(long)]
        session_id: String,

        /// Executable command/path to pass to the plugin
        executable: PathBuf,

        /// Extra arguments forwarded to the application
        #[arg(last = true)]
        args: Vec<String>,

        /// Explicitly approved runner executable(s) allowed in the plugin's LaunchPlan
        #[arg(long = "allow-runner")]
        allow_runners: Vec<PathBuf>,

        /// Opt out of systemd-run --user --scope isolation
        #[arg(long)]
        no_scope: bool,

        /// Opt out of bubblewrap sandbox wrapping for both plugin and app
        #[arg(long)]
        no_sandbox: bool,
    },

    /// Start (or connect to) a plugin and reattach all active host-tracked sessions from SQLite
    Reattach {
        /// Path to plugin.toml
        manifest: PathBuf,

        /// Plugin root directory containing the relative entrypoint
        #[arg(long)]
        plugin_dir: PathBuf,

        /// Opt out of bubblewrap sandbox wrapping
        #[arg(long)]
        no_sandbox: bool,
    },
}

#[derive(Debug, Subcommand)]
enum AppfsCommands {
    /// Grant read-only or read-write access to a personal user:// folder (e.g. documents, downloads)
    Grant {
        id: String,
        folder: String,
        /// Grant read-only access (default when neither --ro nor --rw is passed)
        #[arg(long, conflicts_with = "rw")]
        ro: bool,
        /// Grant read-write access
        #[arg(long, conflicts_with = "ro")]
        rw: bool,
    },
    /// Revoke a previously granted personal user:// folder (takes effect on next launch)
    Revoke { id: String, folder: String },
    /// List active AppFS folder grants for an application
    List { id: String },
}

#[derive(Debug, Subcommand)]
enum PermissionCommands {
    /// View the persisted policy for an application (deny-by-default if unset)
    Get {
        /// Registered application identifier
        id: String,
    },

    /// Grant one or more permissions to an application
    Grant {
        /// Registered application identifier
        id: String,

        /// Permission(s) to grant (network, gpu, audio, home_read, home_write, display_x11, display_wayland, usb, systemd_scope)
        #[arg(required = true)]
        permissions: Vec<String>,
    },

    /// Revoke one or more permissions from an application
    Revoke {
        /// Registered application identifier
        id: String,

        /// Permission(s) to revoke
        #[arg(required = true)]
        permissions: Vec<String>,
    },

    /// Explicitly approve or revoke trusted unsandboxed execution for an application (admin.sock)
    Unsandboxed {
        /// Registered application identifier
        id: String,

        /// Approve trusted unsandboxed execution
        #[arg(long, conflicts_with = "revoke")]
        allow: bool,

        /// Revoke trusted unsandboxed execution (restore mandatory sandboxing)
        #[arg(long, conflicts_with = "allow")]
        revoke: bool,
    },

    /// Submit an unprivileged permission request (never grants; awaits broker resolution)
    Request {
        /// Registered application identifier
        id: String,

        /// Requested permission name
        permission: String,

        /// Optional resource scope (e.g. path or host; no '..' traversal)
        #[arg(long)]
        resource: Option<String>,

        /// Optional reason shown to the permission broker / Rill-Shell dialog
        #[arg(long, default_value = "")]
        reason: String,
    },

    /// List permission requests (optionally filtered by app or pending status)
    Requests {
        /// Optional application identifier filter
        #[arg(long)]
        app: Option<String>,

        /// Show only pending requests
        #[arg(long)]
        pending_only: bool,
    },

    /// List permission grants and explicit denials (including expired/revoked) for an app
    Grants {
        /// Registered application identifier
        id: String,
    },

    /// Resolve a pending permission request as a trusted broker/admin (admin.sock)
    Resolve {
        /// Request identifier returned by `permissions request` / `permissions requests`
        request_id: String,

        /// Resolution decision: deny, temporary, or persistent
        #[arg(long)]
        decision: String,

        /// TTL in seconds when `--decision temporary` is selected
        #[arg(long, default_value_t = 3600)]
        ttl_secs: u64,

        /// Audit label identifying the approving broker (e.g. cli-admin, rill-shell)
        #[arg(long, default_value = "cli-admin")]
        by: String,
    },

    /// Revoke active permission grants for an app (admin.sock); reports restart requirement
    RevokeGrant {
        /// Registered application identifier
        id: String,

        /// Permission name to revoke
        permission: String,

        /// Optional specific resource scope to revoke (omit to revoke all scopes)
        #[arg(long)]
        resource: Option<String>,
    },
}

#[derive(Debug, Serialize)]
struct ErrorEnvelope<'a> {
    error: ErrorBody<'a>,
}

#[derive(Debug, Serialize)]
struct ErrorBody<'a> {
    code: &'a str,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    hint: Option<&'a str>,
}

fn init_logging() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .without_time()
        .init();
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct InstalledAppMeta {
    display_name: Option<String>,
    display_version: Option<String>,
    display_icon: Option<String>,
    install_location: Option<String>,
    publisher: Option<String>,
    uninstall_string: Option<String>,
}

/// Detects Microsoft Installer (`.msi`) packages via extension or OLE2 CFB header.
fn is_msi_installer(path: &Path) -> bool {
    if path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("msi"))
    {
        return true;
    }
    let Ok(mut f) = std::fs::File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 8];
    use std::io::Read;
    if f.read_exact(&mut magic).is_ok() {
        return magic == [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
    }
    false
}

/// Unescapes a Wine `.reg` quoted value string (`\"` -> `"`, `\\` -> `\`).
fn unescape_reg_string(raw: &str) -> String {
    let inner = raw
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(raw);
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('"') => out.push('"'),
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some(other) => {
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Parses `Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\*` (and Wow6432Node)
/// entries from Wine's `system.reg` and `user.reg`.
fn parse_registry_uninstall_entries(
    prefix: &Path,
) -> std::collections::BTreeMap<String, InstalledAppMeta> {
    let mut out: std::collections::BTreeMap<String, InstalledAppMeta> =
        std::collections::BTreeMap::new();
    for reg_name in ["system.reg", "user.reg"] {
        let reg_path = prefix.join(reg_name);
        let Ok(content) = std::fs::read_to_string(&reg_path) else {
            continue;
        };
        let mut current_key: Option<String> = None;
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.starts_with('[') {
                let end = trimmed.find(']').unwrap_or(trimmed.len());
                let key_path = &trimmed[1..end];
                let normalized_key = key_path.replace("\\\\", "\\");
                let lower = normalized_key.to_ascii_lowercase();
                if let Some(idx) = lower.find("currentversion\\uninstall\\") {
                    let sub = &normalized_key[idx + "currentversion\\uninstall\\".len()..];
                    let sub_clean = sub.trim_matches('\\').to_owned();
                    if !sub_clean.is_empty() && !sub_clean.contains('\\') {
                        let key_id = format!("{reg_name}:{sub_clean}");
                        out.entry(key_id.clone()).or_default();
                        current_key = Some(key_id);
                    } else {
                        current_key = None;
                    }
                } else {
                    current_key = None;
                }
                continue;
            }
            if let Some(ref key_id) = current_key
                && let Some((k_raw, v_raw)) = trimmed.split_once('=')
            {
                let k = k_raw.trim().trim_matches('"').to_ascii_lowercase();
                let v = unescape_reg_string(v_raw.trim());
                if v.is_empty() {
                    continue;
                }
                if let Some(meta) = out.get_mut(key_id) {
                    match k.as_str() {
                        "displayname" => meta.display_name = Some(v),
                        "displayversion" => meta.display_version = Some(v),
                        "displayicon" => meta.display_icon = Some(v),
                        "installlocation" => meta.install_location = Some(v),
                        "publisher" => meta.publisher = Some(v),
                        "uninstallstring" => meta.uninstall_string = Some(v),
                        _ => {}
                    }
                }
            }
        }
    }
    out
}

/// Resolves a Windows path like `"C:\Program Files\App\app.exe",0` inside `prefix/drive_c`
/// using case-insensitive component matching.
fn resolve_win_path_in_prefix(prefix: &Path, win_path: &str) -> Option<PathBuf> {
    let cleaned = win_path.trim().trim_matches('"');
    let without_idx = match cleaned.rsplit_once(',') {
        Some((head, tail)) if tail.trim().bytes().all(|b| b.is_ascii_digit() || b == b'-') => head,
        _ => cleaned,
    }
    .trim()
    .trim_matches('"');
    let rest = without_idx
        .strip_prefix("C:\\")
        .or_else(|| without_idx.strip_prefix("c:\\"))
        .or_else(|| without_idx.strip_prefix("C:/"))
        .or_else(|| without_idx.strip_prefix("c:/"))?;
    let mut cur = prefix.join("drive_c");
    for part in rest.split(['\\', '/']).filter(|s| !s.is_empty()) {
        let exact = cur.join(part);
        if exact.exists() {
            cur = exact;
            continue;
        }
        let entries = std::fs::read_dir(&cur).ok()?;
        let mut matched = None;
        for entry in entries.flatten() {
            if entry
                .file_name()
                .to_str()
                .is_some_and(|n| n.eq_ignore_ascii_case(part))
            {
                matched = Some(entry.path());
                break;
            }
        }
        cur = matched?;
    }
    Some(cur)
}

/// Minimal MS-SHLLINK (`.lnk`) parser extracting `LocalBasePath` from the `LinkInfo` block.
fn parse_lnk_target(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 0x4C {
        return None;
    }
    let header_size = u32::from_le_bytes(bytes[0..4].try_into().ok()?);
    if header_size != 0x4C {
        return None;
    }
    let flags = u32::from_le_bytes(bytes[0x14..0x18].try_into().ok()?);
    let has_id_list = (flags & 0x01) != 0;
    let has_link_info = (flags & 0x02) != 0;
    if !has_link_info {
        return None;
    }
    let mut offset = 0x4Cusize;
    if has_id_list {
        if offset + 2 > bytes.len() {
            return None;
        }
        let id_list_len = u16::from_le_bytes(bytes[offset..offset + 2].try_into().ok()?) as usize;
        offset = offset.checked_add(2 + id_list_len)?;
    }
    if offset + 28 > bytes.len() {
        return None;
    }
    let link_info_flags = u32::from_le_bytes(bytes[offset + 8..offset + 12].try_into().ok()?);
    if (link_info_flags & 0x01) == 0 {
        return None;
    }
    let local_base_offset =
        u32::from_le_bytes(bytes[offset + 16..offset + 20].try_into().ok()?) as usize;
    let start = offset.checked_add(local_base_offset)?;
    if start >= bytes.len() {
        return None;
    }
    let end = bytes[start..].iter().position(|&b| b == 0)? + start;
    let s = String::from_utf8_lossy(&bytes[start..end]).into_owned();
    (!s.is_empty()).then_some(s)
}

fn is_installer_or_helper_exe(path: &Path) -> bool {
    let lower = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    lower.starts_with("unins")
        || lower.contains("uninstall")
        || lower.contains("updater")
        || lower.contains("setup")
}

/// Scans Start Menu and Desktop `.lnk` shortcuts inside a Wine prefix.
fn collect_shortcut_targets(prefix: &Path) -> std::collections::BTreeMap<PathBuf, PathBuf> {
    let mut out = std::collections::BTreeMap::new();
    let mut roots = vec![
        prefix.join("drive_c/ProgramData/Microsoft/Windows/Start Menu/Programs"),
        prefix.join("drive_c/users/Public/Desktop"),
    ];
    let users_dir = prefix.join("drive_c/users");
    if let Ok(entries) = std::fs::read_dir(&users_dir) {
        for entry in entries.flatten() {
            let u = entry.path();
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            if u.is_dir() && name != "public" && name != "default" {
                roots.push(u.join("AppData/Roaming/Microsoft/Windows/Start Menu/Programs"));
                roots.push(u.join("Desktop"));
            }
        }
    }
    let mut stack = roots;
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_dir() {
                stack.push(p);
            } else if meta.file_type().is_file()
                && p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("lnk"))
                && let Ok(bytes) = std::fs::read(&p)
                && let Some(target_win) = parse_lnk_target(&bytes)
                && let Some(resolved) = resolve_win_path_in_prefix(prefix, &target_win)
                && resolved.is_file()
                && resolved
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
                && !is_installer_or_helper_exe(&resolved)
            {
                out.insert(p, resolved);
            }
        }
    }
    out
}

/// Extracts the largest `RT_ICON` resource from a PE32/PE32+ executable.
/// Returns `("png", bytes)` when a PNG-encoded icon entry (typically 256×256) is found,
/// otherwise wraps the largest DIB icon in a single-image `.ico` container (`("ico", bytes)`).
fn extract_pe_icon(exe_path: &Path) -> Option<(&'static str, Vec<u8>)> {
    let data = std::fs::read(exe_path).ok()?;
    let read_u16 = |off: usize| -> Option<u16> {
        Some(u16::from_le_bytes(data.get(off..off + 2)?.try_into().ok()?))
    };
    let read_u32 = |off: usize| -> Option<u32> {
        Some(u32::from_le_bytes(data.get(off..off + 4)?.try_into().ok()?))
    };

    if data.get(0..2)? != b"MZ" {
        return None;
    }
    let pe_off = read_u32(0x3C)? as usize;
    if data.get(pe_off..pe_off + 4)? != b"PE\0\0" {
        return None;
    }
    let num_sections = read_u16(pe_off + 6)? as usize;
    let opt_size = read_u16(pe_off + 20)? as usize;
    let opt_off = pe_off + 24;
    let magic = read_u16(opt_off)?;
    let rsrc_dir_off = match magic {
        0x10B => opt_off + 96 + 2 * 8,  // PE32: DataDirectory[2]
        0x20B => opt_off + 112 + 2 * 8, // PE32+: DataDirectory[2]
        _ => return None,
    };
    let rsrc_rva = read_u32(rsrc_dir_off)?;
    if rsrc_rva == 0 {
        return None;
    }

    let sec_table = opt_off + opt_size;
    let mut sections = Vec::with_capacity(num_sections);
    for i in 0..num_sections {
        let s = sec_table + i * 40;
        let vsize = read_u32(s + 8)?;
        let vaddr = read_u32(s + 12)?;
        let raw_size = read_u32(s + 16)?;
        let raw_ptr = read_u32(s + 20)?;
        sections.push((vaddr, vsize.max(raw_size), raw_ptr, raw_size));
    }
    let rva_to_off = |rva: u32| -> Option<usize> {
        for &(vaddr, span, raw_ptr, raw_size) in &sections {
            if rva >= vaddr && rva < vaddr.saturating_add(span) {
                let delta = rva - vaddr;
                if delta < raw_size {
                    return Some((raw_ptr + delta) as usize);
                }
            }
        }
        None
    };

    let rsrc_base = rva_to_off(rsrc_rva)?;
    let iter_entries = |dir_off: usize| -> Option<Vec<(u32, u32)>> {
        let named = read_u16(dir_off + 12)? as usize;
        let ided = read_u16(dir_off + 14)? as usize;
        let mut res = Vec::with_capacity(named + ided);
        for i in 0..(named + ided) {
            let e = dir_off + 16 + i * 8;
            res.push((read_u32(e)?, read_u32(e + 4)?));
        }
        Some(res)
    };

    // Level 1: find RT_ICON (type ID 3)
    let (_, rt_icon_entry) = iter_entries(rsrc_base)?
        .into_iter()
        .find(|&(name, off)| name == 3 && (off & 0x8000_0000) != 0)?;
    let icon_dir = rsrc_base + (rt_icon_entry & 0x7FFF_FFFF) as usize;

    let mut best_png: Option<Vec<u8>> = None;
    let mut best_dib: Option<Vec<u8>> = None;

    for (_, name_off) in iter_entries(icon_dir)? {
        if (name_off & 0x8000_0000) == 0 {
            continue;
        }
        let lang_dir = rsrc_base + (name_off & 0x7FFF_FFFF) as usize;
        for (_, data_entry_off) in iter_entries(lang_dir)? {
            if (data_entry_off & 0x8000_0000) != 0 {
                continue;
            }
            let de = rsrc_base + data_entry_off as usize;
            let (Some(data_rva), Some(data_sz)) = (read_u32(de), read_u32(de + 4)) else {
                continue;
            };
            let Some(off) = rva_to_off(data_rva) else {
                continue;
            };
            let Some(blob) = data.get(off..off + data_sz as usize) else {
                continue;
            };
            if blob.starts_with(b"\x89PNG\r\n\x1a\n") {
                if best_png.as_ref().is_none_or(|b| blob.len() > b.len()) {
                    best_png = Some(blob.to_vec());
                }
            } else if blob.len() >= 40 && best_dib.as_ref().is_none_or(|b| blob.len() > b.len()) {
                best_dib = Some(blob.to_vec());
            }
        }
    }

    if let Some(png) = best_png {
        return Some(("png", png));
    }
    if let Some(dib) = best_dib {
        let w = u32::from_le_bytes(dib[4..8].try_into().ok()?);
        let h = u32::from_le_bytes(dib[8..12].try_into().ok()?) / 2;
        let bpp = u16::from_le_bytes(dib[14..16].try_into().ok()?);
        let mut ico = Vec::with_capacity(22 + dib.len());
        ico.extend_from_slice(&0u16.to_le_bytes()); // reserved
        ico.extend_from_slice(&1u16.to_le_bytes()); // type = icon
        ico.extend_from_slice(&1u16.to_le_bytes()); // count = 1
        ico.push(if w >= 256 { 0 } else { w as u8 });
        ico.push(if h >= 256 { 0 } else { h as u8 });
        ico.push(0); // color count
        ico.push(0); // reserved
        ico.extend_from_slice(&1u16.to_le_bytes()); // planes
        ico.extend_from_slice(&bpp.to_le_bytes());
        ico.extend_from_slice(&(dib.len() as u32).to_le_bytes());
        ico.extend_from_slice(&22u32.to_le_bytes()); // offset
        ico.extend_from_slice(&dib);
        return Some(("ico", ico));
    }
    None
}

/// Writes an XDG-compliant `.desktop` entry and extracted icon (no hardcoded user/dev paths).
fn write_desktop_entry_and_icon(
    app_id: &AppId,
    display_name: &str,
    exe_path: &Path,
    data_home: &Path,
) -> (Option<PathBuf>, Option<PathBuf>) {
    let icon_name = format!("rill-app-{}", app_id.as_str());
    let icon_path = extract_pe_icon(exe_path).and_then(|(ext, bytes)| {
        let size_dir = if ext == "png" { "256x256" } else { "48x48" };
        let dir = data_home.join("icons/hicolor").join(size_dir).join("apps");
        std::fs::create_dir_all(&dir).ok()?;
        let p = dir.join(format!("{icon_name}.{ext}"));
        std::fs::write(&p, bytes).ok()?;
        Some(p)
    });

    let apps_dir = data_home.join("applications");
    let desktop_path = std::fs::create_dir_all(&apps_dir).ok().and_then(|()| {
        let p = apps_dir.join(format!("{icon_name}.desktop"));
        let safe_name = display_name.replace(['\r', '\n'], " ");
        let body = format!(
            "[Desktop Entry]\n\
             Type=Application\n\
             Version=1.5\n\
             Name={safe_name}\n\
             Exec=rill-bridge launch {}\n\
             Icon={icon_name}\n\
             Terminal=false\n\
             StartupNotify=true\n\
             Categories=Utility;\n\
             X-Rill-App-Id={}\n",
            app_id.as_str(),
            app_id.as_str(),
        );
        std::fs::write(&p, body).ok()?;
        Some(p)
    });

    (desktop_path, icon_path)
}

fn collect_program_files_exes(prefix: &Path) -> std::collections::BTreeSet<PathBuf> {
    let mut out = std::collections::BTreeSet::new();
    for sub in ["drive_c/Program Files", "drive_c/Program Files (x86)"] {
        let root = prefix.join(sub);
        if !root.is_dir() {
            continue;
        }
        let mut stack = vec![root];
        while let Some(dir) = stack.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let p = entry.path();
                let Ok(meta) = std::fs::symlink_metadata(&p) else {
                    continue;
                };
                if meta.file_type().is_dir() {
                    stack.push(p);
                } else if meta.file_type().is_file()
                    && p.extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
                    && !is_installer_or_helper_exe(&p)
                {
                    out.insert(p);
                }
            }
        }
    }
    out
}

fn emit_setup_event(events_path: &Path, ev: &serde_json::Value) {
    if let Ok(mut fh) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(events_path)
    {
        let _ = std::io::Write::write_all(&mut fh, format!("{ev}\n").as_bytes());
    }
}

/// Moves initial Wine-created `AppData/{Roaming,Local}` entries from a newly created staging
/// prefix into the native XDG AppFS directories without ever overwriting existing files,
/// so `rill_appfs::apply_wine_user_layout` can then create clean symlinks.
fn migrate_initial_wine_appdata_to_appfs(
    staging_prefix: &Path,
    layout: &rill_appfs::AppLayout,
    wine_user: &str,
) {
    let appdata = staging_prefix
        .join("drive_c")
        .join("users")
        .join(wine_user)
        .join("AppData");
    let move_tree = |src: &Path, dst: &Path| {
        if !src.is_dir()
            || src
                .symlink_metadata()
                .is_ok_and(|m| m.file_type().is_symlink())
        {
            return;
        }
        let _ = std::fs::create_dir_all(dst);
        let Ok(entries) = std::fs::read_dir(src) else {
            return;
        };
        for entry in entries.flatten() {
            let from = entry.path();
            let to = dst.join(entry.file_name());
            if to.exists() {
                continue;
            }
            if std::fs::rename(&from, &to).is_err() {
                continue;
            }
        }
        if std::fs::read_dir(src).is_ok_and(|mut it| it.next().is_none()) {
            let _ = std::fs::remove_dir(src);
        }
    };
    move_tree(&appdata.join("Roaming"), &layout.data_dir.join("Roaming"));
    move_tree(&appdata.join("Local"), &layout.data_dir.join("Local"));
}

#[allow(clippy::too_many_arguments)]
fn run_install_command(
    cli: &Cli,
    installer: PathBuf,
    id: Option<String>,
    installer_args: Vec<String>,
    reinstall: bool,
    disable_mono_gecko: bool,
    no_ui: bool,
    setup_ui_bin: Option<PathBuf>,
) -> BridgeResult<ExitCode> {
    let service = build_service(cli)?;
    let abs_installer = std::fs::canonicalize(&installer).map_err(|e| {
        BridgeError::io(
            format!("canonicalizing installer {}", installer.display()),
            e,
        )
    })?;
    let is_msi = is_msi_installer(&abs_installer);
    let runtime_id = if is_msi {
        RuntimeId::parse("wine").expect("valid runtime id")
    } else {
        let report = service.inspect(&abs_installer)?;
        report
            .suggested_runtime
            .clone()
            .unwrap_or_else(|| RuntimeId::parse("wine").expect("valid runtime id"))
    };
    let app_id = match id {
        Some(raw) => AppId::parse(raw)?,
        None => AppId::parse(rill_bridge_api::derive_app_id_from_filename(&abs_installer))?,
    };

    // Transactional duplicate protection: reject existing app_id unless --reinstall is passed.
    let existing = service.info(&app_id).ok();
    if existing.is_some() && !reinstall {
        return Err(BridgeError::Internal {
            message: format!(
                "application '{}' is already installed; pass --reinstall to replace it",
                app_id
            ),
        });
    }

    let wine_bin = cli
        .wine_runner
        .clone()
        .unwrap_or_else(|| PathBuf::from("/usr/bin/wine"));
    let runtimes_root = service.paths().runtime_root(&runtime_id);
    let prefix_dir = runtimes_root.join(app_id.as_str());
    if prefix_dir.exists() && !reinstall {
        return Err(BridgeError::Internal {
            message: format!(
                "target prefix {} already exists; pass --reinstall to replace it",
                prefix_dir.display()
            ),
        });
    }
    let events_path = service
        .paths()
        .state_dir
        .join(format!("install-{}.jsonl", app_id.as_str()));
    let cancel_path = service
        .paths()
        .state_dir
        .join(format!("install-{}.cancel", app_id.as_str()));
    let retry_path = service
        .paths()
        .state_dir
        .join(format!("install-{}.retry", app_id.as_str()));
    let _ = std::fs::create_dir_all(service.paths().state_dir.as_path());
    let _ = std::fs::write(&events_path, "");
    let _ = std::fs::remove_file(&cancel_path);
    let _ = std::fs::remove_file(&retry_path);

    let mut ui_child = if !no_ui
        && (std::env::var_os("WAYLAND_DISPLAY").is_some() || std::env::var_os("DISPLAY").is_some())
    {
        let candidate = setup_ui_bin.unwrap_or_else(|| PathBuf::from("rill-wine-setup"));
        std::process::Command::new(&candidate)
            .arg("--events-file")
            .arg(&events_path)
            .arg("--cancel-file")
            .arg(&cancel_path)
            .arg("--retry-file")
            .arg(&retry_path)
            .env("RILL_SETUP_APP_NAME", app_id.as_str())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .ok()
    } else {
        None
    };

    let data_home = service
        .paths()
        .data_dir
        .parent()
        .unwrap_or(&service.paths().data_dir)
        .to_path_buf();
    let config_home = service
        .paths()
        .config_dir
        .parent()
        .unwrap_or(&service.paths().config_dir)
        .to_path_buf();
    let cache_home = service
        .paths()
        .cache_dir
        .parent()
        .unwrap_or(&service.paths().cache_dir)
        .to_path_buf();

    // Honest storage backend reporting: conventional wineboot init is `full_copy`, never `kernel_overlay`.
    let storage_strategy = "full_copy";

    let mut attempt = 0u32;
    let max_attempts = if ui_child.is_some() { 2 } else { 1 };
    let (discovered, discovery_source, disc_meta, record, inst_elapsed_ms) = loop {
        attempt += 1;
        let _ = std::fs::remove_file(&cancel_path);
        let _ = std::fs::remove_file(&retry_path);

        let ts_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let staging_dir = runtimes_root.join(format!(
            ".staging-{}-{}-{}-{}",
            app_id.as_str(),
            std::process::id(),
            ts_ms,
            attempt
        ));
        let cleanup_staging = |dir: &Path| {
            let _ = std::fs::remove_dir_all(dir);
        };

        let init_start = std::time::Instant::now();
        emit_setup_event(
            &events_path,
            &serde_json::json!({
                "event": "base_init_started",
                "base_key": format!("wine-sandbox-{}", app_id.as_str()),
            }),
        );

        if let Err(e) = std::fs::create_dir_all(&staging_dir) {
            emit_setup_event(
                &events_path,
                &serde_json::json!({
                    "event": "dependency_failed",
                    "kind": "prefix",
                    "version": "wine",
                    "reason": e.to_string(),
                }),
            );
            return Err(BridgeError::io("creating staging prefix", e));
        }

        // Reuse the canonical Rill-Bridge bubblewrap sandbox builder.
        // Always flush `wineserver -w` INSIDE the same bwrap PID namespace before exit so
        // `--unshare-pid` never kills wineserver while it is writing `system.reg`/`user.reg`.
        let wineserver_bin = wine_bin
            .parent()
            .map(|p| p.join("wineserver"))
            .filter(|p| p.is_file())
            .unwrap_or_else(|| PathBuf::from("wineserver"));
        let build_bwrap = |exe: &Path, extra_args: &[String]| -> std::process::Command {
            let mut mounts = vec![
                rill_bridge_proto::v1::LaunchPlanMount {
                    host_path: staging_dir.to_string_lossy().into_owned(),
                    target_path: staging_dir.to_string_lossy().into_owned(),
                    read_only: false,
                },
                rill_bridge_proto::v1::LaunchPlanMount {
                    host_path: abs_installer.to_string_lossy().into_owned(),
                    target_path: abs_installer.to_string_lossy().into_owned(),
                    read_only: true,
                },
            ];
            if let Some(root) = rill_bridge_plugin_host::runtime_install_root(&wine_bin) {
                let s = root.to_string_lossy().into_owned();
                mounts.push(rill_bridge_proto::v1::LaunchPlanMount {
                    host_path: s.clone(),
                    target_path: s,
                    read_only: true,
                });
            }
            if let Ok(appfs_id) = rill_appfs::AppId::parse(app_id.as_str()) {
                let app_data_root = data_home.join("rill-apps").join(appfs_id.as_str());
                let app_cache_root = cache_home.join("rill-apps").join(appfs_id.as_str());
                let _ = std::fs::create_dir_all(app_data_root.join("Roaming"));
                let _ = std::fs::create_dir_all(app_data_root.join("Local"));
                let _ = std::fs::create_dir_all(&app_cache_root);
                for d in [&app_data_root, &app_cache_root] {
                    let s = d.to_string_lossy().into_owned();
                    mounts.push(rill_bridge_proto::v1::LaunchPlanMount {
                        host_path: s.clone(),
                        target_path: s,
                        read_only: false,
                    });
                }
            }
            let mut perms = std::collections::BTreeSet::new();
            if std::env::var_os("WAYLAND_DISPLAY").is_some() {
                perms.insert(rill_bridge_api::PluginPermission::DisplayWayland);
            }
            if std::env::var_os("DISPLAY").is_some() {
                perms.insert(rill_bridge_api::PluginPermission::DisplayX11);
            }
            let mut cmd_args = vec![
                "-c".to_owned(),
                "wine=\"$1\"; ws=\"$2\"; shift 2; \"$wine\" \"$@\"; rc=$?; \"$ws\" -w >/dev/null 2>&1 || true; exit $rc".to_owned(),
                "_".to_owned(),
                wine_bin.to_string_lossy().into_owned(),
                wineserver_bin.to_string_lossy().into_owned(),
                exe.to_string_lossy().into_owned(),
            ];
            cmd_args.extend(extra_args.iter().cloned());

            let bwrap_args = rill_bridge_plugin_host::build_app_bwrap_args_with_overlays(
                Path::new("/bin/sh"),
                &cmd_args,
                &mounts,
                &[],
                &perms,
                None,
            );
            let mut cmd = std::process::Command::new("bwrap");
            cmd.arg("--die-with-parent")
                .args(bwrap_args)
                .env("WINEPREFIX", &staging_dir)
                .env("WINEDEBUG", "-all");
            if disable_mono_gecko {
                cmd.env("WINEDLLOVERRIDES", "mscoree,mshtml=");
            }
            cmd
        };

        let init_status = build_bwrap(Path::new("wineboot"), &["--init".to_owned()])
            .status()
            .map_err(|e| {
                cleanup_staging(&staging_dir);
                BridgeError::LaunchFailed {
                    app_id: app_id.clone(),
                    message: format!("failed to run sandboxed wineboot --init: {e}"),
                    stderr: None,
                }
            })?;
        if !init_status.success() {
            emit_setup_event(
                &events_path,
                &serde_json::json!({
                    "event": "dependency_failed",
                    "kind": "wineboot",
                    "version": "init",
                    "reason": format!("exit status {init_status}"),
                }),
            );
            cleanup_staging(&staging_dir);
            return Err(BridgeError::LaunchFailed {
                app_id,
                message: format!("wineboot --init exited with {init_status}"),
                stderr: None,
            });
        }

        // Safely migrate initial Wine-created AppData dirs from the brand-new staging prefix
        // before applying Unified AppFS symlinks. Never overwrites existing user/app data.
        if let Ok(appfs_id) = rill_appfs::AppId::parse(app_id.as_str())
            && let Some(home) = std::env::var_os("HOME")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
            && let Ok(layout) = rill_appfs::resolve_app_layout(
                &appfs_id,
                runtime_id.as_str(),
                &data_home,
                &config_home,
                &cache_home,
            )
        {
            let user_dirs = rill_appfs::resolve_user_dirs(&home, Some(&config_home));
            let empty_grants = rill_appfs::GrantSet::default();
            let wine_user = std::env::var("USER")
                .ok()
                .filter(|u| !u.is_empty() && u != "Public" && u != "Default")
                .unwrap_or_else(|| "user".to_owned());
            migrate_initial_wine_appdata_to_appfs(&staging_dir, &layout, &wine_user);
            let mut staged_layout = layout.clone();
            staged_layout.runtime_compat_dir = staging_dir.clone();
            let _ = rill_appfs::apply_wine_user_layout(
                &staged_layout,
                &user_dirs,
                &empty_grants,
                &wine_user,
            );
        }

        emit_setup_event(
            &events_path,
            &serde_json::json!({
                "event": "base_init_completed",
                "base_key": format!("wine-sandbox-{}", app_id.as_str()),
                "duration_ms": init_start.elapsed().as_millis() as u64,
            }),
        );

        let before_reg = parse_registry_uninstall_entries(&staging_dir);
        let before_links = collect_shortcut_targets(&staging_dir);
        let before_exes = collect_program_files_exes(&staging_dir);

        let inst_start = std::time::Instant::now();
        emit_setup_event(
            &events_path,
            &serde_json::json!({
                "event": "clone_started",
                "base_key": runtime_id.as_str(),
                "target": app_id.as_str(),
                "strategy": storage_strategy,
            }),
        );

        let mut inst_child = if is_msi {
            let mut msi_args = vec![
                "/i".to_owned(),
                abs_installer.to_string_lossy().into_owned(),
            ];
            msi_args.extend(installer_args.iter().cloned());
            build_bwrap(Path::new("msiexec"), &msi_args).spawn()
        } else {
            build_bwrap(&abs_installer, &installer_args).spawn()
        }
        .map_err(|e| {
            cleanup_staging(&staging_dir);
            BridgeError::LaunchFailed {
                app_id: app_id.clone(),
                message: format!("failed to launch sandboxed installer: {e}"),
                stderr: None,
            }
        })?;

        let mut cancelled_by_user = false;
        let inst_status = loop {
            if cancel_path.exists() {
                cancelled_by_user = true;
                let _ = inst_child.kill();
                break inst_child.wait().map_err(|e| BridgeError::LaunchFailed {
                    app_id: app_id.clone(),
                    message: format!("waiting on cancelled installer: {e}"),
                    stderr: None,
                })?;
            }
            match inst_child.try_wait() {
                Ok(Some(st)) => break st,
                Ok(None) => std::thread::sleep(std::time::Duration::from_millis(100)),
                Err(e) => {
                    let _ = inst_child.kill();
                    let _ = inst_child.wait();
                    cleanup_staging(&staging_dir);
                    return Err(BridgeError::LaunchFailed {
                        app_id,
                        message: format!("polling installer process: {e}"),
                        stderr: None,
                    });
                }
            }
        };

        if cancelled_by_user || !inst_status.success() {
            let reason = if cancelled_by_user {
                "cancelled by user".to_owned()
            } else {
                format!("installer exited with {inst_status}")
            };
            emit_setup_event(
                &events_path,
                &serde_json::json!({
                    "event": "dependency_failed",
                    "kind": app_id.as_str(),
                    "version": if is_msi { "msi" } else { "installer" },
                    "reason": reason,
                }),
            );
            cleanup_staging(&staging_dir);
            if !cancelled_by_user && attempt < max_attempts && ui_child.is_some() {
                let mut retry = false;
                for _ in 0..100 {
                    if retry_path.exists() {
                        retry = true;
                        break;
                    }
                    if let Some(ref mut ui) = ui_child
                        && ui.try_wait().ok().flatten().is_some()
                    {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                if retry {
                    continue;
                }
            }
            let _ = std::fs::remove_file(&cancel_path);
            let _ = std::fs::remove_file(&retry_path);
            return Err(BridgeError::LaunchFailed {
                app_id,
                message: reason,
                stderr: None,
            });
        }

        // Layered executable & metadata discovery against the staging prefix.
        let after_reg = parse_registry_uninstall_entries(&staging_dir);
        let after_links = collect_shortcut_targets(&staging_dir);
        let after_exes = collect_program_files_exes(&staging_dir);

        let mut disc_meta = InstalledAppMeta::default();
        let mut discovered_opt: Option<(PathBuf, &'static str)> = None;

        for (k, meta) in &after_reg {
            if before_reg.contains_key(k) {
                continue;
            }
            if disc_meta.display_name.is_none() && meta.display_name.is_some() {
                disc_meta = meta.clone();
            }
            if let Some(ref icon_win) = meta.display_icon
                && let Some(p) = resolve_win_path_in_prefix(&staging_dir, icon_win)
                && p.is_file()
                && p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
                && !is_installer_or_helper_exe(&p)
            {
                discovered_opt = Some((p, "registry"));
                disc_meta = meta.clone();
                break;
            }
            if let Some(ref loc_win) = meta.install_location
                && let Some(dir) = resolve_win_path_in_prefix(&staging_dir, loc_win)
                && dir.is_dir()
            {
                let candidate = after_exes
                    .difference(&before_exes)
                    .find(|p| p.starts_with(&dir));
                if let Some(p) = candidate {
                    discovered_opt = Some((p.clone(), "registry-location"));
                    disc_meta = meta.clone();
                    break;
                }
            }
        }

        if discovered_opt.is_none() {
            for (lnk, target) in &after_links {
                if !before_links.contains_key(lnk) {
                    discovered_opt = Some((target.clone(), "shortcut"));
                    break;
                }
            }
        }

        if discovered_opt.is_none() {
            let new_exes: Vec<PathBuf> = after_exes.difference(&before_exes).cloned().collect();
            if let Some(p) = new_exes.into_iter().next() {
                discovered_opt = Some((p, "program-files"));
            }
        }

        let Some((staged_exe, source)) = discovered_opt else {
            emit_setup_event(
                &events_path,
                &serde_json::json!({
                    "event": "dependency_failed",
                    "kind": app_id.as_str(),
                    "version": "discovery",
                    "reason": "no installed executable discovered via registry, shortcuts, or Program Files",
                }),
            );
            cleanup_staging(&staging_dir);
            return Err(BridgeError::LaunchFailed {
                app_id,
                message:
                    "no installed executable discovered via registry, shortcuts, or Program Files"
                        .to_owned(),
                stderr: None,
            });
        };

        let rel_exe = staged_exe
            .strip_prefix(&staging_dir)
            .map_err(|_| BridgeError::Internal {
                message: "discovered executable escaped staging prefix".to_owned(),
            })?
            .to_path_buf();
        if reinstall && existing.is_some() {
            let _ = service.remove(&app_id, &RemoveOptions { purge_data: true });
        }
        if prefix_dir.exists() {
            cleanup_staging(&staging_dir);
            return Err(BridgeError::Internal {
                message: format!(
                    "target prefix {} already exists; pass --reinstall to replace it",
                    prefix_dir.display()
                ),
            });
        }
        std::fs::rename(&staging_dir, &prefix_dir).map_err(|e| {
            cleanup_staging(&staging_dir);
            BridgeError::io("committing staged prefix", e)
        })?;

        // Preserve original installed environment: register in place without copying Program Files.
        let final_exe = prefix_dir.join(&rel_exe);
        let req = ImportRequest {
            source_path: final_exe.clone(),
            executable_rel: None,
            id: Some(app_id.clone()),
            name: disc_meta.display_name.clone(),
            version: disc_meta.display_version.clone(),
            runtime_id: Some(runtime_id),
            copy_to_managed: false,
            prepare_env: false,
        };
        let mut record = service.import(req)?;
        service.mark_runtime_env_ready(&record.id, &prefix_dir)?;
        record.runtime_env_path = Some(prefix_dir.clone());
        record.state = rill_bridge_api::AppState::Ready;

        let elapsed_ms = inst_start.elapsed().as_millis() as u64;
        emit_setup_event(
            &events_path,
            &serde_json::json!({
                "event": "clone_completed",
                "target": app_id.as_str(),
                "strategy": storage_strategy,
                "files_cloned": 1,
                "reflinked_files": 0,
                "copied_files": 1,
                "duration_ms": elapsed_ms,
            }),
        );
        break (final_exe, source, disc_meta, record, elapsed_ms);
    };

    let (desktop_path, icon_path) = write_desktop_entry_and_icon(
        &record.id,
        &record.name,
        &record.executable_path,
        &data_home,
    );
    let _ = std::fs::remove_file(&cancel_path);
    let _ = std::fs::remove_file(&retry_path);

    if let Some(mut ui) = ui_child.take() {
        let _ = ui.try_wait();
    }

    if cli.json {
        print_json(&serde_json::json!({
            "app_id": record.id.as_str(),
            "name": record.name,
            "version": record.version,
            "executable": record.executable_path,
            "discovered_exe": discovered,
            "discovery_source": discovery_source,
            "publisher": disc_meta.publisher,
            "desktop_entry": desktop_path,
            "icon_path": icon_path,
            "installer_type": if is_msi { "msi" } else { "exe" },
            "events_file": events_path,
            "install_ms": inst_elapsed_ms,
        }))?;
    } else {
        println!(
            "Installed '{}' ({}{})",
            record.id,
            record.name,
            record
                .version
                .as_deref()
                .map(|v| format!(" v{v}"))
                .unwrap_or_default()
        );
        println!(
            "  discovered: {} ({discovery_source})",
            discovered.display()
        );
        println!("  registered: {}", record.executable_path.display());
        if let Some(ref d) = desktop_path {
            println!("  desktop:    {}", d.display());
        }
        if let Some(ref i) = icon_path {
            println!("  icon:       {}", i.display());
        }
        println!("  events:     {}", events_path.display());
    }
    Ok(ExitCode::SUCCESS)
}

fn build_service(cli: &Cli) -> BridgeResult<BridgeService> {
    let mut config = match &cli.data_dir {
        Some(dir) => BridgeConfig::from_data_dir(dir),
        None => BridgeConfig::from_xdg()?,
    };
    if let Some(runner) = &cli.wine_runner {
        config = config.with_wine_runner(runner);
    }
    BridgeService::open(config)
}

fn print_json<T: Serialize>(value: &T) -> BridgeResult<()> {
    let text = serde_json::to_string_pretty(value).map_err(|e| BridgeError::Internal {
        message: format!("failed to serialize JSON output: {e}"),
    })?;
    println!("{text}");
    Ok(())
}

fn main() -> ExitCode {
    init_logging();
    let cli = Cli::parse();
    let json = cli.json;

    match run(cli) {
        Ok(code) => code,
        Err(err) => {
            if json {
                let envelope = ErrorEnvelope {
                    error: ErrorBody {
                        code: err.code(),
                        message: err.to_string(),
                        hint: err.hint(),
                    },
                };
                if let Ok(text) = serde_json::to_string_pretty(&envelope) {
                    println!("{text}");
                }
            } else {
                eprintln!("error: {err}");
                if let Some(hint) = err.hint() {
                    eprintln!("hint: {hint}");
                }
            }
            ExitCode::FAILURE
        }
    }
}

fn run(cli: Cli) -> BridgeResult<ExitCode> {
    let service = build_service(&cli)?;

    match &cli.command {
        Commands::Doctor => {
            let report = service.doctor();
            if cli.json {
                print_json(&report)?;
            } else {
                println!(
                    "Rill Bridge Doctor: {}",
                    if report.healthy {
                        "HEALTHY"
                    } else {
                        "ISSUES FOUND"
                    }
                );
                println!("  data_dir:     {}", report.directories.data_dir.display());
                println!(
                    "  registry_db:  {}",
                    report.directories.registry_db.display()
                );
                println!("  apps_dir:     {}", report.directories.apps_dir.display());
                println!(
                    "  runtimes_dir: {}",
                    report.directories.runtimes_dir.display()
                );
                println!();
                println!(
                    "[{}] {}: {}",
                    status_label(report.registry_check.status),
                    report.registry_check.name,
                    report.registry_check.message
                );
                for rt in &report.runtimes {
                    println!();
                    println!(
                        "Runtime '{}' ({}):",
                        rt.runtime_id,
                        if rt.healthy { "healthy" } else { "unhealthy" }
                    );
                    for check in &rt.checks {
                        println!(
                            "  [{}] {}: {}",
                            status_label(check.status),
                            check.name,
                            check.message
                        );
                        if let Some(rem) = &check.remediation {
                            println!("         remediation: {rem}");
                        }
                    }
                }
            }
            Ok(if report.healthy {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            })
        }

        Commands::Runtimes { capabilities } => {
            let runtimes = service.runtimes();
            if cli.json {
                if *capabilities {
                    let mut enriched = Vec::with_capacity(runtimes.len());
                    for rt in runtimes {
                        let caps = service.runtime_capabilities(&rt.runtime_id)?;
                        enriched.push(serde_json::json!({
                            "availability": rt,
                            "capabilities": caps,
                        }));
                    }
                    print_json(&enriched)?;
                } else {
                    print_json(&runtimes)?;
                }
            } else if runtimes.is_empty() {
                println!("No runtime adapters registered.");
            } else {
                for rt in runtimes {
                    let status = if rt.available {
                        "available"
                    } else {
                        "unavailable"
                    };
                    let ver = rt.version.as_deref().unwrap_or("-");
                    println!(
                        "{}  [{}]  {}  ({})",
                        rt.runtime_id, status, rt.display_name, ver
                    );
                    if let Some(reason) = &rt.reason {
                        println!("  reason: {reason}");
                    }
                    if *capabilities {
                        let caps = service.runtime_capabilities(&rt.runtime_id)?;
                        let arches: Vec<_> = caps
                            .supported_architectures
                            .iter()
                            .map(|a| a.as_str())
                            .collect();
                        println!("  architectures: {}", arches.join(", "));
                        for note in caps.notes {
                            println!("  note: {note}");
                        }
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Install {
            installer,
            id,
            installer_args,
            reinstall,
            disable_mono_gecko,
            no_ui,
            setup_ui_bin,
        } => run_install_command(
            &cli,
            installer.clone(),
            id.clone(),
            installer_args.clone(),
            *reinstall,
            *disable_mono_gecko,
            *no_ui,
            setup_ui_bin.clone(),
        ),

        Commands::Inspect { path } => {
            let report = service.inspect(path)?;
            if cli.json {
                print_json(&report)?;
            } else {
                println!("Path:         {}", report.path.display());
                println!("Kind:         {}", report.kind);
                println!("Architecture: {}", report.architecture);
                println!("Size:         {} bytes", report.file_size);
                println!("64-bit:       {}", report.is_64bit);
                println!("DLL:          {}", report.is_dll);
                if let Some(sub) = &report.subsystem {
                    println!("Subsystem:    {sub}");
                }
                if let Some(rt) = &report.suggested_runtime {
                    println!("Runtime:      {rt}");
                }
                if let Some(id) = &report.suggested_id {
                    println!("Suggested ID: {id}");
                }
                for (k, v) in &report.details {
                    println!("  {k}: {v}");
                }
                for warn in &report.warnings {
                    println!("warning: {warn}");
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Import {
            path,
            exe,
            id,
            name,
            app_version,
            runtime,
            no_copy,
            skip_env,
        } => {
            let app_id = AppId::parse(id)?;
            let runtime_id = runtime.as_deref().map(RuntimeId::parse).transpose()?;
            let req = ImportRequest {
                source_path: path.clone(),
                executable_rel: exe.clone(),
                id: Some(app_id),
                name: name.clone(),
                version: app_version.clone(),
                runtime_id,
                copy_to_managed: !no_copy,
                prepare_env: !skip_env,
            };
            let record = service.import(req)?;
            if cli.json {
                print_json(&record)?;
            } else {
                println!("Imported '{}' ({})", record.id, record.name);
                println!("  runtime:      {}", record.runtime_id);
                println!("  architecture: {}", record.architecture);
                println!("  state:        {}", record.state);
                println!("  executable:   {}", record.executable_path.display());
                if let Some(env) = &record.runtime_env_path {
                    println!("  environment:  {}", env.display());
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::List => {
            let apps = service.list()?;
            if cli.json {
                print_json(&apps)?;
            } else if apps.is_empty() {
                println!("No applications registered.");
            } else {
                println!(
                    "{:<20} {:<10} {:<8} {:<12} NAME",
                    "ID", "RUNTIME", "ARCH", "STATE"
                );
                for app in apps {
                    println!(
                        "{:<20} {:<10} {:<8} {:<12} {}",
                        app.id, app.runtime_id, app.architecture, app.state, app.name
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Info { id } => {
            let app_id = AppId::parse(id)?;
            let app = service.info(&app_id)?;
            if cli.json {
                print_json(&app)?;
            } else {
                println!("ID:             {}", app.id);
                println!("Name:           {}", app.name);
                println!("Version:        {}", app.version.as_deref().unwrap_or("-"));
                println!("Runtime:        {}", app.runtime_id);
                println!(
                    "Runtime Ver:    {}",
                    app.runtime_version.as_deref().unwrap_or("-")
                );
                println!("Architecture:   {}", app.architecture);
                println!("State:          {}", app.state);
                println!("Executable:     {}", app.executable_path.display());
                if let Some(orig) = &app.original_path {
                    println!("Original Path:  {}", orig.display());
                }
                println!("Managed Dir:    {}", app.managed_dir.display());
                if let Some(env) = &app.runtime_env_path {
                    println!("Environment:    {}", env.display());
                }
                println!("Created At:     {}", app.created_at.to_rfc3339());
                println!("Updated At:     {}", app.updated_at.to_rfc3339());
                if let Some(last) = &app.last_launched_at {
                    println!("Last Launched:  {}", last.to_rfc3339());
                }
                if !app.metadata.is_empty() {
                    println!("Metadata:");
                    for (k, v) in &app.metadata {
                        println!("  {k}: {v}");
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Launch {
            id,
            manifest,
            plugin_dir,
            allow_runners,
            session_id,
            disable_mono_gecko,
            no_scope,
            no_sandbox,
            args,
        } => {
            // Thin-client path: when --manifest/--plugin-dir are omitted, delegate to rill-bridged
            // using discovered plugin manifests and persisted runner/permission approvals.
            let (Some(manifest), Some(plugin_dir)) = (manifest.as_ref(), plugin_dir.as_ref())
            else {
                let sock = if *no_scope || *no_sandbox {
                    resolve_admin_socket(cli.socket.as_deref())
                } else {
                    resolve_daemon_socket(cli.socket.as_deref())
                };
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| BridgeError::Internal {
                        message: format!("failed to start Tokio runtime: {e}"),
                    })?;
                let json = rt.block_on(async {
                    let ch = connect_daemon_socket(&sock).await?;
                    let mut client =
                        rill_bridge_proto::host_v1::bridge_host_client::BridgeHostClient::new(ch);
                    let resp = client
                        .launch(rill_bridge_proto::host_v1::LaunchAppRequest {
                            id: id.clone(),
                            session_id: session_id.clone().unwrap_or_default(),
                            args: args.clone(),
                            env: Default::default(),
                            disable_mono_gecko: *disable_mono_gecko,
                            no_scope: *no_scope,
                            no_sandbox: *no_sandbox,
                        })
                        .await
                        .map_err(|s| BridgeError::RuntimeUnavailable {
                            id: RuntimeId::wine(),
                            reason: format!("daemon launch RPC failed: {s}"),
                        })?
                        .into_inner();
                    Ok::<String, BridgeError>(resp.json)
                })?;
                println!("{json}");
                return Ok(ExitCode::SUCCESS);
            };

            let app_id = AppId::parse(id)?;
            let app = service.info(&app_id)?;
            let sid = session_id.clone().unwrap_or_else(|| {
                let ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_millis())
                    .unwrap_or(0);
                format!("{app_id}-{ts}")
            });
            let mut extra_env = std::collections::BTreeMap::new();
            if *disable_mono_gecko {
                extra_env.insert("WINEDLLOVERRIDES".to_owned(), "mscoree,mshtml=".to_owned());
            }
            let sandbox_mode = if *no_sandbox {
                rill_bridge_plugin_host::SandboxMode::Disabled
            } else {
                rill_bridge_plugin_host::SandboxMode::Required
            };
            let policy = rill_bridge_plugin_host::BackoffPolicy {
                sandbox_mode,
                ..Default::default()
            };
            let approved_runners: std::collections::BTreeSet<PathBuf> =
                allow_runners.iter().cloned().collect();
            let managed_app_dir = (app.managed_dir.is_dir()
                && app.executable_path.starts_with(&app.managed_dir))
            .then_some(app.managed_dir.as_path());
            let supervisor = service.plugin_supervisor(policy)?;
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| BridgeError::Internal {
                    message: format!("failed to start Tokio runtime: {e}"),
                })?;
            let session = rt.block_on(async {
                let res = service
                    .launch_via_plugin(
                        &supervisor,
                        manifest,
                        plugin_dir,
                        &sid,
                        &app_id,
                        &app.executable_path,
                        managed_app_dir,
                        args,
                        extra_env,
                        approved_runners,
                        !*no_scope,
                        sandbox_mode,
                    )
                    .await;
                supervisor.shutdown_all().await;
                res
            })?;
            if cli.json {
                print_json(&session)?;
            } else {
                println!(
                    "Launched '{}' via plugin '{}' (session={}, pid={:?}, unit={})",
                    session.app_id,
                    session.runtime_id,
                    session.session_id,
                    session.pid,
                    session.unit_name
                );
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Stop { session_id, force } => {
            let stopped = service.stop_session(session_id, *force)?;
            if cli.json {
                print_json(&serde_json::json!({
                    "session_id": session_id,
                    "stopped": stopped,
                }))?;
            } else if stopped {
                println!("Stopped session '{session_id}'.");
            } else {
                println!("Session '{session_id}' was already stopped or failed identity check.");
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Remove { id, purge_data } => {
            let app_id = AppId::parse(id)?;
            let result = service.remove(
                &app_id,
                &RemoveOptions {
                    purge_data: *purge_data,
                },
            )?;
            if cli.json {
                print_json(&result)?;
            } else {
                println!("Unregistered '{}'", result.app_id);
                if result.removed_paths.is_empty() {
                    println!("  managed data: retained (use --purge-data to delete)");
                } else {
                    for path in &result.removed_paths {
                        println!("  removed: {}", path.display());
                    }
                }
                for warn in &result.warnings {
                    println!("warning: {warn}");
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Plugin { action } => match action {
            PluginCommands::Inspect { manifest } => {
                let parsed = rill_bridge_api::PluginManifest::from_file(manifest)?;
                if cli.json {
                    print_json(&parsed)?;
                } else {
                    println!("Plugin:     {} v{}", parsed.id, parsed.version);
                    println!("Entrypoint: {}", parsed.entrypoint.display());
                    println!(
                        "Protocol:   [{}, {}]",
                        parsed.protocol.min, parsed.protocol.max
                    );
                    println!(
                        "Caps:       {}",
                        parsed
                            .capabilities
                            .iter()
                            .map(|c| c.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    );
                    println!(
                        "Perms:      {}",
                        parsed
                            .permissions
                            .iter()
                            .map(|p| p.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    );
                }
                Ok(ExitCode::SUCCESS)
            }
            PluginCommands::Approve {
                manifest,
                plugin_dir,
                allow_runners,
            } => {
                let runners: std::collections::BTreeSet<PathBuf> =
                    allow_runners.iter().cloned().collect();
                let approval =
                    service.approve_plugin_with_runners(manifest, plugin_dir, runners)?;
                if cli.json {
                    print_json(&serde_json::json!({
                        "plugin_id": approval.plugin_id,
                        "plugin_version": approval.plugin_version,
                        "approved_sha256": approval.approved_sha256,
                        "approved_permissions": approval.approved_permissions,
                        "approved_runners": approval.approved_runners,
                        "approved_at": approval.approved_at,
                    }))?;
                } else {
                    println!(
                        "Approved plugin '{}' v{} (sha256: {})",
                        approval.plugin_id,
                        approval.plugin_version,
                        approval.approved_sha256.as_deref().unwrap_or("-")
                    );
                }
                Ok(ExitCode::SUCCESS)
            }
            PluginCommands::Launch {
                manifest,
                plugin_dir,
                app_id,
                session_id,
                executable,
                args,
                allow_runners,
                no_scope,
                no_sandbox,
            } => {
                let app_id = AppId::parse(app_id)?;
                let sandbox_mode = if *no_sandbox {
                    rill_bridge_plugin_host::SandboxMode::Disabled
                } else {
                    rill_bridge_plugin_host::SandboxMode::Required
                };
                let policy = rill_bridge_plugin_host::BackoffPolicy {
                    sandbox_mode,
                    ..Default::default()
                };
                let approved_runners: std::collections::BTreeSet<PathBuf> =
                    allow_runners.iter().cloned().collect();
                let supervisor = service.plugin_supervisor(policy)?;
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| BridgeError::Internal {
                        message: format!("failed to start Tokio runtime: {e}"),
                    })?;
                let session = rt.block_on(async {
                    let res = service
                        .launch_via_plugin(
                            &supervisor,
                            manifest,
                            plugin_dir,
                            session_id,
                            &app_id,
                            executable,
                            None,
                            args,
                            Default::default(),
                            approved_runners,
                            !*no_scope,
                            sandbox_mode,
                        )
                        .await;
                    supervisor.shutdown_all().await;
                    res
                })?;
                if cli.json {
                    print_json(&session)?;
                } else {
                    println!(
                        "Launched '{}' via plugin '{}' (session={}, pid={:?}, unit={})",
                        session.app_id,
                        session.runtime_id,
                        session.session_id,
                        session.pid,
                        session.unit_name
                    );
                }
                Ok(ExitCode::SUCCESS)
            }
            PluginCommands::Reattach {
                manifest,
                plugin_dir,
                no_sandbox,
            } => {
                let parsed = rill_bridge_api::PluginManifest::from_file(manifest)?;
                let runtime_id = parsed.id.clone();
                let sandbox_mode = if *no_sandbox {
                    rill_bridge_plugin_host::SandboxMode::Disabled
                } else {
                    rill_bridge_plugin_host::SandboxMode::Required
                };
                let policy = rill_bridge_plugin_host::BackoffPolicy {
                    sandbox_mode,
                    ..Default::default()
                };
                let supervisor = service.plugin_supervisor(policy)?;
                supervisor.register_manifest(parsed, plugin_dir)?;
                let approval = service.plugin_approval(&runtime_id)?;
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| BridgeError::Internal {
                        message: format!("failed to start Tokio runtime: {e}"),
                    })?;
                let outcomes = rt.block_on(async {
                    let res = match supervisor
                        .ensure_started(&runtime_id, approval.as_ref())
                        .await
                    {
                        Ok(socket) => service.reattach_plugin_sessions(&socket, &runtime_id).await,
                        Err(e) => Err(e),
                    };
                    supervisor.shutdown_all().await;
                    res
                })?;
                if cli.json {
                    let items: Vec<_> = outcomes
                        .iter()
                        .map(|o| {
                            serde_json::json!({
                                "session_id": o.session_id,
                                "attached": o.attached,
                                "message": o.message,
                            })
                        })
                        .collect();
                    print_json(&items)?;
                } else if outcomes.is_empty() {
                    println!("No active sessions to reattach for '{runtime_id}'.");
                } else {
                    for o in outcomes {
                        println!("{}  attached={}  {}", o.session_id, o.attached, o.message);
                    }
                }
                Ok(ExitCode::SUCCESS)
            }
        },

        Commands::Sessions { runtime } => {
            let sessions = match runtime {
                Some(rt) => {
                    let rt_id = RuntimeId::parse(rt)?;
                    service.active_sessions(&rt_id)?
                }
                None => service.all_active_sessions()?,
            };
            if cli.json {
                print_json(&sessions)?;
            } else if sessions.is_empty() {
                println!("No active sessions.");
            } else {
                for s in sessions {
                    println!(
                        "{}  runtime={}  app={}  pid={:?}  state={:?}  unit={}",
                        s.session_id, s.runtime_id, s.app_id, s.pid, s.state, s.unit_name
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Appfs { action } => {
            let service = build_service(&cli)?;
            match action {
                AppfsCommands::Grant {
                    id,
                    folder,
                    ro: _,
                    rw,
                } => {
                    let app_id = AppId::parse(id)?;
                    let root =
                        rill_appfs::LogicalRoot::parse_user_root(folder).ok_or_else(|| {
                            BridgeError::InvalidAppId {
                            value: folder.clone(),
                            reason:
                                "expected documents, downloads, desktop, pictures, videos, or music"
                                    .to_owned(),
                        }
                        })?;
                    let read_only = !rw;
                    service.set_appfs_folder_grant(&app_id, root, read_only, "cli")?;
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::json!({
                                "app_id": app_id.as_str(),
                                "logical_root": root.uri(),
                                "read_only": read_only,
                                "status": "granted",
                            })
                        );
                    } else {
                        println!(
                            "Granted {} ({}) to '{}'",
                            root.uri(),
                            if read_only { "read-only" } else { "read-write" },
                            app_id
                        );
                    }
                }
                AppfsCommands::Revoke { id, folder } => {
                    let app_id = AppId::parse(id)?;
                    let root =
                        rill_appfs::LogicalRoot::parse_user_root(folder).ok_or_else(|| {
                            BridgeError::InvalidAppId {
                            value: folder.clone(),
                            reason:
                                "expected documents, downloads, desktop, pictures, videos, or music"
                                    .to_owned(),
                        }
                        })?;
                    let count = service.revoke_appfs_folder_grant(&app_id, root)?;
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::json!({
                                "app_id": app_id.as_str(),
                                "logical_root": root.uri(),
                                "revoked": count,
                            })
                        );
                    } else {
                        println!(
                            "Revoked {} from '{}' ({count} grant(s))",
                            root.uri(),
                            app_id
                        );
                    }
                }
                AppfsCommands::List { id } => {
                    let app_id = AppId::parse(id)?;
                    let grants = service.list_appfs_folder_grants(&app_id)?;
                    if cli.json {
                        let items: Vec<_> = grants
                            .into_iter()
                            .map(|(root, read_only, by, at)| {
                                serde_json::json!({
                                    "logical_root": root,
                                    "read_only": read_only,
                                    "granted_by": by,
                                    "granted_at": at,
                                })
                            })
                            .collect();
                        println!(
                            "{}",
                            serde_json::json!({ "app_id": app_id.as_str(), "grants": items })
                        );
                    } else if grants.is_empty() {
                        println!("No active AppFS folder grants for '{app_id}'.");
                    } else {
                        for (root, read_only, by, at) in grants {
                            println!(
                                "{root}  {}  (by {by} at {at})",
                                if read_only { "ro" } else { "rw" }
                            );
                        }
                    }
                }
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Permissions { action } => {
            let is_privileged = matches!(
                action,
                PermissionCommands::Grant { .. }
                    | PermissionCommands::Revoke { .. }
                    | PermissionCommands::Unsandboxed { .. }
                    | PermissionCommands::Resolve { .. }
                    | PermissionCommands::RevokeGrant { .. }
            );
            let sock = if is_privileged {
                resolve_admin_socket(cli.socket.as_deref())
            } else {
                resolve_daemon_socket(cli.socket.as_deref())
            };
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| BridgeError::Internal {
                    message: format!("failed to start Tokio runtime: {e}"),
                })?;
            let (json_out, human_out) = rt.block_on(async {
                let ch = connect_daemon_socket(&sock).await?;
                let mut client =
                    rill_bridge_proto::host_v1::bridge_host_client::BridgeHostClient::new(ch);
                match action {
                    PermissionCommands::Get { id } => {
                        let resp = client
                            .get_app_policy(rill_bridge_proto::host_v1::AppPolicyRequest {
                                id: id.clone(),
                            })
                            .await
                            .map_err(|s| BridgeError::Internal {
                                message: format!("GetAppPolicy RPC failed: {s}"),
                            })?
                            .into_inner();
                        let mut lines = vec![format!("Application: {}", resp.app_id)];
                        if resp.permissions.is_empty() {
                            lines.push("Permissions: (none — deny by default)".to_owned());
                        } else {
                            lines.push(format!("Permissions: {}", resp.permissions.join(", ")));
                        }
                        lines.push(format!(
                            "Allow unsandboxed: {}",
                            if resp.allow_unsandboxed { "yes" } else { "no" }
                        ));
                        if !resp.updated_at.is_empty() {
                            lines.push(format!("Updated: {}", resp.updated_at));
                        }
                        Ok::<_, BridgeError>((resp.json, lines.join("\n")))
                    }
                    PermissionCommands::Grant { id, permissions } => {
                        for p in permissions {
                            p.parse::<rill_bridge_api::PluginPermission>()
                                .map_err(|msg| BridgeError::Internal { message: msg })?;
                        }
                        let resp = client
                            .update_app_policy(rill_bridge_proto::host_v1::UpdateAppPolicyRequest {
                                id: id.clone(),
                                grant_permissions: permissions.clone(),
                                revoke_permissions: Vec::new(),
                                allow_unsandboxed: None,
                            })
                            .await
                            .map_err(|s| BridgeError::Internal {
                                message: format!("UpdateAppPolicy RPC failed: {s}"),
                            })?
                            .into_inner();
                        let human = format!(
                            "Application: {}\nPermissions: {}\nAllow unsandboxed: {}",
                            resp.app_id,
                            if resp.permissions.is_empty() {
                                "(none — deny by default)".to_owned()
                            } else {
                                resp.permissions.join(", ")
                            },
                            if resp.allow_unsandboxed { "yes" } else { "no" }
                        );
                        Ok((resp.json, human))
                    }
                    PermissionCommands::Revoke { id, permissions } => {
                        for p in permissions {
                            p.parse::<rill_bridge_api::PluginPermission>()
                                .map_err(|msg| BridgeError::Internal { message: msg })?;
                        }
                        let resp = client
                            .update_app_policy(rill_bridge_proto::host_v1::UpdateAppPolicyRequest {
                                id: id.clone(),
                                grant_permissions: Vec::new(),
                                revoke_permissions: permissions.clone(),
                                allow_unsandboxed: None,
                            })
                            .await
                            .map_err(|s| BridgeError::Internal {
                                message: format!("UpdateAppPolicy RPC failed: {s}"),
                            })?
                            .into_inner();
                        let human = format!(
                            "Application: {}\nPermissions: {}\nAllow unsandboxed: {}",
                            resp.app_id,
                            if resp.permissions.is_empty() {
                                "(none — deny by default)".to_owned()
                            } else {
                                resp.permissions.join(", ")
                            },
                            if resp.allow_unsandboxed { "yes" } else { "no" }
                        );
                        Ok((resp.json, human))
                    }
                    PermissionCommands::Unsandboxed { id, allow, revoke } => {
                        if !*allow && !*revoke {
                            return Err(BridgeError::Internal {
                                message: "specify either --allow or --revoke".to_owned(),
                            });
                        }
                        let resp = client
                            .update_app_policy(rill_bridge_proto::host_v1::UpdateAppPolicyRequest {
                                id: id.clone(),
                                grant_permissions: Vec::new(),
                                revoke_permissions: Vec::new(),
                                allow_unsandboxed: Some(*allow),
                            })
                            .await
                            .map_err(|s| BridgeError::Internal {
                                message: format!("UpdateAppPolicy RPC failed: {s}"),
                            })?
                            .into_inner();
                        let human = format!(
                            "Application: {}\nAllow unsandboxed: {}",
                            resp.app_id,
                            if resp.allow_unsandboxed { "yes" } else { "no" }
                        );
                        Ok((resp.json, human))
                    }
                    PermissionCommands::Request {
                        id,
                        permission,
                        resource,
                        reason,
                    } => {
                        let resp = client
                            .request_permission(
                                rill_bridge_proto::host_v1::PermissionRequestInput {
                                    app_id: id.clone(),
                                    permission: permission.clone(),
                                    resource_scope: resource.clone().unwrap_or_default(),
                                    reason: reason.clone(),
                                },
                            )
                            .await
                            .map_err(|s| BridgeError::Internal {
                                message: format!("RequestPermission RPC failed: {s}"),
                            })?
                            .into_inner();
                        let human = format!(
                            "Submitted request {} (app={}, permission={}, status={})",
                            resp.request_id, resp.app_id, resp.permission, resp.status
                        );
                        Ok((resp.json, human))
                    }
                    PermissionCommands::Requests { app, pending_only } => {
                        let resp = client
                            .list_permission_requests(
                                rill_bridge_proto::host_v1::ListPermissionRequestsRequest {
                                    app_id: app.clone().unwrap_or_default(),
                                    pending_only: *pending_only,
                                },
                            )
                            .await
                            .map_err(|s| BridgeError::Internal {
                                message: format!("ListPermissionRequests RPC failed: {s}"),
                            })?
                            .into_inner();
                        let human = if resp.requests.is_empty() {
                            "No permission requests.".to_owned()
                        } else {
                            resp.requests
                                .iter()
                                .map(|r| {
                                    format!(
                                        "{}  app={}  perm={}  status={}  scope={}",
                                        r.request_id,
                                        r.app_id,
                                        r.permission,
                                        r.status,
                                        if r.resource_scope.is_empty() {
                                            "*"
                                        } else {
                                            &r.resource_scope
                                        }
                                    )
                                })
                                .collect::<Vec<_>>()
                                .join("\n")
                        };
                        Ok((resp.json, human))
                    }
                    PermissionCommands::Grants { id } => {
                        let resp = client
                            .list_permission_grants(
                                rill_bridge_proto::host_v1::ListPermissionGrantsRequest {
                                    app_id: id.clone(),
                                },
                            )
                            .await
                            .map_err(|s| BridgeError::Internal {
                                message: format!("ListPermissionGrants RPC failed: {s}"),
                            })?
                            .into_inner();
                        let human = if resp.grants.is_empty() {
                            "No permission grants.".to_owned()
                        } else {
                            resp.grants
                                .iter()
                                .map(|g| {
                                    format!(
                                        "{}  perm={}  kind={}  active={}  scope={}  by={}",
                                        g.grant_id,
                                        g.permission,
                                        g.grant_kind,
                                        g.active,
                                        if g.resource_scope.is_empty() {
                                            "*"
                                        } else {
                                            &g.resource_scope
                                        },
                                        g.granted_by
                                    )
                                })
                                .collect::<Vec<_>>()
                                .join("\n")
                        };
                        Ok((resp.json, human))
                    }
                    PermissionCommands::Resolve {
                        request_id,
                        decision,
                        ttl_secs,
                        by,
                    } => {
                        let decision_enum = match decision.trim() {
                            "deny" => rill_bridge_proto::host_v1::PermissionDecision::Deny,
                            "temporary" => {
                                rill_bridge_proto::host_v1::PermissionDecision::Temporary
                            }
                            "persistent" => {
                                rill_bridge_proto::host_v1::PermissionDecision::Persistent
                            }
                            other => {
                                return Err(BridgeError::Internal {
                                    message: format!(
                                        "invalid decision '{other}' (expected: deny, temporary, persistent)"
                                    ),
                                });
                            }
                        };
                        let resp = client
                            .resolve_permission_request(
                                rill_bridge_proto::host_v1::ResolvePermissionRequestInput {
                                    request_id: request_id.clone(),
                                    decision: decision_enum as i32,
                                    ttl_seconds: *ttl_secs,
                                    resolved_by: by.clone(),
                                },
                            )
                            .await
                            .map_err(|s| BridgeError::Internal {
                                message: format!("ResolvePermissionRequest RPC failed: {s}"),
                            })?
                            .into_inner();
                        let mut human = format!(
                            "Resolved {} as {}",
                            request_id,
                            resp.request
                                .as_ref()
                                .map(|r| r.status.as_str())
                                .unwrap_or("unknown")
                        );
                        if resp.restart_required {
                            human.push_str(&format!(
                                "\nNote: restart required for running session(s): {}",
                                resp.affected_sessions.join(", ")
                            ));
                        }
                        Ok((resp.json, human))
                    }
                    PermissionCommands::RevokeGrant {
                        id,
                        permission,
                        resource,
                    } => {
                        let resp = client
                            .revoke_permission(
                                rill_bridge_proto::host_v1::RevokePermissionRequest {
                                    app_id: id.clone(),
                                    permission: permission.clone(),
                                    resource_scope: resource.clone().unwrap_or_default(),
                                },
                            )
                            .await
                            .map_err(|s| BridgeError::Internal {
                                message: format!("RevokePermission RPC failed: {s}"),
                            })?
                            .into_inner();
                        let human = format!(
                            "Revoked {} grant(s) (restart_required={})\n{}",
                            resp.revoked_count, resp.restart_required, resp.note
                        );
                        Ok((resp.json, human))
                    }
                }
            })?;
            if cli.json {
                println!("{json_out}");
            } else {
                println!("{human_out}");
            }
            Ok(ExitCode::SUCCESS)
        }

        Commands::Events => {
            let sock = resolve_daemon_socket(cli.socket.as_deref());
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| BridgeError::Internal {
                    message: format!("failed to start Tokio runtime: {e}"),
                })?;
            rt.block_on(async {
                use tokio_stream::StreamExt;
                let ch = connect_daemon_socket(&sock).await?;
                let mut client =
                    rill_bridge_proto::host_v1::bridge_host_client::BridgeHostClient::new(ch);
                let mut stream = client
                    .watch_events(rill_bridge_proto::host_v1::WatchEventsRequest {})
                    .await
                    .map_err(|s| BridgeError::Internal {
                        message: format!("WatchEvents RPC failed: {s}"),
                    })?
                    .into_inner();
                while let Some(item) = stream.next().await {
                    let ev = item.map_err(|s| BridgeError::Internal {
                        message: format!("event stream error: {s}"),
                    })?;
                    if cli.json {
                        println!(
                            "{}",
                            serde_json::json!({
                                "kind": ev.kind,
                                "app_id": ev.app_id,
                                "runtime_id": ev.runtime_id,
                                "session_id": ev.session_id,
                                "message": ev.message,
                                "timestamp": ev.timestamp,
                            })
                        );
                    } else {
                        println!(
                            "[{}] kind={} app={} runtime={} session={} {}",
                            ev.timestamp,
                            ev.kind,
                            ev.app_id,
                            ev.runtime_id,
                            ev.session_id,
                            ev.message
                        );
                    }
                }
                Ok::<(), BridgeError>(())
            })?;
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn resolve_daemon_socket(explicit: Option<&std::path::Path>) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR").filter(|v| !v.is_empty()) {
        return PathBuf::from(xdg).join("rill-bridge/bridge.sock");
    }
    PathBuf::from("/tmp/rill-bridge/bridge.sock")
}

fn resolve_admin_socket(explicit_bridge_socket: Option<&std::path::Path>) -> PathBuf {
    let bridge = resolve_daemon_socket(explicit_bridge_socket);
    match bridge.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join("admin.sock"),
        _ => PathBuf::from("admin.sock"),
    }
}

async fn connect_daemon_socket(
    socket_path: &std::path::Path,
) -> BridgeResult<tonic::transport::Channel> {
    let path = socket_path.to_path_buf();
    tonic::transport::Endpoint::try_from("http://[::]:50051")
        .map_err(|e| BridgeError::Internal {
            message: format!("failed to build daemon endpoint: {e}"),
        })?
        .connect_with_connector(tower::service_fn(move |_: tonic::transport::Uri| {
            let path = path.clone();
            async move {
                let stream = tokio::net::UnixStream::connect(path).await?;
                Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(stream))
            }
        }))
        .await
        .map_err(|e| BridgeError::Internal {
            message: format!(
                "failed to connect to rill-bridged at {}: {e}",
                socket_path.display()
            ),
        })
}

fn status_label(status: CheckStatus) -> &'static str {
    match status {
        CheckStatus::Pass => "PASS",
        CheckStatus::Warn => "WARN",
        CheckStatus::Fail => "FAIL",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestDir(PathBuf);
    impl TestDir {
        fn new(label: &str) -> Self {
            let p = std::env::temp_dir().join(format!(
                "rill-bridge-cli-test-{label}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            ));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn detects_msi_by_extension_and_ole2_magic() {
        let dir = TestDir::new("msi");
        let by_ext = dir.path().join("setup.MSI");
        std::fs::write(&by_ext, b"dummy").unwrap();
        assert!(is_msi_installer(&by_ext));

        let by_magic = dir.path().join("installer.bin");
        std::fs::write(&by_magic, [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]).unwrap();
        assert!(is_msi_installer(&by_magic));

        let not_msi = dir.path().join("app.exe");
        std::fs::write(&not_msi, b"MZ\x90\x00").unwrap();
        assert!(!is_msi_installer(&not_msi));
    }

    #[test]
    fn parses_wine_registry_uninstall_metadata() {
        let dir = TestDir::new("reg");
        let reg = r#"WINE REGISTRY Version 2

[Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Notepad++] 1700000000
"DisplayIcon"="C:\\Program Files\\Notepad++\\notepad++.exe,0"
"DisplayName"="Notepad++ (64-bit x64)"
"DisplayVersion"="8.9.9.1"
"InstallLocation"="C:\\Program Files\\Notepad++"
"Publisher"="Notepad++ Team"
"#;
        std::fs::write(dir.path().join("system.reg"), reg).unwrap();
        let entries = parse_registry_uninstall_entries(dir.path());
        let meta = entries.get("system.reg:Notepad++").expect("entry present");
        assert_eq!(meta.display_name.as_deref(), Some("Notepad++ (64-bit x64)"));
        assert_eq!(meta.display_version.as_deref(), Some("8.9.9.1"));
        assert_eq!(
            meta.display_icon.as_deref(),
            Some("C:\\Program Files\\Notepad++\\notepad++.exe,0")
        );
        assert_eq!(meta.publisher.as_deref(), Some("Notepad++ Team"));
    }

    #[test]
    fn resolves_windows_path_case_insensitively_in_prefix() {
        let dir = TestDir::new("winpath");
        let exe = dir.path().join("drive_c/Program Files/Demo/App.exe");
        std::fs::create_dir_all(exe.parent().unwrap()).unwrap();
        std::fs::write(&exe, b"MZ").unwrap();

        let got = resolve_win_path_in_prefix(dir.path(), "\"C:\\program files\\demo\\app.exe\",0");
        assert_eq!(got, Some(exe));
    }

    #[test]
    fn parses_lnk_local_base_path() {
        let mut buf = vec![0u8; 0x4C];
        buf[0..4].copy_from_slice(&0x4Cu32.to_le_bytes()); // HeaderSize
        buf[0x14..0x18].copy_from_slice(&0x02u32.to_le_bytes()); // HasLinkInfo only
        let target = b"C:\\Program Files\\Demo\\demo.exe\0";
        let link_info_size = 28 + target.len() as u32;
        buf.extend_from_slice(&link_info_size.to_le_bytes());
        buf.extend_from_slice(&28u32.to_le_bytes()); // LinkInfoHeaderSize
        buf.extend_from_slice(&0x01u32.to_le_bytes()); // VolumeIDAndLocalBasePath
        buf.extend_from_slice(&0u32.to_le_bytes()); // VolumeIDOffset
        buf.extend_from_slice(&28u32.to_le_bytes()); // LocalBasePathOffset
        buf.extend_from_slice(&0u32.to_le_bytes()); // CommonNetworkRelativeLinkOffset
        buf.extend_from_slice(&0u32.to_le_bytes()); // CommonPathSuffixOffset
        buf.extend_from_slice(target);
        assert_eq!(
            parse_lnk_target(&buf).as_deref(),
            Some("C:\\Program Files\\Demo\\demo.exe")
        );
    }

    #[test]
    fn writes_xdg_desktop_entry_without_hardcoded_paths() {
        let dir = TestDir::new("desktop");
        let fake_exe = dir.path().join("fake.exe");
        std::fs::write(&fake_exe, b"not-a-pe").unwrap();
        let app_id = AppId::parse("demo-app").unwrap();
        let (desktop, icon) =
            write_desktop_entry_and_icon(&app_id, "Demo App", &fake_exe, dir.path());
        assert!(icon.is_none());
        let dp = desktop.expect("desktop entry created");
        let text = std::fs::read_to_string(&dp).unwrap();
        assert!(text.contains("Type=Application"));
        assert!(text.contains("Name=Demo App"));
        assert!(text.contains("Exec=rill-bridge launch demo-app"));
        assert!(text.contains("X-Rill-App-Id=demo-app"));
        assert!(!text.contains("/home/"));
    }
}
