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

    /// End-to-end installer command: inspect, prepare env, run installer in bwrap, discover & register app
    Install {
        installer: PathBuf,
        #[arg(long)]
        id: Option<String>,
        /// Optional silent/extra arguments passed to the installer (e.g. --installer-arg /S)
        #[arg(long = "installer-arg")]
        installer_args: Vec<String>,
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
                {
                    let lower = p
                        .file_name()
                        .and_then(|n| n.to_str())
                        .unwrap_or("")
                        .to_ascii_lowercase();
                    if !lower.starts_with("unins")
                        && !lower.contains("uninstall")
                        && !lower.contains("updater")
                        && !lower.contains("setup")
                    {
                        out.insert(p);
                    }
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

fn run_install_command(
    cli: &Cli,
    installer: PathBuf,
    id: Option<String>,
    installer_args: Vec<String>,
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
    let report = service.inspect(&abs_installer)?;
    let app_id = match id {
        Some(raw) => AppId::parse(raw)?,
        None => AppId::parse(rill_bridge_api::derive_app_id_from_filename(&abs_installer))?,
    };
    let runtime_id = report
        .suggested_runtime
        .clone()
        .unwrap_or_else(|| RuntimeId::parse("wine").expect("valid runtime id"));
    let wine_bin = cli
        .wine_runner
        .clone()
        .unwrap_or_else(|| PathBuf::from("/usr/bin/wine"));
    let prefix_dir = service
        .paths()
        .runtime_root(&runtime_id)
        .join(app_id.as_str());
    let events_path = service
        .paths()
        .state_dir
        .join(format!("install-{}.jsonl", app_id.as_str()));
    let _ = std::fs::create_dir_all(service.paths().state_dir.as_path());
    let _ = std::fs::write(&events_path, "");

    // Spawn native rill-wine-setup UI helper when available and not suppressed.
    let mut ui_child = if !no_ui && std::env::var_os("WAYLAND_DISPLAY").is_some() {
        let candidate = setup_ui_bin.unwrap_or_else(|| PathBuf::from("rill-wine-setup"));
        std::process::Command::new(&candidate)
            .arg("--events-file")
            .arg(&events_path)
            .env("RILL_SETUP_APP_NAME", app_id.as_str())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .ok()
    } else {
        None
    };

    let cleanup_incomplete = |prefix: &Path| {
        let _ = std::fs::remove_dir_all(prefix);
    };

    let init_start = std::time::Instant::now();
    emit_setup_event(
        &events_path,
        &serde_json::json!({
            "event": "base_init_started",
            "base_key": format!("wine-sandbox-{}", app_id.as_str()),
        }),
    );

    if let Err(e) = std::fs::create_dir_all(&prefix_dir) {
        emit_setup_event(
            &events_path,
            &serde_json::json!({
                "event": "dependency_failed",
                "kind": "prefix",
                "version": "wine",
                "reason": e.to_string(),
            }),
        );
        return Err(BridgeError::io("creating install prefix", e));
    }

    let build_bwrap = |exe: &Path, extra_args: &[String]| -> std::process::Command {
        let mut cmd = std::process::Command::new("bwrap");
        cmd.args([
            "--die-with-parent",
            "--new-session",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--unshare-net",
            "--ro-bind",
            "/usr",
            "/usr",
            "--symlink",
            "usr/bin",
            "/bin",
            "--symlink",
            "usr/lib",
            "/lib",
            "--symlink",
            "usr/lib",
            "/lib64",
            "--ro-bind-try",
            "/etc",
            "/etc",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--bind",
        ])
        .arg(&prefix_dir)
        .arg(&prefix_dir)
        .arg("--ro-bind")
        .arg(&abs_installer)
        .arg(&abs_installer);
        if let Some(root) = rill_bridge_plugin_host::runtime_install_root(&wine_bin) {
            cmd.arg("--ro-bind").arg(&root).arg(&root);
        }
        cmd.args(["--ro-bind-try", "/tmp/.X11-unix", "/tmp/.X11-unix"]);
        cmd.arg("--")
            .arg(&wine_bin)
            .arg(exe)
            .args(extra_args)
            .env("WINEPREFIX", &prefix_dir)
            .env("WINEDEBUG", "-all")
            .env("WINEDLLOVERRIDES", "mscoree,mshtml=");
        cmd
    };

    let init_status = build_bwrap(Path::new("wineboot"), &["--init".to_owned()])
        .status()
        .map_err(|e| BridgeError::LaunchFailed {
            app_id: app_id.clone(),
            message: format!("failed to run sandboxed wineboot --init: {e}"),
            stderr: None,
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
        cleanup_incomplete(&prefix_dir);
        return Err(BridgeError::LaunchFailed {
            app_id,
            message: format!("wineboot --init exited with {init_status}"),
            stderr: None,
        });
    }
    emit_setup_event(
        &events_path,
        &serde_json::json!({
            "event": "base_init_completed",
            "base_key": format!("wine-sandbox-{}", app_id.as_str()),
            "duration_ms": init_start.elapsed().as_millis() as u64,
        }),
    );

    let before_exes = collect_program_files_exes(&prefix_dir);
    let inst_start = std::time::Instant::now();
    emit_setup_event(
        &events_path,
        &serde_json::json!({
            "event": "clone_started",
            "base_key": runtime_id.as_str(),
            "target": app_id.as_str(),
            "strategy": "kernel_overlay",
        }),
    );

    let inst_status = build_bwrap(&abs_installer, &installer_args)
        .status()
        .map_err(|e| BridgeError::LaunchFailed {
            app_id: app_id.clone(),
            message: format!("failed to launch sandboxed installer: {e}"),
            stderr: None,
        })?;
    if !inst_status.success() {
        emit_setup_event(
            &events_path,
            &serde_json::json!({
                "event": "dependency_failed",
                "kind": app_id.as_str(),
                "version": "installer",
                "reason": format!("installer exited with {inst_status}"),
            }),
        );
        cleanup_incomplete(&prefix_dir);
        return Err(BridgeError::LaunchFailed {
            app_id,
            message: format!("installer exited with {inst_status}"),
            stderr: None,
        });
    }

    let after_exes = collect_program_files_exes(&prefix_dir);
    let new_exes: Vec<PathBuf> = after_exes.difference(&before_exes).cloned().collect();
    let discovered = new_exes.first().ok_or_else(|| {
        emit_setup_event(
            &events_path,
            &serde_json::json!({
                "event": "dependency_failed",
                "kind": app_id.as_str(),
                "version": "discovery",
                "reason": "no newly installed .exe discovered under Program Files",
            }),
        );
        cleanup_incomplete(&prefix_dir);
        BridgeError::LaunchFailed {
            app_id: app_id.clone(),
            message: "no newly installed .exe discovered under Program Files".to_owned(),
            stderr: None,
        }
    })?;

    let install_dir = discovered.parent().unwrap_or(&prefix_dir);
    let exe_name = discovered
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_owned);
    let req = ImportRequest {
        source_path: install_dir.to_path_buf(),
        executable_rel: exe_name.map(PathBuf::from),
        id: Some(app_id.clone()),
        name: None,
        version: None,
        runtime_id: Some(runtime_id),
        copy_to_managed: true,
        prepare_env: false,
    };
    let record = service.import(req)?;
    emit_setup_event(
        &events_path,
        &serde_json::json!({
            "event": "clone_completed",
            "target": app_id.as_str(),
            "strategy": "kernel_overlay",
            "files_cloned": new_exes.len(),
            "reflinked_files": 0,
            "copied_files": new_exes.len(),
            "duration_ms": inst_start.elapsed().as_millis() as u64,
        }),
    );

    if let Some(mut ui) = ui_child.take() {
        let _ = ui.try_wait();
    }

    if cli.json {
        print_json(&serde_json::json!({
            "app_id": record.id.as_str(),
            "executable": record.executable_path,
            "discovered_exe": discovered,
            "events_file": events_path,
            "install_ms": inst_start.elapsed().as_millis() as u64,
        }))?;
    } else {
        println!("Installed '{}' ({})", record.id, record.name);
        println!("  discovered: {}", discovered.display());
        println!("  registered: {}", record.executable_path.display());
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
            no_ui,
            setup_ui_bin,
        } => run_install_command(
            &cli,
            installer.clone(),
            id.clone(),
            installer_args.clone(),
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
