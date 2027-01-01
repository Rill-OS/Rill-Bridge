use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use serde::Serialize;
use tracing_subscriber::EnvFilter;

use rill_bridge_api::{
    AppId, BridgeError, BridgeResult, CheckStatus, ImportRequest, LaunchOptions, RemoveOptions,
    RuntimeId,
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

    /// Import and register a portable application
    Import {
        /// Path to the portable executable
        path: PathBuf,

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

    /// Launch a registered application
    Launch {
        /// Registered application identifier
        id: String,

        /// Capture stdout/stderr (especially useful with --json)
        #[arg(long)]
        capture: bool,

        /// Optional working directory override
        #[arg(long)]
        cwd: Option<PathBuf>,

        /// Extra arguments forwarded to the application
        #[arg(last = true)]
        args: Vec<String>,
    },

    /// Unregister an application and optionally purge Rill-managed data
    Remove {
        /// Registered application identifier
        id: String,

        /// Delete Rill-managed application copy and runtime environment (e.g. Wine prefix)
        #[arg(long)]
        purge_data: bool,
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
            capture,
            cwd,
            args,
        } => {
            let app_id = AppId::parse(id)?;
            let options = LaunchOptions {
                args: args.clone(),
                env: Default::default(),
                working_dir: cwd.clone(),
                capture_output: *capture || cli.json,
            };
            let result = service.launch(&app_id, &options)?;
            if cli.json {
                print_json(&result)?;
            } else if let Some(stdout) = &result.stdout
                && !stdout.is_empty()
            {
                print!("{stdout}");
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
    }
}

fn status_label(status: CheckStatus) -> &'static str {
    match status {
        CheckStatus::Pass => "PASS",
        CheckStatus::Warn => "WARN",
        CheckStatus::Fail => "FAIL",
    }
}
