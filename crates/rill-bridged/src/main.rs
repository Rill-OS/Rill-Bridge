use std::path::PathBuf;

use clap::Parser;
use tracing_subscriber::EnvFilter;

use rill_bridge_plugin_host::{SandboxMode, default_plugin_dirs};
use rill_bridged::{DaemonConfig, default_daemon_socket_path, serve_daemon};

#[derive(Debug, Parser)]
#[command(
    name = "rill-bridged",
    version,
    about = "Persistent unprivileged per-user daemon for Rill Bridge"
)]
struct Args {
    /// Unix domain socket path for the host-facing gRPC API
    #[arg(long, env = "RILL_BRIDGE_SOCKET")]
    socket: Option<PathBuf>,

    /// Override the Rill Bridge data directory
    #[arg(long, env = "RILL_BRIDGE_DATA_DIR")]
    data_dir: Option<PathBuf>,

    /// Additional plugin discovery directory (checked before default user/system dirs)
    #[arg(long = "plugin-dir")]
    plugin_dirs: Vec<PathBuf>,

    /// Opt out of bubblewrap sandbox wrapping for plugins and apps
    #[arg(long)]
    no_sandbox: bool,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();

    let args = Args::parse();
    let mut plugin_dirs = args.plugin_dirs;
    plugin_dirs.extend(default_plugin_dirs());

    let config = DaemonConfig {
        socket_path: args.socket.unwrap_or_else(default_daemon_socket_path),
        data_dir: args.data_dir,
        plugin_dirs,
        sandbox_mode: if args.no_sandbox {
            SandboxMode::Disabled
        } else {
            SandboxMode::Required
        },
    };

    tracing::info!(
        socket = %config.socket_path.display(),
        "starting rill-bridged"
    );

    serve_daemon(config, async {
        let ctrl_c = async {
            let _ = tokio::signal::ctrl_c().await;
        };
        #[cfg(unix)]
        let terminate = async {
            if let Ok(mut sig) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            {
                sig.recv().await;
            }
        };
        #[cfg(not(unix))]
        let terminate = std::future::pending::<()>();

        tokio::select! {
            _ = ctrl_c => {}
            _ = terminate => {}
        }
        tracing::info!("shutting down rill-bridged gracefully (running app scopes preserved)");
    })
    .await
}
