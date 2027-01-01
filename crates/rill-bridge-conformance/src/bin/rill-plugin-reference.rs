use std::path::PathBuf;

use clap::Parser;
use tracing_subscriber::EnvFilter;

use rill_bridge_conformance::reference::serve_unix_socket;

#[derive(Debug, Parser)]
#[command(
    name = "rill-plugin-reference",
    version,
    about = "Minimal gRPC-over-UDS reference plugin for Rill Bridge conformance testing"
)]
struct Args {
    /// Unix domain socket path to bind
    #[arg(long, default_value = "/tmp/rill-bridge-reference.sock")]
    socket: PathBuf,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();

    let args = Args::parse();
    tracing::info!(socket = %args.socket.display(), "starting rill-plugin-reference");

    serve_unix_socket(&args.socket, async {
        let _ = tokio::signal::ctrl_c().await;
        tracing::info!("shutting down rill-plugin-reference");
    })
    .await
}
