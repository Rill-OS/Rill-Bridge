use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use chrono::Utc;
use hyper_util::rt::TokioIo;
use tokio::net::UnixStream;
use tokio::sync::oneshot;
use tonic::transport::{Channel, Endpoint, Uri};
use tower::service_fn;

use rill_bridge_api::{
    AppId, AppState, ApplicationRecord, Architecture, PluginPermission, RuntimeId,
};
use rill_bridge_core::{BridgeConfig, BridgeService};
use rill_bridge_plugin_host::SandboxMode;
use rill_bridge_proto::host_v1::bridge_host_client::BridgeHostClient;
use rill_bridge_proto::host_v1::{ApprovePluginRequest, Empty, LaunchAppRequest};
use rill_bridge_registry::{AppPolicy, SqliteRegistry};
use rill_bridged::{DaemonConfig, admin_socket_for, serve_daemon};

async fn connect_daemon(socket: &Path) -> Channel {
    let path: PathBuf = socket.to_path_buf();
    Endpoint::try_from("http://[::]:50051")
        .unwrap()
        .connect_with_connector(service_fn(move |_: Uri| {
            let path = path.clone();
            async move {
                let stream = UnixStream::connect(path).await?;
                Ok::<_, std::io::Error>(TokioIo::new(stream))
            }
        }))
        .await
        .expect("failed to connect to daemon socket")
}

fn read_rss_kb() -> u64 {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmRSS:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|n| n.parse::<u64>().ok())
        })
        .unwrap_or(0)
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

#[tokio::test]
#[ignore = "benchmark: 100 launches over gRPC/UDS with plugin reuse and latency histogram"]
async fn benchmark_100_grpc_launches_with_plugin_reuse() {
    let ref_bin =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/debug/rill-plugin-reference");
    assert!(
        ref_bin.is_file(),
        "build rill-plugin-reference first (`cargo build --bin rill-plugin-reference`)"
    );

    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let socket = tmp.path().join("run/bridge.sock");
    let plugins_dir = tmp.path().join("plugins");
    let ref_dir = plugins_dir.join("reference");
    fs::create_dir_all(ref_dir.join("bin")).unwrap();
    fs::copy(&ref_bin, ref_dir.join("bin/rill-plugin-reference")).unwrap();
    fs::write(
        ref_dir.join("plugin.toml"),
        r#"
id = "reference"
version = "0.1.0"
display_name = "Reference Benchmark Plugin"
entrypoint = "bin/rill-plugin-reference"
capabilities = ["core"]
permissions = ["systemd_scope"]

[protocol]
min = 1
max = 1
"#,
    )
    .unwrap();

    // Minimal dummy file to register as an app (reference plugin echoes executable_path as command).
    let runner = PathBuf::from("/usr/bin/true");

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let cfg = DaemonConfig {
        socket_path: socket.clone(),
        data_dir: Some(data_dir.clone()),
        plugin_dirs: vec![plugins_dir],
        sandbox_mode: SandboxMode::Disabled,
    };
    let server = tokio::spawn(async move {
        serve_daemon(cfg, async move {
            let _ = shutdown_rx.await;
        })
        .await
    });

    for _ in 0..80 {
        if socket.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let mut client = BridgeHostClient::new(connect_daemon(&socket).await);

    {
        let reg = SqliteRegistry::open(&data_dir.join("registry.db")).unwrap();
        let now = Utc::now();
        reg.insert(&ApplicationRecord {
            id: AppId::parse("bench-app").unwrap(),
            name: "Bench True".to_owned(),
            version: Some("1.0".to_owned()),
            executable_path: runner.clone(),
            original_path: Some(runner.clone()),
            managed_dir: tmp.path().to_path_buf(),
            runtime_env_path: None,
            architecture: Architecture::X86_64,
            runtime_id: RuntimeId::parse("reference").unwrap(),
            runtime_version: Some("0.1.0".to_owned()),
            state: AppState::Registered,
            created_at: now,
            updated_at: now,
            last_launched_at: None,
            metadata: Default::default(),
        })
        .unwrap();
    }

    let admin_socket = admin_socket_for(&socket);
    for _ in 0..80 {
        if admin_socket.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let mut admin = BridgeHostClient::new(connect_daemon(&admin_socket).await);
    admin
        .approve_plugin(ApprovePluginRequest {
            plugin_id: "reference".to_owned(),
            approved_runners: vec![runner.to_string_lossy().into_owned()],
        })
        .await
        .unwrap();

    {
        let svc = BridgeService::open(BridgeConfig::from_data_dir(&data_dir)).unwrap();
        let mut perms = BTreeSet::new();
        perms.insert(PluginPermission::SystemdScope);
        svc.set_app_policy(&AppPolicy {
            app_id: AppId::parse("bench-app").unwrap(),
            permissions: perms,
            allow_unsandboxed: true,
            updated_at: Utc::now(),
        })
        .unwrap();
    }

    let rss_before = read_rss_kb();

    // Launch #1 (cold: spawns plugin, checks SHA-256, handshakes over UDS, launches app).
    let t_cold = Instant::now();
    client
        .launch(LaunchAppRequest {
            id: "bench-app".to_owned(),
            session_id: "grpc-bench-0".to_owned(),
            args: Vec::new(),
            env: Default::default(),
            disable_mono_gecko: false,
            no_scope: true,
            no_sandbox: true,
        })
        .await
        .unwrap();
    let cold_ms = t_cold.elapsed().as_secs_f64() * 1000.0;

    let plugins_after_cold = client
        .list_plugins(Empty {})
        .await
        .unwrap()
        .into_inner()
        .plugins;
    assert_eq!(plugins_after_cold[0].supervisor_state, "Ready");

    // Launches #2..=#100 (warm: reuses the live plugin process over gRPC/UDS).
    let mut warm_ms = Vec::with_capacity(99);
    for i in 1..100 {
        let t = Instant::now();
        client
            .launch(LaunchAppRequest {
                id: "bench-app".to_owned(),
                session_id: format!("grpc-bench-{i}"),
                args: Vec::new(),
                env: Default::default(),
                disable_mono_gecko: false,
                no_scope: true,
                no_sandbox: true,
            })
            .await
            .unwrap();
        warm_ms.push(t.elapsed().as_secs_f64() * 1000.0);
    }

    let plugins_after_warm = client
        .list_plugins(Empty {})
        .await
        .unwrap()
        .into_inner()
        .plugins;
    assert_eq!(plugins_after_warm[0].supervisor_state, "Ready");

    let rss_after = read_rss_kb();
    warm_ms.sort_by(|a, b| a.total_cmp(b));
    let warm_avg: f64 = warm_ms.iter().sum::<f64>() / warm_ms.len() as f64;

    println!(
        "BENCH_GRPC_100:\n  cold_launch_ms={cold_ms:.3}\n  warm_count={}\n  warm_min_ms={:.3}\n  warm_p50_ms={:.3}\n  warm_p95_ms={:.3}\n  warm_p99_ms={:.3}\n  warm_max_ms={:.3}\n  warm_avg_ms={warm_avg:.3}\n  rss_before_kb={rss_before}\n  rss_after_kb={rss_after}\n  rss_delta_kb={}",
        warm_ms.len(),
        warm_ms[0],
        percentile(&warm_ms, 0.50),
        percentile(&warm_ms, 0.95),
        percentile(&warm_ms, 0.99),
        warm_ms[warm_ms.len() - 1],
        rss_after as i64 - rss_before as i64
    );

    drop(client);
    let _ = shutdown_tx.send(());
    server.await.unwrap().unwrap();
}
