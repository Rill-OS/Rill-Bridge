use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::Utc;
use hyper_util::rt::TokioIo;
use tokio::net::UnixStream;
use tokio::sync::oneshot;
use tokio_stream::StreamExt;
use tonic::Code;
use tonic::transport::{Channel, Endpoint, Uri};
use tower::service_fn;

use rill_bridge_api::{AppId, RuntimeId, SessionRecord, SessionState};
use rill_bridge_core::{BridgeConfig, BridgeService};
use rill_bridge_plugin_host::{SandboxMode, read_boot_id, read_proc_start_time};
use rill_bridge_proto::host_v1::bridge_host_client::BridgeHostClient;
use rill_bridge_proto::host_v1::{
    ApprovePluginRequest, Empty, ImportAppRequest, LaunchAppRequest, LifecycleEventKind,
    RemoveAppRequest, WatchEventsRequest,
};
use rill_bridged::{DaemonConfig, reconcile_sessions, serve_daemon};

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

async fn wait_for_socket(socket: &Path) {
    for _ in 0..80 {
        if socket.exists() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("daemon socket {} did not appear", socket.display());
}

fn minimal_pe64() -> Vec<u8> {
    let mut buf = vec![0u8; 0x40 + 4 + 20 + 112];
    buf[0..2].copy_from_slice(b"MZ");
    buf[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
    buf[0x40..0x44].copy_from_slice(b"PE\0\0");
    let coff = 0x44;
    buf[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes());
    buf[coff + 2..coff + 4].copy_from_slice(&1u16.to_le_bytes());
    buf[coff + 16..coff + 18].copy_from_slice(&112u16.to_le_bytes());
    buf[coff + 18..coff + 20].copy_from_slice(&0x0002u16.to_le_bytes());
    let opt = coff + 20;
    buf[opt..opt + 2].copy_from_slice(&0x020bu16.to_le_bytes());
    buf[opt + 68..opt + 70].copy_from_slice(&2u16.to_le_bytes());
    buf
}

#[tokio::test]
async fn daemon_concurrent_clients_discovery_trust_events_and_duplicates() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let socket = tmp.path().join("run/bridge.sock");
    let plugins_dir = tmp.path().join("plugins");
    let wine_dir = plugins_dir.join("wine");
    std::fs::create_dir_all(wine_dir.join("bin")).unwrap();
    std::fs::write(wine_dir.join("bin/rill-plugin-wine"), b"fake-plugin-binary").unwrap();
    std::fs::write(
        wine_dir.join("plugin.toml"),
        r#"
id = "wine"
version = "0.1.0"
display_name = "Wine Plugin"
entrypoint = "bin/rill-plugin-wine"
capabilities = ["core"]
permissions = ["systemd_scope"]

[protocol]
min = 1
max = 1
"#,
    )
    .unwrap();

    let exe = tmp.path().join("demo.exe");
    std::fs::write(&exe, minimal_pe64()).unwrap();

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let cfg = DaemonConfig {
        socket_path: socket.clone(),
        data_dir: Some(data_dir.clone()),
        plugin_dirs: vec![plugins_dir],
        sandbox_mode: SandboxMode::Required,
    };
    let server = tokio::spawn(async move {
        serve_daemon(cfg, async move {
            let _ = shutdown_rx.await;
        })
        .await
    });
    wait_for_socket(&socket).await;

    // Subscribe to lifecycle events before mutating state.
    let ev_ch = connect_daemon(&socket).await;
    let mut ev_client = BridgeHostClient::new(ev_ch);
    let mut ev_stream = ev_client
        .watch_events(WatchEventsRequest {})
        .await
        .unwrap()
        .into_inner();

    // Multiple concurrent clients querying doctor & list_apps.
    let mut handles = Vec::new();
    for _ in 0..5 {
        let s = socket.clone();
        handles.push(tokio::spawn(async move {
            let mut c = BridgeHostClient::new(connect_daemon(&s).await);
            let _ = c.doctor(Empty {}).await.unwrap();
            let _ = c.list_apps(Empty {}).await.unwrap();
        }));
    }
    for h in handles {
        h.await.unwrap();
    }

    let mut client = BridgeHostClient::new(connect_daemon(&socket).await);

    // Discovery sees plugin as unapproved (never implies automatic trust).
    let plugins = client
        .list_plugins(Empty {})
        .await
        .unwrap()
        .into_inner()
        .plugins;
    assert_eq!(plugins.len(), 1);
    assert_eq!(plugins[0].id, "wine");
    assert!(!plugins[0].approved);

    // Import an app via daemon.
    client
        .import(ImportAppRequest {
            source_path: exe.to_string_lossy().into_owned(),
            executable_rel: String::new(),
            id: "demo-app".to_owned(),
            name: "Demo".to_owned(),
            version: "1.0".to_owned(),
            runtime_id: "wine".to_owned(),
            copy_to_managed: true,
            prepare_env: false,
        })
        .await
        .unwrap();

    // Launching with unapproved plugin MUST fail with FAILED_PRECONDITION.
    let err = client
        .launch(LaunchAppRequest {
            id: "demo-app".to_owned(),
            session_id: "dup-sess".to_owned(),
            args: Vec::new(),
            env: Default::default(),
            disable_mono_gecko: false,
            no_scope: true,
            no_sandbox: true,
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition);

    // Approve plugin (stores SHA-256 + permissions + approved runners).
    client
        .approve_plugin(ApprovePluginRequest {
            plugin_id: "wine".to_owned(),
            approved_runners: vec!["/usr/bin/wine".to_owned()],
        })
        .await
        .unwrap();

    // Duplicate active session_id is rejected with ALREADY_EXISTS.
    {
        let svc = BridgeService::open(BridgeConfig::from_data_dir(&data_dir)).unwrap();
        svc.record_session(&SessionRecord {
            session_id: "dup-sess".to_owned(),
            app_id: AppId::parse("demo-app").unwrap(),
            runtime_id: RuntimeId::wine(),
            unit_name: "rill-app-dup-sess.scope".to_owned(),
            pid: Some(std::process::id()),
            process_start_time: read_proc_start_time(std::process::id()),
            boot_id: read_boot_id(),
            scope_invocation_id: None,
            state: SessionState::Running,
            started_at: Utc::now(),
            ended_at: None,
            exit_code: None,
        })
        .unwrap();
    }
    let dup = client
        .launch(LaunchAppRequest {
            id: "demo-app".to_owned(),
            session_id: "dup-sess".to_owned(),
            args: Vec::new(),
            env: Default::default(),
            disable_mono_gecko: false,
            no_scope: true,
            no_sandbox: false,
        })
        .await
        .unwrap_err();
    assert_eq!(dup.code(), Code::AlreadyExists);

    // Sandbox opt-out MUST be refused without a persisted per-app allow_unsandboxed policy.
    let denied = client
        .launch(LaunchAppRequest {
            id: "demo-app".to_owned(),
            session_id: "unsandboxed-attempt".to_owned(),
            args: Vec::new(),
            env: Default::default(),
            disable_mono_gecko: false,
            no_scope: true,
            no_sandbox: true,
        })
        .await
        .unwrap_err();
    assert_eq!(denied.code(), Code::PermissionDenied);

    // Remove app emits AppRemoved event.
    client
        .remove_app(RemoveAppRequest {
            id: "demo-app".to_owned(),
            purge_data: true,
        })
        .await
        .unwrap();

    let ev1 = tokio::time::timeout(Duration::from_secs(2), ev_stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(ev1.kind, LifecycleEventKind::AppImported as i32);

    let ev2 = tokio::time::timeout(Duration::from_secs(2), ev_stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(ev2.kind, LifecycleEventKind::RuntimeStateChanged as i32);

    let ev3 = tokio::time::timeout(Duration::from_secs(2), ev_stream.next())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(ev3.kind, LifecycleEventKind::AppRemoved as i32);

    // Close streaming client so graceful shutdown completes promptly.
    drop(ev_stream);
    drop(ev_client);
    drop(client);

    let _ = shutdown_tx.send(());
    server.await.unwrap().unwrap();
    assert!(!socket.exists());
}

#[test]
fn reconcile_keeps_verified_live_session_and_marks_stale_stopped() {
    let tmp = tempfile::tempdir().unwrap();
    let svc = BridgeService::open(BridgeConfig::from_data_dir(tmp.path().join("data"))).unwrap();
    let my_pid = std::process::id();

    svc.record_session(&SessionRecord {
        session_id: "live".to_owned(),
        app_id: AppId::parse("live-app").unwrap(),
        runtime_id: RuntimeId::wine(),
        unit_name: "rill-app-live.scope".to_owned(),
        pid: Some(my_pid),
        process_start_time: read_proc_start_time(my_pid),
        boot_id: read_boot_id(),
        scope_invocation_id: None,
        state: SessionState::Running,
        started_at: Utc::now(),
        ended_at: None,
        exit_code: None,
    })
    .unwrap();

    svc.record_session(&SessionRecord {
        session_id: "stale-boot".to_owned(),
        app_id: AppId::parse("stale-app").unwrap(),
        runtime_id: RuntimeId::wine(),
        unit_name: "rill-app-stale.scope".to_owned(),
        pid: Some(my_pid),
        process_start_time: read_proc_start_time(my_pid),
        boot_id: Some("00000000-0000-0000-0000-000000000000".to_owned()),
        scope_invocation_id: None,
        state: SessionState::Running,
        started_at: Utc::now(),
        ended_at: None,
        exit_code: None,
    })
    .unwrap();

    let summary = reconcile_sessions(&svc);
    assert_eq!(summary.active_kept, 1);
    assert_eq!(summary.stale_marked_stopped, 1);
    let remaining = svc.all_active_sessions().unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0].session_id, "live");
}
