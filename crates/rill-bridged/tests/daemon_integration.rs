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
    AppPolicyRequest, ApprovePluginRequest, Empty, ImportAppRequest, LaunchAppRequest,
    LifecycleEventKind, ListSessionsRequest, RemoveAppRequest, UpdateAppPolicyRequest,
    WatchEventsRequest,
};
use rill_bridged::{DaemonConfig, admin_socket_for, reconcile_sessions, serve_daemon};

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
    let admin_socket = admin_socket_for(&socket);
    wait_for_socket(&admin_socket).await;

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
    let mut admin = BridgeHostClient::new(connect_daemon(&admin_socket).await);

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
            no_scope: false,
            no_sandbox: false,
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::FailedPrecondition);

    // Approve plugin via admin.sock (stores SHA-256 + permissions + approved runners).
    admin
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
            no_scope: false,
            no_sandbox: false,
        })
        .await
        .unwrap_err();
    assert_eq!(dup.code(), Code::AlreadyExists);

    // Sandbox opt-out MUST be refused without a persisted per-app allow_unsandboxed policy
    // (tested via admin.sock so it exercises the policy check after passing the socket check).
    let denied = admin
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

    // Remove app via admin.sock emits AppRemoved event.
    admin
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

#[tokio::test]
async fn app_policy_grpc_deny_by_default_grant_revoke_and_unsandboxed() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let socket = tmp.path().join("run/bridge.sock");
    let exe = tmp.path().join("policy-demo.exe");
    std::fs::write(&exe, minimal_pe64()).unwrap();

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let cfg = DaemonConfig {
        socket_path: socket.clone(),
        data_dir: Some(data_dir),
        plugin_dirs: vec![],
        sandbox_mode: SandboxMode::Required,
    };
    let server = tokio::spawn(async move {
        serve_daemon(cfg, async move {
            let _ = shutdown_rx.await;
        })
        .await
    });
    wait_for_socket(&socket).await;
    let admin_socket = admin_socket_for(&socket);
    wait_for_socket(&admin_socket).await;

    let mut client = BridgeHostClient::new(connect_daemon(&admin_socket).await);

    // Missing app returns NotFound.
    let err = client
        .get_app_policy(AppPolicyRequest {
            id: "does-not-exist".to_owned(),
        })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::NotFound);

    client
        .import(ImportAppRequest {
            source_path: exe.to_string_lossy().into_owned(),
            executable_rel: String::new(),
            id: "policy-app".to_owned(),
            name: "Policy App".to_owned(),
            version: "1.0".to_owned(),
            runtime_id: "wine".to_owned(),
            copy_to_managed: true,
            prepare_env: false,
        })
        .await
        .unwrap();

    // Deny-by-default.
    let initial = client
        .get_app_policy(AppPolicyRequest {
            id: "policy-app".to_owned(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(initial.permissions.is_empty());
    assert!(!initial.allow_unsandboxed);

    // Unknown permission rejected.
    let bad = client
        .update_app_policy(UpdateAppPolicyRequest {
            id: "policy-app".to_owned(),
            grant_permissions: vec!["root_access".to_owned()],
            revoke_permissions: vec![],
            allow_unsandboxed: None,
        })
        .await
        .unwrap_err();
    assert_eq!(bad.code(), Code::InvalidArgument);

    // Grant permissions.
    let granted = client
        .update_app_policy(UpdateAppPolicyRequest {
            id: "policy-app".to_owned(),
            grant_permissions: vec![
                "display_x11".to_owned(),
                "audio".to_owned(),
                "systemd_scope".to_owned(),
            ],
            revoke_permissions: vec![],
            allow_unsandboxed: None,
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        granted.permissions,
        vec!["audio", "display_x11", "systemd_scope"]
    );
    assert!(!granted.allow_unsandboxed);

    // Revoke one permission; allow_unsandboxed remains unchanged.
    let revoked = client
        .update_app_policy(UpdateAppPolicyRequest {
            id: "policy-app".to_owned(),
            grant_permissions: vec![],
            revoke_permissions: vec!["audio".to_owned()],
            allow_unsandboxed: None,
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(revoked.permissions, vec!["display_x11", "systemd_scope"]);
    assert!(!revoked.allow_unsandboxed);

    // Explicitly approve trusted unsandboxed execution.
    let allowed = client
        .update_app_policy(UpdateAppPolicyRequest {
            id: "policy-app".to_owned(),
            grant_permissions: vec![],
            revoke_permissions: vec![],
            allow_unsandboxed: Some(true),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(allowed.allow_unsandboxed);
    assert_eq!(allowed.permissions, vec!["display_x11", "systemd_scope"]);

    // Explicitly revoke unsandboxed execution.
    let restored = client
        .update_app_policy(UpdateAppPolicyRequest {
            id: "policy-app".to_owned(),
            grant_permissions: vec![],
            revoke_permissions: vec![],
            allow_unsandboxed: Some(false),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(!restored.allow_unsandboxed);

    drop(client);
    let _ = shutdown_tx.send(());
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn immediate_exit_records_stopped_and_orders_launched_before_exited() {
    let ref_bin =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/debug/rill-plugin-reference");
    if !ref_bin.is_file() {
        eprintln!("skipping: build rill-plugin-reference first");
        return;
    }

    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let socket = tmp.path().join("run/bridge.sock");
    let plugins_dir = tmp.path().join("plugins");
    let ref_dir = plugins_dir.join("reference");
    std::fs::create_dir_all(ref_dir.join("bin")).unwrap();
    std::fs::copy(&ref_bin, ref_dir.join("bin/rill-plugin-reference")).unwrap();
    std::fs::write(
        ref_dir.join("plugin.toml"),
        r#"
id = "reference"
version = "0.1.0"
display_name = "Reference Exit-Race Plugin"
entrypoint = "bin/rill-plugin-reference"
capabilities = ["core"]
permissions = ["systemd_scope"]

[protocol]
min = 1
max = 1
"#,
    )
    .unwrap();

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
    wait_for_socket(&socket).await;
    let admin_socket = admin_socket_for(&socket);
    wait_for_socket(&admin_socket).await;

    let mut client = BridgeHostClient::new(connect_daemon(&socket).await);
    let mut admin = BridgeHostClient::new(connect_daemon(&admin_socket).await);
    let mut ev_client = BridgeHostClient::new(connect_daemon(&socket).await);
    let mut ev_stream = ev_client
        .watch_events(WatchEventsRequest {})
        .await
        .unwrap()
        .into_inner();

    // Register the app directly in SQLite (BridgeService::import only registers WineRuntime).
    {
        let reg =
            rill_bridge_registry::SqliteRegistry::open(&data_dir.join("registry.db")).unwrap();
        let now = Utc::now();
        reg.insert(&rill_bridge_api::ApplicationRecord {
            id: AppId::parse("true-app").unwrap(),
            name: "Immediate Exit App".to_owned(),
            version: Some("1.0".to_owned()),
            executable_path: runner.clone(),
            original_path: Some(runner.clone()),
            managed_dir: tmp.path().to_path_buf(),
            runtime_env_path: None,
            architecture: rill_bridge_api::Architecture::X86_64,
            runtime_id: RuntimeId::parse("reference").unwrap(),
            runtime_version: Some("0.1.0".to_owned()),
            state: rill_bridge_api::AppState::Registered,
            created_at: now,
            updated_at: now,
            last_launched_at: None,
            metadata: Default::default(),
        })
        .unwrap();
    }

    admin
        .approve_plugin(ApprovePluginRequest {
            plugin_id: "reference".to_owned(),
            approved_runners: vec![runner.to_string_lossy().into_owned()],
        })
        .await
        .unwrap();

    // Grant permissions + unsandboxed explicitly via the broker/admin socket.
    admin
        .update_app_policy(UpdateAppPolicyRequest {
            id: "true-app".to_owned(),
            grant_permissions: vec!["systemd_scope".to_owned()],
            revoke_permissions: vec![],
            allow_unsandboxed: Some(true),
        })
        .await
        .unwrap();

    // Run 10 immediate-exit launches back to back (via admin.sock for no_scope/no_sandbox).
    for i in 0..10 {
        admin
            .launch(LaunchAppRequest {
                id: "true-app".to_owned(),
                session_id: format!("fast-exit-{i}"),
                args: vec![],
                env: Default::default(),
                disable_mono_gecko: false,
                no_scope: true,
                no_sandbox: true,
            })
            .await
            .unwrap();
    }

    // Wait briefly for reaper callbacks to settle, then verify no session is stuck Running.
    tokio::time::sleep(Duration::from_millis(300)).await;
    let active_json = client
        .list_sessions(ListSessionsRequest {
            runtime_id: "reference".to_owned(),
        })
        .await
        .unwrap()
        .into_inner()
        .json;
    let active: Vec<SessionRecord> = serde_json::from_str(&active_json).unwrap();
    assert!(
        active.is_empty(),
        "expected no stuck Running sessions after immediate exits, found: {active:?}"
    );

    // Collect lifecycle events and assert AppLaunched strictly precedes AppExited for every session.
    let mut launched_seen = std::collections::HashSet::new();
    let mut exited_seen = std::collections::HashSet::new();
    while exited_seen.len() < 10 {
        let ev = tokio::time::timeout(Duration::from_secs(2), ev_stream.next())
            .await
            .expect("timed out waiting for lifecycle events")
            .unwrap()
            .unwrap();
        if ev.kind == LifecycleEventKind::AppLaunched as i32 {
            launched_seen.insert(ev.session_id);
        } else if ev.kind == LifecycleEventKind::AppExited as i32 {
            assert!(
                launched_seen.contains(&ev.session_id),
                "AppExited emitted before AppLaunched for session '{}'",
                ev.session_id
            );
            exited_seen.insert(ev.session_id);
        }
    }
    assert_eq!(launched_seen.len(), 10);
    assert_eq!(exited_seen.len(), 10);

    // Plugin should still be Ready (reused across all 10 launches).
    let plugins = client
        .list_plugins(Empty {})
        .await
        .unwrap()
        .into_inner()
        .plugins;
    assert_eq!(plugins[0].supervisor_state, "Ready");

    drop(ev_stream);
    drop(ev_client);
    drop(client);
    let _ = shutdown_tx.send(());
    server.await.unwrap().unwrap();
}
