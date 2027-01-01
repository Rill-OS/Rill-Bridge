//! Adversarial security regression tests for the `rill-bridged` authorization
//! boundary and permission broker API.

use std::path::{Path, PathBuf};
use std::time::Duration;

use chrono::Utc;
use hyper_util::rt::TokioIo;
use tokio::net::UnixStream;
use tokio::sync::oneshot;
use tonic::Code;
use tonic::transport::{Channel, Endpoint, Uri};
use tower::service_fn;

use rill_bridge_api::{AppId, RuntimeId, SessionRecord, SessionState};
use rill_bridge_core::{BridgeConfig, BridgeService};
use rill_bridge_plugin_host::{SandboxMode, read_boot_id, read_proc_start_time};
use rill_bridge_proto::host_v1::bridge_host_client::BridgeHostClient;
use rill_bridge_proto::host_v1::{
    ApprovePluginRequest, ImportAppRequest, LaunchAppRequest, ListPermissionGrantsRequest,
    ListPermissionRequestsRequest, PermissionDecision, PermissionRequestInput, RemoveAppRequest,
    ResolvePermissionRequestInput, RevokePermissionRequest, UpdateAppPolicyRequest,
};
use rill_bridged::{
    CallerKind, CgroupCheck, DaemonConfig, PeerContext, SocketRole, admin_socket_for,
    classify_peer, detect_app_scope_from_cgroup, require_broker_admin, serve_daemon,
    session_id_from_app_scope,
};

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

#[test]
fn cgroup_classifier_detects_managed_app_scopes() {
    assert_eq!(
        detect_app_scope_from_cgroup(
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/rill-app-demo-123.scope\n"
        ),
        Some("rill-app-demo-123.scope".to_owned())
    );
    assert_eq!(
        session_id_from_app_scope("rill-app-demo-123.scope"),
        Some("demo-123")
    );
    assert_eq!(session_id_from_app_scope("rill-app-.scope"), None);
    assert_eq!(
        detect_app_scope_from_cgroup(
            "0::/user.slice/user-1000.slice/user@1000.service/app.slice/rill-bridged.service\n"
        ),
        None
    );
    assert_eq!(
        detect_app_scope_from_cgroup("0::/user.slice/user-1000.slice/session-2.scope\n"),
        None
    );
}

#[test]
fn unknown_caller_identity_never_receives_admin_privileges() {
    // Missing PID or unreadable/empty cgroup on admin.sock MUST become Unknown, never BrokerAdmin.
    let (kind, scope) = classify_peer(SocketRole::BrokerAdmin, CgroupCheck::Unknown);
    assert_eq!(kind, CallerKind::Unknown);
    assert!(scope.is_none());

    let mut req = tonic::Request::new(());
    req.extensions_mut().insert(PeerContext {
        uid: 1000,
        pid: None,
        caller_kind: kind,
        app_scope: scope,
    });
    assert_eq!(
        require_broker_admin(&req).unwrap_err().code(),
        Code::PermissionDenied
    );

    // Missing PeerContext completely also fails closed.
    let bare_req = tonic::Request::new(());
    assert_eq!(
        require_broker_admin(&bare_req).unwrap_err().code(),
        Code::PermissionDenied
    );

    // Managed app scope on admin.sock MUST become Application and be rejected.
    let (app_kind, app_scope) = classify_peer(
        SocketRole::BrokerAdmin,
        CgroupCheck::AppScope("rill-app-evil.scope".to_owned()),
    );
    assert_eq!(app_kind, CallerKind::Application);
    assert_eq!(app_scope.as_deref(), Some("rill-app-evil.scope"));
    let mut app_req = tonic::Request::new(());
    app_req.extensions_mut().insert(PeerContext {
        uid: 1000,
        pid: Some(4242),
        caller_kind: app_kind,
        app_scope,
    });
    assert_eq!(
        require_broker_admin(&app_req).unwrap_err().code(),
        Code::PermissionDenied
    );
}

#[tokio::test]
async fn same_uid_unprivileged_socket_cannot_self_approve_or_mutate_policy() {
    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let bridge_sock = tmp.path().join("run/bridge.sock");
    let admin_sock = admin_socket_for(&bridge_sock);
    let exe = tmp.path().join("untrusted.exe");
    std::fs::write(&exe, minimal_pe64()).unwrap();

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let cfg = DaemonConfig {
        socket_path: bridge_sock.clone(),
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
    wait_for_socket(&bridge_sock).await;
    wait_for_socket(&admin_sock).await;

    let mut app_client = BridgeHostClient::new(connect_daemon(&bridge_sock).await);

    app_client
        .import(ImportAppRequest {
            source_path: exe.to_string_lossy().into_owned(),
            executable_rel: String::new(),
            id: "evil-app".to_owned(),
            name: "Evil App".to_owned(),
            version: "1.0".to_owned(),
            runtime_id: "wine".to_owned(),
            copy_to_managed: true,
            prepare_env: false,
        })
        .await
        .unwrap();

    // App submits a legitimate permission request over bridge.sock — allowed, MUST stay Pending.
    let pending = app_client
        .request_permission(PermissionRequestInput {
            app_id: "evil-app".to_owned(),
            permission: "network".to_owned(),
            resource_scope: String::new(),
            reason: "check for updates".to_owned(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(pending.status, "pending");

    // Same-UID caller on bridge.sock attempts EVERY privileged RPC — ALL must be PermissionDenied!
    assert_eq!(
        app_client
            .update_app_policy(UpdateAppPolicyRequest {
                id: "evil-app".to_owned(),
                grant_permissions: vec!["home_write".to_owned()],
                revoke_permissions: vec![],
                allow_unsandboxed: Some(true),
            })
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    assert_eq!(
        app_client
            .resolve_permission_request(ResolvePermissionRequestInput {
                request_id: pending.request_id.clone(),
                decision: PermissionDecision::Persistent as i32,
                ttl_seconds: 0,
                resolved_by: "evil-app".to_owned(),
            })
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    assert_eq!(
        app_client
            .revoke_permission(RevokePermissionRequest {
                app_id: "evil-app".to_owned(),
                permission: "network".to_owned(),
                resource_scope: String::new(),
            })
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    assert_eq!(
        app_client
            .approve_plugin(ApprovePluginRequest {
                plugin_id: "wine".to_owned(),
                approved_runners: vec!["/bin/sh".to_owned()],
            })
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    assert_eq!(
        app_client
            .remove_app(RemoveAppRequest {
                id: "evil-app".to_owned(),
                purge_data: true,
            })
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );

    // Untrusted caller on bridge.sock cannot disable systemd scope tracking or sandboxing.
    assert_eq!(
        app_client
            .launch(LaunchAppRequest {
                id: "evil-app".to_owned(),
                session_id: "escape-no-scope".to_owned(),
                args: vec![],
                env: Default::default(),
                disable_mono_gecko: false,
                no_scope: true,
                no_sandbox: false,
            })
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );
    assert_eq!(
        app_client
            .launch(LaunchAppRequest {
                id: "evil-app".to_owned(),
                session_id: "escape-no-sandbox".to_owned(),
                args: vec![],
                env: Default::default(),
                disable_mono_gecko: false,
                no_scope: false,
                no_sandbox: true,
            })
            .await
            .unwrap_err()
            .code(),
        Code::PermissionDenied
    );

    // Duplicate pending request for same (app_id, permission, resource_scope) is rejected.
    assert_eq!(
        app_client
            .request_permission(PermissionRequestInput {
                app_id: "evil-app".to_owned(),
                permission: "network".to_owned(),
                resource_scope: String::new(),
                reason: "spam duplicate".to_owned(),
            })
            .await
            .unwrap_err()
            .code(),
        Code::AlreadyExists
    );

    // Rate limit rejects bursts exceeding 5 new requests per 60s window per app.
    let mut hit_limit = false;
    for perm in [
        "audio",
        "gpu",
        "display_x11",
        "display_wayland",
        "usb",
        "home_read",
    ] {
        match app_client
            .request_permission(PermissionRequestInput {
                app_id: "evil-app".to_owned(),
                permission: perm.to_owned(),
                resource_scope: String::new(),
                reason: "spam burst".to_owned(),
            })
            .await
        {
            Ok(_) => {}
            Err(status) if status.code() == Code::ResourceExhausted => {
                hit_limit = true;
                break;
            }
            Err(status) => panic!("unexpected error for '{perm}': {status}"),
        }
    }
    assert!(
        hit_limit,
        "expected ResourceExhausted rate limit on permission request spam"
    );

    // Malformed resource scopes are rejected cleanly.
    for bad_scope in [
        "/home/user/../../etc/passwd",
        "foo\\..\\bar",
        "has\0null",
        "ctrl\x07char",
        &"a".repeat(600),
    ] {
        assert_eq!(
            app_client
                .request_permission(PermissionRequestInput {
                    app_id: "evil-app".to_owned(),
                    permission: "home_read".to_owned(),
                    resource_scope: bad_scope.to_owned(),
                    reason: "traversal test".to_owned(),
                })
                .await
                .unwrap_err()
                .code(),
            Code::InvalidArgument,
            "expected InvalidArgument for scope {bad_scope:?}"
        );
    }

    drop(app_client);
    let _ = shutdown_tx.send(());
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn broker_supports_deny_temporary_persistent_resource_scope_and_revocation() {
    let ref_bin =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/debug/rill-plugin-reference");
    assert!(
        ref_bin.is_file(),
        "build rill-plugin-reference first (`cargo build --bin rill-plugin-reference`)"
    );

    let tmp = tempfile::tempdir().unwrap();
    let data_dir = tmp.path().join("data");
    let bridge_sock = tmp.path().join("run/bridge.sock");
    let admin_sock = admin_socket_for(&bridge_sock);
    let plugins_dir = tmp.path().join("plugins");
    let ref_dir = plugins_dir.join("reference");
    std::fs::create_dir_all(ref_dir.join("bin")).unwrap();
    std::fs::copy(&ref_bin, ref_dir.join("bin/rill-plugin-reference")).unwrap();
    std::fs::write(
        ref_dir.join("plugin.toml"),
        r#"
id = "reference"
version = "0.1.0"
display_name = "Reference Broker Test Plugin"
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
        socket_path: bridge_sock.clone(),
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
    wait_for_socket(&bridge_sock).await;
    wait_for_socket(&admin_sock).await;

    let mut app_client = BridgeHostClient::new(connect_daemon(&bridge_sock).await);
    let mut broker = BridgeHostClient::new(connect_daemon(&admin_sock).await);

    // Insert app record directly (reference runtime is not registered in BridgeService::import).
    {
        let reg =
            rill_bridge_registry::SqliteRegistry::open(&data_dir.join("registry.db")).unwrap();
        let now = Utc::now();
        reg.insert(&rill_bridge_api::ApplicationRecord {
            id: AppId::parse("broker-app").unwrap(),
            name: "Broker App".to_owned(),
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

    broker
        .approve_plugin(ApprovePluginRequest {
            plugin_id: "reference".to_owned(),
            approved_runners: vec![runner.to_string_lossy().into_owned()],
        })
        .await
        .unwrap();
    broker
        .update_app_policy(UpdateAppPolicyRequest {
            id: "broker-app".to_owned(),
            grant_permissions: vec![],
            revoke_permissions: vec![],
            allow_unsandboxed: Some(true),
        })
        .await
        .unwrap();

    // 1. Launch denied by default (no systemd_scope grant yet).
    assert_eq!(
        broker
            .launch(LaunchAppRequest {
                id: "broker-app".to_owned(),
                session_id: "s-deny-default".to_owned(),
                args: vec![],
                env: Default::default(),
                disable_mono_gecko: false,
                no_scope: true,
                no_sandbox: true,
            })
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );

    // 1b. Resource-specific grants MUST be rejected rather than silently broadened!
    let req_scoped = app_client
        .request_permission(PermissionRequestInput {
            app_id: "broker-app".to_owned(),
            permission: "systemd_scope".to_owned(),
            resource_scope: "/home/user/only-this-file".to_owned(),
            reason: "should not be broadened".to_owned(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(
        broker
            .resolve_permission_request(ResolvePermissionRequestInput {
                request_id: req_scoped.request_id.clone(),
                decision: PermissionDecision::Temporary as i32,
                ttl_seconds: 60,
                resolved_by: "rill-shell".to_owned(),
            })
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );
    assert_eq!(
        broker
            .resolve_permission_request(ResolvePermissionRequestInput {
                request_id: req_scoped.request_id.clone(),
                decision: PermissionDecision::Persistent as i32,
                ttl_seconds: 0,
                resolved_by: "rill-shell".to_owned(),
            })
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );
    // Denying a resource-specific request IS safe and allowed, then clear the denial.
    broker
        .resolve_permission_request(ResolvePermissionRequestInput {
            request_id: req_scoped.request_id,
            decision: PermissionDecision::Deny as i32,
            ttl_seconds: 0,
            resolved_by: "rill-shell".to_owned(),
        })
        .await
        .unwrap();
    broker
        .revoke_permission(RevokePermissionRequest {
            app_id: "broker-app".to_owned(),
            permission: "systemd_scope".to_owned(),
            resource_scope: String::new(),
        })
        .await
        .unwrap();

    // 2. Request + Temporary grant (1s TTL, permission-wide): works immediately, fails after expiry!
    let req_temp = app_client
        .request_permission(PermissionRequestInput {
            app_id: "broker-app".to_owned(),
            permission: "systemd_scope".to_owned(),
            resource_scope: String::new(),
            reason: "one-off launch".to_owned(),
        })
        .await
        .unwrap()
        .into_inner();
    let res_temp = broker
        .resolve_permission_request(ResolvePermissionRequestInput {
            request_id: req_temp.request_id,
            decision: PermissionDecision::Temporary as i32,
            ttl_seconds: 1,
            resolved_by: "rill-shell".to_owned(),
        })
        .await
        .unwrap()
        .into_inner();
    let temp_grant = res_temp.grant.unwrap();
    assert_eq!(temp_grant.grant_kind, "temporary");
    assert!(temp_grant.expires_future_launches_only);

    broker
        .launch(LaunchAppRequest {
            id: "broker-app".to_owned(),
            session_id: "s-temp-ok".to_owned(),
            args: vec![],
            env: Default::default(),
            disable_mono_gecko: false,
            no_scope: true,
            no_sandbox: true,
        })
        .await
        .unwrap();

    tokio::time::sleep(Duration::from_millis(1200)).await;
    assert_eq!(
        broker
            .launch(LaunchAppRequest {
                id: "broker-app".to_owned(),
                session_id: "s-temp-expired".to_owned(),
                args: vec![],
                env: Default::default(),
                disable_mono_gecko: false,
                no_scope: true,
                no_sandbox: true,
            })
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );

    // 3. Persistent grant allows launch; explicit Deny overrides and blocks!
    let req_persist = app_client
        .request_permission(PermissionRequestInput {
            app_id: "broker-app".to_owned(),
            permission: "systemd_scope".to_owned(),
            resource_scope: String::new(),
            reason: "always allow".to_owned(),
        })
        .await
        .unwrap()
        .into_inner();
    broker
        .resolve_permission_request(ResolvePermissionRequestInput {
            request_id: req_persist.request_id,
            decision: PermissionDecision::Persistent as i32,
            ttl_seconds: 0,
            resolved_by: "rill-security".to_owned(),
        })
        .await
        .unwrap();
    broker
        .launch(LaunchAppRequest {
            id: "broker-app".to_owned(),
            session_id: "s-persist-ok".to_owned(),
            args: vec![],
            env: Default::default(),
            disable_mono_gecko: false,
            no_scope: true,
            no_sandbox: true,
        })
        .await
        .unwrap();

    // 4. Revocation reports restart_required=true when a session is active.
    {
        let svc = BridgeService::open(BridgeConfig::from_data_dir(&data_dir)).unwrap();
        let pid = std::process::id();
        svc.record_session(&SessionRecord {
            session_id: "active-for-revoke".to_owned(),
            app_id: AppId::parse("broker-app").unwrap(),
            runtime_id: RuntimeId::parse("reference").unwrap(),
            unit_name: "rill-app-active-for-revoke.scope".to_owned(),
            pid: Some(pid),
            process_start_time: read_proc_start_time(pid),
            boot_id: read_boot_id(),
            scope_invocation_id: None,
            state: SessionState::Running,
            started_at: Utc::now(),
            ended_at: None,
            exit_code: None,
        })
        .unwrap();
    }
    let rev = broker
        .revoke_permission(RevokePermissionRequest {
            app_id: "broker-app".to_owned(),
            permission: "systemd_scope".to_owned(),
            resource_scope: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
    assert!(rev.revoked_count >= 1);
    assert!(rev.future_launches_blocked);
    assert!(rev.running_sessions_affected);
    assert!(rev.restart_required);
    assert!(
        rev.affected_sessions
            .contains(&"active-for-revoke".to_owned())
    );

    // Verify request/grant audit lists are populated.
    let all_reqs = app_client
        .list_permission_requests(ListPermissionRequestsRequest {
            app_id: "broker-app".to_owned(),
            pending_only: false,
        })
        .await
        .unwrap()
        .into_inner()
        .requests;
    assert_eq!(all_reqs.len(), 3);

    let all_grants = app_client
        .list_permission_grants(ListPermissionGrantsRequest {
            app_id: "broker-app".to_owned(),
        })
        .await
        .unwrap()
        .into_inner()
        .grants;
    assert!(all_grants.len() >= 3);
    assert!(all_grants.iter().all(|g| !g.active));

    // 5. Explicit Deny overrides even a newly granted persistent permission.
    let req_deny = app_client
        .request_permission(PermissionRequestInput {
            app_id: "broker-app".to_owned(),
            permission: "systemd_scope".to_owned(),
            resource_scope: String::new(),
            reason: "should be denied".to_owned(),
        })
        .await
        .unwrap()
        .into_inner();
    let denied = broker
        .resolve_permission_request(ResolvePermissionRequestInput {
            request_id: req_deny.request_id,
            decision: PermissionDecision::Deny as i32,
            ttl_seconds: 0,
            resolved_by: "rill-shell".to_owned(),
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(denied.request.unwrap().status, "denied");
    assert_eq!(
        broker
            .launch(LaunchAppRequest {
                id: "broker-app".to_owned(),
                session_id: "s-explicit-deny".to_owned(),
                args: vec![],
                env: Default::default(),
                disable_mono_gecko: false,
                no_scope: true,
                no_sandbox: true,
            })
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );

    drop(app_client);
    drop(broker);
    let _ = shutdown_tx.send(());
    server.await.unwrap().unwrap();
}
