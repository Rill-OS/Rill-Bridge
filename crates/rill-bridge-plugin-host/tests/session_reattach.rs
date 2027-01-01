use std::time::Duration;

use chrono::Utc;
use tokio::sync::oneshot;

use rill_bridge_api::{AppId, RuntimeId, SessionRecord, SessionState};
use rill_bridge_conformance::reference::serve_unix_socket;
use rill_bridge_plugin_host::{
    connect_unix_socket, read_boot_id, read_proc_start_time, reattach_active_sessions,
    unit_name_for_session,
};
use rill_bridge_proto::v1::ListSessionsRequest;
use rill_bridge_proto::v1::runtime_core_client::RuntimeCoreClient;
use rill_bridge_registry::SqliteRegistry;

#[tokio::test]
async fn restarted_plugin_reattaches_host_tracked_sessions_from_sqlite() {
    let registry = SqliteRegistry::open_in_memory().unwrap();
    let rt = RuntimeId::parse("reference").unwrap();
    let my_pid = std::process::id();
    let session = SessionRecord {
        session_id: "surviving-session-1".to_owned(),
        app_id: AppId::parse("notepad-app").unwrap(),
        runtime_id: rt.clone(),
        unit_name: unit_name_for_session("surviving-session-1"),
        pid: Some(my_pid),
        process_start_time: read_proc_start_time(my_pid),
        boot_id: read_boot_id(),
        scope_invocation_id: None,
        state: SessionState::Running,
        started_at: Utc::now(),
        ended_at: None,
        exit_code: None,
    };
    registry.upsert_session(&session).unwrap();

    // Simulate a freshly restarted plugin process with empty in-memory state.
    let tmp = tempfile::tempdir().unwrap();
    let socket = tmp.path().join("reference-restarted.sock");
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server_socket = socket.clone();
    let server = tokio::spawn(async move {
        serve_unix_socket(&server_socket, async move {
            let _ = shutdown_rx.await;
        })
        .await
    });

    for _ in 0..50 {
        if socket.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Confirm restarted plugin starts empty.
    let ch = connect_unix_socket(&socket).await.unwrap();
    let mut client = RuntimeCoreClient::new(ch);
    let before = client
        .list_sessions(ListSessionsRequest {})
        .await
        .unwrap()
        .into_inner()
        .sessions;
    assert!(before.is_empty());

    // Host replays active sessions from SQLite via Reattach.
    let active = registry.list_active_sessions_for_runtime(&rt).unwrap();
    assert_eq!(active.len(), 1);
    let outcomes = reattach_active_sessions(&socket, &active).await.unwrap();
    assert_eq!(outcomes.len(), 1);
    assert!(outcomes[0].attached);

    // Restarted plugin now tracks the surviving session.
    let after = client
        .list_sessions(ListSessionsRequest {})
        .await
        .unwrap()
        .into_inner()
        .sessions;
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].session_id, "surviving-session-1");
    assert_eq!(after[0].unit_name, "rill-app-surviving-session-1.scope");

    let _ = shutdown_tx.send(());
    server.await.unwrap().unwrap();
}
