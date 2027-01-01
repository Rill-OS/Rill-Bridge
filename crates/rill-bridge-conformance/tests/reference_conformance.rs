use std::path::Path;
use std::time::Duration;

use tokio::sync::oneshot;

use rill_bridge_api::{PluginCapability, PluginManifest, ProtocolRange};
use rill_bridge_conformance::reference::serve_unix_socket;
use rill_bridge_conformance::run_conformance_suite;

#[test]
fn reference_plugin_manifest_is_valid() {
    let manifest_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("reference-plugin/plugin.toml");
    let manifest = PluginManifest::from_file(&manifest_path).expect("manifest must be valid");
    assert_eq!(manifest.id.as_str(), "reference");
    assert!(manifest.has_capability(PluginCapability::Core));
    assert!(manifest.is_compatible_with(&ProtocolRange::new(1, 1)));
}

#[tokio::test]
async fn reference_plugin_passes_full_conformance_suite() {
    let tmp = tempfile::tempdir().unwrap();
    let socket = tmp.path().join("reference.sock");

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server_socket = socket.clone();
    let server_task = tokio::spawn(async move {
        serve_unix_socket(&server_socket, async move {
            let _ = shutdown_rx.await;
        })
        .await
    });

    // Wait briefly for the Unix socket file to appear.
    for _ in 0..50 {
        if socket.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(socket.exists(), "reference plugin socket was not created");

    let report = run_conformance_suite(&socket)
        .await
        .expect("conformance suite failed to execute");

    let _ = shutdown_tx.send(());
    server_task
        .await
        .expect("server task panicked")
        .expect("server returned error");

    assert_eq!(report.plugin_id, "reference");
    assert_eq!(
        report.negotiated_protocol_version, 1,
        "v1-only reference plugin should negotiate v1 with a v2-capable host"
    );
    assert_eq!(report.checks.len(), 7);
    for check in &report.checks {
        assert!(
            check.passed,
            "conformance check '{}' failed: {}",
            check.name, check.detail
        );
    }
    assert!(report.all_passed());
    assert!(
        !socket.exists(),
        "socket file should be removed on shutdown"
    );
}
