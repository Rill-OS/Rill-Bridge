use std::path::Path;

use rill_bridge_api::{Architecture, ExecutableKind, RuntimeAdapter, RuntimeId};
use rill_bridge_wine::{WineConfig, WineRuntime};

fn fixture_path(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

#[test]
fn inspects_committed_pe32plus_x64_cui_fixture() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime = WineRuntime::new(WineConfig::new(tmp.path().join("prefixes")));
    let path = fixture_path("minimal_pe32plus_x64_cui.exe");

    assert!(runtime.can_inspect(&path));
    let report = runtime.inspect(&path).unwrap();
    assert_eq!(report.kind, ExecutableKind::WindowsPe32Plus);
    assert_eq!(report.architecture, Architecture::X86_64);
    assert_eq!(report.subsystem.as_deref(), Some("windows_cui"));
    assert!(report.is_64bit);
    assert!(!report.is_dll);
    assert_eq!(report.suggested_runtime, Some(RuntimeId::wine()));
}

#[test]
fn inspects_committed_pe32_x86_gui_fixture() {
    let tmp = tempfile::tempdir().unwrap();
    let runtime = WineRuntime::new(WineConfig::new(tmp.path().join("prefixes")));
    let path = fixture_path("minimal_pe32_x86_gui.exe");

    assert!(runtime.can_inspect(&path));
    let report = runtime.inspect(&path).unwrap();
    assert_eq!(report.kind, ExecutableKind::WindowsPe32);
    assert_eq!(report.architecture, Architecture::X86);
    assert_eq!(report.subsystem.as_deref(), Some("windows_gui"));
    assert!(!report.is_64bit);
    assert!(!report.is_dll);
}

#[test]
fn missing_wine_reports_actionable_diagnostics() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = WineConfig::new(tmp.path().join("prefixes"))
        .with_runner_path("rill-missing-wine-runner-for-test");
    let runtime = WineRuntime::new(cfg);

    let diag = runtime.diagnostics();
    assert!(!diag.healthy);
    assert!(
        diag.checks
            .iter()
            .any(|c| c.name == "wine_runner" && c.message.contains("Install Wine"))
    );
}
