# AGENTS.md — Rill Bridge Architecture & Boundaries

This repository (`Rill-OS/Rill-Bridge`) implements the universal application runtime management infrastructure for **Rill OS**.

## Repository Boundaries

- **Belongs here**: Runtime contracts, application models, persistent SQLite registry, runtime orchestration, runtime adapters (currently Wine), and the `rill-bridge` developer CLI.
- **Does NOT belong here**: The user-facing package manager (`rill-pkg` lives in its own repository), GUI apps, Wine source modifications/forks, distribution ISO tooling, or kernel/GPU drivers.

## Workspace Layout

- `crates/rill-bridge-api`: Shared strongly-typed models (`AppId`, `RuntimeId`, `ApplicationRecord`, `InspectionReport`, `DoctorReport`, etc.), declarative plugin manifest schema (`PluginManifest`), split capability traits (`CoreCapability` + optional capabilities), XDG path helpers, managed-root safety checks, structured `BridgeError`, and the extensible `RuntimeAdapter` trait.
- `crates/rill-bridge-proto`: Public gRPC/Protobuf contracts (`proto/rill/bridge/v1/bridge.proto`, `proto/rill/bridge/v2/bridge.proto`) compiled with `tonic-build`, supporting current (`v2`) and previous (`v1`) protocol versions.
- `crates/rill-bridge-registry`: Persistent SQLite registry (`SqliteRegistry`) with transactional schema migrations (`schema_migrations`), including `applications`, `sessions`, `jobs`, and `plugin_approvals`.
- `crates/rill-bridge-plugin-host`: Out-of-process plugin host featuring lazy `PluginSupervisor` (health checks, exponential backoff, circuit breaker), non-blocking `JobManager` (per-job cancellation/deadlines/streaming), `systemd-run --user --scope` + `Reattach` helpers, SHA-256 trust verification, and `bwrap` sandbox builder.
- `crates/rill-bridge-conformance`: Reusable gRPC-over-UDS conformance test suite and minimal `v1` reference plugin (`rill-plugin-reference`) proving backward compatibility with the `v2`-capable host.
- `crates/rill-bridge-wine`: Initial Windows runtime adapter (`WineRuntime`) with real PE32/PE32+ header inspection (`pe.rs`), safe Wine runner detection (`detect.rs`), configurable runner path (`WineConfig` / `RILL_BRIDGE_WINE_RUNNER`), per-application Wine prefix lifecycle, and diagnostics.
- `crates/rill-bridge-core`: Orchestration layer (`BridgeService`) connecting the registry and runtime adapters. Contains no Wine-specific logic beyond registering the default `WineRuntime` adapter in `BridgeService::open`.
- `crates/rill-bridge-cli`: Developer CLI binary (`rill-bridge`) with `--json` output and structured logging to stderr via `tracing`.

## Engineering Rules

1. **No shell interpolation**: Spawn processes directly via `std::process::Command` with explicit argument slices.
2. **Never require root**: All state, app copies, and runtime environments live under XDG per-user directories.
3. **Managed path safety**: Always validate destructive filesystem operations with `ensure_within_managed_root`. Never delete files outside Rill-managed directories or follow symlinks out of a managed root.
4. **Honest isolation terminology**: Wine prefixes provide *configuration separation*, **not** security isolation or sandboxing. Do not describe them as sandboxes.
5. **Actionable errors**: Never auto-download or auto-install Wine. Missing dependencies must return clear errors with remediation steps.
6. **Extensible runtime contract**: New backends (native Linux, Flatpak, Android, Darling, Windows VM) should implement `RuntimeAdapter` and register with `BridgeService` without changing core models or registry schema.
7. **Testing**: Keep unit/integration tests green without requiring Wine. Mark host-Wine tests with `#[ignore = "requires Wine installed on host"]`.
