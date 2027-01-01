# Rill Bridge

Rill Bridge is the universal application runtime management infrastructure for **Rill OS** (a Rust-first, Arch Linux-based operating system targeting seamless Windows, Linux, Android, and macOS application compatibility).

This repository provides the core Rust libraries, persistent application registry, Wine runtime adapter, and `rill-bridge` developer CLI. The user-facing package manager (`rill-pkg`) lives in a separate repository.

## Workspace Crates

- **`rill-bridge-api`**: Shared strongly-typed models, extensible `RuntimeAdapter` trait, `plugin.toml` manifest schema, split capability traits, XDG directory layout, managed-root safety checks, and structured `BridgeError`.
- **`rill-bridge-proto`**: Public gRPC/Protobuf contracts (`proto/rill/bridge/v1/` and `v2/`) over Unix domain sockets with protocol version negotiation (`[v1, v2]`).
- **`rill-bridge-plugin-host`**: Lazy plugin supervisor (health checks, exponential backoff, circuit breaker), non-blocking async job manager (progress/log streaming, cancellation, deadlines), `systemd-run --user --scope` + `Reattach` session helpers, SHA-256 trust gate, and `bwrap` sandbox builder.
- **`rill-bridge-conformance`**: Reusable plugin conformance test suite and minimal `v1` reference plugin (`rill-plugin-reference`).
- **`rill-bridge-core`**: Runtime orchestration and application lifecycle management (`BridgeService`), structured for both the CLI and a future per-user daemon/IPC service.
- **`rill-bridge-registry`**: Persistent SQLite registry (`rusqlite` bundled) with versioned transactional schema migrations (`applications`, `sessions`, `jobs`, `plugin_approvals`).
- **`rill-bridge-wine`**: Windows runtime adapter using a configurable system Wine runner, real PE32/PE32+ header inspection, per-application Wine prefixes, and diagnostics.
- **`rill-bridge-cli`**: Developer CLI binary (`rill-bridge`) with machine-readable `--json` output and structured logging to `stderr`.

## Important Security Note

Per-application Wine prefixes provide **configuration separation**, **not** security isolation or sandboxing. Do not treat a Wine prefix as a security boundary.

## Implemented Features (Milestone 1)

- Extensible `RuntimeAdapter` contract ready for future Wine, native Linux, Flatpak, Android, Darling, and Windows VM backends.
- XDG-compliant per-user directory layout (`XDG_DATA_HOME/rill-bridge`, `XDG_CONFIG_HOME/rill-bridge`, `XDG_STATE_HOME/rill-bridge`, `XDG_CACHE_HOME/rill-bridge`).
- SQLite registry with schema migrations, duplicate ID prevention, `AppId`/`RuntimeId` validation, and timestamps.
- Safe managed-directory deletion checks that refuse paths outside Rill-managed roots and refuse symlink escapes.
- Real PE32/PE32+ executable header inspection (DOS `MZ`, `PE\0\0`, COFF machine/flags, optional header magic, subsystem, entry point RVA).
- Configurable Wine runner path via `--wine-runner` or `RILL_BRIDGE_WINE_RUNNER` (enabling future drop-in migration to Rill Wine).
- Actionable errors when Wine is missing — Rill Bridge never downloads or installs Wine automatically and never requires root.
- Structured logging via `tracing` (controlled via `RUST_LOG`).
- GitHub Actions workflow for formatting, Clippy, build, and tests.

## Build Instructions

Requires a recent Rust toolchain (`rustc` / `cargo`, edition 2024).

```bash
cargo build --workspace
```

To run checks:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

## CLI Usage

```bash
# Check environment, SQLite registry, and Wine availability
rill-bridge doctor

# List runtime backends (optionally with capability matrix)
rill-bridge runtimes
rill-bridge runtimes --capabilities

# Inspect an executable using actual binary headers
rill-bridge inspect ./application.exe

# Import a portable Windows executable into Rill-managed storage
rill-bridge import ./application.exe --id my-app

# Optional flags: --name "My App", --app-version 1.0, --no-copy, --skip-env

# List registered applications
rill-bridge list

# View detailed record for an application
rill-bridge info my-app

# Launch an application (arguments after `--` are forwarded)
rill-bridge launch my-app
rill-bridge launch my-app -- --flag value

# Unregister an application (optionally delete managed copy and Wine prefix)
rill-bridge remove my-app
rill-bridge remove my-app --purge-data
```

Add `--json` to any command for machine-readable JSON output on `stdout` (logs go to `stderr`).

### Environment Overrides

- `RILL_BRIDGE_DATA_DIR` / `--data-dir <PATH>`: Override the base data directory.
- `RILL_BRIDGE_WINE_RUNNER` / `--wine-runner <PATH>`: Select a custom Wine executable (e.g. a future Rill Wine build).
- `RUST_LOG`: Control structured logging verbosity (default: `warn`).

## Testing & Fixtures

Minimal original PE32/PE32+ fixtures live under `crates/rill-bridge-wine/tests/fixtures/` for real header parsing verification without bundling third-party Windows binaries.

Tests that require a host Wine installation are marked with `#[ignore = "requires Wine installed on host"]`. On systems with Wine installed, run them with:

```bash
cargo test --workspace -- --ignored
```

## Current Limitations & Out of Scope

- Wine is the only implemented runtime adapter in Milestone 1.
- MSI and complex EXE installer automation are not implemented.
- No graphical UI, background daemon, or IPC service yet.
- The committed minimal PE fixtures contain valid PE/COFF headers for parser/inspection tests only; they are not runnable GUI/console programs under Wine (a full runnable fixture requires a Windows cross-compiler such as `x86_64-w64-mingw32-gcc`).
- No Android, macOS/Darling, native Linux, Flatpak, or VM backends yet.
