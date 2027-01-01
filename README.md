# Rill Bridge

Rill Bridge is the universal application runtime management infrastructure for **Rill OS** (a Rust-first, Arch Linux-based operating system targeting Windows, Linux, Android, and macOS application compatibility).

This repository provides the core Rust libraries, persistent SQLite registry, gRPC-over-UDS plugin host, Wine plugin and adapter, conformance suite, and `rill-bridge` developer CLI. The user-facing package manager (`rill-pkg`) lives in a separate repository.

> **Status:** Early development / integration milestone. Do not treat this repository as production-ready yet; see [Remaining Limitations](#remaining-limitations) below.

## Workspace Crates

- **`rill-bridge-api`**: Shared strongly-typed models (`AppId`, `RuntimeId`, `ApplicationRecord`, `ImportRequest`, `SessionRecord`), `plugin.toml` manifest schema, split capability traits, XDG directory layout, managed-root safety checks, and structured `BridgeError`.
- **`rill-bridge-proto`**: Public gRPC/Protobuf contract (`proto/rill/bridge/v1/bridge.proto`) with declarative `LaunchPlan` messages and protocol version negotiation.
- **`rill-bridge-plugin-host`**: Lazy `PluginSupervisor` (SHA-256 + permission trust gate, per-plugin `0700` socket dirs, drained stderr, `bwrap` sandboxing, health checks, exponential backoff, circuit breaker), non-blocking `JobManager`, `LaunchPlan` validation policy, host-side app `bwrap` + `systemd-run --user --scope` launcher, and session identity verification (`boot_id` + `process_start_time` + `InvocationID`).
- **`rill-bridge-registry`**: Persistent SQLite registry (`rusqlite` bundled, WAL mode) with versioned transactional migrations v1–v3 (`applications`, `sessions` with identity columns, `jobs`, `plugin_approvals`).
- **`rill-bridge-wine`**: Windows PE32/PE32+ header inspection (`pe.rs`), safe Wine runner detection (`detect.rs`), configurable runner path (`WineConfig` / `RILL_BRIDGE_WINE_RUNNER`), and diagnostics.
- **`rill-plugin-wine`**: Out-of-process gRPC-over-UDS Wine runtime plugin returning declarative `LaunchPlan`s and PE inspection reports.
- **`rill-bridge-core`**: Orchestration layer (`BridgeService`) uniting directory/file imports, SQLite registry, and the canonical plugin-based launch/stop/reattach pipeline.
- **`rill-bridge-cli`**: Developer CLI (`rill-bridge`) acting as a thin client of `rill-bridged` (or standalone with explicit flags), with `--json` output on `stdout` and `tracing` logs on `stderr`.
- **`rill-bridged`**: Persistent unprivileged per-user gRPC-over-UDS daemon (`$XDG_RUNTIME_DIR/rill-bridge/bridge.sock`, mode `0600` in a `0700` dir, same-user peer credential check) owning the registry, plugin discovery/supervisor, session reconciliation, job manager, and lifecycle event stream.
- **`rill-bridge-conformance`**: Reusable gRPC-over-UDS conformance suite and minimal reference plugin (`rill-plugin-reference`).

## Daemon & Plugin Discovery

`rill-bridged` exposes a separate host-facing gRPC API (`proto/rill/bridge/host/v1/host.proto`) and can be run under systemd:

```bash
install -Dm644 contrib/systemd/rill-bridged.service ~/.config/systemd/user/rill-bridged.service
systemctl --user daemon-reload
systemctl --user enable --now rill-bridged
```

Plugins are discovered (without execution or automatic trust) from:

1. `$XDG_DATA_HOME/rill-bridge/plugins` (or `~/.local/share/rill-bridge/plugins`)
2. `/usr/local/share/rill-bridge/plugins`
3. `/usr/share/rill-bridge/plugins`

Once a plugin is approved via `rill-bridged` (`ApprovePlugin` stores SHA-256, permissions, and approved runner paths in SQLite), launching requires no repeated flags:

```bash
rill-bridge launch my-app --disable-mono-gecko
rill-bridge events --json
```

Graceful shutdown (`SIGINT`/`SIGTERM` or `KillMode=process`) stops supervised plugins and removes `bridge.sock` without terminating running application scopes.

## Canonical Application Lifecycle

Both `rill-bridge launch <app-id>` and `rill-bridge plugin launch ...` run through the exact same host-enforced pathway (`BridgeService::launch_via_plugin`):

1. Validate `plugin.toml` without executing the plugin.
2. Verify the plugin binary's SHA-256 digest and approved permissions from SQLite (fail closed).
3. Spawn the plugin inside its own `bwrap` sandbox (default `SandboxMode::Required`) with a dedicated per-plugin `0700` socket directory and drained `stderr`.
4. Perform gRPC `Handshake` and request a declarative `LaunchPlan` (the plugin never spawns the app directly).
5. Validate plugin-supplied `command` (exact allowlist), environment (scrubbed host env + loader/Wine hijack denylist), permissions, and mounts (managed roots only, `target_path` must equal `host_path`).
6. Attach host-controlled mounts after validation:
   - Installed app directory (`<apps_dir>/<id>/`) mounted **read-only** (keeps DLLs, resources, and configs separate from writable user data).
   - Per-app writable data / Wine prefix (`<runtimes_dir>/<runtime>/<id>/`) mounted **read-write**.
7. Launch the app inside its own `bwrap` sandbox and `systemd-run --user --scope` (stripping `DBUS_SESSION_BUS_ADDRESS` inside the sandbox), logging stderr to `state_dir/logs/<session_id>.log` and probing for early exit.
8. Record session identity (`pid`, kernel `process_start_time`, `boot_id`, and systemd scope `InvocationID`) in SQLite for verified `sessions`, `stop`, and `reattach`.

Wine Mono/Gecko download suppression (`WINEDLLOVERRIDES=mscoree,mshtml=`) is **opt-in** via `--disable-mono-gecko` rather than globally enforced.

## Important Security Note

Per-application Wine prefixes provide **configuration separation**, **not** security isolation. Process isolation for plugins and launched apps is provided by `bwrap` (enabled by default unless opted out with `--no-sandbox`) and `systemd-run --user --scope` (enabled by default unless opted out with `--no-scope`).

## Build & Test

Requires a recent Rust toolchain (`edition = "2024"`), `protobuf-compiler` (`protoc`), and `bwrap` / `systemd-run` for sandboxed launches.

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo build --workspace
cargo test --workspace
```

## Full CLI Lifecycle

```bash
# Health check and runtime listing
rill-bridge doctor
rill-bridge runtimes --capabilities

# Inspect an executable using actual PE headers
rill-bridge inspect ./app-dir/app.exe

# Import a single executable OR a complete directory (preserves relative structure)
rill-bridge import ./app-dir --exe app.exe --id my-app --skip-env

# List and inspect registered applications
rill-bridge list
rill-bridge info my-app

# Approve a plugin binary (stores SHA-256 and requested permissions in SQLite)
rill-bridge plugin approve /path/to/plugin.toml --plugin-dir /path/to/plugin-dir

# Launch via the canonical plugin pipeline (bwrap + systemd scope enabled by default)
rill-bridge launch my-app \
  --manifest /path/to/plugin.toml \
  --plugin-dir /path/to/plugin-dir \
  --allow-runner /usr/bin/wine \
  --disable-mono-gecko

# List active sessions (all runtimes or filtered)
rill-bridge sessions
rill-bridge sessions wine

# Reattach surviving host-tracked sessions after plugin restart
rill-bridge plugin reattach /path/to/plugin.toml --plugin-dir /path/to/plugin-dir

# Stop a session (verifies boot_id, process_start_time, and scope InvocationID)
rill-bridge stop <session-id>
rill-bridge stop <session-id> --force

# Unregister an application (and optionally remove managed files + prefix)
rill-bridge remove my-app --purge-data
```

## Documentation

- [Unified Application Filesystem (Future Design Requirement)](docs/unified-app-filesystem.md) — planned cross-runtime logical filesystem layout (not implemented in `v0.1.0`).
- [AGENTS.md](AGENTS.md) — architecture boundaries and engineering rules.

## Remaining Limitations

- **Per-user daemon not implemented yet**: The CLI starts and stops supervised plugins per invocation; there is no long-running `rill-bridged` daemon yet.
- **No automatic plugin discovery registry**: `launch` still accepts explicit `--manifest`, `--plugin-dir`, and `--allow-runner` flags.
- **In-process `WineRuntime` still used for `inspect`/`import` metadata**: App launching goes through `rill-plugin-wine` and `BridgeService::launch_via_plugin`, while legacy `BridgeService::launch` remains in the library crate only for in-process mock-runtime unit tests.
- **Third-party multi-file GUI apps**: Verified on this host with Wine's built-in `notepad.exe` and multi-file directory import/launch tests (including companion DLLs/configs), but complex third-party Windows applications with custom installers, DirectX/DXVK, or anti-cheat have not been verified.
- **Out of scope**: GUI frontend, `rill-pkg`, MSI/EXE installer automation, Android/macOS/VM backends, GPU drivers, and ISO tooling.
