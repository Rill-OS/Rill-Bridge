# Unified Application Filesystem (Future Design Requirement)

> **Status:** Design requirement only — **not implemented** in Rill Bridge `v0.1.0`.

## Problem Statement

Today, each runtime exposes a different filesystem layout to applications:

- **Wine**: Windows drive letters (`C:\`, `Z:\`, `C:\Users\<name>\...`) backed by a per-app Wine prefix directory.
- **Native Linux / Flatpak**: POSIX paths (`/home/<name>/...`, XDG directories, portal-exposed paths).
- **Android**: Scoped storage (`/sdcard/`, app-private `/data/data/<pkg>/`).
- **macOS / Darling**: Darwin paths (`/Users/<name>/...`, `.app` bundles, `~/Library/...`).
- **Windows VM**: Guest-side filesystem accessed via virtiofs/9p/SMB shares.

Without a shared model, users and future `rill-pkg` tooling must reason separately about each runtime's internal paths when opening documents, configuring shared folders, backing up app data, or migrating between runtimes.

## Goals

1. **Single logical layout per application** managed by Rill Bridge:
   - `app://install/` — immutable, read-only application files (binaries, DLLs, assets, defaults).
   - `app://data/` — writable per-application user data, saves, and settings.
   - `app://cache/` — disposable runtime/application cache (safe to purge).
   - `user://documents/`, `user://downloads/`, etc. — explicitly approved host user locations.
2. **Runtime-agnostic permission mapping**: permissions in `plugin.toml` grant access to logical roots rather than raw host paths.
3. **Explicit translation layer at the runtime boundary**: each runtime plugin translates logical mounts into its native view (e.g., Wine drive mappings, Flatpak/bwrap binds, VM virtiofs shares, Android SAF/scoped roots).
4. **Safe backup, snapshot, and uninstall**: separating `install`, `data`, and `cache` keeps purging/upgrading deterministic across every backend.
5. **No silent host exposure**: unmapped host directories remain invisible inside the application sandbox.

## Non-Goals (for `v0.1.0`)

- No FUSE daemon or virtual filesystem implementation yet.
- No automatic path rewriting of arbitrary Windows registry entries or `.ini` files.
- No cross-runtime migration tooling yet.

## Integration Plan (Post-`v0.1.0`)

1. Define logical mount types in `rill-bridge-api` and `proto/rill/bridge/v1/bridge.proto` (`LaunchPlanMount` logical root identifiers).
2. Keep host validation authoritative: plugins request logical roots, the host resolves them strictly against XDG per-user directories and approved user grants.
3. Adopt incrementally per runtime plugin (Wine first, then native Linux/Flatpak, Android, Darling, and Windows VM).
