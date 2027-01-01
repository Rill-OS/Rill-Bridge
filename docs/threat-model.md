# Rill-Bridge Threat Model & Permission Broker Architecture

> **Honesty notice:** Rill-Bridge reduces risk through defense-in-depth using standard Linux primitives (`SO_PEERCRED`, `/proc/<pid>/cgroup`, `bubblewrap`, `systemd-run --user --scope`, SHA-256 verification, strict `LaunchPlan` validation, and scrubbed environments). **It does not claim zero vulnerabilities.**

## 1. Threat Actors & Attack Scenarios

| Threat Class | Attacker Capability | Primary Mitigations in Rill-Bridge |
| --- | --- | --- |
| **Malicious application** | Arbitrary code execution inside the app's `bwrap` sandbox and `systemd` scope (`rill-app-<id>.scope`). May try to read secrets, escape into the host, or call `rill-bridged` to self-grant permissions. | `bwrap` namespaces (`--unshare-pid/ipc/uts`, `--die-with-parent`, `--new-session`), scrubbed environment (`env_clear()`), read-only host mounts, deny-by-default per-app policies, `bridge.sock` cannot mutate policies, `/proc/<pid>/cgroup` classifies `rill-app-*.scope` callers as `CallerKind::Application` even on `admin.sock`. |
| **Malicious runtime plugin** | Arbitrary code execution inside the plugin sandbox. May return forged `LaunchPlan`s (`command = "/bin/sh"`, `LD_PRELOAD`, `WINELOADER`, overlapping/shadowing mounts, unapproved permissions). | Plugin runs in its own `bwrap` sandbox with cleared environment and SHA-256 binary verification before spawn. Host validates every `LaunchPlan` against approved runners, host-authoritative mount precedence (`resolve_effective_mounts`), environment allowlist/denylist, and the intersection of plugin-approved and app-granted permissions. |
| **Compromised package** | Supplies a tampered executable, malicious companion DLL, or updated plugin binary with altered permissions or hash. | Plugins are hash-pinned in SQLite (`approved_sha256`); hash mismatch or unapproved new permission fails closed before spawn. Imported app files are copied into managed directories under XDG data dirs with `ensure_within_managed_root` safety checks; removing an app never deletes original source files. |
| **Untrusted IPC client** | Different-UID local user, or **same-UID** process (including a sandboxed app or compromised helper) connecting to `$XDG_RUNTIME_DIR/rill-bridge/`. | `0700` runtime dir and `0600` sockets (`bridge.sock` and `admin.sock`), `flock` single-instance lock, `SO_PEERCRED` UID match on every connection. **Same-UID alone is not authorization:** `bridge.sock` (`SocketRole::Unprivileged`) rejects `UpdateAppPolicy`, `ResolvePermissionRequest`, `RevokePermission`, `ApprovePlugin`, and `RemoveApp` with `PERMISSION_DENIED`. |
| **Malformed inputs** | Truncated/corrupted PE headers, malformed `plugin.toml`, path traversal (`..`), null bytes, control chars, oversized strings, bad session IDs. | Checked arithmetic/bounds in PE parser, declarative manifest validation without executing plugin binaries, strict `validate_session_id`, `validate_resource_scope`, `validate_request_reason`, `AppId`/`RuntimeId` character allowlists, bounded stderr/log readers (`4 KiB` chunked pump + live rotation). |

## 2. Authorization Boundary (`bridge.sock` vs. `admin.sock`)

```text
  App / Unprivileged Client             Rill-Security / Rill-Shell / CLI Admin
  (may be inside rill-app-*.scope)      (outside any rill-app-*.scope)
             |                                         |
             v                                         v
     bridge.sock (0600)                        admin.sock (0600)
     SocketRole::Unprivileged                  SocketRole::BrokerAdmin
             |                                         |
             +-------------------+---------------------+
                                 |
                    SO_PEERCRED UID check +
                    /proc/<pid>/cgroup check
                                 |
                                 v
      CallerKind::Application    |  CallerKind::Unprivileged  |  CallerKind::BrokerAdmin
      (any socket, inside        |  (bridge.sock, not in      |  (admin.sock, same UID,
       rill-app-*.scope)         |   app scope)               |   not in app scope)
                                 |                            |
      - RequestPermission (OK)   |  - RequestPermission (OK)  |  - ALL Broker/Admin RPCs:
      - Read-only / Launch (OK)  |  - Read-only / Launch (OK) |    * UpdateAppPolicy
      - Mutate policy (DENIED)   |  - Mutate policy (DENIED)  |    * ResolvePermissionRequest
      - Resolve request (DENIED) |  - Resolve request (DENIED)|    * RevokePermission
      - Approve plugin (DENIED)  |  - Approve plugin (DENIED) |    * ApprovePlugin
      - Remove app (DENIED)      |  - Remove app (DENIED)     |    * RemoveApp
```

**Why same-UID alone is insufficient:** Under a standard Linux desktop session, all user apps run as the same UID (`1000`). Relying solely on `SO_PEERCRED.uid == geteuid()` lets any compromised app impersonate the user and call `UpdateAppPolicy` or `ApprovePlugin`. Separating `bridge.sock` from `admin.sock` and checking `/proc/<pid>/cgroup` for `rill-app-*.scope` removes self-approval from the app-facing surface and prevents apps inside managed scopes from mutating policies even if they locate `admin.sock`.

## 3. Permission Broker API (`Rill-Security` & `Rill-Shell` Integration)

The host gRPC service (`proto/rill/bridge/host/v1/host.proto`) separates **requests** from **resolutions**:

- **`RequestPermission`** (unprivileged / app-callable): records a `Pending` row in `permission_requests` and emits `LIFECYCLE_EVENT_KIND_PERMISSION_REQUESTED`. **Never grants permission.**
- **`ListPermissionRequests`** / **`ListPermissionGrants`**: allows `Rill-Shell` / `Rill-Security` / CLI to inspect pending requests and grant/denial audit history.
- **`ResolvePermissionRequest`** (broker/admin-only via `admin.sock`): atomically transitions a `Pending` request to one of:
  - `PERMISSION_DECISION_DENY`: records explicit denial (`grant_kind = denied`). Explicit denial overrides any active grant and strips the permission from `app_policies`.
  - `PERMISSION_DECISION_TEMPORARY`: grants until `now + ttl_seconds` (`expires_future_launches_only = true`). TTL expiry blocks **future launches** automatically and does **not** terminate or revoke already-running sessions or open handles.
  - `PERMISSION_DECISION_PERSISTENT`: durable grant in SQLite until revoked.
- **`RevokePermission`** (broker/admin-only via `admin.sock`): marks matching active grants with `revoked_at` (preserving audit trail), removes permission-wide grants from `app_policies`, emits `LIFECYCLE_EVENT_KIND_PERMISSION_REVOKED`, and returns `future_launches_blocked = true`, `running_sessions_affected`, `restart_required`, and `affected_sessions`.
- **No silent broadening of resource-specific grants**: `resource_scope` is validated against `..` traversal, null bytes, control characters, and a 512-byte limit. Because the current `bubblewrap` runtime enforces coarse permission-level mounts/flags, `ResolvePermissionRequest` **refuses** `TEMPORARY` and `PERSISTENT` grants when `resource_scope` is set (denying is allowed), and `BridgeDaemon::launch` never promotes a `resource_scope`-bound grant to permission-wide access.
- **Anti-spam protection**: `RequestPermission` rejects duplicate pending requests for the same `(app_id, permission, resource_scope)` (`ALREADY_EXISTS`) and enforces a per-app sliding-window rate limit (`5` requests per `60s`, returning `RESOURCE_EXHAUSTED`).
- **Caller binding**: `CallerKind::Unknown` (missing PID or unreadable/empty `/proc/<pid>/cgroup`) fails closed on **both** privileged RPCs and `RequestPermission`. `CallerKind::Application` callers have `RequestPermission` strictly bound to their authenticated `rill-app-<session_id>.scope` session record; spoofed `app_id` values are rejected with `PERMISSION_DENIED`.
- **Mandatory isolation**: untrusted/unprivileged callers cannot disable systemd scope tracking (`no_scope`) or sandboxing (`no_sandbox`); both require `CallerKind::BrokerAdmin` on `admin.sock` (and `no_sandbox` additionally requires persisted `allow_unsandboxed == true`).

Effective permissions evaluated at launch time:
```text
effective = ((app_policy.permissions ∪ active_grants) \ active_denials) ∩ plugin.approved_permissions
```

## 4. Dynamic vs. Restart-Required Enforcement

| Permission | Enforced How | Grant Takes Effect | Revocation Takes Effect | Already-Open FDs / Handles |
| --- | --- | --- | --- | --- |
| `network` | `bwrap --unshare-net` (launch time) | Next launch (restart required) | Next launch (restart required) | Existing sockets remain open until scope stops. |
| `gpu` | `bwrap` DRM device bind mounts | Next launch (restart required) | Next launch (restart required) | Existing DRM FDs remain usable until scope stops. |
| `audio` | `bwrap` PipeWire/Pulse socket mount | Next launch (restart required) | Next launch (restart required) | Existing audio streams/FDs remain open until scope stops. |
| `home_read` / `home_write` | `bwrap` bind mount | Next launch (restart required) | Next launch (restart required) | Existing file descriptors remain open until scope stops. |
| `display_x11` | `bwrap` `/tmp/.X11-unix` mount | Next launch (restart required) | Next launch (restart required) | Existing X11 connection remains open until scope stops. |
| `display_wayland` | `bwrap` Wayland socket mount | Next launch (restart required) | Next launch (restart required) | Existing Wayland connection remains open until scope stops. |
| `usb` | Device access at launch time | Next launch (restart required) | Next launch (restart required) | Existing USB handles remain open until scope stops. |
| `systemd_scope` | `systemd-run --user --scope` wrapper | Next launch (restart required) | Next launch (restart required) | Existing scope persists until stopped. |

**Important:** In Linux, revoking a permission record in SQLite does **not** revoke already-open file descriptors, sockets, or device handles inside a running process. `RevokePermission` therefore returns `restart_required = true` and lists all `affected_sessions`. Complete revocation requires stopping or restarting those sessions (future integration with `Rill-Security` can add compositor-level Wayland/PipeWire revocation and Landlock/nftables enforcement).

## 5. Demonstrated Properties, Known Limitations & Remaining Attack Surface

### Demonstrated in Automated Tests
- `bridge.sock` same-UID caller is denied `UpdateAppPolicy`, `ResolvePermissionRequest`, `RevokePermission`, `ApprovePlugin`, and `RemoveApp` (`security_auth_boundary.rs`).
- `RequestPermission` creates a `pending` record without granting permission (`security_auth_boundary.rs`).
- Temporary grants allow launch before TTL expiry and block after TTL expiry (`security_auth_boundary.rs`).
- Explicit `Deny` blocks launch and overrides legacy `app_policies` grants (`security_auth_boundary.rs`).
- `RevokePermission` marks grants revoked, preserves audit history, and reports `restart_required = true` when an app session is active (`security_auth_boundary.rs`).
- Cgroup classifier detects `rill-app-*.scope` across systemd slice paths (`security_auth_boundary.rs`).
- Deterministic fuzz tests exercise `AppId`, `RuntimeId`, `PluginPermission`, `validate_resource_scope`, `validate_request_reason`, `PluginManifest::parse_toml`, and `parse_pe_bytes` (2,048 mutated/truncated PE inputs) with zero panics.

### Known Limitations, Remaining Same-UID Limits & Future `Rill-Security` Requirements
1. **Unprivileged same-UID host processes outside `rill-app-*.scope`:** Any malicious native process running directly as the same user (not inside a `rill-app-*.scope` cgroup) can still connect to `admin.sock` because both sockets live under the same UID (`0600`). Same-UID separation is therefore **not** complete protection against arbitrary user-session malware.
2. **Future `Rill-Security` integration requirements** (no custom privileged daemon is built in Rill-Bridge yet):
   - Separate privileged broker UID or polkit/system-service attestation (`pidfd` + binary signature verification) to protect `admin.sock` from arbitrary same-UID host malware.
   - Trusted compositor-owned `Rill-Shell` permission dialog so apps cannot spoof or clickjack approval prompts.
   - Fine-grained kernel/proxy enforcement (Landlock rulesets, per-path bind mounts, nftables/egress proxy) before enabling `resource_scope` grants.
   - Dynamic revocation hooks (Wayland/PipeWire compositor revocation or controlled scope termination) for already-open file descriptors and device handles.
3. **TOCTOU between plugin hash check and exec:** Plugin SHA-256 verification runs before `bwrap` spawns the binary. If a same-UID attacker can write to the plugin directory, they could race the swap. Future hardening should open an immutable `O_RDONLY` fd and pass it via `execveat` / `memfd_create`.
4. **Live RustSec auditing (`cargo-audit` / `cargo-deny`) and coverage-guided fuzzing (`cargo-fuzz`):** Configured in `.github/workflows/ci.yml` and `deny.toml`. Neither tool was installed on the local development host, so deterministic in-process mutation fuzzing was run locally.
5. **X11 isolation:** Granting `display_x11` exposes the X11 socket, which inherently lacks strong client isolation (keylogging/screen reading). Prefer `display_wayland` where possible.
6. **Wine prefixes are not security sandboxes:** Configuration separation only; security isolation comes from `bubblewrap` and host-side `LaunchPlan` validation.
