# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.2.x` (`main`) | Yes |
| `0.1.x` | Security fixes backported on best-effort basis |

## Reporting a Vulnerability

**Please do not open public GitHub issues for security vulnerabilities.**

To report a vulnerability privately:

1. Use **GitHub Security Advisories** (`Security` → `Report a vulnerability` on `Rill-OS/Rill-Bridge`).
2. Include, if possible:
   - Affected crate, commit/version, and environment (kernel, `bwrap`, `systemd`, Wine version).
   - Minimal reproduction steps using harmless local fixtures.
   - Impact assessment (privilege escalation, sandbox escape, permission bypass, memory disclosure, DoS).

We aim to acknowledge reports within **72 hours** and provide a remediation plan or fix timeline as soon as the issue is triaged. Please allow reasonable time for a fix before public disclosure.

## Security Model & Scope

Rill-Bridge uses defense-in-depth built on standard Linux primitives (`SO_PEERCRED`, `/proc/<pid>/cgroup`, `bubblewrap`, `systemd-run --user --scope`, SHA-256 plugin verification, strict `LaunchPlan` validation, scrubbed environments, and separate `bridge.sock` / `admin.sock` sockets).

Detailed threat modeling, trust boundaries, and enforcement semantics are documented in [docs/threat-model.md](docs/threat-model.md).

## Known Limitations

Rill-Bridge **does not claim zero vulnerabilities or complete protection against malware**. Key known limitations:

- **Same-UID host processes outside `rill-app-*.scope`** can still reach `admin.sock` because both sockets share the user's UID (`0600`). Full isolation from arbitrary same-UID malware requires future `Rill-Security` integration (separate privileged broker UID or polkit/signed-caller attestation).
- **No dynamic revocation of already-open handles**: revoking a permission immediately blocks **future launches**, while already-running sessions retain existing bind mounts, sockets, and file/device handles until stopped or restarted.
- **Temporary grant expiry applies to future launches only**: TTL expiry does not terminate running sessions.
- **Resource-specific grants are not yet enforced**: `ResolvePermissionRequest` refuses `TEMPORARY` and `PERSISTENT` grants carrying `resource_scope` rather than silently broadening them to permission-wide access.
- **TOCTOU window on plugin binary verification**: plugin SHA-256 is verified before `bwrap` execution rather than executing an immutable opened file descriptor (`execveat` / `memfd_create`).
- **X11 isolation**: granting `display_x11` exposes the X11 socket, which lacks strong client isolation compared to Wayland.
- **Wine prefixes are not sandboxes**: prefixes provide configuration separation only; isolation comes from `bubblewrap` and host-side `LaunchPlan` validation.
- **Informational advisory**: `chrono` (`RUSTSEC-2026-0543`, unmaintained, no CVE) is currently tracked in `deny.toml` for future migration to `jiff` or `time`.
