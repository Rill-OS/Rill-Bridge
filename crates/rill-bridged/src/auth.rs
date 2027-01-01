//! Peer authentication and caller authorization boundary for `rill-bridged`.
//!
//! Same-UID `SO_PEERCRED` verification alone is **not** treated as authorization
//! to approve plugins or mutate application permissions. Privileged RPCs require:
//! 1. Connection on the dedicated `admin.sock` (mode `0600`), **and**
//! 2. Matching effective UID (`SO_PEERCRED`), **and**
//! 3. Verifiable peer PID whose `/proc/<pid>/cgroup` is readable, non-empty, and
//!    **not** inside any managed `rill-app-*.scope` cgroup.
//!
//! Any unknown or unverifiable caller identity (`CallerKind::Unknown`) fails closed
//! and **never** receives administrative privileges.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{UnixListener, UnixStream};
use tonic::Status;
use tonic::transport::server::Connected;
use tracing::warn;

/// Derives the sibling `admin.sock` path for a given `bridge.sock` path.
pub fn admin_socket_for(bridge_socket: &Path) -> PathBuf {
    match bridge_socket.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join("admin.sock"),
        _ => PathBuf::from("admin.sock"),
    }
}

/// Which listener socket accepted a client connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketRole {
    /// App-facing / unprivileged socket (`bridge.sock`). Cannot approve or mutate policies.
    Unprivileged,
    /// Trusted broker/admin socket (`admin.sock`) for `Rill-Security`, `Rill-Shell`, and CLI admin.
    BrokerAdmin,
}

/// Effective authorization classification assigned to an IPC connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallerKind {
    /// Trusted same-UID broker/admin verified outside any managed application scope.
    BrokerAdmin,
    /// Same-UID caller connected on `bridge.sock`, verified outside any app scope.
    /// Cannot mutate policies, approve plugins, or disable isolation.
    Unprivileged,
    /// Caller originating from inside a managed `rill-app-*.scope` cgroup.
    /// Untrusted regardless of which socket was reached.
    Application,
    /// Peer PID missing or `/proc/<pid>/cgroup` unreadable/empty. Fails closed on
    /// privileged RPCs and application-bound permission requests.
    Unknown,
}

/// Result of inspecting a peer's `/proc/<pid>/cgroup`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CgroupCheck {
    /// Verified membership inside a managed `rill-app-*.scope`.
    AppScope(String),
    /// Verified readable, non-empty cgroup file with no `rill-app-*.scope` segment.
    NonAppScope,
    /// PID unavailable or `/proc/<pid>/cgroup` unreadable or empty (unverifiable).
    Unknown,
}

/// Connection-scoped identity attached via `tonic::Request::extensions()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerContext {
    pub uid: u32,
    pub pid: Option<u32>,
    pub caller_kind: CallerKind,
    pub app_scope: Option<String>,
}

/// Parses `/proc/<pid>/cgroup` contents and returns the managed application scope
/// name (e.g. `rill-app-my-app.scope`) if the process belongs to one.
pub fn detect_app_scope_from_cgroup(cgroup_contents: &str) -> Option<String> {
    for line in cgroup_contents.lines() {
        let path_part = line.split(':').nth(2).unwrap_or(line);
        for segment in path_part.split('/') {
            if segment.starts_with("rill-app-") && segment.ends_with(".scope") {
                return Some(segment.to_owned());
            }
        }
    }
    None
}

/// Extracts the session ID encoded in a managed unit name `rill-app-<session_id>.scope`.
pub fn session_id_from_app_scope(scope: &str) -> Option<&str> {
    scope
        .strip_prefix("rill-app-")
        .and_then(|s| s.strip_suffix(".scope"))
        .filter(|s| !s.is_empty())
}

/// Reads and classifies `/proc/<pid>/cgroup` for a live peer PID.
/// Returns [`CgroupCheck::Unknown`] if PID is absent, file is unreadable, or empty.
pub fn inspect_peer_cgroup(pid: Option<u32>) -> CgroupCheck {
    let Some(pid) = pid else {
        return CgroupCheck::Unknown;
    };
    let Ok(contents) = fs::read_to_string(format!("/proc/{pid}/cgroup")) else {
        return CgroupCheck::Unknown;
    };
    if contents.trim().is_empty() {
        return CgroupCheck::Unknown;
    }
    match detect_app_scope_from_cgroup(&contents) {
        Some(scope) => CgroupCheck::AppScope(scope),
        None => CgroupCheck::NonAppScope,
    }
}

/// Pure caller classification helper so negative-authorization tests can verify
/// every combination including missing/unverifiable peer identities.
pub fn classify_peer(role: SocketRole, cgroup: CgroupCheck) -> (CallerKind, Option<String>) {
    match cgroup {
        CgroupCheck::AppScope(scope) => (CallerKind::Application, Some(scope)),
        CgroupCheck::Unknown => (CallerKind::Unknown, None),
        CgroupCheck::NonAppScope => match role {
            SocketRole::BrokerAdmin => (CallerKind::BrokerAdmin, None),
            SocketRole::Unprivileged => (CallerKind::Unprivileged, None),
        },
    }
}

/// Enforces that an incoming RPC originates from a verified, trusted broker/admin caller.
/// Fails closed if `PeerContext` is absent, unknown/unverifiable, inside an app scope,
/// or connected on the unprivileged `bridge.sock`.
#[allow(clippy::result_large_err)]
pub fn require_broker_admin<T>(req: &tonic::Request<T>) -> Result<PeerContext, Status> {
    let ctx = req
        .extensions()
        .get::<PeerContext>()
        .cloned()
        .ok_or_else(|| {
            Status::permission_denied("missing peer authorization context; failing closed")
        })?;
    match ctx.caller_kind {
        CallerKind::BrokerAdmin => Ok(ctx),
        CallerKind::Unknown => Err(Status::permission_denied(
            "privileged RPC refused: caller identity could not be verified (missing PID or unreadable cgroup); failing closed",
        )),
        CallerKind::Application => Err(Status::permission_denied(format!(
            "privileged RPC refused: caller originates inside managed application scope '{}'",
            ctx.app_scope.as_deref().unwrap_or("unknown")
        ))),
        CallerKind::Unprivileged => Err(Status::permission_denied(
            "privileged RPC refused: requires trusted broker/admin socket (admin.sock); same-UID verification on bridge.sock is not authorization",
        )),
    }
}

/// `UnixStream` wrapper carrying verified [`PeerContext`] into `tonic` handlers.
pub struct PeerUnixStream {
    stream: UnixStream,
    context: PeerContext,
}

impl Connected for PeerUnixStream {
    type ConnectInfo = PeerContext;

    fn connect_info(&self) -> Self::ConnectInfo {
        self.context.clone()
    }
}

impl AsyncRead for PeerUnixStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for PeerUnixStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// Incoming Unix stream wrapper enforcing same-UID `SO_PEERCRED` verification and
/// classifying callers by socket role and `/proc/<pid>/cgroup` scope membership.
pub struct AuthorizedIncoming {
    listener: UnixListener,
    expected_uid: u32,
    role: SocketRole,
}

impl AuthorizedIncoming {
    pub fn new(listener: UnixListener, expected_uid: u32, role: SocketRole) -> Self {
        Self {
            listener,
            expected_uid,
            role,
        }
    }
}

impl tokio_stream::Stream for AuthorizedIncoming {
    type Item = Result<PeerUnixStream, io::Error>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        loop {
            match this.listener.poll_accept(cx) {
                Poll::Ready(Ok((stream, _addr))) => match stream.peer_cred() {
                    Ok(cred) if cred.uid() == this.expected_uid => {
                        let pid = cred.pid().and_then(|p| u32::try_from(p).ok());
                        let cgroup = inspect_peer_cgroup(pid);
                        let (caller_kind, app_scope) = classify_peer(this.role, cgroup);
                        if caller_kind == CallerKind::Unknown {
                            warn!(
                                peer_uid = cred.uid(),
                                peer_pid = ?pid,
                                role = ?this.role,
                                "caller identity unverifiable; classifying as Unknown (no admin privileges)"
                            );
                        }
                        return Poll::Ready(Some(Ok(PeerUnixStream {
                            stream,
                            context: PeerContext {
                                uid: cred.uid(),
                                pid,
                                caller_kind,
                                app_scope,
                            },
                        })));
                    }
                    Ok(cred) => {
                        warn!(
                            peer_uid = cred.uid(),
                            expected_uid = this.expected_uid,
                            role = ?this.role,
                            "rejected daemon connection from different UID"
                        );
                        continue;
                    }
                    Err(err) => {
                        warn!(
                            error = %err,
                            role = ?this.role,
                            "rejected daemon connection without peer credentials"
                        );
                        continue;
                    }
                },
                Poll::Ready(Err(err)) => return Poll::Ready(Some(Err(err))),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}
