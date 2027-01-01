//! Plugin host runtime for Rill Bridge: supervisor lifecycle management,
//! non-blocking async job coordination, and decoupled session reattachment.

pub mod jobs;
pub mod sandbox;
pub mod scope;
pub mod supervisor;
pub mod trust;

pub use jobs::{HostJobEvent, HostJobInfo, JobContext, JobManager, is_terminal};
pub use sandbox::{build_bwrap_args, bwrap_available};
pub use scope::{
    ReattachOutcome, build_systemd_scope_args, is_pid_alive, reattach_active_sessions,
    spawn_launch_plan, systemd_run_available, unit_name_for_session,
};
pub use supervisor::{
    BackoffPolicy, PluginStatus, PluginSupervisor, SandboxMode, SupervisorState,
    connect_unix_socket,
};
pub use trust::{TrustVerification, TrustViolation, sha256_file, verify_plugin_trust};
