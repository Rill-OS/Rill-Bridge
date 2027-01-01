//! Plugin host runtime for Rill Bridge: supervisor lifecycle management,
//! non-blocking async job coordination, and decoupled session reattachment.

pub mod jobs;
pub mod scope;
pub mod supervisor;

pub use jobs::{HostJobEvent, HostJobInfo, JobContext, JobManager, is_terminal};
pub use scope::{
    ReattachOutcome, build_systemd_scope_args, reattach_active_sessions, systemd_run_available,
    unit_name_for_session,
};
pub use supervisor::{
    BackoffPolicy, PluginStatus, PluginSupervisor, SupervisorState, connect_unix_socket,
};
