//! Plugin host runtime for Rill Bridge: supervisor lifecycle management and
//! non-blocking async job coordination.

pub mod jobs;
pub mod supervisor;

pub use jobs::{HostJobEvent, HostJobInfo, JobContext, JobManager, is_terminal};
pub use supervisor::{
    BackoffPolicy, PluginStatus, PluginSupervisor, SupervisorState, connect_unix_socket,
};
