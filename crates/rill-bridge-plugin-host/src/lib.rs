//! Plugin host runtime for Rill Bridge: supervisor lifecycle management,
//! non-blocking async job coordination, and decoupled session reattachment.

pub mod discovery;
pub mod jobs;
pub mod launch_plan;
pub mod sandbox;
pub mod scope;
pub mod supervisor;
pub mod trust;

pub use discovery::{
    DiscoveredPlugin, default_plugin_dirs, discover_plugins, discover_plugins_with_extra,
};

pub use jobs::{HostJobEvent, HostJobInfo, JobContext, JobManager, is_terminal};
pub use launch_plan::{
    ALLOWED_PLUGIN_ENV_KEYS, LaunchPlanViolation, LaunchPolicy, map_proto_permission,
    resolve_effective_mounts, validate_launch_plan,
};
pub use sandbox::{
    OverlayMount, build_app_bwrap_args, build_app_bwrap_args_with_overlays, build_bwrap_args,
    build_bwrap_args_with_options, bwrap_available, runtime_install_root,
};
pub use scope::{
    ExitCallback, MAX_DIAGNOSTIC_BYTES, MAX_LOG_BYTES, ReattachOutcome, build_systemd_scope_args,
    is_pid_alive, is_pid_alive_verified, read_boot_id, read_proc_start_time,
    read_scope_invocation_id, reattach_active_sessions, spawn_launch_plan,
    spawn_launch_plan_with_exit, spawn_launch_plan_with_overlays, stop_session,
    systemd_run_available, unit_name_for_session, validate_session_id, verify_session_identity,
};
pub use supervisor::{
    BackoffPolicy, PluginStatus, PluginSupervisor, SandboxMode, SupervisorState,
    connect_unix_socket,
};
pub use trust::{TrustVerification, TrustViolation, sha256_file, verify_plugin_trust};
