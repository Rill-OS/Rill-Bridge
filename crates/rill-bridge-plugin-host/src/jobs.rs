//! Non-blocking async job manager for long-running runtime operations.
//!
//! Each job runs inside its own Tokio task with an isolated `CancellationToken`,
//! optional deadline timeout, and per-job broadcast channel. Locks are only held
//! briefly for HashMap insertion/lookup and are never held across `.await`.

use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;

use rill_bridge_api::{JobHandle, JobState};

/// Progress or log event emitted by a host-managed job.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostJobEvent {
    pub job_id: String,
    pub state: JobState,
    pub progress_percent: u8,
    pub message: String,
    pub timestamp: DateTime<Utc>,
}

/// Snapshot of a job's current state and metadata.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostJobInfo {
    pub job_id: String,
    pub operation: String,
    pub state: JobState,
    pub progress_percent: u8,
    pub message: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub deadline: Option<DateTime<Utc>>,
}

/// Handle passed to a job's async worker so it can emit progress and observe cancellation.
#[derive(Clone)]
pub struct JobContext {
    job_id: String,
    cancel: CancellationToken,
    manager: JobManager,
}

impl JobContext {
    pub fn job_id(&self) -> &str {
        &self.job_id
    }

    pub fn cancellation_token(&self) -> &CancellationToken {
        &self.cancel
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled()
    }

    pub fn report_progress(&self, progress_percent: u8, message: impl Into<String>) {
        let ev = HostJobEvent {
            job_id: self.job_id.clone(),
            state: JobState::Running,
            progress_percent: progress_percent.min(100),
            message: message.into(),
            timestamp: Utc::now(),
        };
        self.manager.record_event(&self.job_id, ev);
    }
}

struct JobEntry {
    info: HostJobInfo,
    events_tx: broadcast::Sender<HostJobEvent>,
    cancel: CancellationToken,
    history: Vec<HostJobEvent>,
}

#[derive(Default)]
struct JobManagerInner {
    next_id: AtomicU64,
    jobs: Mutex<HashMap<String, JobEntry>>,
}

/// Coordinates concurrent background jobs without any global async lock.
#[derive(Clone, Default)]
pub struct JobManager {
    inner: Arc<JobManagerInner>,
}

impl JobManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Spawns a new async job, returning its handle immediately.
    ///
    /// If `timeout` is supplied and expires before the worker completes, the job's
    /// cancellation token is triggered and its terminal state becomes `DeadlineExceeded`.
    pub fn spawn_job<F, Fut>(
        &self,
        operation: impl Into<String>,
        timeout: Option<Duration>,
        worker: F,
    ) -> JobHandle
    where
        F: FnOnce(JobContext) -> Fut + Send + 'static,
        Fut: Future<Output = Result<String, String>> + Send + 'static,
    {
        let seq = self.inner.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        let job_id = format!("job-{seq}");
        let now = Utc::now();
        let deadline = timeout.and_then(|d| chrono::Duration::from_std(d).ok().map(|cd| now + cd));
        let (events_tx, _) = broadcast::channel(64);
        let cancel = CancellationToken::new();

        let initial_event = HostJobEvent {
            job_id: job_id.clone(),
            state: JobState::Queued,
            progress_percent: 0,
            message: "queued".to_owned(),
            timestamp: now,
        };

        {
            let mut jobs = self.inner.jobs.lock().expect("jobs mutex poisoned");
            jobs.insert(
                job_id.clone(),
                JobEntry {
                    info: HostJobInfo {
                        job_id: job_id.clone(),
                        operation: operation.into(),
                        state: JobState::Queued,
                        progress_percent: 0,
                        message: "queued".to_owned(),
                        created_at: now,
                        updated_at: now,
                        deadline,
                    },
                    events_tx,
                    cancel: cancel.clone(),
                    history: vec![initial_event],
                },
            );
        }

        let manager = self.clone();
        let task_job_id = job_id.clone();
        let task_cancel = cancel.clone();
        tokio::spawn(async move {
            let ctx = JobContext {
                job_id: task_job_id.clone(),
                cancel: task_cancel.clone(),
                manager: manager.clone(),
            };

            let outcome = match timeout {
                Some(limit) => {
                    tokio::select! {
                        biased;
                        _ = task_cancel.cancelled() => JobOutcome::Cancelled,
                        res = tokio::time::timeout(limit, worker(ctx)) => match res {
                            Ok(Ok(msg)) => JobOutcome::Succeeded(msg),
                            Ok(Err(err)) => JobOutcome::Failed(err),
                            Err(_) => {
                                task_cancel.cancel();
                                JobOutcome::DeadlineExceeded
                            }
                        }
                    }
                }
                None => {
                    tokio::select! {
                        biased;
                        _ = task_cancel.cancelled() => JobOutcome::Cancelled,
                        res = worker(ctx) => match res {
                            Ok(msg) => JobOutcome::Succeeded(msg),
                            Err(err) => JobOutcome::Failed(err),
                        }
                    }
                }
            };

            let (state, progress, message) = match outcome {
                JobOutcome::Succeeded(msg) => (JobState::Succeeded, 100, msg),
                JobOutcome::Failed(err) => (JobState::Failed, 0, err),
                JobOutcome::Cancelled => (JobState::Cancelled, 0, "cancelled".to_owned()),
                JobOutcome::DeadlineExceeded => (
                    JobState::DeadlineExceeded,
                    0,
                    "job deadline exceeded".to_owned(),
                ),
            };

            let current_progress = manager
                .get_job(&task_job_id)
                .map(|j| {
                    if state == JobState::Succeeded {
                        100
                    } else {
                        j.progress_percent.max(progress)
                    }
                })
                .unwrap_or(progress);

            manager.record_event(
                &task_job_id,
                HostJobEvent {
                    job_id: task_job_id.clone(),
                    state,
                    progress_percent: current_progress,
                    message,
                    timestamp: Utc::now(),
                },
            );
        });

        JobHandle {
            job_id,
            state: JobState::Queued,
        }
    }

    fn record_event(&self, job_id: &str, event: HostJobEvent) {
        let tx = {
            let mut jobs = self.inner.jobs.lock().expect("jobs mutex poisoned");
            let Some(entry) = jobs.get_mut(job_id) else {
                return;
            };
            if is_terminal(entry.info.state) {
                return;
            }
            entry.info.state = event.state;
            entry.info.progress_percent = event.progress_percent;
            entry.info.message = event.message.clone();
            entry.info.updated_at = event.timestamp;
            entry.history.push(event.clone());
            entry.events_tx.clone()
        };
        let _ = tx.send(event);
    }

    /// Returns a point-in-time snapshot of a job.
    pub fn get_job(&self, job_id: &str) -> Option<HostJobInfo> {
        self.inner
            .jobs
            .lock()
            .expect("jobs mutex poisoned")
            .get(job_id)
            .map(|e| e.info.clone())
    }

    /// Lists all known jobs ordered by creation time.
    pub fn list_jobs(&self) -> Vec<HostJobInfo> {
        let mut list: Vec<_> = self
            .inner
            .jobs
            .lock()
            .expect("jobs mutex poisoned")
            .values()
            .map(|e| e.info.clone())
            .collect();
        list.sort_by_key(|j| j.created_at);
        list
    }

    /// Returns the buffered event history and a live receiver for future events.
    pub fn subscribe(
        &self,
        job_id: &str,
    ) -> Option<(Vec<HostJobEvent>, broadcast::Receiver<HostJobEvent>)> {
        let jobs = self.inner.jobs.lock().expect("jobs mutex poisoned");
        let entry = jobs.get(job_id)?;
        Some((entry.history.clone(), entry.events_tx.subscribe()))
    }

    /// Requests cancellation of a running/queued job. Returns `true` if cancellation was triggered.
    pub fn cancel_job(&self, job_id: &str) -> Option<bool> {
        let cancel = {
            let jobs = self.inner.jobs.lock().expect("jobs mutex poisoned");
            let entry = jobs.get(job_id)?;
            if is_terminal(entry.info.state) {
                return Some(false);
            }
            entry.cancel.clone()
        };
        cancel.cancel();
        Some(true)
    }
}

enum JobOutcome {
    Succeeded(String),
    Failed(String),
    Cancelled,
    DeadlineExceeded,
}

pub fn is_terminal(state: JobState) -> bool {
    matches!(
        state,
        JobState::Succeeded | JobState::Failed | JobState::Cancelled | JobState::DeadlineExceeded
    )
}
