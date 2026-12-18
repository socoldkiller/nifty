//! Worker status reporting, snapshot updates, and asynchronous event delivery.
mod delivery;

use std::fmt::Display;
use std::sync::Arc;
use std::time::UNIX_EPOCH;

use serde::Serialize;
use tokio::sync::{broadcast, watch};

use crate::state::{MappedPort, NetworkReport, PublicIpStatus, SystemSnapshot, TaskState};
use delivery::DeliveryWorker;
pub use delivery::{EventBusBuilder, EventHandler};

const DEFAULT_QUEUE_CAPACITY: usize = 256;

pub fn now_ms() -> i64 {
    UNIX_EPOCH.elapsed().map_or(0, |d| d.as_millis() as i64)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkerId {
    Supervisor,
    Network,
    Dns,
    Acme,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    Idle,
    Running,
    Ready,
    Degraded,
    Error,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EventLevel {
    Info,
    Warn,
    Error,
}

#[derive(Clone, Debug, Serialize)]
pub struct TaskEvent {
    pub ts_ms: i64,
    pub worker: WorkerId,
    pub level: EventLevel,
    pub kind: &'static str,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<TaskStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone)]
pub struct EventBus {
    snapshot_tx: watch::Sender<SystemSnapshot>,
    event_tx: broadcast::Sender<TaskEvent>,
    deliveries: Arc<[DeliveryWorker]>,
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new()
    }
}

impl EventBus {
    pub fn new() -> Self {
        Self::with_deliveries(Vec::new())
    }

    pub fn builder() -> EventBusBuilder {
        EventBusBuilder::default()
    }

    fn with_deliveries(deliveries: Vec<DeliveryWorker>) -> Self {
        Self {
            deliveries: deliveries.into(),
            snapshot_tx: watch::channel(SystemSnapshot::default()).0,
            event_tx: broadcast::channel(DEFAULT_QUEUE_CAPACITY).0,
        }
    }

    pub fn reporter(&self, worker: WorkerId) -> WorkerReporter {
        WorkerReporter {
            bus: self.clone(),
            worker,
        }
    }

    pub fn snapshot(&self) -> SystemSnapshot {
        self.snapshot_tx.borrow().clone()
    }

    pub fn subscribe_snapshot(&self) -> watch::Receiver<SystemSnapshot> {
        self.snapshot_tx.subscribe()
    }

    pub fn subscribe(&self) -> broadcast::Receiver<TaskEvent> {
        self.subscribe_events()
    }

    pub fn subscribe_events(&self) -> broadcast::Receiver<TaskEvent> {
        self.event_tx.subscribe()
    }

    pub fn reset(&self, stage: impl Into<String>) {
        self.reset_snapshot(stage);
    }

    pub fn reset_snapshot(&self, stage: impl Into<String>) {
        let stage = stage.into();
        self.snapshot_tx.send_replace(SystemSnapshot {
            stage: stage.clone(),
            ..Default::default()
        });
        self.emit(WorkerId::Supervisor, EventLevel::Info, "stage", stage);
    }

    pub fn set_stage(&self, stage: impl Into<String>) {
        let stage = stage.into();
        self.snapshot_tx.send_modify(|s| s.stage.clone_from(&stage));
        self.emit(WorkerId::Supervisor, EventLevel::Info, "stage", stage);
    }

    pub fn emit(
        &self,
        worker: WorkerId,
        level: EventLevel,
        kind: &'static str,
        message: impl Into<String>,
    ) {
        self.dispatch(TaskEvent {
            ts_ms: now_ms(),
            worker,
            level,
            kind,
            message: message.into(),
            status: None,
            summary: None,
            error: None,
        });
    }

    pub fn set_cert_days_left(&self, days: Option<i64>) {
        self.snapshot_tx.send_modify(|s| s.cert_days_left = days);
    }

    /// Update mapped ports on the latest network report, if one has been recorded.
    pub fn set_mapped_ports(&self, mapped_ports: Vec<MappedPort>) {
        self.snapshot_tx.send_modify(|s| {
            if let Some(check) = &mut s.last_check {
                check.mapped_ports = mapped_ports;
            }
        });
    }

    pub fn set_check(&self, report: NetworkReport) {
        let level = match report.egress.verdict {
            PublicIpStatus::Verified => EventLevel::Info,
            PublicIpStatus::ProxyInterference => EventLevel::Warn,
            _ => EventLevel::Error,
        };
        let msg = format!(
            "verdict={:?} v4={:?} v6={:?} upnp={}",
            report.egress.verdict,
            report.egress.selected_ipv4,
            report.egress.selected_ipv6,
            report.upnp_available
        );
        self.snapshot_tx
            .send_modify(|s| s.last_check = Some(report));
        self.emit(WorkerId::Network, level, "ip_check", msg);
    }

    pub fn update_task(
        &self,
        worker: WorkerId,
        status: TaskStatus,
        summary: impl Into<String>,
        last_error: Option<String>,
    ) {
        let mut task = TaskState {
            worker,
            status,
            summary: summary.into(),
            last_error,
        };
        let mut health_change = None;
        self.snapshot_tx.send_modify(|s| {
            s.tasks.insert(worker, task.clone());
            if s.stage != "running" {
                return;
            }
            let degraded = s.tasks.values().any(|t| {
                t.worker != WorkerId::Supervisor
                    && matches!(t.status, TaskStatus::Error | TaskStatus::Degraded)
            });
            let health = if degraded {
                TaskStatus::Degraded
            } else {
                TaskStatus::Ready
            };
            if let Some(supervisor) = s.tasks.get_mut(&WorkerId::Supervisor)
                && supervisor.status != health
            {
                supervisor.status = health;
                if worker == WorkerId::Supervisor {
                    task.status = health;
                } else {
                    health_change = Some(supervisor.clone());
                }
            }
        });
        self.emit_task(task);
        if let Some(supervisor) = health_change {
            self.emit_task(supervisor);
        }
    }

    fn emit_task(&self, task: TaskState) {
        let TaskState {
            worker,
            status,
            summary,
            last_error,
        } = task;
        let level = match status {
            TaskStatus::Error => EventLevel::Error,
            TaskStatus::Degraded => EventLevel::Warn,
            _ => EventLevel::Info,
        };
        let message = match &last_error {
            Some(e) => format!("{summary}: {e}"),
            None => summary.clone(),
        };
        self.dispatch(TaskEvent {
            ts_ms: now_ms(),
            worker,
            level,
            kind: "task",
            message,
            status: Some(status),
            summary: Some(summary),
            error: last_error,
        });
    }

    fn dispatch(&self, event: TaskEvent) {
        let TaskEvent {
            worker,
            kind,
            message,
            ..
        } = &event;
        match event.level {
            EventLevel::Info => tracing::info!(?worker, kind, "{message}"),
            EventLevel::Warn => tracing::warn!(?worker, kind, "{message}"),
            EventLevel::Error => tracing::error!(?worker, kind, "{message}"),
        }
        if !self.deliveries.is_empty() {
            let shared = Arc::new(event.clone());
            for worker in self.deliveries.iter() {
                worker.try_send(Arc::clone(&shared));
            }
        }
        let _ = self.event_tx.send(event);
    }
}

/// Scoped handle for reporting one worker's status transitions and events.
#[derive(Clone)]
pub struct WorkerReporter {
    bus: EventBus,
    worker: WorkerId,
}

impl WorkerReporter {
    pub fn set_status(
        &self,
        status: TaskStatus,
        summary: impl Into<String>,
        error: Option<String>,
    ) {
        self.bus.update_task(self.worker, status, summary, error);
    }

    pub fn idle(&self, summary: impl Into<String>) {
        self.set_status(TaskStatus::Idle, summary, None);
    }

    pub fn running(&self, summary: impl Into<String>) {
        self.set_status(TaskStatus::Running, summary, None);
    }

    pub fn ready(&self, summary: impl Into<String>) {
        self.set_status(TaskStatus::Ready, summary, None);
    }

    pub fn degraded(&self, summary: impl Into<String>, error: impl Display) {
        self.set_status(TaskStatus::Degraded, summary, Some(format!("{error:#}")));
    }

    pub fn error(&self, summary: impl Into<String>, error: impl Display) {
        self.set_status(TaskStatus::Error, summary, Some(format!("{error:#}")));
    }

    /// Emit an event without changing the worker's current status.
    pub fn emit(&self, level: EventLevel, kind: &'static str, message: impl Into<String>) {
        self.bus.emit(self.worker, level, kind, message);
    }
}
