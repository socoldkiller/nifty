use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;
use tokio::sync::{broadcast, watch};

use crate::config::IpProtocol;

pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as i64)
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
pub struct TaskState {
    pub worker: WorkerId,
    pub status: TaskStatus,
    pub summary: String,
    pub last_error: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PublicIpStatus {
    Verified,
    ProxyInterference,
    CgnatOrDoubleNat,
    MultiEgressDrift,
    NoPublicIp,
}

#[derive(Clone, Debug, Serialize)]
pub struct IpSample {
    pub source: String,
    pub ip: Option<IpAddr>,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct PublicIpReport {
    pub verdict: PublicIpStatus,
    pub selected_ipv4: Option<Ipv4Addr>,
    pub selected_ipv6: Option<Ipv6Addr>,
    pub lan_ip: Option<IpAddr>,
    pub gateway_ip: Option<Ipv4Addr>,
    pub gateway_admin_url: Option<String>,
    pub samples: Vec<IpSample>,
    pub advice: Vec<String>,
}

impl PublicIpReport {
    pub fn ddns_targets(&self) -> Option<(Option<Ipv4Addr>, Option<Ipv6Addr>)> {
        let ipv4 = matches!(
            self.verdict,
            PublicIpStatus::Verified | PublicIpStatus::ProxyInterference
        )
        .then_some(self.selected_ipv4)
        .flatten();
        (ipv4.is_some() || self.selected_ipv6.is_some()).then_some((ipv4, self.selected_ipv6))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MappedPort {
    pub protocol: IpProtocol,
    pub external_port: u16,
    pub local_port: u16,
}

#[derive(Clone, Debug, Serialize)]
pub struct NetworkReport {
    pub egress: PublicIpReport,
    pub upnp_available: bool,
    pub mapped_ports: Vec<MappedPort>,
}

#[derive(Clone, Debug, Serialize)]
pub struct SystemSnapshot {
    pub stage: String,
    pub tasks: BTreeMap<WorkerId, TaskState>,
    pub last_check: Option<NetworkReport>,
    pub cert_days_left: Option<i64>,
}

impl Default for SystemSnapshot {
    fn default() -> Self {
        let tasks = [
            WorkerId::Supervisor,
            WorkerId::Network,
            WorkerId::Dns,
            WorkerId::Acme,
        ]
        .into_iter()
        .map(|worker| {
            (
                worker,
                TaskState {
                    worker,
                    status: TaskStatus::Idle,
                    summary: "waiting".into(),
                    last_error: None,
                },
            )
        })
        .collect();
        Self {
            stage: "init".into(),
            tasks,
            last_check: None,
            cert_days_left: None,
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct TaskEvent {
    pub ts_ms: i64,
    pub worker: WorkerId,
    pub level: EventLevel,
    pub kind: &'static str,
    pub message: String,
}

#[derive(Clone)]
pub struct EventBus {
    snap: watch::Sender<SystemSnapshot>,
    events: broadcast::Sender<TaskEvent>,
}

impl Default for EventBus {
    fn default() -> Self {
        Self::new()
    }
}

impl EventBus {
    pub fn new() -> Self {
        Self {
            snap: watch::channel(SystemSnapshot::default()).0,
            events: broadcast::channel(256).0,
        }
    }

    pub fn snapshot(&self) -> SystemSnapshot {
        self.snap.borrow().clone()
    }
    pub fn subscribe_snapshot(&self) -> watch::Receiver<SystemSnapshot> {
        self.snap.subscribe()
    }
    pub fn subscribe(&self) -> broadcast::Receiver<TaskEvent> {
        self.events.subscribe()
    }

    pub fn reset(&self, stage: impl Into<String>) {
        let stage = stage.into();
        self.snap.send_modify(|s| {
            *s = SystemSnapshot {
                stage: stage.clone(),
                ..Default::default()
            }
        });
        self.emit(WorkerId::Supervisor, EventLevel::Info, "stage", stage);
    }

    pub fn set_stage(&self, stage: impl Into<String>) {
        let stage = stage.into();
        self.snap.send_modify(|s| s.stage = stage.clone());
        self.emit(WorkerId::Supervisor, EventLevel::Info, "stage", stage);
    }

    pub fn set_cert_days_left(&self, days: Option<i64>) {
        self.snap.send_modify(|s| s.cert_days_left = days);
    }

    pub fn update_task(
        &self,
        worker: WorkerId,
        status: TaskStatus,
        summary: impl Into<String>,
        last_error: Option<String>,
    ) {
        let summary = summary.into();
        let st = TaskState {
            worker,
            status,
            summary: summary.clone(),
            last_error: last_error.clone(),
        };
        self.snap.send_modify(|s| {
            s.tasks.insert(worker, st);
        });
        let level = match status {
            TaskStatus::Error => EventLevel::Error,
            TaskStatus::Degraded => EventLevel::Warn,
            _ => EventLevel::Info,
        };
        let msg = match last_error {
            Some(e) => format!("{summary}: {e}"),
            None => summary,
        };
        self.emit(worker, level, "task", msg);
    }

    pub fn set_mapped_ports(&self, mapped_ports: Vec<MappedPort>) {
        self.snap.send_modify(|s| {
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
        self.snap.send_modify(|s| s.last_check = Some(report));
        self.emit(WorkerId::Network, level, "ip_check", msg);
    }

    pub fn emit(
        &self,
        worker: WorkerId,
        level: EventLevel,
        kind: &'static str,
        message: impl Into<String>,
    ) {
        let message = message.into();
        match level {
            EventLevel::Info => tracing::info!(?worker, kind, "{message}"),
            EventLevel::Warn => tracing::warn!(?worker, kind, "{message}"),
            EventLevel::Error => tracing::error!(?worker, kind, "{message}"),
        }
        let _ = self.events.send(TaskEvent {
            ts_ms: now_ms(),
            worker,
            level,
            kind,
            message,
        });
    }
}
