use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::Serialize;

use crate::config::IpProtocol;

// Preserve the original import paths for embedded applications.
pub use crate::events::{EventBus, EventLevel, TaskEvent, TaskStatus, WorkerId, now_ms};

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
        let ipv4 = self.selected_ipv4.filter(|_| {
            matches!(
                self.verdict,
                PublicIpStatus::Verified | PublicIpStatus::ProxyInterference
            )
        });
        (ipv4.is_some() || self.selected_ipv6.is_some()).then_some((ipv4, self.selected_ipv6))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct MappedPort {
    pub protocol: IpProtocol,
    pub external_port: u16,
    pub local_port: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum InboundReachability {
    Reachable,
    Unreachable,
    Inconclusive,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct InboundCheck {
    pub protocol: &'static str,
    pub status: InboundReachability,
    pub source: &'static str,
    pub port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl InboundCheck {
    pub(crate) fn inconclusive(
        protocol: &'static str,
        source: &'static str,
        port: u16,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            protocol,
            status: InboundReachability::Inconclusive,
            source,
            port,
            detail: Some(detail.into()),
        }
    }
}

#[derive(Clone, Debug, Serialize)]
pub struct NetworkReport {
    pub egress: PublicIpReport,
    pub upnp_available: bool,
    pub mapped_ports: Vec<MappedPort>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inbound: Vec<InboundCheck>,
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
