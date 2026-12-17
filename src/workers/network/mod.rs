mod mapper;

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use stunclient::StunClient;
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, watch};
use tokio_util::sync::CancellationToken;

use crate::config::{Config, IpProtocol, TimingConfig, UpnpConfig};
use crate::state::{
    EventBus, EventLevel, IpSample, MappedPort, NetworkReport, PublicIpReport, PublicIpStatus,
    TaskStatus, WorkerId,
};
use crate::workers::BoxFuture;
pub use mapper::{
    ChainedPortMapper, GatewayInfo, NatPmpPortMapper, PortMapper, RouterPortRule, UpnpPortMapper,
    default_port_mapper,
};

pub const EPHEMERAL_PORT_LEASE_SECS: u32 = 180;

#[derive(Clone, Debug, Default)]
pub struct IpProbeSamples {
    pub lan_ip: Option<IpAddr>,
    pub local_global_v6: Vec<Ipv6Addr>,
    pub stun_v4: Vec<(String, Result<Ipv4Addr, String>)>,
    pub http_v4: Vec<(String, Result<Ipv4Addr, String>)>,
    pub http_v6: Vec<(String, Result<Ipv6Addr, String>)>,
}

pub trait PublicIpProber: Send + Sync {
    fn probe(&self, timeout: Duration) -> BoxFuture<'_, IpProbeSamples>;
}

pub struct DefaultIpProber {
    http: reqwest::Client,
}

impl DefaultIpProber {
    pub fn new() -> Result<Self> {
        Ok(Self {
            http: reqwest::Client::builder()
                .no_proxy()
                .user_agent("certpilot/0.1")
                .build()?,
        })
    }
}

impl PublicIpProber for DefaultIpProber {
    fn probe(&self, timeout: Duration) -> BoxFuture<'_, IpProbeSamples> {
        Box::pin(async move {
            let lan_ip = local_ip_address::local_ip().ok();
            let local_global_v6 = local_ip_address::list_afinet_netifas()
                .unwrap_or_default()
                .into_iter()
                .filter_map(|(_, ip)| match ip {
                    IpAddr::V6(v6) if is_public_v6(v6) => Some(v6),
                    _ => None,
                })
                .collect();
            let (s1, s2, h1, h2, h6) = tokio::join!(
                probe_stun("stun.miwifi.com:3478", timeout),
                probe_stun("stun.cloudflare.com:3478", timeout),
                probe_http(&self.http, "https://4.ipw.cn", false, timeout),
                probe_http(&self.http, "https://1.1.1.1/cdn-cgi/trace", true, timeout),
                probe_http::<Ipv6Addr>(&self.http, "https://6.ipw.cn", false, timeout),
            );
            IpProbeSamples {
                lan_ip,
                local_global_v6,
                stun_v4: vec![("stun:miwifi".into(), s1), ("stun:cloudflare".into(), s2)],
                http_v4: vec![("http:4.ipw.cn".into(), h1), ("http:cf-trace".into(), h2)],
                http_v6: vec![("http:6.ipw.cn".into(), h6)],
            }
        })
    }
}

async fn probe_stun(server: &str, timeout: Duration) -> Result<Ipv4Addr, String> {
    let addr = tokio::time::timeout(timeout, tokio::net::lookup_host(server))
        .await
        .map_err(|_| "dns timeout".to_string())?
        .map_err(|e| e.to_string())?
        .find(SocketAddr::is_ipv4)
        .ok_or_else(|| "no IPv4 STUN addr".to_string())?;
    let udp = UdpSocket::bind("0.0.0.0:0")
        .await
        .map_err(|e| e.to_string())?;
    let mut c = StunClient::new(addr);
    c.set_timeout(timeout.min(Duration::from_secs(3)));
    c.set_retry_interval(Duration::from_millis(800));
    match tokio::time::timeout(timeout, c.query_external_address_async(&udp)).await {
        Ok(Ok(SocketAddr::V4(v4))) => Ok(*v4.ip()),
        Ok(Ok(SocketAddr::V6(_))) => Err("unexpected IPv6 STUN reply".into()),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err("stun timeout".into()),
    }
}

async fn probe_http<T: std::str::FromStr>(
    client: &reqwest::Client,
    url: &str,
    cf_trace: bool,
    timeout: Duration,
) -> Result<T, String> {
    let text = client
        .get(url)
        .timeout(timeout)
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(|e| e.to_string())?
        .text()
        .await
        .map_err(|e| e.to_string())?;
    let raw = if cf_trace {
        text.lines()
            .find_map(|l| l.strip_prefix("ip="))
            .unwrap_or("")
            .trim()
    } else {
        text.trim()
    };
    raw.parse::<T>()
        .map_err(|_| format!("invalid IP payload: {raw}"))
}

pub fn is_public_v4(ip: Ipv4Addr) -> bool {
    let special = match ip.octets() {
        [0, ..]
        | [100, 64..=127, ..]
        | [192, 0, 0 | 2, _]
        | [198, 51, 100, _]
        | [203, 0, 113, _]
        | [240..=255, ..] => true,
        _ => mapper::is_fake_ip_v4(ip),
    };
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_unspecified()
        || special)
}

pub fn is_public_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    (s[0] & 0xe000) == 0x2000 && !(s[0] == 0x2001 && s[1] == 0x0db8)
}

fn collect_samples<T: Copy + Into<IpAddr>>(
    list: &[(String, Result<T, String>)],
    is_pub: fn(T) -> bool,
    out: &mut Vec<IpSample>,
) -> Vec<T> {
    let mut valid = Vec::new();
    for (src, res) in list {
        match res {
            Ok(ip) => {
                if is_pub(*ip) {
                    valid.push(*ip);
                }
                out.push(IpSample {
                    source: src.clone(),
                    ip: Some((*ip).into()),
                    error: None,
                });
            }
            Err(e) => out.push(IpSample {
                source: src.clone(),
                ip: None,
                error: Some(e.clone()),
            }),
        }
    }
    valid
}

fn unanimous(ips: &[Ipv4Addr]) -> Option<Ipv4Addr> {
    let first = *ips.first()?;
    ips.iter().all(|ip| *ip == first).then_some(first)
}

/// Cross-check UPnP WAN IP, UDP STUN, direct HTTP probes, and IPv6 to prevent dirty DDNS writes.
pub fn evaluate_public_ip(
    gw: &GatewayInfo,
    raw: &IpProbeSamples,
    upnp_enabled: bool,
) -> PublicIpReport {
    let mut samples = Vec::new();
    if let Some(wan) = gw.wan_ip {
        samples.push(IpSample {
            source: "upnp:wan".into(),
            ip: Some(wan.into()),
            error: None,
        });
    }
    let stun_ips = collect_samples(&raw.stun_v4, is_public_v4, &mut samples);
    let http_ips = collect_samples(&raw.http_v4, is_public_v4, &mut samples);
    let http_v6 = collect_samples(&raw.http_v6, is_public_v6, &mut samples);

    let selected_ipv6 = http_v6
        .into_iter()
        .find(|ip| raw.local_global_v6.contains(ip))
        .or_else(|| raw.local_global_v6.first().copied());
    let mut advice = Vec::new();
    if upnp_enabled && !gw.upnp_available {
        advice
            .push("未发现 UPnP / NAT-PMP / PCP 路由器，请开启 UPnP/NAT-PMP 或手动端口转发".into());
    }

    let stun_ok = unanimous(&stun_ips);
    let (verdict, selected_ipv4) = if let Some(wan) = gw.wan_ip.filter(|ip| !is_public_v4(*ip)) {
        advice.push(format!(
            "WAN IP 为非公网 ({wan})，判定 CGNAT/双层 NAT，阻止写入 IPv4 DDNS"
        ));
        if selected_ipv6.is_some() {
            advice.push("检测到公网 IPv6，可走 IPv6（注意放行路由 IPv6 防火墙）".into());
        }
        (PublicIpStatus::CgnatOrDoubleNat, None)
    } else if let Some(wan) = gw.wan_ip.filter(|ip| is_public_v4(*ip)) {
        if stun_ips.iter().any(|s| *s != wan) {
            advice.push(format!(
                "WAN ({wan}) 与 STUN ({stun_ips:?}) 不一致，疑似多出口漂移，拒绝写 DDNS"
            ));
            (PublicIpStatus::MultiEgressDrift, None)
        } else if http_ips.iter().any(|ip| *ip != wan) {
            advice.push(format!(
                "HTTP 探针 ({http_ips:?}) 偏离 WAN ({wan})，疑似透明代理，已采信 WAN"
            ));
            (PublicIpStatus::ProxyInterference, Some(wan))
        } else {
            (PublicIpStatus::Verified, Some(wan))
        }
    } else if stun_ips.len() >= 2 && stun_ok.is_none() {
        advice.push(format!(
            "多 STUN 节点 IP 冲突 ({stun_ips:?})，疑似多出口池，拒绝写 DDNS"
        ));
        (PublicIpStatus::MultiEgressDrift, None)
    } else if let Some(stun_ip) = stun_ok {
        if http_ips.iter().any(|ip| *ip != stun_ip) {
            advice.push(format!(
                "HTTP 探针偏离 STUN ({stun_ip})，疑似透明 HTTP 代理，已采信 STUN"
            ));
            (PublicIpStatus::ProxyInterference, Some(stun_ip))
        } else {
            (PublicIpStatus::Verified, Some(stun_ip))
        }
    } else if let Some(http_ip) = unanimous(&http_ips) {
        (PublicIpStatus::Verified, Some(http_ip))
    } else if http_ips.len() >= 2 {
        advice.push(format!("HTTP 探针多出口冲突 ({http_ips:?})，拒绝写 DDNS"));
        (PublicIpStatus::MultiEgressDrift, None)
    } else if selected_ipv6.is_some() {
        (PublicIpStatus::Verified, None)
    } else {
        advice.push("未探测到可用公网 IPv4/IPv6".into());
        (PublicIpStatus::NoPublicIp, None)
    };

    PublicIpReport {
        verdict,
        selected_ipv4,
        selected_ipv6,
        lan_ip: raw.lan_ip,
        gateway_ip: gw.gateway_ip,
        gateway_admin_url: gw.gateway_ip.map(|ip| format!("http://{ip}")),
        samples,
        advice,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IpChangeEvent {
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
}

/// RAII lease for an ephemeral TCP port mapping (e.g. HTTP-01 port 80).
/// Prefer awaiting [`Self::release`]; dropping without releasing spawns best-effort async cleanup.
pub struct TempPort80Lease {
    net: Option<Arc<NetworkWorker>>,
    ext_port: u16,
    lan_ip: IpAddr,
    restore: Option<RouterPortRule>,
    restore_biz_local: Option<u16>,
}

impl TempPort80Lease {
    pub async fn release(mut self) {
        if let Some(net) = self.net.take() {
            net.release_lease_inner(
                self.ext_port,
                self.lan_ip,
                self.restore.take(),
                self.restore_biz_local,
            )
            .await;
        }
    }
}

impl Drop for TempPort80Lease {
    fn drop(&mut self) {
        if let Some(net) = self.net.take()
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            let (ext, lan, restore, biz) = (
                self.ext_port,
                self.lan_ip,
                self.restore.take(),
                self.restore_biz_local,
            );
            handle.spawn(async move {
                net.release_lease_inner(ext, lan, restore, biz).await;
            });
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum MapStatus {
    Pending,
    Confirmed,
    Failed(String),
}

#[derive(Clone, Debug)]
struct ManagedMap {
    local_port: u16,
    mapped_ip: Option<IpAddr>,
    status: MapStatus,
}

#[derive(Default)]
struct NetState {
    maps: BTreeMap<(IpProtocol, u16), ManagedMap>,
    lan_ip: Option<IpAddr>,
    gateway_ip: Option<Ipv4Addr>,
    last_ips: Option<IpChangeEvent>,
}

impl NetState {
    fn confirmed_ports(&self) -> Vec<MappedPort> {
        self.maps
            .iter()
            .filter(|(_, m)| m.status == MapStatus::Confirmed)
            .map(|(&(protocol, external_port), m)| MappedPort {
                protocol,
                external_port,
                local_port: m.local_port,
            })
            .collect()
    }

    fn failed_errors(&self) -> Vec<String> {
        self.maps
            .values()
            .filter_map(|m| match &m.status {
                MapStatus::Failed(e) => Some(e.clone()),
                _ => None,
            })
            .collect()
    }
}

/// Worker 1: Home-broadband egress IP cross-checker + UPnP/NAT-PMP/PCP port mapper & lease keeper.
pub struct NetworkWorker {
    upnp: UpnpConfig,
    timing: TimingConfig,
    mapper: Arc<dyn PortMapper>,
    prober: Arc<dyn PublicIpProber>,
    bus: EventBus,
    ip_tx: watch::Sender<Option<IpChangeEvent>>,
    state: Mutex<NetState>,
}

impl NetworkWorker {
    pub fn new(
        upnp: UpnpConfig,
        timing: TimingConfig,
        mapper: Arc<dyn PortMapper>,
        prober: Arc<dyn PublicIpProber>,
        bus: EventBus,
    ) -> Self {
        Self {
            upnp,
            timing,
            mapper,
            prober,
            bus,
            ip_tx: watch::channel(None).0,
            state: Mutex::default(),
        }
    }

    pub fn upnp_enabled(&self) -> bool {
        self.upnp.enabled
    }
    pub fn subscribe_ip(&self) -> watch::Receiver<Option<IpChangeEvent>> {
        self.ip_tx.subscribe()
    }

    async fn resolve_lan_ip(&self) -> Result<IpAddr> {
        let (cached_lan, cached_gw) = {
            let st = self.state.lock().await;
            (st.lan_ip, st.gateway_ip)
        };
        if let Some(ip) = cached_gw.and_then(|gw| self.mapper.local_ip_for_gateway(gw)) {
            return Ok(ip);
        }
        if let Some(ip) = cached_lan.filter(|ip| mapper::is_usable_lan_ip(*ip)) {
            return Ok(ip);
        }
        local_ip_address::local_ip()
            .ok()
            .filter(|ip| mapper::is_usable_lan_ip(*ip))
            .ok_or_else(|| anyhow!("cannot determine non-loopback LAN IP for port mapping"))
    }

    async fn sync_mapped_ports(&self) {
        let confirmed = self.state.lock().await.confirmed_ports();
        self.bus.set_mapped_ports(confirmed);
    }

    async fn check_port_owner(
        &self,
        proto: IpProtocol,
        ext: u16,
        lan_ip: IpAddr,
        own_prev_ip: Option<IpAddr>,
    ) -> Result<Option<RouterPortRule>> {
        let Some(prev) = self.mapper.find_port_mapping(proto, ext).await else {
            return Ok(None);
        };
        let prev_ip = prev.internal_client.trim().parse::<IpAddr>().ok();
        let own_after_dhcp = prev_ip.is_some()
            && prev_ip == own_prev_ip
            && prev.description == self.upnp.description;
        if prev_ip != Some(lan_ip) && !own_after_dhcp {
            bail!(
                "UPnP {proto} {ext} already points to another LAN host {}:{} ({}); refusing to hijack",
                prev.internal_client,
                prev.internal_port,
                prev.description
            );
        }
        Ok(Some(prev))
    }

    async fn add_port_verified(
        &self,
        proto: IpProtocol,
        ext: u16,
        target: SocketAddr,
        lease: u32,
        desc: &str,
        retry_replace: bool,
    ) -> Result<()> {
        match self.mapper.add_port(proto, ext, target, lease, desc).await {
            Ok(()) => {}
            Err(e) if retry_replace => {
                let _ = self.mapper.remove_port(proto, ext).await;
                self.mapper
                    .add_port(proto, ext, target, lease, desc)
                    .await
                    .map_err(|e2| anyhow!("{e}; retry after remove failed: {e2}"))?;
            }
            Err(e) => return Err(e),
        }
        if let Some(actual) = self.mapper.find_port_mapping(proto, ext).await {
            let actual_ip = actual.internal_client.trim().parse::<IpAddr>().ok();
            if actual_ip != Some(target.ip()) || actual.internal_port != target.port() {
                bail!(
                    "UPnP {proto} {ext} points to {}:{} instead of {target}",
                    actual.internal_client,
                    actual.internal_port
                );
            }
        }
        Ok(())
    }

    pub async fn check_now(&self) -> NetworkReport {
        self.bus.update_task(
            WorkerId::Network,
            TaskStatus::Running,
            "checking egress & UPnP",
            None,
        );
        let confirmed = self.state.lock().await.confirmed_ports();
        let report = perform_check(
            self.upnp.enabled,
            &self.timing,
            &*self.mapper,
            &*self.prober,
            confirmed,
        )
        .await;
        let cur_ips = report
            .egress
            .ddns_targets()
            .map(|(ipv4, ipv6)| IpChangeEvent { ipv4, ipv6 });

        let (should_rebind, pending_errs) = {
            let mut st = self.state.lock().await;
            let lan_changed = st.lan_ip.is_some()
                && report.egress.lan_ip.is_some()
                && st.lan_ip != report.egress.lan_ip;
            let ips_changed = cur_ips.is_some() && st.last_ips != cur_ips;
            if report.egress.lan_ip.is_some() {
                st.lan_ip = report.egress.lan_ip;
            }
            if report.egress.gateway_ip.is_some() {
                st.gateway_ip = report.egress.gateway_ip;
            }
            if let Some(ref cur) = cur_ips {
                st.last_ips = Some(cur.clone());
            }
            let errs = st.failed_errors();
            (
                !st.maps.is_empty()
                    && (lan_changed || ips_changed || (report.upnp_available && !errs.is_empty())),
                errs,
            )
        };

        let egress_status = match report.egress.verdict {
            PublicIpStatus::Verified => TaskStatus::Ready,
            PublicIpStatus::ProxyInterference => TaskStatus::Degraded,
            _ => TaskStatus::Error,
        };
        let status = if egress_status == TaskStatus::Ready && !pending_errs.is_empty() {
            TaskStatus::Degraded
        } else {
            egress_status
        };
        let mut errs = Vec::new();
        if egress_status != TaskStatus::Ready && !report.egress.advice.is_empty() {
            errs.push(report.egress.advice.join("; "));
        }
        errs.extend(pending_errs);
        let suffix = if status == TaskStatus::Degraded && egress_status == TaskStatus::Ready {
            " (UPnP pending)"
        } else {
            ""
        };
        self.bus.set_check(report.clone());
        self.bus.update_task(
            WorkerId::Network,
            status,
            format!("{}{suffix}", public_ip_summary(&report.egress)),
            (!errs.is_empty()).then(|| errs.join("; ")),
        );
        if should_rebind {
            self.rebind_all().await;
        }
        if let Some(cur) = cur_ips {
            let _ = self.ip_tx.send(Some(cur));
        }
        report
    }

    /// Temporarily borrow external TCP `ext_port` -> `lan_ip:local_port` (refuses foreign hosts; snapshots same-host).
    pub async fn borrow_tcp(
        self: &Arc<Self>,
        ext_port: u16,
        local_port: u16,
        lease_secs: u32,
    ) -> Result<Option<TempPort80Lease>> {
        if !self.upnp.enabled {
            return Ok(None);
        }
        let lan_ip = self.resolve_lan_ip().await?;
        let http01_desc = format!("{}-http01", self.upnp.description);
        let key = (IpProtocol::Tcp, ext_port);
        let biz = self.state.lock().await.maps.get(&key).cloned();
        let biz_local = biz.as_ref().map(|m| m.local_port);

        let prev = self
            .check_port_owner(
                IpProtocol::Tcp,
                ext_port,
                lan_ip,
                biz.and_then(|m| m.mapped_ip),
            )
            .await
            .inspect_err(|e| {
                self.bus.update_task(
                    WorkerId::Network,
                    TaskStatus::Error,
                    format!("UPnP conflict on TCP {ext_port}"),
                    Some(e.to_string()),
                )
            })?;
        let restore = match prev {
            Some(p) if p.description != http01_desc => Some(p),
            _ => biz_local.map(|p| RouterPortRule {
                internal_client: lan_ip.to_string(),
                internal_port: p,
                lease_secs: self.upnp.lease_secs,
                description: self.upnp.description.clone(),
            }),
        };

        let target = SocketAddr::new(lan_ip, local_port);
        let lease = if self.upnp.lease_secs > 0 {
            lease_secs.min(self.upnp.lease_secs)
        } else {
            lease_secs
        };
        if let Err(e) = self
            .add_port_verified(
                IpProtocol::Tcp,
                ext_port,
                target,
                lease,
                &http01_desc,
                restore.is_some(),
            )
            .await
        {
            if let Some(p) = &restore {
                let rl = if p.lease_secs == 0 {
                    0
                } else {
                    p.lease_secs.max(60)
                };
                let _ = self
                    .mapper
                    .add_port(
                        IpProtocol::Tcp,
                        ext_port,
                        SocketAddr::new(lan_ip, p.internal_port),
                        rl,
                        &p.description,
                    )
                    .await;
            }
            self.bus.update_task(
                WorkerId::Network,
                TaskStatus::Error,
                format!("UPnP map failed for TCP {ext_port}"),
                Some(e.to_string()),
            );
            return Err(e);
        }
        if biz_local.is_some() {
            self.state.lock().await.maps.remove(&key);
            self.sync_mapped_ports().await;
        }
        self.bus.emit(
            WorkerId::Network,
            EventLevel::Info,
            "upnp",
            format!("mapped ephemeral TCP {ext_port} -> {target}"),
        );
        Ok(Some(TempPort80Lease {
            net: Some(Arc::clone(self)),
            ext_port,
            lan_ip,
            restore,
            restore_biz_local: biz_local,
        }))
    }

    async fn release_lease_inner(
        &self,
        ext_port: u16,
        lan_ip: IpAddr,
        restore: Option<RouterPortRule>,
        restore_biz_local: Option<u16>,
    ) {
        if !self.upnp.enabled {
            return;
        }
        let key = (IpProtocol::Tcp, ext_port);
        let Some(prev) = restore else {
            let _ = self.mapper.remove_port(IpProtocol::Tcp, ext_port).await;
            self.bus.emit(
                WorkerId::Network,
                EventLevel::Info,
                "upnp",
                format!("removed ephemeral TCP {ext_port}"),
            );
            return;
        };
        let target = SocketAddr::new(lan_ip, prev.internal_port);
        let rl = if prev.lease_secs == 0 {
            0
        } else {
            prev.lease_secs.max(60)
        };
        match self
            .add_port_verified(
                IpProtocol::Tcp,
                ext_port,
                target,
                rl,
                &prev.description,
                true,
            )
            .await
        {
            Ok(()) => {
                if let Some(local) = restore_biz_local {
                    self.state.lock().await.maps.insert(
                        key,
                        ManagedMap {
                            local_port: local,
                            mapped_ip: Some(lan_ip),
                            status: MapStatus::Confirmed,
                        },
                    );
                    self.sync_mapped_ports().await;
                }
                self.bus.emit(
                    WorkerId::Network,
                    EventLevel::Info,
                    "upnp",
                    format!("restored TCP {ext_port} -> {target} ({})", prev.description),
                );
            }
            Err(e) => {
                if let Some(local) = restore_biz_local {
                    self.state.lock().await.maps.insert(
                        key,
                        ManagedMap {
                            local_port: local,
                            mapped_ip: None,
                            status: MapStatus::Failed(format!("TCP {ext_port}: {e}")),
                        },
                    );
                    self.sync_mapped_ports().await;
                }
                self.bus.update_task(
                    WorkerId::Network,
                    TaskStatus::Degraded,
                    format!("failed to restore TCP {ext_port} -> {target}"),
                    Some(e.to_string()),
                );
            }
        }
    }

    pub async fn map_business_port_best_effort(&self) {
        let protos = self.upnp.protocol.transports();
        if !self.upnp.enabled || protos.is_empty() {
            return;
        }
        let (ext, local) = (self.upnp.external_port, self.upnp.local_port);
        let targets: Vec<_> = protos.iter().map(|&p| (p, ext, local)).collect();
        {
            let mut st = self.state.lock().await;
            for &(proto, e, l) in &targets {
                st.maps
                    .entry((proto, e))
                    .and_modify(|m| m.local_port = l)
                    .or_insert(ManagedMap {
                        local_port: l,
                        mapped_ip: None,
                        status: MapStatus::Pending,
                    });
            }
        }
        self.apply_mappings(&targets, &format!("UPnP map pending for port {ext}"), false)
            .await;
    }

    async fn apply_mappings(
        &self,
        targets: &[(IpProtocol, u16, u16)],
        fail_label: &str,
        recover_ready: bool,
    ) {
        if !self.upnp.enabled || targets.is_empty() {
            return;
        }
        let had_failures = !self.state.lock().await.failed_errors().is_empty();
        let lan_ip = match self.resolve_lan_ip().await {
            Ok(ip) => ip,
            Err(e) => {
                let err_str = e.to_string();
                {
                    let mut st = self.state.lock().await;
                    for &(proto, ext, local) in targets {
                        st.maps.insert(
                            (proto, ext),
                            ManagedMap {
                                local_port: local,
                                mapped_ip: None,
                                status: MapStatus::Failed(format!("{proto} {ext}: {err_str}")),
                            },
                        );
                    }
                }
                self.sync_mapped_ports().await;
                self.bus.update_task(
                    WorkerId::Network,
                    TaskStatus::Degraded,
                    fail_label,
                    Some(err_str),
                );
                return;
            }
        };
        let mut errs = Vec::new();
        for &(proto, ext, local) in targets {
            let key = (proto, ext);
            let target = SocketAddr::new(lan_ip, local);
            let own_prev_ip = self
                .state
                .lock()
                .await
                .maps
                .get(&key)
                .and_then(|m| m.mapped_ip);
            let step = async {
                self.check_port_owner(proto, ext, lan_ip, own_prev_ip)
                    .await?;
                self.add_port_verified(
                    proto,
                    ext,
                    target,
                    self.upnp.lease_secs,
                    &self.upnp.description,
                    own_prev_ip.is_some(),
                )
                .await
            }
            .await;
            match step {
                Ok(()) => {
                    let newly = {
                        let mut st = self.state.lock().await;
                        let was = st
                            .maps
                            .get(&key)
                            .is_some_and(|m| m.status == MapStatus::Confirmed);
                        st.maps.insert(
                            key,
                            ManagedMap {
                                local_port: local,
                                mapped_ip: Some(lan_ip),
                                status: MapStatus::Confirmed,
                            },
                        );
                        !was
                    };
                    if newly {
                        self.bus.emit(
                            WorkerId::Network,
                            EventLevel::Info,
                            "upnp",
                            format!("mapped {proto} {ext} -> {target}"),
                        );
                    }
                }
                Err(e) => {
                    let msg = format!("{proto} {ext}: {e}");
                    self.state.lock().await.maps.insert(
                        key,
                        ManagedMap {
                            local_port: local,
                            mapped_ip: own_prev_ip,
                            status: MapStatus::Failed(msg.clone()),
                        },
                    );
                    errs.push(msg);
                }
            }
        }
        self.sync_mapped_ports().await;
        if !errs.is_empty() {
            self.bus.update_task(
                WorkerId::Network,
                TaskStatus::Degraded,
                fail_label,
                Some(errs.join("; ")),
            );
        } else if recover_ready
            && had_failures
            && self.state.lock().await.failed_errors().is_empty()
            && let Some(report) = self.bus.snapshot().last_check
            && report.egress.verdict == PublicIpStatus::Verified
        {
            self.bus.update_task(
                WorkerId::Network,
                TaskStatus::Ready,
                public_ip_summary(&report.egress),
                None,
            );
        }
    }

    async fn rebind_all(&self) {
        if !self.upnp.enabled {
            return;
        }
        let targets: Vec<_> = self
            .state
            .lock()
            .await
            .maps
            .iter()
            .map(|(&(p, e), m)| (p, e, m.local_port))
            .collect();
        self.apply_mappings(&targets, "UPnP renewal failed", true)
            .await;
    }

    pub async fn unmap_all(&self) {
        if !self.upnp.enabled {
            return;
        }
        let ports: Vec<_> = self
            .state
            .lock()
            .await
            .maps
            .iter()
            .filter(|(_, m)| m.status == MapStatus::Confirmed)
            .map(|(&k, _)| k)
            .collect();
        let _ = tokio::time::timeout(
            self.timing.op_timeout().min(Duration::from_secs(3)),
            async {
                for (proto, p) in ports {
                    let _ = self.mapper.remove_port(proto, p).await;
                }
            },
        )
        .await;
    }

    pub async fn run_loop(self: Arc<Self>, cancel: CancellationToken) {
        let ip_iv = Duration::from_secs(self.timing.ip_check_secs.max(1));
        let mut ip_tick = tokio::time::interval_at(tokio::time::Instant::now() + ip_iv, ip_iv);
        let renew = Duration::from_secs(self.timing.upnp_renew_secs.max(1));
        let mut upnp_tick = tokio::time::interval_at(tokio::time::Instant::now() + renew, renew);
        ip_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        upnp_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = cancel.cancelled() => { self.unmap_all().await; self.bus.update_task(WorkerId::Network, TaskStatus::Idle, "stopped", None); break; }
                _ = ip_tick.tick() => { let _ = self.check_now().await; }
                _ = upnp_tick.tick(), if self.upnp.enabled => self.rebind_all().await,
            }
        }
    }
}

fn public_ip_summary(e: &PublicIpReport) -> String {
    format!(
        "verdict={:?} v4={:?} v6={:?}",
        e.verdict, e.selected_ipv4, e.selected_ipv6
    )
}

pub async fn perform_check(
    upnp_enabled: bool,
    timing: &TimingConfig,
    mapper: &dyn PortMapper,
    prober: &dyn PublicIpProber,
    mapped_ports: Vec<MappedPort>,
) -> NetworkReport {
    let t = timing.op_timeout();
    let (gw, mut raw) = tokio::join!(mapper.discover(t), prober.probe(t));
    if let Some(routed) = gw.gateway_ip.and_then(|ip| mapper.local_ip_for_gateway(ip)) {
        raw.lan_ip = Some(routed);
    }
    NetworkReport {
        egress: evaluate_public_ip(&gw, &raw, upnp_enabled),
        upnp_available: gw.upnp_available,
        mapped_ports,
    }
}

pub async fn run_one_shot_check(cfg: &Config) -> Result<NetworkReport> {
    let mapper = default_port_mapper(cfg.timing.op_timeout());
    let prober = DefaultIpProber::new()?;
    Ok(perform_check(cfg.upnp.enabled, &cfg.timing, &mapper, &prober, Vec::new()).await)
}
