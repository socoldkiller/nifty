mod mapper;

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use stunclient::StunClient;
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, watch};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::config::{Config, IpProtocol, TimingConfig, UpnpConfig};
use crate::events::{EventBus, EventLevel, TaskStatus, WorkerId, WorkerReporter};
use crate::state::{IpSample, MappedPort, NetworkReport, PublicIpReport, PublicIpStatus};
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
                .build()
                .context("initialize HTTP IP probe client")?,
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
                stun_v4: vec![sample("stun:miwifi", s1), sample("stun:cloudflare", s2)],
                http_v4: vec![sample("http:4.ipw.cn", h1), sample("http:cf-trace", h2)],
                http_v6: vec![sample("http:6.ipw.cn", h6)],
            }
        })
    }
}

fn sample<T>(source: &str, result: Result<T>) -> (String, Result<T, String>) {
    (source.into(), result.map_err(|e| format!("{e:#}")))
}

async fn probe_stun(server: &str, timeout: Duration) -> Result<Ipv4Addr> {
    let addr = tokio::time::timeout(timeout, tokio::net::lookup_host(server))
        .await
        .context("dns timeout")?
        .with_context(|| format!("resolve STUN server {server}"))?
        .find(SocketAddr::is_ipv4)
        .context("no IPv4 STUN addr")?;
    let udp = UdpSocket::bind("0.0.0.0:0")
        .await
        .context("bind STUN socket")?;
    let mut c = StunClient::new(addr);
    c.set_timeout(timeout.min(Duration::from_secs(3)));
    c.set_retry_interval(Duration::from_millis(800));
    match tokio::time::timeout(timeout, c.query_external_address_async(&udp))
        .await
        .context("stun timeout")?
        .context("query STUN address")?
    {
        SocketAddr::V4(v4) => Ok(*v4.ip()),
        SocketAddr::V6(_) => bail!("unexpected IPv6 STUN reply"),
    }
}

async fn probe_http<T: std::str::FromStr<Err = std::net::AddrParseError>>(
    client: &reqwest::Client,
    url: &str,
    cf_trace: bool,
    timeout: Duration,
) -> Result<T> {
    let text = client
        .get(url)
        .timeout(timeout)
        .send()
        .await?
        .error_for_status()?
        .text()
        .await
        .context("read IP probe response")?;
    let raw = if cf_trace {
        text.lines()
            .find_map(|l| l.strip_prefix("ip="))
            .unwrap_or("")
            .trim()
    } else {
        text.trim()
    };
    raw.parse::<T>()
        .with_context(|| format!("invalid IP payload: {raw}"))
}

pub fn is_public_v4(ip: Ipv4Addr) -> bool {
    // DDNS also excludes multicast and the two anycast exceptions in 192.0.0.0/24.
    ip.is_global() && !ip.is_multicast() && !matches!(ip.octets(), [192, 0, 0, _])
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IpChangeEvent {
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
}

/// RAII lease for an ephemeral TCP port mapping (e.g. HTTP-01 port 80).
/// Prefer awaiting [`Self::release`]; dropping without releasing spawns best-effort async cleanup.
pub struct TempPort80Lease {
    net: Option<Arc<NetworkWorker>>,
    business_lock: Option<tokio::sync::OwnedMutexGuard<()>>,
    ext_port: u16,
    temporary: SocketAddr,
    restore: Option<RouterPortRule>,
    restore_biz_local: Option<u16>,
}

impl TempPort80Lease {
    pub async fn release(mut self) {
        if let Some(net) = &self.net {
            net.release_lease_inner(
                self.ext_port,
                self.temporary,
                self.restore.clone(),
                self.restore_biz_local,
            )
            .await;
            self.net = None;
        }
    }
}

impl Drop for TempPort80Lease {
    fn drop(&mut self) {
        if let Some(net) = self.net.take()
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            let (ext, target, restore, biz) = (
                self.ext_port,
                self.temporary,
                self.restore.take(),
                self.restore_biz_local,
            );
            let lock = self.business_lock.take();
            let tracker = net.tracker.clone();
            handle.spawn(tracker.track_future(async move {
                let _lock = lock;
                net.release_lease_inner(ext, target, restore, biz).await;
            }));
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
    last_ddns_targets: Option<IpChangeEvent>,
    last_check: Option<NetworkReport>,
}

struct CheckUpdate {
    ddns_targets: Option<IpChangeEvent>,
    mapping_errors: Vec<String>,
    should_rebind: bool,
}

impl NetState {
    fn record_probe(&mut self, report: &NetworkReport) -> CheckUpdate {
        let egress = &report.egress;
        let ddns_targets = egress
            .ddns_targets()
            .map(|(ipv4, ipv6)| IpChangeEvent { ipv4, ipv6 });

        // A missing observation must not erase the last known address.
        let previous_lan = self.lan_ip;
        let previous_targets = self.last_ddns_targets;
        self.lan_ip = egress.lan_ip.or(previous_lan);
        self.gateway_ip = egress.gateway_ip.or(self.gateway_ip);
        self.last_ddns_targets = ddns_targets.or(previous_targets);

        // The first LAN address sets a baseline. The first DDNS targets count as a change.
        let lan_changed = previous_lan.is_some() && previous_lan != self.lan_ip;
        let targets_changed = previous_targets != self.last_ddns_targets;
        let mapping_errors = self.mapping_errors();
        let retry_failed_mappings = report.upnp_available && !mapping_errors.is_empty();
        let should_rebind =
            !self.maps.is_empty() && (lan_changed || targets_changed || retry_failed_mappings);

        CheckUpdate {
            ddns_targets,
            mapping_errors,
            should_rebind,
        }
    }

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

    fn mapping_errors(&self) -> Vec<String> {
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
    pub(crate) tracker: TaskTracker,
    upnp: UpnpConfig,
    timing: TimingConfig,
    mapper: Arc<dyn PortMapper>,
    prober: Arc<dyn PublicIpProber>,
    bus: EventBus,
    reporter: WorkerReporter,
    ip_tx: watch::Sender<Option<IpChangeEvent>>,
    state: Mutex<NetState>,
    business_lock: Arc<Mutex<()>>,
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
            tracker: TaskTracker::new(),
            upnp,
            timing,
            mapper,
            prober,
            reporter: bus.reporter(WorkerId::Network),
            bus,
            ip_tx: watch::channel(None).0,
            state: Mutex::default(),
            business_lock: Arc::default(),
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
        let ip = local_ip_address::local_ip().context("determine LAN IP for port mapping")?;
        ensure!(
            mapper::is_usable_lan_ip(ip),
            "cannot determine non-loopback LAN IP for port mapping"
        );
        Ok(ip)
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
        replace: Option<(SocketAddr, &str)>,
    ) -> Result<()> {
        match self.mapper.add_port(proto, ext, target, lease, desc).await {
            Ok(()) => {}
            Err(e) if matches!(e.downcast_ref(), Some(igd_next::AddPortError::PortInUse)) => {
                let current = self.mapper.find_port_mapping(proto, ext).await;
                if !replace
                    .zip(current)
                    .is_some_and(|((addr, name), rule)| rule.matches(addr, name))
                {
                    return Err(e);
                }
                self.mapper.remove_port(proto, ext).await?;
                self.mapper
                    .add_port(proto, ext, target, lease, desc)
                    .await
                    .with_context(|| format!("{e:#}; retry after remove failed"))?;
            }
            Err(e) => return Err(e),
        }
        if let Some(actual) = self.mapper.find_port_mapping(proto, ext).await {
            let actual_ip = actual.internal_client.trim().parse::<IpAddr>().ok();
            if actual_ip != Some(target.ip()) || actual.internal_port != target.port() {
                if actual_ip == Some(target.ip()) && actual.description == desc && replace.is_none()
                {
                    self.mapper.remove_port(proto, ext).await?;
                }
                bail!(
                    "UPnP {proto} {ext} points to {}:{} instead of {target}",
                    actual.internal_client,
                    actual.internal_port
                );
            }
        }
        Ok(())
    }

    pub(crate) async fn last_check(&self) -> Option<NetworkReport> {
        self.state.lock().await.last_check.clone()
    }

    pub async fn check_now(&self) -> NetworkReport {
        {
            let st = self.state.lock().await;
            if self.tracker.is_closed()
                && let Some(report) = &st.last_check
            {
                return report.clone();
            }
            self.reporter.running("checking egress & UPnP");
        }
        let mut report = perform_check(
            self.upnp.enabled,
            &self.timing,
            &*self.mapper,
            &*self.prober,
            Vec::new(),
        )
        .await;
        // Shutdown waits for side effects, never for an outstanding manual probe.
        let _commit = self.tracker.token();
        let update = {
            let mut st = self.state.lock().await;
            if self.tracker.is_closed() {
                return report;
            }
            report.mapped_ports = st.confirmed_ports();
            st.record_probe(&report)
        };
        self.publish_check(&report, update.mapping_errors);

        if update.should_rebind {
            self.map_business_port_best_effort().await;
            report.mapped_ports = self.state.lock().await.confirmed_ports();
        }
        self.state.lock().await.last_check = Some(report.clone());

        // Even unchanged targets let DDNS retry a previous failed write.
        if let Some(targets) = update.ddns_targets {
            let _ = self.ip_tx.send(Some(targets));
        }
        report
    }

    fn publish_check(&self, report: &NetworkReport, mapping_errors: Vec<String>) {
        let mut summary = public_ip_summary(&report.egress);
        let status = match report.egress.verdict {
            PublicIpStatus::Verified if !mapping_errors.is_empty() => {
                summary.push_str(" (UPnP pending)");
                TaskStatus::Degraded
            }
            PublicIpStatus::Verified => TaskStatus::Ready,
            PublicIpStatus::ProxyInterference => TaskStatus::Degraded,
            _ => TaskStatus::Error,
        };
        let mut errs = Vec::new();
        if report.egress.verdict != PublicIpStatus::Verified && !report.egress.advice.is_empty() {
            errs.push(report.egress.advice.join("; "));
        }
        errs.extend(mapping_errors);
        self.bus.set_check(report.clone());
        self.reporter
            .set_status(status, summary, (!errs.is_empty()).then(|| errs.join("; ")));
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
        // Only reserve the business mapping when HTTP-01 borrows the same TCP port.
        let business_lock = if ext_port == self.upnp.external_port
            && self.upnp.protocol.transports().contains(&IpProtocol::Tcp)
        {
            Some(self.business_lock.clone().lock_owned().await)
        } else {
            None
        };
        ensure!(!self.tracker.is_closed(), "network worker stopped");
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
                self.reporter
                    .error(format!("UPnP conflict on TCP {ext_port}"), e)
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
        let mut borrowed = TempPort80Lease {
            net: Some(Arc::clone(self)),
            business_lock,
            ext_port,
            temporary: target,
            restore,
            restore_biz_local: biz_local,
        };
        if let Err(e) = self
            .add_port_verified(
                IpProtocol::Tcp,
                ext_port,
                target,
                lease,
                &http01_desc,
                borrowed.restore.as_ref().map(|p| {
                    (
                        SocketAddr::new(lan_ip, p.internal_port),
                        p.description.as_str(),
                    )
                }),
            )
            .await
        {
            if borrowed.restore.is_some() {
                borrowed.release().await;
            } else {
                borrowed.net = None;
            }
            self.reporter
                .error(format!("UPnP map failed for TCP {ext_port}"), &e);
            return Err(e);
        }
        if biz_local.is_some() {
            self.state.lock().await.maps.remove(&key);
            self.sync_mapped_ports().await;
        }
        self.reporter.emit(
            EventLevel::Info,
            "upnp",
            format!("mapped ephemeral TCP {ext_port} -> {target}"),
        );
        Ok(Some(borrowed))
    }

    async fn release_lease_inner(
        &self,
        ext_port: u16,
        temporary: SocketAddr,
        restore: Option<RouterPortRule>,
        restore_biz_local: Option<u16>,
    ) {
        if !self.upnp.enabled {
            return;
        }
        let key = (IpProtocol::Tcp, ext_port);
        let lan_ip = temporary.ip();
        let desc = format!("{}-http01", self.upnp.description);
        let Some(prev) = restore else {
            if let Some(rule) = self
                .mapper
                .find_port_mapping(IpProtocol::Tcp, ext_port)
                .await
                && !rule.matches(temporary, &desc)
            {
                return;
            }
            if let Err(e) = self.mapper.remove_port(IpProtocol::Tcp, ext_port).await {
                tracing::warn!(ext_port, error = %format_args!("{e:#}"), "temporary mapping cleanup failed");
                return;
            }
            self.reporter.emit(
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
        let result = self
            .add_port_verified(
                IpProtocol::Tcp,
                ext_port,
                target,
                rl,
                &prev.description,
                Some((temporary, &desc)),
            )
            .await;
        if let Some(local_port) = restore_biz_local {
            let (mapped_ip, status) = match &result {
                Ok(()) => (Some(lan_ip), MapStatus::Confirmed),
                Err(e) => (None, MapStatus::Failed(format!("TCP {ext_port}: {e:#}"))),
            };
            self.state.lock().await.maps.insert(
                key,
                ManagedMap {
                    local_port,
                    mapped_ip,
                    status,
                },
            );
            self.sync_mapped_ports().await;
        }
        match result {
            Ok(()) => self.reporter.emit(
                EventLevel::Info,
                "upnp",
                format!("restored TCP {ext_port} -> {target} ({})", prev.description),
            ),
            Err(e) => self
                .reporter
                .degraded(format!("failed to restore TCP {ext_port} -> {target}"), e),
        }
    }

    async fn map_port(
        &self,
        proto: IpProtocol,
        ext: u16,
        map: &ManagedMap,
        ip: IpAddr,
    ) -> Result<()> {
        self.check_port_owner(proto, ext, ip, map.mapped_ip).await?;
        let desc = self.upnp.description.as_str();
        self.add_port_verified(
            proto,
            ext,
            SocketAddr::new(ip, map.local_port),
            self.upnp.lease_secs,
            desc,
            map.mapped_ip
                .map(|old| (SocketAddr::new(old, map.local_port), desc)),
        )
        .await
    }

    pub async fn map_business_port_best_effort(&self) {
        let _lock = self.business_lock.lock().await;
        if !self.upnp.enabled || self.tracker.is_closed() {
            return;
        }
        let ext = self.upnp.external_port;
        let mut recovered = false;
        let lan = self.resolve_lan_ip().await;
        for &proto in self.upnp.protocol.transports() {
            let key = (proto, ext);
            let prev = self.state.lock().await.maps.get(&key).cloned();
            let mut map = prev.unwrap_or(ManagedMap {
                local_port: self.upnp.local_port,
                mapped_ip: None,
                status: MapStatus::Pending,
            });
            // A failed refresh must retain the last owned target for shutdown.
            let result = match &lan {
                Ok(ip) => self
                    .map_port(proto, ext, &map, *ip)
                    .await
                    .map(|()| *ip)
                    .map_err(|e| format!("{e:#}")),
                Err(e) => Err(format!("{e:#}")),
            };
            match result {
                Ok(ip) => {
                    recovered |= matches!(map.status, MapStatus::Failed(_));
                    if map.status != MapStatus::Confirmed {
                        let target = SocketAddr::new(ip, map.local_port);
                        self.reporter.emit(
                            EventLevel::Info,
                            "upnp",
                            format!("mapped {proto} {ext} -> {target}"),
                        );
                    }
                    map.mapped_ip = Some(ip);
                    map.status = MapStatus::Confirmed;
                }
                Err(e) => map.status = MapStatus::Failed(format!("{proto} {ext}: {e}")),
            }
            self.state.lock().await.maps.insert(key, map);
        }
        self.sync_mapped_ports().await;
        let errs = self.state.lock().await.mapping_errors();
        if !errs.is_empty() {
            self.reporter
                .degraded("UPnP mapping failed", errs.join("; "));
        } else if recovered
            && let Some(report) = self.bus.snapshot().last_check
            && report.egress.verdict == PublicIpStatus::Verified
        {
            self.reporter.ready(public_ip_summary(&report.egress));
        }
    }

    pub async fn unmap_all(&self) {
        let _lock = self.business_lock.lock().await;
        let ports: Vec<_> = self
            .state
            .lock()
            .await
            .maps
            .iter()
            .filter_map(|(&k, m)| Some((k, m.mapped_ip?, m.local_port)))
            .collect();
        let _ = tokio::time::timeout(
            self.timing.op_timeout().min(Duration::from_secs(3)),
            async {
                for ((proto, p), ip, local) in ports {
                    if let Some(rule) = self.mapper.find_port_mapping(proto, p).await
                        && !rule.matches(SocketAddr::new(ip, local), &self.upnp.description)
                    {
                        continue;
                    }
                    let _ = self.mapper.remove_port(proto, p).await;
                }
            },
        )
        .await;
    }

    pub async fn run_loop(self: Arc<Self>, cancel: CancellationToken) {
        let ip_iv = Duration::from_secs(self.timing.ip_check_secs.max(1));
        let mut ip_tick = tokio::time::interval_at(tokio::time::Instant::now() + ip_iv, ip_iv);
        let mut renew = Duration::from_secs(self.timing.upnp_renew_secs.max(1));
        if self.upnp.lease_secs > 0 {
            renew = renew.min(Duration::from_secs(self.upnp.lease_secs.into()) / 2);
        }
        let mut upnp_tick = tokio::time::interval_at(tokio::time::Instant::now() + renew, renew);
        ip_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        upnp_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = cancel.cancelled() => {
                    self.tracker.close();
                    self.unmap_all().await;
                    self.reporter.idle("stopped");
                    break;
                }
                _ = ip_tick.tick() => { let _ = self.check_now().await; }
                _ = upnp_tick.tick(), if self.upnp.enabled => self.map_business_port_best_effort().await,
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

#[cfg(test)]
mod tests {
    use super::*;

    fn with_mapping(status: MapStatus) -> NetState {
        let mut state = NetState::default();
        state.maps.insert(
            (IpProtocol::Tcp, 443),
            ManagedMap {
                local_port: 443,
                mapped_ip: None,
                status,
            },
        );
        state
    }

    fn empty_probe() -> NetworkReport {
        NetworkReport {
            egress: evaluate_public_ip(&GatewayInfo::default(), &IpProbeSamples::default(), true),
            upnp_available: false,
            mapped_ports: Vec::new(),
        }
    }

    #[test]
    fn rebind_on_lan_change_or_first_ddns_targets_but_not_missing_samples() {
        let mut state = with_mapping(MapStatus::Pending);
        let mut report = empty_probe();
        report.egress.lan_ip = Some(Ipv4Addr::new(192, 168, 1, 10).into());
        report.egress.gateway_ip = Some(Ipv4Addr::new(192, 168, 1, 1));
        assert!(!state.record_probe(&report).should_rebind);

        report.egress.verdict = PublicIpStatus::Verified;
        report.egress.selected_ipv4 = Some(Ipv4Addr::new(120, 20, 30, 40));
        assert!(!NetState::default().record_probe(&report).should_rebind);
        let first = state.record_probe(&report);
        assert!(first.should_rebind);
        assert!(first.ddns_targets.is_some());

        let missed = state.record_probe(&empty_probe());
        assert!(!missed.should_rebind);
        assert!(missed.ddns_targets.is_none());
        assert_eq!(state.lan_ip, report.egress.lan_ip);
        assert_eq!(state.gateway_ip, report.egress.gateway_ip);
        assert_eq!(state.last_ddns_targets, first.ddns_targets);

        let unchanged = state.record_probe(&report);
        assert!(!unchanged.should_rebind);
        assert_eq!(unchanged.ddns_targets, first.ddns_targets);
        report.egress.lan_ip = Some(Ipv4Addr::new(192, 168, 1, 11).into());
        assert!(state.record_probe(&report).should_rebind);
    }

    #[test]
    fn retry_failed_mappings_when_gateway_is_available() {
        let mut state = with_mapping(MapStatus::Failed("port busy".into()));
        let mut report = empty_probe();
        let offline = state.record_probe(&report);
        assert_eq!(offline.mapping_errors, ["port busy"]);
        assert!(!offline.should_rebind);

        report.upnp_available = true;
        assert!(state.record_probe(&report).should_rebind);
        assert!(
            !with_mapping(MapStatus::Confirmed)
                .record_probe(&report)
                .should_rebind
        );
    }
}
