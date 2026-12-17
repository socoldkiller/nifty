use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU16;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use crab_nat::{
    GatewayAddress, InternetProtocol, MappingFailure, PortMapping as CrabPortMapping,
    PortMappingOptions, PortMappingType, TimeoutConfig as CrabTimeoutConfig, VersionCode,
};
use igd_next::PortMappingProtocol;
use igd_next::aio::Gateway;
use igd_next::aio::tokio::{Tokio as IgdTokio, search_gateway};
use stunclient::StunClient;
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{Mutex, mpsc};
use tokio_util::sync::CancellationToken;

use crate::config::{Config, TimingConfig, TransportProto, UpnpConfig};
use crate::state::{
    CheckReport, EgressCheck, EgressVerdict, EventBus, EventLevel, IpSourceSample, MappedPort,
    TaskStatus, WorkerId, now_ms,
};
pub use crate::workers::BoxFuture;

const UPNP_MISSING_ADVICE: &str = "未发现 UPnP / NAT-PMP / PCP 路由器，请开启 UPnP/NAT-PMP 或手动端口转发";
pub const EPHEMERAL_PORT_LEASE_SECS: u32 = 180;

fn is_fake_ip_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 198 && (o[1] & 0xfe) == 18 // RFC 2544 / Clash & Mihomo fake-ip
}

fn is_usable_lan_ip(ip: IpAddr) -> bool {
    !ip.is_loopback() && !ip.is_unspecified() && !matches!(ip, IpAddr::V4(v4) if is_fake_ip_v4(v4))
}

/// Local IPv4 on the interface routed to `gateway_ip` (avoids VPN/TUN owning default route).
pub fn lan_ip_for_gateway(gateway_ip: Ipv4Addr) -> Option<IpAddr> {
    let sock = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    sock.connect((gateway_ip, 1900)).ok()?;
    let ip = sock.local_addr().ok()?.ip();
    is_usable_lan_ip(ip).then_some(ip)
}

/// Detect local IPv4 router gateway via `netdev`, preferring physical non-TUN interfaces.
pub fn detect_default_gateway_v4() -> Option<Ipv4Addr> {
    let pick = |ips: &[Ipv4Addr]| ips.iter().copied().find(|&ip| is_usable_lan_ip(IpAddr::V4(ip)));
    if let Ok(iface) = netdev::get_default_interface()
        && !iface.is_tun()
        && let Some(ip) = iface.gateway.as_ref().and_then(|g| pick(&g.ipv4))
    {
        return Some(ip);
    }
    netdev::get_interfaces()
        .into_iter()
        .filter(|i| !i.is_loopback() && i.is_up() && !i.is_tun())
        .find_map(|i| i.gateway.as_ref().and_then(|g| pick(&g.ipv4)))
        .or_else(|| netdev::get_default_gateway().ok().and_then(|g| pick(&g.ipv4)))
}

#[derive(Clone, Debug, Default)]
pub struct GatewayInfo {
    pub gateway_ip: Option<Ipv4Addr>,
    pub wan_ip: Option<Ipv4Addr>,
    pub upnp_available: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExistingPortMapping {
    pub internal_client: String,
    pub internal_port: u16,
    pub lease_secs: u32,
    pub description: String,
}

fn igd_proto(proto: TransportProto) -> PortMappingProtocol {
    match proto {
        TransportProto::Tcp => PortMappingProtocol::TCP,
        TransportProto::Udp => PortMappingProtocol::UDP,
    }
}

fn crab_proto(proto: TransportProto) -> InternetProtocol {
    match proto {
        TransportProto::Tcp => InternetProtocol::Tcp,
        TransportProto::Udp => InternetProtocol::Udp,
    }
}

pub trait PortMapper: Send + Sync {
    fn discover(&self, timeout: Duration) -> BoxFuture<'_, GatewayInfo>;
    fn add_port(&self, proto: TransportProto, ext_port: u16, local_addr: SocketAddr, lease_secs: u32, desc: &str) -> BoxFuture<'_, Result<()>>;
    fn remove_port(&self, proto: TransportProto, ext_port: u16) -> BoxFuture<'_, Result<()>>;
    fn find_port_mapping(&self, _proto: TransportProto, _ext_port: u16) -> BoxFuture<'_, Option<ExistingPortMapping>> { Box::pin(async { None }) }
    fn local_ip_for_gateway(&self, _gateway_ip: Ipv4Addr) -> Option<IpAddr> { None }
}

pub struct IgdPortMapper {
    gw: Mutex<Option<Gateway<IgdTokio>>>,
    timeout: Duration,
}

impl Default for IgdPortMapper {
    fn default() -> Self { Self::new(Duration::from_secs(5)) }
}

impl IgdPortMapper {
    pub fn new(timeout: Duration) -> Self {
        Self { gw: Mutex::default(), timeout: timeout.max(Duration::from_secs(1)) }
    }

    async fn gateway(&self, timeout: Duration) -> Result<Gateway<IgdTokio>> {
        if let Some(g) = self.gw.lock().await.clone() { return Ok(g); }
        let mut opts = igd_next::SearchOptions::default();
        opts.timeout = Some(timeout);
        let g = search_gateway(opts).await.context("UPnP gateway not found")?;
        *self.gw.lock().await = Some(g.clone());
        Ok(g)
    }

    async fn add_port_once(
        &self,
        gw: &Gateway<IgdTokio>,
        proto: TransportProto,
        ext: u16,
        local: SocketAddr,
        lease: u32,
        desc: &str,
    ) -> Result<()> {
        let p = igd_proto(proto);
        let call = |l| async move {
            tokio::time::timeout(self.timeout, gw.add_port(p, ext, local, l, desc))
                .await
                .map_err(|_| anyhow!("UPnP add_port({proto} {ext}) timed out"))
        };
        match call(lease).await? {
            Ok(()) => Ok(()),
            // UPnP standard error 725: gateway only accepts permanent leases (lease == 0).
            Err(igd_next::AddPortError::OnlyPermanentLeasesSupported) if lease > 0 => {
                tracing::info!(%proto, ext_port = ext, "UPnP gateway requires permanent leases (725); retrying with lease=0");
                call(0).await?.map_err(|e| anyhow!("UPnP add_port({proto} {ext}, lease=0) failed: {e}"))
            }
            Err(e) => Err(anyhow!("UPnP add_port({proto} {ext}) failed: {e}")),
        }
    }
}

impl PortMapper for IgdPortMapper {
    fn discover(&self, timeout: Duration) -> BoxFuture<'_, GatewayInfo> {
        Box::pin(async move {
            let mut opts = igd_next::SearchOptions::default();
            opts.timeout = Some(timeout);
            let (gw, fresh) = match search_gateway(opts).await {
                Ok(gw) => {
                    *self.gw.lock().await = Some(gw.clone());
                    (gw, true)
                }
                Err(_) => match self.gw.lock().await.clone() {
                    Some(cached) => (cached, false),
                    None => return GatewayInfo::default(),
                },
            };
            let gateway_ip = match gw.addr.ip() { IpAddr::V4(v4) => Some(v4), IpAddr::V6(_) => None };
            match tokio::time::timeout(timeout, gw.get_external_ip()).await {
                Ok(Ok(IpAddr::V4(v4))) => GatewayInfo { gateway_ip, wan_ip: Some(v4), upnp_available: true },
                Ok(Ok(IpAddr::V6(_))) => GatewayInfo { gateway_ip, wan_ip: None, upnp_available: true },
                _ => GatewayInfo { gateway_ip, wan_ip: None, upnp_available: fresh },
            }
        })
    }

    fn add_port(&self, proto: TransportProto, ext_port: u16, local_addr: SocketAddr, lease_secs: u32, desc: &str) -> BoxFuture<'_, Result<()>> {
        let desc = desc.to_string();
        Box::pin(async move {
            let gw = self.gateway(self.timeout).await?;
            if self.add_port_once(&gw, proto, ext_port, local_addr, lease_secs, &desc).await.is_ok() {
                return Ok(());
            }
            *self.gw.lock().await = None;
            let gw = self.gateway(self.timeout).await?;
            self.add_port_once(&gw, proto, ext_port, local_addr, lease_secs, &desc).await
        })
    }

    fn remove_port(&self, proto: TransportProto, ext_port: u16) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let Ok(gw) = self.gateway(self.timeout).await else { return Ok(()); };
            match tokio::time::timeout(self.timeout, gw.remove_port(igd_proto(proto), ext_port))
                .await
                .map_err(|_| anyhow!("UPnP remove_port({proto} {ext_port}) timed out"))?
            {
                Ok(()) | Err(igd_next::RemovePortError::NoSuchPortMapping) => Ok(()),
                Err(e) => Err(anyhow!("UPnP remove_port({proto} {ext_port}) failed: {e}")),
            }
        })
    }

    fn find_port_mapping(&self, proto: TransportProto, ext_port: u16) -> BoxFuture<'_, Option<ExistingPortMapping>> {
        Box::pin(async move {
            let Ok(gw) = self.gateway(self.timeout).await else { return None; };
            let want_proto = igd_proto(proto);
            tokio::time::timeout(self.timeout, async {
                for index in 0..128u32 {
                    match gw.get_generic_port_mapping_entry(index).await {
                        Ok(e) => {
                            if e.enabled
                                && e.protocol == want_proto
                                && e.external_port == ext_port
                                && e.remote_host.trim().is_empty()
                            {
                                return Some(ExistingPortMapping {
                                    internal_client: e.internal_client,
                                    internal_port: e.internal_port,
                                    lease_secs: e.lease_duration,
                                    description: e.port_mapping_description,
                                });
                            }
                        }
                        Err(_) => break,
                    }
                }
                None
            }).await.ok().flatten()
        })
    }

    fn local_ip_for_gateway(&self, gateway_ip: Ipv4Addr) -> Option<IpAddr> { lan_ip_for_gateway(gateway_ip) }
}

fn crab_timeout(budget: Duration) -> CrabTimeoutConfig {
    let initial = Duration::from_millis(250).min(budget.max(Duration::from_millis(50)));
    CrabTimeoutConfig { initial_timeout: initial, max_retries: 2, max_retry_timeout: Some(Duration::from_secs(1).min(budget.max(initial))) }
}

/// NAT-PMP (RFC 6886) + PCP (RFC 6887) port mapper backed by `crab_nat` and `netdev`.
pub struct CrabNatPortMapper {
    gw: Mutex<Option<Ipv4Addr>>,
    mappings: Mutex<HashMap<(TransportProto, u16), CrabPortMapping>>,
    timeout: Duration,
}

impl CrabNatPortMapper {
    pub fn new(timeout: Duration) -> Self {
        Self { gw: Mutex::default(), mappings: Mutex::default(), timeout: timeout.max(Duration::from_secs(1)) }
    }

    async fn resolve_gateway(&self) -> Option<Ipv4Addr> {
        if let Some(gw) = detect_default_gateway_v4() {
            *self.gw.lock().await = Some(gw);
            return Some(gw);
        }
        *self.gw.lock().await
    }
}

impl PortMapper for CrabNatPortMapper {
    fn discover(&self, timeout: Duration) -> BoxFuture<'_, GatewayInfo> {
        Box::pin(async move {
            let Some(gw_ip) = self.resolve_gateway().await else { return GatewayInfo::default(); };
            match tokio::time::timeout(timeout, crab_nat::natpmp::external_address(gw_ip.into(), Some(crab_timeout(timeout)))).await {
                Ok(Ok(wan_ip)) => GatewayInfo { gateway_ip: Some(gw_ip), wan_ip: Some(wan_ip), upnp_available: true },
                Ok(Err(crab_nat::natpmp::Failure::UnsupportedVersion(VersionCode::Pcp))) => {
                    GatewayInfo { gateway_ip: Some(gw_ip), wan_ip: None, upnp_available: true }
                }
                _ => GatewayInfo { gateway_ip: Some(gw_ip), wan_ip: None, upnp_available: false },
            }
        })
    }

    fn add_port(&self, proto: TransportProto, ext_port: u16, local_addr: SocketAddr, lease_secs: u32, _desc: &str) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let ext_nz = NonZeroU16::new(ext_port).ok_or_else(|| anyhow!("NAT-PMP/PCP external port must be > 0"))?;
            let int_nz = NonZeroU16::new(local_addr.port()).ok_or_else(|| anyhow!("NAT-PMP/PCP local port must be > 0"))?;
            let gw_addr: GatewayAddress = self.resolve_gateway().await.ok_or_else(|| anyhow!("NAT-PMP/PCP gateway not found"))?.into();
            let key = (proto, ext_port);

            if let Some(mut m) = self.mappings.lock().await.get(&key).cloned() {
                let same_client = !matches!(m.mapping_type(), PortMappingType::Pcp { client, .. } if client != local_addr.ip());
                if m.gateway() == gw_addr && m.internal_port() == int_nz && same_client
                    && let Ok(Ok(())) = tokio::time::timeout(self.timeout, m.renew()).await
                    && m.external_port().get() == ext_port
                {
                    self.mappings.lock().await.insert(key, m);
                    return Ok(());
                }
            }

            let opts = PortMappingOptions {
                external_port: Some(ext_nz),
                lifetime_seconds: (lease_secs > 0).then_some(lease_secs),
                timeout_config: Some(crab_timeout(self.timeout)),
            };
            let ip_proto = crab_proto(proto);
            let req = async {
                match CrabPortMapping::new(gw_addr, local_addr.ip(), ip_proto, int_nz, opts).await {
                    Ok(m) => Ok(m),
                    // Some NAT-PMP-only gateways silently drop PCP v2 packets instead of replying UNSUPP_VERSION.
                    Err(MappingFailure::Pcp(_)) => {
                        crab_nat::natpmp::port_mapping(gw_addr, ip_proto, int_nz, opts).await.map_err(MappingFailure::from)
                    }
                    Err(e) => Err(e),
                }
            };
            let mapping = tokio::time::timeout(self.timeout, req)
                .await
                .map_err(|_| anyhow!("NAT-PMP/PCP add_port({proto} {ext_port}) timed out"))?
                .map_err(|e| anyhow!("NAT-PMP/PCP add_port({proto} {ext_port}) failed: {e}"))?;
            let assigned = mapping.external_port().get();
            if assigned != ext_port {
                let _ = tokio::time::timeout(self.timeout, mapping.try_drop()).await;
                return Err(anyhow!("NAT-PMP/PCP assigned external {proto} port {assigned} instead of {ext_port}"));
            }
            self.mappings.lock().await.insert(key, mapping);
            Ok(())
        })
    }

    fn remove_port(&self, proto: TransportProto, ext_port: u16) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let Some(mapping) = self.mappings.lock().await.remove(&(proto, ext_port)) else { return Ok(()); };
            tokio::time::timeout(self.timeout, mapping.try_drop())
                .await
                .map_err(|_| anyhow!("NAT-PMP/PCP remove_port({proto} {ext_port}) timed out"))?
                .map_err(|(e, _)| anyhow!("NAT-PMP/PCP remove_port({proto} {ext_port}) failed: {e}"))
        })
    }

    fn local_ip_for_gateway(&self, gateway_ip: Ipv4Addr) -> Option<IpAddr> { lan_ip_for_gateway(gateway_ip) }
}

/// Composes a primary `PortMapper` (UPnP IGD) with a fallback `PortMapper` (NAT-PMP / PCP).
pub struct FallbackPortMapper {
    primary: Arc<dyn PortMapper>,
    fallback: Arc<dyn PortMapper>,
    owners: Mutex<BTreeMap<(TransportProto, u16), bool>>, // true = primary, false = fallback
}

impl FallbackPortMapper {
    pub fn new(primary: Arc<dyn PortMapper>, fallback: Arc<dyn PortMapper>) -> Self {
        Self { primary, fallback, owners: Mutex::default() }
    }
}

impl PortMapper for FallbackPortMapper {
    fn discover(&self, timeout: Duration) -> BoxFuture<'_, GatewayInfo> {
        Box::pin(async move {
            let p = self.primary.discover(timeout).await;
            if p.upnp_available { return p; }
            let f = self.fallback.discover(timeout).await;
            GatewayInfo { gateway_ip: f.gateway_ip.or(p.gateway_ip), wan_ip: f.wan_ip.or(p.wan_ip), upnp_available: f.upnp_available }
        })
    }

    fn add_port(&self, proto: TransportProto, ext_port: u16, local_addr: SocketAddr, lease_secs: u32, desc: &str) -> BoxFuture<'_, Result<()>> {
        let desc = desc.to_string();
        Box::pin(async move {
            let key = (proto, ext_port);
            match self.primary.add_port(proto, ext_port, local_addr, lease_secs, &desc).await {
                Ok(()) => {
                    if self.owners.lock().await.insert(key, true) == Some(false) {
                        let _ = self.fallback.remove_port(proto, ext_port).await;
                    }
                    Ok(())
                }
                Err(pe) => match self.fallback.add_port(proto, ext_port, local_addr, lease_secs, &desc).await {
                    Ok(()) => {
                        tracing::info!(%proto, ext_port, %local_addr, upnp_error = %pe, "UPnP failed; mapped via NAT-PMP/PCP fallback");
                        self.owners.lock().await.insert(key, false);
                        Ok(())
                    }
                    Err(fe) => Err(anyhow!("port mapping failed for {proto} {ext_port} (UPnP: {pe}; NAT-PMP/PCP: {fe})")),
                },
            }
        })
    }

    fn remove_port(&self, proto: TransportProto, ext_port: u16) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            match self.owners.lock().await.remove(&(proto, ext_port)) {
                Some(false) => self.fallback.remove_port(proto, ext_port).await,
                _ => self.primary.remove_port(proto, ext_port).await,
            }
        })
    }

    fn find_port_mapping(&self, proto: TransportProto, ext_port: u16) -> BoxFuture<'_, Option<ExistingPortMapping>> {
        Box::pin(async move {
            match self.primary.find_port_mapping(proto, ext_port).await {
                Some(m) => Some(m),
                None => self.fallback.find_port_mapping(proto, ext_port).await,
            }
        })
    }

    fn local_ip_for_gateway(&self, gateway_ip: Ipv4Addr) -> Option<IpAddr> {
        self.primary.local_ip_for_gateway(gateway_ip).or_else(|| self.fallback.local_ip_for_gateway(gateway_ip))
    }
}

pub fn default_port_mapper(timeout: Duration) -> FallbackPortMapper {
    FallbackPortMapper::new(Arc::new(IgdPortMapper::new(timeout)), Arc::new(CrabNatPortMapper::new(timeout)))
}

#[derive(Clone, Debug, Default)]
pub struct RawEgressSamples {
    pub lan_ip: Option<IpAddr>,
    pub local_global_v6: Vec<Ipv6Addr>,
    pub stun_v4: Vec<(String, Result<Ipv4Addr, String>)>,
    pub http_v4: Vec<(String, Result<Ipv4Addr, String>)>,
    pub http_v6: Vec<(String, Result<Ipv6Addr, String>)>,
}

pub trait EgressProber: Send + Sync {
    fn probe(&self, timeout: Duration) -> BoxFuture<'_, RawEgressSamples>;
}

pub struct RealEgressProber {
    http: reqwest::Client,
}

impl RealEgressProber {
    pub fn new() -> Result<Self> {
        Ok(Self { http: reqwest::Client::builder().no_proxy().user_agent("certpilot/0.1").build()? })
    }
}

impl EgressProber for RealEgressProber {
    fn probe(&self, timeout: Duration) -> BoxFuture<'_, RawEgressSamples> {
        Box::pin(async move {
            let lan_ip = local_ip_address::local_ip().ok();
            let local_global_v6 = local_ip_address::list_afinet_netifas()
                .unwrap_or_default()
                .into_iter()
                .filter_map(|(_, ip)| match ip { IpAddr::V6(v6) if is_public_v6(v6) => Some(v6), _ => None })
                .collect();
            let (s1, s2, h1, h2, h6) = tokio::join!(
                probe_stun("stun.miwifi.com:3478", timeout),
                probe_stun("stun.cloudflare.com:3478", timeout),
                probe_http(&self.http, "https://4.ipw.cn", false, timeout),
                probe_http(&self.http, "https://1.1.1.1/cdn-cgi/trace", true, timeout),
                probe_http::<Ipv6Addr>(&self.http, "https://6.ipw.cn", false, timeout),
            );
            RawEgressSamples {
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
        .await.map_err(|_| "dns timeout".to_string())?
        .map_err(|e| e.to_string())?
        .find(SocketAddr::is_ipv4)
        .ok_or_else(|| "no IPv4 STUN addr".to_string())?;
    let udp = UdpSocket::bind("0.0.0.0:0").await.map_err(|e| e.to_string())?;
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

async fn probe_http<T: std::str::FromStr>(client: &reqwest::Client, url: &str, cf_trace: bool, timeout: Duration) -> Result<T, String> {
    let text = client.get(url).timeout(timeout).send().await
        .and_then(reqwest::Response::error_for_status).map_err(|e| e.to_string())?
        .text().await.map_err(|e| e.to_string())?;
    let raw = if cf_trace {
        text.lines().find_map(|l| l.strip_prefix("ip=")).unwrap_or("").trim()
    } else {
        text.trim()
    };
    raw.parse::<T>().map_err(|_| format!("invalid IP payload: {raw}"))
}

pub fn is_public_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    let special = o[0] == 0
        || (o[0] == 100 && (o[1] & 0xc0) == 64)
        || (o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2))
        || is_fake_ip_v4(ip)
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
        || o[0] >= 240;
    !(ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_broadcast() || ip.is_multicast() || ip.is_unspecified() || special)
}

pub fn is_public_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    (s[0] & 0xe000) == 0x2000 && !(s[0] == 0x2001 && s[1] == 0x0db8)
}

fn collect_samples<T: Copy + Into<IpAddr>>(
    list: &[(String, Result<T, String>)],
    is_public: fn(T) -> bool,
    out: &mut Vec<IpSourceSample>,
) -> Vec<T> {
    let mut valid = Vec::new();
    for (src, res) in list {
        match res {
            Ok(ip) => {
                if is_public(*ip) { valid.push(*ip); }
                out.push(IpSourceSample { source: src.clone(), ip: Some((*ip).into()), error: None });
            }
            Err(e) => out.push(IpSourceSample { source: src.clone(), ip: None, error: Some(e.clone()) }),
        }
    }
    valid
}

/// Cross-check UPnP WAN IP, UDP STUN, direct HTTP probes, and IPv6 to prevent dirty DDNS writes.
pub fn evaluate_egress(gw: &GatewayInfo, raw: &RawEgressSamples) -> EgressCheck {
    let mut samples = Vec::new();
    if let Some(wan) = gw.wan_ip {
        samples.push(IpSourceSample { source: "upnp:wan".into(), ip: Some(wan.into()), error: None });
    }
    let stun_ips = collect_samples(&raw.stun_v4, is_public_v4, &mut samples);
    let http_ips = collect_samples(&raw.http_v4, is_public_v4, &mut samples);
    let http_v6 = collect_samples(&raw.http_v6, is_public_v6, &mut samples);

    let selected_ipv6 = http_v6.into_iter().find(|ip| raw.local_global_v6.contains(ip))
        .or_else(|| raw.local_global_v6.first().copied());
    let mut advice = Vec::new();
    if !gw.upnp_available { advice.push(UPNP_MISSING_ADVICE.into()); }

    let stun_ok = unanimous(&stun_ips);
    let (verdict, selected_ipv4) = if let Some(wan) = gw.wan_ip.filter(|ip| !is_public_v4(*ip)) {
        advice.push(format!("WAN IP 为非公网 ({wan})，判定 CGNAT/双层 NAT，阻止写入 IPv4 DDNS"));
        if selected_ipv6.is_some() { advice.push("检测到公网 IPv6，可走 IPv6（注意放行路由 IPv6 防火墙）".into()); }
        (EgressVerdict::CgnatOrDoubleNat, None)
    } else if let Some(wan) = gw.wan_ip.filter(|ip| is_public_v4(*ip)) {
        if stun_ips.iter().any(|s| *s != wan) {
            advice.push(format!("WAN ({wan}) 与 STUN ({stun_ips:?}) 不一致，疑似多出口漂移，拒绝写 DDNS"));
            (EgressVerdict::MultiEgressDrift, None)
        } else if http_ips.iter().any(|ip| *ip != wan) {
            advice.push(format!("HTTP 探针 ({http_ips:?}) 偏离 WAN ({wan})，疑似透明代理，已采信 WAN"));
            (EgressVerdict::ProxyInterference, Some(wan))
        } else {
            (EgressVerdict::Verified, Some(wan))
        }
    } else if stun_ips.len() >= 2 && stun_ok.is_none() {
        advice.push(format!("多 STUN 节点 IP 冲突 ({stun_ips:?})，疑似多出口池，拒绝写 DDNS"));
        (EgressVerdict::MultiEgressDrift, None)
    } else if let Some(stun_ip) = stun_ok {
        if http_ips.iter().any(|ip| *ip != stun_ip) {
            advice.push(format!("HTTP 探针偏离 STUN ({stun_ip})，疑似透明 HTTP 代理，已采信 STUN"));
            (EgressVerdict::ProxyInterference, Some(stun_ip))
        } else {
            (EgressVerdict::Verified, Some(stun_ip))
        }
    } else if let Some(http_ip) = unanimous(&http_ips) {
        (EgressVerdict::Verified, Some(http_ip))
    } else if http_ips.len() >= 2 {
        advice.push(format!("HTTP 探针多出口冲突 ({http_ips:?})，拒绝写 DDNS"));
        (EgressVerdict::MultiEgressDrift, None)
    } else if selected_ipv6.is_some() {
        (EgressVerdict::Verified, None)
    } else {
        advice.push("未探测到可用公网 IPv4/IPv6".into());
        (EgressVerdict::NoPublicIp, None)
    };

    EgressCheck {
        verdict,
        selected_ipv4,
        selected_ipv6,
        lan_ip: raw.lan_ip,
        gateway_ip: gw.gateway_ip,
        gateway_admin_url: gw.gateway_ip.map(|ip| format!("http://{ip}")),
        wan_ip: gw.wan_ip,
        samples,
        advice,
    }
}

fn unanimous(ips: &[Ipv4Addr]) -> Option<Ipv4Addr> {
    let first = *ips.first()?;
    ips.iter().all(|ip| *ip == first).then_some(first)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IpChangeEvent {
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
}

/// Handle returned by [`NetworkWorker::borrow_port`]; pass to [`NetworkWorker::release_borrowed_port`]
/// to restore any snapshotted same-host mapping or remove the ephemeral port mapping.
#[derive(Debug)]
pub struct BorrowedPort {
    ext_port: u16,
    lan_ip: Option<IpAddr>,
    restore: Option<ExistingPortMapping>,
    restore_active_local: Option<u16>,
    active: bool,
}

impl BorrowedPort {
    fn noop(ext_port: u16) -> Self {
        Self { ext_port, lan_ip: None, restore: None, restore_active_local: None, active: false }
    }
}

#[derive(Default)]
struct NetState {
    /// Desired business port mappings to maintain and retry on renewal/rebind.
    desired_maps: BTreeMap<(TransportProto, u16), u16>,
    /// Port mappings currently confirmed active on the router.
    confirmed_maps: BTreeMap<(TransportProto, u16), u16>,
    /// Latest mapping error per `(proto, ext_port)` for desired mappings not currently active.
    map_errors: BTreeMap<(TransportProto, u16), String>,
    local_port: u16,
    lan_ip: Option<IpAddr>,
    gateway_ip: Option<Ipv4Addr>,
    last_ips: Option<IpChangeEvent>,
    last_check: Option<CheckReport>,
    ip_tx: Option<mpsc::Sender<IpChangeEvent>>,
}

/// Worker 1: Home-broadband egress IP cross-checker + UPnP/NAT-PMP/PCP port mapper & lease keeper.
pub struct NetworkWorker {
    upnp: UpnpConfig,
    timing: TimingConfig,
    mapper: Arc<dyn PortMapper>,
    prober: Arc<dyn EgressProber>,
    bus: EventBus,
    state: Mutex<NetState>,
}

impl NetworkWorker {
    pub fn new(upnp: UpnpConfig, timing: TimingConfig, mapper: Arc<dyn PortMapper>, prober: Arc<dyn EgressProber>, bus: EventBus) -> Self {
        let state = NetState { local_port: upnp.local_port, ..Default::default() };
        Self { upnp, timing, mapper, prober, bus, state: Mutex::new(state) }
    }

    pub fn upnp_enabled(&self) -> bool { self.upnp.enabled }
    pub async fn set_local_port(&self, port: u16) { self.state.lock().await.local_port = port; }
    pub async fn attach_ip_sender(&self, ip_tx: mpsc::Sender<IpChangeEvent>) { self.state.lock().await.ip_tx = Some(ip_tx); }
    pub async fn last_check(&self) -> Option<CheckReport> { self.state.lock().await.last_check.clone() }

    async fn resolve_lan_ip(&self) -> Result<IpAddr> {
        let (cached_lan, cached_gw) = {
            let st = self.state.lock().await;
            (st.lan_ip, st.gateway_ip)
        };
        if let Some(ip) = cached_gw.and_then(|gw| self.mapper.local_ip_for_gateway(gw)) { return Ok(ip); }
        if let Some(ip) = cached_lan.filter(|ip| is_usable_lan_ip(*ip)) { return Ok(ip); }
        if let Some(gw_ip) = self.mapper.discover(self.timing.op_timeout()).await.gateway_ip {
            self.state.lock().await.gateway_ip = Some(gw_ip);
            if let Some(ip) = self.mapper.local_ip_for_gateway(gw_ip) { return Ok(ip); }
        }
        local_ip_address::local_ip()
            .ok()
            .filter(|ip| is_usable_lan_ip(*ip))
            .ok_or_else(|| anyhow!("cannot determine non-loopback LAN IP for port mapping"))
    }

    pub async fn check_now(&self) -> CheckReport {
        self.bus.update_task(WorkerId::Network, TaskStatus::Running, "checking egress & UPnP", None, None);
        let (confirmed_maps, local_port) = {
            let st = self.state.lock().await;
            (st.confirmed_maps.clone(), st.local_port)
        };
        let report = perform_check(
            local_port,
            self.upnp.enabled,
            self.upnp.protocol.includes_tcp(),
            &self.timing,
            &*self.mapper,
            &*self.prober,
            &confirmed_maps,
        ).await;
        let cur_ips = report.egress.ddns_targets().map(|(ipv4, ipv6)| IpChangeEvent { ipv4, ipv6 });
        let (should_rebind, ip_tx, pending_errs) = {
            let mut st = self.state.lock().await;
            let lan_changed = st.lan_ip.is_some() && report.egress.lan_ip.is_some() && st.lan_ip != report.egress.lan_ip;
            let ips_changed = cur_ips.is_some() && st.last_ips != cur_ips;
            st.lan_ip = report.egress.lan_ip;
            if report.egress.gateway_ip.is_some() { st.gateway_ip = report.egress.gateway_ip; }
            st.last_check = Some(report.clone());
            if let Some(ref cur) = cur_ips { st.last_ips = Some(cur.clone()); }
            (
                !st.desired_maps.is_empty() && (lan_changed || ips_changed),
                st.ip_tx.clone(),
                st.map_errors.values().cloned().collect::<Vec<_>>(),
            )
        };
        let egress_status = match report.egress.verdict {
            EgressVerdict::Verified => TaskStatus::Ready,
            EgressVerdict::ProxyInterference => TaskStatus::Degraded,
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
        errs.extend(pending_errs.iter().cloned());
        let err = (!errs.is_empty()).then(|| errs.join("; "));
        let summary = if pending_errs.is_empty() {
            format!("verdict={:?} v4={:?} v6={:?}", report.egress.verdict, report.egress.selected_ipv4, report.egress.selected_ipv6)
        } else {
            format!("verdict={:?} v4={:?} v6={:?} (UPnP pending)", report.egress.verdict, report.egress.selected_ipv4, report.egress.selected_ipv6)
        };
        self.bus.set_check(report.clone());
        self.bus.update_task(WorkerId::Network, status, summary, None, err);
        if should_rebind { self.rebind_all().await; }
        if let (Some(tx), Some(cur)) = (ip_tx, cur_ips) { let _ = tx.try_send(cur); }
        report
    }

    /// Temporarily borrow an external TCP port (e.g. 80 for HTTP-01) and point it to `local_port`.
    /// Inspects existing router mappings first:
    /// - Another LAN host owns it -> refuses with an error instead of hijacking/deleting it;
    /// - Same host owns it -> snapshots the prior mapping and restores it in `release_borrowed_port`;
    /// - Free (or stale certpilot HTTP-01 leftover) -> maps with a short lease and removes on release.
    pub async fn borrow_port(&self, ext_port: u16, local_port: u16, lease_secs: u32) -> Result<BorrowedPort> {
        if !self.upnp.enabled {
            return Ok(BorrowedPort::noop(ext_port));
        }
        let lan_ip = self.resolve_lan_ip().await?;
        let http01_desc = format!("{}-http01", self.upnp.description);
        let tcp_key = (TransportProto::Tcp, ext_port);
        let prev_active_local = self.state.lock().await.desired_maps.get(&tcp_key).copied();
        let active_fallback = || {
            prev_active_local.map(|p| ExistingPortMapping {
                internal_client: lan_ip.to_string(),
                internal_port: p,
                lease_secs: self.upnp.lease_secs,
                description: self.upnp.description.clone(),
            })
        };

        let restore = match self.mapper.find_port_mapping(TransportProto::Tcp, ext_port).await {
            Some(prev) => {
                if prev.internal_client.trim().parse::<IpAddr>().ok() != Some(lan_ip) {
                    let msg = format!(
                        "UPnP TCP {ext_port} is already mapped to another LAN host {}:{} ({}); refusing to hijack for HTTP-01",
                        prev.internal_client, prev.internal_port, prev.description
                    );
                    self.bus.update_task(WorkerId::Network, TaskStatus::Error, format!("UPnP conflict on TCP {ext_port}"), None, Some(msg.clone()));
                    return Err(anyhow!(msg));
                }
                if prev.description == http01_desc { active_fallback() } else { Some(prev) }
            }
            None => active_fallback(),
        };

        let local_addr = SocketAddr::new(lan_ip, local_port);
        let lease = if self.upnp.lease_secs > 0 { lease_secs.min(self.upnp.lease_secs) } else { lease_secs };
        let map_res = match self.mapper.add_port(TransportProto::Tcp, ext_port, local_addr, lease, &http01_desc).await {
            Ok(()) => Ok(()),
            Err(e) if restore.is_some() => {
                let _ = self.mapper.remove_port(TransportProto::Tcp, ext_port).await;
                match self.mapper.add_port(TransportProto::Tcp, ext_port, local_addr, lease, &http01_desc).await {
                    Ok(()) => Ok(()),
                    Err(e2) => {
                        if let Some(prev) = &restore {
                            let restore_lease = if prev.lease_secs == 0 { 0 } else { prev.lease_secs.max(60) };
                            let _ = self.mapper.add_port(TransportProto::Tcp, ext_port, SocketAddr::new(lan_ip, prev.internal_port), restore_lease, &prev.description).await;
                        }
                        Err(anyhow!("{e}; retry after remove failed: {e2}"))
                    }
                }
            }
            Err(e) => Err(e),
        };
        map_res.inspect_err(|e| {
            self.bus.update_task(WorkerId::Network, TaskStatus::Error, format!("UPnP map failed for TCP {ext_port}"), None, Some(e.to_string()));
        })?;
        if prev_active_local.is_some() {
            let mut st = self.state.lock().await;
            st.desired_maps.remove(&tcp_key);
            st.confirmed_maps.remove(&tcp_key);
            st.map_errors.remove(&tcp_key);
        }
        match &restore {
            Some(prev) => self.bus.emit(
                WorkerId::Network,
                EventLevel::Info,
                "upnp",
                format!("temporarily borrowed TCP {ext_port} -> {local_addr} (will restore -> {}:{})", prev.internal_client, prev.internal_port),
            ),
            None => self.bus.emit(WorkerId::Network, EventLevel::Info, "upnp", format!("mapped ephemeral TCP {ext_port} -> {local_addr}")),
        }
        Ok(BorrowedPort { ext_port, lan_ip: Some(lan_ip), restore, restore_active_local: prev_active_local, active: true })
    }

    pub async fn release_borrowed_port(&self, borrowed: BorrowedPort) -> Result<()> {
        if !borrowed.active || !self.upnp.enabled { return Ok(()); }
        let ext = borrowed.ext_port;
        if let Some(biz_local) = borrowed.restore_active_local {
            self.state.lock().await.desired_maps.insert((TransportProto::Tcp, ext), biz_local);
        }
        if let Some(prev) = borrowed.restore {
            let lan_ip = match borrowed.lan_ip {
                Some(ip) => ip,
                None => self.resolve_lan_ip().await?,
            };
            let target = SocketAddr::new(lan_ip, prev.internal_port);
            let restore_lease = if prev.lease_secs == 0 { 0 } else { prev.lease_secs.max(60) };
            let res = match self.mapper.add_port(TransportProto::Tcp, ext, target, restore_lease, &prev.description).await {
                Ok(()) => Ok(()),
                Err(_) => {
                    let _ = self.mapper.remove_port(TransportProto::Tcp, ext).await;
                    self.mapper.add_port(TransportProto::Tcp, ext, target, restore_lease, &prev.description).await
                }
            };
            res.inspect_err(|e| {
                self.bus.update_task(WorkerId::Network, TaskStatus::Degraded, format!("failed to restore TCP {ext} -> {target}"), None, Some(e.to_string()));
            })?;
            if let Some(biz_local) = borrowed.restore_active_local {
                let mut st = self.state.lock().await;
                st.confirmed_maps.insert((TransportProto::Tcp, ext), biz_local);
                st.map_errors.remove(&(TransportProto::Tcp, ext));
            }
            self.bus.emit(WorkerId::Network, EventLevel::Info, "upnp", format!("restored TCP {ext} -> {target} ({})", prev.description));
            Ok(())
        } else {
            self.mapper.remove_port(TransportProto::Tcp, ext).await?;
            self.bus.emit(WorkerId::Network, EventLevel::Info, "upnp", format!("removed ephemeral TCP {ext}"));
            Ok(())
        }
    }

    /// Strict single-protocol port mapping (failure aborts caller).
    pub async fn map_port(&self, proto: TransportProto, ext_port: u16, local_port: u16) -> Result<()> {
        if !self.upnp.enabled { return Ok(()); }
        let local_addr = SocketAddr::new(self.resolve_lan_ip().await?, local_port);
        self.mapper
            .add_port(proto, ext_port, local_addr, self.upnp.lease_secs, &self.upnp.description)
            .await
            .inspect_err(|e| self.bus.update_task(WorkerId::Network, TaskStatus::Error, format!("UPnP map failed for {proto} {ext_port}"), None, Some(e.to_string())))?;
        let key = (proto, ext_port);
        {
            let mut st = self.state.lock().await;
            st.desired_maps.insert(key, local_port);
            st.confirmed_maps.insert(key, local_port);
            st.map_errors.remove(&key);
        }
        self.bus.emit(WorkerId::Network, EventLevel::Info, "upnp", format!("mapped {proto} {ext_port} -> {local_addr}"));
        self.sync_mapped_ports().await;
        Ok(())
    }

    async fn sync_mapped_ports(&self) -> Vec<MappedPort> {
        let confirmed = {
            let mut st = self.state.lock().await;
            let list: Vec<MappedPort> = st
                .confirmed_maps
                .iter()
                .map(|(&(protocol, external_port), &local_port)| MappedPort { protocol, external_port, local_port })
                .collect();
            if let Some(check) = &mut st.last_check {
                check.mapped_ports = list.clone();
            }
            list
        };
        self.bus.set_mapped_ports(confirmed.clone());
        confirmed
    }

    /// Best-effort single-protocol port mapping: records desired port for background `rebind_all()`
    /// retries and marks Network `Degraded` on failure instead of blocking DDNS or cert renewal.
    pub async fn map_port_best_effort(&self, proto: TransportProto, ext_port: u16, local_port: u16) {
        self.map_transports_best_effort(&[proto], ext_port, local_port).await;
    }

    /// Best-effort business port mapping honoring `upnp.protocol` (`tcp`, `udp`, or `both`).
    /// In `both` mode, TCP and UDP are mapped independently so a UDP mapping failure only marks
    /// Network `Degraded` without aborting or rolling back the TCP mapping.
    pub async fn map_business_port_best_effort(&self, ext_port: u16, local_port: u16) {
        self.map_transports_best_effort(self.upnp.protocol.transports(), ext_port, local_port).await;
    }

    async fn map_transports_best_effort(&self, protos: &[TransportProto], ext_port: u16, local_port: u16) {
        if !self.upnp.enabled || protos.is_empty() { return; }
        {
            let mut st = self.state.lock().await;
            for &proto in protos {
                st.desired_maps.insert((proto, ext_port), local_port);
            }
        }
        let lan_ip = match self.resolve_lan_ip().await {
            Ok(ip) => ip,
            Err(e) => {
                let err_str = e.to_string();
                {
                    let mut st = self.state.lock().await;
                    for &proto in protos {
                        let key = (proto, ext_port);
                        st.confirmed_maps.remove(&key);
                        st.map_errors.insert(key, format!("{proto} {ext_port}: {err_str}"));
                    }
                }
                self.sync_mapped_ports().await;
                self.bus.update_task(WorkerId::Network, TaskStatus::Degraded, format!("UPnP map pending for port {ext_port}"), None, Some(err_str));
                return;
            }
        };
        let local_addr = SocketAddr::new(lan_ip, local_port);
        let mut errs = Vec::new();
        for &proto in protos {
            let key = (proto, ext_port);
            match self.mapper.add_port(proto, ext_port, local_addr, self.upnp.lease_secs, &self.upnp.description).await {
                Ok(()) => {
                    let mut st = self.state.lock().await;
                    st.confirmed_maps.insert(key, local_port);
                    st.map_errors.remove(&key);
                    drop(st);
                    self.bus.emit(WorkerId::Network, EventLevel::Info, "upnp", format!("mapped {proto} {ext_port} -> {local_addr}"));
                }
                Err(e) => {
                    let msg = format!("{proto} {ext_port}: {e}");
                    let mut st = self.state.lock().await;
                    st.confirmed_maps.remove(&key);
                    st.map_errors.insert(key, msg.clone());
                    errs.push(msg);
                }
            }
        }
        self.sync_mapped_ports().await;
        if !errs.is_empty() {
            let label = if protos.len() == 1 {
                format!("UPnP map pending for {} {ext_port}", protos[0])
            } else {
                format!("UPnP map pending for port {ext_port}")
            };
            self.bus.update_task(WorkerId::Network, TaskStatus::Degraded, label, None, Some(errs.join("; ")));
        }
    }

    pub async fn unmap_port(&self, proto: TransportProto, ext_port: u16) -> Result<()> {
        let key = (proto, ext_port);
        {
            let mut st = self.state.lock().await;
            st.desired_maps.remove(&key);
            st.confirmed_maps.remove(&key);
            st.map_errors.remove(&key);
        }
        self.sync_mapped_ports().await;
        if !self.upnp.enabled { return Ok(()); }
        self.mapper.remove_port(proto, ext_port).await?;
        self.bus.emit(WorkerId::Network, EventLevel::Info, "upnp", format!("removed {proto} {ext_port}"));
        Ok(())
    }

    async fn rebind_all(&self) {
        if !self.upnp.enabled { return; }
        let (maps, had_errors) = {
            let st = self.state.lock().await;
            (st.desired_maps.clone(), !st.map_errors.is_empty())
        };
        if maps.is_empty() { return; }
        let lan = match self.resolve_lan_ip().await {
            Ok(ip) => ip,
            Err(e) => {
                let err_str = e.to_string();
                {
                    let mut st = self.state.lock().await;
                    for &(proto, ext) in maps.keys() {
                        st.confirmed_maps.remove(&(proto, ext));
                        st.map_errors.insert((proto, ext), format!("{proto} {ext}: {err_str}"));
                    }
                }
                self.sync_mapped_ports().await;
                self.bus.update_task(WorkerId::Network, TaskStatus::Degraded, "UPnP renewal skipped", None, Some(err_str));
                return;
            }
        };
        let mut errs = Vec::new();
        for ((proto, ext), local) in maps {
            let key = (proto, ext);
            let local_addr = SocketAddr::new(lan, local);
            match self.mapper.add_port(proto, ext, local_addr, self.upnp.lease_secs, &self.upnp.description).await {
                Ok(()) => {
                    let was_missing = {
                        let mut st = self.state.lock().await;
                        let missing = !st.confirmed_maps.contains_key(&key);
                        st.confirmed_maps.insert(key, local);
                        st.map_errors.remove(&key);
                        missing
                    };
                    if was_missing {
                        self.bus.emit(WorkerId::Network, EventLevel::Info, "upnp", format!("mapped {proto} {ext} -> {local_addr}"));
                    }
                }
                Err(e) => {
                    let msg = format!("{proto} {ext}: {e}");
                    let mut st = self.state.lock().await;
                    st.confirmed_maps.remove(&key);
                    st.map_errors.insert(key, msg.clone());
                    errs.push(msg);
                }
            }
        }
        self.sync_mapped_ports().await;
        if !errs.is_empty() {
            self.bus.update_task(WorkerId::Network, TaskStatus::Degraded, "UPnP renewal failed", None, Some(errs.join("; ")));
        } else if had_errors {
            let last_check = self.state.lock().await.last_check.clone();
            if let Some(report) = last_check
                && report.egress.verdict == EgressVerdict::Verified
            {
                self.bus.update_task(
                    WorkerId::Network,
                    TaskStatus::Ready,
                    format!("verdict={:?} v4={:?} v6={:?}", report.egress.verdict, report.egress.selected_ipv4, report.egress.selected_ipv6),
                    None,
                    None,
                );
            }
        }
    }

    pub async fn run_loop(self: Arc<Self>, ip_tx: mpsc::Sender<IpChangeEvent>, cancel: CancellationToken) {
        self.attach_ip_sender(ip_tx).await;
        let ip_iv = Duration::from_secs(self.timing.ip_check_secs.max(1));
        let mut ip_tick = tokio::time::interval_at(tokio::time::Instant::now() + ip_iv.min(Duration::from_secs(15)), ip_iv);
        let renew = Duration::from_secs(self.timing.upnp_renew_secs.max(1));
        let mut upnp_tick = tokio::time::interval_at(tokio::time::Instant::now() + renew, renew);
        ip_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        upnp_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                _ = cancel.cancelled() => {
                    self.state.lock().await.ip_tx = None;
                    if self.upnp.enabled {
                        let ports: Vec<(TransportProto, u16)> = self.state.lock().await.confirmed_maps.keys().copied().collect();
                        let _ = tokio::time::timeout(self.timing.op_timeout().min(Duration::from_secs(3)), async {
                            for (proto, p) in ports { let _ = self.mapper.remove_port(proto, p).await; }
                        }).await;
                    }
                    self.bus.update_task(WorkerId::Network, TaskStatus::Idle, "stopped", None, None);
                    break;
                }
                _ = ip_tick.tick() => { let _ = self.check_now().await; }
                _ = upnp_tick.tick(), if self.upnp.enabled => self.rebind_all().await,
            }
        }
    }
}

pub async fn probe_local_port(port: u16) -> bool {
    let t = Duration::from_millis(500);
    for host in ["127.0.0.1", "::1"] {
        if tokio::time::timeout(t, TcpStream::connect((host, port))).await.is_ok_and(|r| r.is_ok()) {
            return true;
        }
    }
    false
}

pub async fn perform_check(
    local_port: u16,
    upnp_enabled: bool,
    probe_tcp: bool,
    timing: &TimingConfig,
    mapper: &dyn PortMapper,
    prober: &dyn EgressProber,
    active_maps: &BTreeMap<(TransportProto, u16), u16>,
) -> CheckReport {
    let t = timing.op_timeout();
    let (gw, mut raw) = tokio::join!(mapper.discover(t), prober.probe(t));
    if let Some(routed) = gw.gateway_ip.and_then(|ip| mapper.local_ip_for_gateway(ip)) {
        raw.lan_ip = Some(routed);
    }
    let local_port_listening = if local_port > 0 && probe_tcp { Some(probe_local_port(local_port).await) } else { None };
    let mut egress = evaluate_egress(&gw, &raw);
    if !upnp_enabled { egress.advice.retain(|a| a != UPNP_MISSING_ADVICE); }
    CheckReport {
        checked_at_ms: now_ms(),
        egress,
        upnp_available: gw.upnp_available,
        mapped_ports: active_maps
            .iter()
            .map(|(&(protocol, external_port), &local_port)| MappedPort { protocol, external_port, local_port })
            .collect(),
        local_port_listening,
    }
}

pub async fn run_one_shot_check(cfg: &Config) -> Result<CheckReport> {
    let mapper = default_port_mapper(cfg.timing.op_timeout());
    let prober = RealEgressProber::new()?;
    Ok(perform_check(
        cfg.upnp.local_port,
        cfg.upnp.enabled,
        cfg.upnp.protocol.includes_tcp(),
        &cfg.timing,
        &mapper,
        &prober,
        &BTreeMap::new(),
    ).await)
}
