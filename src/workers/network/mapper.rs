use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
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
use tokio::sync::Mutex;

use crate::config::IpProtocol;
use crate::workers::BoxFuture;

pub(super) fn is_fake_ip_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 198 && (o[1] & 0xfe) == 18 // RFC 2544 / Clash & Mihomo fake-ip
}

pub(super) fn is_usable_lan_ip(ip: IpAddr) -> bool {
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
    let pick = |ips: &[Ipv4Addr]| {
        ips.iter()
            .copied()
            .find(|&ip| is_usable_lan_ip(IpAddr::V4(ip)))
    };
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
        .or_else(|| {
            netdev::get_default_gateway()
                .ok()
                .and_then(|g| pick(&g.ipv4))
        })
}

#[derive(Clone, Debug, Default)]
pub struct GatewayInfo {
    pub gateway_ip: Option<Ipv4Addr>,
    pub wan_ip: Option<Ipv4Addr>,
    pub upnp_available: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouterPortRule {
    pub internal_client: String,
    pub internal_port: u16,
    pub lease_secs: u32,
    pub description: String,
}

pub trait PortMapper: Send + Sync {
    fn discover(&self, timeout: Duration) -> BoxFuture<'_, GatewayInfo>;
    fn add_port(
        &self,
        proto: IpProtocol,
        ext_port: u16,
        local_addr: SocketAddr,
        lease_secs: u32,
        desc: &str,
    ) -> BoxFuture<'_, Result<()>>;
    fn remove_port(&self, proto: IpProtocol, ext_port: u16) -> BoxFuture<'_, Result<()>>;
    fn find_port_mapping(
        &self,
        _proto: IpProtocol,
        _ext_port: u16,
    ) -> BoxFuture<'_, Option<RouterPortRule>> {
        Box::pin(async { None })
    }
    fn local_ip_for_gateway(&self, _gateway_ip: Ipv4Addr) -> Option<IpAddr> {
        None
    }
}

fn igd_proto(p: IpProtocol) -> PortMappingProtocol {
    match p {
        IpProtocol::Tcp => PortMappingProtocol::TCP,
        IpProtocol::Udp => PortMappingProtocol::UDP,
    }
}

pub struct UpnpPortMapper {
    gw: Mutex<Option<Gateway<IgdTokio>>>,
    timeout: Duration,
}

impl UpnpPortMapper {
    pub fn new(timeout: Duration) -> Self {
        Self {
            gw: Mutex::default(),
            timeout: timeout.max(Duration::from_secs(1)),
        }
    }

    async fn search_igd(
        timeout: Duration,
    ) -> std::result::Result<Gateway<IgdTokio>, igd_next::SearchError> {
        let mut opts = igd_next::SearchOptions::default();
        opts.timeout = Some(timeout);
        search_gateway(opts).await
    }

    async fn gateway(&self, timeout: Duration) -> Result<Gateway<IgdTokio>> {
        if let Some(g) = self.gw.lock().await.clone() {
            return Ok(g);
        }
        let g = Self::search_igd(timeout)
            .await
            .context("UPnP gateway not found")?;
        *self.gw.lock().await = Some(g.clone());
        Ok(g)
    }

    async fn add_port_once(
        &self,
        gw: &Gateway<IgdTokio>,
        proto: IpProtocol,
        ext: u16,
        local: SocketAddr,
        lease: u32,
        desc: &str,
    ) -> std::result::Result<(), (anyhow::Error, bool)> {
        let p = igd_proto(proto);
        let call = |l| async move {
            tokio::time::timeout(self.timeout, gw.add_port(p, ext, local, l, desc))
                .await
                .map_err(|_| (anyhow!("UPnP add_port({proto} {ext}) timed out"), true))
        };
        let to_err = |e: igd_next::AddPortError, tag: &str| {
            let net = matches!(e, igd_next::AddPortError::RequestError(_));
            (
                anyhow!("UPnP add_port({proto} {ext}{tag}) failed: {e}"),
                net,
            )
        };
        match call(lease).await? {
            Ok(()) => Ok(()),
            Err(igd_next::AddPortError::OnlyPermanentLeasesSupported) if lease > 0 => {
                tracing::info!(%proto, ext_port = ext, "UPnP gateway requires permanent leases (725); retrying with lease=0");
                call(0).await?.map_err(|e| to_err(e, ", lease=0"))
            }
            Err(e) => Err(to_err(e, "")),
        }
    }
}

impl PortMapper for UpnpPortMapper {
    fn discover(&self, timeout: Duration) -> BoxFuture<'_, GatewayInfo> {
        Box::pin(async move {
            let (gw, fresh) = match Self::search_igd(timeout).await {
                Ok(gw) => {
                    *self.gw.lock().await = Some(gw.clone());
                    (gw, true)
                }
                Err(_) => match self.gw.lock().await.clone() {
                    Some(g) => (g, false),
                    None => return GatewayInfo::default(),
                },
            };
            let gateway_ip = match gw.addr.ip() {
                IpAddr::V4(v4) => Some(v4),
                IpAddr::V6(_) => None,
            };
            match tokio::time::timeout(timeout, gw.get_external_ip()).await {
                Ok(Ok(IpAddr::V4(v4))) => GatewayInfo {
                    gateway_ip,
                    wan_ip: Some(v4),
                    upnp_available: true,
                },
                Ok(Ok(IpAddr::V6(_))) => GatewayInfo {
                    gateway_ip,
                    wan_ip: None,
                    upnp_available: true,
                },
                _ => GatewayInfo {
                    gateway_ip,
                    wan_ip: None,
                    upnp_available: fresh,
                },
            }
        })
    }

    fn add_port(
        &self,
        proto: IpProtocol,
        ext_port: u16,
        local_addr: SocketAddr,
        lease_secs: u32,
        desc: &str,
    ) -> BoxFuture<'_, Result<()>> {
        let desc = desc.to_string();
        Box::pin(async move {
            let gw = self.gateway(self.timeout).await?;
            match self
                .add_port_once(&gw, proto, ext_port, local_addr, lease_secs, &desc)
                .await
            {
                Ok(()) => Ok(()),
                Err((e, false)) => Err(e),
                Err((_, true)) => {
                    *self.gw.lock().await = None;
                    let gw = self.gateway(self.timeout).await?;
                    self.add_port_once(&gw, proto, ext_port, local_addr, lease_secs, &desc)
                        .await
                        .map_err(|(e, _)| e)
                }
            }
        })
    }

    fn remove_port(&self, proto: IpProtocol, ext_port: u16) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let Ok(gw) = self.gateway(self.timeout).await else {
                return Ok(());
            };
            match tokio::time::timeout(self.timeout, gw.remove_port(igd_proto(proto), ext_port))
                .await
                .map_err(|_| anyhow!("UPnP remove_port({proto} {ext_port}) timed out"))?
            {
                Ok(()) | Err(igd_next::RemovePortError::NoSuchPortMapping) => Ok(()),
                Err(e) => Err(anyhow!("UPnP remove_port({proto} {ext_port}) failed: {e}")),
            }
        })
    }

    fn find_port_mapping(
        &self,
        proto: IpProtocol,
        ext_port: u16,
    ) -> BoxFuture<'_, Option<RouterPortRule>> {
        Box::pin(async move {
            let Ok(gw) = self.gateway(self.timeout).await else {
                return None;
            };
            let want = igd_proto(proto);
            tokio::time::timeout(self.timeout, async {
                for idx in 0..128u32 {
                    match gw.get_generic_port_mapping_entry(idx).await {
                        Ok(e)
                            if e.enabled
                                && e.protocol == want
                                && e.external_port == ext_port
                                && e.remote_host.trim().is_empty() =>
                        {
                            return Some(RouterPortRule {
                                internal_client: e.internal_client,
                                internal_port: e.internal_port,
                                lease_secs: e.lease_duration,
                                description: e.port_mapping_description,
                            });
                        }
                        Ok(_) => {}
                        Err(_) => break,
                    }
                }
                None
            })
            .await
            .ok()
            .flatten()
        })
    }

    fn local_ip_for_gateway(&self, gateway_ip: Ipv4Addr) -> Option<IpAddr> {
        lan_ip_for_gateway(gateway_ip)
    }
}

fn crab_timeout(budget: Duration) -> CrabTimeoutConfig {
    let initial = Duration::from_millis(250).min(budget.max(Duration::from_millis(50)));
    CrabTimeoutConfig {
        initial_timeout: initial,
        max_retries: 2,
        max_retry_timeout: Some(Duration::from_secs(1).min(budget.max(initial))),
    }
}

/// NAT-PMP (RFC 6886) + PCP (RFC 6887) port mapper backed by `crab_nat` and `netdev`.
pub struct NatPmpPortMapper {
    gw: Mutex<Option<Ipv4Addr>>,
    mappings: Mutex<HashMap<(IpProtocol, u16), CrabPortMapping>>,
    timeout: Duration,
}

impl NatPmpPortMapper {
    pub fn new(timeout: Duration) -> Self {
        Self {
            gw: Mutex::default(),
            mappings: Mutex::default(),
            timeout: timeout.max(Duration::from_secs(1)),
        }
    }

    async fn resolve_gateway(&self) -> Option<Ipv4Addr> {
        if let Some(gw) = detect_default_gateway_v4() {
            *self.gw.lock().await = Some(gw);
            return Some(gw);
        }
        *self.gw.lock().await
    }
}

impl PortMapper for NatPmpPortMapper {
    fn discover(&self, timeout: Duration) -> BoxFuture<'_, GatewayInfo> {
        Box::pin(async move {
            let Some(gw_ip) = self.resolve_gateway().await else {
                return GatewayInfo::default();
            };
            match tokio::time::timeout(
                timeout,
                crab_nat::natpmp::external_address(gw_ip.into(), Some(crab_timeout(timeout))),
            )
            .await
            {
                Ok(Ok(wan_ip)) => GatewayInfo {
                    gateway_ip: Some(gw_ip),
                    wan_ip: Some(wan_ip),
                    upnp_available: true,
                },
                Ok(Err(crab_nat::natpmp::Failure::UnsupportedVersion(VersionCode::Pcp))) => {
                    GatewayInfo {
                        gateway_ip: Some(gw_ip),
                        wan_ip: None,
                        upnp_available: true,
                    }
                }
                _ => GatewayInfo {
                    gateway_ip: Some(gw_ip),
                    wan_ip: None,
                    upnp_available: false,
                },
            }
        })
    }

    fn add_port(
        &self,
        proto: IpProtocol,
        ext_port: u16,
        local_addr: SocketAddr,
        lease_secs: u32,
        _desc: &str,
    ) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let ext_nz = NonZeroU16::new(ext_port)
                .ok_or_else(|| anyhow!("NAT-PMP/PCP external port must be > 0"))?;
            let int_nz = NonZeroU16::new(local_addr.port())
                .ok_or_else(|| anyhow!("NAT-PMP/PCP local port must be > 0"))?;
            let gw_addr: GatewayAddress = self
                .resolve_gateway()
                .await
                .ok_or_else(|| anyhow!("NAT-PMP/PCP gateway not found"))?
                .into();
            let key = (proto, ext_port);

            if let Some(mut m) = self.mappings.lock().await.get(&key).cloned() {
                let same_client = !matches!(m.mapping_type(), PortMappingType::Pcp { client, .. } if client != local_addr.ip());
                if m.gateway() == gw_addr
                    && m.internal_port() == int_nz
                    && same_client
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
            let ip_proto = match proto {
                IpProtocol::Tcp => InternetProtocol::Tcp,
                IpProtocol::Udp => InternetProtocol::Udp,
            };
            let req = async {
                match CrabPortMapping::new(gw_addr, local_addr.ip(), ip_proto, int_nz, opts).await {
                    Ok(m) => Ok(m),
                    Err(MappingFailure::Pcp(_)) => {
                        crab_nat::natpmp::port_mapping(gw_addr, ip_proto, int_nz, opts)
                            .await
                            .map_err(MappingFailure::from)
                    }
                    Err(e) => Err(e),
                }
            };
            let mapping = tokio::time::timeout(self.timeout, req)
                .await
                .map_err(|_| anyhow!("NAT-PMP/PCP add_port({proto} {ext_port}) timed out"))?
                .map_err(|e| anyhow!("NAT-PMP/PCP add_port({proto} {ext_port}) failed: {e}"))?;
            if mapping.external_port().get() != ext_port {
                let got = mapping.external_port().get();
                let _ = tokio::time::timeout(self.timeout, mapping.try_drop()).await;
                return Err(anyhow!(
                    "NAT-PMP/PCP assigned external {proto} port {got} instead of {ext_port}"
                ));
            }
            self.mappings.lock().await.insert(key, mapping);
            Ok(())
        })
    }

    fn remove_port(&self, proto: IpProtocol, ext_port: u16) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let key = (proto, ext_port);
            let Some(mapping) = self.mappings.lock().await.remove(&key) else {
                return Ok(());
            };
            match tokio::time::timeout(self.timeout, mapping.try_drop()).await {
                Ok(Ok(())) => Ok(()),
                Ok(Err((e, m))) => {
                    self.mappings.lock().await.insert(key, m);
                    Err(anyhow!(
                        "NAT-PMP/PCP remove_port({proto} {ext_port}) failed: {e}"
                    ))
                }
                Err(_) => Err(anyhow!(
                    "NAT-PMP/PCP remove_port({proto} {ext_port}) timed out"
                )),
            }
        })
    }

    fn local_ip_for_gateway(&self, gateway_ip: Ipv4Addr) -> Option<IpAddr> {
        lan_ip_for_gateway(gateway_ip)
    }
}

/// Composes a primary `PortMapper` (UPnP IGD) with a fallback `PortMapper` (NAT-PMP / PCP).
pub struct ChainedPortMapper {
    primary: Arc<dyn PortMapper>,
    fallback: Arc<dyn PortMapper>,
    owners: Mutex<BTreeMap<(IpProtocol, u16), bool>>, // true = primary, false = fallback
}

impl ChainedPortMapper {
    pub fn new(primary: Arc<dyn PortMapper>, fallback: Arc<dyn PortMapper>) -> Self {
        Self {
            primary,
            fallback,
            owners: Mutex::default(),
        }
    }
}

impl PortMapper for ChainedPortMapper {
    fn discover(&self, timeout: Duration) -> BoxFuture<'_, GatewayInfo> {
        Box::pin(async move {
            let (p, f) = tokio::join!(
                self.primary.discover(timeout),
                self.fallback.discover(timeout)
            );
            if p.upnp_available {
                return p;
            }
            GatewayInfo {
                gateway_ip: f.gateway_ip.or(p.gateway_ip),
                wan_ip: f.wan_ip.or(p.wan_ip),
                upnp_available: f.upnp_available,
            }
        })
    }

    fn add_port(
        &self,
        proto: IpProtocol,
        ext_port: u16,
        local_addr: SocketAddr,
        lease_secs: u32,
        desc: &str,
    ) -> BoxFuture<'_, Result<()>> {
        let desc = desc.to_string();
        Box::pin(async move {
            let key = (proto, ext_port);
            match self
                .primary
                .add_port(proto, ext_port, local_addr, lease_secs, &desc)
                .await
            {
                Ok(()) => {
                    if self.owners.lock().await.insert(key, true) == Some(false) {
                        let _ = self.fallback.remove_port(proto, ext_port).await;
                    }
                    Ok(())
                }
                Err(pe) => match self
                    .fallback
                    .add_port(proto, ext_port, local_addr, lease_secs, &desc)
                    .await
                {
                    Ok(()) => {
                        tracing::info!(%proto, ext_port, %local_addr, upnp_error = %pe, "UPnP failed; mapped via NAT-PMP/PCP fallback");
                        self.owners.lock().await.insert(key, false);
                        Ok(())
                    }
                    Err(fe) => Err(anyhow!(
                        "port mapping failed for {proto} {ext_port} (UPnP: {pe}; NAT-PMP/PCP: {fe})"
                    )),
                },
            }
        })
    }

    fn remove_port(&self, proto: IpProtocol, ext_port: u16) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            let key = (proto, ext_port);
            let res = if self.owners.lock().await.get(&key).copied() == Some(false) {
                self.fallback.remove_port(proto, ext_port).await
            } else {
                self.primary.remove_port(proto, ext_port).await
            };
            if res.is_ok() {
                self.owners.lock().await.remove(&key);
            }
            res
        })
    }

    fn find_port_mapping(
        &self,
        proto: IpProtocol,
        ext_port: u16,
    ) -> BoxFuture<'_, Option<RouterPortRule>> {
        Box::pin(async move {
            match self.primary.find_port_mapping(proto, ext_port).await {
                Some(m) => Some(m),
                None => self.fallback.find_port_mapping(proto, ext_port).await,
            }
        })
    }

    fn local_ip_for_gateway(&self, gateway_ip: Ipv4Addr) -> Option<IpAddr> {
        self.primary
            .local_ip_for_gateway(gateway_ip)
            .or_else(|| self.fallback.local_ip_for_gateway(gateway_ip))
    }
}

pub fn default_port_mapper(timeout: Duration) -> ChainedPortMapper {
    ChainedPortMapper::new(
        Arc::new(UpnpPortMapper::new(timeout)),
        Arc::new(NatPmpPortMapper::new(timeout)),
    )
}
