use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use stunclient::StunClient;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, UdpSocket};

use super::mapper::GatewayInfo;
use crate::state::{InboundCheck, InboundReachability, IpSample, PublicIpReport, PublicIpStatus};
use crate::workers::BoxFuture;

const INBOUND_PROBE_BASE: &str = "https://ifconfig.co";
const ACCEPT_GRACE: Duration = Duration::from_millis(250);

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

    fn supports_inbound_probe(&self) -> bool {
        false
    }

    fn probe_inbound(
        &self,
        _expected_ip: IpAddr,
        _external_port: u16,
        _listener: TcpListener,
        _timeout: Duration,
    ) -> BoxFuture<'_, Option<InboundCheck>> {
        Box::pin(std::future::ready(None))
    }
}

pub struct DefaultIpProber {
    http_v4: reqwest::Client,
    http_v6: reqwest::Client,
}

impl DefaultIpProber {
    pub fn new() -> Result<Self> {
        Ok(Self {
            http_v4: bound_client(IpAddr::V4(Ipv4Addr::UNSPECIFIED))?,
            http_v6: bound_client(IpAddr::V6(Ipv6Addr::UNSPECIFIED))?,
        })
    }

    async fn probe_inbound_at(
        &self,
        base: &str,
        expected_ip: IpAddr,
        port: u16,
        listener: TcpListener,
        timeout: Duration,
        allow_local: bool,
    ) -> InboundCheck {
        let protocol = if expected_ip.is_ipv4() {
            "ipv4"
        } else {
            "ipv6"
        };
        let make = |status, detail| InboundCheck {
            protocol,
            status,
            source: "ifconfig.co",
            port,
            detail,
        };
        let url = format!("{base}/port/{port}");
        let client = if expected_ip.is_ipv4() {
            &self.http_v4
        } else {
            &self.http_v6
        };
        let mut http_fut = std::pin::pin!(async {
            let resp = client
                .get(&url)
                .header(reqwest::header::ACCEPT, "application/json")
                .timeout(timeout.max(Duration::from_secs(3)))
                .send()
                .await
                .context("request ifconfig.co")?;
            if !resp.status().is_success() {
                bail!("HTTP {}", resp.status());
            }
            resp.json::<IfconfigPortResp>()
                .await
                .context("parse ifconfig.co JSON")
        });
        let mut accept_fut = std::pin::pin!(accept_peer(&listener, allow_local));
        let (resp, peer) = tokio::select! {
            peer = &mut accept_fut => (http_fut.await, peer),
            res = &mut http_fut => {
                let peer = if res.as_ref().is_ok_and(|r| r.reachable) {
                    tokio::time::timeout(ACCEPT_GRACE, accept_fut).await.ok().flatten()
                } else {
                    None
                };
                (res, peer)
            }
        };
        match resp {
            Err(e) => make(
                InboundReachability::Inconclusive,
                Some(format!("public inbound probe unavailable: {e:#}")),
            ),
            Ok(d) if d.ip.is_some_and(|obs| obs != expected_ip) => make(
                InboundReachability::Unreachable,
                Some(format!(
                    "probe observed egress IP ({}) does not match expected ({expected_ip}); possible transparent proxy or upstream NAT",
                    d.ip.unwrap()
                )),
            ),
            Ok(d) if d.reachable && peer.is_some() => make(InboundReachability::Reachable, None),
            Ok(d) => make(
                InboundReachability::Unreachable,
                Some(
                    if d.reachable {
                        "remote probe reported port open, but no public connection reached this host; it may have hit an upstream device or another host behind CGNAT"
                    } else {
                        "remote probe could not establish an inbound TCP connection"
                    }
                    .into(),
                ),
            ),
        }
    }
}

impl PublicIpProber for DefaultIpProber {
    fn supports_inbound_probe(&self) -> bool {
        true
    }

    fn probe(&self, timeout: Duration) -> BoxFuture<'_, IpProbeSamples> {
        Box::pin(async move {
            let (lan_ip, local_global_v6) = local_addrs();
            let need_v6_http = local_global_v6.len() > 1;
            let (s1, s2, h4, h6) = tokio::join!(
                probe_stun("stun.miwifi.com:3478", timeout),
                probe_stun("stun.cloudflare.com:3478", timeout),
                probe_http::<Ipv4Addr>(&self.http_v4, "https://4.ipw.cn", timeout),
                async {
                    if need_v6_http {
                        Some(
                            probe_http::<Ipv6Addr>(&self.http_v6, "https://6.ipw.cn", timeout)
                                .await,
                        )
                    } else {
                        None
                    }
                },
            );
            IpProbeSamples {
                lan_ip,
                local_global_v6,
                stun_v4: vec![sample("stun:miwifi", s1), sample("stun:cloudflare", s2)],
                http_v4: vec![sample("http:4.ipw.cn", h4)],
                http_v6: h6.into_iter().map(|r| sample("http:6.ipw.cn", r)).collect(),
            }
        })
    }

    fn probe_inbound(
        &self,
        expected_ip: IpAddr,
        port: u16,
        listener: TcpListener,
        timeout: Duration,
    ) -> BoxFuture<'_, Option<InboundCheck>> {
        Box::pin(async move {
            Some(
                self.probe_inbound_at(
                    INBOUND_PROBE_BASE,
                    expected_ip,
                    port,
                    listener,
                    timeout,
                    false,
                )
                .await,
            )
        })
    }
}

pub fn is_public_v4(ip: Ipv4Addr) -> bool {
    // DDNS also excludes multicast and the two anycast exceptions in 192.0.0.0/24.
    ip.is_global() && !ip.is_multicast() && !matches!(ip.octets(), [192, 0, 0, _])
}

pub fn is_public_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    (s[0] & 0xe000) == 0x2000 && !(s[0] == 0x2001 && s[1] == 0x0db8)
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
        advice.push(
            "no UPnP / NAT-PMP / PCP router discovered; enable UPnP/NAT-PMP or configure manual port forwarding"
                .into(),
        );
    }

    let candidate = gw.wan_ip.or_else(|| stun_ips.first().copied());
    let (verdict, selected_ipv4) = if let Some(wan) = gw.wan_ip.filter(|ip| !is_public_v4(*ip)) {
        advice.push(format!(
            "WAN IP ({wan}) is non-public; detected CGNAT/double NAT, blocking IPv4 DDNS updates"
        ));
        if selected_ipv6.is_some() {
            advice.push(
                "public IPv6 detected; IPv6 can be used (ensure your router's IPv6 firewall allows inbound traffic)"
                    .into(),
            );
        }
        (PublicIpStatus::CgnatOrDoubleNat, None)
    } else if let Some(ip) = candidate {
        if stun_ips.iter().any(|s| *s != ip) {
            advice.push(format!(
                "egress IP ({ip}) conflicts with STUN results ({stun_ips:?}); refusing IPv4 DDNS updates"
            ));
            (PublicIpStatus::MultiEgressDrift, None)
        } else if http_ips.iter().any(|h| *h != ip) {
            advice.push(format!(
                "HTTP probe ({http_ips:?}) diverges from egress IP ({ip}); possible transparent proxy, trusting {ip}"
            ));
            (PublicIpStatus::ProxyInterference, Some(ip))
        } else {
            (PublicIpStatus::Verified, Some(ip))
        }
    } else if selected_ipv6.is_some() {
        (PublicIpStatus::Verified, None)
    } else {
        advice.push(
            "neither WAN nor STUN confirmed a public IPv4 address, and no public IPv6 address was found locally"
                .into(),
        );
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

fn local_addrs() -> (Option<IpAddr>, Vec<Ipv6Addr>) {
    let lan = local_ip_address::local_ip().ok();
    let mut v6: Vec<Ipv6Addr> = local_ip_address::list_afinet_netifas()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|(_, ip)| match ip {
            IpAddr::V6(v6) if is_public_v6(v6) => Some(v6),
            _ => None,
        })
        .collect();
    v6.sort_unstable();
    v6.dedup();
    (lan, v6)
}

fn sample<T>(source: &str, result: Result<T>) -> (String, Result<T, String>) {
    (source.into(), result.map_err(|e| format!("{e:#}")))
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

fn bound_client(addr: IpAddr) -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .no_proxy()
        .user_agent("nifty/0.1")
        .local_address(addr)
        .build()
        .context("initialize IP probe HTTP client")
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
    text.trim()
        .parse::<T>()
        .with_context(|| format!("invalid IP payload: {}", text.trim()))
}

async fn accept_peer(listener: &TcpListener, allow_local: bool) -> Option<IpAddr> {
    loop {
        let (mut stream, addr) = listener.accept().await.ok()?;
        let peer = addr.ip();
        let public = match peer {
            IpAddr::V4(v4) => is_public_v4(v4),
            IpAddr::V6(v6) => is_public_v6(v6),
        };
        if public || (allow_local && peer.is_loopback()) {
            let _ = stream.shutdown().await;
            return Some(peer);
        }
    }
}

#[derive(Deserialize)]
struct IfconfigPortResp {
    ip: Option<IpAddr>,
    reachable: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Json, Router, extract::Path, http::StatusCode, routing::get};
    use tokio::net::TcpStream;

    #[test]
    fn http_alone_cannot_supply_ddns_ipv4() {
        let mut raw = IpProbeSamples::default();
        raw.http_v4
            .push(("http".into(), Ok(Ipv4Addr::new(120, 20, 30, 40))));
        let report = evaluate_public_ip(&GatewayInfo::default(), &raw, false);
        assert_eq!(report.ddns_targets(), None);

        let v6 = "240e:3b0::1".parse().unwrap();
        raw.local_global_v6.push(v6);
        let report = evaluate_public_ip(&GatewayInfo::default(), &raw, false);
        assert_eq!(report.ddns_targets(), Some((None, Some(v6))));
    }

    async fn serve_mock(app: Router) -> (String, tokio::task::JoinHandle<()>) {
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = l.local_addr().unwrap();
        let h = tokio::spawn(async move {
            let _ = axum::serve(l, app).await;
        });
        (format!("http://{addr}"), h)
    }

    async fn run_probe(prober: &DefaultIpProber, base: &str, ip: Ipv4Addr) -> InboundCheck {
        let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let p = l.local_addr().unwrap().port();
        prober
            .probe_inbound_at(base, IpAddr::V4(ip), p, l, Duration::from_secs(3), true)
            .await
    }

    #[tokio::test]
    async fn inbound_probe_checks_real_accept_spoof_mismatch_and_rate_limit() {
        let prober = DefaultIpProber::new().unwrap();
        let pub_ip = Ipv4Addr::new(120, 20, 30, 41);

        let (real_base, s1) = serve_mock(Router::new().route(
            "/port/{port}",
            get(move |Path(port): Path<u16>| async move {
                let ok = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
                    .await
                    .is_ok();
                Json(serde_json::json!({ "ip": pub_ip, "reachable": ok }))
            }),
        ))
        .await;
        let (spoof_base, s2) = serve_mock(Router::new().route(
            "/port/{port}",
            get(
                move || async move { Json(serde_json::json!({ "ip": pub_ip, "reachable": true })) },
            ),
        ))
        .await;
        let (rl_base, s3) = serve_mock(Router::new().route(
            "/port/{port}",
            get(|| async { StatusCode::TOO_MANY_REQUESTS }),
        ))
        .await;

        assert_eq!(
            run_probe(&prober, &real_base, pub_ip).await.status,
            InboundReachability::Reachable
        );
        let mismatch = run_probe(&prober, &real_base, Ipv4Addr::new(203, 0, 114, 9)).await;
        assert_eq!(mismatch.status, InboundReachability::Unreachable);
        assert!(
            mismatch
                .detail
                .as_deref()
                .unwrap_or("")
                .contains("does not match")
        );

        let spoof = run_probe(&prober, &spoof_base, pub_ip).await;
        assert_eq!(spoof.status, InboundReachability::Unreachable);
        assert!(
            spoof
                .detail
                .as_deref()
                .unwrap_or("")
                .contains("no public connection reached this host")
        );

        assert_eq!(
            run_probe(&prober, &rl_base, pub_ip).await.status,
            InboundReachability::Inconclusive
        );

        for s in [s1, s2, s3] {
            s.abort();
        }
    }
}
