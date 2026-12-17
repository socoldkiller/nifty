use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Result, anyhow};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use certpilot::api::{ApiState, bind_loopback, build_router};
use certpilot::config::{
    AcmeConfig, ChallengeMode, Config, DnsProviderConfig, DnsProviderId, IpProtocol,
    PortMappingMode, TimingConfig, UpnpConfig, all_provider_guides, match_provider_by_ns_hosts,
    normalize_domain, strip_wildcard, write_atomic,
};
use certpilot::state::{EventBus, EventLevel, MappedPort, PublicIpStatus, TaskStatus, WorkerId};
use certpilot::supervisor::{CertPilot, HotReloadDaemon, ServiceBackends};
use certpilot::workers::BoxFuture;
use certpilot::workers::acme::{
    AcmeClient, ChallengeContext, DynamicCertResolver, IssuedCert, account_path_for_env,
    bind_http01_listeners, dns01_challenge_fqdn, inspect_cert, run_dns01_batch,
    run_http01_standalone,
};
use certpilot::workers::dns::{
    DnsClient, DnsWorker, public_resolver_config, public_resolver_opts, zone_origin,
};
use certpilot::workers::network::{
    ChainedPortMapper, GatewayInfo, IpProbeSamples, NatPmpPortMapper, NetworkWorker, PortMapper,
    PublicIpProber, RouterPortRule, evaluate_public_ip, is_public_v4, is_public_v6,
};
use dns_update::{DnsRecord, DnsRecordType};
use hickory_resolver::config::{LookupIpStrategy, ResolveHosts, ServerOrderingStrategy};
use tokio::net::TcpListener;
use tokio_stream::StreamExt;
use tokio_util::sync::CancellationToken;
use tower::ServiceExt;

fn gen_test_cert(domain: &str) -> IssuedCert {
    gen_test_cert_with(vec![domain.to_string()], None, None)
}

fn gen_test_cert_with(
    domains: Vec<String>,
    valid_days: Option<u64>,
    issuer_cn: Option<(&str, &str)>,
) -> IssuedCert {
    let mut params = rcgen::CertificateParams::new(domains).expect("rcgen params");
    if let Some(days) = valid_days {
        params.not_before = (std::time::SystemTime::now() - Duration::from_secs(3600)).into();
        params.not_after =
            (std::time::SystemTime::now() + Duration::from_secs(days * 86_400)).into();
    }
    if let Some((org, cn)) = issuer_cn {
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(rcgen::DnType::OrganizationName, org);
        dn.push(rcgen::DnType::CommonName, cn);
        params.distinguished_name = dn;
    }
    let key = rcgen::KeyPair::generate().expect("rcgen key");
    let cert = params.self_signed(&key).expect("rcgen self_signed");
    IssuedCert {
        cert_pem: cert.pem(),
        key_pem: key.serialize_pem(),
    }
}

async fn wait_until<F: FnMut() -> bool>(msg: &str, mut cond: F) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while !cond() {
        assert!(tokio::time::Instant::now() < deadline, "{msg}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn body_json(resp: axum::response::Response) -> serde_json::Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 64)
        .await
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

struct MockPortMapper {
    gw: Arc<Mutex<GatewayInfo>>,
    log: Arc<Mutex<Vec<String>>>,
    adds: Arc<Mutex<Vec<(IpProtocol, u16, SocketAddr)>>>,
    table: Arc<Mutex<HashMap<(IpProtocol, u16), RouterPortRule>>>,
    tag: &'static str,
    available: Arc<AtomicBool>,
    fail_udp: Arc<AtomicBool>,
    fail_after: Option<AtomicUsize>,
    reject_overwrite: bool,
    lie_port: Option<u16>,
}

impl MockPortMapper {
    fn new(gw: GatewayInfo, log: Arc<Mutex<Vec<String>>>) -> Self {
        Self {
            gw: Arc::new(Mutex::new(gw)),
            log,
            adds: Arc::default(),
            table: Arc::default(),
            tag: "upnp",
            available: Arc::new(AtomicBool::new(true)),
            fail_udp: Arc::new(AtomicBool::new(false)),
            fail_after: None,
            reject_overwrite: false,
            lie_port: None,
        }
    }
}

impl PortMapper for MockPortMapper {
    fn discover(&self, _: Duration) -> BoxFuture<'_, GatewayInfo> {
        let gw = if self.available.load(Ordering::SeqCst) {
            self.gw.lock().unwrap().clone()
        } else {
            GatewayInfo::default()
        };
        Box::pin(async move { gw })
    }

    fn add_port(
        &self,
        proto: IpProtocol,
        ext_port: u16,
        local_addr: SocketAddr,
        lease_secs: u32,
        desc: &str,
    ) -> BoxFuture<'_, Result<()>> {
        if !self.available.load(Ordering::SeqCst) {
            let tag = self.tag;
            return Box::pin(async move { Err(anyhow!("{tag} unavailable")) });
        }
        if proto == IpProtocol::Udp && self.fail_udp.load(Ordering::SeqCst) {
            let tag = self.tag;
            return Box::pin(
                async move { Err(anyhow!("{tag} UDP unavailable for port {ext_port}")) },
            );
        }
        if let Some(left) = &self.fail_after {
            if left.load(Ordering::SeqCst) == 0 {
                return Box::pin(async move {
                    Err(anyhow!("UPnP gateway not found for {proto} {ext_port}"))
                });
            }
            left.fetch_sub(1, Ordering::SeqCst);
        }
        let key = (proto, ext_port);
        let mut table = self.table.lock().unwrap();
        if self.reject_overwrite && table.contains_key(&key) {
            return Box::pin(async move {
                Err(anyhow!(
                    "UPnP 718 ConflictInMappingEntry on {proto} {ext_port}"
                ))
            });
        }
        table.insert(
            key,
            RouterPortRule {
                internal_client: local_addr.ip().to_string(),
                internal_port: self.lie_port.unwrap_or(local_addr.port()),
                lease_secs,
                description: desc.to_string(),
            },
        );
        drop(table);
        let op = match proto {
            IpProtocol::Tcp => format!("{}_add:{ext_port}", self.tag),
            IpProtocol::Udp => format!("{}_add_udp:{ext_port}", self.tag),
        };
        self.log.lock().unwrap().push(op);
        self.adds
            .lock()
            .unwrap()
            .push((proto, ext_port, local_addr));
        Box::pin(async { Ok(()) })
    }

    fn remove_port(&self, proto: IpProtocol, ext_port: u16) -> BoxFuture<'_, Result<()>> {
        self.table.lock().unwrap().remove(&(proto, ext_port));
        let op = match proto {
            IpProtocol::Tcp => format!("{}_remove:{ext_port}", self.tag),
            IpProtocol::Udp => format!("{}_remove_udp:{ext_port}", self.tag),
        };
        self.log.lock().unwrap().push(op);
        Box::pin(async { Ok(()) })
    }

    fn find_port_mapping(
        &self,
        proto: IpProtocol,
        ext_port: u16,
    ) -> BoxFuture<'_, Option<RouterPortRule>> {
        let entry = self.table.lock().unwrap().get(&(proto, ext_port)).cloned();
        Box::pin(async move { entry })
    }
}

struct MockProber(Arc<Mutex<IpProbeSamples>>);

impl MockProber {
    fn static_samples(s: IpProbeSamples) -> Self {
        Self(Arc::new(Mutex::new(s)))
    }
}

impl PublicIpProber for MockProber {
    fn probe(&self, _: Duration) -> BoxFuture<'_, IpProbeSamples> {
        let s = self.0.lock().unwrap().clone();
        Box::pin(async move { s })
    }
}

struct MockDns {
    log: Arc<Mutex<Vec<String>>>,
    txt: Arc<Mutex<HashMap<String, Vec<String>>>>,
    ips: Arc<Mutex<HashMap<String, Vec<IpAddr>>>>,
    ttls: Arc<Mutex<Vec<(String, u32)>>>,
    min_ttl: u32,
    attempts: Arc<AtomicUsize>,
    fail_times: usize,
    fail_flag: Arc<AtomicBool>,
    fail_domain: Option<String>,
    fail_msg: &'static str,
}

impl MockDns {
    fn new(log: Arc<Mutex<Vec<String>>>) -> Self {
        Self {
            log,
            txt: Arc::default(),
            ips: Arc::default(),
            ttls: Arc::default(),
            min_ttl: 60,
            attempts: Arc::default(),
            fail_times: 0,
            fail_flag: Arc::new(AtomicBool::new(false)),
            fail_domain: None,
            fail_msg: "simulated DDNS API failure",
        }
    }
}

impl DnsClient for MockDns {
    fn set_rrset(
        &self,
        name: String,
        ty: DnsRecordType,
        ttl: u32,
        records: Vec<DnsRecord>,
        _: String,
    ) -> BoxFuture<'_, Result<()>> {
        let n = self.attempts.fetch_add(1, Ordering::SeqCst);
        if self.fail_flag.load(Ordering::SeqCst)
            || n < self.fail_times
            || self.fail_domain.as_deref() == Some(name.as_str())
        {
            let msg = self.fail_msg;
            return Box::pin(async move { Err(anyhow!(msg)) });
        }
        self.log
            .lock()
            .unwrap()
            .push(format!("dns_set:{ty:?}:{name}"));
        self.ttls.lock().unwrap().push((format!("set:{name}"), ttl));
        let mut ips = self.ips.lock().unwrap();
        let entry = ips.entry(name).or_default();
        for rec in records {
            match rec {
                DnsRecord::A(v4) => entry.push(IpAddr::V4(v4)),
                DnsRecord::AAAA(v6) => entry.push(IpAddr::V6(v6)),
                _ => {}
            }
        }
        Box::pin(async { Ok(()) })
    }

    fn add_to_rrset(
        &self,
        name: String,
        _: DnsRecordType,
        ttl: u32,
        records: Vec<DnsRecord>,
        _: String,
    ) -> BoxFuture<'_, Result<()>> {
        self.log.lock().unwrap().push(format!("dns_add_txt:{name}"));
        self.ttls.lock().unwrap().push((format!("add:{name}"), ttl));
        let mut txt = self.txt.lock().unwrap();
        let entry = txt.entry(name).or_default();
        for rec in records {
            if let DnsRecord::TXT(v) = rec {
                entry.push(v);
            }
        }
        Box::pin(async { Ok(()) })
    }

    fn remove_from_rrset(
        &self,
        name: String,
        _: DnsRecordType,
        records: Vec<DnsRecord>,
        _: String,
    ) -> BoxFuture<'_, Result<()>> {
        self.log
            .lock()
            .unwrap()
            .push(format!("dns_remove_txt:{name}"));
        if let Some(entry) = self.txt.lock().unwrap().get_mut(&name) {
            for rec in records {
                if let DnsRecord::TXT(v) = rec {
                    entry.retain(|x| x != &v);
                }
            }
        }
        Box::pin(async { Ok(()) })
    }

    fn lookup_txt(&self, fqdn: String) -> BoxFuture<'_, Result<Vec<String>>> {
        let vals = self
            .txt
            .lock()
            .unwrap()
            .get(&fqdn)
            .cloned()
            .unwrap_or_default();
        Box::pin(async move { Ok(vals) })
    }

    fn lookup_ips(&self, fqdn: String) -> BoxFuture<'_, Result<Vec<IpAddr>>> {
        let vals = self
            .ips
            .lock()
            .unwrap()
            .get(&fqdn)
            .cloned()
            .unwrap_or_default();
        Box::pin(async move { Ok(vals) })
    }

    fn min_ttl(&self) -> u32 {
        self.min_ttl
    }
}

struct MockAcme {
    log: Arc<Mutex<Vec<String>>>,
    fail_after_prepare: bool,
    return_mismatched_key: bool,
}

impl MockAcme {
    fn ok(log: Arc<Mutex<Vec<String>>>) -> Self {
        Self {
            log,
            fail_after_prepare: false,
            return_mismatched_key: false,
        }
    }
}

impl AcmeClient for MockAcme {
    fn issue<'a>(
        &'a self,
        domains: &'a [String],
        challenge: &'a ChallengeMode,
        ctx: &'a ChallengeContext,
    ) -> BoxFuture<'a, Result<IssuedCert>> {
        Box::pin(async move {
            let make_cert = || {
                let mut c = gen_test_cert_with(domains.to_vec(), Some(90), None);
                if self.return_mismatched_key {
                    c.key_pem = gen_test_cert("other.example.com").key_pem;
                }
                c
            };
            match challenge {
                ChallengeMode::Dns01 => {
                    let challenges: Vec<_> = domains
                        .iter()
                        .enumerate()
                        .map(|(i, d)| (d.clone(), format!("tok-{i}")))
                        .collect();
                    run_dns01_batch(&ctx.dns, &challenges, &ctx.cancel, || async {
                        if self.fail_after_prepare {
                            return Err(anyhow!("simulated ACME validation failure"));
                        }
                        self.log.lock().unwrap().push("acme_issued_dns01".into());
                        Ok(make_cert())
                    })
                    .await
                }
                ChallengeMode::Http01Standalone { local_port } => {
                    run_http01_standalone(*local_port, ctx, |_, _| async {
                        if self.fail_after_prepare {
                            return Err(anyhow!("simulated ACME validation failure"));
                        }
                        self.log.lock().unwrap().push("acme_issued_http01".into());
                        Ok(make_cert())
                    })
                    .await
                }
            }
        })
    }
}

fn public_samples(ip: Ipv4Addr) -> IpProbeSamples {
    IpProbeSamples {
        lan_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 9))),
        stun_v4: vec![("s1".into(), Ok(ip))],
        http_v4: vec![("h1".into(), Ok(ip))],
        ..Default::default()
    }
}

fn live_deps(wan: Ipv4Addr, log: Arc<Mutex<Vec<String>>>) -> (ServiceBackends, Arc<MockDns>) {
    let dns = Arc::new(MockDns::new(Arc::clone(&log)));
    let gw = GatewayInfo {
        gateway_ip: Some(Ipv4Addr::new(192, 168, 1, 1)),
        wan_ip: Some(wan),
        upnp_available: true,
    };
    let deps = ServiceBackends {
        mapper: Arc::new(MockPortMapper::new(gw, Arc::clone(&log))),
        prober: Arc::new(MockProber::static_samples(public_samples(wan))),
        dns: Some(dns.clone()),
        acme: Arc::new(MockAcme::ok(log)),
    };
    (deps, dns)
}

fn test_config(dir: &tempfile::TempDir, local_port: u16, challenge: ChallengeMode) -> Config {
    Config {
        domains: match challenge {
            ChallengeMode::Dns01 => vec!["example.com".into(), "*.example.com".into()],
            ChallengeMode::Http01Standalone { .. } => vec!["app.example.com".into()],
        },
        challenge,
        dns: Some(DnsProviderConfig::Cloudflare {
            api_token: "test-token".into(),
        }),
        upnp: UpnpConfig {
            enabled: true,
            protocol: PortMappingMode::Tcp,
            external_port: 8443,
            local_port,
            lease_secs: 3600,
            description: "certpilot-test".into(),
        },
        acme: AcmeConfig {
            staging: true,
            email: None,
            renew_before_days: 30,
            account_path: dir.path().join("account.json"),
            cert_path: dir.path().join("fullchain.pem"),
            key_path: dir.path().join("privkey.pem"),
        },
        reload_hook: None,
        api_bind: "127.0.0.1:17890".into(),
        timing: TimingConfig {
            op_timeout_secs: 1,
            ip_check_secs: 600,
            upnp_renew_secs: 600,
            acme_check_secs: 600,
        },
    }
}

#[test]
fn egress_cross_check_home_broadband_and_fake_ip_cases() {
    let (pub_ip, proxy_ip, other_ip, cgnat_ip) = (
        Ipv4Addr::new(203, 10, 20, 30),
        Ipv4Addr::new(45, 77, 1, 2),
        Ipv4Addr::new(114, 114, 10, 20),
        Ipv4Addr::new(100, 64, 12, 34),
    );
    assert!(
        is_public_v4(pub_ip)
            && !is_public_v4(cgnat_ip)
            && !is_public_v4(Ipv4Addr::new(192, 168, 1, 2))
    );
    for ip in [
        Ipv4Addr::new(198, 18, 0, 1),
        Ipv4Addr::new(198, 19, 255, 254),
        Ipv4Addr::new(0, 1, 2, 3),
        Ipv4Addr::new(240, 0, 0, 1),
    ] {
        assert!(!is_public_v4(ip));
    }
    assert!(
        !is_public_v6("::ffff:203.10.20.30".parse().unwrap())
            && is_public_v6("240e:3b0::1".parse().unwrap())
    );

    let gw = GatewayInfo {
        gateway_ip: Some(Ipv4Addr::new(192, 168, 1, 1)),
        wan_ip: Some(pub_ip),
        upnp_available: true,
    };
    let raw = IpProbeSamples {
        lan_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))),
        local_global_v6: vec![],
        stun_v4: vec![("s1".into(), Ok(pub_ip)), ("s2".into(), Ok(pub_ip))],
        http_v4: vec![("h1".into(), Ok(pub_ip)), ("h2".into(), Ok(pub_ip))],
        http_v6: vec![],
    };
    let c = evaluate_public_ip(&gw, &raw, true);
    assert_eq!(
        (c.verdict, c.selected_ipv4),
        (PublicIpStatus::Verified, Some(pub_ip))
    );

    let c2 = evaluate_public_ip(
        &gw,
        &IpProbeSamples {
            http_v4: vec![("h1".into(), Ok(proxy_ip))],
            ..raw.clone()
        },
        true,
    );
    assert_eq!(
        (c2.verdict, c2.selected_ipv4),
        (PublicIpStatus::ProxyInterference, Some(pub_ip))
    );

    let global_v6: Ipv6Addr = "240e:3b0:1234::10".parse().unwrap();
    let gw_cgnat = GatewayInfo {
        gateway_ip: Some(Ipv4Addr::new(192, 168, 31, 1)),
        wan_ip: Some(cgnat_ip),
        upnp_available: true,
    };
    let c3 = evaluate_public_ip(
        &gw_cgnat,
        &IpProbeSamples {
            local_global_v6: vec![global_v6],
            http_v6: vec![("h6".into(), Ok(global_v6))],
            ..raw.clone()
        },
        true,
    );
    assert_eq!(
        (c3.verdict, c3.selected_ipv4, c3.selected_ipv6),
        (PublicIpStatus::CgnatOrDoubleNat, None, Some(global_v6))
    );
    assert_eq!(c3.gateway_admin_url.as_deref(), Some("http://192.168.31.1"));

    let c4 = evaluate_public_ip(
        &gw,
        &IpProbeSamples {
            stun_v4: vec![("s1".into(), Ok(pub_ip)), ("s2".into(), Ok(other_ip))],
            ..raw
        },
        true,
    );
    assert_eq!(
        (c4.verdict, c4.selected_ipv4),
        (PublicIpStatus::MultiEgressDrift, None)
    );

    // upnp_enabled = false suppresses UPnP missing advice.
    let c5 = evaluate_public_ip(
        &GatewayInfo::default(),
        &IpProbeSamples {
            stun_v4: vec![("s1".into(), Ok(pub_ip))],
            ..Default::default()
        },
        false,
    );
    assert!(c5.advice.is_empty());
}

#[tokio::test]
async fn dns01_startup_sequence_cleanup_and_graceful_shutdown() {
    let dir = tempfile::tempdir().unwrap();
    let log = Arc::new(Mutex::new(Vec::new()));
    let (deps, dns) = live_deps(Ipv4Addr::new(120, 20, 30, 40), Arc::clone(&log));

    let guard = CertPilot::start_with_backends(
        test_config(&dir, 8443, ChallengeMode::Dns01),
        deps,
        EventBus::new(),
        CancellationToken::new(),
    )
    .await
    .expect("boot");

    let seq = log.lock().unwrap().clone();
    let pos = |k: &str| {
        seq.iter()
            .position(|x| x == k)
            .unwrap_or_else(|| panic!("missing {k} in {seq:?}"))
    };
    assert!(pos("dns_add_txt:_acme-challenge.example.com") < pos("acme_issued_dns01"));
    assert!(pos("acme_issued_dns01") < pos("dns_remove_txt:_acme-challenge.example.com"));
    assert!(pos("dns_remove_txt:_acme-challenge.example.com") < pos("upnp_add:8443"));
    assert!(pos("upnp_add:8443") < pos("dns_set:A:example.com"));
    assert_eq!(
        seq.iter()
            .filter(|x| x.as_str() == "dns_add_txt:_acme-challenge.example.com")
            .count(),
        2
    );
    assert!(
        dns.txt
            .lock()
            .unwrap()
            .get("_acme-challenge.example.com")
            .unwrap()
            .is_empty()
    );

    guard.shutdown().await;
    assert!(
        log.lock()
            .unwrap()
            .contains(&"upnp_remove:8443".to_string())
    );

    // Failure still cleans up TXT records.
    let dir2 = tempfile::tempdir().unwrap();
    let (mut deps2, dns2) = live_deps(Ipv4Addr::new(120, 20, 30, 41), Arc::default());
    deps2.acme = Arc::new(MockAcme {
        log: Arc::default(),
        fail_after_prepare: true,
        return_mismatched_key: false,
    });
    assert!(
        CertPilot::start_with_backends(
            test_config(&dir2, 8443, ChallengeMode::Dns01),
            deps2,
            EventBus::new(),
            CancellationToken::new()
        )
        .await
        .is_err()
    );
    assert!(
        dns2.txt
            .lock()
            .unwrap()
            .get("_acme-challenge.example.com")
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn http01_standalone_ephemeral_port80_and_strict_bind() {
    let dir = tempfile::tempdir().unwrap();
    let log = Arc::new(Mutex::new(Vec::new()));
    let (deps, _) = live_deps(Ipv4Addr::new(120, 20, 30, 42), Arc::clone(&log));

    let cfg = test_config(
        &dir,
        8443,
        ChallengeMode::Http01Standalone { local_port: 0 },
    );
    let guard =
        CertPilot::start_with_backends(cfg, deps, EventBus::new(), CancellationToken::new())
            .await
            .expect("http01 boot");

    let seq = log.lock().unwrap().clone();
    let pos = |k: &str| {
        seq.iter()
            .position(|x| x == k)
            .unwrap_or_else(|| panic!("missing {k} in {seq:?}"))
    };
    assert!(pos("upnp_add:80") < pos("dns_set:A:app.example.com"));
    assert!(pos("dns_set:A:app.example.com") < pos("acme_issued_http01"));
    assert!(pos("acme_issued_http01") < pos("upnp_remove:80"));
    assert!(pos("upnp_remove:80") < pos("upnp_add:8443"));
    guard.shutdown().await;

    // HTTP-01 serves tokens over ephemeral port and rejects occupied IPv4 port.
    let pub_ip = Ipv4Addr::new(120, 20, 30, 99);
    let gw = GatewayInfo {
        gateway_ip: Some(Ipv4Addr::new(192, 168, 1, 1)),
        wan_ip: Some(pub_ip),
        upnp_available: true,
    };
    let bus = EventBus::new();
    let timing = TimingConfig {
        op_timeout_secs: 1,
        ..Default::default()
    };
    let mapper = Arc::new(MockPortMapper::new(gw, Arc::default()));
    let net = Arc::new(NetworkWorker::new(
        UpnpConfig::default(),
        timing.clone(),
        mapper,
        Arc::new(MockProber::static_samples(public_samples(pub_ip))),
        bus.clone(),
    ));
    let dns = Arc::new(DnsWorker::new(None, timing, bus.clone()));
    let ctx = ChallengeContext {
        ddns_domains: vec!["app.example.com".into()],
        dns,
        net,
        bus,
        cancel: CancellationToken::new(),
    };
    run_http01_standalone(0, &ctx, async |bound_port, tokens| {
        assert!(bound_port > 0 && bound_port != 80);
        tokens
            .write()
            .unwrap()
            .insert("tok-1".into(), "key-auth-1".into());
        let resp = reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .get(format!(
                "http://127.0.0.1:{bound_port}/.well-known/acme-challenge/tok-1"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        assert_eq!(resp.text().await.unwrap(), "key-auth-1");
        Ok(gen_test_cert("app.example.com"))
    })
    .await
    .unwrap();

    let v4_holder = TcpListener::bind("0.0.0.0:0").await.unwrap();
    let occupied = v4_holder.local_addr().unwrap().port();
    assert!(bind_http01_listeners(occupied, true, true).await.is_err());
    assert!(bind_http01_listeners(occupied, true, false).await.is_err());
}

#[tokio::test]
async fn cgnat_skips_v4_ddns_and_ipv6_rotation_cascades() {
    let dir = tempfile::tempdir().unwrap();
    let log = Arc::new(Mutex::new(Vec::new()));
    let bus = EventBus::new();
    let mut rx = bus.subscribe();
    let (v6_1, v6_2): (Ipv6Addr, Ipv6Addr) = (
        "240e:3b0:1111::10".parse().unwrap(),
        "240e:3b0:2222::20".parse().unwrap(),
    );
    let samples = Arc::new(Mutex::new(IpProbeSamples {
        local_global_v6: vec![v6_1],
        http_v6: vec![("h6".into(), Ok(v6_1))],
        ..public_samples(Ipv4Addr::new(203, 10, 20, 30))
    }));
    let (mut deps, dns) = live_deps(Ipv4Addr::new(100, 64, 5, 6), Arc::clone(&log));
    deps.prober = Arc::new(MockProber(Arc::clone(&samples)));

    let mut cfg = test_config(&dir, 8443, ChallengeMode::Dns01);
    cfg.timing.ip_check_secs = 1;
    let guard = CertPilot::start_with_backends(cfg, deps, bus, CancellationToken::new())
        .await
        .expect("cgnat v6 boot");
    assert_eq!(
        dns.ips.lock().unwrap().get("example.com").cloned().unwrap(),
        vec![IpAddr::V6(v6_1)]
    );

    let mut saw_warning = false;
    while let Ok(ev) = rx.try_recv() {
        if ev.kind == "ip_check" && matches!(ev.level, EventLevel::Warn | EventLevel::Error) {
            saw_warning = true;
        }
    }
    assert!(saw_warning, "expected SSE warning event for CGNAT");

    {
        let mut s = samples.lock().unwrap();
        s.local_global_v6 = vec![v6_2];
        s.http_v6 = vec![("h6".into(), Ok(v6_2))];
    }
    wait_until("IPv6 rotation did not cascade to DDNS", || {
        dns.ips
            .lock()
            .unwrap()
            .get("example.com")
            .is_some_and(|v| v.contains(&IpAddr::V6(v6_2)))
    })
    .await;

    let seq = log.lock().unwrap().clone();
    assert!(!seq.iter().any(|s| s.starts_with("dns_set:A:")));
    assert_eq!(
        seq.iter()
            .filter(|s| s.as_str() == "dns_set:AAAA:example.com")
            .count(),
        2
    );
    guard.shutdown().await;
}

#[tokio::test]
async fn api_tasks_sse_loopback_guard_and_config_hot_reload() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("certpilot.toml");
    let pub_ip = Ipv4Addr::new(120, 20, 30, 88);
    let log = Arc::new(Mutex::new(Vec::new()));

    // Loopback bind & Host/Origin/Sec-Fetch-Site guard.
    assert!(bind_loopback("0.0.0.0:0").await.is_err());
    assert!(bind_loopback("[::]:0").await.is_err());
    assert!(
        bind_loopback("127.0.0.1:0")
            .await
            .unwrap()
            .local_addr()
            .unwrap()
            .ip()
            .is_loopback()
    );

    let bus = EventBus::new();
    bus.set_stage("awaiting_setup");
    let log_factory = Arc::clone(&log);
    let runtime = Arc::new(HotReloadDaemon::with_backends_factory(
        bus.clone(),
        move |cfg| {
            let (mut deps, _) = live_deps(pub_ip, Arc::clone(&log_factory));
            if cfg.dns.is_none() {
                deps.dns = None;
            }
            Ok(deps)
        },
    ));
    let state = Arc::new(ApiState::new(
        bus.clone(),
        cfg_path.clone(),
        None,
        Some(Arc::clone(&runtime)),
        true,
    ));
    let app = build_router(Arc::clone(&state));

    // Loopback guard accepts valid loopback headers and blocks rebinding/cross-site.
    for (host, origin) in [
        ("127.0.0.1:17890", "http://127.0.0.1:17890"),
        ("localhost:17890", "http://localhost:17890"),
        ("[::1]:17890", "http://[::1]:17890"),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/api/tasks")
                    .header("host", host)
                    .header("origin", origin)
                    .header("sec-fetch-site", "same-origin")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }
    for (host, origin, sfs) in [
        ("evil.com:17890", None, None),
        ("127.0.0.1.evil.com:17890", None, None),
        ("127.0.0.1:17890", Some("http://evil.com"), None),
        (
            "127.0.0.1:17890",
            Some("http://127.0.0.1:17890"),
            Some("cross-site"),
        ),
    ] {
        let mut b = Request::builder()
            .method("POST")
            .uri("/api/config")
            .header("host", host)
            .header("content-type", "application/json");
        if let Some(o) = origin {
            b = b.header("origin", o);
        }
        if let Some(s) = sfs {
            b = b.header("sec-fetch-site", s);
        }
        assert_eq!(
            app.clone()
                .oneshot(b.body(Body::from("{}")).unwrap())
                .await
                .unwrap()
                .status(),
            StatusCode::FORBIDDEN
        );
    }

    // SSE delivers initial snapshot and live task_event.
    let sse_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/events")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let mut stream = sse_resp.into_body().into_data_stream();
    let first = String::from_utf8_lossy(&stream.next().await.unwrap().unwrap()).into_owned();
    assert!(first.contains("event: snapshot") && first.contains("\"stage\":\"awaiting_setup\""));
    bus.emit(
        WorkerId::Network,
        EventLevel::Warn,
        "ip_check",
        "proxy interference",
    );
    let second = String::from_utf8_lossy(
        &tokio::time::timeout(Duration::from_secs(2), stream.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap(),
    )
    .into_owned();
    assert!(second.contains("event: task_event") && second.contains("proxy interference"));

    // POST /api/config saves 0600, normalizes domains, and hot-starts runtime.
    let initial = serde_json::json!({
        "domains": [" Windy-Rain.CN. ", "*.windy-rain.cn"],
        "challenge": {"mode": "dns01"},
        "dns": {"provider": "cloudflare", "api_token": "super-secret-cf-token"},
        "upnp": {"enabled": true, "protocol": "both", "external_port": 443, "local_port": 443},
        "acme": {
            "staging": true,
            "email": "ops@example.com",
            "account_path": dir.path().join("acct.json"),
            "cert_path": dir.path().join("fullchain.pem"),
            "key_path": dir.path().join("privkey.pem")
        }
    });
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/config")
                .header("content-type", "application/json")
                .body(Body::from(initial.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_json(resp).await;
    assert_eq!(
        (&body["ok"], &body["applied"]),
        (&serde_json::json!(true), &serde_json::json!(true))
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    wait_until("hot-start should map TCP+UDP 443 and sync DDNS", || {
        let s = log.lock().unwrap();
        bus.snapshot().stage == "running"
            && s.contains(&"upnp_add:443".to_string())
            && s.contains(&"upnp_add_udp:443".to_string())
            && s.contains(&"dns_set:A:windy-rain.cn".to_string())
    })
    .await;

    // GET /api/config redacts secret.
    let get_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/config")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let get_json = body_json(get_resp).await;
    assert_eq!(
        (&get_json["exists"], &get_json["config"]["dns"]["api_token"]),
        (&serde_json::json!(true), &serde_json::json!(""))
    );

    // Partial POST /api/config preserves omitted email & blank secret, and hot-reloads port 443 -> 8443.
    let patch = serde_json::json!({
        "domains": ["app.windy-rain.cn"],
        "dns": {"provider": "cloudflare", "api_token": ""},
        "upnp": {"external_port": 8443, "local_port": 8443, "protocol": "tcp"}
    });
    let resp2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/config")
                .header("content-type", "application/json")
                .body(Body::from(patch.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    let saved = Config::load(&cfg_path).unwrap();
    assert_eq!(saved.acme.email.as_deref(), Some("ops@example.com"));
    match saved.dns {
        Some(DnsProviderConfig::Cloudflare { api_token }) => {
            assert_eq!(api_token, "super-secret-cf-token")
        }
        other => panic!("unexpected dns: {other:?}"),
    }
    wait_until("hot-reload revokes 443 and maps 8443", || {
        let s = log.lock().unwrap();
        s.contains(&"upnp_remove:443".to_string()) && s.contains(&"upnp_add:8443".to_string())
    })
    .await;

    // Keyless HTTP-01 for a new domain via POST /api/config runs via port 80 and leaves Dns Idle.
    log.lock().unwrap().clear();
    let keyless = serde_json::json!({
        "domains": ["http01.windy-rain.cn"],
        "challenge": {"mode": "http01_standalone", "local_port": 0},
        "dns": null,
        "upnp": {"external_port": 443, "local_port": 443, "protocol": "tcp"}
    });
    let resp3 = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/api/config")
                .header("content-type", "application/json")
                .body(Body::from(keyless.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp3.status(), StatusCode::OK);
    wait_until(
        "keyless HTTP-01 runs via port 80 and leaves Dns Idle",
        || {
            let s = log.lock().unwrap();
            s.contains(&"upnp_add:80".to_string())
                && s.contains(&"upnp_remove:80".to_string())
                && s.contains(&"upnp_add:443".to_string())
                && bus.snapshot().tasks[&WorkerId::Dns].status == TaskStatus::Idle
        },
    )
    .await;

    // UI renders protocol selector and keyless DNS option.
    let ui_resp = app
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let html = String::from_utf8(
        axum::body::to_bytes(ui_resp.into_body(), 1024 * 64)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(html.contains("id=\"proto\"") && html.contains("无 DNS（仅 HTTP-01）"));

    runtime.shutdown().await;
    assert!(log.lock().unwrap().contains(&"upnp_remove:443".to_string()));
}

#[tokio::test]
async fn renew_once_domain_change_staging_switch_and_key_validation_before_disk_write() {
    let dir = tempfile::tempdir().unwrap();
    let reload_log = dir.path().join("reloads.log");
    let count_lines = |p: &std::path::Path| {
        std::fs::read_to_string(p)
            .map(|s| s.lines().count())
            .unwrap_or(0)
    };

    let mut cfg = test_config(&dir, 8443, ChallengeMode::Dns01);
    cfg.reload_hook = Some(format!("echo reload >> {}", reload_log.display()));

    let expiring = gen_test_cert_with(cfg.domains.clone(), Some(5), None);
    write_atomic(&cfg.acme.cert_path, expiring.cert_pem.as_bytes(), false).unwrap();
    write_atomic(&cfg.acme.key_path, expiring.key_pem.as_bytes(), true).unwrap();

    // 1. Expiring cert renews and runs reload_hook once without touching UPnP.
    let log1 = Arc::new(Mutex::new(Vec::new()));
    let (deps1, _) = live_deps(Ipv4Addr::new(120, 20, 30, 40), Arc::clone(&log1));
    let ev1 = CertPilot::renew_once_with_backends(cfg.clone(), false, deps1, EventBus::new())
        .await
        .unwrap();
    assert!(ev1.renewed && ev1.days_left > 30 && count_lines(&reload_log) == 1);
    assert!(!log1.lock().unwrap().iter().any(|s| s.starts_with("upnp_")));

    // 2. Fresh cert skips without --force, renews with --force.
    let (deps2, _) = live_deps(Ipv4Addr::new(120, 20, 30, 40), Arc::default());
    assert!(
        !CertPilot::renew_once_with_backends(cfg.clone(), false, deps2, EventBus::new())
            .await
            .unwrap()
            .renewed
    );
    assert_eq!(count_lines(&reload_log), 1);

    // 3. Mismatched key from backend is rejected BEFORE clobbering working disk cert.
    let before_cert = std::fs::read_to_string(&cfg.acme.cert_path).unwrap();
    let (mut deps_bad, _) = live_deps(Ipv4Addr::new(120, 20, 30, 40), Arc::default());
    deps_bad.acme = Arc::new(MockAcme {
        log: Arc::default(),
        fail_after_prepare: false,
        return_mismatched_key: true,
    });
    assert!(
        CertPilot::renew_once_with_backends(cfg.clone(), true, deps_bad, EventBus::new())
            .await
            .is_err()
    );
    assert_eq!(
        std::fs::read_to_string(&cfg.acme.cert_path).unwrap(),
        before_cert
    );

    // 4. Staging -> Production switch reissues on daemon boot and triggers reload_hook once; restart reuses without reload.
    let stg = gen_test_cert_with(
        cfg.domains.clone(),
        Some(80),
        Some(("(STAGING) Let's Encrypt", "(STAGING) R3")),
    );
    write_atomic(&cfg.acme.cert_path, stg.cert_pem.as_bytes(), false).unwrap();
    write_atomic(&cfg.acme.key_path, stg.key_pem.as_bytes(), true).unwrap();
    cfg.acme.staging = false;

    let (deps3, _) = live_deps(Ipv4Addr::new(120, 20, 30, 40), Arc::default());
    let g3 = CertPilot::start_with_backends(
        cfg.clone(),
        deps3,
        EventBus::new(),
        CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(count_lines(&reload_log), 2);
    g3.shutdown().await;

    let (deps4, _) = live_deps(Ipv4Addr::new(120, 20, 30, 40), Arc::default());
    let g4 = CertPilot::start_with_backends(cfg, deps4, EventBus::new(), CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(
        count_lines(&reload_log),
        2,
        "reusing valid disk cert must not trigger reload_hook"
    );
    g4.shutdown().await;
}

#[tokio::test]
async fn quic_dual_stack_partial_upnp_degradation_self_heals_on_check_and_renew() {
    let dir = tempfile::tempdir().unwrap();
    let pub_ip = Ipv4Addr::new(120, 20, 30, 77);
    let gw = GatewayInfo {
        gateway_ip: Some(Ipv4Addr::new(192, 168, 1, 1)),
        wan_ip: Some(pub_ip),
        upnp_available: true,
    };

    // 1. Both (TCP + UDP) exposes TLS 1.3 QUIC config and partial UDP failure degrades accurately,
    //    then immediately self-heals on check_now().
    let log = Arc::new(Mutex::new(Vec::new()));
    let bus = EventBus::new();
    let (mut deps, _) = live_deps(pub_ip, Arc::clone(&log));
    let m = MockPortMapper::new(gw.clone(), Arc::clone(&log));
    let fail_udp = Arc::clone(&m.fail_udp);
    fail_udp.store(true, Ordering::SeqCst);
    deps.mapper = Arc::new(m);

    let mut cfg = test_config(&dir, 8443, ChallengeMode::Dns01);
    cfg.upnp.protocol = PortMappingMode::Both;
    let guard = CertPilot::start_with_backends(cfg, deps, bus.clone(), CancellationToken::new())
        .await
        .unwrap();
    let h3_tls = guard
        .resolver()
        .server_config_tls13(vec![b"h3".to_vec()])
        .unwrap();
    assert_eq!(h3_tls.alpn_protocols, vec![b"h3".to_vec()]);

    let chk1 = guard.check_now().await;
    assert_eq!(
        chk1.mapped_ports,
        vec![MappedPort {
            protocol: IpProtocol::Tcp,
            external_port: 8443,
            local_port: 8443
        }]
    );
    assert_eq!(
        bus.snapshot().tasks[&WorkerId::Network].status,
        TaskStatus::Degraded
    );

    fail_udp.store(false, Ordering::SeqCst);
    let _ = guard.check_now().await;
    let snap = bus.snapshot();
    assert_eq!(snap.tasks[&WorkerId::Network].status, TaskStatus::Ready);
    assert_eq!(snap.last_check.unwrap().mapped_ports.len(), 2);
    guard.shutdown().await;
    let seq = log.lock().unwrap().clone();
    assert!(
        seq.contains(&"upnp_remove:8443".to_string())
            && seq.contains(&"upnp_remove_udp:8443".to_string())
    );

    // 2. ChainedPortMapper tracks TCP and UDP owners independently on the same external port.
    let log_fb = Arc::new(Mutex::new(Vec::new()));
    let primary = MockPortMapper::new(gw.clone(), Arc::clone(&log_fb));
    primary.fail_udp.store(true, Ordering::SeqCst);
    let mut fallback = MockPortMapper::new(gw, Arc::clone(&log_fb));
    fallback.tag = "natpmp";
    let fb = ChainedPortMapper::new(Arc::new(primary), Arc::new(fallback));
    let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), 443);
    fb.add_port(IpProtocol::Tcp, 443, local, 3600, "h3")
        .await
        .unwrap();
    fb.add_port(IpProtocol::Udp, 443, local, 3600, "h3")
        .await
        .unwrap();
    fb.remove_port(IpProtocol::Tcp, 443).await.unwrap();
    fb.remove_port(IpProtocol::Udp, 443).await.unwrap();
    assert_eq!(
        *log_fb.lock().unwrap(),
        vec![
            "upnp_add:443",
            "natpmp_add_udp:443",
            "upnp_remove:443",
            "natpmp_remove_udp:443"
        ]
    );

    let crab = NatPmpPortMapper::new(Duration::from_secs(1));
    assert!(
        crab.add_port(IpProtocol::Tcp, 0, local, 3600, "test")
            .await
            .is_err()
    );
}

#[tokio::test]
async fn dns_retry_min_ttl_and_multi_domain_partial_error_aggregation() {
    // 1. Transient retry vs Unauthorized fail-fast.
    let mut transient = MockDns::new(Arc::default());
    transient.fail_times = 2;
    transient.fail_msg = "Client(\"temporary timeout\")";
    let t_attempts = Arc::clone(&transient.attempts);
    let t_dns = DnsWorker::new(
        Some(Arc::new(transient)),
        TimingConfig {
            op_timeout_secs: 1,
            ..Default::default()
        },
        EventBus::new(),
    );
    t_dns
        .sync_domains(
            &["example.com".into()],
            Some(Ipv4Addr::new(1, 2, 3, 4)),
            None,
            false,
        )
        .await
        .unwrap();
    assert_eq!(t_attempts.load(Ordering::SeqCst), 3);

    let mut auth = MockDns::new(Arc::default());
    auth.fail_times = 5;
    auth.fail_msg = "Unauthorized";
    let a_attempts = Arc::clone(&auth.attempts);
    let a_dns = DnsWorker::new(
        Some(Arc::new(auth)),
        TimingConfig {
            op_timeout_secs: 1,
            ..Default::default()
        },
        EventBus::new(),
    );
    assert!(
        a_dns
            .sync_domains(
                &["example.com".into()],
                Some(Ipv4Addr::new(1, 2, 3, 4)),
                None,
                false
            )
            .await
            .is_err()
    );
    assert_eq!(a_attempts.load(Ordering::SeqCst), 1);

    // 2. Multi-domain partial failure must NOT be clobbered to Ready by a subsequent domain's success.
    let mut partial = MockDns::new(Arc::default());
    partial.fail_domain = Some("a.example.com".into());
    partial.fail_msg = "Unauthorized";
    let bus = EventBus::new();
    let p_dns = DnsWorker::new(
        Some(Arc::new(partial)),
        TimingConfig {
            op_timeout_secs: 1,
            ..Default::default()
        },
        bus.clone(),
    );
    assert!(
        p_dns
            .sync_domains(
                &["a.example.com".into(), "b.example.com".into()],
                Some(Ipv4Addr::new(1, 2, 3, 4)),
                None,
                false
            )
            .await
            .is_err()
    );
    assert_eq!(
        bus.snapshot().tasks[&WorkerId::Dns].status,
        TaskStatus::Error
    );

    // 3. Provider min_ttl enforces 600s for AliDNS/TencentCloud.
    assert_eq!(
        DnsProviderConfig::AliDns {
            access_key: "a".into(),
            secret_key: "s".into(),
            region: None
        }
        .min_ttl(),
        600
    );
    assert_eq!(
        DnsProviderConfig::TencentCloud {
            secret_id: "a".into(),
            secret_key: "s".into(),
            region: None
        }
        .min_ttl(),
        600
    );
    assert_eq!(
        DnsProviderConfig::Cloudflare {
            api_token: "t".into()
        }
        .min_ttl(),
        60
    );
    let mut ali = MockDns::new(Arc::default());
    ali.min_ttl = 600;
    let ttls = Arc::clone(&ali.ttls);
    let w = DnsWorker::new(
        Some(Arc::new(ali)),
        TimingConfig {
            op_timeout_secs: 1,
            ..Default::default()
        },
        EventBus::new(),
    );
    w.sync_domains(
        &["example.com".into()],
        Some(Ipv4Addr::new(1, 2, 3, 4)),
        None,
        false,
    )
    .await
    .unwrap();
    w.add_txt("_acme-challenge.example.com", "val")
        .await
        .unwrap();
    assert_eq!(
        *ttls.lock().unwrap(),
        vec![
            ("set:example.com".into(), 600),
            ("add:_acme-challenge.example.com".into(), 600)
        ]
    );
}

#[tokio::test]
async fn manual_check_and_lan_change_converge_to_ddns_and_upnp() {
    let dir = tempfile::tempdir().unwrap();
    let (ip1, ip2, ip3) = (
        Ipv4Addr::new(120, 20, 30, 1),
        Ipv4Addr::new(120, 20, 30, 2),
        Ipv4Addr::new(120, 20, 30, 3),
    );
    let lan2 = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42));

    let mapper = Arc::new(MockPortMapper::new(
        GatewayInfo {
            gateway_ip: Some(Ipv4Addr::new(192, 168, 1, 1)),
            wan_ip: Some(ip1),
            upnp_available: true,
        },
        Arc::default(),
    ));
    let samples = Arc::new(Mutex::new(public_samples(ip1)));
    let mut dns_inner = MockDns::new(Arc::default());
    dns_inner.fail_msg = "Unauthorized";
    let dns = Arc::new(dns_inner);
    let bus = EventBus::new();

    let deps = ServiceBackends {
        mapper: mapper.clone(),
        prober: Arc::new(MockProber(Arc::clone(&samples))),
        dns: Some(dns.clone()),
        acme: Arc::new(MockAcme::ok(Arc::default())),
    };
    let guard = CertPilot::start_with_backends(
        test_config(&dir, 8443, ChallengeMode::Dns01),
        deps,
        bus.clone(),
        CancellationToken::new(),
    )
    .await
    .unwrap();

    let set_ip = |ip: Ipv4Addr| {
        mapper.gw.lock().unwrap().wan_ip = Some(ip);
        let mut s = samples.lock().unwrap();
        s.stun_v4 = vec![("s1".into(), Ok(ip))];
        s.http_v4 = vec![("h1".into(), Ok(ip))];
    };
    set_ip(ip2);
    let _ = guard.check_now().await;
    wait_until("manual check_now() should push IP change to DDNS", || {
        dns.ips
            .lock()
            .unwrap()
            .get("example.com")
            .is_some_and(|v| v.contains(&IpAddr::V4(ip2)))
    })
    .await;

    dns.fail_flag.store(true, Ordering::SeqCst);
    set_ip(ip3);
    let _ = guard.check_now().await;
    wait_until("expected Dns Error", || {
        bus.snapshot().tasks[&WorkerId::Dns].status == TaskStatus::Error
    })
    .await;

    dns.fail_flag.store(false, Ordering::SeqCst);
    let _ = guard.check_now().await;
    wait_until("DDNS self-heals on next check", || {
        dns.ips
            .lock()
            .unwrap()
            .get("example.com")
            .is_some_and(|v| v.contains(&IpAddr::V4(ip3)))
            && bus.snapshot().tasks[&WorkerId::Dns].status == TaskStatus::Ready
    })
    .await;

    samples.lock().unwrap().lan_ip = Some(lan2);
    let _ = guard.check_now().await;
    assert!(
        mapper
            .adds
            .lock()
            .unwrap()
            .iter()
            .any(|&(proto, ext, addr)| proto == IpProtocol::Tcp
                && ext == 8443
                && addr == SocketAddr::new(lan2, 8443))
    );
    guard.shutdown().await;
}

#[test]
fn config_validation_normalization_resolver_and_helpers() {
    let dir = tempfile::tempdir().unwrap();
    let base = test_config(&dir, 8443, ChallengeMode::Dns01);

    let invalid_cases: Vec<Config> = vec![
        {
            let mut c = base.clone();
            c.dns = None;
            c
        },
        {
            let mut c = base.clone();
            c.domains = vec!["*.".into()];
            c
        },
        {
            let mut c = base.clone();
            c.domains = vec!["*".into()];
            c
        },
        {
            let mut c = base.clone();
            c.domains = vec!["*.*.example.com".into()];
            c
        },
        {
            let mut c = base.clone();
            c.upnp.local_port = 0;
            c
        },
        {
            let mut c = base.clone();
            c.domains = vec!["app.example.com".into()];
            c.upnp.enabled = false;
            c.challenge = ChallengeMode::Http01Standalone { local_port: 0 };
            c
        },
        {
            let mut c = base.clone();
            c.api_bind = "0.0.0.0:17890".into();
            c
        },
        {
            let mut c = base.clone();
            c.api_bind = "evil.com:17890".into();
            c
        },
        {
            let mut c = base.clone();
            c.dns = Some(DnsProviderConfig::Rfc2136 {
                server: "ns1.example.com:53".into(),
                key_name: "k.".into(),
                key_secret: "YWJj".into(),
                algorithm: "hmac-sha256".into(),
            });
            c
        },
        {
            let mut c = base.clone();
            c.dns = Some(DnsProviderConfig::Rfc2136 {
                server: "127.0.0.1:53".into(),
                key_name: "k.".into(),
                key_secret: "not!!base64".into(),
                algorithm: "hmac-sha256".into(),
            });
            c
        },
        {
            let mut c = base.clone();
            c.dns = Some(DnsProviderConfig::Rfc2136 {
                server: "tcp://127.0.0.1:5353".into(),
                key_name: "k.".into(),
                key_secret: "YWJj".into(),
                algorithm: "hmac-sha999".into(),
            });
            c
        },
    ];
    for c in invalid_cases {
        assert!(c.validate().is_err(), "expected invalid: {c:?}");
    }

    let mut good = base;
    good.domains = vec![
        " *.Example.COM. ".into(),
        "App.Example.COM.".into(),
        "app.example.com".into(),
    ];
    good.api_bind = "localhost:17890".into();
    good.dns = Some(DnsProviderConfig::Rfc2136 {
        server: "tcp://127.0.0.1:5353".into(),
        key_name: "k.".into(),
        key_secret: "YWJj".into(),
        algorithm: "hmac-sha512".into(),
    });
    good.normalize();
    good.validate().unwrap();
    assert_eq!(good.domains, vec!["*.example.com", "app.example.com"]);
    assert_eq!(good.ddns_domains(), vec!["app.example.com"]);

    assert_eq!(normalize_domain(" Example.COM. "), "example.com");
    assert_eq!(strip_wildcard(" *.Sub.Example.COM. "), "sub.example.com");
    assert_eq!(
        dns01_challenge_fqdn("*.Sub.Example.COM."),
        "_acme-challenge.sub.example.com"
    );
    assert_eq!(zone_origin("*.api.foo.com.cn"), "foo.com.cn");
    assert_eq!(
        account_path_for_env(std::path::Path::new("/tmp/acme.json"), true),
        std::path::PathBuf::from("/tmp/acme.staging.json")
    );
    assert_eq!(
        match_provider_by_ns_hosts(&["ada.ns.cloudflare.com.".into()]),
        Some(DnsProviderId::Cloudflare)
    );
    assert_eq!(
        match_provider_by_ns_hosts(&["dns1.hichina.com.".into()]),
        Some(DnsProviderId::AliDns)
    );
    assert_eq!(
        match_provider_by_ns_hosts(&["f1g1ns1.dnspod.net.".into()]),
        Some(DnsProviderId::TencentCloud)
    );
    assert_eq!(
        match_provider_by_ns_hosts(&["ns-123.awsdns-15.com.".into()]),
        Some(DnsProviderId::Route53)
    );

    let guides = all_provider_guides();
    assert!(
        guides
            .iter()
            .find(|g| g.id == DnsProviderId::Cloudflare)
            .unwrap()
            .token_url
            .contains("zone_dns")
    );

    let opts = public_resolver_opts();
    assert_eq!(
        (
            opts.cache_size,
            opts.ip_strategy,
            opts.use_hosts_file,
            opts.server_ordering_strategy
        ),
        (
            0,
            LookupIpStrategy::Ipv4AndIpv6,
            ResolveHosts::Never,
            ServerOrderingStrategy::RoundRobin
        )
    );
    assert_eq!(public_resolver_config().name_servers().len(), 8); // 4 upstreams x (UDP + TCP)

    let (cert_a, cert_b) = (
        gen_test_cert("a.example.com"),
        gen_test_cert("b.example.com"),
    );
    let resolver = Arc::new(DynamicCertResolver::default());
    assert!(
        resolver
            .load_pem(&cert_a.cert_pem, &cert_b.key_pem)
            .is_err()
    );
    resolver
        .load_pem(&cert_a.cert_pem, &cert_a.key_pem)
        .unwrap();
    let _ = resolver.server_config().unwrap();
    assert!(inspect_cert(&cert_a.cert_pem).unwrap().days_left > 0);
}

#[tokio::test]
async fn upnp_target_verification_protects_foreign_hosts_restores_http01_and_catches_mismatch() {
    let dir = tempfile::tempdir().unwrap();
    let pub_ip = Ipv4Addr::new(120, 20, 30, 99);
    let gw = GatewayInfo {
        gateway_ip: Some(Ipv4Addr::new(192, 168, 1, 1)),
        wan_ip: Some(pub_ip),
        upnp_available: true,
    };
    let upnp = UpnpConfig {
        enabled: true,
        protocol: PortMappingMode::Tcp,
        external_port: 443,
        local_port: 443,
        lease_secs: 3600,
        description: "certpilot-test".into(),
    };
    let timing = TimingConfig {
        op_timeout_secs: 1,
        ..Default::default()
    };

    let mk_ctx = |mapper: Arc<MockPortMapper>| {
        let bus = EventBus::new();
        let net = Arc::new(NetworkWorker::new(
            upnp.clone(),
            timing.clone(),
            mapper,
            Arc::new(MockProber::static_samples(public_samples(pub_ip))),
            bus.clone(),
        ));
        let dns = Arc::new(DnsWorker::new(None, timing.clone(), bus.clone()));
        ChallengeContext {
            ddns_domains: vec!["app.example.com".into()],
            dns,
            net,
            bus,
            cancel: CancellationToken::new(),
        }
    };

    // 1. Same-host TCP 80 mapping (e.g. Nginx) is snapshotted, switched to random port, and restored; UDP 80 untouched.
    let nginx = RouterPortRule {
        internal_client: "192.168.1.9".into(),
        internal_port: 80,
        lease_secs: 0,
        description: "nginx-http".into(),
    };
    let udp80 = RouterPortRule {
        internal_client: "192.168.1.9".into(),
        internal_port: 80,
        lease_secs: 3600,
        description: "quic-80".into(),
    };
    let m1 = Arc::new(MockPortMapper::new(gw.clone(), Arc::default()));
    m1.table
        .lock()
        .unwrap()
        .insert((IpProtocol::Tcp, 80), nginx.clone());
    m1.table
        .lock()
        .unwrap()
        .insert((IpProtocol::Udp, 80), udp80.clone());
    let m1_chk = Arc::clone(&m1);
    run_http01_standalone(0, &mk_ctx(Arc::clone(&m1)), async |bound_port, _| {
        let active = m1_chk
            .table
            .lock()
            .unwrap()
            .get(&(IpProtocol::Tcp, 80))
            .cloned()
            .unwrap();
        assert_eq!(
            (
                active.internal_client.as_str(),
                active.internal_port,
                active.description.as_str()
            ),
            ("192.168.1.9", bound_port, "certpilot-test-http01")
        );
        Ok(gen_test_cert("app.example.com"))
    })
    .await
    .unwrap();
    assert_eq!(
        m1.table.lock().unwrap().get(&(IpProtocol::Tcp, 80)),
        Some(&nginx)
    );
    assert_eq!(
        m1.table.lock().unwrap().get(&(IpProtocol::Udp, 80)),
        Some(&udp80)
    );

    // 2. Strict 718 router + ACME failure still restores original same-host TCP 80 mapping.
    let mut m2_inner = MockPortMapper::new(gw.clone(), Arc::default());
    m2_inner.reject_overwrite = true;
    m2_inner
        .table
        .lock()
        .unwrap()
        .insert((IpProtocol::Tcp, 80), nginx.clone());
    let m2 = Arc::new(m2_inner);
    assert!(
        run_http01_standalone(0, &mk_ctx(Arc::clone(&m2)), async |_, _| Err(anyhow!(
            "fail"
        )))
        .await
        .is_err()
    );
    assert_eq!(
        m2.table.lock().unwrap().get(&(IpProtocol::Tcp, 80)),
        Some(&nginx)
    );

    // 3. Cross-host TCP 80 is refused without touching router table.
    let other_host = RouterPortRule {
        internal_client: "192.168.1.50".into(),
        internal_port: 80,
        lease_secs: 3600,
        description: "other-nas".into(),
    };
    let log3 = Arc::new(Mutex::new(Vec::new()));
    let m3 = Arc::new(MockPortMapper::new(gw.clone(), Arc::clone(&log3)));
    m3.table
        .lock()
        .unwrap()
        .insert((IpProtocol::Tcp, 80), other_host.clone());
    let err = run_http01_standalone(0, &mk_ctx(Arc::clone(&m3)), async |_, _| {
        Ok(gen_test_cert("app.example.com"))
    })
    .await
    .unwrap_err();
    assert!(err.to_string().contains("another LAN host"));
    assert_eq!(
        m3.table.lock().unwrap().get(&(IpProtocol::Tcp, 80)),
        Some(&other_host)
    );
    assert!(log3.lock().unwrap().is_empty());

    // 4. Business port refuses to overwrite another LAN host's mapping and marks Network Degraded.
    let foreign_443 = RouterPortRule {
        internal_client: "192.168.1.60".into(),
        internal_port: 443,
        lease_secs: 3600,
        description: "nas-https".into(),
    };
    let bus4 = EventBus::new();
    let (mut deps4, _) = live_deps(pub_ip, Arc::default());
    let m4 = Arc::new(MockPortMapper::new(gw.clone(), Arc::default()));
    m4.table
        .lock()
        .unwrap()
        .insert((IpProtocol::Tcp, 8443), foreign_443.clone());
    deps4.mapper = m4.clone();
    let g4 = CertPilot::start_with_backends(
        test_config(&dir, 8443, ChallengeMode::Dns01),
        deps4,
        bus4.clone(),
        CancellationToken::new(),
    )
    .await
    .unwrap();
    assert_eq!(
        bus4.snapshot().tasks[&WorkerId::Network].status,
        TaskStatus::Degraded
    );
    assert!(bus4.snapshot().last_check.unwrap().mapped_ports.is_empty());
    assert_eq!(
        m4.table.lock().unwrap().get(&(IpProtocol::Tcp, 8443)),
        Some(&foreign_443)
    );
    g4.shutdown().await;

    // 5. Lying router pointing to wrong local port is caught by post-add verification.
    let bus5 = EventBus::new();
    let (mut deps5, _) = live_deps(pub_ip, Arc::default());
    let mut m5 = MockPortMapper::new(gw, Arc::default());
    m5.lie_port = Some(9999);
    deps5.mapper = Arc::new(m5);
    let g5 = CertPilot::start_with_backends(
        test_config(&dir, 8443, ChallengeMode::Dns01),
        deps5,
        bus5.clone(),
        CancellationToken::new(),
    )
    .await
    .unwrap();
    let net5 = &bus5.snapshot().tasks[&WorkerId::Network];
    assert_eq!(net5.status, TaskStatus::Degraded);
    assert!(net5.last_error.as_deref().unwrap_or("").contains("9999"));
    assert!(bus5.snapshot().last_check.unwrap().mapped_ports.is_empty());
    g5.shutdown().await;
}

#[tokio::test]
async fn raii_drop_cleans_up_service_daemon_http01_port80_and_dns01_txt() {
    let dir = tempfile::tempdir().unwrap();
    let pub_ip = Ipv4Addr::new(120, 20, 30, 91);
    let gw = GatewayInfo {
        gateway_ip: Some(Ipv4Addr::new(192, 168, 1, 1)),
        wan_ip: Some(pub_ip),
        upnp_available: true,
    };

    // 1. Dropping RunningService without calling shutdown() still cancels workers and unmaps UPnP.
    let log1 = Arc::new(Mutex::new(Vec::new()));
    let (deps1, _) = live_deps(pub_ip, Arc::clone(&log1));
    let svc = CertPilot::start_with_backends(
        test_config(&dir, 8443, ChallengeMode::Dns01),
        deps1,
        EventBus::new(),
        CancellationToken::new(),
    )
    .await
    .unwrap();
    drop(svc);
    wait_until("dropping RunningService must unmap UPnP", || {
        log1.lock()
            .unwrap()
            .contains(&"upnp_remove:8443".to_string())
    })
    .await;

    // 2. Dropping HotReloadDaemon without calling shutdown() still stops generation and unmaps UPnP.
    let log2 = Arc::new(Mutex::new(Vec::new()));
    let log2_f = Arc::clone(&log2);
    let bus2 = EventBus::new();
    let daemon = HotReloadDaemon::with_backends_factory(bus2.clone(), move |_| {
        Ok(live_deps(pub_ip, Arc::clone(&log2_f)).0)
    });
    daemon
        .apply(test_config(&dir, 8443, ChallengeMode::Dns01))
        .await
        .unwrap();
    wait_until("daemon reached running", || {
        bus2.snapshot().stage == "running"
    })
    .await;
    drop(daemon);
    wait_until("dropping HotReloadDaemon must unmap UPnP", || {
        log2.lock()
            .unwrap()
            .contains(&"upnp_remove:8443".to_string())
    })
    .await;

    // 3. External timeout dropping run_http01_standalone restores Nginx TCP 80 and stops HTTP-01 server.
    let nginx = RouterPortRule {
        internal_client: "192.168.1.9".into(),
        internal_port: 80,
        lease_secs: 0,
        description: "nginx-http".into(),
    };
    let m3 = Arc::new(MockPortMapper::new(gw, Arc::default()));
    m3.table
        .lock()
        .unwrap()
        .insert((IpProtocol::Tcp, 80), nginx.clone());
    let timing = TimingConfig {
        op_timeout_secs: 1,
        ..Default::default()
    };
    let bus3 = EventBus::new();
    let net3 = Arc::new(NetworkWorker::new(
        UpnpConfig::default(),
        timing.clone(),
        m3.clone(),
        Arc::new(MockProber::static_samples(public_samples(pub_ip))),
        bus3.clone(),
    ));
    let ctx3 = ChallengeContext {
        ddns_domains: vec!["app.example.com".into()],
        dns: Arc::new(DnsWorker::new(None, timing.clone(), bus3.clone())),
        net: net3,
        bus: bus3,
        cancel: CancellationToken::new(),
    };
    let bound_port = Arc::new(Mutex::new(0u16));
    let bp = Arc::clone(&bound_port);
    let timed_out = tokio::time::timeout(
        Duration::from_millis(80),
        run_http01_standalone(0, &ctx3, async |port, _| {
            *bp.lock().unwrap() = port;
            std::future::pending::<Result<IssuedCert>>().await
        }),
    )
    .await;
    assert!(timed_out.is_err());
    wait_until("dropping run_http01_standalone must restore TCP 80", || {
        m3.table.lock().unwrap().get(&(IpProtocol::Tcp, 80)) == Some(&nginx)
    })
    .await;
    let p = *bound_port.lock().unwrap();
    assert!(p > 0);
    wait_until(
        "dropping run_http01_standalone must shut down HTTP-01 listener",
        || std::net::TcpListener::bind(("0.0.0.0", p)).is_ok(),
    )
    .await;

    // 4. External timeout dropping run_dns01_batch cleans up written TXT records.
    let dns_mock = Arc::new(MockDns::new(Arc::default()));
    let dns_w = Arc::new(DnsWorker::new(
        Some(dns_mock.clone()),
        timing,
        EventBus::new(),
    ));
    let challenges = vec![("example.com".into(), "tok-drop".into())];
    let timed_out_dns = tokio::time::timeout(
        Duration::from_millis(80),
        run_dns01_batch(&dns_w, &challenges, &CancellationToken::new(), async || {
            std::future::pending::<Result<IssuedCert>>().await
        }),
    )
    .await;
    assert!(timed_out_dns.is_err());
    wait_until("dropping run_dns01_batch must remove TXT records", || {
        dns_mock
            .txt
            .lock()
            .unwrap()
            .get("_acme-challenge.example.com")
            .is_some_and(Vec::is_empty)
    })
    .await;
}
