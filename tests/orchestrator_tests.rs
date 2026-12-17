use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Result, anyhow};
use axum::body::Body;
use axum::http::{Request, StatusCode};
use certpilot::api::{ApiState, bind_loopback, build_router, build_router_shared};
use certpilot::config::{
    AcmeConfig, ChallengeMode, Config, DeployConfig, DnsProviderConfig, PortProtocol, ProviderId,
    TimingConfig, TransportProto, UpnpConfig, all_provider_guides, match_provider_by_ns_hosts,
};
use certpilot::state::{EgressVerdict, EventBus, EventLevel, MappedPort, TaskStatus, WorkerId};
use certpilot::supervisor::{AutoExpose, SupervisorDeps, SupervisorRuntime};
use certpilot::workers::BoxFuture;
use certpilot::workers::acme::{
    AcmeBackend, CertEvent, DynamicCertResolver, IssuedCert, SolverContext,
    account_creds_match_dir, account_path_for_env, acme_retry_policy, bind_http01_listeners,
    cert_days_left, dns01_challenge_fqdn, inspect_cert, run_dns01_batch, run_http01_standalone,
    write_atomic,
};
use certpilot::workers::deploy::DeployWorker;
use certpilot::workers::dns::{
    DnsBackend, DnsWorker, NoopDnsBackend, public_resolver_config, public_resolver_opts, zone_origin,
};
use certpilot::workers::network::{
    CrabNatPortMapper, EgressProber, ExistingPortMapping, FallbackPortMapper, GatewayInfo,
    NetworkWorker, PortMapper, RawEgressSamples, evaluate_egress, is_public_v4, is_public_v6,
};
use dns_update::{DnsRecord, DnsRecordType};
use hickory_resolver::config::{LookupIpStrategy, ResolveHosts, ServerOrderingStrategy};
use tokio::net::TcpListener;
use tokio_stream::StreamExt;
use tower::ServiceExt;

fn gen_test_cert(domain: &str) -> IssuedCert {
    gen_test_cert_with(vec![domain.to_string()], None, None)
}

fn gen_test_cert_with(domains: Vec<String>, valid_days: Option<u64>, issuer_cn: Option<(&str, &str)>) -> IssuedCert {
    let mut params = rcgen::CertificateParams::new(domains).expect("rcgen params");
    if let Some(days) = valid_days {
        params.not_before = (std::time::SystemTime::now() - Duration::from_secs(3600)).into();
        params.not_after = (std::time::SystemTime::now() + Duration::from_secs(days * 86_400)).into();
    }
    if let Some((org, cn)) = issuer_cn {
        let mut dn = rcgen::DistinguishedName::new();
        dn.push(rcgen::DnType::OrganizationName, org);
        dn.push(rcgen::DnType::CommonName, cn);
        params.distinguished_name = dn;
    }
    let key = rcgen::KeyPair::generate().expect("rcgen key");
    let cert = params.self_signed(&key).expect("rcgen self_signed");
    IssuedCert { cert_pem: cert.pem(), key_pem: key.serialize_pem() }
}

async fn spawn_dummy_listener() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move { while listener.accept().await.is_ok() {} });
    (port, handle)
}

async fn wait_until<F: FnMut() -> bool>(msg: &str, mut cond: F) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while !cond() {
        assert!(tokio::time::Instant::now() < deadline, "{msg}");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn body_json(resp: axum::response::Response) -> serde_json::Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 64).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

struct MockPortMapper {
    gw: Arc<Mutex<GatewayInfo>>,
    log: Arc<Mutex<Vec<String>>>,
    adds: Arc<Mutex<Vec<(TransportProto, u16, SocketAddr)>>>,
    table: Arc<Mutex<HashMap<(TransportProto, u16), ExistingPortMapping>>>,
    tag: &'static str,
    available: Arc<AtomicBool>,
    fail_udp: Arc<AtomicBool>,
    fail_after: Option<AtomicUsize>,
    reject_overwrite: bool,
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
        }
    }
}

impl PortMapper for MockPortMapper {
    fn discover(&self, _: Duration) -> BoxFuture<'_, GatewayInfo> {
        let gw = if self.available.load(Ordering::SeqCst) { self.gw.lock().unwrap().clone() } else { GatewayInfo::default() };
        Box::pin(async move { gw })
    }

    fn add_port(&self, proto: TransportProto, ext_port: u16, local_addr: SocketAddr, lease_secs: u32, desc: &str) -> BoxFuture<'_, Result<()>> {
        if !self.available.load(Ordering::SeqCst) {
            let tag = self.tag;
            return Box::pin(async move { Err(anyhow!("{tag} unavailable")) });
        }
        if proto == TransportProto::Udp && self.fail_udp.load(Ordering::SeqCst) {
            let tag = self.tag;
            return Box::pin(async move { Err(anyhow!("{tag} UDP unavailable for port {ext_port}")) });
        }
        if let Some(left) = &self.fail_after {
            if left.load(Ordering::SeqCst) == 0 {
                return Box::pin(async move { Err(anyhow!("UPnP gateway not found for {proto} {ext_port}")) });
            }
            left.fetch_sub(1, Ordering::SeqCst);
        }
        let key = (proto, ext_port);
        let mut table = self.table.lock().unwrap();
        if self.reject_overwrite && table.contains_key(&key) {
            return Box::pin(async move { Err(anyhow!("UPnP 718 ConflictInMappingEntry on {proto} {ext_port}")) });
        }
        table.insert(key, ExistingPortMapping {
            internal_client: local_addr.ip().to_string(),
            internal_port: local_addr.port(),
            lease_secs,
            description: desc.to_string(),
        });
        drop(table);
        let op = match proto {
            TransportProto::Tcp => format!("{}_add:{ext_port}", self.tag),
            TransportProto::Udp => format!("{}_add_udp:{ext_port}", self.tag),
        };
        self.log.lock().unwrap().push(op);
        self.adds.lock().unwrap().push((proto, ext_port, local_addr));
        Box::pin(async { Ok(()) })
    }

    fn remove_port(&self, proto: TransportProto, ext_port: u16) -> BoxFuture<'_, Result<()>> {
        self.table.lock().unwrap().remove(&(proto, ext_port));
        let op = match proto {
            TransportProto::Tcp => format!("{}_remove:{ext_port}", self.tag),
            TransportProto::Udp => format!("{}_remove_udp:{ext_port}", self.tag),
        };
        self.log.lock().unwrap().push(op);
        Box::pin(async { Ok(()) })
    }

    fn find_port_mapping(&self, proto: TransportProto, ext_port: u16) -> BoxFuture<'_, Option<ExistingPortMapping>> {
        let entry = self.table.lock().unwrap().get(&(proto, ext_port)).cloned();
        Box::pin(async move { entry })
    }
}

struct MockProber(Arc<Mutex<RawEgressSamples>>);

impl MockProber {
    fn static_samples(s: RawEgressSamples) -> Self { Self(Arc::new(Mutex::new(s))) }
}

impl EgressProber for MockProber {
    fn probe(&self, _: Duration) -> BoxFuture<'_, RawEgressSamples> {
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
            fail_msg: "simulated DDNS API failure",
        }
    }
}

impl DnsBackend for MockDns {
    fn set_rrset(&self, name: String, ty: DnsRecordType, ttl: u32, records: Vec<DnsRecord>, _: String) -> BoxFuture<'_, Result<()>> {
        let n = self.attempts.fetch_add(1, Ordering::SeqCst);
        if self.fail_flag.load(Ordering::SeqCst) || n < self.fail_times {
            let msg = self.fail_msg;
            return Box::pin(async move { Err(anyhow!(msg)) });
        }
        self.log.lock().unwrap().push(format!("dns_set:{ty:?}:{name}"));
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

    fn add_to_rrset(&self, name: String, _: DnsRecordType, ttl: u32, records: Vec<DnsRecord>, _: String) -> BoxFuture<'_, Result<()>> {
        self.log.lock().unwrap().push(format!("dns_add_txt:{name}"));
        self.ttls.lock().unwrap().push((format!("add:{name}"), ttl));
        let mut txt = self.txt.lock().unwrap();
        let entry = txt.entry(name).or_default();
        for rec in records {
            if let DnsRecord::TXT(v) = rec { entry.push(v); }
        }
        Box::pin(async { Ok(()) })
    }

    fn remove_from_rrset(&self, name: String, _: DnsRecordType, records: Vec<DnsRecord>, _: String) -> BoxFuture<'_, Result<()>> {
        self.log.lock().unwrap().push(format!("dns_remove_txt:{name}"));
        if let Some(entry) = self.txt.lock().unwrap().get_mut(&name) {
            for rec in records {
                if let DnsRecord::TXT(v) = rec { entry.retain(|x| x != &v); }
            }
        }
        Box::pin(async { Ok(()) })
    }

    fn lookup_txt(&self, fqdn: String) -> BoxFuture<'_, Result<Vec<String>>> {
        let vals = self.txt.lock().unwrap().get(&fqdn).cloned().unwrap_or_default();
        Box::pin(async move { Ok(vals) })
    }

    fn lookup_ips(&self, fqdn: String) -> BoxFuture<'_, Result<Vec<IpAddr>>> {
        let vals = self.ips.lock().unwrap().get(&fqdn).cloned().unwrap_or_default();
        Box::pin(async move { Ok(vals) })
    }

    fn min_ttl(&self) -> u32 { self.min_ttl }
}

struct MockAcme {
    log: Arc<Mutex<Vec<String>>>,
    fail_after_prepare: bool,
}

impl AcmeBackend for MockAcme {
    fn issue<'a>(&'a self, domains: &'a [String], challenge: &'a ChallengeMode, ctx: &'a SolverContext) -> BoxFuture<'a, Result<IssuedCert>> {
        Box::pin(async move {
            match challenge {
                ChallengeMode::Dns01 => {
                    let challenges: Vec<_> = domains.iter().enumerate().map(|(i, d)| (d.clone(), format!("tok-{i}"))).collect();
                    run_dns01_batch(&ctx.dns, &challenges, || async {
                        if self.fail_after_prepare { return Err(anyhow!("simulated ACME validation failure")); }
                        self.log.lock().unwrap().push("acme_issued_dns01".into());
                        Ok(gen_test_cert_with(domains.to_vec(), Some(90), None))
                    }).await
                }
                ChallengeMode::Http01Standalone { local_port } => {
                    run_http01_standalone(*local_port, ctx, |_, _| async {
                        if self.fail_after_prepare { return Err(anyhow!("simulated ACME validation failure")); }
                        self.log.lock().unwrap().push("acme_issued_http01".into());
                        Ok(gen_test_cert_with(domains.to_vec(), Some(90), None))
                    }).await
                }
            }
        })
    }
}

fn public_samples(ip: Ipv4Addr) -> RawEgressSamples {
    RawEgressSamples {
        lan_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 9))),
        stun_v4: vec![("s1".into(), Ok(ip))],
        http_v4: vec![("h1".into(), Ok(ip))],
        ..Default::default()
    }
}

fn live_deps(wan: Ipv4Addr, log: Arc<Mutex<Vec<String>>>) -> (SupervisorDeps, Arc<MockDns>) {
    let dns = Arc::new(MockDns::new(Arc::clone(&log)));
    let gw = GatewayInfo { gateway_ip: Some(Ipv4Addr::new(192, 168, 1, 1)), wan_ip: Some(wan), upnp_available: true };
    let deps = SupervisorDeps {
        mapper: Arc::new(MockPortMapper::new(gw, Arc::clone(&log))),
        prober: Arc::new(MockProber::static_samples(public_samples(wan))),
        dns: dns.clone(),
        acme: Arc::new(MockAcme { log, fail_after_prepare: false }),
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
        dns: Some(DnsProviderConfig::Cloudflare { api_token: "test-token".into() }),
        upnp: UpnpConfig { enabled: true, protocol: PortProtocol::Tcp, external_port: 8443, local_port, lease_secs: 3600, description: "certpilot-test".into() },
        acme: AcmeConfig {
            staging: true,
            email: None,
            renew_before_days: 30,
            account_path: dir.path().join("account.json"),
            cert_path: dir.path().join("fullchain.pem"),
            key_path: dir.path().join("privkey.pem"),
        },
        deploy: DeployConfig { deploy_hook: None, reload_hook: None, check_local_port: true },
        api_bind: "127.0.0.1:17890".into(),
        timing: TimingConfig { op_timeout_secs: 1, ip_check_secs: 600, upnp_renew_secs: 600, acme_check_secs: 600 },
    }
}

#[test]
fn egress_cross_check_home_broadband_cases() {
    let (pub_ip, proxy_ip, other_ip, cgnat_ip) = (
        Ipv4Addr::new(203, 10, 20, 30),
        Ipv4Addr::new(45, 77, 1, 2),
        Ipv4Addr::new(114, 114, 10, 20),
        Ipv4Addr::new(100, 64, 12, 34),
    );
    assert!(is_public_v4(pub_ip) && !is_public_v4(cgnat_ip) && !is_public_v4(Ipv4Addr::new(192, 168, 1, 2)));

    let gw = GatewayInfo { gateway_ip: Some(Ipv4Addr::new(192, 168, 1, 1)), wan_ip: Some(pub_ip), upnp_available: true };
    let raw = RawEgressSamples {
        lan_ip: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))),
        local_global_v6: vec![],
        stun_v4: vec![("s1".into(), Ok(pub_ip)), ("s2".into(), Ok(pub_ip))],
        http_v4: vec![("h1".into(), Ok(pub_ip)), ("h2".into(), Ok(pub_ip))],
        http_v6: vec![],
    };
    // 1. Verified
    let c = evaluate_egress(&gw, &raw);
    assert_eq!((c.verdict, c.selected_ipv4), (EgressVerdict::Verified, Some(pub_ip)));

    // 2. ProxyInterference
    let c2 = evaluate_egress(&gw, &RawEgressSamples { http_v4: vec![("h1".into(), Ok(proxy_ip)), ("h2".into(), Ok(proxy_ip))], ..raw.clone() });
    assert_eq!((c2.verdict, c2.selected_ipv4), (EgressVerdict::ProxyInterference, Some(pub_ip)));
    assert!(!c2.advice.is_empty());

    // 3. CgnatOrDoubleNat keeps global IPv6
    let global_v6: Ipv6Addr = "240e:3b0:1234::10".parse().unwrap();
    let gw_cgnat = GatewayInfo { gateway_ip: Some(Ipv4Addr::new(192, 168, 31, 1)), wan_ip: Some(cgnat_ip), upnp_available: true };
    let c3 = evaluate_egress(&gw_cgnat, &RawEgressSamples { local_global_v6: vec![global_v6], http_v6: vec![("h6".into(), Ok(global_v6))], ..raw.clone() });
    assert_eq!((c3.verdict, c3.selected_ipv4, c3.selected_ipv6), (EgressVerdict::CgnatOrDoubleNat, None, Some(global_v6)));
    assert_eq!(c3.gateway_admin_url.as_deref(), Some("http://192.168.31.1"));

    // 4. MultiEgressDrift
    let c4 = evaluate_egress(&GatewayInfo::default(), &RawEgressSamples {
        stun_v4: vec![("s1".into(), Ok(pub_ip)), ("s2".into(), Ok(other_ip))],
        http_v4: vec![("h1".into(), Ok(pub_ip)), ("h2".into(), Ok(proxy_ip))],
        ..Default::default()
    });
    assert_eq!((c4.verdict, c4.selected_ipv4), (EgressVerdict::MultiEgressDrift, None));
}

#[tokio::test]
async fn dns01_startup_sequence_wildcard_and_graceful_shutdown() {
    let dir = tempfile::tempdir().unwrap();
    let (local_port, _accept) = spawn_dummy_listener().await;
    let log = Arc::new(Mutex::new(Vec::new()));
    let (deps, dns) = live_deps(Ipv4Addr::new(120, 20, 30, 40), Arc::clone(&log));

    let guard = AutoExpose::start_daemon_with_deps(test_config(&dir, local_port, ChallengeMode::Dns01), deps, EventBus::new())
        .await.expect("daemon boot");

    let seq = log.lock().unwrap().clone();
    let pos = |k: &str| seq.iter().position(|x| x == k).unwrap_or_else(|| panic!("missing {k} in {seq:?}"));
    assert!(pos("dns_add_txt:_acme-challenge.example.com") < pos("acme_issued_dns01"));
    assert!(pos("acme_issued_dns01") < pos("dns_remove_txt:_acme-challenge.example.com"));
    assert!(pos("dns_remove_txt:_acme-challenge.example.com") < pos("upnp_add:8443"));
    assert!(pos("upnp_add:8443") < pos("dns_set:A:example.com"));
    assert_eq!(seq.iter().filter(|x| x.as_str() == "dns_add_txt:_acme-challenge.example.com").count(), 2);
    assert!(dns.txt.lock().unwrap().get("_acme-challenge.example.com").unwrap().is_empty());

    guard.shutdown().await;
    assert!(log.lock().unwrap().contains(&"upnp_remove:8443".to_string()));
}

#[tokio::test]
async fn dns01_failure_still_cleans_up_txt() {
    let dir = tempfile::tempdir().unwrap();
    let log = Arc::new(Mutex::new(Vec::new()));
    let (mut deps, dns) = live_deps(Ipv4Addr::new(120, 20, 30, 41), Arc::clone(&log));
    deps.acme = Arc::new(MockAcme { log, fail_after_prepare: true });

    assert!(AutoExpose::prepare_with_deps(test_config(&dir, 9999, ChallengeMode::Dns01), deps, EventBus::new()).await.is_err());
    assert!(dns.txt.lock().unwrap().get("_acme-challenge.example.com").unwrap().is_empty());
}

#[tokio::test]
async fn http01_standalone_ephemeral_port80_sequence() {
    let dir = tempfile::tempdir().unwrap();
    let (local_port, _accept) = spawn_dummy_listener().await;
    let log = Arc::new(Mutex::new(Vec::new()));
    let (deps, _) = live_deps(Ipv4Addr::new(120, 20, 30, 42), Arc::clone(&log));

    let cfg = test_config(&dir, local_port, ChallengeMode::Http01Standalone { local_port: 0 });
    let guard = AutoExpose::start_daemon_with_deps(cfg, deps, EventBus::new()).await.expect("http01 boot");

    let seq = log.lock().unwrap().clone();
    let pos = |k: &str| seq.iter().position(|x| x == k).unwrap_or_else(|| panic!("missing {k} in {seq:?}"));
    assert!(pos("upnp_add:80") < pos("dns_set:A:app.example.com"));
    assert!(pos("dns_set:A:app.example.com") < pos("acme_issued_http01"));
    assert!(pos("acme_issued_http01") < pos("upnp_remove:80"));
    assert!(pos("upnp_remove:80") < pos("upnp_add:8443"));
    guard.shutdown().await;
}

#[tokio::test]
async fn cgnat_skips_ipv4_ddns_and_emits_sse_warning() {
    let dir = tempfile::tempdir().unwrap();
    let (local_port, _accept) = spawn_dummy_listener().await;
    let log = Arc::new(Mutex::new(Vec::new()));
    let bus = EventBus::new();
    let mut rx = bus.subscribe();
    let (mut deps, _) = live_deps(Ipv4Addr::new(203, 10, 20, 30), Arc::clone(&log));
    deps.mapper = Arc::new(MockPortMapper::new(
        GatewayInfo { gateway_ip: Some(Ipv4Addr::new(192, 168, 1, 1)), wan_ip: Some(Ipv4Addr::new(100, 64, 5, 6)), upnp_available: true },
        Arc::clone(&log),
    ));

    let guard = AutoExpose::start_daemon_with_deps(test_config(&dir, local_port, ChallengeMode::Dns01), deps, bus)
        .await.expect("boot should succeed with warning on CGNAT");
    assert!(!log.lock().unwrap().iter().any(|s| s.starts_with("dns_set:A:")));

    let mut saw_warning = false;
    while let Ok(ev) = rx.try_recv() {
        if ev.kind == "ip_check" && matches!(ev.level, EventLevel::Warn | EventLevel::Error) { saw_warning = true; }
    }
    assert!(saw_warning, "expected SSE warning event for CGNAT");
    guard.shutdown().await;
}

#[tokio::test]
async fn api_tasks_providers_and_sse_stream() {
    let bus = EventBus::new();
    bus.set_stage("running");
    let app = build_router(ApiState::new(bus.clone(), std::env::temp_dir().join("certpilot-test.toml"), None, None, false));

    let resp = app.clone().oneshot(Request::builder().uri("/api/tasks").body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_json(resp).await["stage"], "running");

    let guides = all_provider_guides();
    let cf = guides.iter().find(|g| g.id == ProviderId::Cloudflare).unwrap();
    assert!(cf.token_url.contains("permissionGroupKeys=") && cf.token_url.contains("zone_dns"));

    let sse_resp = app.oneshot(Request::builder().uri("/api/events").body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(sse_resp.status(), StatusCode::OK);
    assert!(sse_resp.headers().get("content-type").unwrap().to_str().unwrap().starts_with("text/event-stream"));

    let mut stream = sse_resp.into_body().into_data_stream();
    let first = String::from_utf8_lossy(&stream.next().await.unwrap().unwrap()).into_owned();
    assert!(first.contains("event: snapshot") && first.contains("\"stage\":\"running\""));

    bus.emit(WorkerId::Network, EventLevel::Warn, "ip_check", "proxy interference detected");
    let second = String::from_utf8_lossy(&tokio::time::timeout(Duration::from_secs(2), stream.next()).await.unwrap().unwrap().unwrap()).into_owned();
    assert!(second.contains("event: task_event") && second.contains("proxy interference detected"));

    bus.set_stage("gate_upnp");
    let mut saw_live_snapshot = false;
    for _ in 0..3 {
        let chunk = tokio::time::timeout(Duration::from_secs(2), stream.next()).await.unwrap().unwrap().unwrap();
        let text = String::from_utf8_lossy(&chunk);
        if text.contains("event: snapshot") && text.contains("\"stage\":\"gate_upnp\"") {
            saw_live_snapshot = true;
            break;
        }
    }
    assert!(saw_live_snapshot, "expected live snapshot SSE push on stage change");
}

#[test]
fn cert_atomic_write_days_left_hot_swap_and_ns_matching() {
    let dir = tempfile::tempdir().unwrap();
    let (cert1, cert2) = (gen_test_cert("a.example.com"), gen_test_cert("b.example.com"));
    let key_path = dir.path().join("privkey.pem");
    write_atomic(&key_path, cert1.key_pem.as_bytes(), true).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777, 0o600);
    }
    assert!(cert_days_left(&cert1.cert_pem).unwrap() > 0);

    let resolver = Arc::new(DynamicCertResolver::default());
    assert!(!resolver.is_loaded());
    resolver.load_pem(&cert1.cert_pem, &cert1.key_pem).unwrap();
    assert!(resolver.is_loaded());
    let _tls = resolver.server_config().unwrap();
    resolver.load_pem(&cert2.cert_pem, &cert2.key_pem).unwrap();

    assert_eq!(match_provider_by_ns_hosts(&["ada.ns.cloudflare.com.".into()]), Some(ProviderId::Cloudflare));
    assert_eq!(match_provider_by_ns_hosts(&["dns1.hichina.com.".into()]), Some(ProviderId::AliDns));
    assert_eq!(match_provider_by_ns_hosts(&["f1g1ns1.dnspod.net.".into()]), Some(ProviderId::TencentCloud));
    assert_eq!(match_provider_by_ns_hosts(&["ns-123.awsdns-15.com.".into()]), Some(ProviderId::Route53));
    assert_eq!(zone_origin("*.api.foo.com.cn"), "foo.com.cn");
    assert_eq!(zone_origin("_acme-challenge.sub.example.org"), "example.org");
    assert_eq!(zone_origin("app.home.example.com.sg"), "example.com.sg");
    assert_eq!(zone_origin("sub.mybox.eu.org"), "mybox.eu.org");
    assert_eq!(zone_origin("a.b.example.co.kr"), "example.co.kr");
}

#[test]
fn wildcard_dns01_fqdn_and_account_env_separation() {
    assert_eq!(dns01_challenge_fqdn("*.example.com"), "_acme-challenge.example.com");
    assert_eq!(dns01_challenge_fqdn("*.Sub.Example.COM."), "_acme-challenge.sub.example.com");
    assert_eq!(dns01_challenge_fqdn("example.com"), "_acme-challenge.example.com");

    let base = std::path::Path::new("/tmp/data/acme-account.json");
    assert_eq!(account_path_for_env(base, true), std::path::PathBuf::from("/tmp/data/acme-account.staging.json"));
    assert_eq!(account_path_for_env(std::path::Path::new("/tmp/data/acme-account.staging.json"), true), std::path::PathBuf::from("/tmp/data/acme-account.staging.json"));
    assert_eq!(account_path_for_env(base, false), base);

    let (stg_dir, prod_dir) = ("https://acme-staging-v02.api.letsencrypt.org/directory", "https://acme-v02.api.letsencrypt.org/directory");
    let stg_creds = format!(r#"{{"id":"https://acme-staging-v02.api.letsencrypt.org/acme/acct/1","directory":"{stg_dir}"}}"#);
    assert!(account_creds_match_dir(&stg_creds, stg_dir) && !account_creds_match_dir(&stg_creds, prod_dir));
    let legacy = r#"{"id":"https://acme-staging-v02.api.letsencrypt.org/acme/acct/1"}"#;
    assert!(account_creds_match_dir(legacy, stg_dir) && !account_creds_match_dir(legacy, prod_dir));
}

#[tokio::test]
async fn cgnat_ipv6_rotation_triggers_cascade_ddns() {
    let dir = tempfile::tempdir().unwrap();
    let (local_port, _accept) = spawn_dummy_listener().await;
    let log = Arc::new(Mutex::new(Vec::new()));
    let (v6_1, v6_2): (Ipv6Addr, Ipv6Addr) = ("240e:3b0:1111::10".parse().unwrap(), "240e:3b0:2222::20".parse().unwrap());
    let samples = Arc::new(Mutex::new(RawEgressSamples {
        local_global_v6: vec![v6_1],
        http_v6: vec![("h6".into(), Ok(v6_1))],
        ..public_samples(Ipv4Addr::new(203, 10, 20, 30))
    }));
    let (mut deps, dns) = live_deps(Ipv4Addr::new(100, 64, 5, 6), Arc::clone(&log));
    deps.prober = Arc::new(MockProber(Arc::clone(&samples)));

    let mut cfg = test_config(&dir, local_port, ChallengeMode::Dns01);
    cfg.timing.ip_check_secs = 1;
    let guard = AutoExpose::start_daemon_with_deps(cfg, deps, EventBus::new()).await.expect("cgnat v6 boot");
    assert_eq!(dns.ips.lock().unwrap().get("example.com").cloned().unwrap(), vec![IpAddr::V6(v6_1)]);

    {
        let mut s = samples.lock().unwrap();
        s.local_global_v6 = vec![v6_2];
        s.http_v6 = vec![("h6".into(), Ok(v6_2))];
    }
    wait_until("IPv6 rotation did not cascade to DDNS", || {
        dns.ips.lock().unwrap().get("example.com").is_some_and(|v| v.contains(&IpAddr::V6(v6_2)))
    }).await;

    let seq = log.lock().unwrap().clone();
    assert!(!seq.iter().any(|s| s.starts_with("dns_set:A:")));
    assert_eq!(seq.iter().filter(|s| s.as_str() == "dns_set:AAAA:example.com").count(), 2);
    guard.shutdown().await;
}

#[tokio::test]
async fn renew_once_handles_expiring_fresh_force_and_never_touches_upnp() {
    let dir = tempfile::tempdir().unwrap();
    let reload_marker = dir.path().join("reloaded.flag");
    let mut cfg = test_config(&dir, 59999, ChallengeMode::Dns01);
    cfg.deploy.deploy_hook = Some("exit 1".into());
    cfg.deploy.reload_hook = Some(format!("touch {}", reload_marker.display()));
    cfg.deploy.check_local_port = true;

    let expiring = gen_test_cert_with(cfg.domains.clone(), Some(5), None);
    write_atomic(&cfg.acme.cert_path, expiring.cert_pem.as_bytes(), false).unwrap();
    write_atomic(&cfg.acme.key_path, expiring.key_pem.as_bytes(), true).unwrap();

    // 1. Expiring (5d <= 30d): renews, runs reload_hook, never touches UPnP.
    let log1 = Arc::new(Mutex::new(Vec::new()));
    let (deps1, _) = live_deps(Ipv4Addr::new(120, 20, 30, 40), Arc::clone(&log1));
    let ev1 = AutoExpose::renew_once_with_deps(cfg.clone(), false, deps1, EventBus::new()).await.unwrap();
    assert!(ev1.renewed && ev1.days_left > 30 && reload_marker.exists());
    assert!(!log1.lock().unwrap().iter().any(|s| s.starts_with("upnp_")));

    // 2. Fresh (> 30d) without force: skips.
    std::fs::remove_file(&reload_marker).unwrap();
    let log2 = Arc::new(Mutex::new(Vec::new()));
    let (deps2, _) = live_deps(Ipv4Addr::new(120, 20, 30, 40), Arc::clone(&log2));
    let ev2 = AutoExpose::renew_once_with_deps(cfg.clone(), false, deps2, EventBus::new()).await.unwrap();
    assert!(!ev2.renewed && !reload_marker.exists() && log2.lock().unwrap().is_empty());

    // 3. Fresh with --force: renews.
    let log3 = Arc::new(Mutex::new(Vec::new()));
    let (deps3, _) = live_deps(Ipv4Addr::new(120, 20, 30, 40), Arc::clone(&log3));
    let ev3 = AutoExpose::renew_once_with_deps(cfg, true, deps3, EventBus::new()).await.unwrap();
    assert!(ev3.renewed && reload_marker.exists() && log3.lock().unwrap().contains(&"acme_issued_dns01".to_string()));
}

#[tokio::test]
async fn cert_reissues_on_domain_change_and_staging_to_prod_switch() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_config(&dir, 8443, ChallengeMode::Dns01);
    cfg.domains = vec!["example.com".into(), "api.example.com".into()];
    let old = gen_test_cert_with(vec!["example.com".into()], Some(80), None);
    write_atomic(&cfg.acme.cert_path, old.cert_pem.as_bytes(), false).unwrap();
    write_atomic(&cfg.acme.key_path, old.key_pem.as_bytes(), true).unwrap();

    let log_a = Arc::new(Mutex::new(Vec::new()));
    let (deps_a, _) = live_deps(Ipv4Addr::new(120, 20, 30, 44), Arc::clone(&log_a));
    let _ = AutoExpose::prepare_with_deps(cfg.clone(), deps_a, EventBus::new()).await.unwrap();
    assert!(log_a.lock().unwrap().contains(&"acme_issued_dns01".to_string()));
    assert!(inspect_cert(&std::fs::read_to_string(&cfg.acme.cert_path).unwrap()).unwrap().covers_domains(&cfg.domains));

    let stg = gen_test_cert_with(cfg.domains.clone(), Some(80), Some(("(STAGING) Let's Encrypt", "(STAGING) Artificial Apricot R3")));
    let prod = gen_test_cert_with(cfg.domains.clone(), Some(80), Some(("Let's Encrypt", "R10")));
    assert!(inspect_cert(&stg.cert_pem).unwrap().matches_staging(true) && !inspect_cert(&stg.cert_pem).unwrap().matches_staging(false));
    assert!(inspect_cert(&prod.cert_pem).unwrap().matches_staging(false) && !inspect_cert(&prod.cert_pem).unwrap().matches_staging(true));

    write_atomic(&cfg.acme.cert_path, stg.cert_pem.as_bytes(), false).unwrap();
    write_atomic(&cfg.acme.key_path, stg.key_pem.as_bytes(), true).unwrap();
    cfg.acme.staging = false;
    let log_b = Arc::new(Mutex::new(Vec::new()));
    let (deps_b, _) = live_deps(Ipv4Addr::new(120, 20, 30, 44), Arc::clone(&log_b));
    let _ = AutoExpose::prepare_with_deps(cfg, deps_b, EventBus::new()).await.unwrap();
    assert!(log_b.lock().unwrap().contains(&"acme_issued_dns01".to_string()));
}

#[tokio::test]
async fn bind_loopback_enforces_loopback_only() {
    assert!(bind_loopback("0.0.0.0:0").await.is_err());
    assert!(bind_loopback("[::]:0").await.is_err());
    assert!(bind_loopback("127.0.0.1:0").await.unwrap().local_addr().unwrap().ip().is_loopback());
}

#[tokio::test]
async fn config_save_0600_redacted_get_partial_merge_and_credential_validation() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("certpilot.toml");
    let mut initial = test_config(&dir, 8443, ChallengeMode::Dns01);
    initial.acme.email = Some("ops@example.com".into());
    initial.deploy.deploy_hook = Some("echo deployed".into());
    initial.dns = Some(DnsProviderConfig::Cloudflare { api_token: "super-secret-cf-token".into() });
    initial.save(&cfg_path).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777, 0o600);
    }

    let app = build_router(ApiState::new(EventBus::new(), cfg_path.clone(), Some(initial), None, true));

    // 1. GET /api/config redacts secrets.
    let resp = app.clone().oneshot(Request::builder().uri("/api/config").body(Body::empty()).unwrap()).await.unwrap();
    let json = body_json(resp).await;
    assert_eq!((&json["exists"], &json["daemon_mode"], &json["config"]["dns"]["api_token"]), (&serde_json::json!(true), &serde_json::json!(true), &serde_json::json!("")));

    // 2. Partial POST preserves omitted fields and blank secrets.
    let patch = serde_json::json!({
        "domains": ["app.example.com"],
        "dns": { "provider": "cloudflare", "api_token": "" },
        "upnp": { "enabled": false, "external_port": 8443, "local_port": 8443 },
        "acme": { "staging": false }
    });
    let resp = app.clone().oneshot(Request::builder().method("POST").uri("/api/config").header("content-type", "application/json").body(Body::from(patch.to_string())).unwrap()).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let saved = Config::load(&cfg_path).unwrap();
    assert_eq!((&saved.domains, saved.upnp.enabled, saved.acme.staging), (&vec!["app.example.com".to_string()], false, false));
    assert_eq!((saved.acme.email.as_deref(), saved.deploy.deploy_hook.as_deref()), (Some("ops@example.com"), Some("echo deployed")));
    match saved.dns {
        Some(DnsProviderConfig::Cloudflare { api_token }) => assert_eq!(api_token, "super-secret-cf-token"),
        other => panic!("unexpected provider: {other:?}"),
    }

    // 3. POST /api/verify-dns rejects invalid creds.
    for bad in [
        serde_json::json!({"provider": "ali_dns", "access_key": "", "secret_key": ""}),
        serde_json::json!({"provider": "rfc2136", "server": "127.0.0.1:53", "key_name": "k.", "key_secret": "not!!base64", "algorithm": "hmac-sha256"}),
    ] {
        let resp = app.clone().oneshot(Request::builder().method("POST").uri("/api/verify-dns").header("content-type", "application/json")
            .body(Body::from(serde_json::json!({"domain": "example.com", "dns": bad}).to_string())).unwrap()).await.unwrap();
        assert_eq!(body_json(resp).await["ok"], false);
    }
}

#[test]
fn egress_rejects_fake_ip_and_split_stun() {
    for ip in [Ipv4Addr::new(198, 18, 0, 1), Ipv4Addr::new(198, 19, 255, 254), Ipv4Addr::new(0, 1, 2, 3), Ipv4Addr::new(240, 0, 0, 1)] {
        assert!(!is_public_v4(ip));
    }
    assert!(!is_public_v6("::ffff:203.10.20.30".parse().unwrap()) && is_public_v6("240e:3b0::1".parse().unwrap()));

    let (wan, proxy) = (Ipv4Addr::new(203, 10, 20, 30), Ipv4Addr::new(45, 77, 1, 2));
    let gw = GatewayInfo { gateway_ip: Some(Ipv4Addr::new(192, 168, 1, 1)), wan_ip: Some(wan), upnp_available: true };
    let check = evaluate_egress(&gw, &RawEgressSamples {
        stun_v4: vec![("s1".into(), Ok(wan)), ("s2".into(), Ok(proxy))],
        http_v4: vec![("h1".into(), Ok(wan))],
        ..Default::default()
    });
    assert_eq!((check.verdict, check.selected_ipv4), (EgressVerdict::MultiEgressDrift, None));
}

#[tokio::test]
async fn soft_exposure_gates_keep_running_and_self_heal_while_http01_stays_strict() {
    let dir = tempfile::tempdir().unwrap();
    let pub_ip = Ipv4Addr::new(120, 20, 30, 50);

    // 1. Initial DDNS failure marks Dns=Error without rolling back UPnP or aborting, and self-heals.
    let log1 = Arc::new(Mutex::new(Vec::new()));
    let bus1 = EventBus::new();
    let (deps1, dns1) = live_deps(pub_ip, Arc::clone(&log1));
    dns1.fail_flag.store(true, Ordering::SeqCst);
    let guard1 = AutoExpose::prepare_with_deps(test_config(&dir, 8443, ChallengeMode::Dns01), deps1, bus1.clone())
        .await.unwrap().expose(8443).await.expect("soft DDNS gate should not abort");
    assert_eq!(bus1.snapshot().tasks[&WorkerId::Dns].status, TaskStatus::Error);
    assert!(log1.lock().unwrap().contains(&"upnp_add:8443".to_string()));
    assert!(!log1.lock().unwrap().contains(&"upnp_remove:8443".to_string()));
    dns1.fail_flag.store(false, Ordering::SeqCst);
    let _ = guard1.check_now().await;
    wait_until("DDNS should self-heal on next check", || {
        bus1.snapshot().tasks[&WorkerId::Dns].status == TaskStatus::Ready
    }).await;
    guard1.shutdown().await;

    // 2. Business UPnP failure marks Network=Degraded without blocking DDNS or background retries.
    let log2 = Arc::new(Mutex::new(Vec::new()));
    let bus2 = EventBus::new();
    let (mut deps2, _) = live_deps(pub_ip, Arc::clone(&log2));
    let mut mapper2 = MockPortMapper::new(GatewayInfo { gateway_ip: Some(Ipv4Addr::new(192, 168, 1, 1)), wan_ip: Some(pub_ip), upnp_available: false }, Arc::clone(&log2));
    let upnp_ready = Arc::new(AtomicBool::new(false));
    mapper2.available = Arc::clone(&upnp_ready);
    deps2.mapper = Arc::new(mapper2);
    let mut cfg2 = test_config(&dir, 8443, ChallengeMode::Dns01);
    cfg2.timing.upnp_renew_secs = 1;
    let guard2 = AutoExpose::prepare_with_deps(cfg2, deps2, bus2.clone())
        .await.unwrap().expose(8443).await.expect("soft UPnP gate should not block DDNS");
    assert_eq!(bus2.snapshot().tasks[&WorkerId::Network].status, TaskStatus::Degraded);
    assert!(log2.lock().unwrap().contains(&"dns_set:A:example.com".to_string()));
    upnp_ready.store(true, Ordering::SeqCst);
    wait_until("UPnP should auto-map on background renew once router turns UPnP on", || {
        log2.lock().unwrap().contains(&"upnp_add:8443".to_string())
    }).await;
    guard2.shutdown().await;

    // 3. HTTP-01 challenge still strictly fails when ephemeral port 80 UPnP mapping fails.
    let dir3 = tempfile::tempdir().unwrap();
    let (mut deps3, _) = live_deps(pub_ip, Arc::default());
    let mut mapper3 = MockPortMapper::new(GatewayInfo::default(), Arc::default());
    mapper3.available = Arc::new(AtomicBool::new(false));
    deps3.mapper = Arc::new(mapper3);
    let cfg3 = test_config(&dir3, 8443, ChallengeMode::Http01Standalone { local_port: 18080 });
    assert!(AutoExpose::prepare_with_deps(cfg3, deps3, EventBus::new()).await.is_err());
}

#[tokio::test]
async fn api_setup_minimal_domain_and_key_hot_starts_and_reloads_runtime() {
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("certpilot.toml");
    let log = Arc::new(Mutex::new(Vec::new()));
    let pub_ip = Ipv4Addr::new(120, 20, 30, 88);

    let bus = EventBus::new();
    bus.set_stage("awaiting_setup");
    let state = Arc::new(ApiState::new(bus.clone(), cfg_path.clone(), None, None, true));
    let state_ref = Arc::clone(&state);
    let log_for_factory = Arc::clone(&log);
    let cert_dir = dir.path().to_path_buf();
    let runtime = Arc::new(SupervisorRuntime::with_deps_factory(
        bus.clone(),
        move |cfg| {
            let (mut deps, _) = live_deps(pub_ip, Arc::clone(&log_for_factory));
            if cfg.dns.is_none() {
                deps.dns = Arc::new(NoopDnsBackend::new());
            }
            Ok(deps)
        },
        move |net| state_ref.set_network_opt(net),
    ));
    state.set_runtime(Arc::clone(&runtime));
    // Pre-seed temp paths into an unvalidated base? Instead override paths via config after check or
    // run with temp working paths by seeding minimal config paths via POST /api/config first.
    let app = build_router_shared(Arc::clone(&state));

    // Seed temp cert/key paths before one-shot /api/setup so test doesn't touch ./data.
    std::fs::write(
        &cfg_path,
        format!(
            "[acme]\naccount_path = {:?}\ncert_path = {:?}\nkey_path = {:?}\n",
            cert_dir.join("acct.json"),
            cert_dir.join("fullchain.pem"),
            cert_dir.join("privkey.pem"),
        ),
    ).unwrap();

    // 1. Minimal POST /api/setup with only domain + single key ("ak:sk") and provider.
    let resp = app.clone().oneshot(
        Request::builder()
            .method("POST")
            .uri("/api/setup")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::json!({
                "domain": "windy-rain.cn",
                "key": "LTAI_test:secret_test",
                "provider": "ali_dns"
            }).to_string()))
            .unwrap(),
    ).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_json(resp).await;
    assert_eq!((&body["ok"], &body["applied"], &body["restart_required"]), (&serde_json::json!(true), &serde_json::json!(true), &serde_json::json!(false)));
    assert_eq!((&body["provider"], &body["external_port"], &body["local_port"], &body["staging"]), (&serde_json::json!("ali_dns"), &serde_json::json!(443), &serde_json::json!(443), &serde_json::json!(false)));

    let saved = Config::load(&cfg_path).unwrap();
    assert_eq!(saved.domains, vec!["windy-rain.cn"]);
    assert!(!saved.acme.staging && !saved.deploy.check_local_port && saved.upnp.external_port == 443);

    wait_until("POST /api/setup should hot-start runtime to running", || {
        bus.snapshot().stage == "running" && log.lock().unwrap().contains(&"dns_set:A:windy-rain.cn".to_string())
    }).await;
    assert!(log.lock().unwrap().contains(&"upnp_add:443".to_string()));

    // 2. Second POST /api/setup hot-reloads in-process: revokes 443 and maps 8443 with wildcard.
    let resp2 = app.clone().oneshot(
        Request::builder()
            .method("POST")
            .uri("/api/setup")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::json!({
                "domain": "*.windy-rain.cn",
                "key": "LTAI_test:secret_test",
                "provider": "ali_dns",
                "port": 8443
            }).to_string()))
            .unwrap(),
    ).await.unwrap();
    assert_eq!(resp2.status(), StatusCode::OK);
    let body2 = body_json(resp2).await;
    assert_eq!(body2["domains"], serde_json::json!(["windy-rain.cn", "*.windy-rain.cn"]));
    assert_eq!(body2["external_port"], serde_json::json!(8443));

    wait_until("hot-reload should revoke 443 and map 8443", || {
        let s = log.lock().unwrap();
        s.contains(&"upnp_remove:443".to_string()) && s.contains(&"upnp_add:8443".to_string())
    }).await;

    // 3. Keyless wildcard is rejected with 400 (HTTP-01 cannot issue wildcards).
    let resp_bad = app.clone().oneshot(
        Request::builder()
            .method("POST")
            .uri("/api/setup")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::json!({ "domain": "*.windy-rain.cn" }).to_string()))
            .unwrap(),
    ).await.unwrap();
    assert_eq!(resp_bad.status(), StatusCode::BAD_REQUEST);

    // 4. Keyless non-wildcard POST /api/setup automatically selects HTTP-01 and skips DDNS.
    log.lock().unwrap().clear();
    let resp3 = app.oneshot(
        Request::builder()
            .method("POST")
            .uri("/api/setup")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::json!({ "domain": "app.windy-rain.cn" }).to_string()))
            .unwrap(),
    ).await.unwrap();
    assert_eq!(resp3.status(), StatusCode::OK);
    let body3 = body_json(resp3).await;
    assert_eq!(body3["challenge"], serde_json::json!({"mode": "http01_standalone", "local_port": 0}));
    assert!(body3["provider"].is_null());
    let saved3 = Config::load(&cfg_path).unwrap();
    assert!(saved3.dns.is_none());

    wait_until("keyless setup should run HTTP-01 via port 80 and mark Dns Idle", || {
        let s = log.lock().unwrap();
        s.contains(&"upnp_add:80".to_string())
            && s.contains(&"acme_issued_http01".to_string())
            && s.contains(&"upnp_remove:80".to_string())
            && s.contains(&"upnp_add:443".to_string())
            && bus.snapshot().tasks[&WorkerId::Dns].status == TaskStatus::Idle
    }).await;
    assert!(!log.lock().unwrap().iter().any(|e| e.starts_with("dns_set:")));

    runtime.shutdown().await;
    assert!(log.lock().unwrap().contains(&"upnp_remove:443".to_string()));
}

#[tokio::test]
async fn dns01_batch_writes_all_before_wait_and_cleans_up() {
    let backend = Arc::new(MockDns::new(Arc::default()));
    let dns = DnsWorker::new(backend.clone(), TimingConfig { op_timeout_secs: 1, ..Default::default() }, EventBus::new());
    let challenges = vec![("example.com".into(), "v1".into()), ("*.example.com".into(), "v2".into())];
    let cert = run_dns01_batch(&dns, &challenges, || async {
        assert_eq!(backend.txt.lock().unwrap().get("_acme-challenge.example.com").cloned().unwrap_or_default(), vec!["v1", "v2"]);
        Ok(gen_test_cert("example.com"))
    }).await.unwrap();
    assert!(!cert.cert_pem.is_empty() && backend.txt.lock().unwrap().get("_acme-challenge.example.com").unwrap().is_empty());
}

#[tokio::test]
async fn backon_retries_transient_dns_errors_and_fails_fast_on_unauthorized() {
    let mut transient = MockDns::new(Arc::default());
    transient.fail_times = 2;
    transient.fail_msg = "Client(\"temporary timeout\")";
    let t_attempts = Arc::clone(&transient.attempts);
    let t_dns = DnsWorker::new(Arc::new(transient), TimingConfig { op_timeout_secs: 1, ..Default::default() }, EventBus::new());
    t_dns.update_ddns("example.com", Some(Ipv4Addr::new(1, 2, 3, 4)), None, false).await.unwrap();
    assert_eq!(t_attempts.load(Ordering::SeqCst), 3);

    let mut auth = MockDns::new(Arc::default());
    auth.fail_times = 5;
    auth.fail_msg = "Unauthorized";
    let a_attempts = Arc::clone(&auth.attempts);
    let a_dns = DnsWorker::new(Arc::new(auth), TimingConfig { op_timeout_secs: 1, ..Default::default() }, EventBus::new());
    assert!(a_dns.update_ddns("example.com", Some(Ipv4Addr::new(1, 2, 3, 4)), None, false).await.is_err());
    assert_eq!(a_attempts.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn upnp_disabled_suppresses_advice_and_renewal_failure_marks_network_degraded() {
    let dir = tempfile::tempdir().unwrap();
    let pub_ip = Ipv4Addr::new(120, 20, 30, 60);

    // 1. upnp.enabled = false suppresses UPnP advice.
    let mut cfg_off = test_config(&dir, 8443, ChallengeMode::Dns01);
    cfg_off.upnp.enabled = false;
    let (mut deps_off, _) = live_deps(pub_ip, Arc::default());
    let mut failing = MockPortMapper::new(GatewayInfo::default(), Arc::default());
    failing.fail_after = Some(AtomicUsize::new(0));
    deps_off.mapper = Arc::new(failing);
    let guard = AutoExpose::prepare_with_deps(cfg_off, deps_off, EventBus::new()).await.unwrap().expose(8443).await.unwrap();
    let check = guard.check_now().await;
    assert!(!check.upnp_available && check.egress.advice.is_empty());
    guard.shutdown().await;

    // 2. UPnP renewal failure marks Network Degraded.
    let mut cfg_on = test_config(&dir, 8443, ChallengeMode::Dns01);
    cfg_on.timing.upnp_renew_secs = 1;
    let bus_on = EventBus::new();
    let (mut deps_on, _) = live_deps(pub_ip, Arc::default());
    let mut fail_later = MockPortMapper::new(GatewayInfo::default(), Arc::default());
    fail_later.fail_after = Some(AtomicUsize::new(1));
    deps_on.mapper = Arc::new(fail_later);
    let guard2 = AutoExpose::prepare_with_deps(cfg_on, deps_on, bus_on.clone()).await.unwrap().expose(8443).await.unwrap();
    wait_until("expected Network Degraded on UPnP renewal failure", || {
        bus_on.snapshot().tasks[&WorkerId::Network].status == TaskStatus::Degraded
    }).await;
    guard2.shutdown().await;
}

#[test]
fn public_resolver_disables_cache_and_uses_dual_stack_multi_upstream() {
    let opts = public_resolver_opts();
    assert_eq!(opts.cache_size, 0);
    assert_eq!(opts.ip_strategy, LookupIpStrategy::Ipv4AndIpv6);
    assert_eq!(opts.use_hosts_file, ResolveHosts::Never);
    assert!(opts.try_tcp_on_error && opts.num_concurrent_reqs == 1);
    assert_eq!(opts.server_ordering_strategy, ServerOrderingStrategy::RoundRobin);

    let ips: Vec<IpAddr> = public_resolver_config().name_servers().iter().map(|ns| ns.socket_addr.ip()).collect();
    for expected in [Ipv4Addr::new(223, 5, 5, 5), Ipv4Addr::new(119, 29, 29, 29), Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8)] {
        assert!(ips.contains(&IpAddr::V4(expected)));
    }
}

#[tokio::test]
async fn provider_min_ttl_enforces_600s_for_alidns_and_tencentcloud() {
    assert_eq!(DnsProviderConfig::AliDns { access_key: "a".into(), secret_key: "s".into(), region: None }.min_ttl(), 600);
    assert_eq!(DnsProviderConfig::TencentCloud { secret_id: "a".into(), secret_key: "s".into(), region: None }.min_ttl(), 600);
    assert_eq!(DnsProviderConfig::Cloudflare { api_token: "t".into() }.min_ttl(), 60);
    assert_eq!(DnsProviderConfig::Route53 { access_key: "a".into(), secret_key: "s".into(), region: None }.min_ttl(), 60);
    assert_eq!(DnsProviderConfig::Rfc2136 { server: "127.0.0.1:53".into(), key_name: "k.".into(), key_secret: "YWJj".into(), algorithm: String::new() }.min_ttl(), 60);

    for (min_ttl, expect_ddns, expect_txt) in [(600, 600, 600), (60, 120, 60)] {
        let mut backend = MockDns::new(Arc::default());
        backend.min_ttl = min_ttl;
        let ttls = Arc::clone(&backend.ttls);
        let w = DnsWorker::new(Arc::new(backend), TimingConfig { op_timeout_secs: 1, ..Default::default() }, EventBus::new());
        w.update_ddns("example.com", Some(Ipv4Addr::new(1, 2, 3, 4)), None, false).await.unwrap();
        w.add_txt("_acme-challenge.example.com", "val").await.unwrap();
        assert_eq!(*ttls.lock().unwrap(), vec![("set:example.com".into(), expect_ddns), ("add:_acme-challenge.example.com".into(), expect_txt)]);
    }
}

#[tokio::test]
async fn manual_check_transient_dns_failure_and_lan_change_converge() {
    let dir = tempfile::tempdir().unwrap();
    let (local_port, _accept) = spawn_dummy_listener().await;
    let (ip1, ip2, ip3) = (Ipv4Addr::new(120, 20, 30, 1), Ipv4Addr::new(120, 20, 30, 2), Ipv4Addr::new(120, 20, 30, 3));
    let lan2 = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42));

    let mapper = Arc::new(MockPortMapper::new(
        GatewayInfo { gateway_ip: Some(Ipv4Addr::new(192, 168, 1, 1)), wan_ip: Some(ip1), upnp_available: true },
        Arc::default(),
    ));
    let samples = Arc::new(Mutex::new(public_samples(ip1)));
    let mut dns_inner = MockDns::new(Arc::default());
    dns_inner.fail_msg = "Unauthorized";
    let dns = Arc::new(dns_inner);
    let bus = EventBus::new();

    let deps = SupervisorDeps {
        mapper: mapper.clone(),
        prober: Arc::new(MockProber(Arc::clone(&samples))),
        dns: dns.clone(),
        acme: Arc::new(MockAcme { log: Arc::default(), fail_after_prepare: false }),
    };
    let guard = AutoExpose::start_daemon_with_deps(test_config(&dir, local_port, ChallengeMode::Dns01), deps, bus.clone()).await.unwrap();
    assert_eq!(dns.ips.lock().unwrap().get("example.com").cloned().unwrap(), vec![IpAddr::V4(ip1)]);

    // 1. Manual check_now() dispatches IP change to DDNS instead of swallowing it.
    let set_ip = |ip: Ipv4Addr| {
        mapper.gw.lock().unwrap().wan_ip = Some(ip);
        let mut s = samples.lock().unwrap();
        s.stun_v4 = vec![("s1".into(), Ok(ip))];
        s.http_v4 = vec![("h1".into(), Ok(ip))];
    };
    set_ip(ip2);
    let _ = guard.check_now().await;
    wait_until("manual check_now() swallowed IP change", || {
        dns.ips.lock().unwrap().get("example.com").is_some_and(|v| v.contains(&IpAddr::V4(ip2)))
    }).await;

    // 2. Transient DDNS failure self-heals on next check even with same WAN IP.
    dns.fail_flag.store(true, Ordering::SeqCst);
    set_ip(ip3);
    let _ = guard.check_now().await;
    wait_until("expected Dns Error status", || bus.snapshot().tasks[&WorkerId::Dns].status == TaskStatus::Error).await;

    dns.fail_flag.store(false, Ordering::SeqCst);
    let _ = guard.check_now().await;
    wait_until("DDNS failed to self-heal after outage", || {
        dns.ips.lock().unwrap().get("example.com").is_some_and(|v| v.contains(&IpAddr::V4(ip3)))
            && bus.snapshot().tasks[&WorkerId::Dns].status == TaskStatus::Ready
    }).await;

    // 3. LAN IP change alone triggers UPnP rebind to new LAN IP.
    samples.lock().unwrap().lan_ip = Some(lan2);
    let _ = guard.check_now().await;
    assert!(mapper.adds.lock().unwrap().iter().any(|&(proto, ext, addr)| proto == TransportProto::Tcp && ext == 8443 && addr == SocketAddr::new(lan2, local_port)));
    guard.shutdown().await;
}

#[tokio::test]
async fn fallback_port_mapper_delegates_to_crab_nat_style_fallback_and_routes_cleanup() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let wan_ip = Ipv4Addr::new(198, 51, 100, 7);
    let gw = GatewayInfo { gateway_ip: Some(Ipv4Addr::new(192, 168, 1, 1)), wan_ip: Some(wan_ip), upnp_available: true };

    let mut primary = MockPortMapper::new(gw.clone(), Arc::clone(&log));
    primary.available = Arc::new(AtomicBool::new(false));
    let upnp_ok = Arc::clone(&primary.available);
    let mut fallback = MockPortMapper::new(gw, Arc::clone(&log));
    fallback.tag = "natpmp";

    let mapper = FallbackPortMapper::new(Arc::new(primary), Arc::new(fallback));
    let info = mapper.discover(Duration::from_secs(1)).await;
    assert!(info.upnp_available && info.wan_ip == Some(wan_ip));

    let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), 8443);
    mapper.add_port(TransportProto::Tcp, 8443, local, 3600, "test").await.unwrap();
    mapper.remove_port(TransportProto::Tcp, 8443).await.unwrap();
    assert_eq!(*log.lock().unwrap(), vec!["natpmp_add:8443", "natpmp_remove:8443"]);

    log.lock().unwrap().clear();
    mapper.add_port(TransportProto::Tcp, 8443, local, 3600, "test").await.unwrap();
    upnp_ok.store(true, Ordering::SeqCst);
    mapper.add_port(TransportProto::Tcp, 8443, local, 3600, "test").await.unwrap();
    mapper.remove_port(TransportProto::Tcp, 8443).await.unwrap();
    assert_eq!(*log.lock().unwrap(), vec!["natpmp_add:8443", "upnp_add:8443", "natpmp_remove:8443", "upnp_remove:8443"]);

    let crab = CrabNatPortMapper::new(Duration::from_secs(1));
    assert!(crab.add_port(TransportProto::Tcp, 0, local, 3600, "test").await.is_err());
    assert!(crab.add_port(TransportProto::Udp, 8443, SocketAddr::new(local.ip(), 0), 3600, "test").await.is_err());
}

#[tokio::test]
async fn loopback_api_blocks_dns_rebinding_and_cross_origin_requests() {
    let app = build_router(ApiState::new(EventBus::new(), std::env::temp_dir().join("certpilot-guard-test.toml"), None, None, false));

    for (host, origin) in [("127.0.0.1:17890", "http://127.0.0.1:17890"), ("localhost:17890", "http://localhost:17890"), ("[::1]:17890", "http://[::1]:17890")] {
        let resp = app.clone().oneshot(Request::builder().uri("/api/tasks").header("host", host).header("origin", origin).header("sec-fetch-site", "same-origin").body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
    }

    for (host, origin, sfs) in [
        ("evil.com:17890", None, None),
        ("127.0.0.1.evil.com:17890", None, None),
        ("localhost.evil.com:17890", None, None),
        ("127.0.0.1:17890", Some("http://evil.com"), None),
        ("127.0.0.1:17890", Some("null"), None),
        ("127.0.0.1:17890", Some("http://127.0.0.1:17890"), Some("cross-site")),
    ] {
        let mut b = Request::builder().method("POST").uri("/api/config").header("host", host).header("content-type", "application/json");
        if let Some(o) = origin { b = b.header("origin", o); }
        if let Some(s) = sfs { b = b.header("sec-fetch-site", s); }
        assert_eq!(app.clone().oneshot(b.body(Body::from("{}")).unwrap()).await.unwrap().status(), StatusCode::FORBIDDEN);
    }
}

#[tokio::test]
async fn cert_key_mismatch_rejected_and_triggers_reissue_on_renew() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = test_config(&dir, 8443, ChallengeMode::Dns01);
    let (cert_a, cert_b) = (gen_test_cert_with(cfg.domains.clone(), Some(80), None), gen_test_cert_with(cfg.domains.clone(), Some(80), None));

    let resolver = DynamicCertResolver::default();
    assert!(resolver.load_pem(&cert_a.cert_pem, &cert_b.key_pem).is_err() && !resolver.is_loaded());
    resolver.load_pem(&cert_a.cert_pem, &cert_a.key_pem).unwrap();
    assert!(resolver.load_pem(&cert_a.cert_pem, &cert_b.key_pem).is_err() && resolver.is_loaded());

    write_atomic(&cfg.acme.cert_path, cert_a.cert_pem.as_bytes(), false).unwrap();
    write_atomic(&cfg.acme.key_path, cert_b.key_pem.as_bytes(), true).unwrap();
    let log1 = Arc::new(Mutex::new(Vec::new()));
    let (deps1, _) = live_deps(Ipv4Addr::new(120, 20, 30, 40), Arc::clone(&log1));
    let ev1 = AutoExpose::renew_once_with_deps(cfg.clone(), false, deps1, EventBus::new()).await.unwrap();
    assert!(ev1.renewed && log1.lock().unwrap().contains(&"acme_issued_dns01".to_string()));

    write_atomic(&cfg.acme.key_path, b"not a valid pem key", true).unwrap();
    let (deps2, _) = live_deps(Ipv4Addr::new(120, 20, 30, 40), Arc::default());
    assert!(AutoExpose::renew_once_with_deps(cfg, false, deps2, EventBus::new()).await.unwrap().renewed);
    let _ = acme_retry_policy();
}

#[tokio::test]
async fn deploy_reload_loop_exits_cleanly_when_sender_drops() {
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = test_config(&dir, 8443, ChallengeMode::Dns01);
    cfg.deploy.reload_hook = Some("true".into());
    let bus = EventBus::new();
    let (tx, rx) = tokio::sync::watch::channel(CertEvent::default());
    let handle = tokio::spawn(DeployWorker::new(&cfg, bus.clone()).run_reload_loop(rx, tokio_util::sync::CancellationToken::new()));
    drop(tx);
    tokio::time::timeout(Duration::from_secs(1), handle).await.expect("must not spin").unwrap();
    assert_eq!(bus.snapshot().tasks[&WorkerId::Deploy].status, TaskStatus::Idle);
}

#[tokio::test]
async fn config_validation_unvalidated_setup_load_and_ui_fixes() {
    let dir = tempfile::tempdir().unwrap();
    let base = test_config(&dir, 8443, ChallengeMode::Dns01);

    let cases: Vec<Config> = vec![
        { let mut c = base.clone(); c.dns = None; c },
        { let mut c = base.clone(); c.upnp.local_port = 0; c },
        { let mut c = base.clone(); c.upnp.enabled = false; c.upnp.local_port = 0; c.deploy.check_local_port = true; c },
        { let mut c = base.clone(); c.domains = vec!["app.example.com".into()]; c.upnp.enabled = false; c.challenge = ChallengeMode::Http01Standalone { local_port: 0 }; c },
        { let mut c = base.clone(); c.api_bind = "0.0.0.0:17890".into(); c },
        { let mut c = base.clone(); c.dns = Some(DnsProviderConfig::Rfc2136 { server: "ns1.example.com:53".into(), key_name: "k.".into(), key_secret: "YWJj".into(), algorithm: "hmac-sha256".into() }); c },
        { let mut c = base.clone(); c.dns = Some(DnsProviderConfig::Rfc2136 { server: "tcp://127.0.0.1:5353".into(), key_name: "k.".into(), key_secret: "YWJj".into(), algorithm: "hmac-sha999".into() }); c },
    ];
    for c in cases { assert!(c.validate().is_err()); }

    // Keyless HTTP-01 config validates cleanly (including local_port=0 ephemeral port when UPnP is on).
    let mut keyless_http = base.clone();
    keyless_http.domains = vec!["app.example.com".into()];
    keyless_http.challenge = ChallengeMode::Http01Standalone { local_port: 0 };
    keyless_http.dns = None;
    keyless_http.validate().unwrap();

    let mut good = base.clone();
    good.domains = vec![" *.example.com ".into(), " app.example.com ".into()];
    good.api_bind = "localhost:17890".into();
    good.dns = Some(DnsProviderConfig::Rfc2136 { server: "tcp://127.0.0.1:5353".into(), key_name: "k.".into(), key_secret: "YWJj".into(), algorithm: "hmac-sha512".into() });
    good.validate().unwrap();
    assert_eq!(good.ddns_domain(), "app.example.com");

    let broken = dir.path().join("incomplete.toml");
    let mut incomplete = base;
    incomplete.dns = Some(DnsProviderConfig::Cloudflare { api_token: String::new() });
    std::fs::write(&broken, toml::to_string_pretty(&incomplete).unwrap()).unwrap();
    assert!(Config::load_if_exists(&broken).is_err());
    assert_eq!(Config::load_unvalidated_if_exists(&broken).unwrap().unwrap().domains, incomplete.domains);

    let app = build_router(ApiState::new(EventBus::new(), broken, None, None, false));
    let resp = app.oneshot(Request::builder().uri("/").body(Body::empty()).unwrap()).await.unwrap();
    let html = String::from_utf8(axum::body::to_bytes(resp.into_body(), 1024 * 64).await.unwrap().to_vec()).unwrap();
    assert!(html.contains("id=\"http01_port\"") && html.contains("$('prov').value!==j.provider") && html.contains("savedProvider===g.id"));
}

#[tokio::test]
async fn http01_ephemeral_port_borrow_restore_conflict_and_strict_bind() {
    let pub_ip = Ipv4Addr::new(120, 20, 30, 99);
    let gw = GatewayInfo { gateway_ip: Some(Ipv4Addr::new(192, 168, 1, 1)), wan_ip: Some(pub_ip), upnp_available: true };
    let upnp = UpnpConfig { enabled: true, protocol: PortProtocol::Tcp, external_port: 443, local_port: 443, lease_secs: 3600, description: "certpilot-test".into() };
    let timing = TimingConfig { op_timeout_secs: 1, ..Default::default() };

    let mk_ctx = |mapper: Arc<MockPortMapper>| {
        let bus = EventBus::new();
        let net = Arc::new(NetworkWorker::new(upnp.clone(), timing.clone(), mapper, Arc::new(MockProber::static_samples(public_samples(pub_ip))), bus.clone()));
        let dns = Arc::new(DnsWorker::new(Arc::new(NoopDnsBackend::new()), timing.clone(), bus.clone()));
        SolverContext { ddns_domains: vec!["app.example.com".into()], dns, net, bus }
    };

    // 1. Same-host TCP 80 mapping (e.g. local Nginx) is snapshotted, temporarily switched to random port, and restored,
    //    while an existing UDP 80 mapping remains untouched.
    let nginx_entry = ExistingPortMapping {
        internal_client: "192.168.1.9".into(),
        internal_port: 80,
        lease_secs: 0,
        description: "nginx-http".into(),
    };
    let udp80_entry = ExistingPortMapping {
        internal_client: "192.168.1.9".into(),
        internal_port: 80,
        lease_secs: 3600,
        description: "quic-80".into(),
    };
    let mapper1 = Arc::new(MockPortMapper::new(gw.clone(), Arc::default()));
    mapper1.table.lock().unwrap().insert((TransportProto::Tcp, 80), nginx_entry.clone());
    mapper1.table.lock().unwrap().insert((TransportProto::Udp, 80), udp80_entry.clone());
    let ctx1 = mk_ctx(Arc::clone(&mapper1));
    let m1_check = Arc::clone(&mapper1);
    run_http01_standalone(0, &ctx1, |bound_port, tokens| async move {
        assert!(bound_port > 0 && bound_port != 80);
        let active = m1_check.table.lock().unwrap().get(&(TransportProto::Tcp, 80)).cloned().unwrap();
        assert_eq!((active.internal_client.as_str(), active.internal_port, active.lease_secs, active.description.as_str()), ("192.168.1.9", bound_port, 180, "certpilot-test-http01"));

        tokens.write().unwrap().insert("tok-1".into(), "key-auth-1".into());
        let resp = reqwest::Client::builder().no_proxy().build().unwrap()
            .get(format!("http://127.0.0.1:{bound_port}/.well-known/acme-challenge/tok-1"))
            .send().await.unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::OK);
        assert_eq!(resp.text().await.unwrap(), "key-auth-1");
        Ok(gen_test_cert("app.example.com"))
    }).await.unwrap();
    assert_eq!(mapper1.table.lock().unwrap().get(&(TransportProto::Tcp, 80)), Some(&nginx_entry));
    assert_eq!(mapper1.table.lock().unwrap().get(&(TransportProto::Udp, 80)), Some(&udp80_entry));

    // 2. Strict router rejecting in-place overwrite (718) + ACME failure STILL restores original same-host mapping.
    let mut m2 = MockPortMapper::new(gw.clone(), Arc::default());
    m2.reject_overwrite = true;
    m2.table.lock().unwrap().insert((TransportProto::Tcp, 80), nginx_entry.clone());
    let mapper2 = Arc::new(m2);
    let ctx2 = mk_ctx(Arc::clone(&mapper2));
    assert!(run_http01_standalone(0, &ctx2, |_, _| async { Err(anyhow!("simulated ACME failure")) }).await.is_err());
    assert_eq!(mapper2.table.lock().unwrap().get(&(TransportProto::Tcp, 80)), Some(&nginx_entry));

    // 3. Cross-host TCP 80 mapping is refused without touching router table.
    let other_host = ExistingPortMapping {
        internal_client: "192.168.1.50".into(),
        internal_port: 80,
        lease_secs: 3600,
        description: "other-nas".into(),
    };
    let log3 = Arc::new(Mutex::new(Vec::new()));
    let mapper3 = Arc::new(MockPortMapper::new(gw.clone(), Arc::clone(&log3)));
    mapper3.table.lock().unwrap().insert((TransportProto::Tcp, 80), other_host.clone());
    let ctx3 = mk_ctx(Arc::clone(&mapper3));
    let err = run_http01_standalone(0, &ctx3, |_, _| async { Ok(gen_test_cert("app.example.com")) }).await.unwrap_err();
    assert!(err.to_string().contains("another LAN host"), "unexpected err: {err}");
    assert_eq!(mapper3.table.lock().unwrap().get(&(TransportProto::Tcp, 80)), Some(&other_host));
    assert!(log3.lock().unwrap().is_empty());

    // 4. Stale certpilot HTTP-01 leftover on same host is removed after completion instead of restored.
    let mapper4 = Arc::new(MockPortMapper::new(gw, Arc::default()));
    mapper4.table.lock().unwrap().insert((TransportProto::Tcp, 80), ExistingPortMapping {
        internal_client: "192.168.1.9".into(),
        internal_port: 55555,
        lease_secs: 180,
        description: "certpilot-test-http01".into(),
    });
    let ctx4 = mk_ctx(Arc::clone(&mapper4));
    run_http01_standalone(0, &ctx4, |_, _| async { Ok(gen_test_cert("app.example.com")) }).await.unwrap();
    assert!(mapper4.table.lock().unwrap().get(&(TransportProto::Tcp, 80)).is_none());

    // 5. Strict bind rejects IPv4-only conflict even when IPv6 [::]:port could bind independently.
    let v4_holder = TcpListener::bind("0.0.0.0:0").await.unwrap();
    let occupied = v4_holder.local_addr().unwrap().port();
    assert!(bind_http01_listeners(occupied, true, true).await.is_err());
    assert!(bind_http01_listeners(occupied, true, false).await.is_err());
    let (ephemeral, listeners) = bind_http01_listeners(0, true, false).await.unwrap();
    assert!(ephemeral > 0 && listeners.len() == 1);
}

#[tokio::test]
async fn quic_dual_stack_tcp_udp_maps_renews_degrades_independently_and_cleans_up() {
    let dir = tempfile::tempdir().unwrap();
    let (local_port, _accept) = spawn_dummy_listener().await;
    let pub_ip = Ipv4Addr::new(120, 20, 30, 77);

    // 1. Both (TCP + UDP) maps same port on both protocols, exposes TLS 1.3 QUIC config, and cleans up both.
    let log1 = Arc::new(Mutex::new(Vec::new()));
    let (deps1, _) = live_deps(pub_ip, Arc::clone(&log1));
    let mut cfg1 = test_config(&dir, local_port, ChallengeMode::Dns01);
    cfg1.upnp.protocol = PortProtocol::Both;

    let prepared = AutoExpose::prepare_with_deps(cfg1, deps1, EventBus::new()).await.unwrap();
    let h3_tls = prepared.quic_tls_config().unwrap();
    assert_eq!(h3_tls.alpn_protocols, vec![b"h3".to_vec()]);
    let custom_tls = prepared.tls13_config(vec![b"hq-29".to_vec()]).unwrap();
    assert_eq!(custom_tls.alpn_protocols, vec![b"hq-29".to_vec()]);

    let guard1 = prepared.expose(local_port).await.unwrap();
    let chk1 = guard1.check_now().await;
    assert_eq!(chk1.local_port_listening, Some(true));
    assert_eq!(
        chk1.mapped_ports,
        vec![
            MappedPort { protocol: TransportProto::Tcp, external_port: 8443, local_port },
            MappedPort { protocol: TransportProto::Udp, external_port: 8443, local_port },
        ]
    );
    {
        let seq = log1.lock().unwrap();
        assert!(seq.contains(&"upnp_add:8443".to_string()) && seq.contains(&"upnp_add_udp:8443".to_string()));
    }
    guard1.shutdown().await;
    {
        let seq = log1.lock().unwrap();
        assert!(seq.contains(&"upnp_remove:8443".to_string()) && seq.contains(&"upnp_remove_udp:8443".to_string()));
    }

    // 2. Partial degradation in Both mode: TCP succeeds, UDP fails -> Network Degraded without blocking TCP/DDNS,
    //    and UDP self-heals on background renewal.
    let log2 = Arc::new(Mutex::new(Vec::new()));
    let bus2 = EventBus::new();
    let (mut deps2, _) = live_deps(pub_ip, Arc::clone(&log2));
    let gw = GatewayInfo { gateway_ip: Some(Ipv4Addr::new(192, 168, 1, 1)), wan_ip: Some(pub_ip), upnp_available: true };
    let mapper2 = MockPortMapper::new(gw, Arc::clone(&log2));
    let fail_udp = Arc::clone(&mapper2.fail_udp);
    fail_udp.store(true, Ordering::SeqCst);
    deps2.mapper = Arc::new(mapper2);

    let mut cfg2 = test_config(&dir, local_port, ChallengeMode::Dns01);
    cfg2.upnp.protocol = PortProtocol::Both;
    cfg2.timing.upnp_renew_secs = 1;
    let guard2 = AutoExpose::prepare_with_deps(cfg2, deps2, bus2.clone())
        .await.unwrap().expose(local_port).await.unwrap();

    let net_task = &bus2.snapshot().tasks[&WorkerId::Network];
    assert_eq!(net_task.status, TaskStatus::Degraded);
    assert!(net_task.last_error.as_deref().unwrap_or("").contains("UDP 8443"));
    assert!(log2.lock().unwrap().contains(&"upnp_add:8443".to_string()));
    assert!(log2.lock().unwrap().contains(&"dns_set:A:example.com".to_string()));
    assert!(!log2.lock().unwrap().contains(&"upnp_add_udp:8443".to_string()));

    fail_udp.store(false, Ordering::SeqCst);
    wait_until("UDP mapping should self-heal on background renewal", || {
        log2.lock().unwrap().contains(&"upnp_add_udp:8443".to_string())
    }).await;
    guard2.shutdown().await;
    let seq2 = log2.lock().unwrap().clone();
    assert!(seq2.contains(&"upnp_remove:8443".to_string()) && seq2.contains(&"upnp_remove_udp:8443".to_string()));
}

#[tokio::test]
async fn udp_only_quic_skips_tcp_probe_fallback_tracks_proto_and_api_setup_handles_protocol() {
    let dir = tempfile::tempdir().unwrap();
    let pub_ip = Ipv4Addr::new(120, 20, 30, 78);

    // 1. UDP-only config with deploy.check_local_port=true does NOT fail TCP connect against an unopen port.
    let log1 = Arc::new(Mutex::new(Vec::new()));
    let (deps1, _) = live_deps(pub_ip, Arc::clone(&log1));
    let mut cfg1 = test_config(&dir, 59998, ChallengeMode::Dns01);
    cfg1.upnp.protocol = PortProtocol::Udp;
    cfg1.deploy.check_local_port = true;

    let guard1 = AutoExpose::start_daemon_with_deps(cfg1, deps1, EventBus::new()).await.expect("UDP-only daemon boot");
    let chk1 = guard1.check_now().await;
    assert_eq!(chk1.local_port_listening, None);
    assert_eq!(chk1.mapped_ports, vec![MappedPort { protocol: TransportProto::Udp, external_port: 8443, local_port: 59998 }]);
    {
        let seq = log1.lock().unwrap();
        assert!(seq.contains(&"upnp_add_udp:8443".to_string()));
        assert!(!seq.contains(&"upnp_add:8443".to_string()));
    }
    guard1.shutdown().await;
    assert!(log1.lock().unwrap().contains(&"upnp_remove_udp:8443".to_string()));

    // 2. FallbackPortMapper tracks TCP and UDP owners independently on the same external port.
    let log_fb = Arc::new(Mutex::new(Vec::new()));
    let gw = GatewayInfo { gateway_ip: Some(Ipv4Addr::new(192, 168, 1, 1)), wan_ip: Some(pub_ip), upnp_available: true };
    let primary = MockPortMapper::new(gw.clone(), Arc::clone(&log_fb));
    primary.fail_udp.store(true, Ordering::SeqCst);
    let mut fallback = MockPortMapper::new(gw, Arc::clone(&log_fb));
    fallback.tag = "natpmp";
    let fb_mapper = FallbackPortMapper::new(Arc::new(primary), Arc::new(fallback));
    let local = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10)), 443);

    fb_mapper.add_port(TransportProto::Tcp, 443, local, 3600, "h3").await.unwrap();
    fb_mapper.add_port(TransportProto::Udp, 443, local, 3600, "h3").await.unwrap();
    fb_mapper.remove_port(TransportProto::Tcp, 443).await.unwrap();
    fb_mapper.remove_port(TransportProto::Udp, 443).await.unwrap();
    assert_eq!(*log_fb.lock().unwrap(), vec!["upnp_add:443", "natpmp_add_udp:443", "upnp_remove:443", "natpmp_remove_udp:443"]);

    // 3. POST /api/setup accepts "protocol": "both" and UI renders protocol selector.
    let cfg_path = dir.path().join("quic-setup.toml");
    std::fs::write(
        &cfg_path,
        format!(
            "[acme]\naccount_path = {:?}\ncert_path = {:?}\nkey_path = {:?}\n",
            dir.path().join("q-acct.json"),
            dir.path().join("q-fullchain.pem"),
            dir.path().join("q-privkey.pem"),
        ),
    ).unwrap();
    let log_api = Arc::new(Mutex::new(Vec::new()));
    let bus = EventBus::new();
    let state = Arc::new(ApiState::new(bus.clone(), cfg_path.clone(), None, None, true));
    let state_ref = Arc::clone(&state);
    let log_factory = Arc::clone(&log_api);
    let runtime = Arc::new(SupervisorRuntime::with_deps_factory(
        bus.clone(),
        move |_| Ok(live_deps(pub_ip, Arc::clone(&log_factory)).0),
        move |net| state_ref.set_network_opt(net),
    ));
    state.set_runtime(Arc::clone(&runtime));
    let app = build_router_shared(Arc::clone(&state));

    let resp = app.clone().oneshot(
        Request::builder()
            .method("POST")
            .uri("/api/setup")
            .header("content-type", "application/json")
            .body(Body::from(serde_json::json!({
                "domain": "quic.example.com",
                "key": "ak:sk",
                "provider": "ali_dns",
                "port": 443,
                "protocol": "both"
            }).to_string()))
            .unwrap(),
    ).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = body_json(resp).await;
    assert_eq!(body["protocol"], serde_json::json!("both"));
    assert_eq!(Config::load(&cfg_path).unwrap().upnp.protocol, PortProtocol::Both);

    wait_until("POST /api/setup with protocol=both should map TCP and UDP 443", || {
        let s = log_api.lock().unwrap();
        s.contains(&"upnp_add:443".to_string()) && s.contains(&"upnp_add_udp:443".to_string())
    }).await;

    let ui_resp = app.oneshot(Request::builder().uri("/").body(Body::empty()).unwrap()).await.unwrap();
    let html = String::from_utf8(axum::body::to_bytes(ui_resp.into_body(), 1024 * 64).await.unwrap().to_vec()).unwrap();
    assert!(html.contains("id=\"proto\"") && html.contains("TCP+UDP (QUIC/H3)"));

    runtime.shutdown().await;
    let seq_api = log_api.lock().unwrap().clone();
    assert!(seq_api.contains(&"upnp_remove:443".to_string()) && seq_api.contains(&"upnp_remove_udp:443".to_string()));
}

#[tokio::test]
async fn failed_upnp_map_stays_degraded_across_check_now_hides_from_mapped_ports_and_recovers() {
    let dir = tempfile::tempdir().unwrap();
    let (local_port, _accept) = spawn_dummy_listener().await;
    let pub_ip = Ipv4Addr::new(120, 20, 30, 81);
    let gw = GatewayInfo { gateway_ip: Some(Ipv4Addr::new(192, 168, 1, 1)), wan_ip: Some(pub_ip), upnp_available: true };

    // 1. Complete mapping rejection (like OpenWrt ACL rejecting TCP 443):
    //    - mapped_ports stays empty (never lies about unmapped port);
    //    - subsequent check_now() preserves Degraded + last_error instead of washing to Ready;
    //    - shutdown does not invoke remove_port for an unconfirmed port.
    let log1 = Arc::new(Mutex::new(Vec::new()));
    let bus1 = EventBus::new();
    let (mut deps1, _) = live_deps(pub_ip, Arc::clone(&log1));
    let mut m1 = MockPortMapper::new(gw.clone(), Arc::clone(&log1));
    m1.fail_after = Some(AtomicUsize::new(0));
    deps1.mapper = Arc::new(m1);

    let mut cfg1 = test_config(&dir, local_port, ChallengeMode::Dns01);
    cfg1.upnp.external_port = 443;
    let guard1 = AutoExpose::prepare_with_deps(cfg1, deps1, bus1.clone())
        .await.unwrap().expose(local_port).await.unwrap();

    let chk1 = guard1.check_now().await;
    assert!(chk1.mapped_ports.is_empty(), "failed port must not be reported in mapped_ports");
    let net1 = &bus1.snapshot().tasks[&WorkerId::Network];
    assert_eq!(net1.status, TaskStatus::Degraded);
    assert!(net1.summary.contains("UPnP pending"));
    assert!(net1.last_error.as_deref().unwrap_or("").contains("TCP 443"));
    guard1.shutdown().await;
    assert!(!log1.lock().unwrap().contains(&"upnp_remove:443".to_string()));

    // 2. Partial Both failure (TCP succeeds, UDP fails):
    //    - check_now() reports ONLY Tcp in mapped_ports and stays Degraded with UDP error;
    //    - once UDP succeeds on background renewal, Network automatically recovers to Ready
    //      and snapshot.last_check.mapped_ports reflects both Tcp & Udp.
    let log2 = Arc::new(Mutex::new(Vec::new()));
    let bus2 = EventBus::new();
    let (mut deps2, _) = live_deps(pub_ip, Arc::clone(&log2));
    let m2 = MockPortMapper::new(gw, Arc::clone(&log2));
    let fail_udp = Arc::clone(&m2.fail_udp);
    fail_udp.store(true, Ordering::SeqCst);
    deps2.mapper = Arc::new(m2);

    let mut cfg2 = test_config(&dir, local_port, ChallengeMode::Dns01);
    cfg2.upnp.protocol = PortProtocol::Both;
    cfg2.timing.upnp_renew_secs = 1;
    let guard2 = AutoExpose::prepare_with_deps(cfg2, deps2, bus2.clone())
        .await.unwrap().expose(local_port).await.unwrap();

    let chk2 = guard2.check_now().await;
    assert_eq!(chk2.mapped_ports, vec![MappedPort { protocol: TransportProto::Tcp, external_port: 8443, local_port }]);
    let net2 = &bus2.snapshot().tasks[&WorkerId::Network];
    assert_eq!(net2.status, TaskStatus::Degraded);
    assert!(net2.last_error.as_deref().unwrap_or("").contains("UDP 8443"));

    fail_udp.store(false, Ordering::SeqCst);
    wait_until("Network should recover to Ready and report both Tcp+Udp once UDP self-heals", || {
        let snap = bus2.snapshot();
        snap.tasks[&WorkerId::Network].status == TaskStatus::Ready
            && snap.tasks[&WorkerId::Network].last_error.is_none()
            && snap.last_check.as_ref().is_some_and(|c| c.mapped_ports.len() == 2)
    }).await;
    guard2.shutdown().await;
}
