use std::collections::HashMap;
use std::future::Future;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail, ensure};
use arc_swap::ArcSwap;
use axum::Router;
use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::routing::get;
use instant_acme::{
    Account, AccountCredentials, AuthorizationStatus, ChallengeType, Identifier, LetsEncrypt,
    NewAccount, NewOrder, OrderStatus, RetryPolicy,
};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, watch};
use tokio_util::sync::CancellationToken;

pub use crate::config::write_atomic;
use crate::config::{AcmeConfig, ChallengeMode, Config};
use crate::state::{EventBus, EventLevel, TaskStatus, WorkerId, now_ms};
use crate::workers::BoxFuture;
use crate::workers::dns::DnsWorker;
use crate::workers::network::{EPHEMERAL_PORT_LEASE_SECS, NetworkWorker};

#[derive(Debug, Default)]
pub struct DynamicCertResolver {
    current: ArcSwap<Option<Arc<CertifiedKey>>>,
}

impl DynamicCertResolver {
    pub fn load_pem(&self, cert_pem: &str, key_pem: &str) -> Result<()> {
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
            .collect::<std::result::Result<_, _>>()
            .context("parse cert PEM")?;
        ensure!(!certs.is_empty(), "empty cert PEM");
        let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).context("parse private key PEM")?;
        let signing = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key)
            .map_err(|e| anyhow!("unsupported key: {e}"))?;
        let ck = CertifiedKey::new(certs, signing);
        ck.keys_match().map_err(|e| anyhow!("certificate and private key do not match: {e}"))?;
        self.current.store(Arc::new(Some(Arc::new(ck))));
        Ok(())
    }

    pub fn is_loaded(&self) -> bool { self.current.load().is_some() }

    pub fn server_config(self: &Arc<Self>) -> Result<Arc<ServerConfig>> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        Ok(Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()?
                .with_no_client_auth()
                .with_cert_resolver(Arc::clone(self) as Arc<dyn ResolvesServerCert>),
        ))
    }

    /// Build a TLS 1.3-only `ServerConfig` with custom ALPN (e.g. `vec![b"h3".to_vec()]` for QUIC / HTTP/3).
    pub fn server_config_tls13(self: &Arc<Self>, alpn_protocols: Vec<Vec<u8>>) -> Result<Arc<ServerConfig>> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut cfg = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_no_client_auth()
            .with_cert_resolver(Arc::clone(self) as Arc<dyn ResolvesServerCert>);
        cfg.alpn_protocols = alpn_protocols;
        Ok(Arc::new(cfg))
    }
}

impl ResolvesServerCert for DynamicCertResolver {
    fn resolve(&self, _ch: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.current.load().as_ref().clone()
    }
}

#[derive(Clone, Debug)]
pub struct CertInfo {
    pub days_left: i64,
    pub dns_names: Vec<String>,
    pub issuer: String,
}

impl CertInfo {
    pub fn covers_domains(&self, domains: &[String]) -> bool {
        domains.iter().all(|d| {
            let target = normalize_domain(d);
            self.dns_names.iter().any(|san| san == &target)
        })
    }

    pub fn matches_staging(&self, want_staging: bool) -> bool {
        let lower = self.issuer.to_ascii_lowercase();
        let is_stg = lower.contains("(staging)");
        let is_prod = lower.contains("let's encrypt") && !is_stg;
        if want_staging { !is_prod } else { !is_stg }
    }
}

fn normalize_domain(d: &str) -> String {
    d.trim().trim_end_matches('.').to_ascii_lowercase()
}

pub fn inspect_cert(cert_pem: &str) -> Result<CertInfo> {
    let first = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .next()
        .ok_or_else(|| anyhow!("empty cert chain"))??;
    let (_, cert) = x509_parser::parse_x509_certificate(first.as_ref()).map_err(|e| anyhow!("x509 parse: {e}"))?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64);
    let dns_names = cert
        .subject_alternative_name()
        .map_err(|e| anyhow!("x509 SAN parse: {e}"))?
        .map(|ext| {
            ext.value.general_names.iter().filter_map(|gn| match gn {
                x509_parser::extensions::GeneralName::DNSName(n) => Some(normalize_domain(n)),
                _ => None,
            }).collect()
        })
        .unwrap_or_default();
    Ok(CertInfo {
        days_left: (cert.validity().not_after.timestamp() - now) / 86_400,
        dns_names,
        issuer: cert.issuer().to_string(),
    })
}

pub fn cert_days_left(cert_pem: &str) -> Result<i64> { Ok(inspect_cert(cert_pem)?.days_left) }

/// Compute the RFC 8555 §8.4 DNS-01 TXT FQDN for an ACME identifier (strips leading `*.`).
pub fn dns01_challenge_fqdn(identifier: &str) -> String {
    format!("_acme-challenge.{}", normalize_domain(identifier.trim().trim_start_matches("*.")))
}

/// Separate staging and production ACME account files so switching `staging` never reuses wrong creds.
pub fn account_path_for_env(path: &Path, staging: bool) -> PathBuf {
    if !staging { return path.to_path_buf(); }
    let stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("acme-account");
    if stem.ends_with(".staging") { return path.to_path_buf(); }
    let name = match path.extension().and_then(|e| e.to_str()) {
        Some(ext) => format!("{stem}.staging.{ext}"),
        None => format!("{stem}.staging"),
    };
    path.with_file_name(name)
}

/// Verify serialized ACME `AccountCredentials` JSON belongs to `expected_dir`.
pub fn account_creds_match_dir(raw_json: &str, expected_dir: &str) -> bool {
    fn url_host(u: &str) -> Option<&str> { u.split("://").nth(1).and_then(|s| s.split('/').next()) }
    let Ok(v) = serde_json::from_str::<serde_json::Value>(raw_json) else { return false; };
    if let Some(dir) = v.get("directory").and_then(|d| d.as_str()) {
        return dir == expected_dir;
    }
    v.get("id").and_then(|d| d.as_str()).is_some_and(|id| url_host(expected_dir).is_some() && url_host(expected_dir) == url_host(id))
}

pub fn read_cert_days_left(path: &Path) -> Option<i64> {
    cert_days_left(&std::fs::read_to_string(path).ok()?).ok()
}

#[derive(Clone, Debug)]
pub struct IssuedCert {
    pub cert_pem: String,
    pub key_pem: String,
}

pub struct SolverContext {
    pub ddns_domains: Vec<String>,
    pub dns: Arc<DnsWorker>,
    pub net: Arc<NetworkWorker>,
    pub bus: EventBus,
}

pub trait AcmeBackend: Send + Sync {
    fn issue<'a>(&'a self, domains: &'a [String], challenge: &'a ChallengeMode, ctx: &'a SolverContext) -> BoxFuture<'a, Result<IssuedCert>>;
}

pub struct LiveAcmeBackend {
    cfg: AcmeConfig,
}

impl LiveAcmeBackend {
    pub fn new(cfg: AcmeConfig) -> Self { Self { cfg } }

    async fn account(&self) -> Result<Account> {
        let builder = Account::builder()?;
        let dir = if self.cfg.staging { LetsEncrypt::Staging.url() } else { LetsEncrypt::Production.url() };
        let path = account_path_for_env(&self.cfg.account_path, self.cfg.staging);
        if path.exists() {
            let raw = std::fs::read_to_string(&path)?;
            if account_creds_match_dir(&raw, dir) {
                return Ok(builder.from_credentials(serde_json::from_str::<AccountCredentials>(&raw)?).await?);
            }
            tracing::warn!(path = %path.display(), staging = self.cfg.staging, "ACME account credentials mismatch target directory; registering new account");
        }
        let mailto = self.cfg.email.as_ref().map(|e| format!("mailto:{e}"));
        let contact: Vec<&str> = mailto.iter().map(String::as_str).collect();
        let (acc, creds) = builder
            .create(&NewAccount { contact: &contact, terms_of_service_agreed: true, only_return_existing: false }, dir.into(), None)
            .await?;
        write_atomic(&path, &serde_json::to_vec_pretty(&creds)?, true)?;
        Ok(acc)
    }
}

impl AcmeBackend for LiveAcmeBackend {
    fn issue<'a>(&'a self, domains: &'a [String], challenge: &'a ChallengeMode, ctx: &'a SolverContext) -> BoxFuture<'a, Result<IssuedCert>> {
        Box::pin(async move {
            let ids: Vec<_> = domains.iter().map(|d| Identifier::Dns(normalize_domain(d))).collect();
            let mut order = self.account().await?.new_order(&NewOrder::new(&ids)).await?;
            match challenge {
                ChallengeMode::Dns01 => issue_dns01(&mut order, ctx).await,
                ChallengeMode::Http01Standalone { local_port } => issue_http01(&mut order, *local_port, ctx).await,
            }
        })
    }
}

/// Write all DNS-01 TXT records first, wait for propagation, run `on_ready`, and always clean up.
pub async fn run_dns01_batch<F: FnOnce() -> Fut, Fut: Future<Output = Result<IssuedCert>>>(
    dns: &DnsWorker,
    challenges: &[(String, String)],
    on_ready: F,
) -> Result<IssuedCert> {
    let mut written = Vec::with_capacity(challenges.len());
    let res = async {
        for (domain, val) in challenges {
            let fqdn = dns01_challenge_fqdn(domain);
            dns.add_txt(&fqdn, val).await?;
            written.push((fqdn, val.clone()));
        }
        for (fqdn, val) in &written {
            dns.wait_txt(fqdn, val).await?;
        }
        on_ready().await
    }.await;
    for (fqdn, val) in written {
        let _ = dns.remove_txt(&fqdn, &val).await;
    }
    res
}

async fn issue_dns01(order: &mut instant_acme::Order, ctx: &SolverContext) -> Result<IssuedCert> {
    let mut challenges = Vec::new();
    {
        let mut auths = order.authorizations();
        while let Some(auth) = auths.next().await {
            let mut auth = auth?;
            if auth.status == AuthorizationStatus::Valid { continue; }
            let ch = auth.challenge(ChallengeType::Dns01).ok_or_else(|| anyhow!("no dns-01 challenge"))?;
            challenges.push((ch.identifier().to_string(), ch.key_authorization().dns_value()));
        }
    }
    run_dns01_batch(&ctx.dns, &challenges, || async {
        {
            let mut auths = order.authorizations();
            while let Some(auth) = auths.next().await {
                let mut auth = auth?;
                if auth.status == AuthorizationStatus::Valid { continue; }
                auth.challenge(ChallengeType::Dns01).ok_or_else(|| anyhow!("no dns-01 challenge"))?.set_ready().await?;
            }
        }
        finalize(order).await
    }).await
}

async fn v6_covers_v4(v6: &TcpListener, port: u16) -> bool {
    let probe = async {
        let client = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await.ok()?;
        let cport = client.local_addr().ok()?.port();
        loop {
            let (_, peer) = v6.accept().await.ok()?;
            let loopback = match peer.ip() {
                IpAddr::V4(v4) => v4.is_loopback(),
                IpAddr::V6(v6) => v6.is_loopback() || v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback()),
            };
            if loopback && peer.port() == cport {
                drop(client);
                return Some(());
            }
        }
    };
    tokio::time::timeout(Duration::from_millis(80), probe).await.ok().flatten().is_some()
}

/// Bind HTTP-01 listener(s) strictly for the required address families (`local_port = 0` allocates
/// an OS ephemeral port). Rejects silent single-stack conflicts when both v4 and v6 are required.
pub async fn bind_http01_listeners(local_port: u16, need_v4: bool, need_v6: bool) -> Result<(u16, Vec<TcpListener>)> {
    ensure!(need_v4 || need_v6, "HTTP-01 listener requires at least IPv4 or IPv6");
    match (need_v4, need_v6) {
        (true, false) => {
            let v4 = TcpListener::bind(("0.0.0.0", local_port))
                .await
                .with_context(|| format!("failed to bind IPv4 HTTP-01 listener on 0.0.0.0:{local_port}"))?;
            let port = v4.local_addr()?.port();
            Ok((port, vec![v4]))
        }
        (false, true) => {
            let v6 = TcpListener::bind(("::", local_port))
                .await
                .with_context(|| format!("failed to bind IPv6 HTTP-01 listener on [::]:{local_port}"))?;
            let port = v6.local_addr()?.port();
            Ok((port, vec![v6]))
        }
        (true, true) => {
            let v6 = TcpListener::bind(("::", local_port))
                .await
                .with_context(|| format!("failed to bind IPv6 HTTP-01 listener on [::]:{local_port}"))?;
            let port = v6.local_addr()?.port();
            match TcpListener::bind(("0.0.0.0", port)).await {
                Ok(v4) => Ok((port, vec![v6, v4])),
                Err(e) if e.kind() == ErrorKind::AddrInUse && v6_covers_v4(&v6, port).await => Ok((port, vec![v6])),
                Err(e) => Err(e).with_context(|| format!("failed to bind IPv4 HTTP-01 listener on 0.0.0.0:{port}")),
            }
        }
        (false, false) => unreachable!(),
    }
}

/// Run an HTTP-01 standalone session: bind local listener(s) (supporting `local_port = 0` random
/// port with UPnP), safely borrow/restore router TCP 80, sync DDNS if configured, invoke `op`,
/// and always shut down the listener + release/restore router TCP 80.
pub async fn run_http01_standalone<F, Fut>(
    local_port: u16,
    ctx: &SolverContext,
    op: F,
) -> Result<IssuedCert>
where
    F: FnOnce(u16, Arc<RwLock<HashMap<String, String>>>) -> Fut,
    Fut: Future<Output = Result<IssuedCert>>,
{
    let r = ctx.net.check_now().await;
    let (v4, v6) = r.egress.ddns_targets().ok_or_else(|| anyhow!("HTTP-01 requires a verified public IP"))?;

    let upnp_on = ctx.net.upnp_enabled();
    let (bind_port, need_v4, need_v6, sync_v6) = match (v4.is_some(), v6.is_some()) {
        (true, false) => (local_port, true, false, false),
        (false, true) => {
            if upnp_on && local_port == 0 {
                (80, false, true, true)
            } else if upnp_on && local_port != 80 {
                bail!("IPv6-only HTTP-01 requires local_port=80 (IPv6 has no UPnP port forwarding; set upnp.enabled=false if behind a local reverse proxy)");
            } else {
                (local_port, false, true, true)
            }
        }
        (true, true) => {
            if upnp_on && local_port != 80 {
                ctx.bus.emit(
                    WorkerId::Acme,
                    EventLevel::Warn,
                    "cert",
                    format!(
                        "public IPv6 detected while HTTP-01 uses local_port={local_port} with UPnP; IPv6 cannot be UPnP-forwarded to non-80 ports (using IPv4 UPnP path)"
                    ),
                );
                (local_port, true, false, false)
            } else {
                (local_port, true, true, true)
            }
        }
        (false, false) => unreachable!(),
    };

    let (bound_port, listeners) = bind_http01_listeners(bind_port, need_v4, need_v6).await?;
    let tokens: Arc<RwLock<HashMap<String, String>>> = Arc::default();
    let stop = CancellationToken::new();
    let app = Router::new()
        .route("/.well-known/acme-challenge/{token}", get(|AxumPath(t): AxumPath<String>, State(m): State<Arc<RwLock<HashMap<String, String>>>>| async move {
            m.read().unwrap().get(&t).cloned().map_or((StatusCode::NOT_FOUND, String::new()), |v| (StatusCode::OK, v))
        }))
        .with_state(Arc::clone(&tokens));
    let srvs: Vec<_> = listeners.into_iter().map(|listener| {
        let (s, app) = (stop.clone(), app.clone());
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).with_graceful_shutdown(async move { s.cancelled().await }).await;
        })
    }).collect();

    let mut borrowed = None;
    let res = async {
        if v4.is_some() {
            borrowed = Some(ctx.net.borrow_port(80, bound_port, EPHEMERAL_PORT_LEASE_SECS).await?);
        }
        if ctx.dns.is_configured() {
            let ddns_v6 = sync_v6.then_some(v6).flatten();
            for domain in &ctx.ddns_domains {
                ctx.dns.update_ddns(domain, v4, ddns_v6, true).await?;
                if let Some(ip4) = v4 { ctx.dns.wait_ip(domain, IpAddr::V4(ip4)).await?; }
                if let Some(ip6) = ddns_v6 { ctx.dns.wait_ip(domain, IpAddr::V6(ip6)).await?; }
            }
        }
        op(bound_port, Arc::clone(&tokens)).await
    }.await;

    stop.cancel();
    for srv in srvs { let _ = srv.await; }
    if let Some(b) = borrowed {
        let _ = ctx.net.release_borrowed_port(b).await;
        ctx.bus.emit(WorkerId::Acme, EventLevel::Info, "cert", "ephemeral HTTP-01 port 80 released");
    }
    res
}

async fn issue_http01(order: &mut instant_acme::Order, local_port: u16, ctx: &SolverContext) -> Result<IssuedCert> {
    run_http01_standalone(local_port, ctx, |_, tokens| async move {
        let mut auths = order.authorizations();
        while let Some(auth) = auths.next().await {
            let mut auth = auth?;
            if auth.status == AuthorizationStatus::Valid { continue; }
            let mut ch = auth.challenge(ChallengeType::Http01).ok_or_else(|| anyhow!("no http-01 challenge"))?;
            tokens.write().unwrap().insert(ch.token.clone(), ch.key_authorization().as_str().to_string());
            ch.set_ready().await?;
        }
        finalize(order).await
    }).await
}

pub fn acme_retry_policy() -> RetryPolicy {
    RetryPolicy::new().initial_delay(Duration::from_secs(1)).backoff(1.25).timeout(Duration::from_secs(90))
}

async fn finalize(order: &mut instant_acme::Order) -> Result<IssuedCert> {
    let policy = acme_retry_policy();
    let status = order.poll_ready(&policy).await?;
    if status != OrderStatus::Ready {
        let mut details = Vec::new();
        let mut auths = order.authorizations();
        while let Some(Ok(mut auth)) = auths.next().await {
            if let Ok(state) = auth.refresh().await {
                let id = state.identifier().to_string();
                for ch in &state.challenges {
                    if let Some(err) = &ch.error {
                        details.push(format!("{id} ({:?}): {err}", ch.r#type));
                    }
                }
            }
        }
        if details.is_empty() { bail!("ACME order status {status:?}"); }
        bail!("ACME order status {status:?}: {}", details.join("; "));
    }
    let key_pem = order.finalize().await?;
    let cert_pem = order.poll_certificate(&policy).await?;
    Ok(IssuedCert { cert_pem, key_pem })
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CertEvent {
    pub version: u64,
    pub days_left: i64,
    pub renewed: bool,
}

/// Worker 3: ACME cert issuance, atomic persistence, ArcSwap hot-reload & renewal loop.
pub struct AcmeWorker {
    cfg: Config,
    backend: Arc<dyn AcmeBackend>,
    ctx: SolverContext,
    resolver: Arc<DynamicCertResolver>,
    cert_tx: watch::Sender<CertEvent>,
    state: Mutex<(u64, bool)>, // (version, needs_bg_renew)
}

impl AcmeWorker {
    pub fn new(cfg: Config, backend: Arc<dyn AcmeBackend>, dns: Arc<DnsWorker>, net: Arc<NetworkWorker>, bus: EventBus) -> Self {
        let ctx = SolverContext { ddns_domains: cfg.ddns_domains(), dns, net, bus };
        Self {
            cfg,
            backend,
            ctx,
            resolver: Arc::new(DynamicCertResolver::default()),
            cert_tx: watch::channel(CertEvent::default()).0,
            state: Mutex::new((0, false)),
        }
    }

    pub fn resolver(&self) -> Arc<DynamicCertResolver> { Arc::clone(&self.resolver) }
    pub fn subscribe_cert(&self) -> watch::Receiver<CertEvent> { self.cert_tx.subscribe() }
    pub fn cert_days_left(&self) -> Option<i64> {
        let ev = self.cert_tx.borrow();
        (ev.version > 0).then_some(ev.days_left)
    }

    fn load_valid_disk_cert(&self, min_days: i64) -> Option<CertInfo> {
        let cert_pem = std::fs::read_to_string(&self.cfg.acme.cert_path).ok()?;
        let key_pem = std::fs::read_to_string(&self.cfg.acme.key_path).ok()?;
        let info = inspect_cert(&cert_pem).ok()?;
        if info.days_left <= min_days || !info.covers_domains(&self.cfg.domains) || !info.matches_staging(self.cfg.acme.staging) {
            return None;
        }
        if let Err(e) = self.resolver.load_pem(&cert_pem, &key_pem) {
            tracing::warn!(error = %e, "existing cert/key failed TLS validation; will re-issue");
            return None;
        }
        Some(info)
    }

    pub async fn ensure_cert(&self, force: bool) -> Result<CertEvent> {
        let mut st = self.state.lock().await;
        if !force && let Some(info) = self.load_valid_disk_cert(0) {
            st.0 += 1;
            st.1 = info.days_left <= self.cfg.acme.renew_before_days as i64;
            let ev = CertEvent { version: st.0, days_left: info.days_left, renewed: false };
            let _ = self.cert_tx.send(ev.clone());
            self.ctx.bus.set_cert_days_left(Some(info.days_left));
            self.ctx.bus.update_task(WorkerId::Acme, TaskStatus::Ready, format!("loaded cert ({}d left)", info.days_left), None, None);
            return Ok(ev);
        }
        self.issue_locked(&mut st, force).await
    }

    /// Explicit or scheduled renewal: re-issues if `force` is true or disk cert is missing/invalid/expiring.
    pub async fn renew(&self, force: bool) -> Result<CertEvent> {
        let mut st = self.state.lock().await;
        if !force && let Some(info) = self.load_valid_disk_cert(self.cfg.acme.renew_before_days as i64) {
            st.1 = false;
            let ev = CertEvent { version: st.0, days_left: info.days_left, renewed: false };
            self.ctx.bus.set_cert_days_left(Some(info.days_left));
            self.ctx.bus.update_task(WorkerId::Acme, TaskStatus::Ready, format!("cert still fresh ({}d left)", info.days_left), None, None);
            return Ok(ev);
        }
        self.issue_locked(&mut st, true).await
    }

    async fn issue_locked(&self, st: &mut (u64, bool), renewed: bool) -> Result<CertEvent> {
        self.ctx.bus.update_task(WorkerId::Acme, TaskStatus::Running, format!("issuing via {:?}", self.cfg.challenge), None, None);
        let issued = self.backend
            .issue(&self.cfg.domains, &self.cfg.challenge, &self.ctx)
            .await
            .inspect_err(|e| self.ctx.bus.update_task(WorkerId::Acme, TaskStatus::Error, "cert issue failed", None, Some(e.to_string())))?;
        let days = cert_days_left(&issued.cert_pem)?;
        write_atomic(&self.cfg.acme.key_path, issued.key_pem.as_bytes(), true)?;
        write_atomic(&self.cfg.acme.cert_path, issued.cert_pem.as_bytes(), false)?;
        self.resolver.load_pem(&issued.cert_pem, &issued.key_pem)?;
        st.0 += 1;
        st.1 = false;
        let ev = CertEvent { version: st.0, days_left: days, renewed };
        let _ = self.cert_tx.send(ev.clone());
        self.ctx.bus.set_cert_days_left(Some(days));
        let next = Some(now_ms() + (self.cfg.timing.acme_check_secs as i64) * 1000);
        self.ctx.bus.update_task(WorkerId::Acme, TaskStatus::Ready, format!("cert active ({days}d left)"), next, None);
        Ok(ev)
    }

    pub async fn run_loop(self: Arc<Self>, cancel: CancellationToken) {
        let iv = Duration::from_secs(self.cfg.timing.acme_check_secs.max(1));
        let delay = if self.state.lock().await.1 { Duration::from_secs(10) } else { iv.min(Duration::from_secs(300)) };
        let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + delay, iv);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = tick.tick() => {
                    if let Err(e) = self.renew(false).await {
                        let next = Some(now_ms() + (iv.as_secs() as i64) * 1000);
                        self.ctx.bus.update_task(WorkerId::Acme, TaskStatus::Degraded, "renewal failed", next, Some(e.to_string()));
                    }
                }
            }
        }
        self.ctx.bus.update_task(WorkerId::Acme, TaskStatus::Idle, "stopped", None, None);
    }
}
