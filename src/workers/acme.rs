use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail, ensure};
use arc_swap::ArcSwapOption;
use axum::Router;
use axum::extract::{Path as AxumPath, State};
use axum::http::StatusCode;
use axum::routing::get;
use instant_acme::{
    Account, AuthorizationStatus, ChallengeType, Identifier, LetsEncrypt, NewAccount, NewOrder,
    OrderStatus, RetryPolicy,
};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::sync::Mutex;
use tokio_util::sync::CancellationToken;

use crate::config::{
    AcmeConfig, ChallengeMode, Config, normalize_domain, strip_wildcard, write_atomic,
};
use crate::events::{EventBus, EventLevel, WorkerId, WorkerReporter};
use crate::workers::BoxFuture;
use crate::workers::dns::DnsWorker;
use crate::workers::network::{EPHEMERAL_PORT_LEASE_SECS, NetworkWorker};

#[derive(Debug, Default)]
pub struct DynamicCertResolver {
    current: ArcSwapOption<CertifiedKey>,
}

impl DynamicCertResolver {
    fn parse_cert_and_key(cert_pem: &str, key_pem: &str) -> Result<(CertInfo, Arc<CertifiedKey>)> {
        let certs: Vec<CertificateDer<'static>> =
            CertificateDer::pem_slice_iter(cert_pem.as_bytes())
                .collect::<std::result::Result<_, _>>()
                .context("parse cert PEM")?;
        let leaf = certs.first().context("empty cert PEM")?;
        let info = inspect_der(leaf.as_ref())?;
        let key =
            PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).context("parse private key PEM")?;
        let signing =
            rustls::crypto::aws_lc_rs::sign::any_supported_type(&key).context("unsupported key")?;
        let ck = CertifiedKey::new(certs, signing);
        ck.keys_match()
            .context("certificate and private key do not match")?;
        Ok((info, Arc::new(ck)))
    }

    pub fn load_pem(&self, cert_pem: &str, key_pem: &str) -> Result<()> {
        let (_, ck) = Self::parse_cert_and_key(cert_pem, key_pem)?;
        self.current.store(Some(ck));
        Ok(())
    }

    fn build_server_config(
        self: &Arc<Self>,
        tls13_only: bool,
        alpn_protocols: Vec<Vec<u8>>,
    ) -> Result<Arc<ServerConfig>> {
        let b = ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ));
        let b = if tls13_only {
            b.with_protocol_versions(&[&rustls::version::TLS13])?
        } else {
            b.with_safe_default_protocol_versions()?
        };
        let mut cfg = b
            .with_no_client_auth()
            .with_cert_resolver(Arc::clone(self) as Arc<dyn ResolvesServerCert>);
        cfg.alpn_protocols = alpn_protocols;
        Ok(Arc::new(cfg))
    }

    pub fn server_config(self: &Arc<Self>) -> Result<Arc<ServerConfig>> {
        self.build_server_config(false, Vec::new())
    }

    /// Build a TLS 1.3-only `ServerConfig` with custom ALPN (e.g. `vec![b"h3".to_vec()]` for QUIC / HTTP/3).
    pub fn server_config_tls13(
        self: &Arc<Self>,
        alpn_protocols: Vec<Vec<u8>>,
    ) -> Result<Arc<ServerConfig>> {
        self.build_server_config(true, alpn_protocols)
    }
}

impl ResolvesServerCert for DynamicCertResolver {
    fn resolve(&self, _ch: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.current.load_full()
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
        domains
            .iter()
            .all(|d| self.dns_names.contains(&normalize_domain(d)))
    }

    pub fn matches_staging(&self, want_staging: bool) -> bool {
        let lower = self.issuer.to_ascii_lowercase();
        let is_stg = lower.contains("(staging)");
        let is_prod = lower.contains("let's encrypt") && !is_stg;
        if want_staging { !is_prod } else { !is_stg }
    }
}

fn inspect_der(der: &[u8]) -> Result<CertInfo> {
    let (_, cert) = x509_parser::parse_x509_certificate(der).context("x509 parse")?;
    let now = UNIX_EPOCH.elapsed().map_or(0, |d| d.as_secs() as i64);
    let dns_names = cert
        .subject_alternative_name()
        .context("x509 SAN parse")?
        .map(|ext| {
            ext.value
                .general_names
                .iter()
                .filter_map(|gn| match gn {
                    x509_parser::extensions::GeneralName::DNSName(n) => Some(normalize_domain(n)),
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(CertInfo {
        days_left: (cert.validity().not_after.timestamp() - now) / 86_400,
        dns_names,
        issuer: cert.issuer().to_string(),
    })
}

pub fn inspect_cert(cert_pem: &str) -> Result<CertInfo> {
    let first = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .next()
        .context("empty cert chain")?
        .context("parse cert PEM")?;
    inspect_der(first.as_ref())
}

pub fn read_cert_days_left(path: &Path) -> Option<i64> {
    inspect_cert(&std::fs::read_to_string(path).ok()?)
        .ok()
        .map(|i| i.days_left)
}

pub fn dns01_challenge_fqdn(identifier: &str) -> String {
    format!("_acme-challenge.{}", strip_wildcard(identifier))
}

pub fn account_path_for_env(path: &Path, staging: bool) -> PathBuf {
    if !staging {
        return path.to_path_buf();
    }
    let stem = path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("acme-account");
    if stem.ends_with(".staging") {
        return path.to_path_buf();
    }
    let name = match path.extension().and_then(|e| e.to_str()) {
        Some(ext) => format!("{stem}.staging.{ext}"),
        None => format!("{stem}.staging"),
    };
    path.with_file_name(name)
}

#[derive(Clone, Debug)]
pub struct IssuedCert {
    pub cert_pem: String,
    pub key_pem: String,
}

fn read_optional(path: &Path) -> std::io::Result<Option<Vec<u8>>> {
    match std::fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

impl IssuedCert {
    fn persist(&self, cfg: &AcmeConfig) -> Result<()> {
        let key = &cfg.key_path;
        let previous =
            read_optional(key).with_context(|| format!("read previous key {}", key.display()))?;
        write_atomic(key, self.key_pem.as_bytes(), true)?;
        if let Err(e) = write_atomic(&cfg.cert_path, self.cert_pem.as_bytes(), false) {
            match previous {
                Some(bytes) => write_atomic(key, &bytes, true),
                None => std::fs::remove_file(key).map_err(Into::into),
            }
            .with_context(|| {
                format!("certificate write failed ({e:#}), key rollback also failed")
            })?;
            return Err(e);
        }
        Ok(())
    }
}

pub struct ChallengeContext {
    pub ddns_domains: Vec<String>,
    pub dns: Arc<DnsWorker>,
    pub net: Arc<NetworkWorker>,
    pub bus: EventBus,
    pub cancel: CancellationToken,
}

pub trait AcmeClient: Send + Sync {
    fn issue<'a>(
        &'a self,
        domains: &'a [String],
        challenge: &'a ChallengeMode,
        ctx: &'a ChallengeContext,
    ) -> BoxFuture<'a, Result<IssuedCert>>;
}

pub struct LetsEncryptClient {
    cfg: AcmeConfig,
}

impl LetsEncryptClient {
    pub fn new(cfg: AcmeConfig) -> Self {
        Self { cfg }
    }

    async fn account(&self) -> Result<Account> {
        let builder = Account::builder().context("initialize ACME client")?;
        let dir = if self.cfg.staging {
            LetsEncrypt::Staging.url()
        } else {
            LetsEncrypt::Production.url()
        };
        let path = account_path_for_env(&self.cfg.account_path, self.cfg.staging);
        if let Some(raw) =
            read_optional(&path).with_context(|| format!("read ACME account {}", path.display()))?
        {
            let creds: serde_json::Value = serde_json::from_slice(&raw)
                .with_context(|| format!("parse ACME account {}", path.display()))?;
            let origin = dir.trim_end_matches("/directory");
            ensure!(
                creds["directory"].as_str().map_or_else(
                    || creds["id"]
                        .as_str()
                        .is_some_and(|id| id.starts_with(&format!("{origin}/"))),
                    |saved| saved == dir,
                ),
                "ACME account {} does not match {dir}",
                path.display()
            );
            let creds = serde_json::from_value(creds).context("decode ACME account credentials")?;
            return builder
                .from_credentials(creds)
                .await
                .context("restore ACME account");
        }
        let mailto = self.cfg.email.as_ref().map(|e| format!("mailto:{e}"));
        let (acc, creds) = builder
            .create(
                &NewAccount {
                    contact: mailto.as_deref().as_slice(),
                    terms_of_service_agreed: true,
                    only_return_existing: false,
                },
                dir.into(),
                None,
            )
            .await
            .context("create ACME account")?;
        let bytes = serde_json::to_vec_pretty(&creds).context("serialize ACME account")?;
        write_atomic(&path, &bytes, true)?;
        Ok(acc)
    }
}

impl AcmeClient for LetsEncryptClient {
    fn issue<'a>(
        &'a self,
        domains: &'a [String],
        challenge: &'a ChallengeMode,
        ctx: &'a ChallengeContext,
    ) -> BoxFuture<'a, Result<IssuedCert>> {
        Box::pin(async move {
            let ids: Vec<_> = domains
                .iter()
                .map(|d| Identifier::Dns(normalize_domain(d)))
                .collect();
            let mut order = self
                .account()
                .await?
                .new_order(&NewOrder::new(&ids))
                .await
                .context("create ACME order")?;
            match challenge {
                ChallengeMode::Dns01 => issue_dns01(&mut order, ctx).await,
                ChallengeMode::Http01Standalone { local_port } => {
                    issue_http01(&mut order, *local_port, ctx).await
                }
            }
        })
    }
}

struct TxtCleanupGuard {
    dns: Arc<DnsWorker>,
    written: Vec<(String, String)>,
}

impl TxtCleanupGuard {
    async fn cleanup(mut self) {
        self.written.reverse();
        while let Some((fqdn, val)) = self.written.last() {
            if let Err(e) = self.dns.remove_txt(fqdn, val).await {
                tracing::warn!(%fqdn, error = %format_args!("{e:#}"), "TXT cleanup failed");
            }
            self.written.pop();
        }
    }
}

impl Drop for TxtCleanupGuard {
    fn drop(&mut self) {
        if !self.written.is_empty()
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            let (dns, written) = (Arc::clone(&self.dns), std::mem::take(&mut self.written));
            handle.spawn(self.dns.tracker.track_future(async move {
                for (fqdn, val) in written {
                    let _ = dns.remove_txt(&fqdn, &val).await;
                }
            }));
        }
    }
}

/// Write all DNS-01 TXT records first, wait for propagation, run `on_ready`, and always clean up.
pub async fn run_dns01_batch(
    dns: &Arc<DnsWorker>,
    challenges: &[(String, String)],
    cancel: &CancellationToken,
    on_ready: impl AsyncFnOnce() -> Result<IssuedCert>,
) -> Result<IssuedCert> {
    let mut guard = TxtCleanupGuard {
        dns: Arc::clone(dns),
        written: Vec::with_capacity(challenges.len()),
    };
    let res = {
        let work = async {
            for (domain, val) in challenges {
                let fqdn = dns01_challenge_fqdn(domain);
                guard.written.push((fqdn.clone(), val.clone()));
                dns.add_txt(&fqdn, val).await?;
            }
            for (fqdn, val) in &guard.written {
                dns.wait_txt(fqdn, val).await?;
            }
            on_ready().await
        };
        tokio::select! { biased; _ = cancel.cancelled() => Err(anyhow!("DNS-01 challenge cancelled")), r = work => r }
    };
    guard.cleanup().await;
    res
}

async fn for_each_pending_challenge(
    order: &mut instant_acme::Order,
    ty: ChallengeType,
    ready: bool,
    mut f: impl FnMut(&mut instant_acme::ChallengeHandle<'_>),
) -> Result<()> {
    let mut auths = order.authorizations();
    while let Some(auth) = auths.next().await {
        let mut auth = auth?;
        if auth.status == AuthorizationStatus::Valid {
            continue;
        }
        let mut ch = auth
            .challenge(ty.clone())
            .with_context(|| format!("no {ty:?} challenge"))?;
        f(&mut ch);
        if ready {
            ch.set_ready()
                .await
                .with_context(|| format!("mark {ty:?} challenge ready"))?;
        }
    }
    Ok(())
}

async fn issue_dns01(
    order: &mut instant_acme::Order,
    ctx: &ChallengeContext,
) -> Result<IssuedCert> {
    let mut challenges = Vec::new();
    for_each_pending_challenge(order, ChallengeType::Dns01, false, |ch| {
        challenges.push((
            ch.identifier().to_string(),
            ch.key_authorization().dns_value(),
        ));
    })
    .await?;
    run_dns01_batch(&ctx.dns, &challenges, &ctx.cancel, async || {
        for_each_pending_challenge(order, ChallengeType::Dns01, true, |_| {}).await?;
        finalize(order).await
    })
    .await
}

pub async fn bind_http01_listeners(
    local_port: u16,
    need_v4: bool,
    need_v6: bool,
) -> Result<(u16, Vec<TcpListener>)> {
    ensure!(
        need_v4 || need_v6,
        "HTTP-01 listener requires at least IPv4 or IPv6"
    );
    if !need_v4 {
        let v6 = TcpListener::bind(("::", local_port))
            .await
            .with_context(|| format!("bind [::]:{local_port}"))?;
        return Ok((v6.local_addr()?.port(), vec![v6]));
    }
    let v4 = TcpListener::bind(("0.0.0.0", local_port))
        .await
        .with_context(|| format!("bind 0.0.0.0:{local_port}"))?;
    let port = v4.local_addr()?.port();
    if !need_v6 {
        return Ok((port, vec![v4]));
    }
    match TcpListener::bind(("::", port)).await {
        Ok(v6) => Ok((port, vec![v4, v6])),
        Err(e) if e.kind() == ErrorKind::AddrInUse => {
            drop(v4);
            let v6 = TcpListener::bind(("::", port))
                .await
                .with_context(|| format!("bind [::]:{port}"))?;
            Ok((port, vec![v6]))
        }
        Err(e) => Err(e).with_context(|| format!("bind [::]:{port}")),
    }
}

pub async fn run_http01_standalone(
    local_port: u16,
    ctx: &ChallengeContext,
    op: impl AsyncFnOnce(u16, Arc<RwLock<HashMap<String, String>>>) -> Result<IssuedCert>,
) -> Result<IssuedCert> {
    let r = ctx.net.check_now().await;
    let (v4, v6) = r
        .egress
        .ddns_targets()
        .context("HTTP-01 requires a verified public IP")?;
    let (bind_port, need_v4, need_v6, sync_v6) =
        match (v4.is_some(), v6.is_some(), ctx.net.upnp_enabled()) {
            (true, false, _) => (local_port, true, false, false),
            (false, true, true) if local_port == 0 => (80, false, true, true),
            (false, true, true) if local_port != 80 => {
                bail!("IPv6-only HTTP-01 requires local_port=80 (IPv6 has no UPnP port forwarding)")
            }
            (false, true, _) => (local_port, false, true, true),
            (true, true, true) if local_port != 80 => {
                ctx.bus.emit(
                WorkerId::Acme,
                EventLevel::Warn,
                "cert",
                format!(
                    "IPv6 detected with UPnP HTTP-01 local_port={local_port}; using IPv4 UPnP path"
                ),
            );
                (local_port, true, false, false)
            }
            (true, true, _) => (local_port, true, true, true),
            (false, false, _) => unreachable!(),
        };

    let (bound_port, listeners) = bind_http01_listeners(bind_port, need_v4, need_v6).await?;
    let tokens: Arc<RwLock<HashMap<String, String>>> = Arc::default();
    let stop = CancellationToken::new();
    let _stop_guard = stop.clone().drop_guard();
    let app = Router::new()
        .route(
            "/.well-known/acme-challenge/{token}",
            get(
                |AxumPath(t): AxumPath<String>,
                 State(m): State<Arc<RwLock<HashMap<String, String>>>>| async move {
                    m.read()
                        .unwrap()
                        .get(&t)
                        .cloned()
                        .map_or((StatusCode::NOT_FOUND, String::new()), |v| {
                            (StatusCode::OK, v)
                        })
                },
            ),
        )
        .with_state(Arc::clone(&tokens));
    let srvs: Vec<_> = listeners
        .into_iter()
        .map(|l| {
            let (s, app) = (stop.clone(), app.clone());
            tokio::spawn(async move {
                let _ = axum::serve(l, app)
                    .with_graceful_shutdown(async move { s.cancelled().await })
                    .await;
            })
        })
        .collect();

    let mut borrowed = None;
    let res = {
        let work = async {
            if v4.is_some() {
                borrowed = ctx
                    .net
                    .borrow_tcp(80, bound_port, EPHEMERAL_PORT_LEASE_SECS)
                    .await?;
            }
            if ctx.dns.is_configured() {
                let ddns_v6 = v6.filter(|_| sync_v6);
                ctx.dns
                    .sync_domains(&ctx.ddns_domains, v4, ddns_v6, true)
                    .await?;
                for domain in &ctx.ddns_domains {
                    if let Some(ip4) = v4 {
                        ctx.dns.wait_ip(domain, IpAddr::V4(ip4)).await?;
                    }
                    if let Some(ip6) = ddns_v6 {
                        ctx.dns.wait_ip(domain, IpAddr::V6(ip6)).await?;
                    }
                }
            }
            op(bound_port, Arc::clone(&tokens)).await
        };
        tokio::select! { biased; _ = ctx.cancel.cancelled() => Err(anyhow!("HTTP-01 challenge cancelled")), r = work => r }
    };

    stop.cancel();
    for srv in srvs {
        let _ = srv.await;
    }
    if let Some(b) = borrowed {
        b.release().await;
    }
    res
}

async fn issue_http01(
    order: &mut instant_acme::Order,
    local_port: u16,
    ctx: &ChallengeContext,
) -> Result<IssuedCert> {
    run_http01_standalone(local_port, ctx, async |_, tokens| {
        for_each_pending_challenge(order, ChallengeType::Http01, true, |ch| {
            tokens.write().unwrap().insert(
                ch.token.clone(),
                ch.key_authorization().as_str().to_string(),
            );
        })
        .await?;
        finalize(order).await
    })
    .await
}

async fn finalize(order: &mut instant_acme::Order) -> Result<IssuedCert> {
    let policy = RetryPolicy::new()
        .initial_delay(Duration::from_secs(1))
        .backoff(1.25)
        .timeout(Duration::from_secs(90));
    let status = order
        .poll_ready(&policy)
        .await
        .context("wait for ACME order readiness")?;
    if status != OrderStatus::Ready {
        let mut details = Vec::new();
        let mut auths = order.authorizations();
        while let Some(Ok(mut auth)) = auths.next().await {
            if let Ok(state) = auth.refresh().await {
                let id = state.identifier().to_string();
                details.extend(state.challenges.iter().filter_map(|c| {
                    c.error
                        .as_ref()
                        .map(|e| format!("{id} ({:?}): {e}", c.r#type))
                }));
            }
        }
        if details.is_empty() {
            bail!("ACME order status {status:?}");
        }
        bail!("ACME order status {status:?}: {}", details.join("; "));
    }
    let key_pem = order.finalize().await.context("finalize ACME order")?;
    let cert_pem = order
        .poll_certificate(&policy)
        .await
        .context("retrieve ACME certificate")?;
    Ok(IssuedCert { cert_pem, key_pem })
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CertRenewalResult {
    pub days_left: i64,
    pub renewed: bool,
}

/// Worker 3: ACME cert issuance, atomic persistence, ArcSwap hot-reload & renewal loop.
pub struct AcmeWorker {
    cfg: Config,
    backend: Arc<dyn AcmeClient>,
    ctx: ChallengeContext,
    reporter: WorkerReporter,
    resolver: Arc<DynamicCertResolver>,
    needs_bg_renew: Mutex<bool>,
    reload_pending: AtomicBool,
}

impl AcmeWorker {
    pub fn new(
        cfg: Config,
        backend: Arc<dyn AcmeClient>,
        dns: Arc<DnsWorker>,
        net: Arc<NetworkWorker>,
        bus: EventBus,
        cancel: CancellationToken,
    ) -> Self {
        let ctx = ChallengeContext {
            ddns_domains: cfg.ddns_domains(),
            dns,
            net,
            bus,
            cancel,
        };
        Self {
            cfg,
            backend,
            reporter: ctx.bus.reporter(WorkerId::Acme),
            ctx,
            resolver: Arc::new(DynamicCertResolver::default()),
            needs_bg_renew: Mutex::new(false),
            reload_pending: AtomicBool::new(false),
        }
    }

    pub fn resolver(&self) -> Arc<DynamicCertResolver> {
        Arc::clone(&self.resolver)
    }

    fn load_valid_disk_cert(&self, min_days: i64) -> Option<CertInfo> {
        let cert_pem = std::fs::read_to_string(&self.cfg.acme.cert_path).ok()?;
        let key_pem = std::fs::read_to_string(&self.cfg.acme.key_path).ok()?;
        let (info, ck) = match DynamicCertResolver::parse_cert_and_key(&cert_pem, &key_pem) {
            Ok(pair) => pair,
            Err(e) => {
                tracing::warn!(error = %format_args!("{e:#}"), "existing cert/key failed TLS validation; will re-issue");
                return None;
            }
        };
        if info.days_left <= min_days
            || !info.covers_domains(&self.cfg.domains)
            || !info.matches_staging(self.cfg.acme.staging)
        {
            return None;
        }
        self.resolver.current.store(Some(ck));
        Some(info)
    }

    pub async fn ensure_cert(&self, force: bool) -> Result<CertRenewalResult> {
        self.load_or_issue(0, force, "loaded cert").await
    }
    pub async fn renew(&self, force: bool) -> Result<CertRenewalResult> {
        self.load_or_issue(
            i64::from(self.cfg.acme.renew_before_days),
            force,
            "cert still fresh",
        )
        .await
    }

    async fn load_or_issue(
        &self,
        min_days: i64,
        force: bool,
        label: &str,
    ) -> Result<CertRenewalResult> {
        let mut needs_bg = self.needs_bg_renew.lock().await;
        let (info, renewed, label) =
            if !force && let Some(info) = self.load_valid_disk_cert(min_days) {
                (info, false, label)
            } else {
                let info = self
                    .issue_cert()
                    .await
                    .inspect_err(|e| self.reporter.error("cert issue failed", e))?;
                (info, true, "cert active")
            };
        let days_left = info.days_left;
        *needs_bg = !renewed && days_left <= i64::from(self.cfg.acme.renew_before_days);
        self.ctx.bus.set_cert_days_left(Some(days_left));
        self.reporter.ready(format!("{label} ({days_left}d left)"));
        Ok(CertRenewalResult { days_left, renewed })
    }

    async fn issue_cert(&self) -> Result<CertInfo> {
        self.reporter
            .running(format!("issuing via {:?}", self.cfg.challenge));
        let issued = self
            .ctx
            .cancel
            .run_until_cancelled(self.backend.issue(
                &self.cfg.domains,
                &self.cfg.challenge,
                &self.ctx,
            ))
            .await
            .context("ACME issuance cancelled")??;
        let (info, ck) =
            DynamicCertResolver::parse_cert_and_key(&issued.cert_pem, &issued.key_pem)?;
        ensure!(
            info.days_left > 0
                && info.covers_domains(&self.cfg.domains)
                && info.matches_staging(self.cfg.acme.staging),
            "issued certificate does not match expected validity, domains or environment"
        );
        issued.persist(&self.cfg.acme)?;
        self.resolver.current.store(Some(ck));
        Ok(info)
    }

    pub async fn run_reload_hook(&self) -> Result<()> {
        let Some(cmd) = &self.cfg.reload_hook else {
            return Ok(());
        };
        self.reload_pending.store(true, Ordering::Relaxed);
        self.reporter
            .emit(EventLevel::Info, "reload", "running reload_hook");
        let mut child = Command::new("sh");
        child
            .args(["-c", cmd])
            .env("CERTPILOT_CERT_PATH", &self.cfg.acme.cert_path)
            .env("CERTPILOT_KEY_PATH", &self.cfg.acme.key_path)
            .kill_on_drop(true);
        let timeout = self.cfg.timing.hook_timeout();
        let st = tokio::time::timeout(timeout, child.status())
            .await
            .with_context(|| format!("reload_hook timed out after {timeout:?}"))?
            .context("run reload_hook")?;
        ensure!(st.success(), "reload_hook failed ({st})");
        self.reload_pending.store(false, Ordering::Relaxed);
        Ok(())
    }

    pub async fn run_loop(self: Arc<Self>, cancel: CancellationToken) {
        let iv = Duration::from_secs(self.cfg.timing.acme_check_secs.max(1));
        let delay = if *self.needs_bg_renew.lock().await {
            Duration::from_secs(10)
        } else {
            iv
        };
        let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + delay, iv);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = tick.tick() => match self.renew(false).await {
                    Ok(ev) if ev.renewed || self.reload_pending.load(Ordering::Relaxed) => if let Err(e) = self.run_reload_hook().await {
                        self.reporter.degraded("reload_hook failed", e);
                    },
                    Ok(_) => {}
                    Err(e) => self.reporter.degraded("renewal failed", e),
                }
            }
        }
        self.reporter.idle("stopped");
    }
}
