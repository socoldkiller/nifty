use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail, ensure};
use backon::{ConstantBuilder, ExponentialBuilder, Retryable};
use base64::Engine;
use dns_update::providers::route53::Route53Config;
use dns_update::{DnsRecord, DnsRecordType, DnsUpdater, Error as DnsError, TsigAlgorithm};
use hickory_resolver::TokioResolver;
use hickory_resolver::config::{
    LookupIpStrategy, NameServerConfig, ResolveHosts, ResolverConfig, ResolverOpts,
    ServerOrderingStrategy,
};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::rr::RData;
use serde::Serialize;
use tokio::sync::{Mutex, watch};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::config::{
    DnsProviderConfig, DnsProviderId, TimingConfig, match_provider_by_ns_hosts, strip_wildcard,
    validate_domain,
};
use crate::events::{EventBus, EventLevel, WorkerId, WorkerReporter};
use crate::workers::BoxFuture;
use crate::workers::network::IpChangeEvent;

const LIVE_PROPAGATION_SETTLE: Duration = Duration::from_secs(2);
const DNS_WRITE_TIMEOUT: Duration = Duration::from_secs(30);
static PUBLIC_RESOLVER: LazyLock<TokioResolver> = LazyLock::new(public_resolver);

pub trait DnsClient: Send + Sync {
    fn set_rrset(
        &self,
        name: String,
        ty: DnsRecordType,
        ttl: u32,
        records: Vec<DnsRecord>,
        origin: String,
    ) -> BoxFuture<'_, Result<()>>;
    fn add_to_rrset(
        &self,
        name: String,
        ty: DnsRecordType,
        ttl: u32,
        records: Vec<DnsRecord>,
        origin: String,
    ) -> BoxFuture<'_, Result<()>>;
    fn remove_from_rrset(
        &self,
        name: String,
        ty: DnsRecordType,
        records: Vec<DnsRecord>,
        origin: String,
    ) -> BoxFuture<'_, Result<()>>;
    fn lookup_txt(&self, fqdn: String) -> BoxFuture<'_, Result<Vec<String>>>;
    fn lookup_ips(&self, fqdn: String) -> BoxFuture<'_, Result<Vec<IpAddr>>>;
    fn min_ttl(&self) -> u32 {
        60
    }
}

pub struct DnsProviderClient {
    updater: DnsUpdater,
    min_ttl: u32,
    last_write: Mutex<Option<Instant>>,
}

impl DnsProviderClient {
    pub fn from_config(cfg: &DnsProviderConfig) -> Result<Self> {
        Ok(Self {
            updater: build_dns_updater(cfg)?,
            min_ttl: cfg.min_ttl(),
            last_write: Mutex::new(None),
        })
    }

    async fn wait_settle(&self) {
        if let Some(d) = self
            .last_write
            .lock()
            .await
            .and_then(|t| LIVE_PROPAGATION_SETTLE.checked_sub(t.elapsed()))
        {
            tokio::time::sleep(d).await;
        }
    }
}

pub fn public_resolver_config() -> ResolverConfig {
    let servers = [
        Ipv4Addr::new(223, 5, 5, 5),
        Ipv4Addr::new(119, 29, 29, 29),
        Ipv4Addr::new(1, 1, 1, 1),
        Ipv4Addr::new(8, 8, 8, 8),
    ]
    .into_iter()
    .map(|ip| NameServerConfig::udp_and_tcp(IpAddr::V4(ip)))
    .collect();
    ResolverConfig::from_name_servers(servers)
}

pub fn public_resolver_opts() -> ResolverOpts {
    let mut opts = ResolverOpts::default();
    opts.cache_size = 0;
    opts.ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
    opts.use_hosts_file = ResolveHosts::Never;
    opts.try_tcp_on_error = true;
    opts.num_concurrent_reqs = 1;
    opts.server_ordering_strategy = ServerOrderingStrategy::RoundRobin;
    opts
}

pub fn public_resolver() -> TokioResolver {
    TokioResolver::builder_with_config(public_resolver_config(), TokioRuntimeProvider::default())
        .with_options(public_resolver_opts())
        .build()
        .expect("static public DNS resolver config")
}

fn ensure_fqdn(name: &str) -> String {
    format!("{}.", name.trim().trim_end_matches('.'))
}

pub(crate) fn parse_rfc2136_tsig<'a>(
    server: &'a str,
    key_name: &'a str,
    key_secret: &str,
    algorithm: &str,
) -> Result<(&'a str, &'a str, Vec<u8>, TsigAlgorithm)> {
    let (srv, name) = (server.trim(), key_name.trim());
    ensure!(
        !srv.is_empty() && !name.is_empty() && !key_secret.trim().is_empty(),
        "RFC 2136 server/key_name/key_secret must not be empty"
    );
    dns_update::providers::rfc2136::DnsAddress::try_from(srv).map_err(|_| {
        anyhow!("RFC 2136 server must be an IP[:port] (optional udp:// or tcp://), got {srv:?}")
    })?;
    let key_bytes = base64::engine::general_purpose::STANDARD
        .decode(key_secret.trim())
        .context("RFC 2136 key_secret must be valid Base64")?;
    let alg = match algorithm.trim().to_ascii_lowercase().as_str() {
        "" | "hmac-sha256" => TsigAlgorithm::HmacSha256,
        "hmac-sha512" => TsigAlgorithm::HmacSha512,
        "hmac-sha384" => TsigAlgorithm::HmacSha384,
        "hmac-sha1" => TsigAlgorithm::HmacSha1,
        other => bail!("unsupported RFC 2136 TSIG algorithm: {other:?}"),
    };
    Ok((srv, name, key_bytes, alg))
}

pub fn build_dns_updater(cfg: &DnsProviderConfig) -> Result<DnsUpdater> {
    let t = Some(Duration::from_secs(15));
    match cfg {
        DnsProviderConfig::Cloudflare { api_token } => DnsUpdater::new_cloudflare(api_token, t),
        DnsProviderConfig::AliDns {
            access_key,
            secret_key,
            region,
        } => DnsUpdater::new_alidns(
            access_key,
            secret_key,
            region.as_deref(),
            None::<&str>,
            None::<&str>,
            t,
        ),
        DnsProviderConfig::TencentCloud {
            secret_id,
            secret_key,
            region,
        } => {
            DnsUpdater::new_tencentcloud(secret_id, secret_key, region.as_deref(), None::<&str>, t)
        }
        DnsProviderConfig::Route53 {
            access_key,
            secret_key,
            region,
        } => DnsUpdater::new_route53(Route53Config {
            access_key_id: access_key.clone(),
            secret_access_key: secret_key.clone(),
            session_token: None,
            region: region.clone(),
            hosted_zone_id: None,
            private_zone_only: None,
            endpoint: None,
        }),
        DnsProviderConfig::Rfc2136 {
            server,
            key_name,
            key_secret,
            algorithm,
        } => {
            let (srv, name, key_bytes, alg) =
                parse_rfc2136_tsig(server, key_name, key_secret, algorithm)?;
            DnsUpdater::new_rfc2136_tsig(srv, name, key_bytes, alg)
        }
    }
    .with_context(|| format!("initialize {:?} DNS provider", cfg.id()))
}

impl DnsClient for DnsProviderClient {
    fn set_rrset(
        &self,
        name: String,
        ty: DnsRecordType,
        ttl: u32,
        records: Vec<DnsRecord>,
        origin: String,
    ) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            self.updater
                .set_rrset(name.as_str(), ty, ttl, records, origin.as_str())
                .await?;
            *self.last_write.lock().await = Some(Instant::now());
            Ok(())
        })
    }
    fn add_to_rrset(
        &self,
        name: String,
        ty: DnsRecordType,
        ttl: u32,
        records: Vec<DnsRecord>,
        origin: String,
    ) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            self.updater
                .add_to_rrset(name.as_str(), ty, ttl, records, origin.as_str())
                .await?;
            *self.last_write.lock().await = Some(Instant::now());
            Ok(())
        })
    }
    fn remove_from_rrset(
        &self,
        name: String,
        ty: DnsRecordType,
        records: Vec<DnsRecord>,
        origin: String,
    ) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            self.updater
                .remove_from_rrset(name.as_str(), ty, records, origin.as_str())
                .await?;
            Ok(())
        })
    }
    fn lookup_txt(&self, fqdn: String) -> BoxFuture<'_, Result<Vec<String>>> {
        Box::pin(async move {
            self.wait_settle().await;
            Ok(PUBLIC_RESOLVER
                .txt_lookup(ensure_fqdn(&fqdn))
                .await?
                .answers()
                .iter()
                .filter_map(|rec| match &rec.data {
                    RData::TXT(txt) => Some(
                        txt.txt_data
                            .iter()
                            .map(|b| String::from_utf8_lossy(b))
                            .collect(),
                    ),
                    _ => None,
                })
                .collect())
        })
    }
    fn lookup_ips(&self, fqdn: String) -> BoxFuture<'_, Result<Vec<IpAddr>>> {
        Box::pin(async move {
            self.wait_settle().await;
            Ok(PUBLIC_RESOLVER
                .lookup_ip(ensure_fqdn(&fqdn))
                .await?
                .iter()
                .collect())
        })
    }
    fn min_ttl(&self) -> u32 {
        self.min_ttl
    }
}

pub fn zone_origin(domain: &str) -> String {
    let clean = strip_wildcard(domain);
    psl::domain(clean.as_bytes())
        .and_then(|d| std::str::from_utf8(d.as_bytes()).ok())
        .map(str::to_string)
        .unwrap_or(clean)
}

#[derive(Clone, Debug, Serialize)]
pub struct DnsHostDetection {
    pub domain: String,
    pub zone: String,
    pub ns_hosts: Vec<String>,
    pub provider: Option<DnsProviderId>,
}

pub async fn detect_provider_by_ns(domain: &str) -> Result<DnsHostDetection> {
    validate_domain(domain)?;
    let zone = zone_origin(domain);
    let ns_hosts: Vec<String> = PUBLIC_RESOLVER
        .ns_lookup(format!("{zone}."))
        .await
        .with_context(|| format!("NS lookup failed for {zone}"))?
        .answers()
        .iter()
        .filter_map(|rec| match &rec.data {
            RData::NS(ns) => Some(ns.to_string()),
            _ => None,
        })
        .collect();
    Ok(DnsHostDetection {
        domain: domain.into(),
        zone,
        provider: match_provider_by_ns_hosts(&ns_hosts),
        ns_hosts,
    })
}

#[derive(Default)]
struct CachedIps {
    v4: Option<Ipv4Addr>,
    v6: Option<Ipv6Addr>,
}

/// Worker 2: Serialized DNS writer (DDNS + DNS-01 TXT) & propagation checker.
pub struct DnsWorker {
    pub(crate) tracker: TaskTracker,
    backend: Option<Arc<dyn DnsClient>>,
    timing: TimingConfig,
    reporter: WorkerReporter,
    write_lock: Mutex<HashMap<String, CachedIps>>,
}

impl DnsWorker {
    pub fn new(backend: Option<Arc<dyn DnsClient>>, timing: TimingConfig, bus: EventBus) -> Self {
        Self::with_tracker(backend, timing, bus, TaskTracker::new())
    }

    pub(crate) fn with_tracker(
        backend: Option<Arc<dyn DnsClient>>,
        timing: TimingConfig,
        bus: EventBus,
        tracker: TaskTracker,
    ) -> Self {
        Self {
            tracker,
            backend,
            timing,
            reporter: bus.reporter(WorkerId::Dns),
            write_lock: Mutex::new(HashMap::new()),
        }
    }

    pub fn is_configured(&self) -> bool {
        self.backend.is_some()
    }

    fn require_backend(&self) -> Result<&Arc<dyn DnsClient>> {
        self.backend.as_ref().context("no DNS provider configured")
    }

    pub async fn sync_domains(
        &self,
        domains: &[String],
        ipv4: Option<Ipv4Addr>,
        ipv6: Option<Ipv6Addr>,
        force: bool,
    ) -> Result<()> {
        let Some(backend) = &self.backend else {
            return Ok(());
        };
        let mut cache = self.write_lock.lock().await;
        let (mut any_changed, mut errs) = (false, Vec::new());

        for domain in domains {
            let last = cache.entry(domain.clone()).or_default();
            let origin = zone_origin(domain);
            match self
                .sync_record(backend, domain, &origin, &mut last.v4, ipv4, force)
                .await
            {
                Ok(c) => any_changed |= c,
                Err(e) => errs.push((format!("{domain} A"), e)),
            }
            match self
                .sync_record(backend, domain, &origin, &mut last.v6, ipv6, force)
                .await
            {
                Ok(c) => any_changed |= c,
                Err(e) => errs.push((format!("{domain} AAAA"), e)),
            }
        }
        if let Some((record, cause)) = errs.pop() {
            // Keep the last provider error as the source, in report order.
            let context = errs
                .into_iter()
                .map(|(name, e)| format!("{name}: {e:#}"))
                .chain(std::iter::once(record))
                .collect::<Vec<_>>()
                .join("; ");
            let error = cause.context(context);
            self.reporter.error("DDNS update failed", &error);
            return Err(error);
        }
        if any_changed {
            self.reporter.ready(format!(
                "synced {} (v4={ipv4:?}, v6={ipv6:?})",
                domains.join(", ")
            ));
        }
        Ok(())
    }

    async fn sync_record<T: Copy + PartialEq + Into<IpAddr>>(
        &self,
        backend: &Arc<dyn DnsClient>,
        domain: &str,
        origin: &str,
        slot: &mut Option<T>,
        next: Option<T>,
        force: bool,
    ) -> Result<bool> {
        let Some(ip) = next.filter(|ip| force || *slot != Some(*ip)) else {
            return Ok(false);
        };
        let addr = ip.into();
        let (ty, rec) = match addr {
            IpAddr::V4(v4) => (DnsRecordType::A, DnsRecord::A(v4)),
            IpAddr::V6(v6) => (DnsRecordType::AAAA, DnsRecord::AAAA(v6)),
        };
        self.reporter
            .running(format!("updating {ty:?} {domain} -> {addr}"));
        retry(|| {
            backend.set_rrset(
                domain.into(),
                ty,
                120u32.max(backend.min_ttl()),
                vec![rec.clone()],
                origin.into(),
            )
        })
        .await?;
        *slot = Some(ip);
        Ok(true)
    }

    pub async fn add_txt(&self, fqdn: &str, value: &str) -> Result<()> {
        self.mutate_txt(fqdn, value, true).await
    }
    pub async fn remove_txt(&self, fqdn: &str, value: &str) -> Result<()> {
        self.mutate_txt(fqdn, value, false).await
    }

    async fn mutate_txt(&self, fqdn: &str, value: &str, add: bool) -> Result<()> {
        let backend = self.require_backend()?;
        let _guard = self.write_lock.lock().await;
        let origin = zone_origin(fqdn);
        let ttl = 60u32.max(backend.min_ttl());
        retry(|| {
            let recs = vec![DnsRecord::TXT(value.into())];
            if add {
                backend.add_to_rrset(fqdn.into(), DnsRecordType::TXT, ttl, recs, origin.clone())
            } else {
                backend.remove_from_rrset(fqdn.into(), DnsRecordType::TXT, recs, origin.clone())
            }
        })
        .await
        .with_context(|| {
            let action = if add { "add" } else { "remove" };
            format!("{action} TXT {fqdn}")
        })?;
        self.reporter.emit(
            EventLevel::Info,
            "dns",
            format!("{} TXT {fqdn}", if add { "added" } else { "cleaned" }),
        );
        Ok(())
    }

    pub async fn wait_txt(&self, fqdn: &str, expected: &str) -> Result<()> {
        let backend = self.require_backend()?;
        self.poll_dns(
            || async {
                ensure!(
                    backend
                        .lookup_txt(fqdn.into())
                        .await?
                        .iter()
                        .any(|x| x == expected),
                    "TXT not yet propagated"
                );
                Ok(())
            },
            format!("TXT propagation timeout for {fqdn}"),
        )
        .await
    }

    pub async fn wait_ip(&self, domain: &str, expected: IpAddr) -> Result<()> {
        let backend = self.require_backend()?;
        self.poll_dns(
            || async {
                ensure!(
                    backend.lookup_ips(domain.into()).await?.contains(&expected),
                    "A/AAAA not yet propagated"
                );
                Ok(())
            },
            format!("A/AAAA propagation timeout for {domain}"),
        )
        .await
    }

    async fn poll_dns<F: FnMut() -> Fut, Fut: std::future::Future<Output = Result<()>>>(
        &self,
        check: F,
        timeout_msg: String,
    ) -> Result<()> {
        let backoff = ConstantBuilder::new()
            .with_delay(self.timing.dns_poll_interval())
            .without_max_times();
        tokio::time::timeout(self.timing.dns_poll_timeout(), check.retry(backoff))
            .await
            .context(timeout_msg)?
    }

    pub async fn run_ddns_loop(
        self: Arc<Self>,
        domains: Vec<String>,
        mut ip_rx: watch::Receiver<Option<IpChangeEvent>>,
        cancel: CancellationToken,
    ) {
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                res = ip_rx.changed() => {
                    if res.is_err() { break; }
                    let ev = *ip_rx.borrow();
                    if let Some(ev) = ev { let _ = self.sync_domains(&domains, ev.ipv4, ev.ipv6, false).await; }
                }
            }
        }
        self.reporter.idle("stopped");
    }
}

fn should_retry(error: &anyhow::Error) -> bool {
    if let Some(cause) = error.downcast_ref::<DnsError>() {
        return !matches!(
            cause,
            DnsError::Unauthorized
                | DnsError::BadRequest
                | DnsError::InvalidRegion
                | DnsError::Unsupported(_)
        );
    }
    // Custom DnsClient implementations may still return the old string errors.
    let Some(message) = error
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| error.downcast_ref::<String>().map(String::as_str))
    else {
        return true;
    };
    !matches!(message, "Unauthorized" | "BadRequest" | "InvalidRegion")
        && !message.starts_with("Unsupported(")
}

async fn retry<'a, F: Fn() -> BoxFuture<'a, Result<()>>>(op: F) -> Result<()> {
    let backoff = ExponentialBuilder::new()
        .with_min_delay(Duration::from_millis(200))
        .with_max_delay(Duration::from_secs(2))
        .with_max_times(3)
        .with_jitter();
    let attempt = || async {
        tokio::time::timeout(DNS_WRITE_TIMEOUT, op())
            .await
            .context("DNS write timed out")?
    };
    attempt
        .retry(backoff)
        .when(should_retry)
        .notify(
            |err, dur| tracing::warn!(error = %format_args!("{err:#}"), delay = ?dur, "DNS operation failed; retrying"),
        )
        .await
}
