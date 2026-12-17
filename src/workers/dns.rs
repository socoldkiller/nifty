use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, ensure};
use backon::{ConstantBuilder, ExponentialBuilder, Retryable};
use base64::Engine;
use dns_update::providers::route53::Route53Config;
use dns_update::{DnsRecord, DnsRecordType, DnsUpdater, TsigAlgorithm};
use hickory_resolver::TokioResolver;
use hickory_resolver::config::{
    LookupIpStrategy, NameServerConfigGroup, ResolveHosts, ResolverConfig, ResolverOpts,
    ServerOrderingStrategy,
};
use hickory_resolver::name_server::TokioConnectionProvider;
use serde::Serialize;
use tokio::sync::{Mutex, mpsc};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::config::{DnsProviderConfig, ProviderId, TimingConfig, match_provider_by_ns_hosts};
use crate::state::{EventBus, EventLevel, TaskStatus, WorkerId};
use crate::workers::BoxFuture;
use crate::workers::network::IpChangeEvent;

const LIVE_PROPAGATION_SETTLE: Duration = Duration::from_secs(2);

pub trait DnsBackend: Send + Sync {
    fn set_rrset(&self, name: String, ty: DnsRecordType, ttl: u32, records: Vec<DnsRecord>, origin: String) -> BoxFuture<'_, Result<()>>;
    fn add_to_rrset(&self, name: String, ty: DnsRecordType, ttl: u32, records: Vec<DnsRecord>, origin: String) -> BoxFuture<'_, Result<()>>;
    fn remove_from_rrset(&self, name: String, ty: DnsRecordType, records: Vec<DnsRecord>, origin: String) -> BoxFuture<'_, Result<()>>;
    fn lookup_txt(&self, fqdn: String) -> BoxFuture<'_, Result<Vec<String>>>;
    fn lookup_ips(&self, fqdn: String) -> BoxFuture<'_, Result<Vec<IpAddr>>>;
    fn min_ttl(&self) -> u32 { 60 }
    fn is_configured(&self) -> bool { true }
}

/// Read-only DNS backend used when running keyless HTTP-01 without a DNS API provider.
pub struct NoopDnsBackend {
    resolver: TokioResolver,
}

impl Default for NoopDnsBackend {
    fn default() -> Self { Self::new() }
}

impl NoopDnsBackend {
    pub fn new() -> Self { Self { resolver: public_resolver() } }
}

impl DnsBackend for NoopDnsBackend {
    fn set_rrset(&self, _: String, _: DnsRecordType, _: u32, _: Vec<DnsRecord>, _: String) -> BoxFuture<'_, Result<()>> {
        Box::pin(async { Err(anyhow!("no DNS provider configured")) })
    }
    fn add_to_rrset(&self, _: String, _: DnsRecordType, _: u32, _: Vec<DnsRecord>, _: String) -> BoxFuture<'_, Result<()>> {
        Box::pin(async { Err(anyhow!("no DNS provider configured")) })
    }
    fn remove_from_rrset(&self, _: String, _: DnsRecordType, _: Vec<DnsRecord>, _: String) -> BoxFuture<'_, Result<()>> {
        Box::pin(async { Ok(()) })
    }
    fn lookup_txt(&self, fqdn: String) -> BoxFuture<'_, Result<Vec<String>>> {
        Box::pin(async move {
            Ok(self.resolver.txt_lookup(ensure_fqdn(&fqdn)).await?.iter().map(|r| {
                r.txt_data().iter().map(|b| String::from_utf8_lossy(b)).collect()
            }).collect())
        })
    }
    fn lookup_ips(&self, fqdn: String) -> BoxFuture<'_, Result<Vec<IpAddr>>> {
        Box::pin(async move { Ok(self.resolver.lookup_ip(ensure_fqdn(&fqdn)).await?.iter().collect()) })
    }
    fn is_configured(&self) -> bool { false }
}

pub struct LiveDnsBackend {
    updater: DnsUpdater,
    resolver: TokioResolver,
    min_ttl: u32,
    last_write: Mutex<Option<Instant>>,
}

impl LiveDnsBackend {
    pub fn from_config(cfg: &DnsProviderConfig) -> Result<Self> {
        Ok(Self {
            updater: build_dns_updater(cfg)?,
            resolver: public_resolver(),
            min_ttl: cfg.min_ttl(),
            last_write: Mutex::new(None),
        })
    }

    async fn wait_settle(&self) {
        if let Some(d) = self.last_write.lock().await.and_then(|t| LIVE_PROPAGATION_SETTLE.checked_sub(t.elapsed())) {
            tokio::time::sleep(d).await;
        }
    }
}

pub fn public_resolver_config() -> ResolverConfig {
    let ips = [
        IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5)),
        IpAddr::V4(Ipv4Addr::new(119, 29, 29, 29)),
        IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)),
        IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)),
    ];
    ResolverConfig::from_parts(None, vec![], NameServerConfigGroup::from_ips_clear(&ips, 53, true))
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
    TokioResolver::builder_with_config(public_resolver_config(), TokioConnectionProvider::default())
        .with_options(public_resolver_opts())
        .build()
}

fn ensure_fqdn(name: &str) -> String {
    format!("{}.", name.trim().trim_end_matches('.'))
}

pub fn build_dns_updater(cfg: &DnsProviderConfig) -> Result<DnsUpdater> {
    cfg.validate_credentials()?;
    let t = Some(Duration::from_secs(15));
    match cfg {
        DnsProviderConfig::Cloudflare { api_token } => DnsUpdater::new_cloudflare(api_token, t),
        DnsProviderConfig::AliDns { access_key, secret_key, region } => {
            DnsUpdater::new_alidns(access_key, secret_key, region.as_deref(), None::<&str>, None::<&str>, t)
        }
        DnsProviderConfig::TencentCloud { secret_id, secret_key, region } => {
            DnsUpdater::new_tencentcloud(secret_id, secret_key, region.as_deref(), None::<&str>, t)
        }
        DnsProviderConfig::Route53 { access_key, secret_key, region } => DnsUpdater::new_route53(Route53Config {
            access_key_id: access_key.clone(),
            secret_access_key: secret_key.clone(),
            session_token: None,
            region: region.clone(),
            hosted_zone_id: None,
            private_zone_only: None,
            endpoint: None,
        }),
        DnsProviderConfig::Rfc2136 { server, key_name, key_secret, algorithm } => {
            let key_bytes = base64::engine::general_purpose::STANDARD
                .decode(key_secret.trim())
                .context("RFC 2136 key_secret must be valid Base64")?;
            let alg = match algorithm.trim().to_ascii_lowercase().as_str() {
                "hmac-sha512" => TsigAlgorithm::HmacSha512,
                "hmac-sha384" => TsigAlgorithm::HmacSha384,
                "hmac-sha1" => TsigAlgorithm::HmacSha1,
                _ => TsigAlgorithm::HmacSha256,
            };
            DnsUpdater::new_rfc2136_tsig(server.trim(), key_name.trim(), key_bytes, alg)
        }
    }
    .map_err(|e| anyhow!("init dns-update provider failed: {e:?}"))
}

impl DnsBackend for LiveDnsBackend {
    fn set_rrset(&self, name: String, ty: DnsRecordType, ttl: u32, records: Vec<DnsRecord>, origin: String) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            self.updater.set_rrset(name.as_str(), ty, ttl, records, origin.as_str()).await.map_err(|e| anyhow!("{e:?}"))?;
            *self.last_write.lock().await = Some(Instant::now());
            Ok(())
        })
    }
    fn add_to_rrset(&self, name: String, ty: DnsRecordType, ttl: u32, records: Vec<DnsRecord>, origin: String) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            self.updater.add_to_rrset(name.as_str(), ty, ttl, records, origin.as_str()).await.map_err(|e| anyhow!("{e:?}"))?;
            *self.last_write.lock().await = Some(Instant::now());
            Ok(())
        })
    }
    fn remove_from_rrset(&self, name: String, ty: DnsRecordType, records: Vec<DnsRecord>, origin: String) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            self.updater.remove_from_rrset(name.as_str(), ty, records, origin.as_str()).await.map_err(|e| anyhow!("{e:?}"))
        })
    }
    fn lookup_txt(&self, fqdn: String) -> BoxFuture<'_, Result<Vec<String>>> {
        Box::pin(async move {
            self.wait_settle().await;
            Ok(self.resolver.txt_lookup(ensure_fqdn(&fqdn)).await?.iter().map(|r| {
                r.txt_data().iter().map(|b| String::from_utf8_lossy(b)).collect()
            }).collect())
        })
    }
    fn lookup_ips(&self, fqdn: String) -> BoxFuture<'_, Result<Vec<IpAddr>>> {
        Box::pin(async move {
            self.wait_settle().await;
            Ok(self.resolver.lookup_ip(ensure_fqdn(&fqdn)).await?.iter().collect())
        })
    }
    fn min_ttl(&self) -> u32 { self.min_ttl }
}

pub fn zone_origin(domain: &str) -> String {
    let clean = domain.trim().trim_start_matches("*.").trim_end_matches('.').to_ascii_lowercase();
    psl::domain(clean.as_bytes())
        .and_then(|d| std::str::from_utf8(d.as_bytes()).ok())
        .map(str::to_string)
        .unwrap_or(clean)
}

#[derive(Clone, Debug, Serialize)]
pub struct NsDetectResult {
    pub domain: String,
    pub zone: String,
    pub ns_hosts: Vec<String>,
    pub provider: Option<ProviderId>,
}

pub async fn detect_provider_by_ns(domain: &str) -> Result<NsDetectResult> {
    let zone = zone_origin(domain);
    let ns_hosts: Vec<String> = public_resolver()
        .ns_lookup(format!("{zone}."))
        .await
        .with_context(|| format!("NS lookup failed for {zone}"))?
        .iter()
        .map(ToString::to_string)
        .collect();
    Ok(NsDetectResult {
        domain: domain.into(),
        zone,
        provider: match_provider_by_ns_hosts(&ns_hosts),
        ns_hosts,
    })
}

#[derive(Default)]
struct CachedIps { v4: Option<Ipv4Addr>, v6: Option<Ipv6Addr> }

/// Worker 2: Serialized DNS writer (DDNS + DNS-01 TXT) & propagation checker.
pub struct DnsWorker {
    backend: Arc<dyn DnsBackend>,
    timing: TimingConfig,
    bus: EventBus,
    write_lock: Mutex<HashMap<String, CachedIps>>,
}

impl DnsWorker {
    pub fn new(backend: Arc<dyn DnsBackend>, timing: TimingConfig, bus: EventBus) -> Self {
        Self { backend, timing, bus, write_lock: Mutex::new(HashMap::new()) }
    }

    pub fn is_configured(&self) -> bool { self.backend.is_configured() }

    pub async fn update_ddns(&self, domain: &str, ipv4: Option<Ipv4Addr>, ipv6: Option<Ipv6Addr>, force: bool) -> Result<bool> {
        if !self.is_configured() {
            return Ok(false);
        }
        let mut cache = self.write_lock.lock().await;
        let last = cache.entry(domain.to_string()).or_default();
        let origin = zone_origin(domain);
        let c4 = self.sync_record(domain, &origin, &mut last.v4, ipv4, force).await?;
        let c6 = self.sync_record(domain, &origin, &mut last.v6, ipv6, force).await?;
        if c4 || c6 {
            self.bus.update_task(
                WorkerId::Dns,
                TaskStatus::Ready,
                format!("synced {domain} (v4={:?}, v6={:?})", last.v4, last.v6),
                None,
                None,
            );
        }
        Ok(c4 || c6)
    }

    async fn sync_record<T: Copy + PartialEq + Into<IpAddr>>(
        &self,
        domain: &str,
        origin: &str,
        slot: &mut Option<T>,
        next: Option<T>,
        force: bool,
    ) -> Result<bool> {
        let Some(ip) = next.filter(|ip| force || *slot != Some(*ip)) else { return Ok(false); };
        let addr = ip.into();
        let (ty, rec) = match addr {
            IpAddr::V4(v4) => (DnsRecordType::A, DnsRecord::A(v4)),
            IpAddr::V6(v6) => (DnsRecordType::AAAA, DnsRecord::AAAA(v6)),
        };
        let ttl = 120u32.max(self.backend.min_ttl());
        self.bus.update_task(WorkerId::Dns, TaskStatus::Running, format!("updating {ty:?} {domain} -> {addr}"), None, None);
        retry(|| self.backend.set_rrset(domain.into(), ty, ttl, vec![rec.clone()], origin.into()))
            .await
            .inspect_err(|e| self.bus.update_task(WorkerId::Dns, TaskStatus::Error, format!("{ty:?} update failed for {domain}"), None, Some(e.to_string())))?;
        *slot = Some(ip);
        Ok(true)
    }

    pub async fn add_txt(&self, fqdn: &str, value: &str) -> Result<()> {
        let _guard = self.write_lock.lock().await;
        let origin = zone_origin(fqdn);
        let ttl = 60u32.max(self.backend.min_ttl());
        retry(|| self.backend.add_to_rrset(fqdn.into(), DnsRecordType::TXT, ttl, vec![DnsRecord::TXT(value.into())], origin.clone())).await?;
        self.bus.emit(WorkerId::Dns, EventLevel::Info, "dns", format!("added TXT {fqdn}"));
        Ok(())
    }

    pub async fn remove_txt(&self, fqdn: &str, value: &str) -> Result<()> {
        let _guard = self.write_lock.lock().await;
        let origin = zone_origin(fqdn);
        retry(|| self.backend.remove_from_rrset(fqdn.into(), DnsRecordType::TXT, vec![DnsRecord::TXT(value.into())], origin.clone())).await?;
        self.bus.emit(WorkerId::Dns, EventLevel::Info, "dns", format!("cleaned TXT {fqdn}"));
        Ok(())
    }

    pub async fn wait_txt(&self, fqdn: &str, expected: &str) -> Result<()> {
        self.poll_dns(
            || async {
                ensure!(self.backend.lookup_txt(fqdn.into()).await.is_ok_and(|r| r.iter().any(|x| x == expected)), "TXT not yet propagated");
                Ok(())
            },
            format!("TXT propagation timeout for {fqdn}"),
        ).await
    }

    pub async fn wait_ip(&self, domain: &str, expected: IpAddr) -> Result<()> {
        self.poll_dns(
            || async {
                ensure!(self.backend.lookup_ips(domain.into()).await.is_ok_and(|ips| ips.contains(&expected)), "A/AAAA not yet propagated");
                Ok(())
            },
            format!("A/AAAA propagation timeout for {domain}"),
        ).await
    }

    async fn poll_dns<F: FnMut() -> Fut, Fut: std::future::Future<Output = Result<()>>>(&self, check: F, timeout_msg: String) -> Result<()> {
        let backoff = ConstantBuilder::new().with_delay(self.timing.dns_poll_interval()).without_max_times();
        tokio::time::timeout(self.timing.dns_poll_timeout(), check.retry(backoff))
            .await
            .map_err(|_| anyhow!(timeout_msg))?
    }

    pub async fn run_ddns_loop(self: Arc<Self>, domains: Vec<String>, mut ip_rx: mpsc::Receiver<IpChangeEvent>, cancel: CancellationToken) {
        if !self.is_configured() {
            self.bus.update_task(WorkerId::Dns, TaskStatus::Idle, "disabled (no DNS key)", None, None);
            cancel.cancelled().await;
            return;
        }
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                ev = ip_rx.recv() => {
                    let Some(ev) = ev else { break; };
                    for domain in &domains {
                        if let Err(e) = self.update_ddns(domain, ev.ipv4, ev.ipv6, false).await {
                            self.bus.emit(WorkerId::Dns, EventLevel::Error, "dns", format!("cascade DDNS failed for {domain}: {e}"));
                        }
                    }
                }
            }
        }
        self.bus.update_task(WorkerId::Dns, TaskStatus::Idle, "stopped", None, None);
    }
}

fn is_retryable_dns_err(e: &anyhow::Error) -> bool {
    let msg = e.to_string();
    !matches!(msg.as_str(), "Unauthorized" | "BadRequest" | "InvalidRegion") && !msg.starts_with("Unsupported(")
}

async fn retry<'a, F: FnMut() -> BoxFuture<'a, Result<()>>>(op: F) -> Result<()> {
    let backoff = ExponentialBuilder::new()
        .with_min_delay(Duration::from_millis(200))
        .with_max_delay(Duration::from_secs(2))
        .with_max_times(3)
        .with_jitter();
    op.retry(backoff)
        .when(is_retryable_dns_err)
        .notify(|err, dur| tracing::warn!(error = %err, delay = ?dur, "DNS operation failed; retrying"))
        .await
}
