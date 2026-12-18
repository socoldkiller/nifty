use std::collections::HashSet;
use std::fmt;
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub const CLOUDFLARE_TOKEN_DEEP_LINK: &str = "https://dash.cloudflare.com/profile/api-tokens?permissionGroupKeys=%5B%7B%22key%22%3A%22zone%22%2C%22type%22%3A%22read%22%7D%2C%7B%22key%22%3A%22zone_dns%22%2C%22type%22%3A%22edit%22%7D%5D&accountId=*&zoneId=all&name=CertPilot";

struct TempFileGuard<'a>(Option<&'a Path>);
impl Drop for TempFileGuard<'_> {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

/// Atomically write a file via unique sibling temp file + fsync + rename, cleaning up on error or panic.
pub fn write_atomic(path: &Path, data: &[u8], private_0600: bool) -> Result<()> {
    if let Some(p) = path.parent() {
        std::fs::create_dir_all(p).with_context(|| format!("create directory {}", p.display()))?;
    }
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("certpilot");
    let tmp = path.with_file_name(format!(
        ".{name}.tmp.{}.{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    if private_0600 {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = private_0600;
    let mut f = opts
        .open(&tmp)
        .with_context(|| format!("create temporary file {}", tmp.display()))?;
    let mut guard = TempFileGuard(Some(&tmp));
    f.write_all(data)
        .with_context(|| format!("write {}", tmp.display()))?;
    f.sync_all()
        .with_context(|| format!("sync {}", tmp.display()))?;
    std::fs::rename(&tmp, path).with_context(|| format!("replace {}", path.display()))?;
    guard.0 = None;
    Ok(())
}

fn trimmed_domain(domain: &str) -> &str {
    let name = domain.trim();
    // Strip a single root dot without hiding an empty label or internal whitespace.
    name.strip_suffix('.')
        .filter(|s| !s.ends_with('.') && !s.ends_with(char::is_whitespace))
        .unwrap_or(name)
}

pub fn normalize_domain(domain: &str) -> String {
    trimmed_domain(domain).to_ascii_lowercase()
}

fn valid_hostname(host: &str) -> bool {
    host.contains('.')
        && !host.contains('_')
        && !host.ends_with('.')
        && rustls::pki_types::DnsName::try_from(host).is_ok()
}

fn valid_email(email: &str) -> bool {
    email.split_once('@').is_some_and(|(local, host)| {
        valid_hostname(host)
            && local.split('.').all(|part| {
                !part.is_empty()
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
            })
    })
}

pub(crate) fn validate_domain(domain: &str) -> Result<()> {
    let name = trimmed_domain(domain);
    ensure!(
        name.len() <= 253 && valid_hostname(name.strip_prefix("*.").unwrap_or(name)),
        "invalid domain entry: {domain:?}"
    );
    Ok(())
}

pub fn strip_wildcard(domain: &str) -> String {
    let t = domain.trim();
    normalize_domain(t.strip_prefix("*.").unwrap_or(t))
}

pub(crate) fn is_loopback_authority(raw: &str, require_port: bool) -> bool {
    let s = raw.trim();
    if s.is_empty() || s.contains('@') || s.ends_with(':') {
        return false;
    }
    let Ok(auth) = axum::http::uri::Authority::try_from(s) else {
        return false;
    };
    if require_port && auth.port_u16().is_none() {
        return false;
    }
    let host = auth.host().trim_start_matches('[').trim_end_matches(']');
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn require_non_empty(field: &str, value: &str) -> Result<()> {
    ensure!(!value.trim().is_empty(), "{field} must not be empty");
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub domains: Vec<String>,
    pub challenge: ChallengeMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<DnsProviderConfig>,
    pub upnp: UpnpConfig,
    pub acme: AcmeConfig,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reload_hook: Option<String>,
    pub api_bind: String,
    pub timing: TimingConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            domains: vec!["example.com".into()],
            challenge: ChallengeMode::Dns01,
            dns: None,
            upnp: UpnpConfig::default(),
            acme: AcmeConfig::default(),
            reload_hook: None,
            api_bind: "127.0.0.1:17890".into(),
            timing: TimingConfig::default(),
        }
    }
}

impl Config {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let mut cfg = Self::load_unvalidated_if_exists(path.as_ref())?
            .with_context(|| format!("read {}", path.as_ref().display()))?;
        cfg.normalize();
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn load_unvalidated_if_exists(path: impl AsRef<Path>) -> Result<Option<Self>> {
        match std::fs::read_to_string(path.as_ref()) {
            Ok(raw) => {
                let mut cfg = raw.parse::<toml::Table>().context("parse TOML config")?;
                if let Some(toml::Value::Table(mut old)) = cfg.remove("deploy") {
                    if let Some(hook) = old.remove("reload_hook") {
                        ensure!(
                            !cfg.contains_key("reload_hook"),
                            "duplicate reload_hook in [deploy]"
                        );
                        cfg.insert("reload_hook".into(), hook);
                    }
                    if !old.is_empty() {
                        tracing::warn!(
                            "legacy [deploy] options other than reload_hook are ignored"
                        );
                    }
                }
                Ok(Some(
                    toml::Value::Table(cfg)
                        .try_into()
                        .context("parse TOML config")?,
                ))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("read {}", path.as_ref().display())),
        }
    }

    pub fn save(&self, path: impl AsRef<Path>) -> Result<()> {
        self.validate()?;
        let data = toml::to_string_pretty(self).context("serialize TOML config")?;
        write_atomic(path.as_ref(), data.as_bytes(), true)
    }

    // Keep the first occurrence in config order, including non-adjacent duplicates.
    fn normalized_domains(&self) -> impl Iterator<Item = String> {
        let mut seen = HashSet::with_capacity(self.domains.len());
        self.domains
            .iter()
            .map(|domain| normalize_domain(domain))
            .filter(move |domain| seen.insert(domain.clone()))
    }

    pub fn normalize(&mut self) {
        self.domains = self.normalized_domains().collect();
        self.api_bind = self.api_bind.trim().to_string();
        for value in [&mut self.reload_hook, &mut self.acme.email] {
            *value = value
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
        }
    }

    pub fn validate(&self) -> Result<()> {
        let acme = &self.acme;
        if let Some(email) = &acme.email {
            ensure!(valid_email(email), "invalid acme.email");
        }
        for (field, path) in [
            ("acme.account_path", &acme.account_path),
            ("acme.cert_path", &acme.cert_path),
            ("acme.key_path", &acme.key_path),
        ] {
            require_non_empty(field, &path.to_string_lossy())?;
        }
        let account = crate::workers::acme::account_path_for_env(&acme.account_path, acme.staging);
        ensure!(
            acme.cert_path != acme.key_path
                && account != acme.cert_path
                && account != acme.key_path,
            "ACME account, certificate and private key require distinct paths"
        );
        let t = &self.timing;
        for (field, secs) in [
            ("op_timeout_secs", t.op_timeout_secs),
            ("ip_check_secs", t.ip_check_secs),
            ("upnp_renew_secs", t.upnp_renew_secs),
            ("acme_check_secs", t.acme_check_secs),
        ] {
            ensure!(
                (1..=u64::from(u32::MAX)).contains(&secs),
                "timing.{field} must be between 1 and {}",
                u32::MAX
            );
        }
        ensure!(!self.domains.is_empty(), "domains must not be empty");
        for d in &self.domains {
            validate_domain(d)?;
        }
        if let ChallengeMode::Http01Standalone { local_port } = self.challenge {
            ensure!(
                !self.domains.iter().any(|d| d.trim().starts_with("*.")),
                "HTTP-01 does not support wildcard domains; use DNS-01"
            );
            ensure!(
                local_port > 0 || self.upnp.enabled,
                "challenge.local_port must be > 0 when upnp.enabled is false"
            );
        }
        if self.upnp.enabled {
            ensure!(
                self.upnp.external_port > 0 && self.upnp.local_port > 0,
                "upnp external_port and local_port must be > 0"
            );
        }
        ensure!(
            is_loopback_authority(&self.api_bind, true),
            "api_bind {:?} must be a loopback host:port",
            self.api_bind
        );
        match (&self.challenge, &self.dns) {
            (ChallengeMode::Dns01, None) => bail!("DNS-01 requires dns credentials"),
            (_, Some(dns)) => dns.validate_credentials(),
            (ChallengeMode::Http01Standalone { .. }, None) => Ok(()),
        }
    }

    /// All distinct normalized non-wildcard domains to sync in DDNS (falls back to stripped first domain).
    pub fn ddns_domains(&self) -> Vec<String> {
        let mut out: Vec<_> = self
            .normalized_domains()
            .filter(|d| !d.is_empty() && !d.starts_with("*."))
            .collect();
        if out.is_empty()
            && let Some(s) = self
                .domains
                .first()
                .map(|d| strip_wildcard(d))
                .filter(|s| !s.is_empty())
        {
            out.push(s);
        }
        out
    }

    pub fn redacted(&self) -> Self {
        let mut clone = self.clone();
        if let Some(dns) = &mut clone.dns {
            dns.secret_mut().clear();
        }
        clone
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum ChallengeMode {
    #[default]
    Dns01,
    Http01Standalone {
        #[serde(default)]
        local_port: u16,
    },
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum DnsProviderId {
    Cloudflare,
    AliDns,
    TencentCloud,
    Route53,
    Rfc2136,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "provider", rename_all = "snake_case")]
pub enum DnsProviderConfig {
    Cloudflare {
        api_token: String,
    },
    AliDns {
        access_key: String,
        secret_key: String,
        #[serde(default)]
        region: Option<String>,
    },
    TencentCloud {
        secret_id: String,
        secret_key: String,
        #[serde(default)]
        region: Option<String>,
    },
    Route53 {
        access_key: String,
        secret_key: String,
        #[serde(default)]
        region: Option<String>,
    },
    Rfc2136 {
        server: String,
        key_name: String,
        key_secret: String,
        #[serde(default)]
        algorithm: String,
    },
}

impl DnsProviderConfig {
    pub fn id(&self) -> DnsProviderId {
        match self {
            Self::Cloudflare { .. } => DnsProviderId::Cloudflare,
            Self::AliDns { .. } => DnsProviderId::AliDns,
            Self::TencentCloud { .. } => DnsProviderId::TencentCloud,
            Self::Route53 { .. } => DnsProviderId::Route53,
            Self::Rfc2136 { .. } => DnsProviderId::Rfc2136,
        }
    }

    /// Minimum record TTL accepted by the provider's standard/free tier (600s for AliDNS/DNSPod).
    pub fn min_ttl(&self) -> u32 {
        match self {
            Self::AliDns { .. } | Self::TencentCloud { .. } => 600,
            _ => 60,
        }
    }

    fn secret_mut(&mut self) -> &mut String {
        match self {
            Self::Cloudflare { api_token } => api_token,
            Self::AliDns { secret_key, .. }
            | Self::TencentCloud { secret_key, .. }
            | Self::Route53 { secret_key, .. } => secret_key,
            Self::Rfc2136 { key_secret, .. } => key_secret,
        }
    }

    pub fn validate_credentials(&self) -> Result<()> {
        match self {
            Self::Cloudflare { api_token } => require_non_empty("Cloudflare api_token", api_token),
            Self::AliDns {
                access_key: id,
                secret_key: sec,
                ..
            }
            | Self::TencentCloud {
                secret_id: id,
                secret_key: sec,
                ..
            }
            | Self::Route53 {
                access_key: id,
                secret_key: sec,
                ..
            } => {
                require_non_empty("DNS key id", id)?;
                require_non_empty("DNS secret key", sec)
            }
            Self::Rfc2136 {
                server,
                key_name,
                key_secret,
                algorithm,
            } => crate::workers::dns::parse_rfc2136_tsig(server, key_name, key_secret, algorithm)
                .map(|_| ()),
        }
    }

    pub fn redacted(&self) -> Self {
        let mut clone = self.clone();
        clone.secret_mut().clear();
        clone
    }

    pub fn preserve_blank_secrets(&mut self, prev: &Self) {
        if self.id() == prev.id() && self.secret_mut().trim().is_empty() {
            let mut copy = prev.clone();
            *self.secret_mut() = std::mem::take(copy.secret_mut());
        }
    }
}

impl fmt::Debug for DnsProviderConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DnsProviderConfig({:?}, <redacted>)", self.id())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpProtocol {
    Tcp,
    Udp,
}

impl fmt::Display for IpProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortMappingMode {
    #[default]
    Tcp,
    Udp,
    Both,
}

impl PortMappingMode {
    pub fn transports(self) -> &'static [IpProtocol] {
        match self {
            Self::Tcp => &[IpProtocol::Tcp],
            Self::Udp => &[IpProtocol::Udp],
            Self::Both => &[IpProtocol::Tcp, IpProtocol::Udp],
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct UpnpConfig {
    pub enabled: bool,
    pub protocol: PortMappingMode,
    pub external_port: u16,
    pub local_port: u16,
    pub lease_secs: u32,
    pub description: String,
}

impl Default for UpnpConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            protocol: PortMappingMode::Tcp,
            external_port: 443,
            local_port: 443,
            lease_secs: 3600,
            description: "certpilot".into(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct AcmeConfig {
    pub staging: bool,
    pub email: Option<String>,
    pub renew_before_days: u32,
    pub account_path: PathBuf,
    pub cert_path: PathBuf,
    pub key_path: PathBuf,
}

impl Default for AcmeConfig {
    fn default() -> Self {
        Self {
            staging: false,
            email: None,
            renew_before_days: 30,
            account_path: "./data/acme-account.json".into(),
            cert_path: "./data/fullchain.pem".into(),
            key_path: "./data/privkey.pem".into(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct TimingConfig {
    pub op_timeout_secs: u64,
    pub ip_check_secs: u64,
    pub upnp_renew_secs: u64,
    pub acme_check_secs: u64,
}

impl Default for TimingConfig {
    fn default() -> Self {
        Self {
            op_timeout_secs: 5,
            ip_check_secs: 120,
            upnp_renew_secs: 1500,
            acme_check_secs: 43200,
        }
    }
}

impl TimingConfig {
    pub fn op_timeout(&self) -> Duration {
        Duration::from_secs(self.op_timeout_secs.max(1))
    }
    pub fn dns_poll_interval(&self) -> Duration {
        Duration::from_secs(self.op_timeout_secs.clamp(1, 3))
    }
    pub fn dns_poll_timeout(&self) -> Duration {
        Duration::from_secs((self.op_timeout_secs * 24).max(5))
    }
    pub fn hook_timeout(&self) -> Duration {
        Duration::from_secs((self.op_timeout_secs * 12).max(15))
    }
}

#[derive(Clone, Copy, Debug, Serialize)]
pub struct DnsProviderGuide {
    pub id: DnsProviderId,
    pub display_name: &'static str,
    pub token_url: &'static str,
    pub fields: &'static [&'static str],
    pub hints: &'static [&'static str],
}

const PROVIDER_GUIDES: &[DnsProviderGuide] = &[
    DnsProviderGuide {
        id: DnsProviderId::Cloudflare,
        display_name: "Cloudflare",
        token_url: CLOUDFLARE_TOKEN_DEEP_LINK,
        fields: &["api_token"],
        hints: &["点 ! 自动预填 Zone:Read + Zone:DNS:Edit 权限，创建后复制 Token"],
    },
    DnsProviderGuide {
        id: DnsProviderId::AliDns,
        display_name: "阿里云 DNS (AliDNS)",
        token_url: "https://ram.console.aliyun.com/users",
        fields: &["access_key", "secret_key"],
        hints: &["新建 RAM 子账号，授 AliyunDNSFullAccess"],
    },
    DnsProviderGuide {
        id: DnsProviderId::TencentCloud,
        display_name: "腾讯云 DNS (DNSPod CAM)",
        token_url: "https://console.cloud.tencent.com/cam/capi",
        fields: &["secret_id", "secret_key"],
        hints: &["使用腾讯云 CAM SecretId/SecretKey，授 QcloudDNSPodFullAccess"],
    },
    DnsProviderGuide {
        id: DnsProviderId::Route53,
        display_name: "AWS Route53",
        token_url: "https://console.aws.amazon.com/iam/home#/users",
        fields: &["access_key", "secret_key", "region"],
        hints: &["新建 IAM 用户并附加 AmazonRoute53FullAccess"],
    },
    DnsProviderGuide {
        id: DnsProviderId::Rfc2136,
        display_name: "自建 DNS (RFC 2136 TSIG)",
        token_url: "https://datatracker.ietf.org/doc/html/rfc2136",
        fields: &["server", "key_name", "key_secret", "algorithm"],
        hints: &["填写权威 DNS 地址与 TSIG Key"],
    },
];

pub fn all_provider_guides() -> &'static [DnsProviderGuide] {
    PROVIDER_GUIDES
}

pub fn match_provider_by_ns_hosts(ns_hosts: &[String]) -> Option<DnsProviderId> {
    ns_hosts.iter().find_map(|raw| {
        let h = raw.trim_end_matches('.').to_ascii_lowercase();
        if h.ends_with(".cloudflare.com") {
            Some(DnsProviderId::Cloudflare)
        } else if h.ends_with(".alidns.com") || h.ends_with(".hichina.com") {
            Some(DnsProviderId::AliDns)
        } else if h.ends_with(".dnspod.net") || h.ends_with(".dnsv1.com") {
            Some(DnsProviderId::TencentCloud)
        } else if h.contains(".awsdns-") {
            Some(DnsProviderId::Route53)
        } else {
            None
        }
    })
}
