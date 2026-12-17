use std::fmt;
use std::io::Write;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, ensure};
use base64::Engine;
use serde::{Deserialize, Serialize};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

pub const CLOUDFLARE_TOKEN_DEEP_LINK: &str = "https://dash.cloudflare.com/profile/api-tokens?permissionGroupKeys=%5B%7B%22key%22%3A%22zone%22%2C%22type%22%3A%22read%22%7D%2C%7B%22key%22%3A%22zone_dns%22%2C%22type%22%3A%22edit%22%7D%5D&accountId=*&zoneId=all&name=CertPilot";

/// Atomically write a file via unique sibling temp file + fsync + rename, cleaning up on error.
pub fn write_atomic(path: &Path, data: &[u8], private_0600: bool) -> Result<()> {
    if let Some(p) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(p)?;
    }
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("certpilot");
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_file_name(format!(".{name}.tmp.{}.{seq}", std::process::id()));

    let res: Result<()> = (|| {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        if private_0600 {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        #[cfg(not(unix))]
        let _ = private_0600;
        let mut f = opts.open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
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
    pub deploy: DeployConfig,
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
            deploy: DeployConfig::default(),
            api_bind: "127.0.0.1:17890".into(),
            timing: TimingConfig::default(),
        }
    }
}

impl Config {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let raw = std::fs::read_to_string(path.as_ref())
            .with_context(|| format!("read {}", path.as_ref().display()))?;
        let cfg: Self = toml::from_str(&raw).context("parse TOML config")?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn load_if_exists(path: impl AsRef<Path>) -> Result<Option<Self>> {
        let Some(cfg) = Self::load_unvalidated_if_exists(path)? else { return Ok(None); };
        cfg.validate()?;
        Ok(Some(cfg))
    }

    /// Load TOML config without running `validate()`, useful for interactive repair in `setup`.
    pub fn load_unvalidated_if_exists(path: impl AsRef<Path>) -> Result<Option<Self>> {
        match std::fs::read_to_string(path.as_ref()) {
            Ok(raw) => Ok(Some(toml::from_str(&raw).context("parse TOML config")?)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("read {}", path.as_ref().display())),
        }
    }

    pub fn save(&self, path: impl AsRef<Path>) -> Result<()> {
        self.validate()?;
        write_atomic(path.as_ref(), toml::to_string_pretty(self)?.as_bytes(), true)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(!self.domains.is_empty(), "domains must not be empty");
        ensure!(
            !self.domains.iter().any(|d| d.trim().is_empty()),
            "domains must not contain empty entries"
        );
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
            ensure!(self.upnp.external_port > 0, "upnp.external_port must be > 0");
            ensure!(self.upnp.local_port > 0, "upnp.local_port must be > 0");
        }
        if self.deploy.check_local_port {
            ensure!(
                self.upnp.local_port > 0,
                "upnp.local_port must be > 0 when deploy.check_local_port is enabled"
            );
        }
        require_non_empty("api_bind", &self.api_bind)?;
        if let Ok(addr) = self.api_bind.trim().parse::<SocketAddr>() {
            ensure!(addr.ip().is_loopback(), "api_bind {addr} must be a loopback address (127.0.0.1 / ::1)");
        }
        match (&self.challenge, &self.dns) {
            (ChallengeMode::Dns01, None) => {
                anyhow::bail!("DNS-01 requires dns credentials (or omit key to use http01_standalone)");
            }
            (_, Some(dns)) => dns.validate_credentials(),
            (ChallengeMode::Http01Standalone { .. }, None) => Ok(()),
        }
    }

    pub fn ddns_domain(&self) -> &str {
        self.domains
            .iter()
            .map(String::as_str)
            .map(str::trim)
            .find(|d| !d.is_empty() && !d.starts_with("*."))
            .or_else(|| self.domains.first().map(|d| d.trim().trim_start_matches("*.")))
            .unwrap_or("")
    }

    /// All distinct non-wildcard domains to keep synced in DDNS (falls back to stripped first domain).
    pub fn ddns_domains(&self) -> Vec<String> {
        let mut out = Vec::new();
        for clean in self.domains.iter().map(|d| d.trim()) {
            if !clean.is_empty() && !clean.starts_with("*.") && !out.iter().any(|x| x == clean) {
                out.push(clean.to_string());
            }
        }
        if out.is_empty()
            && let Some(stripped) = self.domains.first().map(|d| d.trim().trim_start_matches("*."))
            && !stripped.is_empty()
        {
            out.push(stripped.to_string());
        }
        out
    }

    /// Return a copy of this config with DNS secret fields blanked (safe for control-plane UI reads).
    pub fn redacted(&self) -> Self {
        let mut clone = self.clone();
        clone.dns = clone.dns.as_ref().map(DnsProviderConfig::redacted);
        clone
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum ChallengeMode {
    #[default]
    Dns01,
    Http01Standalone {
        /// Local HTTP-01 bind port (`0` = OS-assigned random port when UPnP is enabled).
        #[serde(default)]
        local_port: u16,
    },
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum ProviderId {
    Cloudflare,
    AliDns,
    TencentCloud,
    Route53,
    Rfc2136,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "provider", rename_all = "snake_case")]
pub enum DnsProviderConfig {
    Cloudflare { api_token: String },
    AliDns { access_key: String, secret_key: String, #[serde(default)] region: Option<String> },
    TencentCloud { secret_id: String, secret_key: String, #[serde(default)] region: Option<String> },
    Route53 { access_key: String, secret_key: String, #[serde(default)] region: Option<String> },
    Rfc2136 { server: String, key_name: String, key_secret: String, #[serde(default)] algorithm: String },
}

impl DnsProviderConfig {
    pub fn id(&self) -> ProviderId {
        match self {
            Self::Cloudflare { .. } => ProviderId::Cloudflare,
            Self::AliDns { .. } => ProviderId::AliDns,
            Self::TencentCloud { .. } => ProviderId::TencentCloud,
            Self::Route53 { .. } => ProviderId::Route53,
            Self::Rfc2136 { .. } => ProviderId::Rfc2136,
        }
    }

    /// Minimum record TTL accepted by the provider's standard/free tier (600s for AliDNS/DNSPod).
    pub fn min_ttl(&self) -> u32 {
        match self {
            Self::AliDns { .. } | Self::TencentCloud { .. } => 600,
            Self::Cloudflare { .. } | Self::Route53 { .. } | Self::Rfc2136 { .. } => 60,
        }
    }

    fn secret(&self) -> &str {
        match self {
            Self::Cloudflare { api_token } => api_token,
            Self::AliDns { secret_key, .. }
            | Self::TencentCloud { secret_key, .. }
            | Self::Route53 { secret_key, .. } => secret_key,
            Self::Rfc2136 { key_secret, .. } => key_secret,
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
            Self::AliDns { access_key, secret_key, .. } => {
                require_non_empty("AliDns access_key", access_key)?;
                require_non_empty("AliDns secret_key", secret_key)
            }
            Self::TencentCloud { secret_id, secret_key, .. } => {
                require_non_empty("TencentCloud secret_id", secret_id)?;
                require_non_empty("TencentCloud secret_key", secret_key)
            }
            Self::Route53 { access_key, secret_key, .. } => {
                require_non_empty("Route53 access_key", access_key)?;
                require_non_empty("Route53 secret_key", secret_key)
            }
            Self::Rfc2136 { server, key_name, key_secret, algorithm } => {
                let srv = server.trim();
                require_non_empty("RFC 2136 server", srv)?;
                dns_update::providers::rfc2136::DnsAddress::try_from(srv).map_err(|_| {
                    anyhow!("RFC 2136 server must be an IP[:port] (optional udp:// or tcp://), got {srv:?}")
                })?;
                require_non_empty("RFC 2136 key_name", key_name)?;
                require_non_empty("RFC 2136 key_secret", key_secret)?;
                base64::engine::general_purpose::STANDARD
                    .decode(key_secret.trim())
                    .context("RFC 2136 key_secret must be valid Base64")?;
                let alg = algorithm.trim().to_ascii_lowercase();
                ensure!(
                    matches!(alg.as_str(), "" | "hmac-sha256" | "hmac-sha512" | "hmac-sha384" | "hmac-sha1"),
                    "unsupported RFC 2136 TSIG algorithm: {algorithm:?}"
                );
                Ok(())
            }
        }
    }

    /// Build a DNS provider config from a single `key` string (`<token>` for Cloudflare,
    /// `<id>:<secret>` or explicit `key_id` + `key` for AliDNS / TencentCloud / Route53).
    pub fn from_key(provider: ProviderId, key: &str, key_id: Option<&str>) -> Result<Self> {
        let split_pair = |label: &str| -> Result<(String, String)> {
            if let Some(id) = key_id.map(str::trim).filter(|s| !s.is_empty()) {
                return Ok((id.to_string(), key.trim().to_string()));
            }
            let (id, secret) = key.trim().split_once(':').ok_or_else(|| {
                anyhow!("{label} requires key as \"<id>:<secret>\" (or pass key_id + key)")
            })?;
            Ok((id.trim().to_string(), secret.trim().to_string()))
        };
        let cfg = match provider {
            ProviderId::Cloudflare => Self::Cloudflare { api_token: key.trim().to_string() },
            ProviderId::AliDns => {
                let (access_key, secret_key) = split_pair("AliDNS")?;
                Self::AliDns { access_key, secret_key, region: None }
            }
            ProviderId::TencentCloud => {
                let (secret_id, secret_key) = split_pair("TencentCloud")?;
                Self::TencentCloud { secret_id, secret_key, region: None }
            }
            ProviderId::Route53 => {
                let (access_key, secret_key) = split_pair("Route53")?;
                Self::Route53 { access_key, secret_key, region: None }
            }
            ProviderId::Rfc2136 => {
                anyhow::bail!("RFC 2136 requires server/key_name/key_secret; use POST /api/config")
            }
        };
        cfg.validate_credentials()?;
        Ok(cfg)
    }

    pub fn redacted(&self) -> Self {
        let mut clone = self.clone();
        clone.secret_mut().clear();
        clone
    }

    /// Fill blank secret fields from a previous config of the same provider (for UI partial updates).
    pub fn preserve_blank_secrets(&mut self, prev: &Self) {
        if self.id() == prev.id() && self.secret().trim().is_empty() {
            *self.secret_mut() = prev.secret().to_string();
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
pub enum TransportProto {
    Tcp,
    Udp,
}

impl fmt::Display for TransportProto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp => f.write_str("TCP"),
            Self::Udp => f.write_str("UDP"),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PortProtocol {
    #[default]
    Tcp,
    Udp,
    Both,
}

impl PortProtocol {
    pub fn transports(self) -> &'static [TransportProto] {
        match self {
            Self::Tcp => &[TransportProto::Tcp],
            Self::Udp => &[TransportProto::Udp],
            Self::Both => &[TransportProto::Tcp, TransportProto::Udp],
        }
    }

    pub fn includes_tcp(self) -> bool {
        matches!(self, Self::Tcp | Self::Both)
    }

    pub fn includes_udp(self) -> bool {
        matches!(self, Self::Udp | Self::Both)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct UpnpConfig {
    pub enabled: bool,
    pub protocol: PortProtocol,
    pub external_port: u16,
    pub local_port: u16,
    pub lease_secs: u32,
    pub description: String,
}

impl Default for UpnpConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            protocol: PortProtocol::Tcp,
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

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DeployConfig {
    pub deploy_hook: Option<String>,
    pub reload_hook: Option<String>,
    pub check_local_port: bool,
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
        Self { op_timeout_secs: 5, ip_check_secs: 120, upnp_renew_secs: 1500, acme_check_secs: 43200 }
    }
}

impl TimingConfig {
    pub fn op_timeout(&self) -> Duration { Duration::from_secs(self.op_timeout_secs.max(1)) }
    pub fn dns_poll_interval(&self) -> Duration { Duration::from_secs(self.op_timeout_secs.clamp(1, 3)) }
    pub fn dns_poll_timeout(&self) -> Duration { Duration::from_secs((self.op_timeout_secs * 24).max(5)) }
    pub fn port_wait_timeout(&self) -> Duration { Duration::from_secs((self.op_timeout_secs * 6).max(3)) }
    pub fn hook_timeout(&self) -> Duration { Duration::from_secs((self.op_timeout_secs * 12).max(15)) }
}

#[derive(Clone, Debug, Serialize)]
pub struct ProviderGuide {
    pub id: ProviderId,
    pub display_name: &'static str,
    pub token_url: &'static str,
    pub fields: &'static [&'static str],
    pub hints: &'static [&'static str],
}

pub fn all_provider_guides() -> Vec<ProviderGuide> {
    vec![
        ProviderGuide {
            id: ProviderId::Cloudflare,
            display_name: "Cloudflare",
            token_url: CLOUDFLARE_TOKEN_DEEP_LINK,
            fields: &["api_token"],
            hints: &[
                "点 ! 已自动预填 Zone:Read 与 Zone:DNS:Edit 权限",
                "登录后点 Continue to summary -> Create Token 并复制",
            ],
        },
        ProviderGuide {
            id: ProviderId::AliDns,
            display_name: "阿里云 DNS (AliDNS)",
            token_url: "https://ram.console.aliyun.com/users",
            fields: &["access_key", "secret_key"],
            hints: &["新建 RAM 子账号，勾选永久 AccessKey，授 AliyunDNSFullAccess"],
        },
        ProviderGuide {
            id: ProviderId::TencentCloud,
            display_name: "腾讯云 DNS (DNSPod CAM)",
            token_url: "https://console.cloud.tencent.com/cam/capi",
            fields: &["secret_id", "secret_key"],
            hints: &["使用腾讯云 CAM SecretId/SecretKey（非旧 DNSPod Token），授 QcloudDNSPodFullAccess"],
        },
        ProviderGuide {
            id: ProviderId::Route53,
            display_name: "AWS Route53",
            token_url: "https://console.aws.amazon.com/iam/home#/users",
            fields: &["access_key", "secret_key", "region"],
            hints: &["新建 IAM 用户并附加 AmazonRoute53FullAccess"],
        },
        ProviderGuide {
            id: ProviderId::Rfc2136,
            display_name: "自建 DNS (RFC 2136 TSIG)",
            token_url: "https://datatracker.ietf.org/doc/html/rfc2136",
            fields: &["server", "key_name", "key_secret", "algorithm"],
            hints: &["填写权威 DNS 地址与 TSIG Key"],
        },
    ]
}

pub fn match_provider_by_ns_hosts(ns_hosts: &[String]) -> Option<ProviderId> {
    ns_hosts.iter().find_map(|raw| {
        let h = raw.trim_end_matches('.').to_ascii_lowercase();
        if h.ends_with(".cloudflare.com") {
            Some(ProviderId::Cloudflare)
        } else if h.ends_with(".alidns.com") || h.ends_with(".hichina.com") {
            Some(ProviderId::AliDns)
        } else if h.ends_with(".dnspod.net") || h.ends_with(".dnsv1.com") {
            Some(ProviderId::TencentCloud)
        } else if h.contains(".awsdns-") {
            Some(ProviderId::Route53)
        } else {
            None
        }
    })
}
