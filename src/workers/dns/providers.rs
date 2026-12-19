//! Built-in DNS backends shared by DNS-01, DDNS and the setup form.
use std::fmt;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::Engine;
use dns_update::providers::{self, route53::Route53Config};
use dns_update::{DnsUpdater, TsigAlgorithm};
use serde::{Deserialize, Serialize};

const DEFAULT_TSIG: &str = "hmac-sha256";
const TIMEOUT: Option<Duration> = Some(Duration::from_secs(15));
pub const CLOUDFLARE_TOKEN_DEEP_LINK: &str = "https://dash.cloudflare.com/profile/api-tokens?permissionGroupKeys=%5B%7B%22key%22%3A%22zone%22%2C%22type%22%3A%22read%22%7D%2C%7B%22key%22%3A%22zone_dns%22%2C%22type%22%3A%22edit%22%7D%5D&accountId=*&zoneId=all&name=Nifty";

#[derive(Clone, Copy, Debug, Serialize)]
pub struct DnsProviderGuide {
    pub id: DnsProviderId,
    pub display_name: &'static str,
    pub token_url: &'static str,
    pub fields: &'static [&'static str],
    pub hints: &'static [&'static str],
}

fn parse_rfc2136_tsig<'a>(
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
        "" | DEFAULT_TSIG => TsigAlgorithm::HmacSha256,
        "hmac-sha512" => TsigAlgorithm::HmacSha512,
        "hmac-sha384" => TsigAlgorithm::HmacSha384,
        "hmac-sha1" => TsigAlgorithm::HmacSha1,
        other => bail!("unsupported RFC 2136 TSIG algorithm: {other:?}"),
    };
    Ok((srv, name, key_bytes, alg))
}

// One entry describes both the typed configuration and its setup form.
// Only fields in "keys" are non-secret required strings.
macro_rules! dns_providers {
    ($($id:ident $(as $alias:literal)? ($name:literal, $url:expr) {
        keys: [$($key:ident),*], secrets: [$secret:ident $(, $more:ident)*],
        $(optional $opt:ident: $ty:ty = $default:tt,)*
        $(bind: [$($target:ident),+],)?
        $(ttl: $ttl:literal,)?
        $(txt_only: $txt_only:literal,)?
        $(ns: |$host:ident| $matches:expr,)?
        $(hint: $hint:literal,)?
        $(validate($field:ident): $validate:expr,)?
        build: $build:expr,
    })+) => {
        #[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, Hash)]
        #[serde(rename_all = "snake_case")]
        pub enum DnsProviderId { $($(#[serde(alias = $alias)])? $id),+ }

        impl DnsProviderId {
            pub fn txt_only(self) -> bool {
                match self { $($(Self::$id => $txt_only,)?) + _ => false }
            }
        }

        #[derive(Clone, Serialize, Deserialize)]
        #[serde(tag = "provider", rename_all = "snake_case")]
        pub enum DnsProviderConfig {
            $($(#[serde(alias = $alias)])? $id {
                $($key: String,)* $secret: String, $($more: String,)*
                $(#[serde(default)] $opt: $ty,)*
            }),+
        }

        impl DnsProviderConfig {
            pub fn id(&self) -> DnsProviderId {
                match self { $(Self::$id { .. } => DnsProviderId::$id),+ }
            }

            pub fn min_ttl(&self) -> u32 {
                match self { $($(Self::$id { .. } => $ttl,)?) + _ => 60 }
            }

            pub(crate) fn clear_secrets(&mut self) {
                match self {
                    $(Self::$id { $secret, $($more,)* .. } => {
                        $secret.clear();
                        $($more.clear();)*
                    }),+
                }
            }

            pub fn preserve_blank_secrets(&mut self, prev: &Self) {
                match self {
                    $(Self::$id { $secret, $($more,)* $($($target,)+)? .. } => {
                        let fields = [$secret, $($more,)*];
                        // Never forward stored credentials to a different server.
                        $(let target = ($(&*$target,)+);)?
                        let Self::$id { $secret, $($more,)* $($($target,)+)? .. } = prev else { return };
                        $(if target != ($($target,)+) { return; })?
                        for (field, previous) in fields.into_iter().zip([$secret, $($more,)*]) {
                            if field.trim().is_empty() { field.clone_from(previous); }
                        }
                    }),+
                }
            }

            pub fn validate_credentials(&self) -> Result<()> {
                match self {
                    $(Self::$id { $($key,)* $secret, $($more,)* $($field,)? .. } => {
                        for (name, value) in [$( (stringify!($key), $key), )*
                            (stringify!($secret), $secret), $( (stringify!($more), $more), )*] {
                            ensure!(!value.trim().is_empty(), "{name} must not be empty");
                        }
                        $($validate?;)?
                    }),+
                }
                Ok(())
            }
        }

        pub fn build_dns_updater(cfg: &DnsProviderConfig) -> Result<DnsUpdater> {
            match cfg {
                $(DnsProviderConfig::$id {
                    $($key,)* $secret, $($more,)* $($opt,)*
                } => $build),+
            }.with_context(|| format!("initialize {:?} DNS provider", cfg.id()))
        }

        pub fn match_provider_by_ns_hosts(hosts: &[String]) -> Option<DnsProviderId> {
            hosts.iter().find_map(|raw| {
                let host = raw.trim_end_matches('.').to_ascii_lowercase();
                $($({
                    let $host = host.as_str();
                    if $matches { return Some(DnsProviderId::$id); }
                })?)+
                None
            })
        }

        pub fn all_provider_guides() -> &'static [DnsProviderGuide] {
            &[$(DnsProviderGuide {
                id: DnsProviderId::$id, display_name: $name, token_url: $url,
                fields: &[$(stringify!($key),)* stringify!($secret), $(stringify!($more),)* $(stringify!($opt),)*],
                hints: &[$($hint)?],
            }),+]
        }

        pub(crate) fn provider_forms() -> impl Serialize {
            #[derive(Serialize)]
            struct Form {
                #[serde(flatten)]
                guide: DnsProviderGuide,
                secret: &'static str,
                secrets: &'static [&'static str],
                defaults: serde_json::Value,
                txt_only: bool,
            }
            all_provider_guides().iter().map(|&guide| match guide.id {
                $(DnsProviderId::$id => Form {
                    guide, secret: stringify!($secret),
                    secrets: &[stringify!($secret), $(stringify!($more),)*],
                    defaults: serde_json::json!({ $( (stringify!($opt)): $default, )* }),
                    txt_only: guide.id.txt_only(),
                }),+
            }).collect::<Vec<_>>()
        }
    }
}

dns_providers! {
    Cloudflare("Cloudflare", CLOUDFLARE_TOKEN_DEEP_LINK) {
        keys: [], secrets: [api_token],
        ns: |h| h.ends_with(".cloudflare.com"),
        hint: "Click ! to prefill Zone:Read + Zone:DNS:Edit permissions, then create and copy the token.",
        build: DnsUpdater::new_cloudflare(api_token, TIMEOUT),
    }
    AliDns as "alidns"("Alibaba Cloud DNS (AliDNS)", "https://ram.console.aliyun.com/users") {
        keys: [access_key], secrets: [secret_key],
        optional region: Option<String> = null,
        ttl: 600, ns: |h| h.ends_with(".alidns.com") || h.ends_with(".hichina.com"),
        hint: "Create a RAM user and grant AliyunDNSFullAccess.",
        build: DnsUpdater::new_alidns(
            access_key, secret_key, region.as_deref(), None::<&str>, None::<&str>, TIMEOUT,
        ),
    }
    TencentCloud as "tencentcloud"("Tencent Cloud DNS (DNSPod CAM)", "https://console.cloud.tencent.com/cam/capi") {
        keys: [secret_id], secrets: [secret_key],
        optional region: Option<String> = null,
        ttl: 600, ns: |h| h.ends_with(".dnspod.net") || h.ends_with(".dnsv1.com"),
        hint: "Use a Tencent Cloud CAM SecretId/SecretKey with QcloudDNSPodFullAccess.",
        build: DnsUpdater::new_tencentcloud(secret_id, secret_key, region.as_deref(), None::<&str>, TIMEOUT),
    }
    Route53("AWS Route53", "https://console.aws.amazon.com/iam/home#/users") {
        keys: [access_key], secrets: [secret_key],
        optional region: Option<String> = null,
        ns: |h| h.contains(".awsdns-"),
        hint: "Create an IAM user and attach AmazonRoute53FullAccess.",
        build: DnsUpdater::new_route53(Route53Config {
            access_key_id: access_key.clone(), secret_access_key: secret_key.clone(),
            region: region.clone(), session_token: None, hosted_zone_id: None,
            private_zone_only: None, endpoint: None,
        }),
    }
    Rfc2136("Self-Hosted DNS (RFC 2136 TSIG)", "https://datatracker.ietf.org/doc/html/rfc2136") {
        keys: [server, key_name], secrets: [key_secret],
        optional algorithm: String = DEFAULT_TSIG,
        bind: [server],
        hint: "Enter the authoritative DNS server address and TSIG key.",
        validate(algorithm): parse_rfc2136_tsig(server, key_name, key_secret, algorithm),
        build: {
            let (srv, name, key_bytes, alg) = parse_rfc2136_tsig(server, key_name, key_secret, algorithm)?;
            DnsUpdater::new_rfc2136_tsig(srv, name, key_bytes, alg)
        },
    }
    ArvanCloud as "arvancloud"("ArvanCloud", "https://www.arvancloud.ir/") {
        keys: [], secrets: [api_key],
        build: DnsUpdater::new_arvancloud(api_key, TIMEOUT),
    }
    Autodns("AutoDNS", "https://www.internetx.com/") {
        keys: [username], secrets: [password],
        optional context: Option<String> = null,
        build: DnsUpdater::new_autodns(
            username, password, context.as_deref().map(str::parse).transpose().context("invalid AutoDNS context")?, TIMEOUT,
        ),
    }
    AzureDns as "azuredns"("Azure DNS", "https://azure.microsoft.com/services/dns/") {
        keys: [tenant_id, client_id, subscription_id, resource_group], secrets: [client_secret],
        optional environment: Option<String> = null,
        bind: [environment, tenant_id],
        hint: "environment accepts public, china, or usgovernment.",
        build: DnsUpdater::new_azuredns(providers::azuredns::AzureDnsConfig {
            tenant_id: tenant_id.clone(), client_id: client_id.clone(),
            subscription_id: subscription_id.clone(), resource_group: resource_group.clone(),
            client_secret: client_secret.clone(),
            environment: providers::azuredns::AzureEnvironment::from_str_lossy(environment.as_deref().unwrap_or("public")),
            request_timeout: TIMEOUT,
        }),
    }
    BaiduCloud as "baiducloud"("Baidu Cloud DNS", "https://cloud.baidu.com/product/dns") {
        keys: [access_key], secrets: [secret_key],
        build: DnsUpdater::new_baiducloud(access_key, secret_key, TIMEOUT),
    }
    BluecatV2 as "bluecatv2"("BlueCat Address Manager v2", "https://www.bluecatnetworks.com/") {
        keys: [server_url, username, config_name, view_name], secrets: [password],
        optional skip_deploy: bool = false,
        bind: [server_url],
        hint: "Set server_url to a trusted BlueCat server address.",
        build: DnsUpdater::new_bluecatv2(providers::bluecatv2::BluecatV2Config {
            server_url: server_url.clone(), username: username.clone(),
            config_name: config_name.clone(), view_name: view_name.clone(),
            password: password.clone(), skip_deploy: *skip_deploy, request_timeout: TIMEOUT,
        }),
    }
    Bunny("Bunny DNS", "https://bunny.net/dns/") {
        keys: [], secrets: [api_key],
        build: DnsUpdater::new_bunny(api_key, TIMEOUT),
    }
    ClouDns as "cloudns"("ClouDNS", "https://www.cloudns.net/") {
        keys: [auth_id], secrets: [auth_password],
        optional sub_account: bool = false,
        hint: "For a sub-account, enter the sub-account ID and enable sub_account.",
        build: DnsUpdater::new_cloudns(
            (!*sub_account).then_some(auth_id), sub_account.then_some(auth_id), auth_password, TIMEOUT,
        ),
    }
    Constellix("Constellix", "https://constellix.com/") {
        keys: [], secrets: [api_key, secret_key],
        build: DnsUpdater::new_constellix(api_key, secret_key, TIMEOUT),
    }
    Contabo("Contabo", "https://contabo.com/") {
        keys: [client_id, api_user], secrets: [client_secret, api_password],
        build: DnsUpdater::new_contabo(
            client_id, client_secret, api_user, api_password, TIMEOUT,
        ),
    }
    Cpanel("cPanel", "https://cpanel.net/") {
        keys: [base_url, username], secrets: [token],
        bind: [base_url],
        build: DnsUpdater::new_cpanel(base_url, username, token, TIMEOUT),
    }
    Ddnss("DDNSS.de", "https://ddnss.de/") {
        keys: [], secrets: [key],
        txt_only: true,
        build: DnsUpdater::new_ddnss(key, TIMEOUT),
    }
    Desec("deSEC", "https://desec.io/") {
        keys: [], secrets: [auth_token],
        ttl: 3600,
        build: DnsUpdater::new_desec(auth_token, TIMEOUT),
    }
    DigitalOcean as "digitalocean"("DigitalOcean", "https://www.digitalocean.com/products/networking/dns") {
        keys: [], secrets: [auth_token],
        build: DnsUpdater::new_digitalocean(auth_token, TIMEOUT),
    }
    Dnsimple("DNSimple", "https://dnsimple.com/") {
        keys: [account_id], secrets: [auth_token],
        build: DnsUpdater::new_dnsimple(auth_token, account_id, TIMEOUT),
    }
    DnsMadeEasy as "dnsmadeeasy"("DNS Made Easy", "https://dnsmadeeasy.com/") {
        keys: [], secrets: [api_key, api_secret],
        build: DnsUpdater::new_dnsmadeeasy(api_key, api_secret, TIMEOUT),
    }
    Domeneshop("Domeneshop", "https://domene.shop/") {
        keys: [], secrets: [api_token, api_secret],
        build: DnsUpdater::new_domeneshop(api_token, api_secret, TIMEOUT),
    }
    Dreamhost("DreamHost", "https://www.dreamhost.com/") {
        keys: [], secrets: [api_key],
        build: DnsUpdater::new_dreamhost(api_key, TIMEOUT),
    }
    DuckDns as "duckdns"("DuckDNS", "https://www.duckdns.org/") {
        keys: [], secrets: [token],
        txt_only: true,
        build: DnsUpdater::new_duckdns(token, TIMEOUT),
    }
    Dynu("Dynu", "https://www.dynu.com/") {
        keys: [], secrets: [api_key],
        build: DnsUpdater::new_dynu(api_key, TIMEOUT),
    }
    EasyDns as "easydns"("EasyDNS", "https://www.easydns.com/") {
        keys: [], secrets: [token, key],
        build: DnsUpdater::new_easydns(token, key, TIMEOUT),
    }
    EdgeDns as "edgedns"("Akamai Edge DNS", "https://www.akamai.com/products/edge-dns") {
        keys: [host], secrets: [client_token, client_secret, access_token],
        optional account_switch_key: Option<String> = null,
        bind: [host],
        build: DnsUpdater::new_edgedns(providers::edgedns::EdgeDnsConfig {
            host: host.clone(), client_token: client_token.clone(),
            client_secret: client_secret.clone(), access_token: access_token.clone(),
            account_switch_key: account_switch_key.clone(), request_timeout: TIMEOUT,
        }),
    }
    Exoscale("Exoscale", "https://www.exoscale.com/") {
        keys: [], secrets: [api_key, api_secret],
        build: DnsUpdater::new_exoscale(api_key, api_secret, TIMEOUT),
    }
    FreeMyIp as "freemyip"("FreeMyIP", "https://freemyip.com/") {
        keys: [], secrets: [token],
        txt_only: true,
        build: DnsUpdater::new_freemyip(token, TIMEOUT),
    }
    GandiV5 as "gandiv5"("Gandi v5", "https://www.gandi.net/") {
        keys: [], secrets: [personal_access_token],
        build: DnsUpdater::new_gandiv5(personal_access_token, TIMEOUT),
    }
    Gcore("Gcore", "https://gcore.com/dns") {
        keys: [], secrets: [api_token],
        build: DnsUpdater::new_gcore(api_token, TIMEOUT),
    }
    Glesys("GleSYS", "https://glesys.com/") {
        keys: [api_user], secrets: [api_key],
        build: DnsUpdater::new_glesys(api_user, api_key, TIMEOUT),
    }
    Godaddy("GoDaddy", "https://www.godaddy.com/") {
        keys: [], secrets: [api_key, api_secret],
        build: DnsUpdater::new_godaddy(api_key, api_secret, TIMEOUT),
    }
    GoogleCloudDns("Google Cloud DNS", "https://cloud.google.com/dns") {
        keys: [project_id], secrets: [service_account_json],
        optional managed_zone: Option<String> = null,
        optional impersonate_service_account: Option<String> = null,
        optional private_zone: bool = false,
        hint: "Paste the service account JSON; managed_zone can be left blank.",
        build: DnsUpdater::new_google_cloud_dns(providers::google_cloud_dns::GoogleCloudDnsConfig {
            project_id: project_id.clone(), service_account_json: service_account_json.clone(),
            managed_zone: managed_zone.clone(),
            impersonate_service_account: impersonate_service_account.clone(),
            private_zone: *private_zone, request_timeout: TIMEOUT,
        }),
    }
    Hetzner("Hetzner DNS", "https://www.hetzner.com/dns-console") {
        keys: [], secrets: [api_token],
        build: DnsUpdater::new_hetzner(api_token, TIMEOUT),
    }
    HostingDe as "hostingde"("hosting.de", "https://www.hosting.de/") {
        keys: [], secrets: [api_key],
        build: DnsUpdater::new_hostingde(api_key, TIMEOUT),
    }
    Hostinger("Hostinger", "https://www.hostinger.com/") {
        keys: [], secrets: [api_token],
        build: DnsUpdater::new_hostinger(api_token, TIMEOUT),
    }
    HuaweiCloud as "huaweicloud"("Huawei Cloud DNS", "https://www.huaweicloud.com/") {
        keys: [access_key, region], secrets: [secret_key],
        hint: "Enter the Huawei Cloud region ID, e.g. cn-north-4.",
        build: DnsUpdater::new_huaweicloud(access_key, secret_key, region, TIMEOUT),
    }
    Hurricane("Hurricane Electric", "https://dns.he.net/") {
        keys: [], secrets: [credentials],
        txt_only: true,
        hint: "Set credentials to a JSON object mapping zone domain names to update tokens.",
        build: DnsUpdater::new_hurricane(
            serde_json::from_str(credentials).context("invalid Hurricane credentials JSON")?, TIMEOUT,
        ),
    }
    IbmCloud as "ibmcloud"("IBM Cloud (SoftLayer)", "https://www.ibm.com/cloud/") {
        keys: [username], secrets: [api_key],
        build: DnsUpdater::new_ibmcloud(username, api_key, TIMEOUT),
    }
    Infoblox("Infoblox NIOS", "https://www.infoblox.com/") {
        keys: [host, username], secrets: [password],
        optional port: Option<String> = null,
        optional wapi_version: Option<String> = null,
        optional dns_view: Option<String> = null,
        bind: [host, port, wapi_version],
        build: DnsUpdater::new_infoblox(providers::infoblox::InfobloxConfig {
            host: host.clone(), username: username.clone(), password: password.clone(),
            port: port.clone(), wapi_version: wapi_version.clone(), dns_view: dns_view.clone(),
            request_timeout: TIMEOUT,
        }),
    }
    Infomaniak("Infomaniak", "https://www.infomaniak.com/") {
        keys: [], secrets: [access_token],
        build: DnsUpdater::new_infomaniak(access_token, TIMEOUT),
    }
    Inwx("INWX", "https://www.inwx.com/") {
        keys: [username], secrets: [password],
        optional sandbox: bool = false,
        build: DnsUpdater::new_inwx(username, password, *sandbox, TIMEOUT),
    }
    Ionos("IONOS", "https://www.ionos.com/") {
        keys: [], secrets: [api_key],
        build: DnsUpdater::new_ionos(api_key, TIMEOUT),
    }
    IonosCloud("IONOS Cloud DNS", "https://docs.ionos.com/cloud/network-services/cloud-dns") {
        keys: [], secrets: [api_token],
        build: DnsUpdater::new_ionos_cloud(api_token, TIMEOUT),
    }
    Ipv64("IPv64", "https://ipv64.net/") {
        keys: [], secrets: [api_key],
        build: DnsUpdater::new_ipv64(api_key, TIMEOUT),
    }
    Joker("Joker", "https://joker.com/") {
        keys: [], secrets: [api_key],
        ttl: 300,
        build: DnsUpdater::new_joker(
            providers::joker::JokerAuth::ApiKey(api_key.clone()), TIMEOUT,
        ),
    }
    Lightsail("AWS Lightsail", "https://aws.amazon.com/lightsail/") {
        keys: [access_key_id], secrets: [secret_access_key],
        optional region: Option<String> = null,
        optional domain: Option<String> = null,
        build: DnsUpdater::new_lightsail(providers::lightsail::LightsailConfig {
            access_key_id: access_key_id.clone(), secret_access_key: secret_access_key.clone(),
            region: region.clone(), domain: domain.clone(), session_token: None,
            request_timeout: TIMEOUT,
        }),
    }
    Linode("Linode", "https://www.linode.com/") {
        keys: [], secrets: [auth_token],
        build: DnsUpdater::new_linode(auth_token, TIMEOUT),
    }
    LuaDns as "luadns"("LuaDNS", "https://www.luadns.com/") {
        keys: [api_username], secrets: [api_token],
        build: DnsUpdater::new_luadns(api_username, api_token, TIMEOUT),
    }
    MythicBeasts as "mythicbeasts"("Mythic Beasts", "https://www.mythic-beasts.com/") {
        keys: [username], secrets: [password],
        build: DnsUpdater::new_mythicbeasts(username, password, TIMEOUT),
    }
    Namecheap("Namecheap", "https://www.namecheap.com/") {
        keys: [api_user, client_ip], secrets: [api_key],
        optional username: Option<String> = null,
        build: DnsUpdater::new_namecheap(
            api_user, api_key, client_ip, username.as_deref(), TIMEOUT,
        ),
    }
    NameDotCom as "namedotcom"("Name.com", "https://www.name.com/") {
        keys: [username], secrets: [api_token],
        build: DnsUpdater::new_namedotcom(username, api_token, TIMEOUT),
    }
    NameSilo as "namesilo"("NameSilo", "https://www.namesilo.com/") {
        keys: [], secrets: [api_key],
        build: DnsUpdater::new_namesilo(api_key, TIMEOUT),
    }
    Netcup("netcup (CCP API)", "https://www.netcup.com/") {
        keys: [customer_number], secrets: [api_key, api_password],
        build: DnsUpdater::new_netcup(customer_number, api_key, api_password, TIMEOUT),
    }
    NetcupRest("netcup (REST API)", "https://www.netcup.com/") {
        keys: [], secrets: [api_key],
        build: DnsUpdater::new_netcup_rest(api_key, TIMEOUT),
    }
    Netlify("Netlify", "https://www.netlify.com/") {
        keys: [], secrets: [access_token],
        build: DnsUpdater::new_netlify(access_token, TIMEOUT),
    }
    Nifcloud("Nifcloud", "https://pfs.nifcloud.com/") {
        keys: [access_key], secrets: [secret_key],
        build: DnsUpdater::new_nifcloud(access_key, secret_key, TIMEOUT),
    }
    Ns1("NS1", "https://ns1.com/") {
        keys: [], secrets: [api_key],
        build: DnsUpdater::new_ns1(api_key, TIMEOUT),
    }
    OracleCloud as "oraclecloud"("Oracle Cloud DNS", "https://www.oracle.com/cloud/networking/dns/") {
        keys: [tenancy_ocid, user_ocid, fingerprint, region, compartment_ocid], secrets: [private_key_pem],
        hint: "Use an unencrypted PKCS#8 RSA private key.",
        build: DnsUpdater::new_oraclecloud(providers::oraclecloud::OracleCloudConfig {
            tenancy_ocid: tenancy_ocid.clone(), user_ocid: user_ocid.clone(),
            fingerprint: fingerprint.clone(), region: region.clone(),
            compartment_ocid: compartment_ocid.clone(), private_key_pem: private_key_pem.clone(),
            private_key_password: None, request_timeout: TIMEOUT,
        }),
    }
    Ovh("OVH", "https://www.ovh.com/") {
        keys: [], secrets: [application_key, application_secret, consumer_key],
        optional endpoint: Option<String> = null,
        bind: [endpoint],
        hint: "endpoint defaults to ovh-eu; ovh-us and ovh-ca are also supported.",
        build: DnsUpdater::new_ovh(
            application_key, application_secret, consumer_key, endpoint.as_deref().unwrap_or("ovh-eu").parse()?, TIMEOUT,
        ),
    }
    Pdns("PowerDNS Authoritative", "https://doc.powerdns.com/authoritative/http-api/index.html") {
        keys: [], secrets: [api_key],
        optional endpoint: Option<String> = null,
        optional server_name: Option<String> = null,
        bind: [endpoint],
        hint: "endpoint defaults to http://localhost:8081.",
        build: DnsUpdater::new_pdns(
            api_key, endpoint.as_deref(), server_name.as_deref(), TIMEOUT,
        ),
    }
    Plesk("Plesk", "https://www.plesk.com/") {
        keys: [base_url], secrets: [api_key],
        bind: [base_url],
        build: DnsUpdater::new_plesk(base_url, api_key, TIMEOUT),
    }
    Porkbun("Porkbun", "https://porkbun.com/") {
        keys: [], secrets: [api_key, secret_api_key],
        build: DnsUpdater::new_porkbun(api_key, secret_api_key, TIMEOUT),
    }
    Regfish("Regfish", "https://regfish.de/") {
        keys: [], secrets: [api_key],
        build: DnsUpdater::new_regfish(api_key, TIMEOUT),
    }
    Safedns("ANS SafeDNS", "https://www.ans.co.uk/") {
        keys: [], secrets: [auth_token],
        build: DnsUpdater::new_safedns(auth_token, TIMEOUT),
    }
    Scaleway("Scaleway", "https://www.scaleway.com/") {
        keys: [], secrets: [api_token],
        build: DnsUpdater::new_scaleway(api_token, TIMEOUT),
    }
    Selectel("Selectel", "https://selectel.ru/") {
        keys: [username, account_id, project_id], secrets: [password],
        build: DnsUpdater::new_selectel(username, password, account_id, project_id, TIMEOUT),
    }
    SimplyCom as "simplycom"("Simply.com", "https://www.simply.com/") {
        keys: [account_name], secrets: [api_key],
        build: DnsUpdater::new_simplycom(account_name, api_key, TIMEOUT),
    }
    Spaceship("Spaceship", "https://www.spaceship.com/") {
        keys: [], secrets: [api_key, api_secret],
        build: DnsUpdater::new_spaceship(api_key, api_secret, TIMEOUT),
    }
    Transip("TransIP", "https://www.transip.eu/") {
        keys: [login], secrets: [private_key_pem],
        optional global_key: bool = false,
        hint: "Paste the RSA private key and set global_key according to your key settings.",
        build: DnsUpdater::new_transip(login, private_key_pem, *global_key, TIMEOUT),
    }
    UltraDns as "ultradns"("UltraDNS", "https://vercara.com/authoritative-dns") {
        keys: [username], secrets: [password],
        optional endpoint: Option<String> = null,
        bind: [endpoint],
        build: DnsUpdater::new_ultradns(username, password, endpoint.clone(), TIMEOUT),
    }
    Vercel("Vercel", "https://vercel.com/") {
        keys: [], secrets: [auth_token],
        optional team_id: Option<String> = null,
        build: DnsUpdater::new_vercel(auth_token, team_id.as_deref(), TIMEOUT),
    }
    Volcengine("Volcengine DNS", "https://www.volcengine.com/") {
        keys: [access_key], secrets: [secret_key],
        optional region: Option<String> = null,
        build: DnsUpdater::new_volcengine(providers::volcengine::VolcengineConfig {
            access_key: access_key.clone(), secret_key: secret_key.clone(), region: region.clone(),
            host: None, scheme: None, request_timeout: TIMEOUT,
        }),
    }
    Vultr("Vultr", "https://www.vultr.com/") {
        keys: [], secrets: [api_key],
        build: DnsUpdater::new_vultr(api_key, TIMEOUT),
    }
    WebSupport as "websupport"("Websupport", "https://www.websupport.sk/") {
        keys: [], secrets: [api_key, secret],
        build: DnsUpdater::new_websupport(api_key, secret, TIMEOUT),
    }
    Wedos("WEDOS", "https://www.wedos.com/") {
        keys: [], secrets: [api_token],
        hint: "Submitting records also commits all pending changes in the zone.",
        build: DnsUpdater::new_wedos(api_token, TIMEOUT),
    }
    YandexCloud as "yandexcloud"("Yandex Cloud DNS", "https://cloud.yandex.com/services/dns") {
        keys: [folder_id], secrets: [iam_token_b64],
        hint: "Enter the Base64-encoded service account key JSON.",
        build: DnsUpdater::new_yandexcloud(providers::yandexcloud::YandexCloudConfig {
            folder_id: folder_id.clone(), iam_token_b64: iam_token_b64.clone(),
            request_timeout: TIMEOUT,
        }),
    }
    ZoneEu as "zoneeu"("Zone.eu", "https://www.zone.eu/") {
        keys: [username], secrets: [api_key],
        build: DnsUpdater::new_zoneeu(username, api_key, TIMEOUT),
    }
}

impl DnsProviderConfig {
    pub fn redacted(&self) -> Self {
        let mut clone = self.clone();
        clone.clear_secrets();
        clone
    }
}

impl fmt::Debug for DnsProviderConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DnsProviderConfig({:?}, <redacted>)", self.id())
    }
}
