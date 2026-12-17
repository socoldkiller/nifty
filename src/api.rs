use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::sse::{Event, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio_stream::wrappers::{BroadcastStream, WatchStream};
use tokio_stream::{Stream, StreamExt};
use tokio_util::sync::CancellationToken;

use crate::config::{ChallengeMode, Config, DnsProviderConfig, PortProtocol, ProviderId, all_provider_guides};
use crate::state::EventBus;
use crate::supervisor::SupervisorRuntime;
use crate::workers::dns::{build_dns_updater, detect_provider_by_ns, zone_origin};
use crate::workers::network::{NetworkWorker, run_one_shot_check};

const UI_HTML: &str = include_str!("../assets/ui.html");

pub struct ApiState {
    pub bus: EventBus,
    pub config_path: PathBuf,
    net: RwLock<Option<Arc<NetworkWorker>>>,
    cfg: RwLock<Option<Config>>,
    runtime: RwLock<Option<Arc<SupervisorRuntime>>>,
    daemon_mode: bool,
    http: reqwest::Client,
}

impl ApiState {
    pub fn new(
        bus: EventBus,
        config_path: PathBuf,
        cfg: Option<Config>,
        net: Option<Arc<NetworkWorker>>,
        daemon_mode: bool,
    ) -> Self {
        let http = reqwest::Client::builder().timeout(Duration::from_secs(8)).build().unwrap_or_default();
        Self {
            bus,
            config_path,
            net: RwLock::new(net),
            cfg: RwLock::new(cfg),
            runtime: RwLock::new(None),
            daemon_mode,
            http,
        }
    }

    pub fn set_network(&self, net: Arc<NetworkWorker>) {
        *self.net.write().unwrap() = Some(net);
    }

    pub fn set_network_opt(&self, net: Option<Arc<NetworkWorker>>) {
        *self.net.write().unwrap() = net;
    }

    pub fn set_runtime(&self, runtime: Arc<SupervisorRuntime>) {
        *self.runtime.write().unwrap() = Some(runtime);
    }
}

pub fn build_router(state: ApiState) -> Router {
    build_router_shared(Arc::new(state))
}

pub fn build_router_shared(state: Arc<ApiState>) -> Router {
    Router::new()
        .route("/", get(|| async { Html(UI_HTML) }))
        .route("/api/tasks", get(|State(st): State<Arc<ApiState>>| async move { Json(st.bus.snapshot()) }))
        .route("/api/events", get(sse_events))
        .route("/api/check", post(trigger_check))
        .route("/api/providers", get(|| async { Json(all_provider_guides()) }))
        .route("/api/detect-ns", post(api_detect_ns))
        .route("/api/verify-dns", post(api_verify_dns))
        .route("/api/setup", post(api_setup))
        .route("/api/config", get(get_config).post(save_config))
        .layer(middleware::from_fn(loopback_guard))
        .with_state(state)
}

fn json_err(status: StatusCode, msg: impl Into<String>) -> Response {
    (status, Json(serde_json::json!({ "ok": false, "error": msg.into() }))).into_response()
}

fn is_loopback_authority(raw: &str) -> bool {
    let s = raw.trim();
    let host = if let Some(rest) = s.strip_prefix('[') {
        let Some((h, tail)) = rest.split_once(']') else { return false; };
        if !tail.is_empty() && !tail.strip_prefix(':').is_some_and(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())) {
            return false;
        }
        h
    } else if let Some((h, port)) = s.rsplit_once(':') {
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        h
    } else {
        s
    };
    !host.is_empty() && (host.eq_ignore_ascii_case("localhost") || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()))
}

fn origin_is_loopback(origin: &str) -> bool {
    let Some(auth) = origin.strip_prefix("http://").or_else(|| origin.strip_prefix("https://")) else {
        return false;
    };
    !auth.contains(['/', '@', '?', '#']) && is_loopback_authority(auth)
}

async fn loopback_guard(req: Request<Body>, next: Next) -> Response {
    let mut hosts = req.headers().get_all(header::HOST).iter();
    if let Some(first) = hosts.next() {
        if hosts.next().is_some() || !first.to_str().ok().is_some_and(is_loopback_authority) {
            return json_err(StatusCode::FORBIDDEN, "forbidden Host header (loopback only)");
        }
    } else if let Some(auth) = req.uri().authority()
        && !is_loopback_authority(auth.as_str())
    {
        return json_err(StatusCode::FORBIDDEN, "forbidden authority (loopback only)");
    }
    if req.headers().get_all(header::ORIGIN).iter().any(|o| !o.to_str().ok().is_some_and(origin_is_loopback)) {
        return json_err(StatusCode::FORBIDDEN, "forbidden Origin header (loopback only)");
    }
    if let Some(sfs) = req.headers().get("sec-fetch-site")
        && !sfs.to_str().ok().is_some_and(|v| matches!(v, "same-origin" | "same-site" | "none"))
    {
        return json_err(StatusCode::FORBIDDEN, "forbidden cross-site request");
    }
    next.run(req).await
}

/// Resolve and bind a control-plane listener strictly on a loopback address (`127.0.0.1` / `::1`).
pub async fn bind_loopback(bind: &str) -> Result<TcpListener> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host(bind)
        .await
        .with_context(|| format!("resolve control API bind address {bind}"))?
        .collect();
    ensure!(!addrs.is_empty(), "bind address {bind} resolved to no addresses");
    for addr in &addrs {
        ensure!(
            addr.ip().is_loopback(),
            "refusing non-loopback control API bind address {addr}; only loopback (127.0.0.1 / ::1) is allowed"
        );
    }
    TcpListener::bind(addrs.as_slice()).await.with_context(|| format!("bind loopback control API on {bind}"))
}

pub async fn serve_listener(listener: TcpListener, state: Arc<ApiState>, cancel: CancellationToken) -> Result<()> {
    tracing::info!("control & SSE API listening on http://{}", listener.local_addr()?);
    axum::serve(listener, build_router_shared(state))
        .with_graceful_shutdown(async move { cancel.cancelled().await })
        .await?;
    Ok(())
}

pub async fn serve_loopback(bind: &str, state: ApiState, cancel: CancellationToken) -> Result<()> {
    serve_listener(bind_loopback(bind).await?, Arc::new(state), cancel).await
}

async fn sse_events(
    State(st): State<Arc<ApiState>>,
) -> Sse<impl Stream<Item = std::result::Result<Event, Infallible>>> {
    let rx = st.bus.subscribe();
    let snaps = WatchStream::new(st.bus.subscribe_snapshot()).filter_map(|s| {
        Some(Ok(Event::default().event("snapshot").data(serde_json::to_string(&s).ok()?)))
    });
    let updates = BroadcastStream::new(rx).filter_map(|m| {
        Some(Ok(Event::default().event("task_event").data(serde_json::to_string(&m.ok()?).ok()?)))
    });
    Sse::new(snaps.merge(updates))
        .keep_alive(KeepAlive::new().interval(Duration::from_secs(15)).text("ping"))
}

async fn trigger_check(State(st): State<Arc<ApiState>>) -> Response {
    let net = st.net.read().unwrap().clone();
    let cfg = st.cfg.read().unwrap().clone().unwrap_or_default();
    let report = match net {
        Some(n) => Ok(n.check_now().await),
        None => run_one_shot_check(&cfg).await.inspect(|r| st.bus.set_check(r.clone())),
    };
    match report {
        Ok(r) => (StatusCode::OK, Json(serde_json::json!(r))).into_response(),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
struct DetectReq { domain: String }

async fn api_detect_ns(Json(req): Json<DetectReq>) -> Response {
    match detect_provider_by_ns(&req.domain).await {
        Ok(r) => (StatusCode::OK, Json(serde_json::json!(r))).into_response(),
        Err(e) => json_err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

#[derive(Deserialize)]
struct VerifyReq { domain: String, dns: DnsProviderConfig }

#[derive(Serialize)]
struct VerifyResp { ok: bool, message: String }

async fn api_verify_dns(State(st): State<Arc<ApiState>>, Json(mut req): Json<VerifyReq>) -> Json<VerifyResp> {
    if let Some(prev) = st.cfg.read().unwrap().as_ref().and_then(|c| c.dns.as_ref()) {
        req.dns.preserve_blank_secrets(prev);
    }
    if let Err(e) = build_dns_updater(&req.dns) {
        return Json(VerifyResp { ok: false, message: format!("凭证无效: {e}") });
    }
    if let DnsProviderConfig::Cloudflare { api_token } = &req.dns {
        return Json(verify_cf(&st.http, api_token, &req.domain).await);
    }
    Json(VerifyResp { ok: true, message: "凭证格式通过（权限将在首次 DNS 写入时核验）".into() })
}

async fn verify_cf(client: &reqwest::Client, token: &str, domain: &str) -> VerifyResp {
    let Ok(resp) = client
        .get("https://api.cloudflare.com/client/v4/user/tokens/verify")
        .bearer_auth(token)
        .send()
        .await
    else {
        return VerifyResp { ok: false, message: "无法连接 Cloudflare API".into() };
    };
    if resp.json::<serde_json::Value>().await.ok().and_then(|v| v["success"].as_bool()) != Some(true) {
        return VerifyResp { ok: false, message: "Cloudflare Token 无效，请点感叹号重新生成".into() };
    }
    let zone = zone_origin(domain);
    if let Ok(r) = client
        .get("https://api.cloudflare.com/client/v4/zones")
        .query(&[("name", zone.as_str())])
        .bearer_auth(token)
        .send()
        .await
        && let Ok(v) = r.json::<serde_json::Value>().await
    {
        if v["success"].as_bool() != Some(true) {
            return VerifyResp { ok: false, message: "缺少 Zone:Read 权限，请用感叹号预填模板重新生成".into() };
        }
        if v["result"].as_array().is_none_or(Vec::is_empty) {
            return VerifyResp { ok: false, message: format!("Token 有效但未找到域名区域 {zone}") };
        }
        return VerifyResp { ok: true, message: format!("Cloudflare 验权通过，已匹配区域 {zone}") };
    }
    VerifyResp { ok: true, message: "Cloudflare Token 有效".into() }
}

async fn get_config(State(st): State<Arc<ApiState>>) -> impl IntoResponse {
    let existing = st.cfg.read().unwrap().clone();
    Json(serde_json::json!({
        "exists": existing.is_some(),
        "daemon_mode": st.daemon_mode,
        "config": existing.unwrap_or_default().redacted(),
    }))
}

fn merge_json(base: &mut serde_json::Value, patch: serde_json::Value) {
    if let (serde_json::Value::Object(b), serde_json::Value::Object(p)) = (&mut *base, &patch) {
        for (k, v) in p {
            match b.get_mut(k) {
                Some(ex) if ex.is_object() && v.is_object()
                    && ex.get("provider") == v.get("provider")
                    && ex.get("mode") == v.get("mode") =>
                {
                    merge_json(ex, v.clone());
                }
                _ => { b.insert(k.clone(), v.clone()); }
            }
        }
    } else {
        *base = patch;
    }
}

#[derive(Deserialize)]
struct SetupReq {
    domain: String,
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    key_id: Option<String>,
    #[serde(default)]
    provider: Option<ProviderId>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    external_port: Option<u16>,
    #[serde(default)]
    protocol: Option<PortProtocol>,
    #[serde(default)]
    http01_port: Option<u16>,
    #[serde(default)]
    wildcard: bool,
    #[serde(default)]
    staging: Option<bool>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    reload_hook: Option<String>,
    #[serde(default)]
    upnp_enabled: Option<bool>,
    #[serde(default)]
    verify: Option<bool>,
}

/// Minimal one-shot service onboarding:
/// - `{"domain", "key"}` -> auto-detects DNS provider via NS and runs `dns01` + DDNS;
/// - `{"domain"}` (no `key`) -> automatically selects `http01_standalone` without DNS credentials.
async fn api_setup(State(st): State<Arc<ApiState>>, Json(req): Json<SetupReq>) -> Response {
    let raw_domain = req.domain.trim().trim_end_matches('.').to_ascii_lowercase();
    let wildcard = req.wildcard || raw_domain.starts_with("*.");
    let base = raw_domain.trim_start_matches("*.");
    if base.is_empty() {
        return json_err(StatusCode::BAD_REQUEST, "domain must not be empty");
    }

    let upnp_enabled = req.upnp_enabled.unwrap_or(true);
    let key = req.key.as_deref().map(str::trim).filter(|s| !s.is_empty());
    let (challenge, provider, dns) = if let Some(key) = key {
        let provider = match req.provider {
            Some(p) => p,
            None => match detect_provider_by_ns(base).await.ok().and_then(|r| r.provider) {
                Some(p) => p,
                None if req.key_id.is_none() && !key.contains(':') => ProviderId::Cloudflare,
                None => {
                    return json_err(
                        StatusCode::BAD_REQUEST,
                        "无法从 NS 自动识别 DNS 服务商，请显式指定 provider (cloudflare/ali_dns/tencent_cloud/route53)",
                    );
                }
            },
        };
        let dns = match DnsProviderConfig::from_key(provider, key, req.key_id.as_deref()) {
            Ok(d) => d,
            Err(e) => return json_err(StatusCode::BAD_REQUEST, e.to_string()),
        };
        if let Err(e) = build_dns_updater(&dns) {
            return json_err(StatusCode::BAD_REQUEST, format!("凭证无效: {e}"));
        }
        if req.verify.unwrap_or(true)
            && let DnsProviderConfig::Cloudflare { api_token } = &dns
        {
            let vr = verify_cf(&st.http, api_token, base).await;
            if !vr.ok {
                return json_err(StatusCode::BAD_REQUEST, vr.message);
            }
        }
        (ChallengeMode::Dns01, Some(provider), Some(dns))
    } else {
        if wildcard {
            return json_err(
                StatusCode::BAD_REQUEST,
                "通配符域名必须提供 DNS key 以使用 DNS-01（HTTP-01 不支持通配符）",
            );
        }
        let http01_port = req.http01_port.unwrap_or(if upnp_enabled { 0 } else { 80 });
        (ChallengeMode::Http01Standalone { local_port: http01_port }, None, None)
    };

    let mut cfg = st.cfg.read().unwrap().clone()
        .or_else(|| Config::load_unvalidated_if_exists(&st.config_path).ok().flatten())
        .unwrap_or_default();
    cfg.domains = if wildcard { vec![base.to_string(), format!("*.{base}")] } else { vec![base.to_string()] };
    cfg.challenge = challenge;
    cfg.dns = dns;
    let local_port = req.port.unwrap_or(443);
    cfg.upnp.enabled = upnp_enabled;
    cfg.upnp.protocol = req.protocol.unwrap_or(PortProtocol::Tcp);
    cfg.upnp.local_port = local_port;
    cfg.upnp.external_port = req.external_port.or(req.port).unwrap_or(443);
    cfg.acme.staging = req.staging.unwrap_or(false);
    if req.email.is_some() { cfg.acme.email = req.email; }
    if req.reload_hook.is_some() { cfg.deploy.reload_hook = req.reload_hook; }
    cfg.deploy.check_local_port = false;

    if let Err(e) = cfg.save(&st.config_path) {
        return json_err(StatusCode::BAD_REQUEST, e.to_string());
    }
    *st.cfg.write().unwrap() = Some(cfg.clone());

    let runtime = st.runtime.read().unwrap().clone();
    let applied = if let Some(rt) = runtime {
        if let Err(e) = rt.apply(cfg.clone()).await {
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
        }
        true
    } else {
        false
    };

    (StatusCode::OK, Json(serde_json::json!({
        "ok": true,
        "challenge": cfg.challenge,
        "provider": provider,
        "domains": cfg.domains,
        "external_port": cfg.upnp.external_port,
        "local_port": cfg.upnp.local_port,
        "protocol": cfg.upnp.protocol,
        "staging": cfg.acme.staging,
        "applied": applied,
        "restart_required": st.daemon_mode && !applied,
        "path": st.config_path,
    }))).into_response()
}

async fn save_config(State(st): State<Arc<ApiState>>, Json(patch): Json<serde_json::Value>) -> Response {
    let prev = st.cfg.read().unwrap().clone()
        .or_else(|| Config::load_if_exists(&st.config_path).ok().flatten());
    let mut base = serde_json::to_value(prev.clone().unwrap_or_default()).unwrap_or_default();
    merge_json(&mut base, patch);
    let mut cfg: Config = match serde_json::from_value(base) {
        Ok(c) => c,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, format!("配置格式错误: {e}")),
    };
    if let (Some(dns), Some(old)) = (&mut cfg.dns, prev.as_ref().and_then(|c| c.dns.as_ref())) {
        dns.preserve_blank_secrets(old);
    }
    match cfg.save(&st.config_path) {
        Ok(()) => {
            *st.cfg.write().unwrap() = Some(cfg.clone());
            let runtime = st.runtime.read().unwrap().clone();
            let applied = if let Some(rt) = runtime {
                if let Err(e) = rt.apply(cfg).await {
                    return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
                }
                true
            } else {
                false
            };
            (StatusCode::OK, Json(serde_json::json!({
                "ok": true,
                "path": st.config_path,
                "applied": applied,
                "restart_required": st.daemon_mode && !applied,
            }))).into_response()
        }
        Err(e) => json_err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}
