mod admin;

use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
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
use serde::Deserialize;
use tokio::net::TcpListener;
use tokio_stream::wrappers::{BroadcastStream, WatchStream};
use tokio_stream::{Stream, StreamExt};
use tokio_util::sync::CancellationToken;

use crate::config::{Config, is_loopback_authority, is_wildcard_bind};
use crate::events::EventBus;
use crate::supervisor::HotReloadDaemon;
use crate::workers::dns::{detect_provider_by_ns, providers::provider_forms};
use crate::workers::network::run_one_shot_check;

const UI_HTML: &str = include_str!("../assets/ui.html");

pub struct ApiState {
    pub bus: EventBus,
    pub config_path: PathBuf,
    cfg: RwLock<Option<Config>>,
    startup_bind: String,
    runtime: Option<Arc<HotReloadDaemon>>,
    write_lock: tokio::sync::Mutex<()>,
    stop: CancellationToken,
    daemon_mode: bool,
}

impl ApiState {
    pub fn new(
        bus: EventBus,
        config_path: PathBuf,
        cfg: Option<Config>,
        runtime: Option<Arc<HotReloadDaemon>>,
        daemon_mode: bool,
    ) -> Self {
        Self {
            bus,
            config_path,
            startup_bind: cfg.as_ref().map_or_else(
                || Config::default().api_bind,
                |c| c.api_bind.trim().to_owned(),
            ),
            cfg: RwLock::new(cfg),
            runtime,
            write_lock: tokio::sync::Mutex::new(()),
            stop: CancellationToken::new(),
            daemon_mode,
        }
    }
}

pub fn build_router(state: Arc<ApiState>) -> Router {
    routes(state).layer(middleware::from_fn(loopback_guard))
}

fn routes(state: Arc<ApiState>) -> Router {
    Router::new()
        .route("/", get(|| async { Html(UI_HTML) }))
        .route(
            "/api/tasks",
            get(|State(st): State<Arc<ApiState>>| async move { Json(st.bus.snapshot()) }),
        )
        .route("/api/events", get(sse_events))
        .route("/api/check", post(trigger_check))
        .route("/api/providers", get(|| async { Json(provider_forms()) }))
        .route("/api/detect-ns", post(api_detect_ns))
        .route("/api/config", get(get_config).post(save_config))
        .with_state(state)
}

fn json_err(status: StatusCode, msg: impl Into<String>) -> Response {
    (
        status,
        Json(serde_json::json!({ "ok": false, "error": msg.into() })),
    )
        .into_response()
}

fn origin_is_loopback(origin: &str) -> bool {
    origin
        .strip_prefix("http://")
        .or_else(|| origin.strip_prefix("https://"))
        .is_some_and(|a| !a.contains(['/', '?', '#']) && is_loopback_authority(a, false))
}

async fn loopback_guard(req: Request<Body>, next: Next) -> Response {
    let mut hosts = req.headers().get_all(header::HOST).iter();
    if let Some(first) = hosts.next() {
        if hosts.next().is_some()
            || !first
                .to_str()
                .is_ok_and(|h| is_loopback_authority(h, false))
        {
            return json_err(
                StatusCode::FORBIDDEN,
                "forbidden Host header (loopback only)",
            );
        }
    } else if let Some(auth) = req.uri().authority()
        && !is_loopback_authority(auth.as_str(), false)
    {
        return json_err(StatusCode::FORBIDDEN, "forbidden authority (loopback only)");
    }
    if req
        .headers()
        .get_all(header::ORIGIN)
        .iter()
        .any(|o| !o.to_str().is_ok_and(origin_is_loopback))
    {
        return json_err(
            StatusCode::FORBIDDEN,
            "forbidden Origin header (loopback only)",
        );
    }
    if req.headers().get_all("sec-fetch-site").iter().any(|v| {
        !v.to_str()
            .is_ok_and(|s| matches!(s, "same-origin" | "same-site" | "none"))
    }) {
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
    ensure!(
        !addrs.is_empty(),
        "bind address {bind} resolved to no addresses"
    );
    for addr in &addrs {
        ensure!(
            addr.ip().is_loopback(),
            "refusing non-loopback control API bind address {addr}; only loopback is allowed"
        );
    }
    TcpListener::bind(addrs.as_slice())
        .await
        .with_context(|| format!("bind loopback control API on {bind}"))
}

pub async fn serve_listener(
    listener: TcpListener,
    state: Arc<ApiState>,
    cancel: CancellationToken,
) -> Result<()> {
    ensure!(
        listener.local_addr()?.ip().is_loopback(),
        "unauthenticated API requires loopback"
    );
    ControlListener {
        listener,
        authorization: None,
    }
    .serve(state, cancel)
    .await
}

/// Keep the authentication policy attached to the socket for its entire lifetime.
pub struct ControlListener {
    listener: TcpListener,
    authorization: Option<Arc<str>>,
}

impl ControlListener {
    pub async fn bind(bind: &str, config_path: &Path) -> Result<Self> {
        if !is_wildcard_bind(bind) {
            return Ok(Self {
                listener: bind_loopback(bind).await?,
                authorization: None,
            });
        }
        let authorization = admin::authorization(config_path)?;
        let listener = TcpListener::bind(bind)
            .await
            .with_context(|| format!("bind control API on {bind}"))?;
        Ok(Self {
            listener,
            authorization: Some(authorization),
        })
    }

    pub async fn serve(self, state: Arc<ApiState>, cancel: CancellationToken) -> Result<()> {
        let addr = self.listener.local_addr()?;
        let app = if let Some(expected) = self.authorization {
            tracing::warn!(%addr, "HTTP Basic authentication on all IPv4 interfaces. Use a trusted private network or VPN");
            tracing::info!(
                "Wizard UI at http://127.0.0.1:{} or use the server LAN IPv4 address",
                addr.port()
            );
            routes(state.clone()).layer(middleware::from_fn_with_state(
                expected,
                admin::remote_guard,
            ))
        } else {
            tracing::info!("Wizard UI, control API and SSE available at http://{addr}");
            build_router(state.clone())
        };
        axum::serve(self.listener, app)
            .with_graceful_shutdown(async move {
                cancel.cancelled().await;
                state.stop.cancel();
                state.bus.set_stage("shutting_down"); // Wake idle SSE streams.
            })
            .await?;
        Ok(())
    }
}

async fn sse_events(
    State(st): State<Arc<ApiState>>,
) -> Sse<impl Stream<Item = std::result::Result<Event, Infallible>>> {
    let snaps = WatchStream::new(st.bus.subscribe_snapshot()).filter_map(|s| {
        Some(Ok(Event::default()
            .event("snapshot")
            .data(serde_json::to_string(&s).ok()?)))
    });
    let updates = BroadcastStream::new(st.bus.subscribe_events()).filter_map(|m| {
        Some(Ok(Event::default()
            .event("task_event")
            .data(serde_json::to_string(&m.ok()?).ok()?)))
    });
    let stream = snaps
        .merge(updates)
        .take_while(move |_| !st.stop.is_cancelled());
    Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("ping"),
    )
}

async fn trigger_check(State(st): State<Arc<ApiState>>) -> Response {
    let report = match st.runtime.as_ref().and_then(|rt| rt.network()) {
        Some(n) => Ok(n.check_with_inbound().await),
        None => {
            let cfg = st.cfg.read().unwrap().clone().unwrap_or_default();
            run_one_shot_check(&cfg).await
        }
    };
    match report {
        Ok(r) => (StatusCode::OK, Json(serde_json::json!(r))).into_response(),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, format!("{e:#}")),
    }
}

#[derive(Deserialize)]
struct DetectReq {
    domain: String,
}

async fn api_detect_ns(Json(req): Json<DetectReq>) -> Response {
    match detect_provider_by_ns(&req.domain).await {
        Ok(r) => (StatusCode::OK, Json(serde_json::json!(r))).into_response(),
        Err(e) => json_err(StatusCode::BAD_REQUEST, format!("{e:#}")),
    }
}

async fn get_config(State(st): State<Arc<ApiState>>) -> impl IntoResponse {
    let existing = st.cfg.read().unwrap().clone();
    let restart_required = st.daemon_mode
        && existing
            .as_ref()
            .is_some_and(|c| c.api_bind.trim() != st.startup_bind);
    Json(
        serde_json::json!({ "exists": existing.is_some(), "daemon_mode": st.daemon_mode, "restart_required": restart_required, "config": existing.unwrap_or_default().redacted() }),
    )
}

fn merge_json(base: &mut serde_json::Value, patch: serde_json::Value) {
    match (base, patch) {
        (serde_json::Value::Object(b), serde_json::Value::Object(p)) => {
            for (k, v) in p {
                match b.get_mut(&k) {
                    Some(ex)
                        if ex.is_object()
                            && v.is_object()
                            && ex.get("provider") == v.get("provider")
                            && ex.get("mode") == v.get("mode") =>
                    {
                        merge_json(ex, v);
                    }
                    _ => {
                        b.insert(k, v);
                    }
                }
            }
        }
        (base, patch) => *base = patch,
    }
}

async fn save_config(
    State(st): State<Arc<ApiState>>,
    Json(patch): Json<serde_json::Value>,
) -> Response {
    let _guard = st.write_lock.lock().await;
    let prev = st.cfg.read().unwrap().clone().or_else(|| {
        Config::load_unvalidated_if_exists(&st.config_path)
            .ok()
            .flatten()
    });
    let mut base = serde_json::to_value(prev.as_ref().map(Config::redacted).unwrap_or_default())
        .unwrap_or_default();
    merge_json(&mut base, patch);
    let mut cfg: Config = match serde_json::from_value(base) {
        Ok(c) => c,
        Err(e) => {
            return json_err(
                StatusCode::BAD_REQUEST,
                format!("invalid config format: {e}"),
            );
        }
    };
    cfg.normalize();
    if let (Some(dns), Some(old)) = (&mut cfg.dns, prev.as_ref().and_then(|c| c.dns.as_ref())) {
        dns.preserve_blank_secrets(old);
    }
    let prepared = match &st.runtime {
        Some(rt) => match rt.prepare(&cfg) {
            Ok(deps) => Some((rt, deps)),
            // Provider validation can wrap errors containing credential details.
            Err(e) => return json_err(StatusCode::BAD_REQUEST, e.to_string()),
        },
        None => None,
    };
    if let Err(e) = cfg.save(&st.config_path) {
        let message = if e.is::<std::io::Error>() {
            format!("{e:#}")
        } else {
            e.to_string()
        };
        return json_err(StatusCode::BAD_REQUEST, message);
    }
    *st.cfg.write().unwrap() = Some(cfg.clone());
    let applied = prepared.is_some();
    let restart_required = st.daemon_mode && (!applied || cfg.api_bind != st.startup_bind);
    if let Some((rt, deps)) = prepared {
        rt.start_prepared(cfg, deps).await;
    }
    Json(serde_json::json!({
        "ok": true, "path": st.config_path, "applied": applied,
        "restart_required": restart_required, "stage": st.bus.snapshot().stage
    }))
    .into_response()
}
