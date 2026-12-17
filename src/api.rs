use std::convert::Infallible;
use std::net::SocketAddr;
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
use serde::Deserialize;
use tokio::net::TcpListener;
use tokio_stream::wrappers::{BroadcastStream, WatchStream};
use tokio_stream::{Stream, StreamExt};
use tokio_util::sync::CancellationToken;

use crate::config::{Config, all_provider_guides, is_loopback_authority};
use crate::state::EventBus;
use crate::supervisor::HotReloadDaemon;
use crate::workers::dns::detect_provider_by_ns;
use crate::workers::network::run_one_shot_check;

const UI_HTML: &str = include_str!("../assets/ui.html");

pub struct ApiState {
    pub bus: EventBus,
    pub config_path: PathBuf,
    cfg: RwLock<Option<Config>>,
    runtime: Option<Arc<HotReloadDaemon>>,
    write_lock: tokio::sync::Mutex<()>,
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
            cfg: RwLock::new(cfg),
            runtime,
            write_lock: tokio::sync::Mutex::new(()),
            daemon_mode,
        }
    }
}

pub fn build_router(state: Arc<ApiState>) -> Router {
    Router::new()
        .route("/", get(|| async { Html(UI_HTML) }))
        .route(
            "/api/tasks",
            get(|State(st): State<Arc<ApiState>>| async move { Json(st.bus.snapshot()) }),
        )
        .route("/api/events", get(sse_events))
        .route("/api/check", post(trigger_check))
        .route(
            "/api/providers",
            get(|| async { Json(all_provider_guides()) }),
        )
        .route("/api/detect-ns", post(api_detect_ns))
        .route("/api/config", get(get_config).post(save_config))
        .layer(middleware::from_fn(loopback_guard))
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
                .ok()
                .is_some_and(|h| is_loopback_authority(h, false))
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
        .any(|o| !o.to_str().ok().is_some_and(origin_is_loopback))
    {
        return json_err(
            StatusCode::FORBIDDEN,
            "forbidden Origin header (loopback only)",
        );
    }
    if req.headers().get_all("sec-fetch-site").iter().any(|v| {
        !v.to_str()
            .ok()
            .is_some_and(|s| matches!(s, "same-origin" | "same-site" | "none"))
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
    tracing::info!(
        "control & SSE API listening on http://{}",
        listener.local_addr()?
    );
    axum::serve(listener, build_router(state))
        .with_graceful_shutdown(async move { cancel.cancelled().await })
        .await?;
    Ok(())
}

async fn sse_events(
    State(st): State<Arc<ApiState>>,
) -> Sse<impl Stream<Item = std::result::Result<Event, Infallible>>> {
    let snaps = WatchStream::new(st.bus.subscribe_snapshot()).filter_map(|s| {
        Some(Ok(Event::default()
            .event("snapshot")
            .data(serde_json::to_string(&s).ok()?)))
    });
    let updates = BroadcastStream::new(st.bus.subscribe()).filter_map(|m| {
        Some(Ok(Event::default()
            .event("task_event")
            .data(serde_json::to_string(&m.ok()?).ok()?)))
    });
    Sse::new(snaps.merge(updates)).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(15))
            .text("ping"),
    )
}

async fn trigger_check(State(st): State<Arc<ApiState>>) -> Response {
    let report = match st.runtime.as_ref().and_then(|rt| rt.network()) {
        Some(n) => Ok(n.check_now().await),
        None => {
            let cfg = st.cfg.read().unwrap().clone().unwrap_or_default();
            run_one_shot_check(&cfg)
                .await
                .inspect(|r| st.bus.set_check(r.clone()))
        }
    };
    match report {
        Ok(r) => (StatusCode::OK, Json(serde_json::json!(r))).into_response(),
        Err(e) => json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()),
    }
}

#[derive(Deserialize)]
struct DetectReq {
    domain: String,
}

async fn api_detect_ns(Json(req): Json<DetectReq>) -> Response {
    match detect_provider_by_ns(&req.domain).await {
        Ok(r) => (StatusCode::OK, Json(serde_json::json!(r))).into_response(),
        Err(e) => json_err(StatusCode::BAD_REQUEST, e.to_string()),
    }
}

async fn get_config(State(st): State<Arc<ApiState>>) -> impl IntoResponse {
    let existing = st.cfg.read().unwrap().clone();
    Json(
        serde_json::json!({ "exists": existing.is_some(), "daemon_mode": st.daemon_mode, "config": existing.unwrap_or_default().redacted() }),
    )
}

fn merge_json(base: &mut serde_json::Value, patch: serde_json::Value) {
    if let (serde_json::Value::Object(b), serde_json::Value::Object(p)) = (&mut *base, &patch) {
        for (k, v) in p {
            match b.get_mut(k) {
                Some(ex)
                    if ex.is_object()
                        && v.is_object()
                        && ex.get("provider") == v.get("provider")
                        && ex.get("mode") == v.get("mode") =>
                {
                    merge_json(ex, v.clone());
                }
                _ => {
                    b.insert(k.clone(), v.clone());
                }
            }
        }
    } else {
        *base = patch;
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
    let mut base = serde_json::to_value(prev.clone().unwrap_or_default()).unwrap_or_default();
    merge_json(&mut base, patch);
    let mut cfg: Config = match serde_json::from_value(base) {
        Ok(c) => c,
        Err(e) => return json_err(StatusCode::BAD_REQUEST, format!("配置格式错误: {e}")),
    };
    cfg.normalize();
    if let (Some(dns), Some(old)) = (&mut cfg.dns, prev.as_ref().and_then(|c| c.dns.as_ref())) {
        dns.preserve_blank_secrets(old);
    }
    if let Err(e) = cfg.save(&st.config_path) {
        return json_err(StatusCode::BAD_REQUEST, e.to_string());
    }
    *st.cfg.write().unwrap() = Some(cfg.clone());
    let applied = if let Some(rt) = &st.runtime {
        if let Err(e) = rt.apply_validated(cfg).await {
            return json_err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
        }
        true
    } else {
        false
    };
    (StatusCode::OK, Json(serde_json::json!({ "ok": true, "path": st.config_path, "applied": applied, "restart_required": st.daemon_mode && !applied }))).into_response()
}
