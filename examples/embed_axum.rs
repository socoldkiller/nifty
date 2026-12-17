//! Embedded mode example: integrate CertPilot directly into your own Axum HTTPS service (no gateway).
use axum::{Router, routing::get};
use certpilot::{AutoExpose, Config};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cfg = Config::load("certpilot.toml")?;
    let local_port = cfg.upnp.local_port;

    // 1. Prepare cert + verify home-broadband egress before binding.
    let prepared = AutoExpose::prepare(cfg).await?;
    let acceptor = TlsAcceptor::from(prepared.tls_config()?);

    // 2. Bind your own business server using hot-swappable TLS config.
    let listener = TcpListener::bind(("0.0.0.0", local_port)).await?;
    let app = Router::new().route("/", get(|| async { "hello over auto-managed HTTPS!" }));

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let app = app.clone();
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(stream).await {
                    let _ = hyper_serve_placeholder(tls, app).await;
                }
            });
        }
    });

    // 3. Expose via UPnP + DDNS & enter staggered renewal loops.
    let guard = prepared.expose(local_port).await?;
    tokio::signal::ctrl_c().await?;
    guard.shutdown().await;
    Ok(())
}

async fn hyper_serve_placeholder<S>(_tls: S, _app: Router) -> anyhow::Result<()> {
    Ok(())
}
