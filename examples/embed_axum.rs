//! Embedded mode example: integrate CertPilot directly into your own Axum HTTPS service (no gateway).
use axum::{Router, routing::get};
use certpilot::{CertPilot, Config};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cfg = Config::load("certpilot.toml")?;
    let listener = TcpListener::bind(("0.0.0.0", cfg.upnp.local_port)).await?;

    // 1. Start CertPilot (cert + egress + UPnP + DDNS + background renewal loops).
    let guard = CertPilot::start(cfg).await?;
    let acceptor = TlsAcceptor::from(guard.resolver().server_config()?);

    // 2. Serve your own business app with hot-swappable TLS config.
    let app = Router::new().route("/", get(|| async { "hello over auto-managed HTTPS!" }));
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (acceptor, app) = (acceptor.clone(), app.clone());
            tokio::spawn(async move {
                if let Ok(tls) = acceptor.accept(stream).await {
                    let _ = hyper_serve_placeholder(tls, app).await;
                }
            });
        }
    });

    tokio::signal::ctrl_c().await?;
    guard.shutdown().await;
    Ok(())
}

async fn hyper_serve_placeholder<S>(_tls: S, _app: Router) -> anyhow::Result<()> {
    Ok(())
}
