//! Serve an Axum app over HTTPS using CertPilot's hot-swappable TLS resolver.
use axum::{Router, routing::get};
use certpilot::{CertPilot, Config, IpProtocol};
use hyper::server::conn::http1;
use hyper_util::{rt::TokioIo, service::TowerToHyperService};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cfg = Config::load("certpilot.toml")?;
    anyhow::ensure!(
        cfg.upnp.protocol.transports().contains(&IpProtocol::Tcp),
        "this HTTP/1.1 example requires TCP"
    );
    let listener = TcpListener::bind(("0.0.0.0", cfg.upnp.local_port)).await?;
    let guard = CertPilot::start(cfg).await?;
    let acceptor = TlsAcceptor::from(guard.resolver().server_config()?);
    let result = tokio::select! {
        r = serve(listener, acceptor) => r,
        r = tokio::signal::ctrl_c() => r,
    };
    guard.shutdown().await;
    Ok(result?)
}

async fn serve(listener: TcpListener, acceptor: TlsAcceptor) -> std::io::Result<()> {
    let app = Router::new().route("/", get(|| async { "hello over auto-managed HTTPS!" }));
    loop {
        let (stream, _) = listener.accept().await?;
        let (acceptor, app) = (acceptor.clone(), app.clone());
        tokio::spawn(async move {
            if let Ok(tls) = acceptor.accept(stream).await {
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), TowerToHyperService::new(app))
                    .await;
            }
        });
    }
}

#[tokio::test]
async fn serves_https_on_loopback() -> anyhow::Result<()> {
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()])?;
    let resolver = std::sync::Arc::new(certpilot::DynamicCertResolver::default());
    resolver.load_pem(&cert.cert.pem(), &cert.signing_key.serialize_pem())?;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let url = format!("https://{}/", listener.local_addr()?);
    let task = tokio::spawn(serve(
        listener,
        TlsAcceptor::from(resolver.server_config()?),
    ));
    let body = reqwest::Client::builder()
        .no_proxy()
        .tls_certs_only([reqwest::Certificate::from_der(cert.cert.der())?])
        .timeout(std::time::Duration::from_secs(3))
        .build()?
        .get(url)
        .send()
        .await?
        .error_for_status()?
        .text()
        .await?;
    task.abort();
    assert_eq!(body, "hello over auto-managed HTTPS!");
    Ok(())
}
