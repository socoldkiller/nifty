use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Result;
use clap::{Parser, Subcommand};
use tokio_util::sync::CancellationToken;

use certpilot::api::{ApiState, bind_loopback, serve_listener, serve_loopback};
use certpilot::config::Config;
use certpilot::state::EventBus;
use certpilot::supervisor::{AutoExpose, SupervisorRuntime};
use certpilot::workers::acme::read_cert_days_left;
use certpilot::workers::network::run_one_shot_check;

#[derive(Parser)]
#[command(name = "certpilot", about = "Non-gateway UPnP + DDNS + ACME orchestrator")]
struct Cli {
    #[arg(short, long, default_value = "certpilot.toml")]
    config: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    Setup { #[arg(long, default_value = "127.0.0.1:17890")] bind: String },
    Check,
    Up { #[arg(long)] bind: Option<String> },
    Renew { #[arg(long)] force: bool },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "certpilot=info".into()))
        .init();

    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Setup { bind } => {
            let cfg = Config::load_unvalidated_if_exists(&cli.config)
                .unwrap_or_else(|e| {
                    tracing::warn!(path = %cli.config.display(), error = %e, "existing config unreadable; starting wizard with defaults");
                    None
                });
            let cancel = CancellationToken::new();
            let stop = cancel.clone();
            tokio::spawn(async move { shutdown_signal().await; stop.cancel(); });
            println!("Wizard UI: http://{bind}");
            serve_loopback(&bind, ApiState::new(EventBus::new(), cli.config, cfg, None, false), cancel).await?;
        }
        Cmd::Check => {
            let cfg = Config::load_if_exists(&cli.config)?.unwrap_or_default();
            let report = run_one_shot_check(&cfg).await?;
            println!("{}", serde_json::to_string_pretty(&serde_json::json!({
                "check": report,
                "cert_days_left": read_cert_days_left(&cfg.acme.cert_path),
            }))?);
        }
        Cmd::Up { bind } => {
            let loaded = match Config::load_if_exists(&cli.config) {
                Ok(c) => c,
                Err(e) => {
                    tracing::warn!(path = %cli.config.display(), error = %e, "existing config invalid; waiting for POST /api/setup");
                    None
                }
            };
            let bind = bind
                .or_else(|| loaded.as_ref().map(|c| c.api_bind.clone()))
                .unwrap_or_else(|| "127.0.0.1:17890".into());
            let listener = bind_loopback(&bind).await?;
            let bus = EventBus::new();
            let api_stop = CancellationToken::new();
            let api_state = Arc::new(ApiState::new(bus.clone(), cli.config, loaded.clone(), None, true));
            let state_ref = Arc::clone(&api_state);
            let runtime = Arc::new(SupervisorRuntime::live(bus.clone(), move |net| state_ref.set_network_opt(net)));
            api_state.set_runtime(Arc::clone(&runtime));
            let api_task = tokio::spawn(serve_listener(listener, Arc::clone(&api_state), api_stop.clone()));

            if let Some(cfg) = loaded {
                runtime.apply(cfg).await?;
            } else {
                bus.set_stage("awaiting_setup");
                tracing::info!("no valid config yet; POST http://{bind}/api/setup with {{\"domain\",\"key\"}} or open UI");
            }

            shutdown_signal().await;
            api_stop.cancel();
            let _ = api_task.await;
            runtime.shutdown().await;
        }
        Cmd::Renew { force } => {
            let ev = AutoExpose::renew_once(Config::load(&cli.config)?, force).await?;
            if ev.renewed {
                println!("Renewed certificate ({} days left)", ev.days_left);
            } else {
                println!("Certificate still valid ({} days left); skipped (use --force to override)", ev.days_left);
            }
        }
    }
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async { let _ = tokio::signal::ctrl_c().await; };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => { sig.recv().await; }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => tracing::info!("received SIGINT; shutting down"),
        _ = terminate => tracing::info!("received SIGTERM; shutting down"),
    }
}
