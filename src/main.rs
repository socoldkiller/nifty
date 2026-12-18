use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use tokio_util::sync::CancellationToken;

use certpilot::api::{ApiState, bind_loopback, serve_listener};
use certpilot::config::Config;
use certpilot::events::EventBus;
use certpilot::supervisor::{CertPilot, HotReloadDaemon};
use certpilot::workers::acme::read_cert_days_left;
use certpilot::workers::network::run_one_shot_check;

#[derive(Parser)]
#[command(
    name = "certpilot",
    about = "Non-gateway UPnP + DDNS + ACME orchestrator"
)]
struct Cli {
    #[arg(short, long, default_value = "certpilot.toml")]
    config: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    Setup {
        #[arg(long, default_value = "127.0.0.1:17890")]
        bind: String,
    },
    Check,
    Up {
        #[arg(long)]
        bind: Option<String>,
    },
    Renew {
        #[arg(long)]
        force: bool,
    },
}

fn load_best_effort(path: &Path) -> Option<Config> {
    Config::load_unvalidated_if_exists(path).unwrap_or_else(|e| {
        // TOML parser errors can include the original line with credentials.
        let error = if e.is::<std::io::Error>() { format!("{e:#}") } else { e.to_string() };
        tracing::warn!(path = %path.display(), %error, "existing config unreadable; starting with defaults");
        None
    })
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "certpilot=info".into()),
        )
        .init();

    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Setup { bind } => {
            let listener = bind_loopback(&bind).await?;
            let cancel = CancellationToken::new();
            let stop = cancel.clone();
            tokio::spawn(async move {
                shutdown_signal().await;
                stop.cancel();
            });
            println!("Wizard UI: http://{bind}");
            let state = Arc::new(ApiState::new(
                EventBus::new(),
                cli.config.clone(),
                load_best_effort(&cli.config),
                None,
                false,
            ));
            serve_listener(listener, state, cancel).await?;
        }
        Cmd::Check => {
            let cfg = if cli
                .config
                .try_exists()
                .with_context(|| format!("check {}", cli.config.display()))?
            {
                Config::load(&cli.config)?
            } else {
                Config::default()
            };
            let report = run_one_shot_check(&cfg).await?;
            println!(
                "{}",
                serde_json::to_string_pretty(
                    &serde_json::json!({ "check": report, "cert_days_left": read_cert_days_left(&cfg.acme.cert_path) })
                )?
            );
        }
        Cmd::Up { bind } => {
            let loaded = load_best_effort(&cli.config);
            let bind = bind
                .or_else(|| {
                    loaded
                        .as_ref()
                        .map(|c| c.api_bind.clone())
                        .filter(|b| !b.trim().is_empty())
                })
                .unwrap_or_else(|| "127.0.0.1:17890".into());
            let listener = bind_loopback(&bind).await?;
            let (bus, api_stop) = (EventBus::new(), CancellationToken::new());
            let _api_guard = api_stop.clone().drop_guard();
            let runtime = Arc::new(HotReloadDaemon::live(bus.clone()));
            let api_state = Arc::new(ApiState::new(
                bus.clone(),
                cli.config,
                loaded.clone(),
                Some(Arc::clone(&runtime)),
                true,
            ));
            let api_task = tokio::spawn(serve_listener(listener, api_state, api_stop.clone()));

            if let Some(cfg) = loaded {
                if let Err(e) = runtime.apply(cfg).await {
                    tracing::warn!(error = %e, "existing config incomplete; waiting for POST /api/config");
                    bus.set_stage("awaiting_setup");
                }
            } else {
                bus.set_stage("awaiting_setup");
                tracing::info!(
                    "no config yet; open http://{bind} or POST http://{bind}/api/config"
                );
            }

            shutdown_signal().await;
            api_stop.cancel();
            let _ = api_task.await;
            runtime.shutdown().await;
        }
        Cmd::Renew { force } => {
            let ev = CertPilot::renew_once(Config::load(&cli.config)?, force).await?;
            if ev.renewed {
                println!("Renewed certificate ({} days left)", ev.days_left);
            } else {
                println!(
                    "Certificate still valid ({} days left); skipped (use --force to override)",
                    ev.days_left
                );
            }
        }
    }
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sig) => {
                sig.recv().await;
            }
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
