use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use tokio_util::sync::CancellationToken;

use nifty::api::{ApiState, ControlListener};
use nifty::config::Config;
use nifty::events::EventBus;
use nifty::supervisor::{HotReloadDaemon, Nifty};
use nifty::workers::acme::read_cert_days_left;
use nifty::workers::network::run_one_shot_check;

#[derive(Parser)]
#[command(name = "nifty", about = "Non-gateway UPnP + DDNS + ACME orchestrator")]
struct Cli {
    #[arg(short, long, default_value = "nifty.toml")]
    config: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    Setup {
        /// Control API address (default 0.0.0.0:17890 with a generated admin password).
        #[arg(long)]
        bind: Option<String>,
    },
    Check,
    Up {
        /// Control API address (default 0.0.0.0:17890 with a generated admin password).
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

async fn control_listener(
    path: &Path,
    bind: Option<String>,
    cfg: Option<&Config>,
) -> Result<ControlListener> {
    let bind = bind
        .or_else(|| {
            cfg.map(|c| c.api_bind.trim().to_owned())
                .filter(|b| !b.is_empty())
        })
        .unwrap_or_else(|| Config::default().api_bind);
    ControlListener::bind(&bind, path).await
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_writer(io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "nifty=info".into()),
        )
        .init();

    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Setup { bind } => {
            let loaded = load_best_effort(&cli.config);
            let listener = control_listener(&cli.config, bind, loaded.as_ref()).await?;
            let cancel = CancellationToken::new();
            let stop = cancel.clone();
            tokio::spawn(async move {
                shutdown_signal().await;
                stop.cancel();
            });
            let state = Arc::new(ApiState::new(
                EventBus::new(),
                cli.config,
                loaded,
                None,
                false,
            ));
            listener.serve(state, cancel).await?;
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
            let result = serde_json::json!({
                "check": report,
                "cert_days_left": read_cert_days_left(&cfg.acme.cert_path),
            });
            let mut stdout = io::stdout().lock();
            serde_json::to_writer_pretty(&mut stdout, &result)?;
            stdout.write_all(b"\n")?;
        }
        Cmd::Up { bind } => {
            let loaded = load_best_effort(&cli.config);
            let listener = control_listener(&cli.config, bind, loaded.as_ref()).await?;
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
            let api_task = tokio::spawn(listener.serve(api_state, api_stop.clone()));

            if let Some(cfg) = loaded {
                if let Err(e) = runtime.apply(cfg).await {
                    tracing::warn!(error = %e, "existing config incomplete; waiting for POST /api/config");
                    bus.set_stage("awaiting_setup");
                }
            } else {
                bus.set_stage("awaiting_setup");
                tracing::info!("no config yet; open the wizard or POST /api/config");
            }

            shutdown_signal().await;
            api_stop.cancel();
            let _ = api_task.await;
            runtime.shutdown().await;
        }
        Cmd::Renew { force } => {
            let ev = Nifty::renew_once(Config::load(&cli.config)?, force).await?;
            if !ev.renewed {
                tracing::info!("use --force to renew the certificate before it is due");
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
