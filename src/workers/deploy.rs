use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, ensure};
use backon::{ConstantBuilder, Retryable};
use tokio::process::Command;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

use crate::config::{Config, DeployConfig, PortProtocol, TimingConfig};
use crate::state::{EventBus, EventLevel, TaskStatus, WorkerId};
use crate::workers::acme::CertEvent;
use crate::workers::network::probe_local_port;

/// Worker 4: Non-gateway target lifecycle hook runner & local port readiness checker.
pub struct DeployWorker {
    cfg: DeployConfig,
    timing: TimingConfig,
    protocol: PortProtocol,
    local_port: u16,
    cert_path: PathBuf,
    key_path: PathBuf,
    bus: EventBus,
}

impl DeployWorker {
    pub fn new(cfg: &Config, bus: EventBus) -> Self {
        Self {
            cfg: cfg.deploy.clone(),
            timing: cfg.timing.clone(),
            protocol: cfg.upnp.protocol,
            local_port: cfg.upnp.local_port,
            cert_path: cfg.acme.cert_path.clone(),
            key_path: cfg.acme.key_path.clone(),
            bus,
        }
    }

    pub fn has_reload_hook(&self) -> bool { self.cfg.reload_hook.is_some() }

    pub async fn run_initial(&self) -> Result<()> {
        self.bus.update_task(WorkerId::Deploy, TaskStatus::Running, "deploying & checking local port", None, None);
        let res: Result<()> = async {
            if let Some(cmd) = &self.cfg.deploy_hook {
                self.run_hook(cmd).await?;
            }
            if self.cfg.check_local_port {
                if self.protocol.includes_tcp() {
                    let backoff = ConstantBuilder::new().with_delay(Duration::from_millis(250)).without_max_times();
                    let check = || async {
                        ensure!(probe_local_port(self.local_port).await, "localhost:{} not listening", self.local_port);
                        Ok(())
                    };
                    tokio::time::timeout(self.timing.port_wait_timeout(), check.retry(backoff))
                        .await
                        .map_err(|_| anyhow!("localhost:{} not listening", self.local_port))??;
                } else {
                    self.bus.emit(
                        WorkerId::Deploy,
                        EventLevel::Info,
                        "deploy",
                        format!("skipped TCP local port check for UDP-only port :{}", self.local_port),
                    );
                }
            }
            Ok(())
        }.await;
        match &res {
            Ok(()) => self.bus.update_task(WorkerId::Deploy, TaskStatus::Ready, format!("target ready on :{}", self.local_port), None, None),
            Err(e) => self.bus.update_task(WorkerId::Deploy, TaskStatus::Error, "deploy check failed", None, Some(e.to_string())),
        }
        res
    }

    pub async fn run_reload(&self) -> Result<()> {
        let Some(cmd) = &self.cfg.reload_hook else { return Ok(()); };
        self.bus.emit(WorkerId::Deploy, EventLevel::Info, "deploy", "running reload_hook");
        self.run_hook(cmd)
            .await
            .inspect(|()| self.bus.update_task(WorkerId::Deploy, TaskStatus::Ready, "reload_hook ok", None, None))
            .inspect_err(|e| self.bus.update_task(WorkerId::Deploy, TaskStatus::Error, "reload_hook failed", None, Some(e.to_string())))
    }

    pub async fn run_reload_loop(self, mut cert_rx: watch::Receiver<CertEvent>, cancel: CancellationToken) {
        let mut seen = cert_rx.borrow().version;
        loop {
            tokio::select! {
                _ = cancel.cancelled() => break,
                res = cert_rx.changed() => {
                    if res.is_err() { break; }
                    let ev = cert_rx.borrow().clone();
                    if ev.version > seen && ev.renewed {
                        seen = ev.version;
                        let _ = self.run_reload().await;
                    }
                }
            }
        }
        self.bus.update_task(WorkerId::Deploy, TaskStatus::Idle, "stopped", None, None);
    }

    async fn run_hook(&self, cmd: &str) -> Result<()> {
        let mut child = Command::new("sh");
        child
            .args(["-c", cmd])
            .env("CERTPILOT_CERT_PATH", &self.cert_path)
            .env("CERTPILOT_KEY_PATH", &self.key_path)
            .kill_on_drop(true);
        let st = tokio::time::timeout(self.timing.hook_timeout(), child.status())
            .await
            .map_err(|_| anyhow!("hook timed out after {:?}: {cmd}", self.timing.hook_timeout()))?
            .with_context(|| format!("spawn hook: {cmd}"))?;
        ensure!(st.success(), "hook failed ({st}): {cmd}");
        Ok(())
    }
}
