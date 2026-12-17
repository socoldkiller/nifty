use std::sync::Arc;

use anyhow::{Result, bail};
use arc_swap::ArcSwapOption;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::config::{ChallengeMode, Config};
use crate::state::{EventBus, EventLevel, NetworkReport, TaskStatus, WorkerId};
use crate::workers::acme::{
    AcmeClient, AcmeWorker, CertRenewalResult, DynamicCertResolver, LetsEncryptClient,
};
use crate::workers::dns::{DnsClient, DnsProviderClient, DnsWorker};
use crate::workers::network::{
    DefaultIpProber, NetworkWorker, PortMapper, PublicIpProber, default_port_mapper,
};

pub struct ServiceBackends {
    pub mapper: Arc<dyn PortMapper>,
    pub prober: Arc<dyn PublicIpProber>,
    pub dns: Option<Arc<dyn DnsClient>>,
    pub acme: Arc<dyn AcmeClient>,
}

impl ServiceBackends {
    pub fn live(cfg: &Config) -> Result<Self> {
        let dns = cfg
            .dns
            .as_ref()
            .map(|d| {
                Ok::<_, anyhow::Error>(
                    Arc::new(DnsProviderClient::from_config(d)?) as Arc<dyn DnsClient>
                )
            })
            .transpose()?;
        Ok(Self {
            mapper: Arc::new(default_port_mapper(cfg.timing.op_timeout())),
            prober: Arc::new(DefaultIpProber::new()?),
            dns,
            acme: Arc::new(LetsEncryptClient::new(cfg.acme.clone())),
        })
    }
}

pub struct RunningService {
    bus: EventBus,
    cancel: CancellationToken,
    tracker: TaskTracker,
    net: Arc<NetworkWorker>,
    acme: Arc<AcmeWorker>,
}

impl RunningService {
    pub fn bus(&self) -> EventBus {
        self.bus.clone()
    }
    pub fn resolver(&self) -> Arc<DynamicCertResolver> {
        self.acme.resolver()
    }
    pub fn network(&self) -> Arc<NetworkWorker> {
        Arc::clone(&self.net)
    }
    pub async fn check_now(&self) -> NetworkReport {
        self.net.check_now().await
    }

    pub async fn shutdown(self) {
        self.bus.set_stage("shutting_down");
        self.cancel.cancel();
        self.tracker.close();
        self.tracker.wait().await;
        self.bus.update_task(
            WorkerId::Supervisor,
            TaskStatus::Idle,
            "shutdown complete",
            None,
        );
    }
}

impl Drop for RunningService {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.tracker.close();
    }
}

pub struct CertPilot;

impl CertPilot {
    pub async fn start(cfg: Config) -> Result<RunningService> {
        let deps = ServiceBackends::live(&cfg)?;
        Self::start_with_backends(cfg, deps, EventBus::new(), CancellationToken::new()).await
    }

    pub async fn start_with_backends(
        mut cfg: Config,
        deps: ServiceBackends,
        bus: EventBus,
        cancel: CancellationToken,
    ) -> Result<RunningService> {
        cfg.normalize();
        cfg.validate()?;
        Self::start_validated(cfg, deps, bus, cancel).await
    }

    async fn start_validated(
        cfg: Config,
        deps: ServiceBackends,
        bus: EventBus,
        cancel: CancellationToken,
    ) -> Result<RunningService> {
        bus.update_task(
            WorkerId::Supervisor,
            TaskStatus::Running,
            "bootstrapping workers",
            None,
        );
        let (net, dns, acme) = build_workers(&cfg, deps, &bus, &cancel);

        let (initial_check, cert_ev) = match cfg.challenge {
            ChallengeMode::Dns01 => {
                bus.set_stage("gate_network_and_cert");
                let (check, cert_res) = tokio::join!(net.check_now(), acme.ensure_cert(false));
                let ev = cert_res.inspect_err(|e| {
                    bus.update_task(
                        WorkerId::Supervisor,
                        TaskStatus::Error,
                        "cert gate failed",
                        Some(e.to_string()),
                    )
                })?;
                (check, ev)
            }
            ChallengeMode::Http01Standalone { .. } => {
                bus.set_stage("gate_http01_cert");
                let ev = acme.ensure_cert(false).await.inspect_err(|e| {
                    bus.update_task(
                        WorkerId::Supervisor,
                        TaskStatus::Error,
                        "HTTP-01 cert gate failed",
                        Some(e.to_string()),
                    )
                })?;
                let check = match bus.snapshot().last_check {
                    Some(c) => c,
                    None => {
                        bus.set_stage("gate_network");
                        net.check_now().await
                    }
                };
                (check, ev)
            }
        };

        if cert_ev.renewed
            && let Err(e) = acme.run_reload_hook().await
        {
            bus.update_task(
                WorkerId::Acme,
                TaskStatus::Degraded,
                "reload_hook failed",
                Some(e.to_string()),
            );
        }
        if cancel.is_cancelled() {
            bail!("startup cancelled");
        }

        bus.set_stage("gate_upnp");
        net.map_business_port_best_effort().await;

        bus.set_stage("gate_ddns");
        let domains = cfg.ddns_domains();
        if !dns.is_configured() {
            bus.update_task(
                WorkerId::Dns,
                TaskStatus::Idle,
                "disabled (no DNS key)",
                None,
            );
        } else if let Some((v4, v6)) = initial_check.egress.ddns_targets() {
            let ddns_res = tokio::select! {
                biased;
                _ = cancel.cancelled() => { net.unmap_all().await; bail!("startup cancelled"); }
                r = dns.sync_domains(&domains, v4, v6, false) => r,
            };
            if let Err(e) = ddns_res {
                tracing::warn!(error = %e, "initial DDNS update failed; background loop will retry");
            }
        } else {
            bus.emit(
                WorkerId::Supervisor,
                EventLevel::Warn,
                "ip_check",
                format!(
                    "skipped DDNS ({:?}): {}",
                    initial_check.egress.verdict,
                    initial_check.egress.advice.join("; ")
                ),
            );
        }
        if cancel.is_cancelled() {
            net.unmap_all().await;
            bail!("startup cancelled");
        }

        bus.set_stage("running");
        let tracker = TaskTracker::new();
        let ip_rx = net.subscribe_ip();
        tracker.spawn(Arc::clone(&net).run_loop(cancel.clone()));
        tracker.spawn(Arc::clone(&dns).run_ddns_loop(domains.clone(), ip_rx, cancel.clone()));
        tracker.spawn(Arc::clone(&acme).run_loop(cancel.clone()));

        let host = domains.first().map(String::as_str).unwrap_or_default();
        let live = if cfg.upnp.enabled && cfg.upnp.external_port != 443 {
            format!("live: https://{host}:{}", cfg.upnp.external_port)
        } else {
            format!("live: https://{host}")
        };
        bus.update_task(WorkerId::Supervisor, TaskStatus::Ready, live, None);
        Ok(RunningService {
            bus,
            cancel,
            tracker,
            net,
            acme,
        })
    }

    pub async fn renew_once(cfg: Config, force: bool) -> Result<CertRenewalResult> {
        let deps = ServiceBackends::live(&cfg)?;
        Self::renew_once_with_backends(cfg, force, deps, EventBus::new()).await
    }

    pub async fn renew_once_with_backends(
        mut cfg: Config,
        force: bool,
        deps: ServiceBackends,
        bus: EventBus,
    ) -> Result<CertRenewalResult> {
        cfg.normalize();
        cfg.validate()?;
        bus.set_stage("renew_once");
        let (_, _, acme) = build_workers(&cfg, deps, &bus, &CancellationToken::new());
        let ev = acme.renew(force).await?;
        if ev.renewed {
            acme.run_reload_hook().await?;
        }
        let msg = if ev.renewed {
            format!("renewed cert ({}d left)", ev.days_left)
        } else {
            format!("cert still fresh ({}d left); skipped", ev.days_left)
        };
        bus.update_task(WorkerId::Supervisor, TaskStatus::Ready, msg, None);
        Ok(ev)
    }
}

fn build_workers(
    cfg: &Config,
    deps: ServiceBackends,
    bus: &EventBus,
    cancel: &CancellationToken,
) -> (Arc<NetworkWorker>, Arc<DnsWorker>, Arc<AcmeWorker>) {
    let net = Arc::new(NetworkWorker::new(
        cfg.upnp.clone(),
        cfg.timing.clone(),
        deps.mapper,
        deps.prober,
        bus.clone(),
    ));
    let dns = Arc::new(DnsWorker::new(deps.dns, cfg.timing.clone(), bus.clone()));
    let acme = Arc::new(AcmeWorker::new(
        cfg.clone(),
        deps.acme,
        Arc::clone(&dns),
        Arc::clone(&net),
        bus.clone(),
        cancel.clone(),
    ));
    (net, dns, acme)
}

type BackendsFactory = Box<dyn Fn(&Config) -> Result<ServiceBackends> + Send + Sync>;

/// In-process lifecycle controller supporting cold-start (`awaiting_setup`) and zero-restart hot reload.
pub struct HotReloadDaemon {
    bus: EventBus,
    backends_factory: BackendsFactory,
    current_net: Arc<ArcSwapOption<NetworkWorker>>,
    root_cancel: CancellationToken,
    active: tokio::sync::Mutex<Option<(CancellationToken, tokio::task::JoinHandle<()>)>>,
}

impl HotReloadDaemon {
    pub fn live(bus: EventBus) -> Self {
        Self::with_backends_factory(bus, ServiceBackends::live)
    }

    pub fn with_backends_factory(
        bus: EventBus,
        factory: impl Fn(&Config) -> Result<ServiceBackends> + Send + Sync + 'static,
    ) -> Self {
        Self {
            bus,
            backends_factory: Box::new(factory),
            current_net: Arc::new(ArcSwapOption::empty()),
            root_cancel: CancellationToken::new(),
            active: tokio::sync::Mutex::new(None),
        }
    }

    pub fn network(&self) -> Option<Arc<NetworkWorker>> {
        self.current_net.load_full()
    }

    pub async fn apply(&self, mut cfg: Config) -> Result<()> {
        cfg.normalize();
        cfg.validate()?;
        self.apply_validated(cfg).await
    }

    pub(crate) async fn apply_validated(&self, cfg: Config) -> Result<()> {
        let deps = (self.backends_factory)(&cfg)?;
        let mut slot = self.active.lock().await;
        if let Some((prev_stop, prev_task)) = slot.take() {
            prev_stop.cancel();
            let _ = prev_task.await;
        }
        self.bus.reset("booting");
        let stop = self.root_cancel.child_token();
        let (stop_child, bus, current_net) = (
            stop.clone(),
            self.bus.clone(),
            Arc::clone(&self.current_net),
        );
        let task = tokio::spawn(async move {
            let Ok(guard) = CertPilot::start_validated(cfg, deps, bus, stop_child.clone()).await.inspect_err(|e| {
                if !stop_child.is_cancelled() { tracing::warn!(error = %e, "runtime boot failed; control API remains online"); }
            }) else { return; };
            current_net.store(Some(guard.network()));
            stop_child.cancelled().await;
            current_net.store(None);
            guard.shutdown().await;
        });
        *slot = Some((stop, task));
        Ok(())
    }

    pub async fn shutdown(&self) {
        if let Some((stop, task)) = self.active.lock().await.take() {
            stop.cancel();
            let _ = task.await;
        }
    }
}

impl Drop for HotReloadDaemon {
    fn drop(&mut self) {
        self.root_cancel.cancel();
    }
}
