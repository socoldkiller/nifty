use std::sync::Arc;

use anyhow::{Result, bail};
use arc_swap::ArcSwapOption;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::config::{ChallengeMode, Config};
use crate::events::{EventBus, EventLevel, WorkerId};
use crate::state::NetworkReport;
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
            .map(DnsProviderClient::from_config)
            .transpose()?
            .map(|client| Arc::new(client) as Arc<dyn DnsClient>);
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
    pub async fn check_with_inbound(&self) -> NetworkReport {
        self.net.check_with_inbound().await
    }

    pub async fn shutdown(self) {
        self.bus.set_stage("shutting_down");
        self.cancel.cancel();
        self.tracker.close();
        self.tracker.wait().await;
        self.bus
            .reporter(WorkerId::Supervisor)
            .idle("shutdown complete");
        if let Err(e) = self.bus.flush_handlers().await {
            tracing::warn!(error = %format_args!("{e:#}"), "could not drain event handlers");
        }
    }
}

impl Drop for RunningService {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.tracker.close();
    }
}

pub struct Nifty;

// The network loop only takes over cleanup once startup has finished.
struct StartupGuard(Option<Arc<NetworkWorker>>);

impl Drop for StartupGuard {
    fn drop(&mut self) {
        if let Some(net) = self.0.take()
            && let Ok(handle) = tokio::runtime::Handle::try_current()
        {
            let tracker = net.tracker.clone();
            handle.spawn(tracker.track_future(async move { net.unmap_all().await }));
        }
    }
}

impl Nifty {
    pub async fn start(cfg: Config) -> Result<RunningService> {
        Self::start_with_bus(cfg, EventBus::new()).await
    }

    /// Attach event handlers before the first startup event, using the live service backends.
    pub async fn start_with_bus(cfg: Config, bus: EventBus) -> Result<RunningService> {
        let deps = ServiceBackends::live(&cfg)?;
        Self::start_with_backends(cfg, deps, bus, CancellationToken::new()).await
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
        bus.reporter(WorkerId::Supervisor)
            .running("bootstrapping workers");
        let (net, dns, acme) = build_workers(&cfg, deps, &bus, &cancel);
        let tracker = net.tracker.clone();
        let result = Self::start_workers(cfg, bus, cancel, net, dns, acme).await;
        // Failed startup has no RunningService to drain cleanup spawned by Drop.
        if result.is_err() {
            tracker.close();
            tracker.wait().await;
        }
        result
    }

    async fn start_workers(
        cfg: Config,
        bus: EventBus,
        cancel: CancellationToken,
        net: Arc<NetworkWorker>,
        dns: Arc<DnsWorker>,
        acme: Arc<AcmeWorker>,
    ) -> Result<RunningService> {
        let reporter = bus.reporter(WorkerId::Supervisor);
        let (initial_check, cert_ev) = match cfg.challenge {
            ChallengeMode::Dns01 => {
                bus.set_stage("gate_network_and_cert");
                let (check, cert_res) = tokio::join!(net.check_now(), acme.ensure_cert(false));
                let ev = cert_res.inspect_err(|e| reporter.error("cert gate failed", e))?;
                (check, ev)
            }
            ChallengeMode::Http01Standalone { .. } => {
                bus.set_stage("gate_http01_cert");
                let ev = acme
                    .ensure_cert(false)
                    .await
                    .inspect_err(|e| reporter.error("HTTP-01 cert gate failed", e))?;
                let check = match net.last_check().await {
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
            bus.reporter(WorkerId::Acme)
                .degraded("reload_hook failed", e);
        }
        if cancel.is_cancelled() {
            bail!("startup cancelled");
        }

        bus.set_stage("gate_upnp");
        let mut startup = StartupGuard(Some(net.clone()));
        net.map_business_port_best_effort().await;

        bus.set_stage("gate_ddns");
        let domains = cfg.ddns_domains();
        if !dns.ddns_enabled() {
            let reason = if dns.is_configured() {
                "DNS-01 only (TXT)"
            } else {
                "disabled (no DNS key)"
            };
            bus.reporter(WorkerId::Dns).idle(reason);
        } else if let Some((v4, v6)) = initial_check.egress.ddns_targets() {
            if let Some(Err(e)) = cancel
                .run_until_cancelled(dns.sync_domains(&domains, v4, v6, false))
                .await
            {
                tracing::warn!(error = %format_args!("{e:#}"), "initial DDNS update failed; background loop will retry");
            }
        } else {
            reporter.emit(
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
            startup.0 = None;
            bail!("startup cancelled");
        }

        bus.set_stage("running");
        let tracker = net.tracker.clone();
        if dns.ddns_enabled() {
            tracker.spawn(dns.run_ddns_loop(domains, net.subscribe_ip(), cancel.clone()));
        }
        tracker.spawn(Arc::clone(&net).run_loop(cancel.clone()));
        startup.0 = None;
        tracker.spawn(Arc::clone(&acme).run_loop(cancel.clone()));

        reporter.ready("workers running");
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
        let (net, _, acme) = build_workers(&cfg, deps, &bus, &CancellationToken::new());
        let result = acme.renew(force).await;
        net.tracker.close();
        net.tracker.wait().await;
        let ev = result?;
        if ev.renewed {
            acme.run_reload_hook().await?;
        }
        let msg = if ev.renewed {
            format!("renewed cert ({}d left)", ev.days_left)
        } else {
            format!("cert still fresh ({}d left); skipped", ev.days_left)
        };
        bus.reporter(WorkerId::Supervisor).ready(msg);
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
    let dns = Arc::new(DnsWorker::with_tracker(
        deps.dns,
        cfg.timing.clone(),
        bus.clone(),
        net.tracker.clone(),
    ));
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
        let deps = self.prepare(&cfg)?;
        self.start_prepared(cfg, deps).await;
        Ok(())
    }

    pub(crate) fn prepare(&self, cfg: &Config) -> Result<ServiceBackends> {
        cfg.validate()?;
        (self.backends_factory)(cfg)
    }

    pub(crate) async fn start_prepared(&self, cfg: Config, deps: ServiceBackends) {
        let mut slot = self.active.lock().await;
        if let Some((prev_stop, prev_task)) = slot.take() {
            prev_stop.cancel();
            let _ = prev_task.await;
        }
        self.bus.reset_snapshot("booting");
        let stop = self.root_cancel.child_token();
        let (stop_child, bus, current_net) = (
            stop.clone(),
            self.bus.clone(),
            Arc::clone(&self.current_net),
        );
        let task = tokio::spawn(async move {
            let Ok(guard) =
                Nifty::start_validated(cfg, deps, bus.clone(), stop_child.clone()).await
            else {
                if !stop_child.is_cancelled() {
                    bus.set_stage("boot_failed");
                }
                return;
            };
            current_net.store(Some(guard.network()));
            stop_child.cancelled().await;
            current_net.store(None);
            guard.shutdown().await;
        });
        *slot = Some((stop, task));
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
