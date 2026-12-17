use std::sync::Arc;

use anyhow::Result;
use rustls::ServerConfig;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::config::{ChallengeMode, Config};
use crate::state::{CheckReport, EventBus, EventLevel, TaskStatus, WorkerId};
use crate::workers::acme::{AcmeBackend, AcmeWorker, CertEvent, DynamicCertResolver, LiveAcmeBackend};
use crate::workers::deploy::DeployWorker;
use crate::workers::dns::{DnsBackend, DnsWorker, LiveDnsBackend, NoopDnsBackend};
use crate::workers::network::{
    EgressProber, IpChangeEvent, NetworkWorker, PortMapper, RealEgressProber, default_port_mapper,
};

pub struct SupervisorDeps {
    pub mapper: Arc<dyn PortMapper>,
    pub prober: Arc<dyn EgressProber>,
    pub dns: Arc<dyn DnsBackend>,
    pub acme: Arc<dyn AcmeBackend>,
}

impl SupervisorDeps {
    pub fn live(cfg: &Config) -> Result<Self> {
        let dns: Arc<dyn DnsBackend> = match &cfg.dns {
            Some(d) => Arc::new(LiveDnsBackend::from_config(d)?),
            None => Arc::new(NoopDnsBackend::new()),
        };
        Ok(Self {
            mapper: Arc::new(default_port_mapper(cfg.timing.op_timeout())),
            prober: Arc::new(RealEgressProber::new()?),
            dns,
            acme: Arc::new(LiveAcmeBackend::new(cfg.acme.clone())),
        })
    }
}

pub struct PreparedExpose {
    cfg: Config,
    bus: EventBus,
    net: Arc<NetworkWorker>,
    dns: Arc<DnsWorker>,
    acme: Arc<AcmeWorker>,
    initial_check: CheckReport,
}

impl PreparedExpose {
    pub fn tls_config(&self) -> Result<Arc<ServerConfig>> { self.acme.resolver().server_config() }
    pub fn tls13_config(&self, alpn_protocols: Vec<Vec<u8>>) -> Result<Arc<ServerConfig>> {
        self.acme.resolver().server_config_tls13(alpn_protocols)
    }
    pub fn quic_tls_config(&self) -> Result<Arc<ServerConfig>> { self.tls13_config(vec![b"h3".to_vec()]) }
    pub fn resolver(&self) -> Arc<DynamicCertResolver> { self.acme.resolver() }
    pub fn bus(&self) -> EventBus { self.bus.clone() }
    pub async fn expose(self, local_port: u16) -> Result<RunningGuard> {
        finish_expose(self.cfg, self.bus, self.net, self.dns, self.acme, None, self.initial_check, local_port).await
    }
}

pub struct RunningGuard {
    bus: EventBus,
    cancel: CancellationToken,
    tracker: TaskTracker,
    net: Arc<NetworkWorker>,
    acme: Arc<AcmeWorker>,
}

impl RunningGuard {
    pub fn bus(&self) -> EventBus { self.bus.clone() }
    pub fn tls_config(&self) -> Result<Arc<ServerConfig>> { self.acme.resolver().server_config() }
    pub fn tls13_config(&self, alpn_protocols: Vec<Vec<u8>>) -> Result<Arc<ServerConfig>> {
        self.acme.resolver().server_config_tls13(alpn_protocols)
    }
    pub fn quic_tls_config(&self) -> Result<Arc<ServerConfig>> { self.tls13_config(vec![b"h3".to_vec()]) }
    pub fn network(&self) -> Arc<NetworkWorker> { Arc::clone(&self.net) }
    pub async fn check_now(&self) -> CheckReport { self.net.check_now().await }
    pub async fn renew_now(&self, force: bool) -> Result<()> { self.acme.renew(force).await?; Ok(()) }

    pub async fn shutdown(self) {
        self.bus.set_stage("shutting_down");
        self.cancel.cancel();
        self.tracker.close();
        self.tracker.wait().await;
        self.bus.update_task(WorkerId::Supervisor, TaskStatus::Idle, "shutdown complete", None, None);
    }
}

pub struct AutoExpose;

impl AutoExpose {
    pub async fn prepare(cfg: Config) -> Result<PreparedExpose> {
        let deps = SupervisorDeps::live(&cfg)?;
        Self::prepare_with_deps(cfg, deps, EventBus::new()).await
    }

    pub async fn prepare_with_deps(cfg: Config, deps: SupervisorDeps, bus: EventBus) -> Result<PreparedExpose> {
        cfg.validate()?;
        let (net, dns, acme, initial_check) = boot_gates(&cfg, deps, &bus).await?;
        Ok(PreparedExpose { cfg, bus, net, dns, acme, initial_check })
    }

    pub async fn start_daemon(cfg: Config) -> Result<RunningGuard> {
        let deps = SupervisorDeps::live(&cfg)?;
        Self::start_daemon_with_deps(cfg, deps, EventBus::new()).await
    }

    pub async fn start_daemon_with_deps(cfg: Config, deps: SupervisorDeps, bus: EventBus) -> Result<RunningGuard> {
        cfg.validate()?;
        let (net, dns, acme, initial_check) = boot_gates(&cfg, deps, &bus).await?;
        let deploy = DeployWorker::new(&cfg, bus.clone());
        bus.set_stage("gate_deploy");
        gate(&bus, "deploy gate failed", deploy.run_initial().await)?;
        let local_port = cfg.upnp.local_port;
        finish_expose(cfg, bus, net, dns, acme, Some(deploy), initial_check, local_port).await
    }

    /// One-shot certificate renewal without touching business UPnP mappings, `deploy_hook`,
    /// local port checks, or background daemon loops. Synchronously runs `reload_hook` if renewed.
    pub async fn renew_once(cfg: Config, force: bool) -> Result<CertEvent> {
        let deps = SupervisorDeps::live(&cfg)?;
        Self::renew_once_with_deps(cfg, force, deps, EventBus::new()).await
    }

    pub async fn renew_once_with_deps(cfg: Config, force: bool, deps: SupervisorDeps, bus: EventBus) -> Result<CertEvent> {
        cfg.validate()?;
        bus.set_stage("renew_once");
        let (_, _, acme) = build_workers(&cfg, deps, &bus);
        let deploy = DeployWorker::new(&cfg, bus.clone());
        let ev = acme.renew(force).await?;
        if ev.renewed {
            deploy.run_reload().await?;
        }
        let msg = if ev.renewed {
            format!("renewed cert ({}d left)", ev.days_left)
        } else {
            format!("cert still fresh ({}d left); skipped", ev.days_left)
        };
        bus.update_task(WorkerId::Supervisor, TaskStatus::Ready, msg, None, None);
        Ok(ev)
    }
}

fn build_workers(cfg: &Config, deps: SupervisorDeps, bus: &EventBus) -> (Arc<NetworkWorker>, Arc<DnsWorker>, Arc<AcmeWorker>) {
    let net = Arc::new(NetworkWorker::new(cfg.upnp.clone(), cfg.timing.clone(), deps.mapper, deps.prober, bus.clone()));
    let dns = Arc::new(DnsWorker::new(deps.dns, cfg.timing.clone(), bus.clone()));
    let acme = Arc::new(AcmeWorker::new(cfg.clone(), deps.acme, Arc::clone(&dns), Arc::clone(&net), bus.clone()));
    (net, dns, acme)
}

fn gate<T>(bus: &EventBus, label: &str, res: Result<T>) -> Result<T> {
    res.inspect_err(|e| bus.update_task(WorkerId::Supervisor, TaskStatus::Error, label, None, Some(e.to_string())))
}

async fn boot_gates(
    cfg: &Config,
    deps: SupervisorDeps,
    bus: &EventBus,
) -> Result<(Arc<NetworkWorker>, Arc<DnsWorker>, Arc<AcmeWorker>, CheckReport)> {
    bus.update_task(WorkerId::Supervisor, TaskStatus::Running, "bootstrapping workers", None, None);
    let (net, dns, acme) = build_workers(cfg, deps, bus);
    let check = match cfg.challenge {
        ChallengeMode::Dns01 => {
            bus.set_stage("gate_network_and_cert");
            let (check, cert_res) = tokio::join!(net.check_now(), acme.ensure_cert(false));
            gate(bus, "cert gate failed", cert_res)?;
            check
        }
        ChallengeMode::Http01Standalone { .. } => {
            bus.set_stage("gate_http01_cert");
            gate(bus, "HTTP-01 cert gate failed", acme.ensure_cert(false).await)?;
            match net.last_check().await {
                Some(c) => c,
                None => {
                    bus.set_stage("gate_network");
                    net.check_now().await
                }
            }
        }
    };
    Ok((net, dns, acme, check))
}

#[allow(clippy::too_many_arguments)]
async fn finish_expose(
    cfg: Config,
    bus: EventBus,
    net: Arc<NetworkWorker>,
    dns: Arc<DnsWorker>,
    acme: Arc<AcmeWorker>,
    deploy: Option<DeployWorker>,
    initial_check: CheckReport,
    local_port: u16,
) -> Result<RunningGuard> {
    net.set_local_port(local_port).await;
    bus.set_stage("gate_upnp");
    net.map_business_port_best_effort(cfg.upnp.external_port, local_port).await;

    bus.set_stage("gate_ddns");
    let domains = cfg.ddns_domains();
    if !dns.is_configured() {
        bus.update_task(WorkerId::Dns, TaskStatus::Idle, "disabled (no DNS key)", None, None);
    } else if let Some((v4, v6)) = initial_check.egress.ddns_targets() {
        for domain in &domains {
            if let Err(e) = dns.update_ddns(domain, v4, v6, false).await {
                tracing::warn!(domain, error = %e, "initial DDNS update failed; background loop will retry");
            }
        }
    } else {
        bus.emit(
            WorkerId::Supervisor,
            EventLevel::Warn,
            "ip_check",
            format!("skipped DDNS ({:?}): {}", initial_check.egress.verdict, initial_check.egress.advice.join("; ")),
        );
    }

    bus.set_stage("running");
    let cancel = CancellationToken::new();
    let tracker = TaskTracker::new();
    let (ip_tx, ip_rx) = mpsc::channel::<IpChangeEvent>(8);
    net.attach_ip_sender(ip_tx.clone()).await;

    tracker.spawn(Arc::clone(&net).run_loop(ip_tx, cancel.clone()));
    tracker.spawn(Arc::clone(&dns).run_ddns_loop(domains, ip_rx, cancel.clone()));
    tracker.spawn(Arc::clone(&acme).run_loop(cancel.clone()));
    if let Some(dep) = deploy
        && dep.has_reload_hook()
    {
        tracker.spawn(dep.run_reload_loop(acme.subscribe_cert(), cancel.clone()));
    }

    let live = if cfg.upnp.enabled && cfg.upnp.external_port != 443 {
        format!("live: https://{}:{}", cfg.ddns_domain(), cfg.upnp.external_port)
    } else {
        format!("live: https://{}", cfg.ddns_domain())
    };
    bus.update_task(WorkerId::Supervisor, TaskStatus::Ready, live, None, None);
    Ok(RunningGuard { bus, cancel, tracker, net, acme })
}

type DepsFactory = Arc<dyn Fn(&Config) -> Result<SupervisorDeps> + Send + Sync>;
type NetworkHook = Arc<dyn Fn(Option<Arc<NetworkWorker>>) + Send + Sync>;

/// In-process lifecycle controller supporting cold-start (`awaiting_setup`) and zero-restart hot reload.
pub struct SupervisorRuntime {
    bus: EventBus,
    deps_factory: DepsFactory,
    on_network: NetworkHook,
    active: tokio::sync::Mutex<Option<(CancellationToken, tokio::task::JoinHandle<()>)>>,
}

impl SupervisorRuntime {
    pub fn live(bus: EventBus, on_network: impl Fn(Option<Arc<NetworkWorker>>) + Send + Sync + 'static) -> Self {
        Self::with_deps_factory(bus, SupervisorDeps::live, on_network)
    }

    pub fn with_deps_factory(
        bus: EventBus,
        factory: impl Fn(&Config) -> Result<SupervisorDeps> + Send + Sync + 'static,
        on_network: impl Fn(Option<Arc<NetworkWorker>>) + Send + Sync + 'static,
    ) -> Self {
        Self {
            bus,
            deps_factory: Arc::new(factory),
            on_network: Arc::new(on_network),
            active: tokio::sync::Mutex::new(None),
        }
    }

    /// Stop any previous generation (revoking old UPnP mappings) and boot the new `Config` in-process.
    pub async fn apply(&self, cfg: Config) -> Result<()> {
        cfg.validate()?;
        let deps = (self.deps_factory)(&cfg)?;
        let mut slot = self.active.lock().await;
        if let Some((prev_stop, prev_task)) = slot.take() {
            prev_stop.cancel();
            let _ = prev_task.await;
        }
        let stop = CancellationToken::new();
        let stop_child = stop.clone();
        let bus = self.bus.clone();
        let on_network = Arc::clone(&self.on_network);
        let task = tokio::spawn(async move {
            let guard = tokio::select! {
                biased;
                _ = stop_child.cancelled() => return,
                res = AutoExpose::start_daemon_with_deps(cfg, deps, bus.clone()) => match res {
                    Ok(g) => g,
                    Err(e) => {
                        tracing::warn!(error = %e, "runtime boot failed; control API remains online");
                        return;
                    }
                }
            };
            on_network(Some(guard.network()));
            stop_child.cancelled().await;
            on_network(None);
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
