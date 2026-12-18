use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use tokio::runtime::Handle;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinSet;
use tokio::time::timeout;

use super::{DEFAULT_QUEUE_CAPACITY, EventBus, TaskEvent};
use crate::BoxFuture;

const TIMEOUT: Duration = Duration::from_secs(5);

/// An asynchronous event handler. Each registered handler processes one event at a time.
/// Implementations should use nonblocking I/O and tolerate cancellation on timeout.
///
/// ```
/// use certpilot::{BoxFuture, EventBus, EventHandler, TaskEvent, WorkerId};
/// use tokio::sync::mpsc;
///
/// struct JsonForwarder(mpsc::Sender<Vec<u8>>);
///
/// impl EventHandler for JsonForwarder {
///     fn handle<'a>(&'a self, event: &'a TaskEvent) -> BoxFuture<'a, anyhow::Result<()>> {
///         Box::pin(async move {
///             self.0.send(serde_json::to_vec(event)?).await?;
///             Ok(())
///         })
///     }
/// }
///
/// # #[tokio::main]
/// # async fn main() -> anyhow::Result<()> {
/// let (tx, mut rx) = mpsc::channel(32);
/// let bus = EventBus::builder().handler(JsonForwarder(tx)).build()?;
/// bus.reporter(WorkerId::Dns).ready("synced");
/// bus.flush_handlers().await?;
/// let data = rx.try_recv()?;
/// assert_eq!(serde_json::from_slice::<serde_json::Value>(&data)?["status"], "ready");
/// # Ok(())
/// # }
/// ```
pub trait EventHandler: Send + Sync + 'static {
    fn handle<'a>(&'a self, event: &'a TaskEvent) -> BoxFuture<'a, Result<()>>;

    fn name(&self) -> &'static str {
        std::any::type_name::<Self>()
    }
}

impl EventHandler for mpsc::Sender<TaskEvent> {
    fn handle<'a>(&'a self, event: &'a TaskEvent) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            self.send(event.clone())
                .await
                .context("event receiver closed")
        })
    }
}

pub struct EventBusBuilder {
    handlers: Vec<Box<dyn EventHandler>>,
    capacity: usize,
}

impl Default for EventBusBuilder {
    fn default() -> Self {
        Self {
            handlers: Vec::new(),
            capacity: DEFAULT_QUEUE_CAPACITY,
        }
    }
}

impl EventBusBuilder {
    pub fn handler(mut self, handler: impl EventHandler) -> Self {
        self.handlers.push(Box::new(handler));
        self
    }

    /// Maximum queued events per handler. A full queue drops new events for that handler only.
    pub fn queue_capacity(mut self, capacity: usize) -> Self {
        self.capacity = capacity;
        self
    }

    /// With handlers attached, call inside a Tokio runtime with time enabled.
    pub fn build(self) -> Result<EventBus> {
        ensure!(
            (1..=tokio::sync::Semaphore::MAX_PERMITS).contains(&self.capacity),
            "invalid event handler queue capacity"
        );
        if self.handlers.is_empty() {
            return Ok(EventBus::new());
        }
        let runtime = Handle::try_current().context("event handlers require a Tokio runtime")?;
        let deliveries = self
            .handlers
            .into_iter()
            .map(|h| DeliveryWorker::spawn(&runtime, h, self.capacity))
            .collect();
        Ok(EventBus::with_deliveries(deliveries))
    }
}

impl EventBus {
    /// Wait for queued external handler delivery attempts, including those from other bus clones.
    /// This does not guarantee delivery by an external broker.
    pub async fn flush_handlers(&self) -> Result<()> {
        if self.deliveries.is_empty() {
            return Ok(());
        }
        timeout(TIMEOUT, async {
            let mut tasks = JoinSet::new();
            for worker in self.deliveries.iter() {
                tasks.spawn(worker.clone().flush());
            }
            let mut result = Ok(());
            while let Some(res) = tasks.join_next().await {
                result = result.and(res.context("event handler flush task aborted").flatten());
            }
            result
        })
        .await
        .context("event handler flush timed out")?
    }
}

enum DeliveryMsg {
    Event(Arc<TaskEvent>),
    Flush(oneshot::Sender<()>),
}

#[derive(Clone)]
pub(super) struct DeliveryWorker {
    name: &'static str,
    tx: mpsc::Sender<DeliveryMsg>,
}

impl DeliveryWorker {
    fn spawn(runtime: &Handle, handler: Box<dyn EventHandler>, capacity: usize) -> Self {
        let name = handler.name();
        let (tx, mut rx) = mpsc::channel(capacity);
        // Only EventBus owns senders. Dropping its last clone lets the worker drain and exit.
        runtime.spawn(async move {
            while let Some(msg) = rx.recv().await {
                match msg {
                    DeliveryMsg::Event(event) => {
                        if let Err(e) = timeout(TIMEOUT, handler.handle(&event))
                            .await.context("event delivery timed out").flatten()
                        {
                            tracing::warn!(handler = name, error = %format_args!("{e:#}"), "event delivery failed");
                        }
                    }
                    DeliveryMsg::Flush(ack_tx) => {
                        let _ = ack_tx.send(());
                    }
                }
            }
        });
        Self { name, tx }
    }

    pub(super) fn try_send(&self, event: Arc<TaskEvent>) {
        if let Err(e) = self.tx.try_send(DeliveryMsg::Event(event)) {
            tracing::warn!(handler = self.name, error = %e, "event dropped");
        }
    }

    async fn flush(self) -> Result<()> {
        let (ack_tx, ack_rx) = oneshot::channel();
        let stopped = || format!("event handler {} stopped", self.name);
        self.tx
            .send(DeliveryMsg::Flush(ack_tx))
            .await
            .with_context(stopped)?;
        ack_rx.await.with_context(stopped)
    }
}
