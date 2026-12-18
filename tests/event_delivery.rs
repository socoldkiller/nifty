use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow};
use certpilot::{BoxFuture, EventBus, EventHandler, EventLevel, TaskEvent, TaskStatus, WorkerId};
use tokio::sync::{Notify, mpsc};
use tokio::time::Instant;

#[test]
fn default_bus_works_without_runtime() {
    let bus = EventBus::builder().build().unwrap();
    bus.reporter(WorkerId::Dns).idle("disabled");
    assert_eq!(bus.snapshot().tasks[&WorkerId::Dns].summary, "disabled");
    let (tx, _) = mpsc::channel(1);
    assert!(EventBus::builder().handler(tx).build().is_err());
    assert!(EventBus::builder().queue_capacity(0).build().is_err());
}

#[tokio::test]
async fn task_events_match_snapshots_and_broadcast_across_bus_clones() {
    let (tx, mut rx) = mpsc::channel(8);
    let bus = EventBus::builder().handler(tx).build().unwrap();
    let mut broadcast = bus.subscribe_events();
    let reporter = bus.clone().reporter(WorkerId::Dns);
    bus.reset("gate_ddns");
    reporter.running("sync");
    let error = anyhow!("denied").context("provider");
    reporter.error("write failed", &error);
    bus.set_stage("running");
    bus.reporter(WorkerId::Supervisor).ready("workers running");
    let snapshot = bus.snapshot();
    assert_eq!(
        snapshot.tasks[&WorkerId::Supervisor].status,
        TaskStatus::Degraded
    );
    assert_eq!(
        snapshot.tasks[&WorkerId::Dns].last_error.as_deref(),
        Some("provider: denied")
    );
    reporter.ready("synced");
    reporter.emit(EventLevel::Info, "dns", "TXT added");
    bus.flush_handlers().await.unwrap();

    use WorkerId::{Dns, Supervisor};
    for (worker, kind, status) in [
        (Supervisor, "stage", None),
        (Dns, "task", Some(TaskStatus::Running)),
        (Dns, "task", Some(TaskStatus::Error)),
        (Supervisor, "stage", None),
        (Supervisor, "task", Some(TaskStatus::Degraded)),
        (Dns, "task", Some(TaskStatus::Ready)),
        (Supervisor, "task", Some(TaskStatus::Ready)),
        (Dns, "dns", None),
    ] {
        let event = rx.try_recv().unwrap();
        let json = serde_json::to_value(&event).unwrap();
        assert_eq!((event.worker, event.kind), (worker, kind));
        assert_eq!(event.status, status);
        assert_eq!(
            json,
            serde_json::to_value(broadcast.try_recv().unwrap()).unwrap()
        );
        if event.status == Some(TaskStatus::Error) {
            assert_eq!(json["status"], "error");
            assert_eq!(json["summary"], "write failed");
            assert_eq!(json["error"], "provider: denied");
            assert_eq!(json["message"], "write failed: provider: denied");
        }
        if kind != "task" {
            assert!(json.get("status").is_none());
            assert!(json.get("summary").is_none());
            assert!(json.get("error").is_none());
        }
    }
    let snapshot = bus.snapshot();
    assert_eq!(
        snapshot.tasks[&WorkerId::Supervisor].status,
        TaskStatus::Ready
    );
    assert_eq!(snapshot.tasks[&WorkerId::Dns].last_error, None);
    drop(reporter);
    drop(bus);
    assert!(
        tokio::time::timeout(Duration::from_secs(1), rx.recv())
            .await
            .unwrap()
            .is_none()
    );
}

struct SlowHandler {
    started: Arc<Notify>,
    release: Arc<Notify>,
    delivered: mpsc::Sender<String>,
}

impl EventHandler for SlowHandler {
    fn handle<'a>(&'a self, event: &'a TaskEvent) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            if event.message == "first" {
                self.started.notify_one();
                self.release.notified().await;
            }
            if event.message == "fail" {
                return Err(anyhow!("simulated delivery failure"));
            }
            self.delivered.send(event.message.clone()).await?;
            Ok(())
        })
    }
}

#[tokio::test(start_paused = true)]
async fn full_or_failing_handler_does_not_block_other_handlers_or_the_bus() {
    let started = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let (delivered, mut slow) = mpsc::channel(8);
    let (tx, mut fast) = mpsc::channel(8);
    let bus = EventBus::builder()
        .queue_capacity(1)
        .handler(SlowHandler {
            started: started.clone(),
            release: release.clone(),
            delivered,
        })
        .handler(tx)
        .build()
        .unwrap();
    let reporter = bus.reporter(WorkerId::Network);
    let mut updates = bus.subscribe_events();
    reporter.running("first");
    started.notified().await;
    assert_eq!(fast.recv().await.unwrap().message, "first");
    reporter.running("queued");
    assert_eq!(fast.recv().await.unwrap().message, "queued");
    reporter.ready("overflow");
    assert_eq!(fast.recv().await.unwrap().message, "overflow");
    assert_eq!(
        bus.snapshot().tasks[&WorkerId::Network].status,
        TaskStatus::Ready
    );
    assert_eq!(updates.len(), 3);
    assert_eq!(updates.try_recv().unwrap().message, "first");
    assert!(slow.try_recv().is_err());

    release.notify_one();
    bus.flush_handlers().await.unwrap();
    assert_eq!(slow.try_recv().unwrap(), "first");
    assert_eq!(slow.try_recv().unwrap(), "queued");
    assert!(slow.try_recv().is_err());

    reporter.running("fail");
    bus.flush_handlers().await.unwrap();
    reporter.ready("recovered");
    bus.flush_handlers().await.unwrap();
    assert_eq!(slow.try_recv().unwrap(), "recovered");
    assert_eq!(fast.try_recv().unwrap().message, "fail");
    assert_eq!(fast.try_recv().unwrap().message, "recovered");
}

#[tokio::test(start_paused = true)]
async fn stalled_deliveries_time_out_and_flush_is_bounded() {
    let (tx, mut rx) = mpsc::channel(1);
    let bus = EventBus::builder().handler(tx).build().unwrap();
    let reporter = bus.reporter(WorkerId::Acme);
    reporter.running("fill channel");
    bus.flush_handlers().await.unwrap();
    reporter.running("blocked");
    reporter.running("also blocked");
    let err = bus.flush_handlers().await.unwrap_err();
    assert!(err.is::<tokio::time::error::Elapsed>());
    // Let the runtime drive both delivery deadlines while the channel stays full.
    tokio::time::sleep(Duration::from_secs(6)).await;
    bus.flush_handlers().await.unwrap();
    assert_eq!(rx.try_recv().unwrap().message, "fill channel");
    reporter.ready("done");
    bus.flush_handlers().await.unwrap();
    assert_eq!(rx.try_recv().unwrap().message, "done");
}

struct DelayedHandler {
    delay: Duration,
    delivered: mpsc::Sender<String>,
}

impl EventHandler for DelayedHandler {
    fn handle<'a>(&'a self, event: &'a TaskEvent) -> BoxFuture<'a, Result<()>> {
        Box::pin(async move {
            tokio::time::sleep(self.delay).await;
            self.delivered.send(event.message.clone()).await?;
            Ok(())
        })
    }
}

#[tokio::test(start_paused = true)]
async fn flush_handlers_drains_multiple_slow_handlers_concurrently() {
    let (tx1, mut rx1) = mpsc::channel(8);
    let (tx2, mut rx2) = mpsc::channel(8);
    let bus = EventBus::builder()
        .handler(DelayedHandler {
            delay: Duration::from_secs(3),
            delivered: tx1,
        })
        .handler(DelayedHandler {
            delay: Duration::from_secs(3),
            delivered: tx2,
        })
        .build()
        .unwrap();

    let started = Instant::now();
    bus.reporter(WorkerId::Dns).ready("synced");
    let flush = tokio::spawn({
        let bus = bus.clone();
        async move { bus.flush_handlers().await }
    });
    // Advance 1ms so both handlers are mid-delivery and both Flush markers are queued
    // before the later event arrives. Sequential flushing would enqueue handler 2's Flush
    // behind "after_flush" and exceed the 5s flush timeout (3s + 3s = 6s).
    tokio::time::sleep(Duration::from_millis(1)).await;
    bus.reporter(WorkerId::Dns).ready("after_flush");

    flush.await.unwrap().unwrap();
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(rx1.try_recv().unwrap(), "synced");
    assert_eq!(rx2.try_recv().unwrap(), "synced");
}

#[tokio::test(start_paused = true)]
async fn flush_waits_for_healthy_handlers_after_a_panic() {
    struct Broken;
    impl EventHandler for Broken {
        fn handle<'a>(&'a self, _: &'a TaskEvent) -> BoxFuture<'a, Result<()>> {
            panic!("handler stopped")
        }
    }
    let (delivered, mut rx) = mpsc::channel(1);
    let bus = EventBus::builder()
        .handler(Broken)
        .handler(DelayedHandler {
            delay: Duration::from_secs(1),
            delivered,
        })
        .build()
        .unwrap();
    bus.reporter(WorkerId::Dns).ready("synced");
    assert!(bus.flush_handlers().await.is_err());
    assert_eq!(rx.try_recv().unwrap(), "synced");
}
