use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{anyhow, bail, Result};
use tokio::task::{AbortHandle, JoinHandle};
use tokio_util::sync::CancellationToken;

#[derive(Default)]
pub(super) struct ProducerFailures(Vec<anyhow::Error>);
impl ProducerFailures {
    #[cfg(test)]
    pub(super) fn into_errors(self) -> Vec<anyhow::Error> {
        self.0
    }
    pub(super) fn errors(&self) -> &[anyhow::Error] {
        &self.0
    }
    pub(super) fn into_result(self) -> Result<()> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(anyhow::Error::new(self))
        }
    }
    pub(super) fn push(&mut self, error: anyhow::Error) {
        self.0.push(error);
    }
}
impl std::fmt::Display for ProducerFailures {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "shutdown failures ({})", self.errors().len())
    }
}
impl std::fmt::Debug for ProducerFailures {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}
impl std::error::Error for ProducerFailures {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.errors().first().map(|error| error.as_ref())
    }
}

// После close последняя публикация тоже должна попасть в терминальный join.
pub(super) async fn join_final_workers() -> Result<()> {
    // The run waits only on its own run group's workers, not the process registry.
    tokio::time::timeout(
        Duration::from_secs(5),
        tor_socks5_runtime::workers::join_run_group(),
    )
    .await
    .map_err(|_| anyhow!("final blocking worker shutdown timed out; run group retained"))?
}

static RETAINED: Mutex<Option<Arc<ProducerTasks>>> = Mutex::new(None);

struct Task {
    abort: AbortHandle,
    handle: tokio::sync::Mutex<Option<JoinHandle<()>>>,
    /// SRV-N10: group name carried into supervision events.
    name: &'static str,
    /// SRV-N10: stable task identity for supervision events.
    task_id: tokio::task::Id,
    /// SRV-N10: a finite producer may complete with `Ok(())` on its own
    /// (one-shot startup work, a disabled optional logger); infinite
    /// producers may only ever end by shutdown.
    finite: bool,
}

pub(super) struct ProducerTasks {
    token: CancellationToken,
    tasks: Mutex<Vec<Arc<Task>>>,
    failure: Mutex<ProducerFailures>,
    #[cfg(test)]
    children: Option<Arc<tor_socks5_runtime::workers::TestWorkers>>,
}

impl ProducerTasks {
    pub(super) fn retain() -> Result<Arc<Self>> {
        let mut retained = RETAINED
            .lock()
            .map_err(|_| anyhow!("producer registry poisoned"))?;
        if retained.is_some() {
            bail!("previous producers are still retained");
        }
        let owner = Arc::new(Self {
            token: CancellationToken::new(),
            tasks: Mutex::new(Vec::new()),
            failure: Mutex::new(ProducerFailures::default()),
            #[cfg(test)]
            children: None,
        });
        *retained = Some(owner.clone());
        Ok(owner)
    }

    #[cfg(test)]
    pub(super) fn is_retained() -> bool {
        RETAINED.lock().unwrap_or_else(|e| e.into_inner()).is_some()
    }

    #[cfg(test)]
    pub(super) fn for_test(token: CancellationToken) -> Arc<Self> {
        Arc::new(Self {
            token,
            tasks: Mutex::new(Vec::new()),
            failure: Mutex::new(ProducerFailures::default()),
            children: Some(Arc::new(tor_socks5_runtime::workers::TestWorkers::default())),
        })
    }

    #[cfg(test)]
    pub(super) async fn has_retained_handle(&self) -> bool {
        let tasks = self.tasks.lock().unwrap_or_else(|e| e.into_inner()).clone();
        for task in tasks {
            if task.handle.lock().await.is_some() {
                return true;
            }
        }
        false
    }

    pub(super) fn token(&self) -> CancellationToken {
        self.token.clone()
    }

    fn install(&self, handles: &mut Vec<JoinHandle<()>>) {
        let mut tasks = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
        for handle in handles.drain(..) {
            // Raw LaunchGuard handles: the bridge-management/onion bundle.
            let task_id = handle.id();
            tasks.push(Arc::new(Task {
                abort: handle.abort_handle(),
                handle: tokio::sync::Mutex::new(Some(handle)),
                name: "bridge-producer",
                task_id,
                finite: false,
            }));
        }
    }

    fn register(&self, name: &'static str, handle: JoinHandle<()>, finite: bool) {
        let mut tasks = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
        let task_id = handle.id();
        tasks.push(Arc::new(Task {
            abort: handle.abort_handle(),
            handle: tokio::sync::Mutex::new(Some(handle)),
            name,
            task_id,
            finite,
        }));
    }

    #[cfg(test)]
    pub(super) fn add(&self, handle: JoinHandle<()>) {
        self.register("producer", handle, false);
    }

    /// SRV-N10: register an infinite producer (runs until shutdown); its
    /// group `name` appears in supervision events.
    pub(super) fn add_named(&self, name: &'static str, handle: JoinHandle<()>) {
        self.register(name, handle, false);
    }

    /// SRV-N10: register a producer whose normal `Ok(())` completion while
    /// serving is expected (finite one-shot work). Panics are still
    /// supervised; see [`Self::supervise_once`].
    pub(super) fn add_finite_named(&self, name: &'static str, handle: JoinHandle<()>) {
        self.register(name, handle, true);
    }

    pub(super) fn cancel(&self) {
        self.token.cancel();
    }

    pub(super) fn abort(&self) {
        self.cancel();
        let tasks = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
        for task in tasks.iter() {
            task.abort.abort();
        }
    }

    pub(super) async fn recover() -> Result<()> {
        let owner = RETAINED
            .lock()
            .map_err(|_| anyhow!("producer registry poisoned"))?
            .clone();
        if let Some(owner) = owner {
            owner.abort();
            owner.join(Duration::from_secs(5)).await?;
        }
        Ok(())
    }

    /// SRV-N10 serving supervision: reap producers that finished on their own
    /// while the server is serving. Called from the `phase_serve` reap tick
    /// (no detached monitor task, no second timer). Unexpected completion of
    /// an infinite producer, or any panic/failure, is logged as `error!` (by
    /// group name and task id, never the panic payload) and retained in
    /// `failure`, so the terminal shutdown result still reports it exactly as
    /// an unobserved failure would have been. The server is neither restarted
    /// nor stopped; finite producers that return normally and producer
    /// cancellation are reaped silently.
    pub(super) async fn supervise_once(&self) {
        let tasks = self.tasks.lock().unwrap_or_else(|e| e.into_inner()).clone();
        for task in tasks {
            let mut slot = task.handle.lock().await;
            let Some(handle) = slot.as_mut() else {
                continue;
            };
            if !handle.is_finished() {
                continue;
            }
            let result = handle.await;
            slot.take();
            match result {
                // Finite producer did its one-shot job; a cancelled token
                // means cooperative shutdown — neither is an anomaly.
                Ok(()) if task.finite || self.token.is_cancelled() => {}
                Ok(()) => {
                    tracing::error!(
                        producer = task.name,
                        task_id = ?task.task_id,
                        "producer task exited unexpectedly while serving; continuing without restart or stop"
                    );
                }
                // Normal cancellation belongs to the shutdown choreography.
                Err(error) if error.is_cancelled() => {}
                Err(error) => {
                    let kind = if error.is_panic() {
                        "producer task panicked while serving"
                    } else {
                        "producer task failed while serving"
                    };
                    tracing::error!(
                        producer = task.name,
                        task_id = ?task.task_id,
                        "{kind}; continuing without restart or stop"
                    );
                    // Retain the error for the terminal shutdown result —
                    // same accounting an unsupervised shutdown join performs.
                    self.failure
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .push(anyhow::Error::new(error));
                }
            }
        }
    }

    #[cfg(test)]
    pub(super) fn supervised_failure_count(&self) -> usize {
        self.failure
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .errors()
            .len()
    }

    /// cancel-safe: да — ожидания сохраняют дескрипторы и ошибки для повтора.
    pub(super) async fn join(&self, budget: Duration) -> Result<()> {
        let tasks = self.tasks.lock().unwrap_or_else(|e| e.into_inner()).clone();
        tokio::time::timeout(budget, async {
            for task in tasks {
                let mut slot = task.handle.lock().await;
                if let Some(handle) = slot.as_mut() {
                    let result = handle.await;
                    slot.take();
                    if let Err(error) = result {
                        if !error.is_cancelled() {
                            tracing::warn!("producer task failed");
                            self.failure
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .push(anyhow::Error::new(error));
                        }
                    }
                }
            }
            #[cfg(not(test))]
            let children_result = tor_socks5_runtime::workers::join_run_group().await;
            #[cfg(test)]
            let children_result = match &self.children {
                Some(children) => children.join().await,
                None => tor_socks5_runtime::workers::join_run_group().await,
            };
            if let Err(error) = children_result {
                self.failure
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(error);
            }
        })
        .await
        .map_err(|_| anyhow!("producer shutdown timed out; handles retained"))?;
        let mut retained = RETAINED
            .lock()
            .map_err(|_| anyhow!("producer registry poisoned"))?;
        if retained
            .as_ref()
            .is_some_and(|owner| std::ptr::eq(owner.as_ref(), self))
        {
            *retained = None;
        }
        let failure = std::mem::take(&mut *self.failure.lock().unwrap_or_else(|e| e.into_inner()));
        failure.into_result()
    }
}

// Старому запуску нужен изменяемый Vec. Передаём его и при раскрутке стека,
// и при успехе, до любой точки приостановки или возможной ошибки запуска.
// Число задач ограничено фиксированными производителями и числом onion-служб
// из доверенной конфигурации; подключения клиентов не увеличивают этот список.
pub(super) struct LaunchGuard {
    owner: Arc<ProducerTasks>,
    pub(super) handles: Vec<JoinHandle<()>>,
    committed: bool,
}
impl LaunchGuard {
    pub(super) fn new(owner: Arc<ProducerTasks>) -> Self {
        Self {
            owner,
            handles: Vec::new(),
            committed: false,
        }
    }
    pub(super) fn commit(mut self) {
        self.owner.install(&mut self.handles);
        self.committed = true;
    }
}
impl Drop for LaunchGuard {
    fn drop(&mut self) {
        self.owner.install(&mut self.handles);
        if !self.committed {
            self.owner.abort();
        }
    }
}

pub(super) struct RunGuard(pub(super) Arc<ProducerTasks>);
impl Drop for RunGuard {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::oneshot;

    fn owner() -> Arc<ProducerTasks> {
        ProducerTasks::for_test(CancellationToken::new())
    }

    fn gated() -> (oneshot::Sender<()>, JoinHandle<()>) {
        let (tx, rx) = oneshot::channel();
        (
            tx,
            tokio::spawn(async move {
                let _ = rx.await;
            }),
        )
    }

    #[derive(Debug)]
    struct First;
    #[derive(Debug)]
    struct Second;
    impl std::fmt::Display for First {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "first secret")
        }
    }
    impl std::fmt::Display for Second {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(f, "second secret")
        }
    }
    impl std::error::Error for First {}
    impl std::error::Error for Second {}

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pre_launch_cancellation_retains_parked_maintenance_until_join() {
        use tor_socks5_runtime::test_seams::{ParkedGate, Site, HANG_GUARD};
        let _serial = super::super::owners::TEST_LIFECYCLE.lock().await;
        // Install a run group so the parked config-load worker lands in the
        // run-scoped slots and `owner.join` actually waits on it.
        tor_socks5_runtime::workers::begin_run_group().unwrap();
        let _ = rustls::crypto::ring::default_provider().install_default();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("proxy.ktav");
        let mut cfg = crate::config::Config::default();
        cfg.bridges.use_seeds = false;
        cfg.bridges.auto_fetch = false;
        cfg.bridges.lines = vec!["8.8.8.8:443 1111111111111111111111111111111111111111".into()];
        cfg.pre_proxies = Some(
            "127.0.0.1:1080"
                .parse::<proxy_config::Socks5Endpoint>()
                .unwrap()
                .into(),
        );
        cfg.write(&path).unwrap();
        let settings = tor_socks5_runtime::tor_setup::build_tor_settings(&cfg, &path)
            .await
            .unwrap();
        let tunnel = arti_wrapper::TorTunnel::create_unbootstrapped_with(settings.clone()).unwrap();
        // Seed the active-bridge set, as the production launch path does.
        let handle =
            tor_socks5_runtime::tor_watchdog::TorHandle::new_with_settings(tunnel, &settings);
        let gate = ParkedGate::arm(Site::MaintenanceConfigLoad, &path);
        let owner = ProducerTasks::retain().unwrap();
        let mut launch = LaunchGuard::new(owner.clone());
        tor_socks5_runtime::bridge_producers::launch_producers(
            handle,
            path,
            &cfg,
            tor_socks5_runtime::arti_observability::ObservationSink::new(),
            settings,
            tor_socks5_runtime::pt::PtBinary::Environment,
            owner.token(),
            &mut launch.handles,
        );
        launch.commit();
        let waiter = gate.clone();
        tokio::task::spawn_blocking(move || waiter.wait_parked(HANG_GUARD))
            .await
            .unwrap();
        owner.cancel();
        // Post-H9 the maintenance task exits promptly on cancellation without
        // waiting for the parked config load. The load worker runs through
        // the run-style wrapper, so it stays registered in the process
        // registry (not the run group); the run-group join completes without
        // waiting on it, and the parked worker is drained via the registry
        // join after the gate is released.
        // A real budget: the maintenance task needs a scheduler turn to observe
        // the cancellation; the join must still not wait on the parked worker.
        owner.join(Duration::from_secs(10)).await.unwrap();
        assert!(
            tor_socks5_runtime::workers::global_busy_count().await >= 1,
            "parked blocking config load must stay registered across cancellation"
        );
        gate.release();
        owner.join(Duration::from_secs(10)).await.unwrap();
        assert!(!owner.has_retained_handle().await);
        // Join the process registry so the released parked worker is reaped.
        tor_socks5_runtime::workers::join_blocking_workers()
            .await
            .unwrap();
        assert_eq!(
            tor_socks5_runtime::workers::global_busy_count().await,
            0,
            "released worker must be joined and the registry drained"
        );
        tor_socks5_runtime::workers::end_run_group(Duration::from_secs(10))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn producer_failures_format_the_first_anyhow_chain_once() {
        let mut failures = ProducerFailures::default();
        failures.push(
            anyhow!("root failure")
                .context("inner context")
                .context("outer context"),
        );
        let error = failures.into_result().unwrap_err();
        let formatted = format!("{error:#}");

        assert_eq!(formatted.matches("outer context").count(), 1);
        assert_eq!(formatted.matches("inner context").count(), 1);
        assert_eq!(formatted.matches("root failure").count(), 1);
    }

    #[tokio::test]
    async fn cancelled_join_preserves_outer_and_distinct_child_failures() {
        use std::error::Error as _;
        let owner = owner();
        let children = owner.children.as_ref().unwrap().clone();
        let (started_tx, started_rx) = oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let caller = tokio::spawn(async move {
            let first = children
                .spawn_fallible(|| Err::<(), _>(anyhow::Error::new(First).context("first context")))
                .await
                .unwrap();
            let second = children
                .spawn_fallible(move || {
                    let _ = started_tx.send(());
                    let _ = release_rx.recv();
                    Err::<(), _>(anyhow::Error::new(Second).context("second context"))
                })
                .await
                .unwrap();
            let _receivers = (first, second);
            std::future::pending::<()>().await;
        });
        started_rx.await.unwrap();
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        let panic = tokio::spawn(async {
            panic!("outer secret");
        });
        owner.add(panic);
        let mut join = Box::pin(owner.join(Duration::from_secs(30)));
        std::future::poll_fn(|cx| {
            assert!(std::future::Future::poll(join.as_mut(), cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        drop(join);
        release_tx.send(()).unwrap();
        let error = owner.join(Duration::from_secs(5)).await.unwrap_err();
        let failures = error.downcast_ref::<ProducerFailures>().unwrap();
        assert_eq!(failures.errors().len(), 2);
        assert!(failures.source().unwrap().is::<tokio::task::JoinError>());
        assert!(failures.errors()[0]
            .downcast_ref::<tokio::task::JoinError>()
            .unwrap()
            .is_panic());
        let children = failures.errors()[1]
            .downcast_ref::<tor_socks5_runtime::workers::WorkerFailures>()
            .unwrap();
        assert_eq!(children.errors().len(), 2);
        assert!(children
            .errors()
            .iter()
            .any(|e| e.chain().any(|cause| cause.is::<First>())));
        assert!(children
            .errors()
            .iter()
            .any(|e| e.chain().any(|cause| cause.is::<Second>())));
        assert!(children
            .errors()
            .iter()
            .any(|e| e.chain().any(|cause| cause.to_string() == "first context")));
        assert!(children
            .errors()
            .iter()
            .any(|e| e.chain().any(|cause| cause.to_string() == "second context")));
        assert!(!format!("{error}").contains("secret"));
        let mut terminal = ProducerFailures::default();
        terminal.push(anyhow!("other shutdown error"));
        terminal.push(error);
        let terminal = terminal.into_result().unwrap_err();
        let terminal = terminal.downcast_ref::<ProducerFailures>().unwrap();
        assert!(terminal.errors()[1]
            .downcast_ref::<ProducerFailures>()
            .is_some());
        owner.join(Duration::from_secs(5)).await.unwrap();
    }

    #[tokio::test]
    async fn launch_guard_retains_on_unwind() {
        let owner = owner();
        let (_tx, handle) = gated();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut guard = LaunchGuard::new(owner.clone());
            guard.handles.push(handle);
            panic!("проверка раскрутки");
        }));
        assert!(result.is_err());
        assert!(owner.token.is_cancelled());
        assert_eq!(owner.tasks.lock().unwrap().len(), 1);
        owner.join(Duration::from_secs(5)).await.unwrap();
    }

    #[tokio::test]
    async fn launch_guard_retains_on_cancel() {
        let owner = owner();
        let (ready_tx, ready_rx) = oneshot::channel();
        let (_tx, handle) = gated();
        let owner_clone = owner.clone();
        let launch = tokio::spawn(async move {
            let mut guard = LaunchGuard::new(owner_clone);
            guard.handles.push(handle);
            let _ = ready_tx.send(());
            std::future::pending::<()>().await;
        });
        ready_rx.await.unwrap();
        launch.abort();
        let _ = launch.await;
        assert!(owner.token.is_cancelled());
        assert_eq!(owner.tasks.lock().unwrap().len(), 1);
        owner.join(Duration::from_secs(5)).await.unwrap();
    }

    #[tokio::test]
    async fn timeout_retains_handle_for_retry() {
        let owner = owner();
        let (tx, handle) = gated();
        owner.add(handle);
        assert!(owner.join(Duration::ZERO).await.is_err());
        let task = owner.tasks.lock().unwrap()[0].clone();
        assert!(task.handle.lock().await.is_some());
        tx.send(()).unwrap();
        owner.join(Duration::from_secs(5)).await.unwrap();
        assert!(task.handle.lock().await.is_none());
    }

    #[tokio::test]
    async fn run_guard_cancels_and_retains_handle() {
        let owner = owner();
        let (_tx, handle) = gated();
        owner.add(handle);
        let (ready_tx, ready_rx) = oneshot::channel();
        let owner_clone = owner.clone();
        let run = tokio::spawn(async move {
            let _guard = RunGuard(owner_clone);
            let _ = ready_tx.send(());
            std::future::pending::<()>().await;
        });
        ready_rx.await.unwrap();
        run.abort();
        let _ = run.await;
        assert!(owner.token.is_cancelled());
        assert_eq!(owner.tasks.lock().unwrap().len(), 1);
        owner.join(Duration::from_secs(5)).await.unwrap();
    }

    #[tokio::test]
    async fn aborted_outer_retains_blocking_child_until_joined() {
        let owner = owner();
        let (started_tx, started_rx) = oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let children = owner.children.as_ref().unwrap().clone();
        owner.add(tokio::spawn(async move {
            let result = children
                .spawn(move || {
                    let _ = started_tx.send(());
                    let _ = release_rx.recv();
                })
                .await
                .unwrap();
            let _ = result.await;
        }));
        started_rx.await.unwrap();
        owner.abort();
        let task = owner.tasks.lock().unwrap()[0].clone();
        {
            let mut slot = task.handle.lock().await;
            let _ = slot.as_mut().unwrap().await;
            slot.take();
        }
        assert!(owner.join(Duration::ZERO).await.is_err());
        release_tx.send(()).unwrap();
        owner.join(Duration::from_secs(5)).await.unwrap();
    }

    #[tokio::test]
    async fn panic_is_reported_after_all_handles_are_reaped() {
        let owner = owner();
        owner.add(tokio::spawn(async {
            panic!("проверка ошибки");
        }));
        let (tx, handle) = gated();
        owner.add(handle);
        assert!(owner.join(Duration::ZERO).await.is_err());
        tx.send(()).unwrap();
        assert!(owner.join(Duration::from_secs(5)).await.is_err());
        let tasks = owner.tasks.lock().unwrap().clone();
        for task in tasks {
            assert!(task.handle.lock().await.is_none());
        }
    }

    /// SRV-N10: in-memory tracing capture for supervision-event assertions.
    #[derive(Clone, Default)]
    struct Capture(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Capture {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
        type Writer = Capture;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    /// SRV-N10 regression: the serving supervision reaps finished producers,
    /// names the anomalous ones (group name + task id, never the panic
    /// payload), stays silent for finite completion and token cancellation,
    /// and retains the panic so the shutdown join still reports it.
    /// Deterministic: gated producers are driven through a oneshot and the
    /// completion wait is bounded by the paused clock.
    #[tokio::test(start_paused = true)]
    async fn supervision_classifies_completion_kinds_and_names_them() {
        let capture = Capture::default();
        let _guard = tracing::subscriber::set_default(
            tracing_subscriber::fmt::Subscriber::builder()
                .with_ansi(false)
                .with_writer(capture.clone())
                .with_max_level(tracing::Level::ERROR)
                .finish(),
        );
        let owner = owner();

        // Phase 1 — serving (token not cancelled): infinite producers must
        // only ever end by shutdown, so an early `Ok` is the anomaly SRV-N10
        // guards against; finite one-shot completion is expected.
        let (ok_tx, ok_rx) = oneshot::channel::<()>();
        owner.add_named(
            "infinite-ok",
            tokio::spawn(async move {
                let _ = ok_rx.await;
            }),
        );
        let (panic_tx, panic_rx) = oneshot::channel::<()>();
        owner.add_named(
            "infinite-panic",
            tokio::spawn(async move {
                let _ = panic_rx.await;
                panic!("supervision payload secret");
            }),
        );
        // Finite one-shot completion is expected and stays silent.
        owner.add_finite_named("one-shot-ok", tokio::spawn(async {}));

        ok_tx.send(()).unwrap();
        panic_tx.send(()).unwrap();
        // Bounded wait: every phase-1 producer reaches a terminal state
        // under the paused clock before the supervision scan runs.
        tokio::time::timeout(Duration::from_secs(60), async {
            loop {
                let tasks = owner.tasks.lock().unwrap().clone();
                if tasks.iter().all(|task| task.abort.is_finished()) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("phase-1 producers must reach a terminal state under the paused clock");

        owner.supervise_once().await;
        let log = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
        assert_eq!(log.matches("exited unexpectedly while serving").count(), 1);
        assert!(log.contains("infinite-ok"));
        assert_eq!(log.matches("panicked while serving").count(), 1);
        assert!(log.contains("infinite-panic"));
        assert!(log.contains("task_id"));
        // Panic payloads are never logged; the finite completion stays silent.
        assert!(!log.contains("supervision payload secret"));
        assert!(!log.contains("one-shot-ok"));

        // The panic is retained for the terminal shutdown join.
        assert_eq!(owner.supervised_failure_count(), 1);
        assert!(!owner.has_retained_handle().await);

        // Phase 2 — token-cooperative cancellation: a producer ending through
        // the cancellation token after `cancel()` is normal shutdown and must
        // be reaped silently by a later scan.
        let token = owner.token();
        owner.add_named(
            "cancelled",
            tokio::spawn(async move {
                token.cancelled().await;
            }),
        );
        owner.cancel();
        tokio::time::timeout(Duration::from_secs(60), async {
            loop {
                let tasks = owner.tasks.lock().unwrap().clone();
                if tasks.iter().all(|task| task.abort.is_finished()) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the cancelled producer must reach a terminal state under the paused clock");
        owner.supervise_once().await;
        let log = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
        assert!(!log.contains("\"cancelled\""));
        assert_eq!(
            owner.supervised_failure_count(),
            1,
            "cooperative cancellation must not be retained as a failure"
        );
        assert!(!owner.has_retained_handle().await);

        let error = owner.join(Duration::from_secs(5)).await.unwrap_err();
        let failures = error.downcast_ref::<ProducerFailures>().unwrap();
        assert_eq!(failures.errors().len(), 1);
        assert!(failures.errors()[0]
            .downcast_ref::<tokio::task::JoinError>()
            .unwrap()
            .is_panic());
    }
}
