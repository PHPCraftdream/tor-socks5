use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Result};
use arti_wrapper::{Settings, Socks5PreEndpoint, TorTunnel};
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use tor_socks5_runtime::tor_watchdog::TorHandle;

mod storage;

static RETAINED: std::sync::Mutex<Option<Arc<OwnerRegistry>>> = std::sync::Mutex::new(None);

#[cfg(test)]
pub(super) static TEST_LIFECYCLE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Extra Tor clients ("owners") the process can host besides the main one.
/// One shared limit: `route::MAX_PRE_OWNERS` (route admission) and `storage`
/// (slot locks) both derive from it.
pub(crate) const MAX_OWNERS: usize = crate::route::MAX_PRE_OWNERS;
const CAPACITY: usize = MAX_OWNERS + 1;

pub(super) const SETUP_DEADLINE: Duration = Duration::from_secs(120);

/// Clients started at the same time when a pool is brought up in the background.
/// The permits of one semaphore are shared by every background batch of the
/// registry, so overlapping batches (per-connection and startup) together
/// start at most `START_CONCURRENCY` clients.
const START_CONCURRENCY: usize = 3;

/// How long a retry of a failed background start waits between attempts.
const START_RETRY_INTERVAL: Duration = Duration::from_secs(30);

struct Entry {
    pre: Option<Socks5PreEndpoint>,
    state: Mutex<EntryState>,
    /// Set when the owner's client can carry a connection: the constructor
    /// finished successfully (or the entry was adopted in tests) and no close
    /// is in progress. Read without the state lock by `is_ready`.
    ready: std::sync::atomic::AtomicBool,
}

#[derive(Debug)]
struct ConstructorCancelled;

impl std::fmt::Display for ConstructorCancelled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("owner Tor startup cancelled")
    }
}
impl std::error::Error for ConstructorCancelled {}

struct Constructed {
    tunnel: TorTunnel,
    slot: usize,
    outcome: Result<()>,
}

struct EntryState {
    constructing: Option<JoinHandle<Result<Constructed>>>,
    teardown: Option<JoinHandle<()>>,
    slot: Option<usize>,
    tunnel: Option<TorTunnel>,
    attempted: bool,
    /// Set when a background start batch has scheduled this endpoint, so a
    /// concurrent batch does not schedule it twice. Checked and set under the
    /// entry lock, unlike `attempted` (which is set only when the constructor
    /// actually starts).
    scheduled: bool,
    failed: bool,
}

struct State {
    closed: bool,
    entries: Vec<Arc<Entry>>,
    /// Endpoints with a revival retry in flight; one per endpoint at a time.
    /// Unfinished revival tasks are stored and joined via the unified `joins`
    /// storage, not here.
    revivals: Vec<Socks5PreEndpoint>,
    /// Endpoints with a retry loop for a failed background start in flight;
    /// one loop per endpoint at a time. Cleared by close.
    start_retries: Vec<Socks5PreEndpoint>,
}

#[cfg(test)]
type BootstrapHook =
    Arc<dyn Fn() -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> + Send + Sync>;

#[cfg(test)]
type ReviveHook = Arc<
    dyn Fn() -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<()>> + Send>>
        + Send
        + Sync,
>;

pub(super) struct OwnerRegistry {
    global_pre: Option<Socks5PreEndpoint>,
    global: TorHandle,
    settings: Option<Settings>,
    state: Mutex<State>,
    /// Dedicated close storage for background task handles (revival retries
    /// and background starts), separate from `state`. The state lock guard is
    /// never held across an await; the `joins` guard is (close joins by
    /// awaiting `&mut` handles in place), which is deadlock-free because
    /// close sets `state.closed` before acquiring `joins`, so every
    /// registration that reaches `joins` observes `closed` and returns
    /// without it. Handles stay stored while awaited, so a cancelled join is
    /// retried by a later close attempt. Lock order: `state` before `joins`,
    /// never the reverse.
    joins: Mutex<Vec<JoinHandle<()>>>,
    cancel: CancellationToken,
    close_failed: std::sync::atomic::AtomicBool,
    /// Rotation state of the pre pools in use; owners are its members' clients.
    /// Shared with the server's publication validator via
    /// [`Self::with_shared_pre_scopes`] so late-bound validation sees the
    /// retained scopes.
    pre_scopes: Arc<route_pool::ScopeMap>,
    /// Shared limit of concurrent alternate-client constructor starts across
    /// batches and first-use traffic (not the main client or revivals).
    start_permits: Arc<tokio::sync::Semaphore>,
    #[cfg(test)]
    storage_quarantine: Arc<std::sync::Mutex<storage::Quarantine>>,
    /// Test seam: number of stock PT pre proxy validations performed.
    #[cfg(test)]
    pt_check_count: Arc<std::sync::atomic::AtomicUsize>,
    /// Test seam: incremented exactly at alternate constructor spawn.
    #[cfg(test)]
    test_spawn_counter: Option<Arc<std::sync::atomic::AtomicUsize>>,
    #[cfg(test)]
    bootstrap_hook: Option<BootstrapHook>,
    #[cfg(test)]
    revive_hook: Option<ReviveHook>,
    /// Test seam: when set, the background batch task itself panics after
    /// its constructors complete, to exercise the abnormal-completion
    /// wiring deterministically (no network, no timing).
    #[cfg(test)]
    test_panic_in_batch: std::sync::atomic::AtomicBool,
    /// Test-only interval override for the background start retry loop.
    #[cfg(test)]
    retry_interval: Duration,
    /// Test seam: notified whenever an owner becomes ready.
    #[cfg(test)]
    test_ready_notify: Arc<tokio::sync::Notify>,
}

pub(super) struct Owner {
    global: Option<TorHandle>,
    alternate: Option<Arc<Entry>>,
    selected: Option<TorTunnel>,
}

impl OwnerRegistry {
    #[cfg(test)]
    pub(super) fn new(global: TorHandle, settings: Settings) -> Result<Self> {
        let global_pre = settings.pre_endpoint.clone();
        Self::new_with_template(global, global_pre, Ok(settings))
    }

    pub(super) fn new_with_template(
        global: TorHandle,
        global_pre: Option<Socks5PreEndpoint>,
        template: Result<Settings>,
    ) -> Result<Self> {
        Ok(Self {
            global_pre,
            global,
            settings: template.ok(),
            state: Mutex::new(State {
                closed: false,
                entries: Vec::new(),
                revivals: Vec::new(),
                start_retries: Vec::new(),
            }),
            joins: Mutex::new(Vec::new()),
            cancel: CancellationToken::new(),
            start_permits: Arc::new(tokio::sync::Semaphore::new(START_CONCURRENCY)),
            close_failed: std::sync::atomic::AtomicBool::new(false),
            pre_scopes: Arc::new(route_pool::ScopeMap::new()),
            #[cfg(test)]
            retry_interval: START_RETRY_INTERVAL,
            #[cfg(test)]
            test_ready_notify: Arc::new(tokio::sync::Notify::new()),
            #[cfg(test)]
            storage_quarantine: Arc::new(std::sync::Mutex::new(storage::Quarantine::new())),
            #[cfg(test)]
            pt_check_count: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            #[cfg(test)]
            test_spawn_counter: None,
            #[cfg(test)]
            bootstrap_hook: None,
            #[cfg(test)]
            revive_hook: None,
            #[cfg(test)]
            test_panic_in_batch: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// The client for a pre endpoint: the main one when it is the main
    /// client's own endpoint, otherwise an owner that is built on first use.
    /// `None` selects a client without a pre proxy.
    ///
    /// cancel-safe: YES — отмена сохраняет запущенный конструктор в записи реестра.
    pub(super) async fn select_endpoint(&self, pre: Option<Socks5PreEndpoint>) -> Result<Owner> {
        tokio::select! {
            biased;
            _ = self.cancel.cancelled() => bail!("registry is closed"),
            result = self.select_inner(pre) => result,
        }
    }

    pub(super) fn pre_scopes(&self) -> &route_pool::ScopeMap {
        &self.pre_scopes
    }

    /// Builder: replace the registry's pre-scope map with a shared one so
    /// the server's publication validator can late-bind to the same retained
    /// scopes. Preserves the existing constructors; call right after
    /// `new_with_template` (or `new`).
    pub(super) fn with_shared_pre_scopes(mut self, pre_scopes: Arc<route_pool::ScopeMap>) -> Self {
        self.pre_scopes = pre_scopes;
        self
    }

    pub(super) fn is_closing(&self) -> bool {
        self.cancel.is_cancelled()
    }

    /// Whether the client for `pre` can carry a connection right now: it is
    /// the main client, or its owner finished starting and is not failed.
    pub(super) async fn is_ready(&self, pre: &Option<Socks5PreEndpoint>) -> bool {
        if *pre == self.global_pre {
            return true;
        }
        let entry = {
            let state = self.state.lock().await;
            state
                .entries
                .iter()
                .find(|entry| entry.pre == *pre)
                .cloned()
        };
        entry.is_some_and(|entry| entry.ready.load(std::sync::atomic::Ordering::Acquire))
    }

    /// Starts the clients of `pres` in the background, a few at a time, and
    /// Returns the task doing it. Scheduling is atomic: endpoints already
    /// started or scheduled by a concurrent batch are skipped, so each
    /// endpoint is built once even when two callers overlap. The shared
    /// permit limit spans every alternate constructor of the registry —
    /// background batches and first-use (`select_endpoint`) traffic alike;
    /// it is taken where the constructor actually spawns and lives until the
    /// constructor finishes. The main client and revivals are not limited by
    /// it. If nothing is left to start there is no task. Endpoints beyond
    /// the capacity stay unavailable.
    pub(super) async fn start_background(
        self: &Arc<Self>,
        pres: Vec<Socks5PreEndpoint>,
    ) -> Option<JoinHandle<()>> {
        // Keep repeated pool scans from accumulating finished handles. This
        // runs before any cancelled check: reaping only awaits handles whose
        // futures already completed, so it cannot block on a closing
        // registry, and it keeps `joins` from growing without bound.
        self.reap_finished_joins().await;
        let mut reserved = Vec::new();
        for pre in pres {
            if let Ok(Some(entry)) = self.reserve(Some(pre.clone())).await {
                reserved.push(entry);
            }
        }
        let mut fresh = Vec::new();
        let mut failed = Vec::new();
        // Lexical block: both locks (`state` before `joins`) live and die
        // inside it, so their guards end before any retry-scheduling await
        // below and the lock order cannot cycle with the tasks it schedules.
        let done_rx = {
            // Pending and failed starts are told apart in a single pass over
            // the reserved entries: only a finished, failed start is
            // scheduled for a retry here; a client still starting keeps its
            // in-flight construction.
            let state = self.state.lock().await;
            if state.closed {
                return None;
            }
            // `joins` is acquired while the state lock is already held,
            // BEFORE any scheduled mark is written. Waiting here is the only
            // await under the state lock; no mark exists yet, so a cancelled
            // caller or a caller future dropped at this await cannot strand a
            // scheduled-but-unstarted entry.
            let mut joins = tokio::select! {
                biased;
                _ = self.cancel.cancelled() => {
                    // Retries cannot schedule on a cancelled registry.
                    return None;
                }
                joins = self.joins.lock() => joins,
            };
            // Mark, spawn and retention commit happen with both locks already
            // held and no intervening await (spawn and the marker writes are
            // not awaits), so cancelling the caller between them cannot
            // strand scheduled-but-unstarted entries. With both locks
            // acquired, a close that observes `closed` under the state lock
            // always finds this handle in `joins`.
            for entry in reserved {
                if let Ok(mut entry_state) = entry.state.try_lock() {
                    if !entry_state.attempted && !entry_state.scheduled {
                        entry_state.scheduled = true;
                        fresh.push(entry.pre.clone().expect("owner entry has an endpoint"));
                    } else if entry_state.failed && entry_state.constructing.is_none() {
                        failed.push(entry.pre.clone().expect("owner entry has an endpoint"));
                    }
                }
            }
            if fresh.is_empty() {
                None
            } else {
                let registry = Arc::clone(self);
                // The registry keeps the real task handle so close() can join
                // it; the returned handle is a completion monitor (a
                // JoinHandle cannot be stored and handed out at once).
                // Callers only track completion. On a panic through the batch
                // future: the original panic is resumed (kept on the stored
                // handle for the shutdown join) and `done_tx` is dropped, so
                // the monitor panics payload-free and the abnormal completion
                // stays visible to `ProducerTasks` supervision
                // (`pre-pool-start`) while serving; two distinct tasks, no
                // duplicate failure record.
                let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
                let task = tokio::spawn(async move {
                    use futures::{FutureExt, StreamExt};
                    use std::panic::AssertUnwindSafe;
                    let batch = AssertUnwindSafe(async move {
                        futures::stream::iter(fresh)
                            .for_each_concurrent(START_CONCURRENCY, |pre| {
                                let registry = &registry;
                                async move {
                                    if registry.select_endpoint(Some(pre.clone())).await.is_err()
                                        && !registry.is_closing()
                                    {
                                        // A failed start is retried in the
                                        // background so the member does not
                                        // wait for a request or probe to come
                                        // back.
                                        registry.schedule_start_retries(vec![pre]).await;
                                    }
                                }
                            })
                            .await;
                        #[cfg(test)] // test seam: real unwind through the completed batch
                        if registry
                            .test_panic_in_batch
                            .load(std::sync::atomic::Ordering::SeqCst)
                        {
                            panic!("injected background batch panic");
                        }
                    });
                    if let Err(payload) = batch.catch_unwind().await {
                        tracing::error!("background owner start batch aborted abnormally");
                        drop(done_tx); // abnormal indication: closed channel to the monitor
                        std::panic::resume_unwind(payload);
                    }
                    let _ = done_tx.send(());
                });
                joins.push(task);
                Some(done_rx)
            }
        };
        // Both lock guards have ended above; the monitor is spawned only
        // after retry scheduling.
        self.schedule_start_retries(failed).await;
        let done_rx = done_rx?;
        Some(tokio::spawn(async move {
            if done_rx.await.is_err() {
                // Payload-free abnormal completion, surfaced by supervision.
                panic!("background owner start batch completed abnormally");
            }
        }))
    }

    /// Schedules an indefinite, deduplicated retry loop for owners whose
    /// background start failed, independent of request scoring: a failed
    /// member is not quarantined by a skip, so without this it would stay out
    /// of rotation until a probe happened to run.
    ///
    /// The loop retries through the regular revival path (at most one revival
    /// per endpoint at a time), stops once the member is ready, and observes
    /// the registry shutdown. The dedup marker is registered under the state
    /// mutex and the spawned handle is stored in `joins` while it is still
    /// held, so close() always joins the loop.
    async fn schedule_start_retries(self: &Arc<Self>, pres: Vec<Socks5PreEndpoint>) {
        for pre in pres {
            let mut state = self.state.lock().await;
            if !state.entries.iter().any(|entry| {
                entry.pre.as_ref() == Some(&pre)
                    && entry
                        .state
                        .try_lock()
                        .is_ok_and(|s| s.failed && s.constructing.is_none())
            }) {
                continue;
            }
            if state.closed || self.cancel.is_cancelled() || state.start_retries.contains(&pre) {
                continue;
            }
            let mut joins = self.joins.lock().await;
            state.start_retries.push(pre.clone());
            let registry = Arc::clone(self);
            #[cfg(test)]
            let interval = registry.retry_interval;
            #[cfg(not(test))]
            let interval = START_RETRY_INTERVAL;
            let task = tokio::spawn(async move {
                loop {
                    tokio::select! {
                        biased;
                        _ = registry.cancel.cancelled() => break,
                        _ = tokio::time::sleep(interval) => {
                            if registry.is_ready(&Some(pre.clone())).await {
                                break;
                            }
                            // Revive dedups per endpoint; the marker above
                            // keeps a second loop from being scheduled.
                            registry.revive(pre.clone()).await;
                        }
                    }
                }
                if registry.is_ready(&Some(pre.clone())).await {
                    let mut state = registry.state.lock().await;
                    state.start_retries.retain(|kept| kept != &pre);
                }
            });
            joins.push(task);
            drop(joins);
        }
    }

    /// Reaps already finished background handles: joins them through `&mut`
    /// and removes them from `joins`. Called on registration so repeated
    /// revivals (and repeated background starts) of the same owners cannot
    /// grow `joins` without bound. Only finished handles are awaited and
    /// their futures (including any state-lock tail) have already completed,
    /// so this is safe to call while holding the state lock.
    async fn reap_finished_joins(&self) {
        let mut joins = self.joins.lock().await;
        let mut index = 0;
        while index < joins.len() {
            if joins[index].is_finished() {
                let result = (&mut joins[index]).await;
                joins.swap_remove(index);
                if result.is_err() {
                    self.close_failed
                        .store(true, std::sync::atomic::Ordering::Relaxed);
                }
            } else {
                index += 1;
            }
        }
    }

    /// Joins every stored background handle (revival retries and background
    /// starts) from the dedicated `joins` storage. The state lock is not held
    /// here, and each handle stays in `joins` while it is awaited: a
    /// cancelled join leaves it stored for a later close attempt.
    async fn join_backgrounds(&self) {
        let mut joins = self.joins.lock().await;
        while !joins.is_empty() {
            let result = joins.last_mut().expect("joins is not empty").await;
            joins.pop();
            if result.is_err() {
                self.close_failed
                    .store(true, std::sync::atomic::Ordering::Relaxed);
            }
        }
    }

    pub(crate) async fn revive(self: &Arc<Self>, pre: Socks5PreEndpoint) {
        let mut state = self.state.lock().await;
        if state.closed || self.cancel.is_cancelled() || state.revivals.contains(&pre) {
            return;
        }
        let Some(entry) = state
            .entries
            .iter()
            .find(|entry| entry.pre.as_ref() == Some(&pre))
            .cloned()
        else {
            return;
        };
        // The reap, the marker and the registration all happen while the
        // state lock is held: close sets `closed` under the same lock before
        // it acquires `joins`, so a registration can never race a close that
        // would miss the handle. The reap keeps repeated revivals of the same
        // owner from growing `joins` without bound.
        self.reap_finished_joins().await;
        let mut joins = self.joins.lock().await;
        state.revivals.push(pre.clone());
        let registry = Arc::clone(self);
        let task = tokio::spawn(async move {
            registry.revive_entry_inner(entry).await;
            let mut state = registry.state.lock().await;
            state.revivals.retain(|kept| kept != &pre);
        });
        joins.push(task);
        drop(joins);
    }

    /// cancel-safe: YES — the entry keeps its tunnel; a cancelled retry leaves it failed.
    #[cfg(test)]
    async fn revive_inner(&self, pre: Socks5PreEndpoint) {
        let entry = {
            let state = self.state.lock().await;
            state
                .entries
                .iter()
                .find(|entry| entry.pre.as_ref() == Some(&pre))
                .cloned()
        };
        if let Some(entry) = entry {
            self.revive_entry_inner(entry).await;
        }
    }

    async fn revive_entry_inner(&self, entry: Arc<Entry>) {
        let mut state = entry.state.lock().await;
        if !state.failed || state.constructing.is_some() {
            return;
        }
        let Some(tunnel) = state.tunnel.clone() else {
            if self.cancel.is_cancelled() {
                return;
            }
            state.attempted = false;
            state.failed = false;
            drop(state);
            let _ = self.select_inner(entry.pre.clone()).await;
            return;
        };
        let deadline = Instant::now() + SETUP_DEADLINE;
        let retry = tokio::time::timeout_at(deadline, async {
            #[cfg(test)]
            if let Some(hook) = &self.revive_hook {
                return hook().await;
            }
            tunnel
                .wait_bootstrapped()
                .await
                .map_err(|_| anyhow!("failed to start the owner Tor"))
        });
        tokio::select! {
            biased;
            _ = self.cancel.cancelled() => {}
            result = retry => {
                if matches!(result, Ok(Ok(()))) {
                    state.failed = false;
                    entry
                        .ready
                        .store(true, std::sync::atomic::Ordering::Release);
                }
            }
        }
    }

    pub(super) async fn cancelled(&self) {
        self.cancel.cancelled().await;
    }

    /// Отмена до завершения резервирования не создаёт частичную запись.
    async fn reserve(&self, pre: Option<Socks5PreEndpoint>) -> Result<Option<Arc<Entry>>> {
        {
            let mut state = self.state.lock().await;
            if state.closed || self.cancel.is_cancelled() {
                bail!("registry is closed");
            }
            if pre == self.global_pre {
                return Ok(None);
            }
            if let Some(entry) = state.entries.iter().find(|entry| entry.pre == pre) {
                return Ok(Some(Arc::clone(entry)));
            }
            if state.entries.len() >= CAPACITY - 1 {
                bail!("owner limit reached; restart required");
            }
            let settings = self
                .settings
                .as_ref()
                .ok_or_else(|| anyhow!("alternate owner template is invalid"))?;
            if settings.state_dir.is_none() {
                bail!("no state directory for the alternate owner");
            }
            let entry = Arc::new(Entry {
                pre,
                ready: std::sync::atomic::AtomicBool::new(false),
                state: Mutex::new(EntryState {
                    slot: None,
                    constructing: None,
                    teardown: None,
                    tunnel: None,
                    attempted: false,
                    scheduled: false,
                    failed: false,
                }),
            });
            state.entries.push(Arc::clone(&entry));
            Ok(Some(entry))
        }
    }

    /// cancel-safe: YES — резервирование атомарно, а конструктор остаётся в записи;
    /// повторное ожидание продолжит работу или сообщит ошибку.
    async fn select_inner(&self, pre: Option<Socks5PreEndpoint>) -> Result<Owner> {
        let Some(entry) = self.reserve(pre).await? else {
            return Ok(Owner {
                global: Some(self.global.clone()),
                alternate: None,
                selected: None,
            });
        };
        let mut state = entry.state.lock().await;
        if self.cancel.is_cancelled() {
            bail!("registry is closed");
        }
        if state.failed {
            bail!("owner Tor constructor failed");
        }
        if !state.attempted {
            let mut settings = self
                .settings
                .as_ref()
                .ok_or_else(|| anyhow!("no owner template"))?
                .clone();
            settings.pre_endpoint = entry.pre.clone();
            let base = settings
                .state_dir
                .clone()
                .ok_or_else(|| anyhow!("no state directory"))?;
            let runtime = tokio::runtime::Handle::current();
            let cancel = self.cancel.clone();
            #[cfg(test)]
            let bootstrap_hook = self.bootstrap_hook.clone();
            #[cfg(test)]
            let quarantine = Arc::clone(&self.storage_quarantine);
            #[cfg(test)]
            let pt_check_count = Arc::clone(&self.pt_check_count);
            // The registry-wide start limit is taken at the actual constructor
            // spawn, so lazy first-use starts share the same cap as background
            // batches; the permit moves into the blocking closure and is
            // released only when the constructor finishes, so a cancelled
            // caller cannot free capacity early. The main client and revivals
            // do not consume permits. Waiting here holds this entry's lock,
            // which merely serializes selections of the same endpoint.
            let permit = self
                .start_permits
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| anyhow!("start limit semaphore closed"))?;
            if self.cancel.is_cancelled() {
                bail!("registry is closed");
            }
            state.attempted = true;
            // The background batch's scheduled mark is consumed here, where
            // the constructor actually starts, so a later failed attempt can
            // be re-marked and retried by a future batch.
            state.scheduled = false;
            #[cfg(test)]
            if let Some(counter) = &self.test_spawn_counter {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
            state.constructing = Some(tokio::task::spawn_blocking(move || {
                // Held until the constructor completes (success, failure or
                // cancellation); released when this closure returns.
                let _permit = permit;
                // Системный вызов нельзя прервать, пока он выполняется.
                let _guard = runtime.enter();
                let deadline = Instant::now() + SETUP_DEADLINE;
                #[cfg(test)]
                pt_check_count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                settings.validate_stock_pt_proxy()?;
                #[cfg(test)]
                let storage = storage::acquire_with_quarantine(&base, &quarantine)?;
                #[cfg(not(test))]
                let storage = storage::acquire(&base)?;
                let slot = storage.slot;
                settings.state_dir = Some(storage.state);
                settings.cache_dir = Some(storage.cache);
                // A failed creation drops the hold, releasing the slot; only
                // a created client keeps it for the process lifetime.
                let tunnel = TorTunnel::create_unbootstrapped_with(settings)
                    .map_err(|_| anyhow!("failed to create the owner Tor"))?;
                storage.hold.keep();
                runtime.block_on(async {
                    let outcome = tokio::select! {
                        biased;
                        _ = cancel.cancelled() => Err(anyhow::Error::new(ConstructorCancelled)),
                        result = tokio::time::timeout_at(deadline, async {
                            #[cfg(test)]
                            if let Some(hook) = bootstrap_hook {
                                hook().await;
                                return Ok(());
                            }
                            tunnel.wait_bootstrapped().await
                                .map_err(|_| anyhow!("failed to start the owner Tor"))
                        }) => result.map_err(|_| anyhow!("owner Tor startup timed out")).and_then(|result| result),
                    };
                    Ok(Constructed {
                        tunnel,
                        slot,
                        outcome,
                    })
                })
            }));
        }
        if let Some(handle) = state.constructing.as_mut() {
            // Ожидание по ссылке безопасно при отмене: дескриптор остаётся в записи до завершения.
            let result = handle.await;
            state.constructing.take();
            let constructed = match result {
                Ok(Ok(value)) => value,
                _ => {
                    if state.tunnel.is_none() {
                        state.attempted = false;
                        state.slot = None;
                    }
                    state.failed = true;
                    entry
                        .ready
                        .store(false, std::sync::atomic::Ordering::Release);
                    bail!("Tor constructor failed");
                }
            };
            state.slot = Some(constructed.slot);
            state.tunnel = Some(constructed.tunnel);
            if let Err(error) = constructed.outcome {
                state.failed = true;
                entry
                    .ready
                    .store(false, std::sync::atomic::Ordering::Release);
                return Err(error);
            }
        }
        if state.tunnel.is_none() {
            entry
                .ready
                .store(false, std::sync::atomic::Ordering::Release);
            bail!("owner Tor constructor failed");
        }
        entry
            .ready
            .store(true, std::sync::atomic::Ordering::Release);
        #[cfg(test)]
        self.test_ready_notify.notify_waiters();
        let selected = state.tunnel.clone();
        drop(state);
        Ok(Owner {
            global: None,
            alternate: Some(entry),
            selected,
        })
    }

    pub(super) fn begin_close(&self) {
        self.cancel.cancel();
        // A closing registry is not ready. Best effort: if the state lock is
        // held by a selection in flight, that selection observes the
        // cancellation itself; new selections bail at once.
        if let Ok(state) = self.state.try_lock() {
            for entry in &state.entries {
                entry
                    .ready
                    .store(false, std::sync::atomic::Ordering::Release);
            }
        }
    }

    pub(super) fn retain_for_shutdown(self: &Arc<Self>) -> Result<()> {
        let mut retained = RETAINED
            .lock()
            .map_err(|_| anyhow!("registry storage is corrupted"))?;
        if retained.is_some() {
            bail!("a previous registry is still held");
        }
        *retained = Some(Arc::clone(self));
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn is_retained() -> bool {
        RETAINED.lock().unwrap_or_else(|e| e.into_inner()).is_some()
    }

    pub(super) async fn recover_retained_with_deadline(deadline: Instant) -> Result<()> {
        let registry = RETAINED
            .lock()
            .map_err(|_| anyhow!("registry storage is corrupted"))?
            .clone();
        if let Some(registry) = registry {
            registry.close_with_deadline(deadline).await?;
        }
        Ok(())
    }

    pub(super) async fn close_with_deadline(&self, deadline: Instant) -> Result<()> {
        self.begin_close();
        tokio::time::timeout_at(deadline, self.close())
            .await
            .map_err(|_| {
                anyhow!("registry close timed out; persist the registry to wait again")
            })??;
        let mut retained = RETAINED
            .lock()
            .map_err(|_| anyhow!("registry storage is corrupted"))?;
        if retained
            .as_ref()
            .is_some_and(|registry| std::ptr::eq(registry.as_ref(), self))
        {
            *retained = None;
        }
        Ok(())
    }

    // Повторный вызов после отмены продолжает ожидать сохранённые конструкторы.
    // Блокирующий вызов ОС может не завершиться: конечный срок закрытия не гарантируется.
    pub(super) async fn close(&self) -> Result<()> {
        self.begin_close();
        let entries = {
            let mut state = self.state.lock().await;
            state.closed = true;
            state.start_retries.clear();
            state.entries.clone()
        };
        // Join the stored revival and background-start handles without
        // holding the state lock, and before tearing the entries down. Close
        // has cancelled and marked `closed` under the state lock first, so
        // no new task can register, while the joined task tails may still
        // take the state lock (retry loops and revivals only touch retries
        // and revivals, never `start_background`, so holding `joins` here
        // cannot cycle with them).
        self.join_backgrounds().await;
        use futures::stream::{FuturesUnordered, StreamExt};
        let mut pending = FuturesUnordered::new();
        for entry in entries {
            let close_failed = &self.close_failed;
            pending.push(async move {
                let mut state = entry.state.lock().await;
                if let Some(handle) = state.constructing.as_mut() {
                    let result = handle.await;
                    state.constructing.take();
                    match result {
                        Ok(Ok(Constructed {
                            tunnel,
                            slot,
                            outcome,
                        })) => {
                            state.slot = Some(slot);
                            state.tunnel = Some(tunnel);
                            if let Err(error) = &outcome {
                                if error.downcast_ref::<ConstructorCancelled>().is_none() {
                                    close_failed.store(true, std::sync::atomic::Ordering::Relaxed);
                                }
                            }
                        }
                        Ok(Err(error)) => {
                            if error.downcast_ref::<ConstructorCancelled>().is_none() {
                                close_failed.store(true, std::sync::atomic::Ordering::Relaxed);
                            }
                        }
                        Err(_) => {
                            close_failed.store(true, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                }
                if let Some(tunnel) = state.tunnel.as_ref() {
                    tunnel
                        .shutdown()
                        .await
                        .map_err(|_| anyhow!("PT shutdown error"))?;
                }
                if let Some(tunnel) = state.tunnel.take() {
                    state.teardown = Some(tokio::task::spawn_blocking(move || drop(tunnel)));
                }
                if let Some(handle) = state.teardown.as_mut() {
                    let result = handle.await;
                    state.teardown.take();
                    if result.is_err() {
                        close_failed.store(true, std::sync::atomic::Ordering::Relaxed);
                    }
                }
                Ok::<(), anyhow::Error>(())
            });
        }
        // Global handle remains in its shared slot on receipt failure or cancellation.
        let global = async {
            if let Some(tunnel) = self.global.tunnel().await {
                tunnel
                    .shutdown()
                    .await
                    .map_err(|_| anyhow!("global PT shutdown error"))?;
            }
            Ok::<(), anyhow::Error>(())
        };
        let (global_result, ()) = tokio::join!(global, async {
            while let Some(result) = pending.next().await {
                if result.is_err() {
                    self.close_failed
                        .store(true, std::sync::atomic::Ordering::Relaxed);
                }
            }
        });
        global_result?;
        if self
            .close_failed
            .swap(false, std::sync::atomic::Ordering::Relaxed)
        {
            bail!("owner task failed during shutdown");
        }
        Ok(())
    }
}

impl Owner {
    /// The main client, selected without a registry.
    pub(super) fn global(handle: TorHandle) -> Self {
        Self {
            global: Some(handle),
            alternate: None,
            selected: None,
        }
    }

    pub(super) fn global_handle(&self) -> Option<&TorHandle> {
        self.global.as_ref()
    }

    pub(super) async fn tunnel(&self) -> Option<TorTunnel> {
        if let Some(global) = &self.global {
            global.tunnel().await
        } else if self.alternate.is_some() {
            self.selected.clone()
        } else {
            None
        }
    }
}

#[cfg(test)]
impl OwnerRegistry {
    /// Test seam: an owner whose client has already been started.
    pub(super) async fn adopt_started(
        &self,
        pre: Socks5PreEndpoint,
        tunnel: TorTunnel,
        failed: bool,
    ) {
        let entry = self.reserve(Some(pre)).await.unwrap().unwrap();
        let mut state = entry.state.lock().await;
        state.attempted = true;
        state.failed = failed;
        entry
            .ready
            .store(!failed, std::sync::atomic::Ordering::Release);
        state.slot = Some(1);
        state.tunnel = Some(tunnel);
    }
}

#[cfg(test)]
pub(crate) mod handler_tests;
#[cfg(test)]
#[path = "tests/mod.rs"]
mod tests;
