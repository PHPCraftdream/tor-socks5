//! Payload-free DNS question statistics with bounded nonblocking ingress.
//!
//! Admission is drop-newest only when the queue is full. Slow SQL maintenance,
//! snapshot publication, or a sustained producer burst can fill this bounded
//! queue even with healthy disks; drops indicate queue pressure, not just IO errors.
//! 4096 queued messages, at most 256 events in a SQL
//! batch, and at most two leased disk generations. `Accepted` means queued,
//! NOT durable. Inspect `status()` for loss and accepted-but-unsaved counts.
//! SQL, file publication and persistent ownership run on one dedicated thread.
//! No locks cross await; the error mutex contains only a bounded diagnostic.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

use anyhow::{anyhow, Result};
use hickory_proto::op::Query;
use hickory_proto::rr::Name;
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::CancellationToken;

#[path = "query_statistics_store.rs"]
mod store;
#[cfg(test)]
#[path = "query_statistics_tests.rs"]
mod tests;

const INGRESS_CAPACITY: usize = 4096;
const BATCH_CAPACITY: usize = 256;
/// Monotonic flush delay for a partial batch: events are saved either when
/// BATCH_CAPACITY is reached or BATCH_DELAY elapses since the first event.
const BATCH_DELAY: Duration = Duration::from_secs(4);
const WINDOW_SECONDS: i64 = 2_592_000;
const PAGE_SIZE: usize = 128;
const HIGHWATER_RETRY_WAIT: i64 = 60;

tokio::task_local! {
    static LIFECYCLE_SHUTDOWN: CancellationToken;
}

/// Binds a lifecycle shutdown token to statistics open retry waits.
pub(crate) fn with_shutdown<F: Future>(
    shutdown: CancellationToken,
    future: F,
) -> tokio::task::futures::TaskLocalFuture<CancellationToken, F> {
    LIFECYCLE_SHUTDOWN.scope(shutdown, future)
}

#[derive(Clone, Debug)]
pub(crate) struct StatisticsPaths {
    pub(crate) database: PathBuf,
    pub(crate) snapshot: PathBuf,
}

impl StatisticsPaths {
    pub(crate) fn from_cache_path(cache: &Path) -> Self {
        // Preserve non-UTF8 path components. Only the known ASCII extension is
        // replaced; unrelated extensions remain part of the stem.
        let stem = if cache.extension() == Some(std::ffi::OsStr::new("dns-cache")) {
            cache.with_extension("")
        } else {
            cache.to_path_buf()
        };
        let sibling = |suffix: &str| {
            let mut path = stem.as_os_str().to_os_string();
            path.push(suffix);
            PathBuf::from(path)
        };
        Self {
            database: sibling(".dns-query-statistics.sqlite3"),
            snapshot: sibling(".dns-popular"),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RecordOutcome {
    Accepted,
    DroppedFull,
    Closed,
}

#[derive(Clone, Debug)]
pub(crate) struct StatisticsStatus {
    pub(crate) accepted: u64,
    /// Cumulative events inserted at their original receipt second (including later pruned rows).
    pub(crate) saved: u64,
    /// Valid accepted receipts already outside the logical window when processed.
    pub(crate) expired: u64,
    pub(crate) dropped_full: u64,
    pub(crate) unsaved: u64,
    pub(crate) pending: u64,
    pub(crate) last_error: Option<String>,
}

#[derive(Default)]
struct Health {
    accepted: AtomicU64,
    saved: AtomicU64,
    expired: AtomicU64,
    dropped: AtomicU64,
    unsaved: AtomicU64,
    stopping: AtomicBool,
    admission: AtomicU64,
    error: Mutex<Option<String>>,
}

const ADMISSION_STOP: u64 = 1 << 63;

/// The high bit closes admission atomically with entrant registration. The
/// remaining bits count producers until both try_send and telemetry finish.
/// CAS contention retries, never drops a question. Only the dedicated store
/// thread waits for admitted producers; receive loops do not wait.
struct Admission<'a>(&'a AtomicU64);

impl<'a> Admission<'a> {
    fn enter(state: &'a AtomicU64) -> Option<Self> {
        let mut value = state.load(Ordering::Acquire);
        loop {
            if value & ADMISSION_STOP != 0 {
                return None;
            }
            // Exhaustion is impossible for live producers on addressable
            // hardware, but must not wrap into the stop bit.
            let next = value.checked_add(1).filter(|n| n & ADMISSION_STOP == 0)?;
            match state.compare_exchange_weak(value, next, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return Some(Self(state)),
                Err(current) => value = current,
            }
        }
    }
}

impl Drop for Admission<'_> {
    fn drop(&mut self) {
        // Every guard owns exactly one registration; stop only sets the high
        // bit, so this cannot underflow or clear the stop bit.
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn add(counter: &AtomicU64, amount: u64) {
    // Standalone telemetry, not a publication flag. Saturation is explicit
    // rather than wraparound; durable telemetry is limited to SQLite i64.
    // `try_update` is newer than our MSRV; `fetch_update` is its older name.
    #[allow(deprecated)]
    let _ = counter.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
        Some(n.saturating_add(amount).min(i64::MAX as u64))
    });
}

impl Health {
    fn error(&self, error: &anyhow::Error) {
        let diagnostic: String = error.to_string().chars().take(1024).collect();
        match self.error.lock() {
            Ok(mut slot) => *slot = Some(diagnostic),
            Err(_) => tracing::warn!("DNS statistics diagnostic mutex poisoned"),
        }
        // Bounded aggregate diagnostics only: no question names, payloads, or
        // error text. Concurrent totals are approximate until shutdown drains.
        let status = self.status();
        tracing::warn!(
            accepted = status.accepted,
            saved = status.saved,
            expired = status.expired,
            pending = status.pending,
            unsaved = status.unsaved,
            dropped_full = status.dropped_full,
            "DNS statistics persistence/publication failed; inspect status"
        );
    }

    fn status(&self) -> StatisticsStatus {
        let accepted = self.accepted.load(Ordering::Relaxed);
        let saved = self.saved.load(Ordering::Relaxed);
        let expired = self.expired.load(Ordering::Relaxed);
        let unsaved = self.unsaved.load(Ordering::Relaxed);
        StatisticsStatus {
            accepted,
            saved,
            expired,
            dropped_full: self.dropped.load(Ordering::Relaxed),
            unsaved,
            pending: accepted
                .saturating_sub(saved)
                .saturating_sub(expired)
                .saturating_sub(unsaved),
            last_error: match self.error.lock() {
                Ok(slot) => slot.clone(),
                Err(_) => Some("statistics diagnostic mutex poisoned".into()),
            },
        }
    }
}

#[derive(Clone)]
pub(crate) struct QueryStatistics {
    tx: mpsc::Sender<Command>,
    health: Arc<Health>,
}

impl QueryStatistics {
    /// Nonawaiting, no IO. Stores only normalized question and UTC second.
    pub(crate) fn record(&self, question: &Query) -> RecordOutcome {
        self.record_at(question, time::OffsetDateTime::now_utc().unix_timestamp())
    }

    fn record_at(&self, question: &Query, second: i64) -> RecordOutcome {
        if self.health.stopping.load(Ordering::Acquire) {
            return RecordOutcome::Closed;
        }
        let event = Event {
            domain: normalized_name(question.name()),
            rr_type: u16::from(question.query_type()),
            class: u16::from(question.query_class()),
            second,
        };
        let Some(_admission) = Admission::enter(&self.health.admission) else {
            return RecordOutcome::Closed;
        };
        match self.tx.try_send(Command::Record(event)) {
            Ok(()) => {
                add(&self.health.accepted, 1);
                RecordOutcome::Accepted
            }
            Err(mpsc::error::TrySendError::Full(_)) => {
                add(&self.health.dropped, 1);
                RecordOutcome::DroppedFull
            }
            Err(mpsc::error::TrySendError::Closed(_)) => RecordOutcome::Closed,
        }
    }

    /// Approximate concurrent telemetry; final shutdown makes it stable.
    /// `unsaved` counts irrevocably discarded accepted events, not pending work.
    pub(crate) fn status(&self) -> StatisticsStatus {
        self.health.status()
    }
}

fn normalized_name(name: &Name) -> String {
    let mut name = name.to_lowercase();
    name.set_fqdn(true);
    name.to_ascii()
}

struct Event {
    domain: String,
    rr_type: u16,
    class: u16,
    second: i64,
}

enum Command {
    Record(Event),
    Refresh(oneshot::Sender<Result<PopularSnapshot>>),
    Page {
        lease: Arc<GenerationLease>,
        after: Option<PopularCursor>,
        reply: oneshot::Sender<Result<Vec<PopularTarget>>>,
    },
    Wake,
}

struct GenerationLease {
    generation: i64,
    tx: mpsc::Sender<Command>,
}

/// Immutable disk generation, not a vector of all popular questions. Clones
/// share one lease. Paging after worker shutdown returns an error. Drop old
/// snapshots before refreshing when two generations are already leased.
#[derive(Clone)]
pub(crate) struct PopularSnapshot {
    pub(crate) generation: i64,
    lease: Arc<GenerationLease>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PopularCursor {
    domain: String,
    rr_type: u16,
    class: u16,
}

#[derive(Clone, Debug)]
pub(crate) struct PopularTarget {
    pub(crate) question: Query,
    /// Window count for this type/class tuple (not the domain total).
    pub(crate) count: u64,
}

impl PopularTarget {
    pub(crate) fn cursor(&self) -> PopularCursor {
        PopularCursor {
            domain: normalized_name(self.question.name()),
            rr_type: u16::from(self.question.query_type()),
            class: u16::from(self.question.query_class()),
        }
    }
}

impl PopularSnapshot {
    /// Ordered by (normalized name BINARY, numeric type, numeric class), max128.
    /// cancel-safe: yes — cancelling admission sends nothing; after admission
    /// a discarded read-only reply is no longer wanted and changes no ledger.
    pub(crate) async fn page(&self, after: Option<PopularCursor>) -> Result<Vec<PopularTarget>> {
        let (reply, receive) = oneshot::channel();
        self.lease
            .tx
            .send(Command::Page {
                lease: self.lease.clone(),
                after,
                reply,
            })
            .await
            .map_err(|_| anyhow!("statistics worker closed"))?;
        receive
            .await
            .map_err(|_| anyhow!("statistics worker lost page reply"))?
    }
}

// None reserves a live path; Some retains its cancelled owner's work.
static WRITERS: std::sync::LazyLock<Mutex<std::collections::HashMap<PathBuf, Option<Pending>>>> =
    std::sync::LazyLock::new(Mutex::default);

enum Pending {
    Running(oneshot::Receiver<Result<()>>, JoinHandle<()>),
    Joining(tokio::task::JoinHandle<Result<()>>),
}

struct Reservation {
    path: PathBuf,
    pending: Option<Pending>,
}

impl Reservation {
    fn claim(path: PathBuf) -> Result<Self> {
        use std::collections::hash_map::Entry;
        let mut writers = WRITERS.lock().unwrap_or_else(|e| e.into_inner());
        let pending = match writers.entry(path.clone()) {
            Entry::Vacant(entry) => {
                entry.insert(None);
                None
            }
            Entry::Occupied(mut entry) => Some(
                entry
                    .get_mut()
                    .take()
                    .ok_or_else(|| anyhow!("statistics writer already active or recovering"))?,
            ),
        };
        Ok(Self { path, pending })
    }

    // Borrow both awaits. Cancellation between done and native exit must
    // retain the blocking task too, without occupying a pool slot while idle.
    async fn join(&mut self) -> Result<()> {
        if let Some(Pending::Running(done, _)) = &mut self.pending {
            let result = done.await;
            let Some(Pending::Running(_, thread)) = self.pending.take() else {
                unreachable!()
            };
            self.pending = Some(Pending::Joining(tokio::task::spawn_blocking(move || {
                thread
                    .join()
                    .map_err(|_| anyhow!("statistics thread panicked"))?;
                result.map_err(|_| anyhow!("statistics thread lost completion"))?
            })));
        }
        let Some(Pending::Joining(task)) = &mut self.pending else {
            return Ok(());
        };
        let result = task.await;
        self.pending = None;
        result?
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let mut writers = WRITERS.lock().unwrap_or_else(|e| e.into_inner());
        if self.pending.is_some() {
            writers.insert(self.path.clone(), self.pending.take());
        } else {
            writers.remove(&self.path);
        }
    }
}

#[must_use = "call shutdown().await to flush accepted statistics and join the thread"]
pub(crate) struct StatisticsWorker {
    tx: mpsc::Sender<Command>,
    health: Arc<Health>,
    owner: Reservation,
}

impl StatisticsWorker {
    /// Cancellation signals stop and leaves the join for the next opener.
    pub(crate) async fn open(paths: StatisticsPaths) -> Result<(QueryStatistics, Self)> {
        Self::open_with_clock(paths, store::utc_second).await
    }

    /// Waits for UTC to pass a persisted future highwater, then opens once.
    pub(crate) async fn open_with_clock<C>(
        paths: StatisticsPaths,
        clock: C,
    ) -> Result<(QueryStatistics, Self)>
    where
        C: Fn() -> i64 + Send + Sync + 'static,
    {
        let clock = Arc::new(clock);
        loop {
            let thread_clock = clock.clone();
            let opened = Self::open_with(
                paths.clone(),
                move |paths, rx, tx, health, ready, done| {
                    store::run_with_clock(paths, rx, tx, health, ready, done, move || {
                        (*thread_clock)()
                    });
                },
                |result| {
                    if let Err(error) = result {
                        tracing::warn!(
                            %error,
                            "previous DNS statistics writer failed during recovery"
                        );
                    }
                },
            )
            .await;
            match opened {
                Ok(opened) => return Ok(opened),
                Err(error) => {
                    let highwater = error
                        .downcast_ref::<store::FutureHighwater>()
                        .map(|future| future.highwater);
                    let Some(highwater) = highwater else {
                        return Err(error);
                    };
                    tracing::warn!(
                        highwater,
                        "DNS statistics highwater is in the future; waiting for UTC to catch up"
                    );
                    wait_for_utc(highwater, clock.as_ref()).await?;
                }
            }
        }
    }

    async fn open_with(
        paths: StatisticsPaths,
        run: impl FnOnce(
                StatisticsPaths,
                mpsc::Receiver<Command>,
                mpsc::WeakSender<Command>,
                Arc<Health>,
                oneshot::Sender<Result<()>>,
                oneshot::Sender<Result<()>>,
            ) + Send
            + 'static,
        mut recovered: impl FnMut(Result<()>),
    ) -> Result<(QueryStatistics, Self)> {
        let mut owner = Reservation::claim(paths.database.clone())?;
        // Retry bounded waits, never concurrent opens. A slow drain should
        // not disable accounting for the lifetime of the new server.
        while owner.pending.is_some() {
            match tokio::time::timeout(Duration::from_secs(2), owner.join()).await {
                Err(_) => {
                    tracing::warn!("DNS statistics recovering previous writer; still waiting")
                }
                Ok(result) => recovered(result),
            }
        }
        let (tx, rx) = mpsc::channel(INGRESS_CAPACITY);
        let health = Arc::new(Health::default());
        let (ready, receive) = oneshot::channel();
        let (done, finished) = oneshot::channel();
        let thread_health = health.clone();
        let thread_tx = tx.downgrade();
        let thread = std::thread::Builder::new()
            .name("dns-statistics".into())
            .spawn(move || {
                run(paths, rx, thread_tx, thread_health, ready, done);
            })?;
        owner.pending = Some(Pending::Running(finished, thread));
        let mut worker = Self {
            tx: tx.clone(),
            health: health.clone(),
            owner,
        };
        match receive
            .await
            .unwrap_or_else(|_| Err(anyhow!("statistics startup thread failed")))
        {
            Ok(()) => Ok((QueryStatistics { tx, health }, worker)),
            Err(error) => {
                if let Err(final_error) = worker.finish().await {
                    if error.downcast_ref::<store::FutureHighwater>().is_some() {
                        return Err(error);
                    }
                    return Err(anyhow!("{error:#}; statistics shutdown: {final_error:#}"));
                }
                Err(error)
            }
        }
    }

    /// FIFO barrier: every previously admitted event is processed before
    /// generation creation. No retry loop; a latched SQL failure returns Err.
    /// cancel-safe: NO — after admission refresh can commit a generation and
    /// publish the file even if its receiver is cancelled; retry is a new refresh.
    pub(crate) async fn refresh(&mut self) -> Result<PopularSnapshot> {
        let (reply, receive) = oneshot::channel();
        self.tx
            .send(Command::Refresh(reply))
            .await
            .map_err(|_| anyhow!("statistics worker closed"))?;
        receive
            .await
            .map_err(|_| anyhow!("statistics worker lost refresh reply"))?
    }

    /// Close ingress, drain accepted work even with retained sender clones,
    /// perform a final refresh, and join off the async worker thread.
    /// Cancellation transfers the outstanding result to same-store recovery.
    pub(crate) async fn shutdown(mut self) -> Result<()> {
        self.finish().await
    }

    async fn finish(&mut self) -> Result<()> {
        self.signal_stop();
        self.owner.join().await
    }

    fn signal_stop(&self) {
        self.health
            .admission
            .fetch_or(ADMISSION_STOP, Ordering::AcqRel);
        self.health.stopping.store(true, Ordering::Release);
        // If full, queued work wakes the thread; if empty, Wake does. If closed
        // it already stopped. This closes idle/full races without blocking Drop.
        let _ = self.tx.try_send(Command::Wake);
    }
}

impl Drop for StatisticsWorker {
    fn drop(&mut self) {
        self.signal_stop();
        // Reservation drops after signalling, never before.
    }
}

async fn wait_for_utc(highwater: i64, clock: &impl Fn() -> i64) -> Result<()> {
    let shutdown = LIFECYCLE_SHUTDOWN.try_with(|token| (*token).clone()).ok();
    loop {
        let now = clock();
        if now >= highwater {
            return Ok(());
        }
        let seconds = (highwater - now).clamp(1, HIGHWATER_RETRY_WAIT);
        let wait = Duration::from_secs(u64::try_from(seconds).unwrap_or(1));
        let cancelled = async {
            match &shutdown {
                Some(token) => token.cancelled().await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            biased;
            () = cancelled => {
                return Err(anyhow!(
                    "DNS statistics open cancelled while waiting for UTC"
                ));
            }
            () = tokio::time::sleep(wait) => {}
        }
    }
}
