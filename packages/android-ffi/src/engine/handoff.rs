//! Durable, bounded bridge handoff queues.
use std::collections::{HashSet, VecDeque};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use bridge_line::BridgeLine;
use persist_lock::{PathLock, TempFileGuard};

const MAX_QUEUE: usize = 512;
const FILE_NAME: &str = "android-bridge-handoff";
const LOCK_POLL: Duration = Duration::from_millis(50);
const LOCK_TOTAL: Duration = Duration::from_secs(60);

#[derive(Clone, Copy)]
enum Kind {
    Pruned,
    AutoFetched,
}
impl Kind {
    fn label(self) -> &'static str {
        match self {
            Self::Pruned => "pruned",
            Self::AutoFetched => "auto-fetched",
        }
    }
}

struct Queue {
    kind: Kind,
    memory: Mutex<VecDeque<BridgeLine>>,
}
impl Queue {
    const fn new(kind: Kind) -> Self {
        Self {
            kind,
            memory: Mutex::new(VecDeque::new()),
        }
    }
    fn path(config: &Path, kind: Kind) -> PathBuf {
        let name = config
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("config");
        config.with_file_name(format!("{name}.{FILE_NAME}.{}.lines", kind.label()))
    }
    fn record(
        &self,
        path: Option<&Path>,
        bridges: Vec<BridgeLine>,
        stop: Option<&tokio::sync::watch::Receiver<bool>>,
    ) {
        if bridges.is_empty() || stopped(stop) {
            return;
        }
        if let Some(path) = path {
            let target = Self::path(path, self.kind);
            if let Err(err) = Self::mutate_file(&target, bridges, false, stop) {
                tracing::warn!(
                    "could not persist {} bridge handoff: {err}",
                    self.kind.label()
                );
            }
        } else {
            let mut queue = self.memory.lock().unwrap_or_else(|p| p.into_inner());
            if !stopped(stop) {
                Self::insert(&mut queue, bridges);
            }
        }
    }
    fn take(&self, path: Option<&Path>) -> Vec<BridgeLine> {
        if let Some(path) = path {
            let target = Self::path(path, self.kind);
            return Self::mutate_file(&target, Vec::new(), true, None).unwrap_or_else(|err| {
                tracing::warn!(
                    "could not drain {} bridge handoff: {err}",
                    self.kind.label()
                );
                Vec::new()
            });
        }
        self.memory
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .drain(..)
            .collect()
    }
    fn insert(queue: &mut VecDeque<BridgeLine>, bridges: impl IntoIterator<Item = BridgeLine>) {
        let mut seen: HashSet<String> = queue.iter().map(ToString::to_string).collect();
        for bridge in bridges {
            let line = bridge.to_string();
            if seen.contains(&line) {
                continue;
            }
            if queue.len() == MAX_QUEUE {
                if let Some(popped) = queue.pop_front() {
                    seen.remove(&popped.to_string());
                }
            }
            seen.insert(line);
            queue.push_back(bridge);
        }
    }
    #[cfg(test)]
    fn update_file(target: &Path, bridges: Vec<BridgeLine>) -> anyhow::Result<Vec<BridgeLine>> {
        Self::mutate_file(target, bridges, false, None)
    }
    fn mutate_file(
        target: &Path,
        bridges: Vec<BridgeLine>,
        drain: bool,
        stop: Option<&tokio::sync::watch::Receiver<bool>>,
    ) -> anyhow::Result<Vec<BridgeLine>> {
        let _lock = lock_for_write(target, stop)?;
        if stopped(stop) {
            anyhow::bail!("bridge handoff write cancelled");
        }
        let mut queue = VecDeque::new();
        match fs::read_to_string(target) {
            Ok(text) => Self::insert(
                &mut queue,
                text.lines()
                    .filter_map(|line| line.parse::<BridgeLine>().ok()),
            ),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }
        if stopped(stop) {
            anyhow::bail!("bridge handoff write cancelled");
        }
        if drain {
            let old = queue.drain(..).collect();
            Self::publish(target, &[])?;
            Ok(old)
        } else {
            Self::insert(&mut queue, bridges);
            if stopped(stop) {
                anyhow::bail!("bridge handoff write cancelled");
            }
            Self::publish(
                target,
                &queue.iter().map(ToString::to_string).collect::<Vec<_>>(),
            )?;
            Ok(Vec::new())
        }
    }
    fn publish(target: &Path, lines: &[String]) -> io::Result<()> {
        let content = if lines.is_empty() {
            String::new()
        } else {
            format!("{}\n", lines.join("\n"))
        };
        persist_lock::cleanup_temp_files(target);
        let mut temp = TempFileGuard::create(target, 0)?;
        temp.write_all(content.as_bytes())?;
        temp.finish()
    }
}
pub(super) fn stopped(stop: Option<&tokio::sync::watch::Receiver<bool>>) -> bool {
    stop.is_some_and(|rx| *rx.borrow() || rx.has_changed().is_err())
}

pub(super) fn lock_for_write(
    path: &Path,
    stop: Option<&tokio::sync::watch::Receiver<bool>>,
) -> anyhow::Result<PathLock> {
    lock_for_write_poll(path, stop, |_| {})
}
fn lock_for_write_poll(
    path: &Path,
    stop: Option<&tokio::sync::watch::Receiver<bool>>,
    mut poll: impl FnMut(usize),
) -> anyhow::Result<PathLock> {
    if stop.is_none() {
        return PathLock::acquire_bounded(path, persist_lock::CLI_LOCK_WAIT);
    }
    let start = Instant::now();
    let mut attempt = 0;
    loop {
        if stopped(stop) {
            anyhow::bail!("bridge handoff write cancelled");
        }
        let busy = match PathLock::acquire_bounded(path, Duration::ZERO) {
            Ok(lock) => {
                if stopped(stop) {
                    drop(lock);
                    anyhow::bail!("bridge handoff write cancelled");
                }
                return Ok(lock);
            }
            Err(err)
                if err
                    .downcast_ref::<io::Error>()
                    .is_some_and(|e| e.kind() == io::ErrorKind::WouldBlock) =>
            {
                err
            }
            Err(err) => return Err(err),
        };
        attempt += 1;
        poll(attempt);
        if stopped(stop) {
            anyhow::bail!("bridge handoff write cancelled");
        }
        if start.elapsed() >= LOCK_TOTAL {
            return Err(busy.context("timed out waiting for bridge handoff lock"));
        }
        std::thread::sleep(LOCK_POLL.min(LOCK_TOTAL.saturating_sub(start.elapsed())));
    }
}

static PRUNED: OnceLock<Queue> = OnceLock::new();
static AUTO_FETCHED: OnceLock<Queue> = OnceLock::new();
fn queue(kind: Kind) -> &'static Queue {
    match kind {
        Kind::Pruned => PRUNED.get_or_init(|| Queue::new(kind)),
        Kind::AutoFetched => AUTO_FETCHED.get_or_init(|| Queue::new(kind)),
    }
}
pub(crate) fn record_auto_fetched(
    path: Option<&Path>,
    bridges: Vec<BridgeLine>,
    stop: &tokio::sync::watch::Receiver<bool>,
) {
    queue(Kind::AutoFetched).record(path, bridges, Some(stop));
}
pub(crate) fn take_pruned(path: Option<&Path>) -> Vec<BridgeLine> {
    queue(Kind::Pruned).take(path)
}
pub(crate) fn take_auto_fetched(path: Option<&Path>) -> Vec<BridgeLine> {
    queue(Kind::AutoFetched).take(path)
}
pub(crate) fn remember_config_path(path: &Path) {
    *LAST_CONFIG_PATH
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap_or_else(|p| p.into_inner()) = Some(path.to_path_buf());
}
pub(crate) fn last_config_path() -> Option<PathBuf> {
    LAST_CONFIG_PATH
        .get()
        .and_then(|p| p.lock().unwrap_or_else(|e| e.into_inner()).clone())
}
static LAST_CONFIG_PATH: OnceLock<Mutex<Option<PathBuf>>> = OnceLock::new();

/// An admitted-but-unpublished batch of pruned bridges. Admission happens
/// before the caller's `BridgeStore::save()` so that cancellation while the
/// handoff lock is contended aborts *both* sides (store save and queue
/// publication) atomically; publication happens only after a successful save,
/// under the already-held handoff lock, with no further stop checks in
/// between. Dropped without `publish` (e.g. save failure) leaves both the
/// store and the handoff queue untouched.
pub(crate) enum PrunedAdmission {
    /// Durable queue: handoff file lock held, existing queue lines already
    /// merged with the new bridges, nothing written yet.
    File {
        target: PathBuf,
        _lock: PathLock,
        queue: VecDeque<BridgeLine>,
    },
    /// In-memory queue (no config path): lock-free, admitted (stop-checked)
    /// before the save, inserted after it.
    Memory { bridges: Vec<BridgeLine> },
}

impl PrunedAdmission {
    /// Publish the admitted batch. Must only be called after the store save
    /// succeeded; no stop checks here by design (see the type's docs).
    pub(crate) fn publish(self) {
        match self {
            Self::File {
                target,
                _lock,
                queue,
            } => {
                let lines = queue.iter().map(ToString::to_string).collect::<Vec<_>>();
                if let Err(err) = Queue::publish(&target, &lines) {
                    tracing::warn!("could not persist pruned bridge handoff: {err}");
                }
            }
            Self::Memory { bridges } => {
                let mut memory = queue(Kind::Pruned)
                    .memory
                    .lock()
                    .unwrap_or_else(|p| p.into_inner());
                Queue::insert(&mut memory, bridges);
            }
        }
    }
}

/// Admit pruned bridges into the handoff queue without publishing them:
/// acquire the handoff lock stop-aware (so cancellation while the lock is
/// contended aborts before the caller touches the store), read the existing
/// queue, and merge the new bridges in memory. Publish with
/// [`PrunedAdmission::publish`] only after the caller's store save succeeds.
pub(crate) fn admit_pruned(
    path: Option<&Path>,
    bridges: Vec<BridgeLine>,
    stop: Option<&tokio::sync::watch::Receiver<bool>>,
    poll: impl FnMut(usize),
) -> anyhow::Result<PrunedAdmission> {
    let Some(config) = path else {
        if stopped(stop) {
            anyhow::bail!("bridge handoff write cancelled");
        }
        return Ok(PrunedAdmission::Memory { bridges });
    };
    let target = Queue::path(config, Kind::Pruned);
    let lock = lock_for_write_poll(&target, stop, poll)?;
    let mut queue = VecDeque::new();
    match fs::read_to_string(&target) {
        Ok(text) => Queue::insert(
            &mut queue,
            text.lines()
                .filter_map(|line| line.parse::<BridgeLine>().ok()),
        ),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }
    Queue::insert(&mut queue, bridges);
    Ok(PrunedAdmission::File {
        target,
        _lock: lock,
        queue,
    })
}

#[cfg(test)]
pub(crate) fn pruned_queue_path(config: &Path) -> PathBuf {
    Queue::path(config, Kind::Pruned)
}

pub(super) async fn record_auto_fetched_bridges(
    path: Option<&std::path::Path>,
    fetched: Vec<BridgeLine>,
    stop: tokio::sync::watch::Receiver<bool>,
) -> bool {
    let path = path.map(std::path::Path::to_path_buf);
    crate::jni_verify::cancel::cancellable(stop.clone(), async move {
        tokio::task::spawn_blocking(move || record_auto_fetched(path.as_deref(), fetched, &stop))
            .await
            .inspect_err(|error| {
                tracing::warn!(error = %error, "auto-fetched bridge handoff task failed");
            })
    })
    .await
    .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    fn bridge(port: u16) -> BridgeLine {
        format!("obfs4 127.0.0.1:{port} {port:040x} cert=test iat-mode=0")
            .parse()
            .expect("bridge")
    }
    #[test]
    fn queue_is_deduped_and_bounded() {
        let mut q = VecDeque::new();
        Queue::insert(&mut q, vec![bridge(1), bridge(1)]);
        assert_eq!(q.len(), 1);
        for port in 2..=(MAX_QUEUE as u16 + 1) {
            Queue::insert(&mut q, vec![bridge(port)]);
        }
        assert_eq!(q.len(), MAX_QUEUE);
        assert_eq!(
            q.front().map(ToString::to_string),
            Some(bridge(2).to_string())
        );
        Queue::insert(&mut q, vec![bridge(1)]);
        assert_eq!(
            q.back().map(ToString::to_string),
            Some(bridge(1).to_string())
        );
    }
    #[test]
    fn durable_round_trip_and_restart_dedupe() {
        let dir = tempfile::tempdir().expect("temp dir");
        let config = dir.path().join("config.ktav");
        let target = Queue::path(&config, Kind::Pruned);
        Queue::update_file(&target, vec![bridge(9), bridge(9)]).expect("write");
        assert_eq!(
            Queue::update_file(&target, vec![bridge(9)]).expect("dedupe"),
            Vec::<BridgeLine>::new()
        );
        assert_eq!(
            Queue::mutate_file(&target, Vec::new(), true, None).expect("drain"),
            vec![bridge(9)]
        );
        assert!(fs::read_to_string(target).expect("empty queue").is_empty());
    }
    #[tokio::test]
    async fn pre_cancelled_auto_fetch_never_publishes() {
        let dir = tempfile::tempdir().expect("temp dir");
        let config = dir.path().join("config.ktav");
        let target = Queue::path(&config, Kind::AutoFetched);
        let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(true);
        assert!(!record_auto_fetched_bridges(Some(&config), vec![bridge(9)], cancel_rx).await);
        assert!(!target.exists());
        drop(cancel_tx);

        let (active_tx, active_rx) = tokio::sync::watch::channel(false);
        assert!(record_auto_fetched_bridges(Some(&config), vec![bridge(9)], active_rx).await);
        assert_eq!(take_auto_fetched(Some(&config)), vec![bridge(9)]);
        drop(active_tx);
    }
    #[test]
    fn cancellation_while_real_path_lock_contended() {
        let dir = tempfile::tempdir().expect("temp dir");
        let target = dir.path().join("queue");
        let held = PathLock::acquire_bounded(&target, LOCK_POLL).expect("hold lock");
        let (tx, rx) = tokio::sync::watch::channel(false);
        let result = lock_for_write_poll(&target, Some(&rx), |attempt| {
            if attempt == 1 {
                tx.send(true).expect("cancel");
            }
        });
        assert!(*rx.borrow());
        assert!(result
            .err()
            .expect("cancelled")
            .to_string()
            .contains("cancelled"));
        drop(held);
        assert!(!target.exists());
    }
}
