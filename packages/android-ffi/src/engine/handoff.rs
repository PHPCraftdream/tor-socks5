//! Durable, bounded bridge handoff queues.
use std::collections::{HashSet, VecDeque};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use bridge_line::BridgeLine;
use persist_lock::{PathLock, TempFileGuard, CLI_LOCK_WAIT};

const MAX_QUEUE: usize = 512;
const FILE_NAME: &str = "android-bridge-handoff";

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

    fn record(&self, path: Option<&Path>, bridges: Vec<BridgeLine>) {
        if bridges.is_empty() {
            return;
        }
        if let Some(path) = path {
            let target = Self::path(path, self.kind);
            if let Err(err) = Self::update_file(&target, bridges) {
                tracing::warn!(
                    "could not persist {} bridge handoff: {err}",
                    self.kind.label()
                );
            }
        } else {
            let mut queue = self.memory.lock().unwrap_or_else(|p| p.into_inner());
            Self::insert(&mut queue, bridges);
        }
    }

    fn take(&self, path: Option<&Path>) -> Vec<BridgeLine> {
        if let Some(path) = path {
            let target = Self::path(path, self.kind);
            return Self::mutate_file(&target, Vec::new(), true).unwrap_or_else(|err| {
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

    fn update_file(target: &Path, bridges: Vec<BridgeLine>) -> io::Result<Vec<BridgeLine>> {
        Self::mutate_file(target, bridges, false)
    }

    fn mutate_file(
        target: &Path,
        bridges: Vec<BridgeLine>,
        drain: bool,
    ) -> io::Result<Vec<BridgeLine>> {
        let _lock = PathLock::acquire_bounded(target, CLI_LOCK_WAIT)
            .map_err(|e| io::Error::other(e.to_string()))?;
        let mut queue = VecDeque::new();
        match fs::read_to_string(target) {
            Ok(text) => Self::insert(
                &mut queue,
                text.lines()
                    .filter_map(|line| line.parse::<BridgeLine>().ok()),
            ),
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(err),
        }
        if drain {
            let old = queue.drain(..).collect();
            Self::publish(target, &[])?;
            Ok(old)
        } else {
            Self::insert(&mut queue, bridges);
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

static PRUNED: OnceLock<Queue> = OnceLock::new();
static AUTO_FETCHED: OnceLock<Queue> = OnceLock::new();
fn queue(kind: Kind) -> &'static Queue {
    match kind {
        Kind::Pruned => PRUNED.get_or_init(|| Queue::new(kind)),
        Kind::AutoFetched => AUTO_FETCHED.get_or_init(|| Queue::new(kind)),
    }
}

pub(crate) fn record_pruned(path: Option<&Path>, bridges: Vec<BridgeLine>) {
    queue(Kind::Pruned).record(path, bridges);
}
pub(crate) fn record_auto_fetched(path: Option<&Path>, bridges: Vec<BridgeLine>) {
    queue(Kind::AutoFetched).record(path, bridges);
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
            Queue::mutate_file(&target, Vec::new(), true).expect("drain"),
            vec![bridge(9)]
        );
        assert!(fs::read_to_string(target).expect("empty queue").is_empty());
    }
}
