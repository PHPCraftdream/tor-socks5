use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{ErrorKind, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{ensure, Context, Result};
use bridge_line::BridgeLine;
use bridge_probe::{
    bridge_identity, probe_round_observed, BridgeIdentity, ProbeRound, Report, ResolverPolicy,
};
use persist_lock::{PathLock, PublishReport, TempFileGuard, CLI_LOCK_WAIT};

const HEADER: &str = "downloaded-bridges-v1\n";
const END: &str = "end\n";
static SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Downloaded origins, independent of health and retirement. Never prune from
/// a config snapshot: readers can still hold an older list of bridge lines.
///
/// Lock order: the companion provenance lock (`<stem>.bridges.downloaded.lock`)
/// is innermost — acquired here, after any caller-held config lock, never
/// before one (no reverse path, so no cycle). The file is shared by every
/// config resolving to the same stem, so all provenance mutation is keyed by
/// the companion's own path, not the config path that produced it.
pub struct DownloadedBridges(BTreeMap<BridgeIdentity, String>);

impl DownloadedBridges {
    /// Companion of the main config, using the same stem as its bridges file.
    pub fn resolve_path(config: &Path) -> PathBuf {
        let stem = config.file_stem().unwrap_or_default().to_string_lossy();
        config.with_file_name(format!("{stem}.bridges.downloaded"))
    }

    /// Read after obtaining the config snapshot. Only an absent file denotes
    /// a legacy/manual list; invalid or incomplete files must abort probing.
    pub fn load(config: &Path) -> Result<Self> {
        let path = Self::resolve_path(config);
        match fs::symlink_metadata(&path) {
            Ok(meta) => ensure!(meta.is_file(), "invalid downloaded bridge origins file"),
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Self(BTreeMap::new())),
            Err(e) => return Err(e).context("checking downloaded bridge origins"),
        }
        let text = fs::read_to_string(&path).context("reading downloaded bridge origins")?;
        let body = text
            .strip_prefix(HEADER)
            .and_then(|s| s.strip_suffix(END))
            .context("invalid downloaded bridge origins")?;
        ensure!(
            body.ends_with('\n') && !body.contains('\r'),
            "invalid downloaded bridge origins framing"
        );
        let mut entries = BTreeMap::new();
        for line in body.lines() {
            let key = parse_identity(line)?;
            ensure!(
                entries.insert(key, line.to_owned()).is_none(),
                "duplicate bridge origin"
            );
        }
        Ok(Self(entries))
    }

    /// Match the complete canonical identity, not the address or relay alone.
    pub fn contains(&self, bridge: &BridgeLine) -> bool {
        self.0.contains_key(&bridge_identity(bridge))
    }

    /// Record candidates not already present in the caller's configured snapshot.
    /// Blocking: call on an I/O worker before exposing the candidates. The whole
    /// read-modify-write runs under the companion's own path lock (one
    /// acquisition, held from load through the durable write — never split).
    pub fn record_candidates(
        config: &Path,
        configured: &[BridgeLine],
        candidates: &[BridgeLine],
    ) -> Result<()> {
        let added = Self::added_lines(configured, candidates)?;
        Self::publish(config, &added)
    }

    /// Lines from `candidates` whose identity is not already in `configured`
    /// (or repeated within the batch). Pure; no filesystem or lock waits.
    fn added_lines(configured: &[BridgeLine], candidates: &[BridgeLine]) -> Result<Vec<String>> {
        let mut known: HashSet<_> = configured.iter().map(bridge_identity).collect();
        let mut added = Vec::new();
        for candidate in candidates {
            let key = bridge_identity(candidate);
            if known.insert(key.clone()) {
                let line = candidate.to_string();
                ensure!(
                    parse_identity(&line)? == key,
                    "bridge identity changed on serialization"
                );
                added.push(line);
            }
        }
        Ok(added)
    }

    fn split(&self, bridges: Vec<BridgeLine>) -> (Vec<BridgeLine>, Vec<BridgeLine>) {
        bridges
            .into_iter()
            .partition(|bridge| self.contains(bridge))
    }

    /// Apply public-only resolution and dialing to downloaded identities.
    /// Uses the in-memory snapshot only; no filesystem or lock waits here.
    pub async fn probe(
        &self,
        bridges: Vec<BridgeLine>,
        timeout: Duration,
        policy: ResolverPolicy,
    ) -> ProbeRound {
        self.probe_observed(bridges, timeout, policy, |_| {}).await
    }

    /// [`Self::probe`] that hands `observe` every report as soon as it is known.
    ///
    /// cancel-safe: yes — dropping it only ends the probes in flight.
    pub async fn probe_observed<F: FnMut(&Report)>(
        &self,
        bridges: Vec<BridgeLine>,
        timeout: Duration,
        policy: ResolverPolicy,
        mut observe: F,
    ) -> ProbeRound {
        let (public, manual) = self.split(bridges);
        if public.is_empty() {
            return probe_round_observed(manual, timeout, policy, false, observe).await;
        }
        let mut round = probe_round_observed(public, timeout, policy, true, &mut observe).await;
        if !manual.is_empty() {
            let other = probe_round_observed(manual, timeout, policy, false, &mut observe).await;
            merge(&mut round, other);
        }
        round
    }

    /// Under the main config lock (the caller's, kept for config/companion
    /// ordering), publish the newly appended lines (exclude manual duplicates)
    /// BEFORE the caller's config write. This method itself acquires the
    /// companion's own path lock — the caller's `_lock` must be a config lock,
    /// never the companion lock (a second acquisition would self-deadlock).
    /// A failed config write leaves a conservative mark.
    pub fn record_added(config: &Path, _lock: &PathLock, added: &[String]) -> Result<()> {
        Self::publish(config, added)
    }

    /// One provenance transaction on the companion file: the companion's own
    /// path lock is held from the load through the durable write, so writers on
    /// any config sharing this companion serialize completely.
    fn publish(config: &Path, added: &[String]) -> Result<()> {
        let path = Self::resolve_path(config);
        let _lock = PathLock::acquire_bounded(&path, CLI_LOCK_WAIT)
            .context("locking downloaded bridge origins to record")?;
        Self::publish_locked(config, added)
    }

    /// Load-modify-write with the companion lock already held by the caller.
    fn publish_locked(config: &Path, added: &[String]) -> Result<()> {
        let path = Self::resolve_path(config);
        let mut origins = Self::load(config)?;
        if added.is_empty() {
            return Ok(());
        }
        for line in added {
            ensure!(!line.contains(['\r', '\n']), "multiline bridge origin");
            origins.0.insert(parse_identity(line)?, line.clone());
        }
        let mut file = TempFileGuard::create(&path, SEQUENCE.fetch_add(1, Ordering::Relaxed))?;
        write_origins(&origins.0, |data| file.write_all(data))?;
        handle_publish_report(file.finish_reported()?, |error| {
            // A closed stderr must not turn a published file into a failure.
            let _ = writeln!(
                std::io::stderr(),
                "warning: syncing downloaded bridge origins before promotion: {error}"
            );
        })
    }
}

/// Hands the whole companion file to `write` at once, not line by line.
fn write_origins(
    origins: &BTreeMap<BridgeIdentity, String>,
    write: impl FnOnce(&[u8]) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let body: usize = origins.values().map(|line| line.len() + 1).sum();
    let mut out = String::with_capacity(HEADER.len() + body + END.len());
    out.push_str(HEADER);
    for line in origins.values() {
        out.push_str(line);
        out.push('\n');
    }
    out.push_str(END);
    write(out.as_bytes())
}

/// A failed post-rename directory fsync does not invalidate the published
/// file: report it through `warn` and keep success.
fn handle_publish_report(report: PublishReport, warn: impl FnOnce(&std::io::Error)) -> Result<()> {
    if let Some(error) = report.durability_warning {
        warn(&error);
    }
    Ok(())
}

fn merge(round: &mut ProbeRound, other: ProbeRound) {
    round.unmeasured.extend(other.unmeasured);
    round.alive.extend(other.alive);
    round.alive.sort_by_key(|(_, latency)| *latency);
}

fn parse_identity(line: &str) -> Result<BridgeIdentity> {
    let bridge = line
        .parse::<BridgeLine>()
        .ok()
        .context("invalid downloaded bridge line")?;
    let identity = bridge_identity(&bridge);
    ensure!(
        bridge.transport.as_deref() != Some("webtunnel") || identity.webtunnel.is_some(),
        "invalid downloaded WebTunnel carrier"
    );
    Ok(identity)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn variant(path: &str, version: &str) -> BridgeLine {
        format!("webtunnel 9.9.9.9:443 1111111111111111111111111111111111111111 url=https://e.example/{path} ver={version}")
            .parse().unwrap()
    }

    #[test]
    fn candidates_exclude_manual_aliases_and_preserve_previous_marks() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("proxy.ktav");
        let manual = variant("manual", "0.0.3");
        let first = variant("first", "0.0.3");
        let alias = variant("first", "0.0.4");
        let second = variant("second", "0.0.3");
        let configured = std::slice::from_ref(&manual);
        let batch = [variant("manual", "0.0.4"), first.clone(), alias.clone()];
        DownloadedBridges::record_candidates(&path, configured, &batch).unwrap();
        DownloadedBridges::record_candidates(&path, &[], std::slice::from_ref(&second)).unwrap();
        let loaded = DownloadedBridges::load(&path).unwrap();
        assert_eq!(loaded.0.len(), 2);
        assert!(loaded.contains(&first));
        let private: BridgeLine = "10.1.2.3:443 1111111111111111111111111111111111111111"
            .parse()
            .unwrap();
        let (strict, trusted) = loaded.split(vec![
            manual.clone(),
            alias.clone(),
            private.clone(),
            second.clone(),
        ]);
        assert_eq!(strict, [alias, second]);
        assert_eq!(trusted, [manual, private]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let meta = fs::metadata(DownloadedBridges::resolve_path(&path)).unwrap();
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        }
    }

    #[test]
    fn malformed_origins_are_never_replaced_as_empty() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("proxy.ktav");
        let file = DownloadedBridges::resolve_path(&path);
        let b = variant("first", "0.0.3");
        for text in [
            String::new(),
            format!("{HEADER}{END}"),
            format!("{HEADER}{b}\n"),
            format!("{HEADER}invalid\n{END}"),
            format!("{HEADER}webtunnel 9.9.9.9:443 1111111111111111111111111111111111111111 url=https://[\n{END}"),
            format!("{HEADER}{b}\n{b}\n{END}"),
        ] {
            fs::write(&file, &text).unwrap();
            assert!(DownloadedBridges::load(&path).is_err());
            assert!(DownloadedBridges::record_candidates(&path, &[], std::slice::from_ref(&b)).is_err());
            assert_eq!(fs::read_to_string(&file).unwrap(), text);
        }
    }

    /// `node.ktav` and `node.conf` share one companion file but hold different
    /// config locks, so only the companion's own lock serializes their writers.
    #[test]
    fn concurrent_writers_sharing_a_companion_keep_both_marks() {
        let dir = tempfile::tempdir().unwrap();
        let configs = [dir.path().join("node.ktav"), dir.path().join("node.conf")];
        let companion = DownloadedBridges::resolve_path(&configs[0]);
        assert_eq!(DownloadedBridges::resolve_path(&configs[1]), companion);
        let marks = [variant("first", "0.0.3"), variant("second", "0.0.3")];

        let hold = PathLock::acquire_bounded(&companion, CLI_LOCK_WAIT).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let writers: Vec<_> = configs
            .iter()
            .zip(&marks)
            .map(|(config, mark)| {
                let (config, line, tx) = (config.clone(), mark.to_string(), tx.clone());
                std::thread::spawn(move || {
                    let lock = PathLock::acquire_bounded(&config, CLI_LOCK_WAIT).unwrap();
                    let result = DownloadedBridges::record_added(&config, &lock, &[line]);
                    tx.send(result).unwrap();
                })
            })
            .collect();
        // A correct writer can never finish while the companion lock is held.
        assert!(rx.recv_timeout(Duration::from_millis(200)).is_err());
        drop(hold);
        for writer in writers {
            rx.recv().unwrap().unwrap();
            writer.join().unwrap();
        }
        let loaded = DownloadedBridges::load(&configs[0]).unwrap();
        assert!(marks.iter().all(|mark| loaded.contains(mark)));
    }

    #[test]
    fn durability_warning_is_logged_not_returned() {
        let mut warned = false;
        let report = persist_lock::PublishReport {
            persisted: true,
            durability_warning: Some(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "dir fsync unsupported",
            )),
        };
        let result = handle_publish_report(report, |error| {
            warned = true;
            assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
        });
        assert!(result.is_ok());
        assert!(warned);
    }

    #[test]
    fn published_origins_are_written_in_one_call_and_round_trip() {
        let mut origins = BTreeMap::new();
        for i in 0..100 {
            let line = variant(&format!("origin-{i}"), "0.0.3").to_string();
            origins.insert(parse_identity(&line).unwrap(), line);
        }
        let mut written = Vec::new();
        let mut writes = 0;
        write_origins(&origins, |data| {
            writes += 1;
            written.extend_from_slice(data);
            Ok(())
        })
        .unwrap();
        assert_eq!(writes, 1);
        assert_eq!(
            written.iter().filter(|byte| **byte == b'\n').count(),
            100 + 2
        );
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("proxy.ktav");
        fs::write(DownloadedBridges::resolve_path(&path), &written).unwrap();
        let loaded = DownloadedBridges::load(&path).unwrap();
        assert_eq!(loaded.0, origins);
    }

    #[test]
    fn mixed_round_preserves_unmeasured_and_global_latency_order() {
        let slow = variant("slow", "0.0.3");
        let fast = variant("fast", "0.0.3");
        let a = variant("a", "0.0.3");
        let b = variant("b", "0.0.3");
        let mut round = ProbeRound {
            alive: vec![(slow.clone(), Duration::from_secs(1))],
            unmeasured: vec![a.clone()],
        };
        merge(
            &mut round,
            ProbeRound {
                alive: vec![(fast.clone(), Duration::ZERO)],
                unmeasured: vec![b.clone()],
            },
        );
        assert_eq!(
            round.alive,
            [(fast, Duration::ZERO), (slow, Duration::from_secs(1))]
        );
        assert_eq!(round.unmeasured, [a, b]);
    }
}
