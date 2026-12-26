use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{ensure, Context, Result};
use bridge_line::BridgeLine;
use bridge_probe::{bridge_identity, BridgeIdentity, ProbeRound, ResolverPolicy};
use persist_lock::{PathLock, TempFileGuard, CLI_LOCK_WAIT};

const HEADER: &str = "downloaded-bridges-v1\n";
const END: &str = "end\n";
static SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Downloaded origins, independent of health and retirement. Never prune from
/// a config snapshot: readers can still hold an older list of bridge lines.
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
    /// Blocking: call on an I/O worker before exposing the candidates. Callers
    /// already holding the config lock must use [`Self::record_added`] instead.
    pub fn record_candidates(
        config: &Path,
        configured: &[BridgeLine],
        candidates: &[BridgeLine],
    ) -> Result<()> {
        let lock = PathLock::acquire_bounded(config, CLI_LOCK_WAIT)
            .context("locking config to record downloaded bridges")?;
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
        Self::record_added(config, &lock, &added)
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
        let (public, manual) = self.split(bridges);
        if public.is_empty() {
            return bridge_probe::probe_round_with_policy(manual, timeout, policy).await;
        }
        let mut round = bridge_probe::probe_public_round_with_policy(public, timeout, policy).await;
        if !manual.is_empty() {
            let other = bridge_probe::probe_round_with_policy(manual, timeout, policy).await;
            merge(&mut round, other);
        }
        round
    }

    /// Under the main config lock, publish only the newly appended lines
    /// (exclude manual duplicates) BEFORE writing config. Keep the lock until
    /// both writes finish. A failed config write leaves a conservative mark.
    pub fn record_added(config: &Path, _lock: &PathLock, added: &[String]) -> Result<()> {
        let mut origins = Self::load(config)?;
        if added.is_empty() {
            return Ok(());
        }
        for line in added {
            ensure!(!line.contains(['\r', '\n']), "multiline bridge origin");
            origins.0.insert(parse_identity(line)?, line.clone());
        }
        let path = Self::resolve_path(config);
        let mut file = TempFileGuard::create(&path, SEQUENCE.fetch_add(1, Ordering::Relaxed))?;
        file.write_all(HEADER.as_bytes())?;
        for line in origins.0.values() {
            file.write_all(line.as_bytes())?;
            file.write_all(b"\n")?;
        }
        file.write_all(END.as_bytes())?;
        if let Some(error) = file.finish_reported()?.durability_warning {
            return Err(error).context("syncing downloaded bridge origins before promotion");
        }
        Ok(())
    }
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
