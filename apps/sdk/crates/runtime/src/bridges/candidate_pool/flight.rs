use super::{BridgeLine, CandidatePool, Path, PathBuf, PathLock, Result};
use std::time::Duration;

// Stable, bounded lock namespace. Collisions only spare extra victims. Each
// overlapping drain owns its own handle, never a borrowed peer's reservation.
// The pool transaction serializes installation and inspection, not release.
const SLOTS: usize = 16;

fn stripe(bridge: &BridgeLine) -> u8 {
    stripe_key(&super::key_of(bridge))
}

fn stripe_key(key: &super::Key) -> u8 {
    let carrier = key.webtunnel.as_ref();
    let fields = [
        key.transport.as_deref(),
        key.fingerprint.as_deref(),
        key.cert.as_deref(),
        carrier.map(|c| c.dial_host.as_str()),
        carrier.map(|c| c.request_target.as_str()),
    ];
    let addr = key.addr.to_string();
    addr.bytes()
        .chain(fields.into_iter().flatten().flat_map(str::bytes))
        .fold(0u8, |h, b| h.wrapping_mul(31).wrapping_add(b))
}

fn target(path: &Path, stripe: u8, slot: usize) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(format!(".flight-{stripe}-{slot}"));
    PathBuf::from(name)
}

fn busy(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<std::io::Error>()
        .is_some_and(|e| e.kind() == std::io::ErrorKind::WouldBlock)
}

impl CandidatePool {
    pub(crate) fn pin_batch(path: &Path, batch: &[BridgeLine]) -> Result<Vec<PathLock>> {
        let mut pins = Vec::new();
        let mut seen = [false; 256];
        for id in batch.iter().map(stripe) {
            if std::mem::replace(&mut seen[usize::from(id)], true) {
                continue;
            }
            for slot in 0..SLOTS {
                match PathLock::acquire_bounded(&target(path, id, slot), Duration::ZERO) {
                    Ok(pin) => {
                        pins.push(pin);
                        break;
                    }
                    Err(e) if slot + 1 < SLOTS && busy(&e) => continue,
                    Err(e) => return Err(e),
                }
            }
        }
        Ok(pins)
    }

    pub(super) fn replacement_indices(&self, limit: usize) -> Vec<usize> {
        let mut available = [None; 256];
        (0..self.len())
            .rev()
            .filter(|&i| {
                let id = stripe_key(self.entries[i].key.as_ref());
                *available[usize::from(id)].get_or_insert_with(|| self.stripe_free(id))
            })
            .take(limit)
            .collect()
    }

    fn stripe_free(&self, id: u8) -> bool {
        // Files are created in order and never unlinked. An unlocked
        // file, unlike a missing file, can have live successors.
        for slot in 0..SLOTS {
            let path = target(&self.path, id, slot);
            match PathLock::lock_path(&path).try_exists() {
                Ok(false) => return true,
                Ok(true) if PathLock::acquire_bounded(&path, Duration::ZERO).is_ok() => {}
                _ => return false,
            }
        }
        true
    }
}
