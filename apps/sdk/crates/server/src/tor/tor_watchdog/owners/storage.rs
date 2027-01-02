use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::{anyhow, bail, Result};

// Same shared limit as route admission: one extra Tor client per slot.
const LIMIT: usize = super::MAX_OWNERS;
const MARKER: &[u8] = b"tor-socks5 owners-v1\n";
// The process quarantine. The static exists in tests for `quarantine_held`;
// the tests themselves use the registry's quarantine.
static QUARANTINE: Mutex<Quarantine> = Mutex::new(Quarantine::new());

/// Locks of created clients, retained for the process lifetime, and the places
/// taken by clients being created.
pub(super) struct Quarantine {
    locks: Vec<File>,
    reserved: usize,
}

impl Quarantine {
    pub(super) const fn new() -> Self {
        Self {
            locks: Vec::new(),
            reserved: 0,
        }
    }
}

fn locked(quarantine: &Mutex<Quarantine>) -> std::sync::MutexGuard<'_, Quarantine> {
    quarantine.lock().unwrap_or_else(|e| e.into_inner())
}

/// One place in the quarantine, taken before a client is created so that a
/// created client can never be refused. Dropped unused, it frees the place.
struct Reservation<'a>(&'a Mutex<Quarantine>);

impl<'a> Reservation<'a> {
    fn take(quarantine: &'a Mutex<Quarantine>) -> Result<Self> {
        let mut held = locked(quarantine);
        if held.locks.len() + held.reserved >= LIMIT {
            bail!("process-wide owner-storage limit exhausted; restart required");
        }
        held.reserved += 1;
        Ok(Self(quarantine))
    }
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        locked(self.0).reserved -= 1;
    }
}

/// The slot lock of a client being created. Dropping it releases the slot;
/// [`Self::keep`] holds it until process exit.
pub(super) struct Hold<'a> {
    reservation: Reservation<'a>,
    lock: File,
}

impl Hold<'_> {
    /// A client exists: its lock enters the quarantine.
    pub(super) fn keep(self) {
        let Self { reservation, lock } = self;
        let mut held = locked(reservation.0);
        held.reserved -= 1;
        held.locks.push(lock);
        // The place is now the kept lock: nothing left to give back.
        std::mem::forget(reservation);
    }
}

pub(super) struct Storage<'a> {
    pub(super) slot: usize,
    pub(super) state: PathBuf,
    pub(super) cache: PathBuf,
    pub(super) hold: Hold<'a>,
}

struct Slot {
    slot: usize,
    state: PathBuf,
    cache: PathBuf,
    lock: File,
}

// On Windows deny all reparse points, including junctions.
fn is_link(metadata: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        metadata.file_attributes() & 0x400 != 0 || metadata.file_type().is_symlink()
    }
    #[cfg(not(windows))]
    {
        metadata.file_type().is_symlink()
    }
}

fn require_directory(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|_| anyhow!("failed to verify the owner-storage directory"))?;
    if is_link(&metadata) || !metadata.is_dir() {
        bail!("invalid owner-storage directory");
    }
    Ok(())
}

/// `base` and the owners-v1 space must be managed by an administrator and be
/// writable only for the service, not for clients or untrusted local users.
/// Path checks are not atomic and do not protect against concurrent swaps.
#[cfg(not(test))]
pub(super) fn acquire(base: &Path) -> Result<Storage<'static>> {
    acquire_with_quarantine(base, &QUARANTINE)
}

/// How many locks the process quarantine holds until process exit.
#[cfg(test)]
pub(super) fn quarantine_held() -> usize {
    locked(&QUARANTINE).locks.len()
}

/// Create the marker and fill it; a marker this call created is removed again
/// when it cannot be written.
fn write_marker_file(
    marker_path: &Path,
    fill: impl FnOnce(&mut File) -> std::io::Result<()>,
) -> Result<()> {
    let mut marker = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(marker_path)
        .map_err(|_| anyhow!("failed to create the storage marker"))?;
    if fill(&mut marker).is_err() {
        drop(marker);
        let _ = fs::remove_file(marker_path);
        bail!("failed to write the storage marker");
    }
    Ok(())
}

fn acquire_inner(
    base: &Path,
    fill_marker: impl FnOnce(&mut File) -> std::io::Result<()>,
) -> Result<Slot> {
    let mut fill_marker = Some(fill_marker);
    let root = base.join("owners-v1");
    fs::create_dir_all(&root).map_err(|_| anyhow!("failed to create the owners space"))?;
    require_directory(&root)?;
    for slot in 1..=LIMIT {
        let lock_path = root.join(format!("{slot}.lock"));
        match fs::symlink_metadata(&lock_path) {
            Ok(metadata) if is_link(&metadata) || !metadata.is_file() => {
                bail!("invalid owner lock file");
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => bail!("failed to verify the owner lock"),
        }
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(lock_path)
            .map_err(|_| anyhow!("failed to open the owner lock"))?;
        match persist_lock::file_lock::try_lock(&lock) {
            Ok(()) => {}
            Err(std::fs::TryLockError::WouldBlock) => continue,
            Err(std::fs::TryLockError::Error(_)) => {
                bail!("failed to lock the owner storage")
            }
        }
        let state = root.join(slot.to_string());
        match fs::create_dir(&state) {
            Ok(()) => {
                // This attempt created the slot directory; roll back only what
                // this attempt created if the marker cannot be written.
                let marker_path = state.join(".owner-format");
                let fill = fill_marker.take().expect("marker is written once");
                if let Err(error) = write_marker_file(&marker_path, fill) {
                    let _ = fs::remove_dir(&state);
                    return Err(error);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(_) => bail!("failed to create the owner storage"),
        }
        require_directory(&state)?;
        let marker_path = state.join(".owner-format");
        let metadata = fs::symlink_metadata(&marker_path)
            .map_err(|_| anyhow!("unknown owner-storage format"))?;
        if is_link(&metadata)
            || !metadata.is_file()
            || fs::read(marker_path).map_err(|_| anyhow!("unknown owner-storage format"))? != MARKER
        {
            bail!("unknown owner-storage format");
        }
        // Only known Arti subdirectories are cleared before a new client is
        // created. The quarantine guarantees the slot has no users from a
        // previous process.
        for name in ["state", "cache", "pt_state"] {
            let path = state.join(name);
            match fs::symlink_metadata(&path) {
                Ok(metadata) => {
                    if is_link(&metadata) || !metadata.is_dir() {
                        bail!("invalid owner-storage subdirectory");
                    }
                    fs::remove_dir_all(&path)
                        .map_err(|_| anyhow!("failed to clean the owner storage"))?;
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => bail!("failed to verify the owner-storage subdirectory"),
            }
        }
        let cache = state.join("cache");
        fs::create_dir(&cache).map_err(|_| anyhow!("failed to create the owner cache"))?;
        return Ok(Slot {
            slot,
            state,
            cache,
            lock,
        });
    }
    bail!("no free owner storages; stop other processes or restart")
}

pub(super) fn acquire_with_quarantine<'a>(
    base: &Path,
    quarantine: &'a Mutex<Quarantine>,
) -> Result<Storage<'a>> {
    let reservation = Reservation::take(quarantine)?;
    let Slot {
        slot,
        state,
        cache,
        lock,
    } = acquire_inner(base, |marker| marker.write_all(MARKER))?;
    Ok(Storage {
        slot,
        state,
        cache,
        hold: Hold { reservation, lock },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_marker_does_not_delete_data() {
        let dir = tempfile::tempdir().unwrap();
        let slot = dir.path().join("owners-v1/1");
        fs::create_dir_all(slot.join("state")).unwrap();
        fs::write(slot.join(".owner-format"), b"foreign").unwrap();
        fs::write(slot.join("state/data"), b"keep").unwrap();
        let quarantine = Mutex::new(Quarantine::new());
        assert!(acquire_with_quarantine(dir.path(), &quarantine).is_err());
        assert_eq!(fs::read(slot.join("state/data")).unwrap(), b"keep");
        assert!(locked(&quarantine).locks.is_empty());
        assert_eq!(locked(&quarantine).reserved, 0);
    }

    #[test]
    fn marker_write_failure_rolls_back_new_slot_and_retry_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        let result = acquire_inner(dir.path(), |marker| {
            marker.write_all(b"partial")?;
            Err(std::io::Error::other("disk full"))
        });
        assert!(result.is_err());
        assert!(!dir.path().join("owners-v1/1").exists());
        let quarantine = Mutex::new(Quarantine::new());
        let storage = acquire_with_quarantine(dir.path(), &quarantine).unwrap();
        assert_eq!(storage.slot, 1);
    }

    #[test]
    fn two_bases_shared_quarantine_failed_creation_keeps_first_lock() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let quarantine = Mutex::new(Quarantine::new());
        let storage_a = acquire_with_quarantine(dir_a.path(), &quarantine).unwrap();
        assert_eq!(storage_a.slot, 1);
        storage_a.hold.keep();
        assert_eq!(locked(&quarantine).locks.len(), 1);

        let storage_b = acquire_with_quarantine(dir_b.path(), &quarantine).unwrap();
        assert_eq!(storage_b.slot, 1);
        // Failed client creation: the lock is dropped, not quarantined.
        drop(storage_b);
        assert_eq!(locked(&quarantine).locks.len(), 1);

        let retry = acquire_with_quarantine(dir_b.path(), &quarantine).unwrap();
        assert_eq!(retry.slot, 1, "failed creation released the slot");
        assert_eq!(locked(&quarantine).locks.len(), 1);

        let lock_path = dir_a.path().join("owners-v1/1.lock");
        let probe = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(lock_path)
            .unwrap();
        assert!(matches!(
            persist_lock::file_lock::try_lock(&probe),
            Err(std::fs::TryLockError::WouldBlock)
        ));
    }

    /// Two creations running at once may not both take the last place: a
    /// created client must never be refused its lifetime lock.
    #[test]
    fn the_last_quarantine_place_goes_to_one_creation() {
        let dir = tempfile::tempdir().unwrap();
        let quarantine = Mutex::new(Quarantine::new());
        for _ in 0..LIMIT - 1 {
            acquire_with_quarantine(dir.path(), &quarantine)
                .unwrap()
                .hold
                .keep();
        }
        let first = acquire_with_quarantine(dir.path(), &quarantine).unwrap();
        assert!(acquire_with_quarantine(dir.path(), &quarantine).is_err());
        drop(first);
        acquire_with_quarantine(dir.path(), &quarantine)
            .expect("the failed creation freed the place")
            .hold
            .keep();
        assert_eq!(locked(&quarantine).locks.len(), LIMIT);
        assert_eq!(locked(&quarantine).reserved, 0);
    }

    #[test]
    fn busy_slot_is_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let first = Mutex::new(Quarantine::new());
        let second = Mutex::new(Quarantine::new());
        let held = acquire_with_quarantine(dir.path(), &first).unwrap();
        assert_eq!(held.slot, 1);
        let other = acquire_with_quarantine(dir.path(), &second).unwrap();
        assert_eq!(other.slot, 2);
    }

    #[test]
    fn reuse_clears_owned_data_and_keeps_namespace_bounded() {
        let dir = tempfile::tempdir().unwrap();
        for _ in 0..20 {
            // Dropping the storage simulates a process exit without live Arti clients.
            let quarantine = Mutex::new(Quarantine::new());
            let storage = acquire_with_quarantine(dir.path(), &quarantine).unwrap();
            assert_eq!(storage.slot, 1);
            assert!(!storage.state.join("state").exists());
            assert!(!storage.state.join("pt_state").exists());
            assert!(!storage.cache.join("data").exists());
            assert_eq!(
                fs::read(storage.state.join(".owner-format")).unwrap(),
                MARKER
            );
            fs::create_dir(storage.state.join("state")).unwrap();
            fs::create_dir(storage.state.join("pt_state")).unwrap();
            fs::write(storage.state.join("state/data"), b"old").unwrap();
            fs::write(storage.state.join("pt_state/data"), b"old").unwrap();
            fs::write(storage.cache.join("data"), b"old").unwrap();
        }
        let root = dir.path().join("owners-v1");
        let entries: Vec<_> = fs::read_dir(root).unwrap().collect();
        assert!(entries.len() <= LIMIT * 2);
    }
}
