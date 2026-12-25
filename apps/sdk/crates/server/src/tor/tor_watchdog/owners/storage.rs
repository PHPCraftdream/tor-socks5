use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::{anyhow, bail, Result};

// Same shared limit as route admission: one extra Tor client per slot.
const LIMIT: usize = super::MAX_OWNERS;
const MARKER: &[u8] = b"tor-socks5 owners-v1\n";
// Статик существует и в тестах ради `quarantine_held`; сами тесты берут хранилище
// через карантин реестра.
static QUARANTINE: Mutex<Vec<File>> = Mutex::new(Vec::new());

pub(super) struct Storage {
    pub(super) slot: usize,
    pub(super) state: PathBuf,
    pub(super) cache: PathBuf,
}

// На Windows запрещаем все точки повторной обработки, включая junction.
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

/// `base` и пространство owners-v1 должны управляться администратором и быть
/// недоступны для записи клиентам и недоверенным локальным пользователям.
/// Проверки путей не атомарны и не защищают от конкурентной подмены файлов.
#[cfg(not(test))]
pub(super) fn acquire(base: &Path) -> Result<Storage> {
    acquire_with_quarantine(base, &QUARANTINE)
}

/// Сколько блокировок процессный карантин держит до выхода процесса.
#[cfg(test)]
pub(super) fn quarantine_held() -> usize {
    QUARANTINE.lock().unwrap_or_else(|e| e.into_inner()).len()
}

pub(super) fn acquire_with_quarantine(
    base: &Path,
    quarantine: &Mutex<Vec<File>>,
) -> Result<Storage> {
    let mut locks = quarantine
        .lock()
        .map_err(|_| anyhow!("lock quarantine is corrupted"))?;
    if locks.len() >= LIMIT {
        bail!("process-wide owner-storage limit exhausted; restart required");
    }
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
        // Arti не предоставляет join: даже при ошибке блокировка хранится до выхода процесса.
        locks.push(lock);
        drop(locks);
        let state = root.join(slot.to_string());
        match fs::create_dir(&state) {
            Ok(()) => {
                let mut marker = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(state.join(".owner-format"))
                    .map_err(|_| anyhow!("failed to create the storage marker"))?;
                marker
                    .write_all(MARKER)
                    .map_err(|_| anyhow!("failed to write the storage marker"))?;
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
        // Только известные подкаталоги Arti очищаются до создания нового клиента.
        // Карантин гарантирует отсутствие пользователей слота от прежнего процесса.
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
        return Ok(Storage { slot, state, cache });
    }
    bail!("no free owner storages; stop other processes or restart")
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
        let quarantine = Mutex::new(Vec::new());
        assert!(acquire_with_quarantine(dir.path(), &quarantine).is_err());
        assert_eq!(fs::read(slot.join("state/data")).unwrap(), b"keep");
    }

    #[test]
    fn busy_slot_is_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let first = Mutex::new(Vec::new());
        let second = Mutex::new(Vec::new());
        assert_eq!(acquire_with_quarantine(dir.path(), &first).unwrap().slot, 1);
        assert_eq!(
            acquire_with_quarantine(dir.path(), &second).unwrap().slot,
            2
        );
    }

    #[test]
    fn reuse_clears_owned_data_and_keeps_namespace_bounded() {
        let dir = tempfile::tempdir().unwrap();
        for _ in 0..20 {
            // Освобождение имитирует выход процесса без живых клиентов Arti.
            let quarantine = Mutex::new(Vec::new());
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
