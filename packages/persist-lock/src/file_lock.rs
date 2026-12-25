//! Advisory whole-file locks on every platform this workspace ships to.
//!
//! `std::fs::File::{lock, try_lock}` compiles for Android but always fails
//! there with [`io::ErrorKind::Unsupported`], so every save guarded by it was
//! silently lost on the phone. The Android kernel does have `flock(2)`, which
//! is what `std` uses on Linux; this module calls it directly. All other
//! targets keep using `std`.
//!
//! Take file locks only through these functions; `clippy.toml` rejects the
//! `std` methods everywhere else.

use std::fs::{File, TryLockError};
use std::io;

#[cfg(target_os = "android")]
use flock as imp;
#[cfg(not(target_os = "android"))]
use native as imp;

/// Take an exclusive lock on `file`, blocking until the holder releases it.
pub fn lock(file: &File) -> io::Result<()> {
    imp::lock(file)
}

/// Take an exclusive lock on `file` without waiting:
/// [`TryLockError::WouldBlock`] means another handle holds it.
pub fn try_lock(file: &File) -> Result<(), TryLockError> {
    imp::try_lock(file)
}

/// Release the lock held through `file`. Closing the handle releases it too.
pub fn unlock(file: &File) -> io::Result<()> {
    imp::unlock(file)
}

#[cfg(not(target_os = "android"))]
#[allow(clippy::disallowed_methods)] // the one place that may call them
mod native {
    use super::{io, File, TryLockError};

    pub(super) fn lock(file: &File) -> io::Result<()> {
        file.lock()
    }

    pub(super) fn try_lock(file: &File) -> Result<(), TryLockError> {
        file.try_lock()
    }

    pub(super) fn unlock(file: &File) -> io::Result<()> {
        file.unlock()
    }
}

// Also built for the Linux unit tests: same system call, and CI has no
// Android device to run them on.
#[cfg(any(target_os = "android", all(test, target_os = "linux")))]
mod flock {
    use rustix::fs::{flock, FlockOperation};
    use rustix::io::{retry_on_intr, Errno};

    use super::{io, File, TryLockError};

    pub(super) fn lock(file: &File) -> io::Result<()> {
        Ok(retry_on_intr(|| {
            flock(file, FlockOperation::LockExclusive)
        })?)
    }

    pub(super) fn try_lock(file: &File) -> Result<(), TryLockError> {
        match flock(file, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => Ok(()),
            Err(Errno::WOULDBLOCK) => Err(TryLockError::WouldBlock),
            Err(error) => Err(TryLockError::Error(error.into())),
        }
    }

    pub(super) fn unlock(file: &File) -> io::Result<()> {
        Ok(flock(file, FlockOperation::Unlock)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Lock = fn(&File) -> io::Result<()>;
    type TryLock = fn(&File) -> Result<(), TryLockError>;

    fn scratch(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "tor-socks5-file-lock-{name}-{}",
            std::process::id()
        ))
    }

    /// `holder` locks through one implementation, `other` contends through the
    /// second one.
    fn assert_excludes(name: &str, lock: Lock, unlock: Lock, try_lock: TryLock) {
        let path = scratch(name);
        let holder = File::create(&path).expect("create the lock file");
        let other = File::options().write(true).open(&path).expect("reopen it");

        lock(&holder).expect("take a free lock");
        assert!(
            matches!(try_lock(&other), Err(TryLockError::WouldBlock)),
            "a held lock must be reported as busy, not as an error"
        );
        unlock(&holder).expect("release the lock");
        try_lock(&other).expect("a released lock is free");

        unlock(&other).expect("release the second lock");
        lock(&holder).expect("take the lock again");
        drop((holder, other));
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_held_lock_excludes_other_handles() {
        assert_excludes("public", lock, unlock, try_lock);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_android_implementation_behaves_like_std() {
        assert_excludes("flock", flock::lock, flock::unlock, flock::try_lock);
        assert_excludes("flock-std", flock::lock, flock::unlock, native::try_lock);
        assert_excludes("std-flock", native::lock, native::unlock, flock::try_lock);
    }
}
