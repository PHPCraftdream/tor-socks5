//! The lock that keeps serving and local management apart.

use super::*;

/// Typed error returned when the deployment lock stays held past the startup wait.
#[derive(Debug)]
pub(crate) struct DeploymentLockBusy {
    path: PathBuf,
    last_error: String,
}

impl std::fmt::Display for DeploymentLockBusy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "another mcp-jack process holds the deployment lock {}: {}; stop it before starting the proxy",
            self.path.display(),
            self.last_error
        )
    }
}

impl std::error::Error for DeploymentLockBusy {}

#[cfg(test)]
impl DeploymentLockBusy {
    pub(crate) fn new(path: PathBuf, last_error: impl Into<String>) -> Self {
        Self {
            path,
            last_error: last_error.into(),
        }
    }
}

pub(super) const SERVER_LOCK_WAIT: Duration = Duration::from_secs(2);
pub(super) const SERVER_LOCK_POLL_INITIAL: Duration = Duration::from_millis(10);
pub(super) const SERVER_LOCK_POLL_MAX: Duration = Duration::from_millis(100);

/// Exclusively claims the deployment for one CLI command or serving epoch.
pub(super) fn deployment_lock(dir: &Path) -> Result<File> {
    let (path, file) = open_lock_file(dir)?;
    persist_lock::file_lock::try_lock(&file).map_err(|error| {
        anyhow!("another mcp-jack process holds the deployment lock {}: {error}; stop it before managing credentials", path.display())
    })?;
    Ok(file)
}

/// Acquires the deployment lock for a serving epoch, waiting briefly for an
/// interrupted previous epoch's in-flight connection tasks to finish dropping.
pub(super) async fn deployment_lock_with_wait(
    dir: &Path,
    timeout: Duration,
    initial_poll: Duration,
    max_poll: Duration,
) -> Result<File> {
    let (path, file) = open_lock_file(dir)?;
    let deadline = tokio::time::Instant::now() + timeout;
    let mut poll = initial_poll.max(Duration::from_millis(1));
    let max_poll = max_poll.max(poll);
    loop {
        match persist_lock::file_lock::try_lock(&file) {
            Ok(()) => return Ok(file),
            Err(error) => {
                let now = tokio::time::Instant::now();
                if now >= deadline {
                    return Err(DeploymentLockBusy {
                        path,
                        last_error: error.to_string(),
                    }
                    .into());
                }
                tokio::time::sleep(poll.min(deadline.saturating_duration_since(now))).await;
                poll = (poll * 2).min(max_poll);
            }
        }
    }
}

fn open_lock_file(dir: &Path) -> Result<(PathBuf, File)> {
    let path = dir.join(LOCK);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let file = match options.open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            let existing =
                fs::symlink_metadata(&path).with_context(|| format!("stat {}", path.display()))?;
            ensure!(
                existing.is_file(),
                "the mcp-jack deployment lock must be a regular file: {}",
                path.display()
            );
            OpenOptions::new()
                .write(true)
                .open(&path)
                .with_context(|| format!("open {}", path.display()))?
        }
        Err(error) => return Err(error).with_context(|| format!("create {}", path.display())),
    };
    Ok((path, file))
}

/// The same wait for a start that has no runtime yet.
pub(super) fn deployment_lock_wait_sync(
    dir: &Path,
    timeout: Duration,
    initial_poll: Duration,
    max_poll: Duration,
) -> Result<File> {
    let (path, file) = open_lock_file(dir)?;
    let deadline = std::time::Instant::now() + timeout;
    let mut poll = initial_poll.max(Duration::from_millis(1));
    let max_poll = max_poll.max(poll);
    loop {
        match persist_lock::file_lock::try_lock(&file) {
            Ok(()) => return Ok(file),
            Err(error) => {
                let now = std::time::Instant::now();
                if now >= deadline {
                    return Err(DeploymentLockBusy {
                        path,
                        last_error: error.to_string(),
                    }
                    .into());
                }
                std::thread::sleep(poll.min(deadline.saturating_duration_since(now)));
                poll = (poll * 2).min(max_poll);
            }
        }
    }
}
