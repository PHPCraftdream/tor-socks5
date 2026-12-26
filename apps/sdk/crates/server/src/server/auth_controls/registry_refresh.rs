//! Periodic refresh of the SDK server's live on-disk users registry.

use std::sync::Arc;
use std::time::Duration;

use auth::{AuthState, UsersConfig};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

pub(crate) type Validator = Arc<dyn Fn(&UsersConfig) -> anyhow::Result<()> + Send + Sync>;

/// Start a best-effort refresh worker. First refresh follows `interval`;
/// delayed ticks do not catch up in a burst. Disk work uses tracked workers.
pub(crate) fn spawn(
    auth: Arc<AuthState>,
    interval: Duration,
    validator: Validator,
    cancellation: CancellationToken,
) -> JoinHandle<()> {
    assert!(
        !interval.is_zero(),
        "users refresh interval must be non-zero"
    );
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + interval, interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                () = cancellation.cancelled() => break,
                _ = ticker.tick() => {
                    if refresh_once(Arc::clone(&auth), Arc::clone(&validator)).await.is_err() {
                        // Parse/validation errors can include user-controlled proxy data.
                        tracing::warn!("users registry refresh failed; retaining previous validated snapshot");
                    }
                }
            }
        }
    })
}

pub(crate) async fn refresh_once(auth: Arc<AuthState>, validator: Validator) -> anyhow::Result<()> {
    match tor_socks5_runtime::workers::run_fallible_blocking(move || {
        auth.reload_with_validation(|candidate| validator(candidate))
    })
    .await?
    {
        Ok(()) => Ok(()),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use auth::{User, UsersConfig};

    fn account(enabled: bool, hash: String) -> User {
        User {
            name: "refresh-test".into(),
            hash,
            is_enabled: enabled,
            allowed_onion: false,
            allowed_clients: None,
            pre_proxies: None,
            post_proxies: None,
        }
    }

    fn state(path: &std::path::Path) -> Arc<AuthState> {
        Arc::new(
            AuthState::build_persistent(&UsersConfig::load(path).unwrap(), path.to_path_buf())
                .unwrap(),
        )
    }

    fn accept_all() -> Validator {
        Arc::new(|_| Ok(()))
    }

    #[tokio::test]
    async fn refresh_changes_password_verification_for_future_logins() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("users.ktav");
        UsersConfig {
            users: vec![account(true, auth::compute_hash("old-password").unwrap())],
        }
        .save(&path)
        .unwrap();
        let auth = state(&path);
        let proof = auth.verify_proof("refresh-test", "old-password").unwrap();
        UsersConfig {
            users: vec![account(true, auth::compute_hash("new-password").unwrap())],
        }
        .save(&path)
        .unwrap();
        refresh_once(auth.clone(), accept_all()).await.unwrap();
        assert!(auth.verify_proof("refresh-test", "old-password").is_none());
        assert!(auth.verify_proof("refresh-test", "new-password").is_some());
        assert!(auth.admit(&proof).await.is_none());
    }

    #[tokio::test]
    async fn refresh_disables_credentials_for_future_logins() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("users.ktav");
        let hash = auth::compute_hash("password").unwrap();
        UsersConfig {
            users: vec![account(true, hash.clone())],
        }
        .save(&path)
        .unwrap();
        let auth = state(&path);
        let proof = auth.verify_proof("refresh-test", "password").unwrap();
        UsersConfig {
            users: vec![account(false, hash)],
        }
        .save(&path)
        .unwrap();
        refresh_once(auth.clone(), accept_all()).await.unwrap();
        assert!(auth.verify_proof("refresh-test", "password").is_none());
        assert!(auth.admit(&proof).await.is_none());
    }

    #[tokio::test]
    async fn unchanged_refresh_preserves_existing_proof() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("users.ktav");
        UsersConfig {
            users: vec![account(true, auth::compute_hash("password").unwrap())],
        }
        .save(&path)
        .unwrap();
        let auth = state(&path);
        let proof = auth.verify_proof("refresh-test", "password").unwrap();
        refresh_once(auth.clone(), accept_all()).await.unwrap();
        assert!(auth.admit(&proof).await.is_some());
    }

    #[tokio::test]
    async fn validation_failure_keeps_last_good_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("users.ktav");
        UsersConfig {
            users: vec![account(true, auth::compute_hash("old-password").unwrap())],
        }
        .save(&path)
        .unwrap();
        let auth = state(&path);
        UsersConfig {
            users: vec![account(true, auth::compute_hash("new-password").unwrap())],
        }
        .save(&path)
        .unwrap();
        let reject = Arc::new(|_: &UsersConfig| anyhow::bail!("invalid route"));
        assert!(refresh_once(auth.clone(), reject).await.is_err());
        assert!(auth.verify_proof("refresh-test", "old-password").is_some());
        assert!(auth.verify_proof("refresh-test", "new-password").is_none());
    }

    #[tokio::test]
    async fn invalid_file_keeps_last_good_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("users.ktav");
        UsersConfig {
            users: vec![account(true, auth::compute_hash("password").unwrap())],
        }
        .save(&path)
        .unwrap();
        let auth = state(&path);
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(refresh_once(auth.clone(), accept_all()).await.is_err());
        assert!(auth.verify_proof("refresh-test", "password").is_some());
    }
}
