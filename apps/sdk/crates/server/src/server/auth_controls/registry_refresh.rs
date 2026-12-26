//! Periodic refresh of the SDK server's live on-disk users registry.

use std::sync::Arc;
use std::time::Duration;

use auth::AuthState;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

/// Start a best-effort refresh worker. First refresh follows `interval`;
/// delayed ticks do not catch up in a burst. Disk work uses tracked workers.
/// Validation is delegated to the publication validator installed on the
/// `AuthState` (see `phase_validate`); this worker never validates itself.
pub(crate) fn spawn(
    auth: Arc<AuthState>,
    interval: Duration,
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
                    if refresh_once(Arc::clone(&auth)).await.is_err() {
                        // Parse/validation errors can include user-controlled proxy data.
                        tracing::warn!("users registry refresh failed; retaining previous validated snapshot");
                    }
                }
            }
        }
    })
}

pub(crate) async fn refresh_once(auth: Arc<AuthState>) -> anyhow::Result<()> {
    tor_socks5_runtime::workers::run_fallible_blocking(move || auth.reload_with_validation())
        .await?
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

    /// Regression: the spawned refresh worker re-validates the on-disk file
    /// at its configured interval (timer-driven, no burst catch-up), so a
    /// disabling edit becomes visible to `client_allowed` exactly one tick
    /// after it lands — not earlier, not later.
    #[tokio::test(start_paused = true)]
    async fn refresh_timer_applies_disabled_candidate_at_first_tick_only() {
        use std::net::{IpAddr, Ipv4Addr};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("users.ktav");
        let hash = auth::compute_hash("password").unwrap();
        UsersConfig {
            users: vec![account(true, hash.clone())],
        }
        .save(&path)
        .unwrap();

        // The publication validator observes each candidate: the initial
        // (still enabled) snapshot must not notify; the disabled candidate
        // does, marking the tick where the worker republished it.
        let disabled_seen = Arc::new(tokio::sync::Notify::new());
        let seen = Arc::clone(&disabled_seen);
        let validator: auth::PublicationValidator = Arc::new(move |cfg: &UsersConfig| {
            if !cfg.users.iter().all(|user| user.is_enabled) {
                seen.notify_one();
            }
            Ok(())
        });
        let auth = Arc::new(
            AuthState::build_persistent(&UsersConfig::load(&path).unwrap(), path.to_path_buf())
                .unwrap()
                .with_publication_validator(validator)
                .unwrap(),
        );

        let cancellation = CancellationToken::new();
        let task = spawn(auth.clone(), Duration::from_secs(3), cancellation.clone());

        // Register the initial 3s timer, then land the disabled candidate.
        tokio::task::yield_now().await;
        UsersConfig {
            users: vec![account(false, hash)],
        }
        .save(&path)
        .unwrap();

        // Just before the tick nothing has been republished yet.
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        assert!(
            auth.client_allowed("refresh-test", IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
            "account must stay allowed before the first refresh tick"
        );

        // The tick fires; the validator notification bounds the wait instead
        // of asserting anything about wall-clock timing.
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::time::timeout(Duration::from_secs(30), disabled_seen.notified())
            .await
            .expect("refresh tick must observe the disabled candidate");

        cancellation.cancel();
        task.await.unwrap();

        assert!(
            !auth.client_allowed("refresh-test", IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
            "disabled candidate must be applied after the tick"
        );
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
        refresh_once(auth.clone()).await.unwrap();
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
        refresh_once(auth.clone()).await.unwrap();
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
        refresh_once(auth.clone()).await.unwrap();
        assert!(auth.admit(&proof).await.is_some());
    }

    #[tokio::test]
    async fn validation_failure_keeps_last_good_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("users.ktav");
        let old_hash = auth::compute_hash("old-password").unwrap();
        UsersConfig {
            users: vec![account(true, old_hash.clone())],
        }
        .save(&path)
        .unwrap();
        // Only reject candidates that differ from the last-good snapshot, so
        // the validator itself cannot be the reason the refresh "failed".
        let reject: auth::PublicationValidator = Arc::new(move |users: &UsersConfig| {
            anyhow::ensure!(
                users
                    .find("refresh-test")
                    .is_some_and(|user| user.hash == old_hash),
                "invalid route"
            );
            Ok(())
        });
        let auth = Arc::new(
            AuthState::build_persistent(&UsersConfig::load(&path).unwrap(), path.to_path_buf())
                .unwrap()
                .with_publication_validator(reject)
                .unwrap(),
        );
        UsersConfig {
            users: vec![account(true, auth::compute_hash("new-password").unwrap())],
        }
        .save(&path)
        .unwrap();
        assert!(refresh_once(auth.clone()).await.is_err());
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
        assert!(refresh_once(auth.clone()).await.is_err());
        assert!(auth.verify_proof("refresh-test", "password").is_some());
    }
}
