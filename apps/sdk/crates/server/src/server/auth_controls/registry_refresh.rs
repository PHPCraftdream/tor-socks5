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
/// Each tick applies the new snapshot immediately and does not wait for
/// in-flight admissions of the retired gate; that drain guarantee belongs
/// to the explicit reload (`reload_with_validation`), not to this periodic
/// refresh (`reload_with_validation_nowait`).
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

/// One periodic tick: reload with validation and publish without waiting for
/// in-flight admissions of the retired gate, so a held lease cannot stall
/// later edits. Explicit reloads keep the draining guarantee.
pub(crate) async fn refresh_once(auth: Arc<AuthState>) -> anyhow::Result<()> {
    tor_socks5_runtime::workers::run_fallible_blocking(move || auth.reload_with_validation_nowait())
        .await?
}

#[cfg(test)]
mod tests {
    use super::*;
    use auth::{User, UsersConfig};

    fn account(enabled: bool, hash: String) -> User {
        named_account("refresh-test", enabled, hash)
    }

    fn named_account(name: &str, enabled: bool, hash: String) -> User {
        User {
            name: name.into(),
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

        // The publication validator captures each candidate and notifies once
        // a disabled snapshot is validated; the initial (still enabled)
        // snapshot must not notify. Capturing lets the test assert on the
        // exact candidate deterministically, then prove live visibility.
        let captured = Arc::new(std::sync::Mutex::new(Vec::<UsersConfig>::new()));
        let disabled_seen = Arc::new(tokio::sync::Notify::new());
        let seen_candidates = Arc::clone(&captured);
        let seen = Arc::clone(&disabled_seen);
        let validator: auth::PublicationValidator = Arc::new(move |cfg: &UsersConfig| {
            seen_candidates.lock().unwrap().push(cfg.clone());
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

        let candidate = {
            let captured = captured.lock().unwrap();
            captured
                .last()
                .cloned()
                .expect("validator must capture the disabled candidate")
        };
        assert!(
            candidate.users.iter().all(|user| !user.is_enabled),
            "captured candidate must carry the disabled account"
        );

        cancellation.cancel();
        task.await.unwrap();

        let address = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let mut applied = false;
        for _ in 0..10_000 {
            if !auth.client_allowed("refresh-test", address) {
                applied = true;
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(
            applied,
            "disabled candidate must become visible in the live snapshot after the tick"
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

    /// Regression: the periodic refresh applies each new snapshot immediately
    /// and never waits for in-flight admissions of the retired gate. Two
    /// edits landing while an admission lease from the first generation is
    /// still held must apply on their own ticks. On old code the worker called
    /// `reload_with_validation`, blocked in `drain` on the held lease, and
    /// neither edit ever became visible.
    #[tokio::test(start_paused = true)]
    async fn two_edits_while_admission_held_apply_on_consecutive_ticks() {
        use std::net::{IpAddr, Ipv4Addr};

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("users.ktav");
        let alpha_hash = auth::compute_hash("alpha-pw").unwrap();
        let beta_hash = auth::compute_hash("beta-pw").unwrap();
        UsersConfig {
            users: vec![
                named_account("alpha", true, alpha_hash.clone()),
                named_account("beta", true, beta_hash.clone()),
            ],
        }
        .save(&path)
        .unwrap();

        // The publication validator captures each published candidate and
        // notifies when a user is disabled; the initial snapshot (both
        // enabled) must not notify.
        let captured = Arc::new(std::sync::Mutex::new(Vec::<UsersConfig>::new()));
        let beta_disabled = Arc::new(tokio::sync::Notify::new());
        let alpha_disabled = Arc::new(tokio::sync::Notify::new());
        let seen_candidates = Arc::clone(&captured);
        let seen_beta = Arc::clone(&beta_disabled);
        let seen_alpha = Arc::clone(&alpha_disabled);
        let validator: auth::PublicationValidator = Arc::new(move |cfg: &UsersConfig| {
            seen_candidates.lock().unwrap().push(cfg.clone());
            let disabled = |name: &str| cfg.find(name).is_some_and(|user| !user.is_enabled);
            if disabled("beta") {
                seen_beta.notify_one();
            }
            if disabled("alpha") {
                seen_alpha.notify_one();
            }
            Ok(())
        });
        let auth = Arc::new(
            AuthState::build_persistent(&UsersConfig::load(&path).unwrap(), path.to_path_buf())
                .unwrap()
                .with_publication_validator(validator)
                .unwrap(),
        );

        // Hold the retired gate so a draining reload would block forever.
        let proof = auth.verify_proof("alpha", "alpha-pw").unwrap();
        let lease = auth.admit(&proof).await.expect("alpha must be admitted");

        let cancellation = CancellationToken::new();
        let task = spawn(auth.clone(), Duration::from_secs(3), cancellation.clone());
        tokio::task::yield_now().await;

        // Edit 1, before tick 1: disable beta.
        UsersConfig {
            users: vec![
                named_account("alpha", true, alpha_hash.clone()),
                named_account("beta", false, beta_hash.clone()),
            ],
        }
        .save(&path)
        .unwrap();
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        assert!(
            auth.client_allowed("beta", IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
            "beta must stay allowed before the first tick"
        );
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::time::timeout(Duration::from_secs(30), beta_disabled.notified())
            .await
            .expect("first tick must publish the beta-disabled edit while the lease is held");
        let first_candidate = {
            let captured = captured.lock().unwrap();
            captured
                .last()
                .cloned()
                .expect("validator must capture the beta-disabled candidate")
        };
        assert!(
            first_candidate
                .find("beta")
                .is_some_and(|user| !user.is_enabled),
            "captured candidate must disable beta"
        );
        assert!(
            first_candidate
                .find("alpha")
                .is_some_and(|user| user.is_enabled),
            "captured candidate must keep alpha enabled"
        );
        let address = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        // Publication follows validation on the blocking thread; the clock
        // here is the real one, tokio's is paused.
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while auth.client_allowed("beta", address) && std::time::Instant::now() < deadline {
            tokio::task::yield_now().await;
        }
        assert!(
            !auth.client_allowed("beta", address),
            "beta must be disabled in the live snapshot after the first tick"
        );

        // Edit 2: also disable alpha on the next tick.
        UsersConfig {
            users: vec![
                named_account("alpha", false, alpha_hash),
                named_account("beta", false, beta_hash),
            ],
        }
        .save(&path)
        .unwrap();
        tokio::time::advance(Duration::from_secs(2)).await;
        tokio::task::yield_now().await;
        assert!(
            auth.client_allowed("alpha", IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))),
            "alpha must stay allowed before the second tick"
        );
        tokio::time::advance(Duration::from_secs(1)).await;
        tokio::time::timeout(Duration::from_secs(30), alpha_disabled.notified())
            .await
            .expect("second tick must publish the alpha-disabled edit while the lease is held");
        let second_candidate = {
            let captured = captured.lock().unwrap();
            captured
                .last()
                .cloned()
                .expect("validator must capture the alpha-disabled candidate")
        };
        assert!(
            second_candidate
                .find("alpha")
                .is_some_and(|user| !user.is_enabled),
            "captured candidate must disable alpha"
        );
        // Publication follows validation on the blocking thread; the clock
        // here is the real one, tokio's is paused.
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        while auth.client_allowed("alpha", address) && std::time::Instant::now() < deadline {
            tokio::task::yield_now().await;
        }
        assert!(
            !auth.client_allowed("alpha", address),
            "alpha must be disabled in the live snapshot after the second tick"
        );

        // The worker no longer drains, so cancellation works even with the
        // lease still held.
        cancellation.cancel();
        task.await.unwrap();
        drop(lease);
    }
}
