use super::*;
use crate::compute_hash::compute_hash;
use crate::registry::User;
use std::sync::Arc;
use std::time::Duration;

impl AuthState {
    /// Test-only: number of full users-file parses done by refreshes.
    pub(crate) fn test_parse_count(&self) -> usize {
        self.parse_count.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Test-only: raw bytes currently recorded in the processed-file memo.
    pub(crate) fn test_processed_bytes(&self) -> Option<Vec<u8>> {
        self.processed_file
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(|processed| processed.bytes.clone())
    }
}

fn mk_user(name: &str, password: &str, enabled: bool) -> User {
    User {
        name: name.into(),
        hash: compute_hash(password).unwrap(),
        is_enabled: enabled,
        allowed_onion: false,
        allowed_clients: None,
        pre_proxies: None,
        post_proxies: None,
    }
}

fn tmp_path(tag: &str) -> PathBuf {
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "tor-socks5-auth-refresh-test-{}-{}-{}",
        tag,
        std::process::id(),
        seq
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir.join("users.ktav")
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Runtime::new().unwrap()
}

fn gate_of(auth: &AuthState) -> Arc<AsyncRwLock<()>> {
    Arc::clone(&auth.users.read().unwrap().gate)
}

/// Returns once a reload waits in `drain` on `gate`; panics if the reload
/// ends without waiting. A queued writer takes the free permits, so that new
/// reads fail.
async fn wait_until_draining(gate: &AsyncRwLock<()>, reload: &tokio::task::JoinHandle<Result<()>>) {
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while gate.try_read().is_ok() {
        assert!(
            !reload.is_finished(),
            "explicit reload must wait for the held lease"
        );
        assert!(
            std::time::Instant::now() < deadline,
            "reload never reached the drain"
        );
        tokio::task::yield_now().await;
    }
}

fn nowait_refresh(auth: &Arc<AuthState>) {
    let worker = auth.clone();
    runtime().block_on(async {
        tokio::time::timeout(
            Duration::from_secs(30),
            tokio::task::spawn_blocking(move || worker.reload_with_validation_nowait()),
        )
        .await
        .expect("nowait refresh must not wait for held leases")
        .unwrap()
        .unwrap();
    });
}

// Regression for two periodic-publication findings:
//  1. A periodic (nowait) refresh must not drain: pre-F2 code that drained
//     blocked forever while a lease was held.
//  2. A periodic (nowait) refresh must keep the gate: pre-F2 code that
//     used publish_and_retire replaced it, so a later explicit reload's
//     drain had nothing to wait for and completed while the lease was
//     still held.
#[test]
fn nowait_refresh_keeps_gate_for_later_explicit_reload() {
    let path = tmp_path("nowait");
    let cfg = UsersConfig {
        users: vec![mk_user("alpha", "pw", true), mk_user("beta", "pw", true)],
    };
    cfg.save(&path).unwrap();
    let auth = Arc::new(AuthState::build_persistent(&cfg, path.clone()).unwrap());
    let rt = runtime();
    let proof = auth.verify_proof("alpha", "pw").unwrap();
    let lease = rt.block_on(auth.admit(&proof)).expect("admitted");
    let admitted_gate = gate_of(&auth);
    let peer: std::net::IpAddr = "192.0.2.1".parse().unwrap();
    assert!(auth.client_allowed("beta", peer));

    // Disable beta while alpha's lease is held; nowait must complete
    // without draining and publish the edit.
    let mut edited = UsersConfig::load(&path).unwrap();
    edited.find_mut("beta").unwrap().is_enabled = false;
    edited.save(&path).unwrap();
    nowait_refresh(&auth);
    assert!(!auth.client_allowed("beta", peer));

    // Disable alpha and start an explicit reload. The periodic publication
    // kept alpha's gate, so the explicit reload must block in drain until
    // the lease is dropped.
    let mut edited = UsersConfig::load(&path).unwrap();
    edited.find_mut("alpha").unwrap().is_enabled = false;
    edited.save(&path).unwrap();
    let worker = auth.clone();
    rt.block_on(async {
        let handle = tokio::task::spawn_blocking(move || worker.reload_with_validation());
        wait_until_draining(&admitted_gate, &handle).await;
        assert!(
            !auth.client_allowed("alpha", peer),
            "published before drain"
        );
        assert!(!handle.is_finished());
        drop(lease);
        let result = tokio::time::timeout(Duration::from_secs(30), handle)
            .await
            .expect("explicit reload completes after the lease is dropped")
            .unwrap();
        assert!(result.is_ok());
    });
    assert!(!auth.client_allowed("alpha", peer));

    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

// The explicit reload keeps the drain guarantee.
#[test]
fn explicit_reload_still_waits_for_held_lease() {
    let path = tmp_path("drain");
    let cfg = UsersConfig {
        users: vec![mk_user("a", "pw", true), mk_user("b", "pw", true)],
    };
    cfg.save(&path).unwrap();
    let auth = Arc::new(AuthState::build_persistent(&cfg, path.clone()).unwrap());
    let mut edited = UsersConfig::load(&path).unwrap();
    edited.find_mut("b").unwrap().is_enabled = false;
    edited.save(&path).unwrap();

    runtime().block_on(async {
        let proof = auth.verify_proof("a", "pw").unwrap();
        let lease = auth.admit(&proof).await.expect("admitted");
        let gate = gate_of(&auth);
        let worker = auth.clone();
        let handle = tokio::task::spawn_blocking(move || worker.reload_with_validation());
        wait_until_draining(&gate, &handle).await;
        let peer = "192.0.2.1".parse().unwrap();
        assert!(!auth.client_allowed("b", peer), "published before drain");
        assert!(!handle.is_finished());
        drop(lease);
        let result = tokio::time::timeout(Duration::from_secs(30), handle)
            .await
            .expect("explicit reload completes after the lease is dropped")
            .unwrap();
        assert!(result.is_ok());
    });

    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

// C5/A1 regression: unchanged bytes must be parsed only once.
#[test]
fn unchanged_ticks_parse_only_once() {
    let path = tmp_path("parse-once");
    let cfg = UsersConfig {
        users: vec![mk_user("a", "pw", true)],
    };
    cfg.save(&path).unwrap();
    let auth = AuthState::build_persistent(&cfg, path.clone()).unwrap();
    for _ in 0..100 {
        auth.reload_with_validation_nowait().unwrap();
    }
    assert_eq!(auth.test_parse_count(), 1);
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

// A same-length edit changes the raw bytes and must be parsed.
#[test]
fn same_length_edit_is_noticed() {
    let path = tmp_path("same-len");
    let cfg = UsersConfig {
        users: vec![mk_user("alice", "pw", true)],
    };
    cfg.save(&path).unwrap();
    let auth = AuthState::build_persistent(&cfg, path.clone()).unwrap();
    auth.reload_with_validation_nowait().unwrap();
    assert_eq!(auth.test_parse_count(), 1);

    let raw = std::fs::read_to_string(&path).unwrap();
    let edited = raw.replace("name: alice", "name: alicb");
    assert_eq!(edited.len(), raw.len(), "edit must keep byte length");
    assert_ne!(edited, raw);
    std::fs::write(&path, edited).unwrap();

    auth.reload_with_validation_nowait().unwrap();
    assert_eq!(auth.test_parse_count(), 2);
    assert!(auth.verify_proof("alice", "pw").is_none());
    assert!(auth.verify_proof("alicb", "pw").is_some());
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

// A failed refresh must not poison the memo: restoring the previous
// valid bytes must parse and succeed again.
#[test]
fn failed_refresh_is_never_memoized() {
    let path = tmp_path("fail-memo");
    let cfg = UsersConfig {
        users: vec![mk_user("a", "pw", true)],
    };
    cfg.save(&path).unwrap();
    let auth = AuthState::build_persistent(&cfg, path.clone()).unwrap();
    auth.reload_with_validation_nowait().unwrap();
    assert_eq!(auth.test_parse_count(), 1);
    let good = std::fs::read(&path).unwrap();

    std::fs::write(&path, "not a ktav file {{{").unwrap();
    assert!(auth.reload_with_validation_nowait().is_err());
    let after_failure = auth.test_parse_count();

    std::fs::write(&path, &good).unwrap();
    auth.reload_with_validation_nowait().unwrap();
    assert!(
        auth.test_parse_count() > after_failure,
        "restored bytes must be parsed again"
    );
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

// The memo records exactly the bytes that were parsed: the bytes on disk
// at reload time. Re-writing identical bytes skips parsing; different
// bytes force one parse and replace the memo.
#[test]
fn memo_stores_exactly_the_parsed_bytes() {
    let path = tmp_path("memo-bytes");
    let cfg = UsersConfig {
        users: vec![mk_user("alice", "pw", true)],
    };
    cfg.save(&path).unwrap();
    let on_disk = std::fs::read(&path).unwrap();
    let auth = AuthState::build_persistent(&cfg, path.clone()).unwrap();
    auth.reload_with_validation_nowait().unwrap();
    assert_eq!(auth.test_parse_count(), 1);
    assert_eq!(
        auth.test_processed_bytes().as_deref(),
        Some(on_disk.as_slice()),
        "memo must hold exactly the bytes that were parsed"
    );

    // Same bytes on disk: no re-parse.
    std::fs::write(&path, &on_disk).unwrap();
    auth.reload_with_validation_nowait().unwrap();
    assert_eq!(auth.test_parse_count(), 1);

    // Different bytes: one re-parse and the memo follows the file.
    let edited = String::from_utf8(on_disk.clone())
        .unwrap()
        .replace("name: alice", "name: alicb");
    std::fs::write(&path, &edited).unwrap();
    auth.reload_with_validation_nowait().unwrap();
    assert_eq!(auth.test_parse_count(), 2);
    assert_eq!(
        auth.test_processed_bytes().as_deref(),
        Some(edited.as_bytes())
    );
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

// replace_snapshot (TOFU/init-like publication) clears the memo.
#[test]
fn replace_snapshot_resets_memo() {
    let path = tmp_path("memo-reset");
    let cfg_v1 = UsersConfig {
        users: vec![mk_user("a", "pw1", true)],
    };
    let cfg_v2 = UsersConfig {
        users: vec![mk_user("b", "pw2", true)],
    };
    cfg_v1.save(&path).unwrap();
    let v1_bytes = std::fs::read(&path).unwrap();
    let auth = AuthState::build_persistent(&cfg_v1, path.clone()).unwrap();
    auth.reload_with_validation_nowait().unwrap();
    assert_eq!(auth.test_parse_count(), 1);

    auth.replace_snapshot(&cfg_v2);
    cfg_v2.save(&path).unwrap();
    std::fs::write(&path, &v1_bytes).unwrap();

    auth.reload_with_validation_nowait().unwrap();
    assert_eq!(auth.test_parse_count(), 2, "memo reset forces a full parse");
    assert!(auth.verify_proof("a", "pw1").is_some());
    assert!(auth.verify_proof("b", "pw2").is_none());
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

// The memo holds the bytes that were parsed, not what the file holds after
// publication: an edit that lands during a reload is applied by the next one.
#[test]
fn edit_landing_during_a_reload_is_applied_next_tick() {
    let path = tmp_path("mid-reload");
    let first = UsersConfig {
        users: vec![mk_user("a", "pw", true), mk_user("b", "pw", true)],
    };
    let mut second = first.clone();
    second.users[0].is_enabled = false;
    let mut third = second.clone();
    third.users[1].is_enabled = false;
    third.save(&path).unwrap();
    let third_bytes = std::fs::read(&path).unwrap();
    first.save(&path).unwrap();

    let pending = Arc::new(std::sync::Mutex::new(None::<Vec<u8>>));
    let landing = Arc::clone(&pending);
    let target = path.clone();
    let validator: PublicationValidator = Arc::new(move |_| {
        if let Some(bytes) = landing.lock().unwrap().take() {
            std::fs::write(&target, bytes)?;
        }
        Ok(())
    });
    let auth = AuthState::build_persistent(&first, path.clone())
        .unwrap()
        .with_publication_validator(validator)
        .unwrap();
    let peer: std::net::IpAddr = "192.0.2.1".parse().unwrap();

    second.save(&path).unwrap();
    *pending.lock().unwrap() = Some(third_bytes);
    auth.reload_with_validation_nowait().unwrap();
    assert!(!auth.client_allowed("a", peer));
    assert!(auth.client_allowed("b", peer), "only what was read applies");

    auth.reload_with_validation_nowait().unwrap();
    assert!(
        !auth.client_allowed("b", peer),
        "an edit made during a reload must not be memoized away"
    );
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}
