use super::{is_loopback_listener, validate_auth_exposure};
use crate::config::Config;

#[test]
fn auth_exposure_guard_requires_registry_for_non_loopback_listener() {
    let mut cfg = Config {
        listen: vec!["127.0.0.1:1080".into()],
        ..Default::default()
    };
    assert!(validate_auth_exposure(&cfg, true, true).is_ok());
    cfg.listen = vec!["0.0.0.0:1080".into()];
    assert!(validate_auth_exposure(&cfg, true, true).is_err());
    assert!(validate_auth_exposure(&cfg, true, false).is_ok());
    cfg.auth.users_file = "configured.ktav".into();
    cfg.listen = vec!["127.0.0.1:1080".into()];
    assert!(validate_auth_exposure(&cfg, true, true).is_err());
    cfg.auth.enabled = false;
    assert!(validate_auth_exposure(&cfg, true, true).is_ok());
    cfg.auth.users_file.clear();
    cfg.auth.enabled = true;
    cfg.listen = vec!["0.0.0.0:1080".into()];
    cfg.auth.allow_anonymous_non_loopback = true;
    assert!(validate_auth_exposure(&cfg, true, true).is_ok());
    cfg.auth.allow_anonymous_non_loopback = false;
    assert!(validate_auth_exposure(&cfg, false, true).is_ok());
}

#[test]
fn loopback_classification_handles_only_literal_addresses() {
    assert!(is_loopback_listener("127.0.0.1:1080"));
    assert!(is_loopback_listener("[::1]:1080"));
    assert!(is_loopback_listener("[::ffff:127.0.0.1]:1080"));
    assert!(!is_loopback_listener("0.0.0.0:1080"));
    assert!(!is_loopback_listener("[::]:1080"));
    assert!(!is_loopback_listener("localhost:1080"));
    assert!(!is_loopback_listener("example.invalid:1080"));
}

/// Regression: the users-registry refresh worker is registered whenever
/// a persistent auth state exists, and not without one. Timer behavior
/// lives in `auth_controls::registry_refresh`.
#[tokio::test]
async fn registry_refresh_task_follows_auth_state_presence() {
    use crate::server::producers::ProducerTasks;

    let owner = ProducerTasks::for_test(tokio_util::sync::CancellationToken::new());

    // Without a persistent auth state nothing is registered.
    super::launch_registry_refresh(None, &owner, &owner.token());
    assert!(!owner.has_retained_handle().await);

    // With one, the refresh worker is registered under the owner and
    // stops through the shared token.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("users.ktav");
    auth::UsersConfig {
        users: vec![auth::User {
            name: "startup-refresh".into(),
            hash: auth::compute_hash("password").unwrap(),
            is_enabled: true,
            allowed_onion: false,
            allowed_clients: None,
            pre_proxies: None,
            post_proxies: None,
        }],
    }
    .save(&path)
    .unwrap();
    let state = std::sync::Arc::new(
        auth::AuthState::build_persistent(&auth::UsersConfig::load(&path).unwrap(), path.clone())
            .unwrap(),
    );
    super::launch_registry_refresh(Some(&state), &owner, &owner.token());
    assert!(owner.has_retained_handle().await);
    owner.cancel();
    owner.join(std::time::Duration::from_secs(5)).await.unwrap();
}
