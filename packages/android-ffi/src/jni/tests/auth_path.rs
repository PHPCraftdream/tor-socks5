//! Host tests for `auth.users_file` resolution in the Android start path.

use super::diagnostics::resolve_users_path;

#[test]
fn relative_users_file_is_anchored_to_the_config_file() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("tor-socks5.ktav");
    let resolved = resolve_users_path(config.to_str().unwrap(), "users/custom.ktav");
    assert_eq!(resolved, dir.path().join("users").join("custom.ktav"));
    assert!(resolved.is_absolute());
}

#[test]
fn absolute_users_file_is_used_as_is() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("tor-socks5.ktav");
    let absolute = dir.path().join("elsewhere").join("users.ktav");
    let resolved = resolve_users_path(config.to_str().unwrap(), absolute.to_str().unwrap());
    assert_eq!(resolved, absolute);
}

#[test]
fn empty_users_file_uses_the_sibling_registry() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("node.ktav");
    let resolved = resolve_users_path(config.to_str().unwrap(), "");
    assert_eq!(resolved, dir.path().join("node.users.ktav"));
}
