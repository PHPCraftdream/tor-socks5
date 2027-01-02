use super::*;

/// Convert configured listener to the production socket address and route
/// failures to the caller's Java exception sink.
pub(super) fn native_start_listen_addr_with_throw<F>(
    listen: &[String],
    mut throw: F,
) -> anyhow::Result<std::net::SocketAddr>
where
    F: FnMut(&str, &str),
{
    let result = listen
        .first()
        .ok_or_else(|| {
            anyhow::anyhow!("listen: no addresses configured (set `listen` in the config)")
        })
        .and_then(|address| address.parse().context("parsing listen address"));
    if let Err(error) = &result {
        throw("java/lang/RuntimeException", &format!("{:#}", error));
    }
    result
}

/// Load the bridge store for a JNI entry point, logging errors without
/// exposing potentially sensitive details.
pub(crate) fn load_bridge_store_logged(
    store_path: std::path::PathBuf,
) -> anyhow::Result<bridge_store::BridgeStore> {
    load_bridge_store_logged_with(store_path, crate::android_log::warn)
}

pub(super) fn load_bridge_store_logged_with<F>(
    store_path: std::path::PathBuf,
    mut log_warning: F,
) -> anyhow::Result<bridge_store::BridgeStore>
where
    F: FnMut(&str),
{
    BridgeStore::load(store_path).inspect_err(|_| {
        log_warning("could not load bridge store");
    })
}

/// Resolve `auth.users_file` against the config file, as the server does.
pub(super) fn resolve_users_path(config_path: &str, users_file: &str) -> std::path::PathBuf {
    auth::UsersConfig::resolve_configured_path(std::path::Path::new(config_path), users_file)
}
