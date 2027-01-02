use super::*;

const LOAD_FAILED_MESSAGE: &str = "could not load bridge store";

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

/// Load the bridge store for a JNI read entry point, logging errors without
/// exposing potentially sensitive details. Uses the read-side parse cache.
pub(crate) fn load_bridge_store_logged(
    store_path: std::path::PathBuf,
) -> anyhow::Result<std::sync::Arc<bridge_store::BridgeStore>> {
    load_bridge_store_logged_with(store_path, crate::android_log::warn)
}

pub(super) fn load_bridge_store_logged_with<F>(
    store_path: std::path::PathBuf,
    mut log_warning: F,
) -> anyhow::Result<std::sync::Arc<bridge_store::BridgeStore>>
where
    F: FnMut(&str),
{
    BridgeStore::load_cached(store_path).inspect_err(|_| {
        log_warning(LOAD_FAILED_MESSAGE);
    })
}

/// Load the bridge store for a JNI writer that mutates and saves it. Writers
/// must bypass the read cache in [`load_bridge_store_logged`].
pub(super) fn load_bridge_store_for_write_logged(
    store_path: std::path::PathBuf,
) -> anyhow::Result<BridgeStore> {
    BridgeStore::load(store_path).inspect_err(|_| {
        crate::android_log::warn(LOAD_FAILED_MESSAGE);
    })
}

/// Resolve `auth.users_file` against the config file, as the server does.
pub(super) fn resolve_users_path(config_path: &str, users_file: &str) -> std::path::PathBuf {
    auth::UsersConfig::resolve_configured_path(std::path::Path::new(config_path), users_file)
}
