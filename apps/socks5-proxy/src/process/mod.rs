//! Process-level initialisation kept out of the server tree: logging,
//! crypto provider, child-process binding, environment and signals.

// Only the management server asks for it, and Android has none.
#[cfg_attr(target_os = "android", allow(dead_code))]
#[path = "apply.rs"]
mod apply;
#[path = "logging.rs"]
mod logging;
#[cfg(not(target_os = "android"))]
#[path = "readiness.rs"]
mod readiness;
#[path = "run.rs"]
mod run;
#[path = "signals.rs"]
mod signals;

#[cfg(not(target_os = "android"))]
pub(crate) use apply::Apply;
#[cfg(all(test, not(target_os = "android")))]
mod live_apply;
pub(crate) use logging::init_tracing;
// The crypto provider and child-process binding now live in the runtime
// crate (`host` module); re-exported here so callers need not know.
#[cfg(windows)]
pub(crate) use run::diagnostic_detail;
pub(crate) use run::run_server_process;
pub(crate) use signals::wait_for_signal;
pub(crate) use tor_socks5::install_crypto_provider;
