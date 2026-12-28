//! Arti ends the process when the network requires a protocol it lacks.
use std::sync::{Arc, Mutex, PoisonError};

type Handler = Arc<dyn Fn() + Send + Sync>;

static HANDLER: Mutex<Option<Handler>> = Mutex::new(None);

/// Runs `handler` about five seconds before arti ends the process because the
/// Tor network requires a protocol this build lacks. The exit itself cannot be
/// prevented; the host can only tell its user. A later call replaces the handler.
pub fn set_fatal_shutdown_handler(handler: impl Fn() + Send + Sync + 'static) {
    *HANDLER.lock().unwrap_or_else(PoisonError::into_inner) = Some(Arc::new(handler));
}

fn notify() {
    // Called without the lock: the handler may set another one.
    let handler = HANDLER
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    if let Some(handler) = handler {
        handler();
    }
}

// tor-socks5 local patch: structured marker emitted immediately before arti's
// fatal protocol-mismatch shutdown. This process has no external supervisor to
// notice the exit, so without this the event is silent until a human wonders
// why the proxy stopped responding. `target = "arti_wrapper"` is already in
// the app's tracing directive set (see `config.rs`), so this is captured by
// the normal logging pipeline.
pub(crate) fn fatal_protocol_error_hook(error: &arti_client::Error) {
    use arti_client::HasKind as _;
    tracing::error!(
        target: "arti_wrapper",
        error_kind = %error.kind(),
        error = %error,
        "arti is performing an intentional fatal shutdown: this build is missing a Tor \
         subprotocol the live network consensus marks as required for clients (proposal 266). \
         The process will exit shortly. Upgrade arti and restart the proxy to recover.",
    );
    notify();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn the_last_handler_is_told_before_the_exit() {
        let calls = Arc::new(AtomicUsize::new(0));
        set_fatal_shutdown_handler(|| panic!("replaced handler was called"));
        let seen = Arc::clone(&calls);
        set_fatal_shutdown_handler(move || {
            seen.fetch_add(1, Ordering::SeqCst);
        });
        notify();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        *HANDLER.lock().unwrap() = None;
    }
}
