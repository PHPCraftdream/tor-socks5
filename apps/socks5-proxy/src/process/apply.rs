//! Applies the saved configuration in the running process.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::Notify;
use tor_socks5_server::ServerError;

/// Asks for the saved configuration and tells how that went.
#[derive(Clone, Default)]
pub(crate) struct Apply(Arc<Inner>);

#[derive(Default)]
struct Inner {
    request: Notify,
    running: AtomicBool,
    attempt: Mutex<u64>,
    outcome: Mutex<Option<&'static str>>,
}

const APPLYING: &str = "applying";
const APPLIED: &str = "applied";
const ROLLED_BACK: &str = "rolled_back";

impl Apply {
    pub(crate) fn request(&self) {
        self.set(APPLYING);
        self.0.request.notify_one();
    }

    /// Starts a distinct readiness attempt and returns its fence token.
    pub(crate) fn begin_attempt(&self) -> u64 {
        let mut attempt = self.0.attempt.lock().unwrap_or_else(|p| p.into_inner());
        self.0.running.store(false, Ordering::SeqCst);
        *attempt = attempt.checked_add(1).expect("attempt counter exhausted");
        *attempt
    }

    pub(crate) fn is_current_attempt(&self, attempt: u64) -> bool {
        *self.0.attempt.lock().unwrap_or_else(|p| p.into_inner()) == attempt
    }

    pub(crate) fn mark_attempt_running(&self, attempt: u64) -> bool {
        let current = self.0.attempt.lock().unwrap_or_else(|p| p.into_inner());
        if *current != attempt {
            return false;
        }
        self.0.running.store(true, Ordering::SeqCst);
        drop(current);
        if self.outcome() == Some(APPLYING) {
            self.set(APPLIED);
        }
        true
    }

    /// The server accepts connections with its current configuration.
    #[cfg(test)]
    pub(crate) fn mark_running(&self) {
        let attempt = *self.0.attempt.lock().unwrap_or_else(|p| p.into_inner());
        let _ = self.mark_attempt_running(attempt);
    }

    /// `applying`, `applied` or `rolled_back`; `None` before the first request.
    pub(crate) fn outcome(&self) -> Option<&'static str> {
        *self.0.outcome.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn set(&self, outcome: &'static str) {
        *self.0.outcome.lock().unwrap_or_else(|p| p.into_inner()) = Some(outcome);
    }
}

/// Runs `serve` until `shutdown`, or until it ends by itself.
pub(super) async fn serve_applying<C>(
    mut config: C,
    apply: &Apply,
    shutdown: impl Future<Output = ()>,
    mut load: impl FnMut() -> anyhow::Result<C>,
    mut serve: impl AsyncFnMut(&C, Pin<&mut dyn Future<Output = ()>>) -> Result<(), ServerError>,
) -> Result<(), ServerError> {
    tokio::pin!(shutdown);
    let mut fallback: Option<C> = None;
    loop {
        apply.0.running.store(false, Ordering::SeqCst);
        let mut stopped = false;
        let mut requested = false;
        let result = {
            let stop = std::pin::pin!(async {
                tokio::select! {
                    biased;
                    () = shutdown.as_mut() => stopped = true,
                    () = apply.0.request.notified() => requested = true,
                }
            });
            serve(&config, stop).await
        };
        if stopped {
            return result;
        }
        let worked = apply.0.running.load(Ordering::SeqCst);
        if requested {
            apply.0.running.store(false, Ordering::SeqCst);
            match load() {
                Ok(next) => {
                    tracing::info!("applying the saved configuration");
                    let current = std::mem::replace(&mut config, next);
                    if worked || fallback.is_none() {
                        fallback = Some(current);
                    }
                }
                Err(_) => {
                    tracing::error!("the saved configuration cannot be read; keeping the last one");
                    apply.set(ROLLED_BACK);
                }
            }
            continue;
        }
        match (result, fallback.take()) {
            (Err(error), Some(last)) if !worked => {
                tracing::error!(
                    error = super::run::server_detail(&error),
                    "the new configuration does not start; going back to the last one"
                );
                config = last;
                apply.set(ROLLED_BACK);
            }
            (result, _) => return result,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::pending;

    fn broken() -> ServerError {
        ServerError::Config(anyhow::anyhow!("broken"))
    }

    #[test]
    fn stale_attempt_cannot_mark_a_later_attempt_running() {
        let apply = Apply::default();
        let old = apply.begin_attempt();
        let current = apply.begin_attempt();
        assert!(!apply.mark_attempt_running(old));
        assert!(apply.mark_attempt_running(current));
    }

    #[test]
    fn a_new_attempt_rejects_old_readiness_token() {
        let apply = Apply::default();
        let first = apply.begin_attempt();
        assert!(apply.mark_attempt_running(first));
        let second = apply.begin_attempt();
        assert!(!apply.mark_attempt_running(first));
        assert!(apply.mark_attempt_running(second));
    }

    /// Serves the names in turn and stops at `last`; "bad" never comes up.
    async fn serve(
        first: &'static str,
        saved: &[Option<&'static str>],
    ) -> (Vec<&'static str>, Apply) {
        let apply = Apply::default();
        let (done, stop) = tokio::sync::oneshot::channel::<()>();
        let mut done = Some(done);
        let mut saved = saved.iter().copied();
        let left = std::cell::Cell::new(saved.len());
        let mut seen = Vec::new();
        let result = serve_applying(
            first,
            &apply,
            async {
                let _ = stop.await;
            },
            || {
                left.set(left.get() - 1);
                saved
                    .next()
                    .flatten()
                    .ok_or_else(|| anyhow::anyhow!("unreadable"))
            },
            async |config: &&'static str, stop: Pin<&mut dyn Future<Output = ()>>| {
                seen.push(*config);
                if *config == "bad" {
                    return Err(broken());
                }
                apply.mark_running();
                if left.get() > 0 {
                    apply.request();
                } else if let Some(done) = done.take() {
                    let _ = done.send(());
                }
                stop.await;
                Ok(())
            },
        )
        .await;
        assert!(result.is_ok());
        (seen, apply)
    }

    #[tokio::test]
    async fn a_request_serves_the_saved_configuration() {
        let (seen, apply) = serve("one", &[Some("two"), Some("three")]).await;
        assert_eq!(seen, ["one", "two", "three"]);
        assert_eq!(apply.outcome(), Some(APPLIED));
    }

    #[tokio::test]
    async fn a_configuration_that_does_not_start_is_rolled_back() {
        let (seen, apply) = serve("one", &[Some("bad")]).await;
        assert_eq!(seen, ["one", "bad", "one"]);
        assert_eq!(apply.outcome(), Some(ROLLED_BACK));
    }

    #[tokio::test]
    async fn an_unreadable_configuration_keeps_the_last_one() {
        let (seen, apply) = serve("one", &[None]).await;
        assert_eq!(seen, ["one", "one"]);
        assert_eq!(apply.outcome(), Some(ROLLED_BACK));
    }

    #[tokio::test]
    async fn without_a_request_a_failure_ends_the_server() {
        let apply = Apply::default();
        let mut runs = 0;
        let result = serve_applying(
            "bad",
            &apply,
            pending(),
            || Ok("other"),
            async |_: &&'static str, _: Pin<&mut dyn Future<Output = ()>>| {
                runs += 1;
                Err(broken())
            },
        )
        .await;
        assert!(result.is_err());
        assert_eq!((runs, apply.outcome()), (1, None));
    }

    #[tokio::test]
    async fn a_failure_after_the_new_configuration_worked_is_not_rolled_back() {
        let apply = Apply::default();
        let mut seen = Vec::new();
        let result = serve_applying(
            "one",
            &apply,
            pending(),
            || Ok("two"),
            async |config: &&'static str, stop: Pin<&mut dyn Future<Output = ()>>| {
                seen.push(*config);
                apply.mark_running();
                if *config == "two" {
                    return Err(broken());
                }
                apply.request();
                stop.await;
                Ok(())
            },
        )
        .await;
        assert!(result.is_err());
        assert_eq!(seen, ["one", "two"]);
    }
}
