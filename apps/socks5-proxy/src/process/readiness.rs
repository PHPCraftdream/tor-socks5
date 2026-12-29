//! Lifecycle readiness publication and its per-attempt watcher.

use std::time::Duration;

use super::Apply;
use tor_socks5_server::ServerStatus;

/// Aborts the per-attempt readiness watcher and withdraws its owner-session
/// attempt on drop, so neither the task nor its published readiness outlives
/// the attempt.
pub(super) struct ReadinessWatcherGuard {
    watcher: Option<tokio::task::JoinHandle<()>>,
    session: Option<std::sync::Arc<crate::lifecycle::OwnerSession>>,
    attempt: Option<u64>,
}

impl Drop for ReadinessWatcherGuard {
    fn drop(&mut self) {
        if let Some(handle) = self.watcher.take() {
            handle.abort();
        }
        withdraw_readiness(self.session.as_ref(), self.attempt);
    }
}

pub(super) fn attach(
    apply: &Apply,
    session: Option<std::sync::Arc<crate::lifecycle::OwnerSession>>,
    rx: tokio::sync::watch::Receiver<ServerStatus>,
) -> anyhow::Result<ReadinessWatcherGuard> {
    let apply_attempt = apply.begin_attempt();
    let attempt = session
        .as_ref()
        .map(|session| session.begin_attempt())
        .transpose()?;
    let watcher = tokio::spawn(watch_readiness(
        rx,
        apply.clone(),
        apply_attempt,
        session.clone(),
        attempt,
    ));
    Ok(ReadinessWatcherGuard {
        watcher: Some(watcher),
        session,
        attempt,
    })
}

pub(super) fn withdraw_readiness(
    session: Option<&std::sync::Arc<crate::lifecycle::OwnerSession>>,
    attempt: Option<u64>,
) {
    if let Some((session, attempt)) = session.zip(attempt) {
        if let Err(err) = session.withdraw_attempt(attempt) {
            tracing::debug!(error = %err, "could not withdraw attempt readiness");
        }
    }
}

async fn retry_readiness_publication(
    status_rx: &mut tokio::sync::watch::Receiver<ServerStatus>,
    apply: &Apply,
    attempt: u64,
    mut publish: impl FnMut(&str) -> bool,
    address: String,
    mut on_gap: impl FnMut() -> bool,
) -> bool {
    let mut address = Some(address);
    let mut publication_failure_logged = false;
    loop {
        if !apply.is_current_attempt(attempt) {
            return false;
        }
        // The watch is a snapshot: always refresh before publishing so an
        // intervening Starting/Stopping state cannot reuse an old address.
        match status_rx.borrow_and_update().clone() {
            ServerStatus::Running { listen_addrs } => {
                let Some(next) = listen_addrs.first() else {
                    if !on_gap() {
                        tracing::warn!("could not clear readiness without a running address");
                    }
                    return false;
                };
                address = Some(next.to_string());
            }
            ServerStatus::Starting => {
                if address.take().is_some() && !on_gap() {
                    tracing::warn!("could not clear readiness during startup");
                    return false;
                }
            }
            ServerStatus::Stopping { .. } | ServerStatus::Stopped { .. } => {
                if !on_gap() {
                    tracing::warn!("could not clear readiness during shutdown");
                }
                return false;
            }
            _ => {
                if !on_gap() {
                    tracing::warn!("could not clear readiness after unexpected server status");
                }
                return false;
            }
        }
        if let Some(current_address) = address.as_deref() {
            if publish(current_address) {
                return true;
            }
            if !publication_failure_logged {
                tracing::warn!("could not publish attempt readiness; retrying");
                publication_failure_logged = true;
            }
        }
        tokio::select! {
            changed = status_rx.changed() => {
                if changed.is_err() {
                    if !on_gap() {
                        tracing::warn!("could not clear readiness after status watcher closed");
                    }
                    return false;
                }
            }
            () = tokio::time::sleep(Duration::from_millis(100)) => {}
        }
    }
}

pub(super) async fn watch_readiness(
    mut status_rx: tokio::sync::watch::Receiver<ServerStatus>,
    apply: Apply,
    apply_attempt: u64,
    session: Option<std::sync::Arc<crate::lifecycle::OwnerSession>>,
    generation: Option<u64>,
) {
    loop {
        let state = status_rx.borrow_and_update().clone();
        let listen_addrs = match state {
            ServerStatus::Running { listen_addrs } => listen_addrs,
            ServerStatus::Starting => {
                clear_watched_readiness(session.as_ref(), generation, "during startup");
                if status_rx.changed().await.is_err() {
                    clear_watched_readiness(session.as_ref(), generation, "after watcher shutdown");
                    return;
                }
                continue;
            }
            ServerStatus::Stopping { .. } | ServerStatus::Stopped { .. } => {
                clear_watched_readiness(session.as_ref(), generation, "during shutdown");
                return;
            }
            _ => {
                if status_rx.changed().await.is_err() {
                    clear_watched_readiness(session.as_ref(), generation, "after watcher shutdown");
                    return;
                }
                continue;
            }
        };
        let Some(address) = listen_addrs.first() else {
            clear_watched_readiness(session.as_ref(), generation, "without a running address");
            return;
        };
        let _ = apply.mark_attempt_running(apply_attempt);
        let Some((session, generation)) = session.as_ref().zip(generation) else {
            return;
        };
        let published = retry_readiness_publication(
            &mut status_rx,
            &apply,
            apply_attempt,
            |address| match session.publish_running_attempt(generation, address) {
                Ok(()) => true,
                Err(error) => {
                    tracing::debug!(error = %error, "readiness publication failed");
                    false
                }
            },
            address.to_string(),
            || clear_watched_readiness(Some(session), Some(generation), "after status gap"),
        )
        .await;
        if !published {
            return;
        }
        // Do not finish on successful publication: stay subscribed until a
        // later status transition, including Stopping, is observed.
        if status_rx.changed().await.is_err() {
            clear_watched_readiness(Some(session), Some(generation), "after watcher shutdown");
            return;
        }
    }
}

fn clear_watched_readiness(
    session: Option<&std::sync::Arc<crate::lifecycle::OwnerSession>>,
    generation: Option<u64>,
    context: &str,
) -> bool {
    let Some((session, generation)) = session.zip(generation) else {
        return true;
    };
    match session.clear_readiness_attempt(generation) {
        Ok(cleared) => cleared,
        Err(error) => {
            tracing::debug!(error = %error, context, "readiness withdrawal failed");
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn readiness_publication_retries_after_status_gap_with_latest_address() {
        enum Event {
            Published(String),
            Gap,
        }

        let apply = Apply::default();
        let attempt = apply.begin_attempt();
        let (status_tx, mut status_rx) = tokio::sync::watch::channel(ServerStatus::Running {
            listen_addrs: vec!["127.0.0.1:1001".parse().unwrap()],
        });
        let (event_tx, mut event_rx) = tokio::sync::mpsc::unbounded_channel();
        let task = tokio::spawn(async move {
            retry_readiness_publication(
                &mut status_rx,
                &apply,
                attempt,
                |address| {
                    let _ = event_tx.send(Event::Published(address.to_owned()));
                    address == "127.0.0.1:1002"
                },
                "127.0.0.1:1001".to_owned(),
                || {
                    let _ = event_tx.send(Event::Gap);
                    true
                },
            )
            .await
        });

        assert!(
            matches!(event_rx.recv().await, Some(Event::Published(address)) if address == "127.0.0.1:1001")
        );
        status_tx.send(ServerStatus::Starting).unwrap();
        loop {
            match event_rx.recv().await {
                Some(Event::Published(address)) => assert_eq!(address, "127.0.0.1:1001"),
                Some(Event::Gap) => break,
                None => panic!("readiness helper exited before observing startup gap"),
            }
        }
        status_tx
            .send(ServerStatus::Running {
                listen_addrs: vec!["127.0.0.1:1002".parse().unwrap()],
            })
            .unwrap();
        assert!(
            matches!(event_rx.recv().await, Some(Event::Published(address)) if address == "127.0.0.1:1002")
        );
        assert!(task.await.unwrap());
    }
}
