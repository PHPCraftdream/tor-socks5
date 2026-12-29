//! Live fatal-shutdown handling for the running engine.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use arti_wrapper::BootstrapEvent;

const FATAL_SHUTDOWN_MESSAGE: &str =
    "the Tor network no longer supports this version; update the app";

pub(super) fn is_fatal_status(status: &super::EngineStatus) -> bool {
    matches!(status, super::EngineStatus::Error(message) if message == FATAL_SHUTDOWN_MESSAGE)
}

/// Commit and dispatch the live Tor fatal notification. The status transition
/// and generation check are atomic under `status`; dispatch is non-joining so
/// a fatal callback never parks the engine thread.
pub(super) fn handle_fatal_shutdown(
    status: &Mutex<super::EngineStatus>,
    slot: &Mutex<crate::EngineSlot>,
    failed: &AtomicBool,
    generation: u64,
    current_generation: impl Fn() -> u64,
    sink: impl FnOnce(BootstrapEvent),
) -> bool {
    let message = FATAL_SHUTDOWN_MESSAGE.to_owned();
    let should_notify = {
        let mut current = status
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if current_generation() != generation {
            return false;
        }
        // Always retain the fatal status, even if another Failed event has
        // already claimed the shared callback latch.
        *current = super::EngineStatus::Error(message.clone());
        !failed.swap(true, Ordering::SeqCst)
    };
    if !should_notify {
        return false;
    }

    crate::callback::dispatch_detached_event_with_policy(
        slot,
        BootstrapEvent::Failed(message),
        generation,
        false, // A live fatal notification must not join or park the engine.
        current_generation,
        sink,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::callback::{dispatch_detached_ready_event_for_test, running_handle};
    use crate::jni_engine::{begin_engine_stop, StopHandoff};
    use crate::EngineSlot;
    use std::sync::{mpsc, Arc};
    use std::time::Duration;

    struct StopAndJoin<'a>(&'a Mutex<EngineSlot>);

    impl Drop for StopAndJoin<'_> {
        fn drop(&mut self) {
            let handle = {
                let mut slot = self
                    .0
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                match begin_engine_stop(&mut slot) {
                    StopHandoff::Checkout(handle) => Some(handle),
                    StopHandoff::Idle | StopHandoff::InProgress => None,
                }
            };
            if let Some(handle) = handle {
                let _ = handle.stop_tx.send(true);
                let _ = handle.thread.join();
            }
        }
    }

    fn stop_sender(slot: &Mutex<EngineSlot>) -> tokio::sync::watch::Sender<bool> {
        match &*slot.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) {
            EngineSlot::Running(handle) => handle.stop_tx.clone(),
            _ => panic!("test engine must remain Running"),
        }
    }

    #[test]
    fn fatal_arrives_while_real_ready_dispatch_sink_is_held_open() {
        let _serial = crate::callback::lock_callback_test_serial();
        let slot = Arc::new(Mutex::new(running_handle(true)));
        let stop_tx = stop_sender(&slot);
        let _cleanup = StopAndJoin(&slot);
        let status = Arc::new(Mutex::new(super::super::EngineStatus::On(
            "127.0.0.1:9050".parse().unwrap(),
        )));
        let failed = Arc::new(AtomicBool::new(false));
        let generation = 41;
        let stale = handle_fatal_shutdown(
            &status,
            &slot,
            &failed,
            generation + 1,
            || generation,
            |_| panic!("stale fatal notification must be suppressed"),
        );
        assert!(!stale);
        assert!(!failed.load(Ordering::SeqCst));
        assert_eq!(
            *status.lock().unwrap_or_else(|p| p.into_inner()),
            super::super::EngineStatus::On("127.0.0.1:9050".parse().unwrap())
        );

        let (ready_entered_tx, ready_entered_rx) = mpsc::channel();
        let (release_ready_tx, release_ready_rx) = mpsc::channel();
        let (failed_tx, failed_rx) = mpsc::channel();

        let ready = std::thread::spawn({
            let status = Arc::clone(&status);
            let slot = Arc::clone(&slot);
            move || {
                dispatch_detached_ready_event_for_test(
                    &status,
                    &slot,
                    BootstrapEvent::Ready,
                    generation,
                    || generation,
                    move |event| {
                        assert!(matches!(event, BootstrapEvent::Ready));
                        ready_entered_tx.send(()).unwrap();
                        release_ready_rx
                            .recv_timeout(Duration::from_secs(3))
                            .expect("Ready test sink released before deadline");
                    },
                )
            }
        });
        ready_entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("real Ready dispatcher entered its held-open sink");

        let fatal_status = Arc::clone(&status);
        let fatal_slot = Arc::clone(&slot);
        let fatal_failed = Arc::clone(&failed);
        let fatal = std::thread::spawn(move || {
            handle_fatal_shutdown(
                &fatal_status,
                &fatal_slot,
                &fatal_failed,
                generation,
                || generation,
                move |event| {
                    assert!(matches!(event, BootstrapEvent::Failed(ref message)
                        if message == FATAL_SHUTDOWN_MESSAGE));
                    failed_tx.send(()).unwrap();
                },
            )
        });

        match failed_rx.recv_timeout(Duration::from_secs(2)) {
            Ok(()) => {}
            Err(timeout) => {
                // If fatal dispatch regresses to waiting on the open Ready sink,
                // stop the fixture engine and release Ready before cleanup joins.
                let _ = stop_tx.send(true);
                let _ = release_ready_tx.send(());
                let _ = ready.join();
                let _ = fatal.join();
                panic!("Failed must dispatch before the held Ready sink is released: {timeout}");
            }
        }
        assert_eq!(
            *status.lock().unwrap_or_else(|p| p.into_inner()),
            super::super::EngineStatus::Error(FATAL_SHUTDOWN_MESSAGE.into())
        );
        assert!(failed.load(Ordering::SeqCst));

        release_ready_tx.send(()).expect("release Ready sink");
        assert!(ready.join().expect("Ready dispatcher joins"));
        assert!(fatal.join().expect("fatal handler joins"));

        assert!(!handle_fatal_shutdown(
            &status,
            &slot,
            &failed,
            generation,
            || generation,
            |_| panic!("duplicate fatal notification must be suppressed"),
        ));
        let mut delayed_ready_delivered = false;
        assert!(!dispatch_detached_ready_event_for_test(
            &status,
            &slot,
            BootstrapEvent::Ready,
            generation,
            || generation,
            |_| delayed_ready_delivered = true,
        ));
        assert!(!delayed_ready_delivered);
        assert!(matches!(
            *slot.lock().unwrap_or_else(|p| p.into_inner()),
            EngineSlot::Running(_)
        ));
    }

    #[test]
    fn fatal_starting_status_rejects_ready_and_survives_final_off() {
        let _generation_serial = super::super::lifecycle_tests::GENERATION_TEST_LOCK
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let _callback_serial = crate::callback::lock_callback_test_serial();
        let slot = Arc::new(Mutex::new(running_handle(false)));
        let _cleanup = StopAndJoin(&slot);
        let status = crate::get_status();
        let generation = crate::next_engine_generation();
        *status.lock().unwrap_or_else(|p| p.into_inner()) = super::super::EngineStatus::Starting(0);
        let failed = Arc::new(AtomicBool::new(false));
        let (failed_tx, failed_rx) = mpsc::channel();

        assert!(handle_fatal_shutdown(
            status,
            &slot,
            &failed,
            generation,
            crate::current_engine_generation,
            move |event| {
                assert!(matches!(event, BootstrapEvent::Failed(_)));
                failed_tx.send(()).unwrap();
            },
        ));
        failed_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("fatal Failed event delivered");

        let installed = std::sync::atomic::AtomicBool::new(false);
        let committed = super::super::bootstrap::commit_ready(
            status,
            || crate::current_engine_generation() == generation,
            || installed.store(true, Ordering::SeqCst),
            || {},
            super::super::EngineStatus::On("127.0.0.1:9050".parse().unwrap()),
        );
        assert!(committed.is_none(), "fatal Error must reject commit_ready");
        assert!(!installed.load(Ordering::SeqCst));

        super::super::set_status_preserving_fatal(super::super::EngineStatus::Stopping);
        assert_eq!(
            *status.lock().unwrap_or_else(|p| p.into_inner()),
            super::super::EngineStatus::Error(FATAL_SHUTDOWN_MESSAGE.into())
        );

        super::super::publish_final_status(generation, super::super::EngineStatus::Off);
        assert_eq!(
            *status.lock().unwrap_or_else(|p| p.into_inner()),
            super::super::EngineStatus::Error(FATAL_SHUTDOWN_MESSAGE.into())
        );

        // A new generation starts clean rather than inheriting the old fatal latch.
        let next = crate::next_engine_generation();
        *status.lock().unwrap_or_else(|p| p.into_inner()) = super::super::EngineStatus::Starting(0);
        super::super::publish_final_status(next, super::super::EngineStatus::Off);
        assert_eq!(
            *status.lock().unwrap_or_else(|p| p.into_inner()),
            super::super::EngineStatus::Off
        );
    }

    #[test]
    fn a_stop_in_progress_does_not_drop_the_fatal_notice() {
        let status = Mutex::new(super::super::EngineStatus::Stopping);
        let slot = Mutex::new(EngineSlot::Stopping(None));
        let mut notified = false;
        assert!(handle_fatal_shutdown(
            &status,
            &slot,
            &AtomicBool::new(false),
            7,
            || 7,
            |_| notified = true,
        ));
        assert!(notified);
    }

    #[test]
    fn a_late_fatal_of_the_previous_run_leaves_a_new_start_alone() {
        let status = Mutex::new(super::super::EngineStatus::Off);
        let slot = Mutex::new(EngineSlot::Stopping(None));
        let current = std::sync::atomic::AtomicU64::new(1);
        crate::jni_engine::begin_generation(
            || current.fetch_add(1, Ordering::SeqCst) + 1,
            || {
                *status.lock().unwrap() = super::super::EngineStatus::Starting(0);
                assert!(!handle_fatal_shutdown(
                    &status,
                    &slot,
                    &AtomicBool::new(false),
                    1,
                    || current.load(Ordering::SeqCst),
                    |_| panic!("the previous run is over"),
                ));
            },
        );
        assert_eq!(
            *status.lock().unwrap(),
            super::super::EngineStatus::Starting(0)
        );
    }
}
