use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use arti_wrapper::{BootstrapEvent, BootstrapEventCallback};

use super::{event_sink, is_upkeep};
use crate::callback::{lock_callback_test_serial, running_handle};
use crate::engine::fatal::handle_fatal_shutdown;
use crate::engine::EngineStatus;
use crate::jni_engine::{begin_engine_stop, StopHandoff};
use crate::EngineSlot;
use std::sync::mpsc;
use std::time::Duration;

#[derive(Default)]
struct Seen {
    statuses: Mutex<Vec<EngineStatus>>,
    emitted: Mutex<Vec<String>>,
    ready: Arc<AtomicBool>,
    failed: Arc<AtomicBool>,
}

fn sink(seen: &Arc<Seen>) -> BootstrapEventCallback {
    let statuses = Arc::clone(seen);
    let emitted = Arc::clone(seen);
    event_sink(
        Arc::new(Mutex::new(())),
        Arc::clone(&seen.ready),
        Arc::clone(&seen.failed),
        move |status| {
            statuses.statuses.lock().unwrap().push(status);
            true
        },
        move |event| emitted.emitted.lock().unwrap().push(format!("{event:?}")),
    )
}

fn progress(fraction: f32) -> BootstrapEvent {
    BootstrapEvent::Progress(fraction, "fetching".to_owned())
}

fn blocked() -> BootstrapEvent {
    BootstrapEvent::Blocked("no directory".to_owned())
}

#[test]
fn blocked_and_progress_are_not_reported_once_ready() {
    for event in [blocked(), progress(0.5)] {
        assert!(!is_upkeep(&event, false), "{event:?}");
        assert!(is_upkeep(&event, true), "{event:?}");
    }
    let failed = BootstrapEvent::Failed("gone".to_owned());
    assert!(!is_upkeep(&failed, true));
}

#[test]
fn while_connecting_progress_only_moves_forward_and_blocked_is_passed_on() {
    let seen = Arc::new(Seen::default());
    let callback = sink(&seen);
    callback(progress(0.8));
    callback(progress(0.15));
    callback(blocked());
    callback(BootstrapEvent::Ready);

    assert_eq!(*seen.statuses.lock().unwrap(), [EngineStatus::Starting(80)]);
    assert_eq!(
        *seen.emitted.lock().unwrap(),
        [format!("{:?}", progress(0.8)), format!("{:?}", blocked())]
    );
}

#[test]
fn progress_commit_and_emission_are_ordered_before_ready() {
    let status = Arc::new(Mutex::new(EngineStatus::Starting(0)));
    let reached_ready = Arc::new(AtomicBool::new(false));
    let failed = Arc::new(AtomicBool::new(false));
    let tunnel_installed = Arc::new(AtomicBool::new(false));
    let notification_gate = Arc::new(Mutex::new(()));
    let (emitting_tx, emitting_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let release_rx = Mutex::new(release_rx);
    let emitted = Arc::new(Mutex::new(Vec::new()));
    let callback_status = Arc::clone(&status);
    let callback_emitted = Arc::clone(&emitted);
    let callback = event_sink(
        Arc::clone(&notification_gate),
        Arc::clone(&reached_ready),
        failed,
        move |next| {
            let EngineStatus::Starting(pct) = next else {
                return false;
            };
            super::bootstrap::commit_progress(&callback_status, || true, pct)
        },
        move |event| {
            emitting_tx.send(()).unwrap();
            release_rx.lock().unwrap().recv().unwrap();
            callback_emitted.lock().unwrap().push(format!("{event:?}"));
        },
    );

    let callback_thread = std::thread::spawn(move || callback(progress(0.8)));
    emitting_rx.recv().unwrap();
    assert!(notification_gate.try_lock().is_err());

    let ready_status = Arc::clone(&status);
    let ready_gate = Arc::clone(&notification_gate);
    let ready_reached = Arc::clone(&reached_ready);
    let ready_tunnel = Arc::clone(&tunnel_installed);
    let ready_emitted = Arc::clone(&emitted);
    let ready_thread = std::thread::spawn(move || {
        super::bootstrap::publish_ready(
            &ready_gate,
            &ready_status,
            || true,
            || ready_tunnel.store(true, Ordering::SeqCst),
            || ready_reached.store(true, Ordering::SeqCst),
            EngineStatus::On("127.0.0.1:9050".parse().unwrap()),
            move |event| ready_emitted.lock().unwrap().push(format!("{event:?}")),
        )
    });

    assert_eq!(
        *status.lock().unwrap(),
        EngineStatus::Starting(80),
        "readiness must wait while committed progress is between commit and emission"
    );
    release_tx.send(()).unwrap();
    callback_thread.join().unwrap();
    assert!(ready_thread.join().unwrap().is_some());

    assert!(tunnel_installed.load(Ordering::SeqCst));
    assert_eq!(
        *status.lock().unwrap(),
        EngineStatus::On("127.0.0.1:9050".parse().unwrap())
    );
    assert_eq!(
        *emitted.lock().unwrap(),
        [
            format!("{:?}", progress(0.8)),
            format!("{:?}", BootstrapEvent::Ready)
        ]
    );
}

#[test]
fn higher_progress_notification_follows_its_commit() {
    let status = Arc::new(Mutex::new(EngineStatus::Starting(0)));
    let notification_gate = Arc::new(Mutex::new(()));
    let (emitting_tx, emitting_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let release_rx = Mutex::new(release_rx);
    let first_emit = Arc::new(AtomicBool::new(true));
    let emitted = Arc::new(Mutex::new(Vec::new()));
    let callback_status = Arc::clone(&status);
    let emit_status = Arc::clone(&status);
    let callback_emitted = Arc::clone(&emitted);
    let callback = event_sink(
        Arc::clone(&notification_gate),
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
        move |next| {
            let EngineStatus::Starting(pct) = next else {
                return false;
            };
            super::bootstrap::commit_progress(&callback_status, || true, pct)
        },
        move |event| {
            if first_emit.swap(false, Ordering::SeqCst) {
                emitting_tx.send(()).unwrap();
                release_rx.lock().unwrap().recv().unwrap();
            }
            let committed = emit_status.lock().unwrap().clone();
            callback_emitted
                .lock()
                .unwrap()
                .push((format!("{event:?}"), committed));
        },
    );

    let first_callback = callback.clone();
    let first_thread = std::thread::spawn(move || first_callback(progress(0.4)));
    emitting_rx.recv().unwrap();
    assert!(notification_gate.try_lock().is_err());

    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let higher_callback = callback.clone();
    let higher_gate = Arc::clone(&notification_gate);
    let higher_thread = std::thread::spawn(move || {
        assert!(higher_gate.try_lock().is_err());
        started_tx.send(()).unwrap();
        higher_callback(progress(0.8));
    });
    started_rx.recv().unwrap();

    release_tx.send(()).unwrap();
    first_thread.join().unwrap();
    higher_thread.join().unwrap();

    assert_eq!(
        *emitted.lock().unwrap(),
        [
            (format!("{:?}", progress(0.4)), EngineStatus::Starting(40)),
            (format!("{:?}", progress(0.8)), EngineStatus::Starting(80)),
        ]
    );
}

#[test]
fn late_progress_cannot_overwrite_on_stopping_or_higher_progress() {
    let on = EngineStatus::On("127.0.0.1:9050".parse().unwrap());
    let cases = [
        (EngineStatus::Starting(80), Some("checking")),
        (on, Some("ok")),
        (EngineStatus::Stopping, None),
    ];

    for (later_status, expected_health) in cases {
        let status = Arc::new(Mutex::new(EngineStatus::Starting(0)));
        let notification_gate = Arc::new(Mutex::new(()));
        let (committing_tx, committing_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let release_rx = Mutex::new(release_rx);
        let emitted = Arc::new(Mutex::new(Vec::new()));
        let callback_status = Arc::clone(&status);
        let callback_emitted = Arc::clone(&emitted);
        let callback = event_sink(
            Arc::clone(&notification_gate),
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
            move |next| {
                let EngineStatus::Starting(pct) = next else {
                    return false;
                };
                committing_tx.send(()).unwrap();
                release_rx.lock().unwrap().recv().unwrap();
                super::bootstrap::commit_progress(&callback_status, || true, pct)
            },
            move |event| callback_emitted.lock().unwrap().push(format!("{event:?}")),
        );

        let callback_thread = std::thread::spawn(move || callback(progress(0.4)));
        committing_rx.recv().unwrap();
        assert!(notification_gate.try_lock().is_err());
        *status.lock().unwrap() = later_status.clone();
        release_tx.send(()).unwrap();
        callback_thread.join().unwrap();

        assert_eq!(*status.lock().unwrap(), later_status);
        assert_eq!(
            crate::health_for_status(&status.lock().unwrap(), || Some("ok")),
            expected_health
        );
        assert!(emitted.lock().unwrap().is_empty());
    }
}

#[test]
fn once_on_only_a_failure_gets_through() {
    let seen = Arc::new(Seen::default());
    let callback = sink(&seen);
    seen.ready.store(true, Ordering::SeqCst);
    callback(progress(1.0));
    callback(blocked());
    assert!(seen.statuses.lock().unwrap().is_empty());
    assert!(seen.emitted.lock().unwrap().is_empty());
    assert!(!seen.failed.load(Ordering::SeqCst));

    callback(BootstrapEvent::Failed("gone".to_owned()));
    assert!(seen.failed.load(Ordering::SeqCst));
    assert_eq!(seen.emitted.lock().unwrap().len(), 1);
    callback(BootstrapEvent::Failed("duplicate gone".to_owned()));
    assert_eq!(seen.emitted.lock().unwrap().len(), 1);
}

struct ReleaseProgressOnDrop(Option<mpsc::Sender<()>>);

impl Drop for ReleaseProgressOnDrop {
    fn drop(&mut self) {
        if let Some(release) = self.0.take() {
            let _ = release.send(());
        }
    }
}

struct StopRunningSlotOnDrop(Arc<Mutex<EngineSlot>>);

impl Drop for StopRunningSlotOnDrop {
    fn drop(&mut self) {
        let mut slot = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let StopHandoff::Checkout(handle) = begin_engine_stop(&mut slot) {
            let _ = handle.stop_tx.send(true);
            if handle.done_rx.recv_timeout(Duration::from_secs(2)).is_ok() {
                let _ = handle.thread.join();
            }
        }
        *slot = EngineSlot::Idle;
    }
}

#[test]
fn fatal_bypasses_committed_progress_and_deduplicates_after_release() {
    let _serial = lock_callback_test_serial();
    let generation = 782;
    let status = Arc::new(Mutex::new(EngineStatus::Starting(0)));
    let failed = Arc::new(AtomicBool::new(false));
    let notification_gate = Arc::new(Mutex::new(()));
    let slot = Arc::new(Mutex::new(running_handle(true)));
    let _slot_cleanup = StopRunningSlotOnDrop(Arc::clone(&slot));
    let (committed_tx, committed_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let release = ReleaseProgressOnDrop(Some(release_tx.clone()));
    let release_rx = Mutex::new(release_rx);
    let emitted = Arc::new(Mutex::new(Vec::new()));
    let callback_status = Arc::clone(&status);
    let callback_emitted = Arc::clone(&emitted);
    let fatal_emitted = Arc::clone(&emitted);
    let callback = event_sink(
        Arc::clone(&notification_gate),
        Arc::new(AtomicBool::new(false)),
        Arc::clone(&failed),
        move |next| {
            let EngineStatus::Starting(pct) = next else {
                return false;
            };
            let committed = super::bootstrap::commit_progress(&callback_status, || true, pct);
            if committed {
                committed_tx.send(()).unwrap();
                let _ = release_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(10));
            }
            committed
        },
        move |event| {
            callback_emitted.lock().unwrap().push(format!("{event:?}"));
        },
    );

    let progress_callback = Arc::clone(&callback);
    let progress_thread = std::thread::spawn(move || progress_callback(progress(0.73)));
    committed_rx
        .recv_timeout(Duration::from_secs(2))
        .expect("progress commit should reach the pause point");
    assert!(notification_gate.try_lock().is_err());

    let (fatal_tx, fatal_rx) = mpsc::channel();
    let timeout_stop = match &*slot.lock().unwrap() {
        EngineSlot::Running(handle) => handle.stop_tx.clone(),
        _ => panic!("test engine should remain running before fatal dispatch"),
    };
    let (handled, fatal_event) = std::thread::scope(|scope| {
        let handler = scope.spawn(|| {
            handle_fatal_shutdown(
                &status,
                &slot,
                &failed,
                generation,
                || generation,
                move |event| {
                    fatal_emitted.lock().unwrap().push(format!("{event:?}"));
                    fatal_tx.send(format!("{event:?}")).unwrap();
                },
            )
        });
        match fatal_rx.recv_timeout(Duration::from_secs(3)) {
            Ok(event) => (
                handler.join().expect("fatal handler should complete"),
                event,
            ),
            Err(timeout) => {
                let _ = timeout_stop.send(true);
                let _ = release_tx.send(());
                let _ = handler.join();
                panic!("fatal notification did not bypass progress gate: {timeout}");
            }
        }
    });
    assert!(handled);
    assert!(fatal_event.starts_with("Failed("), "{fatal_event}");
    assert!(failed.load(Ordering::SeqCst));
    assert!(matches!(
        *status.lock().unwrap(),
        EngineStatus::Error(ref message) if message.contains("no longer supports")
    ));

    drop(release);
    progress_thread
        .join()
        .expect("paused progress callback should finish after release");
    callback(blocked());
    callback(BootstrapEvent::Failed(
        "duplicate bootstrap failure".to_owned(),
    ));
    assert_eq!(*emitted.lock().unwrap(), [fatal_event]);
    assert!(matches!(
        *status.lock().unwrap(),
        EngineStatus::Error(ref message) if message.contains("no longer supports")
    ));
}
