use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use arti_wrapper::{BootstrapEvent, BootstrapEventCallback};

use super::{event_sink, is_upkeep};
use crate::engine::EngineStatus;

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
        Arc::clone(&seen.ready),
        Arc::clone(&seen.failed),
        move |status| statuses.statuses.lock().unwrap().push(status),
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
}
