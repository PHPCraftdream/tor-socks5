//! Java callback handling for bootstrap events.
//!
//! This module provides the [`JavaCallback`] type, which wraps a JNI `JavaVM` and a
//! `GlobalRef` to the callback object and provides an [`emit`] method that dispatches
//! bootstrap events to the appropriate Java methods.

use arti_wrapper::BootstrapEvent;
use jni::objects::JValue;
use jni::sys::jfloat;
use jni::JavaVM;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tracing::warn;

/// A thread-safe wrapper around a Java callback object.
///
/// Holds a `JavaVM` and a `GlobalRef` to the callback. The `emit` method attaches
/// the current thread to the JVM (if not already attached) and dispatches events
/// to the appropriate Java methods.
pub(crate) struct JavaCallback {
    vm: Arc<JavaVM>,
    global: jni::objects::GlobalRef,
    pub(crate) failed: Arc<AtomicBool>,
}

impl JavaCallback {
    /// Create a new `JavaCallback` from a `JavaVM` and a `GlobalRef`.
    pub(crate) fn new(vm: JavaVM, global: jni::objects::GlobalRef) -> Self {
        Self {
            vm: Arc::new(vm),
            global,
            failed: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Cheap `Arc` clone of the shared `JavaVM`, for callers that need to
    /// attach a thread without borrowing `self` (e.g. the engine thread,
    /// whose `AttachGuard` must outlive the borrow of the callback).
    pub(crate) fn vm_arc(&self) -> Arc<JavaVM> {
        Arc::clone(&self.vm)
    }

    /// Create an `Arc<JavaCallback>` that can be cloned and shared.
    pub(crate) fn into_arc(self) -> Arc<Self> {
        Arc::new(self)
    }

    pub(crate) fn emit_detached(self: &Arc<Self>, event: BootstrapEvent, generation: u64) {
        let join_engine_before_delivery = matches!(&event, BootstrapEvent::Failed(_));
        if join_engine_before_delivery && self.failed.swap(true, Ordering::SeqCst) {
            return;
        }
        let callback = Arc::clone(self);
        if let Err(error) = std::thread::Builder::new()
            .name("torsocks5-callback".into())
            .spawn(move || {
                let slot = crate::get_engine();
                if matches!(&event, BootstrapEvent::Ready) {
                    dispatch_detached_ready_event(
                        crate::get_status(),
                        slot,
                        event,
                        generation,
                        crate::current_engine_generation,
                        move |event| callback.emit(event),
                    );
                } else {
                    dispatch_detached_event_with_policy(
                        slot,
                        event,
                        generation,
                        join_engine_before_delivery,
                        crate::current_engine_generation,
                        move |event| callback.emit(event),
                    );
                }
            })
        {
            warn!(error = %error, "failed to spawn callback thread");
        }
    }

    /// Emit a bootstrap event to the Java callback.
    ///
    /// This method:
    /// 1. Attaches the current thread to the JVM (if needed).
    /// 2. Dispatches to the appropriate Java method based on the event type.
    /// 3. Checks for and clears any Java exceptions.
    /// 4. Never panics — all errors are logged and swallowed.
    pub(crate) fn emit(&self, event: BootstrapEvent) {
        // Attach the current thread to the JVM. This is safe to call per-event
        // because events are low-rate and the guard detaches on drop.
        let mut env_guard = match self.vm.attach_current_thread() {
            Ok(guard) => guard,
            Err(e) => {
                warn!(error = %e, "failed to attach thread to JVM for callback");
                return;
            }
        };

        let env = &mut *env_guard;
        let obj = self.global.as_obj();

        let result = match event {
            BootstrapEvent::Progress(fraction, status_text) => {
                // Call `void onProgress(float fraction, String statusText)` with signature
                // "(FLjava/lang/String;)V"
                let clamped = fraction.clamp(0.0, 1.0);
                let jstr = match env.new_string(&status_text) {
                    Ok(s) => s,
                    Err(e) => {
                        warn!(error = %e, "failed to create Java string for Progress event");
                        return;
                    }
                };
                if !admit_nonterminal(&self.failed) {
                    return;
                }
                env.call_method(
                    obj,
                    "onProgress",
                    "(FLjava/lang/String;)V",
                    &[JValue::Float(clamped as jfloat), JValue::Object(&jstr)],
                )
            }
            BootstrapEvent::Ready => {
                // Call `void onReady()` with signature "()V"
                if !admit_nonterminal(&self.failed) {
                    return;
                }
                env.call_method(obj, "onReady", "()V", &[])
            }
            BootstrapEvent::Blocked(reason) => {
                // Call `void onBlocked(String reason)` with signature "(Ljava/lang/String;)V"
                let jstr = match env.new_string(&reason) {
                    Ok(s) => s,
                    Err(e) => {
                        warn!(error = %e, "failed to create Java string for Blocked event");
                        return;
                    }
                };
                if !admit_nonterminal(&self.failed) {
                    return;
                }
                env.call_method(
                    obj,
                    "onBlocked",
                    "(Ljava/lang/String;)V",
                    &[JValue::Object(&jstr)],
                )
            }
            BootstrapEvent::Failed(error) => {
                // Call `void onFailed(String error)` with signature "(Ljava/lang/String;)V"
                let jstr = match env.new_string(&error) {
                    Ok(s) => s,
                    Err(e) => {
                        warn!(error = %e, "failed to create Java string for Failed event");
                        return;
                    }
                };
                env.call_method(
                    obj,
                    "onFailed",
                    "(Ljava/lang/String;)V",
                    &[JValue::Object(&jstr)],
                )
            }
        };

        // Check for and clear any Java exceptions that occurred during the callback
        if let Err(e) = result {
            warn!(error = %e, "JNI error calling Java callback method");
        }

        // Check if the Java code threw an exception
        if let Ok(has_exception) = env.exception_check() {
            if has_exception {
                warn!("Java callback threw an exception; clearing and continuing");
                let _ = env.exception_clear();
            }
        }
    }
}

/// Admit a non-terminal callback only while no fatal or ordinary failure has
/// been recorded for this callback.
/// A call already past this check can still reach Java after the failure:
/// closing that gap would make a fatal notice wait for a running callback.
pub(crate) fn admit_nonterminal(failed: &AtomicBool) -> bool {
    !failed.load(Ordering::SeqCst)
}

// No manual `unsafe impl Send/Sync` here: `JavaVM` and `GlobalRef` are
// already `Send + Sync` in jni 0.21.1 (the crate has audited manual impls
// for both), so the auto-derived traits on `JavaCallback` are exactly the
// ones the JNI contract supports: a global ref may be used from any thread.

/// Serializes detached-callback tests that share the process-global delivery state.
#[cfg(test)]
static CALLBACK_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[cfg(test)]
pub(crate) fn lock_callback_test_serial() -> std::sync::MutexGuard<'static, ()> {
    CALLBACK_TEST_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// A local `Running` slot for detached-callback tests.
#[cfg(test)]
pub(crate) fn running_handle(wait_for_stop: bool) -> crate::EngineSlot {
    use std::sync::mpsc;

    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    let (done_tx, done_rx) = mpsc::channel();
    let thread = std::thread::spawn(move || {
        if wait_for_stop {
            let stopped = tokio::runtime::Builder::new_current_thread()
                .build()
                .unwrap()
                .block_on(async { stop_rx.wait_for(|v| *v).await.is_ok() });
            assert!(stopped);
        }
        let _ = done_tx.send(());
    });
    crate::EngineSlot::Running(crate::EngineHandle {
        stop_tx,
        done_rx,
        thread,
    })
}

// ---------------------------------------------------------------------------

/// One live detached-callback delivery on an engine generation.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct ActiveDelivery {
    thread: std::thread::ThreadId,
    generation: u64,
    /// `true` for terminal `Failed` deliveries: these must never be dropped in
    /// favour of a competing non-terminal event of the same generation.
    terminal: bool,
}

/// Live deliveries, one entry per delivering thread. Held separately from
/// ENGINE so an emit can hold its reservation with the ENGINE lock released.
static ACTIVE_DELIVERIES: std::sync::Mutex<Vec<ActiveDelivery>> = std::sync::Mutex::new(Vec::new());

thread_local! {
    /// Generation the current thread is delivering, while it delivers. Lets
    /// reentrant `nativeStart`/`nativeStop` calls from inside a Java callback
    /// method be classified as "same delivery thread".
    static DELIVERY_GENERATION: std::cell::Cell<Option<u64>> =
        const { std::cell::Cell::new(None) };
}

/// May the calling context run `nativeStart`? Called with the ENGINE lock
/// held. Only current-generation deliveries block: a stale reservation is a
/// previous engine's `onFailed` handler still in-flight across the reentrant
/// `nativeStart` it triggered, and must not block the new engine's own
/// restart.
pub(crate) fn start_permitted() -> bool {
    start_permitted_for(crate::current_engine_generation())
}

/// [`start_permitted`] against an explicit current generation, so tests can
/// pin the generation instead of reading the global.
fn start_permitted_for(current: u64) -> bool {
    let caller = std::thread::current().id();
    !ACTIVE_DELIVERIES
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .iter()
        .any(|delivery| delivery.thread != caller && delivery.generation == current)
}

/// May the calling context run `nativeStop`? A delivery thread whose
/// generation is stale must not stop the newer engine; every other thread —
/// and a delivery thread whose generation is still current (an `onReady`
/// stop) — may.
pub(crate) fn stop_permitted() -> bool {
    stop_permitted_for(crate::current_engine_generation())
}

/// [`stop_permitted`] against an explicit current generation, so tests can
/// pin the generation instead of reading the global.
fn stop_permitted_for(current: u64) -> bool {
    match DELIVERY_GENERATION.get() {
        None => true,
        Some(delivery_generation) => delivery_generation == current,
    }
}

/// Reserve the gate for one delivery of `generation` on the current thread.
/// MUST be called while the ENGINE lock is held (so the generation check,
/// slot transition and reservation are atomic with respect to restarts).
///
/// Returns `None` (event dropped, reservation not taken) when the generation
/// is stale, or — for a non-terminal event — when a terminal delivery of the
/// same or newer generation is already active: progress after a failure must
/// not be emitted, but a terminal failure itself is always admitted so it can
/// never be lost to a concurrent non-terminal delivery.
fn reserve_delivery(
    generation: u64,
    terminal: bool,
    current_generation: impl Fn() -> u64,
) -> Option<DeliveryGuard> {
    if current_generation() != generation {
        return None;
    }
    let caller = std::thread::current().id();
    let mut active = ACTIVE_DELIVERIES
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if !terminal
        && active
            .iter()
            .any(|d| d.terminal && d.generation >= generation)
    {
        return None;
    }
    active.push(ActiveDelivery {
        thread: caller,
        generation,
        terminal,
    });
    DELIVERY_GENERATION.set(Some(generation));
    Some(DeliveryGuard { generation })
}

/// RAII reservation for one callback delivery. Dropping it — normally or on
/// unwind — removes the active entry and clears the thread-local delivery
/// generation, reopening the gate.
struct DeliveryGuard {
    generation: u64,
}

impl Drop for DeliveryGuard {
    fn drop(&mut self) {
        let caller = std::thread::current().id();
        ACTIVE_DELIVERIES
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .retain(|d| !(d.thread == caller && d.generation == self.generation));
        DELIVERY_GENERATION.set(None);
    }
}

/// Deliver Ready only while the status is still On. Status is rechecked after
/// the delivery reservation has been acquired, immediately before invoking the
/// sink; no status, slot, or delivery lock is held across Java.
fn dispatch_detached_ready_event(
    status: &std::sync::Mutex<crate::engine::EngineStatus>,
    slot: &std::sync::Mutex<crate::EngineSlot>,
    event: BootstrapEvent,
    generation: u64,
    current_generation: impl Fn() -> u64,
    emit: impl FnOnce(BootstrapEvent),
) -> bool {
    let guard = {
        let slot = slot.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(guard) = reserve_delivery(generation, false, current_generation) else {
            return false;
        };
        if !matches!(*slot, crate::EngineSlot::Running(_)) {
            drop(guard);
            return false;
        }
        guard
    };
    let is_on = matches!(
        *status
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()),
        crate::engine::EngineStatus::On(_)
    );
    if !is_on {
        drop(guard);
        return false;
    }
    emit(event);
    drop(guard);
    true
}

/// Test-only access to the same status-gated Ready dispatcher used by production.
#[cfg(test)]
pub(crate) fn dispatch_detached_ready_event_for_test(
    status: &std::sync::Mutex<crate::engine::EngineStatus>,
    slot: &std::sync::Mutex<crate::EngineSlot>,
    event: BootstrapEvent,
    generation: u64,
    current_generation: impl Fn() -> u64,
    emit: impl FnOnce(BootstrapEvent),
) -> bool {
    dispatch_detached_ready_event(status, slot, event, generation, current_generation, emit)
}

/// Production dispatch wrapper for a detached callback event (used by
/// [`JavaCallback::emit_detached`] and exercised directly by the offline
/// tests with reentrant closures):
///
/// 1. under the ENGINE lock: validate the generation, reserve the delivery,
///    then preserve a live engine for notifications or join it for ordinary
///    pre-exit failures;
/// 2. release the ENGINE lock before invoking the sink;
/// 3. run the emit closure with the reservation held;
/// 4. release the reservation.
///
/// Returns `true` when the event was delivered.
/// Test helper for the ordinary terminal-failure and non-terminal delivery paths.
#[cfg(test)]
pub(crate) fn dispatch_detached_event(
    slot: &std::sync::Mutex<crate::EngineSlot>,
    event: BootstrapEvent,
    generation: u64,
    current_generation: impl Fn() -> u64,
    emit: impl FnOnce(BootstrapEvent),
) -> bool {
    let join_engine_before_delivery = matches!(&event, BootstrapEvent::Failed(_));
    dispatch_detached_event_with_policy(
        slot,
        event,
        generation,
        join_engine_before_delivery,
        current_generation,
        emit,
    )
}

pub(crate) fn dispatch_detached_event_with_policy(
    slot: &std::sync::Mutex<crate::EngineSlot>,
    event: BootstrapEvent,
    generation: u64,
    join_engine_before_delivery: bool,
    current_generation: impl Fn() -> u64,
    emit: impl FnOnce(BootstrapEvent),
) -> bool {
    let terminal_delivery = matches!(&event, BootstrapEvent::Failed(_));
    let guard = {
        let mut slot = slot.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let guard = reserve_delivery(generation, terminal_delivery, current_generation);
        if guard.is_none() {
            return false;
        }
        if join_engine_before_delivery {
            if !prepare_detached_callback(&mut slot) {
                drop(guard);
                return false;
            }
        } else if !matches!(
            (&*slot, terminal_delivery),
            // A fatal notice is still due while a stop holds the handle.
            (crate::EngineSlot::Running(_), _) | (crate::EngineSlot::Stopping(_), true)
        ) {
            drop(guard);
            return false;
        }
        guard
    };
    emit(event);
    drop(guard);
    true
}

/// Under the ENGINE lock (caller holds it): validate the generation and
/// transition the slot. Ordinary terminal failures join the engine thread
/// before releasing the slot; live fatal notifications are explicitly
/// non-terminal and leave the running slot untouched.
fn prepare_detached_callback(slot: &mut crate::EngineSlot) -> bool {
    let old = std::mem::replace(slot, crate::EngineSlot::Idle);
    match old {
        crate::EngineSlot::Running(handle) => {
            let _ = handle.thread.join();
            true
        }
        crate::EngineSlot::Stopping(Some(handle)) if handle.thread.is_finished() => {
            let _ = handle.thread.join();
            true
        }
        other => {
            *slot = other;
            false
        }
    }
}

/// A thread-safe wrapper around a Java `BridgeCheckCallback` object (see
/// `nativeVerifyBridges` in `lib.rs`). Same attach-per-call pattern as
/// [`JavaCallback`], kept separate rather than folded into it: the two
/// callback interfaces share nothing beyond "attach a thread and call a
/// Java method", and BootstrapEvent's four-variant match would not fit this
/// callback's two plain methods cleanly.
pub(crate) struct JavaBridgeCheckCallback {
    vm: Arc<JavaVM>,
    global: jni::objects::GlobalRef,
}

impl JavaBridgeCheckCallback {
    pub(crate) fn new(vm: JavaVM, global: jni::objects::GlobalRef) -> Self {
        Self {
            vm: Arc::new(vm),
            global,
        }
    }

    /// Call `void onBridgeChecked(String bridgeLine, boolean reachable, long latencyMs,
    /// String error)` -- `error` is `null` on success, `latencyMs` is `0` on failure.
    pub(crate) fn emit_checked(
        &self,
        bridge_line: &str,
        reachable: bool,
        latency_ms: i64,
        error: Option<&str>,
    ) {
        let mut env_guard = match self.vm.attach_current_thread() {
            Ok(guard) => guard,
            Err(e) => {
                warn!(error = %e, "failed to attach thread to JVM for bridge-check callback");
                return;
            }
        };
        let env = &mut *env_guard;
        let obj = self.global.as_obj();

        let jbridge = match env.new_string(bridge_line) {
            Ok(s) => s,
            Err(e) => {
                warn!(error = %e, "failed to create Java string for bridge line");
                return;
            }
        };
        // Both declared outside the match so whichever arm runs, its value outlives
        // `jerror`'s use below (NLL allows this: each arm only reads its own binding).
        let error_jstring;
        let null_obj = jni::objects::JObject::null();
        let jerror = match error {
            Some(e) => {
                error_jstring = match env.new_string(e) {
                    Ok(s) => s,
                    Err(e) => {
                        warn!(error = %e, "failed to create Java string for check error");
                        return;
                    }
                };
                JValue::Object(&error_jstring)
            }
            None => JValue::Object(&null_obj),
        };

        let result = env.call_method(
            obj,
            "onBridgeChecked",
            "(Ljava/lang/String;ZJLjava/lang/String;)V",
            &[
                JValue::Object(&jbridge),
                JValue::Bool(reachable as jni::sys::jboolean),
                JValue::Long(latency_ms),
                jerror,
            ],
        );
        if let Err(e) = result {
            warn!(error = %e, "JNI error calling onBridgeChecked");
        }
        if let Ok(true) = env.exception_check() {
            warn!("onBridgeChecked threw an exception; clearing and continuing");
            let _ = env.exception_clear();
        }
    }

    /// Call `void onCheckComplete()` once every bridge in the batch has been checked.
    pub(crate) fn emit_done(&self) {
        let mut env_guard = match self.vm.attach_current_thread() {
            Ok(guard) => guard,
            Err(e) => {
                warn!(error = %e, "failed to attach thread to JVM for bridge-check callback");
                return;
            }
        };
        let env = &mut *env_guard;
        let obj = self.global.as_obj();
        if let Err(e) = env.call_method(obj, "onCheckComplete", "()V", &[]) {
            warn!(error = %e, "JNI error calling onCheckComplete");
        }
        if let Ok(true) = env.exception_check() {
            warn!("onCheckComplete threw an exception; clearing and continuing");
            let _ = env.exception_clear();
        }
    }
}

#[cfg(test)]
mod detached_tests {
    use super::*;
    use crate::jni_engine::{acquire_engine_slot_for_start, begin_engine_stop, StopHandoff};
    use crate::EngineSlot;
    use std::sync::{mpsc, Mutex};

    fn external_start_permitted(current: u64) -> bool {
        std::thread::spawn(move || start_permitted_for(current))
            .join()
            .unwrap()
    }

    /// Regression test (finding #758.3): a previous generation's still-active
    /// `onFailed` reservation must not block a restart from the current
    /// generation's own `onFailed`; external starts stay refused during a
    /// current-generation delivery and the stale thread stays stop-refused.
    /// Fails unfixed: `start_permitted` used to reject on ANY other thread's
    /// reservation, stale or not.
    #[test]
    fn stale_reservation_does_not_block_current_generation_failed_restart() {
        let _guard = lock_callback_test_serial();
        let current = 8u64;

        // Sends a release signal when dropped — including on panic — so the
        // scoped worker always drains and joins.
        struct ReleaseOnDrop(mpsc::Sender<()>);
        impl Drop for ReleaseOnDrop {
            fn drop(&mut self) {
                let _ = self.0.send(());
            }
        }

        let (reserved_tx, reserved_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        std::thread::scope(|scope| {
            let release_on_exit = ReleaseOnDrop(release_tx);
            let worker = scope.spawn(move || {
                let reservation = reserve_delivery(7, true, || 7)
                    .expect("stale reservation admitted while its generation was current");
                assert!(!stop_permitted_for(8));
                reserved_tx.send(()).expect("test harness alive");
                release_rx.recv().expect("release signalled");
                drop(reservation);
            });
            reserved_rx
                .recv()
                .expect("stale delivery took its reservation");

            let _reservation =
                reserve_delivery(current, true, || current).expect("terminal delivery admitted");
            assert!(
                start_permitted_for(current),
                "stale reservation must not block a restart from the current generation's onFailed"
            );
            assert!(!external_start_permitted(current));

            drop(release_on_exit);
            worker.join().expect("worker panicked");
        });
    }

    /// One deterministic scenario over a local slot: a Ready delivery keeps
    /// the gate open for its own generation and closed to external starts,
    /// the actual stop path (checkout + join) runs inside the delivery; the
    /// following Failed delivery parks the slot as `Idle` and permits a
    /// reentrant start; a stale event is suppressed.
    #[test]
    fn detached_delivery_gate_ready_failed_stale() {
        let _guard = lock_callback_test_serial();
        let local = Mutex::new(super::running_handle(true));
        let generation = 7;

        assert!(dispatch_detached_event(
            &local,
            BootstrapEvent::Ready,
            generation,
            || generation,
            |event| {
                assert!(matches!(event, BootstrapEvent::Ready));
                assert!(stop_permitted_for(7));
                assert!(!stop_permitted_for(8));
                assert!(!external_start_permitted(generation));
                let mut slot = local.try_lock().expect("ENGINE lock released for callback");
                match begin_engine_stop(&mut slot) {
                    StopHandoff::Checkout(handle) => {
                        assert!(handle.stop_tx.send(true).is_ok());
                        handle.thread.join().unwrap();
                    }
                    _ => panic!("checkout expected"),
                }
            }
        ));
        assert!(stop_permitted_for(7));

        *local.lock().unwrap() = super::running_handle(false);

        let mut stale_emit_ran = false;
        assert!(!dispatch_detached_event(
            &local,
            BootstrapEvent::Ready,
            generation + 1,
            || generation,
            |_| {
                stale_emit_ran = true;
            }
        ));
        assert!(!stale_emit_ran);

        assert!(dispatch_detached_event(
            &local,
            BootstrapEvent::Failed("test".into()),
            generation,
            || generation,
            |_| {
                assert!(start_permitted_for(generation));
                assert!(!external_start_permitted(generation));
                assert!(matches!(*local.try_lock().unwrap(), EngineSlot::Idle));
                let mut slot = local.try_lock().unwrap();
                acquire_engine_slot_for_start(&mut slot)
                    .expect("reentrant start permitted after Failed");
            }
        ));
        assert!(start_permitted_for(generation));
    }
}
