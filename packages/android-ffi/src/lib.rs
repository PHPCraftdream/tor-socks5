//! Android JNI FFI crate for tor-socks5.
//!
//! This crate provides a native library (`libtorsocks5.so`) that can be loaded from
//! Android Java/Kotlin code via JNI to start, stop, and monitor a Tor SOCKS5 proxy.
//!
//! # Java/Kotlin Contract
//!
//! Java class: `org.torproject.android.service.TorSocks5Bridge`
//!
//! ## Native Methods
//!
//! ### `nativeStart`
//!
//! ```java
//! public static native void nativeStart(String configPath, BootstrapCallback callback);
//! ```
//!
//! - **Threading:** May be called from any thread, but config/auth file reads and startup setup
//!   are synchronous before the engine thread is spawned; call from a service worker, not the UI.
//! - **Behavior:** Starts Tor bootstrap and the SOCKS5 listener on a background native thread.
//! - **Error Signaling:** Throws:
//!   - `java.lang.IllegalArgumentException` — if `configPath` is null or unreadable as a string, or
//!     if the callback is null.
//!   - `java.lang.IllegalStateException` — if the engine is already running (call `nativeStop` first),
//!     the engine is still shutting down after a previous `nativeStop` (call `nativeStop` again or
//!     wait), if another thread calls `nativeStart` during detached `onReady`/`onFailed` delivery
//!     of the current generation,
//!     or if bridges require a pluggable transport but `TOR_PT_BINARY` env var is not set. A
//!     reentrant start from that callback's own delivery thread is allowed.
//!   - `java.lang.RuntimeException` — if the config file is missing/malformed/unparseable, or the
//!     engine thread could not be spawned, or a panic occurs.
//!
//! ### `nativeStop`
//!
//! ```java
//! public static native void nativeStop();
//! ```
//!
//! - **Threading:** May be called from any thread.
//! - **Behavior:** Stops the engine gracefully. Idempotent — safe to call when already stopped.
//!   On the 10s timeout the engine handle stays parked in the slot: status becomes `Error:<message>`,
//!   a repeated `nativeStop` re-waits on the same handle, and `nativeStart` is refused until the
//!   stop resolves. After the engine thread finishes, the next `nativeStart` joins it and reclaims
//!   the slot before accepting a new start; a process restart is only needed if the engine thread
//!   is genuinely wedged (still not finished after repeated stops). A stale detached callback
//!   thread's `nativeStop` is ignored; reentrant stop from the current generation is allowed.
//! - **Error Signaling:** Throws `java.lang.RuntimeException` if the engine thread did not
//!   exit within the 10s shutdown timeout (the engine stays wedged, holding the Tor state
//!   directory; if the engine thread remains wedged, process recovery may be required. Never throws
//!   otherwise; status becomes `Error:<message>` on the timeout path.
//!
//! ### `nativeTakePrunedBridges` and `nativeTakeAutoFetchedBridges`
//!
//! The legacy no-argument drains use the last started config path. Their queues are independent,
//! persistent per config, deduplicated, bounded to 512 entries, and drop the oldest on overflow.
//! Drain after a successful start. `nativeTakePrunedBridgesForPath(String)` and
//! `nativeTakeAutoFetchedBridgesForPath(String)` explicitly select a config and recover queued
//! entries across process restarts.
//!
//! ### `nativeCancelVerify`
//!
//! Cancels the single active `nativeVerifyBridges` operation. Verification work runs on a
//! dedicated thread; its callback methods are `onBridgeChecked(String bridgeLine, boolean
//! reachable, long latencyMs, String error)` with signature
//! `(Ljava/lang/String;ZJLjava/lang/String;)V`, then `onCheckComplete()` with signature `()V`.
//! `error` is null on success; `latencyMs` is zero on failure. Completion may run synchronously
//! on the JNI caller thread before return for invalid arguments after callback capture, an
//! overlapping batch, or worker-thread spawn failure. Once admitted, individual checks may run
//! in parallel on several native bridge-check threads, and `onBridgeChecked` may also be invoked
//! on the batch coordinator for immediate verdicts; callbacks have no UI affinity and no ordering
//! guarantee. `onCheckComplete` is delivered on the batch coordinator after all workers join.
//! Callbacks must be thread-safe.
//!
//! ### `nativeGetStatus`
//!
//! ```java
//! public static native String nativeGetStatus();
//! ```
//!
//! - **Threading:** May be called from any thread.
//! - **Behavior:** Returns a status string as described below. Returns `null` on error.
//! - **Error Signaling:** Does not throw. Returns `null` and logs the error.
//!
//! ### `nativeManage`
//!
//! ```java
//! public static native String nativeManage(String request);
//! ```
//!
//! One call to a management server (mcp-jack), JSON in and JSON out; blocks for network I/O and
//! works without a running engine. See docs/android/embedding.md.
//!
//! ### `nativeNotifyNetworkEvent` and `nativeGetHealth`
//!
//! ```java
//! public static native void nativeNotifyNetworkEvent(int event);
//! public static native String nativeGetHealth();
//! ```
//!
//! - **Events:** `0` = device woke up (screen on, left idle), `1` = the default network changed
//!   or came back. Returns at once; repeats coalesce; ignored unless the engine is `On`.
//! - **Health:** `"ok"`, `"checking"`, `"recovering"` or `"failed"`; `null` when the engine is
//!   not running. `"failed"` means the channel reset did not help: call `nativeStop`, then
//!   `nativeStart`.
//!
//! ## Callback Interface
//!
//! The callback object passed to `nativeStart` must expose these methods:
//!
//! ### `onProgress`
//!
//! ```java
//! void onProgress(float fraction, String statusText);  // signature: (FLjava/lang/String;)V
//! ```
//!
//! Called with bootstrap progress from `0.0` to `1.0` plus a human-readable status line.
//!
//! ### `onReady`
//!
//! ```java
//! void onReady();  // signature: ()V
//! ```
//!
//! Called when Tor is fully bootstrapped and the SOCKS5 listener is accepting connections.
//!
//! ### `onBlocked`
//!
//! ```java
//! void onBlocked(String reason);  // signature: (Ljava/lang/String;)V
//! ```
//!
//! Called when Tor reports it cannot make forward progress (non-fatal, may recover).
//!
//! ### `onFailed`
//!
//! ```java
//! void onFailed(String error);  // signature: (Ljava/lang/String;)V
//! ```
//!
//! Called when Tor bootstrap fails fatally, or when a non-bootstrap error occurs.
//!
//! # Status Text Protocol
//!
//! `nativeGetStatus` returns one of the following exact strings:
//!
//! - `"Off"` — Engine is not running and no error state.
//! - `"Starting:N"` — Engine is starting, where `N` is an integer from `0` to `100` representing
//!   bootstrap progress percentage.
//! - `"On:ADDR"` — Engine is fully operational, listening on `ADDR` (e.g., `"On:127.0.0.1:1080"`).
//! - `"Stopping"` — Engine is shutting down.
//! - `"Error:MESSAGE"` — Engine encountered an error; `MESSAGE` is a human-readable description.
//!
//! # Design Notes
//!
//! ## Why `nativeStart` is Asynchronous
//!
//! Tor bootstrap can take tens of seconds, especially over censored networks using pluggable
//! transports. Config/auth file reads and startup setup are synchronous in `nativeStart` before
//! it spawns the dedicated native engine thread; keep that JNI call on the service worker.
//!
//! ## Thread Safety
//!
//! - JNI entry points are wrapped in `catch_unwind` to prevent panics from crossing the
//!   FFI boundary (Rust 1.81+ aborts the process otherwise).
//! - **Single engine slot.** One engine per process: a start while running or stopping is refused.
//!   JNI entry points are synchronous and guarded by `std::sync::Mutex` that is never held across
//!   `.await` points. During detached `onReady`/`onFailed` delivery for the current engine
//!   generation, starts from other threads throw `IllegalStateException`; same-thread reentrant
//!   start/stop is allowed, while stale callback thread stops are ignored.
//! - The callback runs on Tokio worker threads; `onProgress` and `onBlocked` are non-terminal
//!   and must not block or stop the engine. `onReady` and terminal `onFailed` are dispatched on
//!   separate detached callback threads; the failed-event callback waits for the engine thread
//!   to join before dispatch.
//!
//! For the embedding walkthrough (config layout, Gradle wiring, multi-process caveats) see
//! [`docs/android/embedding.md`](../../docs/android/embedding.md); for a known descriptor-
//! timeout regression on Android, see
//! [`docs/android/known-issues/android-bridge-bootstrap-regression.md`](../../docs/android/known-issues/android-bridge-bootstrap-regression.md).
//!
//! ## Resource Cleanup
//!
//! On shutdown, the engine:
//! 1. Drops the `TorTunnel`, which terminates PT child processes.
//! 2. Sleeps 500ms to allow arti's reactor to release its state directory lock.
//! 3. Exits the thread and notifies `nativeStop` via a channel.
//!
//! This ensures the state directory lock is released before the next start, avoiding
//! "state directory is in use" errors.
//!
//! ## Local SOCKS5 Authentication
//!
//! The SOCKS5 listener started by `nativeStart` shares the exact same RFC 1929
//! USERNAME/PASSWORD authenticator (`auth::AuthState`, Argon2id + HMAC success cache) as the CLI
//! (`apps/socks5-proxy`) — see `docs/guide/auth.md` for the full design. Resolution happens once,
//! synchronously, inside `nativeStart` (step 7a below), *before* the engine thread is spawned:
//!
//! 1. `cfg.auth.enabled == false` → anonymous NO_AUTH, logged at `info`.
//! 2. Otherwise resolve the users-registry path: `cfg.auth.users_file` if non-empty, else
//!    `auth::UsersConfig::resolve_path(configPath)` (same directory + filename stem as
//!    `configPath`, `.users.ktav` suffix — identical convention to the CLI).
//! 3. Load that file with `auth::UsersConfig::load` (a missing file loads as an empty
//!    registry). An empty or missing registry with `auth.enabled == true` causes a
//!    `java.lang.RuntimeException` startup failure before the engine thread is spawned.
//!    Otherwise build `auth::AuthState::build_persistent` and require USER/PASS.
//!    Anonymous NO_AUTH is permitted only when `auth.enabled == false`.
//!
//! Every branch above logs its decision — this proxy never silently falls back to an
//! unauthenticated listener. The resulting `Option<Arc<AuthState>>` is threaded through
//! `engine::engine_main` → `engine_async` → `accept_loop`, cloned once per accepted connection,
//! and handed to `socks5_proto::accept` through `AuthStateVerifier`. The same port also
//! accepts HTTP CONNECT, using Basic credentials when users are configured. One absolute
//! 30-second deadline covers detection, authentication and framing for both protocols;
//! global `block_onion` applies before egress, except to accounts with `allowed_onion`, and tunnel success follows a real Tor connect.

mod android_log;
mod callback;
#[path = "engine/engine.rs"]
mod engine;

use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use anyhow::Context;
use auth::{AuthState, UsersConfig};
use bridge_store::BridgeStore;
use engine::{EngineHandle, EngineStatus};
use jni::objects::{JClass, JObject, JString};
use jni::sys::{jint, jstring};
use jni::JNIEnv;
use proxy_config::{Config, Loaded};
use std::sync::Arc;
use std::sync::OnceLock;
use tracing::{error, info, warn};

/// Global engine slot. Accessed via `OnceLock::get_or_init` for lazy initialization.
/// Uses `std::sync::Mutex` (not Tokio's) because JNI entry points are synchronous.
static ENGINE: OnceLock<Mutex<EngineSlot>> = OnceLock::new();

/// State of the single engine slot. The invariant: the slot may only leave
/// `Running`/`Stopping` for `Idle` after the engine thread has been joined
/// (proven dead), so a live old thread and a newer engine can never coexist.
#[derive(Debug)]
pub(crate) enum EngineSlot {
    /// No engine. A start may proceed.
    Idle,
    /// An engine thread is running.
    Running(EngineHandle),
    /// A stop has been signalled but the thread is not yet proven finished.
    /// `Some(handle)`: the wait ended in a timeout (or no wait ran yet) and
    /// the handle is parked for a follow-up `nativeStop` to re-wait on.
    /// `None`: a `nativeStop` is *right now* waiting on the checked-out
    /// handle (`mpsc::Receiver` is not `Clone`, so the wait needs ownership);
    /// starts and further stops are refused either way.
    Stopping(Option<EngineHandle>),
}

static ENGINE_GENERATION: AtomicU64 = AtomicU64::new(0);

/// Issue the generation id for a new engine start. MUST be called before the
/// engine thread is spawned so the fresh thread can never observe a stale
/// global generation and wrongly skip its own side effects.
pub(crate) fn next_engine_generation() -> u64 {
    ENGINE_GENERATION.fetch_add(1, Ordering::SeqCst) + 1
}

pub(crate) fn current_engine_generation() -> u64 {
    ENGINE_GENERATION.load(Ordering::SeqCst)
}

/// Global engine status. This is what `nativeGetStatus` reads.
static STATUS: OnceLock<Mutex<EngineStatus>> = OnceLock::new();

/// One-time initialization guards for process-wide setup.
static CRYPTO_PROVIDER_INSTALLED: OnceLock<()> = OnceLock::new();
static TRACING_SUBSCRIBER_INITED: OnceLock<()> = OnceLock::new();

/// Get or initialize the global status, defaulting to `EngineStatus::Off`.
fn get_status() -> &'static Mutex<EngineStatus> {
    STATUS.get_or_init(|| Mutex::new(EngineStatus::Off))
}

/// Get or initialize the global engine slot, defaulting to `EngineSlot::Idle`.
pub(crate) fn get_engine() -> &'static Mutex<EngineSlot> {
    ENGINE.get_or_init(|| Mutex::new(EngineSlot::Idle))
}

/// Path to the small file that carries "bridges known to be carrying traffic right now"
/// between processes, next to the config -- same `<stem>.<suffix>` convention as
/// `BridgeStore::resolve_path`'s `<stem>.alive-bridges.log`.
///
/// This used to be a plain in-memory static, which is wrong for what it's used for:
/// `XorbotService` runs in `android:process=":tor"`, a separate Android process from the UI
/// (`XorbotActivity` has no process override), and each process gets its own independent copy
/// of the loaded native library's statics. The engine thread published to *its* process's copy;
/// `nativeGetActiveBridges` called from a UI fragment read a different, permanently-empty copy
/// in the *main* process -- so the bridge-status sheet said "not connected" no matter how many
/// bridges the engine had actually warmed. Every other cross-process getter in this file
/// (bridge stats, source stats, healthy bridges) already reads a file next to the config for
/// exactly this reason; this makes active-bridges consistent with them instead of the one
/// in-memory exception.
fn active_bridges_path(config_path: Option<&std::path::Path>) -> std::path::PathBuf {
    match config_path {
        Some(cfg) => {
            let dir = cfg.parent().unwrap_or_else(|| std::path::Path::new("."));
            let stem = cfg
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "tor-socks5".to_string());
            dir.join(format!("{stem}.active-bridges"))
        }
        None => std::path::PathBuf::from("tor-socks5.active-bridges"),
    }
}

/// Monotonic per-process sequence for temp-file names (unique per live writer).
static ACTIVE_BRIDGES_SAVE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Publish the bridges known to be carrying, or `&[]` to clear on teardown.
///
/// Best-effort: a write failure here must not fail engine startup/shutdown over what is purely
/// a UI signal -- nothing inside the engine reads this back.
///
/// Written through `persist_lock`: lock-owned temp + atomic rename, so a reader (or a crash
/// mid-write) never sees a truncated file. Stale temps from crashed writers are cleaned first.
pub(crate) fn set_active_bridges(
    config_path: Option<&std::path::Path>,
    bridges: &[bridge_line::BridgeLine],
) {
    let joined = bridges
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    let path = active_bridges_path(config_path);
    // Drop temps left behind by crashed writers before creating our own.
    persist_lock::cleanup_temp_files(&path);
    let seq = ACTIVE_BRIDGES_SAVE_SEQ.fetch_add(1, Ordering::Relaxed);
    let write = || -> std::io::Result<()> {
        let mut guard = persist_lock::TempFileGuard::create(&path, seq)?;
        guard.write_all(joined.as_bytes())?;
        guard.rename_into_target() // atomic publish; Drop removes the temp on error
    };
    if let Err(e) = write() {
        warn!(path = %path.display(), error = %e, "could not persist active bridges");
        return;
    }
    // A warm-up or watchdog write can land after teardown removed the snapshot.
    let closed = closed_snapshot()
        .as_ref()
        .is_some_and(|(generation, closed)| {
            *generation == current_engine_generation() && *closed == path
        });
    if closed {
        remove_snapshot(&path);
    }
}

/// Snapshot closed by the latest teardown: engine generation and file path.
static CLOSED_SNAPSHOT: Mutex<Option<(u64, std::path::PathBuf)>> = Mutex::new(None);

fn closed_snapshot() -> std::sync::MutexGuard<'static, Option<(u64, std::path::PathBuf)>> {
    CLOSED_SNAPSHOT.lock().unwrap_or_else(|p| p.into_inner())
}

/// Remove the snapshot for `generation` and keep its late writers from
/// republishing it. The guard is not held across filesystem calls.
pub(crate) fn close_active_bridges(config_path: Option<&std::path::Path>, generation: u64) {
    let path = active_bridges_path(config_path);
    *closed_snapshot() = Some((generation, path.clone()));
    remove_snapshot(&path);
}

fn remove_snapshot(path: &std::path::Path) {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => warn!(path = %path.display(), error = %e, "could not remove active bridges file"),
    }
}

/// Helper: update the global status.
/// Poisoning-tolerant: a panicked holder must not brick status updates forever.
fn set_status(status: EngineStatus) {
    *get_status().lock().unwrap_or_else(|p| p.into_inner()) = status;
}

/// Helper: install the rustls crypto provider (idempotent).
fn ensure_crypto_provider() {
    let _ = CRYPTO_PROVIDER_INSTALLED.get_or_init(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// Helper: initialize the tracing subscriber (idempotent, uses config log settings).
///
/// `nativeStart` may be called many times over the life of an Android
/// process (start/stop cycles), but `tracing::subscriber::set_global_default`
/// (which `tracing_subscriber::fmt()...try_init()` calls under the hood)
/// panics on a second call — the `OnceLock` below ensures the subscriber
/// is installed exactly once per process, regardless of how many times
/// `nativeStart` runs. See [`android_log`] for where the records actually
/// go (`logcat` on Android, `stderr` on host builds).
fn ensure_tracing_subscriber(cfg: &Config) {
    let _ = TRACING_SUBSCRIBER_INITED.get_or_init(|| {
        android_log::init(cfg);
    });
}

mod chains;
#[path = "jni/jni_bridges.rs"]
mod jni_bridges;
#[path = "jni/chains/jni_chains.rs"]
mod jni_chains;
#[path = "jni/jni_engine.rs"]
mod jni_engine;
#[path = "jni/health/jni_health.rs"]
mod jni_health;
#[path = "jni/manage/jni_manage.rs"]
mod jni_manage;
#[path = "jni/jni_verify.rs"]
mod jni_verify;
mod manage;
mod pt_reap;

pub use jni_bridges::*;
pub use jni_engine::*;
pub use jni_health::*;
pub use jni_manage::*;
pub use jni_verify::*;

#[cfg(test)]
mod lib_tests;
