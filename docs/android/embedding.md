# Embedding tor-socks5 in an Android app

The `packages/android-ffi` crate builds `libtorsocks5.so`, a JNI library that
runs the Tor SOCKS5/HTTP CONNECT proxy inside an Android app process. The JNI
symbol contract lives in the crate's module documentation
([`packages/android-ffi/src/lib.rs`](../../packages/android-ffi/src/lib.rs));
this page is the embedding walkthrough.

## JNI methods

Java class: `org.torproject.android.service.TorSocks5Bridge`

```java
public static native void nativeStart(String configPath, BootstrapCallback callback);
public static native void nativeStop();
public static native String nativeGetStatus();
public static native void nativeNotifyNetworkEvent(int event);
public static native String nativeGetHealth();
public static native String nativeTakePrunedBridges();
public static native String nativeTakeAutoFetchedBridges();
public static native String nativeTakePrunedBridgesForPath(String configPath);
public static native String nativeTakeAutoFetchedBridgesForPath(String configPath);
public static native String nativeGetHealthyBridges(String configPath, int limit);
public static native String nativeGetActiveBridges(String configPath);
public static native String nativeGetBridgeStats(String configPath);
public static native void nativeNoteBridgeSource(String configPath, String label, String lines);
public static native String nativeGetProvenBridges(String configPath, int limit);
public static native String nativeGetSourceStats(String configPath);
public static native String nativeRefreshBridges(String configPath);
public static native String nativeProbeBridgeTransport(String configPath, String transport);
public static native String nativeProbeBridges(String configPath, String transport, BridgeProbeCallback callback);
public static native String nativeGetDnsHints(String bridgeLines);
public static native void nativeVerifyBridges(String configPath, String bridgeLines, String ptBinaryPath, BridgeCheckCallback callback);
public static native void nativeCancelVerify();
public static native String nativeManage(String request);
```

`nativeStart` performs synchronous config/auth file reads and setup before spawning the engine thread, so it is not purely nonblocking; call it off the main thread. Bootstrap `onReady` and terminal `onFailed` run on separate detached callback threads. Ordinary pre-exit `onFailed` delivery waits for the failed engine thread to join. The fatal Tor protocol-mismatch `onFailed` is only a notification: Arti will exit the process shortly, so it is nonretryable and does not release the engine slot; do not call `nativeStop`/`nativeStart` as recovery—upgrade Arti and restart the process. During detached `Ready` or `Failed` delivery of the current generation, a `nativeStart` from another thread throws `IllegalStateException`; reentrant start from the callback thread is allowed after ordinary failure only. A reentrant `nativeStop` is allowed on the current generation; a stale callback thread's stop is ignored so it cannot stop a newer engine. `onProgress` and `onBlocked` are non-terminal and must not block or stop the engine. Use the service worker for JNI calls and callback handling.

Pruned and auto-fetched bridge queues are independently persisted per config path, deduplicated, bounded to 512 entries, and drop the oldest entry when full. Legacy no-argument drains use the last started config path; drain them after successful start. The `...ForPath(String)` methods explicitly select a config and can drain queued entries across process restarts. When shutdown cancels acquisition of the pruned handoff lock, the corresponding probe round is not saved and no pruned entry is queued. A successful save and queue publication are two separate writes, not crash-atomic: a crash between them can persist one without the other.

- `nativeStop` is idempotent. On the 10-second shutdown timeout the engine
  handle stays parked in the slot (`Stopping`) and `nativeStart` is refused
  until the stop resolves; once the engine thread has finished, the next
  `nativeStart` joins it and reclaims the slot before accepting a new start. A
  process restart is only needed if the engine thread is genuinely wedged.
  Normal teardown removes the active-bridge snapshot without waiting on its
  temp-file lock; `nativeGetActiveBridges` then treats the file's absence as
  empty.
- `nativeGetStatus` returns one of `"Off"`, `"Starting:N"`, `"On:ADDR"`,
  `"Stopping"`, `"Error:MESSAGE"`; it never throws (`null` + log on error).
- `nativeNotifyNetworkEvent(event)`: `0` = device woke up (screen on, left
  idle), `1` = the default network changed or came back. Returns at once,
  repeats coalesce, ignored unless the engine is `On`. Call it from the screen,
  idle-mode and default-network callbacks.
- `nativeGetHealth()` returns `"ok"`, `"checking"`, `"recovering"`, `"failed"`,
  or `null` when the engine is not running (`"checking"` while starting).
  `"failed"` means rebuilding the channels did not help: call `nativeStop`, then
  `nativeStart`. A wake-up probes for 10 s, then resets the channels; a network
  change resets at once; after a reset probes repeat for 40 s before `"failed"`.
  The engine also detects its own sleep (over 60 s) and treats it as a wake-up;
  a recovery that sleep interrupted starts over.
- `nativeManage(request)` makes one call to the management server (mcp-jack, see
  [mcp-jack.md](../mcp-jack.md)) of a tor-socks5, netivri or resocks5 installation. It
  blocks for the network and needs no running engine. The request is JSON:
  - `{"op": "new_key"}` makes a key pair: `key` (private), `public_key`, `kid`;
  - `{"op": "read_credential", "text": …}` reads a credential file of
    `tor-socks5 mcp-jack add --url` or `netivri mcp-jack add` and gives `url`,
    `audience`, `public_key` and `key`. With `"key"`, a private
    key from `new_key`, `text` is instead the answer of `mcp-jack import`, which
    registers the public key on the server and holds no secret; the `client.json`
    of resocks5 with the content of its key file is read the same way;
  - `{"op": "enroll", "server": …, "invite": …, "name": …}` registers the key
    with a one-time invite;
  - `{"op": "whoami" | "tools", "server": …}`;
  - `{"op": "call", "server": …, "tool": …, "arguments": {…}}`.

  `server` holds `url` (`http://host:port/mcp-jack`), `audience`, `public_key` of
  the server, the private `key`, and `route`: `"direct"` or
  `{"socks5": {"port", "username", "password"}}` for Tor's local proxy, which
  also resolves the name. There is no default route and no fallback from one to
  the other. `timeout_ms` (default 30000) limits each round trip. Calls are
  always encrypted end to end.
  The answer is `{"ok": …}` or `{"error": {"kind", "message"}}`, with the kinds
  `input`, `unreachable`, `not_admitted`, `untrusted` (not the pinned server, or a
  wrong clock), `refused`, `tool`, `failed` and `internal`. The caller stores the
  private key; the library never logs it.
- `nativeChains(request)` runs proxy chains for the app: one SOCKS5 listener on a
  loopback port, whose login selects a chain. It needs no running engine. The
  request is JSON:
  - `{"op": "set", "chains": [{"login", "password", "steps": [[uri, …], …]}]}`
    replaces all chains and gives `port`. A step is a group of proxies
    (`socks5`, `http`, `https`) of which one is used; the first step is dialed
    first, the last one is what sites see. Tor's own listener can be a step. A
    chain that did not change keeps its connections, the others are closed;
  - `{"op": "health"}` gives per login `up` and, per step, how many `proxies` it
    has and how many are `alive` (not resting after failures);
  - `{"op": "stop"}` closes the listener and every connection.

  The answer is `{"ok": …}` or `{"error": "…"}`. A chain without a working path
  fails the connection and is never bypassed. Credentials are not logged.
- `nativeGetStatus`, `nativeRefreshBridges`, and `nativeGetDnsHints` use process-local
  state. They are not shared across Android processes. Bridge-store getters (healthy,
  active, stats, proven, and source stats) read config-adjacent files and work cross-process.

## Bootstrap callback

```java
interface BootstrapCallback {
    void onProgress(float fraction, String statusText); // (FLjava/lang/String;)V
    void onReady();                                     // ()V
    void onBlocked(String reason);                      // (Ljava/lang/String;)V
    void onFailed(String error);                        // (Ljava/lang/String;)V
}
```

Each bootstrap event attaches the invoking thread to the JVM and detaches after dispatch. `onReady` and ordinary pre-exit `onFailed` are emitted on separate detached callback threads; ordinary failure delivery waits for the engine thread to join. Fatal Tor protocol-mismatch `onFailed` is a nonretryable notification before Arti exits the process; it does not join or release the live engine slot, and delivery may overlap an already-running callback. Its fatal `Error` persists through shutdown. It is delivered at most once, and recovery requires upgrading Arti and restarting the process. Non-terminal progress/blocked callbacks must remain nonblocking and must not stop the engine.

`Verification callback interface:`

```java
interface BridgeProbeCallback {
    // On the calling thread, after every bridge; false ends the check.
    boolean onProgress(int done, int total, int alive);
}

interface BridgeCheckCallback {
    void onBridgeChecked(String bridgeLine, boolean reachable, long latencyMs, String error); // (Ljava/lang/String;ZJLjava/lang/String;)V
    void onCheckComplete(); // ()V
}
```

`onCheckComplete` is the verification completion signal. It may be delivered synchronously on the JNI caller thread, before `nativeVerifyBridges` returns, when arguments are invalid after callback capture, another batch is already admitted, or worker-thread spawn fails. Once admitted, individual checks may run in parallel on several native bridge-check threads, and `onBridgeChecked` may also be invoked on the batch coordinator for immediate verdicts (e.g. cache hits or already-known results); callbacks have no UI affinity and no ordering guarantee. `onCheckComplete` is delivered on the batch coordinator after all workers join. Treat the callback as thread-agnostic and thread-safe; it may be called inline during the JNI call. Only one verification batch may run per process; cancel it with `nativeCancelVerify()`. `onBridgeChecked` receives a null `error` on success and zero `latencyMs` on failure.

## Process limitations

- **Separate `:tor` process.** The engine service typically runs in
  `android:process=":tor"`, a different process from the UI. Each process gets
  its own copy of the native library's statics, so no in-process getter is
  shared across processes.
- **Cross-process state goes through files** next to the config, e.g.
  `<stem>.active-bridges`, bridge stats and health stores. The UI process must
  read these files (via the JNI getters), not process-local memory; calling a
  getter from the wrong process reads a permanently-empty copy.
- **Single engine slot.** One engine per process: a start while running or
  stopping is refused. JNI entry points are synchronous and guarded by a
  `std::sync::Mutex` that is never held across `.await` points. During detached
  `onReady`/`onFailed` delivery of the current generation, a start from another
  thread throws `IllegalStateException`; reentrant calls on that callback thread
  are allowed. A stale callback thread's `nativeStop` is ignored.
- **Bridge-store reads and verification scratch.** A bridge-store read failure
  from the UI is logged directly to logcat as a warning. Verification scratch
  batches are removed on normal cleanup; unmarked scratch directories are
  retained by the conservative stale-scratch sweep. Lock acquisition waits are
  stop-aware, but disk I/O itself is not preemptible by cancellation. The Tor state
  directory must not be shared by concurrent engine processes; its lock is held
  for the lifetime of the engine.
- **Pluggable transports** require `TOR_PT_BINARY` to point at the PT
  executable before `nativeStart`; the PT is re-exec'd by the library itself.
- **Bridge sources:** a fresh config gets the updated default sources. Existing configs
  retain custom source entries; only the two retired defaults are filtered out and the two
  moved default URLs are replaced. Cold-start rescue still fetches directly outside Tor.
- **Build:** `cargo ndk -t arm64-v8a build --locked -p android-ffi`.
- **Pre/post proxy pools** on Android: post pools are served fully (global and
  per account); pre routing supports one global endpoint only — see
  [README §Pre/post proxy pools](../../README.md#pre-post-proxy-pools).

## Known issues

- [Fresh bridges stop bootstrapping after a binary update](known-issues/android-bridge-bootstrap-regression.md)
  — descriptor-fetch timeout masked as `Programming error`; fixed with a longer,
  retryable timeout.
