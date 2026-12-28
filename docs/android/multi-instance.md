# Multi-Instance Tor (Android)

Run N independent Tor clients on one Android device, one per private process. Each instance is fully independent: its own config, state, listen port and credentials. There is **no** shared ingress, no shared cookies, no control port, and no reconnect/crash-isolation guarantees — if an instance dies, it stays dead until the app starts it again.

## Process model

- **One Android `Service` per instance**, `android:exported="false"`, `android:process=":tor0"`, `:tor1`, … `:torN`.
  - Private processes (not `isolatedProcess` / isolated UID): each instance needs its own writable state directory and its own native library access.
  - Each `:torN` process hosts exactly one Tor runtime.
- **No crash-isolation or auto-recovery guarantees.** Process death kills that instance's circuits and state. Restart means a full `nativeStart` cycle with a fresh generation.

## Binder (app responsibility)

- The Binder interface is entirely the app's responsibility; the native runtime only reports via `nativeGetStatus` (global engine status string) and `nativeGetHealth` (watchdog health) — these are the status getters; the bridge helpers (`nativeGetHealthyBridges` &c.) are diagnostics, not status.
- The app **mints a generation tag per `nativeStart`** and stamps it (together with the instance/slot) on all status/callback traffic for that run.
- Poll `nativeGetHealth` / `nativeGetStatus`; do not rely on callbacks as the source of truth.
- A reply carrying an old generation is **stale**: ignore it without treating the (new) engine as stopped.

## Native API (unchanged)

- `nativeStart(configPath, callback)` — `configPath = <instance>/config.ktav`; state is written to the sibling `arti-data` directory.
- `nativeStop`
- `nativeGetHealth`, `nativeGetStatus`
- `nativeNotifyNetworkEvent`

No per-instance parameters are added; separation comes from process + config file, not API changes.

## Egress and per-instance proxy

- **Each config has a distinct loopback listen port and its own local users** (distinct username/password per instance). There is no global/shared entry point.
- `pre_proxies` is an **optional outbound proxy per instance** — a chain in front of Tor's own egress (e.g. a SOCKS/HTTP proxy upstream). When used, each instance's `pre_proxies` entry carries a **distinct username/password** for that proxy. It is not an ingress point for app traffic.
  - Syntax: **exactly one** `pre_proxies` list member — `127.0.0.1:PORT` or, with RFC 1929 credentials, `127.0.0.1:PORT|USERNAME:PASSWORD` (loopback only; `socks5` or `http` wire protocol).
- **Bridges/PTs:** `bridges.auto_fetch = false`; provide explicit `obfs4`/`webtunnel` bridge lines or use relays. Launch PT binaries explicitly with `TOR_PT_BINARY=<applicationInfo.nativeLibraryDir>/libpt-helper.so`, alongside the extracted `libtorsocks5.so`.

## Per-instance isolation

- **Config and state:** `config.ktav` per instance, state in the sibling `arti-data` directory. Never share state between instances.
- **Ports and auth:** distinct loopback listen port + distinct local-user credentials per instance; recorded per instance so the app knows which endpoint serves which traffic.
- **Duplicated cost:** each instance downloads and maintains its **own consensus and microdescriptors** and builds its own circuits — bandwidth and CPU cost scales roughly linearly with N. Accept this explicitly; do not attempt to share consensus state between processes.
- **Memory estimate (provisional, not measured):** budget ~15–30 MiB PSS per instance. Basis: per-instance arti client runtime — consensus + microdescriptor state, SOCKS5/HTTP listener, tracing, and per-process overhead. cost scales roughly linearly with N. This is an estimate — measure with **PSS via `dumpsys meminfo <process>`** (not RSS) per `:tor0…:torN` after warm-up, since shared pages inflate naive readings.
- **Phone checks / validation checklist:**
  - Keep the engine running. Stop the upstream proxy, then repeat with a proxy that refuses CONNECT. Capture traffic from the engine and helper during bootstrap and recovery; neither may dial a relay, bridge or DNS resolver directly.
  - Poll `health`/`status` and ignore stale-generation replies; verify the new engine is not wrongly treated as stopped because of a stale reply.
  - Observe **no direct egress** from the affected path, **including DNS** (no plaintext DNS leaks when the instance is down).
  - Stop one instance; verify **the other instances keep working** unchanged (independence, not shared fate).

## Checklist

1. N services, `exported=false`, `android:process=":torN"`; no crash/reconnect guarantees.
2. Binder owned by the app; generation tag minted per `nativeStart`.
3. `nativeStart(<instance>/config.ktav, callback)`; state in sibling `arti-data`.
4. Per-instance distinct loopback listen port + local users; `pre_proxies` = optional per-instance outbound proxy with distinct proxy credentials.
5. `bridges.auto_fetch=false`; explicit obfs4/webtunnel or relay; `TOR_PT_BINARY=$nativeLibraryDir/libpt-helper.so`.
6. Accept duplicated consensus/runtime per instance; ~15–30 MiB PSS per instance is a provisional estimate (not measured) — verify via PSS `dumpsys meminfo`; kill/stop-one checklist with DNS leak check.
