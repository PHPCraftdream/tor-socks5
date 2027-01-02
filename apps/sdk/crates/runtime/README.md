# tor-socks5-runtime

The internal runtime module tree of the `tor-socks5` proxy binary — Tor bootstrap setup, bridge maintenance (ranking, channel probes, candidate pooling), bridge store writing, circuit verification, warming, fetch merging, conn health counters and the Tor watchdog — moved as-is out of the binary (SDK-6, docs/plans/sdk-coverage-plan.md). Behavior-neutral: the binary links this crate and keeps its own CLI/server/commands code.

Not published: the release artifact is the single `tor-socks5` package; consumers take the facade by git. The public surface is the Tor client API of SDK-9 (see below); the bridge health writer and observation layer (SDK-7) and the bridge manager (SDK-8, see below) are also open.

The `test-seams` feature is dev-only: it is enabled solely through consumers' dev-dependencies so tests in other crates can drive the same internal seams the binary's tests use (R10). Never enable it in default/full builds.

## Tor client API (SDK-9)

The SDK-9 step opens the Tor client surface of this crate. Everything below
is public now:

- `tor_setup` — builds arti `Settings` from the ktav config file with
  `build_tor_settings(cfg, config_path)`. It probes bridges, can fall back to
  the preferred pool and the optional `<stem>.seeds` file next to the main
  config, updates the health store and prunes dead bridges.
  `build_tor_settings_with_pt(cfg, config_path, pt)` takes the
  pluggable-transport binary as an argument; `arti_base_dir` and
  `restricted_owner_settings`/`validate_owner_routes` cover the state dir
  and the owner-routing relatives.
- `pt` — the pluggable-transport entry point, `PtBinary`. `Environment` (the
  default) resolves a non-empty `TOR_PT_BINARY` env override first, and only
  then falls back to spawning the process's own executable, which
  busybox-dispatches on `TOR_PT_MANAGED_TRANSPORT_VER`. That executable
  fallback is rejected in the managed PT mode; `Explicit(path)` is the dispatcher of the embedding host, such as this
  repository's `apps/pt-helper` build. The path's existence is not checked
  here — arti validates it later and reports `TorError::InvalidPt`. Producers
  started by the bridge manager retain the chosen policy for that manager's
  lifetime in `BridgeManagerConfig`; converting plain `Settings` uses
  `PtBinary::Environment`, preserving the CLI policy. To preserve an explicit
  dispatcher, construct `BridgeManagerConfig { settings, pt_binary:
  PtBinary::Explicit(path) }` with the same policy used for settings.
  `Environment` is a policy, not a resolved-path/environment snapshot;
  resolution occurs when a producer needs the PT binary. Before SDK-14, the
  main path built settings with the default `Environment` policy and separately
  resolved PT for verifier work; SDK-14 carries that policy into maintenance,
  verifier and webtunnel-admission producers consistently. Standalone
  `fetch_bridges` remains outside the manager and uses
  `FetchBridgesParams.pt_binary` for its PT policy.
- `tor_watchdog` — the live-client handle (`TorHandle`), the health reading
  (`TorHealth`, including `last_success_secs` and `attempt_count`), the
  bridge-refresh signal (`BridgeRefresh`) and the watchdog spawns:
  `spawn_tor_watchdog` returns `None` when disabled or a `WatchdogRun`
  whose `join` is joined at shutdown and whose `status` is a
  `tokio::sync::watch::Receiver<WatchdogStatus>` (checks started,
  consecutive heal failures, the last `HealOutcome` — `Healed` only after a
  canary-verified reconnect; production retains no canary target, so an
  unverifiable heal publishes `Unverified`, counts as a failed heal if no
  subsequent successful connect arrives before the next eligible tick
  (engaging the extended cooldown), and a fresh successful connect clears
  it);
  `spawn_bridge_failover_watchdog` for the soft-failover signals;
  `classify_and_record`, which also classifies `NoPath` and post-proxy
  failures so they do not reset healthy channels.
- `TorHandle::new_with_settings(tunnel, &settings)` wraps the bootstrapped
  client and initializes the handle's active bridge set from those settings.
  Bridge verification filters due candidates against that active set. Use this
  constructor when settings are available; `TorHandle::new(tunnel)` does not
  seed the set. The embedded server and SDK Tor/onion-host examples use the
  settings-aware constructor.
- `conn_health` — `ConnHealthCounters` with windowed
  `ConnHealthSnapshot`s via `snapshot_and_reset()`, the error/stage kinds
  (`ConnErrorKind`, `ConnStage`), the pending-connection guard and the
  optional periodic logger (`spawn_conn_health_logger`, which takes a
  `CancellationToken` and passes it through to the exported
  `run_conn_health_logger` future).

Restart contract (plan decision D5): what this surface opens is one live Tor
client per process; sequential stop-then-start works. Concurrent clients or
restart-in-parallel are not supported.

The bridge health writer and the guard-observation layer (SDK-7) are part of
the facade's `runtime` module too; the bridge manager (SDK-8) — see below.

## Bridge manager (SDK-8)

The SDK-8 step opens the bridge manager: one handle owning the runtime's
background bridge producers, plus the `bridges fetch` core as a library
function.

- `bridge_manager::start(handle, config_path, cfg, observations, config)`
  accepts `BridgeManagerConfig` (or `Settings`, which converts to the
  `PtBinary::Environment` default), spawns the producers the binary would
  spawn — `bridge_maintenance`, plus `bridge_warmer` and `bridge_verifier`
  when the pre-endpoint branch is not active (there only maintenance runs,
  and the same warning is logged) — and returns a `BridgeManagerHandle`:
  `token()` (the cancellation token driving every producer),
  `status()`/`subscribe()` (`BridgeManagerStatus` via a
  `tokio::sync::watch`: producer names and whether shutdown happened) and
  `shutdown().await`, which cancels the token and awaits every producer so
  in-flight work (probe batches, store writes) lands. Dropping the handle
  cancels its token and aborts the producer tasks it still owns; before
  SDK-14, main's `Drop` only cancelled the token, leaving dropped joins
  detached. A cancelled `shutdown()` future likewise aborts joins not yet
  completed. The transitional hidden APIs `start_for_server` and `into_tasks`
  were replaced by `start_with_parent_token` and
  `transfer_tasks(&mut Vec<JoinHandle<()>>)` hands task ownership to the
receiving owner.
- `bridge_manager::fetch_bridges(cfg, config_path, FetchBridgesParams)` is
  the core of the CLI's `bridges fetch` command. `config_path` is required
  (no `Option`, H13/D-H1): a path to a nonexistent config file is the typed
  `NoConfigFile` error, returned before any file I/O beyond the existence
  check — the SDK never creates a default config file. It bootstraps Tor
  from configured bridges (falling back to the optional `<stem>.seeds` file
  if `use_seeds` is on), refreshes the candidate pool from the configured
  HTTPS sources, optionally probes and promotes candidates
  (`FetchBridgesParams { timeout, count, probe, pt_binary, cancel }`), and
  merges into the config; returns `FetchBridgesOutcome { added, promoted,
  pool_len }` or the typed `FetchBridgesError` (`NoConfigFile`,
  `PreProxies`, `NoBridgeSources`, `Cancelled`, `Other`). Not cancel-safe:
  cancellation is observed at every stage but aborts network I/O and file
  writes mid-way; once the tunnel exists, the 200 ms cleanup tail still
  runs. The CLI wrapper retains config loading, tracing/crypto
  installation and printing. The facade surface checker is deliberately not
  Rust name resolution: it parses a bounded subset of public `use` trees
  (ASCII identifiers, `::`, aliases, nested brace groups, `self`, and globs),
  examines direct paths rooted at the literal `tor_socks5_runtime` crate name,
  and does not follow private aliases or re-export chains.

The watchdog producers (`spawn_tor_watchdog`,
`spawn_bridge_failover_watchdog`) belong to the server tree, not to this
manager; for embedders, `bridge_producers::launch_producers` wires the
bridge-refresh signaling (recovery notifier, `set_needed(auto_fetch &&
preferred_missing)`) and spawns the manager plus both watchdogs into a
caller-owned task vector. Shutdown order for a correct
restart: `shutdown()` first, then `bridge_store_writer::close_global`.

Restart contract (plan decision D5): one live manager per process — the
producers' shared state (writer slot, blocking-worker registry, verify lock,
save counter) is process-wide; sequential stop-then-start works.

## Patched Arti (patch-kit)

This crate reaches Arti through `arti-wrapper`; the workspace builds only
with the vendored forks under `vendor/`, applied by the root
`[patch.crates-io]` (8 crates, see `vendor/README.md`). An application that
links this crate — directly, or through the facade's `runtime` feature —
takes it by git, not crates.io, and **must** carry the `[patch.crates-io]`
block from `vendor/README.md` in its final binary/workspace root. Without
it Cargo silently resolves stock Arti and the local fixes are lost: the
bounded bridge-descriptor fetch, stale-channel termination, PT shutdown
receipt, guard readiness and the Windows saturating-time loop. Verify with
`cargo tree -i tor-dirclient`.
