# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- `tor.exit_country` sends client traffic only through exits of one country (`DE`, `NL`, ...). It is strict: with no usable exit there, connections fail instead of leaving from another country. The country data is built in and adds about 8 MB.
- Android: `nativeProbeBridges` reports every checked bridge while the check runs and can be stopped, keeping what it found so far.

## [0.3.2] - 2026-12-30

The first published build of the 0.3 series: 0.3.0 and 0.3.1 were tagged, but their releases were never published.

### Added

- `mcp-jack import-credential FILE --out CONFIG` turns the one-file credential of `add --url` into the config and seed the client commands take, so a server can be managed from another computer.

### Changed

- The `resocks5-net` requirement is 0.6.1.
- `mcp-jack`: the log tools say that masking is partial, and the whole-file tools that they need an encrypted session.

### Fixed

- Pre-proxy bridge maintenance keeps the configured transport bridges instead of replacing the list with the plain bridges that answered; a pool of transports only is reported as unsupported and left alone.
- The Tor watchdog's readiness check has one deadline and stops on shutdown, no longer resets channels that recovered meanwhile, checks the candidates in turn, and keeps a configured cooldown longer than 30 minutes.
- Android proxy chains: a connection keeps the route that verified its password, recovery probes are bounded and blame a proxy only for its own hop, a login or password too long for SOCKS5 no longer replaces a working chain, and early HTTP data has a deadline.
- Onion identity changes report a key cleanup that failed after the file was written, and it can be retried.
- Saving a loaded configuration without onion services removes them, the config migration publishes a complete backup or none, and resetting a setting that does not exist is refused.
- DNS: after a clock correction a restored cache entry is no longer offered for longer than it has left.
- A statistics row with invalid UTF-8 is discarded instead of disabling statistics and popular prefetch.
- Android: late bootstrap progress no longer turns a ready or stopping engine back into starting; the notice that the Tor network dropped this version no longer waits for the engine to stop; a probe that finishes across a device suspend is discarded; the tunnel is there before the engine reports it is on.
- Login: two first connections racing for one account no longer invalidate pending logins of others, and publishing a changed user list no longer blocks the threads that admit connections.
- CLI: `status` and `start` no longer call the previous server ready while a saved change is being applied; on Unix `stop`, `status` and `restart` reach an instance started from another session; `stop` and `restart` wait out a start or restart in progress; a long state path no longer prevents a start.
- A repeated connection through the same proxy pool no longer rebuilds the pool identity.
- Uninstall refuses while autostart entries of other configs point at the binary; publishing a release refuses surplus assets and checks the packaged archives; a custom mirror needs an explicit version.
- Release: the source archives built on Windows hold the same bytes as on Linux and macOS, so the publish check no longer refuses them, and `Cargo.lock` is checked out with LF so that the Windows build matches it to the commit.
- Windows installer: it no longer depends on `Get-FileHash`, which Windows PowerShell does not find when it inherited the module path of PowerShell 7.

## [0.3.0] - 2026-12-29

### Added

- `mcp-jack import --enable` prepares the management and turns it on, so no config has to be edited. With `--onion` it also makes an onion service that leads to it: no address to enter and no open port. See docs/mcp-jack.md (One command).
- `mcp-jack`: `config_get` lists every setting with its value, for clients that show the settings as a form.
- `mcp-jack`: a listener of the network accepts any host name, so a DNS name or a router may lead to it. On loopback the check stays strict.
- `mcp-jack`: an administrator key now gives full control. `config_set` takes any setting of the main config, `config_file_read` and `config_file_write` read and replace the main, bridges and onion files, and `onion_remove` works remotely. A change the server would not start with is refused before anything is written.
- `mcp-jack import NAME --public-key KEY [--admin] [--url URL]` registers a key that its owner made, so the private half never leaves the client. It prints the connection data as JSON, as netivri does; the Android app reads it.
- `mcp-jack add` and `recover-admin` take `--url`: they then write one credential file with the address, the server key and the client key, which the Android app (and any mcp-jack client) imports. netivri writes the same format.
- `mcp-jack`: the management listener can be reached through an onion service of the same machine, so it needs no open port. See docs/mcp-jack.md (Reach it through Tor).
- `mcp-jack`: `config_apply` puts saved changes of settings, bridges and onion services into effect without a new process. The files are validated first, and a configuration that does not start is rolled back to the last working one, so remote access is not lost. `server_status` reports the outcome.
- Android: `nativeChains` runs proxy chains on the chain engine of `resocks5-net`: a local SOCKS5 listener whose login selects a chain of steps, each a group of SOCKS5, HTTP or HTTPS proxies. A failing proxy is blamed by its step and rested; a chain without a working path fails instead of going direct. See docs/android/embedding.md.
- Android: an account with `allowed_onion` reaches onion addresses while `security.block_onion` is on, as on the server; the app manages servers through such an account.
- Android: `nativeManage` calls the management server (mcp-jack) of a tor-socks5, netivri or resocks5 installation, directly or through Tor: it makes and enrolls a key or reads a credential file (for resocks5 its `client.json` and key file), lists the tools and calls them, always encrypted. See docs/android/embedding.md.
- `security.max_connections` (16 to 4096, default 256): connections served at once by all proxy listeners. One client address can hold three quarters of them.
- Startup warns when a `dns_server.overrides` mask matches every name and so takes all of DNS out of the Tor tunnel.
- `mcp-jack`: `pool_list`, `pool_quarantine` and `pool_release` let an administrator see the health of the pre and post pool proxies of the running server and take one out of rotation or put it back. No credentials are shown and nothing is persisted.
- `mcp-jack`: an optional, off-by-default signed management listener (`mcp-jack.*` keys, endpoint `/mcp-jack`) with status, redacted configuration and log search for enrolled identities, and persisted admin changes to settings, users, bridges and onion services. Identities are managed with `tor-socks5 mcp-jack init`, `add`, `recover-admin` and `info`, plus the forwarded `user-list`, `user-revoke` and `whoami`. See docs/mcp-jack.md.
- The POSIX installer (`install.sh`) adds the install directory to the user's PATH by default: a single marker-commented line is appended to `~/.profile` and `~/.bashrc` (on macOS also to `~/.zshrc`) (tracked as `path-profile=` in the installer's ownership marker, deduplicated on reinstall, rolled back if the installation fails). `--no-path` or `TOR_SOCKS5_NO_PATH=1` opts out; a directory with characters unsafe for a double-quoted line, or an unusable profile skips the edit non-fatally. The installer prints the exact `export PATH=...` command for the current shell whenever the directory is not already there. `--uninstall` removes only the byte-exact line the installer wrote from each managed profile (the rest of the profile is preserved byte-for byte). It stops the running instance first (`<binary> disable --now`, which also removes the per-user autostart registration; the stop has no opt-out); a stop failure — including a legacy binary without the subcommand — aborts the removal. Configuration, licenses of others and all user data are never touched. The Windows installer (`install.ps1`) now adds the install directory to the **user** `PATH` by default too (`-NoAddToPath` opts out), tracking the entry in the ownership marker and reverting only it on `-Uninstall`: a legacy release that runs but exits with code 2 (it predates the `stop` subcommand) is treated as "not running" and removal proceeds, a binary that cannot be launched at all aborts the removal, and a genuine stop failure keeps the binary.
- Onion bridge groups: `bridge_group` and `bridges: N` on a service of the onion services file give the service a Tor client of its own that uses only N of the process's bridges (up to 3 carry circuits at once), so one failing bridge no longer disturbs every service; services with the same group name share the client. The group reads the process client's directory cache and keeps its own guard state and keystore under `arti-data/group-<name>/`. `bridges` defaults to 2. A group's client is supervised: its bridges are claimed from the process's working list before every bootstrap attempt and on every `[watchdog]` tick (a bridge the process dropped is replaced by a free one, never by one another group holds), a failed or stuck bootstrap is retried with a growing pause, and a client with no reachable service is re-created on a set with half of its bridges swapped for free ones (so a set that answers the probe but carries no Tor traffic is left); a shortage of free bridges is warned once, then every 10 minutes while it lasts. Starting one group against real bridges was verified once (its client is ready within seconds on the shared directory cache); re-creating a client and replacing dropped bridges were verified on a test stand with stand-in bridges, while a real bridge failing under a reachable group is not yet verified live. See docs/guide/ops/onion-service.md (Bridge groups).
- `tor-socks5 onion new` and `onion import` take `--bridge-group NAME [--bridges N]` and write `bridge_group` (and `bridges`, when given) into the service's entry, so a service is created in a bridge group without editing the onion services file. The values are checked with the rules the file is read with (`a-z 0-9 _ -` up to 25 bytes; `bridges` 1 to 8 and only with a group) before any key is made or the file touched; without the flags the entry gets no group fields; and `--force` replaces the identity only — an existing group and its `bridges` stay unless the flags state a new one. See docs/guide/ops/onion-service.md (Bridge groups).
- Pre and post proxy pools: `pre_proxies` and `post_proxies` (globally and per account) are arrays of SOCKS5 / HTTP CONNECT endpoints, and one pool may mix both. A post pool keeps each target's registrable domain (eTLD+1) on one member while spreading different sites, tries the other members when one fails, quarantines a member whose proxy keeps failing and re-checks it in the background through Tor; an exhausted pool fails the connection and never goes direct. A pre pool rotates the same way with one Tor client per member (the main client uses the first member that answers a startup handshake check; the others start in the background), is limited to 16 distinct pre endpoints, and rotates only when the path through the pre proxy fails. `users add --pre-proxies/--post-proxies` and `users set-proxies` take one or more endpoints, `none` or `inherit`
- New documentation: `docs/guide/ops/onion-service.md` (publishing a local site through Tor: quick start, key management, vanity mining, security, diagnostics) is bundled as the `tor-socks5 help onion-service` topic; `docs/guide/logging.md` moved to `docs/guide/ops/logging.md`.
- Build now supports the server side of onion services behind the `onion-service` cargo feature (on by default in the CLI, off for Android; no user-facing functionality yet).
- New `tor-socks5 onion` subcommands (`new`, `list`, `show`, `export`, `import`, `remove`) manage onion-service identity keys in the Arti keystore; `new`/`import`/`remove` refuse to destroy an existing address without an explicit confirmation flag.
- Onion service launching from config: a new top-level `onion_services` section (see the canonical reference in `README.md`) starts one onion service per entry and forwards its ports to local `host:port` targets (`ports: [ 80=127.0.0.1:8080 ]`). The keystore is locked against CLI mutations while the server runs.
- `tor-socks5 onion new --vanity PREFIX [--threads N] [--timeout DURATION]` mines a new onion-service address starting with the given base32 prefix (a-z, 2-7, up to 8 chars), printing a measured-speed ETA and refusing searches estimated above 1 hour without an explicit time budget.
- `onion_services.circuit_hops` (2..=4, default 4) sets the total length of the server-side onion-service circuits (Disabled vanguard mode only; HsDir descriptor uploads never drop below 3 hops because HsDirs reject posts from a bridge-adjacent circuit); all enabled services must use the same value. A startup warning notes the anonymity tradeoff below the default.
- `tor.circuit_hops` (2 or 3, default 3) sets the length of the client's onion-service circuits. With `2`, the HsDir, introduction and rendezvous stems drop the middle relay (Disabled vanguard mode only); service stems and Lite/Full vanguard lengths are unchanged. Ordinary exit circuits always stay at 3 hops: exits refuse a 2-hop circuit that starts at a bridge. A startup warning notes the anonymity tradeoff when set to 2.
- Many onion services scale better: the identities of all enabled services are settled up front and the onion services file is rewritten once (services that would have needed a new key recorded do not start if that write fails); services start gradually — at most 4 in their launch phase at once, each holding its slot until it reports running, reachable-but-degraded or broken, for at most 90 s; relaunch attempts go through the same gate, and the 30 s → 5 min retry backoff is spread by ±20 %; forwarding is capped at 256 concurrent streams per service and 512 across all services together; and more than 10 enabled services log a startup warning pointing to the new "Many services" section of `docs/guide/ops/onion-service.md`. The new `tor.guard_spread` key (1..=3, default 1) spreads the circuits of the process over that many primary guards (bridges) via the `guard-n-primary-guards-to-use` consensus parameter, so one bridge failing disturbs only a part of the circuits — meant for censorship circumvention under load, not anonymity.
- `tor-socks5` SDK facade crate (`apps/sdk`, not published to crates.io): one git dependency that re-exports the workspace libraries as modules (`auth`, `config`, `proto`, `acl`, `route`, `probe`, `store`, `verify`, `tor`, `fetch`, `dns`, `persist`), chosen by features. The default set is Tor-free; the Tor features need the Arti patch-kit in the consumer's root `Cargo.toml`. CI checks every feature of the facade, with its surface tests.
- Onion services live in their own file next to the main config, `tor-socks5.onion.ktav` (`<stem>.onion.ktav`), the only source of the services: per nickname the secret `key`, the `address` that key gives, the `ports`, `enabled` and `circuit_hops`. A service without a key gets one at its first start and the file is completed with the key and the address; a stated address that the key does not give stops that service. The Arti keystore is only a copy refreshed at each start (a key an older version left there is adopted, so the address stays). `tor-socks5 onion new` and `import` record the service in the file (`--port ONION=HOST:PORT`, repeatable; without a port the service is created disabled), `list`/`show`/`export`/`remove` work on it, and `.gitignore` covers the file because it holds secret keys.
- **Breaking:** the `onion_services` section is no longer part of the main config. A config that still has it fails to load with the command that converts it, `tor-socks5 config migrate`, which moves the section into the onion services file (keys follow at the first start). An enabled service still needs at least one port; a disabled one may have none yet.
- Onion service startup is now traceable from the log: per service the wait for a launch slot, why the slot was released (`status`, `cap`, `shutdown`) and for how long, the time since the launch on every status line together with the number of failed descriptor uploads, and the whole cause chain of a failed rendezvous handshake (every line of a service carries its nickname); the host logs a progress line every 15 s and one final line with the number of services per state and the median and slowest time to the first status. The "Statuses and diagnostics" section of `docs/guide/ops/onion-service.md` explains the lines and the 5-minute Arti upload limit.

### Changed

- Android: the connection recovers after the phone slept or changed network. New JNI calls `nativeNotifyNetworkEvent` and `nativeGetHealth` (see docs/android/embedding.md); the engine also detects its own sleep. A failed probe is retried within seconds instead of 45 s later, bridge warm-up no longer delays probing, and a channel reset that does not help is reported as `failed` so the app can restart the engine. Verification scratch directories left by older builds are removed at engine start.

- Persistence hardening for guarded data files. Default creation (first run) and
  `service install` preserve an existing bridges file instead of overwriting it with
  defaults. When a sparse existing bridges file is saved, omitted keys that equal the
  built-in defaults are not re-added; the point editor keeps comments best-effort on
  single array appends; a batch removal over an uncommented part may replace that
  part as a whole (even the whole array), while removals touching commented elements
  are cut one at a time; and a layout it cannot handle may be rewritten canonically
  (the saved file always reads back as the saved state). The `config migrate` backup is created with exclusive access and synced before
  the new file replaces the old one. On Unix, new or replaced guarded data files and lock
  files — main config, bridges, users, onion services, DNS history/cache — are
  mode 0600, owned by the writing user; existing SQLite databases, their `-wal`/`-shm`
  sidecars and their locks are tightened to 0600 on open; other legacy files with looser
  modes are unchanged and must be checked manually. Directories must be protected too
  (including Windows ACLs); run the CLI as the service user, on Unix and Windows alike.
  Lock waits: `PathLock::acquire` defaults to 15 seconds; CLI-side saves and the
  production bridge writer wait 60 seconds (`CLI_LOCK_WAIT`); the candidate pool waits
  120 seconds (`POOL_LOCK_WAIT`); the DNS statistics store uses 2 seconds; first-time
  auth provisioning waits unbounded on the registry transaction lock
  (`PathLock::acquire_unbounded`).
  A parent-directory sync failure reported after the rename does not mean the save failed.
- The program no longer rewrites a whole Ktav file when it saves one: for the bridges file, the onion services file, the users file and the main config (at `config migrate`) it edits only the values that changed (`ktav` 0.9's point editing) — a changed value is replaced in place, a new key is appended, a removed key or user is cut out. Best-effort comments survive
single array appends; a batch removal over an uncommented part may replace that part
as a whole (even the whole array), while removals touching commented elements are cut
one at a time; where a lossless edit does not exist, that part is replaced as a whole, and if even that fails the file is written from scratch as before; the saved file always reads back as exactly the state that was saved.
- `ktav` is 0.9.0.
- **Code-structure rule in CI now covers every code file**: at most 1000 lines per
  code file (Rust, Python, shell, PowerShell, C and the other code languages; blank
  lines and comments count) and at most 7 code files directly in a folder (tests are
  code; documentation, manifests, data files and sub-folders are not counted).
  `scripts/code-files.sh` is the single definition of "code file"; `vendor/` is exempt.
  The baselines are gone: the three Python files over the limit (`ci_planner.py`,
  `test_ci_planner.py`, the installer tests) were split into sub-folders
  (`scripts/testing/planner_lib/`, `scripts/testing/planner_tests/`,
  `.github/install/tests/test_install_sh.py` and `test_install_ps.py`), and the lints
  have their own tests (`scripts/testing/lint_tests/`).
- **Breaking:** `pre_socks5` / `post_socks5` (config and users registry) are replaced by the array fields `pre_proxies` / `post_proxies`; the old names and single-value form are rejected at load time. `users set-socks5` is now `users set-proxies`
- **Vendored crates rebased from the Arti 0.43 line to 0.48.0 (arti 2.8.0)**
  (`vendor/`, see its README for the full patch table); `saturating-time`
  0.3.0 → 0.6.0, which now has the lazy limits and the termination fix of the
  Windows limit search upstream. All other local vendor patches carried: dirclient idle-body timeout and Content-Length bound; dirmgr
  descriptor-fetch timeout, pool parallelism/retry, poison recovery and
  sqlite lock classification; chanmgr `terminate_all_channels` and the 45 s
  non-direct channel-build timeout; guardmgr guard-readiness signal, bridge
  recovery corrections and `reset_disabled_guards`; arti-client
  guards-usable readiness, fatal-protocol-error hook, external guard failure
  passthrough, exit-stream retry and `initial_connect_timeout`; circmgr
  opt-in bandwidth floor. None were accepted upstream in 0.48.
  `reset_disabled_guards` is re-scoped as a manual migration handle for old
  persisted state: 0.47 (!4426) made new automatic guard disables
  practically impossible.
- **MSRV 1.89 → 1.92** (workspace and vendored crates).
- `socket2` is pinned at 0.6.5 (required by `tor-rtcompat` 0.48), and the CLI enables the `hazmat` feature of `ed25519-dalek` itself instead of relying on `tor-llcrypto` to enable it.
- `ptrs-gesher` (obfs4/webtunnel PT client, `bridge-line` parser) 0.9.0
  resolves from crates.io; the release targets `tor-*` 0.48, replacing the
  temporary sibling-checkout binding. Executed consumer acceptance of the
  registry build remains outstanding.
- Dependency advisories are now checked in CI (`cargo deny check advisories`, in the license-audit job). The lockfile moves `crossbeam-epoch` to 0.9.21, `ctutils` to 0.4.8, `webpki-roots` to 1.0.12, `plist` to 1.10.3 (`quick-xml` 0.42.0) and `spin` to 0.9.9; four advisories with no usable fix stay ignored in `.github/deny.toml`, each with its reason.
- Documented the git/tag patch-kit for external Arti 0.48 bridge/PT/Windows consumers, including consumer-root and publishing restrictions, exact-version/lockfile guidance, stock defaults and feature opt-ins, and provenance limitations; see `vendor/README.md`. The vendored `arti-client` now gates its `transports()` accessor behind `pt-client` like the field it reads, so the fork compiles without that feature (it failed to, which only a consumer building with default features could notice).
- `resocks5-net` 0.6.0. The inbound server answers a refused HTTP proxy login with 403 when no scheme applies and 400 for a malformed authorization header; a 407 always carries a challenge. A password check cut short by a disconnect keeps its slot until the work ends. `pt-helper` still links 0.5.2 through `ptrs-gesher` 0.10.
- `resocks5-net` 0.5.2 (and the CI SDK checkout `v0.5.2`). Its dial stage timers are now cut to what is left of the total budget, and a tie is reported as the total deadline; the upstream dialer already keeps its stage bounds above the total and reports `Stage::Total`, and the post-proxy and client paths match timeouts regardless of stage, so behaviour is unchanged here. The SDK moves to the `digest` 0.11 crypto generation, the one Arti 0.48 uses; the graph still carries the older generation through `ptrs-gesher` 0.9 (`obfs4`), which goes away once `ptrs-gesher` 0.10 is adopted.
- `ptrs-gesher` 0.10.0 (`lyrebird`, `bridge-line`, and `obfs4`/`webtunnel`/`core` through them). It moves to the crypto generation Arti 0.48 uses, shares Arti's `safelog` 0.10 (so the host's safe-logging policy also governs lyrebird's address scrubbing), and takes `TOR_PT_PROXY` parsing from `resocks5-net`. The graph loses the second `safelog`, `x25519-dalek`, `hkdf`, `aead`, `poly1305` and `itertools` copies; the remaining older crypto versions come from `tor-socks5-auth`, `socks5-proxy` and Arti's own dependencies.
- `hickory-net`/`hickory-proto`/`hickory-resolver` 0.26.3, the fix for RUSTSEC-2026-0487 to 0491 in `hickory-proto` 0.26.1 (panics and memory amplification on malformed DNS data), which the advisory check in CI now reports for any change to the lockfile.
- The vendored Arti crates carry Arti's own `LICENSE-MIT` and `LICENSE-APACHE` (they were missing from the crates.io archives; the standard-text Apache copy is replaced). The files come from the pinned upstream commit through a public mirror, because the official GitLab download answers 403, and are checked against two independent repositories; `vendor/PROVENANCE.md` records the source, blob ids and limits of that check.
- Android: post proxy pools, globally and per account, with the same rotation as the CLI (site stickiness by registrable domain, failover, quarantine and background probes). The account's pool comes from its admitted credential proof, as in the CLI, and a configured post pool never falls back to a direct Tor stream. `pre_proxies` (global or per account) is still refused at start on Android. The pool logic itself moved from the CLI into `arti-wrapper` (`PostPools`, `spawn_post_prober`), which both now use.
- Android: one global pre proxy (SOCKS5 or HTTP CONNECT) through `pre_proxies` with a single member, for plain bridges. The engine makes no connection of its own to bridges in this mode: it skips the reachability probes, the rescue fetch, the warm-up and the background re-probe and circuit verifier, and the app's bridge probe and bridge check refuse to run. A pool of several endpoints, per-account pre routes (another endpoint or `none` next to a global one), pre with pluggable-transport bridges, no explicit bridge, or `bridges.auto_fetch: true` stop the start instead of going direct.
- CI now checks the vendored Arti crates against their pristine crates.io archives (`.github/license/check_vendor_notices.py`, new `vendor-notices` job): archive checksums, that no copyright, license, holder or author line was removed or changed, that every modified or added file carries a change notice, and the blob ids of the delivered `LICENSE-MIT`/`LICENSE-APACHE`. Changes under `vendor/` and to `vendor/PROVENANCE.md` select that job.

### Security

- `ed25519-dalek` 3 for onion keys, so `curve25519-dalek` is only 5.1.1 (RUSTSEC-2026-0620). The keys and addresses stay the same. One copy of `resocks5-net` (0.6.1) instead of two: `ptrs-gesher` 0.10.1 uses it as well.

### Fixed

- Windows: `tor-socks5 stop`, `restart` and `status` work every time; before, the running server understood only the first command after its start.
- With `mcp-jack` on, the proxy starts again after a crash or a power loss. Before, it refused to start until its files were repaired by hand.
- Windows: a program that reads the output of `tor-socks5 start` no longer waits until the server exits.
- The watchdog counts only bridges in use as alive; a remembered bridge outside the working list no longer makes it reset channels.
- DNS queries no longer name this program to the provider, and expired DNS history is overwritten in the database instead of staying in its free pages.
- Android: `onFailed` is called before arti ends the process because the Tor network requires a newer version.
- Authenticated logins no longer stall behind a slow connection. The users registry is polled every three seconds, and each poll, even of an unchanged file, waited for every pending dial while new logins queued behind it and failed after 30 seconds. Admission now never waits; a changed registry applies at once and the reload waits only for the dials admitted before it.
- Android engine: a failed connection is logged by its error kind only; the destination host and port no longer reach the system log.
- Android engine: a connection closed by either side is no longer reported as `data relay failed: Stream not connected`, and bytes sent by the client after the remote ended the stream no longer cut off the rest of the answer. A client that keeps its side open after that is let go after 5 seconds.
- Android engine: arti's own directory upkeep no longer reports the running engine as blocked.
- Android: the engine saves its files again. Every save of the bridge health history and the DNS fallback cache failed with `lock() not supported`, because `std::fs::File::lock` is not implemented for Android; the bridges were ranked by whatever history the last working build had left, and the background circuit check kept picking the same bridges. File locks now go through `persist_lock::file_lock`, which calls `flock(2)` on Android, and a lint rejects the `std` methods elsewhere.

## [0.2.0] - 2026-10-12

**Upgrading from 0.1.0:** the configuration layout changed. Stop the service and run
`tor-socks5 config migrate --config <path>` once; it moves the bridge pool into its own
file, rewrites `pattern` as `patterns`, and keeps the old file as a backup (see the
first section). A config in the old layout is refused at start with a message that
names every difference and this command.

### Changed (breaking: config layout)

- **The bridge pool moved to its own file.** `lines`, `sources` and the health
  thresholds (everything that used to be the `bridges` section) now live in
  `<name>.bridges.ktav` next to the main config, with top-level keys and no
  `bridges.` prefix. The program rewrites only that file as the pool changes, so
  the hand-edited main config is no longer rewritten at run time. A missing file
  means built-in defaults; it is created with defaults on first run.
  `Config::write_bridges` writes the pool alone; `Config::write` writes both.
- **`dns_server.overrides` entries take a list of masks**: `patterns: [*.ru,
  *.рф]` replaces the single-mask `pattern: *.ru`. A lone string under
  `patterns` is read as a one-element list; each mask becomes its own exception
  in list order, sharing the entry's resolver.
- A config in the old layout (a `bridges` section in the main file, or
  `pattern`) is **rejected at start** with an error naming every difference and
  the fix. The new command `tor-socks5 config migrate [--config <path>]` converts
  it: moves the pool into the bridges file, rewrites `pattern` as `patterns`,
  keeps the old file as `<name>.ktav.bak-N`, writes nothing unless the converted
  result is valid, and leaves a config that is already current untouched. Run it
  with the service stopped. `--config` is accepted before or after any
  subcommand.

### Added

- **Several listen addresses.** Comma shorthand `host1,host2:port` for scalar and
  list `listen` and `dns_server.listen` values, with bracketed IPv6 hosts;
  expansion deduplicates addresses keeping the first occurrence, and config
  writeback uses the expanded lists. Binding skips what cannot be bound:
  `AddrInUse`, `PermissionDenied` and `AddrNotAvailable` log a WARN with the
  reason, at least one successful listener (or DNS pair) serves, all failing is an
  error, and other bind errors stay hard failures. Addresses skipped as unavailable
  at startup are retried every fixed 30 seconds; recovered proxy listeners serve
  both SOCKS5 and HTTP CONNECT, and recovered DNS listeners bind an atomic UDP+TCP
  pair. Initially occupied or permission-denied addresses are not periodically
  retried; there are no port seizure or reuse tricks. Retry is server-scoped and
  stops at shutdown. All-failing startup still fails. DNS never serves a half-bound
  UDP+TCP pair; local policy and recursion guards use only successfully bound
  endpoints. Already-bound addresses are not monitored or rebound.
- **DNS query statistics and popular-name refresh.** Persistent, payload-free
  statistics of incoming queries; observed popular name/type/class tuples are
  refreshed at startup and every two hours over the existing routes, with
  foreground headroom. Shutdown drains accepted statistics and publishes the final
  popularity before saving the answer cache.
- **Same-port SOCKS5 CONNECT and HTTP CONNECT** for the CLI and the Android JNI
  listeners (ordinary HTTP forwarding stays unsupported). Framing and protocol
  replies come from `resocks5-net`; consumer wire regressions cover BIND,
  UDP ASSOCIATE, unknown address type and invalid request version in anonymous and
  password modes, using buffered I/O and bounded per-case timeouts.
- **Directory-size rule in CI**: a first-party directory may hold at most 7 entries
  (files and sub-directories together), next to the existing limit of 1000 lines per
  Rust file. `scripts/check-dir-entries.sh` counts what git tracks and runs in the
  new `dir-entries` job; `vendor/` is exempt. Directories over the limit are
  recorded with their current size as a ratchet that can only shrink. The
  application and four package source trees and `docs/` are within the limit; only
  the repository root and `packages/` remain on the list.
- **Documentation moved into sub-directories**: the manuals are in `docs/guide/`
  (`bridges.md`, `webtunnel.md`, `auth.md`, `upstream.md`, `dns-server.md`,
  `service.md`, `logging.md`) and `docs/architecture.md` stays. Design notes, plans,
  Android material and review records live in `docs/project/`, `docs/plans/`,
  `docs/android/` and `docs/reviews/`. Links in the README, the examples and the
  built-in `tor-socks5 help` topics follow the new paths.

### Changed

- Success is sent only after egress is connected; buffered HTTP payload is forwarded
  exactly once, before unread bytes. General failures keep SOCKS REP 1 and return
  HTTP 502. JNI keeps its Tor owner throughout the relay.
- `socks5_proto::accept` is the shared host authentication adapter over the SDK,
  with one absolute 30-second deadline and 256 cancellation-retained blocking
  verification slots. CLI account policy and the JNI global destination policy apply
  to both protocols.
- Requires `resocks5-net` 0.3 (the inbound server API). CI and release builds check
  out the sibling `resocks5` at tag `v0.3.0` before Cargo resolves metadata; the
  local path dependency stays in use.
- The application sources (`apps/socks5-proxy/src`, the DNS server, android-ffi,
  bridge-fetcher and bridge-probe tests) and the large proxy and JNI regression tests
  were regrouped into sub-directories and modules to meet the size rules. Module
  names, paths and assertions are unchanged.

### Fixed

- DNS listener: typed full packets and terminal NXDOMAIN/NODATA are preserved;
  localhost, loopback and own-address PTR queries are answered locally; the actual
  bound endpoints are passed to the override recursion guards. Local and cache
  responses bypass the shared 64-backend cap, and overload returns SERVFAIL. One
  absolute 30-second miss deadline covers tunnel acquisition and provider traversal.
  TCP admission, framing, writes and connection lifetime are bounded, and shutdown
  drops scoped work. Periodic cache publication no longer blocks the listeners: one
  save is outstanding at a time and shutdown drains it before the final serialized
  publication.
- Windows IPv6 listener coverage reads `IPV6_V6ONLY` into initialized storage and
  accepts both the one-byte boolean and the DWORD form, without socket2's
  short-result panic or an uninitialized tail read.
- Bridge sources: the abandoned `scriptzteam/Tor-Bridges-Collector` `bridges-obfs4`
  source (no commits since 2026-07-29) is migrated to the regenerated v2 `obfs4.txt`
  list, the same way the legacy webtunnel source already is; a config that still
  lists the old URL is rewritten under its lock on the next refresh. The two Tor
  Browser built-in sources (`tor-browser-obfs4`, `tor-browser-webtunnel`) are
  retired: their path no longer exists upstream (HTTP 404; through Tor GitLab
  answers 403), so they only produced a warning on every refresh. They are removed
  from the default list, never fetched, and deleted from a config that still names
  them, under the same config lock as the other source migrations. The
  `tor-socks5.example.ktav` template lists the current WebTunnel-first set (the
  three collectors' `webtunnel_tested` lists, about 150 tested bridges together,
  plus the v2 obfs4 list); the collectors all read the Tor Project's own
  distribution, so they overlap.
- Android authentication rustdoc now describes the existing fail-closed startup:
  enabled authentication with an empty or missing registry raises
  `java.lang.RuntimeException` before the engine thread is spawned, and anonymous
  access requires `auth.enabled: false`. The implementation is unchanged.

## [0.1.0] - 2026-10-02

First versioned release: versioning starts here, everything below is what
0.1.0 contains.

### Added

- **Local DNS server (DNS-over-Tor)** (opt-in, default OFF): a new
  `dns_server.*` config section turns tor-socks5 into a local DNS
  resolver — clients send ordinary UDP/TCP DNS queries, and each is
  answered from a pool of 36 built-in public DNS-over-HTTPS providers
  (extendable via `dns_server.custom_doh_providers`, or replaceable
  entirely via `dns_server.disable_builtin_providers`) with every DoH
  exchange tunnelled through the live Tor tunnel, so a hostname never
  leaves the machine as plaintext DNS. Answers are cached on disk (a
  `.dns-cache` file next to the config, TTL-aware, flushed every five
  minutes and at shutdown), so a restart keeps serving still-fresh
  answers without paying a new Tor round-trip. Deliberate limitations:
  no EDNS0 (UDP answers capped at the legacy 512-byte payload with the
  TC=1 TCP fallback). Answers preserve the queried name/type/class and
  full typed packets, including aliases and proven negative answers;
  A and AAAA questions are cached separately. Requires the Tor
  egress — enabling it together with `upstream.*` is a startup error
  rather than a silent plaintext-DNS leak. Documented in
  `docs/guide/dns-server.md` (`tor-socks5 help dns-server`).
- **Per-mask resolver exceptions for the local DNS server**
  (`dns_server.overrides`): the operator lists hostname masks (`*` wildcard,
  case-insensitive, whole-host match, first match in list order wins); a queried
  host matching a mask bypasses the DoH-over-Tor pool and is resolved via plain
  DNS (`resolver: dns` + `server: ip:port`) or the operating-system resolver
  (`resolver: system`) — both deliberately OUTSIDE the Tor tunnel, an explicit
  operator-chosen exception to the otherwise tunnel-everything posture (the
  default empty list keeps the documented "plaintext DNS only inside the tunnel"
  guarantee intact). Override answers share the same TTL cache as ordinary
  answers; conversion is forgiving — a broken entry is logged and skipped rather
  than fatal. Documented in `docs/guide/dns-server.md`.
- **Periodic connection-health summary log** (`conn_health.rs`): a new
  background task drains a rolling window of accept-loop counters — new
  connections, successful `tor connection established` events, and errors
  by `ConnErrorKind` (client/Tor/other, via the existing `classify_conn_error`)
  — into a single structured `info!("conn health")` line once per configured
  interval, then resets the counters to zero for the next window (so the
  rate reflects the last window, not a lifetime total that would flatten out
  degradation over a long-running process). The line carries `attempted`,
  `established`, `client_errors`, `tor_errors`, `other_errors`, and a derived
  `success_rate_pct` (integer 0-100); a window with zero attempts is skipped
  entirely rather than logging a placeholder rate. Counters are plain
  `AtomicU64`s behind an `Arc` — no lock needed, since the accept loop only
  ever increments and the summary task only ever reads-and-resets via
  `swap`. Configurable via a new `[conn_health]` section (`enabled`, default
  `true` — pure observation, safe by default unlike `warm_pool`;
  `interval_secs`, default `60`).
- **Structural classification of connection errors** (client vs Tor vs
  other) in the accept loop's failure log (`server.rs`): a new
  `classify_conn_error` walks an `anyhow::Error`'s cause chain by *type*
  (`.downcast_ref::<arti_wrapper::TorError>()`, `.downcast_ref::<std::io::
  Error>()`) rather than string-matching the rendered message, and tags
  the existing `warn!("connection finished with error")` log line with a
  structured `kind` field (`Tor`, `Client`, or `Other`) so operators can
  reliably filter "the client dropped the SOCKS5 handshake" (routine —
  clients like Telegram churn through many parallel connections) from
  "Tor actually failed to build a circuit" (an `arti_wrapper::TorError::
  Connect` anywhere in the chain) without guessing from free-text grep.
  Complements the existing `classify_and_record` in `tor_watchdog.rs`,
  which already does typed classification for the watchdog's own health
  counters but only runs where the error is already known to be a
  `TorError` — this new classifier handles the general `anyhow::Error`
  the accept loop actually logs, which may be either kind.
- **Bridge channel warm-pool** (opt-in, prep work for background egress
  switch-over): a new background task (`bridge_warmer.rs`) periodically
  opens (or reuses) Tor channels to the healthiest `pool_size` candidate
  bridges via `ChanMgr::get_or_launch`, ahead of any circuit actually
  needing them. `tor-chanmgr` keys its channel cache by relay identity, so
  a bridge warmed this way is transparently reused by arti's own guard
  manager instead of paying for a fresh obfs4/webtunnel handshake on the
  hot path — pluggable-transport routing for warmed bridges is handled
  automatically inside `ChanMgr`, with no special-casing needed here.
  Candidates are ranked using the health signals `bridge_store.rs` already
  tracks (TCP-unreachable bridges excluded outright, then lowest
  `circuit_fails` first, ties broken by highest `ok_count`). This task
  only warms channels — it does not change which bridge carries traffic;
  switch-over is a separate, not-yet-built feature. Configurable via a new
  `[warm_pool]` config section (`enabled`, default `false`; `pool_size`,
  default `3`; `refresh_interval_secs`, default `60`) — disabled by
  default, so existing deployments are unaffected until explicitly opted
  in.
- **Stale-channel watchdog**: `arti-client` 0.43 has no hook on network-
  change events and `TorClient::reconfigure()` does not reset already-open
  channels, so a Tor client left running across a Wi-Fi/network switch can
  keep retrying circuits over half-open channels indefinitely — the
  default Windows TCP keepalive is measured in hours, so the OS-level
  dead-channel signal arti relies on may never arrive. A new background
  task (`tor_watchdog.rs`) detects "no successful circuit in the stale
  window despite attempts and TCP-alive bridges" and rebuilds the
  `TorClient` in place, swapping it in for new connections via a
  `TorHandle` indirection — no process restart required. Configurable via
  a new `[watchdog]` config section (`enabled`, `check_interval_secs`,
  `stale_after_secs`, `rebuild_cooldown_secs`); disabled bridges/health
  detection is unaffected.
- Explicit `info!`-level log line ("tor connection established") on a
  successful Tor `connect`, alongside the existing per-attempt and
  per-error logging — makes it possible to tell "working" from "hung" by
  grepping logs, rather than inferring it from the absence of errors.
- **`TorClient::note_external_guard_failure()`** (vendored `arti-client`,
  `experimental-api`): a thin passthrough to `tor-guardmgr`'s already-public
  `GuardMgr::note_external_failure()`, which feeds directly into the existing
  primary/confirmed/sample guard-state machine (prop271) that circuit-build
  failures already use. No changes to `tor-guardmgr` itself. This is only the
  API entry point — prep work for a future soft switch-over to a healthier
  bridge on degradation of the current one; the decision logic for *when* to
  call it is a separate, not-yet-built feature. Also re-exports
  `tor_guardmgr::ExternalActivity` and `tor_linkspec::HasRelayIds` from
  `arti-client`'s crate root for caller convenience.
- **Soft-failover: watchdog signals guard failure to arti when a healthier
  bridge is available.** Completes the warm-pool/soft-switchover feature:
  a new background task (`spawn_bridge_failover_watchdog` in
  `tor_watchdog.rs`) periodically re-reads the configured bridges' health
  from `bridge_store.rs` (the same circuit-layer observation pipeline
  `bridge_warmer.rs` already ranks candidates with) and, when a bridge's
  `circuit_fails` crosses a configurable threshold *and* a meaningfully
  healthier alternative exists among the other configured bridges (per
  `should_signal_failover`'s two-part gate — an absolute degradation
  threshold, plus a minimum health margin over the best alternative, to
  avoid flapping between two mediocre bridges), calls the new
  `arti_wrapper::TorTunnel::signal_bridge_failure()` for the degraded
  bridge. That method wraps the previously-added
  `TorClient::note_external_guard_failure()` with the same `BridgeLine` →
  `BridgeConfigBuilder` → `BridgeConfig` conversion `warm_bridge` already
  uses, and re-exports `tor_guardmgr::ExternalActivity` from
  `arti_wrapper`'s own crate root so callers in `apps/socks5-proxy` need no
  direct `tor-guardmgr` dependency. arti's own guard manager decides what
  to do next (prop271 primary/confirmed/sample fallback) — this task never
  picks or configures a replacement bridge itself, since there is no public
  API to learn which bridge arti currently considers primary (a confirmed
  architectural limitation of `arti-client`/`tor-guardmgr` 0.43). A
  per-bridge cooldown (`failover_signal_cooldown_secs`) prevents
  re-signalling the same bridge every watchdog tick. New `[watchdog]`
  config knobs: `failover_min_circuit_fails` (default `3`),
  `failover_min_margin` (default `2`), `failover_signal_cooldown_secs`
  (default `600`) — existing config files pick up the new defaults
  automatically.

### Changed

- **The upstream SOCKS5 egress is now driven by `resocks5-net` 0.2**
  (`apps/socks5-proxy/src/upstream.rs`, `dial_plain`): the hand-written
  RFC 1928 / RFC 1929 client (~230 lines) is gone; the module keeps only the
  endpoint, the credentials, the 30 s whole-setup budget and the mapping of
  the library's typed `ConnectError` into the existing `anyhow` error chain
  (the socket `io::Error` stays reachable, so `classify_conn_failure` is
  unchanged; messages keep their wording and the SOCKS5 REP code now carries
  its RFC 1928 meaning, e.g. `REP 0x5: connection refused`). The wire
  dialogue is identical: with credentials exactly the `USER/PASS` method is
  offered, without them exactly `NO AUTH`, and a domain target is resolved by
  the upstream. Per-stage connect/handshake budgets sit above the total one,
  so the 30 s setup deadline is always the one that fires. **Behavior
  change:** `upstream.address` is parsed once at startup, so a value that is
  not a plain `HOST:PORT` (for instance `user:pass@host:port`, which was
  never supported) is now a startup error instead of failing the first
  client's CONNECT. The `GeneralFailure` reply to the client on an upstream
  error is unchanged.

- **`ktav` 0.6.4 → 0.8.0** (workspace dependency; the former pin 0.6.0 is
  yanked on crates.io). The one breaking change of 0.8.0 is that a base-10
  number with a leading zero (`01234`) now parses as a string; neither the
  shipped configuration examples nor the documented keys use such values.

- **CI is kept green on the newest stable toolchain** (rustc 1.99):
  `bridge-probe` allows the `fetch_update` deprecation at its single call
  site (`try_update` is newer than the 1.89 MSRV), and the vendored
  `tor-circmgr` allows `clippy::double_must_use`, which fires on the
  `#[async_trait]` expansion. No behavior change.

- **Every crate manifest in the repo is now marked `publish = false`** (all
  20 workspace and vendored crates): an accidental `cargo publish` from any
  directory now fails fast instead of irreversibly uploading to crates.io —
  `cargo yank` only hides a version and never removes it, and the
  name+version pair is burned forever. The guard matters doubly for the
  seven vendored Arti forks (`arti-client`, `saturating-time`,
  `tor-chanmgr`, `tor-circmgr`, `tor-dirclient`, `tor-dirmgr`,
  `tor-guardmgr`), which sit under upstream-owned crates.io names:
  publishing one would hijack another project's crate. Publication is
  deliberately withheld for now (the intended release artifact is one
  cohesive `tor-socks5` package — `docs/project/sdk-package-design.md`), enforced
  by the new `scripts/check-publish-guard.sh` and its CI `publish-guard`
  job: the script discovers manifests the same way `check-line-limit.sh`
  does (`git ls-files`, tracked + untracked), so a brand-new crate cannot
  slip through without the key. Note that `cargo package` still works on
  `publish = false` crates, so future packagability checks are unaffected.

- **`dns-server` publishes as `tor-socks5-dns`** (`packages/dns-server`,
  `apps/socks5-proxy`): the published crate name changes because
  `dns-server` is already taken on crates.io by an unrelated crate — the
  same treatment `auth` → `tor-socks5-auth`, `proxy-config` →
  `tor-socks5-config`, and `socks5-proto` → `tor-socks5-proto` received.
  The in-tree directory stays `packages/dns-server` and the library
  target keeps the identifier `dns_server`, so every `use dns_server::…`
  in `apps/socks5-proxy` compiles unchanged: the consumer's dependency
  keeps the old table key and adds Cargo's dependency-renaming
  (`package = "tor-socks5-dns"`). The `dns_server.*` config section is
  unaffected — no config, CLI, or behavior changes.

- **`listen` accepts a list of addresses** (`proxy-config`,
  `apps/socks5-proxy`): `Config.listen` is now a `Vec<String>` — every
  configured address gets its own accept loop, and connections from any
  listener are served by the shared per-connection handler (the global
  256 concurrent-connection cap and the `conn_id` counter are common to
  all listeners). The canonical Ktav form is a block array (`listen: [`
  ... `]`); the old scalar form (`listen: 127.0.0.1:1080`) is still
  accepted and wrapped into a one-element list, so existing config files
  need no changes. Failing to bind any configured address — including an
  empty list — aborts startup entirely: fail fast instead of listening on
  only part of what was configured. Android JNI keeps consuming a single
  (first) address.

### Fixed

- A descriptor-less bridge guard aborted an entire circuit-build attempt
  instead of being retried. `tor-guardmgr`'s `select_guard_once()` returned
  `PickGuardError::Internal` (`RetryTime::Never`) whenever the guard it
  picked had a bridge config entry but no fetched descriptor yet — an
  ordinary, expected-to-happen-sometimes race (descriptor fetch is async,
  independent of guard sampling), not a true internal invariant violation.
  Because `Internal` isn't retriable, `tor-circmgr`'s outer retry loop
  aborted the whole request after this single guard pick rather than trying
  a different guard or waiting out the fetch. Observed live in production:
  `Tried to return a non-circtarget guard with Data usage!` warnings
  bursting to ~17/hour (historical baseline ~2/day), contributing to real
  circuit-build timeouts. Fixed in two parts: `select_guard_with_expand` now
  retries `select_guard_once` unconditionally after the guard sample's
  `dir_info_missing`/`conforms_to_usage` state is refreshed (previously
  gated on the sample having grown, which discarded the freshly-recomputed
  "this guard isn't ready" state even when it correctly ruled the
  descriptor-less guard out); the residual failure now maps to the already-
  retriable `PickGuardError::AllGuardsDown` instead of `Internal`. New
  regression test `bridge_descriptorless_guard_is_retriable_not_internal`
  reproduces the exact stale state and asserts the new (retriable) error
  variant. `tor-circmgr` is not vendored and was not touched.
- The candidate-pool top-up trigger was blind to circuit-layer
  degradation. `spawn_bridge_maintenance` (`server.rs`) computed the
  healthy-bridge deficit purely from `alive.len()` — the count of bridges
  that answered a TCP reachability probe — ignoring the circuit-layer
  health `bridge_store.rs` already tracks (`circuit_fails`). When all 31
  configured bridges simultaneously degraded at the obfs4-transport
  handshake (mass `ConnectionReset`/`Invalid payload length` in
  `lyrebird`, consistent with DPI interference on the transport layer
  rather than port-level blocking), every TCP probe still succeeded
  (`alive=31 dead=0`) for ~5 hours while zero circuits established — so
  `deficit` stayed `0` against `min_alive: 8` and the maintenance loop
  never promoted the fresh replacement candidates
  `refresh_candidate_pool` had already discovered and cached. The deficit
  now counts only bridges healthy at *both* layers: TCP-alive *and*
  `circuit_fails < max_circuit_fails` (the same threshold already used
  for circuit-layer pruning), via a pure `compute_deficit(min_alive,
  tcp_alive, circuit_healthy)` helper covered by unit tests — reproducing
  the incident (31 TCP-alive, 2 circuit-healthy → deficit 6). Each tick
  now also logs both counters (`tcp_alive=N circuit_healthy=M min=K`) so
  a TCP-green/circuit-dead split is visible in logs without guessing.
- The stale-channel watchdog's rebuild had no timeout: on a fully-blocked
  network the fresh bootstrap could hang indefinitely while the old
  (also-failing) `TorClient` stayed alive, resulting in two concurrent
  `TorClient`s and two child `lyrebird` PT processes competing for the
  same tokio runtime and busybox PT — observed live as three
  `tor-socks5.exe` processes instead of two, worsening an already-bad
  connectivity window instead of helping. The rebuild is now bounded by a
  90s timeout, and after 3 consecutive failed rebuilds (timeout or error)
  the cooldown extends to 30 minutes so a persistently blocked network is
  not hammered every few minutes.
- Windows console output: ANSI/VT100 escape sequences from the logging
  stack now render as color instead of raw `\x1b[...m` bytes. Classic
  `conhost` (unlike Windows Terminal) does not opt in to
  `ENABLE_VIRTUAL_TERMINAL_PROCESSING` on its own; the process now enables
  it explicitly at startup via `SetConsoleMode`, which also fixes the
  pluggable-transport child's (lyrebird's) colored output since it
  inherits the same console.
- Raw ANSI color escape sequences (`\x1b[...m`) were being written into
  redirected log files as literal garbage bytes. The `log.ansi` config
  flag (default `true`) was passed straight through to the tracing fmt
  layer for both `stdout` and `stderr` sinks regardless of whether those
  streams were actual terminals, and a static config flag cannot tell
  that stderr has been redirected to a file — which is exactly what the
  `start.bat`/`restart.bat` launcher scripts do via PowerShell
  `Start-Process -RedirectStandardError`, and what any plain `> log.err`
  redirection does. The `LogConfig::ansi` docstring already promised ANSI
  was "ignored (forced off) for file output", but `make_writer` honoured
  that only on the file-opened path, not on the stdout/stderr paths nor
  on the file→stderr fallback paths. ANSI is now resolved from the *live*
  TTY status of the actual destination (`std::io::IsTerminal`, stable
  since Rust 1.70, no new dependency): enabled only when `ansi: true`
  *and* the target stream really is a terminal, and unconditionally off
  for file output. The decision lives in a pure `resolve_ansi` helper so
  the TTY booleans are injectable, and all flag×destination×TTY
  combinations are covered by unit tests. This is the complement of the
  `SetConsoleMode`/`ENABLE_VIRTUAL_TERMINAL_PROCESSING` fix above — that
  one makes colors render when output *is* a console; this one stops
  emitting them when it isn't.
- Raw ANSI color escapes (`\x1b[...m`) were *still* leaking into redirected
  log files from the **pluggable-transport child process** even after the
  own-process fix above (commit `a9f9849`). `resolve_ansi` correctly strips
  color from our own tracing layer when stderr is not a terminal, but the PT
  child (`ptrs-gesher-lyrebird` 0.5, run via the busybox dispatch of our own
  binary in `main.rs`) sets up its **own independent** `tracing_subscriber`
  that always writes straight to its *inherited* stderr handle — the same OS
  handle as ours whenever stderr has been redirected — and that crate's
  `init_logging_recvr` defaults to ANSI-on unless the `NO_COLOR` env var is
  set (a https://no-color.org convention it already implements; its own doc
  comment explicitly expects the parent to set `NO_COLOR` before spawning).
  `init_tracing` runs only in the parent process (the PT-child branch returns
  to `lyrebird::run()` before reaching it), so nothing was setting
  `NO_COLOR`: the child inherited an ANSI-always-on subscriber and its
  `\x1b[2m`/`\x1b[33m` bytes landed in the very log file our own layer had
  gone plain for — observed live as `lyrebird`-target lines full of raw
  escapes in `start-3.err`. Fixed by having `init_tracing` propagate our own
  stderr colour decision to the PT child: when ANSI should be off for an
  inherited-stderr destination (the rule is always `Stderr`, regardless of
  our own `LogConfig::output`, because the PT child's writer target is
  fixed), the parent sets `NO_COLOR=1` in its own environment once at
  startup, well before arti/tor-ptmgr later spawns the PT child (which
  inherits the environment as usual). No change to the external crate, no
  vendoring; the user's own `NO_COLOR` is honoured as-is when colour should
  stay on (never cleared). The pure decision lives in a unit-tested
  `should_set_no_color` helper; the side-effecting wrapper is left thin.
- Telegram-style connection bursts (dozens of simultaneous SOCKS5
  connects) could drive every configured guard to "unsuitable to purpose"
  under a small Tokio worker pool, reproducing the original bootstrap-time
  starvation bug at sustained scale. `worker_threads` raised 16 → 32 for
  both the main proxy runtime and the pluggable-transport child runtime;
  confirmed via A/B burst-testing (61 guard-exhaustion occurrences at 16
  workers vs. 0 at 32, identical bridge pool).
- The watchdog's rebuild always targeted the same fixed sibling state
  directory (`arti-data/watchdog-rebuild`). This worked for exactly one
  rebuild — after the first success moved the live client into that
  directory, every subsequent rebuild collided with its exclusive lock and
  failed fast (~5s) instead of actually retrying, observed live as 9
  consecutive `rebuild failed` events with a climbing
  `consecutive_failures` count. Fixed by alternating between two sibling
  directories (`watchdog-rebuild-a`/`-b`), always targeting whichever one
  is not currently live.
- The rebuild's 90s timeout wrapped the entire bootstrap call
  (`TorClient::create_bootstrapped`), a single `async` function that
  synchronously spawns several detached background tasks (channel/circuit/
  directory/PT managers) before it can return a value. Cancelling that
  future on timeout dropped the only reference to the half-constructed
  client, but the detached tasks — and any already-spawned PT child
  process — kept running ownerless for the life of the process, observed
  live as extra near-zero-memory `tor-socks5.exe` processes accumulating
  after repeated watchdog timeouts. Fixed by switching to the two-phase
  bootstrap API `arti-client` already exposes
  (`create_unbootstrapped()` — synchronous, cannot be cancelled mid-way —
  followed by a separately-timed `.bootstrap()`): a timeout now only
  abandons the network-wait, never ownership, so a timed-out client is
  explicitly and safely dropped instead of leaked.
- Even with the two-phase bootstrap fix above, dropping a `TorClient` still
  left its pluggable-transport child process running forever: arti sets
  `TOR_PT_EXIT_ON_STDIN_CLOSE=1` and closes the child's stdin as its
  shutdown signal, but our PT child (`ptrs-gesher-lyrebird` 0.5.1, run via
  busybox dispatch of our own binary) never reads stdin at all — the
  detection helper exists in `ptrs-gesher-core` but nothing calls it,
  unlike upstream Go lyrebird. Every watchdog-triggered rebuild therefore
  leaked one more permanent zombie process; 16 were found accumulated on
  one production deployment. Fixed with a small dedicated OS thread in the
  PT-child branch that blocks on `stdin` and calls `process::exit(0)` on
  EOF, restoring the contract our own binary is supposed to honor as a PT
  child regardless of what the pluggable-transport crate does.
- The two-slot `watchdog-rebuild-a`/`-b` ping-pong (see above) assumed the
  slot that is not currently live is always free to reuse. It is not:
  `TorHandle::swap` only drops its own reference to the outgoing
  `TorTunnel`, while the underlying `Arc<TorClient>` — and arti's exclusive
  state-dir lock — survives until the last in-flight connection that had
  already cloned it finishes, which for a long-lived connection (e.g. a
  persistent Telegram session) can be hours. After 7 successful rebuilds
  over 16 hours on one deployment, the 8th collided with a still-draining
  generation from several cycles earlier and failed with `"another
  instance of Arti has the lock"` on every retry, permanently — the
  watchdog could never recover on its own. Fixed by replacing the fixed
  pair with a pool of 6 candidate directories, each probed with a
  non-blocking `fslock-guard` lock check before use (the same crate
  `tor-persist` itself locks with) so a rebuild always lands on a slot
  that is genuinely free right now, tolerating however many prior
  generations are still draining, up to the size of the pool.
- The watchdog could rebuild into a self-inflicted outage: a rebuilt
  `TorClient` lands in a cold rebuild-slot directory whose bridge-descriptor
  cache starts empty, so its guards report "unsuitable to purpose" for
  several minutes while it re-fetches descriptors over the network — but
  arti's readiness signal only covers directory bootstrap, not bridge
  descriptors, so the watchdog swapped this in immediately, replacing a
  live (if degraded) client with one guaranteed unable to carry traffic.
  One production incident saw a 12-minute outage this way, and the
  watchdog's own periodic re-triggering (since the swapped-in client also
  couldn't recover) made it worse rather than better. Fixed on four fronts:
  a canary check retries the most recent successful `(host, port)` through
  the rebuilt client before trusting it enough to swap in (a failed canary
  now keeps the old client running instead); every failed `TorTunnel::
  connect` is classified by `tor_error::ErrorKind` into three buckets
  (exit-side timeout, guard/descriptor exhaustion, genuine circuit-build
  timeout), and the watchdog now declines to rebuild when the window is
  dominated by the first two — a rebuild cannot fix either, and for
  guard exhaustion it actively reproduces it; the rebuild's target slot has
  its bridge-descriptor cache warmed from the primary directory before
  construction, so it starts with the same advantage a cold process
  restart already got for free; and the "attempts this tick" trigger
  condition now requires at least 3 attempts instead of 1, so a single
  stray retry cannot arm a rebuild decision.
- The watchdog's rebuild-slot pool (see the entries above) existed to work
  around one thing: there was no public API to force-invalidate a stale Tor
  channel, so the only known reset was building a second, whole `TorClient`
  in a sibling state directory and swapping it in once it proved usable.
  Everything else about that design was compensating for the side effects
  of that workaround — a rebuilt client landed in a *cold* state directory
  with an empty bridge-descriptor cache, so a hand-written warm-up step
  (`warm_slot_bridge_desc_cache`) copied `BridgeDescs` rows out of
  `tor-dirmgr`'s *private*, version-specific sqlite schema, something its
  own doc comment already flagged as "an internal implementation detail
  that could shift on an arti upgrade"; and because `TorHandle::swap` only
  drops its own reference while the outgoing client's state-dir lock can
  survive for hours (a long-lived connection still holding a clone open),
  a single sibling directory was not enough, requiring a pool of 6
  candidate directories each probed with a non-blocking `fslock-guard` lock
  check before use — and still capable of exhausting the whole pool if
  enough generations were draining at once. Replaced by vendoring
  `tor-chanmgr` 0.43.0 and adding `ChanMgr::terminate_all_channels()` to it
  (force-closes every channel the *live* client's channel manager tracks,
  reusing the same iteration `expire_channels()` already does, without
  touching guard/circuit state), exposed through `arti-client`'s
  `TorClient::chanmgr()` (gated behind the `experimental-api` cargo
  feature, now enabled) and a new `TorTunnel::terminate_all_channels()` on
  the wrapper. The watchdog now reacts to the exact same trigger
  conditions (stale window, attempt/failure-kind counters, the
  `should_decline_rebuild` signature gate, `MIN_ATTEMPTS_TO_TRIGGER`) by
  terminating the live client's channels in place — same client, same state
  directory, same already-warm guard/bridge-descriptor cache, no second
  `TorClient` to construct, canary-test, or dispose of — and lets arti's
  `ChanMgr::get_or_launch` build fresh channels the next time one is
  requested. The canary (`verify_usable`, unchanged) still runs after
  termination to judge whether the reconnect actually worked, feeding the
  same `consecutive_failures`/cooldown backoff as before; there is simply
  no longer a second client for it to gate a swap on. This removes the
  cold-cache trade-off entirely (no cold rebuild-slot state directory ever
  exists, so there is nothing for it to be cold), along with the
  `fslock-guard` and `rusqlite` direct dependencies of `socks5-proxy`
  (both remain in the dependency tree transitively via `tor-dirmgr`/
  `tor-persist`, just no longer used by this crate's own code).
- Even with the rebuild-slot pool gone (see above), the underlying reason
  arti itself could report "ready for traffic" while still unable to build a
  single data circuit remained: `BootstrapStatus::ready_for_traffic()`
  considered only directory-bootstrap completeness, with no notion of
  whether any guard actually had a usable descriptor
  (`dir_info_missing`) — the root cause analyzed in
  `docs/upstream/guard-exhaustion-watchdog-spiral.md`. Fixed by vendoring
  `tor-guardmgr` 0.43.0 and `arti-client` 0.43.0 as a mandatory pair (neither
  half is useful alone). `tor-guardmgr` gains
  `GuardSet::any_guard_usable_for_traffic()` (true iff at least one guard in
  the active sample is usable and has complete directory information) and
  `GuardMgr::usable_guard_events()`, a `postage::watch`-backed stream
  (mirroring the crate's existing `skew_events()` plumbing) republishing this
  aggregate on every guard-sample refresh. `arti-client` wires this in as a
  fourth event source in `RunningInner::new`/`report_status` (alongside
  `conn_status`/`dir_status`/`skew_status`) and `ready_for_traffic()` now
  requires it as a third conjunct, defaulting to `false` so a freshly
  constructed client is never "ready" before the first guard-sample refresh
  reports in. The watchdog's `verify_usable` canary is left in place for
  now — it may become partly redundant once this is observed live, but that
  retirement is a separate, later decision pending field data.
- The stdin-EOF workaround thread added earlier for the zombie PT-child
  problem (see the `ptrs-gesher-lyrebird` 0.5.1 entry above) masked a bug
  in our own `ptrs-gesher` project rather than fixing it — `ptrs-gesher`
  is our sibling repository, not a true third-party upstream, so the
  right place for the fix was there. `ptrs-gesher-lyrebird` 0.5.2 (bumped
  from `"0.5"`, no `Cargo.toml` change needed) now honors
  `TOR_PT_EXIT_ON_STDIN_CLOSE` itself via a proper `CancellationToken`
  wired into its own graceful-shutdown `select!` loop, verified by a
  process-level integration test that launches the real binary and
  asserts it exits on stdin close. The now-redundant workaround thread in
  `main.rs`'s PT-child branch is removed.
- The PT channel-build timeout was too tight for a healthy-but-slow
  bridge. `tor-chanmgr`'s `connect_via_transport` armed a single TOTAL
  timeout around the whole channel build — 5s for a `is_direct()`
  channel, 10s for everything else — and `is_direct()` is false for
  *every* pluggable-transport channel, so in this client's bridge-only
  operation 100% of channel builds were bounded by that 10s ceiling.
  That ceiling has to cover the entire PT handshake (TCP connect to the
  bridge + obfs4/webtunnel client handshake + Tor TLS + Tor link
  handshake, ~10+ round trips), which a high-latency or
  congested-but-healthy bridge path cannot fit — and because
  `Error::ChanTimeout` maps to `RetryTime::Immediate`, the guard manager
  retried at once and hit the same 10s ceiling again, looping instead of
  giving the slow path the longer single wait it needed. Fixed by
  vendoring `tor-chanmgr` 0.43.0's connect path and raising the PT
  (non-direct) total 10s → 45s (the direct-relay total stays at 5s),
  extracted as a unit-tested `connect_build_timeout(is_direct)` helper.
  This is a single generous **total**, deliberately not the idle/total
  split applied earlier to `tor-dirclient`'s directory download: that
  split works only because the download is a read loop with per-byte
  progress, whereas here the slow phase (the PT handshake) is entirely
  inside the opaque `TransportImplHelper::connect` call with no progress
  callback — the phase-completion boundaries visible at this level
  bracket the PT handshake rather than sample within it, so an idle
  timer reset there would degenerate to a per-phase total. A genuine
  idle/total fix for the PT handshake belongs one layer down, in the PT
  transport (`tor-ptmgr` / the PT child) emitting progress ticks.
- `tor-guardmgr` could permanently (and persistently, across restarts)
  disable one of the few hand-configured bridges with no automatic recovery
  path. `record_indeterminate_result()` sets `Guard::disabled` once a guard's
  *lifetime* indeterminate-failure ratio (`n_indeterminate / (n_successes +
  n_indeterminate)`, sampled past 15 observations) crosses `0.7`. That
  `disabled` field is serialized to the state file and nothing in the crate
  ever clears it — its own TODO concedes "we'll need a way to make ancient
  history expire" but no such mechanism exists. `GuardStatus::Indeterminate`
  is exactly the "circuit failed beyond the guard" class (second-hop/exit
  timeouts) that the guard-exhaustion incident logged by the hundred per
  minute; in bridge-only operation, where traffic splits across 2-6 bridges
  instead of thousands of sampled relays, one such storm can push a bridge
  over the threshold and take it out of rotation *for good*. The detection
  logic and its threshold are left untouched (they are an upstream-tuned
  path-bias defense); instead a manual override hook is added so an
  application-level watchdog can deliberately re-enable disabled bridges on
  its own policy ("too few usable bridges remain"). `Guard::reset_disabled()`
  clears `disabled` **and** resets `CircHistory`/`suspicious_behavior_warned`
  (otherwise the next indeterminate result would immediately re-trip the
  threshold on the stale numerator), surfaced as
  `GuardSet::reset_disabled_guards()` (counting re-enabled guards, leaving
  healthy guards' history untouched), `GuardMgr::reset_disabled_guards()`,
  and a `TorClient::reset_disabled_guards()` passthrough (gated
  `experimental-api`, mirroring the existing `dirmgr()`/`circmgr()`/
  `chanmgr()` accessors). Parallels `tor-chanmgr`'s
  `terminate_all_channels()` as a second application-reachable escape hatch
  for an upstream mechanism that, in a small bridge-only pool, can strand a
  resource with no auto-recovery.
- A panic inside `tor-dirmgr`'s `SharedMutArc::mutate()` (e.g. an edge-case
  microdescriptor parse in `DirMgr`'s `add_microdesc` loop, which runs roughly
  hourly) permanently bricked the shared netdir handle. All four lock sites in
  `shared_ref.rs` (`replace`/`clear`/`get`/`mutate`) used
  `.write()/.read().expect("Poisoned lock for directory reference")` on a plain
  `std::sync::RwLock`; a panic inside `mutate()`'s closure poisons that lock
  forever, and `.expect()` then re-panics on every subsequent access. The
  process stays alive (a panic in a spawned tokio task doesn't tear down the
  runtime) but every later directory read panics in its own task — silent
  permanent degradation until a manual restart, exactly what this long-lived
  headless deployment tries to avoid. Fixed by vendoring `tor-dirmgr` 0.43.0's
  `shared_ref.rs` and replacing the four `.expect(...)` sites with
  `.unwrap_or_else(|e| e.into_inner())` — the same recover-from-poisoned-lock
  pattern already used in this repo's `tor_watchdog.rs`. `into_inner()` hands
  back the guard over whatever data survived the panic; it does **not** roll
  back a partial mutation made before the panic (a full `catch_unwind` rollback
  was deliberately left as the larger, optional second step). Regression test
  added: a panicking closure no longer poisons the next `get()`/`mutate()`.
- `tor-dirmgr`'s `sqlite_error_kind()` (`err.rs`) classified `SQLITE_BUSY` /
  `SQLITE_LOCKED` (`rusqlite::ErrorCode::DatabaseBusy`/`DatabaseLocked`) as
  `ErrorKind::Internal`, so `impl From<rusqlite::Error> for Error` wrapped them
  as `tor_error::Bug` ("sqlite detected bug") and `bootstrap_action()` then
  treated them as `Fatal`. On a long-lived Windows desktop process the
  directory cache db is routinely locked for a few milliseconds by antivirus
  real-time scanning, Windows Search indexing, or OneDrive/backup sync over
  the cache directory — exactly the transient, fully-recoverable contention
  that `SQLITE_BUSY`/`SQLITE_LOCKED` semantically mean ("try again later"). A
  transient file lock was thus mislabeled and mis-handled as a programming
  bug, fatally aborting bootstrap. Fixed by reclassifying `DatabaseBusy` /
  `DatabaseLocked` into `ErrorKind::CacheAccessFailed` — the same bucket
  already used for the analogous environmental cache-access failures
  (`FileLockingProtocolFailed`, `SystemIoFailure`, `CannotOpen`, ...) — so
  they become a plain `Error::SqliteError` instead of `Error::Bug`. (Both
  variants still map to `BootstrapAction::Fatal`, so this is primarily an
  honest-classification fix that stops a transient lock from being reported
  as a "detected bug" and sets up correct semantics for a future retry-with-
  backoff, deliberately left as the larger, optional second step.)
  `OperationInterrupted` / `OperationAborted` were deliberately left in
  `Internal`: they are explicit cancel/abort signals, not file-lock
  contention. Regression tests added covering both the direct classification
  and the end-to-end `From<rusqlite::Error>` path.
- `arti-client`'s intentional ["fast zombies"](https://spec.torproject.org/proposals/266-removing-current-obsolete-clients.html)
  shutdown (Tor proposal 266: exit if the live consensus marks a subprotocol
  our build lacks as required) called `std::process::exit(1)` after only an
  `eprintln!` to stderr — invisible in this project's deploy model, which has
  no supervisor/systemd/Docker to notice the process died. Not weakening the
  shutdown itself (deliberate, same reasoning as the `safelog` item below);
  added a `FatalProtocolErrorHandler` hook (`TorClientBuilder::
  fatal_protocol_error_handler()`) invoked immediately before the existing
  `eprintln!`/`sleep`/`process::exit(1)` sequence, which is otherwise
  unchanged. `packages/arti-wrapper` installs a `tracing::error!` marker as
  the hook on every `TorClient` construction path, so the event now lands in
  this project's normal logging pipeline instead of being silent.

- The bridge-descriptor fetch in `tor-guardmgr` was throttled to the top
  `maximum = max(data_parallelism, 2)` guards even during a total
  guard-exhaustion state, where that conservative cap is itself the
  bottleneck. When every guard is descriptor-naked, the eligible guards are
  still listed, reachable, and not in backoff (a failed descriptor fetch is
  invisible to the guard layer), so they all pass `descriptors_to_request`'s
  filter and are then truncated by `take(maximum)` — leaving a client
  requesting descriptors for only its top 2 bridges while 20+ others that
  could recover it are never asked. This is the exact mechanism behind the
  12-minute outage in `docs/upstream/guard-exhaustion-watchdog-spiral.md`
  §2.4, and it also starved the `tor-dirmgr` parallelism raise to 12
  (separate fix above): the manager can only fetch bridges the guard layer
  hands it via `set_bridges`, so a 12-wide ceiling was never reached while
  only 2 were ever requested. Fixed by widening the cap to the whole eligible
  sample only while `GuardSet::any_guard_usable_for_traffic()` is false (the
  exhaustion emergency), then snapping back to the conservative top-N the
  moment the first guard's descriptor arrives and it becomes usable. Safe
  against flooding because the lower layer (`tor-dirmgr`'s `BridgeDescMgr`)
  independently caps concurrent fetches and backs off per-bridge retries, so
  requesting more candidates here cannot exceed that budget — it only stops
  starving it. Additive: one conditional inside `descriptors_to_request`, no
  signature change.
- The accept loop's `warn!("connection finished with error")` log
  (`server.rs`) logged the failure from `handle_client` via anyhow's plain
  `Display` (`error = %e`), which prints only the outermost context tag —
  e.g. literally `"SOCKS5 handshake"` — and silently drops the actual root
  cause (a client-side TCP reset, EOF, an invalid SOCKS5 byte, etc.) that
  is present deeper in the error's cause chain but never rendered. This
  made the 240+/10min error bursts investigated in this session hard to
  triage further, since the one line meant to explain *why* a connection
  failed carried no more information than the fixed classification label
  already did. Fixed by switching that field to anyhow's alternate
  `Display` (`format!("{:#}", e)`), which renders the full "top: cause1:
  cause2: ..." chain instead of just the top frame. Log-only change: no
  signature or classification logic touched, `classify_conn_error` is
  unaffected.

### Known limitations

- Bridges whose TCP reachability probe passes but whose obfs4/webtunnel
  handshake times out (`lyrebird: handshake failed: HandshakeTimeout`)
  cannot currently be attributed to a specific bridge for faster pruning:
  `tor-chanmgr`/`tor-circmgr` wrap the failing peer in
  `safelog::BoxSensitive`, which renders as `[scrubbed]` by design, and
  `tor-ptmgr` re-emits the PT child's own log lines as unstructured text.
  Working around this would require either disabling arti's safe-logging
  (a security regression) or parsing the PT child's free-form log text
  (brittle, not under our control). The existing TCP-probe and
  `circuit_fails` (guard-reachability) counters remain the only pruning
  signals for such bridges, which is why a TCP-alive/handshake-dead bridge
  is pruned more slowly than a fully dead one.

### Considered and declined

- **Reactor-task leak after `ChanMgr::terminate_all_channels()`**: investigated
  whether the detached tokio task spawned per channel in `tor-chanmgr`'s
  `builder.rs` (`rt.spawn(async { let _ = reactor.run().await; })` — the
  returned `JoinHandle` is dropped, so the task is "ownerless") could accumulate
  across the watchdog's repeated heal-cycle calls over a long process uptime,
  prompted by `tor-chanmgr`'s own TODO next to `expire_channels()` ("I don't
  think dropping the `ChannelState<>` from the channel list actually closes a
  channel reactor…", GitLab work item
  [#1600](https://gitlab.torproject.org/tpo/core/arti/-/work_items/1600)).
  **No leak found; no code change made.** That TODO's worry is specific to
  `expire_channels()`, which drops a `ChannelState` from the map relying solely
  on the `Arc<Channel>` refcount reaching zero — so if a circuit elsewhere
  (`tor-circmgr`) still holds a clone, the channel and its reactor survive.
  Our `terminate_all_channels()` does **not** rely on refcount: it calls
  `tor_proto::channel::Channel::terminate()` on each open channel *before*
  dropping it. That `terminate()` (`tor-proto` 0.43.0, `src/channel.rs:951`) is
  `let _ = self.send_control(CtrlMsg::Shutdown)` over an **unbounded** mpsc
  (`unbounded_send`), so the message is always buffered and never blocks. The
  channel reactor's `run()` loop (`src/channel/reactor.rs:251`) `select!`s
  `self.control.next()` as one of its racing branches; on
  `Some(CtrlMsg::Shutdown)` `run_once` returns `Err(ReactorError::Shutdown)`
  (`reactor.rs:340`) and the loop does `break Ok(())`, so the reactor future
  completes and tokio reaps the spawned task — dropping a `JoinHandle` does not
  keep an already-completed task alive. `run()` takes `mut self`, so the
  reactor's `CircMap` and all circuit entries are dropped with it. Because the
  `select!` races the control channel against the socket read, Shutdown is
  received promptly even when the underlying transport is dead/half-open (the
  watchdog scenario): the socket-read branch simply stays pending while the
  control branch wins. This is independently guaranteed by `tor-proto`'s own
  `shutdown` / `shutdown2` unit tests (`src/channel/reactor.rs:966` / `:978`),
  which assert `terminate()` makes `run_once` return `ReactorError::Shutdown`
  and resolves a running `run()` future. No regression test was added: the
  `tor-chanmgr` test fakes (`FakeChannel` / `TerminateFakeChannel`) do not spawn
  a real reactor, so reactor-task accumulation is not observable from that
  crate's test API, and exercising a real `Channel` reactor would require
  vendoring the large `tor-proto` crate with its `testing` feature — out of
  scope for this task. Work item #1600 is still an open TODO in 0.43.0 (the
  comment is verbatim in `vendor/tor-chanmgr/src/mgr/state.rs:672`); upstream's
  planned fix is to move expiry *into* the reactor itself, which would also
  subsume our `terminate_all_channels()` — no action for us until we re-vendor
  past that change.

- **Vendoring `tor-ptmgr` 0.43.0 for `kill_on_drop` / `Drop` hardening of the
  PT-child**: investigated whether to vendor the one remaining un-vendored
  crate in our arti 0.43 dependency graph to add `kill_on_drop(true)` (or a
  `Drop` impl that calls `child.kill()`) to the pluggable-transport child
  spawn, as defense-in-depth against third-party PT binaries that ignore
  stdin EOF and could orphan. **Declined; no vendoring, no `Cargo.toml` /
  `vendor/` change.** Confirmed on the live 0.43.0 source
  (`tor-ptmgr-0.43.0/src/ipc.rs`): the spawn (`ipc.rs:572`, `Command::new(
  binary_path).stdin(Stdio::piped()).spawn()`) uses **`std::process::Command`**
  (`ipc.rs:19` `use std::process::{Child, Command, Stdio};`), not
  `tokio::process::Command` — so `.kill_on_drop(true)` is not even available;
  it would require a `Drop` wrapper struct around `Child`, not a one-line
  method call. More importantly, the patch would not achieve its goal: there
  is no `impl Drop` for `AsyncPtChild` (only `stdout`/`identifier` fields;
  `ipc.rs:370-375`) and the `Child` handle is `move`d into a **detached**
  worker OS thread (`thread::spawn`, `ipc.rs:393`), never joined. That worker
  **already kills** non-cooperative children in the graceful path — when
  `AsyncPtChild` is dropped the receiver is dropped, the thread sees
  `is_disconnected()` (`ipc.rs:405-408`), breaks, drops stdin (which a
  stdin-ignoring child simply won't notice), sleeps `GRACEFUL_EXIT_TIME` = 5s
  (`ipc.rs:32`), then `try_wait()` → `Ok(None)` → `child.kill()`
  (`ipc.rs:441-447`). The only residual orphan risk is **abrupt parent
  exit** (`std::process::exit`/abort/SIGKILL), which discards the detached
  worker mid-`sleep` without running its destructors — and **neither** a
  `std::process::Child` `Drop` wrapper **nor** `tokio`'s `kill_on_drop` can
  help there, since both fire only on a normal Rust drop, not on abrupt
  termination. Closing that gap needs OS-level process groups
  (`setsid`/`PR_SET_PDEATHSIG` on Unix, Job Objects on Windows) — a
  substantially larger, runtime/OS-specific change that is out of scope and
  is not what `kill_on_drop` provides. The sole marginal gain of a `Drop`
  wrapper (the worker-thread closure panicking before it reaches `kill()`) is
  too narrow to justify introducing a new vendored crate, especially given the
  root cause is already fixed for the only PT we ship — `ptrs-gesher-lyrebird`
  reads stdin to EOF since 0.5.2 (`37a87f5`, pulled in at `97b4775`) — and no
  third-party PT is configured in this project.
