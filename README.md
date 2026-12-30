# tor-socks5

[![CI](https://github.com/PHPCraftdream/tor-socks5/actions/workflows/ci.yml/badge.svg)](https://github.com/PHPCraftdream/tor-socks5/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](https://github.com/PHPCraftdream/tor-socks5/blob/main/LICENSE-MIT)
[![MSRV](https://img.shields.io/badge/MSRV-1.92%2B-blue.svg)](https://www.rust-lang.org)
![Platforms](https://img.shields.io/badge/platforms-Linux%20%7C%20macOS%20%7C%20Windows-informational.svg)
[![Release](https://img.shields.io/github/v/release/PHPCraftdream/tor-socks5?sort=semver&display_name=tag)](https://github.com/PHPCraftdream/tor-socks5/releases)

A local **SOCKS5 and HTTP CONNECT proxy that tunnels TCP through Tor** — and **fetches and probes its own
bridges** so it keeps working on censored networks without manual bridge wrangling.

By default it bootstraps an embedded Tor client ([arti](https://gitlab.torproject.org/tpo/core/arti))
over pluggable-transport bridges (**obfs4** / **webtunnel**) and forwards every inbound `CONNECT`
through the Tor network. SOCKS5 and HTTP CONNECT share the same listener port in both
the CLI and Android JNI; ordinary HTTP forwarding is not supported. It can authenticate clients,
egress through an upstream SOCKS5 proxy instead of Tor, and install itself as an OS service.

## Features

- **Same-port SOCKS5 (RFC 1928) and HTTP CONNECT** listeners, tunnelled through Tor.
- **Self-managing bridges:**
  - startup probes eligible bridges and ranks responders by health and latency;
  - `tor-socks5 bridges fetch` parses up to 5,000 lines per source over Tor and stages
    up to 5,000 distinct candidates. A full pool rotates in at most four fresh
    candidates per refresh;
  - a round with no responders does not penalize bridges. Health-based config pruning
    must leave at least three distinct usable bridges. See the [bridge guide](docs/guide/bridges.md).
- **obfs4 + webtunnel** pluggable transports, run in-process (the binary re-execs itself as the
  PT — no second executable to ship).
- **User authentication** (RFC 1929 or HTTP Proxy-Authorization Basic), Argon2id-hashed (`m=19456`,
  legacy `m=5120` hashes stay verifiable and are upgraded on password rotation), with an HMAC success
  cache and **trust-on-first-use** account provisioning. The users registry is validated at load:
  names 1–255 UTF-8 bytes without colon/control characters, canonical PHC hashes only
  (the `init` trust-on-first-use sentinel is the one exception), no duplicate
  names; at most four Argon2 login jobs run concurrently (~76 MiB).
- **Upstream SOCKS5 egress** — chain `client → tor-socks5 → upstream → target` instead of using
  Tor, with optional upstream auth.
- **Local DNS server (optional)** — preserves typed DNS packets and negative answers
  through public DoH providers tunnelled through Tor; `dns_server.overrides` masks can
  opt selected names out to the OS resolver or plain DNS. Localhost/loopback policy
  runs without upstream work, as does own-IP PTR (including wildcard coverage
  derived from actual UDP/TCP socket options) unless explicitly overridden.
  `onion` and its descendants return local NXDOMAIN before overrides, cache or
  statistics. No new onion questions are recorded; existing history is not purged.
  `dns_server.history_enabled` and `dns_server.prefetch_enabled` default to `true`;
  disabling history bypasses history-file access and collection and also disables
  prefetch, without purging existing history. Disabling prefetch alone keeps
  collection and statistics maintenance/publication but stops background refresh
  exchanges. Neither setting disables foreground DNS resolution or the answer
  cache, which may still store names and packets.
  Bounded HTTP/1.1 reuse requires the same live Tor client identity and DoH
  provider; the provider can link queries on a shared connection.
  The indexed cache keeps the same limits. Up to 16 additional foreground UDP/TCP
  misses per normalized name/type/class can join one lookup; further requests
  receive SERVFAIL. Local/cache answers bypass the shared
  64-miss admission cap; TCP has a separate 64-connection cap. System resolver
  callers wait for bounded capacity within the query budget; overload and the
  absolute 30-second miss deadline produce SERVFAIL. When history is enabled, DNS serves while the
  separate, payload-free statistics store opens, without accounting or prefetch;
  early queries are not replayed. After forced cancellation, a same-path reopen
  in the same process waits for the previous writer. Query statistics publish
  popular names and retain observed types/classes. Batches flush at 256 events
  or 4 seconds after the first event, whichever comes first; an explicit Refresh
  or shutdown flushes pending events immediately without waiting for the batch
  deadline. When enabled, prefetch runs at startup and after two-hour popularity scans, uses
  existing routes with foreground headroom, and never counts itself. Refresh
  skips entries with more than 60 seconds of TTL left. Between scans, serial
  TTL-based revisits track up to 4,096 targets, at least 60 seconds apart per
  target. That floor covers every prefetch attempt of a target — primary scans,
  deferred attempts and revisits, including failed lookups and zero-TTL
  answers — so a target exchanged seconds before a new scan starts waits out
  the floor first. No stale answers are served. The history and prefetch settings are
  documented in the DNS guide and shipped example. Statistics are sensitive
  local browsing metadata; protect the cache directory.
  See [`docs/guide/dns-server.md`](docs/guide/dns-server.md).
- **Android embedding** — a JNI FFI crate (`packages/android-ffi`) exposes
  `nativeStart` / `nativeStop` / `nativeGetStatus` for Java/Kotlin apps; see
  [`docs/android/embedding.md`](docs/android/embedding.md). Note that some
  callbacks (bootstrap Ready/Failed, bridge-verification results) arrive on
  parallel native threads rather than the caller's thread.
- **Install as a service** — systemd, OpenRC, launchd, Windows SCM, BSD `rc.d`.
- **Non-blocking logging** to stderr / stdout / file, configurable level and per-target filters.
  Only connection client and destination details (including `.onion` hosts) are
  privacy-sensitive and appear only at `debug` level (connection established, upstream
  forwarding, per-connection endpoints); listener bind addresses are logged at `info`.

## Pre/post proxy pools

`pre_proxies` and `post_proxies` are arrays of proxy endpoints, globally and per
account. Every member independently selects SOCKS5 or plain HTTP CONNECT, and a
pool may mix both. No scheme means SOCKS5; `socks5://` makes it explicit and
`http://` selects HTTP CONNECT. Each member is `IP:port|username:password`, with
the credentials suffix optional. Existing credential length/delimiter rules apply.

Each authenticated Tor client is isolated per account: accounts with distinct
effective pool compositions get distinct Tor circuits for both **direct** and
**post** Tor dials, so one account's traffic never shares a circuit with
another's; unauthenticated (anonymous) clients share a common circuit set.

`tor-socks5 --config <path> config check` validates the on-disk route pool
settings (syntax, scheme and credential rules) only — it makes no network
connections and does not exercise the live retained route scopes at runtime.

> **Warning — the exit-to-post leg is plaintext.** The post proxy handshake is
> negotiated inside the encrypted Tor circuit, but the leg from the Tor exit
> relay to the post endpoint is plaintext, so SOCKS5 USER/PASS or HTTP Basic
> credentials of a **post** endpoint are visible to anyone on that path (plain
> SOCKS5 and plain HTTP CONNECT provide no confidentiality). Use dedicated
> post-proxy credentials, not credentials reused for other services. Additionally, with
> `security.block_onion: false`, `.onion` targets may be forwarded to the post
> proxy as ordinary hostnames (a non-Tor-aware upstream mode cannot handle them
> and may leak the name through its own DNS or error paths);
> keep onion blocking enabled when a post pool is configured.

Recovery probes check protocol replies: a SOCKS5 probe is accepted only
if the reply selects one of the methods the proxy was actually offered, and an
HTTP probe is accepted only on a complete `HTTP/1.0` or `HTTP/1.1` status line
(3-digit code, 100–599), capped at 512 bytes excluding the terminating CRLF.

```text
pre_proxies: [
    http://192.0.2.10:8080|username:password
]
post_proxies: [
    socks5://192.0.2.11:1080
    http://192.0.2.12:8080|username:password
    :: [2001:db8::2]:1080
]
```

A bracketed IPv6 member starts with `[`, which Ktav would read as a nested array,
so write it as a literal item with the `:: ` prefix as shown. The addresses above
are documentation-only. An absent account field inherits its global pool;
`none` explicitly disables that hop; an array replaces the global pool. The
old `pre_socks5` / `post_socks5` fields are rejected at load time.

A **post** pool rotates: each target's registrable domain (eTLD+1, so
`a.example.com` and `b.example.com` share it) is assigned to one member and keeps
using it, while different sites spread over the members. When a member fails, the
next ones are tried within the setup deadline and the site moves to the member
that worked; a member whose proxy keeps failing is quarantined and re-checked in
the background through Tor, and returns to rotation once it answers again.
Failures that are not the proxy's fault (the target refuses, Tor itself is
unavailable) do not rotate and do not demote a member. An exhausted pool fails
the connection.

A **pre** pool rotates the same way (site assignment, failover, quarantine), but
every member is a full Tor client of its own, because a Tor client has a single
pre proxy. The main client bootstraps through the first member, in configuration
order, that answers a direct handshake check at startup (startup fails if none
does; a pool of one member is used as it is). The other members' clients start
in the background, a few at a time; a client that is still starting is passed
over while another member is ready, and an account's own pool starts on its first
use. The background starts and on-demand alternate starts share a startup cap of
three Tor clients at a time; the main client's bootstrap and the retries of
already-starting clients run separately from that cap. A member is rotated away
from only when the path through its pre proxy fails
(the client cannot reach Tor or build circuits); errors of the exit, the target
or a post proxy never rotate it. An unassigned timeout — the setup deadline
wraps the whole connector, post pool included, so the pre proxy cannot be
blamed — also does not rotate and does not demote a member. A member other
than the main one whose background bootstrap fails keeps its retained tunnel
and retries starting every 30 seconds, independently of quarantine; only a
client that cannot start behind its pre proxy is quarantined. A quarantined
member is probed directly with the
proxy handshake and, once it answers, returns to rotation and its client retries
starting. The configuration may name at most 16 distinct pre endpoints in total
(the main client's plus 15 more, one Tor client each); more is rejected at
startup. Every distinct effective pool composition (global and per-account,
for pre and post counted independently) occupies one rotation scope; at most
64 such sets are supported per direction and more is rejected at startup.
On reload, the same capacity is checked against the LIVE scope maps that
already include the pools retained by the running server, and the new
policy is rejected before it replaces the old one.
Every extra client downloads its own directory data on each start and
adds bridge load, so keep pre pools small.

**Android.** Post pools retain global and per-account rotation. For pre-routing, set `pre_proxies` to one loopback SOCKS5 member (`127.0.0.1:PORT|USERNAME:PASSWORD`) and set `bridges.auto_fetch: false`. Leave the bridge list empty for public relays or supply explicit plain, obfs4 or WebTunnel bridges. For transports, set `TOR_PT_BINARY=<nativeLibraryDir>/libpt-helper.so`. Direct probes are disabled. Accounts cannot override the upstream route. See [Android instances](docs/android/multi-instance.md) for process isolation, status and memory costs.

Protocol, endpoint and credentials participate in pre-owner identity. Errors
never negotiate a different proxy protocol or fall back to a direct route. HTTPS-to-proxy is not
part of this interface. All inbound proxy listeners use dual SOCKS5/HTTP CONNECT
framing; ordinary HTTP forwarding is not supported. See the
[CLI account-routing guide](docs/guide/auth.md#cli-prepost-routing) for examples
and the distinction between proxy credentials and listener account passwords.

The local Windows candidate has completed real HTTPS request/response checks for
all four pre/post protocol combinations, four configured-proxy failure controls,
and two overlapping authenticated account routes with distinct PT owners.
Normal Ctrl+Break shutdown of the CLI and its active PT children was also checked.
This is not an all-platform runtime claim or packet-capture evidence. Main/release
delivery and fresh CI for publicly reproducible dependencies remain separate.

## Global `pre_proxies` routing

Global `pre_proxies` uses explicitly configured plain bridges or the bundled
obfs4/WebTunnel transport. For PT bridges, the pre proxy supplies the carrier
before the existing transport handshake and TLS. External `TOR_PT_BINARY`
overrides are rejected in this mode. Whole-route application acceptance remains
separate from compilation and the PT contract tests.

Periodic maintenance checks channels through the same proxy protocol, endpoint and credentials.
Arti may reuse an existing channel, so this is not always a fresh reachability
check. A failed or incompatible configuration reload preserves the active route;
changing the proxy protocol, endpoint or credentials of the main client's member
requires a restart; the other members may be changed with the pool.

When its conditions are met, the watchdog requests closure of the existing
client's open channels without cancelling pending connections. Later requests
may create channels again through the same pre proxy. This does not replace the
client or guarantee network recovery. Model tests establish operation ordering,
not a real client's route. The separate CI contract includes local real-Tor
channel checks and negative mutations of channel termination and
reconfiguration; channel checks alone do not establish a complete
client → pre → Tor → post → target application exchange. The watchdog itself
never probes user targets through the client: closing the channels is not
verified by a fresh connection, so a heal that terminates successfully is not
proof of restored connectivity. The fixture uses the
Tor 0.4.9.15 source archive with a pinned SHA-256. Its archive signature was not
verified, so provenance is limited to the source and the recorded checksum.

Direct TCP probes, bridge discovery/downloads, seed bridges, untrusted PT binaries,
the warm pool and the separate circuit verifier are unsupported in this mode. Each maintenance
pass considers the first 30 bridges, at most eight concurrently, with up to
15 seconds per channel; the watchdog considers the first eight active bridges.
Pre-route observations do not update the bridge-health store.

The DNS listener and onion services are incompatible with global pre routing.
Soft failover is disabled because aggregate statistics do not prove route
ownership. Alternative account owners are not maintained by the global loop;
automatic recovery for those owners is not implemented here.

## Runtime and service behavior

- The console CLI and the Windows service share one Tokio runtime with **32 worker threads**.
- Retries are keyed to the SDK failure stage, not to the cause: every plain
  `Bind`/`Startup` failure of the SDK server is retried up to **3 more times**
  after 5, 10 and 20 seconds (35 s total backoff plus up to 199 ms of jitter
  per delay), even when the cause is permanent — e.g. an empty listener list
  or missing bridges. Config load/parse and SDK `Config`/`Runtime`/`Cleanup`
  failures are never retried. The wait is interrupted by shutdown. This is a
  startup retry, not automatic restart after a crash — whether a stopped
  service is relaunched depends on the OS supervisor's policy.
- On Windows, SCM **Stop** and **Shutdown** controls report `STOP_PENDING` before
  cleanup begins; the 180-second wait hint is a hint to the SCM, not a deadline.
- Fatal errors and panics of the Windows service are appended, best effort, to
  `<config-stem>.service-diagnostic.log` (e.g. `tor-socks5.service-diagnostic.log`)
  next to the config — protect the configuration directory and this file:
  panic messages can contain sensitive data. For config-parse
  failures only a fixed top-level message is written; parse details are withheld
  because they can echo secrets.

## Build

Requires Rust 1.92 or newer (edition 2021 for first-party crates).

For reusing the Arti 0.48 bridge, PT, and Windows patches in a fork, see [Using these patches in your own project](vendor/README.md#using-these-patches-in-your-own-project) for the tagged `[patch.crates-io]` setup.

The workspace resolves `ktav` 0.9.0, `resocks5-net` 0.6.0 and the five
`ptrs-gesher-*` 0.10.0 crates from the registry (crates.io). The SDK's
`AuthMethods::cleartext_only` policy delegates inbound password checks to
the existing host verifier without advertising unsupported secure
authentication. No sibling SDK or ptrs checkout, path override, Git pin or
per-command Cargo patch is required.

From the repository root:

```bash
cargo build --locked --release
# binary: target/release/socks5-proxy   (invoked as `tor-socks5`)
```

The ptrs-gesher 0.10.0 crates resolve from the registry; released bytes remain
a separate provenance boundary from the reviewed tree. The earlier runtime
acceptance used a debug CLI with SDK 0.4.1 and the older ptrs source. It
does not validate this dependency migration or establish a release-profile
acceptance run; no fresh CLI runtime acceptance is claimed.

### Code structure rules (checked in CI)

- A Rust file has at most **1000 lines** (`scripts/check-line-limit.sh`).
- A directory has at most **7 entries**, files and sub-directories together
  (`scripts/check-dir-entries.sh`; counts what git tracks).

`vendor/` (upstream Arti forks) is exempt. Directories that were already over
the limit when the rule was introduced are listed in the script's `BASELINE`
with their current size: they may not grow, new ones may not appear, and an
entry is lowered or deleted as the directory is split.

## Using the libraries (SDK)

The library crates come as one git dependency, `tor-socks5`
([`apps/sdk`](apps/sdk/README.md)): a facade that re-exports the workspace
crates as modules, picked by cargo features (the default set is Tor-free).
It is not published to crates.io. The Tor features link Arti and need the
[patch-kit](vendor/README.md#using-these-patches-in-your-own-project) in the
consumer's root `Cargo.toml`, otherwise Cargo resolves stock Arti and the
fixes are lost.

## Installing a prebuilt binary

The installer installs the **latest stable release** (not `main` or a prerelease), verifying SHA256
before installation — checksum only, no provenance/attestation check (see
[Publishing a release by tag](#publishing-a-release-by-tag) for `gh attestation verify`). On Unix, the file is replaced atomically; on Windows, replacement uses
renaming with rollback on failure.

Unix (Linux x86_64/aarch64 GNU/glibc and musl, macOS x86_64 and Apple Silicon):

```bash
curl -fsSL 'https://raw.githubusercontent.com/PHPCraftdream/tor-socks5/main/.github/install/install.sh' -o 'install.sh'
sh './install.sh'
```

Windows (x86_64, PowerShell 5.1 or 7):

```powershell
Invoke-WebRequest -Uri 'https://raw.githubusercontent.com/PHPCraftdream/tor-socks5/main/.github/install/install.ps1' -OutFile '.\install.ps1'
powershell -NoProfile -ExecutionPolicy Bypass -File '.\install.ps1'
# PowerShell 7: pwsh -NoProfile -File '.\install.ps1'
```

- Default directory: `~/.local/bin` (Unix), `%LOCALAPPDATA%\Programs\tor-socks5` (Windows);
  the install directory can also be set with the `TOR_SOCKS5_INSTALL_DIR` environment
  variable.
- Custom directory: `sh './install.sh' --install-dir "$HOME/bin"` (or the short `--dir`) / `powershell -NoProfile -File '.\install.ps1' -InstallDir "$HOME\bin"`.
- Version: the **latest stable release** is installed by default; a specific version is
  selected with `--version <v>` (POSIX) or `-Version <v>` (Windows), or the
  `TOR_SOCKS5_VERSION` environment variable. The leading `v` is optional (`0.3.2` and
  `v0.3.2` are equivalent).
- Alternative source: `--base-url <url>` / `-BaseUrl <url>` (or `TOR_SOCKS5_BASE_URL`)
  points the installer at an HTTP(S) URL, a `file://` URL or a local directory with
  the same flat filenames. **Every custom base requires an explicit version**
  (`--version` / `-Version` or `TOR_SOCKS5_VERSION`), including `file://` and local
  directory bases. Only the default official GitHub release source resolves the latest
  stable release automatically.
- Offline installation: `--from-dir <dir>` / `-FromDir <dir>` (or `TOR_SOCKS5_FROM_DIR`)
  installs from a local directory containing the archive and its checksum file(s).
  Checksums are mandatory there too: a `SHA256SUMS` manifest is preferred, with the
  legacy per-asset `.sha256` files as fallback when the manifest is absent — a
  directory without any checksum fails the installation (fail-closed). Give an
  explicit version, or `--from-dir` alone may infer it only when exactly one suitable
  version is present; this is the only source mode that infers a version and works
  fully offline. `--from-dir` and `--base-url` are mutually exclusive.
- Checksums: a `SHA256SUMS` manifest is preferred; the legacy per-asset `.sha256`
  files are used only when the manifest is absent. Verification fails closed for
  every version — a missing or mismatching checksum aborts the installation.
- Licenses: future flat releases include `LICENSE-APACHE` and `LICENSE-MIT`, installed
  into a `tor-socks5-licenses/` directory under the install dir. Installed files are
  tracked by the installer itself (not by any registry). A legacy binary installed by
  an older installer is untracked, but it can still be upgraded in place; until it is
  adopted by a new-installer install (or deleted manually), `--uninstall` will not
  remove it. Only exact installer-written files are removed: configuration, users,
  logs and data are never deleted, nor are foreign files inside
  `tor-socks5-licenses/`.
- Quiet/help: `--quiet` / `-Quiet` suppresses progress output; `--help` / `-Help`
  prints usage. On Windows, `-Proxy <url>` routes the download through a proxy.
- Uninstall: `--uninstall` (POSIX) / `-Uninstall` (Windows) removes the installed
  binary (and tracked licenses). Before stopping anything, the uninstaller checks
  for matching per-user autostart registrations for this executable (XDG autostart
  or LaunchAgents on POSIX; current-user startup registrations on Windows). If any
  remain, uninstall is refused. It does not remove or disable registrations on
  your behalf, and unrelated registrations for other executables are left alone.
  With registrations cleared, it only attempts to stop the default-config
  instance; it does not blindly disable an autostart registration. For each
  matching config, manually run the installed binary with that exact
  config and `disable --now`, for example
  `<installed-binary> --config "<config-path>" disable --now`, then retry uninstall.
  The uninstaller's stop attempt uses the default config only; also manually stop
  any running instance launched with a custom config that has no registration.
  An OS service is separate and must be stopped and uninstalled through
  `tor-socks5 service` first. On POSIX, a stop failure — including an old binary
  without the `stop` subcommand — aborts removal. For that legacy POSIX case,
  stop instances manually, upgrade the installation in place to a compatible
  installer-managed release, then retry uninstall. On Windows, a legacy release
  that runs but exits with code 2 (it predates the `stop` subcommand) is
  treated as not running; a binary that cannot be launched or a genuine stop
  failure keeps the binary. The PATH line/entry the installer added is removed
  again; configuration, users, logs and data are never deleted.
- Profiles (POSIX shell startup files and the Windows user PATH): on both
  platforms the install directory is added to the PATH **by default**. On POSIX
  one marker-commented line is appended to the shell startup files `~/.profile`
  and `~/.bashrc` (on macOS also to `~/.zshrc`) (`--no-path` or `TOR_SOCKS5_NO_PATH=1` opts out; the edit is skipped
  non-fatally when the directory contains characters unsafe for a quoted line,
  or the profile is unusable).
  On Windows the directory is added to the **user** `PATH` (`-NoAddToPath` opts
  out) as an entry tracked by the installer itself (not registry-owned):
  existing entries and their kind are preserved, and on uninstall only the
  entry the installer added is removed, restoring the previous registry state
  (the value kind is preserved; an originally empty value stays empty, an
  originally absent value is removed again). On POSIX the line is recorded in
  the installer's ownership marker and only that exact line is removed on
  uninstall from each managed profile; everything else in the profile is preserved byte-for-byte.
  Whenever the directory is not on the current `PATH`, the installer prints
  the exact `export PATH=...` command for the current shell.
- Configuration files are **not** modified; sudo or administrator privileges are not
  required.
- Automatic startup is not configured by the installer; use `tor-socks5 enable`
  (per-user desktop autostart) or `tor-socks5 service install` afterwards if you
  want it.
- Updating a running application: no shutdown is required — the running binary is
  renamed and the new one takes its place. On Unix, the old file is replaced
  atomically (`rename`) and the running process continues using the old version; on
  Windows, the running `tor-socks5.exe` is renamed to
  `tor-socks5.exe.old.<unique suffix>` and the new binary takes its place. A running
  process does not switch to the new version automatically — restart it manually.
- A failed installation keeps the previous installation intact. Old copies are
  deleted only when exclusive access is available; copies that are in use or
  inaccessible are kept until the next installation. Cleanup is limited to the
  reserved names `tor-socks5.exe.old.<32 hex>`; on Windows, a backup held by a
  running process may be collected later.
- Replacement on Windows is a transaction with rollback (the backup is restored on failure), not
  an atomic replacement: in theory, there may be a brief interval with no executable at the canonical path.
- GNU is selected only for the known legacy latest release `v0.2.0`, only on x86_64, and only if `getconf GNU_LIBC_VERSION` explicitly confirms glibc; otherwise, the installer stops. **`v0.2.0` is reserved for that existing legacy release and must not be reused for a new release/tag.** For new Linux releases, the installer always requests a static musl archive for x86_64/aarch64, regardless of libc detection (including an unknown libc); GNU archives are available for manual download.
- Legacy latest handling is limited to `v0.2.0`: other historical Linux assets are not assumed to exist, and installation fails if they are missing. The installer does not run the downloaded binary; SHA256 and the archive structure are checked before replacing the destination, and network/TLS/checksum failures do not cause a switch to another target.
- Static musl binaries usually work on GNU and musl userspaces, but require a compatible Linux kernel and CPU; no minimum kernel version or support for older hardware is promised. GNU archives depend on the build runner's glibc baseline (no minimum version is pinned).

### Configuration resolution and first-run creation

The installer only places the binary in the installation directory; it does **not** launch
the application or create configuration files. The config file (`tor-socks5.ktav`) is
resolved in one fixed order, identically everywhere (foreground run, lifecycle verbs and
other CLI verbs):

1. `--config <path>`;
2. else `$TOR_SOCKS5_CONFIG`;
3. else an **existing** `tor-socks5.ktav` in the **current working directory**
   (an existing CWD config keeps priority over the per-user default);
4. else the per-user default: `$XDG_CONFIG_HOME/tor-socks5/tor-socks5.ktav`
   (`$HOME/.config/tor-socks5/tor-socks5.ktav` when `XDG_CONFIG_HOME` is unset)
   on Unix, `%APPDATA%\tor-socks5\tor-socks5.ktav` on Windows.

When the resolution falls through to the per-user default and that file is missing, a
default template — `tor-socks5.ktav` plus its `tor-socks5.bridges.ktav` bridge pool — is
created there. This creation happens for a **bare foreground run** (`tor-socks5`), and for
`start` and `enable`, but only under the default resolution: an explicit `--config` path or
`$TOR_SOCKS5_CONFIG` is never created. `stop`, `status`, `restart` and `disable`
(including `disable --now`) create nothing.

An OS service installed by an earlier release must be installed again with
`tor-socks5 service install`, so that these lifecycle commands leave its process alone.

The binary and configuration directories are unrelated: the binary does not look for
configs next to itself. This allows several nodes on one machine to use different
settings via explicit paths. The examples below assume the configuration files
already exist at those paths — they are **not** created by the commands shown
(the binary directory does not need to be in PATH):

```bash
# First terminal: settings in "$HOME/node-a/tor-socks5.ktav".
tor-socks5 --config "$HOME/node-a/tor-socks5.ktav"
# Second terminal: settings in "$HOME/node-b/tor-socks5.ktav".
tor-socks5 --config "$HOME/node-b/tor-socks5.ktav" --angel
```

```powershell
# First terminal: settings in "$HOME\node-a\tor-socks5.ktav".
& "$env:LOCALAPPDATA\Programs\tor-socks5\tor-socks5.exe" --config "$HOME\node-a\tor-socks5.ktav"
# Second terminal: settings in "$HOME\node-b\tor-socks5.ktav".
& "$env:LOCALAPPDATA\Programs\tor-socks5\tor-socks5.exe" --config "$HOME\node-b\tor-socks5.ktav"
```

## Managing a running instance

Top-level verbs manage one background instance per config file. The config is
resolved exactly as at normal startup (see *Configuration resolution and first-run
creation* above); `start` and `enable` — like a bare foreground run — create the
per-user default template on first use, and only under the default resolution;
`stop`, `status`, `restart` and `disable` (including `disable --now`) create
nothing.

```bash
tor-socks5 start     # launch a detached instance for this config
tor-socks5 stop      # gracefully stop it
tor-socks5 restart   # graceful stop, then spawn a detached replacement
tor-socks5 status    # is an instance running for this config?
tor-socks5 enable    # register per-user desktop autostart for this config
tor-socks5 disable   # remove that registration
```

- **`enable` / `disable` and `--now`:** the last two verbs only change the
  registration. `--now` opts into immediate action: `enable --now` also starts
  the instance, `disable --now` also stops it.
- **Per-user desktop autostart vs a service install:** `enable` registers an
  autostart entry for the current user (starts at login); it is not supervised.
  For start-on-boot operation under the OS supervisor (systemd, launchd,
  Windows SCM, rc.d) use `tor-socks5 service install` — the two mechanisms are
  independent.
- **Registrations contain no secrets.** `enable` records the executable path,
  the canonical config path and an optional `--upstream HOST:PORT` (or
  `--no-upstream`); it rejects `--upstream-user` and `--upstream-pass`.
- **Foreground still works.** Plain `tor-socks5` (with or without `--config`)
  runs the proxy in the foreground as before; the lifecycle verbs complement
  it, they do not replace it.
- **Matching config, per-instance ownership.** Instance state is keyed to the
  canonicalised config path, so each verb acts only on the instance that uses
  the same config. The verbs are local-only: when no lifecycle instance
  exists they never fall back to an installed OS service — `status` reports
  "not running" (exit nonzero), and the error paths of `start`/`stop`/`restart`
  advise `tor-socks5 service status/start/stop` to manage the service
  explicitly.
- **Old binaries cannot be controlled.** `stop`/`restart` reach a running
  instance through its own lifecycle command channel; an instance of an older
  tor-socks5 that does not expose that channel cannot be signalled — stop it
  with its own means. Liveness is proven by an OS file lock, never by the
  recorded PID.

For per-config lifecycle ownership, Unix state is stored under `$XDG_DATA_HOME/tor-socks5/lifecycle` (or `$HOME/.local/share/tor-socks5/lifecycle` when `XDG_DATA_HOME` is unset). `XDG_DATA_HOME` and `HOME` (by convention) must be absolute. `XDG_RUNTIME_DIR` is intentionally ignored because it may be session-scoped, unavailable to service processes, or changed across logins. The state directory is owner-only (`0700`) and must be a real directory owned by the current user; inaccessible or unsafe paths fail closed rather than being treated as absent.

On Unix the command socket normally resides in that private state directory. When its encoded pathname exceeds the Unix-domain socket byte limit, lifecycle uses a short socket name in a per-user `0700` directory under the fixed `/tmp` root, creating that directory if it is missing (canonicalised to `/private/tmp` on macOS). The root must be a real, root-owned directory with sticky mode `1777`; the per-user fallback must be a real, current-user-owned `0700` directory, whether it existed beforehand or was created for this socket. Unsafe permissions fail closed; lifecycle never chmods an existing fallback directory.

### Publishing a release by tag

Tags in the formats `vX.Y.Z` (stable) and `vX.Y.Z-rc.N` (prerelease) are supported;
build metadata (`+`) and leading zeros (`v01.2.3`) are not accepted. **`v0.2.0`
is reserved for the existing legacy release and must not be reused.** Derive the
new tag from the approved release commit's `[package].version` in
`apps/socks5-proxy/Cargo.toml`; preserve any prerelease suffix exactly. Before
creating or pushing the tag, resolve the complete workspace dependencies using
Cargo's `--locked` mode (without `--no-deps`), then validate the derived tag
against that manifest with `.github/release/validate-tag.sh`. Commit the approved
manifest and matching lockfile together before publishing.

```bash
cargo metadata --locked --format-version 1 >/dev/null && \
version="$(python3 -c 'import tomllib; print(tomllib.load(open("apps/socks5-proxy/Cargo.toml", "rb"))["package"]["version"])')" && \
tag="v${version}" && \
bash .github/release/validate-tag.sh "$tag" apps/socks5-proxy/Cargo.toml && \
git tag "$tag" && \
git push origin "$tag"
```

Pushing a tag **automatically runs full CI**: the release workflow invokes the
reusable CI workflow with `mode=sprint-full` for the tagged commit before any
release artifacts are built or published. Ordinary affected-mode CI does not
substitute for it.

Both musl targets (`x86_64`/`aarch64-unknown-linux-musl`) are built with the
**pinned Rust 1.100.0** toolchain (identity checked before the build) and run
an offline **Alpine smoke** check on the produced static binary; non-musl
targets keep the stable toolchain.

Every one of the **29 release assets** (7 targets × archive + `.sha256` +
source companion + companion `.sha256`, plus the `SHA256SUMS` manifest) carries
**keyless GitHub provenance**
(SLSA attestation signed by the release workflow's OIDC identity). Verify a
downloaded file against the repository, the signing workflow and the tag ref:

```bash
gh attestation verify tor-socks5-v0.3.2-x86_64-unknown-linux-musl.tar.gz \
  --repo PHPCraftdream/tor-socks5 \
  --signer-workflow PHPCraftdream/tor-socks5/.github/workflows/release.yml \
  --source-ref refs/tags/v0.3.2
```

The installers (`.github/install/install.sh` / `install.ps1`) verify the
**SHA256 checksum only**; they do not check attestations. Verify provenance
yourself with `gh attestation verify` as above.

Publication is automatic — there is no separate "manual publish" step. After a tag is pushed,
the `.github/workflows/release.yml` workflow:

- builds 7 native binaries (Linux x86_64 GNU/musl, Linux aarch64 GNU/musl, macOS x86_64/aarch64, Windows x86_64 MSVC) and publishes **29 assets**
  (`tor-socks5-<tag>-<target>.tar.gz/.zip` + `.sha256`,
  `tor-socks5-<tag>-<target>-source.tar.gz` + `.sha256`, per target, plus a
  combined `SHA256SUMS` manifest);
- re-checks the **remote tag** before publishing: the tag must exist on the
  remote and point at the commit being released;
- first stages everything in a **draft release**. Before attestation/upload, the
  final local archive gate recomputes SHA-256 for every binary and source archive,
  checks each sidecar byte-for-byte, and generates or verifies the combined
  `SHA256SUMS`; source companions are also verified. Each executable archive
  must contain exactly three flat, nonempty regular files: the target binary
  (`tor-socks5` or `tor-socks5.exe`), `LICENSE-MIT`, and `LICENSE-APACHE`.
  Their bytes must match the build binary and repository license inputs, and
  Unix binaries must retain the executable bit. The archived binary's
  `--version` output must match the tag exactly. Native offline-installer smoke
  checks use `--from-dir`/`-FromDir` with an explicit `--version`/`-Version`,
  verify the archive checksum, install in an isolated destination, and compare
  the installed binary and both licenses byte-for-byte; installer PATH opt-outs
  are passed explicitly. This smoke covers Linux musl, macOS and Windows native
  targets, and its invocation requires `--installer-smoke`. GNU targets require
  `--run-version --gnu-inspect` instead. After upload, a read-only remote
  inventory check requires the exact expected asset-name set (29 assets, each
  exactly once), uploaded status and matching sizes. Missing, duplicate,
  unexpected or invalid assets
  block publication; nothing is silently deleted or repaired remotely, and the
  draft requires manual reconciliation. A leftover draft may be resumed and
  the 29 expected assets re-uploaded, but the exact inventory check still must
  pass before publication;
- selection of the stable release for `/releases/latest` is left to GitHub's rules (`legacy`):
  publication does not force every new maintenance tag to become latest;
  a prerelease (`vX.Y.Z-rc.N`) is published with the prerelease flag and **never**
  becomes latest;
- rerunning for a published tag is a safe no-op only when the expected required
  assets are complete and uploaded. The current 29-asset set includes
  `SHA256SUMS`; the existing published-release policy also accepts the older
  complete 28-asset set when `SHA256SUMS` is absent. If that manifest is present,
  it must be a single valid asset. Published files are never overwritten or
  deleted; missing or invalid required assets are refused for manual
  reconciliation.

Rules by owner and ref: releases are built **only from tags** (the workflow has
no branch trigger), and tags are expected to point at commits on **`main`**
after review; pushes to `main` and PRs do not publish anything — PRs only run
offline checks of the helpers (tag validation and publication logic with a mock
`gh`).

## Quick start

```bash
# 1. Copy the example config (the bridge pool lives in its own file, created on first run):
cp tor-socks5.example.ktav tor-socks5.ktav   # Windows: copy tor-socks5.example.ktav tor-socks5.ktav

# 2. Start the proxy once: it creates tor-socks5.bridges.ktav next to the config.
#    Add at least one working bridge under `lines` there, then start it again.
#    The proxy listens on 127.0.0.1:1080 by default.
#    (tor-socks5.ktav is .gitignore'd — your local edits stay out of version control.)
tor-socks5

# 3. Send traffic through it:
curl --socks5-hostname 127.0.0.1:1080 https://check.torproject.org/
```

> A working bridge is required to bootstrap. Once Tor is up, `tor-socks5 bridges fetch` can
> discover more bridges for you.

For optional authenticated monitoring, see [mcp-jack setup](docs/mcp-jack.md). The mcp-jack admin interface exposes mutation tools that make persisted configuration changes; see the [admin mutation overview](docs/mcp-jack.md#admin-mutations) for the tool list and the security and recovery boundaries. An administrator key gives full control: any setting and the config files themselves, refused only when the server would not start with the result. Admin `log_tail`/`log_search` read the configured log file and its rotation slots, refusing symlinks and special files (the log directory must be trusted); see [what clients can read](docs/mcp-jack.md#what-clients-can-read).

## Configuration

Config is a [Ktav](https://github.com/ktav-lang/rust) file. Resolution order:

1. `--config <path>` flag, then
2. `$TOR_SOCKS5_CONFIG`, then
3. an existing `tor-socks5.ktav` in the current directory (copy from `tor-socks5.example.ktav`), then
4. the per-user default (see [Configuration resolution and first-run creation](#configuration-resolution-and-first-run-creation)).

The configuration is **two files** next to each other:

- `tor-socks5.ktav` — the main config, edited by hand; the program never rewrites it while running;
- `tor-socks5.bridges.ktav` — the bridge pool (`lines`, `sources`, health thresholds), which the
  program rewrites as the pool changes (new bridges merged in, dead ones pruned). It is created
  with defaults on first run; its path is always `<main config stem>.bridges.ktav`. Default
  creation (and `service install`, which also creates a default config) never overwrite an
  existing bridges file — the pool you already have is preserved. When a sparse existing bridges
  file is saved, keys you omitted that match the built-in defaults are not re-added; a save
  keeps best-effort comments on single array appends; a batch removal over an
  uncommented part may replace that part as a whole (even the whole array), while
  removals touching commented elements are cut one at a time; and a layout the
  point editor cannot handle may be rewritten canonically (the saved file
  always reads back as the saved state). The `config migrate` backup is created with exclusive
  access and synced before the new file replaces the old one.

On Unix, newly created or replaced guarded data files and lock files (the main config, the
bridges file, the users file, the onion services file, DNS history/cache files) are written
with mode 0600, owned by the user running the writer. Existing SQLite databases and their
`-wal`/`-shm` sidecars and their locks are tightened to 0600 on open; other files created by
older versions with looser modes are not changed in place — check their permissions manually.
Protect the containing directories too (including Windows ACLs); run the CLI as the service
user (on Unix and Windows alike) so the data is not readable by other local accounts. Lock waits: `PathLock::acquire` defaults to 15 seconds; CLI-side saves and the
production bridge writer wait 60 seconds (`CLI_LOCK_WAIT`); the candidate pool waits
120 seconds (`POOL_LOCK_WAIT`); the DNS statistics store uses a 2-second wait.
First-time auth provisioning waits unbounded on the registry transaction lock
(`PathLock::acquire_unbounded`). A reported failure to sync the parent directory after the
rename does not mean the save failed — the data itself is in place.

The block below is the **canonical complete reference of the main config**: every section and
field, shown at its built-in default (mirroring `packages/proxy-config/src/lib.rs`); the bridges
file has its own reference further down. The committed starter template
`tor-socks5.example.ktav` — a bare default `tor-socks5.ktav` is also auto-created on first run — is
a shorter, ready-to-edit subset of the same defaults; any key you omit keeps the default shown here.

```ktav
## Canonical complete configuration reference: every section and field
## at its built-in default (mirrors packages/proxy-config/src/lib.rs).
## Any key you omit keeps the default shown here.

## Onion-service circuit length: 2 or 3 hops (default 3). Applies only to the
## client's onion circuits (rendezvous, introduction, HsDir); 2 drops the middle
## relay and reduces anonymity. Ordinary exit circuits are always 3 hops: exit
## relays refuse streams from a 2-hop circuit that starts at a bridge.
tor.circuit_hops: 3

## How many primary guards (bridges) the circuits are spread over: 1, 2 or 3
## (default 1). 1 is stock behavior: every circuit of the process — onion
## services included — uses the first usable guard, and a guard failing
## rebuilds every circuit at once. 2 or 3 split that load, so one bridge
## failing disturbs only a part of the circuits; more bridges then see this
## client's traffic. Meant for censorship circumvention under load, not
## anonymity. See docs/guide/bridges.md.
tor.guard_spread: 1

## Exit country: a two-letter code such as DE. Client traffic then leaves Tor only
## from exits in that country; with no usable exit there, connections fail. Fewer
## exits mean less anonymity and often less speed. Leave it out for any country.
## tor.exit_country: DE

## Addresses to listen on — one SOCKS5 + HTTP CONNECT listener per address.
## Accepts a scalar or list; each value also accepts host1,host2:port.
## Example: listen: 127.0.0.1,[::1]:1080 (IPv6 must be bracketed).
## Expanded addresses are deduplicated, keeping the first occurrence;
## config writeback uses the expanded list.
## AddrInUse, PermissionDenied and AddrNotAvailable are skipped with
## WARN and a reason. At least one bound listener serves; all failing
## is an error. Other bind errors remain hard failures.
## An address skipped because it was unavailable at startup is retried
## every fixed 30 seconds; if it binds, it serves SOCKS5 and HTTP CONNECT.
## Occupied or permission-denied addresses are not retried periodically;
## ports are never seized or reused. Retry is server-scoped and stops at
## shutdown. Startup still fails if every address fails. Already-bound
## addresses are not monitored or rebound.
listen: [
    127.0.0.1:1080
]

## Logging: default level, per-target overrides, sink, ANSI color.
log.default: info
log.targets.socks5_proxy: debug
log.targets.arti_wrapper: debug
log.targets.bridge_line: debug
log.targets.tor_socks5_server: info
log.targets.tor_: warn
log.targets.arti_: warn
## stderr (default) | stdout | file
log.output: stderr
## Path used when output: file (empty falls back to stderr)
## When set, this file is the active log path: it rotates by size and six
## numbered archive files are kept. See docs/guide/ops/logging.md.
log.file:
## Colorize on a real terminal; forced off for file/pipe output
log.ansi: true

## NOTE: `socks5_proxy: debug` (and any `tor_socks5_server: debug` or
## `trace`) makes debug log lines disclose client origin addresses
## (IP:port, .onion name). The default config pins `tor_socks5_server: info`;
## legacy configs that only set `socks5_proxy: debug` still inherit that
## debug level for the server crate — tighten it if addresses must not be
## logged.

## Stale-channel watchdog: rebuilds the Tor client when connects keep
## failing against channels left half-open by a silent network change.
## While serving, the server logs unexpected exits or panics of background
## producers; it does not automatically restart or stop them.
watchdog.enabled: true
## Seconds between watchdog checks
watchdog.check_interval_secs: 45
## Seconds without a successful connect before a rebuild
watchdog.stale_after_secs: 180
## Minimum seconds between two rebuilds
watchdog.rebuild_cooldown_secs: 300
## Soft failover: consecutive circuit failures before the watchdog
## steers arti's guard manager away from a degraded bridge
watchdog.failover_min_circuit_fails: 3
## A replacement must be this many circuit-failures healthier
watchdog.failover_min_margin: 2
## Minimum seconds between failover signals for the same bridge
watchdog.failover_signal_cooldown_secs: 600

## Background warm pool of bridge channels (opt-in; prep only — it does
## not choose which bridge carries traffic).
warm_pool.enabled: false
warm_pool.pool_size: 3
warm_pool.refresh_interval_secs: 60

## Periodic connection-health summary line (pure observation).
conn_health.enabled: true
conn_health.interval_secs: 60

## Optional: egress through an upstream SOCKS5 proxy instead of Tor.
## When enabled, Tor is not started and dns_server must stay off.
## With security.block_onion: false, .onion names can be sent to this
## non-Tor-aware upstream, exposing them to its DNS and error handling.
upstream.enabled: false
upstream.address: 127.0.0.1:9050
upstream.username:
upstream.password:

## Local proxy authentication (RFC 1929 / HTTP Basic). The CLI needs neither field
## set — it auto-detects tor-socks5.users.ktav next to this config.
## Both exist mainly for the Android JNI FFI crate. See docs/guide/auth.md.
auth.enabled: true
auth.users_file:

## Destination policy: refuse .onion targets at the listener.
security.block_onion: true

## Client access control: two independent policies.
## security.client_access.allowed_clients protects the SOCKS5/HTTP
## CONNECT listeners (CLI and Android FFI); dns_server.client_access.allowed_clients
## protects the DNS listeners (UDP+TCP). Each value is a single scalar string,
## parsed at load time.
security.client_access.allowed_clients: *
dns_server.client_access.allowed_clients: *
## Grammar: comma-separated tokens, each validated (including tokens
## after a leading *):
## *  allow everyone (the default when the key is absent;
##    an explicitly empty string is a load error; there is no "deny all" syntax)
## loopback  strictly lowercase: only 127.0.0.0/8 and ::1
## exact IPs: 192.168.1.5, 2001:db8::1
## IPv4 wildcard octets: 192.168.*.* (shorthand 192.168.* == 192.168.*.*)
## IPv6 wildcard hextets: 2001:db8:* (any suffix after the first two),
##   2001:db8::* == 2001:db8:0:0:0:0:0:* (:: expands to exact
##   zeros, never wildcards)
## mapped: ::ffff:192.168.*.* compiles to an equivalent IPv4 rule
## Errors: hostnames, CIDR, ports, zone IDs, ranges, partial *
## (192.168.1*), leading zeros. Names are never resolved through DNS.
## The proxy ACL rejects a peer before the handshake (silently closing the connection); when
## authentication is enabled, a successful login is followed by an additional check
## against the account's allowed_clients field in tor-socks5.users.ktav —
## before any outbound traffic. See docs/guide/auth.md and
## docs/guide/dns-server.md.
## Example with concrete values:
## security.client_access.allowed_clients: 127.*, ::1
## dns_server.client_access.allowed_clients: loopback

## Bridge hostname resolution (used while probing bridges, before Tor
## is up). DoH races a built-in pool of public providers with pinned
## IP bootstrap addresses; system DNS is opt-in because carrier DNS
## may be blocked. Not to be confused with dns_server.* below.
dns.doh_enabled: true
dns.system_fallback: false

## Optional local DNS server (default OFF): clients send plain UDP/TCP
## DNS queries; each is answered via public DoH providers with every
## exchange tunnelled through Tor. Requires the Tor egress (a startup
## error when upstream.* is enabled). The TTL cache lands in a
## .dns-cache file next to this config. History and prefetch
## default on; see docs/guide/dns-server.md for the trade-offs.
dns_server.history_enabled: true
dns_server.prefetch_enabled: true
## Details: tor-socks5 help
## dns-server.
dns_server.enabled: false
## Bind addresses; one atomic UDP+TCP pair per successful address.
## Deliberately not 53 (privileged). Accepts a scalar or list, as with listen.
## Each value accepts host1,host2:port; IPv6 must be bracketed:
## dns_server.listen: 127.0.0.1,[::1]:15353
## Expand/deduplicate keeping the first occurrence; writeback uses a list.
## An unavailable address is retried every fixed 30 seconds; if it binds,
## serve an atomic UDP+TCP pair. Occupied or permission-denied addresses
## are not periodically retried. No port seizure or reuse tricks; retry is
## server-scoped and stops at shutdown. Startup still fails if every address
## fails. Already-bound addresses are not monitored or rebound.
## Local policy and recursion guards use only successfully bound endpoints.
dns_server.listen: [
    127.0.0.1:15353
]
## Drop the built-in provider pool; keep only the custom entries
dns_server.disable_builtin_providers: false
## Operator-added DoH providers, merged after the built-ins. `ip` is
## the address the DoH TCP connection opens to THROUGH Tor; hostname
## is only TLS SNI + the HTTP Host header.
dns_server.custom_doh_providers: [
    {
        ip: 9.9.9.9
        hostname: dns.quad9.net
        path: /dns-query
    }
]
## Per-mask exceptions: hosts matching any glob in `patterns` skip the
## DoH-over-Tor pool and resolve via the OS resolver (resolver: system)
## or one plain DNS server (resolver: dns + server ip:port). One entry
## takes a whole list of masks (a lone string is read as a one-element
## list). First match wins, in list order. A matching host LEAVES the
## Tor tunnel — see the warning in docs/guide/dns-server.md.
dns_server.overrides: [
    {
        patterns: [
            *.lan
            *.home.arpa
        ]
        resolver: system
        server:
    }
    {
        patterns: [
            ns.home.arpa
        ]
        resolver: dns
        server: 192.168.1.1:53
    }
]
```

> **Ktav comments are `##` at the start of a line** (a single `#` is content, and there are no
> trailing/inline comments — a value runs verbatim to end of line).


### Onion services

Onion services live in their own file next to the main config, `tor-socks5.onion.ktav`
(`<stem>.onion.ktav`, like `tor-socks5.bridges.ktav`), and that file is the only source of the
services. Each entry launches one service at startup and forwards its onion ports to local
`host:port` targets: `ports: [ 80=127.0.0.1:8080 ]` publishes an onion address whose port 80
reaches a local web server. Hosting permits 32–256 forwarded streams per service, with 16 concurrent circuit handlers and 16
streams per circuit; total forwarded streams are capped
at 512 across all hosts in the process. At most 4 services start at once across hosts, and bridge
group startup retries reset after 600 s reachable. See the [full onion-service guide](docs/guide/ops/onion-service.md)
for limits and group retry windows. `nickname` must match `A-Za-z0-9_-` (max 25 chars); `enabled`
defaults to `true`, so a service can be paused by setting it to `false`; an enabled service needs
at least one port. The file also holds the service's identity:

```ktav
## Onion services of tor-socks5. `key` is the secret identity of a service: keep this file private.
services: [
    {
        nickname: web
        enabled: true
        address: 6oglpb2ubuf72tczfd6iwwqvvmlb6s2jlrzxgwtctmzfrnse2qluqaqd.onion
        key: LS0tLS1CRUdJTiBPUEVOU1NIIFBSSVZBVEUgS0VZLS0tLS0K
        ports: [ 80=127.0.0.1:8080, 443=127.0.0.1:8443 ]
    }
]
```

- `key` is the secret key of the service (the base64 of the Arti key file, one long line; the
  one above is a placeholder) and `address` the address that key gives. The address cannot be chosen, only stated: a start refuses an address
  that its key does not give.
- Both are optional. A service without a key gets one at its first start, and the program
  writes `key` and `address` back into the file, so afterwards everything about the service is
  in this one file. The Arti keystore is only a copy that each start refreshes from the file.
- The file holds secret keys, so treat it like a private key: it is written with owner-only
  permissions where the OS has them, and `/tor-socks5.onion.ktav` is in `.gitignore`.
- A config from an older version has the `onion_services` section in the main file; loading it
  fails with the command that converts it, `tor-socks5 config migrate`, which moves the section
  into this file (the keys follow at the first start).

An IPv6 target must be bracketed (`443=[::1]:8443`), and because Ktav reads an unquoted `[` as
the start of an inline compound, such a mapping needs the block-list form with the `::` literal
marker:

```ktav
services: [
    {
        nickname: web6
        ports: [
            80=127.0.0.1:8080
            :: 443=[::1]:8443
        ]
    }
]
```

The services are managed from the CLI (stop the server first: it writes the same file and holds
the keystore lock while services run):

```bash
tor-socks5 onion new <NICK> [--port 80=127.0.0.1:8080]... [--vanity PREFIX] [--threads N] [--timeout DURATION] [--bridge-group NAME [--bridges N]]
tor-socks5 onion list
tor-socks5 onion show <NICK>
tor-socks5 onion export <NICK> --out <FILE>
tor-socks5 onion import <NICK> <FILE> [--port 80=127.0.0.1:8080]... [--bridge-group NAME [--bridges N]]
tor-socks5 onion remove <NICK> --yes
```

`new` and `import` record the service with its key and address in the file; with at least one
`--port` the service is enabled, without one it is created disabled. `--vanity` mines an address
starting with the given base32 prefix (a-z, 2-7, up to 8 chars); the full guide — quick start,
vanity tables, security and diagnostics — is in
[docs/guide/ops/onion-service.md](docs/guide/ops/onion-service.md).
`--bridge-group NAME [--bridges N]` records the service in a bridge group: the name is
`a-z 0-9 _ -` (at most 25 bytes) and `bridges` is 1 to 8 (default 2) and needs the group name; a
wrong value is refused before any key is made or the file is touched.

Explicit shortening wins: `tor.circuit_hops: 2` on any Tor client, or `circuit_hops: 2` or `3` on an enabled service, disables vanguards client-wide with one startup warning (including settings inherited by bridge-group services). Hosting otherwise uses Auto Lite with normal `3`/`4` paths. Ordinary exit circuits remain three hops and are unchanged. These settings are restart-only.

Legacy `onion_services` in the main config must be migrated with `tor-socks5 config migrate`; service identities are then carried into the process keystore at startup. Nickname matching is case-sensitive, and case-only aliases are rejected. Replacing or removing services also replaces or removes their keystore copies — in the process keystore and, for bridge-group services, in the group store (`arti-data/group-<name>/state/keystore`), including group directories left obsolete in the standard layout.


```ktav
services: [
    {
        nickname: web
        enabled: true
        ports: [ 80=127.0.0.1:8080, 443=127.0.0.1:8443 ]
        circuit_hops: 2
    }
]
```

`bridge_group` (a name, `a-z 0-9 _ -`) and `bridges` (`1..=8`, default `2`) put a service on a Tor
client of its own that uses only that many of the bridges, so one failing bridge does not touch
the other groups; services with the same group name share the client, and the enabled services of
a group must state the same `bridges`. Without `bridge_group` a service uses the process-wide
client. See [bridge groups](docs/guide/ops/onion-service.md#bridge-groups).


### The bridges file

Unmarked `lines` and the optional `<stem>.seeds` file are trusted:
private, loopback and CGNAT endpoints are allowed. Downloaded and pooled
candidates face stricter checks on the dial target and every DNS answer selected
for probing. Marked downloads keep these checks after promotion, but independent
transport lookups are not covered. **Copy and back up `<stem>.bridges.downloaded`
with the config**: it contains sensitive full bridge lines. A missing file is
treated as a legacy list; lost marks cannot be inferred from `lines`. See the [bridge guide](docs/guide/bridges.md).

`tor-socks5.bridges.ktav` holds the bridge pool. It is the **canonical complete reference** of
that file (every key at its built-in default); the keys are top level — there is no `bridges.`
prefix and no wrapping section. The program edits the file whenever the pool changes, changing only the
values that differ (comments are preserved where possible), so hand edits are best made while the service is stopped. A missing file means
"built-in defaults"; it is created on the first run.

```ktav
## Bridge lines in torrc format (obfs4 / webtunnel).
lines: [
    obfs4 198.51.100.7:9001 FINGERPRINT cert=... iat-mode=0
]

## Where `tor-socks5 bridges fetch` pulls fresh bridge lists from. A
## source is at minimum { url: ... }; label, headers (full Name: Value
## lines) and cookies (name=value) are optional, for collectors that
## need an API token or session cookie. allow_credentials_cross_origin
## (default false) opts in to sending those headers/cookies to redirect
## targets on a different origin. Omit the key for the built-in pool.
sources: [
    {
        label: private-collector
        url: https://api.example.org/bridges
        headers: [
            Authorization: Bearer SECRET
        ]
        cookies: [
            session=abc123
        ]
        allow_credentials_cross_origin: false
    }
]

## If no configured bridge is reachable at startup, try the optional
## <stem>.seeds file next to the main config. No seeds are embedded.
use_seeds: true
## Top up from the local pool first. Maintenance allows source downloads
## at most once per 15 minutes, only when still short.
auto_fetch: true
## Target usable count (at least one when a transport is preferred)
min_alive: 8
## Reject a bridge-list response larger than this many MiB
max_body_mib: 64
## For either failure limit, 0 or 4294967295 disables that pruning rule.
## Counted TCP failures before pruning
max_fails: 24
## Rate-limit window for that counter, in minutes
fail_window_mins: 60
## Periodic checks in minutes (0 disables only the timer). All triggers
## share a 60-second cooldown after each maintenance cycle.
recheck_interval_mins: 60
## Counted circuit failures before pruning, even if TCP works
max_circuit_fails: 5
## Rate-limit window for that counter, in minutes
circuit_observation_window_mins: 30
## Override iat-mode on every obfs4 line: 0 keeps published values,
## 1 on, 2 paranoid (costs latency and throughput)
iat_mode: 0
## Preferred transport: any | obfs4 | webtunnel — a preference; the
## rest of the pool stays available as fallback
transport: any
```

### Upgrading from the old layout

Earlier versions kept the bridge pool as a `bridges` section inside `tor-socks5.ktav` and wrote
each DNS exception mask as `pattern: <mask>`. Such a config is **rejected at start** with an error
naming each difference. Convert it with the service stopped:

```bash
tor-socks5 config migrate --config /path/to/tor-socks5.ktav
```

The `bridges` section moves into `tor-socks5.bridges.ktav`, every `pattern: X` becomes
`patterns: [X]`, and the old file is kept as `tor-socks5.ktav.bak-N`. Nothing is written unless
the converted result is valid, and a config that is already current is left untouched.

Other auxiliary files live next to the main config: `tor-socks5.users.ktav` (accounts) and
`tor-socks5.alive-bridges.log` (probed-alive cache).

These manuals are also embedded in the binary — run `tor-socks5 help` to
list them, `tor-socks5 help <topic>` for one, or `tor-socks5 help --all`
to print them all. See [`docs/`](docs/) for the source:

- [bridges](docs/guide/bridges.md) — transports, health, candidate pool, sources, `bridges fetch`
- [webtunnel](docs/guide/webtunnel.md) — the webtunnel transport
- [authentication](docs/guide/auth.md) — users, trust-on-first-use, `.onion` gating
- [upstream SOCKS5](docs/guide/upstream.md) — chaining through another proxy
- [local DNS server](docs/guide/dns-server.md) — DNS-over-Tor resolver for client queries
- [service](docs/guide/service.md) — install/start/stop/status on each OS
- [onion services](docs/guide/ops/onion-service.md) — publish a local site through Tor
- [logging](docs/guide/ops/logging.md) — sinks, levels, non-blocking writer
- [architecture](docs/architecture.md) — workspace layout and data flow

## SOCKS5 and HTTP CONNECT limits

All proxy listeners share **256 connection slots**; `security.max_connections`
(16 to 4096) changes that. When all slots are busy, new connections wait. Each
non-loopback source IP can have three quarters of them, **192 connections** by default,
across all listeners, including those waiting for a slot. IPv4 and its IPv4-mapped
IPv6 form count as one address. Clients behind the same NAT share the limit.
The server closes excess connections before the handshake. Loopback is exempt
only from the per-IP limit. Both limits share one saturation warning across
listeners, logged at most once every 30 seconds.

The server tries to enable `TCP_NODELAY` and TCP keepalive with a 60-second
idle time. There is no general relay idle timeout. Once either side reaches EOF,
a 5-minute half-close inactivity timeout starts. Each successful write in
the remaining direction resets the timer.

## Authentication (optional)

```bash
tor-socks5 users add alice          # prompts for a password (Argon2id-hashed)
tor-socks5 users add --init bob     # no password now; bob's first login sets it (TOFU)
tor-socks5 users set-password alice
tor-socks5 users list
tor-socks5 users disable alice
```

The CLI honors `auth.enabled` and `auth.users_file`. A relative users-file path is
resolved from the main config directory; an empty `auth.users_file` uses the
`<config-stem>.users.ktav` sibling of that config. The `users` commands above use the
same resolved file.

Password authentication is required only when authentication is enabled and the
startup registry has at least one account; such listeners require RFC 1929
username/password or HTTP Proxy-Authorization Basic, with no anonymous downgrade.
With the default (missing or empty) registry, an anonymous loopback start is
allowed; an explicit `auth.enabled: false` stays anonymous. Anonymous access on a
non-loopback IP or hostname bind is refused unless
`auth.allow_anonymous_non_loopback: true`; loopback remains backward-compatible.
Enabling authentication after starting anonymously requires a restart to activate it.

Only one password verification per source IP can be in flight. After a failure,
that source's attempts are refused for one second. The cooldown is shared by SOCKS
and HTTP, and IPv4-mapped IPv6 shares the IPv4 bucket; clients behind the same NAT
therefore share a cooldown. There is no setting for this behavior.

An account's `allowed_clients` IP policy is checked before password verification or
first-login provisioning. Security warnings use fixed reasons and peer IP and are
globally throttled per reason. A first-login (TOFU) claim records the peer IP.
The live authenticated-user registry applies account disablement and password
rotation to future logins, but does not revoke existing tunnels. The authenticated
username drives CLI account policy; JNI uses the global destination policy. See
[docs/guide/auth.md](docs/guide/auth.md).

Inbound framing and replies belong to `resocks5-net`; `socks5_proto` supplies the
shared host authentication adapter. Each handshake has one absolute 30-second
deadline and a process-wide limit of 256 queued/running blocking verifications,
matching the host connection cap. Verification slots remain held across cancellation
until the blocking work exits.
Hosts send success only after real egress is established, then forward SDK-buffered
pipeline bytes exactly once before unread client bytes.

Tor egress failures use SDK `Reply::GeneralFailure` (SOCKS REP 1 / HTTP 502).
`Reply::UpstreamUnavailable` maps to SOCKS REP 4 / HTTP 502; `Reply::Overloaded`
is admission overload (SOCKS REP 1 / HTTP 503), not an egress failure.

## Upstream SOCKS5 egress (optional)

Enable in config (`upstream.enabled: true`) or via flags (flags win):

```bash
tor-socks5 --upstream 127.0.0.1:9050 --upstream-user u --upstream-pass p
tor-socks5 --no-upstream            # force the Tor egress even if enabled in config
```

When active, Tor is **not** started. See [docs/guide/upstream.md](docs/guide/upstream.md).

## Run as a service

```bash
tor-socks5 service install          # pins an absolute --config and enables start-on-boot
tor-socks5 service start
tor-socks5 service status
tor-socks5 service stop
tor-socks5 service uninstall
tor-socks5 service install --user   # per-user service where supported
```

See [docs/guide/service.md](docs/guide/service.md). For per-user desktop
autostart and the per-config lifecycle verbs (`start`, `stop`, `restart`,
`status`, `enable`, `disable`), see [Managing a running
instance](#managing-a-running-instance).

## Development

```bash
cargo fmt --all
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

A git pre-push hook running the same checks lives in [`.githooks/`](.githooks/). Enable it once:

```bash
git config core.hooksPath .githooks
```

### Testing

Tests are tiered: cheap structural checks always run, the pre-push hook and CI test
only the packages affected by a change (plus their reverse dependencies), and the full
workspace runs on `main`, tags and nightly. See [docs/project/testing.md](docs/project/testing.md).

### Layout

```
apps/socks5-proxy/        the binary (cli, server, bridges_cmd, service, upstream, …)
packages/socks5-proto/    shared host auth adapter over resocks5-net inbound framing
packages/arti-wrapper/    thin wrapper over arti-client (TorTunnel)
packages/auth/            user accounts, Argon2id, the live authenticator
packages/bridge-fetcher/  HTTPS-over-Tor bridge fetching (error/http/parse/dedup/fetch)
packages/bridge-probe/    parallel TCP reachability probing + latency sort
```

## Security

See [SECURITY.md](.github/SECURITY.md) for vulnerability reporting.

## License

Licensed under either of [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE) at your option.
