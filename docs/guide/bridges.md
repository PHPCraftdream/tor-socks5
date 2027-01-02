# Bridges and pluggable transports

On a censored network Tor's public guard relays are blocked, so the proxy
reaches the Tor network through **bridges** with a pluggable transport
(PT). tor-socks5 manages its own bridges end to end: it probes them, orders
them, tracks their health, fetches fresh ones over Tor, and stages
candidates for promotion — both **obfs4** and **webtunnel**, used together.

## Circuit length (`tor.circuit_hops`)

The main configuration accepts `tor.circuit_hops: 2` or `3` (default `3`). Explicit `2` on any Tor client disables vanguards client-wide with one startup warning. An enabled onion service explicitly set to `circuit_hops: 2` or `3` likewise disables vanguards for its client, including inherited group settings; explicit shortening wins over normal hosting default Auto Lite. With vanguards disabled, client-side onion-service circuit stems use the configured value; `2` omits the middle relay. Service-side circuits use each service's `circuit_hops` (default `4`); HsDir uploads never use fewer than three hops. Ordinary exit circuits remain three hops and are unchanged. Fewer hops reduce anonymity; this is intended for censorship circumvention, not anonymity.

Ordinary exit circuits always have three hops, whatever the setting. Exit
relays refuse streams from a circuit whose first hop is a bridge and which has
no middle relay (END cell, reason `TORPROTOCOL`), so a two-hop exit circuit
cannot carry traffic when bridges are used.

## Guard spread (`tor.guard_spread`)

By default every circuit of the process — onion-service introduction, HsDir
uploads and rendezvous circuits included, ordinary traffic alike — goes
through one bridge: arti uses the first usable of its 3 primary guards, and
when that bridge fails, every circuit is rebuilt at once on the next one.

The main configuration accepts `tor.guard_spread`, next to
`tor.circuit_hops`: an integer `1..=3`, default `1`. With `2` or `3`,
circuits are spread over that many primary guards, so the load of many
services is split and one bridge failing disturbs only a part of the
circuits. The trade-off: more bridges see this client's traffic, and the
best bridge is no longer the only one used — the setting is meant for
censorship circumvention under load, not for anonymity. A startup info line
is logged when it is above `1`.

It is implemented through the Tor consensus parameter
`guard-n-primary-guards-to-use` and applies with or without bridges.

## Single binary, two modes (busybox dispatch)

The PT runs in-process — there is no second executable to ship. Tor's PT
spec is process-based (`arti`'s `tor-ptmgr` spawns the PT as a child and
talks to it over stdio + a local SOCKS port), but the child can be the
*same* binary. `main()` starts with:

```text
if env has TOR_PT_MANAGED_TRANSPORT_VER  ->  run the lyrebird PT loop
otherwise                                ->  run the SOCKS5 proxy
```

`arti` is pointed at `current_exe()` as the PT binary, so the child is
always our own executable. The bundled Rust lyrebird (from `ptrs-gesher`)
provides both the `obfs4` and `webtunnel` client transports.

## Bridge lines (the working list)

The whole bridge configuration — working list, fetch sources and health
thresholds — lives in its own file next to the main config:
`<stem>.bridges.ktav` (`tor-socks5.bridges.ktav` for `tor-socks5.ktav`). It is
created with defaults on first run, and the program rewrites it as the pool
changes, so the hand-edited main config is never touched at run time. Keys are
top level, with no `bridges.` prefix; the README has the complete reference.

The working bridges are the `lines` key, one standard torrc bridge line each.
Both transports may be mixed freely:

```ktav
lines: [
    obfs4 198.51.100.7:9001 FINGERPRINT cert=... iat-mode=0
    webtunnel [2001:db8::1]:443 FINGERPRINT url=https://example.com/path ver=0.0.3
]
```

A config from an earlier version, with a `bridges` section inside the main
file, is rejected at start with the command that converts it:
`tor-socks5 config migrate --config <path>` (run with the service stopped; the
old file is kept as `<name>.ktav.bak-N`).

Startup rejects malformed bridge lines. Only maintenance skips them in
memory, logging their indices without rewriting the file to remove them.
If filtering leaves no usable bridge, the refresh fails and current routes stay in place.

For WebTunnel, `addr=` overrides the `url=` host and port for dialing.
The relay address can be a `2001:db8::/32` placeholder. Checks apply to the
actual dial host, not the placeholder or TLS name.

**Unmarked `lines` and optional `<stem>.seeds` are trusted.** Private,
loopback and CGNAT endpoints are allowed. Malformed WebTunnel dial plans and
literal `2001:db8::/32` dial targets are still rejected.

**Downloaded and pooled candidates** follow a stricter policy. It rejects `localhost`
and `.local` names (including subdomains), private, loopback, link-local,
unspecified and multicast addresses, IPv4 `0/8`, `100.64.0.0/10` and `240/4`,
and IPv6 unique-local, site-local, IPv4-compatible, IPv4-mapped and `2001:db8::/32`
addresses. IPv4 TEST-NET addresses remain allowed.

## Startup: probe, order, bootstrap

Startup probes eligible bridges in bounded batches and ranks responders by
stability (cumulative successful probes, `seen=N`) first, then latency. The
startup round returns once at least 3 bridges of the whole startup pool —
downloaded and configured together — are reachable and a short gathering
window (~0.5 s) has passed; the remaining probes finish in the
background and their outcomes are recorded in the same health store. A
bridge that has not answered yet is never counted as dead — it is simply
left unmeasured for this round. Configured bridges, fallback seeds and maintenance
channel candidates exclude known retired identities even when circuit pruning
is disabled. A round with no responders may indicate a local outage: startup
retries without recording probe failures or pruning.

> arti's own state/cache is pinned to an app-local directory
> (`<config-dir>/arti-data/`) so a stale guard sample from a previous run
> can never shadow the configured bridges.

## Health store and lifecycle (`*.alive-bridges.log`)

Probe outcomes are recorded next to the config in
`<stem>.alive-bridges.log`. Per bridge:

```text
# fails=0 seen=12 attempt=<iso> ok=<iso|-> latency=NNms cfails=0 cobs=<iso>
obfs4 198.51.100.7:9001 FINGERPRINT cert=... iat-mode=0
```

A missing log starts empty. Loading skips malformed or invalid UTF-8 rows
without losing valid history or carrying a corrupt row’s metadata forward.
Other read errors are reported.

- **Probes:** With no responders the store ignores the whole round. Otherwise
  success resets `fails` and increments `seen`; measured failures count at most
  once per `fail_window_mins`. Unmeasured probes do not count.
- **Guard events:** A matched success resets `cfails` for a non-retired bridge.
  Failures count at most once per `circuit_observation_window_mins`. At drain
  time, both the failure and a known bridge's success must be younger than
  that window, measured by a monotonic clock from when each event was queued.
  Either order qualifies; fresh success evidence carries across drains.
  An unrelated public guard does not count.
- **Pruning:** A responding round flags identities at `max_fails` or
  `max_circuit_fails` for config removal. The store evicts ordinary failures
  but retains retired identities as tombstones even after later successes or
  config removal. Each limit independently disables its rule at `0` or
  `u32::MAX` (`4294967295`). The corresponding config edit is skipped entirely
  unless at least **three distinct usable identities** would remain. Duplicates,
  DNS hints and invalid targets do not count toward this floor.

Writers of the store (the angel's single-writer actor and CLI
subcommands' inline fallback) hold a per-path advisory write lock
(`<stem>.alive-bridges.log.lock`) across each whole read-modify-write
cycle, so a `bridges fetch` run overlapping a live angel serializes
behind it instead of publishing a stale snapshot over the angel's
in-flight write.

## Active health observation (`circuit_fails`)

A TCP-reachable bridge is not always usable for multi-hop Tor traffic.
A bridge whose **descriptor** in arti's directory cache disagrees with
the **fingerprint** in our bridge line — common with crowd-sourced
lists after the bridge operator rotates keys — accepts TCP/TLS but
quietly refuses to be promoted to a usable guard. Naive reachability
probing has no way to tell these apart from truly working bridges.

To catch this without paying for a dedicated arti instance per bridge
(empirically ~45 s of wall time per check, prohibitive for a pool),
the proxy installs a passive `tracing_subscriber::Layer` on top of
arti's own log stream. arti emits **two** structured TRACE events the
layer listens for:

```text
tor_guardmgr: Known usability status guard_id=… usable=true|false
tor_guardmgr: Guard status changed.   guard_id=… old=… new=Reachable|Unreachable|Untried
```

`Known usability status` carries an explicit `usable: bool` and fires
only on arti's `GuardStatus::Success` path. `Guard status changed.`
fires symmetrically on every `Reachable`-enum transition (including the
failure direction, where the first event has no counterpart) — the
layer maps `new=Reachable → usable=true`, `new=Unreachable →
usable=false`, and ignores `new=Untried` (initial state). Together they
cover both success and failure observations.

The layer extracts the guard's RSA identity (which equals our bridge
line's fingerprint) from the event's structured fields and pushes a
`(fingerprint, usable)` observation into a shared sink. The
maintenance loop drains the sink into the health store on every tick,
where the rules above turn observations into `cfails` and, eventually,
prunes. arti itself remains unmodified.

This layer runs on its own filter (`tor_guardmgr=trace`) independent
of the user's main log configuration, so raising or lowering
`log.targets.tor_*` does not blind active observation. It emits no
log output of its own.

**Known limitation — purpose-filter rejection is invisible.** arti
0.43 rejects guards that don't match the requested purpose at the
`select_guard` filter stage, before any reachability attempt, and the
matching log message (`"Couldn't select guard … N/M as unsuitable to
purpose"`) is **aggregate** — it has no structured per-guard identity
to attach a `cfails` bump to. This typically affects configured bridges
whose directory descriptor disagrees with the configured fingerprint
in a way arti detects at consensus time. The TCP-probe failure counter
(`fails`) is the only signal that catches these; the active layer is
complementary, not a replacement.

## Fetching fresh bridges: the candidate pool

**Refresh** parses only the first **5,000 physical lines per source** after
applying the response size limit. The pool (`<stem>.candidates.log`) holds
at most **5,000 distinct candidates**, excluding known working identities.
If already full, it replaces at most **four** entries per refresh, scanning from
the tail and placing fresh candidates at the front. Cross-process pins protect
each drain batch from full-pool eviction through probing and promotion.
Refresh skips pinned candidates, so it may replace fewer than four. Saved positions rotate through each
transport's results. The transports alternate when both have candidates;
either can use all four slots.

**Drain** probes a shuffled batch lazily, checking Tor channels when available.
A pass is productive if at least one candidate qualifies for promotion:

- On a productive pass, discard measured failures. Move attempted but
  inconclusive candidates to the back; drop each on its **third charged
  deferral**. Counts persist across drains.
- If none qualify, rotate all attempted candidates, including failures,
  without charging retries. Unattempted candidates spend no retries.
- Remove promoted candidates only after the config write succeeds. Promotion
  compares canonical identities, not line text: transport, relay address and
  fingerprint plus `cert=` and the WebTunnel carrier endpoint where applicable.

Only a **channel-confirmed** replacement can remove a stale obfs4 or WebTunnel
variant from the config or candidate pool. It must match transport,
relay address and a present fingerprint but differ in identity. Keep variants
with any recorded channel success or verified circuit. After ordinary health
eviction, `# confirmed-v1` comments preserve that protection without restoring
health counters or ranking credit. TCP alone never replaces a twin.
Cleanup requires recorded channel success for the replacement and a readable
health store locked through the relevant write. If the lock is busy or the
evidence is unavailable, skip twin deletion.

## Background maintenance

After the initial cycle, timer, connection and recovery triggers share a
**60-second cooldown** after each cycle, even on error. With `auto_fetch`
enabled and a shortfall, maintenance drains local candidates first. It opens
one download opportunity per **15 minutes**, using it only if still short.
Local drains continue during the cooldown. Manual `bridges fetch` is separate.

## Sources (`sources`)

Where fresh bridges are fetched from. The minimal form is just a `url`;
`label`, `headers`, and `cookies` are optional, so a collector that needs
an API token or a session cookie can be hit in a custom way:

```ktav
sources: [
    { url: https://example.com/bridges-obfs4 }
    {
        label: private-collector
        url: https://api.example.org/bridges
        headers: [
            Authorization: Bearer SECRET
        ]
        cookies: [
            session=abc123
        ]
    }
]
```

- `url` — **required**, the HTTPS endpoint.
- `label` — optional, for logs.
- `headers` — optional array of full `Name: Value` lines.
- `cookies` — optional array of `name=value` pairs, folded into one
  `Cookie:` header.
- `allow_credentials_cross_origin` — optional boolean, default `false`.
  `headers`/`cookies` are sent only to the origin of `url`; a redirect to
  another origin (different host or port) is followed without them. Set
  `true` only when the collector's redirect chain to another origin is
  known and trusted.

Header/cookie values are stripped of CR/LF to prevent header injection.

## Hostname resolution for bridge probes

Bridge lines with literal IP addresses do not need DNS. For hostname-bearing
webtunnel lines, the probe uses encrypted DNS-over-HTTPS by default
(`dns.doh_enabled: true`). It keeps a built-in list of public providers and
their bootstrap IP addresses, opens HTTPS with the provider's TLS name, and
races the providers; the first valid answer is used. This means a working
provider address becomes a direct bootstrap gateway even when the carrier's
DNS is unavailable. Set `dns.doh_enabled: false` to disable DoH. Set
`dns.system_fallback: true` to permit the operating-system/network resolver
when DoH is disabled or all DoH providers fail. Both switches are independent;
with both off, hostname bridge probes fail explicitly while IP bridges remain
unaffected.

For **downloaded and pooled candidates**, the probe checks the **selected set
of up to three IPs** before dialing, including cached or fallback results.
One blocked IP rejects the whole set; the probe dials without resolving again.
This check does not cover unselected records or independent transport lookups.
Marked downloads keep this check on every configured probe after promotion.
The check does not pin DNS answers for later transport connections.

**Copy and back up `<stem>.bridges.downloaded` with the config.** It contains
sensitive full bridge lines, matched by canonical identity. An absent file
means a legacy or manual list: `lines` alone cannot recover old download marks.
An unreadable or malformed file fails closed: configured probes stop and new
downloads cannot be published. Marks are written before promotion and retained
after removal. A failed write or cancelled handoff can leave a stale mark;
re-adding that identity manually still triggers strict checks.

On Android, cold-start rescue and the watchdog queue only new bridges that
pass the strict probe and whose marks were saved. Explicit JNI refresh marks
new identities before returning them but does **not** probe them. Neither path
reclassifies existing manual duplicates.

## The `bridges fetch` command

Manually refresh the pool and promote reachable newcomers:

```bash
tor-socks5 bridges fetch                 # refresh pool, promote up to 10
tor-socks5 bridges fetch --count 25      # promote up to 25 reachable
tor-socks5 bridges fetch --dry-run       # refresh pool only, don't promote
tor-socks5 bridges fetch --no-probe      # fill the pool, skip probing
tor-socks5 bridges fetch --timeout-secs 45
```

It bootstraps Tor using configured bridges or, if enabled, seeds from
`<stem>.seeds`. It then refreshes the pool from the sources, lazily probes
candidates and promotes up to `--count`.

## Bridge configuration keys (top level)

| Key | Default | Meaning |
|-----|---------|---------|
| `lines` | `[]` | Working bridge lines (obfs4 / webtunnel). |
| `sources` | 3 built-in | HTTPS collectors to fetch from (see above). |
| `use_seeds` | `true` | Fall back to the optional `<stem>.seeds` file when no configured bridge is reachable at startup. |
| `auto_fetch` | `true` | Refresh + drain in the background to keep the working list healthy. |
| `min_alive` | `8` | Target usable count for top-ups; at least one when a transport is preferred. |
| `max_body_mib` | `64` | Max size of a single fetched source response. |
| `max_fails` | `24` | Counted probe failures before pruning. |
| `fail_window_mins` | `60` | Minimum interval between counted probe failures per bridge. |
| `recheck_interval_mins` | `60` | Periodic checks; `0` disables only the timer. |
| `max_circuit_fails` | `5` | Counted guard failures before pruning, even if TCP works. |
| `circuit_observation_window_mins` | `30` | A bridge's circuit-failure counter bumps at most once per this window. Finer-grained than TCP because circuit events arrive more frequently than TCP probes. |

## State files (next to the config, all gitignored)

- `<stem>.alive-bridges.log` — bridge health store (`fails`, `seen`, `ok`,
  latency).
- `<stem>.bridges.downloaded` — sensitive full bridge lines marking downloaded identities.
- `<stem>.candidates.log` — unverified candidate pool.
- `arti-data/` — arti's pinned state + cache directory.
- `<stem>.seeds` — optional file you supply, one bridge per line. For example,
  `tor-socks5.ktav` uses `tor-socks5.seeds`. No seeds are embedded, so a
  missing file means no seed fallback.
