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

For webtunnel the `<addr>:<port>` is cosmetic — the real target is the
`url=` host; the probe and the transport both account for this.

## Startup: probe, order, bootstrap

At startup every configured bridge is **probed for reachability** in
parallel (a bounded TCP/TLS handshake; webtunnel resolves the `url=` host).
Dead ones are skipped. The reachable ones — obfs4 and webtunnel together —
are then ordered and handed to arti:

1. **stability** first — the bridge health store keeps a cumulative
   successful-probe count (`seen=N`); more-proven bridges rank higher;
2. **ping** second — ties break by lowest probe latency.

arti tries bridges roughly in list order, so the most reliable and fastest
bridge becomes the first guard it reaches for.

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

Two independent signal layers drive the bridge lifecycle:

**TCP-layer (probes we run ourselves):**

- a **successful** probe resets `fails` to 0, stamps `ok`, and bumps
  `seen` (the stability signal);
- a **failed** probe bumps `fails` — but at most **once per
  `fail_window_mins`** (a burst of retries counts once);
- once `fails` reaches **`max_fails`** the bridge is **pruned** from both
  the store and the config.

**Circuit-layer (active health observation, see below):**

- a per-guard "usable" event from arti resets `cfails` to 0 and stamps
  `cobs`;
- a per-guard "unusable" event bumps `cfails` — at most **once per
  `circuit_observation_window_mins`** (arti retries quickly; rate
  limiting prevents the same failure from being counted many times);
- once `cfails` reaches **`max_circuit_fails`** the bridge is also
  pruned — even if its TCP-probe `fails` is still 0.

This is deliberately gentle — no network flood.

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

Fetching bridge lists, probing them, and using them are three decoupled
steps so a huge crowd-sourced list never floods the network:

1. **refresh** — fetch the configured `sources` over Tor, dedup,
   drop anything already in the working list, and stash the rest in the
   **candidate pool** (`<stem>.candidates.log`). No probing here.
2. **drain** — walk the pool **lazily, one bridge at a time** (short
   timeout, shuffled batch), promote the reachable ones into
   `lines`, and remove every probed candidate from the pool
   (reachable → promoted, dead → discarded; unprobed stay for next time).
   Because dead entries are dropped, the pool steadily advances across
   drains instead of re-probing a dead head. Needs no Tor — it only
   probes bridges directly.

The startup auto-fetch and the periodic maintenance loop refresh the pool
and drain it to top the working list up to `min_alive`. Both obfs4 and
webtunnel sources are pulled, so the pool — and the working list — grow in
both transports.

Refresh and drain each run as one cross-process transaction on a per-path
write lock (`<stem>.candidates.log.lock`): an angel drain and a CLI
`bridges fetch` serialize instead of overwriting each other's snapshot, so
concurrent additions survive and entries consumed by a drain (promoted or
dead) stay removed.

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

## The `bridges fetch` command

Manually refresh the pool and promote reachable newcomers:

```bash
tor-socks5 bridges fetch                 # refresh pool, promote up to 10
tor-socks5 bridges fetch --count 25      # promote up to 25 reachable
tor-socks5 bridges fetch --dry-run       # refresh pool only, don't promote
tor-socks5 bridges fetch --no-probe      # fill the pool, skip probing
tor-socks5 bridges fetch --timeout-secs 45
```

It bootstraps Tor on the existing bridges (or built-in seeds), refreshes
the pool from the sources, then lazily probes and promotes up to `--count`.

## Configuration knobs (`bridges.*`)

| Key | Default | Meaning |
|-----|---------|---------|
| `lines` | `[]` | Working bridge lines (obfs4 / webtunnel). |
| `sources` | 3 built-in | HTTPS collectors to fetch from (see above). |
| `use_seeds` | `true` | Fall back to bundled seed bridges (`*.seeds`) when no configured bridge is reachable at startup. |
| `auto_fetch` | `true` | Refresh + drain in the background to keep the working list healthy. |
| `min_alive` | `8` | Target number of healthy working bridges; top up below this. A generous buffer lets arti's guard manager settle on a working subset on its own, even when some bridges turn out to be bootstrap-only or have stale fingerprints. |
| `max_body_mib` | `64` | Max size of a single fetched source response. |
| `max_fails` | `24` | Prune a bridge after this many failed **TCP** probes. |
| `fail_window_mins` | `60` | A bridge's TCP failure counter bumps at most once per this window. |
| `recheck_interval_mins` | `60` | How often the maintenance loop re-probes, refreshes, and drains. `0` disables it. |
| `max_circuit_fails` | `5` | Prune a bridge after this many consecutive **circuit-layer** failures observed from arti's per-guard usability events — catches descriptor / fingerprint mismatch on TCP-reachable bridges. |
| `circuit_observation_window_mins` | `30` | A bridge's circuit-failure counter bumps at most once per this window. Finer-grained than TCP because circuit events arrive more frequently than TCP probes. |

## State files (next to the config, all gitignored)

- `<stem>.alive-bridges.log` — bridge health store (`fails`, `seen`, `ok`,
  latency).
- `<stem>.candidates.log` — unverified candidate pool.
- `arti-data/` — arti's pinned state + cache directory.
- `<stem>.seeds` — optional bundled seed bridges (never committed).
