# tor-socks5-dns

Optional local DNS server speaking the plain DNS wire format over UDP/TCP (no HTTP/DoH frontend): client queries are answered by resolving them through public DNS-over-HTTPS providers, and every DoH request itself is tunnelled through the already-established Tor connection rather than the direct network.

Bounded HTTP/1.1 connection reuse requires the same live Tor client identity
and the same DoH provider. The provider can link queries on that connection.

`onion` and its descendants return local NXDOMAIN before overrides, cache or
statistics. No new onion questions are recorded; existing history is not purged.
`dns_server.history_enabled` and `dns_server.prefetch_enabled` both default to
`true`. With history disabled, the server bypasses history-file access and
collection and prefetch is also disabled; existing history files are left
untouched, not purged. With history enabled but prefetch disabled, collection
and statistics maintenance/publication continue, but background refresh exchanges
do not run. Both settings leave ordinary foreground DNS and the answer cache
unaffected; the answer cache may still store names and packets.

The cache is indexed without changing its limits. Answers are keyed by
normalized DNS question (name/type/class), preserving full
packets and rcodes, including SOA-backed NXDOMAIN/NODATA. A and AAAA are separate
queries, not merged address lists. Localhost/subdomains and loopback PTR are
answered locally before any override or tunnel lookup. Own non-loopback bound-IP
PTR (including actual local IPs covered by a same-family wildcard) returns NODATA
unless explicitly overridden; unrelated private names keep normal routing.
Wildcard preflight uses a payload-free route probe bounded to 100ms before cache
or admission; exact-IP/localhost/loopback paths do not probe. IPv4-mapped addresses
use IPv4 coverage. Each bound IPv6 UDP/TCP socket's actual `IPV6_V6ONLY` option
is read: only dual-stack unspecified sockets add derived IPv4 wildcard coverage
at the bound port. Getter errors fail binding; socket options are not forced.

Foreground UDP/TCP misses for the same normalized name/type/class share one
lookup. Up to 16 additional requests can join; further requests get SERVFAIL.
Local/cache replies bypass admission. Misses share 64 backend slots across UDP
and TCP; UDP overload receives bounded SERVFAIL without waiting or queued work.
One absolute 30-second miss deadline includes tunnel acquisition and every
provider/override attempt. System resolver callers wait for bounded capacity
within the query budget, not immediate busy rejection. TCP connections have a
separate 64-connection cap and finite
framing, output and lifetime limits. Scoped listener work is cancelled at shutdown;
actual bound endpoints (including ephemeral ports) are passed to recursion guards.
AD is cleared because this frontend does not validate DNSSEC. UDP retains the
legacy 512-byte TC/TCP fallback; EDNS is not implemented.

Positive and negative cache lifetimes survive restarts without rejuvenation.
Periodic saves run concurrently with listeners, at most one outstanding. Saves
are buffered and bounded: an unchanged snapshot for the same target is skipped,
and a changed cache is written atomically. Periodic and final save checks still
occur. Explicit shutdown stops owned networking and joins cancelled prefetch,
drains accepted statistics/final popularity, then drains active cache publication
before the serialized final save. Only
SERVFAIL is a temporary DNS failure; other valid terminal rcodes are forwarded.

Popularity publication is unchanged. Startup and two-hour scans consider
observed popular question tuples. Between scans, serial TTL-based revisits
track up to 4,096 targets with a minimum interval of 60 seconds per target.
That floor covers every prefetch attempt of a target — primary scans, deferred
attempts and revisits, including failed lookups and zero-TTL answers — so a
target exchanged seconds before a new scan starts waits out the floor first.
Refresh skips entries with more than 60 seconds of TTL remaining. Background
resolution uses the same local policy, overrides, Tor provider pool and recursion
guards and retains valid entries on failure. Stale answers are never served.
The `dns_server.history_enabled` and `dns_server.prefetch_enabled` settings
control history collection and background refresh as described above. One
sequential background exchange shares the 64 backend slots while reserving
foreground headroom; prefetch itself never counts as client traffic. Statistics
are sensitive local browsing metadata; protect the cache directory. Store schema,
loss accounting and inspection format are documented in `docs/guide/dns-server.md`.

The crate publishes as `tor-socks5-dns`, while the library target keeps the in-tree name `dns_server` — in code it is `use dns_server::…`.

The crate is fully implemented: an on-disk TTL-aware cache, a DoH-over-Tor client with a fixed-order provider pool (36 built-ins plus operator entries), and the UDP/TCP listener. Operator docs: `docs/guide/dns-server.md` (or `tor-socks5 help dns-server`).
