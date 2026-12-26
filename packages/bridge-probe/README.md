# bridge-probe

Parallel TCP reachability probing and latency ranking for Tor bridge lines, plus the DNS plumbing bridges actually need: portable `DnsHint` records, a built-in multi-provider DoH pool, and webtunnel hostname extraction.

Made for bridge managers facing the cold-start problem: arti's guard manager walks configured bridges one at a time with long back-offs, which is miserable when half the list is dead. This crate probes every bridge concurrently (bounded in-flight attempts), then hands back the live ones sorted by latency, fastest first — so the first connection attempt lands on a bridge that answers.

## Probe targets

`usable_for_tor` and ordinary probes are for owner-configured bridges, including
manual entries and `.seeds`. Private, loopback and CGNAT endpoints are allowed.
Malformed WebTunnel plans and literal RFC 3849 dial targets are rejected.

For downloaded or pooled bridges use `usable_for_public_probe` at admission and
`probe_public_with_policy` or `probe_public_round_with_policy` at dispatch.
Keep source provenance when persisting or re-probing bridges. The public policy
checks the relay IP or, for WebTunnel, the effective dial
host (`addr=` overrides `url=`), not the ORPort placeholder or TLS name.
It rejects `localhost` and `local` names and their subdomains. It also checks
noncanonical IPv4 spellings after normalization. Blocked ranges:

- IPv4: `0/8`, private, loopback, link-local, `100.64.0.0/10`, multicast and
  reserved space including broadcast. TEST-NET remains allowed.
- IPv6: `::/96` (including unspecified and loopback), IPv4-mapped, unique-local,
  link-local, site-local, multicast and `2001:db8::/32`.

Admission does not resolve names. Before dialing, the probe checks up to three
selected addresses from DNS, cache or fallback hints. Any blocked address in
that set makes the probe `Unreachable` without dialing. It does not inspect
unselected records or resolve again before connecting. This is a probe check,
not a filter on DNS helpers or separate transport connections. Resolver errors
and timeouts are `Unmeasured`, not evidence of a dead bridge.

## Usage

```rust
use bridge_line::BridgeLine;
use bridge_probe::probe_and_sort;

let bridges: Vec<BridgeLine> = lines
    .iter()
    .map(|s| s.parse().expect("valid bridge line"))
    .collect();
// Live bridges as (bridge, latency) pairs, fastest first.
let alive = probe_and_sort(bridges, std::time::Duration::from_secs(10)).await;
```

(The crate's tokio features enable `rt`, not `rt-multi-thread` — a current-thread runtime is enough.) For DNS, `format_dns_hint_line`/`parse_dns_hint_line` round-trip shareable `(host, addrs, resolved_at)` facts, `seed_disk_fallback` imports them, `best_known_answer` reads the best known answer without ever resolving, and `resolve_addrs` resolves live through the DoH pool — total provider failure is an `Err`, never a panic.

## Example

`cargo run --example dns_lookup` covers both DNS sides: offline hint import/readback and live DoH resolution.
