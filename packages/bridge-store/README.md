# bridge-store

`BridgeStore` tracks probe and circuit health by canonical bridge identity.
Saves use an atomic temp-file rename. A missing log loads as empty. Malformed
or invalid UTF-8 rows are skipped; pending metadata does not leak across an
invalid UTF-8 row. Other read errors propagate.

`note_probe_round` ignores rounds with no responders, including pruning.
Otherwise, responses reset probe failures and record latency; failures count
at most once per `fail_window`. The store returns entries reaching either
threshold for config removal. It evicts ordinary failures but retains retired
identities as persistent tombstones, even after successful observations or
config removal. Later rounds can return them again. Set either threshold
(`max_fails` or `max_circuit_fails`) to `0` or `u32::MAX` to disable
that rule independently. Ordinary circuit failures saturate below the retirement
sentinel. Disabling pruning does not undo retirement.

Config removal is a caller decision: tor-socks5 skips the whole pruning edit
if fewer than three distinct usable bridges would remain.

## Usage

```rust
use std::time::Duration;
use bridge_line::BridgeLine;
use bridge_store::BridgeStore;

let mut store = BridgeStore::load(path)?; // missing file = empty store
let line: BridgeLine =
    "obfs4 1.2.3.4:80 ABCDEF0123456789ABCDEF0123456789ABCDEF01 cert=ZZZ iat-mode=0".parse()?;

let pruned = store.note_probe_round(
    &[line.clone()],                               // probed this round
    &[(line.clone(), Duration::from_millis(234))], // answered: (bridge, latency)
    now, Duration::from_secs(3600), 24, 5,         // timestamp and the limits
);                                                 // returns bridges pruned now
store.save()?;                                     // atomic temp file + rename

let reloaded = BridgeStore::load(path)?;           // observations survive restarts
let best = reloaded.healthiest_bridges(10);        // ranked, healthiest first
```

`health_snapshot` looks up a single bridge's record; `transport_summary` aggregates known/alive/retired counts per transport.

## Example

`cargo run --example health_snapshot` records two probe rounds, saves, reloads, and prints the per-transport summary.
