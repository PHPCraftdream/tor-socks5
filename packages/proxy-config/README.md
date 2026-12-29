# tor-socks5-config

The Ktav startup configuration schema for the tor-socks5 proxy: a typed `Config` in which every section has defaults, loaded from a file — an explicit CLI override first, then the `TOR_SOCKS5_CONFIG` env var, then an existing `tor-socks5.ktav` in the working directory, then the single per-user default (`<config-home>/tor-socks5/tor-socks5.ktav`, created as a template on first use) — with the explicit override winning over all of that.

For hosts of the proxy — the CLI angel and the Android JNI engine share this crate — and for any tool that needs to read or rewrite the same configuration format: bridge lists, DNS policy, watchdog, warm pool, upstream chaining, SOCKS5 user accounts, security toggles.

The main configuration includes `tor.circuit_hops`, permitted values `2` and `3` (default `3`). This setting affects client-side onion-service circuits only when vanguards are disabled; with `2`, those stems omit the middle relay. Ordinary exit circuits remain three hops. Onion-service circuits are configured per service with `onion_services[].circuit_hops` (default `4`); HsDir upload circuits never use fewer than three hops. Shorter paths reduce anonymity and are intended for censorship circumvention, not anonymity.

## Interrupted layout migration

`config migrate` locks the main config first, then locks the onion services
sibling only when the old config contains inline onion services (after parsing,
before sibling conflict checks). Migration does not acquire a bridges-sibling
lock; sibling writes use the unlocked writers while the main lock is held. The
onion lock is held until publication ends. It validates and renders the complete
main document before writing a backup; the backup is private (Unix mode 0600),
synced, and no-clobber (`<config>.bak-N`). A failed backup write or sync removes
its incomplete staging file when possible. The bridges file, onion file, and
main file are then published in that order. If a later publication fails, the
backup and already completed files are intentionally kept; the error identifies
them and recommends retrying migration. Resolve any reported conflict and rerun
migration: matching generated siblings (including the recognized prior
generated header) are accepted; divergent files remain intact and need operator
resolution.

On Unix, lock files and backup permissions are owner-only. On Windows, lock-file
access follows the current account's filesystem permissions and backups use the
platform's default permissions. Atomic replacement uses platform file APIs;
directory-entry durability after power loss depends on the filesystem. Keep the
backup until the migrated configuration has been verified; restore it manually
if recovery is needed.

## Usage

The crate publishes as `tor-socks5-config`, while the library target keeps the in-tree name `proxy_config`.

```rust
use proxy_config::{BridgesConfig, Config};

let cfg = Config {
    listen: vec!["127.0.0.1:9050".into()],
    tor: proxy_config::TorConfig { circuit_hops: 2 },
    bridges: BridgesConfig {
        lines: vec![
            "obfs4 1.2.3.4:80 ABCDEF0123456789ABCDEF0123456789ABCDEF01 cert=ZZZ iat-mode=0"
                .to_string(),
            "obfs4 1.2.3.4:80 ABCDEF0123456789ABCDEF0123456789ABCDEF01 cert=ZZZ iat-mode=0"
                .to_string(), // duplicates are dropped at parse time
        ],
        ..Default::default()
    },
    ..Default::default()
};

cfg.write(&path)?;                                  // atomic Ktav write
let cfg = Config::load_with_override(Some(&path))?.into_config();

let parsed = cfg.bridges.parsed()?;                 // parse + dedupe bridge lines
// parsed.bridges / parsed.duplicates / parsed.rejected / parsed.dns_hints
```

`Config::load_with_override` returns a `Loaded` that tells you which source won (`FromFile` vs `Defaults`). Config sections redact secrets when printed — e.g. the upstream proxy password in `Debug`.

## Example

`cargo run --example config_walkthrough` builds a config, writes and reloads it, and walks every section, including duplicate bridge removal and DNS-hint extraction.
