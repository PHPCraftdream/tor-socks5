# Logging

Logging is built on [`tracing`](https://crates.io/crates/tracing) and is **non-blocking**:
records are handed to a dedicated writer thread, so a slow or full sink (a file on a busy disk,
a piped terminal) never stalls a request-handling task.

## Configuration

```ktav
## default level for unmatched targets
log.default: info
## output sink: stderr (default) | stdout | file
log.output: stderr
## path used when output: file
log.file:
## colorize; forced off for a file sink
log.ansi: true
log.targets.socks5_proxy: debug
log.targets.arti_wrapper: debug
log.targets.tor_: warn
log.targets.arti_: warn
```

> Ktav comments are `##` at the **start of a line**; a single `#` is content and there are no
> trailing/inline comments (the value runs verbatim to end of line).

- **`default`** is the baseline level. **`targets`** are per-module overrides; they are applied
  in insertion order, producing a stable `tracing-subscriber` env-filter directive
  (e.g. `info,socks5_proxy=debug,tor_=warn`). The product crates `tor_socks5_runtime`,
  `tor_socks5_onion` and `tor_socks5_server` start with `tor_` too; when a broader target such
  as `tor_` would catch them and they have no target of their own, they inherit the level of
  `socks5_proxy` (or `default`),
  so `tor_=warn` quiets arti without silencing this program's own messages.
- **`output`** selects the sink. `file` writes to **`file`**; if the path is empty or cannot be
  opened, it falls back to stderr (with a message on the original stderr).
- **`ansi`** toggles colour for stdout/stderr; a file sink never gets ANSI escapes.

## RUST_LOG override

The `RUST_LOG` environment variable, when set, **overrides** the config's level/target settings
(it does not change the sink). It uses the standard `tracing-subscriber` `EnvFilter` syntax:

```bash
RUST_LOG=debug tor-socks5
RUST_LOG="socks5_proxy=trace,arti_=warn" tor-socks5
```

## Service / file logging

Under an OS service there is no console to attach to, so point logs at a file:

```ktav
log.output: file
log.file: /var/log/tor-socks5.log
```

The non-blocking writer flushes on clean shutdown (the flush guard is held for the whole run).

## Size-based rotation

The file sink rotates automatically; there is no configuration for it. The active file always keeps
the configured `log.file` name, so log-tail/search tooling and scripts that open the path keep
working unchanged.

- **Threshold:** 10 MiB (soft — rotation happens between records, so an oversized record lands in
  the fresh active file; note records are *not* atomic to external readers: a tailer may observe a
  partial line mid-write).
- **Single writer:** rotation is not coordinated across processes — point exactly one proxy process
  at a given `log.file`.
- **Archives:** on rotation the window `<log.file>.6` ← `.5` ← … ← `.1` ← active is shifted and the
  active file becomes `<log.file>.1` (**most recent first**). Archives are overwritten in place
  (rename replaces the destination), so at most 7 files exist per configured path; disk use is
  roughly (6 + 1) × 10 MiB, plus whatever a legacy oversized log or a single oversized record adds
  beyond the soft threshold.

Limitations to be aware of:

- Rotation is **not** coordinated across processes: point only one proxy process at a given
  `log.file` (two processes would interleave and race during renames).
- A concurrent reader (a `tail -f`, or the MCP `log_tail`/`log_search` tools holding the file) can
  make a rename fail on some platforms; the rotation is retried on every subsequent record and
  recovers automatically once the handle is released.
- While a rotation fails, new records are **dropped** (with a one-time-per-failure-streak message
  on stderr) rather than appended without bound — disk usage stays capped at the archive ceiling.
  Failed rotations are retried automatically on subsequent records; an archive slot that exists but
  is not a regular file (e.g. a directory) is refused rather than deleted, and rotation resumes
  where it stopped instead of re-shifting already-moved archives.
- Only paths of the exact form `<log.file>.1` … `<log.file>.6` are ever renamed or overwritten;
  nothing is deleted and nothing outside that reserved namespace is touched.
