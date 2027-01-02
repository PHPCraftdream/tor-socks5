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
log.targets.tor_socks5_server: info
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
- **Address disclosure (internal audit note):** `socks5_proxy: debug` and any
  `tor_socks5_server: debug`/`trace` produce debug lines that disclose the
  full client origin address (IP:port, `.onion` name) of every connection.
  The default config therefore pins `tor_socks5_server: info` explicitly.
  Legacy configs that only set `socks5_proxy: debug` (without a
  `tor_socks5_server` target) still make the server crate inherit that debug
  level — add an explicit `log.targets.tor_socks5_server: info` if addresses
  must not appear in logs.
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
- A concurrent reader (a `tail -f`, or the mcp-jack `log_tail`/`log_search` tools holding the file) can
  make a rename fail on some platforms; the rotation is retried on every subsequent record and
  recovers automatically once the handle is released.
- While a rotation fails, new records are **dropped** (with a one-time-per-failure-streak message
  on stderr) rather than appended without bound — disk usage stays capped at the archive ceiling.
  Failed rotations are retried automatically on subsequent records; an archive slot that exists but
  is not a regular file (e.g. a directory) is refused rather than deleted, and rotation resumes
  where it stopped instead of re-shifting already-moved archives.
- Only paths of the exact form `<log.file>.1` … `<log.file>.6` are ever renamed or overwritten;
  nothing is deleted and nothing outside that reserved namespace is touched.

## Security of the log directory

The log path and its archive namespace are defended on a best-effort basis, under the assumption
that the **log directory itself is trusted** (e.g. `/var/log` managed by root, or a dedicated
application directory — not a world-writable location):

- Before the active path is opened, it is checked via `symlink_metadata`: a symlink, FIFO, socket
  or directory already sitting at `log.file` is refused, and the file sink falls back to stderr.
- Every replacement active file is created with `create_new` (which never follows an existing
  name), so a symlink injected into the gap between closing the old handle and reopening is never
  followed; any file that reappears at the active path while the handle is closed (symlink, special
  file or an unknown regular file) is likewise refused — reopen is `create_new`-only, never an
  append-open of an unverified existing name.
- Before the archive window is shifted and again just before the active file is renamed into it,
  the active path is re-checked: a symlink or special file planted there is refused instead of
  being moved into the archive namespace.
- On Unix, the permission bits are sampled from the **actually opened** file at open time (and
  re-sampled from the open handle just before each rotation's close, so a chmod tightened since
  startup carries forward) and applied at creation of each replacement (via `OpenOptionsExt::mode`).
  Replacement files therefore never get *broader* permissions than the active file had; the umask
  can still restrict a freshly created file further.

Failures of these checks (and of rotation in general) **fail closed**: during a run there is no
automatic re-targeting — records are dropped and a one-time-per-failure-streak message goes to
stderr, so log bytes never stream into a path an attacker chose. The stderr fallback described
above applies only at **startup** (empty path, or a path that cannot be opened/validated in the
first place).

## `bridges fetch` logging

The `bridges fetch` command initializes the **same** file logger from the same `log.*` config keys
(`log.output: file` + `log.file`), and its output is applied by the same single-writer rotation
writer — the single-writer rule therefore applies to it too: point `bridges fetch` at the proxy's
`log.file` only when the proxy is not also writing that file, or give the command its own path.
If the file sink cannot be opened there either, it falls back to stderr exactly as the proxy does
(with a message on the original stderr).

## Connection noise control

- **Pre-login handshake failures** (port scanners, TLS probes) are throttled: at most one WARN
  per 30 seconds naming the peer address, the fixed reason `prelogin_handshake`, and a
  `suppressed` count. The full per-connection record (`conn_id`, `stage`, `kind`, `elapsed`) is
  at DEBUG.
- **Per-attempt post-proxy setup progress** (dial/handshake/established) is logged at DEBUG, not
  INFO.
