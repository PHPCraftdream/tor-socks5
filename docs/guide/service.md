# Running as a service

`tor-socks5` installs and manages itself as an OS service via the
[`service-manager`](https://crates.io/crates/service-manager) crate, which targets **systemd**,
**OpenRC**, **launchd** (macOS), the **Windows SCM**, and BSD **`rc.d`**.

```bash
tor-socks5 service install     # register with the OS supervisor, enable start-on-boot
tor-socks5 service start
tor-socks5 service status      # not installed | running | stopped
tor-socks5 service stop
tor-socks5 service uninstall
```

Add `--user` to operate on a per-user service instead of a system-wide one (systemd `--user`,
launchd `LaunchAgent`), where the platform supports it:

```bash
tor-socks5 service install --user
```

## What `install` does

- Resolves the binary path (`current_exe`) and an **absolute** config path using the same fixed
  order as every other command: `--config <path>`, then `$TOR_SOCKS5_CONFIG`, then an existing
  `tor-socks5.ktav` in the current directory, then the per-user default. Because a service has an
  unpredictable working directory, the resolved (canonicalised) config path is pinned into the
  service definition and the chosen file is printed (`using config: ...`). An explicitly named
  config (`--config` or `$TOR_SOCKS5_CONFIG`) that does not exist is an error; only the default
  resolution creates a default config (with its bridges file) when none exists, so the service
  can start. An existing bridges file is preserved, never overwritten by the default creation.
- For a system-wide install, refuses (an error, not a warning) when the executable, the config,
  or any of their parent directories can be modified by an ordinary user; the error names the
  offending path. On Unix the path must be owned by root and have no group/other write bits, and
  unreadable metadata is refused. On Windows the owner must be SYSTEM, Administrators or
  TrustedInstaller, and the DACL must not grant write, append, delete, delete-child,
  change-permissions or take-ownership rights to any other principal (on the config's own
  directory also create-file/create-subdirectory); an unreadable security descriptor or a null
  DACL (everyone has full access) is refused. The default config is created only after the
  executable and the config's directory ancestors pass this check. `--user` installs skip the
  check because the service runs as that same user.
- Carries the safe CLI overrides into the service definition like `enable` does: `--upstream`
  (validated `host:port`, no quoting/control characters) and `--no-upstream`. Secret-bearing
  `--upstream-user` / `--upstream-pass` are refused (secrets are never persisted into the
  service definition; put them in the config file), and the lifecycle launch-mode flags
  `--angel` / `--pid-file` are refused.
- On Unix, newly created or replaced guarded data and lock files (config, bridges, users,
  onion services, DNS history) get mode 0600, owned by the writer's user;
  existing SQLite databases, their `-wal`/`-shm` sidecars and their locks are tightened on
  open; other files left by older versions with looser modes are not changed in place — check
  them manually. Protect the containing directories (including Windows ACLs), and run the
  CLI as the service user, on Unix and Windows alike.
- Enables start-on-boot and an on-failure restart policy.

So install from the directory holding your config, or pass `--config`:

```bash
tor-socks5 --config /etc/tor-socks5/tor-socks5.ktav service install
```

## Stopping semantics

- **Linux / macOS / BSD:** the supervisor sends `SIGTERM`, which the proxy already treats as a
  clean shutdown (it stops the Tor client and tears down pluggable-transport subprocesses).
- **Windows:** the binary runs under the Service Control Manager dispatcher and shuts down on the
  SCM **Stop** control. The installed image path carries an internal marker argument so the
  binary enters SCM mode automatically; you never pass it by hand.

On Windows, both the **Stop** and **Shutdown** controls signal the same clean
shutdown: the control handler returns immediately and the shutdown future
reports `STOP_PENDING` (checkpoint 1) before cleanup starts. The 180-second
wait hint sent with that report is a hint to the SCM so it does not mark the
service as hung early — it is not a deadline the cleanup must meet. `Stopped`
is reported exactly once at the end, with the retained exit code.

## Startup retries

In the CLI — foreground, `--angel`, and Windows SCM runs alike — retries are
keyed to the SDK failure stage: every plain `Bind`/`Startup` failure of the
SDK server is retried up to 3 more times after 5, 10 and 20 seconds (35 s
total backoff), with up to 199 ms of jitter added to each delay. The retry is
by stage, not by cause: even a permanent setting such as an empty listener
list or missing bridges still consumes the backoff. Config load/parse and
SDK `Config`/`Runtime`/`Cleanup` failures are returned unchanged and are
never retried. Waiting for the next attempt is interrupted by shutdown, so a
stop during a backoff exits promptly.

For Tor bootstrap failures the diagnostic includes a recognized cause such
as a timeout, or an I/O error kind and OS code when available. Other nested
causes are reported as `initialization failed` to avoid copying sensitive
text. Windows service API errors also include the OS code when available.

This is not automatic restart: it only covers the initial startup window. Once
a service process exits, whether it is relaunched is decided by the OS
supervisor's policy (on Windows, the SCM recovery options).

## Windows service fatal diagnostics

The Windows service has no console, and tracing only starts after the config
parses. Every fatal path is therefore persisted best effort (append, one
record per line) to a sibling of the pinned config:
`<config-stem>.service-diagnostic.log` — e.g. `tor-socks5.service-diagnostic.log`
next to `tor-socks5.ktav`. The file lives in the configuration directory; keep
that directory and this file protected — panic messages can contain sensitive
data. Config-parse failures are never written verbatim
(their text can echo secrets): only the fixed top-level message "loading proxy
configuration" reaches the diagnostic, and parse details are withheld. Panics
(setup and run) and fatal errors are recorded the same way; if the sink itself
cannot be written, only the SCM exit code remains.

## Privileges

Installing a system-wide service requires administrator/root privileges (the underlying
`systemctl` / `launchctl` / `sc.exe` calls do). `status` generally does not.

The system-wide install also checks that the executable and the config (and their parent
directories) sit in a location ordinary users cannot modify, and refuses with an error naming
the offending path otherwise. Install them into a protected location and retry, or use
`service install --user` to run the service as the current user.

## Logging under a service

A service has no console, so configure a file sink in the config:

```ktav
log.output: file
log.file: /var/log/tor-socks5.log
```

See [logging](ops/logging.md). The file sink rotates by size (10 MiB soft threshold, 6 archives
`tor-socks5.log.1` … `.6`, most recent first, plus the active file) with no extra configuration;
the active path never changes, so service log collection and the mcp-jack `log_tail`/`log_search`
tools keep working unchanged.

## Angel mode (Unix only)

`--angel` (short form `-a`) is an alternative to `service install` for running the proxy in the
background **without** a supervisor. It is **Unix-only**: on Windows, `--angel` errors out —
install a service instead (`tor-socks5 service install`).

```bash
tor-socks5 --angel
tor-socks5 --angel --pid-file /run/tor-socks5.pid
```

`--angel` отвязывает процесс от управляющего терминала (double-fork + `setsid`), направляет stdin,
stdout и stderr в `/dev/null` и сохраняет каталог запуска в качестве рабочего — относительные пути
(дефолтный `tor-socks5.ktav`, bridges/pid/лог-файлы) разрешаются от каталога, из которого вы
запустили процесс, ровно как в foreground. `--pid-file <PATH>` writes the angel's
PID to a file, useful for `kill` or an init script. Because stdio is sent to `/dev/null`, set a
file log sink in the config so angel logs are captured — otherwise the proxy prints a warning on
the original stderr before detaching and the records are lost:

```ktav
log.output: file
log.file: /var/log/tor-socks5.log
```

### `--angel` vs `service install`

| | `--angel` | `service install` |
|---|---|---|
| Backgrounds itself | yes | runs foreground under a supervisor |
| Restart on crash | no | depends on supervisor policy |
| Start on boot | no | yes |
| Windows | not supported | yes (SCM) |

`service install` registers with systemd / launchd / `rc.d` / the Windows SCM,
which handles supervision and start-on-boot; whether a crashed service is
restarted automatically depends on the supervisor's configured policy (on
Windows, the SCM recovery options). For most servers, prefer `service install`.
Reach for `--angel` for quick background runs on a host where you do not want (or cannot) install
a full service unit — e.g. an ad-hoc run from a shell, a container entrypoint without an init
system, or a one-off behind a process supervisor that only needs a PID file.
