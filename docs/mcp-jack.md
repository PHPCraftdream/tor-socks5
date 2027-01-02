# Set up mcp-jack monitoring

Start with a working proxy. mcp-jack is off by default.

## One command

For the Android app, or any client that makes its own key, no file has to be edited. The app shows this command with its key; run it from the config directory while the proxy is stopped, then start the proxy:

```sh
tor-socks5 mcp-jack import phone --admin --enable --onion --public-key "$public_key"
```

It creates the server key, turns the management on with encryption, makes an onion service that leads to it and prints the connection data for the client as JSON. No port is opened. For a direct connection give the address the client will use instead of `--onion`: `--url "http://<address>:<port>/mcp-jack"`. The proxy then listens on that port, on loopback only when the address is a loopback one. A management that is already on keeps its settings. The rest of this page is the same by hand.

## By hand

In `tor-socks5.ktav`, set:

```ktav
mcp-jack.enabled: true
mcp-jack.listen: 127.0.0.1:8765
mcp-jack.allow_non_loopback: false
mcp-jack.encryption: false
mcp-jack.directory: mcp-jack
mcp-jack.audience: tor-socks5
```

Only `mcp-jack.enabled` opens the listener, on normal proxy startup. Use a literal IP and nonzero port. Even when disabled, a non-loopback bind requires **both** `mcp-jack.allow_non_loopback: true` and `mcp-jack.encryption: true`. Set client `encryption` to `required` in that case. Jack encrypts payloads, not the HTTP transport; enrollment sends a proof, not the code, but is never session-encrypted. Enroll over a trusted path.

The unencrypted loopback example is for monitoring. Prefer the redacted `config_read` for diagnostics. Log masking is partial: `log_tail` and `log_search` may still return sensitive data. Whole-file administration requires an encrypted session, but `config_file_read` returns secrets unchanged. Keep raw responses out of shared transcripts.

## Bootstrap once

Run these POSIX examples from the config directory as the service account, under trusted ancestors. Relative `mcp-jack.directory` resolves beside the config, not against the launch directory. Use an absent or empty directory. Stop the proxy before any credential-writing command (`init`, `add`, `import`, `recover-admin`) and start (or restart) it afterwards.

```sh
tor-socks5 --config tor-socks5.ktav mcp-jack init
tor-socks5 --config tor-socks5.ktav mcp-jack info
tor-socks5 --config tor-socks5.ktav
```

`init` creates `server.seed`, `state.json`, `nonces.bin` and an optional single-use `admin.invite`. It prints the invite **path**, not the code; `add` and `recover-admin` never need the invite. `info` repeats the public connection details. Keep the server seed private. Serving also creates `audit.jsonl`.

Use normalized absolute paths for management commands. On Unix use owner-only directories (0700) and regular files (0600), without symlinks. On Linux, place the server directory on ext4, XFS or Btrfs, not tmpfs or overlayfs. On Windows use drive paths with backslashes. Server init uses Windows PowerShell to set a protected, inheritable FullControl ACL for the current owner alone; subsequent checks reject extra grants and reparse points. **Restrict the client directory yourself**: SDK commands neither set nor verify Windows ACLs.

## Enroll and manage users

A plain MCP client cannot connect directly to this listener: use an mcp-jack-aware client, or the `jack bridge` on Linux/macOS, which you configure the agent to spawn over stdio with `jack bridge --config /absolute/path/to/reader.json`. The pinned bridge uses bridge `era: legacy`, version 2025-11-25.

Key generation is automatic: `add` writes the client config FILE and its raw seed FILE.seed. Write both outputs directly under the configured private state directory (`mcp-jack.directory`, `mcp-jack` beside the config by default) on every platform. Stop the proxy before these commands and start (or restart) it afterwards.

```sh
tor-socks5 --config tor-socks5.ktav mcp-jack add operator --admin --out "$PWD/mcp-jack/operator.json"
tor-socks5 --config tor-socks5.ktav mcp-jack add reader --out "$PWD/mcp-jack/reader.json"
```

With `--url` these commands write one credential file, the transfer format of the mcp-jack SDKs, instead of the pair. To turn a transfer file received from `add --url`, `recover-admin --url`, or netivri into the local SDK client config and raw seed pair, use:

```sh
tor-socks5 mcp-jack import-credential transfer.json --out "$PWD/mcp-jack/operator.json"
```

This is offline and needs no server config: it does not contact or change the server registry. The SDK validates that the credential's client key and pinned server identity agree, but the credential itself is the source of that pin—only import a transfer credential obtained from a trusted source. Transfer credentials contain no encryption mode. Imported configs use `optional` for HTTP URLs with a literal loopback host and for HTTPS URLs: the client negotiates encryption first, and a signed 403 `operation_denied` on session open allows signed plain requests; `required` would fail against a server with encryption off. Non-loopback HTTP, including onion URLs, requires encryption under the SDK URL policy. Both output files are created without overwriting existing files in the existing private output directory; transfer the config and `.seed` privately and never share or print the transfer credential. The command reports only output paths.

A client that makes its own key, like the Android app, keeps the private half to itself: give the server only the public one. `import` prints the connection data for the client as JSON; none of it is secret.

```sh
tor-socks5 --config tor-socks5.ktav mcp-jack import phone --admin --public-key "$public_key" --url "http://<address>/mcp-jack"
```

`--admin` on `add` and `import` is optional; without it the identity is a non-admin reader. Point clients at the concrete configured `mcp-jack.listen` IP and port — for the loopback settings above that is `http://127.0.0.1:8765/mcp-jack`, never a wildcard: the listener rejects `Origin` and accepts only signed `POST /mcp-jack` calls, and on a loopback address it checks `Host` as well. A listener of the network, always encrypted, takes any host name, so a DNS name or a router may lead to it.

If the admin key is lost, `tor-socks5 --config tor-socks5.ktav mcp-jack recover-admin <name> --out <file>` re-issues an admin credential, appending a fresh admin identity beside the existing ones. Use a new name and output path, then list identities and revoke the lost management key with the forwarded upstream commands:

```sh
tor-socks5 mcp-jack user-list --config "$PWD/mcp-jack/operator.json"
tor-socks5 mcp-jack user-revoke --config "$PWD/mcp-jack/operator.json" --kid "$lost_kid"
```

Nonce history is untouched. As a client sanity check, `tor-socks5 mcp-jack whoami --config "$PWD/mcp-jack/reader.json"` confirms the reader identity. (`user_list` here is unrelated: that admin tool lists proxy users.)

The embedded Rust server handles user administration natively for registered admins. There is no `mcp-jack.native_admin` switch or separate gateway to start. Transfer client configs to other people privately. After an uncertain result, check `whoami` or `user-list` before retrying.

## Reach it through Tor

An onion service of the same machine can lead to the listener, so no port is open to the internet and the server's address stays hidden:

```ktav
mcp-jack.enabled: true
mcp-jack.listen: 127.0.0.1:8765
mcp-jack.encryption: true
```

```sh
tor-socks5 stop
tor-socks5 onion new manage --port 80=127.0.0.1:8765
tor-socks5 start
```

For the Android app, register the key the app shows with `mcp-jack import` and that address. Or write one credential file while the proxy is stopped, and open it on the phone. Whoever has the file can manage the server: delete it afterwards.

```sh
tor-socks5 mcp-jack add phone --admin --url "http://<address>.onion/mcp-jack" --out "$PWD/mcp-jack/phone.json"
```

The client uses `http://<address>.onion/mcp-jack` through a Tor SOCKS5 proxy, with the audience and server key of `mcp-jack info`. On a loopback address the listener accepts a valid v3 onion name as `Host`; everything else about the check stays, and every call still needs a registered key. Such a service can only be made on the machine: `onion_add` refuses the management port.

## What clients can read

Every enrolled user can call `server_status`. An admin key gives full control: whoever holds one can read and change everything below, so keep it like the root password of the server. Only admins can call `config_read` (redacted), `log_tail` and `log_search`. Set `log.output: file` and a nonempty `log.file` for logs. `log_tail` and `log_search` read only the configured `log.file` and its rotation slots (`.1` through `.6`), never caller-selected paths. The active file is scanned first, newest physical line first, then the slots; missing slots are skipped, so the archive stays usable while the active file is briefly absent. Paths that are symlinks or not regular files are refused, and the log directory must be a trusted one. Scans are best-effort during concurrent rotations: gaps are possible and offsets can shift on append or rotation.

- `config_read` and the `server_status` bridge summary reflect startup settings. With live metrics during startup or operation, `dns` reports `disabled`, `pending` (no sockets yet), `listening` (actual bound addresses) or `exited` (DNS task stopped, including bind failure). `tor_bootstrap` reports `disabled` for upstream-only runs, `ready` or `not_ready` with a progress `fraction`, or `unavailable` without a sample. Both report `unavailable` without live metrics.
- Tail and search return actual tracing lines as timestamp, level and message (spans, target, text and fields). **Only recognized secret patterns are masked.** Other sensitive data can remain visible and searchable. Search matches the redacted message using exactly one case-insensitive `text` or `regex` (1–256 UTF-8 bytes). `since` and `until` are inclusive RFC3339 bounds.
- Each call scans newest first across the active file and its slots, up to 1 MiB and 8,192 lines in total (aggregate across slots), skipping partial, malformed and over-16-KiB lines. Request 1–100 entries (default 25). A page may end early because the 896 KiB budget counts both JSON and escaped text copies. `truncated` flags clipping, not pagination. Pass a non-null `next_offset` as `offset` with the same filters; appends can shift pages.

## Proxy pools

Admins can watch and steer the pre and post proxy pools of the running server. These tools act at once, change no file and are forgotten at restart.

| Tool | Effect |
|---|---|
| `pool_list` | Proxies of every pool in use, by hop: protocol, address, state (`alive`, `quarantined`, `probation`), rest of the back-off, failures. Never a login or password |
| `pool_quarantine` | Take the proxy `{hop, address}` out of rotation; background probes bring it back when it answers |
| `pool_release` | Put the proxy `{hop, address}` back into rotation now |

`hop` is `pre` or `post`, `address` is `IP:port`. A pool appears with its first connection. The change applies to every pool of that hop holding the address, whatever login it uses there. A pool with no healthy proxy left is still tried, never bypassed. `pool_quarantine` and `pool_release` are audited like the mutations below.

## Admin mutations

Authenticated admins can call the following mutation tools. These tools make **persisted changes**; they make no live/runtime claim about the running proxy beyond what is stated per tool below. Configuration, bridge and onion changes **take effect after `config_apply` or a restart**: `config_read` and the startup-derived portions of `server_status` continue to describe startup settings, not these changes, and a restart loads configuration from disk, so check the on-disk file and any required restart implications before relying on a change across restart. A bridge refresh may still occur naturally through the existing bridge-management path.

Bridge identifiers are process-local strings; they are not stable across restarts, so list the pool again after a restart before removing. `bridge_remove` requires an encrypted connection, as before.

User tools use the registry selected by `auth.users_file` at launch (the sibling registry by default). With auth disabled, the list is empty and mutations are refused. When persistent auth exists, the proxy re-reads the registry about every three seconds and applies validated changes to new admissions; failed refreshes retain the last validated snapshot. Without persistent auth at startup, adding the first account requires a restart. The `restart_required` result is conservative; a successful save does not mean the live snapshot has already refreshed. Checked user writes additionally require that the auth selection is unchanged on disk; `user_set_enabled` and `user_set_pool` additionally run the shared prospective startup checks on the edited registry, inside the save transaction, before anything is written — a vetoed edit leaves the users file untouched. These checks read the on-disk main configuration (rejecting the save when the main file is missing) and, when restarting with the same launch, apply the same upstream launch overrides (`--upstream`, `--upstream-user`, `--upstream-pass`, `--no-upstream`); no runtime guarantee is implied. Onion *target* ports are checked against the active mcp-jack listen port and any configured mcp-jack port across address families (IPv4 and IPv6); matching target ports are refused.

| Tool | Effect |
|---|---|
| `config_get` | Every setting of the saved main config with its value, defaults and secrets included (encrypted connection required). Changes nothing |
| `config_set` | Set any value of the main config (persisted; encrypted connection required) |
| `config_file_read` | Read the file `main`, `bridges` or `onion` as it is, secrets included (encrypted connection required) |
| `config_file_write` | Replace the file `main`, `bridges` or `onion` (encrypted connection required) |
| `dns_overrides_set` | Replace DNS override masks (persisted; no DNS history is touched) |
| `mcp_jack_settings_set` | `{"enabled": false}` turns mcp-jack off at the next start; after that only a local edit turns it on again |
| `user_list` | List proxy users |
| `user_add` | Add a proxy user (encrypted connection required) |
| `user_remove` | Remove a proxy user |
| `user_set_password` | Set a proxy user's password (encrypted connection required) |
| `user_set_enabled` | Enable or disable a proxy user |
| `user_set_onion` | Set a user's onion-service access |
| `user_set_clients` | Set a user's client limits |
| `user_set_pool` | Set a user's pre/post proxy pool (encrypted connection required) |
| `bridge_list` | Report the count of configured bridges and their bridge-ID strings |
| `bridge_add` | Add a bridge to the persisted pool (encrypted connection required) |
| `bridge_remove` | Remove the bridge with the given `{id}` from the persisted pool (encrypted connection required) |
| `onion_list` | List onion services |
| `onion_add` | Add an onion service (persisted) |
| `onion_remove` | Remove an onion service from the onion services file. Only a key already copied into the Arti keystore survives the removal: `tor-socks5 onion remove NAME` on the machine shows that leftover address and erases the key with `--yes`. A key that lived only in the file (a service that never started) is gone with the entry. Until the copy is erased a new service with the same nickname takes the old key and address |
| `onion_change` | Change an onion service (persisted) |
| `config_apply` | Start the server again with everything saved, in the same process |

`config_apply` replaces the restart that the changes above ask for. It first checks the saved files with the validation of a start and refuses when they are not valid. One second after the answer the server stops, reads the files again and starts in the same process, also under a service manager; open connections and mcp-jack sessions close, and Tor connects again. When the new configuration does not start, the server goes back to the last one that worked; the files keep the new one. `server_status` then has `config_apply`: `applying`, `applied` or `rolled_back`. `needs_process_restart` in the answer lists what a running process cannot take over (`log`).

`config_set` accepts a `{"key": ..., "value": ...}` pair for any setting of the main config, by its dotted name and at any depth: `listen`, `post_proxies`, `security.client_access.allowed_clients`. A missing section is inserted, comments stay, and `null` removes the value, which restores the default.

`config_file_read` and `config_file_write` read and replace a whole file: `main`, `bridges` (bridge lines and sources with their headers and cookies) or `onion` (services with their secret keys). They need an encrypted connection. Proxy users have their own tools.

Nothing is written that the server could not start with: the new text is loaded together with the other files and passes the validation of a start, launch overrides included. A valid change can still lock you out, for example `mcp-jack.enabled: false` or another `mcp-jack.listen`; `config_apply` rolls back only a configuration that does not start.

`bridge_settings_set` writes into the sibling bridges file (`<config-stem>.bridges.ktav`), not the main configuration, and like the other mutation tools only takes effect after a restart; it does not trigger a bridge refresh or re-fetch, and no duplicate refresh occurs — any refresh still happens through the existing bridge-management path. Supported keys:

- `bridges.use_seeds`, `bridges.auto_fetch` — boolean, but only `false` while a global pre route (`pre_proxies`) is configured: seed bootstrap and background fetching connect directly, bypassing the pre proxy, so switching them on under a pre route is refused. Without a pre route both directions are allowed
- `bridges.transport` — `any`, `obfs4` or `webtunnel`
- `bridges.iat_mode` — integer 0–2 (obfs4 ignores higher values)
- `bridges.min_alive` — integer 0–128; `bridges.max_body_mib` — integer 1–64
- `bridges.max_fails`, `bridges.max_circuit_fails` — integer 1–100000
- `bridges.fail_window_mins`, `bridges.circuit_observation_window_mins` — integer 1–10080; `bridges.recheck_interval_mins` — integer 0–10080 (`0` disables the periodic re-probe task)
- `bridges.sources` — an array of `{"label": ..., "url": ...}` objects selecting which fetch sources stay enabled. This tool only *selects* sources that already exist — an exact `label` + `url` match of a locally configured source, or an exact match of a built-in collector default; the persisted source keeps its on-disk credential fields. A new source goes through `config_file_write`. At least one source must remain selected, up to 16

Every write is validated in a locked transaction against the freshly loaded on-disk configuration and then re-validated with the full startup validator (which also covers per-user custom pre/post routes the scalar checks cannot see) before anything is written. Like the shared checks above, this validation applies the same flag resolution and launch overrides as a same-launch restart. Bridge lines have their own tools, or `config_file_write`. The prospective checks for `onion_add` and `onion_change` also use these launch overrides.

Onion-service targets added through the admin interface are literal loopback addresses, so a trusted admin can publish services pointing back into the local machine; the corresponding keys remain local. Onion *target* ports are checked against the active mcp-jack listen port and any configured mcp-jack port — including a wildcard port — and refused on match; other proxy bind ports are not considered.

This is distinct from the existing, separately authenticated native credential-administration workflow; that workflow is unchanged.

Mutation handling audits both intent and outcome with the verified caller identity. Mutation arguments are not logged. A mutation must not proceed if appending its intent to the audit log fails. If a dispatch times out or its outcome is otherwise ambiguous, inspect disk/state before retrying: the operation may have been applied even when its response was not received.

Remote password workflows, when used, require `mcp-jack.encryption: true` to be set locally and the proxy restarted; the client must also be configured to require encryption.

## Listener limits

The listener handles up to 32 concurrent connections. Unverified connections have a 5-second deadline to send request headers; when all 32 slots are full, a new connection evicts the oldest unverified connection so silent peers cannot lock out administrators. Authenticated requests have a 5-second deadline to receive the request body and a 15-second total per-connection deadline. Tokio’s deadlines cannot preempt synchronous nonce storage, registry or audit work, or guarantee rollback. Check state before retrying. Jack caps request bodies at 1 MiB (413 on overflow). Its separate 1 MiB response cap applies only to forwarded inner response bodies (signed 502 on overflow), not native management responses or total wire bytes.

## Restart safely

After a crash or a power loss just start the proxy again. It starts at once; mcp-jack replaces the unfinished replay history and, when the crash was less than about a minute ago, stays closed until the calls admitted before it have expired, so none of them can run twice. The log says so.

Keep one owner. Never delete files of the private directory or rerun `init` over partial state. If the durable store still refuses startup, stop the proxy and preserve the files. Use the Rust `tor-socks5 mcp-jack nonce-inspect` offline with a separate version-1 JSON config (`path`: absolute `nonces.bin` path, `deployment_id`: audience, `window`: 30), not a Go store tool. `nonce-reconcile-terminal` only marks an exact receipt against the current hash for no redelivery. Neither command clears dirty/unsafe state or authorizes restart. If serving cannot resume, provision a fresh deployment with new keys, pins and enrollment.
