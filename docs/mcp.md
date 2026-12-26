# Set up MCP monitoring

Start with a working proxy. MCP is off by default. In `tor-socks5.ktav`, set:

```ktav
mcp.enabled: true
mcp.listen: 127.0.0.1:8765
mcp.allow_non_loopback: false
mcp.encryption: false
mcp.directory: mcp
mcp.audience: tor-socks5
```

Only `mcp.enabled` opens the listener, on normal proxy startup. Use a literal IP and nonzero port. Even when disabled, a non-loopback bind requires **both** `mcp.allow_non_loopback: true` and `mcp.encryption: true`. Set client `encryption` to `required` in that case. Jack encrypts payloads, not the HTTP transport; enrollment sends a proof, not the code, but is never session-encrypted. Enroll over a trusted path.

## Bootstrap once

Run these POSIX examples from the config directory as the service account, under trusted ancestors. Relative `mcp.directory` resolves beside the config, not against the launch directory. Use an absent or empty directory. Prepare the separate client key before starting the 15-minute invite clock.

```sh
umask 077
mkdir -m 700 "$PWD/client"
tor-socks5 mcp keygen user --secret "$PWD/client/admin.seed" --public "$PWD/client/admin.public.json"
tor-socks5 --config tor-socks5.ktav mcp init
tor-socks5 --config tor-socks5.ktav mcp info
tor-socks5 --config tor-socks5.ktav
```

`init` creates `server.seed`, `state.json`, `nonces.bin` and a single-use `admin.invite`. It prints the invite **path**, not the code. `info` repeats the public connection details. Keep the server seed private. Serving also creates `audit.jsonl`.

Use normalized absolute paths for management commands. On Unix use owner-only directories (0700) and regular files (0600), without symlinks. On Linux, place the server directory on ext4, XFS or Btrfs, not tmpfs or overlayfs. On Windows use drive paths with backslashes. Server init uses Windows PowerShell to set a protected, inheritable FullControl ACL for the current owner alone; subsequent checks reject extra grants and reparse points. **Restrict the client directory yourself**: SDK commands neither set nor verify Windows ACLs.

## Enroll and manage users

Leave the proxy running. In a second terminal in the same directory, paste the **server public key** and **server key id** from trusted `init` or `info` output when prompted. This Python 3 example creates the client config for the loopback settings above.

```sh
umask 077
printf 'Server public key: '
read -r pin
printf 'Server key id: '
read -r kid
python3 - "$pin" "$kid" <<'PY'
import json, pathlib, sys
pin, kid = sys.argv[1:]
client = pathlib.Path.cwd() / 'client'
with (client / 'admin.json').open('x', encoding='utf-8') as out:
    json.dump({
        'version': 1, 'endpoint': 'http://127.0.0.1:8765/mcp',
        'aud': 'tor-socks5', 'server_public_key': pin, 'server_kid': kid,
        'key_file': str(client / 'admin.seed'), 'key_format': 'raw-seed',
        'call_timeout_ms': 10000, 'era': 'legacy', 'encryption': 'off'
    }, out)
PY
```

Match `aud` to `mcp.audience`. Use the concrete destination IP and port, not a wildcard or hostname alias: the listener checks `Host`, rejects `Origin` and accepts only signed `POST /mcp` calls. After a management command, `--config` names JSON, not Ktav.

```sh
admin="$PWD/client/admin.json"
tor-socks5 mcp enroll --config "$admin" --invite-file "$PWD/mcp/admin.invite" --name operator
tor-socks5 mcp user-list --config "$admin"
tor-socks5 mcp invite-create --config "$admin" --invite-file "$PWD/client/reader.invite" --admin false --ttl-seconds 900
```

The embedded Rust server handles user and invite administration natively for registered admins. There is no `mcp.native_admin` switch or separate gateway to start. Transfer the new invite privately. The reader repeats key generation and client setup with a separate seed and enrolls with that invite. After an uncertain result, check `whoami`, `user-list` or `invite-list-used` before retrying. Invite output must be a new file; failure can leave an empty reservation.

To remove the reader later, copy **their** `kid` from a fresh listing, not the server pin or your admin ID:

```sh
tor-socks5 mcp user-list --config "$admin"
printf 'Reader kid to revoke: '
read -r reader_kid
tor-socks5 mcp user-revoke --config "$admin" --kid "$reader_kid"
```

## What clients can read

Every enrolled user can call `server_status`. Only admins can call `config_read` (redacted), `log_tail` and `log_search`. Set `log.output: file` and a nonempty `log.file` for logs. Only the current proxy log is read, never rotated files or caller-selected paths.

- `config_read` and the `server_status` bridge summary reflect startup settings. With live metrics during startup or operation, `dns` reports `disabled`, `pending` (no sockets yet), `listening` (actual bound addresses) or `exited` (DNS task stopped, including bind failure). `tor_bootstrap` reports `disabled` for upstream-only runs, `ready` or `not_ready` with a progress `fraction`, or `unavailable` without a sample. Both report `unavailable` without live metrics.
- Tail and search return actual tracing lines as timestamp, level and message (spans, target, text and fields). **Only recognized secret patterns are masked.** Other sensitive data can remain visible and searchable. Search matches the redacted message using exactly one case-insensitive `text` or `regex` (1–256 UTF-8 bytes). `since` and `until` are inclusive RFC3339 bounds.
- Each call scans newest first, up to 1 MiB and 8,192 lines, skipping partial, malformed and over-16-KiB lines. Request 1–100 entries (default 25). A page may end early because the 896 KiB budget counts both JSON and escaped text copies. `truncated` flags clipping, not pagination. Pass a non-null `next_offset` as `offset` with the same filters; appends can shift pages.

## Admin mutations

Authenticated admins can call the following mutation tools. These tools make **persisted changes that take effect after a restart**; they make no live/runtime claim about the running proxy. `config_read` and the startup-derived portions of `server_status` continue to describe startup settings, not these changes. A restart loads configuration from disk, so check the on-disk file and any required restart implications before relying on a change across restart. A bridge refresh may still occur naturally through the existing bridge-management path.

Bridge identifiers are process-local strings; they are not stable across restarts, so list the pool again after a restart before removing. `bridge_remove` requires an encrypted connection, as before.

User mutations (`user_add`, `user_remove`, `user_set_*`) are persisted and take effect after a restart, like the other tools in this lane. Onion *target* ports are checked against the active MCP listen port and any configured MCP port across address families (IPv4 and IPv6); matching target ports are refused.

| Tool | Effect |
|---|---|
| `config_set` | Set a supported configuration value (persisted) |
| `dns_overrides_set` | Replace DNS override masks (persisted; no DNS history is touched) |
| `mcp_settings_set` | Accepts only `{"enabled": false}`: persistently disables MCP (restart required); re-enabling requires a local config edit and restart |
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
| `onion_remove` | Refused remotely. Stop the proxy, then run `tor-socks5 onion remove <nickname> --yes` locally |
| `onion_change` | Change an onion service (persisted) |

`config_set` accepts an exact `{"key": ..., "value": ...}` pair. If the key's leaf or its containing section is absent from the on-disk configuration, it is inserted. Supported keys: `security.block_onion` (only `true`), `conn_health.enabled` (boolean), `conn_health.interval_secs` (integer 5–86400), `dns.doh_enabled` (boolean), `dns.system_fallback` (boolean), `tor.circuit_hops` (integer 2–3), `warm_pool.enabled` (only `false`), `log.default` (`info`, `warn` or `error`), and `log.ansi` (boolean).

Onion-service targets added through the admin interface are literal loopback addresses, so a trusted admin can publish services pointing back into the local machine; the corresponding keys remain local. Onion *target* ports are checked against the active MCP listen port and any configured MCP port — including a wildcard port — and refused on match; other proxy bind ports are not considered. Other MCP fields, including `mcp.allow_non_loopback`, are also local-only.

This is distinct from the existing, separately authenticated native credential-administration workflow; that workflow is unchanged.

The admin interface cannot change protected MCP settings: the MCP bind address, encryption setting, audience, directory, or admin credentials.

Mutation handling audits both intent and outcome with the verified caller identity. Mutation arguments are not logged. A mutation must not proceed if appending its intent to the audit log fails. If a dispatch times out or its outcome is otherwise ambiguous, inspect disk/state before retrying: the operation may have been applied even when its response was not received.

Remote password workflows, when used, require `mcp.encryption: true` to be set locally and the proxy restarted; the client must also be configured to require encryption.

## Listener limits

The listener handles up to 32 concurrent connections. Tokio’s 15-second per-connection deadline cannot preempt synchronous nonce storage, registry or audit work, or guarantee rollback. Check state before retrying. Jack caps request bodies at 1 MiB (413 on overflow). Its separate 1 MiB response cap applies only to forwarded inner response bodies (signed 502 on overflow), not native management responses or total wire bytes.

## Restart safely

Keep one owner and stop cleanly. Never reset replay history, delete owner markers to force startup or rerun `init` over partial state. If the durable store refuses startup, stop the proxy and preserve the files. Use the Rust `tor-socks5 mcp nonce-inspect` offline with a separate version-1 JSON config (`path`: absolute `nonces.bin` path, `deployment_id`: audience, `window`: 30), not a Go store tool. `nonce-reconcile-terminal` only marks an exact receipt against the current hash for no redelivery. Neither command clears dirty/unsafe state or authorizes restart. If serving cannot resume, provision a fresh deployment with new keys, pins and enrollment.
