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

- Tail returns timestamps, levels and fixed event summaries or `[redacted]`. Search matches only allowed summaries, never raw fields or unknown messages. Supply exactly one case-insensitive `text` or `regex` (1–256 UTF-8 bytes), e.g. `{"text":"bridge","level":"warn"}`. `since` and `until` are inclusive RFC3339 bounds.
- Each call scans newest first, up to 1 MiB and 8,192 lines. Partial, malformed and over-16-KiB lines are skipped. Check `truncated`; request 1–100 results (default 25) and pass `next_offset` as `offset` with the same filters. Appends can shift pages.

## Restart safely

Keep one owner and stop cleanly. Never reset replay history, delete owner markers to force startup or rerun `init` over partial state. If the durable store refuses startup, stop the proxy and preserve the files. Use the Rust `tor-socks5 mcp nonce-inspect` offline with a separate version-1 JSON config (`path`: absolute `nonces.bin` path, `deployment_id`: audience, `window`: 30), not a Go store tool. `nonce-reconcile-terminal` only marks an exact receipt against the current hash for no redelivery. Neither command clears dirty/unsafe state or authorizes restart. If serving cannot resume, provision a fresh deployment with new keys, pins and enrollment.
