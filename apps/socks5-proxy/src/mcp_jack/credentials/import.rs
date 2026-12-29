//! Registers a key that its owner made: only the public half comes here.

use mcp_jack::encoding::{decode_b64url_fixed, key_id};
use mcp_jack::user_key::ConnectionData;
use serde_json::{json, Value};

use super::*;

/// Registers `public_key` (unpadded base64url) and prints what its client
/// needs, as JSON with the members netivri answers. Nothing in it is secret.
pub(crate) fn import(
    mut cfg: Config,
    name: &str,
    public_key: &str,
    admin: bool,
    url: Option<&str>,
    enable: Option<Enable>,
) -> Result<()> {
    let answer = match enable {
        None => register_public(&cfg, name, public_key, admin, url)?,
        Some(enable) => enable.register(&mut cfg, name, public_key, admin, url)?,
    };
    writeln!(io::stdout().lock(), "{answer}")?;
    Ok(())
}

pub(super) fn register_public(
    cfg: &Config,
    name: &str,
    public_key: &str,
    admin: bool,
    url: Option<&str>,
) -> Result<Value> {
    let dir = directory(cfg, false)?;
    let _lock = deployment_lock(&dir)?;
    refuse_owner_markers(&dir)?;
    let state_path = dir.join(STATE);
    check_file(&state_path)?;
    check_file(&dir.join(NONCES))?;
    check_file(&dir.join(SEED))?;
    ensure!(valid_name(name), "invalid credential name {name:?}");
    let bytes = decode_b64url_fixed(public_key, 32)
        .map_err(|_| anyhow!("--public-key must be 32 bytes in unpadded base64url"))?;
    mcp_jack::ed25519::validate_public_key(&bytes)
        .map_err(|_| anyhow!("--public-key is not an acceptable Ed25519 key"))?;
    let server = read_key(&dir)?;
    let kid = key_id(&bytes);
    ensure!(kid != server.kid(), "this is the key of the server itself");

    let listen = cfg.mcp_jack.listen;
    let url = match url {
        Some(url) => url.to_owned(),
        None => {
            ensure!(
                !listen.ip().is_unspecified(),
                "mcp-jack.listen is a wildcard: give the address of the client with --url"
            );
            format!("http://{listen}{MCP_JACK_HTTP_PATH}")
        }
    };
    let server_public_key = encode_b64url(&server.public_key());
    ConnectionData::new(
        url.as_str(),
        cfg.mcp_jack.audience.as_str(),
        server_public_key.clone(),
        server.kid(),
    )
    .map_err(|e| anyhow!("the client address {url:?} is not usable: {e}"))?;

    register(
        &FileState::open(&state_path)?,
        &RegistryEntry {
            kid: kid.clone(),
            public_key: public_key.to_owned(),
            name: name.to_owned(),
            admin,
            not_before: None,
            not_after: None,
        },
    )
    .map_err(|e| anyhow!("register {name} in the mcp-jack registry: {e}"))?;
    Ok(json!({
        "user": { "name": name, "kid": kid, "public_key": public_key, "admin": admin },
        "url": url,
        "encryption": if cfg.mcp_jack.encryption { "required" } else { "off" },
        "server_public_key": server_public_key,
        "server_kid": server.kid(),
        "audience": cfg.mcp_jack.audience,
    }))
}
