//! Client of a management server (mcp-jack), for the app's server screens:
//! one JSON request in, one JSON answer out. Every call but the enrollment is
//! encrypted end to end. Keys and arguments never reach the log.

mod request;
mod transport;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use mcp_jack::client::{Client, ClientError, InMemorySigner, RpcClientBuilder, Signer};
use mcp_jack::encoding::{decode_b64url_fixed, encode_b64url, key_id};
use mcp_jack::encryption::Encryption;
use serde_json::{json, Value};

use request::{Op, Request, Server};
use transport::HttpOverTcp;

/// A failed request: `kind` is for the app, `message` for the user.
#[derive(Debug)]
struct Failure {
    kind: &'static str,
    message: String,
}

fn failure(kind: &'static str, message: impl Into<String>) -> Failure {
    Failure {
        kind,
        message: message.into(),
    }
}

/// Answers `{"ok": …}` or `{"error": {"kind", "message"}}`. Blocks for up to
/// the timeout of the request per round trip.
pub(crate) fn handle(request: &str) -> String {
    let answer = match serde_json::from_str::<Request>(request) {
        Ok(request) => run(request),
        // The parser's own text can quote the request, and with it a key.
        Err(_) => Err(failure("input", "the request is not valid")),
    };
    match answer {
        Ok(value) => json!({ "ok": value }),
        Err(Failure { kind, message }) => json!({"error": {"kind": kind, "message": message}}),
    }
    .to_string()
}

fn run(request: Request) -> Result<Value, Failure> {
    let timeout = Duration::from_millis(request.timeout_ms.clamp(1_000, 120_000));
    match request.op {
        Op::NewKey => new_key(),
        Op::ReadCredential { text, key: None } => read_credential(&text),
        Op::ReadCredential {
            text,
            key: Some(key),
        } => read_connection(&text, &key),
        Op::Enroll {
            server,
            invite,
            name,
        } => {
            let signer = signer(&server)?;
            with_client(&server, timeout, |client| {
                let done = client.enroll(invite.trim(), &name, signer.as_ref())?;
                Ok(json!({"kid": done.kid, "name": done.name, "admin": done.admin}))
            })
        }
        Op::Whoami { server } => with_client(&server, timeout, |client| {
            let who = client.whoami()?;
            Ok(json!({"kid": who.kid, "name": who.name, "admin": who.admin}))
        }),
        Op::Tools { server } => {
            with_client(&server, timeout, |client| client.call("tools/list", None))
        }
        Op::Call {
            server,
            tool,
            arguments,
        } => with_client(&server, timeout, |client| {
            client.call_tool_raw(&tool, Some(&Value::Object(arguments)))
        }),
    }
}

fn new_key() -> Result<Value, Failure> {
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).map_err(|_| failure("internal", "no random numbers"))?;
    let signer = InMemorySigner::from_seed(&seed)
        .map_err(|_| failure("internal", "the key could not be made"))?;
    Ok(json!({
        "key": encode_b64url(&seed),
        "public_key": encode_b64url(&signer.public_key()),
        "kid": signer.kid(),
    }))
}

fn read_credential(text: &str) -> Result<Value, Failure> {
    use mcp_jack::user_key::{client::import_credential, ExpectedIdentity};

    let bad = || failure("input", "this is not a credential file of a server");
    let text = text.trim();
    let document: Value = serde_json::from_str(text).map_err(|_| bad())?;
    let field = |name: &str| document[name].as_str().map(str::to_owned).ok_or_else(bad);
    let identity = ExpectedIdentity {
        url: field("url")?,
        aud: field("aud")?,
        server_public_key: field("server_public_key")?,
        server_kid: field("server_kid")?,
    };
    // The user chose the file, so it is the source of trust; this checks that
    // its parts belong together.
    import_credential(text.as_bytes(), &identity).map_err(|_| bad())?;
    let key: Value = serde_json::from_str(&field("client_key")?).map_err(|_| bad())?;
    Ok(json!({
        "url": identity.url,
        "audience": identity.aud,
        "public_key": identity.server_public_key,
        "key": key["d"].as_str().ok_or_else(bad)?,
    }))
}

/// A server entry for a private key the caller has: `text` is the answer of
/// `mcp-jack import` (tor-socks5, netivri, resocks5), or the `client.json` that
/// resocks5 writes next to a key file. Neither text is secret.
fn read_connection(text: &str, key: &str) -> Result<Value, Failure> {
    let bad = |why: &str| failure("input", why);
    const FOREIGN: &str = "this is not the connection data of a server";
    let document: Value = serde_json::from_str(text.trim()).map_err(|_| bad(FOREIGN))?;
    // netivri wraps its answers.
    let document = document.get("data").unwrap_or(&document);
    let field = |names: [&str; 2]| {
        names
            .iter()
            .find_map(|name| document[*name].as_str())
            .ok_or_else(|| bad(FOREIGN))
    };
    let expected = |name: &str, value: Value| document.get(name).is_none_or(|is| *is == value);
    if !expected("version", json!(1)) || !expected("key_format", json!("raw-seed")) {
        return Err(bad("this kind of client.json is not supported"));
    }
    if !matches!(
        document["encryption"].as_str(),
        Some("required" | "optional")
    ) {
        return Err(bad("the server has encryption turned off"));
    }
    let public_key = field(["server_public_key"; 2])?;
    let server = key_bytes(public_key).ok_or_else(|| bad("the server key is not a key"))?;
    if key_id(&server) != field(["server_kid"; 2])? {
        return Err(bad(
            "the parts of the connection data do not belong together",
        ));
    }
    let seed = key_bytes(key).ok_or_else(|| bad("the private key is not a key"))?;
    // The server names the key it registered: a mixed-up answer is caught here.
    if let Some(registered) = document["user"]["kid"].as_str() {
        let own =
            InMemorySigner::from_seed(&seed).map_err(|_| bad("the private key is not a key"))?;
        if own.kid() != registered {
            return Err(bad("the server registered another key"));
        }
    }
    Ok(json!({
        "url": field(["url", "endpoint"])?,
        "audience": field(["audience", "aud"])?,
        "public_key": public_key,
        "key": encode_b64url(&seed),
    }))
}

fn key_bytes(text: &str) -> Option<[u8; 32]> {
    decode_b64url_fixed(text.trim(), 32).ok()?.try_into().ok()
}

fn signer(server: &Server) -> Result<Arc<InMemorySigner>, Failure> {
    key_bytes(&server.key)
        .and_then(|seed| InMemorySigner::from_seed(&seed).ok())
        .map(Arc::new)
        .ok_or_else(|| failure("input", "the client key is not a key"))
}

struct Connected {
    server: Server,
    timeout: Duration,
    client: Client,
    transport: Arc<HttpOverTcp>,
}

/// The last server's client: it holds the encrypted session, which costs a
/// round trip to open, and a server keeps only a few sessions per key.
static LAST: Mutex<Option<Arc<Connected>>> = Mutex::new(None);

fn connected(server: &Server, timeout: Duration) -> Result<Arc<Connected>, Failure> {
    let mut last = LAST.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(open) = last
        .as_ref()
        .filter(|open| open.server == *server && open.timeout == timeout)
    {
        return Ok(Arc::clone(open));
    }
    let server_key = key_bytes(&server.public_key)
        .ok_or_else(|| failure("input", "the server key is not a key"))?;
    let transport = Arc::new(HttpOverTcp::new(server.route.clone(), timeout));
    let client = RpcClientBuilder::new(
        server.url.clone(),
        server.audience.clone(),
        signer(server)?,
        server_key,
        Arc::clone(&transport) as Arc<dyn mcp_jack::client::transport::Transport>,
    )
    .encryption(Encryption::Required)
    .try_build()
    .map_err(|_| failure("input", "the server address, audience or key is not valid"))?;
    let open = Arc::new(Connected {
        server: server.clone(),
        timeout,
        client,
        transport,
    });
    *last = Some(Arc::clone(&open));
    Ok(open)
}

fn with_client(
    server: &Server,
    timeout: Duration,
    call: impl FnOnce(&Client) -> Result<Value, ClientError>,
) -> Result<Value, Failure> {
    let open = connected(server, timeout)?;
    open.transport.forget_failure();
    call(&open.client).map_err(|error| describe(&error, open.transport.take_failure()))
}

/// What the app can tell apart. A failure of the connection comes first: the
/// library reports it as one more client error.
fn describe(error: &ClientError, connection: Option<&'static str>) -> Failure {
    if let Some(why) = connection {
        return failure("unreachable", why);
    }
    match error {
        ClientError::Tool(e) => failure("tool", e.message.clone()),
        ClientError::Rpc(e) => failure("refused", e.message.clone()),
        ClientError::Http(e) => failure("refused", format!("{} {}", e.status, e.message)),
        ClientError::Unauthenticated(e) => failure(
            "not_admitted",
            format!("the server did not accept the key (status {})", e.status),
        ),
        // The answer is not signed by the pinned key, or a clock is wrong.
        ClientError::Protocol(e) => failure("untrusted", e.to_string()),
        other => failure("failed", other.to_string()),
    }
}

#[cfg(test)]
mod tests;
