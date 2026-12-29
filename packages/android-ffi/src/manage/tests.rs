//! Against a real server of the library on a local port: the signatures, the
//! encryption and the enrollment are the ones a server runs.

use super::*;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};

use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::server::conn::http1;
use hyper_util::rt::TokioIo;
use hyper_util::service::TowerToHyperService;
use mcp_jack::server::http::HandlerBuilder;
use mcp_jack::server::native::{bootstrap_admin, Native, NativeOptions};
use mcp_jack::server::state::MemoryState;
use mcp_jack::server::verify::VerifierBuilder;
use mcp_jack::user_key::ServerSigningKey;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tower::Layer;

const AUDIENCE: &str = "tests";

/// One client is kept for the process, so the tests take turns.
static TURN: Mutex<()> = Mutex::new(());

fn turn() -> std::sync::MutexGuard<'static, ()> {
    TURN.lock().unwrap_or_else(|p| p.into_inner())
}

struct Fixture {
    address: SocketAddr,
    server_key: String,
    invite: String,
    connections: Arc<AtomicUsize>,
    _runtime: tokio::runtime::Runtime,
}

async fn endpoint(
    req: hyper::Request<Full<Bytes>>,
) -> Result<hyper::Response<Full<Bytes>>, Infallible> {
    let body = req.into_body().collect().await.unwrap().to_bytes();
    let message: Value = serde_json::from_slice(&body).unwrap_or_default();
    let params = &message["params"];
    let result = match (message["method"].as_str(), params["name"].as_str()) {
        (Some("tools/list"), _) => json!({"tools": [{"name": "echo"}]}),
        (_, Some("fail")) => json!({
            "content": [{"type": "text", "text": "no such user"}], "isError": true
        }),
        _ => json!({"content": [], "structuredContent": {"echo": params["arguments"]}}),
    };
    let answer = json!({"jsonrpc": "2.0", "id": message["id"], "result": result});
    let mut response = hyper::Response::new(Full::new(Bytes::from(answer.to_string())));
    response
        .headers_mut()
        .insert("content-type", "application/json".parse().unwrap());
    Ok(response)
}

fn fixture() -> Fixture {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let state = MemoryState::new();
    let invite = bootstrap_admin(&state, now, 900, NativeOptions::default()).unwrap();
    let key = ServerSigningKey::from_seed(&[2; 32]).unwrap();
    let server_key = encode_b64url(key.verifying_key().as_bytes());
    let verifier = VerifierBuilder::new(AUDIENCE, Arc::new(state))
        .native_tools(Some(Arc::new(Native::new(NativeOptions::default()))))
        .try_build()
        .unwrap();
    let service = HandlerBuilder::new(Arc::new(verifier), key)
        .encryption(Encryption::Required)
        .build()
        .layer(tower::service_fn(endpoint));

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let listener = runtime.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
    let address = listener.local_addr().unwrap();
    let connections = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&connections);
    runtime.spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            let service = TowerToHyperService::new(service.clone());
            tokio::spawn(async move {
                let _ = http1::Builder::new()
                    .keep_alive(false)
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
    Fixture {
        address,
        server_key,
        invite,
        connections,
        _runtime: runtime,
    }
}

fn ask(request: Value) -> Value {
    serde_json::from_str(&handle(&request.to_string())).unwrap()
}

impl Fixture {
    fn server(&self, key: &str, route: Value) -> Value {
        json!({
            "url": format!("http://{}/mcp-jack", self.address),
            "audience": AUDIENCE, "public_key": self.server_key, "key": key, "route": route,
        })
    }

    /// The server entry of a freshly enrolled administrator.
    fn enrolled(&self) -> Value {
        let key = ask(json!({"op": "new_key"}))["ok"]["key"].clone();
        let server = self.server(key.as_str().unwrap(), json!("direct"));
        let done = ask(json!({
            "op": "enroll", "server": server, "invite": self.invite, "name": "phone"
        }));
        assert_eq!(done["ok"]["name"], "phone", "{done}");
        assert_eq!(done["ok"]["admin"], true);
        server
    }
}

#[test]
fn a_new_key_enrolls_and_then_calls_encrypted() {
    let _turn = turn();
    let fixture = fixture();
    let server = fixture.enrolled();

    let who = ask(json!({"op": "whoami", "server": server}));
    assert_eq!(who["ok"]["name"], "phone", "{who}");
    let tools = ask(json!({"op": "tools", "server": server}));
    assert_eq!(tools["ok"]["tools"][0]["name"], "echo", "{tools}");
    let echo = ask(json!({
        "op": "call", "server": server, "tool": "echo", "arguments": {"a": 1}
    }));
    assert_eq!(echo["ok"], json!({"echo": {"a": 1}}));
}

#[test]
fn a_credential_file_gives_the_server_entry() {
    use mcp_jack::user_key::{server::issue_user_key, ConnectionData};
    let server_key = ServerSigningKey::from_seed(&[2; 32]).unwrap();
    let url = "http://example.onion/mcp-jack";
    let public_key = encode_b64url(&server_key.public_key());
    let connection =
        ConnectionData::new(url, AUDIENCE, public_key.clone(), server_key.kid()).unwrap();
    let issued = issue_user_key(&connection, &mut |_| Ok(vec![5; 32])).unwrap();
    let text = String::from_utf8(issued.credential_bytes()).unwrap();

    let read = |text: &str| ask(json!({"op": "read_credential", "text": text}));
    assert_eq!(
        read(&format!("{text}\n"))["ok"],
        json!({
            "url": url, "audience": AUDIENCE, "public_key": public_key,
            "key": encode_b64url(&[5; 32]),
        })
    );
    let other_kid = text.replace(server_key.kid(), &"A".repeat(43));
    for bad in ["", "{}", "not json", other_kid.as_str()] {
        assert_eq!(read(bad)["error"]["kind"], "input", "{bad}");
    }
}

#[test]
fn connection_data_with_a_private_key_gives_the_server_entry() {
    let server_key = ServerSigningKey::from_seed(&[2; 32]).unwrap();
    let public_key = encode_b64url(&server_key.public_key());
    let key = encode_b64url(&[5; 32]);
    // As `resocks5 mcp-jack creds add` writes it.
    let config = json!({
        "version": 1, "endpoint": "http://192.0.2.1:20083/mcp-jack", "aud": "resocks5",
        "server_public_key": public_key, "server_kid": server_key.kid(),
        "key_file": "/srv/mcp-jack/clients/phone/client.seed", "key_format": "raw-seed",
        "call_timeout_ms": 30000, "encryption": "required",
    });
    let read = |config: &Value, key: &str| {
        ask(json!({"op": "read_credential", "text": config.to_string(), "key": key}))
    };
    assert_eq!(
        read(&config, &key)["ok"],
        json!({
            "url": "http://192.0.2.1:20083/mcp-jack", "audience": "resocks5",
            "public_key": public_key, "key": key,
        })
    );

    for (name, value) in [
        ("version", json!(2)),
        ("key_format", json!("pem")),
        ("encryption", json!("off")),
        ("encryption", Value::Null),
        ("server_kid", json!("A".repeat(43))),
        ("endpoint", Value::Null),
    ] {
        let mut other = config.clone();
        other[name] = value;
        assert_eq!(read(&other, &key)["error"]["kind"], "input", "{name}");
    }
    // The answer of `mcp-jack import` for a key made here, as netivri wraps it.
    let made = ask(json!({"op": "new_key"}))["ok"].clone();
    let mut answer = json!({"schema_version": 1, "ok": true, "data": {
        "user": {"name": "phone", "kid": made["kid"], "public_key": made["public_key"]},
        "url": "http://example.onion/mcp-jack", "encryption": "required",
        "server_public_key": public_key, "server_kid": server_key.kid(), "audience": "netivri",
    }});
    let own = made["key"].as_str().unwrap();
    let expected = json!({
        "url": "http://example.onion/mcp-jack", "audience": "netivri",
        "public_key": public_key, "key": own,
    });
    assert_eq!(read(&answer, own)["ok"], expected);
    assert_eq!(read(&answer["data"], own)["ok"], expected);
    assert_eq!(read(&answer, &key)["error"]["kind"], "input");
    answer["data"]["encryption"] = json!("off");
    assert_eq!(read(&answer, own)["error"]["kind"], "input");

    let short = read(&config, "AAAA");
    assert_eq!(short["error"]["kind"], "input");
    assert!(!short.to_string().contains("AAAA"));
}

#[test]
fn the_session_is_reused() {
    let _turn = turn();
    let fixture = fixture();
    let server = fixture.enrolled();
    let call = json!({"op": "call", "server": server, "tool": "echo"});
    ask(call.clone());
    let before = fixture.connections.load(Ordering::SeqCst);
    ask(call.clone());
    ask(call);
    assert_eq!(fixture.connections.load(Ordering::SeqCst) - before, 2);
}

#[test]
fn a_tool_error_keeps_its_reason() {
    let _turn = turn();
    let fixture = fixture();
    let server = fixture.enrolled();
    let answer = ask(json!({"op": "call", "server": server, "tool": "fail"}));
    assert_eq!(answer["error"]["kind"], "tool", "{answer}");
    assert_eq!(answer["error"]["message"], "no such user");
}

#[test]
fn an_unknown_key_is_not_admitted() {
    let _turn = turn();
    let fixture = fixture();
    let key = ask(json!({"op": "new_key"}))["ok"]["key"].clone();
    let server = fixture.server(key.as_str().unwrap(), json!("direct"));
    let answer = ask(json!({"op": "whoami", "server": server}));
    assert!(answer.get("ok").is_none(), "{answer}");
    assert_ne!(answer["error"]["kind"], "unreachable");
}

#[test]
fn another_server_key_is_refused() {
    let _turn = turn();
    let fixture = fixture();
    let mut server = fixture.enrolled();
    let other = ask(json!({"op": "new_key"}))["ok"]["public_key"].clone();
    server["public_key"] = other;
    let answer = ask(json!({"op": "whoami", "server": server}));
    assert!(answer.get("ok").is_none(), "{answer}");
}

/// A SOCKS5 proxy that reports each requested name and connects to `target`.
async fn proxy(listener: TcpListener, target: SocketAddr, names: Arc<Mutex<Vec<String>>>) {
    while let Ok((mut client, _)) = listener.accept().await {
        let mut head = [0; 2];
        client.read_exact(&mut head).await.unwrap();
        client
            .read_exact(&mut vec![0; head[1] as usize])
            .await
            .unwrap();
        client.write_all(&[5, 0]).await.unwrap();
        let mut request = [0; 5];
        client.read_exact(&mut request).await.unwrap();
        assert_eq!(request[3], 3, "the name must reach the proxy unresolved");
        let mut name = vec![0; request[4] as usize + 2];
        client.read_exact(&mut name).await.unwrap();
        name.truncate(request[4] as usize);
        names.lock().unwrap().push(String::from_utf8(name).unwrap());
        client
            .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 1])
            .await
            .unwrap();
        let mut server = TcpStream::connect(target).await.unwrap();
        tokio::spawn(async move {
            let _ = tokio::io::copy_bidirectional(&mut client, &mut server).await;
        });
    }
}

#[test]
fn an_onion_name_is_resolved_by_the_proxy() {
    let _turn = turn();
    let fixture = fixture();
    let mut server = fixture.enrolled();
    let names = Arc::new(Mutex::new(Vec::new()));
    let listener = fixture
        ._runtime
        .block_on(TcpListener::bind("127.0.0.1:0"))
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    fixture
        ._runtime
        .spawn(proxy(listener, fixture.address, Arc::clone(&names)));

    server["url"] = json!("http://example.onion/mcp-jack");
    server["route"] = json!({"socks5": {"port": port, "username": "", "password": ""}});
    let who = ask(json!({"op": "whoami", "server": server}));
    assert_eq!(who["ok"]["name"], "phone", "{who}");
    let names = names.lock().unwrap();
    assert!(!names.is_empty() && names.iter().all(|name| name == "example.onion"));
}

#[test]
fn without_the_proxy_nothing_goes_direct() {
    let _turn = turn();
    let fixture = fixture();
    let mut server = fixture.enrolled();
    // A port that was free a moment ago: nothing listens there.
    let closed = std::net::TcpListener::bind("127.0.0.1:0")
        .and_then(|listener| listener.local_addr())
        .unwrap()
        .port();
    let before = fixture.connections.load(Ordering::SeqCst);
    server["route"] = json!({"socks5": {"port": closed, "username": "", "password": ""}});
    let answer = ask(json!({"op": "whoami", "server": server}));
    assert_eq!(answer["error"]["kind"], "unreachable", "{answer}");
    assert_eq!(answer["error"]["message"], "Tor is not running");
    assert_eq!(fixture.connections.load(Ordering::SeqCst), before);
}

#[test]
fn a_bad_request_is_refused_without_quoting_it() {
    let secret = "c2VjcmV0LXNlY3JldC1zZWNyZXQtc2VjcmV0LXNlYzE";
    let no_route = json!({"op": "whoami", "server": {
        "url": "http://127.0.0.1:1/mcp-jack", "audience": "a", "public_key": "b", "key": secret
    }});
    let bad_type = json!({"op": "whoami", "server": secret});
    for request in [no_route.to_string(), bad_type.to_string(), secret.into()] {
        let answer = handle(&request);
        assert!(answer.contains("\"input\""), "{answer}");
        assert!(!answer.contains(secret));
    }
}
