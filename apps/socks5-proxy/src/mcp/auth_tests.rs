//! Exercise the production routing, Jack verifier and tool dispatch in memory.
//! Fixed keys, clock and nonces are test-only; each fixture owns a fresh store.

use super::*;
use mcp_jack::client::{
    sign_request, EncryptingTransport, HttpRequest, HttpResponse, InMemorySigner, SigningTransport,
    Transport, TransportError,
};
use mcp_jack::encoding::encode_b64url;
use mcp_jack::encryption::Encryption;
use mcp_jack::server::http::HandlerBuilder;
use mcp_jack::server::native::{Native, NativeOptions};
use mcp_jack::server::state::{MemoryState, RegistryEntry, StateStore};
use mcp_jack::server::verify::VerifierBuilder;
use mcp_jack::user_key::ServerSigningKey;

const NOW: i64 = 1_800_000_000;
const AUD: &str = "https://proxy.example.test";
const HOST: &str = "127.0.0.1:8181";

fn fixture(admin: bool) -> (Service<Body>, InMemorySigner) {
    let (signed, signer) = signed_fixture(admin);
    (routed(signed, HOST.parse().unwrap()), signer)
}

fn signed_fixture(admin: bool) -> (Service<Body>, InMemorySigner) {
    let (signed, signer) = signed_fixture_with(
        admin,
        std::path::PathBuf::new(),
        Arc::new(manage::Audit::new(tempfile::tempfile().unwrap())),
    );
    (signed, signer)
}

fn signed_fixture_with(
    admin: bool,
    config_path: std::path::PathBuf,
    audit: Arc<manage::Audit>,
) -> (Service<Body>, InMemorySigner) {
    let (signed, signer, _) = fixture_with(admin, Encryption::Off, config_path, audit);
    (signed, signer)
}

/// Same fixture with the `enc1` server layer enabled; the third element is the
/// public key the encrypted client must pin (`ServerSigningKey::from_seed`).
fn encrypted_fixture(
    admin: bool,
    config_path: std::path::PathBuf,
    audit: Arc<manage::Audit>,
) -> (Service<Body>, InMemorySigner, [u8; 32]) {
    fixture_with(admin, Encryption::Required, config_path, audit)
}

fn fixture_with(
    admin: bool,
    encryption: Encryption,
    config_path: std::path::PathBuf,
    audit: Arc<manage::Audit>,
) -> (Service<Body>, InMemorySigner, [u8; 32]) {
    let signer = InMemorySigner::from_seed(&[1; 32]).unwrap();
    let registry = MemoryState::new();
    registry
        .update(&mut |edit| {
            edit.put_key(RegistryEntry {
                kid: signer.kid().to_owned(),
                public_key: encode_b64url(&signer.public_key()),
                name: "operator".to_owned(),
                admin,
                ..RegistryEntry::default()
            });
            Ok(())
        })
        .unwrap();
    let verifier = VerifierBuilder::new(AUD, Arc::new(registry))
        .now(Arc::new(|| NOW))
        .native_tools(Some(Arc::new(Native::new(NativeOptions::default()))))
        .try_build()
        .unwrap();
    let server = ServerSigningKey::from_seed(&[2; 32]).unwrap();
    let server_key = *server.verifying_key().as_bytes();
    let layer = HandlerBuilder::new(Arc::new(verifier), server)
        .encryption(encryption)
        .build();
    let (_, status) = watch::channel(ServerStatus::Starting);
    let tools = tools::Tools::new(
        Config::default(),
        status,
        watch::channel(None).1,
        config_path,
        audit,
    );
    (signed_service(layer, tools), signer)
}

fn request(message: Value, signer: &InMemorySigner, nonce: u8) -> Request<Body> {
    let bytes = message.to_string().into_bytes();
    let signed = sign_request(signer, AUD, "POST", "/mcp", &bytes, &[nonce; 16], NOW).unwrap();
    Request::post("/mcp")
        .header(header::HOST, HOST)
        .header(header::CONTENT_TYPE, "application/json")
        .header("Jack-Auth", signed.header_value)
        .body(Full::new(Bytes::from(bytes)))
        .unwrap()
}

fn call(name: &str) -> Value {
    call_with(name, json!({}))
}

fn call_with(name: &str, arguments: Value) -> Value {
    json!({"jsonrpc":"2.0", "id":7, "method":"tools/call", "params":{"name":name,"arguments":arguments}})
}

async fn send(service: &Service<Body>, req: Request<Body>, expected: StatusCode) -> Value {
    let response = service.clone().oneshot(req).await.unwrap();
    assert_eq!(response.status(), expected);
    if expected == StatusCode::OK {
        assert!(response.headers().contains_key("Jack-Auth"));
    }
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn unsigned_denied_then_signed_status_accepted_exactly_once() {
    let (service, signer) = fixture(false);
    let signed = request(call("server_status"), &signer, 1);
    let mut unsigned = signed.clone();
    unsigned.headers_mut().remove("Jack-Auth");
    let denied = send(&service, unsigned, StatusCode::UNAUTHORIZED).await;
    assert_eq!(denied["error"]["code"], "missing_auth");
    assert!(denied.get("result").is_none());

    let accepted = send(&service, signed.clone(), StatusCode::OK).await;
    assert_eq!(accepted["id"], 7);
    assert_eq!(accepted["result"]["isError"], false);
    assert_eq!(
        accepted["result"]["structuredContent"],
        snapshot::status(&Config::default(), &ServerStatus::Starting, None)
    );
    let replay = send(&service, signed, StatusCode::UNAUTHORIZED).await;
    assert_eq!(replay["error"]["code"], "replayed_nonce");
    assert!(replay.get("result").is_none());
}

#[tokio::test]
async fn only_registry_admin_can_read_sensitive_tools() {
    let (reader, signer) = fixture(false);
    for (nonce, name) in [(1, "config_read"), (2, "log_tail"), (3, "log_search")] {
        let mut req = request(call(name), &signer, nonce);
        req.headers_mut()
            .insert("x-admin", header::HeaderValue::from_static("true"));
        let denied = send(&reader, req, StatusCode::OK).await;
        assert_eq!(denied["error"]["code"], -32600);
        assert_eq!(denied["error"]["message"], "Administrator required");
        assert!(denied.get("result").is_none());
    }
    let (admin, signer) = fixture(true);
    let req = request(call("config_read"), &signer, 1);
    let accepted = send(&admin, req, StatusCode::OK).await;
    assert_eq!(accepted["result"]["isError"], false);
    assert_eq!(
        accepted["result"]["structuredContent"],
        snapshot::config(&Config::default())
    );
}

#[tokio::test]
async fn non_admin_is_denied_every_management_tool() {
    let (service, signer) = signed_fixture(false);
    let management = [
        "config_read",
        "log_tail",
        "log_search",
        "user_list",
        "user_add",
        "user_remove",
        "user_set_password",
        "user_set_enabled",
        "user_set_onion",
        "user_set_clients",
        "user_set_pool",
        "onion_list",
        "onion_add",
        "onion_remove",
        "onion_change",
        "bridge_list",
        "bridge_add",
        "bridge_remove",
        "bridge_settings_set",
        "config_set",
        "dns_overrides_set",
        "mcp_settings_set",
    ];
    for (nonce, name) in management.iter().enumerate() {
        let denied = send(
            &service,
            request(call(name), &signer, (nonce + 1) as u8),
            StatusCode::OK,
        )
        .await;
        assert_eq!(denied["error"]["code"], -32600, "tool {name}");
        assert_eq!(denied["error"]["message"], "Administrator required");
        assert!(denied.get("result").is_none());
    }
}

#[tokio::test]
async fn mcp_disable_persists_audits_and_hides_secret_arguments() {
    let config_dir = tempfile::tempdir().unwrap();
    let config_path = config_dir.path().join("config.ktav");
    std::fs::write(&config_path, "mcp.enabled: true\n").unwrap();
    let audit_dir = tempfile::tempdir().unwrap();
    let audit_path = audit_dir.path().join("audit.jsonl");
    let audit = Arc::new(manage::Audit::new(
        std::fs::OpenOptions::new()
            .read(true)
            .append(true)
            .create_new(true)
            .open(&audit_path)
            .unwrap(),
    ));
    let (service, signer) = signed_fixture_with(true, config_path.clone(), audit);

    let disabled = send(
        &service,
        request(
            call_with("mcp_settings_set", json!({"enabled": false})),
            &signer,
            1,
        ),
        StatusCode::OK,
    )
    .await;
    assert_eq!(disabled["result"]["isError"], false);
    assert_eq!(
        disabled["result"]["structuredContent"]["restart_required"],
        true
    );

    let stored = Config::load_with_override(Some(&config_path))
        .unwrap()
        .into_config();
    assert!(!stored.mcp.enabled);

    let lines = std::fs::read_to_string(&audit_path).unwrap();
    let events: Vec<Value> = lines
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0]["actor_kid"], signer.kid());
    assert_eq!(events[0]["tool"], "mcp_settings_set");
    assert_eq!(events[0]["phase"], "intent");
    assert_eq!(events[0]["status"], "pending");
    assert_eq!(events[1]["phase"], "outcome");
    assert_eq!(events[1]["status"], "success");
    for event in &events {
        assert!(event.get("arguments").is_none());
        let fields = event.as_object().unwrap();
        assert_eq!(fields.len(), 5);
        assert!(fields.contains_key("actor_kid"));
        assert!(fields.contains_key("timestamp"));
        assert!(fields.contains_key("tool"));
        assert!(fields.contains_key("phase"));
        assert!(fields.contains_key("status"));
    }
    let audited = std::fs::read(&audit_path).unwrap();

    let secret = "s3cret-passphrase";
    let denied = send(
        &service,
        request(
            call_with(
                "user_set_password",
                json!({"name": "operator", "password": secret}),
            ),
            &signer,
            2,
        ),
        StatusCode::OK,
    )
    .await;
    assert_eq!(denied["result"]["isError"], true);
    let rendered = denied.to_string();
    assert!(!rendered.contains(secret));
    assert_eq!(std::fs::read(&audit_path).unwrap(), audited);

    // A rejected mutation still audits intent and a failure outcome, and the
    // configuration file stays byte-for-byte unchanged.
    let config_before_rejection = std::fs::read(&config_path).unwrap();
    let rejected = send(
        &service,
        request(
            call_with(
                "config_set",
                json!({"key": "security.block_onion", "value": false}),
            ),
            &signer,
            3,
        ),
        StatusCode::OK,
    )
    .await;
    assert_eq!(rejected["result"]["isError"], true);
    let lines = std::fs::read_to_string(&audit_path).unwrap();
    let events: Vec<Value> = lines
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(events.len(), 4);
    assert_eq!(events[2]["tool"], "config_set");
    assert_eq!(events[2]["phase"], "intent");
    assert_eq!(events[2]["status"], "pending");
    assert_eq!(events[3]["phase"], "outcome");
    assert_eq!(events[3]["status"], "failure");
    assert_eq!(
        std::fs::read(&config_path).unwrap(),
        config_before_rejection
    );

    // Regression for #744: when the audit sink is not writable, the mutation
    // must be refused and the configuration file left byte-for-byte intact.
    let second_dir = tempfile::tempdir().unwrap();
    let second_config = second_dir.path().join("config.ktav");
    let original_bytes = b"mcp.enabled: true\n".to_vec();
    std::fs::write(&second_config, &original_bytes).unwrap();
    let read_only = std::fs::File::open(&audit_path).unwrap();
    let (second, signer) = signed_fixture_with(
        true,
        second_config.clone(),
        Arc::new(manage::Audit::new(read_only)),
    );
    let refused = send(
        &second,
        request(
            call_with("mcp_settings_set", json!({"enabled": false})),
            &signer,
            1,
        ),
        StatusCode::OK,
    )
    .await;
    assert_eq!(refused["result"]["isError"], true);
    assert_eq!(
        refused["result"]["content"][0]["text"],
        "Audit unavailable; configuration was not changed"
    );
    assert_eq!(
        refused["result"]["structuredContent"]["restart_required"],
        Value::Null
    );
    assert_eq!(std::fs::read(&second_config).unwrap(), original_bytes);
}

#[tokio::test]
async fn stateless_handshake_and_role_filtered_discovery() {
    for admin in [false, true] {
        let (service, signer) = fixture(admin);
        let init = json!({"jsonrpc":"2.0", "id":"init", "method":"initialize", "params":{
            "protocolVersion":PROTOCOL, "capabilities":{}, "clientInfo":{"name":"test","version":"1"}
        }});
        let response = send(&service, request(init, &signer, 1), StatusCode::OK).await;
        assert_eq!(response["result"]["protocolVersion"], PROTOCOL);
        let notification = json!({"jsonrpc":"2.0", "method":"notifications/initialized"});
        let ack = service
            .clone()
            .oneshot(request(notification, &signer, 2))
            .await
            .unwrap();
        assert_eq!(ack.status(), StatusCode::ACCEPTED);
        assert!(ack
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty());
        let list = json!({"jsonrpc":"2.0", "id":3, "method":"tools/list"});
        let response = send(&service, request(list, &signer, 3), StatusCode::OK).await;
        let tools = response["result"]["tools"].as_array().unwrap();
        let has = |name: &str| tools.iter().any(|tool| tool["name"] == name);
        assert!(has("server_status"));
        for name in ["config_read", "log_tail", "log_search"] {
            assert_eq!(has(name), admin);
        }
    }
}

#[tokio::test]
async fn accepted_destinations_share_replay_state_and_only_http_allows_omitted_port() {
    let (signed, signer) = signed_fixture(false);
    let ping = json!({"jsonrpc":"2.0", "id":1, "method":"ping"});
    let original = request(ping, &signer, 1);
    // Simulate different accepted sockets of the same wildcard listener.
    for (local, host, expected) in [
        ("127.0.0.1:8181", "127.0.0.1", StatusCode::FORBIDDEN),
        ("127.0.0.1:80", "0.0.0.0:80", StatusCode::FORBIDDEN),
        ("127.0.0.1:80", "127.0.0.2", StatusCode::FORBIDDEN),
        ("127.0.0.1:80", "127.0.0.1", StatusCode::OK),
        ("127.0.0.2:80", "127.0.0.2:80", StatusCode::UNAUTHORIZED),
        ("[::1]:80", "[::1]", StatusCode::UNAUTHORIZED),
        (
            "[::ffff:127.0.0.1]:80",
            "127.0.0.1",
            StatusCode::UNAUTHORIZED,
        ),
    ] {
        let service = routed(signed.clone(), local.parse().unwrap());
        let mut req = original.clone();
        req.headers_mut()
            .insert(header::HOST, host.parse().unwrap());
        if expected == StatusCode::FORBIDDEN {
            assert_eq!(service.oneshot(req).await.unwrap().status(), expected);
        } else {
            let reply = send(&service, req, expected).await;
            if expected == StatusCode::OK {
                assert_eq!(reply["result"], json!({}));
            } else {
                assert_eq!(reply["error"]["code"], "replayed_nonce");
            }
        }
    }
}

#[tokio::test]
async fn routing_refusals_precede_nonce_consumption() {
    let (service, signer) = fixture(false);
    let ping = json!({"jsonrpc":"2.0", "id":1, "method":"ping"});
    let valid = request(ping, &signer, 1);
    let mut origin = valid.clone();
    origin
        .headers_mut()
        .insert(header::ORIGIN, header::HeaderValue::from_static("null"));
    let mut duplicate = valid.clone();
    duplicate
        .headers_mut()
        .append(header::HOST, header::HeaderValue::from_static(HOST));
    let mut foreign = valid.clone();
    foreign
        .headers_mut()
        .insert(header::HOST, header::HeaderValue::from_static("other.test"));
    let mut get = valid.clone();
    *get.method_mut() = Method::GET;
    let mut query = valid.clone();
    *query.uri_mut() = "/mcp?x=1".parse().unwrap();
    for (req, status) in [
        (origin, StatusCode::FORBIDDEN),
        (duplicate, StatusCode::FORBIDDEN),
        (foreign, StatusCode::FORBIDDEN),
        (get, StatusCode::METHOD_NOT_ALLOWED),
        (query, StatusCode::NOT_FOUND),
    ] {
        assert_eq!(service.clone().oneshot(req).await.unwrap().status(), status);
    }
    assert_eq!(
        send(&service, valid, StatusCode::OK).await["result"],
        json!({})
    );
}
