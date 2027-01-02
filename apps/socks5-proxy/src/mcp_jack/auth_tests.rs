//! Exercise the production routing, Jack verifier and tool dispatch in memory.
//! Fixed keys, clock and nonces are test-only; each fixture owns a fresh store.

use super::*;
use mcp_jack::client::{sign_request, InMemorySigner, Signer};
use mcp_jack::encoding::encode_b64url;
use mcp_jack::server::http::HandlerBuilder;
use mcp_jack::server::native::{Native, NativeOptions};
use mcp_jack::server::state::{MemoryState, RegistryEntry, StateStore};
use mcp_jack::server::verify::VerifierBuilder;
use mcp_jack::user_key::ServerSigningKey;

mod encrypted;
mod logs;
mod transport;

const NOW: i64 = 1_800_000_000;
const AUD: &str = "https://proxy.example.test";
const HOST: &str = "127.0.0.1:8181";
static MANAGEMENT_TEST: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn fixture(admin: bool) -> (Service<Body>, InMemorySigner) {
    let (signed, signer) = signed_fixture(admin);
    (
        routed(
            signed,
            HOST.parse().unwrap(),
            Arc::new(AtomicBool::new(false)),
        ),
        signer,
    )
}

fn signed_fixture(admin: bool) -> (Service<Body>, InMemorySigner) {
    let (signed, signer) = signed_fixture_with(
        admin,
        std::path::PathBuf::new(),
        Arc::new(manage::Audit::new(tempfile::tempfile().unwrap())),
    );
    (signed, signer)
}

fn signed_fixture_with_encryption(
    admin: bool,
    config_path: std::path::PathBuf,
    audit: Arc<manage::Audit>,
    encryption: mcp_jack::encryption::Encryption,
) -> (Service<Body>, InMemorySigner) {
    signed_fixture_with_config(admin, Config::default(), config_path, audit, encryption)
}

fn signed_fixture_with_config(
    admin: bool,
    cfg: Config,
    config_path: std::path::PathBuf,
    audit: Arc<manage::Audit>,
    encryption: mcp_jack::encryption::Encryption,
) -> (Service<Body>, InMemorySigner) {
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
    let layer = HandlerBuilder::new(
        Arc::new(verifier),
        ServerSigningKey::from_seed(&[2; 32]).unwrap(),
    )
    .encryption(encryption)
    .build();
    let (_, status) = watch::channel(ServerStatus::Starting);
    let active_log = cfg.log.clone();
    let tools = tools::Tools::new(
        cfg,
        active_log,
        status,
        watch::channel(None).1,
        config_path,
        audit,
    );
    (signed_service(layer, tools), signer)
}

fn signed_fixture_with(
    admin: bool,
    config_path: std::path::PathBuf,
    audit: Arc<manage::Audit>,
) -> (Service<Body>, InMemorySigner) {
    signed_fixture_with_encryption(
        admin,
        config_path,
        audit,
        mcp_jack::encryption::Encryption::Off,
    )
}

fn request(message: Value, signer: &InMemorySigner, nonce: u8) -> Request<Body> {
    let bytes = message.to_string().into_bytes();
    let signed = sign_request(signer, AUD, "POST", "/mcp-jack", &bytes, &[nonce; 16], NOW).unwrap();
    Request::post("/mcp-jack")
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
        "config_get",
        "config_set",
        "config_file_read",
        "config_file_write",
        "dns_overrides_set",
        "mcp_jack_settings_set",
        "pool_list",
        "pool_quarantine",
        "pool_release",
        "config_apply",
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
async fn pool_tools_refuse_bad_targets_and_a_server_that_is_not_running() {
    let (service, signer) = signed_fixture(true);
    let cases = [
        ("pool_list", json!({}), "Pools are unavailable"),
        (
            "pool_quarantine",
            json!({"hop": "pre", "address": "192.0.2.1:1080"}),
            "Pools are unavailable",
        ),
        (
            "pool_release",
            json!({"hop": "exit", "address": "192.0.2.1:1080"}),
            "Expected hop",
        ),
        (
            "pool_quarantine",
            json!({"hop": "post", "address": "proxy.example:1080"}),
            "Expected hop",
        ),
    ];
    for (nonce, (name, arguments, reason)) in cases.into_iter().enumerate() {
        let request = request(call_with(name, arguments), &signer, (nonce + 1) as u8);
        let refused = send(&service, request, StatusCode::OK).await;
        assert_eq!(refused["result"]["isError"], true, "{name}");
        let text = refused["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.starts_with(reason), "{name}: {text}");
    }
}

#[tokio::test(start_paused = true)]
async fn the_saved_configuration_is_applied_only_when_it_is_valid() {
    let _serial = MANAGEMENT_TEST.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.ktav");
    let audit = Arc::new(manage::Audit::new(tempfile::tempfile().unwrap()));
    let (service, signer) = signed_fixture_with(true, path.clone(), audit);

    let refused = |answer: Value| {
        assert_eq!(answer["result"]["isError"], true, "{answer}");
        let text = answer["result"]["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("nothing was applied"), "{text}");
    };
    let apply = |nonce| request(call("config_apply"), &signer, nonce);
    refused(send(&service, apply(1), StatusCode::OK).await);
    std::fs::write(&path, "listen: 1\nno_such_key: secret-value\n").unwrap();
    refused(send(&service, apply(2), StatusCode::OK).await);
    tokio::time::sleep(tools::APPLY_DELAY * 2).await;
    let status = send(
        &service,
        request(call("server_status"), &signer, 3),
        StatusCode::OK,
    )
    .await;
    assert!(status["result"]["structuredContent"]
        .get("config_apply")
        .is_none());

    std::fs::write(&path, "log.default: warn\n").unwrap();
    let accepted = send(&service, apply(4), StatusCode::OK).await;
    let answer = &accepted["result"]["structuredContent"];
    assert_eq!(answer["applying"], true, "{accepted}");
    assert_eq!(answer["needs_process_restart"], json!(["log"]));
    tokio::time::sleep(tools::APPLY_DELAY * 2).await;
    let status = send(
        &service,
        request(call("server_status"), &signer, 5),
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        status["result"]["structuredContent"]["config_apply"],
        "applying"
    );
}

// Audit #7: an accepted config_apply must flip server_status to `applying`
// immediately — before the delayed apply fires — so a second apply can never
// be reported with the previous apply's stale outcome.
#[tokio::test(start_paused = true)]
async fn server_status_reports_applying_immediately_after_config_apply() {
    let _serial = MANAGEMENT_TEST.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.ktav");
    let audit = Arc::new(manage::Audit::new(tempfile::tempfile().unwrap()));
    let (service, signer) = signed_fixture_with(true, path.clone(), audit);
    std::fs::write(&path, "log.default: warn\n").unwrap();

    let apply = request(call("config_apply"), &signer, 1);
    let accepted = send(&service, apply, StatusCode::OK).await;
    assert_eq!(accepted["result"]["isError"], false, "{accepted}");

    // Paused clock: the APPLY_DELAY task has not fired, yet status already
    // reports `applying`.
    let status = send(
        &service,
        request(call("server_status"), &signer, 2),
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        status["result"]["structuredContent"]["config_apply"],
        "applying"
    );
}

/// Every non-encrypted mutation tool must refuse a benign invalid request
/// through the fully signed offline path and leave all four sibling storage
/// files (main config, users registry, bridges, onion services) byte-for-byte
/// unchanged.
#[tokio::test]
async fn signed_offline_refusals_leave_configuration_byte_identical() {
    let _serial = MANAGEMENT_TEST.lock().await;
    use tor_socks5::auth::{compute_hash, User, UsersConfig};
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("config.ktav");
    std::fs::write(&config_path, "mcp-jack.enabled: true\n").unwrap();
    let users_path = UsersConfig::resolve_path(&config_path);
    let bridges_path = Config::bridges_path(&config_path);
    let onion_path = Config::onion_path(&config_path);
    // Seed a valid single-user registry and valid bridges/onion siblings so
    // each backend starts from real on-disk state, not a missing-file error.
    UsersConfig {
        users: vec![User {
            name: "operator".into(),
            hash: compute_hash("seeded-passphrase").unwrap(),
            is_enabled: true,
            allowed_onion: false,
            allowed_clients: None,
            pre_proxies: None,
            post_proxies: None,
        }],
    }
    .save(&users_path)
    .unwrap();
    Config::default().write_bridges(&config_path).unwrap();
    Config::write_onion_services(
        &config_path,
        &[crate::config::OnionServiceEntry {
            nickname: "web".into(),
            enabled: true,
            address: None,
            key: None,
            circuit_hops: 4,
            bridge_group: None,
            bridges: None,
            ports: vec![crate::config::OnionServicePort {
                onion_port: 80,
                target: "127.0.0.1:8080".into(),
            }],
        }],
    )
    .unwrap();
    let audit = Arc::new(manage::Audit::new(tempfile::tempfile().unwrap()));
    let (service, signer) = signed_fixture_with(true, config_path.clone(), audit);
    let snapshot = || {
        [
            std::fs::read(&config_path).unwrap(),
            std::fs::read(&users_path).unwrap(),
            std::fs::read(&bridges_path).unwrap(),
            std::fs::read(&onion_path).unwrap(),
        ]
    };

    let refusals: [(&str, Value, &str); 14] = [
        ("user_remove", json!({"name": "nobody"}), "User not found"),
        (
            "user_set_enabled",
            json!({"name": "nobody", "enabled": true}),
            "User not found",
        ),
        (
            "user_set_onion",
            json!({"name": "nobody", "enabled": true}),
            "User not found",
        ),
        (
            "user_set_clients",
            json!({"name": "nobody", "allowed_clients": ["127.0.0.1"]}),
            "User not found",
        ),
        (
            "onion_add",
            json!({"nickname": "not valid!", "enabled": true, "ports": [],
                   "circuit_hops": 4, "bridge_group": null, "bridges": null}),
            "Invalid nickname",
        ),
        (
            "onion_change",
            json!({"nickname": "ghost", "enabled": true, "ports": [],
                   "circuit_hops": 4, "bridge_group": null, "bridges": null}),
            "Unable to change onion service; replace non-loopback ports before enabling and check cross-service settings",
        ),
        (
            "onion_remove",
            json!({"nickname": "ghost"}),
            "Unable to remove the onion service; check its nickname",
        ),
        (
            "bridge_settings_set",
            json!({"key": "bridges.min_alive", "value": 999999}),
            "Setting or value is not allowlisted",
        ),
        (
            "config_set",
            json!({"key": "no.such.key", "value": "trace"}),
            "Transport must be encrypted for credential changes",
        ),
        (
            "config_get",
            json!({}),
            "Transport must be encrypted for credential changes",
        ),
        (
            "config_file_read",
            json!({"file": "main"}),
            "Transport must be encrypted for credential changes",
        ),
        (
            "config_file_write",
            json!({"file": "main", "text": ""}),
            "Transport must be encrypted for credential changes",
        ),
        (
            "dns_overrides_set",
            json!({"overrides": [{"patterns": [], "resolver": "system", "server": ""}]}),
            "Invalid DNS override patterns",
        ),
        (
            "mcp_jack_settings_set",
            json!({"enabled": "yes"}),
            "enabled must be boolean",
        ),
    ];
    for (nonce, (name, arguments, reason)) in refusals.iter().enumerate() {
        let before = snapshot();
        let denied = send(
            &service,
            request(
                call_with(name, arguments.clone()),
                &signer,
                (nonce + 1) as u8,
            ),
            StatusCode::OK,
        )
        .await;
        assert_eq!(denied["result"]["isError"], true, "tool {name}");
        assert_eq!(
            denied["result"]["content"][0]["text"], *reason,
            "tool {name} must refuse with its specific static reason"
        );
        assert_eq!(
            snapshot(),
            before,
            "tool {name} must not touch any configuration file"
        );
    }
}

/// The credential-touching tools additionally require an encrypted transport:
/// over plain signed HTTP they must be refused with the exact transport error
/// and leave all four sibling storage files byte-for-byte unchanged, even for
/// otherwise valid arguments.
#[tokio::test]
async fn unencrypted_transport_rejects_credential_tools_without_touching_files() {
    use tor_socks5::auth::{compute_hash, User, UsersConfig};
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("config.ktav");
    std::fs::write(&config_path, "mcp-jack.enabled: true\n").unwrap();
    let users_path = UsersConfig::resolve_path(&config_path);
    let bridges_path = Config::bridges_path(&config_path);
    let onion_path = Config::onion_path(&config_path);
    UsersConfig {
        users: vec![User {
            name: "operator".into(),
            hash: compute_hash("seeded-passphrase").unwrap(),
            is_enabled: true,
            allowed_onion: false,
            allowed_clients: None,
            pre_proxies: None,
            post_proxies: None,
        }],
    }
    .save(&users_path)
    .unwrap();
    Config::default().write_bridges(&config_path).unwrap();
    Config::write_onion_services(&config_path, &[]).unwrap();
    let audit = Arc::new(manage::Audit::new(tempfile::tempfile().unwrap()));
    let (service, signer) = signed_fixture_with(true, config_path.clone(), audit);
    let snapshot = || {
        [
            std::fs::read(&config_path).unwrap(),
            std::fs::read(&users_path).unwrap(),
            std::fs::read(&bridges_path).unwrap(),
            std::fs::read(&onion_path).unwrap(),
        ]
    };

    let attempts: [(&str, Value); 9] = [
        ("config_get", json!({})),
        (
            "config_set",
            json!({"key": "upstream.password", "value": "secret-value"}),
        ),
        ("config_file_read", json!({"file": "main"})),
        (
            "config_file_write",
            json!({"file": "main", "text": "listen: 127.0.0.1:1080\n"}),
        ),
        (
            "user_add",
            json!({"name": "newuser", "password": "passphrase-value"}),
        ),
        (
            "user_set_password",
            json!({"name": "operator", "password": "passphrase-value"}),
        ),
        (
            "user_set_pool",
            json!({"name": "operator", "hop": "post", "values": ["127.0.0.1:9050"]}),
        ),
        (
            "bridge_add",
            json!({"line": "obfs4 1.2.3.4:443 ABCDEF0123456789ABCDEF0123456789ABCDEF01 cert=AAA iat-mode=0"}),
        ),
        ("bridge_remove", json!({"id": "deadbeef"})),
    ];
    for (nonce, (name, arguments)) in attempts.iter().enumerate() {
        let before = snapshot();
        let denied = send(
            &service,
            request(
                call_with(name, arguments.clone()),
                &signer,
                (nonce + 1) as u8,
            ),
            StatusCode::OK,
        )
        .await;
        assert_eq!(denied["result"]["isError"], true, "tool {name}");
        assert_eq!(
            denied["result"]["content"][0]["text"],
            "Transport must be encrypted for credential changes",
            "tool {name} must refuse with the transport requirement"
        );
        assert_eq!(
            snapshot(),
            before,
            "tool {name} must not touch any configuration file"
        );
    }
}

#[tokio::test]
async fn mcp_jack_disable_persists_audits_and_hides_secret_arguments() {
    let _serial = MANAGEMENT_TEST.lock().await;
    let config_dir = tempfile::tempdir().unwrap();
    let config_path = config_dir.path().join("config.ktav");
    std::fs::write(&config_path, "mcp-jack.enabled: true\n").unwrap();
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
            call_with("mcp_jack_settings_set", json!({"enabled": false})),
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
    assert!(!stored.mcp_jack.enabled);

    let lines = std::fs::read_to_string(&audit_path).unwrap();
    let events: Vec<Value> = lines
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(events.len(), 2);
    assert_eq!(events[0]["actor_kid"], signer.kid());
    assert_eq!(events[0]["tool"], "mcp_jack_settings_set");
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
            // A tool that does not need encryption: config_set is refused
            // before the audit on this transport.
            call_with("bridge_settings_set", json!({"key": "listen", "value": []})),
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
    assert_eq!(events[2]["tool"], "bridge_settings_set");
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
    let original_bytes = b"mcp-jack.enabled: true\n".to_vec();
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
            call_with("mcp_jack_settings_set", json!({"enabled": false})),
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
        for name in [
            "config_read",
            "log_tail",
            "log_search",
            "config_get",
            "config_file_read",
            "config_file_write",
        ] {
            assert_eq!(has(name), admin);
        }
        if admin {
            let description = |name: &str| {
                tools.iter().find(|tool| tool["name"] == name).unwrap()["description"]
                    .as_str()
                    .unwrap()
            };
            for name in ["log_tail", "log_search"] {
                assert!(description(name).contains("partial"));
                assert!(description(name).contains("sensitive"));
            }
            assert!(description("log_search").contains("checked after masking"));
            assert!(description("config_get").contains("encrypted session"));
            assert!(description("config_get").contains("config_read"));
            assert!(description("config_file_read").contains("encrypted session"));
            assert!(description("config_file_read").contains("config_read"));
            assert!(description("config_file_write").contains("encrypted session"));
            assert!(description("config_file_write").contains("config_read"));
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
        let service = routed(
            signed.clone(),
            local.parse().unwrap(),
            Arc::new(AtomicBool::new(false)),
        );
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

#[cfg(feature = "onion-service")]
#[tokio::test]
async fn an_onion_name_is_a_destination() {
    let (signed, signer) = signed_fixture(false);
    let onion = tor_socks5::onion::address::onion_address(&[7; 32]);
    let ping = json!({"jsonrpc":"2.0", "id":1, "method":"ping"});
    let cases = [
        ("127.0.0.1:8181", onion.clone(), StatusCode::OK),
        ("[::1]:8181", format!("{onion}:8080"), StatusCode::OK),
        ("192.0.2.1:8181", onion.clone(), StatusCode::OK),
        (
            "127.0.0.1:8181",
            format!("www.{onion}"),
            StatusCode::FORBIDDEN,
        ),
        (
            "127.0.0.1:8181",
            format!("{onion}:port"),
            StatusCode::FORBIDDEN,
        ),
        (
            "127.0.0.1:8181",
            "short.onion".into(),
            StatusCode::FORBIDDEN,
        ),
        (
            "127.0.0.1:8181",
            format!("{onion}.example"),
            StatusCode::FORBIDDEN,
        ),
    ];
    for (nonce, (local, host, expected)) in cases.into_iter().enumerate() {
        let service = routed(
            signed.clone(),
            local.parse().unwrap(),
            Arc::new(AtomicBool::new(false)),
        );
        let mut req = request(ping.clone(), &signer, (nonce + 1) as u8);
        req.headers_mut()
            .insert(header::HOST, host.parse().unwrap());
        let status = service.oneshot(req).await.unwrap().status();
        assert_eq!(status, expected, "{local} {host}");
    }
}

/// A DNS name or the address of a router leads to a listener of the network;
/// on loopback such a name can only come from DNS rebinding.
#[tokio::test]
async fn any_name_is_a_destination_except_on_loopback() {
    let (signed, signer) = signed_fixture(false);
    let ping = json!({"jsonrpc":"2.0", "id":1, "method":"ping"});
    for (nonce, (local, host, expected)) in [
        ("10.0.0.5:8765", "203.0.113.7:8765", StatusCode::OK),
        ("[2001:db8::5]:8765", "example.org:8765", StatusCode::OK),
        ("127.0.0.1:8765", "example.org:8765", StatusCode::FORBIDDEN),
        ("[::1]:8765", "203.0.113.7:8765", StatusCode::FORBIDDEN),
    ]
    .into_iter()
    .enumerate()
    {
        let service = routed(
            signed.clone(),
            local.parse().unwrap(),
            Arc::new(AtomicBool::new(false)),
        );
        let mut req = request(ping.clone(), &signer, (nonce + 1) as u8);
        req.headers_mut()
            .insert(header::HOST, host.parse().unwrap());
        let mut from_page = req.clone();
        from_page.headers_mut().insert(
            header::ORIGIN,
            header::HeaderValue::from_static("http://example.org"),
        );
        let refused = service.clone().oneshot(from_page).await.unwrap().status();
        assert_eq!(refused, StatusCode::FORBIDDEN, "{local} {host} with Origin");
        let status = service.oneshot(req).await.unwrap().status();
        assert_eq!(status, expected, "{local} {host}");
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
    *query.uri_mut() = "/mcp-jack?x=1".parse().unwrap();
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
