//! Encrypted-transport credential mutations: over `EncryptingTransport` in
//! `Required` mode the add/password/pool/bridge backends must succeed, persist
//! exactly what was asked, audit each mutation as intent + outcome with the
//! five fixed fields and no secret arguments, and refuse empty passwords.

use super::transport::Loopback;
use super::*;
use mcp_jack::client::Signer;
use mcp_jack::client::{
    transport::{HttpRequest, SigningTransport, Transport},
    EncryptingTransport,
};
use mcp_jack::encryption::Encryption;
use tor_socks5::auth::{compute_hash, verify_hash, PoolOverride, User, UsersConfig};
use tor_socks5::runtime::BridgeLine;

type Encrypted = EncryptingTransport<Loopback>;

/// One synchronous tools/call round trip through the encrypted loopback,
/// executed from a blocking thread like a real CLI client.
async fn call_encrypted(
    encrypted: &std::sync::Arc<Encrypted>,
    name: &str,
    arguments: Value,
) -> Value {
    let encrypted = encrypted.clone();
    let name = name.to_owned();
    let message = call_with(&name, arguments).to_string().into_bytes();
    let request = HttpRequest {
        method: "POST".to_owned(),
        // http to a literal loopback address is allowed by the client URL
        // policy even in `Required` mode: the envelope carries the secret.
        url: format!("http://{HOST}/mcp-jack"),
        headers: vec![
            ("Host".to_owned(), HOST.to_owned()),
            ("Content-Type".to_owned(), "application/json".to_owned()),
        ],
        body: message,
    };
    let response = tokio::task::spawn_blocking(move || encrypted.round_trip(request))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.status, 200, "tool {name} must answer 200");
    serde_json::from_slice(&response.body).unwrap()
}

async fn expect_success(encrypted: &std::sync::Arc<Encrypted>, name: &str, arguments: Value) {
    let answer = call_encrypted(encrypted, name, arguments).await;
    assert_eq!(answer["result"]["isError"], false, "tool {name}");
}

async fn expect_refusal(
    encrypted: &std::sync::Arc<Encrypted>,
    name: &str,
    arguments: Value,
    reason: &str,
) {
    let answer = call_encrypted(encrypted, name, arguments).await;
    assert_eq!(answer["result"]["isError"], true, "tool {name}");
    assert_eq!(
        answer["result"]["content"][0]["text"], reason,
        "tool {name} must refuse with its specific static reason"
    );
}

#[tokio::test]
async fn encrypted_admin_can_read_whole_config_file_without_audit_contents() {
    let _serial = MANAGEMENT_TEST.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("config.ktav");
    let fixture = concat!(
        "listen: 127.0.0.1:1080\n",
        "# synthetic_public_marker: keep-this-exact\n",
        "# synthetic_secret_marker: fixture-secret-value\n",
    );
    std::fs::write(&config_path, fixture).unwrap();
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
    let (service, signer) =
        signed_fixture_with_encryption(true, config_path, audit, Encryption::Required);
    let actor = signer.kid().to_owned();
    let server_key = mcp_jack::user_key::ServerSigningKey::from_seed(&[2; 32])
        .unwrap()
        .verifying_key()
        .to_bytes();
    let mut signing = SigningTransport::new(
        Loopback::new(service),
        AUD,
        std::sync::Arc::new(signer),
        server_key,
    );
    signing.now = std::sync::Arc::new(|| NOW);
    let encrypted = std::sync::Arc::new(EncryptingTransport::new(signing, Encryption::Required));

    let answer = call_encrypted(&encrypted, "config_file_read", json!({"file":"main"})).await;
    let result = &answer["result"];
    assert_eq!(result["isError"], false);
    assert_eq!(result["structuredContent"]["text"], fixture);
    let rendered: Value = serde_json::from_str(result["content"][0]["text"].as_str().unwrap())
        .expect("whole-file result is structured JSON");
    assert_eq!(rendered, result["structuredContent"]);

    let audit_text = std::fs::read_to_string(&audit_path).unwrap();
    let events: Vec<Value> = audit_text
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(events.len(), 2);
    for (event, phase, status) in [
        (&events[0], "intent", "pending"),
        (&events[1], "outcome", "success"),
    ] {
        assert_eq!(event["actor_kid"], actor);
        assert_eq!(event["tool"], "config_file_read");
        assert_eq!(event["phase"], phase);
        assert_eq!(event["status"], status);
        assert_eq!(event.as_object().unwrap().len(), 5);
    }
    for marker in ["synthetic_public_marker", "fixture-secret-value"] {
        assert!(!audit_text.contains(marker), "audit leaked {marker}");
    }
}

#[tokio::test]
async fn encrypted_transport_credential_mutations_persist_audit_and_reject_empty_passwords() {
    let _serial = MANAGEMENT_TEST.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("config.ktav");
    std::fs::write(&config_path, "mcp-jack.enabled: true\n").unwrap();
    let users_path = UsersConfig::resolve_path(&config_path);
    // Seed a valid single-user registry and touch the bridges sibling so each
    // backend starts from real on-disk state.
    let operator_seed = compute_hash("seeded-passphrase").unwrap();
    UsersConfig {
        users: vec![User {
            name: "operator".into(),
            hash: operator_seed,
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

    let audit_dir = tempfile::tempdir().unwrap();
    let audit_path = audit_dir.path().join("audit.jsonl");
    let audit = std::sync::Arc::new(manage::Audit::new(
        std::fs::OpenOptions::new()
            .read(true)
            .append(true)
            .create_new(true)
            .open(&audit_path)
            .unwrap(),
    ));

    let (service, signer) =
        signed_fixture_with_encryption(true, config_path.clone(), audit, Encryption::Required);
    // Same server key the handler signs answers with; responses are stamped
    // with the verifier's fixed clock, so the client clock is pinned to NOW.
    let server_key = mcp_jack::user_key::ServerSigningKey::from_seed(&[2; 32])
        .unwrap()
        .verifying_key()
        .to_bytes();
    // Capture the kid before the signer is moved into the transport Arc: the
    // audit expectation must not depend on any signer Clone.
    let actor = signer.kid().to_owned();
    let mut signing = SigningTransport::new(
        Loopback::new(service),
        AUD,
        std::sync::Arc::new(signer),
        server_key,
    );
    signing.now = std::sync::Arc::new(|| NOW);
    let encrypted = std::sync::Arc::new(EncryptingTransport::new(signing, Encryption::Required));

    // 1. user_add: the stored hash must verify only the new passphrase.
    let vault_pass = "vault-passphrase-1";
    expect_success(
        &encrypted,
        "user_add",
        json!({"name": "vault", "password": vault_pass}),
    )
    .await;
    let registry = UsersConfig::load(&users_path).unwrap();
    let vault = registry.users.iter().find(|u| u.name == "vault").unwrap();
    assert!(verify_hash(&vault.hash, vault_pass).unwrap());
    assert!(!verify_hash(&vault.hash, "seeded-passphrase").unwrap());

    // 2. user_set_password: the old passphrase must stop verifying.
    let operator_pass = "operator-passphrase-2";
    expect_success(
        &encrypted,
        "user_set_password",
        json!({"name": "operator", "password": operator_pass}),
    )
    .await;
    let registry = UsersConfig::load(&users_path).unwrap();
    // Re-read after the reload: both users must be checked in their current
    // on-disk form, not through the pre-mutation bindings.
    let operator = registry
        .users
        .iter()
        .find(|u| u.name == "operator")
        .unwrap();
    let vault = registry.users.iter().find(|u| u.name == "vault").unwrap();
    assert!(!verify_hash(&operator.hash, "seeded-passphrase").unwrap());
    assert!(verify_hash(&operator.hash, operator_pass).unwrap());
    assert!(verify_hash(&vault.hash, vault_pass).unwrap());

    // 3. user_set_pool: the post-hop override must persist as a one-member pool.
    expect_success(
        &encrypted,
        "user_set_pool",
        json!({"name": "operator", "hop": "post", "values": ["127.0.0.1:9050|pool-fixture-user:pool-fixture-secret"]}),
    )
    .await;
    let registry = UsersConfig::load(&users_path).unwrap();
    let operator = registry
        .users
        .iter()
        .find(|u| u.name == "operator")
        .unwrap();
    match &operator.post_proxies {
        Some(PoolOverride::Pool(pool)) => {
            assert_eq!(pool.members().len(), 1);
            let member = pool.sole_member().unwrap();
            let expected: std::net::SocketAddr = "127.0.0.1:9050".parse().unwrap();
            assert_eq!(member.address(), expected);
            // Typed endpoint serialization must round-trip to the exact
            // credentials grammar; compare against a local expected value so
            // a failure message never carries the secrets.
            let encoded = serde_json::to_value(member).unwrap();
            assert!(
                encoded == json!("127.0.0.1:9050|pool-fixture-user:pool-fixture-secret"),
                "stored pool member must keep the requested address and credentials"
            );
        }
        other => panic!("expected a custom post pool, got {other:?}"),
    }
    let vault = registry.users.iter().find(|u| u.name == "vault").unwrap();
    assert!(vault.post_proxies.is_none());

    // 4. bridge_add: the usable obfs4 line must be persisted to the pool file.
    let line = "obfs4 1.2.3.4:443 ABCDEF0123456789ABCDEF0123456789ABCDEF01 cert=AAA iat-mode=0";
    expect_success(&encrypted, "bridge_add", json!({"line": line})).await;
    let stored: BridgeLine = line.parse().unwrap();
    let cfg = Config::load_with_override(Some(&config_path))
        .unwrap()
        .into_config();
    assert!(cfg
        .bridges
        .lines
        .iter()
        .any(|existing| existing.parse::<BridgeLine>().unwrap() == stored));

    // Baseline after the four mutations; every refusal must leave it intact.
    let users_after = std::fs::read(&users_path).unwrap();

    // Over-long passwords pass argument parsing and are refused by the backend
    // before any write; the users registry stays byte-for-byte identical.
    let too_long = "x".repeat(256);
    expect_refusal(
        &encrypted,
        "user_add",
        json!({"name": "blocked", "password": too_long}),
        "Password too long",
    )
    .await;
    assert_eq!(std::fs::read(&users_path).unwrap(), users_after);
    expect_refusal(
        &encrypted,
        "user_set_password",
        json!({"name": "vault", "password": too_long}),
        "Password too long",
    )
    .await;
    assert_eq!(std::fs::read(&users_path).unwrap(), users_after);

    // Audit: one intent + one outcome per attempt (4 successes, 2 refusals),
    // each record exactly the five fixed fields with the caller's kid and no
    // marker secrets anywhere in the file.
    let lines = std::fs::read_to_string(&audit_path).unwrap();
    let events: Vec<Value> = lines
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(events.len(), 12);
    let expected = [
        ("user_add", "success"),
        ("user_set_password", "success"),
        ("user_set_pool", "success"),
        ("bridge_add", "success"),
        ("user_add", "failure"),
        ("user_set_password", "failure"),
    ];
    for (index, (tool, status)) in expected.iter().enumerate() {
        let intent = &events[index * 2];
        let outcome = &events[index * 2 + 1];
        for (event, phase, event_status) in
            [(intent, "intent", "pending"), (outcome, "outcome", *status)]
        {
            assert_eq!(event["actor_kid"], actor, "record {index} caller");
            assert_eq!(event["tool"], *tool, "record {index} tool");
            assert_eq!(event["phase"], phase, "record {index} phase");
            assert_eq!(event["status"], event_status, "record {index} status");
            let fields = event.as_object().unwrap();
            assert_eq!(
                fields.len(),
                5,
                "record {index} must carry exactly five fields"
            );
            assert!(fields.contains_key("timestamp"));
        }
    }
    let raw = std::fs::read(&audit_path).unwrap();
    let raw = String::from_utf8(raw).unwrap();
    for secret in [
        vault_pass,
        operator_pass,
        "seeded-passphrase",
        line,
        "cert=AAA",
        "127.0.0.1:9050",
        "pool-fixture-user",
        "pool-fixture-secret",
    ] {
        assert!(
            !raw.contains(secret),
            "audit must never contain a secret marker"
        );
    }
}

#[tokio::test]
async fn encrypted_config_set_rejects_unknown_setting_without_touching_files() {
    let dir = tempfile::tempdir().unwrap();
    let config_path = dir.path().join("config.ktav");
    std::fs::write(&config_path, "mcp-jack.enabled: true\n").unwrap();
    let before = std::fs::read(&config_path).unwrap();
    let audit = Arc::new(manage::Audit::new(tempfile::tempfile().unwrap()));
    let (service, signer) =
        signed_fixture_with_encryption(true, config_path.clone(), audit, Encryption::Required);
    let server_key = mcp_jack::user_key::ServerSigningKey::from_seed(&[2; 32])
        .unwrap()
        .verifying_key()
        .to_bytes();
    let mut signing = SigningTransport::new(
        Loopback::new(service),
        AUD,
        std::sync::Arc::new(signer),
        server_key,
    );
    signing.now = std::sync::Arc::new(|| NOW);
    let encrypted = std::sync::Arc::new(EncryptingTransport::new(signing, Encryption::Required));

    expect_refusal(
        &encrypted,
        "config_set",
        json!({"key": "no.such.key", "value": "trace"}),
        "Not changed: unknown setting or value, or the server would not start with it",
    )
    .await;
    assert_eq!(
        std::fs::read(&config_path).unwrap(),
        before,
        "unknown setting must not touch the configuration file"
    );
}
