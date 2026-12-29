use super::*;
use crate::config::LogOutput;

const PRIVATE_MARKERS: [&str; 5] = [
    "private-password-marker",
    "private-token-marker",
    "private-cookie-marker",
    "private-cookie-tail",
    "private-config-marker-xyz",
];

async fn signed_call(
    service: &Service<Body>,
    signer: &InMemorySigner,
    nonce: u8,
    name: &str,
    args: Value,
) -> Value {
    let response = send(
        service,
        request(call_with(name, args), signer, nonce),
        StatusCode::OK,
    )
    .await;
    assert_eq!(response["result"]["isError"], false, "tool {name}");
    let rendered: Value = serde_json::from_str(
        response["result"]["content"][0]["text"]
            .as_str()
            .expect("successful tool response has text content"),
    )
    .expect("successful tool content is JSON");
    assert_eq!(rendered, response["result"]["structuredContent"]);
    let whole_response = response.to_string();
    for private in PRIVATE_MARKERS {
        assert!(
            !whole_response.contains(private),
            "tool {name} response leaked {private}"
        );
    }
    response
}

#[tokio::test]
async fn production_transport_config_and_log_queries_keep_public_context_only() {
    let _serial = MANAGEMENT_TEST.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let log_path = dir.path().join("proxy.log");
    std::fs::write(
        &log_path,
        concat!(
            "2026-12-28T10:11:12Z  INFO synthetic::active: ",
            "public-marker-active password=private-password-marker ",
            "token=private-token-marker\n"
        ),
    )
    .unwrap();
    std::fs::write(
        format!("{}.1", log_path.display()),
        concat!(
            "2026-12-28T10:11:10Z  INFO synthetic::rotated: public-marker-rotated-old\n",
            "2026-12-28T10:11:11Z  INFO synthetic::rotated: ",
            "public-marker-rotated-new Cookie: sid=private-cookie-marker; ",
            "other=private-cookie-tail\n"
        ),
    )
    .unwrap();
    let mut cfg = Config::default();
    cfg.log.output = LogOutput::File;
    cfg.log.file = log_path.to_string_lossy().into_owned();
    let public_marker = "127.0.0.1:18765";
    cfg.mcp_jack.enabled = true;
    cfg.mcp_jack.listen = public_marker.parse().unwrap();
    let secret_marker = "private-config-marker-xyz";
    cfg.upstream.password = secret_marker.to_owned();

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
    let (service, signer) = signed_fixture_with_config(
        true,
        cfg,
        dir.path().join("config.ktav"),
        audit,
        mcp_jack::encryption::Encryption::Off,
    );

    let config = signed_call(&service, &signer, 1, "config_read", json!({})).await;
    assert_eq!(config["result"]["isError"], false);
    let config_text = config.to_string();
    assert!(config_text.contains(public_marker));
    assert!(!config_text.contains(secret_marker));
    assert_eq!(
        config["result"]["structuredContent"]["mcp-jack"]["enabled"],
        true
    );

    let first = signed_call(&service, &signer, 3, "log_tail", json!({"limit":1})).await;
    assert_eq!(first["result"]["isError"], false);
    let first_content = &first["result"]["structuredContent"];
    assert_eq!(first_content["entries"].as_array().unwrap().len(), 1);
    assert!(first_content["entries"][0]["message"]
        .as_str()
        .unwrap()
        .contains("public-marker-active"));
    assert_eq!(first_content["next_offset"], 1);
    assert_eq!(first_content["truncated"], false);

    let second = signed_call(
        &service,
        &signer,
        4,
        "log_tail",
        json!({"limit":1, "offset":first_content["next_offset"]}),
    )
    .await;
    assert_eq!(second["result"]["isError"], false);
    let second_content = &second["result"]["structuredContent"];
    assert!(second_content["entries"][0]["message"]
        .as_str()
        .unwrap()
        .contains("public-marker-rotated-new"));
    assert_eq!(second_content["next_offset"], 2);

    let third = signed_call(
        &service,
        &signer,
        5,
        "log_tail",
        json!({"limit":1, "offset":second_content["next_offset"]}),
    )
    .await;
    assert_eq!(third["result"]["isError"], false);
    let third_content = &third["result"]["structuredContent"];
    assert!(third_content["entries"][0]["message"]
        .as_str()
        .unwrap()
        .contains("public-marker-rotated-old"));
    assert_eq!(third_content["next_offset"], Value::Null);

    let search = signed_call(
        &service,
        &signer,
        6,
        "log_search",
        json!({"text":"public-marker-rotated-new"}),
    )
    .await;
    assert_eq!(search["result"]["isError"], false);
    let searched = &search["result"]["structuredContent"];
    assert_eq!(searched["entries"].as_array().unwrap().len(), 1);
    assert!(searched["entries"][0]["message"]
        .as_str()
        .unwrap()
        .contains("public-marker-rotated-new"));
    let private_search = signed_call(
        &service,
        &signer,
        7,
        "log_search",
        json!({"text":"private-cookie-marker"}),
    )
    .await;
    assert_eq!(private_search["result"]["isError"], false);
    assert!(private_search["result"]["structuredContent"]["entries"]
        .as_array()
        .unwrap()
        .is_empty());
    assert_eq!(
        private_search["result"]["structuredContent"]["next_offset"],
        Value::Null
    );
    assert_eq!(std::fs::read(&audit_path).unwrap(), b"");
}
