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

// Audit D-01 (= 821 #2): after config_apply, logging is still configured once
// per process. A second config_apply must still warn about `needs_process_restart`
// when the saved log config differs from the process's active log config, and
// log reads must still open the active log file rather than the newly saved one.
#[tokio::test(start_paused = true)]
async fn log_reads_and_restart_warning_follow_process_active_log_across_applies() {
    let _serial = MANAGEMENT_TEST.lock().await;
    let dir = tempfile::tempdir().unwrap();
    let active_log_path = dir.path().join("active.log");
    let next_log_path = dir.path().join("next.log");
    std::fs::write(
        &active_log_path,
        "2026-03-04T10:11:12Z  INFO active_log_marker: from active file\n",
    )
    .unwrap();
    std::fs::write(
        &next_log_path,
        "2026-03-04T10:11:13Z  INFO next_log_marker: from next file\n",
    )
    .unwrap();

    let process_log = crate::config::LogConfig {
        output: crate::config::LogOutput::File,
        file: active_log_path.to_str().unwrap().to_owned(),
        ..Default::default()
    };

    let config_path = dir.path().join("config.ktav");
    // Saved config already points to `next.log` before the first apply.
    std::fs::write(
        &config_path,
        format!(
            "log.output: file\nlog.file: {}\n",
            next_log_path.to_str().unwrap()
        ),
    )
    .unwrap();

    // Build Tools as a post-apply attempt would: per-attempt `cfg` has the
    // NEW log settings, while `active_log` is the process's original log config.
    let attempt_cfg = Config {
        log: crate::config::LogConfig {
            output: crate::config::LogOutput::File,
            file: next_log_path.to_str().unwrap().to_owned(),
            default: "warn".parse().unwrap(),
            ..Default::default()
        },
        ..Default::default()
    };

    let signer = InMemorySigner::from_seed(&[1; 32]).unwrap();
    let registry = MemoryState::new();
    registry
        .update(&mut |edit| {
            edit.put_key(RegistryEntry {
                kid: signer.kid().to_owned(),
                public_key: encode_b64url(&signer.public_key()),
                name: "operator".to_owned(),
                admin: true,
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
    .encryption(mcp_jack::encryption::Encryption::Off)
    .build();
    let (_, status) = watch::channel(ServerStatus::Starting);
    let audit = Arc::new(manage::Audit::new(tempfile::tempfile().unwrap()));
    let tools = tools::Tools::new(
        attempt_cfg,
        process_log,
        status,
        watch::channel(None).1,
        config_path.clone(),
        audit,
    );
    let service = signed_service(layer, tools);

    // First config_apply: must warn about log restart.
    let first = send(
        &service,
        request(call("config_apply"), &signer, 1),
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        first["result"]["structuredContent"]["needs_process_restart"],
        json!(["log"]),
        "{first}"
    );

    // Second config_apply (e.g. after another unrelated config change): must
    // STILL warn about log restart because the process is still logging to
    // `active.log`, not `next.log`.
    std::fs::write(
        &config_path,
        format!(
            "log.output: file\nlog.file: {}\nlog.default: error\n",
            next_log_path.to_str().unwrap()
        ),
    )
    .unwrap();
    let second = send(
        &service,
        request(call("config_apply"), &signer, 2),
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        second["result"]["structuredContent"]["needs_process_restart"],
        json!(["log"]),
        "{second}"
    );

    // log_tail must read `active.log`, not `next.log`.
    let tail = send(
        &service,
        request(call_with("log_tail", json!({"limit": 5})), &signer, 3),
        StatusCode::OK,
    )
    .await;
    let entries = tail["result"]["structuredContent"]["entries"]
        .as_array()
        .unwrap();
    assert_eq!(entries.len(), 1, "{tail}");
    assert!(
        entries[0]["message"]
            .as_str()
            .unwrap()
            .contains("active_log_marker"),
        "{tail}"
    );
}
