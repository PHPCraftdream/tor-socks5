use super::*;

#[test]
fn dns_server_history_and_prefetch_parse_independently_from_file() {
    let dir = unique_test_dir("dns-history-prefetch");
    let path = dir.join("tor-socks5.ktav");

    // Omitted keys retain compatibility defaults.
    std::fs::write(&path, "listen: 127.0.0.1:1080\n").unwrap();
    let omitted = Config::from_file(&path).expect("parse omitted keys");
    assert!(omitted.dns_server.history_enabled);
    assert!(omitted.dns_server.prefetch_enabled);

    // Both explicit-false combinations must survive actual file parsing;
    // disabling prefetch alone leaves history enabled.
    for (history, prefetch, expected_history, expected_prefetch) in [
        ("false", "true", false, true),
        ("true", "false", true, false),
        ("false", "false", false, false),
    ] {
        let contents = format!(
            "listen: 127.0.0.1:1080\ndns_server.history_enabled: {history}\ndns_server.prefetch_enabled: {prefetch}\n"
        );
        std::fs::write(&path, contents).unwrap();
        let parsed = Config::from_file(&path).expect("parse explicit keys");
        assert_eq!(parsed.dns_server.history_enabled, expected_history);
        assert_eq!(parsed.dns_server.prefetch_enabled, expected_prefetch);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn dns_server_history_and_prefetch_explicit_false_roundtrip() {
    let mut config = Config::default();
    config.dns_server.history_enabled = false;
    config.dns_server.prefetch_enabled = false;
    let serialized = ktav::to_string(&config).expect("serialize");
    let restored: Config = ktav::from_str(&serialized).expect("deserialize");
    assert!(!restored.dns_server.history_enabled);
    assert!(!restored.dns_server.prefetch_enabled);
}
