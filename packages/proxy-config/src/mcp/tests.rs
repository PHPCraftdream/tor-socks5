use super::*;
use std::fs;

#[test]
fn missing_section_defaults_are_safe_and_round_trip() {
    let cfg: Config = ktav::from_str("listen: 127.0.0.1:1080\n").unwrap();
    assert_eq!(cfg.mcp, McpConfig::default());
    assert!(!cfg.mcp.enabled);
    assert_eq!(
        cfg.mcp.listen,
        "127.0.0.1:8765".parse::<SocketAddr>().unwrap()
    );
    assert!(!cfg.mcp.allow_non_loopback);
    assert!(!cfg.mcp.encryption);
    assert_eq!(cfg.mcp_dir(), Path::new("mcp"));
    assert_eq!(cfg.mcp.audience, "tor-socks5");
    let saved = ktav::to_string(&cfg).unwrap();
    assert!(saved.contains("mcp"));
    assert_eq!(ktav::from_str::<Config>(&saved).unwrap().mcp, cfg.mcp);
}

#[test]
fn nonloopback_requires_permission_and_encryption_independently_of_enabled() {
    for listen in ["0.0.0.0:8765", "192.0.2.1:8765", "[::]:8765"] {
        for enabled in [false, true] {
            for allow in [false, true] {
                for encryption in [false, true] {
                    let text = format!(
                        "mcp.listen:: {listen}\nmcp.enabled: {enabled}\n\
                         mcp.allow_non_loopback: {allow}\nmcp.encryption: {encryption}\n"
                    );
                    let parsed = ktav::from_str::<Config>(&text);
                    if allow && encryption {
                        assert_eq!(parsed.unwrap().mcp.enabled, enabled);
                    } else {
                        let err = parsed.unwrap_err().to_string();
                        assert!(err.contains("mcp.allow_non_loopback"), "{err}");
                        assert!(err.contains("mcp.encryption"), "{err}");
                    }
                }
            }
        }
    }
}

#[test]
fn loopback_needs_neither_flag() {
    for listen in ["127.0.0.2:8765", "[::1]:8765"] {
        let text = format!("mcp.listen:: {listen}\nmcp.enabled: true\n");
        let cfg = ktav::from_str::<Config>(&text).unwrap();
        assert!(cfg.mcp.enabled);
        assert!(!cfg.mcp.encryption);
        assert!(!cfg.mcp.allow_non_loopback);
    }
}

#[test]
fn invalid_fields_are_rejected() {
    for text in ["mcp.listen: 127.0.0.1:0\n", "mcp.nonexisting: 1\n"] {
        assert!(ktav::from_str::<Config>(text).is_err(), "{text}");
    }
    let mut mcp = McpConfig::default();
    mcp.directory.clear();
    assert!(mcp.validate().is_err());
}

#[test]
fn writer_keeps_relative_paths_and_load_resolves_beside_each_file() {
    let dir = std::env::temp_dir().join(format!("proxy-config-mcp-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let path = dir.join("proxy.ktav");
    fs::write(&path, "mcp.enabled: true\n").unwrap();
    let mut cfg = Config::load_with_override(Some(&path))
        .unwrap()
        .into_config();
    assert_eq!(cfg.mcp_dir(), dir.join("mcp"));
    assert!(cfg.mcp.enabled);
    cfg.mcp.listen = "0.0.0.0:9876".parse().unwrap();
    assert!(cfg.write(&path).is_err());
    assert_eq!(fs::read_to_string(&path).unwrap(), "mcp.enabled: true\n");
    cfg.mcp.allow_non_loopback = true;
    cfg.mcp.encryption = true;
    cfg.mcp.directory = PathBuf::from("mcp-state");
    cfg.mcp.audience = "my-proxy".into();
    cfg.write(&path).unwrap();
    let saved = fs::read_to_string(&path).unwrap();
    assert!(!saved.contains("config_dir"));
    assert_eq!(ktav::from_str::<Config>(&saved).unwrap().mcp, cfg.mcp);

    let other = dir.join("other");
    fs::create_dir(&other).unwrap();
    let copy = other.join("copy.ktav");
    fs::write(&copy, saved).unwrap();
    let mut loaded = Config::load_with_override(Some(&copy))
        .unwrap()
        .into_config();
    assert_eq!(loaded.mcp, cfg.mcp);
    assert_eq!(loaded.mcp_dir(), other.join("mcp-state"));
    loaded.mcp.directory = dir.join("absolute");
    assert_eq!(loaded.mcp_dir(), dir.join("absolute"));
    fs::remove_dir_all(dir).unwrap();
}
