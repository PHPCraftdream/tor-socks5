//! Focused integration test for the settings writer's omitted-section path:
//! writing a leaf whose section does not exist yet in the Ktav file must
//! insert the whole section (and only that section) and still parse.

use proxy_config::Config;
use std::path::PathBuf;

/// Unique temp file without a `tempfile` dev-dependency.
fn scratch_path(tag: &str) -> PathBuf {
    let mut path = std::env::temp_dir();
    path.push(format!(
        "tor-socks5-omitted-section-{tag}-{}-{}.ktav",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    path
}

#[test]
fn write_setting_inserts_omitted_section_and_preserves_rest() {
    let path = scratch_path("insert");
    // Deliberately no `log` section at all: exercises the writer's
    // insert-a-fresh-section branch rather than the in-section edit branch.
    std::fs::write(
        &path,
        "listen: 127.0.0.1:1080\nconn_health.interval_secs: 60\n",
    )
    .expect("seed config");

    let result = Config::write_setting(&path, "log.default", &"warn".to_string());
    let body = std::fs::read_to_string(&path).unwrap_or_default();
    let _ = std::fs::remove_file(&path);

    result.expect("omitted-section insert must succeed");
    assert!(body.contains("listen: 127.0.0.1:1080"), "{body}");
    assert!(body.contains("conn_health.interval_secs: 60"), "{body}");

    let cfg: Config = ktav::from_str(&body).expect("edited config still parses");
    assert_eq!(cfg.log.default, "warn");
    assert_eq!(cfg.conn_health.interval_secs, 60);
    assert_eq!(cfg.listen, vec!["127.0.0.1:1080".to_string()]);
}
