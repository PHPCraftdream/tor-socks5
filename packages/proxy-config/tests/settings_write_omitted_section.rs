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

    let result = Config::write_setting(&path, "log.default", &"warn".to_string(), |_| Ok(()));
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

#[test]
fn omitted_log_target_insert_remove_then_null_reset_is_validated_unchanged() {
    let path = scratch_path("dynamic-log-target");
    let original = "listen: 127.0.0.1:1080\n";
    std::fs::write(&path, original).expect("seed config");

    Config::write_setting(&path, "log.targets.my_component", &"debug", |cfg| {
        assert_eq!(
            cfg.log.targets.get("my_component").map(String::as_str),
            Some("debug")
        );
        Ok(())
    })
    .expect("arbitrary target leaf can be inserted");
    let after_insert = std::fs::read(&path).unwrap();

    Config::write_setting(&path, "log.targets.my_component", &None::<String>, |cfg| {
        assert!(!cfg.log.targets.contains_key("my_component"));
        Ok(())
    })
    .expect("inserted target can be removed");
    let before_reset = std::fs::read(&path).unwrap();
    assert_ne!(after_insert, before_reset);

    let called = std::cell::Cell::new(false);
    let unchanged =
        Config::write_setting(&path, "log.targets.my_component", &None::<String>, |cfg| {
            called.set(true);
            assert!(!cfg.log.targets.contains_key("my_component"));
            Ok(())
        })
        .expect_err("repeated null reset is unchanged");
    assert!(unchanged
        .downcast_ref::<proxy_config::SettingUnchanged>()
        .is_some());
    assert!(called.get(), "null reset validates the composed config");
    assert_eq!(std::fs::read(&path).unwrap(), before_reset);

    let deep = Config::write_setting(
        &path,
        "log.targets.my_component.child",
        &None::<String>,
        |_| Ok(()),
    )
    .expect_err("dynamic target values are leaves, not sections");
    assert!(format!("{deep:#}").contains("log.targets.my_component is not a section"));
    let typo = Config::write_setting(
        &path,
        "log.target.my_component",
        &None::<String>,
        |_| Ok(()),
    )
    .expect_err("misspelled map path is rejected");
    assert!(format!("{typo:#}").contains("unknown setting `log.target`"));
    assert_eq!(std::fs::read(&path).unwrap(), before_reset);

    let rejected =
        Config::write_setting(&path, "log.targets.my_component", &None::<String>, |_| {
            anyhow::bail!("reject dynamic target reset")
        })
        .expect_err("validation rejection propagates");
    assert!(format!("{rejected:#}").contains("reject dynamic target reset"));
    assert_eq!(std::fs::read(&path).unwrap(), before_reset);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn null_noop_validates_default_then_reports_unchanged_without_writing() {
    let path = scratch_path("null-noop");
    let original = "listen: 127.0.0.1:1080\n";
    std::fs::write(&path, original).expect("seed config");
    let called = std::cell::Cell::new(false);

    let result = Config::write_setting(&path, "post_proxies", &None::<String>, |cfg| {
        called.set(true);
        assert!(cfg.post_proxies.is_none());
        Ok(())
    });
    let unchanged = result.expect_err("unchanged null is reported distinctly");
    assert!(
        format!("{unchanged:#}").contains("setting unchanged"),
        "{unchanged:#}"
    );
    assert!(called.get(), "null no-op validates the composed config");
    assert_eq!(std::fs::read_to_string(&path).unwrap(), original);

    let rejected = Config::write_setting(&path, "post_proxies", &None::<String>, |_| {
        anyhow::bail!("reject composed config")
    })
    .expect_err("validation rejection is propagated");
    assert!(
        format!("{rejected:#}").contains("reject composed config"),
        "{rejected:#}"
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), original);

    let unknown = Config::write_setting(&path, "typo_setting", &None::<String>, |_| Ok(()))
        .expect_err("unknown path is rejected, not treated as absent");
    assert!(
        format!("{unknown:#}").contains("unknown setting `typo_setting`"),
        "{unknown:#}"
    );
    let scalar = Config::write_setting(&path, "listen.first", &None::<String>, |_| Ok(()))
        .expect_err("a scalar parent is rejected distinctly");
    assert!(
        format!("{scalar:#}").contains("listen is not a section"),
        "{scalar:#}"
    );
    assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn write_setting_reaches_every_depth_and_null_restores_the_default() {
    let path = scratch_path("depth");
    std::fs::write(
        &path,
        "## keep me\nlisten: 127.0.0.1:1080\nsecurity.block_onion: false\n",
    )
    .expect("seed config");
    fn set<T: serde::Serialize>(path: &std::path::Path, key: &str, value: T) -> bool {
        Config::write_setting(path, key, &value, |_| Ok(())).is_ok()
    }
    let load = || Config::from_file(&path).expect("config loads");

    assert!(set(&path, "listen", ["127.0.0.1:1081", "127.0.0.1:1082"]));
    assert!(set(&path, "post_proxies", ["192.0.2.4:1080"]));
    // A missing level inside a section that is written with dots.
    let clients = "security.client_access.allowed_clients";
    assert!(set(&path, clients, "192.0.2.*"));
    let cfg = load();
    assert_eq!(cfg.listen, ["127.0.0.1:1081", "127.0.0.1:1082"]);
    assert!(cfg.post_proxies.is_some());
    assert!(!cfg.security.block_onion);
    let body = std::fs::read_to_string(&path).unwrap();
    assert!(
        body.contains("## keep me") && body.contains("192.0.2.*"),
        "{body}"
    );

    assert!(set(&path, "post_proxies", None::<String>));
    assert!(
        !set(&path, "post_proxies", None::<String>),
        "already absent is unchanged"
    );
    assert!(load().post_proxies.is_none());

    let before = std::fs::read(&path).unwrap();
    assert!(!set(&path, "no_such_section.key", 1));
    assert!(!set(&path, "listen.first", 1));
    assert!(!set(&path, "security..block_onion", true));
    assert!(!set(&path, "conn_health.interval_secs", "soon"));
    assert_eq!(std::fs::read(&path).unwrap(), before);
    let _ = std::fs::remove_file(&path);
}
