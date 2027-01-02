//! mcp-jack settings backend. An administrator may change any setting: whoever
//! has such a key owns the server. What protects it is that every new
//! configuration has to pass the validation of a start before it is written.
use super::{Action, LaunchOverrides};
use crate::config::{Config, ConfigFile, DnsOverrideConfig, DnsOverrideKind};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::path::Path;

/// Well below the body limit of the listener.
const MAX_TEXT_BYTES: usize = 512 * 1024;
const REFUSED: &str =
    "Not changed: unknown setting or value, or the server would not start with it";

pub(super) fn run(
    path: &Path,
    action: Action,
    args: Value,
    launch: &LaunchOverrides,
) -> Result<Value, &'static str> {
    let o = args.as_object().ok_or("Expected object arguments")?;
    let text = |name: &str| o.get(name).and_then(Value::as_str);
    let (key, value) = match action {
        Action::ConfigGet => {
            exact(o, &[])?;
            let config = Config::from_file(path).map_err(|_| "Unable to read the settings")?;
            let settings =
                serde_json::to_value(&config).map_err(|_| "Unable to list the settings")?;
            return Ok(json!({ "settings": settings }));
        }
        Action::ConfigSet => {
            exact(o, &["key", "value"])?;
            let key = text("key").ok_or("key must be a string")?;
            (key, o.get("value").ok_or("Missing value")?.clone())
        }
        Action::DnsOverridesSet => {
            exact(o, &["overrides"])?;
            let value = o.get("overrides").ok_or("Missing overrides")?;
            validate_overrides(value)?;
            ("dns_server.overrides", value.clone())
        }
        Action::McpJackSettingsSet => {
            exact(o, &["enabled"])?;
            let enabled = o
                .get("enabled")
                .and_then(Value::as_bool)
                .ok_or("enabled must be boolean")?;
            ("mcp-jack.enabled", Value::Bool(enabled))
        }
        Action::ConfigFileRead => {
            exact(o, &["file"])?;
            let file = config_file(text("file"))?;
            let text = file.read(path).map_err(|_| "Unable to read the file")?;
            return Ok(json!({ "text": text }));
        }
        Action::ConfigFileWrite => {
            exact(o, &["file", "text"])?;
            let file = config_file(text("file"))?;
            let text = text("text").ok_or("text must be a string")?;
            if text.len() > MAX_TEXT_BYTES {
                return Err("The text is too large");
            }
            file.write(path, text, |cfg| check(path, cfg, launch))
                .map_err(|_| REFUSED)?;
            return Ok(json!({"success":true,"restart_required":true}));
        }
        _ => return Err("Unsupported settings action"),
    };
    Config::write_setting(path, key, &value, |cfg| check(path, cfg, launch))
        .map_err(|_| REFUSED)?;
    Ok(json!({"success":true,"restart_required":true,"key":key}))
}

fn config_file(name: Option<&str>) -> Result<ConfigFile, &'static str> {
    match name {
        Some("main") => Ok(ConfigFile::Main),
        Some("bridges") => Ok(ConfigFile::Bridges),
        Some("onion") => Ok(ConfigFile::Onion),
        _ => Err("file must be main, bridges or onion"),
    }
}

/// The validation of a start, with the users that start would load.
fn check(path: &Path, cfg: &Config, launch: &LaunchOverrides) -> anyhow::Result<()> {
    let users = tor_socks5_server::load_users(path, cfg)?;
    launch.validate(cfg, &users, path)
}

fn exact(o: &serde_json::Map<String, Value>, fields: &[&str]) -> Result<(), &'static str> {
    if o.len() == fields.len() && o.keys().all(|k| fields.contains(&k.as_str())) {
        Ok(())
    } else {
        Err("Unexpected or missing arguments")
    }
}

fn validate_overrides(v: &Value) -> Result<(), &'static str> {
    let entries = v.as_array().ok_or("overrides must be an array")?;
    if entries.len() > 64 {
        return Err("Too many DNS overrides");
    }
    for item in entries {
        let d: DnsOverrideConfig =
            serde_json::from_value(item.clone()).map_err(|_| "Invalid DNS override schema")?;
        if d.patterns.is_empty() || d.patterns.len() > 32 {
            return Err("Invalid DNS override patterns");
        }
        for p in &d.patterns {
            if p.is_empty()
                || p.len() > 253
                || p.chars().any(|c| c.is_control() || c.is_whitespace())
                || p.contains('/')
            {
                return Err("Invalid DNS override pattern");
            }
        }
        match d.resolver {
            DnsOverrideKind::System if d.server.is_empty() => (),
            DnsOverrideKind::System => return Err("system resolver server must be empty"),
            DnsOverrideKind::Dns => {
                let addr: SocketAddr = d
                    .server
                    .parse()
                    .map_err(|_| "DNS server must be a literal socket address")?;
                if addr.port() == 0 {
                    return Err("DNS server port must be nonzero");
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::{tempdir, TempDir};

    fn setup(text: &str) -> (TempDir, std::path::PathBuf) {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("config.ktav");
        std::fs::write(&path, text).expect("seed config");
        (dir, path)
    }

    fn invoke(path: &Path, action: Action, args: Value) -> Result<Value, &'static str> {
        run(path, action, args, &LaunchOverrides::default())
    }

    fn set(path: &Path, key: &str, value: Value) -> Result<Value, &'static str> {
        invoke(path, Action::ConfigSet, json!({"key":key,"value":value}))
    }

    fn load(path: &Path) -> Config {
        Config::load_with_override(Some(path))
            .expect("typed re-read")
            .into_config()
    }

    #[test]
    fn override_schema_and_socket_constraints() {
        assert!(validate_overrides(
            &json!([{"patterns":["*.example.org"],"resolver":"system","server":""}])
        )
        .is_ok());
        assert!(validate_overrides(
            &json!([{"patterns":["*"],"resolver":"system","server":"127.0.0.1:53"}])
        )
        .is_err());
        assert!(validate_overrides(
            &json!([{"patterns":["x"],"resolver":"dns","server":"dns.example:53"}])
        )
        .is_err());
        assert!(validate_overrides(
            &json!([{"patterns":["x"],"resolver":"dns","server":"127.0.0.1:0"}])
        )
        .is_err());
        assert!(
            validate_overrides(&json!([{"patterns":[],"resolver":"system","server":""}])).is_err()
        );
    }
    #[test]
    fn an_administrator_changes_any_setting() {
        let (_dir, path) = setup("## mine\nlisten: 127.0.0.1:1080\n");
        for (key, value) in [
            ("listen", json!(["127.0.0.1:1081"])),
            ("security.block_onion", json!(false)),
            ("security.client_access.allowed_clients", json!("127.*")),
            ("post_proxies", json!(["192.0.2.4:1080"])),
            // Back to the default: the DNS listener needs the exit through Tor.
            ("post_proxies", Value::Null),
            ("dns_server.enabled", json!(true)),
            ("dns_server.disable_builtin_providers", json!(false)),
            ("log.default", json!("debug")),
            ("log.output", json!("stdout")),
            ("watchdog.enabled", json!(false)),
            ("warm_pool.enabled", json!(true)),
            ("conn_health.interval_secs", json!(90)),
        ] {
            assert!(set(&path, key, value).is_ok(), "{key}");
        }
        let cfg = load(&path);
        assert_eq!(cfg.listen, ["127.0.0.1:1081"]);
        assert!(!cfg.security.block_onion && !cfg.watchdog.enabled);
        assert!(cfg.dns_server.enabled && cfg.warm_pool.enabled);
        assert!(cfg.post_proxies.is_none());
        assert_eq!(cfg.log.default, "debug");
        assert_eq!(cfg.conn_health.interval_secs, 90);
        let hop = json!(["192.0.2.4:1080"]);
        assert_eq!(set(&path, "post_proxies", hop), Err(REFUSED));
        assert!(std::fs::read_to_string(&path).unwrap().contains("## mine"));
    }

    #[test]
    fn every_setting_is_listed_with_its_value() {
        let (_dir, path) = setup("watchdog.enabled: false\nupstream.password: secret\n");
        let get = || invoke(&path, Action::ConfigGet, json!({})).unwrap();
        let settings = get()["settings"].clone();
        assert_eq!(settings["watchdog"]["enabled"], false);
        assert_eq!(settings["upstream"]["password"], "secret");
        assert_eq!(settings["listen"], json!(["127.0.0.1:1080"]));
        assert_eq!(settings["mcp-jack"]["enabled"], false);
        // A listed name is the name `config_set` takes.
        set(&path, "conn_health.interval_secs", json!(90)).unwrap();
        assert_eq!(get()["settings"]["conn_health"]["interval_secs"], 90);
        assert!(invoke(&path, Action::ConfigGet, json!({"key":"listen"})).is_err());
    }

    #[test]
    fn a_configuration_that_would_not_start_is_not_written() {
        let (_dir, path) = setup("listen: 127.0.0.1:1080\n");
        let before = std::fs::read(&path).unwrap();
        for (key, value) in [
            ("no.such.key", json!(1)),
            ("listen", json!([])),
            ("tor.circuit_hops", json!(9)),
            // Open to the network without the switch that allows it.
            ("mcp-jack.listen", json!("0.0.0.0:8765")),
        ] {
            assert_eq!(set(&path, key, value), Err(REFUSED), "{key}");
            assert_eq!(std::fs::read(&path).unwrap(), before, "{key}");
        }
    }

    #[test]
    fn dedicated_actions_write_their_setting() {
        let (_dir, path) = setup("mcp-jack.enabled: true\n");
        invoke(
            &path,
            Action::DnsOverridesSet,
            json!({"overrides":[{"patterns":["*.example.org"],"resolver":"system","server":""}]}),
        )
        .expect("overrides write");
        invoke(&path, Action::McpJackSettingsSet, json!({"enabled":false})).expect("off");
        let cfg = load(&path);
        assert_eq!(cfg.dns_server.overrides[0].patterns, ["*.example.org"]);
        assert!(!cfg.mcp_jack.enabled);
    }

    #[test]
    fn files_are_read_and_replaced_whole() {
        let (_dir, path) = setup("listen: 127.0.0.1:1080\n");
        let write = |file: &str, text: &str| {
            invoke(
                &path,
                Action::ConfigFileWrite,
                json!({"file":file,"text":text}),
            )
        };
        let bridges = "## mine\nsources: [\n    {\n        label: own\n        url: https://example.org/list\n    }\n]\n";
        write("bridges", bridges).expect("a source of the administrator");
        let read = invoke(&path, Action::ConfigFileRead, json!({"file":"bridges"})).unwrap();
        assert_eq!(read["text"], bridges);
        assert_eq!(load(&path).bridges.sources[0].label, "own");

        assert_eq!(write("main", "listen: []\n"), Err(REFUSED));
        assert_eq!(write("bridges", "no_such_key: 1\n"), Err(REFUSED));
        assert!(write("users", "").is_err());
        assert!(write("../main", "").is_err());
        assert_eq!(load(&path).listen, ["127.0.0.1:1080"]);
    }

    #[test]
    fn mcp_jack_refuses_every_bad_config_without_modifying_the_file() {
        let (_dir, path) = setup("listen: 127.0.0.1:1080\n");
        let before = std::fs::read(&path).unwrap();
        for (key, value) in [
            ("security.max_connections", json!(8)),
            ("security.max_connections", json!(5000)),
            ("listen", json!(["0.0.0.0:1080"])),
            ("auth.users_file", json!("missing.ktav")),
            ("listen", json!([])),
        ] {
            assert_eq!(set(&path, key, value), Err(REFUSED), "{key}");
            assert_eq!(std::fs::read(&path).unwrap(), before, "{key}");
        }
        for text in [
            "listen: []\n",
            "security.max_connections: 8\n",
            "security.max_connections: 5000\n",
            "listen: 0.0.0.0:1080\n",
            "auth.users_file: missing.ktav\n",
        ] {
            assert_eq!(
                invoke(
                    &path,
                    Action::ConfigFileWrite,
                    json!({"file":"main","text":text})
                ),
                Err(REFUSED),
                "{text:?}"
            );
            assert_eq!(std::fs::read(&path).unwrap(), before, "{text:?}");
        }
        let broken = LaunchOverrides::new(Some("not-a-host-port".into()), None, None, false);
        assert_eq!(
            run(
                &path,
                Action::ConfigSet,
                json!({"key":"log.default","value":"debug"}),
                &broken,
            ),
            Err(REFUSED)
        );
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(super::super::launch::check_saved(
            &path,
            &crate::config::LogConfig::default(),
            json!({}),
            &broken,
        )
        .is_err());
        assert_eq!(std::fs::read(&path).unwrap(), before);

        set(&path, "log.default", json!("debug")).expect("default config passes");
        super::super::launch::check_saved(
            &path,
            &crate::config::LogConfig::default(),
            json!({}),
            &LaunchOverrides::default(),
        )
        .expect("good config passes check_saved");
    }

    #[test]
    fn config_apply_refuses_every_bad_config_without_modifying_the_file() {
        const NOT_VALID: &str = "The saved configuration is not valid; nothing was applied";
        const UNREADABLE: &str = "The saved configuration cannot be read; nothing was applied";
        let dir = tempfile::tempdir().expect("tempdir");
        for (i, (text, expected)) in [
            ("security.max_connections: 8\n", UNREADABLE),
            ("security.max_connections: 5000\n", UNREADABLE),
            ("listen: 0.0.0.0:1080\n", NOT_VALID),
            ("auth.users_file: missing.ktav\n", NOT_VALID),
            ("listen: []\n", NOT_VALID),
        ]
        .into_iter()
        .enumerate()
        {
            let path = dir.path().join(format!("bad-{i}.ktav"));
            std::fs::write(&path, text).expect("seed bad config");
            let before = std::fs::read(&path).unwrap();
            assert_eq!(
                super::super::launch::check_saved(
                    &path,
                    &crate::config::LogConfig::default(),
                    json!({}),
                    &LaunchOverrides::default(),
                ),
                Err(expected),
                "{text:?}"
            );
            assert_eq!(std::fs::read(&path).unwrap(), before, "{text:?}");
        }

        let good = dir.path().join("good.ktav");
        std::fs::write(&good, "listen: 127.0.0.1:1080\n").expect("seed good config");
        let before = std::fs::read(&good).unwrap();
        let broken = LaunchOverrides::new(Some("not-a-host-port".into()), None, None, false);
        assert_eq!(
            super::super::launch::check_saved(
                &good,
                &crate::config::LogConfig::default(),
                json!({}),
                &broken,
            ),
            Err(NOT_VALID)
        );
        assert_eq!(std::fs::read(&good).unwrap(), before);
    }
}
