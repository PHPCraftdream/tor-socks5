//! MCP settings backend. Only narrow startup settings are writable.
use super::Action;
use crate::config::{Config, DnsOverrideConfig, DnsOverrideKind};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::path::Path;

pub(super) fn run(path: &Path, action: Action, args: Value) -> Result<Value, &'static str> {
    let o = args.as_object().ok_or("Expected object arguments")?;
    let (key, value) = match action {
        Action::ConfigSet => {
            exact(o, &["key", "value"])?;
            let key = o
                .get("key")
                .and_then(Value::as_str)
                .ok_or("key must be a string")?;
            let value = o.get("value").ok_or("Missing value")?;
            validate_setting(key, value)?;
            (key, value.clone())
        }
        Action::DnsOverridesSet => {
            exact(o, &["overrides"])?;
            let value = o.get("overrides").ok_or("Missing overrides")?;
            validate_overrides(value)?;
            ("dns_server.overrides", value.clone())
        }
        Action::McpSettingsSet => {
            exact(o, &["enabled"])?;
            let enabled = o
                .get("enabled")
                .and_then(Value::as_bool)
                .ok_or("enabled must be boolean")?;
            if enabled {
                return Err("MCP enable requires local config edit and restart");
            }
            ("mcp.enabled", Value::Bool(false))
        }
        _ => return Err("Unsupported settings action"),
    };
    Config::write_setting(path, key, &value).map_err(|_| "Config update failed")?;
    Ok(json!({"success":true,"restart_required":true,"key":key}))
}

fn exact(o: &serde_json::Map<String, Value>, fields: &[&str]) -> Result<(), &'static str> {
    if o.len() == fields.len() && o.keys().all(|k| fields.contains(&k.as_str())) {
        Ok(())
    } else {
        Err("Unexpected or missing arguments")
    }
}
fn validate_setting(key: &str, v: &Value) -> Result<(), &'static str> {
    match key {
        "security.block_onion" if v == &Value::Bool(true) => Ok(()),
        "security.block_onion" => Err("block_onion may only be true"),
        "conn_health.enabled" if v.is_boolean() => Ok(()),
        "conn_health.interval_secs" if v.as_u64().is_some_and(|n| (5..=86400).contains(&n)) => {
            Ok(())
        }
        "dns.doh_enabled" | "dns.system_fallback" if v.is_boolean() => Ok(()),
        "tor.circuit_hops" if v.as_u64().is_some_and(|n| (2..=3).contains(&n)) => Ok(()),
        "warm_pool.enabled" if v == &Value::Bool(false) => Ok(()),
        "log.default"
            if v.as_str()
                .is_some_and(|s| matches!(s, "info" | "warn" | "error")) =>
        {
            Ok(())
        }
        "log.ansi" if v.is_boolean() => Ok(()),
        _ => Err("Setting or value is not allowlisted"),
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
    use serde_json::json;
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
    fn setting_allowlist_and_bounds() {
        assert!(validate_setting("conn_health.interval_secs", &json!(5)).is_ok());
        assert!(validate_setting("conn_health.interval_secs", &json!(4)).is_err());
        assert!(validate_setting("log.default", &json!("info")).is_ok());
        assert!(validate_setting("log.default", &json!("debug")).is_err());
        assert!(validate_setting("log.default", &json!("off")).is_err());
        assert!(validate_setting("mcp.listen", &json!("0.0.0.0:1")).is_err());
        assert!(validate_setting("tor.circuit_hops", &json!(2)).is_ok());
        assert!(validate_setting("tor.circuit_hops", &json!(3)).is_ok());
        assert!(validate_setting("tor.circuit_hops", &json!(4)).is_err());
        assert!(validate_setting("tor.circuit_hops", &json!(1)).is_err());
        assert!(validate_setting("log.ansi", &json!(false)).is_ok());
        assert!(validate_setting("log.ansi", &json!(true)).is_ok());
        assert!(validate_setting("log.ansi", &json!("yes")).is_err());
    }
    #[test]
    fn file_backed_actions_apply_and_invalid_attempt_leaves_file_unchanged() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("config.ktav");
        std::fs::write(
            &path,
            "listen: 127.0.0.1:1080\nconn_health.interval_secs: 60\ndns_server.overrides: []\nmcp.enabled: true\n",
        )
        .expect("seed config");
        run(
            &path,
            Action::ConfigSet,
            json!({"key":"conn_health.interval_secs","value":90}),
        )
        .expect("interval write");
        run(
            &path,
            Action::DnsOverridesSet,
            json!({"overrides":[{"patterns":["*.example.org"],"resolver":"system","server":""}]}),
        )
        .expect("overrides write");
        run(&path, Action::McpSettingsSet, json!({"enabled":false})).expect("mcp write");
        let cfg = Config::load_with_override(Some(&path))
            .expect("typed re-read")
            .into_config();
        assert_eq!(cfg.conn_health.interval_secs, 90);
        assert_eq!(cfg.dns_server.overrides.len(), 1);
        assert_eq!(
            cfg.dns_server.overrides[0].patterns,
            vec!["*.example.org".to_string()]
        );
        assert_eq!(
            cfg.dns_server.overrides[0].resolver,
            DnsOverrideKind::System
        );
        assert!(!cfg.mcp.enabled);
        // A rejected write must leave the file byte-for-byte unchanged.
        let before = std::fs::read(&path).expect("read before");
        assert!(run(
            &path,
            Action::ConfigSet,
            json!({"key":"log.default","value":"trace"})
        )
        .is_err());
        assert_eq!(std::fs::read(&path).expect("read after"), before);
    }
}
