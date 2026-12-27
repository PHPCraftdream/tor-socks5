//! mcp-jack settings backend. Only narrow startup settings are writable.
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
        Action::McpJackSettingsSet => {
            exact(o, &["enabled"])?;
            let enabled = o
                .get("enabled")
                .and_then(Value::as_bool)
                .ok_or("enabled must be boolean")?;
            if enabled {
                return Err("mcp-jack enable requires local config edit and restart");
            }
            ("mcp-jack.enabled", Value::Bool(false))
        }
        _ => return Err("Unsupported settings action"),
    };
    Config::write_setting(path, key, &value).map_err(|_| "Unable to persist configuration")?;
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
        // Disabling the local DNS server is always safe; enabling it is a
        // larger surface change (opens a listener) that requires a manual
        // review of `listen`, providers and overrides, so it stays false-only.
        "dns_server.enabled" if v == &Value::Bool(false) => Ok(()),
        "dns_server.enabled" => Err("dns_server.enabled may only be set to false"),
        // Enabling would remotely empty the live resolver pool once the
        // built-in providers are dropped, so it stays false-only.
        "dns_server.disable_builtin_providers" if v == &Value::Bool(false) => Ok(()),
        "dns_server.disable_builtin_providers" => {
            Err("dns_server.disable_builtin_providers may only be set to false")
        }
        // `log.output: file` would redirect (and silently truncate/rotate)
        // logs into an operator-controlled path; only stream sinks are safe.
        "log.output" if v.as_str().is_some_and(|s| matches!(s, "stderr" | "stdout")) => Ok(()),
        "log.output" => Err("log.output may only be stderr or stdout"),
        // Validated against the tor.rs `guard_spread` deserializer: integer
        // 1, 2, or 3; other types are rejected by the serde layer anyway.
        "tor.guard_spread" if v.as_u64().is_some_and(|n| (1..=3).contains(&n)) => Ok(()),
        "tor.guard_spread" => Err("tor.guard_spread must be 1, 2, or 3"),
        "watchdog.check_interval_secs" if v.as_u64().is_some_and(|n| (5..=3600).contains(&n)) => {
            Ok(())
        }
        "watchdog.stale_after_secs" if v.as_u64().is_some_and(|n| (10..=86400).contains(&n)) => {
            Ok(())
        }
        "watchdog.rebuild_cooldown_secs"
            if v.as_u64().is_some_and(|n| (10..=86400).contains(&n)) =>
        {
            Ok(())
        }
        "watchdog.enabled" if v == &Value::Bool(true) => Ok(()),
        "watchdog.enabled" => Err("watchdog.enabled may only be true"),
        // Soft-failover knobs tune when the watchdog signals a guard failure,
        // which influences arti's later guard selection among the configured
        // bridges; they add no endpoints.
        "watchdog.failover_min_circuit_fails"
            if v.as_u64().is_some_and(|n| (1..=20).contains(&n)) =>
        {
            Ok(())
        }
        "watchdog.failover_min_circuit_fails" => {
            Err("watchdog.failover_min_circuit_fails must be 1-20")
        }
        "watchdog.failover_min_margin" if v.as_u64().is_some_and(|n| (1..=10).contains(&n)) => {
            Ok(())
        }
        "watchdog.failover_min_margin" => Err("watchdog.failover_min_margin must be 1-10"),
        "watchdog.failover_signal_cooldown_secs"
            if v.as_u64().is_some_and(|n| (10..=86400).contains(&n)) =>
        {
            Ok(())
        }
        "watchdog.failover_signal_cooldown_secs" => {
            Err("watchdog.failover_signal_cooldown_secs must be 10-86400")
        }
        // Warm-pool tuning only scales background channel warming; the
        // feature itself stays disabled remotely (`warm_pool.enabled` is
        // false-only above), so these knobs are inert until an operator
        // enables it locally. Both are bounded to keep resource use sane.
        "warm_pool.pool_size" if v.as_u64().is_some_and(|n| (1..=16).contains(&n)) => Ok(()),
        "warm_pool.pool_size" => Err("warm_pool.pool_size must be 1-16"),
        "warm_pool.refresh_interval_secs"
            if v.as_u64().is_some_and(|n| (10..=3600).contains(&n)) =>
        {
            Ok(())
        }
        "warm_pool.refresh_interval_secs" => Err("warm_pool.refresh_interval_secs must be 10-3600"),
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
    use crate::config::LogOutput;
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
        assert!(validate_setting("mcp-jack.listen", &json!("0.0.0.0:1")).is_err());
        assert!(validate_setting("tor.circuit_hops", &json!(2)).is_ok());
        assert!(validate_setting("tor.circuit_hops", &json!(3)).is_ok());
        assert!(validate_setting("tor.circuit_hops", &json!(4)).is_err());
        assert!(validate_setting("tor.circuit_hops", &json!(1)).is_err());
        assert!(validate_setting("log.ansi", &json!(false)).is_ok());
        assert!(validate_setting("log.ansi", &json!(true)).is_ok());
        assert!(validate_setting("log.ansi", &json!("yes")).is_err());
        assert!(validate_setting("dns_server.enabled", &json!(false)).is_ok());
        assert!(validate_setting("dns_server.enabled", &json!(true)).is_err());
        assert!(validate_setting("dns_server.disable_builtin_providers", &json!(false)).is_ok());
        assert!(validate_setting("dns_server.disable_builtin_providers", &json!(true)).is_err());
        assert!(validate_setting("dns_server.disable_builtin_providers", &json!("yes")).is_err());
        assert!(validate_setting("log.output", &json!("stderr")).is_ok());
        assert!(validate_setting("log.output", &json!("stdout")).is_ok());
        assert!(validate_setting("log.output", &json!("file")).is_err());
        assert!(validate_setting("log.output", &json!("/tmp/x.log")).is_err());
        assert!(validate_setting("log.output", &json!(true)).is_err());
        assert!(validate_setting("tor.guard_spread", &json!(1)).is_ok());
        assert!(validate_setting("tor.guard_spread", &json!(2)).is_ok());
        assert!(validate_setting("tor.guard_spread", &json!(3)).is_ok());
        assert!(validate_setting("tor.guard_spread", &json!(0)).is_err());
        assert!(validate_setting("tor.guard_spread", &json!(4)).is_err());
        assert!(validate_setting("tor.guard_spread", &json!("2")).is_err());
        assert!(validate_setting("watchdog.check_interval_secs", &json!(5)).is_ok());
        assert!(validate_setting("watchdog.check_interval_secs", &json!(3600)).is_ok());
        assert!(validate_setting("watchdog.check_interval_secs", &json!(4)).is_err());
        assert!(validate_setting("watchdog.check_interval_secs", &json!(3601)).is_err());
        assert!(validate_setting("watchdog.stale_after_secs", &json!(10)).is_ok());
        assert!(validate_setting("watchdog.stale_after_secs", &json!(86400)).is_ok());
        assert!(validate_setting("watchdog.stale_after_secs", &json!(9)).is_err());
        assert!(validate_setting("watchdog.stale_after_secs", &json!(86401)).is_err());
        assert!(validate_setting("watchdog.rebuild_cooldown_secs", &json!(10)).is_ok());
        assert!(validate_setting("watchdog.rebuild_cooldown_secs", &json!(86400)).is_ok());
        assert!(validate_setting("watchdog.rebuild_cooldown_secs", &json!(9)).is_err());
        assert!(validate_setting("watchdog.enabled", &json!(true)).is_ok());
        assert!(validate_setting("watchdog.enabled", &json!(false)).is_err());
        assert!(validate_setting("watchdog.enabled", &json!("yes")).is_err());
        assert!(validate_setting("watchdog.failover_min_circuit_fails", &json!(1)).is_ok());
        assert!(validate_setting("watchdog.failover_min_circuit_fails", &json!(20)).is_ok());
        assert!(validate_setting("watchdog.failover_min_circuit_fails", &json!(0)).is_err());
        assert!(validate_setting("watchdog.failover_min_circuit_fails", &json!(21)).is_err());
        assert!(validate_setting("watchdog.failover_min_circuit_fails", &json!("3")).is_err());
        assert!(validate_setting("watchdog.failover_min_margin", &json!(1)).is_ok());
        assert!(validate_setting("watchdog.failover_min_margin", &json!(10)).is_ok());
        assert!(validate_setting("watchdog.failover_min_margin", &json!(0)).is_err());
        assert!(validate_setting("watchdog.failover_min_margin", &json!(11)).is_err());
        assert!(validate_setting("watchdog.failover_signal_cooldown_secs", &json!(10)).is_ok());
        assert!(validate_setting("watchdog.failover_signal_cooldown_secs", &json!(86400)).is_ok());
        assert!(validate_setting("watchdog.failover_signal_cooldown_secs", &json!(9)).is_err());
        assert!(validate_setting("watchdog.failover_signal_cooldown_secs", &json!(86401)).is_err());
        assert!(validate_setting("warm_pool.pool_size", &json!(1)).is_ok());
        assert!(validate_setting("warm_pool.pool_size", &json!(16)).is_ok());
        assert!(validate_setting("warm_pool.pool_size", &json!(0)).is_err());
        assert!(validate_setting("warm_pool.pool_size", &json!(17)).is_err());
        assert!(validate_setting("warm_pool.refresh_interval_secs", &json!(10)).is_ok());
        assert!(validate_setting("warm_pool.refresh_interval_secs", &json!(3600)).is_ok());
        assert!(validate_setting("warm_pool.refresh_interval_secs", &json!(9)).is_err());
        assert!(validate_setting("warm_pool.refresh_interval_secs", &json!(3601)).is_err());
        assert!(validate_setting("warm_pool.enabled", &json!(true)).is_err());
    }
    #[test]
    fn file_backed_actions_apply_and_invalid_attempt_leaves_file_unchanged() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("config.ktav");
        std::fs::write(
            &path,
            "listen: 127.0.0.1:1080\nconn_health.interval_secs: 60\ndns_server.overrides: []\nmcp-jack.enabled: true\n",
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
        run(&path, Action::McpJackSettingsSet, json!({"enabled":false})).expect("mcp_jack write");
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
        assert!(!cfg.mcp_jack.enabled);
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
    #[test]
    fn disable_builtin_providers_is_false_only() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("config.ktav");
        let seed = "dns_server.disable_builtin_providers: false\n";
        std::fs::write(&path, seed).expect("seed config");
        // The enabling write must be rejected and leave the file unchanged.
        let before = std::fs::read(&path).expect("read before");
        assert!(run(
            &path,
            Action::ConfigSet,
            json!({"key":"dns_server.disable_builtin_providers","value":true})
        )
        .is_err());
        assert_eq!(std::fs::read(&path).expect("read after"), before);
        // The false write goes through end to end.
        std::fs::write(&path, seed).expect("reseed");
        run(
            &path,
            Action::ConfigSet,
            json!({"key":"log.output","value":"stdout"}),
        )
        .expect("log output write");
        run(
            &path,
            Action::ConfigSet,
            json!({"key":"dns_server.enabled","value":false}),
        )
        .expect("dns enabled=false write");
        let cfg = Config::load_with_override(Some(&path))
            .expect("typed re-read")
            .into_config();
        assert_eq!(cfg.log.output, LogOutput::Stdout);
        assert!(!cfg.dns_server.enabled);
        assert!(run(
            &path,
            Action::ConfigSet,
            json!({"key":"log.output","value":"file"})
        )
        .is_err());
        // The second rejected write must also leave the file unchanged.
        let before = std::fs::read(&path).expect("read before");
        assert!(run(
            &path,
            Action::ConfigSet,
            json!({"key":"dns_server.enabled","value":true})
        )
        .is_err());
        assert_eq!(std::fs::read(&path).expect("read after"), before);
        // The permitted value must actually go through end-to-end and land
        // as the exact `true -> false` transition in the typed config.
        std::fs::write(&path, "dns_server.disable_builtin_providers: true\n")
            .expect("seed enabled=true");
        run(
            &path,
            Action::ConfigSet,
            json!({"key":"dns_server.disable_builtin_providers","value":false}),
        )
        .expect("permitted false write");
        let cfg = Config::load_with_override(Some(&path))
            .expect("typed re-read")
            .into_config();
        assert!(!cfg.dns_server.disable_builtin_providers);
        // Bounded watchdog-failover and warm-pool tuning writes also go
        // through end-to-end (the warmer itself stays off remotely).
        run(
            &path,
            Action::ConfigSet,
            json!({"key":"watchdog.failover_min_circuit_fails","value":5}),
        )
        .expect("failover threshold write");
        run(
            &path,
            Action::ConfigSet,
            json!({"key":"watchdog.failover_min_margin","value":3}),
        )
        .expect("failover margin write");
        run(
            &path,
            Action::ConfigSet,
            json!({"key":"watchdog.failover_signal_cooldown_secs","value":900}),
        )
        .expect("failover cooldown write");
        run(
            &path,
            Action::ConfigSet,
            json!({"key":"warm_pool.pool_size","value":4}),
        )
        .expect("warm pool size write");
        run(
            &path,
            Action::ConfigSet,
            json!({"key":"warm_pool.refresh_interval_secs","value":120}),
        )
        .expect("warm pool refresh write");
        let cfg = Config::load_with_override(Some(&path))
            .expect("typed re-read")
            .into_config();
        assert_eq!(cfg.watchdog.failover_min_circuit_fails, 5);
        assert_eq!(cfg.watchdog.failover_min_margin, 3);
        assert_eq!(cfg.watchdog.failover_signal_cooldown_secs, 900);
        assert_eq!(cfg.warm_pool.pool_size, 4);
        assert_eq!(cfg.warm_pool.refresh_interval_secs, 120);
        assert!(!cfg.warm_pool.enabled);
        run(
            &path,
            Action::ConfigSet,
            json!({"key":"tor.guard_spread","value":2}),
        )
        .expect("guard spread write");
    }
    #[test]
    fn watchdog_enabled_is_true_only_and_persists() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("config.ktav");
        std::fs::write(&path, "watchdog.enabled: false\n").expect("seed config");
        run(
            &path,
            Action::ConfigSet,
            json!({"key":"watchdog.enabled","value":true}),
        )
        .expect("watchdog enabled write");
        let cfg = Config::load_with_override(Some(&path))
            .expect("typed re-read")
            .into_config();
        assert!(cfg.watchdog.enabled);
        for bad in [json!(false), json!("true")] {
            let before = std::fs::read(&path).expect("read before");
            assert!(run(
                &path,
                Action::ConfigSet,
                json!({"key":"watchdog.enabled","value":bad})
            )
            .is_err());
            assert_eq!(std::fs::read(&path).expect("read after"), before);
        }
    }
}
