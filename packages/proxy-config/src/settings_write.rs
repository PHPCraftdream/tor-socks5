use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use ktav::edit::{edit_value_segments, insert_value_segments};
use serde::Serialize;

use crate::bridges_file::write_atomic;

/// Update one allowlisted Ktav leaf while preserving all unrelated source values.
pub fn write_setting<T: Serialize>(path: &Path, key: &str, value: &T) -> Result<()> {
    use persist_lock::PathLock;
    let _lock = PathLock::acquire_bounded(path, persist_lock::CLI_LOCK_WAIT)
        .context("config write lock")?;
    let old = fs::read_to_string(path).context("read config")?;
    crate::legacy::check(&old, path)?;
    let _: crate::Config = ktav::from_str(&old).context("parse config")?;
    let replacement = ktav::ser::to_value(value).context("convert Ktav replacement")?;
    let segments: Vec<String> = key.split('.').map(str::to_owned).collect();
    anyhow::ensure!(
        matches!(
            key,
            "security.block_onion"
                | "conn_health.enabled"
                | "conn_health.interval_secs"
                | "dns.doh_enabled"
                | "dns.system_fallback"
                | "tor.circuit_hops"
                | "warm_pool.enabled"
                | "warm_pool.pool_size"
                | "warm_pool.refresh_interval_secs"
                | "log.default"
                | "log.ansi"
                | "dns_server.overrides"
                | "dns_server.enabled"
                | "dns_server.disable_builtin_providers"
                | "log.output"
                | "tor.guard_spread"
                | "watchdog.check_interval_secs"
                | "watchdog.stale_after_secs"
                | "watchdog.rebuild_cooldown_secs"
                | "watchdog.failover_min_circuit_fails"
                | "watchdog.failover_min_margin"
                | "watchdog.failover_signal_cooldown_secs"
                | "mcp.enabled"
        ),
        "unsupported setting"
    );
    let [section, leaf] = segments.as_slice() else {
        anyhow::bail!("unsupported setting path depth: {key}")
    };
    let mut expected = ktav::parse(&old).context("parse original AST")?;
    let ktav::Value::Object(root) = &mut expected else {
        anyhow::bail!("config root is not a Ktav object")
    };
    let body = if let Some(ktav::Value::Object(map)) = root.get_mut(section.as_str()) {
        let present = map
            .insert(leaf.as_str().into(), replacement.clone())
            .is_some();
        if present {
            edit_value_segments(&old, &segments, &replacement).context("targeted Ktav edit")?
        } else {
            // A section written as dotted keys takes no in-place insert; an
            // appended dotted line is equivalent and is verified below.
            match insert_value_segments(&old, &segments, &replacement) {
                Ok(body) => body,
                Err(_) => append_dotted(&old, section, leaf, &replacement)?,
            }
        }
    } else {
        let mut map = ktav::ObjectMap::default();
        map.insert(leaf.as_str().into(), replacement);
        let object = ktav::Value::Object(map);
        root.insert(section.as_str().into(), object.clone());
        insert_value_segments(&old, &[section.as_str()], &object).context("targeted Ktav insert")?
    };
    let _: crate::Config = ktav::from_str(&body).context("verify edited config")?;
    let after = ktav::parse(&body).context("parse updated AST")?;
    anyhow::ensure!(
        expected == after,
        "targeted edit changed unrelated Ktav values"
    );
    write_atomic(path, &body)
}

fn append_dotted(old: &str, section: &str, leaf: &str, value: &ktav::Value) -> Result<String> {
    let mut one = ktav::ObjectMap::default();
    one.insert(leaf.into(), value.clone());
    let line = ktav::to_string(&ktav::Value::Object(one)).context("render Ktav leaf")?;
    let newline = if old.contains("\r\n") { "\r\n" } else { "\n" };
    let mut body = old.to_owned();
    if !body.is_empty() && !body.ends_with('\n') {
        body.push_str(newline);
    }
    body.push_str(section);
    body.push('.');
    body.push_str(line.trim_end());
    body.push_str(newline);
    Ok(body)
}

impl crate::Config {
    /// Update a single allowlisted setting.
    pub fn write_setting<T: Serialize>(path: &Path, key: &str, value: &T) -> Result<()> {
        write_setting(path, key, value)
    }
}
