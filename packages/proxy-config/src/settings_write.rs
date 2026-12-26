use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use ktav::edit::edit_value_segments;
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
                | "log.default"
                | "dns_server.overrides"
                | "mcp.enabled"
        ),
        "unsupported setting"
    );
    let body = edit_value_segments(&old, &segments, &replacement).context("targeted Ktav edit")?;
    let _: crate::Config = ktav::from_str(&body).context("verify edited config")?;
    let before = ktav::parse(&old).context("parse original AST")?;
    let after = ktav::parse(&body).context("parse updated AST")?;
    anyhow::ensure!(
        without_path(before, &segments) == without_path(after, &segments),
        "targeted edit changed unrelated Ktav values"
    );
    write_atomic(path, &body)
}

impl crate::Config {
    /// Update a single allowlisted setting.
    pub fn write_setting<T: Serialize>(path: &Path, key: &str, value: &T) -> Result<()> {
        write_setting(path, key, value)
    }
}

fn without_path(mut root: ktav::Value, path: &[String]) -> ktav::Value {
    fn remove(value: &mut ktav::Value, path: &[String]) {
        if path.is_empty() {
            return;
        }
        if let ktav::Value::Object(map) = value {
            if path.len() == 1 {
                map.shift_remove(path[0].as_str());
            } else if let Some(child) = map.get_mut(path[0].as_str()) {
                remove(child, &path[1..]);
            }
        }
    }
    remove(&mut root, path);
    root
}
