//! MCP bridge-list backend. Never returns the configured bridge strings: bridge
//! parameters can contain transport credentials and certificates.
use std::path::Path;

use serde_json::{json, Map, Value};
use tor_socks5::config::Config;
use tor_socks5::persist::{PathLock, CLI_LOCK_WAIT};
use tor_socks5::runtime::BridgeLine;

const MAX_LINE_BYTES: usize = 4096;

pub(super) fn run(path: &Path, action: super::Action, args: Value) -> Result<Value, &'static str> {
    let object = args.as_object().ok_or("Invalid arguments")?;
    match action {
        super::Action::BridgeList => {
            exact_fields(object, &[])?;
            let cfg = load(path)?;
            let parsed = cfg
                .bridges
                .parsed()
                .map_err(|_| "Bridge configuration unavailable")?;
            Ok(json!({
                "configured_count": parsed.bridges.len(),
                "restart_required": false,
                "effect": "Configured usable-line count only; runtime eligibility may differ because of health-store filtering or seed fallback."
            }))
        }
        super::Action::BridgeAdd => {
            exact_fields(object, &["line"])?;
            let line = line(object)?;
            let parsed: BridgeLine = line.parse().map_err(|_| "Invalid bridge line")?;
            let _lock = lock(path)?;
            let mut cfg = load(path)?;
            let mut candidate = cfg.bridges.clone();
            candidate.lines.push(parsed.to_string());
            let validated = candidate.parsed().map_err(|_| "Invalid bridge line")?;
            if !validated.bridges.iter().any(|bridge| bridge == &parsed) {
                return Err("Invalid bridge line");
            }
            if cfg.bridges.lines.iter().any(|existing| {
                existing
                    .parse::<BridgeLine>()
                    .is_ok_and(|bridge| bridge == parsed)
            }) {
                return Err("Bridge already configured");
            }
            cfg.bridges.lines = candidate.lines;
            cfg.write_bridges(path)
                .map_err(|_| "Bridge configuration unavailable")?;
            Ok(changed("added"))
        }
        super::Action::BridgeRemove => {
            exact_fields(object, &["line"])?;
            let line = line(object)?;
            let parsed: BridgeLine = line.parse().map_err(|_| "Invalid bridge line")?;
            let _lock = lock(path)?;
            let mut cfg = load(path)?;
            let before = cfg.bridges.lines.len();
            cfg.bridges.lines.retain(|existing| {
                existing
                    .parse::<BridgeLine>()
                    .map_or(true, |bridge| bridge != parsed)
            });
            if cfg.bridges.lines.len() == before {
                return Err("Bridge not configured");
            }
            cfg.bridges
                .parsed()
                .map_err(|_| "Bridge configuration unavailable")?;
            cfg.write_bridges(path)
                .map_err(|_| "Bridge configuration unavailable")?;
            Ok(changed("removed"))
        }
        _ => Err("Unsupported action"),
    }
}

fn lock(path: &Path) -> Result<PathLock, &'static str> {
    PathLock::acquire_bounded(path, CLI_LOCK_WAIT).map_err(|_| "Bridge configuration busy")
}

fn load(path: &Path) -> Result<Config, &'static str> {
    Config::load_with_override(Some(path))
        .map(|loaded| loaded.into_config())
        .map_err(|_| "Bridge configuration unavailable")
}

fn line<'a>(object: &'a Map<String, Value>) -> Result<&'a str, &'static str> {
    object
        .get("line")
        .and_then(Value::as_str)
        .filter(|line| {
            !line.is_empty()
                && line.len() <= MAX_LINE_BYTES
                && !line.contains('\n')
                && !line.contains('\r')
        })
        .ok_or("Invalid arguments")
}

fn exact_fields(object: &Map<String, Value>, expected: &[&str]) -> Result<(), &'static str> {
    if object.len() != expected.len() || object.keys().any(|key| !expected.contains(&key.as_str()))
    {
        return Err("Invalid arguments");
    }
    Ok(())
}

fn changed(operation: &'static str) -> Value {
    json!({
        "ok": true,
        "operation": operation,
        "restart_required": true,
        "effect": "The sibling bridge file was persisted. The running client is not synchronously refreshed; a natural refresh may pick up the change, while health filtering and seed fallback still determine eligibility."
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    const LINE: &str =
        "obfs4 1.2.3.4:443 ABCDEF0123456789ABCDEF0123456789ABCDEF01 cert=AAA iat-mode=0";

    fn setup() -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempdir().unwrap();
        let path = dir.path().join("proxy.ktav");
        Config::default().write(&path).unwrap();
        (dir, path)
    }

    #[test]
    fn list_reports_count_without_bridge_material() {
        let (_dir, path) = setup();
        let result = run(&path, super::super::Action::BridgeList, json!({})).unwrap();
        assert_eq!(result["configured_count"], 0);
        assert!(!result.to_string().contains("private-material"));
    }

    #[test]
    fn add_persists_bridge_and_hides_parameters() {
        let (_dir, path) = setup();
        let result = run(
            &path,
            super::super::Action::BridgeAdd,
            json!({"line": LINE}),
        )
        .unwrap();
        assert_eq!(result["restart_required"], true);
        let listed = run(&path, super::super::Action::BridgeList, json!({})).unwrap();
        assert_eq!(listed["configured_count"], 1);
        assert!(!listed.to_string().contains("AAA"));
    }

    #[test]
    fn malformed_bridges_file_is_not_rewritten() {
        let (_dir, path) = setup();
        let bridges = Config::bridges_path(&path);
        std::fs::write(&bridges, "not valid ktav [[[\\n").unwrap();
        let before = std::fs::read(&bridges).unwrap();
        assert!(run(
            &path,
            super::super::Action::BridgeAdd,
            json!({"line": LINE})
        )
        .is_err());
        assert_eq!(std::fs::read(bridges).unwrap(), before);
    }

    #[test]
    fn invalid_add_leaves_bridge_file_bytes_unchanged() {
        let (_dir, path) = setup();
        let bridges = Config::bridges_path(&path);
        let before = std::fs::read(&bridges).unwrap();
        assert!(run(
            &path,
            super::super::Action::BridgeAdd,
            json!({"line":"not a bridge"})
        )
        .is_err());
        assert_eq!(std::fs::read(bridges).unwrap(), before);
    }

    #[test]
    fn remove_persists_and_invalid_remove_is_byte_unchanged() {
        let (_dir, path) = setup();
        run(
            &path,
            super::super::Action::BridgeAdd,
            json!({"line": LINE}),
        )
        .unwrap();
        run(
            &path,
            super::super::Action::BridgeRemove,
            json!({"line": LINE}),
        )
        .unwrap();
        assert_eq!(
            run(&path, super::super::Action::BridgeList, json!({})).unwrap()["configured_count"],
            0
        );
        let bridges = Config::bridges_path(&path);
        let before = std::fs::read(&bridges).unwrap();
        assert!(run(
            &path,
            super::super::Action::BridgeRemove,
            json!({"line":"invalid"})
        )
        .is_err());
        assert_eq!(std::fs::read(bridges).unwrap(), before);
    }
}
