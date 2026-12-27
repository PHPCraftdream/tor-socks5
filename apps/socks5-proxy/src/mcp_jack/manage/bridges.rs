//! mcp-jack bridge-list backend. Never returns the configured bridge strings: bridge
//! parameters can contain transport credentials and certificates.
use std::hash::BuildHasher;
use std::path::Path;

use serde_json::{json, Map, Value};
use tor_socks5::config::Config;
use tor_socks5::persist::{PathLock, CLI_LOCK_WAIT};
use tor_socks5::probe::bridge_identity;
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
            let ids: Vec<Value> = parsed
                .bridges
                .iter()
                .map(|bridge| json!(line_id(&bridge.to_string())))
                .collect();
            Ok(json!({
                "configured_count": parsed.bridges.len(),
                "ids": ids,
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
            let by_id = object.contains_key("id");
            if by_id {
                exact_fields(object, &["id"])?;
            } else {
                exact_fields(object, &["line"])?;
            }
            let _lock = lock(path)?;
            let mut cfg = load(path)?;
            let parsed_cfg = cfg
                .bridges
                .parsed()
                .map_err(|_| "Bridge configuration unavailable")?;
            let identities: Vec<_> = parsed_cfg.bridges.iter().map(bridge_identity).collect();
            let target_identity = if by_id {
                let id = object
                    .get("id")
                    .and_then(Value::as_str)
                    .ok_or("Invalid arguments")?;
                let mut matches = parsed_cfg
                    .bridges
                    .iter()
                    .filter(|bridge| line_id(&bridge.to_string()) == id);
                let target = matches.next().ok_or("Bridge not configured")?;
                if matches.next().is_some() {
                    return Err("Ambiguous bridge id");
                }
                bridge_identity(target)
            } else {
                let line = line(object)?;
                let parsed: BridgeLine = line.parse().map_err(|_| "Invalid bridge line")?;
                let target = bridge_identity(&parsed);
                if !identities.contains(&target) {
                    return Err("Bridge not configured");
                }
                target
            };
            let before = cfg.bridges.lines.len();
            cfg.bridges.lines.retain(|existing| {
                existing
                    .parse::<BridgeLine>()
                    .map(|bridge| bridge_identity(&bridge) != target_identity)
                    .unwrap_or(true)
            });
            if cfg.bridges.lines.len() == before {
                return Err("Bridge not configured");
            }
            let validated = cfg
                .bridges
                .parsed()
                .map_err(|_| "Bridge configuration unavailable")?;
            if validated.bridges.is_empty() {
                return Err("Cannot remove the last usable bridge line");
            }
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

fn line(object: &Map<String, Value>) -> Result<&str, &'static str> {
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

fn state() -> &'static std::hash::RandomState {
    static STATE: std::sync::OnceLock<std::hash::RandomState> = std::sync::OnceLock::new();
    STATE.get_or_init(std::hash::RandomState::new)
}

/// Per-process opaque identifier of a stored raw bridge line.
fn line_id(line: &str) -> String {
    format!("{:016x}", state().hash_one(line))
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
    const LINE2: &str =
        "obfs4 5.6.7.8:443 FEDCBA9876543210FEDCBA9876543210FEDCBA98 cert=BBB iat-mode=0";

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
            super::super::Action::BridgeAdd,
            json!({"line": LINE2}),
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
            1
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

    #[test]
    fn remove_by_listed_id_persists_without_leaking_lines() {
        let (_dir, path) = setup();
        run(
            &path,
            super::super::Action::BridgeAdd,
            json!({"line": LINE}),
        )
        .unwrap();
        run(
            &path,
            super::super::Action::BridgeAdd,
            json!({"line": LINE2}),
        )
        .unwrap();
        let listed = run(&path, super::super::Action::BridgeList, json!({})).unwrap();
        let id = listed["ids"][0].as_str().unwrap().to_string();
        assert!(!listed.to_string().contains("obfs4"));
        run(&path, super::super::Action::BridgeRemove, json!({"id": id})).unwrap();
        assert_eq!(
            run(&path, super::super::Action::BridgeList, json!({})).unwrap()["configured_count"],
            1
        );
        // Unknown id is rejected and leaves the file byte-identical.
        let bridges = Config::bridges_path(&path);
        let before = std::fs::read(&bridges).unwrap();
        assert!(run(
            &path,
            super::super::Action::BridgeRemove,
            json!({"id": "not-a-bridge-id"})
        )
        .is_err());
        assert_eq!(std::fs::read(&bridges).unwrap(), before);
    }

    #[test]
    fn remove_by_id_drops_nonadjacent_duplicate_copies() {
        let (_dir, path) = setup();
        run(
            &path,
            super::super::Action::BridgeAdd,
            json!({"line": LINE}),
        )
        .unwrap();
        run(
            &path,
            super::super::Action::BridgeAdd,
            json!({"line": LINE2}),
        )
        .unwrap();
        // Seed a nonadjacent duplicate of LINE plus a third, documentation-range
        // bridge; both are written directly.
        let mut seeded = Config::load_with_override(Some(&path))
            .unwrap()
            .into_config();
        seeded.bridges.lines.push(LINE.to_string());
        seeded.bridges.lines.push(
            "obfs4 192.0.2.1:443 ABCDEF0123456789ABCDEF0123456789ABCDEF01 cert=DOC iat-mode=0"
                .to_string(),
        );
        seeded.write_bridges(&path).unwrap();
        let listed = run(&path, super::super::Action::BridgeList, json!({})).unwrap();
        let count: usize = serde_json::from_value(listed["configured_count"].clone()).unwrap();
        assert_eq!(listed["ids"].as_array().unwrap().len(), count);
        assert_eq!(count, 3);
        let id = listed["ids"][0].as_str().unwrap().to_string();
        run(&path, super::super::Action::BridgeRemove, json!({"id": id})).unwrap();
        // Both copies of the removed identity are gone.
        let listed = run(&path, super::super::Action::BridgeList, json!({})).unwrap();
        assert_eq!(listed["configured_count"], 2);
        assert!(!listed["ids"].as_array().unwrap().contains(&json!(id)));
    }

    #[test]
    fn removing_last_usable_line_is_refused() {
        let (_dir, path) = setup();
        run(
            &path,
            super::super::Action::BridgeAdd,
            json!({"line": LINE}),
        )
        .unwrap();
        run(
            &path,
            super::super::Action::BridgeAdd,
            json!({"line": LINE2}),
        )
        .unwrap();
        run(
            &path,
            super::super::Action::BridgeRemove,
            json!({"line": LINE}),
        )
        .unwrap();
        let bridges = Config::bridges_path(&path);
        let before = std::fs::read(&bridges).unwrap();
        assert!(run(
            &path,
            super::super::Action::BridgeRemove,
            json!({"line": LINE2})
        )
        .is_err());
        assert_eq!(std::fs::read(&bridges).unwrap(), before);
        assert_eq!(
            run(&path, super::super::Action::BridgeList, json!({})).unwrap()["configured_count"],
            1
        );
    }
}
