//! mcp-jack bridge-management settings backend (`bridges.*` scalar thresholds,
//! seed/auto-fetch switches, and a safe subset of fetch sources).
//!
//! Unlike [`super::settings`], these keys live in the sibling bridges file
//! (`<stem>.bridges.ktav`), so persistence goes through the main config lock
//! and [`Config::write_bridges`], which only edits values that changed and
//! therefore preserves hand-written comments and omitted defaults.
//!
//! Sources are deliberately not caller-authored. A `BridgeSource` can carry
//! `headers`, `cookies`, and a cross-origin redirect credential policy — i.e.
//! bearer tokens and session credentials that would be persisted verbatim and
//! sent to whatever the URL resolves to. An mcp-jack caller therefore may only
//! *select* sources that already exist: either exact `label` + `url` matches of
//! the locally configured sources, or exact matches of the project's built-in
//! collector defaults. Everything else (new URLs, headers, cookies, redirect
//! opt-ins) requires a hand edit of the bridges file by the operator.
//!
//! Seed/auto-fetch safety: with a global `pre_proxies` route every connection
//! is forced through the pre proxy; background fetching and seed bootstrap
//! connect directly instead (see the Android engine guard, which refuses the
//! same combination), so when an effective pre route exists these two switches
//! may only be turned **off**, never on. Numeric thresholds are pure tuning
//! knobs and stay allowed either way.

use serde_json::{json, Value};
use std::path::Path;
use tor_socks5::auth::UsersConfig;
use tor_socks5::config::{default_bridge_sources, BridgeSource, Config};
use tor_socks5::persist::{PathLock, CLI_LOCK_WAIT};

const MAX_SOURCES: usize = 16;

/// Upper bound for [`BridgesConfig::min_alive`]: each missing bridge below the
/// threshold triggers direct reachability probing, so a huge target would
/// multiply probe traffic; 128 is already far above built-in collector yield.
const MAX_MIN_ALIVE: u64 = 128;

/// Upper bound for [`BridgesConfig::max_body_mib`]: kept at the existing
/// default of 64 MiB. Raising it would only enlarge worst-case per-fetch
/// buffering, never yield more bridges.
const MAX_MAX_BODY_MIB: u64 = 64;

pub(super) fn run(
    path: &Path,
    args: Value,
    launch: &super::LaunchOverrides,
) -> Result<Value, &'static str> {
    let o = args.as_object().ok_or("Expected object arguments")?;
    if o.len() != 2 || !o.contains_key("key") || !o.contains_key("value") {
        return Err("Unexpected or missing arguments");
    }
    let key = o
        .get("key")
        .and_then(Value::as_str)
        .ok_or("key must be a string")?;
    let value = o.get("value").ok_or("Missing value")?;
    validate_setting(key, value)?;

    let _lock =
        PathLock::acquire_bounded(path, CLI_LOCK_WAIT).map_err(|_| "Bridge configuration busy")?;
    let mut cfg = Config::load_with_override(Some(path))
        .map(|loaded| loaded.into_config())
        .map_err(|_| "Bridge configuration unavailable")?;

    // Re-check the pre-route gate against the locked, freshly loaded config so
    // the decision is made on current on-disk state, not stale caller input.
    if matches!(key, "bridges.use_seeds" | "bridges.auto_fetch")
        && value == &Value::Bool(true)
        && cfg.pre_proxies.is_some()
    {
        return Err(
            "Seed bootstrap and auto-fetch connect directly; refused because a pre route is configured",
        );
    }

    if key == "bridges.sources" {
        let entries = value.as_array().expect("validated array");
        cfg.bridges.sources = select_sources(&cfg.bridges.sources, entries)?;
    } else {
        apply_setting(key, value, &mut cfg.bridges)?;
    }

    // Full startup validation, including per-user custom pre/post routes that
    // the scalar checks above cannot see. A static reason only: the detailed
    // validator message may quote user or pool material that must not reach
    // the mcp-jack caller. The registry is read at the path the next startup would
    // resolve (`auth.users_file` anchored at the main config, else the
    // sibling default); with auth disabled the next startup loads no
    // registry, so the configured file is never read.
    let users = if cfg.auth.enabled {
        UsersConfig::load(&super::startup_users_path(path, &cfg))
            .map_err(|_| "Bridge configuration unavailable")?
    } else {
        UsersConfig::default()
    };
    launch
        .validate(&cfg, &users, path)
        .map_err(|_| "Change would make the startup configuration invalid")?;

    cfg.write_bridges(path)
        .map_err(|_| "Bridge configuration unavailable")?;
    Ok(json!({"success":true,"restart_required":true,"key":key}))
}

/// Allowlist of writable `bridges.*` keys with their value bounds.
fn validate_setting(key: &str, v: &Value) -> Result<(), &'static str> {
    match key {
        "bridges.use_seeds" | "bridges.auto_fetch" if v.is_boolean() => Ok(()),
        "bridges.min_alive" if in_range(v, 0, MAX_MIN_ALIVE) => Ok(()),
        "bridges.max_body_mib" if in_range(v, 1, MAX_MAX_BODY_MIB) => Ok(()),
        "bridges.max_fails" if in_range(v, 1, 100_000) => Ok(()),
        "bridges.fail_window_mins" if in_range(v, 1, 10_080) => Ok(()),
        // `0` is meaningful here: it disables the periodic re-probe task.
        "bridges.recheck_interval_mins" if in_range(v, 0, 10_080) => Ok(()),
        "bridges.max_circuit_fails" if in_range(v, 1, 100_000) => Ok(()),
        "bridges.circuit_observation_window_mins" if in_range(v, 1, 10_080) => Ok(()),
        // obfs4 defines only 0/1/2; higher values are ignored by the transport.
        "bridges.iat_mode" if in_range(v, 0, 2) => Ok(()),
        "bridges.transport"
            if v.as_str()
                .is_some_and(|s| matches!(s, "any" | "obfs4" | "webtunnel")) =>
        {
            Ok(())
        }
        "bridges.sources" => validate_source_selection(v),
        _ => Err("Setting or value is not allowlisted"),
    }
}

fn in_range(v: &Value, lo: u64, hi: u64) -> bool {
    v.as_u64().is_some_and(|n| (lo..=hi).contains(&n))
}

/// A caller selection is an array of `{label, url}` objects with exactly those
/// two string fields — no headers, cookies, or redirect policy is accepted.
fn validate_source_selection(v: &Value) -> Result<(), &'static str> {
    let entries = v.as_array().ok_or("sources must be an array")?;
    if entries.is_empty() {
        return Err("At least one bridge source must remain selected");
    }
    if entries.len() > MAX_SOURCES {
        return Err("Too many bridge sources");
    }
    for entry in entries {
        let o = entry.as_object().ok_or("Each source must be an object")?;
        if o.len() != 2 || !o.contains_key("label") || !o.contains_key("url") {
            return Err("Each source must be exactly {label, url}");
        }
        if !o["label"].is_string() || !o["url"].is_string() {
            return Err("Source label and url must be strings");
        }
    }
    Ok(())
}

/// Resolves validated selections into typed sources. Every selection must
/// exactly match one already-configured source or one built-in default; the
/// typed value is taken from the match, never rebuilt from caller input, so
/// optional credential-bearing fields cannot be smuggled in.
fn select_sources(
    configured: &[BridgeSource],
    entries: &[Value],
) -> Result<Vec<BridgeSource>, &'static str> {
    let defaults = default_bridge_sources();
    let mut selected: Vec<BridgeSource> = Vec::with_capacity(entries.len());
    for entry in entries {
        let o = entry.as_object().expect("validated object");
        let label = o["label"].as_str().expect("validated string");
        let url = o["url"].as_str().expect("validated string");
        let matched = configured
            .iter()
            .find(|s| s.label == label && s.url == url)
            .cloned()
            .or_else(|| {
                defaults.iter().find(|(_, u)| *u == url).and_then(|(l, _)| {
                    (*l == label).then(|| BridgeSource {
                        label: label.to_owned(),
                        url: url.to_owned(),
                        headers: Vec::new(),
                        cookies: Vec::new(),
                        allow_credentials_cross_origin: false,
                    })
                })
            })
            .ok_or("Source is not a configured or built-in default source")?;
        if selected.contains(&matched) {
            return Err("Duplicate source selection");
        }
        selected.push(matched);
    }
    Ok(selected)
}

/// Applies a validated scalar to the bridge pool. Bounds were checked by
/// [`validate_setting`]; numeric targets are `usize`/`u32`/`u64` schema fields,
/// so each write goes through `TryFrom`-style casts that cannot truncate at
/// these bounds.
fn apply_setting(
    key: &str,
    v: &Value,
    bridges: &mut tor_socks5::config::BridgesConfig,
) -> Result<(), &'static str> {
    let n = || v.as_u64().expect("validated numeric");
    match key {
        "bridges.use_seeds" => bridges.use_seeds = v.as_bool().expect("validated bool"),
        "bridges.auto_fetch" => bridges.auto_fetch = v.as_bool().expect("validated bool"),
        "bridges.min_alive" => {
            bridges.min_alive = usize::try_from(n()).map_err(|_| "Out of range")?
        }
        "bridges.max_body_mib" => {
            bridges.max_body_mib = usize::try_from(n()).map_err(|_| "Out of range")?
        }
        "bridges.max_fails" => {
            bridges.max_fails = u32::try_from(n()).map_err(|_| "Out of range")?
        }
        "bridges.fail_window_mins" => bridges.fail_window_mins = n(),
        "bridges.recheck_interval_mins" => bridges.recheck_interval_mins = n(),
        "bridges.max_circuit_fails" => {
            bridges.max_circuit_fails = u32::try_from(n()).map_err(|_| "Out of range")?
        }
        "bridges.circuit_observation_window_mins" => bridges.circuit_observation_window_mins = n(),
        "bridges.iat_mode" => bridges.iat_mode = u8::try_from(n()).map_err(|_| "Out of range")?,
        "bridges.transport" => bridges.transport = v.as_str().expect("validated string").to_owned(),
        _ => return Err("Setting or value is not allowlisted"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tempfile::tempdir;

    fn setup() -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempdir().unwrap();
        let path = dir.path().join("proxy.ktav");
        Config::default().write(&path).unwrap();
        (dir, path)
    }

    fn setup_with_pre_route() -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempdir().unwrap();
        let path = dir.path().join("proxy.ktav");
        // `upstream.enabled` must stay off: a global pre route and upstream
        // egress are mutually exclusive at startup validation.
        std::fs::write(
            &path,
            "listen: 127.0.0.1:1080\npre_proxies: [\n    192.0.2.4:1080\n]\n",
        )
        .unwrap();
        (dir, path)
    }

    fn set(path: &Path, key: &str, value: Value) -> Result<Value, &'static str> {
        run(path, json!({"key": key, "value": value}))
    }

    fn run(path: &Path, args: Value) -> Result<Value, &'static str> {
        super::run(path, args, &super::super::LaunchOverrides::default())
    }

    #[test]
    fn allowlist_and_bounds() {
        let numerics: &[(&str, u64, u64)] = &[
            ("bridges.min_alive", 0, 128),
            ("bridges.max_body_mib", 1, 64),
            ("bridges.max_fails", 1, 100_000),
            ("bridges.fail_window_mins", 1, 10_080),
            ("bridges.recheck_interval_mins", 0, 10_080),
            ("bridges.max_circuit_fails", 1, 100_000),
            ("bridges.circuit_observation_window_mins", 1, 10_080),
            ("bridges.iat_mode", 0, 2),
        ];
        for (key, lo, hi) in numerics {
            assert!(validate_setting(key, &json!(lo)).is_ok(), "{key} lo");
            assert!(validate_setting(key, &json!(hi)).is_ok(), "{key} hi");
            let below_lo = if *lo == 0 { json!(-1) } else { json!(lo - 1) };
            assert!(validate_setting(key, &below_lo).is_err(), "{key} lo-1");
            assert!(validate_setting(key, &json!(hi + 1)).is_err(), "{key} hi+1");
            assert!(validate_setting(key, &json!("-1")).is_err(), "{key} string");
        }
        assert!(validate_setting("bridges.transport", &json!("obfs4")).is_ok());
        assert!(validate_setting("bridges.transport", &json!("snowflake")).is_err());
        assert!(validate_setting("bridges.use_seeds", &json!(true)).is_ok());
        assert!(validate_setting("bridges.use_seeds", &json!("yes")).is_err());
        // Raw lines are bridge material, not a setting; never allowlisted.
        assert!(validate_setting("bridges.lines", &json!([])).is_err());
        assert!(validate_setting("bridges.sources", &json!([])).is_err());
        assert!(validate_setting("bridges.sources", &json!("all")).is_err());
        assert!(validate_setting(
            "bridges.sources",
            &json!([{"label":"x","url":"https://a","headers":["A: b"]}])
        )
        .is_err());
        assert!(validate_setting("mcp-jack.listen", &json!("0.0.0.0:1")).is_err());
    }

    #[test]
    fn pre_route_gates_seed_and_auto_fetch_but_not_thresholds() {
        let (_dir, path) = setup_with_pre_route();
        assert!(set(&path, "bridges.auto_fetch", json!(true)).is_err());
        assert!(set(&path, "bridges.use_seeds", json!(true)).is_err());
        set(&path, "bridges.auto_fetch", json!(false)).unwrap();
        set(&path, "bridges.use_seeds", json!(false)).unwrap();
        set(&path, "bridges.min_alive", json!(4)).unwrap();
        // The post-edit startup validation passes with a plain global pre
        // route and no users, so the writes above really did persist.
        let cfg = Config::load_with_override(Some(&path))
            .unwrap()
            .into_config();
        assert!(!cfg.bridges.auto_fetch);
        assert!(!cfg.bridges.use_seeds);
        assert_eq!(cfg.bridges.min_alive, 4);

        // Without a pre route both switches are writable in either direction.
        let (_dir, path) = setup();
        set(&path, "bridges.auto_fetch", json!(false)).unwrap();
        set(&path, "bridges.auto_fetch", json!(true)).unwrap();
    }

    #[test]
    fn source_selection_shape_is_enforced_before_disk_is_touched() {
        let (_dir, path) = setup();
        let (label, url) = default_bridge_sources()[0];
        set(
            &path,
            "bridges.sources",
            json!([{"label": label, "url": url}]),
        )
        .unwrap();
        // A locally configured source (with credential-bearing fields on disk)
        // may be selected by its exact label+url, but never re-authored.
        let custom = BridgeSource {
            label: "corp".into(),
            url: "https://internal.example/list".into(),
            headers: vec!["Authorization: Bearer x".into()],
            cookies: Vec::new(),
            allow_credentials_cross_origin: true,
        };
        let mut cfg = Config::default();
        cfg.bridges.sources = vec![custom];
        cfg.write_bridges(&path).unwrap();
        set(
            &path,
            "bridges.sources",
            json!([{"label": "corp", "url": "https://internal.example/list"}]),
        )
        .unwrap();
        let cfg = Config::load_with_override(Some(&path))
            .unwrap()
            .into_config();
        assert_eq!(cfg.bridges.sources.len(), 1);
        assert_eq!(cfg.bridges.sources[0].headers.len(), 1);

        // Unknown URL, wrong label, caller-authored headers: all refused.
        let before = std::fs::read(Config::bridges_path(&path)).unwrap();
        assert!(set(
            &path,
            "bridges.sources",
            json!([{"label": "x", "url": "https://evil.example/b"}])
        )
        .is_err());
        assert!(set(
            &path,
            "bridges.sources",
            json!([{"label": "corp", "url": "https://other.example/l"}])
        )
        .is_err());
        assert_eq!(std::fs::read(Config::bridges_path(&path)).unwrap(), before);
    }

    #[test]
    fn threshold_write_round_trips_and_invalid_write_is_byte_unchanged() {
        let (_dir, path) = setup();
        // Sparse hand-written fixture: only one threshold set, no comment or
        // defaults to lean on, so the assertions below prove the writer adds
        // only the edited key and neither expands defaults nor renames text.
        std::fs::write(
            Config::bridges_path(&path),
            "## Bridge pool fixture\nmin_alive: 8\n",
        )
        .unwrap();
        set(&path, "bridges.max_circuit_fails", json!(9)).unwrap();
        set(&path, "bridges.transport", json!("webtunnel")).unwrap();
        let cfg = Config::load_with_override(Some(&path))
            .unwrap()
            .into_config();
        assert_eq!(cfg.bridges.max_circuit_fails, 9);
        assert_eq!(cfg.bridges.transport, "webtunnel");
        assert_eq!(cfg.bridges.min_alive, 8);
        // Omitted defaults stay out of the sibling file (comment/omit writer);
        // the sparse fixture's hand-written header is preserved verbatim.
        let text = std::fs::read_to_string(Config::bridges_path(&path)).unwrap();
        assert!(!text.contains("fail_window_mins"));
        assert!(text.contains("## Bridge pool fixture\n"));
        assert!(text.contains("min_alive: 8\n"));

        let before = std::fs::read(Config::bridges_path(&path)).unwrap();
        assert!(set(&path, "bridges.max_circuit_fails", json!(0)).is_err());
        assert!(set(&path, "bridges.sources", json!("all")).is_err());
        assert!(run(&path, json!({"key":"bridges.min_alive"})).is_err());
        assert_eq!(std::fs::read(Config::bridges_path(&path)).unwrap(), before);
    }

    /// #763: with auth enabled, a corrupted configured registry must fail the
    /// prospective check (and leave the bridges file untouched); with auth
    /// disabled the same file is never read and the same edit persists.
    #[test]
    fn invalid_users_registry_gates_only_while_auth_enabled() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("proxy.ktav");
        let configured = dir.path().join("custom.ktav");
        std::fs::write(&configured, "this is not a registry\n[[\n").unwrap();
        // The sibling default stays absent on purpose: only the configured
        // `auth.users_file` is resolved at startup.
        let main = |enabled: bool| {
            format!(
                "listen: 127.0.0.1:1080\nauth.enabled: {enabled}\nauth.users_file: custom.ktav\n"
            )
        };
        std::fs::write(&path, main(true)).unwrap();

        assert_eq!(
            set(&path, "bridges.min_alive", json!(4)),
            Err("Bridge configuration unavailable")
        );
        // Refused before any write: the sibling bridges file was never created.
        assert!(!Config::bridges_path(&path).exists());

        std::fs::write(&path, main(false)).unwrap();
        set(&path, "bridges.min_alive", json!(4)).unwrap();
        let cfg = Config::load_with_override(Some(&path))
            .unwrap()
            .into_config();
        assert_eq!(cfg.bridges.min_alive, 4);
    }
}
