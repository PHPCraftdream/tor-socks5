//! Local mcp-jack management of onion-service configuration. Changes are persisted
//! for the next startup; this module deliberately does not reload a live Tor.
//! Administrators with access to this local mcp-jack server may publish services reachable
//! on loopback; only literal loopback targets are accepted for remote edits.

use std::net::SocketAddr;
use std::path::Path;

use serde_json::{json, Map, Value};

use tor_socks5::auth::UsersConfig;

use super::{Action, LaunchOverrides};
use crate::config::{Config, OnionServiceEntry, OnionServicePort};

pub(super) fn run_with_launch(
    path: &Path,
    action: Action,
    args: Value,
    active_mcp_jack: SocketAddr,
    launch: &LaunchOverrides,
) -> Result<Value, &'static str> {
    let fields = args.as_object().ok_or("Expected object arguments")?;
    let main_cfg = main_snapshot(path)?;
    match action {
        Action::OnionList => {
            exact(fields, &[])?;
            let services =
                Config::read_onion_services(path).map_err(|_| "Unable to read onion services")?;
            let services: Vec<_> = services.into_iter().map(|s| json!({
                "nickname": s.nickname,
                "enabled": s.enabled,
                "ports": s.ports.iter().map(|p| format!("{}={}", p.onion_port, p.target)).collect::<Vec<_>>(),
                "circuit_hops": s.circuit_hops,
                "bridge_group": s.bridge_group,
                "bridges": s.bridges,
            })).collect();
            Ok(json!({"services": services}))
        }
        Action::OnionRemove => {
            exact(fields, &["nickname"])?;
            let nickname = nickname(fields)?;
            Config::update_onion_services(path, |services| {
                let before = services.len();
                services.retain(|service| service.nickname != nickname);
                anyhow::ensure!(services.len() < before, "no such service");
                Ok(())
            })
            .map_err(|_| "Unable to remove the onion service; check its nickname")?;
            Ok(json!({"success":true,"restart_required":true}))
        }
        Action::OnionAdd => {
            exact(
                fields,
                &[
                    "nickname",
                    "enabled",
                    "ports",
                    "circuit_hops",
                    "bridge_group",
                    "bridges",
                ],
            )?;
            let nickname = nickname(fields)?;
            let enabled = optional_bool(fields, "enabled")?.unwrap_or(true);
            let forbidden = forbidden_ports(path, active_mcp_jack)?;
            let ports = parse_ports(fields.get("ports"), &forbidden)?.unwrap_or_default();
            let circuit_hops = optional_hops(fields)?.unwrap_or(4);
            let (bridge_group, bridges) = parse_group(fields)?;
            Config::update_onion_services(path, |services| {
                if services.iter().any(|s| s.nickname == nickname) {
                    anyhow::bail!("already exists");
                }
                services.push(OnionServiceEntry {
                    nickname,
                    enabled,
                    address: None,
                    key: None,
                    circuit_hops,
                    bridge_group,
                    bridges,
                    ports,
                });
                let mut prospective = main_cfg.clone();
                prospective.onion_services = services.clone();
                validate_prospective(&prospective, path, launch)?;
                Ok(())
            })
            .map_err(|err| {
                if err.downcast_ref::<ProspectiveStartupError>().is_some() {
                    PROSPECTIVE_STARTUP_MSG
                } else {
                    "Unable to add onion service; check service fields and cross-service settings"
                }
            })?;
            Ok(json!({"restart_required": true}))
        }
        Action::OnionChange => {
            exact(
                fields,
                &[
                    "nickname",
                    "enabled",
                    "ports",
                    "circuit_hops",
                    "bridge_group",
                    "bridges",
                ],
            )?;
            let nickname = nickname(fields)?;
            if fields.len() == 1 {
                return Err("Empty patch");
            }
            let enabled = optional_bool(fields, "enabled")?;
            let forbidden = forbidden_ports(path, active_mcp_jack)?;
            let ports = parse_ports(fields.get("ports"), &forbidden)?;
            let hops = optional_hops(fields)?;
            let group = if fields.contains_key("bridge_group") {
                Some(optional_group(fields.get("bridge_group"))?)
            } else {
                None
            };
            let bridges = if fields.contains_key("bridges") {
                Some(optional_bridges(fields.get("bridges"))?)
            } else {
                None
            };
            Config::update_onion_services(path, |services| {
                let service = services
                    .iter_mut()
                    .find(|s| s.nickname == nickname)
                    .ok_or_else(|| anyhow::anyhow!("not found"))?;
                // Enabling an existing legacy/configured target must not bypass
                // loopback validation. A supplied ports patch replaces it first.
                // Disabling a misconfigured service must stay possible: only
                // enforce the collision check when we are not purely disabling.
                let purely_disabling = enabled == Some(false) && ports.is_none();
                let effective_ports = ports.as_deref().unwrap_or(&service.ports);
                if enabled == Some(true)
                    && ports.is_none()
                    && service
                        .ports
                        .iter()
                        .any(|port| !is_loopback_target(&port.target))
                {
                    anyhow::bail!("replace non-loopback ports before enabling");
                }
                if !purely_disabling {
                    validate_active_collision(effective_ports, &forbidden)
                        .map_err(anyhow::Error::msg)?;
                }
                if let Some(value) = enabled {
                    service.enabled = value;
                }
                if let Some(value) = ports {
                    service.ports = value;
                }
                if let Some(value) = hops {
                    service.circuit_hops = value;
                }
                if let Some(value) = group {
                    service.bridge_group = value;
                }
                if let Some(value) = bridges {
                    service.bridges = value;
                }
                let mut prospective = main_cfg.clone();
                prospective.onion_services = services.clone();
                validate_prospective(&prospective, path, launch)?;
                Ok(())
            })
            .map_err(|err| {
                if err.downcast_ref::<ProspectiveStartupError>().is_some() {
                    PROSPECTIVE_STARTUP_MSG
                } else {
                    "Unable to change onion service; replace non-loopback ports before enabling \
                     and check cross-service settings"
                }
            })?;
            Ok(json!({"restart_required": true}))
        }
        _ => Err("Unsupported action"),
    }
}

/// Load the main-config snapshot that prospective onion edits are validated
/// against. A missing file is only tolerated under `cfg(test)`; production
/// callers always have a config on disk.
fn main_snapshot(path: &Path) -> Result<Config, &'static str> {
    let loaded = Config::load_with_override(Some(path))
        .ok()
        .map(|loaded| loaded.into_config());
    #[cfg(test)]
    let loaded = loaded.or_else(|| Some(Config::default()));
    loaded.ok_or("Unable to read mcp-jack config")
}

/// Safe static message surfaced when a prospective change would leave the
/// server unable to start; raw validator details are never shown to mcp-jack
/// callers.
const PROSPECTIVE_STARTUP_MSG: &str =
    "Change would leave the server unable to start; check service and global settings";

/// Typed sentinel so the outer maps can recognize the prospective-startup
/// rejection by downcast and re-emit [`PROSPECTIVE_STARTUP_MSG`] instead of a
/// generic failure message, without leaking any validator internals.
#[derive(Debug)]
struct ProspectiveStartupError;

impl std::fmt::Display for ProspectiveStartupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(PROSPECTIVE_STARTUP_MSG)
    }
}

impl std::error::Error for ProspectiveStartupError {}

/// Reject a prospective whole configuration the server would refuse to start
/// with (for example global `pre_proxies` combined with an enabled onion
/// service) before the change is written. Raw validator details are not
/// surfaced to mcp-jack callers.
fn validate_prospective(
    cfg: &Config,
    path: &Path,
    launch: &LaunchOverrides,
) -> Result<(), anyhow::Error> {
    // The registry the next startup would actually load: default and empty
    // when auth is disabled, so the configured file is never read or created
    // for a server that will not use it.
    let users = if cfg.auth.enabled {
        UsersConfig::load(&super::startup_users_path(path, cfg)).map_err(|_| {
            anyhow::Error::msg("Unable to read the users file; refusing to change onion services")
        })?
    } else {
        UsersConfig::default()
    };
    launch
        .validate(cfg, &users, path)
        .map_err(|_| anyhow::Error::new(ProspectiveStartupError))
}

#[cfg(test)]
fn run(
    path: &Path,
    action: Action,
    args: Value,
    active_mcp_jack: SocketAddr,
) -> Result<Value, &'static str> {
    run_with_launch(
        path,
        action,
        args,
        active_mcp_jack,
        &LaunchOverrides::default(),
    )
}

fn exact(fields: &Map<String, Value>, allowed: &[&str]) -> Result<(), &'static str> {
    if fields.keys().any(|key| !allowed.contains(&key.as_str())) {
        Err("Unknown argument")
    } else {
        Ok(())
    }
}
fn nickname(fields: &Map<String, Value>) -> Result<String, &'static str> {
    let name = fields
        .get("nickname")
        .and_then(Value::as_str)
        .ok_or("Invalid nickname")?;
    if name.is_empty()
        || name.len() > 25
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err("Invalid nickname");
    }
    Ok(name.to_owned())
}
fn optional_bool(fields: &Map<String, Value>, key: &str) -> Result<Option<bool>, &'static str> {
    fields
        .get(key)
        .map(|v| v.as_bool().ok_or("Invalid enabled"))
        .transpose()
}
fn optional_hops(fields: &Map<String, Value>) -> Result<Option<u8>, &'static str> {
    match fields.get("circuit_hops") {
        None => Ok(None),
        Some(v) => match v.as_u64().and_then(|n| u8::try_from(n).ok()) {
            Some(n @ 2..=4) => Ok(Some(n)),
            _ => Err("Invalid circuit_hops"),
        },
    }
}
fn parse_group(fields: &Map<String, Value>) -> Result<(Option<String>, Option<u8>), &'static str> {
    Ok((
        optional_group(fields.get("bridge_group"))?,
        optional_bridges(fields.get("bridges"))?,
    ))
}
fn optional_group(value: Option<&Value>) -> Result<Option<String>, &'static str> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s))
            if !s.is_empty()
                && s.len() <= 25
                && s.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-'
                }) =>
        {
            Ok(Some(s.clone()))
        }
        _ => Err("Invalid bridge_group"),
    }
}
fn optional_bridges(value: Option<&Value>) -> Result<Option<u8>, &'static str> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(v) => match v.as_u64().and_then(|n| u8::try_from(n).ok()) {
            Some(n @ 1..=8) => Ok(Some(n)),
            _ => Err("Invalid bridges"),
        },
    }
}
fn is_loopback_target(raw: &str) -> bool {
    raw.parse::<SocketAddr>()
        .is_ok_and(|target| target.ip().is_loopback())
}
fn parse_ports(
    value: Option<&Value>,
    forbidden: &[u16],
) -> Result<Option<Vec<OnionServicePort>>, &'static str> {
    let Some(value) = value else {
        return Ok(None);
    };
    let list = value.as_array().ok_or("Invalid ports")?;
    let mut ports = Vec::with_capacity(list.len());
    for item in list {
        let raw = item.as_str().ok_or("Invalid ports")?;
        let parsed: OnionServicePort = raw.parse().map_err(|_| "Invalid ports")?;
        let target: SocketAddr = parsed
            .target
            .parse()
            .map_err(|_| "Port target must be a literal loopback address")?;
        if !target.ip().is_loopback() {
            return Err("Port target must be a literal loopback address");
        }
        ports.push(OnionServicePort {
            onion_port: parsed.onion_port,
            target: target.to_string(),
        });
    }
    validate_active_collision(&ports, forbidden)?;
    Ok(Some(ports))
}
/// Ports a published onion target must never forward onto: the active mcp-jack
/// listener plus the mcp-jack listener configured on disk. The disk config is read
/// before the onion lock; a locally managed (loopback) configured port stays
/// under local management and is protected from onion forwarding loops.
fn forbidden_ports(path: &Path, active_mcp_jack: SocketAddr) -> Result<Vec<u16>, &'static str> {
    let mut forbidden = vec![active_mcp_jack.port()];
    if path.exists() {
        let loaded = Config::load_with_override(Some(path))
            .map_err(|_| "Unable to read mcp-jack config for port validation")?;
        forbidden.push(loaded.into_config().mcp_jack.listen.port());
    }
    Ok(forbidden)
}
fn validate_active_collision(
    ports: &[OnionServicePort],
    forbidden: &[u16],
) -> Result<(), &'static str> {
    for port in ports {
        // Literal IP sockets use their parsed port; hostname targets still
        // carry a port after the final colon, which is extracted rather than
        // silently skipped so a hostname cannot smuggle a forbidden port.
        let target_port = match port.target.parse::<SocketAddr>() {
            Ok(target) => Some(target.port()),
            Err(_) => match port.target.rsplit_once(':') {
                Some((_, raw)) => raw.parse::<u16>().ok(),
                None => None,
            },
        };
        if target_port.is_some_and(|target_port| forbidden.contains(&target_port)) {
            return Err("Port target must not collide with the active mcp-jack port");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tempfile::tempdir;

    fn invoke(path: &Path, action: Action, args: Value) -> Result<Value, &'static str> {
        run(path, action, args, "127.0.0.1:8765".parse().unwrap())
    }
    fn assert_unchanged(path: &Path, action: Action, args: Value) {
        let before = std::fs::read(Config::onion_path(path)).unwrap();
        assert!(invoke(path, action, args).is_err());
        assert_eq!(std::fs::read(Config::onion_path(path)).unwrap(), before);
    }

    #[test]
    fn list_reads_fields_and_redacts_key() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("config.ktav");
        let key = "LS0tLS1CRUdJTg==";
        Config::write_onion_services(
            &path,
            &[OnionServiceEntry {
                nickname: "web".into(),
                enabled: true,
                address: None,
                key: Some(crate::config::IdentityKey::new(key).unwrap()),
                circuit_hops: 3,
                bridge_group: Some("edge".into()),
                bridges: Some(2),
                ports: vec!["80=127.0.0.1:8080".parse().unwrap()],
            }],
        )
        .unwrap();
        let listed = invoke(&path, Action::OnionList, json!({})).unwrap();
        assert_eq!(listed["services"][0]["nickname"], "web");
        assert_eq!(listed["services"][0]["circuit_hops"], 3);
        assert!(listed.to_string().find(key).is_none());
        assert!(invoke(&path, Action::OnionList, json!({"key":1})).is_err());
    }
    #[test]
    fn add_rejected_when_global_pre_proxies_configured() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("config.ktav");
        let cfg = Config {
            pre_proxies: Some(
                "127.0.0.1:1080"
                    .parse::<tor_socks5::config::Socks5Endpoint>()
                    .unwrap()
                    .into(),
            ),
            ..Default::default()
        };
        cfg.write(&path).unwrap();
        std::fs::write(Config::onion_path(&path), "services: []\n").unwrap();
        // An enabled service is incompatible with global pre_proxies: the
        // prospective startup validation must refuse it and leave the file.
        let err = invoke(
            &path,
            Action::OnionAdd,
            json!({"nickname":"web", "ports":["80=127.0.0.1:8080"]}),
        )
        .unwrap_err();
        assert_eq!(err, PROSPECTIVE_STARTUP_MSG, "{err}");
        assert_eq!(
            std::fs::read(Config::onion_path(&path)).unwrap(),
            b"services: []\n"
        );
        // The enable path is covered too: a disabled service cannot be
        // switched on while global pre_proxies is configured.
        Config::write_onion_services(
            &path,
            &[OnionServiceEntry {
                nickname: "off".into(),
                enabled: false,
                address: None,
                key: None,
                circuit_hops: 3,
                bridge_group: None,
                bridges: None,
                ports: vec!["80=127.0.0.1:8080".parse().unwrap()],
            }],
        )
        .unwrap();
        let before = std::fs::read(Config::onion_path(&path)).unwrap();
        let err = invoke(
            &path,
            Action::OnionChange,
            json!({"nickname":"off", "enabled":true}),
        )
        .unwrap_err();
        assert_eq!(err, PROSPECTIVE_STARTUP_MSG, "{err}");
        assert_eq!(std::fs::read(Config::onion_path(&path)).unwrap(), before);
    }
    #[test]
    fn add_success_and_invalid_unchanged() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("config.ktav");
        assert_eq!(
            invoke(
                &path,
                Action::OnionAdd,
                json!({"nickname":"web", "ports":["80=127.0.0.1:8080"], "circuit_hops":3})
            )
            .unwrap()["restart_required"],
            true
        );
        let stored = Config::read_onion_services(&path).unwrap();
        assert_eq!(stored[0].nickname, "web");
        assert_eq!(stored[0].circuit_hops, 3);
        assert!(stored[0].key.is_none());
        assert_unchanged(
            &path,
            Action::OnionAdd,
            json!({"nickname":"bad", "ports":["80=example.com:8080"]}),
        );
    }
    #[test]
    fn change_reload_fields_and_reject_legacy_nonloopback_enable() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("config.ktav");
        Config::write_onion_services(
            &path,
            &[OnionServiceEntry {
                nickname: "legacy".into(),
                enabled: false,
                address: None,
                key: None,
                circuit_hops: 4,
                bridge_group: None,
                bridges: None,
                ports: vec!["80=example.com:8080".parse().unwrap()],
            }],
        )
        .unwrap();
        assert_unchanged(
            &path,
            Action::OnionChange,
            json!({"nickname":"legacy", "enabled":true}),
        );
        invoke(&path, Action::OnionChange, json!({"nickname":"legacy", "enabled":true, "ports":["80=[::1]:8080"], "bridge_group":"edge", "bridges":3, "circuit_hops":2})).unwrap();
        let stored = Config::read_onion_services(&path).unwrap();
        let service = &stored[0];
        assert!(service.enabled);
        assert_eq!(service.ports[0].target, "[::1]:8080");
        assert_eq!(service.bridge_group.as_deref(), Some("edge"));
        assert_eq!(service.bridges, Some(3));
        assert_eq!(service.circuit_hops, 2);
        assert_unchanged(
            &path,
            Action::OnionChange,
            json!({"nickname":"legacy", "enabled":"no"}),
        );
    }
    #[test]
    fn remove_takes_out_one_service() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("config.ktav");
        std::fs::write(
            Config::onion_path(&path),
            "services: [\n\
             \t{\n\
             \t\tnickname: one\n\
             \t\tports: [ 80=127.0.0.1:8080 ]\n\
             \t}\n\
             \t{\n\
             \t\tnickname: two\n\
             \t\tports: [ 80=127.0.0.1:8081 ]\n\
             \t}\n\
             ]\n",
        )
        .unwrap();
        invoke(&path, Action::OnionRemove, json!({"nickname":"two"})).unwrap();
        let left = Config::read_onion_services(&path).unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].nickname, "one");
        let before = std::fs::read(Config::onion_path(&path)).unwrap();
        assert!(invoke(&path, Action::OnionRemove, json!({"nickname":"missing"})).is_err());
        assert_eq!(std::fs::read(Config::onion_path(&path)).unwrap(), before);
    }
    #[test]
    fn add_rejects_ports_colliding_with_active_listener() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("config.ktav");
        // assert_unchanged reads the onion file, so seed a valid empty one.
        std::fs::write(Config::onion_path(&path), "services: []\n").unwrap();
        assert_unchanged(
            &path,
            Action::OnionAdd,
            json!({"nickname":"web", "ports":["80=127.0.0.1:8765"]}),
        );
        assert_unchanged(
            &path,
            Action::OnionAdd,
            json!({"nickname":"web", "ports":["80=[::1]:8765"]}),
        );
        assert_unchanged(
            &path,
            Action::OnionAdd,
            json!({"nickname":"web", "ports":["80=0.0.0.0:8765"]}),
        );
    }
    #[test]
    fn add_rejects_targets_colliding_with_disk_configured_mcp_jack_port() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("config.ktav");
        std::fs::write(
            &path,
            "mcp-jack.listen: 0.0.0.0:9876\nmcp-jack.allow_non_loopback: true\nmcp-jack.encryption: true\n",
        )
        .unwrap();
        // Seed the onion file through a legitimate add whose target does not
        // collide with the configured mcp-jack port.
        invoke(
            &path,
            Action::OnionAdd,
            json!({"nickname":"seed", "ports":["80=127.0.0.1:8080"]}),
        )
        .unwrap();
        let before = std::fs::read(Config::onion_path(&path)).unwrap();
        // The configured mcp-jack listen port is forbidden in addition to the
        // active listener port.
        let err = invoke(
            &path,
            Action::OnionAdd,
            json!({"nickname":"web", "ports":["80=127.0.0.1:9876"]}),
        )
        .unwrap_err();
        assert!(err.contains("collide"), "{err}");
        assert_eq!(std::fs::read(Config::onion_path(&path)).unwrap(), before);
        // IPv4-mapped loopback carries the same port and must also be
        // rejected, leaving the file untouched.
        assert!(invoke(
            &path,
            Action::OnionAdd,
            json!({"nickname":"web2", "ports":["80=[::ffff:127.0.0.1]:9876"]}),
        )
        .is_err());
        assert_eq!(std::fs::read(Config::onion_path(&path)).unwrap(), before);
    }
    #[test]
    fn active_mcp_jack_port_collision_rejects_exact_and_wildcard() {
        let forbidden = [8765u16];
        let mk = |target: &str| OnionServicePort {
            onion_port: 80,
            target: target.to_string(),
        };
        // Exact active address on the active port is rejected.
        assert!(validate_active_collision(&[mk("127.0.0.1:8765")], &forbidden).is_err());
        // Cross-family loopback on the same port is rejected.
        assert!(validate_active_collision(&[mk("[::1]:8765")], &forbidden).is_err());
        // Wildcard/all-addresses on the same port is rejected.
        assert!(validate_active_collision(&[mk("0.0.0.0:8765")], &forbidden).is_err());
        // Hostname targets are not silently skipped: the trailing port is
        // extracted and checked.
        assert!(validate_active_collision(&[mk("example.invalid:8765")], &forbidden).is_err());
        // Any other port, IP or hostname, is fine.
        assert!(validate_active_collision(&[mk("[::1]:8080")], &forbidden).is_ok());
        // A hostname target without any port component carries no forbidden
        // socket and is left alone.
        let legacy = OnionServicePort {
            onion_port: 80,
            target: "example.invalid".to_string(),
        };
        assert!(validate_active_collision(&[legacy], &forbidden).is_ok());
    }
    #[cfg(feature = "onion-service")]
    #[test]
    fn remote_remove_keeps_the_key_until_the_cli_cleans_it() {
        use tor_socks5::onion::keys;

        let dir = tempdir().unwrap();
        let path = dir.path().join("config.ktav");
        invoke(
            &path,
            Action::OnionAdd,
            json!({"nickname":"web", "ports":["80=127.0.0.1:8080"]}),
        )
        .unwrap();
        let keystore = crate::config::arti_keystore_dir(&path);
        let entries = Config::read_onion_services(&path).unwrap();
        let prepared = keys::prepare_all(Some(&path), &keystore, &entries);
        let old_address = prepared[0].address.clone().expect("identity settled");

        invoke(&path, Action::OnionRemove, json!({"nickname":"web"})).unwrap();
        let nick = keys::nickname("web").expect("nickname");
        assert!(
            keys::identity_exists(&path, &keystore, &nick).expect("identity check"),
            "the remote removal leaves the keystore copy"
        );

        let removed =
            keys::remove_service_reporting(&path, &keystore, "web").expect("machine cleanup");
        assert_eq!(removed.address(), Some(old_address.as_str()));
        assert!(
            !keys::identity_exists(&path, &keystore, &nick).expect("identity check"),
            "the machine cleanup erased the key"
        );

        invoke(
            &path,
            Action::OnionAdd,
            json!({"nickname":"web", "ports":["80=127.0.0.1:8080"]}),
        )
        .unwrap();
        let entries = Config::read_onion_services(&path).unwrap();
        let prepared = keys::prepare_all(Some(&path), &keystore, &entries);
        let new_address = prepared[0].address.clone().expect("identity settled again");
        assert_ne!(new_address, old_address, "the old key is gone");
    }
}
