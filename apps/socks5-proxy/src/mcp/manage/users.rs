//! MCP user-registry backend. Responses deliberately omit credential, ACL and
//! proxy-pool material; storage/parser errors are collapsed at this boundary.
use std::path::Path;

use serde_json::{json, Map, Value};
use tor_socks5::acl::PoolOverride as ClientPoolOverride;
use tor_socks5::auth::{parse_pool_override, Hop, NewUser, Registry, UsersConfig};

const MAX_POOL_ITEMS: usize = 64;
const MAX_POOL_ITEM_BYTES: usize = 1024;

pub(super) fn run(path: &Path, action: super::Action, args: Value) -> Result<Value, &'static str> {
    let object = args.as_object().ok_or("Invalid arguments")?;
    let registry = Registry::new(UsersConfig::resolve_path(path));
    match action {
        super::Action::UserList => {
            exact_fields(object, &[])?;
            let users = registry.load().map_err(|_| "User registry unavailable")?;
            Ok(json!({"users": users.users.iter().map(|u| json!({
                "name": u.name,
                "enabled": u.is_enabled,
                "allow_onion": u.allowed_onion,
                "has_client_acl": u.allowed_clients.is_some(),
                "pre_pool": pool_status(u.pre_proxies.as_ref()),
                "post_pool": pool_status(u.post_proxies.as_ref())
            })).collect::<Vec<_>>() }))
        }
        super::Action::UserAdd => {
            allowed_fields(
                object,
                &["name", "password", "allow_onion"],
                &["name", "password"],
            )?;
            let name = string(object, "name")?;
            let password = string(object, "password")?;
            let allow_onion = optional_bool(object, "allow_onion")?.unwrap_or(false);
            registry
                .add(
                    NewUser {
                        name: name.into(),
                        allow_onion,
                        ..NewUser::default()
                    },
                    password,
                )
                .map_err(|_| "User operation failed")?;
            Ok(done())
        }
        super::Action::UserRemove => {
            exact_fields(object, &["name"])?;
            registry
                .remove_unless_last(string(object, "name")?)
                .map_err(|_| "User operation failed")?;
            Ok(done())
        }
        super::Action::UserSetPassword => {
            exact_fields(object, &["name", "password"])?;
            registry
                .set_password(string(object, "name")?, string(object, "password")?)
                .map_err(|_| "User operation failed")?;
            Ok(done())
        }
        super::Action::UserSetEnabled | super::Action::UserSetOnion => {
            exact_fields(object, &["name", "enabled"])?;
            let name = string(object, "name")?;
            let value = boolean(object, "enabled")?;
            match action {
                super::Action::UserSetEnabled => registry.set_enabled(name, value),
                super::Action::UserSetOnion => registry.set_onion(name, value),
                _ => unreachable!(),
            }
            .map_err(|_| "User operation failed")?;
            Ok(done())
        }
        super::Action::UserSetClients => {
            exact_fields(object, &["name", "allowed_clients"])?;
            let name = string(object, "name")?;
            let acl = match object.get("allowed_clients").ok_or("Invalid arguments")? {
                Value::Null => None,
                Value::Array(values) if values.is_empty() => return Err("Invalid arguments"),
                Value::Array(values) if values.len() <= MAX_POOL_ITEMS => {
                    let mut entries = Vec::with_capacity(values.len());
                    for value in values {
                        let entry = value.as_str().ok_or("Invalid arguments")?;
                        if entry.is_empty() || entry.len() > MAX_POOL_ITEM_BYTES {
                            return Err("Invalid arguments");
                        }
                        entries.push(entry);
                    }
                    let scalar = entries.join(",");
                    Some(scalar.parse().map_err(|_| "Invalid arguments")?)
                }
                _ => return Err("Invalid arguments"),
            };
            registry
                .set_allowed_clients(name, acl)
                .map_err(|_| "User operation failed")?;
            Ok(done())
        }
        super::Action::UserSetPool => {
            exact_fields(object, &["name", "hop", "values"])?;
            let name = string(object, "name")?;
            let hop = match string(object, "hop")? {
                "pre" => Hop::Pre,
                "post" => Hop::Post,
                _ => return Err("Invalid arguments"),
            };
            let values = string_array(object, "values")?;
            let setting = parse_pool_override(&values).map_err(|_| "Invalid arguments")?;
            registry
                .set_proxies(name, hop, setting)
                .map_err(|_| "User operation failed")?;
            Ok(done())
        }
        _ => Err("Unsupported action"),
    }
}

fn done() -> Value {
    json!({"ok": true, "restart_required": true})
}
fn pool_status(pool: Option<&ClientPoolOverride>) -> &'static str {
    match pool {
        None => "inherit",
        Some(ClientPoolOverride::Disabled) => "disabled",
        Some(ClientPoolOverride::Pool(_)) => "custom",
    }
}
fn allowed_fields(
    object: &Map<String, Value>,
    allowed: &[&str],
    required: &[&str],
) -> Result<(), &'static str> {
    if object.keys().any(|key| !allowed.contains(&key.as_str()))
        || required.iter().any(|key| !object.contains_key(*key))
    {
        return Err("Invalid arguments");
    }
    Ok(())
}
fn exact_fields(object: &Map<String, Value>, expected: &[&str]) -> Result<(), &'static str> {
    if object.len() != expected.len() || object.keys().any(|k| !expected.contains(&k.as_str())) {
        return Err("Invalid arguments");
    }
    Ok(())
}
fn string<'a>(object: &'a Map<String, Value>, key: &str) -> Result<&'a str, &'static str> {
    object
        .get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or("Invalid arguments")
}
fn boolean(object: &Map<String, Value>, key: &str) -> Result<bool, &'static str> {
    object
        .get(key)
        .and_then(Value::as_bool)
        .ok_or("Invalid arguments")
}
fn optional_bool(object: &Map<String, Value>, key: &str) -> Result<Option<bool>, &'static str> {
    object
        .get(key)
        .map(|v| v.as_bool().ok_or("Invalid arguments"))
        .transpose()
}
fn string_array(object: &Map<String, Value>, key: &str) -> Result<Vec<String>, &'static str> {
    let values = object
        .get(key)
        .and_then(Value::as_array)
        .ok_or("Invalid arguments")?;
    if values.len() > MAX_POOL_ITEMS {
        return Err("Invalid arguments");
    }
    values
        .iter()
        .map(|v| {
            let value = v.as_str().ok_or("Invalid arguments")?;
            if value.is_empty() || value.len() > MAX_POOL_ITEM_BYTES {
                return Err("Invalid arguments");
            }
            Ok(value.to_owned())
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::super::Action;
    use super::run;
    use serde_json::{json, Value};
    use tempfile::tempdir;

    fn call(action: Action, args: Value) -> Result<Value, &'static str> {
        let dir = tempdir().expect("tempdir");
        run(&dir.path().join("users.json"), action, args)
    }

    #[test]
    fn full_lifecycle_and_redaction() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("users.json");

        // add: secret password must never appear in the response.
        let resp = run(
            &path,
            Action::UserAdd,
            json!({"name":"alice","password":"s3cret","allow_onion":true}),
        )
        .expect("add");
        assert_eq!(resp, json!({"ok": true, "restart_required": true}));
        let registry =
            tor_socks5::auth::Registry::new(tor_socks5::auth::UsersConfig::resolve_path(&path));
        let cfg = registry.load().expect("load");
        assert_eq!(cfg.users.len(), 1);
        let alice = cfg.find("alice").expect("alice present");
        assert!(alice.is_enabled && alice.allowed_onion);
        assert!(!serde_json::to_string(&resp).unwrap().contains("s3cret"));
        let original_hash = alice.hash.clone();

        // list: redacted shape only, no credential material.
        let list = run(&path, Action::UserList, json!({})).expect("list");
        assert_eq!(
            list,
            json!({"users":[{"name":"alice","enabled":true,
            "allow_onion":true,"has_client_acl":false,"pre_pool":"inherit","post_pool":"inherit"}]})
        );
        assert!(!list.to_string().contains("hash"));

        // set-onion false and set-enabled false via list confirmation.
        run(
            &path,
            Action::UserSetOnion,
            json!({"name":"alice","enabled":false}),
        )
        .expect("set_onion");
        run(
            &path,
            Action::UserSetEnabled,
            json!({"name":"alice","enabled":false}),
        )
        .expect("set_enabled");
        let cfg = registry.load().expect("load");
        assert!(!cfg.find("alice").unwrap().allowed_onion);
        assert!(!cfg.find("alice").unwrap().is_enabled);

        // client ACL.
        run(
            &path,
            Action::UserSetClients,
            json!({"name":"alice","allowed_clients":["10.0.0.1"]}),
        )
        .expect("acl");
        assert!(registry
            .load()
            .unwrap()
            .find("alice")
            .unwrap()
            .allowed_clients
            .is_some());
        run(
            &path,
            Action::UserSetClients,
            json!({"name":"alice","allowed_clients":null}),
        )
        .expect("acl clear");

        // pool: disable pre hop ("none") and clear post hop.
        run(
            &path,
            Action::UserSetPool,
            json!({"name":"alice","hop":"pre","values":["none"]}),
        )
        .expect("pool pre");
        run(
            &path,
            Action::UserSetPool,
            json!({"name":"alice","hop":"post","values":[]}),
        )
        .expect("pool post");
        let cfg = registry.load().expect("load");
        let alice = cfg.find("alice").unwrap();
        assert!(matches!(
            alice.pre_proxies.as_ref(),
            Some(tor_socks5::acl::PoolOverride::Disabled)
        ));
        assert!(alice.post_proxies.is_none());

        // password change: hash must differ, old secret never echoed.
        run(
            &path,
            Action::UserSetPassword,
            json!({"name":"alice","password":"n3ws3cret"}),
        )
        .expect("setpw");
        let new_hash = registry.load().unwrap().find("alice").unwrap().hash.clone();
        assert_ne!(original_hash, new_hash);
        assert!(tor_socks5::auth::verify_hash(&new_hash, "n3ws3cret").expect("verify"));
        assert!(!tor_socks5::auth::verify_hash(&new_hash, "s3cret").expect("verify"));

        // add a second user so the first can be removed.
        run(
            &path,
            Action::UserAdd,
            json!({"name":"bob","password":"pw"}),
        )
        .expect("add bob");

        // removing the last user must be refused and leave the file byte-identical.
        run(&path, Action::UserRemove, json!({"name":"bob"})).expect("remove bob");
        let users_path = tor_socks5::auth::UsersConfig::resolve_path(&path);
        let registry = tor_socks5::auth::Registry::new(users_path.clone());
        let bytes_before = std::fs::read(users_path).expect("read");
        assert!(matches!(
            run(&path, Action::UserRemove, json!({"name":"alice"})),
            Err("User operation failed")
        ));
        let bytes_after =
            std::fs::read(tor_socks5::auth::UsersConfig::resolve_path(&path)).expect("read");
        assert_eq!(bytes_before, bytes_after);
        assert!(registry.load().unwrap().find("alice").is_some());
    }

    #[test]
    fn unknown_fields_and_invalid_inputs_are_rejected() {
        for (action, args) in [
            (Action::UserList, json!({"extra":1})),
            (
                Action::UserAdd,
                json!({"name":"a","password":"p","extra":1}),
            ),
            (Action::UserRemove, json!({"name":"a","extra":1})),
            (
                Action::UserSetPassword,
                json!({"name":"a","password":"p","extra":1}),
            ),
            (
                Action::UserSetEnabled,
                json!({"name":"a","enabled":true,"extra":1}),
            ),
            (
                Action::UserSetOnion,
                json!({"name":"a","enabled":true,"extra":1}),
            ),
            (
                Action::UserSetClients,
                json!({"name":"a","allowed_clients":[],"extra":1}),
            ),
            (
                Action::UserSetPool,
                json!({"name":"a","hop":"pre","values":[],"extra":1}),
            ),
            (
                Action::UserSetPool,
                json!({"name":"a","hop":"middle","values":[]}),
            ),
            (
                Action::UserSetClients,
                json!({"name":"a","allowed_clients":[""]}),
            ),
        ] {
            assert!(matches!(call(action, args), Err("Invalid arguments")));
        }
        assert!(matches!(
            call(Action::UserAdd, json!({"name":"a"})),
            Err("Invalid arguments")
        ));
    }
}
