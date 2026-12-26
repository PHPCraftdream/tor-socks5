use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use client_acl::PoolOverride;
use persist_lock::PathLock;

use super::*;
use crate::compute_hash::verify_hash;
use crate::state::INIT_SENTINEL;

/// A scratch directory removed on drop.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "tor-socks5-auth-registry-ops-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn registry(&self) -> Registry {
        Registry::new(self.0.join("t.users.ktav"))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn new_user(name: &str) -> NewUser {
    NewUser {
        name: name.to_string(),
        ..NewUser::default()
    }
}

#[test]
fn add_stores_a_verifiable_hash_and_rejects_a_duplicate() {
    let dir = Scratch::new("add");
    let registry = dir.registry();
    registry.add(new_user("alice"), "secret").unwrap();

    let users = registry.load().unwrap();
    let alice = users.find("alice").unwrap();
    assert!(alice.is_enabled && !alice.allowed_onion);
    assert!(verify_hash(&alice.hash, "secret").unwrap());

    let err = registry.add(new_user("alice"), "other").unwrap_err();
    assert!(matches!(err, RegistryError::AlreadyExists(ref n) if n == "alice"));
    assert!(matches!(
        registry.ensure_absent("alice"),
        Err(RegistryError::AlreadyExists(_))
    ));
    assert!(registry.ensure_absent("bob").is_ok());
}

#[test]
fn add_rejects_an_empty_password() {
    let dir = Scratch::new("empty");
    let registry = dir.registry();
    let err = registry.add(new_user("alice"), "").unwrap_err();
    assert!(matches!(err, RegistryError::EmptyPassword));
    assert!(registry.load().unwrap().users.is_empty());
}

#[test]
fn add_rejects_an_overlong_password() {
    let dir = Scratch::new("overlong");
    let registry = dir.registry();
    let long = "x".repeat(256);
    let err = registry.add(new_user("alice"), &long).unwrap_err();
    assert!(matches!(
        err,
        RegistryError::PasswordTooLong(n) if n == 256
    ));
    assert!(registry.load().unwrap().users.is_empty());
}

/// Regression: invalid names must surface as the typed
/// [`RegistryError::InvalidName`] — not as [`RegistryError::Storage`] via
/// the anyhow `From` conversion — at the registry's explicit validation
/// boundary, without touching the network or the registry file, and the
/// rejected bytes must stay unchanged (never echoed back in the error).
#[test]
fn invalid_names_map_to_invalid_name_without_storage_or_writes() {
    let dir = Scratch::new("invalid-name");
    let registry = dir.registry();
    let empty = "";
    let too_long = "x".repeat(256);
    let control_byte = "ali\u{7}ce";
    let colon = "ali:ce";
    for name in [empty, too_long.as_str(), control_byte, colon] {
        assert!(
            matches!(
                registry.ensure_absent(name),
                Err(RegistryError::InvalidName)
            ),
            "ensure_absent({name:?})"
        );
        assert!(
            matches!(
                registry.ensure_present(name),
                Err(RegistryError::InvalidName)
            ),
            "ensure_present({name:?})"
        );
        assert!(
            matches!(
                registry.add(new_user(name), "secret"),
                Err(RegistryError::InvalidName)
            ),
            "add({name:?})"
        );
        assert!(
            matches!(
                registry.set_password(name, "secret"),
                Err(RegistryError::InvalidName)
            ),
            "set_password({name:?})"
        );
        assert!(
            matches!(registry.remove(name), Err(RegistryError::InvalidName)),
            "remove({name:?})"
        );
        assert!(
            matches!(
                registry.remove_unless_last(name),
                Err(RegistryError::InvalidName)
            ),
            "remove_unless_last({name:?})"
        );
        assert!(
            matches!(
                registry.set_onion(name, true),
                Err(RegistryError::InvalidName)
            ),
            "set_onion({name:?})"
        );
        assert!(
            matches!(
                registry.set_allowed_clients(name, None),
                Err(RegistryError::InvalidName)
            ),
            "set_allowed_clients({name:?})"
        );
    }
    // The registry file was never created: validation rejects before any
    // storage I/O.
    assert!(!dir.0.join("t.users.ktav").exists());
    // The typed error's message is the fixed static text: no raw input
    // bytes are ever echoed back.
    assert_eq!(
        RegistryError::InvalidName.to_string(),
        "invalid user name: must be 1-255 UTF-8 bytes with no colon or control characters"
    );
}

#[test]
fn init_account_gets_a_real_password_later() {
    let dir = Scratch::new("init");
    let registry = dir.registry();
    registry.add_init(new_user("alice")).unwrap();
    assert_eq!(
        registry.load().unwrap().find("alice").unwrap().hash,
        INIT_SENTINEL
    );

    registry.set_password("alice", "real-pass").unwrap();
    let hash = registry.load().unwrap().find("alice").unwrap().hash.clone();
    assert_ne!(hash, INIT_SENTINEL);
    assert!(verify_hash(&hash, "real-pass").unwrap());
}

#[test]
fn init_sentinel_registry_loads_and_passes_validation() {
    let dir = Scratch::new("init-load");
    let registry = dir.registry();
    registry.add_init(new_user("alice")).unwrap();

    let users = registry.load().unwrap();
    assert_eq!(users.find("alice").unwrap().hash, INIT_SENTINEL);
    users.validate().unwrap();
}

#[test]
fn add_init_rejects_an_invalid_name() {
    let dir = Scratch::new("init-name");
    let registry = dir.registry();
    let long = "x".repeat(256);
    for bad in ["", "bad:name", long.as_str()] {
        let err = registry
            .add_init(NewUser {
                name: bad.to_string(),
                ..NewUser::default()
            })
            .unwrap_err();
        assert!(err.to_string().contains("user name"), "{bad:?}: {err}");
    }
    assert!(registry.load().unwrap().users.is_empty());
}

#[test]
fn name_bounds_follow_the_documented_convention() {
    let dir = Scratch::new("name-bounds");
    let registry = dir.registry();

    let long = "x".repeat(255);
    registry
        .add(
            NewUser {
                name: long.clone(),
                ..NewUser::default()
            },
            "pw",
        )
        .unwrap();
    assert!(registry.load().unwrap().find(&long).is_some());

    let longer = "x".repeat(256);
    let err = registry
        .add(
            NewUser {
                name: longer.clone(),
                ..NewUser::default()
            },
            "pw",
        )
        .unwrap_err();
    assert!(matches!(err, RegistryError::InvalidName), "{err}");
    let err = registry
        .add(
            NewUser {
                name: "a:b".into(),
                ..NewUser::default()
            },
            "pw",
        )
        .unwrap_err();
    assert!(matches!(err, RegistryError::InvalidName), "{err}");
    let err = registry
        .add(
            NewUser {
                name: "a\tb".into(),
                ..NewUser::default()
            },
            "pw",
        )
        .unwrap_err();
    assert!(matches!(err, RegistryError::InvalidName), "{err}");
}

#[test]
fn rotating_to_the_same_password_succeeds() {
    let dir = Scratch::new("rotate-same");
    let registry = dir.registry();
    registry.add(new_user("alice"), "same-pass").unwrap();
    let old_hash = registry.load().unwrap().find("alice").unwrap().hash.clone();

    registry.set_password("alice", "same-pass").unwrap();
    let users = registry.load().unwrap();
    let new_hash = users.find("alice").unwrap().hash.clone();
    assert_ne!(new_hash, old_hash, "re-hash must draw a fresh salt");
    assert!(verify_hash(&new_hash, "same-pass").unwrap());
    assert!(!verify_hash(&new_hash, "other").unwrap());
    users.validate().unwrap();

    // And the rotation is repeatable.
    registry.set_password("alice", "same-pass").unwrap();
    assert!(verify_hash(
        &registry.load().unwrap().find("alice").unwrap().hash,
        "same-pass"
    )
    .unwrap());
}

#[test]
fn unknown_account_is_not_found_by_every_mutation() {
    let dir = Scratch::new("missing");
    let registry = dir.registry();
    assert!(matches!(
        registry.remove("ghost"),
        Err(RegistryError::NotFound(_))
    ));
    assert!(matches!(
        registry.set_enabled("ghost", false),
        Err(RegistryError::NotFound(_))
    ));
    assert!(matches!(
        registry.set_onion("ghost", true),
        Err(RegistryError::NotFound(_))
    ));
    assert!(matches!(
        registry.set_proxies("ghost", Hop::Pre, None),
        Err(RegistryError::NotFound(_))
    ));
    assert!(matches!(
        registry.ensure_present("ghost"),
        Err(RegistryError::NotFound(_))
    ));
}

#[test]
fn flags_and_one_hop_change_independently_and_remove_deletes() {
    let dir = Scratch::new("flags");
    let registry = dir.registry();
    registry.add_init(new_user("alice")).unwrap();

    registry.set_enabled("alice", false).unwrap();
    registry.set_onion("alice", true).unwrap();
    registry
        .set_proxies("alice", Hop::Pre, Some(PoolOverride::Disabled))
        .unwrap();

    let users = registry.load().unwrap();
    let alice = users.find("alice").unwrap();
    assert!(!alice.is_enabled && alice.allowed_onion);
    assert!(matches!(alice.pre_proxies, Some(PoolOverride::Disabled)));
    assert!(alice.post_proxies.is_none());

    registry.remove("alice").unwrap();
    assert!(registry.load().unwrap().users.is_empty());
}

#[test]
fn busy_lock_is_reported_and_leaves_the_registry_untouched() {
    let dir = Scratch::new("busy");
    let registry = dir.registry().with_lock_wait(Duration::from_millis(150));
    registry.add_init(new_user("alice")).unwrap();

    let held = PathLock::acquire(registry.path()).unwrap();
    let err = registry.set_enabled("alice", false).unwrap_err();
    drop(held);

    assert!(matches!(err, RegistryError::Storage(_)));
    assert!(err.to_string().contains("busy"), "got: {err}");
    assert!(registry.load().unwrap().find("alice").unwrap().is_enabled);
}

#[test]
fn pool_text_form_and_hop_names_parse() {
    assert!(matches!(parse_pool_override(&[]), Ok(None)));
    assert!(matches!(
        parse_pool_override(&["inherit".to_string()]),
        Ok(None)
    ));
    assert!(matches!(
        parse_pool_override(&["none".to_string()]),
        Ok(Some(PoolOverride::Disabled))
    ));
    assert!(matches!(
        parse_pool_override(&["127.0.0.1:1080".to_string()]),
        Ok(Some(PoolOverride::Pool(_)))
    ));
    assert!(matches!(
        parse_pool_override(&["not an endpoint".to_string()]),
        Err(RegistryError::InvalidEndpoint)
    ));

    assert_eq!("pre".parse::<Hop>().unwrap(), Hop::Pre);
    assert_eq!("post".parse::<Hop>().unwrap(), Hop::Post);
    assert!(matches!(
        "middle".parse::<Hop>(),
        Err(RegistryError::InvalidHop)
    ));
}
