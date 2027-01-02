//! `onion remove` without a service entry: the leftover keystore key is
//! shown before the `--yes` confirmation and erased by it, so a later
//! service with the same nickname gets a new address.

use std::path::{Path, PathBuf};

use tor_socks5::config::Config;
use tor_socks5::onion::keys;

use super::commands::{run, OnionAction};
use super::store;

fn config_in(dir: &Path) -> PathBuf {
    dir.join("tor-socks5.ktav")
}

fn keystore_of(config: &Path) -> PathBuf {
    tor_socks5::config::arti_keystore_dir(config)
}

fn seed_leftover_key(config: &Path, nick: &str) -> String {
    let nick_hs = store::nickname(nick).expect("nickname");
    let keymgr = store::open(&keystore_of(config)).expect("keystore");
    store::generate(&keymgr, &nick_hs, false).expect("generate");
    keys::address(&keymgr, &nick_hs)
        .expect("address")
        .expect("generated key")
}

fn entry_address(config: &Path, nick: &str) -> Option<String> {
    Config::read_onion_services(config)
        .expect("read the services file")
        .into_iter()
        .find(|entry| entry.nickname == nick)
        .and_then(|entry| entry.address)
}

#[test]
fn onion_remove_refuses_a_leftover_key_without_yes_and_shows_its_address() {
    let dir = tempfile::tempdir().expect("temp dir");
    let config = config_in(dir.path());
    let address = seed_leftover_key(&config, "web");

    let refused = run(
        OnionAction::Remove {
            nick: "web".to_owned(),
            yes: false,
        },
        Some(&config),
    )
    .expect_err("--yes is required");
    let text = refused.to_string();
    assert!(text.contains("--yes"), "{text}");
    assert!(
        text.contains(&address),
        "the refusal shows the address: {text}"
    );
    let nick_hs = store::nickname("web").expect("nickname");
    assert!(
        store::identity_file(&keystore_of(&config), &nick_hs).is_some(),
        "nothing was deleted without --yes"
    );
}

#[test]
fn onion_remove_erases_a_leftover_key_and_frees_the_name() {
    let dir = tempfile::tempdir().expect("temp dir");
    let config = config_in(dir.path());
    let address = seed_leftover_key(&config, "web");

    run(
        OnionAction::Remove {
            nick: "web".to_owned(),
            yes: true,
        },
        Some(&config),
    )
    .expect("leftover key removed");
    let nick_hs = store::nickname("web").expect("nickname");
    let keystore = keystore_of(&config);
    assert!(store::identity_file(&keystore, &nick_hs).is_none());
    assert!(
        !keys::identity_exists(&config, &keystore, &nick_hs).expect("identity check"),
        "neither entry nor key is left"
    );

    run(
        OnionAction::New {
            nick: "web".to_owned(),
            ports: Vec::new(),
            bridge_group: None,
            bridges: None,
            force: false,
            vanity: None,
            threads: None,
            timeout: None,
        },
        Some(&config),
    )
    .expect("new service with the freed name");
    let new_address = entry_address(&config, "web").expect("new address");
    assert_ne!(new_address, address, "the old key is gone");
}

#[test]
fn onion_remove_of_an_unknown_name_is_not_found() {
    let dir = tempfile::tempdir().expect("temp dir");
    let config = config_in(dir.path());
    let error = run(
        OnionAction::Remove {
            nick: "nosuch".to_owned(),
            yes: true,
        },
        Some(&config),
    )
    .expect_err("neither entry nor key");
    assert!(
        error.to_string().contains("no onion service named"),
        "{error}"
    );
    assert!(
        !Config::onion_path(&config).exists(),
        "the failed removal must not create the file"
    );
}
