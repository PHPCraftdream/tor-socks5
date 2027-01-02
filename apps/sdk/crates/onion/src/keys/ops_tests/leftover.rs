use super::*;

fn seed_process_key(t: &Temp, nick: &str) -> String {
    let nick = store::nickname(nick).expect("nickname");
    let keymgr = store::open(&t.keystore).expect("keystore");
    store::generate(&keymgr, &nick, false).expect("generate");
    store::address(&keymgr, &nick)
        .expect("address")
        .expect("generated key")
}

fn seed_group_key(t: &Temp, group: &str, nick: &str) -> (PathBuf, String) {
    let keystore = t
        .dir
        .path()
        .join("arti-data")
        .join(group)
        .join("state")
        .join("keystore");
    let nick = store::nickname(nick).expect("nickname");
    let keymgr = store::open(&keystore).expect("group keystore");
    store::generate(&keymgr, &nick, false).expect("generate");
    let address = store::address(&keymgr, &nick)
        .expect("address")
        .expect("group key");
    drop(keymgr);
    (keystore, address)
}

#[test]
fn leftover_key_without_entry_is_reported_and_erased() {
    let t = temp();
    let address = seed_process_key(&t, "web");
    let nick = store::nickname("web").expect("nickname");

    let target = ops::removal_target(&t.config, &t.keystore, "web").expect("target");
    assert_eq!(
        target,
        ops::RemovalTarget {
            had_entry: false,
            addresses: vec![address.clone()]
        }
    );
    assert_eq!(target.address(), Some(address.as_str()));

    ops::remove_service(&t.config, &t.keystore, "web").expect("remove leftover");
    assert!(store::identity_file(&t.keystore, &nick).is_none());
    assert_eq!(keystore_address(&t, "web"), None);
    assert!(
        !Config::onion_path(&t.config).exists(),
        "no entry was written"
    );
    let error = ops::remove_service(&t.config, &t.keystore, "web").expect_err("already gone");
    assert!(
        matches!(error, KeysError::NotFound(ref name) if name == "web"),
        "{error}"
    );

    let fresh = new_plain(&t.config, &t.keystore, "web", false).expect("new service");
    assert_ne!(fresh.address, address, "the old key is gone");
    assert_eq!(address_of(&t, "web"), fresh.address);
}

#[test]
fn leftover_keys_in_the_process_and_group_stores_are_all_listed_and_erased() {
    let t = temp();
    let process_address = seed_process_key(&t, "svc");
    let (group, group_address) = seed_group_key(&t, "group-edge", "svc");
    assert_ne!(process_address, group_address, "two fresh keys differ");
    let nick = store::nickname("svc").expect("nickname");

    let target = ops::removal_target(&t.config, &t.keystore, "svc").expect("target");
    assert_eq!(
        target,
        ops::RemovalTarget {
            had_entry: false,
            addresses: vec![process_address.clone(), group_address.clone()]
        }
    );
    assert_eq!(target.address(), Some(process_address.as_str()));

    ops::remove_service(&t.config, &t.keystore, "svc").expect("remove leftover");
    assert!(store::identity_file(&t.keystore, &nick).is_none());
    assert!(store::identity_file(&group, &nick).is_none());
}

#[test]
fn removing_a_service_reports_its_address_and_drops_the_keystore_copy() {
    let t = temp();
    let created = new_plain(&t.config, &t.keystore, "svc", false).expect("new");
    let mut configured = service(&t, "svc");
    configured.enabled = true;
    identity::prepare_all(None, &t.keystore, &[configured]);
    assert_eq!(
        keystore_address(&t, "svc").as_deref(),
        Some(created.address.as_str()),
        "the launched service has a keystore copy"
    );
    let nick = store::nickname("svc").expect("nickname");

    let target = ops::removal_target(&t.config, &t.keystore, "svc").expect("target");
    assert_eq!(
        target,
        ops::RemovalTarget {
            had_entry: true,
            addresses: vec![created.address.clone()]
        }
    );
    let removed = ops::remove_service_reporting(&t.config, &t.keystore, "svc").expect("remove");
    assert_eq!(removed, target);
    assert!(stored(&t).is_empty());
    assert!(store::identity_file(&t.keystore, &nick).is_none());
}

#[test]
fn a_name_with_neither_entry_nor_key_is_not_found_and_leaves_others() {
    let t = temp();
    seed_process_key(&t, "keep");
    let error = ops::removal_target(&t.config, &t.keystore, "nosuch").expect_err("not found");
    assert!(
        matches!(error, KeysError::NotFound(ref name) if name == "nosuch"),
        "{error}"
    );
    assert!(ops::remove_service(&t.config, &t.keystore, "nosuch").is_err());
    let nick = store::nickname("keep").expect("nickname");
    assert!(
        store::identity_file(&t.keystore, &nick).is_some(),
        "another nick's key is untouched"
    );
}

#[test]
fn the_preview_of_an_entry_removal_lists_every_address_and_changes_nothing() {
    let t = temp();
    new_plain(&t.config, &t.keystore, "svc", false).expect("new");
    let entry_address = address_of(&t, "svc");
    let (group, group_address) = seed_group_key(&t, "group-edge", "svc");
    assert_ne!(group_address, entry_address, "two fresh keys differ");
    let nick = store::nickname("svc").expect("nickname");
    let before = std::fs::read(Config::onion_path(&t.config)).expect("file");

    let target = ops::removal_target(&t.config, &t.keystore, "svc").expect("preview");
    assert_eq!(
        target,
        ops::RemovalTarget {
            had_entry: true,
            addresses: vec![entry_address.clone(), group_address.clone()]
        }
    );
    assert_eq!(
        std::fs::read(Config::onion_path(&t.config)).expect("file"),
        before,
        "the preview changes nothing"
    );
    assert!(
        store::identity_file(&group, &nick).is_some(),
        "the preview leaves the group copy"
    );

    let removed = ops::remove_service_reporting(&t.config, &t.keystore, "svc").expect("remove");
    assert_eq!(removed, target);
    assert!(stored(&t).is_empty());
    assert!(store::identity_file(&t.keystore, &nick).is_none());
    assert!(store::identity_file(&group, &nick).is_none());
}

#[test]
fn the_preview_names_the_address_of_a_key_that_only_the_file_holds() {
    let t = temp();
    let (key, address) = identity::fresh_identity("web", &t.keystore);
    let mut service = entry("web");
    service.key = Some(IdentityKey::new(key).expect("key text"));
    Config::write_onion_services(&t.config, std::slice::from_ref(&service)).expect("write");

    let target = ops::removal_target(&t.config, &t.keystore, "web").expect("preview");

    assert_eq!(target.addresses, vec![address]);
}

#[test]
fn a_broken_group_stops_the_removal_before_any_copy_is_erased() {
    let t = temp();
    new_plain(&t.config, &t.keystore, "svc", false).expect("new");
    let (group, _) = seed_group_key(&t, "group-a", "svc");
    let broken = t.dir.path().join("arti-data/group-b");
    std::fs::create_dir_all(&broken).expect("group root");
    std::fs::write(broken.join("state"), b"not a directory").expect("block cleanup");
    let nick = store::nickname("svc").expect("nickname");

    assert!(ops::remove_service(&t.config, &t.keystore, "svc").is_err());

    assert!(
        store::identity_file(&group, &nick).is_some(),
        "the healthy group keeps its copy"
    );
    assert_eq!(stored(&t).len(), 1, "the entry stays");
}
