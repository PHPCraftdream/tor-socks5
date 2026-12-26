use super::*;

fn group_keystore_for(t: &Temp, group: &str, nickname: &str) -> PathBuf {
    let keystore = t
        .dir
        .path()
        .join("arti-data")
        .join(group)
        .join("state")
        .join("keystore");
    let mgr = store::open(&keystore).expect("group keystore");
    store::generate(&mgr, &store::nickname(nickname).expect("nickname"), false)
        .expect("seed group copy");
    keystore
}

fn group_keystore(t: &Temp, group: &str) -> PathBuf {
    group_keystore_for(t, group, "svc")
}

#[test]
fn prepared_snapshot_is_stable_and_legacy_process_key_beats_group_key() {
    let t = temp();
    let mut configured = entry("snapshot");
    configured.ports[0].target = "127.0.0.1:7001".to_owned();
    Config::write_onion_services(&t.config, std::slice::from_ref(&configured)).expect("write");
    let nick = store::nickname("snapshot").expect("nickname");
    let process_mgr = store::open(&t.keystore).expect("process keystore");
    store::generate(&process_mgr, &nick, false).expect("legacy key");
    let legacy_address = store::address(&process_mgr, &nick)
        .expect("legacy address")
        .expect("legacy key exists");
    drop(process_mgr);
    let group = group_keystore_for(&t, "group-edge", "snapshot");
    let mgr = store::open(&group).expect("group keystore");
    let group_address = store::address(&mgr, &nick)
        .expect("group address")
        .expect("group key exists");
    drop(mgr);
    assert_ne!(legacy_address, group_address);

    let first = identity::prepare_all(Some(&t.config), &t.keystore, &[configured]);
    assert_eq!(first[0].address.as_deref(), Some(legacy_address.as_str()));
    assert_eq!(first[0].entry.key, stored(&t)[0].key);
    assert_eq!(
        first[0].entry.address.as_deref(),
        Some(legacy_address.as_str())
    );
    Config::update_onion_services(&t.config, |services| {
        services[0].ports[0].target = "127.0.0.1:9009".to_owned();
        Ok(())
    })
    .expect("mutate config port");
    assert_eq!(first[0].entry.ports[0].target, "127.0.0.1:7001");

    let second = identity::prepare_all(None, &group, std::slice::from_ref(&first[0].entry));
    let third = identity::prepare_all(None, &group, std::slice::from_ref(&first[0].entry));
    assert_eq!(second[0].address, Some(legacy_address.clone()));
    assert_eq!(third[0].address, Some(legacy_address.clone()));
    assert_eq!(second[0].entry.ports[0].target, "127.0.0.1:7001");
    assert_eq!(third[0].entry.ports[0].target, "127.0.0.1:7001");
    let group_mgr = store::open(&group).expect("group keystore");
    let actual_group_address = store::address(&group_mgr, &nick)
        .expect("group address")
        .expect("group key exists");
    assert_eq!(actual_group_address, legacy_address);
}

#[test]
fn keyless_group_snapshot_survives_two_generations() {
    let t = temp();
    let configured = entry("keyless");
    Config::write_onion_services(&t.config, std::slice::from_ref(&configured)).expect("write");
    let group = t
        .dir
        .path()
        .join("arti-data")
        .join("group-keyless")
        .join("state")
        .join("keystore");

    let first = identity::prepare_all(Some(&t.config), &t.keystore, &[configured]);
    assert!(first[0].entry.key.is_some());
    let second = identity::prepare_all(None, &group, std::slice::from_ref(&first[0].entry));
    let third = identity::prepare_all(None, &group, std::slice::from_ref(&first[0].entry));
    for prepared in [&second[0], &third[0]] {
        assert_eq!(prepared.address, first[0].address);
        assert_eq!(prepared.entry.key, first[0].entry.key);
    }
}

#[test]
fn case_alias_new_and_import_are_rejected_before_writes() {
    let t = temp();
    Config::update_onion_services(&t.config, |services| {
        services.push(entry("MiXeD"));
        Ok(())
    })
    .expect("seed service");
    let before = std::fs::read(Config::onion_path(&t.config)).expect("config bytes");
    let error = new_plain(&t.config, &t.keystore, "mixed", true).expect_err("alias rejected");
    assert!(error.to_string().contains("differs from existing nickname"));
    assert_eq!(
        std::fs::read(Config::onion_path(&t.config)).expect("config bytes"),
        before
    );
    assert!(!t.keystore.exists());

    let input = t.dir.path().join("identity");
    std::fs::write(&input, b"not an identity").expect("input");
    let error = ops::import_identity(&t.config, &t.keystore, "mixed", &input, None, true)
        .expect_err("alias rejected before import parsing");
    assert!(error.to_string().contains("differs from existing nickname"));
    assert_eq!(
        std::fs::read(Config::onion_path(&t.config)).expect("config bytes"),
        before
    );
    assert!(!t.keystore.exists());
}

#[test]
fn create_clears_group_keystore_copies_of_the_same_service() {
    let t = temp();
    let group = group_keystore(&t, "group-edge");
    let nick = store::nickname("svc").expect("nickname");
    new_plain(&t.config, &t.keystore, "svc", false).expect("new");
    assert!(store::identity_file(&group, &nick).is_none());
}

#[test]
fn force_replacement_clears_group_keystore_copies() {
    let t = temp();
    new_plain(&t.config, &t.keystore, "svc", false).expect("new");
    let group = group_keystore(&t, "group-edge");
    let nick = store::nickname("svc").expect("nickname");
    new_plain(&t.config, &t.keystore, "svc", true).expect("force");
    assert!(store::identity_file(&group, &nick).is_none());
}

#[test]
fn failed_group_cleanup_keeps_service_and_process_key_for_remove_retry() {
    let t = temp();
    new_plain(&t.config, &t.keystore, "svc", false).expect("new");
    let mut configured = service(&t, "svc");
    configured.enabled = true;
    identity::prepare_all(None, &t.keystore, &[configured]);
    let nick = store::nickname("svc").expect("nickname");
    let group_root = t.dir.path().join("arti-data/group-edge");
    std::fs::create_dir_all(&group_root).expect("group root");
    std::fs::write(group_root.join("state"), b"not a directory").expect("block cleanup");
    let address = address_of(&t, "svc");

    assert!(ops::remove_service(&t.config, &t.keystore, "svc").is_err());
    assert_eq!(address_of(&t, "svc"), address);
    assert!(store::identity_file(&t.keystore, &nick).is_some());

    std::fs::remove_file(group_root.join("state")).expect("remove blocker");
    ops::remove_service(&t.config, &t.keystore, "svc").expect("retry remove");
    assert!(stored(&t).is_empty());
    assert!(store::identity_file(&t.keystore, &nick).is_none());
}

#[test]
fn failed_group_cleanup_keeps_old_identity_for_forced_replacement_retry() {
    let t = temp();
    new_plain(&t.config, &t.keystore, "svc", false).expect("new");
    let mut configured = service(&t, "svc");
    configured.enabled = true;
    identity::prepare_all(None, &t.keystore, &[configured]);
    let old_address = address_of(&t, "svc");
    let nick = store::nickname("svc").expect("nickname");
    let group_root = t.dir.path().join("arti-data/group-edge");
    std::fs::create_dir_all(&group_root).expect("group root");
    std::fs::write(group_root.join("state"), b"not a directory").expect("block cleanup");

    assert!(new_plain(&t.config, &t.keystore, "svc", true).is_err());
    assert_eq!(address_of(&t, "svc"), old_address);
    assert!(store::identity_file(&t.keystore, &nick).is_some());

    std::fs::remove_file(group_root.join("state")).expect("remove blocker");
    let replacement = new_plain(&t.config, &t.keystore, "svc", true).expect("retry force");
    assert_ne!(replacement.address, old_address);
    assert_eq!(address_of(&t, "svc"), replacement.address);
}

#[test]
fn remove_and_reimport_clear_group_keystore_copies() {
    let t = temp();
    new_plain(&t.config, &t.keystore, "svc", false).expect("new");
    let export = t.dir.path().join("svc.id");
    ops::export_identity(&t.config, "svc", &export, false).expect("export");
    let group = group_keystore(&t, "group-edge");
    let nick = store::nickname("svc").expect("nickname");
    let group_copy = store::identity_file(&group, &nick).expect("group copy seeded");
    ops::remove_service(&t.config, &t.keystore, "svc").expect("remove");
    assert!(!group_copy.exists());
    let mgr = store::open(&group).expect("group keystore");
    store::generate(&mgr, &nick, false).expect("reseed group copy");
    let group_copy = store::identity_file(&group, &nick).expect("group copy reseeded");
    ops::import_identity(&t.config, &t.keystore, "svc", &export, None, false).expect("import");
    assert!(!group_copy.exists());
}
