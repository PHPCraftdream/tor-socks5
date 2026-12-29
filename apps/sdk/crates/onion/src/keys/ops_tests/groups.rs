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

fn disk_snapshot(root: &Path) -> Vec<(PathBuf, Option<Vec<u8>>)> {
    fn visit(root: &Path, path: &Path, snapshot: &mut Vec<(PathBuf, Option<Vec<u8>>)>) {
        let metadata = std::fs::symlink_metadata(path).expect("disk snapshot metadata");
        let relative = path.strip_prefix(root).expect("snapshot path under root");
        if metadata.is_dir() {
            snapshot.push((relative.to_path_buf(), None));
            for entry in std::fs::read_dir(path).expect("snapshot directory") {
                visit(root, &entry.expect("snapshot entry").path(), snapshot);
            }
        } else {
            snapshot.push((
                relative.to_path_buf(),
                Some(std::fs::read(path).expect("snapshot file bytes")),
            ));
        }
    }

    let mut snapshot = Vec::new();
    visit(root, root, &mut snapshot);
    snapshot.sort_by(|left, right| left.0.cmp(&right.0));
    snapshot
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
fn committed_cleanup_directory_error_is_typed_and_retryable() {
    let t = temp();
    new_plain(&t.config, &t.keystore, "svc", false).expect("new");
    let mut configured = service(&t, "svc");
    configured.enabled = true;
    identity::prepare_all(None, &t.keystore, &[configured]);
    let address = address_of(&t, "svc");
    let nick = store::nickname("svc").expect("nickname");
    store::inject_cleanup_fault(Some("directory"));

    let error =
        new_plain(&t.config, &t.keystore, "svc", true).expect_err("post-publication cleanup fault");
    assert!(matches!(&error, KeysError::CommittedCleanupPending(_)));
    let pending = match error {
        KeysError::CommittedCleanupPending(pending) => pending,
        other => panic!("unexpected error: {other}"),
    };
    let committed = address_of(&t, "svc");
    assert_eq!(pending.address(), address);
    assert_ne!(committed, address);
    assert!(store::identity_file(&t.keystore, &nick).is_some());

    ops::retry_committed_cleanup(&t.keystore, &pending).expect("retry cleanup");
    assert_eq!(address_of(&t, "svc"), committed);
    assert!(store::identity_file(&t.keystore, &nick).is_none());
    assert!(std::fs::read_dir(t.keystore.join("hss"))
        .expect("hss directory")
        .all(|entry| {
            !entry
                .expect("hss entry")
                .file_name()
                .to_string_lossy()
                .starts_with(".onion-cleanup-")
        }));
}

#[test]
fn committed_cleanup_entry_error_is_typed_and_retryable() {
    let t = temp();
    new_plain(&t.config, &t.keystore, "svc", false).expect("new");
    let mut configured = service(&t, "svc");
    configured.enabled = true;
    identity::prepare_all(None, &t.keystore, &[configured]);
    let address = address_of(&t, "svc");
    let nick = store::nickname("svc").expect("nickname");
    store::inject_cleanup_fault(Some("entry"));

    let pending = match new_plain(&t.config, &t.keystore, "svc", true) {
        Err(KeysError::CommittedCleanupPending(pending)) => pending,
        other => panic!("expected entry cleanup failure, got {other:?}"),
    };
    let committed = address_of(&t, "svc");
    assert_eq!(pending.address(), address);
    assert_ne!(committed, address);
    assert!(store::identity_file(&t.keystore, &nick).is_some());

    ops::retry_committed_cleanup(&t.keystore, &pending).expect("retry cleanup");
    assert_eq!(address_of(&t, "svc"), committed);
    assert!(store::identity_file(&t.keystore, &nick).is_none());
}

#[test]
fn committed_cleanup_partial_deletion_is_typed_and_retryable() {
    let t = temp();
    let address = new_plain(&t.config, &t.keystore, "svc", false)
        .expect("new")
        .address;
    let mut configured = service(&t, "svc");
    configured.enabled = true;
    identity::prepare_all(None, &t.keystore, &[configured]);
    let nick = store::nickname("svc").expect("nickname");
    let identity_filename = store::identity_file(&t.keystore, &nick)
        .expect("stored identity file")
        .file_name()
        .expect("identity filename")
        .to_owned();
    let sentinel = t.keystore.join("hss/svc/sentinel");
    std::fs::write(&sentinel, b"keep until retry").expect("sentinel");
    store::inject_cleanup_fault(Some("partial_removal"));

    let error = ops::remove_service(&t.config, &t.keystore, "svc")
        .expect_err("post-publication cleanup fault");
    let pending = match error {
        KeysError::CommittedCleanupPending(pending) => pending,
        other => panic!("unexpected error: {other}"),
    };
    assert_eq!(pending.address(), address);
    assert!(stored(&t).is_empty());
    let quarantine = store::quarantine_path(&t.keystore, &nick, pending.address());
    assert!(!quarantine.join(&identity_filename).exists());
    assert!(quarantine.join("sentinel").exists());
    assert!(!t.keystore.join("hss/svc").exists());

    ops::retry_committed_cleanup(&t.keystore, &pending).expect("retry cleanup");
    assert!(!quarantine.exists());
    assert!(quarantine.parent().expect("quarantine parent").is_dir());
}

#[test]
fn committed_cleanup_retry_does_not_remove_a_newer_identity() {
    let t = temp();
    let old = new_plain(&t.config, &t.keystore, "svc", false).expect("old");
    let old_address = old.address;
    let mut configured = service(&t, "svc");
    configured.enabled = true;
    identity::prepare_all(None, &t.keystore, &[configured]);
    let nick = store::nickname("svc").expect("nickname");
    let sentinel = t.keystore.join("hss/svc/sentinel");
    std::fs::write(&sentinel, b"keep until stale retry").expect("sentinel");
    store::inject_cleanup_fault(Some("directory"));
    let pending = match new_plain(&t.config, &t.keystore, "svc", true) {
        Err(KeysError::CommittedCleanupPending(pending)) => pending,
        other => panic!("expected committed cleanup pending, got {other:?}"),
    };
    let committed = address_of(&t, "svc");
    let committed_disk = std::fs::read(Config::onion_path(&t.config)).expect("committed disk");
    assert_eq!(pending.address(), old_address);
    assert_ne!(committed, old_address);
    let quarantine = store::quarantine_path(&t.keystore, &nick, pending.address());
    assert!(!quarantine.exists());
    assert!(sentinel.exists());

    store::inject_cleanup_fault(Some("partial_removal"));
    let partial = ops::retry_committed_cleanup(&t.keystore, &pending)
        .expect_err("partial cleanup remains pending");
    assert!(matches!(partial, KeysError::CommittedCleanupPending(_)));
    assert!(!t.keystore.join("hss/svc").exists());
    assert!(quarantine.join("sentinel").exists());
    assert!(store::identity_file(&t.keystore, &nick).is_none());

    let mgr = store::open(&t.keystore).expect("keystore");
    let newer_key = store::generate(&mgr, &nick, true).expect("newer stored identity");
    let newer_address = store::address_of(&newer_key);
    assert_ne!(newer_address, old_address);

    ops::retry_committed_cleanup(&t.keystore, &pending).expect("original retry removes quarantine");
    assert_eq!(
        store::address(&mgr, &nick).expect("address").as_deref(),
        Some(newer_address.as_str())
    );
    assert!(store::identity_file(&t.keystore, &nick).is_some());
    assert!(!quarantine.exists());
    assert!(!sentinel.exists());
    assert_eq!(
        std::fs::read(Config::onion_path(&t.config)).expect("committed disk unchanged"),
        committed_disk
    );
}

#[test]
fn mismatched_empty_keystore_cannot_retry_committed_cleanup() {
    let t = temp();
    let old_address = new_plain(&t.config, &t.keystore, "svc", false)
        .expect("new")
        .address;
    let mut configured = service(&t, "svc");
    configured.enabled = true;
    identity::prepare_all(None, &t.keystore, &[configured]);
    let nick = store::nickname("svc").expect("nickname");
    let sentinel = t.keystore.join("hss/svc/sentinel");
    std::fs::write(&sentinel, b"keep until retry").expect("sentinel");
    store::inject_cleanup_fault(Some("directory"));
    let pending = match ops::remove_service(&t.config, &t.keystore, "svc") {
        Err(KeysError::CommittedCleanupPending(pending)) => pending,
        other => panic!("expected committed cleanup pending, got {other:?}"),
    };
    assert_eq!(pending.address(), old_address);

    let keystore_b = t.dir.path().join("empty-keystore-b");
    std::fs::create_dir_all(&keystore_b).expect("create empty keystore B");
    let committed_disk = std::fs::read(Config::onion_path(&t.config)).expect("committed disk");
    let disk_before_b_retry = disk_snapshot(&t.keystore);
    assert!(ops::retry_committed_cleanup(&keystore_b, &pending).is_err());
    assert_eq!(disk_snapshot(&t.keystore), disk_before_b_retry);
    assert_eq!(
        std::fs::read(Config::onion_path(&t.config)).expect("committed disk unchanged"),
        committed_disk
    );

    let quarantine = store::quarantine_path(&t.keystore, &nick, pending.address());
    store::inject_cleanup_fault(Some("partial_removal"));
    let partial = ops::retry_committed_cleanup(&t.keystore, &pending)
        .expect_err("partial cleanup remains pending");
    assert!(matches!(partial, KeysError::CommittedCleanupPending(_)));
    assert!(!t.keystore.join("hss/svc").exists());
    assert!(quarantine.join("sentinel").exists());
    let disk_before_second_b_retry = disk_snapshot(&t.keystore);
    assert!(ops::retry_committed_cleanup(&keystore_b, &pending).is_err());
    assert_eq!(disk_snapshot(&t.keystore), disk_before_second_b_retry);
    assert_eq!(
        std::fs::read(Config::onion_path(&t.config)).expect("committed disk unchanged"),
        committed_disk
    );

    ops::retry_committed_cleanup(&t.keystore, &pending).expect("correct retry");
    assert!(!quarantine.exists());
    assert!(!sentinel.exists());
    assert_eq!(
        std::fs::read(Config::onion_path(&t.config)).expect("committed disk unchanged"),
        committed_disk
    );
}

#[test]
fn committed_cleanup_retry_does_not_remove_newer_identity_after_directory_error() {
    let t = temp();
    let old = new_plain(&t.config, &t.keystore, "svc", false).expect("old");
    let old_address = old.address;
    let mut configured = service(&t, "svc");
    configured.enabled = true;
    identity::prepare_all(None, &t.keystore, &[configured]);
    let nick = store::nickname("svc").expect("nickname");
    store::inject_cleanup_fault(Some("directory"));

    let pending = match ops::remove_service(&t.config, &t.keystore, "svc") {
        Err(KeysError::CommittedCleanupPending(pending)) => pending,
        other => panic!("expected committed cleanup pending, got {other:?}"),
    };
    assert_eq!(pending.address(), old_address);
    let quarantine = store::quarantine_path(&t.keystore, &nick, pending.address());
    assert!(!quarantine.exists());

    let mgr = store::open(&t.keystore).expect("keystore");
    let newer_key = store::generate(&mgr, &nick, true).expect("newer stored identity");
    let newer_address = store::address_of(&newer_key);

    ops::retry_committed_cleanup(&t.keystore, &pending).expect("stale retry is safe");
    assert_eq!(
        store::address(&mgr, &nick).expect("address").as_deref(),
        Some(newer_address.as_str())
    );
    assert!(store::identity_file(&t.keystore, &nick).is_some());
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

#[test]
fn leftover_quarantine_does_not_hide_a_restored_identity() {
    let t = temp();
    new_plain(&t.config, &t.keystore, "svc", false).expect("new");
    let saved = service(&t, "svc");
    let mut configured = saved.clone();
    configured.enabled = true;
    identity::prepare_all(None, &t.keystore, &[configured.clone()]);
    let nick = store::nickname("svc").expect("nickname");
    std::fs::write(t.keystore.join("hss/svc/sentinel"), b"left over").expect("sentinel");
    store::inject_cleanup_fault(Some("partial_removal"));
    let pending = match ops::remove_service(&t.config, &t.keystore, "svc") {
        Err(KeysError::CommittedCleanupPending(pending)) => pending,
        other => panic!("expected committed cleanup pending, got {other:?}"),
    };
    let quarantine = store::quarantine_path(&t.keystore, &nick, pending.address());
    assert!(quarantine.exists());

    Config::update_onion_services(&t.config, |services| {
        services.push(saved);
        Ok(true)
    })
    .expect("restore the service");
    identity::prepare_all(None, &t.keystore, &[configured]);
    assert!(store::identity_file(&t.keystore, &nick).is_some());

    ops::remove_service(&t.config, &t.keystore, "svc").expect("remove again");
    assert!(store::identity_file(&t.keystore, &nick).is_none());
    assert!(!t.keystore.join("hss/svc").exists());
    assert!(!quarantine.exists());
}

#[test]
fn a_trailing_separator_takes_the_same_keystore_lock() {
    let t = temp();
    std::fs::create_dir_all(&t.keystore).expect("keystore");
    let _held = store::lock(&t.keystore).expect("lock");
    let spelled = t.keystore.join("");
    assert!(store::lock_with(&spelled, std::time::Duration::ZERO).is_err());
}
