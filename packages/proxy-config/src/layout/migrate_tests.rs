use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use super::{migrate_config, MigrationOutcome, BACKUP_LINK_FAULT, MIGRATE_FAULT, PREFLIGHT};
use crate::bridges_file::{HEADER as BRIDGES_HEADER, OLD_HEADER as BRIDGES_OLD_HEADER};
use crate::onion_file::{HEADER as ONION_HEADER, OLD_HEADER as ONION_OLD_HEADER};
use crate::Config;

const LINE_A: &str =
    "obfs4 1.2.3.4:80 ABCDEF0123456789ABCDEF0123456789ABCDEF01 cert=ZZZ iat-mode=0";
const LINE_B: &str =
    "obfs4 5.6.7.8:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=YYY iat-mode=0";

fn tmp_dir(tag: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "tor-socks5-migrate-{}-{}-{tag}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// A config as the previous version wrote it: bridges inline (dotted keys,
/// reopened prefix) and single-mask overrides.
fn old_config() -> String {
    format!(
        "listen: 127.0.0.1:1080\n\
         bridges.lines: [\n\t{LINE_A}\n\t{LINE_B}\n]\n\
         bridges.min_alive: 12\n\
         bridges.sources: [\n\t{{\n\t\tlabel: mine\n\t\turl: https://x.example/a\n\t}}\n]\n\
         dns_server.enabled: true\n\
         dns_server.overrides: [\n\
         \t{{\n\t\tpattern: *.ru\n\t\tresolver: system\n\t\tserver: \n\t}}\n\
         \t{{\n\t\tpattern: ns.lan\n\t\tresolver: dns\n\t\tserver: 192.0.2.53:53\n\t}}\n\
         ]\n"
    )
}

fn migrated(outcome: MigrationOutcome) -> super::MigrationReport {
    match outcome {
        MigrationOutcome::Migrated(report) => report,
        MigrationOutcome::AlreadyCurrent => panic!("expected a migration"),
    }
}

fn file_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| !name.ends_with(".lock"))
        .collect();
    names.sort();
    names
}

/// Replaces the generated header of `file` with `old_header`, as a file the
/// previous version would have written.
fn with_old_header(file: &str, new_header: &str, old_header: &str) -> String {
    match file.strip_prefix(new_header) {
        Some(body) => format!("{old_header}{body}"),
        None => panic!("{file} does not start with the generated header"),
    }
}

/// An old-header sibling file with the same body is a safe resume of an
/// interrupted migration: the bridges file is kept (rewritten with the new
/// header) and the migration completes.
#[test]
fn an_old_header_bridges_file_with_the_same_body_is_resumed() {
    let dir = tmp_dir("bridges-old-resume");
    let path = dir.join("tor-socks5.ktav");
    fs::write(&path, old_config()).unwrap();
    migrated(migrate_config(&path).unwrap());
    let body = fs::read_to_string(Config::bridges_path(&path)).unwrap();
    fs::write(
        Config::bridges_path(&path),
        with_old_header(&body, BRIDGES_HEADER, BRIDGES_OLD_HEADER),
    )
    .unwrap();

    // The main config is back in the old layout: the previous run died
    // between the two writes.
    fs::write(&path, old_config()).unwrap();
    let report = migrated(migrate_config(&path).unwrap());

    assert_eq!(report.bridge_lines, 2);
    assert_eq!(report.bridges_file, Some(Config::bridges_path(&path)));
    let pool = fs::read_to_string(Config::bridges_path(&path)).unwrap();
    assert_eq!(pool, body, "the same file is kept as it is");
    assert!(Config::from_file(&path).is_ok());
    let _ = fs::remove_dir_all(&dir);
}

/// An old-header sibling file with a different body is still a conflict:
/// the migration stops and nothing is written.
#[test]
fn an_old_header_bridges_file_with_a_changed_body_still_conflicts() {
    let dir = tmp_dir("bridges-old-conflict");
    let path = dir.join("tor-socks5.ktav");
    fs::write(&path, old_config()).unwrap();
    fs::write(
        Config::bridges_path(&path),
        format!("{BRIDGES_OLD_HEADER}min_alive: 99\n"),
    )
    .unwrap();
    let names = file_names(&dir);

    let error = migrate_config(&path).unwrap_err().to_string();
    assert!(error.contains("already exists and differs"), "{error}");
    assert_eq!(file_names(&dir), names, "no backup was made");
    assert_eq!(fs::read_to_string(&path).unwrap(), old_config());
    assert_eq!(
        fs::read_to_string(Config::bridges_path(&path)).unwrap(),
        format!("{BRIDGES_OLD_HEADER}min_alive: 99\n")
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn moves_the_pool_out_and_rewrites_the_masks() {
    let dir = tmp_dir("full");
    let path = dir.join("tor-socks5.ktav");
    fs::write(&path, old_config()).unwrap();
    assert!(Config::from_file(&path).is_err());

    let report = migrated(migrate_config(&path).unwrap());
    assert_eq!(report.bridge_lines, 2);
    assert_eq!(report.bridge_sources, 1);
    assert_eq!(report.masks_converted, 2);
    assert_eq!(report.bridges_file, Some(Config::bridges_path(&path)));
    assert_eq!(fs::read_to_string(&report.backup).unwrap(), old_config());

    let config = Config::from_file(&path).unwrap();
    assert_eq!(
        config.bridges.lines,
        vec![LINE_A.to_owned(), LINE_B.to_owned()]
    );
    assert_eq!(config.bridges.min_alive, 12);
    assert_eq!(config.bridges.sources.len(), 1);
    assert_eq!(config.bridges.sources[0].url, "https://x.example/a");
    assert_eq!(config.listen, vec!["127.0.0.1:1080"]);
    assert!(config.dns_server.enabled);
    assert_eq!(config.dns_server.overrides[0].patterns, ["*.ru"]);
    assert_eq!(config.dns_server.overrides[1].patterns, ["ns.lan"]);
    assert_eq!(config.dns_server.overrides[1].server, "192.0.2.53:53");

    let main = fs::read_to_string(&path).unwrap();
    assert!(
        !main.contains("bridges") && !main.contains(LINE_A),
        "{main}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn migration_holds_onion_lock_while_concurrent_update_waits() {
    use std::sync::{mpsc, Arc, Mutex};

    let dir = tmp_dir("onion-update-barrier");
    let path = dir.join("tor-socks5.ktav");
    let old = format!("{}{}", old_config(), ONION_SECTION);
    fs::write(&path, &old).unwrap();
    let (probe_tx, probe_rx) = mpsc::channel();
    let writer = Arc::new(Mutex::new(None));
    let writer_in_hook = Arc::clone(&writer);
    let path_for_writer = path.clone();

    PREFLIGHT.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(move || {
            let handle = std::thread::spawn(move || {
                crate::onion_file::set_writer_lock_probe(Some(probe_tx));
                Config::update_onion_services(&path_for_writer, |services| {
                    let web = services
                        .iter_mut()
                        .find(|service| service.nickname == "web")
                        .expect("the migrated web service is present");
                    assert_eq!(web.ports[0].target, "127.0.0.1:8080");
                    web.ports[0].target = "127.0.0.1:9090".to_owned();
                    Ok(())
                })
            });
            assert!(
                probe_rx.recv().expect("writer bypassed the lock helper"),
                "migration should hold onion lock"
            );
            *writer_in_hook.lock().unwrap() = Some(handle);
        }));
    });

    let report = migrated(migrate_config(&path).unwrap());
    let update = writer.lock().unwrap().take().unwrap().join().unwrap();
    update.unwrap();
    assert_eq!(report.onion_services, 2);
    let onion_file = fs::read_to_string(Config::onion_path(&path)).unwrap();
    assert!(onion_file.contains("80=127.0.0.1:9090"), "{onion_file}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn public_onion_replacement_waits_for_migration_lock() {
    use std::sync::{mpsc, Arc, Mutex};

    let dir = tmp_dir("onion-replace-barrier");
    let path = dir.join("tor-socks5.ktav");
    let old = format!("{}{}", old_config(), ONION_SECTION);
    fs::write(&path, &old).unwrap();
    let (probe_tx, probe_rx) = mpsc::channel();
    let writer = Arc::new(Mutex::new(None));
    let writer_in_hook = Arc::clone(&writer);
    let path_for_writer = path.clone();

    PREFLIGHT.with(|slot| {
        *slot.borrow_mut() = Some(Box::new(move || {
            let handle = std::thread::spawn(move || {
                crate::onion_file::set_writer_lock_probe(Some(probe_tx));
                Config::write_onion_services(&path_for_writer, &[])
            });
            assert!(
                probe_rx.recv().expect("writer bypassed the lock helper"),
                "migration should hold onion lock"
            );
            *writer_in_hook.lock().unwrap() = Some(handle);
        }));
    });

    let report = migrated(migrate_config(&path).unwrap());
    let replacement = writer.lock().unwrap().take().unwrap().join().unwrap();
    replacement.unwrap();
    assert_eq!(report.onion_services, 2);
    assert!(Config::read_onion_services(&path).unwrap().is_empty());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn backup_stage_failures_leave_original_and_remove_stage() {
    for point in ["backup-partial", "backup-sync", "backup-publication"] {
        let dir = tmp_dir(point);
        let path = dir.join("tor-socks5.ktav");
        let old = old_config();
        fs::write(&path, &old).unwrap();
        MIGRATE_FAULT.with(|slot| slot.set(Some(point)));
        let error = migrate_config(&path).unwrap_err().to_string();
        MIGRATE_FAULT.with(|slot| slot.set(None));
        if point == "backup-publication" {
            let numbered_backup = dir.join("tor-socks5.ktav.bak-1");
            assert!(
                error.contains(numbered_backup.to_string_lossy().as_ref()),
                "{error}"
            );
        } else {
            assert!(error.contains(point), "{error}");
        }
        assert_eq!(fs::read(&path).unwrap(), old.as_bytes());
        assert_eq!(file_names(&dir), ["tor-socks5.ktav"]);
        migrated(migrate_config(&path).unwrap());
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn publication_failures_preserve_exact_completed_files_and_retry() {
    let old = format!("{}{}", old_config(), ONION_SECTION);
    for point in [
        "bridges-publication",
        "onion-publication",
        "main-publication",
    ] {
        let dir = tmp_dir(point);
        let path = dir.join("tor-socks5.ktav");
        fs::write(&path, &old).unwrap();
        MIGRATE_FAULT.with(|slot| slot.set(Some(point)));
        let error = migrate_config(&path).unwrap_err().to_string();
        MIGRATE_FAULT.with(|slot| slot.set(None));
        let backup = dir.join("tor-socks5.ktav.bak-1");
        assert!(error.contains(backup.to_string_lossy().as_ref()), "{error}");
        assert_eq!(fs::read(&backup).unwrap(), old.as_bytes());
        assert_eq!(
            fs::read(&path).unwrap(),
            old.as_bytes(),
            "main untouched on {point}"
        );
        let bridges = Config::bridges_path(&path);
        let onion = Config::onion_path(&path);
        if point == "bridges-publication" {
            assert!(!bridges.exists());
            assert!(!onion.exists());
        } else if point == "onion-publication" {
            assert!(bridges.exists());
            assert!(!onion.exists());
        } else {
            assert!(bridges.exists());
            assert!(onion.exists());
        }
        migrated(migrate_config(&path).unwrap());
        assert!(Config::from_file(&path).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn preflight_failure_does_not_create_backup_or_publish() {
    let dir = tmp_dir("preflight-fault");
    let path = dir.join("tor-socks5.ktav");
    let old = old_config();
    fs::write(&path, &old).unwrap();
    MIGRATE_FAULT.with(|slot| slot.set(Some("preflight")));
    assert!(migrate_config(&path).is_err());
    MIGRATE_FAULT.with(|slot| slot.set(None));
    assert_eq!(fs::read(&path).unwrap(), old.as_bytes());
    assert_eq!(file_names(&dir), ["tor-socks5.ktav"]);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_second_run_changes_nothing() {
    let dir = tmp_dir("again");
    let path = dir.join("tor-socks5.ktav");
    fs::write(&path, old_config()).unwrap();
    migrated(migrate_config(&path).unwrap());
    let names = file_names(&dir);
    let main = fs::read_to_string(&path).unwrap();
    let pool = fs::read_to_string(Config::bridges_path(&path)).unwrap();

    assert_eq!(
        migrate_config(&path).unwrap(),
        MigrationOutcome::AlreadyCurrent
    );

    assert_eq!(file_names(&dir), names, "no new backup, no new file");
    assert_eq!(fs::read_to_string(&path).unwrap(), main);
    assert_eq!(
        fs::read_to_string(Config::bridges_path(&path)).unwrap(),
        pool
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_config_in_the_current_layout_is_left_alone() {
    let dir = tmp_dir("current");
    let path = dir.join("tor-socks5.ktav");
    Config::default().write(&path).unwrap();
    let names = file_names(&dir);
    assert_eq!(
        migrate_config(&path).unwrap(),
        MigrationOutcome::AlreadyCurrent
    );
    assert_eq!(file_names(&dir), names);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn masks_only_config_creates_no_bridges_file() {
    let dir = tmp_dir("masks");
    let path = dir.join("tor-socks5.ktav");
    fs::write(
        &path,
        "dns_server.overrides: [\n\t{\n\t\tpattern: *.ru\n\t\tresolver: system\n\t\tserver: \n\t}\n]\n",
    )
    .unwrap();
    let report = migrated(migrate_config(&path).unwrap());
    assert_eq!(report.bridges_file, None);
    assert_eq!(report.masks_converted, 1);
    assert!(!Config::bridges_path(&path).exists());
    let config = Config::from_file(&path).unwrap();
    assert_eq!(config.dns_server.overrides[0].patterns, ["*.ru"]);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn bridges_only_config_keeps_the_rest_intact() {
    let dir = tmp_dir("pool");
    let path = dir.join("tor-socks5.ktav");
    fs::write(
        &path,
        format!("listen: 127.0.0.1:2080\nbridges.lines: [\n\t{LINE_A}\n]\n"),
    )
    .unwrap();
    let report = migrated(migrate_config(&path).unwrap());
    assert_eq!(report.masks_converted, 0);
    let config = Config::from_file(&path).unwrap();
    assert_eq!(config.listen, vec!["127.0.0.1:2080"]);
    assert_eq!(config.bridges.lines, vec![LINE_A.to_owned()]);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn an_existing_different_bridges_file_stops_the_migration_untouched() {
    let dir = tmp_dir("conflict");
    let path = dir.join("tor-socks5.ktav");
    fs::write(&path, old_config()).unwrap();
    fs::write(Config::bridges_path(&path), "min_alive: 99\n").unwrap();
    let names = file_names(&dir);

    let error = migrate_config(&path).unwrap_err().to_string();
    assert!(error.contains("already exists and differs"), "{error}");
    assert_eq!(file_names(&dir), names, "no backup was made");
    assert_eq!(fs::read_to_string(&path).unwrap(), old_config());
    assert_eq!(
        fs::read_to_string(Config::bridges_path(&path)).unwrap(),
        "min_alive: 99\n"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_run_that_stopped_after_the_bridges_file_can_be_repeated() {
    let dir = tmp_dir("resume");
    let path = dir.join("tor-socks5.ktav");
    fs::write(&path, old_config()).unwrap();
    // First attempt; then put the old main config back, as if the process had
    // died between the two writes.
    migrated(migrate_config(&path).unwrap());
    fs::write(&path, old_config()).unwrap();

    let report = migrated(migrate_config(&path).unwrap());
    assert_eq!(report.bridge_lines, 2);
    assert!(Config::from_file(&path).is_ok());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn an_invalid_section_writes_nothing() {
    let dir = tmp_dir("invalid");
    let path = dir.join("tor-socks5.ktav");
    let text = "listen: 127.0.0.1:1080\nbridges.bogus_key: 1\n";
    fs::write(&path, text).unwrap();
    let names = file_names(&dir);

    let error = format!("{:#}", migrate_config(&path).unwrap_err());
    assert!(error.contains("does not match the schema"), "{error}");
    assert_eq!(file_names(&dir), names);
    assert_eq!(fs::read_to_string(&path).unwrap(), text);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn both_mask_keys_in_one_entry_are_refused() {
    let dir = tmp_dir("both");
    let path = dir.join("tor-socks5.ktav");
    let text = "dns_server.overrides: [\n\t{\n\t\tpattern: *.ru\n\t\tpatterns: [\n\t\t\t*.su\n\t\t]\n\t\tresolver: system\n\t\tserver: \n\t}\n]\n";
    fs::write(&path, text).unwrap();
    let error = migrate_config(&path).unwrap_err().to_string();
    assert!(error.contains("both `pattern` and `patterns`"), "{error}");
    assert_eq!(fs::read_to_string(&path).unwrap(), text);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn backups_never_overwrite_each_other() {
    let dir = tmp_dir("backups");
    let path = dir.join("tor-socks5.ktav");
    fs::write(&path, old_config()).unwrap();
    fs::write(dir.join("tor-socks5.ktav.bak-1"), "earlier backup").unwrap();

    let report = migrated(migrate_config(&path).unwrap());
    assert_eq!(report.backup, dir.join("tor-socks5.ktav.bak-2"));
    assert_eq!(
        fs::read_to_string(dir.join("tor-socks5.ktav.bak-1")).unwrap(),
        "earlier backup"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&report.backup).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "the backup is private");
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn hard_link_failure_copies_the_backup() {
    use std::io::ErrorKind;
    for kind in [ErrorKind::Unsupported, ErrorKind::PermissionDenied] {
        let dir = tmp_dir("link-fallback");
        let path = dir.join("tor-socks5.ktav");
        let old = old_config();
        fs::write(&path, &old).unwrap();
        BACKUP_LINK_FAULT.with(|slot| slot.set(Some(kind)));
        let result = migrate_config(&path);
        BACKUP_LINK_FAULT.with(|slot| slot.set(None));
        let report = migrated(result.unwrap());
        assert_eq!(report.backup, dir.join("tor-socks5.ktav.bak-1"));
        assert_eq!(fs::read_to_string(&report.backup).unwrap(), old);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&report.backup).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "the backup is private");
        }
        let names = file_names(&dir);
        assert!(
            names.iter().all(|name| !name.contains(".bak-stage-")),
            "{names:?}"
        );
        assert!(Config::from_file(&path).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn hard_link_failure_skips_existing_backup_names() {
    let dir = tmp_dir("link-fallback-next");
    let path = dir.join("tor-socks5.ktav");
    let old = old_config();
    fs::write(&path, &old).unwrap();
    fs::write(dir.join("tor-socks5.ktav.bak-1"), "earlier backup").unwrap();
    BACKUP_LINK_FAULT.with(|slot| slot.set(Some(std::io::ErrorKind::Unsupported)));
    let result = migrate_config(&path);
    BACKUP_LINK_FAULT.with(|slot| slot.set(None));
    let report = migrated(result.unwrap());
    assert_eq!(report.backup, dir.join("tor-socks5.ktav.bak-2"));
    assert_eq!(fs::read_to_string(&report.backup).unwrap(), old);
    assert_eq!(
        fs::read_to_string(dir.join("tor-socks5.ktav.bak-1")).unwrap(),
        "earlier backup"
    );
    let names = file_names(&dir);
    assert!(
        names.iter().all(|name| !name.contains(".bak-stage-")),
        "{names:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn failed_backup_copy_removes_the_partial_file_and_stage() {
    for point in ["backup-copy-partial", "backup-copy-sync"] {
        let dir = tmp_dir(point);
        let path = dir.join("tor-socks5.ktav");
        let old = old_config();
        fs::write(&path, &old).unwrap();
        BACKUP_LINK_FAULT.with(|slot| slot.set(Some(std::io::ErrorKind::Unsupported)));
        MIGRATE_FAULT.with(|slot| slot.set(Some(point)));
        let result = migrate_config(&path);
        MIGRATE_FAULT.with(|slot| slot.set(None));
        BACKUP_LINK_FAULT.with(|slot| slot.set(None));
        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains(point), "{error}");
        assert!(error.contains("tor-socks5.ktav.bak-1"), "{error}");
        assert_eq!(fs::read(&path).unwrap(), old.as_bytes());
        assert_eq!(file_names(&dir), ["tor-socks5.ktav"]);
        let _ = fs::remove_dir_all(&dir);
    }
}

/// The migrated main file keeps the section header comment that the old
/// dotted layout carried, and the backup preserves the original text.
#[test]
fn migrated_main_keeps_the_header_comment_and_the_backup_holds_the_old_text() {
    let dir = tmp_dir("comments");
    let path = dir.join("tor-socks5.ktav");
    let old = format!("## my settings\n{}", old_config());
    fs::write(&path, &old).unwrap();

    let report = migrated(migrate_config(&path).unwrap());
    assert_eq!(
        fs::read_to_string(&report.backup).unwrap(),
        old,
        "the backup holds the original text"
    );

    let main = fs::read_to_string(&path).unwrap();
    assert!(main.contains("## my settings"), "{main}");
    // The rewritten main must parse to the same document the migrated
    // config holds — in particular, no key may end up commented out.
    let config = Config::from_file(&path).unwrap();
    assert_eq!(
        ktav::parse(&main).unwrap(),
        ktav::parse(&ktav::to_string(&config).unwrap()).unwrap(),
        "{main}"
    );
    let _ = fs::remove_dir_all(&dir);
}

const ONION_SECTION: &str = "onion_services: [\n\
     \t{\n\t\tnickname: web\n\t\tports: [ 80=127.0.0.1:8080 ]\n\t}\n\
     \t{\n\t\tnickname: off\n\t\tenabled: false\n\t\tports: [ 25=127.0.0.1:2525 ]\n\t}\n\
     ]\n";

#[test]
fn moves_the_onion_services_into_their_own_file() {
    let dir = tmp_dir("onion");
    let path = dir.join("tor-socks5.ktav");
    fs::write(&path, format!("listen: 127.0.0.1:1080\n{ONION_SECTION}")).unwrap();
    assert!(Config::from_file(&path).is_err());

    let report = migrated(migrate_config(&path).unwrap());
    assert_eq!(report.onion_services, 2);
    assert_eq!(report.onion_file, Some(Config::onion_path(&path)));
    assert_eq!(report.bridges_file, None);

    let config = Config::from_file(&path).unwrap();
    let names: Vec<(&str, bool)> = config
        .onion_services
        .iter()
        .map(|service| (service.nickname.as_str(), service.enabled))
        .collect();
    assert_eq!(names, [("web", true), ("off", false)]);
    assert_eq!(config.onion_services[0].ports[0].target, "127.0.0.1:8080");
    // Keys and addresses are filled in at the first start of the service.
    assert!(config
        .onion_services
        .iter()
        .all(|s| s.key.is_none() && s.address.is_none()));
    assert!(!fs::read_to_string(&path)
        .unwrap()
        .contains("onion_services"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn an_existing_onion_file_is_never_overwritten_by_the_migration() {
    let dir = tmp_dir("onion-exists");
    let path = dir.join("tor-socks5.ktav");
    let old = format!("listen: 127.0.0.1:1080\n{ONION_SECTION}");
    fs::write(&path, &old).unwrap();
    let existing = "services: []\n";
    fs::write(Config::onion_path(&path), existing).unwrap();

    let error = migrate_config(&path).unwrap_err().to_string();
    assert!(error.contains("already exists"), "{error}");
    assert_eq!(
        fs::read_to_string(&path).unwrap(),
        old,
        "main config untouched"
    );
    assert_eq!(
        fs::read_to_string(Config::onion_path(&path)).unwrap(),
        existing
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn an_invalid_onion_section_stops_the_migration_before_any_write() {
    let dir = tmp_dir("onion-invalid");
    let path = dir.join("tor-socks5.ktav");
    let old = "listen: 127.0.0.1:1080\nonion_services: [\n\
               \t{\n\t\tnickname: web\n\t\tports: []\n\t}\n]\n";
    fs::write(&path, old).unwrap();
    let error = format!("{:#}", migrate_config(&path).unwrap_err());
    assert!(error.contains("onion_services"), "{error}");
    assert_eq!(fs::read_to_string(&path).unwrap(), old);
    assert!(!Config::onion_path(&path).exists());
    let _ = fs::remove_dir_all(&dir);
}

/// An old-header onion file with the same services body is a safe resume.
#[test]
fn an_old_header_onion_file_with_the_same_body_is_resumed() {
    let dir = tmp_dir("onion-old-resume");
    let path = dir.join("tor-socks5.ktav");
    let old = format!("listen: 127.0.0.1:1080\n{ONION_SECTION}");
    fs::write(&path, &old).unwrap();
    migrated(migrate_config(&path).unwrap());
    let body = fs::read_to_string(Config::onion_path(&path)).unwrap();
    fs::write(
        Config::onion_path(&path),
        with_old_header(&body, ONION_HEADER, ONION_OLD_HEADER),
    )
    .unwrap();

    fs::write(&path, &old).unwrap();
    let report = migrated(migrate_config(&path).unwrap());

    assert_eq!(report.onion_services, 2);
    let file = fs::read_to_string(Config::onion_path(&path)).unwrap();
    assert_eq!(file, body, "the same file is kept as it is");
    assert!(!fs::read_to_string(&path)
        .unwrap()
        .contains("onion_services"));
    let _ = fs::remove_dir_all(&dir);
}

/// An old-header onion file with a different services body is a conflict.
#[test]
fn an_old_header_onion_file_with_a_changed_body_still_conflicts() {
    let dir = tmp_dir("onion-old-conflict");
    let path = dir.join("tor-socks5.ktav");
    let old = format!("listen: 127.0.0.1:1080\n{ONION_SECTION}");
    fs::write(&path, &old).unwrap();
    let existing = format!("{ONION_OLD_HEADER}services: []\n");
    fs::write(Config::onion_path(&path), &existing).unwrap();
    let names = file_names(&dir);

    let error = migrate_config(&path).unwrap_err().to_string();
    assert!(error.contains("already exists"), "{error}");
    assert_eq!(file_names(&dir), names);
    assert_eq!(fs::read_to_string(&path).unwrap(), old);
    assert_eq!(
        fs::read_to_string(Config::onion_path(&path)).unwrap(),
        existing
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn an_onion_file_from_an_interrupted_run_is_resumed() {
    let dir = tmp_dir("onion-resume");
    let path = dir.join("tor-socks5.ktav");
    let old = format!("listen: 127.0.0.1:1080\n{ONION_SECTION}");
    fs::write(&path, &old).unwrap();
    migrated(migrate_config(&path).unwrap());
    let onion_file = fs::read_to_string(Config::onion_path(&path)).unwrap();

    // The main config is back in the old layout: the first run is taken to
    // have died after writing the onion file and before the main config.
    fs::write(&path, &old).unwrap();
    let report = migrated(migrate_config(&path).unwrap());

    assert_eq!(report.onion_services, 2);
    assert_eq!(
        fs::read_to_string(Config::onion_path(&path)).unwrap(),
        onion_file,
        "the same file is kept as it is"
    );
    assert!(!fs::read_to_string(&path)
        .unwrap()
        .contains("onion_services"));
    let _ = fs::remove_dir_all(&dir);
}
