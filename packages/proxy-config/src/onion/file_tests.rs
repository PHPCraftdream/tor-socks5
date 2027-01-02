use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::{Config, IdentityKey, OnionServiceEntry, OnionServicePort};

fn tmp_dir(tag: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "tor-socks5-onion-file-{}-{}-{tag}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn address(fill: char) -> String {
    format!("{}.onion", fill.to_string().repeat(56))
}

fn entry(nickname: &str, address: Option<String>, key: Option<&str>) -> OnionServiceEntry {
    OnionServiceEntry {
        nickname: nickname.to_owned(),
        enabled: true,
        address,
        key: key.map(|key| IdentityKey::new(key).unwrap()),
        circuit_hops: 4,
        bridge_group: None,
        bridges: None,
        ports: vec![OnionServicePort {
            onion_port: 80,
            target: "127.0.0.1:8080".to_owned(),
        }],
    }
}

#[test]
fn onion_path_uses_config_dir_and_stem() {
    let path = Config::onion_path(std::path::Path::new("some/dir/node.ktav"));
    assert_eq!(
        path,
        std::path::Path::new("some/dir").join("node.onion.ktav")
    );
    assert_eq!(
        Config::onion_path(std::path::Path::new("tor-socks5.ktav")),
        std::path::Path::new("").join("tor-socks5.onion.ktav")
    );
}

#[test]
fn a_missing_file_means_no_services() {
    let dir = tmp_dir("missing");
    let path = dir.join("tor-socks5.ktav");
    fs::write(&path, "listen: 127.0.0.1:1080\n").unwrap();
    let config = Config::load_with_override(Some(&path))
        .unwrap()
        .into_config();
    assert!(config.onion_services.is_empty());
    assert!(!Config::onion_path(&path).exists());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn services_roundtrip_with_key_and_address_through_the_file() {
    let dir = tmp_dir("roundtrip");
    let path = dir.join("tor-socks5.ktav");
    fs::write(&path, "listen: 127.0.0.1:1080\n").unwrap();
    let services = vec![
        entry("web", Some(address('a')), Some("c2VjcmV0")),
        entry("api", None, None),
    ];
    Config::write_onion_services(&path, &services).unwrap();

    let text = fs::read_to_string(Config::onion_path(&path)).unwrap();
    assert!(text.contains("key: c2VjcmV0"), "{text}");
    assert!(
        text.contains(&format!("address: {}", address('a'))),
        "{text}"
    );
    let config = Config::load_with_override(Some(&path))
        .unwrap()
        .into_config();
    assert_eq!(config.onion_services, services);
    let _ = fs::remove_dir_all(&dir);
}

fn loaded_snapshot_marks_the_onion_snapshot_loaded_and_clear_saves_it(create_default: bool) {
    let tag = if create_default {
        "create-default-loaded-empty"
    } else {
        "from-file-loaded-empty"
    };
    let dir = tmp_dir(tag);
    let path = dir.join("tor-socks5.ktav");
    let mut service = entry("web", None, None);
    service.enabled = true;
    let services = [service];
    Config::write_onion_services(&path, &services).unwrap();
    with_note(&path, "keep this operator comment");

    if !create_default {
        fs::write(&path, "listen: 127.0.0.1:1080\n").unwrap();
    }
    let mut config = if create_default {
        Config::create_default(&path)
    } else {
        Config::from_file(&path)
    }
    .unwrap();
    assert_eq!(config.onion_services, services);
    assert!(config.onion_services[0].enabled);
    config.onion_services.clear();
    config.write(&path).unwrap();

    let reloaded = Config::from_file(&path).unwrap();
    assert!(reloaded.onion_services.is_empty());
    let text = fs::read_to_string(Config::onion_path(&path)).unwrap();
    assert!(text.contains("## keep this operator comment"), "{text}");
    assert!(!text.contains("nickname: web"), "{text}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn create_default_marks_the_onion_snapshot_loaded_and_clear_saves_it() {
    loaded_snapshot_marks_the_onion_snapshot_loaded_and_clear_saves_it(true);
}

#[test]
fn from_file_marks_the_onion_snapshot_loaded_and_clear_saves_it() {
    loaded_snapshot_marks_the_onion_snapshot_loaded_and_clear_saves_it(false);
}

#[test]
fn a_loaded_empty_snapshot_does_not_create_an_onion_sibling() {
    let dir = tmp_dir("loaded-empty-missing-sibling");
    let path = dir.join("tor-socks5.ktav");
    fs::write(&path, "listen: 127.0.0.1:1080\n").unwrap();
    let config = Config::from_file(&path).unwrap();
    assert!(config.onion_services.is_empty());
    assert!(!Config::onion_path(&path).exists());

    config.write(&path).unwrap();

    assert!(!Config::onion_path(&path).exists());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_default_main_only_save_leaves_an_unmanaged_onion_sibling_alone() {
    let dir = tmp_dir("unmanaged-sibling");
    let path = dir.join("tor-socks5.ktav");
    let onion_path = Config::onion_path(&path);
    let hand = "## unmanaged sibling\nservices: [\n\t{\n\t\tnickname: web\n\t\tports: [ 80=127.0.0.1:8080 ]\n\t}\n]\n";
    fs::write(&path, "listen: 127.0.0.1:1080\n").unwrap();
    fs::write(&onion_path, hand).unwrap();

    Config::default().write(&path).unwrap();

    assert_eq!(fs::read_to_string(&onion_path).unwrap(), hand);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn the_main_config_does_not_carry_the_services() {
    let dir = tmp_dir("main");
    let path = dir.join("tor-socks5.ktav");
    let config = Config {
        onion_services: vec![entry("web", None, None)],
        ..Default::default()
    };
    config.write(&path).unwrap();
    let main = fs::read_to_string(&path).unwrap();
    assert!(!main.contains("onion_services"), "{main}");
    assert!(!main.contains("nickname"), "{main}");
    assert!(fs::read_to_string(Config::onion_path(&path))
        .unwrap()
        .contains("nickname: web"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn no_services_means_no_onion_file_on_write() {
    let dir = tmp_dir("none");
    let path = dir.join("tor-socks5.ktav");
    Config::default().write(&path).unwrap();
    assert!(!Config::onion_path(&path).exists());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn the_key_is_redacted_in_debug_output() {
    let service = entry("web", None, Some("c2VjcmV0"));
    let shown = format!("{service:?}");
    assert!(!shown.contains("c2VjcmV0"), "{shown}");
    assert!(shown.contains("redacted"), "{shown}");
}

#[test]
fn an_invalid_file_is_reported_with_its_path() {
    let dir = tmp_dir("invalid");
    let path = dir.join("tor-socks5.ktav");
    fs::write(&path, "listen: 127.0.0.1:1080\n").unwrap();
    fs::write(
        Config::onion_path(&path),
        "services: [\n\t{\n\t\tnickname: web\n\t\taddress: not-an-address\n\t\tports: [ 80=127.0.0.1:8080 ]\n\t}\n]\n",
    )
    .unwrap();
    let error = format!("{:#}", Config::read_onion_services(&path).unwrap_err());
    assert!(error.contains("tor-socks5.onion.ktav"), "{error}");
    assert!(error.contains("services[0].address"), "{error}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn update_applies_the_change_and_returns_its_result() {
    let dir = tmp_dir("update");
    let path = dir.join("tor-socks5.ktav");
    Config::write_onion_services(&path, &[entry("web", None, None)]).unwrap();
    let count = Config::update_onion_services(&path, |services| {
        services.push(entry("api", None, None));
        Ok(services.len())
    })
    .unwrap();
    assert_eq!(count, 2);
    let stored = Config::read_onion_services(&path).unwrap();
    assert_eq!(
        stored
            .iter()
            .map(|s| s.nickname.as_str())
            .collect::<Vec<_>>(),
        ["web", "api"]
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn update_leaves_the_file_alone_when_the_result_is_invalid() {
    let dir = tmp_dir("rejected");
    let path = dir.join("tor-socks5.ktav");
    Config::write_onion_services(&path, &[entry("web", None, None)]).unwrap();
    let before = fs::read_to_string(Config::onion_path(&path)).unwrap();

    // Two services with one nickname are not a valid document.
    let error = Config::update_onion_services(&path, |services| {
        services.push(entry("web", None, None));
        Ok(())
    })
    .unwrap_err();
    assert!(
        format!("{error:#}").contains("duplicate nickname"),
        "{error:#}"
    );
    // A failing change writes nothing either.
    let failed: anyhow::Result<()> =
        Config::update_onion_services(&path, |_| anyhow::bail!("not today"));
    assert!(failed.is_err());
    assert_eq!(
        fs::read_to_string(Config::onion_path(&path)).unwrap(),
        before
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn saving_refreshes_only_the_exact_old_generated_header() {
    let dir = tmp_dir("header");
    let path = dir.join("tor-socks5.ktav");
    Config::write_onion_services(&path, &[entry("web", None, None)]).unwrap();
    let onion_path = Config::onion_path(&path);

    // A file with the exact old generated header gets the current one.
    let stale = fs::read_to_string(&onion_path)
        .unwrap()
        .replace(super::HEADER, super::OLD_HEADER);
    fs::write(&onion_path, &stale).unwrap();
    Config::update_onion_services(&path, |services| {
        services.push(entry("api", None, None));
        Ok(())
    })
    .unwrap();
    let refreshed = fs::read_to_string(&onion_path).unwrap();
    assert!(refreshed.starts_with(super::HEADER), "{refreshed}");
    assert!(!refreshed.contains("comments are not kept"), "{refreshed}");
    assert!(refreshed.contains("web"), "{refreshed}");
    assert!(refreshed.contains("api"), "{refreshed}");

    // A hand-edited header that does not match the old prefix stays alone.
    let dir2 = tmp_dir("header-hand");
    let hand_path = dir2.join("tor-socks5.ktav");
    Config::write_onion_services(&hand_path, &[entry("web", None, None)]).unwrap();
    let hand = Config::onion_path(&hand_path);
    let edited = fs::read_to_string(&hand)
        .unwrap()
        .replace(super::HEADER, "## my own notes, do not touch\n");
    fs::write(&hand, &edited).unwrap();
    Config::update_onion_services(&hand_path, |services| {
        services[0].enabled = false;
        Ok(())
    })
    .unwrap();
    let kept = fs::read_to_string(&hand).unwrap();
    assert!(
        kept.starts_with("## my own notes, do not touch\n"),
        "{kept}"
    );
    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&dir2);
}

#[cfg(unix)]
#[test]
fn the_file_is_readable_by_its_owner_only() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tmp_dir("mode");
    let path = dir.join("tor-socks5.ktav");
    Config::write_onion_services(&path, &[entry("web", None, Some("c2VjcmV0"))]).unwrap();
    let mode = fs::metadata(Config::onion_path(&path))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0o600);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn concurrent_updates_do_not_lose_each_others_services() {
    let dir = tmp_dir("concurrent");
    let path = dir.join("tor-socks5.ktav");
    Config::write_onion_services(&path, &[]).unwrap();

    let writers: Vec<_> = (0..8)
        .map(|n| {
            let path = path.clone();
            std::thread::spawn(move || {
                Config::update_onion_services(&path, |services| {
                    services.push(entry(&format!("svc{n}"), None, None));
                    Ok(())
                })
                .unwrap();
            })
        })
        .collect();
    for writer in writers {
        writer.join().unwrap();
    }

    let mut names: Vec<String> = Config::read_onion_services(&path)
        .unwrap()
        .into_iter()
        .map(|service| service.nickname)
        .collect();
    names.sort();
    let expected: Vec<String> = (0..8).map(|n| format!("svc{n}")).collect();
    assert_eq!(names, expected, "a writer's service was lost");
    let _ = fs::remove_dir_all(&dir);
}

/// The file as a person keeps it: a note above the file written by the
/// program.
fn with_note(path: &std::path::Path, note: &str) {
    let onion_path = Config::onion_path(path);
    let written = fs::read_to_string(&onion_path).unwrap();
    fs::write(&onion_path, format!("## {note}\n{written}")).unwrap();
}

#[test]
fn a_key_given_at_the_first_start_keeps_the_comments() {
    let dir = tmp_dir("keep-comments");
    let path = dir.join("tor-socks5.ktav");
    Config::write_onion_services(&path, &[entry("web", None, None), entry("api", None, None)])
        .unwrap();
    with_note(&path, "web is the public site");

    Config::update_onion_services(&path, |services| {
        services[0].key = Some(IdentityKey::new("c2VjcmV0").unwrap());
        services[0].address = Some(address('a'));
        Ok(())
    })
    .unwrap();

    let text = fs::read_to_string(Config::onion_path(&path)).unwrap();
    assert!(text.contains("## web is the public site"), "{text}");
    assert!(text.contains("key: c2VjcmV0"), "{text}");
    let stored = Config::read_onion_services(&path).unwrap();
    assert_eq!(stored[0].address, Some(address('a')));
    assert!(stored[1].key.is_none());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_removed_service_keeps_the_top_comment() {
    let dir = tmp_dir("remove-keeps");
    let path = dir.join("tor-socks5.ktav");
    Config::write_onion_services(&path, &[entry("web", None, None), entry("api", None, None)])
        .unwrap();
    with_note(&path, "two services for the test stand");

    Config::update_onion_services(&path, |services| {
        services.retain(|service| service.nickname != "web");
        Ok(())
    })
    .unwrap();

    let text = fs::read_to_string(Config::onion_path(&path)).unwrap();
    assert!(
        text.contains("## two services for the test stand"),
        "{text}"
    );
    let stored = Config::read_onion_services(&path).unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].nickname, "api");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn an_added_service_is_saved_next_to_the_comments() {
    let dir = tmp_dir("add-keeps");
    let path = dir.join("tor-socks5.ktav");
    Config::write_onion_services(&path, &[entry("web", None, None)]).unwrap();
    with_note(&path, "the first service");

    Config::update_onion_services(&path, |services| {
        services.push(entry("api", None, None));
        Ok(())
    })
    .unwrap();

    let names: Vec<String> = Config::read_onion_services(&path)
        .unwrap()
        .into_iter()
        .map(|service| service.nickname)
        .collect();
    assert_eq!(names, ["web", "api"]);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn saving_the_same_services_leaves_the_file_as_it_is() {
    let dir = tmp_dir("same-services");
    let path = dir.join("tor-socks5.ktav");
    let services = [entry("web", Some(address('a')), Some("c2VjcmV0"))];
    Config::write_onion_services(&path, &services).unwrap();
    with_note(&path, "do not touch");
    let before = fs::read_to_string(Config::onion_path(&path)).unwrap();

    Config::write_onion_services(&path, &services).unwrap();

    assert_eq!(
        fs::read_to_string(Config::onion_path(&path)).unwrap(),
        before
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_broken_services_file_is_replaced_by_the_saved_services() {
    let dir = tmp_dir("broken-services");
    let path = dir.join("tor-socks5.ktav");
    fs::write(Config::onion_path(&path), "services: [\n").unwrap();

    Config::write_onion_services(&path, &[entry("web", None, None)]).unwrap();

    let stored = Config::read_onion_services(&path).unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].nickname, "web");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn an_unreadable_services_file_is_not_overwritten() {
    let dir = tmp_dir("unreadable");
    let path = dir.join("tor-socks5.ktav");
    let onion_path = Config::onion_path(&path);
    fs::write(&onion_path, [0xff, 0xfe]).unwrap();

    let error = format!(
        "{:#}",
        Config::write_onion_services(&path, &[entry("web", None, None)]).unwrap_err()
    );
    assert!(error.contains("tor-socks5.onion.ktav"), "{error}");
    assert_eq!(
        fs::read(&onion_path).unwrap(),
        [0xff, 0xfe],
        "an unreadable file must not be overwritten"
    );
    let _ = fs::remove_dir_all(&dir);
}

/// A hand-kept file: `alpha` states no `enabled` (the default is true) and
/// a `##` comment sits between the entries.
fn hand_kept_file() -> &'static str {
    "services: [\n\
\t{\n\
\t\tnickname: alpha\n\
\t\tports: [ 80=127.0.0.1:8080 ]\n\
\t}\n\
\t## alpha is the public face; beta stays internal\n\
\t{\n\
\t\tnickname: beta\n\
\t\tports: [ 81=127.0.0.1:8081 ]\n\
\t}\n\
]\n"
}

fn write_hand_kept(dir: &std::path::Path, tag: &str) -> PathBuf {
    let path = dir.join(format!("tor-socks5-{tag}.ktav"));
    fs::write(Config::onion_path(&path), hand_kept_file()).unwrap();
    path
}

#[test]
fn removing_a_service_keeps_the_comment_and_the_omitted_default() {
    let dir = tmp_dir("remove-omitted-default");
    let path = write_hand_kept(&dir, "remove");
    let onion_path = Config::onion_path(&path);

    // Before the fix, the survivor's omitted `enabled` made its raw text
    // differ from the canonical rendering, so the removal fell back to a
    // whole-file rewrite that dropped the comment and wrote `enabled`.
    Config::update_onion_services(&path, |services| {
        services.retain(|service| service.nickname != "alpha");
        Ok(())
    })
    .unwrap();

    let text = fs::read_to_string(&onion_path).unwrap();
    assert!(
        text.contains("## alpha is the public face; beta stays internal"),
        "{text}"
    );
    // The untouched survivor keeps its raw prose: no `enabled` line, and
    // the port mapping in the operator's spelling.
    assert!(!text.contains("enabled:"), "{text}");
    assert!(text.contains("ports: [ 81=127.0.0.1:8081 ]"), "{text}");
    assert!(!text.contains("nickname: alpha"), "{text}");
    let stored = Config::read_onion_services(&path).unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(stored[0].nickname, "beta");
    assert!(stored[0].enabled, "an omitted enabled defaults to true");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn adding_a_service_keeps_the_comment_and_the_omitted_default() {
    let dir = tmp_dir("add-omitted-default");
    let path = write_hand_kept(&dir, "add");

    Config::update_onion_services(&path, |services| {
        services.push(entry("api", None, None));
        Ok(())
    })
    .unwrap();

    let text = fs::read_to_string(Config::onion_path(&path)).unwrap();
    assert!(
        text.contains("## alpha is the public face; beta stays internal"),
        "{text}"
    );
    // Neither survivor gained an explicit `enabled`; only the new entry
    // states one (as the canonical rendering always does).
    assert_eq!(text.matches("enabled:").count(), 1, "{text}");
    let stored = Config::read_onion_services(&path).unwrap();
    assert_eq!(
        stored
            .iter()
            .map(|s| s.nickname.as_str())
            .collect::<Vec<_>>(),
        ["alpha", "beta", "api"]
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn changing_a_service_keeps_the_comment_inside_it() {
    let dir = tmp_dir("change-inner-comment");
    let path = dir.join("tor-socks5.ktav");
    let hand = "services: [\n\
\t{\n\
\t\tnickname: web\n\
\t\t## web is rate limited upstream\n\
\t\tports: [ 81=127.0.0.1:8081 ]\n\
\t}\n\
]\n";
    fs::write(Config::onion_path(&path), hand).unwrap();

    let mut changed = entry("web", None, None);
    changed.ports[0] = OnionServicePort {
        onion_port: 80,
        target: "127.0.0.1:8080".to_owned(),
    };
    Config::write_onion_services(&path, &[changed]).unwrap();

    let text = fs::read_to_string(Config::onion_path(&path)).unwrap();
    assert!(text.contains("## web is rate limited upstream"), "{text}");
    assert!(text.contains("80=127.0.0.1:8080"), "{text}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_change_that_would_lose_comments_is_refused_not_rewritten() {
    let dir = tmp_dir("refuse");
    let path = dir.join("tor-socks5.ktav");
    // A comment inside the `ports` list: no leaf edit can rebuild that
    // list, so the update must fail instead of silently rewriting the
    // file without it.
    let hand = "services: [\n\
\t{\n\
\t\tnickname: web\n\
\t\tports: [\n\
\t\t\t80=127.0.0.1:8080\n\
\t\t\t## a second target is planned\n\
\t\t\t81=127.0.0.1:8081\n\
\t\t]\n\
\t}\n\
]\n";
    fs::write(Config::onion_path(&path), hand).unwrap();
    let before = fs::read_to_string(Config::onion_path(&path)).unwrap();

    let error = Config::write_onion_services(&path, &[entry("web", None, None)]).unwrap_err();
    let error = format!("{error:#}");
    assert!(error.contains("comments"), "{error}");
    assert_eq!(
        fs::read_to_string(Config::onion_path(&path)).unwrap(),
        before
    );
    let _ = fs::remove_dir_all(&dir);
}
