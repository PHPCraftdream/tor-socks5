use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::{BridgesConfig, Config};

const LINE: &str = "obfs4 1.2.3.4:80 ABCDEF0123456789ABCDEF0123456789ABCDEF01 cert=ZZZ iat-mode=0";

fn tmp_dir(tag: &str) -> PathBuf {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "tor-socks5-bridges-file-{}-{}-{tag}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn load(path: &Path) -> Config {
    Config::load_with_override(Some(path))
        .unwrap()
        .into_config()
}

#[test]
fn bridges_path_uses_config_dir_and_stem() {
    let path = Config::bridges_path(Path::new("some/dir/node.ktav"));
    assert_eq!(path, Path::new("some/dir").join("node.bridges.ktav"));
    assert_eq!(
        Config::bridges_path(Path::new("tor-socks5.ktav")),
        Path::new("").join("tor-socks5.bridges.ktav")
    );
}

#[test]
fn missing_bridges_file_means_defaults() {
    let dir = tmp_dir("missing");
    let path = dir.join("tor-socks5.ktav");
    fs::write(&path, "listen: 127.0.0.1:1080\n").unwrap();
    let config = load(&path);
    assert!(config.bridges.lines.is_empty());
    assert_eq!(
        config.bridges.sources.len(),
        crate::BridgesConfig::default().sources.len()
    );
    assert!(!Config::bridges_path(&path).exists());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn write_splits_the_pool_from_the_main_file() {
    let dir = tmp_dir("split");
    let path = dir.join("tor-socks5.ktav");
    let mut config = Config::default();
    config.bridges.lines = vec![LINE.to_owned()];
    config.bridges.min_alive = 17;
    config.write(&path).unwrap();

    let main = fs::read_to_string(&path).unwrap();
    assert!(!main.contains("bridges"), "{main}");
    assert!(!main.contains(LINE), "{main}");
    let pool = fs::read_to_string(Config::bridges_path(&path)).unwrap();
    assert!(pool.contains(LINE), "{pool}");

    let loaded = load(&path);
    assert_eq!(loaded.bridges.lines, vec![LINE.to_owned()]);
    assert_eq!(loaded.bridges.min_alive, 17);
    assert_eq!(loaded.bridges.sources, config.bridges.sources);
    assert_eq!(loaded.listen, config.listen);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn write_bridges_leaves_the_main_file_untouched() {
    let dir = tmp_dir("only-pool");
    let path = dir.join("tor-socks5.ktav");
    let mut config = Config::default();
    config.write(&path).unwrap();
    let before = fs::read_to_string(&path).unwrap();

    config.bridges.lines.push(LINE.to_owned());
    config.write_bridges(&path).unwrap();

    assert_eq!(fs::read_to_string(&path).unwrap(), before);
    assert_eq!(load(&path).bridges.lines, vec![LINE.to_owned()]);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn the_comment_header_is_a_real_ktav_comment() {
    let dir = tmp_dir("header");
    let path = dir.join("tor-socks5.ktav");
    Config::default().write(&path).unwrap();
    let pool = fs::read_to_string(Config::bridges_path(&path)).unwrap();
    assert!(pool.starts_with("## "), "{pool}");
    assert!(load(&path).bridges.use_seeds);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn an_unknown_key_in_the_bridges_file_is_rejected_with_its_path() {
    let dir = tmp_dir("unknown");
    let path = dir.join("tor-socks5.ktav");
    Config::default().write(&path).unwrap();
    fs::write(Config::bridges_path(&path), "bogus: 1\n").unwrap();
    let error = format!(
        "{:#}",
        Config::load_with_override(Some(&path)).err().unwrap()
    );
    assert!(error.contains("tor-socks5.bridges.ktav"), "{error}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_bridges_wrapper_inside_the_bridges_file_is_rejected() {
    let dir = tmp_dir("wrapper");
    let path = dir.join("tor-socks5.ktav");
    Config::default().write(&path).unwrap();
    fs::write(
        Config::bridges_path(&path),
        format!("bridges.lines: [\n\t{LINE}\n]\n"),
    )
    .unwrap();
    assert!(Config::load_with_override(Some(&path)).is_err());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_rewrite_of_the_pool_file_keeps_the_comments() {
    let dir = tmp_dir("keep-comments");
    let path = dir.join("tor-socks5.ktav");
    let mut config = Config::default();
    config.write(&path).unwrap();
    let pool_path = Config::bridges_path(&path);
    let written = fs::read_to_string(&pool_path).unwrap();
    fs::write(
        &pool_path,
        format!("## my own notes on the pool\n{written}"),
    )
    .unwrap();

    config.bridges.min_alive = 23;
    config.write_bridges(&path).unwrap();

    let text = fs::read_to_string(&pool_path).unwrap();
    assert!(text.contains("## my own notes on the pool"), "{text}");
    assert_eq!(load(&path).bridges.min_alive, 23);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_new_bridge_line_is_saved_next_to_the_comments() {
    let dir = tmp_dir("new-line");
    let path = dir.join("tor-socks5.ktav");
    let mut config = Config::default();
    config.write(&path).unwrap();
    let pool_path = Config::bridges_path(&path);
    let written = fs::read_to_string(&pool_path).unwrap();
    fs::write(
        &pool_path,
        format!("## my own notes on the pool\n{written}"),
    )
    .unwrap();

    config.bridges.lines.push(LINE.to_owned());
    config.write_bridges(&path).unwrap();

    let text = fs::read_to_string(&pool_path).unwrap();
    assert!(text.contains("## my own notes on the pool"), "{text}");
    assert_eq!(load(&path).bridges.lines, vec![LINE.to_owned()]);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn saving_the_same_pool_twice_changes_nothing() {
    let dir = tmp_dir("same-twice");
    let path = dir.join("tor-socks5.ktav");
    let mut config = Config::default();
    config.bridges.lines = vec![LINE.to_owned()];
    config.write(&path).unwrap();
    let pool_path = Config::bridges_path(&path);
    let written = fs::read_to_string(&pool_path).unwrap();
    fs::write(
        &pool_path,
        format!("## my own notes on the pool\n{written}"),
    )
    .unwrap();
    let before = fs::read_to_string(&pool_path).unwrap();

    config.write_bridges(&path).unwrap();

    assert_eq!(fs::read_to_string(&pool_path).unwrap(), before);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_broken_pool_file_is_replaced_by_the_saved_pool() {
    let dir = tmp_dir("broken-pool");
    let path = dir.join("tor-socks5.ktav");
    let mut config = Config::default();
    config.bridges.lines = vec![LINE.to_owned()];
    config.write(&path).unwrap();
    fs::write(Config::bridges_path(&path), "lines: [\n").unwrap();

    config.write_bridges(&path).unwrap();

    let text = fs::read_to_string(Config::bridges_path(&path)).unwrap();
    assert!(text.starts_with("## "), "{text}");
    assert_eq!(load(&path).bridges.lines, vec![LINE.to_owned()]);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn create_default_keeps_an_existing_pool_when_the_main_file_is_absent() {
    let dir = tmp_dir("create-default-keeps-pool");
    let path = dir.join("tor-socks5.ktav");
    let pool_path = Config::bridges_path(&path);
    let pool_before = format!("## my own notes on the pool\nlines: [\n\t{LINE}\n]\n");
    fs::write(&pool_path, &pool_before).unwrap();
    assert!(!path.exists());

    Config::create_default(&path).unwrap();

    assert_eq!(fs::read_to_string(&pool_path).unwrap(), pool_before);
    let loaded = load(&path);
    assert_eq!(loaded.bridges.lines, vec![LINE.to_owned()]);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn write_bridges_keeps_use_seeds_and_adds_nothing_else() {
    let dir = tmp_dir("use-seeds");
    let path = dir.join("tor-socks5.ktav");
    fs::write(Config::bridges_path(&path), "use_seeds: true\nlines: []\n").unwrap();

    let mut config = Config::default();
    config.bridges.lines.push(LINE.to_owned());
    config.write_bridges(&path).unwrap();

    let text = fs::read_to_string(Config::bridges_path(&path)).unwrap();
    assert!(text.contains("use_seeds:"), "{text}");
    assert!(!text.contains("sources:"), "{text}");
    assert!(!text.contains("min_alive:"), "{text}");
    let loaded: BridgesConfig = ktav::from_str(&text).unwrap();
    assert_eq!(loaded.lines, vec![LINE.to_owned()]);
    assert!(loaded.use_seeds);
    assert_eq!(loaded.sources, BridgesConfig::default().sources);
    assert_eq!(loaded.min_alive, BridgesConfig::default().min_alive);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fresh_files_are_owner_only_and_the_header_keeps_comments() {
    let dir = tmp_dir("fresh-perms");
    let path = dir.join("tor-socks5.ktav");
    Config::default().write(&path).unwrap();
    let pool_path = Config::bridges_path(&path);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let main_mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        let pool_mode = fs::metadata(&pool_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(main_mode, 0o600);
        assert_eq!(pool_mode, 0o600);
    }

    let pool = fs::read_to_string(&pool_path).unwrap();
    assert!(!pool.contains("comments are not kept"), "{pool}");
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn write_bridges_refuses_to_overwrite_an_unreadable_file() {
    let dir = tmp_dir("unreadable-pool");
    let path = dir.join("tor-socks5.ktav");
    let pool_path = Config::bridges_path(&path);
    fs::write(&pool_path, [0xff, 0xfe]).unwrap();

    let error = format!("{:#}", Config::default().write_bridges(&path).unwrap_err());
    assert!(error.contains("tor-socks5.bridges.ktav"), "{error}");
    assert_eq!(
        fs::read(&pool_path).unwrap(),
        [0xff, 0xfe],
        "an unreadable file must not be overwritten"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_write_refuses_to_overwrite_an_unreadable_main_config() {
    let dir = tmp_dir("unreadable-main");
    let path = dir.join("tor-socks5.ktav");
    Config::default().write(&path).unwrap();
    fs::write(&path, [0xff, 0xfe]).unwrap();

    let error = format!("{:#}", Config::default().write(&path).unwrap_err());
    assert!(error.contains("read config"), "{error}");
    assert_eq!(
        fs::read(&path).unwrap(),
        [0xff, 0xfe],
        "an unreadable file must not be overwritten"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn a_rewrite_of_the_main_config_keeps_the_comments() {
    let dir = tmp_dir("main-comments");
    let path = dir.join("tor-socks5.ktav");
    let mut config = Config::default();
    config.write(&path).unwrap();
    let written = fs::read_to_string(&path).unwrap();
    fs::write(&path, format!("## my own notes on the proxy\n{written}")).unwrap();

    config.listen = vec!["127.0.0.1:2080".to_owned()];
    config.write(&path).unwrap();

    let text = fs::read_to_string(&path).unwrap();
    assert!(text.contains("## my own notes on the proxy"), "{text}");
    assert_eq!(load(&path).listen, vec!["127.0.0.1:2080".to_owned()]);
    let _ = fs::remove_dir_all(&dir);
}
