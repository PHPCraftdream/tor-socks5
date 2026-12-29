use super::*;

fn setup() -> (PathBuf, PathBuf) {
    let dir = std::env::temp_dir().join(format!("tor-socks5-config-text-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("proxy.ktav");
    fs::write(&path, "listen: 127.0.0.1:1080\n").unwrap();
    (dir, path)
}

#[test]
fn a_text_is_written_only_when_the_whole_configuration_loads() {
    let (dir, path) = setup();
    assert_eq!(ConfigFile::Bridges.read(&path).unwrap(), "");

    let bridges = "## mine\nmin_alive: 7\n";
    ConfigFile::Bridges
        .write(&path, bridges, |cfg| {
            assert_eq!(cfg.bridges.min_alive, 7);
            assert_eq!(cfg.listen, ["127.0.0.1:1080"]);
            Ok(())
        })
        .unwrap();
    assert_eq!(ConfigFile::Bridges.read(&path).unwrap(), bridges);

    for (file, bad) in [
        (ConfigFile::Bridges, "no_such_key: 1\n"),
        (ConfigFile::Main, "no_such_key: 1\n"),
        (ConfigFile::Onion, "services: 5\n"),
    ] {
        let before = file.read(&path).unwrap();
        assert!(file.write(&path, bad, |_| Ok(())).is_err(), "{file:?}");
        assert_eq!(file.read(&path).unwrap(), before);
    }
    assert!(ConfigFile::Main
        .write(&path, "log.default: warn\n", |_| anyhow::bail!("no"))
        .is_err());
    assert_eq!(
        ConfigFile::Main.read(&path).unwrap(),
        "listen: 127.0.0.1:1080\n"
    );
    let _ = fs::remove_dir_all(&dir);
}
