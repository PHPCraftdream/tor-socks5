//! The config files the Android app writes (`TorSocks5BridgeConfig.kt` in
//! xorbot-rs) load with the current schema. The app builds them as text, so
//! nothing else notices a schema change before the engine refuses to start.

use proxy_config::Config;

const MAIN: &str = "\
listen: 127.0.0.1:9050
auth.enabled: true
security.block_onion: true
dns.doh_enabled: true
dns.system_fallback: false
log.default: debug
log.targets.tor_dirmgr: trace
log.targets.tor_guardmgr: trace
";

const BRIDGES: &str = "\
iat_mode: 0
transport: webtunnel

lines: [
\twebtunnel [2001:db8::1]:443 0000000000000000000000000000000000BBBBBB url=https://example.com/path ver=0.0.3
]

sources: [
\t{
\t\tlabel: example-com-webtunnel-txt
\t\turl: https://example.com/webtunnel.txt
\t\theaders: []
\t\tcookies: []
\t}
]
";

#[test]
fn files_written_by_the_android_app_load() {
    let dir = std::env::temp_dir().join(format!("tor-socks5-android-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join("tor-socks5.ktav");
    std::fs::write(&path, MAIN).expect("write the main config");
    std::fs::write(dir.join("tor-socks5.bridges.ktav"), BRIDGES).expect("write the pool");

    let config = Config::load_with_override(Some(&path))
        .expect("the app's config loads")
        .into_config();
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(config.listen, ["127.0.0.1:9050"]);
    assert!(config.auth.enabled && config.security.block_onion);
    assert!(config.dns.doh_enabled && !config.dns.system_fallback);
    assert_eq!(config.log.targets["tor_guardmgr"], "trace");
    assert_eq!(config.bridges.transport, "webtunnel");
    assert_eq!(config.bridges.lines.len(), 1);
    assert_eq!(config.bridges.sources.len(), 1);
}
