// Transport-preference unit tests for tor_setup; included via `#[path]` from `tor_setup.rs`.
use super::tests::{builder_test_config, obfs4_line};
use super::*;

#[test]
fn preferred_transport_bridges_webtunnel_falls_back_to_obfs4_then_full_pool() {
    let obfs4 = obfs4_line("1.2.3.4:443");
    let plain: BridgeLine = "5.6.7.8:443 ABCDEF0123456789ABCDEF0123456789ABCDEF01"
        .parse()
        .expect("valid plain bridge line");
    let cfg = Config {
        bridges: proxy_config::BridgesConfig {
            transport: "webtunnel".to_owned(),
            ..Default::default()
        },
        ..Default::default()
    };
    // D-07: an unmatched webtunnel preference must never yield an empty
    // pool — obfs4 first, then the whole configured list.
    assert_eq!(
        preferred_transport_bridges(std::slice::from_ref(&obfs4), &cfg),
        vec![obfs4.clone()]
    );
    assert_eq!(
        preferred_transport_bridges(std::slice::from_ref(&plain), &cfg),
        vec![plain.clone()]
    );
    assert_eq!(
        preferred_transport_bridges(&[obfs4.clone(), plain], &cfg),
        vec![obfs4]
    );
}

#[tokio::test(start_paused = true)]
async fn webtunnel_preference_with_plain_bridges_only_still_boots() {
    // D-07 regression: README promises the rest of the pool stays available
    // as fallback. Before the fix the webtunnel preference kept only obfs4
    // bridges, the plain-only pool was narrowed to nothing, and startup
    // failed instead of using the plain bridges.
    let dir = tempfile::tempdir().expect("tempdir");
    let config_path = dir.path().join("tor.ktav");
    let plain: BridgeLine = "192.0.2.40:443 ABCDEF0123456789ABCDEF0123456789ABCDEF01"
        .parse()
        .expect("valid plain bridge line");
    let mut cfg = builder_test_config(&plain);
    cfg.bridges.transport = "webtunnel".to_owned();
    cfg.write(&config_path).expect("write config");
    let settings = with_startup_probe_script(
        vec![bridge_probe::ProbeRound {
            alive: vec![(plain.clone(), Duration::from_millis(1))],
            unmeasured: Vec::new(),
        }],
        build_tor_settings(&cfg, &config_path),
    )
    .await
    .expect("a webtunnel preference without matching bridges still boots");
    assert_eq!(settings.bridges, vec![plain]);
}
