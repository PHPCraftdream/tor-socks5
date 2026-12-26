//! Offline regressions for maintenance decisions and configuration reads.
use super::*;

#[tokio::test(start_paused = true)]
async fn only_deficit_discovery_spends_the_download_window() {
    let mut next = Instant::now();
    assert_eq!(discovery_policy(true, 0, &mut next), None);
    assert_eq!(discovery_policy(false, 1, &mut next), None);
    assert_eq!(discovery_policy(true, 1, &mut next), Some(true));
    // Even if that attempt failed, drain without another download or a sliding deadline.
    tokio::time::advance(Duration::from_secs(899)).await;
    assert_eq!(discovery_policy(true, 2, &mut next), Some(false));
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(discovery_policy(true, 2, &mut next), Some(true));
}

#[tokio::test]
async fn maintenance_reads_skip_bad_lines_without_rewriting_the_source() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("proxy.ktav");
    let mut cfg = Config::default();
    let valid = "8.8.8.8:443 1111111111111111111111111111111111111111".to_string();
    let hint = format!("{}example.org 8.8.8.8", bridge_probe::DNS_HINT_PREFIX);
    cfg.bridges.lines = vec!["invalid".into(), hint.clone(), valid.clone(), "bad".into()];
    cfg.write(&path).unwrap();
    let source = std::fs::read(Config::bridges_path(&path)).unwrap();
    for loaded in [
        load_config_off_worker(&path).await.unwrap(),
        load_tick_config_off_worker(&path).await.unwrap(),
    ] {
        assert_eq!(loaded.bridges.lines, [hint.clone(), valid.clone()]);
        assert_eq!(loaded.bridges.parsed().unwrap().bridges.len(), 1);
    }
    assert_eq!(std::fs::read(Config::bridges_path(&path)).unwrap(), source);
    let raw = Config::load_with_override(Some(&path))
        .unwrap()
        .into_config();
    assert!(raw.bridges.parsed().is_err());

    cfg.bridges.lines = vec![hint, "invalid".into()];
    cfg.write(&path).unwrap();
    let source = std::fs::read(Config::bridges_path(&path)).unwrap();
    assert!(load_config_off_worker(&path).await.is_err());
    assert!(load_tick_config_off_worker(&path).await.is_err());
    assert_eq!(std::fs::read(Config::bridges_path(&path)).unwrap(), source);
}

#[test]
fn compute_deficit_zero_when_enough_usable_bridges() {
    // 31 usable, minimum 8 → no deficit.
    assert_eq!(compute_deficit(8, 31), 0);
}

#[test]
fn compute_deficit_triggers_when_usable_drops_below_minimum() {
    // Production incident shape: usable count fell below the minimum —
    // discovery must be triggered with the exact shortfall.
    assert_eq!(compute_deficit(8, 2), 6);
    assert_eq!(compute_deficit(8, 3), 5);
}

#[test]
fn compute_deficit_boundary_exactly_at_min() {
    // usable == min_alive → exactly enough, no deficit.
    assert_eq!(compute_deficit(8, 8), 0);
}

#[test]
fn compute_deficit_boundary_one_below_min() {
    // one short of min_alive → deficit of exactly 1.
    assert_eq!(compute_deficit(8, 7), 1);
}

#[test]
fn compute_deficit_zero_usable_is_full_deficit() {
    assert_eq!(compute_deficit(8, 0), 8);
}

#[test]
fn compute_deficit_saturates_at_zero_when_overhealthy() {
    // More usable than required → never goes negative.
    assert_eq!(compute_deficit(8, 40), 0);
}
