use super::*;

const fn secs(s: u64) -> Duration {
    Duration::from_secs(s)
}

/// Drive the monitor with probes that fail after `took`, until it is `Failed`.
fn run_until_failed(monitor: &mut Monitor, mut now: Duration, took: Option<Duration>) -> Duration {
    for _ in 0..100 {
        match monitor.next_action(now) {
            Action::Wait(left) => now += left,
            Action::Reset => {}
            Action::Probe(timeout) => {
                now += took.unwrap_or(timeout).min(timeout);
                monitor.on_probe(now, false);
                if monitor.health() == Health::Failed {
                    return now;
                }
            }
        }
    }
    panic!("never failed: {monitor:?}");
}

#[test]
fn healthy_tunnel_is_probed_periodically() {
    let mut monitor = Monitor::new(secs(0));
    assert_eq!(
        monitor.next_action(secs(0)),
        Action::Wait(PERIODIC_INTERVAL)
    );
    assert_eq!(monitor.next_action(secs(45)), Action::Probe(PROBE_TIMEOUT));
    assert_eq!(monitor.on_probe(secs(46), true), None);
    assert_eq!(monitor.health(), Health::Ok);
}

#[test]
fn first_failed_probe_is_retried_quickly_and_three_reset() {
    let mut monitor = Monitor::new(secs(0));
    monitor.on_probe(secs(65), false);
    assert_eq!(monitor.health(), Health::Checking);
    assert_eq!(monitor.next_action(secs(65)), Action::Wait(RETRY_DELAY));
    monitor.on_probe(secs(88), false);
    assert_eq!(monitor.health(), Health::Checking);
    monitor.on_probe(secs(111), false);
    assert_eq!(monitor.health(), Health::Recovering);
    assert_eq!(monitor.next_action(secs(111)), Action::Reset);
    assert_eq!(monitor.next_action(secs(111)), Action::Probe(PROBE_TIMEOUT));
}

#[test]
fn wake_probes_at_once_then_resets_and_decides_within_a_minute() {
    let mut monitor = Monitor::new(secs(0));
    assert!(monitor.wake(secs(10)));
    assert_eq!(monitor.health(), Health::Checking);
    assert_eq!(
        monitor.next_action(secs(10)),
        Action::Probe(WAKE_PROBE_TIMEOUT)
    );
    monitor.on_probe(secs(20), false);
    assert_eq!(monitor.next_action(secs(20)), Action::Reset);
    let failed_at = run_until_failed(&mut monitor, secs(20), None);
    assert_eq!(failed_at - secs(10), secs(50));
}

#[test]
fn network_change_resets_before_probing() {
    let mut monitor = Monitor::new(secs(0));
    assert!(monitor.network_changed(secs(5)));
    assert_eq!(monitor.health(), Health::Recovering);
    assert_eq!(monitor.next_action(secs(5)), Action::Reset);
    let failed_at = run_until_failed(&mut monitor, secs(5), None);
    assert_eq!(failed_at - secs(5), RECOVERY_WINDOW);
}

#[test]
fn instant_errors_do_not_fail_early() {
    let mut monitor = Monitor::new(secs(0));
    monitor.network_changed(secs(0));
    let failed_at = run_until_failed(&mut monitor, secs(0), Some(Duration::ZERO));
    assert!(failed_at >= secs(25), "{failed_at:?}");
}

#[test]
fn slow_path_recovers_on_the_second_probe() {
    let mut monitor = Monitor::new(secs(0));
    monitor.network_changed(secs(0));
    assert_eq!(monitor.next_action(secs(0)), Action::Reset);
    monitor.on_probe(secs(20), false);
    assert_eq!(monitor.next_action(secs(23)), Action::Probe(secs(17)));
    assert_eq!(monitor.on_probe(secs(38), true), Some(secs(38)));
    assert_eq!(monitor.health(), Health::Ok);
}

#[test]
fn repeated_events_coalesce() {
    let mut monitor = Monitor::new(secs(0));
    assert!(monitor.wake(secs(0)));
    assert!(!monitor.wake(secs(1)));
    assert!(monitor.network_changed(secs(1)));
    assert!(!monitor.network_changed(secs(1)));
    assert_eq!(monitor.next_action(secs(1)), Action::Reset);
    // Inside the gap: delayed, not dropped. It still invalidates an in-flight probe.
    assert!(monitor.network_changed(secs(2)));
    assert_eq!(monitor.next_action(secs(2)), Action::Wait(secs(9)));
    assert!(!monitor.wake(secs(3)));
    assert_eq!(monitor.next_action(secs(11)), Action::Reset);
}

#[test]
fn flapping_network_cannot_reset_forever() {
    let mut monitor = Monitor::new(secs(0));
    let mut resets = 0;
    for tick in 0..20 {
        let now = secs(tick * 11);
        monitor.network_changed(now);
        if monitor.next_action(now) == Action::Reset {
            resets += 1;
        }
    }
    assert_eq!(resets, MAX_EPISODE_RESETS);
}

#[test]
fn success_before_a_delayed_reset_is_confirmed_by_a_new_probe() {
    let delayed = || {
        let mut monitor = Monitor::new(secs(0));
        monitor.network_changed(secs(0));
        monitor.next_action(secs(0));
        monitor.network_changed(secs(1));
        assert_eq!(monitor.on_probe(secs(2), true), None);
        assert_eq!(monitor.health(), Health::Checking);
        assert_eq!(
            monitor.next_action(secs(2)),
            Action::Probe(WAKE_PROBE_TIMEOUT)
        );
        monitor
    };

    let mut monitor = delayed();
    assert_eq!(monitor.on_probe(secs(3), true), Some(secs(3)));
    assert_eq!(
        monitor.next_action(secs(3)),
        Action::Wait(PERIODIC_INTERVAL)
    );

    let mut monitor = delayed();
    monitor.on_probe(secs(12), false);
    assert_eq!(monitor.next_action(secs(12)), Action::Reset);
}

#[test]
fn sleep_during_a_recovery_starts_it_over() {
    let mut monitor = Monitor::new(secs(0));
    monitor.network_changed(secs(0));
    assert_eq!(monitor.next_action(secs(0)), Action::Reset);
    monitor.on_probe(secs(20), false);
    // App events do not restart the window; a detected sleep does.
    assert!(!monitor.wake(secs(25)));
    assert!(monitor.slept(secs(30)));
    assert_eq!(monitor.next_action(secs(30)), Action::Reset);
    let failed_at = run_until_failed(&mut monitor, secs(30), None);
    assert_eq!(failed_at - secs(30), RECOVERY_WINDOW);
}

#[test]
fn failed_stays_failed_until_cooldown_or_event() {
    let mut monitor = Monitor::new(secs(0));
    monitor.network_changed(secs(0));
    let failed_at = run_until_failed(&mut monitor, secs(0), None);
    monitor.on_probe(failed_at + secs(45), false);
    assert_eq!(monitor.health(), Health::Failed);
    monitor.on_probe(FAILED_RESET_COOLDOWN, false);
    assert_eq!(monitor.health(), Health::Recovering);
    assert_eq!(monitor.next_action(FAILED_RESET_COOLDOWN), Action::Reset);

    let mut monitor = Monitor::new(secs(0));
    monitor.network_changed(secs(0));
    let failed_at = run_until_failed(&mut monitor, secs(0), None);
    assert!(monitor.wake(failed_at + secs(1)));
    assert_eq!(monitor.health(), Health::Checking);
}
