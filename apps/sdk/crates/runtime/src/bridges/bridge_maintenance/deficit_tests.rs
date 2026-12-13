//! Unit tests for the maintenance deficit arithmetic.
use super::compute_deficit;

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
