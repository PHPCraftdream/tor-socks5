use super::*;

fn pool(members: &[&str]) -> ProxyPool {
    ProxyPool::new(members.iter().map(|m| m.parse().unwrap()).collect()).unwrap()
}

fn config(value: &str) -> Arc<ProxyConfig> {
    Arc::new(proxy_config(&value.parse().unwrap()).unwrap())
}

#[test]
fn home_member_is_deterministic_and_spreads_sites() {
    let members = vec![
        config("192.0.2.1:1080"),
        config("192.0.2.2:1080"),
        config("192.0.2.3:1080"),
    ];
    let first = home_member("example.com", &members).unwrap();
    assert!(Arc::ptr_eq(
        first,
        home_member("example.com", &members).unwrap()
    ));
    let used: std::collections::HashSet<_> = (0..64)
        .map(|index| {
            home_member(&format!("site{index}.example"), &members)
                .unwrap()
                .host
                .clone()
        })
        .collect();
    assert!(used.len() > 1, "64 sites must not all map to one member");
}

#[test]
fn removing_a_member_moves_only_its_sites() {
    let all = vec![
        config("192.0.2.1:1080"),
        config("192.0.2.2:1080"),
        config("192.0.2.3:1080"),
    ];
    let without_last = all[..2].to_vec();
    for index in 0..64 {
        let key = format!("site{index}.example");
        let before = home_member(&key, &all).unwrap();
        if before.host != "192.0.2.3" {
            assert_eq!(home_member(&key, &without_last).unwrap().host, before.host);
        }
    }
}

#[test]
fn candidates_put_linked_then_home_first_without_repeats() {
    let weighted = vec![
        config("192.0.2.1:1080"),
        config("192.0.2.2:1080"),
        config("192.0.2.3:1080"),
    ];
    let linked = Arc::clone(&weighted[2]);
    let ordered = order_candidates(Some(Arc::clone(&linked)), "example.com", weighted.clone());
    assert_eq!(ordered.len(), 3);
    assert!(same_member(&ordered[0], &linked));
    let home = home_member("example.com", &weighted).unwrap();
    if !same_member(home, &linked) {
        assert!(same_member(&ordered[1], home));
    }
    let none = order_candidates(None, "example.com", weighted.clone());
    assert!(same_member(
        &none[0],
        home_member("example.com", &weighted).unwrap()
    ));
}

#[test]
fn members_with_other_protocol_or_credentials_stay_distinct() {
    let scope = PoolScope::new(&pool(&[
        "192.0.2.1:1080",
        "http://192.0.2.1:1080",
        "192.0.2.1:1080|alice:secret",
    ]))
    .unwrap();
    assert_eq!(scope.len(), 3);
    assert_eq!(scope.candidates("example.com").len(), 3);
}

#[test]
fn success_keeps_the_site_on_the_serving_member() {
    let scope = PoolScope::new(&pool(&["192.0.2.1:1080", "192.0.2.2:1080"])).unwrap();
    let candidates = scope.candidates("example.com");
    let other = candidates.last().unwrap().clone();
    scope.record_success(&other, "example.com");
    assert!(same_member(&scope.candidates("example.com")[0], &other));
}

#[test]
fn hard_failures_quarantine_a_member_while_others_stay_usable() {
    let scope = PoolScope::new(&pool(&["192.0.2.1:1080", "192.0.2.2:1080"])).unwrap();
    let bad = scope.candidates("example.com")[0].clone();
    for _ in 0..3 {
        scope.record_failure(&bad, true);
    }
    assert!(scope.is_quarantined(&bad));
    let candidates = scope.candidates("example.com");
    assert_eq!(candidates.len(), 1);
    assert!(!same_member(&candidates[0], &bad));
}

#[test]
fn a_member_is_taken_out_and_put_back_by_address() {
    let scope = PoolScope::new(&pool(&[
        "192.0.2.1:1080|alice:secret",
        "[2001:db8::1]:1080",
    ]))
    .unwrap();
    let address: SocketAddr = "192.0.2.1:1080".parse().unwrap();
    assert!(scope.health().iter().all(|m| m.state == MemberState::Alive));

    assert_eq!(scope.quarantine(address), 1);
    let health = scope.health();
    let taken = health.iter().find(|m| m.address == address).unwrap();
    assert_eq!(taken.state, MemberState::Quarantined);
    assert!(!taken.remaining.is_zero());
    assert!(!format!("{health:?}").contains("secret"));
    let left = scope.candidates("example.com");
    assert_eq!(left.len(), 1);
    assert_eq!(address_of(&left[0]), "[2001:db8::1]:1080".parse().ok());

    assert_eq!(scope.release(address), 1);
    assert_eq!(scope.candidates("example.com").len(), 2);
    assert_eq!(scope.quarantine("192.0.2.9:1080".parse().unwrap()), 0);
}

#[test]
fn a_fully_quarantined_pool_still_lists_every_member() {
    let scope = PoolScope::new(&pool(&["192.0.2.1:1080", "192.0.2.2:1080"])).unwrap();
    for member in scope.candidates("example.com") {
        for _ in 0..3 {
            scope.record_failure(&member, true);
        }
    }
    assert_eq!(scope.candidates("example.com").len(), 2);
}

#[test]
fn identical_pools_share_one_scope_regardless_of_order() {
    let map = ScopeMap::new();
    let first = map
        .scope_for(&pool(&["192.0.2.1:1080", "192.0.2.2:1080"]))
        .unwrap();
    let second = map
        .scope_for(&pool(&["192.0.2.2:1080", "192.0.2.1:1080"]))
        .unwrap();
    let other = map.scope_for(&pool(&["192.0.2.3:1080"])).unwrap();
    assert!(Arc::ptr_eq(&first, &second));
    assert!(!Arc::ptr_eq(&first, &other));
    assert_eq!(map.scopes().len(), 2);
}

#[test]
fn warm_pool_clones_skip_identity_building_for_1_8_and_32_members() {
    for size in [1, 8, 32] {
        let configured = ProxyPool::new(
            (1..=size)
                .map(|index| format!("192.0.2.{index}:1080").parse().unwrap())
                .collect(),
        )
        .unwrap();
        let map = ScopeMap::new();
        let scope = map.scope_for(&configured).unwrap();
        assert_eq!(map.identity_builds.load(Ordering::Relaxed), 1);

        for clones in [1, 8, 32] {
            for _ in 0..clones {
                let clone = configured.clone();
                let found = map.scope_for(&clone).unwrap();
                assert!(Arc::ptr_eq(&scope, &found));
            }
            assert_eq!(map.identity_builds.load(Ordering::Relaxed), 1);
        }
    }
}

#[test]
fn reloads_fall_back_to_canonical_identity() {
    let map = ScopeMap::new();
    let original = pool(&["192.0.2.1:1080", "192.0.2.2:1080"]);
    let scope = map.scope_for(&original).unwrap();
    assert_eq!(map.identity_builds.load(Ordering::Relaxed), 1);

    let reordered = pool(&["192.0.2.2:1080", "192.0.2.1:1080"]);
    assert!(Arc::ptr_eq(&scope, &map.scope_for(&reordered).unwrap()));
    assert_eq!(map.identity_builds.load(Ordering::Relaxed), 2);

    let changed_credentials = pool(&["192.0.2.1:1080|alice:secret", "192.0.2.2:1080"]);
    assert!(!Arc::ptr_eq(
        &scope,
        &map.scope_for(&changed_credentials).unwrap()
    ));
    assert_eq!(map.identity_builds.load(Ordering::Relaxed), 3);

    let changed_protocol = pool(&["http://192.0.2.1:1080", "192.0.2.2:1080"]);
    assert!(!Arc::ptr_eq(
        &scope,
        &map.scope_for(&changed_protocol).unwrap()
    ));
    assert_eq!(map.identity_builds.load(Ordering::Relaxed), 4);
}

#[test]
fn alternating_pools_keep_the_recent_cache_warm() {
    let map = ScopeMap::new();
    let pool_a = pool(&["192.0.2.1:1080"]);
    let pool_b = pool(&["192.0.2.2:1080"]);
    let first_a = map.scope_for(&pool_a).unwrap();
    let first_b = map.scope_for(&pool_b).unwrap();
    assert_eq!(map.identity_builds.load(Ordering::Relaxed), 2);
    for _ in 0..8 {
        let again_a = map.scope_for(&pool_a).unwrap();
        let again_b = map.scope_for(&pool_b).unwrap();
        assert!(Arc::ptr_eq(&first_a, &again_a));
        assert!(Arc::ptr_eq(&first_b, &again_b));
    }
    assert_eq!(map.identity_builds.load(Ordering::Relaxed), 2);
}

#[test]
fn unused_scopes_are_evicted_when_capacity_is_reached() {
    let map = ScopeMap::new();
    let pools: Vec<ProxyPool> = (0..MAX_SCOPES)
        .map(|index| pool(&[&format!("192.0.2.{index}:1080")]))
        .collect();
    for configured in &pools {
        map.scope_for(configured).unwrap();
    }
    assert_eq!(map.scopes().len(), MAX_SCOPES);
    // `scope_for` no longer evicts: at capacity it fails closed even when
    // every retained scope is unused.
    let fresh = pool(&["192.0.3.1:1080"]);
    assert!(matches!(
        map.scope_for(&fresh),
        Err(ScopeError::TooManyScopes)
    ));
    assert_eq!(map.scopes().len(), MAX_SCOPES);
    // A capacity check whose candidate set excludes the old pools evicts
    // those unconfigured unused scopes and admits the fresh pool.
    map.validate_capacity([&fresh]).unwrap();
    assert_eq!(map.scopes().len(), 0);
    let scope = map.scope_for(&fresh).unwrap();
    assert_eq!(scope.len(), 1);
    assert_eq!(map.scopes().len(), 1);
}

#[test]
fn scopes_in_use_still_reject_a_new_pool_until_one_is_dropped() {
    let map = ScopeMap::new();
    let pools: Vec<ProxyPool> = (0..MAX_SCOPES)
        .map(|index| pool(&[&format!("192.0.2.{index}:1080")]))
        .collect();
    let mut held: Vec<_> = pools
        .iter()
        .map(|configured| map.scope_for(configured).unwrap())
        .collect();
    assert_eq!(held.len(), MAX_SCOPES);
    let fresh = pool(&["192.0.3.1:1080"]);
    assert!(matches!(
        map.validate_capacity(pools.iter().chain([&fresh])),
        Err(ScopeError::TooManyScopes)
    ));
    held.pop();
    // Still configured: dropping the Arc does not evict a configured pool.
    assert!(matches!(
        map.validate_capacity(pools.iter().chain([&fresh])),
        Err(ScopeError::TooManyScopes)
    ));
    // Removing the dropped pool's composition from the candidate set lets
    // eviction free its slot for the fresh pool.
    map.validate_capacity(pools[..MAX_SCOPES - 1].iter().chain([&fresh]))
        .unwrap();
    assert_eq!(map.scopes().len(), MAX_SCOPES - 1);
    let scope = map.scope_for(&fresh).unwrap();
    assert_eq!(scope.len(), 1);
    assert_eq!(map.scopes().len(), MAX_SCOPES);
}

#[test]
fn configured_but_idle_scopes_are_never_evicted() {
    let map = ScopeMap::new();
    let pools: Vec<ProxyPool> = (0..MAX_SCOPES)
        .map(|index| pool(&[&format!("192.0.2.{index}:1080")]))
        .collect();
    for configured in &pools {
        map.scope_for(configured).unwrap();
    }
    assert_eq!(map.scopes().len(), MAX_SCOPES);
    let fresh = pool(&["192.0.3.1:1080"]);
    // All 64 scopes are unused (external strong count 1) but still
    // configured: a 65th candidate must fail instead of evicting them, so
    // their quarantine and site assignments survive an idle period.
    assert!(matches!(
        map.validate_capacity(pools.iter().chain([&fresh])),
        Err(ScopeError::TooManyScopes)
    ));
    assert_eq!(map.scopes().len(), MAX_SCOPES);
}

#[test]
fn validate_capacity_evicts_unused_scopes_instead_of_rejecting() {
    let map = ScopeMap::new();
    let retained: Vec<ProxyPool> = (0..MAX_SCOPES)
        .map(|index| pool(&[&format!("192.0.2.{index}:1080")]))
        .collect();
    for configured in &retained {
        map.scope_for(configured).unwrap();
    }
    assert_eq!(map.scopes().len(), MAX_SCOPES);
    let fresh = pool(&["192.0.3.1:1080"]);
    map.validate_capacity([&fresh]).unwrap();
    assert_eq!(map.scopes().len(), 0);
    assert_eq!(map.scope_for(&fresh).unwrap().len(), 1);
}

#[test]
fn cycling_distinct_pools_past_the_cache_bound_keeps_working() {
    let map = ScopeMap::new();
    let pools: Vec<ProxyPool> = (0..=MAX_SCOPES)
        .map(|index| pool(&[&format!("192.0.2.1:{}", 2000 + index)]))
        .collect();
    for (index, configured) in pools.iter().enumerate() {
        if index >= MAX_SCOPES {
            let retained: Vec<&ProxyPool> = pools[index - MAX_SCOPES + 1..index]
                .iter()
                .chain([configured])
                .collect();
            map.validate_capacity(retained).unwrap();
        }
        let scope = map.scope_for(configured).unwrap();
        assert_eq!(scope.len(), 1);
        let state = map.state.lock().expect("scope map lock");
        assert!(state.recent.len() <= MAX_SCOPES);
    }
    assert!(matches!(
        map.scope_for(&pools[0]),
        Err(ScopeError::TooManyScopes)
    ));
    map.validate_capacity([&pools[0]]).unwrap();
    let again = map.scope_for(&pools[0]).unwrap();
    assert_eq!(again.len(), 1);
    let state = map.state.lock().expect("scope map lock");
    assert!(state.recent.len() <= MAX_SCOPES);
}

#[test]
fn recent_cache_never_grows_past_64() {
    let map = ScopeMap::new();
    // Distinct pool allocations with the same identity share one scope, so
    // the scopes map stays at one entry while the pointer cache cycles.
    let pools: Vec<ProxyPool> = (0..=MAX_SCOPES)
        .map(|_| pool(&["192.0.2.1:1080"]))
        .collect();
    let first = map.scope_for(&pools[0]).unwrap();
    for configured in &pools[1..] {
        let scope = map.scope_for(configured).unwrap();
        assert!(Arc::ptr_eq(&first, &scope));
        let state = map.state.lock().expect("scope map lock");
        assert!(state.recent.len() <= MAX_SCOPES);
    }
    assert_eq!(map.scopes().len(), 1);
    assert_eq!(map.state.lock().expect("scope map lock").recent.len(), 64);
    let again = map.scope_for(&pools[0]).unwrap();
    assert_eq!(again.len(), 1);
    assert!(Arc::ptr_eq(&first, &again));
}

#[test]
fn find_member_matches_the_exact_identity() {
    let members = pool(&[
        "192.0.2.1:1080",
        "http://192.0.2.1:1080",
        "192.0.2.1:1080|alice:secret",
    ]);
    let found = find_member(&members, &config("http://192.0.2.1:1080")).unwrap();
    assert_eq!(found.protocol(), ProxyProtocol::Http);
    let with_login = find_member(&members, &config("192.0.2.1:1080|alice:secret")).unwrap();
    assert!(with_login.credentials().is_some());
    assert!(find_member(&members, &config("192.0.2.9:1080")).is_none());
}

#[test]
fn find_member_matches_ipv6_members_and_rejects_non_literals() {
    let members = pool(&["[2001:db8::1]:1080|alice:secret", "[2001:db8::2]:1080"]);
    let found = find_member(&members, &config("[2001:db8::1]:1080|alice:secret")).unwrap();
    assert_eq!(found.address(), "[2001:db8::1]:1080".parse().unwrap());
    assert!(find_member(&members, &config("[2001:db8::2]:1080")).is_some());
    assert!(find_member(&members, &config("[2001:db8::3]:1080")).is_none());
    assert!(find_member(&members, &config("http://[2001:db8::1]:1080|alice:secret")).is_none());
    let named = ProxyConfig::new(ProxyProtocol::Socks5, "proxy.example".to_owned(), 1080);
    assert!(find_member(&members, &named).is_none());
}

#[test]
fn capacity_check_rejects_new_scopes_past_64_and_mutates_nothing() {
    let map = ScopeMap::new();
    // Fill the map with 64 retained scopes that stay in use.
    let retained: Vec<ProxyPool> = (0..MAX_SCOPES)
        .map(|index| pool(&[&format!("192.0.2.{index}:1080")]))
        .collect();
    let held: Vec<_> = retained
        .iter()
        .map(|pool| map.scope_for(pool).unwrap())
        .collect();
    assert_eq!(map.scopes().len(), MAX_SCOPES);
    // A pool matching a retained scope is still allowed.
    map.validate_capacity(retained.iter()).unwrap();
    // One distinct new pool would take the total to 65: rejected.
    let fresh = pool(&["192.0.3.1:1080"]);
    assert!(matches!(
        map.validate_capacity([&fresh]),
        Err(ScopeError::TooManyScopes)
    ));
    // A mix of retained and new pools also short circuits past the cap.
    assert!(matches!(
        map.validate_capacity(retained.iter().chain([&fresh])),
        Err(ScopeError::TooManyScopes)
    ));
    // The rejected candidates were not inserted.
    assert_eq!(map.scopes().len(), MAX_SCOPES);
    assert!(matches!(
        map.scope_for(&fresh),
        Err(ScopeError::TooManyScopes)
    ));
    assert_eq!(map.scopes().len(), MAX_SCOPES);
    // Duplicate candidates count once: 64 retained + one duplicate stays fine.
    map.validate_capacity(retained.iter().chain(retained.iter()))
        .unwrap();
    drop(held);
}

#[test]
fn serving_without_pinning_leaves_the_assignment_alone() {
    let scope = PoolScope::new(&pool(&["192.0.2.1:1080", "192.0.2.2:1080"])).unwrap();
    let before = scope.candidates("example.com");
    let other = before.last().unwrap().clone();
    scope.record_served(&other);
    assert!(same_member(&scope.candidates("example.com")[0], &before[0]));
}
