use std::collections::HashMap;
use std::fmt;
use std::net::SocketAddr;
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use client_acl::{ProxyPool, Socks5Endpoint};
use resocks5_net::rating::{QuarantinePolicy, RatingPolicy, UpstreamState};
use resocks5_net::rotator::{ProxyRotator, RotatorError, UpstreamProbeClaim};
use resocks5_net::types::{ProxyConfig, ProxyProtocol};

/// How long a site stays assigned to the member that last served it.
const STICKY_TTL: Duration = Duration::from_secs(24 * 60 * 60);
/// Upper bound of remembered site assignments per pool.
const STICKY_MAX_ENTRIES: usize = 16_384;
/// Pools kept alive at once; accounts with identical pools share one scope.
const MAX_SCOPES: usize = 64;

/// A pool could not be turned into a rotation scope.
#[derive(Debug)]
pub enum ScopeError {
    /// A member carries credentials the proxy client cannot encode.
    InvalidCredentials,
    /// The rotator refused the member list or policy.
    Rotator(RotatorError),
    /// Too many distinct pools are active at the same time.
    TooManyScopes,
}

impl fmt::Display for ScopeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidCredentials => f.write_str("invalid proxy pool credentials"),
            Self::Rotator(error) => write!(f, "proxy pool rotation setup failed: {error}"),
            Self::TooManyScopes => write!(f, "more than {MAX_SCOPES} distinct proxy pools"),
        }
    }
}

impl std::error::Error for ScopeError {}

/// Client-side proxy description of one configured pool member.
pub fn proxy_config(endpoint: &Socks5Endpoint) -> Result<ProxyConfig, ScopeError> {
    let proxy = ProxyConfig::new(
        endpoint.protocol(),
        endpoint.address().ip().to_string(),
        endpoint.address().port(),
    );
    match endpoint.credentials() {
        Some((user, password)) => proxy
            .try_with_auth(user, password)
            .map_err(|_| ScopeError::InvalidCredentials),
        None => Ok(proxy),
    }
}

/// Whether a member takes part in rotation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum MemberState {
    /// In rotation.
    Alive,
    /// Out of rotation until its back-off is over.
    Quarantined,
    /// Back-off is over; a background probe decides.
    Probation,
}

/// Health of one pool member. Carries no credentials.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct MemberHealth {
    /// Proxy protocol of the member.
    pub protocol: ProxyProtocol,
    /// Address the member is dialed at.
    pub address: SocketAddr,
    /// Rotation state.
    pub state: MemberState,
    /// Rest of the back-off.
    pub remaining: Duration,
    /// Quarantines in a row.
    pub trips: u32,
    /// Hard failures in a row.
    pub failures: u32,
}

/// Rotation state of one pool: ratings, quarantine and site assignments.
///
/// Assignments are shared by everything that uses the same scope, so two
/// accounts with an identical pool see the same member for the same site.
pub struct PoolScope {
    rotator: ProxyRotator,
}

impl PoolScope {
    /// Builds the scope of a pool with the default rating and quarantine policy.
    pub fn new(pool: &ProxyPool) -> Result<Self, ScopeError> {
        Self::with_quarantine(pool, QuarantinePolicy::default())
    }

    fn with_quarantine(pool: &ProxyPool, quarantine: QuarantinePolicy) -> Result<Self, ScopeError> {
        let proxies = pool
            .members()
            .iter()
            .map(proxy_config)
            .collect::<Result<Vec<_>, _>>()?;
        let rotator = ProxyRotator::try_with_quarantine(
            proxies,
            RatingPolicy::default(),
            quarantine,
            STICKY_MAX_ENTRIES,
            STICKY_TTL,
        )
        .map_err(ScopeError::Rotator)?;
        Ok(Self { rotator })
    }

    /// Number of distinct members.
    pub fn len(&self) -> usize {
        self.rotator.len()
    }

    /// Always `false`: a scope is built from a non-empty pool.
    pub fn is_empty(&self) -> bool {
        self.rotator.is_empty()
    }

    /// Members to try for `key`, best first, without repeats.
    ///
    /// Order: the member that last served the site, the site's deterministic
    /// home member, then the rotator's weighted order. Quarantined members are
    /// absent while a healthy one exists; when none is healthy the order still
    /// lists every member, so a fully failed pool keeps being retried.
    pub fn candidates(&self, key: &str) -> Vec<Arc<ProxyConfig>> {
        order_candidates(self.rotator.get_linked(key), key, self.rotator.pick_order())
    }

    /// Records a successful connection and keeps the site on this member.
    pub fn record_success(&self, proxy: &Arc<ProxyConfig>, key: &str) {
        self.rotator.record_success(proxy);
        self.rotator.link_proxy(key, Arc::clone(proxy));
    }

    /// Records that the member served a connection without pinning the site.
    pub fn record_served(&self, proxy: &Arc<ProxyConfig>) {
        self.rotator.record_success(proxy);
    }

    /// Records a failure of the proxy itself; `hard` counts toward quarantine.
    pub fn record_failure(&self, proxy: &ProxyConfig, hard: bool) {
        if hard {
            if let Some(duration) = self.rotator.record_hard_failure(proxy) {
                tracing::warn!(
                    member = self.member_index(proxy),
                    quarantined_for = ?duration,
                    "proxy pool member quarantined"
                );
            }
        } else {
            self.rotator.record_failure(proxy);
        }
    }

    /// Position of the member in configuration order, for logs that must not
    /// carry addresses or credentials.
    fn member_index(&self, proxy: &ProxyConfig) -> usize {
        self.rotator
            .all_proxies()
            .iter()
            .position(|member| same_member(member, proxy))
            .unwrap_or(usize::MAX)
    }

    /// Health of every member, in configuration order.
    pub fn health(&self) -> Vec<MemberHealth> {
        self.rotator
            .health()
            .into_iter()
            .filter_map(|entry| {
                Some(MemberHealth {
                    protocol: entry.proxy.protocol,
                    address: address_of(&entry.proxy)?,
                    state: match entry.health.state {
                        UpstreamState::Alive => MemberState::Alive,
                        UpstreamState::Probation => MemberState::Probation,
                        // Anything new in the library counts as out of rotation.
                        _ => MemberState::Quarantined,
                    },
                    remaining: entry.health.remaining,
                    trips: entry.health.trips,
                    failures: entry.health.consecutive,
                })
            })
            .collect()
    }

    /// Takes the members at `address` out of rotation; background probes bring
    /// them back. Returns how many there are.
    ///
    /// A pool with no healthy member left is still tried, never bypassed.
    pub fn quarantine(&self, address: SocketAddr) -> usize {
        self.each_at(address, |member| {
            self.rotator.quarantine_now(member);
        })
    }

    /// Puts the members at `address` back into rotation. Returns how many
    /// there are.
    pub fn release(&self, address: SocketAddr) -> usize {
        self.each_at(address, |member| self.rotator.record_success(member))
    }

    fn each_at(&self, address: SocketAddr, apply: impl Fn(&Arc<ProxyConfig>)) -> usize {
        self.rotator
            .all_proxies()
            .iter()
            .filter(|member| address_of(member) == Some(address))
            .map(apply)
            .count()
    }

    /// Claims the quarantined members whose back-off is over.
    pub fn take_probe_claims(&self) -> Vec<UpstreamProbeClaim> {
        self.rotator.take_probe_claims()
    }

    /// Applies a successful probe; stale claims change nothing.
    pub fn probe_succeeded(&self, claim: &UpstreamProbeClaim) -> bool {
        let applied = self.rotator.record_success_for(claim);
        if applied {
            tracing::info!(
                member = self.member_index(&claim.proxy),
                "proxy pool member answered a probe and returned to rotation"
            );
        }
        applied
    }

    /// Applies a failed probe; stale claims change nothing.
    pub fn probe_failed(&self, claim: &UpstreamProbeClaim) -> Option<Duration> {
        self.rotator.record_hard_failure_for(claim)
    }

    /// Whether the member is currently quarantined or on probation.
    pub fn is_quarantined(&self, proxy: &ProxyConfig) -> bool {
        self.rotator.is_quarantined(proxy)
    }

    #[cfg(test)]
    pub(crate) fn make_probe_due(&self, proxy: &Arc<ProxyConfig>) {
        use resocks5_net::rating::Health;
        use resocks5_net::rotator::UpstreamHealth;
        let health = Health::new(UpstreamState::Probation, Duration::ZERO, 1, 3);
        let restored = self
            .rotator
            .restore_health(&[UpstreamHealth::new(Arc::clone(proxy), health)]);
        assert_eq!(restored, 1);
    }
}

/// The configured member of `pool` that `proxy` was built from.
pub fn find_member<'a>(pool: &'a ProxyPool, proxy: &ProxyConfig) -> Option<&'a Socks5Endpoint> {
    pool.members().iter().find(|member| {
        proxy_config(member)
            .map(|candidate| same_member(&candidate, proxy))
            .unwrap_or(false)
    })
}

/// Address, port, protocol tag and credentials of one member.
type MemberIdentity = (String, u16, u8, Option<String>);

#[derive(Default)]
struct ScopeMapState {
    scopes: HashMap<Vec<MemberIdentity>, Arc<PoolScope>>,
    // Keeping the owner prevents member-slice pointer reuse.
    last_hit: Option<(ProxyPool, Arc<PoolScope>)>,
}

/// Shared scopes keyed by the exact member set of a pool.
#[derive(Default)]
pub struct ScopeMap {
    state: Mutex<ScopeMapState>,
    #[cfg(test)]
    identity_builds: AtomicUsize,
}

impl ScopeMap {
    /// Creates an empty map.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the scope of `pool`, creating it on first use.
    ///
    /// Pools with the same members in any order share one scope. The lock is
    /// never held across an await point.
    pub fn scope_for(&self, pool: &ProxyPool) -> Result<Arc<PoolScope>, ScopeError> {
        {
            let state = self.state.lock().expect("scope map lock");
            if let Some((_, scope)) = state
                .last_hit
                .as_ref()
                .filter(|(owner, _)| std::ptr::eq(pool.members(), owner.members()))
            {
                return Ok(Arc::clone(scope));
            }
        }

        #[cfg(test)]
        self.identity_builds.fetch_add(1, Ordering::Relaxed);
        let identity = pool_identity(pool);
        let mut state = self.state.lock().expect("scope map lock");
        if let Some(scope) = state.scopes.get(&identity) {
            let scope = Arc::clone(scope);
            state.last_hit = Some((pool.clone(), Arc::clone(&scope)));
            return Ok(scope);
        }
        if state.scopes.len() >= MAX_SCOPES {
            return Err(ScopeError::TooManyScopes);
        }
        let scope = Arc::new(PoolScope::new(pool)?);
        state.scopes.insert(identity, Arc::clone(&scope));
        state.last_hit = Some((pool.clone(), Arc::clone(&scope)));
        Ok(scope)
    }

    /// Checks that admitting every pool in `pools` would not exceed the
    /// scope capacity, counting scopes already retained plus the distinct
    /// identities of the candidates.
    ///
    /// Reads the retained keys and the candidate identities under the same
    /// lock, mutates nothing, and stops as soon as the total passes
    /// `MAX_SCOPES`.
    pub fn validate_capacity<'a>(
        &self,
        pools: impl IntoIterator<Item = &'a ProxyPool>,
    ) -> Result<(), ScopeError> {
        let scopes = self.state.lock().expect("scope map lock");
        let mut distinct: std::collections::HashSet<Vec<MemberIdentity>> =
            scopes.scopes.keys().cloned().collect();
        for pool in pools {
            distinct.insert(pool_identity(pool));
            if distinct.len() > MAX_SCOPES {
                return Err(ScopeError::TooManyScopes);
            }
        }
        Ok(())
    }

    /// Every scope created so far; used to start background probing.
    pub fn scopes(&self) -> Vec<Arc<PoolScope>> {
        self.state
            .lock()
            .expect("scope map lock")
            .scopes
            .values()
            .cloned()
            .collect()
    }
}

/// Sorted member identities of `pool`, shared by scope lookup and capacity
/// checks so both use the exact same key equality.
fn pool_identity(pool: &ProxyPool) -> Vec<MemberIdentity> {
    let mut identity: Vec<_> = pool
        .members()
        .iter()
        .map(|member| {
            (
                member.address().ip().to_string(),
                member.address().port(),
                protocol_tag(member.protocol()),
                member
                    .credentials()
                    .map(|(user, password)| format!("{user}:{password}")),
            )
        })
        .collect();
    identity.sort();
    identity
}

fn protocol_tag(protocol: ProxyProtocol) -> u8 {
    match protocol {
        ProxyProtocol::Socks5 => 0,
        ProxyProtocol::Http => 1,
        ProxyProtocol::Https => 2,
    }
}

/// Members are built from literal addresses, see [`proxy_config`].
fn address_of(proxy: &ProxyConfig) -> Option<SocketAddr> {
    Some(SocketAddr::new(proxy.host.parse().ok()?, proxy.port))
}

fn same_member(a: &ProxyConfig, b: &ProxyConfig) -> bool {
    a.host == b.host
        && a.port == b.port
        && a.protocol == b.protocol
        && a.user == b.user
        && a.password == b.password
}

/// Deterministic score of a member for a site (FNV-1a, highest score wins).
///
/// Used only to spread sites over members, so a plain non-cryptographic hash
/// is enough; the mapping is stable across restarts and Rust versions.
fn home_score(key: &str, member: &ProxyConfig) -> u64 {
    const OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
    const PRIME: u64 = 0x0000_0100_0000_01b3;
    let mut hash = OFFSET;
    let mut feed = |bytes: &[u8]| {
        for byte in bytes {
            hash ^= u64::from(*byte);
            hash = hash.wrapping_mul(PRIME);
        }
    };
    feed(key.as_bytes());
    feed(&[0xff]);
    feed(member.host.as_bytes());
    feed(&member.port.to_be_bytes());
    feed(&[protocol_tag(member.protocol)]);
    feed(member.user.as_deref().unwrap_or_default().as_bytes());
    hash
}

/// The member with the highest score among `members` (first wins a tie).
fn home_member<'a>(key: &str, members: &'a [Arc<ProxyConfig>]) -> Option<&'a Arc<ProxyConfig>> {
    let mut best: Option<(u64, &Arc<ProxyConfig>)> = None;
    for member in members {
        let score = home_score(key, member);
        if best.is_none_or(|(top, _)| score > top) {
            best = Some((score, member));
        }
    }
    best.map(|(_, member)| member)
}

/// Combines the sticky member, the home member and the weighted order.
fn order_candidates(
    linked: Option<Arc<ProxyConfig>>,
    key: &str,
    weighted: Vec<Arc<ProxyConfig>>,
) -> Vec<Arc<ProxyConfig>> {
    let mut ordered: Vec<Arc<ProxyConfig>> = Vec::with_capacity(weighted.len() + 1);
    let mut push = |candidate: &Arc<ProxyConfig>| {
        if !ordered.iter().any(|seen| same_member(seen, candidate)) {
            ordered.push(Arc::clone(candidate));
        }
    };
    if let Some(linked) = &linked {
        push(linked);
    }
    if let Some(home) = home_member(key, &weighted) {
        push(home);
    }
    for candidate in &weighted {
        push(candidate);
    }
    ordered
}

#[cfg(test)]
mod tests {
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
    fn capacity_check_rejects_new_scopes_past_64_and_mutates_nothing() {
        let map = ScopeMap::new();
        // Fill the map with 64 retained scopes.
        let retained: Vec<ProxyPool> = (0..MAX_SCOPES)
            .map(|index| pool(&[&format!("192.0.2.{index}:1080")]))
            .collect();
        for pool in &retained {
            map.scope_for(pool).unwrap();
        }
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
    }

    #[test]
    fn serving_without_pinning_leaves_the_assignment_alone() {
        let scope = PoolScope::new(&pool(&["192.0.2.1:1080", "192.0.2.2:1080"])).unwrap();
        let before = scope.candidates("example.com");
        let other = before.last().unwrap().clone();
        scope.record_served(&other);
        assert!(same_member(&scope.candidates("example.com")[0], &before[0]));
    }
}
