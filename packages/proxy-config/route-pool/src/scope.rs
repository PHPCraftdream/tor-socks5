use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::net::{IpAddr, SocketAddr};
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
            Self::TooManyScopes => {
                write!(
                    f,
                    "more than {MAX_SCOPES} distinct proxy pools in active use"
                )
            }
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
///
/// Matching is allocation-free: `proxy.host` must be a literal address (see
/// [`address_of`]); anything else matches no member.
pub fn find_member<'a>(pool: &'a ProxyPool, proxy: &ProxyConfig) -> Option<&'a Socks5Endpoint> {
    let ip: IpAddr = proxy.host.parse().ok()?;
    let protocol = protocol_tag(proxy.protocol);
    pool.members().iter().find(|member| {
        let address = member.address();
        address.ip() == ip
            && address.port() == proxy.port
            && protocol_tag(member.protocol()) == protocol
            && match member.credentials() {
                Some((user, password)) => {
                    proxy.user.as_deref() == Some(user)
                        && proxy.password.as_deref() == Some(password)
                }
                None => proxy.user.is_none() && proxy.password.is_none(),
            }
    })
}

/// Address, port, protocol tag and credentials of one member.
type MemberIdentity = (IpAddr, u16, u8, Option<String>);

/// Raw address of a pool's member slice, used as a fast cache key.
fn members_key(pool: &ProxyPool) -> usize {
    pool.members().as_ptr() as usize
}

#[derive(Default)]
struct ScopeMapState {
    scopes: HashMap<Vec<MemberIdentity>, Arc<PoolScope>>,
    // Keeping the owner prevents member-slice pointer reuse.
    recent: HashMap<usize, (ProxyPool, Arc<PoolScope>)>,
    // Insertion order of `recent` keys, oldest first.
    recent_order: VecDeque<usize>,
}

impl ScopeMapState {
    /// Records a resolved scope in the bounded pointer cache.
    fn remember(&mut self, pool: &ProxyPool, scope: &Arc<PoolScope>) {
        let key = members_key(pool);
        if let Some((owner, _)) = self.recent.get(&key) {
            if std::ptr::eq(pool.members(), owner.members()) {
                self.recent.insert(key, (pool.clone(), Arc::clone(scope)));
                return;
            }
            // The slice address was recycled by a different pool.
            self.recent.remove(&key);
            self.recent_order.retain(|ordered| *ordered != key);
        }
        while self.recent.len() >= MAX_SCOPES {
            let Some(oldest) = self.recent_order.pop_front() else {
                break;
            };
            self.recent.remove(&oldest);
        }
        self.recent_order.push_back(key);
        self.recent.insert(key, (pool.clone(), Arc::clone(scope)));
    }

    /// Removes scopes that are no longer configured and that nothing outside
    /// the map holds.
    ///
    /// `keep` holds the identities of the pools that remain configured; their
    /// scopes are never evicted, so quarantine and site assignments survive an
    /// idle period. References kept by `recent` are part of the map: a scope
    /// is unused when its strong count is exactly the map entry plus its cache
    /// entries.
    fn evict_unconfigured(&mut self, keep: &HashSet<Vec<MemberIdentity>>) -> usize {
        let mut cached: HashMap<*const PoolScope, usize> = HashMap::new();
        for (_, scope) in self.recent.values() {
            *cached.entry(Arc::as_ptr(scope)).or_insert(0) += 1;
        }
        let mut evicted: HashSet<*const PoolScope> = HashSet::new();
        let before = self.scopes.len();
        self.scopes.retain(|identity, scope| {
            if keep.contains(identity) {
                return true;
            }
            let internal = 1 + cached.get(&Arc::as_ptr(scope)).copied().unwrap_or(0);
            if Arc::strong_count(scope) == internal {
                evicted.insert(Arc::as_ptr(scope));
                false
            } else {
                true
            }
        });
        let removed = before - self.scopes.len();
        if !evicted.is_empty() {
            self.recent
                .retain(|_, (_, scope)| !evicted.contains(&Arc::as_ptr(scope)));
            let recent = &self.recent;
            self.recent_order.retain(|key| recent.contains_key(key));
        }
        if removed > 0 {
            let remaining = self.scopes.len();
            tracing::warn!(
                evicted = removed,
                remaining,
                "proxy pool scope capacity reached; evicted {removed} unconfigured unused pool scopes, {remaining} remaining"
            );
        }
        removed
    }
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
    /// never held across an await point. At capacity this fails closed with
    /// [`ScopeError::TooManyScopes`]: only [`ScopeMap::validate_capacity`]
    /// removes scopes, and only compositions no longer configured are
    /// removed, so configured-but-idle pools keep their state.
    pub fn scope_for(&self, pool: &ProxyPool) -> Result<Arc<PoolScope>, ScopeError> {
        let key = members_key(pool);
        {
            let state = self.state.lock().expect("scope map lock");
            if let Some((_, scope)) = state
                .recent
                .get(&key)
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
            state.remember(pool, &scope);
            return Ok(scope);
        }
        if state.scopes.len() >= MAX_SCOPES {
            return Err(ScopeError::TooManyScopes);
        }
        let scope = Arc::new(PoolScope::new(pool)?);
        state.scopes.insert(identity, Arc::clone(&scope));
        state.remember(pool, &scope);
        Ok(scope)
    }

    /// Checks that admitting every pool in `pools` would not exceed the
    /// scope capacity, counting scopes already retained plus the distinct
    /// identities of the candidates.
    ///
    /// Reads the retained keys and the candidate identities under the same
    /// lock and stops as soon as the total passes `MAX_SCOPES`. When capacity
    /// would be exceeded, unused scopes whose identities are no longer among
    /// the candidates are evicted; configured-but-idle pools keep their
    /// state, and unused scopes still configured are never removed.
    pub fn validate_capacity<'a>(
        &self,
        pools: impl IntoIterator<Item = &'a ProxyPool>,
    ) -> Result<(), ScopeError> {
        let candidates: Vec<Vec<MemberIdentity>> = pools.into_iter().map(pool_identity).collect();
        let keep: HashSet<Vec<MemberIdentity>> = candidates.iter().cloned().collect();
        let mut state = self.state.lock().expect("scope map lock");
        let exceeds = |state: &ScopeMapState| {
            let mut distinct: HashSet<Vec<MemberIdentity>> = state.scopes.keys().cloned().collect();
            for identity in &candidates {
                distinct.insert(identity.clone());
                if distinct.len() > MAX_SCOPES {
                    return true;
                }
            }
            false
        };
        if !exceeds(&state) {
            return Ok(());
        }
        state.evict_unconfigured(&keep);
        if exceeds(&state) {
            return Err(ScopeError::TooManyScopes);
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
                member.address().ip(),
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
#[path = "scope_tests.rs"]
mod tests;
