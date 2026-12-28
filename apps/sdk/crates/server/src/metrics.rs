use std::{
    net::SocketAddr,
    sync::{Arc, RwLock},
};

use arti_wrapper::PostPools;
use route_pool::{MemberHealth, PoolScope, ScopeMap};
use tor_socks5_runtime::conn_health::{ConnHealthCounters, ConnHealthSnapshot};
use tor_socks5_runtime::tor_watchdog::TorHandle;

/// The hop a proxy pool serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PoolHop {
    /// Between this host and Tor.
    Pre,
    /// Between the Tor exit and the destination.
    Post,
}

/// Rotation state of the proxy pools of a running server. A pool appears with
/// its first connection; changes are not persisted.
#[derive(Clone)]
pub struct PoolControl {
    pre: Arc<ScopeMap>,
    post: Arc<PostPools>,
}

impl PoolControl {
    fn scopes(&self, hop: PoolHop) -> Vec<Arc<PoolScope>> {
        match hop {
            PoolHop::Pre => self.pre.scopes(),
            PoolHop::Post => self.post.scope_map().scopes(),
        }
    }

    /// Members of every pool of `hop` in use, one list per pool.
    pub fn health(&self, hop: PoolHop) -> Vec<Vec<MemberHealth>> {
        self.scopes(hop).iter().map(|s| s.health()).collect()
    }

    /// Takes the members at `address` out of rotation in every pool of `hop`;
    /// background probes bring them back. Returns how many were found.
    pub fn quarantine(&self, hop: PoolHop, address: SocketAddr) -> usize {
        self.scopes(hop).iter().map(|s| s.quarantine(address)).sum()
    }

    /// Puts the members at `address` back into rotation in every pool of `hop`.
    /// Returns how many were found.
    pub fn release(&self, hop: PoolHop, address: SocketAddr) -> usize {
        self.scopes(hop).iter().map(|s| s.release(address)).sum()
    }
}

type BootstrapReader = Box<dyn Fn() -> Option<(bool, f32)> + Send + Sync>;

/// Read-only live measurements for a single server run.
#[derive(Clone)]
pub struct ServerMetrics(Arc<Measurements>);

struct Measurements {
    counters: ConnHealthCounters,
    bootstrap: Option<RwLock<Option<BootstrapReader>>>,
    dns: Option<tokio::sync::watch::Receiver<Vec<SocketAddr>>>,
    pools: PoolControl,
}

impl std::fmt::Debug for ServerMetrics {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("ServerMetrics")
    }
}

impl ServerMetrics {
    pub(crate) fn new(
        uses_tor: bool,
        dns: Option<tokio::sync::watch::Receiver<Vec<SocketAddr>>>,
        pre: Arc<ScopeMap>,
        post: Arc<PostPools>,
    ) -> Self {
        Self(Arc::new(Measurements {
            counters: ConnHealthCounters::default(),
            bootstrap: uses_tor.then(|| RwLock::new(None)),
            dns,
            pools: PoolControl { pre, post },
        }))
    }

    pub(crate) fn counters(&self) -> ConnHealthCounters {
        self.0.counters.clone()
    }

    pub(crate) fn observe(&self, handle: &TorHandle) {
        if let Some(slot) = &self.0.bootstrap {
            *slot.write().unwrap_or_else(|e| e.into_inner()) =
                Some(Box::new(handle.bootstrap_reader()));
        }
    }

    #[cfg(test)]
    pub(crate) fn dns_for_test(&self) -> tokio::sync::watch::Receiver<Vec<SocketAddr>> {
        self.0.dns.clone().unwrap()
    }

    /// Actual DNS sockets, including recovered pairs. None means disabled;
    /// an empty list means pending or no longer listening.
    pub fn dns_listeners(&self) -> Option<Vec<SocketAddr>> {
        let rx = self.0.dns.as_ref()?;
        Some(if rx.has_changed().is_err() {
            Vec::new()
        } else {
            rx.borrow().clone()
        })
    }

    /// The DNS producer stopped (including a nonfatal background bind failure).
    pub fn dns_exited(&self) -> bool {
        self.0
            .dns
            .as_ref()
            .is_some_and(|rx| rx.has_changed().is_err())
    }

    /// In-flight gauge and current logger window, without draining events.
    pub fn connections(&self) -> ConnHealthSnapshot {
        self.0.counters.snapshot()
    }

    /// The proxy pools of this run.
    pub fn pools(&self) -> &PoolControl {
        &self.0.pools
    }

    /// Whether this run actually uses Tor rather than upstream egress.
    pub fn uses_tor(&self) -> bool {
        self.0.bootstrap.is_some()
    }

    /// Arti readiness and fractional progress, if a sample is available.
    pub fn bootstrap(&self) -> Option<(bool, f32)> {
        let reader = self.0.bootstrap.as_ref()?.try_read().ok()?;
        reader.as_ref()?()
    }
}

#[cfg(test)]
mod pool_tests {
    use super::*;
    use route_pool::MemberState;

    #[test]
    fn a_change_reaches_every_pool_of_its_hop_only() {
        let pool = |members: &[&str]| {
            proxy_config::ProxyPool::new(members.iter().map(|m| m.parse().unwrap()).collect())
                .unwrap()
        };
        let (pre, post) = (Arc::new(ScopeMap::new()), Arc::new(PostPools::new()));
        let metrics = ServerMetrics::new(true, None, pre.clone(), post.clone());
        let pools = metrics.pools();
        assert!(pools.health(PoolHop::Pre).is_empty());

        let shared = "192.0.2.1:1080";
        pre.scope_for(&pool(&[shared, "192.0.2.2:1080"])).unwrap();
        pre.scope_for(&pool(&[shared, "192.0.2.3:1080"])).unwrap();
        post.scope_map().scope_for(&pool(&[shared])).unwrap();
        let address = shared.parse().unwrap();
        let out = |hop| {
            pools
                .health(hop)
                .into_iter()
                .flatten()
                .filter(|m| m.state == MemberState::Quarantined)
                .count()
        };

        assert_eq!(pools.quarantine(PoolHop::Pre, address), 2);
        assert_eq!((out(PoolHop::Pre), out(PoolHop::Post)), (2, 0));
        assert_eq!(pools.release(PoolHop::Pre, address), 2);
        assert_eq!(out(PoolHop::Pre), 0);
    }
}
