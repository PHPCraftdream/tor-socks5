use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use futures::FutureExt;
use hickory_proto::op::Query;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{timeout_at, Instant};

use super::{peer_limit_key, per_peer_limit, MAX_DNS_CONCURRENT_QUERIES};
use crate::types::ResolvedAnswer;

type MissFuture = futures::future::BoxFuture<'static, Option<ResolvedAnswer>>;
type SharedMiss = futures::future::Shared<MissFuture>;

const MAX_FOLLOWERS: usize = 16;

fn key(query: &Query) -> Query {
    let mut key = query.clone();
    key.name.set_fqdn(true);
    key
}

struct Entry {
    shared: SharedMiss,
    participants: usize,
}

type Entries = HashMap<Query, Entry>;

#[derive(Default)]
struct State {
    entries: Entries,
    /// Active participants per canonical peer key; loopback is not tracked.
    peer_counts: HashMap<IpAddr, usize>,
}

type SharedState = Arc<Mutex<State>>;

#[derive(Clone, Default)]
pub(super) struct MissCoalescer(SharedState);

pub(super) enum Registration {
    Leader(SharedMiss, RegistrationGuard),
    Follower(SharedMiss, RegistrationGuard),
    Saturated,
    PeerSaturated,
    NoPermit,
}

pub(super) struct RegistrationGuard {
    state: SharedState,
    key: Query,
    peer: Option<IpAddr>,
}

impl Drop for RegistrationGuard {
    fn drop(&mut self) {
        let Ok(mut state) = self.state.lock() else {
            return;
        };
        let remove = if let Some(entry) = state.entries.get_mut(&self.key) {
            entry.participants -= 1;
            entry.participants == 0
        } else {
            false
        };
        if remove {
            state.entries.remove(&self.key);
        }
        if let Some(peer) = self.peer {
            if let Some(count) = state.peer_counts.get_mut(&peer) {
                *count -= 1;
                if *count == 0 {
                    state.peer_counts.remove(&peer);
                }
            }
        }
    }
}

impl MissCoalescer {
    pub(super) fn register<F, Fut>(
        &self,
        query: &Query,
        peer_ip: IpAddr,
        backend: &Arc<Semaphore>,
        make_leader: F,
    ) -> Registration
    where
        F: FnOnce(OwnedSemaphorePermit) -> Fut,
        Fut: Future<Output = Option<ResolvedAnswer>> + Send + 'static,
    {
        let key = key(query);
        let canonical = peer_ip.to_canonical();
        let peer = (!canonical.is_loopback()).then(|| peer_limit_key(canonical));
        let mut state = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(peer) = peer {
            let active = state.peer_counts.get(&peer).copied().unwrap_or(0);
            if active >= per_peer_limit(MAX_DNS_CONCURRENT_QUERIES) {
                return Registration::PeerSaturated;
            }
        }
        if let Some(entry) = state.entries.get_mut(&key) {
            if entry.participants > MAX_FOLLOWERS {
                return Registration::Saturated;
            }
            entry.participants += 1;
            let shared = entry.shared.clone();
            if let Some(peer) = peer {
                *state.peer_counts.entry(peer).or_insert(0) += 1;
            }
            let guard = RegistrationGuard {
                state: self.0.clone(),
                key,
                peer,
            };
            return Registration::Follower(shared, guard);
        }

        let Ok(permit) = backend.clone().try_acquire_owned() else {
            return Registration::NoPermit;
        };
        let shared = make_leader(permit).boxed().shared();
        state.entries.insert(
            key.clone(),
            Entry {
                shared: shared.clone(),
                participants: 1,
            },
        );
        if let Some(peer) = peer {
            *state.peer_counts.entry(peer).or_insert(0) += 1;
        }
        let guard = RegistrationGuard {
            state: self.0.clone(),
            key,
            peer,
        };
        Registration::Leader(shared, guard)
    }
}

pub(super) async fn await_shared(shared: SharedMiss, deadline: Instant) -> Option<ResolvedAnswer> {
    timeout_at(deadline, shared).await.ok().flatten()
}

#[cfg(test)]
pub(super) fn active(coalescer: &MissCoalescer, query: &Query) -> bool {
    coalescer
        .0
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .entries
        .contains_key(&key(query))
}
