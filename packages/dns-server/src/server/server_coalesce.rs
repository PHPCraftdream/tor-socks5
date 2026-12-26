use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, Mutex};

use futures::FutureExt;
use hickory_proto::op::Query;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::{timeout_at, Instant};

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

#[derive(Clone, Default)]
pub(super) struct MissCoalescer(Arc<Mutex<Entries>>);

pub(super) enum Registration {
    Leader(SharedMiss, RegistrationGuard),
    Follower(SharedMiss, RegistrationGuard),
    Saturated,
    NoPermit,
}

pub(super) struct RegistrationGuard {
    entries: Arc<Mutex<Entries>>,
    key: Query,
}

impl Drop for RegistrationGuard {
    fn drop(&mut self) {
        let Ok(mut entries) = self.entries.lock() else {
            return;
        };
        let remove = if let Some(entry) = entries.get_mut(&self.key) {
            entry.participants -= 1;
            entry.participants == 0
        } else {
            false
        };
        if remove {
            entries.remove(&self.key);
        }
    }
}

impl MissCoalescer {
    pub(super) fn register<F, Fut>(
        &self,
        query: &Query,
        backend: &Arc<Semaphore>,
        make_leader: F,
    ) -> Registration
    where
        F: FnOnce(OwnedSemaphorePermit) -> Fut,
        Fut: Future<Output = Option<ResolvedAnswer>> + Send + 'static,
    {
        let key = key(query);
        let mut entries = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = entries.get_mut(&key) {
            if entry.participants > MAX_FOLLOWERS {
                return Registration::Saturated;
            }
            entry.participants += 1;
            let guard = RegistrationGuard {
                entries: self.0.clone(),
                key,
            };
            return Registration::Follower(entry.shared.clone(), guard);
        }

        let Ok(permit) = backend.clone().try_acquire_owned() else {
            return Registration::NoPermit;
        };
        let shared = make_leader(permit).boxed().shared();
        entries.insert(
            key.clone(),
            Entry {
                shared: shared.clone(),
                participants: 1,
            },
        );
        let guard = RegistrationGuard {
            entries: self.0.clone(),
            key,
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
        .contains_key(&key(query))
}
