//! Process-wide mailbox between the JNI calls and the running watchdog.

use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::sync::Notify;

use super::health::Health;

pub(super) const WAKE: u8 = 1;
pub(super) const NETWORK_CHANGED: u8 = 2;

/// Pending events are bits, so repeats coalesce.
pub(super) struct Link {
    pending: AtomicU8,
    health: AtomicU8,
    pub(super) notify: Notify,
}

static LINK: Mutex<Option<Arc<Link>>> = Mutex::new(None);

fn slot() -> MutexGuard<'static, Option<Arc<Link>>> {
    LINK.lock().unwrap_or_else(|p| p.into_inner())
}

const STATES: [Health; 4] = [
    Health::Ok,
    Health::Checking,
    Health::Recovering,
    Health::Failed,
];

impl Link {
    fn new() -> Self {
        Self {
            pending: AtomicU8::new(0),
            health: AtomicU8::new(Health::Ok as u8),
            notify: Notify::new(),
        }
    }

    #[cfg(test)]
    pub(super) fn for_test() -> Self {
        Self::new()
    }

    pub(super) fn take(&self) -> u8 {
        self.pending.swap(0, Ordering::SeqCst)
    }

    pub(super) fn publish(&self, health: Health) {
        self.health.store(health as u8, Ordering::SeqCst);
    }

    #[cfg(test)]
    pub(super) fn health(&self) -> Health {
        STATES[usize::from(self.health.load(Ordering::SeqCst))]
    }
}

/// Held by the watchdog task; dropping it unregisters.
pub(crate) struct Registration(pub(super) Arc<Link>);

impl Drop for Registration {
    fn drop(&mut self) {
        let mut slot = slot();
        if slot.as_ref().is_some_and(|l| Arc::ptr_eq(l, &self.0)) {
            *slot = None;
        }
    }
}

pub(crate) fn register() -> Registration {
    let link = Arc::new(Link::new());
    *slot() = Some(Arc::clone(&link));
    Registration(link)
}

/// `0` = device woke up, `1` = default network changed. Returns at once;
/// does nothing without a running watchdog.
pub(crate) fn notify(event: i32) {
    let bit = match event {
        0 => WAKE,
        1 => NETWORK_CHANGED,
        _ => return,
    };
    if let Some(link) = slot().as_ref() {
        link.pending.fetch_or(bit, Ordering::SeqCst);
        link.notify.notify_one();
    }
}

pub(crate) fn health() -> Option<&'static str> {
    let code = slot().as_ref()?.health.load(Ordering::SeqCst);
    STATES.get(usize::from(code)).map(|state| state.as_str())
}
