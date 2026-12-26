use std::{
    net::SocketAddr,
    sync::{Arc, RwLock},
};
use tor_socks5_runtime::conn_health::{ConnHealthCounters, ConnHealthSnapshot};
use tor_socks5_runtime::tor_watchdog::TorHandle;

type BootstrapReader = Box<dyn Fn() -> Option<(bool, f32)> + Send + Sync>;

/// Read-only live measurements for a single server run.
#[derive(Clone)]
pub struct ServerMetrics(Arc<Measurements>);

struct Measurements {
    counters: ConnHealthCounters,
    bootstrap: Option<RwLock<Option<BootstrapReader>>>,
    dns: Option<tokio::sync::watch::Receiver<Vec<SocketAddr>>>,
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
    ) -> Self {
        Self(Arc::new(Measurements {
            counters: ConnHealthCounters::default(),
            bootstrap: uses_tor.then(|| RwLock::new(None)),
            dns,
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
