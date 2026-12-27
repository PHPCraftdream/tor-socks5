//! Connectivity watchdog: probes the live tunnel, rebuilds channels and
//! publishes the health `nativeGetHealth` reports.

mod driver;
mod health;
mod link;
mod sleep;

pub(super) use driver::run;
pub(super) use link::register;
pub(crate) use link::{health, notify};

/// Read-and-clear the registration's pending event bits (test-only).
#[cfg(test)]
pub(crate) fn take_pending(registration: &Registration) -> u8 {
    registration.0.take()
}

#[cfg(test)]
pub(super) const PENDING_NETWORK_CHANGED: u8 = link::NETWORK_CHANGED;

#[cfg(test)]
pub(crate) use link::Registration;
