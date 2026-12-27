//! Connectivity watchdog: probes the live tunnel, rebuilds channels and
//! publishes the health `nativeGetHealth` reports.

mod driver;
mod health;
mod link;
mod sleep;

pub(super) use driver::run;
pub(super) use link::register;
pub(crate) use link::{health, notify};
