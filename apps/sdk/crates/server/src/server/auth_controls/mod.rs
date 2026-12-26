//! Bounded per-source authentication controls shared by protocol adapters.
//!
//! Call [`AuthControls::begin`] before credential lookup/verification, and call
//! [`VerificationPermit::finish`] with the verification result afterward. A
//! dropped permit (including unwind/cancellation) releases the in-flight slot
//! without recording a failed credential. Keep credential failure responses
//! identical for every [`BeginError`].

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

const FAILURE_COOLDOWN: Duration = Duration::from_secs(1);
const PRUNE_INTERVAL: Duration = Duration::from_secs(1);
const DEFAULT_MAX_SOURCES: usize = 4096;
const WARNING_INTERVAL: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug)]
struct SourceState {
    in_flight: bool,
    cooling_until: Option<Instant>,
}

/// Bounded, shared per-source-IP authentication policy.
pub(super) struct AuthControls {
    max_sources: usize,
    sources: Mutex<HashMap<IpAddr, SourceState>>,
    last_prune: Mutex<Option<Instant>>,
}

/// Rejection reason; protocol adapters should return the same generic failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum BeginError {
    /// A verification for this IP is already in flight.
    Busy,
    /// A failed verification has not yet passed its one-second cooldown.
    CoolingDown,
    /// The bounded table is full of live entries; no entry was evicted.
    Full,
}

/// RAII reservation for one synchronous credential verification.
pub(crate) struct VerificationPermit<'a> {
    controls: &'a AuthControls,
    ip: IpAddr,
    active: bool,
}

impl AuthControls {
    /// Construct controls with a hard maximum remembered-source count.
    pub(super) fn new(max_sources: usize) -> Self {
        Self {
            max_sources,
            sources: Mutex::new(HashMap::new()),
            last_prune: Mutex::new(None),
        }
    }

    /// Reserve a source for verification. Mapped IPv6 is canonicalized.
    /// No mutex remains held during caller-owned credential work.
    pub(crate) fn begin(
        &self,
        ip: IpAddr,
        now: Instant,
    ) -> Result<VerificationPermit<'_>, BeginError> {
        let ip = ip.to_canonical();
        let mut sources = self
            .sources
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if let Some(state) = sources.get_mut(&ip) {
            if state.in_flight {
                return Err(BeginError::Busy);
            }
            if state.cooling_until.is_some_and(|until| now < until) {
                return Err(BeginError::CoolingDown);
            }
            state.cooling_until = None;
            state.in_flight = true;
            return Ok(VerificationPermit {
                controls: self,
                ip,
                active: true,
            });
        }

        if sources.len() >= self.max_sources {
            let should_prune = {
                let mut last = self
                    .last_prune
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let due = last.is_none_or(|previous| {
                    now.saturating_duration_since(previous) >= PRUNE_INTERVAL
                });
                if due {
                    *last = Some(now);
                }
                due
            };
            if should_prune {
                sources.retain(|_, state| {
                    state.in_flight || state.cooling_until.is_some_and(|until| now < until)
                });
            }
        }
        if sources.len() >= self.max_sources {
            return Err(BeginError::Full);
        }
        sources.insert(
            ip,
            SourceState {
                in_flight: true,
                cooling_until: None,
            },
        );
        Ok(VerificationPermit {
            controls: self,
            ip,
            active: true,
        })
    }

    #[cfg(test)]
    fn tracked_sources(&self) -> usize {
        self.sources
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }
}

impl VerificationPermit<'_> {
    /// Complete verification: failure arms one second; success removes state.
    pub(crate) fn finish(mut self, verified: bool, now: Instant) {
        let mut sources = self
            .controls
            .sources
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(state) = sources.get_mut(&self.ip) {
            state.in_flight = false;
            if verified {
                sources.remove(&self.ip);
            } else {
                state.cooling_until = Some(now + FAILURE_COOLDOWN);
            }
        }
        self.active = false;
    }
}

impl Drop for VerificationPermit<'_> {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let mut sources = self
            .controls
            .sources
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(state) = sources.get_mut(&self.ip) {
            state.in_flight = false;
            if state.cooling_until.is_none() {
                sources.remove(&self.ip);
            }
        }
    }
}

/// Fixed warning categories; these values are safe for structured logs.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[repr(usize)]
pub(crate) enum WarningReason {
    /// Concurrent verification for one source.
    InFlight = 0,
    /// Failed credential cooldown rejection.
    Cooldown = 1,
    /// New source rejected at capacity.
    Capacity = 2,
    /// Credential verification failed.
    InvalidCredentials = 3,
    /// Account-level client ACL rejection.
    AccountClientAcl = 4,
    /// Account-level onion target rejection.
    AccountOnion = 5,
    /// Previously issued credential proof is stale.
    StaleProof = 6,
    /// Global client ACL rejection.
    GlobalClientAcl = 7,
    /// Global onion target rejection.
    GlobalOnion = 8,
    /// Protocol-level authentication failure.
    ProtocolAuthentication = 9,
}

impl WarningReason {
    const COUNT: usize = Self::ProtocolAuthentication as usize + 1;

    fn as_str(self) -> &'static str {
        match self {
            Self::InFlight => "in_flight",
            Self::Cooldown => "cooldown",
            Self::Capacity => "capacity",
            Self::InvalidCredentials => "invalid_credentials",
            Self::AccountClientAcl => "account_client_acl",
            Self::AccountOnion => "account_onion",
            Self::StaleProof => "stale_proof",
            Self::GlobalClientAcl => "global_client_acl",
            Self::GlobalOnion => "global_onion",
            Self::ProtocolAuthentication => "protocol_authentication",
        }
    }
}

const WARNING_REASONS: usize = WarningReason::COUNT;

/// Per-reason global warning rate gate with fixed, bounded state.
pub(super) struct WarningGate {
    interval: Duration,
    last_allowed: Mutex<[Option<Instant>; WARNING_REASONS]>,
}

impl WarningGate {
    fn new(interval: Duration) -> Self {
        Self {
            interval,
            last_allowed: Mutex::new([None; WARNING_REASONS]),
        }
    }

    fn allow(&self, reason: WarningReason, now: Instant) -> bool {
        let mut last = self
            .last_allowed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let slot = &mut last[reason as usize];
        if slot.is_some_and(|previous| now.saturating_duration_since(previous) < self.interval) {
            return false;
        }
        *slot = Some(now);
        true
    }
}

/// Shared server authentication policy and bounded security-warning gate.
pub(crate) struct LoginSecurity {
    controls: AuthControls,
    warnings: WarningGate,
}

impl Default for LoginSecurity {
    fn default() -> Self {
        Self {
            controls: AuthControls::new(DEFAULT_MAX_SOURCES),
            warnings: WarningGate::new(WARNING_INTERVAL),
        }
    }
}

impl LoginSecurity {
    /// Reserve the source for one credential verification.
    pub(crate) fn begin(
        &self,
        ip: IpAddr,
        now: Instant,
    ) -> Result<VerificationPermit<'_>, BeginError> {
        self.controls.begin(ip, now)
    }

    /// Emit a rate-limited security warning containing only peer IP and a fixed reason.
    pub(crate) fn warn(&self, peer: IpAddr, reason: WarningReason) {
        self.warn_at(peer, reason, Instant::now());
    }

    fn warn_at(&self, peer: IpAddr, reason: WarningReason, now: Instant) {
        if self.warnings.allow(reason, now) {
            tracing::warn!(peer_ip = %peer, reason = reason.as_str(), "authentication security event");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;
    use std::sync::{Arc, Mutex as StdMutex};
    use tracing::field::{Field, Visit};
    use tracing::{Event, Subscriber};
    use tracing_subscriber::layer::{Context, Layer};
    use tracing_subscriber::prelude::*;

    fn ip(n: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, n))
    }

    #[test]
    fn failed_verification_blocks_then_expires_and_busy_is_distinct() {
        let controls = AuthControls::new(4);
        let t = Instant::now();
        let permit = controls.begin(ip(1), t).unwrap();
        assert_eq!(controls.begin(ip(1), t).err(), Some(BeginError::Busy));
        permit.finish(false, t);
        assert_eq!(
            controls.begin(ip(1), t + Duration::from_millis(999)).err(),
            Some(BeginError::CoolingDown)
        );
        controls
            .begin(ip(1), t + FAILURE_COOLDOWN)
            .unwrap()
            .finish(true, t + FAILURE_COOLDOWN);
        assert_eq!(controls.tracked_sources(), 0);
    }

    #[test]
    fn capacity_prunes_expired_but_not_live_entries_and_scans_periodically() {
        let controls = AuthControls::new(1);
        let t = Instant::now();
        controls.begin(ip(1), t).unwrap().finish(false, t);
        assert_eq!(controls.begin(ip(2), t).err(), Some(BeginError::Full));
        // Avoid a repeated scan inside the interval; capacity stays fail-closed.
        assert_eq!(
            controls.begin(ip(2), t + Duration::from_millis(500)).err(),
            Some(BeginError::Full)
        );
        let permit = controls.begin(ip(2), t + PRUNE_INTERVAL).unwrap();
        assert_eq!(controls.tracked_sources(), 1);
        drop(permit);
        assert_eq!(controls.tracked_sources(), 0);
    }

    #[test]
    fn dropping_permit_releases_source_without_cooldown() {
        let controls = AuthControls::new(1);
        let t = Instant::now();
        let permit = controls.begin(ip(4), t).unwrap();
        assert_eq!(controls.tracked_sources(), 1);
        drop(permit);
        assert_eq!(controls.tracked_sources(), 0);
        let next = controls.begin(ip(4), t + Duration::from_millis(1)).unwrap();
        assert_eq!(controls.tracked_sources(), 1);
        drop(next);
    }

    #[test]
    fn mapped_ipv6_shares_the_ipv4_slot() {
        let controls = AuthControls::new(2);
        let t = Instant::now();
        let v4 = Ipv4Addr::new(192, 0, 2, 3);
        let _permit = controls.begin(IpAddr::V4(v4), t).unwrap();
        assert_eq!(
            controls.begin(IpAddr::V6(v4.to_ipv6_mapped()), t).err(),
            Some(BeginError::Busy)
        );
    }

    #[derive(Default)]
    struct EventFields(Vec<(String, String)>);
    impl Visit for EventFields {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            self.0.push((field.name().to_owned(), format!("{value:?}")));
        }
        fn record_str(&mut self, field: &Field, value: &str) {
            self.0.push((field.name().to_owned(), value.to_owned()));
        }
    }

    type CapturedEvents = Arc<StdMutex<Vec<Vec<(String, String)>>>>;

    struct Capture(CapturedEvents);
    impl<S: Subscriber> Layer<S> for Capture {
        fn on_event(&self, event: &Event<'_>, _: Context<'_, S>) {
            assert_eq!(event.metadata().level(), &tracing::Level::WARN);
            assert!(event.metadata().target().ends_with("auth_controls"));
            let mut fields = EventFields::default();
            event.record(&mut fields);
            self.0.lock().unwrap().push(fields.0);
        }
    }

    #[test]
    fn warning_emits_structured_fields_and_suppresses_same_reason() {
        let captured = Arc::new(StdMutex::new(Vec::new()));
        let subscriber = tracing_subscriber::registry().with(Capture(captured.clone()));
        let dispatch = tracing::Dispatch::new(subscriber);
        let security = LoginSecurity::default();
        let t = Instant::now();
        tracing::dispatcher::with_default(&dispatch, || {
            security.warn_at(ip(7), WarningReason::InvalidCredentials, t);
            security.warn_at(
                ip(8),
                WarningReason::InvalidCredentials,
                t + Duration::from_secs(1),
            );
            security.warn_at(
                ip(8),
                WarningReason::GlobalOnion,
                t + Duration::from_secs(1),
            );
        });
        let events = captured.lock().unwrap();
        assert_eq!(events.len(), 2);
        assert!(events[0].contains(&("peer_ip".into(), "192.0.2.7".into())));
        assert!(events[0].contains(&("reason".into(), "invalid_credentials".into())));
        assert!(events[1].contains(&("reason".into(), "global_onion".into())));
    }
}
