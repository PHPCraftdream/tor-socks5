//! Bounded per-source authentication controls shared by protocol adapters.
//!
//! Call [`AuthControls::begin`] before credential lookup/verification, and call
//! [`VerificationPermit::finish`] with the verification result afterward. A
//! dropped permit (including unwind/cancellation) releases the in-flight slot
//! without recording a failed credential. Keep credential failure responses
//! identical for every [`BeginError`].

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::time::Instant;

const FAILURE_COOLDOWN: Duration = Duration::from_secs(1);
const IDLE_RESET: Duration = Duration::from_secs(30);
const PRUNE_INTERVAL: Duration = Duration::from_secs(1);
const DEFAULT_MAX_SOURCES: usize = 4096;
const MAX_WAITERS_PER_SOURCE: usize = 64;
const WARNING_INTERVAL: Duration = Duration::from_secs(30);

/// Canonical per-source key for rate and concurrency limits.
/// IPv4 and IPv4-mapped IPv6 share one address; IPv6 is grouped by /64 prefix.
pub(crate) fn source_limit_key(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => {
            let mut octets = v6.octets();
            octets[8..].fill(0);
            IpAddr::V6(std::net::Ipv6Addr::from(octets))
        }
    }
}

#[derive(Clone, Debug)]
struct SourceState {
    in_flight: bool,
    cooling_until: Option<Instant>,
    last_activity: Instant,
    waiters: VecDeque<Arc<tokio::sync::Notify>>,
}

/// Outcome of a raw reservation attempt.
enum BeginRaw {
    Ready(IpAddr),
    Wait(IpAddr, Arc<tokio::sync::Notify>),
}

/// Result of polling a waiting ticket.
enum WaitPoll {
    Ready,
    SleepUntil(Instant),
    Park,
    Cancelled,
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

/// Outcome of [`AuthControls::begin`].
#[cfg(test)]
pub(crate) enum BeginOutcome<'a> {
    /// The source is reserved and verification may proceed.
    Ready(VerificationPermit<'a>),
    /// The source must wait for its turn.
    Wait(WaitTicket<'a>),
}

/// Outcome of an owned reservation attempt.
pub(crate) enum OwnedBeginOutcome {
    /// The source is reserved and verification may proceed.
    Ready(OwnedVerificationPermit),
    /// The source must wait for its turn.
    Wait(OwnedWaitTicket),
}

/// RAII reservation for one synchronous credential verification.
#[cfg(test)]
pub(crate) struct VerificationPermit<'a> {
    controls: &'a AuthControls,
    ip: IpAddr,
    active: bool,
}

/// Ticket awaiting a turn for one source, tied to the controls lifetime.
#[cfg(test)]
pub(crate) struct WaitTicket<'a> {
    controls: &'a AuthControls,
    ip: IpAddr,
    notify: Arc<tokio::sync::Notify>,
    active: bool,
}

/// Ticket awaiting a turn for one source, holding shared control ownership.
pub(crate) struct OwnedWaitTicket {
    controls: Arc<AuthControls>,
    ip: IpAddr,
    notify: Arc<tokio::sync::Notify>,
    active: bool,
}

/// Owned RAII reservation backed by shared controls.
pub(crate) struct OwnedVerificationPermit {
    controls: Arc<AuthControls>,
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

    fn begin_raw(&self, ip: IpAddr, now: Instant) -> Result<BeginRaw, BeginError> {
        let ip = source_limit_key(ip);
        let mut sources = self
            .sources
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        if let Some(state) = sources.get_mut(&ip) {
            if now.saturating_duration_since(state.last_activity) >= IDLE_RESET {
                state.cooling_until = None;
            }
            let ready = !state.in_flight
                && state.waiters.is_empty()
                && state.cooling_until.is_none_or(|until| now >= until);
            if ready {
                state.cooling_until = None;
                state.in_flight = true;
                state.last_activity = now;
                return Ok(BeginRaw::Ready(ip));
            }
            if state.waiters.len() >= MAX_WAITERS_PER_SOURCE {
                return Err(if state.in_flight {
                    BeginError::Busy
                } else {
                    BeginError::CoolingDown
                });
            }
            let notify = Arc::new(tokio::sync::Notify::new());
            state.waiters.push_back(Arc::clone(&notify));
            state.last_activity = now;
            return Ok(BeginRaw::Wait(ip, notify));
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
                    state.in_flight
                        || !state.waiters.is_empty()
                        || state.cooling_until.is_some_and(|until| now < until)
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
                last_activity: now,
                waiters: VecDeque::new(),
            },
        );
        Ok(BeginRaw::Ready(ip))
    }

    /// Reserve a source for verification. Mapped IPv6 is canonicalized and
    /// IPv6 sources share a /64 key. No mutex remains held during credential work.
    #[cfg(test)]
    pub(crate) fn begin(&self, ip: IpAddr, now: Instant) -> Result<BeginOutcome<'_>, BeginError> {
        match self.begin_raw(ip, now)? {
            BeginRaw::Ready(ip) => Ok(BeginOutcome::Ready(VerificationPermit {
                controls: self,
                ip,
                active: true,
            })),
            BeginRaw::Wait(ip, notify) => Ok(BeginOutcome::Wait(WaitTicket {
                controls: self,
                ip,
                notify,
                active: true,
            })),
        }
    }

    fn begin_owned(
        self: &Arc<Self>,
        ip: IpAddr,
        now: Instant,
    ) -> Result<OwnedBeginOutcome, BeginError> {
        match self.begin_raw(ip, now)? {
            BeginRaw::Ready(ip) => Ok(OwnedBeginOutcome::Ready(OwnedVerificationPermit {
                controls: Arc::clone(self),
                ip,
                active: true,
            })),
            BeginRaw::Wait(ip, notify) => Ok(OwnedBeginOutcome::Wait(OwnedWaitTicket {
                controls: Arc::clone(self),
                ip,
                notify,
                active: true,
            })),
        }
    }

    fn finish_source(&self, ip: IpAddr, verified: bool, now: Instant) {
        let mut sources = self
            .sources
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(state) = sources.get_mut(&ip) {
            state.in_flight = false;
            state.last_activity = now;
            if verified {
                state.cooling_until = None;
                if state.waiters.is_empty() {
                    sources.remove(&ip);
                } else if let Some(front) = state.waiters.front() {
                    front.notify_one();
                }
            } else {
                state.cooling_until = Some(now + FAILURE_COOLDOWN);
                if let Some(front) = state.waiters.front() {
                    front.notify_one();
                }
            }
        }
    }

    fn drop_permit_source(&self, ip: IpAddr) {
        let mut sources = self
            .sources
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(state) = sources.get_mut(&ip) {
            state.in_flight = false;
            if state.waiters.is_empty() && !state.in_flight && state.cooling_until.is_none() {
                sources.remove(&ip);
            } else if let Some(front) = state.waiters.front() {
                front.notify_one();
            }
        }
    }

    fn poll_wait_ticket(
        &self,
        ip: IpAddr,
        notify: &Arc<tokio::sync::Notify>,
        now: Instant,
    ) -> WaitPoll {
        let mut sources = self
            .sources
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(state) = sources.get_mut(&ip) else {
            return WaitPoll::Cancelled;
        };
        let is_front = state
            .waiters
            .front()
            .is_some_and(|w| Arc::ptr_eq(w, notify));
        if !state.in_flight && is_front {
            match state.cooling_until {
                Some(until) if now < until => WaitPoll::SleepUntil(until),
                _ => {
                    state.waiters.pop_front();
                    state.in_flight = true;
                    state.cooling_until = None;
                    state.last_activity = now;
                    WaitPoll::Ready
                }
            }
        } else {
            WaitPoll::Park
        }
    }

    fn drop_wait_ticket(&self, ip: IpAddr, notify: &Arc<tokio::sync::Notify>) {
        let mut sources = self
            .sources
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut should_remove = false;
        if let Some(state) = sources.get_mut(&ip) {
            if let Some(pos) = state.waiters.iter().position(|w| Arc::ptr_eq(w, notify)) {
                state.waiters.remove(pos);
                if pos == 0 {
                    if state.waiters.is_empty() && !state.in_flight && state.cooling_until.is_none()
                    {
                        should_remove = true;
                    } else if let Some(next) = state.waiters.front() {
                        next.notify_one();
                    }
                }
            }
        }
        if should_remove {
            sources.remove(&ip);
        }
    }

    #[cfg(test)]
    fn tracked_sources(&self) -> usize {
        self.sources
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len()
    }
}

#[cfg(test)]
impl VerificationPermit<'_> {
    /// Complete verification: failure arms one second; success releases waiters.
    pub(crate) fn finish(mut self, verified: bool, now: Instant) {
        if self.active {
            self.active = false;
            self.controls.finish_source(self.ip, verified, now);
        }
    }
}

#[cfg(test)]
impl Drop for VerificationPermit<'_> {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        self.controls.drop_permit_source(self.ip);
    }
}

#[cfg(test)]
impl Drop for WaitTicket<'_> {
    fn drop(&mut self) {
        if self.active {
            self.active = false;
            self.controls.drop_wait_ticket(self.ip, &self.notify);
        }
    }
}

impl OwnedWaitTicket {
    /// Wait for this ticket's turn; returns `None` if the source was cancelled.
    pub(crate) async fn wait(mut self) -> Option<OwnedVerificationPermit> {
        loop {
            let now = Instant::now();
            match self.controls.poll_wait_ticket(self.ip, &self.notify, now) {
                WaitPoll::Ready => {
                    self.active = false;
                    return Some(OwnedVerificationPermit {
                        controls: Arc::clone(&self.controls),
                        ip: self.ip,
                        active: true,
                    });
                }
                WaitPoll::SleepUntil(target) => {
                    tokio::time::sleep_until(target).await;
                }
                WaitPoll::Park => {
                    self.notify.notified().await;
                }
                WaitPoll::Cancelled => {
                    self.active = false;
                    return None;
                }
            }
        }
    }
}

impl Drop for OwnedWaitTicket {
    fn drop(&mut self) {
        if self.active {
            self.active = false;
            self.controls.drop_wait_ticket(self.ip, &self.notify);
        }
    }
}

impl socks5_proto::ProofPermit for OwnedVerificationPermit {
    fn finish(mut self: Box<Self>, verified: bool) {
        if self.active {
            self.active = false;
            self.controls
                .finish_source(self.ip, verified, Instant::now());
        }
    }
}

impl Drop for OwnedVerificationPermit {
    fn drop(&mut self) {
        if self.active {
            self.active = false;
            self.controls.drop_permit_source(self.ip);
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
    controls: Arc<AuthControls>,
    warnings: WarningGate,
}

impl Default for LoginSecurity {
    fn default() -> Self {
        Self {
            controls: Arc::new(AuthControls::new(DEFAULT_MAX_SOURCES)),
            warnings: WarningGate::new(WARNING_INTERVAL),
        }
    }
}

impl LoginSecurity {
    /// Reserve the source for one credential verification.
    #[cfg(test)]
    pub(crate) fn begin(&self, ip: IpAddr, now: Instant) -> Result<BeginOutcome<'_>, BeginError> {
        self.controls.begin(ip, now)
    }

    /// Acquire an owned permit, waiting for the source's turn when required.
    pub(crate) async fn acquire(&self, ip: IpAddr) -> Option<OwnedVerificationPermit> {
        match self.controls.begin_owned(ip, Instant::now()) {
            Ok(OwnedBeginOutcome::Ready(permit)) => Some(permit),
            Ok(OwnedBeginOutcome::Wait(ticket)) => ticket.wait().await,
            Err(err) => {
                self.warn(
                    ip,
                    match err {
                        BeginError::Busy => WarningReason::InFlight,
                        BeginError::CoolingDown => WarningReason::Cooldown,
                        BeginError::Full => WarningReason::Capacity,
                    },
                );
                None
            }
        }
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

    fn ready(outcome: BeginOutcome<'_>) -> VerificationPermit<'_> {
        match outcome {
            BeginOutcome::Ready(permit) => permit,
            BeginOutcome::Wait(_) => panic!("expected ready outcome"),
        }
    }

    fn is_wait(outcome: BeginOutcome<'_>) -> bool {
        matches!(outcome, BeginOutcome::Wait(_))
    }

    #[test]
    fn failed_verification_blocks_then_expires_and_busy_is_distinct() {
        let controls = AuthControls::new(4);
        let t = Instant::now();
        let permit = ready(controls.begin(ip(1), t).unwrap());
        assert!(is_wait(controls.begin(ip(1), t).unwrap()));
        permit.finish(false, t);
        assert!(is_wait(
            controls
                .begin(ip(1), t + Duration::from_millis(999))
                .unwrap()
        ));
        ready(controls.begin(ip(1), t + FAILURE_COOLDOWN).unwrap())
            .finish(true, t + FAILURE_COOLDOWN);
        assert_eq!(controls.tracked_sources(), 0);
    }

    #[test]
    fn capacity_prunes_expired_but_not_live_entries_and_scans_periodically() {
        let controls = AuthControls::new(1);
        let t = Instant::now();
        ready(controls.begin(ip(1), t).unwrap()).finish(false, t);
        assert_eq!(controls.begin(ip(2), t).err(), Some(BeginError::Full));
        // Avoid a repeated scan inside the interval; capacity stays fail-closed
        // while the failed entry's cooldown is still live.
        assert_eq!(
            controls.begin(ip(2), t + Duration::from_millis(500)).err(),
            Some(BeginError::Full)
        );
        assert_eq!(
            controls.begin(ip(2), t + Duration::from_millis(999)).err(),
            Some(BeginError::Full)
        );
        // At cooldown expiry the periodic scan prunes the expired entry and a
        // new source fits again; the failed source itself is ready immediately.
        let permit = ready(controls.begin(ip(2), t + FAILURE_COOLDOWN).unwrap());
        assert_eq!(controls.tracked_sources(), 1);
        drop(permit);
        assert_eq!(controls.tracked_sources(), 0);
        ready(controls.begin(ip(1), t + FAILURE_COOLDOWN).unwrap())
            .finish(true, t + FAILURE_COOLDOWN);
        assert_eq!(controls.tracked_sources(), 0);
        // A live (in-flight) entry is never pruned to make room.
        let live = ready(controls.begin(ip(3), t + FAILURE_COOLDOWN).unwrap());
        assert_eq!(
            controls
                .begin(ip(4), t + FAILURE_COOLDOWN + Duration::from_millis(500))
                .err(),
            Some(BeginError::Full)
        );
        drop(live);
        assert_eq!(controls.tracked_sources(), 0);
    }

    #[test]
    fn dropping_permit_releases_source_without_cooldown() {
        let controls = AuthControls::new(1);
        let t = Instant::now();
        let permit = ready(controls.begin(ip(4), t).unwrap());
        assert_eq!(controls.tracked_sources(), 1);
        drop(permit);
        assert_eq!(controls.tracked_sources(), 0);
        let next = ready(controls.begin(ip(4), t + Duration::from_millis(1)).unwrap());
        assert_eq!(controls.tracked_sources(), 1);
        drop(next);
        assert_eq!(controls.tracked_sources(), 0);
        // A failed verification arms one cooldown; at its expiry the source
        // is ready again immediately (no lingering pacing state).
        let failed = ready(controls.begin(ip(1), t).unwrap());
        failed.finish(false, t);
        assert_eq!(controls.tracked_sources(), 1);
        ready(controls.begin(ip(1), t + FAILURE_COOLDOWN).unwrap())
            .finish(true, t + FAILURE_COOLDOWN);
        assert_eq!(controls.tracked_sources(), 0);
    }

    #[test]
    fn mapped_ipv6_shares_the_ipv4_slot() {
        let controls = AuthControls::new(2);
        let t = Instant::now();
        let v4 = Ipv4Addr::new(192, 0, 2, 3);
        let _permit = ready(controls.begin(IpAddr::V4(v4), t).unwrap());
        assert!(is_wait(
            controls.begin(IpAddr::V6(v4.to_ipv6_mapped()), t).unwrap()
        ));
    }

    #[test]
    fn ipv6_sources_share_limit_by_slash_64_prefix() {
        let controls = AuthControls::new(4);
        let t = Instant::now();
        let a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2::ffff".parse().unwrap();
        let c: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        let permit = ready(controls.begin(a, t).unwrap());
        assert!(is_wait(controls.begin(b, t).unwrap()));
        let other = ready(controls.begin(c, t).unwrap());
        drop(other);
        drop(permit);
        assert_eq!(controls.tracked_sources(), 0);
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

#[cfg(test)]
mod login_tests;
