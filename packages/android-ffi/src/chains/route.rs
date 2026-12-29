//! One chain: the choice of its proxies and the dial through them.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::Duration;

use resocks5_net::chain::{ChainPick, ChainPlan, GateLevels};
#[cfg(not(test))]
use resocks5_net::connect::make_tls_connector_with_provider;
use resocks5_net::connect::{
    dial_chain, parse_proxy_uri, AnyUpstream, ChainStage, DialOptions, ProxyUriOptions,
};
use resocks5_net::rating::{QuarantinePolicy, RatingPolicy, UpstreamState};
use resocks5_net::rotator::{ProxyRotator, UpstreamHealth};
use resocks5_net::server::Reply;
use resocks5_net::types::ProxyConfig;
use serde_json::{json, Value};
use tokio::sync::watch;
use tokio::time::Instant;

use super::ChainSpec;

/// A chain longer than this is a mistake.
const MAX_STEPS: usize = 16;
const MAX_PROXIES: usize = 4096;
/// Different paths tried for one connection.
const MAX_ATTEMPTS: usize = 4;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// A step can be Tor, which may have to build a circuit first.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
const TOTAL_TIMEOUT: Duration = Duration::from_secs(60);
const PROBE_TIMEOUT: Duration = Duration::from_secs(20);
/// A site keeps its exit while it is visited at least this often.
const STICKY_TTL: Duration = Duration::from_secs(600);
const STICKY_MAX_ENTRIES: usize = 1024;
const PROBE_ADMISSION: usize = 4;
/// Shared FIFO admission; queued work holds weak references and consumes no
/// worker slot until it is admitted.
#[derive(Default)]
pub(super) struct ProbeAdmission {
    state: Mutex<AdmissionState>,
}

#[derive(Default)]
struct AdmissionState {
    active: usize,
    waiting: VecDeque<Weak<Route>>,
}

pub(super) struct Route {
    spec: ChainSpec,
    gates: GateLevels,
    exit: Arc<ProxyRotator>,
    /// `true` once the chain is replaced or removed.
    gone: watch::Sender<bool>,
    /// Coalesces connection-triggered recovery requests while a round is queued.
    probing: AtomicBool,
    probes: Mutex<ProbeQueue>,
    /// Serializes foreground feedback with the final probe check and update.
    feedback: Mutex<()>,
}

#[derive(Default)]
struct ProbeQueue {
    pending: VecDeque<(usize, Arc<ProxyConfig>)>,
    // Route rotators retain their proxies for the lifetime of this queue.
    cooldowns: HashMap<(usize, usize), Instant>,
}

fn due(entry: &UpstreamHealth) -> bool {
    entry.health.remaining.is_zero() && !matches!(entry.health.state, UpstreamState::Alive)
}

impl Route {
    pub(super) fn new(spec: ChainSpec) -> Result<Self, &'static str> {
        if !(1..=255).contains(&spec.login.len()) || !(1..=255).contains(&spec.password.len()) {
            return Err("a chain login and password must be 1 to 255 bytes");
        }
        if spec.steps.is_empty() || spec.steps.len() > MAX_STEPS {
            return Err("a chain needs 1 to 16 steps");
        }
        let mut levels = Vec::with_capacity(spec.steps.len());
        for (index, step) in spec.steps.iter().enumerate() {
            // Ranks fall towards the exit, which has none.
            let rank = u8::try_from(spec.steps.len() - 1 - index).map_err(|_| "too many steps")?;
            levels.push((rank, Arc::new(rotator(step, rank)?)));
        }
        let (_, exit) = levels.pop().ok_or("a chain needs a step")?;
        let gates = GateLevels::try_new(levels).map_err(|_| "the steps are not in order")?;
        Ok(Self {
            spec,
            gates,
            exit,
            gone: watch::Sender::new(false),
            probing: AtomicBool::new(false),
            probes: Mutex::default(),
            feedback: Mutex::default(),
        })
    }

    pub(super) fn spec(&self) -> &ChainSpec {
        &self.spec
    }

    pub(super) fn close(&self) {
        self.gone.send_replace(true);
    }

    /// Resolves when the chain is replaced or removed.
    pub(super) async fn closed(&self) {
        // The sender is `self`, so the wait cannot fail.
        let _ = self.gone.subscribe().wait_for(|gone| *gone).await;
    }

    fn levels(&self) -> impl Iterator<Item = &Arc<ProxyRotator>> {
        self.gates
            .iter()
            .map(|(_, rotator)| rotator)
            .chain(std::iter::once(&self.exit))
    }

    /// Per step, how many proxies it has and how many are not resting.
    pub(super) fn health(&self) -> Value {
        let steps: Vec<(usize, usize)> = self
            .levels()
            .map(|step| {
                let all = step.all_proxies();
                let resting = all.iter().filter(|p| step.is_quarantined(p)).count();
                (all.len(), all.len() - resting)
            })
            .collect();
        json!({
            "up": steps.iter().all(|(_, alive)| *alive > 0),
            "steps": steps
                .iter()
                .map(|(total, alive)| json!({ "proxies": total, "alive": alive }))
                .collect::<Vec<_>>(),
        })
    }

    /// Connects to the target through the chain, over other proxies when one
    /// fails. The same site keeps its path, so it does not see a new address
    /// on every connection.
    pub(super) async fn connect(&self, host: &str, port: u16) -> Result<AnyUpstream, Reply> {
        let deadline = Instant::now() + TOTAL_TIMEOUT;
        let site = route_pool::site_key(host);
        let mut plan = ChainPlan::new(&self.gates, std::slice::from_ref(&self.exit));
        let known = self.known_path(&site);
        if let Some(pick) = &known {
            plan.exclude(&pick.key());
        }
        let mut reply = Reply::UpstreamUnavailable;
        let mut next = known;
        for _ in 0..MAX_ATTEMPTS {
            let Some(pick) = next.take().or_else(|| plan.next()) else {
                break;
            };
            if Instant::now() >= deadline {
                break;
            }
            let left = deadline.saturating_duration_since(Instant::now());
            let config = pick.config_arc();
            let opts = options(left);
            let result = tokio::select! {
                biased;
                () = self.closed() => return Err(Reply::UpstreamUnavailable),
                result = dial_chain(&config, host, port, &opts, tls()) => result,
                () = tokio::time::sleep_until(deadline) => break,
            };
            let feedback = self.feedback.lock().unwrap_or_else(|p| p.into_inner());
            match result {
                Ok(stream) => {
                    plan.record_success(&pick);
                    drop(feedback);
                    self.exit.link_proxy(&site, pick.config_arc());
                    return Ok(stream);
                }
                Err(error) => {
                    plan.record_failure(&pick, &error);
                    drop(feedback);
                    self.exit.unlink_proxy(&site);
                    reply = error.error().suggested_reply();
                }
            }
            if Instant::now() >= deadline {
                break;
            }
        }
        Err(reply)
    }

    fn known_path(&self, site: &str) -> Option<ChainPick> {
        let chain = self.exit.get_linked(site)?;
        let pick = self
            .gates
            .resolve(std::slice::from_ref(&self.exit), &chain)?;
        let rested = |hop: &resocks5_net::chain::Hop| !hop.rotator.is_quarantined(&hop.proxy);
        pick.hops().iter().all(rested).then_some(pick)
    }

    /// Checks the proxies whose rest is over: does the chain up to them reach
    /// their address? Driven by connections, so an idle phone sleeps.
    pub(super) fn probe_rested(self: &Arc<Self>, admission: &Arc<ProbeAdmission>) {
        if *self.gone.borrow() || self.probing.swap(true, Ordering::AcqRel) {
            return;
        }
        let admitted = {
            let mut state = admission.state.lock().unwrap_or_else(|p| p.into_inner());
            if state.active < PROBE_ADMISSION {
                state.active += 1;
                Some(Arc::clone(self))
            } else {
                state.waiting.push_back(Arc::downgrade(self));
                None
            }
        };
        if let Some(route) = admitted {
            spawn_probe_worker(route, Arc::clone(admission));
        }
    }

    async fn probe_one(&self) -> bool {
        // Snapshot once per sweep, not once per turn. Inconclusive members
        // cannot re-enter this sweep, even when no other routes are waiting.
        let (step, proxy, more) = {
            let mut queue = self.probes.lock().unwrap_or_else(|p| p.into_inner());
            if queue.pending.is_empty() {
                let now = Instant::now();
                queue.cooldowns.retain(|_, until| *until > now);
                for (step, rotator) in self.levels().enumerate() {
                    for entry in rotator.health().into_iter().filter(due) {
                        let key = (step, Arc::as_ptr(&entry.proxy) as usize);
                        if !queue.cooldowns.contains_key(&key) {
                            queue.pending.push_back((step, entry.proxy));
                        }
                    }
                }
            }
            let Some((step, proxy)) = queue.pending.pop_front() else {
                return false;
            };
            (step, proxy, !queue.pending.is_empty())
        };
        let Some(rotator) = self.levels().nth(step) else {
            return more;
        };
        let current = || {
            rotator
                .health()
                .into_iter()
                .find(|entry| Arc::ptr_eq(&entry.proxy, &proxy) && due(entry))
                .map(|entry| {
                    let h = entry.health;
                    (h.trips, h.consecutive, h.state)
                })
        };
        let Some(before) = current() else {
            return more;
        };
        let start = Instant::now();
        let deadline = start + PROBE_TIMEOUT;
        let outcome = tokio::time::timeout_at(deadline, self.reaches(step, &proxy))
            .await
            .ok()
            .flatten();
        let feedback = self.feedback.lock().unwrap_or_else(|p| p.into_inner());
        if current() != Some(before) || *self.gone.borrow() {
            return more;
        }
        match outcome.filter(|_| Instant::now() < deadline) {
            Some(true) => {
                rotator.record_success(&proxy);
            }
            Some(false) => {
                rotator.record_hard_failure(&proxy);
            }
            None => {
                drop(feedback);
                let until = start + QuarantinePolicy::default().probe_lease;
                let key = (step, Arc::as_ptr(&proxy) as usize);
                let mut queue = self.probes.lock().unwrap_or_else(|p| p.into_inner());
                queue.cooldowns.insert(key, until);
            }
        }
        more
    }

    async fn reaches(&self, step: usize, proxy: &ProxyConfig) -> Option<bool> {
        let mut before = Vec::with_capacity(step);
        for rotator in self.levels().take(step) {
            before.push(rotator.pick_order().into_iter().next()?);
        }
        let (host, port) = (proxy.host.as_str(), proxy.port);
        if before.is_empty() {
            return match tokio::net::TcpStream::connect((host, port)).await {
                Ok(_) => Some(true),
                Err(error) if error.kind() == std::io::ErrorKind::ConnectionRefused => Some(false),
                _ => None,
            };
        }
        match dial_chain(
            &ProxyConfig::chain(before)?,
            host,
            port,
            &options(PROBE_TIMEOUT),
            tls(),
        )
        .await
        {
            Ok(_) => Some(true),
            Err(error)
                if matches!(error.stage(), ChainStage::Target)
                    && matches!(error.error().suggested_reply(), Reply::ConnectionRefused) =>
            {
                Some(false)
            }
            Err(_) => None,
        }
    }
}

fn spawn_probe_worker(mut route: Arc<Route>, admission: Arc<ProbeAdmission>) {
    tokio::spawn(async move {
        loop {
            let more = tokio::select! {
                biased;
                () = route.closed() => false,
                more = route.probe_one() => more,
            };
            let mut state = admission.state.lock().unwrap_or_else(|p| p.into_inner());
            if more && !*route.gone.borrow() {
                state.waiting.push_back(Arc::downgrade(&route));
            } else {
                route.probing.store(false, Ordering::Release);
            }
            let Some(next) = take_waiting(&mut state) else {
                state.active -= 1;
                return;
            };
            route = next;
        }
    });
}

fn take_waiting(state: &mut AdmissionState) -> Option<Arc<Route>> {
    while let Some(weak) = state.waiting.pop_front() {
        if let Some(route) = weak.upgrade() {
            if !*route.gone.borrow() {
                return Some(route);
            }
            route.probing.store(false, Ordering::Release);
        }
    }
    None
}

fn rotator(step: &[String], rank: u8) -> Result<ProxyRotator, &'static str> {
    if step.is_empty() || step.len() > MAX_PROXIES {
        return Err("a step needs 1 to 4096 proxies");
    }
    let parsing = ProxyUriOptions::new().validate_auth(true);
    let proxies = step
        .iter()
        .map(|uri| {
            let mut proxy = parse_proxy_uri(uri, &parsing).map_err(|_| "a proxy is not valid")?;
            proxy.gate_level = rank;
            proxy.is_gate = rank > 0;
            Ok(proxy)
        })
        .collect::<Result<Vec<_>, &'static str>>()?;
    ProxyRotator::try_with_quarantine(
        proxies,
        RatingPolicy::default(),
        QuarantinePolicy::default(),
        STICKY_MAX_ENTRIES,
        STICKY_TTL,
    )
    .map_err(|_| "the proxies of a step contradict each other")
}

fn options(total: Duration) -> DialOptions {
    DialOptions::new()
        .with_connect_timeout(CONNECT_TIMEOUT)
        .with_handshake_timeout(HANDSHAKE_TIMEOUT)
        .with_total_timeout(total)
        .with_nodelay(true)
}

/// For HTTPS proxies. The provider is named, so nothing global is needed.
fn tls() -> Option<&'static resocks5_net::connect::connect_proxy::TlsConnector> {
    static TLS: OnceLock<resocks5_net::connect::connect_proxy::TlsConnector> = OnceLock::new();
    Some(TLS.get_or_init(|| {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        #[cfg(not(test))]
        {
            make_tls_connector_with_provider(provider)
        }
        #[cfg(test)]
        {
            use rustls::pki_types::{pem::PemObject, CertificateDer};

            let mut roots = rustls::RootCertStore::empty();
            let cert = CertificateDer::from_pem_slice(include_bytes!("mixed-cert.pem")).unwrap();
            roots.add(cert).unwrap();
            let config = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(roots)
                .with_no_client_auth();
            resocks5_net::connect::connect_proxy::TlsConnector::from(Arc::new(config))
        }
    }))
}

#[cfg(test)]
#[path = "route_tests.rs"]
mod route_tests;
