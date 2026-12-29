//! One chain: the choice of its proxies and the dial through them.

use std::sync::{Arc, OnceLock};
use std::time::Duration;

use resocks5_net::chain::{ChainPick, ChainPlan, GateLevels};
use resocks5_net::connect::{
    dial_chain, make_tls_connector_with_provider, parse_proxy_uri, AnyUpstream, ChainError,
    DialOptions, ProxyUriOptions,
};
use resocks5_net::rating::{QuarantinePolicy, RatingPolicy};
use resocks5_net::rotator::{ProxyRotator, UpstreamProbeClaim};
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

pub(super) struct Route {
    spec: ChainSpec,
    gates: GateLevels,
    exit: Arc<ProxyRotator>,
    /// `true` once the chain is replaced or removed.
    gone: watch::Sender<bool>,
}

impl Route {
    pub(super) fn new(spec: ChainSpec) -> Result<Self, &'static str> {
        if spec.login.is_empty() || spec.password.is_empty() {
            return Err("a chain needs a login and a password");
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
            match dial_path(&pick, host, port, deadline).await {
                Ok(stream) => {
                    plan.record_success(&pick);
                    self.exit.link_proxy(&site, pick.config_arc());
                    return Ok(stream);
                }
                Err(error) => {
                    plan.record_failure(&pick, &error);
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
    pub(super) fn probe_rested(self: &Arc<Self>) {
        for (step, rotator) in self.levels().enumerate() {
            for claim in rotator.take_probe_claims() {
                let (route, rotator) = (Arc::clone(self), Arc::clone(rotator));
                tokio::spawn(async move {
                    let reached = tokio::select! {
                        reached = route.reaches(step, &claim) => reached,
                        () = route.closed() => return,
                    };
                    if reached {
                        rotator.record_success_for(&claim);
                    } else {
                        rotator.record_hard_failure_for(&claim);
                    }
                });
            }
        }
    }

    async fn reaches(&self, step: usize, claim: &UpstreamProbeClaim) -> bool {
        let before: Vec<_> = self
            .levels()
            .take(step)
            .filter_map(|rotator| rotator.pick_order().into_iter().next())
            .collect();
        let (host, port) = (claim.proxy.host.as_str(), claim.proxy.port);
        let done = async {
            match ProxyConfig::chain(before) {
                Some(chain) => dial_chain(&chain, host, port, &options(PROBE_TIMEOUT), tls())
                    .await
                    .is_ok(),
                None => tokio::net::TcpStream::connect((host, port)).await.is_ok(),
            }
        };
        tokio::time::timeout(PROBE_TIMEOUT, done)
            .await
            .unwrap_or(false)
    }
}

async fn dial_path(
    pick: &ChainPick,
    host: &str,
    port: u16,
    deadline: Instant,
) -> Result<AnyUpstream, ChainError> {
    let left = deadline.saturating_duration_since(Instant::now());
    dial_chain(&pick.config_arc(), host, port, &options(left), tls()).await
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
        make_tls_connector_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
    }))
}
