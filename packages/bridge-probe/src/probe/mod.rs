// The single-file probe module split (TS5-09): items moved into sibling files
// keep their old crate-wide effective visibility by turning `pub(super)`
// (which meant "visible in crate::" from the old crate::probe) into
// `pub(crate)` there; mod.rs re-exports them so existing callers of
// `crate::probe::<name>` compile unchanged.

use std::collections::BTreeMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use crate::ResolverPolicy;
use bridge_line::BridgeLine;
use dns_invalidation::invalidate_if_current;
use tokio::time::timeout;
mod batch;
pub(crate) mod dns_invalidation;
mod dns_resolution;
mod webtunnel_upgrade;

pub use batch::{
    probe_all, probe_all_with_policy, probe_and_sort, probe_and_sort_with_policy, probe_one,
    probe_one_with_policy, probe_public_all_with_policy, probe_public_round_with_policy,
    probe_round_early_split_with_policy, probe_round_early_with_policy, probe_round_observed,
    probe_round_with_policy, probe_until, probe_until_with_policy, ProbeRound,
};
pub use dns_resolution::resolve_addrs;

pub(crate) fn is_local_network_unreachable(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::NetworkUnreachable
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkDown
    ) || match error.raw_os_error() {
        // Windows WSA network codes.
        #[cfg(windows)]
        Some(10050 | 10051 | 10064 | 10065) => true,
        // Linux/Android network codes.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        Some(100 | 101 | 112 | 113) => true,
        // BSD/macOS/iOS network codes.
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "freebsd",
            target_os = "netbsd",
            target_os = "openbsd",
            target_os = "dragonfly"
        ))]
        Some(50 | 51 | 64 | 65) => true,
        _ => false,
    }
}

pub(crate) fn connection_failure_outcome(
    reason: String,
    tried: Vec<SocketAddr>,
    saw_network_unreachable: bool,
    saw_other_failure: bool,
) -> (Outcome, Vec<SocketAddr>) {
    if saw_network_unreachable && !saw_other_failure {
        (Outcome::Unmeasured { reason }, tried)
    } else {
        (Outcome::Unreachable { reason }, tried)
    }
}

#[allow(unused_imports)]
pub(crate) use dns_resolution::{
    order_candidates, order_candidates_with_limit, race_doh_wave, race_first_answer,
    resolve_addrs_observed, tcp_probe_observed, DohAttemptOutcome, ResolvedAddrs, MAX_PROBE_ADDRS,
};

// TS6-05: test-only seam for the coalescing tests (counting wave searches
// without network access); does not exist in non-test builds. TS9-01: the
// pre-publish pause seam itself moved into `dns` (inside
// `store_cached_if_generation`), so only the wave-search machinery is
// re-exported from here.
#[cfg(test)]
pub(crate) use dns_resolution::{
    clear_fake_doh_wave_search, coalesced_doh_lookup, inflight_doh_contains_host,
    inflight_doh_registry_len, inflight_sweep_counter_value, install_fake_doh_wave_search,
    tcp_probe, FakeDohWaveSearch,
};
// `#[allow(unused_imports)]`: these re-exports keep the moved items
// crate-visible exactly as their pre-split `pub(super)` did, even where only
// the defining sibling uses them.
#[allow(unused_imports)]
pub(crate) use batch::{summarise, MAX_INFLIGHT_PROBES};
#[allow(unused_imports)]
pub(crate) use webtunnel_upgrade::{
    webtunnel_upgrade_probe_observed, MIN_WEBTUNNEL_TIMEOUT, WEBTUNNEL_HEAD_LIMIT,
};

#[cfg(test)]
pub(crate) use webtunnel_upgrade::webtunnel_upgrade_probe;
#[cfg(test)]
pub(crate) use webtunnel_upgrade::{post_connect_io_failure, UpgradeFailure};

// IPv4 TEST-NET fixtures remain supported. RFC 3849 addresses are only
// acceptable as unused WebTunnel ORPort placeholders, never dial targets.
fn allowed_probe_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, ..] = ip.octets();
            !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && a != 0
                && a < 224 // excludes multicast, reserved space and broadcast
                && !(a == 100 && (64..=127).contains(&b))
        }
        IpAddr::V6(ip) => {
            let [first, second, ..] = ip.segments();
            // Also deny obsolete IPv4-compatible addresses (::/96, including
            // unspecified and loopback), mapped IPv4 and site-local unicast.
            ip.to_ipv4().is_none()
                && !ip.is_multicast()
                && first & 0xfe00 != 0xfc00
                && first & 0xff80 != 0xfe80
                && (first, second) != (0x2001, 0xdb8)
        }
    }
}

fn allowed_dial_host(host: &str) -> bool {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return allowed_probe_ip(ip);
    }
    // addr= can contain noncanonical IPv4 forms (e.g. 127.1) that
    // SocketAddr parsing leaves as hostnames. Apply URL normalization too.
    match url::Host::parse(host) {
        Ok(url::Host::Ipv4(ip)) => allowed_probe_ip(ip.into()),
        Ok(url::Host::Ipv6(ip)) => allowed_probe_ip(ip.into()),
        Ok(url::Host::Domain(name)) => !matches!(
            name.trim_end_matches('.').rsplit('.').next(),
            Some("localhost" | "local" | "")
        ),
        Err(_) => false,
    }
}

fn owner_host(host: &str) -> bool {
    !matches!(host.parse::<IpAddr>(), Ok(IpAddr::V6(ip)) if matches!(ip.segments(), [0x2001, 0xdb8, ..]))
}

/// Owner-configured bridges may use private networks and loopback.
/// Reject malformed WebTunnel plans and effective RFC 3849 placeholders.
pub fn usable_for_tor(bridge: &BridgeLine) -> bool {
    resolve_probe_target(bridge).is_ok_and(|(host, _)| owner_host(&host))
}

/// Strict effective endpoint admission for downloaded and pooled bridges.
/// Use [`probe_public_with_policy`] to check resolved addresses too.
pub fn usable_for_public_probe(bridge: &BridgeLine) -> bool {
    if bridge.transport.as_deref() == Some("webtunnel") {
        return PreparedTarget::new(&bridge.params)
            .is_ok_and(|plan| allowed_dial_host(&plan.dial_host));
    }
    allowed_probe_ip(bridge.addr.ip())
}

/// Outcome of probing a single bridge.
#[derive(Debug, Clone)]
pub enum Outcome {
    /// The bridge answered its probe within the caller's budget: a
    /// completed TCP handshake for plain/obfs4 targets, a completed
    /// WebTunnel HTTP-upgrade round trip for webtunnel ones — so a live
    /// website with no relay behind it does **not** count as reachable.
    Reachable {
        /// Wall-clock time from the start of the probe attempt loop to
        /// the successful handshake, i.e. including any earlier failed
        /// candidates tried within the same budget (candidates are tried
        /// in order until one connects).
        latency: Duration,
    },
    /// The probe produced a negative verdict about the bridge itself: the
    /// target refused, timed out, or answered like an ordinary web server
    /// instead of upgrading (webtunnel); or the line was unusable before
    /// any dial (documentation-range address, unparseable webtunnel
    /// params).
    Unreachable {
        /// Human-readable, one-line explanation of the failure that
        /// decided the verdict (address and underlying error/timeout
        /// included). Also emitted at `warn!` level by the round
        /// summaries.
        reason: String,
    },
    /// The round never got far enough to learn anything about this bridge —
    /// either its hostname would not resolve or the local network could not
    /// route a connection attempt to it.
    ///
    /// Distinct from [`Outcome::Unreachable`] because it is a statement about
    /// our own resolver, not about the bridge. Counting it as a failure was
    /// filling the health store with verdicts we had not earned: on a phone
    /// where DoH was struggling, two thirds of all webtunnel "failures" were
    /// this, and each one pushed a possibly-live bridge towards being pruned
    /// and its source towards being written off as barren.
    Unmeasured {
        /// What blocked the measurement (e.g. the DNS resolution failed
        /// or timed out) — a fact about our own resolver or network, not
        /// about the bridge.
        reason: String,
    },
}

/// One bridge's probe result: the input line paired with what the round
/// learned (or failed to learn) about it.
#[derive(Debug, Clone)]
pub struct Report {
    /// The bridge that was probed, echoed back unchanged so callers can
    /// key health records and sorting on it without re-deriving the
    /// bridge's identity from an outcome alone.
    pub bridge: BridgeLine,
    /// The verdict for [`Report::bridge`] — see [`Outcome`] for the three
    /// cases and what each licenses callers to record.
    pub outcome: Outcome,
}

impl Report {
    /// True only for an [`Outcome::Reachable`] result — the only verdict
    /// that positively establishes the bridge can carry traffic. `false`
    /// for both [`Outcome::Unreachable`] and [`Outcome::Unmeasured`],
    /// which mean opposite things and must not be conflated.
    pub fn is_reachable(&self) -> bool {
        matches!(self.outcome, Outcome::Reachable { .. })
    }

    /// True when the probe produced no evidence either way, so no caller
    /// should record a result for this bridge.
    pub fn is_unmeasured(&self) -> bool {
        matches!(self.outcome, Outcome::Unmeasured { .. })
    }

    /// The measured latency when the probe succeeded ([`Outcome::Reachable`]);
    /// `None` for [`Outcome::Unreachable`] and [`Outcome::Unmeasured`],
    /// neither of which observed a completed handshake.
    pub fn latency(&self) -> Option<Duration> {
        match &self.outcome {
            Outcome::Reachable { latency } => Some(*latency),
            Outcome::Unreachable { .. } | Outcome::Unmeasured { .. } => None,
        }
    }
}

/// Canonical parsed target shared by WebTunnel probing and identity building.
///
/// - No transport or `obfs4` → `bridge.addr`.
/// - `webtunnel` → `addr=` param if present, otherwise the host:port from
///   the `url=` param (defaulting port to 443 for `https://`, 80 for
///   `http://`).
/// - Any other unrecognised transport → fall back to `bridge.addr`.
///
/// Everything the webtunnel upgrade probe needs from the bridge params,
/// derived from a single parse of `url=`.
///
/// This mirrors the transport's `PreparedTarget` in ptrs-gesher's webtunnel
/// crate (`crates/webtunnel/src/target.rs`) field for field: TS4-03 exists
/// because the probe and the transport disagreed about which host went in
/// the SNI, which name went in the Host header, and whether the connection
/// was TLS at all. Keeping the same names and the same construction order
/// makes a side-by-side review of the two trivial, so a future divergence
/// is a review failure rather than a silent one.
#[derive(Debug)]
pub(super) struct PreparedTarget {
    /// Dial host (`addr=` override wins, else URL host, brackets stripped).
    pub(super) dial_host: String,
    /// Dial port (`addr=` override wins, else explicit or scheme-default port).
    pub(super) dial_port: u16,
    /// TLS SNI / Host-header name (`servername=` override wins, else URL host).
    pub(super) sni: String,
    /// Preformatted HTTP Host header value: bracketed if `sni` is an IPv6
    /// literal, plus ":port" ONLY if the URL carried an explicit port
    /// (`url::Url::port()`, not the scheme default — parity with the
    /// transport).
    pub(super) host_header: String,
    /// HTTP request-target: URL path (or "/") plus "?query" when the query
    /// is present and non-empty.
    pub(super) request_target: String,
    /// True for `https://`, false for `http://`.
    pub(super) use_tls: bool,
}

impl PreparedTarget {
    /// Build the plan, following the transport's checks in the same order
    /// and with the same errors: url parse, scheme check, SNI selection +
    /// `ServerName` validation, then dial host/port extraction.
    pub(super) fn new(params: &BTreeMap<String, String>) -> Result<Self, String> {
        let url_str = params
            .get("url")
            .ok_or_else(|| "webtunnel bridge missing both url= and addr=".to_string())?;
        let parsed = parse_webtunnel_url(url_str)?;
        if !parsed.scheme().eq_ignore_ascii_case("http")
            && !parsed.scheme().eq_ignore_ascii_case("https")
        {
            return Err(format!(
                "unsupported url scheme {} (expected http or https)",
                parsed.scheme()
            ));
        }

        // SNI follows the `servername=` override or the URL's own host, which
        // is not always the probe target: an addr= override redirects the
        // connection while the certificate, and the bridge's identity, still
        // belong to the URL host. The ServerName check rejects e.g. CRLF
        // injection before it can reach the wire, as the transport does.
        let sni = match params.get("servername") {
            Some(s) => s.trim_start_matches('[').trim_end_matches(']').to_string(),
            None => parsed
                .host_str()
                .map(|host| {
                    host.trim_start_matches('[')
                        .trim_end_matches(']')
                        .to_string()
                })
                .ok_or_else(|| "url has no host".to_string())?,
        };
        rustls::pki_types::ServerName::try_from(sni.as_str())
            .map_err(|e| format!("invalid servername {sni:?}: {e}"))?;

        // Dial target: addr= wins over the URL, and unlike a SocketAddr parse
        // it may be a bare `host:port` — collectors publish hostname addr=
        // values, and rejecting them here used to unprobe those bridges.
        let (dial_host, dial_port) = match params.get("addr") {
            Some(addr) => {
                if let Ok(socket) = addr.parse::<SocketAddr>() {
                    (socket.ip().to_string(), socket.port())
                } else {
                    let (host, port) = addr.rsplit_once(':').ok_or_else(|| {
                        format!("invalid addr={addr:?}: missing ':' (expected host:port)")
                    })?;
                    if host.is_empty() || host.contains([':', '[', ']']) {
                        return Err(format!("invalid addr={addr:?}: bad host {host:?}"));
                    }
                    let port: u16 = port
                        .parse()
                        .map_err(|e| format!("invalid addr={addr:?}: bad port {port:?}: {e}"))?;
                    (host.to_string(), port)
                }
            }
            None => {
                let host = parsed
                    .host_str()
                    .map(|host| {
                        host.trim_start_matches('[')
                            .trim_end_matches(']')
                            .to_string()
                    })
                    .ok_or_else(|| "url has no host".to_string())?;
                let port = parsed
                    .port_or_known_default()
                    .ok_or_else(|| "url has no port and an unrecognised scheme".to_string())?;
                (host, port)
            }
        };

        // Path and query exactly as configured: the secret path is what
        // identifies the bridge, and a wrong one is answered by the site
        // rather than the bridge.
        let path = parsed.path();
        let path = if path.is_empty() { "/" } else { path };
        let request_target = match parsed.query() {
            Some(q) if !q.is_empty() => format!("{path}?{q}"),
            _ => path.to_string(),
        };

        // An explicit URL port goes on the wire (parity with the transport);
        // a scheme-default port does not.
        let mut host_header = if sni.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("[{sni}]")
        } else {
            sni.clone()
        };
        if let Some(explicit_port) = parsed.port() {
            host_header = format!("{host_header}:{explicit_port}");
        }

        Ok(Self {
            dial_host,
            dial_port,
            sni,
            host_header,
            request_target,
            use_tls: parsed.scheme().eq_ignore_ascii_case("https"),
        })
    }
}

/// Canonical WebTunnel carrier identity for dedup/pool keys: every field of
/// `PreparedTarget` that shapes the actual connection — dial address, TLS
/// SNI, HTTP Host authority, TLS-vs-plain, and path+query. Two bridge lines
/// collapse into one dedup/pool candidate only when the probe would dial them
/// identically, so first-wins dedup can no longer discard a distinct,
/// possibly working, configuration.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct WebtunnelEndpointIdentity {
    /// Dial host (`addr=` override wins, else URL host, brackets stripped).
    pub dial_host: String,
    /// Dial port (`addr=` override wins, else explicit or scheme-default port).
    pub dial_port: u16,
    /// TLS SNI / Host-header name (`servername=` override wins, else URL host).
    pub sni: String,
    /// Preformatted HTTP Host header value (see `PreparedTarget::host_header`).
    pub host_header: String,
    /// HTTP request-target: URL path (or "/") plus "?query" when present.
    pub request_target: String,
    /// True for `https://`, false for `http://`.
    pub use_tls: bool,
}

/// Full identity used when bridge lines are deduplicated or keyed in a
/// persistent store. The obfs4 certificate is part of the endpoint identity:
/// certificate rotation keeps the relay address and fingerprint unchanged but
/// changes the credential needed to complete the transport handshake.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BridgeIdentity {
    /// Pluggable transport name, if present.
    pub transport: Option<String>,
    /// Bridge-line relay address.
    pub addr: SocketAddr,
    /// Relay fingerprint, if present.
    pub fingerprint: Option<String>,
    /// Canonical WebTunnel carrier identity, if this is a valid WebTunnel line.
    pub webtunnel: Option<WebtunnelEndpointIdentity>,
    /// `cert=` transport credential, if present.
    pub cert: Option<String>,
}

/// Build the canonical identity shared by bridge-list consumers.
///
/// The first three fields retain the ordinary bridge-line identity. WebTunnel
/// lines add the complete carrier target, while `cert=` distinguishes obfs4
/// key rotations. Invalid WebTunnel parameters deliberately retain the base
/// identity and certificate, matching the fallback behavior of the existing
/// WebTunnel helper instead of silently dropping a line.
pub fn bridge_identity(bridge: &BridgeLine) -> BridgeIdentity {
    BridgeIdentity {
        transport: bridge.transport.clone(),
        addr: bridge.addr,
        fingerprint: bridge.fingerprint.clone(),
        webtunnel: webtunnel_endpoint_identity(bridge),
        cert: bridge.params.get("cert").cloned(),
    }
}

/// Canonical WebTunnel carrier identity for dedup/pool keys, computed via
/// `PreparedTarget` so dedup and probing can never disagree about what
/// counts as "the same connection". See [`WebtunnelEndpointIdentity`].
/// `None` for non-webtunnel bridges or when the params don't parse — the
/// caller should then fall back to the plain (transport, addr, fingerprint)
/// key, not drop the bridge.
pub fn webtunnel_endpoint_identity(bridge: &BridgeLine) -> Option<WebtunnelEndpointIdentity> {
    if bridge.transport.as_deref() != Some("webtunnel") {
        return None;
    }
    PreparedTarget::new(&bridge.params)
        .ok()
        .map(|t| WebtunnelEndpointIdentity {
            dial_host: t.dial_host,
            dial_port: t.dial_port,
            sni: t.sni,
            host_header: t.host_header,
            request_target: t.request_target,
            use_tls: t.use_tls,
        })
}

/// Determine the `(host, port)` pair that should be probed for a bridge.
/// WebTunnel uses its canonical `addr=`/URL target; other transports use the
/// bridge-line address directly.
pub(super) fn resolve_probe_target(bridge: &BridgeLine) -> Result<(String, u16), String> {
    match bridge.transport.as_deref() {
        None | Some("obfs4") => Ok((bridge.addr.ip().to_string(), bridge.addr.port())),
        Some("webtunnel") => webtunnel_probe_target(&bridge.params),
        _ => Ok((bridge.addr.ip().to_string(), bridge.addr.port())),
    }
}

/// Extract the probe target from webtunnel bridge-line params.
///
/// Thin delegate over [`PreparedTarget`]: the plan and the (host, port)
/// pair are the same computation, so they cannot drift apart again.
/// Priority: `addr=` param wins over URL host:port. The URL's port
/// defaults to 443 for `https://` and 80 for `http://`.
///
/// Keep in sync with ptrs-gesher `crates/webtunnel/src/target.rs`.
pub(super) fn webtunnel_probe_target(
    params: &BTreeMap<String, String>,
) -> Result<(String, u16), String> {
    PreparedTarget::new(params).map(|t| (t.dial_host, t.dial_port))
}

/// Parse a webtunnel `url=` value, tolerating a missing scheme.
///
/// Collectors publish the occasional bare host (`url=tor.cenesp.es`), which
/// `Url::parse` rejects as a relative URL. webtunnel is HTTPS by construction,
/// so assuming that scheme recovers the bridge instead of discarding it
/// unprobed.
pub(super) fn parse_webtunnel_url(url_str: &str) -> Result<url::Url, String> {
    match url::Url::parse(url_str) {
        Ok(url) => Ok(url),
        Err(url::ParseError::RelativeUrlWithoutBase) => {
            url::Url::parse(&format!("https://{url_str}"))
                .map_err(|e| format!("invalid url (even as https): {e}"))
        }
        Err(e) => Err(format!("invalid url: {e}")),
    }
}

#[derive(Clone, Copy)]
enum Source {
    Owner,
    Public,
}

/// Floor for the DNS half of [`resolve_and_probe`].
///
/// `per_bridge_timeout` is sized for a bare TCP handshake (a few seconds), but
/// a DoH lookup has to open its own TCP+TLS session to the resolver before it
/// can even ask the question. Sharing the TCP budget made every hostname-based
/// bridge — i.e. every webtunnel bridge — time out on a mobile link. The TCP
/// probe still gets the caller's budget in full.
pub(crate) const MIN_DNS_RESOLVE_TIMEOUT: Duration = Duration::from_secs(15);

/// Resolve the probe target for `bridge`, then perform a TCP handshake.
/// DNS resolution (when needed) gets its own budget — at least
/// [`MIN_DNS_RESOLVE_TIMEOUT`] — on top of the TCP probe's.
///
/// For webtunnel the whole probe runs from a single [`PreparedTarget`]
/// built here, so DNS, SNI, Host header and scheme cannot disagree with
/// each other or with the real transport.
pub(super) async fn resolve_and_probe(
    bridge: &BridgeLine,
    per_bridge_timeout: Duration,
    resolver_policy: ResolverPolicy,
) -> Outcome {
    probe_from(bridge, per_bridge_timeout, resolver_policy, Source::Owner).await
}

/// Probe one downloaded or pooled bridge, checking the effective host and
/// every selected address before either dialer can connect.
pub async fn probe_public_with_policy(
    bridge: &BridgeLine,
    per_bridge_timeout: Duration,
    resolver_policy: ResolverPolicy,
) -> Outcome {
    probe_from(bridge, per_bridge_timeout, resolver_policy, Source::Public).await
}

async fn probe_from(
    bridge: &BridgeLine,
    per_bridge_timeout: Duration,
    resolver_policy: ResolverPolicy,
    source: Source,
) -> Outcome {
    let plan = if bridge.transport.as_deref() == Some("webtunnel") {
        // The TCP target for webtunnel is the fronting web server, which answers
        // whether or not a bridge lives behind it, so a bare connect proves
        // nothing. Ask the endpoint to upgrade instead -- only a real bridge can.
        match PreparedTarget::new(&bridge.params) {
            Ok(plan) => Some(plan),
            Err(reason) => return Outcome::Unreachable { reason },
        }
    } else {
        None
    };
    let (host, port) = match &plan {
        Some(plan) => (plan.dial_host.clone(), plan.dial_port),
        None => match resolve_probe_target(bridge) {
            Ok(v) => v,
            Err(reason) => return Outcome::Unreachable { reason },
        },
    };

    let allowed = match source {
        Source::Owner => owner_host(&host),
        Source::Public => allowed_dial_host(&host),
    };
    if !allowed {
        return Outcome::Unreachable {
            reason: "documentation or local-only bridge address".to_owned(),
        };
    }

    let resolved_by_dns = host.parse::<IpAddr>().is_err();
    let resolved = if let Ok(ip) = host.parse::<IpAddr>() {
        ResolvedAddrs {
            addrs: vec![SocketAddr::new(ip, port)],
            cache_identity: None,
        }
    } else {
        let dns_timeout = per_bridge_timeout.max(MIN_DNS_RESOLVE_TIMEOUT);
        match timeout(
            dns_timeout,
            resolve_addrs_observed(&host, port, resolver_policy),
        )
        .await
        {
            Ok(Ok(a)) => a,
            Ok(Err(reason)) => return Outcome::Unmeasured { reason },
            Err(_) => {
                return Outcome::Unmeasured {
                    reason: format!("DNS resolution timed out after {dns_timeout:?}"),
                }
            }
        }
    };

    // Reject the entire answer before either dialer can race a forbidden
    // candidate. Never re-resolve the hostname between validation and dial.
    if matches!(source, Source::Public)
        && resolved
            .addrs
            .iter()
            .any(|addr| !allowed_probe_ip(addr.ip()))
    {
        return Outcome::Unreachable {
            reason: "blocked resolved probe address".to_owned(),
        };
    }

    let (outcome, tried_addrs) = if let Some(plan) = &plan {
        webtunnel_upgrade_probe_observed(
            &resolved.addrs,
            plan,
            per_bridge_timeout.max(MIN_WEBTUNNEL_TIMEOUT),
        )
        .await
    } else {
        tcp_probe_observed(&resolved.addrs, per_bridge_timeout).await
    };

    // Invalidate only the exact DNS answer that supplied every tried address.
    // A newer answer, a different network generation, or a protocol-level
    // WebTunnel failure must remain cached for other bridge variants.
    if !matches!(&outcome, Outcome::Unmeasured { .. }) && resolved_by_dns {
        if let Some(identity) = resolved.cache_identity {
            let tried_ips: Vec<IpAddr> = tried_addrs.iter().map(SocketAddr::ip).collect();
            invalidate_if_current(host.trim_end_matches('.'), identity, &tried_ips);
        }
    }

    outcome
}
