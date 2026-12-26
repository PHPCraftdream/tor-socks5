//! Extract `BridgeLine`s from a fetched response body.

use bridge_line::BridgeLine;
use bridge_probe::{usable_for_public_probe, webtunnel_endpoint_identity};

/// Parse bridge lines from a text body, skipping blank lines, `#`
/// comments, malformed lines, and public-source placeholder endpoints.
pub fn parse_bridges_from_body(body: &str) -> Vec<BridgeLine> {
    body.lines()
        .filter(|line| {
            let trimmed = line.trim();
            !trimmed.is_empty() && !trimmed.starts_with('#')
        })
        .filter_map(|line| line.trim().parse::<BridgeLine>().ok())
        .filter(is_probe_safe)
        .collect()
}

/// Check the effective IP (including WebTunnel addr= precedence) and
/// reject public-source template names. DNS answers are checked at dial time.
pub fn is_probe_safe(bridge: &BridgeLine) -> bool {
    if !usable_for_public_probe(bridge) {
        return false;
    }
    if bridge.transport.is_none() {
        return true;
    }
    if bridge.transport.as_deref() == Some("webtunnel") {
        // Use exactly the probe's own endpoint identity (PreparedTarget:
        // url parsing, scheme check, SNI validation, addr precedence, IPv6
        // canonicalization), so the source filter and the probe can never
        // disagree about whether a WebTunnel URL is usable. A malformed URL
        // is rejected here even when `addr=` alone would look valid — the
        // probe would fail the same way.
        let Some(identity) = webtunnel_endpoint_identity(bridge) else {
            return false;
        };
        // The URL host is the TLS SNI and HTTP Host even when `addr=` redirects
        // the dial, so a template name there is junk whatever `addr=` says.
        return valid_transport_host(&identity.dial_host) && valid_transport_host(&identity.sni);
    }
    let host = if let Some(addr) = bridge.params.get("addr") {
        endpoint_host(addr)
    } else if let Some(url) = bridge.params.get("url") {
        let parsed = url::Url::parse(url).or_else(|_| url::Url::parse(&format!("https://{url}")));
        parsed.ok().and_then(|url| {
            (url.scheme() == "http" || url.scheme() == "https")
                .then(|| url.host_str().map(str::to_owned))
                .flatten()
        })
    } else {
        Some(bridge.addr.ip().to_string())
    };
    host.as_deref().is_some_and(valid_transport_host)
}

fn endpoint_host(endpoint: &str) -> Option<String> {
    if let Ok(socket) = endpoint.parse::<std::net::SocketAddr>() {
        return Some(socket.ip().to_string());
    }
    let (host, port) = endpoint.rsplit_once(':')?;
    if port.parse::<u16>().is_err() || host.is_empty() || host.contains([':', '[', ']']) {
        return None;
    }
    Some(host.to_owned())
}

/// Terminal zones that can never be a real dialable public endpoint
/// (RFC 6761/6762 reserved zones plus `.onion`, RFC 7686): hosts whose
/// public suffix is one of these are reserved names, not bridges. The RFC
/// 2606 documentation zones (`example`, `test`, `example.com/net/org`) are
/// intentionally NOT denied: docs and test fixtures legitimately live there,
/// and only the non-dialable zones below are rejected.
const RESERVED_TLDS: &[&str] = &["invalid", "localhost", "local", "onion"];

fn valid_transport_host(host: &str) -> bool {
    if host.parse::<std::net::IpAddr>().is_ok() {
        return true;
    }
    let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    // A single-label host cannot be dialled from a public source: no TLD.
    let labels: Vec<_> = host.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    // Reject the whole host when it lives in a reserved TERMINAL zone, not
    // when any single label happens to match a reserved word: `test.edge.net`,
    // `local.edge.net` and `localhost.edge.net` are legitimate hosts, while
    // `anything.invalid`, `foo.local` and `foo.localhost` are not. The RFC
    // 2606 documentation zones (`example`, `test`) are NOT terminal here:
    // `edge.example` and `host.test` are valid fixture endpoints.
    let tld = labels[labels.len() - 1];
    if RESERVED_TLDS.contains(&tld) {
        return false;
    }
    // RFC 2606 documentation domains (`example.com/net/org`, `edge.example`,
    // `host.test`) stay valid: docs and test fixtures legitimately use them.
    // The explicit documentation template `yourdomain` is rejected wherever
    // it appears as a whole label (`yourdomain`, `yourdomain.com`); other
    // labels containing the substring stay valid.
    if labels.contains(&"yourdomain") {
        return false;
    }
    // Only the TERMINAL zone counts as reserved: `local.edge.net` and
    // `localhost.edge.net` are legitimate hosts, `foo.local`,
    // `foo.localhost` and `anything.invalid` are not. The `yourdomain`
    // whole-label check above covers the template form.
    labels.iter().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    })
}

#[cfg(test)]
mod source_endpoint_tests {
    use super::*;

    #[test]
    fn accepts_transport_ip_and_multilabel_dns_hosts() {
        assert!(valid_transport_host("192.0.2.1"));
        assert!(valid_transport_host("bridge.edge.net"));
        assert!(valid_transport_host("test.edge.net"));
        assert!(valid_transport_host("my.domain.net"));
        assert!(valid_transport_host("front.edge.net"));
        // Only the terminal zone is reserved: these pass.
        assert!(valid_transport_host("local.edge.net"));
        assert!(valid_transport_host("localhost.edge.net"));
        // RFC 2606 documentation domains stay valid.
        assert!(valid_transport_host("example.com"));
        assert!(valid_transport_host("example.net"));
        assert!(valid_transport_host("example.org"));
        assert!(valid_transport_host("front.example.com"));
        // RFC 2606 documentation TERMINAL zones stay valid too (fixture
        // endpoints live there).
        assert!(valid_transport_host("edge.example"));
        assert!(valid_transport_host("host.test"));
        assert!(valid_transport_host("a1.example"));
    }

    #[test]
    fn rejects_single_labels_and_public_placeholders() {
        for host in [
            "yourdomain",
            "yourdomain.com",
            "anything.invalid",
            "bridge.localhost",
            "foo.local",
            "foo.localhost",
            "localhost",
            "camo.local",
            "bad..example",
            "singlelabel",
        ] {
            assert!(!valid_transport_host(host), "must reject {host}");
        }
    }

    #[test]
    fn webtunnel_malformed_url_is_rejected_even_with_valid_addr() {
        // Probe semantics: a WebTunnel bridge whose url= cannot build a
        // PreparedTarget is unusable, regardless of a valid addr=.
        let bridge: BridgeLine = "webtunnel [2001:db8::1]:443 ABCDEF0123456789ABCDEF0123456789ABCDEF01 url=:::: addr=pt.edge.net:9001 ver=0.0.3".parse().unwrap();
        assert!(!is_probe_safe(&bridge));
        // The probe's scheme check is part of the identity too.
        let ftp: BridgeLine = "webtunnel [2001:db8::1]:443 ABCDEF0123456789ABCDEF0123456789ABCDEF01 url=ftp://pt.edge.net/x addr=pt.edge.net:9001 ver=0.0.3".parse().unwrap();
        assert!(!is_probe_safe(&ftp));
        let no_url: BridgeLine = "webtunnel [2001:db8::1]:443 ABCDEF0123456789ABCDEF0123456789ABCDEF01 addr=pt.edge.net:9001 ver=0.0.3".parse().unwrap();
        assert!(!is_probe_safe(&no_url));
    }

    #[test]
    fn source_checks_effective_ip_not_placeholder_or_sni() {
        let fp = "ABCDEF0123456789ABCDEF0123456789ABCDEF01";
        for host in [
            "0.0.0.0",
            "127.0.0.2",
            "10.0.0.1",
            "172.31.255.255",
            "192.168.1.2",
            "169.254.169.254",
            "100.64.0.0",
            "100.127.255.255",
            "224.0.0.1",
            "255.255.255.255",
            "[::]",
            "[::1]",
            "[fc00::1]",
            "[fdff::1]",
            "[fe80::1]",
            "[ff02::1]",
            "[::ffff:127.0.0.1]",
            "[::ffff:8.8.8.8]",
            "[2001:db8::1]",
        ] {
            for line in [
                format!("{host}:443 {fp}"),
                format!("obfs4 {host}:443 {fp} cert=AAA iat-mode=0"),
                format!("webtunnel [2001:db8::1]:443 {fp} url=https://{host}/x"),
                format!(
                    "webtunnel [2001:db8::1]:443 {fp} url=https://edge.example/x addr={host}:443"
                ),
            ] {
                let bridge: BridgeLine = line.parse().unwrap();
                assert!(!usable_for_public_probe(&bridge), "{line}");
                assert!(parse_bridges_from_body(&line).is_empty(), "{line}");
            }
        }
        for host in ["100.63.255.255", "100.128.0.0", "edge.example"] {
            let line =
                format!("webtunnel [2001:db8::1]:443 {fp} url=https://127.0.0.1/x addr={host}:443");
            assert_eq!(parse_bridges_from_body(&line).len(), 1, "{line}");
        }
    }

    #[test]
    fn webtunnel_bracketed_ipv6_url_is_accepted() {
        let bridge: BridgeLine = "webtunnel [2001:db8::10]:443 ABCDEF0123456789ABCDEF0123456789ABCDEF01 url=https://[2606:4700:4700::1111]/x ver=0.0.3".parse().unwrap();
        assert!(is_probe_safe(&bridge));
        let identity = webtunnel_endpoint_identity(&bridge).expect("probe identity");
        assert_eq!(identity.dial_host, "2606:4700:4700::1111");
        assert!(identity.dial_host.parse::<std::net::IpAddr>().is_ok());
    }

    #[test]
    fn webtunnel_documentation_terminal_zone_urls_are_accepted() {
        // `example` and `test` are RFC 2606 documentation zones, not
        // non-dialable reserved zones: fixture endpoints live there.
        for url in [
            "https://edge.example/x",
            "https://e1.example/x",
            "https://host.test/x",
            "https://example.com/x",
            "https://example.net/x",
            "https://example.org/x",
        ] {
            let bridge: BridgeLine = format!(
                "webtunnel [2001:db8::1]:443 ABCDEF0123456789ABCDEF0123456789ABCDEF01 url={url} ver=0.0.3"
            )
            .parse()
            .unwrap();
            assert!(is_probe_safe(&bridge), "url={url} must be accepted");
        }
    }

    #[test]
    fn parse_bridges_keeps_documentation_zone_endpoints() {
        let body = "webtunnel [2001:db8::1]:443 ABCDEF0123456789ABCDEF0123456789ABCDEF01 url=https://edge.example/x ver=0.0.3\n";
        let bridges = parse_bridges_from_body(body);
        assert_eq!(bridges.len(), 1);
        assert!(bridges[0]
            .params
            .get("url")
            .is_some_and(|url| url.contains("edge.example")));
    }

    #[test]
    fn webtunnel_documentation_and_local_subdomain_urls_are_accepted() {
        for url in [
            "https://example.com/x",
            "https://example.net/x",
            "https://example.org/x",
            "https://local.edge.net/x",
            "https://localhost.edge.net/x",
            "https://test.edge.net/x",
            "https://my.domain.net/x",
        ] {
            let bridge: BridgeLine = format!(
                "webtunnel [2001:db8::1]:443 ABCDEF0123456789ABCDEF0123456789ABCDEF01 url={url} ver=0.0.3"
            )
            .parse()
            .unwrap();
            assert!(is_probe_safe(&bridge), "url={url} must be accepted");
        }
    }

    #[test]
    fn webtunnel_terminal_reserved_zones_are_rejected() {
        for url in [
            "https://anything.invalid/x",
            "https://foo.local/x",
            "https://foo.localhost/x",
            "https://yourdomain/x",
        ] {
            let bridge: BridgeLine = format!(
                "webtunnel [2001:db8::1]:443 ABCDEF0123456789ABCDEF0123456789ABCDEF01 url={url} ver=0.0.3"
            )
            .parse()
            .unwrap();
            assert!(!is_probe_safe(&bridge), "url={url} must be rejected");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_bridges_mixed_body() {
        let body = "\
# This is a comment
obfs4 1.2.3.4:80 ABCDEF0123456789ABCDEF0123456789ABCDEF01 cert=AAA iat-mode=0

garbage line that won't parse
obfs4 5.6.7.8:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=BBB iat-mode=0
";
        let bridges = parse_bridges_from_body(body);
        assert_eq!(bridges.len(), 2);
        assert_eq!(bridges[0].addr.to_string(), "1.2.3.4:80");
        assert_eq!(bridges[1].addr.to_string(), "5.6.7.8:443");
    }

    #[test]
    fn public_sources_drop_placeholder_transport_endpoints_before_probing() {
        let body = "\
webtunnel [2001:db8::1]:443 ABCDEF0123456789ABCDEF0123456789ABCDEF01 url=https://yourdomain/path ver=0.0.3\n\
webtunnel [2001:db8::2]:443 ABCDEF0123456789ABCDEF0123456789ABCDEF02 url=https://front.example.com/path ver=0.0.3\n\
webtunnel [2001:db8::7]:443 ABCDEF0123456789ABCDEF0123456789ABCDEF07 url=https://anything.invalid/path ver=0.0.3\n\
webtunnel [2001:db8::a]:443 ABCDEF0123456789ABCDEF0123456789ABCDEF0A url=https://yourdomain/path addr=192.0.2.1:443 ver=0.0.3\n\
webtunnel [2001:db8::3]:443 ABCDEF0123456789ABCDEF0123456789ABCDEF03 url=https://192.0.2.10/path ver=0.0.3\n\
webtunnel [2001:db8::4]:443 ABCDEF0123456789ABCDEF0123456789ABCDEF04 url=https://bridge.edge.net/path ver=0.0.3\n\
webtunnel [2001:db8::5]:443 ABCDEF0123456789ABCDEF0123456789ABCDEF05 url=https://front.edge.net/path addr=yourdomain:9001 ver=0.0.3\n\
webtunnel [2001:db8::6]:443 ABCDEF0123456789ABCDEF0123456789ABCDEF06 url=https://front.edge.net/path addr=pt.edge.net:9001 ver=0.0.3\n\
webtunnel [2001:db8::8]:443 ABCDEF0123456789ABCDEF0123456789ABCDEF08 url=https://test.edge.net/path ver=0.0.3\n\
webtunnel [2001:db8::9]:443 ABCDEF0123456789ABCDEF0123456789ABCDEF09 url=https://my.domain.net/path ver=0.0.3\n";
        let candidates = parse_bridges_from_body(body);
        assert_eq!(
            candidates.len(),
            6,
            "only valid endpoints reach the probe stage"
        );
        assert!(candidates.iter().any(|bridge| {
            bridge
                .params
                .get("url")
                .is_some_and(|url| url.contains("192.0.2.10"))
        }));
        assert!(candidates.iter().any(|bridge| {
            bridge
                .params
                .get("url")
                .is_some_and(|url| url.contains("bridge.edge.net"))
        }));
        assert!(candidates.iter().any(|bridge| {
            bridge
                .params
                .get("addr")
                .is_some_and(|addr| addr == "pt.edge.net:9001")
        }));
        assert!(!candidates.iter().any(|bridge| {
            bridge
                .params
                .get("url")
                .is_some_and(|url| url.contains("yourdomain"))
        }));
        assert!(candidates.iter().any(|bridge| {
            bridge
                .params
                .get("url")
                .is_some_and(|url| url.contains("front.example.com"))
        }));
        assert!(!candidates.iter().any(|bridge| {
            bridge
                .params
                .get("url")
                .is_some_and(|url| url.contains("anything.invalid"))
        }));
        assert!(candidates.iter().any(|bridge| {
            bridge
                .params
                .get("url")
                .is_some_and(|url| url.contains("test.edge.net"))
        }));
        assert!(candidates.iter().any(|bridge| {
            bridge
                .params
                .get("url")
                .is_some_and(|url| url.contains("my.domain.net"))
        }));
        assert!(!candidates.iter().any(|bridge| {
            bridge
                .params
                .get("addr")
                .is_some_and(|addr| addr.contains("yourdomain"))
        }));
    }

    #[test]
    fn is_probe_safe_unifies_probe_and_endpoint_gates() {
        // Plain obfs4 on a documentation ORPort: rejected by the probe's
        // usable_for_public_probe, so the unified admission predicate rejects it too.
        let doc: BridgeLine =
            "obfs4 [2001:db8::1]:443 ABCDEF0123456789ABCDEF0123456789ABCDEF01 cert=AAA iat-mode=0"
                .parse()
                .unwrap();
        assert!(!is_probe_safe(&doc));
        // Valid control lines stay safe.
        let plain: BridgeLine =
            "obfs4 5.45.101.108:36781 0123456789ABCDEF0123456789ABCDEF01234567 cert=BBB iat-mode=0"
                .parse()
                .unwrap();
        assert!(is_probe_safe(&plain));
        // WebTunnel keeps its documentation-ORPort exception, but a
        // placeholder transport endpoint is still rejected by the
        // source-endpoint half of the gate.
        let wt_doc_ok: BridgeLine = "webtunnel [2001:db8::1]:443 ABCDEF0123456789ABCDEF0123456789ABCDEF01 url=https://test.edge.net/x ver=0.0.3".parse().unwrap();
        assert!(is_probe_safe(&wt_doc_ok));
        let wt_placeholder: BridgeLine = "webtunnel [2001:db8::1]:443 ABCDEF0123456789ABCDEF0123456789ABCDEF01 url=https://yourdomain/path ver=0.0.3".parse().unwrap();
        assert!(!is_probe_safe(&wt_placeholder));
    }

    #[test]
    fn parse_bridges_empty_body() {
        assert!(parse_bridges_from_body("").is_empty());
        assert!(parse_bridges_from_body("# only comments\n").is_empty());
    }

    #[test]
    fn parse_bridges_keeps_valid_skips_invalid() {
        let body = "\
obfs4 1.2.3.4:80 ABCDEF0123456789ABCDEF0123456789ABCDEF01 cert=AAA iat-mode=0
not-a-bridge
obfs4 5.6.7.8:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=BBB iat-mode=0
also bad
";
        let bridges = parse_bridges_from_body(body);
        assert_eq!(bridges.len(), 2);
    }

    #[test]
    fn parse_bridges_drops_documentation_addresses_from_sources() {
        // WebTunnel can use a documentation ORPort because its endpoint is in url=.
        let body = "\
obfs4 [2001:db8::1]:443 ABCDEF0123456789ABCDEF0123456789ABCDEF01 cert=AAA iat-mode=0
webtunnel [2001:db8::1]:443 ABCDEF0123456789ABCDEF0123456789ABCDEF01 url=https://front.edge.net/x ver=0.0.3
obfs4 5.45.101.108:36781 0123456789ABCDEF0123456789ABCDEF01234567 cert=BBB iat-mode=0
";
        let bridges = parse_bridges_from_body(body);
        assert_eq!(bridges.len(), 2);
        assert_eq!(bridges[0].transport.as_deref(), Some("webtunnel"));
        assert_eq!(bridges[1].addr.to_string(), "5.45.101.108:36781");
    }
}

#[cfg(test)]
mod proptests {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn parse_bridges_from_body_never_panics(s in ".*") {
            let _ = parse_bridges_from_body(&s);
        }
    }
}
