use crate::dns::*;
use crate::probe::dns_invalidation::*;
use crate::probe::*;
use crate::*;
use std::net::IpAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Every test here touches process-global DNS state (live cache, generation,
/// fallback store), so all of them serialize on the one lock that covers it.
async fn serial() -> tokio::sync::MutexGuard<'static, ()> {
    super::DNS_GLOBAL_TEST_LOCK.lock().await
}

fn ip(value: &str) -> IpAddr {
    value.parse().expect("test IP parses")
}

#[tokio::test]
async fn old_generation_failure_cannot_remove_fresh_answer() {
    let _serial = serial().await;
    let host = "dns-invalidate-generation.test.invalid";
    forget_dns_answer(host);
    remember_doh_answer(host, &[ip("203.0.113.10")], Duration::from_secs(300));
    let old = cached_doh_answer_observed(host).unwrap().1;

    flush_dns_cache();
    remember_doh_answer(host, &[ip("203.0.113.11")], Duration::from_secs(300));
    assert!(!invalidate_if_current(host, old, &[ip("203.0.113.10")]));
    match cached_doh_answer(host) {
        Some(CacheHit::Addrs(addrs)) => assert_eq!(addrs, vec![ip("203.0.113.11")]),
        _ => panic!("fresh-generation answer must remain cached"),
    }
    forget_dns_answer(host);
}

#[tokio::test]
async fn same_generation_replacement_cannot_be_removed_by_old_probe() {
    let _serial = serial().await;
    let host = "dns-invalidate-version.test.invalid";
    forget_dns_answer(host);
    let first = [ip("203.0.113.20")];
    let second = [ip("203.0.113.20")];
    remember_doh_answer(host, &first, Duration::from_secs(300));
    let old = cached_doh_answer_observed(host).unwrap().1;
    remember_doh_answer(host, &second, Duration::from_secs(300));

    assert!(!invalidate_if_current(host, old, &first));
    match cached_doh_answer(host) {
        Some(CacheHit::Addrs(addrs)) => assert_eq!(addrs, second),
        _ => panic!("same-generation replacement must remain cached"),
    }
    forget_dns_answer(host);
}

#[tokio::test]
async fn only_all_tried_failed_ips_invalidate_the_matching_entry() {
    let _serial = serial().await;
    let host = "dns-invalidate-addresses.test.invalid";
    forget_dns_answer(host);
    let addrs = [
        ip("203.0.113.30"),
        ip("203.0.113.31"),
        ip("203.0.113.32"),
        ip("203.0.113.33"),
    ];
    remember_doh_answer(host, &addrs, Duration::from_secs(300));
    let identity = cached_doh_answer_observed(host).unwrap().1;

    assert!(!invalidate_if_current(host, identity, &[]));
    assert!(invalidate_if_current(host, identity, &addrs[..3]));
    assert!(cached_doh_answer(host).is_none());
}

#[tokio::test]
async fn mixed_cached_answer_is_rejected_before_any_dial() {
    let _serial = serial().await;
    let host = "mixed-answer.test.invalid";
    let bridge: bridge_line::BridgeLine = format!(
        "webtunnel [2001:db8::1]:443 1111111111111111111111111111111111111111 url=https://{host}/x"
    )
    .parse()
    .unwrap();
    for blocked in ["127.0.0.1", "100.64.1.1", "::ffff:10.0.0.1", "fd00::1"] {
        remember_doh_answer(
            host,
            &[ip("192.0.2.42"), ip(blocked)],
            Duration::from_secs(300),
        );
        // An empty fixture list panics if even the first candidate reaches dispatch.
        let outcome = LOCAL_FIXTURES
            .scope(
                vec![],
                resolve_and_probe(&bridge, Duration::from_secs(1), ResolverPolicy::default()),
            )
            .await;
        forget_dns_answer(host);
        assert!(
            matches!(outcome, Outcome::Unreachable { reason } if reason == "blocked resolved probe address")
        );
    }
}

#[tokio::test]
async fn protocol_failure_does_not_invalidate_dns_answer() {
    let _serial = serial().await;
    let host = "dns-invalidate-protocol.test.invalid";
    forget_dns_answer(host);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut request = Vec::new();
        while !request.ends_with(b"\r\n\r\n") {
            request.push(stream.read_u8().await.unwrap());
        }
        stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
            .await
            .unwrap();
    });
    // Exercise protocol classification below admission, with the actual
    // listener IP in the cache. A translated address would make invalidation
    // fail even if the dialer mistakenly returned the 404 as a failed IP.
    remember_doh_answer(host, &[address.ip()], Duration::from_secs(300));
    let identity = cached_doh_answer_observed(host).unwrap().1;
    let bridge: bridge_line::BridgeLine = format!(
        "webtunnel 192.0.2.1:443 1111111111111111111111111111111111111111 url=http://{host}:{}/x",
        address.port()
    )
    .parse()
    .unwrap();
    let plan = PreparedTarget::new(&bridge.params).unwrap();
    let (outcome, tried) =
        webtunnel_upgrade_probe_observed(&[address], &plan, Duration::from_secs(2)).await;
    assert!(matches!(outcome, Outcome::Unreachable { reason } if reason.contains("404")));
    server.await.unwrap();
    let ips: Vec<_> = tried.iter().map(|addr| addr.ip()).collect();
    assert!(ips.is_empty());
    assert!(!invalidate_if_current(host, identity, &ips));
    assert!(
        matches!(cached_doh_answer(host), Some(CacheHit::Addrs(_))),
        "HTTP failure is protocol-level and must keep the DNS answer"
    );
    forget_dns_answer(host);
}
