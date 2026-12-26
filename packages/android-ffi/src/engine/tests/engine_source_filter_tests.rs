//! Regression tests for source filtering: rewrite moved collector URLs and drop retired sources.

use super::source_filter::{current_source_url, filter_fetch_sources, retired_source};

use proxy_config::BridgeSource;

const RETIRED_OBFS4: &str = "https://gitlab.torproject.org/tpo/applications/tor-browser/-/raw/main/projects/common/bridges_list.obfs4.txt";
const RETIRED_WEBTUNNEL: &str = "https://gitlab.torproject.org/tpo/applications/tor-browser/-/raw/main/projects/common/bridges_list.webtunnel.txt";
const OLD_COLLECTOR_WEBTUNNEL: &str =
    "https://raw.githubusercontent.com/scriptzteam/Tor-Bridges-Collector/main/bridges-webtunnel";
const OLD_COLLECTOR_OBFS4: &str =
    "https://raw.githubusercontent.com/scriptzteam/Tor-Bridges-Collector/main/bridges-obfs4";
const NEW_COLLECTOR_WEBTUNNEL: &str = "https://raw.githubusercontent.com/scriptzteam/Tor-Bridges-Collector-v2/main/bridges/webtunnel_tested.txt";
const NEW_COLLECTOR_OBFS4: &str =
    "https://raw.githubusercontent.com/scriptzteam/Tor-Bridges-Collector-v2/main/bridges/obfs4.txt";
const UNRELATED: &str = "https://example.invalid/bridges.txt";

fn source(url: &str) -> BridgeSource {
    BridgeSource {
        label: format!("label:{url}"),
        url: url.to_owned(),
        headers: vec!["X-Test: 1".to_owned()],
        cookies: vec!["k=v".to_owned()],
        allow_credentials_cross_origin: true,
    }
}

#[test]
fn retired_gitlab_defaults_are_dropped() {
    let filtered = filter_fetch_sources(&[source(RETIRED_OBFS4), source(RETIRED_WEBTUNNEL)]);
    assert!(
        filtered.is_empty(),
        "retired defaults must not be fetched: {filtered:?}"
    );
}

#[test]
fn old_collector_urls_are_rewritten_to_v2() {
    let filtered =
        filter_fetch_sources(&[source(OLD_COLLECTOR_WEBTUNNEL), source(OLD_COLLECTOR_OBFS4)]);
    let urls: Vec<&str> = filtered.iter().map(|s| s.url.as_str()).collect();
    assert_eq!(urls, vec![NEW_COLLECTOR_WEBTUNNEL, NEW_COLLECTOR_OBFS4]);
}

#[test]
fn unrelated_urls_pass_through_unchanged() {
    let filtered = filter_fetch_sources(&[source(UNRELATED)]);
    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].url, UNRELATED);
    // Everything but the URL is carried over verbatim.
    assert_eq!(filtered[0].label, format!("label:{UNRELATED}"));
    assert_eq!(filtered[0].headers, vec!["X-Test: 1".to_owned()]);
    assert_eq!(filtered[0].cookies, vec!["k=v".to_owned()]);
    assert!(filtered[0].allow_credentials_cross_origin);
}

#[test]
fn mixed_config_keeps_only_live_current_sources() {
    // Retired defaults and a moved collector URL are filtered or updated.
    let filtered = filter_fetch_sources(&[
        source(RETIRED_OBFS4),
        source(RETIRED_WEBTUNNEL),
        source(OLD_COLLECTOR_OBFS4),
        source(UNRELATED),
    ]);
    let urls: Vec<&str> = filtered.iter().map(|s| s.url.as_str()).collect();
    assert_eq!(urls, vec![NEW_COLLECTOR_OBFS4, UNRELATED]);
}

#[test]
fn all_retired_sources_yield_empty_fetch_list() {
    let filtered = filter_fetch_sources(&[
        source(RETIRED_OBFS4),
        source(RETIRED_WEBTUNNEL),
        source(RETIRED_OBFS4),
    ]);
    assert!(filtered.is_empty());
}

#[test]
fn retired_predicate_matches_only_the_two_gitlab_defaults() {
    assert!(retired_source(RETIRED_OBFS4));
    assert!(retired_source(RETIRED_WEBTUNNEL));
    assert!(!retired_source(OLD_COLLECTOR_OBFS4));
    assert!(!retired_source(UNRELATED));
}

#[test]
fn url_replacement_is_identity_for_unknown_urls() {
    assert_eq!(current_source_url(UNRELATED), UNRELATED);
    assert_eq!(current_source_url(NEW_COLLECTOR_OBFS4), NEW_COLLECTOR_OBFS4);
}
