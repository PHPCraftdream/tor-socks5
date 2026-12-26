//! Filter Android bridge-fetch sources by updating moved URLs and dropping retired ones.

/// Current URL for collector sources that moved upstream to the v2 repo.
pub(crate) fn current_source_url(url: &str) -> &str {
    match url {
        "https://raw.githubusercontent.com/scriptzteam/Tor-Bridges-Collector/main/bridges-webtunnel" =>
            "https://raw.githubusercontent.com/scriptzteam/Tor-Bridges-Collector-v2/main/bridges/webtunnel_tested.txt",
        "https://raw.githubusercontent.com/scriptzteam/Tor-Bridges-Collector/main/bridges-obfs4" =>
            "https://raw.githubusercontent.com/scriptzteam/Tor-Bridges-Collector-v2/main/bridges/obfs4.txt",
        _ => url,
    }
}

/// Sources that no longer exist upstream; drop them at refresh.
pub(crate) fn retired_source(url: &str) -> bool {
    matches!(
        url,
        "https://gitlab.torproject.org/tpo/applications/tor-browser/-/raw/main/projects/common/bridges_list.obfs4.txt"
            | "https://gitlab.torproject.org/tpo/applications/tor-browser/-/raw/main/projects/common/bridges_list.webtunnel.txt"
    )
}

/// Rewrite moved URLs and drop retired sources.
pub(crate) fn filter_fetch_sources(
    cfg_sources: &[proxy_config::BridgeSource],
) -> Vec<bridge_fetcher::Source> {
    cfg_sources
        .iter()
        .filter(|s| !retired_source(&s.url))
        .map(|s| bridge_fetcher::Source {
            label: s.label.clone(),
            url: current_source_url(&s.url).to_owned(),
            headers: s.headers.clone(),
            cookies: s.cookies.clone(),
            allow_credentials_cross_origin: s.allow_credentials_cross_origin,
        })
        .collect()
}
