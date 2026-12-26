//! Tests for `main_engine_settings` (moved verbatim out of `jni_engine.rs`).
use super::main_engine_settings;

#[test]
fn main_engine_settings_forwards_circuit_hops_two_and_three() {
    for hops in [2, 3] {
        let settings = main_engine_settings(Vec::new(), None, "state".into(), None, hops, None);
        assert_eq!(settings.circuit_hops, hops);
    }
}

#[test]
fn main_engine_settings_carries_the_pre_endpoint() {
    let endpoint = arti_wrapper::Socks5PreEndpoint::new("127.0.0.1:9050".parse().unwrap(), None);
    let settings = main_engine_settings(
        Vec::new(),
        None,
        "state".into(),
        None,
        3,
        Some(endpoint.clone()),
    );
    assert_eq!(settings.pre_endpoint, Some(endpoint));
    let direct = main_engine_settings(Vec::new(), None, "state".into(), None, 3, None);
    assert_eq!(direct.pre_endpoint, None);
}

#[test]
fn main_engine_settings_opts_into_fast_first_exit_attempt() {
    let settings = main_engine_settings(Vec::new(), None, "state".into(), None, 3, None);
    assert_eq!(
        settings.initial_connect_timeout,
        Some(std::time::Duration::from_secs(4))
    );
    assert!(!settings.is_default());
}
