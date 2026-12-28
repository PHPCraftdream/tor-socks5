//! Shared Android MAIN-engine settings, `#[path]`-included by the shipped
//! engine and the CI managed-egress harness; needs `bridge_line` and
//! `arti_wrapper` at the including crate root and is otherwise self-contained.

use std::time::Duration;

/// Build the settings used by the Android MAIN engine.
pub(crate) fn main_engine_settings(
    bridges: Vec<bridge_line::BridgeLine>,
    pt_binary: Option<std::path::PathBuf>,
    state_dir: std::path::PathBuf,
    obfs4_iat_mode: Option<u8>,
    circuit_hops: u8,
    pre_endpoint: Option<arti_wrapper::Socks5PreEndpoint>,
) -> arti_wrapper::Settings {
    arti_wrapper::Settings {
        stock_pt_proxy: pre_endpoint.is_some() && pt_binary.is_some(),
        bridges,
        pt_binary,
        state_dir: Some(state_dir),
        obfs4_iat_mode,
        circuit_hops,
        pre_endpoint,
        initial_connect_timeout: Some(Duration::from_secs(4)),
        ..Default::default()
    }
}
