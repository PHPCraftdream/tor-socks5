//! Pluggable-transport (PT) binary resolution: the PT entry point for an
//! embedding host.
//!
//! Bridges with an `obfs4`/`webtunnel` transport need a PT executable that
//! arti's `tor-ptmgr` spawns. The `tor-socks5` CLI binary is that executable
//! itself: when arti re-spawns it with the standard `TOR_PT_*` variables
//! (including `TOR_PT_MANAGED_TRANSPORT_VER`), the busybox dispatch at the
//! top of `main()` runs the in-process lyrebird PT loop instead of the
//! proxy. The resolution therefore defaults to the current process
//! executable, with the documented `TOR_PT_BINARY` environment variable as
//! the override (packaging layouts that rename/split the binary, embedding
//! hosts that control the process environment).
//!
//! Remaining first-launch behavior: on the Environment fallback a
//! non-empty `TOR_PT_BINARY` override wins first; without it, the
//! `TOR_PT_MANAGED_TRANSPORT_VER` marker (even empty) is rejected before
//! `current_exe()` is consulted — a managed PT child must never look itself
//! up and risk arti re-spawning itself in a loop. With no override and no
//! marker, an actual `current_exe()` lookup happens.
//!
//! An embedding host that has no such dispatch (e.g. a cdylib on Android,
//! see `packages/android-ffi`) must NOT let arti spawn itself back. Pass
//! [`PtBinary::Explicit`] through `tor_setup::build_tor_settings_with_pt`,
//! pointing at your own PT-mode-dispatching binary or a standalone PT
//! helper — this repository builds one as `pt-helper` (see
//! `apps/pt-helper`). Neither `TOR_PT_BINARY` nor `current_exe()` is
//! consulted for an explicit policy.
//!
//! Only the *decision* lives here. The path is not stat'ed: existence is
//! validated later by `arti_wrapper::build_config`, which rejects a
//! non-existent PT binary with `TorError::InvalidPt`.

/// How the Tor-client setup picks the executable that carries the
/// pluggable transports (obfs4, webtunnel) when any configured bridge
/// needs one.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum PtBinary {
    /// Resolve the way the `tor-socks5` CLI binary does (the default of
    /// `tor_setup::build_tor_settings`): the documented `TOR_PT_BINARY`
    /// environment variable wins when set and non-empty; otherwise the
    /// current process executable is used, which must itself dispatch PT
    /// mode (busybox style) when arti spawns it with `TOR_PT_*` variables.
    #[default]
    Environment,
    /// Use this exact executable as the PT dispatcher. Point it at your own
    /// PT-mode-dispatching binary or a standalone PT helper (this repository
    /// builds one as `pt-helper`). Neither `TOR_PT_BINARY` nor
    /// `current_exe()` is consulted.
    Explicit(std::path::PathBuf),
}

/// Pure decision: is this process running as a managed pluggable transport?
/// arti (tor-ptmgr) marks managed PT children by setting
/// `TOR_PT_MANAGED_TRANSPORT_VER`; test via this pure fn, never by mutating
/// the real env var.
#[cfg(any(test, feature = "pt"))]
fn managed_transport_requested(value: Option<&std::ffi::OsStr>) -> bool {
    value.is_some()
}

/// Busybox dispatch for an embedding host: when arti spawns this process as
/// a managed pluggable transport (`TOR_PT_MANAGED_TRANSPORT_VER` set), run
/// the in-process lyrebird PT loop — same binary, two modes, no second
/// executable on disk. Returns `None` when not in PT mode (the host then
/// carries on with its normal startup).
///
/// arti (tor-ptmgr) sets `TOR_PT_EXIT_ON_STDIN_CLOSE=1` on managed PT
/// children and, per the pluggable-transport spec, signals shutdown by
/// closing the child's stdin. `ptrs-gesher-lyrebird` 0.6.0+ honours
/// this itself (fixed upstream: the process now watches stdin and
/// exits cleanly on EOF when the env var is set) — no workaround
/// needed here.
///
/// The dedicated Tokio runtime is sized generously (32 worker threads) for
/// the same reason as the proxy-mode runtime: a bursty client (e.g.
/// Telegram opening dozens of simultaneous connections) drives just as many
/// concurrent obfs4/webtunnel handshake attempts here, in the PT child. A
/// small pool risks the same worker-starvation pattern that once stalled
/// the bridge-descriptor fetch task.
#[cfg(feature = "pt")]
pub fn run_if_managed_transport() -> Option<anyhow::Result<()>> {
    use anyhow::Context;

    if !managed_transport_requested(std::env::var_os("TOR_PT_MANAGED_TRANSPORT_VER").as_deref()) {
        return None;
    }

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(32)
        .enable_all()
        .build()
        .context("building Tokio runtime for pluggable-transport mode");
    match rt {
        Err(e) => Some(Err(e)),
        Ok(rt) => Some(rt.block_on(lyrebird::run())),
    }
}

#[cfg(any(test, feature = "test-seams"))]
tokio::task_local! {
    pub(crate) static SDK14_PT_OBSERVER: (
        &'static str,
        tokio::sync::mpsc::Sender<(&'static str, std::path::PathBuf)>,
    );
}

#[cfg(any(test, feature = "test-seams"))]
pub(crate) fn sdk14_report_resolution(path: &std::path::Path) {
    let _ = SDK14_PT_OBSERVER.try_with(|(name, sender)| {
        sender
            .try_send((*name, path.to_path_buf()))
            .expect("SDK14 PT observer channel send failed");
    });
}

#[cfg(any(test, feature = "test-seams"))]
pub(crate) fn sdk14_observer() -> Option<(
    &'static str,
    tokio::sync::mpsc::Sender<(&'static str, std::path::PathBuf)>,
)> {
    SDK14_PT_OBSERVER.try_with(Clone::clone).ok()
}

/// Pure decision: extract a PT binary path from an optional env var value.
/// `None` for `None` or an empty value; `Some(PathBuf)` otherwise.
pub(crate) fn pt_binary_override_from(
    value: Option<&std::ffi::OsStr>,
) -> Option<std::path::PathBuf> {
    match value {
        Some(v) if !v.is_empty() => Some(std::path::PathBuf::from(v)),
        _ => None,
    }
}

/// Environment-branch resolution, factored for network-free testing: given
/// the `TOR_PT_BINARY` override value, the `TOR_PT_MANAGED_TRANSPORT_VER`
/// marker value and a lazy `current_exe()`-style lookup, returns the
/// resolved path. A non-empty override wins first; a present marker
/// (including empty) is rejected — before the lookup is ever invoked — only
/// when no override applies (a non-empty override still wins even with a
/// marker set).
fn resolve_environment_pt(
    override_value: Option<&std::ffi::OsStr>,
    managed_ver: Option<&std::ffi::OsStr>,
    current_exe: impl FnOnce() -> std::io::Result<std::path::PathBuf>,
) -> anyhow::Result<std::path::PathBuf> {
    use anyhow::Context;
    if let Some(path) = pt_binary_override_from(override_value) {
        tracing::info!(path = %path.display(), "using TOR_PT_BINARY override as PT binary");
        #[cfg(any(test, feature = "test-seams"))]
        sdk14_report_resolution(&path);
        return Ok(path);
    }
    if managed_ver.is_some() {
        anyhow::bail!(
            "TOR_PT_MANAGED_TRANSPORT_VER is set: refusing current_exe PT lookup in managed \
             transport mode (use TOR_PT_BINARY or PtBinary::Explicit)"
        );
    }
    let exe = current_exe().context("resolving current_exe for PT")?;
    tracing::info!(path = %exe.display(), "using own binary as PT (busybox dispatch)");
    #[cfg(any(test, feature = "test-seams"))]
    sdk14_report_resolution(&exe);
    Ok(exe)
}

/// Resolve the PT binary per the policy. Logging matches the old
/// `tor_setup::resolve_pt_binary` exactly (same two info! lines for the
/// Environment branch). Returns an error only for a failing
/// `current_exe()` on the Environment branch, or when that branch sees
/// `TOR_PT_MANAGED_TRANSPORT_VER` set (including empty) when no non-empty
/// `TOR_PT_BINARY` override applies — a non-empty override still wins —
/// and that marker is rejected before `current_exe()` is consulted;
/// existence is validated later
/// by `arti_wrapper::build_config` (`TorError::InvalidPt`).
pub(crate) fn resolve_pt_binary(pt: &PtBinary) -> anyhow::Result<std::path::PathBuf> {
    match pt {
        PtBinary::Explicit(path) => {
            #[cfg(any(test, feature = "test-seams"))]
            sdk14_report_resolution(path);
            Ok(path.clone())
        }
        PtBinary::Environment => resolve_environment_pt(
            std::env::var_os("TOR_PT_BINARY").as_deref(),
            std::env::var_os("TOR_PT_MANAGED_TRANSPORT_VER").as_deref(),
            std::env::current_exe,
        ),
    }
}

/// The `Settings::extra_pt_protocols` list for the chosen policy:
/// an explicit binary or an env override is assumed to support exactly the
/// configured preferred transport (today's override behavior); otherwise
/// the CLI default `["obfs4", "webtunnel"]`. `env_override` is passed in
/// (not read from the process) so the decision is testable purely.
pub(crate) fn extra_pt_protocols(
    env_override: Option<&std::ffi::OsStr>,
    pt: &PtBinary,
    cfg: &crate::config::Config,
) -> Vec<String> {
    let assume_single_transport =
        matches!(pt, PtBinary::Explicit(_)) || pt_binary_override_from(env_override).is_some();
    if assume_single_transport {
        cfg.bridges
            .preferred_transport()
            .into_iter()
            .map(str::to_owned)
            .collect()
    } else {
        vec!["obfs4".into(), "webtunnel".into()]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    #[test]
    fn managed_transport_not_requested_when_env_absent() {
        assert!(!managed_transport_requested(None));
    }

    #[test]
    fn managed_transport_requested_when_env_present() {
        assert!(managed_transport_requested(Some(std::ffi::OsStr::new("1"))));
    }

    #[test]
    fn test_pt_binary_override_from_set() {
        let path = std::path::PathBuf::from("/usr/bin/obfs4proxy");
        let result = pt_binary_override_from(Some(path.as_os_str()));
        assert_eq!(result, Some(path));
    }

    #[test]
    fn test_pt_binary_override_from_none() {
        let result = pt_binary_override_from(None);
        assert_eq!(result, None);
    }

    #[test]
    fn test_pt_binary_override_from_empty() {
        let result = pt_binary_override_from(Some(std::ffi::OsStr::new("")));
        assert_eq!(result, None);
    }

    #[test]
    fn resolve_pt_binary_explicit_returns_exact_path() {
        let path = std::path::PathBuf::from("/system/bin/pt-helper");
        assert_eq!(
            resolve_pt_binary(&PtBinary::Explicit(path.clone())).unwrap(),
            path
        );
    }

    fn env_pt(
        override_value: Option<&std::ffi::OsStr>,
        managed_ver: Option<&std::ffi::OsStr>,
    ) -> anyhow::Result<std::path::PathBuf> {
        resolve_environment_pt(override_value, managed_ver, || {
            panic!("current_exe must not be reached in this test")
        })
    }

    #[test]
    fn env_pt_marker_without_override_fails_before_lookup() {
        let err = env_pt(None, Some(std::ffi::OsStr::new("1"))).unwrap_err();
        assert!(err.to_string().contains("TOR_PT_MANAGED_TRANSPORT_VER"));
    }

    #[test]
    fn env_pt_empty_marker_without_override_fails_before_lookup() {
        assert!(env_pt(None, Some(std::ffi::OsStr::new(""))).is_err());
    }

    #[test]
    fn env_pt_marker_with_nonempty_override_override_still_wins() {
        assert_eq!(
            env_pt(
                Some(std::ffi::OsStr::new("/usr/bin/obfs4proxy")),
                Some(std::ffi::OsStr::new("1")),
            )
            .unwrap(),
            std::path::PathBuf::from("/usr/bin/obfs4proxy")
        );
    }

    #[test]
    fn env_pt_unmarked_override_still_wins_without_lookup() {
        assert_eq!(
            env_pt(Some(std::ffi::OsStr::new("/usr/bin/obfs4proxy")), None).unwrap(),
            std::path::PathBuf::from("/usr/bin/obfs4proxy")
        );
    }

    #[test]
    fn env_pt_unmarked_without_override_falls_back_to_lookup() {
        let exe = std::path::PathBuf::from("/proc/self/exe");
        assert_eq!(
            resolve_environment_pt(None, None, || Ok(exe.clone())).unwrap(),
            exe
        );
    }

    fn cfg_with_transport(transport: &str) -> Config {
        Config {
            bridges: proxy_config::BridgesConfig {
                transport: transport.to_owned(),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    #[test]
    fn extra_pt_protocols_environment_without_override_is_cli_default() {
        assert_eq!(
            extra_pt_protocols(
                None,
                &PtBinary::Environment,
                &cfg_with_transport("webtunnel")
            ),
            vec!["obfs4".to_owned(), "webtunnel".to_owned()]
        );
    }

    #[test]
    fn extra_pt_protocols_env_override_assumes_preferred_transport() {
        assert_eq!(
            extra_pt_protocols(
                Some(std::ffi::OsStr::new("/usr/bin/obfs4proxy")),
                &PtBinary::Environment,
                &cfg_with_transport("webtunnel")
            ),
            vec!["webtunnel".to_owned()]
        );
    }

    #[test]
    fn extra_pt_protocols_explicit_assumes_preferred_transport() {
        assert_eq!(
            extra_pt_protocols(
                None,
                &PtBinary::Explicit(std::path::PathBuf::from("pt-helper")),
                &cfg_with_transport("webtunnel")
            ),
            vec!["webtunnel".to_owned()]
        );
    }

    #[test]
    fn extra_pt_protocols_explicit_without_preferred_transport_is_empty() {
        assert_eq!(
            extra_pt_protocols(
                None,
                &PtBinary::Explicit(std::path::PathBuf::from("pt-helper")),
                &Config::default()
            ),
            Vec::<String>::new()
        );
    }
}
