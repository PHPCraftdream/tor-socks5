//! Server-side startup helpers: the first-run bridges file, the auth proof
//! verifier, onion gating and per-connection failure classification.

use std::path::Path;
use std::time::Duration;

use anyhow::{bail, Result};

use crate::config::Config;
use tor_socks5_runtime::conn_health::{ConnErrorKind, ConnStage};

/// First run on a main config the operator made by hand: create the bridges
/// file with the defaults in `cfg`, so there is a file to edit. Taken under
/// the config's path lock like every other writer of the pool, and re-checked
/// inside it. Convenience only: a failure is logged, not fatal. Returns
/// whether the file was created.
pub(crate) async fn ensure_bridges_file(cfg: &Config, config_path: &Path) -> bool {
    use persist_lock::CLI_LOCK_WAIT;

    ensure_bridges_file_with_wait(cfg.clone(), config_path.to_path_buf(), CLI_LOCK_WAIT, || {})
        .await
}

async fn ensure_bridges_file_with_wait(
    cfg: Config,
    config_path: std::path::PathBuf,
    lock_wait: Duration,
    on_lock_attempt: impl FnOnce() + Send + 'static,
) -> bool {
    use persist_lock::PathLock;

    let bridges_path = Config::bridges_path(&config_path);
    let worker_path = config_path.clone();
    let worker_bridges_path = bridges_path.clone();
    let result = tor_socks5_runtime::workers::run_fallible_blocking(move || {
        if worker_bridges_path.exists() {
            return Ok(false);
        }
        on_lock_attempt();
        let _lock = match PathLock::acquire_bounded(&worker_path, lock_wait) {
            Ok(lock) => lock,
            Err(error) => {
                tracing::warn!(%error, path = %worker_bridges_path.display(), "could not lock the config to create the bridges file");
                return Ok(false);
            }
        };
        if worker_bridges_path.exists() {
            return Ok(false);
        }
        match cfg.write_bridges(&worker_path) {
            Ok(()) => {
                tracing::info!(path = %worker_bridges_path.display(), "created the bridges file with defaults");
                Ok(true)
            }
            Err(error) => {
                tracing::warn!(%error, path = %worker_bridges_path.display(), "could not create the bridges file");
                Ok(false)
            }
        }
    })
    .await;
    match result {
        Ok(Ok(created)) => created,
        Ok(Err(error)) | Err(error) => {
            tracing::warn!(%error, path = %bridges_path.display(), "could not run bridges-file initialization worker");
            false
        }
    }
}

// Подтверждение выдаётся только после проверки учётных данных.
//
// Verification is guarded by the shared per-source login controls: each
// synchronous proof check reserves the peer IP before any Argon2 work and
// finishes it with the outcome, so concurrent, cooled-down or at-capacity
// sources are rejected before touching credentials. Every denial and every
// failed or ACL-rejected login emits a rate-limited security warning
// containing only the peer IP and a fixed reason.
pub(crate) struct AuthStateVerifier {
    pub(crate) state: std::sync::Arc<auth::AuthState>,
    pub(crate) peer: std::net::IpAddr,
    pub(crate) security: std::sync::Arc<crate::server::auth_controls::LoginSecurity>,
}

impl AuthStateVerifier {
    /// Verify credentials for this peer, emitting the matching rate-limited
    /// security warning on refusal. The caller must already hold the
    /// per-source reservation (admission or `verify_proof_with`).
    fn verify_credentials(&self, username: &str, password: &str) -> Option<auth::CredentialProof> {
        use crate::server::auth_controls::WarningReason;

        let result = self
            .state
            .verify_proof_from(username, password, Some(self.peer));
        match &result {
            Ok(Some(_)) => {}
            // Unknown or disabled account: keep identical timing and reply.
            Ok(None) => {
                self.security
                    .warn(self.peer, WarningReason::InvalidCredentials);
            }
            // Peer-level client ACL rejection before credential work.
            Err(_) => {
                self.security
                    .warn(self.peer, WarningReason::AccountClientAcl);
            }
        }
        result.ok().flatten()
    }

    /// Run one guarded verification; `clock` is injected so the begin and
    /// finish instants are sampled separately and cooldown windows are
    /// testable deterministically. Cooldown is armed at finish — after the
    /// expensive credential work — never at begin.
    #[cfg(test)]
    fn verify_proof_with(
        &self,
        username: &str,
        password: &str,
        clock: impl Fn() -> std::time::Instant,
    ) -> Option<auth::CredentialProof> {
        use crate::server::auth_controls::{BeginError, BeginOutcome, WarningReason};

        let permit = match self.security.begin(self.peer, clock().into()) {
            Ok(BeginOutcome::Ready(permit)) => permit,
            // Synchronous callers cannot await a queued turn; async handshakes
            // use `ProofVerifier::admit` instead.
            Ok(BeginOutcome::Wait(_ticket)) => return None,
            Err(BeginError::Busy) => {
                self.security.warn(self.peer, WarningReason::InFlight);
                return None;
            }
            Err(BeginError::CoolingDown) => {
                self.security.warn(self.peer, WarningReason::Cooldown);
                return None;
            }
            Err(BeginError::Full) => {
                self.security.warn(self.peer, WarningReason::Capacity);
                return None;
            }
        };

        let proof = self.verify_credentials(username, password);
        permit.finish(proof.is_some(), clock().into());
        proof
    }
}

impl socks5_proto::ProofVerifier for AuthStateVerifier {
    type Proof = auth::CredentialProof;

    fn verify_proof(&self, username: &str, password: &str) -> Option<Self::Proof> {
        // `admit` already reserved the source and holds the permit; `finish`
        // runs right after this returns, so no second reservation here.
        self.verify_credentials(username, password)
    }

    fn username<'a>(&self, proof: &'a Self::Proof) -> &'a str {
        proof.username()
    }

    fn admit<'a>(&'a self, _username: &'a str) -> socks5_proto::AdmitFuture<'a> {
        Box::pin(async move {
            self.security
                .acquire(self.peer)
                .await
                .map(|permit| Box::new(permit) as Box<dyn socks5_proto::ProofPermit>)
        })
    }
}

/// Internal, stable context tags `handle_client` attaches to each stage.
/// Classification string-matches ONLY these — never arbitrary error message
/// text (message text is not a stable classification key).
pub(crate) const STAGE_HANDSHAKE: &str = "SOCKS5 handshake";
pub(crate) const STAGE_CONNECT_TOR: &str = "tor connect";
pub(crate) const STAGE_CONNECT_UPSTREAM: &str = "upstream connect";
pub(crate) const STAGE_RELAY: &str = "relay";

/// Classify a [`handle_client`] failure into a stage and an error kind, by
/// the *type* of its root cause and the stage context tag in the chain,
/// never by string-matching arbitrary rendered error message text (only the
/// internal `STAGE_*` context tags above are matched — message text is not a
/// stable classification key).
///
/// Order of checks:
/// 1. Stage: the first chain cause matching a `STAGE_*` tag wins (relay →
///    handshake → connect → other).
/// 2. Kind: any `arti_wrapper::TorError::Connect` in the chain →
///    [`ConnErrorKind::Tor`], regardless of stage (a Tor connect failure is
///    unambiguous and takes priority over any incidental I/O wrapping).
/// 3. Otherwise by stage: handshake → Client (everything escaping the
///    handshake phase is client-side, including the deadline); relay →
///    Relay when a chain cause is a client-drop-ish `io::Error`
///    (ConnectionReset/Aborted/BrokenPipe/UnexpectedEof), else Other;
///    connect → Other (a non-Tor connect failure is not attributable to the
///    SOCKS client — the `connect_failed` counter carries the stage signal);
///    other stage → Client when a chain cause is a drop-ish `io::Error`
///    (after the stage tags the only untagged I/O escape path is the SOCKS
///    reply writes, which are client-side), else Other.
///
/// `pre_proxies` cannot be combined with other egress or listener features.
pub(crate) fn validate_pre_compatibility(
    pre: bool,
    dns: bool,
    onion: bool,
    upstream: bool,
) -> Result<()> {
    if pre && (dns || onion || upstream) {
        bail!(
            "global pre_proxies cannot be combined with DNS listener, enabled onion services, or upstream egress"
        );
    }
    Ok(())
}

/// Upstream egress disables Tor, so configured onion services would never run.
pub(crate) fn warn_enabled_onion_services_with_upstream(cfg: &Config) {
    let enabled = cfg
        .onion_services
        .iter()
        .filter(|service| service.enabled)
        .count();
    if enabled > 0 {
        tracing::warn!(
            enabled,
            "onion services are configured but are not started with upstream SOCKS5 egress"
        );
    }
}

pub(crate) fn classify_conn_failure(err: &anyhow::Error) -> (ConnStage, ConnErrorKind) {
    let stage = if err.chain().any(|cause| cause.to_string() == STAGE_RELAY) {
        ConnStage::Relay
    } else if err
        .chain()
        .any(|cause| cause.to_string() == STAGE_HANDSHAKE)
    {
        ConnStage::Handshake
    } else if err.chain().any(|cause| {
        cause.to_string() == STAGE_CONNECT_TOR || cause.to_string() == STAGE_CONNECT_UPSTREAM
    }) {
        ConnStage::Connect
    } else {
        ConnStage::Other
    };

    let is_dropish_io = err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io_err| {
                matches!(
                    io_err.kind(),
                    std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionAborted
                        | std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::UnexpectedEof
                )
            })
    });

    for cause in err.chain() {
        if let Some(tor_err) = cause.downcast_ref::<arti_wrapper::TorError>() {
            if matches!(tor_err, arti_wrapper::TorError::Connect { .. }) {
                return (stage, ConnErrorKind::Tor);
            }
        }
    }

    let kind = match stage {
        ConnStage::Handshake => ConnErrorKind::Client,
        ConnStage::Relay => {
            if is_dropish_io {
                ConnErrorKind::Relay
            } else {
                ConnErrorKind::Other
            }
        }
        ConnStage::Connect => ConnErrorKind::Other,
        ConnStage::Other => {
            if is_dropish_io {
                ConnErrorKind::Client
            } else {
                ConnErrorKind::Other
            }
        }
    };
    (stage, kind)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cooldown_arms_at_finish_expires_after_one_second_and_peers_are_independent() {
        use std::cell::Cell;
        use std::net::{IpAddr, Ipv4Addr};
        use std::sync::Arc;
        use std::time::Duration;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("users.ktav");
        auth::UsersConfig {
            users: vec![auth::User {
                name: "cooldown-test".into(),
                hash: auth::compute_hash("good-password").unwrap(),
                is_enabled: true,
                allowed_onion: false,
                allowed_clients: None,
                pre_proxies: None,
                post_proxies: None,
            }],
        }
        .save(&path)
        .unwrap();
        let state = Arc::new(
            auth::AuthState::build_persistent(
                &auth::UsersConfig::load(&path).unwrap(),
                path.clone(),
            )
            .unwrap(),
        );
        let security = Arc::new(crate::server::auth_controls::LoginSecurity::default());
        let peer_one = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
        let peer_two = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2));
        let verifier_one = AuthStateVerifier {
            state: state.clone(),
            peer: peer_one,
            security: security.clone(),
        };
        let verifier_two = AuthStateVerifier {
            state: state.clone(),
            peer: peer_two,
            security: security.clone(),
        };

        // Synthetic advancing clock; begin and finish are sampled separately.
        let t0 = std::time::Instant::now();
        let now = Cell::new(t0);
        let clock = || now.get();

        // A failed attempt against the real account arms the cooldown at
        // finish (t0 here), never at begin.
        now.set(t0);
        assert!(verifier_one
            .verify_proof_with("cooldown-test", "bad-password", clock)
            .is_none());

        // Just before expiry: valid credentials from the same source are
        // rejected without reaching the credential work.
        now.set(t0 + Duration::from_millis(999));
        assert!(verifier_one
            .verify_proof_with("cooldown-test", "good-password", clock)
            .is_none());

        // A different peer is not affected by peer one's cooldown.
        now.set(t0 + Duration::from_millis(500));
        assert!(verifier_two
            .verify_proof_with("cooldown-test", "good-password", clock)
            .is_some());

        // Exactly one second after finish: the same source is accepted.
        now.set(t0 + Duration::from_millis(1000));
        assert!(verifier_one
            .verify_proof_with("cooldown-test", "good-password", clock)
            .is_some());
    }

    /// Regression: every production denial path emits a rate-limited security
    /// warning carrying only the exact peer IP and a fixed reason, and the
    /// shared gate suppresses repeats of the same reason within its window.
    #[test]
    fn denied_verification_warns_fixed_reason_and_peer_ip_and_suppresses_repeats() {
        use std::io::Write;
        use std::net::{IpAddr, Ipv4Addr};
        use std::sync::{Arc, Mutex};

        struct LogBuffer(Arc<Mutex<Vec<u8>>>);

        impl Write for LogBuffer {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }

            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("users.ktav");
        auth::UsersConfig {
            users: vec![
                // ACL allow-list never matches the test peer: correct
                // credentials still fail at the account client ACL check.
                auth::User {
                    name: "acl-test".into(),
                    hash: auth::compute_hash("good-password").unwrap(),
                    is_enabled: true,
                    allowed_onion: false,
                    allowed_clients: Some("198.51.100.*".parse().unwrap()),
                    pre_proxies: None,
                    post_proxies: None,
                },
                auth::User {
                    name: "cred-test".into(),
                    hash: auth::compute_hash("good-password").unwrap(),
                    is_enabled: true,
                    allowed_onion: false,
                    allowed_clients: None,
                    pre_proxies: None,
                    post_proxies: None,
                },
            ],
        }
        .save(&path)
        .unwrap();
        let state = Arc::new(
            auth::AuthState::build_persistent(
                &auth::UsersConfig::load(&path).unwrap(),
                path.clone(),
            )
            .unwrap(),
        );
        let security = Arc::new(crate::server::auth_controls::LoginSecurity::default());
        let peer_acl = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9));
        let peer_cred_one = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10));
        let peer_cred_two = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11));
        let make_verifier = |peer| AuthStateVerifier {
            state: state.clone(),
            peer,
            security: security.clone(),
        };

        let output = Arc::new(Mutex::new(Vec::new()));
        let writer = Arc::clone(&output);
        let subscriber = tracing_subscriber::fmt()
            .without_time()
            .with_ansi(false)
            .with_target(false)
            .with_max_level(tracing::Level::WARN)
            .with_writer(move || LogBuffer(Arc::clone(&writer)))
            .finish();

        tracing::subscriber::with_default(subscriber, || {
            let verify = |verifier: &AuthStateVerifier, username: &str, password: &str| {
                socks5_proto::ProofVerifier::verify_proof(verifier, username, password)
            };

            // Account client ACL denial for the right password.
            assert!(verify(&make_verifier(peer_acl), "acl-test", "good-password").is_none());

            // Credential failure, then the same reason from a distinct source:
            // the per-reason gate must suppress the second warning.
            assert!(verify(&make_verifier(peer_cred_one), "cred-test", "bad-password").is_none());
            assert!(verify(&make_verifier(peer_cred_two), "cred-test", "bad-password").is_none());
        });

        let text = String::from_utf8(output.lock().unwrap().clone()).unwrap();
        assert!(
            text.contains("reason=\"account_client_acl\"") && text.contains("peer_ip=192.0.2.9"),
            "missing ACL denial warning: {text}"
        );
        let credential_lines: Vec<&str> = text
            .lines()
            .filter(|line| line.contains("reason=\"invalid_credentials\""))
            .collect();
        assert_eq!(
            credential_lines.len(),
            1,
            "expected exactly one unsuppressed invalid_credentials warning: {text}"
        );
        assert!(
            credential_lines[0].contains("peer_ip=192.0.2.10"),
            "warning must carry the exact first denied peer IP: {text}"
        );
        assert!(
            !text.contains("peer_ip=192.0.2.11"),
            "second distinct source with the same reason must be suppressed: {text}"
        );
    }

    #[test]
    fn bridges_file_is_created_once_and_never_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let dir = dir.path();
        let config_path = dir.join("tor-socks5.ktav");
        let mut cfg = Config::default();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        assert!(runtime.block_on(ensure_bridges_file(&cfg, &config_path)));
        let bridges_path = Config::bridges_path(&config_path);
        assert!(bridges_path.exists());

        // An existing file (here: the operator's own pool) is left alone.
        cfg.bridges.min_alive = 99;
        assert!(!runtime.block_on(ensure_bridges_file(&cfg, &config_path)));
        let text = std::fs::read_to_string(&bridges_path).unwrap();
        assert!(!text.contains("min_alive: 99"), "{text}");
    }

    #[tokio::test]
    async fn bridges_lock_wait_does_not_block_current_thread_executor() {
        use persist_lock::PathLock;

        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("tor-socks5.ktav");
        let held_lock = PathLock::acquire(&config_path).unwrap();
        let (attempted_tx, attempted_rx) = tokio::sync::oneshot::channel();
        let (progress_tx, progress_rx) = tokio::sync::oneshot::channel();
        let ensure = tokio::spawn(ensure_bridges_file_with_wait(
            Config::default(),
            config_path.clone(),
            Duration::from_secs(2),
            move || {
                let _ = attempted_tx.send(());
            },
        ));

        // The worker signals immediately before acquire_bounded; the executor
        // must still poll this task while that worker is blocked behind held_lock.
        attempted_rx.await.unwrap();
        tokio::spawn(async move {
            let _ = progress_tx.send(());
        });
        progress_rx.await.unwrap();
        drop(held_lock);

        assert!(ensure.await.unwrap());
        assert!(Config::bridges_path(&config_path).exists());
    }
}
