//! Peer-bound credential verification for the Android engine.

use std::net::IpAddr;
use std::sync::Arc;

use auth::AuthState;

/// JNI credential-store adapter; verification scheduling belongs to `socks5-proto`.
/// The peer address is part of verification so an `init` account restricted by
/// `allowed_clients` cannot be claimed from an address outside its list.
pub(super) struct AuthStateVerifier {
    state: Arc<AuthState>,
    peer: IpAddr,
}

impl AuthStateVerifier {
    pub(super) fn new(state: Arc<AuthState>, peer: IpAddr) -> Self {
        Self { state, peer }
    }
}

impl socks5_proto::PasswordVerifier for AuthStateVerifier {
    fn verify(&self, username: &str, password: &str) -> bool {
        self.state
            .verify_proof_from(username, password, Some(self.peer))
            .ok()
            .flatten()
            .is_some()
    }
}

impl socks5_proto::ProofVerifier for AuthStateVerifier {
    type Proof = auth::CredentialProof;

    fn verify_proof(&self, username: &str, password: &str) -> Option<Self::Proof> {
        self.state
            .verify_proof_from(username, password, Some(self.peer))
            .ok()
            .flatten()
    }

    fn username<'a>(&self, proof: &'a Self::Proof) -> &'a str {
        proof.username()
    }
}
