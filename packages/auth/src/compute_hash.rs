//! Argon2id password hashing primitive used by the CLI when a new user
//! is added or an existing password is rotated. The result is a standard
//! PHC string and is stored verbatim on disk.

use anyhow::Result;
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use std::sync::{Condvar, Mutex};

use crate::params::{argon2_instance, ARGON_M_KIB, ARGON_P, ARGON_T};

/// Legacy parameter string of hashes written before the parameter raise;
/// still verifiable, never produced again.
const LEGACY_PARAMS: &str = "m=5120,t=2,p=1";
/// Salt length in bytes, as drawn and as encoded in the PHC string.
const SALT_LEN: usize = 16;
/// Argon2id output length in bytes.
const HASH_LEN: usize = 32;

/// Maximum concurrent Argon2 operations process-wide (peak 4 × 19 MiB).
const MAX_CONCURRENT_ARGON: usize = 4;

/// Gate limiting concurrent Argon2 operations.
struct Gate {
    free: Mutex<usize>,
    ready: Condvar,
}

impl Gate {
    const fn new(slots: usize) -> Gate {
        Gate {
            free: Mutex::new(slots),
            ready: Condvar::new(),
        }
    }

    /// Block until a slot is free, then take exactly one.
    fn acquire(&self) -> ArgonSlot<'_> {
        let mut free = self.free.lock().expect("argon slot counter poisoned");
        while *free == 0 {
            free = self.ready.wait(free).expect("argon slot counter poisoned");
        }
        *free -= 1;
        ArgonSlot { gate: self }
    }

    /// Return one slot (called from `ArgonSlot::drop`).
    fn release(&self) {
        let mut free = self.free.lock().expect("argon slot counter poisoned");
        *free += 1;
        self.ready.notify_one();
    }

    /// Current free-slot count; test-only introspection.
    #[cfg(test)]
    fn free_slots(&self) -> usize {
        *self.free.lock().unwrap()
    }
}

/// Process-wide gate limiting concurrent Argon2 operations.
static ARGON_SLOTS: Gate = Gate::new(MAX_CONCURRENT_ARGON);

/// RAII guard holding one Argon2 slot; releases it on drop. Never holds
/// a `MutexGuard`, so the KDF runs with the gate's mutex released.
struct ArgonSlot<'a> {
    gate: &'a Gate,
}

impl Drop for ArgonSlot<'_> {
    fn drop(&mut self) {
        self.gate.release();
    }
}

/// Hash a password with a fresh 16-byte random salt and return the PHC
/// string (`$argon2id$v=19$m=...,t=...,p=...$<salt>$<hash>`).
///
/// # Examples
///
/// ```text
/// let hash = auth::compute_hash("hunter2").unwrap();
/// assert!(hash.starts_with("$argon2id$"));
/// assert!(auth::verify_hash(&hash, "hunter2").unwrap());
/// assert!(!auth::verify_hash(&hash, "wrong").unwrap());
/// ```
pub fn compute_hash(password: &str) -> Result<String> {
    let mut salt_bytes = [0u8; 16];
    getrandom::getrandom(&mut salt_bytes)
        .map_err(|e| anyhow::anyhow!("draw salt from OS RNG: {e}"))?;
    let salt = SaltString::encode_b64(&salt_bytes)
        .map_err(|e| anyhow::anyhow!("encode salt as PHC base64: {e}"))?;
    let argon = argon2_instance();
    let _slot = ARGON_SLOTS.acquire();
    let hash = argon
        .hash_password(password.as_bytes(), &salt)
        .map_err(|e| anyhow::anyhow!("argon2id hashing failed: {e}"))?;
    Ok(hash.to_string())
}

/// Parse and structurally validate a stored PHC string.
///
/// Only hashes produced by this crate are accepted: Argon2id v19 with
/// either the current parameters (`m=19456,t=2,p=1`) or the legacy ones
/// (`m=5120,t=2,p=1`), a 16-byte salt and a 32-byte digest.
pub(crate) fn parse_hash(stored_phc: &str) -> Result<PasswordHash<'_>> {
    let parsed =
        PasswordHash::new(stored_phc).map_err(|e| anyhow::anyhow!("invalid stored hash: {e}"))?;
    if parsed.algorithm.as_str() != "argon2id" || parsed.version != Some(19) {
        return Err(anyhow::anyhow!(
            "invalid stored hash: expected argon2id v19"
        ));
    }
    let expected_params = format!("m={ARGON_M_KIB},t={ARGON_T},p={ARGON_P}");
    let params = parsed.params.as_str();
    if params != expected_params && params != LEGACY_PARAMS {
        return Err(anyhow::anyhow!(
            "invalid stored hash: unexpected parameters {params}"
        ));
    }
    let salt = parsed
        .salt
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("invalid stored hash: missing salt"))?;
    let salt_len = salt
        .decode_b64(&mut [0u8; SALT_LEN])
        .map_err(|e| anyhow::anyhow!("invalid stored hash: bad salt: {e}"))?
        .len();
    if salt_len != SALT_LEN {
        return Err(anyhow::anyhow!(
            "invalid stored hash: salt must be {SALT_LEN} bytes"
        ));
    }
    let hash_bytes = parsed
        .hash
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("invalid stored hash: missing digest"))?
        .as_bytes();
    if hash_bytes.len() != HASH_LEN {
        return Err(anyhow::anyhow!(
            "invalid stored hash: digest must be {HASH_LEN} bytes"
        ));
    }
    Ok(parsed)
}

/// Check that a stored PHC hash is structurally valid without a password.
pub(crate) fn validate_hash(hash: &str) -> Result<()> {
    parse_hash(hash).map(drop)
}

/// Verify a plaintext password against a previously stored PHC hash.
/// Returns `Ok(true)` on match, `Ok(false)` on mismatch, `Err` only when
/// the stored hash itself is malformed.
///
/// # Examples
///
/// ```text
/// let hash = auth::compute_hash("secret").unwrap();
/// assert!(auth::verify_hash(&hash, "secret").unwrap());
/// assert!(!auth::verify_hash(&hash, "other").unwrap());
/// ```
pub fn verify_hash(stored_phc: &str, password: &str) -> Result<bool> {
    let parsed = parse_hash(stored_phc)?;
    let argon = argon2_instance();
    let _slot = ARGON_SLOTS.acquire();
    match argon.verify_password(password.as_bytes(), &parsed) {
        Ok(()) => Ok(true),
        Err(argon2::password_hash::Error::Password) => Ok(false),
        Err(e) => Err(anyhow::anyhow!("argon2id verify failed: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_accepts_correct_password() {
        let h = compute_hash("hunter2").unwrap();
        assert!(verify_hash(&h, "hunter2").unwrap());
    }

    #[test]
    fn roundtrip_rejects_wrong_password() {
        let h = compute_hash("hunter2").unwrap();
        assert!(!verify_hash(&h, "wrong").unwrap());
    }

    #[test]
    fn each_call_uses_a_different_salt() {
        let a = compute_hash("same").unwrap();
        let b = compute_hash("same").unwrap();
        assert_ne!(a, b, "same plaintext must produce different PHC strings");
        assert!(verify_hash(&a, "same").unwrap());
        assert!(verify_hash(&b, "same").unwrap());
    }

    #[test]
    fn rejects_malformed_phc() {
        let err = verify_hash("not a phc string", "x").unwrap_err();
        assert!(format!("{err}").contains("invalid stored hash"));
    }

    #[test]
    fn accepts_legacy_low_memory_hash() {
        use argon2::{Algorithm, Argon2, Params, Version};
        let salt = SaltString::encode_b64(&[7u8; 16]).unwrap();
        let params = Params::new(5120, 2, 1, None).unwrap();
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let legacy = argon.hash_password(b"hunter2", &salt).unwrap().to_string();
        assert!(legacy.starts_with("$argon2id$v=19$m=5120,t=2,p=1$"));
        assert!(validate_hash(&legacy).is_ok());
        assert!(verify_hash(&legacy, "hunter2").unwrap());
        assert!(!verify_hash(&legacy, "wrong").unwrap());
    }

    #[test]
    fn rejects_wrong_parameters() {
        use argon2::{Algorithm, Argon2, Params, Version};
        let salt = SaltString::encode_b64(&[9u8; 16]).unwrap();
        let params = Params::new(4096, 2, 1, None).unwrap();
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let other = argon.hash_password(b"x", &salt).unwrap().to_string();
        assert!(validate_hash(&other).is_err());
    }

    #[test]
    fn gate_admits_and_releases_slots_deterministically() {
        // Independent local gate: parallel tests share the process-wide one,
        // so the deterministic assertions below must not run against it.
        let gate = Gate::new(MAX_CONCURRENT_ARGON);
        let mut held: Vec<ArgonSlot<'_>> =
            (0..MAX_CONCURRENT_ARGON).map(|_| gate.acquire()).collect();
        assert_eq!(MAX_CONCURRENT_ARGON, 4);
        assert_eq!(gate.free_slots(), 0);
        drop(held.pop());
        assert_eq!(gate.free_slots(), 1);
        drop(held);
        assert_eq!(gate.free_slots(), MAX_CONCURRENT_ARGON);
    }

    #[test]
    fn produced_hashes_use_raised_memory_parameter() {
        let h = compute_hash("hunter2").unwrap();
        assert!(h.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
    }
}
