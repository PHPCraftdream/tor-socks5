//! Live authenticator with a success-cache and trust-on-first-use
//! (TOFU) password provisioning.
//!
//! * **HMAC success cache.** On every login attempt we first consult an
//!   in-memory HMAC cache: `HMAC-SHA256(server_secret, name || 0x00 ||
//!   password)` keyed by username. A constant-time match against a
//!   cached value lets us skip the expensive Argon2id verify. A miss
//!   falls through to the real verify; on success the cache is
//!   populated, on failure nothing is cached. Entries are bound to the
//!   PHC hash snapshot they were verified against: a snapshot mismatch
//!   is a cache miss and forces the real Argon2id verify, so hash
//!   rotation invalidates the cache structurally, and an in-flight
//!   verification that publishes its result late is harmless. `server_secret` is drawn from the OS RNG
//!   once per process — no persistence, so cache contents do not leak
//!   past a restart.
//!
//! * **TOFU via the `init` sentinel.** A user whose stored hash is the
//!   literal string [`INIT_SENTINEL`] (`"init"`) has not chosen a
//!   password yet. The claim that completes successfully in the
//!   serialized transition is accepted, hashed with Argon2id, and persisted
//!   to the user registry on disk — and only then is the login
//!   accepted and the credential cached. If the write-back fails, the
//!   login is refused, nothing is cached, and the account stays in
//!   `init`, still claimable by a later client.
//!   Публикация и сохранение сериализованы через мьютекс, поэтому
//!   concurrent resolutions of different `init` accounts cannot write
//!   an older snapshot over a newer one. Every writer of the registry —
//!   this TOFU write-back and every CLI `tor-socks5 users ...`
//!   mutation in another process — also holds a cross-process
//!   transaction lock ([`persist_lock::PathLock`], sibling
//!   `<users-file>.lock`) across its whole read-modify-write: the
//!   on-disk registry is re-read **under** that lock and the save
//!   publishes before it is released, so a concurrent CLI edit is
//!   serialised behind (or ahead of) the transition+save pair instead
//!   of being clobbered by a stale snapshot. The first claim that
//!   completes successfully in the serialized transition wins; any
//!   concurrent connection offering a different password is then checked
//!   against the freshly set hash and rejected.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};
use tokio::sync::{OwnedRwLockReadGuard, RwLock as AsyncRwLock};

use anyhow::{Context, Result};
use dashmap::DashMap;
use hmac::{Hmac, Mac};
use persist_lock::PathLock;
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::compute_hash::{compute_hash, verify_hash};
use crate::registry::UsersConfig;

type HmacSha256 = Hmac<Sha256>;

/// Stored-hash sentinel marking an account that has no password yet.
/// The first claim that succeeds in the serialized transition is adopted.
/// See the module docs.
pub const INIT_SENTINEL: &str = "init";

/// Shared publication validator installed on a managed [`AuthState`]. Every
/// candidate registry that is about to become the live snapshot — the
/// initial startup publication, the periodic poll/reload, and the TOFU
/// write-back — passes through this single gate before it is published
/// (and, for TOFU, before anything is written to disk). Callers that never
/// install a validator (unmanaged `AuthState::build` users, Android) keep
/// today's unvalidated behaviour.
pub type PublicationValidator = Arc<dyn Fn(&UsersConfig) -> anyhow::Result<()> + Send + Sync>;

/// Canonical dummy PHC string burned on every `verify_proof` for an
/// unknown or disabled account. It is structurally valid for
/// [`crate::compute_hash::verify_hash`]: current parameters
/// (`m=19456,t=2,p=1`), a 16-byte all-zero salt (22 base64 `A`s) and a
/// 32-byte all-zero digest (43 base64 `A`s). No real password can ever
/// match it, so the verify always returns `Ok(false)` — the point is
/// that an attacker probing usernames pays one Argon2id verification
/// either way and cannot tell an existing account from a missing or
/// disabled one by wall-clock time — exact only for hashes stored with
/// the current parameters (`m=19456`); the accepted legacy `m=5120`
/// hashes verify measurably faster than the dummy. Concurrency is bounded
/// by the same Argon2 slot gate inside `verify_hash`, so flooding
/// probes for bogus names cannot bypass the 4-slot limit.
const DUMMY_PHC: &str = concat!(
    "$argon2id$v=19$m=19456,t=2,p=1$",
    "AAAAAAAAAAAAAAAAAAAAAA$",
    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
);

/// Force a full users-file parse at least this often (about 6 minutes at
/// the 3 s refresh period); raw bytes are compared exactly on every tick.
const FULL_PARSE_EVERY_TICKS: u32 = 120;

/// Raw bytes of the users file as of the last full successful parse and
/// how many refresh ticks have skipped parsing it since.
struct ProcessedFile {
    bytes: Vec<u8>,
    ticks: u32,
}

// Test-only thread-local counter of dummy PHC verifications issued for
// unknown or disabled accounts. Lets regression tests prove, without
// any timing assertion, that the dummy path ran (or did not run) on a
// given thread. Never present in production builds.
#[cfg(test)]
thread_local! {
    static DUMMY_VERIFY_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Test-only: number of dummy verifications this thread has issued.
#[cfg(test)]
pub(crate) fn dummy_verify_calls() -> usize {
    DUMMY_VERIFY_CALLS.with(std::cell::Cell::get)
}

/// Test-only: reset the thread-local dummy-verification counter.
#[cfg(test)]
pub(crate) fn reset_dummy_verify_calls() {
    DUMMY_VERIFY_CALLS.with(|c| c.set(0));
}

/// Burn one Argon2id verification against [`DUMMY_PHC`] so a refusal is not
/// distinguishable by time from a real credential check.
fn dummy_verify(password: &str) {
    let _ = verify_hash(DUMMY_PHC, password);
    #[cfg(test)]
    DUMMY_VERIFY_CALLS.with(|c| c.set(c.get() + 1));
}

/// A cached successful credential, bound to the exact PHC hash it was
/// verified against. If the account's authoritative hash changes, old
/// entries can never satisfy a new lookup (their snapshot differs), so
/// rotation invalidates the cache structurally — including for a
/// verification that was still in flight while the hash rotated and
/// publishes its result afterwards.
struct CacheEntry {
    hash_snapshot: String,
    hmac: [u8; 32],
}

/// Подтверждение учётных данных, привязанное к экземпляру и снимку.
pub struct CredentialProof {
    issuer: Arc<()>,
    generation: Arc<()>,
    name: String,
}

impl CredentialProof {
    /// Имя подтверждённой учётки.
    pub fn username(&self) -> &str {
        &self.name
    }
}

/// Политика снимка; удерживайте lease до завершения подключения.
#[must_use = "a reload waits for leases admitted since the last reload"]
pub struct AdmissionLease {
    _guard: OwnedRwLockReadGuard<()>,
    name: String,
    allowed_onion: bool,
    allowed_clients: Option<client_acl::AllowedClients>,
    pre_proxies: Option<client_acl::PoolOverride>,
    post_proxies: Option<client_acl::PoolOverride>,
}

impl AdmissionLease {
    /// Имя учётки.
    pub fn username(&self) -> &str {
        &self.name
    }
    /// Доступ к onion.
    pub fn allowed_onion(&self) -> bool {
        self.allowed_onion
    }
    /// ACL клиента; None означает отсутствие ограничений.
    pub fn allowed_clients(&self) -> Option<&client_acl::AllowedClients> {
        self.allowed_clients.as_ref()
    }
    /// Маршрут до Tor.
    pub fn pre_proxies(&self) -> Option<&client_acl::PoolOverride> {
        self.pre_proxies.as_ref()
    }
    /// Маршрут после Tor.
    pub fn post_proxies(&self) -> Option<&client_acl::PoolOverride> {
        self.post_proxies.as_ref()
    }
}

struct Snapshot {
    config: UsersConfig,
    generation: Arc<()>,
    /// Read-held by every dial admitted since the last reload. Publishers
    /// replace this gate only on reload; admission yields while the
    /// snapshot lock is contended.
    gate: Arc<AsyncRwLock<()>>,
    /// `name -> position of the FIRST user with that name` in
    /// `config.users`, built once per snapshot so `find` is O(1).
    /// Duplicates index only the earliest position, matching the old
    /// ordered scan's first-match rule.
    index: HashMap<String, usize>,
}
impl Snapshot {
    fn new(config: UsersConfig, generation: Arc<()>, gate: Arc<AsyncRwLock<()>>) -> Self {
        let index = Self::build_index(&config);
        Self::with_index(config, generation, gate, index)
    }

    fn build_index(config: &UsersConfig) -> HashMap<String, usize> {
        let mut index = HashMap::with_capacity(config.users.len());
        for (pos, user) in config.users.iter().enumerate() {
            index.entry(user.name.clone()).or_insert(pos);
        }
        index
    }

    fn with_index(
        config: UsersConfig,
        generation: Arc<()>,
        gate: Arc<AsyncRwLock<()>>,
        index: HashMap<String, usize>,
    ) -> Self {
        Self {
            config,
            generation,
            gate,
            index,
        }
    }

    /// Locate a user by name, equivalent to the ordered
    /// `UsersConfig::find` scan (including duplicate-name first-match)
    /// but O(1).
    fn find(&self, name: &str) -> Option<&crate::registry::User> {
        self.index
            .get(name)
            .and_then(|&pos| self.config.users.get(pos))
    }
}
impl std::ops::Deref for Snapshot {
    type Target = UsersConfig;
    fn deref(&self) -> &UsersConfig {
        &self.config
    }
}

/// A known, enabled account rejected the transport peer's configured ACL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerPolicyDenied;

/// Wait until the dials holding a replaced gate are over.
fn drain(retired: &AsyncRwLock<()>) {
    drop(retired.blocking_write());
}

/// Snapshot-style authenticator. Cheap to share between connections via
/// `Arc<AuthState>`; cache writes are lock-free (`DashMap`) and the
/// rarely-taken registry write-lock only fires when an `init` account
/// is being provisioned.
pub struct AuthState {
    /// Authoritative user list. Behind a lock because TOFU mutates a
    /// user's hash in place and we re-serialise the whole thing to disk.
    users: RwLock<Snapshot>,
    issuer: Arc<()>,
    /// Serialises publishers; admission does not take it.
    publication: Mutex<()>,
    /// `name -> (PHC hash snapshot, HMAC)` of the last accepted
    /// credential. Consulted before the real Argon2id verify; a hit
    /// requires both an HMAC match and an identical hash snapshot.
    cache: DashMap<String, CacheEntry>,
    /// Per-process random key for the cache HMAC.
    server_secret: [u8; 32],
    /// Where to persist the registry when an `init` account is
    /// resolved. `None` disables write-back (used in tests).
    users_path: Option<PathBuf>,
    /// Publication gate shared by every publication site (initial,
    /// poll/reload, TOFU). `None` for unmanaged states; the server sets
    /// it once at startup, after the effective egress is known.
    publication_validator: Option<PublicationValidator>,
    /// Raw-bytes memo of the last fully processed users file, so a
    /// byte-identical refresh skips lock, parse and compare entirely.
    processed_file: Mutex<Option<ProcessedFile>>,
    /// Test-only: number of full users-file parses done by refreshes.
    #[cfg(test)]
    parse_count: std::sync::atomic::AtomicUsize,
    /// Test-only hook invoked just before the registry save inside
    /// `resolve_init`, letting tests block a save or inject a save
    /// failure to force deterministic interleavings and error paths.
    /// Never present in production builds.
    #[cfg(test)]
    save_hook: std::sync::OnceLock<Box<dyn Fn() -> anyhow::Result<()> + Send + Sync>>,
    /// Test-only hook invoked immediately before the cross-process
    /// registry transaction lock is taken in `resolve_init` (after the
    /// password hash is computed), letting tests prove the lock ordering
    /// and edit the registry in the seam window. Never present in
    /// production builds.
    #[cfg(test)]
    lock_hook: std::sync::OnceLock<Box<dyn Fn() + Send + Sync>>,
    /// Test-only hook invoked immediately before the Argon2id
    /// `verify_hash` call in `verify_with_cache`, letting tests park a
    /// verification at a deterministic point. Never present in
    /// production builds.
    #[cfg(test)]
    verify_hook: std::sync::OnceLock<Box<dyn Fn() + Send + Sync>>,
}

impl AuthState {
    /// Build an authenticator that does **not** persist TOFU writes.
    /// Intended for tests and callers that own no on-disk registry.
    pub fn build(cfg: &UsersConfig) -> Result<Self> {
        Self::build_inner(cfg, None)
    }

    /// Build an authenticator that writes resolved `init` passwords
    /// back to `users_path` (the live registry next to the main config).
    pub fn build_persistent(cfg: &UsersConfig, users_path: PathBuf) -> Result<Self> {
        Self::build_inner(cfg, Some(users_path))
    }

    fn build_inner(cfg: &UsersConfig, users_path: Option<PathBuf>) -> Result<Self> {
        let mut server_secret = [0u8; 32];
        getrandom::getrandom(&mut server_secret)
            .map_err(|e| anyhow::anyhow!("draw server_secret from OS RNG: {e}"))?;
        Ok(Self {
            users: RwLock::new(Snapshot::new(
                cfg.clone(),
                Arc::new(()),
                Arc::new(AsyncRwLock::new(())),
            )),
            issuer: Arc::new(()),
            publication: Mutex::new(()),
            cache: DashMap::new(),
            server_secret,
            users_path,
            publication_validator: None,
            processed_file: Mutex::new(None),
            #[cfg(test)]
            parse_count: std::sync::atomic::AtomicUsize::new(0),
            #[cfg(test)]
            save_hook: std::sync::OnceLock::new(),
            #[cfg(test)]
            lock_hook: std::sync::OnceLock::new(),
            #[cfg(test)]
            verify_hook: std::sync::OnceLock::new(),
        })
    }

    /// Test-only hook: install a callback invoked immediately before
    /// the Argon2id `verify_hash` call in `verify_with_cache`. The
    /// callback may block to force deterministic interleavings.
    #[cfg(test)]
    pub(crate) fn set_verify_hook(&self, f: Box<dyn Fn() + Send + Sync>) {
        let _ = self.verify_hook.set(f);
    }

    /// Вызывается перед сохранением под мьютексом публикации; только для тестов.
    #[cfg(test)]
    pub(crate) fn set_save_hook(&self, f: Box<dyn Fn() -> anyhow::Result<()> + Send + Sync>) {
        let _ = self.save_hook.set(f);
    }

    /// Test-only hook: install a callback invoked immediately before the
    /// cross-process registry transaction lock is acquired in
    /// `resolve_init`. The callback may block to force deterministic
    /// interleavings.
    #[cfg(test)]
    pub(crate) fn set_lock_hook(&self, f: Box<dyn Fn() + Send + Sync>) {
        let _ = self.lock_hook.set(f);
    }

    /// Install the shared publication validator on this authenticator.
    /// The CURRENT snapshot is validated through the same path used by
    /// poll/reload and TOFU (the initial publication check). Call this
    /// once at startup, after the effective egress has been determined;
    /// on validation failure the error is returned and the validator is
    /// NOT installed.
    pub fn with_publication_validator(mut self, validator: PublicationValidator) -> Result<Self> {
        validator(
            &self
                .users
                .get_mut()
                .expect("auth users lock poisoned")
                .config,
        )?;
        self.publication_validator = Some(validator);
        Ok(self)
    }

    /// The single validation path: run the installed validator (if any)
    /// against a candidate registry before it may be published — or, for
    /// TOFU, persisted to disk.
    fn validate_candidate(&self, config: &UsersConfig) -> Result<()> {
        match self.publication_validator.as_ref() {
            Some(validator) => validator(config),
            None => Ok(()),
        }
    }

    /// Number of users known to this authenticator.
    #[must_use]
    pub fn len(&self) -> usize {
        self.users
            .read()
            .expect("auth users lock poisoned")
            .users
            .len()
    }

    /// True when this authenticator knows no users. Inverse of
    /// [`len`](Self::len); [`require_auth`](Self::require_auth) is just
    /// its negation.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.users
            .read()
            .expect("auth users lock poisoned")
            .users
            .is_empty()
    }

    /// True iff at least one user is known. The SOCKS5 server uses
    /// this to decide whether to advertise method `0x02` to the client.
    pub fn require_auth(&self) -> bool {
        !self.is_empty()
    }

    /// Whether the named account is permitted to open `.onion`
    /// connections. Returns `false` for an unknown or disabled account,
    /// so a `.onion` request from such an account is refused — same
    /// conservative default as the on-disk `allowed_onion: false`.
    pub fn allowed_onion(&self, name: &str) -> bool {
        self.users
            .read()
            .expect("auth users lock poisoned")
            .find(name)
            .is_some_and(|u| u.is_enabled && u.allowed_onion)
    }

    /// Разрешён ли peer `peer` по per-user ACL учётки `name`. Метод всегда
    /// fail-closed по lookup: пользователь отсутствует в текущем snapshot
    /// ИЛИ `is_enabled == false` => `false` (в т.ч. при пустом реестре —
    /// fail-open исключение для no-auth выбирает CALLER по configured auth
    /// `None`, не по содержимому snapshot). Один read-guard — без двойного
    /// lock TOCTOU. `None`-политика — без ограничений.
    /// IPv4-mapped IPv6-пир (`::ffff:a.b.c.d`) нормализует уже
    /// `AllowedClients::allows`, здесь повторной нормализации нет.
    pub fn client_allowed(&self, name: &str, peer: IpAddr) -> bool {
        let guard = self.users.read().expect("auth users lock poisoned");
        let Some(u) = guard.find(name).filter(|u| u.is_enabled) else {
            return false;
        };
        match u.allowed_clients.as_ref() {
            Some(policy) => policy.allows(peer),
            None => true,
        }
    }

    /// Проверка только в блокирующем потоке; TOFU может ждать диск и gate.
    /// Отмена вызывающей задачи не отменяет уже запущенную блокирующую работу.
    pub fn verify(&self, name: &str, password: &str) -> bool {
        self.verify_proof(name, password).is_some()
    }

    /// Проверка в блокирующем потоке с привязкой к снимку.
    ///
    /// Dummy verify: an unknown or disabled account still burns one full
    /// Argon2id verification against [`DUMMY_PHC`] before the refusal,
    /// so the response time (and Argon2 slot occupancy) of a probe does
    /// not reveal whether the name exists or is merely disabled (exact
    /// for current-parameter hashes; legacy `m=5120` hashes verify
    /// faster than the dummy — see [`DUMMY_PHC`]). The
    /// dummy verify always fails and never touches the cache; the
    /// concurrency gate lives inside `verify_hash` and is exercised
    /// exactly as for a real user.
    pub fn verify_proof(&self, name: &str, password: &str) -> Option<CredentialProof> {
        self.verify_proof_from(name, password, None).ok().flatten()
    }

    /// Verify credentials and enforce peer policy before any init-account
    /// provisioning. The caller's transport peer is optional for legacy
    /// non-network callers; SDK login must provide it.
    ///
    /// A peer refused by the account's client allow-list still burns one
    /// dummy verification (so the refusal time matches an unknown name) and
    /// never claims an `init` account.
    pub fn verify_proof_from(
        &self,
        name: &str,
        password: &str,
        peer: Option<IpAddr>,
    ) -> Result<Option<CredentialProof>, PeerPolicyDenied> {
        let lookup = {
            let guard = self.users.read().expect("auth users lock poisoned");
            match guard.find(name).filter(|user| user.is_enabled) {
                Some(user) => {
                    let denied = peer.is_some_and(|ip| {
                        user.allowed_clients
                            .as_ref()
                            .is_some_and(|policy| !policy.allows(ip))
                    });
                    Some((user.hash.clone(), guard.generation.clone(), denied))
                }
                None => None,
            }
        };
        let Some((hash, generation, denied)) = lookup else {
            dummy_verify(password);
            return Ok(None);
        };
        if denied {
            // Same dummy verification as an unknown name: the refusal time
            // must not reveal that the account exists. Nothing is claimed.
            dummy_verify(password);
            return Err(PeerPolicyDenied);
        };
        let generation = if hash == INIT_SENTINEL {
            self.resolve_init(name, password, peer)?
        } else if self.verify_with_cache(name, password, &hash) {
            Some(generation)
        } else {
            return Ok(None);
        };
        let Some(generation) = generation else {
            return Ok(None);
        };
        Ok(Some(CredentialProof {
            issuer: self.issuer.clone(),
            generation,
            name: name.to_owned(),
        }))
    }

    /// Cache the credential only if the CURRENT snapshot still names
    /// this account, enabled, with the exact hash verified against;
    /// the users read guard covers the insert so a concurrent publish
    /// cannot slip between the check and the cache write.
    fn cache_if_current(&self, name: &str, hash: &str, hmac: [u8; 32]) {
        let users = self.users.read().expect("auth users lock poisoned");
        if users
            .find(name)
            .is_some_and(|u| u.is_enabled && u.hash == hash)
        {
            self.cache.insert(
                name.to_string(),
                CacheEntry {
                    hash_snapshot: hash.to_string(),
                    hmac,
                },
            );
            tracing::trace!(name = %name, "auth: cache populated");
        } else {
            tracing::trace!(name = %name, "auth: verify ok but snapshot moved on; not cached");
        }
    }

    /// Перечитывает диск только в блокирующем потоке:
    /// PathLock → publication → users. Ошибка не меняет снимок.
    /// Отсутствующий путь — ошибка; отсутствующий файл означает пустой реестр.
    /// Новый снимок виден сразу; возврат — после завершения dial,
    /// допущенных с прошлого перечитывания (включая TOFU-публикации).
    pub fn reload(&self) -> Result<()> {
        let path = self
            .users_path
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("registry path is not set"))?;
        let file_lock = PathLock::acquire(path)?;
        let publication = self.publishing();
        let config = UsersConfig::load(path)?;
        self.validate_candidate(&config)?;
        let (_, retired) = self.publish_and_retire(config);
        drop(publication);
        drop(file_lock);
        drain(&retired);
        Ok(())
    }

    /// Reload with the stored publication validator applied to the loaded
    /// candidate before publication, without re-reading the disk beyond
    /// the single candidate load. Validation runs while the
    /// cross-process transaction lock and the publication mutex are
    /// held, so a rejected candidate never becomes visible; a failed
    /// validation preserves the current snapshot and its cache. A candidate
    /// equal to the live snapshot is not re-published (and not
    /// re-validated), so in-flight proofs issued against that snapshot
    /// stay admitted, and nothing waits for them.
    /// Only for blocking threads, like [`reload`](Self::reload).
    pub fn reload_with_validation(&self) -> Result<()> {
        self.reload_inner(true)
    }

    /// Periodic background refresh variant of
    /// [`reload_with_validation`](Self::reload_with_validation): returns as
    /// soon as the new snapshot is visible without draining. It keeps the
    /// current admission gate (no replacement), so leases admitted before a
    /// periodic publication remain counted for a later explicit
    /// [`reload`](Self::reload)/[`reload_with_validation`](Self::reload_with_validation)
    /// to wait for. Only for blocking threads, like the others.
    pub fn reload_with_validation_nowait(&self) -> Result<()> {
        self.reload_inner(false)
    }

    /// Reads the raw users file into memory; a missing file is `None`
    /// (an empty registry, matching [`UsersConfig::load`] semantics).
    fn read_users_bytes(path: &Path) -> std::io::Result<Option<Vec<u8>>> {
        match std::fs::read(path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Replaces the raw-bytes memo; `None` clears it.
    fn set_processed(&self, processed: Option<ProcessedFile>) {
        let mut memo = self
            .processed_file
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *memo = processed;
    }

    fn reload_inner(&self, wait_for_drain: bool) -> Result<()> {
        let path = self
            .users_path
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("registry path is not set"))?;
        let raw = Self::read_users_bytes(path)?.unwrap_or_default();
        {
            let mut memo = self
                .processed_file
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(processed) = memo.as_mut() {
                if processed.bytes == raw && processed.ticks + 1 < FULL_PARSE_EVERY_TICKS {
                    processed.ticks += 1;
                    return Ok(());
                }
            }
            // A full parse is required; drop any stale memo first so a
            // failed attempt never leaves one that skips restored bytes.
            *memo = None;
        }
        let file_lock = PathLock::acquire_bounded(path, persist_lock::CLI_LOCK_WAIT)?;
        let publication = self.publishing();
        persist_lock::cleanup_temp_files(path);
        #[cfg(test)]
        self.parse_count
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let (config, processed_bytes) = match Self::read_users_bytes(path)? {
            Some(bytes) => {
                let config = UsersConfig::parse_raw(&bytes)
                    .with_context(|| format!("parsing users file {}", path.display()))?;
                (config, bytes)
            }
            None => (UsersConfig::default(), Vec::new()),
        };
        let unchanged = self.users.read().expect("auth users lock poisoned").users == config.users;
        if unchanged {
            self.set_processed(Some(ProcessedFile {
                bytes: processed_bytes,
                ticks: 0,
            }));
            return Ok(());
        }
        self.validate_candidate(&config)?;
        let retired = if wait_for_drain {
            let (_, retired) = self.publish_and_retire(config);
            Some(retired)
        } else {
            // Periodic publication keeps the current gate so leases a later
            // explicit reload must wait for are never dropped here.
            self.publish(config);
            None
        };
        // Memoize exactly the bytes that were parsed, before releasing the
        // locks: no second read can observe a different file version.
        self.set_processed(Some(ProcessedFile {
            bytes: processed_bytes,
            ticks: 0,
        }));
        drop(publication);
        drop(file_lock);
        if let Some(retired) = retired {
            drain(&retired);
        }
        Ok(())
    }

    fn publishing(&self) -> MutexGuard<'_, ()> {
        self.publication
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Publish a candidate through the single validation path. A rejected
    /// candidate is never made visible; the live snapshot is preserved.
    fn publish_validated(&self, config: UsersConfig) -> Result<Arc<()>> {
        self.validate_candidate(&config)?;
        Ok(self.publish(config))
    }

    #[cfg(test)]
    fn replace_snapshot(&self, cfg: &UsersConfig) {
        let publication = self.publishing();
        let (_, retired) = self.publish_and_retire(cfg.clone());
        drop(publication);
        drain(&retired);
    }

    /// Reuse the live generation for an already-published TOFU result;
    /// otherwise validate and publish it.
    fn publish_validated_if_changed(&self, config: UsersConfig) -> Result<Arc<()>> {
        let generation = {
            let users = self.users.read().expect("auth users lock poisoned");
            (users.config.users == config.users).then(|| users.generation.clone())
        };
        match generation {
            Some(generation) => Ok(generation),
            None => self.publish_validated(config),
        }
    }

    /// Publish and keep the gate: dials already admitted stay counted until
    /// the next reload.
    fn publish(&self, config: UsersConfig) -> Arc<()> {
        let index = Snapshot::build_index(&config);
        let (generation, retired) = {
            let mut users = self.users.write().expect("auth users lock poisoned");
            self.swap_snapshot(&mut users, config, index)
        };
        drop(retired);
        generation
    }

    /// Publish and hand back the gate of the dials admitted so far.
    fn publish_and_retire(&self, config: UsersConfig) -> (Arc<()>, Arc<AsyncRwLock<()>>) {
        let index = Snapshot::build_index(&config);
        let (generation, retired_snapshot, retired_gate) = {
            let mut users = self.users.write().expect("auth users lock poisoned");
            let (generation, retired_snapshot) = self.swap_snapshot(&mut users, config, index);
            let retired_gate = std::mem::replace(&mut users.gate, Arc::new(AsyncRwLock::new(())));
            (generation, retired_snapshot, retired_gate)
        };
        drop(retired_snapshot);
        (generation, retired_gate)
    }

    fn swap_snapshot(
        &self,
        users: &mut Snapshot,
        config: UsersConfig,
        index: HashMap<String, usize>,
    ) -> (Arc<()>, Snapshot) {
        let generation = Arc::new(());
        let snapshot = Snapshot::with_index(config, generation.clone(), users.gate.clone(), index);
        // Under the write guard that swaps the snapshot: drop cache
        // entries whose account is removed, disabled, or
        // hash-rotated; unchanged entries stay warm.
        self.cache.retain(|name, entry| {
            snapshot
                .find(name)
                .is_some_and(|u| u.is_enabled && u.hash == entry.hash_snapshot)
        });
        let retired = std::mem::replace(users, snapshot);
        // Any publication (including TOFU/init and test replacement)
        // invalidates the raw-bytes memo.
        self.set_processed(None);
        (generation, retired)
    }

    /// Проверяет proof и выдаёт lease, удерживаемый до завершения dial.
    /// Snapshot contention yields to the async runtime. Stale proofs and
    /// proofs from another authenticator are rejected; reload waits for
    /// leases admitted since the prior reload (including TOFU publishes).
    /// Уже завершённые подключения публикация не отзывает.
    pub async fn admit(&self, proof: &CredentialProof) -> Option<AdmissionLease> {
        let snapshot = loop {
            match self.users.try_read() {
                Ok(snapshot) => break snapshot,
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    panic!("auth users lock poisoned")
                }
                Err(std::sync::TryLockError::WouldBlock) => {}
            }
            tokio::task::yield_now().await;
        };
        if !Arc::ptr_eq(&proof.issuer, &self.issuer)
            || !Arc::ptr_eq(&proof.generation, &snapshot.generation)
        {
            return None;
        }
        let user = snapshot.find(&proof.name).filter(|u| u.is_enabled)?;
        // The current gate has no writer: retiring it needs the users lock.
        let gate = snapshot.gate.clone().try_read_owned().ok()?;
        Some(AdmissionLease {
            _guard: gate,
            name: proof.name.clone(),
            allowed_onion: user.allowed_onion,
            allowed_clients: user.allowed_clients.clone(),
            pre_proxies: user.pre_proxies.clone(),
            post_proxies: user.post_proxies.clone(),
        })
    }

    /// HMAC-cache fast path followed by the real Argon2id verify against
    /// `hash`. Cache entries are bound to the exact PHC hash snapshot
    /// they were verified against; a mismatching snapshot is a miss and
    /// forces the real verify (so rotation invalidates the cache, and a
    /// late-published in-flight verification is harmless). On success
    /// the cache is populated; failures are never cached.
    fn verify_with_cache(&self, name: &str, password: &str, hash: &str) -> bool {
        // Cache value is a stable function of (server_secret, name,
        // password) — constant-time-compared against a freshly computed
        // candidate so timing does not distinguish hit vs near-miss.
        let candidate = self.hmac(name, password);
        {
            if let Some(cached) = self.cache.get(name) {
                let entry = cached.value();
                // Plain == on the snapshot: both sides are process-local
                // registry strings, never attacker-chosen material.
                let snapshot_ok = entry.hash_snapshot == hash;
                if snapshot_ok && bool::from(entry.hmac.ct_eq(&candidate)) {
                    tracing::trace!(name = %name, "auth: cache hit");
                    return true;
                }
                tracing::trace!(name = %name, "auth: cache miss (mismatch)");
            }
        }

        #[cfg(test)]
        if let Some(hook) = self.verify_hook.get() {
            hook();
        }

        match verify_hash(hash, password) {
            Ok(true) => {
                self.cache_if_current(name, hash, candidate);
                true
            }
            Ok(false) => {
                // Do NOT cache failures — caching them would let an
                // attacker run an offline-style attack at HMAC speed
                // instead of Argon2 speed.
                tracing::debug!(name = %name, "auth: bad password");
                false
            }
            Err(e) => {
                tracing::warn!(name = %name, error = %e, "auth: stored hash is malformed");
                false
            }
        }
    }

    /// TOFU: PathLock, publication, users; только блокирующий поток.
    fn resolve_init(
        &self,
        name: &str,
        password: &str,
        peer: Option<IpAddr>,
    ) -> Result<Option<Arc<()>>, PeerPolicyDenied> {
        // TOFU accepts only non-empty passwords up to 255 bytes; validate
        // before hashing so invalid input cannot claim an account.
        let pw_len = password.len();
        if !(1..=255).contains(&pw_len) {
            tracing::debug!(name = %name, pw_len, "auth: init account rejected password of invalid length");
            return Ok(None);
        }
        let new_hash = match compute_hash(password) {
            Ok(hash) => hash,
            Err(error) => {
                tracing::error!(name = %name, error = %error, "auth: hashing init password failed");
                return Ok(None);
            }
        };
        let file_lock = match &self.users_path {
            Some(path) => {
                #[cfg(test)]
                if let Some(hook) = self.lock_hook.get() {
                    hook();
                }
                match PathLock::acquire_unbounded(path) {
                    Ok(lock) => Some(lock),
                    Err(error) => {
                        tracing::warn!(name = %name, error = %error, "auth: could not take the users registry transaction lock; refusing init login");
                        return Ok(None);
                    }
                }
            }
            None => None,
        };
        let publication = self.publishing();
        let mut current = match &self.users_path {
            Some(path) => match UsersConfig::load(path) {
                Ok(config) => config,
                Err(error) => {
                    tracing::warn!(name = %name, error = %error, "auth: could not re-read users registry; refusing init login");
                    return Ok(None);
                }
            },
            None => self
                .users
                .read()
                .expect("auth users lock poisoned")
                .config
                .clone(),
        };
        match current.find(name) {
            None => {
                tracing::debug!(name = %name, "auth: init user vanished from registry");
                return Ok(None);
            }
            Some(user) if !user.is_enabled => {
                tracing::debug!(name = %name, "auth: disabled user");
                return Ok(None);
            }
            Some(user)
                if peer.is_some_and(|ip| {
                    user.allowed_clients
                        .as_ref()
                        .is_some_and(|policy| !policy.allows(ip))
                }) =>
            {
                return Err(PeerPolicyDenied);
            }
            Some(user) if user.hash != INIT_SENTINEL => {
                let hash = user.hash.clone();
                let Ok(generation) = self.publish_validated_if_changed(current) else {
                    return Ok(None);
                };
                drop(publication);
                drop(file_lock);
                return Ok(self
                    .verify_with_cache(name, password, &hash)
                    .then_some(generation));
            }
            Some(_) => {}
        }
        if let Some(user) = current.find_mut(name) {
            user.hash = new_hash.clone();
        }
        if self.validate_candidate(&current).is_err() {
            tracing::warn!(name = %name, "auth: init candidate rejected by publication validator; refusing login so the account stays claimable");
            return Ok(None);
        }
        if let Some(path) = &self.users_path {
            #[cfg(test)]
            if let Some(hook) = self.save_hook.get() {
                if let Err(error) = hook() {
                    tracing::warn!(name = %name, error = %error, "auth: init password NOT persisted; rejecting login so the account stays claimable");
                    return Ok(None);
                }
            }
            if let Err(error) = current.save(path) {
                tracing::warn!(name = %name, error = %error, "auth: init password NOT persisted; rejecting login so the account stays claimable");
                return Ok(None);
            }
            tracing::info!(name = %name, peer = ?peer, "auth: init account accepted and persisted");
        } else {
            tracing::info!(name = %name, peer = ?peer, "auth: init account accepted (no persistence configured)");
        }
        let generation = self.publish(current);
        drop(publication);
        drop(file_lock);
        self.cache_if_current(name, &new_hash, self.hmac(name, password));
        Ok(Some(generation))
    }

    fn hmac(&self, name: &str, password: &str) -> [u8; 32] {
        let mut mac =
            HmacSha256::new_from_slice(&self.server_secret).expect("HMAC accepts any key length");
        mac.update(name.as_bytes());
        mac.update(&[0x00]);
        mac.update(password.as_bytes());
        let tag = mac.finalize().into_bytes();
        let mut out = [0u8; 32];
        out.copy_from_slice(&tag);
        out
    }

    /// Test-only hook: how many entries are currently in the success
    /// cache. Behind `#[cfg(test)]` so it cannot accidentally leak into
    /// production code paths.
    #[cfg(test)]
    pub(crate) fn cache_len(&self) -> usize {
        self.cache.len()
    }
}

#[cfg(test)]
mod contract_tests;
#[cfg(test)]
mod refresh_tests;
#[cfg(test)]
mod tests;
