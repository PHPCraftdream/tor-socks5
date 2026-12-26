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
//!   password yet. The first non-empty password presented for that
//!   account at login is accepted, hashed with Argon2id, and persisted
//!   to the user registry on disk — and only then is the login
//!   accepted and the credential cached. If the write-back fails, the
//!   login is refused, nothing is cached, and the account stays in
//!   `init`, still claimable by a later client.
//!   Публикация и сохранение сериализованы через gate, поэтому
//!   concurrent resolutions of different `init` accounts cannot write
//!   an older snapshot over a newer one. Every writer of the registry —
//!   this TOFU write-back and every CLI `tor-socks5 users ...`
//!   mutation in another process — also holds a cross-process
//!   transaction lock ([`persist_lock::PathLock`], sibling
//!   `<users-file>.lock`) across its whole read-modify-write: the
//!   on-disk registry is re-read **under** that lock and the save
//!   publishes before it is released, so a concurrent CLI edit is
//!   serialised behind (or ahead of) the transition+save pair instead
//!   of being clobbered by a stale snapshot. The first connection to
//!   arrive wins; any concurrent
//!   connection offering a different password is then checked against
//!   the freshly set hash and rejected.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock, RwLock};
use tokio::sync::{OwnedRwLockReadGuard, RwLock as AsyncRwLock};

use anyhow::Result;
use dashmap::DashMap;
use hmac::{Hmac, Mac};
use persist_lock::PathLock;
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::compute_hash::{compute_hash, verify_hash};
use crate::registry::UsersConfig;

type HmacSha256 = Hmac<Sha256>;

/// Stored-hash sentinel marking an account that has no password yet.
/// The first non-empty password seen at login is adopted (see the
/// module docs).
pub const INIT_SENTINEL: &str = "init";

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
#[must_use = "the lease holds the publication until the connection is finished"]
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

/// Optional policy validator applied to every authoritative snapshot
/// before it is published. Installed at most once per process instance;
/// a second installation is rejected, so the operator (and tests) can
/// rely on the policy never being swapped or silently dropped.
pub type RouteValidator = Box<dyn Fn(&UsersConfig) -> anyhow::Result<()> + Send + Sync>;

struct Snapshot {
    config: UsersConfig,
    generation: Arc<()>,
    /// `name -> position of the FIRST user with that name` in
    /// `config.users`, built once per snapshot so `find` is O(1).
    /// Duplicates index only the earliest position, matching the old
    /// ordered scan's first-match rule.
    index: HashMap<String, usize>,
}
impl Snapshot {
    fn new(config: UsersConfig, generation: Arc<()>) -> Self {
        let mut index = HashMap::with_capacity(config.users.len());
        for (pos, user) in config.users.iter().enumerate() {
            index.entry(user.name.clone()).or_insert(pos);
        }
        Self {
            config,
            generation,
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

/// Snapshot-style authenticator. Cheap to share between connections via
/// `Arc<AuthState>`; cache writes are lock-free (`DashMap`) and the
/// rarely-taken registry write-lock only fires when an `init` account
/// is being provisioned.
pub struct AuthState {
    /// Authoritative user list. Behind a lock because TOFU mutates a
    /// user's hash in place and we re-serialise the whole thing to disk.
    users: RwLock<Snapshot>,
    issuer: Arc<()>,
    gate: Arc<AsyncRwLock<()>>,
    /// `name -> (PHC hash snapshot, HMAC)` of the last accepted
    /// credential. Consulted before the real Argon2id verify; a hit
    /// requires both an HMAC match and an identical hash snapshot.
    cache: DashMap<String, CacheEntry>,
    /// Per-process random key for the cache HMAC.
    server_secret: [u8; 32],
    /// Optional installed policy validator, consulted before any
    /// authoritative snapshot (initial build cannot run it — it is
    /// installed post-build; `reload_with_validation`, `reload` and the
    /// TOFU `resolve_init` write-back all run it before publishing or
    /// saving). A rejected candidate leaves the previous snapshot
    /// untouched.
    route_validator: OnceLock<RouteValidator>,
    /// Where to persist the registry when an `init` account is
    /// resolved. `None` disables write-back (used in tests).
    users_path: Option<PathBuf>,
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
            users: RwLock::new(Snapshot::new(cfg.clone(), Arc::new(()))),
            issuer: Arc::new(()),
            gate: Arc::new(AsyncRwLock::new(())),
            cache: DashMap::new(),
            server_secret,
            route_validator: OnceLock::new(),
            users_path,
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

    /// Вызывается перед сохранением под gate; только для тестов.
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

    /// Install the process-lifetime policy validator. Returns `Err` if
    /// one is already installed (no replacement, ever).
    pub fn set_route_validator(
        &self,
        f: impl Fn(&UsersConfig) -> anyhow::Result<()> + Send + Sync + 'static,
    ) -> Result<()> {
        self.route_validator.set(Box::new(f)).map_err(|_| {
            anyhow::anyhow!("route validator is already installed and cannot be replaced")
        })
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
        let lookup = {
            let guard = self.users.read().expect("auth users lock poisoned");
            guard
                .find(name)
                .filter(|u| u.is_enabled)
                .map(|u| (u.hash.clone(), guard.generation.clone()))
        };
        let generation = match lookup {
            Some((hash, _)) if hash == INIT_SENTINEL => self.resolve_init(name, password)?,
            Some((hash, generation)) => {
                if self.verify_with_cache(name, password, &hash) {
                    generation
                } else {
                    return None;
                }
            }
            None => {
                // Unknown or disabled: equalise the cost, then refuse.
                let _ = verify_hash(DUMMY_PHC, password);
                #[cfg(test)]
                DUMMY_VERIFY_CALLS.with(|c| c.set(c.get() + 1));
                return None;
            }
        };
        Some(CredentialProof {
            issuer: self.issuer.clone(),
            generation,
            name: name.to_owned(),
        })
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

    /// Same as [`reload`](Self::reload), but `validate` — and any
    /// installed route validator — must accept the freshly read config
    /// before it is published. Runs under the existing PathLock + gate
    /// (PathLock → gate → users order is unchanged); on any rejection
    /// the previous snapshot stays active and the gates are released.
    pub fn reload_with_validation(
        &self,
        validate: impl FnOnce(&UsersConfig) -> Result<()>,
    ) -> Result<()> {
        let path = self
            .users_path
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("registry path is not set"))?;
        let _file_lock = PathLock::acquire(path)?;
        let _gate = self.gate.blocking_write();
        let config = UsersConfig::load(path)?;
        if let Some(v) = self.route_validator.get() {
            v(&config)?;
        }
        validate(&config)?;
        // Unchanged snapshot: keep the existing generation (no
        // republish) so in-flight proofs stay bound.
        if self
            .users
            .read()
            .expect("auth users lock poisoned")
            .config
            .users
            == config.users
        {
            return Ok(());
        }
        self.publish(config);
        Ok(())
    }

    /// Перечитывает диск только в блокирующем потоке: PathLock → gate → users.
    /// Чтение выполняется под обоими замками; ошибка не меняет снимок.
    /// Отсутствующий путь — ошибка; отсутствующий файл означает пустой реестр.
    pub fn reload(&self) -> Result<()> {
        self.reload_with_validation(|_| Ok(()))
    }

    #[cfg(test)]
    fn replace_snapshot(&self, cfg: &UsersConfig) {
        let _gate = self.gate.blocking_write();
        self.publish(cfg.clone());
    }

    fn publish(&self, config: UsersConfig) -> Arc<()> {
        let generation = Arc::new(());
        let snapshot = Snapshot::new(config, generation.clone());
        {
            let mut users = self.users.write().expect("auth users lock poisoned");
            // Under the write guard that swaps the snapshot: drop cache
            // entries whose account is removed, disabled, or
            // hash-rotated; unchanged entries stay warm.
            self.cache.retain(|name, entry| {
                snapshot
                    .find(name)
                    .is_some_and(|u| u.is_enabled && u.hash == entry.hash_snapshot)
            });
            *users = snapshot;
        }
        generation
    }

    /// Проверяет proof и выдаёт lease, удерживаемый до завершения dial.
    /// Отмена ожидания освобождает очередь; сброс lease освобождает gate.
    /// Публикация ждёт lease; после неё старый proof не допускается.
    /// Уже завершённые подключения публикация не отзывает.
    pub async fn admit(&self, proof: &CredentialProof) -> Option<AdmissionLease> {
        let gate = self.gate.clone().read_owned().await;
        let snapshot = self.users.read().expect("auth users lock poisoned");
        if !Arc::ptr_eq(&proof.issuer, &self.issuer)
            || !Arc::ptr_eq(&proof.generation, &snapshot.generation)
        {
            return None;
        }
        let user = snapshot.find(&proof.name).filter(|u| u.is_enabled)?;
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

    /// TOFU: PathLock, gate, users; только блокирующий поток.
    fn resolve_init(&self, name: &str, password: &str) -> Option<Arc<()>> {
        // TOFU accepts only non-empty passwords up to 255 bytes (the
        // same bound the rest of the credential tooling enforces);
        // validated BEFORE hashing so an overlong probe does not win an
        // Argon2id slot or claim the account.
        let pw_len = password.len();
        if !(1..=255).contains(&pw_len) {
            tracing::debug!(name = %name, pw_len, "auth: init account rejected password of invalid length");
            return None;
        }
        // Compute the Argon2id hash before taking the write-lock. The
        // fsync below DOES now run inside the critical section — that is
        // intentional: init provisioning is a rare one-off event, and
        // serializing transition+save is exactly what makes concurrent
        // inits monotonic.
        let new_hash = match compute_hash(password) {
            Ok(h) => h,
            Err(e) => {
                tracing::error!(name = %name, error = %e, "auth: hashing init password failed");
                return None;
            }
        };
        // Cross-process transaction lock: held from the authoritative
        // re-read below through the save, so no CLI mutation in another
        // process can slip between our read and our publish (TS17-07).
        // Acquired BEFORE the in-process write lock; every registry
        // writer follows the same order, so the two lock domains cannot
        // cycle. Blocking acquire on purpose: see the doc comment.
        let file_lock = match &self.users_path {
            Some(path) => {
                #[cfg(test)]
                if let Some(hook) = self.lock_hook.get() {
                    hook();
                }
                match PathLock::acquire_unbounded(path) {
                    Ok(lock) => Some(lock),
                    Err(e) => {
                        tracing::warn!(name = %name, error = %e, "auth: could not take the users registry transaction lock; refusing init login");
                        return None;
                    }
                }
            }
            None => None,
        };
        let gate = self.gate.blocking_write();

        // Build the authoritative "current" snapshot: the on-disk
        // registry when we persist, otherwise the in-memory one. Re-reading
        // picks up concurrent CLI edits made after this process started.
        let mut current = match &self.users_path {
            Some(path) => match UsersConfig::load(path) {
                Ok(cfg) => cfg,
                Err(e) => {
                    // Never clobber a file we could not read.
                    tracing::warn!(name = %name, error = %e, "auth: could not re-read users registry; refusing init login");
                    return None;
                }
            },
            None => self
                .users
                .read()
                .expect("auth users lock poisoned")
                .config
                .clone(),
        };

        // Validate the authoritative on-disk snapshot BEFORE any save or
        // publish; rejection is logged without the validator's error text
        // (it may reference route/policy details) and the login is
        // refused, leaving memory and disk untouched.
        if self
            .route_validator
            .get()
            .is_some_and(|v| v(&current).is_err())
        {
            tracing::warn!(name = %name, "auth: registry rejected by route policy; refusing init login");
            return None;
        }

        // Checks on `current`, not on our possibly stale memory.
        match current.find(name) {
            None => {
                tracing::debug!(name = %name, "auth: init user vanished from registry");
                return None;
            }
            Some(u) if !u.is_enabled => {
                tracing::debug!(name = %name, "auth: disabled user");
                return None;
            }
            Some(u) if u.hash != INIT_SENTINEL => {
                // Lost the race: another connection in this process
                // provisioned the account, or a CLI `set-password` landed
                // meanwhile. Sync memory to the newer disk state and
                // verify against whatever credential won.
                let h = u.hash.clone();
                let generation = self.publish(current);
                drop(gate);
                // Release the registry before the (potentially expensive) verify.
                drop(file_lock);
                return self
                    .verify_with_cache(name, password, &h)
                    .then_some(generation);
            }
            Some(_) => {}
        }

        // Transition on the authoritative snapshot.
        if let Some(u) = current.find_mut(name) {
            // Clone: the same snapshot string must go into the cache
            // entry below, bound to the hash committed to memory.
            u.hash = new_hash.clone();
        }

        // Persist FIRST; commit to memory and cache only after the save
        // is confirmed.
        if let Some(path) = &self.users_path {
            #[cfg(test)]
            if let Some(hook) = self.save_hook.get() {
                if let Err(e) = hook() {
                    tracing::warn!(name = %name, error = %e, "auth: init password NOT persisted; rejecting login so the account stays claimable");
                    return None;
                }
            }
            if let Err(e) = current.save(path) {
                tracing::warn!(name = %name, error = %e, "auth: init password NOT persisted; rejecting login so the account stays claimable");
                // Ошибка сохранения не меняет снимок в памяти.
                return None;
            }
            tracing::info!(name = %name, "auth: init password accepted and persisted");
        } else {
            tracing::info!(name = %name, "auth: init password accepted (no persistence configured)");
        }
        let generation = self.publish(current);
        drop(gate);
        drop(file_lock);
        self.cache_if_current(name, &new_hash, self.hmac(name, password));
        Some(generation)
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
mod tests;
