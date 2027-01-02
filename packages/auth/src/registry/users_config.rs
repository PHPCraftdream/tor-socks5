//! On-disk users registry.
//!
//! Stored as a single Ktav file next to the active main config — the
//! file name mirrors the main config stem, e.g.:
//!
//! ```text
//! tor-socks5.ktav         (main config)
//! tor-socks5.users.ktav   (users registry — this module)
//! ```
//!
//! Schema (single top-level field, an array of user records):
//!
//! ```ktav
//! users: [
//!     {
//!         name: alice
//!         hash: $argon2id$...
//!         is_enabled: true
//!     }
//!     {
//!         name: bob
//!         hash: $argon2id$...
//!         is_enabled: false
//!     }
//! ]
//! ```

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

/// Why a username failed validation. Carries no payload: the offending
/// name is never echoed back (it may contain raw control bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("invalid user name: must be 1-255 UTF-8 bytes with no colon or control characters")]
pub(crate) struct NameError;

use super::user::User;
use crate::compute_hash::validate_hash;
use crate::state::INIT_SENTINEL;

/// Maximum user-name length in bytes: the SOCKS5 USER field carries at
/// most 255 bytes, so a longer name could never be presented at login.
const MAX_NAME_BYTES: usize = 255;

/// Validate a username at load time: 1–255 UTF-8 bytes with no colon
/// and no control characters (docs/guide/auth.md; a name must survive
/// the SOCKS5 USER field and the Ktav file without ambiguity).
pub(crate) fn validate_name(name: &str) -> Result<(), NameError> {
    if name.is_empty() {
        return Err(NameError);
    }
    if name.len() > MAX_NAME_BYTES {
        return Err(NameError);
    }
    if name.chars().any(|c| c == ':' || c.is_control()) {
        return Err(NameError);
    }
    Ok(())
}

/// Monotonic counter giving every save() call a unique temp-file name, even
/// when saves run concurrently within one process.
static SAVE_SEQ: AtomicU64 = AtomicU64::new(0);

/// The on-disk users registry: the account list backed by a single
/// Ktav file. Read with [`load`](Self::load), written back atomically
/// with [`save`](Self::save); see the module docs for the file layout.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UsersConfig {
    /// The known accounts, in the order they appear in the file.
    /// Lookups by name ([`find`](Self::find) / [`find_mut`](Self::find_mut))
    /// scan this vector linearly, so a duplicate `name` means only the
    /// first record ever matches.
    pub users: Vec<User>,
}

impl UsersConfig {
    /// Resolve the users-file path given the main config path. The
    /// rule mirrors `bridge_store` and `alive-bridges.log`: same
    /// directory, same stem, fixed `.users.ktav` suffix. There is deliberately no fallback: callers without a
    /// config path must fail upstream instead of deriving a write path
    /// from the current directory.
    pub fn resolve_path(config_path: &Path) -> PathBuf {
        let dir = config_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let stem = config_path
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| "tor-socks5".to_string());
        dir.join(format!("{stem}.users.ktav"))
    }

    /// Resolve a configured registry path in the same way for CLI commands
    /// and server startup. Relative overrides are anchored at the main config.
    pub fn resolve_configured_path(config_path: &Path, configured: &str) -> PathBuf {
        if configured.is_empty() {
            return Self::resolve_path(config_path);
        }
        let path = PathBuf::from(configured);
        if path.is_absolute() {
            path
        } else {
            config_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."))
                .join(path)
        }
    }

    /// Load the registry from disk. A missing file is **not** an error
    /// — it means "no users configured" and yields an empty registry.
    pub fn load(path: &Path) -> Result<Self> {
        // Best-effort sweep of temps left by a dead writer (TS17-01/04):
        // canonical names only, and a temp whose owner is provably dead.
        persist_lock::cleanup_temp_files(path);
        match fs::read_to_string(path) {
            Ok(src) => {
                let cfg: UsersConfig = ktav::from_str(&src)
                    .with_context(|| format!("parsing Ktav users file {}", path.display()))?;
                cfg.validate()
                    .with_context(|| format!("validating users file {}", path.display()))?;
                Ok(cfg)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(UsersConfig::default()),
            Err(e) => Err(e).with_context(|| format!("reading users file {}", path.display())),
        }
    }

    /// Parse and validate a registry from its exact raw bytes (the bytes a
    /// caller already read under its own lock). Same parse and validation
    /// as [`load`](Self::load), minus the disk read.
    pub fn parse_raw(bytes: &[u8]) -> Result<Self> {
        let src = std::str::from_utf8(bytes).context("users file is not valid UTF-8")?;
        let cfg: UsersConfig = ktav::from_str(src).context("parsing Ktav users file")?;
        cfg.validate().context("validating users file")?;
        Ok(cfg)
    }

    /// Atomic write via [`persist_lock::TempFileGuard`]: a sibling temp
    /// whose canonical name is built and recognised by the one
    /// builder/recogniser pair (`persist_lock::temp_file_name` /
    /// `parse_temp_name`), owned for the whole create→rename span by an
    /// advisory exclusive lock on a companion `<temp>.lock` file, so a
    /// concurrent reader's stale-temp cleanup only deletes a temp whose
    /// owner provably died. The final rename is
    /// atomic: readers see the old or the new full file, never a torn
    /// one. Creates the parent directory if missing. An existing file is
    /// edited in place (only the changed values), so its comments stay.
    pub fn save(&self, path: &Path) -> Result<()> {
        let old = fs::read_to_string(path).ok();
        let body = persist_lock::render_update(old.as_deref(), self, "")
            .context("serialise users config")?;
        let seq = SAVE_SEQ.fetch_add(1, Ordering::Relaxed);
        let mut guard = persist_lock::TempFileGuard::create(path, seq)?;
        guard
            .write_all(body.as_bytes())
            .with_context(|| format!("write {}", guard.temp_path().display()))?;
        guard
            .finish()
            .with_context(|| format!("publish {}", path.display()))?;
        Ok(())
    }

    /// Validate the whole registry: each name is well-formed, each hash
    /// is a canonical Argon2id PHC string (legacy m=5120 or new m=19456,
    /// both t=2,p=1) or the literal `init` TOFU sentinel, and no two
    /// accounts share a name (a duplicate would make `find` silently
    /// resolve to the first record only).
    pub fn validate(&self) -> Result<()> {
        for (i, user) in self.users.iter().enumerate() {
            validate_name(&user.name).with_context(|| format!("users[{}]: invalid name", i))?;
            if user.hash != INIT_SENTINEL {
                validate_hash(&user.hash)
                    .with_context(|| format!("users[{}] ({}): invalid hash", i, user.name))?;
            }
        }
        let mut seen = HashSet::with_capacity(self.users.len());
        for user in &self.users {
            if !seen.insert(user.name.as_str()) {
                anyhow::bail!("duplicate user name {:?}", user.name);
            }
        }
        Ok(())
    }

    /// Locate a user by name. Returns `None` if no such record exists.
    pub fn find(&self, name: &str) -> Option<&User> {
        self.users.iter().find(|u| u.name == name)
    }

    /// Locate a user by name (mutable). Returns `None` if no such
    /// record exists.
    pub fn find_mut(&mut self, name: &str) -> Option<&mut User> {
        self.users.iter_mut().find(|u| u.name == name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Canonical-length dummy PHC parts (salt = 16-byte b64 = 22 chars,
    /// hash = 32-byte b64 = 43 chars) so fixtures pass `validate_hash`.
    const SALT22: &str = "AAAAAAAAAAAAAAAAAAAAAA";
    const HASH43: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const LEGACY_HASH: &str = "$argon2id$v=19$m=5120,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    fn tmp_dir() -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "tor-socks5-auth-users-test-{}-{}",
            std::process::id(),
            seq
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn user(name: &str, enabled: bool) -> User {
        User {
            name: name.into(),
            hash: LEGACY_HASH.into(),
            is_enabled: enabled,
            allowed_onion: false,
            allowed_clients: None,
            pre_proxies: None,
            post_proxies: None,
        }
    }

    #[test]
    fn allowed_clients_absent_defaults_to_none() {
        // Старый ktav-формат без поля: ограничения нет (None), а не `*`.
        let raw = r#"
name: alice
hash: $argon2id$v=19$m=5120,t=2,p=1$salt$hash
is_enabled: true
"#;
        let user: User = ktav::from_str(raw).expect("parse without allowed_clients");
        assert!(user.allowed_clients.is_none());
    }

    #[test]
    fn allowed_clients_scalar_parses_and_allows() {
        // Явный скаляр (грамматика client-acl: без CIDR), compile-эквивалент:
        // allows() разрешает адрес из списка и отвергает соседний.
        let raw = r#"
name: alice
hash: $argon2id$v=19$m=5120,t=2,p=1$salt$hash
allowed_clients: 192.0.2.*
"#;
        let user: User = ktav::from_str(raw).expect("parse with allowed_clients");
        let policy = user.allowed_clients.as_ref().expect("policy loaded");
        assert_eq!(policy.as_str(), "192.0.2.*");
        assert!(policy.allows("192.0.2.7".parse().unwrap()));
        assert!(!policy.allows("192.0.3.7".parse().unwrap()));
    }

    #[test]
    fn allowed_clients_roundtrips_through_save_load() {
        let dir = tmp_dir();
        let path = dir.join("users-acl.ktav");
        let mut u = user("alice", true);
        u.allowed_clients = Some("192.0.2.*".parse().expect("valid allow-list"));
        UsersConfig { users: vec![u] }.save(&path).unwrap();

        let reloaded = UsersConfig::load(&path).unwrap();
        let policy = reloaded
            .find("alice")
            .unwrap()
            .allowed_clients
            .as_ref()
            .expect("policy survives roundtrip");
        assert_eq!(policy.as_str(), "192.0.2.*");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn allowed_clients_empty_string_is_acl_error_not_ktav_syntax() {
        // `key::` — ktav-маркер литеральной пустой строки: она доходит до
        // AllowedClients::from_str, и ошибка — именно ACL-причина
        // («invalid `allowed_clients` token … list is empty»), а не
        // синтаксическая ошибка ktav. Различаем по подстрокам причины.
        let raw = r#"
name: alice
hash: $argon2id$v=19$m=5120,t=2,p=1$salt$hash
allowed_clients::
"#;
        let error = ktav::from_str::<User>(raw).unwrap_err().to_string();
        assert!(
            error.contains("allowed_clients") && error.contains("list is empty"),
            "ожидалась ACL-ошибка пустого списка, получено: {error}"
        );

        // Невалидный токен — тоже ACL-ошибка с причиной токена.
        let bad = r#"
name: alice
hash: $argon2id$v=19$m=5120,t=2,p=1$salt$hash
allowed_clients: 192.168.1*
"#;
        let error = ktav::from_str::<User>(bad).unwrap_err().to_string();
        assert!(
            error.contains("allowed_clients"),
            "ожидалась ACL-ошибка токена, получено: {error}"
        );
    }

    #[test]
    fn resolve_path_uses_config_dir_and_stem() {
        let p = UsersConfig::resolve_path(Path::new("/etc/tor-socks5.ktav"));
        assert_eq!(
            p.file_name().unwrap().to_string_lossy(),
            "tor-socks5.users.ktav"
        );
        assert_eq!(
            p.parent().unwrap().to_string_lossy().replace('\\', "/"),
            "/etc"
        );
    }

    #[test]
    fn resolve_configured_path_anchors_relative_overrides_and_keeps_absolute_paths() {
        assert_eq!(
            UsersConfig::resolve_configured_path(Path::new("/etc/node.ktav"), ""),
            PathBuf::from("/etc/node.users.ktav")
        );
        assert_eq!(
            UsersConfig::resolve_configured_path(Path::new("/etc/node.ktav"), "users/custom.ktav"),
            PathBuf::from("/etc/users/custom.ktav")
        );
        assert_eq!(
            UsersConfig::resolve_configured_path(
                Path::new("/etc/node.ktav"),
                "/var/lib/custom.ktav"
            ),
            PathBuf::from("/var/lib/custom.ktav")
        );
    }

    #[test]
    fn missing_file_loads_as_empty_registry() {
        let dir = tmp_dir();
        let cfg = UsersConfig::load(&dir.join("nope.ktav")).unwrap();
        assert!(cfg.users.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn socks5_overrides_omitted_disabled_and_endpoint_survive_registry_save_load() {
        use client_acl::{PoolOverride, Socks5Endpoint};

        let dir = tmp_dir();
        let path = dir.join("users-socks5.ktav");
        fs::write(
            &path,
            format!(
                "users: [\n    {{\n        name: legacy\n        hash: {LEGACY_HASH}\n    }}\n]\n"
            ),
        )
        .unwrap();
        let legacy = UsersConfig::load(&path).unwrap();
        assert!(legacy.find("legacy").unwrap().pre_proxies.is_none());
        assert!(legacy.find("legacy").unwrap().post_proxies.is_none());
        assert!(legacy.find("missing").is_none());

        let mut legacy = legacy;
        let legacy_user = legacy.find_mut("legacy").unwrap();
        legacy_user.pre_proxies = Some(PoolOverride::Disabled);
        legacy_user.post_proxies = Some(PoolOverride::Pool(
            "[2001:db8::5]:1081|user:pass"
                .parse::<Socks5Endpoint>()
                .unwrap()
                .into(),
        ));
        legacy.save(&path).unwrap();

        let loaded = UsersConfig::load(&path).unwrap();
        let user = loaded.find("legacy").unwrap();
        assert_eq!(user.pre_proxies, Some(PoolOverride::Disabled));
        let Some(PoolOverride::Pool(pool)) = &user.post_proxies else {
            panic!("post proxy pool must survive registry persistence");
        };
        let endpoint = &pool.members()[0];
        assert_eq!(endpoint.address().to_string(), "[2001:db8::5]:1081");
        assert_eq!(endpoint.credentials(), Some(("user", "pass")));
        assert!(loaded.find("other").is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_then_load_roundtrip() {
        let dir = tmp_dir();
        let path = dir.join("users.ktav");
        let cfg = UsersConfig {
            users: vec![user("alice", true), user("bob", false)],
        };
        cfg.save(&path).unwrap();

        let reloaded = UsersConfig::load(&path).unwrap();
        assert_eq!(reloaded.users.len(), 2);
        assert_eq!(reloaded.users[0].name, "alice");
        assert!(reloaded.users[0].is_enabled);
        assert_eq!(reloaded.users[1].name, "bob");
        assert!(!reloaded.users[1].is_enabled);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn writer_mutation_preserves_allowed_clients_through_save_load() {
        // Существующий writer (password/onion/enabled) через find_mut НЕ
        // теряет allowed_clients остальных/той же записи: реальный
        // UsersConfig roundtrip, не derive-clone в памяти.
        let dir = tmp_dir();
        let path = dir.join("users-writer-acl.ktav");
        let mut alice = user("alice", true);
        alice.allowed_clients = Some("192.0.2.*".parse().expect("valid allow-list"));
        UsersConfig {
            users: vec![alice, user("bob", true)],
        }
        .save(&path)
        .unwrap();

        // CLI-стиль правки: смена hash/onion/enabled через find_mut.
        let mut cfg = UsersConfig::load(&path).unwrap();
        cfg.find_mut("alice").unwrap().allowed_onion = true;
        cfg.find_mut("alice").unwrap().is_enabled = false;
        cfg.find_mut("alice").unwrap().hash =
            format!("$argon2id$v=19$m=5120,t=2,p=1$BBBBBBBBBBBBBBBBBBBBBA${HASH43}");
        cfg.save(&path).unwrap();

        let reloaded = UsersConfig::load(&path).unwrap();
        let alice = reloaded.find("alice").unwrap();
        assert!(alice.allowed_onion);
        assert_eq!(
            alice
                .allowed_clients
                .as_ref()
                .expect("ACL alice на месте")
                .as_str(),
            "192.0.2.*"
        );
        assert!(!alice.is_enabled);
        assert_eq!(
            alice.hash,
            format!("$argon2id$v=19$m=5120,t=2,p=1$BBBBBBBBBBBBBBBBBBBBBA${HASH43}")
        );
        let bob = reloaded.find("bob").unwrap();
        assert!(bob.is_enabled);
        assert!(bob.allowed_clients.is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn find_returns_match_or_none() {
        let cfg = UsersConfig {
            users: vec![user("alice", true), user("bob", true)],
        };
        assert!(cfg.find("alice").is_some());
        assert!(cfg.find("nobody").is_none());
    }

    #[test]
    fn save_overwrites_existing_file_atomically() {
        let dir = tmp_dir();
        let path = dir.join("users.ktav");

        UsersConfig {
            users: vec![user("alice", true)],
        }
        .save(&path)
        .unwrap();

        UsersConfig {
            users: vec![user("bob", true)],
        }
        .save(&path)
        .unwrap();

        let reloaded = UsersConfig::load(&path).unwrap();
        assert_eq!(reloaded.users.len(), 1);
        assert_eq!(reloaded.users[0].name, "bob");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn save_concurrent_calls_all_succeed_and_leave_no_temp_files() {
        let dir = tmp_dir();
        let path = dir.join("users.ktav");

        let handles: Vec<_> = (0..8)
            .map(|i| {
                let path = path.clone();
                std::thread::spawn(move || {
                    UsersConfig {
                        users: vec![user(&format!("t{i}"), true)],
                    }
                    .save(&path)
                })
            })
            .collect();
        for h in handles {
            h.join().unwrap().expect("every concurrent save succeeds");
        }

        let loaded = UsersConfig::load(&path).unwrap();
        assert_eq!(loaded.users.len(), 1, "last writer wins, file loads fine");

        // No leftover temp files.
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty(), "leftover temp files: {leftovers:?}");

        let _ = fs::remove_dir_all(&dir);
    }

    /// A registry as a person keeps it: comments on top and between records.
    /// Hashes are canonical dummy PHC strings so `load` validation passes.
    const HAND_EDITED: &str = "## Accounts of the proxy.
users: [
    {
        name: alice
        hash: $argon2id$v=19$m=5120,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        is_enabled: true
        allowed_onion: false
    }
    ## bob is the test account
    {
        name: bob
        hash: $argon2id$v=19$m=5120,t=2,p=1$CCCCCCCCCCCCCCCCCCCCCA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
        is_enabled: true
        allowed_onion: false
    }
]
";

    fn hand_edited(dir: &Path) -> PathBuf {
        let path = dir.join("users-comments.ktav");
        fs::write(&path, HAND_EDITED).unwrap();
        path
    }

    #[test]
    fn saving_an_unchanged_registry_leaves_the_file_as_it_is() {
        let dir = tmp_dir();
        let path = hand_edited(&dir);
        UsersConfig::load(&path).unwrap().save(&path).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), HAND_EDITED);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_changed_account_keeps_the_comments_of_the_file() {
        let dir = tmp_dir();
        let path = hand_edited(&dir);
        let mut cfg = UsersConfig::load(&path).unwrap();
        cfg.find_mut("alice").unwrap().is_enabled = false;
        cfg.save(&path).unwrap();

        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("## Accounts of the proxy."), "{text}");
        assert!(text.contains("## bob is the test account"), "{text}");
        let reloaded = UsersConfig::load(&path).unwrap();
        assert!(!reloaded.find("alice").unwrap().is_enabled);
        assert!(reloaded.find("bob").unwrap().is_enabled);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_changed_hash_and_flag_keep_the_comments_of_the_file() {
        let dir = tmp_dir();
        let path = hand_edited(&dir);
        let mut cfg = UsersConfig::load(&path).unwrap();
        let bob = cfg.find_mut("bob").unwrap();
        bob.hash = format!("$argon2id$v=19$m=5120,t=2,p=1$DDDDDDDDDDDDDDDDDDDDDA${HASH43}");
        bob.allowed_onion = true;
        cfg.save(&path).unwrap();

        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("## bob is the test account"), "{text}");
        let reloaded = UsersConfig::load(&path).unwrap();
        assert!(reloaded
            .find("bob")
            .unwrap()
            .hash
            .starts_with("$argon2id$v=19$m=5120,t=2,p=1$DDDDD"));
        assert!(reloaded.find("bob").unwrap().allowed_onion);
        assert!(reloaded
            .find("alice")
            .unwrap()
            .hash
            .starts_with("$argon2id$v=19$m=5120,t=2,p=1$AAAAA"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_removed_account_keeps_the_top_comment() {
        let dir = tmp_dir();
        let path = hand_edited(&dir);
        let mut cfg = UsersConfig::load(&path).unwrap();
        cfg.users.retain(|user| user.name != "alice");
        cfg.save(&path).unwrap();

        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("## Accounts of the proxy."), "{text}");
        let reloaded = UsersConfig::load(&path).unwrap();
        assert!(reloaded.find("alice").is_none());
        assert_eq!(reloaded.users.len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_added_account_is_saved_next_to_the_comments() {
        let dir = tmp_dir();
        let path = hand_edited(&dir);
        let mut cfg = UsersConfig::load(&path).unwrap();
        cfg.users.push(user("carol", true));
        cfg.save(&path).unwrap();

        let reloaded = UsersConfig::load(&path).unwrap();
        let names: Vec<&str> = reloaded.users.iter().map(|u| u.name.as_str()).collect();
        assert_eq!(names, ["alice", "bob", "carol"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_sweeps_a_stale_temp_left_by_a_dead_writer() {
        let dir = tmp_dir();
        let path = dir.join("users-stale.ktav");
        // Canonical temp name with no companion lock: its owner provably
        // died, so the very first load must sweep it away.
        let stale = dir.join(persist_lock::temp_file_name(
            path.file_name().unwrap().to_str().unwrap(),
            4_000_000_000,
            7,
        ));
        fs::write(&stale, b"half-written").unwrap();
        // The orphan companion lock a dead writer leaves behind when it got
        // as far as the rename (or died before unlinking it): swept too.
        let lock = stale.with_file_name(format!(
            "{}.lock",
            stale.file_name().unwrap().to_string_lossy()
        ));
        fs::write(&lock, "").unwrap();
        assert!(stale.exists() && lock.exists());

        UsersConfig::load(&path).unwrap();
        assert!(!stale.exists(), "stale temp must be swept on load");
        assert!(!lock.exists(), "orphan companion lock must be swept too");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_leaves_a_live_writers_temp_alone() {
        let dir = tmp_dir();
        let path = dir.join("users-live.ktav");
        let mut guard = persist_lock::TempFileGuard::create(&path, 1).expect("guard created");
        guard.write_all(b"users: []\n").expect("payload written");

        // The guard holds the companion lock: a concurrent reader's cleanup
        // must not touch the temp, and the load itself must succeed.
        UsersConfig::load(&path).unwrap();
        assert!(guard.temp_path().exists(), "live temp must survive a load");

        // Publish: the reader now sees the real file.
        guard.finish().expect("publish");
        let loaded = UsersConfig::load(&path).unwrap();
        assert!(loaded.users.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn saved_users_file_has_owner_only_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmp_dir();
        let path = dir.join("users-perm.ktav");
        UsersConfig {
            users: vec![user("alice", true)],
        }
        .save(&path)
        .unwrap();
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600, "users file must be owner-only");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_file_that_is_not_a_registry_is_replaced_by_the_saved_one() {
        let dir = tmp_dir();
        let path = dir.join("users-broken.ktav");
        fs::write(
            &path,
            "users: [
",
        )
        .unwrap();
        UsersConfig {
            users: vec![user("alice", true)],
        }
        .save(&path)
        .unwrap();
        assert_eq!(UsersConfig::load(&path).unwrap().users.len(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validate_name_accepts_normal_names_and_rejects_bad_ones() {
        assert!(validate_name("alice").is_ok());
        assert!(validate_name("user-1_2").is_ok());
        // Whitespace is not in the documented ban list (docs/guide/auth.md:
        // "1–255 UTF-8 bytes with no colon and no control characters").
        assert!(validate_name("a b").is_ok(), "space is allowed");
        assert!(validate_name("").is_err(), "empty name");
        assert!(validate_name("a\tb").is_err(), "control char");
        assert!(validate_name("a:b").is_err(), "colon");
        assert!(validate_name(&"x".repeat(255)).is_ok(), "255 bytes is fine");
        assert!(validate_name(&"x".repeat(256)).is_err(), "too long");
    }

    #[test]
    fn validate_accepts_legacy_and_new_hashes_and_rejects_malformed() {
        // Legacy m=5120 and new m=19456, both canonical t=2,p=1.
        let legacy = User {
            hash: LEGACY_HASH.into(),
            ..user("alice", true)
        };
        let new = User {
            hash: format!("$argon2id$v=19$m=19456,t=2,p=1${SALT22}${HASH43}"),
            ..user("alice", true)
        };
        UsersConfig {
            users: vec![legacy],
        }
        .validate()
        .unwrap();
        UsersConfig { users: vec![new] }.validate().unwrap();

        let bad_hash = User {
            hash: "not-a-phc".into(),
            ..user("alice", true)
        };
        let err = UsersConfig {
            users: vec![bad_hash],
        }
        .validate()
        .unwrap_err();
        assert!(format!("{err:#}").contains("invalid hash"));

        let bad_name = User {
            name: "bad:name".into(),
            ..user("bad:name", true)
        };
        let err = UsersConfig {
            users: vec![bad_name],
        }
        .validate()
        .unwrap_err();
        assert!(format!("{err:#}").contains("invalid name"));
    }

    #[test]
    fn validate_rejects_duplicate_names() {
        let err = UsersConfig {
            users: vec![user("alice", true), user("alice", false)],
        }
        .validate()
        .unwrap_err();
        assert!(format!("{err:#}").contains("duplicate user name"));
    }

    #[test]
    fn load_rejects_a_file_with_a_malformed_hash() {
        let dir = tmp_dir();
        let path = dir.join("users-bad-hash.ktav");
        // Built via `save` so the fixture carries every required field.
        UsersConfig {
            users: vec![User {
                hash: "garbage".into(),
                ..user("alice", true)
            }],
        }
        .save(&path)
        .unwrap();
        let err = UsersConfig::load(&path).unwrap_err();
        let rendered = format!("{err:#}");
        assert!(
            rendered.contains("validating users file") && rendered.contains("invalid hash"),
            "{rendered}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validate_and_load_accept_the_init_sentinel() {
        // A TOFU account stores the literal `init` sentinel, not
        // a PHC string; validation and a full load must accept it as-is.
        let tofu = User {
            hash: crate::state::INIT_SENTINEL.into(),
            ..user("alice", true)
        };
        UsersConfig { users: vec![tofu] }.validate().unwrap();

        let dir = tmp_dir();
        let path = dir.join("users-init.ktav");
        UsersConfig {
            users: vec![User {
                hash: crate::state::INIT_SENTINEL.into(),
                ..user("alice", true)
            }],
        }
        .save(&path)
        .unwrap();
        let cfg = UsersConfig::load(&path).unwrap();
        assert_eq!(cfg.find("alice").unwrap().hash, "init");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_accepts_canonical_legacy_and_new_param_hashes() {
        let dir = tmp_dir();
        let path = dir.join("users-params.ktav");
        fs::write(
            &path,
            format!(
                "users: [\n    {{\n        name: legacy\n        hash: {LEGACY_HASH}\n    }}\n    {{\n        name: modern\n        hash: $argon2id$v=19$m=19456,t=2,p=1${SALT22}${HASH43}\n    }}\n]\n"
            ),
        )
        .unwrap();
        let cfg = UsersConfig::load(&path).unwrap();
        assert_eq!(cfg.users.len(), 2);
        let _ = fs::remove_dir_all(&dir);
    }
}
