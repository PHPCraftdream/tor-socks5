//! Onion command cores: `new`, `list`, `show`, `export`, `import`, `remove`.
//!
//! The services live in the onion services file next to the main config
//! (`<stem>.onion.ktav`): this is where `new` and `import` record a service
//! with its key and address and where `list`, `show`, `export` and `remove`
//! read and change it. Nothing here starts Tor or opens the network, prints
//! or prompts: formatting, `--force`/`--yes` confirmations and port-string
//! parsing stay with the application. The Arti keystore is only a copy that
//! a launch refreshes from the file; the operations that change a service
//! still take its lock, so they refuse while the server runs (the server
//! writes the same file).

use std::path::Path;

use anyhow::Context as _;
use proxy_config::{Config, IdentityKey, OnionServiceEntry, OnionServicePort};
use tor_hscrypto::pk::HsIdKeypair;
use tor_llcrypto::pk::ed25519::ExpandedKeypair;
use tor_persist::hsnickname::HsNickname;
use zeroize::Zeroizing;

use super::store::{self, CleanupPending, KeysError};

/// Circuit length a new entry starts with (the config default).
const DEFAULT_CIRCUIT_HOPS: u8 = 4;

/// What a creation operation recorded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recorded {
    /// The service's `.onion` address.
    pub address: String,
    /// Whether the service ended up with ports and thus enabled.
    pub ports_enabled: bool,
}

/// Where a new identity key comes from.
pub enum NewIdentity<'a> {
    /// A fresh random key: [`crate::address::generate`].
    Random,
    /// A key the caller provides: the closure is invoked before the keystore
    /// lock is taken (it may run minutes for a vanity search) and may print
    /// progress (this is how a CLI keeps its vanity-search output alive
    /// during the search).
    Supplied(&'a mut dyn FnMut() -> anyhow::Result<crate::address::Keypair>),
}

/// The bridge group a service is created in: the `bridge_group` name of the
/// onion services file and, when stated, its `bridges` count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupSpec {
    name: String,
    bridges: Option<u8>,
}

impl GroupSpec {
    /// A group named `name` whose client uses `bridges` bridges (`None`: the
    /// count the file states, `2` for a new service).
    ///
    /// Both values go through [`proxy_config::check_group_args`], the check
    /// the onion services file itself is read with, so a CLI flag and a value
    /// typed into the file cannot diverge.
    pub fn new(name: &str, bridges: Option<u8>) -> Result<Self, KeysError> {
        Self::from_flags(Some(name), bridges)
            .map(|spec| spec.unwrap_or_else(|| unreachable!("a group name was given")))
    }

    /// The `bridge_group`/`bridges` pair as stated: `None` when no group is
    /// named, an error when the pair is refused (`bridges` without a group
    /// included).
    pub fn from_flags(group: Option<&str>, bridges: Option<u8>) -> Result<Option<Self>, KeysError> {
        proxy_config::check_group_args(group, bridges).map_err(|error| {
            KeysError::InvalidBridgeGroup {
                field: error.field,
                reason: error.reason,
            }
        })?;
        Ok(group.map(|name| Self {
            name: name.to_owned(),
            bridges,
        }))
    }

    /// The group name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The bridge count, when the caller stated one.
    pub fn bridges(&self) -> Option<u8> {
        self.bridges
    }
}

/// Reject a nickname that aliases an existing config entry under ASCII
/// case-insensitive filesystem semantics. Do this before identity generation,
/// key import, or any keystore/config write, including forced replacement.
fn reject_case_alias(config_path: &Path, nick: &HsNickname) -> Result<(), KeysError> {
    let name = nick.to_string();
    if let Some(existing) = Config::read_onion_services(config_path)?
        .into_iter()
        .find(|entry| entry.nickname.eq_ignore_ascii_case(&name) && entry.nickname != name)
    {
        return Err(anyhow::anyhow!(
            "nickname {name:?} differs from existing nickname {:?} only in case",
            existing.nickname
        )
        .into());
    }
    Ok(())
}

/// Whether `nick` already has an identity: a key in the onion services file,
/// or a keypair left in the keystore by an older version.
///
/// The keystore check does not create the keystore: when the directory does
/// not exist yet there is no identity to find, and the check leaves it that
/// way.
pub fn identity_exists(
    config_path: &Path,
    keystore_dir: &Path,
    nick: &HsNickname,
) -> Result<bool, KeysError> {
    let in_file = Config::read_onion_services(config_path)?
        .iter()
        .any(|entry| entry.nickname == nick.to_string() && entry.key.is_some());
    let in_keystore = keystore_dir.is_dir() && {
        let keymgr = store::open(keystore_dir)?;
        store::exists(&keymgr, nick)?
    };
    Ok(in_file || in_keystore)
}

/// Create a new onion service: a fresh identity key, its address and the
/// given ports recorded in the onion services file (updating the entry when
/// it already exists).
///
/// `ports`, when given, replace the service's ports and enable it; without
/// them a new service is created disabled and an existing one keeps its
/// ports. `force` replaces an existing identity (the old address is lost).
/// The keystore copy of the key is dropped: the file is the source, and the
/// next launch writes the key it holds back into the keystore.
///
/// The identity (possibly a minutes-long vanity search) is generated BEFORE
/// the keystore lock is taken; the replace check runs both before it and
/// again under the lock.
pub fn create_service(
    config_path: &Path,
    keystore_dir: &Path,
    nick: &str,
    ports: Option<Vec<OnionServicePort>>,
    force: bool,
    identity: NewIdentity,
) -> Result<Recorded, KeysError> {
    create_service_with_group(
        config_path,
        keystore_dir,
        nick,
        ports,
        force,
        identity,
        None,
    )
}

/// [`create_service`] with a bridge group: `group`, when given, sets the
/// entry's `bridge_group` (and `bridges`, when the caller stated a count).
/// Without a group the entry's group fields are left untouched, so a forced
/// replacement keeps the group the service was already in.
pub fn create_service_with_group(
    config_path: &Path,
    keystore_dir: &Path,
    nick: &str,
    ports: Option<Vec<OnionServicePort>>,
    force: bool,
    identity: NewIdentity,
    group: Option<&GroupSpec>,
) -> Result<Recorded, KeysError> {
    let nick = store::nickname(nick)?;
    reject_case_alias(config_path, &nick)?;
    if identity_exists(config_path, keystore_dir, &nick)? && !force {
        return Err(KeysError::IdentityExists(nick.to_string()));
    }
    let generated = match identity {
        NewIdentity::Random => crate::address::generate(),
        NewIdentity::Supplied(source) => source()?,
    };
    let key = hs_keypair(&generated)?;
    // Only the short tail runs under the lock: re-check under it, then
    // compute and record.
    let _lock = store::lock(keystore_dir)?;
    reject_case_alias(config_path, &nick)?;
    if identity_exists(config_path, keystore_dir, &nick)? && !force {
        return Err(KeysError::IdentityExists(nick.to_string()));
    }
    let address = store::address_of(&key);
    let bytes = store::identity_file_bytes(key, &nick, keystore_dir)?;
    let ports_enabled = record_identity(
        config_path,
        keystore_dir,
        &nick,
        &bytes,
        &address,
        ports,
        group,
    )?;
    Ok(Recorded {
        address,
        ports_enabled,
    })
}

/// All the onion services of the file (an empty list when there is no file).
pub fn list_services(config_path: &Path) -> Result<Vec<OnionServiceEntry>, KeysError> {
    Ok(Config::read_onion_services(config_path)?)
}

/// The entry of `nick`, or [`KeysError::NotFound`].
pub fn show_service(config_path: &Path, nick: &str) -> Result<OnionServiceEntry, KeysError> {
    let nick = store::nickname(nick)?;
    list_services(config_path)?
        .into_iter()
        .find(|entry| entry.nickname == nick.to_string())
        .ok_or_else(|| KeysError::NotFound(nick.to_string()))
}

/// Export a service's identity key to a portable file.
///
/// The key file's own bytes ARE the portable format: the Arti native
/// keystore stores the identity as an OpenSSH-format file with the custom
/// ed25519-expanded algorithm, which `import` (and arti itself) parse back
/// through the same keystore code. `force` allows overwriting `out`.
pub fn export_identity(
    config_path: &Path,
    nick: &str,
    out: &Path,
    force: bool,
) -> Result<(), KeysError> {
    let nick = store::nickname(nick)?;
    let service = show_service(config_path, nick.as_ref())?;
    let Some(key) = service.key else {
        return Err(KeysError::NoKey(nick.to_string()));
    };
    // No exists() pre-check: `write_secret_file` refuses an existing path
    // atomically (dangling symlinks included) unless `force`.
    let bytes = store::decode_key(key.as_str())?;
    store::write_secret_file(out, &bytes, force)?;
    Ok(())
}

/// Import an identity key from an exported file into the onion services
/// file, registering it under `nick`.
///
/// Like [`create_service`]: `ports` replace and enable, `force` replaces.
/// The service ends up enabled when ports were given, or when it already
/// has non-empty ports in the file.
pub fn import_identity(
    config_path: &Path,
    keystore_dir: &Path,
    nick: &str,
    file: &Path,
    ports: Option<Vec<OnionServicePort>>,
    force: bool,
) -> Result<Recorded, KeysError> {
    import_identity_with_group(config_path, keystore_dir, nick, file, ports, force, None)
}

/// [`import_identity`] with a bridge group; `group` works as in
/// [`create_service_with_group`].
pub fn import_identity_with_group(
    config_path: &Path,
    keystore_dir: &Path,
    nick: &str,
    file: &Path,
    ports: Option<Vec<OnionServicePort>>,
    force: bool,
    group: Option<&GroupSpec>,
) -> Result<Recorded, KeysError> {
    let nick = store::nickname(nick)?;
    reject_case_alias(config_path, &nick)?;
    let bytes =
        Zeroizing::new(std::fs::read(file).with_context(|| format!("reading {}", file.display()))?);
    let key = store::parse_identity_file(&bytes, &nick, keystore_dir)?;
    let _lock = store::lock(keystore_dir)?;
    reject_case_alias(config_path, &nick)?;
    if identity_exists(config_path, keystore_dir, &nick)? && !force {
        return Err(KeysError::IdentityExists(nick.to_string()));
    }
    let address = store::address_of(&key);
    let ports_enabled = record_identity(
        config_path,
        keystore_dir,
        &nick,
        &bytes,
        &address,
        ports,
        group,
    )?;
    Ok(Recorded {
        address,
        ports_enabled,
    })
}

/// What `onion remove` erases for a nickname: the entry of the onion services
/// file (when one is left) and every keystore copy under the name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemovalTarget {
    /// Whether the onion services file still holds an entry under this name.
    pub had_entry: bool,
    /// Every distinct `.onion` address the removal destroys: the entry's
    /// address first, then the process keystore's copy, then the bridge
    /// groups'. Empty only when an entry exists without any key or address.
    pub addresses: Vec<String>,
}

impl RemovalTarget {
    /// The first address that would be destroyed (the entry's, when there is
    /// one), if any.
    pub fn address(&self) -> Option<&str> {
        self.addresses.first().map(String::as_str)
    }
}

/// What [`remove_service`] would erase for `nick`, without changing anything.
/// Lists every address the removal would destroy, so a confirmation can cover
/// them all. [`KeysError::NotFound`] when there is neither an entry nor a key
/// copy.
pub fn removal_target(
    config_path: &Path,
    keystore_dir: &Path,
    nick: &str,
) -> Result<RemovalTarget, KeysError> {
    let nick = store::nickname(nick)?;
    let name = nick.to_string();
    let services = Config::read_onion_services(config_path)?;
    let addresses = removal_addresses(keystore_dir, &nick, &services)?;
    let had_entry = services.iter().any(|entry| entry.nickname == name);
    if !had_entry && addresses.is_empty() {
        return Err(KeysError::NotFound(name));
    }
    Ok(RemovalTarget {
        had_entry,
        addresses,
    })
}

/// Delete a service with its key from the onion services file and drop the
/// keystore copies; without an entry in the file, erase the key copies left
/// in the keystores instead (irreversible for the identity unless it was
/// exported first). Confirmation (`--yes`) is the application's concern.
/// Returns every address the removal destroyed.
pub fn remove_service_reporting(
    config_path: &Path,
    keystore_dir: &Path,
    nick: &str,
) -> Result<RemovalTarget, KeysError> {
    let nick = store::nickname(nick)?;
    let _lock = store::lock(keystore_dir)?;
    let name = nick.to_string();
    // The full address list is read BEFORE the first mutation, and read
    // errors abort the operation with nothing changed.
    let services = Config::read_onion_services(config_path)?;
    let addresses = removal_addresses(keystore_dir, &nick, &services)?;
    let had_entry = services.iter().any(|entry| entry.nickname == name);
    if !had_entry {
        if addresses.is_empty() {
            return Err(KeysError::NotFound(name));
        }
        let process_address = store::address_if_open(keystore_dir, &nick)?;
        forget_group_keystore_copies(keystore_dir, &nick)?;
        if let Some(process_address) = process_address {
            let origin = std::fs::canonicalize(keystore_dir)
                .with_context(|| format!("canonicalizing keystore {}", keystore_dir.display()))?;
            forget_process_keystore_copy(&origin, &nick, &process_address)?;
        }
        return Ok(RemovalTarget {
            had_entry: false,
            addresses,
        });
    }
    // Remove dependent group copies first, while retaining the authoritative
    // process copy until the config commit succeeds. A failed cleanup leaves
    // the service and its key intact and can be retried.
    let expected_address = store::address_if_open(keystore_dir, &nick)?;
    let cleanup_origin = expected_address
        .as_ref()
        .map(|_| {
            std::fs::canonicalize(keystore_dir)
                .with_context(|| format!("canonicalizing keystore {}", keystore_dir.display()))
        })
        .transpose()?;
    forget_group_keystore_copies(keystore_dir, &nick)?;
    let removed = Config::update_onion_services(config_path, |services| {
        let before = services.len();
        services.retain(|entry| entry.nickname != name);
        Ok(services.len() != before)
    })?;
    if !removed {
        return Err(KeysError::NotFound(name));
    }
    if let (Some(address), Some(origin)) = (expected_address, cleanup_origin) {
        forget_process_keystore_copy(&origin, &nick, &address).map_err(|error| {
            KeysError::CommittedCleanupPending(CleanupPending::new(
                origin,
                nick.to_string(),
                address,
                error.to_string(),
            ))
        })?;
    }
    Ok(RemovalTarget {
        had_entry: true,
        addresses,
    })
}

/// Delete a service with its key from the onion services file and drop the
/// keystore copies, or erase the key copies left in the keystores when the
/// entry is already gone (irreversible for the identity unless it was
/// exported first). Confirmation (`--yes`) is the application's concern.
pub fn remove_service(
    config_path: &Path,
    keystore_dir: &Path,
    nick: &str,
) -> Result<(), KeysError> {
    remove_service_reporting(config_path, keystore_dir, nick).map(|_| ())
}

/// Every distinct `.onion` address that removing `nick` destroys: the entry's
/// address first, then the process keystore's copy, then the bridge groups'.
/// Read errors are reported, not skipped, so the confirmation can cover every
/// address before anything is mutated.
fn removal_addresses(
    keystore_dir: &Path,
    nick: &HsNickname,
    services: &[OnionServiceEntry],
) -> Result<Vec<String>, KeysError> {
    let mut addresses = Vec::new();
    let mut push = |address: String| {
        if !addresses.contains(&address) {
            addresses.push(address);
        }
    };
    if let Some(entry) = services
        .iter()
        .find(|entry| entry.nickname == nick.to_string())
    {
        if let Some(address) = &entry.address {
            push(address.clone());
        }
        // A key that does not parse names no address; the entry stays removable.
        if let Some(Ok(bytes)) = entry
            .key
            .as_ref()
            .map(|key| store::decode_key(key.as_str()))
        {
            if let Ok(keypair) = store::parse_identity_file(&bytes, nick, keystore_dir) {
                push(store::address_of(&keypair));
            }
        }
    }
    if let Some(address) = store::address_if_open(keystore_dir, nick)? {
        push(address);
    }
    for keystore in group_keystores(keystore_dir)? {
        if !group_copy_exists(&keystore, nick)?
            || store::identity_file_fallible(&keystore, nick)?.is_none()
        {
            continue;
        }
        let keymgr = store::open(&keystore)?;
        if let Some(address) = store::address(&keymgr, nick)? {
            push(address);
        }
    }
    Ok(addresses)
}

/// The keystore keypair of a generated or searched key, checked against the
/// address the generator computed.
fn hs_keypair(generated: &crate::address::Keypair) -> Result<HsIdKeypair, KeysError> {
    let expanded = ExpandedKeypair::from_secret_key_bytes(*generated.to_expanded_bytes())
        .context("invalid expanded secret key")?;
    let key = HsIdKeypair::from(expanded);
    if store::address_of(&key) != generated.address() {
        return Err(KeysError::AddressMismatch);
    }
    Ok(key)
}

/// Record `key_bytes` (a keystore key file) as the identity of `nick` and
/// drop the keystore's copy. See [`create_service`] for the ports/enabled
/// rule and [`create_service_with_group`] for `group`. Returns whether the
/// entry ended up enabled (its state as written).
fn record_identity(
    config_path: &Path,
    keystore_dir: &Path,
    nick: &HsNickname,
    key_bytes: &[u8],
    address: &str,
    ports: Option<Vec<OnionServicePort>>,
    group: Option<&GroupSpec>,
) -> Result<bool, KeysError> {
    let key = IdentityKey::new(store::encode_key(key_bytes)).map_err(anyhow::Error::msg)?;
    let name = nick.to_string();
    let address = address.to_owned();
    // Clear all group copies before committing any identity mutation, while
    // the process copy remains available until the config write succeeds.
    forget_group_keystore_copies(keystore_dir, nick)?;
    let cleanup_address = store::address_if_open(keystore_dir, nick)?;
    let cleanup_origin = cleanup_address
        .as_ref()
        .map(|_| {
            std::fs::canonicalize(keystore_dir)
                .with_context(|| format!("canonicalizing keystore {}", keystore_dir.display()))
        })
        .transpose()?;
    let ports_enabled = Config::update_onion_services(config_path, |services| {
        let service = services.iter_mut().find(|entry| entry.nickname == name);
        match service {
            Some(entry) => {
                entry.address = Some(address.clone());
                entry.key = Some(key);
                if let Some(ports) = ports {
                    entry.ports = ports;
                    entry.enabled = true;
                }
                if let Some(group) = group {
                    entry.bridge_group = Some(group.name().to_owned());
                    if group.bridges().is_some() {
                        entry.bridges = group.bridges();
                    }
                }
                Ok(entry.enabled && !entry.ports.is_empty())
            }
            None => {
                let (bridge_group, bridges) = match group {
                    Some(group) => (Some(group.name().to_owned()), group.bridges()),
                    None => (None, None),
                };
                let entry = OnionServiceEntry {
                    nickname: name,
                    enabled: ports.is_some(),
                    address: Some(address.clone()),
                    key: Some(key),
                    circuit_hops: DEFAULT_CIRCUIT_HOPS,
                    bridge_group,
                    bridges,
                    ports: ports.unwrap_or_default(),
                };
                let enabled = entry.enabled && !entry.ports.is_empty();
                services.push(entry);
                Ok(enabled)
            }
        }
    })?;
    if let (Some(origin), Some(cleanup_address)) = (cleanup_origin, cleanup_address) {
        forget_process_keystore_copy(&origin, nick, &cleanup_address).map_err(|error| {
            KeysError::CommittedCleanupPending(CleanupPending::new(
                origin,
                nick.to_string(),
                cleanup_address,
                error.to_string(),
            ))
        })?;
    }
    Ok(ports_enabled)
}

/// Retry cleanup using only the proof returned by the committed operation.
pub fn retry_committed_cleanup(
    keystore_dir: &Path,
    pending: &super::store::CleanupPending,
) -> Result<(), KeysError> {
    let nick = store::nickname(pending.nickname())?;
    let canonical_dir = std::fs::canonicalize(keystore_dir)
        .with_context(|| format!("canonicalizing keystore {}", keystore_dir.display()))?;
    if canonical_dir != pending.origin() {
        return Err(anyhow::anyhow!(
            "cleanup proof belongs to keystore {}, not {}",
            pending.origin().display(),
            canonical_dir.display()
        )
        .into());
    }
    // The caller's spelling, as every other mutation locks it.
    let _lock = store::lock(keystore_dir)?;
    forget_process_keystore_copy(pending.origin(), &nick, pending.address()).map_err(|error| {
        KeysError::CommittedCleanupPending(CleanupPending::new(
            pending.origin().to_path_buf(),
            pending.nickname().to_owned(),
            pending.address().to_owned(),
            error.to_string(),
        ))
    })
}

/// Drop only the process-store copy that matches the committed identity.
fn forget_process_keystore_copy(
    keystore_dir: &Path,
    nick: &HsNickname,
    expected_address: &str,
) -> Result<(), anyhow::Error> {
    store::remove_all_with_quarantine(keystore_dir, nick, expected_address)
}

/// Drop `nick`'s key from every `<base>/arti-data/group-*/state/keystore`
/// copy. Every group is checked before the first removal, so a broken one
/// leaves all copies in place. Must run under the process keystore lock the
/// caller holds: no per-group lock is taken (a group server refreshes its copy
/// from the file on launch, which the lock already excludes).
fn forget_group_keystore_copies(keystore_dir: &Path, nick: &HsNickname) -> Result<(), KeysError> {
    let mut copies = Vec::new();
    for keystore in group_keystores(keystore_dir)? {
        if group_copy_exists(&keystore, nick)? {
            copies.push(keystore);
        }
    }
    for keystore in copies {
        store::remove_all(&keystore, nick)?;
    }
    Ok(())
}

/// Whether a group keystore holds a directory for `nick`. Symlinked and
/// non-directory components are refused instead of being followed out of the
/// arti data directory; `store::remove_all` (a `remove_dir_all` on the
/// `hss/<nickname>` directory) must never run through one.
fn group_copy_exists(keystore: &Path, nick: &HsNickname) -> Result<bool, KeysError> {
    let Some(group_state) = keystore.parent() else {
        return Ok(false);
    };
    let hss = keystore.join("hss");
    let nick_dir = hss.join(nick.to_string());
    for path in [group_state, keystore, hss.as_path(), nick_dir.as_path()] {
        match std::fs::symlink_metadata(path) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(anyhow::anyhow!(
                    "refusing symlink in group keystore path {}",
                    path.display()
                )
                .into());
            }
            Ok(metadata) if !metadata.is_dir() => {
                return Err(anyhow::anyhow!(
                    "expected group keystore path component to be a directory: {}",
                    path.display()
                )
                .into());
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
            Err(error) => {
                return Err(anyhow::Error::new(error)
                    .context(format!("checking {}", path.display()))
                    .into());
            }
        }
    }
    Ok(true)
}

/// Keystore directories of the bridge groups beside the process keystore
/// (`<base>/arti-data/group-*/state/keystore`), sorted; empty when the
/// layout is not the standard one.
fn group_keystores(keystore_dir: &Path) -> Result<Vec<std::path::PathBuf>, KeysError> {
    if keystore_dir.file_name() != Some(std::ffi::OsStr::new("keystore")) {
        return Ok(Vec::new());
    }
    let Some(state_dir) = keystore_dir.parent() else {
        return Ok(Vec::new());
    };
    let Some(base) = state_dir.parent() else {
        return Ok(Vec::new());
    };
    if state_dir.file_name() != Some(std::ffi::OsStr::new("state"))
        || base.file_name() != Some(std::ffi::OsStr::new("arti-data"))
    {
        // Not the standard `<base>/arti-data/state/keystore` layout: there
        // are no group copies to consider.
        return Ok(Vec::new());
    }
    Ok(group_dirs(base)?
        .into_iter()
        .map(|group| group.join("state").join("keystore"))
        .collect())
}

/// Directories of `base` named `group-*`, in sorted order, errors
/// propagated; symlinked or non-directory entries are skipped.
fn group_dirs(base: &Path) -> Result<Vec<std::path::PathBuf>, KeysError> {
    let mut groups = Vec::new();
    let entries = match std::fs::read_dir(base) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(groups),
        Err(error) => {
            return Err(anyhow::Error::new(error)
                .context(format!("reading arti data directory {}", base.display()))
                .into());
        }
    };
    for entry in entries {
        let entry = entry.with_context(|| format!("reading entry in {}", base.display()))?;
        let kind = entry
            .file_type()
            .with_context(|| format!("reading type of {}", entry.path().display()))?;
        if kind.is_symlink() || !kind.is_dir() {
            continue;
        }
        if entry
            .file_name()
            .to_str()
            .is_some_and(|name| name.starts_with("group-"))
        {
            groups.push(entry.path());
        }
    }
    groups.sort();
    Ok(groups)
}
