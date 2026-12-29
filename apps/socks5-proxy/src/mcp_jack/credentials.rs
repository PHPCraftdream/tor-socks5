//! mcp-jack bootstrap and serving credentials. The operator must trust the
//! directory's ancestors and run init and serve under the same service account.

use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, ensure, Context, Result};
use mcp_jack::encoding::encode_b64url;
use mcp_jack::encryption::Encryption;
use mcp_jack::error::JackError;
use mcp_jack::server::durable_admission::SharedDurableNonceStore;
use mcp_jack::server::durable_store::DurableStoreOptions;
use mcp_jack::server::http::{HandlerBuilder, JackLayer};
use mcp_jack::server::native::{bootstrap_admin, Native, NativeOptions};
use mcp_jack::server::state::{RegistryEntry, StateStore};
use mcp_jack::server::state_file::FileState;
use mcp_jack::server::verify::VerifierBuilder;
use mcp_jack::signing::DEFAULT_WINDOW_SECONDS;
use mcp_jack::syntax::valid_name;
use mcp_jack::user_key::{IssuedClientKey, ServerSigningKey};
use zeroize::Zeroizing;

use crate::config::Config;

mod enable;
mod import;
mod recover;
pub(crate) use enable::Enable;
pub(crate) use import::import;
pub(crate) use recover::recover;

const SEED: &str = "server.seed";
const STATE: &str = "state.json";
const INVITE: &str = "admin.invite";
const NONCES: &str = "nonces.bin";
const AUDIT: &str = "audit.jsonl";
const BODY_LIMIT: usize = 1 << 20;
const INVITE_SECONDS: i64 = 900;
const MCP_JACK_HTTP_PATH: &str = "/mcp-jack";
const CALL_TIMEOUT_MS: u64 = 10_000;
/// The persistent deployment lock beside the state file. Lock files are never
/// deleted: unlinking a held lock would let a late opener lock a fresh inode
/// beside the holder.
const LOCK: &str = "state.json.lock";

fn validate(cfg: &Config) -> Result<()> {
    let mcp_jack = &cfg.mcp_jack;
    mcp_jack.validate()?;
    ensure!(
        mcp_jack.listen.ip().is_loopback() || (mcp_jack.allow_non_loopback && mcp_jack.encryption),
        "non-loopback mcp-jack requires mcp-jack.allow_non_loopback and mcp-jack.encryption"
    );
    ensure!(
        !mcp_jack.audience.trim().is_empty()
            && mcp_jack.audience.len() <= 1024
            && !mcp_jack.audience.chars().any(char::is_control),
        "invalid mcp-jack audience"
    );
    Ok(())
}

// Invalid time must be outside the SDK's admissible domain, not Unix epoch.
fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|duration| i64::try_from(duration.as_secs()).ok())
        .unwrap_or(-1)
}

fn options(cfg: &Config) -> DurableStoreOptions {
    DurableStoreOptions::new(&cfg.mcp_jack.audience, DEFAULT_WINDOW_SECONDS)
}

fn check_file(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path).with_context(|| {
        format!(
            "missing or inaccessible mcp-jack credentials file: {}",
            path.display()
        )
    })?;
    ensure!(metadata.is_file(), "not a regular file: {}", path.display());
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            metadata.mode() & 0o7777 == 0o600 && metadata.nlink() == 1,
            "mcp-jack credentials file must be private (0600) and unlinked elsewhere: {}",
            path.display()
        );
    }
    Ok(())
}

// FileState and the nonce store replace files via same-directory renames.
// Protect the directory *before* creating any secret and verify inheritance
// on subsequent starts. Pass the path as data, never PowerShell source.
#[cfg(windows)]
fn windows_permissions(dir: &Path, initialize: bool) -> Result<()> {
    const SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
$dir = $env:MCP_JACK_PRIVATE_DIR
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
$flags = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
if ($env:MCP_JACK_INITIALIZE -eq '1') {
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true, $false)
    # Writing the owner needs WRITE_OWNER, which a "Modify" parent does not grant.
    $owner = [IO.Directory]::GetAccessControl($dir).GetOwner([Security.Principal.SecurityIdentifier])
    if (!$sid.Equals($owner)) { $acl.SetOwner($sid) }
    $rule = [Security.AccessControl.FileSystemAccessRule]::new($sid, 'FullControl', $flags, 'None', 'Allow')
    $acl.AddAccessRule($rule)
    [IO.Directory]::SetAccessControl($dir, $acl)
}
function Check-Access($acl, $directory) {
    # Elevated tokens can create files owned by BUILTIN\Administrators.
    # This exception never grants that group an ACE or directory ownership.
    $owner = $acl.GetOwner([Security.Principal.SecurityIdentifier])
    if (!$sid.Equals($owner) -and ($directory -or
        !$owner.IsWellKnown([Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid))) {
        throw 'owner'
    }
    $rules = $acl.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier])
    if ($rules.Count -ne 1) { throw 'unexpected access rules' }
    $rule = $rules[0]
    if (!$sid.Equals($rule.IdentityReference) -or $rule.AccessControlType -ne 'Allow' -or
        $rule.FileSystemRights -ne 'FullControl') { throw 'not private' }
    if ($directory -and (!$acl.AreAccessRulesProtected -or $rule.InheritanceFlags -ne $flags -or
        $rule.PropagationFlags -ne 'None')) { throw 'inheritance' }
}
Check-Access ([IO.Directory]::GetAccessControl($dir)) $true
foreach ($file in [IO.Directory]::EnumerateFileSystemEntries($dir)) {
    $attributes = [IO.File]::GetAttributes($file)
    if ($attributes -band [IO.FileAttributes]'ReparsePoint, Directory') { throw 'not a regular file' }
    Check-Access ([IO.File]::GetAccessControl($file)) $false
}
"#;
    let root = std::env::var_os("SystemRoot").context("missing SystemRoot")?;
    let executable = PathBuf::from(root).join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    ensure!(executable.is_absolute(), "invalid SystemRoot");
    let status = std::process::Command::new(executable)
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            SCRIPT,
        ])
        .env("MCP_JACK_PRIVATE_DIR", dir)
        .env("MCP_JACK_INITIALIZE", if initialize { "1" } else { "0" })
        .status()
        .context("cannot check mcp-jack directory ACL")?;
    ensure!(
        status.success(),
        "mcp-jack directory requires an owner-only ACL"
    );
    Ok(())
}

fn directory(cfg: &Config, initialize: bool) -> Result<PathBuf> {
    validate(cfg)?;
    let dir = std::path::absolute(cfg.mcp_jack_dir())?;
    if initialize {
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.recursive(true).create(&dir)?;
    }
    let metadata =
        fs::symlink_metadata(&dir).context("mcp-jack directory missing; run mcp-jack init")?;
    ensure!(
        metadata.is_dir(),
        "mcp-jack directory must be a real directory"
    );
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        ensure!(
            metadata.file_attributes() & 0x400 == 0,
            "mcp-jack directory is a reparse point"
        );
    }
    if initialize {
        // The deployment lock file is permanent, so it may pre-date this run.
        let occupied = fs::read_dir(&dir)?
            .filter_map(|entry| entry.ok())
            .any(|entry| entry.file_name() != OsStr::new(LOCK));
        ensure!(
            !occupied,
            "mcp-jack directory already initialized or not empty; refusing to overwrite"
        );
    }
    #[cfg(windows)]
    windows_permissions(&dir, initialize)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            metadata.permissions().mode() & 0o7777 == 0o700,
            "mcp-jack directory must be private (0700)"
        );
    }
    // The SDK requires normalized absolute paths. Windows PowerShell uses
    // ordinary drive paths, not canonicalize's verbatim namespace.
    #[cfg(unix)]
    let dir = dir.canonicalize()?;
    Ok(dir)
}

fn create_private(path: &Path) -> Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options
        .open(path)
        .with_context(|| format!("create {}", path.display()))
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = create_private(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn read_key(dir: &Path) -> Result<ServerSigningKey> {
    let path = dir.join(SEED);
    check_file(&path)?;
    let mut file = File::open(path)?;
    ensure!(file.metadata()?.len() == 32, "invalid mcp-jack seed length");
    let mut seed = Zeroizing::new([0u8; 32]);
    file.read_exact(&mut seed[..])?;
    Ok(ServerSigningKey::from_seed(&seed[..])?)
}

/// Exclusively claims the deployment: a serving process holds it for its
/// whole epoch and each local management command holds it for one state
/// read/update, so neither can interleave with the other. The lock file is a
/// permanent regular file in the verified private directory; this module is
/// compiled only off-Android, where the std advisory locks it relies on fail
/// silently (see the workspace clippy.toml).
fn deployment_lock(dir: &Path) -> Result<File> {
    let path = dir.join(LOCK);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let file = match options.open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            let existing =
                fs::symlink_metadata(&path).with_context(|| format!("stat {}", path.display()))?;
            ensure!(
                existing.is_file(),
                "the mcp-jack deployment lock must be a regular file: {}",
                path.display()
            );
            OpenOptions::new()
                .write(true)
                .open(&path)
                .with_context(|| format!("open {}", path.display()))?
        }
        Err(error) => {
            return Err(error).with_context(|| format!("create {}", path.display()));
        }
    };
    persist_lock::file_lock::try_lock(&file).map_err(|error| {
        anyhow!(
            "another mcp-jack process holds the deployment lock {}: {error}; \
             stop it before managing credentials",
            path.display()
        )
    })?;
    Ok(file)
}

/// Refuses while an owner marker of the durable nonce store or of a state
/// bootstrap exists. Markers are only ever observed through
/// `symlink_metadata` — never opened, faked or cleared here, so a
/// marker-shaped symlink refuses exactly like the real marker. A crash
/// leaves the nonce marker in place by design and the deployment stays
/// fail-closed until the operator investigates.
fn refuse_owner_markers(dir: &Path) -> Result<()> {
    for name in [format!("{NONCES}.owner"), format!("{STATE}.owner")] {
        let marker = dir.join(&name);
        match fs::symlink_metadata(&marker) {
            Ok(_) => anyhow::bail!(
                "owner marker {} exists; a process owns this deployment or a \
                 previous one did not close cleanly; in that case start the \
                 proxy once, it recovers by itself",
                marker.display()
            ),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("stat {}", marker.display()));
            }
        }
    }
    Ok(())
}

pub(crate) fn init(cfg: &Config) -> Result<()> {
    init_with_clock(cfg, now)
}

fn init_with_clock(cfg: &Config, clock: fn() -> i64) -> Result<()> {
    let (dir, key) = create(cfg, clock)?;
    let mut out = io::stdout().lock();
    client_info(cfg, &key, &mut out)?;
    writeln!(
        out,
        "One-time admin invite (valid for 15 minutes): {}",
        dir.join(INVITE).display()
    )?;
    Ok(())
}

/// Creates the private directory with the server key, the registry and an
/// administrator invite.
fn create(cfg: &Config, clock: fn() -> i64) -> Result<(PathBuf, ServerSigningKey)> {
    let dir = directory(cfg, true)?;
    // Serialize against a concurrent credential command; a second init
    // refuses instead of waiting.
    let _lock = deployment_lock(&dir)?;
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(&mut seed[..])
        .map_err(|e| anyhow!("mcp-jack seed generation failed: {e}"))?;
    let key = ServerSigningKey::from_seed(&seed[..])?;
    // Claim this deployment exclusively. Never reset partial state or infer
    // that a missing nonce file means an existing server has never run.
    SharedDurableNonceStore::initialize_unused(&dir.join(NONCES), &options(cfg), Box::new(clock))
        .map_err(|e| anyhow!("initialize mcp-jack durable nonces: {e:?}"))?;
    write_private(&dir.join(SEED), &seed[..])?;
    let state = FileState::open(dir.join(STATE))?;
    let issued = clock();
    ensure!(issued >= 0, "invalid system clock");
    let invite = Zeroizing::new(bootstrap_admin(
        &state,
        issued,
        INVITE_SECONDS,
        NativeOptions::default(),
    )?);
    write_private(&dir.join(INVITE), invite.as_bytes())?;
    #[cfg(unix)]
    File::open(&dir)?.sync_all()?;
    Ok((dir, key))
}

fn client_info(cfg: &Config, key: &ServerSigningKey, out: &mut impl Write) -> Result<()> {
    writeln!(
        out,
        "endpoint: POST http://{}{MCP_JACK_HTTP_PATH}",
        cfg.mcp_jack.listen
    )?;
    writeln!(out, "audience: {}", cfg.mcp_jack.audience)?;
    writeln!(
        out,
        "server public key: {}",
        encode_b64url(&key.public_key())
    )?;
    writeln!(out, "server key id: {}", key.kid())?;
    writeln!(
        out,
        "encryption: {}",
        if cfg.mcp_jack.encryption {
            "required"
        } else {
            "off"
        }
    )?;
    Ok(())
}

pub(crate) fn info(cfg: &Config) -> Result<()> {
    let dir = directory(cfg, false)?;
    client_info(cfg, &read_key(&dir)?, &mut io::stdout().lock())
}

/// Generates a client key and registers it in the private state registry,
/// writing the ready client `--config` document at `out` plus its raw 32-byte
/// seed at `out.seed` (`"key_format": "raw-seed"`). Both files are created
/// directly inside the verified private directory. Refuses while another
/// process owns the deployment; never opens or modifies the nonce history.
///
/// With `url`, the address the client will use, one transfer credential is
/// written at `out` instead: it holds everything an app needs.
pub(crate) fn add(
    cfg: &Config,
    name: &str,
    out: &Path,
    admin: bool,
    url: Option<&str>,
) -> Result<()> {
    let dir = directory(cfg, false)?;
    let lock = deployment_lock(&dir)?;
    refuse_owner_markers(&dir)?;
    // The deployment must be fully bootstrapped; init claims the same lock,
    // so a concurrent bootstrap cannot interleave with this update.
    let state_path = dir.join(STATE);
    check_file(&state_path)?;
    check_file(&dir.join(NONCES))?;
    check_file(&dir.join(SEED))?;
    ensure!(valid_name(name), "invalid credential name {name:?}");
    let (client_path, seed_path) = output_paths(&dir, out)?;
    // Everything below is validated and serialized before any file is written.
    let server = read_key(&dir)?;
    let signer = IssuedClientKey::generate()
        .map_err(|e| anyhow!("credential key generation failed: {e}"))?;
    let seed = Zeroizing::new(signer.export_seed());
    let entry = RegistryEntry {
        kid: signer.kid().to_owned(),
        public_key: encode_b64url(&signer.public_key()),
        name: name.to_owned(),
        admin,
        not_before: None,
        not_after: None,
    };
    let client = match url {
        Some(url) => transfer_credential(cfg, &server, url, &seed)?,
        None => client_document(cfg, &server, &seed_path)?,
    };
    let state = FileState::open(&state_path)?;
    check_file(&state_path)?; // FileState treats missing files as empty.
    ensure!(
        !client_path.try_exists()? && !seed_path.try_exists()?,
        "credential files already exist: {}",
        client_path.display()
    );
    // Reserve and sync the file pair BEFORE registering: a crash after the
    // files exist but before the commit leaves only orphan files, never a
    // registered key whose secret was never written.
    let written = match url {
        Some(_) => write_private(&client_path, client.as_bytes()),
        None => write_pair(&client_path, &client, &seed_path, &seed[..]),
    };
    written.map_err(|error| error.context(format!("write the credential files for {name}")))?;
    register(&state, &entry).map_err(|e| {
        anyhow!(
            "register {name} in the mcp-jack registry: {e}; the client \
                 files at {} and {} are retained for inspection",
            client_path.display(),
            seed_path.display()
        )
    })?;
    drop(lock);
    // Never print the seed.
    let mut out_io = io::stdout().lock();
    writeln!(out_io, "credential name: {name}")?;
    writeln!(out_io, "credential key id: {}", signer.kid())?;
    writeln!(out_io, "credential admin: {admin}")?;
    if url.is_some() {
        writeln!(out_io, "client credential: {}", client_path.display())?;
    } else {
        writeln!(out_io, "client config: {}", client_path.display())?;
        writeln!(out_io, "client seed: {}", seed_path.display())?;
    }
    client_info(cfg, &server, &mut out_io)?;
    Ok(())
}

#[derive(serde::Deserialize)]
struct TransferCredential {
    url: String,
    aud: String,
    server_public_key: String,
    server_kid: String,
    #[serde(deserialize_with = "deserialize_zeroizing_string")]
    client_key: Zeroizing<String>,
}

#[derive(serde::Deserialize)]
struct TransferClientKey {
    #[serde(deserialize_with = "deserialize_zeroizing_string")]
    d: Zeroizing<String>,
}

fn deserialize_zeroizing_string<'de, D>(
    deserializer: D,
) -> std::result::Result<Zeroizing<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::Deserialize;
    String::deserialize(deserializer).map(Zeroizing::new)
}

/// Converts an SDK transfer credential into the local config + raw-seed pair.
/// The transfer is validated by the SDK against the identity it carries before
/// either private output file is reserved.
pub(crate) fn import_credential(input: &Path, out: &Path) -> Result<()> {
    use mcp_jack::user_key::{client::import_credential, ClientSigningKey, ExpectedIdentity};

    let (config_path, seed_path) = output_paths_private(out)?;
    let metadata = fs::symlink_metadata(input)
        .with_context(|| format!("read transfer credential {}", input.display()))?;
    ensure!(
        metadata.is_file(),
        "transfer credential is not a regular file"
    );
    ensure!(
        metadata.len() <= 64 * 1024,
        "transfer credential is too large"
    );
    let bytes = Zeroizing::new(fs::read(input).context("read transfer credential")?);
    let document: TransferCredential =
        serde_json::from_slice(&bytes).map_err(|_| anyhow!("invalid SDK transfer credential"))?;
    let TransferCredential {
        url,
        aud,
        server_public_key,
        server_kid,
        client_key,
    } = document;
    let identity = ExpectedIdentity {
        url,
        aud,
        server_public_key,
        server_kid,
    };
    let imported = import_credential(bytes.as_slice(), &identity)
        .map_err(|_| anyhow!("SDK transfer credential is invalid or inconsistent"))?;
    let expected_key_id = imported.signer.kid().to_owned();
    let client_key: TransferClientKey = serde_json::from_str(client_key.as_str())
        .map_err(|_| anyhow!("SDK transfer credential is invalid or inconsistent"))?;
    let encoded_seed = client_key.d;
    let seed = Zeroizing::new(
        mcp_jack::encoding::decode_b64url_fixed(encoded_seed.as_str(), 32)
            .map_err(|_| anyhow!("SDK transfer credential is invalid or inconsistent"))?,
    );
    let signer = ClientSigningKey::from_seed(&seed[..])
        .map_err(|_| anyhow!("SDK transfer credential is invalid or inconsistent"))?;
    ensure!(
        signer.kid() == expected_key_id,
        "SDK transfer credential is invalid or inconsistent"
    );
    ensure!(
        expected_key_id != identity.server_kid,
        "SDK transfer credential uses one key for the client and the server"
    );
    // Transfer credentials have no mode; URL validation tells us whether optional is permitted.
    let encryption = if mcp_jack::client::url::validate_base_url(&identity.url).is_ok() {
        "optional"
    } else {
        "required"
    };
    let client = Zeroizing::new(
        serde_json::to_string(&serde_json::json!({
            "version": 1,
            "endpoint": identity.url,
            "aud": identity.aud,
            "server_public_key": identity.server_public_key,
            "server_kid": identity.server_kid,
            "key_file": seed_path.display().to_string(),
            "key_format": "raw-seed",
            "call_timeout_ms": CALL_TIMEOUT_MS,
            "encryption": encryption,
        }))
        .context("serialize client config")?,
    );
    ensure!(
        !config_path.try_exists()? && !seed_path.try_exists()?,
        "credential files already exist: {}",
        config_path.display()
    );
    write_pair(&config_path, &client, &seed_path, &seed[..])?;
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "client config: {}", config_path.display())?;
    writeln!(stdout, "client seed: {}", seed_path.display())?;
    Ok(())
}

/// Adds a key under a free name.
fn register(state: &FileState, entry: &RegistryEntry) -> Result<(), JackError> {
    let name = &entry.name;
    state.update(&mut |edit| {
        if edit.key_by_name(name).is_some() {
            Err(JackError::new(
                0,
                "name_in_use",
                format!("credential {name} is already registered"),
            ))
        } else if edit.key(&entry.kid).is_some() {
            Err(JackError::new(
                0,
                "kid_registered",
                "this key is already registered",
            ))
        } else {
            edit.put_key(entry.clone());
            Ok(())
        }
    })
}

/// The rules the SDK applies before it loads the pair.
#[cfg(unix)]
fn trusted_ancestors(dir: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    unsafe extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: `geteuid` has no preconditions.
    let user = unsafe { geteuid() };
    for (depth, directory) in dir.ancestors().enumerate() {
        let metadata = fs::symlink_metadata(directory)
            .with_context(|| format!("stat {}", directory.display()))?;
        let (mode, owner) = (metadata.mode(), metadata.uid());
        ensure!(
            (owner == user || (owner == 0 && depth > 0))
                && (mode & 0o022 == 0 || (owner == 0 && mode & 0o1000 != 0)),
            "the client would refuse files here: {} must be yours or root's and closed to others",
            directory.display()
        );
    }
    Ok(())
}

/// Resolves the output pair in an existing private directory. This command
/// deliberately has no main-config input; the output parent defines its scope.
fn output_paths_private(out: &Path) -> Result<(PathBuf, PathBuf)> {
    let client = std::path::absolute(out)
        .with_context(|| format!("resolve credential output path {}", out.display()))?;
    ensure!(
        client.components().all(|component| matches!(
            component,
            Component::Prefix(_) | Component::RootDir | Component::Normal(_)
        )),
        "credential output path must be normalized (no . or ..): {}",
        client.display()
    );
    let file_name = client
        .file_name()
        .context("credential output has no file name")?
        .to_os_string();
    let parent = client.parent().context("credential output has no parent")?;
    #[cfg(unix)]
    let dir = parent
        .canonicalize()
        .with_context(|| format!("resolve {}", parent.display()))?;
    #[cfg(windows)]
    let dir = parent.to_owned();
    let metadata = fs::symlink_metadata(&dir)
        .with_context(|| format!("stat credential output directory {}", dir.display()))?;
    ensure!(
        metadata.is_dir(),
        "credential output parent is not a directory"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            metadata.permissions().mode() & 0o7777 == 0o700,
            "credential output directory must be private (0700)"
        );
        trusted_ancestors(&dir)?;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        ensure!(
            metadata.file_attributes() & 0x400 == 0,
            "credential output directory is a reparse point"
        );
        windows_permissions(&dir, false)?;
    }
    output_paths(&dir, &dir.join(file_name))
}

/// Resolves the credential pair paths: both live directly inside the verified
/// private directory, the only location with verified owner-only permissions
/// on every platform. The path must be absolute and normalized because the
/// client document stores it verbatim.
fn output_paths(dir: &Path, out: &Path) -> Result<(PathBuf, PathBuf)> {
    let client = std::path::absolute(out)
        .with_context(|| format!("resolve credential output path {}", out.display()))?;
    ensure!(
        client.components().all(|component| matches!(
            component,
            Component::Prefix(_) | Component::RootDir | Component::Normal(_)
        )),
        "credential output path must be normalized (no . or ..): {}",
        client.display()
    );
    #[cfg(windows)]
    ensure!(
        matches!(
            client.components().next(),
            Some(Component::Prefix(prefix)) if matches!(prefix.kind(), std::path::Prefix::Disk(_))
        ),
        "credential output path must be an ordinary drive path: {}",
        client.display()
    );
    let parent = client.parent().context("credential output has no parent")?;
    #[cfg(unix)]
    // Rebuild from the canonical parent so the emitted path carries no
    // symlink ancestors (the SDK requires normalized absolute paths).
    let client = {
        let file_name = client
            .file_name()
            .context("credential output has no file name")?
            .to_os_string();
        let resolved = parent
            .canonicalize()
            .with_context(|| format!("resolve {}", parent.display()))?;
        ensure!(
            resolved == dir,
            "credential files must be written directly into the private \
             mcp-jack directory {}: {}",
            dir.display(),
            client.display()
        );
        resolved.join(file_name)
    };
    #[cfg(windows)]
    {
        ensure!(
            parent == dir,
            "credential files must be written directly into the private \
             mcp-jack directory {}: {}",
            dir.display(),
            client.display()
        );
        // A ':' inside any component is an NTFS alternate data stream, not a
        // plain file; refuse it explicitly.
        for component in client.components() {
            if let Component::Normal(part) = component {
                ensure!(
                    !part.as_encoded_bytes().contains(&b':'),
                    "credential output path must not contain ':' (alternate \
                     data stream): {}",
                    client.display()
                );
            }
        }
    }
    for reserved in [SEED, STATE, NONCES, AUDIT, INVITE, LOCK] {
        ensure!(
            client.file_name().as_ref() != Some(&OsStr::new(reserved)),
            "reserved file name: {reserved}"
        );
    }
    ensure!(
        !client.to_string_lossy().ends_with(".owner"),
        "reserved owner marker name"
    );
    let mut seed = client.as_os_str().to_os_string();
    seed.push(".seed");
    let seed = PathBuf::from(seed);
    // The SDK's config path parser requires UTF-8 within 4096 bytes; a
    // lossy string would silently corrupt the emitted document.
    for path in [&client, &seed] {
        let text = path
            .to_str()
            .with_context(|| format!("credential output path must be UTF-8: {}", path.display()))?;
        ensure!(
            text.len() <= 4096,
            "credential output path must be at most 4096 bytes: {}",
            path.display()
        );
    }
    Ok((client, seed))
}

/// The client `--config` document: a concrete endpoint, the pinned server
/// key and a raw-seed reference to the seed file.
fn client_document(
    cfg: &Config,
    server: &ServerSigningKey,
    seed_path: &Path,
) -> Result<Zeroizing<String>> {
    let listen = cfg.mcp_jack.listen;
    ensure!(
        !listen.ip().is_unspecified(),
        "the mcp-jack listen address must be concrete for a client document, got {listen}"
    );
    serde_json::to_string(&serde_json::json!({
        "version": 1,
        "endpoint": format!("http://{listen}{MCP_JACK_HTTP_PATH}"),
        "aud": cfg.mcp_jack.audience,
        "server_public_key": encode_b64url(&server.public_key()),
        "server_kid": server.kid(),
        "key_file": seed_path.display().to_string(),
        "key_format": "raw-seed",
        "call_timeout_ms": CALL_TIMEOUT_MS,
        "encryption": if cfg.mcp_jack.encryption { "required" } else { "off" },
    }))
    .map(Zeroizing::new)
    .context("serialize the client document")
}

/// The transfer credential of the mcp-jack SDKs for `seed`.
fn transfer_credential(
    cfg: &Config,
    server: &ServerSigningKey,
    url: &str,
    seed: &[u8; 32],
) -> Result<Zeroizing<String>> {
    use mcp_jack::user_key::{server::issue_user_key, ConnectionData};

    let connection = ConnectionData::new(
        url,
        cfg.mcp_jack.audience.as_str(),
        encode_b64url(&server.public_key()),
        server.kid(),
    )
    .map_err(|e| anyhow!("the client address {url:?} is not usable: {e}"))?;
    let issued = issue_user_key(&connection, &mut |_| Ok(seed.to_vec()))
        .map_err(|e| anyhow!("make the client credential: {e}"))?;
    let text = String::from_utf8(issued.credential_bytes()).context("credential encoding")?;
    Ok(Zeroizing::new(text))
}

/// Creates both files empty (create-new, exact 0600 on Unix), then writes
/// them. A failed reservation removes only the empty reservation it just
/// made; after writing began, the files are always left in place. On Windows
/// the new files inherit the verified owner-only directory ACL.
fn write_pair(client_path: &Path, client: &str, seed_path: &Path, seed: &[u8]) -> Result<()> {
    let reserve = |path: &Path| -> Result<File> {
        let file = create_private(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            // The umask may have removed bits; the handle sets the exact mode.
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        Ok(file)
    };
    let mut client_file = reserve(client_path)?;
    let mut seed_file = match reserve(seed_path) {
        Ok(file) => file,
        Err(error) => {
            drop(client_file);
            let _ = fs::remove_file(client_path);
            return Err(error);
        }
    };
    (|| -> io::Result<()> {
        client_file.write_all(client.as_bytes())?;
        seed_file.write_all(seed)?;
        client_file.sync_all()?;
        seed_file.sync_all()?;
        Ok(())
    })()
    .map_err(|error| {
        anyhow::Error::new(error).context(format!(
            "write the credential files; they are preserved at {} and {}",
            client_path.display(),
            seed_path.display()
        ))
    })?;
    #[cfg(unix)]
    File::open(client_path.parent().unwrap_or_else(|| Path::new(".")))?.sync_all()?;
    Ok(())
}

// SDK close (not just dropping the store) commits a clean epoch and releases
// the owner marker. Capture this guard in the verifier's clock so it lives
// through the last layer, service and in-flight HTTP request, including errors
// during construction. No cycle: the store uses its own plain clock.
struct Epoch {
    store: Arc<SharedDurableNonceStore>,
    // The deployment lock, held open for the whole serving epoch so a local
    // credential command cannot run against a live server's state.
    _lock: File,
}

impl Drop for Epoch {
    fn drop(&mut self) {
        if let Err(error) = self.store.close() {
            tracing::error!(
                ?error,
                "mcp-jack nonce store did not close cleanly; inspect before restart"
            );
        }
    }
}

pub(super) fn layer(cfg: &Config) -> Result<(JackLayer, Arc<super::manage::Audit>)> {
    layer_with_clock(cfg, now)
}

fn layer_with_clock(
    cfg: &Config,
    clock: fn() -> i64,
) -> Result<(JackLayer, Arc<super::manage::Audit>)> {
    let dir = directory(cfg, false)?;
    let lock = deployment_lock(&dir)?;
    let key = read_key(&dir)?;
    let state_path = dir.join(STATE);
    check_file(&state_path)?;
    let nonce_path = dir.join(NONCES);
    check_file(&nonce_path)?;
    let store = SharedDurableNonceStore::open(&nonce_path, &options(cfg), Box::new(clock))
        .map_err(|e| anyhow!("open mcp-jack durable nonces: {e:?}; do not reset replay history"))?;
    let epoch = Epoch {
        store: Arc::new(store),
        _lock: lock,
    };
    // Read the registry only after acquiring the deployment's exclusive owner.
    let state = Arc::new(FileState::open(&state_path)?);
    check_file(&state_path)?; // FileState treats missing files as empty.
    let audit_path = dir.join(AUDIT);
    if !audit_path.try_exists()? {
        drop(create_private(&audit_path)?);
    }
    check_file(&audit_path)?;
    let audit = OpenOptions::new().append(true).open(audit_path)?;
    let app_audit = Arc::new(super::manage::Audit::new(audit));
    let verifier = VerifierBuilder::new(&cfg.mcp_jack.audience, state)
        .window_seconds(DEFAULT_WINDOW_SECONDS)
        .with_durable_nonces(Arc::clone(&epoch.store))
        .now(Arc::new(move || {
            let _keep_alive = &epoch;
            clock()
        }))
        .native_tools(Some(Arc::new(Native::new(NativeOptions::default()))))
        .audit(Some(app_audit.clone()))
        .try_build()?;
    let encryption = if cfg.mcp_jack.encryption {
        Encryption::Required
    } else {
        Encryption::Off
    };
    Ok((
        HandlerBuilder::new(Arc::new(verifier), key)
            .encryption(encryption)
            .max_body_bytes(BODY_LIMIT)
            .max_response_bytes(BODY_LIMIT)
            .build(),
        app_audit,
    ))
}

#[cfg(test)]
mod tests;
