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
                 previous one did not close cleanly — investigate it, never \
                 delete the marker",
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
    let mut out = io::stdout().lock();
    client_info(cfg, &key, &mut out)?;
    writeln!(
        out,
        "One-time admin invite (valid for 15 minutes): {}",
        dir.join(INVITE).display()
    )?;
    Ok(())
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
pub(crate) fn add(cfg: &Config, name: &str, out: &Path, admin: bool) -> Result<()> {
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
    let client = client_document(cfg, &server, &seed_path)?;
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
    write_pair(&client_path, &client, &seed_path, &seed[..])
        .map_err(|error| error.context(format!("write the credential files for {name}")))?;
    state
        .update(&mut |edit| {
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
                    "generated key id is already registered; retry",
                ))
            } else {
                edit.put_key(entry.clone());
                Ok(())
            }
        })
        .map_err(|e| {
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
    writeln!(out_io, "client config: {}", client_path.display())?;
    writeln!(out_io, "client seed: {}", seed_path.display())?;
    client_info(cfg, &server, &mut out_io)?;
    Ok(())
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
fn client_document(cfg: &Config, server: &ServerSigningKey, seed_path: &Path) -> Result<String> {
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
    .context("serialize the client document")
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
mod tests {
    use super::*;
    use mcp_jack::server::state::StateStore;
    use mcp_jack::signing::invite_id;

    const TS: i64 = 1_800_000_000;

    #[cfg(not(target_os = "linux"))]
    fn test_root() -> Result<tempfile::TempDir> {
        Ok(tempfile::tempdir()?)
    }

    // Linux rejects tmpfs and overlayfs. Probe a disposable sibling with the
    // SDK itself; never skip a test or retry a failed production init.
    #[cfg(target_os = "linux")]
    fn test_root() -> Result<tempfile::TempDir> {
        use std::os::unix::fs::PermissionsExt;

        for base in [
            std::env::temp_dir(),
            PathBuf::from("/var/tmp"),
            PathBuf::from("."),
        ] {
            let Ok(base) = base.canonicalize() else {
                continue;
            };
            let Ok(root) = tempfile::tempdir_in(base) else {
                continue;
            };
            fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700))?;
            let probe = root.path().join("probe.bin");
            let opts = DurableStoreOptions::new("probe", DEFAULT_WINDOW_SECONDS);
            if SharedDurableNonceStore::initialize_unused(&probe, &opts, Box::new(|| 1_800_000_000))
                .is_ok()
            {
                return Ok(root);
            }
        }
        anyhow::bail!("no usable mcp-jack test directory; set TMPDIR to a writable ext4, XFS or Btrfs directory")
    }

    fn config(root: &Path) -> Config {
        let mut cfg = Config::default();
        cfg.mcp_jack.directory = root.join("private");
        cfg
    }

    // Non-system drives usually grant "Modify" only. Administrators keep full
    // control so that an elevated runner, which may own new directories as
    // that group, can still take ownership.
    #[cfg(windows)]
    #[test]
    fn init_succeeds_under_a_modify_only_parent() -> Result<()> {
        const SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
$acl = [Security.AccessControl.DirectorySecurity]::new()
$acl.SetAccessRuleProtection($true, $false)
$admins = [Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
foreach ($entry in @(@([Security.Principal.WindowsIdentity]::GetCurrent().User, 'Modify'), @($admins, 'FullControl'))) {
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($entry[0], $entry[1], 'ContainerInherit, ObjectInherit', 'None', 'Allow'))
}
[IO.Directory]::SetAccessControl($env:MCP_JACK_TEST_PARENT, $acl)
"#;
        let root = test_root()?;
        let status = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", SCRIPT])
            .env("MCP_JACK_TEST_PARENT", root.path())
            .status()?;
        assert!(status.success());
        let cfg = config(root.path());
        init(&cfg)?;
        check_file(&cfg.mcp_jack_dir().join(SEED))?;
        Ok(())
    }

    #[test]
    fn bootstrap_invite_matches_persisted_admin_and_public_pin() -> Result<()> {
        let root = test_root()?;
        let cfg = config(root.path());
        init(&cfg)?;
        let dir = cfg.mcp_jack_dir();
        for name in [SEED, STATE, INVITE, NONCES] {
            check_file(&dir.join(name))?;
        }
        let code = Zeroizing::new(fs::read_to_string(dir.join(INVITE))?);
        let state = FileState::open(dir.join(STATE))?;
        let record = state
            .lookup_invite(&invite_id(&code)?)
            .context("invite not stored")?;
        assert!(record.admin && record.is_live(record.created_at));
        assert_eq!(record.expires_at - record.created_at, 900);
        assert!(!record.is_live(record.expires_at));
        let key = read_key(&dir)?;
        let mut output = Vec::new();
        client_info(&cfg, &key, &mut output)?;
        let text = String::from_utf8(output)?;
        assert!(text.contains("POST http://127.0.0.1:8765/mcp-jack"));
        assert!(text.contains(&encode_b64url(&key.public_key())));
        assert!(text
            .lines()
            .any(|line| line == format!("server key id: {}", key.kid())));
        assert!(!text.contains(code.as_str()));
        assert!(init(&cfg).is_err());
        assert_eq!(read_key(&dir)?.public_key(), key.public_key());
        Ok(())
    }

    #[test]
    fn restart_requires_clean_epoch_and_existing_files() -> Result<()> {
        let root = test_root()?;
        let mut cfg = config(root.path());
        cfg.mcp_jack.enabled = true;
        cfg.mcp_jack.encryption = true;
        init(&cfg)?;
        let dir = cfg.mcp_jack_dir();
        fs::remove_file(dir.join(INVITE))?;
        let (first, _) = layer(&cfg)?;
        let other = tower::Layer::layer(&first, ());
        drop(first);
        assert!(layer(&cfg).is_err());
        drop(other);
        drop(layer(&cfg)?);
        check_file(&dir.join(AUDIT))?;
        fs::rename(dir.join(STATE), dir.join("saved"))?;
        assert!(layer(&cfg).is_err());
        assert!(!dir.join(STATE).try_exists()?);
        fs::rename(dir.join("saved"), dir.join(STATE))?;
        fs::remove_file(dir.join(NONCES))?;
        assert!(layer(&cfg).is_err());
        assert!(init(&cfg).is_err());
        assert!(!dir.join(NONCES).try_exists()?);
        Ok(())
    }

    #[tokio::test]
    async fn actual_admin_enrollment_and_replay_after_restart() -> Result<()> {
        use bytes::Bytes;
        use http::{Request, Response, StatusCode};
        use http_body_util::{BodyExt, Full};
        use mcp_jack::client::{sign_request, InMemorySigner, Signer};
        use mcp_jack::signing::enroll_proof;
        use serde_json::json;
        use tower::{service_fn, Layer, ServiceExt};

        const TS: i64 = 1_800_000_000;
        let root = test_root()?;
        let mut cfg = config(root.path());
        cfg.mcp_jack.enabled = true;
        init_with_clock(&cfg, || TS)?;
        let dir = cfg.mcp_jack_dir();
        let code = Zeroizing::new(fs::read_to_string(dir.join(INVITE))?);
        let signer = InMemorySigner::from_seed(&[11; 32]).unwrap();
        let aud = &cfg.mcp_jack.audience;
        let proof = enroll_proof(&code, aud, signer.kid(), "operator", TS)?;
        let body = json!({
            "jsonrpc":"2.0", "id":1, "method":"tools/call",
            "params":{"name":"jack.enroll", "arguments":{
                "invite_key":proof.invite_key, "invite_proof":proof.invite_proof,
                "public_key":encode_b64url(&signer.public_key()), "name":"operator"
            }}
        })
        .to_string()
        .into_bytes();
        let signed = sign_request(&signer, aud, "POST", "/mcp-jack", &body, &[3; 16], TS).unwrap();
        let req = Request::post("/mcp-jack")
            .header("Content-Type", "application/json")
            .header("Jack-Auth", signed.header_value)
            .body(Full::new(Bytes::from(body)))?;
        let service = || -> Result<_> {
            Ok(layer_with_clock(&cfg, || TS)?.0.layer(service_fn(
                |_: Request<Full<Bytes>>| async {
                    Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::new())))
                },
            )))
        };
        let response = service()?.oneshot(req.clone()).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let state = FileState::open(dir.join(STATE))?;
        assert!(state.lookup(signer.kid()).context("not enrolled")?.admin);
        assert!(state
            .lookup_invite(&invite_id(&code)?)
            .context("no invite")?
            .is_used());
        assert!(!std::fs::read(dir.join(AUDIT))?.is_empty());
        let replay = service()?.oneshot(req).await.unwrap();
        assert_eq!(replay.status(), StatusCode::UNAUTHORIZED);
        let bytes = replay.into_body().collect().await.unwrap().to_bytes();
        let error: serde_json::Value = serde_json::from_slice(&bytes)?;
        assert_eq!(error["error"]["code"], "replayed_nonce");
        Ok(())
    }

    #[test]
    fn remote_requires_both_opt_in_and_encryption() -> Result<()> {
        let mut cfg = Config::default();
        cfg.mcp_jack.listen = "0.0.0.0:8765".parse()?;
        cfg.mcp_jack.enabled = true;
        for allow in [false, true] {
            for encrypted in [false, true] {
                cfg.mcp_jack.allow_non_loopback = allow;
                cfg.mcp_jack.encryption = encrypted;
                assert_eq!(validate(&cfg).is_ok(), allow && encrypted);
            }
        }
        Ok(())
    }

    #[test]
    fn add_registers_key_and_writes_raw_seed_pair() -> Result<()> {
        use mcp_jack::encoding::decode_b64url_fixed;
        use mcp_jack::user_key::ClientSigningKey;

        let root = test_root()?;
        let cfg = config(root.path());
        init_with_clock(&cfg, || TS)?;
        let dir = cfg.mcp_jack_dir();
        // Local credential adds must never touch the durable nonce history.
        let nonces_before = fs::read(dir.join(NONCES))?;
        let out = dir.join("ci");
        add(&cfg, "ci", &out, false)?;
        let seed_path = dir.join("ci.seed");
        let client: serde_json::Value = serde_json::from_str(&fs::read_to_string(&out)?)?;
        let key = read_key(&dir)?;
        assert_eq!(client["version"], 1);
        assert_eq!(
            client["endpoint"].as_str(),
            Some(format!("http://{}{MCP_JACK_HTTP_PATH}", cfg.mcp_jack.listen).as_str())
        );
        assert_eq!(client["aud"], cfg.mcp_jack.audience);
        assert_eq!(
            client["server_public_key"],
            encode_b64url(&key.public_key())
        );
        assert_eq!(client["server_kid"], key.kid());
        assert_eq!(client["key_format"], "raw-seed");
        assert_eq!(
            client["key_file"].as_str(),
            Some(seed_path.display().to_string().as_str())
        );
        assert_eq!(client["call_timeout_ms"], CALL_TIMEOUT_MS);
        assert_eq!(client["encryption"], "off");
        let seed = fs::read(&seed_path)?;
        assert_eq!(seed.len(), 32);
        let state = FileState::open(dir.join(STATE))?;
        let entry = state
            .view()
            .keys
            .iter()
            .find(|entry| entry.name == "ci")
            .context("credential not registered")?
            .clone();
        // The emitted raw seed must derive exactly the registered key.
        let derived = ClientSigningKey::from_seed(&seed).map_err(|e| anyhow!("{e:?}"))?;
        assert_eq!(entry.kid, derived.kid());
        assert_eq!(
            decode_b64url_fixed(&entry.public_key, 32).map_err(|e| anyhow!("{e:?}"))?,
            derived.public_key()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&seed_path)?.permissions().mode() & 0o777,
                0o600
            );
        }
        assert!(!entry.admin);
        // A second add for the same name refuses and changes nothing.
        assert!(add(&cfg, "ci", &out, false).is_err());
        let state = FileState::open(dir.join(STATE))?;
        assert_eq!(state.view().keys.len(), 1);
        assert_eq!(fs::read(&seed_path)?.len(), 32);
        // A second distinct admin credential registers alongside the first,
        // which is preserved unchanged; neither add touches the nonces.
        add(&cfg, "admin2", &dir.join("admin2"), true)?;
        let state = FileState::open(dir.join(STATE))?;
        let keys = state.view().keys;
        assert_eq!(keys.len(), 2);
        assert!(keys.iter().any(|k| k.name == "ci"
            && k.kid == entry.kid
            && k.public_key == entry.public_key
            && !k.admin));
        assert!(keys.iter().any(|k| k.name == "admin2" && k.admin));
        assert_eq!(fs::read(dir.join(NONCES))?, nonces_before);
        Ok(())
    }

    #[test]
    fn add_refuses_live_server_and_owner_markers() -> Result<()> {
        // A serving epoch holds the deployment lock; local writes fail fast.
        let root = test_root()?;
        let cfg = config(root.path());
        init_with_clock(&cfg, || TS)?;
        let out = cfg.mcp_jack_dir().join("held");
        let (layer, _) = layer(&cfg)?;
        assert!(add(&cfg, "held", &out, false).is_err());
        drop(layer);
        add(&cfg, "held", &out, false)?;

        // A crash leaves the nonce owner marker; while the store handle is
        // alive the marker is pinned and the deployment refuses the add.
        let root = test_root()?;
        let cfg = config(root.path());
        init_with_clock(&cfg, || TS)?;
        let store = SharedDurableNonceStore::open(
            &cfg.mcp_jack_dir().join(NONCES),
            &options(&cfg),
            Box::new(|| TS),
        )
        .map_err(|e| anyhow!("{e:?}"))?;
        assert!(
            fs::symlink_metadata(cfg.mcp_jack_dir().join(format!("{NONCES}.owner")))?.is_file()
        );
        assert!(add(&cfg, "m", &cfg.mcp_jack_dir().join("m"), false).is_err());
        assert_eq!(
            fs::read(cfg.mcp_jack_dir().join(format!("{NONCES}.owner")))?[0],
            b'm'
        );
        // A clean close releases the marker without leaking the handle.
        store.close().map_err(|e| anyhow!("{e:?}"))?;

        // A state bootstrap owner marker refuses the same way.
        let root = test_root()?;
        let cfg = config(root.path());
        init_with_clock(&cfg, || TS)?;
        drop(create_private(
            &cfg.mcp_jack_dir().join(format!("{STATE}.owner")),
        )?);
        assert!(add(&cfg, "m", &cfg.mcp_jack_dir().join("m"), false).is_err());
        Ok(())
    }
}
