//! MCP-Jack bootstrap and serving credentials. The operator must trust the
//! directory's ancestors and run init and serve under the same service account.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, ensure, Context, Result};
use mcp_jack::encoding::encode_b64url;
use mcp_jack::encryption::Encryption;
use mcp_jack::server::durable_admission::SharedDurableNonceStore;
use mcp_jack::server::durable_store::DurableStoreOptions;
use mcp_jack::server::http::{HandlerBuilder, JackLayer};
use mcp_jack::server::native::{bootstrap_admin, Native, NativeOptions};
use mcp_jack::server::state_file::FileState;
use mcp_jack::server::verify::VerifierBuilder;
use mcp_jack::signing::DEFAULT_WINDOW_SECONDS;
use mcp_jack::user_key::ServerSigningKey;
use zeroize::Zeroizing;

use crate::config::Config;

const SEED: &str = "server.seed";
const STATE: &str = "state.json";
const INVITE: &str = "admin.invite";
const NONCES: &str = "nonces.bin";
const AUDIT: &str = "audit.jsonl";
const BODY_LIMIT: usize = 1 << 20;
const INVITE_SECONDS: i64 = 900;

fn validate(cfg: &Config) -> Result<()> {
    let mcp = &cfg.mcp;
    mcp.validate()?;
    ensure!(
        mcp.listen.ip().is_loopback() || (mcp.allow_non_loopback && mcp.encryption),
        "non-loopback MCP requires mcp.allow_non_loopback and mcp.encryption"
    );
    ensure!(
        !mcp.audience.trim().is_empty()
            && mcp.audience.len() <= 1024
            && !mcp.audience.chars().any(char::is_control),
        "invalid MCP audience"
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
    DurableStoreOptions::new(&cfg.mcp.audience, DEFAULT_WINDOW_SECONDS)
}

fn check_file(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("missing or inaccessible MCP file: {}", path.display()))?;
    ensure!(metadata.is_file(), "not a regular file: {}", path.display());
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(
            metadata.mode() & 0o7777 == 0o600 && metadata.nlink() == 1,
            "MCP file must be private (0600) and unlinked elsewhere: {}",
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
$dir = $env:MCP_PRIVATE_DIR
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
$flags = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
if ($env:MCP_INITIALIZE -eq '1') {
    $acl = [Security.AccessControl.DirectorySecurity]::new()
    $acl.SetAccessRuleProtection($true, $false)
    $acl.SetOwner($sid)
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
        .env("MCP_PRIVATE_DIR", dir)
        .env("MCP_INITIALIZE", if initialize { "1" } else { "0" })
        .status()
        .context("cannot check MCP directory ACL")?;
    ensure!(status.success(), "MCP directory requires an owner-only ACL");
    Ok(())
}

fn directory(cfg: &Config, initialize: bool) -> Result<PathBuf> {
    validate(cfg)?;
    let dir = std::path::absolute(cfg.mcp_dir())?;
    if initialize {
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.recursive(true).create(&dir)?;
    }
    let metadata = fs::symlink_metadata(&dir).context("MCP directory missing; run mcp init")?;
    ensure!(metadata.is_dir(), "MCP directory must be a real directory");
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        ensure!(
            metadata.file_attributes() & 0x400 == 0,
            "MCP directory is a reparse point"
        );
    }
    if initialize {
        ensure!(
            fs::read_dir(&dir)?.next().transpose()?.is_none(),
            "MCP directory already initialized or not empty; refusing to overwrite"
        );
    }
    #[cfg(windows)]
    windows_permissions(&dir, initialize)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            metadata.permissions().mode() & 0o7777 == 0o700,
            "MCP directory must be private (0700)"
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
    ensure!(file.metadata()?.len() == 32, "invalid MCP seed length");
    let mut seed = Zeroizing::new([0u8; 32]);
    file.read_exact(&mut seed[..])?;
    Ok(ServerSigningKey::from_seed(&seed[..])?)
}

pub(crate) fn init(cfg: &Config) -> Result<()> {
    init_with_clock(cfg, now)
}

fn init_with_clock(cfg: &Config, clock: fn() -> i64) -> Result<()> {
    let dir = directory(cfg, true)?;
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(&mut seed[..]).map_err(|e| anyhow!("MCP seed generation failed: {e}"))?;
    let key = ServerSigningKey::from_seed(&seed[..])?;
    // Claim this deployment exclusively. Never reset partial state or infer
    // that a missing nonce file means an existing server has never run.
    SharedDurableNonceStore::initialize_unused(&dir.join(NONCES), &options(cfg), Box::new(clock))
        .map_err(|e| anyhow!("initialize MCP durable nonces: {e:?}"))?;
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
    writeln!(out, "endpoint: POST http://{}/mcp", cfg.mcp.listen)?;
    writeln!(out, "audience: {}", cfg.mcp.audience)?;
    writeln!(
        out,
        "server public key: {}",
        encode_b64url(&key.public_key())
    )?;
    writeln!(out, "server key id: {}", key.kid())?;
    writeln!(
        out,
        "encryption: {}",
        if cfg.mcp.encryption {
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

// SDK close (not just dropping the store) commits a clean epoch and releases
// the owner marker. Capture this guard in the verifier's clock so it lives
// through the last layer, service and in-flight HTTP request, including errors
// during construction. No cycle: the store uses its own plain clock.
struct Epoch(Arc<SharedDurableNonceStore>);

impl Drop for Epoch {
    fn drop(&mut self) {
        if let Err(error) = self.0.close() {
            tracing::error!(
                ?error,
                "MCP nonce store did not close cleanly; inspect before restart"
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
    let key = read_key(&dir)?;
    let state_path = dir.join(STATE);
    check_file(&state_path)?;
    let nonce_path = dir.join(NONCES);
    check_file(&nonce_path)?;
    let store = SharedDurableNonceStore::open(&nonce_path, &options(cfg), Box::new(clock))
        .map_err(|e| anyhow!("open MCP durable nonces: {e:?}; do not reset replay history"))?;
    let epoch = Epoch(Arc::new(store));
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
    let verifier = VerifierBuilder::new(&cfg.mcp.audience, state)
        .window_seconds(DEFAULT_WINDOW_SECONDS)
        .with_durable_nonces(Arc::clone(&epoch.0))
        .now(Arc::new(move || {
            let _keep_alive = &epoch;
            clock()
        }))
        .native_tools(Some(Arc::new(Native::new(NativeOptions::default()))))
        .audit(Some(app_audit.clone()))
        .try_build()?;
    let encryption = if cfg.mcp.encryption {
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
        anyhow::bail!("no usable MCP-Jack test directory; set TMPDIR to a writable ext4, XFS or Btrfs directory")
    }

    fn config(root: &Path) -> Config {
        let mut cfg = Config::default();
        cfg.mcp.directory = root.join("private");
        cfg
    }

    #[test]
    fn bootstrap_invite_matches_persisted_admin_and_public_pin() -> Result<()> {
        let root = test_root()?;
        let cfg = config(root.path());
        init(&cfg)?;
        let dir = cfg.mcp_dir();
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
        assert!(text.contains("POST http://127.0.0.1:8765/mcp"));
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
        cfg.mcp.enabled = true;
        cfg.mcp.encryption = true;
        init(&cfg)?;
        let dir = cfg.mcp_dir();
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
        cfg.mcp.enabled = true;
        init_with_clock(&cfg, || TS)?;
        let dir = cfg.mcp_dir();
        let code = Zeroizing::new(fs::read_to_string(dir.join(INVITE))?);
        let signer = InMemorySigner::from_seed(&[11; 32]).unwrap();
        let aud = &cfg.mcp.audience;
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
        let signed = sign_request(&signer, aud, "POST", "/mcp", &body, &[3; 16], TS).unwrap();
        let req = Request::post("/mcp")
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
        cfg.mcp.listen = "0.0.0.0:8765".parse()?;
        cfg.mcp.enabled = true;
        for allow in [false, true] {
            for encrypted in [false, true] {
                cfg.mcp.allow_non_loopback = allow;
                cfg.mcp.encryption = encrypted;
                assert_eq!(validate(&cfg).is_ok(), allow && encrypted);
            }
        }
        Ok(())
    }
}
