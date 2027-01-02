use super::*;
use mcp_jack::server::state::StateStore;
use mcp_jack::signing::invite_id;
use serde_json::Value;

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
    anyhow::bail!(
        "no usable mcp-jack test directory; set TMPDIR to a writable ext4, XFS or Btrfs directory"
    )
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

#[tokio::test]
async fn restart_requires_clean_epoch_and_existing_files() -> Result<()> {
    let root = test_root()?;
    let mut cfg = config(root.path());
    cfg.mcp_jack.enabled = true;
    cfg.mcp_jack.encryption = true;
    init(&cfg)?;
    let dir = cfg.mcp_jack_dir();
    fs::remove_file(dir.join(INVITE))?;
    let (first, _) = layer(&cfg).await?;
    let other = tower::Layer::layer(&first, ());
    drop(first);
    assert!(layer(&cfg).await.is_err());
    drop(other);
    drop(layer(&cfg).await?);
    check_file(&dir.join(AUDIT))?;
    fs::rename(dir.join(STATE), dir.join("saved"))?;
    assert!(layer(&cfg).await.is_err());
    assert!(!dir.join(STATE).try_exists()?);
    fs::rename(dir.join("saved"), dir.join(STATE))?;
    fs::remove_file(dir.join(NONCES))?;
    assert!(layer(&cfg).await.is_err());
    assert!(init(&cfg).is_err());
    assert!(!dir.join(NONCES).try_exists()?);
    Ok(())
}

/// A dead owner leaves its marker: the store never closed.
fn crash(cfg: &Config) -> Result<PathBuf> {
    let store = cfg.mcp_jack_dir().join(NONCES);
    let owner = SharedDurableNonceStore::open(&store, &options(cfg), Box::new(|| TS))
        .map_err(|e| anyhow!("{e:?}"))?;
    drop(owner);
    let marker = cfg.mcp_jack_dir().join(format!("{NONCES}.owner"));
    check_file(&marker)?;
    Ok(marker)
}

#[tokio::test]
async fn a_start_after_a_crash_waits_until_old_calls_have_expired() -> Result<()> {
    use super::recover::recover_with_clock;
    use std::time::Duration;

    let root = test_root()?;
    let cfg = config(root.path());
    init_with_clock(&cfg, || TS)?;
    let store = cfg.mcp_jack_dir().join(NONCES);
    let recover_at = |at| recover_with_clock(&cfg, at, || TS);
    let window = Duration::from_secs(2 * DEFAULT_WINDOW_SECONDS as u64 + 1);

    // A clean stop needs nothing.
    assert_eq!(recover_at(SystemTime::now())?.0, Duration::ZERO);

    let marker = crash(&cfg)?;
    assert!(layer_with_clock(&cfg, || TS).await.is_err());
    let admitted = fs::metadata(&store)?.modified()?;
    let second = Duration::from_secs(1);
    let (pause, pending) = recover_at(admitted + second)?;
    assert_eq!(pause, window - second);
    assert!(pending.is_some());
    assert!(!marker.exists());

    // Audit 817 F4: if that start fails before the pause finishes, a second
    // start must still observe the remaining pause (not zero).
    let (second_pause, second_pending) = recover_at(admitted + second + Duration::from_secs(10))?;
    // The stored deadline is rounded up to a whole second.
    let left = window - second - Duration::from_secs(10);
    assert!(second_pause >= left && second_pause < left + second);
    assert!(second_pending.is_some());

    // Once the full pause has been served (marker removed), a third start
    // sees no pause.
    fs::remove_file(second_pending.unwrap())?;
    assert_eq!(recover_at(admitted + window)?.0, Duration::ZERO);
    drop(layer_with_clock(&cfg, || TS).await?);

    // Long after the crash there is nothing to wait for; a clock that went
    // back waits in full.
    crash(&cfg)?;
    let admitted = fs::metadata(&store)?.modified()?;
    assert_eq!(recover_at(admitted + window)?.0, Duration::ZERO);
    crash(&cfg)?;
    assert_eq!(recover_at(UNIX_EPOCH)?.0, window);
    // Clean up the pending marker from the UNIX_EPOCH test before the next case.
    let crashed = cfg.mcp_jack_dir().join("nonces.bin.crashed");
    if crashed.exists() {
        fs::remove_file(&crashed)?;
    }

    // Interrupted between putting the old history away and making a new one.
    crash(&cfg)?;
    fs::rename(&store, cfg.mcp_jack_dir().join("nonces.bin.crashed"))?;
    let (interrupted_pause, interrupted_marker) = recover_at(SystemTime::now())?;
    assert!(!interrupted_pause.is_zero());
    if let Some(path) = interrupted_marker {
        fs::remove_file(path)?;
    }
    drop(layer_with_clock(&cfg, || TS).await?);

    // A lost history without a crash is still an error.
    fs::remove_file(&store)?;
    assert_eq!(recover_at(SystemTime::now())?.0, Duration::ZERO);
    assert!(layer_with_clock(&cfg, || TS).await.is_err());

    // A live owner is never taken for a dead one.
    let other = config(&root.path().join("live"));
    init_with_clock(&other, || TS)?;
    let live = layer_with_clock(&other, || TS).await?;
    assert!(recover_with_clock(&other, SystemTime::now(), || TS).is_err());
    drop(live);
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
    let response = layer_with_clock(&cfg, || TS)
        .await?
        .0
        .layer(service_fn(|_: Request<Full<Bytes>>| async {
            Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::new())))
        }))
        .oneshot(req.clone())
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let state = FileState::open(dir.join(STATE))?;
    assert!(state.lookup(signer.kid()).context("not enrolled")?.admin);
    assert!(state
        .lookup_invite(&invite_id(&code)?)
        .context("no invite")?
        .is_used());
    assert!(!std::fs::read(dir.join(AUDIT))?.is_empty());
    let replay = layer_with_clock(&cfg, || TS)
        .await?
        .0
        .layer(service_fn(|_: Request<Full<Bytes>>| async {
            Ok::<_, std::convert::Infallible>(Response::new(Full::new(Bytes::new())))
        }))
        .oneshot(req)
        .await
        .unwrap();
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
    // Unix resolves symlinked parents (macOS `/var`): the client document
    // carries the real path.
    #[cfg(unix)]
    let dir = cfg.mcp_jack_dir().canonicalize()?;
    #[cfg(not(unix))]
    let dir = cfg.mcp_jack_dir();
    // Local credential adds must never touch the durable nonce history.
    let nonces_before = fs::read(dir.join(NONCES))?;
    let out = dir.join("ci");
    add(&cfg, "ci", &out, false, None)?;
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
    assert!(add(&cfg, "ci", &out, false, None).is_err());
    let state = FileState::open(dir.join(STATE))?;
    assert_eq!(state.view().keys.len(), 1);
    assert_eq!(fs::read(&seed_path)?.len(), 32);
    // A second distinct admin credential registers alongside the first,
    // which is preserved unchanged; neither add touches the nonces.
    add(&cfg, "admin2", &dir.join("admin2"), true, None)?;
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
fn add_with_an_address_writes_one_credential_the_sdk_accepts() -> Result<()> {
    use mcp_jack::user_key::{client::import_credential, ExpectedIdentity};

    let root = test_root()?;
    let cfg = config(root.path());
    init_with_clock(&cfg, || TS)?;
    let dir = cfg.mcp_jack_dir();
    let out = dir.join("phone");
    let onion = tor_socks5::onion::address::onion_address(&[7; 32]);
    let url = format!("http://{onion}{MCP_JACK_HTTP_PATH}");
    add(&cfg, "phone", &out, true, Some(&url))?;
    assert!(!dir.join("phone.seed").exists());

    let key = read_key(&dir)?;
    let imported = import_credential(
        &fs::read(&out)?,
        &ExpectedIdentity {
            url,
            aud: cfg.mcp_jack.audience.clone(),
            server_public_key: encode_b64url(&key.public_key()),
            server_kid: key.kid().to_owned(),
        },
    )
    .map_err(|e| anyhow!("{e}"))?;
    let state = FileState::open(dir.join(STATE))?;
    let entry = state.view().keys[0].clone();
    assert_eq!((entry.name.as_str(), entry.admin), ("phone", true));
    assert_eq!(entry.kid, imported.signer.kid());

    assert!(add(&cfg, "other", &dir.join("other"), false, Some("not a url")).is_err());
    assert!(!dir.join("other").exists());
    assert_eq!(FileState::open(dir.join(STATE))?.view().keys.len(), 1);
    Ok(())
}

#[test]
fn transfer_credential_import_writes_private_pair_after_sdk_validation() -> Result<()> {
    use mcp_jack::user_key::{client::import_credential as sdk_import, ExpectedIdentity};

    let root = test_root()?;
    let cfg = config(root.path());
    init_with_clock(&cfg, || TS)?;
    // Unix resolves symlinked parents (macOS `/var`): the client document
    // carries the real path.
    #[cfg(unix)]
    let dir = cfg.mcp_jack_dir().canonicalize()?;
    #[cfg(not(unix))]
    let dir = cfg.mcp_jack_dir();
    let transfer = dir.join("transfer.json");
    let server = read_key(&dir)?;
    let url = "http://127.0.0.1:8765/mcp-jack";
    add(&cfg, "transfer-source", &transfer, true, Some(url))?;
    let output = dir.join("imported.json");
    import_credential(&transfer, &output)?;

    let seed_path = dir.join("imported.json.seed");
    let text = Zeroizing::new(fs::read(&transfer)?);
    let transfer_json: Value = serde_json::from_slice(&text)?;
    let imported = sdk_import(
        &text,
        &ExpectedIdentity {
            url: url.to_owned(),
            aud: cfg.mcp_jack.audience.clone(),
            server_public_key: encode_b64url(&server.public_key()),
            server_kid: server.kid().to_owned(),
        },
    )
    .map_err(|e| anyhow!("{e}"))?;
    let expected_seed = mcp_jack::encoding::decode_b64url_fixed(
        serde_json::from_str::<Value>(transfer_json["client_key"].as_str().unwrap())?["d"]
            .as_str()
            .context("transfer client seed")?,
        32,
    )
    .map_err(|e| anyhow!("{e:?}"))?;
    let derived = mcp_jack::user_key::ClientSigningKey::from_seed(&expected_seed)
        .map_err(|e| anyhow!("{e:?}"))?;
    assert_eq!(imported.signer.kid(), derived.kid());
    let client: Value = serde_json::from_slice(&fs::read(&output)?)?;
    assert_eq!(client["endpoint"], url);
    assert_eq!(client["aud"], cfg.mcp_jack.audience);
    assert_eq!(client["server_kid"], server.kid());
    assert_eq!(client["key_file"], seed_path.display().to_string());
    assert_eq!(fs::read(&seed_path)?, expected_seed);
    assert!(!String::from_utf8_lossy(&fs::read(&output)?).contains("client_key"));
    assert!(super::import_credential(&transfer, &output).is_err());
    assert_eq!(fs::read(&seed_path)?, expected_seed);

    let mismatched = dir.join("mismatched.json");
    let mut broken = transfer_json.clone();
    broken["server_kid"] = serde_json::json!("A".repeat(43));
    fs::write(&mismatched, broken.to_string())?;
    let refused = dir.join("refused.json");
    assert!(super::import_credential(&mismatched, &refused).is_err());
    assert!(!refused.exists() && !dir.join("refused.json.seed").exists());

    let mut one_key = transfer_json;
    one_key["server_public_key"] = serde_json::json!(encode_b64url(&imported.signer.public_key()));
    one_key["server_kid"] = serde_json::json!(imported.signer.kid());
    fs::write(&mismatched, one_key.to_string())?;
    assert!(super::import_credential(&mismatched, &refused).is_err());
    assert!(!refused.exists() && !dir.join("refused.json.seed").exists());
    Ok(())
}

#[cfg(unix)]
#[test]
fn import_refuses_a_directory_the_client_would_refuse() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let root = test_root()?;
    let cfg = config(root.path());
    init_with_clock(&cfg, || TS)?;
    let dir = cfg.mcp_jack_dir().canonicalize()?;
    let transfer = dir.join("transfer.json");
    let url = "http://127.0.0.1:8765/mcp-jack";
    add(&cfg, "source", &transfer, true, Some(url))?;
    let loose = dir.join("loose");
    let inner = loose.join("inner");
    fs::create_dir_all(&inner)?;
    fs::set_permissions(&inner, fs::Permissions::from_mode(0o700))?;
    fs::set_permissions(&loose, fs::Permissions::from_mode(0o770))?;
    let out = inner.join("client.json");
    assert!(super::import_credential(&transfer, &out).is_err());
    assert!(!out.exists() && !inner.join("client.json.seed").exists());
    Ok(())
}

#[tokio::test]
async fn imported_transfer_credentials_work_with_both_encryption_settings() -> Result<()> {
    for encrypted in [false, true] {
        let root = test_root()?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let mut cfg = config(root.path());
        cfg.mcp_jack.enabled = true;
        cfg.mcp_jack.encryption = encrypted;
        cfg.mcp_jack.listen = address;
        init(&cfg)?;

        // Unix resolves symlinked parents (macOS `/var`): the transfer URL
        // and imported config must keep the listener's actual path.
        #[cfg(unix)]
        let dir = cfg.mcp_jack_dir().canonicalize()?;
        #[cfg(not(unix))]
        let dir = cfg.mcp_jack_dir();
        let url = format!("http://{address}{MCP_JACK_HTTP_PATH}");
        let transfer = dir.join("reader-transfer.json");
        add(&cfg, "reader", &transfer, false, Some(&url))?;
        let imported = dir.join("reader.json");
        import_credential(&transfer, &imported)?;
        let state = FileState::open(dir.join(STATE))?;
        let identity = state
            .view()
            .keys
            .into_iter()
            .find(|entry| entry.name == "reader")
            .context("reader credential not registered")?;

        let (layer, audit) = layer(&cfg).await?;
        let status = tokio::sync::watch::channel(tor_socks5_server::ServerStatus::Starting).1;
        let metrics =
            tokio::sync::watch::channel::<Option<tor_socks5_server::ServerMetrics>>(None).1;
        let active_log = cfg.log.clone();
        let tools = crate::mcp_jack::tools::Tools::new(
            cfg.clone(),
            active_log,
            status,
            metrics,
            root.path().join("proxy.ktav"),
            audit,
        );
        let mut endpoint = crate::mcp_jack::Endpoint::from_service(
            listener,
            crate::mcp_jack::signed_service(layer, tools),
        );
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            tokio::select! {
                biased;
                _ = stop_rx => {}
                _ = endpoint.serve() => {}
            }
            endpoint.shutdown().await;
        });

        let args = vec![
            "whoami".to_owned(),
            "--config".to_owned(),
            imported.display().to_string(),
        ];
        let command = tokio::task::spawn_blocking(move || {
            let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
            let status =
                ::mcp_jack::commands::run(&args, "tor-socks5 mcp-jack", &mut stdout, &mut stderr);
            (status, stdout, stderr)
        })
        .await;
        let _ = stop_tx.send(());
        let _ = server.await;
        let (status, stdout, stderr) = command?;
        assert_eq!(status, 0, "{}", String::from_utf8_lossy(&stderr));
        let whoami: Value = serde_json::from_slice(&stdout)?;
        assert_eq!(whoami["name"], identity.name);
        assert_eq!(whoami["kid"], identity.kid);
        assert_eq!(whoami["admin"], false);
    }
    Ok(())
}

#[test]
fn import_registers_a_key_made_elsewhere() -> Result<()> {
    use super::import::register_public;

    let root = test_root()?;
    let cfg = config(root.path());
    init_with_clock(&cfg, || TS)?;
    let state = || -> Result<_> { Ok(FileState::open(cfg.mcp_jack_dir().join(STATE))?.view()) };
    let phone = IssuedClientKey::generate().map_err(|e| anyhow!("{e}"))?;
    let public_key = encode_b64url(&phone.public_key());
    let url = "http://192.0.2.1:8765/mcp-jack";

    let answer = register_public(&cfg, "phone", &public_key, true, Some(url))?;
    let server = read_key(&cfg.mcp_jack_dir())?;
    assert_eq!(answer["url"], url);
    assert_eq!(answer["audience"], cfg.mcp_jack.audience.as_str());
    assert_eq!(answer["server_kid"], server.kid());
    assert_eq!(
        answer["server_public_key"],
        encode_b64url(&server.public_key())
    );
    let entry = state()?.keys[0].clone();
    assert_eq!((entry.name.as_str(), entry.admin), ("phone", true));
    assert_eq!(entry.kid, phone.kid());
    assert_eq!(entry.public_key, public_key);

    let other = IssuedClientKey::generate().map_err(|e| anyhow!("{e}"))?;
    let other = encode_b64url(&other.public_key());
    let own = encode_b64url(&server.public_key());
    for (name, key, url) in [
        ("phone", other.as_str(), Some(url)),
        ("again", public_key.as_str(), Some(url)),
        ("bad name", other.as_str(), Some(url)),
        ("short", "AAAA", Some(url)),
        ("server", own.as_str(), Some(url)),
        ("where", other.as_str(), Some("not a url")),
    ] {
        assert!(
            register_public(&cfg, name, key, false, url).is_err(),
            "{name}"
        );
    }
    assert_eq!(state()?.keys.len(), 1);
    Ok(())
}

#[test]
fn the_address_of_the_client_tells_where_to_listen() -> Result<()> {
    use super::enable::listen_for;

    for (url, listen) in [
        ("http://127.0.0.1:9000/mcp-jack", Some("127.0.0.1:9000")),
        ("http://localhost:9000/mcp-jack", Some("127.0.0.1:9000")),
        ("http://203.0.113.7:9000/mcp-jack", Some("0.0.0.0:9000")),
        ("http://example.org/mcp-jack", Some("0.0.0.0:80")),
        ("http://[2001:db8::1]:9000/mcp-jack", Some("[::]:9000")),
        ("http://[::1]/mcp-jack", Some("[::1]:80")),
        ("http://abcdef.onion/mcp-jack", None),
        ("https://example.org/mcp-jack", None),
    ] {
        let expected = listen.map(|listen| listen.parse().unwrap());
        assert_eq!(listen_for(url)?, expected, "{url}");
    }
    for url in [
        "example.org:9000",
        "http://:9000/",
        "http://a:0/",
        "http://a@b/",
    ] {
        assert!(listen_for(url).is_err(), "{url}");
    }
    Ok(())
}

fn enable(config_path: &Path) -> Enable {
    Enable {
        config_path: config_path.to_owned(),
        #[cfg(feature = "onion-service")]
        onion: false,
    }
}

fn new_public_key() -> Result<String> {
    let key = IssuedClientKey::generate().map_err(|e| anyhow!("{e}"))?;
    Ok(encode_b64url(&key.public_key()))
}

#[tokio::test]
async fn one_command_prepares_and_enables_the_management() -> Result<()> {
    let root = test_root()?;
    let path = root.path().join("tor-socks5.ktav");
    fs::write(&path, "## mine\nlisten: 127.0.0.1:1080\n")?;
    let url = "http://203.0.113.7:9000/mcp-jack";
    let register = |key: &str, name: &str, url: &str| {
        enable(&path).register(&mut Config::from_file(&path)?, name, key, true, Some(url))
    };

    let before = fs::read(&path)?;
    assert!(register("AAAA", "phone", url).is_err());
    assert_eq!(fs::read(&path)?, before, "a refused key changes no setting");

    let answer = register(&new_public_key()?, "phone", url)?;
    assert_eq!(answer["url"], url);
    assert_eq!(answer["encryption"], "required");
    let text = fs::read_to_string(&path)?;
    assert!(text.contains("## mine"), "{text}");
    let cfg = Config::from_file(&path)?;
    assert!(cfg.mcp_jack.enabled && cfg.mcp_jack.encryption);
    assert!(cfg.mcp_jack.allow_non_loopback);
    assert_eq!(cfg.mcp_jack.listen, "0.0.0.0:9000".parse()?);
    drop(layer(&cfg).await?);

    // The second key finds the management on and keeps its settings.
    let other = "http://203.0.113.7:9443/mcp-jack";
    assert_eq!(register(&new_public_key()?, "tablet", other)?["url"], other);
    assert_eq!(fs::read_to_string(&path)?, text);
    Ok(())
}

#[cfg(feature = "onion-service")]
#[test]
fn an_onion_service_can_lead_to_the_management() -> Result<()> {
    let root = test_root()?;
    let path = root.path().join("tor-socks5.ktav");
    fs::write(&path, "listen: 127.0.0.1:1080\n")?;
    let register = |name: &str| -> Result<Value> {
        let mut enable = enable(&path);
        enable.onion = true;
        let key = new_public_key()?;
        enable.register(&mut Config::from_file(&path)?, name, &key, true, None)
    };
    let url = register("phone")?["url"].clone();
    let cfg = Config::from_file(&path)?;
    assert!(cfg.mcp_jack.enabled && cfg.mcp_jack.listen.ip().is_loopback());
    let service = &cfg.onion_services[0];
    let address = service.address.as_deref().unwrap();
    assert_eq!(url, format!("http://{address}{MCP_JACK_HTTP_PATH}"));
    assert!(service.enabled);
    assert_eq!(service.ports[0], "80=127.0.0.1:8765".parse().unwrap());

    assert_eq!(register("tablet")?["url"], url, "the service is made once");
    assert_eq!(Config::from_file(&path)?.onion_services.len(), 1);
    Ok(())
}

#[tokio::test]
async fn add_refuses_live_server_and_owner_markers() -> Result<()> {
    // A serving epoch holds the deployment lock; local writes fail fast.
    let root = test_root()?;
    let cfg = config(root.path());
    init_with_clock(&cfg, || TS)?;
    let out = cfg.mcp_jack_dir().join("held");
    // Same clock as at init: the store refuses a clock behind its own.
    let (layer, _) = layer_with_clock(&cfg, || TS).await?;
    assert!(add(&cfg, "held", &out, false, None).is_err());
    drop(layer);
    add(&cfg, "held", &out, false, None)?;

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
    assert!(fs::symlink_metadata(cfg.mcp_jack_dir().join(format!("{NONCES}.owner")))?.is_file());
    assert!(add(&cfg, "m", &cfg.mcp_jack_dir().join("m"), false, None).is_err());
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
    assert!(add(&cfg, "m", &cfg.mcp_jack_dir().join("m"), false, None).is_err());
    Ok(())
}

// Audit 821 #9: a rolled-back attempt must wait briefly for the previous
// epoch's still-finishing connection task to drop its deployment lock instead
// of failing immediately on a single try_lock.
#[tokio::test(start_paused = true)]
async fn server_lock_waits_for_finishing_previous_epoch() -> Result<()> {
    use std::time::Duration;

    let root = test_root()?;
    let dir = root.path();
    let held = deployment_lock(dir)?;
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let (acquired_tx, mut acquired_rx) = tokio::sync::oneshot::channel::<()>();
    let dir_owned = dir.to_path_buf();
    let waiter = tokio::spawn(async move {
        let lock = deployment_lock_with_wait(
            &dir_owned,
            SERVER_LOCK_WAIT,
            SERVER_LOCK_POLL_INITIAL,
            SERVER_LOCK_POLL_MAX,
        )
        .await?;
        let _ = acquired_tx.send(());
        drop(lock);
        Result::<()>::Ok(())
    });
    // Let the waiter observe the held lock and begin waiting.
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(50)).await;
    assert!(
        acquired_rx.try_recv().is_err(),
        "waiter must not fail immediately while previous epoch holds the lock"
    );
    // Release the previous epoch's lock; the waiter acquires it cleanly.
    drop(held);
    let _ = release_tx.send(());
    drop(release_rx);
    tokio::time::advance(SERVER_LOCK_POLL_INITIAL * 2).await;
    waiter.await??;
    assert!(acquired_rx.try_recv().is_ok());

    // If the lock stays held past the bounded wait, DeploymentLockBusy is returned.
    let _stuck = deployment_lock(dir)?;
    let err = deployment_lock_with_wait(
        dir,
        Duration::from_millis(50),
        SERVER_LOCK_POLL_INITIAL,
        SERVER_LOCK_POLL_MAX,
    )
    .await
    .unwrap_err();
    assert!(err.downcast_ref::<DeploymentLockBusy>().is_some());
    Ok(())
}

#[tokio::test]
async fn endpoint_shutdown_drains_connection_task_and_frees_deployment_lock() -> Result<()> {
    use bytes::Bytes;
    use http::Response;
    use http_body_util::Full;
    use std::sync::{Arc, Mutex};
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;
    use tower::service_fn;

    let root = test_root()?;
    let cfg = config(root.path());
    init_with_clock(&cfg, || TS)?;
    let dir = directory(&cfg, false)?;

    // The connection task takes the lock and never answers.
    let lock = Arc::new(Mutex::new(Some(deployment_lock(&dir)?)));
    let (entered_tx, entered_rx) = tokio::sync::oneshot::channel();
    let entered_tx = Arc::new(Mutex::new(Some(entered_tx)));
    let service = tower::util::BoxCloneService::new(service_fn(
        move |_: http::Request<hyper::body::Incoming>| {
            let held = lock.lock().unwrap().take();
            let entered = entered_tx.lock().unwrap().take();
            async move {
                let _held = held;
                if let Some(entered) = entered {
                    let _ = entered.send(());
                }
                std::future::pending::<Result<Response<Full<Bytes>>, std::convert::Infallible>>()
                    .await
            }
        },
    ));

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let mut endpoint = crate::mcp_jack::Endpoint::from_service(listener, service);
    let mut client = tokio::net::TcpStream::connect(addr).await?;
    client
        .write_all(
            format!("POST /mcp-jack HTTP/1.1\r\nHost: {addr}\r\nContent-Length: 0\r\n\r\n")
                .as_bytes(),
        )
        .await?;
    tokio::select! {
        _ = endpoint.serve() => anyhow::bail!("the endpoint stopped"),
        entered = entered_rx => entered?,
    }
    assert!(deployment_lock(&dir).is_err());

    endpoint.shutdown().await;
    assert!(
        deployment_lock(&dir).is_ok(),
        "the lock must be free as soon as Endpoint::shutdown returns"
    );
    Ok(())
}

#[tokio::test]
async fn crash_recovery_deadline_rounds_up_fractional_seconds() -> Result<()> {
    use super::recover::recover_with_clock;
    use std::time::Duration;

    let root = test_root()?;
    let cfg = config(root.path());
    init_with_clock(&cfg, || TS)?;
    let store = cfg.mcp_jack_dir().join(NONCES);
    let recover_at = |at| recover_with_clock(&cfg, at, || TS);
    let window = Duration::from_secs(2 * DEFAULT_WINDOW_SECONDS as u64 + 1);

    crash(&cfg)?;
    // A fraction of a second, so that rounding down would show.
    let admitted = UNIX_EPOCH + Duration::new(TS as u64, 600_000_000);
    fs::File::options()
        .write(true)
        .open(&store)?
        .set_modified(admitted)?;
    let (pause, marker) = recover_at(admitted + Duration::from_secs(1))?;
    assert_eq!(pause, window - Duration::from_secs(1));
    assert!(marker.is_some());

    let stored: u64 = fs::read_to_string(store.with_extension("bin.crashed"))?
        .trim()
        .parse()?;
    let due = (admitted + window).duration_since(UNIX_EPOCH)?;
    assert_eq!(stored, due.as_secs() + 1, "the deadline is rounded up");

    // A second start waits at least what is left.
    let left = Duration::from_millis(100);
    assert!(recover_at(admitted + window - left)?.0 >= left);
    Ok(())
}
