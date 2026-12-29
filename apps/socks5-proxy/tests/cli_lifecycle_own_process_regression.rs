//! CI-only regressions for the own-process lifecycle CLI verbs (desktop); each case spawns the built binary as a short-lived child in a temp sandbox (CWD and config/state env vars pinned).

use std::path::PathBuf;
use std::process::{Command, Output};

struct Case {
    root: PathBuf,
    node: PathBuf,
    home: PathBuf,
    #[cfg(unix)]
    data: PathBuf,
    #[cfg(unix)]
    runtime: PathBuf,
    #[cfg(unix)]
    config: PathBuf,
}

impl Case {
    fn new(name: &str) -> Self {
        Self::create(name, false)
    }

    #[cfg(unix)]
    fn new_with_long_roots(name: &str) -> Self {
        Self::create(name, true)
    }

    fn create(name: &str, long_roots: bool) -> Self {
        #[cfg(not(unix))]
        let _ = long_roots;
        let temp = if cfg!(unix) {
            PathBuf::from("/tmp")
        } else {
            std::env::temp_dir()
        };
        let root = temp.join(format!(
            "ts5-{:x}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&root)
                .unwrap_or_else(|e| panic!("{name}: создание приватного корня {root:?}: {e}"));
        }
        #[cfg(not(unix))]
        std::fs::create_dir(&root)
            .unwrap_or_else(|e| panic!("{name}: создание корня {root:?}: {e}"));
        let node = root.join("node");
        #[cfg(unix)]
        let home = root.join(if long_roots {
            "家".repeat(38)
        } else {
            "home".into()
        });
        #[cfg(not(unix))]
        let home = root.join("home");
        #[cfg(unix)]
        let data = root.join(if long_roots {
            "данные".repeat(18)
        } else {
            "data".into()
        });
        #[cfg(unix)]
        let runtime = root.join(if long_roots {
            "运行".repeat(20)
        } else {
            "runtime".into()
        });
        #[cfg(unix)]
        let config = root.join("explicit.ktav");
        for dir in [&node, &home] {
            std::fs::create_dir(dir)
                .unwrap_or_else(|e| panic!("{name}: создание каталога {dir:?}: {e}"));
        }
        #[cfg(unix)]
        for dir in [&data, &runtime] {
            std::fs::create_dir(dir)
                .unwrap_or_else(|e| panic!("{name}: создание каталога {dir:?}: {e}"));
        }
        #[cfg(unix)]
        if long_roots {
            use std::os::unix::fs::PermissionsExt;
            for dir in [&root, &node, &home, &data, &runtime] {
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                    .unwrap_or_else(|e| panic!("{name}: приватность каталога {dir:?}: {e}"));
            }
        }
        Self {
            root,
            node,
            home,
            #[cfg(unix)]
            data,
            #[cfg(unix)]
            runtime,
            #[cfg(unix)]
            config,
        }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_socks5-proxy"));
        cmd.args(args)
            .current_dir(&self.node)
            .env_remove("TOR_SOCKS5_CONFIG");
        for var in [
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "XDG_RUNTIME_DIR",
            "HOME",
            "APPDATA",
            "LOCALAPPDATA",
        ] {
            cmd.env(var, &self.home);
        }
        cmd
    }

    #[cfg(unix)]
    fn command_with_runtime(&self, args: &[&str], runtime_present: bool) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_socks5-proxy"));
        cmd.args(args)
            .current_dir(&self.node)
            .env_remove("TOR_SOCKS5_CONFIG")
            .env("XDG_CONFIG_HOME", &self.home)
            .env("XDG_DATA_HOME", &self.data)
            .env("HOME", &self.home)
            .env("TMPDIR", &self.root)
            .env("APPDATA", &self.home)
            .env("LOCALAPPDATA", &self.home);
        if runtime_present {
            cmd.env("XDG_RUNTIME_DIR", &self.runtime);
        } else {
            cmd.env_remove("XDG_RUNTIME_DIR");
        }
        cmd
    }

    #[cfg(unix)]
    fn explicit_command(&self, args: &[&str], runtime_present: bool) -> Command {
        let mut cmd = self.command_with_runtime(args, runtime_present);
        cmd.arg("--config").arg(&self.config);
        cmd
    }

    fn cwd_default(&self) -> PathBuf {
        self.node.join("tor-socks5.ktav")
    }
}

impl Drop for Case {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn run(cmd: &mut Command) -> Output {
    cmd.output().expect("запуск потомка")
}
fn write_config(case: &Case) -> Vec<u8> {
    std::fs::write(case.cwd_default(), "[proxy]\nport = 1080\n").unwrap();
    std::fs::read(case.cwd_default()).unwrap()
}
fn assert_no_template(case: &Case) {
    let per_user = case.home.join("tor-socks5").join("tor-socks5.ktav");
    assert!(
        !case.cwd_default().exists() && !per_user.exists(),
        "шаблон конфига создан: cwd {:?} / home {:?}",
        case.cwd_default(),
        per_user
    );
}
#[cfg(unix)]
struct LifecycleCleanup<'a>(&'a Case);

#[cfg(unix)]
impl Drop for LifecycleCleanup<'_> {
    fn drop(&mut self) {
        for runtime_present in [false, true] {
            let _ = self.0.explicit_command(&["stop"], runtime_present).output();
        }
    }
}

#[cfg(unix)]
fn lifecycle_pid(output: &Output, what: &str) -> u32 {
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(output.status.success(), "{what} failed: {text}");
    let pid = text
        .split("pid ")
        .nth(1)
        .and_then(|rest| rest.split(|c: char| !c.is_ascii_digit()).next())
        .and_then(|digits| digits.parse().ok());
    pid.unwrap_or_else(|| panic!("{what} did not report a PID: {text}"))
}

#[cfg(unix)]
fn assert_lifecycle_pid(case: &Case, action: &str, runtime_present: bool, expected: u32) {
    let output = run(&mut case.explicit_command(&[action], runtime_present));
    assert_eq!(
        lifecycle_pid(&output, action),
        expected,
        "{action} PID changed"
    );
}

#[cfg(unix)]
fn restart_log_count(root: &std::path::Path) -> usize {
    std::fs::read_dir(root)
        .expect("read isolated lifecycle root")
        .map(|entry| {
            let entry = entry.expect("lifecycle entry");
            if entry.file_type().expect("lifecycle entry type").is_dir() {
                restart_log_count(&entry.path())
            } else if entry.file_name().to_string_lossy().starts_with("restart-") {
                1
            } else {
                0
            }
        })
        .sum()
}

#[cfg(unix)]
struct ForegroundOwner(std::process::Child);

#[cfg(unix)]
impl Drop for ForegroundOwner {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(unix)]
fn start_foreground(
    case: &Case,
    owner_runtime_present: bool,
    controller_runtime_present: bool,
) -> ForegroundOwner {
    let child = case
        .explicit_command(&[], owner_runtime_present)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn isolated foreground proxy");
    let mut owner = ForegroundOwner(child);
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let status = run(&mut case.explicit_command(&["status"], controller_runtime_present));
        if status.status.success() {
            return owner;
        }
        if let Some(exit) = owner.0.try_wait().expect("inspect foreground proxy") {
            panic!("foreground proxy exited before readiness: {exit}");
        }
        assert!(
            std::time::Instant::now() < deadline,
            "foreground proxy did not publish readiness"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

#[cfg(unix)]
fn wait_for_foreground_exit(owner: &mut ForegroundOwner) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        if owner
            .0
            .try_wait()
            .expect("inspect stopped foreground proxy")
            .is_some()
        {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "foreground proxy did not exit"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}

#[cfg(unix)]
fn exercise_runtime_environment_transition(owner_runtime_present: bool, foreground: bool) {
    let case = Case::new_with_long_roots("runtime-transition");
    assert!(
        case.home.to_string_lossy().len() > 100,
        "HOME fixture is not long"
    );
    assert!(
        case.data.to_string_lossy().len() > 100,
        "data fixture is not long"
    );
    assert!(
        case.runtime.to_string_lossy().len() > 100,
        "runtime fixture is not long"
    );
    std::fs::write(
        &case.config,
        "listen: 127.0.0.1:0\nupstream.enabled: true\nupstream.address: 127.0.0.1:9\n",
    )
    .expect("write isolated local-upstream config");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&case.config, std::fs::Permissions::from_mode(0o600))
            .expect("restrict isolated config permissions");
    }
    let _cleanup = LifecycleCleanup(&case);
    let controller_runtime_present = !owner_runtime_present;

    let mut foreground_owner = if foreground {
        Some(start_foreground(
            &case,
            owner_runtime_present,
            controller_runtime_present,
        ))
    } else {
        None
    };
    let original_pid = if foreground_owner.is_some() {
        lifecycle_pid(
            &run(&mut case.explicit_command(&["status"], controller_runtime_present)),
            "foreground status",
        )
    } else {
        let started = run(&mut case.explicit_command(&["start"], owner_runtime_present));
        lifecycle_pid(&started, "initial start")
    };
    assert_lifecycle_pid(&case, "status", controller_runtime_present, original_pid);
    assert_lifecycle_pid(&case, "start", controller_runtime_present, original_pid);
    if foreground_owner.is_some() {
        assert_lifecycle_pid(&case, "start", owner_runtime_present, original_pid);
    }

    let restarted = run(&mut case.explicit_command(&["restart"], controller_runtime_present));
    assert!(
        restarted.status.success(),
        "restart failed: {}",
        String::from_utf8_lossy(&restarted.stdout)
    );
    if let Some(owner) = &mut foreground_owner {
        wait_for_foreground_exit(owner);
    }
    let replacement = run(&mut case.explicit_command(&["start"], controller_runtime_present));
    let replacement_text = String::from_utf8_lossy(&replacement.stdout);
    assert!(
        replacement_text.contains("already running"),
        "start after restart launched another instance: {replacement_text}"
    );
    let replacement_pid = lifecycle_pid(&replacement, "start after restart");
    assert_ne!(
        replacement_pid, original_pid,
        "restart did not replace the owner"
    );
    assert_lifecycle_pid(&case, "status", controller_runtime_present, replacement_pid);
    let restart_dir = case.data.join("tor-socks5/lifecycle");
    assert_eq!(
        restart_log_count(&restart_dir),
        1,
        "restart spawned other than one replacement"
    );

    let stopped = run(&mut case.explicit_command(&["stop"], controller_runtime_present));
    assert!(
        stopped.status.success() && String::from_utf8_lossy(&stopped.stdout).contains("stopped"),
        "stop was not confirmed: {}",
        String::from_utf8_lossy(&stopped.stdout)
    );
    let absent = run(&mut case.explicit_command(&["status"], controller_runtime_present));
    assert!(
        !absent.status.success(),
        "status still found an owner after confirmed stop"
    );
    assert!(
        String::from_utf8_lossy(&absent.stdout).contains("not running"),
        "post-stop status did not report absence: {}",
        String::from_utf8_lossy(&absent.stdout)
    );
}

#[cfg(unix)]
#[test]
fn lifecycle_survives_runtime_dir_set_unset_transitions_with_long_roots() {
    exercise_runtime_environment_transition(true, true);
    exercise_runtime_environment_transition(true, false);
    exercise_runtime_environment_transition(false, true);
    exercise_runtime_environment_transition(false, false);
}

#[cfg(windows)]
fn create_private_output_dir(path: &std::path::Path) {
    const SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
$dir = $env:MCP_JACK_TEST_PRIVATE_DIR
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User
$acl = [Security.AccessControl.DirectorySecurity]::new()
$acl.SetAccessRuleProtection($true, $false)
$owner = [IO.Directory]::GetAccessControl($dir).GetOwner([Security.Principal.SecurityIdentifier])
if (!$sid.Equals($owner)) { $acl.SetOwner($sid) }
$rule = [Security.AccessControl.FileSystemAccessRule]::new($sid, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')
$acl.AddAccessRule($rule)
[IO.Directory]::SetAccessControl($dir, $acl)
"#;
    std::fs::create_dir(path).unwrap();
    let status = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", SCRIPT])
        .env("MCP_JACK_TEST_PRIVATE_DIR", path)
        .status()
        .unwrap();
    assert!(
        status.success(),
        "failed to make new output directory private"
    );
}

#[cfg(unix)]
fn create_private_output_dir(path: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::create_dir(path).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
}

#[cfg(not(target_os = "android"))]
#[test]
fn mcp_jack_import_credential_is_offline_private_and_non_overwriting() {
    let case = Case::new("mcp-import-credential");
    let private = case.node.join("private");
    create_private_output_dir(&private);
    let transfer = private.join("source.json");
    let url = "http://127.0.0.1:8765/mcp-jack";
    let server_key = mcp_jack::user_key::ServerSigningKey::from_seed(&[7; 32]).unwrap();
    let connection = mcp_jack::user_key::ConnectionData::new(
        url,
        "tor-socks5",
        mcp_jack::encoding::encode_b64url(&server_key.public_key()),
        server_key.kid(),
    )
    .unwrap();
    let issued =
        mcp_jack::user_key::server::issue_user_key(&connection, &mut |_| Ok(vec![9; 32])).unwrap();
    let transfer_bytes = issued.credential_bytes();
    let transfer_json: serde_json::Value = serde_json::from_slice(&transfer_bytes).unwrap();
    let transfer_client: serde_json::Value =
        serde_json::from_str(transfer_json["client_key"].as_str().unwrap()).unwrap();
    let secret_d = transfer_client["d"].as_str().unwrap().to_owned();
    std::fs::write(&transfer, &transfer_bytes).unwrap();
    let output = private.join("recovered.json");
    let mut import = case.command(&[]);
    import
        .args(["mcp-jack", "import-credential"])
        .arg(&transfer)
        .arg("--out")
        .arg(&output);
    let imported = run(&mut import);
    assert!(
        imported.status.success(),
        "{}",
        String::from_utf8_lossy(&imported.stderr)
    );
    assert!(!String::from_utf8_lossy(&imported.stdout).contains(&secret_d));
    assert!(!String::from_utf8_lossy(&imported.stderr).contains(&secret_d));
    let client: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&output).unwrap()).unwrap();
    assert_eq!(client["endpoint"], url);
    assert_eq!(client["aud"], "tor-socks5");
    assert_eq!(client["key_format"], "raw-seed");
    assert!(client.get("client_key").is_none());
    let expected_seed = mcp_jack::encoding::decode_b64url_fixed(&secret_d, 32).unwrap();
    let seed_path = private.join("recovered.json.seed");
    assert_eq!(std::fs::read(&seed_path).unwrap(), expected_seed);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&private).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(&output).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&seed_path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    assert!(!case.cwd_default().exists());
    assert!(!case.home.join("tor-socks5").exists());
    assert!(output.exists());
    let mut again = case.command(&[]);
    again
        .args(["mcp-jack", "import-credential"])
        .arg(&transfer)
        .arg("--out")
        .arg(&output);
    assert!(!run(&mut again).status.success());

    let seed_only = private.join("seed-only.json.seed");
    let sentinel = b"existing seed file";
    std::fs::write(&seed_only, sentinel).unwrap();
    let mut collision = case.command(&[]);
    collision
        .args(["mcp-jack", "import-credential"])
        .arg(&transfer)
        .arg("--out")
        .arg(private.join("seed-only.json"));
    assert!(!run(&mut collision).status.success());
    assert!(!private.join("seed-only.json").exists());
    assert_eq!(std::fs::read(seed_only).unwrap().as_slice(), sentinel);
}

#[test]
fn fresh_stop_is_a_noop_success_and_creates_nothing() {
    let case = Case::new("fresh-stop");
    // No config written on purpose: `stop` must be a no-op success that
    // creates nothing (no template) even with an entirely absent config.
    let output = run(&mut case.command(&["stop"]));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "свежий stop обязан быть no-op успехом: {stdout}"
    );
    assert!(
        stdout.contains("nothing to stop") && stdout.contains("service stop"),
        "stop должен сообщить «nothing to stop» и посоветовать `tor-socks5 service stop`: {stdout}"
    );
    assert_no_template(&case);
}

/// Stops the background instance even when the test fails.
struct Started<'a>(&'a Case);

impl Drop for Started<'_> {
    fn drop(&mut self) {
        let _ = self.0.command(&["stop"]).output();
    }
}

#[test]
fn a_reader_of_the_start_output_does_not_wait_for_the_server() {
    use std::io::Read;

    let case = Case::new("start-pipe");
    // Without Tor: the server only has to run.
    std::fs::write(
        case.cwd_default(),
        "listen: 127.0.0.1:0\nupstream.enabled: true\nupstream.address: 127.0.0.1:9\n",
    )
    .unwrap();
    let _started = Started(&case);
    let mut child = case
        .command(&["start"])
        .stdout(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let mut output = child.stdout.take().unwrap();
    let (done, finished) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut text = String::new();
        let _ = output.read_to_string(&mut text);
        let _ = done.send(text);
    });
    let status = child.wait().unwrap();
    let text = finished
        .recv_timeout(std::time::Duration::from_secs(30))
        .expect("the server holds the output pipe of `start`");
    assert!(status.success(), "{text}");
    assert!(run(&mut case.command(&["status"])).status.success());
}

#[test]
fn absent_status_shows_config_and_fails_creating_nothing() {
    let case = Case::new("absent-status");
    let before = write_config(&case);
    let output = run(&mut case.command(&["status"]));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        !output.status.success(),
        "status без экземпляра обязан упасть: {stdout}"
    );
    assert!(
        stdout.contains("config:") && stdout.contains("service status"),
        "status должен показать конфиг и посоветовать `tor-socks5 service status`: {stdout}"
    );
    assert_eq!(
        std::fs::read(case.cwd_default()).unwrap(),
        before,
        "конфиг нетронут"
    );
}
