//! CI-only regressions for the own-process lifecycle CLI verbs (desktop); each case spawns the built binary as a short-lived child in a temp sandbox (CWD and config/state env vars pinned).

use std::path::PathBuf;
use std::process::{Command, Output};

struct Case {
    root: PathBuf,
    node: PathBuf,
    home: PathBuf,
}

impl Case {
    fn new(name: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "tor-socks5-cli-lifecycle-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&root).unwrap_or_else(|e| panic!("создание корня {root:?}: {e}"));
        let (node, home) = (root.join("node"), root.join("home"));
        std::fs::create_dir(&node).unwrap();
        std::fs::create_dir(&home).unwrap();
        Self { root, node, home }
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
