//! Regression tests for `service install`: flag policy, config resolution,
//! system-level permission guard, and the pure guard helpers.

use std::collections::HashSet;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use service_manager::{
    ServiceInstallCtx, ServiceLevel, ServiceManager, ServiceStartCtx, ServiceStatus,
    ServiceStatusCtx, ServiceStopCtx, ServiceUninstallCtx,
};

use super::guard::WritableProbe;
use super::{choose_config, install_with, ServiceArgs, DEFAULT_CONFIG_FILE};

#[cfg(windows)]
const PLATFORM_MARKER: &str = super::WINDOWS_SERVICE_RUN_ARG;

#[cfg(not(windows))]
const PLATFORM_MARKER: &str = "--service-managed";

#[derive(Clone)]
struct RecordedInstall {
    label: String,
    program: PathBuf,
    args: Vec<OsString>,
}

struct FakeManager {
    installs: Mutex<Vec<RecordedInstall>>,
}

impl FakeManager {
    fn new() -> Self {
        Self {
            installs: Mutex::new(Vec::new()),
        }
    }

    fn count(&self) -> usize {
        self.installs.lock().expect("lock").len()
    }

    fn installs(&self) -> Vec<RecordedInstall> {
        self.installs.lock().expect("lock").clone()
    }
}

impl ServiceManager for FakeManager {
    fn available(&self) -> std::io::Result<bool> {
        Ok(true)
    }

    fn install(&self, ctx: ServiceInstallCtx) -> std::io::Result<()> {
        self.installs.lock().expect("lock").push(RecordedInstall {
            label: ctx.label.application,
            program: ctx.program,
            args: ctx.args,
        });
        Ok(())
    }

    fn uninstall(&self, _ctx: ServiceUninstallCtx) -> std::io::Result<()> {
        Ok(())
    }

    fn start(&self, _ctx: ServiceStartCtx) -> std::io::Result<()> {
        Ok(())
    }

    fn stop(&self, _ctx: ServiceStopCtx) -> std::io::Result<()> {
        Ok(())
    }

    fn level(&self) -> ServiceLevel {
        ServiceLevel::System
    }

    fn set_level(&mut self, _level: ServiceLevel) -> std::io::Result<()> {
        Ok(())
    }

    fn status(&self, _ctx: ServiceStatusCtx) -> std::io::Result<ServiceStatus> {
        Ok(ServiceStatus::NotInstalled)
    }
}

struct FakeProbe {
    writable: HashSet<PathBuf>,
}

impl FakeProbe {
    fn none() -> Self {
        Self {
            writable: HashSet::new(),
        }
    }

    fn from_paths(paths: impl IntoIterator<Item = PathBuf>) -> Self {
        Self {
            writable: paths.into_iter().collect(),
        }
    }
}

impl WritableProbe for FakeProbe {
    fn user_writable(&self, path: &Path) -> bool {
        self.writable.contains(path)
    }
}

/// `install_with` with the default per-user config fallback pinned inside
/// the test directory, so a default config creation never touches real
/// user directories.
fn install_at(
    mgr: &dyn ServiceManager,
    probe: &dyn WritableProbe,
    user: bool,
    args: &ServiceArgs<'_>,
    cwd: &Path,
) -> anyhow::Result<()> {
    let default_config = cwd.join(DEFAULT_CONFIG_FILE);
    install_with(mgr, probe, user, args, cwd, None, &default_config)
}

fn base_args(config: Option<&Path>) -> ServiceArgs<'_> {
    ServiceArgs {
        config,
        upstream: None,
        upstream_user: None,
        upstream_pass: None,
        no_upstream: false,
        #[cfg(not(target_os = "android"))]
        angel: false,
        #[cfg(not(target_os = "android"))]
        pid_file: None,
    }
}

/// Create a real config file in `dir`; returns the raw and canonical paths.
fn existing_config(dir: &tempfile::TempDir) -> (PathBuf, PathBuf) {
    let path = dir.path().join(DEFAULT_CONFIG_FILE);
    std::fs::write(&path, b"").expect("write config");
    let canonical = path.canonicalize().expect("canonicalize config");
    (path, canonical)
}

#[test]
fn secret_upstream_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mgr = FakeManager::new();
    let probe = FakeProbe::none();
    let mut args = base_args(None);
    args.upstream_user = Some("u");
    args.upstream_pass = Some("p");
    let err = install_at(&mgr, &probe, false, &args, dir.path())
        .expect_err("secret-bearing overrides must be refused");
    assert!(err.to_string().contains("secret"), "{err}");
    assert_eq!(mgr.count(), 0, "no install may be recorded");
}

#[test]
fn single_secret_override_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let probe = FakeProbe::none();
    for (user, pass) in [(Some("u"), None), (None, Some("p"))] {
        let mgr = FakeManager::new();
        let mut args = base_args(None);
        args.upstream_user = user;
        args.upstream_pass = pass;
        let err = install_at(&mgr, &probe, false, &args, dir.path())
            .expect_err("either secret override must be refused");
        assert!(err.to_string().contains("secret"), "{err}");
        assert_eq!(mgr.count(), 0);
    }
}

#[cfg(not(target_os = "android"))]
#[test]
fn launch_mode_flags_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let probe = FakeProbe::none();

    let mgr = FakeManager::new();
    let mut args = base_args(None);
    args.angel = true;
    let err =
        install_at(&mgr, &probe, false, &args, dir.path()).expect_err("--angel must be refused");
    assert!(err.to_string().contains("--angel"), "{err}");
    assert_eq!(mgr.count(), 0);

    let mgr = FakeManager::new();
    let mut args = base_args(None);
    args.pid_file = Some(Path::new("/run/tor-socks5.pid"));
    let err =
        install_at(&mgr, &probe, false, &args, dir.path()).expect_err("--pid-file must be refused");
    assert!(err.to_string().contains("--pid-file"), "{err}");
    assert_eq!(mgr.count(), 0);
}

#[test]
fn safe_flags_kept_in_service_definition() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (config, canonical) = existing_config(&dir);
    let mgr = FakeManager::new();
    let probe = FakeProbe::none();
    let mut args = base_args(Some(&config));
    args.upstream = Some("127.0.0.1:9050");
    args.no_upstream = true;
    install_at(&mgr, &probe, false, &args, dir.path()).expect("install succeeds");

    let installs = mgr.installs();
    assert_eq!(installs.len(), 1);
    assert_eq!(installs[0].label, "tor-socks5");
    assert_eq!(
        installs[0].program,
        std::env::current_exe().expect("current exe")
    );
    assert_eq!(
        installs[0].args,
        vec![
            OsString::from("--config"),
            canonical.into_os_string(),
            OsString::from("--upstream"),
            OsString::from("127.0.0.1:9050"),
            OsString::from("--no-upstream"),
            OsString::from(PLATFORM_MARKER),
        ]
    );
}

#[test]
fn unsafe_upstream_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (config, _canonical) = existing_config(&dir);
    let mgr = FakeManager::new();
    let probe = FakeProbe::none();
    let mut args = base_args(Some(&config));
    args.upstream = Some("127.0.0.1:9050; rm -rf /");
    let err = install_at(&mgr, &probe, false, &args, dir.path())
        .expect_err("unsafe upstream override must be refused");
    assert!(err.to_string().contains("upstream override"), "{err}");
    assert_eq!(mgr.count(), 0);
}

#[test]
fn user_writable_dir_refused_for_system_install() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (config, _canonical) = existing_config(&dir);
    let program = std::env::current_exe().expect("current exe");
    let program_dir = program.parent().expect("program parent").to_path_buf();
    let probe = FakeProbe::from_paths([program_dir.clone()]);
    let mgr = FakeManager::new();
    let args = base_args(Some(&config));
    let err = install_at(&mgr, &probe, false, &args, dir.path())
        .expect_err("writable program directory must be refused");
    let text = err.to_string();
    assert!(text.contains(&program_dir.display().to_string()), "{text}");
    assert!(text.contains("ordinary users"), "{text}");
    assert_eq!(mgr.count(), 0, "no install may be recorded");
}

#[test]
fn user_level_install_skips_permission_guard() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (config, _canonical) = existing_config(&dir);
    let program = std::env::current_exe().expect("current exe");
    let program_dir = program.parent().expect("program parent").to_path_buf();
    let probe = FakeProbe::from_paths([program_dir]);
    let mgr = FakeManager::new();
    let args = base_args(Some(&config));
    install_at(&mgr, &probe, true, &args, dir.path())
        .expect("user-level install skips the system guard");
    assert_eq!(mgr.count(), 1);
}

#[test]
fn explicit_missing_config_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let missing = dir.path().join("missing.ktav");
    let mgr = FakeManager::new();
    let probe = FakeProbe::none();
    let args = base_args(Some(&missing));
    let err = install_at(&mgr, &probe, false, &args, dir.path())
        .expect_err("missing --config must be refused");
    assert!(err.to_string().contains("must exist"), "{err}");
    assert!(!missing.exists(), "explicit config must not be created");
    assert_eq!(mgr.count(), 0);

    // The env override is equally explicit and never creates a file.
    let env_missing = dir.path().join("env-missing.ktav");
    let mgr = FakeManager::new();
    let args = base_args(None);
    let err = install_with(
        &mgr,
        &probe,
        false,
        &args,
        dir.path(),
        Some(env_missing.as_os_str()),
        &dir.path().join(DEFAULT_CONFIG_FILE),
    )
    .expect_err("missing env config must be refused");
    assert!(err.to_string().contains("must exist"), "{err}");
    assert!(!env_missing.exists(), "env config must not be created");
    assert_eq!(mgr.count(), 0);
}

#[test]
fn existing_config_is_canonicalized_in_service_definition() {
    let dir = tempfile::tempdir().expect("tempdir");
    let real = dir.path().join("tor-socks5.ktav");
    std::fs::write(&real, b"").expect("write config");
    let sub = dir.path().join("sub");
    std::fs::create_dir(&sub).expect("subdir");
    let raw = sub.join("..").join("tor-socks5.ktav");
    let canonical = real.canonicalize().expect("canonicalize config");
    let mgr = FakeManager::new();
    let probe = FakeProbe::none();
    let args = base_args(Some(&raw));
    install_at(&mgr, &probe, false, &args, dir.path()).expect("install succeeds");
    let installs = mgr.installs();
    assert_eq!(installs.len(), 1);
    assert_eq!(installs[0].args[0], OsString::from("--config"));
    assert_eq!(PathBuf::from(&installs[0].args[1]), canonical);
    assert_ne!(raw, canonical, "raw path must need canonicalization");
}

#[test]
fn creation_precheck_refuses_writable_config_dir_without_creating_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = dir.path().join(DEFAULT_CONFIG_FILE);
    let probe = FakeProbe::from_paths([dir.path().to_path_buf()]);
    let mgr = FakeManager::new();
    let args = base_args(None);
    let err = install_at(&mgr, &probe, false, &args, dir.path())
        .expect_err("writable config directory must be refused before creating the config");
    assert!(err.to_string().contains("ordinary users"), "{err}");
    assert!(
        !config.exists(),
        "no config may be created in a refused location"
    );
    let entries: Vec<_> = std::fs::read_dir(dir.path())
        .expect("read tempdir")
        .map(|entry| entry.expect("dir entry").file_name())
        .collect();
    assert!(entries.is_empty(), "nothing may be created: {entries:?}");
    assert_eq!(mgr.count(), 0, "no install may be recorded");
}

#[test]
fn default_config_is_created_after_precheck_passes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let config = dir.path().join(DEFAULT_CONFIG_FILE);
    let probe = FakeProbe::none();
    let mgr = FakeManager::new();
    let args = base_args(None);
    install_at(&mgr, &probe, false, &args, dir.path()).expect("install succeeds");
    assert!(config.exists(), "default config must be created");
    let installs = mgr.installs();
    assert_eq!(installs.len(), 1);
    assert_eq!(PathBuf::from(&installs[0].args[1]), config);
}

#[test]
fn choose_config_follows_fixed_priority_order() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cwd = dir.path();
    let fallback = cwd.join("fallback.ktav");
    let env_value = OsStr::new("env.ktav");
    assert_eq!(
        choose_config(Some(Path::new("cli.ktav")), Some(env_value), cwd, &fallback),
        cwd.join("cli.ktav"),
        "CLI override wins over env"
    );
    std::fs::write(cwd.join(DEFAULT_CONFIG_FILE), b"").expect("cwd default");
    assert_eq!(
        choose_config(None, Some(env_value), cwd, &fallback),
        cwd.join("env.ktav"),
        "env override wins over an existing cwd default"
    );
    assert_eq!(
        choose_config(None, None, cwd, &fallback),
        cwd.join(DEFAULT_CONFIG_FILE),
        "existing cwd default wins over the fallback"
    );

    let empty = tempfile::tempdir().expect("tempdir");
    let production_fallback = crate::config::Config::resolve_path(None);
    assert_eq!(
        choose_config(None, None, empty.path(), &production_fallback),
        production_fallback,
        "fallback is proxy-config's default resolution"
    );
    assert_eq!(choose_config(None, None, empty.path(), &fallback), fallback);
}

#[cfg(unix)]
#[test]
fn unix_mode_uid_writability_table() {
    use super::guard::unix_mode_uid_user_writable as writable;
    assert!(!writable(0o644, 0), "root-owned, no group/other write");
    assert!(writable(0o666, 0), "group/other write bits");
    assert!(writable(0o755, 1000), "not owned by root");
    assert!(writable(0o777, 0), "world-writable");
    assert!(!writable(0o755, 0), "root-owned, not group/other writable");
}

#[cfg(unix)]
#[test]
fn unix_probe_refuses_when_metadata_is_unreadable() {
    use super::guard::SystemProbe;
    let dir = tempfile::tempdir().expect("tempdir");
    let probe = SystemProbe;
    assert!(
        probe.user_writable(&dir.path().join("absent.ktav")),
        "missing metadata must refuse"
    );
}

#[cfg(windows)]
#[test]
fn windows_admin_owned_with_only_privileged_aces_is_protected() {
    use super::guard::{windows_descriptor_user_writable as writable, AceEntry, Trustee};
    const FULL_CONTROL: u32 = 0x001F_01FF;
    let entries = [
        AceEntry {
            trustee: Trustee::System,
            allow: true,
            mask: FULL_CONTROL,
            inherit_only: false,
        },
        AceEntry {
            trustee: Trustee::Administrators,
            allow: true,
            mask: FULL_CONTROL,
            inherit_only: false,
        },
        AceEntry {
            trustee: Trustee::TrustedInstaller,
            allow: true,
            mask: FULL_CONTROL,
            inherit_only: false,
        },
    ];
    for is_dir in [false, true] {
        for is_immediate_parent in [false, true] {
            assert!(
                !writable(
                    Some(Trustee::Administrators),
                    &entries,
                    is_dir,
                    is_immediate_parent
                ),
                "privileged owners/ACEs must stay protected"
            );
        }
    }
}

#[cfg(windows)]
#[test]
fn windows_descriptor_decision_table() {
    use super::guard::{
        windows_descriptor_user_writable as writable, AceEntry, DescriptorRead, Trustee,
    };
    const FILE_READ_DATA: u32 = 0x1;
    const FILE_WRITE_DATA: u32 = 0x2;
    const FILE_ADD_FILE: u32 = 0x2;
    const FILE_EXECUTE: u32 = 0x20;
    const DELETE: u32 = 0x0001_0000;
    const FULL_CONTROL: u32 = 0x001F_01FF;
    let admin = Some(Trustee::Administrators);
    let allow = |trustee, mask, inherit_only| AceEntry {
        trustee,
        allow: true,
        mask,
        inherit_only,
    };

    // Everyone granted write data on a file => writable.
    assert!(writable(
        admin,
        &[allow(Trustee::Everyone, FILE_WRITE_DATA, false)],
        false,
        false
    ));
    // Everyone with only read/execute rights => protected.
    assert!(!writable(
        admin,
        &[allow(
            Trustee::Everyone,
            FILE_READ_DATA | FILE_EXECUTE,
            false
        )],
        false,
        false
    ));
    // An inherit-only ACE never applies to the object itself.
    assert!(!writable(
        admin,
        &[allow(Trustee::Everyone, FULL_CONTROL, true)],
        false,
        false
    ));
    // CREATOR OWNER inherit-only (the usual directory template ACE) => protected.
    assert!(!writable(
        admin,
        &[allow(Trustee::CreatorOwner, FULL_CONTROL, true)],
        true,
        false
    ));
    // A DENY ACE grants nothing => protected.
    assert!(!writable(
        admin,
        &[AceEntry {
            trustee: Trustee::Everyone,
            allow: false,
            mask: FULL_CONTROL,
            inherit_only: false
        }],
        false,
        false
    ));
    // Owner checks: unreadable/ordinary/unknown owners are refused.
    assert!(writable(None, &[], false, false));
    assert!(writable(Some(Trustee::Other), &[], false, false));
    assert!(writable(Some(Trustee::Users), &[], false, false));
    assert!(writable(
        Some(Trustee::AuthenticatedUsers),
        &[],
        false,
        false
    ));
    assert!(writable(Some(Trustee::CreatorOwner), &[], false, false));
    assert!(writable(Some(Trustee::Everyone), &[], false, false));
    // Immediate parent directory: Everyone may create a file => writable.
    assert!(writable(
        admin,
        &[allow(Trustee::Everyone, FILE_ADD_FILE, false)],
        true,
        true
    ));
    // Higher ancestor: create-file alone cannot tamper with the object.
    assert!(!writable(
        admin,
        &[allow(Trustee::Everyone, FILE_ADD_FILE, false)],
        true,
        false
    ));
    // Higher ancestor: Everyone may delete => writable.
    assert!(writable(
        admin,
        &[allow(Trustee::Everyone, DELETE, false)],
        true,
        false
    ));
    // Null DACL and unreadable descriptor are both refused.
    assert!(DescriptorRead::NullDacl.user_writable(false, false));
    assert!(DescriptorRead::NullDacl.user_writable(true, true));
    assert!(DescriptorRead::Error.user_writable(false, false));
}

#[cfg(windows)]
#[test]
fn windows_trustee_sid_classification() {
    use super::guard::{classify_trustee_sid as classify, Trustee};
    assert_eq!(classify("S-1-5-18"), Trustee::System);
    assert_eq!(classify("S-1-5-32-544"), Trustee::Administrators);
    assert_eq!(
        classify("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"),
        Trustee::TrustedInstaller
    );
    assert_eq!(classify("S-1-3-0"), Trustee::CreatorOwner);
    assert_eq!(classify("S-1-3-1"), Trustee::CreatorOwner);
    assert_eq!(classify("S-1-1-0"), Trustee::Everyone);
    assert_eq!(classify("S-1-5-11"), Trustee::AuthenticatedUsers);
    assert_eq!(classify("S-1-5-32-545"), Trustee::Users);
    assert_eq!(classify("S-1-5-21-1-2-3-1001"), Trustee::Other);
}

#[cfg(windows)]
#[test]
fn windows_probe_reads_real_descriptor() {
    use super::guard::{read_windows_descriptor, DescriptorRead, SystemProbe};
    let dir = tempfile::tempdir().expect("tempdir");
    let file = dir.path().join("tor-socks5.ktav");
    std::fs::write(&file, b"").expect("write file");
    // A read failure refuses too, so the answers below do not show that the
    // descriptor was read.
    assert!(matches!(
        read_windows_descriptor(&file),
        DescriptorRead::Parsed { owner: Some(_), entries } if !entries.is_empty()
    ));
    let probe = SystemProbe;
    // The temp file and its directory are owned by the running (ordinary)
    // user, so both must be reported writable.
    assert!(probe.user_writable(&file));
    assert!(probe.user_writable(dir.path()));
    assert!(
        probe.user_writable(&dir.path().join("absent.ktav")),
        "unreadable metadata must refuse"
    );
}

// The other side of the requirement: a protected file and its ancestors pass.
#[cfg(windows)]
#[test]
fn windows_probe_accepts_a_system_file() {
    use super::guard::{ensure_protected, SystemProbe};
    let root = std::env::var_os("SystemRoot").expect("SystemRoot");
    let file = PathBuf::from(root).join("System32").join("kernel32.dll");
    ensure_protected(&SystemProbe, &[file.as_path()]).expect("a system file is protected");
}

#[cfg(windows)]
#[test]
fn windows_unreadable_entry_types_refuse() {
    use super::guard::ace_grants;
    // Plain and callback entries are read.
    assert_eq!(ace_grants(0), Some(true));
    assert_eq!(ace_grants(9), Some(true));
    assert_eq!(ace_grants(1), Some(false));
    assert_eq!(ace_grants(10), Some(false));
    // Compound and object entries, which can grant, are not skipped.
    for ace_type in [4, 5, 11, 255] {
        assert_eq!(ace_grants(ace_type), None, "type {ace_type}");
    }
}

#[cfg(windows)]
#[test]
fn windows_runtime_image_overrides_parses_pinned_flags() {
    use super::windows_runtime::image_overrides;
    let args =
        |items: &[&str]| -> Vec<OsString> { items.iter().copied().map(OsString::from).collect() };

    let parsed = image_overrides(args(&[
        "--config",
        "C:/svc/tor-socks5.ktav",
        "--upstream",
        "127.0.0.1:9050",
        "--no-upstream",
        super::WINDOWS_SERVICE_RUN_ARG,
    ]));
    assert_eq!(parsed.config, Some(PathBuf::from("C:/svc/tor-socks5.ktav")));
    assert_eq!(parsed.upstream_addr.as_deref(), Some("127.0.0.1:9050"));
    assert!(parsed.no_upstream);

    // `=` forms, last occurrence wins, unknown args ignored.
    let parsed = image_overrides(args(&[
        "--config=a.ktav",
        "--config",
        "b.ktav",
        "--upstream=127.0.0.1:1",
        "--upstream",
        "127.0.0.1:2",
        "--unknown",
    ]));
    assert_eq!(parsed.config, Some(PathBuf::from("b.ktav")));
    assert_eq!(parsed.upstream_addr.as_deref(), Some("127.0.0.1:2"));
    assert!(!parsed.no_upstream);

    // Secret-bearing flags are never recognized, in either form.
    let parsed = image_overrides(args(&[
        "--upstream-user",
        "alice",
        "--upstream-pass",
        "hunter2",
        "--upstream-user=bob",
        "--upstream-pass=secret",
        "--no-upstream",
    ]));
    assert_eq!(parsed.config, None);
    assert_eq!(parsed.upstream_addr, None);
    assert!(parsed.no_upstream);
}

#[cfg(windows)]
#[test]
fn windows_runtime_args_round_trip_installer_capture() {
    use super::windows_runtime::image_overrides;
    let dir = tempfile::tempdir().expect("tempdir");
    let (config, canonical) = existing_config(&dir);
    let mgr = FakeManager::new();
    let probe = FakeProbe::none();
    let mut args = base_args(Some(&config));
    args.upstream = Some("127.0.0.1:9050");
    args.no_upstream = true;
    install_at(&mgr, &probe, false, &args, dir.path()).expect("install succeeds");

    let mut installs = mgr.installs();
    assert_eq!(installs.len(), 1);
    let captured = installs.remove(0).args;
    let parsed = image_overrides(captured);
    assert_eq!(parsed.config, Some(canonical));
    assert_eq!(parsed.upstream_addr.as_deref(), Some("127.0.0.1:9050"));
    assert!(parsed.no_upstream);
}
