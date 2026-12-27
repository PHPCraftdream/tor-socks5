//! Install and manage tor-socks5 as an OS service.
//!
//! The cross-platform install/uninstall/start/stop/status lifecycle is
//! delegated to the [`service_manager`] crate, which targets systemd,
//! OpenRC, launchd, the Windows SCM and the BSD `rc.d` system.
//!
//! On Linux/macOS/BSD the installed service simply runs the binary in
//! its normal foreground-server mode; the platform supervisor sends
//! `SIGTERM` to stop it, which our signal handler already treats as a
//! clean shutdown. Windows is the exception: a Windows service must talk
//! to the Service Control Manager, so the installed image path carries
//! the [`WINDOWS_SERVICE_RUN_ARG`] marker and the binary hands control to
//! the SCM dispatcher in [`windows_runtime`].

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::Subcommand;
use service_manager::{
    ServiceInstallCtx, ServiceLabel, ServiceLevel, ServiceManager, ServiceStartCtx, ServiceStatus,
    ServiceStatusCtx, ServiceStopCtx, ServiceUninstallCtx,
};

/// Service identifier. Resolves to the systemd unit name `tor-socks5`,
/// the launchd label `tor-socks5`, and the Windows service name
/// `tor-socks5`.
const SERVICE_LABEL: &str = "tor-socks5";

/// Default config filename created/pinned at install time when no
/// explicit `--config` is given. Mirrors `config::DEFAULT_FILE`.
pub(crate) const DEFAULT_CONFIG_FILE: &str = "tor-socks5.ktav";

/// Marker argument injected into the installed Windows service image
/// path so the binary knows to enter the SCM dispatcher at startup.
#[cfg(windows)]
pub const WINDOWS_SERVICE_RUN_ARG: &str = "__run-windows-service";

#[derive(Debug, Subcommand)]
pub enum ServiceAction {
    /// Register the service with the OS supervisor (pins the config path
    /// and enables start-on-boot).
    Install,
    /// Remove the service registration.
    Uninstall,
    /// Start the installed service.
    Start,
    /// Stop the running service.
    Stop,
    /// Print the current service status.
    Status,
}

fn label() -> ServiceLabel {
    ServiceLabel {
        qualifier: None,
        organization: None,
        application: SERVICE_LABEL.to_string(),
    }
}

fn manager(user: bool) -> Result<Box<dyn ServiceManager>> {
    let mut mgr = <dyn ServiceManager>::native().context("detecting the native service manager")?;
    if user {
        mgr.set_level(ServiceLevel::User)
            .context("this platform's service manager does not support user-level services")?;
    }
    Ok(mgr)
}

/// Entry point for the `service` subcommand.
pub fn run(action: ServiceAction, user: bool, config_override: Option<&Path>) -> Result<()> {
    let mgr = manager(user)?;
    match action {
        ServiceAction::Install => install(mgr.as_ref(), config_override),
        ServiceAction::Uninstall => {
            mgr.uninstall(ServiceUninstallCtx { label: label() })
                .context("uninstalling the service")?;
            println!("service \"{SERVICE_LABEL}\" uninstalled");
            Ok(())
        }
        ServiceAction::Start => {
            mgr.start(ServiceStartCtx { label: label() })
                .context("starting the service")?;
            println!("service \"{SERVICE_LABEL}\" started");
            Ok(())
        }
        ServiceAction::Stop => {
            mgr.stop(ServiceStopCtx { label: label() })
                .context("stopping the service")?;
            println!("service \"{SERVICE_LABEL}\" stopped");
            Ok(())
        }
        ServiceAction::Status => {
            let status = mgr
                .status(ServiceStatusCtx { label: label() })
                .context("querying the service status")?;
            println!("service \"{SERVICE_LABEL}\": {}", describe(&status));
            Ok(())
        }
    }
}

fn install(mgr: &dyn ServiceManager, config_override: Option<&Path>) -> Result<()> {
    let program = std::env::current_exe().context("resolving the current executable path")?;

    // A service has an unpredictable working directory, so always pin an
    // absolute config path into the service definition. Create a default
    // config there if none exists yet, so the service can actually start.
    let config_path = resolve_config_path(config_override)?;
    if !config_path.exists() {
        crate::config::Config::create_default(&config_path)
            .with_context(|| format!("creating default config at {}", config_path.display()))?;
        println!("created default config at {}", config_path.display());
    }

    let mut args: Vec<OsString> = vec!["--config".into(), config_path.clone().into_os_string()];

    // On Unix the service process must know it is service-managed (a
    // supervisor owns the lifecycle), so an explicit marker is pinned
    // alongside the config path; the process worker sees it and skips its
    // own lifecycle ownership registration. Never rewritten after install.
    #[cfg(not(windows))]
    args.push("--service-managed".into());

    // On Windows the service process must enter the SCM dispatcher; the
    // marker arg trips that path at startup (and marks the process as
    // service-managed the same way).
    #[cfg(windows)]
    args.push(WINDOWS_SERVICE_RUN_ARG.into());

    mgr.install(ServiceInstallCtx {
        label: label(),
        program,
        args,
        contents: None,
        username: None,
        working_directory: None,
        environment: None,
        autostart: true,
        restart_policy: Default::default(),
    })
    .context("installing the service")?;

    println!(
        "service \"{SERVICE_LABEL}\" installed (config: {})",
        config_path.display()
    );
    println!(
        "note: configure bridges or an upstream proxy before starting, or the service will exit."
    );
    Ok(())
}

/// Resolve the config path to pin into the service definition: the given
/// override, or `tor-socks5.ktav` in the current directory — made
/// absolute either way.
fn resolve_config_path(config_override: Option<&Path>) -> Result<PathBuf> {
    let cwd = std::env::current_dir().context("resolving the current directory")?;
    let raw = match config_override {
        Some(p) => p.to_path_buf(),
        None => cwd.join(DEFAULT_CONFIG_FILE),
    };
    Ok(if raw.is_absolute() {
        raw
    } else {
        cwd.join(raw)
    })
}

fn describe(status: &ServiceStatus) -> &'static str {
    match status {
        ServiceStatus::NotInstalled => "not installed",
        ServiceStatus::Running => "running",
        ServiceStatus::Stopped(_) => "stopped",
    }
}

/// Windows-only SCM runtime. Re-entered when the SCM starts us (the
/// [`WINDOWS_SERVICE_RUN_ARG`] marker in the installed image path).
///
/// Failure contract: no console, and tracing only starts *inside*
/// `run_server_process` (after the config parses), so every fatal path is
/// persisted best-effort to a sibling file of the pinned config
/// (`<config>.service-diagnostic.log`). Config-load failures are never
/// written verbatim (their text can echo secrets): `run_server_process`
/// attaches the fixed context "loading proxy configuration", and only that
/// top-level message reaches the diagnostic. A panic hook is installed
/// before the dispatcher starts and panics are caught around the proxy run;
/// `Stopped` is reported exactly once, with the retained exit code.
#[cfg(windows)]
pub mod windows_runtime {
    use super::SERVICE_LABEL;
    use std::ffi::OsString;
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;
    use std::time::Duration;

    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus,
        ServiceType,
    };
    use windows_service::service_control_handler::{
        self, ServiceControlHandlerResult, ServiceStatusHandle,
    };
    use windows_service::{define_windows_service, service_dispatcher};

    const SERVICE_TYPE: ServiceType = ServiceType::OWN_PROCESS;
    /// Exit codes retained in the final `Stopped` report.
    const EXIT_OK: u32 = 0;
    const EXIT_FAILURE: u32 = 1;
    const EXIT_PANIC: u32 = 1067; // ERROR_PROCESS_ABORTED: crash, not clean failure
    /// Granted when signalling shutdown.
    const STOP_PENDING_WAIT_HINT: Duration = Duration::from_secs(180);
    const DETAIL_MAX_CHARS: usize = 240;

    /// Installed before the SCM dispatcher starts so setup panics are
    /// persisted too; the previous hook is chained.
    pub fn install_panic_hook() {
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            persist(
                "panic",
                info.payload_as_str().unwrap_or("non-text panic payload"),
            );
            previous(info);
        }));
    }

    /// Render a `windows_service` error without arbitrary payload text:
    /// a Winapi cause keeps its `io::ErrorKind` and raw OS code; anything
    /// else degrades to the top-level message only.
    fn service_error_detail(err: &windows_service::Error) -> String {
        match err {
            windows_service::Error::Winapi(io) => match io.raw_os_error() {
                Some(code) => format!("io error: {} (raw os error {code})", io.kind()),
                None => format!("io error: {}", io.kind()),
            },
            other => other.to_string(),
        }
    }

    /// Hand control to the SCM dispatcher. Blocks until the service stops.
    pub fn dispatch() -> anyhow::Result<()> {
        service_dispatcher::start(SERVICE_LABEL, ffi_service_main)
            .map_err(|e| {
                anyhow::anyhow!(
                    "windows service dispatcher failed: {}",
                    service_error_detail(&e)
                )
            })
            .inspect_err(|err| persist("fatal", &err.to_string()))
    }

    define_windows_service!(ffi_service_main, service_main);

    fn service_main(_arguments: Vec<OsString>) {
        // Panics must never unwind across the `extern "system"` boundary;
        // any panic is already persisted by the hook.
        if let Ok(Err(err)) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(run_service)) {
            persist("fatal", &service_error_detail(&err));
        }
    }

    fn run_service() -> windows_service::Result<()> {
        let notify = Arc::new(tokio::sync::Notify::new());
        let handler_notify = Arc::clone(&notify);
        let event_handler = move |control| handle_control(control, &handler_notify);
        let status_handle = service_control_handler::register(SERVICE_LABEL, event_handler)?;
        status_handle.set_service_status(running_status())?;

        let exit_code = outcome_exit_code(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                run_proxy(&status_handle, Arc::clone(&notify))
            })),
            &|detail| persist("fatal", detail),
        );

        status_handle.set_service_status(stopped_status(exit_code))?;
        Ok(())
    }

    /// SCM control handler: grant Interrogate, signal shutdown via the
    /// shared `Notify` on Stop/Shutdown, refuse anything else.
    fn handle_control(
        control: ServiceControl,
        notify: &tokio::sync::Notify,
    ) -> ServiceControlHandlerResult {
        match control {
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            ServiceControl::Stop | ServiceControl::Shutdown => {
                notify.notify_one();
                ServiceControlHandlerResult::NoError
            }
            _ => ServiceControlHandlerResult::NotImplemented,
        }
    }

    /// Wait for the SCM Stop/Shutdown signal, then publish StopPending
    /// (checkpoint 1, [`STOP_PENDING_WAIT_HINT`]) before any cleanup runs.
    async fn wait_for_shutdown(notify: &tokio::sync::Notify, publish: impl FnOnce(ServiceStatus)) {
        notify.notified().await;
        publish(stop_pending_status());
    }

    /// Map a caught `run_proxy` outcome to the retained SCM exit code,
    /// reporting each failure through `report` using the crate-wide
    /// secret-safe [`crate::process::diagnostic_detail`] rendering (top
    /// context only, safe bootstrap causes aside). A caught panic is
    /// reported by the panic hook alone, so `Err` maps to [`EXIT_PANIC`]
    /// without a second write.
    fn outcome_exit_code(
        outcome: std::thread::Result<anyhow::Result<()>>,
        report: &dyn Fn(&str),
    ) -> u32 {
        match outcome {
            Ok(Ok(())) => EXIT_OK,
            Ok(Err(err)) => {
                report(&crate::process::diagnostic_detail(&err));
                EXIT_FAILURE
            }
            Err(_) => EXIT_PANIC,
        }
    }

    /// Run the proxy on the shared runtime factory until the SCM Stop or
    /// Shutdown control fires. The shutdown future reports StopPending
    /// (checkpoint 1, [`STOP_PENDING_WAIT_HINT`]) before returning.
    fn run_proxy(
        status_handle: &ServiceStatusHandle,
        notify: Arc<tokio::sync::Notify>,
    ) -> anyhow::Result<()> {
        let runtime = crate::build_runtime()?;
        // The publisher reports StopPending via the SCM handle; a handle
        // error is persisted with the same payload-free rendering.
        let shutdown = wait_for_shutdown(&notify, move |status| {
            if let Err(err) = status_handle.set_service_status(status) {
                persist(
                    "fatal",
                    &format!(
                        "reporting StopPending failed: {}",
                        service_error_detail(&err)
                    ),
                );
            }
        });
        runtime.block_on(crate::process::run_server_process(
            config_from_image_args(),
            None,
            None,
            None,
            false,
            // The SCM owns this process's lifecycle: mark it managed.
            true,
            shutdown,
        ))
    }

    fn running_status() -> ServiceStatus {
        ServiceStatus {
            service_type: SERVICE_TYPE,
            current_state: ServiceState::Running,
            controls_accepted: ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
            exit_code: ServiceExitCode::Win32(EXIT_OK),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        }
    }

    fn stop_pending_status() -> ServiceStatus {
        ServiceStatus {
            service_type: SERVICE_TYPE,
            current_state: ServiceState::StopPending,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::Win32(EXIT_OK),
            checkpoint: 1,
            wait_hint: STOP_PENDING_WAIT_HINT,
            process_id: None,
        }
    }

    fn stopped_status(exit_code: u32) -> ServiceStatus {
        ServiceStatus {
            service_type: SERVICE_TYPE,
            current_state: ServiceState::Stopped,
            controls_accepted: ServiceControlAccept::empty(),
            exit_code: ServiceExitCode::Win32(exit_code),
            checkpoint: 0,
            wait_hint: Duration::default(),
            process_id: None,
        }
    }

    /// Recover the `--config <path>` pinned into the installed image path,
    /// mirroring `run_server_process`'s defaults resolution.
    fn config_from_image_args() -> Option<PathBuf> {
        let mut it = std::env::args_os();
        while let Some(arg) = it.next() {
            if arg.to_str() == Some("--config") {
                return it.next().map(PathBuf::from);
            }
        }
        None
    }

    /// Best-effort diagnostic sink: a sibling file of the pinned config.
    /// `None` degrades to the SCM exit code only.
    fn diagnostic_path() -> Option<PathBuf> {
        let config = config_from_image_args().or_else(|| {
            std::env::current_dir()
                .ok()
                .map(|cwd| cwd.join(super::DEFAULT_CONFIG_FILE))
        })?;
        Some(diagnostic_filename(&config))
    }

    /// The production diagnostic filename for a config path.
    fn diagnostic_filename(config: &Path) -> PathBuf {
        config.with_extension("service-diagnostic.log")
    }

    /// Strip control characters (no terminal-sequence smuggling) and cap
    /// length.
    fn sanitize_detail(raw: &str) -> String {
        raw.chars()
            .take(DETAIL_MAX_CHARS)
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect()
    }

    /// Append one record with a unix-seconds timestamp. Every error is
    /// swallowed: a diagnostic failure must never mask the real exit code.
    fn write_record(path: &Path, secs: u64, kind: &str, detail: &str) {
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            let _ = writeln!(f, "{secs} {kind} {}", sanitize_detail(detail));
        }
    }

    fn persist(kind: &str, detail: &str) {
        if let Some(path) = diagnostic_path() {
            let secs = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            write_record(&path, secs, kind, detail);
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn running_accepts_stop_and_shutdown() {
            let s = running_status();
            assert_eq!(s.current_state, ServiceState::Running);
            assert!(s.controls_accepted.contains(ServiceControlAccept::STOP));
            assert!(s.controls_accepted.contains(ServiceControlAccept::SHUTDOWN));
            assert_eq!(s.checkpoint, 0);
        }

        #[test]
        fn stop_pending_carries_checkpoint_and_wait_hint() {
            let s = stop_pending_status();
            assert_eq!(s.current_state, ServiceState::StopPending);
            assert_eq!(s.controls_accepted, ServiceControlAccept::empty());
            assert_eq!(s.checkpoint, 1);
            assert_eq!(s.wait_hint, Duration::from_secs(180));
        }

        #[test]
        fn stopped_retains_exit_code_and_accepts_nothing() {
            for code in [EXIT_OK, EXIT_FAILURE, EXIT_PANIC] {
                let s = stopped_status(code);
                assert_eq!(s.current_state, ServiceState::Stopped);
                assert_eq!(s.controls_accepted, ServiceControlAccept::empty());
                assert_eq!(s.exit_code, ServiceExitCode::Win32(code));
            }
            assert_ne!(EXIT_OK, EXIT_FAILURE);
            assert_ne!(EXIT_FAILURE, EXIT_PANIC);
        }

        #[test]
        fn diagnostic_filename_is_a_config_sibling() {
            let config = PathBuf::from("svc/tor-socks5.ktav");
            let sink = diagnostic_filename(&config);
            assert_eq!(sink.parent(), config.parent());
            assert_eq!(
                sink.file_name().unwrap(),
                "tor-socks5.service-diagnostic.log"
            );
        }

        #[test]
        fn records_are_sanitized_appended_and_error_tolerant() {
            let dir = tempfile::tempdir().unwrap();
            let sink = dir.path().join("diag.log");
            write_record(&sink, 100, "fatal", "a\u{1b}[31mb\nc\u{7}");
            write_record(&sink, 101, "fatal", "second");
            let content = std::fs::read_to_string(&sink).unwrap();
            assert_eq!(content, "100 fatal a [31mb c \n101 fatal second\n");
            // Writing into a directory path must not panic.
            write_record(dir.path(), 0, "fatal", "x");
            let long = "y".repeat(1000);
            assert!(sanitize_detail(&long).chars().count() <= DETAIL_MAX_CHARS);
        }

        #[test]
        fn outcome_maps_error_control_and_panic_to_exit_codes() {
            let reported: std::cell::RefCell<Vec<String>> = Default::default();
            let report = |detail: &str| reported.borrow_mut().push(detail.to_string());

            assert_eq!(outcome_exit_code(Ok(Ok(())), &report), EXIT_OK);
            assert_eq!(
                outcome_exit_code(Ok(Err(anyhow::anyhow!("private").context("boom"))), &report),
                EXIT_FAILURE
            );
            let payload: Box<dyn std::any::Any + Send> = Box::new("panicked");
            assert_eq!(outcome_exit_code(Err(payload), &report), EXIT_PANIC);

            // Exactly one report: the error, top context only; the panic is
            // left to the hook.
            assert_eq!(&*reported.borrow(), &["boom".to_string()]);
        }

        /// The diagnostic for a wrapped bootstrap timeout keeps the
        /// allowlisted cause; an unrecognized initialization cause collapses
        /// to the fixed placeholder. Arbitrary inner text is never echoed.
        #[test]
        fn outcome_reports_bootstrap_timeout_vs_initialization() {
            let timeout =
                anyhow::anyhow!("global Tor startup timed out").context("failed to bootstrap Tor");
            let init = anyhow::anyhow!("<opaque sdk payload secret=...>")
                .context("failed to bootstrap Tor");

            let reported: std::cell::RefCell<Vec<String>> = Default::default();
            let report = |detail: &str| reported.borrow_mut().push(detail.to_string());
            assert_eq!(outcome_exit_code(Ok(Err(timeout)), &report), EXIT_FAILURE);
            assert_eq!(outcome_exit_code(Ok(Err(init)), &report), EXIT_FAILURE);
            assert_eq!(
                &*reported.borrow(),
                &[
                    "failed to bootstrap Tor: global Tor startup timed out".to_string(),
                    "failed to bootstrap Tor: initialization failed".to_string(),
                ]
            );
        }

        /// Winapi errors keep the OS cause (kind + raw code); two different
        /// OS codes must render differently. Other variants stay payload-free.
        #[test]
        fn service_error_detail_keeps_os_cause_only() {
            let denied = windows_service::Error::Winapi(std::io::Error::from_raw_os_error(5));
            let not_found = windows_service::Error::Winapi(std::io::Error::from_raw_os_error(2));
            let d_denied = service_error_detail(&denied);
            let d_not_found = service_error_detail(&not_found);
            assert!(d_denied.contains("raw os error 5"));
            assert!(d_not_found.contains("raw os error 2"));
            assert_ne!(d_denied, d_not_found);

            let other = windows_service::Error::ArgumentHasNulByte("label");
            assert_eq!(service_error_detail(&other), "label contains a nul byte");
        }

        /// The real control handler grants Interrogate and signals the
        /// shared `Notify` on both Stop and Shutdown; the notification is
        /// observed by the manual-poll test below.
        #[test]
        fn handle_control_signals_notify_on_stop_and_shutdown() {
            for control in [ServiceControl::Stop, ServiceControl::Shutdown] {
                let notify = tokio::sync::Notify::new();
                assert!(matches!(
                    handle_control(control, &notify),
                    ServiceControlHandlerResult::NoError
                ));
            }
            assert!(matches!(
                handle_control(ServiceControl::Interrogate, &tokio::sync::Notify::new()),
                ServiceControlHandlerResult::NoError
            ));
            assert!(matches!(
                handle_control(ServiceControl::NetBindAdd, &tokio::sync::Notify::new()),
                ServiceControlHandlerResult::NotImplemented
            ));
        }

        /// Offline: `wait_for_shutdown` stays pending until notified, then
        /// publishes StopPending exactly once before any cleanup would run.
        /// Both Stop and Shutdown are driven through the actual handler and
        /// polled manually with a no-op waker — no runtime, no time.
        #[test]
        fn wait_for_shutdown_publishes_stop_pending_after_notification() {
            use std::future::Future;
            use std::pin::pin;
            use std::task::{Context, Poll, Waker};

            for control in [ServiceControl::Stop, ServiceControl::Shutdown] {
                let notify = tokio::sync::Notify::new();
                let published: std::cell::RefCell<Vec<ServiceState>> = Default::default();
                let mut cx = Context::from_waker(Waker::noop());

                let fut = wait_for_shutdown(&notify, |status| {
                    published.borrow_mut().push(status.current_state)
                });
                let mut fut = pin!(fut);
                assert_eq!(fut.as_mut().poll(&mut cx), Poll::Pending);
                assert!(published.borrow().is_empty());

                handle_control(control, &notify);
                assert_eq!(fut.as_mut().poll(&mut cx), Poll::Ready(()));

                // StopPending was published after the signal and before
                // the (simulated) cleanup that follows completion.
                assert_eq!(&*published.borrow(), &[ServiceState::StopPending]);
            }
            let s = stop_pending_status();
            assert_eq!(s.checkpoint, 1);
            assert_eq!(s.wait_hint, STOP_PENDING_WAIT_HINT);
        }
    }
}
