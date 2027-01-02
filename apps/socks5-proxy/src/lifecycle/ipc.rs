//! Control channel between a controller command and the live owner: on
//! Unix, a domain socket inside the owner-private state directory; on
//! Windows, a named pipe created with an explicit owner-only DACL.
//!
//! **Windows protection model (no insecure fallback).** The pipe is created
//! through `tokio::net::windows::named_pipe` with a hand-built security
//! descriptor whose DACL contains exactly one allow ACE for the *current
//! user's token SID* (generic read/write). `first_pipe_instance` makes a
//! second creator fail (single owner), and `reject_remote_clients` refuses
//! connections from remote machines. Every construction step (token query,
//! ACL/SD build, pipe creation) is checked; if any fails, the channel is
//! simply unavailable — there is no fallback to a default DACL. See
//! `state_dir.rs` for the directory hardening that makes the Unix socket
//! private.
//!
//! Protocol: one request line, one reply terminated by EOF.
//! * `STATUS`   → `OK <one-line status>` — the pid in the reply is the
//!   *live* owner process ([`std::process::id()`], the process that answers,
//!   never a value replayed from a lock/state file) and readiness comes
//!   from the owner's own published state record.
//! * `STOP`     → owner performs the graceful stop **and replies only after
//!   the server has actually finished**; reply `OK stopped`.
//! * `RESTART`  → the owner first validates the configuration with its own
//!   launch parameters (argv upstream overrides included); if that fails the
//!   reply is `ERR restart refused: configuration is not valid` and the owner
//!   keeps serving. Otherwise like `STOP`, then the owner spawns the detached
//!   replacement; reply `OK restarting pid=N` (N = the replacement's pid,
//!   which the controller requires to become ready). On spawn failure the
//!   reply is `ERR restart failed: ...` and the owner exits, releasing the
//!   lock (the server is already stopped).
//!
//! Anything else (or anything oversized/slow) → `ERR ...`.
//!
//! Resilience: transient accept errors are logged and retried with exponential
//! backoff; a listener error no longer stops the owner.
//!
//! Bounds: *inbound* requests are capped at [`MAX_REQUEST_BYTES`] and every
//! owner-side read/write is wrapped in [`STEP_TIMEOUT`], so a stalled or
//! malicious peer can block one connection at most for that long and can
//! never drive unbounded buffering. The *controller* side deliberately has
//! no inner per-byte timeout: a STOP/RESTART reply legitimately takes as
//! long as the graceful stop (the owner only replies after the server has
//! actually finished), so the reply read is bounded only by the caller's
//! outer timeout ([`MAX_REPLY_BYTES`] still caps buffering).

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};
use tokio::io::AsyncWriteExt;

use super::spawn::LaunchSpec;
#[cfg(unix)]
use super::state_dir;
use super::state_file;

/// Maximum accepted request line length; commands are fixed tokens.
pub(super) const MAX_REQUEST_BYTES: usize = 256;
/// Per-read/write bound on the *owner* side: no peer interaction may stall
/// longer than this (inbound request reads and owner-side reply writes).
/// The controller's reply read has **no** inner timeout — the caller's outer
/// timeout governs, because a STOP/RESTART reply waits for the graceful
/// stop to finish (which may take minutes).
pub(super) const STEP_TIMEOUT: Duration = Duration::from_secs(5);
/// Cap on reply length accepted by the controller (length bound only — the
/// outer timeout is the time bound).
const MAX_REPLY_BYTES: usize = 4096;
/// Total budget for one synchronous [`probe_attempt`] round trip (connect, STATUS,
/// reply): short enough that a dead/hung channel cannot block `start` or
/// `status` meaningfully.
const PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// First pause after a failed command-channel accept. Doubles on each
/// consecutive failure up to [`ACCEPT_BACKOFF_MAX`], so a permanently
/// broken listener neither busy-loops nor floods the log.
const ACCEPT_BACKOFF_MIN: Duration = Duration::from_millis(250);
const ACCEPT_BACKOFF_MAX: Duration = Duration::from_secs(30);

/// Consecutive accept failures: exponential pause, logged only on the first
/// failure and on powers of two of the streak.
#[derive(Default)]
struct AcceptBackoff {
    failures: u32,
}

impl AcceptBackoff {
    async fn wait(&mut self, action: &str, err: &anyhow::Error) {
        self.failures = self.failures.saturating_add(1);
        let shift = self.failures.saturating_sub(1).min(7);
        let pause = ACCEPT_BACKOFF_MIN
            .saturating_mul(1u32 << shift)
            .min(ACCEPT_BACKOFF_MAX);
        if self.failures.is_power_of_two() {
            tracing::warn!(
                failures = self.failures,
                retry_in_ms = pause.as_millis() as u64,
                action = %action,
                "command channel operation failed: {err:#}; retrying"
            );
        }
        tokio::time::sleep(pause).await;
    }

    fn reset(&mut self) {
        self.failures = 0;
    }
}

/// What the owner's main loop should do when the listener finishes.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Outcome {
    /// Graceful stop completed; the owner should exit and release the lock.
    Stopped,
    /// Graceful stop completed and the replacement was spawned; the owner
    /// should exit so the replacement can acquire the lock.
    RestartRequested,
}

/// Owner-side hooks. `graceful_stop` must return only after the embedded
/// server's task has actually finished — the STOP/RESTART replies (and thus
/// the controller's "server actually exited" guarantee) hang off it.
pub(crate) trait GracefulStop: Send + Sync {
    fn graceful_stop(&self)
        -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>>;
}

/// Handle one request line. Returns the reply and, for STOP/RESTART, the
/// outcome the owner's main loop should act on.
pub(super) async fn dispatch(
    line: &str,
    session: &super::ownership::OwnerSession,
    spec: &LaunchSpec,
    hooks: &dyn GracefulStop,
) -> (String, Option<Outcome>) {
    match line.trim() {
        "STATUS" => {
            // Liveness is implicit — this code only runs inside the live
            // owner — so the reported pid is the actual answering process,
            // never a stale value replayed from the lock file. Readiness
            // comes from the owner's own published state record.
            let record = state_file::read(&session.dir).ok().flatten();
            let attempt = record.as_ref().map_or(0, |rec| rec.attempt);
            let published = record.as_ref().is_some_and(|rec| {
                rec.pid == std::process::id()
                    && rec.state == state_file::STATE_RUNNING
                    && rec
                        .address
                        .as_deref()
                        .is_some_and(|address| session.readiness_is_published(attempt, address))
            });
            let reply = if published {
                let rec = record.expect("published record exists");
                format!(
                    "OK running pid={} address={} uptime={} attempt={}",
                    std::process::id(),
                    rec.address.as_deref().unwrap_or("-"),
                    uptime_secs(rec.started),
                    rec.attempt,
                )
            } else {
                format!("OK starting pid={} attempt={attempt}", std::process::id())
            };
            (reply, None)
        }
        "STOP" => {
            hooks.graceful_stop().await;
            let _ = state_file::write_stopped(&session.dir);
            ("OK stopped".to_owned(), Some(Outcome::Stopped))
        }
        "RESTART" => {
            // Validate the configuration the replacement would load under
            // this owner's own launch parameters (argv upstream overrides
            // included) before stopping anything: a refused restart leaves
            // the owner serving instead of bouncing onto a config it cannot
            // start with. The peer gets a fixed, safe reason — no paths and
            // no details from the config.
            let config_path = match state_file::read(&session.dir) {
                Ok(Some(record)) => Some(std::path::PathBuf::from(record.config)),
                _ => None,
            };
            let valid = match config_path {
                Some(path) => spec.with_upstream_overrides(|overrides| {
                    crate::config_cmd::validate_file(Some(&path), overrides)
                }),
                None => Err(anyhow::anyhow!(
                    "owner state record is missing or unreadable"
                )),
            };
            let checked = match valid {
                Ok(path) => path,
                Err(err) => {
                    tracing::warn!(error = %err, "refusing restart: configuration is not valid");
                    return (
                        "ERR restart refused: configuration is not valid".to_owned(),
                        None,
                    );
                }
            };
            hooks.graceful_stop().await;
            let _ = state_file::write_stopped(&session.dir);
            // If the replacement cannot be spawned the server is already
            // stopped and must not stay live holding a stale state file: the
            // owner exits and releases the lock (Stopped outcome).
            // The replacement starts on exactly the file just validated.
            match spec
                .pinned_to(&checked)
                .spawn_detached_replacement(&session.dir)
            {
                Ok(pid) => (
                    format!("OK restarting pid={pid}"),
                    Some(Outcome::RestartRequested),
                ),
                Err(err) => (
                    format!("ERR restart failed: {err:#}"),
                    Some(Outcome::Stopped),
                ),
            }
        }
        _ => ("ERR unknown command".to_owned(), None),
    }
}

fn uptime_secs(started: u64) -> u64 {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    now.saturating_sub(started)
}

/// Read one newline-terminated request, bounded in length and time.
async fn read_request(
    stream: &mut (impl tokio::io::AsyncReadExt + Unpin),
) -> std::io::Result<String> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = tokio::time::timeout(STEP_TIMEOUT, stream.read(&mut byte))
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "read timed out"))??;
        if n == 0 {
            break;
        }
        if byte[0] == b'\n' {
            return Ok(String::from_utf8_lossy(&line).into_owned());
        }
        line.push(byte[0]);
        if line.len() > MAX_REQUEST_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "request too long",
            ));
        }
    }
    Ok(String::from_utf8_lossy(&line).into_owned())
}

async fn write_reply(
    stream: &mut (impl tokio::io::AsyncWriteExt + Unpin),
    reply: &str,
) -> std::io::Result<()> {
    tokio::time::timeout(STEP_TIMEOUT, async {
        stream.write_all(reply.as_bytes()).await?;
        stream.write_all(b"\n").await?;
        stream.flush().await
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "write timed out"))?
}

/// Read one bounded, time-limited request and answer malformed ones.
async fn read_line_bounded(stream: &mut (impl tokio::io::AsyncReadExt + Unpin)) -> String {
    match tokio::time::timeout(STEP_TIMEOUT, read_request(stream)).await {
        Ok(Ok(request)) => request,
        Ok(Err(_)) => "ERR malformed request".to_owned(),
        Err(_) => "ERR request timed out".to_owned(),
    }
}

// ------------------------------------------------------- Windows named pipe

/// Windows: named pipe path for a state directory, derived from its
/// `lc-<hash16>` leaf so two configs never share a channel.
#[cfg(windows)]
fn pipe_name(dir: &Path) -> Result<String> {
    let leaf = dir
        .file_name()
        .context("state directory has no file name")?
        .to_string_lossy();
    Ok(format!("\\\\.\\pipe\\tor-socks5-{leaf}"))
}

/// Owner-only `SECURITY_ATTRIBUTES` for the Windows command pipe: an
/// explicit protected DACL with a single allow ACE for the current user's
/// token SID. No default/inherit fallback: if any build step fails the
/// constructor errors and no pipe is ever created.
#[cfg(windows)]
mod windows_pipe {
    use anyhow::{anyhow, Result};
    use windows_sys::Win32::Foundation::{CloseHandle, GENERIC_READ, GENERIC_WRITE, HANDLE};
    use windows_sys::Win32::Security::{
        AddAccessAllowedAce, GetLengthSid, GetTokenInformation, InitializeAcl,
        InitializeSecurityDescriptor, IsValidSid, SetSecurityDescriptorDacl,
        SetSecurityDescriptorOwner, TokenUser, ACCESS_ALLOWED_ACE, ACL, ACL_REVISION,
        SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::SystemServices::SECURITY_DESCRIPTOR_REVISION;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    /// Close a token handle on drop.
    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            unsafe { CloseHandle(self.0) };
        }
    }

    /// Keeps the raw buffers the descriptor points into alive for the
    /// duration of the pipe-creation call only. This struct holds raw
    /// pointers (`SECURITY_ATTRIBUTES`), so it is deliberately **not**
    /// `Send` and must never live across an `.await`: the listener builds
    /// it, hands [`OwnerSecAttr::as_raw`] to the synchronous pipe-creation
    /// call, and drops it before any await.
    ///
    /// The descriptor itself lives on the heap ([`Box`]), so the
    /// `lpSecurityDescriptor` captured in `attrs` stays valid even though
    /// `Self` is moved out of [`OwnerSecAttr::new`].
    pub(super) struct OwnerSecAttr {
        // Lifetime-only pinning buffers, one per pointer the descriptor and
        // `attrs` capture. `token_user` is 8-byte (pointer-)aligned because
        // `TOKEN_USER` embeds a `Sid` pointer; `acl` only needs 4-byte
        // alignment for the `ACL` fields. They are never read through
        // `Self` afterwards — the underscore-prefixed names mark them as
        // existing purely to pin lifetime.
        _token_user: Vec<u64>,
        _acl: Vec<u32>,
        _descriptor: Box<SECURITY_DESCRIPTOR>,
        attrs: SECURITY_ATTRIBUTES,
    }

    impl OwnerSecAttr {
        pub(super) fn new() -> Result<Self> {
            // Current user's token SID: the *only* principal the DACL grants.
            let mut token: HANDLE = std::ptr::null_mut();
            if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
                return Err(anyhow!("OpenProcessToken failed"));
            }
            let _token = HandleGuard(token);

            let mut needed: u32 = 0;
            unsafe {
                GetTokenInformation(_token.0, TokenUser, std::ptr::null_mut(), 0, &mut needed)
            };
            // `TOKEN_USER` embeds the `Sid` pointer, so the buffer must be
            // pointer-aligned (8 bytes on x86_64/aarch64), not just
            // dword-aligned: store it as `u64` words.
            let mut token_user = vec![0u64; (needed as usize).div_ceil(8).max(1)];
            if unsafe {
                GetTokenInformation(
                    _token.0,
                    TokenUser,
                    token_user.as_mut_ptr().cast(),
                    needed,
                    &mut needed,
                )
            } == 0
            {
                return Err(anyhow!("GetTokenInformation(TokenUser) failed"));
            }
            let sid = unsafe { (*(token_user.as_ptr().cast::<TOKEN_USER>())).User.Sid };
            if sid.is_null() || unsafe { IsValidSid(sid) } == 0 {
                return Err(anyhow!("token SID is missing or invalid"));
            }

            // Absolute SD with an explicit DACL: exactly one allow ACE for
            // this user's SID. Everyone else (including other local users)
            // is denied by the absence of any grant.
            let mut descriptor: Box<SECURITY_DESCRIPTOR> = Box::new(unsafe { std::mem::zeroed() });
            let descriptor_ptr: *mut SECURITY_DESCRIPTOR = &mut *descriptor;
            if unsafe {
                InitializeSecurityDescriptor(descriptor_ptr as *mut _, SECURITY_DESCRIPTOR_REVISION)
            } == 0
            {
                return Err(anyhow!("InitializeSecurityDescriptor failed"));
            }
            if unsafe { SetSecurityDescriptorOwner(descriptor_ptr as *mut _, sid, 0) } == 0 {
                return Err(anyhow!("SetSecurityDescriptorOwner failed"));
            }

            // Standard allow-ACE size: ACL header + ACE (header, mask,
            // SidStart slot) minus the SID bytes already inside SidStart.
            let acl_len = std::mem::size_of::<ACL>() as u32
                + std::mem::size_of::<ACCESS_ALLOWED_ACE>() as u32
                - 4
                + unsafe { GetLengthSid(sid) };
            let mut acl = vec![0u32; (acl_len as usize).div_ceil(4).max(1)];
            if unsafe { InitializeAcl(acl.as_mut_ptr().cast(), acl_len, ACL_REVISION) } == 0 {
                return Err(anyhow!("InitializeAcl failed"));
            }
            if unsafe {
                AddAccessAllowedAce(
                    acl.as_mut_ptr().cast(),
                    ACL_REVISION,
                    GENERIC_READ | GENERIC_WRITE,
                    sid,
                )
            } == 0
            {
                return Err(anyhow!("AddAccessAllowedAce failed"));
            }
            if unsafe {
                SetSecurityDescriptorDacl(descriptor_ptr as *mut _, 1, acl.as_ptr().cast(), 0)
            } == 0
            {
                return Err(anyhow!("SetSecurityDescriptorDacl failed"));
            }

            // Stable descriptor pointer *before* moving anything: the SD
            // lives on the heap, so this address survives the move below.
            let attrs = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: descriptor_ptr.cast(),
                bInheritHandle: 0, // no handle inheritance
            };
            Ok(Self {
                _token_user: token_user,
                _acl: acl,
                _descriptor: descriptor,
                attrs,
            })
        }

        /// Pointer handed to tokio's
        /// `ServerOptions::create_with_security_attributes_raw`. Valid only
        /// for the duration of that synchronous call.
        pub(super) fn as_raw(&self) -> *mut core::ffi::c_void {
            &self.attrs as *const SECURITY_ATTRIBUTES as *mut core::ffi::c_void
        }
    }
}

// ---------------------------------------------------------------- listener

/// A command-channel endpoint bound/created **synchronously**, before the
/// owner spawns any task: on Unix a domain socket already bound into the
/// re-validated private directory (so a controller can connect the moment
/// the endpoint exists), on Windows the first named-pipe server instance,
/// with the owner-only DACL.
pub(super) struct Listener(
    #[cfg(unix)] tokio::net::UnixListener,
    #[cfg(windows)] tokio::net::windows::named_pipe::NamedPipeServer,
);

#[cfg(unix)]
pub(super) type Connection = tokio::net::UnixStream;
#[cfg(windows)]
pub(super) type Connection = tokio::net::windows::named_pipe::NamedPipeServer;

pub(super) type AcceptFuture<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<Connection>> + Send + 'a>>;

/// One command-channel accept step. Production uses [`PlatformAccept`]; the
/// trait is the deterministic failure-injection seam for tests.
pub(super) trait Acceptor {
    fn accept<'a>(&'a mut self, listener: &'a mut Listener) -> AcceptFuture<'a>;
}

#[cfg(unix)]
pub(super) struct PlatformAccept;

#[cfg(unix)]
impl PlatformAccept {
    pub(super) fn new(_dir: &Path) -> Self {
        Self
    }
}

#[cfg(unix)]
impl Acceptor for PlatformAccept {
    fn accept<'a>(&'a mut self, listener: &'a mut Listener) -> AcceptFuture<'a> {
        Box::pin(async move {
            let (stream, _) = listener
                .0
                .accept()
                .await
                .context("accepting command connection")?;
            Ok(stream)
        })
    }
}

#[cfg(windows)]
pub(super) struct PlatformAccept {
    dir: std::path::PathBuf,
}

#[cfg(windows)]
impl PlatformAccept {
    pub(super) fn new(dir: &Path) -> Self {
        Self {
            dir: dir.to_owned(),
        }
    }
}

#[cfg(windows)]
impl Acceptor for PlatformAccept {
    fn accept<'a>(&'a mut self, listener: &'a mut Listener) -> AcceptFuture<'a> {
        let dir = self.dir.clone();
        Box::pin(async move {
            if let Err(err) = listener.0.connect().await {
                // A failed ConnectNamedPipe leaves the instance unusable.
                // Create the replacement before dropping the old one so the
                // name is never free, then let the loop back off.
                let next = pipe_instance(&dir, false)?;
                let _old = std::mem::replace(&mut listener.0, next);
                return Err(anyhow::Error::new(err).context("accepting command connection"));
            }
            // The next instance exists before the connected one is returned
            // for handling, so the name is never free for another process.
            let mut backoff = AcceptBackoff::default();
            let next = loop {
                match pipe_instance(&dir, false) {
                    Ok(next) => break next,
                    Err(err) => backoff.wait("command pipe instance creation", &err).await,
                }
            };
            Ok(std::mem::replace(&mut listener.0, next))
        })
    }
}

/// Create the command-channel endpoint synchronously. Unix: re-validate the
/// state directory right before binding (binding into a directory that is no
/// longer owner-private would leak the channel) and remove any stale socket
/// file left by a dead owner. Windows: build the owner-only security
/// attributes and create the first pipe instance — this is where
/// `first_pipe_instance(true)` claims single ownership, so it must happen
/// before anything else can create a competing endpoint. Any failure is
/// returned; the channel simply does not exist (fail closed).
pub(super) fn prepare(dir: &Path) -> Result<Listener> {
    #[cfg(unix)]
    {
        let path = state_dir::socket_path(dir, true)?;
        state_dir::validate_private_dir(dir)?;
        match std::fs::remove_file(&path) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(err)
                    .with_context(|| format!("removing stale command socket {}", path.display()))
            }
        }
        let listener = tokio::net::UnixListener::bind(&path)
            .with_context(|| format!("binding command socket {}", path.display()))?;
        Ok(Listener(listener))
    }
    #[cfg(windows)]
    {
        Ok(Listener(pipe_instance(dir, true)?))
    }
}

/// One server instance of the command pipe. `first` claims the name: it fails
/// when another process already serves it.
#[cfg(windows)]
fn pipe_instance(
    dir: &Path,
    first: bool,
) -> Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    use tokio::net::windows::named_pipe::ServerOptions;

    let name = pipe_name(dir)?;
    let sec = windows_pipe::OwnerSecAttr::new()
        .context("building owner-only pipe security descriptor")?;
    // SAFETY: `sec.as_raw()` points to a fully initialized,
    // 4-byte-aligned (dword-aligned) `SECURITY_ATTRIBUTES`; its
    // descriptor is aligned likewise and every pointer it references
    // (SID inside the word-aligned `token_user` buffer, ACL inside
    // the word-aligned `acl` buffer) outlives this call.
    unsafe {
        ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .access_inbound(true)
            .access_outbound(true)
            .create_with_security_attributes_raw(&name, sec.as_raw())
    }
    // `sec` (and every buffer it keeps alive) is dropped at the end of
    // this synchronous function, before any `.await` in `listen`.
    .with_context(|| format!("creating command pipe {name}"))
}

/// Serve the command channel until a STOP or RESTART completes, then return
/// the outcome for the owner's main loop. The endpoint **must** have been
/// created synchronously beforehand with [`prepare`] and passed in here, so
/// the channel exists before the serving task is spawned.
#[cfg(unix)]
pub(crate) async fn listen(
    listener: Listener,
    session: std::sync::Arc<super::ownership::OwnerSession>,
    spec: LaunchSpec,
    hooks: std::sync::Arc<dyn GracefulStop>,
) -> Result<Outcome> {
    let acceptor = PlatformAccept::new(&session.dir);
    listen_with(listener, session, spec, hooks, acceptor).await
}

/// Closing the pipe while the client is still reading can truncate its reply.
/// After the shutdown, wait for the peer to close: read until EOF (the client
/// having seen the full reply) or until a bounded [`STEP_TIMEOUT`] — whichever
/// comes first — so a client that stays cannot stall the channel.
#[cfg(windows)]
async fn await_peer_close(stream: &mut (impl tokio::io::AsyncReadExt + Unpin)) {
    let drain = async {
        let mut buf = [0u8; 256];
        loop {
            if stream.read(&mut buf).await? == 0 {
                return Ok::<(), std::io::Error>(());
            }
        }
    };
    let _ = tokio::time::timeout(STEP_TIMEOUT, drain).await;
}

/// Windows: serve the named pipe created by [`prepare`], one server instance
/// per connection. An instance is not reused after `disconnect`: the end of one
/// connection stays in its read state and the next request reads as empty. The
/// next instance is created before the current one closes, so the name is never
/// free for another process and a controller always finds a listening instance.
/// Transient accept errors are retried with backoff while preserving this
/// next-instance invariant.
#[cfg(windows)]
pub(crate) async fn listen(
    listener: Listener,
    session: std::sync::Arc<super::ownership::OwnerSession>,
    spec: LaunchSpec,
    hooks: std::sync::Arc<dyn GracefulStop>,
) -> Result<Outcome> {
    let acceptor = PlatformAccept::new(&session.dir);
    listen_with(listener, session, spec, hooks, acceptor).await
}

/// Serve the command channel, surviving transient accept failures with an
/// exponential backoff until a STOP or RESTART completes.
pub(super) async fn listen_with<A>(
    mut listener: Listener,
    session: std::sync::Arc<super::ownership::OwnerSession>,
    spec: LaunchSpec,
    hooks: std::sync::Arc<dyn GracefulStop>,
    mut acceptor: A,
) -> Result<Outcome>
where
    A: Acceptor + Send,
{
    let mut backoff = AcceptBackoff::default();
    let outcome = loop {
        let stream = match acceptor.accept(&mut listener).await {
            Ok(stream) => stream,
            Err(err) => {
                backoff.wait("command connection accept", &err).await;
                continue;
            }
        };
        backoff.reset();
        if let Some(outcome) = serve_connection(stream, &session, &spec, hooks.as_ref()).await {
            #[cfg(unix)]
            if let Ok(path) = state_dir::socket_path(&session.dir, false) {
                let _ = std::fs::remove_file(&path);
            }
            break outcome;
        }
    };
    Ok(outcome)
}

async fn serve_connection(
    mut stream: impl tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    session: &super::ownership::OwnerSession,
    spec: &LaunchSpec,
    hooks: &dyn GracefulStop,
) -> Option<Outcome> {
    let request = read_line_bounded(&mut stream).await;
    if request.starts_with("ERR ") {
        let _ = write_reply(&mut stream, &request).await;
        let _ = stream.shutdown().await;
        #[cfg(windows)]
        await_peer_close(&mut stream).await;
        return None;
    }
    let (reply, outcome) = dispatch(&request, session, spec, hooks).await;
    // Deliver the reply fully before tearing down the connection.
    let _ = write_reply(&mut stream, &reply).await;
    let _ = stream.shutdown().await;
    #[cfg(windows)]
    await_peer_close(&mut stream).await;
    outcome
}

// -------------------------------------------------------------- controller

/// Connect to a live owner's command channel and exchange one request for
/// one reply. Sending and reading are bounded **only** by the caller's
/// outer `timeout` (plus the [`MAX_REPLY_BYTES`] length cap): a STOP/RESTART
/// reply legitimately arrives only after the owner's graceful stop has
/// finished, so there is deliberately no inner per-byte timeout here — the
/// pre-fix behavior of capping every byte at [`STEP_TIMEOUT`] made the
/// effective wait for a slow-but-honest reply 5s regardless of the caller's
/// 120s budget.
#[cfg(unix)]
pub(super) async fn transact(dir: &Path, request: &str, timeout: Duration) -> Result<String> {
    state_dir::validate_private_dir(dir)?;
    let path = state_dir::socket_path(dir, false)?;
    let mut stream = tokio::time::timeout(timeout, tokio::net::UnixStream::connect(&path))
        .await
        .context("timed out connecting to owner")?
        .with_context(|| format!("connecting to {}", path.display()))?;
    tokio::time::timeout(timeout, write_reply(&mut stream, request))
        .await
        .context("timed out sending command")?
        .context("sending command")?;
    let reply = tokio::time::timeout(timeout, read_reply(&mut stream))
        .await
        .context("timed out waiting for owner reply")?
        .context("reading owner reply")?;
    Ok(reply)
}

/// Windows: connect to the owner-only named pipe and exchange one request
/// for one reply, bounded by the caller's outer `timeout` exactly like the
/// Unix path (no inner per-byte cap; see [`transact`]). The owner's DACL
/// (built only from the current user's token SID) gates the connection.
#[cfg(windows)]
pub(super) async fn transact(dir: &Path, request: &str, timeout: Duration) -> Result<String> {
    use tokio::net::windows::named_pipe::ClientOptions;

    let name = pipe_name(dir)?;
    let mut stream = tokio::time::timeout(timeout, async {
        // While the owner answers another client and one more waits, `open`
        // fails with ERROR_PIPE_BUSY — retry briefly instead of failing the
        // whole command.
        loop {
            match ClientOptions::new().open(&name) {
                Ok(stream) => return Ok(stream),
                Err(err) if err.raw_os_error() == Some(231) /* ERROR_PIPE_BUSY */ => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                Err(err) => return Err(err),
            }
        }
    })
    .await
    .context("timed out connecting to owner")?
    .with_context(|| format!("connecting to {name}"))?;
    tokio::time::timeout(timeout, write_reply(&mut stream, request))
        .await
        .context("timed out sending command")?
        .context("sending command")?;
    let reply = tokio::time::timeout(timeout, read_reply(&mut stream))
        .await
        .context("timed out waiting for owner reply")?
        .context("reading owner reply")?;
    Ok(reply)
}

/// Read one newline-terminated reply, bounded in *length* only — no per-byte
/// time bound: the caller's outer timeout is the single, honest bound on how
/// long an owner may take to answer (see [`transact`]).
async fn read_reply(
    stream: &mut (impl tokio::io::AsyncReadExt + Unpin),
) -> std::io::Result<String> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = stream.read(&mut byte).await?;
        if n == 0 || byte[0] == b'\n' {
            break;
        }
        line.push(byte[0]);
        if line.len() > MAX_REPLY_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "reply too long",
            ));
        }
    }
    Ok(String::from_utf8_lossy(&line).into_owned())
}

/// Decide whether an owner's STATUS reply means *this* owner is ready with
/// the expected pid. The pid must be the first field after `OK running`;
/// exactly one `attempt=` field must match the expected attempt. Other
/// metadata fields are ignored, but duplicate pid/attempt fields are rejected.
fn status_reply_matches_attempt(reply: &str, pid: u32, expected_attempt: u64) -> bool {
    let mut tokens = reply.split_whitespace();
    let expected_pid = format!("pid={pid}");
    if tokens.next() != Some("OK")
        || tokens.next() != Some("running")
        || tokens.next() != Some(expected_pid.as_str())
    {
        return false;
    }

    let mut found_attempt = false;
    for token in tokens {
        if token.starts_with("pid=") {
            return false;
        }
        if token.starts_with("attempt=") {
            if found_attempt || token != format!("attempt={expected_attempt}") {
                return false;
            }
            found_attempt = true;
        }
    }
    found_attempt
}

/// Synchronous controller probe bound to an owner attempt token.
pub(super) fn probe_attempt(dir: &Path, pid: u32, attempt: u64) -> bool {
    let dir = dir.to_owned();
    let worker = std::thread::Builder::new()
        .name("lifecycle-probe".into())
        .spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return false;
            };
            rt.block_on(async move {
                match tokio::time::timeout(PROBE_TIMEOUT, transact(&dir, "STATUS", PROBE_TIMEOUT))
                    .await
                {
                    Ok(Ok(reply)) => status_reply_matches_attempt(&reply, pid, attempt),
                    _ => false,
                }
            })
        });
    match worker {
        Ok(handle) => handle.join().unwrap_or(false),
        Err(_) => false,
    }
}

// -------------------------------------------------------------------- tests

#[cfg(test)]
mod tests {
    use anyhow::Result;

    /// The controller reply read must not be bounded per-byte: an owner that
    /// only answers after a graceful-stop-shaped delay (well past the old 5s
    /// inner cap) must still get its full reply through. Uses a tokio duplex
    /// with `start_paused` so the delay is virtual time — no wall clock, no
    /// real sockets, no deadlock.
    #[tokio::test(start_paused = true)]
    async fn controller_reply_read_survives_delayed_owner_write() -> Result<()> {
        use std::time::Duration;

        use tokio::io::AsyncWriteExt;

        let (mut client, mut server) = tokio::io::duplex(64);
        let writer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(120)).await;
            server.write_all(b"OK stopped\n").await?;
            server.shutdown().await?;
            Ok::<(), std::io::Error>(())
        });
        let reply = super::read_reply(&mut client).await?;
        writer.await??;
        assert_eq!(reply.trim(), "OK stopped");
        Ok(())
    }

    /// `probe_attempt` must match the dispatcher's actual STATUS reply format:
    /// the pid and attempt tokens must equal the expected values exactly while
    /// trailing fields (`address=`, `uptime=`) are tolerated; wrong pids, non-running and
    /// malformed replies must all probe false.
    #[test]
    fn probe_parsing_matches_dispatcher_status_format() -> Result<()> {
        let pid = std::process::id();
        // Exactly what dispatch() answers for a running owner.
        let live = format!("OK running pid={pid} address=127.0.0.1:9050 uptime=42 attempt=3");
        assert!(super::status_reply_matches_attempt(&live, pid, 3));
        assert!(!super::status_reply_matches_attempt(&live, pid, 4));
        assert!(
            !super::status_reply_matches_attempt(&live, pid.wrapping_add(1), 3),
            "wrong pid with trailing fields must not match"
        );
        // Token-exact: no prefix confusion (`pid=1` must not satisfy `pid=12`).
        assert!(!super::status_reply_matches_attempt(
            "OK running pid=1 address=- uptime=0 attempt=3",
            12,
            3
        ));
        // Non-running and malformed replies never count as ready.
        assert!(!super::status_reply_matches_attempt("OK starting", pid, 3));
        assert!(!super::status_reply_matches_attempt(
            "ERR unknown command",
            pid,
            3
        ));
        assert!(!super::status_reply_matches_attempt("", pid, 3));
        Ok(())
    }

    #[test]
    fn probe_parser_requires_attempt_generation() -> Result<()> {
        let reply = "OK running pid=9 address=127.0.0.1:1 uptime=4 attempt=12";
        assert!(super::status_reply_matches_attempt(reply, 9, 12));
        assert!(!super::status_reply_matches_attempt(reply, 9, 13));
        assert!(!super::status_reply_matches_attempt(
            "OK running pid=12 address=127.0.0.1:9050 uptime=42 attempt=4 pid=1 attempt=3",
            1,
            3
        ));
        // PID must immediately follow `OK running`; later pid fields are duplicates.
        assert!(!super::status_reply_matches_attempt(
            "OK running address=- pid=9 attempt=12",
            9,
            12
        ));
        assert!(!super::status_reply_matches_attempt(
            "OK running pid=9 address=- attempt=12 pid=9",
            9,
            12
        ));
        // Exactly one attempt is required, even when duplicate values agree.
        assert!(!super::status_reply_matches_attempt(
            "OK running pid=9 attempt=12 attempt=12",
            9,
            12
        ));
        assert!(!super::status_reply_matches_attempt(
            "OK running pid=9 attempt=13 attempt=12",
            9,
            12
        ));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn probe_without_owner_is_false() {
        let dir = std::path::Path::new("/tmp").join(format!(
            "tor-socks5-probe-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&dir).expect("create probe test directory");
        assert!(!super::probe_attempt(&dir, std::process::id(), 1));
        let _ = std::fs::remove_dir_all(dir);
    }
}
