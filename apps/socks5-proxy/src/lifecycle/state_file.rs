//! Readiness/status record: the only state persisted, deliberately secret-free.
//!
//! Format is one `key = value` per line, values never containing newlines
//! (a path with an embedded newline is refused). Persisted via write-temp +
//! rename so a reader never observes a torn file. No reload semantics: this
//! record is pure observability, the PID is informational only and never
//! used to prove liveness or to signal (see the module docs in `mod.rs`).

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};

pub(super) const STATE_STARTING: &str = "starting";
pub(super) const STATE_RUNNING: &str = "running";
pub(super) const STATE_STOPPED: &str = "stopped";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Record {
    pub(super) state: String,
    /// Owner process id. Informational only — never polled, never signalled.
    pub(super) pid: u32,
    /// Bound proxy address, or `None` until the owner reports readiness.
    pub(super) address: Option<String>,
    /// Owner start time, Unix seconds (uptime basis).
    pub(super) started: u64,
    /// Canonical config path this directory was created for.
    pub(super) config: String,
    /// Attempt generation, used to fence late readiness publishers.
    pub(super) attempt: u64,
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn reject_unwritable(text: &str, what: &str) -> Result<()> {
    anyhow::ensure!(
        !text.contains('\n') && !text.contains('\r'),
        "{what} contains a newline and cannot be recorded safely"
    );
    Ok(())
}

fn render(rec: &Record) -> Result<String> {
    reject_unwritable(&rec.config, "config path")?;
    reject_unwritable(&rec.state, "state")?;
    if let Some(addr) = &rec.address {
        reject_unwritable(addr, "address")?;
    }
    Ok(format!(
        "state = {}\npid = {}\naddress = {}\nstarted = {}\nconfig = {}\nattempt = {}\n",
        rec.state,
        rec.pid,
        rec.address.as_deref().unwrap_or("-"),
        rec.started,
        rec.config,
        rec.attempt,
    ))
}

fn parse(text: &str) -> Result<Record> {
    let mut state = None;
    let mut pid = None;
    let mut address = None;
    let mut started = None;
    let mut config = None;
    let mut attempt = None;
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let (key, value) = line
            .split_once('=')
            .map(|(k, v)| (k.trim(), v.trim()))
            .context("malformed state record line")?;
        match key {
            "state" => state = Some(value.to_owned()),
            "pid" => pid = Some(value.parse::<u32>().context("bad pid in state record")?),
            "address" => address = Some(value.to_owned()),
            "started" => {
                started = Some(
                    value
                        .parse::<u64>()
                        .context("bad timestamp in state record")?,
                )
            }
            "config" => config = Some(value.to_owned()),
            "attempt" => {
                attempt = Some(
                    value
                        .parse::<u64>()
                        .context("bad attempt in state record")?,
                )
            }
            _ => {}
        }
    }
    Ok(Record {
        state: state.context("state record missing `state`")?,
        pid: pid.context("state record missing `pid`")?,
        address: match address.as_deref() {
            None | Some("-") | Some("") => None,
            Some(addr) => Some(addr.to_owned()),
        },
        started: started.context("state record missing `started`")?,
        config: config.context("state record missing `config`")?,
        attempt: attempt.unwrap_or(0),
    })
}

fn write_atomic(dir: &Path, rec: &Record) -> Result<()> {
    let text = render(rec)?;
    let tmp = dir.join("state.txt.tmp");
    std::fs::write(&tmp, text.as_bytes()).context("writing state temp file")?;
    std::fs::rename(&tmp, dir.join(super::state_dir::STATE_FILE))
        .context("renaming state file into place")
}

/// Record that an owner has acquired the lock and is starting the server.
pub(super) fn write_starting(dir: &Path, pid: u32, canonical_config: &str) -> Result<()> {
    let _guard = record_lock().lock().unwrap_or_else(|p| p.into_inner());
    write_atomic(
        dir,
        &Record {
            state: STATE_STARTING.to_owned(),
            pid,
            address: None,
            started: unix_now(),
            config: canonical_config.to_owned(),
            attempt: 1,
        },
    )
}

/// Serialize read/modify/write updates in the owner process.
fn record_lock() -> &'static std::sync::Mutex<()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    &LOCK
}

/// Begin a server attempt and remove any prior ready address.
pub(super) fn begin_attempt(dir: &Path) -> Result<u64> {
    let _guard = record_lock().lock().unwrap_or_else(|p| p.into_inner());
    let mut rec = read(dir)?.context("no state record to update")?;
    rec.state = STATE_STARTING.to_owned();
    rec.address = None;
    rec.attempt = rec
        .attempt
        .checked_add(1)
        .context("attempt counter exhausted")?;
    write_atomic(dir, &rec)?;
    Ok(rec.attempt)
}

/// Return the current record to starting without changing its attempt token.
pub(super) fn write_attempt_starting(dir: &Path, attempt: u64) -> Result<()> {
    let _guard = record_lock().lock().unwrap_or_else(|p| p.into_inner());
    let mut rec = read(dir)?.context("no state record to update")?;
    anyhow::ensure!(rec.attempt == attempt, "readiness attempt was superseded");
    rec.state = STATE_STARTING.to_owned();
    rec.address = None;
    write_atomic(dir, &rec)
}

pub(super) fn write_running_attempt(dir: &Path, attempt: u64, address: &str) -> Result<()> {
    let _guard = record_lock().lock().unwrap_or_else(|p| p.into_inner());
    let mut rec = read(dir)?.context("no state record to update")?;
    anyhow::ensure!(rec.attempt == attempt, "readiness attempt was superseded");
    rec.state = STATE_RUNNING.to_owned();
    rec.address = Some(address.to_owned());
    write_atomic(dir, &rec)
}

/// Clear an attempt's readiness without overwriting a newer generation.
pub(super) fn withdraw_attempt(dir: &Path, attempt: u64) -> Result<u64> {
    let _guard = record_lock().lock().unwrap_or_else(|p| p.into_inner());
    let mut rec = read(dir)?.context("no state record to update")?;
    if rec.attempt != attempt {
        return Ok(rec.attempt);
    }
    let next = rec
        .attempt
        .checked_add(1)
        .context("attempt counter exhausted")?;
    rec.attempt = next;
    rec.state = STATE_STARTING.to_owned();
    rec.address = None;
    write_atomic(dir, &rec)?;
    Ok(next)
}

/// Record readiness: the proxy is bound and serving.
#[cfg(test)]
pub(super) fn write_running(dir: &Path, address: &str) -> Result<()> {
    let _guard = record_lock().lock().unwrap_or_else(|p| p.into_inner());
    let mut rec = read(dir)?.context("no state record to update")?;
    rec.state = STATE_RUNNING.to_owned();
    rec.address = Some(address.to_owned());
    write_atomic(dir, &rec)
}

/// Record a graceful stop; keeps pid/started/config for `status` display.
pub(super) fn write_stopped(dir: &Path) -> Result<()> {
    let _guard = record_lock().lock().unwrap_or_else(|p| p.into_inner());
    let mut rec = read(dir)?.context("no state record to update")?;
    rec.state = STATE_STOPPED.to_owned();
    rec.address = None;
    write_atomic(dir, &rec)
}

/// Read the record, if any. `Err` only on corruption; `Ok(None)` when absent.
pub(super) fn read(dir: &Path) -> Result<Option<Record>> {
    read_checked(dir, None)
}

/// Read and additionally require the record to name `expected_config`.
pub(super) fn read_checked(dir: &Path, expected_config: Option<&str>) -> Result<Option<Record>> {
    let path = dir.join(super::state_dir::STATE_FILE);
    let text = match std::fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e).context("reading state record"),
    };
    let rec = parse(&text)?;
    if let Some(expected) = expected_config {
        if rec.config != expected {
            bail!(
                "state record belongs to config {}, not {}",
                rec.config,
                expected
            );
        }
    }
    Ok(Some(rec))
}
