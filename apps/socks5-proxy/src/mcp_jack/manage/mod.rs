//! mcp-jack management wiring and the shared redacted action audit writer.

mod bridge_settings;
mod bridges;
mod launch;
mod onion;
mod settings;
mod users;

use mcp_jack::error::JackError;
use mcp_jack::server::audit::{AuditEvent, AuditSink};
use std::fs::File;
use std::io::Write;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

use launch::startup_users_path;
pub(crate) use launch::LaunchOverrides;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Action {
    UserList,
    UserAdd,
    UserRemove,
    UserSetPassword,
    UserSetEnabled,
    UserSetOnion,
    UserSetClients,
    UserSetPool,
    OnionList,
    OnionAdd,
    OnionRemove,
    OnionChange,
    BridgeList,
    BridgeAdd,
    BridgeRemove,
    ConfigGet,
    ConfigSet,
    ConfigFileRead,
    ConfigFileWrite,
    DnsOverridesSet,
    McpJackSettingsSet,
    BridgeSettingsSet,
    ConfigApply,
}

#[derive(Serialize)]
struct Event<'a> {
    actor_kid: &'a str,
    timestamp: i64,
    tool: &'static str,
    phase: &'static str,
    status: &'static str,
}

/// Shared, already-open handle: native Jack events and application records cannot
/// independently reopen the file and interleave multi-write JSONL records.
pub(super) struct Audit {
    file: Mutex<File>,
}

impl Audit {
    pub(super) fn new(file: File) -> Self {
        Self {
            file: Mutex::new(file),
        }
    }
    pub(super) fn record(
        &self,
        actor_kid: &str,
        tool: &'static str,
        phase: &'static str,
        status: &'static str,
    ) -> Result<(), ()> {
        let mut file = self.file.lock().map_err(|_| ())?;
        let timestamp = i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| ())?
                .as_secs(),
        )
        .map_err(|_| ())?;
        serde_json::to_writer(
            &mut *file,
            &Event {
                actor_kid,
                timestamp,
                tool,
                phase,
                status,
            },
        )
        .map_err(|_| ())?;
        file.write_all(b"\n")
            .and_then(|_| file.sync_data())
            .map_err(|_| ())
    }
}

impl AuditSink for Audit {
    fn record(&self, event: AuditEvent) -> Result<(), JackError> {
        let failed = |_| JackError::new(500, "internal", "audit write failed");
        let mut line = serde_json::to_vec(&event)
            .map_err(|_| JackError::new(500, "internal", "audit encode failed"))?;
        line.push(b'\n');
        let mut file = self
            .file
            .lock()
            .map_err(|_| JackError::new(500, "internal", "audit lock failed"))?;
        file.write_all(&line)
            .and_then(|_| file.sync_data())
            .map_err(failed)
    }
}

/// Shared manage entry point. `startup` is the config snapshot the server
/// started with (captured in `Tools` from the same value handed to
/// `Server::builder`), so user CRUD resolves the registry the live process
/// actually loaded. No production fallback for an unreadable main config.
pub(super) fn run(
    path: &std::path::Path,
    startup: &crate::config::Config,
    active_log: &crate::config::LogConfig,
    action: Action,
    args: serde_json::Value,
    active_mcp_jack: std::net::SocketAddr,
    launch: &LaunchOverrides,
) -> Result<serde_json::Value, &'static str> {
    match action {
        Action::UserList
        | Action::UserAdd
        | Action::UserRemove
        | Action::UserSetPassword
        | Action::UserSetEnabled
        | Action::UserSetOnion
        | Action::UserSetClients
        | Action::UserSetPool => users::run(path, startup, launch, action, args),
        Action::OnionList | Action::OnionAdd | Action::OnionRemove | Action::OnionChange => {
            onion::run_with_launch(path, action, args, active_mcp_jack, launch)
        }
        Action::BridgeList | Action::BridgeAdd | Action::BridgeRemove => {
            bridges::run(path, action, args)
        }
        Action::ConfigGet
        | Action::ConfigSet
        | Action::ConfigFileRead
        | Action::ConfigFileWrite
        | Action::DnsOverridesSet
        | Action::McpJackSettingsSet => settings::run(path, action, args, launch),
        Action::BridgeSettingsSet => bridge_settings::run(path, args, launch),
        Action::ConfigApply => launch::check_saved(path, active_log, args, launch),
    }
}
