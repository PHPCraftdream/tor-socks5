//! One registry drives discovery and dispatch. Visibility is not authorization.

use std::sync::Arc;

use mcp_jack::server::identity::VerifiedIdentity;
use serde_json::{json, Value};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;
use tor_socks5_server::{ServerMetrics, ServerStatus};

use super::{logs, manage, snapshot, Config};

// Process-wide: replacing an endpoint cannot bypass the budget while an old
// blocking read finishes. Never queue unbounded work on Tokio's blocking pool.
static LOG_READS: Semaphore = Semaphore::const_new(2);

pub(super) struct Tools {
    cfg: Arc<Config>,
    status: watch::Receiver<ServerStatus>,
    metrics: watch::Receiver<Option<ServerMetrics>>,
    config_path: std::path::PathBuf,
    audit: Arc<manage::Audit>,
    launch: manage::LaunchOverrides,
}

#[derive(Clone, Copy)]
enum Tool {
    Status,
    Config,
    LogTail,
    LogSearch,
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
    ConfigSet,
    DnsOverridesSet,
    McpJackSettingsSet,
    BridgeSettingsSet,
}

const TOOLS: &[Tool] = &[
    Tool::Status,
    Tool::Config,
    Tool::LogTail,
    Tool::LogSearch,
    Tool::UserList,
    Tool::UserAdd,
    Tool::UserRemove,
    Tool::UserSetPassword,
    Tool::UserSetEnabled,
    Tool::UserSetOnion,
    Tool::UserSetClients,
    Tool::UserSetPool,
    Tool::OnionList,
    Tool::OnionAdd,
    Tool::OnionRemove,
    Tool::OnionChange,
    Tool::BridgeList,
    Tool::BridgeAdd,
    Tool::BridgeRemove,
    Tool::ConfigSet,
    Tool::DnsOverridesSet,
    Tool::McpJackSettingsSet,
    Tool::BridgeSettingsSet,
];

impl Tool {
    fn name(self) -> &'static str {
        match self {
            Self::Status => "server_status",
            Self::Config => "config_read",
            Self::LogTail => "log_tail",
            Self::LogSearch => "log_search",
            Self::UserList => "user_list",
            Self::UserAdd => "user_add",
            Self::UserRemove => "user_remove",
            Self::UserSetPassword => "user_set_password",
            Self::UserSetEnabled => "user_set_enabled",
            Self::UserSetOnion => "user_set_onion",
            Self::UserSetClients => "user_set_clients",
            Self::UserSetPool => "user_set_pool",
            Self::OnionList => "onion_list",
            Self::OnionAdd => "onion_add",
            Self::OnionRemove => "onion_remove",
            Self::OnionChange => "onion_change",
            Self::BridgeList => "bridge_list",
            Self::BridgeAdd => "bridge_add",
            Self::BridgeRemove => "bridge_remove",
            Self::ConfigSet => "config_set",
            Self::DnsOverridesSet => "dns_overrides_set",
            Self::McpJackSettingsSet => "mcp_jack_settings_set",
            Self::BridgeSettingsSet => "bridge_settings_set",
        }
    }
    fn allowed(self, identity: &VerifiedIdentity) -> bool {
        matches!(self, Self::Status) || identity.admin()
    }
    fn action(self) -> Option<manage::Action> {
        use manage::Action::*;
        Some(match self {
            Self::UserList => UserList,
            Self::UserAdd => UserAdd,
            Self::UserRemove => UserRemove,
            Self::UserSetPassword => UserSetPassword,
            Self::UserSetEnabled => UserSetEnabled,
            Self::UserSetOnion => UserSetOnion,
            Self::UserSetClients => UserSetClients,
            Self::UserSetPool => UserSetPool,
            Self::OnionList => OnionList,
            Self::OnionAdd => OnionAdd,
            Self::OnionRemove => OnionRemove,
            Self::OnionChange => OnionChange,
            Self::BridgeList => BridgeList,
            Self::BridgeAdd => BridgeAdd,
            Self::BridgeRemove => BridgeRemove,
            Self::ConfigSet => ConfigSet,
            Self::DnsOverridesSet => DnsOverridesSet,
            Self::McpJackSettingsSet => McpJackSettingsSet,
            Self::BridgeSettingsSet => BridgeSettingsSet,
            _ => return None,
        })
    }
    fn definition(self) -> Value {
        let description = match self {
            Self::Status => "Read the current SOCKS5 server status.",
            Self::Config => "Read the redacted proxy configuration.",
            Self::LogTail => "Read recent proxy log entries.",
            Self::LogSearch => "Search the proxy logs.",
            Self::UserList => "List proxy users.",
            Self::UserAdd => "Add a proxy user.",
            Self::UserRemove => "Remove a proxy user.",
            Self::UserSetPassword => "Set a proxy user's password.",
            Self::UserSetEnabled => "Enable or disable a proxy user.",
            Self::UserSetOnion => "Allow or deny onion addresses for a proxy user.",
            Self::UserSetClients => "Set the allowed client addresses of a proxy user.",
            Self::UserSetPool => "Replace a hop pool for a proxy user.",
            Self::OnionList => "List onion services.",
            Self::OnionAdd => "Add an onion service.",
            Self::OnionRemove => "Removal is refused remotely; stop the proxy, then run tor-socks5 onion remove <nickname> --yes locally.",
            Self::OnionChange => "Modify an onion service.",
            Self::BridgeList => "List configured bridge identifiers.",
            Self::BridgeAdd => "Add a bridge line.",
            Self::BridgeRemove => "Remove a configured bridge by its opaque id.",
            Self::ConfigSet => "Set a proxy configuration key.",
            Self::DnsOverridesSet => "Replace the DNS overrides.",
            Self::McpJackSettingsSet => "Disable the mcp-jack management endpoint; accepts only enabled=false.",
            Self::BridgeSettingsSet => "Set a bridge pool setting by allowlisted bridges.* key.",
        };
        let required: &[&str] = match self {
            Self::UserAdd | Self::UserSetPassword => &["name", "password"],
            Self::UserRemove => &["name"],
            Self::UserSetEnabled | Self::UserSetOnion => &["name", "enabled"],
            Self::UserSetClients => &["name", "allowed_clients"],
            Self::UserSetPool => &["name", "hop", "values"],
            Self::OnionAdd | Self::OnionChange | Self::OnionRemove => &["nickname"],
            Self::BridgeList => &[],
            Self::BridgeAdd => &["line"],
            Self::BridgeRemove => &["id"],
            Self::ConfigSet => &["key", "value"],
            Self::DnsOverridesSet => &["overrides"],
            Self::McpJackSettingsSet => &["enabled"],
            Self::BridgeSettingsSet => &["key", "value"],
            _ => &[],
        };
        let props = match self {
            Self::UserList | Self::OnionList | Self::BridgeList | Self::Status | Self::Config => {
                json!({})
            }
            Self::UserAdd => {
                json!({"name":{"type":"string"},"password":{"type":"string"},"allow_onion":{"type":"boolean"}})
            }
            Self::UserRemove => json!({"name":{"type":"string"}}),
            Self::UserSetPassword => json!({"name":{"type":"string"},"password":{"type":"string"}}),
            Self::UserSetEnabled | Self::UserSetOnion => {
                json!({"name":{"type":"string"},"enabled":{"type":"boolean"}})
            }
            Self::UserSetClients => {
                json!({"name":{"type":"string"},"allowed_clients":{"oneOf":[{"type":"array","items":{"type":"string"}},{"type":"null"}]}})
            }
            Self::UserSetPool => {
                json!({"name":{"type":"string"},"hop":{"enum":["pre","post"]},"values":{"type":"array","items":{"type":"string"}}})
            }
            Self::OnionRemove => json!({"nickname":{"type":"string"}}),
            Self::OnionAdd | Self::OnionChange => {
                json!({"nickname":{"type":"string"},"enabled":{"type":"boolean"},"ports":{"type":"array","items":{"type":"string"}},"circuit_hops":{"type":"integer"},"bridge_group":{"type":["string","null"]},"bridges":{"type":["integer","null"]}})
            }
            Self::BridgeAdd => json!({"line":{"type":"string"}}),
            Self::BridgeRemove => json!({"id":{"type":"string"}}),
            Self::ConfigSet => json!({"key":{"type":"string"},"value":{}}),
            Self::DnsOverridesSet => json!({"overrides":{"type":"array"}}),
            Self::McpJackSettingsSet => json!({"enabled":{"enum":[false]}}),
            Self::BridgeSettingsSet => json!({"key":{"type":"string"},"value":{}}),
            Self::LogTail | Self::LogSearch => {
                return json!({"name":self.name(),"description":description,"inputSchema":logs::schema(matches!(self, Self::LogTail))})
            }
        };
        json!({"name":self.name(),"description":description,"inputSchema":{"type":"object","properties":props,"required":required,"additionalProperties":false}})
    }
}

pub(super) fn list(identity: &VerifiedIdentity) -> Value {
    let tools: Vec<_> = TOOLS
        .iter()
        .copied()
        .filter(|tool| tool.allowed(identity))
        .map(Tool::definition)
        .collect();
    json!({"tools":tools})
}

impl Tools {
    pub(super) fn new(
        cfg: Config,
        status: watch::Receiver<ServerStatus>,
        metrics: watch::Receiver<Option<ServerMetrics>>,
        config_path: std::path::PathBuf,
        audit: Arc<manage::Audit>,
    ) -> Self {
        Self {
            cfg: Arc::new(cfg),
            status,
            metrics,
            config_path,
            audit,
            launch: manage::LaunchOverrides::default(),
        }
    }

    /// Captured once at bind time; applied to launch validation only.
    pub(super) fn with_launch_overrides(mut self, launch: manage::LaunchOverrides) -> Self {
        self.launch = launch;
        self
    }

    pub(super) async fn call(
        &self,
        identity: &VerifiedIdentity,
        params: &Value,
    ) -> Result<Value, (i32, &'static str)> {
        let name = params["name"]
            .as_str()
            .ok_or((-32602, "Missing tool name"))?;
        let tool = TOOLS
            .iter()
            .copied()
            .find(|tool| tool.name() == name)
            .ok_or((-32602, "Unknown tool"))?;
        if !tool.allowed(identity) {
            return Err((-32600, "Administrator required"));
        }
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let fields = args
            .as_object()
            .ok_or((-32602, "Expected object arguments"))?;
        let result = match tool {
            Tool::Status | Tool::Config if !fields.is_empty() => {
                return Err((-32602, "Unexpected arguments"));
            }
            Tool::Status => {
                let status = self.status.borrow().clone();
                let metrics = self.metrics.borrow().clone();
                Ok(snapshot::status(&self.cfg, &status, metrics.as_ref()))
            }
            Tool::Config => Ok(snapshot::config(&self.cfg)),
            Tool::LogTail | Tool::LogSearch => {
                self.read_logs(args, matches!(tool, Tool::LogTail)).await
            }
            _ => self.manage(identity, tool, args).await,
        };
        Ok(match result {
            Ok(value) => json!({
                "content":[{"type":"text", "text":value.to_string()}],
                "structuredContent":value,
                "isError":false
            }),
            Err(reason) => json!({"content":[{"type":"text", "text":reason}], "isError":true}),
        })
    }

    /// Cancel semantics: dropping this future cancels work still queued in the
    /// set, but a mutation already running on the blocking pool finishes — its
    /// audit intent/outcome records are always written before the result.
    async fn manage(
        &self,
        identity: &VerifiedIdentity,
        tool: Tool,
        args: Value,
    ) -> Result<Value, &'static str> {
        let action = tool.action().ok_or("Unsupported tool")?;
        if matches!(
            tool,
            Tool::UserAdd
                | Tool::UserSetPassword
                | Tool::UserSetPool
                | Tool::BridgeAdd
                | Tool::BridgeRemove
        ) && !identity.encrypted()
        {
            return Err("Transport must be encrypted for credential changes");
        }
        static MANAGE: Semaphore = Semaphore::const_new(1);
        let permit = MANAGE.try_acquire().map_err(|_| "Management worker busy")?;
        let path = self.config_path.clone();
        let active_mcp_jack = self.cfg.mcp_jack.listen;
        let audit = Arc::clone(&self.audit);
        let actor = identity.kid().to_owned();
        let launch = self.launch.clone();
        // Startup config snapshot: the same value handed to `Server::builder`,
        // so user CRUD resolves the registry the live server loaded.
        let startup = Arc::clone(&self.cfg);
        let mut jobs = JoinSet::new();
        jobs.spawn_blocking(move || {
            let _permit = permit;
            let mutation = !matches!(tool, Tool::UserList | Tool::OnionList | Tool::BridgeList);
            if mutation {
                audit
                    .record(&actor, tool.name(), "intent", "pending")
                    .map_err(|_| "Audit unavailable; configuration was not changed")?;
            }
            let result = manage::run(&path, &startup, action, args, active_mcp_jack, &launch);
            if mutation {
                audit
                    .record(
                        &actor,
                        tool.name(),
                        "outcome",
                        if result.is_ok() { "success" } else { "failure" },
                    )
                    .map_err(|_| {
                        "Could not audit outcome; inspect configuration before retrying"
                    })?;
            }
            result
        });
        jobs.join_next()
            .await
            .and_then(Result::ok)
            .ok_or("Management worker failed")?
    }

    /// Cancel-safe: dropping the set aborts queued work. A started blocking
    /// operation cannot be aborted, so the closure owns the permit until exit.
    async fn read_logs(&self, args: Value, tail: bool) -> Result<Value, &'static str> {
        let permit = LOG_READS.try_acquire().map_err(|_| "Log reader busy")?;
        let cfg = Arc::clone(&self.cfg);
        let mut reads = JoinSet::new();
        reads.spawn_blocking(move || {
            let _permit = permit;
            logs::query(&cfg, args, tail)
        });
        match reads.join_next().await {
            Some(Ok(result)) => result,
            _ => Err("Log reader failed"),
        }
    }
}
