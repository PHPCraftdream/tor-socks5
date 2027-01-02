//! One registry drives discovery and dispatch. Visibility is not authorization.

use std::sync::Arc;

use mcp_jack::server::identity::VerifiedIdentity;
use serde_json::{json, Value};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;
use tor_socks5_server::{PoolHop, ServerMetrics, ServerStatus};

use super::{logs, manage, snapshot, Apply, Config, LogConfig};

/// Lets the answer leave before the listener closes.
pub(super) const APPLY_DELAY: std::time::Duration = std::time::Duration::from_secs(1);

// Process-wide: replacing an endpoint cannot bypass the budget while an old
// blocking read finishes. Never queue unbounded work on Tokio's blocking pool.
static LOG_READS: Semaphore = Semaphore::const_new(2);

pub(super) struct Tools {
    cfg: Arc<Config>,
    /// The `log` config `init_server_process` started with; logging is
    /// configured once per process and does not change across `config_apply`.
    active_log: Arc<LogConfig>,
    status: watch::Receiver<ServerStatus>,
    metrics: watch::Receiver<Option<ServerMetrics>>,
    config_path: std::path::PathBuf,
    audit: Arc<manage::Audit>,
    launch: manage::LaunchOverrides,
    apply: Apply,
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
    ConfigGet,
    ConfigSet,
    ConfigFileRead,
    ConfigFileWrite,
    DnsOverridesSet,
    McpJackSettingsSet,
    BridgeSettingsSet,
    PoolList,
    PoolQuarantine,
    PoolRelease,
    ConfigApply,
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
    Tool::ConfigGet,
    Tool::ConfigSet,
    Tool::ConfigFileRead,
    Tool::ConfigFileWrite,
    Tool::DnsOverridesSet,
    Tool::McpJackSettingsSet,
    Tool::BridgeSettingsSet,
    Tool::PoolList,
    Tool::PoolQuarantine,
    Tool::PoolRelease,
    Tool::ConfigApply,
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
            Self::ConfigGet => "config_get",
            Self::ConfigSet => "config_set",
            Self::ConfigFileRead => "config_file_read",
            Self::ConfigFileWrite => "config_file_write",
            Self::DnsOverridesSet => "dns_overrides_set",
            Self::McpJackSettingsSet => "mcp_jack_settings_set",
            Self::BridgeSettingsSet => "bridge_settings_set",
            Self::PoolList => "pool_list",
            Self::PoolQuarantine => "pool_quarantine",
            Self::PoolRelease => "pool_release",
            Self::ConfigApply => "config_apply",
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
            Self::ConfigGet => ConfigGet,
            Self::ConfigSet => ConfigSet,
            Self::ConfigFileRead => ConfigFileRead,
            Self::ConfigFileWrite => ConfigFileWrite,
            Self::DnsOverridesSet => DnsOverridesSet,
            Self::McpJackSettingsSet => McpJackSettingsSet,
            Self::BridgeSettingsSet => BridgeSettingsSet,
            Self::ConfigApply => ConfigApply,
            _ => return None,
        })
    }
    fn definition(self) -> Value {
        let description = match self {
            Self::Status => "Read the current SOCKS5 server status.",
            Self::Config => "Read the redacted proxy configuration.",
            Self::LogTail => {
                "Tail logs; recognized secrets may be masked, but masking is partial and results can remain sensitive."
            }
            Self::LogSearch => {
                "Search masked log messages; matches are checked after masking. Masking is partial; results can remain sensitive."
            }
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
            Self::OnionRemove => {
                "Remove an onion service from the onion services file. Only a key already copied into the local Arti keystore survives: tor-socks5 onion remove NAME on the machine shows that leftover address and erases the key with --yes. A key that lived only in the file is gone with the entry; until the copy is erased a new service with the same nickname takes the old key and address."
            }
            Self::OnionChange => "Modify an onion service.",
            Self::BridgeList => "List configured bridge identifiers.",
            Self::BridgeAdd => "Add a bridge line.",
            Self::BridgeRemove => "Remove a configured bridge by its opaque id.",
            Self::ConfigGet => {
                "Read saved main settings, including secrets. Requires an encrypted session; use config_read for diagnostics."
            }
            Self::ConfigSet => {
                "Set any setting of the main config by its dotted name, such as conn_health.interval_secs. null restores the default."
            }
            Self::ConfigFileRead => {
                "Read a whole config file, secrets included. Requires an encrypted session; use config_read for diagnostics."
            }
            Self::ConfigFileWrite => {
                "Replace a config file: main, bridges or onion. Requires an encrypted session; use config_read for diagnostics. A text the server would not start with is refused."
            }
            Self::DnsOverridesSet => "Replace the DNS overrides.",
            Self::McpJackSettingsSet => {
                "Turn the mcp-jack management endpoint on or off. Off cuts this connection at the next start."
            }
            Self::BridgeSettingsSet => "Set a bridge pool setting by allowlisted bridges.* key.",
            Self::PoolList => {
                "List the proxies of the pre and post pools in use with their health. No credentials."
            }
            Self::PoolQuarantine => {
                "Take a pool proxy out of rotation now; background probes bring it back. Not persisted."
            }
            Self::PoolRelease => {
                "Put a quarantined pool proxy back into rotation now. Not persisted."
            }
            Self::ConfigApply => {
                "Start the server again with the saved configuration, in the same process. Open connections close. A configuration that does not start is rolled back; see config_apply in server_status."
            }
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
            Self::ConfigFileRead => &["file"],
            Self::ConfigFileWrite => &["file", "text"],
            Self::DnsOverridesSet => &["overrides"],
            Self::McpJackSettingsSet => &["enabled"],
            Self::BridgeSettingsSet => &["key", "value"],
            Self::PoolQuarantine | Self::PoolRelease => &["hop", "address"],
            _ => &[],
        };
        let props = match self {
            Self::UserList
            | Self::OnionList
            | Self::BridgeList
            | Self::Status
            | Self::Config
            | Self::PoolList
            | Self::ConfigGet
            | Self::ConfigApply => {
                json!({})
            }
            Self::PoolQuarantine | Self::PoolRelease => {
                json!({"hop":{"enum":["pre","post"]},"address":{"type":"string","description":"IP:port"}})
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
            Self::ConfigFileRead => json!({"file":{"enum":["main","bridges","onion"]}}),
            Self::ConfigFileWrite => {
                json!({"file":{"enum":["main","bridges","onion"]},"text":{"type":"string"}})
            }
            Self::DnsOverridesSet => json!({"overrides":{"type":"array"}}),
            Self::McpJackSettingsSet => json!({"enabled":{"type":"boolean"}}),
            Self::BridgeSettingsSet => json!({"key":{"type":"string"},"value":{}}),
            Self::LogTail | Self::LogSearch => {
                return json!({"name":self.name(),"description":description,"inputSchema":logs::schema(matches!(self, Self::LogTail))});
            }
        };
        json!({"name":self.name(),"description":description,"inputSchema":{"type":"object","properties":props,"required":required,"additionalProperties":false}})
    }
}

const NO_POOLS: &str = "Pools are unavailable until the server runs";

fn pool_target(args: &Value) -> Result<(PoolHop, std::net::SocketAddr), &'static str> {
    const EXPECTED: &str = "Expected hop pre or post and address IP:port";
    if args.as_object().is_none_or(|fields| fields.len() != 2) {
        return Err(EXPECTED);
    }
    let hop = match args["hop"].as_str() {
        Some("pre") => PoolHop::Pre,
        Some("post") => PoolHop::Post,
        _ => return Err(EXPECTED),
    };
    let address = args["address"].as_str().and_then(|text| text.parse().ok());
    Ok((hop, address.ok_or(EXPECTED)?))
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
        active_log: LogConfig,
        status: watch::Receiver<ServerStatus>,
        metrics: watch::Receiver<Option<ServerMetrics>>,
        config_path: std::path::PathBuf,
        audit: Arc<manage::Audit>,
    ) -> Self {
        Self {
            cfg: Arc::new(cfg),
            active_log: Arc::new(active_log),
            status,
            metrics,
            config_path,
            audit,
            launch: manage::LaunchOverrides::default(),
            apply: Apply::default(),
        }
    }

    pub(super) fn with_apply(mut self, apply: Apply) -> Self {
        self.apply = apply;
        self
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
            Tool::Status | Tool::Config | Tool::PoolList if !fields.is_empty() => {
                return Err((-32602, "Unexpected arguments"));
            }
            Tool::Status => {
                let status = self.status.borrow().clone();
                let metrics = self.metrics.borrow().clone();
                let mut value = snapshot::status(&self.cfg, &status, metrics.as_ref());
                if let Some(outcome) = self.apply.outcome() {
                    value["config_apply"] = json!(outcome);
                }
                Ok(value)
            }
            Tool::Config => Ok(snapshot::config(&self.cfg)),
            Tool::PoolList => match self.metrics.borrow().as_ref() {
                Some(metrics) => Ok(snapshot::pools(metrics.pools())),
                None => Err(NO_POOLS),
            },
            Tool::PoolQuarantine | Tool::PoolRelease => {
                self.change_pool(identity, tool, &args).await
            }
            Tool::LogTail | Tool::LogSearch => {
                self.read_logs(args, matches!(tool, Tool::LogTail)).await
            }
            _ => self.manage(identity, tool, args).await,
        };
        if matches!(tool, Tool::ConfigApply) && result.is_ok() {
            // Report `applying` in status immediately, before replying; the
            // delayed task only fires the stop signal (not tied to the
            // connection: the client may be gone by then).
            self.apply.prepare();
            let apply = self.apply.clone();
            tokio::spawn(async move {
                tokio::time::sleep(APPLY_DELAY).await;
                apply.fire();
            });
        }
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
                | Tool::ConfigGet
                | Tool::ConfigSet
                | Tool::ConfigFileRead
                | Tool::ConfigFileWrite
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
        let active_log = Arc::clone(&self.active_log);
        let mut jobs = JoinSet::new();
        jobs.spawn_blocking(move || {
            let _permit = permit;
            let mutation = !matches!(tool, Tool::UserList | Tool::OnionList | Tool::BridgeList);
            if mutation {
                audit
                    .record(&actor, tool.name(), "intent", "pending")
                    .map_err(|_| "Audit unavailable; configuration was not changed")?;
            }
            let result = manage::run(
                &path,
                &startup,
                &active_log,
                action,
                args,
                active_mcp_jack,
                &launch,
            );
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

    /// Cancel semantics as in [`Self::manage`].
    async fn change_pool(
        &self,
        identity: &VerifiedIdentity,
        tool: Tool,
        args: &Value,
    ) -> Result<Value, &'static str> {
        let (hop, address) = pool_target(args)?;
        let metrics = self.metrics.borrow().clone().ok_or(NO_POOLS)?;
        let audit = Arc::clone(&self.audit);
        let actor = identity.kid().to_owned();
        let mut jobs = JoinSet::new();
        jobs.spawn_blocking(move || {
            audit
                .record(&actor, tool.name(), "intent", "pending")
                .map_err(|_| "Audit unavailable; the pool was not changed")?;
            let changed = if matches!(tool, Tool::PoolQuarantine) {
                metrics.pools().quarantine(hop, address)
            } else {
                metrics.pools().release(hop, address)
            };
            let status = if changed > 0 { "success" } else { "failure" };
            audit
                .record(&actor, tool.name(), "outcome", status)
                .map_err(|_| "Could not audit outcome; check pool_list before retrying")?;
            if changed == 0 {
                return Err("No such proxy in a pool in use");
            }
            Ok(json!({ "changed": changed }))
        });
        jobs.join_next()
            .await
            .and_then(Result::ok)
            .ok_or("Pool worker failed")?
    }

    /// Cancel-safe: dropping the set aborts queued work. A started blocking
    /// operation cannot be aborted, so the closure owns the permit until exit.
    async fn read_logs(&self, args: Value, tail: bool) -> Result<Value, &'static str> {
        let permit = LOG_READS.try_acquire().map_err(|_| "Log reader busy")?;
        let active_log = Arc::clone(&self.active_log);
        let mut reads = JoinSet::new();
        reads.spawn_blocking(move || {
            let _permit = permit;
            logs::query(&active_log, args, tail)
        });
        match reads.join_next().await {
            Some(Ok(result)) => result,
            _ => Err("Log reader failed"),
        }
    }
}
