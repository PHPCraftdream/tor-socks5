//! One registry drives discovery and dispatch. Visibility is not authorization.

use std::sync::Arc;

use mcp_jack::server::identity::VerifiedIdentity;
use serde_json::{json, Value};
use tokio::sync::{watch, Semaphore};
use tokio::task::JoinSet;
use tor_socks5_server::{ServerMetrics, ServerStatus};

use super::{logs, snapshot, Config};

// Process-wide: replacing an endpoint cannot bypass the budget while an old
// blocking read finishes. Never queue unbounded work on Tokio's blocking pool.
static LOG_READS: Semaphore = Semaphore::const_new(2);

pub(super) struct Tools {
    cfg: Arc<Config>,
    status: watch::Receiver<ServerStatus>,
    metrics: watch::Receiver<Option<ServerMetrics>>,
}

#[derive(Clone, Copy)]
enum Tool {
    Status,
    Config,
    LogTail,
    LogSearch,
}

const TOOLS: &[Tool] = &[Tool::Status, Tool::Config, Tool::LogTail, Tool::LogSearch];

impl Tool {
    fn name(self) -> &'static str {
        match self {
            Self::Status => "server_status",
            Self::Config => "config_read",
            Self::LogTail => "log_tail",
            Self::LogSearch => "log_search",
        }
    }

    fn allowed(self, identity: &VerifiedIdentity) -> bool {
        matches!(self, Self::Status) || identity.admin()
    }

    fn definition(self) -> Value {
        let description = match self {
            Self::Status => {
                "Read live server status and the startup bridge configuration snapshot."
            }
            Self::Config => "Read the redacted startup configuration snapshot.",
            Self::LogTail => "Read recent proxy log entries.",
            Self::LogSearch => "Search the proxy logs.",
        };
        let schema = match self {
            Self::Status | Self::Config => {
                json!({"type":"object", "properties":{}, "additionalProperties":false})
            }
            Self::LogTail => logs::schema(true),
            Self::LogSearch => logs::schema(false),
        };
        json!({"name":self.name(), "description":description, "inputSchema":schema})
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
    ) -> Self {
        Self {
            cfg: Arc::new(cfg),
            status,
            metrics,
        }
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
