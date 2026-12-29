//! The JSON request of the app.

use serde::Deserialize;
use serde_json::{Map, Value};

#[derive(Deserialize)]
pub(super) struct Request {
    #[serde(flatten)]
    pub(super) op: Op,
    #[serde(default = "default_timeout_ms")]
    pub(super) timeout_ms: u64,
}

fn default_timeout_ms() -> u64 {
    30_000
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub(super) enum Op {
    /// A key pair for a new server entry.
    NewKey,
    /// The server entry of a credential file (tor-socks5 and netivri write
    /// the same format), or with `key` of connection data without a secret.
    ReadCredential {
        text: String,
        /// The private key that belongs to it, base64url.
        key: Option<String>,
    },
    /// Registers the key with a one-time invite.
    Enroll {
        server: Server,
        invite: String,
        name: String,
    },
    Whoami {
        server: Server,
    },
    Tools {
        server: Server,
    },
    Call {
        server: Server,
        tool: String,
        #[serde(default)]
        arguments: Map<String, Value>,
    },
}

/// No `Debug`: it holds the private key.
#[derive(Clone, PartialEq, Eq, Deserialize)]
pub(super) struct Server {
    /// `http://host:port/mcp-jack`.
    pub(super) url: String,
    pub(super) audience: String,
    pub(super) public_key: String,
    /// The client's private key.
    pub(super) key: String,
    pub(super) route: Route,
}

/// How to reach the server. Without a default: a direct connection shows the
/// server's address to the network, so the app has to ask for it.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Route {
    Direct,
    /// Tor's local proxy; names, `.onion` included, are resolved by it.
    Socks5 {
        port: u16,
        username: String,
        password: String,
    },
}
