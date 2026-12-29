//! Proxy chains for the app: one local SOCKS5 listener whose login selects a
//! chain. A chain is a list of steps, each a group of proxies of which one is
//! used; the last one is what sites see. Tor and netivri take part as steps
//! with their own local SOCKS5 listener. The engine of `resocks5-net` picks
//! the proxies, blames the step that failed and rests the ones that are down.
//!
//! A chain that has no working path fails the connection. Nothing here ever
//! connects to a target directly. Logins, passwords and proxy addresses never
//! reach the log or an error text.

mod route;
mod server;

use std::sync::{Mutex, MutexGuard};

use serde::Deserialize;
use serde_json::{json, Value};

use server::Server;

/// No `Debug`: it is made of credentials.
#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Request {
    /// Replaces all chains. Connections of a chain that is gone are closed; a
    /// chain that did not change keeps its connections and what it learned.
    Set { chains: Vec<ChainSpec> },
    /// Which steps have a proxy that is not resting.
    Health,
    /// Closes the listener and every connection.
    Stop,
}

#[derive(Clone, PartialEq, Eq, Deserialize)]
struct ChainSpec {
    login: String,
    password: String,
    /// `scheme://[user:password@]host:port`, first step first.
    steps: Vec<Vec<String>>,
}

static SERVER: Mutex<Option<Server>> = Mutex::new(None);

fn server() -> MutexGuard<'static, Option<Server>> {
    SERVER.lock().unwrap_or_else(|p| p.into_inner())
}

/// Answers `{"ok": …}` or `{"error": "…"}`, the error without any input.
pub(crate) fn handle(request: &str) -> String {
    let answer = match serde_json::from_str::<Request>(request) {
        Ok(request) => run(request),
        // The parser's own text can quote a password.
        Err(_) => Err("the request is not valid"),
    };
    match answer {
        Ok(value) => json!({ "ok": value }),
        Err(why) => json!({ "error": why }),
    }
    .to_string()
}

fn run(request: Request) -> Result<Value, &'static str> {
    let mut slot = server();
    match request {
        Request::Set { chains } => {
            let running = match slot.as_ref() {
                Some(running) => running,
                None => slot.insert(Server::start().map_err(|_| "the listener cannot start")?),
            };
            running.replace(chains)?;
            Ok(json!({ "port": running.port() }))
        }
        Request::Health => Ok(match slot.as_ref() {
            Some(running) => json!({ "port": running.port(), "chains": running.health() }),
            None => json!({ "port": null, "chains": {} }),
        }),
        Request::Stop => {
            // Dropped outside the lock: it waits for the runtime.
            let stopped = slot.take();
            drop(slot);
            drop(stopped);
            Ok(Value::Null)
        }
    }
}

#[cfg(test)]
mod tests;
