//! The local listener: the login of a connection selects its chain.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use resocks5_net::connect::tunnel::tunnel_with_timeouts;
use resocks5_net::connect::HostPort;
use resocks5_net::server::Reply;
use serde_json::{Map, Value};
use socks5_proto::ProofVerifier;
use tokio::net::{TcpListener, TcpStream};
use tokio::runtime::Runtime;
use tokio::sync::Semaphore;
use tokio::time::Instant;

use super::route::{ProbeAdmission, Route};
use super::ChainSpec;

const MAX_CONNECTIONS: usize = 512;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const REPLY_TIMEOUT: Duration = Duration::from_secs(10);
/// Push connections of messengers stay silent for long.
const IDLE_TIMEOUT: Duration = Duration::from_secs(2 * 60 * 60);
const NO_LIMIT: Duration = Duration::ZERO;

#[derive(Default)]
struct Table(RwLock<HashMap<String, Arc<Route>>>);

impl Table {
    fn find(&self, login: &str) -> Option<Arc<Route>> {
        let routes = self.0.read().unwrap_or_else(|p| p.into_inner());
        routes.get(login).cloned()
    }
}

impl ProofVerifier for Table {
    type Proof = Arc<Route>;

    fn verify_proof(&self, username: &str, password: &str) -> Option<Self::Proof> {
        self.find(username)
            .filter(|route| same(route.spec().password.as_bytes(), password.as_bytes()))
    }

    fn username<'a>(&self, proof: &'a Self::Proof) -> &'a str {
        &proof.spec().login
    }
}

/// Takes as long for a wrong password as for a right one of its length.
fn same(expected: &[u8], given: &[u8]) -> bool {
    expected.len() == given.len()
        && expected
            .iter()
            .zip(given)
            .fold(0, |different, (a, b)| different | (a ^ b))
            == 0
}

pub(super) struct Server {
    table: Arc<Table>,
    port: u16,
    /// Dropping it closes the listener and every connection.
    runtime: Option<Runtime>,
}

impl Server {
    pub(super) fn start() -> std::io::Result<Self> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("chains")
            .enable_all()
            .build()?;
        let listener = runtime.block_on(TcpListener::bind((Ipv4Addr::LOCALHOST, 0)))?;
        let port = listener.local_addr()?.port();
        let table = Arc::new(Table::default());
        let admission = Arc::new(ProbeAdmission::default());
        runtime.spawn(listen(listener, Arc::clone(&table), admission));
        Ok(Self {
            table,
            port,
            runtime: Some(runtime),
        })
    }

    pub(super) fn port(&self) -> u16 {
        self.port
    }

    /// All or nothing: with one chain that is not valid nothing changes.
    pub(super) fn replace(&self, chains: Vec<ChainSpec>) -> Result<(), &'static str> {
        let mut next = HashMap::with_capacity(chains.len());
        for spec in chains {
            let route = match self.table.find(&spec.login) {
                Some(same) if *same.spec() == spec => same,
                _ => Arc::new(Route::new(spec)?),
            };
            if next.insert(route.spec().login.clone(), route).is_some() {
                return Err("two chains have the same login");
            }
        }
        let before = {
            let mut routes = self.table.0.write().unwrap_or_else(|p| p.into_inner());
            std::mem::replace(&mut *routes, next)
        };
        for (login, route) in before {
            let kept = self
                .table
                .find(&login)
                .is_some_and(|now| Arc::ptr_eq(&now, &route));
            if !kept {
                route.close();
            }
        }
        Ok(())
    }

    /// By login, which the app knows; no addresses.
    pub(super) fn health(&self) -> Map<String, Value> {
        let routes = self.table.0.read().unwrap_or_else(|p| p.into_inner());
        routes
            .iter()
            .map(|(login, route)| (login.clone(), route.health()))
            .collect()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_timeout(Duration::from_secs(1));
        }
    }
}

async fn listen(listener: TcpListener, table: Arc<Table>, admission: Arc<ProbeAdmission>) {
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let Ok(slot) = Arc::clone(&slots).acquire_owned().await else {
            return;
        };
        match listener.accept().await {
            Ok((client, _)) => {
                let table = Arc::clone(&table);
                let admission = Arc::clone(&admission);
                tokio::spawn(async move {
                    let _slot = slot;
                    serve(client, table, admission).await;
                });
            }
            // Out of descriptors, most likely: a pause lets some close.
            Err(_) => tokio::time::sleep(Duration::from_millis(200)).await,
        }
    }
}

async fn serve(mut client: TcpStream, table: Arc<Table>, admission: Arc<ProbeAdmission>) {
    let _ = client.set_nodelay(true);
    let deadline = Instant::now() + HANDSHAKE_TIMEOUT;
    let verifier: Arc<dyn ProofVerifier<Proof = Arc<Route>>> = Arc::clone(&table) as _;
    let Ok(verified) = socks5_proto::accept_verified(&mut client, deadline, Some(verifier)).await
    else {
        return;
    };
    let (mut request, Some(route)) = verified.into_parts() else {
        return;
    };
    let work = async {
        route.probe_rested(&admission);
        let target = HostPort::parse(request.target());
        let connected = match target {
            Some(target) => route.connect(target.host, target.port).await,
            None => Err(Reply::GeneralFailure),
        };
        let (reply, upstream) = match connected {
            Ok(upstream) => (Reply::Established, Some(upstream)),
            Err(reply) => (reply, None),
        };
        let told = tokio::time::timeout(REPLY_TIMEOUT, request.reply(&mut client, reply)).await;
        let (Ok(Ok(())), Some(mut upstream)) = (told, upstream) else {
            return;
        };
        // An HTTP client may have sent more than its request.
        let early = request.take_pipeline();
        if !early.is_empty() && write_buffered(&mut upstream, &early).await.is_err() {
            return;
        }
        let _ = tunnel_with_timeouts(client, upstream, IDLE_TIMEOUT, NO_LIMIT).await;
    };
    run_until_route_closed(&route, work).await;
}

async fn run_until_route_closed<F: std::future::Future<Output = ()>>(route: &Route, work: F) {
    tokio::select! {
        biased;
        () = route.closed() => {}
        () = work => {}
    }
}

async fn write_buffered<W: tokio::io::AsyncWrite + Unpin>(
    writer: &mut W,
    bytes: &[u8],
) -> std::io::Result<()> {
    tokio::time::timeout(
        REPLY_TIMEOUT,
        tokio::io::AsyncWriteExt::write_all(writer, bytes),
    )
    .await
    .unwrap_or_else(|_| {
        Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "buffered write timed out",
        ))
    })
}

#[cfg(test)]
#[path = "server_tests.rs"]
mod tests;
