use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use super::super::ipc::{self, AcceptFuture, Acceptor, Listener, PlatformAccept};
use super::super::{ownership::OwnerSession, spawn::LaunchSpec};
use super::TempConfig;

/// Wraps the real acceptor and fails the next accept with a synthetic error,
/// so the test is deterministic without depending on an OS-level accept fault.
struct FailOnce<A> {
    inner: A,
    remaining_failures: usize,
}

impl<A> FailOnce<A> {
    fn new(inner: A, failures: usize) -> Self {
        Self {
            inner,
            remaining_failures: failures,
        }
    }
}

impl<A: Acceptor> Acceptor for FailOnce<A> {
    fn accept<'a>(&'a mut self, listener: &'a mut Listener) -> AcceptFuture<'a> {
        if self.remaining_failures > 0 {
            self.remaining_failures -= 1;
            Box::pin(async { Err(anyhow::anyhow!("injected command accept failure")) })
        } else {
            self.inner.accept(listener)
        }
    }
}

struct TrackingStop(Arc<AtomicBool>);

impl ipc::GracefulStop for TrackingStop {
    fn graceful_stop(
        &self,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            self.0.store(true, Ordering::SeqCst);
        })
    }
}

#[tokio::test]
async fn accept_error_does_not_stop_the_proxy() {
    let cfg = TempConfig::new("accept-error");
    let session = OwnerSession::acquire(Some(cfg.override_path())).expect("acquire");
    super::super::ctl::publish_running(&session, "127.0.0.1:19051").expect("publish running");
    let dir = session.dir.clone();
    let listener = ipc::prepare(&dir).expect("prepare");
    let stopped = Arc::new(AtomicBool::new(false));
    let owner = tokio::spawn(ipc::listen_with(
        listener,
        Arc::new(session),
        LaunchSpec::current().expect("spec"),
        Arc::new(TrackingStop(stopped.clone())),
        FailOnce::new(PlatformAccept::new(&dir), 1),
    ));
    let patience = Duration::from_secs(30);
    let reply = ipc::transact(&dir, "STATUS", patience)
        .await
        .expect("status after injected accept error");
    assert!(reply.starts_with("OK running pid="), "{reply}");
    assert!(
        !stopped.load(Ordering::SeqCst),
        "an accept error must not stop the proxy"
    );
    assert_eq!(
        ipc::transact(&dir, "STOP", patience)
            .await
            .expect("stop reply"),
        "OK stopped"
    );
    assert!(stopped.load(Ordering::SeqCst));
    let outcome = tokio::time::timeout(patience, owner)
        .await
        .expect("listener ends")
        .expect("listener task")
        .expect("listener result");
    assert!(matches!(outcome, ipc::Outcome::Stopped));
}
