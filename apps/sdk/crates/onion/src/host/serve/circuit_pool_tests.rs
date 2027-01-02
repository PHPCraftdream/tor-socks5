//! Deterministic regression tests for circuit pooling and eviction.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::{mpsc, oneshot, Notify};

use super::*;

#[derive(Clone)]
struct LiveTracker {
    live: Arc<AtomicUsize>,
    max: Arc<AtomicUsize>,
}

impl LiveTracker {
    fn new() -> Self {
        Self {
            live: Arc::new(AtomicUsize::new(0)),
            max: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn guard(&self) -> LiveGuard {
        let current = self.live.fetch_add(1, Ordering::SeqCst) + 1;
        self.max.fetch_max(current, Ordering::SeqCst);
        LiveGuard {
            live: self.live.clone(),
        }
    }

    fn current(&self) -> usize {
        self.live.load(Ordering::SeqCst)
    }

    fn max(&self) -> usize {
        self.max.load(Ordering::SeqCst)
    }
}

struct LiveGuard {
    live: Arc<AtomicUsize>,
}

impl Drop for LiveGuard {
    fn drop(&mut self) {
        self.live.fetch_sub(1, Ordering::SeqCst);
    }
}

struct WorkRequest {
    reply: oneshot::Sender<Result<(), ()>>,
    hold: Option<oneshot::Receiver<()>>,
}

#[derive(Clone)]
struct Teardown {
    gate: Arc<Notify>,
    entered: Arc<AtomicUsize>,
}

impl Teardown {
    fn new() -> Self {
        Self {
            gate: Arc::new(Notify::new()),
            entered: Arc::new(AtomicUsize::new(0)),
        }
    }

    fn entered(&self) -> usize {
        self.entered.load(Ordering::SeqCst)
    }

    fn release_one(&self) {
        self.gate.notify_one();
    }
}

async fn circuit_handler(
    mut requests: mpsc::UnboundedReceiver<WorkRequest>,
    activity: CircuitActivity,
    evict_token: CancellationToken,
    live: LiveTracker,
    teardown: Option<Teardown>,
) {
    let _live = live.guard();
    loop {
        tokio::select! {
            biased;
            () = evict_token.cancelled() => {
                if let Some(teardown) = &teardown {
                    teardown.entered.fetch_add(1, Ordering::SeqCst);
                    teardown.gate.notified().await;
                }
                break;
            }
            request = requests.recv() => match request {
                Some(WorkRequest { reply, hold }) => {
                    let Some(guard) = activity.try_start_request() else {
                        let _ = reply.send(Err(()));
                        continue;
                    };
                    let _ = reply.send(Ok(()));
                    if let Some(hold) = hold {
                        let _ = hold.await;
                    }
                    drop(guard);
                }
                None => break,
            },
        }
    }
}

#[derive(Clone)]
struct CircuitProbe {
    token: CancellationToken,
    request_tx: mpsc::UnboundedSender<WorkRequest>,
}

type ProbeMap = Arc<Mutex<HashMap<u32, CircuitProbe>>>;

async fn wait_until(condition: impl Fn() -> bool) {
    for _ in 0..10_000 {
        if condition() {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!("circuit state did not reach the expected state");
}

fn probe_exists(probes: &ProbeMap, id: u32) -> bool {
    probes.lock().expect("probe mutex").contains_key(&id)
}

fn require_probe(probes: &ProbeMap, id: u32) -> CircuitProbe {
    probes
        .lock()
        .expect("probe mutex")
        .get(&id)
        .expect("circuit probe present")
        .clone()
}

async fn send_request(probe: &CircuitProbe, hold: Option<oneshot::Receiver<()>>) -> Result<(), ()> {
    let (reply_tx, reply_rx) = oneshot::channel();
    probe
        .request_tx
        .send(WorkRequest {
            reply: reply_tx,
            hold,
        })
        .expect("handler request queue is open");
    tokio::time::timeout(Duration::from_secs(5), reply_rx)
        .await
        .expect("handler replies promptly")
        .expect("reply channel is open")
}

fn spawn_handler(
    probes: &ProbeMap,
    live: &LiveTracker,
    teardown: Option<Teardown>,
) -> impl FnMut(
    u32,
    CancellationToken,
    CircuitActivity,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> {
    let probes = probes.clone();
    let live = live.clone();
    move |id, evict_token, activity| {
        let (request_tx, request_rx) = mpsc::unbounded_channel();
        probes.lock().expect("probe mutex").insert(
            id,
            CircuitProbe {
                token: evict_token.clone(),
                request_tx,
            },
        );
        let live = live.clone();
        let teardown = teardown.clone();
        Box::pin(async move {
            circuit_handler(request_rx, activity, evict_token, live, teardown).await;
        })
    }
}

#[tokio::test(start_paused = true)]
async fn idle_circuits_at_limit_plus_one_serves_request_evicts_oldest_idle_and_protects_active() {
    assert_eq!(MAX_CONCURRENT_CIRCUITS, 128);

    let limit = MAX_CONCURRENT_CIRCUITS;
    let max = limit as u32;
    let (tx, mut rx) = mpsc::channel::<u32>(limit + 4);
    let probes: ProbeMap = Arc::new(Mutex::new(HashMap::new()));
    let live = LiveTracker::new();
    let children_token = CancellationToken::new();
    let task = tokio::spawn({
        let token = children_token.clone();
        let spawn = spawn_handler(&probes, &live, None);
        async move {
            serve_accepted_circuits(&mut rx, limit, &token, spawn).await;
        }
    });

    let mut releases = Vec::new();
    for id in 0..max {
        tx.send(id).await.expect("send circuit");
        wait_until(|| probe_exists(&probes, id)).await;
        // Circuits #0 and #1 hold an active request across the eviction.
        if id < 2 {
            let (release_tx, release_rx) = oneshot::channel();
            let probe = require_probe(&probes, id);
            assert_eq!(send_request(&probe, Some(release_rx)).await, Ok(()));
            releases.push(release_tx);
        }
        tokio::time::advance(Duration::from_secs(1)).await;
    }
    wait_until(|| live.current() == limit).await;

    // The 129th circuit must be admitted by evicting an idle circuit without
    // waiting for any idle timeout.
    tx.send(max).await.expect("send extra circuit");
    wait_until(|| probe_exists(&probes, max)).await;
    wait_until(|| live.current() == limit).await;
    let new_probe = require_probe(&probes, max);
    assert_eq!(
        send_request(&new_probe, None).await,
        Ok(()),
        "the newly admitted circuit actually serves requests"
    );

    assert!(
        require_probe(&probes, 2).token.is_cancelled(),
        "the oldest idle circuit is evicted"
    );
    assert!(
        !new_probe.token.is_cancelled(),
        "the admitted circuit is alive"
    );
    for id in [0u32, 1] {
        assert!(
            !require_probe(&probes, id).token.is_cancelled(),
            "active circuit {id} survives"
        );
    }
    for id in 3..max {
        assert!(
            !require_probe(&probes, id).token.is_cancelled(),
            "idle circuit {id} survives"
        );
    }
    assert!(live.max() <= limit, "live handlers never exceed the limit");

    drop(releases);
    children_token.cancel();
    task.await.expect("circuit pool task exits");
}

#[tokio::test(start_paused = true)]
async fn live_handler_count_never_exceeds_limit_across_consecutive_evictions() {
    let limit = 4usize;
    let (tx, mut rx) = mpsc::channel::<u32>(16);
    let probes: ProbeMap = Arc::new(Mutex::new(HashMap::new()));
    let live = LiveTracker::new();
    let teardown = Teardown::new();
    let children_token = CancellationToken::new();
    let task = tokio::spawn({
        let token = children_token.clone();
        let spawn = spawn_handler(&probes, &live, Some(teardown.clone()));
        async move {
            serve_accepted_circuits(&mut rx, limit, &token, spawn).await;
        }
    });

    for id in 0..4u32 {
        tx.send(id).await.expect("send circuit");
        wait_until(|| probe_exists(&probes, id)).await;
        tokio::time::advance(Duration::from_secs(1)).await;
    }
    wait_until(|| live.current() == limit).await;

    for (index, id) in (4u32..8).enumerate() {
        tx.send(id).await.expect("send circuit");
        let expected = index + 1;
        wait_until(|| teardown.entered() >= expected).await;

        // While the evicted handler is still shutting down, no replacement
        // handler has been spawned and the live count stays at the limit.
        assert_eq!(live.current(), limit);
        assert!(live.max() <= limit);
        assert!(
            !probe_exists(&probes, id),
            "circuit {id} is not spawned while the evicted handler is still alive"
        );
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        assert_eq!(live.current(), limit);
        assert!(live.max() <= limit);
        assert!(
            !probe_exists(&probes, id),
            "circuit {id} stays pending until the evicted handler exits"
        );

        teardown.release_one();
        wait_until(|| probe_exists(&probes, id)).await;
        let probe = require_probe(&probes, id);
        assert_eq!(
            send_request(&probe, None).await,
            Ok(()),
            "circuit {id} serves requests after admission"
        );
        wait_until(|| live.current() == limit).await;
        assert!(
            live.max() <= limit,
            "live handler count never exceeded the limit"
        );
        tokio::time::advance(Duration::from_secs(1)).await;
    }
    assert!(
        live.max() <= limit,
        "max observed live count stayed bounded"
    );

    children_token.cancel();
    task.await.expect("circuit pool task exits");
}

#[tokio::test(start_paused = true)]
async fn all_active_circuits_at_limit_are_never_cut_and_new_circuit_waits_for_idle() {
    let limit = 4usize;
    let (tx, mut rx) = mpsc::channel::<u32>(16);
    let probes: ProbeMap = Arc::new(Mutex::new(HashMap::new()));
    let live = LiveTracker::new();
    let children_token = CancellationToken::new();
    let task = tokio::spawn({
        let token = children_token.clone();
        let spawn = spawn_handler(&probes, &live, None);
        async move {
            serve_accepted_circuits(&mut rx, limit, &token, spawn).await;
        }
    });

    let mut releases: HashMap<u32, oneshot::Sender<()>> = HashMap::new();
    for id in 0..4u32 {
        tx.send(id).await.expect("send circuit");
        wait_until(|| probe_exists(&probes, id)).await;
        let probe = require_probe(&probes, id);
        let (release_tx, release_rx) = oneshot::channel();
        assert_eq!(send_request(&probe, Some(release_rx)).await, Ok(()));
        releases.insert(id, release_tx);
        tokio::time::advance(Duration::from_secs(1)).await;
    }
    wait_until(|| live.current() == limit).await;

    tx.send(4).await.expect("send fifth circuit");
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
    tokio::time::advance(Duration::from_secs(1)).await;
    for id in 0..4u32 {
        assert!(
            !require_probe(&probes, id).token.is_cancelled(),
            "active circuit {id} is never cut"
        );
    }
    assert!(
        !probe_exists(&probes, 4),
        "the fifth circuit waits for an idle slot"
    );
    assert!(live.max() <= limit);

    // Finish circuit #2's request so it becomes the only idle circuit.
    releases
        .remove(&2)
        .expect("circuit 2 active request")
        .send(())
        .expect("circuit 2 handler is holding");
    wait_until(|| probe_exists(&probes, 4)).await;
    let probe4 = require_probe(&probes, 4);
    assert_eq!(
        send_request(&probe4, None).await,
        Ok(()),
        "the fifth circuit serves requests after admission"
    );
    wait_until(|| live.current() == limit).await;

    assert!(
        require_probe(&probes, 2).token.is_cancelled(),
        "the newly idle circuit is evicted"
    );
    for id in [0u32, 1, 3] {
        assert!(
            !require_probe(&probes, id).token.is_cancelled(),
            "active circuit {id} survives"
        );
    }
    assert!(
        !probe4.token.is_cancelled(),
        "the admitted circuit is alive"
    );
    assert!(live.max() <= limit);

    drop(releases);
    children_token.cancel();
    task.await.expect("circuit pool task exits");
}

#[tokio::test]
async fn eviction_race_never_cuts_circuit_that_starts_request() {
    let idle_notify = Arc::new(Notify::new());

    // Part A: a circuit that has just started a request is skipped by the
    // pool's oldest-idle eviction.
    let mut pool = CircuitPool::default();
    let token0 = CancellationToken::new();
    let activity0 = CircuitActivity::new(idle_notify.clone());
    pool.insert(token0.clone(), activity0.clone());
    let token1 = CancellationToken::new();
    let activity1 = CircuitActivity::new(idle_notify.clone());
    pool.insert(token1.clone(), activity1.clone());

    let guard0 = activity0
        .try_start_request()
        .expect("circuit 0 starts a request");
    assert_eq!(
        pool.evict_oldest_idle(),
        Some(1),
        "eviction skips the active circuit"
    );
    assert!(token1.is_cancelled(), "the idle circuit is evicted");
    assert!(!token0.is_cancelled(), "the active circuit is not evicted");
    let (active, _, evicted) = activity0.state_snapshot();
    assert_eq!((active, evicted), (1, false));
    drop(guard0);
    let (active, _, evicted) = activity0.state_snapshot();
    assert_eq!((active, evicted), (0, false));

    // Part B: an evicted circuit refuses any new request.
    let activity2 = CircuitActivity::new(idle_notify.clone());
    assert!(activity2.try_evict(), "an idle circuit can be evicted");
    assert!(
        activity2.try_start_request().is_none(),
        "an evicted circuit refuses new requests"
    );

    // Part C: starting a request and evicting the same circuit race, and
    // under the shared mutex exactly one of the two can succeed.
    for _ in 0..64 {
        let activity = CircuitActivity::new(idle_notify.clone());
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let released = Arc::new(tokio::sync::Barrier::new(2));
        let starter = tokio::spawn({
            let activity = activity.clone();
            let barrier = barrier.clone();
            let released = released.clone();
            async move {
                barrier.wait().await;
                let guard = activity.try_start_request();
                let started = guard.is_some();
                released.wait().await;
                drop(guard);
                started
            }
        });
        let evictor = tokio::spawn({
            let activity = activity.clone();
            let barrier = barrier.clone();
            let released = released.clone();
            async move {
                barrier.wait().await;
                let evicted = activity.try_evict();
                released.wait().await;
                evicted
            }
        });
        let started = starter.await.expect("starter task");
        let evicted = evictor.await.expect("evictor task");
        assert!(
            started ^ evicted,
            "strictly one of start/evict succeeds: started={started}, evicted={evicted}"
        );
    }
}

/// The last request may end between the two reads of the idle waiter.
#[tokio::test(start_paused = true)]
async fn idle_timeout_survives_a_request_ending_between_the_waiter_reads() {
    let activity = CircuitActivity::new(Arc::new(Notify::new()));
    let guard = activity.try_start_request().expect("request");
    activity.set_between_reads(move || drop(guard));

    tokio::time::timeout(CIRCUIT_IDLE_TIMEOUT * 2, wait_for_idle(activity))
        .await
        .expect("the idle timeout is armed");
}

/// A circuit that ended on its own frees its slot: no live circuit is evicted
/// for the next one.
#[tokio::test(start_paused = true)]
async fn a_circuit_that_ended_frees_its_slot_without_an_eviction() {
    let (tx, mut rx) = mpsc::channel::<u32>(4);
    let probes: ProbeMap = Arc::new(Mutex::new(HashMap::new()));
    let live = LiveTracker::new();
    let children_token = CancellationToken::new();
    let task = tokio::spawn({
        let token = children_token.clone();
        let spawn = spawn_handler(&probes, &live, None);
        async move {
            serve_accepted_circuits(&mut rx, 2, &token, spawn).await;
        }
    });

    // Circuit #0 is the longest idle one.
    for id in 0..2u32 {
        tx.send(id).await.expect("send circuit");
        wait_until(|| probe_exists(&probes, id)).await;
        tokio::time::advance(Duration::from_secs(1)).await;
    }
    wait_until(|| live.current() == 2).await;

    // Dropping the request sender of #1 ends its handler.
    probes.lock().expect("probe mutex").remove(&1);
    wait_until(|| live.current() == 1).await;

    tx.send(2).await.expect("send circuit");
    wait_until(|| probe_exists(&probes, 2)).await;
    wait_until(|| live.current() == 2).await;
    assert!(
        !require_probe(&probes, 0).token.is_cancelled(),
        "the live idle circuit survives"
    );

    children_token.cancel();
    task.await.expect("circuit pool task exits");
}
