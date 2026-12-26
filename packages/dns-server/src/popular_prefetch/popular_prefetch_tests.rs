//! Counterfactual regressions use production schedule/cycle composition with
//! adversarial, gated IO. Clock is paused; scheduler is polled explicitly, so
//! no runtime auto-advance, sockets, task timing or yield-count handshake races.

use super::*;
use hickory_proto::rr::{Name, RecordType};
use std::cell::Cell;
use std::collections::{BTreeSet, VecDeque};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

#[derive(Debug, PartialEq, Eq)]
enum Event {
    Maintenance(usize),
    Page(usize, usize),
    Lookup(String),
}

#[derive(Default)]
struct State {
    events: VecDeque<Event>,
    questions: Vec<Query>,
    live: BTreeSet<usize>,
    dropped_io: usize,
    active_io: usize,
    maximum_io: usize,
}

type Shared = Arc<Mutex<State>>;

struct IoGuard(Shared);
impl IoGuard {
    fn new(state: &Shared) -> Self {
        let mut s = state.lock().unwrap();
        s.active_io += 1;
        s.maximum_io = s.maximum_io.max(s.active_io);
        Self(state.clone())
    }
}
impl Drop for IoGuard {
    fn drop(&mut self) {
        let mut s = self.0.lock().unwrap();
        s.active_io -= 1;
        s.dropped_io += 1;
    }
}

struct FakeSnapshot {
    generation: usize,
    questions: Vec<Query>,
    state: Shared,
    page_gate: Option<CancellationToken>,
    page_error: bool,
}
impl Drop for FakeSnapshot {
    fn drop(&mut self) {
        assert!(self.state.lock().unwrap().live.remove(&self.generation));
    }
}
impl Snapshot for FakeSnapshot {
    type Cursor = usize;
    type Target = (usize, Query);
    async fn page(&self, after: Option<usize>) -> Result<Vec<Self::Target>> {
        let start = after.map_or(0, |n| n + 1);
        self.state
            .lock()
            .unwrap()
            .events
            .push_back(Event::Page(self.generation, start));
        if let Some(gate) = &self.page_gate {
            let _guard = IoGuard::new(&self.state);
            gate.cancelled().await;
        }
        if self.page_error {
            anyhow::bail!("injected page failure");
        }
        Ok(self
            .questions
            .iter()
            .enumerate()
            .skip(start)
            .take(128)
            .map(|(n, q)| (n, q.clone()))
            .collect())
    }
    fn cursor(target: &Self::Target) -> usize {
        target.0
    }
    fn question(target: Self::Target) -> Query {
        target.1
    }
}

struct FakeMaintenance {
    state: Shared,
    generation: usize,
    fail_refresh: BTreeSet<usize>,
    fail_page: BTreeSet<usize>,
    page_gate: Option<CancellationToken>,
    refresh_gate: Option<CancellationToken>,
    refresh_gate_from: usize,
}
impl Maintenance for FakeMaintenance {
    type Snapshot = FakeSnapshot;
    async fn refresh(&mut self) -> Result<FakeSnapshot> {
        self.generation += 1;
        let generation = self.generation;
        self.state
            .lock()
            .unwrap()
            .events
            .push_back(Event::Maintenance(generation));
        if let Some(gate) = &self.refresh_gate {
            if self.generation >= self.refresh_gate_from {
                gate.cancelled().await;
            }
        }
        if self.fail_refresh.contains(&generation) {
            anyhow::bail!("injected store failure");
        }
        // Questions are captured per generation at refresh time, after any
        // gate, so a test can grow the list between generations.
        let questions = self.state.lock().unwrap().questions.clone();
        let mut state = self.state.lock().unwrap();
        assert!(
            state.live.len() < 2,
            "third leased generation blocks real maintenance"
        );
        assert!(state.live.insert(generation));
        drop(state);
        Ok(FakeSnapshot {
            generation,
            questions,
            state: self.state.clone(),
            page_gate: self.page_gate.clone(),
            page_error: self.fail_page.contains(&generation),
        })
    }
}

fn questions(n: usize) -> Vec<Query> {
    (0..n)
        .map(|i| {
            Query::query(
                Name::from_ascii(format!("target-{i:04}.example.")).unwrap(),
                RecordType::A,
            )
        })
        .collect()
}
fn maintenance(state: &Shared, n: usize) -> FakeMaintenance {
    state.lock().unwrap().questions = questions(n);
    FakeMaintenance {
        state: state.clone(),
        generation: 0,
        fail_refresh: BTreeSet::new(),
        fail_page: BTreeSet::new(),
        page_gate: None,
        refresh_gate: None,
        refresh_gate_from: 1,
    }
}

fn exchange(
    state: Shared,
    gate: CancellationToken,
) -> impl FnMut(Query) -> Pending<'static, Option<ResolvedAnswer>> + Send {
    // Cell is Send but NOT Sync: this is also a compilation witness that the
    // production composition never accidentally requires a Sync closure.
    let sequence = Cell::new(0usize);
    move |query| {
        sequence.set(sequence.get() + 1);
        let state = state.clone();
        let gate = gate.clone();
        Box::pin(async move {
            let _guard = IoGuard::new(&state);
            state
                .lock()
                .unwrap()
                .events
                .push_back(Event::Lookup(query.name().to_ascii()));
            gate.cancelled().await;
            None // failed lookup must not strand this cycle or future cycles
        })
    }
}

fn poll_once<F: Future>(mut future: Pin<&mut F>) -> Poll<F::Output> {
    let mut cx = Context::from_waker(Waker::noop());
    future.as_mut().poll(&mut cx)
}

// Event is the handshake, not a sleep/yield. Explicit polling also prevents
// the paused Tokio runtime advancing to the next tick while awaiting an event.
fn event<F: Future>(mut future: Pin<&mut F>, state: &Shared) -> Event {
    for _ in 0..10_000 {
        if let Some(event) = state.lock().unwrap().events.pop_front() {
            return event;
        }
        assert!(
            poll_once(future.as_mut()).is_pending(),
            "scheduler ended unexpectedly"
        );
    }
    panic!("scheduler failed to produce expected IO handshake");
}
fn settle<F: Future>(mut future: Pin<&mut F>, state: &Shared) {
    // A bounded IO script has no unobserved acknowledgements: poll past its
    // explicit last Page(empty), allowing cycle completion to reach idle.
    for _ in 0..4 {
        assert!(poll_once(future.as_mut()).is_pending());
    }
    assert!(
        state.lock().unwrap().events.is_empty(),
        "unexpected extra IO"
    );
}
fn stop<F: Future<Output = Result<()>>>(mut future: Pin<&mut F>, token: &CancellationToken) {
    token.cancel();
    match poll_once(future.as_mut()) {
        Poll::Ready(result) => result.unwrap(),
        Poll::Pending => panic!("shutdown did not cancel pending work"),
    }
}
fn answer_with_ttl(seconds: u64) -> Option<ResolvedAnswer> {
    Some(ResolvedAnswer {
        message: hickory_proto::op::Message::query(),
        ttl: Duration::from_secs(seconds),
        resolved_at: time::OffsetDateTime::UNIX_EPOCH,
    })
}

#[tokio::test(start_paused = true)]
async fn revisits_use_remaining_ttl_release_snapshot_and_skip_onion() {
    let state = Shared::default();
    let mut store = maintenance(&state, 1);
    state.lock().unwrap().questions.push(Query::query(
        Name::from_ascii("hidden.OnIoN.").unwrap(),
        RecordType::A,
    ));
    let mut ttls = [100, 600, 1, 0].into_iter();
    let refresh = |q: Query| {
        state
            .lock()
            .unwrap()
            .events
            .push_back(Event::Lookup(q.name().to_ascii()));
        std::future::ready(answer_with_ttl(ttls.next().unwrap()))
    };
    let token = CancellationToken::new();
    let mut run = std::pin::pin!(schedule(&mut store, refresh, token.clone(), true));
    let lookup = || Event::Lookup("target-0000.example.".into());
    assert_eq!(event(run.as_mut(), &state), Event::Maintenance(1));
    assert_eq!(event(run.as_mut(), &state), Event::Page(1, 0));
    assert_eq!(event(run.as_mut(), &state), lookup());
    assert_eq!(event(run.as_mut(), &state), Event::Page(1, 2));
    settle(run.as_mut(), &state);
    assert!(state.lock().unwrap().live.is_empty());
    for delay in [90, 570, 60] {
        tokio::time::advance(Duration::from_secs(delay - 1)).await;
        settle(run.as_mut(), &state);
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(event(run.as_mut(), &state), lookup());
        settle(run.as_mut(), &state);
    }
    tokio::time::advance(Duration::from_secs(6000)).await;
    settle(run.as_mut(), &state);
    stop(run.as_mut(), &token);
}

#[tokio::test(start_paused = true)]
async fn late_revisit_defers_only_its_next_scan_until_sixty_seconds() {
    let state = Shared::default();
    let mut store = maintenance(&state, 2);
    let mut ttls = [7220, 0, 0, 0, 0].into_iter();
    let refresh = |q: Query| {
        state
            .lock()
            .unwrap()
            .events
            .push_back(Event::Lookup(q.name().to_ascii()));
        std::future::ready(answer_with_ttl(ttls.next().unwrap()))
    };
    let token = CancellationToken::new();
    let mut run = std::pin::pin!(schedule(&mut store, refresh, token.clone(), true));
    let lookup = |i: usize| Event::Lookup(format!("target-{i:04}.example."));
    assert_eq!(event(run.as_mut(), &state), Event::Maintenance(1));
    assert_eq!(event(run.as_mut(), &state), Event::Page(1, 0));
    assert_eq!(event(run.as_mut(), &state), lookup(0));
    assert_eq!(event(run.as_mut(), &state), lookup(1));
    assert_eq!(event(run.as_mut(), &state), Event::Page(1, 2));
    settle(run.as_mut(), &state);
    tokio::time::advance(Duration::from_secs(7190)).await;
    assert_eq!(event(run.as_mut(), &state), lookup(0));
    settle(run.as_mut(), &state);
    tokio::time::advance(Duration::from_secs(10)).await;
    assert_eq!(event(run.as_mut(), &state), Event::Maintenance(2));
    assert_eq!(event(run.as_mut(), &state), Event::Page(2, 0));
    assert_eq!(event(run.as_mut(), &state), lookup(1));
    assert_eq!(event(run.as_mut(), &state), Event::Page(2, 2));
    settle(run.as_mut(), &state);
    assert!(state.lock().unwrap().live.is_empty());
    tokio::time::advance(Duration::from_secs(49)).await;
    settle(run.as_mut(), &state);
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(event(run.as_mut(), &state), lookup(0));
    settle(run.as_mut(), &state);
    stop(run.as_mut(), &token);
}

#[tokio::test(start_paused = true)]
async fn plan_caps_questions_not_initial_lookups_and_excludes_tick_ties() {
    let mut plan = Plan::default();
    let boundary = Instant::now() + PERIOD;
    let mut calls = 0;
    let mut refresh = |_: Query| {
        calls += 1;
        std::future::ready(answer_with_ttl(if calls == 1 { 7230 } else { 100 }))
    };
    for (slot, question) in questions(4098).into_iter().enumerate() {
        plan.lookup(&mut refresh, question, slot, boundary).await;
    }
    assert_eq!(calls, 4098);
    assert_eq!(plan.due.len(), 4096);
    assert_eq!(plan.due.first_key_value().unwrap().0 .1, 1);
    assert_eq!(plan.due.last_key_value().unwrap().0 .1, 4096);
}

#[tokio::test(start_paused = true)]
async fn stalled_revisit_skips_publication_and_discards_other_due_work() {
    let state = Shared::default();
    let mut store = maintenance(&state, 2);
    let gate = CancellationToken::new();
    let mut calls = 0;
    let refresh = |q: Query| {
        calls += 1;
        let wait = calls == 3;
        let gate = gate.clone();
        let state = state.clone();
        async move {
            let _guard = IoGuard::new(&state);
            state
                .lock()
                .unwrap()
                .events
                .push_back(Event::Lookup(q.name().to_ascii()));
            if wait {
                gate.cancelled().await;
            }
            answer_with_ttl(100)
        }
    };
    let token = CancellationToken::new();
    let mut run = std::pin::pin!(schedule(&mut store, refresh, token.clone(), true));
    assert_eq!(event(run.as_mut(), &state), Event::Maintenance(1));
    assert_eq!(event(run.as_mut(), &state), Event::Page(1, 0));
    for i in 0..2 {
        assert_eq!(
            event(run.as_mut(), &state),
            Event::Lookup(format!("target-{i:04}.example."))
        );
    }
    assert_eq!(event(run.as_mut(), &state), Event::Page(1, 2));
    settle(run.as_mut(), &state);
    tokio::time::advance(Duration::from_secs(90)).await;
    assert_eq!(
        event(run.as_mut(), &state),
        Event::Lookup("target-0000.example.".into())
    );
    tokio::time::advance(Duration::from_secs(7110)).await;
    assert_eq!(event(run.as_mut(), &state), Event::Maintenance(2));
    settle(run.as_mut(), &state);
    assert!(state.lock().unwrap().live.is_empty());
    gate.cancel();
    settle(run.as_mut(), &state);
    tokio::time::advance(Duration::from_secs(100)).await;
    settle(run.as_mut(), &state);
    assert_eq!(state.lock().unwrap().maximum_io, 1);
    stop(run.as_mut(), &token);
}

fn ready_gate() -> CancellationToken {
    let gate = CancellationToken::new();
    gate.cancel();
    gate
}

// Catches immediate prefetch from stale disk state, wrong cadence, and global
// scheduler state surviving restart. Oracle: startup evaluation + 7200 seconds.
#[tokio::test(start_paused = true)]
async fn startup_evaluation_precedes_prefetch_and_restart_resets_cadence() {
    let state = Shared::default();
    for _ in 0..2 {
        let mut store = maintenance(&state, 1);
        let token = CancellationToken::new();
        let mut run = Box::pin(schedule(
            &mut store,
            exchange(state.clone(), ready_gate()),
            token.clone(),
            true,
        ));
        assert_eq!(event(run.as_mut(), &state), Event::Maintenance(1));
        assert_eq!(event(run.as_mut(), &state), Event::Page(1, 0));
        assert_eq!(
            event(run.as_mut(), &state),
            Event::Lookup("target-0000.example.".into())
        );
        assert_eq!(event(run.as_mut(), &state), Event::Page(1, 1));
        settle(run.as_mut(), &state);
        tokio::time::advance(Duration::from_secs(7199)).await;
        settle(run.as_mut(), &state);
        tokio::time::advance(Duration::from_secs(1)).await;
        assert_eq!(event(run.as_mut(), &state), Event::Maintenance(2));
        // One scheduler poll can record maintenance AND page/lookup work.
        // Consume the complete tick's IO before reusing this oracle on restart;
        // shutdown does not erase observations recorded before cancellation.
        assert_eq!(event(run.as_mut(), &state), Event::Page(2, 0));
        assert_eq!(
            event(run.as_mut(), &state),
            Event::Lookup("target-0000.example.".into())
        );
        assert_eq!(event(run.as_mut(), &state), Event::Page(2, 1));
        settle(run.as_mut(), &state);
        stop(run.as_mut(), &token);
        drop(run);
        assert!(state.lock().unwrap().live.is_empty());
        assert!(state.lock().unwrap().events.is_empty());
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(
            state.lock().unwrap().events.is_empty(),
            "late IO after stop"
        );
    }
}

// Catches maintenance serialized behind network IO, queued cycles on completion,
// overlap, and retaining current snapshots until a third lease fails refresh.
#[tokio::test(start_paused = true)]
async fn gated_cycle_does_not_block_maintenance_or_accumulate_generations_or_backlog() {
    let state = Shared::default();
    let mut store = maintenance(&state, 1);
    let gate = CancellationToken::new();
    let token = CancellationToken::new();
    let mut run = std::pin::pin!(schedule(
        &mut store,
        exchange(state.clone(), gate.clone()),
        token.clone(),
        true,
    ));
    assert_eq!(event(run.as_mut(), &state), Event::Maintenance(1));
    assert_eq!(event(run.as_mut(), &state), Event::Page(1, 0));
    assert_eq!(
        event(run.as_mut(), &state),
        Event::Lookup("target-0000.example.".into())
    );
    for generation in 2..=5 {
        tokio::time::advance(Duration::from_secs(7200)).await;
        assert_eq!(event(run.as_mut(), &state), Event::Maintenance(generation));
        settle(run.as_mut(), &state);
        assert_eq!(state.lock().unwrap().live, BTreeSet::from([1]));
    }
    gate.cancel();
    assert_eq!(event(run.as_mut(), &state), Event::Page(1, 1));
    settle(run.as_mut(), &state);
    assert!(state.lock().unwrap().live.is_empty());
    tokio::time::advance(Duration::from_secs(7199)).await;
    settle(run.as_mut(), &state);
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(event(run.as_mut(), &state), Event::Maintenance(6));
    assert_eq!(event(run.as_mut(), &state), Event::Page(6, 0));
    assert_eq!(
        event(run.as_mut(), &state),
        Event::Lookup("target-0000.example.".into())
    );
    assert_eq!(state.lock().unwrap().maximum_io, 1);
    stop(run.as_mut(), &token);
}

// Catches Burst missed-tick replay. A stalled scheduler gets one fresh refresh,
// not one refresh for every missed two-hour boundary.
#[tokio::test(start_paused = true)]
async fn missed_deadlines_are_skipped_not_replayed() {
    let state = Shared::default();
    let mut store = maintenance(&state, 0);
    let token = CancellationToken::new();
    let mut run = std::pin::pin!(schedule(
        &mut store,
        exchange(state.clone(), ready_gate()),
        token.clone(),
        true,
    ));
    assert_eq!(event(run.as_mut(), &state), Event::Maintenance(1));
    assert_eq!(event(run.as_mut(), &state), Event::Page(1, 0));
    settle(run.as_mut(), &state);
    tokio::time::advance(Duration::from_secs(7200 * 4 + 1)).await;
    assert_eq!(event(run.as_mut(), &state), Event::Maintenance(2));
    assert_eq!(event(run.as_mut(), &state), Event::Page(2, 0));
    settle(run.as_mut(), &state);
    stop(run.as_mut(), &token);
}

// Catches top-N truncation, stopping at a short/nonempty page, cursor replay,
// parallel exchanges, or a failed lookup aborting the remaining page.
#[tokio::test(start_paused = true)]
async fn all_targets_across_multiple_keyset_pages_are_sequential() {
    let state = Shared::default();
    let mut store = maintenance(&state, 301);
    let token = CancellationToken::new();
    let mut run = std::pin::pin!(schedule(
        &mut store,
        exchange(state.clone(), ready_gate()),
        token.clone(),
        true,
    ));
    assert_eq!(event(run.as_mut(), &state), Event::Maintenance(1));
    for i in 0..301 {
        if i % 128 == 0 {
            assert_eq!(event(run.as_mut(), &state), Event::Page(1, i));
        }
        assert_eq!(
            event(run.as_mut(), &state),
            Event::Lookup(format!("target-{i:04}.example."))
        );
    }
    assert_eq!(event(run.as_mut(), &state), Event::Page(1, 301));
    settle(run.as_mut(), &state);
    assert_eq!(state.lock().unwrap().maximum_io, 1);
    stop(run.as_mut(), &token);
}

// Catches terminating on store/page errors, retry spins, and stranded closure
// ownership after an early page error. Each failure retries only on next tick.
#[tokio::test(start_paused = true)]
async fn store_and_page_errors_recover_on_next_cycle() {
    let state = Shared::default();
    let mut store = maintenance(&state, 1);
    store.fail_refresh.insert(1);
    store.fail_page.insert(2);
    let token = CancellationToken::new();
    let mut run = std::pin::pin!(schedule(
        &mut store,
        exchange(state.clone(), ready_gate()),
        token.clone(),
        true,
    ));
    assert_eq!(event(run.as_mut(), &state), Event::Maintenance(1));
    settle(run.as_mut(), &state);
    tokio::time::advance(Duration::from_secs(7200)).await;
    assert_eq!(event(run.as_mut(), &state), Event::Maintenance(2));
    assert_eq!(event(run.as_mut(), &state), Event::Page(2, 0));
    settle(run.as_mut(), &state);
    tokio::time::advance(Duration::from_secs(7200)).await;
    assert_eq!(event(run.as_mut(), &state), Event::Maintenance(3));
    assert_eq!(event(run.as_mut(), &state), Event::Page(3, 0));
    assert_eq!(
        event(run.as_mut(), &state),
        Event::Lookup("target-0000.example.".into())
    );
    assert_eq!(event(run.as_mut(), &state), Event::Page(3, 1));
    settle(run.as_mut(), &state);
    stop(run.as_mut(), &token);
}

// Catches detached network/page futures, shutdown losing to ready tick/work,
// retained snapshots, and late work after releasing a cancelled IO gate.
#[tokio::test(start_paused = true)]
async fn shutdown_drops_page_or_network_wait_and_prevents_late_work() {
    for page_wait in [true, false] {
        let state = Shared::default();
        let mut store = maintenance(&state, 2);
        let gate = CancellationToken::new();
        if page_wait {
            store.page_gate = Some(gate.clone());
        }
        let token = CancellationToken::new();
        let network = if page_wait {
            ready_gate()
        } else {
            gate.clone()
        };
        let mut run = Box::pin(schedule(
            &mut store,
            exchange(state.clone(), network),
            token.clone(),
            true,
        ));
        assert_eq!(event(run.as_mut(), &state), Event::Maintenance(1));
        assert_eq!(event(run.as_mut(), &state), Event::Page(1, 0));
        if !page_wait {
            assert_eq!(
                event(run.as_mut(), &state),
                Event::Lookup("target-0000.example.".into())
            );
        }
        tokio::time::advance(Duration::from_secs(7200)).await;
        stop(run.as_mut(), &token); // shutdown and tick ready simultaneously
        gate.cancel();
        drop(run);
        let s = state.lock().unwrap();
        assert_eq!(s.active_io, 0);
        assert_eq!(s.dropped_io, 1);
        assert!(s.live.is_empty());
        assert!(s.events.is_empty());
    }
}

// Catches waiting for a stalled publication reply before honoring shutdown,
// or retrying maintenance after terminal cancellation.
#[tokio::test(start_paused = true)]
async fn pending_startup_maintenance_is_cancelled_on_shutdown() {
    let state = Shared::default();
    let mut store = maintenance(&state, 1);
    let publication_gate = CancellationToken::new();
    store.refresh_gate = Some(publication_gate.clone());
    let token = CancellationToken::new();
    let mut run = Box::pin(schedule(
        &mut store,
        exchange(state.clone(), ready_gate()),
        token.clone(),
        true,
    ));
    assert_eq!(event(run.as_mut(), &state), Event::Maintenance(1));
    settle(run.as_mut(), &state);
    stop(run.as_mut(), &token);
    publication_gate.cancel();
    drop(run);
    assert!(state.lock().unwrap().events.is_empty());
    assert!(state.lock().unwrap().live.is_empty());
}

#[tokio::test(start_paused = true)]
async fn maintenance_only_publishes_without_page_or_refresh_io() {
    let state = Shared::default();
    let mut store = maintenance(&state, 2);
    let token = CancellationToken::new();
    let mut run = std::pin::pin!(schedule(
        &mut store,
        exchange(state.clone(), ready_gate()),
        token.clone(),
        false,
    ));
    assert_eq!(event(run.as_mut(), &state), Event::Maintenance(1));
    settle(run.as_mut(), &state);
    assert!(state.lock().unwrap().live.is_empty());
    assert!(
        state.lock().unwrap().events.is_empty(),
        "disabled prefetch must not page or invoke exchange"
    );
    tokio::time::advance(Duration::from_secs(7200)).await;
    assert_eq!(event(run.as_mut(), &state), Event::Maintenance(2));
    settle(run.as_mut(), &state);
    assert!(state.lock().unwrap().live.is_empty());
    assert!(
        state.lock().unwrap().events.is_empty(),
        "periodic maintenance must not page or invoke exchange"
    );
    stop(run.as_mut(), &token);
}

// Catches constructing/polling startup maintenance after already-cancelled
// shutdown, including synchronous closure invocation before a select guard.
// Counterfactual for the completion-to-next-attempt floor. A cycle stalls on
// its first page across a maintenance boundary, so its primary attempts (a
// failed lookup and a zero-TTL answer) complete just after the boundary; the
// next scan starts seconds later when that cycle ends and the gated gen-2
// publication completes. Before cooldowns were recorded on every attempt —
// not only on late due-branch revisits — that scan re-exchanged
// target-0000/0001 within the same second. With the floor, only the unrelated
// target-0002 stays immediately eligible, and the protected targets run
// exactly 60 seconds after completion through the production schedule.
#[tokio::test(start_paused = true)]
async fn late_failed_or_zero_ttl_attempts_wait_sixty_seconds_for_next_scan() {
    let state = Shared::default();
    let mut store = maintenance(&state, 2);
    let page_gate = CancellationToken::new();
    let refresh_gate = CancellationToken::new();
    store.page_gate = Some(page_gate.clone());
    store.refresh_gate = Some(refresh_gate.clone());
    store.refresh_gate_from = 2;
    let mut answers: VecDeque<Option<u64>> =
        [None, Some(0), Some(100), None, None].into_iter().collect();
    let shared = state.clone();
    let refresh = move |q: Query| {
        let shared = shared.clone();
        let ttl = answers.pop_front().unwrap();
        async move {
            let _guard = IoGuard::new(&shared);
            shared
                .lock()
                .unwrap()
                .events
                .push_back(Event::Lookup(q.name().to_ascii()));
            ttl.and_then(answer_with_ttl)
        }
    };
    let token = CancellationToken::new();
    let mut run = std::pin::pin!(schedule(&mut store, refresh, token.clone(), true));
    let lookup = |i: usize| Event::Lookup(format!("target-{i:04}.example."));
    assert_eq!(event(run.as_mut(), &state), Event::Maintenance(1));
    assert_eq!(event(run.as_mut(), &state), Event::Page(1, 0));
    // Cycle 1 stalls on its first page; the boundary passes underneath.
    tokio::time::advance(Duration::from_secs(7201)).await;
    assert_eq!(event(run.as_mut(), &state), Event::Maintenance(2));
    page_gate.cancel();
    assert_eq!(event(run.as_mut(), &state), lookup(0)); // failed exchange
    assert_eq!(event(run.as_mut(), &state), lookup(1)); // zero-TTL exchange
    assert_eq!(event(run.as_mut(), &state), Event::Page(1, 2));
    settle(run.as_mut(), &state);
    // Grow the population only for generation 2, then release its gated
    // publication so its scan begins immediately after cycle 1 ends.
    state.lock().unwrap().questions.push(Query::query(
        Name::from_ascii("target-0002.example.").unwrap(),
        RecordType::A,
    ));
    refresh_gate.cancel();
    assert_eq!(event(run.as_mut(), &state), Event::Page(2, 0));
    // Floor: no premature re-exchange of target-0000/0001; the unrelated
    // target remains eligible without waiting.
    assert_eq!(event(run.as_mut(), &state), lookup(2));
    assert_eq!(event(run.as_mut(), &state), Event::Page(2, 3));
    settle(run.as_mut(), &state);
    // The protected attempts run at exactly completion + 60 seconds.
    tokio::time::advance(Duration::from_secs(59)).await;
    settle(run.as_mut(), &state);
    tokio::time::advance(Duration::from_secs(1)).await;
    assert_eq!(event(run.as_mut(), &state), lookup(0));
    assert_eq!(event(run.as_mut(), &state), lookup(1));
    settle(run.as_mut(), &state);
    assert_eq!(state.lock().unwrap().maximum_io, 1);
    stop(run.as_mut(), &token);
}

// Saturation: when the cooldown map is full, record_cooldown keeps every live
// keyed floor and turns the lost deadline into a conservative barrier that the
// next cycle waits out once before its first page.
#[tokio::test(start_paused = true)]
async fn saturated_cooldowns_wait_out_overflow_barrier_before_first_page() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let state = Shared::default();
    let mut store = maintenance(&state, 1);
    let mut plan = Plan::default();
    let start = Instant::now();
    let boundary = start + PERIOD;
    let lookups = AtomicUsize::new(0);
    let mut refresh = |_: Query| {
        lookups.fetch_add(1, Ordering::Relaxed);
        std::future::ready(answer_with_ttl(100))
    };
    for (slot, question) in questions(COOLDOWN_CAP).into_iter().enumerate() {
        plan.lookup(&mut refresh, question, slot, boundary).await;
    }
    assert_eq!(plan.cooldowns.len(), COOLDOWN_CAP);
    assert!(plan.overflow.is_none());
    let extra = questions(COOLDOWN_CAP + 1).pop().unwrap();
    plan.lookup(&mut refresh, extra, 0, boundary).await;
    assert_eq!(plan.cooldowns.len(), COOLDOWN_CAP);
    assert!(plan.overflow.is_some());
    let filled = lookups.load(Ordering::Relaxed);

    let snapshot = store.refresh().await.unwrap();
    state.lock().unwrap().events.clear();
    let mut run = std::pin::pin!(cycle(snapshot, refresh, plan, boundary));
    assert!(poll_once(run.as_mut()).is_pending());
    assert!(
        state.lock().unwrap().events.is_empty(),
        "no page before the barrier"
    );
    let (_, plan) = run.await;
    assert!(Instant::now() >= start + Duration::from_secs(60));
    assert_eq!(
        Vec::from(std::mem::take(&mut state.lock().unwrap().events)),
        [Event::Page(1, 0), Event::Page(1, 1)]
    );
    assert_eq!(lookups.load(Ordering::Relaxed), filled + 1);
    assert!(plan.overflow.is_none());
    assert_eq!(plan.cooldowns.len(), 1);
}

#[tokio::test(start_paused = true)]
async fn already_cancelled_shutdown_performs_no_startup_io() {
    let state = Shared::default();
    let mut store = maintenance(&state, 1);
    let token = CancellationToken::new();
    token.cancel();
    let result = schedule(
        &mut store,
        exchange(state.clone(), ready_gate()),
        token,
        true,
    )
    .await;
    result.unwrap();
    assert!(state.lock().unwrap().events.is_empty());
}
