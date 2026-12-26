//! Single-owner popular-question prefetch scheduler.
//!
//! Maintenance evaluates/persists the rolling window at startup and every two
//! hours. A busy cycle never queues another cycle: intervening publications are
//! dropped, and the next idle maintenance tick starts from its fresh snapshot.
//! Only the active generation is retained between ticks (store limit: two).
//! Routing, cache insertion/bypass, backend admission and the absolute 30-second
//! exchange budget belong to the caller. No names or error payloads are logged.
//! Inspected lockfile: Tokio 1.52.3, tokio-util 0.7.18, Hickory 0.26.1,
//! tracing 0.1.44, anyhow 1.0.102 (no downcast_mut use).

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::time::Duration;

use anyhow::Result;
use hickory_proto::op::Query;
use tokio::time::{Instant, MissedTickBehavior};
use tokio_util::sync::CancellationToken;

use crate::query_statistics::{PopularCursor, PopularSnapshot, PopularTarget, StatisticsWorker};
use crate::ResolvedAnswer;

const PERIOD: Duration = Duration::from_secs(7200);
const MAX_REVISITS: usize = 4096;
const MIN_REVISIT_INTERVAL: Duration = Duration::from_secs(60);
const MAX_LEAD: Duration = Duration::from_secs(30);
type Pending<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

// Upper bound on simultaneously tracked per-target cooldowns. Real workload is
// bounded by the scan's own target set, so this only guards scan-row growth.
const COOLDOWN_CAP: usize = MAX_REVISITS;

// Private RPITIT + Send interfaces: narrow IO seams, not public extension APIs.
// The production adapter and tests drive exactly the same scheduler/cycle.
trait Snapshot: Send + 'static {
    type Cursor: Send;
    type Target: Send;
    fn page(
        &self,
        after: Option<Self::Cursor>,
    ) -> impl Future<Output = Result<Vec<Self::Target>>> + Send;
    fn cursor(target: &Self::Target) -> Self::Cursor;
    fn question(target: Self::Target) -> Query;
}

impl Snapshot for PopularSnapshot {
    type Cursor = PopularCursor;
    type Target = PopularTarget;
    async fn page(&self, after: Option<PopularCursor>) -> Result<Vec<PopularTarget>> {
        let page = PopularSnapshot::page(self, after).await?;
        // Aggregate page workload only, never names. Saturation keeps
        // diagnostics safe even when multiple tuple counts sum past u64.
        let observed_queries = page
            .iter()
            .fold(0_u64, |total, target| total.saturating_add(target.count));
        tracing::debug!(
            generation = self.generation,
            targets = page.len(),
            observed_queries,
            "DNS popular prefetch page loaded"
        );
        Ok(page)
    }
    fn cursor(target: &PopularTarget) -> PopularCursor {
        target.cursor()
    }
    fn question(target: PopularTarget) -> Query {
        target.question
    }
}

trait Maintenance: Send {
    type Snapshot: Snapshot;
    fn refresh(&mut self) -> impl Future<Output = Result<Self::Snapshot>> + Send;
}

impl Maintenance for StatisticsWorker {
    type Snapshot = PopularSnapshot;
    fn refresh(&mut self) -> impl Future<Output = Result<PopularSnapshot>> + Send {
        StatisticsWorker::refresh(self)
    }
}

/// Run startup evaluation followed by independent two-hour maintenance.
///
/// `refresh` is uniquely owned, requires Send but not Sync, and runs serially
/// for initial lookups and TTL revisits. Shutdown drops pending work and every
/// snapshot; the integration owner must subsequently drain statistics.
/// cancel-safe: NO — maintenance may already have published when cancelled.
/// Cancellation is terminal here, never drop-and-retry within the same tick;
/// the caller owns the worker and must await its explicit shutdown afterwards.
/// Page/exchange futures are disposable and must not detach network work.
pub(crate) async fn run<Refresh, Exchange>(
    statistics: &mut StatisticsWorker,
    refresh: Refresh,
    shutdown: CancellationToken,
) -> Result<()>
where
    Refresh: FnMut(Query) -> Exchange + Send,
    Exchange: Future<Output = Option<ResolvedAnswer>> + Send,
{
    schedule(statistics, refresh, shutdown, true).await
}

/// Run statistics maintenance/publication without evaluating network refreshes.
pub(crate) async fn maintain(
    statistics: &mut StatisticsWorker,
    shutdown: CancellationToken,
) -> Result<()> {
    schedule(statistics, |_| std::future::ready(None), shutdown, false).await
}

// Only questions survive paging. The slot breaks deadline ties in snapshot order.
#[derive(Default)]
struct Plan {
    due: BTreeMap<(Instant, usize), Query>,
    // Any completed exchange (primary, deferred or revisit) can populate
    // this; each of the bounded slots can cross the boundary at most once,
    // even on failure or zero TTL.
    cooldowns: BTreeMap<(hickory_proto::rr::Name, u16, u16), Instant>,
    // Saturation barrier: the newest floor that did not fit. Honored once by
    // the next cycle before its first page; never drops a live floor.
    overflow: Option<Instant>,
}

impl Plan {
    fn key(question: &Query) -> (hickory_proto::rr::Name, u16, u16) {
        (
            question.name().clone(),
            u16::from(question.query_type()),
            u16::from(question.query_class()),
        )
    }

    /// Every completed exchange — primary, deferred, or revisit; success,
    /// failure, zero TTL, or a full revisit plan — owes at least one rest
    /// interval before the same target is attempted again. Recording is
    /// unconditional: the next scan can start the moment any cycle completes
    /// (including several boundaries later), not only at the next tick, so a
    /// boundary comparison cannot prove the floor is already satisfied.
    fn record_cooldown(&mut self, key: (hickory_proto::rr::Name, u16, u16)) {
        let until = Instant::now() + MIN_REVISIT_INTERVAL;
        if self.cooldowns.len() >= COOLDOWN_CAP && !self.cooldowns.contains_key(&key) {
            // Saturated: forgetting any live keyed floor would break the
            // completion-to-attempt guarantee, so the new deadline becomes a
            // conservative barrier the next cycle waits out once, up front.
            self.overflow = Some(match self.overflow {
                Some(current) => current.max(until),
                None => until,
            });
            return;
        }
        self.cooldowns.insert(key, until);
    }

    async fn lookup<Refresh, Exchange>(
        &mut self,
        refresh: &mut Refresh,
        question: Query,
        slot: usize,
        boundary: Instant,
    ) where
        Refresh: FnMut(Query) -> Exchange + Send,
        Exchange: Future<Output = Option<ResolvedAnswer>> + Send,
    {
        if crate::doh_client::is_onion(&question) {
            return;
        }
        let key = Plan::key(&question);
        let Some(answer) = refresh(question.clone()).await else {
            tracing::warn!("DNS popular prefetch lookup failed");
            self.record_cooldown(key);
            return;
        };
        // Cache hits report remaining TTL. Recompute after every exchange;
        // the lead stays inside the server's 60-second bypass window.
        let ttl = answer.ttl;
        self.record_cooldown(key);
        if ttl.is_zero() || self.due.len() >= MAX_REVISITS {
            return;
        }
        let delay = (ttl - MAX_LEAD.min(ttl / 10)).max(MIN_REVISIT_INTERVAL);
        let now = Instant::now();
        if delay < boundary.saturating_duration_since(now) {
            self.due.insert((now + delay, slot), question);
        }
    }
}

// A cycle returns ownership of FnMut so there is never a shared borrow (and
// therefore no accidental Sync bound), even across independent maintenance.
/// cancel-safe: yes for disposable prefetch — each page await is read-only;
/// each exchange await is caller-owned cancellable cache refresh. Dropping the
/// future drops its snapshot, cursor, bounded page and current exchange.
async fn cycle<S, Refresh, Exchange>(
    snapshot: S,
    mut refresh: Refresh,
    mut plan: Plan,
    boundary: Instant,
) -> (Refresh, Plan)
where
    S: Snapshot,
    Refresh: FnMut(Query) -> Exchange + Send,
    Exchange: Future<Output = Option<ResolvedAnswer>> + Send,
{
    // Match only fresh snapshot members. Removing each match bounds the
    // deferred scan independently of the new generation's TTL slot usage.
    // Deadlines left from older cycles that already expired are dropped up
    // front; still-future floors survive for the targets they protect.
    let now = Instant::now();
    let mut cooldowns = std::mem::take(&mut plan.cooldowns);
    cooldowns.retain(|_, until| *until > now);
    // Overflow is paid once, before the first page; never mid-scan.
    if let Some(barrier) = plan.overflow.take().filter(|barrier| *barrier > now) {
        tokio::time::sleep_until(barrier).await;
    }
    let mut deferred = Vec::new();
    let mut after = None;
    loop {
        let page = match snapshot.page(after).await {
            Ok(page) => page,
            Err(_) => {
                tracing::warn!("DNS popular prefetch page failed; retry next maintenance tick");
                break;
            }
        };
        if page.is_empty() {
            break;
        }
        after = page.last().map(S::cursor);
        for target in page {
            let question = S::question(target);
            let cooldown = if cooldowns.is_empty() {
                None
            } else {
                cooldowns.remove(&Plan::key(&question))
            };
            if let Some(until) = cooldown.filter(|t| *t > Instant::now()) {
                deferred.push((until, question));
            } else {
                let slot = plan.due.len();
                plan.lookup(&mut refresh, question, slot, boundary).await;
            }
            // Ready fake/cache futures must not monopolize the scheduler: the
            // bounded page is not an excuse to starve maintenance or shutdown.
            tokio::task::yield_now().await;
        }
    }
    drop(snapshot);
    deferred.sort_by_key(|(until, _)| *until);
    for (until, question) in deferred {
        tokio::time::sleep_until(until).await;
        let slot = plan.due.len();
        plan.lookup(&mut refresh, question, slot, boundary).await;
        tokio::task::yield_now().await;
    }
    (refresh, plan)
}

async fn active_result<Refresh>(active: &mut Option<Pending<'_, Refresh>>) -> Refresh {
    match active {
        Some(future) => future.await,
        None => std::future::pending().await,
    }
}

/// cancel-safe: NO — same terminal maintenance cancellation contract as run.
async fn schedule<M, Refresh, Exchange>(
    maintenance: &mut M,
    refresh: Refresh,
    shutdown: CancellationToken,
    prefetch_enabled: bool,
) -> Result<()>
where
    M: Maintenance,
    Refresh: FnMut(Query) -> Exchange + Send,
    Exchange: Future<Output = Option<ResolvedAnswer>> + Send,
{
    // Immediate tick is intentional startup evaluation, not startup prefetch
    // against yesterday's persisted list. Skip, never replay missed deadlines.
    let mut ticks = tokio::time::interval_at(Instant::now(), PERIOD);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut boundary = Instant::now();
    let mut active_boundary = boundary;
    let mut idle = Some((refresh, Plan::default()));
    let mut active: Option<Pending<'_, (Refresh, Plan)>> = None;
    loop {
        let next = idle
            .as_ref()
            .and_then(|(_, plan)| plan.due.first_key_value().map(|(&(when, _), _)| when));
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => return Ok(()),
            tick = ticks.tick() => {
                // Match Skip's next aligned deadline, even after missed ticks.
                boundary = tick + PERIOD;
                let now = Instant::now();
                if boundary <= now {
                    let late = now - boundary;
                    boundary += PERIOD * ((late.as_secs() / PERIOD.as_secs() + 1) as u32);
                }
                if let Some((_, plan)) = &mut idle {
                    plan.due.clear();
                }
            },
            (refresh, mut plan) = active_result(&mut active) => {
                active = None;
                // Expire stale deadlines, not the last exchange's cooldown.
                if active_boundary != boundary {
                    plan.due.clear();
                }
                idle = Some((refresh, plan));
                continue;
            }
            _ = tokio::time::sleep_until(next.unwrap_or(boundary)), if next.is_some() => {
                let (mut refresh, mut plan) = idle.take().unwrap();
                let ((_, slot), question) = plan.due.pop_first().unwrap();
                active = Some(Box::pin(async move {
                    plan.lookup(&mut refresh, question, slot, boundary).await;
                    tokio::task::yield_now().await;
                    (refresh, plan)
                }));
                continue;
            }
        }
        // Retain this operation across cycle completion; never recreate a
        // committed-but-unobserved refresh on a losing select arm.
        let publication = maintenance.refresh();
        tokio::pin!(publication);
        let snapshot = loop {
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => return Ok(()),
                result = &mut publication => break result,
                (refresh, mut plan) = active_result(&mut active) => {
                    active = None;
                    plan.due.clear();
                    idle = Some((refresh, plan));
                }
            }
        };
        match snapshot {
            Ok(snapshot) if prefetch_enabled => {
                if let Some((refresh, plan)) = idle.take() {
                    active_boundary = boundary;
                    active = Some(Box::pin(cycle(snapshot, refresh, plan, boundary)));
                }
            }
            Ok(_) => {}
            Err(_) => {
                tracing::warn!("DNS popular list maintenance failed; retry next maintenance tick")
            }
        }
    }
}

#[cfg(test)]
#[path = "popular_prefetch_tests.rs"]
mod tests;
