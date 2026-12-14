//! The bridge registry of the groups: which bridges every group works with, and
//! how a group gets free bridges from the process client's working list.
//!
//! Selection and recording happen under one lock hold, so two groups never get
//! the same free bridge. A bridge the client of a group still runs on stays
//! claimed until that client has actually switched: a reservation claims the
//! new bridges at once and keeps the old ones until the switch is known to have
//! worked.
//!
//! A group whose client is re-created swaps part of its bridges for free ones,
//! so a set that passes the probe but carries no Tor traffic is left over time.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use bridge_line::BridgeLine;
use tracing::{info, warn};

use super::Assigned;

/// What one claim of the process client's working list did for a group.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Claim {
    /// The group's bridges after the claim: the ones the process still works
    /// with in their order, then the replacements, then the dead ones no free
    /// bridge could replace.
    pub(crate) bridges: Vec<BridgeLine>,
    /// The group's bridges the process no longer works with.
    pub(crate) dead: Vec<BridgeLine>,
    /// Free working bridges taken in their place; fewer than `dead` when the
    /// working list has nothing more to give.
    pub(crate) taken: Vec<BridgeLine>,
}

impl Claim {
    /// Dead bridges left in the set for want of a free replacement.
    #[cfg(test)]
    pub(crate) fn unreplaced(&self) -> usize {
        self.dead.len().saturating_sub(self.taken.len())
    }
}

/// Decide one claim without touching the registry: `current` is the group's
/// bridge set, `working` the process client's and `taken` the bridges other
/// groups hold. A bridge of `current` absent from `working` is dead; a free
/// bridge of `working` takes its place, in bridge-line order. Replacement is
/// partial: a dead bridge with no free bridge behind it stays in the set, so a
/// claim never changes the group's size.
pub(crate) fn plan_claim(
    current: &[BridgeLine],
    working: &[BridgeLine],
    taken: &BTreeSet<String>,
) -> Claim {
    let working_keys: BTreeSet<String> = working.iter().map(ToString::to_string).collect();
    let current_keys: BTreeSet<String> = current.iter().map(ToString::to_string).collect();
    let dead: Vec<BridgeLine> = current
        .iter()
        .filter(|bridge| !working_keys.contains(&bridge.to_string()))
        .cloned()
        .collect();
    let mut bridges: Vec<BridgeLine> = current
        .iter()
        .filter(|bridge| working_keys.contains(&bridge.to_string()))
        .cloned()
        .collect();
    if dead.is_empty() {
        return Claim {
            bridges,
            dead,
            taken: Vec::new(),
        };
    }
    let mut candidates: Vec<(String, BridgeLine)> = working
        .iter()
        .map(|bridge| (bridge.to_string(), bridge.clone()))
        .filter(|(key, _)| !current_keys.contains(key) && !taken.contains(key))
        .collect();
    candidates.sort_by(|a, b| a.0.cmp(&b.0));
    candidates.dedup_by(|a, b| a.0 == b.0);
    let replacements: Vec<BridgeLine> = candidates
        .into_iter()
        .take(dead.len())
        .map(|(_, bridge)| bridge)
        .collect();
    bridges.extend(replacements.iter().cloned());
    bridges.extend(dead.iter().skip(replacements.len()).cloned());
    Claim {
        bridges,
        dead,
        taken: replacements,
    }
}

/// What one rotation did to a group's set before its client is re-created.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Rotation {
    /// The kept bridges in their order, then the added ones.
    pub(crate) bridges: Vec<BridgeLine>,
    pub(crate) dropped: Vec<BridgeLine>,
    pub(crate) added: Vec<BridgeLine>,
}

/// Decide one rotation without touching the registry: half of `current`
/// (rounded up) is swapped for free bridges of `working`, dead ones first, then
/// the ones held longest. Bridges never rotated out come first, in bridge-line
/// order; `retired` (oldest first) is used only once they run out. Fewer free
/// bridges swap fewer; the group's size never changes.
pub(crate) fn plan_rotation(
    current: &[BridgeLine],
    working: &[BridgeLine],
    taken: &BTreeSet<String>,
    retired: &[BridgeLine],
) -> Rotation {
    let key = ToString::to_string;
    let current_keys: BTreeSet<String> = current.iter().map(key).collect();
    let working_keys: BTreeSet<String> = working.iter().map(key).collect();
    let retired_keys: Vec<String> = retired.iter().map(key).collect();
    let mut free: Vec<(String, BridgeLine)> = working
        .iter()
        .map(|bridge| (bridge.to_string(), bridge.clone()))
        .filter(|(k, _)| !current_keys.contains(k) && !taken.contains(k))
        .collect();
    free.sort_by(|a, b| a.0.cmp(&b.0));
    free.dedup_by(|a, b| a.0 == b.0);
    let (mut used, fresh): (Vec<_>, Vec<_>) = free
        .into_iter()
        .partition(|(k, _)| retired_keys.contains(k));
    used.sort_by_key(|(k, _)| retired_keys.iter().position(|r| r == k));
    let added: Vec<BridgeLine> = fresh
        .into_iter()
        .chain(used)
        .take(current.len().div_ceil(2))
        .map(|(_, bridge)| bridge)
        .collect();
    let (dead, alive): (Vec<&BridgeLine>, Vec<&BridgeLine>) = current
        .iter()
        .partition(|bridge| !working_keys.contains(&bridge.to_string()));
    let dropped: Vec<BridgeLine> = dead
        .into_iter()
        .chain(alive)
        .take(added.len())
        .cloned()
        .collect();
    let mut bridges: Vec<BridgeLine> = current
        .iter()
        .filter(|bridge| !dropped.contains(bridge))
        .cloned()
        .collect();
    bridges.extend(added.iter().cloned());
    Rotation {
        bridges,
        dropped,
        added,
    }
}

/// How often a shortage that stays the same is repeated in the log.
pub(crate) const SHORTAGE_REMINDER: Duration = Duration::from_secs(600);

/// What the log says about a group's shortage at one check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ShortageNote {
    Quiet,
    /// A new shortage, or one with other bridges than the last one.
    Warn,
    /// The same shortage, [`SHORTAGE_REMINDER`] after it was last logged.
    Remind,
    /// Every dead bridge has a replacement again.
    Resolved,
}

/// The last shortage logged for a group: its unreplaced bridges and when.
#[derive(Debug, Clone)]
struct Shortage {
    key: Vec<String>,
    logged: Instant,
}

/// Decide what to log for a group whose unreplaced dead bridges are `key`
/// (sorted), given the last shortage logged for it.
fn shortage_note(previous: Option<&Shortage>, key: &[String], now: Instant) -> ShortageNote {
    match previous {
        None if key.is_empty() => ShortageNote::Quiet,
        Some(_) if key.is_empty() => ShortageNote::Resolved,
        Some(last) if last.key == key => {
            if now.saturating_duration_since(last.logged) >= SHORTAGE_REMINDER {
                ShortageNote::Remind
            } else {
                ShortageNote::Quiet
            }
        }
        _ => ShortageNote::Warn,
    }
}

/// Test-only rendezvous between choosing free bridges and recording them. A
/// claim that reaches it waits briefly for a second claim to reach it too. Two
/// claims can meet here only if choosing and recording are not done under one
/// lock, so a test that expects exactly one winner fails when they are split.
#[cfg(test)]
#[derive(Debug, Default)]
struct Midpoint {
    armed: std::sync::atomic::AtomicBool,
    arrivals: Mutex<usize>,
    ready: std::sync::Condvar,
}

#[cfg(test)]
impl Midpoint {
    fn arm(&self) {
        *self.arrivals.lock().expect("arrivals") = 0;
        self.armed.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    fn meet(&self) {
        if !self.armed.load(std::sync::atomic::Ordering::SeqCst) {
            return;
        }
        let mut arrivals = self.arrivals.lock().expect("arrivals");
        *arrivals += 1;
        if *arrivals >= 2 {
            self.ready.notify_all();
            return;
        }
        let _ = self
            .ready
            .wait_timeout(arrivals, Duration::from_millis(200))
            .expect("rendezvous");
    }
}

/// The bridges every group currently works with, shared by the group tasks so a
/// replacement never takes a bridge another group holds.
#[derive(Debug, Default)]
pub(crate) struct GroupBridges {
    groups: Mutex<BTreeMap<String, Vec<BridgeLine>>>,
    /// The last shortage logged per group, so an unchanged one is not repeated
    /// at every check.
    shortages: Mutex<BTreeMap<String, Shortage>>,
    #[cfg(test)]
    midpoint: Midpoint,
}

impl GroupBridges {
    /// Seed the registry with the bridges assigned at start, before any group
    /// task runs: the first reservation of a group already sees the others.
    pub(crate) fn new(assigned: &BTreeMap<String, Assigned>) -> Arc<Self> {
        let groups = assigned
            .iter()
            .map(|(name, plan)| (name.clone(), plan.bridges.clone()))
            .collect();
        Arc::new(Self {
            groups: Mutex::new(groups),
            shortages: Mutex::default(),
            #[cfg(test)]
            midpoint: Midpoint::default(),
        })
    }

    /// Reserve free bridges for a group whose client is about to switch.
    pub(crate) fn reserve_for(
        &self,
        group: &str,
        current: &[BridgeLine],
        working: &[BridgeLine],
    ) -> Claim {
        self.reserve(group, current, working)
    }

    /// Choose free bridges for a group whose client is about to switch, and
    /// record it as holding the old and the new ones at once, both under one
    /// lock hold: the new bridges are claimed from the choice on, the old ones
    /// until [`Self::commit`] or [`Self::rollback`], and no other group can take
    /// either meanwhile.
    fn reserve(&self, group: &str, current: &[BridgeLine], working: &[BridgeLine]) -> Claim {
        let mut groups = self.lock();
        let taken = held_by_others(&groups, group);
        let claim = plan_claim(current, working, &taken);
        if claim.taken.is_empty() {
            return claim;
        }
        #[cfg(test)]
        self.midpoint.meet();
        let mut held = current.to_vec();
        held.extend(claim.taken.iter().cloned());
        groups.insert(group.to_owned(), held);
        claim
    }

    /// The client switched: the group holds only the reserved bridges now, so
    /// the old ones are free for the other groups.
    pub(crate) fn commit(&self, group: &str, claim: &Claim) {
        self.record(group, claim.bridges.clone());
    }

    /// The client kept its old set: the reserved bridges go back to the pool.
    pub(crate) fn rollback(&self, group: &str, current: &[BridgeLine]) {
        self.record(group, current.to_vec());
    }

    /// Take free bridges and record them at once: a group that has no client
    /// yet runs on the claimed set from the moment it is chosen.
    pub(crate) fn claim(
        &self,
        group: &str,
        current: &[BridgeLine],
        working: &[BridgeLine],
    ) -> Claim {
        let claim = self.reserve(group, current, working);
        if !claim.taken.is_empty() {
            self.commit(group, &claim);
        }
        claim
    }

    /// Swap part of a group's bridges for free ones before its client is
    /// re-created, choosing and recording under one lock hold. `bridges` becomes
    /// the new set; `retired` collects what was rotated out, so it is tried
    /// again only after every other free bridge.
    pub(crate) fn rotate_for_restart(
        &self,
        group: &str,
        bridges: &mut Vec<BridgeLine>,
        working: &[BridgeLine],
        retired: &mut Vec<BridgeLine>,
    ) -> Rotation {
        let rotation = {
            let mut groups = self.lock();
            let taken = held_by_others(&groups, group);
            let rotation = plan_rotation(bridges, working, &taken, retired);
            if !rotation.added.is_empty() {
                groups.insert(group.to_owned(), rotation.bridges.clone());
            }
            rotation
        };
        log_rotation(&rotation);
        if !rotation.added.is_empty() {
            retired.retain(|bridge| !rotation.added.contains(bridge));
            retired.extend(rotation.dropped.iter().cloned());
            *bridges = rotation.bridges.clone();
        }
        rotation
    }

    /// Log a claim's shortage once when it starts or changes, then every
    /// [`SHORTAGE_REMINDER`] while it lasts, and once when it is over.
    pub(crate) fn report_shortage(&self, group: &str, claim: &Claim) -> ShortageNote {
        self.report_shortage_at(group, claim, Instant::now())
    }

    pub(crate) fn report_shortage_at(
        &self,
        group: &str,
        claim: &Claim,
        now: Instant,
    ) -> ShortageNote {
        let mut key: Vec<String> = claim
            .dead
            .iter()
            .skip(claim.taken.len())
            .map(ToString::to_string)
            .collect();
        key.sort();
        let mut shortages = self
            .shortages
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        let note = shortage_note(shortages.get(group), &key, now);
        match note {
            ShortageNote::Quiet => {}
            ShortageNote::Resolved => {
                shortages.remove(group);
            }
            ShortageNote::Warn | ShortageNote::Remind => {
                shortages.insert(group.to_owned(), Shortage { key, logged: now });
            }
        }
        drop(shortages);
        log_shortage(note, claim);
        note
    }

    /// The group is gone: its bridges are free for the groups that remain.
    pub(crate) fn release(&self, group: &str) {
        self.lock().remove(group);
        self.shortages
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .remove(group);
    }

    /// The bridges a group works with now.
    pub(crate) fn bridges_of(&self, group: &str) -> Option<Vec<BridgeLine>> {
        self.lock().get(group).cloned()
    }

    fn record(&self, group: &str, bridges: Vec<BridgeLine>) {
        self.lock().insert(group.to_owned(), bridges);
    }

    #[cfg(test)]
    pub(crate) fn arm_midpoint(&self) {
        self.midpoint.arm();
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<String, Vec<BridgeLine>>> {
        self.groups
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }
}

/// A short safe list for logs; bridge-line params contain transport secrets,
/// so each line goes through the shared runtime formatter, never `Display`.
fn bridge_list(bridges: &[BridgeLine]) -> String {
    bridges
        .iter()
        .map(tor_socks5_runtime::bridge_log::summary)
        .collect::<Vec<_>>()
        .join(", ")
}

/// The bridges every group but `group` holds.
fn held_by_others(groups: &BTreeMap<String, Vec<BridgeLine>>, group: &str) -> BTreeSet<String> {
    groups
        .iter()
        .filter(|(name, _)| name.as_str() != group)
        .flat_map(|(_, bridges)| bridges.iter().map(ToString::to_string))
        .collect()
}

/// Log a shortage as [`GroupBridges::report_shortage`] decided.
fn log_shortage(note: ShortageNote, claim: &Claim) {
    match note {
        ShortageNote::Quiet => {}
        ShortageNote::Warn | ShortageNote::Remind => warn!(
            dead = claim.dead.len(),
            replaced = claim.taken.len(),
            bridges = %bridge_list(&claim.dead),
            reminder = note == ShortageNote::Remind,
            remind_every_s = SHORTAGE_REMINDER.as_secs(),
            "the process's working list has no free bridge for all of this group's dead \
             bridges: the group keeps the rest and tries again on every check"
        ),
        ShortageNote::Resolved => {
            info!("every dead bridge of this group has a free replacement again");
        }
    }
}

/// Log a rotation before a group's client is re-created.
fn log_rotation(rotation: &Rotation) {
    if rotation.added.is_empty() {
        warn!(
            "no free working bridge to swap in: the group's next client starts on the same \
             bridges"
        );
    } else {
        info!(
            dropped = %bridge_list(&rotation.dropped),
            added = %bridge_list(&rotation.added),
            "bridge group swaps part of its bridges for free ones before re-creating its client"
        );
    }
}

/// Log the start of a group's own client with the bridges it starts on.
pub(crate) fn log_starting(
    bridges: &[BridgeLine],
    services: usize,
    restart: u32,
    failed_restart: u32,
) {
    info!(
        bridges = bridges.len(),
        list = %bridge_list(bridges),
        services,
        restart,
        failed_restart,
        "starting a bridge group: bootstrapping its own Tor client"
    );
}

/// Log the bridges a claim replaced. Called only once the client really runs on
/// them, so a refused switch never reports a replacement.
pub(crate) fn log_replaced(claim: &Claim) {
    if !claim.taken.is_empty() {
        info!(
            dead = %bridge_list(&claim.dead),
            added = %bridge_list(&claim.taken),
            "bridge group replaced the bridges the process client no longer works with"
        );
    }
}

/// Log the bridges a group claimed before its client exists. No switch has
/// happened yet, so this reports a claim and never a replacement.
pub(crate) fn log_claimed(claim: &Claim) {
    if !claim.taken.is_empty() {
        info!(
            dead = %bridge_list(&claim.dead),
            added = %bridge_list(&claim.taken),
            "bridge group starts on the bridges it claimed from the process working list"
        );
    }
}

#[cfg(test)]
#[path = "groups_claim_tests.rs"]
mod tests;
