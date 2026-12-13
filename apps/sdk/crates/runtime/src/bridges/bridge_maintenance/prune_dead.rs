//! A live bridge that fails the maintenance probe leaves the client's set while
//! the client's route still works. The bridge groups take their bridges from
//! that set, so a dead bridge would stay in a group for as long as the set kept it.

use std::collections::HashSet;

use anyhow::Result;
use arti_wrapper::Settings;
use bridge_line::BridgeLine;
use bridge_probe::{bridge_identity, BridgeIdentity};
use tracing::{info, warn};

use crate::config::Config;
use crate::tor_watchdog::TorHandle;

/// The set keeps at least this many bridges the same probe reached: a probe
/// that reaches almost nothing says more about the network than about a bridge.
const MIN_CONFIRMED_ALIVE: usize = 2;

/// One swap of the client's set: what stays, what goes, what comes in.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Swap {
    pub(super) bridges: Vec<BridgeLine>,
    pub(super) dropped: Vec<BridgeLine>,
    pub(super) added: Vec<BridgeLine>,
}

fn identities(bridges: &[BridgeLine]) -> HashSet<BridgeIdentity> {
    bridges.iter().map(bridge_identity).collect()
}

/// Decide the swap without touching the client. `active` is the client's set,
/// `dead_live` the live bridges this round measured dead, `alive` the bridges it
/// reached. A dead bridge of `active` goes out, a free reached bridge of the
/// configured pool and the preferred transport takes its place, in `alive`
/// order; with none to give the set only shrinks. Nothing happens unless the
/// rest of the set still holds [`MIN_CONFIRMED_ALIVE`] reached bridges.
pub(super) fn plan_swap(
    cfg: &Config,
    configured: &[BridgeLine],
    (active, dead_live, alive): (&[BridgeLine], &[BridgeLine], &[BridgeLine]),
) -> Option<Swap> {
    let dead = identities(dead_live);
    let (dropped, kept): (Vec<_>, Vec<_>) = active
        .iter()
        .cloned()
        .partition(|bridge| dead.contains(&bridge_identity(bridge)));
    if dropped.is_empty() {
        return None;
    }
    let reached = identities(alive);
    let confirmed = kept
        .iter()
        .filter(|bridge| reached.contains(&bridge_identity(bridge)))
        .count();
    if confirmed < MIN_CONFIRMED_ALIVE {
        return None;
    }
    let preferred = cfg.bridges.preferred_transport();
    let mut known = identities(active);
    let added: Vec<BridgeLine> = alive
        .iter()
        .filter(|bridge| {
            configured.contains(bridge)
                && preferred.is_none_or(|transport| bridge.transport.as_deref() == Some(transport))
        })
        .filter(|bridge| known.insert(bridge_identity(bridge)))
        .take(dropped.len())
        .cloned()
        .collect();
    let mut bridges = kept;
    bridges.extend(added.iter().cloned());
    Some(Swap {
        bridges,
        dropped,
        added,
    })
}

/// Apply the swap through `apply` (the client's reconfiguration). A refused
/// reconfiguration keeps the set as it was.
pub(super) fn replace_dead(
    active: &mut Settings,
    policy: (&Config, &[BridgeLine]),
    probe: (&[BridgeLine], &[BridgeLine]),
    apply: impl FnOnce(&Settings) -> Result<()>,
) -> Option<Swap> {
    let (cfg, configured) = policy;
    let (dead_live, alive) = probe;
    let swap = plan_swap(cfg, configured, (&active.bridges, dead_live, alive))?;
    let selected = Settings {
        bridges: swap.bridges.clone(),
        ..active.clone()
    };
    match super::apply_pool(active, selected, apply) {
        Ok(true) => Some(swap),
        Ok(false) => None,
        Err(_) => {
            warn!(
                error_class = "bridge_refresh",
                "could not drop the live bridges that failed the probe; keeping the current set"
            );
            None
        }
    }
}

fn bridge_list(bridges: &[BridgeLine]) -> String {
    bridges
        .iter()
        .map(crate::bridge_log::summary)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Drop the live bridges this round measured dead from the running client, and
/// publish the new set for the groups that follow it.
pub(super) fn drop_dead(
    handle: &TorHandle,
    tor: &arti_wrapper::TorTunnel,
    active: &mut Settings,
    policy: (&Config, &[BridgeLine]),
    probe: (&[BridgeLine], &[BridgeLine]),
) {
    let Some(swap) = replace_dead(active, policy, probe, |settings| {
        Ok(tor.reconfigure_bridges(settings)?)
    }) else {
        return;
    };
    handle.set_active_bridges(active.bridges.clone());
    info!(
        dropped = %bridge_list(&swap.dropped),
        added = %bridge_list(&swap.added),
        kept = swap.bridges.len() - swap.added.len(),
        "replaced the live bridges that failed the probe while the route works"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bridge(n: u8, transport: &str) -> BridgeLine {
        let line = if transport == "webtunnel" {
            format!("webtunnel 203.0.113.{n}:443 {n:040X} url=https://example.com/b{n}")
        } else {
            format!("obfs4 203.0.113.{n}:443 {n:040X} cert=AAA iat-mode=0")
        };
        line.parse().expect("valid bridge line")
    }

    fn pool(transport: &str) -> Vec<BridgeLine> {
        (1..=6).map(|n| bridge(n, transport)).collect()
    }

    fn pick(pool: &[BridgeLine], indexes: &[usize]) -> Vec<BridgeLine> {
        indexes.iter().map(|&index| pool[index].clone()).collect()
    }

    fn config(transport: &str) -> Config {
        let mut cfg = Config::default();
        cfg.bridges.transport = transport.into();
        cfg
    }

    #[test]
    fn a_dead_live_bridge_is_replaced_by_the_best_free_reached_one() {
        let pool = pool("webtunnel");
        let swap = plan_swap(
            &config("webtunnel"),
            &pool,
            (
                &pick(&pool, &[0, 1, 2]),
                &pick(&pool, &[2]),
                &pick(&pool, &[0, 1, 4, 3]),
            ),
        )
        .expect("a dead live bridge with two reached ones left is swapped");
        assert_eq!(swap.dropped, pick(&pool, &[2]));
        assert_eq!(swap.added, pick(&pool, &[4]));
        assert_eq!(swap.bridges, pick(&pool, &[0, 1, 4]));
    }

    #[test]
    fn without_a_free_reached_bridge_the_set_only_shrinks() {
        let pool = pool("webtunnel");
        let swap = plan_swap(
            &config("webtunnel"),
            &pool,
            (
                &pick(&pool, &[0, 1, 2]),
                &pick(&pool, &[2]),
                &pick(&pool, &[0, 1]),
            ),
        )
        .expect("two reached bridges are enough to drop the dead one");
        assert_eq!(swap.bridges, pick(&pool, &[0, 1]));
        assert!(swap.added.is_empty());
    }

    #[test]
    fn fewer_than_two_reached_bridges_left_changes_nothing() {
        let pool = pool("webtunnel");
        let cfg = config("webtunnel");
        let active = pick(&pool, &[0, 1, 2]);
        // One bridge answered: a single reached bridge is not enough evidence.
        let one = pick(&pool, &[0, 3]);
        assert_eq!(
            plan_swap(&cfg, &pool, (&active, &pick(&pool, &[2]), &one)),
            None
        );
        // Nothing answered: the network is down, not the bridges.
        assert_eq!(
            plan_swap(&cfg, &pool, (&active, &pick(&pool, &[1, 2]), &[])),
            None
        );
    }

    #[test]
    fn an_active_bridge_the_probe_never_measured_stays_but_proves_nothing() {
        let pool = pool("webtunnel");
        let cfg = config("webtunnel");
        let active = pick(&pool, &[0, 1, 2, 3]);
        let dead = pick(&pool, &[3]);
        // Bridge 2 was not measured: it is neither dropped nor counted as reached.
        let swap = plan_swap(&cfg, &pool, (&active, &dead, &pick(&pool, &[0, 1])))
            .expect("two reached bridges remain");
        assert_eq!(swap.bridges, pick(&pool, &[0, 1, 2]));
        assert_eq!(
            plan_swap(&cfg, &pool, (&active, &dead, &pick(&pool, &[0, 2]))),
            Some(Swap {
                bridges: pick(&pool, &[0, 1, 2]),
                dropped: pick(&pool, &[3]),
                added: Vec::new(),
            })
        );
        assert_eq!(
            plan_swap(&cfg, &pool, (&active, &dead, &pick(&pool, &[0]))),
            None
        );
    }

    #[test]
    fn a_dead_bridge_that_is_not_in_the_set_is_not_a_swap() {
        let pool = pool("webtunnel");
        assert_eq!(
            plan_swap(
                &config("webtunnel"),
                &pool,
                (
                    &pick(&pool, &[0, 1, 2]),
                    &pick(&pool, &[5]),
                    &pick(&pool, &[0, 1, 2]),
                ),
            ),
            None
        );
    }

    #[test]
    fn a_replacement_keeps_the_preferred_transport_and_the_configured_pool() {
        let mut mixed = pool("webtunnel");
        mixed.push(bridge(7, "obfs4"));
        let stranger = bridge(8, "webtunnel");
        let alive = vec![
            mixed[6].clone(),
            stranger.clone(),
            mixed[0].clone(),
            mixed[1].clone(),
            mixed[4].clone(),
        ];
        let swap = plan_swap(
            &config("webtunnel"),
            &mixed,
            (&pick(&mixed, &[0, 1, 2]), &pick(&mixed, &[2]), &alive),
        )
        .expect("two reached bridges remain");
        assert_eq!(
            swap.added,
            pick(&mixed, &[4]),
            "obfs4 and unconfigured are skipped"
        );
    }

    #[test]
    fn replacements_never_exceed_the_dropped_count_or_repeat() {
        let pool = pool("webtunnel");
        let alive = pick(&pool, &[0, 1, 3, 3, 4, 5]);
        let swap = plan_swap(
            &config("webtunnel"),
            &pool,
            (&pick(&pool, &[0, 1, 2]), &pick(&pool, &[2]), &alive),
        )
        .expect("swap");
        assert_eq!(swap.added, pick(&pool, &[3]));
        assert_eq!(swap.bridges.len(), 3, "the set keeps its size");
    }

    fn live_settings(pool: &[BridgeLine]) -> Settings {
        Settings {
            bridges: pick(pool, &[0, 1, 2]),
            ..Default::default()
        }
    }

    #[test]
    fn the_client_is_reconfigured_once_with_the_swapped_set() {
        let pool = pool("webtunnel");
        let mut active = live_settings(&pool);
        let mut applied = Vec::new();
        let swap = replace_dead(
            &mut active,
            (&config("webtunnel"), &pool),
            (&pick(&pool, &[2]), &pick(&pool, &[0, 1, 3])),
            |settings| {
                applied.push(settings.bridges.clone());
                Ok(())
            },
        )
        .expect("swapped");
        assert_eq!(applied, vec![pick(&pool, &[0, 1, 3])]);
        assert_eq!(active.bridges, pick(&pool, &[0, 1, 3]));
        assert_eq!(swap.dropped, pick(&pool, &[2]));
    }

    #[test]
    fn a_refused_reconfiguration_keeps_the_current_set() {
        let pool = pool("webtunnel");
        let mut active = live_settings(&pool);
        let swap = replace_dead(
            &mut active,
            (&config("webtunnel"), &pool),
            (&pick(&pool, &[2]), &pick(&pool, &[0, 1, 3])),
            |_| anyhow::bail!("reconfigure failed"),
        );
        assert_eq!(swap, None);
        assert_eq!(active.bridges, pick(&pool, &[0, 1, 2]));
    }

    #[test]
    fn nothing_dead_never_reaches_the_client() {
        let pool = pool("webtunnel");
        let mut active = live_settings(&pool);
        assert_eq!(
            replace_dead(
                &mut active,
                (&config("webtunnel"), &pool),
                (&[], &pick(&pool, &[0, 1, 2, 3])),
                |_| panic!("an unchanged set must not reconfigure the client"),
            ),
            None
        );
    }
}
