//! The route checks a candidate users registry passes before publication.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use arti_wrapper::PostPools;
use auth::{AuthState, UsersConfig};
use tor_socks5_runtime::pt::PtBinary;

use crate::config::Config;
use crate::route::{validate_account_routes, validate_retained_route_pools};

/// What the checks need, owned by the installed validator.
pub(crate) struct PublicationChecks {
    pub(crate) config: Config,
    pub(crate) config_path: PathBuf,
    pub(crate) pt_binary: PtBinary,
    pub(crate) dns: bool,
    pub(crate) upstream: bool,
    /// Clones of the maps the owner registry and the Tor egress share.
    pub(crate) pre_scopes: Arc<route_pool::ScopeMap>,
    pub(crate) post_pools: Arc<PostPools>,
}

impl PublicationChecks {
    /// Installs the checks on `state`.
    ///
    /// Only the startup publication is strict. A later candidate is published
    /// even when a check fails: disabling, deleting and password changes must
    /// not wait for routes. Each connection repeats the check that concerns it
    /// and is refused there.
    pub(crate) fn install(self, state: AuthState) -> anyhow::Result<AuthState> {
        let started = Arc::new(AtomicBool::new(false));
        let running = Arc::clone(&started);
        let state = state.with_publication_validator(Arc::new(move |users| {
            match self.check(users) {
                // The error is not logged: it can carry proxy data.
                Err(_) if running.load(Ordering::Relaxed) => {
                    tracing::warn!(
                        "the users file has a route that cannot be used; account changes are \
                         applied and connections on that route are refused, run `config check`"
                    );
                    Ok(())
                }
                result => result,
            }
        }))?;
        started.store(true, Ordering::Relaxed);
        Ok(state)
    }

    /// Runs every check, also after one failed: the last one frees unused
    /// pool scopes.
    fn check(&self, users: &UsersConfig) -> anyhow::Result<()> {
        let owners = tor_socks5_runtime::tor_setup::validate_owner_routes(
            &self.config,
            users,
            &self.config_path,
            &self.pt_binary,
        )
        .map(drop);
        let accounts = validate_account_routes(
            users,
            self.config.pre_proxies.as_ref(),
            self.config.post_proxies.as_ref(),
            self.dns,
            self.upstream,
        );
        let retained = validate_retained_route_pools(
            users,
            self.config.pre_proxies.as_ref(),
            self.config.post_proxies.as_ref(),
            &self.pre_scopes,
            self.post_pools.scope_map(),
        );
        owners.and(accounts).and(retained)
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use auth::User;
    use proxy_config::{PoolOverride, ProxyPool};

    use super::*;

    fn pool(first_port: u16, count: u16) -> ProxyPool {
        ProxyPool::new(
            (first_port..first_port + count)
                .map(|port| format!("127.0.0.1:{port}").parse().unwrap())
                .collect(),
        )
        .unwrap()
    }

    fn user(name: &str, hash: &str) -> User {
        User {
            name: name.into(),
            hash: hash.into(),
            is_enabled: true,
            allowed_onion: false,
            allowed_clients: None,
            pre_proxies: None,
            post_proxies: None,
        }
    }

    fn checks(dns: bool, post_pools: &Arc<PostPools>) -> PublicationChecks {
        PublicationChecks {
            config: Config::default(),
            config_path: PathBuf::from("tor-socks5.ktav"),
            pt_binary: PtBinary::Environment,
            dns,
            upstream: false,
            pre_scopes: Arc::new(route_pool::ScopeMap::new()),
            post_pools: Arc::clone(post_pools),
        }
    }

    fn state_for(users: &UsersConfig, path: &Path) -> AuthState {
        users.save(path).unwrap();
        AuthState::build_persistent(users, path.to_path_buf()).unwrap()
    }

    /// Starts with two plain accounts, then reloads a file that disables one of
    /// them and adds `others`. The same file must not pass at startup.
    fn assert_revocation_applies(
        dns: bool,
        post_pools: &Arc<PostPools>,
        others: impl FnOnce(&str) -> Vec<User>,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("users.ktav");
        let hash = auth::compute_hash("pw").unwrap();
        let startup = UsersConfig {
            users: vec![user("revoked", &hash)],
        };
        let state = checks(dns, post_pools)
            .install(state_for(&startup, &path))
            .unwrap();
        assert!(state.verify_proof("revoked", "pw").is_some());

        let mut revoked = user("revoked", &hash);
        revoked.is_enabled = false;
        let mut users = others(&hash);
        users.push(revoked);
        let candidate = UsersConfig { users };
        candidate.save(&path).unwrap();
        state.reload_with_validation().unwrap();
        assert!(state.verify_proof("revoked", "pw").is_none());

        let other_path = dir.path().join("startup.ktav");
        assert!(checks(dns, post_pools)
            .install(state_for(&candidate, &other_path))
            .is_err());
    }

    #[test]
    fn a_route_over_the_client_limit_does_not_delay_a_revocation() {
        assert_revocation_applies(false, &Arc::new(PostPools::new()), |hash| {
            let mut many = user("many", hash);
            many.pre_proxies = Some(PoolOverride::Pool(pool(2000, 16)));
            vec![many]
        });
    }

    #[test]
    fn an_incompatible_route_does_not_delay_a_revocation_and_stays_refused() {
        let own = PoolOverride::Pool(pool(2000, 1));
        assert_revocation_applies(true, &Arc::new(PostPools::new()), |hash| {
            let mut routed = user("routed", hash);
            routed.pre_proxies = Some(own.clone());
            vec![routed]
        });
        // The connection of that account is still refused.
        assert!(
            crate::route::resolve_account_route(None, None, Some(&own), None, true, false).is_err()
        );
    }

    #[test]
    fn a_full_scope_map_does_not_delay_a_revocation() {
        let post_pools = Arc::new(PostPools::new());
        let held: Vec<_> = (0..64)
            .map(|index| {
                post_pools
                    .scope_map()
                    .scope_for(&pool(9000 + index, 1))
                    .unwrap()
            })
            .collect();
        assert_revocation_applies(false, &post_pools, |hash| {
            let mut routed = user("routed", hash);
            routed.post_proxies = Some(PoolOverride::Pool(pool(9999, 1)));
            vec![routed]
        });
        drop(held);
    }
}
