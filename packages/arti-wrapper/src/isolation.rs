//! Deterministic per-account stream isolation for Arti circuits.
//!
//! Every stream opened for an authenticated account carries an
//! [`AccountIsolation`] derived from the account name, so all streams of one
//! account may share circuits with each other and can never share a circuit
//! with any other account or with anonymous traffic. The group is
//! deterministic (same account name → same group across reconnects) and
//! bounded: one value per account, owned by the account, never per call.
//! Anonymous connections pass no isolation at all and keep arti's stock
//! shared-circuit behavior.
//!
//! Arti's `StreamPrefs::set_isolation` accepts any `IsolationHelper`
//! implementation (see `vendor/tor-circmgr/src/isolation.rs`), so no vendored
//! change is needed: `IsolationToken` itself cannot be constructed
//! deterministically (random counter or `no_isolation` only), which is why a
//! custom helper type is used instead.

use std::sync::Arc;

use arti_client::isolation::IsolationHelper;
use arti_client::{CountryCode, StreamPrefs};

/// Isolation group of one authenticated account.
///
/// Clones share the group; equality and compatibility are by account key.
#[derive(Clone, PartialEq, Eq)]
pub struct AccountIsolation {
    /// The account identity behind this isolation group. Kept out of `Debug`
    /// output like every other credential-derived value in this crate.
    key: Arc<str>,
}

impl AccountIsolation {
    /// The isolation group of `username`: deterministic and stable for the
    /// lifetime of the process, one per account, never per call.
    pub fn for_account(username: &str) -> Self {
        Self {
            key: Arc::from(username),
        }
    }

    /// The account identity this group was derived from.
    pub fn account(&self) -> &str {
        &self.key
    }
}

impl std::fmt::Debug for AccountIsolation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The account name is a credential-derived value; never log it.
        f.debug_struct("AccountIsolation")
            .field("account", &"<redacted>")
            .finish()
    }
}

impl IsolationHelper for AccountIsolation {
    fn compatible_same_type(&self, other: &Self) -> bool {
        self.key == other.key
    }

    fn join_same_type(&self, other: &Self) -> Option<Self> {
        // Two streams of the same account share a circuit and the joined
        // isolation stays this account's group; different accounts never
        // join — refuse rather than silently picking a side.
        (self.key == other.key).then(|| self.clone())
    }
}

/// Stream preferences carrying `iso` and the exit `country`; `None` keeps arti's
/// default prefs, so anonymous connections stay on the shared, unisolated circuit
/// pool and the exit may be anywhere.
pub fn stream_prefs(iso: Option<&AccountIsolation>, country: Option<CountryCode>) -> StreamPrefs {
    let mut prefs = StreamPrefs::new();
    if let Some(iso) = iso {
        prefs.set_isolation(iso.clone());
    }
    if let Some(country) = country {
        prefs.exit_country(country);
    }
    prefs
}

/// Routing policy for a Tor stream: client traffic obeys `tor.exit_country`
/// strictly; internal checks may use any exit country.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamRoute {
    /// Client traffic: must leave from the configured exit country.
    Client,
    /// Program's own checks: may leave from any country.
    Internal,
}

impl super::TorTunnel {
    /// Stream preferences for anonymous traffic under `route`.
    pub fn stream_prefs_for_route(&self, route: StreamRoute) -> StreamPrefs {
        match route {
            StreamRoute::Client => stream_prefs(None, self.exit_country),
            StreamRoute::Internal => StreamPrefs::new(),
        }
    }

    /// Open a stream under `route` (`Client` applies strict `exit_country`,
    /// `Internal` allows any country).
    pub async fn connect_with_route(
        &self,
        host: &str,
        port: u16,
        route: StreamRoute,
    ) -> super::Result<super::DataStream> {
        let prefs = self.stream_prefs_for_route(route);
        self.inner
            .connect_with_prefs((host, port), &prefs)
            .await
            .map_err(|source| super::TorError::Connect {
                host: host.to_string(),
                port,
                source,
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `Isolation::compatible` through the trait object: `&AccountIsolation`
    /// unsizes to `&dyn Isolation` directly, no `as_any()` needed.
    fn compatible(a: &AccountIsolation, b: &AccountIsolation) -> bool {
        use arti_client::isolation::Isolation as _;
        a.compatible(b)
    }

    #[test]
    fn same_account_is_one_deterministic_group() {
        let first = AccountIsolation::for_account("alice");
        let second = AccountIsolation::for_account("alice");
        assert_eq!(first, second, "same account derives the same group");
        assert!(compatible(&first, &second));
        assert_eq!(first.account(), "alice");

        // `join` through the trait object: the boxed result only supports
        // presence checks; the concrete joined value is verified explicitly.
        {
            use arti_client::isolation::Isolation as _;
            assert!(first.join(&second).is_some());
        }
        assert_eq!(
            IsolationHelper::join_same_type(&first, &second),
            Some(first.clone())
        );
    }

    #[test]
    fn different_accounts_never_share_circuits() {
        let alice = AccountIsolation::for_account("alice");
        let bob = AccountIsolation::for_account("bob");
        assert_ne!(alice, bob);
        assert!(!compatible(&alice, &bob));
        assert!(!compatible(&bob, &alice), "compatibility is symmetric");
    }

    #[test]
    fn join_of_compatible_streams_stays_in_the_group() {
        use arti_client::isolation::Isolation as _;
        let alice = AccountIsolation::for_account("alice");
        let again = AccountIsolation::for_account("alice");
        assert_eq!(
            IsolationHelper::join_same_type(&alice, &again),
            Some(alice.clone())
        );
        assert_eq!(
            IsolationHelper::join_same_type(&again, &alice),
            Some(alice.clone()),
            "join is symmetric"
        );
        // The dyn `join` results must also be present for compatible streams.
        assert!(alice.join(&again).is_some());
        assert!(again.join(&alice).is_some(), "join is symmetric");
    }

    #[test]
    fn join_of_different_accounts_is_refused() {
        use arti_client::isolation::Isolation as _;
        let alice = AccountIsolation::for_account("alice");
        let bob = AccountIsolation::for_account("bob");
        assert!(
            IsolationHelper::join_same_type(&alice, &bob).is_none(),
            "different accounts never join"
        );
        // The dyn `join` result must also be `None` for incompatible streams.
        assert!(alice.join(&bob).is_none());
    }

    #[test]
    fn account_groups_are_isolated_from_arti_tokens() {
        use arti_client::isolation::Isolation as _;
        use arti_client::IsolationToken;
        // The vendored `IsolationHelper` blanket impl downcasts `other` to the
        // concrete type and returns false for every other isolation type, so
        // an account group can never merge with (or share a circuit of) an
        // arti `IsolationToken` — including the shared `no_isolation` token
        // arti's default stream prefs use for unisolated traffic.
        let alice = AccountIsolation::for_account("alice");
        let shared = IsolationToken::no_isolation();
        let own = IsolationToken::new();
        assert!(!alice.compatible(&shared));
        assert!(!alice.compatible(&own));
    }

    #[test]
    fn debug_output_redacts_the_account_name() {
        let alice = AccountIsolation::for_account("secret-account");
        let rendered = format!("{alice:?}");
        assert!(rendered.contains("<redacted>"), "{rendered}");
        assert!(!rendered.contains("secret-account"), "{rendered}");
    }
}
