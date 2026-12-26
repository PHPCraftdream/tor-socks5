//! User record persisted on disk.

use std::fmt;

use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
/// One account record in the on-disk users registry — one entry of the
/// `users` array in the `tor-socks5.users.ktav` file. Parsing is strict:
/// an unknown key inside a record is an error, so a schema mismatch is
/// never silently ignored.
pub struct User {
    /// Unique username. Used as the SOCKS5 USER field at login.
    pub name: String,
    /// Argon2id PHC string (`$argon2id$v=19$m=...,t=...,p=...$<salt>$<hash>`).
    pub hash: String,
    /// Soft-disable. Disabled accounts silently fail authentication
    /// (no info-leak about whether the account exists).
    #[serde(default = "default_true")]
    pub is_enabled: bool,
    /// Whether this account may open connections to `.onion` hidden
    /// services. Defaults to `false`: an account cannot reach onion
    /// addresses unless explicitly granted. Older registry files that
    /// predate this field load as `false`.
    #[serde(default)]
    pub allowed_onion: bool,
    /// Дополнительный ACL клиентов для этой учётки. None = ограничения нет.
    /// Явная пустая строка — ошибка загрузки, а не None/inherit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_clients: Option<client_acl::AllowedClients>,
    /// Per-account pre proxy pool: omitted inherits the global pool, `none` disables the hop.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "client_acl::pool_field"
    )]
    pub pre_proxies: Option<client_acl::PoolOverride>,
    /// Per-account post proxy pool used after Tor: omitted inherits the global pool, `none` disables the hop.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "client_acl::pool_field"
    )]
    pub post_proxies: Option<client_acl::PoolOverride>,
}

impl fmt::Debug for User {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("User")
            .field("name", &self.name)
            .field("is_enabled", &self.is_enabled)
            .field("allowed_onion", &self.allowed_onion)
            .finish()
    }
}

fn default_true() -> bool {
    true
}

#[cfg(test)]
mod debug_tests {
    use super::User;
    use crate::registry::users_config::UsersConfig;

    fn user() -> User {
        User {
            name: "alice".into(),
            hash: "distinct-fake-verifier-marker".into(),
            is_enabled: false,
            allowed_onion: true,
            allowed_clients: None,
            pre_proxies: None,
            post_proxies: None,
        }
    }

    #[test]
    fn debug_omits_verifier_and_routes_for_user_and_config() {
        let user = user();
        let normal = format!("{user:?}");
        let pretty = format!("{user:#?}");
        let config = UsersConfig { users: vec![user] };
        let config_normal = format!("{config:?}");
        let config_pretty = format!("{config:#?}");

        for rendered in [&normal, &pretty, &config_normal, &config_pretty] {
            assert!(rendered.contains("alice"));
            assert!(rendered.contains("false"));
            assert!(rendered.contains("true"));
            assert!(!rendered.contains("distinct-fake-verifier-marker"));
            assert!(!rendered.contains("pre_proxies"));
            assert!(!rendered.contains("post_proxies"));
        }
    }
}
