use serde::{Deserialize, Serialize};

/// Tor circuit configuration.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TorConfig {
    /// Client onion-service circuit length; 2 or 3 are permitted. Default `3`. Exit circuits ignore it.
    #[serde(deserialize_with = "circuit_hops")]
    pub circuit_hops: u8,
    /// How many primary guards (bridges) client circuits spread over; 1..=3 are permitted. Default `1` is arti's stock single-guard behavior.
    #[serde(deserialize_with = "guard_spread")]
    pub guard_spread: u8,
    /// Country whose exit relays carry client traffic; absent or empty means any. Strict: with no usable exit there, connections fail.
    #[serde(
        deserialize_with = "exit_country",
        skip_serializing_if = "Option::is_none"
    )]
    pub exit_country: Option<ExitCountry>,
}

/// A two-letter country code in upper case.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExitCountry([u8; 2]);

impl ExitCountry {
    /// The code, such as `DE`.
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).expect("two ASCII letters")
    }
}

impl std::fmt::Debug for ExitCountry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for ExitCountry {
    type Err = &'static str;

    fn from_str(code: &str) -> Result<Self, Self::Err> {
        match code.as_bytes() {
            [a, b] if a.is_ascii_alphabetic() && b.is_ascii_alphabetic() => {
                Ok(Self([a.to_ascii_uppercase(), b.to_ascii_uppercase()]))
            }
            _ => Err("tor.exit_country must be a two-letter country code such as DE"),
        }
    }
}

impl Serialize for ExitCountry {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

fn exit_country<'de, D>(deserializer: D) -> Result<Option<ExitCountry>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let code = String::deserialize(deserializer)?;
    if code.is_empty() {
        return Ok(None);
    }
    code.parse().map(Some).map_err(serde::de::Error::custom)
}

fn circuit_hops<'de, D>(deserializer: D) -> Result<u8, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = u8::deserialize(deserializer).map_err(|_| {
        serde::de::Error::custom("tor.circuit_hops must be an integer; permitted values are 2 or 3")
    })?;
    if matches!(value, 2 | 3) {
        Ok(value)
    } else {
        Err(serde::de::Error::custom("tor.circuit_hops must be 2 or 3"))
    }
}

fn guard_spread<'de, D>(deserializer: D) -> Result<u8, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = u8::deserialize(deserializer).map_err(|_| {
        serde::de::Error::custom(
            "tor.guard_spread must be an integer; permitted values are 1, 2, or 3",
        )
    })?;
    if (1..=3).contains(&value) {
        Ok(value)
    } else {
        Err(serde::de::Error::custom(
            "tor.guard_spread must be 1, 2, or 3",
        ))
    }
}

impl Default for TorConfig {
    fn default() -> Self {
        Self {
            circuit_hops: 3,
            guard_spread: 1,
            exit_country: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::Config;

    #[test]
    fn tor_circuit_hops_defaults_without_or_with_empty_tor_section() {
        let omitted: Config =
            ktav::from_str("listen: 127.0.0.1:1080\n").expect("omitted tor section parses");
        assert_eq!(omitted.tor.circuit_hops, 3);
        let empty_tor: Config =
            ktav::from_str("tor: {}\n").expect("empty tor section parses as defaults");
        assert_eq!(empty_tor.tor.circuit_hops, 3);
    }

    #[test]
    fn tor_circuit_hops_defaults_to_three_and_accepts_two_or_three() {
        assert_eq!(Config::default().tor.circuit_hops, 3);
        for (value, expected) in [("2", 2), ("3", 3)] {
            let cfg: Config = ktav::from_str(&format!("tor.circuit_hops: {value}\n"))
                .expect("valid circuit_hops parses");
            assert_eq!(cfg.tor.circuit_hops, expected);
        }
    }

    #[test]
    fn tor_circuit_hops_rejects_invalid_values_and_non_integer_types() {
        for value in ["0", "1", "4", "255", "-1", "256", "\"3\""] {
            let err = ktav::from_str::<Config>(&format!("tor.circuit_hops: {value}\n"))
                .expect_err("invalid circuit_hops must fail");
            let message = format!("{err:#}");
            assert!(message.contains("circuit_hops"), "{message}");
            assert!(message.contains("tor"), "{message}");
            assert!(message.contains("2") && message.contains("3"), "{message}");
        }
    }

    #[test]
    fn tor_circuit_hops_roundtrips_through_write() {
        let dir =
            std::env::temp_dir().join(format!("tor-circuit-hops-roundtrip-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create test directory");
        let path = dir.join("tor-socks5.ktav");
        let mut cfg = Config::default();
        cfg.tor.circuit_hops = 2;
        cfg.write(&path).expect("write");
        let loaded = Config::load_with_override(Some(&path))
            .expect("load")
            .into_config();
        assert_eq!(loaded.tor.circuit_hops, 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tor_guard_spread_defaults_without_or_with_empty_tor_section() {
        let omitted: Config =
            ktav::from_str("listen: 127.0.0.1:1080\n").expect("omitted tor section parses");
        assert_eq!(omitted.tor.guard_spread, 1);
        let empty_tor: Config =
            ktav::from_str("tor: {}\n").expect("empty tor section parses as defaults");
        assert_eq!(empty_tor.tor.guard_spread, 1);
    }

    #[test]
    fn tor_guard_spread_defaults_to_one_and_accepts_one_two_three() {
        assert_eq!(Config::default().tor.guard_spread, 1);
        for (value, expected) in [("1", 1), ("2", 2), ("3", 3)] {
            let cfg: Config = ktav::from_str(&format!("tor.guard_spread: {value}\n"))
                .expect("valid guard_spread parses");
            assert_eq!(cfg.tor.guard_spread, expected);
        }
    }

    #[test]
    fn tor_guard_spread_rejects_invalid_values_and_non_integer_types() {
        for value in ["0", "4", "255", "-1", "256", "\"2\""] {
            let err = ktav::from_str::<Config>(&format!("tor.guard_spread: {value}\n"))
                .expect_err("invalid guard_spread must fail");
            let message = format!("{err:#}");
            assert!(message.contains("guard_spread"), "{message}");
            assert!(message.contains("tor"), "{message}");
            assert!(
                message.contains("1") && message.contains("2") && message.contains("3"),
                "{message}"
            );
        }
    }

    #[test]
    fn tor_exit_country_is_absent_by_default_and_when_empty() {
        for text in [
            "listen: 127.0.0.1:1080\n",
            "tor: {}\n",
            "tor.exit_country:\n",
        ] {
            let cfg: Config = ktav::from_str(text).expect("parses");
            assert_eq!(cfg.tor.exit_country, None, "{text}");
        }
    }

    #[test]
    fn tor_exit_country_takes_two_letters_and_refuses_the_rest() {
        for code in ["de", "DE", "dE"] {
            let cfg: Config = ktav::from_str(&format!("tor.exit_country: {code}\n")).unwrap();
            assert_eq!(cfg.tor.exit_country.unwrap().as_str(), "DE");
        }
        for code in ["D", "DEU", "??", "49", "Германия"] {
            let err = ktav::from_str::<Config>(&format!("tor.exit_country: {code}\n"))
                .expect_err("invalid code must fail");
            assert!(
                format!("{err:#}").contains("exit_country"),
                "{code}: {err:#}"
            );
        }
    }

    #[test]
    fn tor_exit_country_roundtrips_through_write() {
        let dir =
            std::env::temp_dir().join(format!("tor-exit-country-roundtrip-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create test directory");
        let path = dir.join("tor-socks5.ktav");
        for country in [None, Some("NL".parse().unwrap())] {
            let mut cfg = Config::default();
            cfg.tor.exit_country = country;
            cfg.write(&path).expect("write");
            let loaded = Config::load_with_override(Some(&path))
                .expect("load")
                .into_config();
            assert_eq!(loaded.tor.exit_country, country);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn tor_guard_spread_roundtrips_through_write() {
        let dir =
            std::env::temp_dir().join(format!("tor-guard-spread-roundtrip-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create test directory");
        let path = dir.join("tor-socks5.ktav");
        let mut cfg = Config::default();
        cfg.tor.guard_spread = 2;
        cfg.write(&path).expect("write");
        let loaded = Config::load_with_override(Some(&path))
            .expect("load")
            .into_config();
        assert_eq!(loaded.tor.guard_spread, 2);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
