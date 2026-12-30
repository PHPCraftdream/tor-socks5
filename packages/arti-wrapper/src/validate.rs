//! Checks for [`crate::Settings`] fields.

use arti_client::CountryCode;

use crate::{Result, TorError};

pub(crate) fn validate_min_bandwidth_percentile(pct: u8) -> std::result::Result<(), String> {
    if pct <= 100 {
        Ok(())
    } else {
        Err(format!(
            "min_bandwidth_percentile must be in 0..=100, got {pct}"
        ))
    }
}

pub(crate) fn validate_circuit_hops(hops: u8) -> std::result::Result<(), String> {
    if matches!(hops, 2 | 3) {
        Ok(())
    } else {
        Err(format!("tor.circuit_hops must be 2 or 3, got {hops}"))
    }
}

pub(crate) fn validate_service_circuit_hops(hops: u8) -> std::result::Result<(), String> {
    if (2..=4).contains(&hops) {
        Ok(())
    } else {
        Err(format!(
            "service_circuit_hops (onion_services circuit_hops) must be 2, 3 or 4, got {hops}"
        ))
    }
}

pub(crate) fn validate_guard_spread(spread: u8) -> std::result::Result<(), String> {
    if (1..=3).contains(&spread) {
        Ok(())
    } else {
        Err(format!("guard_spread must be 1, 2 or 3, got {spread}"))
    }
}

pub(crate) fn parse_exit_country(code: Option<&str>) -> Result<Option<CountryCode>> {
    code.map(|code| {
        code.parse().map_err(|_| {
            TorError::BuildConfig(format!(
                "exit_country must be a two-letter country code, got {code:?}"
            ))
        })
    })
    .transpose()
}

#[cfg(test)]
mod tests {
    use crate::{build_config, stream_prefs, AccountIsolation, Settings, TorTunnel};

    #[test]
    fn an_exit_country_reaches_client_streams() {
        static INIT: std::sync::Once = std::sync::Once::new();
        INIT.call_once(|| {
            let _ = rustls::crypto::ring::default_provider().install_default();
        });
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let _entered = runtime.enter();
        let dir = tempfile::tempdir().unwrap();
        let settings = Settings {
            exit_country: Some("DE".to_owned()),
            state_dir: Some(dir.path().join("state")),
            ..Default::default()
        };
        assert!(!settings.is_default());
        let tunnel = TorTunnel::create_unbootstrapped_with(settings).unwrap();
        let country = tunnel.exit_country.expect("the tunnel keeps the country");
        assert_eq!(country, "DE".parse().unwrap());

        let account = AccountIsolation::for_account("alice");
        let any = format!("{:?}", stream_prefs(None, None));
        for iso in [None, Some(&account)] {
            let prefs = format!("{:?}", stream_prefs(iso, Some(country)));
            assert!(
                prefs.contains(&format!("country_code: Some({country:?})")),
                "{prefs}"
            );
        }
        assert!(any.contains("country_code: None"), "{any}");
    }

    #[test]
    fn a_bad_exit_country_is_an_error_not_any_country() {
        for code in ["", "D", "DEU", "??"] {
            let settings = Settings {
                exit_country: Some(code.to_owned()),
                ..Default::default()
            };
            let error = build_config(&settings).expect_err("invalid country rejected");
            assert!(error.to_string().contains("exit_country"), "{error}");
        }
    }
}
