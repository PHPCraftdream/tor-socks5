//! Turning the management on from the command line, so that nobody has to edit
//! a config for it.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use serde_json::{json, Value};

use super::import::register_public;
use super::*;

const HTTP_PORT: u16 = 80;
#[cfg(feature = "onion-service")]
const ONION_NICKNAME: &str = "manage";

/// `import --enable`.
pub(crate) struct Enable {
    pub(crate) config_path: PathBuf,
    /// Make the onion service that leads to the listener.
    #[cfg(feature = "onion-service")]
    pub(crate) onion: bool,
}

impl Enable {
    /// Registers the key on a deployment that is prepared first if necessary.
    /// The config is written last: a refused key leaves it as it was.
    pub(super) fn register(
        &self,
        cfg: &mut Config,
        name: &str,
        public_key: &str,
        admin: bool,
        url: Option<&str>,
    ) -> Result<Value> {
        let was_on = cfg.mcp_jack.enabled;
        // A management that is on keeps its settings: its owner chose them.
        if !was_on {
            cfg.mcp_jack.enabled = true;
            cfg.mcp_jack.encryption = true;
            if let Some(listen) = url.map(listen_for).transpose()?.flatten() {
                cfg.mcp_jack.listen = listen;
            }
            if !cfg.mcp_jack.listen.ip().is_loopback() {
                cfg.mcp_jack.allow_non_loopback = true;
            }
        }
        validate(cfg)?;
        if !cfg.mcp_jack_dir().join(SEED).try_exists()? {
            create(cfg, now)?;
        }
        #[cfg(feature = "onion-service")]
        let onion_url = if self.onion {
            Some(self.onion_url(cfg)?)
        } else {
            None
        };
        #[cfg(feature = "onion-service")]
        let url = onion_url.as_deref().or(url);
        let answer = register_public(cfg, name, public_key, admin, url)?;
        if !was_on {
            self.write(cfg)?;
        }
        Ok(answer)
    }

    /// `enabled` comes last, so a failure in between turns nothing on.
    fn write(&self, cfg: &Config) -> Result<()> {
        let mcp_jack = &cfg.mcp_jack;
        let mut settings = vec![("mcp-jack.encryption", json!(mcp_jack.encryption))];
        if mcp_jack.allow_non_loopback {
            settings.push(("mcp-jack.allow_non_loopback", json!(true)));
        }
        settings.push(("mcp-jack.listen", json!(mcp_jack.listen)));
        settings.push(("mcp-jack.enabled", json!(true)));
        for (key, value) in settings {
            Config::write_setting(&self.config_path, key, &value, |cfg| {
                cfg.mcp_jack.validate()
            })
            .with_context(|| format!("set {key}"))?;
        }
        Ok(())
    }

    /// The address of the onion service that leads to the listener; the
    /// service is made when there is none.
    #[cfg(feature = "onion-service")]
    fn onion_url(&self, cfg: &Config) -> Result<String> {
        use tor_socks5::config::OnionServicePort;
        use tor_socks5::onion::keys;

        let mut target = cfg.mcp_jack.listen;
        if target.ip().is_unspecified() {
            target.set_ip(Ipv4Addr::LOCALHOST.into());
        }
        ensure!(
            target.ip().is_loopback(),
            "--onion needs mcp-jack.listen on a loopback address, not {target}"
        );
        let wanted: OnionServicePort = format!("{HTTP_PORT}={target}")
            .parse()
            .map_err(anyhow::Error::msg)?;
        let services = Config::read_onion_services(&self.config_path)?;
        let existing = services
            .iter()
            .find(|service| service.enabled && service.ports.contains(&wanted));
        let address = match existing {
            Some(service) => service.address.clone().with_context(|| {
                format!(
                    "the onion service {} has no address yet: start the proxy once",
                    service.nickname
                )
            })?,
            None => {
                keys::create_service(
                    &self.config_path,
                    &tor_socks5::config::arti_keystore_dir(&self.config_path),
                    ONION_NICKNAME,
                    Some(vec![wanted]),
                    false,
                    keys::NewIdentity::Random,
                )?
                .address
            }
        };
        Ok(format!("http://{address}{MCP_JACK_HTTP_PATH}"))
    }
}

/// Where to listen for clients of `url`. Nothing for an onion service or a TLS
/// proxy: those run beside the proxy and lead to the configured address.
pub(super) fn listen_for(url: &str) -> Result<Option<SocketAddr>> {
    let bad = || anyhow!("--url must look like http://host:port{MCP_JACK_HTTP_PATH}");
    if url.starts_with("https://") {
        return Ok(None);
    }
    let authority = url.strip_prefix("http://").ok_or_else(bad)?;
    let authority = authority.split('/').next().unwrap_or_default();
    // An IPv6 address without a port has colons of its own.
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !port.ends_with(']') => (host, port.parse().map_err(|_| bad())?),
        _ => (authority, HTTP_PORT),
    };
    if host.is_empty() || host.contains(['@', '?', '#']) || port == 0 {
        return Err(bad());
    }
    if host.to_ascii_lowercase().ends_with(".onion") {
        return Ok(None);
    }
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let ip = match bare.parse::<IpAddr>() {
        Ok(ip) if ip.is_loopback() => ip,
        Ok(IpAddr::V6(_)) => Ipv6Addr::UNSPECIFIED.into(),
        _ if host.eq_ignore_ascii_case("localhost") => Ipv4Addr::LOCALHOST.into(),
        // The public address may belong to a router in front of this machine.
        _ => Ipv4Addr::UNSPECIFIED.into(),
    };
    Ok(Some(SocketAddr::new(ip, port)))
}
