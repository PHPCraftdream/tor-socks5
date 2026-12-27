//! mcp-jack listener settings (the mcp-jack control plane) and file-relative state directory.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Deserializer, Serialize};

use crate::Config;

/// Default loopback endpoint for the mcp-jack listener.
pub const DEFAULT_MCP_JACK_LISTEN: SocketAddr =
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 8765);

/// mcp-jack control-plane settings (`mcp-jack.*`).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct McpJackConfig {
    /// Only this switch enables the listener.
    pub enabled: bool,
    /// Bind address with a nonzero port.
    pub listen: SocketAddr,
    /// Permit a non-loopback address only in conjunction with encryption.
    pub allow_non_loopback: bool,
    /// Encrypt mcp-jack payloads.
    pub encryption: bool,
    /// State directory, absolute or relative to the main config file.
    pub directory: PathBuf,
    /// Expected audience of mcp-jack signed requests.
    pub audience: String,
}

impl Default for McpJackConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: DEFAULT_MCP_JACK_LISTEN,
            allow_non_loopback: false,
            encryption: false,
            directory: PathBuf::from("mcp-jack"),
            audience: "tor-socks5".to_owned(),
        }
    }
}

impl McpJackConfig {
    /// Check the configured endpoint even when the listener is disabled.
    pub fn validate(&self) -> Result<()> {
        if self.listen.port() == 0 {
            bail!(
                "mcp-jack.listen port must be non-zero (got {})",
                self.listen
            );
        }
        if !(self.listen.ip().is_loopback() || self.allow_non_loopback && self.encryption) {
            bail!(
                "non-loopback mcp-jack.listen requires both mcp-jack.allow_non_loopback and mcp-jack.encryption"
            );
        }
        if self.directory.as_os_str().is_empty() {
            bail!("mcp-jack.directory must not be empty");
        }
        Ok(())
    }
}

pub(super) fn deserialize<'de, D: Deserializer<'de>>(de: D) -> Result<McpJackConfig, D::Error> {
    let mcp_jack = McpJackConfig::deserialize(de)?;
    mcp_jack.validate().map_err(serde::de::Error::custom)?;
    Ok(mcp_jack)
}

impl Config {
    pub(super) fn set_config_dir(&mut self, path: &Path) -> Result<()> {
        self.config_dir = std::path::absolute(path)?
            .parent()
            .context("missing config parent")?
            .to_owned();
        Ok(())
    }

    /// Resolve the state directory without changing the path written to Ktav.
    /// Without a source file, relative paths remain relative.
    pub fn mcp_jack_dir(&self) -> PathBuf {
        self.config_dir.join(&self.mcp_jack.directory)
    }
}

#[cfg(test)]
mod tests;
