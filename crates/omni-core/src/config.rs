use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use serde::{Deserialize, Serialize};

use crate::error::ConfigError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EdgeConfig {
    pub http_proxy_listen: SocketAddr,
    pub socks5_listen: SocketAddr,
    pub tunnel_quic_listen: SocketAddr,
    pub tunnel_noise_listen: SocketAddr,
    pub stun_udp_listen: SocketAddr,
    pub relay_listen: SocketAddr,
    pub ipv6_subnet_64: String,
    pub default_ipv4: Option<Ipv4Addr>,
    pub server_secret_hex: String,
    #[serde(default)]
    pub allow_loopback_targets: bool,
    #[serde(default)]
    pub tenants: Vec<TenantConfigEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TenantConfigEntry {
    pub tenant_id: String,
    pub secret_token: String,
    pub assigned_ipv4: Option<Ipv4Addr>,
    pub assigned_ipv6: Option<Ipv6Addr>,
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    #[serde(default)]
    pub allow_any_domain: bool,
    #[serde(default = "default_rate_limit")]
    pub rate_limit_rps: u32,
}

fn default_rate_limit() -> u32 {
    1000
}

impl EdgeConfig {
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let content = std::fs::read_to_string(path)?;
        Ok(toml::from_str(&content)?)
    }

    pub fn parse_ipv6_prefix(&self) -> Result<Ipv6Addr, ConfigError> {
        let addr_part = self
            .ipv6_subnet_64
            .split('/')
            .next()
            .unwrap_or(&self.ipv6_subnet_64);
        addr_part
            .parse::<Ipv6Addr>()
            .map_err(|_| ConfigError::InvalidPrefix(self.ipv6_subnet_64.clone()))
    }

    pub fn derive_server_secret(&self) -> [u8; 32] {
        *blake3::hash(self.server_secret_hex.as_bytes()).as_bytes()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortForwardRule {
    pub remote_port: u16,
    pub local_addr: SocketAddr,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientConfig {
    pub edge_quic_addr: SocketAddr,
    pub edge_noise_addr: SocketAddr,
    pub edge_stun_addr: SocketAddr,
    pub edge_relay_addr: SocketAddr,
    pub local_http_proxy: SocketAddr,
    pub local_socks5_proxy: SocketAddr,
    pub tenant_id: String,
    pub secret_token: String,
    #[serde(default)]
    pub prefer_noise_tcp: bool,
    #[serde(default)]
    pub port_forwards: Vec<PortForwardRule>,
}

impl ClientConfig {
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let content = std::fs::read_to_string(path)?;
        Ok(toml::from_str(&content)?)
    }
}
