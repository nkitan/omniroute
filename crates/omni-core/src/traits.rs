use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::error::{AuthError, DialError, TransportError};

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static {}
impl<T: 'static + AsyncRead + AsyncWrite + Send + Sync + Unpin> AsyncStream for T {}

#[async_trait]
pub trait StreamAccept: Send + Sync {
    async fn accept(&mut self) -> Result<(Box<dyn AsyncStream>, SocketAddr), TransportError>;
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TenantContext {
    pub tenant_id: String,
    pub assigned_ipv4: Option<Ipv4Addr>,
    pub assigned_ipv6: Ipv6Addr,
    pub allowed_domains: Vec<String>, // Glob/suffix patterns e.g. "*.zerodha.com", "api.dhan.co"
    pub allow_any_domain: bool,
    pub rate_limit_rps: u32,
}

impl TenantContext {
    /// Checks if the given hostname is permitted by the tenant's domain allowlist.
    pub fn is_domain_allowed(&self, host: &str) -> bool {
        if self.allow_any_domain {
            return true;
        }
        let normalized_host = host.trim_end_matches('.').to_ascii_lowercase();
        for pattern in &self.allowed_domains {
            if matches_domain_pattern(pattern, &normalized_host) {
                return true;
            }
        }
        false
    }

    pub fn primary_egress_ip(&self) -> IpAddr {
        IpAddr::V6(self.assigned_ipv6)
    }
}

/// Glob/suffix domain matcher supporting `*`, `*.example.com`, and exact matches.
pub fn matches_domain_pattern(pattern: &str, host: &str) -> bool {
    let pat = pattern.trim().trim_end_matches('.').to_ascii_lowercase();
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if pat == "*" {
        return true;
    }
    if let Some(suffix) = pat.strip_prefix("*.") {
        if h == suffix {
            return false;
        }
        if let Some(prefix) = h.strip_suffix(suffix) {
            return prefix.ends_with('.');
        }
        return false;
    }
    pat == h
}

#[async_trait]
pub trait Authenticator: Send + Sync {
    async fn authenticate(&self, token_header: &str) -> Result<TenantContext, AuthError>;

    async fn authenticate_with_slot(
        &self,
        token_header: &str,
        ip_slot: Option<u32>,
    ) -> Result<TenantContext, AuthError> {
        let _ = ip_slot;
        self.authenticate(token_header).await
    }
}

#[async_trait]
pub trait EgressDialer: Send + Sync {
    /// Dials `target_host:target_port`, binding the local outbound socket to the tenant's static IP.
    async fn dial_bound(
        &self,
        tenant: &TenantContext,
        target_host: &str,
        target_port: u16,
    ) -> Result<Box<dyn AsyncStream>, DialError>;
}

#[async_trait]
pub trait PeerTransport: Send + Sync {
    /// Establishes a P2P or DERP-relayed stream using a Tailcat-style CBOR address token.
    async fn connect_token(&self, token: &str) -> Result<Box<dyn AsyncStream>, TransportError>;
    async fn listen_token(&self) -> Result<(String, Box<dyn StreamAccept>), TransportError>;
}
