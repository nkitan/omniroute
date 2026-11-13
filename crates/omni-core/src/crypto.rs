use std::net::{Ipv4Addr, Ipv6Addr};
use async_trait::async_trait;
use base64::Engine as _;
use dashmap::DashMap;
use subtle::ConstantTimeEq;

use crate::error::AuthError;
use crate::traits::{Authenticator, TenantContext};

/// Constant-time comparison of two secret slices using `subtle::ConstantTimeEq`.
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.ct_eq(b).into()
}

/// Computes a keyed BLAKE3 MAC tag for a secret or payload.
pub fn compute_keyed_mac(server_secret: &[u8; 32], message: &[u8]) -> [u8; 32] {
    *blake3::keyed_hash(server_secret, message).as_bytes()
}

/// Synthesizes a deterministic `/128` IPv6 address within `prefix_64` for `tenant_key`
/// using `blake3::keyed_hash(server_secret, tenant_key.as_bytes())`.
/// Takes the first 8 bytes for the Interface Identifier (IID) and clears the
/// EUI-64 universal/local bit (`iid[0] &= !0x02`).
pub fn synthesize_ipv6_128(
    prefix_64: Ipv6Addr,
    server_secret: &[u8; 32],
    tenant_key: &str,
) -> Ipv6Addr {
    let prefix_octets = prefix_64.octets();
    let hash = blake3::keyed_hash(server_secret, tenant_key.as_bytes());
    let hash_bytes = hash.as_bytes();

    let mut octets = [0u8; 16];
    octets[..8].copy_from_slice(&prefix_octets[..8]);
    octets[8..16].copy_from_slice(&hash_bytes[..8]);
    // Clear the universal/local bit (bit 1 of first IID octet) so it's locally administered
    octets[8] &= !0x02;
    Ipv6Addr::from(octets)
}

/// Parses either `Basic <base64(tenant_id:secret)>` or raw `tenant_id:secret`.
pub fn parse_credentials_header(header_value: &str) -> Result<(String, String), AuthError> {
    let trimmed = header_value.trim();
    let decoded_str = if let Some(b64) = trimmed
        .strip_prefix("Basic ")
        .or_else(|| trimmed.strip_prefix("basic "))
    {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(b64.trim())
            .map_err(|_| AuthError::MalformedHeader)?;
        String::from_utf8(bytes).map_err(|_| AuthError::MalformedHeader)?
    } else {
        trimmed.to_string()
    };

    let (tenant_id, secret) = decoded_str
        .split_once(':')
        .ok_or(AuthError::MalformedHeader)?;
    if tenant_id.is_empty() || secret.is_empty() {
        return Err(AuthError::MalformedHeader);
    }
    Ok((tenant_id.to_string(), secret.to_string()))
}

#[derive(Debug, Clone)]
struct StoredTenantRecord {
    secret_mac: [u8; 32],
    base_context: TenantContext,
}

/// High-throughput in-memory `DashMap` authenticator using keyed BLAKE3 MACs
/// and constant-time comparison (`subtle::ConstantTimeEq`).
#[derive(Debug, Clone)]
pub struct DashMapAuthenticator {
    server_secret: [u8; 32],
    prefix_64: Ipv6Addr,
    tenants: DashMap<String, StoredTenantRecord>,
}

impl DashMapAuthenticator {
    pub fn new(server_secret: [u8; 32], prefix_64: Ipv6Addr) -> Self {
        Self {
            server_secret,
            prefix_64,
            tenants: DashMap::new(),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_tenant(
        &self,
        tenant_id: impl Into<String>,
        secret_token: &str,
        assigned_ipv4: Option<Ipv4Addr>,
        assigned_ipv6_override: Option<Ipv6Addr>,
        allowed_domains: Vec<String>,
        allow_any_domain: bool,
        rate_limit_rps: u32,
    ) -> TenantContext {
        let tenant_id = tenant_id.into();
        let secret_mac = compute_keyed_mac(&self.server_secret, secret_token.as_bytes());
        let assigned_ipv6 = assigned_ipv6_override.unwrap_or_else(|| {
            synthesize_ipv6_128(self.prefix_64, &self.server_secret, &tenant_id)
        });
        let ctx = TenantContext {
            tenant_id: tenant_id.clone(),
            assigned_ipv4,
            assigned_ipv6,
            allowed_domains,
            allow_any_domain,
            rate_limit_rps,
        };
        self.tenants.insert(
            tenant_id,
            StoredTenantRecord {
                secret_mac,
                base_context: ctx.clone(),
            },
        );
        ctx
    }
}

#[async_trait]
impl Authenticator for DashMapAuthenticator {
    async fn authenticate(&self, token_header: &str) -> Result<TenantContext, AuthError> {
        self.authenticate_with_slot(token_header, None).await
    }

    async fn authenticate_with_slot(
        &self,
        token_header: &str,
        ip_slot: Option<u32>,
    ) -> Result<TenantContext, AuthError> {
        let (tenant_id, secret) = parse_credentials_header(token_header)?;
        let record = self
            .tenants
            .get(&tenant_id)
            .ok_or_else(|| AuthError::UnknownTenant(tenant_id.clone()))?;

        let candidate_mac = compute_keyed_mac(&self.server_secret, secret.as_bytes());
        if !constant_time_eq(&record.secret_mac, &candidate_mac) {
            return Err(AuthError::InvalidSecret);
        }

        let mut ctx = record.base_context.clone();
        if let Some(slot) = ip_slot
            && slot > 0
        {
            let slotted_key = format!("{tenant_id}-slot-{slot}");
            ctx.assigned_ipv6 =
                synthesize_ipv6_128(self.prefix_64, &self.server_secret, &slotted_key);
        }
        Ok(ctx)
    }
}
