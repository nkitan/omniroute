use std::net::IpAddr;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AuthError {
    #[error("missing or malformed credentials header")]
    MalformedHeader,
    #[error("unknown tenant: {0}")]
    UnknownTenant(String),
    #[error("invalid secret token")]
    InvalidSecret,
    #[error("rate limit exceeded for tenant: {0}")]
    RateLimitExceeded(String),
}

#[derive(Debug, Error)]
pub enum DialError {
    #[error("DNS resolution failed for {0}: {1}")]
    DnsResolutionFailed(String, String),
    #[error("no usable IP addresses resolved for {0}")]
    NoAddressesResolved(String),
    #[error("SSRF protection blocked prohibited target IP: {0}")]
    SsrfBlocked(IpAddr),
    #[error("domain {0} is not in the tenant's allowlist")]
    DomainNotAllowed(String),
    #[error("socket bind failed on {0}: {1}")]
    BindFailed(IpAddr, #[source] std::io::Error),
    #[error("outbound connection failed: {0}")]
    ConnectFailed(#[from] std::io::Error),
}

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("invalid token: {0}")]
    InvalidToken(#[from] TokenError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("cryptographic handshake failed: {0}")]
    HandshakeFailed(String),
    #[error("QUIC transport error: {0}")]
    Quic(String),
    #[error("STUN discovery failed: {0}")]
    StunFailed(String),
    #[error("relay fallback failed: {0}")]
    RelayFailed(String),
    #[error("channel closed")]
    Closed,
}

#[derive(Debug, Error)]
pub enum TokenError {
    #[error("missing required token prefix (expected 'oc1_' or 'omnicat1_')")]
    InvalidPrefix,
    #[error("base64url decode error: {0}")]
    Base64Decode(String),
    #[error("CBOR serialization error: {0}")]
    CborEncode(String),
    #[error("CBOR deserialization error: {0}")]
    CborDecode(String),
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("failed to read configuration file: {0}")]
    Io(#[from] std::io::Error),
    #[error("TOML parse error: {0}")]
    TomlParse(#[from] toml::de::Error),
    #[error("invalid IPv6 /64 prefix: {0}")]
    InvalidPrefix(String),
}
