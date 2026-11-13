#![forbid(unsafe_code)]

pub mod config;
pub mod crypto;
pub mod error;
pub mod token;
pub mod traits;

pub use config::{ClientConfig, EdgeConfig, PortForwardRule, TenantConfigEntry};
pub use crypto::{
    DashMapAuthenticator, compute_keyed_mac, constant_time_eq, parse_credentials_header,
    synthesize_ipv6_128,
};
pub use error::{AuthError, ConfigError, DialError, TokenError, TransportError};
pub use token::{ALT_TOKEN_PREFIX, OmnicatToken, TOKEN_PREFIX};
pub use traits::{
    AsyncStream, Authenticator, EgressDialer, PeerTransport, StreamAccept, TenantContext,
    matches_domain_pattern,
};
