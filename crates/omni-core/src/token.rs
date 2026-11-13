use std::net::SocketAddr;
use data_encoding::BASE64URL_NOPAD;
use serde::{Deserialize, Serialize};

use crate::error::TokenError;

pub const TOKEN_PREFIX: &str = "oc1_";
pub const ALT_TOKEN_PREFIX: &str = "omnicat1_";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OmnicatToken {
    pub pubkey: [u8; 32],
    pub relay_url: String,
    pub stun_addrs: Vec<SocketAddr>,
    pub ephemeral: bool,
}

impl OmnicatToken {
    pub fn encode(&self) -> Result<String, TokenError> {
        let mut cbor_bytes = Vec::new();
        ciborium::into_writer(self, &mut cbor_bytes)
            .map_err(|e| TokenError::CborEncode(e.to_string()))?;
        let encoded = BASE64URL_NOPAD.encode(&cbor_bytes);
        Ok(format!("{TOKEN_PREFIX}{encoded}"))
    }

    pub fn decode(token_str: &str) -> Result<Self, TokenError> {
        let trimmed = token_str.trim();
        let payload = trimmed
            .strip_prefix(TOKEN_PREFIX)
            .or_else(|| trimmed.strip_prefix(ALT_TOKEN_PREFIX))
            .ok_or(TokenError::InvalidPrefix)?;

        let cbor_bytes = BASE64URL_NOPAD
            .decode(payload.as_bytes())
            .map_err(|e| TokenError::Base64Decode(e.to_string()))?;

        ciborium::from_reader(cbor_bytes.as_slice())
            .map_err(|e| TokenError::CborDecode(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_token_roundtrip() {
        let token = OmnicatToken {
            pubkey: [0x42; 32],
            relay_url: "127.0.0.1:9443".to_string(),
            stun_addrs: vec!["127.0.0.1:3478".parse().unwrap()],
            ephemeral: true,
        };
        let encoded = token.encode().expect("encode failed");
        assert!(encoded.starts_with("oc1_"));
        let decoded = OmnicatToken::decode(&encoded).expect("decode failed");
        assert_eq!(token, decoded);
    }
}
