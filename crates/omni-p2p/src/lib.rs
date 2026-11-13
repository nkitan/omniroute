#![forbid(unsafe_code)]

pub mod relay;
pub mod stun;

pub use relay::{OmniRelayServer, OmnicatAcceptor, OmnicatEngine, attempt_udp_hole_punch};
pub use stun::{
    ATTR_XOR_MAPPED_ADDRESS, STUN_BINDING_REQUEST, STUN_BINDING_RESPONSE, STUN_MAGIC_COOKIE,
    build_stun_binding_request, build_stun_binding_response, discover_reflexive_addr,
    parse_stun_binding_request, parse_stun_binding_response, spawn_stun_server,
};

#[cfg(feature = "tailcat-sidecar")]
pub mod tailcat_sidecar {
    use std::process::{Child, Command, Stdio};
    use omni_core::TransportError;

    pub fn spawn_tailcat_sidecar(args: &[&str]) -> Result<Child, TransportError> {
        Command::new("tailcat")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(TransportError::Io)
    }
}
