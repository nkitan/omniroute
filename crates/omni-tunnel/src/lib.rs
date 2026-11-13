#![forbid(unsafe_code)]

pub mod noise_stream;
pub mod quic_tunnel;

pub use noise_stream::{
    NOISE_PATTERN, NoiseFramedStream, NoiseKeyset, client_noise_handshake, generate_noise_keypair,
    server_noise_handshake,
};
pub use quic_tunnel::{
    CMD_EGRESS, CMD_REGISTER_PORT_FORWARD, ClientTunnelAgent, EdgeTunnelServer, QuicBiStream,
    build_quinn_client_config, build_quinn_server_config,
};
