use async_trait::async_trait;
use dashmap::DashMap;
use omni_core::{AsyncStream, OmnicatToken, PeerTransport, StreamAccept, TransportError};
use omni_tunnel::{
    NoiseKeyset, client_noise_handshake, generate_noise_keypair, server_noise_handshake,
};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::mpsc;

use crate::stun::discover_reflexive_addr;

const RELAY_ROLE_LISTENER: u8 = 0x10;
const RELAY_ROLE_DIALER: u8 = 0x20;
const DEFAULT_P2P_PSK: [u8; 32] = *b"omniroute-p2p-mesh-default-psk!!";

#[derive(Clone, Default)]
pub struct OmniRelayServer {
    waiting_listeners: Arc<DashMap<[u8; 32], mpsc::Sender<TcpStream>>>,
}

impl OmniRelayServer {
    pub fn new() -> Self {
        Self::default()
    }

    pub async fn bind_relay(
        &self,
        bind_addr: SocketAddr,
    ) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), TransportError> {
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let waiting = self.waiting_listeners.clone();

        let handle = tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let _ = stream.set_nodelay(true);
                let waiting_map = waiting.clone();
                tokio::spawn(async move {
                    let role = match stream.read_u8().await {
                        Ok(r) => r,
                        Err(_) => return,
                    };
                    let mut pubkey = [0u8; 32];
                    if stream.read_exact(&mut pubkey).await.is_err() {
                        return;
                    }

                    match role {
                        RELAY_ROLE_LISTENER => {
                            let (tx, mut rx) = mpsc::channel::<TcpStream>(16);
                            waiting_map.insert(pubkey, tx);
                            if stream.write_u8(0x00).await.is_err() {
                                return;
                            }
                            if let Some(mut dialer_stream) = rx.recv().await
                                && stream.write_u8(0x01).await.is_ok()
                                && dialer_stream.write_u8(0x00).await.is_ok()
                            {
                                let _ = tokio::io::copy_bidirectional_with_sizes(
                                    &mut stream,
                                    &mut dialer_stream,
                                    65536,
                                    65536,
                                )
                                .await;
                            }
                        }
                        RELAY_ROLE_DIALER => {
                            if let Some(entry) = waiting_map.get(&pubkey) {
                                let tx = entry.value().clone();
                                drop(entry);
                                let _ = tx.send(stream).await;
                            } else {
                                let _ = stream.write_u8(0x02).await;
                            }
                        }
                        _ => {}
                    }
                });
            }
        });

        Ok((local_addr, handle))
    }
}

pub async fn attempt_udp_hole_punch(
    local_udp: &UdpSocket,
    candidates: &[SocketAddr],
    timeout_duration: Duration,
) -> Option<SocketAddr> {
    if candidates.is_empty() {
        return None;
    }
    let probe = b"OMNICAT_PUNCH_V1";
    let start = tokio::time::Instant::now();
    let mut recv_buf = [0u8; 128];

    while start.elapsed() < timeout_duration {
        for cand in candidates {
            let _ = local_udp.send_to(probe, cand).await;
        }
        if let Ok(Ok((n, from))) = tokio::time::timeout(
            Duration::from_millis(100),
            local_udp.recv_from(&mut recv_buf),
        )
        .await
            && &recv_buf[..n] == probe
        {
            let _ = local_udp.send_to(probe, from).await;
            return Some(from);
        }
    }
    None
}

pub struct OmnicatAcceptor {
    rx: mpsc::Receiver<(Box<dyn AsyncStream>, SocketAddr)>,
}

#[async_trait]
impl StreamAccept for OmnicatAcceptor {
    async fn accept(&mut self) -> Result<(Box<dyn AsyncStream>, SocketAddr), TransportError> {
        self.rx.recv().await.ok_or(TransportError::Closed)
    }
}

#[derive(Clone)]
pub struct OmnicatEngine {
    pub stun_server: SocketAddr,
    pub relay_addr: SocketAddr,
    pub force_relay_only: bool,
}

impl OmnicatEngine {
    pub fn new(stun_server: SocketAddr, relay_addr: SocketAddr) -> Self {
        Self {
            stun_server,
            relay_addr,
            force_relay_only: false,
        }
    }

    pub fn with_force_relay_only(mut self, force_relay: bool) -> Self {
        self.force_relay_only = force_relay;
        self
    }
}

#[async_trait]
impl PeerTransport for OmnicatEngine {
    async fn listen_token(&self) -> Result<(String, Box<dyn StreamAccept>), TransportError> {
        let (priv_key, pub_key) = generate_noise_keypair()?;

        let udp_sock = UdpSocket::bind("127.0.0.1:0").await?;
        let reflexive_udp = discover_reflexive_addr(&udp_sock, self.stun_server)
            .await
            .unwrap_or_else(|_| udp_sock.local_addr().unwrap());

        let direct_listener = TcpListener::bind("127.0.0.1:0").await?;
        let direct_addr = direct_listener.local_addr()?;

        let mut stun_addrs = vec![reflexive_udp];
        if !self.force_relay_only {
            stun_addrs.push(direct_addr);
        }

        let token = OmnicatToken {
            pubkey: pub_key,
            relay_url: self.relay_addr.to_string(),
            stun_addrs,
            ephemeral: true,
        };
        let encoded_token = token.encode()?;

        let (tx, rx) = mpsc::channel::<(Box<dyn AsyncStream>, SocketAddr)>(32);

        if !self.force_relay_only {
            let tx_direct = tx.clone();
            tokio::spawn(async move {
                while let Ok((tcp, peer_addr)) = direct_listener.accept().await {
                    let _ = tcp.set_nodelay(true);
                    let tx_inner = tx_direct.clone();
                    tokio::spawn(async move {
                        if let Ok((_payload, _remote_pub, noise_stream)) =
                            server_noise_handshake(tcp, &priv_key, &DEFAULT_P2P_PSK).await
                        {
                            let _ = tx_inner.send((Box::new(noise_stream), peer_addr)).await;
                        }
                    });
                }
            });
        }

        let relay_addr = self.relay_addr;
        let tx_relay = tx.clone();
        tokio::spawn(async move {
            loop {
                let mut relay_conn = match TcpStream::connect(relay_addr).await {
                    Ok(c) => c,
                    Err(_) => break,
                };
                let _ = relay_conn.set_nodelay(true);
                if relay_conn.write_u8(RELAY_ROLE_LISTENER).await.is_err() {
                    break;
                }
                if relay_conn.write_all(&pub_key).await.is_err() {
                    break;
                }
                if !matches!(relay_conn.read_u8().await, Ok(0x00)) {
                    break;
                }
                if matches!(relay_conn.read_u8().await, Ok(0x01)) {
                    let tx_inner = tx_relay.clone();
                    tokio::spawn(async move {
                        if let Ok((_payload, _remote_pub, noise_stream)) =
                            server_noise_handshake(relay_conn, &priv_key, &DEFAULT_P2P_PSK).await
                        {
                            let _ = tx_inner.send((Box::new(noise_stream), relay_addr)).await;
                        }
                    });
                } else {
                    break;
                }
            }
        });

        Ok((encoded_token, Box::new(OmnicatAcceptor { rx })))
    }

    async fn connect_token(&self, token_str: &str) -> Result<Box<dyn AsyncStream>, TransportError> {
        let token = OmnicatToken::decode(token_str)?;
        let (local_priv, local_pub) = generate_noise_keypair()?;
        let keys = NoiseKeyset {
            local_private: local_priv,
            local_public: local_pub,
            remote_public: token.pubkey,
            psk: DEFAULT_P2P_PSK,
        };

        if !self.force_relay_only {
            for candidate in token.stun_addrs.iter().rev() {
                if let Ok(Ok(tcp)) =
                    tokio::time::timeout(Duration::from_millis(500), TcpStream::connect(candidate))
                        .await
                {
                    let _ = tcp.set_nodelay(true);
                    if let Ok(noise_stream) =
                        client_noise_handshake(tcp, &keys, b"omnicat-direct").await
                    {
                        return Ok(Box::new(noise_stream));
                    }
                }
            }
        }

        let relay_addr: SocketAddr = token
            .relay_url
            .parse()
            .map_err(|_| TransportError::RelayFailed("invalid relay SocketAddr".to_string()))?;

        let mut relay_stream = TcpStream::connect(relay_addr).await?;
        let _ = relay_stream.set_nodelay(true);
        relay_stream.write_u8(RELAY_ROLE_DIALER).await?;
        relay_stream.write_all(&token.pubkey).await?;
        relay_stream.flush().await?;

        let status = relay_stream.read_u8().await?;
        if status != 0x00 {
            return Err(TransportError::RelayFailed(format!(
                "relay server returned error code {status}"
            )));
        }

        let noise_stream = client_noise_handshake(relay_stream, &keys, b"omnicat-relay").await?;
        Ok(Box::new(noise_stream))
    }
}
