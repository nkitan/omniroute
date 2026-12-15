use async_trait::async_trait;
use omni_core::{
    AsyncStream, Authenticator, DialError, EgressDialer, PortForwardRule, TenantContext,
    TransportError,
};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

use crate::noise_stream::{NoiseKeyset, client_noise_handshake, server_noise_handshake};

pub const CMD_EGRESS: u8 = 0x01;
pub const CMD_REGISTER_PORT_FORWARD: u8 = 0x02;

pub struct QuicBiStream {
    pub send: quinn::SendStream,
    pub recv: quinn::RecvStream,
}

impl AsyncRead for QuicBiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicBiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send)
            .poll_write(cx, buf)
            .map_err(io::Error::other)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

pub fn build_quinn_server_config() -> Result<quinn::ServerConfig, TransportError> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let cert = rcgen::generate_simple_self_signed(vec!["omniroute.internal".to_string()])
        .map_err(|e| TransportError::Quic(e.to_string()))?;
    let cert_der = rustls::pki_types::CertificateDer::from(cert.cert);
    let priv_key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());

    quinn::ServerConfig::with_single_cert(vec![cert_der], priv_key.into())
        .map_err(|e| TransportError::Quic(e.to_string()))
}

pub fn build_quinn_client_config() -> Result<quinn::ClientConfig, TransportError> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let mut crypto = rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| TransportError::Quic(e.to_string()))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(SkipServerVerification))
        .with_no_client_auth();
    crypto.alpn_protocols = vec![b"omniroute-quic".to_vec()];
    let quic_crypto = quinn::crypto::rustls::QuicClientConfig::try_from(crypto)
        .map_err(|e| TransportError::Quic(e.to_string()))?;
    Ok(quinn::ClientConfig::new(Arc::new(quic_crypto)))
}

#[derive(Debug)]
struct SkipServerVerification;

impl rustls::client::danger::ServerCertVerifier for SkipServerVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &rustls::pki_types::CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Clone)]
pub struct EdgeTunnelServer {
    pub authenticator: Arc<dyn Authenticator>,
    pub dialer: Arc<dyn EgressDialer>,
    pub server_private_key: [u8; 32],
    pub server_public_key: [u8; 32],
    pub psk: [u8; 32],
}

impl EdgeTunnelServer {
    pub fn new(
        authenticator: Arc<dyn Authenticator>,
        dialer: Arc<dyn EgressDialer>,
        server_private_key: [u8; 32],
        server_public_key: [u8; 32],
        psk: [u8; 32],
    ) -> Self {
        Self {
            authenticator,
            dialer,
            server_private_key,
            server_public_key,
            psk,
        }
    }

    pub async fn bind_quic(
        &self,
        bind_addr: SocketAddr,
    ) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), TransportError> {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let cert = rcgen::generate_simple_self_signed(vec!["omniroute.internal".to_string()])
            .map_err(|e| TransportError::Quic(e.to_string()))?;
        let cert_der = rustls::pki_types::CertificateDer::from(cert.cert);
        let priv_key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());

        let mut rustls_cfg = rustls::ServerConfig::builder_with_provider(crypto_provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| TransportError::Quic(e.to_string()))?
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], priv_key.into())
            .map_err(|e| TransportError::Quic(e.to_string()))?;
        rustls_cfg.alpn_protocols = vec![b"omniroute-quic".to_vec()];

        let quic_srv = quinn::crypto::rustls::QuicServerConfig::try_from(rustls_cfg)
            .map_err(|e| TransportError::Quic(e.to_string()))?;
        let server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_srv));

        let endpoint = quinn::Endpoint::server(server_config, bind_addr)?;
        let local_addr = endpoint.local_addr()?;
        let srv = self.clone();

        let handle = tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                let srv_clone = srv.clone();
                tokio::spawn(async move {
                    if let Ok(conn) = incoming.await {
                        srv_clone.handle_quic_connection(conn).await;
                    }
                });
            }
        });

        Ok((local_addr, handle))
    }

    async fn handle_quic_connection(&self, conn: quinn::Connection) {
        loop {
            let bi = match conn.accept_bi().await {
                Ok(s) => s,
                Err(_) => break,
            };
            let srv = self.clone();
            let conn_clone = conn.clone();
            tokio::spawn(async move {
                let stream = QuicBiStream {
                    send: bi.0,
                    recv: bi.1,
                };
                let _ = srv
                    .handle_tunnel_stream(Box::new(stream), Some(conn_clone))
                    .await;
            });
        }
    }

    pub async fn bind_noise_tcp(
        &self,
        bind_addr: SocketAddr,
    ) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), TransportError> {
        let listener = TcpListener::bind(bind_addr).await?;
        let local_addr = listener.local_addr()?;
        let srv = self.clone();

        let handle = tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                let _ = tcp.set_nodelay(true);
                let srv_clone = srv.clone();
                tokio::spawn(async move {
                    if let Ok((_payload, _remote_pub, noise_stream)) =
                        server_noise_handshake(tcp, &srv_clone.server_private_key, &srv_clone.psk)
                            .await
                    {
                        let _ = srv_clone
                            .handle_tunnel_stream(Box::new(noise_stream), None)
                            .await;
                    }
                });
            }
        });

        Ok((local_addr, handle))
    }

    async fn handle_tunnel_stream(
        &self,
        mut stream: Box<dyn AsyncStream>,
        quic_conn: Option<quinn::Connection>,
    ) -> Result<(), TransportError> {
        let cmd = stream.read_u8().await?;
        let token_len = stream.read_u16().await? as usize;
        let mut token_bytes = vec![0u8; token_len];
        stream.read_exact(&mut token_bytes).await?;
        let token_str = String::from_utf8_lossy(&token_bytes).to_string();

        let tenant = match self.authenticator.authenticate(&token_str).await {
            Ok(t) => t,
            Err(_) => {
                let _ = stream.write_u8(0x01).await;
                return Ok(());
            }
        };

        match cmd {
            CMD_EGRESS => {
                let host_len = stream.read_u16().await? as usize;
                let mut host_bytes = vec![0u8; host_len];
                stream.read_exact(&mut host_bytes).await?;
                let target_host = String::from_utf8_lossy(&host_bytes).to_string();
                let target_port = stream.read_u16().await?;

                match self
                    .dialer
                    .dial_bound(&tenant, &target_host, target_port)
                    .await
                {
                    Ok(mut outbound) => {
                        stream.write_u8(0x00).await?;
                        stream.flush().await?;
                        let _ = tokio::io::copy_bidirectional_with_sizes(
                            &mut stream,
                            &mut outbound,
                            65536,
                            65536,
                        )
                        .await;
                    }
                    Err(_) => {
                        let _ = stream.write_u8(0x02).await;
                    }
                }
            }
            CMD_REGISTER_PORT_FORWARD => {
                let remote_port = stream.read_u16().await?;
                if let Some(conn) = quic_conn {
                    let listener =
                        TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], remote_port))).await?;
                    let bound_port = listener.local_addr()?.port();
                    stream.write_u8(0x00).await?;
                    stream.write_u16(bound_port).await?;
                    stream.flush().await?;

                    tokio::spawn(async move {
                        while let Ok((mut inbound_tcp, _)) = listener.accept().await {
                            let _ = inbound_tcp.set_nodelay(true);
                            let conn_clone = conn.clone();
                            tokio::spawn(async move {
                                if let Ok((send, recv)) = conn_clone.open_bi().await {
                                    let mut bi = QuicBiStream { send, recv };
                                    if bi.write_u16(bound_port).await.is_ok() {
                                        let _ = tokio::io::copy_bidirectional_with_sizes(
                                            &mut inbound_tcp,
                                            &mut bi,
                                            65536,
                                            65536,
                                        )
                                        .await;
                                    }
                                }
                            });
                        }
                    });
                } else {
                    let _ = stream.write_u8(0x03).await;
                }
            }
            _ => {
                let _ = stream.write_u8(0xFF).await;
            }
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct ClientTunnelAgent {
    pub edge_quic_addr: SocketAddr,
    pub edge_noise_addr: SocketAddr,
    pub credentials: String,
    pub prefer_noise_tcp: bool,
    pub noise_keys: Option<NoiseKeyset>,
    quic_conn: Arc<tokio::sync::Mutex<Option<quinn::Connection>>>,
}

impl ClientTunnelAgent {
    pub fn new(
        edge_quic_addr: SocketAddr,
        edge_noise_addr: SocketAddr,
        tenant_id: &str,
        secret_token: &str,
        prefer_noise_tcp: bool,
        noise_keys: Option<NoiseKeyset>,
    ) -> Self {
        Self {
            edge_quic_addr,
            edge_noise_addr,
            credentials: format!("{tenant_id}:{secret_token}"),
            prefer_noise_tcp,
            noise_keys,
            quic_conn: Arc::new(tokio::sync::Mutex::new(None)),
        }
    }

    pub async fn get_or_connect_quic(&self) -> Result<quinn::Connection, TransportError> {
        let mut guard = self.quic_conn.lock().await;
        if let Some(conn) = guard.as_ref()
            && conn.close_reason().is_none()
        {
            return Ok(conn.clone());
        }

        let client_cfg = build_quinn_client_config()?;
        let bind_addr: SocketAddr = if self.edge_quic_addr.is_ipv6() {
            "[::]:0".parse().unwrap()
        } else {
            "0.0.0.0:0".parse().unwrap()
        };
        let mut endpoint = quinn::Endpoint::client(bind_addr)?;
        endpoint.set_default_client_config(client_cfg);

        let conn = endpoint
            .connect(self.edge_quic_addr, "omniroute.internal")
            .map_err(|e| TransportError::Quic(e.to_string()))?
            .await
            .map_err(|e| TransportError::Quic(e.to_string()))?;

        *guard = Some(conn.clone());
        Ok(conn)
    }

    pub async fn register_reverse_port_forward(
        &self,
        rule: PortForwardRule,
    ) -> Result<u16, TransportError> {
        let conn = self.get_or_connect_quic().await?;
        let (send, recv) = conn
            .open_bi()
            .await
            .map_err(|e| TransportError::Quic(e.to_string()))?;
        let mut ctrl = QuicBiStream { send, recv };

        let cred_bytes = self.credentials.as_bytes();
        ctrl.write_u8(CMD_REGISTER_PORT_FORWARD).await?;
        ctrl.write_u16(cred_bytes.len() as u16).await?;
        ctrl.write_all(cred_bytes).await?;
        ctrl.write_u16(rule.remote_port).await?;
        ctrl.flush().await?;

        let status = ctrl.read_u8().await?;
        if status != 0x00 {
            return Err(TransportError::Quic(format!(
                "reverse port forward rejected with status {status}"
            )));
        }
        let bound_remote_port = ctrl.read_u16().await?;

        let local_target = rule.local_addr;
        let conn_clone = conn.clone();
        tokio::spawn(async move {
            while let Ok((send, recv)) = conn_clone.accept_bi().await {
                let mut stream = QuicBiStream { send, recv };
                tokio::spawn(async move {
                    if let Ok(_port) = stream.read_u16().await
                        && let Ok(mut local_tcp) = TcpStream::connect(local_target).await
                    {
                        let _ = local_tcp.set_nodelay(true);
                        let _ = tokio::io::copy_bidirectional_with_sizes(
                            &mut stream,
                            &mut local_tcp,
                            65536,
                            65536,
                        )
                        .await;
                    }
                });
            }
        });

        Ok(bound_remote_port)
    }

    async fn open_egress_stream(
        &self,
        target_host: &str,
        target_port: u16,
    ) -> Result<Box<dyn AsyncStream>, DialError> {
        let mut tunnel_stream: Box<dyn AsyncStream> = if self.prefer_noise_tcp {
            let keys = self
                .noise_keys
                .as_ref()
                .ok_or_else(|| DialError::ConnectFailed(io::Error::other("missing Noise keys")))?;
            let tcp = TcpStream::connect(self.edge_noise_addr).await?;
            let _ = tcp.set_nodelay(true);
            let noise = client_noise_handshake(tcp, keys, b"omniroute-client")
                .await
                .map_err(|e| DialError::ConnectFailed(io::Error::other(e.to_string())))?;
            Box::new(noise)
        } else {
            let conn = self
                .get_or_connect_quic()
                .await
                .map_err(|e| DialError::ConnectFailed(io::Error::other(e.to_string())))?;
            let (send, recv) = conn
                .open_bi()
                .await
                .map_err(|e| DialError::ConnectFailed(io::Error::other(e.to_string())))?;
            Box::new(QuicBiStream { send, recv })
        };

        let cred_bytes = self.credentials.as_bytes();
        let host_bytes = target_host.as_bytes();

        tunnel_stream.write_u8(CMD_EGRESS).await?;
        tunnel_stream.write_u16(cred_bytes.len() as u16).await?;
        tunnel_stream.write_all(cred_bytes).await?;
        tunnel_stream.write_u16(host_bytes.len() as u16).await?;
        tunnel_stream.write_all(host_bytes).await?;
        tunnel_stream.write_u16(target_port).await?;
        tunnel_stream.flush().await?;

        let status = tunnel_stream.read_u8().await?;
        if status != 0x00 {
            return Err(DialError::ConnectFailed(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                format!("edge tunnel dial failed with status {status}"),
            )));
        }

        Ok(tunnel_stream)
    }
}

#[async_trait]
impl EgressDialer for ClientTunnelAgent {
    async fn dial_bound(
        &self,
        _tenant: &TenantContext,
        target_host: &str,
        target_port: u16,
    ) -> Result<Box<dyn AsyncStream>, DialError> {
        self.open_egress_stream(target_host, target_port).await
    }
}
