#![forbid(unsafe_code)]

use omni_core::{
    Authenticator, DashMapAuthenticator, EgressDialer, PeerTransport, PortForwardRule,
};
use omni_egress::{StaticEgressDialer, allocate_deterministic_ipv6, is_ssrf_prohibited_ip};
use omni_p2p::{OmniRelayServer, OmnicatEngine, discover_reflexive_addr, spawn_stun_server};
use omni_proxy::{ProxyEngine, build_tls_client_hello_with_sni};
use omni_tunnel::{ClientTunnelAgent, EdgeTunnelServer, generate_noise_keypair};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

#[tokio::test]
async fn test_e2e_http_connect_ipv6_bind_and_sni_guard() {
    let prefix: Ipv6Addr = "2a01:4f8:c010:a1b2::".parse().unwrap();
    let secret = [0x42u8; 32];

    let synth_ip = allocate_deterministic_ipv6(prefix, &secret, "zerodha-bot");
    assert_eq!(&synth_ip.octets()[..8], &prefix.octets()[..8]);

    let auth = Arc::new(DashMapAuthenticator::new(secret, prefix));
    auth.register_tenant(
        "zerodha-bot",
        "supersecret123",
        Some(Ipv4Addr::LOCALHOST),
        Some(Ipv6Addr::LOCALHOST),
        vec![
            "*.zerodha.com".to_string(),
            "127.0.0.1".to_string(),
            "::1".to_string(),
        ],
        false,
        100,
    );

    let slot0 = auth
        .authenticate_with_slot("zerodha-bot:supersecret123", None)
        .await
        .unwrap();
    let slot1 = auth
        .authenticate_with_slot("zerodha-bot:supersecret123", Some(1))
        .await
        .unwrap();
    let slot2 = auth
        .authenticate_with_slot("zerodha-bot:supersecret123", Some(2))
        .await
        .unwrap();
    assert_ne!(slot0.assigned_ipv6, slot1.assigned_ipv6);
    assert_ne!(slot1.assigned_ipv6, slot2.assigned_ipv6);

    let upstream_listener = TcpListener::bind("[::1]:0").await.unwrap();
    let upstream_addr = upstream_listener.local_addr().unwrap();

    tokio::spawn(async move {
        while let Ok((mut s, peer_addr)) = upstream_listener.accept().await {
            assert_eq!(peer_addr.ip(), IpAddr::V6(Ipv6Addr::LOCALHOST));
            tokio::spawn(async move {
                let mut buf = [0u8; 512];
                if let Ok(n) = s.read(&mut buf).await
                    && n > 0
                {
                    let _ = s.write_all(b"UPSTREAM_TLS_ACK").await;
                }
            });
        }
    });

    let dialer = Arc::new(StaticEgressDialer::new(true));
    assert!(
        dialer
            .dial_bound(&slot0, "::1", upstream_addr.port())
            .await
            .is_err()
    );

    dialer.register_mesh_peer(IpAddr::V6(Ipv6Addr::LOCALHOST));

    let proxy = ProxyEngine::new(auth.clone(), dialer.clone());
    let (proxy_addr, _proxy_handle) = proxy
        .bind_http_connect("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();

    {
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "CONNECT [::1]:{} HTTP/1.1\r\nHost: [::1]:{}\r\nX-Omni-Token: zerodha-bot:supersecret123\r\n\r\n",
            upstream_addr.port(),
            upstream_addr.port()
        );
        client.write_all(req.as_bytes()).await.unwrap();

        let mut resp = [0u8; 128];
        let n = client.read(&mut resp).await.unwrap();
        let resp_str = std::str::from_utf8(&resp[..n]).unwrap();
        assert!(resp_str.starts_with("HTTP/1.1 200"));

        let hello = build_tls_client_hello_with_sni("kite.zerodha.com");
        client.write_all(&hello).await.unwrap();

        let mut ack = [0u8; 16];
        client.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, b"UPSTREAM_TLS_ACK");
    }

    {
        let mut client = TcpStream::connect(proxy_addr).await.unwrap();
        let req = format!(
            "CONNECT [::1]:{} HTTP/1.1\r\nHost: [::1]:{}\r\nX-Omni-Token: zerodha-bot:supersecret123\r\n\r\n",
            upstream_addr.port(),
            upstream_addr.port()
        );
        client.write_all(req.as_bytes()).await.unwrap();

        let mut resp = [0u8; 128];
        let n = client.read(&mut resp).await.unwrap();
        let resp_str = std::str::from_utf8(&resp[..n]).unwrap();
        assert!(resp_str.starts_with("HTTP/1.1 200"));

        let bad_hello = build_tls_client_hello_with_sni("evil.hacker.org");
        client.write_all(&bad_hello).await.unwrap();

        let mut buf = [0u8; 16];
        let n = client.read(&mut buf).await.unwrap_or(0);
        assert_eq!(
            n, 0,
            "SNI guard must terminate connection on disallowed SNI"
        );
    }

    assert!(!is_ssrf_prohibited_ip("1.1.1.1".parse().unwrap()));
    assert!(is_ssrf_prohibited_ip("100.64.1.2".parse().unwrap()));
}

#[tokio::test]
async fn test_e2e_quic_tunnel_and_reverse_port_forward() {
    let prefix: Ipv6Addr = "2a01:4f8:c010:a1b2::".parse().unwrap();
    let secret = [0x77u8; 32];
    let auth = Arc::new(DashMapAuthenticator::new(secret, prefix));
    auth.register_tenant(
        "homelab",
        "token999",
        Some(Ipv4Addr::LOCALHOST),
        Some(Ipv6Addr::LOCALHOST),
        vec!["*".to_string()],
        true,
        1000,
    );

    let dialer = Arc::new(StaticEgressDialer::new(false));
    dialer.register_mesh_peer(IpAddr::V4(Ipv4Addr::LOCALHOST));

    let (srv_priv, srv_pub) = generate_noise_keypair().unwrap();
    let edge_tunnel = EdgeTunnelServer::new(auth, dialer, srv_priv, srv_pub, secret);
    let (quic_addr, _q_handle) = edge_tunnel
        .bind_quic("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let (noise_addr, _n_handle) = edge_tunnel
        .bind_noise_tcp("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();

    let local_service = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let local_service_addr = local_service.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = local_service.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 4];
                if stream.read_exact(&mut buf).await.is_ok() && &buf == b"PING" {
                    let _ = stream.write_all(b"PONG").await;
                }
            });
        }
    });

    let client_agent =
        ClientTunnelAgent::new(quic_addr, noise_addr, "homelab", "token999", false, None);

    let bound_remote_port = client_agent
        .register_reverse_port_forward(PortForwardRule {
            remote_port: 0,
            local_addr: local_service_addr,
        })
        .await
        .unwrap();

    let mut ext_client = TcpStream::connect(SocketAddr::from(([127, 0, 0, 1], bound_remote_port)))
        .await
        .unwrap();
    ext_client.write_all(b"PING").await.unwrap();
    let mut pong = [0u8; 4];
    ext_client.read_exact(&mut pong).await.unwrap();
    assert_eq!(&pong, b"PONG");
}

#[tokio::test]
async fn test_e2e_omnicat_p2p_and_relay_fallback() {
    let (stun_addr, _stun_handle) = spawn_stun_server("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();
    let relay_srv = OmniRelayServer::new();
    let (relay_addr, _relay_handle) = relay_srv
        .bind_relay("127.0.0.1:0".parse().unwrap())
        .await
        .unwrap();

    let probe_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let reflexive = discover_reflexive_addr(&probe_udp, stun_addr)
        .await
        .unwrap();
    assert_eq!(reflexive.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));

    let listener_engine = OmnicatEngine::new(stun_addr, relay_addr).with_force_relay_only(true);
    let dialer_engine = OmnicatEngine::new(stun_addr, relay_addr).with_force_relay_only(true);

    let (token, mut acceptor) = listener_engine.listen_token().await.unwrap();
    assert!(token.starts_with("oc1_"));

    tokio::spawn(async move {
        if let Ok((mut stream, _)) = acceptor.accept().await {
            let mut msg = [0u8; 11];
            if stream.read_exact(&mut msg).await.is_ok() && &msg == b"HELLO_OMNI!" {
                let _ = stream.write_all(b"RELAY_WORKS").await;
                let _ = stream.flush().await;
            }
        }
    });

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    let mut client_stream = dialer_engine.connect_token(&token).await.unwrap();
    client_stream.write_all(b"HELLO_OMNI!").await.unwrap();
    client_stream.flush().await.unwrap();

    let mut reply = [0u8; 11];
    client_stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"RELAY_WORKS");
}
