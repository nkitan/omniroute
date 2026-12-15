use omni_core::TransportError;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::net::UdpSocket;

pub const STUN_MAGIC_COOKIE: u32 = 0x2112_A442;
pub const STUN_BINDING_REQUEST: u16 = 0x0001;
pub const STUN_BINDING_RESPONSE: u16 = 0x0101;
pub const ATTR_XOR_MAPPED_ADDRESS: u16 = 0x0020;

pub fn build_stun_binding_request(tx_id: &[u8; 12]) -> [u8; 20] {
    let mut pkt = [0u8; 20];
    pkt[0..2].copy_from_slice(&STUN_BINDING_REQUEST.to_be_bytes());
    pkt[2..4].copy_from_slice(&0u16.to_be_bytes());
    pkt[4..8].copy_from_slice(&STUN_MAGIC_COOKIE.to_be_bytes());
    pkt[8..20].copy_from_slice(tx_id);
    pkt
}

pub fn parse_stun_binding_request(pkt: &[u8]) -> Option<[u8; 12]> {
    if pkt.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([pkt[0], pkt[1]]);
    let cookie = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
    if msg_type != STUN_BINDING_REQUEST || cookie != STUN_MAGIC_COOKIE {
        return None;
    }
    let mut tx_id = [0u8; 12];
    tx_id.copy_from_slice(&pkt[8..20]);
    Some(tx_id)
}

pub fn build_stun_binding_response(tx_id: &[u8; 12], reflexive_addr: SocketAddr) -> Vec<u8> {
    let cookie_bytes = STUN_MAGIC_COOKIE.to_be_bytes();
    let xor_port = reflexive_addr.port() ^ ((STUN_MAGIC_COOKIE >> 16) as u16);

    let mut attr = Vec::with_capacity(24);
    attr.extend_from_slice(&ATTR_XOR_MAPPED_ADDRESS.to_be_bytes());

    match reflexive_addr.ip() {
        IpAddr::V4(v4) => {
            attr.extend_from_slice(&8u16.to_be_bytes());
            attr.push(0x00);
            attr.push(0x01);
            attr.extend_from_slice(&xor_port.to_be_bytes());
            let octets = v4.octets();
            for (o, c) in octets.iter().zip(cookie_bytes.iter()) {
                attr.push(o ^ c);
            }
        }
        IpAddr::V6(v6) => {
            attr.extend_from_slice(&20u16.to_be_bytes());
            attr.push(0x00);
            attr.push(0x02);
            attr.extend_from_slice(&xor_port.to_be_bytes());
            let octets = v6.octets();
            for (o, c) in octets[..4].iter().zip(cookie_bytes.iter()) {
                attr.push(o ^ c);
            }
            for (o, t) in octets[4..16].iter().zip(tx_id.iter()) {
                attr.push(o ^ t);
            }
        }
    }

    let mut resp = Vec::with_capacity(20 + attr.len());
    resp.extend_from_slice(&STUN_BINDING_RESPONSE.to_be_bytes());
    resp.extend_from_slice(&(attr.len() as u16).to_be_bytes());
    resp.extend_from_slice(&cookie_bytes);
    resp.extend_from_slice(tx_id);
    resp.extend_from_slice(&attr);
    resp
}

pub fn parse_stun_binding_response(pkt: &[u8], expected_tx_id: &[u8; 12]) -> Option<SocketAddr> {
    if pkt.len() < 20 {
        return None;
    }
    let msg_type = u16::from_be_bytes([pkt[0], pkt[1]]);
    let msg_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    let cookie = u32::from_be_bytes([pkt[4], pkt[5], pkt[6], pkt[7]]);
    if msg_type != STUN_BINDING_RESPONSE || cookie != STUN_MAGIC_COOKIE {
        return None;
    }
    if &pkt[8..20] != expected_tx_id {
        return None;
    }

    let end = (20 + msg_len).min(pkt.len());
    let mut pos = 20;
    let cookie_bytes = STUN_MAGIC_COOKIE.to_be_bytes();

    while pos + 4 <= end {
        let attr_type = u16::from_be_bytes([pkt[pos], pkt[pos + 1]]);
        let attr_len = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]) as usize;
        pos += 4;
        if pos + attr_len > end {
            return None;
        }
        if attr_type == ATTR_XOR_MAPPED_ADDRESS && attr_len >= 8 {
            let family = pkt[pos + 1];
            let xor_port = u16::from_be_bytes([pkt[pos + 2], pkt[pos + 3]]);
            let port = xor_port ^ ((STUN_MAGIC_COOKIE >> 16) as u16);
            match family {
                0x01 => {
                    let mut ip = [0u8; 4];
                    for (dst, (src, c)) in ip
                        .iter_mut()
                        .zip(pkt[pos + 4..pos + 8].iter().zip(cookie_bytes.iter()))
                    {
                        *dst = src ^ c;
                    }
                    return Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::from(ip)), port));
                }
                0x02 if attr_len >= 20 => {
                    let mut ip = [0u8; 16];
                    for (dst, (src, c)) in ip[..4]
                        .iter_mut()
                        .zip(pkt[pos + 4..pos + 8].iter().zip(cookie_bytes.iter()))
                    {
                        *dst = src ^ c;
                    }
                    for (dst, (src, t)) in ip[4..16]
                        .iter_mut()
                        .zip(pkt[pos + 8..pos + 20].iter().zip(expected_tx_id.iter()))
                    {
                        *dst = src ^ t;
                    }
                    return Some(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(ip)), port));
                }
                _ => {}
            }
        }
        let padded = (attr_len + 3) & !3;
        pos += padded;
    }

    None
}

pub async fn spawn_stun_server(
    bind_addr: SocketAddr,
) -> Result<(SocketAddr, tokio::task::JoinHandle<()>), TransportError> {
    let sock = UdpSocket::bind(bind_addr).await?;
    let local_addr = sock.local_addr()?;

    let handle = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer_addr)) = sock.recv_from(&mut buf).await {
            if let Some(tx_id) = parse_stun_binding_request(&buf[..n]) {
                let resp = build_stun_binding_response(&tx_id, peer_addr);
                let _ = sock.send_to(&resp, peer_addr).await;
            }
        }
    });

    Ok((local_addr, handle))
}

pub async fn discover_reflexive_addr(
    local_sock: &UdpSocket,
    stun_server: SocketAddr,
) -> Result<SocketAddr, TransportError> {
    let tx_id = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc,
    ];
    let req = build_stun_binding_request(&tx_id);
    local_sock.send_to(&req, stun_server).await?;

    let mut buf = [0u8; 512];
    let (n, _) = tokio::time::timeout(Duration::from_millis(1000), local_sock.recv_from(&mut buf))
        .await
        .map_err(|_| TransportError::StunFailed("STUN query timed out".to_string()))??;

    parse_stun_binding_response(&buf[..n], &tx_id)
        .ok_or_else(|| TransportError::StunFailed("invalid STUN response".to_string()))
}
