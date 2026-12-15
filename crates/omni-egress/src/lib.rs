#![forbid(unsafe_code)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use async_trait::async_trait;
use dashmap::DashSet;
use hickory_resolver::TokioAsyncResolver;
use hickory_resolver::config::{ResolverConfig, ResolverOpts};
use omni_core::{
    AsyncStream, DialError, EgressDialer, TenantContext, synthesize_ipv6_128,
};
use socket2::{Domain, Protocol, Socket, TcpKeepalive, Type};
use tokio::net::TcpSocket;

/// Computes a deterministic static `/128` IPv6 address from a `/64` prefix,
/// a 32-byte `server_secret`, and `tenant_id` (or sub-key suffix like `user1-bot2`).
pub fn allocate_deterministic_ipv6(
    prefix_64: Ipv6Addr,
    server_secret: &[u8; 32],
    tenant_id: &str,
) -> Ipv6Addr {
    synthesize_ipv6_128(prefix_64, server_secret, tenant_id)
}

/// Checks if an IP address falls into SSRF prohibited ranges:
/// - RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`)
/// - Loopback (`127.0.0.0/8`, `::1`)
/// - Link-local (`169.254.0.0/16`, `fe80::/10`)
/// - CGNAT (`100.64.0.0/10`)
/// - Unspecified, Broadcast, Multicast, Documentation, IPv6 Unique Local (`fc00::/7`)
/// - IPv4-mapped IPv6 addresses targeting prohibited IPv4 ranges
pub fn is_ssrf_prohibited_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_prohibited_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped_v4) = v6.to_ipv4_mapped() {
                return is_prohibited_ipv4(mapped_v4);
            }
            let segs = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // fe80::/10 link-local
                || (segs[0] & 0xffc0) == 0xfe80
                // fc00::/7 unique local addresses (ULA)
                || (segs[0] & 0xfe00) == 0xfc00
                // 2001:db8::/32 documentation
                || (segs[0] == 0x2001 && segs[1] == 0x0db8)
        }
    }
}

fn is_prohibited_ipv4(v4: Ipv4Addr) -> bool {
    let octets = v4.octets();
    v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_broadcast()
        || v4.is_documentation()
        || v4.is_unspecified()
        || v4.is_multicast()
        // CGNAT 100.64.0.0/10 (100.64.0.0 - 100.127.255.255)
        || (octets[0] == 100 && (octets[1] & 0b1100_0000) == 64)
        // Benchmarking 198.18.0.0/15
        || (octets[0] == 198 && (octets[1] == 18 || octets[1] == 19))
        // IETF Protocol Assignments 192.0.0.0/24
        || (octets[0] == 192 && octets[1] == 0 && octets[2] == 0)
}

#[derive(Clone)]
pub struct StaticEgressDialer {
    resolver: Arc<TokioAsyncResolver>,
    registered_mesh_peers: Arc<DashSet<IpAddr>>,
    prefer_ipv6: bool,
}

impl StaticEgressDialer {
    pub fn new(prefer_ipv6: bool) -> Self {
        let resolver = TokioAsyncResolver::tokio(
            ResolverConfig::default(),
            ResolverOpts::default(),
        );
        Self {
            resolver: Arc::new(resolver),
            registered_mesh_peers: Arc::new(DashSet::new()),
            prefer_ipv6,
        }
    }

    /// Registers an explicit mesh peer or test target IP that is permitted
    /// to bypass the SSRF private/loopback blackhole.
    pub fn register_mesh_peer(&self, ip: IpAddr) {
        self.registered_mesh_peers.insert(ip);
    }

    pub fn unregister_mesh_peer(&self, ip: &IpAddr) {
        self.registered_mesh_peers.remove(ip);
    }

    pub fn check_target_ip_allowed(&self, ip: IpAddr) -> Result<(), DialError> {
        if self.registered_mesh_peers.contains(&ip) {
            return Ok(());
        }
        if is_ssrf_prohibited_ip(ip) {
            return Err(DialError::SsrfBlocked(ip));
        }
        Ok(())
    }

    async fn resolve_target_ips(&self, target_host: &str) -> Result<Vec<IpAddr>, DialError> {
        let clean_host = target_host
            .trim_start_matches('[')
            .trim_end_matches(']');
        if let Ok(ip) = clean_host.parse::<IpAddr>() {
            return Ok(vec![ip]);
        }

        let mut addrs = Vec::new();
        if self.prefer_ipv6 {
            if let Ok(aaaa) = self.resolver.ipv6_lookup(clean_host).await {
                addrs.extend(aaaa.into_iter().map(|r| IpAddr::V6(r.0)));
            }
            if let Ok(a) = self.resolver.ipv4_lookup(clean_host).await {
                addrs.extend(a.into_iter().map(|r| IpAddr::V4(r.0)));
            }
        } else if let Ok(lookup) = self.resolver.lookup_ip(clean_host).await {
            addrs.extend(lookup.iter());
        }

        if addrs.is_empty() {
            return Err(DialError::NoAddressesResolved(target_host.to_string()));
        }
        Ok(addrs)
    }

    fn build_bound_socket(local_ip: IpAddr) -> Result<TcpSocket, DialError> {
        let domain = match local_ip {
            IpAddr::V4(_) => Domain::IPV4,
            IpAddr::V6(_) => Domain::IPV6,
        };
        let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
            .map_err(|e| DialError::BindFailed(local_ip, e))?;

        let _ = socket.set_reuse_address(true);
        let _ = socket.set_tcp_nodelay(true);
        let keepalive = TcpKeepalive::new().with_time(Duration::from_secs(30));
        let _ = socket.set_tcp_keepalive(&keepalive);

        #[cfg(target_os = "linux")]
        {
            match local_ip {
                IpAddr::V4(_) => {
                    let _ = socket.set_freebind_v4(true);
                }
                IpAddr::V6(_) => {
                    let _ = socket.set_freebind_v6(true);
                }
            }
        }

        socket
            .set_nonblocking(true)
            .map_err(|e| DialError::BindFailed(local_ip, e))?;

        let std_stream: std::net::TcpStream = socket.into();
        let tcp_socket = TcpSocket::from_std_stream(std_stream);
        tcp_socket
            .bind(SocketAddr::new(local_ip, 0))
            .map_err(|e| DialError::BindFailed(local_ip, e))?;

        Ok(tcp_socket)
    }
}

#[async_trait]
impl EgressDialer for StaticEgressDialer {
    async fn dial_bound(
        &self,
        tenant: &TenantContext,
        target_host: &str,
        target_port: u16,
    ) -> Result<Box<dyn AsyncStream>, DialError> {
        if !tenant.is_domain_allowed(target_host) {
            return Err(DialError::DomainNotAllowed(target_host.to_string()));
        }

        let resolved_ips = self.resolve_target_ips(target_host).await?;

        // Validate ALL resolved IPs against SSRF blackhole to prevent DNS rebinding attacks
        for ip in &resolved_ips {
            self.check_target_ip_allowed(*ip)?;
        }

        let mut last_err: Option<DialError> = None;

        for remote_ip in resolved_ips {
            let local_bind_ip = match remote_ip {
                IpAddr::V6(_) => IpAddr::V6(tenant.assigned_ipv6),
                IpAddr::V4(_) => {
                    if let Some(v4) = tenant.assigned_ipv4 {
                        IpAddr::V4(v4)
                    } else {
                        continue;
                    }
                }
            };

            let socket = match Self::build_bound_socket(local_bind_ip) {
                Ok(s) => s,
                Err(e) => {
                    last_err = Some(e);
                    continue;
                }
            };

            let remote_addr = SocketAddr::new(remote_ip, target_port);
            match socket.connect(remote_addr).await {
                Ok(stream) => {
                    let _ = stream.set_nodelay(true);
                    return Ok(Box::new(stream));
                }
                Err(e) => {
                    last_err = Some(DialError::ConnectFailed(e));
                }
            }
        }

        Err(last_err.unwrap_or_else(|| DialError::NoAddressesResolved(target_host.to_string())))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_deterministic_ipv6_synthesis() {
        let prefix: Ipv6Addr = "2a01:4f8:c010:a1b2::".parse().unwrap();
        let secret = [0x99u8; 32];

        let ip1 = allocate_deterministic_ipv6(prefix, &secret, "user1-bot1");
        let ip1_again = allocate_deterministic_ipv6(prefix, &secret, "user1-bot1");
        let ip2 = allocate_deterministic_ipv6(prefix, &secret, "user1-bot2");

        assert_eq!(ip1, ip1_again);
        assert_ne!(ip1, ip2);
        assert_eq!(&ip1.octets()[..8], &prefix.octets()[..8]);
        assert_eq!(&ip2.octets()[..8], &prefix.octets()[..8]);
        assert_eq!(ip1.octets()[8] & 0x02, 0);
        assert_eq!(ip2.octets()[8] & 0x02, 0);
    }

    #[test]
    fn test_ssrf_blackhole_filter() {
        assert!(is_ssrf_prohibited_ip("10.0.0.1".parse().unwrap()));
        assert!(is_ssrf_prohibited_ip("172.16.0.1".parse().unwrap()));
        assert!(is_ssrf_prohibited_ip("172.31.255.254".parse().unwrap()));
        assert!(!is_ssrf_prohibited_ip("172.32.0.1".parse().unwrap()));
        assert!(is_ssrf_prohibited_ip("192.168.1.1".parse().unwrap()));

        assert!(is_ssrf_prohibited_ip("127.0.0.1".parse().unwrap()));
        assert!(is_ssrf_prohibited_ip("127.255.255.254".parse().unwrap()));
        assert!(is_ssrf_prohibited_ip("::1".parse().unwrap()));

        assert!(is_ssrf_prohibited_ip("169.254.169.254".parse().unwrap()));
        assert!(is_ssrf_prohibited_ip("fe80::1".parse().unwrap()));

        assert!(is_ssrf_prohibited_ip("100.64.0.1".parse().unwrap()));
        assert!(is_ssrf_prohibited_ip("100.100.100.100".parse().unwrap()));
        assert!(is_ssrf_prohibited_ip("100.127.255.254".parse().unwrap()));
        assert!(!is_ssrf_prohibited_ip("100.128.0.1".parse().unwrap()));

        assert!(is_ssrf_prohibited_ip("::ffff:127.0.0.1".parse().unwrap()));
        assert!(is_ssrf_prohibited_ip("::ffff:169.254.169.254".parse().unwrap()));

        assert!(!is_ssrf_prohibited_ip("1.1.1.1".parse().unwrap()));
        assert!(!is_ssrf_prohibited_ip("2606:4700:4700::1111".parse().unwrap()));
    }
}
