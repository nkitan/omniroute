use omni_core::{AsyncStream, Authenticator, DialError, EgressDialer, TenantContext};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::metrics::{ProxyMetrics, TenantRateLimiter};
use crate::sni::{SniInspection, inspect_tls_client_hello_sni};

/// Parses a `host:port` authority string, supporting both `example.com:443` and `[2001:db8::1]:443`.
pub fn parse_host_port(authority: &str) -> Option<(String, u16)> {
    let trimmed = authority.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        let (ipv6_str, port_part) = rest.split_once("]:")?;
        let port = port_part.parse::<u16>().ok()?;
        Some((ipv6_str.to_string(), port))
    } else {
        let (host, port_str) = trimmed.rsplit_once(':')?;
        let port = port_str.parse::<u16>().ok()?;
        if host.is_empty() {
            return None;
        }
        Some((host.to_string(), port))
    }
}

/// Validates initial client bytes for TLS SNI compliance and forwards verified bytes to `outbound`.
pub async fn inspect_and_splice(
    mut client_stream: Box<dyn AsyncStream>,
    mut outbound_stream: Box<dyn AsyncStream>,
    tenant: &TenantContext,
    connect_host: &str,
    metrics: &ProxyMetrics,
) -> std::io::Result<()> {
    let mut initial_buf = [0u8; 1024];
    match tokio::time::timeout(
        Duration::from_millis(250),
        client_stream.read(&mut initial_buf),
    )
    .await
    {
        Ok(Ok(0)) => return Ok(()),
        Ok(Ok(n)) => {
            let slice = &initial_buf[..n];
            match inspect_tls_client_hello_sni(slice) {
                SniInspection::ClientHelloSni(sni_host) => {
                    if !tenant.is_domain_allowed(&sni_host) {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            "TLS SNI blocked by tenant domain allowlist",
                        ));
                    }
                    let connect_clean = connect_host.trim_start_matches('[').trim_end_matches(']');
                    if connect_clean.parse::<IpAddr>().is_err()
                        && !connect_clean.eq_ignore_ascii_case(&sni_host)
                    {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            "TLS SNI does not match CONNECT host header",
                        ));
                    }
                }
                SniInspection::ClientHelloNoSni | SniInspection::MalformedTls => {
                    if !tenant.allow_any_domain {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            "TLS ClientHello missing required SNI under domain lock",
                        ));
                    }
                }
                SniInspection::NotTls => {}
            }

            outbound_stream.write_all(slice).await?;
            outbound_stream.flush().await?;
            metrics.add_bytes_tx(n as u64);
        }
        Ok(Err(e)) => return Err(e),
        Err(_timeout) => {}
    }

    let (client_to_server, server_to_client) = tokio::io::copy_bidirectional_with_sizes(
        &mut client_stream,
        &mut outbound_stream,
        65536,
        65536,
    )
    .await?;
    metrics.add_bytes_tx(client_to_server + server_to_client);
    Ok(())
}

pub async fn handle_http_connect_client(
    mut client_stream: Box<dyn AsyncStream>,
    authenticator: Arc<dyn Authenticator>,
    dialer: Arc<dyn EgressDialer>,
    metrics: Arc<ProxyMetrics>,
    rate_limiter: Arc<TenantRateLimiter>,
) -> std::io::Result<()> {
    metrics.inc_active();
    let _guard = ActiveConnGuard(metrics.clone());

    let mut req_buf = Vec::with_capacity(1024);
    let mut byte = [0u8; 1];
    while req_buf.len() < 8192 {
        let n = client_stream.read(&mut byte).await?;
        if n == 0 {
            return Ok(());
        }
        req_buf.push(byte[0]);
        if req_buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }

    if !req_buf.ends_with(b"\r\n\r\n") {
        let _ = client_stream
            .write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n")
            .await;
        return Ok(());
    }

    let req_str = match std::str::from_utf8(&req_buf) {
        Ok(s) => s,
        Err(_) => {
            let _ = client_stream
                .write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                .await;
            return Ok(());
        }
    };

    let mut lines = req_str.lines();
    let request_line = match lines.next() {
        Some(l) => l,
        None => return Ok(()),
    };

    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let authority = parts.next().unwrap_or("");

    if !method.eq_ignore_ascii_case("CONNECT") {
        let _ = client_stream
            .write_all(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
            .await;
        return Ok(());
    }

    let (target_host, target_port) = match parse_host_port(authority) {
        Some(hp) => hp,
        None => {
            let _ = client_stream
                .write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n")
                .await;
            return Ok(());
        }
    };

    let mut auth_header: Option<String> = None;
    let mut ip_slot: Option<u32> = None;

    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim();
            let val = v.trim();
            if key.eq_ignore_ascii_case("Proxy-Authorization")
                || key.eq_ignore_ascii_case("X-Omni-Token")
            {
                auth_header = Some(val.to_string());
            } else if key.eq_ignore_ascii_case("X-Omni-IP-Slot") {
                ip_slot = val.parse::<u32>().ok();
            }
        }
    }

    let token_str = match auth_header {
        Some(t) => t,
        None => {
            metrics.inc_auth_failure();
            let _ = client_stream
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"OmniRoute\"\r\n\r\n",
                )
                .await;
            return Ok(());
        }
    };

    let tenant = match authenticator
        .authenticate_with_slot(&token_str, ip_slot)
        .await
    {
        Ok(t) => t,
        Err(_) => {
            metrics.inc_auth_failure();
            let _ = client_stream
                .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                .await;
            return Ok(());
        }
    };

    if !rate_limiter.check_and_record(&tenant.tenant_id, tenant.rate_limit_rps) {
        let _ = client_stream
            .write_all(b"HTTP/1.1 429 Too Many Requests\r\n\r\n")
            .await;
        return Ok(());
    }

    if !tenant.is_domain_allowed(&target_host) {
        let _ = client_stream
            .write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n")
            .await;
        return Ok(());
    }

    let outbound_stream = match dialer.dial_bound(&tenant, &target_host, target_port).await {
        Ok(s) => s,
        Err(DialError::DomainNotAllowed(_)) | Err(DialError::SsrfBlocked(_)) => {
            let _ = client_stream
                .write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n")
                .await;
            return Ok(());
        }
        Err(_) => {
            let _ = client_stream
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
                .await;
            return Ok(());
        }
    };

    client_stream
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await?;
    client_stream.flush().await?;

    let _ = inspect_and_splice(
        client_stream,
        outbound_stream,
        &tenant,
        &target_host,
        &metrics,
    )
    .await;

    Ok(())
}

struct ActiveConnGuard(Arc<ProxyMetrics>);
impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.0.dec_active();
    }
}
