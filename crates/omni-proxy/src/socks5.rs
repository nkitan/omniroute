use omni_core::{AsyncStream, Authenticator, EgressDialer};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::http_connect::inspect_and_splice;
use crate::metrics::{ProxyMetrics, TenantRateLimiter};

pub async fn handle_socks5_client(
    mut client_stream: Box<dyn AsyncStream>,
    authenticator: Arc<dyn Authenticator>,
    dialer: Arc<dyn EgressDialer>,
    metrics: Arc<ProxyMetrics>,
    rate_limiter: Arc<TenantRateLimiter>,
) -> std::io::Result<()> {
    metrics.inc_active();
    let _guard = ActiveConnGuard(metrics.clone());

    let mut header = [0u8; 2];
    client_stream.read_exact(&mut header).await?;
    if header[0] != 0x05 {
        return Ok(());
    }
    let nmethods = header[1] as usize;
    let mut methods = vec![0u8; nmethods];
    client_stream.read_exact(&mut methods).await?;

    if !methods.contains(&0x02) {
        let _ = client_stream.write_all(&[0x05, 0xFF]).await;
        return Ok(());
    }
    client_stream.write_all(&[0x05, 0x02]).await?;

    let mut auth_ver_ulen = [0u8; 2];
    client_stream.read_exact(&mut auth_ver_ulen).await?;
    if auth_ver_ulen[0] != 0x01 {
        return Ok(());
    }
    let ulen = auth_ver_ulen[1] as usize;
    let mut uname_bytes = vec![0u8; ulen];
    client_stream.read_exact(&mut uname_bytes).await?;

    let mut plen_buf = [0u8; 1];
    client_stream.read_exact(&mut plen_buf).await?;
    let plen = plen_buf[0] as usize;
    let mut passwd_bytes = vec![0u8; plen];
    client_stream.read_exact(&mut passwd_bytes).await?;

    let uname = String::from_utf8_lossy(&uname_bytes).to_string();
    let passwd = String::from_utf8_lossy(&passwd_bytes).to_string();

    let (tenant_id, ip_slot) = match uname.split_once('#') {
        Some((tid, slot_str)) => (tid.to_string(), slot_str.parse::<u32>().ok()),
        None => (uname, None),
    };

    let token_str = format!("{tenant_id}:{passwd}");
    let tenant = match authenticator
        .authenticate_with_slot(&token_str, ip_slot)
        .await
    {
        Ok(t) => {
            client_stream.write_all(&[0x01, 0x00]).await?;
            t
        }
        Err(_) => {
            metrics.inc_auth_failure();
            let _ = client_stream.write_all(&[0x01, 0x01]).await;
            return Ok(());
        }
    };

    if !rate_limiter.check_and_record(&tenant.tenant_id, tenant.rate_limit_rps) {
        let _ = client_stream
            .write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Ok(());
    }

    let mut req_head = [0u8; 4];
    client_stream.read_exact(&mut req_head).await?;
    if req_head[0] != 0x05 || req_head[1] != 0x01 {
        let _ = client_stream
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Ok(());
    }

    let target_host = match req_head[3] {
        0x01 => {
            let mut ipv4 = [0u8; 4];
            client_stream.read_exact(&mut ipv4).await?;
            Ipv4Addr::from(ipv4).to_string()
        }
        0x03 => {
            let mut dlen = [0u8; 1];
            client_stream.read_exact(&mut dlen).await?;
            let mut domain = vec![0u8; dlen[0] as usize];
            client_stream.read_exact(&mut domain).await?;
            String::from_utf8_lossy(&domain).to_string()
        }
        0x04 => {
            let mut ipv6 = [0u8; 16];
            client_stream.read_exact(&mut ipv6).await?;
            Ipv6Addr::from(ipv6).to_string()
        }
        _ => {
            let _ = client_stream
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Ok(());
        }
    };

    let mut port_buf = [0u8; 2];
    client_stream.read_exact(&mut port_buf).await?;
    let target_port = u16::from_be_bytes(port_buf);

    if !tenant.is_domain_allowed(&target_host) {
        let _ = client_stream
            .write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Ok(());
    }

    let outbound_stream = match dialer.dial_bound(&tenant, &target_host, target_port).await {
        Ok(s) => s,
        Err(_) => {
            let _ = client_stream
                .write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Ok(());
        }
    };

    client_stream
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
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
