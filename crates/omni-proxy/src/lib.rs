#![forbid(unsafe_code)]

pub mod http_connect;
pub mod metrics;
pub mod sni;
pub mod socks5;

use omni_core::{Authenticator, EgressDialer};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;

pub use http_connect::{handle_http_connect_client, inspect_and_splice, parse_host_port};
pub use metrics::{ProxyMetrics, TenantRateLimiter};
pub use sni::{SniInspection, build_tls_client_hello_with_sni, inspect_tls_client_hello_sni};
pub use socks5::handle_socks5_client;

#[derive(Clone)]
pub struct ProxyEngine {
    pub authenticator: Arc<dyn Authenticator>,
    pub dialer: Arc<dyn EgressDialer>,
    pub metrics: Arc<ProxyMetrics>,
    pub rate_limiter: Arc<TenantRateLimiter>,
}

impl ProxyEngine {
    pub fn new(authenticator: Arc<dyn Authenticator>, dialer: Arc<dyn EgressDialer>) -> Self {
        Self {
            authenticator,
            dialer,
            metrics: Arc::new(ProxyMetrics::new()),
            rate_limiter: Arc::new(TenantRateLimiter::new()),
        }
    }

    pub async fn serve_http_connect(&self, listener: TcpListener) -> std::io::Result<()> {
        loop {
            let (stream, _peer_addr) = listener.accept().await?;
            let _ = stream.set_nodelay(true);
            let auth = self.authenticator.clone();
            let dialer = self.dialer.clone();
            let metrics = self.metrics.clone();
            let rl = self.rate_limiter.clone();
            tokio::spawn(async move {
                let _ =
                    handle_http_connect_client(Box::new(stream), auth, dialer, metrics, rl).await;
            });
        }
    }

    pub async fn serve_socks5(&self, listener: TcpListener) -> std::io::Result<()> {
        loop {
            let (stream, _peer_addr) = listener.accept().await?;
            let _ = stream.set_nodelay(true);
            let auth = self.authenticator.clone();
            let dialer = self.dialer.clone();
            let metrics = self.metrics.clone();
            let rl = self.rate_limiter.clone();
            tokio::spawn(async move {
                let _ = handle_socks5_client(Box::new(stream), auth, dialer, metrics, rl).await;
            });
        }
    }

    pub async fn bind_http_connect(
        &self,
        addr: SocketAddr,
    ) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<std::io::Result<()>>)> {
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        let engine = self.clone();
        let handle = tokio::spawn(async move { engine.serve_http_connect(listener).await });
        Ok((local_addr, handle))
    }

    pub async fn bind_socks5(
        &self,
        addr: SocketAddr,
    ) -> std::io::Result<(SocketAddr, tokio::task::JoinHandle<std::io::Result<()>>)> {
        let listener = TcpListener::bind(addr).await?;
        let local_addr = listener.local_addr()?;
        let engine = self.clone();
        let handle = tokio::spawn(async move { engine.serve_socks5(listener).await });
        Ok((local_addr, handle))
    }
}
