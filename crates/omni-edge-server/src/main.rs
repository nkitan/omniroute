#![forbid(unsafe_code)]

use clap::Parser;
use notify::{EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use omni_core::{DashMapAuthenticator, EdgeConfig};
use omni_egress::StaticEgressDialer;
use omni_p2p::{OmniRelayServer, spawn_stun_server};
use omni_proxy::ProxyEngine;
use omni_tunnel::{EdgeTunnelServer, generate_noise_keypair};
use std::path::PathBuf;
use std::sync::Arc;
use tracing::{error, info};

#[derive(Debug, Parser)]
#[command(
    name = "omniroute-edge",
    version,
    about = "OmniRoute High-Throughput Static IP Edge Daemon"
)]
struct Cli {
    #[arg(short, long, default_value = "edge.toml")]
    config: PathBuf,
}

fn populate_tenants(auth: &DashMapAuthenticator, cfg: &EdgeConfig) {
    for t in &cfg.tenants {
        auth.register_tenant(
            t.tenant_id.clone(),
            &t.secret_token,
            t.assigned_ipv4.or(cfg.default_ipv4),
            t.assigned_ipv6,
            t.allowed_domains.clone(),
            t.allow_any_domain,
            t.rate_limit_rps,
        );
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let cli = Cli::parse();
    let cfg = EdgeConfig::from_file(&cli.config)?;
    let prefix_64 = cfg.parse_ipv6_prefix()?;
    let server_secret = cfg.derive_server_secret();

    let authenticator = Arc::new(DashMapAuthenticator::new(server_secret, prefix_64));
    populate_tenants(&authenticator, &cfg);

    let dialer = Arc::new(StaticEgressDialer::new(true));
    if cfg.allow_loopback_targets {
        dialer.register_mesh_peer("127.0.0.1".parse().unwrap());
        dialer.register_mesh_peer("::1".parse().unwrap());
    }

    let proxy = ProxyEngine::new(authenticator.clone(), dialer.clone());
    let (http_addr, _http_handle) = proxy.bind_http_connect(cfg.http_proxy_listen).await?;
    let (socks_addr, _socks_handle) = proxy.bind_socks5(cfg.socks5_listen).await?;

    let (srv_priv, srv_pub) = generate_noise_keypair()?;
    let tunnel = EdgeTunnelServer::new(
        authenticator.clone(),
        dialer.clone(),
        srv_priv,
        srv_pub,
        server_secret,
    );
    let (quic_addr, _quic_handle) = tunnel.bind_quic(cfg.tunnel_quic_listen).await?;
    let (noise_addr, _noise_handle) = tunnel.bind_noise_tcp(cfg.tunnel_noise_listen).await?;

    let (stun_addr, _stun_handle) = spawn_stun_server(cfg.stun_udp_listen).await?;
    let relay = OmniRelayServer::new();
    let (relay_addr, _relay_handle) = relay.bind_relay(cfg.relay_listen).await?;

    info!(
        ?http_addr,
        ?socks_addr,
        ?quic_addr,
        ?noise_addr,
        ?stun_addr,
        ?relay_addr,
        "omniroute-edge started all listeners"
    );

    let config_path = cli.config.clone();
    let auth_watcher = authenticator.clone();
    let mut watcher: RecommendedWatcher =
        notify::recommended_watcher(move |res: Result<notify::Event, notify::Error>| {
            if let Ok(event) = res
                && matches!(event.kind, EventKind::Modify(_) | EventKind::Create(_))
                && let Ok(updated) = EdgeConfig::from_file(&config_path)
            {
                populate_tenants(&auth_watcher, &updated);
            }
        })?;
    let _ = watcher.watch(&cli.config, RecursiveMode::NonRecursive);

    #[cfg(unix)]
    {
        let config_path_sig = cli.config.clone();
        let auth_sig = authenticator.clone();
        tokio::spawn(async move {
            if let Ok(mut sig) =
                tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
            {
                while sig.recv().await.is_some() {
                    match EdgeConfig::from_file(&config_path_sig) {
                        Ok(updated) => {
                            populate_tenants(&auth_sig, &updated);
                            info!("reloaded tenant configuration via SIGHUP");
                        }
                        Err(e) => error!(?e, "failed to reload configuration on SIGHUP"),
                    }
                }
            }
        });
    }

    tokio::signal::ctrl_c().await?;
    Ok(())
}
