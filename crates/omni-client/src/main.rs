#![forbid(unsafe_code)]

use clap::{Parser, Subcommand};
use omni_core::{ClientConfig, DashMapAuthenticator, PeerTransport};
use omni_p2p::OmnicatEngine;
use omni_proxy::ProxyEngine;
use omni_tunnel::ClientTunnelAgent;
use std::net::{Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};
use tracing::info;

#[derive(Debug, Parser)]
#[command(
    name = "omniroute-client",
    version,
    about = "OmniRoute Userspace Static IP & Tailcat P2P Client"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    Daemon {
        #[arg(short, long, default_value = "client.toml")]
        config: PathBuf,
    },
    Cat {
        #[command(subcommand)]
        sub: CatCommand,
    },
}

#[derive(Debug, Subcommand)]
enum CatCommand {
    Listen {
        #[arg(long)]
        port: u16,
        #[arg(long, default_value = "127.0.0.1:3478")]
        stun: SocketAddr,
        #[arg(long, default_value = "127.0.0.1:9443")]
        relay: SocketAddr,
    },
    Connect {
        token: String,
        #[arg(long, default_value = "127.0.0.1:3478")]
        stun: SocketAddr,
        #[arg(long, default_value = "127.0.0.1:9443")]
        relay: SocketAddr,
        #[arg(long)]
        listen_port: Option<u16>,
    },
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let cli = Cli::parse();
    match cli.command {
        Commands::Daemon { config } => {
            let cfg = ClientConfig::from_file(config)?;
            let agent = Arc::new(ClientTunnelAgent::new(
                cfg.edge_quic_addr,
                cfg.edge_noise_addr,
                &cfg.tenant_id,
                &cfg.secret_token,
                cfg.prefer_noise_tcp,
                None,
            ));

            for rule in cfg.port_forwards {
                let bound_port = agent.register_reverse_port_forward(rule.clone()).await?;
                info!(
                    remote_port = bound_port,
                    local_addr = ?rule.local_addr,
                    "registered CGNAT reverse port forward"
                );
            }

            let local_auth = Arc::new(DashMapAuthenticator::new([0x11; 32], Ipv6Addr::LOCALHOST));
            local_auth.register_tenant(
                cfg.tenant_id.clone(),
                &cfg.secret_token,
                None,
                Some(Ipv6Addr::LOCALHOST),
                vec!["*".to_string()],
                true,
                0,
            );

            let proxy = ProxyEngine::new(local_auth, agent);
            let (http_addr, _) = proxy.bind_http_connect(cfg.local_http_proxy).await?;
            let (socks_addr, _) = proxy.bind_socks5(cfg.local_socks5_proxy).await?;
            info!(
                ?http_addr,
                ?socks_addr,
                "omniroute-client local proxy listeners ready"
            );

            tokio::signal::ctrl_c().await?;
        }
        Commands::Cat { sub } => match sub {
            CatCommand::Listen { port, stun, relay } => {
                let engine = OmnicatEngine::new(stun, relay);
                let (token, mut acceptor) = engine.listen_token().await?;
                println!("{token}");
                let target_addr = SocketAddr::from(([127, 0, 0, 1], port));
                while let Ok((mut p2p_stream, peer_addr)) = acceptor.accept().await {
                    info!(?peer_addr, port, "accepted incoming omnicat stream");
                    tokio::spawn(async move {
                        if let Ok(mut local_tcp) = TcpStream::connect(target_addr).await {
                            let _ = local_tcp.set_nodelay(true);
                            let _ = tokio::io::copy_bidirectional_with_sizes(
                                &mut p2p_stream,
                                &mut local_tcp,
                                65536,
                                65536,
                            )
                            .await;
                        }
                    });
                }
            }
            CatCommand::Connect {
                token,
                stun,
                relay,
                listen_port,
            } => {
                let engine = OmnicatEngine::new(stun, relay);
                if let Some(port) = listen_port {
                    let listener =
                        TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], port))).await?;
                    while let Ok((mut local_tcp, _)) = listener.accept().await {
                        let eng = engine.clone();
                        let tok = token.clone();
                        tokio::spawn(async move {
                            if let Ok(mut remote_stream) = eng.connect_token(&tok).await {
                                let _ = tokio::io::copy_bidirectional_with_sizes(
                                    &mut local_tcp,
                                    &mut remote_stream,
                                    65536,
                                    65536,
                                )
                                .await;
                            }
                        });
                    }
                } else {
                    let mut remote_stream = engine.connect_token(&token).await?;
                    let (mut r_in, mut r_out) = tokio::io::split(&mut remote_stream);
                    let mut stdin = tokio::io::stdin();
                    let mut stdout = tokio::io::stdout();
                    let _ = tokio::try_join!(
                        tokio::io::copy(&mut stdin, &mut r_out),
                        tokio::io::copy(&mut r_in, &mut stdout),
                    );
                }
            }
        },
    }

    Ok(())
}
