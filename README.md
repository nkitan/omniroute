# OmniRoute (`omniroute`)

**OmniRoute** is a high-performance, self-hosted static IP egress proxy, CGNAT reverse tunnel, and peer-to-peer (`tailcat`-style) mesh platform written in safe Rust.

It solves two core networking challenges on ultra-low-cost cloud VMs ($1–$3/mo VPS with a static IPv4 and a routed `/64` IPv6 subnet):
1. **Dedicated Static IP Egress (ZeroIP Mode):** Deterministic per-tenant and per-slot `/128` IPv6 address binding (via Linux `IP_FREEBIND` + AnyIP loopback routing) alongside static IPv4 binding, exposed over standard `HTTP CONNECT` and `SOCKS5` with zero-copy TLS `ClientHello` SNI allowlist inspection.
2. **Residential CGNAT Ingress & Serverless P2P (Tunnel & Omnicat Modes):** Unprivileged client daemon (`omniroute-client`) that establishes persistent multiplexed QUIC (`quinn`) or TCP+Noise (`Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`) tunnels for outbound egress, Rathole-style reverse port forwarding, and `oc1_` CBOR token P2P connections with embedded STUN discovery and automatic DERP-style relay fallback.

---

## Features

- **Static IP egress (ZeroIP mode)**: deterministic per-tenant/per-slot `/128` IPv6 binding via `IP_FREEBIND` + AnyIP `/64` loopback routing (plus static IPv4), exposed over HTTP CONNECT and SOCKS5.
- **CGNAT reverse tunnel**: unprivileged `omniroute-client` daemon with multiplexed QUIC (`quinn`, TLS 1.3) or Noise (`Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`) TCP transport, including Rathole-style reverse port forwarding.
- **Serverless P2P (Omnicat)**: `oc1_` CBOR-token peer connections with embedded STUN discovery, UDP hole punching, and DERP-style relay fallback (`omniroute-client cat listen` / `cat connect`).
- **Zero-copy TLS SNI guard**: inspects the `ClientHello` in memory (no TLS termination) and enforces the tenant domain allowlist before forwarding.
- **Hardened egress**: post-DNS SSRF blackhole filtering of private/loopback/link-local/CGNAT/ULA ranges, constant-time BLAKE3 keyed-hash authentication, and `#![forbid(unsafe_code)]` in every crate.
- **Hot reload**: edge tenant config and allowlists reload via `SIGHUP`/file watch without dropping active streams.

## System Topology

```text
+-----------------------------------------------------------------------------------+
| CLIENT SIDE (Laptop / Homelab Behind CGNAT / Dynamic ISP / Container)             |
|                                                                                   |
|   [Bot / Trading App / Browser / CLI]                                             |
|     | (127.0.0.1:8080 HTTP CONNECT or 127.0.0.1:1080 SOCKS5)                      |
|     v                                                                             |
|   +-----------------------------------------------------------------------------+ |
|   | omniroute-client (Userspace Daemon - No Root Required)                      | |
|   |  +-- Policy & Auth Engine                                                   | |
|   |  +-- Transport Multiplexer:                                                 | |
|   |       |-- Mode A: QUIC (Quinn TLS 1.3) Multiplexed Stream                   | |
|   |       |-- Mode B: Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s TCP Fallback        | |
|   |       +-- Mode C: Omnicat P2P Engine (STUN + Direct Hole Punch + Relay)     | |
|   +-----------------------------------------------------------------------------+ |
+---------|-------------------------------------------------------|-----------------+
          | Encrypted Tunnel (UDP 51820 or TCP 8443)              | Direct P2P / Relay
          v                                                       v
+-------------------------------------------------------+   +-----------------------+
| EDGE GATEWAY VPS (Static IPv4 + Routed /64 Static IPv6)|   | Remote Omnicat Peer   |
|                                                       |   | (`oc1_...` token)     |
|   +-------------------------------------------------+ |   +-----------------------+
|   | omniroute-edge (Rust High-Throughput Daemon)    | |
|   |  1. Auth & Rate-Limiter (Keyed BLAKE3 + subtle) | |
|   |  2. Zero-Copy TLS SNI & Domain Allowlist Guard  | |
|   |  3. Egress Socket Binder (`IP_FREEBIND` +       | |
|   |     `ip_nonlocal_bind` -> Assigned Static IP)   | |
|   |  4. Embedded RFC 5389 STUN + DERP-Style Relay   | |
|   +-------------------------------------------------+ |
+-------------------------|-----------------------------+
                          | Outbound Egress (Fixed Static IPv4 or Dedicated /128 IPv6)
                          v
             [Target API / Broker / Internet]
```

---

## Workspace Crates

| Crate | Path | Description |
| :--- | :--- | :--- |
| **`omni-core`** | `crates/omni-core` | Core trait boundaries (`AsyncStream`, `Authenticator`, `EgressDialer`, `PeerTransport`), `oc1_` CBOR token codec, constant-time `BLAKE3` auth, and TOML config schemas. |
| **`omni-egress`** | `crates/omni-egress` | Deterministic `BLAKE3` `/64` $\to$ `/128` IPv6 synthesizer, `socket2` `IP_FREEBIND` outbound dialer, `hickory-resolver` DNS lookup, and post-resolution SSRF blackhole filter. |
| **`omni-proxy`** | `crates/omni-proxy` | `HTTP CONNECT` and RFC 1928/1929 `SOCKS5` servers, zero-copy TLS `ClientHello` SNI inspector, domain allowlist matcher, and zero-log Prometheus metrics. |
| **`omni-tunnel`** | `crates/omni-tunnel` | Multiplexed `quinn` QUIC transport, `snow` (`Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s`) framed stream fallback, and CGNAT reverse port forwarding. |
| **`omni-p2p`** | `crates/omni-p2p` | Embedded RFC 5389 STUN server/client, UDP hole-punching, DERP-style encrypted stream relay, and optional `tailcat-sidecar` feature flag. |
| **`omni-edge-server`** | `crates/omni-edge-server` | `omniroute-edge` binary running on the static IP VPS with `notify` + `SIGHUP` hot-reload support. |
| **`omni-client`** | `crates/omni-client` | `omniroute-client` binary providing local proxy listeners, CGNAT port forwarding, and `cat listen` / `cat connect` P2P commands. |

---

## Project Structure

```text
omniroute/
├── Cargo.toml               # Workspace root (omniroute + 7 crates below) and shared deps
├── crates/
│   ├── omni-core/           # Traits, oc1_ token codec, BLAKE3 auth, TOML config schemas
│   ├── omni-egress/         # /64 -> /128 IPv6 synthesis, IP_FREEBIND dialer, DNS + SSRF filter
│   ├── omni-proxy/          # HTTP CONNECT / SOCKS5 servers, TLS SNI inspector, allowlist, metrics
│   ├── omni-tunnel/         # QUIC (quinn) + Noise transports, CGNAT reverse forwarding
│   ├── omni-p2p/            # STUN, hole punching, DERP-style relay (Omnicat)
│   ├── omni-edge-server/    # `omniroute-edge` binary (edge VPS daemon, hot reload)
│   └── omni-client/         # `omniroute-client` binary (daemon + cat listen/connect)
├── deploy/                  # edge/client example TOMLs, setup-ipv6-anyip.sh, sysctl, container unit
├── docs/ARCHITECTURE.md     # Design/architecture notes
└── tests/integration_e2e.rs # End-to-end tests (CONNECT+IPv6+SNI, QUIC tunnel, Omnicat P2P)
```

## Quick Start

### 1. Provision the Edge VPS Kernel (`/64` AnyIP + BBR)

On your Linux VPS with a routed `/64` IPv6 block, run [`deploy/setup-ipv6-anyip.sh`](deploy/setup-ipv6-anyip.sh):

```bash
sudo IPV6_SUBNET="2a01:4f8:c010:a1b2::/64" WAN_IFACE="eth0" ./deploy/setup-ipv6-anyip.sh
```

This enables `net.ipv6.ip_nonlocal_bind=1`, routes the `/64` subnet to `lo` (AnyIP trick), and configures TCP BBR congestion control.

### 2. Build the Workspace

Requires a C toolchain plus CMake and Clang (for `aws-lc-sys`, the rustls
crypto backend), e.g. on Debian/Ubuntu: `apt install cmake clang build-essential`.

```bash
cargo build --release --workspace
```

### 3. Run the Edge Server (`omniroute-edge`)

Copy [`deploy/edge.example.toml`](deploy/edge.example.toml) to `edge.toml`, customize your `/64` subnet and tenant tokens, and start the daemon:

```bash
./target/release/omniroute-edge --config edge.toml
```

Reload tenant configurations and domain allowlists at any time without dropping active streams via `SIGHUP` or file modification:

```bash
kill -HUP $(pidof omniroute-edge)
```

### 4. Use ZeroIP Static Egress Mode (`HTTP CONNECT` & `SOCKS5`)

Connect directly with `curl`, trading bots, or any HTTP/SOCKS5 client:

```bash
# Standard HTTP CONNECT with Basic Auth
curl -x http://zerodha-bot:replace-with-strong-token-1@edge.example.com:8080 https://api.kite.trade

# Select a deterministic secondary static /128 IPv6 slot via X-Omni-IP-Slot
curl -x http://zerodha-bot:replace-with-strong-token-1@edge.example.com:8080 \
     --proxy-header "X-Omni-IP-Slot: 2" \
     https://api.kite.trade

# SOCKS5 with RFC 1929 Username/Password (supports tenant_id#slot syntax)
curl -x socks5h://zerodha-bot#2:replace-with-strong-token-1@edge.example.com:1080 https://api.kite.trade
```

### 5. Run the Unprivileged Client Tunnel (`omniroute-client`)

Copy [`deploy/client.example.toml`](deploy/client.example.toml) to `client.toml` and start the local daemon:

```bash
./target/release/omniroute-client daemon --config client.toml
```

### 6. Serverless P2P Streams (`omniroute-client cat`)

Expose a local port (e.g., SSH on port 22) over an end-to-end Noise-encrypted P2P stream with STUN discovery and automatic relay fallback:

```bash
# On the listening machine:
./target/release/omniroute-client cat listen --port 22 --stun edge.example.com:3478 --relay edge.example.com:9443
# Outputs: oc1_...

# On the connecting machine:
./target/release/omniroute-client cat connect oc1_... --listen-port 2222
ssh -p 2222 user@127.0.0.1
```

---

## Security & Hardening Controls

- **`#![forbid(unsafe_code)]` Across Every Crate:** All crates use 100% safe Rust, leveraging `socket2::Socket::set_freebind_v6(true)` / `set_freebind_v4(true)` for non-local IP binding.
- **Post-Resolution SSRF Blackhole:** `omni-egress` verifies all DNS-resolved A/AAAA records before `connect()`, blocking RFC 1918 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), loopback (`127.0.0.0/8`, `::1`), link-local (`169.254.0.0/16`, `fe80::/10`), CGNAT (`100.64.0.0/10`), IPv6 ULA (`fc00::/7`), and IPv4-mapped IPv6 addresses (`::ffff:...`).
- **Zero-Knowledge TLS SNI Guard:** Inspects the initial TLS `ClientHello` record (`<= 1024` bytes) in memory without terminating TLS, ensuring the SNI matches the `CONNECT` host and passes the tenant's domain allowlist before forwarding bytes to the upstream socket.
- **Constant-Time Authentication:** Secret token MAC tags are computed with `blake3::keyed_hash` and compared in constant time via `subtle::ConstantTimeEq`.

---

## Testing & Verification

```bash
cargo clippy --all-targets -- -D warnings
cargo test --workspace
```

---

## License

Dual-licensed under [MIT](LICENSE) or [Apache-2.0](LICENSE-APACHE), at your option.
