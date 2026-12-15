# OmniRoute Architectural Specification

## 1. Hexagonal Trait Boundaries (`omni-core`)

OmniRoute decouples authentication, outbound socket binding, proxy protocol parsing, and encrypted transport multiplexing through four core traits in [`crates/omni-core/src/traits.rs`](crates/omni-core/src/traits.rs):

- **`AsyncStream`**: Blanket trait over `AsyncRead + AsyncWrite + Unpin + Send + Sync + 'static`, allowing transparent composition of raw TCP sockets, QUIC bidirectional streams (`QuicBiStream`), and length-framed `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` streams (`NoiseFramedStream`).
- **`Authenticator`**: Validates `Proxy-Authorization: Basic ...` or `X-Omni-Token` headers in constant time using `blake3::keyed_hash` and `subtle::ConstantTimeEq`, returning a `TenantContext` with optional `X-Omni-IP-Slot` IPv6 address derivation.
- **`EgressDialer`**: Resolves target hostnames, enforces post-resolution SSRF blackhole rules, binds the local outbound socket to the tenant's dedicated `/128` IPv6 or `/32` IPv4 address, and connects to the upstream target.
- **`PeerTransport`**: Generates and consumes CBOR-encoded `oc1_` address tokens (`OmnicatToken`) to establish end-to-end encrypted P2P or DERP-relayed streams.

---

## 2. Deterministic `/64` $\to$ `/128` IPv6 Synthesis (`omni-egress`)

Given a VPS provider's routed `/64` prefix $P_{64}$ (first 8 octets), a 32-byte server secret $K$, and a tenant identifier $T$ (or slotted key `"{tenant_id}-slot-{slot}"`):

1. Compute $H = \text{BLAKE3\_keyed\_hash}(K, T)$.
2. Construct a 128-bit IPv6 address where the high 64 bits are $P_{64}[0..8]$ and the low 64 bits (Interface Identifier) are $H[0..8]$.
3. Clear the EUI-64 universal/local bit (`octets[8] &= !0x02`) to mark the IID as locally administered.
4. Bind the outbound `socket2::Socket` with `set_freebind_v6(true)` (`IP_FREEBIND`) and `ip -6 route replace local <prefix>::/64 dev lo` on the Linux host so the kernel accepts return traffic for all $2^{64}$ addresses without assigning individual `/128` addresses to the NIC.

---

## 3. Zero-Copy TLS `ClientHello` SNI Guard (`omni-proxy`)

To enforce domain allowlists (e.g., `*.zerodha.com`, `api.dhan.co`) without breaking end-to-end TLS encryption or installing a custom root CA:

1. Upon receiving `CONNECT host:port HTTP/1.1` (or a `SOCKS5` `CONNECT` request), `omni-proxy` first checks `host` against `tenant.allowed_domains` and dials the bound outbound socket.
2. After returning `200 Connection Established`, `inspect_and_splice` reads the initial client packet (up to 1024 bytes).
3. If the packet begins with a TLS Handshake record (`0x16 0x03 ...`) and `ClientHello` (`0x01`), `inspect_tls_client_hello_sni` parses the `server_name` (`0x0000`) extension using bounds-checked slice indexing:
   - Verifies that the extracted SNI hostname passes `tenant.is_domain_allowed(sni_host)`.
   - Verifies that if `CONNECT` specified a domain name, the TLS SNI matches the `CONNECT` host header (preventing host-header spoofing).
   - If domain lock is active (`!tenant.allow_any_domain`) and a TLS `ClientHello` omits the SNI extension, the connection is terminated before any client bytes reach the upstream target.
4. Once verified, the initial buffer is flushed and the streams are spliced via `tokio::io::copy_bidirectional_with_sizes(..., 65536, 65536)`.

---

## 4. Multiplexed QUIC + Noise Tunnel & CGNAT Port Forwarding (`omni-tunnel`)

- **QUIC Transport (`quinn`)**: Avoids TCP-over-TCP head-of-line blocking and multiplexes outbound egress (`CMD_EGRESS = 0x01`) and inbound reverse port-forward registrations (`CMD_REGISTER_PORT_FORWARD = 0x02`) over a single UDP connection.
- **Noise TCP Fallback (`snow`)**: Uses `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` with 2-byte big-endian length framing (`NoiseFramedStream`) to traverse corporate firewalls that block UDP.

---

## 5. Tailcat-Compatible P2P & DERP Relay (`omni-p2p`)

- **Address Token (`oc1_`)**: Serializes `OmnicatToken { pubkey: [u8; 32], relay_url: String, stun_addrs: Vec<SocketAddr>, ephemeral: bool }` using `ciborium` (CBOR) and `data-encoding` (`BASE64URL_NOPAD`).
- **STUN Discovery**: `crates/omni-p2p/src/stun.rs` implements RFC 5389 Binding Request (`0x0001`) and Binding Response (`0x0101`) with `XOR-MAPPED-ADDRESS` (`0x0020`) for IPv4 and IPv6 reflexive address discovery.
- **Direct + Relay Fallback**: `OmnicatEngine` attempts direct P2P connectivity across discovered candidate endpoints and seamlessly falls back to `OmniRelayServer`, performing an end-to-end `Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s` handshake verified against the token's `pubkey` so the relay server never sees plaintext traffic.
