#!/usr/bin/env bash
set -euo pipefail

# Replace with your VPS provider's routed /64 IPv6 subnet and primary interface
IPV6_SUBNET="2a01:4f8:c010:a1b2::/64"
WAN_IFACE="eth0"

# 1. Allow processes to bind to any IP address in the /64 block without assigning each to eth0
sysctl -w net.ipv6.ip_nonlocal_bind=1
sysctl -w net.ipv4.ip_nonlocal_bind=1

# 2. Enable BBR congestion control and high-throughput socket buffers
sysctl -w net.core.default_qdisc=fq
sysctl -w net.ipv4.tcp_congestion_control=bbr
sysctl -w net.core.rmem_max=16777216
sysctl -w net.core.wmem_max=16777216

# 3. Route the entire /64 subnet to local loopback (AnyIP trick) so the Linux kernel
# accepts return packets for any synthesized /128 address inside the /64 block
ip -6 route replace local "${IPV6_SUBNET}" dev lo

# 4. If your VPS provider does not route the /64 via BGP/gateway directly and requires NDP,
# enable NDP proxy or run `ndppd` for the /64 block on WAN_IFACE:
sysctl -w "net.ipv6.conf.${WAN_IFACE}.proxy_ndp=1"

echo "[+] Host kernel configured for AnyIP /64 static binding and BBR."
