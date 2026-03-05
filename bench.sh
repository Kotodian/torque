#!/usr/bin/env bash
set -euo pipefail

# ── Benchmark: Torque (XDP SKB) vs Realm vs iptables ─────────────────
#
# Topology (single veth pair):
#   [namespace]                         [host]
#   10.0.0.1 (client)                   10.0.0.254 (gateway / XDP)
#   10.0.0.2 (server)  <── veth ──>
#
# For bidirectional TCP to work with XDP_TX, return traffic (server->client)
# must be forced through the gateway using policy routing + iptables mangle.
# Without this, server replies stay local in the namespace and XDP never
# sees them for reverse NAT.

TORQUE_BIN="$(pwd)/target/release/torque"
REALM_BIN="/usr/local/bin/realm"
DURATION=10

NS="bench_ns"
CLIENT_IP="10.0.0.1"
SERVER_IP="10.0.0.2"
GATEWAY_IP="10.0.0.254"
VETH_XDP="veth_bx"
VETH_PEER="veth_bp"
SERVER_PORT=5201
FWD_PORT=8080

# Two-namespace redirect topology
NS_CLIENT="bench_cli"
NS_SERVER="bench_srv"
VETH_CH="veth_ch"     # host-side, facing client namespace
VETH_C="veth_c"       # client namespace side
VETH_SH="veth_sh"     # host-side, facing server namespace
VETH_S="veth_s"       # server namespace side
CLIENT_IP_R="10.0.0.1"
SERVER_IP_R="10.0.1.1"
GW_CLIENT_IP="10.0.0.254"
GW_SERVER_IP="10.0.1.254"

cleanup() {
    pkill -f "iperf3.*bench" 2>/dev/null || true
    pkill -f "torque.*veth" 2>/dev/null || true
    pkill -f "realm.*bench" 2>/dev/null || true
    sleep 0.3
    ip netns del "$NS" 2>/dev/null || true
    ip netns del "$NS_CLIENT" 2>/dev/null || true
    ip netns del "$NS_SERVER" 2>/dev/null || true
    ip link del "$VETH_XDP" 2>/dev/null || true
    ip link del "$VETH_CH" 2>/dev/null || true
    ip link del "$VETH_SH" 2>/dev/null || true
    iptables -t nat -F 2>/dev/null || true
    iptables -t raw -F 2>/dev/null || true
}

setup_base() {
    echo "[*] Setting up namespace and veth pair..."
    cleanup

    ip netns add "$NS"
    ip link add "$VETH_XDP" type veth peer name "$VETH_PEER"
    ip link set "$VETH_PEER" netns "$NS"

    ip addr add "${GATEWAY_IP}/24" dev "$VETH_XDP"
    ip link set "$VETH_XDP" up

    ip netns exec "$NS" ip addr add "${CLIENT_IP}/24" dev "$VETH_PEER"
    ip netns exec "$NS" ip addr add "${SERVER_IP}/24" dev "$VETH_PEER"
    ip netns exec "$NS" ip link set "$VETH_PEER" up
    ip netns exec "$NS" ip link set lo up

    ip netns exec "$NS" sysctl -qw "net.ipv4.conf.${VETH_PEER}.accept_local=1"
    ip netns exec "$NS" sysctl -qw "net.ipv4.conf.${VETH_PEER}.rp_filter=0"
    ip netns exec "$NS" sysctl -qw "net.ipv4.conf.all.rp_filter=0"
    sysctl -qw net.ipv4.ip_forward=1

    ip netns exec "$NS" ping -c1 -W2 "$GATEWAY_IP" >/dev/null 2>&1 || true
}

# Force return traffic (server->client) through gateway so XDP can reverse-NAT.
# Without this, both IPs are local in the namespace and replies never leave.
enable_return_path_routing() {
    ip netns exec "$NS" iptables -t raw -A PREROUTING -j NOTRACK
    ip netns exec "$NS" iptables -t raw -A OUTPUT -j NOTRACK
    ip netns exec "$NS" iptables -t mangle -A OUTPUT \
        -s "$SERVER_IP" -d "$CLIENT_IP" -j MARK --set-mark 100
    ip netns exec "$NS" ip rule del table local priority 0
    ip netns exec "$NS" ip rule add fwmark 100 lookup 100 priority 0
    ip netns exec "$NS" ip rule add lookup local priority 1
    ip netns exec "$NS" ip route add "${CLIENT_IP}/32" via "$GATEWAY_IP" table 100
}

disable_return_path_routing() {
    ip netns exec "$NS" iptables -t raw -F 2>/dev/null || true
    ip netns exec "$NS" iptables -t mangle -F 2>/dev/null || true
    ip netns exec "$NS" ip rule del fwmark 100 lookup 100 priority 0 2>/dev/null || true
    ip netns exec "$NS" ip rule del lookup local priority 1 2>/dev/null || true
    ip netns exec "$NS" ip rule add lookup local priority 0 2>/dev/null || true
    ip netns exec "$NS" ip route del "${CLIENT_IP}/32" table 100 2>/dev/null || true
}

start_iperf_server() {
    ip netns exec "$NS" iperf3 -s -B "$SERVER_IP" -p "$SERVER_PORT" \
        -D --pidfile /tmp/bench_iperf.pid
    sleep 0.5
}

stop_iperf_server() {
    kill "$(cat /tmp/bench_iperf.pid 2>/dev/null)" 2>/dev/null || true
    rm -f /tmp/bench_iperf.pid
    sleep 0.3
}

run_tcp() {
    local label="$1"
    local dst_ip="$2"
    local dst_port="$3"
    echo "  ── TCP ($label) ──"
    ip netns exec "$NS" iperf3 \
        -c "$dst_ip" -p "$dst_port" -B "$CLIENT_IP" \
        -t "$DURATION" --forceflush 2>&1 | tail -3
}

run_udp() {
    local label="$1"
    local dst_ip="$2"
    local dst_port="$3"
    local bw="${4:-10G}"
    echo "  ── UDP ($label, target ${bw}) ──"
    ip netns exec "$NS" iperf3 \
        -c "$dst_ip" -p "$dst_port" -B "$CLIENT_IP" \
        -u -b "$bw" -t "$DURATION" --forceflush 2>&1 | tail -4
}

# ── Baseline: iptables DNAT ──────────────────────────────────────────

bench_iptables() {
    echo ""
    echo "=========================================="
    echo " IPTABLES DNAT + MASQUERADE"
    echo "=========================================="
    start_iperf_server

    iptables -t nat -A PREROUTING -i "$VETH_XDP" -p tcp --dport "$FWD_PORT" \
        -j DNAT --to-destination "${SERVER_IP}:${SERVER_PORT}"
    iptables -t nat -A PREROUTING -i "$VETH_XDP" -p udp --dport "$FWD_PORT" \
        -j DNAT --to-destination "${SERVER_IP}:${SERVER_PORT}"
    iptables -t nat -A POSTROUTING -s 10.0.0.0/24 -j MASQUERADE
    sleep 0.3

    run_tcp "iptables" "$GATEWAY_IP" "$FWD_PORT"
    echo ""
    run_udp "iptables" "$GATEWAY_IP" "$FWD_PORT" "10G"

    iptables -t nat -F
    stop_iperf_server
}

# ── Realm ─────────────────────────────────────────────────────────────

bench_realm() {
    echo ""
    echo "=========================================="
    echo " REALM (userspace proxy)"
    echo "=========================================="
    start_iperf_server

    cat > /tmp/bench_realm.toml <<EOF
[network]
no_tcp = false
use_udp = true

[[endpoints]]
listen = "${GATEWAY_IP}:${FWD_PORT}"
remote = "${SERVER_IP}:${SERVER_PORT}"
EOF

    "$REALM_BIN" -c /tmp/bench_realm.toml &>/dev/null &
    REALM_PID=$!
    sleep 1

    run_tcp "realm" "$GATEWAY_IP" "$FWD_PORT"
    echo ""
    run_udp "realm" "$GATEWAY_IP" "$FWD_PORT" "10G"

    kill "$REALM_PID" 2>/dev/null || true
    wait "$REALM_PID" 2>/dev/null || true
    stop_iperf_server
}

# ── Torque (XDP SKB) ─────────────────────────────────────────────────

bench_torque() {
    echo ""
    echo "=========================================="
    echo " TORQUE (XDP SKB mode)"
    echo "=========================================="

    enable_return_path_routing
    start_iperf_server

    RUST_LOG=warn "$TORQUE_BIN" \
        --iface "$VETH_XDP" --skb-mode \
        --rule "${FWD_PORT}:${SERVER_IP}:${SERVER_PORT}/both" &
    TORQUE_PID=$!
    sleep 2

    run_tcp "torque XDP-SKB" "$GATEWAY_IP" "$FWD_PORT"
    echo ""
    run_udp "torque XDP-SKB" "$GATEWAY_IP" "$FWD_PORT" "10G"

    kill "$TORQUE_PID" 2>/dev/null || true
    wait "$TORQUE_PID" 2>/dev/null || true
    stop_iperf_server
    disable_return_path_routing
}

# ── Torque Redirect (two-namespace, no iptables) ─────────────────────

setup_redirect() {
    echo "[*] Setting up two-namespace redirect topology..."
    # Clean up single-namespace topology first (avoids IP/route conflicts on 10.0.0.0/24)
    ip netns del "$NS" 2>/dev/null || true
    ip link del "$VETH_XDP" 2>/dev/null || true
    # Clean up any prior redirect state
    ip netns del "$NS_CLIENT" 2>/dev/null || true
    ip netns del "$NS_SERVER" 2>/dev/null || true
    ip link del "$VETH_CH" 2>/dev/null || true
    ip link del "$VETH_SH" 2>/dev/null || true

    # Create namespaces
    ip netns add "$NS_CLIENT"
    ip netns add "$NS_SERVER"

    # Client veth pair
    ip link add "$VETH_CH" type veth peer name "$VETH_C"
    ip link set "$VETH_C" netns "$NS_CLIENT"
    ip addr add "${GW_CLIENT_IP}/24" dev "$VETH_CH"
    ip link set "$VETH_CH" up
    ip netns exec "$NS_CLIENT" ip addr add "${CLIENT_IP_R}/24" dev "$VETH_C"
    ip netns exec "$NS_CLIENT" ip link set "$VETH_C" up
    ip netns exec "$NS_CLIENT" ip link set lo up
    ip netns exec "$NS_CLIENT" ip route add default via "$GW_CLIENT_IP"

    # Server veth pair
    ip link add "$VETH_SH" type veth peer name "$VETH_S"
    ip link set "$VETH_S" netns "$NS_SERVER"
    ip addr add "${GW_SERVER_IP}/24" dev "$VETH_SH"
    ip link set "$VETH_SH" up
    ip netns exec "$NS_SERVER" ip addr add "${SERVER_IP_R}/24" dev "$VETH_S"
    ip netns exec "$NS_SERVER" ip link set "$VETH_S" up
    ip netns exec "$NS_SERVER" ip link set lo up
    ip netns exec "$NS_SERVER" ip route add default via "$GW_SERVER_IP"

    sysctl -qw net.ipv4.ip_forward=1

    # Disable reverse path filtering so the kernel doesn't drop packets with
    # source IPs from the other subnet (effective rp_filter = max(all, iface))
    sysctl -qw net.ipv4.conf.all.rp_filter=0
    sysctl -qw "net.ipv4.conf.${VETH_CH}.rp_filter=0"
    sysctl -qw "net.ipv4.conf.${VETH_SH}.rp_filter=0"

    # Accept packets with local source addresses on host-side interfaces.
    # XDP reverse-NATs return traffic: src becomes a LOCAL IP (e.g. 10.0.0.254
    # which is assigned to veth_ch) but the packet arrives on veth_sh.
    # Without accept_local=1, the kernel drops it as a "martian source".
    sysctl -qw "net.ipv4.conf.${VETH_CH}.accept_local=1"
    sysctl -qw "net.ipv4.conf.${VETH_SH}.accept_local=1"

    # Bypass conntrack on forwarded packets — avoids traversing Docker/tailscale
    # netfilter chains (DOCKER-CT, DOCKER-FORWARD, ts-forward) on every packet.
    iptables -t raw -A PREROUTING -i "$VETH_CH" -j NOTRACK
    iptables -t raw -A PREROUTING -i "$VETH_SH" -j NOTRACK

    # Warm up ARP on both sides (from namespace AND from host)
    ip netns exec "$NS_CLIENT" ping -c1 -W2 "$GW_CLIENT_IP" >/dev/null 2>&1 || true
    ip netns exec "$NS_SERVER" ping -c1 -W2 "$GW_SERVER_IP" >/dev/null 2>&1 || true
    ping -c1 -W2 "$CLIENT_IP_R" >/dev/null 2>&1 || true
    ping -c1 -W2 "$SERVER_IP_R" >/dev/null 2>&1 || true
    sleep 0.5
}

start_iperf_server_redirect() {
    ip netns exec "$NS_SERVER" iperf3 -s -B "$SERVER_IP_R" -p "$SERVER_PORT" \
        -D --pidfile /tmp/bench_iperf_redir.pid
    sleep 0.5
}

stop_iperf_server_redirect() {
    kill "$(cat /tmp/bench_iperf_redir.pid 2>/dev/null)" 2>/dev/null || true
    rm -f /tmp/bench_iperf_redir.pid
    sleep 0.3
}

run_tcp_redirect() {
    local label="$1"
    local dst_ip="$2"
    local dst_port="$3"
    echo "  ── TCP ($label) ──"
    ip netns exec "$NS_CLIENT" iperf3 \
        -c "$dst_ip" -p "$dst_port" -B "$CLIENT_IP_R" \
        -t "$DURATION" --forceflush 2>&1 | tail -3
}

run_udp_redirect() {
    local label="$1"
    local dst_ip="$2"
    local dst_port="$3"
    local bw="${4:-10G}"
    echo "  ── UDP ($label, target ${bw}) ──"
    ip netns exec "$NS_CLIENT" iperf3 \
        -c "$dst_ip" -p "$dst_port" -B "$CLIENT_IP_R" \
        -u -b "$bw" -t "$DURATION" --forceflush 2>&1 | tail -4
}

bench_torque_redirect() {
    echo ""
    echo "=========================================="
    echo " TORQUE (TC BPF REDIRECT, two-namespace)"
    echo "=========================================="

    setup_redirect
    start_iperf_server_redirect

    RUST_LOG=warn "$TORQUE_BIN" \
        --iface "$VETH_CH" --redirect-iface "$VETH_SH" --skb-mode \
        --rule "${FWD_PORT}:${SERVER_IP_R}:${SERVER_PORT}/both" &
    TORQUE_PID=$!
    sleep 2

    run_tcp_redirect "torque XDP-REDIRECT" "$GW_CLIENT_IP" "$FWD_PORT"
    echo ""
    run_udp_redirect "torque XDP-REDIRECT" "$GW_CLIENT_IP" "$FWD_PORT" "10G"

    kill "$TORQUE_PID" 2>/dev/null || true
    wait "$TORQUE_PID" 2>/dev/null || true
    stop_iperf_server_redirect
}

# ── Main ──────────────────────────────────────────────────────────────

trap cleanup EXIT

echo "============================================"
echo " Torque vs Realm — iperf3 Benchmark"
echo " Duration: ${DURATION}s per test"
echo " Kernel: $(uname -r)  CPUs: $(nproc)"
echo "============================================"

setup_base
bench_iptables
bench_realm
bench_torque
bench_torque_redirect

echo ""
echo "=========================================="
echo " DONE"
echo "=========================================="
