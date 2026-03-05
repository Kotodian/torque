# Torque

eBPF-based high-performance port forwarder for Linux. Performs DNAT and reverse NAT at the earliest point in the networking stack, achieving near-line-rate forwarding with minimal CPU overhead.

## Features

- **Two operating modes**: XDP for single-interface, TC BPF for two-interface forwarding
- **Automatic reverse NAT**: LRU-based connection tracking restores source on return traffic
- **TCP & UDP**: Forward either protocol or both simultaneously
- **Per-rule statistics**: Lock-free per-CPU counters with optional periodic reporting
- **Flexible configuration**: TOML config file and/or CLI rule strings
- **XDP mode fallback**: Automatically tries driver -> native -> SKB mode

## Architecture

```
                    ┌──────────────────────────────────┐
                    │         torque (userspace)        │
                    │  ┌─────────┐  ┌───────────────┐  │
                    │  │  CLI /  │  │  eBPF loader  │  │
                    │  │  Config │  │  (aya)        │  │
                    │  └────┬────┘  └───────┬───────┘  │
                    └───────┼───────────────┼──────────┘
                            │    BPF maps   │
                    ┌───────┼───────────────┼──────────┐
                    │       ▼               ▼          │
                    │  ┌─────────────────────────────┐ │
                    │  │    torque-xdp (eBPF/XDP)    │ │
                    │  │    torque-tc  (eBPF/TC)     │ │
                    │  │                             │ │
                    │  │  FORWARD_RULES  (HashMap)   │ │
                    │  │  NAT_TABLE   (LruHashMap)   │ │
                    │  │  RULE_STATS  (PerCpuHash)   │ │
                    │  │  PEER_IFINDEX (HashMap)     │ │
                    │  └─────────────────────────────┘ │
                    │            Linux Kernel           │
                    └──────────────────────────────────┘
```

### Single-Interface Mode (XDP)

Default mode. Attaches an XDP program to one interface and uses `XDP_TX` to bounce rewritten packets back on the same NIC.

```
Client ──► [eth0: XDP DNAT] ──XDP_TX──► Server (same L2 segment)
Server ──► [eth0: XDP reverse NAT] ──XDP_TX──► Client
```

**Packet flow:**

1. Packet arrives at NIC -> XDP hook fires before `sk_buff` allocation
2. Parse ETH -> IPv4 -> TCP/UDP headers
3. **Forward path**: Look up `(dst_addr, dst_port, protocol)` in `FORWARD_RULES`. If matched, rewrite dst IP/port, update checksums (RFC 1624), swap MACs, insert reverse NAT entry, return `XDP_TX`
4. **Reverse path**: Look up `(src_addr, src_port, dst_addr, dst_port, protocol)` in `NAT_TABLE`. If matched, restore original source, swap MACs, return `XDP_TX`
5. No match -> `XDP_PASS` (normal kernel processing)

### Two-Interface Redirect Mode (TC BPF)

Enabled with `--redirect-iface`. Attaches TC classifiers to two interfaces and uses `bpf_redirect_neigh()` for cross-interface forwarding. This preserves GSO/TSO for full TCP throughput and bypasses netfilter entirely.

```
[ns_client 10.0.0.1]                                    [ns_server 10.0.1.1]
        │                                                        │
     veth_c                                                   veth_s
        │                                                        │
     veth_ch ──── TC DNAT + bpf_redirect_neigh() ────► veth_sh
     veth_ch ◄── TC reverse NAT + bpf_redirect_neigh() ── veth_sh
```

**Why TC BPF instead of XDP for redirect?**

| Approach | TCP | Limitation |
|---|---|---|
| XDP + `XDP_TX` | Single-interface only | Can't forward between interfaces |
| XDP + `XDP_REDIRECT` | ~8 Gbps in SKB mode | Generic XDP disables GSO/TSO |
| XDP + `XDP_PASS` + kernel routing | ~58 Gbps | Full netfilter/routing overhead |
| **TC + `bpf_redirect_neigh()`** | **~90 Gbps** | **Best: preserves GSO, bypasses netfilter** |

## Project Structure

```
torque/
├── Cargo.toml              # Workspace definition
├── config.example.toml     # Example TOML config
├── bench.sh                # iperf3 benchmark script
├── torque-common/          # Shared types (no_std, #[repr(C)])
│   └── src/lib.rs          # ForwardKey, ForwardTarget, NatKey, NatValue, checksums
├── torque-ebpf/            # eBPF kernel programs (XDP + TC)
│   └── src/main.rs         # Packet parsing, DNAT, reverse NAT, stats
└── torque/                 # Userspace control plane
    ├── src/
    │   ├── main.rs         # CLI entry point (clap + tokio)
    │   ├── config.rs       # TOML + CLI rule parsing
    │   ├── loader.rs       # eBPF loading, XDP/TC attachment
    │   └── stats.rs        # Per-CPU stats aggregation
    └── tests/
        └── e2e.rs          # End-to-end tests (veth + netns)
```

## Requirements

- Linux kernel >= 5.4 (XDP support), >= 5.10 for TC redirect mode
- Rust nightly (for eBPF target `bpfel-unknown-none`)
- Root privileges (eBPF + XDP/TC attachment)
- `bpf-linker` for compiling eBPF programs

## Installation

```bash
# Install bpf-linker
cargo install bpf-linker

# Clone and build
git clone https://github.com/Kotodian/torque.git
cd torque
cargo build --release
```

The binary is at `target/release/torque`.

## Usage

### Single-Interface Mode

```bash
# Forward port 8080 TCP to 10.0.0.2:80
sudo torque --iface eth0 --rule "8080:10.0.0.2:80/tcp"

# Forward with specific bind address
sudo torque --iface eth0 --rule "192.168.1.1:8080:10.0.0.2:80/tcp"

# Forward both TCP and UDP
sudo torque --iface eth0 --rule "53:10.0.0.3:53/both"

# Multiple rules
sudo torque --iface eth0 \
  --rule "8080:10.0.0.2:80/tcp" \
  --rule "53:10.0.0.3:53/both"

# With periodic stats
sudo torque --iface eth0 --rule "8080:10.0.0.2:80/tcp" --stats-interval 5

# Force SKB (generic) mode
sudo torque --iface eth0 --skb-mode --rule "8080:10.0.0.2:80/udp"
```

### Two-Interface Redirect Mode

```bash
# Forward between two interfaces using TC BPF
# Packets arriving on eth0 are DNAT'd and redirected to eth1
sudo torque --iface eth0 --redirect-iface eth1 \
  --rule "8080:10.0.1.1:80/both"
```

### Rule Format

```
bind_port:target_addr:target_port/protocol
bind_addr:bind_port:target_addr:target_port/protocol
```

- `bind_addr`: Optional. IPv4 address to match. Omit for wildcard (any destination).
- `bind_port`: Port to match on incoming packets.
- `target_addr`: IPv4 address to forward to.
- `target_port`: Port to forward to.
- `protocol`: `tcp`, `udp`, or `both`. Defaults to `tcp` if omitted.

### TOML Config

```toml
[[rules]]
bind_port = 8080
target_addr = "10.0.0.2"
target_port = 80
protocol = "tcp"

[[rules]]
bind_addr = "192.168.1.1"
bind_port = 53
target_addr = "10.0.0.3"
target_port = 53
protocol = "both"
```

```bash
sudo torque --iface eth0 --config rules.toml
```

CLI rules and config file rules can be combined.

### XDP Modes (Single-Interface)

| Mode | Flag | Description |
|------|------|-------------|
| Driver | (default, first try) | Highest performance, requires NIC driver support |
| Native | (fallback) | Kernel native XDP |
| SKB | `--skb-mode` | Generic mode, works on all interfaces including veth |

Without `--skb-mode`, torque automatically tries driver -> native -> SKB mode and uses the first that succeeds.

> **Note**: On veth pairs, driver/native modes attach successfully but `XDP_TX` silently fails at runtime because the peer veth lacks XDP NAPI resources. Use `--skb-mode` for veth environments.

## Benchmark

iperf3 results (10s, veth pair, two-namespace topology, 20-core, kernel 6.14):

| Method | TCP Throughput | UDP Throughput | UDP Loss |
|---|---|---|---|
| iptables DNAT + MASQUERADE | 71.2 Gbps | 5.25 Gbps | 0.005% |
| Realm (userspace proxy) | 88.9 Gbps | 5.63 Gbps | 39% |
| **Torque (TC BPF redirect)** | **89.5 Gbps** | **9.60 Gbps** | **0%** |

Key observations:

- **TCP**: Torque achieves **89.5 Gbps**, beating Realm (88.9 Gbps) and iptables (71.2 Gbps). TC BPF with `bpf_redirect_neigh()` preserves GSO/TSO while bypassing the entire netfilter and conntrack stack.
- **UDP**: Torque delivers **9.60 Gbps with 0% loss** vs Realm's 5.63 Gbps with 39% loss. eBPF processes packets without the overhead that causes userspace proxies to drop packets under load.
- On real NICs with native XDP/driver mode, throughput would be significantly higher.

## Testing

```bash
# Unit tests (no root required)
cargo test -p torque -p torque-common

# End-to-end tests (root required, creates veth pairs + network namespaces)
sudo -E cargo test -p torque --test e2e -- --ignored --test-threads=1
```

## License

MIT
