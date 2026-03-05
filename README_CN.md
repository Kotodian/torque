# Torque

基于 eBPF 的高性能端口转发器。在 Linux 网络栈最早期执行 DNAT 和反向 NAT，以极低的 CPU 开销实现接近线速的转发性能。

## 特性

- **双工作模式**：单接口 XDP 模式和双接口 TC BPF 重定向模式
- **自动反向 NAT**：基于 LRU 的连接跟踪，自动恢复返回流量的源地址
- **TCP & UDP**：支持单独转发或同时转发两种协议
- **逐规则统计**：无锁的 per-CPU 计数器，支持周期性统计上报
- **灵活配置**：支持 TOML 配置文件和命令行规则
- **XDP 模式自动降级**：依次尝试 driver -> native -> SKB 模式

## 架构

```
                    ┌──────────────────────────────────┐
                    │        torque（用户态）            │
                    │  ┌─────────┐  ┌───────────────┐  │
                    │  │  CLI /  │  │  eBPF 加载器  │  │
                    │  │  配置   │  │  (aya)        │  │
                    │  └────┬────┘  └───────┬───────┘  │
                    └───────┼───────────────┼──────────┘
                            │    BPF maps   │
                    ┌───────┼───────────────┼──────────┐
                    │       ▼               ▼          │
                    │  ┌─────────────────────────────┐ │
                    │  │   torque-xdp（eBPF/XDP）     │ │
                    │  │   torque-tc （eBPF/TC）      │ │
                    │  │                             │ │
                    │  │  FORWARD_RULES  (HashMap)   │ │
                    │  │  NAT_TABLE   (LruHashMap)   │ │
                    │  │  RULE_STATS  (PerCpuHash)   │ │
                    │  │  PEER_IFINDEX (HashMap)     │ │
                    │  └─────────────────────────────┘ │
                    │            Linux 内核             │
                    └──────────────────────────────────┘
```

### 单接口模式（XDP）

默认模式。在单个网络接口上挂载 XDP 程序，使用 `XDP_TX` 将重写后的数据包从同一网卡弹回。

```
客户端 ──► [eth0: XDP DNAT] ──XDP_TX──► 服务端（同一 L2 网段）
服务端 ──► [eth0: XDP 反向 NAT] ──XDP_TX──► 客户端
```

**数据包处理流程：**

1. 数据包到达网卡 -> XDP 钩子在 `sk_buff` 分配之前触发
2. 解析 ETH -> IPv4 -> TCP/UDP 头部
3. **正向路径**：在 `FORWARD_RULES` 中查找 `(目标地址, 目标端口, 协议)`。匹配则重写目标 IP/端口，更新校验和（RFC 1624），交换 MAC 地址，插入反向 NAT 条目，返回 `XDP_TX`
4. **反向路径**：在 `NAT_TABLE` 中查找 `(源地址, 源端口, 目标地址, 目标端口, 协议)`。匹配则恢复原始源地址/端口，交换 MAC，返回 `XDP_TX`
5. 无匹配 -> `XDP_PASS`（交由内核正常处理）

### 双接口重定向模式（TC BPF）

通过 `--redirect-iface` 启用。在两个接口上挂载 TC 分类器，使用 `bpf_redirect_neigh()` 进行跨接口转发。该方式保留 GSO/TSO 以获得最大 TCP 吞吐量，并完全绕过 netfilter。

```
[ns_client 10.0.0.1]                                    [ns_server 10.0.1.1]
        │                                                        │
     veth_c                                                   veth_s
        │                                                        │
     veth_ch ──── TC DNAT + bpf_redirect_neigh() ────► veth_sh
     veth_ch ◄── TC 反向 NAT + bpf_redirect_neigh() ── veth_sh
```

**为什么重定向模式使用 TC BPF 而非 XDP？**

| 方案 | TCP 吞吐 | 局限 |
|---|---|---|
| XDP + `XDP_TX` | 仅限单接口 | 无法跨接口转发 |
| XDP + `XDP_REDIRECT` | SKB 模式约 8 Gbps | 通用 XDP 禁用 GSO/TSO |
| XDP + `XDP_PASS` + 内核路由 | 约 58 Gbps | 需要经过完整 netfilter/路由栈 |
| **TC + `bpf_redirect_neigh()`** | **约 90 Gbps** | **最优：保留 GSO，绕过 netfilter** |

## 项目结构

```
torque/
├── Cargo.toml              # 工作空间定义
├── config.example.toml     # TOML 配置示例
├── bench.sh                # iperf3 性能测试脚本
├── torque-common/          # 共享类型（no_std, #[repr(C)]）
│   └── src/lib.rs          # ForwardKey, ForwardTarget, NatKey, NatValue, 校验和函数
├── torque-ebpf/            # eBPF 内核程序（XDP + TC）
│   └── src/main.rs         # 数据包解析、DNAT、反向 NAT、统计
└── torque/                 # 用户态控制面
    ├── src/
    │   ├── main.rs         # CLI 入口（clap + tokio）
    │   ├── config.rs       # TOML + CLI 规则解析
    │   ├── loader.rs       # eBPF 加载、XDP/TC 挂载
    │   └── stats.rs        # Per-CPU 统计聚合
    └── tests/
        └── e2e.rs          # 端到端测试（veth + 网络命名空间）
```

## 环境要求

- Linux 内核 >= 5.4（XDP 支持），>= 5.10（TC 重定向模式）
- Rust nightly（用于 eBPF 目标 `bpfel-unknown-none`）
- Root 权限（eBPF + XDP/TC 挂载）
- `bpf-linker`（编译 eBPF 程序）

## 安装

```bash
# 安装 bpf-linker
cargo install bpf-linker

# 克隆并构建
git clone https://github.com/Kotodian/torque.git
cd torque
cargo build --release
```

编译产物位于 `target/release/torque`。

## 使用方法

### 单接口模式

```bash
# 将 8080 端口 TCP 流量转发到 10.0.0.2:80
sudo torque --iface eth0 --rule "8080:10.0.0.2:80/tcp"

# 指定绑定地址
sudo torque --iface eth0 --rule "192.168.1.1:8080:10.0.0.2:80/tcp"

# 同时转发 TCP 和 UDP
sudo torque --iface eth0 --rule "53:10.0.0.3:53/both"

# 多条规则
sudo torque --iface eth0 \
  --rule "8080:10.0.0.2:80/tcp" \
  --rule "53:10.0.0.3:53/both"

# 启用周期性统计（每 5 秒）
sudo torque --iface eth0 --rule "8080:10.0.0.2:80/tcp" --stats-interval 5

# 强制使用 SKB（通用）模式
sudo torque --iface eth0 --skb-mode --rule "8080:10.0.0.2:80/udp"
```

### 双接口重定向模式

```bash
# 使用 TC BPF 在两个接口之间转发
# 到达 eth0 的数据包经 DNAT 后重定向到 eth1
sudo torque --iface eth0 --redirect-iface eth1 \
  --rule "8080:10.0.1.1:80/both"
```

### 规则格式

```
bind_port:target_addr:target_port/protocol
bind_addr:bind_port:target_addr:target_port/protocol
```

- `bind_addr`：可选。匹配的 IPv4 地址，省略表示通配（任意目标地址）。
- `bind_port`：匹配入站数据包的端口。
- `target_addr`：转发目标的 IPv4 地址。
- `target_port`：转发目标的端口。
- `protocol`：`tcp`、`udp` 或 `both`。省略时默认为 `tcp`。

### TOML 配置文件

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

命令行规则和配置文件规则可以混合使用。

### XDP 模式（单接口）

| 模式 | 参数 | 说明 |
|------|------|------|
| Driver | （默认优先尝试） | 最高性能，需要网卡驱动支持 |
| Native | （降级选项） | 内核原生 XDP |
| SKB | `--skb-mode` | 通用模式，兼容所有接口（包括 veth） |

不指定 `--skb-mode` 时，torque 会自动依次尝试 driver -> native -> SKB 模式，使用第一个成功的模式。

> **注意**：在 veth 对上，driver/native 模式可以成功挂载，但 `XDP_TX` 在运行时会静默失败，因为对端 veth 缺少 XDP NAPI 资源。veth 环境请使用 `--skb-mode`。

## 性能测试

iperf3 测试结果（10 秒，veth 对，双命名空间拓扑，20 核，内核 6.14）：

| 方案 | TCP 吞吐量 | UDP 吞吐量 | UDP 丢包率 |
|---|---|---|---|
| iptables DNAT + MASQUERADE | 71.2 Gbps | 5.25 Gbps | 0.005% |
| Realm（用户态代理） | 88.9 Gbps | 5.63 Gbps | 39% |
| **Torque（TC BPF 重定向）** | **89.5 Gbps** | **9.60 Gbps** | **0%** |

关键结论：

- **TCP**：Torque 达到 **89.5 Gbps**，超越 Realm（88.9 Gbps）和 iptables（71.2 Gbps）。TC BPF 配合 `bpf_redirect_neigh()` 保留 GSO/TSO 的同时完全绕过 netfilter 和 conntrack 栈。
- **UDP**：Torque 以 **0% 丢包率交付 9.60 Gbps**，而 Realm 仅交付 5.63 Gbps 且丢包率高达 39%。eBPF 处理数据包无需用户态代理在高负载下导致丢包的开销。
- 在真实网卡上使用 native XDP/driver 模式，吞吐量会显著更高。

## 测试

```bash
# 单元测试（无需 root）
cargo test -p torque -p torque-common

# 端到端测试（需要 root，会创建 veth 对和网络命名空间）
sudo -E cargo test -p torque --test e2e -- --ignored --test-threads=1
```

## 许可证

MIT
