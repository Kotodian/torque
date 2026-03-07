//! eBPF program loading, map population, and XDP attachment.
//!
//! This module handles the lifecycle of the eBPF program:
//! 1. Load the cross-compiled eBPF ELF binary (embedded at compile time)
//! 2. Initialize eBPF logging bridge
//! 3. Populate the `FORWARD_RULES` BPF map from parsed configuration
//! 4. Attach the XDP program to a network interface

use std::ffi::CString;

use anyhow::{Context, Result};
use aya::{
    maps::HashMap,
    programs::{
        tc::{self, SchedClassifier, TcAttachType},
        Xdp, XdpFlags,
    },
    Ebpf,
};
use aya::maps::PerCpuHashMap;
use log::info;
use torque_common::{ForwardKey, ForwardTarget, RuleStats};

use crate::config::{make_forward_key, ParsedRule};
use crate::mgmt::RuleInfo;

/// Load the eBPF program from the embedded ELF binary.
///
/// The binary is cross-compiled for `bpfel-unknown-none` by `aya-build`
/// during `cargo build` and included via `include_bytes_aligned!`.
pub fn load_ebpf() -> Result<Ebpf> {
    let mut ebpf = Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/torque-xdp"
    )))
    .context("failed to load eBPF program")?;

    if let Err(e) = aya_log::EbpfLogger::init(&mut ebpf) {
        log::warn!("failed to init eBPF logger: {}", e);
    }

    Ok(ebpf)
}

/// Attach the XDP program to a network interface.
///
/// When `skb_mode` is true, forces generic (SKB) mode directly. Otherwise
/// tries modes in order: driver → native → SKB, using the first that succeeds.
pub fn attach_xdp(ebpf: &mut Ebpf, iface: &str, skb_mode: bool) -> Result<()> {
    let program: &mut Xdp = ebpf
        .program_mut("torque_xdp")
        .unwrap()
        .try_into()
        .context("failed to get XDP program")?;
    program.load().context("failed to load XDP program")?;

    if skb_mode {
        program
            .attach(iface, XdpFlags::SKB_MODE)
            .with_context(|| format!("failed to attach XDP to {} (skb)", iface))?;
        info!("XDP program attached to {} (skb)", iface);
        return Ok(());
    }

    let modes: &[(&str, XdpFlags)] = &[
        ("driver", XdpFlags::DRV_MODE),
        ("native", XdpFlags::default()),
        ("skb", XdpFlags::SKB_MODE),
    ];
    for &(name, flags) in modes {
        match program.attach(iface, flags) {
            Ok(_) => {
                info!("XDP program attached to {} ({})", iface, name);
                return Ok(());
            }
            Err(e) => {
                log::warn!("XDP {} mode failed on {}: {}", name, iface, e);
            }
        }
    }

    anyhow::bail!("failed to attach XDP to {} in any mode", iface)
}

/// Populate the `FORWARD_RULES` BPF map from parsed configuration.
///
/// Each rule may expand to multiple map entries if `protocol = "both"`
/// (one entry for TCP, one for UDP).
pub fn populate_rules(ebpf: &mut Ebpf, rules: &[ParsedRule]) -> Result<()> {
    let mut forward_map: HashMap<_, ForwardKey, ForwardTarget> =
        HashMap::try_from(ebpf.map_mut("FORWARD_RULES").unwrap())
            .context("failed to get FORWARD_RULES map")?;

    for rule in rules {
        let target = ForwardTarget {
            target_addr: rule.target_addr,
            target_port: rule.target_port,
            _pad: [0; 2],
        };
        for &proto in &rule.protocols {
            let key = make_forward_key(rule, proto);
            forward_map
                .insert(key, target, 0)
                .context("failed to insert forward rule")?;
            let proto_name = match proto {
                6 => "TCP",
                17 => "UDP",
                _ => "?",
            };
            info!(
                "Rule: port {} ({}) -> {}:{}",
                rule.bind_port,
                proto_name,
                std::net::Ipv4Addr::from(u32::from_be(rule.target_addr)),
                rule.target_port
            );
        }
    }

    Ok(())
}

/// Attach TC classifier (ingress) on an interface for redirect mode.
///
/// TC BPF uses `bpf_redirect_neigh()` which does FIB lookup + L2
/// resolution in a single call, preserving GSO/TSO for full TCP
/// throughput and bypassing netfilter entirely.
pub fn attach_tc(ebpf: &mut Ebpf, iface: &str) -> Result<()> {
    let _ = tc::qdisc_add_clsact(iface);
    let program: &mut SchedClassifier = ebpf
        .program_mut("torque_tc")
        .unwrap()
        .try_into()
        .context("failed to get TC program")?;
    program.load().context("failed to load TC program")?;
    program
        .attach(iface, TcAttachType::Ingress)
        .with_context(|| format!("failed to attach TC to {}", iface))?;
    info!("TC classifier attached to {} (ingress)", iface);
    Ok(())
}

/// Attach TC classifier for single-interface mode with self-redirect.
///
/// Maps the interface's ifindex to itself in PEER_IFINDEX so that
/// `bpf_redirect_neigh()` sends packets back out the same interface
/// after FIB lookup + L2 resolution. This preserves GSO/TSO for
/// full TCP throughput.
pub fn attach_tc_single(ebpf: &mut Ebpf, iface: &str) -> Result<()> {
    attach_tc(ebpf, iface)?;
    let ifidx = get_ifindex(iface)?;
    let mut peer_map: HashMap<_, u32, u32> =
        HashMap::try_from(ebpf.map_mut("PEER_IFINDEX").unwrap())
            .context("failed to get PEER_IFINDEX map")?;
    peer_map
        .insert(ifidx, ifidx, 0)
        .context("failed to insert self-redirect entry")?;
    info!(
        "TC single-interface mode: {} (ifidx {} → self)",
        iface, ifidx
    );
    Ok(())
}

/// Attach TC classifier to the second interface (already loaded).
pub fn attach_tc_second(ebpf: &mut Ebpf, iface: &str) -> Result<()> {
    let _ = tc::qdisc_add_clsact(iface);
    let program: &mut SchedClassifier = ebpf
        .program_mut("torque_tc")
        .unwrap()
        .try_into()
        .context("failed to get TC program for second iface")?;
    program
        .attach(iface, TcAttachType::Ingress)
        .with_context(|| format!("failed to attach TC to {}", iface))?;
    info!("TC classifier attached to {} (ingress, redirect)", iface);
    Ok(())
}

/// Populate PEER_IFINDEX map for TC redirect mode.
///
/// Maps each interface's ifindex to its peer, so the TC program knows
/// where to redirect packets via `bpf_redirect_neigh()`.
pub fn populate_peer_map(ebpf: &mut Ebpf, iface_a: &str, iface_b: &str) -> Result<()> {
    let ifidx_a = get_ifindex(iface_a)?;
    let ifidx_b = get_ifindex(iface_b)?;

    let mut peer_map: HashMap<_, u32, u32> =
        HashMap::try_from(ebpf.map_mut("PEER_IFINDEX").unwrap())
            .context("failed to get PEER_IFINDEX map")?;
    peer_map
        .insert(ifidx_a, ifidx_b, 0)
        .context("failed to insert peer entry a->b")?;
    peer_map
        .insert(ifidx_b, ifidx_a, 0)
        .context("failed to insert peer entry b->a")?;
    info!(
        "PEER_IFINDEX: {} (ifidx {}) <-> {} (ifidx {})",
        iface_a, ifidx_a, iface_b, ifidx_b
    );
    Ok(())
}

/// List all forwarding rules with aggregated per-CPU stats.
pub fn list_rules(ebpf: &Ebpf) -> Result<Vec<RuleInfo>> {
    let forward_map: HashMap<_, ForwardKey, ForwardTarget> =
        HashMap::try_from(ebpf.map("FORWARD_RULES").unwrap())
            .context("failed to get FORWARD_RULES map")?;

    let stats_map: PerCpuHashMap<_, ForwardKey, RuleStats> =
        PerCpuHashMap::try_from(ebpf.map("RULE_STATS").unwrap())
            .context("failed to get RULE_STATS map")?;

    let mut rules = Vec::new();

    for entry in forward_map.iter() {
        let (key, target) = entry.context("failed to read forward rule")?;

        let (packets, bytes) = match stats_map.get(&key, 0) {
            Ok(values) => {
                let p: u64 = values.iter().map(|s| s.packets).sum();
                let b: u64 = values.iter().map(|s| s.bytes).sum();
                (p, b)
            }
            Err(_) => (0, 0),
        };

        let bind_addr = if key.bind_addr == 0 {
            "*".to_string()
        } else {
            std::net::Ipv4Addr::from(u32::from_be(key.bind_addr)).to_string()
        };
        let target_addr =
            std::net::Ipv4Addr::from(u32::from_be(target.target_addr)).to_string();
        let protocol = match key.protocol {
            6 => "tcp",
            17 => "udp",
            _ => "?",
        }
        .to_string();

        rules.push(RuleInfo {
            bind_addr,
            bind_port: key.bind_port,
            target_addr,
            target_port: target.target_port,
            protocol,
            packets,
            bytes,
        });
    }

    Ok(rules)
}

/// Add a single forwarding rule (may expand to multiple map entries for "both").
pub fn add_rule(ebpf: &mut Ebpf, rule: &ParsedRule) -> Result<usize> {
    let mut forward_map: HashMap<_, ForwardKey, ForwardTarget> =
        HashMap::try_from(ebpf.map_mut("FORWARD_RULES").unwrap())
            .context("failed to get FORWARD_RULES map")?;

    let target = ForwardTarget {
        target_addr: rule.target_addr,
        target_port: rule.target_port,
        _pad: [0; 2],
    };

    let mut count = 0;
    for &proto in &rule.protocols {
        let key = make_forward_key(rule, proto);
        forward_map
            .insert(key, target, 0)
            .context("failed to insert forward rule")?;
        count += 1;
        let proto_name = match proto {
            6 => "TCP",
            17 => "UDP",
            _ => "?",
        };
        info!(
            "Rule added: port {} ({}) -> {}:{}",
            rule.bind_port,
            proto_name,
            std::net::Ipv4Addr::from(u32::from_be(rule.target_addr)),
            rule.target_port
        );
    }

    Ok(count)
}

/// Delete a forwarding rule from the BPF map.
pub fn delete_rule(ebpf: &mut Ebpf, rule: &ParsedRule) -> Result<usize> {
    let mut forward_map: HashMap<_, ForwardKey, ForwardTarget> =
        HashMap::try_from(ebpf.map_mut("FORWARD_RULES").unwrap())
            .context("failed to get FORWARD_RULES map")?;

    let mut count = 0;
    for &proto in &rule.protocols {
        let key = make_forward_key(rule, proto);
        if forward_map.remove(&key).is_ok() {
            count += 1;
            let proto_name = match proto {
                6 => "TCP",
                17 => "UDP",
                _ => "?",
            };
            info!(
                "Rule deleted: port {} ({}) -> {}:{}",
                rule.bind_port,
                proto_name,
                std::net::Ipv4Addr::from(u32::from_be(rule.target_addr)),
                rule.target_port
            );
        }
    }

    Ok(count)
}

/// Get the interface index for a network interface name.
fn get_ifindex(iface: &str) -> Result<u32> {
    let c_name =
        CString::new(iface).with_context(|| format!("invalid interface name: {}", iface))?;
    let idx = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    if idx == 0 {
        anyhow::bail!(
            "if_nametoindex failed for {}: {}",
            iface,
            std::io::Error::last_os_error()
        );
    }
    Ok(idx)
}

