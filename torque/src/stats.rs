//! Periodic statistics reporting from eBPF per-CPU counters.
//!
//! Reads the `RULE_STATS` PerCpuHashMap and sums packet/byte counts
//! across all CPUs for each forwarding rule.

use anyhow::{Context, Result};
use aya::maps::PerCpuHashMap;
use aya::Ebpf;
use log::info;
use std::net::Ipv4Addr;
use torque_common::{ForwardKey, RuleStats};

/// Read and print aggregated statistics for all forwarding rules.
///
/// Iterates over the `RULE_STATS` per-CPU hash map, sums values across
/// all CPUs, and logs a formatted summary.
pub fn print_stats(ebpf: &Ebpf) -> Result<()> {
    let stats_map: PerCpuHashMap<_, ForwardKey, RuleStats> =
        PerCpuHashMap::try_from(ebpf.map("RULE_STATS").unwrap())
            .context("failed to get RULE_STATS map")?;

    let mut has_stats = false;
    for item in stats_map.iter() {
        let (key, per_cpu_values) = item.context("failed to read stats entry")?;
        let total_packets: u64 = per_cpu_values.iter().map(|s| s.packets).sum();
        let total_bytes: u64 = per_cpu_values.iter().map(|s| s.bytes).sum();

        if total_packets == 0 {
            continue;
        }

        let proto = match key.protocol {
            6 => "TCP",
            17 => "UDP",
            _ => "?",
        };
        let addr = if key.bind_addr == 0 {
            "*".to_string()
        } else {
            Ipv4Addr::from(u32::from_be(key.bind_addr)).to_string()
        };

        if !has_stats {
            info!("--- Stats ---");
            has_stats = true;
        }
        info!(
            "  {}:{}/{}: {} packets, {} bytes",
            addr, key.bind_port, proto, total_packets, total_bytes
        );
    }

    if !has_stats {
        info!("--- Stats: no traffic yet ---");
    }

    Ok(())
}
