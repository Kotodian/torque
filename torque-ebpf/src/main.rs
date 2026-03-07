//! # Torque eBPF Programs
//!
//! Contains two eBPF programs for the Torque port forwarder:
//!
//! ## XDP Program (`torque_xdp`) — Single-Interface Mode
//!
//! Runs at XDP hook (before `sk_buff` allocation). Performs DNAT/reverse-NAT
//! with MAC swap and returns `XDP_TX` to bounce packets back on the same interface.
//!
//! ## TC Classifier (`torque_tc`) — Two-Interface Redirect Mode
//!
//! Runs at TC ingress. Performs the same DNAT/reverse-NAT but uses
//! `bpf_redirect_neigh()` to forward packets to a peer interface, preserving
//! GSO/TSO for full TCP throughput and bypassing netfilter entirely.
//!
//! ## BPF Maps
//!
//! - `FORWARD_RULES` (HashMap): User-configured DNAT rules keyed by (bind_addr, bind_port, protocol)
//! - `NAT_TABLE` (LruHashMap): Dynamic reverse-NAT entries, auto-evicts stale connections
//! - `RULE_STATS` (PerCpuHashMap): Lock-free per-rule packet/byte counters
//! - `PEER_IFINDEX` (HashMap): Maps ingress ifindex → peer ifindex for TC redirect

#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::{xdp_action, TC_ACT_OK},
    helpers::bpf_redirect_neigh,
    macros::{classifier, map, xdp},
    maps::{HashMap, LruHashMap, PerCpuHashMap},
    programs::{TcContext, XdpContext},
};
use core::mem;
use torque_common::{
    csum_update, csum_update_u32, ForwardKey, ForwardTarget, NatKey, NatValue, RuleStats,
};

/// User-configured forwarding rules. Populated by userspace at startup.
/// Key: (bind_addr, bind_port, protocol) → Value: (target_addr, target_port)
/// A bind_addr of 0 acts as a wildcard matching any destination address.
#[map]
static FORWARD_RULES: HashMap<ForwardKey, ForwardTarget> = HashMap::with_max_entries(1024, 0);

/// Dynamic reverse NAT table. Entries are inserted automatically when a
/// forward rule matches, and looked up for return traffic. Uses LRU eviction
/// to automatically clean up stale entries without manual timeout management.
#[map]
static NAT_TABLE: LruHashMap<NatKey, NatValue> = LruHashMap::with_max_entries(65536, 0);

/// Per-rule packet and byte counters. Uses per-CPU storage for lock-free
/// updates on the hot path. Userspace sums values across CPUs when reading.
#[map]
static RULE_STATS: PerCpuHashMap<ForwardKey, RuleStats> = PerCpuHashMap::with_max_entries(1024, 0);

/// Peer interface index map for TC redirect mode. Maps ingress ifindex
/// to the egress ifindex for `bpf_redirect_neigh`. Populated by userspace.
#[map]
static PEER_IFINDEX: HashMap<u32, u32> = HashMap::with_max_entries(8, 0);

// Protocol constants
const ETH_P_IP: u16 = 0x0800;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const ETH_HDR_LEN: usize = 14;
const IPV4_HDR_LEN: usize = 20;

/// Ethernet header (14 bytes).
#[repr(C, packed)]
struct EthHdr {
    dst: [u8; 6],
    src: [u8; 6],
    ether_type: u16,
}

/// IPv4 header (20 bytes, no options).
#[repr(C, packed)]
struct Ipv4Hdr {
    ver_ihl: u8,
    tos: u8,
    tot_len: u16,
    id: u16,
    frag_off: u16,
    ttl: u8,
    protocol: u8,
    check: u16,
    src_addr: u32,
    dst_addr: u32,
}

/// TCP header (20 bytes, no options).
#[repr(C, packed)]
struct TcpHdr {
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack_seq: u32,
    doff_flags: u16,
    window: u16,
    check: u16,
    urg_ptr: u16,
}

/// UDP header (8 bytes).
#[repr(C, packed)]
struct UdpHdr {
    src_port: u16,
    dst_port: u16,
    len: u16,
    check: u16,
}

/// Bounds-checked read pointer into the XDP packet buffer.
///
/// Returns `None` if `offset + size_of::<T>()` would exceed `data_end`,
/// which is required by the eBPF verifier to prove memory safety.
#[inline(always)]
unsafe fn ptr_at<T>(ctx: &XdpContext, offset: usize) -> Option<*const T> {
    let start = ctx.data();
    let end = ctx.data_end();
    let len = mem::size_of::<T>();
    if start + offset + len > end {
        return None;
    }
    Some((start + offset) as *const T)
}

/// Bounds-checked mutable pointer into the XDP packet buffer.
///
/// Same verifier-satisfying bounds check as [`ptr_at`], but returns a
/// mutable pointer for in-place header rewriting.
#[inline(always)]
unsafe fn ptr_at_mut<T>(ctx: &XdpContext, offset: usize) -> Option<*mut T> {
    let start = ctx.data();
    let end = ctx.data_end();
    let len = mem::size_of::<T>();
    if start + offset + len > end {
        return None;
    }
    Some((start + offset) as *mut T)
}

/// Finalize a rewritten packet: swap MACs and return XDP_TX.
///
/// Used in single-interface XDP mode. Two-interface forwarding uses
/// the TC classifier program with `bpf_redirect_neigh()` instead.
#[inline(always)]
fn finalize_packet(ctx: &XdpContext) -> Result<u32, ()> {
    let eth_mut = unsafe { ptr_at_mut::<EthHdr>(ctx, 0) }.ok_or(())?;
    unsafe {
        let tmp: [u8; 6] = (*eth_mut).dst;
        (*eth_mut).dst = (*eth_mut).src;
        (*eth_mut).src = tmp;
    }
    Ok(xdp_action::XDP_TX)
}

/// XDP entry point. Delegates to [`process_packet`] and falls back to
/// `XDP_PASS` on any parsing error.
#[xdp]
pub fn torque_xdp(ctx: XdpContext) -> u32 {
    match process_packet(&ctx) {
        Ok(action) => action,
        Err(_) => xdp_action::XDP_PASS,
    }
}

/// Main packet processing logic.
///
/// # Processing Flow
///
/// 1. Parse ETH header → reject non-IPv4
/// 2. Parse IPv4 header → reject non-TCP/UDP
/// 3. Extract L4 ports
/// 4. Try forward-path DNAT (exact match, then wildcard)
/// 5. If no forward match, try reverse-NAT for return traffic
/// 6. If neither matches, pass to kernel stack
#[inline(always)]
fn process_packet(ctx: &XdpContext) -> Result<u32, ()> {
    // === Layer 2: Ethernet ===
    let eth = unsafe { ptr_at::<EthHdr>(ctx, 0) }.ok_or(())?;
    let ether_type = u16::from_be(unsafe { (*eth).ether_type });
    if ether_type != ETH_P_IP {
        return Ok(xdp_action::XDP_PASS);
    }

    // === Layer 3: IPv4 ===
    let iph = unsafe { ptr_at::<Ipv4Hdr>(ctx, ETH_HDR_LEN) }.ok_or(())?;
    let protocol = unsafe { (*iph).protocol };
    if protocol != IPPROTO_TCP && protocol != IPPROTO_UDP {
        return Ok(xdp_action::XDP_PASS);
    }

    let src_addr = unsafe { (*iph).src_addr };
    let dst_addr = unsafe { (*iph).dst_addr };
    let ip_tot_len = unsafe { (*iph).tot_len };

    // === Layer 4: TCP/UDP ports ===
    let l4_offset = ETH_HDR_LEN + IPV4_HDR_LEN;
    let (src_port_net, dst_port_net) = if protocol == IPPROTO_TCP {
        let tcph = unsafe { ptr_at::<TcpHdr>(ctx, l4_offset) }.ok_or(())?;
        (unsafe { (*tcph).src_port }, unsafe { (*tcph).dst_port })
    } else {
        let udph = unsafe { ptr_at::<UdpHdr>(ctx, l4_offset) }.ok_or(())?;
        (unsafe { (*udph).src_port }, unsafe { (*udph).dst_port })
    };

    let src_port = u16::from_be(src_port_net);
    let dst_port = u16::from_be(dst_port_net);

    // === Forward Path: DNAT ===
    // Try exact match first (specific bind_addr), then wildcard (bind_addr=0).
    let exact_key = ForwardKey {
        bind_addr: dst_addr,
        bind_port: dst_port,
        protocol,
        _pad: 0,
    };
    let wildcard_key = ForwardKey {
        bind_addr: 0,
        bind_port: dst_port,
        protocol,
        _pad: 0,
    };

    let forward_match = unsafe { FORWARD_RULES.get(&exact_key) }
        .or_else(|| unsafe { FORWARD_RULES.get(&wildcard_key) });

    if let Some(target) = forward_match {
        let new_dst_addr = target.target_addr;
        let new_dst_port_net = u16::to_be(target.target_port);

        // Rewrite IP destination address and update IP checksum
        let iph_mut = unsafe { ptr_at_mut::<Ipv4Hdr>(ctx, ETH_HDR_LEN) }.ok_or(())?;

        let old_ip_check = unsafe { (*iph_mut).check };
        let new_ip_check = csum_update_u32(old_ip_check, dst_addr, new_dst_addr);
        unsafe {
            (*iph_mut).dst_addr = new_dst_addr;
            (*iph_mut).check = new_ip_check;
        }

        // Rewrite L4 destination port and update L4 checksum (includes pseudo-header)
        if protocol == IPPROTO_TCP {
            let tcph_mut = unsafe { ptr_at_mut::<TcpHdr>(ctx, l4_offset) }.ok_or(())?;
            let old_check = unsafe { (*tcph_mut).check };
            let c1 = csum_update_u32(old_check, dst_addr, new_dst_addr);
            let c2 = csum_update(c1, dst_port_net, new_dst_port_net);
            unsafe {
                (*tcph_mut).dst_port = new_dst_port_net;
                (*tcph_mut).check = c2;
            }
        } else {
            // UDP: checksum is optional; if 0, leave it as 0 (per RFC 768)
            let udph_mut = unsafe { ptr_at_mut::<UdpHdr>(ctx, l4_offset) }.ok_or(())?;
            let old_check = unsafe { (*udph_mut).check };
            if old_check != 0 {
                let c1 = csum_update_u32(old_check, dst_addr, new_dst_addr);
                let c2 = csum_update(c1, dst_port_net, new_dst_port_net);
                unsafe { (*udph_mut).check = c2 };
            }
            unsafe { (*udph_mut).dst_port = new_dst_port_net };
        }

        // SNAT: rewrite src from client to local IP (= original dst before DNAT)
        // so the target replies to us instead of directly to the client.
        let snat_addr = dst_addr;

        let iph_mut = unsafe { ptr_at_mut::<Ipv4Hdr>(ctx, ETH_HDR_LEN) }.ok_or(())?;
        let old_ip_check = unsafe { (*iph_mut).check };
        let new_ip_check = csum_update_u32(old_ip_check, src_addr, snat_addr);
        unsafe {
            (*iph_mut).src_addr = snat_addr;
            (*iph_mut).check = new_ip_check;
        }

        // Update L4 checksum for src_addr change (pseudo-header)
        if protocol == IPPROTO_TCP {
            let tcph_mut = unsafe { ptr_at_mut::<TcpHdr>(ctx, l4_offset) }.ok_or(())?;
            let old_check = unsafe { (*tcph_mut).check };
            let new_check = csum_update_u32(old_check, src_addr, snat_addr);
            unsafe { (*tcph_mut).check = new_check };
        } else {
            let udph_mut = unsafe { ptr_at_mut::<UdpHdr>(ctx, l4_offset) }.ok_or(())?;
            let old_check = unsafe { (*udph_mut).check };
            if old_check != 0 {
                let new_check = csum_update_u32(old_check, src_addr, snat_addr);
                unsafe { (*udph_mut).check = new_check };
            }
        }

        // Record reverse NAT entry so return traffic can be un-NAT'd.
        // Key: (target_addr:target_port → snat_addr:client_port)
        // Value: original dst (for un-DNAT) + original src (for un-SNAT)
        let nat_key = NatKey {
            src_addr: new_dst_addr,
            src_port: target.target_port,
            protocol,
            _pad: 0,
            dst_addr: snat_addr,
            dst_port: src_port,
            _pad2: [0; 2],
        };
        let nat_val = NatValue {
            original_dst_addr: dst_addr,
            original_dst_port: dst_port,
            _pad: [0; 2],
            original_src_addr: src_addr,
            original_src_port: src_port,
            _pad2: [0; 2],
        };
        let _ = NAT_TABLE.insert(&nat_key, &nat_val, 0);

        // Update per-rule statistics (lock-free per-CPU counters)
        let rule_key = if unsafe { FORWARD_RULES.get(&exact_key) }.is_some() {
            exact_key
        } else {
            wildcard_key
        };
        update_stats(&rule_key, u16::from_be(ip_tot_len) as u64);

        return finalize_packet(ctx);
    }

    // === Reverse Path: Un-DNAT return traffic ===
    // Check if this packet is a reply from a forwarded target back to the client.
    let nat_key = NatKey {
        src_addr,
        src_port,
        protocol,
        _pad: 0,
        dst_addr,
        dst_port,
        _pad2: [0; 2],
    };

    if let Some(nat_val) = unsafe { NAT_TABLE.get(&nat_key) } {
        let orig_dst_addr = nat_val.original_dst_addr;
        let orig_dst_port_net = u16::to_be(nat_val.original_dst_port);

        // Un-DNAT: restore source address/port to original destination (pre-DNAT)
        let iph_mut = unsafe { ptr_at_mut::<Ipv4Hdr>(ctx, ETH_HDR_LEN) }.ok_or(())?;
        let old_ip_check = unsafe { (*iph_mut).check };
        let new_ip_check = csum_update_u32(old_ip_check, src_addr, orig_dst_addr);
        unsafe {
            (*iph_mut).src_addr = orig_dst_addr;
            (*iph_mut).check = new_ip_check;
        }

        if protocol == IPPROTO_TCP {
            let tcph_mut = unsafe { ptr_at_mut::<TcpHdr>(ctx, l4_offset) }.ok_or(())?;
            let old_check = unsafe { (*tcph_mut).check };
            let c1 = csum_update_u32(old_check, src_addr, orig_dst_addr);
            let c2 = csum_update(c1, src_port_net, orig_dst_port_net);
            unsafe {
                (*tcph_mut).src_port = orig_dst_port_net;
                (*tcph_mut).check = c2;
            }
        } else {
            let udph_mut = unsafe { ptr_at_mut::<UdpHdr>(ctx, l4_offset) }.ok_or(())?;
            let old_check = unsafe { (*udph_mut).check };
            if old_check != 0 {
                let c1 = csum_update_u32(old_check, src_addr, orig_dst_addr);
                let c2 = csum_update(c1, src_port_net, orig_dst_port_net);
                unsafe { (*udph_mut).check = c2 };
            }
            unsafe { (*udph_mut).src_port = orig_dst_port_net };
        }

        // Un-SNAT: restore destination address/port to original client (pre-SNAT)
        let orig_src_addr = nat_val.original_src_addr;
        let orig_src_port_net = u16::to_be(nat_val.original_src_port);

        let iph_mut = unsafe { ptr_at_mut::<Ipv4Hdr>(ctx, ETH_HDR_LEN) }.ok_or(())?;
        let old_ip_check = unsafe { (*iph_mut).check };
        let new_ip_check = csum_update_u32(old_ip_check, dst_addr, orig_src_addr);
        unsafe {
            (*iph_mut).dst_addr = orig_src_addr;
            (*iph_mut).check = new_ip_check;
        }

        if protocol == IPPROTO_TCP {
            let tcph_mut = unsafe { ptr_at_mut::<TcpHdr>(ctx, l4_offset) }.ok_or(())?;
            let old_check = unsafe { (*tcph_mut).check };
            let c1 = csum_update_u32(old_check, dst_addr, orig_src_addr);
            let c2 = csum_update(c1, dst_port_net, orig_src_port_net);
            unsafe {
                (*tcph_mut).dst_port = orig_src_port_net;
                (*tcph_mut).check = c2;
            }
        } else {
            let udph_mut = unsafe { ptr_at_mut::<UdpHdr>(ctx, l4_offset) }.ok_or(())?;
            let old_check = unsafe { (*udph_mut).check };
            if old_check != 0 {
                let c1 = csum_update_u32(old_check, dst_addr, orig_src_addr);
                let c2 = csum_update(c1, dst_port_net, orig_src_port_net);
                unsafe { (*udph_mut).check = c2 };
            }
            unsafe { (*udph_mut).dst_port = orig_src_port_net };
        }

        return finalize_packet(ctx);
    }

    // No rule matched — pass to normal kernel networking stack
    Ok(xdp_action::XDP_PASS)
}

/// Increment per-CPU packet and byte counters for a forwarding rule.
///
/// Uses `get_ptr_mut` to update in-place when the entry exists, or inserts
/// a new entry with initial counts. Per-CPU storage means no locking is needed.
#[inline(always)]
fn update_stats(key: &ForwardKey, bytes: u64) {
    if let Some(stats) = RULE_STATS.get_ptr_mut(key) {
        unsafe {
            (*stats).packets += 1;
            (*stats).bytes += bytes;
        }
    } else {
        let stats = RuleStats { packets: 1, bytes };
        let _ = RULE_STATS.insert(key, &stats, 0);
    }
}

// ════════════════════════════════════════════════════════════════════
// TC classifier program for two-interface redirect mode.
//
// Uses bpf_redirect_neigh() which does FIB lookup + L2 resolution
// in a single call, preserving GSO/TSO for full TCP throughput.
// This bypasses the kernel's netfilter/routing path entirely.
// ════════════════════════════════════════════════════════════════════

/// TC entry point. Delegates to [`process_tc_packet`] and falls back
/// to `TC_ACT_OK` (pass to kernel) on any parsing error.
#[classifier]
pub fn torque_tc(mut ctx: TcContext) -> i32 {
    match process_tc_packet(&mut ctx) {
        Ok(action) => action,
        Err(_) => TC_ACT_OK,
    }
}

/// TC packet processing — same DNAT/reverse-NAT logic as XDP, but uses
/// bpf_redirect_neigh() instead of XDP_PASS for cross-interface forwarding.
#[inline(always)]
fn process_tc_packet(ctx: &mut TcContext) -> Result<i32, ()> {
    let data = ctx.data();
    let data_end = ctx.data_end();

    // === Layer 2: Ethernet ===
    if data + ETH_HDR_LEN > data_end {
        return Ok(TC_ACT_OK);
    }
    let eth = data as *const EthHdr;
    let ether_type = u16::from_be(unsafe { (*eth).ether_type });
    if ether_type != ETH_P_IP {
        return Ok(TC_ACT_OK);
    }

    // === Layer 3: IPv4 ===
    if data + ETH_HDR_LEN + IPV4_HDR_LEN > data_end {
        return Ok(TC_ACT_OK);
    }
    let iph = (data + ETH_HDR_LEN) as *const Ipv4Hdr;
    let protocol = unsafe { (*iph).protocol };
    if protocol != IPPROTO_TCP && protocol != IPPROTO_UDP {
        return Ok(TC_ACT_OK);
    }

    let src_addr = unsafe { (*iph).src_addr };
    let dst_addr = unsafe { (*iph).dst_addr };
    let ip_tot_len = unsafe { (*iph).tot_len };

    // === Layer 4: TCP/UDP ports ===
    let l4_offset = ETH_HDR_LEN + IPV4_HDR_LEN;
    let (src_port_net, dst_port_net) = if protocol == IPPROTO_TCP {
        if data + l4_offset + mem::size_of::<TcpHdr>() > data_end {
            return Ok(TC_ACT_OK);
        }
        let tcph = (data + l4_offset) as *const TcpHdr;
        (unsafe { (*tcph).src_port }, unsafe { (*tcph).dst_port })
    } else {
        if data + l4_offset + mem::size_of::<UdpHdr>() > data_end {
            return Ok(TC_ACT_OK);
        }
        let udph = (data + l4_offset) as *const UdpHdr;
        (unsafe { (*udph).src_port }, unsafe { (*udph).dst_port })
    };

    let src_port = u16::from_be(src_port_net);
    let dst_port = u16::from_be(dst_port_net);

    // Get peer ifindex for redirect — if not in map, we're misconfigured
    let ifidx = unsafe { (*ctx.skb.skb).ingress_ifindex };
    let peer_ifidx = match unsafe { PEER_IFINDEX.get(&ifidx) } {
        Some(v) => *v,
        None => return Ok(TC_ACT_OK),
    };

    // === Forward Path: DNAT ===
    let exact_key = ForwardKey {
        bind_addr: dst_addr,
        bind_port: dst_port,
        protocol,
        _pad: 0,
    };
    let wildcard_key = ForwardKey {
        bind_addr: 0,
        bind_port: dst_port,
        protocol,
        _pad: 0,
    };

    let forward_match = unsafe { FORWARD_RULES.get(&exact_key) }
        .or_else(|| unsafe { FORWARD_RULES.get(&wildcard_key) });

    if let Some(target) = forward_match {
        let new_dst_addr = target.target_addr;
        let new_dst_port_net = u16::to_be(target.target_port);

        // IP checksum: update for dst_addr change
        let ip_csum_off = ETH_HDR_LEN + 10; // offset of check field in IPv4 header
        ctx.l3_csum_replace(ip_csum_off, dst_addr as u64, new_dst_addr as u64, 4)
            .map_err(|_| ())?;
        // Write new dst_addr
        ctx.store(ETH_HDR_LEN + 16, &new_dst_addr, 0).map_err(|_| ())?;

        // L4 checksum + port rewrite (DNAT)
        if protocol == IPPROTO_TCP {
            let l4_csum_off = l4_offset + 16; // TCP checksum offset
            ctx.l4_csum_replace(l4_csum_off, dst_addr as u64, new_dst_addr as u64, 0x10 | 4)
                .map_err(|_| ())?;
            ctx.l4_csum_replace(l4_csum_off, dst_port_net as u64, new_dst_port_net as u64, 2)
                .map_err(|_| ())?;
            ctx.store(l4_offset + 2, &new_dst_port_net, 0).map_err(|_| ())?;
        } else {
            let l4_csum_off = l4_offset + 6; // UDP checksum offset
            let old_check_data = ctx.data();
            let old_check_end = ctx.data_end();
            if old_check_data + l4_csum_off + 2 <= old_check_end {
                let old_check = unsafe { *((old_check_data + l4_csum_off) as *const u16) };
                if old_check != 0 {
                    ctx.l4_csum_replace(l4_csum_off, dst_addr as u64, new_dst_addr as u64, 0x10 | 4)
                        .map_err(|_| ())?;
                    ctx.l4_csum_replace(l4_csum_off, dst_port_net as u64, new_dst_port_net as u64, 2)
                        .map_err(|_| ())?;
                }
            }
            ctx.store(l4_offset + 2, &new_dst_port_net, 0).map_err(|_| ())?;
        }

        // SNAT: rewrite src from client to local IP (= original dst before DNAT)
        let snat_addr = dst_addr;
        ctx.l3_csum_replace(ip_csum_off, src_addr as u64, snat_addr as u64, 4)
            .map_err(|_| ())?;
        ctx.store(ETH_HDR_LEN + 12, &snat_addr, 0).map_err(|_| ())?;

        // L4 checksum for src_addr change (SNAT pseudo-header)
        if protocol == IPPROTO_TCP {
            let l4_csum_off = l4_offset + 16;
            ctx.l4_csum_replace(l4_csum_off, src_addr as u64, snat_addr as u64, 0x10 | 4)
                .map_err(|_| ())?;
        } else {
            let l4_csum_off = l4_offset + 6;
            let check_data = ctx.data();
            let check_end = ctx.data_end();
            if check_data + l4_csum_off + 2 <= check_end {
                let old_check = unsafe { *((check_data + l4_csum_off) as *const u16) };
                if old_check != 0 {
                    ctx.l4_csum_replace(l4_csum_off, src_addr as u64, snat_addr as u64, 0x10 | 4)
                        .map_err(|_| ())?;
                }
            }
        }

        // Insert reverse NAT entry
        let nat_key = NatKey {
            src_addr: new_dst_addr,
            src_port: target.target_port,
            protocol,
            _pad: 0,
            dst_addr: snat_addr,
            dst_port: src_port,
            _pad2: [0; 2],
        };
        let nat_val = NatValue {
            original_dst_addr: dst_addr,
            original_dst_port: dst_port,
            _pad: [0; 2],
            original_src_addr: src_addr,
            original_src_port: src_port,
            _pad2: [0; 2],
        };
        let _ = NAT_TABLE.insert(&nat_key, &nat_val, 0);

        // Update stats
        let rule_key = if unsafe { FORWARD_RULES.get(&exact_key) }.is_some() {
            exact_key
        } else {
            wildcard_key
        };
        update_stats(&rule_key, u16::from_be(ip_tot_len) as u64);

        // Redirect to peer interface via FIB lookup (handles L2, preserves GSO)
        let ret = unsafe { bpf_redirect_neigh(peer_ifidx, core::ptr::null_mut(), 0, 0) };
        return Ok(ret as i32);
    }

    // === Reverse Path: Un-DNAT return traffic ===
    let nat_key = NatKey {
        src_addr,
        src_port,
        protocol,
        _pad: 0,
        dst_addr,
        dst_port,
        _pad2: [0; 2],
    };

    if let Some(nat_val) = unsafe { NAT_TABLE.get(&nat_key) } {
        let orig_dst_addr = nat_val.original_dst_addr;
        let orig_dst_port_net = u16::to_be(nat_val.original_dst_port);

        // Un-DNAT: restore source address/port to original destination
        let ip_csum_off = ETH_HDR_LEN + 10;
        ctx.l3_csum_replace(ip_csum_off, src_addr as u64, orig_dst_addr as u64, 4)
            .map_err(|_| ())?;
        ctx.store(ETH_HDR_LEN + 12, &orig_dst_addr, 0).map_err(|_| ())?;

        if protocol == IPPROTO_TCP {
            let l4_csum_off = l4_offset + 16;
            ctx.l4_csum_replace(l4_csum_off, src_addr as u64, orig_dst_addr as u64, 0x10 | 4)
                .map_err(|_| ())?;
            ctx.l4_csum_replace(l4_csum_off, src_port_net as u64, orig_dst_port_net as u64, 2)
                .map_err(|_| ())?;
            ctx.store(l4_offset, &orig_dst_port_net, 0).map_err(|_| ())?;
        } else {
            let l4_csum_off = l4_offset + 6;
            let old_check_data = ctx.data();
            let old_check_end = ctx.data_end();
            if old_check_data + l4_csum_off + 2 <= old_check_end {
                let old_check = unsafe { *((old_check_data + l4_csum_off) as *const u16) };
                if old_check != 0 {
                    ctx.l4_csum_replace(l4_csum_off, src_addr as u64, orig_dst_addr as u64, 0x10 | 4)
                        .map_err(|_| ())?;
                    ctx.l4_csum_replace(l4_csum_off, src_port_net as u64, orig_dst_port_net as u64, 2)
                        .map_err(|_| ())?;
                }
            }
            ctx.store(l4_offset, &orig_dst_port_net, 0).map_err(|_| ())?;
        }

        // Un-SNAT: restore destination address/port to original client
        let orig_src_addr = nat_val.original_src_addr;
        let orig_src_port_net = u16::to_be(nat_val.original_src_port);

        ctx.l3_csum_replace(ip_csum_off, dst_addr as u64, orig_src_addr as u64, 4)
            .map_err(|_| ())?;
        ctx.store(ETH_HDR_LEN + 16, &orig_src_addr, 0).map_err(|_| ())?;

        if protocol == IPPROTO_TCP {
            let l4_csum_off = l4_offset + 16;
            ctx.l4_csum_replace(l4_csum_off, dst_addr as u64, orig_src_addr as u64, 0x10 | 4)
                .map_err(|_| ())?;
            ctx.l4_csum_replace(l4_csum_off, dst_port_net as u64, orig_src_port_net as u64, 2)
                .map_err(|_| ())?;
            ctx.store(l4_offset + 2, &orig_src_port_net, 0).map_err(|_| ())?;
        } else {
            let l4_csum_off = l4_offset + 6;
            let check_data = ctx.data();
            let check_end = ctx.data_end();
            if check_data + l4_csum_off + 2 <= check_end {
                let old_check = unsafe { *((check_data + l4_csum_off) as *const u16) };
                if old_check != 0 {
                    ctx.l4_csum_replace(l4_csum_off, dst_addr as u64, orig_src_addr as u64, 0x10 | 4)
                        .map_err(|_| ())?;
                    ctx.l4_csum_replace(l4_csum_off, dst_port_net as u64, orig_src_port_net as u64, 2)
                        .map_err(|_| ())?;
                }
            }
            ctx.store(l4_offset + 2, &orig_src_port_net, 0).map_err(|_| ())?;
        }

        let ret = unsafe { bpf_redirect_neigh(peer_ifidx, core::ptr::null_mut(), 0, 0) };
        return Ok(ret as i32);
    }

    // No rule matched — pass to kernel
    Ok(TC_ACT_OK)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
