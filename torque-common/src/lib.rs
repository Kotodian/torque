//! # Torque Common Types
//!
//! Shared data structures used by both the eBPF kernel program and the
//! userspace control plane. All types are `#[repr(C)]` to ensure a stable
//! memory layout across the eBPF/userspace boundary.
//!
//! This crate is `#![no_std]` so it can be compiled for the BPF target.
//! The `user` feature enables [`aya::Pod`] implementations needed by the
//! userspace binary to read/write BPF maps.

#![no_std]

/// Key for forward rule lookup in the `FORWARD_RULES` BPF map.
///
/// Identifies a listening endpoint by address, port, and protocol.
/// A `bind_addr` of `0` acts as a wildcard, matching any destination address.
///
/// # Layout
///
/// All addresses are stored in **network byte order** (big-endian) to match
/// packet headers directly. Ports are in **host byte order** for ergonomic
/// userspace configuration.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForwardKey {
    /// Destination IPv4 address to match (network byte order). 0 = wildcard.
    pub bind_addr: u32,
    /// Destination port to match (host byte order).
    pub bind_port: u16,
    /// IP protocol number: 6 (TCP) or 17 (UDP).
    pub protocol: u8,
    /// Padding for alignment.
    pub _pad: u8,
}

/// Target endpoint for a forwarding rule.
///
/// When a packet matches a [`ForwardKey`], its destination is rewritten to
/// this address and port.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForwardTarget {
    /// New destination IPv4 address (network byte order).
    pub target_addr: u32,
    /// New destination port (host byte order).
    pub target_port: u16,
    /// Padding for alignment.
    pub _pad: [u8; 2],
}

/// Key for reverse NAT lookup in the `NAT_TABLE` BPF map.
///
/// Identifies return traffic from a forwarded target back to the original
/// client. When a forward rule matches, a `NatKey → NatValue` entry is
/// inserted so that reply packets can have their source restored.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NatKey {
    /// Source IPv4 address of the reply (the target server, network byte order).
    pub src_addr: u32,
    /// Source port of the reply (host byte order).
    pub src_port: u16,
    /// IP protocol number.
    pub protocol: u8,
    /// Padding.
    pub _pad: u8,
    /// Destination IPv4 address of the reply (the original client, network byte order).
    pub dst_addr: u32,
    /// Destination port of the reply (host byte order).
    pub dst_port: u16,
    /// Padding.
    pub _pad2: [u8; 2],
}

/// Value for reverse NAT: the original destination and source before NAT.
///
/// On the reverse path, the program rewrites the packet's source
/// address/port back to original_dst (un-DNAT) and destination
/// address/port back to original_src (un-SNAT) so the client sees
/// replies from the expected endpoint.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NatValue {
    /// Original destination IPv4 address before DNAT (network byte order).
    pub original_dst_addr: u32,
    /// Original destination port before DNAT (host byte order).
    pub original_dst_port: u16,
    /// Padding.
    pub _pad: [u8; 2],
    /// Original source IPv4 address before SNAT (network byte order).
    pub original_src_addr: u32,
    /// Original source port before SNAT (host byte order).
    pub original_src_port: u16,
    /// Padding.
    pub _pad2: [u8; 2],
}

/// Per-rule traffic statistics.
///
/// Stored in a `PerCpuHashMap` for lock-free updates on the hot path.
/// Userspace sums the per-CPU values to get totals.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct RuleStats {
    /// Total packets forwarded by this rule (on this CPU).
    pub packets: u64,
    /// Total bytes forwarded by this rule (on this CPU).
    pub bytes: u64,
}

/// Incremental checksum update per RFC 1624.
///
/// Efficiently updates a one's-complement checksum when a 16-bit field changes,
/// without recomputing over the entire header.
///
/// Formula: `HC' = ~(~HC + ~m + m')`
/// where HC is the old checksum, m is the old value, m' is the new value.
///
/// All values are in network byte order (raw from packet).
#[inline(always)]
pub fn csum_update(old_csum: u16, old_val: u16, new_val: u16) -> u16 {
    let hc = !old_csum as u32;
    let m = !old_val as u32;
    let m_prime = new_val as u32;
    let mut sum = hc + m + m_prime;
    // Fold 32-bit carry into 16 bits.
    // Two iterations always suffice (max carry after first fold is 1 bit).
    // Unrolled to avoid a loop that the BPF verifier cannot prove terminates.
    sum = (sum & 0xFFFF) + (sum >> 16);
    sum = (sum & 0xFFFF) + (sum >> 16);
    !sum as u16
}

/// Incremental checksum update for a 32-bit field change (e.g., IPv4 address).
///
/// Applies [`csum_update`] twice: once for the high 16 bits and once for the
/// low 16 bits of the 32-bit value.
#[inline(always)]
pub fn csum_update_u32(old_csum: u16, old_val: u32, new_val: u32) -> u16 {
    let c = csum_update(old_csum, (old_val >> 16) as u16, (new_val >> 16) as u16);
    csum_update(c, old_val as u16, new_val as u16)
}

// Safety: All types are #[repr(C)] with no padding holes and no pointers,
// making them safe to transmute to/from byte slices for BPF map operations.
#[cfg(feature = "user")]
unsafe impl aya::Pod for ForwardKey {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for ForwardTarget {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for NatKey {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for NatValue {}
#[cfg(feature = "user")]
unsafe impl aya::Pod for RuleStats {}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::format;
    use std::net::Ipv4Addr;

    /// Compute a fresh one's-complement checksum over a slice of u16 words.
    fn ones_complement_sum(words: &[u16]) -> u16 {
        let mut sum: u32 = 0;
        for &w in words {
            sum += w as u32;
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        !(sum as u16)
    }

    // ── csum_update (16-bit) ────────────────────────────────────────

    #[test]
    fn csum_update_identity() {
        // Replacing a value with itself must not change the checksum.
        let csum: u16 = 0xABCD;
        let val: u16 = 0x1234;
        assert_eq!(csum_update(csum, val, val), csum);
    }

    #[test]
    fn csum_update_roundtrip() {
        // old→new then new→old must restore the original checksum.
        let csum: u16 = 0x1111;
        let old_val: u16 = 0x2222;
        let new_val: u16 = 0x3333;
        let updated = csum_update(csum, old_val, new_val);
        let restored = csum_update(updated, new_val, old_val);
        assert_eq!(restored, csum);
    }

    #[test]
    fn csum_update_zero_values() {
        // Edge case: replacing zero with zero on a non-degenerate checksum.
        let csum: u16 = 0x1234;
        assert_eq!(csum_update(csum, 0, 0), csum);
    }

    #[test]
    fn csum_update_vs_full_recompute() {
        // Build a small pseudo-header, compute full checksum, change one word
        // incrementally, and verify against a full recomputation.
        let words: [u16; 4] = [0x0102, 0x0304, 0x0506, 0x0708];
        let full_csum = ones_complement_sum(&words);

        // Change words[2] from 0x0506 to 0xAAAA
        let incremental = csum_update(full_csum, 0x0506, 0xAAAA);

        let mut words2 = words;
        words2[2] = 0xAAAA;
        let full_csum2 = ones_complement_sum(&words2);

        assert_eq!(incremental, full_csum2);
    }

    // ── csum_update_u32 (32-bit) ────────────────────────────────────

    #[test]
    fn csum_update_u32_identity() {
        let csum: u16 = 0xBEEF;
        let val: u32 = 0xDEAD_BEEF;
        assert_eq!(csum_update_u32(csum, val, val), csum);
    }

    #[test]
    fn csum_update_u32_roundtrip() {
        let csum: u16 = 0x4444;
        let old_val: u32 = 0xC0A8_0001; // 192.168.0.1
        let new_val: u32 = 0x0A000002; // 10.0.0.2
        let updated = csum_update_u32(csum, old_val, new_val);
        let restored = csum_update_u32(updated, new_val, old_val);
        assert_eq!(restored, csum);
    }

    #[test]
    fn csum_update_u32_decomposition() {
        // A single u32 update must equal two sequential u16 updates
        // on the high and low halves.
        let csum: u16 = 0x5555;
        let old_val: u32 = 0x11112222;
        let new_val: u32 = 0x33334444;

        let via_u32 = csum_update_u32(csum, old_val, new_val);

        let step1 = csum_update(csum, (old_val >> 16) as u16, (new_val >> 16) as u16);
        let step2 = csum_update(step1, old_val as u16, new_val as u16);

        assert_eq!(via_u32, step2);
    }

    #[test]
    fn csum_update_u32_realistic_ip_rewrite() {
        // Simulate a DNAT: rewrite dst IP from 192.168.1.100 to 10.0.0.2
        // in a minimal IP-like header.
        let src_ip: u32 = u32::from(Ipv4Addr::new(172, 16, 0, 1)).to_be();
        let old_dst: u32 = u32::from(Ipv4Addr::new(192, 168, 1, 100)).to_be();
        let new_dst: u32 = u32::from(Ipv4Addr::new(10, 0, 0, 2)).to_be();

        // Pseudo-header words: [src_hi, src_lo, dst_hi, dst_lo]
        let words = [
            (src_ip >> 16) as u16,
            src_ip as u16,
            (old_dst >> 16) as u16,
            old_dst as u16,
        ];
        let original_csum = ones_complement_sum(&words);

        // Incrementally update for the new dst
        let incremental = csum_update_u32(original_csum, old_dst, new_dst);

        // Full recomputation with new dst
        let words2 = [
            (src_ip >> 16) as u16,
            src_ip as u16,
            (new_dst >> 16) as u16,
            new_dst as u16,
        ];
        let full_csum2 = ones_complement_sum(&words2);

        assert_eq!(incremental, full_csum2);
    }

    // ── ForwardKey / ForwardTarget struct tests ─────────────────────

    #[test]
    fn forward_key_equality() {
        let a = ForwardKey { bind_addr: 0, bind_port: 80, protocol: 6, _pad: 0 };
        let b = ForwardKey { bind_addr: 0, bind_port: 80, protocol: 6, _pad: 0 };
        assert_eq!(a, b);
    }

    #[test]
    fn forward_key_inequality_on_protocol() {
        let tcp = ForwardKey { bind_addr: 0, bind_port: 80, protocol: 6, _pad: 0 };
        let udp = ForwardKey { bind_addr: 0, bind_port: 80, protocol: 17, _pad: 0 };
        assert_ne!(tcp, udp);
    }

    #[test]
    fn forward_target_debug_format() {
        let t = ForwardTarget {
            target_addr: u32::from(Ipv4Addr::new(10, 0, 0, 2)).to_be(),
            target_port: 8080,
            _pad: [0; 2],
        };
        let dbg = format!("{:?}", t);
        assert!(dbg.contains("target_addr"));
        assert!(dbg.contains("target_port"));
        assert!(dbg.contains("8080"));
    }
}
