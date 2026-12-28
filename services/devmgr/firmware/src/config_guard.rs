// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/devmgr/firmware/src/config_guard.rs

//! The configuration registers past the header that acpid may not write
//! (`services/acpid/docs/devmgr.md` § Configuration access): those of the
//! capabilities by which a function would reach memory acpid is refused. An
//! unbound function can still be a bus master, as the firmware left it, and
//! the IOMMU translates no request of a PCI Express port, so acpid could
//! point such a function's message at RAM, or move the memory it decodes over
//! another function's.
//!
//! devmgr finds the capabilities by walking the function's own lists at each
//! write, and refuses one that overlaps a reserved capability. Every other
//! capability (Power Management, PCI Express, Advanced Error Reporting,
//! vendor-specific registers) stays writable: firmware methods write those.

use crate::pci::{
    CAP_ID_MSI, CAP_ID_MSIX, CAP_ID_VENDOR_SPECIFIC, Capability, FUNCTION_CONFIG_BYTES, Msi,
    STATUS, VENDOR_ID, capabilities,
};

/// Capability ID of Enhanced Allocation, whose entries fix the ranges the
/// function decodes (PCI Express Base Specification r4.0 § 7.8.5).
const CAP_ID_ENHANCED_ALLOCATION: u8 = 0x14;
/// Capability ID of the Flattening Portal Bridge, whose vectors choose what a
/// bridge forwards (§ 7.8.10).
const CAP_ID_FLATTENING_PORTAL_BRIDGE: u8 = 0x15;
/// The first extended capability (§ 7.6.3).
const EXTENDED_START: u16 = 0x100;
/// The extended capabilities a function can hold, 8 bytes each at least, so a
/// longer list loops, and the walk stops there.
const MAX_EXTENDED: usize = 480;
/// Extended capability ID of Access Control Services, by which a port sends
/// one function's requests to another upstream, to the IOMMU (§ 7.7.8).
pub(crate) const EXT_ID_ACS: u16 = 0x0D;
/// The P2P Egress Control bit of the ACS Capability register: the port has
/// the control's vector (§ 7.7.8.2).
const ACS_P2P_EGRESS_CONTROL: u32 = 1 << 5;
/// Extended capability ID of Single Root I/O Virtualization, which has the
/// virtual functions' BARs (SR-IOV Specification r1.1 § 3.3).
const EXT_ID_SRIOV: u16 = 0x10;
/// Extended capability ID of Multicast, which has a window and an overlay BAR
/// (§ 7.9.11).
const EXT_ID_MULTICAST: u16 = 0x12;
/// Extended capability ID of Resizable BAR (§ 7.8.6).
pub(crate) const EXT_ID_RESIZABLE_BAR: u16 = 0x15;
/// Extended capability ID of VF Resizable BAR (§ 7.8.7).
const EXT_ID_VF_RESIZABLE_BAR: u16 = 0x24;
/// Vendor ID of a `VirtIO` function.
const VIRTIO_VENDOR: u16 = 0x1AF4;
/// `cfg_type` of the `VirtIO` capability whose data register reaches any
/// offset of the function's BARs (`VirtIO` 1.2 § 4.1.4.9).
const VIRTIO_CAP_PCI_CFG: u8 = 5;

/// Whether a `width`-byte write at `offset` of a function overlaps a
/// capability acpid may not write. `read32` reads the function's
/// configuration dword at a multiple of 4.
pub fn reserved(offset: u16, width: u16, read32: impl Fn(u16) -> u32) -> bool
{
    let end = offset.saturating_add(width);
    let overlaps = |(base, len): (u16, u16)| offset < base.saturating_add(len) && base < end;
    let read8 = |at: u16| byte(read32(at & !3), at & 3);
    let status = high(read32(STATUS & !3));
    capabilities(status, read8).any(|cap| standard(cap, &read32).is_some_and(overlaps))
        || extended(&read32).any(overlaps)
}

/// Byte `lane` of `dword`.
const fn byte(dword: u32, lane: u16) -> u8
{
    let [a, b, c, d] = dword.to_le_bytes();
    match lane & 3
    {
        0 => a,
        1 => b,
        2 => c,
        _ => d,
    }
}

/// The low 16 bits of `dword`.
const fn low(dword: u32) -> u16
{
    let [a, b, _, _] = dword.to_le_bytes();
    u16::from_le_bytes([a, b])
}

/// The high 16 bits of `dword`.
const fn high(dword: u32) -> u16
{
    let [_, _, a, b] = dword.to_le_bytes();
    u16::from_le_bytes([a, b])
}

/// The base and length of the capability `cap` when acpid may not write it.
fn standard(cap: Capability, read32: &impl Fn(u16) -> u32) -> Option<(u16, u16)>
{
    let head = read32(cap.offset);
    let len = match cap.id
    {
        CAP_ID_MSI =>
        {
            let msi = Msi::decode(cap.offset, high(head));
            match (msi.address_64, msi.per_vector_mask)
            {
                (false, false) => 12,
                (true, false) => 16,
                (false, true) => 20,
                (true, true) => 24,
            }
        }
        CAP_ID_MSIX => 12,
        CAP_ID_FLATTENING_PORTAL_BRIDGE => 0x24,
        CAP_ID_ENHANCED_ALLOCATION => enhanced_allocation(cap.offset, high(head), read32),
        CAP_ID_VENDOR_SPECIFIC
            if low(read32(VENDOR_ID)) == VIRTIO_VENDOR && byte(head, 3) == VIRTIO_CAP_PCI_CFG =>
        {
            20
        }
        _ => return None,
    };
    Some((cap.offset, len))
}

/// The length of the Enhanced Allocation capability at `base`, whose Num
/// Entries register reads `entries`: its header, a bridge's bus numbers, and
/// its entries, each of the size its first dword gives, up to the end of the
/// standard capabilities.
fn enhanced_allocation(base: u16, entries: u16, read32: &impl Fn(u16) -> u32) -> u16
{
    /// The dword that holds the Header Type register.
    const HEADER_TYPE_DWORD: u16 = 0x0C;
    let bridge = byte(read32(HEADER_TYPE_DWORD), 2) & 0x7F == 1;
    let mut at = base.saturating_add(if bridge { 8 } else { 4 });
    for _ in 0..entries & 0x3F
    {
        if at >= EXTENDED_START
        {
            break;
        }
        let more = low(read32(at)) & 0x7;
        // The entry's first dword and those it says follow it.
        at = at.saturating_add(more.saturating_add(1).saturating_mul(4));
    }
    at.min(EXTENDED_START).saturating_sub(base)
}

/// The offset and capability ID of each extended capability of the function
/// whose configuration dwords `read32` reads. The walk ends at a next pointer
/// below [`EXTENDED_START`], at a header of 0 or all ones, which no capability
/// has, or after [`MAX_EXTENDED`].
pub(crate) fn extended_capabilities(
    read32: &impl Fn(u16) -> u32,
) -> impl Iterator<Item = (u16, u16)>
{
    let mut next = EXTENDED_START;
    core::iter::from_fn(move || {
        if next < EXTENDED_START
        {
            return None;
        }
        let at = next;
        let head = read32(at);
        if head == 0 || head == u32::MAX
        {
            return None;
        }
        next = (high(head) >> 4) & !3;
        Some((at, low(head)))
    })
    .take(MAX_EXTENDED)
}

/// Bytes of the Access Control Services capability whose Capability register
/// reads `capability`: up to its control register, and with P2P Egress Control
/// the egress vector the register gives the bits of (0 for 256). Without it
/// the size is undefined and there is no vector.
pub(crate) fn acs_bytes(capability: u32) -> u16
{
    let bits = match (capability & ACS_P2P_EGRESS_CONTROL, byte(capability, 1))
    {
        (0, _) => 0,
        (_, 0) => 256,
        (_, bits) => u16::from(bits),
    };
    bits.div_ceil(32).saturating_mul(4).saturating_add(8)
}

/// The base and length of each extended capability acpid may not write
/// ([`extended_capabilities`]).
fn extended(read32: &impl Fn(u16) -> u32) -> impl Iterator<Item = (u16, u16)>
{
    extended_capabilities(read32).filter_map(move |(at, id)| {
        // Clear of the bytes past the configuration space.
        let dword = |off: u16| {
            let at = at.saturating_add(off);
            if u64::from(at) < FUNCTION_CONFIG_BYTES
            {
                read32(at)
            }
            else
            {
                u32::MAX
            }
        };
        let len = match id
        {
            EXT_ID_ACS => acs_bytes(dword(4)),
            EXT_ID_SRIOV => 0x40,
            EXT_ID_MULTICAST => 0x30,
            // A capability and a control register per BAR; the first control
            // register's bits 7:5 count them.
            EXT_ID_RESIZABLE_BAR | EXT_ID_VF_RESIZABLE_BAR => u16::from(byte(dword(8), 0) >> 5)
                .saturating_mul(8)
                .saturating_add(4),
            _ => return None,
        };
        Some((at, len))
    })
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::pci::CAP_ID_PCI_EXPRESS;

    /// A function's configuration space, built a dword at a time.
    struct Function(Vec<u32>);

    impl Function
    {
        /// A function of `vendor` whose list holds `caps`, each its offset,
        /// its ID and the upper half of its first dword, in that order.
        fn new(vendor: u16, caps: &[(u16, u8, u16)]) -> Self
        {
            let mut f = Self(vec![0; 1024]);
            f.set(0, 0x1041_0000 | u32::from(vendor));
            f.set(4, 0x0010_0000);
            f.set(0x34, caps.first().map_or(0, |c| u32::from(c.0)));
            for (i, &(at, id, upper)) in caps.iter().enumerate()
            {
                let next = caps.get(i + 1).map_or(0, |c| u32::from(c.0));
                f.set(at, (u32::from(upper) << 16) | (next << 8) | u32::from(id));
            }
            f
        }

        /// Chain the extended capabilities `caps`, each its offset and ID,
        /// the first at 0x100.
        fn extended(mut self, caps: &[(u16, u16)]) -> Self
        {
            for (i, &(at, id)) in caps.iter().enumerate()
            {
                let next = caps.get(i + 1).map_or(0, |c| u32::from(c.0));
                self.set(at, (next << 20) | (1 << 16) | u32::from(id));
            }
            self
        }

        fn set(&mut self, at: u16, value: u32)
        {
            self.0[usize::from(at) / 4] = value;
        }

        fn reserved(&self, offset: u16, width: u16) -> bool
        {
            reserved(offset, width, |at| {
                assert!(at.is_multiple_of(4), "a dword read at {at:#x}");
                self.0[usize::from(at) / 4]
            })
        }

        /// The reserved bytes, as ranges: each byte asked alone.
        fn ranges(&self) -> Vec<(u16, u16)>
        {
            let mut out: Vec<(u16, u16)> = Vec::new();
            for at in 0x40..0x1000u16
            {
                if !self.reserved(at, 1)
                {
                    continue;
                }
                match out.last_mut()
                {
                    Some((_, end)) if *end == at => *end = at + 1,
                    _ => out.push((at, at + 1)),
                }
            }
            out
        }
    }

    // Defect caught: acpid giving a root port a message address in RAM.
    #[test]
    fn a_message_capability_is_reserved_over_its_whole_length()
    {
        for (control, len) in [(0, 12), (0x80, 16), (0x100, 20), (0x180, 24)]
        {
            let f = Function::new(0x8086, &[(0x50, CAP_ID_MSI, control)]);
            assert_eq!(f.ranges(), [(0x50, 0x50 + len)], "control {control:#x}");
        }
        let f = Function::new(
            0x8086,
            &[(0x40, CAP_ID_PCI_EXPRESS, 2), (0xB0, CAP_ID_MSIX, 0)],
        );
        assert_eq!(f.ranges(), [(0xB0, 0xBC)]);
    }

    // Defect caught: a write that begins below the capability and runs into
    // it, or one that ends where it begins refused.
    #[test]
    fn a_write_is_refused_by_any_byte_it_shares_with_a_capability()
    {
        let f = Function::new(0x8086, &[(0x52, CAP_ID_MSI, 0)]);
        // The list pointer's low bits are reserved: the capability is at 0x50.
        assert!(!f.reserved(0x4C, 4));
        let f = Function::new(0x8086, &[(0x54, CAP_ID_MSI, 0)]);
        assert!(!f.reserved(0x50, 4));
        assert!(f.reserved(0x54, 1));
        assert!(f.reserved(0x5E, 2));
        assert!(!f.reserved(0x60, 4));
    }

    #[test]
    fn a_function_with_no_list_reserves_nothing()
    {
        let mut f = Function::new(0x8086, &[(0x50, CAP_ID_MSI, 0)]);
        f.set(4, 0);
        assert_eq!(f.ranges(), []);
        assert!(!reserved(0x40, 4, |_| u32::MAX), "an absent function");
    }

    #[test]
    fn the_virtio_window_onto_the_bars_is_reserved_on_a_virtio_function_alone()
    {
        let caps = [
            (0x40, CAP_ID_VENDOR_SPECIFIC, 0x0110),
            (0x60, CAP_ID_VENDOR_SPECIFIC, 0x0514),
        ];
        assert_eq!(Function::new(VIRTIO_VENDOR, &caps).ranges(), [(0x60, 0x74)]);
        assert_eq!(Function::new(0x8086, &caps).ranges(), []);
    }

    #[test]
    fn enhanced_allocation_and_the_portal_bridge_are_reserved()
    {
        // Two entries, of 3 and 5 dwords.
        let mut f = Function::new(0x8086, &[(0x80, CAP_ID_ENHANCED_ALLOCATION, 2)]);
        f.set(0x84, 2);
        f.set(0x90, 4);
        assert_eq!(f.ranges(), [(0x80, 0xA4)]);
        // A bridge's entries follow its bus numbers.
        f.set(0x0C, 0x0081_0000);
        f.set(0x88, 2);
        f.set(0x94, 4);
        assert_eq!(f.ranges(), [(0x80, 0xA8)]);
        // Entries past the standard capabilities' end reserve up to it.
        let f = Function::new(0x8086, &[(0xF0, CAP_ID_ENHANCED_ALLOCATION, 0x3F)]);
        assert_eq!(f.ranges(), [(0xF0, 0x100)]);
        let f = Function::new(0x8086, &[(0x40, CAP_ID_FLATTENING_PORTAL_BRIDGE, 0)]);
        assert_eq!(f.ranges(), [(0x40, 0x64)]);
    }

    #[test]
    fn the_extended_capabilities_that_place_or_forward_memory_are_reserved()
    {
        let mut f = Function::new(0x8086, &[]).extended(&[
            (0x100, 0x0001),
            (0x148, EXT_ID_ACS),
            (0x160, EXT_ID_SRIOV),
            (0x200, EXT_ID_RESIZABLE_BAR),
            (0x240, EXT_ID_VF_RESIZABLE_BAR),
            (0x300, EXT_ID_MULTICAST),
        ]);
        f.set(0x14C, 0x0000_0820);
        f.set(0x208, 2 << 5);
        f.set(0x248, 6 << 5);
        assert_eq!(
            f.ranges(),
            [
                (0x148, 0x154),
                (0x160, 0x1A0),
                (0x200, 0x214),
                (0x240, 0x274),
                (0x300, 0x330)
            ]
        );
    }

    // Defect caught: the registers after a port's ACS capability refused as
    // an egress vector the port does not have.
    #[test]
    fn an_acs_capability_has_a_vector_only_with_egress_control()
    {
        let mut f = Function::new(0x8086, &[]).extended(&[(0x100, EXT_ID_ACS)]);
        for (register, len) in [
            (0x0000_001F, 8),
            (0x0000_081F, 8),
            (0x0000_0020, 40),
            (0x0000_0820, 12),
            (0x0000_2120, 16),
        ]
        {
            f.set(0x104, register);
            assert_eq!(f.ranges(), [(0x100, 0x100 + len)], "{register:#x}");
        }
    }

    // Defect caught: a list a device loops, or one that points past the
    // configuration space, holding devmgr's control thread or reading there.
    #[test]
    fn a_looping_or_truncated_list_ends()
    {
        let mut f = Function::new(0x8086, &[(0x50, CAP_ID_MSI, 0)]);
        f.set(0x50, 0x0000_5005);
        f.set(0x100, (0x100 << 20) | 1);
        assert_eq!(f.ranges(), [(0x50, 0x5C)]);
        let f =
            Function::new(0x8086, &[]).extended(&[(0x100, 0x0001), (0xFFC, EXT_ID_RESIZABLE_BAR)]);
        assert!(f.reserved(0xFFC, 4));
    }
}
