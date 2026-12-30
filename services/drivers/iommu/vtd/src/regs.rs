// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/drivers/iommu/vtd/src/regs.rs

//! VT-d remapping-unit register offsets and the fields the driver reads and
//! writes (Intel VT-d specification rev. 4.1, chapter 11, "Register
//! Descriptions").

/// Capability register (64-bit).
pub const CAP: usize = 0x08;
/// Extended capability register (64-bit).
pub const ECAP: usize = 0x10;
/// Global command register (32-bit).
pub const GCMD: usize = 0x18;
/// Global status register (32-bit).
pub const GSTS: usize = 0x1c;
/// Root table address register (64-bit).
pub const RTADDR: usize = 0x20;
/// Fault status register (32-bit).
pub const FSTS: usize = 0x34;
/// Fault event control register (32-bit).
pub const FECTL: usize = 0x38;
/// Invalidation queue head register (64-bit).
pub const IQH: usize = 0x80;
/// Invalidation queue tail register (64-bit).
pub const IQT: usize = 0x88;
/// Invalidation queue address register (64-bit).
pub const IQA: usize = 0x90;
/// Interrupt remapping table address register (64-bit).
pub const IRTA: usize = 0xb8;

/// `FECTL`: interrupt mask. The driver keeps fault events masked and polls
/// the fault recording registers instead.
pub const FECTL_IM: u32 = 1 << 31;

/// `GCMD` / `GSTS`: translation enable / status.
pub const G_TE: u32 = 1 << 31;
/// `GCMD` / `GSTS`: set root table pointer / its status.
pub const G_SRTP: u32 = 1 << 30;
/// `GCMD` / `GSTS`: write buffer flush / its status (set while the flush is
/// in progress).
pub const G_WBF: u32 = 1 << 27;
/// `GCMD` / `GSTS`: queued invalidation enable / status.
pub const G_QIE: u32 = 1 << 26;
/// `GCMD` / `GSTS`: interrupt remapping enable / status.
pub const G_IRE: u32 = 1 << 25;
/// `GCMD` / `GSTS`: set interrupt remapping table pointer / its status.
pub const G_SIRTP: u32 = 1 << 24;
/// `GCMD` / `GSTS`: compatibility-format interrupts pass through / their
/// status. The driver keeps it clear, so they are blocked.
pub const G_CFI: u32 = 1 << 23;
/// `GSTS` bits that are one-shot operations rather than persistent states:
/// a write of `GCMD` carries the persistent states of `GSTS` with these
/// masked off (section 11.4.4).
pub const G_ONE_SHOT: u32 = G_SRTP | (1 << 29) | G_WBF | G_SIRTP;

/// `FSTS`: primary pending fault (a fault recording register holds one).
pub const FSTS_PPF: u32 = 1 << 1;
/// `FSTS`: primary fault overflow, cleared by writing 1.
pub const FSTS_PFO: u32 = 1 << 0;
/// `FSTS`: invalidation queue error (a descriptor the unit could not
/// process), cleared by writing 1.
pub const FSTS_IQE: u32 = 1 << 4;

/// `FSTS`: an invalidation time-out error (ITE), a device-TLB invalidation
/// that did not complete, which stops the queue as `FSTS_IQE` does.
pub const FSTS_ITE: u32 = 1 << 6;

/// `ECAP`: queued invalidation supported (bit 1).
pub const ECAP_QI: u64 = 1 << 1;
/// `ECAP`: interrupt remapping supported (bit 3).
pub const ECAP_IR: u64 = 1 << 3;
/// `ECAP`: extended interrupt mode (32-bit destinations) supported (bit 4).
pub const ECAP_EIM: u64 = 1 << 4;

/// The first fault reason of an interrupt remapping fault (section 7.1.3):
/// a fault record of this reason or above holds the interrupt's handle in
/// place of an address.
pub const FAULT_REASON_INTERRUPT: u8 = 0x20;

/// The index of the first fault recording register holding a fault, from
/// `FSTS`'s `FRI` field (bits 15:8); meaningful while [`FSTS_PPF`] is set.
#[must_use]
pub const fn fault_record_index(fsts: u32) -> usize
{
    ((fsts >> 8) & 0xff) as usize
}

/// The value written to `GCMD` to set `bit` while keeping every persistent
/// state `gsts` reports.
#[must_use]
pub const fn gcmd_set(gsts: u32, bit: u32) -> u32
{
    (gsts & !G_ONE_SHOT) | bit
}

/// The value written to `GCMD` to clear `bit` while keeping every other
/// persistent state `gsts` reports.
#[must_use]
pub const fn gcmd_clear(gsts: u32, bit: u32) -> u32
{
    gsts & !G_ONE_SHOT & !bit
}

/// Writes [`remap_on_step`] makes at most: interrupt remapping on, then
/// compatibility-format interrupts blocked.
pub const REMAP_ON_STEPS: usize = 2;

/// Whether a unit whose `GSTS`, `RTADDR` and `FSTS` read `gsts`, `rtaddr` and
/// `fsts` translates from the page-aligned root table `anchor` in legacy mode,
/// its invalidation queue on and not stopped by an error. `RTADDR`'s
/// translation-table mode (bits 10..12) is legacy (0) when it equals `anchor`.
#[must_use]
pub const fn translates_from(gsts: u32, rtaddr: u64, fsts: u32, anchor: u64) -> bool
{
    let on = G_TE | G_QIE;
    gsts & on == on && rtaddr == anchor && fsts & (FSTS_IQE | FSTS_ITE) == 0
}

/// Whether a unit to be rebuilt after a sleep still stands as an instance
/// before this one left it: it [translates from its anchor](translates_from)
/// and remaps interrupts, since the machine did not sleep or an earlier
/// attempt has set the unit up since. One that translates alone has no
/// interrupt route to keep, and may be what such an attempt left half set up,
/// so it does not count.
#[must_use]
pub const fn stands(gsts: u32, rtaddr: u64, fsts: u32, anchor: u64) -> bool
{
    translates_from(gsts, rtaddr, fsts, anchor) && gsts & G_IRE != 0
}

/// The next value written to `GCMD` to turn interrupt remapping on with
/// compatibility-format interrupts blocked, from the `GSTS` the unit reports
/// now; `None` once both hold. Each write changes one control field, as the
/// Global Command Register's definition requires of software (VT-d
/// specification section 11.4.4): `IRE` set first, then `CFI` cleared when
/// the firmware left compatibility format passing through.
#[must_use]
pub const fn remap_on_step(gsts: u32) -> Option<u32>
{
    if gsts & G_IRE == 0
    {
        Some(gcmd_set(gsts, G_IRE))
    }
    else if gsts & G_CFI != 0
    {
        Some(gcmd_clear(gsts, G_CFI))
    }
    else
    {
        None
    }
}

/// The fields of `CAP` the driver uses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Capability
{
    /// Domain IDs the unit supports: `2^(4 + 2 * ND)`.
    pub domains: u32,
    /// Supported second-level page-table depths (`SAGAW`): bit 1 for
    /// 3-level (39-bit), bit 2 for 4-level (48-bit), bit 3 for 5-level.
    pub sagaw: u8,
    /// Maximum guest address width, in bits.
    pub mgaw: u8,
    /// Byte offset of the first fault recording register.
    pub fault_offset: usize,
    /// Fault recording registers.
    pub fault_count: usize,
    /// Caching mode: the unit may cache not-present entries, so making an
    /// entry present needs an invalidation too.
    pub caching_mode: bool,
    /// Required write-buffer flushing: the unit may buffer writes to the
    /// translation structures until software flushes them (`GCMD.WBF`).
    pub write_buffer_flush: bool,
}

impl Capability
{
    /// Decode a `CAP` value.
    // Every field is masked to at most 10 bits before its cast, so each value
    // fits its target type, and the masks keep every sum and product far from
    // its type's bound, so no saturating operation below saturates.
    #[must_use]
    pub const fn decode(cap: u64) -> Self
    {
        let nd = (cap & 0x7) as u32;
        Self {
            domains: 1 << nd.saturating_mul(2).saturating_add(4),
            sagaw: ((cap >> 8) & 0x1f) as u8,
            mgaw: ((cap >> 16) & 0x3f).saturating_add(1) as u8,
            fault_offset: ((cap >> 24) & 0x3ff).saturating_mul(16) as usize,
            fault_count: ((cap >> 40) & 0xff).saturating_add(1) as usize,
            caching_mode: (cap >> 7) & 1 != 0,
            write_buffer_flush: (cap >> 4) & 1 != 0,
        }
    }

    /// The byte offset of fault recording register `record`'s low word (the
    /// fault information); its high word follows 8 bytes on. The registers
    /// are 16 bytes apart from [`Self::fault_offset`]. `decode`'s masks keep
    /// the offset of every record below [`Self::fault_count`] far from
    /// `usize::MAX`, so the sum saturates only for a record far past them.
    #[must_use]
    pub const fn fault_record(&self, record: usize) -> usize
    {
        self.fault_offset.saturating_add(record.saturating_mul(16))
    }

    /// The deepest page-table depth the unit supports and the driver
    /// builds, with its address width: 4-level (48-bit) when offered, else
    /// 3-level (39-bit). `None` when the unit offers neither.
    #[must_use]
    pub const fn table_depth(&self) -> Option<(u32, u8)>
    {
        if self.sagaw & (1 << 2) != 0
        {
            Some((4, 48))
        }
        else if self.sagaw & (1 << 1) != 0
        {
            Some((3, 39))
        }
        else
        {
            None
        }
    }
}

/// Whether the unit's page walks snoop the processor caches (`ECAP.C`, bit
/// 0). A unit that does not reads the translation structures from memory,
/// so every write to them is flushed from the caches before it is used.
#[must_use]
pub const fn coherent(ecap: u64) -> bool
{
    ecap & 1 != 0
}

/// One fault recording register's two words, decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fault
{
    /// The requester's source ID (bus, device, function).
    pub source_id: u16,
    /// The fault reason code (section 7.1.3).
    pub reason: u8,
    /// The faulting address, page-aligned; for an interrupt remapping fault
    /// (reason [`FAULT_REASON_INTERRUPT`] or above) the handle the blocked
    /// interrupt named.
    pub address: u64,
}

/// Decode a fault recording register from its low word (`lo`, the fault
/// information) and high word (`hi`); `None` when its `F` bit (63 of the
/// high word) is clear, so it records no fault. An interrupt remapping
/// fault holds the interrupt's handle in bits 63:48 of the fault
/// information (section 11.4.11.1).
#[must_use]
pub const fn decode_fault(lo: u64, hi: u64) -> Option<Fault>
{
    if hi >> 63 == 0
    {
        return None;
    }
    let reason = ((hi >> 32) & 0xff) as u8;
    let address = if reason >= FAULT_REASON_INTERRUPT
    {
        lo >> 48
    }
    else
    {
        lo & !0xfff
    };
    Some(Fault {
        source_id: (hi & 0xffff) as u16,
        reason,
        address,
    })
}

/// Read and decode the fault recording register at offset `off` through
/// `read`, which reads a 64-bit register; `None` when it records no fault.
/// The unit sets `F` once the record's other fields are written (section
/// 11.4.11), so the high word, which holds it, is read first: read after the
/// low word, it could name a fault recorded between the two reads, whose
/// address the low word read does not hold.
pub fn read_fault(off: usize, mut read: impl FnMut(usize) -> u64) -> Option<Fault>
{
    let high = read(off.saturating_add(FAULT_HIGH));
    if high & FAULT_CLEAR == 0
    {
        return None;
    }
    decode_fault(read(off), high)
}

/// The offset of a fault recording register's high word in it.
pub const FAULT_HIGH: usize = 8;

/// The high word written back to clear a fault recording register: its `F`
/// bit, which is write-1-to-clear.
pub const FAULT_CLEAR: u64 = 1 << 63;

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect caught: a fault the unit records while its register is read
    // reported with the address the register held before.
    #[test]
    fn a_fault_recorded_during_its_read_is_read_whole_or_left_for_the_next_poll()
    {
        const OFF: usize = 0x220;
        let recorded = [0xdead_b000, (1 << 63) | (6 << 32) | 0x18];
        // The unit records the fault before the read numbered `at`.
        for at in 0..3
        {
            let mut register = [0x1111_1000, 0];
            let mut reads = 0;
            let fault = read_fault(OFF, |off| {
                if reads == at
                {
                    register = recorded;
                }
                reads += 1;
                register[(off - OFF) / 8]
            });
            let whole = decode_fault(recorded[0], recorded[1]);
            assert_eq!(fault, if at == 0 { whole } else { None });
        }
    }

    #[test]
    fn a_q35_default_capability_decodes()
    {
        // QEMU intel-iommu, aw-bits=39: ND=6 (2^16 domains), SAGAW 39-bit,
        // MGAW 39, FRO at 0x220 (34 units), 16 fault registers.
        let cap: u64 = 6 | (0b10 << 8) | (38 << 16) | (0x22 << 24) | (15 << 40);
        let c = Capability::decode(cap);
        assert_eq!(c.domains, 1 << 16);
        assert_eq!(c.sagaw, 0b10);
        assert_eq!(c.mgaw, 39);
        assert_eq!(c.fault_offset, 0x220);
        assert_eq!(c.fault_count, 16);
        assert_eq!(c.fault_record(0), 0x220);
        assert_eq!(c.fault_record(15), 0x310);
        assert!(!c.caching_mode);
        assert!(!c.write_buffer_flush);
        assert_eq!(c.table_depth(), Some((3, 39)));
    }

    #[test]
    fn caching_mode_and_write_buffer_flushing_decode_from_their_bits()
    {
        let c = Capability::decode((1 << 7) | (1 << 4));
        assert!(c.caching_mode);
        assert!(c.write_buffer_flush);
        assert!(coherent(1));
        assert!(!coherent(0x10 << 8));
    }

    #[test]
    fn the_first_pending_fault_record_index_decodes_from_fsts()
    {
        assert_eq!(fault_record_index((5 << 8) | FSTS_PPF), 5);
        assert_eq!(fault_record_index(0xff00), 0xff);
    }

    #[test]
    fn the_deepest_offered_depth_is_chosen()
    {
        assert_eq!(Capability::decode(0b110 << 8).table_depth(), Some((4, 48)));
        assert_eq!(Capability::decode(0b1000 << 8).table_depth(), None);
    }

    #[test]
    fn gcmd_keeps_persistent_states_and_drops_one_shot_bits()
    {
        let gsts = G_TE | G_SRTP;
        assert_eq!(gcmd_set(gsts, G_SRTP), G_TE | G_SRTP);
        assert_eq!(gcmd_set(G_SRTP, G_TE), G_TE);
        assert_eq!(gcmd_clear(G_TE | G_QIE | G_SRTP, G_QIE), G_TE);
    }

    /// Defect caught: a unit that lost its registers in a sleep, or that an
    /// attempt left half set up, taken for one that still stands.
    #[test]
    fn only_a_unit_that_translates_and_remaps_stands()
    {
        const ANCHOR: u64 = 0x8_0000;
        let on = G_TE | G_QIE | G_IRE;
        assert!(stands(on, ANCHOR, 0, ANCHOR));
        // A recorded translation fault stops nothing.
        assert!(stands(on, ANCHOR, FSTS_PPF | FSTS_PFO, ANCHOR));
        // The registers' reset values, and each state gone alone.
        assert!(!stands(0, 0, 0, ANCHOR));
        for lost in [G_TE, G_QIE, G_IRE]
        {
            assert!(!stands(on & !lost, ANCHOR, 0, ANCHOR));
        }
        // Another root table, or this one in another translation-table mode.
        assert!(!stands(on, ANCHOR + 0x1000, 0, ANCHOR));
        assert!(!stands(on, ANCHOR | (1 << 10), 0, ANCHOR));
        // A stopped queue.
        assert!(!stands(on, ANCHOR, FSTS_IQE, ANCHOR));
        assert!(!stands(on, ANCHOR, FSTS_ITE, ANCHOR));
        // A restart adopts a unit that never remapped.
        assert!(translates_from(G_TE | G_QIE, ANCHOR, 0, ANCHOR));
    }

    /// Defect caught: `IRE` set and `CFI` cleared in one `GCMD` write, two
    /// control fields changed at once.
    #[test]
    fn remapping_turns_on_then_blocks_compatibility_format_one_write_each()
    {
        // Firmware left compatibility format passing through and a one-shot
        // pointer set reported; the pointer is never carried into a command.
        let gsts = G_TE | G_QIE | G_CFI | G_SIRTP;
        let first = remap_on_step(gsts).unwrap();
        assert_eq!(first, G_TE | G_QIE | G_CFI | G_IRE);
        let second = remap_on_step(first).unwrap();
        assert_eq!(second, G_TE | G_QIE | G_IRE);
        assert_eq!(remap_on_step(second), None);
        // With compatibility format already blocked, one write does it.
        let first = remap_on_step(G_TE | G_QIE).unwrap();
        assert_eq!(first, G_TE | G_QIE | G_IRE);
        assert_eq!(remap_on_step(first), None);
    }

    #[test]
    fn a_recorded_fault_decodes_and_an_empty_one_does_not()
    {
        let f = decode_fault(0xdead_b123, (1 << 63) | (6 << 32) | 0x0018).unwrap();
        assert_eq!(f.source_id, 0x18);
        assert_eq!(f.reason, 6);
        assert_eq!(f.address, 0xdead_b000);
        assert!(decode_fault(0xdead_b000, 0x18).is_none());
    }

    #[test]
    fn an_interrupt_remapping_fault_decodes_the_handle_it_named()
    {
        // Reason 0x22 (entry not present) for handle 0x1234 from 00:1f.0.
        let f = decode_fault(0x1234 << 48, (1 << 63) | (0x22 << 32) | 0x00f8).unwrap();
        assert_eq!(f.reason, 0x22);
        assert_eq!(f.source_id, 0xf8);
        assert_eq!(f.address, 0x1234);
    }
}
