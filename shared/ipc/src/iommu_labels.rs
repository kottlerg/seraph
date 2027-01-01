// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/iommu_labels.rs

//! IPC labels for an IOMMU driver's service endpoint, on which devmgr directs
//! the IOMMU of one family (VT-d, the RISC-V IOMMU).
//!
//! devmgr and the driver hold the only caps to the endpoint (devmgr the
//! original, the driver a full-rights copy it receives on), and neither hands
//! one on, so no other process can send on it. devmgr spawns the driver,
//! hands it each unit's register cap, and drives it from its registry, DMA,
//! and fault-log threads, keeping the drivers' `devmgr_dma_labels` contract
//! unchanged whichever IOMMU, or none, sits behind it. devmgr chooses every IOVA; the
//! IOMMU driver installs and withdraws what devmgr asks and reports faults.
//! No reply arrives before the hardware does what it states: a mapping
//! withdrawn, or a device blocked, is unreachable by the device when the reply
//! is sent. The driver checks every request against [`TABLE`] before it acts
//! on it. Specified in `docs/device-management.md` § IOMMU Discovery and
//! Programming.

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines functions, imports the prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::badge::Kind;
use crate::gate::{BadgeLayout, Count, Need, Row, Table, WHOLE_LABEL};

/// Give a PCI function its own translation domain, in which it reaches
/// nothing until [`MAP`] or [`MAP_RESERVED`] installs a range.
///
/// Request: `data[0]` = the unit index, in the order the driver's
/// bootstrap delivered the units; `data[1]` = the function's requester
/// ID ([`requester_id`]); `data[2]` = the domain handle to give it, or 0
/// for one the driver chooses; `data[3]` = the domain ID to tag its
/// translations with on its unit, or 0 for one the driver chooses. A
/// restarted driver's replay names the handle and domain ID the function
/// held under the instance before it ([`COMMIT`]); devmgr names every
/// handle, each once in the boot, so that a restarted instance gives none
/// a dead one gave. Reply: label `SUCCESS`
/// with `data[0]` = the domain handle every later request for the
/// function names and `data[1]` = its domain ID; or an error code,
/// `INVALID_REQUEST` for a named handle or domain ID another domain holds
/// or the unit does not have. A function attached twice keeps its first
/// domain.
pub const ATTACH: u64 = 1;
/// Make the frames of a Memory cap reachable by a domain's function at an
/// IOVA devmgr chose.
///
/// Request: `data[0]` = domain, `data[1]` = IOVA of the cap's first byte,
/// page-aligned, `data[2]` = access (`devmgr_dma_labels::ACCESS_*`);
/// `caps[0]` = a derivation of the Memory cap devmgr keeps for the
/// mapping, moved to the driver, which keeps it while the range is
/// installed and deletes it at its [`UNMAP`] or the domain's [`BLOCK`].
/// The whole cap is installed. Reply: empty body, label `SUCCESS`, or an
/// error code with the cap deleted. Nothing is installed on an error other than
/// `HARDWARE_TIMEOUT`; after that one the function may reach the range or a part
/// of it, so devmgr keeps the frames held (docs/device-management.md §
/// DMA-Safe Teardown).
pub const MAP: u64 = 2;
/// Withdraw the range [`MAP`] or [`MAP_HELD`] installed at an IOVA of a
/// domain.
///
/// Request: `data[0]` = domain, `data[1]` = the IOVA. Reply: empty body,
/// label `SUCCESS` once the range is removed and the invalidation it
/// needs has completed, or an error code; `INVALID_REQUEST` for a range
/// [`MAP_RESERVED`] or [`MAP_MSI`] installed.
pub const UNMAP: u64 = 3;
/// Block a domain's function: it reaches no frame from the reply on.
/// Every range of the domain is withdrawn with it.
///
/// Request: `data[0]` = domain. Reply: empty body, label `SUCCESS` once
/// the block and its invalidation have completed, or an error code.
pub const BLOCK: u64 = 4;
/// Report a unit's translation limits, which devmgr's IOVA allocator
/// keeps within.
///
/// Request: `data[0]` = unit index. Reply: label `SUCCESS` with
/// `data[0]` = the widest IOVA the unit translates, in bits; or an error
/// code.
pub const QUERY_UNIT: u64 = 5;
/// Take the faults the driver has recorded since the last call.
///
/// Request: no words. Reply: label `SUCCESS` with `data[0]` =
/// the number of faults that follow, at most [`MAX_FAULTS_PER_REPLY`],
/// then two words per fault: the requester ID in the low 32 bits and
/// the unit's fault reason in bits 32..48 (VT-d's 8-bit fault reason,
/// the RISC-V IOMMU's 12-bit `CAUSE`), and the faulting IOVA, or for a
/// VT-d interrupt remapping fault (reason `0x20` and above) the handle
/// the blocked interrupt named. A fault past the bound stays for the
/// next call.
pub const TAKE_FAULTS: u64 = 6;
/// Make a physical range the firmware reserves for a domain's function
/// (a VT-d RMRR) reachable by it at the same address: an identity
/// mapping, read-write, that devmgr installs right after [`ATTACH`] and
/// before the function's DMA grant.
///
/// Request: `data[0]` = domain, `data[1]` = the range's first byte,
/// page-aligned, `data[2]` = its length, a nonzero multiple of the page
/// size; no cap, since no Memory cap covers firmware-reserved memory.
/// The range stays for the domain's life: [`UNMAP`] refuses it, and the
/// domain's [`BLOCK`] withdraws it. Reply: empty body, label `SUCCESS`,
/// or an error code, after which the range is installed or not as for [`MAP`].
pub const MAP_RESERVED: u64 = 7;
/// Make one interrupt file a message-signalled interrupt targets
/// reachable by a domain's function at its own address, so the
/// function's MSI writes to it reach it: on riscv64 the supervisor-level
/// IMSIC file of a hart one of the function's interrupt targets sits on,
/// which the RISC-V IOMMU translates as any other write of the function.
/// A domain reaches only the files installed in it.
///
/// Request: `data[0]` = domain, `data[1]` = the file's physical address,
/// page-aligned; one page, read-write, no cap. The page stands for the
/// domain's life: [`UNMAP`] refuses it, and the domain's [`BLOCK`]
/// withdraws it. Reply: empty body, label `SUCCESS`, or an error code;
/// `INVALID_REQUEST` from an IOMMU family whose MSIs are not reached
/// through its DMA translation (VT-d, whose interrupt remapping governs
/// them).
pub const MAP_MSI: u64 = 8;
/// Turn interrupt remapping on or off for every unit, with one
/// remapping table devmgr allocates and keeps for the boot and every unit
/// shares: with it on, an interrupt message reaches a CPU only through a
/// table entry [`REMAP_SET`] made, and one in the compatibility format is
/// blocked. devmgr sends it before any interrupt source exists, turns
/// remapping off again with it when the kernel does not take the
/// remappable formats, and sends it again, with the table it keeps, in its
/// replay to a driver it restarted or whose units a system sleep reset. A
/// restarted driver that adopted its units finds remapping on from the
/// table and adopts it as it stands, interrupts still delivered through
/// its entries, for a request made before its [`COMMIT`]; one made after,
/// the boot's first when the earlier instance died before it, sets a new
/// table up. A request with no answer can have turned remapping on;
/// devmgr then sets no table up again, and the restarted driver's
/// [`COMMIT`] turns remapping off.
///
/// A driver that sets its units up from nothing after a sleep
/// (`driver_binding::resources::FLAG_REBUILD`) adopts no table: no unit
/// remaps, and the table still holds the entries of before the sleep. It
/// empties the table, points every unit at it and turns remapping on, as
/// for the boot's request, and devmgr's replay then makes each live
/// source's entry again.
///
/// Request: `data[0]` = the table's entries, a power of two from 2 to
/// [`MAX_REMAP_ENTRIES`], or 0 to turn remapping off; `data[1]` = 1 to
/// ask for 32-bit destinations, 0 for 8-bit ones; `caps[0]` = a Memory
/// cap on the table, physically contiguous, zeroed when devmgr allocated
/// it (so for the boot's request alone), and of at least 16 bytes an entry,
/// which the driver keeps; none when turning remapping off, which covers a
/// restarted driver's units too. Reply: label `SUCCESS` with `data[0]` = 1
/// when the destinations are 32-bit, 0 when they are 8-bit; or an error
/// code.
/// `HARDWARE_TIMEOUT`: a unit did not complete a command, one that
/// turns remapping off included, now or in an earlier remapping
/// request; any unit may still remap from the table, and block every
/// interrupt in the compatibility format. Any other code leaves
/// remapping as it was: `OUT_OF_RESOURCES` when the table cannot be
/// mapped, `INVALID_REQUEST` for a size outside the bound, a missing or
/// short table cap, a table already set up, units that translate more
/// than one PCI segment (an entry names its requester by a source ID
/// with no segment), an IOMMU family or unit that does not remap
/// interrupts, or a restarted driver that adopted its units, before its
/// [`COMMIT`], whose units do not remap from the table given.
pub const REMAP_SETUP: u64 = 9;
/// Make one entry of the remapping table deliver to a CPU's vector for
/// one requester, replacing what it held; the reply follows the
/// invalidation of every unit's cached copy. An entry that already
/// holds exactly this is left as it is, so devmgr may set a live
/// source's entry again without a gap in its delivery.
///
/// Request: `data[0]` = the entry's handle, below the table's entries;
/// `data[1]` = the destination CPU's interrupt controller ID, within the
/// width [`REMAP_SETUP`] replied; `data[2]` = the vector, 16 to 255;
/// `data[3]` = 1 for level-triggered, 0 for edge; `data[4]` = the
/// source ID (bus, device, function) of the only requester the entry
/// accepts. Reply: empty body, label `SUCCESS`, or an error code;
/// `INVALID_REQUEST` with remapping off or a field outside its bound.
pub const REMAP_SET: u64 = 10;
/// Make one entry of the remapping table not present, so an interrupt
/// naming it is blocked and faulted; the reply follows the invalidation
/// of every unit's cached copy.
///
/// Request: `data[0]` = the entry's handle. Reply: as [`REMAP_SET`].
pub const REMAP_CLEAR: u64 = 11;
/// End devmgr's replay to a restarted driver, whose tables are from then on
/// the ones the units translate through.
///
/// A driver devmgr restarts after its predecessor died finds every unit
/// translating from the root page devmgr keeps for it (its anchor,
/// `driver_binding::resources::FLAG_ADOPT`) through the dead instance's
/// tables, and builds devmgr's replayed domains in tables of its own
/// under a staging root. `COMMIT` copies each staged root entry into the
/// anchor, one aligned 64-bit store for an entry whose old and new values
/// differ in one word (every function sees its old or its new context,
/// both holding the same ranges under the same domain ID), then
/// invalidates every unit's translation caches, draining the device
/// accesses in flight, and on VT-d makes not present every remapping
/// entry not set since the restart, or turns interrupt remapping off when
/// no [`REMAP_SETUP`] was made since. From the reply on no unit reaches a
/// page of the dead instance's.
///
/// A driver whose units lost their state in a system sleep
/// (`driver_binding::resources::FLAG_REBUILD`) sets each up empty, as at
/// boot, and builds the replayed domains in place, so its `COMMIT` writes
/// nothing. One that finds every unit kept its state adopts them, and
/// commits as a restarted driver does.
///
/// Request: no words. Reply: empty body, label `SUCCESS`, or an
/// error code: `INVALID_REQUEST` from a driver that takes no replay or
/// one that has taken a `COMMIT` already, `HARDWARE_TIMEOUT` when a unit
/// does not complete a command, after which the driver refuses every later
/// request that would change a table.
pub const COMMIT: u64 = 12;

/// Make the frames of a mapping devmgr holds reachable again by a domain's
/// function, by the physical base devmgr recorded when it had [`MAP`]
/// install them.
///
/// The replay's request for each mapping that stands: the lender of the
/// frames may have revoked its cap, and devmgr's with it, which withdraws no
/// mapping, while devmgr's hold space keeps the frames from any other owner
/// for as long as the mapping stands
/// (`docs/device-management.md` § DMA-Safe Teardown). So the request
/// carries no cap. A driver takes it only between its start with
/// `FLAG_ADOPT` or `FLAG_REBUILD` and its [`COMMIT`].
///
/// Request: `data[0]` = domain, `data[1]` = the IOVA of the first byte,
/// page-aligned, `data[2]` = access (`devmgr_dma_labels::ACCESS_*`),
/// `data[3]` = the physical address of the first byte, page-aligned,
/// `data[4]` = the length, a nonzero multiple of the page size. [`UNMAP`]
/// and [`BLOCK`] withdraw the range as one [`MAP`] installed, with no cap
/// to delete. Reply: empty body, label `SUCCESS`, or an error code;
/// `INVALID_REQUEST` from a driver that takes no replay or has committed.
pub const MAP_HELD: u64 = 13;

/// Entries one remapping table holds at most ([`REMAP_SETUP`]): a
/// remappable interrupt message names its entry in 16 bits.
pub const MAX_REMAP_ENTRIES: u64 = 1 << 16;

/// Faults one [`TAKE_FAULTS`] reply carries: two words each after the
/// count, within the message's data words.
pub const MAX_FAULTS_PER_REPLY: usize = (crate::MSG_DATA_WORDS_MAX - 1) / 2;

/// Faults a driver queues between two takes. Past it a newly polled fault is
/// counted as dropped and not kept; `docs/limits.md` classifies the bound.
pub const FAULT_QUEUE_CAPACITY: usize = 64;

/// How long, in milliseconds, devmgr waits for the answer to one request:
/// longer than any request the driver gives up on, which ends at the first
/// command its unit does not complete within the driver's 1 s, after at most
/// one further such wait for each unit to turn interrupt remapping off again.
/// Each driver asserts the bound against its own. An instance that has not
/// answered by then is destroyed, and restarted.
pub const IOMMU_ANSWER_TIMEOUT_MS: u64 = 30_000;

/// The requester ID of a PCI function: segment in bits 16..32, bus in
/// bits 8..16, device in bits 3..8, function in bits 0..3.
#[must_use]
pub const fn requester_id(segment: u16, bus: u8, device: u8, function: u8) -> u64
{
    ((segment as u64) << 16)
        | ((bus as u64) << 8)
        | (((device & 0x1f) as u64) << 3)
        | ((function & 0x7) as u64)
}

/// The operations of an IOMMU driver's endpoint, one for each label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op
{
    /// [`ATTACH`].
    Attach,
    /// [`MAP`].
    Map,
    /// [`UNMAP`].
    Unmap,
    /// [`BLOCK`].
    Block,
    /// [`QUERY_UNIT`].
    QueryUnit,
    /// [`TAKE_FAULTS`].
    TakeFaults,
    /// [`MAP_RESERVED`].
    MapReserved,
    /// [`MAP_MSI`].
    MapMsi,
    /// [`REMAP_SETUP`].
    RemapSetup,
    /// [`REMAP_SET`].
    RemapSet,
    /// [`REMAP_CLEAR`].
    RemapClear,
    /// [`COMMIT`].
    Commit,
    /// [`MAP_HELD`].
    MapHeld,
}

/// The row of a label: the un-badged SEND devmgr holds, which reads as a
/// client badge with no right.
const fn row(op: Op, opcode: u64, words: u8, caps: Count) -> Row<Op>
{
    Row {
        op,
        opcode,
        mask: WHOLE_LABEL,
        kind: Kind::CLIENT,
        rights: Need::Nothing,
        words: Count::exactly(words),
        caps,
    }
}

/// The endpoint's gate rows. [`REMAP_SETUP`] carries its table's cap when it
/// turns remapping on and none when it turns it off, which its handler
/// checks.
const ROWS: [Row<Op>; 13] = [
    row(Op::Attach, ATTACH, 4, Count::exactly(0)),
    row(Op::Map, MAP, 3, Count::exactly(1)),
    row(Op::Unmap, UNMAP, 2, Count::exactly(0)),
    row(Op::Block, BLOCK, 1, Count::exactly(0)),
    row(Op::QueryUnit, QUERY_UNIT, 1, Count::exactly(0)),
    row(Op::TakeFaults, TAKE_FAULTS, 0, Count::exactly(0)),
    row(Op::MapReserved, MAP_RESERVED, 3, Count::exactly(0)),
    row(Op::MapMsi, MAP_MSI, 2, Count::exactly(0)),
    row(Op::RemapSetup, REMAP_SETUP, 2, Count::between(0, 1)),
    row(Op::RemapSet, REMAP_SET, 5, Count::exactly(0)),
    row(Op::RemapClear, REMAP_CLEAR, 1, Count::exactly(0)),
    row(Op::Commit, COMMIT, 0, Count::exactly(0)),
    row(Op::MapHeld, MAP_HELD, 5, Count::exactly(0)),
];

/// The table an IOMMU driver checks every request against.
pub const TABLE: Table<Op, BadgeLayout> = Table::new(&ROWS);

/// Every label the endpoint serves.
pub const LABELS: [u64; 13] = [
    ATTACH,
    MAP,
    UNMAP,
    BLOCK,
    QUERY_UNIT,
    TAKE_FAULTS,
    MAP_RESERVED,
    MAP_MSI,
    REMAP_SETUP,
    REMAP_SET,
    REMAP_CLEAR,
    COMMIT,
    MAP_HELD,
];

const _: () = core::assert!(
    TABLE.serves_labels(&LABELS),
    "an IOMMU label has no row, or a row no label"
);

#[cfg(kani)]
mod proofs
{
    //! The endpoint's gate table, through `property::request_gate_holds`.

    use crate::property;

    /// Every label, badge, capability set and request of up to 6 data words is
    /// decided by the table's first check that fails, its badge decoded at its
    /// bits, its capabilities deleted when it is refused, and its reply the
    /// refusal's. The longest loop is the byte compare of the admitted
    /// request's 6 data words with the message's, 48 bytes, so an unwind
    /// bound of 50 covers it, the search of the table's rows and the walks of
    /// the 4 capabilities.
    #[kani::proof]
    #[kani::unwind(50)]
    fn every_request_is_decided_by_the_first_failing_check()
    {
        property::request_gate_holds(
            &super::TABLE,
            &property::any_message::<6>(),
            kani::any(),
            kani::any(),
        );
    }
}

#[cfg(test)]
mod tests
{
    use crate::badge::{Badge, Rights};
    use crate::gate::Refusal;
    use crate::{MSG_DATA_WORDS_MAX, iommu_labels, stop_labels};

    // Defect caught: a row that admits a request short of the words or the
    // cap its handler reads, or one with words or caps the handler does not
    // read, whose caps would stay in the driver's CSpace; or a row open to a
    // badge devmgr's un-badged SEND does not read as.
    #[test]
    fn each_label_is_admitted_with_its_words_and_caps_alone()
    {
        use iommu_labels::{
            ATTACH, BLOCK, COMMIT, MAP, MAP_HELD, MAP_MSI, MAP_RESERVED, QUERY_UNIT, REMAP_CLEAR,
            REMAP_SET, REMAP_SETUP, TABLE, TAKE_FAULTS, UNMAP,
        };
        let shapes = [
            (ATTACH, 4, 0..=0),
            (MAP, 3, 1..=1),
            (UNMAP, 2, 0..=0),
            (BLOCK, 1, 0..=0),
            (QUERY_UNIT, 1, 0..=0),
            (TAKE_FAULTS, 0, 0..=0),
            (MAP_RESERVED, 3, 0..=0),
            (MAP_MSI, 2, 0..=0),
            (REMAP_SETUP, 2, 0..=1),
            (REMAP_SET, 5, 0..=0),
            (REMAP_CLEAR, 1, 0..=0),
            (COMMIT, 0, 0..=0),
            (MAP_HELD, 5, 0..=0),
        ];
        for (label, words, caps) in shapes
        {
            for sent_words in 0..=6
            {
                for sent_caps in 0..=2
                {
                    let refusal = if sent_words != words
                    {
                        Some(Refusal::WordCount)
                    }
                    else if !caps.contains(&sent_caps)
                    {
                        Some(Refusal::CapCount)
                    }
                    else
                    {
                        None
                    };
                    assert_eq!(
                        TABLE.admit(label, 0, sent_words, sent_caps).err(),
                        refusal,
                        "label {label}, {sent_words} words, {sent_caps} caps"
                    );
                }
            }
            assert_eq!(
                TABLE.admit(label, stop_labels::STOP_BADGE, words, *caps.start()),
                Err(Refusal::WrongKind)
            );
            // A client badge's rights gate nothing here.
            let every = Badge::new(crate::badge::Kind::CLIENT, Rights::first::<12>(), 1).unwrap();
            TABLE
                .admit(label, every.raw(), words, *caps.start())
                .unwrap();
        }
        assert_eq!(TABLE.admit(99, 0, 0, 0), Err(Refusal::UnknownLabel));
    }

    #[test]
    fn a_requester_id_packs_segment_bus_device_and_function()
    {
        assert_eq!(iommu_labels::requester_id(0, 0, 3, 0), 0x18);
        assert_eq!(iommu_labels::requester_id(1, 2, 0x1f, 7), 0x1_02ff);
        // Out-of-range device and function bits are masked off.
        assert_eq!(iommu_labels::requester_id(0, 0, 0x20, 8), 0);
    }

    #[test]
    fn a_fault_reply_fits_its_count_and_two_words_per_fault()
    {
        const { assert!(2 * iommu_labels::MAX_FAULTS_PER_REPLY < MSG_DATA_WORDS_MAX) };
    }
}
