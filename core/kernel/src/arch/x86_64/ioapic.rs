// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/arch/x86_64/ioapic.rs

//! I/O APIC driver for x86-64.
//!
//! Programs interrupt redirection entries so device IRQs (GSIs) are delivered
//! to the CPU as IDT vectors. Supports up to [`boot_protocol::MAX_IOAPICS`]
//! per system; per-IOAPIC bases and `gsi_base` are read from
//! `BootInfo.kernel_mmio.ioapics[..]` (cached at boot via
//! [`crate::platform::capture_kernel_mmio`]) with a single-IOAPIC fallback at
//! [`super::platform`]'s default.
//!
//! # Hardware interface
//! Each I/O APIC is memory-mapped at its `phys_base`, accessible via the
//! kernel direct map. Two 32-bit registers control access:
//! - `IOREGSEL` (offset 0x00): index of the register to read/write.
//! - `IOWIN`    (offset 0x10): data window for the selected register.
//!
//! Redirection entries are 64-bit values spanning two 32-bit registers:
//! - Low  dword at index `0x10 + 2 * pin`
//! - High dword at index `0x11 + 2 * pin`
//!
//! `pin` is the intra-IOAPIC pin number; the global GSI is `gsi_base + pin`.
//!
//! # Locking
//! Every register access is an `IOREGSEL` store followed by an `IOWIN` access,
//! and [`route`] keeps the low dword it programs, which [`mask`] and [`unmask`]
//! write (§ Kept entries). [`route`], [`mask`] and [`unmask`] run on any CPU (`SYS_IRQ_REGISTER`, `SYS_IRQ_ACK`, the
//! device-IRQ dispatch in interrupt context, and the Interrupt dealloc path, which
//! masks a line), and the stuck-entry check on each CPU's timer interrupt (§ Stuck
//! entries), so each holds `IOAPIC_LOCK`, a
//! leaf lock taken with interrupts disabled, across its whole access sequence;
//! otherwise another CPU's select could land between a select and its window
//! access and redirect the value to another entry, and so that the entry and its kept
//! low dword change together. The EOI of a device interrupt (`interrupts::acknowledge`)
//! holds it too ([`serialized`]): the EOI of a level-triggered vector, broadcast to
//! the I/O APICs, clears the Remote IRR of each entry naming the vector, and QEMU's
//! I/O APIC applies that broadcast under a split irqchip as a read and a write of the
//! whole entry outside the lock its own register writes take, so an entry write that
//! overlapped it would be lost or would restore the cleared bit. [`init`] runs
//! single-threaded before any IRQ is routed and takes no lock.
//!
//! # Kept entries
//! [`route`] keeps the low dword it programs for each GSI, masked (the `low` word of
//! the GSI's [`KeptEntry`] in [`KEPT_ENTRIES`], one per GSI below [`gsi_limit`],
//! allocated at Phase 5 by [`init_entry_storage`]), and [`mask`] and [`unmask`] write
//! that word with the mask bit set or clear: one select and one write each, with no read
//! of the entry. The entry's other word, `marks`, is the stuck-entry check's (§ Stuck
//! entries).
//! An entry's registers are written whole, 32 bits at a time, so a change to one
//! field writes every other field of its dword too (82093AA datasheet § 3.0), which
//! the kept word supplies; only the kernel writes them. The I/O APIC updates two
//! fields itself, which a kept word holds as zero:
//! - Delivery Status (bit 12) is read-only, and a write leaves it as it is (82093AA
//!   § 3.2.4; ICH9 datasheet § 13.5.7).
//! - Remote IRR (bit 14) is set when a CPU accepts a level-triggered delivery and
//!   cleared by an EOI of the entry's vector; the 82093AA makes it read-only. The
//!   ICH9 lists it read/write, and there a kept word's zero clears it: at a
//!   delivery's mask, which precedes that delivery's EOI, the same write masks the
//!   line, so the line ends as the EOI would leave it; at an unmask on one CPU while
//!   another has accepted a level delivery its line still asserts, the line is
//!   delivered once more, as an interrupt forwarded before a delivery's own mask is
//!   (`irq` module doc § Thread safety).
//!
//! The mask's write is not read back to make sure it has reached the I/O APIC: a
//! delivery the I/O APIC sends before the write lands is one its line forwarded
//! before the mask.
//!
//! # Vector assignment
//! Each CPU has its own device vectors, `DEVICE_VECTOR_BASE..=DEVICE_VECTOR_LAST` (33-249,
//! between the timer vector and the IPI vectors), held in its row of a per-CPU slab
//! ([`init_vector_storage`]): entry `v - DEVICE_VECTOR_BASE` of CPU `c`'s row is the
//! vector's `irq::SlotEntry` on `c`, which names the source the vector delivers, or is
//! free. A source is a GSI routed through an I/O APIC ([`assign_vector`], from
//! `interrupts::route_device_irq`) or a message-signaled target, which the entry anchors
//! (from `interrupts::alloc_message_target`; its id is computed from the CPU and the
//! vector, `irq::message_id`), and releases its vector when its route is cleared or the
//! target freed ([`release_vector`]). `idt::init` installs a generated stub on every
//! device vector, and `idt::irq_dispatch` passes the vector's entry in the executing
//! CPU's row ([`slot_for_vector`]) to `irq::dispatch_device_irq`. Each CPU routes up to
//! [`DEVICE_VECTOR_COUNT`] sources at once; a route or mint that finds no CPU with a free
//! vector is refused (`irq::RouteError::Exhausted`). A row is written only by the route
//! changes, which `irq` serialises under its routing lock, and read lock-free by the
//! dispatch on its own CPU, inside that CPU's delivery gate (`irq::DeliveryGate`).
//!
//! # Destination
//! Each route names one destination CPU, chosen at route time by `irq::line_target_cpu`
//! (the boot CPU, or another when that cannot take the line) among the CPUs whose APIC id
//! the 8-bit physical destination field of a redirection entry can name: below
//! [`BROADCAST_APIC_ID`] (`0xFF`, which delivers to every CPU;
//! `interrupts::route_device_irq`). An I/O APIC cannot name a CPU with a wider x2APIC id
//! without interrupt remapping (`SYS_IRQ_REMAP`, `super::remap`); with it on, an entry names
//! a handle, and the CPU's index must be below `super::remap::REMAP_CPU_LIMIT`.
//!
//! # Trigger and polarity
//!
//! A redirection entry takes its trigger mode (bit 15, set for level) and pin polarity
//! (bit 13, set for active-low) from the mode its line's `SYS_IRQ_ROUTE` passed
//! ([`redirection_low`]); the kernel reads no MADT interrupt-source override itself. A
//! level-triggered entry's Remote IRR, set at delivery, is cleared by the local APIC's EOI,
//! which the local APIC broadcasts to the I/O APICs (the kernel clears the SVR's EOI-broadcast
//! suppression bit on every CPU, `interrupts::init` and `init_ap`). A device IRQ masks its entry
//! before that EOI, and sends the EOI before it signals the line's receivers
//! (`irq::dispatch_device_irq`), under `IOAPIC_LOCK` (§ Locking). A masked entry ignores its line, a level
//! entry's asserts and negates and an edge entry's edges alike, holding none pending (82093AA
//! § 3.2.4), so an assertion still held at the unmask is delivered then, and an edge that
//! arrived while the entry was masked is lost. A delivery a CPU accepted while its line was being released leaves Remote
//! IRR set until its EOI. The release's mask clears the bit where the I/O APIC lists it
//! read/write (§ Kept entries); where it is read-only, the bit stays set when the line is
//! routed again, on another vector, before that delivery's EOI, and [`route`] EOIs the
//! pin before it programs the entry again ([`pin_eoi`]). A delivery that a CPU accepted and
//! lost to the INIT that starts it after a stop (`cpu_stop`) is EOI'd the same way as the CPU
//! delivers its lines again (`irq::redeliver`, [`release_lost`]): the INIT cleared the vector
//! from its local APIC, whose EOI would broadcast nothing.
//!
//! A pin is EOI'd by its I/O APIC's version, as Linux's `__eoi_ioapic_pin` does. Version
//! 0x20 and later (Intel ICH5 onward and the PCH, AMD's FCH at 0x21, QEMU's userspace
//! I/O APIC) have an EOI register at offset 0x40: a write of a vector clears Remote IRR in
//! every level-triggered entry with that vector, as a local APIC's EOI broadcast does.
//! An earlier one (the 82093AA; KVM's and Xen's emulated I/O APICs, at 0x11) has none,
//! and writing the entry masked and edge-triggered clears the bit ([`remote_irr_clear`]);
//! the entry is then written as it is to stay. An EOI of a vector two lines on different
//! CPUs share clears both lines' bits, as a broadcast does: a masked entry loses nothing,
//! and an unmasked one whose line still asserts is delivered once more.
//!
//! # Stuck entries
//! A level-triggered entry whose Remote IRR stays set with no delivery left to EOI it
//! forwards nothing more: an EOI broadcast or a delivery the platform lost, a vector
//! accepted with its TMR bit clear (no broadcast follows), or a message an interrupt
//! remapping fault dropped. Each CPU with level lines routed to it checks them from its
//! timer interrupt about every [`CHECK_PERIOD_MS`] ms ([`check_stuck_entries`], from
//! `timer::timer_isr`). A count of the CPU's level lines in its [`VectorRow`], kept by
//! [`route`] and [`unroute`] under `irq`'s routing lock, skips the check on a CPU with
//! none, and a due time in the same row spaces the checks ([`check_step`]). The
//! check enters the CPU's delivery gate (`irq::within_own_gate`), so a route release
//! waits it out as it does a delivery, and within the gate a slot naming a line means
//! the line's entry is this CPU's route of it, or masked. For each slot naming a line
//! whose kept low dword is level-triggered, under `IOAPIC_LOCK`, it reads the entry,
//! then, only for an entry that reads stuck, the vector's bits in this CPU's local APIC
//! IRR and ISR (`interrupts::vector_held`), and judges the line ([`judge`]):
//!
//! - masked, edge-triggered, Remote IRR clear, or another vector than the slot's: clear.
//!   A masked entry with Remote IRR set is mid-cycle: its delivery masked it before the
//!   EOI, or its drivers still owe an acknowledgement.
//! - the vector in this CPU's IRR or ISR: clear; the delivery is accepted and not yet
//!   EOI'd.
//! - otherwise suspect; and suspect at the next check too: the pin is EOI'd
//!   ([`pin_eoi`]) and the recovery counted in the GSI's `marks` word, and logged at
//!   WARN at the GSI's 1st, 2nd, 4th, 8th and later power-of-two recoveries
//!   ([`warns_at`]).
//!
//! The entry is read before the local APIC, so that an entry read stuck means a lost
//! delivery: Remote IRR read set belongs to a delivery the I/O APIC sent before the
//! entry's read, and the line's only destination is this CPU, which runs the check with
//! interrupts disabled, so a delivery it accepted by the local APIC's read is in its IRR
//! (not yet taken) or ISR (not yet EOI'd). Read the other way round, a delivery sent
//! between the two reads would read stuck. A message still in transit at one check has
//! landed by the next, hence the second observation. A wrong recovery clears Remote IRR
//! early, which costs at most one spurious delivery on a level line, never a lost one.
//!
//! Neither `IOAPIC_LOCK` nor the gate can be held on the check's own CPU when the check
//! runs. Every holder of `IOAPIC_LOCK` takes it through `sync::Spinlock::lock_raw`, which
//! disables interrupts first and keeps them disabled until `unlock_raw`, and the only
//! other entry of a gate is `irq::deliver`, in a device interrupt's handler, which runs
//! with interrupts disabled from the gate's entry to its exit; the timer interrupt lands
//! inside neither. The check takes the gate, then `IOAPIC_LOCK`, as a delivery does
//! (its mask in `irq::deliver_line`, and its EOI), and nothing else inside the gate: it
//! enters the gate once per slot, and logs a recovery's WARN after the gate's exit, so a route
//! change waiting out the gate never waits behind the log or the console. A route change takes `irq`'s routing lock, then
//! `IOAPIC_LOCK` (`route`, `mask`, `unmask`), releases it, and only then waits out a
//! gate (`irq::DeliveryGate::wait_out`): no path holds `IOAPIC_LOCK` while it waits for
//! a gate, and neither a delivery nor the check takes the routing lock, so the orders
//! form no cycle.
//!
//! The check depends on a timer interrupt of every CPU that owns a level line at least
//! once a period: a CPU that took none would leave its lines unchecked. The checks are
//! spaced by the clock, not by a count of interrupts, so the period holds whatever the
//! interval between them, and an idle CPU whose tick stops arms its timer for the next one
//! ([`check_due`], `sched::idle_tick`). A line routed to a CPU whose tick is stopped
//! already does not move that CPU's timer: its first check comes at the CPU's next timer
//! interrupt, within the longest idle interval (`sched::LONGEST_IDLE_MS`, 500 ms).
//!
//! # Modification notes
//! - Every GSI is routed by `interrupts::route_device_irq` (from `SYS_IRQ_ROUTE`, through
//!   `irq::route`), released by `interrupts::unroute_device_irq` once neither a route
//!   holder nor a binding remains, and unmasked by `interrupts::unmask` (from
//!   `SYS_IRQ_ACK`).
//! - After [`init`], an entry's low dword is written only by [`route`], which keeps
//!   it, by [`mask`] and [`unmask`], which write the kept word, and by a pin EOI on an
//!   I/O APIC with no EOI register, which writes the entry masked and edge-triggered and
//!   then the kept word ([`pin_eoi`]): a new writer of the low dword keeps the word in
//!   step under `IOAPIC_LOCK` (§ Kept entries). The wake from a system sleep writes it
//!   too. [`resume`] masks every entry and leaves the kept words, so the two differ until
//!   [`restore`] has programmed the entry of a routed line and kept its word again, and no
//!   [`mask`] or [`unmask`] may run between the two.

#![expect(
    clippy::cast_possible_truncation,
    reason = "u64→usize APIC MMIO address arithmetic; bounded by APIC layout"
)]

use core::sync::atomic::{AtomicU16, AtomicU32, AtomicU64, Ordering};

use crate::irq::{Slot, SlotEntry};

use boot_protocol::{IoApicEntry, MAX_IOAPICS};

// ── Hardware constants ────────────────────────────────────────────────────────

/// Register select offset (write GSI index here).
const IOREGSEL: usize = 0x00;
/// Data window offset (read/write data here after selecting register).
const IOWIN: usize = 0x10;

/// I/O APIC identification register.
const IOAPICID: u32 = 0x00;
/// I/O APIC version register (bits [23:16] = max redirection entry index, bits [7:0] = the
/// version).
const IOAPICVER: u32 = 0x01;

/// EOI register offset, on an I/O APIC of version [`EOI_REGISTER_VERSION`] or later: a
/// write of a vector clears Remote IRR in every level-triggered entry with that vector
/// (module doc § Trigger and polarity).
const IOAPIC_EOI: usize = 0x40;

/// The first I/O APIC version with an EOI register ([`IOAPIC_EOI`]).
const EOI_REGISTER_VERSION: u8 = 0x20;

/// First IDT vector assigned to device IRQs, the one after the timer vector.
pub const DEVICE_VECTOR_BASE: u8 = 33;

/// Last IDT vector assigned to device IRQs, the one below the IPI vectors (250 and 251;
/// the spurious vector is 255).
pub const DEVICE_VECTOR_LAST: u8 = 249;

/// Number of device vectors of each CPU, and so the number of sources (routed GSIs and
/// message-signaled targets) that CPU takes at once: 217.
pub const DEVICE_VECTOR_COUNT: usize = (DEVICE_VECTOR_LAST - DEVICE_VECTOR_BASE) as usize + 1;

/// Pins an I/O APIC can have: its version register reports the last redirection entry in
/// an 8-bit field.
pub const IOAPIC_MAX_PINS: u32 = 256;

/// The physical-mode destination id that delivers to every local APIC (all ones in the
/// 8-bit field); no single CPU can be named by it.
pub const BROADCAST_APIC_ID: u32 = 0xFF;

/// One CPU's device vectors: the slot entry of each ([`SlotEntry`], the source it
/// delivers), at index `v - DEVICE_VECTOR_BASE` for vector `v`, and where the next search
/// for a free vector starts: one past the vector last assigned, moved past a released
/// vector the search would otherwise reach before any other free one
/// ([`release_vector_in`]). The search moves through the vectors in turn, so a released
/// vector is taken again only once the search comes round to it, not by the next route
/// while other vectors are free (`interrupts::unroute_device_irq`). The row also holds the
/// stuck-entry check's state (module doc § Stuck entries): the count of level-triggered
/// lines routed to the CPU, and the clock at which the CPU's next check is due. The zeroed
/// row is all free, its search starting at the first vector, with no level line and its
/// first check due at once.
#[repr(C)]
struct VectorRow
{
    slots: [SlotEntry; DEVICE_VECTOR_COUNT],
    /// Written and read only under `irq`'s routing lock, `Relaxed`.
    cursor: AtomicU32,
    /// Level-triggered lines routed to the CPU: written by [`route`] and [`unroute`] under
    /// `irq`'s routing lock, read by the CPU's own check, `Relaxed`. At most
    /// [`DEVICE_VECTOR_COUNT`].
    level_lines: AtomicU16,
    /// The clock (`timer::clock_now`) from which the CPU's next check is due; read and
    /// written only by the CPU's own timer interrupt, `Relaxed`.
    check_due: AtomicU64,
}

// docs/limits.md states the slab's per-CPU cost from this size: 217 slot entries of
// 8 bytes, the 4-byte cursor and the 2-byte line count, padded to 8 bytes, and the 8-byte
// due time.
const _: () = assert!(core::mem::size_of::<VectorRow>() == 1752);

/// The device-vector slab: one [`VectorRow`] per CPU.
const VECTOR_ROW_SLAB: crate::sched::PerCpuSlab =
    crate::sched::PerCpuSlab::of::<VectorRow>("DEVICE_VECTOR_ROWS");
const _: () = assert!(
    VECTOR_ROW_SLAB.sized_at_every_width(),
    "DEVICE_VECTOR_ROWS slab overflows"
);

/// Base of the device-vector slab, one [`VectorRow`] per boot CPU; set by
/// [`init_vector_storage`].
#[cfg(not(test))]
static VECTOR_ROWS: core::sync::atomic::AtomicPtr<VectorRow> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

/// Allocate the per-CPU device-vector rows for `cpu_count` CPUs, zero-filled (every
/// vector free). Called from `init_ap_percpu_storage` (Phase 4), before any source is
/// routed.
#[cfg(not(test))]
pub fn init_vector_storage(cpu_count: usize, allocator: &mut crate::mm::BuddyAllocator)
{
    let base = crate::sched::alloc_per_cpu_slab::<VectorRow>(VECTOR_ROW_SLAB, cpu_count, allocator);
    VECTOR_ROWS.store(base, Ordering::Release);
}

/// CPU `cpu`'s device-vector row, or `None` when `cpu` is past the boot CPU count or the
/// rows are not yet allocated.
#[cfg(not(test))]
fn vector_row(cpu: usize) -> Option<&'static VectorRow>
{
    let cpu_count = crate::sched::CPU_COUNT.load(Ordering::Relaxed) as usize;
    let base = VECTOR_ROWS.load(Ordering::Acquire);
    if cpu >= cpu_count || base.is_null()
    {
        return None;
    }
    // SAFETY: the slab holds a VectorRow for each boot CPU, and `cpu` is below their count.
    let row = unsafe { base.add(cpu) };
    // SAFETY: every row is zero-initialised (all atomics, for which zero is a valid value,
    // and zero is a free slot entry); the slab is never freed.
    Some(unsafe { &*row })
}

/// The device vector at `index` of a vector table.
fn vector_at(index: usize) -> Option<u8>
{
    u8::try_from(index)
        .ok()
        .and_then(|offset| DEVICE_VECTOR_BASE.checked_add(offset))
}

/// The index of device vector `vector` in a vector table, or `None` for a vector outside
/// the device range.
fn index_of(vector: u8) -> Option<usize>
{
    let index = vector.checked_sub(DEVICE_VECTOR_BASE)? as usize;
    (index < DEVICE_VECTOR_COUNT).then_some(index)
}

/// The index of the first free vector of `table` at or after index `start`, wrapping
/// round; `None` when every vector is assigned. The one search [`assign_vector_in`] takes
/// and [`release_vector_in`] predicts.
fn first_free_from(table: &[SlotEntry], start: usize) -> Option<usize>
{
    let start = start.checked_rem(table.len())?;
    let (before, from) = table.split_at_checked(start)?;
    let from = from
        .iter()
        .enumerate()
        .map(|(offset, entry)| (start.wrapping_add(offset), entry));
    from.chain(before.iter().enumerate())
        .find(|(_, entry)| entry.is_free())
        .map(|(index, _)| index)
}

/// The index after `index` in a table of `len` entries, wrapping round to the first
/// after the last.
fn index_after(index: usize, len: usize) -> usize
{
    let next = index.saturating_add(1);
    if next >= len { 0 } else { next }
}

/// Assign the first free vector of `table` at or after index `start` (wrapping) to
/// `slot`, and return it and the index the next search starts at. `None` when every
/// vector is assigned.
fn assign_vector_in(table: &[SlotEntry], slot: Slot, start: usize) -> Option<(u8, usize)>
{
    let index = first_free_from(table, start)?;
    let vector = vector_at(index)?;
    table.get(index)?.store(slot);
    Some((vector, index_after(index, table.len())))
}

/// Free the vector at `index` of `table`, and return the search cursor `cursor` moved
/// past it when a search from the cursor would reach it before any other free vector, so
/// the next search does not take a vector just released while another is free. An
/// `index` past the table frees nothing and leaves the cursor.
fn release_vector_in(table: &[SlotEntry], index: usize, cursor: usize) -> usize
{
    let Some(entry) = table.get(index)
    else
    {
        return cursor;
    };
    entry.store(Slot::Free);
    if first_free_from(table, cursor) == Some(index)
    {
        index_after(index, table.len())
    }
    else
    {
        cursor
    }
}

/// Whether CPU `cpu` has a free device vector.
#[cfg(not(test))]
#[must_use]
pub fn has_free_vector(cpu: usize) -> bool
{
    vector_row(cpu).is_some_and(|row| first_free_from(&row.slots, 0).is_some())
}

/// Assign a device vector of CPU `cpu` to `slot` (a routed line, or a minted message
/// target): the next free one in turn of that CPU's row. `None` when every device vector
/// of `cpu` is assigned, or `cpu` has no row. Called under `irq`'s routing lock, from
/// `route_device_irq` for a line's route and from `alloc_message_target`.
#[cfg(not(test))]
#[must_use]
pub fn assign_vector(cpu: usize, slot: Slot) -> Option<u8>
{
    let row = vector_row(cpu)?;
    let start = row.cursor.load(Ordering::Relaxed) as usize;
    let (vector, next) = assign_vector_in(&row.slots, slot, start)?;
    #[expect(
        clippy::cast_possible_truncation,
        reason = "`next` is below DEVICE_VECTOR_COUNT (217), which fits u32"
    )]
    row.cursor.store(next as u32, Ordering::Relaxed);
    Some(vector)
}

/// Free device vector `vector` of CPU `cpu`. Called under `irq`'s routing lock, after the
/// redirection entry is masked (a line) or once the target is no longer bound (a message
/// target); `irq` then waits out the CPU's delivery, so none that read the vector's old
/// entry outlives the release.
#[cfg(not(test))]
pub fn release_vector(cpu: usize, vector: u8)
{
    let (Some(row), Some(index)) = (vector_row(cpu), index_of(vector))
    else
    {
        return;
    };
    let cursor = row.cursor.load(Ordering::Relaxed) as usize;
    let cursor = release_vector_in(&row.slots, index, cursor);
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the cursor is below DEVICE_VECTOR_COUNT (217), which fits u32"
    )]
    row.cursor.store(cursor as u32, Ordering::Relaxed);
}

/// The slot entry of device vector `vector` on CPU `cpu`, or `None` for a vector outside
/// the device range or a CPU with no row.
#[cfg(not(test))]
#[must_use]
pub fn slot_of(cpu: usize, vector: u8) -> Option<&'static SlotEntry>
{
    vector_row(cpu)?.slots.get(index_of(vector)?)
}

/// CPU `cpu`'s device-vector slots, empty when it has none.
#[cfg(not(test))]
pub fn slots_of(cpu: usize) -> &'static [SlotEntry]
{
    vector_row(cpu).map_or(&[], |row| &row.slots)
}

/// The slot entry of device vector `vector` on the executing CPU, or `None` for a vector
/// outside the device range. Read in interrupt context (`idt::irq_dispatch`), which passes
/// it to `irq::dispatch_device_irq`: an interrupt latched before its vector was released
/// finds the entry free and is dropped, unless the vector was reassigned before it was
/// serviced, when it reaches the new owner as one spurious delivery
/// (`interrupts::unroute_device_irq`).
#[cfg(not(test))]
#[must_use]
pub fn slot_for_vector(vector: u8) -> Option<&'static SlotEntry>
{
    slot_of(super::cpu::current_cpu() as usize, vector)
}

/// Mask bit in the low dword of a redirection entry (bit 16).
const REDIR_MASK: u32 = 1 << 16;

/// Fixed delivery mode (000), physical destination, vector in [7:0].
/// Logical destination mode would be bit 11; we leave it clear (physical).
const REDIR_FIXED: u32 = 0x0000_0000;

/// Trigger-mode bit in the low dword of a redirection entry (bit 15): set for a
/// level-triggered line.
const REDIR_LEVEL: u32 = 1 << 15;

/// Pin-polarity bit in the low dword of a redirection entry (bit 13): set for an
/// active-low line.
const REDIR_ACTIVE_LOW: u32 = 1 << 13;

/// Remote IRR bit in the low dword of a redirection entry (bit 14): set while a
/// level-triggered delivery awaits the EOI of the entry's vector. Read-only on the
/// 82093AA; the ICH9 lists it read/write, and there a written 0 clears it, as
/// [`mask`] and [`unmask`] write it (module doc § Kept entries).
const REDIR_REMOTE_IRR: u32 = 1 << 14;

/// Vector field of the low dword of a redirection entry (bits 7:0), in either format.
const REDIR_VECTOR: u32 = 0xFF;

/// The low dword that clears the Remote IRR of an entry whose low dword is `current`
/// on an I/O APIC with no EOI register: the same entry masked and edge-triggered.
/// Writing the trigger mode edge clears Remote IRR (the 82093AA, QEMU's and KVM's I/O
/// APICs alike); only the mask and trigger bits change, as Linux's `__eoi_ioapic_pin`
/// does.
const fn remote_irr_clear(current: u32) -> u32
{
    (current | REDIR_MASK) & !REDIR_LEVEL & !REDIR_REMOTE_IRR
}

/// How a pin is EOI'd ([`pin_eoi`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PinEoi
{
    /// Write this vector to the I/O APIC's EOI register ([`IOAPIC_EOI`]).
    Register(u32),
    /// Write this low dword to the entry ([`remote_irr_clear`]); the caller then writes
    /// the entry as it is to stay.
    Toggle(u32),
}

/// How to EOI the pin whose entry's low dword reads `current`, on an I/O APIC of
/// version `version` (module doc § Trigger and polarity): its vector to the EOI register
/// from [`EOI_REGISTER_VERSION`], the entry masked and edge-triggered below it.
const fn pin_eoi(version: u8, current: u32) -> PinEoi
{
    if version >= EOI_REGISTER_VERSION
    {
        PinEoi::Register(current & REDIR_VECTOR)
    }
    else
    {
        PinEoi::Toggle(remote_irr_clear(current))
    }
}

// ── Stuck-entry check ─────────────────────────────────────────────────────────

/// About how often each CPU with level lines checks them (module doc § Stuck entries).
const CHECK_PERIOD_MS: u64 = 100;

/// The clock counts between two checks, [`CHECK_PERIOD_MS`] of them, at
/// `ticks_per_second` ticks of `tick_period` clock counts a second; at least one tick.
const fn check_period(ticks_per_second: u64, tick_period: u64) -> u64
{
    let ticks = ticks_per_second.saturating_mul(CHECK_PERIOD_MS) / 1000;
    tick_period.saturating_mul(if ticks == 0 { 1 } else { ticks })
}

/// A CPU's timer interrupt at clock `now`, its next check due from `due`: when the
/// check after this one is due, `period` clock counts on, or `None` while this one is
/// not due.
const fn check_step(now: u64, due: u64, period: u64) -> Option<u64>
{
    if now < due
    {
        return None;
    }
    Some(now.saturating_add(period))
}

/// A route change that moves a CPU's level-line count ([`level_lines_after`]).
#[derive(Clone, Copy)]
enum RouteChange
{
    /// A line is routed to the CPU ([`route`]).
    Routed,
    /// A line is released from it ([`unroute`]).
    Released,
}

/// A CPU's level-line count `count` after `change` of a line whose kept low dword is
/// `low`: one more or one fewer for a level-triggered line, unchanged for an
/// edge-triggered one.
const fn level_lines_after(count: u16, low: u32, change: RouteChange) -> u16
{
    if low & REDIR_LEVEL == 0
    {
        return count;
    }
    match change
    {
        RouteChange::Routed => count.saturating_add(1),
        RouteChange::Released => count.saturating_sub(1),
    }
}

/// Whether an entry whose low dword reads `low` is stuck on `vector` unless a delivery
/// of it is held: unmasked, level-triggered, Remote IRR set, and delivering `vector`.
const fn reads_stuck(low: u32, vector: u8) -> bool
{
    low & (REDIR_MASK | REDIR_LEVEL | REDIR_REMOTE_IRR) == (REDIR_LEVEL | REDIR_REMOTE_IRR)
        && low & REDIR_VECTOR == vector as u32
}

/// The stuck-entry check's judgement of one line ([`judge`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict
{
    /// The entry is live, or mid-cycle: forget any suspicion.
    Clear,
    /// Stuck at this check, not at the one before.
    Suspect,
    /// Stuck at this check and the one before: EOI the pin.
    Recover,
}

/// Judge a line whose entry's low dword reads `low`, routed to this CPU on `vector`,
/// with the marks word `marks` (suspect when it read stuck at the check before), and
/// `held` reading whether this CPU's local APIC holds `vector` in its IRR or ISR, called
/// only for an entry that reads stuck, after the entry's read (module doc § Stuck
/// entries).
fn judge(low: u32, vector: u8, marks: u32, held: impl FnOnce() -> bool) -> Verdict
{
    if !reads_stuck(low, vector) || held()
    {
        Verdict::Clear
    }
    else if marks & MARK_SUSPECT != 0
    {
        Verdict::Recover
    }
    else
    {
        Verdict::Suspect
    }
}

/// [`KeptEntry::marks`] bit: the line read stuck at its CPU's last check. The bits
/// below it count the line's recoveries.
const MARK_SUSPECT: u32 = 1 << 31;

/// A line's `marks` word after a check judged it `verdict`: the suspect bit set for
/// [`Verdict::Suspect`], and clear otherwise, with one more recovery counted for
/// [`Verdict::Recover`] (the count stops at its largest value).
const fn marks_after(marks: u32, verdict: Verdict) -> u32
{
    let recoveries = marks & !MARK_SUSPECT;
    match verdict
    {
        Verdict::Clear => recoveries,
        Verdict::Suspect => recoveries | MARK_SUSPECT,
        Verdict::Recover =>
        {
            if recoveries < !MARK_SUSPECT
            {
                recoveries.wrapping_add(1)
            }
            else
            {
                recoveries
            }
        }
    }
}

/// Whether a line's `recoveries`th recovery is logged: the 1st, 2nd, 4th, 8th and every
/// later power of two, so a line that loses its EOIs often logs a line per doubling.
const fn warns_at(recoveries: u32) -> bool
{
    recoveries.is_power_of_two()
}

/// The low dword of a masked redirection entry delivering `vector` in fixed mode
/// to a physical destination, with `mode`'s trigger and polarity
/// (`IRQ_MODE_LEVEL`, `IRQ_MODE_ACTIVE_LOW` in `abi/syscall`; bits outside them are
/// ignored, since the syscall refuses them).
const fn redirection_low(vector: u8, mode: u32) -> u32
{
    let mut low = REDIR_MASK | REDIR_FIXED | (vector as u32);
    if mode as u64 & syscall::IRQ_MODE_LEVEL != 0
    {
        low |= REDIR_LEVEL;
    }
    if mode as u64 & syscall::IRQ_MODE_ACTIVE_LOW != 0
    {
        low |= REDIR_ACTIVE_LOW;
    }
    low
}

// ── Per-IOAPIC state ──────────────────────────────────────────────────────────

#[derive(Copy, Clone)]
struct IoApicState
{
    phys_base: u64,
    gsi_base: u32,
    pin_count: u32,
    /// The version register's version field, which says how a pin is EOI'd
    /// ([`pin_eoi`]).
    version: u8,
}

const EMPTY_STATE: IoApicState = IoApicState {
    phys_base: 0,
    gsi_base: 0,
    pin_count: 0,
    version: 0,
};

/// Discovered I/O APICs, populated once by [`init`] from
/// `kernel_mmio.ioapics[..]` (with a single-entry fallback when the bootloader
/// reports none).
///
/// Written exactly once during Phase 5 `init`, single-threaded;
/// subsequent reads happen from IRQ paths after SMP is active and observe a
/// fully-written value because the write precedes SMP bring-up.
static mut IOAPICS: [IoApicState; MAX_IOAPICS] = [EMPTY_STATE; MAX_IOAPICS];
static mut IOAPIC_COUNT: usize = 0;

/// Serialises the `IOREGSEL`/`IOWIN` access sequences and the EOI-register writes of
/// [`route`], [`mask`], [`unmask`], [`release_lost`] and the stuck-entry check across
/// CPUs, their accesses to the kept entries, and the device-interrupt EOI against them
/// ([`serialized`]; module doc § Locking). A leaf lock: nothing is acquired while it is
/// held.
static IOAPIC_LOCK: crate::sync::Spinlock = crate::sync::Spinlock::new();

// ── Kept entries ──────────────────────────────────────────────────────────────

/// One GSI's kept state: the low dword [`route`] programmed (module doc § Kept entries)
/// and the stuck-entry check's marks (§ Stuck entries). Zero, the allocation's fill, is
/// the state of a GSI never routed.
struct KeptEntry
{
    /// The low dword [`route`] programmed, masked: written by [`route`], read by
    /// [`mask`], [`unmask`] and the check, under `IOAPIC_LOCK`.
    low: AtomicU32,
    /// [`MARK_SUSPECT`] and the line's recovery count: read and written by the check,
    /// and its suspect bit cleared by [`route`], under `IOAPIC_LOCK`.
    marks: AtomicU32,
}

impl KeptEntry
{
    /// The state of a GSI never routed.
    #[cfg(test)]
    const fn zeroed() -> Self
    {
        Self {
            low: AtomicU32::new(0),
            marks: AtomicU32::new(0),
        }
    }
}

/// Base of the kept entries (module doc § Kept entries), one [`KeptEntry`] per GSI below
/// [`KEPT_ENTRY_COUNT`]; null before [`init_entry_storage`]. Every access to an entry's
/// words holds `IOAPIC_LOCK`, which orders them.
#[cfg(not(test))]
static KEPT_ENTRIES: core::sync::atomic::AtomicPtr<KeptEntry> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

/// Number of entries at [`KEPT_ENTRIES`], stored before its base is published.
#[cfg(not(test))]
static KEPT_ENTRY_COUNT: AtomicU32 = AtomicU32::new(0);

/// Allocate the kept entries for the GSIs the discovered I/O APICs cover
/// ([`gsi_limit`]), zero-filled, from the boot allocator: a table sized by the
/// discovered hardware, so no ceiling is paid for in BSS. Halts the boot when no
/// run of pages is long enough (`sched::alloc_zeroed_slab`). Called once on the BSP
/// at Phase 5, right after [`init`] and before any GSI is routed; the table lives
/// for the kernel's lifetime.
#[cfg(not(test))]
pub fn init_entry_storage(allocator: &mut crate::mm::BuddyAllocator)
{
    let count = gsi_limit();
    // At most ROOT_IRQ_COUNT (32768) entries, so the byte count does not saturate; a
    // table of no GSIs still takes one entry, which no GSI reaches.
    let bytes = (count as usize)
        .max(1)
        .saturating_mul(core::mem::size_of::<KeptEntry>());
    let base =
        crate::sched::alloc_zeroed_slab::<KeptEntry>(bytes, allocator, "IOAPIC_KEPT_ENTRIES");
    KEPT_ENTRY_COUNT.store(count, Ordering::Relaxed);
    KEPT_ENTRIES.store(base, Ordering::Release);
}

/// The kept entries, empty before [`init_entry_storage`].
#[cfg(not(test))]
fn kept_entries() -> &'static [KeptEntry]
{
    let base = KEPT_ENTRIES.load(Ordering::Acquire);
    if base.is_null()
    {
        return &[];
    }
    let count = KEPT_ENTRY_COUNT.load(Ordering::Relaxed) as usize;
    // SAFETY: init_entry_storage allocated at least `count` zero-filled entries at
    // `base` and stored `count` before publishing `base` (Release, paired with the
    // Acquire above); a zeroed KeptEntry is two zero AtomicU32s, valid values, and the
    // table is never freed.
    unsafe { core::slice::from_raw_parts(base, count) }
}

/// GSI `gsi`'s kept entry in `table`, or `None` for a GSI past it.
fn kept_entry(table: &[KeptEntry], gsi: u32) -> Option<&KeptEntry>
{
    table.get(usize::try_from(gsi).ok()?)
}

/// Whether [`kept_write`] writes an entry masked or unmasked.
#[derive(Clone, Copy)]
enum Masking
{
    Masked,
    Unmasked,
}

/// The low dword written for an entry whose kept low dword is `kept`: the kept
/// word with the mask bit set or clear, every other field as [`route`] programmed
/// it.
const fn kept_write(kept: u32, masking: Masking) -> u32
{
    match masking
    {
        Masking::Masked => kept | REDIR_MASK,
        Masking::Unmasked => kept & !REDIR_MASK,
    }
}

/// Where a GSI's redirection entry is, and its kept state ([`entry_of`]).
#[cfg(not(test))]
struct Entry
{
    /// The I/O APIC's physical base.
    base: u64,
    /// The I/O APIC's version ([`pin_eoi`]).
    version: u8,
    /// The intra-I/O APIC pin.
    pin: u32,
    kept: &'static KeptEntry,
}

/// The entry of `gsi`, or `None` for a GSI no discovered I/O APIC owns or one past
/// the kept table (above the Interrupt id space, which no route reaches).
#[cfg(not(test))]
fn entry_of(gsi: u32) -> Option<Entry>
{
    let (state, pin) = lookup_ioapic_for_gsi(gsi)?;
    Some(Entry {
        base: state.phys_base,
        version: state.version,
        pin,
        kept: kept_entry(kept_entries(), gsi)?,
    })
}

/// One past the highest GSI the I/O APICs in `states` cover, capped at `ceiling`: the
/// routing table's line count.
fn gsi_limit_of(states: &[IoApicState], ceiling: u32) -> u32
{
    states
        .iter()
        .map(|s| s.gsi_base.saturating_add(s.pin_count))
        .max()
        .unwrap_or(0)
        .min(ceiling)
}

/// One past the highest GSI the discovered I/O APICs cover, capped at the Interrupt id
/// space (`super::ROOT_IRQ_COUNT`): the number of lines the routing table needs. Zero
/// before [`init`].
#[cfg(not(test))]
#[must_use]
pub fn gsi_limit() -> u32
{
    gsi_limit_of(discovered(), super::ROOT_IRQ_COUNT)
}

/// The I/O APICs [`init`] found; empty before it.
#[cfg(not(test))]
fn discovered() -> &'static [IoApicState]
{
    // SAFETY: IOAPIC_COUNT is written exactly once during init, before any reader.
    let count = unsafe { IOAPIC_COUNT };
    // SAFETY: IOAPICS is written exactly once during init, before any reader;
    // entries [0..count) are initialized.
    unsafe {
        core::slice::from_raw_parts(core::ptr::addr_of!(IOAPICS).cast::<IoApicState>(), count)
    }
}

/// Whether a discovered I/O APIC implements `gsi`.
#[cfg(not(test))]
#[must_use]
pub fn owns(gsi: u32) -> bool
{
    lookup_ioapic_for_gsi(gsi).is_some()
}

/// Locate the IOAPIC owning `gsi`. Returns its state and the intra-I/O APIC pin.
fn lookup_ioapic_for_gsi(gsi: u32) -> Option<(IoApicState, u32)>
{
    // SAFETY: IOAPIC_COUNT and IOAPICS are written exactly once during init,
    // before any IRQ delivery; reads observe the fully-written value.
    let count = unsafe { IOAPIC_COUNT };
    let base = core::ptr::addr_of!(IOAPICS).cast::<IoApicState>();
    for i in 0..count
    {
        // SAFETY: i < count ≤ MAX_IOAPICS.
        let entry = unsafe { base.add(i) };
        // SAFETY: entries [0..count) are initialized.
        let s = unsafe { *entry };
        if let Some(pin) = gsi.checked_sub(s.gsi_base)
            && pin < s.pin_count
        {
            return Some((s, pin));
        }
    }
    None
}

// ── Register access ───────────────────────────────────────────────────────────

/// The register indices of pin `pin`'s redirection entry: its low dword and its high
/// dword. A pin is below [`IOAPIC_MAX_PINS`] (256), so neither wraps.
const fn redirection_regs(pin: u32) -> (u32, u32)
{
    let low = pin.wrapping_mul(2).wrapping_add(0x10);
    (low, low.wrapping_add(1))
}

/// Write `val` to register `reg` of the IOAPIC at `phys_base`.
///
/// # Safety
/// Must only be called after Phase 3 (direct map active) with a valid IOAPIC
/// physical base, either from single-threaded [`init`] or with `IOAPIC_LOCK`
/// held across the caller's whole access sequence.
unsafe fn ioapic_write(phys_base: u64, reg: u32, val: u32)
{
    let base = super::paging::direct_map_base().wrapping_add(phys_base) as usize;
    #[expect(
        clippy::multiple_unsafe_ops_per_block,
        reason = "both accesses are to the IOREGSEL/IOWIN pair of the I/O APIC at `phys_base`"
    )]
    // SAFETY: phys_base is a valid IOAPIC MMIO base mapped through the direct
    // map; IOREGSEL/IOWIN offsets are within IOAPIC register range; volatile
    // ensures proper ordering of register select and data writes.
    unsafe {
        core::ptr::write_volatile(base.wrapping_add(IOREGSEL) as *mut u32, reg);
        core::ptr::write_volatile(base.wrapping_add(IOWIN) as *mut u32, val);
    }
}

/// Read register `reg` of the IOAPIC at `phys_base`.
///
/// # Safety
/// Same as [`ioapic_write`].
unsafe fn ioapic_read(phys_base: u64, reg: u32) -> u32
{
    let base = super::paging::direct_map_base().wrapping_add(phys_base) as usize;
    #[expect(
        clippy::multiple_unsafe_ops_per_block,
        reason = "both accesses are to the IOREGSEL/IOWIN pair of the I/O APIC at `phys_base`"
    )]
    // SAFETY: see ioapic_write.
    unsafe {
        core::ptr::write_volatile(base.wrapping_add(IOREGSEL) as *mut u32, reg);
        core::ptr::read_volatile(base.wrapping_add(IOWIN) as *const u32)
    }
}

// ── Public interface ──────────────────────────────────────────────────────────

/// Initialise every I/O APIC reported by the bootloader: read its pin count
/// and version from the version register, mask all entries.
///
/// # Safety
/// Must be called from a single-threaded context after Phase 3 completes and
/// after `kernel_mmio` has been captured.
#[cfg(not(test))]
#[expect(
    clippy::large_stack_frames,
    reason = "`buf`, the bootloader's I/O APIC table copied out of `BootInfo`: `MAX_IOAPICS` \
              (128) 24 B entries, 3 KiB, on the 64 KiB boot handoff stack (Phase 5)"
)]
pub unsafe fn init()
{
    let mut buf = [IoApicEntry::default(); MAX_IOAPICS];
    let entries = super::platform::ioapics_into(&mut buf);

    let count = entries.len().min(MAX_IOAPICS);
    // SAFETY: single-threaded init phase, before any reader of IOAPICS: no other
    // reference to it exists while this one does.
    let states = unsafe { &mut *core::ptr::addr_of_mut!(IOAPICS) };
    for ((i, entry), state) in entries.iter().take(count).enumerate().zip(states)
    {
        // SAFETY: single-threaded init phase after Phase 3; direct map active.
        let ver = unsafe { ioapic_read(entry.phys_base, IOAPICVER) };
        let max_entry = (ver >> 16) & 0xFF;
        let version = (ver & 0xFF) as u8;
        // At most 256: the field is eight bits wide.
        let pin_count = max_entry.saturating_add(1);

        // SAFETY: single-threaded init phase; reading IOAPICID register.
        let ioapic_id = unsafe { ioapic_read(entry.phys_base, IOAPICID) };

        *state = IoApicState {
            phys_base: entry.phys_base,
            gsi_base: entry.gsi_base,
            pin_count,
            version,
        };

        crate::kprintln_serial!(
            "ioapic: found, index={} base={:#x} id={:#x} gsi_base={} pins={} version={:#x}",
            i,
            entry.phys_base,
            ioapic_id,
            entry.gsi_base,
            pin_count,
            version
        );
        if entry.gsi_base.saturating_add(pin_count) > super::ROOT_IRQ_COUNT
        {
            crate::kprintln!(
                warn: "ioapic: GSIs past the interrupt id space not routable, index={} first={} limit={}",
                i,
                super::ROOT_IRQ_COUNT.max(entry.gsi_base),
                super::ROOT_IRQ_COUNT
            );
        }

        // SAFETY: single-threaded init phase: no concurrent access.
        unsafe { mask_every_entry(state) };
    }

    // SAFETY: single-threaded init phase; pre-SMP write.
    unsafe {
        IOAPIC_COUNT = count;
    }
}

/// Mask every redirection entry of the I/O APIC `state` describes, each naming no
/// vector and no destination.
///
/// # Safety
/// `state` is a discovered I/O APIC, the direct map is active, and nothing else accesses
/// its registers: at boot, single-threaded, or with `IOAPIC_LOCK` held.
#[cfg(not(test))]
unsafe fn mask_every_entry(state: &IoApicState)
{
    for pin in 0..state.pin_count
    {
        let (low_reg, high_reg) = redirection_regs(pin);
        // SAFETY: the caller's contract; the entry is masked by this write.
        unsafe {
            ioapic_write(state.phys_base, low_reg, REDIR_MASK);
        }
        // SAFETY: as for the low dword; the entry is masked now.
        unsafe {
            ioapic_write(state.phys_base, high_reg, 0);
        }
    }
}

/// Mask every entry of every I/O APIC on the wake from a sleep, over which each may have
/// lost its registers or kept them. The routed lines follow ([`restore`]).
///
/// # Safety
/// After [`init`].
#[cfg(not(test))]
pub unsafe fn resume()
{
    // SAFETY: the flags go to the unlock_raw below.
    let saved = unsafe { IOAPIC_LOCK.lock_raw() };
    for state in discovered()
    {
        // SAFETY: a discovered I/O APIC, after Phase 3; IOAPIC_LOCK is held.
        unsafe { mask_every_entry(state) };
    }
    // SAFETY: paired with the lock_raw above.
    unsafe { IOAPIC_LOCK.unlock_raw(saved) };
}

/// Where a redirection entry delivers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Destination
{
    /// The local APIC with this id, in physical destination mode (so at most
    /// `0xFF`), in the compatibility format.
    Physical(u8),
    /// The interrupt remapping entry with this handle, in the remappable
    /// format (`super::remap`).
    Remapped(u16),
}

/// The low and high dwords of a masked redirection entry delivering `vector`
/// with `mode`'s trigger and polarity to `destination`: in the compatibility
/// format, the destination APIC id in bits 31:24 of the high dword (entry bits
/// 63:56); in the remappable format, the handle ([`super::remap::redirection`]),
/// the vector kept for the EOI that clears a level entry's Remote IRR.
const fn redirection_entry(vector: u8, mode: u32, destination: Destination) -> (u32, u32)
{
    let low = redirection_low(vector, mode);
    match destination
    {
        Destination::Physical(apic_id) => (low, (apic_id as u32) << 24),
        Destination::Remapped(handle) => super::remap::redirection(handle, low),
    }
}

/// Program a redirection entry for `gsi` to deliver `vector` to `destination`, a
/// device vector of CPU `cpu`.
///
/// The entry is programmed masked ([`program`]); call [`unmask`] when ready to
/// receive. A level-triggered line counts among `cpu`'s level lines until
/// [`unroute`]. A GSI no discovered I/O APIC owns, or one past the kept table, is left
/// alone (`interrupts::route_device_irq` checks [`owns`] first).
///
/// # Safety
/// Must only be called after [`init`], under `irq`'s routing lock.
#[cfg(not(test))]
pub unsafe fn route(gsi: u32, cpu: usize, vector: u8, destination: Destination, mode: u32)
{
    // SAFETY: the caller's contract is the callee's.
    let Some(low) = (unsafe { program(gsi, vector, destination, mode) })
    else
    {
        return;
    };
    if let Some(row) = vector_row(cpu)
    {
        let count = row.level_lines.load(Ordering::Relaxed);
        row.level_lines.store(
            level_lines_after(count, low, RouteChange::Routed),
            Ordering::Relaxed,
        );
    }
}

/// Program the entry of `gsi`, a line [`route`] routed, again as that did, masked, after
/// [`resume`] masked it over a sleep. The line stays counted among its CPU's level lines.
///
/// # Safety
/// As for [`route`].
#[cfg(not(test))]
pub unsafe fn restore(gsi: u32, vector: u8, destination: Destination, mode: u32)
{
    // SAFETY: the caller's contract is the callee's.
    unsafe { program(gsi, vector, destination, mode) };
}

/// Program `gsi`'s entry, masked, to deliver `vector` to `destination`, and return its
/// low dword, which it keeps for [`mask`] and [`unmask`] (module doc § Kept entries);
/// `None`, with nothing written, for a GSI without an entry ([`entry_of`]).
///
/// Uses fixed delivery, with the trigger mode and polarity `mode` names
/// ([`redirection_entry`]). An entry whose Remote IRR a stale level delivery
/// left set has its pin EOI'd first ([`pin_eoi`]). The line starts unsuspected by the
/// stuck-entry check (module doc § Stuck entries).
///
/// # Safety
/// As for [`route`].
#[cfg(not(test))]
unsafe fn program(gsi: u32, vector: u8, destination: Destination, mode: u32) -> Option<u32>
{
    let entry = entry_of(gsi)?;
    let (low, high) = redirection_entry(vector, mode, destination);
    let (low_reg, high_reg) = redirection_regs(entry.pin);

    // SAFETY: the flags go to the unlock_raw below.
    let saved = unsafe { IOAPIC_LOCK.lock_raw() };
    // SAFETY: caller ensures init() has completed; IOAPIC_LOCK, held, covers the
    // select/window pair.
    let current = unsafe { ioapic_read(entry.base, low_reg) };
    if current & REDIR_REMOTE_IRR != 0
    {
        // SAFETY: init() has completed; IOAPIC_LOCK is held; the entry is
        // programmed whole below.
        unsafe { eoi_pin(&entry, low_reg, current) };
    }
    #[expect(
        clippy::multiple_unsafe_ops_per_block,
        reason = "both accesses are to pin `pin`'s redirection entry of the I/O APIC at `base`, \
                  under the IOAPIC_LOCK held here"
    )]
    // SAFETY: caller ensures init() has completed; entry remains masked
    // until unmask(). IOAPIC_LOCK, held, covers every select/window pair.
    unsafe {
        ioapic_write(entry.base, low_reg, low);
        ioapic_write(entry.base, high_reg, high);
    }
    entry.kept.low.store(low, Ordering::Relaxed);
    let marks = entry.kept.marks.load(Ordering::Relaxed);
    entry
        .kept
        .marks
        .store(marks_after(marks, Verdict::Clear), Ordering::Relaxed);
    // SAFETY: paired with the lock_raw above.
    unsafe { IOAPIC_LOCK.unlock_raw(saved) };
    Some(low)
}

/// Release `gsi`'s route to CPU `cpu`: mask its entry ([`mask`]), and take a
/// level-triggered line off `cpu`'s level lines. Called by
/// `interrupts::unroute_device_irq` for a line [`route`] programmed, before the line's
/// vector is released.
///
/// # Safety
/// Must only be called after [`init`], under `irq`'s routing lock.
#[cfg(not(test))]
pub unsafe fn unroute(gsi: u32, cpu: usize)
{
    // SAFETY: the caller's contract covers write_kept's.
    let Some(low) = (unsafe { write_kept(gsi, Masking::Masked) })
    else
    {
        return;
    };
    if let Some(row) = vector_row(cpu)
    {
        let count = row.level_lines.load(Ordering::Relaxed);
        row.level_lines.store(
            level_lines_after(count, low, RouteChange::Released),
            Ordering::Relaxed,
        );
    }
}

/// EOI `entry`'s pin, whose low dword reads `current`, at register `low_reg`, the way
/// its I/O APIC's version allows ([`pin_eoi`]): its vector to the EOI register, or the
/// entry written masked and edge-triggered, after which the caller writes the entry as
/// it is to stay. Returns which of the two it did.
///
/// # Safety
/// After [`init`], with `IOAPIC_LOCK` held.
#[cfg(not(test))]
unsafe fn eoi_pin(entry: &Entry, low_reg: u32, current: u32) -> PinEoi
{
    let eoi = pin_eoi(entry.version, current);
    match eoi
    {
        PinEoi::Register(vector) =>
        {
            let base = super::paging::direct_map_base().wrapping_add(entry.base) as usize;
            // SAFETY: `entry.base` is a discovered I/O APIC's MMIO base, mapped through the
            // direct map, and its version has the EOI register at IOAPIC_EOI.
            unsafe { core::ptr::write_volatile(base.wrapping_add(IOAPIC_EOI) as *mut u32, vector) };
        }
        PinEoi::Toggle(clear) =>
        {
            // SAFETY: the caller holds IOAPIC_LOCK after init().
            unsafe { ioapic_write(entry.base, low_reg, clear) };
        }
    }
    eoi
}

/// End the delivery that `gsi`'s entry, masked, still waits an EOI for, when it
/// does: one its CPU accepted while it was stopped, or just before, and lost to
/// the INIT that started it again (module doc § Trigger and polarity). A GSI no
/// discovered I/O APIC owns, or one past the kept table, is left alone.
#[cfg(not(test))]
pub fn release_lost(gsi: u32)
{
    let Some(entry) = entry_of(gsi)
    else
    {
        return;
    };
    let (low_reg, _) = redirection_regs(entry.pin);
    // SAFETY: the flags go to the unlock_raw below.
    let saved = unsafe { IOAPIC_LOCK.lock_raw() };
    // SAFETY: init() has completed (a line is routed); IOAPIC_LOCK, held, covers
    // the select/window pair.
    let current = unsafe { ioapic_read(entry.base, low_reg) };
    if current & REDIR_REMOTE_IRR != 0
        // SAFETY: IOAPIC_LOCK is held after init().
        && let PinEoi::Toggle(_) = unsafe { eoi_pin(&entry, low_reg, current) }
    {
        let kept = entry.kept.low.load(Ordering::Relaxed);
        // SAFETY: IOAPIC_LOCK is held after init().
        unsafe { ioapic_write(entry.base, low_reg, kept_write(kept, Masking::Masked)) };
    }
    // SAFETY: paired with the lock_raw above.
    unsafe { IOAPIC_LOCK.unlock_raw(saved) };
}

/// Check the level-triggered lines routed to the executing CPU for a stuck entry, when
/// the check is due at clock `now`, the timer interrupt's (module doc § Stuck entries).
/// Called from `timer::timer_isr` on every tick, with interrupts disabled, `tick_period`
/// being the tick's period in clock counts; a CPU with no level line pays one load.
#[cfg(not(test))]
pub fn check_stuck_entries(now: u64, tick_period: u64)
{
    let cpu = super::cpu::current_cpu() as usize;
    let Some(row) = vector_row(cpu)
    else
    {
        return;
    };
    if row.level_lines.load(Ordering::Relaxed) == 0
    {
        return;
    }
    let period = check_period(super::timer::ticks_per_second(), tick_period);
    let Some(next) = check_step(now, row.check_due.load(Ordering::Relaxed), period)
    else
    {
        return;
    };
    row.check_due.store(next, Ordering::Relaxed);
    for (index, slot) in row.slots.iter().enumerate()
    {
        // One slot per gate entry, so the WARN below runs outside the gate (module doc
        // § Stuck entries).
        let recovered = crate::irq::within_own_gate(|| match (slot.load(), vector_at(index))
        {
            (Slot::Line(gsi), Some(vector)) => check_line(gsi, vector).map(|n| (gsi, vector, n)),
            _ => None,
        });
        if let Some(Some((gsi, vector, recoveries))) = recovered
        {
            crate::kprintln!(
                warn: "ioapic: stuck entry recovered, gsi={} vector={} cpu={} recoveries={}",
                gsi,
                vector,
                cpu,
                recoveries
            );
        }
    }
}

/// The clock from which the executing CPU's next stuck-entry check is due, `u64::MAX` on
/// a CPU with no level line: what a CPU that stops its tick arms its timer for
/// (`sched::idle_tick`). Called after the timer interrupt's own check, with interrupts
/// disabled.
#[cfg(not(test))]
pub fn check_due() -> u64
{
    vector_row(super::cpu::current_cpu() as usize)
        .filter(|row| row.level_lines.load(Ordering::Relaxed) != 0)
        .map_or(u64::MAX, |row| row.check_due.load(Ordering::Relaxed))
}

/// Judge line `gsi`, routed to the executing CPU on `vector`, and EOI its pin when it
/// reads stuck at two checks in a row (module doc § Stuck entries). Returns the line's
/// recovery count when this recovery is one to log at WARN ([`warns_at`]), which the
/// caller logs after the gate's exit. Called inside the CPU's delivery gate, with
/// interrupts disabled.
#[cfg(not(test))]
fn check_line(gsi: u32, vector: u8) -> Option<u32>
{
    let entry = entry_of(gsi)?;
    let (low_reg, _) = redirection_regs(entry.pin);
    // SAFETY: the flags go to the unlock_raw below.
    let saved = unsafe { IOAPIC_LOCK.lock_raw() };
    let kept = entry.kept.low.load(Ordering::Relaxed);
    let marks = entry.kept.marks.load(Ordering::Relaxed);
    // An edge-triggered line has no Remote IRR to stick.
    let verdict = (kept & REDIR_LEVEL != 0).then(|| {
        // SAFETY: init() has completed (a line is routed); IOAPIC_LOCK, held, covers
        // the select/window pair.
        let current = unsafe { ioapic_read(entry.base, low_reg) };
        let verdict = judge(current, vector, marks, || {
            super::interrupts::vector_held(vector)
        });
        if verdict == Verdict::Recover
        {
            // SAFETY: IOAPIC_LOCK is held after init().
            if let PinEoi::Toggle(_) = unsafe { eoi_pin(&entry, low_reg, current) }
            {
                // The entry read unmasked: write it back unmasked, from its kept word.
                // SAFETY: IOAPIC_LOCK is held after init().
                unsafe { ioapic_write(entry.base, low_reg, kept_write(kept, Masking::Unmasked)) };
            }
        }
        verdict
    });
    let marks = marks_after(marks, verdict.unwrap_or(Verdict::Clear));
    entry.kept.marks.store(marks, Ordering::Relaxed);
    // SAFETY: paired with the lock_raw above.
    unsafe { IOAPIC_LOCK.unlock_raw(saved) };
    let recoveries = marks & !MARK_SUSPECT;
    (verdict == Some(Verdict::Recover) && warns_at(recoveries)).then_some(recoveries)
}

/// Write `gsi`'s redirection entry from its kept low dword, masked or unmasked
/// ([`kept_write`]), and return the kept low dword; a GSI with no kept word
/// ([`entry_of`]) is left alone, and gives `None`.
///
/// # Safety
/// Must only be called after [`init`].
#[cfg(not(test))]
unsafe fn write_kept(gsi: u32, masking: Masking) -> Option<u32>
{
    let entry = entry_of(gsi)?;
    let (reg, _) = redirection_regs(entry.pin);
    // SAFETY: the flags go to the unlock_raw below.
    let saved = unsafe { IOAPIC_LOCK.lock_raw() };
    let kept = entry.kept.low.load(Ordering::Relaxed);
    // SAFETY: caller ensures init() has completed; IOAPIC_LOCK, held, covers the
    // select/window pair and keeps `kept` the word route last kept.
    unsafe { ioapic_write(entry.base, reg, kept_write(kept, masking)) };
    // SAFETY: paired with the lock_raw above.
    unsafe { IOAPIC_LOCK.unlock_raw(saved) };
    Some(kept)
}

/// Run `f`, an EOI of a device interrupt (`interrupts::acknowledge`), under
/// `IOAPIC_LOCK`, so the EOI's broadcast to the I/O APICs overlaps no entry write of
/// [`route`], [`mask`], [`unmask`] or a pin EOI ([`release_lost`],
/// [`check_stuck_entries`]; module doc § Locking). `f` takes no lock.
#[cfg(not(test))]
pub fn serialized(f: impl FnOnce())
{
    // SAFETY: the flags go to the unlock_raw below.
    let saved = unsafe { IOAPIC_LOCK.lock_raw() };
    f();
    // SAFETY: paired with the lock_raw above.
    unsafe { IOAPIC_LOCK.unlock_raw(saved) };
}

/// Mask (suppress delivery of) the redirection entry for `gsi`: write its kept low
/// dword with the mask bit set (module doc § Kept entries). A GSI never routed is
/// written masked as [`init`] left it.
///
/// # Safety
/// Must only be called after [`init`].
#[cfg(not(test))]
pub unsafe fn mask(gsi: u32)
{
    // SAFETY: the caller's contract is write_kept's.
    unsafe { write_kept(gsi, Masking::Masked) };
}

/// Unmask (enable delivery of) the redirection entry for `gsi`: write its kept low
/// dword with the mask bit clear (module doc § Kept entries).
///
/// # Safety
/// Must only be called after [`init`] and after [`route`] has programmed the entry.
#[cfg(not(test))]
pub unsafe fn unmask(gsi: u32)
{
    // SAFETY: the caller's contract covers write_kept's.
    unsafe { write_kept(gsi, Masking::Unmasked) };
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests
{
    use super::*;

    fn table() -> [SlotEntry; DEVICE_VECTOR_COUNT]
    {
        [const { SlotEntry::free() }; DEVICE_VECTOR_COUNT]
    }

    /// The table index of device vector `vector`.
    fn index(vector: u8) -> usize
    {
        index_of(vector).expect("device vector")
    }

    /// Assign line `gsi` from the start of the table, as a fresh boot's first route does.
    fn assign(t: &[SlotEntry], gsi: u32) -> Option<u8>
    {
        assign_vector_in(t, Slot::Line(gsi), 0).map(|(vector, _)| vector)
    }

    #[test]
    fn a_released_vector_is_not_the_next_assigned()
    {
        // Defect caught: a vector freed while an interrupt is latched on it being
        // handed straight to the next GSI, which would take that interrupt.
        let t = table();
        let (first, next) = assign_vector_in(&t, Slot::Line(3), 0).expect("vector");
        let next = release_vector_in(&t, index(first), next);
        let (second, _) = assign_vector_in(&t, Slot::Line(4), next).expect("vector");
        assert_ne!(first, second);
    }

    #[test]
    fn a_release_at_the_cursor_moves_the_cursor_past_it()
    {
        // GSI 9 keeps vector index 5 while another GSI's route moves the cursor
        // onto index 5; releasing GSI 9 must not leave the next search starting there.
        let t = table();
        let (vector, _) = assign_vector_in(&t, Slot::Line(9), 5).expect("vector");
        assert_eq!(index(vector), 5);
        let cursor = release_vector_in(&t, 5, 5);
        assert_eq!(cursor, 6);
        let (vector, _) = assign_vector_in(&t, Slot::Line(4), cursor).expect("vector");
        assert_ne!(vector, DEVICE_VECTOR_BASE + 5);
    }

    #[test]
    fn a_release_behind_occupied_vectors_moves_the_cursor_past_it()
    {
        // Indices 0-10 held, the cursor back at 0 after a wrap, and the rest free:
        // releasing index 10 must not leave it the first free vector a search
        // from the cursor reaches.
        let t = table();
        for gsi in 0..=10
        {
            assign_vector_in(&t, Slot::Line(gsi), gsi as usize).expect("vector");
        }
        let cursor = release_vector_in(&t, 10, 0);
        let (vector, _) = assign_vector_in(&t, Slot::Line(4000), cursor).expect("vector");
        assert_ne!(vector, DEVICE_VECTOR_BASE + 10);
    }

    #[test]
    fn the_search_wraps_to_a_vector_freed_below_the_cursor()
    {
        // Every vector but index 1 assigned, and the search starting past index 1:
        // it must wrap round the end of the table to find index 1.
        let t = table();
        for gsi in 0..DEVICE_VECTOR_COUNT as u32
        {
            assign_vector_in(&t, Slot::Line(gsi), gsi as usize).expect("vector");
        }
        release_vector_in(&t, 1, 100);
        let (vector, _) = assign_vector_in(&t, Slot::Line(5000), 100).expect("vector");
        assert_eq!(vector, DEVICE_VECTOR_BASE + 1);
    }

    #[test]
    fn a_release_past_the_table_frees_nothing_and_keeps_the_cursor()
    {
        // Defect caught: an index past the table indexing out of bounds, which
        // halts the kernel, instead of freeing nothing.
        let t = table();
        let held = assign(&t, 7).expect("vector");
        assert_eq!(release_vector_in(&t, DEVICE_VECTOR_COUNT, 3), 3);
        assert_eq!(release_vector_in(&t, usize::MAX, 3), 3);
        assert_eq!(t[index(held)].load(), Slot::Line(7));
        assert_eq!(t.iter().filter(|entry| !entry.is_free()).count(), 1);
    }

    #[test]
    fn the_cursor_after_the_last_vector_is_the_first()
    {
        let t = table();
        let last = DEVICE_VECTOR_COUNT - 1;
        let (vector, cursor) = assign_vector_in(&t, Slot::Line(2), last).expect("vector");
        assert_eq!(index(vector), last);
        assert_eq!(cursor, 0);
        assert_eq!(index_after(usize::MAX, DEVICE_VECTOR_COUNT), 0);
    }

    #[test]
    fn a_search_from_past_the_table_starts_from_its_remainder()
    {
        let t = table();
        assert_eq!(first_free_from(&t, DEVICE_VECTOR_COUNT + 4), Some(4));
        assert_eq!(first_free_from(&[], 4), None);
    }

    #[test]
    fn a_vector_outside_the_device_range_has_no_index()
    {
        assert_eq!(index_of(DEVICE_VECTOR_BASE - 1), None);
        assert_eq!(index_of(DEVICE_VECTOR_BASE), Some(0));
        assert_eq!(index_of(DEVICE_VECTOR_LAST), Some(DEVICE_VECTOR_COUNT - 1));
        assert_eq!(index_of(DEVICE_VECTOR_LAST + 1), None);
    }

    #[test]
    fn a_physical_entry_names_the_apic_id_and_a_remapped_one_the_handle()
    {
        let (low, high) = redirection_entry(33, 0, Destination::Physical(5));
        assert_eq!((low, high), (REDIR_MASK | 0x21, 0x5 << 24));
        let (low, high) = redirection_entry(40, 0, Destination::Remapped(0x8001));
        // Handle bit 15 in low bit 11, bits 14:0 above the format bit.
        assert_eq!(low, REDIR_MASK | 0x28 | (0x1 << 11));
        assert_eq!(high, (1 << 17) | (1 << 16));
    }

    #[test]
    fn mode_zero_programs_an_edge_triggered_active_high_masked_entry()
    {
        let low = redirection_low(0x40, 0);
        assert_eq!(low, REDIR_MASK | 0x40);
    }

    #[test]
    fn the_mode_bits_set_the_trigger_and_polarity_bits()
    {
        let level = syscall::IRQ_MODE_LEVEL as u32;
        let active_low = syscall::IRQ_MODE_ACTIVE_LOW as u32;
        assert_eq!(
            redirection_low(0x41, level),
            REDIR_MASK | REDIR_LEVEL | 0x41
        );
        assert_eq!(
            redirection_low(0x42, active_low),
            REDIR_MASK | REDIR_ACTIVE_LOW | 0x42
        );
        assert_eq!(
            redirection_low(0x43, level | active_low),
            REDIR_MASK | REDIR_LEVEL | REDIR_ACTIVE_LOW | 0x43
        );
    }

    #[test]
    fn a_pin_without_an_eoi_register_is_eoid_by_a_masked_edge_write()
    {
        // Defect caught: a toggle that drops the polarity or the remappable-format bit,
        // or leaves the entry level-triggered or unmasked, which would not clear Remote
        // IRR or would deliver between the two writes.
        let stuck = REDIR_LEVEL | REDIR_REMOTE_IRR | 0x45;
        assert_eq!(pin_eoi(0x11, stuck), PinEoi::Toggle(REDIR_MASK | 0x45));
        let stuck = REDIR_LEVEL | REDIR_ACTIVE_LOW | REDIR_REMOTE_IRR | (1 << 11) | 0x45;
        assert_eq!(
            pin_eoi(0x11, stuck),
            PinEoi::Toggle(REDIR_MASK | REDIR_ACTIVE_LOW | (1 << 11) | 0x45)
        );
    }

    #[test]
    fn a_pin_from_version_0x20_is_eoid_through_the_eoi_register_with_its_vector()
    {
        // Defect caught: a version boundary off by one, or the register written with a
        // field other than the entry's vector, which would clear another line's bit.
        let stuck = REDIR_LEVEL | REDIR_ACTIVE_LOW | REDIR_REMOTE_IRR | (1 << 11) | 0x45;
        assert_eq!(pin_eoi(0x20, stuck), PinEoi::Register(0x45));
        assert_eq!(pin_eoi(0x21, stuck), PinEoi::Register(0x45));
        assert!(matches!(pin_eoi(0x1F, stuck), PinEoi::Toggle(_)));
    }

    /// The low dword of an unmasked level entry on `vector` whose Remote IRR is set.
    const fn stuck(vector: u8) -> u32
    {
        REDIR_LEVEL | REDIR_REMOTE_IRR | vector as u32
    }

    #[test]
    fn an_entry_not_stuck_is_cleared_without_reading_the_local_apic()
    {
        // Defect caught: recovering a masked entry mid-cycle (its delivery's EOI or its
        // drivers' acks still to come), an edge entry, or another line's vector.
        let unread = || -> bool { panic!("the local APIC read for an entry not stuck") };
        for low in [
            stuck(0x30) | REDIR_MASK,
            stuck(0x30) & !REDIR_LEVEL,
            stuck(0x30) & !REDIR_REMOTE_IRR,
            stuck(0x31),
        ]
        {
            assert_eq!(
                judge(low, 0x30, MARK_SUSPECT, unread),
                Verdict::Clear,
                "{low:#x}"
            );
        }
    }

    #[test]
    fn a_stuck_reading_whose_vector_the_cpu_holds_is_cleared()
    {
        // Defect caught: recovering a delivery accepted and not yet EOI'd, which
        // clears Remote IRR under a handler still to mask the line.
        assert_eq!(
            judge(stuck(0x30), 0x30, MARK_SUSPECT, || true),
            Verdict::Clear
        );
        assert_eq!(judge(stuck(0x30), 0x30, 0, || true), Verdict::Clear);
    }

    #[test]
    fn a_line_is_recovered_only_at_its_second_stuck_check_in_a_row()
    {
        // Defect caught: a recovery at the first stuck reading, which a message still
        // in transit to the local APIC makes, or a suspicion that survives a clear
        // reading between two stuck ones.
        let check = |marks: u32, low: u32| {
            let verdict = judge(low, 0x30, marks, || false);
            (verdict, marks_after(marks, verdict))
        };
        let (verdict, marks) = check(0, stuck(0x30));
        assert_eq!(verdict, Verdict::Suspect);
        let (verdict, marks) = check(marks, stuck(0x30) | REDIR_MASK);
        assert_eq!(verdict, Verdict::Clear);
        let (verdict, marks) = check(marks, stuck(0x30));
        assert_eq!(verdict, Verdict::Suspect);
        let (verdict, marks) = check(marks, stuck(0x30));
        assert_eq!(verdict, Verdict::Recover);
        assert_eq!(marks, 1);
        let (verdict, marks) = check(marks, stuck(0x30));
        assert_eq!((verdict, marks), (Verdict::Suspect, 1 | MARK_SUSPECT));
    }

    #[test]
    fn the_recovery_count_stops_at_its_largest_value()
    {
        // Defect caught: a count that wraps into the suspect bit.
        let most = !MARK_SUSPECT;
        assert_eq!(marks_after(most | MARK_SUSPECT, Verdict::Recover), most);
    }

    #[test]
    fn recoveries_warn_at_each_power_of_two()
    {
        // Defect caught: a line that loses its EOIs often logging every recovery, or
        // its first recovery going unlogged.
        let warned: Vec<u32> = (0..=16).filter(|&n| warns_at(n)).collect();
        assert_eq!(warned, [1, 2, 4, 8, 16]);
    }

    #[test]
    fn a_cpu_checks_once_a_period_whatever_the_interval_of_its_timer_interrupts()
    {
        // Defect caught: a due time that never moves on (a check on every interrupt) or
        // is never reached (no check at all), and a pacing by a count of interrupts,
        // which a CPU that takes few of them stretches past the period.
        let checks = |interrupts: &[u64]| {
            let mut due = 0;
            let mut checked_at = Vec::new();
            for &now in interrupts
            {
                if let Some(next) = check_step(now, due, 100)
                {
                    due = next;
                    checked_at.push(now);
                }
            }
            checked_at
        };
        let every: Vec<u64> = (1000..1250).collect();
        assert_eq!(checks(&every), [1000, 1100, 1200]);
        assert_eq!(checks(&[1000, 1090, 1100, 1350]), [1000, 1100, 1350]);
    }

    #[test]
    fn the_check_period_is_a_tenth_of_a_second_of_the_clock()
    {
        // Defect caught: a zero period (a check on every tick) or one that wraps.
        assert_eq!(check_period(1000, 3_000_000), 300_000_000);
        assert_eq!(check_period(0, 3_000_000), 3_000_000);
        assert_eq!(check_period(u64::MAX, 3_000_000), u64::MAX);
    }

    #[test]
    fn only_a_level_line_counts_among_a_cpus_level_lines()
    {
        // Defect caught: an edge line counted, so a CPU with none pays the check, or a
        // release that wraps a count of zero.
        let level = routed_low(
            0x30,
            syscall::IRQ_MODE_LEVEL as u32,
            Destination::Physical(1),
        );
        let edge = routed_low(0x31, 0, Destination::Physical(1));
        assert_eq!(level_lines_after(0, level, RouteChange::Routed), 1);
        assert_eq!(level_lines_after(1, edge, RouteChange::Routed), 1);
        assert_eq!(level_lines_after(1, level, RouteChange::Released), 0);
        assert_eq!(level_lines_after(1, edge, RouteChange::Released), 1);
        assert_eq!(level_lines_after(0, level, RouteChange::Released), 0);
    }

    /// The kept low dword `route` keeps for an entry delivering `vector` in `mode`
    /// to `destination`.
    fn routed_low(vector: u8, mode: u32, destination: Destination) -> u32
    {
        redirection_entry(vector, mode, destination).0
    }

    #[test]
    fn an_edge_entry_is_masked_and_unmasked_with_only_its_mask_bit_changed()
    {
        // Defect caught: a mask or unmask that drops the vector or sets the trigger
        // bit, which would deliver on another vector or as a level line.
        let kept = routed_low(0x30, 0, Destination::Physical(1));
        assert_eq!(kept_write(kept, Masking::Unmasked), 0x30);
        assert_eq!(kept_write(kept, Masking::Masked), REDIR_MASK | 0x30);
    }

    #[test]
    fn a_level_entry_keeps_its_trigger_and_polarity_through_mask_and_unmask()
    {
        // Defect caught: an unmask that writes a level line back edge-triggered or
        // active-high, which would lose its held assertion or invert it.
        let mode = (syscall::IRQ_MODE_LEVEL | syscall::IRQ_MODE_ACTIVE_LOW) as u32;
        let kept = routed_low(0x31, mode, Destination::Physical(2));
        let unmasked = REDIR_LEVEL | REDIR_ACTIVE_LOW | 0x31;
        assert_eq!(kept_write(kept, Masking::Unmasked), unmasked);
        assert_eq!(kept_write(kept, Masking::Masked), unmasked | REDIR_MASK);
    }

    #[test]
    fn a_remapped_entry_keeps_its_handle_bit_through_mask_and_unmask()
    {
        // Defect caught: an unmask that clears bit 11, which in the remappable
        // format names another interrupt remapping entry.
        let mode = syscall::IRQ_MODE_LEVEL as u32;
        let kept = routed_low(0x32, mode, Destination::Remapped(0x8001));
        let unmasked = REDIR_LEVEL | (1 << 11) | 0x32;
        assert_eq!(kept_write(kept, Masking::Unmasked), unmasked);
        assert_eq!(kept_write(kept, Masking::Masked), unmasked | REDIR_MASK);
    }

    #[test]
    fn a_gsi_never_routed_is_masked_as_init_left_it()
    {
        let table = [const { KeptEntry::zeroed() }; 4];
        let kept = kept_entry(&table, 3)
            .expect("kept entry")
            .low
            .load(Ordering::Relaxed);
        assert_eq!(kept_write(kept, Masking::Masked), REDIR_MASK);
    }

    #[test]
    fn a_gsi_past_the_kept_table_has_no_kept_word()
    {
        // Defect caught: a GSI past the table indexing out of bounds, which halts
        // the kernel, instead of leaving the entry alone.
        let table = [const { KeptEntry::zeroed() }; 24];
        assert!(kept_entry(&table, 23).is_some());
        assert!(kept_entry(&table, 24).is_none());
        assert!(kept_entry(&[], 0).is_none());
    }

    #[test]
    fn routed_gsis_get_distinct_device_vectors()
    {
        // GSIs past the old 23-gate range (a second I/O APIC's) are assigned too.
        let t = table();
        let a = assign(&t, 2).expect("vector");
        let b = assign(&t, 40).expect("vector");
        assert_ne!(a, b);
        assert_eq!(t[index(a)].load(), Slot::Line(2));
        assert_eq!(t[index(b)].load(), Slot::Line(40));
    }

    #[test]
    fn exhausted_vectors_refuse_a_new_gsi_until_one_is_released()
    {
        let t = table();
        for gsi in 0..DEVICE_VECTOR_COUNT as u32
        {
            assert!(assign(&t, gsi).is_some());
        }
        assert_eq!(assign(&t, 1000), None);
        release_vector_in(&t, 5, 0);
        assert!(t[5].is_free());
        assert_eq!(assign(&t, 1000), Some(DEVICE_VECTOR_BASE + 5));
    }

    #[test]
    fn a_message_target_and_a_gsi_share_one_row()
    {
        // A message-signaled target takes a vector of the same row as the lines,
        // and its release frees that vector without touching the GSI's.
        let t = table();
        let line = assign(&t, 9).expect("vector");
        let (message, _) = assign_vector_in(&t, Slot::Unbound, 0).expect("vector");
        assert_ne!(line, message);
        assert_eq!(t[index(message)].load(), Slot::Unbound);
        release_vector_in(&t, index(message), 0);
        assert!(t[index(message)].is_free());
        assert_eq!(t[index(line)].load(), Slot::Line(9));
    }

    #[test]
    fn gsi_zero_is_assignable()
    {
        // A free vector's entry is the zero word, so GSI 0 must not read as free.
        let t = table();
        let v = assign(&t, 0).expect("vector");
        assert_eq!(t[index(v)].load(), Slot::Line(0));
        assert_ne!(assign(&t, 1), Some(v));
    }

    #[test]
    fn device_vectors_avoid_the_exception_timer_ipi_and_spurious_vectors()
    {
        use crate::arch::current::interrupts::{IPI_VECTOR_TLB_SHOOTDOWN, IPI_VECTOR_WAKEUP};
        use crate::arch::current::timer::TIMER_VECTOR;

        /// The spurious-interrupt vector `idt::init` installs.
        const SPURIOUS_VECTOR: u8 = 255;

        let t = table();
        for gsi in 0..DEVICE_VECTOR_COUNT as u32
        {
            let vector = assign(&t, gsi).expect("vector");
            assert!(vector > 31, "GSI {gsi} assigned exception vector {vector}");
            for reserved in [
                TIMER_VECTOR,
                IPI_VECTOR_TLB_SHOOTDOWN,
                IPI_VECTOR_WAKEUP,
                SPURIOUS_VECTOR,
            ]
            {
                assert_ne!(vector, reserved, "GSI {gsi} assigned a reserved vector");
            }
        }
    }

    #[test]
    fn gsi_limit_covers_every_ioapic_and_stops_at_the_id_space()
    {
        let states = [
            IoApicState {
                phys_base: 0xFEC0_0000,
                gsi_base: 0,
                pin_count: 24,
                version: 0x20,
            },
            IoApicState {
                phys_base: 0xFEC0_1000,
                gsi_base: 24,
                pin_count: 32,
                version: 0x20,
            },
        ];
        assert_eq!(gsi_limit_of(&states, 2048), 56);
        assert_eq!(gsi_limit_of(&states, 40), 40);
        assert_eq!(gsi_limit_of(&[], 2048), 0);
    }
}
