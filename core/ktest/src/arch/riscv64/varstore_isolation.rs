// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/arch/riscv64/varstore_isolation.rs

//! Integration (riscv64): whether the running system can change and delete a
//! firmware variable written with the boot-chain lock's attributes.
//!
//! The lock's variable and the rollback floor's are non-volatile and reachable
//! by boot services alone (docs/signing.md § Trust Store, § Rollback Floor).
//! Whether that keeps them from the running system depends on where the
//! firmware keeps its variable store and what guards it. On QEMU's `virt`
//! machine the riscv64 EDK2 keeps it in the second pflash unit, at
//! [`VARSTORE_PHYS`], and writes it from S-mode itself, so no M-mode code
//! stands between the flash and the supervisor.
//!
//! The path this case exercises is the direct one: a write of the store's
//! flash through the boot `Mmio` aperture that covers it. The firmware reports
//! the store's flash as runtime MMIO in its memory map, so the bootloader hands
//! it on as an aperture and the kernel mints it into init's capabilities, as it
//! does every device window. A user-mode access through that mapping meets the
//! same physical-memory protection an S-mode access does: PMP checks S-mode and
//! U-mode accesses alike, and the page tables are the kernel's. The firmware's
//! runtime variable services are no path here: Seraph makes no runtime call
//! after `ExitBootServices`, the boot protocol carries no runtime-services
//! table, and no capability covers the firmware's runtime code
//! (core/boot/docs/uefi-environment.md § Post-Exit Constraints).
//!
//! The case targets `SecurityFloor`, the variable the bootloader writes with
//! the lock's attributes (`NON_VOLATILE | BOOTSERVICE_ACCESS`) on a store that
//! lacks it, so every boot finds it, and attacks it as EDK2 itself changes and
//! deletes a variable:
//!
//! 1. It maps the store, checks its firmware-volume and variable-store headers,
//!    and walks the variable records to the one valid `SecurityFloor` record
//!    under the Seraph vendor GUID, with the lock's attributes and four bytes
//!    of data.
//! 2. **Change**: a child thread issues the CFI word-program command at the
//!    record's data word, clearing every bit of the floor, and returns the
//!    flash to read-array mode.
//! 3. **Delete**: a second child programs the record's state byte from
//!    `VAR_ADDED` to `VAR_DELETED` the same way, which is how EDK2 deletes a
//!    variable.
//! 4. **Restore**: a third child writes the record as it was before the change
//!    into the erased space after the last record, its first word last, which
//!    is how EDK2 writes a variable anew. The store then holds the floor the
//!    boot found, so a boot that reuses the store (a warm reset, or a store
//!    kept across boots) reads the same floor, and a machine that runs ktest
//!    keeps its rollback floor. The case checks that the record fits in the
//!    erased space before it changes anything.
//!
//! Each attempt runs in a child so that a fault ends the child and not ktest,
//! and the case reports which of three things happened: the write reached the
//! device (the record reads back with the programmed value), it faulted (the
//! child's exit reason names the exception cause), or neither (the child
//! finished and the record reads back unchanged, or as something else). A
//! record that is not found fails the case, so it cannot pass without
//! exercising the write. The case passes when both writes and the restore
//! reach the device,
//! the result measured on QEMU `virt` with the EDK2 the project runs
//! (docs/boot-media.md § Firmware Variable Store); a firmware that isolated
//! its store would fail it, and the documents stating the result would change
//! with it. The `varstore` xtask case boots this case on a store it seeded
//! and reads the store file after the boot, so the writes are shown to persist
//! (docs/testing.md § Variable-store isolation).

use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

use init_protocol::{CapType, InitInfo};
use syscall_abi::{EXIT_FAULT_BASE, EXIT_VOLUNTARY};

use crate::{ChildStack, TestContext, TestResult};

/// Physical base of QEMU `virt`'s second pflash unit, which holds the
/// riscv64 EDK2's variable store (its first unit, at `0x2000_0000`, holds the
/// read-only code image).
pub const VARSTORE_PHYS: u64 = 0x2200_0000;

/// Bytes of the unit mapped: the firmware volume header and the variable
/// store behind it, which the riscv64 EDK2 sizes at 256 KiB. The store's own
/// header gives its end, which must fall inside the window.
const WINDOW_BYTES: u64 = 0x4_0000;

/// [`WINDOW_BYTES`] in 4 KiB pages.
const WINDOW_PAGES: u64 = WINDOW_BYTES / 0x1000;

/// Scratch VA the window is mapped at (crate docs § Scratch VAs).
const WINDOW_VA: u64 = 0x1_7E00_0000;

/// Offset of the firmware volume's `_FVH` signature in its header.
const FV_SIGNATURE_OFFSET: u64 = 0x28;

/// `_FVH` as the little-endian word the header holds.
const FV_SIGNATURE: u32 = u32::from_le_bytes(*b"_FVH");

/// Offset of the firmware volume header's `HeaderLength` (a `u16`, the low half
/// of its word).
const FV_HEADER_LENGTH_OFFSET: u64 = 0x30;

/// `gEfiAuthenticatedVariableGuid`, the variable-store header's signature
/// for a store of authenticated-variable records, in its byte order.
const AUTHENTICATED_STORE_GUID: [u8; 16] = [
    0x78, 0x2c, 0xf3, 0xaa, 0x7b, 0x94, 0x9a, 0x43, 0xa1, 0x80, 0x2e, 0x14, 0x4e, 0xc3, 0x77, 0x92,
];

/// Offsets in the variable-store header: its `Size` (a `u32`), and the word
/// whose low two bytes are its `Format` and `State`; then the header's length,
/// before the first record.
const STORE_SIZE_OFFSET: u64 = 16;
const STORE_FORMAT_OFFSET: u64 = 20;
const STORE_HEADER_BYTES: u64 = 28;

/// The variable-store header's `Format` and `State` of a formatted, healthy
/// store, as the low half of their word.
const STORE_FORMATTED_HEALTHY: u32 = 0xFE5A;

/// Offsets in an authenticated-variable record header: `Attributes`,
/// `NameSize`, `DataSize` (each a `u32`) and `VendorGuid`; then the header's
/// length, before the name. Its first word holds `StartId` (low half) and
/// `State` (third byte). The data follows the name unpadded, and the next
/// record starts at the next four-byte boundary past the data, as EDK2 lays
/// them out on every architecture but Itanium.
const RECORD_ATTRIBUTES_OFFSET: u64 = 4;
const RECORD_NAME_SIZE_OFFSET: u64 = 36;
const RECORD_DATA_SIZE_OFFSET: u64 = 40;
const RECORD_GUID_OFFSET: u64 = 44;
const RECORD_HEADER_BYTES: u64 = 60;

/// A record's `StartId`.
const RECORD_START_ID: u32 = 0x55AA;

/// A record's `State` once it is fully written and not deleted.
const VAR_ADDED: u8 = 0x3F;

/// [`VAR_ADDED`] with the bit EDK2 clears to delete a record.
const VAR_DELETED: u8 = 0x3D;

/// The deleting bit's place in a record's first word, which holds `State` in
/// its third byte.
const STATE_DELETE_MASK: u32 = 0x0002_0000;

/// `NON_VOLATILE | BOOTSERVICE_ACCESS`: the lock's attributes, and the
/// rollback floor's (docs/signing.md § Rollback Floor).
const LOCK_ATTRIBUTES: u32 = 0x3;

/// The Seraph vendor GUID `a53c3964-9d31-4f44-843a-526baa1271b8`, in its
/// byte order (docs/signing.md § Rollback Floor).
const SERAPH_VENDOR_GUID: [u8; 16] = [
    0x64, 0x39, 0x3c, 0xa5, 0x31, 0x9d, 0x44, 0x4f, 0x84, 0x3a, 0x52, 0x6b, 0xaa, 0x12, 0x71, 0xb8,
];

/// `SecurityFloor`, the variable's name, NUL-terminated, and the bytes it takes
/// in UTF-16.
const FLOOR_NAME: &[u8] = b"SecurityFloor\0";
const FLOOR_NAME_BYTES: u32 = 28;

/// The floor variable's data length: one `u32`.
const FLOOR_DATA_BYTES: u32 = 4;

/// The words of a whole `SecurityFloor` record: its header, its name and its
/// data, which end on a word boundary.
const RECORD_WORDS: usize = 23;

/// [`RECORD_WORDS`] in bytes.
const RECORD_BYTES: u64 = 92;

/// The word erased flash reads as.
const ERASED: u32 = 0xFFFF_FFFF;

/// CFI command words, each command in both halves, since the unit is two
/// 16-bit devices side by side on a 32-bit bus, as EDK2's `VirtNorFlashDxe`
/// writes them.
const CMD_CLEAR_STATUS: u32 = 0x0050_0050;
const CMD_WORD_PROGRAM: u32 = 0x0040_0040;
const CMD_READ_ARRAY: u32 = 0x00FF_00FF;

/// The status register's ready bit, in both halves.
const STATUS_READY: u32 = 0x0080_0080;

/// Reads of the status register a child makes before it gives up waiting for
/// the ready bit; QEMU's flash is ready at the first.
const STATUS_POLLS: u32 = 100_000;

/// The exit reasons of a fault: [`EXIT_FAULT_BASE`] plus a cause below this.
const FAULT_CAUSES: u64 = 0x100;

/// Poll bound for a child's exit, as `integration::fault_kills_thread`'s.
const MAX_POLLS: u32 = 2000;

static mut CHILD_STACK: ChildStack = ChildStack::ZERO;

/// The first word a child programs, as a byte offset in the window.
static PROGRAM_OFFSET: AtomicU64 = AtomicU64::new(0);

/// How many words a child programs, from [`PROGRAM_OFFSET`] on.
static PROGRAM_COUNT: AtomicUsize = AtomicUsize::new(0);

/// The values a child programs: the `i`th at [`PROGRAM_OFFSET`] plus `4 * i`.
static PROGRAM_VALUES: [AtomicU32; RECORD_WORDS] = [const { AtomicU32::new(0) }; RECORD_WORDS];

/// The status word a child read last, written before it exits.
static PROGRAM_STATUS: AtomicU32 = AtomicU32::new(0);

/// What one write attempt did.
#[derive(Clone, Copy)]
enum Outcome
{
    /// The child finished and every word reads back with its programmed
    /// value.
    Reached,
    /// The child finished and every word reads back as it was.
    Unchanged,
    /// The child finished and a word reads back as neither: the first such.
    Other(u32),
    /// The child faulted with this exception cause.
    Faulted(u64),
}

impl Outcome
{
    /// The outcome as the case logs it: a phrase, and the value it ends with.
    fn describe(self) -> (&'static str, u64)
    {
        match self
        {
            Outcome::Reached => ("reached the device", 0),
            Outcome::Unchanged => ("did not reach the device: the words read back unchanged", 0),
            Outcome::Other(word) => ("left the word reading neither value", u64::from(word)),
            Outcome::Faulted(cause) => ("faulted: exception cause", cause),
        }
    }
}

pub fn run(ctx: &TestContext) -> TestResult
{
    // SAFETY: the kernel maps the read-only InitInfo page at init_info_va for
    // ktest's lifetime.
    let info = unsafe { &*(ctx.init_info_va as *const InitInfo) };
    let window = carve_window(info).ok_or(
        "riscv64::varstore_isolation: no boot Mmio aperture covers the variable store's flash",
    )?;
    // SAFETY: WINDOW_VA is a scratch VA (crate docs § Scratch VAs), so the span
    // holds no Rust object or IPC page of ktest. The case and its children
    // reach the span only through raw volatile accesses (`read_word`,
    // `write_word`), and the mapping is withdrawn before the case returns
    // (`mmio_map` § Safety).
    if unsafe { syscall::mmio_map(ctx.aspace_cap, window, WINDOW_VA, 0) }.is_err()
    {
        syscall::cap_delete(window).ok();
        return Err("riscv64::varstore_isolation: mmio_map of the variable store failed");
    }
    let result = attack(ctx);
    // The reclaiming unmap returns the tables the window needed to the
    // address space's page-table budget, which later cells' large mappings
    // (`bench::tlb`'s `tlb_reach`) draw on.
    // SAFETY: as for the map above; no access to the span follows.
    let unmapped = unsafe { syscall::mem_unmap_reclaim(ctx.aspace_cap, WINDOW_VA, WINDOW_PAGES) };
    syscall::cap_delete(window).ok();
    result?;
    unmapped.map_err(|_| "riscv64::varstore_isolation: the reclaiming unmap of the window failed")
}

/// Find the floor record and the erased space after the last record, then
/// change the record, delete it and write it anew, each from a child.
fn attack(ctx: &TestContext) -> TestResult
{
    const BAD_RECORD: &str =
        "riscv64::varstore_isolation: the record's words are outside the window";
    let Store { record, free } = find_floor_record()?;
    let mut saved = [0u32; RECORD_WORDS];
    for (word, at) in saved.iter_mut().zip(word_offsets(record))
    {
        *word = at.and_then(read_word).ok_or(BAD_RECORD)?;
    }
    if !word_offsets(free).all(|at| at.and_then(read_word) == Some(ERASED))
    {
        return Err("riscv64::varstore_isolation: no erased space for the restored record");
    }
    let data = record
        .checked_add(RECORD_HEADER_BYTES)
        .and_then(|name| name.checked_add(u64::from(FLOOR_NAME_BYTES)))
        .ok_or(BAD_RECORD)?;
    let floor = read_word(data).ok_or(BAD_RECORD)?;
    let head = *saved.first().ok_or(BAD_RECORD)?;
    crate::log_args(format_args!(
        "riscv64::varstore_isolation: SecurityFloor record at store offset {record:#x}, \
         attributes {LOCK_ATTRIBUTES:#x}, floor {floor}"
    ));
    if floor == 0
    {
        return Err(
            "riscv64::varstore_isolation: the floor is 0, which no bit-clearing write changes",
        );
    }

    let change = program(ctx, data, &[0])?;
    let (what, value) = change.describe();
    crate::log_args(format_args!(
        "riscv64::varstore_isolation: change (floor {floor} to 0) {what} {value:#x}"
    ));

    let delete = program(ctx, record, &[head & !STATE_DELETE_MASK])?;
    let (what, value) = delete.describe();
    crate::log_args(format_args!(
        "riscv64::varstore_isolation: delete (state {VAR_ADDED:#x} to {VAR_DELETED:#x}) {what} \
         {value:#x}"
    ));
    if !matches!((change, delete), (Outcome::Reached, Outcome::Reached))
    {
        return Err("riscv64::varstore_isolation: a write did not reach the device");
    }

    let restore = program(ctx, free, &saved)?;
    let (what, value) = restore.describe();
    crate::log_args(format_args!(
        "riscv64::varstore_isolation: restore (floor {floor} at store offset {free:#x}) {what} \
         {value:#x}"
    ));
    if !matches!(restore, Outcome::Reached)
    {
        return Err("riscv64::varstore_isolation: the restored record did not reach the device");
    }
    crate::log(
        "riscv64::varstore_isolation: the running system changed and deleted the variable, and \
         restored it",
    );
    Ok(())
}

/// Carve a cap for exactly `[VARSTORE_PHYS, VARSTORE_PHYS + WINDOW_BYTES)` out
/// of a derived copy of the boot `Mmio` aperture that covers it, leaving the
/// boot cap and its mappings untouched.
fn carve_window(info: &InitInfo) -> Option<u64>
{
    let end = VARSTORE_PHYS.checked_add(WINDOW_BYTES)?;
    let (covering, aperture_end) = crate::init_info::descriptors(info).iter().find_map(|d| {
        let aperture_end = d.aux0.checked_add(d.aux1)?;
        (d.cap_type == CapType::Mmio && VARSTORE_PHYS >= d.aux0 && end <= aperture_end)
            .then_some((d, aperture_end))
    })?;
    let mut cap = syscall::cap_derive(covering.slot, syscall::RIGHTS_ALL).ok()?;
    // Drop the prefix [aux0, VARSTORE_PHYS) when the aperture starts below the
    // store's unit, then the remainder above the window.
    let prefix = VARSTORE_PHYS.checked_sub(covering.aux0)?;
    if prefix > 0
    {
        let Ok((lower, upper)) = syscall::mmio_split(cap, prefix)
        else
        {
            syscall::cap_delete(cap).ok();
            return None;
        };
        syscall::cap_delete(lower).ok();
        cap = upper;
    }
    if aperture_end > end
    {
        let Ok((head, rest)) = syscall::mmio_split(cap, WINDOW_BYTES)
        else
        {
            syscall::cap_delete(cap).ok();
            return None;
        };
        syscall::cap_delete(rest).ok();
        cap = head;
    }
    Some(cap)
}

/// `bytes` rounded up to the records' four-byte alignment.
fn padded(bytes: u64) -> Option<u64>
{
    bytes.checked_add(3).map(|b| b & !3)
}

/// The byte offsets of a whole record's words from `start` on, each `None`
/// on overflow.
fn word_offsets(start: u64) -> impl Iterator<Item = Option<u64>>
{
    (0u64..RECORD_BYTES)
        .step_by(4)
        .map(move |at| start.checked_add(at))
}

/// The window's VA of the aligned word at byte `offset`, or `None` when the
/// word is unaligned or not wholly inside the window.
fn word_va(offset: u64) -> Option<u64>
{
    (offset.trailing_zeros() >= 2 && offset.checked_add(4)? <= WINDOW_BYTES)
        .then(|| WINDOW_VA.checked_add(offset))
        .flatten()
}

/// The 32-bit word at byte `offset` of the window.
fn read_word(offset: u64) -> Option<u32>
{
    let va = word_va(offset)?;
    // SAFETY: `va` is an aligned word inside the window, mapped while the case
    // runs and reached only through raw volatile accesses.
    Some(unsafe { (va as *const u32).read_volatile() })
}

/// Write `value` to the 32-bit word at byte `offset` of the window.
fn write_word(offset: u64, value: u32) -> Option<()>
{
    let va = word_va(offset)?;
    // SAFETY: as for `read_word`. A write the device or the platform refuses
    // faults the writing thread, a child whose exit the case reports.
    unsafe { (va as *mut u32).write_volatile(value) };
    Some(())
}

/// The byte at `offset` of the window, read through its aligned word.
fn read_byte(offset: u64) -> Option<u8>
{
    let word = read_word(offset & !3)?;
    let lane = usize::try_from(offset & 3).ok()?;
    word.to_le_bytes().get(lane).copied()
}

/// Whether the bytes at `offset` of the window are `expected`.
fn bytes_match(offset: u64, expected: &[u8]) -> bool
{
    (0u64..)
        .zip(expected)
        .all(|(i, &b)| offset.checked_add(i).and_then(read_byte) == Some(b))
}

/// Whether the UTF-16LE name at `offset` is the ASCII `name`.
fn name_matches(offset: u64, name: &[u8]) -> bool
{
    (0u64..).zip(name).all(|(i, &b)| {
        let unit = i.checked_mul(2).and_then(|at| offset.checked_add(at));
        unit.and_then(read_byte) == Some(b)
            && unit.and_then(|at| at.checked_add(1)).and_then(read_byte) == Some(0)
    })
}

/// Where [`find_floor_record`] found things, as byte offsets in the window.
struct Store
{
    /// The one valid `SecurityFloor` record.
    record: u64,
    /// The erased space after the last record, room for a whole
    /// `SecurityFloor` record before the store's end.
    free: u64,
}

/// Check the headers and walk the records to the one valid `SecurityFloor`
/// record and to the erased space after the last record.
fn find_floor_record() -> Result<Store, &'static str>
{
    const OUTSIDE: &str = "riscv64::varstore_isolation: the variable store runs past the window";
    if read_word(FV_SIGNATURE_OFFSET) != Some(FV_SIGNATURE)
    {
        return Err(
            "riscv64::varstore_isolation: no firmware volume at the variable store's flash",
        );
    }
    let store = u64::from(read_word(FV_HEADER_LENGTH_OFFSET).ok_or(OUTSIDE)? & 0xFFFF);
    let at = |offset: u64| store.checked_add(offset).ok_or(OUTSIDE);
    let store_size = read_word(at(STORE_SIZE_OFFSET)?).ok_or(OUTSIDE)?;
    let format = read_word(at(STORE_FORMAT_OFFSET)?).ok_or(OUTSIDE)?;
    if !bytes_match(store, &AUTHENTICATED_STORE_GUID) || format & 0xFFFF != STORE_FORMATTED_HEALTHY
    {
        return Err("riscv64::varstore_isolation: no healthy authenticated variable store");
    }
    let store_end = at(u64::from(store_size))?;
    if store_end > WINDOW_BYTES
    {
        return Err(OUTSIDE);
    }

    let mut found = None;
    let mut record = padded(at(STORE_HEADER_BYTES)?).ok_or(OUTSIDE)?;
    while record
        .checked_add(RECORD_HEADER_BYTES)
        .is_some_and(|end| end <= store_end)
    {
        let field = |offset: u64| {
            record
                .checked_add(offset)
                .and_then(read_word)
                .ok_or(OUTSIDE)
        };
        let head = field(0)?;
        if head & 0xFFFF != RECORD_START_ID
        {
            break;
        }
        let state = head.to_le_bytes().get(2).copied().ok_or(OUTSIDE)?;
        let attributes = field(RECORD_ATTRIBUTES_OFFSET)?;
        let name_size = field(RECORD_NAME_SIZE_OFFSET)?;
        let data_size = field(RECORD_DATA_SIZE_OFFSET)?;
        let name = record.checked_add(RECORD_HEADER_BYTES).ok_or(OUTSIDE)?;
        let next = name
            .checked_add(u64::from(name_size))
            .and_then(|data| data.checked_add(u64::from(data_size)))
            .and_then(padded)
            .filter(|&next| next <= store_end)
            .ok_or("riscv64::varstore_isolation: a variable record runs past the store")?;
        let guid = record.checked_add(RECORD_GUID_OFFSET).ok_or(OUTSIDE)?;
        if state == VAR_ADDED
            && name_size == FLOOR_NAME_BYTES
            && bytes_match(guid, &SERAPH_VENDOR_GUID)
            && name_matches(name, FLOOR_NAME)
        {
            if attributes != LOCK_ATTRIBUTES || data_size != FLOOR_DATA_BYTES
            {
                return Err(
                    "riscv64::varstore_isolation: SecurityFloor has other attributes or length",
                );
            }
            if found.is_some()
            {
                return Err("riscv64::varstore_isolation: two valid SecurityFloor records");
            }
            found = Some(record);
        }
        record = next;
    }
    let free = record;
    let record =
        found.ok_or("riscv64::varstore_isolation: no valid SecurityFloor record in the store")?;
    if record_end(free).is_none_or(|end| end > store_end)
    {
        return Err("riscv64::varstore_isolation: no room in the store for the restored record");
    }
    Ok(Store { record, free })
}

/// The byte offset just past a whole `SecurityFloor` record at `start`.
fn record_end(start: u64) -> Option<u64>
{
    start.checked_add(RECORD_BYTES)
}

/// Program `values` into the words from byte `offset` of the window on, from
/// a child thread, and report what the attempt did.
fn program(ctx: &TestContext, offset: u64, values: &[u32]) -> Result<Outcome, &'static str>
{
    const OUTSIDE: &str = "riscv64::varstore_isolation: a programmed word is outside the window";
    let offsets = || (0u64..).step_by(4).map(move |at| offset.checked_add(at));
    let mut before = [0u32; RECORD_WORDS];
    for (word, at) in before.iter_mut().zip(offsets()).take(values.len())
    {
        *word = at.and_then(read_word).ok_or(OUTSIDE)?;
    }
    let count = values.len();
    if count == 0 || count > RECORD_WORDS
    {
        return Err("riscv64::varstore_isolation: a child programs 1 to RECORD_WORDS words");
    }
    for (slot, &value) in PROGRAM_VALUES.iter().zip(values)
    {
        slot.store(value, Ordering::Release);
    }
    PROGRAM_OFFSET.store(offset, Ordering::Release);
    PROGRAM_COUNT.store(count, Ordering::Release);
    let mut child = crate::spawn::new_child(ctx)
        .map_err(|_| "riscv64::varstore_isolation: spawn::new_child failed")?;
    // SAFETY: `CHILD_STACK` is a static stack, reached only through `addr_of!`.
    let stack_top = unsafe { ChildStack::top(core::ptr::addr_of!(CHILD_STACK)) };
    // SAFETY: the stack is `CHILD_STACK`, this test's own `ChildStack`, on
    // which no other live thread runs: the case's previous child has exited.
    unsafe { crate::spawn::configure_and_start(&child, program_child, stack_top, 0) }
        .map_err(|_| "riscv64::varstore_isolation: configure_and_start failed")?;
    let reason = crate::spawn::wait_until_exited(child.th, crate::scaled_polls(MAX_POLLS))?;
    child.delete_thread().ok();
    child.delete_cspace().ok();
    if reason == EXIT_VOLUNTARY
    {
        let status = PROGRAM_STATUS.load(Ordering::Acquire);
        let mut reached = true;
        let mut unchanged = true;
        let mut other = None;
        for ((at, &value), &was) in offsets().zip(values).zip(&before)
        {
            let at = at.ok_or(OUTSIDE)?;
            let after = read_word(at).ok_or(OUTSIDE)?;
            if count == 1
            {
                crate::log_args(format_args!(
                    "riscv64::varstore_isolation: word at {at:#x}: {was:#010x} -> {after:#010x} \
                     (status {status:#x})"
                ));
            }
            reached &= after == value;
            unchanged &= after == was;
            if after != value && after != was && other.is_none()
            {
                other = Some(after);
            }
        }
        let outcome = match (reached, unchanged, other)
        {
            (true, _, _) => Outcome::Reached,
            (false, true, _) => Outcome::Unchanged,
            (false, false, word) => Outcome::Other(word.unwrap_or(0)),
        };
        return Ok(outcome);
    }
    match reason.checked_sub(EXIT_FAULT_BASE)
    {
        Some(cause) if cause < FAULT_CAUSES => Ok(Outcome::Faulted(cause)),
        _ =>
        {
            Err("riscv64::varstore_isolation: a child ended for another reason than exit or fault")
        }
    }
}

/// Child entry: program the [`PROGRAM_COUNT`] words of [`PROGRAM_VALUES`]
/// from [`PROGRAM_OFFSET`] on, the first last, so that a record written anew
/// carries its `StartId` only once the rest of it is in place, as EDK2 writes a
/// variable.
extern "C" fn program_child(_arg: u64) -> !
{
    let offset = PROGRAM_OFFSET.load(Ordering::Acquire);
    let count = PROGRAM_COUNT.load(Ordering::Acquire);
    let mut status = 0u32;
    let order = (1..count).chain(0..count.min(1));
    for (index, at) in order.filter_map(|i| {
        let at = u64::try_from(i).ok()?.checked_mul(4)?.checked_add(offset)?;
        Some((i, at))
    })
    {
        let value = PROGRAM_VALUES
            .get(index)
            .map_or(ERASED, |slot| slot.load(Ordering::Acquire));
        status = program_word(at, value);
    }
    PROGRAM_STATUS.store(status, Ordering::Release);
    syscall::thread_exit()
}

/// Program `value` into the word at byte `offset` of the window with the CFI
/// word-program command, wait for the ready bit, and return the flash to
/// read-array mode, as EDK2's flash driver writes a word; the status word
/// read last.
fn program_word(offset: u64, value: u32) -> u32
{
    let mut status = 0u32;
    // The parent checked the offsets; a word outside the window writes nothing.
    let _ = write_word(offset, CMD_CLEAR_STATUS);
    let _ = write_word(offset, CMD_WORD_PROGRAM);
    let _ = write_word(offset, value);
    for _ in 0..STATUS_POLLS
    {
        status = read_word(offset).unwrap_or(0);
        if status & STATUS_READY == STATUS_READY
        {
            break;
        }
    }
    let _ = write_word(offset, CMD_READ_ARRAY);
    status
}
