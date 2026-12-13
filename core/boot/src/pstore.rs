// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/boot/src/pstore.rs

//! The persistent-store reservation: [`PSTORE_REGION_BYTES`] of RAM the
//! bootloader reserves at the same physical base on every boot, so that what
//! one boot writes there can be read by the next after a warm reset
//! ([core/boot/docs/boot-flow.md](../docs/boot-flow.md) § Persistent store).
//!
//! The base is remembered in one UEFI variable, [`PSTORE_VARIABLE`] under
//! [`SERAPH_VENDOR_GUID`], non-volatile and reachable by boot services alone:
//! its eight bytes are the base, little-endian. [`reserve`] reads it before
//! any other allocation of the boot but the bootloader's stack and the buffer
//! of the entry memory-map snapshot, and reserves that base again; when there is none, or the firmware
//! no longer gives that base, it places the region afresh ([`placement`]),
//! reports it fresh, and records the new base. The bootloader never writes the
//! region's bytes, and the size never comes from the variable.

use boot_protocol::{PSTORE_FRESH, PSTORE_REGION_BYTES, PstoreRegion};

use crate::bprintln;
use crate::uefi::{
    EFI_VARIABLE_BOOTSERVICE_ACCESS, EFI_VARIABLE_NON_VOLATILE, EfiBootServices, EfiStatus,
    SERAPH_VENDOR_GUID, VariableRead, VariableServices,
};

/// `SeraphPstore` as a NUL-terminated UTF-16 variable name.
// rustfmt::skip keeps the UTF-16 code units in rows of five, which rustfmt would
// spread one per line.
#[rustfmt::skip]
pub static PSTORE_VARIABLE: [u16; 13] = [
    b'S' as u16, b'e' as u16, b'r' as u16, b'a' as u16, b'p' as u16,
    b'h' as u16, b'P' as u16, b's' as u16, b't' as u16, b'o' as u16,
    b'r' as u16, b'e' as u16, 0u16,
];

/// The base variable's attributes, exactly: kept across resets, reachable
/// through the variable services before `ExitBootServices` alone. On riscv64,
/// and on x86_64 under OVMF built without SMM, the running system can still
/// rewrite it in the variable store's flash (docs/boot-media.md § Firmware
/// Variable Store); a base the firmware no longer gives is placed afresh.
pub const PSTORE_ATTRIBUTES: u32 = EFI_VARIABLE_NON_VOLATILE | EFI_VARIABLE_BOOTSERVICE_ACCESS;

/// The base variable's length: one `u64`, little-endian.
pub const PSTORE_VARIABLE_LEN: usize = 8;

/// The region's size in 4 KiB pages.
pub const PSTORE_PAGES: usize = (PSTORE_REGION_BYTES / 4096) as usize;

/// The base an earlier boot recorded, as the variable gives it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Recorded
{
    /// A page-aligned, nonzero base.
    Base(u64),
    /// No base variable exists.
    Absent,
    /// The variable exists in another form than [`PSTORE_VARIABLE_LEN`]
    /// bytes under exactly [`PSTORE_ATTRIBUTES`] naming a page-aligned,
    /// nonzero base: it is ignored, and overwritten.
    Malformed,
    /// The firmware failed the read with this status.
    Unread(EfiStatus),
}

/// The recorded base from what `GetVariable` returned into `buffer`.
pub fn decode(read: VariableRead, buffer: [u8; PSTORE_VARIABLE_LEN]) -> Recorded
{
    match read
    {
        VariableRead::NotFound => Recorded::Absent,
        VariableRead::Failed(status) => Recorded::Unread(status),
        VariableRead::TooLarge { .. } => Recorded::Malformed,
        VariableRead::Found { len, attributes }
            if len != PSTORE_VARIABLE_LEN || attributes != PSTORE_ATTRIBUTES =>
        {
            Recorded::Malformed
        }
        VariableRead::Found { .. } =>
        {
            let base = u64::from_le_bytes(buffer);
            if base == 0 || base % 4096 != 0 || base.checked_add(PSTORE_REGION_BYTES).is_none()
            {
                Recorded::Malformed
            }
            else
            {
                Recorded::Base(base)
            }
        }
    }
}

/// How far above the base of the largest free run a fresh region goes
/// ([`placement`]): 64 MiB, or the run's middle in a run under twice that.
pub const PLACEMENT_OFFSET: u64 = 64 * 1024 * 1024;

/// Where a fresh region goes inside the run of `bytes` free bytes at `base`:
/// [`PLACEMENT_OFFSET`] above the run's base, or at the run's middle when that
/// is lower, rounded down to a multiple of the region's size, so that it lies
/// inside one 2 MiB direct-map chunk. `None` when it does not fit there.
///
/// Firmware takes its own pages from the ends of free memory: EDK2 allocates
/// top-down from the top of the highest run, and at fixed addresses low in
/// RAM. A page it takes and frees again on a later boot, before the
/// bootloader runs, loses its contents (a debug EDK2 fills it with `0xAF`), so
/// a region at the top of free memory, where `AllocateAnyPages` puts it, is
/// lost at every reset. The offset keeps the region clear of both ends, and
/// keeps all of the run above it but the region in one piece: the kernel hands
/// out the largest piece of RAM whole, and a region in the run's middle would
/// halve it.
pub fn placement(base: u64, bytes: u64) -> Option<u64>
{
    let target = base.checked_add(PLACEMENT_OFFSET.min(bytes / 2))?;
    let start = target.checked_sub(target % PSTORE_REGION_BYTES)?;
    let fits =
        start >= base && start.checked_add(PSTORE_REGION_BYTES)? <= base.checked_add(bytes)?;
    fits.then_some(start)
}

/// The page allocations [`reserve`] makes: the firmware's
/// ([`FirmwareFrames`]), or a host test's.
pub trait Frames
{
    /// The largest run of free memory, as `(base, bytes)`, when the
    /// firmware's memory map can be read.
    fn largest_free(&mut self) -> Option<(u64, u64)>;

    /// Reserve `pages` pages at `base`; whether the firmware gave them.
    fn allocate_at(&mut self, base: u64, pages: usize) -> bool;

    /// Reserve `pages` pages anywhere; their base, when the firmware gave
    /// them.
    fn allocate_any(&mut self, pages: usize) -> Option<u64>;

    /// Return `pages` pages at `base`, reserved by this value, to the
    /// firmware.
    fn free(&mut self, base: u64, pages: usize);
}

/// The firmware's page allocator, as `EfiLoaderData` pages, which the boot
/// protocol memory map reports as `Loaded`.
pub struct FirmwareFrames
{
    bs: *mut EfiBootServices,
}

impl FirmwareFrames
{
    /// The page allocator of the boot services `bs`.
    ///
    /// # Safety
    /// `bs` must be valid boot services, and boot services must not exit
    /// while the value lives: it is made where a call is made, and dropped
    /// there.
    pub const unsafe fn new(bs: *mut EfiBootServices) -> Self
    {
        Self { bs }
    }
}

impl Frames for FirmwareFrames
{
    fn allocate_at(&mut self, base: u64, pages: usize) -> bool
    {
        // SAFETY: self.bs is valid and boot services have not exited (the
        // contract of FirmwareFrames::new).
        unsafe { crate::uefi::allocate_pages_at(self.bs, base, pages) }.is_ok()
    }

    fn largest_free(&mut self) -> Option<(u64, u64)>
    {
        // SAFETY: as for allocate_at.
        let map = unsafe { crate::uefi::get_memory_map(self.bs) }.ok()?;
        // SAFETY: map is the buffer the immediately preceding GetMemoryMap
        // filled.
        let largest = unsafe { crate::memory_map::largest_conventional(&map) };
        // A refused free leaves the map buffer's pages reported as Loaded,
        // which costs them and nothing else; the boot goes on.
        // SAFETY: as for allocate_at; get_memory_map allocated the buffer,
        // and nothing reads it after.
        let _ =
            unsafe { crate::uefi::free_pages(self.bs, map.buffer_phys, map.buffer_size / 4096) };
        largest
    }

    fn allocate_any(&mut self, pages: usize) -> Option<u64>
    {
        // SAFETY: as for allocate_at.
        unsafe { crate::uefi::allocate_pages(self.bs, pages) }.ok()
    }

    fn free(&mut self, base: u64, pages: usize)
    {
        // A refused free leaves 64 KiB reported as Loaded, which costs that
        // RAM and nothing else; the boot goes on.
        // SAFETY: as for allocate_at; the range is one this value reserved,
        // and nothing reads it after.
        let _ = unsafe { crate::uefi::free_pages(self.bs, base, pages) };
    }
}

/// Reserve the region through `frames` at the base `vars` records, or
/// afresh with the new base recorded: at its [`placement`] in the largest
/// free run, or anywhere when the firmware does not give that; log what was
/// done. Returns the
/// region for `BootInfo`, all zero when none was reserved: the firmware gave
/// no pages, or refused to record a new base, which would leave the next
/// boot unable to find the region.
pub fn reserve(vars: &mut impl VariableServices, frames: &mut impl Frames) -> PstoreRegion
{
    let mut buffer = [0u8; PSTORE_VARIABLE_LEN];
    let read = vars.get(&PSTORE_VARIABLE, &SERAPH_VENDOR_GUID, &mut buffer);
    let recorded = decode(read, buffer);
    if let Recorded::Base(base) = recorded
        && frames.allocate_at(base, PSTORE_PAGES)
    {
        bprintln!("[--------] boot: pstore: 64 KiB region kept");
        return region(base, 0);
    }
    let placed = frames
        .largest_free()
        .and_then(|(run, bytes)| placement(run, bytes))
        .filter(|&start| frames.allocate_at(start, PSTORE_PAGES));
    let Some(base) = placed.or_else(|| frames.allocate_any(PSTORE_PAGES))
    else
    {
        bprintln!("[--------] boot: pstore: region not reserved, allocation failed");
        return PstoreRegion::NONE;
    };
    if let Err(status) = vars.set(
        &PSTORE_VARIABLE,
        &SERAPH_VENDOR_GUID,
        PSTORE_ATTRIBUTES,
        &base.to_le_bytes(),
    )
    {
        frames.free(base, PSTORE_PAGES);
        bprintln!(
            "[--------] boot: pstore: region not reserved, base not recorded status={status:#x}"
        );
        return PstoreRegion::NONE;
    }
    match recorded
    {
        Recorded::Base(_) =>
        {
            bprintln!("[--------] boot: pstore: 64 KiB region placed fresh, recorded base taken");
        }
        Recorded::Absent =>
        {
            bprintln!("[--------] boot: pstore: 64 KiB region placed fresh, no recorded base");
        }
        Recorded::Malformed =>
        {
            bprintln!(
                "[--------] boot: pstore: 64 KiB region placed fresh, recorded base malformed"
            );
        }
        Recorded::Unread(status) =>
        {
            bprintln!(
                "[--------] boot: pstore: 64 KiB region placed fresh, recorded base unread \
                 status={status:#x}"
            );
        }
    }
    region(base, PSTORE_FRESH)
}

/// The `BootInfo` description of a region reserved at `base`.
const fn region(base: u64, flags: u32) -> PstoreRegion
{
    PstoreRegion {
        physical_base: base,
        size: PSTORE_REGION_BYTES,
        flags,
        reserved: 0,
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::uefi::{EFI_UNSUPPORTED, EfiGuid};

    /// `EFI_WRITE_PROTECTED`, a store that refuses the write.
    const WRITE_PROTECTED: EfiStatus = 0x8000_0000_0000_0008;

    /// `EFI_VARIABLE_RUNTIME_ACCESS`, which no Seraph variable carries.
    const RUNTIME_ACCESS: u32 = 0x4;

    fn found(len: usize, attributes: u32) -> VariableRead
    {
        VariableRead::Found { len, attributes }
    }

    // Defect caught: a variable the bootloader did not write (one the
    // operating system can reach, of another length, or naming a base that
    // is not a page or wraps) taken as a base to reserve.
    #[test]
    fn only_a_page_aligned_base_under_the_exact_attributes_decodes()
    {
        let base = 0x8000_0000u64.to_le_bytes();
        assert_eq!(
            decode(found(8, PSTORE_ATTRIBUTES), base),
            Recorded::Base(0x8000_0000)
        );
        assert_eq!(decode(VariableRead::NotFound, base), Recorded::Absent);
        assert_eq!(
            decode(found(8, PSTORE_ATTRIBUTES | RUNTIME_ACCESS), base),
            Recorded::Malformed
        );
        assert_eq!(
            decode(found(4, PSTORE_ATTRIBUTES), base),
            Recorded::Malformed
        );
        assert_eq!(
            decode(VariableRead::TooLarge { len: 16 }, base),
            Recorded::Malformed
        );
        for bad in [0u64, 0x8000_0010, !0xFFFu64]
        {
            assert_eq!(
                decode(found(8, PSTORE_ATTRIBUTES), bad.to_le_bytes()),
                Recorded::Malformed,
                "{bad:#x}"
            );
        }
        assert_eq!(
            decode(VariableRead::Failed(EFI_UNSUPPORTED), base),
            Recorded::Unread(EFI_UNSUPPORTED)
        );
    }

    /// A variable store in memory, holding at most the base variable.
    #[derive(Default)]
    struct Store
    {
        /// The base variable's attributes and bytes, when it exists.
        base: Option<(u32, Vec<u8>)>,
        /// The status every read fails with, when set.
        read_fails: Option<EfiStatus>,
        /// The status every write is refused with, when set.
        refuses: Option<EfiStatus>,
        /// The writes asked of the store, refused ones included.
        writes: usize,
    }

    impl VariableServices for Store
    {
        fn get(&mut self, name: &[u16], vendor: &EfiGuid, buffer: &mut [u8]) -> VariableRead
        {
            assert!(
                name == PSTORE_VARIABLE.as_slice()
                    && core::ptr::eq(vendor, &raw const SERAPH_VENDOR_GUID)
            );
            if let Some(status) = self.read_fails
            {
                return VariableRead::Failed(status);
            }
            match &self.base
            {
                None => VariableRead::NotFound,
                Some((_, data)) if data.len() > buffer.len() =>
                {
                    VariableRead::TooLarge { len: data.len() }
                }
                Some((attributes, data)) =>
                {
                    buffer[..data.len()].copy_from_slice(data);
                    VariableRead::Found {
                        len: data.len(),
                        attributes: *attributes,
                    }
                }
            }
        }

        fn set(
            &mut self,
            name: &[u16],
            vendor: &EfiGuid,
            attributes: u32,
            data: &[u8],
        ) -> Result<(), EfiStatus>
        {
            assert!(
                name == PSTORE_VARIABLE.as_slice()
                    && core::ptr::eq(vendor, &raw const SERAPH_VENDOR_GUID)
            );
            self.writes += 1;
            if let Some(status) = self.refuses
            {
                return Err(status);
            }
            self.base = Some((attributes, data.to_vec()));
            Ok(())
        }

        fn query(&mut self, _attributes: u32) -> Result<crate::uefi::VariableInfo, EfiStatus>
        {
            Err(EFI_UNSUPPORTED)
        }
    }

    /// A page allocator that gives the bases in `free` and `next` for an
    /// allocation anywhere, and records what is reserved.
    struct Pages
    {
        /// The bases an allocation at a fixed base succeeds at.
        free: Vec<u64>,
        /// The base an allocation anywhere returns, when any.
        next: Option<u64>,
        /// The reservations held, as (base, pages).
        held: Vec<(u64, usize)>,
        /// The largest free run the memory map reports, when any.
        largest: Option<(u64, u64)>,
    }

    impl Pages
    {
        fn new(free: &[u64], next: Option<u64>) -> Self
        {
            Self {
                free: free.to_vec(),
                next,
                held: Vec::new(),
                largest: None,
            }
        }
    }

    impl Frames for Pages
    {
        fn largest_free(&mut self) -> Option<(u64, u64)>
        {
            self.largest
        }

        fn allocate_at(&mut self, base: u64, pages: usize) -> bool
        {
            let ok = self.free.contains(&base);
            if ok
            {
                self.held.push((base, pages));
            }
            ok
        }

        fn allocate_any(&mut self, pages: usize) -> Option<u64>
        {
            let base = self.next?;
            self.held.push((base, pages));
            Some(base)
        }

        fn free(&mut self, base: u64, pages: usize)
        {
            let at = self.held.iter().position(|&h| h == (base, pages));
            self.held
                .remove(at.expect("freed a range that was not held"));
        }
    }

    const A: u64 = 0x7F00_0000;
    const B: u64 = 0x7E00_0000;

    // Defect caught: a second boot that does not reserve the base the first
    // recorded, reports it fresh (so the kernel zeroes the previous boot's
    // bytes), or rewrites the variable on every boot.
    #[test]
    fn the_first_boot_records_its_base_and_the_next_keeps_it()
    {
        let mut store = Store::default();
        let first = reserve(&mut store, &mut Pages::new(&[], Some(A)));
        assert_eq!(first, region(A, PSTORE_FRESH));
        assert_eq!(
            store.base,
            Some((PSTORE_ATTRIBUTES, A.to_le_bytes().to_vec()))
        );
        let mut pages = Pages::new(&[A], Some(B));
        let second = reserve(&mut store, &mut pages);
        assert_eq!(second, region(A, 0));
        assert_eq!(pages.held, vec![(A, PSTORE_PAGES)]);
        assert_eq!(store.writes, 1);
        assert_eq!(second.size, 64 * 1024);
    }

    // Defect caught: a recorded base the firmware no longer gives left
    // recorded, so every later boot is fresh too, or the region given up.
    #[test]
    fn a_base_the_firmware_no_longer_gives_moves_the_region()
    {
        let mut store = Store {
            base: Some((PSTORE_ATTRIBUTES, A.to_le_bytes().to_vec())),
            ..Store::default()
        };
        let moved = reserve(&mut store, &mut Pages::new(&[], Some(B)));
        assert_eq!(moved, region(B, PSTORE_FRESH));
        assert_eq!(
            store.base,
            Some((PSTORE_ATTRIBUTES, B.to_le_bytes().to_vec()))
        );
    }

    // Defect caught: a malformed variable reserved at, or kept, instead of
    // being overwritten by a base the bootloader chose.
    #[test]
    fn a_malformed_variable_is_overwritten()
    {
        let mut store = Store {
            base: Some((PSTORE_ATTRIBUTES | RUNTIME_ACCESS, A.to_le_bytes().to_vec())),
            ..Store::default()
        };
        let mut pages = Pages::new(&[A], Some(B));
        assert_eq!(reserve(&mut store, &mut pages), region(B, PSTORE_FRESH));
        assert_eq!(pages.held, vec![(B, PSTORE_PAGES)]);
        assert_eq!(
            store.base,
            Some((PSTORE_ATTRIBUTES, B.to_le_bytes().to_vec()))
        );
    }

    // Defect caught: a region kept whose base the next boot cannot find (a
    // write the firmware refused), so the next boot reads another range as
    // this one's; or its pages kept reserved for nothing.
    #[test]
    fn a_refused_write_gives_no_region_and_frees_its_pages()
    {
        let mut store = Store {
            refuses: Some(WRITE_PROTECTED),
            ..Store::default()
        };
        let mut pages = Pages::new(&[], Some(A));
        assert_eq!(reserve(&mut store, &mut pages), PstoreRegion::NONE);
        assert_eq!(pages.held, []);
        let mut unread = Store {
            read_fails: Some(EFI_UNSUPPORTED),
            refuses: Some(EFI_UNSUPPORTED),
            ..Store::default()
        };
        let mut pages = Pages::new(&[], Some(A));
        assert_eq!(reserve(&mut unread, &mut pages), PstoreRegion::NONE);
        assert_eq!(pages.held, []);
    }

    // Defect caught: a fresh region placed at an end of free memory, where
    // the firmware's own allocations on the next boot overwrite it (the top,
    // where AllocateAnyPages puts it), in the middle of a large run, which
    // halves the largest piece of RAM the kernel hands out, or placed across
    // the run's end or a 2 MiB chunk boundary.
    #[test]
    fn a_fresh_region_goes_its_offset_into_the_run_on_its_own_alignment()
    {
        // The largest run of a 512 MiB x86_64 guest under OVMF.
        assert_eq!(placement(0x0090_0000, 0x1A15_B000), Some(0x0490_0000));
        assert_eq!(placement(0x0150_0000, 0x1BF0_0000), Some(0x0550_0000));
        assert_eq!(placement(0x0150_0000, 0x0800_0000), Some(0x0550_0000));
        assert_eq!(placement(0x0150_0000, 0x07F0_0000), Some(0x0548_0000));
        assert_eq!(placement(0x1000, 0x2_0000), Some(0x1_0000));
        assert_eq!(placement(0x1_0000, PSTORE_REGION_BYTES), Some(0x1_0000));
        assert_eq!(placement(0x1000, PSTORE_REGION_BYTES), None);
        assert_eq!(placement(0, 0x1_0000 - 0x1000), None);
        assert_eq!(placement(u64::MAX - 0xFFF, 0x1000), None);
        for (base, bytes) in [(0x0150_0000u64, 0x1BF0_0000u64), (0x1_2345_6000, 0x7_7000)]
        {
            let start = placement(base, bytes).expect("fits");
            assert!(start - base <= PLACEMENT_OFFSET.min(bytes / 2));
            assert_eq!(start % PSTORE_REGION_BYTES, 0);
            assert!(start >= base && start + PSTORE_REGION_BYTES <= base + bytes);
            assert_eq!(
                start / 0x20_0000,
                (start + PSTORE_REGION_BYTES - 1) / 0x20_0000
            );
        }
    }

    // Defect caught: the placement not used when the firmware gives it, or a
    // refused placement giving no region instead of one anywhere.
    #[test]
    fn a_fresh_region_takes_its_placement_and_falls_back_to_anywhere()
    {
        let run = (0x0400_0000, 0x0800_0000);
        let placed = placement(run.0, run.1).expect("fits");
        let mut store = Store::default();
        let mut pages = Pages::new(&[placed], Some(A));
        pages.largest = Some(run);
        assert_eq!(
            reserve(&mut store, &mut pages),
            region(placed, PSTORE_FRESH)
        );
        assert_eq!(pages.held, vec![(placed, PSTORE_PAGES)]);
        let mut store = Store::default();
        let mut pages = Pages::new(&[], Some(A));
        pages.largest = Some(run);
        assert_eq!(reserve(&mut store, &mut pages), region(A, PSTORE_FRESH));
        assert_eq!(pages.held, vec![(A, PSTORE_PAGES)]);
    }

    // Defect caught: a firmware with no free pages failing the boot instead
    // of giving no region.
    #[test]
    fn no_pages_gives_no_region()
    {
        let mut store = Store::default();
        assert_eq!(
            reserve(&mut store, &mut Pages::new(&[], None)),
            PstoreRegion::NONE
        );
        assert_eq!(store.writes, 0);
    }

    // Defect caught: a variable name that differs from the documented one, or
    // runs past its NUL.
    #[test]
    fn the_variable_is_named_seraph_pstore()
    {
        let name: Vec<u16> = "SeraphPstore\0".encode_utf16().collect();
        assert_eq!(PSTORE_VARIABLE.as_slice(), name.as_slice());
    }
}
