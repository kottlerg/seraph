// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/cap/ioport_bindings.rs

//! Per-thread I/O-port binding table: the x86-64 I/O permission bitmap a
//! thread runs with, and the record of every `SYS_IOPORT_BIND` behind it.
//!
//! `SYS_IOPORT_BIND` records each binding against the `IoPort` object it was
//! made through. When that object is freed — its capability deleted, or
//! revoked through an ancestor — [`withdraw_everywhere`] drops the object's
//! records from every thread and rebuilds each bitmap from the
//! bindings that remain, so a port another live binding still grants stays
//! permitted. The rebuilt bitmap reaches a CPU that is running the thread
//! through the lazy IOPB reload of `arch::current::gdt`
//! (`invalidate_all_iopbs`). See
//! core/kernel/docs/capability-internals.md § `IoPort` Bindings.
//!
//! The table is one page, and the bitmap it heads is held in further pages
//! (`ThreadIopb`, `IOPB_PARTS` page-sized parts), all taken from the pool of
//! the bound thread's own `CSpace` ([`TABLE_PAGES`]). The table never outlives
//! that pool: the thread's dealloc returns it, and if the `CSpace` dies first
//! its teardown does ([`free_tables_batch`]), each under the thread's
//! `sched_lock`. The bitmap sits at offset 0,
//! so the TCB's `iopb` pointer is the bitmap the context switch loads. Every
//! change of the bitmap's bytes gives it a new generation ([`next_generation`]),
//! which the context switch compares with the one its CPU's TSS holds to skip
//! the copy of an unchanged bitmap. On RISC-V the bitmap has no part and no
//! thread ever binds.

use core::sync::atomic::{AtomicU64, Ordering};

use crate::arch::current::{IOPB_PART_BYTES, IOPB_PARTS, ThreadIopb};

/// The last bitmap generation handed out ([`next_generation`]).
static GENERATIONS: AtomicU64 = AtomicU64::new(0);

/// A bitmap generation no bitmap state has had: one past the last handed out,
/// from 1. A TSS records generation 0 before it holds any thread's bitmap, and
/// a 64-bit count taken once per bitmap change does not wrap back to it within
/// a kernel's life, so a generation names one state of one bitmap for good: a
/// thread or table freed and reallocated at the same address takes a fresh one
/// with its first bitmap, and never matches a CPU's record of the old.
fn next_generation() -> u64
{
    GENERATIONS.fetch_add(1, Ordering::Relaxed).wrapping_add(1)
}

/// One recorded binding: the `IoPort` object it was made through (its address,
/// compared but never dereferenced) and the ports it grants.
#[derive(Clone, Copy)]
#[repr(C)]
struct IoPortBinding
{
    object: usize,
    base: u32,
    count: u32,
}

/// Most bindings one thread records: as many as the table's page holds after
/// its header (252 on x86-64). A bind past it returns `QuotaExceeded`; binding
/// the same `IoPort` object again reuses its record. Each binding is made
/// through a distinct `IoPort` object, and the page is funded by the bound
/// thread's `CSpace`.
pub const MAX_IOPORT_BINDINGS: usize = (crate::mm::PAGE_SIZE
    - core::mem::size_of::<ThreadIopb>()
    - (2 + TABLE_PAGES) * core::mem::size_of::<usize>())
    / core::mem::size_of::<IoPortBinding>();

/// The port-binding table of one thread: one page.
#[repr(C)]
pub struct IoPortBindings
{
    /// I/O permission bitmap: bit N is port N, 0 permits, 1 denies. Always the
    /// union of the recorded bindings.
    pub bitmap: ThreadIopb,
    /// The `CSpaceKernelObject` whose pool funded this page and the bitmap's
    /// parts (the bound thread's), as an address.
    funder: usize,
    /// For this page and then each part's, the donation record cell its pool
    /// page carried (`cap::object`'s `HolesCell`), restored when the page
    /// goes back to the pool.
    page_cells: [usize; TABLE_PAGES],
    count: usize,
    /// The first `count` entries are the recorded bindings, ordered by first
    /// port (`base`), which lets [`Self::withdraw`]'s rebuild permit each
    /// port once.
    records: [IoPortBinding; MAX_IOPORT_BINDINGS],
}

const _: () = assert!(core::mem::size_of::<IoPortBindings>() <= crate::mm::PAGE_SIZE);

/// Pages one table takes from its funder: the table's own and the bitmap's
/// parts.
pub const TABLE_PAGES: usize = 1 + IOPB_PARTS;

// The ABI publishes the most pages a table takes for userspace funding
// arithmetic (`IOPORT_BINDING_TABLE_PAGES`); no architecture's table may take
// more.
const _: () = assert!(TABLE_PAGES as u64 <= syscall::IOPORT_BINDING_TABLE_PAGES);

/// A bind the table cannot record.
#[derive(Debug, PartialEq, Eq)]
pub struct TableFull;

impl IoPortBindings
{
    /// Initialise a table in place: every port denied, at a fresh generation,
    /// no bindings, the bitmap held in `parts`, all funded by `funder`, with the
    /// donation record cells of the table's page and the parts' in
    /// `page_cells`.
    ///
    /// # Safety
    /// `table` points at a writable page and each of `parts` at a writable
    /// [`IOPB_PART_BYTES`] block, page-aligned, that nothing else references
    /// and that stay live, owned by the table, until it is freed.
    pub unsafe fn init_in_place(
        table: *mut Self,
        parts: [*mut [u8; IOPB_PART_BYTES]; IOPB_PARTS],
        funder: usize,
        page_cells: [usize; TABLE_PAGES],
    )
    {
        for &part in &parts
        {
            // SAFETY: caller contract.
            unsafe { (*part).fill(0xFF) };
        }
        #[expect(
            clippy::multiple_unsafe_ops_per_block,
            reason = "every write is to a field of `*table`, the writable page the caller's \
                      contract gives this function"
        )]
        // SAFETY: caller contract: `table` points at a writable page that
        // nothing else references; the fields are plain data.
        unsafe {
            core::ptr::addr_of_mut!((*table).bitmap).write(ThreadIopb {
                parts,
                generation: next_generation(),
            });
            core::ptr::addr_of_mut!((*table).funder).write(funder);
            core::ptr::addr_of_mut!((*table).page_cells).write(page_cells);
            core::ptr::addr_of_mut!((*table).count).write(0);
        }
    }

    /// The address of the `CSpaceKernelObject` that funded the table.
    pub fn funder(&self) -> usize
    {
        self.funder
    }

    /// The donation record cells of the table's page and the parts' pages.
    pub fn page_cells(&self) -> [usize; TABLE_PAGES]
    {
        self.page_cells
    }

    /// Permit `count` ports from `base` in every part of the bitmap.
    fn permit(&mut self, base: u32, count: u32)
    {
        // Each part covers the ports of its bytes' bits, from port 0 on.
        let first_ports = (0u32..).step_by(IOPB_PART_BYTES * 8);
        for (&part, first_port) in self.bitmap.parts.iter().zip(first_ports)
        {
            // SAFETY: each part is a live block the table owns
            // (init_in_place's contract), and `&mut self` excludes every
            // other use of it.
            let part = unsafe { &mut *part };
            crate::arch::current::gdt::permit_port_range(part, first_port, base, count);
        }
    }

    /// The recorded bindings. `count` never passes `MAX_IOPORT_BINDINGS`
    /// (`bind` records into a free entry only), so none is cut off.
    fn records(&self) -> &[IoPortBinding]
    {
        self.records.get(..self.count).unwrap_or_default()
    }

    /// Record a binding of `count` ports from `base` through `object` and
    /// permit them, at a new generation. A binding already recorded for
    /// `object` is not recorded twice, and changes nothing. The record goes
    /// after every record whose first port is at or below `base`, which keeps
    /// the records ordered by first port.
    ///
    /// # Errors
    /// [`TableFull`] when [`MAX_IOPORT_BINDINGS`] bindings are already recorded.
    pub fn bind(&mut self, object: usize, base: u32, count: u32) -> Result<(), TableFull>
    {
        if self.records().iter().any(|r| r.object == object)
        {
            return Ok(());
        }
        let at = self.records().partition_point(|r| r.base <= base);
        // The records from `at` and the free entry after them; none is free
        // when `count` is `MAX_IOPORT_BINDINGS`, the array's length.
        let Some(tail) = self.records.get_mut(at..=self.count)
        else
        {
            return Err(TableFull);
        };
        // The free entry moves to `at`, and the records after it up by one.
        tail.rotate_right(1);
        if let Some(record) = tail.first_mut()
        {
            *record = IoPortBinding {
                object,
                base,
                count,
            };
        }
        // An entry was free, so the count stays at most
        // `MAX_IOPORT_BINDINGS`.
        self.count = self.count.saturating_add(1);
        self.permit(base, count);
        self.bitmap.generation = next_generation();
        Ok(())
    }

    /// Drop every binding made through `object` and rebuild the bitmap from
    /// those that remain ([`Self::rebuild`]), at a new generation. Returns
    /// whether any binding was dropped; when none was, nothing changes. The
    /// kept records keep their order.
    pub fn withdraw(&mut self, object: usize) -> bool
    {
        let before = self.count;
        let mut kept = 0usize;
        for i in 0..before
        {
            let Some(&record) = self.records.get(i)
            else
            {
                break;
            };
            if record.object != object
            {
                // `kept <= i`: the entry exists and the count does not
                // saturate.
                if let Some(entry) = self.records.get_mut(kept)
                {
                    *entry = record;
                }
                kept = kept.saturating_add(1);
            }
        }
        self.count = kept;
        if kept == before
        {
            return false;
        }
        self.rebuild();
        self.bitmap.generation = next_generation();
        true
    }

    /// Make the bitmap the union of the recorded bindings: deny every port,
    /// then permit, record by record in order of first port, the ports of
    /// each past the last port permitted so far. Each port is permitted at
    /// most once, so a rebuild fills the bitmap's bytes at most twice and
    /// reads each record once, whatever the bindings' widths and overlaps.
    fn rebuild(&mut self)
    {
        for &part in &self.bitmap.parts
        {
            // SAFETY: as in `permit`.
            unsafe { (*part).fill(0xFF) };
        }
        // Every port below `covered` that a record read so far grants is
        // permitted: the record that set it begins at or below the next
        // record's first port and runs up to `covered`.
        let mut covered = 0u32;
        for i in 0..self.count
        {
            let Some(&r) = self.records.get(i)
            else
            {
                break;
            };
            let start = r.base.max(covered);
            let end = r.base.saturating_add(r.count);
            if end > start
            {
                self.permit(start, end.wrapping_sub(start));
                covered = end;
            }
        }
    }
}

/// Withdraw every binding made through the `IoPort` object at address
/// `object` from every live thread, then make every CPU reload its I/O
/// permission bitmap before its next port access.
///
/// Called by the teardown of an `IoPort` object before the object's bytes are
/// freed. A bind through the object holds a syscall pin on it, so no bind
/// can record it once this runs.
///
/// The registry walk holds its lock for one batch at a time and opens an
/// interrupt window between batches (`sched::thread_registry::for_each`). A
/// thread registered after the walk began, which it may miss, holds no
/// binding through the object.
///
/// # Safety
/// No lock is held (the walk takes the thread registry lock and each thread's
/// `sched_lock`), and interrupts may be taken.
#[cfg(not(test))]
pub unsafe fn withdraw_everywhere(object: usize)
{
    if !crate::arch::current::HAS_IO_PORTS
    {
        return;
    }
    let mut changed = false;
    let withdraw_from = |tcb: *mut crate::sched::thread::ThreadControlBlock| {
        // SAFETY: `for_each` passes a registered TCB, which cannot be freed
        // while the visit runs.
        let sched_lock = unsafe { &(*tcb).sched_lock };
        // SAFETY: `saved` is passed verbatim to the `unlock_raw` below.
        let saved = unsafe { sched_lock.lock_raw() };
        // `iopb` and the table's bytes are owned by this lock; the Thread
        // arm of dealloc_object nulls the pointer under it before freeing.
        // SAFETY: `tcb` is registered, so live; its sched_lock, held, owns
        // `iopb`.
        let table = unsafe { (*tcb).iopb.cast::<IoPortBindings>() };
        // SAFETY: a non-null `iopb` is the thread's live table, and the held
        // sched_lock excludes every other access to it.
        if !table.is_null() && unsafe { (*table).withdraw(object) }
        {
            changed = true;
        }
        // SAFETY: `saved` is the value the `lock_raw` above returned.
        unsafe { sched_lock.unlock_raw(saved) };
        // A table's withdrawal rebuilds its bitmap; a thread with none cost
        // one lock round trip.
        if table.is_null()
        {
            crate::sched::thread_registry::Visit::Passed
        }
        else
        {
            crate::sched::thread_registry::Visit::Acted
        }
    };
    // SAFETY: the closure registers nothing and waits on no other CPU; it
    // takes only each thread's sched_lock, ordered after the registry lock.
    unsafe { crate::sched::thread_registry::for_each(withdraw_from) };
    if changed
    {
        crate::arch::current::gdt::invalidate_all_iopbs();
    }
}

/// Free the port-binding table of every thread bound to the `CSpace` of
/// `funder`, whose pool funded them, before that pool is reclaimed. A `CSpace`
/// whose threads hold no table costs one read of its count
/// (`CSpaceKernelObject::holds_port_tables`), and no walk. Each table
/// is detached and freed under its thread's `sched_lock`, the lock a bind
/// installs it and the teardown of a `Thread` frees it under, so no
/// table of these threads is freed into the pool after this returns.
///
/// A call takes the registry walk on by one batch
/// (`sched::thread_registry::walk_batch`) and returns whether it has ended. A
/// thread registered after the walk began, which it may miss, is bound to
/// another `CSpace`: a thread is registered only while its creation pins
/// the `CSpace` it binds, and this one's last reference is gone.
///
/// # Safety
/// `funder` is the wrapper of a dying `CSpace`, not yet dropped, whose bound
/// threads are all stopped (`Exited`), so none binds again; no lock is held.
/// `walk` is as `sched::thread_registry::walk_batch` requires, and is not used
/// for anything else until this has returned `true`.
#[cfg(not(test))]
pub unsafe fn free_tables_batch(
    funder: &crate::cap::object::CSpaceKernelObject,
    walk: *mut crate::sched::thread_registry::Walk,
) -> bool
{
    // A walk under way goes on to its end, which detaches it.
    // SAFETY: the walk is the caller's (contract).
    let begun = unsafe { (*walk).has_begun() };
    if !begun && (!crate::arch::current::HAS_IO_PORTS || !funder.holds_port_tables())
    {
        return true;
    }
    let cspace = funder.cspace;
    let free_bound_table = |tcb: *mut crate::sched::thread::ThreadControlBlock| {
        // SAFETY: `walk_batch` passes a registered TCB, which cannot be freed
        // while the visit runs.
        if !core::ptr::eq(unsafe { (*tcb).cspace }, cspace)
        {
            return crate::sched::thread_registry::Visit::Passed;
        }
        // SAFETY: as above.
        let sched_lock = unsafe { &(*tcb).sched_lock };
        // SAFETY: `saved` is passed verbatim to the `unlock_raw` below.
        let saved = unsafe { sched_lock.lock_raw() };
        // SAFETY: `tcb` is live; its sched_lock, held, owns `iopb`.
        let table = unsafe { (*tcb).iopb.cast::<IoPortBindings>() };
        // SAFETY: as above; the table is detached under the lock a bind
        // installs it and the teardown of a Thread frees it under.
        unsafe { (*tcb).iopb = core::ptr::null_mut() };
        if !table.is_null()
        {
            // SAFETY: the table came from `alloc_port_binding_table` and is
            // detached, so nothing references it. The thread is stopped and
            // off every CPU, so no TSS load reads the table; its funder, the
            // dying CSpace, is live.
            unsafe { crate::cap::object::free_port_binding_table(table) };
        }
        // SAFETY: `saved` is the value the `lock_raw` above returned.
        unsafe { sched_lock.unlock_raw(saved) };
        crate::sched::thread_registry::Visit::Acted
    };
    // SAFETY: the closure takes only each thread's sched_lock, ordered after
    // the registry lock, and the pool lock inside it; it waits on no other CPU.
    let ended = unsafe { crate::sched::thread_registry::walk_batch(walk, free_bound_table) };
    debug_assert!(
        !ended || !funder.holds_port_tables(),
        "free_tables_batch: a table is out of the pool with no bound thread holding it"
    );
    ended
}

#[cfg(test)]
mod tests
{
    use super::*;

    /// A table with its parts, kept alive by the returned backing.
    struct Table
    {
        table: Box<IoPortBindings>,
        _parts: Vec<Box<[u8; IOPB_PART_BYTES]>>,
    }

    fn table() -> Table
    {
        let mut parts_box: Vec<Box<[u8; IOPB_PART_BYTES]>> = (0..IOPB_PARTS)
            .map(|_| Box::new([0u8; IOPB_PART_BYTES]))
            .collect();
        let mut parts = [core::ptr::null_mut(); IOPB_PARTS];
        for (p, b) in parts.iter_mut().zip(parts_box.iter_mut())
        {
            *p = core::ptr::from_mut(&mut **b);
        }
        let layout = std::alloc::Layout::new::<IoPortBindings>();
        #[expect(
            clippy::cast_ptr_alignment,
            reason = "`alloc_zeroed` returns a block aligned for `layout`, which is the table's own"
        )]
        // SAFETY: `layout` is the table's own, which has a non-zero size.
        let p = unsafe { std::alloc::alloc_zeroed(layout) }.cast::<IoPortBindings>();
        assert!(!p.is_null());
        // SAFETY: `p` is a fresh allocation of the table's layout and `parts`
        // are fresh blocks, initialised in place before use; the parts outlive
        // the table.
        unsafe { IoPortBindings::init_in_place(p, parts, 0x5000, [0; TABLE_PAGES]) };
        // SAFETY: `p` came from the global allocator with the table's layout.
        // The block was zeroed, which is a valid value of every field
        // (`records` included, which `init_in_place` leaves as it finds it),
        // and `init_in_place` set the others.
        let table = unsafe { Box::from_raw(p) };
        Table {
            table,
            _parts: parts_box,
        }
    }

    fn permitted(t: &IoPortBindings, port: u32) -> bool
    {
        let bits = (IOPB_PART_BYTES * 8) as u32;
        let page = t.bitmap.parts[(port / bits) as usize];
        let rel = port % bits;
        // SAFETY: the part is live for the table's life.
        unsafe { (*page)[(rel / 8) as usize] & (1 << (rel % 8)) == 0 }
    }

    #[test]
    fn withdrawing_one_binding_keeps_ports_another_binding_grants()
    {
        // The bitmap has no part on an architecture without port I/O
        // (RISC-V), so there is nothing to check there.
        if IOPB_PARTS == 0
        {
            return;
        }
        let mut t = table();
        let t = &mut *t.table;
        t.bind(0xA000, 0x60, 8).unwrap();
        t.bind(0xB000, 0x64, 8).unwrap();
        assert!(t.withdraw(0xA000));
        assert!(
            !permitted(t, 0x60),
            "a port only the withdrawn binding granted is denied"
        );
        assert!(
            permitted(t, 0x64),
            "an overlapping port the other binding grants survives"
        );
        assert!(permitted(t, 0x6B));
        assert!(!t.withdraw(0xA000), "a second withdrawal finds nothing");
    }

    // The defect caught: a binding that straddles two parts permits ports in
    // only one of them, or a rebuild that resets only the first part.
    #[test]
    fn a_binding_across_the_parts_is_permitted_and_withdrawn_in_both()
    {
        // The bitmap has no part on an architecture without port I/O
        // (RISC-V), so there is nothing to check there.
        if IOPB_PARTS == 0
        {
            return;
        }
        let mut t = table();
        let t = &mut *t.table;
        let edge = (IOPB_PART_BYTES * 8) as u32;
        t.bind(0xA000, edge - 4, 8).unwrap();
        assert!(permitted(t, edge - 4) && permitted(t, edge + 3));
        assert!(!permitted(t, edge - 5) && !permitted(t, edge + 4));
        t.bind(0xB000, 0xFFF0, 16).unwrap();
        assert!(t.withdraw(0xA000));
        assert!(!permitted(t, edge - 1) && !permitted(t, edge));
        assert!(
            permitted(t, 0xFFFF),
            "the other binding survives the rebuild"
        );
    }

    // Defects caught: a bitmap change that keeps its generation, which a CPU
    // holding the old bytes would then take as current (a withdrawn port
    // still permitted), and two tables sharing one, as a table reallocated at
    // a freed one's address would.
    #[test]
    fn every_bitmap_change_and_every_table_takes_a_fresh_generation()
    {
        let mut a = table();
        let mut b = table();
        let a = &mut *a.table;
        let b = &mut *b.table;
        assert_ne!(a.bitmap.generation, 0);
        assert_ne!(a.bitmap.generation, b.bitmap.generation);

        let fresh = a.bitmap.generation;
        a.bind(0xA000, 0x60, 1).unwrap();
        let bound = a.bitmap.generation;
        assert_ne!(bound, fresh, "a bind changes the generation");
        a.bind(0xA000, 0x60, 1).unwrap();
        assert_eq!(a.bitmap.generation, bound, "a rebind changes nothing");
        assert!(!a.withdraw(0xB000));
        assert_eq!(a.bitmap.generation, bound, "a no-op withdrawal neither");
        assert!(a.withdraw(0xA000));
        assert_ne!(a.bitmap.generation, bound, "a withdrawal changes it");
        assert_ne!(a.bitmap.generation, fresh, "and never back to an old one");
        assert_ne!(a.bitmap.generation, b.bitmap.generation);
    }

    /// A port-by-port model of the bitmap: whether a recorded binding grants
    /// each port.
    fn union_of(bindings: &[(usize, u32, u32)]) -> Vec<bool>
    {
        let mut ports = vec![false; 65536];
        for &(_, base, count) in bindings
        {
            ports[base as usize..(base + count) as usize].fill(true);
        }
        ports
    }

    // Defects caught: a rebuild that skips or permits a port where bindings
    // overlap, nest, abut or share a first port, a bind that leaves the
    // records out of order (which the rebuild's single pass relies on), and a
    // withdrawal that reorders the records it keeps.
    #[test]
    fn a_rebuild_is_the_union_of_the_kept_bindings()
    {
        // The bitmap has no part on an architecture without port I/O
        // (RISC-V), so there is nothing to check there.
        if IOPB_PARTS == 0
        {
            return;
        }
        // A fixed xorshift sequence, so a failure reproduces.
        let mut state = 0x9E37_79B9_7F4A_7C15u64;
        let mut next = move |below: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % below
        };
        for trial in 0..24
        {
            let mut t = table();
            let t = &mut *t.table;
            let wanted = if trial % 3 == 0
            {
                MAX_IOPORT_BINDINGS
            }
            else
            {
                1 + next(12) as usize
            };
            let mut bound: Vec<(usize, u32, u32)> = Vec::new();
            for i in 0..wanted
            {
                // Full-width, wide and narrow ranges, some sharing a first
                // port or abutting another range.
                let (base, count) = match next(5)
                {
                    0 => (0, 65536),
                    1 => (0x100 * next(4) as u32, 0x100),
                    2 =>
                    {
                        let base = next(65536 - 16) as u32;
                        (base, 1 + next(16) as u32)
                    }
                    _ =>
                    {
                        let base = next(65536) as u32;
                        (base, 1 + next(u64::from(65536 - base)) as u32)
                    }
                };
                let object = 0x10_0000 + i;
                t.bind(object, base, count).unwrap();
                bound.push((object, base, count));
            }
            assert!(
                t.records().windows(2).all(|w| w[0].base <= w[1].base),
                "trial {trial}: the records are ordered by first port"
            );
            let want = union_of(&bound);
            assert!((0..65536).all(|p| permitted(t, p) == want[p as usize]));
            // Checked after each of the first withdrawals and after the last:
            // a model of every one of a full table's would take minutes.
            let mut withdrawn = 0;
            while !bound.is_empty()
            {
                let (object, ..) = bound.remove(next(bound.len() as u64) as usize);
                assert!(t.withdraw(object));
                withdrawn += 1;
                if withdrawn > 12 && !bound.is_empty()
                {
                    continue;
                }
                assert!(t.records().windows(2).all(|w| w[0].base <= w[1].base));
                let want = union_of(&bound);
                for p in 0..65536
                {
                    assert_eq!(
                        permitted(t, p),
                        want[p as usize],
                        "trial {trial}: port {p} with {} bindings kept",
                        bound.len()
                    );
                }
            }
        }
    }

    #[test]
    fn a_full_table_refuses_a_new_object_but_not_a_rebind()
    {
        let mut t = table();
        let t = &mut *t.table;
        for i in 0..MAX_IOPORT_BINDINGS
        {
            t.bind(0x1000 + i, 0x100 + i as u32, 1).unwrap();
        }
        assert_eq!(t.bind(0x9000, 0x200, 1), Err(TableFull));
        assert_eq!(t.bind(0x1000, 0x100, 1), Ok(()));
        assert_eq!(t.funder(), 0x5000);
    }
}
