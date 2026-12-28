// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/cap/ioport_bindings.rs

//! Per-thread I/O-port binding table: the x86-64 I/O permission bitmap a
//! thread runs with, and the record of every `SYS_IOPORT_BIND` behind it.
//!
//! `SYS_IOPORT_BIND` records each binding twice: in the thread's table, against
//! the `IoPort` object it was made through, and in that object, which names at
//! most [`MAX_BOUND_THREADS`] threads ([`BoundThreads`]). When the object is
//! freed — its capability deleted, or revoked through an ancestor —
//! [`withdraw`] drops its records from those threads and rebuilds each bitmap
//! from the bindings that remain, so a port another live binding still grants
//! stays permitted. A table that is freed first takes its thread out of every
//! object it names. [`LINKS`] is held over each change of the two records, so
//! that each names only what is live. The rebuilt bitmap reaches a CPU that is running the thread
//! through the lazy IOPB reload of `arch::current::gdt`
//! (`invalidate_all_iopbs`). See
//! core/kernel/docs/capability-internals.md § `IoPort` Bindings.
//!
//! The table is one page, and the bitmap it heads is held in further pages
//! (`ThreadIopb`, `IOPB_PARTS` page-sized parts), all taken from the pool of
//! the bound thread's own `CSpace` ([`TABLE_PAGES`]). The table never outlives
//! that pool: the thread's dealloc returns it, and if the `CSpace` dies first
//! its teardown does ([`free_tables_batch`]), each through [`free_table`]. The bitmap sits at offset 0,
//! so the TCB's `iopb` pointer is the bitmap the context switch loads. Every
//! change of the bitmap's bytes gives it a new generation ([`next_generation`]),
//! which the context switch compares with the one its CPU's TSS holds to skip
//! the copy of an unchanged bitmap. On RISC-V the bitmap has no part and no
//! thread ever binds.

use core::sync::atomic::{AtomicPtr, AtomicU64, Ordering};

use crate::arch::current::{IOPB_PART_BYTES, IOPB_PARTS, ThreadIopb};
#[cfg(not(test))]
use crate::cap::object::IoPortObject;
use crate::sched::thread::ThreadControlBlock;
#[cfg(not(test))]
use crate::sync::Spinlock;

/// Held over every change of a binding: a bind, the withdrawal of an `IoPort`
/// object's bindings, and the free of a thread's table. While it is held, every
/// thread an object names is live and holds a table that names the object, and
/// every object a table names is live. Taken before the thread's `sched_lock`,
/// and under a registry list lock by the walk of [`free_tables_batch`]
/// (core/kernel/docs/scheduling-internals.md § Lock Hierarchy).
///
/// One lock for the system: only binds, the free of an `IoPort` object with a
/// bound thread, and the end of a thread with a table take it, each for one
/// table's change.
#[cfg(not(test))]
static LINKS: Spinlock = Spinlock::new();

/// Most threads bound through one `IoPort` object at a time. A bind of another
/// returns `QuotaExceeded`. The free of the object withdraws every binding, in
/// the thread that deletes or revokes the capability, so this bounds what one
/// such capability costs that thread.
pub const MAX_BOUND_THREADS: usize = 4;

/// The threads bound through one `IoPort` object. Every use but the first look
/// of a withdrawal is under [`LINKS`].
pub struct BoundThreads([AtomicPtr<ThreadControlBlock>; MAX_BOUND_THREADS]);

impl BoundThreads
{
    /// No thread.
    pub const fn new() -> Self
    {
        Self([const { AtomicPtr::new(core::ptr::null_mut()) }; MAX_BOUND_THREADS])
    }

    /// Name `tcb` in a free entry; `false` when there is none. The caller has
    /// seen that the object does not name `tcb` yet.
    fn add(&self, tcb: *mut ThreadControlBlock) -> bool
    {
        self.replace(core::ptr::null_mut(), tcb)
    }

    /// Whether one more thread can be named.
    fn has_room(&self) -> bool
    {
        self.0
            .iter()
            .any(|entry| entry.load(Ordering::Relaxed).is_null())
    }

    /// Name `tcb` no more.
    fn remove(&self, tcb: *mut ThreadControlBlock)
    {
        let named = self.replace(tcb, core::ptr::null_mut());
        debug_assert!(
            named,
            "a table names an IoPort object that does not name its thread"
        );
    }

    /// Put `new` in the first entry that holds `old`, if one does.
    fn replace(&self, old: *mut ThreadControlBlock, new: *mut ThreadControlBlock) -> bool
    {
        let entry = self
            .0
            .iter()
            .find(|entry| core::ptr::eq(entry.load(Ordering::Relaxed), old));
        if let Some(entry) = entry
        {
            entry.store(new, Ordering::Relaxed);
        }
        entry.is_some()
    }

    /// One thread it names, or `None`.
    fn first(&self) -> Option<*mut ThreadControlBlock>
    {
        self.0
            .iter()
            .map(|entry| entry.load(Ordering::Relaxed))
            .find(|tcb| !tcb.is_null())
    }
}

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

/// One recorded binding: the address of the `IoPort` object it was made through,
/// live while the record is there, and the ports it grants.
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

    /// Whether a binding made through `object` is recorded.
    fn names(&self, object: usize) -> bool
    {
        self.records().iter().any(|r| r.object == object)
    }

    /// The objects the recorded bindings were made through, each once.
    fn objects(&self) -> impl Iterator<Item = usize> + '_
    {
        self.records().iter().map(|r| r.object)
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
        if self.names(object)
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

/// Run `f` under [`LINKS`].
#[cfg(not(test))]
fn linked<R>(f: impl FnOnce() -> R) -> R
{
    // SAFETY: `saved` is passed to the `unlock_raw` below.
    let saved = unsafe { LINKS.lock_raw() };
    let r = f();
    // SAFETY: the flags the `lock_raw` above returned.
    unsafe { LINKS.unlock_raw(saved) };
    r
}

/// Run `f` under the `sched_lock` of `tcb`, which owns its `iopb` and the bytes
/// of the table that names.
///
/// # Safety
/// `tcb` is live, and its `sched_lock` may be taken here (§ Lock Hierarchy).
#[cfg(not(test))]
unsafe fn under_sched_lock<R>(tcb: *mut ThreadControlBlock, f: impl FnOnce() -> R) -> R
{
    // SAFETY: a live thread (contract); only the lock is borrowed.
    let lock = unsafe { &(*tcb).sched_lock };
    // SAFETY: `saved` is passed to the `unlock_raw` below.
    let saved = unsafe { lock.lock_raw() };
    let r = f();
    // SAFETY: the flags the `lock_raw` above returned.
    unsafe { lock.unlock_raw(saved) };
    r
}

/// Bind the thread `tcb` to the ports of `ports`: record the binding in the
/// thread's table, which its first bind allocates from the pool of the thread's
/// own `CSpace`, and in the object. A thread bound through the object already
/// stays so, and nothing changes.
///
/// The bound thread runs on another CPU with the grown bitmap once the caller
/// has invalidated the bitmaps loaded (`gdt::invalidate_all_iopbs`); one that
/// runs here gets it loaded.
///
/// # Errors
/// `InvalidCapability` for a thread that has exited; `QuotaExceeded` when
/// [`MAX_BOUND_THREADS`] threads are bound through the object, or the thread
/// records [`MAX_IOPORT_BINDINGS`] bindings; `OutOfMemory` when the pool cannot
/// supply a table. Nothing is bound then.
///
/// # Safety
/// The caller pins the thread's object and the `IoPort` object, and holds no
/// lock.
#[cfg(not(test))]
pub unsafe fn bind(
    tcb: *mut ThreadControlBlock,
    ports: &IoPortObject,
) -> Result<(), syscall::SyscallError>
{
    use syscall::SyscallError;

    let object = core::ptr::from_ref(ports) as usize;
    let edit = || {
        // SAFETY: a live thread, whose held sched_lock owns `state`.
        let exited = unsafe { (*tcb).state } == crate::sched::thread::ThreadState::Exited;
        // SAFETY: a live thread; `cspace` is set at creation and read-only after
        // it.
        let cspace = unsafe { (*tcb).cspace };
        if exited || cspace.is_null()
        {
            return Err(SyscallError::InvalidCapability);
        }
        // SAFETY: a live thread, whose held sched_lock owns `iopb`: null, or the
        // bitmap at the head of a live table that a bind installed.
        let mut table = unsafe { (*tcb).iopb }.cast::<IoPortBindings>();
        // SAFETY: as above; the lock owns the table's bytes too.
        if !table.is_null() && unsafe { (*table).names(object) }
        {
            return Ok(());
        }
        if !ports.bound.has_room()
        {
            return Err(SyscallError::QuotaExceeded);
        }
        if table.is_null()
        {
            // The `CSpace`'s teardown marks its threads `Exited` and then
            // frees their tables, each under the same lock, so a table
            // installed here is one that teardown frees, and its pool is live
            // while it is taken.
            // SAFETY: the bound CSpace of a thread that is not Exited (checked
            // above) and whose sched_lock is held, so it stays live while the
            // reference is used.
            let funder = unsafe { crate::cap::object::arena_of(cspace) }?;
            table = crate::cap::object::alloc_port_binding_table(funder)?;
            // SAFETY: a live thread, whose held sched_lock owns `iopb`.
            unsafe { (*tcb).iopb = table.cast::<ThreadIopb>() };
        }
        // SAFETY: the live table installed in `iopb`, whose bytes the held
        // sched_lock owns.
        unsafe { (*table).bind(object, u32::from(ports.base), ports.port_count()) }
            .map_err(|_| SyscallError::QuotaExceeded)?;
        // An entry was free above, under the same hold of LINKS.
        let named = ports.bound.add(tcb);
        debug_assert!(named, "an IoPort object with room names no further thread");
        // SAFETY: syscall context after sched::init.
        if core::ptr::eq(tcb, unsafe { crate::syscall::current_tcb() })
        {
            // SAFETY: a live table, its bytes owned by the held sched_lock.
            let bitmap = unsafe { &(*table).bitmap };
            // SAFETY: interrupts are disabled by the held sched_lock; syscall
            // context, so GS-base names this CPU's PerCpuData with its TSS; the
            // bitmap's parts are live, and no other CPU writes them while the
            // thread's sched_lock is held.
            unsafe { crate::arch::current::gdt::load_iopb(Some(bitmap)) };
        }
        Ok(())
    };
    // SAFETY: the caller pins the thread; no lock but LINKS is held.
    linked(|| unsafe { under_sched_lock(tcb, edit) })
}

/// Withdraw every binding made through `ports`, then make every CPU reload its
/// I/O permission bitmap before its next port access.
///
/// Called by the teardown of the object before its bytes are freed. It takes
/// the bound threads one at a time, at most [`MAX_BOUND_THREADS`], each under
/// one hold of the locks, with an interrupt window between two.
///
/// # Safety
/// No slot and no pin names the object, so no bind records into it. No lock is
/// held, and interrupts may be taken.
#[cfg(not(test))]
pub unsafe fn withdraw(ports: &IoPortObject)
{
    // No bind runs, so an object that names no thread names none for good. The
    // last reference's release orders this read after every bind.
    if !crate::arch::current::HAS_IO_PORTS || ports.bound.first().is_none()
    {
        return;
    }
    let object = core::ptr::from_ref(ports) as usize;
    let mut windows = crate::cap::object::BatchWindows::new(1);
    loop
    {
        if windows.step()
        {
            // No lock is held between two threads.
            crate::cap::object::interrupt_window();
        }
        let more = linked(|| {
            let Some(tcb) = ports.bound.first()
            else
            {
                return false;
            };
            let drop_records = || {
                // SAFETY: LINKS is held, so the thread is live and holds a table
                // that names the object; its held sched_lock owns both.
                let table = unsafe { (*tcb).iopb.cast::<IoPortBindings>() };
                // SAFETY: as above.
                let named = !table.is_null() && unsafe { (*table).withdraw(object) };
                debug_assert!(
                    named,
                    "an IoPort object names a thread not bound through it"
                );
            };
            // SAFETY: live as above; no lock but LINKS is held.
            unsafe { under_sched_lock(tcb, drop_records) };
            ports.bound.remove(tcb);
            true
        });
        if !more
        {
            break;
        }
    }
    crate::arch::current::gdt::invalidate_all_iopbs();
}

/// Free the port-binding table of `tcb`, if it has one, into the pool of the
/// `CSpace` that funded it, and take the thread out of every `IoPort` object the
/// table names. A thread without a table costs one hold of its `sched_lock`.
///
/// # Safety
/// `tcb` is registered, runs on no CPU, and never runs or is bound again: the
/// teardown of the thread or that of its `CSpace` calls this. Of the locks
/// ordered before a `sched_lock` the caller holds at most a registry list lock.
#[cfg(not(test))]
pub unsafe fn free_table(tcb: *mut ThreadControlBlock)
{
    if !crate::arch::current::HAS_IO_PORTS
    {
        return;
    }
    // SAFETY: a live thread, whose sched_lock, held here, owns `iopb`.
    let has_table = || !unsafe { (*tcb).iopb }.is_null();
    // SAFETY: live (contract).
    if !unsafe { under_sched_lock(tcb, has_table) }
    {
        return;
    }
    let detach = || {
        // Read again: the other of the two teardowns may have freed the table
        // since.
        // SAFETY: a live thread, whose held sched_lock owns `iopb`.
        let table = unsafe { (*tcb).iopb.cast::<IoPortBindings>() };
        if table.is_null()
        {
            return;
        }
        // SAFETY: as above.
        unsafe { (*tcb).iopb = core::ptr::null_mut() };
        // SAFETY: the table was the thread's until the line above, under the
        // lock that owns it.
        for object in unsafe { (*table).objects() }
        {
            // SAFETY: an object a table names is live while LINKS is held: its
            // free withdraws the record first.
            let ports = unsafe { &*(object as *const IoPortObject) };
            ports.bound.remove(tcb);
        }
        // Freed under the thread's sched_lock: the thread's `CSpace`, whose
        // pool funded the table, frees its threads' tables through this
        // function before it reclaims the pool, so the pool is live here.
        // SAFETY: the table came from `alloc_port_binding_table` and is
        // detached, so nothing references it; the thread is off every CPU, so
        // no TSS load reads it.
        unsafe { crate::cap::object::free_port_binding_table(table) };
    };
    // SAFETY: live (contract); no lock ordered after LINKS is held.
    linked(|| unsafe { under_sched_lock(tcb, detach) });
}

/// Free the port-binding table of every thread bound to the `CSpace` of
/// `funder`, whose pool funded them, before that pool is reclaimed. A `CSpace`
/// whose threads hold no table costs one read of its count
/// (`CSpaceKernelObject::holds_port_tables`), and no walk. Each table
/// is freed as the teardown of a `Thread` frees it ([`free_table`]), under the
/// lock a bind installs it under, so no table of these threads is freed into
/// the pool after this returns.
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
        // SAFETY: a registered thread, stopped for good (contract); of the locks
        // the walk holds the list lock alone.
        unsafe { free_table(tcb) };
        crate::sched::thread_registry::Visit::Acted
    };
    // SAFETY: the closure takes LINKS and each thread's sched_lock, ordered after
    // the registry lock, and the pool lock inside them; it waits for no other
    // CPU's progress but the end of such a hold.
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

    // The defects caught: a fifth thread named, whose binding the free of the
    // object would then miss, or an entry that a removed thread keeps, so that
    // four binds in all are possible.
    #[test]
    fn an_object_names_four_threads_and_forgets_those_removed()
    {
        let tcb = |i: usize| core::ptr::without_provenance_mut::<ThreadControlBlock>(i * 64);
        let bound = BoundThreads::new();
        assert_eq!(bound.first(), None);
        for i in 1..=MAX_BOUND_THREADS
        {
            assert!(bound.has_room());
            assert!(bound.add(tcb(i)));
        }
        assert!(!bound.has_room());
        assert!(!bound.add(tcb(9)));
        bound.remove(tcb(2));
        assert!(bound.has_room());
        assert!(bound.add(tcb(9)));
        let mut seen = Vec::new();
        while let Some(t) = bound.first()
        {
            seen.push(t);
            bound.remove(t);
        }
        seen.sort();
        assert_eq!(seen, [1, 3, 4, 9].map(tcb));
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
