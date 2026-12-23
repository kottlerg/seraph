// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// runtime/ruststd/src/sys/pipe/seraph.rs

//! Anonymous shmem-backed pipe for `Stdio::piped()` / `Command::output()`
//! and the per-direction backing of `std::io::{stdin, stdout, stderr}` on
//! children spawned with piped stdio.
//!
//! Each pipe is one 4 KiB shmem page holding a `shmem::SpscHeader` plus
//! a power-of-two byte ring, plus two notification caps:
//!
//!   * data_notification  — reader waits on this when the ring is empty;
//!                    the writer rings it after producing bytes.
//!   * space_notification — writer waits on this when the ring is full; the
//!                    reader rings it after consuming bytes.
//!
//! An end rings its peer's notification only when the peer announced a wait
//! in the ring header's waiter word, and announces its own before it blocks
//! (`shared/shmem/README.md` § Doorbell protocol), so a stream of reads and
//! writes that never empties or fills the ring makes no syscall.
//!
//! Each `Pipe` instance represents one end (Reader or Writer). Both ends
//! hold caps to all three objects (the same memory cap and both notifications
//! are mapped/copied into both processes' CSpaces); read/write logic drives
//! the appropriate notification direction. EOF/BrokenPipe is notified via
//! the header's `closed` flag, set by `Pipe::close` (which `Drop` and
//! stdio's exit-path `close_all` run) with one final notification kick so
//! the surviving peer wakes and observes the flag. A reader returns EOF
//! only after a drain performed AFTER observing `closed` (or the bridge's
//! `peer_dead`) comes back empty — the flags are Release-stored after the
//! closing thread's last ring write, so flag-then-drain ordering cannot
//! lose those bytes; bytes another thread writes after a concurrent close
//! may go unseen.
//!
//! `pipe()` itself returns `Unsupported`: the symmetric upstream
//! constructor doesn't fit our two-process model. `Command::spawn` and
//! `stdio::stdio_init` build `Pipe` instances directly via
//! `Pipe::create_for_child` / `Pipe::attach_from_caps`.

use crate::cell::Cell;
use crate::fmt;
use crate::io::{self, BorrowedCursor, IoSlice, IoSliceMut};
use crate::os::seraph::{current_ipc_buf, try_startup_info};
use crate::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use crate::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::sys::reserve::{ReservedRange, reserve_pages, unreserve_pages};
use shmem::{SpscHeader, SpscReader, SpscWriter};
use syscall_abi::SyscallError;

/// Ring data byte capacity. One 4 KiB page = 24-byte header + 4072 bytes
/// data area; largest power of two ≤ 4072 is 2048.
pub const RING_CAPACITY: u32 = 2048;

/// The error a ring half reports when the shared header's capacity is not
/// [`RING_CAPACITY`].
const BAD_RING: io::Error =
    io::const_error!(io::ErrorKind::InvalidData, "seraph pipe: ring header capacity mismatch");

// The notifications the calling thread's pipe ends have sent
// ([`notification_sends`]).
#[thread_local]
// restore: none
static NOTIFICATION_SENDS: Cell<u64> = Cell::new(0);

// The waits the calling thread's pipe ends have announced ([`waits`]).
#[thread_local]
// restore: none
static WAITS: Cell<u64> = Cell::new(0);

/// The notifications the calling thread's pipe ends have sent, a read's or a
/// write's doorbell and a close's kick alike
/// (`std::os::seraph::pipe::notification_sends`).
pub(crate) fn notification_sends() -> u64 {
    NOTIFICATION_SENDS.get()
}

/// The times the calling thread's pipe ends found their ring empty (a reader)
/// or full (a writer) and announced a wait for the peer to ring
/// (`std::os::seraph::pipe::waits`).
pub(crate) fn waits() -> u64 {
    WAITS.get()
}

/// Send one notification on `cap` for a pipe end, counted.
fn ring_doorbell(cap: u64) {
    NOTIFICATION_SENDS.set(NOTIFICATION_SENDS.get().wrapping_add(1));
    let _ = syscall::notification_send(cap, 1);
}

/// Count one wait a pipe end announces.
fn count_wait() {
    WAITS.set(WAITS.get().wrapping_add(1));
}

// Ring VAs come from the process's page-reservation arena
// (`sys::reserve::seraph`), so they inherit the arena's per-process
// randomised base (ASLR, #39). The count of outstanding pipe rings is
// bounded only by arena capacity; exhaustion surfaces as `OutOfMemory`
// from `Pipe::create_for_child`.

/// Role of a `Pipe` end.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    Reader,
    Writer,
}

/// [`RingRelease`] states. Linear lifecycle: `NO_PEER` until the spawn
/// wires a death bridge (`ARMED`), then whichever of parent-drop /
/// peer-death happens second performs the release (`RELEASED`).
const RING_NO_PEER: u8 = 0;
const RING_ARMED: u8 = 1;
const RING_PARENT_DROPPED: u8 = 2;
const RING_PEER_DEAD: u8 = 3;
const RING_RELEASED: u8 = 4;

/// Exactly-once return of a pipe ring page's memmgr grant.
///
/// The ring page is granted to the spawner via `REQUEST_MEMORY_CAPS` and
/// stays in memmgr's per-process accounting until returned with
/// `RELEASE_MEMORY_CAPS` (named by its region id) or until the spawner dies.
/// Without the return, every piped spawn strands one grant in memmgr;
/// a few hundred spawns by one long-lived process exhaust memmgr's
/// CSpace and wedge every memmgr client system-wide.
///
/// Returning the page is safe only once neither side can write through
/// it: the parent end must be dropped (unmapped, caps deleted) AND the
/// child must be torn down or never wired. The death bridge reports the
/// death on procmgr's relay post of the child's end, which procmgr makes
/// only after its teardown revoked the child's address space
/// (docs/process-lifecycle.md § Process Death), so no child thread is left
/// to write. `Pipe::Drop` and the death bridge each report
/// their side's completion here; whichever observes the other side
/// already done gets `true` back and sends the release. A parent end
/// whose ring unmap fails never reports, so its grant stays accounted to
/// the spawner until exit.
pub struct RingRelease {
    region_id: u64,
    state: AtomicU8,
}

impl RingRelease {
    fn new(region_id: u64) -> Self {
        Self {
            region_id,
            state: AtomicU8::new(RING_NO_PEER),
        }
    }

    /// Ring page grant's region id, for the `RELEASE_MEMORY_CAPS` sender.
    pub fn region_id(&self) -> u64 {
        self.region_id
    }

    /// A live child observer now exists; defer release to the two-party
    /// protocol. Called once by `Command::spawn` when wiring the bridge.
    fn arm(&self) {
        let _ = self.state.compare_exchange(
            RING_NO_PEER,
            RING_ARMED,
            Ordering::AcqRel,
            Ordering::Acquire,
        );
    }

    /// Parent end dropped. Returns `true` when the caller must send the
    /// release now (child already dead, or no child was ever wired).
    fn on_parent_drop(&self) -> bool {
        match self.state.compare_exchange(
            RING_ARMED,
            RING_PARENT_DROPPED,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            // Bridge releases when the death event arrives.
            Ok(_) => false,
            // Never armed (spawn failed before bridge wiring) or the
            // child is already dead: this side is last out.
            Err(RING_NO_PEER) | Err(RING_PEER_DEAD) => {
                self.state.store(RING_RELEASED, Ordering::Release);
                true
            }
            Err(_) => false,
        }
    }

    /// Child died (death bridge). Returns `true` when the caller must
    /// send the release now (parent end already dropped).
    pub fn on_peer_death(&self) -> bool {
        match self.state.compare_exchange(
            RING_ARMED,
            RING_PEER_DEAD,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            // Parent's Drop releases.
            Ok(_) => false,
            Err(RING_PARENT_DROPPED) => {
                self.state.store(RING_RELEASED, Ordering::Release);
                true
            }
            Err(_) => false,
        }
    }
}

/// Cap triple for cross-process pipe handoff. Returned by
/// `create_for_child`. Each field is a *derived handoff slot* in the
/// caller's `CSpace` — distinct from the originals the parent-side
/// `Pipe` retains. The kernel transfers handoff slots into procmgr's
/// `CSpace` when they appear in the cap-list of an `ipc_call`, leaving
/// the parent's originals untouched. Callers consume `PipeCaps` by
/// passing it through `CONFIGURE_PIPE`; cap_delete is the kernel's
/// responsibility once the transfer completes (no caller cleanup).
#[derive(Clone, Copy)]
pub struct PipeCaps {
    pub memory: u64,
    pub data_notification: u64,
    pub space_notification: u64,
}

/// One end of a shmem-backed pipe.
///
/// Read and write operations are non-blocking on partial progress and
/// block (via `notification_wait`) only when the ring is empty (reader) or
/// full (writer). EOF / BrokenPipe is observed via the ring header's
/// `closed` flag, set by the peer's `Pipe::close` (run by its `Drop` or by
/// stdio's exit-path `close_all`), OR via the parent-side
/// `peer_dead` flag set by the spawner's death-bridge thread on every
/// child death (clean exit or fault). Readers drain the ring once more
/// after observing either flag before reporting EOF.
pub struct Pipe {
    memory_cap: u64,
    ring_vaddr: u64,
    data_notification: u64,
    space_notification: u64,
    role: Role,
    aspace: u64,
    /// Reservation-arena range backing `ring_vaddr`, for ends that drew
    /// their ring VA from this process's arena (both `create_for_child`
    /// and `attach_from_caps` ends). Drop unmaps the ring page first,
    /// then returns the range to the arena.
    reserved_va: Option<ReservedRange>,
    /// Spawner-side peer-exit flag, shared with the per-spawn
    /// death-bridge thread. `None` for child-side ends and for
    /// parent-side ends not yet attached to a spawn (the bridge sets
    /// it after the child is constructed). The bridge flips it on
    /// every child death — clean exit included — covering the case
    /// where the peer never ran `Pipe::close` to mark the ring closed.
    /// `read` treats it exactly like `closed`: EOF only once a drain
    /// performed after observing the flag comes back empty. `write`
    /// returns `BrokenPipe` on observing it.
    peer_dead: Option<Arc<AtomicBool>>,
    /// Exactly-once return of the ring page's memmgr grant, shared with
    /// the spawn's death-bridge thread. `Some` only on the end that
    /// requested the grant (`create_for_child`); child-side ends map a
    /// page they do not own.
    ring_release: Option<Arc<RingRelease>>,
    /// Held by the thread that uses this end's half of the ring, for the
    /// whole of its read or write, its waits included ([`Pipe::turn`]), so
    /// the end is the ring's one reader or one writer however many threads
    /// share it. [`Pipe::close`] and the accessors do not take it.
    turn: Mutex<()>,
    /// The end among the open ones (`os::seraph::checkpoint::PIPE`).
    _held: crate::os::seraph::checkpoint::Held<{ crate::os::seraph::checkpoint::PIPE }>,
}

// SAFETY: Pipe holds raw cap-slot indices and a process-local VA; no
// pointer indirection, no Cell. Send across threads is fine; the SPSC
// header is accessed via atomics.
unsafe impl Send for Pipe {}
// SAFETY: every use of the ring half through `&Pipe` holds `turn`, so two
// threads that share an end read, or write, one after the other; what they
// reach without it, the header's flag words and `peer_dead`, is atomic, and
// the other fields change only through `&mut Pipe`.
unsafe impl Sync for Pipe {}

/// What one look at a ring gave its reader ([`Pipe::take`]).
enum Taken {
    /// So many bytes, at least one.
    Bytes(usize),
    /// None, and none will come.
    End,
    /// None yet.
    Empty,
}

impl Pipe {
    /// Give up this end in the process a restore created, where its caps
    /// name slots of the captured process and its ring page is not mapped:
    /// return its ring's VA to the arena and drop the value without its
    /// `Drop`, which would close, unmap and delete through them. Its count
    /// among the open pipes is released.
    pub(crate) fn discard_restored(self) {
        let mut this = crate::mem::ManuallyDrop::new(self);
        if let Some(range) = this.reserved_va.take() {
            crate::sys::reserve::unreserve_pages(range);
        }
        // SAFETY: each field is read out once and `this` is never used or
        // dropped again; the rest are plain integers.
        unsafe {
            drop(crate::ptr::read(&this.peer_dead));
            drop(crate::ptr::read(&this.ring_release));
            drop(crate::ptr::read(&this._held));
        }
    }

    fn header(&self) -> &SpscHeader {
        // SAFETY: ring_vaddr points at a page mapped read-write for the
        // lifetime of this Pipe; layout starts with SpscHeader.
        unsafe { &*(self.ring_vaddr as *const SpscHeader) }
    }

    /// The writer half over this pipe's ring, or `InvalidData` when the
    /// ring header's capacity is not the [`RING_CAPACITY`] this end mapped
    /// (a peer rewrote it). `_turn` is this end's.
    fn writer<'a>(&'a self, _turn: &'a MutexGuard<'_, ()>) -> io::Result<SpscWriter<'a>> {
        // SAFETY: ring_vaddr names the one page this Pipe maps read-write
        // for its lifetime (the borrow of `self` bounds the half's), holding
        // an initialised header plus RING_CAPACITY body bytes; the guard
        // shows that this thread has the end's turn, so no other writer half
        // of this end is in use, and the ring has one writing end.
        unsafe { SpscWriter::from_raw(self.ring_vaddr, RING_CAPACITY) }.ok_or(BAD_RING)
    }

    /// This end's turn at its half of the ring, once the thread that has it
    /// gives it up.
    fn turn(&self) -> MutexGuard<'_, ()> {
        self.turn.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The reader half over this pipe's ring; `_turn` and refused as for
    /// [`Self::writer`].
    fn reader<'a>(&'a self, _turn: &'a MutexGuard<'_, ()>) -> io::Result<SpscReader<'a>> {
        // SAFETY: as above, single-reader half.
        unsafe { SpscReader::from_raw(self.ring_vaddr, RING_CAPACITY) }.ok_or(BAD_RING)
    }

    /// Allocate a fresh shmem page + two notifications, map the page at a
    /// parent-side VA, initialise the ring header, and build the
    /// parent-side `Pipe` for `parent_role`. Returns the parent-side
    /// `Pipe` plus the cap triple to install in the child via
    /// `CONFIGURE_PIPE`. Cap delete on the triple is the caller's
    /// responsibility post-handoff (procmgr will cap_copy each into
    /// the child's CSpace).
    pub fn create_for_child(parent_role: Role) -> io::Result<(Pipe, PipeCaps)> {
        let info = try_startup_info().ok_or_else(|| {
            io::Error::other("seraph pipe: startup info not installed")
        })?;
        let memmgr_ep = info.memmgr_endpoint;
        if memmgr_ep == 0 {
            return Err(io::Error::other(
                "seraph pipe: spawning process has no memmgr endpoint",
            ));
        }
        let aspace = info.self_aspace;
        let ipc_buf = current_ipc_buf();
        if ipc_buf.is_null() {
            return Err(io::Error::other(
                "seraph pipe: IPC buffer not registered",
            ));
        }

        let reserved = reserve_pages(1)
            .map_err(|_| io::Error::other("seraph pipe: parent ring VA reservation failed"))?;
        let parent_va = reserved.va_start();

        // Request one page from memmgr, keeping the grant's region id so it
        // can be returned via RELEASE_MEMORY_CAPS when the pipe ends its
        // life (see `RingRelease`). want_pages=1 returns exactly one cap
        // covering one page.
        let Some((memory_cap, _pages, ring_region_id)) =
            crate::sys::alloc::seraph::slab_request_pages(memmgr_ep, 1)
        else {
            unreserve_pages(reserved);
            return Err(io::Error::other(
                "seraph pipe: ring page request failed",
            ));
        };

        // Map the page read-write at parent_va via a derived mapping cap;
        // the original stays clean for the child handoff derivations.
        let map_result = syscall::cap_derive(memory_cap, syscall::RIGHTS_MEM_MAP_RW)
            .and_then(|rw| {
                // SAFETY: parent_va is a page reserved above from the
                // per-process reservation arena (`sys::reserve`), which hands
                // out VA no Rust object or IPC page occupies, and this call
                // owns it exclusively. `aspace` is this process's own.
                let r = unsafe {
                    crate::sys::alloc::seraph::mem_map_funded(
                        rw,
                        aspace,
                        parent_va,
                        0,
                        1,
                        syscall::MAP_WRITABLE,
                    )
                };
                let _ = syscall::cap_delete(rw);
                r
            });
        if map_result.is_err() {
            let _ = syscall::cap_delete(memory_cap);
            crate::sys::alloc::seraph::slab_release_fresh(ring_region_id);
            unreserve_pages(reserved);
            return Err(io::Error::other("seraph pipe: ring page map failed"));
        }

        // Initialise the ring header in shared memory before either end
        // touches it. SAFETY: parent_va is mapped writable for one page;
        // header lives at offset 0; we are the unique initialiser.
        unsafe {
            SpscHeader::init(parent_va as *mut SpscHeader, RING_CAPACITY);
        }

        // Allocator failure here is rare (memmgr unreachable / OOM); tear
        // down what we have so far before reporting.
        let bytes = syscall_abi::NOTIFICATION_RETYPE_BYTES;
        let data_notification = match crate::sys::alloc::seraph::object_slab_retype(bytes, |slab| {
            syscall::cap_create_notification(slab).ok()
        })
        .ok_or_else(|| io::Error::other("seraph pipe: cap_create_notification (data) failed"))
        {
            Ok(s) => s,
            Err(e) => {
                // SAFETY: `reserved` holds the ring page mapped above, and
                // no Pipe has been built over it yet.
                unsafe { discard_mapped_ring(aspace, memory_cap, ring_region_id, reserved) };
                return Err(e);
            }
        };
        let bytes = syscall_abi::NOTIFICATION_RETYPE_BYTES;
        let space_notification = match crate::sys::alloc::seraph::object_slab_retype(bytes, |slab| {
            syscall::cap_create_notification(slab).ok()
        })
        .ok_or_else(|| io::Error::other("seraph pipe: cap_create_notification (space) failed"))
        {
            Ok(s) => s,
            Err(e) => {
                let _ = syscall::cap_delete(data_notification);
                // SAFETY: `reserved` holds the ring page mapped above, and
                // no Pipe has been built over it yet.
                unsafe { discard_mapped_ring(aspace, memory_cap, ring_region_id, reserved) };
                return Err(e);
            }
        };

        // Derive handoff copies for the child. The parent's Pipe holds
        // the originals; the kernel transfers the derived slots into
        // procmgr's CSpace when they appear in CONFIGURE_PIPE's
        // cap-list, leaving the originals intact. On any error here we
        // free the originals and the parent VA before returning.
        let memory_handoff = match syscall::cap_derive(memory_cap, syscall::RIGHTS_MEM_MAP_RW) {
            Ok(s) => s,
            Err(_) => {
                let _ = syscall::cap_delete(space_notification);
                let _ = syscall::cap_delete(data_notification);
                // SAFETY: `reserved` holds the ring page mapped above, and
                // no Pipe has been built over it yet.
                unsafe { discard_mapped_ring(aspace, memory_cap, ring_region_id, reserved) };
                return Err(io::Error::other(
                    "seraph pipe: cap_derive (memory handoff) failed",
                ));
            }
        };
        let data_handoff = match syscall::cap_derive(data_notification, syscall::RIGHTS_ALL) {
            Ok(s) => s,
            Err(_) => {
                let _ = syscall::cap_delete(memory_handoff);
                let _ = syscall::cap_delete(space_notification);
                let _ = syscall::cap_delete(data_notification);
                // SAFETY: `reserved` holds the ring page mapped above, and
                // no Pipe has been built over it yet.
                unsafe { discard_mapped_ring(aspace, memory_cap, ring_region_id, reserved) };
                return Err(io::Error::other(
                    "seraph pipe: cap_derive (data handoff) failed",
                ));
            }
        };
        let space_handoff = match syscall::cap_derive(space_notification, syscall::RIGHTS_ALL) {
            Ok(s) => s,
            Err(_) => {
                let _ = syscall::cap_delete(data_handoff);
                let _ = syscall::cap_delete(memory_handoff);
                let _ = syscall::cap_delete(space_notification);
                let _ = syscall::cap_delete(data_notification);
                // SAFETY: `reserved` holds the ring page mapped above, and
                // no Pipe has been built over it yet.
                unsafe { discard_mapped_ring(aspace, memory_cap, ring_region_id, reserved) };
                return Err(io::Error::other(
                    "seraph pipe: cap_derive (space handoff) failed",
                ));
            }
        };

        Ok((
            Pipe {
                memory_cap,
                ring_vaddr: parent_va,
                data_notification,
                space_notification,
                role: parent_role,
                aspace,
                reserved_va: Some(reserved),
                peer_dead: None,
                ring_release: Some(Arc::new(RingRelease::new(ring_region_id))),
                turn: Mutex::new(()),
                _held: crate::os::seraph::checkpoint::Held::new(),
            },
            PipeCaps {
                memory: memory_handoff,
                data_notification: data_handoff,
                space_notification: space_handoff,
            },
        ))
    }

    /// Child-side attach. Maps the page received from the parent at the
    /// caller-reserved `reserved` range in `aspace`; assumes the header is
    /// already initialised by the parent. Used by `stdio::stdio_init` once
    /// per piped direction. On failure the reservation is returned to the
    /// arena; on success the `Pipe` owns it and Drop returns it.
    pub fn attach_from_caps(
        memory_cap: u64,
        data_notification: u64,
        space_notification: u64,
        role: Role,
        aspace: u64,
        reserved: ReservedRange,
    ) -> io::Result<Pipe> {
        let child_va = reserved.va_start();
        // Map the page read-write through a derived mapping cap, funded as
        // the parent's end maps it; Pipe's Drop unmaps it. A refused map of
        // one page leaves nothing mapped, so the reservation goes straight
        // back to the arena.
        let map_result = syscall::cap_derive(memory_cap, syscall::RIGHTS_MEM_MAP_RW)
            .and_then(|rw| {
                // SAFETY: child_va is the caller's reservation from the
                // per-process arena (`sys::reserve`): VA no Rust object or
                // IPC page occupies, owned exclusively by this pipe until its
                // Drop unmaps it and returns it. `aspace` is this process's
                // own.
                let r = unsafe {
                    crate::sys::alloc::seraph::mem_map_funded(
                        rw,
                        aspace,
                        child_va,
                        0,
                        1,
                        syscall::MAP_WRITABLE,
                    )
                };
                let _ = syscall::cap_delete(rw);
                r
            });
        if map_result.is_err() {
            unreserve_pages(reserved);
            return Err(io::Error::other("seraph pipe: ring page map failed"));
        }
        Ok(Pipe {
            memory_cap,
            ring_vaddr: child_va,
            data_notification,
            space_notification,
            role,
            aspace,
            reserved_va: Some(reserved),
            peer_dead: None,
            ring_release: None,
            turn: Mutex::new(()),
            _held: crate::os::seraph::checkpoint::Held::new(),
        })
    }

    /// Attach a spawner-side abnormal-exit flag. Called by
    /// `Command::spawn` after constructing each parent-side end so the
    /// per-spawn death-bridge thread can flip the flag on child fault
    /// and have the next `read` / `write` see EOF / `BrokenPipe`.
    pub fn set_peer_dead(&mut self, flag: Arc<AtomicBool>) {
        self.peer_dead = Some(flag);
    }

    /// Arm the ring-grant release for the two-party protocol and hand the
    /// shared state to the death bridge. Called by `Command::spawn` when
    /// wiring the bridge, alongside [`set_peer_dead`][Self::set_peer_dead].
    pub fn arm_ring_release(&self) -> Option<Arc<RingRelease>> {
        self.ring_release.as_ref().map(|rr| {
            rr.arm();
            rr.clone()
        })
    }

    /// Spawn-failure path: the child never ran, or its `DESTROY_PROCESS`
    /// has returned, but the release was already armed for the bridge,
    /// which will exit via the drop sentinel without reporting a death.
    /// Report the peer dead here instead so this end's eventual `Drop`
    /// returns the ring grant.
    pub fn mark_peer_never_ran(&self) {
        if let Some(rr) = &self.ring_release {
            if rr.on_peer_death() {
                crate::sys::alloc::seraph::slab_release_fresh(rr.region_id());
            }
        }
    }

    /// Parent-side `data_notification` cap slot. Exposed for the death-bridge
    /// thread to `notification_send` on, to wake any blocked reader after
    /// `peer_dead` is flipped.
    pub fn data_notification_cap(&self) -> u64 {
        self.data_notification
    }

    /// Parent-side `space_notification` cap slot. Symmetric to
    /// `data_notification_cap`; the bridge kicks this to wake any blocked
    /// writer.
    pub fn space_notification_cap(&self) -> u64 {
        self.space_notification
    }

    /// Snapshot the abnormal-exit flag if attached.
    fn peer_dead(&self) -> bool {
        self.peer_dead
            .as_ref()
            .is_some_and(|f| f.load(Ordering::Acquire))
    }

    pub fn try_clone(&self) -> io::Result<Self> {
        // Pipe ends are not cloneable: each holds unique cap slots whose
        // lifetimes are tied to this end's Drop.
        Err(io::Error::other(
            "seraph pipe: try_clone not supported (each end is unique)",
        ))
    }

    /// Read what `reader`, this end's half, holds into `buf`, which has
    /// room, without waiting.
    fn take(&self, reader: &mut SpscReader<'_>, buf: &mut [u8]) -> Taken {
        // Order matters: observe the EOF flags BEFORE draining the ring.
        // Each flag is Release-stored after the closing thread's last ring
        // write (`closed`: the peer's `Pipe::close`, run by its `Drop` or
        // stdio's `close_all`; `peer_dead`: child death -> procmgr's
        // teardown and relay post -> bridge), so a drain performed after
        // observing a set flag sees every byte the closing thread wrote
        // before the flag, and an empty one means none remain. The reverse
        // order loses bytes the peer writes between the drain and the
        // flag load. Bytes another thread writes after a concurrent
        // close may go unseen (module doc).
        let eof = self.header().is_closed() || self.peer_dead();
        let n = reader.read(buf);
        if n > 0 {
            // Ring the writer only when it announced a wait for space.
            if reader.take_waiting_writer() {
                ring_doorbell(self.space_notification);
            }
            return Taken::Bytes(n);
        }
        // An end with no wakeup notification attached (silent-drop init path)
        // reads as ended rather than spin.
        if eof || self.data_notification == 0 { Taken::End } else { Taken::Empty }
    }

    pub fn read(&self, buf: &mut [u8]) -> io::Result<usize> {
        if self.role != Role::Reader {
            return Err(io::Error::other(
                "seraph pipe: read on non-Reader end",
            ));
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let turn = self.turn();
        loop {
            let mut reader = self.reader(&turn)?;
            match self.take(&mut reader, buf) {
                Taken::Bytes(n) => return Ok(n),
                Taken::End => return Ok(0),
                Taken::Empty => {}
            }
            // Block until the writer rings the data notification, peer closes, or
            // the death bridge fires. `Interrupted` (this thread was stopped
            // and restarted, or interrupted by an upcall) re-checks the ring.
            // Any other wait error means the notification cap itself is gone
            // (teardown raced us); surface EOF rather than spin on a dead cap.
            // The wait is announced first, and bytes stored before the writer
            // could see the announcement are read instead of waited for.
            count_wait();
            if !reader.prepare_wait() {
                continue;
            }
            let waited = syscall::notification_wait(self.data_notification);
            reader.end_wait();
            match waited {
                Ok(_) => {}
                Err(e) if e == SyscallError::Interrupted as i64 => {}
                Err(_) => return Ok(0),
            }
        }
    }

    pub fn read_buf(&self, mut cursor: BorrowedCursor<'_, u8>) -> io::Result<()> {
        let cap = cursor.capacity();
        if cap == 0 {
            return Ok(());
        }
        // Stage into a stack buffer to bridge to byte-slice read.
        let mut tmp = [0u8; 512];
        let len = cap.min(tmp.len());
        let n = self.read(&mut tmp[..len])?;
        cursor.append(&tmp[..n]);
        Ok(())
    }

    pub fn read_vectored(&self, bufs: &mut [IoSliceMut<'_>]) -> io::Result<usize> {
        for b in bufs.iter_mut() {
            if !b.is_empty() {
                return self.read(b);
            }
        }
        Ok(0)
    }

    pub fn is_read_vectored(&self) -> bool {
        false
    }

    pub fn read_to_end(&self, buf: &mut Vec<u8>) -> io::Result<usize> {
        let mut total = 0;
        let mut chunk = [0u8; 512];
        loop {
            let n = self.read(&mut chunk)?;
            if n == 0 {
                return Ok(total);
            }
            buf.extend_from_slice(&chunk[..n]);
            total += n;
        }
    }

    /// Read two reader ends to their ends, each into its vector, taking
    /// bytes from whichever has them, so a peer that fills one ring while the
    /// other stays open is never left waiting for space. The calling thread
    /// waits on both ends' data notifications through a wait set of its own.
    ///
    /// # Errors
    /// `OutOfMemory` when the wait set cannot be had, before anything is
    /// read; a rewritten ring header's or a failed wait's error, with what was
    /// read so far in the vectors.
    pub fn read_both(ends: [(&Pipe, &mut Vec<u8>); 2]) -> io::Result<()> {
        let [(first, first_out), (second, second_out)] = ends;
        if first.role != Role::Reader || second.role != Role::Reader {
            return Err(io::Error::other("seraph pipe: read on non-Reader end"));
        }
        let wait_set = DataWaitSet::over([first, second])?;
        let turns = (first.turn(), second.turn());
        let mut readers = [first.reader(&turns.0)?, second.reader(&turns.1)?];
        let mut outs = [first_out, second_out];
        let pipes = [first, second];
        let mut open = [true; 2];
        let mut chunk = [0u8; 512];
        while open != [false; 2] {
            let mut took = false;
            for i in 0..2 {
                if !open[i] {
                    continue;
                }
                match pipes[i].take(&mut readers[i], &mut chunk) {
                    Taken::Bytes(n) => {
                        outs[i].extend_from_slice(&chunk[..n]);
                        took = true;
                    }
                    Taken::End => {
                        open[i] = false;
                        took = true;
                    }
                    Taken::Empty => {}
                }
            }
            if took {
                continue;
            }
            // Every open ring is empty. Announce the wait on each, as `read`
            // does on its one, and wait only when none gained bytes meanwhile.
            count_wait();
            let mut wait = true;
            for i in (0..2).filter(|&i| open[i]) {
                wait &= readers[i].prepare_wait();
            }
            let waited = if wait { wait_set.wait() } else { Ok(()) };
            for i in (0..2).filter(|&i| open[i]) {
                readers[i].end_wait();
            }
            waited?;
        }
        Ok(())
    }

    pub fn write(&self, buf: &[u8]) -> io::Result<usize> {
        self.write_in_turn(&self.turn(), buf)
    }

    /// [`Pipe::write`], in this end's `turn`.
    fn write_in_turn(&self, turn: &MutexGuard<'_, ()>, buf: &[u8]) -> io::Result<usize> {
        if self.role != Role::Writer {
            return Err(io::Error::other(
                "seraph pipe: write on non-Writer end",
            ));
        }
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            if self.header().is_closed() {
                return Err(io::const_error!(
                    io::ErrorKind::BrokenPipe,
                    "seraph pipe: peer closed",
                ));
            }
            if self.peer_dead() {
                return Err(io::const_error!(
                    io::ErrorKind::BrokenPipe,
                    "seraph pipe: peer died abnormally",
                ));
            }
            let mut writer = self.writer(turn)?;
            let n = writer.write(buf);
            if n > 0 {
                // Ring the reader only when it announced a wait for bytes.
                if writer.take_waiting_reader() {
                    ring_doorbell(self.data_notification);
                }
                return Ok(n);
            }
            if self.space_notification == 0 {
                // No wakeup notification — drop bytes silently to avoid spin.
                return Ok(buf.len());
            }
            // Block until the reader rings the space notification, peer closes, or
            // the death bridge fires. `Interrupted` (this thread was stopped
            // and restarted, or interrupted by an upcall) re-checks the ring.
            // Any other wait error means the notification cap itself is gone;
            // report the pipe as broken rather than spin on a dead cap.
            // The wait is announced first, and space the reader freed before
            // it could see the announcement is written instead of waited for.
            count_wait();
            if !writer.prepare_wait() {
                continue;
            }
            let waited = syscall::notification_wait(self.space_notification);
            writer.end_wait();
            match waited {
                Ok(_) => {}
                Err(e) if e == SyscallError::Interrupted as i64 => {}
                Err(_) => {
                    return Err(io::const_error!(
                        io::ErrorKind::BrokenPipe,
                        "seraph pipe: space notification unavailable",
                    ));
                }
            }
        }
    }

    pub fn write_vectored(&self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        let turn = self.turn();
        let mut total = 0;
        for b in bufs {
            let n = match self.write_in_turn(&turn, b) {
                Ok(n) => n,
                // Bytes an earlier buffer wrote are reported; the next write
                // meets the failure again.
                Err(_) if total > 0 => break,
                Err(e) => return Err(e),
            };
            total += n;
            if n < b.len() {
                break;
            }
        }
        Ok(total)
    }

    pub fn is_write_vectored(&self) -> bool {
        true
    }

    /// Closer protocol: mark the ring closed, then send one final
    /// notification kick on the *opposite-direction* notification so the
    /// peer wakes from any blocking notification_wait and observes the flag.
    /// Leaves the ring mapped and the caps held, so it is safe while other
    /// threads still use this end; a later read or write on this end sees
    /// the closed flag. Idempotent. `Drop` runs it before tearing down.
    pub fn close(&self) {
        self.header().mark_closed();
        match self.role {
            Role::Reader =>
            {
                // Wake writer (it's waiting on space_notification).
                ring_doorbell(self.space_notification);
            }
            Role::Writer =>
            {
                // Wake reader (it's waiting on data_notification).
                ring_doorbell(self.data_notification);
            }
        }
    }

    /// Diverging stub for upstream conversions that go through `From<Pipe>
    /// for Stdio` on platforms where the type is uninhabited. Our `Pipe`
    /// is inhabited; this branch is unreachable in practice — keep it
    /// loud so any code path that does land here is obvious in the log.
    pub fn diverge(&self) -> ! {
        panic!("seraph pipe: diverge called on inhabited Pipe");
    }
}

impl Drop for Pipe {
    fn drop(&mut self) {
        self.close();
        // Unmap the ring page from this process's aspace.
        // SAFETY: ring_vaddr is this pipe's reserved ring page; the ring
        // halves borrow `self`, so none is live in Drop, and no other Rust
        // object lies in the page.
        let unmapped = unsafe { syscall::mem_unmap(self.aspace, self.ring_vaddr, 1) }.is_ok();
        // Release this side's cap slots. The peer's Drop releases its
        // own copies; the underlying kernel objects free when refcount
        // hits zero.
        if self.memory_cap != 0 {
            let _ = syscall::cap_delete(self.memory_cap);
        }
        if self.data_notification != 0 {
            let _ = syscall::cap_delete(self.data_notification);
        }
        if self.space_notification != 0 {
            let _ = syscall::cap_delete(self.space_notification);
        }
        // A ring page still mapped here must stay out of memmgr's pool and
        // its VA out of the reservation arena: both stay held until this
        // process exits.
        if !unmapped {
            return;
        }
        if let Some(reserved) = self.reserved_va.take() {
            unreserve_pages(reserved);
        }
        // Return the ring page's memmgr grant once the child can no
        // longer touch it. With the mapping and caps above already gone,
        // this side is done; release now if the child is too.
        if let Some(rr) = &self.ring_release {
            if rr.on_parent_drop() {
                crate::sys::alloc::seraph::slab_release_fresh(rr.region_id());
            }
        }
    }
}

/// A wait set over the data notifications of two reader ends, for
/// [`Pipe::read_both`]; dropping it deletes it.
struct DataWaitSet<'a> {
    cap: u64,
    ends: [&'a Pipe; 2],
}

impl<'a> DataWaitSet<'a> {
    fn over(ends: [&'a Pipe; 2]) -> io::Result<Self> {
        const NO_SET: io::Error =
            io::const_error!(io::ErrorKind::OutOfMemory, "seraph pipe: no wait set for two pipes");
        let cap = crate::sys::alloc::seraph::object_slab_retype(
            syscall_abi::wait_set_retype_bytes(2),
            |slab| syscall::wait_set_create(slab, 2).ok(),
        )
        .ok_or(NO_SET)?;
        let set = Self { cap, ends };
        for (badge, end) in (0u64..).zip(ends) {
            syscall::wait_set_add(cap, end.data_notification, badge).map_err(|_| NO_SET)?;
        }
        Ok(set)
    }

    /// Wait until either end's data notification is rung, and consume it:
    /// the caller looks at both rings afterwards, so a ring that lands before
    /// the look is seen there and one after it ends the next wait. A wait
    /// interrupted returns as one that was rung.
    fn wait(&self) -> io::Result<()> {
        match syscall::wait_set_wait(self.cap) {
            Ok(badge) => {
                if let Some(end) = usize::try_from(badge).ok().and_then(|i| self.ends.get(i)) {
                    let _ = syscall::notification_try_wait(end.data_notification);
                }
                Ok(())
            }
            Err(e) if e == SyscallError::Interrupted as i64 => Ok(()),
            Err(_) => Err(io::Error::other("seraph pipe: wait on two pipes failed")),
        }
    }
}

impl Drop for DataWaitSet<'_> {
    fn drop(&mut self) {
        let _ = syscall::cap_delete(self.cap);
    }
}

/// Error-path teardown of a parent ring page mapped at `reserved` in
/// `aspace`. The page returns to memmgr and its VA to the arena only once
/// the unmap succeeds; a page still mapped stays held, with its VA, until
/// this process exits, as in `Pipe::drop`.
///
/// # Safety
/// `reserved` must be the arena reservation the ring page is mapped at, and
/// no Rust reference into the page may be live (no `Pipe` was built over it).
unsafe fn discard_mapped_ring(
    aspace: u64,
    memory_cap: u64,
    ring_region_id: u64,
    reserved: ReservedRange,
) {
    // SAFETY: the caller's contract: `reserved` is the ring page's own arena
    // reservation and nothing references the page.
    let unmapped = unsafe { syscall::mem_unmap(aspace, reserved.va_start(), 1) }.is_ok();
    let _ = syscall::cap_delete(memory_cap);
    if unmapped {
        crate::sys::alloc::seraph::slab_release_fresh(ring_region_id);
        unreserve_pages(reserved);
    }
}

impl fmt::Debug for Pipe {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pipe")
            .field("role", &self.role)
            .field("memory_cap", &self.memory_cap)
            .field("ring_vaddr", &format_args!("{:#x}", self.ring_vaddr))
            .finish()
    }
}

/// Stub for the upstream symmetric pipe constructor. Our pipe model is
/// asymmetric (parent-side reader holds the same memory cap the child-side
/// writer maps elsewhere), so a single-process `(read, write)` pair is
/// not constructible; callers use [`Pipe::create_for_child`].
#[inline]
pub fn pipe() -> io::Result<(Pipe, Pipe)> {
    Err(io::const_error!(
        io::ErrorKind::Unsupported,
        "seraph pipe: symmetric pipe() unsupported; use create_for_child",
    ))
}
