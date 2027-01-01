// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// abi/syscall/src/lib.rs

//! Syscall ABI definitions — single source of truth.
//!
//! This crate defines the binary interface between userspace and the kernel.
//! See `core/kernel/docs/syscalls.md` for the full specification; register
//! conventions are in its § Calling Convention.
//!
//! # Rules
//! - No std; builds in `no_std`.
//! - No inline assembly.
//! - Each cross-boundary type carries an explicit stable repr (`#[repr(C)]`
//!   structs, fixed-width integer-repr enums).
//! - No dependencies outside `core`.

// When pulled into std's dep graph via build-std (feature
// `rustc-dep-of-std` on), `core` isn't yet a conventional crate — we
// import the `rustc-std-workspace-core` facade and alias it so
// `use core::…` continues to resolve. Mirror of the libc / hermit-abi
// pattern. The normal userspace build path keeps plain `#![no_std]`.
#![cfg_attr(feature = "rustc-dep-of-std", feature(no_core))]
#![cfg_attr(
    feature = "rustc-dep-of-std",
    expect(
        internal_features,
        reason = "`no_core` is an internal feature, needed to build as a dependency of std"
    )
)]
#![cfg_attr(not(feature = "rustc-dep-of-std"), no_std)]
#![cfg_attr(feature = "rustc-dep-of-std", no_core)]

#[cfg(feature = "rustc-dep-of-std")]
extern crate rustc_std_workspace_core as core;

// Cargo records no source file of a `-Z build-std` unit, only the environment variables it
// reads: reading xtask's digest of the sources of every crate std depends on makes a change to
// any of them rebuild this unit (docs/build-system.md § Build Output: the Sysroot).
#[cfg(feature = "rustc-dep-of-std")]
const _: &str = core::env!("SERAPH_STD_DEPS_DIGEST");

// `no_core` disables the automatic prelude; bring it in by hand so
// `#[derive(…)]`, Copy/Clone, the operator traits, etc. resolve.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

// ── Architectural constants ───────────────────────────────────────────────────

/// Userspace page size in bytes. The kernel maps and unmaps memory at this
/// granularity; `mem_map`'s `offset_pages` and `page_count` arguments are
/// scaled by this constant. Both supported architectures use 4 KiB base pages
/// in every paging mode.
pub const PAGE_SIZE: u64 = 0x1000;

/// Lowest user virtual address a mapping may cover: 64 KiB, on both
/// architectures and in every paging mode. No page below it is ever mapped in
/// any address space; `SYS_MEM_MAP`, `SYS_MEM_UNMAP`, `SYS_MEM_PROTECT` and
/// `SYS_MMIO_MAP` refuse a range that starts below it with `InvalidAddress`.
/// Why it exists and how it is sized: docs/memory-model.md § Userspace Layout.
pub const USER_VA_FLOOR: u64 = 0x1_0000;

const _: () = assert!(USER_VA_FLOOR.is_multiple_of(PAGE_SIZE));

// ── Capability handle encoding ────────────────────────────────────────────────

/// Number of low bits in a capability handle that hold the `CSpace` slot index.
///
/// A handle is a `u64`: the slot index in bits `0..CAP_INDEX_BITS` and the
/// per-slot generation (see [`cap_handle_gen`]) in the bits above it. The
/// kernel's directory reaches the index field: its structural slot ceiling is
/// the field's whole leaves of [`CSPACE_SLOTS_PER_PAGE`] slots, which the
/// kernel static-asserts fit it, so the handle sets the ceiling.
pub const CAP_INDEX_BITS: u32 = 32;

/// Mask selecting the slot-index bits of a capability handle.
pub const CAP_INDEX_MASK: u64 = (1u64 << CAP_INDEX_BITS) - 1;

/// Number of significant generation bits in a capability handle.
///
/// The generation occupies bits `CAP_INDEX_BITS..CAP_INDEX_BITS +
/// CAP_GEN_BITS`, and the kernel wraps a slot's generation at
/// `1 << CAP_GEN_BITS`. Bit 63 of a handle is therefore always clear: a
/// handle is returned in the primary syscall return register, which the
/// wrappers read as `i64` and treat as an error when negative.
pub const CAP_GEN_BITS: u32 = 31;

/// Mask selecting the significant bits of a per-slot generation (the value the
/// kernel wraps a slot's generation into).
pub const CAP_GEN_MASK: u32 = (1u32 << CAP_GEN_BITS) - 1;

// The index and the generation fill the handle up to, not including, the sign
// bit of the primary return register.
const _: () = assert!(CAP_INDEX_BITS + CAP_GEN_BITS == 63);

/// Build a capability handle from a slot `index` and per-slot `generation`.
///
/// The handle userspace receives and passes back is
/// `(generation << CAP_INDEX_BITS) | index`, with `generation` taken modulo
/// `1 << CAP_GEN_BITS`. A `generation` of `0` makes the handle numerically
/// equal to the bare index, so a cap minted once and never recycled has the
/// handle value of its index, and handle `0` names the permanently null slot.
#[inline]
#[must_use]
pub const fn cap_handle_encode(index: u32, generation: u32) -> u64
{
    (((generation & CAP_GEN_MASK) as u64) << CAP_INDEX_BITS) | index as u64
}

/// Extract the slot index from a capability handle.
#[inline]
#[must_use]
pub const fn cap_handle_index(handle: u64) -> u32
{
    (handle & CAP_INDEX_MASK) as u32
}

/// Extract the per-slot generation from a capability handle.
///
/// Returns every bit above the index field, so a handle with bit 63 set (one
/// no kernel-issued handle has) yields a value above [`CAP_GEN_MASK`], which
/// matches no slot's generation.
#[inline]
#[must_use]
pub const fn cap_handle_gen(handle: u64) -> u32
{
    (handle >> CAP_INDEX_BITS) as u32
}

// ── Retype costs ──────────────────────────────────────────────────────────────

// The raw bytes the kernel debits from a Memory cap's retype budget for one
// sub-page kernel object of a fixed size: the 32-byte object wrapper plus the
// object's state (`cap::retype::dispatch_for` in core/kernel/src/cap/retype.rs,
// which uses these constants and pins them to the real sizes with const
// assertions). A userspace slab allocator sizes its request from them; the
// kernel rounds the debit up to its size class. They are the kernel's current
// retype cost for each object kind, so a change to an object's size changes
// them, and that is an ABI-visible change by design. An endpoint's debit
// depends on the boot's CPU count and is read at run time
// (`SystemInfoType::EndpointRetypeBytes`).

/// Bytes a retype whose raw debit is `bytes` takes from a Memory cap's
/// `available_bytes`: the kernel's size class for it (`cap::retype::round_to_class`
/// in core/kernel/src/cap/retype.rs, which a kernel test pins to this function).
/// A raw debit up to 128 bytes takes the 128-byte class, one up to 512 the
/// 512-byte class, and a larger one whole pages; zero takes nothing. A debit
/// within a page of `u64::MAX`, which no page multiple holds, yields
/// `u64::MAX`, which no retype budget funds.
#[must_use]
pub const fn retype_class_bytes(bytes: u64) -> u64
{
    if bytes == 0
    {
        0
    }
    else if bytes <= 128
    {
        128
    }
    else if bytes <= 512
    {
        512
    }
    else
    {
        match bytes.checked_next_multiple_of(PAGE_SIZE)
        {
            Some(class) => class,
            None => u64::MAX,
        }
    }
}

/// Raw retype debit of one `Notification`, in bytes.
pub const NOTIFICATION_RETYPE_BYTES: u64 = 88;

/// Largest member capacity of a `WaitSet` (`SYS_CAP_CREATE` arg3 is
/// in `1..=WAIT_SET_MAX_MEMBERS`).
///
/// The set is caller-funded ([`wait_set_retype_bytes`]), so the ceiling
/// protects no shared pool. It bounds the walks over the members and the ready
/// ring that an add, a remove and a wait make with interrupts off; a server with
/// more sources splits them across sets and waiting threads, so the bound only
/// splits work.
pub const WAIT_SET_MAX_MEMBERS: u32 = 1024;

/// Raw retype debit of one `WaitSet` of `capacity` members, in bytes: the
/// 24-byte wrapper, the 40-byte wait-set state, one 24-byte member slot per
/// member, and the ready ring of `capacity + 1` two-byte member indices
/// rounded up to eight bytes, all inline in the retype slot. `capacity` is
/// one the kernel accepts, `1..=WAIT_SET_MAX_MEMBERS`; a larger one whose debit
/// does not fit a `u64` yields `u64::MAX`, which no retype budget funds.
#[must_use]
pub const fn wait_set_retype_bytes(capacity: u64) -> u64
{
    // The wrapper and the wait-set state.
    const FIXED: u64 = 24 + 40;
    let members = capacity.saturating_mul(24);
    let ring = capacity
        .saturating_add(1)
        .saturating_mul(2)
        .div_ceil(8)
        .saturating_mul(8);
    FIXED.saturating_add(members).saturating_add(ring)
}

/// Raw retype debit of one `EventQueue` of user-visible `capacity` entries and
/// `observers` observer nodes, in bytes: the 24-byte wrapper, the 64-byte
/// queue state, `capacity + 1` sixteen-byte ring slots (one two-word entry
/// each), and one 40-byte node per observer, all inline in the retype slot.
/// Both counts are ones the kernel accepts (`capacity` in
/// `1..=EVENT_QUEUE_MAX_CAPACITY`, `observers` in
/// `0..=EVENT_QUEUE_MAX_CAPACITY`); larger ones whose debit does not fit a
/// `u64` yield `u64::MAX`, which no retype budget funds.
#[must_use]
pub const fn event_queue_retype_bytes(capacity: u64, observers: u64) -> u64
{
    // The wrapper and the queue state.
    const FIXED: u64 = 24 + 64;
    let ring = capacity.saturating_add(1).saturating_mul(16);
    let nodes = observers.saturating_mul(40);
    FIXED.saturating_add(ring).saturating_add(nodes)
}

// ── Syscall numbers ───────────────────────────────────────────────────────────

/// IPC: synchronous call (send + block waiting for reply).
pub const SYS_IPC_CALL: u64 = 0;
/// IPC: reply to a pending call.
pub const SYS_IPC_REPLY: u64 = 1;
/// IPC: receive a call on an endpoint.
pub const SYS_IPC_RECV: u64 = 2;
/// Notification: send (OR bits into notification object).
pub const SYS_NOTIFICATION_SEND: u64 = 3;
/// Notification: wait (read-and-clear; blocks if zero, with an optional
/// timeout). See `core/kernel/docs/syscalls.md` § `SYS_NOTIFICATION_WAIT` (4).
pub const SYS_NOTIFICATION_WAIT: u64 = 4;
/// `EventQueue`: post an entry.
pub const SYS_EVENT_POST: u64 = 5;
/// `EventQueue`: receive an entry (blocking, try-once, or with a timeout).
/// See `core/kernel/docs/syscalls.md` § `SYS_EVENT_RECV` (6).
pub const SYS_EVENT_RECV: u64 = 6;
/// Capability: retype a Memory capability into one new object of the type a
/// `CAP_TAG_*` value names. See `core/kernel/docs/syscalls.md`
/// § `SYS_CAP_CREATE` (7).
pub const SYS_CAP_CREATE: u64 = 7;
/// Capability: give pages of a Memory capability to the growth pool of an
/// address space or a `CSpace`. See `core/kernel/docs/syscalls.md`
/// § `SYS_POOL_DONATE` (8).
pub const SYS_POOL_DONATE: u64 = 8;
/// Capability: create a `Thread` object.
pub const SYS_CAP_CREATE_THREAD: u64 = 10;
/// Capability: make a child of a capability, with equal or fewer rights, over
/// an equal or smaller range, in the caller's `CSpace` or another. See
/// `core/kernel/docs/syscalls.md` § `SYS_CAP_DERIVE` (14).
pub const SYS_CAP_DERIVE: u64 = 14;
/// Capability: revoke every capability derived from a capability; the
/// capability itself is kept. See `core/kernel/docs/syscalls.md`
/// § `SYS_CAP_REVOKE` (15).
pub const SYS_CAP_REVOKE: u64 = 15;
/// Memory: map a Memory cap into an address space.
pub const SYS_MEM_MAP: u64 = 16;
/// Memory: unmap a region from an address space.
pub const SYS_MEM_UNMAP: u64 = 17;
/// Memory: change protections on a mapped region.
pub const SYS_MEM_PROTECT: u64 = 18;
/// Thread: start execution.
pub const SYS_THREAD_START: u64 = 19;
/// Thread: yield the CPU.
pub const SYS_THREAD_YIELD: u64 = 21;
/// Thread: exit the calling thread.
pub const SYS_THREAD_EXIT: u64 = 22;
/// Capability: move a slot (destroying the source).
pub const SYS_CAP_MOVE: u64 = 25;
/// `WaitSet`: add a member.
pub const SYS_WAIT_SET_ADD: u64 = 26;
/// `WaitSet`: remove a member.
pub const SYS_WAIT_SET_REMOVE: u64 = 27;
/// `WaitSet`: wait for any member to become ready. Several threads may wait
/// on one set; each readiness wakes the longest-waiting one.
pub const SYS_WAIT_SET_WAIT: u64 = 28;
/// IRQ: acknowledge a delivered interrupt.
pub const SYS_IRQ_ACK: u64 = 29;
/// IRQ: register a notification to receive interrupt notifications.
pub const SYS_IRQ_REGISTER: u64 = 30;
/// Capability: delete a slot.
pub const SYS_CAP_DELETE: u64 = 31;
/// Thread: bind (or clear) the per-thread fault-handler endpoint. See
/// `core/kernel/docs/syscalls.md` § `SYS_THREAD_SET_FAULT_HANDLER` (32) and
/// [Fault Handling](../../../docs/fault-handling.md) for the protocol.
pub const SYS_THREAD_SET_FAULT_HANDLER: u64 = 32;
/// Memory: split a large Memory cap into smaller ones.
pub const SYS_MEMORY_SPLIT: u64 = 33;
/// Memory: map an MMIO region.
pub const SYS_MMIO_MAP: u64 = 34;
/// I/O: bind an `IoPort` cap to a thread (x86-64 only).
pub const SYS_IOPORT_BIND: u64 = 35;
/// Capability: read-only inspection of a cap's runtime state, one field per
/// call, chosen by one of the [`CAP_INFO_*`](CAP_INFO_TAG_RIGHTS) selectors
/// below. See `core/kernel/docs/syscalls.md` § `SYS_CAP_INFO` (36).
pub const SYS_CAP_INFO: u64 = 36;

// ── SYS_CAP_INFO field selectors ──────────────────────────────────────────────
//
// Pass one of these constants as `arg1` to `SYS_CAP_INFO`. Each call returns a
// single `u64`. Userspace assembles a full picture by issuing repeated calls.
// The pattern mirrors `SYS_SYSTEM_INFO` (single-register return + discriminant
// argument) so the wrapper shape stays uniform.

/// Universal field — valid for any non-null capability slot.
///
/// Returns the packed value `((tag as u8 as u64) << 32) | (rights as u32 as u64)`.
/// Userspace recovers the components with:
/// ```text
/// tag    = (value >> 32) as u8;       // matches CapTag discriminant
/// rights =  value        as u32;      // matches Rights bitmask
/// ```
pub const CAP_INFO_TAG_RIGHTS: u64 = 0;

/// `Memory` only — total byte size of the memory region.
///
/// Returns `MemoryObject::size`. Calling on a non-Memory slot returns
/// [`SyscallError::InvalidArgument`].
pub const CAP_INFO_MEMORY_SIZE: u64 = 1;

/// `Memory` only — bytes still available to retype or map from this cap.
///
/// Returns the current value of `MemoryObject::available_bytes`. Calling on
/// a non-Memory slot returns [`SyscallError::InvalidArgument`].
pub const CAP_INFO_MEMORY_AVAILABLE: u64 = 2;

/// `Memory` only — `1` if the cap holds the `RETYPE` right, otherwise `0`.
///
/// Returns `1` or `0`. Calling on a non-Memory slot returns
/// [`SyscallError::InvalidArgument`].
pub const CAP_INFO_MEMORY_HAS_RETYPE: u64 = 3;

/// `AddressSpace` only — bytes available to back new intermediate page-table pages.
///
/// Returns the current value of `AddressSpaceObject::pt_growth_budget_bytes`.
/// Calling on a non-`AddressSpace` slot returns [`SyscallError::InvalidArgument`].
pub const CAP_INFO_ASPACE_PT_BUDGET: u64 = 4;

/// `CSpace` only — currently-backed slot capacity.
///
/// Returns the slots already threaded onto allocated pages plus the slots
/// the remaining growth-budget pages would back, clamped to the highest
/// reachable count (the directory's structural ceiling minus the
/// permanently reserved slot 0). Grows with `SYS_POOL_DONATE`
/// donations. Pages the `CSpace`'s body arena or a thread's
/// port-binding table takes spend the same budget ([`CAP_INFO_CSPACE_BUDGET`]),
/// so the capacity falls by a page's slots for each. A mild over-estimate: the first page's
/// reserved slot 0 is counted before that page exists, and deep growth
/// spends an occasional budget page on a directory page that backs no
/// slots. Subtracting [`CAP_INFO_CSPACE_USED`] yields headroom, which
/// tolerates both. Calling on a non-`CSpace` slot returns
/// [`SyscallError::InvalidArgument`].
pub const CAP_INFO_CSPACE_CAPACITY: u64 = 5;

/// `CSpace` only — number of currently populated (non-null) slots.
///
/// Returns the `CSpace`'s `populated_count()`. Calling on a non-`CSpace` slot
/// returns [`SyscallError::InvalidArgument`].
pub const CAP_INFO_CSPACE_USED: u64 = 6;

/// `CSpace` only — bytes available to back new slot pages, the pages of the
/// `CSpace`'s body arena (the objects [`CSPACE_BODIES_PER_PAGE`] lists; see
/// [`cspace_topup_pages`]),
/// and the three pages of the port-binding table of a thread bound to it, taken
/// at the thread's first `ioport_bind`.
///
/// Returns the current value of `CSpaceKernelObject::cspace_growth_budget_bytes`.
/// Calling on a non-`CSpace` slot returns [`SyscallError::InvalidArgument`].
pub const CAP_INFO_CSPACE_BUDGET: u64 = 7;

/// `Memory` only — physical base address of the memory region.
///
/// Returns `MemoryObject::base` to a holder of [`RIGHTS_MEM_PHYS`]: the
/// queried cap carries it, or the third argument names a Memory cap in the
/// caller's `CSpace` that does (the credential; `0` names none). Calling on
/// a non-Memory slot returns [`SyscallError::InvalidArgument`]; a queried cap
/// without the right and no credential returns
/// [`SyscallError::InsufficientRights`], as does a credential without it; a
/// credential that is not a live Memory cap returns
/// [`SyscallError::InvalidCapability`]. init reads it for its arena, memmgr
/// to track contiguity, devmgr and the IOMMU driver to program devices with
/// physical addresses.
pub const CAP_INFO_MEMORY_PHYS_BASE: u64 = 8;

/// `Thread` only — kernel-authoritative lifecycle snapshot.
///
/// Returns the packed value
/// `(state_code << 32) | (exit_reason & 0xFFFF_FFFF)` where `state_code` is
/// one of the [`THREAD_STATE_*`](THREAD_STATE_CREATED) constants and
/// `exit_reason` is the kernel-recorded exit reason (meaningful only for
/// [`THREAD_STATE_EXITED`]; zero for other states). Calling on a non-Thread
/// slot returns [`SyscallError::InvalidArgument`].
///
/// Procmgr's `QUERY_PROCESS` handler consumes this so it can answer
/// "exited" or "alive" without racing the userspace death-event drain.
pub const CAP_INFO_THREAD_STATE: u64 = 9;

/// State code for `CAP_INFO_THREAD_STATE`: thread allocated, never started.
pub const THREAD_STATE_CREATED: u32 = 0;
/// State code for `CAP_INFO_THREAD_STATE`: thread is started and not exited
/// (Ready, Running, Blocked, or Stopped — distinctions are scheduler
/// implementation details, irrelevant to external observers).
pub const THREAD_STATE_ALIVE: u32 = 1;
/// State code for `CAP_INFO_THREAD_STATE`: thread has exited or faulted.
pub const THREAD_STATE_EXITED: u32 = 2;

/// `cap_info` selector: total context-switch activations across all CPUs that
/// loaded a tagged address space **without** flushing (the tagged-TLB
/// optimization firing). System-wide diagnostic; the slot argument is ignored
/// beyond requiring a live capability. Zero when tagging is disabled.
pub const CAP_INFO_TLB_ELIDED: u64 = 10;

/// `cap_info` selector: total context-switch activations across all CPUs that
/// performed a TLB flush (tag reissue, switched-away unmap catch-up, or
/// pool-exhaustion fallback). Pairs with [`CAP_INFO_TLB_ELIDED`].
pub const CAP_INFO_TLB_PERFORMED: u64 = 11;

/// `Memory` only — how many user leaf mappings, across every address space,
/// name a frame of the memory region.
///
/// Returns the sum, over the region's frames, of each frame's count of user
/// page-table leaves that name it (or that a CPU may still hold in its TLB).
/// A frame's count falls only once every CPU has dropped the leaf, so a value
/// equal to the mappings the caller itself holds means no other address space
/// can reach the region. The query covers a window of the region: argument 2
/// is its first page and argument 3 its page count, `1..=`
/// [`CAP_INFO_MEMORY_MAPPINGS_MAX_PAGES`]. A window that is empty, too long,
/// or runs past the region, or a non-Memory slot, returns
/// [`SyscallError::InvalidArgument`]; a larger region is read window by
/// window. Used by a server that hands a page to a client and must know the
/// client's mapping is gone before reusing the page.
pub const CAP_INFO_MEMORY_MAPPINGS: u64 = 12;

/// Longest window, in pages, one [`CAP_INFO_MEMORY_MAPPINGS`] query reads:
/// the query reads one count per page, so the bound keeps the syscall short.
/// A batch size: a larger region is read in more queries.
pub const CAP_INFO_MEMORY_MAPPINGS_MAX_PAGES: u64 = 512;

/// Universal field — `1` if the queried slot is the only reference to the
/// object it names, otherwise `0`.
///
/// "Only reference" counts every capability slot naming the object, in every
/// `CSpace`, and every kernel-internal reference to it (a retype lease of an
/// object retyped from a Memory object, a page-pool donation, a fault-handler
/// or death-observer binding, a syscall in flight on it). The inquiry's own pin
/// on the object is not counted. A wait-set membership is no reference: a set
/// does not keep its members' sources allocated. Derivations of
/// a Memory capability name one object, so a Memory cap with a live
/// derivation, a live retyped object, or a donation is never sole; a split
/// child or a range-capability copy is an object of its own.
///
/// Once `1`, the answer stays `1` until the caller itself takes a further
/// reference through the slot (a derivation, copy, retype, page-pool
/// donation, binding, or a syscall of its own in flight): no
/// other process holds a capability through which to add one. The count is
/// read while the queried slot is held against a free, so a concurrent
/// delete or revoke of the queried slot answers `InvalidCapability`, never a
/// false `1`. A user mapping is not a reference; read it with
/// [`CAP_INFO_MEMORY_MAPPINGS`]. Used by memmgr before it returns a reclaimed
/// frame to its pool (services/memmgr/docs/memory-pool.md § Reclamation).
pub const CAP_INFO_SOLE_REFERENCE: u64 = 13;

/// `AddressSpace` only — the address space's retained terminal end, or `0`.
///
/// Returns `0` while the address space has not ended, and otherwise
/// [`ASPACE_ENDED`] `|` the reason of its first terminal end, which a later
/// end does not overwrite: a terminal fault of any of its threads
/// ([`EXIT_FAULT_BASE`] + vector or cause, or [`EXIT_RUN_LIMIT`]) or a
/// `SYS_ASPACE_EXIT` by any of
/// them (the encoded exit code, `0` for a clean exit, so the flag, not the
/// reason, tells an ended space from a running one). [`aspace_end_reason`]
/// decodes the answer. The reason is the one an
/// `SYS_CAP_BIND_DEATH` observer of the space receives, so a holder that missed
/// the event post reads it back here. Calling on a non-`AddressSpace` slot
/// returns [`SyscallError::InvalidArgument`].
pub const CAP_INFO_ASPACE_END: u64 = 14;

/// The flag a [`CAP_INFO_ASPACE_END`] answer carries above the reason once the
/// address space has ended. Every exit reason fits the 32 bits below it.
pub const ASPACE_ENDED: u64 = 1 << 32;

/// The reason of an address space's terminal end, decoded from a
/// [`CAP_INFO_ASPACE_END`] answer: `None` while the space has not ended.
#[must_use]
pub const fn aspace_end_reason(answer: u64) -> Option<u64>
{
    if answer & ASPACE_ENDED == 0
    {
        None
    }
    else
    {
        Some(answer & 0xFFFF_FFFF)
    }
}

/// Interrupt only — the message address a device writes to raise the
/// message-signaled interrupt the capability names (one minted by
/// `SYS_IRQ_MSG_ALLOC`): on `x86_64` the local APIC's compatibility-format
/// address of the target CPU (with remapping on, the remappable-format address
/// naming the target's handle), on riscv64 the physical address of the target
/// hart's supervisor-level IMSIC interrupt file. devmgr programs it, with
/// [`CAP_INFO_IRQ_MSG_DATA`], into the device's MSI capability or MSI-X table
/// entry before it delivers the driver a copy of the capability, which the
/// driver only binds (docs/device-management.md § Message-Signaled
/// Interrupts). Calling
/// on another capability type, or on an Interrupt capability naming a wired
/// line, returns [`SyscallError::InvalidArgument`].
pub const CAP_INFO_IRQ_MSG_ADDRESS: u64 = 15;

/// Interrupt only — the message data a device writes with
/// [`CAP_INFO_IRQ_MSG_ADDRESS`]: on `x86_64` the target vector in fixed
/// delivery and edge trigger with interrupt remapping off, and the
/// remappable format's subhandle, 0, with it on (`SYS_IRQ_REMAP`); on riscv64
/// the interrupt identity in the target hart's IMSIC file. The same errors as
/// [`CAP_INFO_IRQ_MSG_ADDRESS`].
pub const CAP_INFO_IRQ_MSG_DATA: u64 = 16;

/// Interrupt only — the interrupt remapping entry the source the capability
/// names needs (a routed line, or a message-signaled target), with the
/// kernel's remappable formats on (`SYS_IRQ_REMAP`): the entry's handle in
/// bits 15:0, the vector it delivers in bits 23:16, and the destination
/// CPU's 32-bit APIC id in bits 55:24 ([`remap_entry_unpack`]). Bits 63:56
/// are zero, so the word is non-negative as the `i64` a syscall returns,
/// whatever the APIC id, and no wrapper reads it as an error code. devmgr has
/// the IOMMU driver write the entry before a device can raise the source.
/// Returns [`SyscallError::InvalidState`] with remapping off or for a line not
/// routed, [`SyscallError::NotSupported`] on an architecture with no
/// interrupt remapping (riscv64), and [`SyscallError::InvalidArgument`] on
/// another capability type or a range capability.
pub const CAP_INFO_IRQ_REMAP_ENTRY: u64 = 17;

/// Interrupt only — the number of remapping-entry handles this boot's CPUs
/// can use, every handle below it: the interrupt remapping table needs that
/// many entries. Answered with remapping on or off.
/// [`SyscallError::NotSupported`] on an architecture with no interrupt
/// remapping (riscv64), [`SyscallError::InvalidArgument`] on another
/// capability type.
pub const CAP_INFO_IRQ_REMAP_HANDLES: u64 = 18;

/// Thread only — the thread's upcall state, read in one hold of its scheduler
/// lock: the [`THREAD_UPCALL_PENDING`] and [`THREAD_UPCALL_IN_CALL`] bits,
/// every other bit zero. A thread in a call with an upcall pending runs no user
/// instruction before the upcall is delivered at the call's return
/// (docs/fault-handling.md § Asynchronous Upcalls), so a debugger counts it
/// stopped. Holding the slot suffices, as for [`CAP_INFO_THREAD_STATE`].
/// Calling on a non-Thread slot returns [`SyscallError::InvalidArgument`].
pub const CAP_INFO_THREAD_UPCALL: u64 = 19;

/// [`CAP_INFO_THREAD_UPCALL`] bit: an upcall is pending on the thread.
pub const THREAD_UPCALL_PENDING: u64 = 1 << 0;
/// [`CAP_INFO_THREAD_UPCALL`] bit: the thread is blocked in `SYS_IPC_CALL`,
/// queued on the endpoint or awaiting the reply, where an upcall waits for the
/// call's return.
pub const THREAD_UPCALL_IN_CALL: u64 = 1 << 2;

/// Thread only — one value of the thread's placement on the CPUs, the view
/// named in argument 2 (one of the `THREAD_PLACEMENT_*` constants): the CPU
/// it was last linked or dispatched on, or one of the counts of how its wakes
/// and migrations placed it, [`THREAD_PLACEMENT_REMOTE_WAKES`] to
/// [`THREAD_PLACEMENT_FRONT_STEALS`] (core/kernel/docs/scheduler.md
/// § Placement Counters). A diagnostic that decides nothing, read by a benchmark to name
/// where its threads ran and what their wakes cost. Each count is the thread's
/// own since its creation, a free-running 32-bit counter that wraps, so a
/// reader takes the wrapping difference of two reads. Holding the slot
/// suffices, as for [`CAP_INFO_THREAD_STATE`]. Calling on a non-Thread slot,
/// or naming an unknown view, returns [`SyscallError::InvalidArgument`].
pub const CAP_INFO_THREAD_PLACEMENT: u64 = 20;

/// `Memory` only — the NUMA node every byte of the region lies in
/// (`SystemInfoType::NodeCount` numbers the nodes), or [`MEMORY_NODE_NONE`]
/// when no one node holds it all: a region across a node boundary, or one
/// outside every range the firmware gives a node, as a firmware table or a
/// boot module can be. Every region lies in node 0 on a machine whose
/// firmware names no topology. The kernel answers from the region's physical
/// span, so a split, a merge or a retype's child reports the node of the
/// memory it names; the RAM caps init receives never span two nodes. Holding
/// the slot suffices: the node is a placement fact of a few bits, not the
/// address. Calling on a non-Memory slot returns
/// [`SyscallError::InvalidArgument`].
pub const CAP_INFO_MEMORY_NODE: u64 = 21;

/// `cap_info` selector: the performance counters of the CPU the caller runs
/// on, through a `PmuControl` cap carrying [`RIGHTS_PMU_CONFIGURE`]: the user
/// counter count, their width and the events they count, packed at the
/// `PMU_INFO_*` shifts. `NotSupported` on a CPU with no counters the kernel
/// drives, `InsufficientRights` without the right, and `InvalidArgument` on
/// any other capability type.
pub const CAP_INFO_PMU_COUNTERS: u64 = 22;

/// [`CAP_INFO_MEMORY_NODE`]'s answer for a region no one node holds: above
/// every node number, and non-negative as the `i64` a syscall returns, so no
/// wrapper reads it as an error code.
pub const MEMORY_NODE_NONE: u64 = u32::MAX as u64;

/// [`CAP_INFO_THREAD_PLACEMENT`] view: the CPU the thread was last linked on
/// a run queue of, or dispatched on, the one a wake of it next prefers.
pub const THREAD_PLACEMENT_CPU: u64 = 0;
/// [`CAP_INFO_THREAD_PLACEMENT`] view: wakes of the thread that linked it on
/// a CPU other than the waker's, each of which cleared that CPU's idle wake
/// flag or sent it a wake IPI.
pub const THREAD_PLACEMENT_REMOTE_WAKES: u64 = 1;
/// [`CAP_INFO_THREAD_PLACEMENT`] view: of the remote wakes, those that found
/// their CPU running its idle thread, which halts or waits while it has no
/// work, so that the thread waited for the CPU to leave its halt or wait.
pub const THREAD_PLACEMENT_IDLE_WAKES: u64 = 2;
/// [`CAP_INFO_THREAD_PLACEMENT`] view: wakes that linked the thread on a CPU
/// other than the one it was last on.
pub const THREAD_PLACEMENT_WAKE_MOVES: u64 = 3;
/// [`CAP_INFO_THREAD_PLACEMENT`] view: times the load balancer or the RT push
/// moved the thread, queued, to another CPU.
pub const THREAD_PLACEMENT_PULLS: u64 = 4;
/// [`CAP_INFO_THREAD_PLACEMENT`] view: wakes of the thread by a synchronous
/// IPC call, a fault delivery, or the reply of a `SYS_IPC_REPLY_RECV` to a
/// `SYS_IPC_CALL` caller or a fault-blocked thread when its receive parked,
/// whose placement passed the thread on the waker's CPU (a fair thread that
/// does not outrank the waker, whatever that CPU queues and whether or not
/// its context save is in flight) or reached the synchronous wake rule (the
/// thread having no hard affinity and no context save in flight).
pub const THREAD_PLACEMENT_SYNC_WAKES: u64 = 5;
/// [`CAP_INFO_THREAD_PLACEMENT`] view: of those, the wakes placed on the
/// waker's CPU: by the pass, whatever that CPU queues, or by the rule, when
/// that CPU queued no other thread and the thread did not outrank the waker,
/// or outranked it but last received through `SYS_IPC_REPLY_RECV` and the
/// waker could move.
pub const THREAD_PLACEMENT_SYNC_LOCAL: u64 = 6;
/// [`CAP_INFO_THREAD_PLACEMENT`] view: of the pulls, those that took the
/// thread out of the front segment of its CPU's fair queue, where a woken
/// thread waits to run next, while the balancer's scan for that destination
/// skips the segment. Zero unless the scan breaks that rule.
pub const THREAD_PLACEMENT_FRONT_STEALS: u64 = 7;

/// Bit offset and width of the handle in a [`CAP_INFO_IRQ_REMAP_ENTRY`] word.
const REMAP_ENTRY_HANDLE_SHIFT: u32 = 0;
const REMAP_ENTRY_HANDLE_BITS: u32 = 16;
/// Bit offset and width of the vector in a [`CAP_INFO_IRQ_REMAP_ENTRY`] word.
const REMAP_ENTRY_VECTOR_SHIFT: u32 = REMAP_ENTRY_HANDLE_SHIFT + REMAP_ENTRY_HANDLE_BITS;
const REMAP_ENTRY_VECTOR_BITS: u32 = 8;
/// Bit offset and width of the destination APIC id in a
/// [`CAP_INFO_IRQ_REMAP_ENTRY`] word: a whole x2APIC id.
const REMAP_ENTRY_APIC_ID_SHIFT: u32 = REMAP_ENTRY_VECTOR_SHIFT + REMAP_ENTRY_VECTOR_BITS;
const REMAP_ENTRY_APIC_ID_BITS: u32 = 32;

// The fields abut in order and end at or below bit 56, so bits 63:56, the sign
// bit of the `i64` a syscall returns among them, stay zero: a widened field
// that reached them would make `cap_info` read a successful answer as an error.
const _: () = assert!(
    REMAP_ENTRY_APIC_ID_SHIFT + REMAP_ENTRY_APIC_ID_BITS <= 56,
    "a CAP_INFO_IRQ_REMAP_ENTRY field reaches bits 63:56"
);

/// The masks of the three fields' widths, at bit 0.
const REMAP_ENTRY_HANDLE_MASK: u64 = (1 << REMAP_ENTRY_HANDLE_BITS) - 1;
const REMAP_ENTRY_VECTOR_MASK: u64 = (1 << REMAP_ENTRY_VECTOR_BITS) - 1;
const REMAP_ENTRY_APIC_ID_MASK: u64 = (1 << REMAP_ENTRY_APIC_ID_BITS) - 1;

/// The word [`CAP_INFO_IRQ_REMAP_ENTRY`] answers, from a remapping entry's
/// handle, the vector it delivers, and its destination APIC id: the handle in
/// bits 15:0, the vector in bits 23:16, and the APIC id in bits 55:24, leaving
/// bits 63:56, the sign bit among them, zero. A vector is a byte: `vector`'s
/// bits above 7 are dropped, and every caller passes a vector below 256.
#[must_use]
pub const fn remap_entry_pack(handle: u16, vector: u32, apic_id: u32) -> u64
{
    ((handle as u64) << REMAP_ENTRY_HANDLE_SHIFT)
        | (((vector as u64) & REMAP_ENTRY_VECTOR_MASK) << REMAP_ENTRY_VECTOR_SHIFT)
        | ((apic_id as u64) << REMAP_ENTRY_APIC_ID_SHIFT)
}

/// The handle, vector, and destination APIC id a
/// [`CAP_INFO_IRQ_REMAP_ENTRY`] word carries. Bits 63:56 are not read: the
/// kernel answers them zero ([`remap_entry_pack`]), and `cap_info` returns any
/// word with bit 63 set as an error before it reaches this function.
#[must_use]
pub const fn remap_entry_unpack(word: u64) -> (u16, u8, u32)
{
    (
        ((word >> REMAP_ENTRY_HANDLE_SHIFT) & REMAP_ENTRY_HANDLE_MASK) as u16,
        ((word >> REMAP_ENTRY_VECTOR_SHIFT) & REMAP_ENTRY_VECTOR_MASK) as u8,
        ((word >> REMAP_ENTRY_APIC_ID_SHIFT) & REMAP_ENTRY_APIC_ID_MASK) as u32,
    )
}

// ── CapTag discriminants ─────────────────────────────────────────────────────
//
// Userspace constants matching the kernel `CapTag` enum: the types
// `SYS_CAP_CREATE` takes, and the tag of a [`CAP_INFO_TAG_RIGHTS`] result.
// Only the variants userspace names are exposed.

/// `CapTag::Memory` discriminant.
pub const CAP_TAG_MEMORY: u8 = 1;

/// `CapTag::AddressSpace` discriminant.
pub const CAP_TAG_ADDRESS_SPACE: u8 = 2;

/// `CapTag::Endpoint` discriminant.
pub const CAP_TAG_ENDPOINT: u8 = 3;

/// `CapTag::Notification` discriminant.
pub const CAP_TAG_NOTIFICATION: u8 = 4;

/// `CapTag::EventQueue` discriminant.
pub const CAP_TAG_EVENT_QUEUE: u8 = 5;

/// `CapTag::CSpace` discriminant.
pub const CAP_TAG_CSPACE: u8 = 9;

/// `CapTag::WaitSet` discriminant.
pub const CAP_TAG_WAIT_SET: u8 = 10;

// ── Syscall numbers (continued) ──────────────────────────────────────────────
/// Thread: set scheduling priority.
pub const SYS_THREAD_SET_PRIORITY: u64 = 37;
/// Thread: set CPU affinity.
pub const SYS_THREAD_SET_AFFINITY: u64 = 38;
/// Thread: copy a window of a held or blocked thread's registers, the general
/// ones and the extended state in one image, into the caller's buffer, through
/// a Thread capability carrying [`RIGHTS_THREAD_OBSERVE`]. See
/// `core/kernel/docs/syscalls.md` § `SYS_THREAD_READ_REGS` (39).
pub const SYS_THREAD_READ_REGS: u64 = 39;
/// Thread: write the general registers of a thread that has not started, its
/// entry state, or of one in a fault or an upcall delivery, through a Thread
/// capability carrying [`RIGHTS_THREAD_CONTROL`]. See
/// `core/kernel/docs/syscalls.md` § `SYS_THREAD_WRITE_REGS` (40).
pub const SYS_THREAD_WRITE_REGS: u64 = 40;
/// System: query kernel capabilities / version.
pub const SYS_SYSTEM_INFO: u64 = 43;
/// SBI: forward an SBI call to M-mode firmware (RISC-V only).
pub const SYS_SBI_CALL: u64 = 44;
/// Sleep the calling thread for a specified number of milliseconds.
pub const SYS_THREAD_SLEEP: u64 = 46;
/// Capability: bind an `EventQueue` to the end of a thread or of an address
/// space. See `core/kernel/docs/syscalls.md` § `SYS_CAP_BIND_DEATH` (47).
pub const SYS_CAP_BIND_DEATH: u64 = 47;
/// Merge two Memory caps of adjacent ranges, with the same rights, into one
/// covering both.
pub const SYS_MEMORY_MERGE: u64 = 50;
/// End the caller's address space with a caller-chosen exit code: the calling
/// thread exits, and the code becomes the space's terminal end
/// (`core/kernel/docs/syscalls.md` § `SYS_ASPACE_EXIT` (54)).
pub const SYS_ASPACE_EXIT: u64 = 54;
/// Fill a user buffer with CSPRNG-quality bytes from the kernel entropy pool
/// (ambient; no capability). See `core/kernel/docs/syscalls.md` § `SYS_GETRANDOM` (55) and
/// `core/kernel/docs/entropy.md`.
pub const SYS_GETRANDOM: u64 = 55;
/// Thread: read a thread's fault-handler binding for one fault class (bound
/// or not, and the bound badge). See `core/kernel/docs/syscalls.md`
/// § `SYS_THREAD_GET_FAULT_HANDLER` (56).
pub const SYS_THREAD_GET_FAULT_HANDLER: u64 = 56;
/// Thread: post an asynchronous upcall to a thread, delivered to its
/// [`FAULT_CLASS_UPCALL`] handler at its next delivery point. See
/// `core/kernel/docs/syscalls.md` § `SYS_THREAD_POST_UPCALL` (58).
pub const SYS_THREAD_POST_UPCALL: u64 = 58;
/// Thread: copy bytes from the thread's address space into the caller's
/// buffer. See `core/kernel/docs/syscalls.md` § `SYS_THREAD_READ_MEM` (60).
pub const SYS_THREAD_READ_MEM: u64 = 60;
/// Thread: copy bytes from the caller's buffer into the thread's address
/// space. See `core/kernel/docs/syscalls.md` § `SYS_THREAD_WRITE_MEM` (61).
pub const SYS_THREAD_WRITE_MEM: u64 = 61;
/// Interrupt: mint one unbound message-signaled Interrupt capability through
/// an Interrupt capability carrying [`RIGHTS_IRQ_MINT`]. See
/// `core/kernel/docs/syscalls.md` § `SYS_IRQ_MSG_ALLOC` (62).
pub const SYS_IRQ_MSG_ALLOC: u64 = 62;
/// Interrupt: route a wired line at its controller, through a single-line
/// Interrupt capability carrying [`RIGHTS_IRQ_MINT`], which then holds the
/// route. See `core/kernel/docs/syscalls.md` § `SYS_IRQ_ROUTE` (63).
pub const SYS_IRQ_ROUTE: u64 = 63;
/// Interrupt: switch the formats the kernel hands out to an IOMMU's
/// interrupt remapping, through an Interrupt capability carrying
/// [`RIGHTS_IRQ_MINT`], while no interrupt source exists. See
/// `core/kernel/docs/syscalls.md` § `SYS_IRQ_REMAP` (64).
pub const SYS_IRQ_REMAP: u64 = 64;
/// Entropy: mix a caller-supplied buffer into the kernel entropy pool, through
/// an `EntropyControl` capability carrying [`RIGHTS_ENTROPY_CONTRIBUTE`]. See
/// `core/kernel/docs/syscalls.md` § `SYS_ENTROPY_CONTRIBUTE` (65).
pub const SYS_ENTROPY_CONTRIBUTE: u64 = 65;
/// Address space: read and clear the accessed bit of each mapped page of a
/// range, through an `AddressSpace` capability carrying [`RIGHTS_AS_MAP`], into
/// a caller bitmap. See `core/kernel/docs/syscalls.md` § `SYS_ASPACE_HARVEST`
/// (66).
pub const SYS_ASPACE_HARVEST: u64 = 66;
/// Thread: list the mapped user pages of the thread's address space, as runs
/// of pages of one protection, through a Thread capability carrying
/// [`RIGHTS_THREAD_CONTROL`]. See `core/kernel/docs/syscalls.md`
/// § `SYS_THREAD_LIST_PAGES` (67).
pub const SYS_THREAD_LIST_PAGES: u64 = 67;
/// Endpoint: read the badge of an Endpoint capability the caller holds, to a
/// caller that proves it serves that endpoint by a capability carrying
/// [`RIGHTS_EP_RECEIVE`] on the same endpoint. See
/// `core/kernel/docs/syscalls.md` § `SYS_ENDPOINT_BADGE` (69).
pub const SYS_ENDPOINT_BADGE: u64 = 69;
/// `AddressSpace`: stop every thread of an address space without cancelling
/// any park, and defer every start of one, until [`SYS_ASPACE_RELEASE`],
/// through a capability carrying [`RIGHTS_AS_HOLD`]. See
/// `core/kernel/docs/syscalls.md` § `SYS_ASPACE_HOLD` (71).
pub const SYS_ASPACE_HOLD: u64 = 71;
/// `AddressSpace`: end a [`SYS_ASPACE_HOLD`], starting exactly the threads it
/// stopped, through a capability carrying [`RIGHTS_AS_HOLD`]. See
/// `core/kernel/docs/syscalls.md` § `SYS_ASPACE_RELEASE` (72).
pub const SYS_ASPACE_RELEASE: u64 = 72;
/// Endpoint: answer whether a capability the caller holds names the endpoint
/// of a capability carrying [`RIGHTS_EP_IDENTIFY`], and nothing else. See
/// `core/kernel/docs/syscalls.md` § `SYS_ENDPOINT_IDENTIFY` (73).
pub const SYS_ENDPOINT_IDENTIFY: u64 = 73;
/// Capability: post `(0, correlator)` to an event queue once, the first time
/// the kernel finds the object a capability names at one reference after the
/// bind, or at the object's death. See `core/kernel/docs/syscalls.md`
/// § `SYS_CAP_BIND_SOLE_REFERENCE` (74).
pub const SYS_CAP_BIND_SOLE_REFERENCE: u64 = 74;
/// `KernelLog`: copy the kernel's log records into the caller's buffer and
/// acknowledge the ones written, through a `KernelLog` capability carrying
/// [`RIGHTS_KLOG_READ`]. See `core/kernel/docs/syscalls.md`
/// § `SYS_KERNEL_LOG_READ` (75).
pub const SYS_KERNEL_LOG_READ: u64 = 75;
/// `KernelLog`: name the notification the kernel signals when it appends log
/// records, through a `KernelLog` capability carrying [`RIGHTS_KLOG_READ`].
/// See `core/kernel/docs/syscalls.md` § `SYS_KERNEL_LOG_BIND` (76).
pub const SYS_KERNEL_LOG_BIND: u64 = 76;
/// IPC: reply to the pending call as `SYS_IPC_REPLY` does, then receive on an
/// endpoint as `SYS_IPC_RECV` does, in one syscall. See
/// `core/kernel/docs/syscalls.md` § `SYS_IPC_REPLY_RECV` (77).
pub const SYS_IPC_REPLY_RECV: u64 = 77;
/// Thread: set a thread's run limit, the timer ticks it may run between two
/// reset points before the kernel raises [`FAULT_EXC_RUN_LIMIT`] on it. See
/// `core/kernel/docs/syscalls.md` § `SYS_THREAD_SET_RUN_LIMIT` (78).
pub const SYS_THREAD_SET_RUN_LIMIT: u64 = 78;
/// Memory: zero pages of a Memory capability through the kernel's direct map,
/// returning 0 once every page is zeroed; the kernel continues the call
/// between its batches to let the caller be preempted. See
/// `core/kernel/docs/syscalls.md` § `SYS_MEMORY_ZERO` (79) and § Continued
/// Syscalls.
pub const SYS_MEMORY_ZERO: u64 = 79;
/// `PmuControl`: program the calling CPU's user counters with up to
/// [`PMU_CONFIGURE_MAX`] events, or release them, through a `PmuControl`
/// capability carrying [`RIGHTS_PMU_CONFIGURE`]. See
/// `core/kernel/docs/syscalls.md` § `SYS_PMU_CONFIGURE` (81).
pub const SYS_PMU_CONFIGURE: u64 = 81;
/// `PmuControl`: grant or revoke a thread's direct user-mode counter reads,
/// through a `PmuControl` capability carrying [`RIGHTS_PMU_CONFIGURE`] and a
/// Thread capability carrying [`RIGHTS_THREAD_CONTROL`]. See
/// `core/kernel/docs/syscalls.md` § `SYS_PMU_BIND` (82).
pub const SYS_PMU_BIND: u64 = 82;
/// Memory: copy pages of the caller's own memory into pages of a Memory
/// capability through the kernel's direct map, returning 0 once every page is
/// written; the kernel continues the call between its batches to let the
/// caller be preempted, and at a source page that faults after a page was
/// written. See `core/kernel/docs/syscalls.md` § `SYS_MEMORY_WRITE` (83) and
/// § Continued Syscalls.
pub const SYS_MEMORY_WRITE: u64 = 83;
/// Memory: copy pages of one Memory capability into pages of another through
/// the kernel's direct map, returning 0 once every page is copied; the kernel
/// continues the call between its batches to let the caller be preempted. See
/// `core/kernel/docs/syscalls.md` § `SYS_MEMORY_COPY` (84) and § Continued
/// Syscalls.
pub const SYS_MEMORY_COPY: u64 = 84;
/// System: enter the machine's sleep state, returning 0 after the wake. The
/// caller names the authority and one operand and no address: on x86-64 an
/// `IoPort` or `Mmio` capability that covers the sleep control register and
/// the operand [`sleep_operand`] packs, on RISC-V an `SbiControl` capability
/// carrying [`RIGHTS_SBI_SUSPEND`] and the operand 0. See
/// `core/kernel/docs/syscalls.md` § `SYS_SYSTEM_SLEEP` (85).
pub const SYS_SYSTEM_SLEEP: u64 = 85;

/// One past the highest syscall number. The kernel bounds its dispatch table by
/// it, so a syscall numbered at or above it raises it. A number below it that
/// no constant here names is vacant and answers `UnknownSyscall`.
pub const SYSCALL_NR_BOUND: u64 = SYS_SYSTEM_SLEEP + 1;

// ── Performance counters ─────────────────────────────────────────────────────
//
// The portable events, the mode filter and the register packing of
// `CAP_INFO_PMU_COUNTERS`, `SYS_PMU_CONFIGURE` and `SYS_PMU_BIND`
// (`core/kernel/docs/syscalls.md` § `SYS_PMU_CONFIGURE` (81)). An event id is
// also its bit in the supported-event mask
// `CAP_INFO_PMU_COUNTERS` returns.

/// Event id: core clock cycles, at the rate the core runs.
pub const PMU_EVENT_CYCLES: u8 = 0;
/// Event id: instructions retired.
pub const PMU_EVENT_INSTRUCTIONS: u8 = 1;
/// Event id: references to the last-level cache.
pub const PMU_EVENT_LLC_REFERENCES: u8 = 2;
/// Event id: misses in the last-level cache.
pub const PMU_EVENT_LLC_MISSES: u8 = 3;
/// Event id: branch instructions retired.
pub const PMU_EVENT_BRANCH_INSTRUCTIONS: u8 = 4;
/// Event id: mispredicted branch instructions retired.
pub const PMU_EVENT_BRANCH_MISSES: u8 = 5;
/// Event id: data-TLB misses that walked the page tables.
pub const PMU_EVENT_DTLB_MISSES: u8 = 6;
/// Event id: instruction-TLB misses that walked the page tables.
pub const PMU_EVENT_ITLB_MISSES: u8 = 7;
/// The number of event ids: every id is below it.
pub const PMU_EVENT_COUNT: u8 = 8;

/// Mode filter bit: count while the CPU runs in user mode.
pub const PMU_MODE_USER: u64 = 1 << 0;
/// Mode filter bit: count while the CPU runs in the kernel.
pub const PMU_MODE_KERNEL: u64 = 1 << 1;

/// The most events one `SYS_PMU_CONFIGURE` takes, a limit of this version of
/// the call: its event and handle words carry one byte per event.
pub const PMU_CONFIGURE_MAX: usize = 8;
/// Bits of one event id in `SYS_PMU_CONFIGURE`'s event word, and of one read
/// handle in its result: entry `i` sits at bits `i * 8 .. i * 8 + 8`.
pub const PMU_ENTRY_BITS: u32 = 8;
/// Mask of one entry of the event word or the handle word.
pub const PMU_ENTRY_MASK: u64 = (1 << PMU_ENTRY_BITS) - 1;

/// `CAP_INFO_PMU_COUNTERS`'s result: the shift of the user counter count.
pub const PMU_INFO_COUNTERS_SHIFT: u32 = 0;
/// `CAP_INFO_PMU_COUNTERS`'s result: the mask of the user counter count, after the
/// shift.
pub const PMU_INFO_COUNTERS_MASK: u64 = 0xFF;
/// `CAP_INFO_PMU_COUNTERS`'s result: the shift of the counter width in bits.
pub const PMU_INFO_WIDTH_SHIFT: u32 = 8;
/// `CAP_INFO_PMU_COUNTERS`'s result: the mask of the counter width, after the shift.
pub const PMU_INFO_WIDTH_MASK: u64 = 0xFF;
/// `CAP_INFO_PMU_COUNTERS`'s result: the shift of the supported-event mask, one bit
/// per event id.
pub const PMU_INFO_EVENTS_SHIFT: u32 = 16;
/// `CAP_INFO_PMU_COUNTERS`'s result: the mask of the supported-event mask, after the
/// shift.
pub const PMU_INFO_EVENTS_MASK: u64 = 0xFFFF;

const _: () = assert!(PMU_CONFIGURE_MAX * PMU_ENTRY_BITS as usize <= u64::BITS as usize);
const _: () = assert!(PMU_EVENT_COUNT as u64 <= PMU_INFO_EVENTS_MASK.count_ones() as u64);

// ── Kernel log records ──────────────────────────────────────────────────────

/// Bytes of a kernel log record's header, as [`SYS_KERNEL_LOG_READ`] writes
/// it: the sequence number, the kernel's time in microseconds, and a word
/// holding the level (bits 0..8), the flags (bits 8..16) and the text length
/// (bits 16..32), each little-endian. The text follows, padded with zeros to
/// a multiple of 8 bytes.
pub const KLOG_HEADER_BYTES: usize = 24;

/// The longest text of one kernel log record, in bytes. A longer line is cut
/// at a character boundary and carries [`KLOG_FLAG_TRUNCATED`].
pub const KLOG_LINE_MAX: usize = 512;

/// The bytes of the longest record: a [`SYS_KERNEL_LOG_READ`] buffer shorter
/// than this is refused.
pub const KLOG_RECORD_MAX: usize = KLOG_HEADER_BYTES + KLOG_LINE_MAX;

/// The longest buffer [`SYS_KERNEL_LOG_READ`] accepts, in bytes.
pub const KLOG_READ_MAX: usize = 16 * 1024;

/// How long an attached reader may leave a record unread before the kernel
/// writes its lines directly again, in milliseconds, measured from the oldest
/// unread record's append (a record a flush printed is not unread), or from
/// the reader's last read that returned a new record when that came later. A reader that reads again is attached again;
/// the lines of the gap stay records.
pub const KLOG_STALL_MS: u64 = 1000;

/// Kernel log record flag: the line was cut at [`KLOG_LINE_MAX`] bytes.
pub const KLOG_FLAG_TRUNCATED: u8 = 1 << 0;

/// One kernel log record of a [`SYS_KERNEL_LOG_READ`] buffer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelLogRecord<'a>
{
    /// The record's sequence number: 1 for the kernel's first record, one
    /// more for each record after it.
    pub seq: u64,
    /// The kernel's time when the line was formed, in microseconds.
    pub us: u64,
    /// The line's RFC 5424 severity (0 emergency to 7 debug).
    pub level: u8,
    /// `KLOG_FLAG_*` bits.
    pub flags: u8,
    /// The line's text, UTF-8, without a newline.
    pub text: &'a [u8],
}

/// The records of the first `len` bytes a [`SYS_KERNEL_LOG_READ`] wrote,
/// oldest first. A malformed record ends the walk.
#[must_use]
pub fn kernel_log_records(buf: &[u8]) -> KernelLogRecords<'_>
{
    KernelLogRecords { buf }
}

/// Iterator over a [`SYS_KERNEL_LOG_READ`] buffer; see [`kernel_log_records`].
#[derive(Clone, Debug)]
pub struct KernelLogRecords<'a>
{
    buf: &'a [u8],
}

impl<'a> Iterator for KernelLogRecords<'a>
{
    type Item = KernelLogRecord<'a>;

    fn next(&mut self) -> Option<KernelLogRecord<'a>>
    {
        let word = |i: usize| -> Option<u64> {
            let b = self.buf.get(i..i.checked_add(8)?)?;
            Some(u64::from_le_bytes(b.try_into().ok()?))
        };
        let seq = word(0)?;
        let us = word(8)?;
        let meta = word(16)?;
        let [level, flags, ..] = meta.to_le_bytes();
        let len = usize::try_from((meta >> 16) & 0xFFFF).ok()?;
        if len > KLOG_LINE_MAX
        {
            self.buf = &[];
            return None;
        }
        let text = self
            .buf
            .get(KLOG_HEADER_BYTES..KLOG_HEADER_BYTES.checked_add(len)?)?;
        let next = KLOG_HEADER_BYTES.checked_add(len.next_multiple_of(8))?;
        self.buf = self.buf.get(next..).unwrap_or_default();
        Some(KernelLogRecord {
            seq,
            us,
            level,
            flags,
            text,
        })
    }
}

// ── Persistent store header ─────────────────────────────────────────────────

/// Bytes at the start of the persistent-store region that the kernel owns:
/// one page, a [`PstoreHeader`] followed by zeros. The region's Memory
/// capability covers this page too; its holder reads the header and writes
/// only past it.
pub const PSTORE_HEADER_BYTES: u64 = 4096;

/// [`PstoreHeader::magic`]: `SRPSTORE` in little-endian byte order.
pub const PSTORE_MAGIC: u64 = u64::from_le_bytes(*b"SRPSTORE");

/// [`PstoreHeader::version`] of the layout this crate defines.
pub const PSTORE_HEADER_VERSION: u32 = 1;

/// The header the kernel keeps at the start of the persistent-store region,
/// RAM that one boot leaves to the next across a warm reset
/// (core/kernel/docs/initialization.md § Phase 7: Capability System).
///
/// The kernel writes it once per boot, before init runs. A region the
/// bootloader reports fresh, or whose header carries another magic or
/// version, is zeroed whole and takes a header with `boot_count` 0; any
/// other region keeps its bytes and has `boot_count` raised by one. A holder
/// that stamps the count it read beside what it writes can tell, on a later
/// boot, how many boots ago that was written.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PstoreHeader
{
    /// [`PSTORE_MAGIC`].
    pub magic: u64,
    /// [`PSTORE_HEADER_VERSION`].
    pub version: u32,
    /// Zero.
    pub reserved: u32,
    /// The boots since the region was last zeroed, this one excluded.
    pub boot_count: u64,
}

/// [`SYS_IRQ_REMAP`] setting (arg1): compatibility formats, a message or an
/// I/O APIC entry naming its CPU and vector.
pub const IRQ_REMAP_OFF: u64 = 0;
/// [`SYS_IRQ_REMAP`] setting (arg1): remappable formats, each naming a
/// remapping entry's handle, whose destination is an 8-bit APIC id.
pub const IRQ_REMAP_ON: u64 = 1;
/// [`SYS_IRQ_REMAP`] setting (arg1): remappable formats whose remapping
/// entries hold 32-bit (x2APIC) destinations, so a target may sit on any CPU
/// whose device vectors have a handle.
pub const IRQ_REMAP_ON_EXTENDED: u64 = 2;

// ── getrandom constants ───────────────────────────────────────────────────────

/// Maximum bytes a single `SYS_GETRANDOM` call may request.
///
/// Bounds the interrupt-off window of the per-call kernel draw (the handler
/// draws under disabled interrupts); userspace loops for larger buffers. The
/// value mirrors the BSD `getentropy(2)` cap.
pub const MAX_GETRANDOM_LEN: usize = 256;

/// Maximum bytes a single `SYS_ENTROPY_CONTRIBUTE` call may mix into the pool.
///
/// Bounds the kernel stack copy and the time the call holds the pool lock,
/// which is taken with interrupts disabled; a contributor loops for larger
/// buffers.
pub const MAX_ENTROPY_CONTRIBUTE_LEN: usize = 256;

// ── Error codes ───────────────────────────────────────────────────────────────

/// Syscall error codes returned in `rax` / `a0` as negative `i64` values.
///
/// On success the return value is `>= 0`. On error it is one of these
/// negative values. Userspace wrappers check `rax < 0` to detect errors.
#[repr(i64)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyscallError
{
    /// Syscall number is not valid.
    UnknownSyscall = -1,
    /// Capability slot index is out of range, the slot is null, or the
    /// handle's generation is stale.
    InvalidCapability = -2,
    /// Caller does not hold sufficient rights for this operation.
    InsufficientRights = -3,
    /// A pointer argument does not satisfy alignment or range requirements.
    InvalidAddress = -4,
    /// An integer argument is out of the valid range for this call.
    InvalidArgument = -5,
    /// The operation would block but the caller requested non-blocking mode.
    WouldBlock = -6,
    /// Reserved; not returned by the current kernel.
    ObjectGone = -7,
    /// No memory available to satisfy the request.
    OutOfMemory = -8,
    /// The operation is not supported: on this object type, on this
    /// architecture, or (for a diagnostic query) in this boot.
    NotSupported = -9,
    /// The capability rights bitmask violates the W^X constraint.
    WxViolation = -10,
    /// Reserved; not returned by the current kernel.
    MsgTooLarge = -11,
    /// Reserved; not returned by the current kernel.
    Deadlock = -12,
    /// Event queue is full; post would be lost.
    QueueFull = -13,
    // -14 retired (`DmaUnsafe`, removed with `SYS_DMA_GRANT`); never reuse.
    /// The target object is not in the required state for this operation
    /// (e.g. a running thread for `read_regs`/`write_regs`), or the calling
    /// thread has no `SystemInfoType::IdleHalts` or `SystemInfoType::FairTicks`
    /// mark, or no `SystemInfoType::LateTicks` cursor, on its CPU, the one the
    /// call queries, or no current `LateTicks` record for
    /// `LATE_TICKS_SPAN`.
    InvalidState = -15,
    /// A blocking operation was cancelled: the thread was interrupted by an
    /// upcall, the notification, event queue, or wait set it was blocked on
    /// was destroyed, or, for a call, the server received again, or was
    /// destroyed, before replying. A receive returns it too when a capability
    /// with the Receive right on its endpoint that a receive was made through
    /// leaves its slot or is sent in a call, and others are left
    /// (`docs/ipc-design.md` § Endpoints); a receiver that still holds the
    /// right receives again. The thread sees this as the return value of its
    /// blocked syscall. `SYS_ASPACE_HOLD` also returns it when a hold of
    /// its caller's own space reaches the caller while it waits (the hold it
    /// asked for is undone).
    /// `SYS_CAP_REVOKE` also returns it while it has more to do, and the caller
    /// makes the call again (core/kernel/docs/syscalls.md).
    /// `SYS_SYSTEM_SLEEP` also returns it when the machine did not sleep because
    /// a CPU did not stop in time, or because a device interrupt is pending or
    /// owes its acknowledgement; the caller lets that be served before it asks
    /// again.
    Interrupted = -16,
    /// A structural per-object ceiling was reached (e.g. a `CSpace`'s
    /// directory is full, or the object a new capability or a retype would
    /// reference already holds 2^30 references). Unlike `OutOfMemory`,
    /// donating memory (`SYS_POOL_DONATE`) cannot satisfy the request.
    QuotaExceeded = -17,
    /// No capability with the Receive right on the endpoint is left, so no
    /// thread can receive on it again. A call on such an endpoint fails with
    /// it at once, and a call queued on the endpoint, or a receive parked on
    /// it, when its last such capability goes is released with it. A call a
    /// server had already received is not affected.
    NoReceiver = -18,
}

// ── Scheduling constants ──────────────────────────────────────────────────────

/// Lowest priority a userspace thread may be assigned (0 is the idle band).
///
/// A `SchedControl` cap spanning `[PRIORITY_MIN, PRIORITY_MAX]` is the full
/// userspace priority authority; the kernel mints init's cap with this span.
pub const PRIORITY_MIN: u8 = 1;
/// Maximum priority available to userspace threads.
///
/// The span is an ABI width: the kernel has 32 levels
/// (`NUM_PRIORITY_LEVELS`), whose level 0 is the idle band and whose level 31
/// is reserved above this one. How the kernel schedules each settable level is
/// specified in `core/kernel/docs/scheduler.md` § Scheduling Classes.
pub const PRIORITY_MAX: u8 = 30;

// ── Event Queue constants ─────────────────────────────────────────────────────

/// Maximum capacity (entry count), and maximum observer node count, for
/// an event queue created via `SYS_CAP_CREATE`: capacity in
/// `1..=EVENT_QUEUE_MAX_CAPACITY`, observers in `0..=EVENT_QUEUE_MAX_CAPACITY`.
///
/// The ring and the node pool are caller-funded per queue, so the ceiling
/// protects no shared pool. It bounds the work one create does in the kernel
/// before returning, which zeroes the ring and links every node: at 2^20 that
/// is at most 16 MiB of ring and 40 MiB of nodes. A supervisor that needs more
/// splits its observers across queues, so the bound only splits work.
pub const EVENT_QUEUE_MAX_CAPACITY: u32 = 1 << 20;

// ── Message constants ─────────────────────────────────────────────────────────

/// Maximum number of data words in an IPC message.
///
/// Supports transferring a full 512-byte disk sector (64 words) inline.
/// A message of more than [`MSG_REGS_DATA_MAX`] words is read from / written
/// to the sender/receiver's IPC buffer page; a shorter one travels in the
/// message registers. Cap metadata starts at word `MSG_DATA_WORDS_MAX` in the
/// IPC buffer.
///
/// The value is an ABI width: the cap count and the handles follow it at fixed
/// word offsets, and all of them fit the one IPC buffer page. It bounds only
/// the inline payload of one message; bulk data travels as a Memory cap.
pub const MSG_DATA_WORDS_MAX: usize = 64;

/// Maximum number of capability slots transferable in a single IPC message.
///
/// A protocol width, not a capacity: it fixes the cap block of the IPC buffer
/// page (the sender's handles at [`MSG_CAP_HANDLES_WORD`], the receiver's
/// result block at word `MSG_DATA_WORDS_MAX`) and the IPC receive reserve
/// ([`CSPACE_IPC_RECV_RESERVE`]). It bounds caps per message, not per
/// transfer: every protocol that moves more caps iterates over rounds, as the
/// `shared/ipc` bootstrap rounds and procmgr's `DONATE_MEMORY_CAPS` rounds do.
pub const MSG_CAP_SLOTS_MAX: usize = 4;

/// IPC buffer word at which a sender places the capability handles a
/// `SYS_IPC_CALL` or `SYS_IPC_REPLY` transfers: handle `i` (of the call's
/// `cap_count`) at word `MSG_CAP_HANDLES_WORD + i`, one full 64-bit handle per
/// word. The kernel reads them from the sending thread's IPC buffer page when
/// `cap_count` is non-zero. The receive side's result block shares the layout:
/// the delivered count at word `MSG_DATA_WORDS_MAX`, the delivered handles from
/// this word on.
pub const MSG_CAP_HANDLES_WORD: usize = MSG_DATA_WORDS_MAX + 1;

/// Most data words a message carries in the message registers MR0..MR5
/// rather than in the IPC buffer page; the same on every architecture.
///
/// The data-word count selects the transport, all or nothing, in both
/// directions (`SYS_IPC_CALL`, `SYS_IPC_REPLY`, and every delivery): a
/// message of at most this many words carries all of them in the message
/// registers, and the kernel neither reads nor writes the IPC buffer's data
/// words for it; a longer one carries all of them in the IPC buffer, and the
/// message registers are ignored on input and left as they were on output.
/// Capability handles always travel in the IPC buffer's cap block. Which
/// registers are MR0..MR5 is per architecture
/// (`core/kernel/docs/syscalls.md` § Calling Convention).
pub const MSG_REGS_DATA_MAX: usize = 6;

/// Bit position of the delivered capability count in the count word an IPC
/// delivery returns ([`ipc_delivered_counts`]).
pub const IPC_DELIVERED_CAPS_SHIFT: u32 = 8;

/// Mask of each field of the delivered count word.
const IPC_DELIVERED_FIELD_MASK: u64 = 0xFF;

/// The count word an IPC delivery returns (`SYS_IPC_CALL`'s reply count,
/// `SYS_IPC_RECV`'s message count): the delivered data-word count in bits
/// 0..7 and the delivered capability count in bits
/// [`IPC_DELIVERED_CAPS_SHIFT`]..15, the rest zero. Each count is cut to its
/// 8 bits; the kernel's counts are at most [`MSG_DATA_WORDS_MAX`] and
/// [`MSG_CAP_SLOTS_MAX`]. The handles of delivered capabilities are in the
/// IPC buffer's cap result block, which the kernel writes only when the
/// capability count is non-zero.
#[must_use]
pub const fn ipc_delivered_counts(data_count: u64, cap_count: u64) -> u64
{
    (data_count & IPC_DELIVERED_FIELD_MASK)
        | ((cap_count & IPC_DELIVERED_FIELD_MASK) << IPC_DELIVERED_CAPS_SHIFT)
}

/// The data-word count of a delivered count word ([`ipc_delivered_counts`]).
#[must_use]
pub const fn ipc_delivered_data_count(counts: u64) -> u64
{
    counts & IPC_DELIVERED_FIELD_MASK
}

/// The capability count of a delivered count word ([`ipc_delivered_counts`]).
#[must_use]
pub const fn ipc_delivered_cap_count(counts: u64) -> u64
{
    (counts >> IPC_DELIVERED_CAPS_SHIFT) & IPC_DELIVERED_FIELD_MASK
}

// ── Wait timeouts ─────────────────────────────────────────────────────────────

/// The `timeout_ms` sentinel that makes a wait a non-blocking try-once: the
/// wait takes what is ready, or returns `WouldBlock` at once without parking.
/// `SYS_IPC_RECV`, the receive of `SYS_IPC_REPLY_RECV`,
/// `SYS_NOTIFICATION_WAIT`, `SYS_EVENT_RECV`, and `SYS_WAIT_SET_WAIT` accept
/// it; `0` blocks indefinitely, and any other value bounds the wait in
/// milliseconds (`core/kernel/docs/syscalls.md`).
pub const WAIT_TRY_ONCE: u64 = u64::MAX;

/// Bit position of `SYS_IPC_CALL`'s `timeout_ms` in its `arg2`: the low 32
/// bits carry `data_count`, the high 32 bits `timeout_ms` (`0` = no timeout).
pub const IPC_CALL_TIMEOUT_SHIFT: u32 = 32;

/// `SYS_IPC_CALL`'s `arg2`: `data_count` in the low 32 bits, `timeout_ms` in
/// the high 32 (`0` = block until the reply). A `data_count` wider than 32
/// bits is cut to its low 32 bits, which the kernel then clamps to
/// [`MSG_DATA_WORDS_MAX`] as it clamps any larger count.
#[must_use]
pub const fn ipc_call_count_arg(data_count: u64, timeout_ms: u32) -> u64
{
    (data_count & 0xFFFF_FFFF) | ((timeout_ms as u64) << IPC_CALL_TIMEOUT_SHIFT)
}

/// The `data_count` field of a `SYS_IPC_CALL` `arg2` ([`ipc_call_count_arg`]),
/// before the kernel's clamp to [`MSG_DATA_WORDS_MAX`].
#[must_use]
pub const fn ipc_call_data_count(arg2: u64) -> u64
{
    arg2 & 0xFFFF_FFFF
}

/// The `timeout_ms` field of a `SYS_IPC_CALL` `arg2` ([`ipc_call_count_arg`]).
#[must_use]
pub const fn ipc_call_timeout_ms(arg2: u64) -> u32
{
    (arg2 >> IPC_CALL_TIMEOUT_SHIFT) as u32
}

/// Bit position of the reply's capability count in `SYS_IPC_REPLY_RECV`'s
/// `arg2`: the low 32 bits carry the reply's `data_count`, the high 32 bits
/// its `cap_count`.
pub const IPC_REPLY_RECV_CAPS_SHIFT: u32 = 32;

/// `SYS_IPC_REPLY_RECV`'s `arg2`: the reply's `data_count` in the low 32
/// bits, its `cap_count` in the high 32. A count wider than 32 bits is cut to
/// its low 32 bits, which the kernel then clamps to [`MSG_DATA_WORDS_MAX`] or
/// [`MSG_CAP_SLOTS_MAX`] as it clamps any larger count.
#[must_use]
pub const fn ipc_reply_recv_count_arg(data_count: u64, cap_count: u64) -> u64
{
    (data_count & 0xFFFF_FFFF) | ((cap_count & 0xFFFF_FFFF) << IPC_REPLY_RECV_CAPS_SHIFT)
}

/// The reply's `data_count` field of a `SYS_IPC_REPLY_RECV` `arg2`
/// ([`ipc_reply_recv_count_arg`]), before the kernel's clamp.
#[must_use]
pub const fn ipc_reply_recv_data_count(arg2: u64) -> u64
{
    arg2 & 0xFFFF_FFFF
}

/// The reply's `cap_count` field of a `SYS_IPC_REPLY_RECV` `arg2`
/// ([`ipc_reply_recv_count_arg`]), before the kernel's clamp.
#[must_use]
pub const fn ipc_reply_recv_cap_count(arg2: u64) -> u64
{
    arg2 >> IPC_REPLY_RECV_CAPS_SHIFT
}

/// Free slots every `CSpace` keeps back from general allocations for IPC
/// capability transfer: one message's worth ([`MSG_CAP_SLOTS_MAX`]). A
/// general allocation (a `cap_create_*`, `cap_copy`, `cap_derive`, a
/// split, a `cap_move`) fails with `OutOfMemory` (or `QuotaExceeded` at the
/// structural ceiling) while only this many slots are free and the slot-page
/// pool cannot grow; the slots stay free for the caps a received message or
/// reply carries, so `SYS_IPC_RECV` still succeeds. Headroom a process
/// funds for its own general allocations is therefore
/// `CAP_INFO_CSPACE_CAPACITY - CAP_INFO_CSPACE_USED - CSPACE_IPC_RECV_RESERVE`.
pub const CSPACE_IPC_RECV_RESERVE: u64 = MSG_CAP_SLOTS_MAX as u64;

/// Capability slots one `CSpace` slot-page backs: each page a
/// `SYS_POOL_DONATE` gives it adds this many slots to
/// [`CAP_INFO_CSPACE_CAPACITY`] (less an occasional page spent on a
/// directory page past the direct region).
pub const CSPACE_SLOTS_PER_PAGE: u64 = 56;

/// Capability bodies one page of a `CSpace`'s body arena holds, one 128-byte
/// chunk each, past the page's header chunk. Each of these operations takes one
/// body from the `CSpace` that funds it: a Memory split (its tail), an `Mmio`,
/// `IoPort`, or `Interrupt` derivation, a narrowed `SchedControl` derivation (one
/// that names a range), and a `SYS_IRQ_MSG_ALLOC` mint. Each
/// arena page spends one page of [`CAP_INFO_CSPACE_BUDGET`]; a funder that
/// knows how many bodies it will make sizes its donation with this.
pub const CSPACE_BODIES_PER_PAGE: u64 = 31;

/// Most pages of a `CSpace`'s growth budget ([`CAP_INFO_CSPACE_BUDGET`]) a
/// thread's first `ioport_bind` takes for its port-binding table: the table's
/// page and the two pages of the x86-64 I/O permission bitmap. No thread binds
/// on RISC-V.
pub const IOPORT_BINDING_TABLE_PAGES: u64 = 3;

/// Pages to donate to a `CSpace` (`SYS_POOL_DONATE`) so that it
/// holds `slots` general slots of headroom and, beyond them, one page of growth
/// budget for its body arena; zero when it already does.
///
/// `headroom` is the `CSpace`'s general headroom
/// (`CAP_INFO_CSPACE_CAPACITY - CAP_INFO_CSPACE_USED - CSPACE_IPC_RECV_RESERVE`)
/// and `budget_bytes` its [`CAP_INFO_CSPACE_BUDGET`]. The body arena takes
/// whole pages from the same budget as slot pages, for the objects
/// [`CSPACE_BODIES_PER_PAGE`] lists: headroom of
/// one page beyond `slots` keeps a page for it after `slots` allocations
/// drawn from the budget, and a budget of a page keeps one when the slots come
/// from pages already in use. A thread's first `ioport_bind` takes three more
/// pages from its `CSpace`'s budget, which this floor does not cover. The
/// result counts one more page for a donation record or a directory page the
/// donation may spend.
#[must_use]
pub const fn cspace_topup_pages(headroom: u64, budget_bytes: u64, slots: u64) -> u64
{
    cspace_topup_pages_for(headroom, budget_bytes, slots, 0)
}

/// [`cspace_topup_pages`] for an operation that also makes `bodies` bodies in
/// the `CSpace`'s arena: pages to donate so that the `CSpace` holds `slots`
/// general slots and, beyond them, the arena pages of `bodies` bodies as growth
/// budget, one page at least; zero when it already does.
///
/// The two are held apart because the headroom also counts the free slots of
/// pages the `CSpace` already has, which hold no body: only the budget tells
/// whether the arena can take another page. The arena's free bodies cannot be
/// read, so none is counted.
#[must_use]
pub const fn cspace_topup_pages_for(
    headroom: u64,
    budget_bytes: u64,
    slots: u64,
    bodies: u64,
) -> u64
{
    let arena = bodies.div_ceil(CSPACE_BODIES_PER_PAGE);
    let arena = if arena == 0 { 1 } else { arena };
    let slot_short = slots
        .saturating_add(arena.saturating_mul(CSPACE_SLOTS_PER_PAGE))
        .saturating_sub(headroom)
        .div_ceil(CSPACE_SLOTS_PER_PAGE);
    let budget_short = arena.saturating_sub(budget_bytes / PAGE_SIZE);
    let pages = if slot_short > budget_short
    {
        slot_short
    }
    else
    {
        budget_short
    };
    if pages == 0
    {
        return 0;
    }
    // `pages` is at most `u64::MAX / CSPACE_BODIES_PER_PAGE + 1`, so this
    // cannot saturate.
    pages.saturating_add(1)
}

// The cap block (count word plus the handles) must stay inside the one IPC
// buffer page the kernel reads and writes.
const _: () = assert!(((MSG_CAP_HANDLES_WORD + MSG_CAP_SLOTS_MAX) * 8) as u64 <= PAGE_SIZE);

// Both counts fit their 8-bit fields of the delivered count word, and the
// register transport is a prefix of the buffer's.
const _: () = assert!(
    MSG_DATA_WORDS_MAX as u64 <= IPC_DELIVERED_FIELD_MASK
        && MSG_CAP_SLOTS_MAX as u64 <= IPC_DELIVERED_FIELD_MASK
        && MSG_REGS_DATA_MAX <= MSG_DATA_WORDS_MAX
);

/// Synthetic reply label written to the caller's IPC message by the kernel
/// when `SYS_IPC_REPLY` cannot deliver the server's reply intact: rejected
/// before delivery (caller's `CSpace` cannot accept reply caps, server
/// cap-slot lookup failed, malformed IPC buffer), or the reply-cap transfer
/// refused after the caller was claimed (a reply cap slot went stale or was
/// repeated) — in the latter case this
/// label replaces the already-staged reply. The caller un-parks with this label so it can
/// surface a graceful failure instead of dead-locking. Reserved by the kernel; servers
/// must not produce this label themselves.
pub const IPC_REPLY_TRANSFER_FAILED: u64 = u64::MAX;

// ── Mapping protection bits ──────────────────────────────────────────────────

/// Mapping protection: writable. Bit 1, matching the Memory rights layout
/// (`RIGHTS_MEM_WRITE`).
pub const MAP_WRITABLE: u64 = 0x2;

/// Mapping protection: executable. Bit 2, matching the Memory rights layout
/// (`RIGHTS_MEM_EXECUTE`).
pub const MAP_EXECUTABLE: u64 = 0x4;

/// `SYS_MEM_MAP` protection value `0`: derive the mapping's permissions from
/// the Memory cap's rights (`core/kernel/docs/syscalls.md` § `SYS_MEM_MAP` (16)).
///
/// A cap with WRITE maps read-write and one with EXECUTE maps executable, and
/// a cap carrying both fails with `WxViolation`; a cap narrowed to Map alone
/// maps read-only. To request read-only whatever the cap's rights, pass
/// [`MAP_READ`].
pub const MAP_FROM_CAP: u64 = 0;

/// Mapping protection: explicit read-only. Bit 0.
///
/// Unlike [`MAP_FROM_CAP`] (= 0, which derives permissions from the Memory
/// cap's rights), this nonzero value forces a read-only `SYS_MEM_MAP`
/// mapping regardless of the cap's WRITE/EXECUTE rights, so a full-rights cap
/// can be mapped read-only without first deriving a narrowed child cap. W^X
/// holds trivially (neither WRITE nor EXECUTE set). `SYS_MEM_PROTECT` reads
/// only the WRITE and EXECUTE bits, so this value reprotects read-only there
/// too.
pub const MAP_READ: u64 = 0x1;

/// `SYS_MEM_MAP` flag: mark the mapped frames as shared text. A
/// `SYS_THREAD_WRITE_MEM` text write to a read-only page whose frame carries
/// the mark is refused, however many mappings the frame has; the mark lasts
/// until the frame's last mapping is removed (`core/kernel/docs/syscalls.md`
/// § `SYS_MEM_MAP` (16)). Not a permission: with no permission bit beside it
/// the permissions derive from the Memory cap as for [`MAP_FROM_CAP`]. Bit 8,
/// apart from the permission bits, which share the Memory rights layout.
/// `SYS_MEM_PROTECT` refuses it.
pub const MAP_SHARED_TEXT: u64 = 1 << 8;

// ── Unmap flags ──────────────────────────────────────────────────────────────

/// `SYS_MEM_UNMAP` flags (arg3): reclaim intermediate page tables.
///
/// After clearing the leaf PTEs across the requested span, reclaim each
/// intermediate page table that the cleared span leaves empty back to the
/// address space's page-table growth pool, crediting `pt_growth_budget_bytes`
/// (observable via `cap_info(CAP_INFO_ASPACE_PT_BUDGET)`). The kernel tears
/// the span down in 2 MiB pieces, each closed by a TLB and
/// paging-structure-cache shootdown, plus one invalidation each time the
/// cleared frames overflow the kernel's frame-map release batch, and takes
/// its CPU's pending interrupts between pieces. A table the span covers only in part is reclaimed once it
/// is left empty, so spans that together clear it reclaim it. memmgr sets this
/// at `UNREGISTER_REGION` to release a demand region's page tables mid-life
/// rather than holding them until address-space death.
///
/// Without this bit `SYS_MEM_UNMAP` clears only leaf PTEs and issues a per-page
/// shootdown; intermediate tables persist until the address space is destroyed.
pub const MEM_UNMAP_RECLAIM_PTS: u64 = 0x1;

// ── Interrupt line modes ─────────────────────────────────────────────────────

/// `SYS_IRQ_REGISTER` mode (arg2): the line is level-triggered. Clear, it is
/// edge-triggered.
///
/// A line's route (`SYS_IRQ_ROUTE`) records the mode, and every binding on the
/// line passes it: a binding with another mode is refused with
/// `InvalidArgument`, and so is a route in another mode, until the line is
/// released. x86-64 programs the line's I/O APIC redirection entry from it,
/// riscv64 the line's APLIC source mode. See `core/kernel/docs/syscalls.md`
/// § `SYS_IRQ_REGISTER`.
pub const IRQ_MODE_LEVEL: u64 = 1 << 0;

/// `SYS_IRQ_REGISTER` mode (arg2): the line asserts low. Clear, it asserts
/// high. See [`IRQ_MODE_LEVEL`].
pub const IRQ_MODE_ACTIVE_LOW: u64 = 1 << 1;

/// Every bit a `SYS_IRQ_REGISTER` mode may set; a mode with any other bit is
/// refused with `InvalidArgument`. Mode 0 is edge-triggered, active-high.
pub const IRQ_MODE_MASK: u64 = IRQ_MODE_LEVEL | IRQ_MODE_ACTIVE_LOW;

// ── Capability rights masks ─────────────────────────────────────────────────
//
// `u64` masks for the rights parameters of `cap_derive` and `cap_copy`
// and the rights half of `CAP_INFO_TAG_RIGHTS`. Rights are scoped per
// capability type: the kernel stores one 16-bit rights word per slot and
// interprets it through the slot's type tag, so every type numbers its bits
// from 0 in its own full-width space. These constants are the single source
// of truth; the kernel's typed rights constants are derived from them.
//
// A mask is only meaningful for the capability type it is named for. Applying
// another type's mask to a derive/copy attenuates whatever bits of the target
// type happen to share those positions — always pick the constant named for
// the cap being attenuated.
//
// Assigned bit values are ABI: they cross the user boundary via the
// CAP_INFO_TAG_RIGHTS rights half and the derive/copy masks. Existing bits
// MUST NOT be renumbered; a new right takes a fresh bit in its own type's
// space.

/// All rights — pass through whatever the source cap has. Equivalent to
/// `!0u64`; valid for every capability type.
pub const RIGHTS_ALL: u64 = !0u64;

// Memory ──

/// Memory: may map this memory into an address space, and have the kernel
/// copy its pages into another Memory capability ([`SYS_MEMORY_COPY`]).
pub const RIGHTS_MEM_MAP: u64 = 1 << 0;

/// Memory: authority to create writable mappings from this memory, and, with
/// [`RIGHTS_MEM_MAP`], to have the kernel zero its pages ([`SYS_MEMORY_ZERO`]),
/// write the caller's bytes into them ([`SYS_MEMORY_WRITE`]), and copy another
/// Memory capability's pages into them ([`SYS_MEMORY_COPY`]).
pub const RIGHTS_MEM_WRITE: u64 = 1 << 1;

/// Memory: authority to create executable mappings from this memory.
pub const RIGHTS_MEM_EXECUTE: u64 = 1 << 2;

/// Memory: authority to retype this region into kernel objects.
///
/// Held by RAM, boot-module, and init-segment Memory caps (the latter two
/// donate into memmgr's pool as general RAM at init's reap); never held by
/// firmware-table Memory caps (ACPI/RSDP/DTB). Required by every retype-
/// consuming syscall.
pub const RIGHTS_MEM_RETYPE: u64 = 1 << 3;

/// Memory: authority to read this region's physical base
/// (`CAP_INFO_MEMORY_PHYS_BASE`).
///
/// Held by every boot-minted RAM, boot-module, init-segment, `InitInfo`,
/// init-stack, and reclaimed boot-scratch Memory cap, and so by memmgr's pool;
/// never by firmware-table Memory caps, whose physical bases `InitInfo`'s
/// descriptors already carry. memmgr strips it from every grant except to the
/// processes docs/capability-model.md § Memory names.
pub const RIGHTS_MEM_PHYS: u64 = 1 << 4;

/// Memory: map read-write.
pub const RIGHTS_MEM_MAP_RW: u64 = RIGHTS_MEM_MAP | RIGHTS_MEM_WRITE;

/// Memory: map read-execute.
pub const RIGHTS_MEM_MAP_RX: u64 = RIGHTS_MEM_MAP | RIGHTS_MEM_EXECUTE;

// AddressSpace ──

/// `AddressSpace`: may map into this address space, and read and clear its
/// pages' accessed bits (`SYS_ASPACE_HARVEST`).
pub const RIGHTS_AS_MAP: u64 = 1 << 0;

/// `AddressSpace`: control authority — permits registering observers of the
/// space's end (`SYS_CAP_BIND_DEATH`). Held by the object's
/// creator; mask it out of derived copies handed to components that only need
/// to map within the space.
pub const RIGHTS_AS_CONTROL: u64 = 1 << 2;

/// `AddressSpace`: may hold and release the space's threads
/// ([`SYS_ASPACE_HOLD`], [`SYS_ASPACE_RELEASE`]).
///
/// `SYS_CAP_CREATE` mints it on the creator's capability, and a copy
/// or derive keeps it only when its mask does. A creator hands no other
/// process a copy that carries it, the process whose space it is included, so
/// the creator alone holds and releases the space (docs/capability-model.md
/// § Address Space).
pub const RIGHTS_AS_HOLD: u64 = 1 << 3;

/// `AddressSpace`: every right but [`RIGHTS_AS_HOLD`], the mask of each copy
/// of a space cap its creator hands to another process: the process whose
/// space it is, or a service that maps into it and captures nothing. A site
/// that withholds more narrows this mask; none hands out a copy taken with
/// [`RIGHTS_ALL`] (docs/capability-model.md § Address Space).
pub const RIGHTS_AS_DELEGATE: u64 = RIGHTS_AS_MAP | RIGHTS_AS_CONTROL;

// Endpoint ──

/// Endpoint: send-only — may call but not receive or grant caps.
pub const RIGHTS_EP_SEND: u64 = 1 << 0;

/// Endpoint: receive-only — may accept calls but not call out or grant caps.
pub const RIGHTS_EP_RECEIVE: u64 = 1 << 1;

/// Endpoint: may include capabilities in IPC messages.
pub const RIGHTS_EP_GRANT: u64 = 1 << 2;

/// Endpoint: may ask whether another capability the holder has names this
/// endpoint ([`SYS_ENDPOINT_IDENTIFY`]), and learn nothing else.
///
/// `SYS_CAP_CREATE` mints it on the creator's capability, and a copy
/// or derive keeps it only when its mask does: every narrower mask,
/// [`RIGHTS_EP_SEND`] and [`RIGHTS_EP_SEND_GRANT`] among them, strips it.
pub const RIGHTS_EP_IDENTIFY: u64 = 1 << 3;

/// Endpoint: send + grant — may call and include capabilities in messages.
pub const RIGHTS_EP_SEND_GRANT: u64 = RIGHTS_EP_SEND | RIGHTS_EP_GRANT;

// Notification ──

/// Notification: may signal the notification object.
pub const RIGHTS_NTF_NOTIFY: u64 = 1 << 0;

/// Notification: may wait on the notification object.
pub const RIGHTS_NTF_WAIT: u64 = 1 << 1;

// EventQueue ──

/// `EventQueue`: post-only. Permits `event_post` and binding as a
/// notification observer (`cap_bind_death` /
/// `cap_bind_death`), but not draining (`RECV`). Derive a copy
/// narrowed to this right to hand a queue to another component as a
/// write-only sink while retaining `RECV` on the original.
pub const RIGHTS_EQ_POST: u64 = 1 << 0;

/// `EventQueue`: may receive (drain) entries from the queue.
pub const RIGHTS_EQ_RECV: u64 = 1 << 1;

// Interrupt ──

/// Interrupt: may register/acknowledge the line and receive its
/// notifications.
pub const RIGHTS_IRQ_NOTIFY: u64 = 1 << 0;

/// Interrupt: may mint message-signaled Interrupt capabilities
/// (`SYS_IRQ_MSG_ALLOC`), route a wired line (`SYS_IRQ_ROUTE`), and switch
/// interrupt remapping (`SYS_IRQ_REMAP`). Set on the root Interrupt
/// capability the kernel mints for init, and kept by a split; a minted
/// capability does not carry it.
pub const RIGHTS_IRQ_MINT: u64 = 1 << 1;

// Mmio ──

/// Mmio: may map the MMIO region into an address space.
pub const RIGHTS_MMIO_MAP: u64 = 1 << 0;

/// Mmio: may map the MMIO region writable.
pub const RIGHTS_MMIO_WRITE: u64 = 1 << 1;

// Thread ──

/// Thread: may start and configure the thread, write its registers,
/// and read and write the memory of the address space it executes in
/// (`SYS_THREAD_READ_MEM`, `SYS_THREAD_WRITE_MEM`; docs/capability-model.md
/// § Thread).
pub const RIGHTS_THREAD_CONTROL: u64 = 1 << 0;

/// Thread: may read thread register state.
pub const RIGHTS_THREAD_OBSERVE: u64 = 1 << 1;

/// Thread: may post an upcall to the thread (`SYS_THREAD_POST_UPCALL`). A post
/// with [`UPCALL_ANY_INSTRUCTION`] also needs [`RIGHTS_THREAD_CONTROL`].
pub const RIGHTS_THREAD_UPCALL: u64 = 1 << 2;

/// Thread: full control (start, configure, write registers, read and
/// write the thread's address space, observe, post an upcall).
pub const RIGHTS_THREAD: u64 = RIGHTS_THREAD_CONTROL | RIGHTS_THREAD_OBSERVE | RIGHTS_THREAD_UPCALL;

// CSpace ──

/// `CSpace`: may insert a capability into a slot.
pub const RIGHTS_CS_INSERT: u64 = 1 << 0;

/// `CSpace`: may clear a slot.
pub const RIGHTS_CS_DELETE: u64 = 1 << 1;

/// `CSpace`: may derive a new capability from an existing slot.
pub const RIGHTS_CS_DERIVE: u64 = 1 << 2;

/// `CSpace`: may revoke a capability and all its descendants.
pub const RIGHTS_CS_REVOKE: u64 = 1 << 3;

/// `CSpace`: full management (insert, delete, derive, revoke).
pub const RIGHTS_CS_ALL: u64 =
    RIGHTS_CS_INSERT | RIGHTS_CS_DELETE | RIGHTS_CS_DERIVE | RIGHTS_CS_REVOKE;

// WaitSet ──

/// Wait set: may add or remove members.
pub const RIGHTS_WS_MODIFY: u64 = 1 << 0;

/// Wait set: may poll/wait on the set.
pub const RIGHTS_WS_WAIT: u64 = 1 << 1;

// IoPort ──

/// `IoPort`: may bind the port range to a thread for in/out access.
pub const RIGHTS_IOPORT_USE: u64 = 1 << 0;

// SbiControl (SchedControl carries no rights bits: presence + band is the
// authority) ──

/// `SbiControl`: may forward the SBI System Reset (SRST) calls the kernel floor
/// admits (RISC-V only).
pub const RIGHTS_SBI_RESET: u64 = 1 << 0;

/// `SbiControl`: may put the machine to sleep with [`SYS_SYSTEM_SLEEP`] (RISC-V
/// only). It forwards no call: `SYS_SBI_CALL` never forwards the SBI System
/// Suspend (SUSP) extension, whatever rights the capability carries.
pub const RIGHTS_SBI_SUSPEND: u64 = 1 << 1;

// Bit 2 is reserved: `SYS_SBI_CALL` never forwards the CPPC extension, and no
// other extension's right takes the bit (docs/capability-model.md
// § `SbiControl`).

/// `SbiControl`: may forward the read-only SBI Base calls the kernel floor admits
/// (RISC-V only).
pub const RIGHTS_SBI_BASE: u64 = 1 << 3;

// Bits 4 and 5 are reserved: `SYS_SBI_CALL` never forwards the SBI Debug Console
// (DBCN) or Performance Monitoring Unit (PMU) extension, and no other extension's
// right takes either bit (docs/capability-model.md § `SbiControl`).

// SYS_SYSTEM_SLEEP operand (x86-64) ──

/// The largest `SLP_TYP` value: the field is three bits wide (ACPI 6.5
/// § 4.8.3.2.1 and § 4.8.3.7).
const SLEEP_TYPE_MAX: u8 = 7;

/// Bit of a [`SYS_SYSTEM_SLEEP`] operand at which `SLP_TYPb` starts;
/// `SLP_TYPa` starts at bit 0.
const SLEEP_TYPE_B_SHIFT: u32 = 8;

/// The x86-64 [`SYS_SYSTEM_SLEEP`] operand: `type_a` (`SLP_TYPa`) in bits 0
/// to 2 and `type_b` (`SLP_TYPb`) in bits 8 to 10, the two values of the
/// firmware's `\_Sx` package, or `None` when one is above 7. [`sleep_types`]
/// reads them back.
#[must_use]
pub const fn sleep_operand(type_a: u8, type_b: u8) -> Option<u64>
{
    if type_a > SLEEP_TYPE_MAX || type_b > SLEEP_TYPE_MAX
    {
        return None;
    }
    Some(type_a as u64 | ((type_b as u64) << SLEEP_TYPE_B_SHIFT))
}

/// The `(SLP_TYPa, SLP_TYPb)` an x86-64 [`SYS_SYSTEM_SLEEP`] operand holds, or
/// `None` when a bit outside the two is set.
#[must_use]
pub const fn sleep_types(operand: u64) -> Option<(u8, u8)>
{
    let [type_a, type_b, rest @ ..] = operand.to_le_bytes();
    if type_a > SLEEP_TYPE_MAX || type_b > SLEEP_TYPE_MAX || !matches!(rest, [0, 0, 0, 0, 0, 0])
    {
        return None;
    }
    Some((type_a, type_b))
}

// SYS_SBI_CALL return registers ──

/// [`SYS_SBI_CALL`] primary return: the kernel forwarded the call and the
/// firmware succeeded; the secondary return register holds `sbiret.value`.
pub const SBI_CALL_DONE: u64 = 0;

/// [`SYS_SBI_CALL`] primary return: the kernel forwarded the call and the
/// firmware refused it; the secondary return register holds `sbiret.error`, an
/// SBI error code, as its two's-complement bits.
pub const SBI_CALL_FIRMWARE_ERROR: u64 = 1;

/// The [`SYS_SBI_CALL`] return registers `(primary, secondary)` of a call the
/// kernel forwarded, whose firmware result is `firmware`: `Ok(sbiret.value)` or
/// `Err(sbiret.error)`. The primary is a status, never the firmware's word, so
/// no value the firmware returns reads as a `SyscallError`; [`sbi_call_result`]
/// reads the pair back.
#[must_use]
pub const fn sbi_call_return_words(firmware: Result<u64, i64>) -> (u64, u64)
{
    match firmware
    {
        Ok(value) => (SBI_CALL_DONE, value),
        Err(error) => (SBI_CALL_FIRMWARE_ERROR, error.cast_unsigned()),
    }
}

/// The result of a [`SYS_SBI_CALL`] from its return registers: `Ok` with the
/// firmware's result when the kernel forwarded the call, `Ok(sbiret.value)` for
/// [`SBI_CALL_DONE`] and `Err(sbiret.error)` for any other non-negative status.
///
/// # Errors
/// `Err` with the kernel's `SyscallError` code when `primary` is negative: the
/// kernel refused the call, and `secondary` holds no firmware word.
pub const fn sbi_call_result(primary: i64, secondary: u64) -> Result<Result<u64, i64>, i64>
{
    if primary < 0
    {
        Err(primary)
    }
    else if primary.cast_unsigned() == SBI_CALL_DONE
    {
        Ok(Ok(secondary))
    }
    else
    {
        Ok(Err(secondary.cast_signed()))
    }
}

// EntropyControl ──

/// `EntropyControl`: may mix bytes into the kernel entropy pool with
/// [`SYS_ENTROPY_CONTRIBUTE`].
pub const RIGHTS_ENTROPY_CONTRIBUTE: u64 = 1 << 0;

// KernelLog ──

/// `KernelLog`: may read and acknowledge the kernel's log records with
/// [`SYS_KERNEL_LOG_READ`] and bind their notification with
/// [`SYS_KERNEL_LOG_BIND`].
pub const RIGHTS_KLOG_READ: u64 = 1 << 0;

// PmuControl ──

/// `PmuControl`: may describe the calling CPU's performance counters with
/// [`CAP_INFO_PMU_COUNTERS`], program them with [`SYS_PMU_CONFIGURE`], and grant a
/// thread their direct reads with [`SYS_PMU_BIND`].
pub const RIGHTS_PMU_CONFIGURE: u64 = 1 << 0;

// ABI promise: the MAP_WRITABLE / MAP_EXECUTABLE rustdoc above states that
// prot bits coincide with the Memory rights bit positions. Nothing decodes
// positionally any more, but the stated identity is public ABI surface;
// pinned so neither table can drift from the promise silently.
const _: () = assert!(MAP_WRITABLE == RIGHTS_MEM_WRITE);
const _: () = assert!(MAP_EXECUTABLE == RIGHTS_MEM_EXECUTE);

// ── Exit reason constants ─────────────────────────────────────────────────────
//
// The exit reason is the value a death notification delivers (the payload word
// of its two-word entry) when a thread dies or an address space ends. It is a single flat
// space partitioned into disjoint ranges. No exit code a process gives records a
// fault or kill reason: `SYS_ASPACE_EXIT` saturates its code into the voluntary
// range. Object teardown records `EXIT_KILLED` for the threads a process's own
// `EXIT_AS` leaves running too, and procmgr posts it for an `EXIT_AS` end not
// stated as a voluntary exit
// (docs/process-lifecycle.md § Exit reason):
//
//   | Reason            | Class               | Meaning                            |
//   |-------------------|---------------------|------------------------------------|
//   | `0`               | Voluntary, clean    | success (`SYS_THREAD_EXIT`, or     |
//   |                   |                     | `SYS_ASPACE_EXIT(0)`)              |
//   | `1 ..= 0x0FFF`    | Voluntary, code     | `SYS_ASPACE_EXIT(code)`, where     |
//   |                   |                     | reason == `encode_exit_code(code)` |
//   | `0x1000 ..0x2000` | Fault               | `EXIT_FAULT_BASE + vector/cause`,  |
//   |                   |                     | or `EXIT_RUN_LIMIT`                |
//   | `0x2000`          | Killed              | `EXIT_KILLED`: recorded by         |
//   |                   |                     | object teardown (not posted by     |
//   |                   |                     | it); posted by procmgr for a       |
//   |                   |                     | process a destroy tore down, and   |
//   |                   |                     | for an `EXIT_AS` end not stated    |
//   |                   |                     | as a voluntary exit                |
//
// This is a Seraph-native encoding, not POSIX: exit codes are not 8-bit
// `WEXITSTATUS`-truncated, and faults are native fault classes, not signals.

/// Clean voluntary exit (success): `SYS_THREAD_EXIT`, or `SYS_ASPACE_EXIT(0)`.
pub const EXIT_VOLUNTARY: u64 = 0;

/// Base value for fault-induced exits. The kernel adds the architecture-specific
/// fault vector/cause to this base: `EXIT_FAULT_BASE + vector` (x86-64) or
/// `EXIT_FAULT_BASE + cause` (RISC-V). Voluntary exit codes occupy the disjoint
/// range `[1, EXIT_FAULT_BASE)` below it, so a fault and an exit code can never
/// alias.
pub const EXIT_FAULT_BASE: u64 = 0x1000;

/// Exit reason of a thread an unhandled run-limit fault
/// ([`FAULT_EXC_RUN_LIMIT`]) ended. The fault is raised by the kernel, not by
/// a vector or a cause, so it takes a value in the fault range past every
/// x86-64 vector (below 256) and every RISC-V exception cause (below 64).
pub const EXIT_RUN_LIMIT: u64 = EXIT_FAULT_BASE + 0x100;

/// Exit reason of a thread killed rather than exited or faulted. The kernel
/// records it as the retained reason of every thread it stops when the last
/// capability to the thread's `CSpace` or `AddressSpace` goes (readable via
/// `CAP_INFO_THREAD_STATE`). That stop posts no death event: an observer
/// bound before it hears nothing from the kernel, while one bound afterwards
/// receives the retained reason through the bind. A thread stopped while
/// already inside its own exit or fault path still posts that path's reason;
/// `EXIT_KILLED` is then at most the retained value. procmgr's destroy of a process
/// it stopped posts the same value to the process's death relay and end queue, so a
/// waiter observes a defined status. Sits just above the fault range so consumers tell a
/// kill from a hardware fault.
pub const EXIT_KILLED: u64 = 0x2000;

// Every exit reason fits below the flag a `CAP_INFO_ASPACE_END` answer sets
// above it.
const _: () = assert!(EXIT_KILLED < ASPACE_ENDED);

/// Encode a voluntary process exit `code` into the flat exit-reason space.
///
/// - `0` → [`EXIT_VOLUNTARY`] (success).
/// - `1 ..= 0x0FFF` → the code verbatim (the gap below [`EXIT_FAULT_BASE`]).
/// - `>= 0x1000` → saturates to `EXIT_FAULT_BASE - 1` (`0x0FFF`).
///
/// Saturating (never masking) guarantees a non-zero code can never alias to
/// `0`/success — unlike POSIX 8-bit truncation, where `exit(256)` becomes `0`.
/// The 12-bit ceiling is deliberate: it slots codes below the established fault
/// range, and test-harness verdicts are binary while shell codes are `0..=255`, both
/// well inside the range.
#[must_use]
pub const fn encode_exit_code(code: u32) -> u64
{
    if code == 0
    {
        EXIT_VOLUNTARY
    }
    else if (code as u64) < EXIT_FAULT_BASE
    {
        code as u64
    }
    else
    {
        EXIT_FAULT_BASE - 1
    }
}

// ── Fault-handler protocol ─────────────────────────────────────────────────────
//
// Stable cross-boundary contract for the kernel → userspace fault redirection
// delivered to a thread's bound fault-handler endpoint (see
// `SYS_THREAD_SET_FAULT_HANDLER` and `docs/fault-handling.md`). The message the
// kernel synthesizes on the faulting thread's behalf carries `FAULT_LABEL`, the
// badge of the bound endpoint cap (of the named one for a redirect), and four
// data words: `[kind, d1, d2, ip]`, with a fifth for a forward or a redirect.

/// Reserved IPC label marking a fault message, which the kernel alone sends:
/// `SYS_IPC_CALL` refuses the label with `InvalidArgument`, so on any endpoint
/// it proves that the message is the kernel's. It does not say whose fault it
/// is, since any holder of a cap to the endpoint can bind its own threads'
/// faults there: the badge does, the derivation badge of the Endpoint cap bound
/// by `SYS_THREAD_SET_FAULT_HANDLER`, or of the cap a [`FAULT_REPLY_REDIRECT`]
/// reply names. It is as derivation-locked as the badge of an ordinary send
/// through that cap; neither a binder nor a redirector can choose it (see
/// `docs/fault-handling.md` § Security). Chosen adjacent to [`IPC_REPLY_TRANSFER_FAILED`] (`u64::MAX`)
/// in the reserved high range.
pub const FAULT_LABEL: u64 = u64::MAX - 1;

/// Fault kind (data word 0): a virtual-memory (page) fault. Data words 1–3 are
/// `[faulting_va, access_flags, faulting_ip]`, where `access_flags` is a mask of
/// the `FAULT_ACCESS_*` bits.
pub const FAULT_KIND_VM: u64 = 0;

/// Fault kind (data word 0): a CPU exception with no kernel resolution (illegal
/// instruction, alignment, breakpoint, …). Data words 1–3 are
/// `[normalized_code, arch_aux_code, faulting_ip]`:
/// - `normalized_code` is an architecture-neutral [`FAULT_EXC_UNKNOWN`]-family
///   class so a handler can dispatch without architecture knowledge.
/// - `arch_aux_code` is the architecture's auxiliary datum for the trap:
///   x86-64 the hardware error code (`0` when the vector has none); RISC-V
///   `stval` (the faulting address for misaligned/access faults, the faulting
///   instruction bits for an illegal instruction).
pub const FAULT_KIND_EXCEPTION: u64 = 1;

/// Fault kind (data word 0): an asynchronous upcall that
/// `SYS_THREAD_POST_UPCALL` posted, delivered through the
/// [`FAULT_CLASS_UPCALL`] binding. Data words 1–3 are
/// `[cookie, point, ip]`:
/// - `cookie` is the poster's word, carried uninterpreted.
/// - `point` is the delivery point: [`UPCALL_POINT_SYSCALL`] or
///   [`UPCALL_POINT_INTERRUPT`].
/// - `ip` is the instruction pointer the thread resumes at.
///
/// The thread is not faulting: it resumes at `ip` (or where the handler wrote
/// its registers) on any reply, and a [`FAULT_REPLY_KILL`] drops the upcall
/// (`docs/fault-handling.md` § Asynchronous Upcalls).
pub const FAULT_KIND_UPCALL: u64 = 2;

/// Upcall delivery point (`FAULT_KIND_UPCALL` data word 2): the return of a
/// syscall of the thread, a blocking syscall that the post interrupted among
/// them. The thread's registers hold that syscall's result, or, at a
/// continued syscall's return, the rest of the call in the argument
/// registers with the instruction pointer naming the syscall instruction, so
/// a handler that resumes the thread resumes the call
/// (core/kernel/docs/syscalls.md § Continued Syscalls); a restartable
/// syscall that re-executes is a delivery point only at its re-execution's
/// return.
pub const UPCALL_POINT_SYSCALL: u64 = 0;

/// Upcall delivery point (`FAULT_KIND_UPCALL` data word 2): the return to user
/// mode from an interrupt that preempted the thread, or from an exception at
/// whose end the kernel preempted it for a higher-priority thread, which only a
/// post with [`UPCALL_ANY_INSTRUCTION`] delivers at.
pub const UPCALL_POINT_INTERRUPT: u64 = 1;

/// `SYS_THREAD_POST_UPCALL` flag: deliver at any return to user mode, an
/// interrupt's as well as a syscall's, so a thread that makes no syscall is
/// reached. Needs [`RIGHTS_THREAD_CONTROL`] beside [`RIGHTS_THREAD_UPCALL`].
pub const UPCALL_ANY_INSTRUCTION: u64 = 1 << 0;

/// `FAULT_KIND_VM` access flag: the access was a read.
pub const FAULT_ACCESS_READ: u64 = 1 << 0;
/// `FAULT_KIND_VM` access flag: the access was a write.
pub const FAULT_ACCESS_WRITE: u64 = 1 << 1;
/// `FAULT_KIND_VM` access flag: the access was an instruction fetch.
pub const FAULT_ACCESS_EXEC: u64 = 1 << 2;
/// `FAULT_KIND_VM` access flag: the page was present (protection violation)
/// rather than not-present. Set only on x86-64, and only for a user-half
/// faulting address (a kernel-half one reports it clear); on RISC-V it is always clear
/// because `scause` does not encode presence, so a handler there must not read
/// a clear bit as not-present (it inspects its own mappings instead).
pub const FAULT_ACCESS_PRESENT: u64 = 1 << 3;

// ── Normalized exception codes (FAULT_KIND_EXCEPTION data word 1) ───────────────
//
// Architecture-neutral classification of a CPU exception, so a handler dispatches
// on the class without architecture knowledge. The raw architectural code/value
// is carried separately in `arch_aux_code` (data word 2). Values not listed are
// reserved; a handler MUST treat an unrecognized code as [`FAULT_EXC_UNKNOWN`].

/// Normalized exception: unclassified — the architecture raised a U-mode
/// exception that maps to no class below. Consult `arch_aux_code` for detail.
pub const FAULT_EXC_UNKNOWN: u64 = 0;
/// Normalized exception: illegal / undefined instruction (x86-64 `#UD`; RISC-V
/// illegal instruction).
pub const FAULT_EXC_ILLEGAL_INSTRUCTION: u64 = 1;
/// Normalized exception: software breakpoint (x86-64 `#BP`; RISC-V `ebreak`).
/// The reported instruction pointer is the hardware's: on x86-64 the
/// instruction after `int3` (`#BP` is a trap), on RISC-V the `ebreak` itself,
/// which a resuming handler steps past (2 bytes for `c.ebreak`, 4 for
/// `ebreak`).
pub const FAULT_EXC_BREAKPOINT: u64 = 2;
/// Normalized exception: debug trap — single-step or hardware breakpoint
/// (x86-64 `#DB`; a single-step reports the next instruction to execute, and
/// [`X86_64_RFLAGS_TF`] requests one). No RISC-V mapping: RISC-V has no
/// user-mode single-step without a debug trigger, which the kernel does not
/// program; a debugger steps a riscv64 thread with a breakpoint planted at the
/// successor instead, which arrives as [`FAULT_EXC_BREAKPOINT`]
/// (`docs/fault-handling.md` § Debugging).
pub const FAULT_EXC_DEBUG: u64 = 3;
/// Normalized exception: integer divide error (x86-64 `#DE`). RISC-V has no
/// hardware divide trap.
pub const FAULT_EXC_DIVIDE: u64 = 4;
/// Normalized exception: arithmetic overflow trap (x86-64 `#OF` / `INTO`).
pub const FAULT_EXC_OVERFLOW: u64 = 5;
/// Normalized exception: bound-range exceeded (x86-64 `#BR`).
pub const FAULT_EXC_BOUND_RANGE: u64 = 6;
/// Normalized exception: misaligned access (x86-64 `#AC`; RISC-V instruction /
/// load / store address-misaligned).
pub const FAULT_EXC_ALIGNMENT: u64 = 7;
/// Normalized exception: physical access fault — the access reached memory the
/// hardware forbids (RISC-V instruction / load / store access fault).
pub const FAULT_EXC_ACCESS: u64 = 8;
/// Normalized exception: protection / segmentation violation (x86-64 `#GP`,
/// `#SS`, `#NP`, `#TS`).
pub const FAULT_EXC_PROTECTION: u64 = 9;
/// Normalized exception: floating-point / SIMD error (x86-64 `#MF` / `#XM`).
pub const FAULT_EXC_FP: u64 = 10;
/// Normalized exception: the thread ran past its run limit ([`SYS_THREAD_SET_RUN_LIMIT`]). Raised
/// by the kernel's timer tick, not by the CPU, on both architectures: `arch_aux_code` is 0, and the
/// instruction pointer is where the thread returns to user mode, except on RISC-V at a syscall's
/// return, where it names the `ecall`, which the kernel steps past on resume unless the handler
/// wrote another `pc`. At a continued syscall's return (core/kernel/docs/syscalls.md § Continued
/// Syscalls) it names the syscall instruction on both architectures, the argument registers holding
/// the rest of the call, which a resume executes again; the kernel does not step past it
/// (`docs/fault-handling.md` § Run-Limit Faults). A handler that resumes the thread gives it a
/// fresh limit.
pub const FAULT_EXC_RUN_LIMIT: u64 = 11;

/// Fault reply label: resume the faulting thread (re-execute the faulting
/// instruction, or the syscall whose user copy faulted, or continue from a
/// handler-modified instruction pointer). The default disposition, which every
/// label other than [`FAULT_REPLY_KILL`], [`FAULT_REPLY_FORWARD`] and
/// [`FAULT_REPLY_REDIRECT`] takes; the kernel ignores its data words and caps.
pub const FAULT_REPLY_RESUME: u64 = 0;

/// Fault reply label: the handler declines, and the fault takes the outcome it
/// has with no handler bound: the kernel kills a thread whose user-mode access
/// faulted, as an unhandled fault, fails a syscall whose user copy faulted
/// with `InvalidAddress`, and drops an upcall, the thread continuing
/// (docs/fault-handling.md § Reply). Data word 0, when
/// the reply carries one, is the handler's decline reason, which the kernel
/// prints uninterpreted in its kill diagnostic; caps and other words are
/// ignored.
pub const FAULT_REPLY_KILL: u64 = 1;

/// Fault reply label: the handler of a [`FAULT_CLASS_VM`] delivery declines
/// and forwards the fault to the thread's [`FAULT_CLASS_EXCEPTION`] handler.
/// The kernel delivers the same fault message there, its data words 0–3
/// unchanged and data word 4 the forwarder's data word 0 (`0` when the reply
/// carries none), and that handler's reply then decides. With no exception
/// handler bound, the forward is a [`FAULT_REPLY_KILL`] reply carrying the
/// forwarder's data word 0 as its decline reason. On a delivery of any other
/// class, and on the fault of a restartable syscall's user copy, which the
/// thread survives, it is a [`FAULT_REPLY_KILL`] reply (docs/fault-handling.md
/// § Reply).
pub const FAULT_REPLY_FORWARD: u64 = 2;

/// Data word of a forwarded fault message ([`FAULT_REPLY_FORWARD`]) that
/// carries the forwarder's data word 0; a delivery that no handler forwarded
/// or redirected carries four data words, and a forwarded one five.
pub const FAULT_FORWARD_REASON_WORD: usize = 4;

/// Fault reply label: the handler hands the fault to another endpoint. The
/// reply carries exactly one capability handle in its cap block, an Endpoint
/// cap of the handler's with any rights, which the kernel resolves in the
/// handler's `CSpace` and does not move. The kernel delivers the same fault
/// message to that endpoint, with that cap's derivation badge, data words 0–3
/// unchanged and data word [`FAULT_REDIRECT_WORD`] the redirector's data word 0
/// (`0` when the reply carries none); the thread stays fault-blocked, and the
/// reply to that delivery then decides, as for any delivery. Valid for a
/// delivery of any class and for the fault of a restartable syscall's user
/// copy, which a resume there restarts. A reply that names no such cap (a cap
/// count other than one, an unreadable cap block, a stale handle, or a cap of
/// another type) fails with that error, and the fault takes the outcome it has
/// with no handler bound (docs/fault-handling.md § Reply).
pub const FAULT_REPLY_REDIRECT: u64 = 3;

/// Data word of a redirected fault message ([`FAULT_REPLY_REDIRECT`]) that
/// carries the redirector's data word 0: the word a forwarded message carries
/// its reason in, so a redirected delivery, like a forwarded one, carries five
/// data words.
pub const FAULT_REDIRECT_WORD: usize = 4;

/// Fault class bit: virtual-memory faults ([`FAULT_KIND_VM`]), the faults of a
/// restartable syscall's user copy among them. A `fault_class_mask` selects
/// classes by these bits (`docs/fault-handling.md` § Fault-Handler Binding).
pub const FAULT_CLASS_VM: u64 = 1 << 0;

/// Fault class bit: every other kernel-unresolvable user exception
/// ([`FAULT_KIND_EXCEPTION`]).
pub const FAULT_CLASS_EXCEPTION: u64 = 1 << 1;

/// Fault class bit: asynchronous upcalls ([`FAULT_KIND_UPCALL`]), posted by
/// `SYS_THREAD_POST_UPCALL`.
pub const FAULT_CLASS_UPCALL: u64 = 1 << 2;

/// `fault_class_mask` value covering every fault class, present and future.
/// `SYS_THREAD_SET_FAULT_HANDLER` accepts it beside any nonzero combination of
/// the class bits; any other mask is refused with `InvalidArgument`.
pub const FAULT_CLASS_ALL: u64 = !0u64;

// ── Register file (SYS_THREAD_READ_REGS / SYS_THREAD_WRITE_REGS) ──────────────
//
// `SYS_THREAD_READ_REGS` reads windows of one image: the architecture's
// general registers, an array of `u64` fields in native byte order, then the
// extended state the `EXT_REGS_*` offsets below describe, which starts at the
// `REGS_*_SIZE` of the architecture. `SYS_THREAD_WRITE_REGS` takes the general
// registers alone. Their size and the offsets userspace edits are fixed here
// per architecture (both are named on every target, so a consumer selects by
// its own target); the kernel asserts its `TrapFrame` against them at compile
// time.

/// `SYS_THREAD_READ_REGS` third return: an address-space hold stopped the
/// thread in user mode.
pub const THREAD_REGS_STOPPED: u64 = 0;
/// `SYS_THREAD_READ_REGS` third return: the thread was blocked in a fault or
/// an upcall delivery, awaiting its handler's reply or queued for its handler's
/// receive, or an address-space hold stopped it inside one.
pub const THREAD_REGS_FAULT: u64 = 1;
/// `SYS_THREAD_READ_REGS` third return: the thread was blocked in a syscall, or
/// an address-space hold stopped it inside one. The frame is the one its
/// syscall entry built; the result registers hold what the thread entered with
/// until the syscall returns, and `SYS_THREAD_WRITE_REGS` refuses the thread.
pub const THREAD_REGS_SYSCALL: u64 = 2;

/// x86-64 register-file size in bytes.
pub const REGS_X86_64_SIZE: usize = 168;
/// Byte offset of the instruction pointer (`rip`) in the x86-64 register file.
pub const REGS_X86_64_IP_OFFSET: usize = 120;
/// Byte offset of the stack pointer (`rsp`) in the x86-64 register file.
pub const REGS_X86_64_SP_OFFSET: usize = 136;
/// Byte offset of the flags register (`rflags`) in the x86-64 register file.
pub const REGS_X86_64_FLAGS_OFFSET: usize = 128;
/// Byte offset of `rax` in the x86-64 register file: the syscall number a
/// `syscall` instruction carries, and the primary result.
pub const REGS_X86_64_RAX_OFFSET: usize = 0;
/// Byte offset of `rdi` in the x86-64 register file: a syscall's first
/// argument.
pub const REGS_X86_64_RDI_OFFSET: usize = 40;
/// Byte offset of `fs_base`, the thread's TLS base, in the x86-64 register
/// file: `SYS_THREAD_READ_REGS` gives it there, and `SYS_THREAD_WRITE_REGS`
/// sets it from there. The user GS base is not thread state: ring 3 cannot change it
/// from 0.
pub const REGS_X86_64_FS_BASE_OFFSET: usize = 160;
/// The x86-64 trap flag in `rflags`. A debugger single-steps a thread in a fault
/// or an upcall delivery by setting it with `SYS_THREAD_WRITE_REGS`: the thread takes `#DB` after
/// each instruction, delivered to its exception handler as
/// [`FAULT_EXC_DEBUG`]. The first `#DB` depends on the thread's return to user
/// mode: through an interrupt or exception return or a first entry (a resume
/// from a user-mode fault or exception, an interrupt-point upcall, or a
/// thread's start with the flag set) it comes after one instruction; through a
/// syscall return (an upcall at the syscall point, or a syscall restarted after
/// a fault of its user copy) it comes at once, before any instruction runs
/// (`docs/fault-handling.md` § Debugging).
pub const X86_64_RFLAGS_TF: u64 = 1 << 8;

/// riscv64 register-file size in bytes.
pub const REGS_RISCV64_SIZE: usize = 280;
/// Byte offset of the instruction pointer (`sepc`) in the riscv64 register file.
pub const REGS_RISCV64_IP_OFFSET: usize = 248;
/// Byte offset of the stack pointer (`sp`, `x2`) in the riscv64 register file.
pub const REGS_RISCV64_SP_OFFSET: usize = 8;
/// Byte offset of `x1` (`ra`) in the riscv64 register file: integer register
/// `xN`, `N` in `1..=31`, sits at this offset plus `(N - 1) * 8` (`x0` is not
/// stored), so [`REGS_RISCV64_SP_OFFSET`] is that of `x2`. A debugger reads a
/// branch's or jump's operands here to compute the successor it single-steps
/// to (`docs/fault-handling.md` § Debugging).
pub const REGS_RISCV64_X1_OFFSET: usize = 0;

// ── Thread memory (SYS_THREAD_READ_MEM / SYS_THREAD_WRITE_MEM) ──────────────

/// Most bytes one `SYS_THREAD_READ_MEM` or `SYS_THREAD_WRITE_MEM` call
/// copies. The kernel stages the bytes in its per-CPU syscall scratch
/// buffer, so the bound is that buffer's size; a debugger loops for a larger
/// range (`docs/limits.md`).
pub const MAX_THREAD_MEM_COPY: usize = 4096;

/// `SYS_THREAD_WRITE_MEM` flag: permit the write to a page the thread's
/// mapping does not make writable, such as its text, for a software
/// breakpoint. The kernel writes through its own mapping of the frame and
/// refuses a frame mapped more than once (another mapping could be another
/// process's view of shared text) or marked as shared text
/// ([`MAP_SHARED_TEXT`]), and refuses a page mapped through a capability
/// carrying neither WRITE nor EXECUTE. Every `SYS_THREAD_WRITE_MEM`, with the flag
/// or without, then makes instruction fetch on every hart see the write
/// (`docs/fault-handling.md` § Debugging).
pub const THREAD_MEM_TEXT: u64 = 1 << 0;

// ── Page enumeration (SYS_THREAD_LIST_PAGES) ─────────────────────────────────

/// One run of `SYS_THREAD_LIST_PAGES`: `pages` mapped 4 KiB pages from
/// `va`, each with the protection `prot` (`PAGE_RUN_*` bits). The kernel
/// writes runs in ascending `va` order and joins adjacent pages of one
/// protection into one run; two runs of one call are never adjacent with the
/// same protection, while the last run of one call and the first of the
/// next may be.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PageRun
{
    /// The first page's virtual address, page-aligned.
    pub va: u64,
    /// Pages in the run, at least 1.
    pub pages: u64,
    /// The protection every page of the run has: `PAGE_RUN_*` bits.
    pub prot: u64,
}

/// [`PageRun::prot`] bit: the thread may load from the pages. Every mapped
/// x86-64 user page is readable. The value is [`MAP_READ`]'s.
pub const PAGE_RUN_READ: u64 = MAP_READ;
/// [`PageRun::prot`] bit: the thread may store to the pages. The value is
/// [`MAP_WRITABLE`]'s.
pub const PAGE_RUN_WRITE: u64 = MAP_WRITABLE;
/// [`PageRun::prot`] bit: the thread may execute from the pages. The value
/// is [`MAP_EXECUTABLE`]'s.
pub const PAGE_RUN_EXECUTE: u64 = MAP_EXECUTABLE;
/// [`PageRun::prot`] bit: `SYS_THREAD_READ_MEM` and `SYS_THREAD_WRITE_MEM`
/// refuse the pages, which are device memory or lie past the top of RAM; a
/// core dump records the run and skips its bytes.
pub const PAGE_RUN_NO_COPY: u64 = 1 << 3;

/// Most runs one `SYS_THREAD_LIST_PAGES` call writes. The kernel builds the
/// runs in its per-CPU syscall scratch buffer, so the bound keeps them within
/// [`MAX_THREAD_MEM_COPY`] bytes (`docs/limits.md`).
pub const MAX_PAGE_RUNS: u64 = 128;

const _: () = assert!(
    core::mem::size_of::<PageRun>() == 24,
    "PageRun is three u64 words with no padding"
);
const _: () = assert!(
    MAX_PAGE_RUNS * core::mem::size_of::<PageRun>() as u64 <= MAX_THREAD_MEM_COPY as u64,
    "a full run buffer fits the kernel's staging bytes"
);

// ── Extended register state (SYS_THREAD_READ_REGS) ──────────────────────────

/// The XCR0 value whose XSAVE area is the x86-64 extended-state image, the part
/// of `SYS_THREAD_READ_REGS`'s image past [`REGS_X86_64_SIZE`]: x87,
/// SSE and AVX. The image is the standard-format XSAVE area for these
/// components: the legacy region at 0, the XSAVE header (`XSTATE_BV` first)
/// at 512, and the upper halves of the YMM registers at 576. A component
/// whose `XSTATE_BV` bit is clear is in its initial state, whatever its
/// bytes hold, apart from `MXCSR` (bytes 24..28), which the image always
/// holds. Bytes 464..512 of the legacy region are not written.
pub const EXT_REGS_X86_64_XCR0: u64 = 0b111;
/// Byte offset of `f0` in the riscv64 extended-state image, the part of
/// `SYS_THREAD_READ_REGS`'s image past [`REGS_RISCV64_SIZE`]: `fN` sits at
/// this offset plus `N * 8`, NaN-boxed when it holds a single.
pub const EXT_REGS_RISCV64_F0_OFFSET: usize = 0;
/// Byte offset of `fcsr` (8 bytes, the CSR zero-extended) in the riscv64
/// extended-state image.
pub const EXT_REGS_RISCV64_FCSR_OFFSET: usize = 256;
/// Byte offset of `vstart` (8 bytes) in the riscv64 extended-state image.
pub const EXT_REGS_RISCV64_VSTART_OFFSET: usize = 264;
/// Byte offset of `vl` (8 bytes) in the riscv64 extended-state image.
pub const EXT_REGS_RISCV64_VL_OFFSET: usize = 272;
/// Byte offset of `vtype` (8 bytes) in the riscv64 extended-state image.
pub const EXT_REGS_RISCV64_VTYPE_OFFSET: usize = 280;
/// Byte offset of `vcsr` (8 bytes) in the riscv64 extended-state image.
pub const EXT_REGS_RISCV64_VCSR_OFFSET: usize = 288;
/// Byte offset of `v0` in the riscv64 extended-state image: `vN` sits at
/// this offset plus `N * vlenb`, `vlenb` being the image's size less this
/// offset, divided by 32.
pub const EXT_REGS_RISCV64_V0_OFFSET: usize = 304;

// ── Accessed-bit harvest (SYS_ASPACE_HARVEST) ────────────────────────────────

/// Most pages one `SYS_ASPACE_HARVEST` call reads. It bounds the kernel's
/// stack bitmap (one bit per page, 512 bytes) and the time the call holds
/// the address space's page-table lock; a pager loops over a larger range
/// (`docs/limits.md`).
pub const MAX_HARVEST_PAGES: u64 = 4096;

/// `SYS_ASPACE_HARVEST` flag: split each large leaf the call clears whose
/// accessed bit is set, so that the next call reads the accessed bit of each
/// of its pages, not the one bit the whole 2 MiB window shares. Every other
/// flag bit is reserved and refused with `InvalidArgument`.
pub const HARVEST_SPLIT: u64 = 1 << 0;

// ── System info ───────────────────────────────────────────────────────────────

/// Pack a dotted `X.Y.Z` version string into the [`KERNEL_VERSION`] layout.
///
/// Reads the three leading numeric components, stopping at the first byte that
/// is neither a digit nor a `.`, so any semver pre-release/build suffix is
/// ignored. A component too large for a `u64` saturates. `const` so the value
/// is fixed at compile time.
const fn pack_project_version(s: &str) -> u64
{
    let (mut major, mut minor, mut patch) = (0u64, 0u64, 0u64);
    let mut part = 0u8;
    let mut rest = s.as_bytes();
    while let [byte, tail @ ..] = rest
    {
        let field = match part
        {
            0 => &mut major,
            1 => &mut minor,
            2 => &mut patch,
            _ => break,
        };
        match *byte
        {
            d @ b'0'..=b'9' =>
            {
                // `d` is an ASCII digit, so the subtraction cannot wrap.
                let digit = d.wrapping_sub(b'0') as u64;
                *field = field.saturating_mul(10).saturating_add(digit);
            }
            b'.' => part = part.saturating_add(1),
            _ => break,
        }
        rest = tail;
    }
    (major << 32) | (minor << 16) | patch
}

/// Kernel version packed as a single `u64`.
///
/// Layout: `(major as u64) << 32 | (minor as u64) << 16 | (patch as u64)`.
/// Userspace extracts components with:
/// ```text
/// major = version >> 32
/// minor = (version >> 16) & 0xFFFF
/// patch = version & 0xFFFF
/// ```
///
/// The value is the Seraph project version, parsed from `CARGO_PKG_VERSION`
/// (the workspace `version`) at compile time: kernel version and project
/// version are one number, governed by the project-version semantics in
/// `docs/conventions.md`. Syscall-ABI compatibility is not expressed here; it
/// is tracked per protocol by the dedicated `*_VERSION` constants in the
/// `abi/` crates. The 32/16/16 field widths are an encoding artefact of
/// fitting one return register and bound no capacity: version components stay
/// far below 2^16.
pub const KERNEL_VERSION: u64 = pack_project_version(env!("CARGO_PKG_VERSION"));

/// Discriminant for `SYS_SYSTEM_INFO` queries.
///
/// Each variant returns a single `u64` in the primary return register.
/// No buffer is required.
#[repr(u64)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SystemInfoType
{
    /// Kernel version packed as `(major << 32) | (minor << 16) | patch`.
    /// See [`KERNEL_VERSION`] for the current value and encoding details.
    KernelVersion = 0,
    /// Number of logical CPUs initialised at boot.
    CpuCount = 1,
    // Discriminants 2 and 3 are reserved and MUST NOT be reused; these values
    // are a stable wire contract.
    /// Size of a physical page in bytes (always 4096 on supported platforms).
    PageSize = 4,
    /// Boot protocol version used by the bootloader.
    /// Userspace can use this to interpret fields in the boot info struct.
    BootProtocolVersion = 5,
    /// Microseconds elapsed since kernel timer initialisation, on the
    /// monotonic clock, which stops across a system sleep.
    /// Returns 0 if the timer has not been initialised yet.
    ElapsedUs = 6,
    /// Index of the CPU on which the calling thread is currently executing.
    /// Useful for diagnostics and for verifying affinity / migration
    /// behaviour from userspace.
    CurrentCpu = 7,
    /// Exclusive top of the user half of the caller's address space: the
    /// first virtual address a mapping syscall refuses. A fixed value per
    /// architecture and boot paging mode (`(1 << 47) - 4096` or
    /// `(1 << 56) - 4096` on x86-64 at 4- or 5-level paging, whose top user
    /// page is unmappable; `1 << 38`, `1 << 47`, or `1 << 56` under riscv64
    /// Sv39, Sv48, or Sv57), so a process sizes the zones it places itself to
    /// its address space.
    UserVaTop = 8,
    /// Deepest use, in bytes, of the kernel stack class named in arg1
    /// (`STACK_CLASS_IDLE`, `STACK_CLASS_THREAD`, or `STACK_CLASS_HANDOFF`),
    /// measured from the paint the stack was filled with at allocation. A
    /// diagnostic: the handoff class returns `NotSupported` when the kernel
    /// could not locate the stack, and an unknown class returns
    /// `InvalidArgument`. The classes and what each counts are in
    /// core/kernel/docs/syscalls.md § `SYS_SYSTEM_INFO`.
    StackHighWater = 9,
    /// Raw retype debit of one `Thread`, in bytes: one guard page, the kernel
    /// stack, one page holding the object wrapper and the thread control
    /// block, the extended-state (FPU, SIMD, vector) save area, and, when the
    /// kernel runs on shadow stacks, the thread's shadow-stack page, all
    /// page-granular. The guard page is the caller's memory and unusable
    /// while the thread exists: the kernel unmaps it below the stack so an
    /// overflow faults. The save area's size is the boot CPU's (on x86-64 the
    /// XSAVE size of the enabled components, on riscv64 `304 + 32 * vlenb`,
    /// each rounded up to whole pages), so it is fixed for a boot but not
    /// across machines. A process sizes the Memory cap it retypes a thread
    /// from with it.
    ThreadRetypeBytes = 10,
    /// Number of `CSpace` ids in use system-wide: the kernel's `CSpace`
    /// registry ids allocated and not yet returned by a `CSpace` teardown, the
    /// root `CSpace`'s included. A diagnostic count, readable by any process
    /// with no capability; ktest reads it to check that a teardown returns its
    /// id (core/kernel/docs/syscalls.md § `SYS_SYSTEM_INFO`).
    LiveCSpaceCount = 11,
    /// Number of instruction-fetch synchronisations the kernel has issued
    /// since boot, one per call, not per page: one at boot for init's image,
    /// one for each `SYS_MEM_MAP` that asks for an executable mapping and
    /// each `SYS_MEM_PROTECT` to executable (counted once the call reaches
    /// the synchronisation, before it maps or protects, so a call that then
    /// fails is counted too), and one for each `SYS_THREAD_WRITE_MEM` that
    /// writes. On RISC-V each is a local `fence.i`, a data fence and then SBI
    /// `remote_fence_i` on every hart; on x86-64, whose instruction fetch is
    /// coherent with stores, each is counted and does nothing. A diagnostic
    /// count, readable by any process with no capability; ktest reads it to
    /// check that each such path synchronises (core/kernel/docs/syscalls.md
    /// § `SYS_SYSTEM_INFO`).
    InstructionCacheSyncs = 12,
    /// One word of the x86-64 transient-execution mitigation state, the view
    /// named in arg1 (`SPECULATION_VIEW_*`): the inputs the kernel selected
    /// the user-to-kernel controls from (`SPECULATION_INPUT_*`), the controls
    /// it selected at boot (`SPECULATION_CONTROL_*`), or the controls in
    /// effect on the calling CPU (`SPECULATION_CONTROL_*`), read from its
    /// MSRs and from the flags the kernel's entry and exit code test. Each word
    /// is derived from the boot CPU's CPUID, its `IA32_ARCH_CAPABILITIES`,
    /// and on an AMD Family 19h part whether `IA32_PRED_CMD` accepts `SBPB`,
    /// which name the CPU's vulnerabilities and configuration, not a kernel
    /// secret, and from the inputs a kernel built to force its return
    /// mitigations forces. ktest reads
    /// it to check that every CPU runs the controls the boot CPU's table
    /// selects (core/kernel/docs/transient-execution.md § Controls).
    /// `NotSupported` on riscv64, which defines no enumeration of the
    /// classes; `InvalidArgument` for an unknown view.
    SpeculationControls = 13,
    /// The CPU after the one named in arg1 among the logical CPUs of its core,
    /// in ascending index order, wrapping: arg1 itself when its core runs no
    /// other CPU. Following it from any CPU back to that CPU visits its SMT
    /// siblings, the CPUs that share the core's execution resources. A fact of
    /// the machine's topology, the same for every caller, readable by any
    /// process with no capability; ktest reads it to check the rings against
    /// the topology each CPU reports (core/kernel/docs/scheduler.md § SMT
    /// Awareness). On riscv64 every hart is its own core. `InvalidArgument`
    /// for an index at or past `CpuCount`.
    SmtSibling = 14,
    /// Number of times the idle thread of the CPU the call runs on has halted
    /// that CPU since the calling thread's previous `IdleHalts` call, when
    /// that call ran on the same CPU: one per stretch in which the CPU found
    /// no thread to run, and one more for each interrupt or wake that ends a
    /// halt, or monitored wait, and leaves it with none. A wait that returns
    /// with neither, as `mwait` and `wrs.nto` may, is taken again as the same
    /// halt. Each call marks its CPU and that CPU's count in the calling
    /// thread, so a thread reads only the halts between two of its own calls
    /// on one CPU, never a count since boot. `InvalidState`
    /// when the thread has made no call, or made its previous one on another
    /// CPU: that call marks its CPU too, and the next call there answers.
    /// Takes no argument, and answers for no other CPU. A diagnostic,
    /// readable by any process with no capability; a benchmark pinned to one
    /// CPU calls it before its first timed sample and after its last, so that
    /// its result line shows whether a timed window waited with the CPU idle
    /// (shared/bench/README.md § Idle halts; core/kernel/docs/syscalls.md
    /// § `SYS_SYSTEM_INFO`).
    IdleHalts = 15,
    /// Raw retype debit of one `Endpoint`, in bytes: the 32-byte object
    /// wrapper, the endpoint's 56-byte state, and the slot hints of the CPUs'
    /// parked-receiver tables, two bits for each CPU of the boot, so fixed for
    /// a boot but not across machines. The kernel rounds the debit up to its
    /// size class (128 bytes up to 160 CPUs, 512 up to 1696, whole pages
    /// above). A process sizes the Memory cap it retypes an endpoint from with
    /// it.
    EndpointRetypeBytes = 16,
    /// One word of the `schedule()` stage breakdown of a kernel built with its
    /// `sched-stages` feature, the word arg1 names: a stage's cycles summed
    /// over the context switches made on the collecting CPU (`SCHED_STAGE_*`),
    /// the number of switches those sums cover (`SCHED_STAGES_SWITCHES`,
    /// `SCHED_STAGES_RESUMES`), or, for `SCHED_STAGES_ARM`, a reset that
    /// zeroes every sum and count and makes the calling CPU the collecting CPU,
    /// returning 0; no CPU collects before the first reset. The cycles are the
    /// cycle counter's (`rdtsc` on x86-64, `cycle` on riscv64), the counter
    /// the benchmarks read. A measurement aid for a benchmark pinned to one
    /// CPU (core/kernel/docs/scheduler.md § Stage Breakdown): a
    /// kernel built without the feature answers `InvalidArgument`, as it does
    /// for an unknown word.
    SchedStages = 17,
    /// Number of NUMA nodes, at least 1. Nodes are numbered densely from 0 in
    /// the ascending order of the firmware's own numbering (the ACPI SRAT's
    /// proximity domains, the device tree's `numa-node-id`s), and each holds
    /// a CPU or RAM. A machine whose firmware names no topology, or names one
    /// the kernel refuses as malformed, is one node 0 holding every CPU and
    /// all RAM. A fact of the machine's topology, the same for every caller,
    /// readable by any process with no capability
    /// (core/kernel/docs/syscalls.md § `SYS_SYSTEM_INFO`).
    NodeCount = 18,
    /// The NUMA node of the CPU named in arg1, below `NodeCount`. A CPU the
    /// firmware gives no node is on node 0. `InvalidArgument` for an index
    /// at or past `CpuCount`.
    CpuNode = 19,
    /// The relative distance from the NUMA node named in arg1 to the one named
    /// in arg2, on the scale of the ACPI SLIT: 10 from a node to itself, more
    /// between two, larger for farther. Without firmware distances, 20
    /// between two distinct nodes. `InvalidArgument` for a node at or past
    /// `NodeCount`.
    NodeDistance = 20,
    /// Number of ticks of the timer of the CPU the call runs on that found a
    /// fair thread other than that CPU's idle thread running there since the
    /// calling thread's previous `FairTicks` call, when that call ran on the
    /// same CPU: the CPU's fair clock, the unit in which the scheduler bounds
    /// the wait of a fair thread linked at the tail of its queue
    /// (core/kernel/docs/scheduler.md § Run Queue Structure, "The due
    /// point"). A tick that finds a strict-priority thread or the idle thread
    /// running is not counted. Each call marks its CPU and that CPU's count in
    /// the calling thread, so a thread reads only the ticks between two of its
    /// own calls on one CPU, never a count since boot. `InvalidState` when
    /// the thread has made no call, or made its previous one on another CPU:
    /// that call marks its CPU too, and the next call there answers. Takes no
    /// argument, and answers for no other CPU. A diagnostic, readable by any
    /// process with no capability; ktest's `fair_wake_behind_callers` reads
    /// it across each round of a sleeper pinned to one CPU to judge the
    /// round's wait in the scheduler's own unit
    /// (core/kernel/docs/syscalls.md § `SYS_SYSTEM_INFO`).
    FairTicks = 21,
    /// One word of the late-tick record of the CPU the call runs on, the word
    /// arg1 names (`LATE_TICKS_NEXT`, `LATE_TICKS_SPAN`, `LATE_TICKS_LOST`),
    /// read through the calling thread's cursor on that CPU. The record holds
    /// each tick of that CPU's timer that came a whole tick period or more past
    /// its deadline, or whose place a dispatch on an idle CPU took that late:
    /// the deadline in microseconds on the `ElapsedUs` clock, the tick's
    /// lateness in microseconds, and the part of the lateness that was the
    /// host's (a hold of the vCPU, or firmware time on bare metal), which
    /// includes no time the kernel ran with interrupts masked beyond the
    /// handler of an NMI or SSE event taken in the idle halt. Which ticks it
    /// holds and how it divides their lateness are the timer's
    /// (core/kernel/docs/scheduler.md § Late Ticks). A thread's first call on a
    /// CPU, whatever the word, and a call after its cursor was set on another
    /// CPU set the cursor at that CPU's next record and return `InvalidState`,
    /// so a thread reads only the records written after its first call there,
    /// never a record since boot. Answers for no other CPU. A diagnostic,
    /// readable by any process with no capability, with which a test pinned to
    /// a CPU tells a host hold of that vCPU from a delay the guest caused
    /// (core/kernel/docs/syscalls.md § `SYS_SYSTEM_INFO`). `InvalidArgument`
    /// for an unknown word.
    LateTicks = 22,
    /// Stop (`CPU_STOP_STOP`) or start again (`CPU_STOP_START`), as arg1 says, the
    /// application processor arg2 names, for a caller whose `SchedControl`
    /// capability arg3 covers `[PRIORITY_MIN, PRIORITY_MAX]`; returns 0 once the
    /// CPU has halted, or is online again. A test entry, which only a kernel
    /// built with debug assertions answers: a release kernel returns
    /// `InvalidArgument` whatever the arguments. It is the only way to leave one
    /// CPU stopped while others run, and the threads that CPU queues, that are
    /// pinned to it, or whose deadline is on its sleep list wait until it starts
    /// again (core/kernel/docs/syscalls.md § `SYS_SYSTEM_INFO`).
    CpuStop = 23,
    /// The `ElapsedUs` value at which the monotonic clock went on after the last
    /// system sleep; 0 when the machine has not slept since boot. The clock stands
    /// during a sleep, so what a holder worked out at an earlier uptime from it and
    /// a clock that runs on, a wall-time offset, no longer holds when this is at or
    /// past that uptime.
    WokeAtUs = 24,
}

/// `SystemInfoType::CpuStop` word: stop the CPU.
pub const CPU_STOP_STOP: u64 = 1;
/// `SystemInfoType::CpuStop` word: start the stopped CPU again.
pub const CPU_STOP_START: u64 = 2;

/// `SystemInfoType::LateTicks` word: move the calling thread's cursor to the
/// next record and return its deadline, in microseconds on the `ElapsedUs`
/// clock, never 0; 0 when no record follows the cursor. Records the ring
/// overwrote before the cursor reached them are skipped and counted
/// (`LATE_TICKS_LOST`).
pub const LATE_TICKS_NEXT: u64 = 0;
/// `SystemInfoType::LateTicks` word: the record `LATE_TICKS_NEXT` last
/// returned, as `(late_us << 32) | host_us`: the tick's lateness and the
/// host's part of it, in microseconds, each saturating at `i32::MAX` (about
/// 35.8 minutes), so the word is never negative, with `host_us` at most
/// `late_us`. `InvalidState` when that call returned no
/// record, or the ring has overwritten the record since.
pub const LATE_TICKS_SPAN: u64 = 1;
/// `SystemInfoType::LateTicks` word: the records the ring overwrote before
/// the calling thread's cursor reached them, since the cursor was set on this
/// CPU.
pub const LATE_TICKS_LOST: u64 = 2;

/// `SystemInfoType::SchedStages` word: from `schedule()`'s entry until it
/// holds the outgoing thread's `sched_lock` and its CPU's run-queue lock.
pub const SCHED_STAGE_LOCK: u64 = 0;
/// `SystemInfoType::SchedStages` word: requeueing the outgoing thread and
/// choosing the next.
pub const SCHED_STAGE_PICK: u64 = 1;
/// `SystemInfoType::SchedStages` word: claiming the next thread as current
/// and releasing both locks.
pub const SCHED_STAGE_RELEASE: u64 = 2;
/// `SystemInfoType::SchedStages` word: taking the next thread's
/// `sched_lock` and marking it `Running`.
pub const SCHED_STAGE_FLIP: u64 = 3;
/// `SystemInfoType::SchedStages` word: loading the next thread's I/O
/// permission bitmap (x86-64; nothing on riscv64).
pub const SCHED_STAGE_IOPB: u64 = 4;
/// `SystemInfoType::SchedStages` word: releasing the next thread's
/// `sched_lock`, setting the trap stack and the stack-guard flush.
pub const SCHED_STAGE_GUARD: u64 = 5;
/// `SystemInfoType::SchedStages` word: the address-space switch.
pub const SCHED_STAGE_ASPACE: u64 = 6;
/// `SystemInfoType::SchedStages` word: the extended-state save, the wait for
/// the next thread's saved registers, the run-limit check and the
/// extended-state restore.
pub const SCHED_STAGE_FPU: u64 = 7;
/// `SystemInfoType::SchedStages` word: the register switch, from the call of
/// `switch()` until the incoming thread resumes in `schedule()`.
pub const SCHED_STAGE_SWITCH: u64 = 8;
/// Number of `SCHED_STAGE_*` words: the stages run from `SCHED_STAGE_LOCK`
/// to `SCHED_STAGE_SWITCH` in this order.
pub const SCHED_STAGE_COUNT: u64 = 9;
/// `SystemInfoType::SchedStages` word: the switches whose stages
/// `SCHED_STAGE_LOCK` to `SCHED_STAGE_FPU` the sums cover.
pub const SCHED_STAGES_SWITCHES: u64 = 9;
/// `SystemInfoType::SchedStages` word: the switches whose
/// `SCHED_STAGE_SWITCH` the sum covers, those whose incoming thread resumed
/// inside `schedule()` (a thread's first run starts elsewhere).
pub const SCHED_STAGES_RESUMES: u64 = 10;
/// `SystemInfoType::SchedStages` word: zero every sum and count and collect
/// on the calling CPU.
pub const SCHED_STAGES_ARM: u64 = 11;

/// `SystemInfoType::SpeculationControls` view: the selection's inputs, a
/// `SPECULATION_INPUT_*` set.
pub const SPECULATION_VIEW_INPUTS: u64 = 0;
/// `SystemInfoType::SpeculationControls` view: the controls selected at
/// boot, a `SPECULATION_CONTROL_*` set.
pub const SPECULATION_VIEW_SELECTED: u64 = 1;
/// `SystemInfoType::SpeculationControls` view: the controls in effect on the
/// calling CPU, a `SPECULATION_CONTROL_*` set.
pub const SPECULATION_VIEW_IN_EFFECT: u64 = 2;

/// Input: the table gives Spectre v2 (branch target injection) kernel action.
pub const SPECULATION_INPUT_SPECTRE_V2: u64 = 1 << 0;
/// Input: the table gives branch history injection kernel action.
pub const SPECULATION_INPUT_BHI: u64 = 1 << 1;
/// Input: the table gives microarchitectural data sampling kernel action.
pub const SPECULATION_INPUT_MDS: u64 = 1 << 2;
/// Input: the table gives TSX asynchronous abort kernel action.
pub const SPECULATION_INPUT_TAA: u64 = 1 << 3;
/// Input: the table gives MMIO stale data kernel action.
pub const SPECULATION_INPUT_MMIO: u64 = 1 << 4;
/// Input: the table gives register file data sampling kernel action.
pub const SPECULATION_INPUT_RFDS: u64 = 1 << 5;
/// Input: the table gives transient scheduler attacks kernel action.
pub const SPECULATION_INPUT_TSA: u64 = 1 << 6;
/// Input: a `RET` that finds the return stack buffer empty may be predicted
/// by an alternate predictor.
pub const SPECULATION_INPUT_RSB_ALTERNATE: u64 = 1 << 7;
/// Input: an IBPB leaves the return stack buffer's entries usable.
pub const SPECULATION_INPUT_IBPB_LEAVES_RSB: u64 = 1 << 8;
/// Input: the CPU enumerates enhanced IBRS (`IA32_ARCH_CAPABILITIES.IBRS_ALL`).
pub const SPECULATION_INPUT_IBRS_ALL: u64 = 1 << 9;
/// Input: the CPU is an AMD part that enumerates Automatic IBRS.
pub const SPECULATION_INPUT_AUTO_IBRS: u64 = 1 << 10;
/// Input: the CPU implements `IA32_SPEC_CTRL.BHI_DIS_S` (`BHI_CTRL`).
pub const SPECULATION_INPUT_BHI_CTRL: u64 = 1 << 11;
/// Input: the CPU implements the data-operand-independent timing mode control
/// (`IA32_ARCH_CAPABILITIES.DOITM`).
pub const SPECULATION_INPUT_DOITM: u64 = 1 << 12;
/// Input: the table gives Retbleed (returns predicted by an alternate predictor,
/// or of the wrong branch type) kernel action.
pub const SPECULATION_INPUT_RETBLEED: u64 = 1 << 13;
/// Input: the table gives speculative return stack overflow kernel action.
pub const SPECULATION_INPUT_SRSO: u64 = 1 << 14;
/// Input: the CPU is an Intel part that implements `IA32_SPEC_CTRL.IBRS`
/// (`CPUID.(EAX=07H,ECX=0):EDX[26]`).
pub const SPECULATION_INPUT_IBRS: u64 = 1 << 15;
/// Input: the CPU implements `IA32_PRED_CMD.IBPB` (`CPUID Fn8000_0008 EBX[12]`
/// or `CPUID.(EAX=07H,ECX=0):EDX[26]`).
pub const SPECULATION_INPUT_IBPB: u64 = 1 << 16;
/// Input: the CPU implements `IA32_SPEC_CTRL.STIBP` (`CPUID Fn8000_0008
/// EBX[15]` or `CPUID.(EAX=07H,ECX=0):EDX[27]`).
pub const SPECULATION_INPUT_STIBP: u64 = 1 << 17;
/// Input: an IBPB leaves the branch type predictions that branch type
/// confusion and speculative return stack overflow use.
pub const SPECULATION_INPUT_IBPB_LEAVES_BRTYPE: u64 = 1 << 18;
/// Input: the boot CPU's core runs more than one thread (SMT is on).
pub const SPECULATION_INPUT_SMT: u64 = 1 << 19;

/// Control: enhanced IBRS, `IA32_SPEC_CTRL.IBRS` set on every CPU.
pub const SPECULATION_CONTROL_EIBRS: u64 = 1 << 0;
/// Control: Automatic IBRS, `EFER.AIBRSE` set on every CPU.
pub const SPECULATION_CONTROL_AUTO_IBRS: u64 = 1 << 1;
/// Control: the kernel's indirect branches take the retpoline sequence.
pub const SPECULATION_CONTROL_RETPOLINE: u64 = 1 << 2;
/// Control: `IA32_SPEC_CTRL.BHI_DIS_S` set on every CPU.
pub const SPECULATION_CONTROL_BHI_DIS_S: u64 = 1 << 3;
/// Control: the branch history clearing sequence on every entry from user mode.
pub const SPECULATION_CONTROL_BHB_CLEAR: u64 = 1 << 4;
/// Control: `VERW` before every return to user mode.
pub const SPECULATION_CONTROL_VERW_EXIT: u64 = 1 << 5;
/// Control: `VERW` before the idle loop halts.
pub const SPECULATION_CONTROL_VERW_IDLE: u64 = 1 << 6;
/// Control: the return stack buffer is filled on every context switch.
pub const SPECULATION_CONTROL_RSB_FILL_SWITCH: u64 = 1 << 7;
/// Control: the return stack buffer is filled after every IBPB on entry.
pub const SPECULATION_CONTROL_RSB_FILL_IBPB: u64 = 1 << 8;
/// Control: `IA32_UARCH_MISC_CTL.DOITM` set on every CPU.
pub const SPECULATION_CONTROL_DOITM: u64 = 1 << 9;
/// Control: `IA32_SPEC_CTRL.IBRS` set on every entry from user mode and cleared
/// on every return to it.
pub const SPECULATION_CONTROL_IBRS_ENTRY: u64 = 1 << 10;
/// Control: an IBPB (`IA32_PRED_CMD.IBPB`) on every entry from user mode.
pub const SPECULATION_CONTROL_IBPB_ENTRY: u64 = 1 << 11;
/// Control: `IA32_SPEC_CTRL.STIBP` set on every CPU.
pub const SPECULATION_CONTROL_STIBP: u64 = 1 << 12;

/// Every `SPECULATION_INPUT_*` bit; no inputs word carries another.
pub const SPECULATION_INPUT_ALL: u64 = (SPECULATION_INPUT_SMT << 1) - 1;
/// Every `SPECULATION_CONTROL_*` bit; no controls word carries another.
pub const SPECULATION_CONTROL_ALL: u64 = (SPECULATION_CONTROL_STIBP << 1) - 1;

/// `SystemInfoType::StackHighWater` class: the per-CPU idle stacks.
pub const STACK_CLASS_IDLE: u64 = 0;
/// `SystemInfoType::StackHighWater` class: thread kernel stacks.
pub const STACK_CLASS_THREAD: u64 = 1;
/// `SystemInfoType::StackHighWater` class: the bootloader's handoff stack.
pub const STACK_CLASS_HANDOFF: u64 = 2;

#[cfg(test)]
mod tests
{
    use super::*;

    // Defects guarded: a packing that lets the timeout leak into the data
    // count (a timed call then sends a wrong word count), one that drops
    // timeout bits, or an untimed call whose arg2 is not its bare count.
    #[test]
    fn ipc_call_count_arg_round_trips_count_and_timeout()
    {
        assert_eq!(ipc_call_count_arg(7, 0), 7, "untimed arg2 is the count");
        for (count, timeout) in [
            (0, 1),
            (64, 5000),
            (0xFFFF_FFFF, u32::MAX),
            (3, 0x8000_0000),
        ]
        {
            let arg = ipc_call_count_arg(count, timeout);
            assert_eq!(ipc_call_data_count(arg), count);
            assert_eq!(ipc_call_timeout_ms(arg), timeout);
        }
        let wide = ipc_call_count_arg(0x1_0000_0005, 9);
        assert_eq!(ipc_call_data_count(wide), 5, "count cut to 32 bits");
        assert_eq!(
            ipc_call_timeout_ms(wide),
            9,
            "count bits never reach the timeout"
        );
    }

    // Defects guarded: a packing that lets the capability count leak into the
    // data count (a reply then sends a wrong word count, or moves caps it never
    // named), one that drops bits of either count, or a capless reply whose
    // arg2 is not its bare data count.
    #[test]
    fn ipc_reply_recv_count_arg_round_trips_both_counts()
    {
        assert_eq!(
            ipc_reply_recv_count_arg(7, 0),
            7,
            "capless arg2 is the count"
        );
        for (data, caps) in [
            (0, 1),
            (64, 4),
            (0xFFFF_FFFF, 0xFFFF_FFFF),
            (3, 0x8000_0000),
        ]
        {
            let arg = ipc_reply_recv_count_arg(data, caps);
            assert_eq!(ipc_reply_recv_data_count(arg), data);
            assert_eq!(ipc_reply_recv_cap_count(arg), caps);
        }
        let wide = ipc_reply_recv_count_arg(0x1_0000_0005, 0x2_0000_0002);
        assert_eq!(
            ipc_reply_recv_data_count(wide),
            5,
            "data count cut to 32 bits"
        );
        assert_eq!(
            ipc_reply_recv_cap_count(wide),
            2,
            "cap count cut to 32 bits"
        );
    }

    // Defects guarded: a delivered count word whose capability count leaks
    // into the data count (a capless reader then sees extra words), one that
    // drops either count at its largest value, or a capless delivery whose
    // word is not its bare data count.
    #[test]
    fn ipc_delivered_counts_round_trip_both_counts()
    {
        assert_eq!(
            ipc_delivered_counts(6, 0),
            6,
            "a capless word is the bare count"
        );
        for (data, caps) in [
            (0, 0),
            (0, MSG_CAP_SLOTS_MAX as u64),
            (MSG_REGS_DATA_MAX as u64, 1),
            (MSG_DATA_WORDS_MAX as u64, MSG_CAP_SLOTS_MAX as u64),
        ]
        {
            let counts = ipc_delivered_counts(data, caps);
            assert_eq!(ipc_delivered_data_count(counts), data);
            assert_eq!(ipc_delivered_cap_count(counts), caps);
        }
        assert_eq!(
            ipc_delivered_counts(0x1FF, 0x102),
            0x2FF,
            "each count is cut to its field"
        );
    }

    // Defects guarded: an address space ended by a clean exit (reason `0`)
    // read back as one that has not ended, or a reason cut or widened by the
    // flag.
    #[test]
    fn an_aspace_end_answer_tells_a_clean_exit_from_no_end()
    {
        assert_eq!(aspace_end_reason(0), None, "a running space has not ended");
        assert_eq!(aspace_end_reason(ASPACE_ENDED), Some(EXIT_VOLUNTARY));
        for reason in [1, EXIT_FAULT_BASE - 1, EXIT_FAULT_BASE + 14, EXIT_KILLED]
        {
            assert_eq!(aspace_end_reason(ASPACE_ENDED | reason), Some(reason));
        }
    }

    // Defects guarded: a version parse that drops a component, reads past the
    // patch number, or keeps a pre-release suffix's digits.
    #[test]
    fn a_dotted_version_packs_its_three_leading_components()
    {
        assert_eq!(pack_project_version("1.2.3"), (1 << 32) | (2 << 16) | 3);
        assert_eq!(pack_project_version("0.1.4-rc.7"), (1 << 16) | 4);
        assert_eq!(
            pack_project_version("10.20.30.40"),
            (0xa << 32) | (0x14 << 16) | 0x1e
        );
        assert_eq!(pack_project_version(""), 0);
    }

    // The defect caught: a component past `u64::MAX` that wraps to a small
    // value instead of saturating.
    #[test]
    fn a_version_component_past_u64_saturates()
    {
        assert_eq!(pack_project_version("0.0.99999999999999999999"), u64::MAX);
    }

    // Defects guarded: a retype debit that drifts from the kernel's (pinned
    // there by const assertions at these capacities), and one that wraps to a
    // small, fundable debit for a capacity past the kernel's bound.
    #[test]
    fn retype_debits_match_their_layouts_and_saturate_past_u64()
    {
        assert_eq!(wait_set_retype_bytes(1), 24 + 40 + 24 + 8);
        assert_eq!(wait_set_retype_bytes(4), 24 + 40 + 4 * 24 + 16);
        assert_eq!(event_queue_retype_bytes(1, 1), 24 + 64 + 2 * 16 + 40);
        assert_eq!(wait_set_retype_bytes(u64::MAX / 24 + 1), u64::MAX);
        assert_eq!(event_queue_retype_bytes(u64::MAX, 0), u64::MAX);
        assert_eq!(event_queue_retype_bytes(1, u64::MAX / 40 + 1), u64::MAX);
    }

    // The defect caught: a top-up whose slot count overflows to a small one.
    #[test]
    fn a_cspace_top_up_for_an_impossible_slot_count_does_not_wrap()
    {
        assert_eq!(
            cspace_topup_pages(0, PAGE_SIZE, u64::MAX),
            u64::MAX.div_ceil(CSPACE_SLOTS_PER_PAGE) + 1
        );
    }

    // The defect caught: a top-up that leaves the body arena no page after
    // the slots it funds (a split then fails while slot headroom looked
    // ample), or one that donates when nothing is short.
    #[test]
    fn a_cspace_top_up_keeps_a_page_for_the_arena_beyond_the_slots()
    {
        let p = PAGE_SIZE;
        let s = CSPACE_SLOTS_PER_PAGE;
        assert_eq!(cspace_topup_pages(256 + s, p, 256), 0, "nothing short");
        assert_eq!(
            cspace_topup_pages(1000, 0, 256),
            2,
            "slots on pages, no budget"
        );
        assert_eq!(
            cspace_topup_pages(256, p, 256),
            2,
            "no page beyond the slots"
        );
        assert_eq!(
            cspace_topup_pages(0, 0, 256),
            7,
            "ceil((256 + 56) / 56) + 1"
        );
        assert_eq!(cspace_topup_pages(256 + s - 1, p, 256), 2);
    }

    // The defect caught: free slots of pages in use counted as room for the
    // body arena, so an operation of several arena pages finds no page for the
    // second.
    #[test]
    fn a_cspace_top_up_holds_the_pages_of_its_bodies_as_budget()
    {
        let p = PAGE_SIZE;
        let s = CSPACE_SLOTS_PER_PAGE;
        let b = CSPACE_BODIES_PER_PAGE;
        assert_eq!(
            cspace_topup_pages_for(10_000, p, 256, 4 * b + 1),
            5,
            "ample slots, four arena pages short"
        );
        assert_eq!(cspace_topup_pages_for(10_000, 5 * p, 256, 4 * b + 1), 0);
        assert_eq!(
            cspace_topup_pages_for(256 + 5 * s - 1, 5 * p, 256, 4 * b + 1),
            2,
            "the slots would take one of the arena's pages"
        );
        assert_eq!(
            cspace_topup_pages_for(256 + 5 * s, 5 * p, 256, 4 * b + 1),
            0
        );
        for bodies in [0, 1, b]
        {
            assert_eq!(cspace_topup_pages_for(256 + s, p, 256, bodies), 0);
            assert_eq!(cspace_topup_pages_for(1000, 0, 256, bodies), 2);
        }
        assert_eq!(
            cspace_topup_pages_for(0, 0, u64::MAX, u64::MAX),
            u64::MAX.div_ceil(b) + 1
        );
    }

    // Defects guarded: an encode or decode that drops index or generation bits
    // (a 32-bit truncation anywhere names the gen-0 handle of the index), a
    // generation that reaches bit 63 (a kernel-issued handle then reads as an
    // error code), and a gen-0 handle that differs from its bare index.
    #[test]
    fn cap_handle_round_trips_full_index_and_generation_ranges()
    {
        for &index in &[0u32, 1, 255, 70_000, 3_677_183, u32::MAX]
        {
            for &generation in &[0u32, 1, 255, 256, 1 << 24, CAP_GEN_MASK]
            {
                let h = cap_handle_encode(index, generation);
                assert_eq!(cap_handle_index(h), index);
                assert_eq!(cap_handle_gen(h), generation);
                assert_eq!(h >> 63, 0, "bit 63 set in {h:#x}");
            }
        }
        assert_eq!(cap_handle_encode(7, 0), 7);
        // The generation wraps at 1 << CAP_GEN_BITS.
        assert_eq!(cap_handle_encode(7, CAP_GEN_MASK + 1), 7);
        // A handle with bit 63 set decodes to a generation no slot carries.
        assert!(cap_handle_gen(1u64 << 63) > CAP_GEN_MASK);
    }

    // The address-space handout mask carries every right but Hold, so a copy
    // taken with it can neither hold nor release the space, and no other right
    // of the process's own copy is lost.
    #[test]
    fn aspace_delegate_mask_withholds_only_hold()
    {
        assert_eq!(RIGHTS_AS_DELEGATE & RIGHTS_AS_HOLD, 0);
        assert_eq!(
            RIGHTS_AS_DELEGATE | RIGHTS_AS_HOLD,
            RIGHTS_AS_MAP | RIGHTS_AS_CONTROL | RIGHTS_AS_HOLD
        );
    }

    // Defects guarded: a per-bit rights constant that overlaps another bit of
    // the same capability type (attenuating one right would silently attenuate
    // the other), and a bit at position >= 16 (dropped by the kernel's 16-bit
    // slot rights word).
    #[test]
    fn per_type_rights_bits_are_single_disjoint_and_fit_u16()
    {
        let spaces: &[&[u64]] = &[
            // Memory
            &[
                RIGHTS_MEM_MAP,
                RIGHTS_MEM_WRITE,
                RIGHTS_MEM_EXECUTE,
                RIGHTS_MEM_RETYPE,
                RIGHTS_MEM_PHYS,
            ],
            // AddressSpace
            &[RIGHTS_AS_MAP, RIGHTS_AS_CONTROL, RIGHTS_AS_HOLD],
            // Endpoint
            &[
                RIGHTS_EP_SEND,
                RIGHTS_EP_RECEIVE,
                RIGHTS_EP_GRANT,
                RIGHTS_EP_IDENTIFY,
            ],
            // Notification
            &[RIGHTS_NTF_NOTIFY, RIGHTS_NTF_WAIT],
            // EventQueue
            &[RIGHTS_EQ_POST, RIGHTS_EQ_RECV],
            // Interrupt
            &[RIGHTS_IRQ_NOTIFY, RIGHTS_IRQ_MINT],
            // Mmio
            &[RIGHTS_MMIO_MAP, RIGHTS_MMIO_WRITE],
            // Thread
            &[RIGHTS_THREAD_CONTROL, RIGHTS_THREAD_OBSERVE],
            // CSpace
            &[
                RIGHTS_CS_INSERT,
                RIGHTS_CS_DELETE,
                RIGHTS_CS_DERIVE,
                RIGHTS_CS_REVOKE,
            ],
            // WaitSet
            &[RIGHTS_WS_MODIFY, RIGHTS_WS_WAIT],
            // IoPort
            &[RIGHTS_IOPORT_USE],
            // SbiControl
            &[RIGHTS_SBI_RESET, RIGHTS_SBI_SUSPEND, RIGHTS_SBI_BASE],
            // EntropyControl
            &[RIGHTS_ENTROPY_CONTRIBUTE],
            // KernelLog
            &[RIGHTS_KLOG_READ],
            // PmuControl
            &[RIGHTS_PMU_CONFIGURE],
        ];

        for bits in spaces
        {
            let mut seen: u64 = 0;
            for &bit in *bits
            {
                assert!(
                    bit.is_power_of_two(),
                    "rights bit {bit:#x} is not a single bit"
                );
                assert!(
                    bit < (1u64 << 16),
                    "rights bit {bit:#x} exceeds the 16-bit slot word"
                );
                assert_eq!(
                    seen & bit,
                    0,
                    "rights bit {bit:#x} overlaps another of its type"
                );
                seen |= bit;
            }
        }
    }

    // Defect guarded: a record walk that reads past the buffer, misses the
    // padding to whole words, or takes a length past the limit for text.
    #[test]
    fn kernel_log_records_walk_whole_records_and_stop_at_a_bad_one()
    {
        let mut buf = [0u8; 64];
        let mut off = 0;
        for (seq, text) in [(4u64, &b"abc"[..]), (5, &b"eight by"[..])]
        {
            buf[off..off + 8].copy_from_slice(&seq.to_le_bytes());
            buf[off + 8..off + 16].copy_from_slice(&99u64.to_le_bytes());
            let meta = 6u64 | ((text.len() as u64) << 16);
            buf[off + 16..off + 24].copy_from_slice(&meta.to_le_bytes());
            buf[off + 24..off + 24 + text.len()].copy_from_slice(text);
            off += 24 + text.len().next_multiple_of(8);
        }
        let mut recs = kernel_log_records(&buf[..off]);
        let a = recs.next().unwrap();
        assert_eq!(
            (a.seq, a.us, a.level, a.flags, a.text),
            (4, 99, 6, 0, &b"abc"[..])
        );
        let b = recs.next().unwrap();
        assert_eq!((b.seq, b.text), (5, &b"eight by"[..]));
        assert!(recs.next().is_none());
        // A cut buffer ends the walk at the last whole record.
        assert_eq!(kernel_log_records(&buf[..off - 1]).count(), 1);
        // A length past the limit ends it.
        let mut bad = buf;
        bad[16..24].copy_from_slice(&(((KLOG_LINE_MAX as u64) + 1) << 16).to_le_bytes());
        assert_eq!(kernel_log_records(&bad[..off]).count(), 0);
    }

    // Defect guarded: the two sleep types swapped or cut between the caller and
    // the kernel, or an operand bit neither has taken without a refusal.
    #[test]
    fn a_sleep_operand_round_trips_and_refuses_every_other_bit()
    {
        for type_a in 0..=7
        {
            for type_b in 0..=7
            {
                let operand = sleep_operand(type_a, type_b).unwrap();
                assert_eq!(sleep_types(operand), Some((type_a, type_b)));
            }
        }
        assert_eq!(sleep_operand(5, 0), Some(5));
        assert_eq!(sleep_operand(0, 1), Some(0x100));
        assert_eq!(sleep_operand(8, 0), None);
        assert_eq!(sleep_operand(0, 8), None);
        for bit in (3..8).chain(11..64)
        {
            assert_eq!(sleep_types(1 << bit), None, "bit {bit}");
        }
    }

    // Defect guarded: a firmware value with its most significant bit set (a
    // commercial core's `marchid`), or any value in the error codes' range,
    // read back as a kernel refusal, or a firmware error code read back as a
    // value or as the kernel's error.
    #[test]
    fn sbi_call_firmware_result_round_trips_at_full_width()
    {
        for firmware in [
            Ok(0),
            Ok(0x8000_0000_0000_0001),
            Ok((SyscallError::NotSupported as i64).cast_unsigned()),
            Ok(u64::MAX),
            Err(-2),
            Err(i64::MIN),
            Err(i64::MAX),
        ]
        {
            let (primary, secondary) = sbi_call_return_words(firmware);
            assert_eq!(
                sbi_call_result(primary.cast_signed(), secondary),
                Ok(firmware),
                "{firmware:?}"
            );
        }
    }

    // Defect guarded: a kernel refusal read as a forwarded call, so a caller
    // takes the stale secondary register for the firmware's value.
    #[test]
    fn sbi_call_kernel_refusal_reads_as_the_kernels_error()
    {
        for error in [
            SyscallError::InvalidArgument,
            SyscallError::InvalidCapability,
            SyscallError::InsufficientRights,
            SyscallError::NotSupported,
        ]
        {
            assert_eq!(
                sbi_call_result(error as i64, 0x8000_0000_0000_0001),
                Err(error as i64)
            );
        }
    }

    // Defect guarded: a destination APIC id with bit 31 set (an x2APIC id the
    // boot admits) packed into the sign bit, so `cap_info` reads the entry of a
    // query that succeeded as an error code, or a field that loses bits or
    // spills into its neighbour on the round trip.
    #[test]
    fn remap_entry_word_is_non_negative_and_round_trips_every_apic_id()
    {
        for apic_id in [0, 0xFF, 0x7FFF_FFFF, 0x8000_0000, u32::MAX]
        {
            for (handle, vector) in [(0, 0), (u16::MAX, 0xFF), (0x1234, 0x21)]
            {
                let word = remap_entry_pack(handle, u32::from(vector), apic_id);
                assert!(
                    word.cast_signed() >= 0,
                    "{handle:#x}/{vector:#x}/{apic_id:#x} packs to a negative word {word:#x}"
                );
                assert_eq!(
                    remap_entry_unpack(word),
                    (handle, vector, apic_id),
                    "{word:#x}"
                );
            }
        }
        assert_eq!(remap_entry_pack(u16::MAX, 0xFF, u32::MAX) >> 56, 0);
    }
}
