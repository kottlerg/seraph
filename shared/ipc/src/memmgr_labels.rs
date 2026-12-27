// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/memmgr_labels.rs

//! IPC labels for the memory manager (`memmgr`).
//!
//! memmgr owns the userspace RAM frame pool. All std-built processes
//! bootstrap their heap by calling `REQUEST_MEMORY_CAPS` on a badged SEND
//! cap installed in `ProcessInfo.memmgr_endpoint_cap`. Procmgr is the
//! privileged caller that registers and retires process badges.
//!
//! memmgr serves one endpoint, on which every request passes the request gate
//! ([`crate::gate`]) and [`TABLE`] before its handler runs: a node label on a
//! node handle ([`NODE_HANDLE`]) carrying the label's right,
//! [`OBJECT_RELEASE`] on an object handle ([`OBJECT_HANDLE`]), and every other
//! label, and the kernel's fault message, on a client badge (kind 0): the
//! process-management labels on one carrying [`PROCESS_AUTHORITY`], the swap
//! labels on one carrying [`SWAP_AUTHORITY`], [`HOLD_REGISTER`] on one
//! carrying [`HOLD_AUTHORITY`], [`QUERY_POOL_STATUS`] on one carrying
//! [`POOL_STATUS`], and the rest on any. The gate refuses every other
//! request, one of the wrong word or capability count among them, with
//! [`crate::gate::REQUEST_REFUSED`] and deletes its capabilities; the error
//! codes below answer the refusals the handlers make on a request's content.
//! The words of a request of a variable length are read by its decoder in
//! [`crate::memmgr_requests`].
//!
//! See `services/memmgr/docs/ipc-interface.md` for the authoritative wire
//! shape.

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines functions returning `Option`, imports the prelude the crate root
// imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::badge::{Kind, Rights};
use crate::gate::{BadgeLayout, Count, Need, Row, Table, WHOLE_LABEL, fault_row};

/// Allocate one or more Memory caps covering `want_pages` pages, or fewer
/// for a best-effort partial grant, whose caller requests the remainder
/// again; with `REQUIRE_CONTIGUOUS`, exactly one cap covering all
/// `want_pages`, or a failure. Served on any client badge a process record
/// carries; [`super::memmgr_grant_layout`] checks the reply shape. Specified in
/// `services/memmgr/docs/ipc-interface.md` § Label 1:
/// `REQUEST_MEMORY_CAPS`. With [`REQUEST_CHARGE_NODE`] the grant is
/// charged to the node of the node handle in `caps[0]`.
pub const REQUEST_MEMORY_CAPS: u64 = 1;
/// Return previously granted regions to the pool mid-life, named by the
/// opaque region id the grant reply reported: `data[0]` their count, 0 to
/// recheck memmgr's deferred list alone, and the ids after it
/// ([`crate::memmgr_requests::region_ids`]). Specified in
/// `services/memmgr/docs/ipc-interface.md` § Label 2:
/// `RELEASE_MEMORY_CAPS`.
pub const RELEASE_MEMORY_CAPS: u64 = 2;
/// Procmgr-only: register a new process and receive the badged SEND cap
/// procmgr installs in the new process's `ProcessInfo.memmgr_endpoint_cap`.
/// `data[0]` carries the flags ([`REGISTER_FLAGS`]), `data[1]` the memmgr
/// badge of the process whose budget node is the new node's parent (0 for a
/// top-level node), and `data[2]` the max in pages, read with
/// [`REGISTER_MAX`] alone.
/// The reply carries the badge in `data[0]` and the max the node took, after
/// memmgr's clamp, in `data[1]`, the process's SEND in `caps[0]`, and with
/// [`REGISTER_NODE_HANDLE`] the new node's handle in `caps[1]`. With
/// [`REGISTER_CHARGE_NODE`] the request's `caps[0]` is a node handle whose
/// node is the parent in place of `data[1]`'s. Specified in
/// `services/memmgr/docs/ipc-interface.md` § Label 3:
/// `REGISTER_PROCESS`. [`register_rights`] reads the flags.
pub const REGISTER_PROCESS: u64 = 3;
/// [`REGISTER_PROCESS`] flag (`data[0]` bit 0): register the process
/// phys-class, so its grants keep `RIGHTS_MEM_PHYS`. procmgr sets it only
/// for a child created with
/// [`CREATE_PHYS_ACCESS`](super::procmgr_labels::CREATE_PHYS_ACCESS)
/// (devmgr and the IOMMU drivers).
pub const REGISTER_PHYS_CLASS: u64 = 1 << 0;
/// [`REGISTER_PROCESS`] flag (`data[0]` bit 1): the new budget node is in
/// the system reserve. memmgr refuses it under a parent outside the
/// reserve.
pub const REGISTER_RESERVE: u64 = 1 << 1;
/// [`REGISTER_PROCESS`] flag (`data[0]` bit 2): `data[2]` carries the new
/// budget node's max in pages, which memmgr clamps to what the parent and
/// every ancestor have left. Without it the node has no max.
pub const REGISTER_MAX: u64 = 1 << 2;
/// [`REGISTER_PROCESS`] flag (`data[0]` bit 3): the reply carries a node
/// handle ([`NODE_HANDLE`]) to the new process's budget node in
/// `caps[1]`.
pub const REGISTER_NODE_HANDLE: u64 = 1 << 3;
/// [`REGISTER_PROCESS`] flag (`data[0]` bit 4): the request's `caps[0]` is
/// a node handle ([`NODE_HANDLE`]), and the new budget node is made
/// under the node it names, `data[1]` being ignored. memmgr reads the
/// handle's badge with `SYS_ENDPOINT_BADGE` and refuses a cap that is not
/// a SEND on its endpoint carrying a live node handle's key.
pub const REGISTER_CHARGE_NODE: u64 = 1 << 4;
/// [`REGISTER_PROCESS`] flag (`data[0]` bit 5): the process's badge carries
/// [`POOL_STATUS`], so it may read the full pool status
/// ([`QUERY_POOL_STATUS`]). procmgr sets it for every process outside a
/// session's tree and for none inside one.
pub const REGISTER_POOL_STATUS: u64 = 1 << 5;
/// Every [`REGISTER_PROCESS`] flag; memmgr refuses a request setting another
/// bit of `data[0]` with `INVALID_ARGUMENT`.
pub const REGISTER_FLAGS: u64 = REGISTER_PHYS_CLASS
    | REGISTER_RESERVE
    | REGISTER_MAX
    | REGISTER_NODE_HANDLE
    | REGISTER_CHARGE_NODE
    | REGISTER_POOL_STATUS;

/// The rights of the process badge memmgr mints for a [`REGISTER_PROCESS`]
/// whose flags word is `flags`: [`PHYS_CLASS`] with
/// [`REGISTER_PHYS_CLASS`] and [`POOL_STATUS`] with
/// [`REGISTER_POOL_STATUS`], and no other; `None` when `flags` sets a bit
/// outside [`REGISTER_FLAGS`]. No process badge it gives rights for carries
/// [`SWAP_AUTHORITY`], [`PROCESS_AUTHORITY`] or [`HOLD_AUTHORITY`].
#[must_use]
pub const fn register_rights(flags: u64) -> Option<Rights>
{
    if flags & !REGISTER_FLAGS != 0
    {
        return None;
    }
    let phys = if flags & REGISTER_PHYS_CLASS == 0
    {
        Rights::NONE
    }
    else
    {
        PHYS_CLASS
    };
    let pool = if flags & REGISTER_POOL_STATUS == 0
    {
        Rights::NONE
    }
    else
    {
        POOL_STATUS
    };
    Some(phys.union(pool))
}
/// Right of a client badge on memmgr's endpoint, right 0 of kind 0, that
/// marks a phys-class process ([`REGISTER_PHYS_CLASS`]): its grants keep
/// `RIGHTS_MEM_PHYS`. memmgr mints each process badge of kind 0 over 48
/// random bits, carrying this right for a phys-class process alone; the only
/// other right it can carry is [`POOL_STATUS`] ([`register_rights`]). init
/// mints procmgr's badge on memmgr's endpoint without it, so procmgr's own
/// grants lack `RIGHTS_MEM_PHYS`.
pub const PHYS_CLASS: Rights = Rights::bit::<0>();
/// Right of a client badge on memmgr's endpoint, right 1 of kind 0: the
/// authority to serve the swap labels ([`SWAP_REGISTER`] to
/// [`SWAP_WANTED`], and [`SWAP_LOST`]), the swap service's interface to memmgr's disk tier.
/// init mints it over identity 0, and no process badge carries it. Specified in
/// `services/memmgr/docs/ipc-interface.md` § Badge Discipline.
pub const SWAP_AUTHORITY: Rights = Rights::bit::<1>();
/// Right of a client badge on memmgr's endpoint, right 2 of kind 0: the
/// authority to read the full pool status ([`QUERY_POOL_STATUS`]), the
/// machine's memory shape. memmgr mints it into the badge of a process
/// registered with [`REGISTER_POOL_STATUS`], which procmgr asks for every
/// process outside a session's tree; init mints procmgr's badge without it.
/// Every client badge may read the coarse status ([`QUERY_PRESSURE`]).
/// Specified in
/// `services/memmgr/docs/ipc-interface.md` § Badge Discipline.
pub const POOL_STATUS: Rights = Rights::bit::<2>();
/// Right of a client badge on memmgr's endpoint, right 3 of kind 0: the
/// authority over processes, which the labels only procmgr sends need:
/// [`REGISTER_PROCESS`], [`PROCESS_DIED`], [`DONATE_MEMORY_CAPS`],
/// [`DELEGATE_ASPACE`], [`MAKE_RESIDENT`], [`MAKE_PRIVATE`],
/// [`CAPTURE_CHUNKS`], [`MARK_CHECKPOINT`], [`MARK_NO_LEND`] and
/// [`QUERY_RESIDENCY`]. init mints it into procmgr's badge, and memmgr mints
/// no badge that carries it ([`register_rights`]). Specified in
/// `services/memmgr/docs/ipc-interface.md` § Badge Discipline.
pub const PROCESS_AUTHORITY: Rights = Rights::bit::<3>();
/// Right of a client badge on memmgr's endpoint, right 4 of kind 0: the
/// authority to receive the faults memmgr declines for want of memory
/// ([`HOLD_REGISTER`]), so to keep any process's faulting thread waiting, or
/// resume it. init mints it over identity 0, and no process badge carries it.
/// Specified in `services/memmgr/docs/ipc-interface.md` § Badge Discipline.
pub const HOLD_AUTHORITY: Rights = Rights::bit::<4>();
/// Every right a client badge on memmgr's endpoint may carry: [`PHYS_CLASS`],
/// [`SWAP_AUTHORITY`], [`POOL_STATUS`], [`PROCESS_AUTHORITY`] and
/// [`HOLD_AUTHORITY`] (docs/capability-model.md § Kind and rights pattern).
pub const CLIENT_RIGHTS: Rights = PHYS_CLASS
    .union(SWAP_AUTHORITY)
    .union(POOL_STATUS)
    .union(PROCESS_AUTHORITY)
    .union(HOLD_AUTHORITY);

/// Kind of a node handle on memmgr's endpoint, kind 1: a SEND whose
/// identity is a random key naming one budget node, and whose rights are
/// those of the node labels it may be served, one a label, and
/// [`NODE_REGISTER`]. memmgr serves a node label only on a badge of this
/// kind carrying the label's right, and no other label on one ([`TABLE`]). A
/// full handle carries
/// [`NODE_HANDLE_RIGHTS`], a charge-only one [`NODE_CHARGE_ONLY`].
/// Specified in `services/memmgr/docs/ipc-interface.md` § Node Handles.
pub const NODE_HANDLE: Kind = Kind::new::<1>();
/// Node-handle right of [`NODE_SET_MAX`].
pub const NODE_RIGHT_SET_MAX: Rights = Rights::bit::<0>();
/// Node-handle right of [`NODE_CREATE`].
pub const NODE_RIGHT_CREATE: Rights = Rights::bit::<1>();
/// Node-handle right of [`NODE_QUERY_USAGE`].
pub const NODE_RIGHT_QUERY_USAGE: Rights = Rights::bit::<2>();
/// Node-handle right of [`NODE_REGISTER_LIMIT`].
pub const NODE_RIGHT_REGISTER_LIMIT: Rights = Rights::bit::<3>();
/// Node-handle right of [`NODE_RELEASE`].
pub const NODE_RIGHT_RELEASE: Rights = Rights::bit::<4>();
/// Node-handle right of [`NODE_SET_RECLAIM`].
pub const NODE_RIGHT_SET_RECLAIM: Rights = Rights::bit::<5>();
/// Node-handle right of [`NODE_CHARGE_HANDLE`].
pub const NODE_RIGHT_CHARGE_HANDLE: Rights = Rights::bit::<6>();
/// Node-handle right to register a process under the handle's node: the
/// handle a [`REGISTER_PROCESS`] with [`REGISTER_CHARGE_NODE`] carries.
pub const NODE_REGISTER: Rights = Rights::bit::<7>();
/// The rights of a full node handle: every node label's and
/// [`NODE_REGISTER`].
pub const NODE_HANDLE_RIGHTS: Rights = NODE_RIGHT_SET_MAX
    .union(NODE_RIGHT_CREATE)
    .union(NODE_RIGHT_QUERY_USAGE)
    .union(NODE_RIGHT_REGISTER_LIMIT)
    .union(NODE_RIGHT_RELEASE)
    .union(NODE_RIGHT_SET_RECLAIM)
    .union(NODE_RIGHT_CHARGE_HANDLE)
    .union(NODE_REGISTER);
/// The rights of a charge-only node handle, which [`NODE_CHARGE_HANDLE`]
/// returns over the identity of the handle it is sent on: reading the node's
/// usage ([`NODE_QUERY_USAGE`]) and returning another charge-only handle
/// ([`NODE_CHARGE_HANDLE`]). It names the same node, which a grant may be
/// charged to ([`REQUEST_CHARGE_NODE`]), but lacks every other node label's
/// right and [`NODE_REGISTER`], so it is no node handle to
/// `REGISTER_PROCESS` ([`REGISTER_CHARGE_NODE`]). Specified in
/// `services/memmgr/docs/ipc-interface.md` § Node Handles.
pub const NODE_CHARGE_ONLY: Rights = NODE_RIGHT_QUERY_USAGE.union(NODE_RIGHT_CHARGE_HANDLE);

/// Kind of an object handle on memmgr's endpoint, kind 2 with no rights: a
/// SEND whose identity is a random key naming one memory object
/// ([`SEAL_OBJECT`]). It is the authority to attach the object
/// ([`ATTACH_OBJECT`]), to read its pages ([`OBJECT_READ`]) and to back the
/// caller's own pages with copies of them ([`FILL_REGION`]), each of which
/// is sent on the caller's own memmgr SEND and takes the handle as a cap, and
/// to release the object's handle state ([`OBJECT_RELEASE`]), which is sent on
/// the handle itself, the one label memmgr serves on a badge of this kind
/// ([`TABLE`]): every other label about an object takes its handle as a cap on
/// the caller's own memmgr SEND, so a process never relies on an answer from a
/// cap another party handed it. Specified in
/// `services/memmgr/docs/ipc-interface.md` § Object Handles.
pub const OBJECT_HANDLE: Kind = Kind::new::<2>();
/// Procmgr-only: notify process death. `data[0]` carries the dead process's
/// memmgr badge (no cap is required); memmgr reclaims every Memory cap
/// it had issued to that badge, each run merging with its free neighbours as
/// it joins the pool, and clears the
/// per-process record, one bounded batch per call: the reply's `data[0]` is
/// [`TEARDOWN_MORE`] while the record is left with more to take back,
/// [`TEARDOWN_WAIT`] while it is left until a grant of it being zeroed, or
/// another call's revoke of a grant of it, has ended, and procmgr calls again
/// until it is `0`, every page of the process
/// then back. From the first call no other request finds the record.
/// Idempotent on unknown badges. Specified in
/// `services/memmgr/docs/ipc-interface.md` § Label 4: `PROCESS_DIED`.
pub const PROCESS_DIED: u64 = 4;
/// `PROCESS_DIED`'s reply word while the dead process's record is left:
/// the teardown goes on at the next call.
pub const TEARDOWN_MORE: u64 = 1;
/// `PROCESS_DIED`'s reply word while the dead process's record is left
/// holding nothing but grants whose zero runs, or while another call's revoke
/// of a grant of it runs, which end without the caller: the next call, after
/// a pause, finds the teardown further on.
pub const TEARDOWN_WAIT: u64 = 2;
/// Procmgr-only: permanently transfer a batch of Memory caps into
/// memmgr's pool; the caller is procmgr's init reap (donated set:
/// `docs/process-lifecycle.md` § Init reap). Specified in
/// `services/memmgr/docs/ipc-interface.md` § Label 5:
/// `DONATE_MEMORY_CAPS`.
pub const DONATE_MEMORY_CAPS: u64 = 5;
/// Read-only query of the all-RAM-accounted identity, the machine's memory
/// shape. Served only on a client badge carrying [`POOL_STATUS`]; returns
/// aggregate counts only — no caps, no state change. A process without the right reads the level and the draw
/// room's state from [`QUERY_PRESSURE`].
///
/// Wire format: request carries no words. Reply (`SUCCESS`):
///
/// * `data[0]` — `system_ram_bytes`: total installed RAM the kernel
///   computed at boot (delivered to memmgr via the bootstrap facts).
/// * `data[1]` — `kernel_reserved_bytes`: the fixed kernel reserve
///   (`system_ram_bytes` minus every `owns_memory` page minted to init).
/// * `data[2]` — `pool_total_bytes`: every page memmgr owns, across free
///   runs, in-use bootstrap arenas, and reap donations.
/// * `data[3]` — `free_bytes`: the subset of `pool_total_bytes` currently
///   in free runs (owned by memmgr, lent to no process, grantable). Unlike
///   `pool_total` it falls on allocation and rises on reclamation
///   (`PROCESS_DIED`, `RELEASE_MEMORY_CAPS`, `UNREGISTER_REGION`) of a
///   frame no other process can still reach.
/// * `data[4]` — `deferred_bytes`: the subset of `pool_total_bytes`
///   reclaimed from a process, or donated (`DONATE_MEMORY_CAPS`), but held
///   out of the free runs because another process can still reach it, through a capability to it, a
///   kernel object retyped from it, or a user mapping of it; it moves to
///   `free_bytes` once a later reclamation's recheck finds it
///   unreachable. A caller polls `free_bytes` and `deferred_bytes`
///   together to confirm a dead process's pages were reclaimed.
/// * `data[5]` — `largest_free_bytes`: the largest single free run.
/// * `data[6]` — `reserve_bytes`: the system reserve, the free pages only a
///   charge to a reserve node may take.
/// * `data[7]` — the memory-pressure level: [`PRESSURE_NORMAL`],
///   [`PRESSURE_LOW`] or [`PRESSURE_CRITICAL`]. A [`REGISTER_PRESSURE`]
///   level bit says it changed; this read is the level.
/// * `data[8]` — `promised_bytes`: what the committed regions
///   ([`REGION_COMMIT`]) can still take from the free runs: their pages
///   that hold no frame yet, with bounds on the page tables and metadata
///   they can need. A commitment is admitted against `data[3]` plus
///   `data[15]` less this, `data[3]` read less the run of a cache refill
///   in flight as `data[16]` reads it; every other admission reads the free
///   pages outside `promised`, `data[17]`.
/// * `data[9]` — `store_bytes`: the subset of `pool_total_bytes` the
///   compressed store holds, the stored pages of every evicted chunk.
/// * `data[10]` — `swapped_bytes`: the pages of every evicted chunk, in
///   either tier (compressed in the store, being written, on disk, or
///   lost; a chunk held raw on its own frames for a swap slot counts once
///   written), which their processes' budget nodes stay charged for.
/// * `data[11]` — `growth_floor_bytes`: the free pages outside
///   `promised` a charge to a budget node outside the reserve may not take:
///   the system reserve and, while chunks of uncommitted regions are
///   swapped, the restore headroom above it, `data[6]` plus the lesser of
///   their swapped pages (`data[10]` less those of committed regions) and
///   `data[6]`. What
///   such a node can still be granted is the free pages outside `promised`
///   (`data[17]`) less this; the level is [`PRESSURE_CRITICAL`] at or below
///   it.
/// * `data[12]` — `disk_bytes`: the pages of every chunk on disk, the
///   subset of `data[10]` the swap service's slots alone hold.
/// * `data[13]` — `swap_slots_free`: the swap slots registered and not
///   taken, `0` while no swap service is registered, and from a
///   [`SWAP_LOST`] to the next registration.
/// * `data[14]` — `evictions`: the evictions memmgr has begun, a count, not
///   bytes, that only moves up, wrapping. An eviction is the one way a chunk
///   leaves the resident state, so a reader that finds the same count
///   before and after a `MAKE_RESIDENT` walk over a range that completed
///   with no reply pending knows no chunk of the range was being evicted,
///   held raw, compressed or being written at the second read. A chunk on
///   disk or lost can remain: `data[10]` counts both, `data[12]` only a
///   chunk on disk.
/// * `data[15]` — `allowance_bytes`: the overcommit allowance, what
///   `promised` may exceed `data[3]` by: a chunk's pages for every free
///   swap slot (`data[13]`), less the pages compression already freed from
///   the chunks evicted and not on disk, plus the pages of the evicted
///   chunks of committed regions, which `data[8]` holds again; `0` while
///   no swap service is registered.
/// * `data[16]` — `draw_room_bytes`: the free pages a fault on a committed
///   page of a process outside the system reserve may take now: all of
///   `data[3]` while no swap slot is registered, else those above the
///   committed draws' floor, `data[6]` plus the lesser of the swapped pages
///   of uncommitted regions not lent (`data[10]` less `data[18]` and
///   `data[30]`) and `data[6]`, which is at most the growth floor
///   `data[11]`. memmgr declines such a fault as a commit overrun (decline
///   code 11) when it finds none. The draw room is open at
///   [`DEMAND_CHUNK_BYTES`] or more, room for any one committed draw (a
///   fault's, or the restore of a committed or lent chunk), and a
///   [`REGISTER_PRESSURE`] draw-room bit says it opened. It reads `data[3]`
///   less the run of a cache refill in flight, a part of `data[23]` no
///   selection reaches until the refill ends.
/// * `data[17]` — `uncommitted_free_bytes`: the free pages outside
///   `promised`, which a charge that takes frames now may take and the
///   pressure level reads: `data[3]` plus `data[15]` less `data[8]`, and
///   at most `data[3]`. While `data[15]` is `0` it is `data[3]` less
///   `data[8]`; with an allowance it can be all of `data[3]`. It reads
///   `data[3]` less the run of a cache refill in flight, as `data[16]` does.
/// * `data[18]` — `committed_swapped_bytes`: the part of `data[8]` the
///   evicted chunks of committed regions hold for their restores, the subset
///   of `data[10]` in committed regions. An eviction or a restore of such a
///   chunk moves `data[8]` and this alike, so `data[8]` less this is the
///   promised total net of eviction.
/// * `data[19]` — `cspace_used_slots`: the used slots of memmgr's own
///   `CSpace`, a count, not bytes. memmgr funds its `CSpace` from its pool,
///   so a cap it kept by mistake raises this for good rather than wedge it.
/// * `data[20]` — `metadata_bytes`: the pages memmgr holds as its own
///   metadata, charged to no node: its arena's, its process index's and its
///   swap slot map's pages, the zero frames it keeps, and the pages it
///   retyped into its own page tables, `CSpace` growth and eviction worker.
/// * `data[21]` — `held_bytes`: the pages the frame records of processes
///   and memory objects hold, and a grant's runs while memmgr zeroes them,
///   before a record holds them, each charged to a budget node; a run on the
///   deferred list or in the store is not counted.
/// * `data[22]` — `draw_short`: 1 while a committed draw has found too few
///   free pages since the draw room (`data[16]`) last opened, which keeps
///   memmgr evicting for frames until it opens again; 0 from the turn that
///   ends with it open. It is that latch alone: with it 0, memmgr may still
///   evict while `data[3]` is below `data[8]`. Read with `data[16]` in one
///   reply, which crashd's hold reads to re-ask a held commit overrun.
/// * `data[23]` — `cached_bytes`: the part of `data[3]` the receive
///   threads' caches of free demand-chunk runs hold.
/// * `data[24]`, `data[25]` — the exclusive takes of memmgr's ledger lock
///   that found it held, or held shared, and their spin iterations;
///   `data[26]`, `data[27]` the same for its per-process stripe locks.
///   Counts that only move up.
/// * `data[28]`, `data[29]` — the restores of evicted chunks memmgr made
///   for a fault or a `SWAP_RESTORE`, and the microseconds those restores
///   held its ledger lock (their sections only). Counts that only move up.
/// * `data[30]` — `lent_swapped_bytes`: the part of `data[10]` in the
///   chunks of uncommitted regions lent to the committed draws: evicted for a
///   committed draw that found too few free pages while the headroom the
///   committed draws leave was short of `data[6]`. The growth floor
///   (`data[11]`) counts them; the committed draws' floor (`data[16]`) does
///   not, and their restores are committed draws.
/// * `data[31]` to `data[38]` — the exclusive holds of memmgr's ledger
///   lock by kind, two words each: the kind's holds and the ticks of the
///   holder's cycle counter they lasted, memmgr timing every hold; the kinds
///   are a demand fault's holds until its map, its hold after it, a cache
///   refill's holds, and every other hold. Counts that only move up.
/// * `data[39]` to `data[42]` — the shared holds of memmgr's ledger lock by
///   kind, two words each as above: a demand fault's shared hold until its
///   map, and its shared hold after it. `data[43]`, `data[44]` — the shared
///   takes that found an exclusive take served or holding the lock, and their
///   spin iterations. Counts that only move up.
/// * `data[45]` — `reserved_bytes`: the part of `data[3]` in the parts
///   of superpage windows' runs that back their reserved chunks, which
///   every selection that comes up short releases first.
/// * `data[46]`, `data[47]` — the superpage windows memmgr has reserved,
///   and the windows a fault took the last reserved chunk of, each then
///   backed whole from its one aligned run. Counts that only move up.
/// * `data[48]` — `stranded_bytes`: the pages of the runs memmgr could not
///   file, the arena's reserve spent, each kept owned and out of circulation
///   for good: a part of the pages in no account. Only moves up; 0 while
///   every run has been filed.
///
/// The pages in no account are `data[2]` less `data[3]`, `data[4]`,
/// `data[9]`, `data[20]` and `data[21]`. memmgr keeps each page it owns
/// in one of those five accounts, so they rise only when memmgr loses a page:
/// `data[48]` counts those of a run it could not file.
///
/// The all-RAM-accounted identity is `data[0] == data[1] + data[2]`: every
/// page of RAM is either fixed kernel reserve or in memmgr's pool, with no
/// invisible residue. A nonzero `data[0] - data[1] - data[2]` is leaked
/// "dark" memory. `data[3]` to `data[48]` are appended fields — readers
/// needing only the identity may ignore them.
pub const QUERY_POOL_STATUS: u64 = 6;
/// Register a demand-paged anonymous region for the calling process.
///
/// Universal label — attributed to the caller by `recv.badge` (the
/// per-process badge minted at [`REGISTER_PROCESS`], carried by the
/// badged SEND cap installed in `ProcessInfo.memmgr_endpoint_cap`).
/// memmgr records the region against that badge's tracking entry; a
/// later page fault inside a registered region is backed on demand by
/// the fault-handler arm, while a fault outside every registered region
/// is declined (the faulting thread is killed, or, for the fault of a
/// restartable syscall's user copy, that syscall fails with
/// `InvalidAddress`), preserving segfault semantics.
///
/// Wire format:
/// * `data[0]` — `va_base` (page-aligned virtual address).
/// * `data[1]` — `len_bytes` (region length; page-multiple, nonzero).
/// * `data[2]` — `prot` (MAP_* protection bits; W^X enforced).
/// * `data[3]` — flags: [`REGION_COMMIT`], [`REGION_NO_EVICT`]; 0 for none.
///
/// Reply: `memmgr_errors::SUCCESS`; `INVALID_ARGUMENT` (bad alignment,
/// zero length, W^X violation, unknown prot or flag bit, unknown badge, or
/// overlap); `QUOTA` (metadata arena could not grow — system RAM
/// exhausted); or `LIMIT` or `OUT_OF_MEMORY_BEST_EFFORT` when the region's
/// charge is refused: a committed region's commitment, and for any region
/// the metadata pages its slots add to the caller's budget node. No mapping
/// is installed here — backing happens lazily on fault, and only once
/// procmgr has delegated the process `AddressSpace` cap via
/// [`DELEGATE_ASPACE`]. Reverse with [`UNREGISTER_REGION`]. Specified in
/// `services/memmgr/docs/ipc-interface.md` § Label 7: `REGISTER_REGION`.
pub const REGISTER_REGION: u64 = 7;
/// [`REGISTER_REGION`] flag (`data[3]` bit 0): commit the region. memmgr
/// admits and charges its whole length when it registers it, so a fault
/// in it is declined only in the cases
/// `services/memmgr/docs/ipc-interface.md` § Committed fault declines
/// lists, and only a committed region grows by [`EXTEND_REGION`] or shrinks by
/// [`SHRINK_REGION`]. A reply that does not reach the caller undoes the
/// registration, so a caller whose call was interrupted makes it again.
/// The std heap grows this way.
pub const REGION_COMMIT: u64 = 1 << 0;
/// [`REGISTER_REGION`] flag (`data[3]` bit 1): memmgr never evicts a page
/// of the region into its compressed store, so every page a fault backed
/// stays mapped until the region is unregistered or discarded
/// (`services/memmgr/docs/ipc-interface.md` § Label 7).
pub const REGION_NO_EVICT: u64 = 1 << 1;
/// Procmgr-only: delegate a demand-paged child's `AddressSpace` cap to
/// memmgr so the pager can map frames into it on fault.
///
/// Sent at process finalize for demand-paged processes — the default;
/// not those created with the
/// [`CREATE_PINNED`](super::procmgr_labels::CREATE_PINNED) flag — after the child
/// address space exists (so it cannot ride on the earlier
/// [`REGISTER_PROCESS`] handshake).
/// memmgr stores the transferred cap against the child's tracking
/// entry, keyed by the badge minted at [`REGISTER_PROCESS`].
///
/// Wire format:
/// * `data[0]` — `child_memmgr_badge` (from the child's
///   `REGISTER_PROCESS` reply).
/// * `caps[0]` — the child `AddressSpace` cap (MAP rights); ownership
///   transfers to memmgr.
///
/// Reply: `memmgr_errors::SUCCESS`; or `INVALID_ARGUMENT` (unknown badge; the
/// cap is deleted).
pub const DELEGATE_ASPACE: u64 = 8;

/// Unregister a demand-paged region previously [`REGISTER_REGION`]'d,
/// reclaiming every frame memmgr mapped inside it.
///
/// Universal label — attributed to the caller by `recv.badge`. memmgr
/// finds the exact-match region, unmaps each backing frame from the
/// caller's `AddressSpace`, returns the frame to the pool, and frees the
/// region. The reverse of [`REGISTER_REGION`] plus the on-fault backing;
/// used when a demand-paged stack (or other anonymous region) is torn down
/// mid-life — e.g. ruststd freeing a joined thread's guarded stack.
///
/// Wire format:
/// * `data[0]` — `va_base` (must equal the registered base).
/// * `data[1]` — `len_bytes` (must equal the registered length).
///
/// memmgr takes the region from its top a bounded span a call; the caller
/// sends the same request again until `data[0]` of the reply is 0.
///
/// Reply: `memmgr_errors::SUCCESS` with `data[0]` the region's length left,
/// 0 once it is removed; `INVALID_ARGUMENT` (unknown badge, or no region
/// matches `[va_base, len)` exactly and no region an earlier call of the same
/// unregistration marked lies at `va_base` within it).
pub const UNREGISTER_REGION: u64 = 9;

/// Read the caller's own budget usage, in pages. Universal label,
/// attributed by `recv.badge`; read-only.
///
/// Reply (`SUCCESS`): `data[0]` the pages charged to the caller's budget
/// node, `data[1]` its max (`u64::MAX` for none), `data[2]` the pages
/// charged to it and every node below it, `data[3]` the pages of `data[0]`
/// resident, and `data[4]` those swapped, in either tier, which the node
/// stays charged for, and `data[5]` those charged for the metadata of its
/// regions and sub-nodes, which hold no frame and are not in `data[3]`.
/// `INVALID_ARGUMENT` for an
/// unknown badge. Specified in `services/memmgr/docs/ipc-interface.md`
/// § Label 10: `QUERY_MEMORY_USAGE`.
pub const QUERY_MEMORY_USAGE: u64 = 10;

/// Register a Notification for the caller's memory-pressure signal.
/// Universal label, attributed by `recv.badge`.
///
/// Wire format:
/// * `data[0]` — the bits to send on a change of the pressure level;
///   nonzero, within the low 32 bits.
/// * `data[1]` — the bits to send on an opening of the draw room
///   (`QUERY_POOL_STATUS` `data[16]`), within the low 32 bits; `0` for
///   none.
/// * `caps[0]` — a Notification cap with Notify rights; ownership
///   transfers to memmgr.
///
/// memmgr sends the level bits on the cap on every change of the pressure
/// level and the draw-room bits on every opening of the draw room, without
/// blocking; the receiver reads the level and whether the draw room is open
/// from [`QUERY_PRESSURE`]. A process holds one registration: a
/// second replaces the first, and `PROCESS_DIED` drops it. The std runtime
/// registers every process at start.
///
/// Reply: `memmgr_errors::SUCCESS`; or `INVALID_ARGUMENT` (unknown badge,
/// zero level bits, a bit of either mask above the low 32, or `caps[0]` not a
/// Notification with Notify; the cap is deleted). Specified in `services/memmgr/docs/ipc-interface.md`
/// § Label 11: `REGISTER_PRESSURE`.
pub const REGISTER_PRESSURE: u64 = 11;

/// Grow a committed region ([`REGION_COMMIT`]) of the caller in place, its
/// base kept. Universal label, attributed by `recv.badge`.
///
/// Wire format:
/// * `data[0]` — `va_base` (the registered base).
/// * `data[1]` — `new_len_bytes` (page-multiple, at least the length).
///
/// memmgr admits and charges the growth as a committed registration of
/// it. A reply that does not reach the caller undoes the growth, so a
/// caller whose call was interrupted makes it again.
///
/// Reply: `memmgr_errors::SUCCESS` (also for the current length);
/// `INVALID_ARGUMENT` (unknown badge, no committed region at `va_base`, a
/// length unaligned, smaller, or past the address space, or growth that
/// meets another region); `QUOTA`; `LIMIT`; or
/// `OUT_OF_MEMORY_BEST_EFFORT`. Specified in
/// `services/memmgr/docs/ipc-interface.md` § Label 12: `EXTEND_REGION`.
pub const EXTEND_REGION: u64 = 12;

/// Lower the top of a committed region ([`REGION_COMMIT`]) of the caller,
/// its base kept. Universal label, attributed by `recv.badge`.
///
/// Wire format:
/// * `data[0]` — `va_base` (the registered base).
/// * `data[1]` — `new_len_bytes` (a nonzero multiple of the 64 KiB demand
///   chunk, at most the length).
///
/// memmgr unmaps the pages past the new top, takes back the frames that
/// backed them, and releases their commitment, a bounded span a call; the
/// caller sends the same request again until `data[0]` of the reply is
/// `new_len_bytes`.
///
/// Reply: `memmgr_errors::SUCCESS` with `data[0]` the length now (also for
/// the current length); or `INVALID_ARGUMENT` (unknown badge, no committed
/// region at `va_base` that an `UNREGISTER_REGION` has not marked, or a
/// length that is zero, not a chunk multiple, or larger). Specified
/// in `services/memmgr/docs/ipc-interface.md` § Label 13:
/// `SHRINK_REGION`.
pub const SHRINK_REGION: u64 = 13;

/// Set the max of the handle's budget node, on a node handle
/// ([`NODE_HANDLE`]). `data[0]` is the max in pages, `u64::MAX` for
/// none; memmgr clamps it to the node's usage plus what its parent chain
/// has left, and on a reserve sub-node ([`SUB_NODE_RESERVE`]) first to the
/// node's current max, so that max only falls. A max below the usage reclaims and kills
/// nothing: it refuses every later charge until the usage falls below it.
/// Reply (`SUCCESS`): `data[0]` the max the node took. Specified in
/// `services/memmgr/docs/ipc-interface.md` § Label 14: `NODE_SET_MAX`.
pub const NODE_SET_MAX: u64 = 14;

/// Create a sub-node under the handle's budget node, on a node handle.
/// `data[0]` is its max in pages, `u64::MAX` for none, clamped as
/// [`NODE_SET_MAX`] clamps; `data[1]` its flags, [`SUB_NODE_RESERVE`] or
/// none, any other bit refused `INVALID_ARGUMENT`. The sub-node's slots are
/// charged to the handle's node as metadata before the clamp: `LIMIT` when a
/// max of its chain refuses them, `QUOTA` when the free pages do. Reply
/// (`SUCCESS`): `data[0]` the max it took, `caps[0]` its node handle.
/// Specified in
/// `services/memmgr/docs/ipc-interface.md` § Label 15: `NODE_CREATE`.
pub const NODE_CREATE: u64 = 15;

/// [`NODE_CREATE`] and [`CREATE_SUB_NODE`] flag (`data[1]`): make the
/// sub-node in the system reserve, so a charge to it may take the free pages
/// a node outside the reserve must leave. Honoured only under a reserve
/// parent and with a finite max, which bounds what the sub-node's subtree can
/// take of the reserve and which [`NODE_SET_MAX`] may lower but never raise;
/// refused `INVALID_ARGUMENT` otherwise. Specified in
/// `services/memmgr/docs/memory-pool.md` § Distribution policy, **System
/// reserve**.
pub const SUB_NODE_RESERVE: u64 = 1;

/// Read the usage of the handle's budget node, on a node handle. Reply
/// (`SUCCESS`): as [`QUERY_MEMORY_USAGE`], `data[0]` its own pages,
/// `data[1]` its max, `data[2]` its subtree's pages; `data[3]` its floor
/// and `data[4]` its weight ([`NODE_SET_RECLAIM`]), and `data[5]` its
/// subtree's evictable resident pages, which the floor is held against, and
/// `data[6]` its own pages charged for metadata. Specified in
/// `services/memmgr/docs/ipc-interface.md` § Label 16: `NODE_QUERY_USAGE`.
pub const NODE_QUERY_USAGE: u64 = 16;

/// Register a Notification for the limit event of the handle's budget
/// node, on a node handle. `data[0]` is the bits to send, nonzero;
/// `caps[0]` a Notification cap with Notify rights, whose ownership
/// transfers to memmgr; `caps[1]` the registrant's own memmgr SEND (a
/// copy), which names the process the registration goes with: memmgr
/// reads its badge with `SYS_ENDPOINT_BADGE`, deletes it, and drops the
/// registration when that process dies, when the handle state goes, or
/// when a later registration replaces it. memmgr sends the bits, without
/// blocking, when the node's subtree reaches its max or its max refuses a
/// charge. One registration per node: a second replaces the first.
/// Specified in
/// `services/memmgr/docs/ipc-interface.md` § Label 17:
/// `NODE_REGISTER_LIMIT`.
pub const NODE_REGISTER_LIMIT: u64 = 17;

/// Release a sub-node's handle state, on a node handle to a node made by
/// [`NODE_CREATE`] or [`CREATE_SUB_NODE`]: every handle to the node is
/// refused from then on, and the node goes once no process or charge
/// refers to it. A grant charged to the node ([`REQUEST_CHARGE_NODE`])
/// stays charged there until its holder releases it; after the reply, each
/// holder's [`REGISTER_DONATION_END`] registration is signalled. Refused for
/// a process's own node, whose handle state goes with the process. Specified
/// in `services/memmgr/docs/ipc-interface.md` § Label 18: `NODE_RELEASE`.
pub const NODE_RELEASE: u64 = 18;

/// Create a sub-node under the caller's own budget node, attributed by
/// `recv.badge`, so the caller can charge processes it creates to one
/// budget they share inside its own. `data[0]`, `data[1]`, the reply and
/// the refusals as [`NODE_CREATE`], the caller's node charged for the
/// sub-node's slots. Specified in
/// `services/memmgr/docs/ipc-interface.md` § Label 19: `CREATE_SUB_NODE`.
pub const CREATE_SUB_NODE: u64 = 19;

/// Bytes of one memmgr demand chunk, the unit a region's chunk table records
/// and `SHRINK_REGION` and [`DISCARD_RANGE`] cut and discard a region in,
/// counted from the region's base.
pub const DEMAND_CHUNK_BYTES: u64 = 64 * 1024;

/// Discard pages of a demand region of the caller, attributed by
/// `recv.badge`: memmgr unmaps them and takes back the frames that backed
/// them, and the next touch of a page of them faults in a zero-filled page.
/// A committed region keeps its commitment, so that touch is admitted as
/// its first was, and declined only in the cases
/// `services/memmgr/docs/ipc-interface.md` § Committed fault declines lists.
///
/// Wire format:
/// * `data[0]` — `va` (a whole number of 64 KiB demand chunks above the
///   region's base).
/// * `data[1]` — `len_bytes` (nonzero; a whole number of chunks, or
///   reaching the region's end).
///
/// memmgr discards a bounded span from `va` a call; the caller sends the
/// rest of the range from `data[0]` of the reply until that is `va +
/// len_bytes`.
///
/// Reply: `memmgr_errors::SUCCESS` with `data[0]` the address past the
/// pages discarded (also for a range already discarded);
/// `INVALID_ARGUMENT` (unknown badge, no region holding `va`, a region an
/// `UNREGISTER_REGION` has marked, or a range that breaks the rule above or
/// leaves the region). Specified in
/// `services/memmgr/docs/ipc-interface.md` § Label 20: `DISCARD_RANGE`.
pub const DISCARD_RANGE: u64 = 20;

/// Procmgr-only: make a range of a process's demand regions resident, for a
/// debugger's read (`procmgr_labels::MAKE_RESIDENT`). memmgr restores each
/// evicted chunk of the range from its compressed store and maps it into
/// the process, and maps an attachment's page with no copy of its own to its
/// origin, read-only; a page of an ordinary region no fault has backed stays
/// not present.
///
/// Wire format:
/// * `data[0]` — the process's memmgr badge (from its `REGISTER_PROCESS`
///   reply).
/// * `data[1]` — `va`.
/// * `data[2]` — `len_bytes` (nonzero).
///
/// memmgr makes at most a few chunks resident per request and walks only
/// the chunks that have an entry. A chunk on disk it cannot restore itself:
/// with a swap service registered with a want Notification ([`SWAP_REGISTER`])
/// it posts the chunk's slot word to the swap service, which restores it ahead
/// of a fault ([`SWAP_WANTED`]), and the reply says the range is pending
/// there; a lost chunk, or one on disk with no swap service to ask, is passed
/// over.
///
/// Reply: `memmgr_errors::SUCCESS` with `data[0]` where memmgr stopped:
/// `va + len_bytes` when the whole range is done, else the address to send
/// the request again from; `data[1]` [`RESIDENT_PENDING`] when that
/// address is a chunk on disk the swap service was asked to restore, else
/// `0`; and `data[2]` where the walk stopped: `data[0]` when not pending,
/// else past every chunk on disk memmgr posted, from which a reader that will
/// wait no longer asks again, passing those chunks over;
/// `INVALID_ARGUMENT` (unknown badge, zero length, or a range
/// past the address space); or `OUT_OF_MEMORY_BEST_EFFORT` (a chunk could
/// not be restored, for want of free RAM or a map). Specified in
/// `services/memmgr/docs/ipc-interface.md` § Label 21: `MAKE_RESIDENT`.
pub const MAKE_RESIDENT: u64 = 21;
/// [`MAKE_RESIDENT`] reply `data[1]`: memmgr stopped at a chunk on disk whose
/// slot word it posted to the swap service; the sender asks again from
/// `data[0]` once the swap service has had time to restore it.
pub const RESIDENT_PENDING: u64 = 1;
/// Swap authority only ([`SWAP_AUTHORITY`]): register the swap service.
/// `caps[0`] is a SEND on the endpoint memmgr redirects each fault on an
/// on-disk chunk to; `data[0]` the swap slots the service's partition holds,
/// each [`DEMAND_CHUNK_BYTES`]; `caps[1]`, optional, a Notification with the
/// Notify right memmgr sends `data[1]` on when [`MAKE_RESIDENT`] posts a slot
/// word for the swap service to take with [`SWAP_WANTED`]; `data[1]` is always
/// sent, nonzero with `caps[1]` and ignored without it. A registration
/// replaces the one before it and ends the write in flight, its
/// chunk staying in memmgr, compressed on its store runs or raw on its runs.
/// Reply: `SUCCESS` with `data[0]` the slots memmgr uses; `INVALID_ARGUMENT`
/// when `caps[0]` is no endpoint cap, the count is 0 or below a slot ever
/// taken, or `caps[1]` is present and no Notification with the Notify right or
/// `data[1]` is zero.
/// Specified in `services/memmgr/docs/ipc-interface.md` § Label 22:
/// `SWAP_REGISTER`.
pub const SWAP_REGISTER: u64 = 22;
/// Swap authority only: take one evicted chunk for a swap slot. `caps[0]`
/// is a Memory cap of at least [`DEMAND_CHUNK_BYTES`] memmgr writes the
/// slot's bytes into (the chunk's stream, encrypted and authenticated under
/// memmgr's per-boot key, and its tag, or a chunk held raw because its
/// stream gained nothing, its backed pages sealed alone, memmgr keeping the
/// tag). Reply: `SUCCESS` with `data[0]` the
/// slot, `data[1]` its byte count and `data[2]` its slot word, the word a
/// fault on the chunk is redirected with, or an error code; `caps[0]` moved
/// back on every reply. One write is in flight at most: a take before the
/// [`SWAP_DONE`] of the last is `INVALID_ARGUMENT`. Specified in
/// `services/memmgr/docs/ipc-interface.md` § Label 23: `SWAP_TAKE`.
pub const SWAP_TAKE: u64 = 23;
/// Swap authority only: end the write of a slot [`SWAP_TAKE`] named.
/// `data[0]` the slot, `data[1]` 0 when the slot is written, else nonzero.
/// Specified in `services/memmgr/docs/ipc-interface.md` § Label 24:
/// `SWAP_DONE`.
pub const SWAP_DONE: u64 = 24;
/// Swap authority only: hand memmgr a slot's bytes, read back for a fault
/// redirected to the swap service or ahead of one. `data[0]` the slot word
/// of the redirect or of [`SWAP_TAKE`]'s reply, `data[1]` nonzero when a
/// fault the swap service holds waits on the restore and 0 for one made ahead
/// of a fault, `caps[0]` a Memory cap holding the slot's bytes from offset 0.
/// memmgr checks the tag, decrypts, and makes the chunk resident. Reply:
/// `SUCCESS`; `RESTORE_DECLINED` with `data[0]` the decline word the swap
/// service forwards the held fault with; or `RESTORE_STALE` for a word that
/// names no chunk on disk, and for a restore a held fault waits on that memmgr
/// has no memory for while a hold is registered ([`HOLD_REGISTER`]), after
/// which the swap service resumes the held fault; `caps[0]` moved back on
/// every reply.
/// Specified in `services/memmgr/docs/ipc-interface.md` § Label 25:
/// `SWAP_RESTORE`.
pub const SWAP_RESTORE: u64 = 25;
/// Swap authority only: take the slot words of the chunks on disk
/// [`MAKE_RESIDENT`] asked for, which memmgr posted since the last request,
/// oldest first, and empty memmgr's list of them. The swap service reads each
/// slot and hands memmgr its bytes with [`SWAP_RESTORE`], ahead of a fault.
/// Reply: `SUCCESS` with `data[0]` the count, at most
/// [`SWAP_WANTED_WORDS`], and the words in `data[1]` on. Specified in
/// `services/memmgr/docs/ipc-interface.md` § Label 26: `SWAP_WANTED`.
pub const SWAP_WANTED: u64 = 26;
/// The most slot words memmgr holds for the swap service, and so the most one
/// [`SWAP_WANTED`] reply carries: a full list drops its oldest word for a new
/// one, which the reader posts again when it asks again.
pub const SWAP_WANTED_WORDS: u64 = 8;

/// Seal grants of the caller, attributed by `recv.badge`, into an immutable
/// memory object. `data[0]` is the count of grants, 1 to
/// [`SEAL_OBJECT_MAX_GRANTS`], and the words after it name each by the region
/// id its grant reply reported, in the order of the object's pages
/// ([`crate::memmgr_requests::region_ids`]). The caller
/// may hand back the grants' Memory caps with the request, which memmgr
/// deletes, and has unmapped them: memmgr seals only grants
/// no process holds a cap to, maps or has retyped, and otherwise changes
/// nothing. A grant charged to a node handle's node ([`REQUEST_CHARGE_NODE`]),
/// whose charge the object, which outlives the caller, could not return,
/// refuses the seal whole. The frames stay charged to the caller's budget
/// node until the object is freed. Reply: `SUCCESS` with `data[0]` the
/// object's pages and `caps[0]` an object handle ([`OBJECT_HANDLE`]);
/// `INVALID_ARGUMENT` (unknown badge, a count out of range or not that of the
/// ids sent, an id that names no grant of the caller or is named twice, a grant
/// charged to a node handle's node, or a grant still held, mapped or retyped);
/// `UNAUTHORIZED` (a phys-class caller); or `QUOTA` (memmgr's metadata or
/// `CSpace` is full). The seal maps nothing. A reply that does not reach the
/// caller undoes the seal.
/// Specified in `services/memmgr/docs/ipc-interface.md` § Label 27:
/// `SEAL_OBJECT`.
pub const SEAL_OBJECT: u64 = 27;
/// The most grants one [`SEAL_OBJECT`] names: the data words after the count.
pub const SEAL_OBJECT_MAX_GRANTS: u64 = 63;
/// Attach pages of a memory object as a region of the caller, attributed by
/// `recv.badge`. `caps[0]` is the object handle ([`OBJECT_HANDLE`]),
/// which memmgr deletes, or absent for the zero object, whose every page reads
/// as zeros. `data[0]` the region's base, `data[1]` its length in bytes (both
/// page-aligned, the length nonzero), `data[2]` its protection (`MAP_READ`,
/// `MAP_WRITABLE`, `MAP_EXECUTABLE`, never writable and executable both,
/// and never executable for the zero object), `data[3]` the object page the
/// region starts at (0 for the zero object), and `data[4]` the flags
/// ([`ATTACH_PRIVATE`]). A shared attachment maps the object's pages and is
/// never writable; a private one maps them until the caller writes a page,
/// which then gets a copy of its own. A text write of
/// `SYS_THREAD_WRITE_MEM` to an object page is refused while the page maps
/// the object's frame; [`MAKE_PRIVATE`] gives the page a copy first. The
/// caller's budget node is charged the region's length and its page-table
/// reservation either way, and a private attachment is committed as
/// [`REGION_COMMIT`] commits a region, so a fault in it is declined only in
/// the cases `services/memmgr/docs/ipc-interface.md` § Committed fault
/// declines lists. Reply: `SUCCESS`; `INVALID_ARGUMENT` (unknown
/// badge, a bad range, protection or flag, a cap that is no live object
/// handle, pages past the object's end, or a range overlapping a region of the
/// caller); `LIMIT` or `OUT_OF_MEMORY_BEST_EFFORT` as for a committed
/// `REGISTER_REGION`, `LIMIT` also for an object attached as often as
/// memmgr lets one be or a zero-object region longer than one zero frame
/// backs (§ Memory objects, Mapping bound, of
/// `services/memmgr/docs/memory-pool.md`), split into shorter ones; or
/// `QUOTA`. A reply that does not reach the caller
/// detaches the region again. [`UNREGISTER_REGION`] detaches it. Specified in
/// `services/memmgr/docs/ipc-interface.md` § Label 28: `ATTACH_OBJECT`.
pub const ATTACH_OBJECT: u64 = 28;
/// [`ATTACH_OBJECT`] flag (`data[4]` bit 0): attach the pages private, so
/// a write to one copies it for the caller alone. Without it the attachment
/// is shared and `MAP_WRITABLE` is refused.
pub const ATTACH_PRIVATE: u64 = 1 << 0;
/// Release an object handle's state, on an object handle: every handle to the
/// object is refused from then on, and the object's frames are freed once no
/// region attaches it. The sealer's death releases every object it sealed the
/// same way. Reply: `SUCCESS`, or `INVALID_ARGUMENT` for a handle already
/// released. Specified in `services/memmgr/docs/ipc-interface.md` § Label 29:
/// `OBJECT_RELEASE`.
pub const OBJECT_RELEASE: u64 = 29;
/// procmgr only: give each page of a range of a process's attachments that
/// maps its object's frame, or its zero frame, a copy of its own, as a write
/// fault in a private attachment does, so a debugger's text write of
/// `SYS_THREAD_WRITE_MEM` patches the process alone. The copy keeps the
/// region's protection.
///
/// Wire format:
/// * `data[0]` — the process's memmgr badge (from its `REGISTER_PROCESS`
///   reply).
/// * `data[1]` — `va`.
/// * `data[2]` — `len_bytes` (nonzero).
///
/// Pages outside every attachment, and pages with a copy already, are passed
/// over. A shared attachment's copy is promised a page as it is made; a
/// private one's was promised when it attached.
///
/// Reply: `memmgr_errors::SUCCESS` with `data[0]` where memmgr stopped:
/// `va + len_bytes` when the whole range is done, else the address to send
/// the request again from, memmgr making at most a few copies per request;
/// `INVALID_ARGUMENT` (unknown badge,
/// zero length, or a range past the address space); `QUOTA` (memmgr's
/// metadata is full); or `OUT_OF_MEMORY_BEST_EFFORT` (a shared attachment's
/// copy is refused a page, as a committed `REGISTER_REGION` is, or a copy
/// could not be made or mapped). Specified in `services/memmgr/docs/ipc-interface.md` § Label 30:
/// `MAKE_PRIVATE`.
pub const MAKE_PRIVATE: u64 = 30;
/// Procmgr-only: describe every page of a process's regions, and copy the
/// content memmgr holds of them into Memory caps the request carries, for
/// `SNAPSHOT` (`procmgr_labels::SNAPSHOT`). memmgr walks the process's
/// regions in `[cursor, end)`, demand regions and attachments alike, and
/// describes each region (its extent and the arguments that made it), then
/// each of its chunks: a chunk with an entry, and each chunk of an attachment
/// of an object other than the image the request names, by what memmgr holds
/// of each page; whole chunks with no entry by one range, whose pages are what
/// the region's origin gives. It writes the pages it holds bytes of into the
/// next pages of the destination, in page order: a chunk's backed pages from
/// its frames when it is resident, being evicted, or raw, decoded from its
/// store when it is compressed, and an attachment's pages with no copy of their
/// own from the object, for an object other than the image. It maps nothing
/// into the process, draws no frame, and evicts nothing. A chunk on disk it
/// posts to the swap service, as [`MAKE_RESIDENT`] does, and reports
/// pending; a lost one, one on disk with no swap service to ask, and one it
/// cannot read (its stored bytes fail to decode, or its frames or store runs
/// cannot be mapped) it reports with its backed pages unwritten.
///
/// Wire format (`crate::memmgr_requests::decode_capture`,
/// `crate::memmgr_capture`):
/// * `data[0]` — the process's memmgr badge (from its `REGISTER_PROCESS`
///   reply).
/// * `data[1]` — the cursor, where the walk starts: page-aligned, and the
///   base of a chunk when it lies in a region.
/// * `data[2]` — the end, past the cursor, aligned as the cursor is.
/// * `data[3]` — flags: [`CAPTURE_COUNT`], [`CAPTURE_IMAGE`], or 0.
/// * `data[4]` — the page offset into `caps[0]` where the destination starts;
///   a [`CAPTURE_COUNT`] request, which carries no destination cap, ends at
///   `data[3]`.
/// * `data[5 + i]` — the destination pages of `caps[i]`, from that offset for
///   `caps[0]`.
/// * `caps` — Memory caps with the map and write rights, then, with
///   [`CAPTURE_IMAGE`], the process's image object handle; memmgr deletes
///   each once it has served the request.
///
/// Reply: `memmgr_errors::SUCCESS` with `data[0]` the cursor the next
/// request goes on from (the end when the walk is done), `data[1]` the
/// destination pages written, `data[2]` the destination pages the chunk at
/// `data[0]` needs when the walk stopped for want of them (else 0),
/// `data[3]` the descriptor count, and the descriptors from `data[4]`
/// (`memmgr_capture::Descriptor`). With [`CAPTURE_COUNT`]: `data[0]` the
/// cursor, `data[1]` the pages a copy request would write that the process
/// does not map, and `data[2]` the chunks on disk walked whose slot word
/// memmgr posted. `INVALID_ARGUMENT`
/// (unknown badge, an end not past the cursor, a cursor or an end inside a
/// chunk, a flag bit not defined, words or caps that do not match
/// the flags, or an image
/// handle that names no live object); `OUT_OF_MEMORY_BEST_EFFORT` (the
/// kernel did not write a destination page). Specified in
/// `services/memmgr/docs/ipc-interface.md` § Label 31: `CAPTURE_CHUNKS`.
pub const CAPTURE_CHUNKS: u64 = 31;
/// [`CAPTURE_CHUNKS`] request `data[3]` bit: copy nothing, count the pages a
/// copy would write that the process does not map and the chunks on disk,
/// posting each chunk on disk to the swap service. The request carries no
/// destination cap.
pub const CAPTURE_COUNT: u64 = 1;
/// [`CAPTURE_CHUNKS`] request `data[3]` bit: the last cap is the process's
/// image object handle, whose attachments memmgr describes as the image's
/// pages and does not copy.
pub const CAPTURE_IMAGE: u64 = 1 << 1;

/// Set the floor and the weight of the handle's budget node, on a node
/// handle ([`NODE_HANDLE`]). `data[0]` is the floor in pages, 0 for
/// none: eviction never takes the evictable resident pages of the node's
/// subtree below it. `data[1]` is the weight, [`NODE_WEIGHT_MIN`] to
/// [`NODE_WEIGHT_MAX`]: above its floor the subtree is reclaimed from in
/// proportion to the pages it holds above the floor over its weight. Neither
/// reserves a free page or changes admission. Reply (`SUCCESS`): `data[0]`
/// the floor and `data[1]` the weight the node took. `INVALID_ARGUMENT` (no
/// live handle state, or a weight out of range). Specified in
/// `services/memmgr/docs/ipc-interface.md` § Label 32: `NODE_SET_RECLAIM`.
pub const NODE_SET_RECLAIM: u64 = 32;
/// The least weight [`NODE_SET_RECLAIM`] takes: reclaimed from fastest.
pub const NODE_WEIGHT_MIN: u32 = 1;
/// The weight of a node none was set on.
pub const NODE_WEIGHT_DEFAULT: u32 = 100;
/// The greatest weight [`NODE_SET_RECLAIM`] takes: reclaimed from
/// `NODE_WEIGHT_MAX` times slower than a node of [`NODE_WEIGHT_MIN`] holding
/// as much above its floor.
pub const NODE_WEIGHT_MAX: u32 = 10_000;

/// The most budget nodes a chain holds, from a node to the top, both
/// included: a top-level node is 1 deep. [`NODE_CREATE`] and
/// [`CREATE_SUB_NODE`] under a node this deep, and [`REGISTER_PROCESS`] of a
/// process whose node would go under one, are refused with
/// `memmgr_errors::LIMIT`. procmgr registers each child under its creator's
/// node or the node a `CREATE_CHARGE_NODE` handle names, so this bounds
/// nested sub-nodes, and a spawn chain only while each child is charged to its
/// creator's node.
pub const MAX_NODE_DEPTH: u32 = 256;

/// [`QUERY_POOL_STATUS`] `data[7]` and [`QUERY_PRESSURE`]
/// [`PRESSURE_LEVEL`]: the free pages no committed region is promised are at
/// or above the low threshold.
pub const PRESSURE_NORMAL: u64 = 0;
/// [`QUERY_POOL_STATUS`] `data[7]` and [`QUERY_PRESSURE`]
/// [`PRESSURE_LEVEL`]: the free pages no committed region is promised are
/// below the low threshold.
pub const PRESSURE_LOW: u64 = 1;
/// [`QUERY_POOL_STATUS`] `data[7]` and [`QUERY_PRESSURE`]
/// [`PRESSURE_LEVEL`]: the free pages no committed region is
/// promised are at or below the growth floor (the system reserve and, while
/// chunks are swapped, the restore headroom), so a grant charged to a budget
/// node outside the reserve is refused.
pub const PRESSURE_CRITICAL: u64 = 2;

/// `REQUEST_MEMORY_CAPS` flag: reply MUST contain exactly one Memory cap
/// covering all `want_pages`, or fail with
/// `memmgr_errors::OUT_OF_MEMORY_CONTIGUOUS`, as it always does for a
/// `want_pages` over [`GRANT_REPLY_PAGES`]. Bit position 0 within the flags
/// half of `data[0]`.
pub const REQUIRE_CONTIGUOUS: u32 = 1 << 0;

/// The most pages one `REQUEST_MEMORY_CAPS` reply grants, 2^18 (1 GiB): a
/// best-effort request for more gets a partial grant of this many, which the
/// caller completes with more requests, and a [`REQUIRE_CONTIGUOUS`] request
/// for more fails `memmgr_errors::OUT_OF_MEMORY_CONTIGUOUS`
/// (services/memmgr/docs/ipc-interface.md § Label 1).
pub const GRANT_REPLY_PAGES: u32 = 1 << 18;

/// `REQUEST_MEMORY_CAPS` flag (bit 1 of the flags half of `data[0]`):
/// `caps[0]` is a node handle, full or charge-only ([`NODE_CHARGE_ONLY`]),
/// and the grant is charged to its node, admitted against that node's chain
/// (`memmgr_errors::LIMIT` at a max), not to the caller's. The pages are the
/// caller's to map and release as any grant's; the caller is counted a holder
/// of the node, signalled by [`REGISTER_DONATION_END`] when the node's handle
/// state ends. Through a charge-only handle the grant is taken on the node
/// owner's behalf: at the caller's `PROCESS_DIED` memmgr revokes every
/// derivation of it, each copy the caller handed out included, before it takes
/// the grant back. memmgr reads the handle's badge with `SYS_ENDPOINT_BADGE` and
/// deletes it, and refuses a cap that is not a SEND on its endpoint carrying
/// a live node handle's key. Specified in
/// `services/memmgr/docs/ipc-interface.md` § Label 1.
pub const REQUEST_CHARGE_NODE: u32 = 1 << 1;

/// Return a charge-only handle ([`NODE_CHARGE_ONLY`]) to the handle's budget
/// node, on a node handle, full or charge-only. Reply (`SUCCESS`): `caps[0]`
/// the charge-only handle, which lives as the handle state does. Specified in
/// `services/memmgr/docs/ipc-interface.md` § Label 33: `NODE_CHARGE_HANDLE`.
pub const NODE_CHARGE_HANDLE: u64 = 33;

/// Register `caps[0]`, a Notification cap with Notify rights whose ownership
/// transfers to memmgr, to receive the bits `data[0]`, nonzero, when the
/// handle state of a node the caller holds grants charged to
/// ([`REQUEST_CHARGE_NODE`]) ends: on [`NODE_RELEASE`] or at its owner's
/// death. One registration per process: a second replaces the first, whose
/// cap memmgr deletes; it goes when the process does. Specified in
/// `services/memmgr/docs/ipc-interface.md` § Label 34:
/// `REGISTER_DONATION_END`.
pub const REGISTER_DONATION_END: u64 = 34;

/// Copy pages of a memory object into Memory caps the request carries, sent
/// on the caller's own memmgr SEND. `caps[0]` is the object handle
/// ([`OBJECT_HANDLE`]), the authority to read the object, which memmgr
/// reads with `SYS_ENDPOINT_BADGE`, so the reply comes from memmgr whoever
/// handed the caller the handle.
///
/// Wire format:
/// * `data[0]` — the first object page to copy.
/// * `data[1]` — the page offset into `caps[1]` at which the destination
///   starts.
/// * `data[2 + i]` — the destination pages of `caps[1 + i]`, from that
///   offset for `caps[1]`.
/// * `caps[0]` — the object handle.
/// * `caps[1..]` — Memory caps with the map and write rights, at most
///   `syscall_abi::MSG_CAP_SLOTS_MAX` less one; none to read only the
///   reply's words.
///
/// memmgr deletes every cap, whatever the reply.
///
/// memmgr copies the object's pages from `data[0]` on, in order, into the
/// destination, at most [`OBJECT_READ_PAGES`] of them and none past the
/// object's end. Reply: `SUCCESS` with `data[0]` the pages copied,
/// `data[1]` the object's flags ([`OBJECT_CHECKPOINT`]) and `data[2]` its
/// pages; `INVALID_ARGUMENT` (a cap that is no live object handle, a first
/// page past the object's end, or page counts that do not match the
/// destination caps one for one); or `OUT_OF_MEMORY_BEST_EFFORT` (the kernel did not write a
/// destination page). Specified in
/// `services/memmgr/docs/ipc-interface.md` § Label 35: `OBJECT_READ`.
pub const OBJECT_READ: u64 = 35;
/// The most pages one [`OBJECT_READ`] copies.
pub const OBJECT_READ_PAGES: u64 = 64;
/// [`OBJECT_READ`] reply flag (`data[1]` bit 0): the object carries the
/// checkpoint mark ([`MARK_CHECKPOINT`]).
pub const OBJECT_CHECKPOINT: u64 = 1 << 0;

/// Back pages of chunks of the caller's own regions with copies of a memory
/// object's pages, as a write fault backs a page, attributed by
/// `recv.badge`. `caps[0]` is the object handle ([`OBJECT_HANDLE`]),
/// which memmgr deletes.
///
/// Wire format:
/// * `data[0]` — the first object page the copies take.
/// * `data[1]` — `n`, the chunks, 1 to [`FILL_CHUNKS`].
/// * `data[2 + 2i]` — chunk `i`'s base: a chunk's base in a demand region
///   of the caller, or in a private attachment of the zero object; the
///   chunks in ascending order.
/// * `data[3 + 2i]` — chunk `i`'s page mask, bit `j` for its page `j`,
///   none past the chunk's pages.
///
/// Each page a mask names takes the next object page, in chunk and page
/// order, so the request copies as many object pages as its masks name bits.
/// The page is backed, charged and mapped as a write fault backs it; a page
/// no mask names stays as it is, and so does a named page that holds data
/// already, its object page passed over: a repeat of a request, after a
/// failure part way or a reply that did not arrive, backs only the named
/// pages still holding none. Reply: `SUCCESS` with
/// `data[0]` the pages backed; `INVALID_ARGUMENT` (unknown badge, no
/// delegated address space, a count out of range or not that of the chunks
/// sent, a base off a chunk of such a region or not above the one before, mask bits past a chunk, a cap that
/// is no live object handle, object pages past its end, or a named page
/// holding no data in a chunk that is not resident); `LIMIT`,
/// `OUT_OF_MEMORY_BEST_EFFORT` or `QUOTA` as for the fault that would back
/// the page, and `OUT_OF_MEMORY_BEST_EFFORT` when the request's own draws
/// evicted a chunk it names, the pages before staying backed; the
/// `INVALID_ARGUMENT` refusals come before anything is backed. Specified in
/// `services/memmgr/docs/ipc-interface.md` § Label 36: `FILL_REGION`.
pub const FILL_REGION: u64 = 36;
/// The most chunks one [`FILL_REGION`] names: a bound on the pages one
/// request backs, 64, as for [`OBJECT_READ_PAGES`].
pub const FILL_CHUNKS: u64 = 4;

/// procmgr only: mark a memory object as a checkpoint. `caps[0]` is the
/// object handle and `caps[1]` the account, a SEND on memmgr's endpoint;
/// memmgr deletes both. memmgr marks the object when the handle names a live
/// object and the account's badge is that of the process record that sealed
/// it; the mark stays with the object for its life, and [`OBJECT_READ`]
/// reports it. Reply: `SUCCESS`; or `INVALID_ARGUMENT` (a handle that names no
/// live object, or an account that is not memmgr's or names another record
/// than the object's sealer). Specified in
/// `services/memmgr/docs/ipc-interface.md` § Label 37: `MARK_CHECKPOINT`.
pub const MARK_CHECKPOINT: u64 = 37;

/// procmgr only: mark a process no-lend, when it declares itself
/// undebuggable (`procmgr_labels::DECLARE_NO_DEBUG`) or is restored from a
/// checkpoint that declared it (`procmgr_labels::CREATE_RESTORE`). From then on no
/// eviction lends a chunk of the process to a short committed draw, and each
/// chunk of it lent already is lent no more, so a restore of one of its
/// uncommitted chunks draws on the restore headroom and is never declined
/// with code 11, which would end the crash service, or hold a process it
/// waits on.
///
/// Wire format:
/// * `data[0]` — the process's memmgr badge (from its `REGISTER_PROCESS`
///   reply).
/// * `data[1]` — the address the walk of its lent chunks goes on from: 0
///   for the first request, then where the last reply stopped.
///
/// The first request sets the mark, which stays with the record for its life.
/// Each request unlends the lent chunks it reaches, visiting a bounded number
/// of regions and chunks. Reply: `SUCCESS` with `data[0]` 1 when the walk is
/// done, else 0 with `data[1]` the address to ask again from; or
/// `INVALID_ARGUMENT` (unknown badge). Specified in
/// `services/memmgr/docs/ipc-interface.md` § Label 38: `MARK_NO_LEND`.
pub const MARK_NO_LEND: u64 = 38;

/// procmgr only: count the pages of a range of a process's address space by
/// residency state, for a debugger (`procmgr_labels::QUERY_RESIDENCY`),
/// changing nothing: no chunk changes state, no age is touched and no charge
/// moves.
///
/// Wire format:
/// * `data[0]` — the process's memmgr badge (from its `REGISTER_PROCESS`
///   reply).
/// * `data[1]` — `va`, page-aligned.
/// * `data[2]` — `len_bytes`, a nonzero multiple of the page size.
/// * `data[3]` — a NUMA node `n` as `n + 1`, whose resident pages
///   [`RESIDENCY_ON_NODE`] counts; 0 for none.
///
/// memmgr walks a bounded number of regions and chunks per request, and for a
/// node reads the node of a bounded number of resident frames, each
/// request's part counted at one instant under its ledger lock, so a range
/// counted over several requests is not counted at one instant.
///
/// Reply: `memmgr_errors::SUCCESS` with word [`RESIDENCY_STOP`] where
/// memmgr stopped: `va + len_bytes` when the whole range is counted, else
/// the address to send the request again from; and the words
/// [`RESIDENCY_RESIDENT`] to [`RESIDENCY_UNREGISTERED`] the pages from `va`
/// to there in each state, which sum to those pages, and [`RESIDENCY_ON_NODE`];
/// or `INVALID_ARGUMENT` (unknown
/// badge, a `va` or length off a page, a zero length, a range past the
/// address space, or a node at or past the kernel's node count). Specified
/// in `services/memmgr/docs/ipc-interface.md` § Label 39: `QUERY_RESIDENCY`.
pub const QUERY_RESIDENCY: u64 = 39;
/// [`QUERY_RESIDENCY`] reply word: where the count stopped.
pub const RESIDENCY_STOP: usize = 0;
/// [`QUERY_RESIDENCY`] reply word: pages mapped on runs of the process's
/// own, a chunk being restored included.
pub const RESIDENCY_RESIDENT: usize = 1;
/// [`QUERY_RESIDENCY`] reply word: pages of a chunk whose eviction is in
/// flight.
pub const RESIDENCY_EVICTING: usize = 2;
/// [`QUERY_RESIDENCY`] reply word: pages held raw, waiting for a swap slot.
pub const RESIDENCY_RAW: usize = 3;
/// [`QUERY_RESIDENCY`] reply word: pages held compressed in memmgr's store.
pub const RESIDENCY_COMPRESSED: usize = 4;
/// [`QUERY_RESIDENCY`] reply word: pages the swap service is writing to a
/// swap slot.
pub const RESIDENCY_WRITING: usize = 5;
/// [`QUERY_RESIDENCY`] reply word: pages held only in a swap slot.
pub const RESIDENCY_ON_DISK: usize = 6;
/// [`QUERY_RESIDENCY`] reply word: pages whose bytes failed authentication
/// when read back from their swap slot.
pub const RESIDENCY_LOST: usize = 7;
/// [`QUERY_RESIDENCY`] reply word: pages of a registered region that hold
/// no data of the process's own: no fault backed them, or, in a memory-object
/// attachment, no write copied them.
pub const RESIDENCY_UNBACKED: usize = 8;
/// [`QUERY_RESIDENCY`] reply word: pages in no registered region.
pub const RESIDENCY_UNREGISTERED: usize = 9;
/// [`QUERY_RESIDENCY`] reply word: of the [`RESIDENCY_RESIDENT`] pages, those
/// on frames the request's node holds, 0 when it names none. A page of a
/// frame whose region no one node holds is on none. Not one of the states
/// the other words sum over.
pub const RESIDENCY_ON_NODE: usize = 10;
/// Words of a [`QUERY_RESIDENCY`] reply.
pub const RESIDENCY_WORDS: usize = 11;

/// Read the coarse pool status: the memory-pressure level and whether the
/// draw room is open. Served on every client badge, whatever its rights; the
/// pressure signal's receivers ([`REGISTER_PRESSURE`]) and every process
/// without [`POOL_STATUS`] read the level here. Read-only; no caps.
///
/// Wire format: the request carries no words. Reply (`SUCCESS`), each word a
/// level or a flag, none a size, count or total ([`pressure_reply`]):
///
/// * [`PRESSURE_LEVEL`] — the level: [`PRESSURE_NORMAL`], [`PRESSURE_LOW`]
///   or [`PRESSURE_CRITICAL`], [`QUERY_POOL_STATUS`] `data[7]`.
/// * [`PRESSURE_DRAW_OPEN`] — 1 while the draw room is open, the free pages a
///   fault on a committed page of a process outside the system reserve may
///   take ([`QUERY_POOL_STATUS`] `data[16]`) being [`DEMAND_CHUNK_BYTES`] or
///   more, room for any one committed draw; else 0.
/// * [`PRESSURE_DRAW_SHORT`] — 1 while a committed draw has found too few
///   free pages since the draw room last opened, so memmgr evicts for frames
///   until it opens again ([`QUERY_POOL_STATUS`] `data[22]`); else 0.
///
/// The three are read at one instant. Specified in
/// `services/memmgr/docs/ipc-interface.md` § Label 40: `QUERY_PRESSURE`.
pub const QUERY_PRESSURE: u64 = 40;
/// [`QUERY_PRESSURE`] reply word: the memory-pressure level.
pub const PRESSURE_LEVEL: usize = 0;
/// [`QUERY_PRESSURE`] reply word: whether the draw room is open, 1 or 0.
pub const PRESSURE_DRAW_OPEN: usize = 1;
/// [`QUERY_PRESSURE`] reply word: whether a committed draw found the free
/// pages short since the draw room last opened, 1 or 0.
pub const PRESSURE_DRAW_SHORT: usize = 2;
/// Words of a [`QUERY_PRESSURE`] reply.
pub const PRESSURE_WORDS: usize = 3;

/// Hold authority only ([`HOLD_AUTHORITY`]): register the endpoint memmgr
/// redirects each fault to that it declines for want of memory (decline codes
/// 6, 7, 8 and 11). `caps[0]` a SEND on that endpoint; `caps[1]` a SEND on
/// memmgr's endpoint of the registering process's own, whose badge names the
/// process: memmgr redirects none of its faults, and drops the registration
/// when it dies. No words. A registration replaces the one before it. Reply:
/// `SUCCESS`, or `INVALID_ARGUMENT`, both capabilities deleted. Each redirect's
/// data word 0 is a [`HoldFault`]. Specified in
/// `services/memmgr/docs/ipc-interface.md` § Label 41: `HOLD_REGISTER`.
pub const HOLD_REGISTER: u64 = 41;

/// Swap authority only: the swap service's partition is lost, so nothing can
/// be written to a slot any more. No words. No slot is free from then until
/// the next [`SWAP_REGISTER`]: [`SWAP_TAKE`] replies `SWAP_FULL`, and
/// memmgr admits no commitment against the slots. The chunks on disk and the
/// write in flight stay, the write ended with [`SWAP_DONE`] as any other.
/// Reply: `SUCCESS`. Specified in `services/memmgr/docs/ipc-interface.md`
/// § Label 42: `SWAP_LOST`.
pub const SWAP_LOST: u64 = 42;

/// Bits of a hold word the decline code takes, below the process's identity.
const HOLD_CODE_BITS: u32 = 16;
const _: () = core::assert!(HOLD_CODE_BITS + crate::badge::IDENTITY_BITS == u64::BITS);

/// What data word 4 of a fault delivered on a [`HOLD_REGISTER`] endpoint says,
/// the word 0 of memmgr's redirect: the decline code in bits 0 to 15 and
/// memmgr's identity of the faulting process in bits 16 to 63. Both are
/// memmgr's: the identity is that of the process badge memmgr minted
/// ([`REGISTER_PROCESS`]), which tells one process from another and names it to
/// nothing but memmgr, and the process chooses neither. The word is memmgr's
/// as far as no one but memmgr can send on the endpoint, which its receiver
/// sees to by giving a SEND on it to memmgr alone (docs/fault-handling.md
/// § Fault Message).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HoldFault
{
    /// memmgr's identity of the faulting process.
    pub process: u64,
    /// The code memmgr would have declined the fault with.
    pub code: u16,
}

impl HoldFault
{
    /// The fault of the process whose memmgr badge is `badge`, declined with
    /// `code`.
    #[must_use]
    pub const fn of(badge: crate::badge::Badge, code: u16) -> Self
    {
        Self {
            process: badge.identity(),
            code,
        }
    }

    /// The redirect's data word. The identity's bits past the 48 a badge holds
    /// are dropped.
    #[must_use]
    pub const fn word(self) -> u64
    {
        (self.process << HOLD_CODE_BITS) | self.code as u64
    }

    /// The fault `word` says.
    #[must_use]
    pub const fn from_word(word: u64) -> Self
    {
        let [low, high, ..] = word.to_le_bytes();
        Self {
            process: word >> HOLD_CODE_BITS,
            code: u16::from_le_bytes([low, high]),
        }
    }
}

/// The coarse pool status a [`QUERY_PRESSURE`] reply carries, which
/// [`pressure_reply`] writes and [`decode_pressure`] reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pressure
{
    /// The level: [`PRESSURE_NORMAL`], [`PRESSURE_LOW`] or
    /// [`PRESSURE_CRITICAL`].
    pub level: u64,
    /// Whether the draw room is open.
    pub draw_open: bool,
    /// Whether a committed draw found the free pages short since the draw
    /// room last opened.
    pub draw_short: bool,
}

/// The words of a [`QUERY_PRESSURE`] reply for `status`: its level, at most
/// [`PRESSURE_CRITICAL`] (a level past it reads as critical), and its two
/// flags as 1 or 0. No word can carry a size, a count or a total.
#[must_use]
pub const fn pressure_reply(status: Pressure) -> [u64; PRESSURE_WORDS]
{
    let level = if status.level > PRESSURE_CRITICAL
    {
        PRESSURE_CRITICAL
    }
    else
    {
        status.level
    };
    [level, status.draw_open as u64, status.draw_short as u64]
}

/// Read a [`QUERY_PRESSURE`] reply's words `words`: `None` unless it holds
/// [`PRESSURE_WORDS`] words, the level one of the three levels and each flag
/// 1 or 0, the forms [`pressure_reply`] writes.
#[must_use]
pub fn decode_pressure(words: &[u64]) -> Option<Pressure>
{
    let &[level, draw_open, draw_short] = words.get(..PRESSURE_WORDS)?
    else
    {
        return None;
    };
    let flag = |word: u64| match word
    {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    };
    (level <= PRESSURE_CRITICAL).then_some(())?;
    Some(Pressure {
        level,
        draw_open: flag(draw_open)?,
        draw_short: flag(draw_short)?,
    })
}

/// The operations memmgr serves on its endpoint, one per label, and the
/// kernel's fault message.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemmgrOp
{
    /// `syscall_abi::FAULT_LABEL`: a fault of a process's thread.
    Fault,
    /// [`REQUEST_MEMORY_CAPS`].
    Request,
    /// [`RELEASE_MEMORY_CAPS`].
    Release,
    /// [`REGISTER_REGION`].
    RegisterRegion,
    /// [`EXTEND_REGION`].
    ExtendRegion,
    /// [`SHRINK_REGION`].
    ShrinkRegion,
    /// [`UNREGISTER_REGION`].
    UnregisterRegion,
    /// [`DISCARD_RANGE`].
    DiscardRange,
    /// [`ATTACH_OBJECT`].
    AttachObject,
    /// [`FILL_REGION`].
    FillRegion,
    /// [`OBJECT_READ`].
    ObjectRead,
    /// [`SEAL_OBJECT`].
    SealObject,
    /// [`QUERY_PRESSURE`].
    QueryPressure,
    /// [`QUERY_MEMORY_USAGE`].
    QueryUsage,
    /// [`REGISTER_PRESSURE`].
    RegisterPressure,
    /// [`CREATE_SUB_NODE`].
    CreateSubNode,
    /// [`REGISTER_DONATION_END`].
    RegisterDonationEnd,
    /// [`QUERY_POOL_STATUS`].
    QueryPoolStatus,
    /// [`REGISTER_PROCESS`].
    RegisterProcess,
    /// [`PROCESS_DIED`].
    ProcessDied,
    /// [`DONATE_MEMORY_CAPS`].
    DonateMemory,
    /// [`DELEGATE_ASPACE`].
    DelegateAspace,
    /// [`MAKE_RESIDENT`].
    MakeResident,
    /// [`MAKE_PRIVATE`].
    MakePrivate,
    /// [`CAPTURE_CHUNKS`].
    CaptureChunks,
    /// [`MARK_CHECKPOINT`].
    MarkCheckpoint,
    /// [`MARK_NO_LEND`].
    MarkNoLend,
    /// [`QUERY_RESIDENCY`].
    QueryResidency,
    /// [`SWAP_REGISTER`].
    SwapRegister,
    /// [`SWAP_TAKE`].
    SwapTake,
    /// [`SWAP_DONE`].
    SwapDone,
    /// [`SWAP_RESTORE`].
    SwapRestore,
    /// [`SWAP_WANTED`].
    SwapWanted,
    /// [`SWAP_LOST`].
    SwapLost,
    /// [`HOLD_REGISTER`].
    HoldRegister,
    /// [`NODE_SET_MAX`].
    NodeSetMax,
    /// [`NODE_CREATE`].
    NodeCreate,
    /// [`NODE_QUERY_USAGE`].
    NodeQueryUsage,
    /// [`NODE_REGISTER_LIMIT`].
    NodeRegisterLimit,
    /// [`NODE_RELEASE`].
    NodeRelease,
    /// [`NODE_SET_RECLAIM`].
    NodeSetReclaim,
    /// [`NODE_CHARGE_HANDLE`].
    NodeChargeHandle,
    /// [`OBJECT_RELEASE`].
    ObjectRelease,
}

impl MemmgrOp
{
    /// Whether data word 0 of a request of this operation is the memmgr badge
    /// of the process it acts for, a child of procmgr's, in place of its
    /// caller. Each such operation needs [`PROCESS_AUTHORITY`], so no other
    /// caller acts for a process by naming it.
    #[must_use]
    pub const fn names_child(self) -> bool
    {
        matches!(
            self,
            Self::ProcessDied
                | Self::DelegateAspace
                | Self::MakeResident
                | Self::MakePrivate
                | Self::CaptureChunks
                | Self::MarkNoLend
                | Self::QueryResidency
        )
    }
}

/// The row of `op`, whose label is `opcode` whole, on a badge of `kind` whose
/// rights meet `rights`.
const fn row(
    op: MemmgrOp,
    opcode: u64,
    kind: Kind,
    rights: Need,
    words: Count,
    caps: Count,
) -> Row<MemmgrOp>
{
    Row {
        op,
        opcode,
        mask: WHOLE_LABEL,
        kind,
        rights,
        words,
        caps,
    }
}

/// memmgr's gate rows. A fault arrives on the badge its thread's binding
/// carries, a process's own memmgr SEND, so its row is of the client kind,
/// first, before the grants and the region labels, which are the most frequent
/// after it. A request of a variable length has the bounds its decoder reads
/// within: [`RELEASE_MEMORY_CAPS`] and [`SEAL_OBJECT`] a count and as many ids
/// as a message holds, [`CAPTURE_CHUNKS`] and [`OBJECT_READ`] a page count for
/// each destination cap, and [`FILL_REGION`] two words for each chunk. A
/// phys-class caller of [`SEAL_OBJECT`] is refused by the handler, since no
/// row requires a right to be absent.
const ROWS: [Row<MemmgrOp>; 43] = [
    fault_row(MemmgrOp::Fault, Kind::CLIENT, Need::Nothing),
    row(
        MemmgrOp::Request,
        REQUEST_MEMORY_CAPS,
        Kind::CLIENT,
        Need::Nothing,
        Count::exactly(1),
        Count::between(0, 1),
    ),
    row(
        MemmgrOp::Release,
        RELEASE_MEMORY_CAPS,
        Kind::CLIENT,
        Need::Nothing,
        Count::between(1, 64),
        Count::exactly(0),
    ),
    row(
        MemmgrOp::RegisterRegion,
        REGISTER_REGION,
        Kind::CLIENT,
        Need::Nothing,
        Count::exactly(4),
        Count::exactly(0),
    ),
    row(
        MemmgrOp::ExtendRegion,
        EXTEND_REGION,
        Kind::CLIENT,
        Need::Nothing,
        Count::exactly(2),
        Count::exactly(0),
    ),
    row(
        MemmgrOp::ShrinkRegion,
        SHRINK_REGION,
        Kind::CLIENT,
        Need::Nothing,
        Count::exactly(2),
        Count::exactly(0),
    ),
    row(
        MemmgrOp::UnregisterRegion,
        UNREGISTER_REGION,
        Kind::CLIENT,
        Need::Nothing,
        Count::exactly(2),
        Count::exactly(0),
    ),
    row(
        MemmgrOp::DiscardRange,
        DISCARD_RANGE,
        Kind::CLIENT,
        Need::Nothing,
        Count::exactly(2),
        Count::exactly(0),
    ),
    row(
        MemmgrOp::AttachObject,
        ATTACH_OBJECT,
        Kind::CLIENT,
        Need::Nothing,
        Count::exactly(5),
        Count::between(0, 1),
    ),
    row(
        MemmgrOp::FillRegion,
        FILL_REGION,
        Kind::CLIENT,
        Need::Nothing,
        Count::between(4, 10),
        Count::exactly(1),
    ),
    row(
        MemmgrOp::ObjectRead,
        OBJECT_READ,
        Kind::CLIENT,
        Need::Nothing,
        Count::between(2, 5),
        Count::between(1, 4),
    ),
    row(
        MemmgrOp::SealObject,
        SEAL_OBJECT,
        Kind::CLIENT,
        Need::Nothing,
        Count::between(2, 64),
        Count::between(0, 4),
    ),
    row(
        MemmgrOp::QueryPressure,
        QUERY_PRESSURE,
        Kind::CLIENT,
        Need::Nothing,
        Count::exactly(0),
        Count::exactly(0),
    ),
    row(
        MemmgrOp::QueryUsage,
        QUERY_MEMORY_USAGE,
        Kind::CLIENT,
        Need::Nothing,
        Count::exactly(0),
        Count::exactly(0),
    ),
    row(
        MemmgrOp::RegisterPressure,
        REGISTER_PRESSURE,
        Kind::CLIENT,
        Need::Nothing,
        Count::exactly(2),
        Count::exactly(1),
    ),
    row(
        MemmgrOp::CreateSubNode,
        CREATE_SUB_NODE,
        Kind::CLIENT,
        Need::Nothing,
        Count::exactly(2),
        Count::exactly(0),
    ),
    row(
        MemmgrOp::RegisterDonationEnd,
        REGISTER_DONATION_END,
        Kind::CLIENT,
        Need::Nothing,
        Count::exactly(1),
        Count::exactly(1),
    ),
    row(
        MemmgrOp::QueryPoolStatus,
        QUERY_POOL_STATUS,
        Kind::CLIENT,
        Need::Every(POOL_STATUS),
        Count::exactly(0),
        Count::exactly(0),
    ),
    row(
        MemmgrOp::RegisterProcess,
        REGISTER_PROCESS,
        Kind::CLIENT,
        Need::Every(PROCESS_AUTHORITY),
        Count::exactly(3),
        Count::between(0, 1),
    ),
    row(
        MemmgrOp::ProcessDied,
        PROCESS_DIED,
        Kind::CLIENT,
        Need::Every(PROCESS_AUTHORITY),
        Count::exactly(1),
        Count::exactly(0),
    ),
    row(
        MemmgrOp::DonateMemory,
        DONATE_MEMORY_CAPS,
        Kind::CLIENT,
        Need::Every(PROCESS_AUTHORITY),
        Count::exactly(0),
        Count::between(1, 4),
    ),
    row(
        MemmgrOp::DelegateAspace,
        DELEGATE_ASPACE,
        Kind::CLIENT,
        Need::Every(PROCESS_AUTHORITY),
        Count::exactly(1),
        Count::exactly(1),
    ),
    row(
        MemmgrOp::MakeResident,
        MAKE_RESIDENT,
        Kind::CLIENT,
        Need::Every(PROCESS_AUTHORITY),
        Count::exactly(3),
        Count::exactly(0),
    ),
    row(
        MemmgrOp::MakePrivate,
        MAKE_PRIVATE,
        Kind::CLIENT,
        Need::Every(PROCESS_AUTHORITY),
        Count::exactly(3),
        Count::exactly(0),
    ),
    row(
        MemmgrOp::CaptureChunks,
        CAPTURE_CHUNKS,
        Kind::CLIENT,
        Need::Every(PROCESS_AUTHORITY),
        Count::between(4, 9),
        Count::between(0, 4),
    ),
    row(
        MemmgrOp::MarkCheckpoint,
        MARK_CHECKPOINT,
        Kind::CLIENT,
        Need::Every(PROCESS_AUTHORITY),
        Count::exactly(0),
        Count::exactly(2),
    ),
    row(
        MemmgrOp::MarkNoLend,
        MARK_NO_LEND,
        Kind::CLIENT,
        Need::Every(PROCESS_AUTHORITY),
        Count::exactly(2),
        Count::exactly(0),
    ),
    row(
        MemmgrOp::QueryResidency,
        QUERY_RESIDENCY,
        Kind::CLIENT,
        Need::Every(PROCESS_AUTHORITY),
        Count::exactly(4),
        Count::exactly(0),
    ),
    row(
        MemmgrOp::SwapRegister,
        SWAP_REGISTER,
        Kind::CLIENT,
        Need::Every(SWAP_AUTHORITY),
        Count::exactly(2),
        Count::between(1, 2),
    ),
    row(
        MemmgrOp::SwapTake,
        SWAP_TAKE,
        Kind::CLIENT,
        Need::Every(SWAP_AUTHORITY),
        Count::exactly(0),
        Count::exactly(1),
    ),
    row(
        MemmgrOp::SwapDone,
        SWAP_DONE,
        Kind::CLIENT,
        Need::Every(SWAP_AUTHORITY),
        Count::exactly(2),
        Count::exactly(0),
    ),
    row(
        MemmgrOp::SwapRestore,
        SWAP_RESTORE,
        Kind::CLIENT,
        Need::Every(SWAP_AUTHORITY),
        Count::exactly(2),
        Count::exactly(1),
    ),
    row(
        MemmgrOp::SwapWanted,
        SWAP_WANTED,
        Kind::CLIENT,
        Need::Every(SWAP_AUTHORITY),
        Count::exactly(0),
        Count::exactly(0),
    ),
    row(
        MemmgrOp::SwapLost,
        SWAP_LOST,
        Kind::CLIENT,
        Need::Every(SWAP_AUTHORITY),
        Count::exactly(0),
        Count::exactly(0),
    ),
    row(
        MemmgrOp::HoldRegister,
        HOLD_REGISTER,
        Kind::CLIENT,
        Need::Every(HOLD_AUTHORITY),
        Count::exactly(0),
        Count::exactly(2),
    ),
    row(
        MemmgrOp::NodeSetMax,
        NODE_SET_MAX,
        NODE_HANDLE,
        Need::Every(NODE_RIGHT_SET_MAX),
        Count::exactly(1),
        Count::exactly(0),
    ),
    row(
        MemmgrOp::NodeCreate,
        NODE_CREATE,
        NODE_HANDLE,
        Need::Every(NODE_RIGHT_CREATE),
        Count::exactly(2),
        Count::exactly(0),
    ),
    row(
        MemmgrOp::NodeQueryUsage,
        NODE_QUERY_USAGE,
        NODE_HANDLE,
        Need::Every(NODE_RIGHT_QUERY_USAGE),
        Count::exactly(0),
        Count::exactly(0),
    ),
    row(
        MemmgrOp::NodeRegisterLimit,
        NODE_REGISTER_LIMIT,
        NODE_HANDLE,
        Need::Every(NODE_RIGHT_REGISTER_LIMIT),
        Count::exactly(1),
        Count::exactly(2),
    ),
    row(
        MemmgrOp::NodeRelease,
        NODE_RELEASE,
        NODE_HANDLE,
        Need::Every(NODE_RIGHT_RELEASE),
        Count::exactly(0),
        Count::exactly(0),
    ),
    row(
        MemmgrOp::NodeSetReclaim,
        NODE_SET_RECLAIM,
        NODE_HANDLE,
        Need::Every(NODE_RIGHT_SET_RECLAIM),
        Count::exactly(2),
        Count::exactly(0),
    ),
    row(
        MemmgrOp::NodeChargeHandle,
        NODE_CHARGE_HANDLE,
        NODE_HANDLE,
        Need::Every(NODE_RIGHT_CHARGE_HANDLE),
        Count::exactly(0),
        Count::exactly(0),
    ),
    row(
        MemmgrOp::ObjectRelease,
        OBJECT_RELEASE,
        OBJECT_HANDLE,
        Need::Nothing,
        Count::exactly(0),
        Count::exactly(0),
    ),
];

/// The table memmgr checks every request on its endpoint against.
pub const TABLE: Table<MemmgrOp, BadgeLayout> = Table::new(&ROWS);

/// Every label memmgr serves.
pub const LABELS: [u64; 42] = [
    REQUEST_MEMORY_CAPS,
    RELEASE_MEMORY_CAPS,
    REGISTER_PROCESS,
    PROCESS_DIED,
    DONATE_MEMORY_CAPS,
    QUERY_POOL_STATUS,
    REGISTER_REGION,
    DELEGATE_ASPACE,
    UNREGISTER_REGION,
    QUERY_MEMORY_USAGE,
    REGISTER_PRESSURE,
    EXTEND_REGION,
    SHRINK_REGION,
    NODE_SET_MAX,
    NODE_CREATE,
    NODE_QUERY_USAGE,
    NODE_REGISTER_LIMIT,
    NODE_RELEASE,
    CREATE_SUB_NODE,
    DISCARD_RANGE,
    MAKE_RESIDENT,
    SWAP_REGISTER,
    SWAP_TAKE,
    SWAP_DONE,
    SWAP_RESTORE,
    SWAP_WANTED,
    SEAL_OBJECT,
    ATTACH_OBJECT,
    OBJECT_RELEASE,
    MAKE_PRIVATE,
    CAPTURE_CHUNKS,
    NODE_SET_RECLAIM,
    NODE_CHARGE_HANDLE,
    REGISTER_DONATION_END,
    OBJECT_READ,
    FILL_REGION,
    MARK_CHECKPOINT,
    MARK_NO_LEND,
    QUERY_RESIDENCY,
    QUERY_PRESSURE,
    HOLD_REGISTER,
    SWAP_LOST,
];

const _: () = core::assert!(
    TABLE.serves_labels(&LABELS),
    "a memmgr label has no row, or a row no label"
);

const _: () = core::assert!(
    SEAL_OBJECT_MAX_GRANTS as usize + 1 == syscall_abi::MSG_DATA_WORDS_MAX
        && syscall_abi::MSG_DATA_WORDS_MAX == 64
        && syscall_abi::MSG_CAP_SLOTS_MAX == 4
        && crate::memmgr_capture::REQUEST_WORDS + syscall_abi::MSG_CAP_SLOTS_MAX == 9
        && FILL_CHUNKS * 2 + 2 == 10,
    "a row's counts are not its request's"
);

#[cfg(kani)]
mod proofs
{
    //! The contract of memmgr's gate table and its decoders
    //! (`crate::property`).

    use crate::property;

    /// Every label, badge, capability set and request of up to 6 data words is
    /// decided by the first check of memmgr's table that fails
    /// (`property::request_gate_holds`). The longest loop is the byte compare
    /// of the admitted request's 6 data words with the message's, 48 bytes, so
    /// an unwind bound of 50 covers it, the search of the table's 43 rows and
    /// the walks of the 4 capabilities.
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

    /// Each register flag mints its own right alone, an unknown flag is
    /// refused, and the full pool status follows its flag. No loop.
    #[kani::proof]
    fn register_flags_mint_their_rights_alone()
    {
        property::memmgr::memmgr_register_holds(kani::any());
    }

    /// No coarse reply word carries a quantity, and a coarse reply reads back
    /// as written. No loop.
    #[kani::proof]
    fn the_coarse_reply_carries_no_quantity()
    {
        let words: [u64; 4] = kani::any();
        property::memmgr::memmgr_pressure_holds(&words);
    }

    /// A hold word carries the badge's identity and the code, and nothing else
    /// of the badge. No loop.
    #[kani::proof]
    fn a_hold_word_carries_the_identity_and_the_code()
    {
        property::memmgr::hold_word_holds(kani::any(), kani::any());
    }
}

#[cfg(test)]
mod tests
{
    extern crate std;

    use super::*;

    use crate::badge::Badge;
    use crate::gate::Refusal;

    /// The badge of `kind` carrying `rights` over identity 0x40.
    fn badge(kind: Kind, rights: Rights) -> u64
    {
        Badge::new(kind, rights, 0x40).unwrap().raw()
    }

    /// The gate's decision on `label` badged `badge`, with the least words and
    /// capabilities its row admits.
    fn decide(label: u64, badge: u64) -> Result<MemmgrOp, Refusal>
    {
        let row = ROWS.iter().find(|r| r.opcode == label).unwrap();
        TABLE
            .admit(
                label,
                badge,
                usize::from(row.words.least()),
                usize::from(row.caps.least()),
            )
            .map(|admission| admission.op)
    }

    /// The labels served on `badge`.
    fn served(badge: u64) -> std::vec::Vec<u64>
    {
        LABELS
            .into_iter()
            .filter(|&label| decide(label, badge).is_ok())
            .collect()
    }

    // Defect caught: a label served to a process without the authority it
    // needs: a process-management label to any client, the swap labels or the
    // hold's registration to a process, the machine's memory shape to a
    // session's process.
    #[test]
    fn each_client_right_admits_its_own_labels_and_no_right_the_rest()
    {
        const PROCESS: [u64; 10] = [
            REGISTER_PROCESS,
            PROCESS_DIED,
            DONATE_MEMORY_CAPS,
            DELEGATE_ASPACE,
            MAKE_RESIDENT,
            MAKE_PRIVATE,
            CAPTURE_CHUNKS,
            MARK_CHECKPOINT,
            MARK_NO_LEND,
            QUERY_RESIDENCY,
        ];
        const SWAP: [u64; 6] = [
            SWAP_REGISTER,
            SWAP_TAKE,
            SWAP_DONE,
            SWAP_RESTORE,
            SWAP_WANTED,
            SWAP_LOST,
        ];
        for (right, labels) in [
            (PROCESS_AUTHORITY, &PROCESS[..]),
            (SWAP_AUTHORITY, &SWAP[..]),
            (POOL_STATUS, &[QUERY_POOL_STATUS][..]),
            (HOLD_AUTHORITY, &[HOLD_REGISTER][..]),
        ]
        {
            let others = Rights::from_raw(CLIENT_RIGHTS.raw() & !right.raw()).unwrap();
            for &label in labels
            {
                assert!(decide(label, badge(Kind::CLIENT, right)).is_ok(), "{label}");
                assert_eq!(
                    decide(label, badge(Kind::CLIENT, others)),
                    Err(Refusal::MissingRight),
                    "label {label}"
                );
            }
        }
        // Every process may use its own memory, and read the coarse status.
        let any = served(badge(Kind::CLIENT, Rights::NONE));
        assert_eq!(
            any,
            [
                REQUEST_MEMORY_CAPS,
                RELEASE_MEMORY_CAPS,
                REGISTER_REGION,
                UNREGISTER_REGION,
                QUERY_MEMORY_USAGE,
                REGISTER_PRESSURE,
                EXTEND_REGION,
                SHRINK_REGION,
                CREATE_SUB_NODE,
                DISCARD_RANGE,
                SEAL_OBJECT,
                ATTACH_OBJECT,
                REGISTER_DONATION_END,
                OBJECT_READ,
                FILL_REGION,
                QUERY_PRESSURE,
            ]
        );
    }

    // Defect caught: a request that names the process it acts for admitted from
    // a caller other than procmgr, so any process takes another's stripe, or
    // admitted without the word that names it.
    #[test]
    fn only_procmgr_acts_for_a_process_it_names()
    {
        let mut named = 0;
        for row in ROWS.iter().filter(|row| row.op.names_child())
        {
            assert_eq!(row.kind, Kind::CLIENT);
            assert_eq!(row.rights, Need::Every(PROCESS_AUTHORITY));
            assert!(row.words.least() >= 1);
            named += 1;
        }
        assert_eq!(named, 7);
    }

    // Defect caught: a handle served a label of another kind, two node labels
    // sharing one right, or a charge-only handle served more than reading the
    // usage and returning a charge-only handle.
    #[test]
    fn a_handle_is_served_the_labels_of_its_kind_and_rights_alone()
    {
        const NODE: [u64; 7] = [
            NODE_SET_MAX,
            NODE_CREATE,
            NODE_QUERY_USAGE,
            NODE_REGISTER_LIMIT,
            NODE_RELEASE,
            NODE_SET_RECLAIM,
            NODE_CHARGE_HANDLE,
        ];
        assert_eq!(served(badge(NODE_HANDLE, NODE_HANDLE_RIGHTS)), NODE);
        assert_eq!(
            served(badge(NODE_HANDLE, NODE_CHARGE_ONLY)),
            [NODE_QUERY_USAGE, NODE_CHARGE_HANDLE]
        );
        assert_eq!(served(badge(NODE_HANDLE, NODE_REGISTER)), [0u64; 0]);
        for bit in 0..12
        {
            let right = Rights::from_raw(1 << bit).unwrap();
            let count = served(badge(NODE_HANDLE, right)).len();
            let label = NODE_HANDLE_RIGHTS.contains(right) && right != NODE_REGISTER;
            assert_eq!(count, usize::from(label), "right {bit}");
        }
        assert_eq!(served(badge(OBJECT_HANDLE, Rights::NONE)), [OBJECT_RELEASE]);
        let unused = badge(Kind::new::<3>(), Rights::from_raw(0xFFF).unwrap());
        assert_eq!(served(unused), [0u64; 0]);
    }

    // Defect caught: a fault carrying capabilities, which no kernel delivery
    // does, reaching the fault handler, or a fault on a handle's badge.
    #[test]
    fn a_fault_is_served_on_a_client_badge_with_no_capability()
    {
        let fault = syscall_abi::FAULT_LABEL;
        let client = badge(Kind::CLIENT, Rights::NONE);
        for words in [4, 5]
        {
            assert_eq!(
                TABLE.admit(fault, client, words, 0).map(|a| a.op),
                Ok(MemmgrOp::Fault)
            );
        }
        let node = badge(NODE_HANDLE, NODE_HANDLE_RIGHTS);
        for (badge, words, caps, refusal) in [
            (client, 4, 1, Refusal::CapCount),
            (client, 3, 0, Refusal::WordCount),
            (node, 4, 0, Refusal::WrongKind),
        ]
        {
            assert_eq!(
                TABLE.admit(fault, badge, words, caps).map(|a| a.op),
                Err(refusal)
            );
        }
    }

    // Defect caught: a register flag minting a right it does not name, an
    // unknown flag registered rather than refused, or a process badge minted
    // with the swap, the process or the hold authority.
    #[test]
    fn register_flags_mint_their_rights_alone()
    {
        assert_eq!(register_rights(0), Some(Rights::NONE));
        assert_eq!(register_rights(REGISTER_PHYS_CLASS), Some(PHYS_CLASS));
        assert_eq!(register_rights(REGISTER_POOL_STATUS), Some(POOL_STATUS));
        assert_eq!(
            register_rights(REGISTER_FLAGS),
            Some(PHYS_CLASS.union(POOL_STATUS))
        );
        for flag in [
            REGISTER_RESERVE,
            REGISTER_MAX,
            REGISTER_NODE_HANDLE,
            REGISTER_CHARGE_NODE,
        ]
        {
            assert_eq!(register_rights(flag), Some(Rights::NONE), "flag {flag:#x}");
        }
        for bit in 0..u64::BITS
        {
            let flag = 1u64 << bit;
            let rights = register_rights(flag);
            assert_eq!(rights.is_some(), REGISTER_FLAGS & flag != 0, "bit {bit}");
            let rights = rights.unwrap_or(Rights::NONE);
            let authorities = SWAP_AUTHORITY
                .union(PROCESS_AUTHORITY)
                .union(HOLD_AUTHORITY);
            assert!(!rights.intersects(authorities));
        }
    }

    // Defect caught: the code's bits running into the identity's, so one
    // process's faults count as another's, or a right or the kind of the badge
    // carried into the word.
    #[test]
    fn a_hold_word_keeps_the_identity_and_the_code_apart()
    {
        for identity in [0, 1, 0xffff, 0x8000_0000_0001, crate::badge::IDENTITY_MASK]
        {
            let badge = Badge::new(Kind::CLIENT, PHYS_CLASS, identity).unwrap();
            for code in [0, 6, 11, u16::MAX]
            {
                let fault = HoldFault::of(badge, code);
                assert_eq!((fault.process, fault.code), (identity, code));
                assert_eq!(fault.word(), identity * 0x1_0000 + u64::from(code));
                assert_eq!(HoldFault::from_word(fault.word()), fault);
            }
        }
    }

    // Defect caught: a coarse reply carrying a size, a count or a total (the
    // draw room's bytes, a page count), which would give every session
    // process the machine's memory shape: every word of every reply is a
    // level or a flag, whatever the pool holds.
    #[test]
    fn no_word_of_the_coarse_reply_carries_a_quantity()
    {
        for level in [0, 1, 2, 3, 64, 1 << 20, u64::MAX]
        {
            for draw_open in [false, true]
            {
                for draw_short in [false, true]
                {
                    let status = Pressure {
                        level,
                        draw_open,
                        draw_short,
                    };
                    let words = pressure_reply(status);
                    assert!(words[PRESSURE_LEVEL] <= PRESSURE_CRITICAL);
                    assert!(words[PRESSURE_DRAW_OPEN] <= 1);
                    assert!(words[PRESSURE_DRAW_SHORT] <= 1);
                    let read = decode_pressure(&words).unwrap();
                    assert_eq!(read.level, level.min(PRESSURE_CRITICAL));
                    assert_eq!((read.draw_open, read.draw_short), (draw_open, draw_short));
                }
            }
        }
    }

    // Defect caught: a reader taking a malformed or short reply (a word
    // past its range, a refusal's zero tail) as a status.
    #[test]
    fn a_malformed_coarse_reply_is_refused()
    {
        assert_eq!(decode_pressure(&[0, 0]), None);
        assert_eq!(decode_pressure(&[PRESSURE_CRITICAL + 1, 0, 0]), None);
        assert_eq!(decode_pressure(&[0, 2, 0]), None);
        assert_eq!(decode_pressure(&[0, 0, 4096]), None);
        assert_eq!(
            decode_pressure(&[PRESSURE_LOW, 1, 0, 99]),
            Some(Pressure {
                level: PRESSURE_LOW,
                draw_open: true,
                draw_short: false,
            })
        );
    }
}
