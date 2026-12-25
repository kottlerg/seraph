// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/memmgr.rs

//! Memmgr / heap allocator surface.

use std::collections::BTreeMap;
use std::os::seraph::{current_ipc_buf, startup_info};

use ipc::badge::{Kind, Rights};
use ipc::gate::{BadgeLayout, Refusal, refusal_of};
use ipc::memmgr_labels::MemmgrOp;
use syscall_abi::{MSG_CAP_SLOTS_MAX, MSG_DATA_WORDS_MAX};

use crate::bootstrap::Caps;
use crate::ipc_util::gate::GateCheck;
use crate::runner::Phase;

pub fn phases() -> &'static [Phase]
{
    &[
        Phase {
            name: "alloc",
            run: alloc_phase,
        },
        Phase {
            name: "churn",
            run: churn_phase,
        },
        Phase {
            name: "alloc_grow",
            run: alloc_grow_phase,
        },
        Phase {
            name: "memmgr_request_gate",
            run: request_gate_phase,
        },
        Phase {
            name: "memmgr_donate_unauthorized",
            run: donate_unauthorized_phase,
        },
        Phase {
            name: "memmgr_stray_cap_flood",
            run: stray_cap_flood_phase,
        },
        Phase {
            name: "memmgr_memory_usage",
            run: memory_usage_phase,
        },
        Phase {
            name: "grant_retyped_unmappable",
            run: grant_retyped_unmappable_phase,
        },
        Phase {
            name: "cspace_slot_budget",
            run: cspace_slot_budget_phase,
        },
        Phase {
            name: "cspace_headroom",
            run: cspace_headroom_phase,
        },
        Phase {
            name: "cspace_zero_slots",
            run: cspace_zero_slots_phase,
        },
        Phase {
            name: "object_slab_release",
            run: object_slab_release_phase,
        },
        Phase {
            name: "frame_reclaim_live_object",
            run: frame_reclaim_live_object_phase,
        },
        Phase {
            name: "frame_reclaim_mapped_release",
            run: frame_reclaim_mapped_release_phase,
        },
        Phase {
            name: "frame_reclaim_held_cap_release",
            run: frame_reclaim_held_cap_release_phase,
        },
        Phase {
            name: "phys_base_withheld",
            run: phys_base_withheld_phase,
        },
        Phase {
            name: "memmgr_frame_scrub",
            run: frame_scrub_phase,
        },
        Phase {
            name: "memmgr_pressure",
            run: pressure_phase,
        },
    ]
}

/// Role token for [`reclaim_child_main`].
const RECLAIM_CHILD_ROLE: &str = "reclaim-child";

/// Child-mode dispatch for argv tokens this module owns. The matching arm
/// parks until its spawner kills it, or exits through `std::process::exit`
/// on a setup failure; on a miss control returns to the caller.
pub fn reentry_main(role: &str)
{
    if role == RECLAIM_CHILD_ROLE
    {
        reclaim_child_main();
    }
    if role == SCRUB_CHILD_ROLE
    {
        scrub_child_main();
    }
}

/// All-RAM-accounted identity check. Registered last (see [`super::all`]) so
/// init's reap donations have almost always landed; the poll closes the
/// residual race in any case.
pub fn identity() -> &'static [Phase]
{
    &[Phase {
        name: "ram_accounted_identity",
        run: ram_accounted_identity_phase,
    }]
}

pub fn alloc_phase(_: &Caps)
{
    let boxed: Box<u64> = Box::new(0xDEAD_BEEF_CAFE_BABE);
    std::os::seraph::log!("alloc: Box<u64>={:#018x}", *boxed);

    let mut v: Vec<u64> = Vec::new();
    for i in 0u64..64
    {
        v.push(i);
    }
    let sum: u64 = v.iter().sum();
    std::os::seraph::log!("alloc: Vec sum(0..64)={sum}");
    let popped = v.pop().unwrap_or(0);
    std::os::seraph::log!("alloc: Vec::pop={popped}");

    let mut s = String::new();
    for _ in 0..8
    {
        s.push_str("seraph ");
    }
    std::os::seraph::log!("alloc: String::len={}", s.len() as u64);

    let mut m: BTreeMap<u64, u64> = BTreeMap::new();
    for k in 0u64..16
    {
        m.insert(k, k.checked_mul(100).expect("BTreeMap value overflowed"));
    }
    std::os::seraph::log!("alloc: BTreeMap::len={}", m.len() as u64);
    if let Some(&v10) = m.get(&10)
    {
        std::os::seraph::log!("alloc: BTreeMap[10]={v10}");
    }

    drop(boxed);
    drop(v);
    drop(s);
    drop(m);
}

pub fn churn_phase(_: &Caps)
{
    const ITERS: u32 = 10_000;
    let mut seed: u32 = 0x1337_BEEF;
    let mut keep: Vec<Vec<u8>> = Vec::with_capacity(8);
    for i in 0..ITERS
    {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        let size: usize = match seed & 0xF
        {
            0 => 1,
            1 => 5,
            2 => 10,
            3 => 17,
            4 => 23,
            5 => 31,
            6 => 63,
            7 => 77,
            8 => 128,
            9 => 200,
            10 => 500,
            11 => 777,
            _ => ((seed >> 4) & 0x3FF) as usize + 1,
        };
        let capacity = (size / 2).checked_add(1).expect("capacity overflowed");
        let mut v: Vec<u8> = Vec::with_capacity(capacity);
        for b in 0..size
        {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "the mask keeps the low byte, so the cast to u8 drops nothing"
            )]
            v.push((b & 0xFF) as u8);
        }
        assert_eq!(v.len(), size, "push count mismatch at iter {i}");
        if i.trailing_zeros() >= 3
        {
            keep.push(v);
            if keep.len() > 8
            {
                let _ = keep.remove(0);
            }
        }
    }
    drop(keep);
}

#[expect(
    clippy::cast_possible_truncation,
    reason = "every cast to u8 in the phase takes an index masked to its low byte or a counter \
              below 8, so none drops a bit"
)]
pub fn alloc_grow_phase(_: &Caps)
{
    const BIG: usize = 600 * 1024;

    let mut big: Vec<u8> = Vec::with_capacity(BIG);
    for i in 0..BIG
    {
        big.push((i & 0xFF) as u8);
    }
    assert_eq!(big.len(), BIG, "grow-path push count mismatch");

    for &idx in &[0, 1, 4095, 4096, 65_535, 65_536, BIG / 2, BIG - 1]
    {
        let expected = (idx & 0xFF) as u8;
        assert_eq!(
            *big.get(idx)
                .expect("grow buffer index within the pushed length"),
            expected,
            "grow buffer[{idx}] mismatch"
        );
    }

    let mut small: Vec<Vec<u8>> = Vec::with_capacity(8);
    for k in 0..8usize
    {
        small.push(vec![k as u8; 1024]);
    }
    for (k, v) in small.iter().enumerate()
    {
        assert_eq!(v.len(), 1024);
        assert_eq!(*v.first().expect("small buffer holds 1024 bytes"), k as u8);
    }

    drop(small);
    drop(big);

    let post: Vec<u32> = (0..4096u32).collect();
    assert_eq!(post.last().copied(), Some(4095));
}

/// Call memmgr over svctest's own badged endpoint, panicking with `what` if
/// the call itself fails.
fn memmgr_call(msg: &ipc::IpcMessage, what: &str) -> ipc::IpcMessage
{
    // SAFETY: `current_ipc_buf` is this thread's kernel-registered IPC buffer.
    let reply = unsafe { ipc::ipc_call(startup_info().memmgr_endpoint, msg, current_ipc_buf()) };
    // Every cap the request carries is gone whatever the outcome: one the
    // call moved has a stale handle, whose delete fails, and one a failed
    // call or a refused transfer left here is freed (docs/ipc-design.md
    // § Message Format).
    for &cap in msg.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
    reply.unwrap_or_else(|e| panic!("memmgr {what} ipc_call failed: {e:?}"))
}

/// Request a contiguous grant of `pages` pages from memmgr:
/// `Ok((grant cap, region id))`, or `Err` with memmgr's error label.
pub(crate) fn try_request_contiguous(pages: u32) -> Result<(u64, u64), u64>
{
    let want = u64::from(pages) | (u64::from(ipc::memmgr_labels::REQUIRE_CONTIGUOUS) << 32);
    let req = ipc::IpcMessage::builder(ipc::memmgr_labels::REQUEST_MEMORY_CAPS)
        .word(0, want)
        .build();
    let reply = memmgr_call(&req, "REQUEST_MEMORY_CAPS");
    if reply.label != ipc::memmgr_errors::SUCCESS
    {
        return Err(reply.label);
    }
    let grant = *reply
        .caps()
        .first()
        .expect("REQUEST_MEMORY_CAPS returned no cap");
    // One cap: data[1] is its page count, data[2] its region id.
    Ok((grant, reply.word(2)))
}

/// Request a one-page grant from memmgr: `(grant cap, region id)`.
fn request_one_page() -> (u64, u64)
{
    try_request_contiguous(1)
        .unwrap_or_else(|label| panic!("REQUEST_MEMORY_CAPS status {label:#x}"))
}

/// Drop the grant cap and hand its region back to memmgr.
pub(crate) fn release_grant(grant: u64, region_id: u64)
{
    syscall::cap_delete(grant).expect("cap_delete of grant");
    let release = ipc::IpcMessage::builder(ipc::memmgr_labels::RELEASE_MEMORY_CAPS)
        .word(0, 1)
        .word(1, region_id)
        .build();
    let reply = memmgr_call(&release, "RELEASE_MEMORY_CAPS");
    assert_eq!(
        reply.label,
        ipc::memmgr_errors::SUCCESS,
        "RELEASE_MEMORY_CAPS status"
    );
}

/// memmgr's `QUERY_POOL_STATUS` free total (`data[3]`) and largest free run
/// (`data[5]`), in bytes.
pub(crate) fn pool_free_and_largest() -> (u64, u64)
{
    let req = ipc::IpcMessage::builder(ipc::memmgr_labels::QUERY_POOL_STATUS).build();
    let reply = memmgr_call(&req, "QUERY_POOL_STATUS");
    assert_eq!(
        reply.label,
        ipc::memmgr_errors::SUCCESS,
        "QUERY_POOL_STATUS status"
    );
    (reply.word(3), reply.word(5))
}

/// memmgr's pool as a grant to svctest, a node outside the reserve, is
/// admitted against it, in bytes, from one `QUERY_POOL_STATUS`: the free
/// bytes outside `promised` (`data[17]`), which the grant and an uncommitted
/// demand fault draw from, the largest free run (`data[5]`), and the growth
/// floor (`data[11]`) they may not take (services/memmgr/docs/ipc-interface.md
/// § Label 6).
pub(crate) fn pool_admissible() -> PoolAdmissible
{
    let req = ipc::IpcMessage::builder(ipc::memmgr_labels::QUERY_POOL_STATUS).build();
    let reply = memmgr_call(&req, "QUERY_POOL_STATUS");
    assert_eq!(
        reply.label,
        ipc::memmgr_errors::SUCCESS,
        "QUERY_POOL_STATUS status"
    );
    PoolAdmissible {
        free: reply.word(3),
        uncommitted: reply.word(17),
        largest: reply.word(5),
        floor: reply.word(11),
    }
}

/// What [`pool_admissible`] read, in bytes.
#[derive(Clone, Copy, Default)]
pub(crate) struct PoolAdmissible
{
    /// Free bytes (`data[3]`).
    pub(crate) free: u64,
    /// Free bytes outside `promised` (`data[17]`).
    pub(crate) uncommitted: u64,
    /// Bytes of the largest free run (`data[5]`).
    pub(crate) largest: u64,
    /// The growth floor (`data[11]`).
    pub(crate) floor: u64,
}

/// memmgr's growth floor (`QUERY_POOL_STATUS` `data[11]`), in bytes: the free
/// bytes outside `promised` a grant to svctest, which is outside the reserve,
/// may not take, the system reserve and, while chunks are swapped, the restore
/// headroom above it.
pub(crate) fn pool_growth_floor() -> u64
{
    let req = ipc::IpcMessage::builder(ipc::memmgr_labels::QUERY_POOL_STATUS).build();
    let reply = memmgr_call(&req, "QUERY_POOL_STATUS");
    assert_eq!(
        reply.label,
        ipc::memmgr_errors::SUCCESS,
        "QUERY_POOL_STATUS status"
    );
    reply.word(11)
}

/// svctest's own budget usage from memmgr's `QUERY_MEMORY_USAGE`, in pages:
/// `(own, max, subtree)`.
pub(crate) fn memory_usage() -> (u64, u64, u64)
{
    let req = ipc::IpcMessage::builder(ipc::memmgr_labels::QUERY_MEMORY_USAGE).build();
    let reply = memmgr_call(&req, "QUERY_MEMORY_USAGE");
    assert_eq!(
        reply.label,
        ipc::memmgr_errors::SUCCESS,
        "QUERY_MEMORY_USAGE status"
    );
    (reply.word(0), reply.word(1), reply.word(2))
}

/// Pages of the grant [`memory_usage_phase`] takes and releases.
const USAGE_GRANT_PAGES: u32 = 3;

/// memmgr charges a grant to svctest's budget node and uncharges its release:
/// a contiguous grant of [`USAGE_GRANT_PAGES`] raises the pages
/// `QUERY_MEMORY_USAGE` reports by that count, and its release lowers them
/// back. svctest's node has no max (procmgr asks none), and its subtree holds
/// at least its own pages. Nothing between the queries allocates or touches
/// new stack, so no demand fault charges a page meanwhile; svctest deletes the
/// grant cap before the release, so memmgr pools the run at once rather than
/// deferring it charged.
pub fn memory_usage_phase(_: &Caps)
{
    let (own, max, subtree) = memory_usage();
    assert_eq!(max, u64::MAX, "svctest's budget node has a max");
    assert!(
        subtree >= own,
        "subtree usage {subtree} below own usage {own}"
    );
    let (grant, region_id) = try_request_contiguous(USAGE_GRANT_PAGES)
        .unwrap_or_else(|label| panic!("REQUEST_MEMORY_CAPS status {label:#x}"));
    let (granted, _, _) = memory_usage();
    release_grant(grant, region_id);
    let (released, _, _) = memory_usage();
    assert_eq!(
        granted,
        own.checked_add(u64::from(USAGE_GRANT_PAGES))
            .expect("usage overflowed"),
        "usage after a {USAGE_GRANT_PAGES}-page grant (before {own})"
    );
    assert_eq!(released, own, "usage after the grant's release");
    std::os::seraph::log!("memmgr_memory_usage: usage {own} -> {granted} -> {released} pages");
}

/// memmgr's gate, as the badge of `send` meets it: every check of
/// [`GateCheck`] that memmgr's table has a refusal for, on a badge of the kind
/// `kind` with the rights `rights`. An unknown label is refused; so is every
/// label served on another kind, every label whose right the badge lacks, and
/// every other label with a data word or a capability fewer or more than its
/// row admits.
pub(crate) fn refuses_by_table(send: u64, kind: Kind, rights: Rights, phase: &str)
{
    let gate: GateCheck<'_, MemmgrOp, BadgeLayout> = GateCheck {
        table: &ipc::memmgr_labels::TABLE,
        send,
        server: "memmgr",
        phase,
    };
    gate.refuses_unknown_label();
    for label in ipc::memmgr_labels::LABELS
    {
        let row = gate
            .table
            .rows()
            .iter()
            .find(|row| row.matches(label))
            .unwrap_or_else(|| panic!("{phase}: memmgr's label {label:#x} has no row"));
        if row.kind != kind
        {
            gate.refuses_wrong_kind(label);
            continue;
        }
        if !row.rights.met_by(rights)
        {
            gate.refuses_missing_right(label);
            continue;
        }
        if row.words.least() > 0
        {
            gate.refuses_too_few_words(label);
        }
        if usize::from(row.words.most()) < MSG_DATA_WORDS_MAX
        {
            gate.refuses_extra_words(label);
        }
        if row.caps.least() > 0
        {
            gate.refuses_too_few_caps(label);
        }
        if usize::from(row.caps.most()) < MSG_CAP_SLOTS_MAX
        {
            gate.refuses_extra_caps(label);
        }
    }
}

/// memmgr's gate on svctest's own badge, a process's outside a session's tree
/// ([`refuses_by_table`]). The phases that hold a node handle, a charge-only
/// one, an object handle and the swap authority check those.
pub fn request_gate_phase(_: &Caps)
{
    refuses_by_table(
        startup_info().memmgr_endpoint,
        Kind::CLIENT,
        ipc::memmgr_labels::POOL_STATUS,
        "memmgr_request_gate",
    );
}

/// A `DONATE_MEMORY_CAPS` from a client other than procmgr is refused by
/// memmgr's gate for the right it lacks. The donated cap is a derivation of a one-page grant svctest
/// still holds, the aliasing donation the gate exists to stop: memmgr would
/// otherwise put a frame it lent to svctest back into its free pool.
pub fn donate_unauthorized_phase(_: &Caps)
{
    let (grant, region_id) = request_one_page();

    let alias = syscall::cap_derive(grant, syscall::RIGHTS_ALL).expect("cap_derive of grant");
    let donate = ipc::IpcMessage::builder(ipc::memmgr_labels::DONATE_MEMORY_CAPS)
        .cap(alias)
        .build();
    let reply = memmgr_call(&donate, "DONATE_MEMORY_CAPS");
    assert_eq!(
        refusal_of(&reply),
        Some(Refusal::MissingRight),
        "DONATE_MEMORY_CAPS from a non-procmgr client was not refused \
         (accepted_caps={}, accepted_pages={})",
        reply.word(0),
        reply.word(1)
    );

    release_grant(grant, region_id);
}

/// Page-sized wait sets [`object_slab_release_phase`] creates and deletes.
const RELEASE_CHURN: u32 = 64;

/// Members of each of those wait sets: a 512-member set is a four-page
/// retype class in a five-page grant, well past the sub-page classes.
const RELEASE_WS_MEMBERS: u32 = 512;

/// One step of [`object_slab_release_phase`]'s churn: retype a
/// [`RELEASE_WS_MEMBERS`]-member wait set from its dedicated grant, delete
/// it, and release the grant. Returns the pages `QUERY_MEMORY_USAGE` charges
/// svctest while the set is live; `step` names the step in a failure.
fn release_churn_step(step: u32) -> u64
{
    let (ws, grant) = std::os::seraph::object_slab_retype_reclaimable(
        std::os::seraph::wait_set_retype_bytes(u64::from(RELEASE_WS_MEMBERS)),
        |slab| syscall::wait_set_create(slab, RELEASE_WS_MEMBERS).ok(),
    )
    .unwrap_or_else(|| panic!("object_slab_release: wait set {step} not created"));
    let grant =
        grant.unwrap_or_else(|| panic!("object_slab_release: wait set {step} returned no grant"));
    let (held, _, _) = memory_usage();
    syscall::cap_delete(ws)
        .unwrap_or_else(|e| panic!("object_slab_release: delete {step} failed ({e})"));
    std::os::seraph::object_slab_release(grant);
    held
}

/// `std::os::seraph::object_slab_retype_reclaimable` returns the dedicated
/// grant of a page-sized retype and none for a sub-page one, and
/// `object_slab_release` returns that grant's run to memmgr's free pool.
///
/// The measure is svctest's own budget charge (`QUERY_MEMORY_USAGE`
/// `data[0]`), which no other process moves: memmgr charges a grant to
/// svctest when it grants it and uncharges the run only when the run rejoins
/// the free pool, a released run held on the deferred list staying charged
/// (services/memmgr/docs/ipc-interface.md § Label 10). Each of
/// [`RELEASE_CHURN`] page-sized wait sets raises the charge by at least its
/// retype class while it is live, and its delete and release bring the charge
/// back to the baseline exactly. Without the release the churn would strand
/// about 320 pages until svctest exits.
///
/// A first step runs before the baseline is read: it touches the stack and
/// the `CSpace` slots the measured steps use, so no demand fault and no
/// slot-page funding charges svctest during them, and each step frees the
/// slots it takes.
pub fn object_slab_release_phase(_: &Caps)
{
    let small = std::os::seraph::object_slab_retype_reclaimable(
        std::os::seraph::wait_set_retype_bytes(2),
        |slab| syscall::wait_set_create(slab, 2).ok(),
    )
    .expect("object_slab_release: two-member wait set");
    assert!(
        small.1.is_none(),
        "object_slab_release: a sub-page retype returned a grant"
    );
    let _ = syscall::cap_delete(small.0);

    let _ = release_churn_step(RELEASE_CHURN);
    let (base, _, _) = memory_usage();
    let class_pages = std::os::seraph::wait_set_retype_bytes(u64::from(RELEASE_WS_MEMBERS))
        .div_ceil(syscall_abi::PAGE_SIZE);
    let floor = base
        .checked_add(class_pages)
        .expect("object_slab_release: charge overflowed");
    for i in 0..RELEASE_CHURN
    {
        let held = release_churn_step(i);
        let (released, _, _) = memory_usage();
        assert!(
            held >= floor,
            "object_slab_release: wait set {i} live, charge {held} pages, \
             below baseline {base} + {class_pages}"
        );
        assert_eq!(
            released, base,
            "object_slab_release: charge after releasing wait set {i} (live {held})"
        );
    }
    std::os::seraph::log!(
        "object_slab_release: {RELEASE_CHURN} page-sized wait sets released, charge back to {base} \
         pages after each"
    );
}

/// A process cannot map the slot pages it funded its own `CSpace` with. A
/// one-page memmgr grant augments svctest's `CSpace`, and `mem_map` of that
/// page, writable or read-only, is refused with `InvalidArgument` (the
/// retype/map boundary of docs/capability-model.md § Typed Memory). The
/// donated page stays in the `CSpace`'s pool until svctest exits; memmgr
/// reclaims it then with the rest of the grant.
pub fn grant_retyped_unmappable_phase(_: &Caps)
{
    use syscall::{MAP_READ, MAP_WRITABLE};

    let info = startup_info();
    let (grant, _region_id) = request_one_page();
    syscall::cap_create_cspace(grant, info.self_cspace, 1)
        .expect("augment of svctest's CSpace from the grant failed");

    let range = std::os::seraph::reserve_pages(1).expect("reserve_pages");
    let va = range.va_start();
    let refused = syscall_abi::SyscallError::InvalidArgument as i64;
    for prot in [MAP_WRITABLE, MAP_READ]
    {
        // SAFETY: `range` is a fresh page reservation from the per-process
        // arena, owned here: VA no Rust object or IPC page occupies.
        let mapped =
            unsafe { std::os::seraph::mem_map_funded(grant, info.self_aspace, va, 0, 1, prot) };
        if mapped.is_ok()
        {
            // SAFETY: as for the map above.
            let _ = unsafe { syscall::mem_unmap(info.self_aspace, va, 1) };
        }
        assert_eq!(
            mapped,
            Err(refused),
            "mem_map of the grant page backing svctest's CSpace slots was not refused"
        );
    }

    std::os::seraph::unreserve_pages(range);
    // The donation holds its own reference on the grant's memory.
    syscall::cap_delete(grant).expect("cap_delete of grant");
}

/// `std::os::seraph::fund_cspace_slot_budget` raises svctest's own `CSpace`
/// headroom (free slots above the IPC receive reserve) to at least the asked
/// count, funding the slot-page pool from memmgr: asking for two slot pages
/// past the current headroom must succeed and leave at least that much.
pub fn cspace_slot_budget_phase(_: &Caps)
{
    let info = startup_info();
    let before = std::os::seraph::cspace_slot_headroom(info.self_cspace);
    let want = 2u64
        .checked_mul(syscall_abi::CSPACE_SLOTS_PER_PAGE)
        .and_then(|extra| before.checked_add(extra))
        .expect("cspace slot budget target overflowed");
    assert!(
        std::os::seraph::fund_cspace_slot_budget(info.self_cspace, want),
        "fund_cspace_slot_budget({want}) failed from headroom {before}"
    );
    let after = std::os::seraph::cspace_slot_headroom(info.self_cspace);
    assert!(
        after >= want,
        "CSpace headroom {after} after funding falls short of {want}"
    );
    std::os::seraph::log!("cspace_slot_budget: headroom funded {before} -> {after}, asked={want}");
}

/// The low-water mark the [`cspace_headroom_phase`] holds svctest's `CSpace`
/// above.
const HEADROOM_LOW_WATER: u64 = 64;

/// Headroom each top-up of the [`cspace_headroom_phase`] funds.
const HEADROOM_TOPUP_SLOTS: u64 = 256;

/// `std::os::seraph::CSpaceHeadroom` holds a `CSpace` past what it holds
/// when the phase starts, the seed procmgr gave svctest and every top-up
/// since: holding before each, svctest derives copies of an endpoint cap until
/// it holds two top-ups' worth more than its headroom at the start allowed.
/// Every hold must answer that the mark is held, and every derivation must
/// succeed, with no failed top-up to report. Without
/// the hold the derivations fail once that headroom is spent. Deletes every
/// copy.
pub fn cspace_headroom_phase(_: &Caps)
{
    static HEADROOM: std::os::seraph::CSpaceHeadroom =
        std::os::seraph::CSpaceHeadroom::new(HEADROOM_LOW_WATER, HEADROOM_TOPUP_SLOTS);

    let info = startup_info();
    let cspace = info.self_cspace;
    let capacity = |what: &str| {
        syscall::cap_info(cspace, syscall_abi::CAP_INFO_CSPACE_CAPACITY)
            .unwrap_or_else(|e| panic!("cap_info(CAP_INFO_CSPACE_CAPACITY) {what} failed: {e}"))
    };
    let before = capacity("before");
    let start_headroom = std::os::seraph::cspace_slot_headroom(cspace);
    let copies = HEADROOM_TOPUP_SLOTS
        .checked_mul(2)
        .and_then(|extra| start_headroom.checked_add(extra))
        .expect("cspace headroom target overflowed");
    let mut held = Vec::new();
    held.try_reserve_exact(usize::try_from(copies).expect("copy count fits usize"))
        .expect("no memory for the copies' list");
    for i in 0..copies
    {
        if !HEADROOM.hold(cspace)
        {
            let headroom = std::os::seraph::cspace_slot_headroom(cspace);
            for copy in held
            {
                let _ = syscall::cap_delete(copy);
            }
            panic!(
                "a CSpaceHeadroom top-up was refused before derivation {i} of {copies}, at \
                 headroom {headroom}, from {start_headroom} at the start"
            );
        }
        match syscall::cap_derive(info.memmgr_endpoint, syscall::RIGHTS_EP_SEND)
        {
            Ok(copy) => held.push(copy),
            Err(e) =>
            {
                let headroom = std::os::seraph::cspace_slot_headroom(cspace);
                for copy in held
                {
                    let _ = syscall::cap_delete(copy);
                }
                panic!(
                    "derivation {i} of {copies} failed ({e}) at headroom {headroom}, from \
                     {start_headroom} at the start"
                );
            }
        }
    }
    let after = capacity("after");
    let reported = HEADROOM.failure_to_report();
    for copy in held
    {
        let _ = syscall::cap_delete(copy);
    }
    assert!(!reported, "a CSpaceHeadroom top-up was refused");
    assert!(
        after > before,
        "the CSpace held {copies} more slots without growing past {before}"
    );
    std::os::seraph::log!(
        "cspace_headroom: CSpace held past its start, copies={copies} \
         start_headroom={start_headroom} capacity={before}->{after}"
    );
}

/// Times the [`cspace_zero_slots_phase`] wedges svctest's `CSpace`: the first
/// recovery spends the slot reserve svctest took at start, the second the
/// reserve the first took again.
const ZERO_SLOT_WEDGES: usize = 2;

/// Grants one wedge of the [`cspace_zero_slots_phase`] may take before it
/// counts the `CSpace` as never filling: twice the IPC receive reserve, which
/// is all a `CSpace` with no general headroom has left for them.
const ZERO_SLOT_GRANTS_MAX: usize = 2 * MSG_CAP_SLOTS_MAX;

/// A `CSpace` with no free slot is topped up while memmgr can grant, with no
/// cap deleted first (`runtime/ruststd/README.md` § `CSpace` slot headroom).
/// svctest derives copies of an endpoint cap until a general allocation fails,
/// then takes one-page grants by raw IPC until the IPC receive reserve is spent
/// and a grant's reply arrives as `IPC_REPLY_TRANSFER_FAILED`: no slot is
/// free. `fund_cspace_slot_budget` must then succeed and leave general
/// headroom that a derivation takes. Done twice, so the second funding runs on
/// the slot reserve the first took again. Releases every grant and deletes
/// every copy.
pub fn cspace_zero_slots_phase(_: &Caps)
{
    let cspace = startup_info().self_cspace;
    let mut copies = Vec::new();
    let mut grants = Vec::new();
    let mut failure = None;
    for wedge in 0..ZERO_SLOT_WEDGES
    {
        match wedge_and_fund(cspace, &mut copies, &mut grants)
        {
            Ok(headroom) =>
            {
                std::os::seraph::log!(
                    "cspace_zero_slots: wedge {wedge} funded from zero free slots, \
                     headroom={headroom} copies={} grants={}",
                    copies.len(),
                    grants.len()
                );
            }
            Err(e) =>
            {
                failure = Some(format!("CSpace wedge {wedge}: {e}"));
                break;
            }
        }
    }
    for (grant, region_id) in grants
    {
        release_grant(grant, region_id);
    }
    for copy in copies
    {
        let _ = syscall::cap_delete(copy);
    }
    if let Some(failure) = failure
    {
        panic!("{failure}");
    }
}

/// One wedge of the [`cspace_zero_slots_phase`]: fill `cspace` to no free
/// slot, keeping the copies and grants that fill it, then fund it. Returns the
/// general headroom after the funding, or what failed. Nothing between the
/// first derivation and the funding allocates, so no heap growth takes a slot
/// first: both lists are reserved before.
fn wedge_and_fund(
    cspace: u64,
    copies: &mut Vec<u64>,
    grants: &mut Vec<(u64, u64)>,
) -> Result<u64, String>
{
    let free = syscall::cap_info(cspace, syscall_abi::CAP_INFO_CSPACE_CAPACITY)
        .and_then(|capacity| {
            syscall::cap_info(cspace, syscall_abi::CAP_INFO_CSPACE_USED)
                .map(|used| capacity.saturating_sub(used))
        })
        .map_err(|e| format!("cap_info of the CSpace failed: {e}"))?;
    let room = usize::try_from(free).map_err(|_| format!("{free} free slots overflow usize"))?;
    copies
        .try_reserve(room)
        .map_err(|_| format!("no memory for {room} copies"))?;
    grants
        .try_reserve(ZERO_SLOT_GRANTS_MAX)
        .map_err(|_| "no memory for the grants".to_string())?;
    let endpoint = startup_info().memmgr_endpoint;
    let refusal = loop
    {
        match syscall::cap_derive(endpoint, syscall::RIGHTS_EP_SEND)
        {
            Ok(copy) if copies.len() < copies.capacity() => copies.push(copy),
            Ok(copy) =>
            {
                let _ = syscall::cap_delete(copy);
                return Err(format!("derivations outran the {free} free slots read"));
            }
            Err(e) => break e,
        }
    };
    if refusal != syscall_abi::SyscallError::OutOfMemory as i64
    {
        return Err(format!(
            "the derivation that met the full CSpace failed with {refusal}"
        ));
    }
    let wedged = loop
    {
        if grants.len() == grants.capacity()
        {
            break false;
        }
        match try_request_contiguous(1)
        {
            Ok(grant) => grants.push(grant),
            Err(syscall_abi::IPC_REPLY_TRANSFER_FAILED) => break true,
            Err(label) => return Err(format!("REQUEST_MEMORY_CAPS status {label:#x}")),
        }
    };
    if !wedged
    {
        return Err(format!(
            "{} grants landed without filling the CSpace",
            grants.len()
        ));
    }
    if !std::os::seraph::fund_cspace_slot_budget(cspace, 0)
    {
        return Err("fund_cspace_slot_budget failed at zero free slots".to_string());
    }
    let headroom = std::os::seraph::cspace_slot_headroom(cspace);
    let copy = syscall::cap_derive(endpoint, syscall::RIGHTS_EP_SEND).map_err(|e| {
        format!("a derivation after the funding to headroom {headroom} failed: {e}")
    })?;
    copies.push(copy);
    Ok(headroom)
}

/// One stray-cap flood case: a request memmgr refuses, sent with caps it
/// deletes.
struct StrayCapCase
{
    label: u64,
    words: &'static [u64],
    /// Caps attached.
    caps: usize,
    /// The fewest of them that one of memmgr's deletions covers: all of
    /// them, unless the handler deletes them in parts.
    together: usize,
    /// The reply's label and its data word 0.
    expected: (u64, u64),
}

impl StrayCapCase
{
    /// A request memmgr's gate admits and its handler refuses with
    /// `INVALID_ARGUMENT`, deleting its caps.
    const fn handled(label: u64, words: &'static [u64], caps: usize, together: usize) -> Self
    {
        Self {
            label,
            words,
            caps,
            together,
            expected: (ipc::memmgr_errors::INVALID_ARGUMENT, 0),
        }
    }

    /// A request with every cap a message carries, which memmgr's gate
    /// refuses for `reason` and deletes the caps of.
    const fn gated(label: u64, words: &'static [u64], reason: Refusal) -> Self
    {
        Self {
            label,
            words,
            caps: MSG_CAP_SLOTS_MAX,
            together: MSG_CAP_SLOTS_MAX,
            expected: (ipc::gate::REQUEST_REFUSED, reason.code()),
        }
    }
}

/// Every label a process's badge may send with caps, each refused by its
/// handler, which deletes them, and a request refused by memmgr's gate for
/// each of its reasons, a forged fault with caps among them. No request has a
/// lasting effect, so the flood changes no memmgr state but its `CSpace`.
const STRAY_CAP_CASES: [StrayCapCase; 13] = [
    // No page asked for: `cap[0]` is read as a node handle and deleted.
    StrayCapCase::handled(ipc::memmgr_labels::REQUEST_MEMORY_CAPS, &[0], 1, 1),
    // Zero bits.
    StrayCapCase::handled(ipc::memmgr_labels::REGISTER_DONATION_END, &[0], 1, 1),
    StrayCapCase::handled(ipc::memmgr_labels::REGISTER_PRESSURE, &[0; 2], 1, 1),
    // An empty range: `cap[0]` is read as an object handle and deleted.
    StrayCapCase::handled(ipc::memmgr_labels::ATTACH_OBJECT, &[0; 5], 1, 1),
    // `cap[0]` is no object handle.
    StrayCapCase::handled(ipc::memmgr_labels::FILL_REGION, &[0; 4], 1, 1),
    // No grant named.
    StrayCapCase::handled(
        ipc::memmgr_labels::SEAL_OBJECT,
        &[0; 2],
        MSG_CAP_SLOTS_MAX,
        MSG_CAP_SLOTS_MAX,
    ),
    // `cap[0]` is no object handle; the handler deletes it by itself, and the
    // destination caps after it.
    StrayCapCase::handled(
        ipc::memmgr_labels::OBJECT_READ,
        &[0; 2],
        MSG_CAP_SLOTS_MAX,
        1,
    ),
    StrayCapCase::gated(0x7FFF, &[], Refusal::UnknownLabel),
    StrayCapCase::gated(ipc::memmgr_labels::NODE_SET_MAX, &[0], Refusal::WrongKind),
    StrayCapCase::gated(
        ipc::memmgr_labels::DONATE_MEMORY_CAPS,
        &[],
        Refusal::MissingRight,
    ),
    StrayCapCase::gated(
        ipc::memmgr_labels::RELEASE_MEMORY_CAPS,
        &[],
        Refusal::WordCount,
    ),
    StrayCapCase::gated(
        ipc::memmgr_labels::RELEASE_MEMORY_CAPS,
        &[0],
        Refusal::CapCount,
    ),
    // The gate answers a fault it refuses with a kill, which an ordinary
    // caller receives as a plain reply label.
    StrayCapCase {
        label: syscall_abi::FAULT_LABEL,
        words: &[syscall_abi::FAULT_KIND_EXCEPTION, 0, 0, 0],
        caps: MSG_CAP_SLOTS_MAX,
        together: MSG_CAP_SLOTS_MAX,
        expected: (syscall_abi::FAULT_REPLY_KILL, 0),
    },
];

/// memmgr's decline code for a fault that is not a VM fault
/// (services/memmgr/docs/ipc-interface.md § Kernel-origin fault message).
const DECLINE_NOT_VM: u64 = 1;

/// Stray caps a case leaves in memmgr's `CSpace` when memmgr keeps those one
/// of its deletions covers: far more than the slots memmgr's other work takes
/// and gives back during a case, whose largest rise across a case the phase
/// logs. memmgr funds its `CSpace` from its own pool after every turn that
/// can take a slot, so such a leak does not wedge it; the phase reads it in
/// memmgr's used slots instead, so the budget need only stand clear of that
/// noise, and each case's calls, and the phase's time, scale with it.
const STRAY_CAP_LEAK_BUDGET: usize = 1024;

/// Used slots of memmgr's `CSpace` a case may leave above where it started:
/// half of [`STRAY_CAP_LEAK_BUDGET`], so a leak in any deletion exceeds it and
/// the runs memmgr's other work splits and joins meanwhile do not.
const STRAY_CAP_SLACK: u64 = (STRAY_CAP_LEAK_BUDGET / 2) as u64;

/// Send `case` once and check its reply; `what` names it.
fn send_stray_caps(case: &StrayCapCase, what: &str)
{
    let mut builder = ipc::IpcMessage::builder(case.label).words(0, case.words);
    for _ in 0..case.caps
    {
        let stray = syscall::cap_derive(startup_info().memmgr_endpoint, syscall::RIGHTS_EP_SEND)
            .expect("cap_derive of a stray cap");
        builder = builder.cap(stray);
    }
    let reply = memmgr_call(&builder.build(), what);
    assert_eq!(
        (reply.label, reply.word(0)),
        case.expected,
        "memmgr reply to {what}"
    );
}

/// Flood memmgr, case by case, with caps on requests it refuses, and check
/// that each case leaves memmgr's used `CSpace` slots (`QUERY_POOL_STATUS`
/// `data[19]`) within [`STRAY_CAP_SLACK`] of where it started, so memmgr
/// deleted the caps, and that it still answers. Every call must also get its
/// case's reply. Each case is sent as often as a leak of the caps one deletion
/// covers takes to reach [`STRAY_CAP_LEAK_BUDGET`]. Then a forged fault of the
/// shape the kernel sends, whose kind is not a VM fault's, is declined with
/// memmgr's not-VM code.
pub fn stray_cap_flood_phase(_: &Caps)
{
    let mut calls = 0usize;
    let mut caps = 0usize;
    let mut largest_rise = 0u64;
    for (index, case) in STRAY_CAP_CASES.iter().enumerate()
    {
        let what = format!("stray-cap case {index}, label {:#x}", case.label);
        let used_before = memmgr_cspace_used();
        let repeats = STRAY_CAP_LEAK_BUDGET.div_ceil(case.together);
        for _ in 0..repeats
        {
            send_stray_caps(case, &what);
        }
        calls = calls.saturating_add(repeats);
        caps = caps.saturating_add(repeats.saturating_mul(case.caps));
        let kept = memmgr_cspace_used().saturating_sub(used_before);
        assert!(
            kept < STRAY_CAP_SLACK,
            "memmgr kept {kept} more CSpace slots across the calls of {what}"
        );
        largest_rise = largest_rise.max(kept);
    }

    let forged = ipc::IpcMessage::builder(syscall_abi::FAULT_LABEL)
        .words(0, &[syscall_abi::FAULT_KIND_EXCEPTION, 0, 0, 0])
        .build();
    let reply = memmgr_call(&forged, "forged fault");
    assert_eq!(
        (reply.label, reply.word(0) & 0xFFFF_FFFF),
        (syscall_abi::FAULT_REPLY_KILL, DECLINE_NOT_VM),
        "memmgr reply to a forged fault that is no VM fault"
    );

    let req = ipc::IpcMessage::builder(ipc::memmgr_labels::QUERY_POOL_STATUS).build();
    let reply = memmgr_call(&req, "QUERY_POOL_STATUS after the flood");
    assert_eq!(
        reply.label,
        ipc::memmgr_errors::SUCCESS,
        "QUERY_POOL_STATUS status after the flood"
    );
    std::os::seraph::log!(
        "memmgr_stray_cap_flood: used CSpace slots within the slack, calls={calls} \
         stray_caps={caps} largest_rise={largest_rise} slack={STRAY_CAP_SLACK}"
    );
}

/// The used slots of memmgr's `CSpace`, `QUERY_POOL_STATUS` `data[19]`.
fn memmgr_cspace_used() -> u64
{
    let req = ipc::IpcMessage::builder(ipc::memmgr_labels::QUERY_POOL_STATUS).build();
    let reply = memmgr_call(&req, "QUERY_POOL_STATUS");
    assert_eq!(
        reply.label,
        ipc::memmgr_errors::SUCCESS,
        "QUERY_POOL_STATUS status"
    );
    reply.word(19)
}

/// Assert the all-RAM-accounted identity `system_ram == kernel_reserved +
/// pool_total` holds with zero residual. memmgr reports the three terms (bytes)
/// via `QUERY_POOL_STATUS`.
///
/// init's reap donations arrive at memmgr asynchronously after init's main
/// thread exits, racing svctest's startup, so a query issued too early sees a
/// transient positive residual (donations still in flight). The residual only
/// shrinks — `kernel_reserved` is fixed and `pool_total` only grows as
/// donations land — so polling converges to zero on a clean system. A real
/// leak (a page memmgr never takes ownership of) holds the residual above
/// zero and the poll times out. memmgr counts a donated page on ownership,
/// not on free-pool residency, so a run parked by a full pool still closes
/// the identity. Registered last, the phase also requires that memmgr
/// stranded no run in any phase before it (`QUERY_POOL_STATUS` `data[48]`):
/// a run it could not file, its arena's reserve spent, stays out of
/// circulation for good.
pub fn ram_accounted_identity_phase(_: &Caps)
{
    /// The `QUERY_POOL_STATUS` reply word of the pages memmgr stranded.
    const STRANDED_WORD: usize = 48;
    // A test wait bound: it limits only how long the phase polls before it
    // fails.
    const MAX_POLL: u32 = 4096;

    let info = startup_info();
    let ipc_buf = current_ipc_buf();
    let req = ipc::IpcMessage::builder(ipc::memmgr_labels::QUERY_POOL_STATUS).build();

    let mut terms = (0u64, 0u64, 0u64);
    for _ in 0..MAX_POLL
    {
        // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
        let reply = unsafe { ipc::ipc_call(info.memmgr_endpoint, &req, ipc_buf) }
            .expect("memmgr QUERY_POOL_STATUS ipc_call failed");
        assert_eq!(
            reply.label,
            ipc::memmgr_errors::SUCCESS,
            "QUERY_POOL_STATUS status"
        );
        let (system_ram, kernel_reserved, pool_total) =
            (reply.word(0), reply.word(1), reply.word(2));
        terms = (system_ram, kernel_reserved, pool_total);
        if system_ram == kernel_reserved.saturating_add(pool_total)
        {
            let stranded = reply.word(STRANDED_WORD);
            assert_eq!(
                stranded, 0,
                "ram_accounted_identity FAILED: memmgr stranded {stranded} bytes, runs it could \
                 not file with its arena's reserve spent (QUERY_POOL_STATUS data[48])"
            );
            std::os::seraph::log!(
                "ram_accounted_identity: system_ram={system_ram} kernel_reserved={kernel_reserved} \
                 pool_total={pool_total} stranded={stranded}"
            );
            return;
        }
        let _ = syscall::thread_yield();
    }

    let (system_ram, kernel_reserved, pool_total) = terms;
    let residual = system_ram.abs_diff(kernel_reserved.saturating_add(pool_total));
    panic!(
        "ram_accounted_identity FAILED: system_ram={system_ram} != kernel_reserved={kernel_reserved} + pool_total={pool_total} (residual={residual} bytes; leaked or double-counted)"
    );
}

/// Label of the call a `reclaim-child` makes on its namespace cap, which
/// carries SEND only (procmgr installs it so), to fetch a SEND that may carry
/// a cap.
const FETCH_GRANT_LABEL: u64 = 0x6665_7463;

/// Label of the call a `reclaim-child` makes on that fetched SEND to hand
/// its spawner a SEND of its own.
const HAND_SEND_LABEL: u64 = 0x7265_636c;

/// Badge of the fetched SEND (with GRANT) a `reclaim-child` hands its SEND on.
const RECLAIM_HAND_BADGE: u64 = 0x5702;

/// Badge of the SEND [`frame_reclaim_live_object_phase`] stops its own
/// receiving thread with.
const RECLAIM_STOP_BADGE: u64 = 0x5701;

/// memmgr's deferred total (`QUERY_POOL_STATUS` `data[4]`), in bytes.
fn deferred_bytes() -> u64
{
    let req = ipc::IpcMessage::builder(ipc::memmgr_labels::QUERY_POOL_STATUS).build();
    let reply = memmgr_call(&req, "QUERY_POOL_STATUS");
    assert_eq!(
        reply.label,
        ipc::memmgr_errors::SUCCESS,
        "QUERY_POOL_STATUS status"
    );
    reply.word(4)
}

/// Make memmgr recheck its deferred list: a `RELEASE_MEMORY_CAPS` naming no
/// grant releases nothing and only rechecks.
pub(crate) fn recheck_deferred()
{
    let release = ipc::IpcMessage::builder(ipc::memmgr_labels::RELEASE_MEMORY_CAPS)
        .word(0, 0)
        .build();
    let reply = memmgr_call(&release, "RELEASE_MEMORY_CAPS (recheck)");
    assert_eq!(
        reply.label,
        ipc::memmgr_errors::SUCCESS,
        "RELEASE_MEMORY_CAPS (recheck) status"
    );
}

/// memmgr's deferred total once rechecks stop lowering it: a run already
/// deferred that has become quiescent is pooled now, not by a recheck inside
/// the phase's own later messages, which would lower the total the phase
/// compares against its baseline. One recheck checks only the oldest runs
/// within its budget (services/memmgr/docs/memory-pool.md § Reclamation), so
/// the total counts as settled only after [`SETTLE_QUIET`] rechecks in a row
/// leave it unlowered: enough to cycle a list of `SETTLE_QUIET` batches of
/// runs, far past what a svctest boot defers.
pub(crate) fn settled_deferred_bytes() -> u64
{
    // A test wait bound: it limits only how many rechecks the settle takes.
    const MAX_SETTLE: u32 = 256;
    let mut last = deferred_bytes();
    let mut quiet = 0u32;
    for _ in 0..MAX_SETTLE
    {
        recheck_deferred();
        let now = deferred_bytes();
        quiet = if now < last
        {
            0
        }
        else
        {
            quiet
                .checked_add(1)
                .expect("quiet recheck count overflowed")
        };
        last = now;
        if quiet == SETTLE_QUIET
        {
            break;
        }
    }
    last
}

/// Rechecks in a row that must leave memmgr's deferred total unlowered before
/// [`settled_deferred_bytes`] takes it as settled.
const SETTLE_QUIET: u32 = 8;

/// Trigger rechecks until memmgr's deferred total falls to `target` bytes or
/// below; panics with `what` when it does not within the poll bound.
pub(crate) fn await_deferred_at_most(target: u64, what: &str)
{
    // A test wait bound: it limits only how long the phase polls before it
    // fails. One recheck examines every run of a short deferred list.
    const MAX_POLL: u32 = 64;
    let mut last = 0;
    for _ in 0..MAX_POLL
    {
        recheck_deferred();
        last = deferred_bytes();
        if last <= target
        {
            return;
        }
        let _ = syscall::thread_yield();
    }
    panic!("{what}: memmgr's deferred total stayed at {last} bytes, above {target}");
}

/// A `reclaim-child`: retype an endpoint from a one-page grant of its own,
/// hand a SEND on it to the spawner (whose endpoint arrives as this
/// process's namespace cap), and park until killed. Exit codes: 2 = the
/// endpoint retype failed, 3 = the SEND derive failed, 4 = fetching the
/// hand-off SEND failed, 5 = the hand-off call failed.
fn reclaim_child_main() -> !
{
    let ipc_buf = current_ipc_buf();
    let (grant, _) = request_one_page();
    let Ok(ep) = syscall::cap_create_endpoint(grant)
    else
    {
        std::process::exit(2)
    };
    let Ok(send) = syscall::cap_derive(ep, syscall::RIGHTS_EP_SEND)
    else
    {
        std::process::exit(3)
    };
    let fetch = ipc::IpcMessage::new(FETCH_GRANT_LABEL);
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
    let fetched = unsafe { ipc::ipc_call(std::os::seraph::root_dir_cap(), &fetch, ipc_buf) };
    let Some(&hand_ep) = fetched.as_ref().ok().and_then(|reply| reply.caps().first())
    else
    {
        std::process::exit(4)
    };
    let hand = ipc::IpcMessage::builder(HAND_SEND_LABEL).cap(send).build();
    // SAFETY: as above.
    if unsafe { ipc::ipc_call(hand_ep, &hand, ipc_buf) }.is_err()
    {
        std::process::exit(5);
    }
    loop
    {
        std::thread::park();
    }
}

/// Serve `ep` until a `reclaim-child` hands over a SEND, returning it, or
/// until the stop badge arrives, returning `None`. A fetch is answered with
/// a SEND (with GRANT) badged [`RECLAIM_HAND_BADGE`]; any other call is
/// refused and its caps deleted.
fn receive_handed_send(ep: u64) -> Option<u64>
{
    let ipc_buf = current_ipc_buf();
    loop
    {
        // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
        let msg = unsafe { ipc::ipc_recv(ep, ipc_buf) }.expect("reclaim server: ipc_recv failed");
        let stop = msg.badge == RECLAIM_STOP_BADGE;
        let handed = if msg.badge == RECLAIM_HAND_BADGE && msg.label == HAND_SEND_LABEL
        {
            msg.caps().first().copied()
        }
        else
        {
            None
        };
        for &cap in msg.caps().iter().skip(usize::from(handed.is_some()))
        {
            let _ = syscall::cap_delete(cap);
        }
        let done = stop || handed.is_some();
        let reply = if done
        {
            ipc::IpcMessage::new(0)
        }
        else if msg.label == FETCH_GRANT_LABEL
        {
            let hand_ep =
                syscall::cap_derive_badge(ep, syscall::RIGHTS_EP_SEND_GRANT, RECLAIM_HAND_BADGE)
                    .expect("reclaim server: hand-off SEND derive failed");
            ipc::IpcMessage::builder(0).cap(hand_ep).build()
        }
        else
        {
            ipc::IpcMessage::new(u64::MAX)
        };
        // SAFETY: as above.
        let _ = unsafe { ipc::ipc_reply(&reply, ipc_buf) };
        if done
        {
            return handed;
        }
    }
}

/// A frame holding a live kernel object stays out of memmgr's free pool
/// after its process dies, and joins it once the object dies
/// (services/memmgr/docs/memory-pool.md § Reclamation). A `reclaim-child`
/// retypes an endpoint from a one-page grant and hands svctest a SEND on it;
/// svctest kills the child. The page must then be on memmgr's deferred list,
/// spawns after the death must succeed, and the SEND must still name the
/// live endpoint. Once svctest deletes the SEND, the endpoint dies and the
/// page must leave the deferred list at memmgr's next recheck.
pub fn frame_reclaim_live_object_phase(_: &Caps)
{
    use std::os::seraph::process::CommandExt;

    /// Spawns after the death, each drawing frames from the pool.
    const SPAWNS: u32 = 4;

    let ep = std::os::seraph::create_endpoint()
        .expect("frame_reclaim_live_object: endpoint creation failed");
    let root = syscall::cap_derive(ep, syscall::RIGHTS_EP_SEND)
        .expect("frame_reclaim_live_object: root SEND derive failed");
    let stop = syscall::cap_derive_badge(ep, syscall::RIGHTS_EP_SEND, RECLAIM_STOP_BADGE)
        .expect("frame_reclaim_live_object: stop SEND derive failed");
    let server = std::thread::Builder::new()
        .name("reclaim_server".into())
        .spawn(move || receive_handed_send(ep))
        .expect("frame_reclaim_live_object: server thread spawn failed");

    let baseline = settled_deferred_bytes();
    let mut child = std::process::Command::new("/system/tests/svctest")
        .arg(RECLAIM_CHILD_ROLE)
        .namespace_cap(root)
        .spawn()
        .expect("frame_reclaim_live_object: spawning reclaim-child failed");
    while !server.is_finished()
    {
        if let Some(status) = child
            .try_wait()
            .expect("frame_reclaim_live_object: try_wait failed")
        {
            // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer.
            let _ = unsafe { ipc::ipc_call(stop, &ipc::IpcMessage::new(0), current_ipc_buf()) };
            let _ = server.join();
            panic!(
                "frame_reclaim_live_object: reclaim-child exited {status} before handing its \
                 SEND (2 = retype, 3 = derive, 4 = fetch, 5 = hand-off failed)"
            );
        }
        let _ = syscall::thread_yield();
    }
    let send = server
        .join()
        .expect("frame_reclaim_live_object: server thread panicked")
        .expect("frame_reclaim_live_object: no SEND handed over");
    let _ = syscall::cap_delete(stop);
    let _ = syscall::cap_delete(ep);

    child
        .kill()
        .expect("frame_reclaim_live_object: killing reclaim-child failed");
    let _ = child.wait();
    let after_kill = deferred_bytes();
    assert!(
        after_kill
            >= baseline
                .checked_add(syscall_abi::PAGE_SIZE)
                .expect("deferred baseline plus a page overflowed"),
        "frame_reclaim_live_object: the dead child's endpoint page was pooled \
         (deferred {baseline} -> {after_kill} bytes)"
    );

    for i in 0..SPAWNS
    {
        let status = std::process::Command::new("/system/tests/fixtures/programs/spawn-target")
            .status()
            .unwrap_or_else(|e| panic!("frame_reclaim_live_object: spawn {i} failed: {e}"));
        assert!(
            status.success(),
            "frame_reclaim_live_object: spawn {i} exited {status}"
        );
    }

    let tag_rights = syscall::cap_info(send, syscall::CAP_INFO_TAG_RIGHTS)
        .expect("frame_reclaim_live_object: the held SEND no longer resolves");
    assert_eq!(
        tag_rights & 0xFFFF_FFFF,
        syscall::RIGHTS_EP_SEND,
        "frame_reclaim_live_object: the held SEND changed rights"
    );

    syscall::cap_delete(send).expect("frame_reclaim_live_object: deleting the SEND failed");
    await_deferred_at_most(
        after_kill
            .checked_sub(syscall_abi::PAGE_SIZE)
            .expect("deferred bytes below a page after the kill"),
        "frame_reclaim_live_object: endpoint page after its last SEND went",
    );
    std::os::seraph::log!(
        "frame_reclaim_live_object: endpoint page pooled once the SEND went, deferred {} \
         -> {}",
        byte_size::ByteSize(baseline),
        byte_size::ByteSize(after_kill)
    );
}

/// A released frame that its releaser still maps stays out of memmgr's free
/// pool, and joins it once the mapping goes
/// (services/memmgr/docs/memory-pool.md § Reclamation). svctest maps a
/// one-page grant and releases it while mapped: the page must be on memmgr's
/// deferred list, none of the next one-page grants may be that page
/// ([`assert_draws_avoid`]), and the page must leave the deferred list at the
/// first recheck after svctest unmaps it and deletes its cap.
pub fn frame_reclaim_mapped_release_phase(_: &Caps)
{
    use syscall::{MAP_READ, MAP_WRITABLE};

    /// One-page grants drawn while the released page is held.
    const DRAWS: usize = 4;

    let info = startup_info();
    let (grant, region_id) = request_one_page();
    let range = std::os::seraph::reserve_pages(1).expect("frame_reclaim_mapped_release: reserve");
    let va = range.va_start();
    // SAFETY: `range` is a fresh page reservation from the per-process arena,
    // owned here: VA no Rust object or IPC page occupies.
    unsafe {
        std::os::seraph::mem_map_funded(grant, info.self_aspace, va, 0, 1, MAP_READ | MAP_WRITABLE)
    }
    .expect("frame_reclaim_mapped_release: mem_map of the grant failed");

    let baseline = settled_deferred_bytes();
    let release = ipc::IpcMessage::builder(ipc::memmgr_labels::RELEASE_MEMORY_CAPS)
        .word(0, 1)
        .word(1, region_id)
        .build();
    let reply = memmgr_call(&release, "RELEASE_MEMORY_CAPS (mapped)");
    assert_eq!(
        reply.label,
        ipc::memmgr_errors::SUCCESS,
        "RELEASE_MEMORY_CAPS (mapped) status"
    );
    let held = deferred_bytes();
    assert!(
        held >= baseline
            .checked_add(syscall_abi::PAGE_SIZE)
            .expect("deferred baseline plus a page overflowed"),
        "frame_reclaim_mapped_release: a still-mapped released page was pooled \
         (deferred {baseline} -> {held} bytes)"
    );

    let draws: Vec<(u64, u64)> = (0..DRAWS).map(|_| request_one_page()).collect();
    assert_draws_avoid(
        grant,
        &draws,
        "frame_reclaim_mapped_release: memmgr granted a released page its releaser still maps",
    );
    for (cap, id) in draws
    {
        release_grant(cap, id);
    }

    // SAFETY: `va` is the page mapped above, in this process's own address
    // space, and no Rust reference points into it.
    unsafe { syscall::mem_unmap(info.self_aspace, va, 1) }
        .expect("frame_reclaim_mapped_release: mem_unmap failed");
    std::os::seraph::unreserve_pages(range);
    syscall::cap_delete(grant).expect("frame_reclaim_mapped_release: cap_delete of grant");
    await_deferred_at_most(
        held.checked_sub(syscall_abi::PAGE_SIZE)
            .expect("deferred bytes below a page after the release"),
        "frame_reclaim_mapped_release: released page after its mapping went",
    );
    std::os::seraph::log!(
        "frame_reclaim_mapped_release: released page pooled once unmapped, deferred {} -> \
         {}",
        byte_size::ByteSize(baseline),
        byte_size::ByteSize(held)
    );
}

/// A released frame that another capability still names stays out of
/// memmgr's free pool, and joins it once that capability goes
/// (services/memmgr/docs/memory-pool.md § Reclamation). svctest derives a
/// second, never-mapped cap from a one-page grant, deletes the grant and
/// releases the page: the page must be on memmgr's deferred list and none of
/// the next one-page grants may be that page ([`assert_draws_avoid`]), and it
/// must leave the deferred list at the first recheck after svctest deletes the
/// derived cap.
pub fn frame_reclaim_held_cap_release_phase(_: &Caps)
{
    /// One-page grants drawn while the released page is held.
    const DRAWS: usize = 4;

    let (grant, region_id) = request_one_page();
    let kept = syscall::cap_derive(grant, syscall::RIGHTS_MEM_MAP_RW)
        .expect("frame_reclaim_held_cap_release: cap_derive of the grant failed");
    let baseline = settled_deferred_bytes();
    // `release_grant` deletes the grant itself; the derived cap stays.
    release_grant(grant, region_id);
    let held = deferred_bytes();
    assert!(
        held >= baseline
            .checked_add(syscall_abi::PAGE_SIZE)
            .expect("deferred baseline plus a page overflowed"),
        "frame_reclaim_held_cap_release: a released page another cap still names was pooled \
         (deferred {baseline} -> {held} bytes)"
    );

    let draws: Vec<(u64, u64)> = (0..DRAWS).map(|_| request_one_page()).collect();
    assert_draws_avoid(
        kept,
        &draws,
        "frame_reclaim_held_cap_release: memmgr granted a released page a live cap still names",
    );
    for (cap, id) in draws
    {
        release_grant(cap, id);
    }

    syscall::cap_delete(kept).expect("frame_reclaim_held_cap_release: cap_delete of the kept cap");
    await_deferred_at_most(
        held.checked_sub(syscall_abi::PAGE_SIZE)
            .expect("deferred bytes below a page after the release"),
        "frame_reclaim_held_cap_release: released page after its last other cap went",
    );
    std::os::seraph::log!(
        "frame_reclaim_held_cap_release: released page pooled once the cap went, deferred \
         {} -> {}",
        byte_size::ByteSize(baseline),
        byte_size::ByteSize(held)
    );
}

/// Assert that no one-page grant of `draws` is the page `held` names, without
/// reading a physical address, which svctest's grants do not let it read:
/// each draw is mapped in turn, and the user mappings of `held`'s page must
/// not rise while it is, which they would by one if the draw were that page
/// (`CAP_INFO_MEMORY_MAPPINGS`).
fn assert_draws_avoid(held: u64, draws: &[(u64, u64)], what: &str)
{
    let info = startup_info();
    let range = std::os::seraph::reserve_pages(1).expect("assert_draws_avoid: reserve");
    let va = range.va_start();
    let before =
        syscall::cap_info_memory_mappings(held, 0, 1).expect("assert_draws_avoid: held mappings");
    for &(cap, _) in draws
    {
        // SAFETY: `range` is a fresh page reservation from the per-process
        // arena, owned here: VA no Rust object or IPC page occupies.
        unsafe {
            std::os::seraph::mem_map_funded(cap, info.self_aspace, va, 0, 1, syscall::MAP_READ)
        }
        .expect("assert_draws_avoid: mem_map of a draw failed");
        let during = syscall::cap_info_memory_mappings(held, 0, 1)
            .expect("assert_draws_avoid: held mappings");
        // SAFETY: `va` is the page mapped just above, in this process's own
        // address space, and no Rust reference points into it.
        unsafe { syscall::mem_unmap(info.self_aspace, va, 1) }
            .expect("assert_draws_avoid: mem_unmap of a draw failed");
        assert_eq!(during, before, "{what}");
    }
    std::os::seraph::unreserve_pages(range);
}

/// A process memmgr did not register phys-class, as every device driver is,
/// cannot read a physical address (core/kernel/docs/cross-boundary-disclosure.md
/// § Physical-address surfaces): memmgr's grant reply carries a region id in
/// place of the physical base, and the grant itself lacks `RIGHTS_MEM_PHYS`,
/// so `CAP_INFO_MEMORY_PHYS_BASE` refuses it, alone and with the grant
/// presented as its own credential. svctest's own `AddressSpace` cap lacks
/// `RIGHTS_AS_READ`, so `SYS_ASPACE_QUERY` refuses to translate a page it
/// maps, and an address space it creates from a grant is minted without that
/// right either. The grant still maps, and its region id still releases it.
pub fn phys_base_withheld_phase(_: &Caps)
{
    let info = startup_info();
    let (grant, region_id) = request_one_page();
    let rights = syscall::cap_info(grant, syscall::CAP_INFO_TAG_RIGHTS)
        .expect("phys_base_withheld: TAG_RIGHTS of the grant")
        & 0xFFFF_FFFF;
    assert_eq!(
        rights & syscall::RIGHTS_MEM_PHYS,
        0,
        "phys_base_withheld: memmgr granted RIGHTS_MEM_PHYS (rights {rights:#x})"
    );
    let refused = syscall_abi::SyscallError::InsufficientRights as i64;
    assert_eq!(
        syscall::cap_info(grant, syscall::CAP_INFO_MEMORY_PHYS_BASE),
        Err(refused),
        "phys_base_withheld: the physical base of a grant was not refused"
    );
    assert_eq!(
        syscall::cap_info_phys_base(grant, grant),
        Err(refused),
        "phys_base_withheld: a credential without RIGHTS_MEM_PHYS was accepted"
    );

    let range = std::os::seraph::reserve_pages(1).expect("phys_base_withheld: reserve");
    let va = range.va_start();
    // SAFETY: `range` is a fresh page reservation from the per-process arena,
    // owned here: VA no Rust object or IPC page occupies.
    unsafe {
        std::os::seraph::mem_map_funded(
            grant,
            info.self_aspace,
            va,
            0,
            1,
            syscall::MAP_READ | syscall::MAP_WRITABLE,
        )
    }
    .expect("phys_base_withheld: mem_map of the grant failed");
    assert_eq!(
        syscall::aspace_query(info.self_aspace, va),
        Err(refused),
        "phys_base_withheld: SYS_ASPACE_QUERY translated a page for a process without the right"
    );
    // SAFETY: `va` is the page mapped just above, in this process's own
    // address space, and no Rust reference points into it.
    unsafe { syscall::mem_unmap(info.self_aspace, va, 1) }
        .expect("phys_base_withheld: mem_unmap of the grant failed");
    std::os::seraph::unreserve_pages(range);

    let aspace_grant =
        std::os::seraph::object_slab_retype_reclaimable(2 * syscall_abi::PAGE_SIZE, |slab| {
            syscall::cap_create_aspace(slab, 0, 2).ok()
        })
        .expect("phys_base_withheld: cap_create_aspace from a grant failed");
    let (aspace, slab_grant) = aspace_grant;
    let aspace_rights = syscall::cap_info(aspace, syscall::CAP_INFO_TAG_RIGHTS)
        .expect("phys_base_withheld: TAG_RIGHTS of the created address space")
        & 0xFFFF_FFFF;
    assert_eq!(
        aspace_rights & syscall::RIGHTS_AS_READ,
        0,
        "phys_base_withheld: an address space created from a grant carries RIGHTS_AS_READ"
    );
    syscall::cap_delete(aspace).expect("phys_base_withheld: cap_delete of the address space");
    if let Some(slab_grant) = slab_grant
    {
        std::os::seraph::object_slab_release(slab_grant);
    }

    release_grant(grant, region_id);
}

/// Role token for [`scrub_child_main`].
const SCRUB_CHILD_ROLE: &str = "scrub-child";

/// Pages a `scrub-child` fills in its grant and again in its demand region,
/// and the size of each grant [`frame_scrub_phase`] draws after its death.
const SCRUB_PAGES: u32 = 64;

/// Contiguous grants of [`SCRUB_PAGES`] pages svctest draws after the death.
const SCRUB_DRAWS: usize = 4;

/// Pages of the demand region svctest reads after the death.
const SCRUB_DEMAND_PAGES: u64 = 256;

/// One-page grants svctest draws after it released a page it filled.
const SCRUB_PAGE_DRAWS: usize = 8;

/// The word a previous owner leaves in every word of the pages it fills.
pub(crate) const SCRUB_MARKER: u64 = 0x5C2B_F2A3_E0FF_A11D;

/// The words of `pages` pages at `va`.
///
/// # Safety
/// `[va, va + pages * PAGE_SIZE)` is mapped readable, or lies in a demand
/// region of this process, whose first read of each page backs it; it stays
/// so while the slice lives, and no `&mut` points into it.
pub(crate) unsafe fn words<'a>(va: u64, pages: u64) -> &'a [u64]
{
    let len = usize::try_from(pages.saturating_mul(syscall_abi::PAGE_SIZE) / 8)
        .expect("page span exceeds the address space");
    // SAFETY: the caller's contract makes the span valid for reads for the
    // slice's life, page-aligned and so aligned for u64.
    unsafe { core::slice::from_raw_parts(va as *const u64, len) }
}

/// The words of `pages` pages at `va`, writable.
///
/// # Safety
/// As [`words`], with the span mapped writable (or a writable demand region),
/// and no other reference into it while the slice lives.
pub(crate) unsafe fn words_mut<'a>(va: u64, pages: u64) -> &'a mut [u64]
{
    let len = usize::try_from(pages.saturating_mul(syscall_abi::PAGE_SIZE) / 8)
        .expect("page span exceeds the address space");
    // SAFETY: the caller's contract makes the span valid for writes and
    // unaliased for the slice's life, page-aligned and so aligned for u64.
    unsafe { core::slice::from_raw_parts_mut(va as *mut u64, len) }
}

/// The words of `words` that are not zero, and how many of those hold
/// [`SCRUB_MARKER`].
pub(crate) fn nonzero_words(words: &[u64]) -> (usize, usize)
{
    (
        words.iter().filter(|w| **w != 0).count(),
        words.iter().filter(|w| **w == SCRUB_MARKER).count(),
    )
}

/// Map the grant `cap` of `pages` pages read-write into a fresh reservation,
/// returning it.
fn map_grant(cap: u64, pages: u64, what: &str) -> std::os::seraph::ReservedRange
{
    let range = std::os::seraph::reserve_pages(pages)
        .unwrap_or_else(|_| panic!("{what}: reserving {pages} pages failed"));
    // SAFETY: `range` is a fresh reservation from the per-process arena, owned
    // here: VA no Rust object or IPC page occupies.
    unsafe {
        std::os::seraph::mem_map_funded(
            cap,
            startup_info().self_aspace,
            range.va_start(),
            0,
            pages,
            syscall::MAP_READ | syscall::MAP_WRITABLE,
        )
    }
    .unwrap_or_else(|e| panic!("{what}: mapping a {pages}-page grant failed ({e})"));
    range
}

/// Unmap a range [`map_grant`] mapped and release its reservation.
fn unmap_grant(range: std::os::seraph::ReservedRange, what: &str)
{
    // SAFETY: `range` is the span `map_grant` mapped in this process's own
    // address space, and no Rust reference points into it.
    unsafe {
        syscall::mem_unmap(
            startup_info().self_aspace,
            range.va_start(),
            range.page_count(),
        )
    }
    .unwrap_or_else(|e| panic!("{what}: mem_unmap failed ({e})"));
    std::os::seraph::unreserve_pages(range);
}

/// Draw `draws` contiguous grants of `pages` pages, holding each until all
/// are drawn so no two are the same run, and count the nonzero and marker
/// words they hold ([`nonzero_words`]); the grants are released after.
fn scan_grants(pages: u32, draws: usize, what: &str) -> (usize, usize)
{
    let mut held = Vec::with_capacity(draws);
    let (mut nonzero, mut marker) = (0usize, 0usize);
    for _ in 0..draws
    {
        let (cap, id) = try_request_contiguous(pages)
            .unwrap_or_else(|label| panic!("{what}: REQUEST_MEMORY_CAPS status {label:#x}"));
        let range = map_grant(cap, u64::from(pages), what);
        // SAFETY: `map_grant` mapped the span readable; nothing else refers
        // to it, and the slice dies before the unmap.
        let (n, m) = nonzero_words(unsafe { words(range.va_start(), u64::from(pages)) });
        unmap_grant(range, what);
        nonzero = nonzero.saturating_add(n);
        marker = marker.saturating_add(m);
        held.push((cap, id));
    }
    for (cap, id) in held
    {
        release_grant(cap, id);
    }
    (nonzero, marker)
}

/// Trigger rechecks until memmgr's free total is back to `target` bytes, or
/// the poll bound passes: other processes' allocations meanwhile can keep it
/// below, which only makes the draws after it less likely to meet the runs a
/// death returned, never makes them read a previous owner's words.
fn await_free_at_least(target: u64)
{
    // A test wait bound: it limits only how long the phase polls.
    const MAX_POLL: u32 = 64;
    for _ in 0..MAX_POLL
    {
        recheck_deferred();
        if pool_free_and_largest().0 >= target
        {
            return;
        }
        let _ = syscall::thread_yield();
    }
}

/// A `scrub-child`: fill a contiguous grant of [`SCRUB_PAGES`] pages and a
/// demand region of as many with [`SCRUB_MARKER`], then exit holding both, so
/// memmgr reclaims them on the death. Exit codes: 2 = the grant request
/// failed, 3 = reserving its VA failed, 4 = mapping it failed, 5 = registering
/// the demand region failed.
fn scrub_child_main() -> !
{
    let pages = u64::from(SCRUB_PAGES);
    let Ok((grant, _)) = try_request_contiguous(SCRUB_PAGES)
    else
    {
        std::process::exit(2)
    };
    let Ok(range) = std::os::seraph::reserve_pages(pages)
    else
    {
        std::process::exit(3)
    };
    // SAFETY: `range` is a fresh reservation from the per-process arena, owned
    // here: VA no Rust object or IPC page occupies.
    let mapped = unsafe {
        std::os::seraph::mem_map_funded(
            grant,
            startup_info().self_aspace,
            range.va_start(),
            0,
            pages,
            syscall::MAP_READ | syscall::MAP_WRITABLE,
        )
    };
    if mapped.is_err()
    {
        std::process::exit(4);
    }
    // SAFETY: the span was mapped read-write just above, and nothing else
    // refers to it.
    unsafe { words_mut(range.va_start(), pages) }.fill(SCRUB_MARKER);
    let Ok(region) = std::os::seraph::register_demand_paged(pages)
    else
    {
        std::process::exit(5)
    };
    // SAFETY: the span is a read-write demand region of this process, whose
    // first write of each page backs it, and nothing else refers to it.
    unsafe { words_mut(region.va_start(), pages) }.fill(SCRUB_MARKER);
    std::process::exit(0)
}

/// No frame memmgr hands out holds what an earlier owner left in it
/// (services/memmgr/docs/memory-pool.md § Frame contents), whatever path
/// returned it to the pool.
///
/// The death path: a `scrub-child` fills a contiguous grant and a demand
/// region of [`SCRUB_PAGES`] pages each with [`SCRUB_MARKER`] and exits
/// holding both, so memmgr reclaims them when it dies. Once memmgr's free
/// total is back, svctest draws [`SCRUB_DRAWS`] contiguous grants of the same
/// size, which the pool's best fit takes from the runs the death
/// returned, and reads a
/// fresh demand region of [`SCRUB_DEMAND_PAGES`] pages.
///
/// The release path through the deferred list: svctest fills a one-page grant,
/// releases it while it still maps it, so memmgr defers it, then unmaps it so
/// a recheck pools it, and draws [`SCRUB_PAGE_DRAWS`] one-page grants.
///
/// Every word of every page drawn must be zero; a failure counts the words
/// that hold the marker.
pub fn frame_scrub_phase(_: &Caps)
{
    let before = pool_free_and_largest().0;
    let status = std::process::Command::new("/system/tests/svctest")
        .arg(SCRUB_CHILD_ROLE)
        .status()
        .expect("memmgr_frame_scrub: spawning scrub-child failed");
    assert!(
        status.success(),
        "memmgr_frame_scrub: scrub-child exited {status} (2 = grant, 3 = reserve, 4 = map, \
         5 = demand region)"
    );
    await_free_at_least(before);

    let (grant_nonzero, grant_marker) =
        scan_grants(SCRUB_PAGES, SCRUB_DRAWS, "memmgr_frame_scrub: death draws");
    let region = std::os::seraph::register_demand_paged(SCRUB_DEMAND_PAGES)
        .expect("memmgr_frame_scrub: registering the demand region failed");
    // SAFETY: the span is a read-write demand region of this process, whose
    // first read of each page backs it; the slice dies before the unregister.
    let (demand_nonzero, demand_marker) =
        nonzero_words(unsafe { words(region.va_start(), SCRUB_DEMAND_PAGES) });
    // SAFETY: no Rust reference and no IPC buffer lies in the region.
    unsafe { std::os::seraph::unregister_demand_paged(region) }
        .expect("memmgr_frame_scrub: unregistering the demand region failed");

    let (page, region_id) = request_one_page();
    let mapped = map_grant(page, 1, "memmgr_frame_scrub: released page");
    // SAFETY: `map_grant` mapped the page read-write, and nothing else refers
    // to it.
    unsafe { words_mut(mapped.va_start(), 1) }.fill(SCRUB_MARKER);
    let baseline = settled_deferred_bytes();
    let release = ipc::IpcMessage::builder(ipc::memmgr_labels::RELEASE_MEMORY_CAPS)
        .word(0, 1)
        .word(1, region_id)
        .build();
    let reply = memmgr_call(&release, "RELEASE_MEMORY_CAPS (mapped)");
    assert_eq!(
        reply.label,
        ipc::memmgr_errors::SUCCESS,
        "memmgr_frame_scrub: RELEASE_MEMORY_CAPS status"
    );
    unmap_grant(mapped, "memmgr_frame_scrub: released page");
    syscall::cap_delete(page).expect("memmgr_frame_scrub: cap_delete of the released page");
    await_deferred_at_most(
        baseline,
        "memmgr_frame_scrub: released page after its unmap",
    );
    let (page_nonzero, page_marker) =
        scan_grants(1, SCRUB_PAGE_DRAWS, "memmgr_frame_scrub: release draws");

    assert!(
        grant_nonzero == 0 && demand_nonzero == 0 && page_nonzero == 0,
        "memmgr_frame_scrub: frames handed out held an earlier owner's words: {grant_nonzero} \
         nonzero ({grant_marker} the dead child's marker) in the grants and {demand_nonzero} \
         ({demand_marker}) in the demand region drawn after its death, {page_nonzero} \
         ({page_marker}) in the grants drawn after a release"
    );
    std::os::seraph::log!(
        "memmgr_frame_scrub: pages read zero, grant_after_death={} \
         demand_after_death={SCRUB_DEMAND_PAGES} grant_after_release={SCRUB_PAGE_DRAWS}",
        u64::from(SCRUB_PAGES).saturating_mul(SCRUB_DRAWS as u64)
    );
}

// ── Memory pressure ─────────────────────────────────────────────────────────

/// How long [`pressure_phase`] waits for a level change, which memmgr signals
/// at the end of the turn that caused it. A test wait bound.
const PRESSURE_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// The bit [`pressure_phase`]'s own registration asks for, apart from the
/// runtime's [`std::os::seraph::MEMORY_PRESSURE_BIT`].
const PRESSURE_OWN_BIT: u64 = 1 << 5;

/// How long [`pressure_phase`] waits on the runtime's Notification for a
/// change of level that a draw-room bit alone must not end. A test wait
/// bound: memmgr sends nothing at a steady level.
const DRAW_ROOM_ONLY_WAIT: std::time::Duration = std::time::Duration::from_millis(50);

/// How many times [`pressure_phase`] stops and starts the thread waiting in
/// [`std::os::seraph::wait_memory_pressure`].
const PRESSURE_WAITER_STOPS: u32 = 3;

/// How long [`stop_parked_waiter`] sleeps after a look that finds its waiter
/// not parked in its wait, before it looks again.
const PRESSURE_WAITER_LOOK_GAP: std::time::Duration = std::time::Duration::from_millis(1);

/// memmgr's `QUERY_POOL_STATUS` pool total, the free pages outside
/// `promised`, and the pressure level (`data[2]`, `data[17]` and
/// `data[7]`), the totals in pages. The level is computed from the free
/// pages outside `promised`, and a grant is admitted only from them, so a
/// phase that drives the level sizes its grants against them.
pub(crate) fn pool_pressure_status() -> (u64, u64, u64)
{
    let req = ipc::IpcMessage::builder(ipc::memmgr_labels::QUERY_POOL_STATUS).build();
    let reply = memmgr_call(&req, "QUERY_POOL_STATUS");
    assert_eq!(
        reply.label,
        ipc::memmgr_errors::SUCCESS,
        "QUERY_POOL_STATUS status"
    );
    let page = syscall_abi::PAGE_SIZE;
    (reply.word(2) / page, reply.word(17) / page, reply.word(7))
}

/// memmgr's reply label to a `REGISTER_PRESSURE` of the level bits `bits` and
/// the draw-room bits `draw_room` carrying `cap`.
fn register_pressure(cap: u64, bits: u64, draw_room: u64) -> u64
{
    let req = ipc::IpcMessage::builder(ipc::memmgr_labels::REGISTER_PRESSURE)
        .word(0, bits)
        .word(1, draw_room)
        .cap(cap)
        .build();
    memmgr_call(&req, "REGISTER_PRESSURE").label
}

/// A Notify-only derivation of the Notification `sig`.
fn notify_only(sig: u64) -> u64
{
    syscall::cap_derive(sig, syscall::RIGHTS_NTF_NOTIFY).expect("cap_derive of a Notification")
}

/// The bits pending on the Notification `sig`, taken; `0` for none.
fn take_bits(sig: u64) -> u64
{
    match syscall::notification_try_wait(sig)
    {
        Ok(bits) => bits,
        Err(e) if e == syscall_abi::SyscallError::WouldBlock as i64 => 0,
        Err(e) => panic!("notification_try_wait failed ({e})"),
    }
}

/// Draw grants from memmgr, contiguous or not, until `pages` pages are held,
/// returning each grant's cap and region id.
pub(crate) fn take_pages(pages: u64) -> Vec<(u64, u64)>
{
    let mut held = Vec::new();
    let mut taken = 0u64;
    while taken < pages
    {
        let want = u32::try_from(pages.saturating_sub(taken)).unwrap_or(u32::MAX);
        let req = ipc::IpcMessage::builder(ipc::memmgr_labels::REQUEST_MEMORY_CAPS)
            .word(0, u64::from(want))
            .build();
        let reply = memmgr_call(&req, "REQUEST_MEMORY_CAPS");
        let (counts, ids) = ipc::memmgr_grant_layout(&reply).unwrap_or_else(|| {
            panic!(
                "REQUEST_MEMORY_CAPS of {want} pages with {taken} of {pages} held: status {:#x}",
                reply.label
            )
        });
        for ((&cap, &count), &id) in reply.caps().iter().zip(counts).zip(ids)
        {
            held.push((cap, id));
            taken = taken.saturating_add(count);
        }
    }
    held
}

/// Take grants into `held` until memmgr's level reads `Low` with at most 1/16
/// of the pool free, within [`PRESSURE_WAIT`]; returns the free pages read.
/// Each round takes the free pages down to `target`. Others give pages back at
/// the level's fall (fatfs its clean cache, procmgr its retained bodies), and
/// what they give can lift the level out of `Low` again.
pub(crate) fn hold_low(held: &mut Vec<(u64, u64)>, target: u64) -> u64
{
    let start = std::time::Instant::now();
    loop
    {
        let (total, free, level) = pool_pressure_status();
        if level == ipc::memmgr_labels::PRESSURE_LOW && free <= total / 16
        {
            return free;
        }
        assert!(
            start.elapsed() < PRESSURE_WAIT,
            "level {level} with {free} of {total} pages free, not held at Low"
        );
        held.extend(take_pages(free.saturating_sub(target)));
    }
}

/// Spawn a helper thread that waits for the level to change
/// ([`std::os::seraph::wait_memory_pressure`]) on the runtime's Notification
/// `sig`, and stop and start it [`PRESSURE_WAITER_STOPS`] times, each time
/// once it is parked in that wait; return its handle.
///
/// At `Low` memmgr evicts pages of svctest's in the background, so the
/// helper can be blocked on a fault at any of its own instructions, and a
/// stop there cancels the fault's delivery, which the start makes again
/// (`docs/fault-handling.md` § Delivery, Resume, and Kill), not the wait. So
/// each stop is made only once [`crate::thread_util::parked_in_syscall`]
/// reads the helper parked in the wait, and cancels the wait, the case the
/// phase drives. The caller keeps a
/// registration other than the runtime's in place meanwhile, so memmgr
/// signals `sig` nothing and no wake can end the wait between the look and
/// the stop.
fn stop_parked_waiter(
    sig: u64,
) -> std::thread::JoinHandle<std::io::Result<std::os::seraph::MemoryPressure>>
{
    let (cap_tx, cap_rx) = std::sync::mpsc::channel();
    let waiter = std::thread::spawn(move || {
        cap_tx
            .send(std::os::seraph::thread::current_thread_cap())
            .expect("publishing the waiter's cap");
        std::os::seraph::wait_memory_pressure(Some(PRESSURE_WAIT))
    });
    let waiter_cap = cap_rx.recv().expect("the waiter's cap");
    for stop in 1..=PRESSURE_WAITER_STOPS
    {
        let looked = std::time::Instant::now();
        while !crate::thread_util::parked_in_syscall(
            waiter_cap,
            syscall_abi::SYS_NOTIFICATION_WAIT,
            sig,
        )
        {
            assert!(
                !waiter.is_finished(),
                "the waiter's wait returned before stop {stop} of {PRESSURE_WAITER_STOPS}, \
                 with no change of level signalled to it"
            );
            assert!(
                looked.elapsed() < PRESSURE_WAIT,
                "the waiter was not parked in its wait {PRESSURE_WAIT:?} before stop {stop} \
                 of {PRESSURE_WAITER_STOPS}"
            );
            std::thread::sleep(PRESSURE_WAITER_LOOK_GAP);
        }
        syscall::thread_stop(waiter_cap).expect("stopping the waiter");
        syscall::thread_start(waiter_cap).expect("starting the waiter");
    }
    waiter
}

/// Step 1 of [`pressure_phase`]: memmgr refuses, with `INVALID_ARGUMENT`, a
/// `REGISTER_PRESSURE` with a Memory cap, with a derivation of
/// the Notification `own_sig` without Notify, with zero level bits, and with
/// a level or draw-room bit above the low 32.
fn registration_refusals(own_sig: u64)
{
    let invalid = ipc::memmgr_errors::INVALID_ARGUMENT;
    let (grant, region_id) = request_one_page();
    let alias = syscall::cap_derive(grant, syscall::RIGHTS_ALL).expect("cap_derive of grant");
    assert_eq!(
        register_pressure(alias, 1, 0),
        invalid,
        "REGISTER_PRESSURE with a Memory cap"
    );
    release_grant(grant, region_id);
    let wait_only = syscall::cap_derive(own_sig, syscall::RIGHTS_NTF_WAIT).expect("cap_derive");
    assert_eq!(
        register_pressure(wait_only, 1, 0),
        invalid,
        "REGISTER_PRESSURE with a Notification without Notify"
    );
    assert_eq!(
        register_pressure(notify_only(own_sig), 0, 1),
        invalid,
        "REGISTER_PRESSURE with zero level bits"
    );
    assert_eq!(
        register_pressure(notify_only(own_sig), 1 << 32, 0),
        invalid,
        "REGISTER_PRESSURE with a level bit above the low 32"
    );
    assert_eq!(
        register_pressure(notify_only(own_sig), 1, 1 << 32),
        invalid,
        "REGISTER_PRESSURE with a draw-room bit above the low 32"
    );
}

/// Step 5 of [`pressure_phase`], at `Normal` with the runtime's registration
/// in place: a draw-room bit sent alone on the runtime's Notification `sig`
/// does not end `wait_memory_pressure`, which takes it and times out, and one
/// sent with the level's bit does, returning `Normal`.
fn draw_room_bit_alone(sig: u64)
{
    use std::os::seraph::{COMMIT_DRAW_ROOM_BIT, MEMORY_PRESSURE_BIT, MemoryPressure};

    let _ = take_bits(sig);
    syscall::notification_send(sig, COMMIT_DRAW_ROOM_BIT)
        .expect("notification_send of the draw-room bit");
    let woken = std::os::seraph::wait_memory_pressure(Some(DRAW_ROOM_ONLY_WAIT));
    assert!(
        woken
            .as_ref()
            .is_err_and(|e| e.kind() == std::io::ErrorKind::TimedOut),
        "a draw-room bit alone ended the wait for a change of level: {woken:?}"
    );
    assert_eq!(take_bits(sig), 0, "the wait left the draw-room bit pending");
    syscall::notification_send(sig, COMMIT_DRAW_ROOM_BIT | MEMORY_PRESSURE_BIT)
        .expect("notification_send of both bits");
    let level = std::os::seraph::wait_memory_pressure(Some(DRAW_ROOM_ONLY_WAIT))
        .expect("a wake carrying the level's bit ends the wait");
    assert_eq!(level, MemoryPressure::Normal, "level at the level's bit");
}

/// memmgr's memory-pressure level and its signal
/// (services/memmgr/docs/memory-pool.md § Memory pressure):
///
/// 1. `REGISTER_PRESSURE` refuses a missing cap, a Memory cap, a Notification
///    without Notify, zero level bits, and level or draw-room bits above the
///    low 32, with `INVALID_ARGUMENT`.
/// 2. svctest, which makes no registration of its own at start, holds the one
///    the runtime made ([`std::os::seraph::memory_pressure_notification`]), and
///    the level reads `Normal`.
/// 3. A registration of a second Notification replaces the runtime's. svctest
///    then takes grants until the free pages outside `promised` sit below the
///    low threshold and above the reserve: the second Notification receives its bit, the level
///    reads `Low`, once svctest has taken the pages others gave back at its
///    fall, and the runtime's Notification receives nothing.
/// 4. A helper thread waits on the runtime's Notification
///    ([`std::os::seraph::wait_memory_pressure`]). svctest stops and starts
///    the helper, each time once `SYS_THREAD_READ_REGS` reads it parked in
///    the wait, which cancels the blocked wait with `Interrupted`
///    (docs/fault-handling.md § Asynchronous Upcalls). svctest then registers
///    the runtime's Notification again and releases the grants: the wait
///    outlasts the stops and returns at the runtime's bit, the level reads
///    `Normal`, and the second Notification receives nothing more.
/// 5. A wake of the runtime's Notification that carries only its draw-room
///    bit (`std::os::seraph::COMMIT_DRAW_ROOM_BIT`), sent by svctest, does
///    not end `wait_memory_pressure`, which takes it and times out; one that
///    carries the level's bit with it does.
///
/// memmgr's low threshold and band are 1/16 and 1/128 of the pool
/// (`PRESSURE_LOW_DIVISOR`, `PRESSURE_BAND_DIVISOR`) and its reserve 2/128;
/// the phase aims the free pages outside `promised`, which the level reads,
/// at 6/128, so other processes' allocations meanwhile move it neither out
/// of `Low` nor into `Critical`.
pub fn pressure_phase(_: &Caps)
{
    use std::os::seraph::{MemoryPressure, memory_pressure, memory_pressure_notification};

    let runtime_sig =
        memory_pressure_notification().expect("the runtime registered no pressure Notification");
    let own_sig =
        std::os::seraph::object_slab_retype(std::os::seraph::NOTIFICATION_RETYPE_BYTES, |slab| {
            syscall::cap_create_notification(slab).ok()
        })
        .expect("Notification retype");

    // 1. Refusals; none replaces the runtime's registration.
    registration_refusals(own_sig);

    // 2. The runtime's registration, at Normal.
    let (total, free, level) = pool_pressure_status();
    assert_eq!(
        level,
        ipc::memmgr_labels::PRESSURE_NORMAL,
        "level before the drive"
    );
    assert_eq!(memory_pressure(), Some(MemoryPressure::Normal));
    let target = (total / 128).saturating_mul(6);
    let low_exit = (total / 16).saturating_add(total / 128);
    assert!(
        free > low_exit,
        "free pool {free} of {total} pages too low to drive the level and back"
    );
    let _ = take_bits(runtime_sig);
    let _ = take_bits(own_sig);

    // 3. A second registration replaces the runtime's; drive the level to Low.
    assert_eq!(
        register_pressure(notify_only(own_sig), PRESSURE_OWN_BIT, 0),
        ipc::memmgr_errors::SUCCESS,
        "REGISTER_PRESSURE replacing the runtime's"
    );
    let mut held = take_pages(free.saturating_sub(target));
    let wait_ms = u64::try_from(PRESSURE_WAIT.as_millis()).unwrap_or(u64::MAX - 1);
    let bits = syscall::notification_wait_timeout(own_sig, wait_ms)
        .expect("wait on the second Notification");
    assert_eq!(
        bits, PRESSURE_OWN_BIT,
        "bits on the second Notification at Low"
    );
    let low_free = hold_low(&mut held, target);
    assert_eq!(
        take_bits(runtime_sig),
        0,
        "the replaced registration was signalled"
    );

    // 4. Stops of a waiter on the runtime's Notification, then the runtime's
    // registration again; release, back to Normal.
    let waiter = stop_parked_waiter(runtime_sig);
    assert_eq!(
        register_pressure(
            notify_only(runtime_sig),
            std::os::seraph::MEMORY_PRESSURE_BIT,
            std::os::seraph::COMMIT_DRAW_ROOM_BIT
        ),
        ipc::memmgr_errors::SUCCESS,
        "REGISTER_PRESSURE restoring the runtime's"
    );
    // The changes of level before that, of which there may be several.
    let _ = take_bits(own_sig);
    for (cap, id) in held
    {
        release_grant(cap, id);
    }
    let level = waiter
        .join()
        .expect("joining the waiter")
        .expect("wait on the runtime's Notification across stops of its thread");
    assert_eq!(level, MemoryPressure::Normal, "level after the release");
    assert_eq!(
        take_bits(own_sig),
        0,
        "the replaced registration was signalled"
    );
    syscall::cap_delete(own_sig).expect("cap_delete of the second Notification");

    // 5. A draw-room bit alone is no change of level.
    draw_room_bit_alone(runtime_sig);

    std::os::seraph::log!("memmgr_pressure: Normal -> Low at {low_free} of {total} pages free");
}
