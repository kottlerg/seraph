// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/fs_lent_pages.rs

//! What a page fatfs lends for `FS_READ_MEMORY` shows its reader
//! (services/fs/docs/fs-driver-protocol.md § Label 7): the bytes of the file
//! the reply names and zero elsewhere, never what a freed file left in the
//! cluster, never what a later owner of the cluster writes, and never what the
//! driver lends next. And what such pages cost: the client's own node, never a
//! slot of the driver's cache, at most
//! `fs_session::lent::PAGES_PER_OPEN` held at once by one open, and no more
//! than procmgr allows the read of an image. And that what a client derives
//! from such a page's cap costs the driver's other clients one call of a
//! revoke, however much it derived.

use std::os::seraph::{ReservedRange, current_ipc_buf, startup_info};
use std::time::{Duration, Instant};

use crate::bootstrap::Caps;
use fs_session::lent::PAGES_PER_OPEN;
use process_table::fs_reads::READ_SESSION_MAX_PAGES;

use crate::ipc_util::fs::{
    fs_close, fs_create, fs_open, fs_open_in, fs_read_memory, fs_release_memory, fs_remove,
    fs_session, fs_write_inline, svctest_dir_cap,
};
use crate::ipc_util::ns::ns_lookup;
use crate::phases::fs_ipc::fatfs_slot_ceiling;
use crate::phases::fs_sessions::{charge_handle, settles_to, sub_node};
use crate::phases::node_handle::{node_usage, release_refused};
use crate::phases::unmount::{assert_copies_end, derive_many};
use crate::runner::Phase;

pub fn phases() -> &'static [Phase]
{
    &[
        Phase {
            name: "fs_lent_page_hides_freed_bytes",
            run: fs_lent_page_hides_freed_bytes_phase,
        },
        Phase {
            name: "fs_lent_page_outlives_its_cluster",
            run: fs_lent_page_outlives_its_cluster_phase,
        },
        Phase {
            name: "fs_kept_page_holds_no_earlier_byte",
            run: fs_kept_page_holds_no_earlier_byte_phase,
        },
        Phase {
            name: "fs_lent_pages_hold_no_slot",
            run: fs_lent_pages_hold_no_slot_phase,
        },
        Phase {
            name: "fs_kept_mappings_cost_their_session",
            run: fs_kept_mappings_cost_their_session_phase,
        },
        Phase {
            name: "fs_lent_pages_per_open",
            run: fs_lent_pages_per_open_phase,
        },
        Phase {
            name: "fs_lent_page_copies_end_apart",
            run: fs_lent_page_copies_end_apart_phase,
        },
        Phase {
            name: "fs_image_read_fits_its_max",
            run: fs_image_read_fits_its_max_phase,
        },
    ]
}

const PAGE: usize = 4096;

/// Pages of the files whose clusters the phases free and take again: more
/// than one cluster of any volume the image holds.
const FILE_PAGES: usize = 16;

/// The byte that fills the file freed first.
const FREED: u8 = 0xA5;

/// The byte that fills the file that takes the freed clusters.
const NEXT_OWNER: u8 = 0x3C;

/// A lent page mapped read-only in svctest.
struct Mapped
{
    cap: u64,
    range: ReservedRange,
}

impl Mapped
{
    /// `FS_READ_MEMORY` of the open `open`'s first page under `cookie`,
    /// mapped; and the bytes of the file the reply says it holds.
    fn first_page(open: u64, cookie: u64, ipc_buf: *mut u64) -> (Self, u64)
    {
        Self::page_at(open, 0, cookie, ipc_buf)
    }

    /// The same of the page at the byte `offset` of the file.
    fn page_at(open: u64, offset: u64, cookie: u64, ipc_buf: *mut u64) -> (Self, u64)
    {
        let (cap, valid) = fs_read_memory(open, offset, cookie, ipc_buf).expect("lent page: read");
        (Self::map(cap), valid)
    }

    /// The page `cap` names, mapped.
    fn map(cap: u64) -> Self
    {
        assert_ne!(cap, 0, "lent page: the read lent no page");
        let range = std::os::seraph::reserve_pages(1).expect("lent page: reserve_pages");
        // SAFETY: `range` is a fresh page reservation from the per-process
        // arena, owned here: VA no Rust object or IPC page occupies.
        unsafe {
            std::os::seraph::mem_map_funded(
                cap,
                startup_info().self_aspace,
                range.va_start(),
                0,
                1,
                syscall::MAP_READ,
            )
        }
        .expect("lent page: mem_map");
        Self { cap, range }
    }

    /// The page's bytes now.
    fn bytes(&self) -> Vec<u8>
    {
        let page = self.range.va_start() as *const u8;
        // SAFETY: the range maps one readable page while `self` lives, and
        // each index is below its length; the driver may write the page, so
        // each byte is read once, volatile.
        (0..PAGE)
            .map(|i| unsafe { core::ptr::read_volatile(page.wrapping_add(i)) })
            .collect()
    }

    /// Unmap the page and delete its cap.
    fn unmap(self)
    {
        // SAFETY: the range maps only this page; nothing references it now.
        let _ = unsafe { syscall::mem_unmap(startup_info().self_aspace, self.range.va_start(), 1) };
        std::os::seraph::unreserve_pages(self.range);
        let _ = syscall::cap_delete(self.cap);
    }
}

/// How many of `bytes` equal `value`.
fn count(bytes: &[u8], value: u8) -> usize
{
    bytes.iter().map(|&b| usize::from(b == value)).sum()
}

/// Write `name`, `FILE_PAGES` pages of `fill`, through `std::fs`.
fn write_filled(name: &str, fill: u8)
{
    std::fs::write(
        format!("/data/owners/svctest/{name}"),
        vec![fill; FILE_PAGES.checked_mul(PAGE).expect("lent page: file size")],
    )
    .expect("lent page: write a file");
}

/// A one-byte file written into a cluster a removed file filled: the page
/// lent for it holds that byte and zeros, none of the removed file's bytes.
/// fatfs takes the lowest cluster a removal freed first, so the new file's
/// cluster is one the removed file held.
fn fs_lent_page_hides_freed_bytes_phase(_: &Caps)
{
    let ipc_buf = current_ipc_buf();
    let svctest = svctest_dir_cap(ipc_buf);
    write_filled("lentold.bin", FREED);
    fs_remove(svctest, b"lentold.bin", ipc_buf).expect("lent page: remove the old file");

    let (node, _) = fs_create(svctest, b"lentone.bin", ipc_buf).expect("lent page: create");
    fs_write_inline(node, 0, &[1], ipc_buf).expect("lent page: write one byte");
    let open = fs_open(node, ipc_buf).expect("lent page: FS_OPEN");
    let (page, valid) = Mapped::first_page(open, 1, ipc_buf);
    let bytes = page.bytes();
    let owned = count(&bytes, 1);
    let freed = count(&bytes, FREED);
    let zero = count(&bytes, 0);
    std::os::seraph::log!(
        "fs_lent_page_hides_freed_bytes: valid={valid} own={owned} freed={freed} zero={zero}"
    );
    page.unmap();
    let _ = fs_release_memory(open, 1, ipc_buf);
    let _ = fs_close(open, ipc_buf);
    for cap in [open, node]
    {
        let _ = syscall::cap_delete(cap);
    }
    fs_remove(svctest, b"lentone.bin", ipc_buf).expect("lent page: remove");
    let _ = syscall::cap_delete(svctest);
    assert_eq!(valid, 1, "lent page: the file holds one byte");
    assert_eq!(
        (owned, zero),
        (1, PAGE.saturating_sub(1)),
        "lent page: bytes outside the file must read zero ({freed} are the removed file's)"
    );
}

/// A page kept mapped after its file is removed and its clusters are taken by
/// another file still shows the removed file's bytes, as they stood at the
/// read, and none of the new owner's.
fn fs_lent_page_outlives_its_cluster_phase(_: &Caps)
{
    let ipc_buf = current_ipc_buf();
    let svctest = svctest_dir_cap(ipc_buf);
    write_filled("lentkept.bin", FREED);
    let (node, _, _) =
        ns_lookup(svctest, b"lentkept.bin", 0xFFFF, ipc_buf).expect("lent page: lookup");
    let open = fs_open(node, ipc_buf).expect("lent page: FS_OPEN");
    let (page, valid) = Mapped::first_page(open, 1, ipc_buf);
    fs_remove(svctest, b"lentkept.bin", ipc_buf).expect("lent page: remove the lent file");
    write_filled("lentnext.bin", NEXT_OWNER);

    let bytes = page.bytes();
    let kept = count(&bytes, FREED);
    let next = count(&bytes, NEXT_OWNER);
    std::os::seraph::log!(
        "fs_lent_page_outlives_its_cluster: valid={valid} kept={kept} next_owner={next}"
    );
    page.unmap();
    for cap in [open, node]
    {
        let _ = syscall::cap_delete(cap);
    }
    fs_remove(svctest, b"lentnext.bin", ipc_buf).expect("lent page: remove");
    let _ = syscall::cap_delete(svctest);
    assert_eq!(valid, PAGE as u64, "lent page: a whole page of the file");
    assert_eq!(
        (kept, next),
        (PAGE, 0),
        "lent page: the page must keep the bytes it was lent with"
    );
}

/// A second read of a session, on an open of another file, is lent the page
/// the first gave back, unmapped (the session's node pays for one page more
/// after neither, nor after a read at the first file's end), and that page
/// holds the second read's byte and zeros, none of the first read's.
fn fs_kept_page_holds_no_earlier_byte_phase(_: &Caps)
{
    let ipc_buf = current_ipc_buf();
    let svctest = svctest_dir_cap(ipc_buf);
    write_filled("lentfull.bin", FREED);
    let (full, _, _) =
        ns_lookup(svctest, b"lentfull.bin", 0xFFFF, ipc_buf).expect("lent page: lookup");
    let (one, _) = fs_create(svctest, b"lentone.bin", ipc_buf).expect("lent page: create");
    fs_write_inline(one, 0, &[1], ipc_buf).expect("lent page: write one byte");

    let node = sub_node(
        startup_info().memmgr_endpoint,
        u64::MAX,
        "lent page: sub-node",
    );
    let handle = charge_handle(node, "lent page: charge handle");
    let (session, liveness) = fs_session(full, handle, ipc_buf).expect("lent page: FS_SESSION");
    let first = fs_open_in(full, session, ipc_buf).expect("lent page: FS_OPEN");
    let second = fs_open_in(one, session, ipc_buf).expect("lent page: FS_OPEN");

    let (page, _) = Mapped::first_page(first, 1, ipc_buf);
    assert_eq!(count(&page.bytes(), FREED), PAGE, "lent page: first read");
    let lent = node_usage(node, "lent page: usage with one page lent").2;
    page.unmap();
    assert_eq!(
        fs_release_memory(first, 1, ipc_buf),
        ipc::fs_errors::SUCCESS,
        "lent page: release"
    );
    let past_end = (FILE_PAGES * PAGE) as u64;
    let end = fs_read_memory(first, past_end, 3, ipc_buf).expect("lent page: read at the end");
    let kept = node_usage(node, "lent page: usage with one page kept").2;
    let (page, valid) = Mapped::first_page(second, 2, ipc_buf);
    let bytes = page.bytes();
    let again = node_usage(node, "lent page: usage with the page lent again").2;
    let earlier = count(&bytes, FREED);
    std::os::seraph::log!(
        "fs_kept_page_holds_no_earlier_byte: valid={valid} earlier={earlier} charged={lent} \
         {kept} {again}"
    );
    page.unmap();
    for cap in [first, second, session, liveness, full, one]
    {
        let _ = syscall::cap_delete(cap);
    }
    release_refused(node, "lent page: the sub-node's release");
    for name in [b"lentfull.bin".as_slice(), b"lentone.bin"]
    {
        fs_remove(svctest, name, ipc_buf).expect("lent page: remove");
    }
    let _ = syscall::cap_delete(svctest);
    assert_eq!(end, (0, 0), "lent page: a read at the end lends no page");
    assert_eq!(
        (kept, again),
        (lent, lent),
        "lent page: the session must keep one page past a release and a read at the end, and lend \
         it to its next read"
    );
    assert_eq!(
        (valid, count(&bytes, 1), count(&bytes, 0)),
        (1, 1, PAGE.saturating_sub(1)),
        "lent page: a page lent again must hold nothing of the earlier read ({earlier} bytes)"
    );
}

/// Pages of the tagged file past the slots of fatfs's cache.
const PAST_THE_CACHE: usize = 40;

/// The tagged file's name.
const TAGGED: &[u8] = b"lenttags.bin";

/// The 8-byte tag every 8-byte group of page `index` of the tagged file
/// holds, so a page names the page of the file it was read from.
fn page_tag(index: usize) -> [u8; 8]
{
    let mut tag = *b"PG0000__";
    tag[2..6].copy_from_slice(format!("{index:04}").as_bytes());
    tag
}

/// Assert `bytes` is page `index` of the tagged file.
fn expect_page(bytes: &[u8], index: usize, what: &str)
{
    let tag = page_tag(index);
    assert!(
        bytes.len() == PAGE && bytes.as_chunks::<8>().0.iter().all(|group| *group == tag),
        "lent pages: page {index} {what}: reads {:?}",
        bytes.get(..8)
    );
}

/// The byte offset of page `index`.
fn page_offset(index: usize) -> u64
{
    index.checked_mul(PAGE).expect("lent pages: page offset") as u64
}

/// Write the tagged file, `pages` pages.
fn write_tagged(pages: usize)
{
    use std::io::Write;

    let mut f = std::fs::File::create("/data/owners/svctest/lenttags.bin")
        .expect("lent pages: create the tagged file");
    let mut page = vec![0u8; PAGE];
    for i in 0..pages
    {
        for group in page.as_chunks_mut::<8>().0
        {
            group.copy_from_slice(&page_tag(i));
        }
        f.write_all(&page).expect("lent pages: write a page");
    }
}

/// A client maps every page of a file of more pages than fatfs's cache has
/// slots and hands each back with `FS_RELEASE_MEMORY` while it stays mapped:
/// every read is served, another open then reads the whole file while they are
/// all still mapped, and each mapping still shows its own page of the file. A
/// page lent out of the cache would hold its slot, and one lent again while
/// a client maps it would show the next read's bytes.
fn fs_lent_pages_hold_no_slot_phase(_: &Caps)
{
    let ipc_buf = current_ipc_buf();
    let slots = fatfs_slot_ceiling(ipc_buf);
    let pages = slots
        .checked_add(PAST_THE_CACHE)
        .expect("lent pages: page count");
    write_tagged(pages);
    let svctest = svctest_dir_cap(ipc_buf);
    let (node, _, _) = ns_lookup(svctest, TAGGED, 0xFFFF, ipc_buf).expect("lent pages: lookup");
    let open = fs_open(node, ipc_buf).expect("lent pages: FS_OPEN");

    let held: Vec<Mapped> = (0..pages)
        .map(|i| {
            let cookie = (i as u64).checked_add(1).expect("lent pages: cookie");
            let (page, valid) = Mapped::page_at(open, page_offset(i), cookie, ipc_buf);
            assert_eq!(valid, PAGE as u64, "lent pages: page {i}'s length");
            assert_eq!(
                fs_release_memory(open, cookie, ipc_buf),
                ipc::fs_errors::SUCCESS,
                "lent pages: FS_RELEASE_MEMORY of page {i}"
            );
            page
        })
        .collect();

    let other = fs_open(node, ipc_buf).expect("lent pages: another FS_OPEN");
    for i in 0..pages
    {
        let (page, _) = Mapped::page_at(other, page_offset(i), 1, ipc_buf);
        expect_page(&page.bytes(), i, "through another open");
        page.unmap();
        assert_eq!(
            fs_release_memory(other, 1, ipc_buf),
            ipc::fs_errors::SUCCESS,
            "lent pages: FS_RELEASE_MEMORY through another open"
        );
    }
    for (i, page) in held.into_iter().enumerate()
    {
        expect_page(&page.bytes(), i, "after every other read");
        page.unmap();
    }
    for cap in [open, other]
    {
        let _ = fs_close(cap, ipc_buf);
        let _ = syscall::cap_delete(cap);
    }
    let _ = syscall::cap_delete(node);
    fs_remove(svctest, TAGGED, ipc_buf).expect("lent pages: remove");
    let _ = syscall::cap_delete(svctest);
    std::os::seraph::log!("fs_lent_pages_hold_no_slot: {pages} mappings held, {slots} slots");
}

/// The max of the node of the session that keeps its mappings, in pages.
const KEEPER_MAX: u64 = 48;

/// The fewest pages that session must hold mapped when its node refuses one
/// more: all of the node but room for the session's own page and one for the
/// records of its open and of a page lent.
const KEPT_LEAST: usize = 46;

/// Pages of the tagged file the two sessions read: more than the keeper's node
/// holds.
const KEEPER_PAGES: usize = 64;

/// A session on a node of its own maps each page it is lent and gives it back
/// with `FS_RELEASE_MEMORY` while it stays mapped, until its node's max refuses
/// the next (`LIMIT`): each mapping it keeps costs its node a page, whatever it
/// gave back. A second session, svctest's own, then reads the whole file on the
/// same mount while every one is still mapped, and each mapping still shows its
/// own page (docs/storage.md § Failure and Revocation Invariants, lent pages
/// and revocation).
fn fs_kept_mappings_cost_their_session_phase(_: &Caps)
{
    let ipc_buf = current_ipc_buf();
    write_tagged(KEEPER_PAGES);
    let svctest = svctest_dir_cap(ipc_buf);
    let (file, _, _) = ns_lookup(svctest, TAGGED, 0xFFFF, ipc_buf).expect("kept pages: lookup");
    let node = sub_node(
        startup_info().memmgr_endpoint,
        KEEPER_MAX,
        "kept pages: sub-node",
    );
    let handle = charge_handle(node, "kept pages: charge handle");
    let (session, liveness) = fs_session(file, handle, ipc_buf).expect("kept pages: FS_SESSION");
    let keeper = fs_open_in(file, session, ipc_buf).expect("kept pages: FS_OPEN");

    let mut kept: Vec<Mapped> = Vec::new();
    let refused = (0..KEEPER_PAGES).find_map(|i| {
        let cookie = (i as u64).checked_add(1).expect("kept pages: cookie");
        match fs_read_memory(keeper, page_offset(i), cookie, ipc_buf)
        {
            Ok((cap, _)) =>
            {
                kept.push(Mapped::map(cap));
                assert_eq!(
                    fs_release_memory(keeper, cookie, ipc_buf),
                    ipc::fs_errors::SUCCESS,
                    "kept pages: FS_RELEASE_MEMORY of page {i}"
                );
                None
            }
            Err(e) => Some(e),
        }
    });
    let charged = node_usage(node, "kept pages: usage at the max").2;

    let other = fs_open(file, ipc_buf).expect("kept pages: FS_OPEN in svctest's session");
    for i in 0..KEEPER_PAGES
    {
        let (page, _) = Mapped::page_at(other, page_offset(i), 1, ipc_buf);
        expect_page(&page.bytes(), i, "through a second session");
        page.unmap();
        assert_eq!(
            fs_release_memory(other, 1, ipc_buf),
            ipc::fs_errors::SUCCESS,
            "kept pages: FS_RELEASE_MEMORY through a second session"
        );
    }
    let held = kept.len();
    for (i, page) in kept.into_iter().enumerate()
    {
        expect_page(&page.bytes(), i, "kept mapped");
        page.unmap();
    }
    for open in [keeper, other]
    {
        let _ = fs_close(open, ipc_buf);
        let _ = syscall::cap_delete(open);
    }
    for cap in [session, liveness, file]
    {
        let _ = syscall::cap_delete(cap);
    }
    release_refused(node, "kept pages: the sub-node's release");
    fs_remove(svctest, TAGGED, ipc_buf).expect("kept pages: remove");
    let _ = syscall::cap_delete(svctest);
    std::os::seraph::log!(
        "fs_kept_mappings_cost_their_session: held={held} charged={charged} max={KEEPER_MAX}"
    );
    assert_eq!(
        refused,
        Some(ipc::fs_errors::LIMIT),
        "kept pages: a read past the keeper's node's max, {held} pages kept"
    );
    assert!(
        held >= KEPT_LEAST && charged >= held as u64 && charged <= KEEPER_MAX,
        "kept pages: {held} pages kept mapped cost their session's node {charged} of {KEEPER_MAX}"
    );
}

/// Opens [`fs_lent_pages_per_open_phase`] holds full: together they hold more
/// capability slots of fatfs than its headroom of 64, so the later reads
/// succeed only when each read tops its `CSpace` up.
const FULL_OPENS: usize = 12;

/// Slots svctest funds past the caps the phase holds, for its own
/// allocations.
const CSPACE_MARGIN: u64 = 64;

/// Opens of one file each hold `PAGES_PER_OPEN` pages at once. One page more
/// is refused with `TOO_MANY_OPEN` on a full open alone, which reads on once
/// it gives a page back.
fn fs_lent_pages_per_open_phase(_: &Caps)
{
    let ipc_buf = current_ipc_buf();
    let svctest = svctest_dir_cap(ipc_buf);
    write_filled("lentmany.bin", NEXT_OWNER);
    let (node, _, _) =
        ns_lookup(svctest, b"lentmany.bin", 0xFFFF, ipc_buf).expect("lent pages: lookup");
    let caps = PAGES_PER_OPEN
        .checked_add(1)
        .and_then(|n| n.checked_mul(FULL_OPENS as u64))
        .and_then(|n| n.checked_add(CSPACE_MARGIN))
        .expect("lent pages: cap count");
    assert!(
        std::os::seraph::fund_cspace_slot_budget(startup_info().self_cspace, caps),
        "lent pages: funding svctest's CSpace for {caps} caps"
    );
    let opens: Vec<u64> = (0..FULL_OPENS)
        .map(|_| fs_open(node, ipc_buf).expect("lent pages: FS_OPEN"))
        .collect();
    let mut pages = Vec::new();
    for (which, &open) in opens.iter().enumerate()
    {
        for cookie in 1..=PAGES_PER_OPEN
        {
            let (page, _) = fs_read_memory(open, 0, cookie, ipc_buf)
                .unwrap_or_else(|e| panic!("lent pages: open {which}, page {cookie}: {e}"));
            pages.push(page);
        }
        let past = PAGES_PER_OPEN.saturating_add(1);
        assert_eq!(
            fs_read_memory(open, 0, past, ipc_buf),
            Err(ipc::fs_errors::TOO_MANY_OPEN),
            "lent pages: open {which}, a page past the bound"
        );
        assert_eq!(
            fs_release_memory(open, 1, ipc_buf),
            ipc::fs_errors::SUCCESS,
            "lent pages: open {which}, a page given back"
        );
        let (page, _) = fs_read_memory(open, 0, past, ipc_buf)
            .unwrap_or_else(|e| panic!("lent pages: open {which}, after a page given back: {e}"));
        pages.push(page);
    }
    for open in opens
    {
        assert_eq!(
            fs_close(open, ipc_buf),
            ipc::fs_errors::SUCCESS,
            "lent pages: FS_CLOSE"
        );
        let _ = syscall::cap_delete(open);
    }
    for page in pages
    {
        let _ = syscall::cap_delete(page);
    }
    let _ = syscall::cap_delete(node);
    fs_remove(svctest, b"lentmany.bin", ipc_buf).expect("lent pages: remove");
    let _ = syscall::cap_delete(svctest);
}

/// Copies [`fs_lent_page_copies_end_apart_phase`] derives from a lent page's
/// cap: a revoke to its end takes at least 64 calls, of at most 256
/// capabilities each (core/kernel/docs/syscalls.md § `SYS_CAP_REVOKE`), where a
/// request makes one.
const DERIVED: usize = 16_384;

/// The most rounds of that phase. The least time of each kind counts, and the
/// rounds stop once the bound holds: a host that takes a CPU away for a round
/// only adds rounds, and a driver that ends the copies itself needs svctest's
/// own time in every one.
const DERIVED_ROUNDS: u64 = 16;

/// The release must take at most one part in this many of the time svctest's
/// own revoke of as many copies takes. The release makes one of its 64 calls
/// and takes one part in 15 (riscv64, emulated) to 24 (x86-64) of it, the
/// request included, so the bound leaves a margin of over three.
const RELEASE_SHARE: u32 = 4;

/// The end of a lent page whose cap a client derived [`DERIVED`] copies from
/// costs the driver's thread, and so its other clients, one call of the
/// revoke: `FS_RELEASE_MEMORY` replies within one part in [`RELEASE_SHARE`] of
/// the time svctest's own thread takes to revoke as many. Every copy ends all
/// the same, and the page's charge leaves the session's node after them.
fn fs_lent_page_copies_end_apart_phase(_: &Caps)
{
    let what = "lent page copies";
    let ipc_buf = current_ipc_buf();
    let svctest = svctest_dir_cap(ipc_buf);
    write_filled("lentcopy.bin", FREED);
    let (file, _, _) =
        ns_lookup(svctest, b"lentcopy.bin", 0xFFFF, ipc_buf).expect("lent page copies: lookup");
    let node = sub_node(startup_info().memmgr_endpoint, u64::MAX, what);
    let handle = charge_handle(node, what);
    let (session, liveness) =
        fs_session(file, handle, ipc_buf).expect("lent page copies: FS_SESSION");
    let open = fs_open_in(file, session, ipc_buf).expect("lent page copies: FS_OPEN");
    let before = node_usage(node, what).2;
    assert!(
        std::os::seraph::fund_cspace_slot_budget(
            startup_info().self_cspace,
            CSPACE_MARGIN.saturating_add(DERIVED as u64)
        ),
        "{what}: funding svctest's CSpace"
    );

    let (mut revoke, mut release) = (Duration::MAX, Duration::MAX);
    let mut round = 0;
    while round == 0 || (round < DERIVED_ROUNDS && release.saturating_mul(RELEASE_SHARE) > revoke)
    {
        round = round.saturating_add(1);
        let (page, _) = fs_read_memory(open, 0, round, ipc_buf)
            .unwrap_or_else(|e| panic!("{what}: the read of round {round} replied {e:#x}"));
        derive_many(page, syscall::RIGHTS_MEM_MAP, DERIVED, what);
        let start = Instant::now();
        syscall::cap_revoke_all(page).expect("lent page copies: svctest's own revoke");
        revoke = revoke.min(start.elapsed());

        let copies = derive_many(page, syscall::RIGHTS_MEM_MAP, DERIVED, what);
        let start = Instant::now();
        let status = fs_release_memory(open, round, ipc_buf);
        release = release.min(start.elapsed());
        assert_eq!(
            status,
            ipc::fs_errors::SUCCESS,
            "{what}: FS_RELEASE_MEMORY of round {round}"
        );
        assert_copies_end(&copies, what);
        assert!(
            settles_to(node, before, what),
            "{what}: the page of round {round} stayed charged after its copies ended"
        );
        let _ = syscall::cap_delete(page);
    }
    let _ = fs_close(open, ipc_buf);
    for cap in [open, session, liveness, file]
    {
        let _ = syscall::cap_delete(cap);
    }
    release_refused(node, what);
    fs_remove(svctest, b"lentcopy.bin", ipc_buf).expect("lent page copies: remove");
    let _ = syscall::cap_delete(svctest);
    std::os::seraph::log!(
        "fs_lent_page_copies_end_apart: {DERIVED} copies, svctest's own revoke {} us, the release \
         {} us, in {round} rounds",
        revoke.as_micros(),
        release.as_micros()
    );
    assert!(
        release.saturating_mul(RELEASE_SHARE) <= revoke,
        "{what}: the release took {release:?}, more than one part in {RELEASE_SHARE} of the \
         {revoke:?} the revoke of {DERIVED} copies takes: the driver's thread ended them itself"
    );
}

/// Whole pages [`image_read_fits_its_max`] reads of its file, one after
/// another.
const IMAGE_PAGES: usize = 4;

/// The length of those pages in bytes.
pub(super) const IMAGE_BYTES: usize = IMAGE_PAGES * PAGE;

/// Read `file`, a node cap of `server` on a file of at least
/// [`IMAGE_PAGES`] pages, as procmgr reads an image
/// (services/procmgr/docs/ipc-interface.md § Label 13, **Read session**): in a
/// session charged to a node of the max procmgr sets, one page after another,
/// each unmapped and given back before the next is asked for. Every read is
/// served, so no page is still charged when the next one is; and one page
/// held leaves the node at its max, where another read is refused `LIMIT`, so
/// the max holds nothing a read does not use.
pub(super) fn image_read_fits_its_max(file: u64, server: &str, ipc_buf: *mut u64)
{
    let what = format!("image read of {server}");
    let node = sub_node(
        startup_info().memmgr_endpoint,
        READ_SESSION_MAX_PAGES,
        &what,
    );
    let handle = charge_handle(node, &what);
    let (session, liveness) = fs_session(file, handle, ipc_buf)
        .unwrap_or_else(|e| panic!("{what}: FS_SESSION replied {e:#x}"));
    let open = fs_open_in(file, session, ipc_buf)
        .unwrap_or_else(|e| panic!("{what}: FS_OPEN replied {e:#x}"));
    for index in 0..IMAGE_PAGES
    {
        let (cap, valid) = fs_read_memory(open, page_offset(index), 1, ipc_buf)
            .unwrap_or_else(|e| panic!("{what}: the read of page {index} replied {e:#x}"));
        let page = Mapped::map(cap);
        assert_eq!(valid, PAGE as u64, "{what}: page {index}'s length");
        page.unmap();
        assert_eq!(
            fs_release_memory(open, 1, ipc_buf),
            ipc::fs_errors::SUCCESS,
            "{what}: FS_RELEASE_MEMORY of page {index}"
        );
    }
    let (held, _) = fs_read_memory(open, 0, 1, ipc_buf)
        .unwrap_or_else(|e| panic!("{what}: the read of the page held replied {e:#x}"));
    let charged = node_usage(node, &what).2;
    let past = fs_read_memory(open, page_offset(1), 2, ipc_buf);
    let _ = fs_close(open, ipc_buf);
    for cap in [held, open, session, liveness]
    {
        let _ = syscall::cap_delete(cap);
    }
    release_refused(node, &what);
    std::os::seraph::log!("{what}: charged={charged} max={READ_SESSION_MAX_PAGES}");
    assert_eq!(
        charged, READ_SESSION_MAX_PAGES,
        "{what}: the pages charged with one page held"
    );
    assert_eq!(
        past,
        Err(ipc::fs_errors::LIMIT),
        "{what}: a second page held at once"
    );
}

/// [`image_read_fits_its_max`] on a file of fatfs.
fn fs_image_read_fits_its_max_phase(_: &Caps)
{
    let ipc_buf = current_ipc_buf();
    write_tagged(IMAGE_PAGES);
    let svctest = svctest_dir_cap(ipc_buf);
    let (file, _, _) = ns_lookup(svctest, TAGGED, 0xFFFF, ipc_buf).expect("image read: lookup");
    image_read_fits_its_max(file, "fatfs", ipc_buf);
    let _ = syscall::cap_delete(file);
    fs_remove(svctest, TAGGED, ipc_buf).expect("image read: remove");
    let _ = syscall::cap_delete(svctest);
}
