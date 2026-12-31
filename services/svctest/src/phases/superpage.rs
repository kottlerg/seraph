// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/superpage.rs

//! memmgr's aligned 2 MiB windows of a demand region, backed whole and aged
//! by chunk (services/memmgr/docs/memory-pool.md). svctest reuses
//! `memmgr_swap`'s hog (`super::swap`) and its fixture, whose failure
//! messages name that phase's helpers. It requires:
//!
//! * the fixture's main region, filled at once at the level `NORMAL`, with at
//!   least one window of it backed whole from one aligned run, which
//!   `QUERY_POOL_STATUS` `data[47]` (windows filled) counts;
//! * with the hog holding the level at `LOW` and the fixture reading one page
//!   of a window of that region throughout, at least one other chunk of that
//!   window not present: the hot page does not keep its window's cold chunks
//!   resident;
//! * and with the hog released and the level back at `NORMAL`, the fixture
//!   reading every page of both regions intact, and the end of every phase that
//!   settles memory: every range resident and all RAM accounted.

use std::time::Duration;

use ipc::{IpcMessage, memmgr_errors, memmgr_labels};
use syscall_abi::PAGE_SIZE;

use super::progress::Progress;
use super::session_servers::ServersUp;
use super::swap::{
    CHUNK_LEN, Fill, HOG_TICK, Hog, Ready, attach, detach, main_pages, memmgr_call, page_present,
    phase_baseline, pool, settle_resident, start_fixture,
};
use super::swap_client::await_normal;
use crate::bootstrap::Caps;
use crate::runner::Phase;

pub fn phases() -> &'static [Phase]
{
    &[Phase {
        name: "memmgr_superpage",
        run: superpage_phase,
    }]
}

/// The phase's name in its failure messages.
const PHASE: &str = "memmgr_superpage";

/// Bytes of a window memmgr backs from one aligned run.
const WINDOW_LEN: u64 = 2 * 1024 * 1024;
/// The `QUERY_POOL_STATUS` reply word that counts the windows reserved.
const WINDOWS_RESERVED_WORD: usize = 46;
/// The `QUERY_POOL_STATUS` reply word that counts the windows backed whole.
const WINDOWS_FILLED_WORD: usize = 47;
/// How long the phase waits, with the hog holding the level at `LOW` and the
/// hot page read each tick, for memmgr to evict a cold chunk of the hot
/// window, with no step of the wait seen ([`Progress`]). A test wait bound.
const COLD_STALL: Duration = Duration::from_secs(90);

/// The windows memmgr has reserved and those it has backed whole so far,
/// from one `QUERY_POOL_STATUS` (`data[46]`, `data[47]`).
fn windows() -> (u64, u64)
{
    let reply = memmgr_call(
        &IpcMessage::new(memmgr_labels::QUERY_POOL_STATUS),
        "QUERY_POOL_STATUS",
    );
    assert_eq!(
        reply.label,
        memmgr_errors::SUCCESS,
        "{PHASE}: QUERY_POOL_STATUS replied {:#x}",
        reply.label
    );
    (
        reply.word(WINDOWS_RESERVED_WORD),
        reply.word(WINDOWS_FILLED_WORD),
    )
}

/// The base of the first 2 MiB-aligned window lying whole in the main region
/// that does not hold the hole's chunk.
fn hot_window(ready: &Ready) -> Option<u64>
{
    let end = ready
        .region
        .saturating_add(ready.chunks.saturating_mul(CHUNK_LEN));
    let mut w = ready.region.next_multiple_of(WINDOW_LEN);
    while w.saturating_add(WINDOW_LEN) <= end
    {
        let holds_hole = ready.hole >= w && ready.hole < w.saturating_add(WINDOW_LEN);
        if !holds_hole
        {
            return Some(w);
        }
        w = w.saturating_add(WINDOW_LEN);
    }
    None
}

/// The chunks of the window at `w`, other than the hot page's, that read as
/// not present through `thread`.
fn cold_absent(thread: u64, w: u64) -> usize
{
    (1..WINDOW_LEN / CHUNK_LEN)
        .map(|i| w.saturating_add(i.saturating_mul(CHUNK_LEN)))
        .filter(|&va| !page_present(thread, va))
        .count()
}

/// With the hog holding the level at `LOW`, read the hot page at `w` each
/// tick until a chunk of its window other than its own is not present, an
/// eviction memmgr began, of any chunk, a step of the wait ([`Progress`]).
fn await_cold(hog: &mut Hog, fixture: &mut super::swap::Fixture, thread: u64, w: u64)
{
    let mut progress = Progress::start().stalled_after(COLD_STALL);
    let mut evictions = pool().evictions;
    loop
    {
        let status = hog.tick();
        if status.evictions != evictions
        {
            evictions = status.evictions;
            progress.step();
        }
        fixture.send(&format!("touch {w:x}"));
        let reply = fixture.line(Some(hog), "touched");
        assert_eq!(
            reply.trim(),
            "touched ok",
            "{PHASE}: the fixture's touch of the hot page at {w:#x} answered {reply:?}"
        );
        if cold_absent(thread, w) > 0
        {
            return;
        }
        progress.look();
        if let Some(why) = progress.ended()
        {
            panic!(
                "{PHASE}: a hot page kept its window's cold chunks resident: the window at \
                 {w:#x} had every chunk present, {} pages held by the hog, level {}: {why}",
                hog.pages,
                pool().level
            );
        }
        std::thread::sleep(HOG_TICK);
    }
}

/// The phase (see the module documentation).
fn superpage_phase(caps: &Caps)
{
    let authority = caps.debug_authority;
    assert_ne!(authority, 0, "{PHASE}: no debug authority");

    let mut hog = Hog::new(ServersUp::await_all(caps, PHASE));
    let _ = settle_resident(authority, PHASE, None);
    let baseline = phase_baseline(PHASE);
    let reserve = pool().reserve_pages();
    await_normal();
    let (reserved0, filled0) = windows();
    let (mut fixture, ready, process) = start_fixture(authority, main_pages(reserve), Fill::Page);
    let (reserved1, filled1) = windows();
    assert!(
        filled1.wrapping_sub(filled0) >= 1,
        "{PHASE}: no window of the fixture's main region was backed whole from an aligned run: \
         windows filled read {filled0} before and {filled1} after the fixture, windows reserved \
         {reserved0} and {reserved1}, region at {:#x}, {:#x} bytes, level {}",
        ready.region,
        ready.chunks.saturating_mul(CHUNK_LEN),
        pool().level
    );
    let w = hot_window(&ready).unwrap_or_else(|| {
        panic!(
            "{PHASE}: the main region at {:#x} of {} chunks holds no whole window without the \
             hole at {:#x}",
            ready.region, ready.chunks, ready.hole
        )
    });
    let threads = attach(authority, process, "the fixture");
    let thread = *threads.first().expect("the attach returned a thread");

    hog.fill_to_low();
    await_cold(&mut hog, &mut fixture, thread, w);
    hog.release_from_critical();
    hog.release_all();
    await_normal();
    fixture.send("verify");
    let verdict = fixture.line(None, "verify");
    assert_eq!(
        verdict.trim(),
        "ok",
        "{PHASE}: the fixture's verify answered {verdict:?}"
    );
    detach(authority, process, &threads, "the fixture");
    fixture.send("exit");
    let status = fixture.exit_status();
    assert!(status.success(), "{PHASE}: the fixture exited {status:?}");
    let end = settle_resident(authority, PHASE, Some(&baseline));
    std::os::seraph::log!(
        "memmgr_superpage: windows_filled={} window={w:#x} unaccounted={} pages \
         start_unaccounted={} pages",
        filled1.wrapping_sub(filled0),
        end / PAGE_SIZE,
        baseline.unaccounted / PAGE_SIZE
    );
}
