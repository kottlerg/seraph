// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/unit/creation_windows.rs

//! Interrupts taken inside an event-queue creation, whose ring and observer
//! pool are as large as the caller asks. The creation zeroes the ring and
//! builds the pool in batches with an interrupt window between them, before
//! the queue is reachable (core/kernel/docs/syscalls.md
//! § `SYS_CAP_CREATE_EVENT_Q` (9)), so a TLB shootdown of its CPU issued
//! while it runs is acknowledged before it returns, within the
//! `crate::latency` rig's bound. The ring's zeroing is nearly all of the
//! call, so the call is judged whole, as `unit::memory_zero`'s zero is.

use syscall::cap_delete;
use syscall_abi::{EVENT_QUEUE_MAX_CAPACITY, PAGE_SIZE, event_queue_retype_bytes};

use crate::latency::{self, Call, Measured};
use crate::unit::teardown_windows::Piece;
use crate::{TestContext, TestResult};

/// Ring entries of the first attempt's queue: a 2 MiB ring.
const ENTRIES: u64 = 1 << 17;
/// The most entries a later attempt's queue holds, the kernel's
/// `EVENT_QUEUE_MAX_CAPACITY` (a 16 MiB ring): an attempt inside which no
/// probe was acknowledged grows the next one's queue until the call outlasts
/// the probe's delay (`latency::attempt_growing`).
const MOST_ENTRIES: u64 = EVENT_QUEUE_MAX_CAPACITY as u64;
/// Observer nodes per ring entry of each queue, as a divisor: a quarter as
/// many nodes as entries, so the pool's batches run too, within 26 MiB at
/// [`MOST_ENTRIES`].
const ENTRIES_PER_OBSERVER: u64 = 4;
/// Pages of margin a queue's piece holds beyond the queue's retype debit.
const PIECE_MARGIN_PAGES: u64 = 16;

/// A creation of a queue of [`ENTRIES`] entries, or of more up to
/// [`MOST_ENTRIES`] once a call was too short for the probe's delay, takes
/// the interrupts pending on its CPU between its batches. Each call carves its
/// queue from a piece of its own size, deleted and merged back after it.
pub fn creation_takes_interrupts(ctx: &TestContext) -> TestResult
{
    if !latency::cpus_present()
    {
        return Ok(());
    }
    let m = latency::attempt_growing(ENTRIES, MOST_ENTRIES, |entries| creation_once(ctx, entries))?;
    latency::check_measured("creation_windows call=event_queue_create", &m)
}

/// One creation of a queue of `entries` entries, on a fresh piece.
fn creation_once(ctx: &TestContext, entries: u64) -> Result<Measured, &'static str>
{
    let observers = entries / ENTRIES_PER_OBSERVER;
    let (Ok(capacity), Ok(nodes)) = (u32::try_from(entries), u32::try_from(observers))
    else
    {
        return Err("creation_windows: a queue size out of range");
    };
    let pages = event_queue_retype_bytes(entries, observers)
        .div_ceil(PAGE_SIZE)
        .saturating_add(PIECE_MARGIN_PAGES);
    let piece = Piece::split(ctx, pages)?;
    let measured = latency::measure_call(
        ctx,
        Call::CreateEventQueue {
            memory: piece.cap,
            capacity,
            observers: nodes,
        },
    );
    // The worker may have created the queue even when the measure failed:
    // delete it whatever the outcome, so the piece merges back whole.
    let deleted = match latency::worker_results()
        .map(|r| r.0)
        .filter(|&r| r != u64::MAX)
    {
        Some(created) =>
        {
            cap_delete(created).map_err(|_| "creation_windows: delete the queue failed")
        }
        None => Ok(()),
    };
    let m = measured?;
    deleted?;
    if m.result == u64::MAX
    {
        return Err("creation_windows: the rig's creation failed");
    }
    Ok(m)
}
