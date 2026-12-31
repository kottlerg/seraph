// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fs/fat/src/held.rs

//! The dispatching thread's line for a request it held too long.
//!
//! The loop takes a [`HeldRequest`] when it receives a request and drops it when its turn ends,
//! which is before a reply the handler left for the next receive is sent. A request held
//! [`SLOW_REQUEST`] or longer is logged with its label, its time, and how much of that time its
//! block calls took and how many it made ([`cache::block_call_totals`]), so the line tells a stall
//! in the block path from one in fatfs or in another service it calls (README § Slow requests). A
//! request held less costs two clock reads and two counter reads.

use std::time::{Duration, Instant};

use fat_parse::labels::label_name;

use crate::cache;

/// A request held this long or longer, from its receipt to the end of its
/// dispatch, is logged.
///
/// vfsd's `FS_UNMOUNT_TIMEOUT_MS` (5 s, `services/vfsd/src/main.rs`), the
/// tightest bound a client puts on a call to a filesystem driver: a request
/// held this long has outlasted the bound of any such call queued behind it,
/// since one request is served at a time, under the driver lock. The other
/// bounds on such a call, procmgr's `FILE_CAP_CALL_TIMEOUT_MS` and vfsd's
/// `FALLTHROUGH_TIMEOUT_MS` and `PROBE_TIMEOUT_MS`, are 10 s. The constants are
/// private to their crates, so vfsd's names this one as depending on it. A
/// request that removes a large file can take seconds; one that reaches the
/// bound makes an unmount queued behind it time out, so vfsd tears the mount
/// down without the driver's cooperation unless a system sleep held the disk,
/// and its line names the request. A
/// diagnostic bound that bounds no capacity: it decides only which requests are
/// logged.
pub const SLOW_REQUEST: Duration = Duration::from_secs(5);

/// One request's receipt: its opcode, the time, and the block-call totals.
pub struct HeldRequest
{
    opcode: u64,
    received: Instant,
    block_time: Duration,
    block_calls: u64,
}

impl HeldRequest
{
    /// Start timing the request with opcode `opcode` (the label's low 16 bits).
    pub fn start(opcode: u64) -> Self
    {
        let (block_time, block_calls) = cache::block_call_totals();
        Self {
            opcode,
            received: Instant::now(),
            block_time,
            block_calls,
        }
    }
}

impl Drop for HeldRequest
{
    /// Log the request when it was held [`SLOW_REQUEST`] or longer.
    fn drop(&mut self)
    {
        let held = self.received.elapsed();
        if held < SLOW_REQUEST
        {
            return;
        }
        let (block_time, block_calls) = cache::block_call_totals();
        std::os::seraph::log!(
            warn: "slow request: {} label={} held={} ms block_time={} ms block_calls={}",
            label_name(self.opcode).unwrap_or("an unknown label"),
            self.opcode,
            held.as_millis(),
            block_time.saturating_sub(self.block_time).as_millis(),
            block_calls.wrapping_sub(self.block_calls)
        );
    }
}
