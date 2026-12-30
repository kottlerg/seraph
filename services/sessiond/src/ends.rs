// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/src/ends.rs

//! The end of a capability others derive from (services/sessiond/README.md
//! § Ends).
//!
//! A session's processes, a view service and the servers they reach derive
//! what they like from the capabilities sessiond gives them, so how long a
//! revoke that ends all of it takes is not sessiond's choice. No thread of
//! sessiond's that anything waits on makes such a revoke: it makes one
//! `cap_revoke`, whose cover the kernel bounds, and leaves a capability that
//! call did not finish to the reaper's thread (`cap_reaper`).

use std::io;
use std::sync::Arc;

use cap_reaper::{End, Reap, Reaper};

/// sessiond's hold on its reaper.
#[derive(Clone)]
pub struct Ends(Arc<Reaper<(), (), 1>>);

impl Ends
{
    /// Start the reaper's thread. It takes no slot of the `CSpace`, so
    /// `crate::headroom` does not count it.
    ///
    /// # Errors
    /// The thread cannot be started.
    pub fn start() -> io::Result<Self>
    {
        Reaper::start("reaper", |(), _| None).map(Self)
    }

    /// The capability `create` makes, others being to derive from it, once room
    /// for its end is promised: what this returns goes to [`Self::end`], once.
    /// `None` when the heap has no room or `create` made none.
    pub fn make(&self, create: impl FnOnce() -> Option<u64>) -> Option<u64>
    {
        if !self.0.promise()
        {
            return None;
        }
        let made = create();
        if made.is_none()
        {
            self.0.withdraw();
        }
        made
    }

    /// Revoke everything derived from `cap`, which [`Self::make`] made, and
    /// delete it; nothing for 0. What one revoke covers is gone when this
    /// returns, the rest once the reaper has reached it. It allocates nothing
    /// and waits for no other process, so the stop thread may call it.
    pub fn end(&self, cap: u64)
    {
        if cap != 0
        {
            // `None` when the reaper goes on with it, which reports nothing.
            let _ = self.0.begin(Reap::new((), [(cap, End::Revoke)]));
        }
    }
}
