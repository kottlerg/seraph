// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fs/session/src/ends.rs

//! The end of a capability a client can derive from, by a driver that other
//! clients wait on (services/fs/session/README.md § Ends).
//!
//! How long such a capability takes to end is its client's choice, since the
//! kernel ends a bounded part of what was derived from it a call
//! (`SYS_CAP_REVOKE`). A thread that serves a request or sweeps the sessions
//! therefore makes at most [`FIRST_CALLS`] calls to end capabilities
//! ([`FirstCalls`]), one for each, and what a call left, or it made none for,
//! goes to the process's one reaper thread ([`Ends`]). A client that derived
//! nothing so has its pages back with the reply, and one that derived a tree
//! waits for its own end alone.

use core::cell::Cell;
use core::num::NonZeroU64;

use crate::lent::PAGES_PER_OPEN;
use crate::page::{Grant, PageStore};
use crate::tally::{Charge, Tally};

/// The most capabilities one request, or one sweep, gives a call of its own
/// thread: the pages an open can hold and the liveness cap of the session its
/// close ends, so an honest client's close leaves nothing to the reaper.
pub const FIRST_CALLS: u64 = PAGES_PER_OPEN + 1;

/// The calls one request or sweep has left ([`FIRST_CALLS`]).
#[derive(Debug)]
pub struct FirstCalls(Cell<u64>);

impl FirstCalls
{
    /// Every call left.
    #[must_use]
    pub const fn new() -> Self
    {
        Self(Cell::new(FIRST_CALLS))
    }

    /// Take one call; `false` when none is left.
    pub fn take(&self) -> bool
    {
        let left = self.0.get();
        self.0.set(left.saturating_sub(1));
        left > 0
    }
}

impl Default for FirstCalls
{
    fn default() -> Self
    {
        Self::new()
    }
}

/// What is given back once a capability is gone.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Back
{
    /// The region id of a page memmgr granted, zero for none, as its bytes, so
    /// an entry of the reaper's queue holds it beside the charge in 12 bytes.
    region: [u8; 8],
    /// What the capability counts as against its client.
    charge: Charge,
}

impl Back
{
    /// The page of `region`, when it is one, of a capability that counts as
    /// `charge`.
    #[must_use]
    pub const fn new(region: Option<NonZeroU64>, charge: Charge) -> Self
    {
        let id = match region
        {
            Some(id) => id.get(),
            None => 0,
        };
        Self {
            region: id.to_ne_bytes(),
            charge,
        }
    }

    /// The region id of the page, when it is one memmgr granted.
    #[must_use]
    pub const fn region(self) -> Option<NonZeroU64>
    {
        NonZeroU64::new(u64::from_ne_bytes(self.region))
    }

    /// What the capability counts as against its client.
    #[must_use]
    pub const fn charge(self) -> Charge
    {
        self.charge
    }

    /// The page of `region`, when it is one, of a capability no client bound
    /// counts.
    #[must_use]
    pub const fn uncounted(region: Option<NonZeroU64>) -> Self
    {
        Self::new(region, Charge::None)
    }
}

/// Who ends capabilities: [`Ends`], or a test's record of the calls.
///
/// An end names its capability and what its being gone gives back.
pub trait EndCaps
{
    /// The counts an end gives its charge back to.
    fn tally(&self) -> &Tally;

    /// Promise room for one more end, before its capability is handed to a
    /// client; `false`, promising nothing, when there is none. Each promise is
    /// used by one end or taken back by [`Self::withdraw`].
    fn promise(&self) -> bool;

    /// Take back a promise no end will use.
    fn withdraw(&self);

    /// Give the end of `cap`, which gives `back` back, one call on this
    /// thread, and hand over what it left.
    fn begin(&self, cap: u64, back: Back);

    /// Hand the end of `cap`, which gives `back` back, over, with no call.
    fn hand(&self, cap: u64, back: Back);

    /// End `cap`, which gives `back` back, with one of the calls `first` has
    /// left, or hand it over when it has none.
    fn end(&self, cap: u64, back: Back, first: &FirstCalls)
    {
        if first.take()
        {
            self.begin(cap, back);
        }
        else
        {
            self.hand(cap, back);
        }
    }
}

/// What the sessions keep their pages in and do with their capabilities:
/// `crate::charged::Held`, or a test's.
pub trait Backing: PageStore
{
    /// Who ends the capabilities.
    type Ends: EndCaps;

    /// Who ends the capabilities.
    fn ends(&self) -> &Self::Ends;

    /// Map the page of `cap` writable: its number.
    ///
    /// # Errors
    /// The `fs_errors` code to answer.
    fn map(&mut self, cap: u64) -> Result<u32, u64>;

    /// Unmap page `no`. `false` when it will not unmap: the page then stays
    /// mapped, and charged, until the driver exits.
    fn unmap(&mut self, no: u32) -> bool;

    /// Give `grant`, unmapped and with no copy a client holds, back to memmgr.
    fn release(&self, grant: Grant);

    /// Revoke what was derived from `cap`, with one call.
    ///
    /// # Errors
    /// The kernel's code; `Interrupted` when descendants may be left.
    fn revoke(&self, cap: u64) -> Result<(), i64>;

    /// Delete `cap`, from which no client derived.
    fn delete(&self, cap: u64);

    /// A map-only copy of the page capability `cap` for a client; `None` when
    /// it cannot be derived.
    fn derive_lent(&self, cap: u64) -> Option<u64>;

    /// Whether the driver's own capability `cap` is the only reference left to
    /// its object. `false` when that cannot be read.
    fn sole_reference(&self, cap: u64) -> bool;

    /// Whether the page of `cap` is mapped once, by the driver.
    fn mapped_once(&self, cap: u64) -> bool;
}

#[cfg(target_os = "seraph")]
pub use reaper::{Ends, start};

#[cfg(target_os = "seraph")]
mod reaper
{
    use core::convert::Infallible;
    use std::io;
    use std::sync::Arc;

    use cap_reaper::{End, Reap};

    use super::{Back, EndCaps};
    use crate::charged::release_region;
    use crate::tally::Tally;

    // An entry's size is what one page lent costs the driver while it is lent
    // (docs/limits.md): the 63 pages one page of session records can name take
    // at most a page of the queue, its spare half included.
    const _: () = assert!(core::mem::size_of::<Reap<Back, 1>>() * 63 * 2 <= 4096);

    /// The process's reaper thread, shared by the threads that hand ends over.
    #[derive(Clone)]
    pub struct Ends
    {
        reaper: Arc<cap_reaper::Reaper<Back, Infallible, 1>>,
        tally: Tally,
    }

    /// Give back what a capability that is gone held.
    fn give(tally: &Tally, back: Back)
    {
        if let Some(region) = back.region()
        {
            release_region(region);
        }
        tally.give(back.charge());
    }

    /// Start the reaper thread, named `name`, for the process's life, which
    /// gives what it ends back to `tally`.
    ///
    /// # Errors
    /// The thread cannot be started.
    pub fn start(name: &str, tally: Tally) -> io::Result<Ends>
    {
        let counted = tally.clone();
        let reaper = cap_reaper::Reaper::start(name, move |back: Back, _| {
            give(&counted, back);
            None
        })?;
        Ok(Ends { reaper, tally })
    }

    impl EndCaps for Ends
    {
        fn tally(&self) -> &Tally
        {
            &self.tally
        }

        fn promise(&self) -> bool
        {
            self.reaper.promise()
        }

        fn withdraw(&self)
        {
            self.reaper.withdraw();
        }

        fn begin(&self, cap: u64, back: Back)
        {
            if let Some((back, _)) = self.reaper.begin(Reap::new(back, [(cap, End::Revoke)]))
            {
                give(&self.tally, back);
            }
        }

        fn hand(&self, cap: u64, back: Back)
        {
            self.reaper.hand(Reap::new(back, [(cap, End::Revoke)]));
        }
    }
}
