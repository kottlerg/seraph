// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/process-table/src/threads.rs

//! The threads a process registers with procmgr (`REGISTER_THREAD`), and the
//! crash badges that tell its threads' faults apart on the crash endpoint.
//!
//! Each thread the runtime spawns registers a Thread cap of its own; procmgr
//! keeps it in the process's [`ThreadRegistry`] until the thread exits, the
//! runtime revokes the cap when it reclaims the thread, or the process is torn
//! down. A thread whose cap an attach handed out is *lent*: a debugger may have
//! derived any number of copies below it, so when it has exited it is *retired*,
//! no longer listed but still held and counted, until a revoke has ended them
//! (`crate::retire`). A thread whose exception class is bound under its sender's process
//! badge or under any crash badge (`ProcessEntry::is_crash_binding`), as one that
//! copied its spawner's bindings is, is rebound under a fresh crash badge
//! ([`CrashBadges`]), so the badge of a fault message names the faulting
//! thread. Each thread keeps the [`Origin`] its binding showed at the
//! registration, which decides what a restore may bind it back to.
//! Past [`REGISTERED_THREADS_FREE`] the process pays for what procmgr holds for its
//! threads, a page on its account for every [`REGISTERED_THREADS_PER_PAGE`], so no process
//! draws more than a fixed amount of procmgr's own memory for them.
//! The registry holds slot indices only; procmgr reads each slot's liveness
//! and passes the answer in, so this module is host-tested
//! (`services/procmgr/docs/ipc-interface.md` § `REGISTER_THREAD`).

extern crate alloc;

use alloc::vec::Vec;

use ipc::badge::{Badge, IDENTITY_MASK, Rights};
use ipc::procmgr_errors;
use ipc::procmgr_labels::{
    DEBUGGER_BINDING, REGISTERED_THREADS_FREE, REGISTERED_THREADS_MAX, REGISTERED_THREADS_PER_PAGE,
    THREAD_CRASH_BINDING,
};

use crate::Headroom;

/// Registered threads below which a registration sweeps only when the pages
/// the process paid for cover no more: the first sweep comes at this many at
/// the latest, and later ones at twice what the last sweep kept, at least this
/// many, or at the bound when that lies past it ([`ThreadRegistry::needs_sweep`]).
const FIRST_SWEEP_AT: usize = 64;

/// One registered thread.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegisteredThread
{
    /// Slot in procmgr's `CSpace` of the thread's cap, with `OBSERVE`,
    /// `CONTROL`, and `UPCALL`.
    pub cap: u64,
    /// The badge procmgr bound the thread's exception class to the crash
    /// endpoint with; `0` when procmgr did not bind it (a debugger's binding,
    /// or no binding, was there).
    pub crash_badge: u64,
    /// The thread's [`Origin`], packed: `0` for [`Origin::Own`],
    /// [`UNKNOWN_OWNER`] for [`Origin::Unknown`], and the other process's
    /// badge for [`Origin::Owner`], which no process badge confuses with
    /// either (`crate::badge_is_acceptable` refuses both); with it the marks
    /// [`LENT`] and [`RETIRED`], in bits no process badge has.
    owner: u64,
}

/// Whose thread a registration took, as its exception-class binding showed
/// at the registration (`ProcessTable::origin_of`), and so what a restore may
/// bind it back to (`ProcessTable::restore_action`). procmgr has no kernel
/// query for the address space a thread runs in, so the binding is all it
/// reads (`services/procmgr/docs/ipc-interface.md` § `REGISTER_THREAD`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin
{
    /// The sender's own, as far as procmgr can tell: bound under its process
    /// badge, a debugger's badge, a crash badge no live registry lists, or a
    /// crash badge its own registry lists on a thread recorded as its own.
    /// A restore binds it back to the crash endpoint under a crash badge of
    /// the sender's.
    Own,
    /// Left under another live process's badge, the one it carries, which
    /// procmgr never rebinds at a registration. A restore never binds it to
    /// the crash endpoint: procmgr reads the binding's badge alone, and any
    /// process can bind a thread of its own under that value on an endpoint
    /// of its own.
    Owner(u64),
    /// Any other: a crash badge another registry lists, or the sender's
    /// registry lists on a thread not recorded as its own, another handler's
    /// badge, or no binding. A restore never binds it to the crash endpoint.
    Unknown,
}

/// The packed owner of an [`Origin::Unknown`] thread: past the identity
/// field, whose values alone are process badges.
const UNKNOWN_OWNER: u64 = 1 << 61;
/// The mark of a thread whose cap an attach handed out.
const LENT: u64 = 1 << 62;
/// The mark of a lent thread that has exited.
const RETIRED: u64 = 1 << 63;
const _: () = assert!(UNKNOWN_OWNER > IDENTITY_MASK);

impl RegisteredThread
{
    /// A registered thread with its cap, its crash badge (`0` with none), and
    /// its origin.
    #[must_use]
    pub const fn new(cap: u64, crash_badge: u64, origin: Origin) -> Self
    {
        let owner = match origin
        {
            Origin::Own => 0,
            Origin::Owner(badge) => badge,
            Origin::Unknown => UNKNOWN_OWNER,
        };
        Self {
            cap,
            crash_badge,
            owner,
        }
    }

    /// Whose thread the registration took.
    #[must_use]
    pub const fn origin(&self) -> Origin
    {
        match self.owner & !(LENT | RETIRED)
        {
            0 => Origin::Own,
            UNKNOWN_OWNER => Origin::Unknown,
            badge => Origin::Owner(badge),
        }
    }

    /// Whether an attach handed the thread's cap out, so copies whose number
    /// procmgr does not choose may lie below it.
    #[must_use]
    pub const fn is_lent(&self) -> bool
    {
        self.owner & LENT != 0
    }

    /// Whether the thread was lent and has exited: no attach lists it, and it
    /// is held until its copies have ended.
    #[must_use]
    pub const fn is_retired(&self) -> bool
    {
        self.owner & RETIRED != 0
    }
}

/// Why [`ThreadRegistry::reserve`] refused a registration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegisterRefusal
{
    /// The process holds [`REGISTERED_THREADS_MAX`] threads (`THREAD_LIMIT`).
    Limit,
    /// The heap cannot grow the registry (`OUT_OF_MEMORY`).
    OutOfMemory,
    /// The registry holds all its pages cover, and none was asked for yet:
    /// procmgr asks the process's account for one and repeats the
    /// registration with the answer. Nothing changed.
    Unpaid,
    /// The registry holds all its pages cover, and the process's account
    /// refused one more, with this procmgr code (`crate::memmgr_refusal`).
    Account(u64),
}

impl RegisterRefusal
{
    /// The reply code of the refusal; `None` for [`Self::Unpaid`], which is
    /// answered with a page instead.
    #[must_use]
    pub const fn code(self) -> Option<u64>
    {
        match self
        {
            Self::Limit => Some(procmgr_errors::THREAD_LIMIT),
            Self::OutOfMemory => Some(procmgr_errors::OUT_OF_MEMORY),
            Self::Unpaid => None,
            Self::Account(code) => Some(code),
        }
    }
}

/// What the registering process's account answered for a page that covers more
/// of its threads ([`REGISTERED_THREADS_PER_PAGE`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageOffer
{
    /// None was asked for.
    Unasked,
    /// The account granted a page, whose cap this slot holds. A registration
    /// that uses it leaves [`Self::Unasked`]; one still here after the
    /// registration goes back to the account.
    Page(u64),
    /// The account refused, with this procmgr code.
    Refused(u64),
}

/// The threads one process registered: those listed, in registration order, the
/// order `ATTACH_PROCESS` lists them in after the main thread, then the retired
/// ones. The bound, the room the pages cover and the sweeps count both, so what
/// procmgr holds for a process is what the process is counted for.
#[derive(Debug)]
pub struct ThreadRegistry
{
    /// Every retired thread lies behind every listed one ([`Self::sweep`],
    /// [`Self::push`]).
    threads: Vec<RegisteredThread>,
    /// Slots in procmgr's `CSpace` of the pages the process paid for, each
    /// covering [`REGISTERED_THREADS_PER_PAGE`] threads past [`REGISTERED_THREADS_FREE`]. procmgr
    /// keeps the cap of each until the process ends, and maps none: memmgr
    /// charges a page to the process while a cap names it, even one the
    /// process releases by its region id.
    pages: Vec<u64>,
    /// The count at which the next registration sweeps out the threads that
    /// are gone, when its pages cover that many.
    sweep_at: usize,
    /// Registrations, accepted or refused, since the last sweep: a sweep
    /// waits for at least half as many as the threads it reads.
    requests: usize,
}

impl Default for ThreadRegistry
{
    fn default() -> Self
    {
        Self::new()
    }
}

impl ThreadRegistry
{
    /// An empty registry; it allocates nothing until the first registration.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            threads: Vec::new(),
            pages: Vec::new(),
            sweep_at: FIRST_SWEEP_AT,
            requests: 0,
        }
    }

    /// Number of listed threads: gone ones not yet swept included, retired ones
    /// not.
    #[must_use]
    pub fn len(&self) -> usize
    {
        self.threads.partition_point(|t| !t.is_retired())
    }

    /// Whether no thread is listed.
    #[must_use]
    pub fn is_empty(&self) -> bool
    {
        self.len() == 0
    }

    /// The listed thread at `index`.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<RegisteredThread>
    {
        self.threads.get(index).copied().filter(|t| !t.is_retired())
    }

    /// Mark the listed thread at `index` lent, and return its cap for the
    /// derive of a copy to hand out. A derive that then fails leaves a mark
    /// nothing needs, which costs one revoke.
    pub fn lend(&mut self, index: usize) -> Option<u64>
    {
        let thread = self.threads.get_mut(index).filter(|t| !t.is_retired())?;
        thread.owner |= LENT;
        Some(thread.cap)
    }

    /// The cap of a retired thread; `None` with none.
    #[must_use]
    pub fn next_retired(&self) -> Option<u64>
    {
        self.threads
            .last()
            .filter(|t| t.is_retired())
            .map(|t| t.cap)
    }

    /// The cap of a lent thread, retired or not; `None` with none.
    #[must_use]
    pub fn next_lent(&self) -> Option<u64>
    {
        self.threads
            .iter()
            .rev()
            .find(|t| t.is_lent())
            .map(|t| t.cap)
    }

    /// Take the thread of the cap `cap` out, for its caller to delete; `None`
    /// when it is not held any more.
    pub fn take(&mut self, cap: u64) -> Option<RegisteredThread>
    {
        let at = self.threads.iter().rposition(|t| t.cap == cap)?;
        Some(self.threads.remove(at))
    }

    /// Take every thread that was never lent out, handing each to `dropped`.
    pub fn take_unlent(&mut self, mut dropped: impl FnMut(RegisteredThread))
    {
        self.threads.retain(|t| {
            if !t.is_lent()
            {
                dropped(*t);
            }
            t.is_lent()
        });
    }

    /// Whether the next registration sweeps first: the registry reached the
    /// count its last sweep set, all that its pages cover, or the bound,
    /// whichever is least, and at least half as many registrations as it holds
    /// came since the last sweep. The second always holds at the count, since
    /// the registry doubled from what that sweep kept; at the bound, and where
    /// the next thread needs a page, it spaces the sweeps. The requests between
    /// two sweeps therefore number at least half the threads a sweep reads, so
    /// the sweeps cost at most two thread-state reads per request on average.
    ///
    /// Threads that are gone hold the bound, or the room the pages cover, for at
    /// most half as many requests as the registry holds. A process whose last
    /// sweep kept no more than half of what its pages cover is asked for no
    /// page until another sweep ran.
    #[must_use]
    pub fn needs_sweep(&self) -> bool
    {
        let len = self.threads.len();
        let full = self.paid_for().min(REGISTERED_THREADS_MAX);
        len >= self.sweep_at.min(full) && self.requests >= len / 2
    }

    /// Take every listed thread `is_live` reports gone off the list, keep the
    /// order of the rest, and set the next sweep at twice what is held, at least
    /// [`FIRST_SWEEP_AT`]. One never lent is dropped and handed to `dropped`,
    /// whose cap procmgr then deletes; a lent one is retired. Returns whether
    /// one was.
    pub fn sweep(
        &mut self,
        mut is_live: impl FnMut(&RegisteredThread) -> bool,
        mut dropped: impl FnMut(RegisteredThread),
    ) -> bool
    {
        let mut retired = false;
        self.threads.retain_mut(|t| {
            if t.is_retired() || is_live(t)
            {
                return true;
            }
            if t.is_lent()
            {
                t.owner |= RETIRED;
                retired = true;
                return true;
            }
            dropped(*t);
            false
        });
        if retired
        {
            // Each listed thread moves forward over retired ones alone, so the
            // listed keep their order.
            let mut listed = 0;
            for at in 0..self.threads.len()
            {
                if self.threads.get(at).is_some_and(|t| !t.is_retired())
                {
                    self.threads.swap(listed, at);
                    listed = listed.saturating_add(1);
                }
            }
        }
        self.sweep_at = self.threads.len().saturating_mul(2).max(FIRST_SWEEP_AT);
        self.requests = 0;
        retired
    }

    /// Threads the registry may hold with the pages the process paid for.
    fn paid_for(&self) -> usize
    {
        self.pages
            .len()
            .saturating_mul(REGISTERED_THREADS_PER_PAGE)
            .saturating_add(REGISTERED_THREADS_FREE)
    }

    /// Make room for one more thread, with no page asked for and procmgr's own
    /// `CSpace` above its headroom: [`Self::reserve_within`].
    ///
    /// # Errors
    /// As [`Self::reserve_within`].
    pub fn reserve(&mut self) -> Result<(), RegisterRefusal>
    {
        self.reserve_within(Headroom::Held, &mut PageOffer::Unasked)
    }

    /// Make room for one more thread, counting the request toward the next
    /// sweep ([`Self::needs_sweep`]) whether or not it is refused, apart from
    /// one answered [`RegisterRefusal::Unpaid`], which is repeated with
    /// `offer`.
    ///
    /// A registration served while procmgr's own `CSpace` is short
    /// ([`Headroom::Short`]) is refused as for the heap after the bound's
    /// check, since the registry would keep its Thread cap. A page in `offer`
    /// is taken only when the registry holds all its pages cover: another of
    /// the process's threads can have paid for one meanwhile.
    ///
    /// # Errors
    /// [`RegisterRefusal::Limit`] at [`REGISTERED_THREADS_MAX`];
    /// [`RegisterRefusal::OutOfMemory`] below it under [`Headroom::Short`], or
    /// when the heap cannot grow the registry; [`RegisterRefusal::Unpaid`]
    /// when it holds all its pages cover and `offer` is
    /// [`PageOffer::Unasked`], and [`RegisterRefusal::Account`] when it is
    /// [`PageOffer::Refused`].
    pub fn reserve_within(
        &mut self,
        headroom: Headroom,
        offer: &mut PageOffer,
    ) -> Result<(), RegisterRefusal>
    {
        let unpaid = self.threads.len() >= self.paid_for();
        let refusal = if self.threads.len() >= REGISTERED_THREADS_MAX
        {
            Some(RegisterRefusal::Limit)
        }
        else if headroom == Headroom::Short
        {
            Some(RegisterRefusal::OutOfMemory)
        }
        else if unpaid
        {
            match *offer
            {
                PageOffer::Unasked => return Err(RegisterRefusal::Unpaid),
                PageOffer::Refused(code) => Some(RegisterRefusal::Account(code)),
                PageOffer::Page(_) => None,
            }
        }
        else
        {
            None
        };
        self.requests = self.requests.saturating_add(1);
        if let Some(refusal) = refusal
        {
            return Err(refusal);
        }
        self.threads
            .try_reserve(1)
            .map_err(|_| RegisterRefusal::OutOfMemory)?;
        if unpaid && let PageOffer::Page(page) = *offer
        {
            self.pages
                .try_reserve(1)
                .map_err(|_| RegisterRefusal::OutOfMemory)?;
            self.pages.push(page);
            *offer = PageOffer::Unasked;
        }
        Ok(())
    }

    /// List `thread` last, after a successful [`Self::reserve`].
    pub fn push(&mut self, thread: RegisteredThread)
    {
        debug_assert!(self.threads.len() < REGISTERED_THREADS_MAX);
        self.threads.insert(self.len(), thread);
    }

    /// Every thread held, the listed ones and then the retired ones, for the
    /// teardown that releases them all.
    pub fn iter(&self) -> impl Iterator<Item = RegisteredThread> + '_
    {
        self.threads.iter().copied()
    }

    /// The caps of the pages the process paid for, which its teardown deletes.
    #[must_use]
    pub fn pages(&self) -> &[u64]
    {
        &self.pages
    }

    /// The listed threads, in registration order, for `DETACH_PROCESS` to bind
    /// each back to the crash endpoint and record its badge: a retired one has
    /// exited and faults no more.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut RegisteredThread>
    {
        self.threads.iter_mut().take_while(|t| !t.is_retired())
    }

    /// The index of the listed thread bound under `crash_badge`.
    #[must_use]
    pub fn position_of_crash_badge(&self, crash_badge: u64) -> Option<usize>
    {
        if crash_badge == 0
        {
            return None;
        }
        self.threads
            .iter()
            .position(|t| t.crash_badge == crash_badge && !t.is_retired())
    }

    /// procmgr's cap of the listed thread bound under `crash_badge`.
    #[must_use]
    pub fn cap_of_crash_badge(&self, crash_badge: u64) -> Option<u64>
    {
        self.position_of_crash_badge(crash_badge)
            .and_then(|i| self.threads.get(i))
            .map(|t| t.cap)
    }
}

/// Mints thread crash badges: badges of kind
/// `ipc::procmgr_labels::THREAD_CRASH_BINDING` with no rights over a count,
/// from 1, that wraps only past the identity field (2^48 - 1 badges), so no
/// two threads share one. A process badge is of kind 0, so a crash badge never
/// equals one, and `ATTACH_PROCESS` tells the two apart by the kind. The
/// badge reaches only the crash endpoint's receiver, through the fault
/// messages of the thread it is bound to, and grants nothing; a count is
/// enough, and procmgr draws no entropy for it.
#[derive(Debug, Default)]
pub struct CrashBadges
{
    next: u64,
}

impl CrashBadges
{
    /// A minter whose first badge is over count 1.
    #[must_use]
    pub const fn new() -> Self
    {
        Self { next: 0 }
    }

    /// The next crash badge.
    pub fn mint(&mut self) -> u64
    {
        self.next = self.next.wrapping_add(1) & IDENTITY_MASK;
        if self.next == 0
        {
            self.next = 1;
        }
        Badge::with_identity_bits(THREAD_CRASH_BINDING, Rights::NONE, self.next).raw()
    }
}

/// Whether `badge` is a thread crash badge, of kind
/// `ipc::procmgr_labels::THREAD_CRASH_BINDING`, rather than a process badge.
#[must_use]
pub fn is_crash_badge(badge: u64) -> bool
{
    Badge::from_raw(badge).kind() == THREAD_CRASH_BINDING
}

/// Whether a binding under `badge` is a debugger's: the badge is of kind
/// `ipc::procmgr_labels::DEBUGGER_BINDING`, which neither a crash badge nor
/// a process badge is.
#[must_use]
pub fn is_debugger_badge(badge: u64) -> bool
{
    Badge::from_raw(badge).kind() == DEBUGGER_BINDING
}

#[cfg(test)]
mod tests
{
    use super::*;

    fn thread(cap: u64, crash_badge: u64) -> RegisteredThread
    {
        RegisteredThread::new(cap, crash_badge, Origin::Own)
    }

    /// A registration of a process whose account grants every page asked for.
    fn reserve_paid(reg: &mut ThreadRegistry) -> Result<(), RegisterRefusal>
    {
        reg.reserve_within(Headroom::Held, &mut PageOffer::Page(1))
    }

    // Defect caught: a process makes procmgr hold threads past the free ones
    // at procmgr's own expense, or pays for a page it does not need.
    #[test]
    fn a_process_pays_a_page_for_every_batch_past_the_free_threads()
    {
        let mut reg = ThreadRegistry::new();
        for i in 0..REGISTERED_THREADS_MAX
        {
            let mut asked = PageOffer::Unasked;
            let due = i >= REGISTERED_THREADS_FREE
                && (i - REGISTERED_THREADS_FREE).is_multiple_of(REGISTERED_THREADS_PER_PAGE);
            if due
            {
                assert_eq!(
                    reg.reserve_within(Headroom::Held, &mut asked),
                    Err(RegisterRefusal::Unpaid)
                );
                asked = PageOffer::Page(1000 + i as u64);
            }
            assert_eq!(reg.reserve_within(Headroom::Held, &mut asked), Ok(()));
            assert_eq!(asked, PageOffer::Unasked);
            reg.push(thread(i as u64 + 1, 0));
        }
        let pages = (REGISTERED_THREADS_MAX - REGISTERED_THREADS_FREE)
            .div_ceil(REGISTERED_THREADS_PER_PAGE);
        // The pages outlive the threads of a declaration, and go at the end.
        let mut taken = 0;
        reg.take_unlent(|_| taken += 1);
        assert_eq!((taken, reg.len()), (REGISTERED_THREADS_MAX, 0));
        assert_eq!(reg.pages().len(), pages);
    }

    /// Serve one registration of `cap` as procmgr does, with the threads
    /// `is_live` reports gone swept when a sweep is due, and an account that
    /// refuses every page.
    fn register_refused(
        reg: &mut ThreadRegistry,
        cap: u64,
        is_live: impl Fn(u64) -> bool,
    ) -> Result<(), RegisterRefusal>
    {
        if reg.needs_sweep()
        {
            reg.sweep(|t| is_live(t.cap), |_| {});
        }
        reg.reserve_within(
            Headroom::Held,
            &mut PageOffer::Refused(procmgr_errors::LIMIT),
        )?;
        reg.push(thread(cap, 0));
        Ok(())
    }

    // Defect caught: a process is charged a page, or refused one at its
    // budget's max, for entries of threads that have exited.
    #[test]
    fn threads_that_are_gone_cost_their_process_no_page()
    {
        // Half of the free threads live at a time, however many come and go.
        let live = REGISTERED_THREADS_FREE as u64 / 2;
        let mut reg = ThreadRegistry::new();
        for cap in 1..=1000
        {
            assert_eq!(
                register_refused(&mut reg, cap, |c| c + live >= cap),
                Ok(()),
                "thread {cap}"
            );
        }
        // The same past the free threads, with one page paid for.
        let covered = REGISTERED_THREADS_FREE + REGISTERED_THREADS_PER_PAGE;
        let live = covered as u64 / 2;
        let mut reg = ThreadRegistry::new();
        reg.pages.push(1);
        for cap in 1..=1000
        {
            assert_eq!(
                register_refused(&mut reg, cap, |c| c + live >= cap),
                Ok(()),
                "thread {cap}"
            );
        }
        assert_eq!(reg.pages(), [1]);
    }

    // Defect caught: threads a sweep kept, and that exit after it, hold the
    // paid room for good once the account refuses a page.
    #[test]
    fn threads_gone_after_a_sweep_hold_the_paid_room_for_half_as_many_requests()
    {
        const FREE: u64 = REGISTERED_THREADS_FREE as u64;
        let mut reg = ThreadRegistry::new();
        for cap in 1..=FREE
        {
            assert_eq!(register_refused(&mut reg, cap, |_| true), Ok(()));
        }
        // The sweep finds all of them live; then every one exits.
        let refused = Err(RegisterRefusal::Account(procmgr_errors::LIMIT));
        assert_eq!(register_refused(&mut reg, 100, |_| true), refused);
        for _ in 1..FREE / 2
        {
            assert!(!reg.needs_sweep());
            assert_eq!(register_refused(&mut reg, 100, |c| c > FREE), refused);
        }
        assert_eq!(register_refused(&mut reg, 100, |c| c > FREE), Ok(()));
        assert_eq!(reg.len(), 1);
    }

    /// An empty registry whose process paid for the pages of every thread up
    /// to the bound, so the pages set no sweep.
    fn all_paid() -> ThreadRegistry
    {
        let mut reg = ThreadRegistry::new();
        reg.pages = (0..REGISTERED_THREADS_MAX.div_ceil(REGISTERED_THREADS_PER_PAGE) as u64)
            .map(|i| i + 1)
            .collect();
        reg
    }

    // Defect caught: a refused page admits the thread, or a page the registry
    // did not use is lost to the process.
    #[test]
    fn a_registration_no_page_covers_is_refused_with_the_accounts_code()
    {
        let mut reg = ThreadRegistry::new();
        for i in 0..REGISTERED_THREADS_FREE as u64
        {
            // A page offered to a registry that needs none stays offered.
            let mut offer = PageOffer::Page(9);
            assert_eq!(reg.reserve_within(Headroom::Held, &mut offer), Ok(()));
            assert_eq!(offer, PageOffer::Page(9));
            reg.push(thread(i + 1, 0));
        }
        let mut refused = PageOffer::Refused(procmgr_errors::LIMIT);
        assert_eq!(
            reg.reserve_within(Headroom::Held, &mut refused),
            Err(RegisterRefusal::Account(procmgr_errors::LIMIT))
        );
        // Short of headroom no page is asked for, and an offered one stays.
        let mut offer = PageOffer::Page(9);
        assert_eq!(
            reg.reserve_within(Headroom::Short, &mut offer),
            Err(RegisterRefusal::OutOfMemory)
        );
        assert_eq!(offer, PageOffer::Page(9));
        // A sweep that drops a thread makes room without a page.
        reg.sweep(|t| t.cap != 1, |_| {});
        assert_eq!(reg.reserve_within(Headroom::Held, &mut refused), Ok(()));
    }

    // Defect caught: a refusal sent under the wrong code, or an unpaid
    // registration answered to its sender instead of repeated.
    #[test]
    fn each_refusal_has_its_code_and_an_unpaid_one_none()
    {
        assert_eq!(
            RegisterRefusal::Limit.code(),
            Some(procmgr_errors::THREAD_LIMIT)
        );
        assert_eq!(
            RegisterRefusal::OutOfMemory.code(),
            Some(procmgr_errors::OUT_OF_MEMORY)
        );
        assert_eq!(RegisterRefusal::Account(7).code(), Some(7));
        assert_eq!(RegisterRefusal::Unpaid.code(), None);
    }

    // Defect caught: a sweep due is put off by each registration that has to
    // ask for a page, which counts once for its two passes.
    #[test]
    fn a_registration_asked_for_a_page_counts_once_toward_the_next_sweep()
    {
        let mut reg = ThreadRegistry::new();
        for i in 0..REGISTERED_THREADS_FREE as u64
        {
            reg.reserve().unwrap();
            reg.push(thread(i + 1, 0));
        }
        let before = reg.requests;
        assert_eq!(reg.reserve(), Err(RegisterRefusal::Unpaid));
        assert_eq!(reg.requests, before);
        assert_eq!(reserve_paid(&mut reg), Ok(()));
        assert_eq!(reg.requests, before + 1);
    }

    #[test]
    fn an_origin_survives_its_packing()
    {
        for origin in [
            Origin::Own,
            Origin::Unknown,
            Origin::Owner(0x51),
            Origin::Owner(IDENTITY_MASK),
        ]
        {
            assert_eq!(RegisteredThread::new(5, 0, origin).origin(), origin);
            // The marks leave it as it is.
            let mut reg = ThreadRegistry::new();
            reg.reserve().unwrap();
            reg.push(RegisteredThread::new(5, 0, origin));
            assert_eq!(reg.lend(0), Some(5));
            assert!(reg.sweep(|_| false, |_| {}));
            assert_eq!(reg.take(5).map(|t| t.origin()), Some(origin));
        }
    }

    #[test]
    fn a_registration_short_of_headroom_is_refused_after_the_bound()
    {
        let mut reg = ThreadRegistry::new();
        assert_eq!(
            reg.reserve_within(Headroom::Short, &mut PageOffer::Unasked),
            Err(RegisterRefusal::OutOfMemory)
        );
        assert_eq!(reg.len(), 0);
        for i in 0..REGISTERED_THREADS_MAX as u64
        {
            assert_eq!(reserve_paid(&mut reg), Ok(()));
            reg.push(thread(i + 1, 0));
        }
        // At the bound the bound's refusal comes first.
        assert_eq!(
            reg.reserve_within(Headroom::Short, &mut PageOffer::Unasked),
            Err(RegisterRefusal::Limit)
        );
    }

    #[test]
    fn a_registration_at_the_bound_is_refused()
    {
        let mut reg = ThreadRegistry::new();
        for i in 0..REGISTERED_THREADS_MAX as u64
        {
            assert_eq!(reserve_paid(&mut reg), Ok(()));
            reg.push(thread(i + 1, 0));
        }
        assert_eq!(reserve_paid(&mut reg), Err(RegisterRefusal::Limit));
        assert_eq!(reg.len(), REGISTERED_THREADS_MAX);
        // A sweep that finds a thread gone makes room again.
        reg.sweep(|t| t.cap != 1, |_| {});
        assert_eq!(reserve_paid(&mut reg), Ok(()));
    }

    #[test]
    fn at_the_bound_a_sweep_waits_for_half_a_registry_of_requests()
    {
        let mut reg = all_paid();
        for i in 0..REGISTERED_THREADS_MAX as u64
        {
            if reg.needs_sweep()
            {
                reg.sweep(|_| true, |_| {});
            }
            reserve_paid(&mut reg).unwrap();
            reg.push(thread(i + 1, 0));
        }
        // Every thread live: the sweep at the bound keeps them all, and the
        // next one waits for half a registry's worth of requests.
        assert!(reg.needs_sweep());
        reg.sweep(|_| true, |_| {});
        for _ in 0..REGISTERED_THREADS_MAX / 2
        {
            assert!(!reg.needs_sweep());
            assert_eq!(reserve_paid(&mut reg), Err(RegisterRefusal::Limit));
        }
        assert!(reg.needs_sweep());
    }

    #[test]
    fn threads_gone_after_a_large_sweep_hold_the_bound_for_half_a_registry_at_most()
    {
        // A sweep that keeps more than half the bound sets its next count
        // past the bound; the bound itself then becomes the sweep point.
        const NEW: u64 = 1 << 32;
        let kept = REGISTERED_THREADS_MAX / 2 + 100;
        let mut reg = ThreadRegistry::new();
        for i in 0..kept as u64
        {
            reserve_paid(&mut reg).unwrap();
            reg.push(thread(i + 1, 0));
        }
        reg.sweep(|_| true, |_| {});
        // Every one of those threads exits, and new ones keep registering.
        let mut refusals = 0;
        let mut swept_dead = false;
        for i in 0..2 * REGISTERED_THREADS_MAX as u64
        {
            if reg.needs_sweep()
            {
                reg.sweep(|t| t.cap >= NEW, |_| swept_dead = true);
            }
            match reserve_paid(&mut reg)
            {
                Ok(()) => reg.push(thread(NEW + i, 0)),
                Err(_) => refusals += 1,
            }
            if swept_dead
            {
                break;
            }
        }
        assert!(swept_dead, "the dead threads were never swept out");
        assert!(refusals <= REGISTERED_THREADS_MAX / 2);
        assert!(reg.len() < REGISTERED_THREADS_MAX);
        assert_eq!(reserve_paid(&mut reg), Ok(()));
    }

    #[test]
    fn a_registration_sweeps_only_once_the_registry_doubles()
    {
        let mut reg = all_paid();
        for i in 0..FIRST_SWEEP_AT as u64
        {
            assert!(!reg.needs_sweep());
            reserve_paid(&mut reg).unwrap();
            reg.push(thread(i + 1, 0));
        }
        assert!(reg.needs_sweep());
        // Ten of the 64 stay live: the next sweep waits for the floor again.
        reg.sweep(|t| t.cap <= 10, |_| {});
        assert_eq!(reg.len(), 10);
        assert!(!reg.needs_sweep());
        // All 64 stay live: the next sweep waits for twice as many.
        let mut reg = all_paid();
        for i in 0..FIRST_SWEEP_AT as u64
        {
            reserve_paid(&mut reg).unwrap();
            reg.push(thread(i + 1, 0));
        }
        reg.sweep(|_| true, |_| {});
        for i in 0..FIRST_SWEEP_AT as u64
        {
            assert!(!reg.needs_sweep());
            reserve_paid(&mut reg).unwrap();
            reg.push(thread(100 + i, 0));
        }
        assert!(reg.needs_sweep());
    }

    #[test]
    fn a_sweep_hands_over_the_gone_threads_and_keeps_the_order_of_the_rest()
    {
        let mut reg = ThreadRegistry::new();
        for cap in [5, 6, 7, 8]
        {
            reserve_paid(&mut reg).unwrap();
            reg.push(thread(cap, 0));
        }
        let mut gone = Vec::new();
        reg.sweep(|t| t.cap % 2 == 0, |t| gone.push(t.cap));
        assert_eq!(gone, [5, 7]);
        assert_eq!(reg.get(0).map(|t| t.cap), Some(6));
        assert_eq!(reg.get(1).map(|t| t.cap), Some(8));
        assert_eq!(reg.get(2), None);
    }

    /// The crash badge over `count`.
    fn crash(count: u64) -> u64
    {
        Badge::with_identity_bits(THREAD_CRASH_BINDING, Rights::NONE, count).raw()
    }

    #[test]
    fn a_crash_badge_names_the_thread_bound_under_it_and_zero_names_none()
    {
        let mut reg = ThreadRegistry::new();
        for (cap, badge) in [(5, 0), (6, crash(9)), (7, crash(4))]
        {
            reserve_paid(&mut reg).unwrap();
            reg.push(thread(cap, badge));
        }
        assert_eq!(reg.position_of_crash_badge(crash(4)), Some(2));
        assert_eq!(reg.position_of_crash_badge(crash(9)), Some(1));
        assert_eq!(reg.position_of_crash_badge(0), None);
        assert_eq!(reg.position_of_crash_badge(crash(5)), None);
        assert_eq!(reg.cap_of_crash_badge(crash(4)), Some(7));
        assert_eq!(reg.cap_of_crash_badge(0), None);
    }

    /// The caps `reg` lists, in their order.
    fn listed(reg: &ThreadRegistry) -> Vec<u64>
    {
        (0..reg.len()).map(|i| reg.get(i).unwrap().cap).collect()
    }

    // Defect caught: a lent thread's cap deleted by a sweep above the copies a
    // debugger made, one never lent kept for a revoke nothing calls for, or an
    // exited thread listed, bound back, found by its crash badge or lent again.
    #[test]
    fn a_sweep_retires_the_lent_threads_that_are_gone_and_lists_none_of_them()
    {
        let mut reg = ThreadRegistry::new();
        for cap in 1..=6
        {
            reserve_paid(&mut reg).unwrap();
            reg.push(thread(cap, crash(cap)));
        }
        for index in [0, 2, 3]
        {
            assert_eq!(reg.lend(index), Some(index as u64 + 1));
        }
        // 1 and 3 exit lent, 2 and 6 unlent; 4 is lent and runs on.
        let mut dropped = Vec::new();
        assert!(reg.sweep(|t| matches!(t.cap, 4 | 5), |t| dropped.push(t.cap)));
        assert_eq!(dropped, [2, 6]);
        assert_eq!(listed(&reg), [4, 5]);
        assert_eq!(reg.get(2), None);
        assert_eq!(reg.lend(2), None);
        assert_eq!(reg.iter_mut().count(), 2);
        assert_eq!(reg.position_of_crash_badge(crash(1)), None);
        assert_eq!(reg.position_of_crash_badge(crash(4)), Some(0));
        // A thread registered now is listed after the others.
        reserve_paid(&mut reg).unwrap();
        reg.push(thread(7, 0));
        assert_eq!(listed(&reg), [4, 5, 7]);
        // The teardown finds them all; the revokes of the retired take each once.
        assert_eq!(reg.iter().count(), 5);
        let mut retired = Vec::new();
        while let Some(cap) = reg.next_retired()
        {
            assert_eq!(reg.take(cap).map(|t| t.cap), Some(cap));
            assert_eq!(reg.take(cap), None);
            retired.push(cap);
        }
        retired.sort_unstable();
        assert_eq!(retired, [1, 3]);
        assert_eq!(listed(&reg), [4, 5, 7]);
        // The one lent that runs keeps its mark and its origin.
        assert_eq!(reg.next_lent(), Some(4));
        assert_eq!(reg.get(0).map(|t| t.origin()), Some(Origin::Own));
    }

    // Defect caught: a process whose threads exit while a debugger grows a tree
    // below each makes procmgr hold any number of them, past its bound.
    #[test]
    fn retired_threads_count_against_the_bound_until_they_are_taken()
    {
        let mut reg = all_paid();
        for (index, cap) in (1..).enumerate().take(REGISTERED_THREADS_MAX)
        {
            reg.reserve().unwrap();
            reg.push(thread(cap, 0));
            reg.lend(index).unwrap();
        }
        assert!(reg.sweep(|_| false, |_| {}));
        assert_eq!(reg.len(), 0);
        assert_eq!(reg.reserve(), Err(RegisterRefusal::Limit));
        // A second sweep retires none anew.
        assert!(!reg.sweep(|_| false, |_| {}));
        let cap = reg.next_retired().unwrap();
        assert!(reg.take(cap).is_some());
        assert_eq!(reg.reserve(), Ok(()));
    }

    // Defect caught: a binding read by a bit position, so a crash badge or a
    // process badge whose identity sets that bit is taken for a debugger's.
    #[test]
    fn a_debugger_badge_is_of_its_kind_and_never_a_crash_badge()
    {
        let debugger =
            |identity| Badge::with_identity_bits(DEBUGGER_BINDING, Rights::NONE, identity);
        assert!(is_debugger_badge(debugger(1).raw()));
        assert!(is_debugger_badge(debugger(IDENTITY_MASK).raw()));
        assert!(!is_debugger_badge(1));
        assert!(!is_debugger_badge(0));
        assert!(!is_debugger_badge(IDENTITY_MASK));
        assert!(!is_crash_badge(debugger(1).raw()));
        // A crash badge over any count stays procmgr's.
        assert!(!is_debugger_badge(crash(IDENTITY_MASK)));
    }

    #[test]
    fn crash_badges_are_tagged_distinct_and_never_process_badges()
    {
        let mut badges = CrashBadges::new();
        let a = badges.mint();
        let b = badges.mint();
        assert_ne!(a, b);
        for badge in [a, b]
        {
            assert!(is_crash_badge(badge));
            assert!(!crate::badge_is_acceptable(
                badge,
                ipc::log_badges::LOG_BADGE_FIRST_CHILD,
                ipc::procmgr_labels::INIT_REAP_CORRELATOR,
            ));
        }
        // The count past the identity field restarts at one, never at zero.
        let mut wrapped = CrashBadges {
            next: IDENTITY_MASK,
        };
        assert_eq!(wrapped.mint(), crash(1));
    }
}
