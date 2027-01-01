// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/sched/wait_word.rs

//! The atomic word of a thread that says whether its wait is live.
//!
//! Every event that ends a wait does it by one exchange of this word, so one
//! event does, whatever locks the others hold. The word also says what still
//! names the thread for the wait: the queue it is linked in, and the server that
//! has it as its caller. The protocol, with the ordering of each access and the
//! rules that keep a claimant from ending a later wait of the thread, is
//! core/kernel/docs/wait-protocol.md.
//!
//! The word changes only through the operations below. It is zero for a thread
//! that waits for nothing and that nothing still names.

use crate::sync::atomic::AtomicU32;
use core::sync::atomic::Ordering::{AcqRel, Acquire, Relaxed, Release};

/// The wait is live: no event has ended it. Set only by the thread itself.
const LIVE: u32 = 1 << 0;

/// The event that ended the wait, or will, owes the thread a wake, and nobody
/// frees the thread before that. Set with [`LIVE`]; cleared by the wake.
const OWED: u32 = 1 << 1;

/// A queue of the object links the thread, or a CPU's slot holds its record.
const LINKED: u32 = 1 << 2;

/// Somebody is about to take the thread, whose wait is over, off its queue. An
/// event that meets it there leaves it, and the end of the object waits for it.
const LEAVING: u32 = 1 << 3;

/// A server has the thread as its caller, on its reply slot or in hand.
const BOUND: u32 = 1 << 4;

/// What names a thread for its wait.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Named
{
    /// Nothing: the wait was a sleep.
    Nowhere,
    /// A queue of an object, or a CPU's slot.
    InQueue,
    /// A server.
    ByServer,
}

/// Who ends a wait from outside the object it is at.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Ender
{
    /// The timer: it leaves a linked thread in its queue, which the thread
    /// leaves itself.
    Timer,
    /// Another thread, which wakes this one: it takes it off its queue, so the
    /// exchange marks a linked thread as leaving.
    Waker,
    /// Who ends the thread: no wake is owed, and the exchange marks a linked
    /// thread as leaving.
    Wakeless,
    /// The thread itself at its commit, or before it a change of its fault handler
    /// in its place: no wake is owed, and it leaves its queue when it goes on.
    Itself,
}

/// What an event at the object finds at a thread it has the queue's lock for.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Met
{
    /// The wait was live. The event has ended it and takes the thread off.
    Waiting,
    /// The wait is over, and the event takes the thread off.
    Over,
    /// The wait is over, and somebody else is about to take the thread off.
    Leaving,
}

/// What the word says still names the thread for its wait.
#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mark
{
    None,
    Linked,
    Leaving,
    Bound,
}

/// The wait word of one thread.
pub struct WaitWord(AtomicU32);

impl WaitWord
{
    /// The word of a thread that waits for nothing.
    #[inline]
    pub const fn new() -> Self
    {
        Self(AtomicU32::new(0))
    }

    // ── The thread begins a wait ─────────────────────────────────────────────

    /// Begin a wait at what `named` says, before anything names the thread for it.
    /// Relaxed: what then publishes a name of the thread is a release.
    pub fn arm(&self, named: Named)
    {
        debug_assert!(
            self.0.load(Relaxed) == 0,
            "WaitWord: a wait begins while an earlier one is named"
        );
        let named = match named
        {
            Named::Nowhere => 0,
            Named::InQueue => LINKED,
            Named::ByServer => BOUND,
        };
        self.0.store(LIVE | OWED | named, Relaxed);
    }

    /// Take back a wait that nothing names any more, and that no event has ended:
    /// the thread goes on instead of committing it.
    pub fn disarm(&self)
    {
        debug_assert!(self.is_live(), "WaitWord: a wait taken back was ended");
        self.0.store(0, Relaxed);
    }

    // ── An event ends the wait ───────────────────────────────────────────────

    /// End the wait of a linked thread, or find it over. The caller holds the lock
    /// of the queue, or the record in the CPU's slot; with any answer but
    /// [`Met::Leaving`] it takes the thread off before it lets go of that. With
    /// [`Met::Waiting`] it owes the thread a wake. With [`Met::Over`] it has marked
    /// the thread as leaving, so it says when it is off ([`Self::unlinked`]): the
    /// thread, which may run, goes on only then.
    pub fn meet(&self) -> Met
    {
        if self.end_linked()
        {
            Met::Waiting
        }
        else
        {
            self.meet_over()
        }
    }

    /// End the wait of a linked thread, as [`Self::meet`] does. When the wait is over
    /// it returns false and changes nothing.
    pub fn end_linked(&self) -> bool
    {
        self.0
            .compare_exchange(LIVE | OWED | LINKED, OWED, AcqRel, Relaxed)
            .is_ok()
    }

    /// [`Self::meet`] for a wait that is over.
    #[cold]
    #[inline(never)]
    fn meet_over(&self) -> Met
    {
        if self.leave()
        {
            Met::Over
        }
        else
        {
            Met::Leaving
        }
    }

    /// Move a caller from the send queue to the server that receives it. False
    /// when its wait is over. The caller of this holds the queue's lock and the
    /// thread's own.
    pub fn bind_linked(&self) -> bool
    {
        self.0
            .compare_exchange(LIVE | OWED | LINKED, LIVE | OWED | BOUND, AcqRel, Relaxed)
            .is_ok()
    }

    /// End the wait of the caller this server has in hand. When it returns true
    /// the server owes the caller a wake, and no longer has it. False when another
    /// event has ended the wait: the server then lets the caller go with
    /// [`Self::unbind`].
    pub fn end_bound(&self) -> bool
    {
        self.0
            .compare_exchange(LIVE | OWED | BOUND, OWED, AcqRel, Relaxed)
            .is_ok()
    }

    /// End the wait from outside its object, or return `None` when it is over.
    /// The timer holds the lock of its sleep list, any other the thread's own.
    pub fn end(&self, ender: Ender) -> Option<Named>
    {
        let mut seen = self.0.load(Relaxed);
        loop
        {
            if seen & LIVE == 0
            {
                return None;
            }
            let mut next = seen & !LIVE;
            if matches!(ender, Ender::Wakeless | Ender::Itself)
            {
                next &= !OWED;
            }
            if matches!(ender, Ender::Waker | Ender::Wakeless) && seen & LINKED != 0
            {
                next |= LEAVING;
            }
            match self.0.compare_exchange(seen, next, AcqRel, Relaxed)
            {
                Ok(_) if seen & LINKED != 0 => return Some(Named::InQueue),
                Ok(_) if seen & BOUND != 0 => return Some(Named::ByServer),
                Ok(_) => return Some(Named::Nowhere),
                Err(now) => seen = now,
            }
        }
    }

    // ── What still names the thread goes ─────────────────────────────────────

    /// Mark a thread whose wait is over as leaving its queue. When it returns true
    /// the caller takes the thread off, and nobody else does.
    pub fn leave(&self) -> bool
    {
        let mut seen = self.0.load(Relaxed);
        loop
        {
            debug_assert!(
                seen & (LIVE | LINKED) != LIVE | LINKED,
                "WaitWord: a thread that waits leaves its queue"
            );
            if seen & (LINKED | LEAVING) != LINKED
            {
                return false;
            }
            match self
                .0
                .compare_exchange(seen, seen | LEAVING, AcqRel, Relaxed)
            {
                Ok(_) => return true,
                Err(now) => seen = now,
            }
        }
    }

    /// The thread that was marked as leaving is off its queue: the last touch of
    /// the queue, and of the thread, by who marked it.
    pub fn unlinked(&self)
    {
        let seen = self.0.fetch_and(!(LINKED | LEAVING), Release);
        debug_assert!(
            seen & (LIVE | LINKED | LEAVING) == LINKED | LEAVING,
            "WaitWord: unlinked, but not leaving"
        );
    }

    /// The server has let go of the caller, whose wait is over: its last touch of
    /// it.
    pub fn unbind(&self)
    {
        let seen = self.0.fetch_and(!BOUND, Release);
        debug_assert!(
            seen & (LIVE | BOUND) == BOUND,
            "WaitWord: unbound, but not a caller whose wait is over"
        );
    }

    /// The event that ended the wait has done all it owes the thread. For a thread
    /// that can still run this is in the hold of its lock that lets it, for one
    /// that has ended it is the last touch of it.
    pub fn settle(&self)
    {
        // With the wake owed and no other mark, nobody else writes the word.
        if self.0.load(Relaxed) == OWED
        {
            self.0.store(0, Release);
            return;
        }
        let seen = self.0.fetch_and(!OWED, Release);
        debug_assert!(
            seen & (LIVE | OWED) == OWED,
            "WaitWord: settled, but no wake is owed"
        );
    }

    // ── Reads ────────────────────────────────────────────────────────────────

    /// Whether the wait is live.
    pub fn is_live(&self) -> bool
    {
        self.0.load(Relaxed) & LIVE != 0
    }

    /// Whether the thread waits and a queue still links it. A holder of the queue's
    /// lock that reads false finds the wait over or with a server; one that reads
    /// true knows that only an event from outside can end the wait in that hold.
    pub fn is_queued(&self) -> bool
    {
        self.0.load(Relaxed) & (LIVE | LINKED) == LIVE | LINKED
    }

    /// Whether the thread has a wake to come: its wait is live, or an event that
    /// ended it still owes the wake. Relaxed: the reader holds the thread's lock,
    /// which the wake takes.
    pub fn is_awaited(&self) -> bool
    {
        self.0.load(Relaxed) & OWED != 0
    }

    /// Whether the thread waits for nothing, and nothing names it for a wait that
    /// is over. Acquire: what the last touch of each of them follows is done.
    pub fn is_idle(&self) -> bool
    {
        self.0.load(Acquire) == 0
    }

    /// Whether an event has ended the wait and still owes the thread its wake.
    pub fn is_owed(&self) -> bool
    {
        self.0.load(Acquire) & (LIVE | OWED) == OWED
    }

    /// Whether a queue or a CPU's slot still names the thread.
    pub fn is_linked(&self) -> bool
    {
        self.0.load(Acquire) & LINKED != 0
    }

    /// Whether a server still has the thread as its caller.
    pub fn is_bound(&self) -> bool
    {
        self.0.load(Acquire) & BOUND != 0
    }

    /// The word a host test's model keeps as `raw`.
    #[cfg(test)]
    pub const fn of_raw(raw: u32) -> Self
    {
        Self(AtomicU32::new(raw))
    }

    /// What the word says, for the host tests, between the CPUs' steps: whether the
    /// wait is live, whether a wake is owed, and [`Mark`].
    #[cfg(test)]
    pub fn peek(&self) -> (bool, bool, Mark)
    {
        #[cfg(not(kani))]
        let word = self.0.peek();
        // A proof is built on core's atomics, which have no `peek`.
        #[cfg(kani)]
        let word = self.0.load(Relaxed);
        let mark = match word & !(LIVE | OWED)
        {
            0 => Mark::None,
            LINKED => Mark::Linked,
            BOUND => Mark::Bound,
            _ => Mark::Leaving,
        };
        (word & LIVE != 0, word & OWED != 0, mark)
    }

    /// The word.
    #[cfg(test)]
    pub fn raw(&self) -> u32
    {
        self.0.load(Relaxed)
    }

    /// What the word says of the wait, for the watchdog's dump.
    #[cfg(not(test))]
    pub fn phase_name(&self) -> &'static str
    {
        if self.is_live()
        {
            "live"
        }
        else if self.is_owed()
        {
            "over-wake-owed"
        }
        else
        {
            "over"
        }
    }
}

#[cfg(test)]
#[cfg(not(kani))]
mod tests
{
    use super::*;

    /// Every word a thread can have: a live wait is named in one way or in none,
    /// and a thread leaves only a queue.
    fn words() -> Vec<u32>
    {
        let mut words = vec![LIVE | OWED, LIVE | OWED | LINKED, LIVE | OWED | BOUND];
        for owed in [0, OWED]
        {
            words.extend([0, LINKED, LINKED | LEAVING, BOUND].map(|named| owed | named));
        }
        words
    }

    /// Run `operation` from each word `meets` admits, and compare the word after it
    /// and its answer with those `expected` names.
    fn from_each<T: PartialEq + core::fmt::Debug>(
        meets: impl Fn(u32) -> bool,
        operation: impl Fn(&WaitWord) -> T,
        expected: impl Fn(u32) -> (u32, T),
    )
    {
        let mut met = 0;
        for word in words().into_iter().filter(|&word| meets(word))
        {
            let cell = WaitWord(AtomicU32::new(word));
            let told = operation(&cell);
            assert_eq!((cell.raw(), told), expected(word), "from {word:#07b}");
            met += 1;
        }
        assert!(met > 0);
    }

    // Defect caught: an event at the object that ends a wait which is over, leaves
    // the thread it takes off marked as linked, or takes off one that another is
    // about to take off.
    #[test]
    fn an_event_at_the_object_ends_a_live_wait_and_unlinks()
    {
        from_each(
            |word| word & LINKED != 0,
            WaitWord::meet,
            |word| {
                if word & LIVE != 0
                {
                    (OWED, Met::Waiting)
                }
                else if word & LEAVING != 0
                {
                    (word, Met::Leaving)
                }
                else
                {
                    (word | LEAVING, Met::Over)
                }
            },
        );
    }

    // Defect caught: a caller whose wait is over goes to a server, or one that
    // waits keeps the mark of the queue it left.
    #[test]
    fn a_queued_caller_goes_to_a_server_only_while_it_waits()
    {
        from_each(
            |word| word & LINKED != 0,
            WaitWord::bind_linked,
            |word| match word & LIVE
            {
                0 => (word, false),
                _ => (LIVE | OWED | BOUND, true),
            },
        );
    }

    // Defect caught: a server that ends a wait which is over, or lets a caller go
    // without the mark that the caller waits for.
    #[test]
    fn a_server_ends_the_wait_of_the_caller_it_has_or_lets_it_go()
    {
        from_each(
            |word| word & BOUND != 0,
            WaitWord::end_bound,
            |word| match word & LIVE
            {
                0 => (word, false),
                _ => (OWED, true),
            },
        );
        from_each(
            |word| word & (LIVE | BOUND) == BOUND,
            WaitWord::unbind,
            |word| (word & !BOUND, ()),
        );
    }

    // Defect caught: an event from outside that ends a wait twice, that leaves a
    // linked thread with nobody to take it off, or that owes a dead thread a wake.
    #[test]
    fn an_event_from_outside_says_what_names_the_thread()
    {
        for ender in [Ender::Timer, Ender::Waker, Ender::Wakeless, Ender::Itself]
        {
            from_each(
                |_| true,
                |cell| cell.end(ender),
                |word| {
                    if word & LIVE == 0
                    {
                        return (word, None);
                    }
                    let (owed, leaving) = match ender
                    {
                        Ender::Timer => (OWED, 0),
                        Ender::Waker => (OWED, LEAVING),
                        Ender::Wakeless => (0, LEAVING),
                        Ender::Itself => (0, 0),
                    };
                    match word & (LINKED | BOUND)
                    {
                        LINKED => (owed | LINKED | leaving, Some(Named::InQueue)),
                        BOUND => (owed | BOUND, Some(Named::ByServer)),
                        _ => (owed, Some(Named::Nowhere)),
                    }
                },
            );
        }
    }

    // Defect caught: two that take one thread off its queue, or a mark of leaving
    // on a thread that is in none.
    #[test]
    fn one_takes_a_thread_off_the_queue_of_a_wait_that_is_over()
    {
        from_each(
            |word| word & LIVE == 0,
            WaitWord::leave,
            |word| match word & (LINKED | LEAVING)
            {
                LINKED => (word | LEAVING, true),
                _ => (word, false),
            },
        );
        from_each(
            |word| word & LEAVING != 0,
            WaitWord::unlinked,
            |word| (word & OWED, ()),
        );
    }

    // Defect caught: a wake that clears what still names the thread with the pin,
    // so that the thread goes on while a queue links it.
    #[test]
    fn a_settled_wake_leaves_what_names_the_thread()
    {
        from_each(
            |word| word & (LIVE | OWED) == OWED,
            WaitWord::settle,
            |word| (word & !OWED, ()),
        );
    }

    // Defect caught: a read that takes a wait which an event has ended for a live
    // one, or one that is named for an idle one.
    #[test]
    fn the_reads_tell_the_states_apart()
    {
        for word in words()
        {
            let cell = WaitWord(AtomicU32::new(word));
            assert_eq!(cell.is_live(), word & LIVE != 0);
            assert_eq!(cell.is_awaited(), word & OWED != 0);
            assert_eq!(cell.is_owed(), word & LIVE == 0 && word & OWED != 0);
            assert_eq!(cell.is_linked(), word & LINKED != 0);
            assert_eq!(cell.is_queued(), word & LIVE != 0 && word & LINKED != 0);
            assert_eq!(cell.is_bound(), word & BOUND != 0);
            assert_eq!(cell.is_idle(), word == 0);
        }
    }

    // Defect caught: a wait that begins without the pin of the wake it is owed.
    #[test]
    fn each_wait_begins_live_and_owed()
    {
        let begins = [
            (Named::Nowhere, 0),
            (Named::InQueue, LINKED),
            (Named::ByServer, BOUND),
        ];
        for (at, named) in begins
        {
            let cell = WaitWord::new();
            cell.arm(at);
            assert_eq!(cell.raw(), LIVE | OWED | named);
        }
    }
}
