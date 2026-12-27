// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/sched/turn.rs

//! Turn lending: a fair caller's turn goes with its call to a fair server and
//! comes back with the reply (core/kernel/docs/scheduler.md § Time Slice
//! Policy, "Lent turns"; § Service Call Latency).
//!
//! A thread's [`lent_turn`](ThreadControlBlock::lent_turn) word holds the
//! ticks of a turn the thread runs on before its own slice: the low
//! [`TURN_TICKS`] bits count the ticks, and the rest is the tag of whose turn
//! it is. A zero tag is the thread's own turn, moved out of its slice by its
//! call, as the call queues for a receive or binds a fair server
//! ([`lend_turn_out`], [`lend_and_take_turn`]), and back into it as it
//! receives ([`keep_own_turn`]); a caller's tag ([`lender_tag`]) marks a turn
//! the thread took from that caller with the call it serves ([`take_turn`]).
//! A turn is moved, never copied: the call moves the caller's remainder out
//! of its slice, the bind moves it to the server, the reply or a claimant that
//! ends the call unanswered moves what is left back ([`return_turn`],
//! [`reclaim_turn`]), and the tick charges it ([`charge_tick`]). Each move
//! of ticks out of a server's word is one atomic step. A hand-back is a
//! compare-and-swap that holds only while the word carries the caller's tag.
//! The bind of a call the server makes in turn takes the ticks and leaves the
//! tag. A bind that replaces a call still unanswered swaps the word whole, and
//! the replaced caller gets the ticks the swap found under its tag, or, when
//! the bind moves no turn, a hand-back as any other ([`give_displaced_turn`]).
//! So a claimant on another CPU that wins the binding and a late one that lost
//! it to a later bind never move a turn twice. A turn begins at a wake that
//! links the thread at the tail of its queue ([`start_turn`]), as one does at a
//! slice expiry: a call or a pass never makes one.
//!
//! The turn's own compare-and-swap, not the claim of the reply binding,
//! decides who moves it, so a claimant on the caller's side hands the turn
//! back before its claim: once its claim empties the server's `reply_tcb`,
//! nothing keeps the server from being freed (the CLOSURE LEMMA of
//! core/kernel/docs/scheduling-internals.md § Cross-CPU TCB Ownership). A turn
//! that ran out is left [spent](SPENT) under the caller's tag rather than
//! emptied, so a reply that wins the binding after such a hand-back still
//! finds that the turn ran out and sends the caller to the tail, as with no
//! hand-back before it. The mark lasts until the server next binds a call,
//! which takes its word or, for a pair that moves no turn, drops the mark: a
//! call the server makes and a tail wake keep it, as they keep a caller's turn
//! that ran out ([`lend_turn_out`], [`start_turn`]).

use core::sync::atomic::{AtomicU64, Ordering};

use super::thread::ThreadControlBlock;

/// The tick count of a [`lent_turn`](ThreadControlBlock::lent_turn) word: its
/// low 30 bits. A turn is at most one slice, far below the field's range.
pub const TURN_TICKS: u64 = 0x3FFF_FFFF;

/// The bit of a tag that marks a caller's turn, set in every
/// [`lender_tag`]; a word without it holds the thread's own turn.
const LENT: u64 = 1 << 31;

/// The bit a claimant sets beside a caller's tag in its server's word when it
/// takes back a turn that holds no tick, its ticks lent on to a call the server
/// made in turn or run out ([`spent_tag`]). Ticks a nested call's reply gives
/// back into such a word are the ended caller's and are dropped
/// ([`give_ticks`]), not credited to the server; a reply that finds the word
/// spent under its caller's tag sends the caller to the tail
/// ([`Returned::RanOut`]); a call the server makes and a tail wake keep it, as
/// they keep a caller's turn that ran out; every other reader finds no tick in
/// it. The bit
/// lies outside [`TURN_TICKS`], so a spent word's [`tag`] is no
/// [`lender_tag`] and no tag compare-and-swap moves it but a reply's, which
/// masks the bit out ([`after_take`]).
const SPENT: u64 = 1 << 30;

/// The tag a turn taken from the caller of thread id `tid` carries in its
/// server's word: the id in the high half and [`LENT`].
pub fn lender_tag(tid: u32) -> u64
{
    (u64::from(tid) << 32) | LENT
}

/// The ticks of `word`.
pub const fn ticks(word: u64) -> u64
{
    word & TURN_TICKS
}

/// The tag of `word`: zero for the thread's own turn, a [`lender_tag`] for a
/// caller's.
pub const fn tag(word: u64) -> u64
{
    word & !TURN_TICKS
}

/// Whether `word` holds a caller's turn with a tick left: the thread runs on a
/// caller's turn it took with the call it serves ([`take_turn`]), which a pull
/// to another CPU keeps it on (core/kernel/docs/scheduler.md § Load
/// Balancing). A word that holds the thread's own turn, or no tick of a
/// caller's, holds none.
pub const fn holds_callers_turn(word: u64) -> bool
{
    word & LENT != 0 && ticks(word) > 0
}

/// Whose turn a thread that stops running, its turn kept, runs on
/// ([`runs_on`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RunsOn
{
    /// Its own turn or slice: it gives way, and a pass links ahead of it until
    /// it is due.
    Own,
    /// A caller's: it serves a call, and links as a pass does, ahead of no
    /// pass before it and behind none after it.
    Callers,
}

/// Whose turn `tcb` runs on, read once, Relaxed: a claimant that takes the
/// caller's turn back meanwhile leaves the thread one link of the other kind.
///
/// # Safety
/// `tcb` is a valid thread.
pub unsafe fn runs_on(tcb: *mut ThreadControlBlock) -> RunsOn
{
    // SAFETY: tcb is valid (contract); lent_turn is atomic.
    if holds_callers_turn(unsafe { (*tcb).lent_turn.load(Ordering::Relaxed) })
    {
        RunsOn::Callers
    }
    else
    {
        RunsOn::Own
    }
}

/// `word` with `more` ticks added, its tag kept.
pub const fn with_more_ticks(word: u64, more: u64) -> u64
{
    let sum = ticks(word).saturating_add(more);
    let capped = if sum > TURN_TICKS { TURN_TICKS } else { sum };
    tag(word) | capped
}

/// What the tick does with a thread's turn ([`charge_tick`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TickCharge
{
    /// A tick of a caller's turn the thread serves on was charged, the last one
    /// included: the slice is not charged and the thread runs on, after the
    /// last on its own slice, and the reply then sends the caller to the tail
    /// ([`Returned::RanOut`]). It ran the tick on ticks that no thread queued
    /// behind it counted, so a due tail displaces it
    /// (`PerCpuScheduler::fair_tick`).
    Callers,
    /// A tick of the thread's own turn, not its last, was charged: the slice is
    /// not charged and the thread runs on.
    OwnTurn,
    /// The last tick of the thread's own turn, which its call moved out of its
    /// slice, was charged: the slice expires now.
    OwnTurnEnds,
    /// No lent tick is left: the tick is the slice's.
    Slice,
}

/// `word` as a change of its thread's level to `level` leaves it: at a fair
/// level a turn of the thread's own is cut to the level's quantum, and a
/// caller's is left alone, since its ticks are the caller's; at any other level
/// no tick of any turn is left, the tag kept, so a reply finds a caller's turn
/// that its server's raise out of the fair class ended run out, and sends the
/// caller to the tail ([`Returned::RanOut`]).
pub fn cut_word(word: u64, level: u8) -> u64
{
    if !super::is_fair_level(level)
    {
        return tag(word);
    }
    if tag(word) != 0
    {
        return word;
    }
    ticks(word).min(u64::from(super::quantum_ticks(level)))
}

/// Cut what `tcb` holds to run on to its new `level`: its turn
/// ([`cut_word`]), and its slice to the level's quantum. A thread that holds no
/// more than that keeps what it holds, so a second cut changes nothing.
///
/// # Safety
/// `tcb` is a valid TCB, and no tick writes its slice meanwhile: it is the
/// thread running on this CPU, with interrupts masked, or it is `current` on no
/// CPU and its `sched_lock` is held, which every dispatch of it takes.
pub unsafe fn cut_to_level(tcb: *mut ThreadControlBlock, level: u8)
{
    // SAFETY: tcb valid (contract); lent_turn is atomic. A claimant may move
    // the turn meanwhile, so the cut is a compare-and-swap.
    let word = unsafe { &(*tcb).lent_turn };
    // SeqCst, after the SeqCst store of the level: see `give_ticks`.
    let _ = word.try_update(Ordering::SeqCst, Ordering::SeqCst, |w| {
        let cut = cut_word(w, level);
        (cut != w).then_some(cut)
    });
    let quantum = super::quantum_ticks(level);
    // SAFETY: tcb valid, and nothing else accesses its slice (contract).
    if unsafe { (*tcb).slice_remaining } > quantum
    {
        // SAFETY: as for the read.
        unsafe { (*tcb).slice_remaining = quantum };
    }
}

/// The tick's charge of `word`: the word after it, `None` when the word
/// holds no tick, and what it means for the slice.
pub const fn charged(word: u64) -> (Option<u64>, TickCharge)
{
    let left = ticks(word);
    if left == 0
    {
        return (None, TickCharge::Slice);
    }
    let after = tag(word) | left.saturating_sub(1);
    let charge = if tag(word) != 0
    {
        TickCharge::Callers
    }
    else if left == 1
    {
        TickCharge::OwnTurnEnds
    }
    else
    {
        TickCharge::OwnTurn
    };
    (Some(after), charge)
}

/// How a reply finds the caller's turn ([`return_turn`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Returned
{
    /// The server held no turn of this caller: the call was not both fair, or
    /// a claimant already took the turn back.
    NotHeld,
    /// What was left of the turn went back to the caller.
    InTime,
    /// The turn ran out during the request: the caller goes to the tail of its
    /// queue with a fresh turn, as at a slice expiry.
    RanOut,
}

/// The tag of `caller`'s turn in a server's word.
///
/// # Safety
/// `caller` is a valid TCB.
unsafe fn caller_tag(caller: *mut ThreadControlBlock) -> u64
{
    // SAFETY: caller is valid (contract); thread_id is fixed at creation.
    lender_tag(unsafe { (*caller).thread_id })
}

/// The word a claimant leaves in a server whose turn of the caller with tag
/// `held` it took back holding no tick: the tag and [`SPENT`], no tick.
const fn spent_tag(held: u64) -> u64
{
    held | SPENT
}

/// Whether `word` is a caller's turn a claimant took back spent.
const fn is_spent(word: u64) -> bool
{
    word & SPENT != 0
}

/// Add `more` ticks to `tcb`'s word, keeping its tag, and cut the sum to the
/// level `tcb` has now ([`cut_word`]); a [spent](SPENT) word drops the ticks and
/// stays spent. A turn lent before a change of its owner's level was out of
/// reach of the change's own cut, so it is cut here, as it comes back.
///
/// The change writes the level and then reads the word
/// (`fair::change_level`, [`cut_to_level`]); this writes the word and then reads
/// the level. All four accesses are `SeqCst`, so at least one side sees the
/// other's write, and a change made meanwhile leaves no turn uncut. A sum within
/// the quantum of a fair level, as every reply between two changes leaves it,
/// needs no cut; any other, and a tagged word, goes to [`cut_given`].
///
/// # Safety
/// `tcb` is a valid TCB.
unsafe fn give_ticks(tcb: *mut ThreadControlBlock, more: u64)
{
    if more == 0
    {
        return;
    }
    // SAFETY: tcb is valid (contract); lent_turn is atomic.
    let word = unsafe { &(*tcb).lent_turn };
    // A refusal leaves a spent word as it is, dropping the ticks.
    let mut sum = 0;
    let given = word.try_update(Ordering::SeqCst, Ordering::SeqCst, |w| {
        if is_spent(w)
        {
            return None;
        }
        sum = with_more_ticks(w, more);
        Some(sum)
    });
    if given.is_err()
    {
        return;
    }
    // SAFETY: tcb is valid (contract); priority is atomic.
    let level = unsafe { (*tcb).priority.load(Ordering::SeqCst) };
    // A tag lies above every quantum, so a tagged sum fails the comparison.
    if !super::is_fair_level(level) || sum > u64::from(super::quantum_ticks(level))
    {
        cut_given(word, level);
    }
}

/// Cut `word`, to which [`give_ticks`] has just added, to `level`
/// ([`cut_word`]). Out of line: only a level changed while the turn was out, or
/// a nested call's reply, comes here.
#[cold]
fn cut_given(word: &AtomicU64, level: u8)
{
    let _ = word.try_update(Ordering::Relaxed, Ordering::Relaxed, |w| {
        let cut = cut_word(w, level);
        (cut != w).then_some(cut)
    });
}

/// Move what is left of the running fair `caller`'s slice into its word as its
/// call queues for a receive, or binds a fair server
/// ([`lend_and_take_turn`]), leaving its slice one tick, which the word's ticks stand in for: the
/// tick charges the word first and expires the slice when the word's last
/// tick goes ([`TickCharge::OwnTurnEnds`]). A caller whose word already holds
/// a turn (one it serves on, its own given back by an earlier reply, or one a
/// tail wake started) keeps it, and the bind moves that; so does one whose
/// word is a caller's turn that ran out or was marked [spent](SPENT), whose
/// mark a reply that still wins its binding reads ([`return_turn`]): the
/// bind moves no tick, and the nested reply sends the caller to the tail.
///
/// # Safety
/// `caller` is the thread running on this CPU, with interrupts masked, so no
/// tick of this CPU, the slice's only other writer, runs meanwhile. Its call has
/// not published it yet, on a send queue or in a reply binding, or has taken it
/// back off the send queue under the `ep.lock` hold that queued it, so no other
/// CPU writes a word of its that holds no caller's turn.
pub unsafe fn lend_turn_out(caller: *mut ThreadControlBlock)
{
    // The level is read as a hint, without the sched_lock its writer on
    // another CPU holds: a caller whose level changed since its last return to
    // user mode lends what it holds uncut, one quantum of its old level at
    // most. No reference to the whole TCB is made, since other CPUs write its
    // fields meanwhile.
    // SAFETY: caller is a valid TCB (contract).
    let level = unsafe { (*caller).priority.load(Ordering::Relaxed) };
    if super::is_fair_level(level)
    {
        // SAFETY: the contract; caller is fair by the read above.
        unsafe { lend_fair_turn_out(caller) };
    }
}

/// [`lend_turn_out`] of a `caller` whose level its call read as fair.
///
/// # Safety
/// As for `lend_turn_out`.
#[inline]
unsafe fn lend_fair_turn_out(caller: *mut ThreadControlBlock)
{
    // SAFETY: caller is a valid TCB (contract); lent_turn is atomic, so a shared reference to it is
    // sound beside the claimants' compare-and-swaps.
    let lent = unsafe { &(*caller).lent_turn };
    if lent.load(Ordering::Relaxed) != 0
    {
        return;
    }
    // SAFETY: caller is the running thread (contract): its slice's only other
    // writer is this CPU's tick, which cannot run while interrupts are masked.
    let own = unsafe { (*caller).slice_remaining };
    if own > 0
    {
        lent.store(u64::from(own), Ordering::Relaxed);
        // SAFETY: as for the read above.
        unsafe { (*caller).slice_remaining = 1 };
    }
}

/// Move what is left of the running `server`'s own turn from its word back into
/// its slice as it receives, the reverse of [`lend_turn_out`]: a caller's turn
/// that a bind puts in the word then replaces no tick of the server's, and once
/// that turn is out the server runs on what its own had left, not on a slice
/// beside it. A caller's turn the word holds is left there.
///
/// # Safety
/// `server` is the thread running on this CPU, with interrupts masked, so no
/// tick of this CPU, the slice's only other writer, runs meanwhile. Its receive
/// has not published it yet, on a receive queue or in a parked-receiver slot,
/// from which a call on another CPU may bind it before it blocks and swap that
/// call's turn into the word.
pub unsafe fn keep_own_turn(server: *mut ThreadControlBlock)
{
    // SAFETY: server valid (contract); lent_turn is atomic.
    let word = unsafe { &(*server).lent_turn };
    let own = word.load(Ordering::Relaxed);
    if own == 0 || tag(own) != 0
    {
        return;
    }
    // No other CPU writes the word meanwhile: no bind finds server before its
    // receive publishes it (contract), a claimant moves a turn only under a
    // caller's tag, and one is given back only to a caller that is bound.
    word.store(0, Ordering::Relaxed);
    // SAFETY: server is the running thread (contract): its slice's only other
    // writer is this CPU's tick, which cannot run while interrupts are masked.
    unsafe { (*server).slice_remaining = u32::try_from(own).unwrap_or(u32::MAX) };
}

/// The fair `server` takes the turn of the fair `caller` whose call it binds,
/// before any claimant can win the binding: before it publishes, or, in a
/// rebind, under the lock that keeps them out ([`rebind_reply`]). So a claimant
/// finds the turn under the caller's tag. The caller keeps its own word's tag,
/// so a turn it serves on that is given back to it goes on to its own caller.
/// Returns the server's word before the take, for [`untake_turn`] and
/// [`give_displaced_turn`], or `None` when the pair is not both fair and
/// no turn moved. The word holds no turn of the server's own, which its
/// receive moved back into its slice ([`keep_own_turn`]). A pair that is not both fair drops a [spent](SPENT)
/// mark from the server's word ([`drop_spent`]).
///
/// # Safety
/// Both are valid TCBs and `caller` is pinned. `server` is the running
/// thread, or a receiver the bind claimed: a receive-queue dequeue, or a claim
/// of its parked-receiver slot record, with or without the endpoint's lock.
/// The bind's claim, not a lock, makes the pair the bind's alone, so no
/// endpoint lock is needed. Interrupts are masked, so this CPU's tick does not charge
/// `server` before the bind commits or is undone.
pub unsafe fn take_turn(
    server: *mut ThreadControlBlock,
    caller: *mut ThreadControlBlock,
) -> Option<u64>
{
    // SAFETY: both valid (contract); a level is read as a hint, as the
    // placement reads it.
    let server_fair = super::is_fair_level(unsafe { (*server).priority.load(Ordering::Relaxed) });
    // SAFETY: as above.
    let caller_fair = super::is_fair_level(unsafe { (*caller).priority.load(Ordering::Relaxed) });
    if !(server_fair && caller_fair)
    {
        // SAFETY: server valid (contract).
        unsafe { drop_spent(server) };
        return None;
    }
    // SAFETY: the contract; the pair is fair by the reads above.
    Some(unsafe { take_fair_turn(server, caller) })
}

/// [`take_turn`] of a pair whose levels its bind read as fair: the server's
/// word before the take.
///
/// # Safety
/// As for `take_turn`.
#[inline]
unsafe fn take_fair_turn(server: *mut ThreadControlBlock, caller: *mut ThreadControlBlock) -> u64
{
    // SAFETY: caller valid (contract); lent_turn is atomic.
    let turn = ticks(unsafe {
        (*caller)
            .lent_turn
            .fetch_and(!TURN_TICKS, Ordering::Relaxed)
    });
    // SAFETY: as above.
    let tag = unsafe { caller_tag(caller) };
    // SAFETY: server valid (contract); lent_turn is atomic.
    unsafe { (*server).lent_turn.swap(tag | turn, Ordering::Relaxed) }
}

/// [`lend_turn_out`] and [`take_turn`] at once, for a call that binds a
/// waiting server: the running fair `caller`'s turn goes straight to the
/// fair `server`, and a pair that is not both fair moves no turn, the
/// caller's slice left as it is and a [spent](SPENT) mark dropped from the
/// server's word ([`drop_spent`]). Returns what `take_turn` returns.
///
/// # Safety
/// As for both: `caller` is the running thread, pinned, with interrupts
/// masked; `server` is a receiver the bind claimed, with or without the
/// endpoint's lock.
pub unsafe fn lend_and_take_turn(
    server: *mut ThreadControlBlock,
    caller: *mut ThreadControlBlock,
) -> Option<u64>
{
    // Each level is read once, so the lend and the take judge the pair alike
    // whatever a write does meanwhile.
    // SAFETY: both valid (contract); a level is read as a hint, as the
    // placement reads it.
    let fair = super::is_fair_level(unsafe { (*server).priority.load(Ordering::Relaxed) })
        && super::is_fair_level(unsafe { (*caller).priority.load(Ordering::Relaxed) });
    if !fair
    {
        // SAFETY: server valid (contract).
        unsafe { drop_spent(server) };
        return None;
    }
    // SAFETY: the contract, which is lend_turn_out's and take_turn's; the pair
    // is fair by the reads above.
    unsafe { lend_fair_turn_out(caller) };
    // SAFETY: as above.
    Some(unsafe { take_fair_turn(server, caller) })
}

/// Drop a [spent](SPENT) mark from `server`'s word, for a bind that moves no
/// turn to it. The mark was left by a claimant of an earlier call, which the
/// server's binding of a new call has ended, so no reply of that call is
/// still to read it; left in place, it would match the reply to a later call
/// of the same caller that lent nothing, and read that call's turn as run
/// out. A word that holds a turn is left as it is.
///
/// # Safety
/// `server` is a valid TCB that a bind has claimed.
unsafe fn drop_spent(server: *mut ThreadControlBlock)
{
    // SAFETY: server valid (contract); lent_turn is atomic.
    let word = unsafe { &(*server).lent_turn };
    let w = word.load(Ordering::Relaxed);
    if is_spent(w)
    {
        // A failed exchange found the word changed, so it no longer holds
        // this mark.
        let _ = word.compare_exchange(w, 0, Ordering::Relaxed, Ordering::Relaxed);
    }
}

/// Undo [`lend_and_take_turn`] for a call whose park did not commit: the
/// parked `server`, whose receive left it bound to no caller, gets back the
/// word `prior` and `caller` what is left of its turn, unless a claimant
/// already took the turn back.
///
/// # Safety
/// As for [`lend_and_take_turn`]; `prior` is what it returned for this pair.
pub unsafe fn untake_turn(
    server: *mut ThreadControlBlock,
    caller: *mut ThreadControlBlock,
    prior: Option<u64>,
)
{
    let Some(prior) = prior
    else
    {
        return;
    };
    // SAFETY: caller valid (contract).
    let held = unsafe { caller_tag(caller) };
    // SAFETY: server valid (contract); lent_turn is atomic.
    let took = unsafe {
        (*server)
            .lent_turn
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |w| {
                (tag(w) == held).then_some(prior)
            })
    };
    if let Ok(word) = took
    {
        // SAFETY: caller valid and pinned (contract).
        unsafe { give_ticks(caller, ticks(word)) };
    }
}

/// Rebind the running `server`'s reply slot to `caller`, whose call its
/// receive takes: the swap of `reply_tcb` publishes the binding (Release: the
/// caller's wake-in-flight pin, set before, is visible to a claimant that
/// Acquires it) and claims the binding it displaces, the server takes the
/// caller's turn ([`take_turn`]), and the displaced caller gets back what is
/// left of its own ([`give_displaced_turn`]). Returns the displaced caller, null
/// for none.
///
/// A receive calls it once the rebind can no longer be refused, so it is never
/// undone. The swap comes first, so that a claimant on the displaced caller's
/// side that still wins the binding found that caller's turn in the server's
/// word, and moved it back before its claim; one that comes after the swap wins
/// nothing, and the turn moves back once, by its hand-back or by the rebind's.
///
/// # Safety
/// As for [`take_turn`], with `server` the running thread and `caller`'s
/// `sched_lock` held, which keeps the claimants of the new binding out until
/// the turn has moved: one on the caller's side holds that lock
/// ([`claim_as_caller`]), and the server's dealloc claims only once the server
/// runs nowhere. The caller of this function releases the displaced caller,
/// which the swap pins.
pub unsafe fn rebind_reply(
    server: *mut ThreadControlBlock,
    caller: *mut ThreadControlBlock,
) -> *mut ThreadControlBlock
{
    // SAFETY: the contract, which is rebind_reply_with's.
    unsafe { rebind_reply_with(server, caller, || ()) }
}

/// [`rebind_reply`], with `amid` run between the swap and the turn's move, for
/// a host test that runs another CPU's step there.
///
/// # Safety
/// As for [`rebind_reply`].
#[inline]
unsafe fn rebind_reply_with(
    server: *mut ThreadControlBlock,
    caller: *mut ThreadControlBlock,
    amid: impl FnOnce(),
) -> *mut ThreadControlBlock
{
    // SAFETY: server valid (contract); reply_tcb is atomic.
    let displaced = unsafe { (*server).reply_tcb.swap(caller, Ordering::AcqRel) };
    amid();
    // SAFETY: the contract, which is take_turn's.
    let prior = unsafe { take_turn(server, caller) };
    // SAFETY: server is the running thread (contract); displaced is null or
    // pinned by the swap; prior is this rebind's take.
    unsafe { give_displaced_turn(server, displaced, prior) };
    displaced
}

/// A rebind of the running `server` displaced `displaced`, whose call it
/// had not answered: give that caller back what is left of its turn. A
/// [`take_turn`] that moved the next caller's turn in replaced it, so it is
/// in `prior`, the server's word before. One that moved none left it in the
/// server's word, from which it is taken as by any claimant that ends the call
/// ([`reclaim_turn`]); a turn that ran out leaves no [spent](SPENT) mark there,
/// since the rebind ended the binding a reply would read it for.
///
/// # Safety
/// `server` is the running thread's valid TCB. `displaced` is null or a valid
/// TCB, pinned by the rebind's swap of `server`'s binding; `prior` is what
/// `take_turn` returned for the rebind.
unsafe fn give_displaced_turn(
    server: *mut ThreadControlBlock,
    displaced: *mut ThreadControlBlock,
    prior: Option<u64>,
)
{
    if displaced.is_null()
    {
        return;
    }
    let Some(prior) = prior
    else
    {
        // SAFETY: both valid, and the rebind's swap won server's binding of
        // displaced (contract).
        unsafe { reclaim_turn(server, displaced) };
        // SAFETY: server is the running thread, whose rebind has committed.
        unsafe { drop_spent(server) };
        return;
    };
    // SAFETY: displaced valid (contract).
    if tag(prior) == unsafe { caller_tag(displaced) }
    {
        // SAFETY: displaced valid and pinned (contract).
        unsafe { give_ticks(displaced, ticks(prior)) };
    }
}

/// Who moves a caller's turn back out of its server's word ([`take_back`]).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Taker
{
    /// The server's reply to the caller ([`return_turn`]).
    Reply,
    /// A claimant that ends the call unanswered ([`reclaim_turn`]).
    Claimant,
}

/// What a move of a caller's turn by `taker` out of its server's word `w`
/// leaves there ([`take_back`]), or `None` when `w` holds no turn of the
/// caller's tag `held` for this move. A turn with ticks left leaves no turn.
/// A reply takes the turn, or a spent mark a claimant left in its place, and
/// leaves no turn. A claimant takes the turn only, and leaves a turn that holds
/// no tick [spent](SPENT).
fn after_take(w: u64, held: u64, taker: Taker) -> Option<u64>
{
    match taker
    {
        // The spent bit is masked out of the tag: a reply's one compare
        // matches the turn and a spent mark alike.
        Taker::Reply => (w & !(TURN_TICKS | SPENT) == held).then_some(0),
        Taker::Claimant =>
        {
            (tag(w) == held).then_some(if ticks(w) == 0 { spent_tag(held) } else { 0 })
        }
    }
}

/// Take `caller`'s turn back from `server`'s word for `taker`, as
/// [`after_take`] says, and give the caller what is left.
///
/// # Safety
/// Both are valid TCBs, and `caller` is pinned.
unsafe fn take_back(
    server: *mut ThreadControlBlock,
    caller: *mut ThreadControlBlock,
    taker: Taker,
) -> Returned
{
    // SAFETY: server valid (contract); magic is a plain word, which the
    // teardown of a TCB poisons before it frees it.
    let magic = unsafe { (*server).magic };
    debug_assert_eq!(
        magic,
        super::thread::TCB_MAGIC,
        "turn hand-back to a freed server"
    );
    // SAFETY: caller valid (contract).
    let held = unsafe { caller_tag(caller) };
    // SAFETY: server valid (contract); lent_turn is atomic.
    let took = unsafe {
        (*server)
            .lent_turn
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |w| {
                after_take(w, held, taker)
            })
    };
    let Ok(word) = took
    else
    {
        return Returned::NotHeld;
    };
    let left = ticks(word);
    if left == 0
    {
        // The caller goes on on what its word holds: nothing for one on its
        // own turn, whose tail link starts the next (start_turn), and its own
        // caller's turn, now spent, for one that serves a call.
        return Returned::RanOut;
    }
    // SAFETY: caller valid and pinned (contract).
    unsafe { give_ticks(caller, left) };
    Returned::InTime
}

/// The reply of `server` to `caller` gives the caller back what is left of
/// the turn the server took from it. A turn that ran out during the request
/// gives nothing back ([`Returned::RanOut`]): the reply links the caller at
/// the tail, where [`start_turn`] starts its next turn. So does a turn a
/// claimant on the caller's side took back spent before it lost the binding
/// to this reply ([`reclaim_turn`]); one it took back with ticks left was
/// given back to the caller then, and the reply finds it
/// [`Returned::NotHeld`], as when it gives the ticks back itself.
///
/// # Safety
/// Both are valid TCBs; `caller` is pinned by the won reply claim.
pub unsafe fn return_turn(
    server: *mut ThreadControlBlock,
    caller: *mut ThreadControlBlock,
) -> Returned
{
    // SAFETY: the contract, which is take_back's.
    unsafe { take_back(server, caller, Taker::Reply) }
}

/// A claimant that ends `caller`'s call to `server` unanswered (the server's
/// next receive, a cancel, a timed call's expiry, a dealloc, a fault
/// redelivery) gives the caller back what is left of its turn. A turn that
/// holds no tick may be lent on to a call the server made in turn, whose reply
/// would give its rest back to the server: the claimant leaves the server's
/// word [spent](SPENT) under the caller's tag, so those ticks are dropped and
/// the server gains no turn by the ended call.
///
/// A claimant on the server's side (its receive, its dealloc) calls this after
/// it wins the binding. A claimant on the caller's side (a cancel, a timed
/// call's expiry, a fault redelivery, the caller's dealloc) calls it before its
/// claim, inside the hold of the caller's `sched_lock` in which it re-read the
/// binding: after its claim nothing keeps the server from being freed, and it
/// touches the server no more. Should it then lose the binding to a reply, the
/// reply finds the turn given back or spent ([`return_turn`]); to any other
/// claimant, that claimant's own hand-back finds no turn to move.
///
/// # Safety
/// Both are valid TCBs and `caller` is pinned: the claimant won `server`'s
/// binding of `caller`, or it holds `caller`'s `sched_lock` and has
/// re-read under it the binding of `caller` to `server`, which keeps both
/// live.
pub unsafe fn reclaim_turn(server: *mut ThreadControlBlock, caller: *mut ThreadControlBlock)
{
    // SAFETY: the contract, which is take_back's.
    let _ = unsafe { take_back(server, caller, Taker::Claimant) };
}

/// A point inside [`claim_as_caller`], for a host test that runs another CPU's
/// step there.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ClaimPoint
{
    /// The turn is handed back; the binding still names the caller.
    HandedBack,
    /// The claim is made or lost: the server may be freed from here on.
    Claimed,
}

/// A claimant on the caller's side (a cancel, a timed call's expiry, a fault
/// redelivery, the caller's dealloc) takes `caller`'s turn back from `server`
/// ([`reclaim_turn`]) and then claims `server`'s reply binding of it.
/// Returns whether it won the claim. The claim is the last touch of
/// `server`: once it empties the server's `reply_tcb`, nothing keeps the
/// server from being freed, so the hand-back comes first.
///
/// # Safety
/// `caller` is a valid TCB whose `sched_lock` the claimant holds, and the
/// claimant has re-read under that hold the binding of `caller` to `server`,
/// which keeps `server` live up to the claim (the CLOSURE LEMMA of
/// core/kernel/docs/scheduling-internals.md § Cross-CPU TCB Ownership).
pub unsafe fn claim_as_caller(
    server: *mut ThreadControlBlock,
    caller: *mut ThreadControlBlock,
) -> bool
{
    // SAFETY: the contract, which is claim_as_caller_with's.
    unsafe { claim_as_caller_with(server, caller, |_| ()) }
}

/// [`claim_as_caller`], with `at` run at each of its points.
///
/// # Safety
/// As for [`claim_as_caller`]; `at` frees `server` at
/// [`ClaimPoint::Claimed`] at the earliest.
#[inline]
pub(super) unsafe fn claim_as_caller_with(
    server: *mut ThreadControlBlock,
    caller: *mut ThreadControlBlock,
    mut at: impl FnMut(ClaimPoint),
) -> bool
{
    // SAFETY: the re-read binding keeps server live (contract).
    unsafe { reclaim_turn(server, caller) };
    at(ClaimPoint::HandedBack);
    // SAFETY: as above, up to this compare-and-swap, the last access to it;
    // reply_tcb is atomic.
    let won = unsafe {
        (*server)
            .reply_tcb
            .compare_exchange(
                caller,
                core::ptr::null_mut(),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok()
    };
    at(ClaimPoint::Claimed);
    won
}

/// A wake links the fair `tcb`, at level `priority` read under its
/// `sched_lock`, at the tail of its queue: it starts a fresh turn of its own,
/// a full quantum in its word, which the tick charges before the slice and
/// whose last tick expires the slice ([`TickCharge::OwnTurnEnds`]). A word that
/// holds a caller's turn, which a server woken while it serves a call runs on,
/// is kept, a [spent](SPENT) one too, whose mark a reply that still wins its
/// binding reads ([`return_turn`]).
///
/// # Safety
/// `tcb` is a valid TCB whose `sched_lock` the caller holds, and the wake
/// links it.
pub unsafe fn start_turn(tcb: *mut ThreadControlBlock, priority: u8)
{
    if !super::is_fair_level(priority)
    {
        return;
    }
    let quantum = u64::from(super::quantum_ticks(priority));
    // SAFETY: tcb valid (contract); lent_turn is atomic.
    let _ = unsafe {
        (*tcb)
            .lent_turn
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |w| {
                (w & LENT == 0).then_some(quantum)
            })
    };
}

/// Charge this CPU's tick to the turn `current`, the thread running here,
/// holds in its word, if any ([`charged`]). A claimant on another CPU may
/// take the turn back at any moment, so the charge is a compare-and-swap.
///
/// # Safety
/// `current` is the thread running on this CPU, a valid TCB.
pub unsafe fn charge_tick(current: *mut ThreadControlBlock) -> TickCharge
{
    // SAFETY: current valid (contract); lent_turn is atomic.
    let word = unsafe { &(*current).lent_turn };
    let mut charge = TickCharge::Slice;
    let _ = word.try_update(Ordering::Relaxed, Ordering::Relaxed, |w| {
        let (after, what) = charged(w);
        charge = what;
        after
    });
    charge
}

#[cfg(test)]
mod tests
{
    use super::*;

    const CALLER: u32 = 7;
    const SERVER: u32 = 9;

    #[test]
    fn a_tag_names_its_lender_and_keeps_clear_of_the_ticks()
    {
        assert_eq!(tag(lender_tag(0)), lender_tag(0));
        assert_ne!(lender_tag(0), 0);
        assert_eq!(ticks(lender_tag(u32::MAX)), 0);
        assert_ne!(lender_tag(CALLER), lender_tag(SERVER));
        assert_eq!(ticks(lender_tag(CALLER) | 5), 5);
        assert_eq!(tag(lender_tag(CALLER) | 5), lender_tag(CALLER));
    }

    #[test]
    fn added_ticks_keep_the_tag_and_saturate_the_field()
    {
        let word = lender_tag(CALLER) | 3;
        assert_eq!(with_more_ticks(word, 4), lender_tag(CALLER) | 7);
        assert_eq!(
            with_more_ticks(word, u64::MAX),
            lender_tag(CALLER) | TURN_TICKS
        );
        assert_eq!(with_more_ticks(0, 2), 2);
    }

    #[test]
    fn the_tick_charges_a_lent_turn_before_the_slice()
    {
        // A caller's turn: every tick is the turn's, its last included, after
        // which the slice is charged again.
        let mut word = lender_tag(CALLER) | 2;
        let (after, what) = charged(word);
        assert_eq!(what, TickCharge::Callers);
        word = after.unwrap();
        let (after, what) = charged(word);
        assert_eq!(what, TickCharge::Callers);
        word = after.unwrap();
        assert_eq!(word, lender_tag(CALLER));
        assert_eq!(charged(word), (None, TickCharge::Slice));

        // The thread's own turn: its last tick expires the slice.
        assert_eq!(charged(2), (Some(1), TickCharge::OwnTurn));
        assert_eq!(charged(1), (Some(0), TickCharge::OwnTurnEnds));
        assert_eq!(charged(0), (None, TickCharge::Slice));
    }

    // Defect caught (#1609): a pull that takes a server serving on its
    // caller's turn for a thread with no pass, so the server waits out the
    // slice of the puller's running thread; or that keeps a pass for a thread
    // on its own turn, or on a caller's turn run out or taken back.
    #[test]
    fn only_a_callers_turn_with_a_tick_left_is_held()
    {
        let caller = tcb(CALLER, LEVEL, 2);
        let server = tcb(SERVER, LEVEL, 4);
        start(server);
        assert!(!holds_callers_turn(word(server)));
        lend(caller);
        let _ = take(server, caller);
        assert!(holds_callers_turn(word(server)));
        assert_eq!(tick(server), TickCharge::Callers);
        assert!(holds_callers_turn(word(server)));
        assert_eq!(tick(server), TickCharge::Callers);
        assert!(!holds_callers_turn(word(server)));
        reclaim(server, caller);
        assert!(!holds_callers_turn(word(server)));
    }

    /// A zeroed TCB with `tid` at `level` and `slice` ticks of slice. Only
    /// the fields the turn functions touch are set; the rest stay zero, as for
    /// the run-queue tests' TCBs. Leaked: a test reaches it through the raw
    /// pointer alone.
    fn tcb(tid: u32, level: u8, slice: u32) -> *mut ThreadControlBlock
    {
        // SAFETY: the turn functions read only thread_id, priority,
        // slice_remaining and lent_turn, each valid at any bit pattern set
        // below; the other fields are never read.
        let mut tcb: ThreadControlBlock = unsafe { core::mem::zeroed() };
        tcb.magic = super::super::thread::TCB_MAGIC;
        tcb.thread_id = tid;
        tcb.priority = core::sync::atomic::AtomicU8::new(level);
        tcb.slice_remaining = slice;
        Box::into_raw(Box::new(tcb))
    }

    // Host tests are single-threaded and every TCB is a live leaked box, so
    // the contracts of the turn functions hold; these wrappers state that
    // once.

    fn word(t: *mut ThreadControlBlock) -> u64
    {
        // SAFETY: t is a live TCB (above).
        unsafe { (*t).lent_turn.load(Ordering::Relaxed) }
    }

    fn slice(t: *mut ThreadControlBlock) -> u32
    {
        // SAFETY: as above.
        unsafe { (*t).slice_remaining }
    }

    fn lend(t: *mut ThreadControlBlock)
    {
        // SAFETY: as above.
        unsafe { lend_turn_out(t) }
    }

    fn take(s: *mut ThreadControlBlock, c: *mut ThreadControlBlock) -> Option<u64>
    {
        // SAFETY: as above.
        unsafe { take_turn(s, c) }
    }

    fn untake(s: *mut ThreadControlBlock, c: *mut ThreadControlBlock, prior: Option<u64>)
    {
        // SAFETY: as above.
        unsafe { untake_turn(s, c, prior) }
    }

    fn displaced(s: *mut ThreadControlBlock, d: *mut ThreadControlBlock, prior: Option<u64>)
    {
        // SAFETY: as above.
        unsafe { give_displaced_turn(s, d, prior) }
    }

    fn back(s: *mut ThreadControlBlock, c: *mut ThreadControlBlock) -> Returned
    {
        // SAFETY: as above.
        unsafe { return_turn(s, c) }
    }

    fn reclaim(s: *mut ThreadControlBlock, c: *mut ThreadControlBlock)
    {
        // SAFETY: as above.
        unsafe { reclaim_turn(s, c) }
    }

    fn tick(t: *mut ThreadControlBlock) -> TickCharge
    {
        // SAFETY: as above.
        unsafe { charge_tick(t) }
    }

    fn start(t: *mut ThreadControlBlock)
    {
        // SAFETY: as above.
        let level = unsafe { (*t).priority.load(Ordering::Relaxed) };
        // SAFETY: as above.
        unsafe { start_turn(t, level) }
    }

    fn quantum() -> u64
    {
        u64::from(super::super::quantum_ticks(LEVEL))
    }

    const LEVEL: u8 = 10;

    // Defect caught (#1732): a turn copied rather than moved (the caller keeps
    // its remainder while the server spends it, so a call gains the pair a
    // turn), the slice charged while a lent turn lasts, or the reply giving
    // back more or less than the server left.
    #[test]
    fn a_call_moves_the_callers_turn_to_the_server_and_the_reply_moves_it_back()
    {
        let caller = tcb(CALLER, LEVEL, 7);
        let server = tcb(SERVER, LEVEL, 4);
        lend(caller);
        assert_eq!((word(caller), slice(caller)), (7, 1));
        assert_eq!(take(server, caller), Some(0));
        assert_eq!(word(caller), 0);
        assert_eq!(word(server), lender_tag(CALLER) | 7);
        assert_eq!(tick(server), TickCharge::Callers);
        assert_eq!(tick(server), TickCharge::Callers);
        assert_eq!(slice(server), 4);
        assert_eq!(back(server, caller), Returned::InTime);
        assert_eq!((word(caller), word(server)), (5, 0));
        // The caller spends what came back, then its slice expires.
        for _ in 0..4
        {
            assert_eq!(tick(caller), TickCharge::OwnTurn);
        }
        assert_eq!(tick(caller), TickCharge::OwnTurnEnds);
        assert_eq!(tick(caller), TickCharge::Slice);
    }

    // Defect caught (#1732): a caller whose turn ran out during the request
    // passed again on a spent turn, which lets a caller that keeps calling
    // run ahead of the tail for good; or one sent back with no fresh turn,
    // so its slice expires a tick after it reaches the head.
    #[test]
    fn a_turn_that_runs_out_mid_request_sends_the_caller_round_with_a_fresh_one()
    {
        let caller = tcb(CALLER, LEVEL, 1);
        let server = tcb(SERVER, LEVEL, 4);
        lend(caller);
        assert_eq!(take(server, caller), Some(0));
        assert_eq!(tick(server), TickCharge::Callers);
        assert_eq!(tick(server), TickCharge::Slice);
        assert_eq!(back(server, caller), Returned::RanOut);
        assert_eq!((word(caller), word(server)), (0, 0));
        // The reply's tail link starts the caller's next turn.
        start(caller);
        assert_eq!(word(caller), quantum());
    }

    // Defect caught (#1732): a thread woken at the tail of its queue that
    // carries the rest of an old turn, so a call it makes soon after runs
    // out mid-request and waits a round of the queue; a tail wake of a server
    // that serves a call dropping the caller's turn it runs on; or an RT
    // thread given a turn.
    #[test]
    fn a_tail_wake_starts_a_fresh_turn_and_keeps_a_callers()
    {
        let thread = tcb(CALLER, LEVEL, 3);
        lend(thread);
        assert_eq!((word(thread), slice(thread)), (3, 1));
        start(thread);
        assert_eq!(word(thread), quantum());
        for _ in 1..quantum()
        {
            assert_eq!(tick(thread), TickCharge::OwnTurn);
        }
        assert_eq!(tick(thread), TickCharge::OwnTurnEnds);

        let caller = tcb(CALLER + 1, LEVEL, 5);
        let server = tcb(SERVER, LEVEL, 4);
        lend(caller);
        assert_eq!(take(server, caller), Some(0));
        start(server);
        assert_eq!(word(server), lender_tag(CALLER + 1) | 5);

        let rt = tcb(CALLER + 2, super::super::RT_PRIORITY_MIN, 10);
        start(rt);
        assert_eq!(word(rt), 0);
    }

    // Defect caught (#1732): a turn that runs on in full after the thread's
    // level changed, so a thread lowered to a shorter quantum, or raised into
    // the RT class, runs past what its new level allows; or a caller's turn cut
    // by its server's level.
    #[test]
    fn a_change_of_level_cuts_the_threads_own_turn_and_slice()
    {
        let low = LEVEL / 2;
        let rt = super::super::RT_PRIORITY_MIN;
        let cut = |t, level| {
            // SAFETY: a live TCB of this single-threaded test.
            unsafe { cut_to_level(t, level) };
        };
        let thread = tcb(CALLER, LEVEL, u32::from(LEVEL));
        start(thread);
        cut(thread, low);
        assert_eq!((word(thread), slice(thread)), (low.into(), low.into()));
        // A second cut, and one to a longer quantum, leave what is held.
        for level in [low, LEVEL]
        {
            cut(thread, level);
            assert_eq!((word(thread), slice(thread)), (low.into(), low.into()));
        }
        cut(thread, rt);
        assert_eq!((word(thread), slice(thread)), (0, low.into()));

        // A caller's turn is the caller's: a fair level of its server's
        // leaves it, a level outside the fair class spends it.
        let caller = tcb(CALLER + 1, LEVEL, 5);
        let server = tcb(SERVER, low, 4);
        lend(caller);
        assert_eq!(take(server, caller), Some(0));
        cut(server, 1);
        assert_eq!(
            (word(server), slice(server)),
            (lender_tag(CALLER + 1) | 5, 1)
        );
        cut(server, rt);
        assert_eq!(word(server), lender_tag(CALLER + 1));
        assert_eq!(back(server, caller), Returned::RanOut);
    }

    // Defect caught: a turn lent before a change of its owner's level given back
    // uncut, so a caller lowered while it waits runs on for the quantum of its
    // old level, one raised into the RT class runs a fair turn before its slice,
    // and so does a server raised there while its caller's turn is lent on.
    #[test]
    fn a_turn_that_comes_back_is_cut_to_the_level_its_owner_has_now()
    {
        let rt = super::super::RT_PRIORITY_MIN;
        let set = |t: *mut ThreadControlBlock, level: u8| {
            // SAFETY: a live TCB of this single-threaded test.
            unsafe { (*t).priority.store(level, Ordering::Relaxed) };
            // SAFETY: as above.
            unsafe { cut_to_level(t, level) };
        };
        for (level, left) in [(2, 2), (LEVEL, 6), (LEVEL + 5, 6), (rt, 0)]
        {
            for claimant in [false, true]
            {
                let caller = tcb(CALLER, LEVEL, 6);
                let server = tcb(SERVER, LEVEL, 4);
                lend(caller);
                assert_eq!(take(server, caller), Some(0));
                set(caller, level);
                if claimant
                {
                    reclaim(server, caller);
                }
                else
                {
                    assert_eq!(back(server, caller), Returned::InTime);
                }
                assert_eq!((word(caller), word(server)), (left, 0), "level {level}");
            }
        }

        // A caller's turn comes back whole to a server at a fair level, and
        // spent to one raised out of the class.
        for (level, left) in [(2, 6), (rt, 0)]
        {
            let caller = tcb(CALLER, LEVEL, 6);
            let first = tcb(SERVER, LEVEL, 4);
            let second = tcb(SERVER + 1, LEVEL, 4);
            lend(caller);
            assert_eq!(take(first, caller), Some(0));
            lend(first);
            assert_eq!(take(second, first), Some(0));
            set(first, level);
            assert_eq!(back(second, first), Returned::InTime);
            assert_eq!(word(first), lender_tag(CALLER) | left, "level {level}");
        }
    }

    // Defect caught (#1732): a claimant that ends a call while its server has
    // lent the caller's turn on to a call of its own, after which the nested
    // reply credits the rest of that turn to the server as its own, so the
    // server runs it and a full slice besides ahead of the queue.
    #[test]
    fn a_turn_lent_on_is_dropped_when_its_callers_call_ends_unanswered()
    {
        let caller = tcb(CALLER, LEVEL, 6);
        let first = tcb(SERVER, LEVEL, 4);
        let second = tcb(SERVER + 1, LEVEL, 4);
        lend(caller);
        assert_eq!(take(first, caller), Some(0));
        lend(first);
        assert_eq!(take(second, first), Some(0));
        reclaim(first, caller);
        let spent = spent_tag(lender_tag(CALLER));
        assert_eq!(word(first), spent);
        assert_eq!(word(caller), 0);
        assert_eq!(tick(second), TickCharge::Callers);
        assert_eq!(back(second, first), Returned::InTime);
        assert_eq!((word(first), slice(first)), (spent, 4));
        assert_eq!(tick(first), TickCharge::Slice);

        // A spent word stays until the server binds a call: its next call
        // lends no tick, as with a caller's turn that ran out, and a tail
        // wake keeps it.
        lend(first);
        assert_eq!((word(first), slice(first)), (spent, 4));
        start(first);
        assert_eq!(word(first), spent);
        let other = tcb(SERVER + 2, LEVEL, 4);
        lend(other);
        assert_eq!(take(first, other), Some(spent));
        reclaim(first, other);
        assert_eq!(word(other), 4);
        assert_eq!(tick(first), TickCharge::Slice);
        let ran_out = tcb(CALLER + 3, LEVEL, 1);
        lend(ran_out);
        assert_eq!(take(first, ran_out), Some(0));
        assert_eq!(tick(first), TickCharge::Callers);
        reclaim(first, ran_out);
        assert_eq!(word(first), spent_tag(lender_tag(CALLER + 3)));
        let slice_before = slice(first);
        lend(first);
        assert_eq!(
            (word(first), slice(first)),
            (spent_tag(lender_tag(CALLER + 3)), slice_before)
        );
        let marked = tcb(SERVER + 3, LEVEL, 2);
        // SAFETY: marked is a live TCB of this test.
        unsafe { (*marked).lent_turn.store(spent, Ordering::Relaxed) };
        start(marked);
        assert_eq!(word(marked), spent);
    }

    // Defect caught: a claimant on the caller's side that hands the turn back
    // before its claim and then loses the binding to a reply, after which the
    // reply passes a caller whose turn ran out ahead of its queue on its old
    // slice, or gives back ticks the hand-back already gave.
    #[test]
    fn a_reply_that_wins_after_a_hand_back_finds_the_turn_as_it_ran()
    {
        let caller = tcb(CALLER, LEVEL, 1);
        let server = tcb(SERVER, LEVEL, 4);
        lend(caller);
        assert_eq!(take(server, caller), Some(0));
        assert_eq!(tick(server), TickCharge::Callers);
        reclaim(server, caller);
        assert_eq!(back(server, caller), Returned::RanOut);
        assert_eq!((word(caller), word(server)), (0, 0));

        let caller = tcb(CALLER + 1, LEVEL, 6);
        let server = tcb(SERVER + 1, LEVEL, 4);
        lend(caller);
        assert_eq!(take(server, caller), Some(0));
        assert_eq!(tick(server), TickCharge::Callers);
        reclaim(server, caller);
        assert_eq!(word(caller), 5);
        assert_eq!(back(server, caller), Returned::NotHeld);
        assert_eq!((word(caller), word(server)), (5, 0));

        // A later claimant's hand-back moves nothing either.
        reclaim(server, caller);
        assert_eq!((word(caller), word(server)), (5, 0));
    }

    // Defect caught: a nested call or a tail wake of the server between a
    // caller-side hand-back that left the turn spent and a reply that still
    // wins the binding replaced the spent mark with a turn of the server's
    // own, so the reply found no turn and passed the caller whose turn ran
    // out ahead of its queue.
    #[test]
    fn a_spent_mark_lasts_through_a_nested_call_and_a_tail_wake()
    {
        let caller = tcb(CALLER, LEVEL, 1);
        let server = tcb(SERVER, LEVEL, 4);
        let nested = tcb(SERVER + 1, LEVEL, 4);
        lend(caller);
        assert_eq!(take(server, caller), Some(0));
        assert_eq!(tick(server), TickCharge::Callers);
        reclaim(server, caller);
        let spent = spent_tag(lender_tag(CALLER));
        assert_eq!(word(server), spent);
        lend(server);
        assert_eq!(take(nested, server), Some(0));
        assert_eq!(word(server), spent);
        assert_eq!(back(nested, server), Returned::RanOut);
        start(server);
        assert_eq!(word(server), spent);
        assert_eq!(back(server, caller), Returned::RanOut);
        assert_eq!((word(caller), word(server)), (0, 0));
    }

    // Defect caught: a spent mark that an ended call left in its server's word
    // and a later bind that moves no turn keeps, so the reply to the same
    // caller's later call, which lent nothing, reads that call's turn as run
    // out and sends the caller to the tail.
    #[test]
    fn a_bind_that_moves_no_turn_drops_a_spent_mark()
    {
        let rt = super::super::RT_PRIORITY_MIN;
        let caller = tcb(CALLER, LEVEL, 1);
        let server = tcb(SERVER, LEVEL, 4);
        lend(caller);
        assert_eq!(take(server, caller), Some(0));
        assert_eq!(tick(server), TickCharge::Callers);
        reclaim(server, caller);
        assert_ne!(word(server), 0);

        // SAFETY: caller is a live TCB of this test.
        unsafe { (*caller).priority.store(rt, Ordering::Relaxed) };
        assert_eq!(take(server, caller), None);
        assert_eq!(word(server), 0);
        assert_eq!(back(server, caller), Returned::NotHeld);

        // The same through the bind of a waiting server.
        let caller = tcb(CALLER + 1, LEVEL, 1);
        let server = tcb(SERVER + 1, LEVEL, 4);
        lend(caller);
        assert_eq!(take(server, caller), Some(0));
        assert_eq!(tick(server), TickCharge::Callers);
        reclaim(server, caller);
        // SAFETY: server is a live TCB of this test.
        unsafe { (*server).priority.store(rt, Ordering::Relaxed) };
        // SAFETY: as for take.
        assert_eq!(unsafe { lend_and_take_turn(server, caller) }, None);
        assert_eq!(word(server), 0);
        assert_eq!(back(server, caller), Returned::NotHeld);

        // A word that holds a turn is left as it is.
        let other = tcb(CALLER + 2, LEVEL, 3);
        let server = tcb(SERVER + 2, LEVEL, 4);
        lend(other);
        assert_eq!(take(server, other), Some(0));
        let held = word(server);
        let rt_caller = tcb(CALLER + 3, rt, 10);
        assert_eq!(take(server, rt_caller), None);
        assert_eq!(word(server), held);
    }

    // Defect caught (#1732): a server that calls on while it serves lending
    // its own slice instead of its caller's turn, or a turn given back to it
    // that loses its caller's tag, so the server's reply finds nothing to
    // give back.
    #[test]
    fn a_nested_call_lends_the_callers_turn_on_and_back()
    {
        let caller = tcb(CALLER, LEVEL, 6);
        let first = tcb(SERVER, LEVEL, 4);
        let second = tcb(SERVER + 1, LEVEL, 4);
        lend(caller);
        assert_eq!(take(first, caller), Some(0));
        lend(first);
        assert_eq!(slice(first), 4);
        assert_eq!(take(second, first), Some(0));
        assert_eq!(word(first), lender_tag(CALLER));
        assert_eq!(tick(second), TickCharge::Callers);
        assert_eq!(back(second, first), Returned::InTime);
        assert_eq!(word(first), lender_tag(CALLER) | 5);
        assert_eq!(back(first, caller), Returned::InTime);
        assert_eq!(word(caller), 5);
    }

    // Defect caught (#1732): a claimant that lost the binding to a later bind
    // moving the later caller's turn; a refused bind keeping the turn it took;
    // a rebind's displaced caller losing what was left of its turn; or a pair
    // not both fair moving a turn at all.
    #[test]
    fn only_the_holder_of_the_callers_tag_moves_its_turn()
    {
        let early = tcb(CALLER, LEVEL, 5);
        let late = tcb(CALLER + 1, LEVEL, 3);
        let server = tcb(SERVER, LEVEL, 4);
        lend(early);
        lend(late);
        assert_eq!(take(server, early), Some(0));
        let rebind = take(server, late);
        reclaim(server, early);
        assert_eq!(word(server), lender_tag(CALLER + 1) | 3);
        displaced(server, early, rebind);
        assert_eq!(word(early), 5);
        untake(server, late, rebind);
        assert_eq!(word(late), 3);
        assert_eq!(word(server), lender_tag(CALLER) | 5);

        let rt = tcb(CALLER + 2, super::super::RT_PRIORITY_MIN, 10);
        lend(rt);
        assert_eq!((word(rt), slice(rt)), (0, 10));
        assert_eq!(take(server, rt), None);
        assert_eq!(back(server, rt), Returned::NotHeld);
    }

    // Defect caught (#2612): a rebind whose turn moves and binding part, so that
    // the server is left with the turn of a caller it is not bound to.
    #[test]
    fn a_rebind_moves_the_binding_and_both_callers_turns()
    {
        let bound = |server: *mut ThreadControlBlock| {
            // SAFETY: a live TCB of the test.
            unsafe { (*server).reply_tcb.load(Ordering::Relaxed) }
        };
        let early = tcb(CALLER, LEVEL, 5);
        let late = tcb(CALLER + 1, LEVEL, 3);
        let server = tcb(SERVER, LEVEL, 4);
        lend(early);
        lend(late);
        // SAFETY: live TCBs of the test.
        assert!(unsafe { rebind_reply(server, early) }.is_null());
        assert_eq!(
            (bound(server), word(server)),
            (early, lender_tag(CALLER) | 5)
        );
        // SAFETY: as above.
        assert_eq!(unsafe { rebind_reply(server, late) }, early);
        assert_eq!(
            (bound(server), word(server)),
            (late, lender_tag(CALLER + 1) | 3)
        );
        assert_eq!((word(early), word(late)), (5, 0));
    }

    // Defect caught (PR #2623's review): a rebind that takes the new caller's
    // turn before it claims the binding it displaces, so that a claimant on the
    // displaced caller's side wins that binding with the turn already swapped out
    // of the server's word, and nobody gives it back.
    #[test]
    fn a_claim_beside_a_rebind_gives_the_displaced_callers_turn_back_once()
    {
        let early = tcb(CALLER, LEVEL, 5);
        let late = tcb(CALLER + 1, LEVEL, 3);
        let server = tcb(SERVER, LEVEL, 4);
        lend(early);
        lend(late);
        // SAFETY: live TCBs of the test.
        assert!(unsafe { rebind_reply(server, early) }.is_null());
        let mut won = false;
        // A claimant that re-read the binding before the rebind.
        // SAFETY: as above.
        let claim = || won = unsafe { claim_as_caller(server, early) };
        // SAFETY: as above.
        let displaced = unsafe { rebind_reply_with(server, late, claim) };
        assert!(!won, "the rebind claimed the binding first");
        assert_eq!(displaced, early);
        assert_eq!((word(early), word(late)), (5, 0));
        assert_eq!(word(server), lender_tag(CALLER + 1) | 3);
    }

    // Defect caught: a bind that moves no turn, over a call still unanswered,
    // leaving that call's turn with the server, which runs on it beside the
    // fresh turn its caller wakes on; or leaving a mark on one that ran out.
    #[test]
    fn a_bind_that_moves_no_turn_gives_a_displaced_callers_turn_back()
    {
        for spent in 0..=2
        {
            let early = tcb(CALLER, LEVEL, 2);
            let rt = tcb(CALLER + 1, super::super::RT_PRIORITY_MIN, 10);
            let server = tcb(SERVER, LEVEL, 4);
            lend(early);
            let _ = take(server, early);
            for _ in 0..spent
            {
                assert_eq!(tick(server), TickCharge::Callers);
            }
            let rebind = take(server, rt);
            assert_eq!(rebind, None);
            displaced(server, early, rebind);
            assert_eq!((word(early), word(server)), (2 - spent, 0));
        }
    }
}
