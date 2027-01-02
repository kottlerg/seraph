// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/sched/wait_protocol/model/mod.rs

//! The wait protocol as a state machine: the states, the steps and the
//! guarantees of `core/kernel/docs/wait-protocol.md`.
//!
//! A step is what one CPU does under one hold of a lock, or by one atomic
//! operation. Where the kernel picks by a policy (which waiter of a queue,
//! which CPU a wake links on, which queued thread runs next), a step has every
//! outcome the protocol allows, so a guarantee that holds here rests on no
//! policy. `conform.rs` checks the kernel's own code against the machine, and
//! `defects.rs` holds the past defects as rules taken away from it.

use super::conform::Kinds;
use super::stand::{Act, On, Scene, Told};
use core::fmt::Write as _;
use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{BuildHasher, BuildHasherDefault, Hasher};
use std::mem::{Discriminant, discriminant};

mod ends;
mod steps;
mod word;

/// The most threads and CPUs of a scene.
pub const THREADS: usize = 4;
pub const CPUS: usize = 3;
const ACTS: usize = 3;
const DEPTH: usize = 14;
/// The most members of the wait set.
pub const MEMBERS: usize = 3;

/// The tries on a busy lock that are more than a wait in turn takes.
const TRIES: u8 = 2;
/// The most ticks a timeout may come after its deadline.
const LATE: u8 = 2;

/// A thread, a CPU or a small count.
pub type T = u8;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Run
{
    Ready,
    Running,
    Blocked,
    Stopped,
    Exited,
    Freed,
}

/// The queue of an object that a waiting thread is linked in.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Queue
{
    Notification,
    Events,
    WaitSet,
    /// The callers no server has received.
    Send,
    Receive,
}

impl Queue
{
    pub const fn on(self) -> On
    {
        match self
        {
            Self::Notification => On::Notification,
            Self::Events => On::EventQueue,
            Self::WaitSet => On::WaitSet,
            Self::Send | Self::Receive => On::Endpoint,
        }
    }
}

/// What a blocked thread waits for.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Wait
{
    /// Its deadline alone, or nothing.
    None,
    At(Queue),
    /// The reply of the thread bound to the call; none once that thread is
    /// being freed.
    Reply(Option<T>),
}

/// Who ends a wait from outside, but a timer.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Mode
{
    Kill,
    Upcall,
    /// A change of the handler of the fault the thread waits for.
    Rebind,
}

/// How far the hold of a thread's address space is.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Hold
{
    Free,
    /// The holder waits for the thread to leave its CPU.
    Holding,
    Held,
}

/// Why a CPU looks for another thread to run.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Switch
{
    /// The CPU is taken from a thread that would run on.
    Yield,
    /// The thread waits, or has ended.
    Park,
}

/// The CPU a woken thread is linked on.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Place
{
    Any,
    /// Any but the waker's, which stays in the kernel.
    Elsewhere,
}

/// What a claimant does that found a thread in one step, and ends its wait in
/// another.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Aim
{
    /// A call of so many ticks claims the receiver whose record in a CPU's slot
    /// it holds, with no lock.
    Slot(u8),

    // ── Two holds in the place of one (`ClaimInHold`) ──
    Announce,
    Post(u8),
    /// A timer that has taken the deadline off its list.
    Time,
    Outside(Mode),
}

/// A switch under way to `next`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Flip
{
    next: T,
    /// The CPU's last thread handed it over, with its pin.
    was_passed: bool,
    from_idle: bool,
}

/// What the end of a call is to a thread that took its caller off the reply
/// link.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Taken
{
    /// The server answers with this label, and then receives for so many
    /// ticks, if it does.
    Answered(u16, Option<u8>),
    /// The server went on without an answer.
    Dropped,
    /// The server is being freed.
    Orphaned,
}

/// One step a CPU has still to take.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Do
{
    // ── A thread between two acts ──
    User,
    TakeUpcall,
    Begin,
    Leave,
    Say(Told),
    /// Take what ended the wait.
    Take,

    // ── Waits, and the events that end them ──
    Look(Queue, u8),
    Peek(On),
    Raise(u8),
    Announce,
    Post(u8),
    Sleep(u8),
    ListSleep,
    /// Link and wake a claimed thread.
    Wake(T, Place),
    Unpin(On),

    // ── Calls ──
    Call(u8),
    Bind(T, u8),
    CommitCall(T),
    Copy(T),
    HandOver(T),
    /// Drop the call's reference, and switch to the thread passed.
    Finish(T),
    LetGo,
    Seek(u8, Option<T>),
    ParkReceive(Option<T>),
    TryReceive,
    /// Without `BindInHold`: bind the caller that was taken off the queue in the
    /// hold before, and wake the one answered.
    Rebind(T, Option<T>),
    Answer(Option<u8>),
    Claim(Option<u8>),
    UseUnclaimed(T),
    /// A caller whose wait this server ended, used once more by it.
    Ended(T, Told),
    WakeCaller(T),
    MayYield,

    // ── The end of a wait from outside ──
    Upcall(T),
    Cancel(T, Mode),
    Pop,

    // ── The end of a thread ──
    Kill(T),
    OffCpu(T),
    Orphan(T),
    Unbind(T, T),
    Unsleep(T),
    Unpinned(T),
    Free(T),

    // ── A wait's end by the word of its thread, and what comes with it ──
    /// End the wait of the caller taken off the reply link, in the wait of this
    /// number.
    Own(T, u8, Taken),
    /// End the wait of this number of a thread found a step before.
    Strike(T, u8, Aim),
    /// Take the caller, whose wait ended from outside, off the reply link.
    Recall(T),
    /// Mark that the thread, whose wait is over, goes to leave its queue.
    Quit(T),
    LeaveQueue(T, Queue),
    /// Without `WaitInTurn`: the same, after so many tries on the object's lock.
    TryLeave(T, Queue, u8),
    /// Go on past waits that are over, for what an event left at the object or
    /// for a poll: the threads still to look at, a bit for each.
    Past(Queue, u8),
    /// The same in the wait set of the object, which the event names no other
    /// way.
    PastInSet(On, u8),
    /// The same for a post that has still to leave its entry.
    PostLate(u8, u8),
    /// The same for a post that found no room for it.
    PostFull(u8, u8),
    /// Finish the event of an interrupt that this CPU owes, before it runs
    /// user code or halts.
    GoOn,
    /// The object of that event is on no CPU's list any more.
    Unlist,
    /// Look on for a partner for this thread, which is linked at the endpoint and
    /// runs.
    Meet(Partner),
    /// Commit the wait of this caller, which was over, or with a server, when it
    /// looked for one in a further hold.
    CommitQueued,

    // ── The end of an object ──
    Close,
    NoReceivers,
    DropCap(On),
    Detach(On),
    Drain(On),
    FreeObject(On),

    // ── The switch ──
    Schedule(Switch, Option<T>),
    LinkPassed(T),
    /// Let the lock of a thread go that ended before its wake, and then set its
    /// phase to idle.
    LastTouch(T),
    Dispatch(Flip),
    SwitchIn(T),
    Publish(T),

    // ── Steps no scene of the kernel's code takes ──
    Spin,
    Hog,
    Hold(T),
    Settled(T),
    Release(T),
    Relink(T, u8),
    Evict(T),
    LinkEvicted(T),
    PollParked,
    Unlinked,
}

/// Whom a thread linked at the endpoint looks on for. The step names it, since an
/// event that ends the thread's wait meanwhile leaves nothing in the wait that
/// tells a call from a receive.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Partner
{
    /// A call looks for a server.
    Server,
    /// A receive looks for a caller. It names the caller it answered, if any.
    Caller(Option<T>),
}

/// What tells two steps apart as kinds: beside the step, the queue it goes to,
/// and who ends the wait.
pub type Kind = (Discriminant<Do>, Option<Queue>, Option<Discriminant<Mode>>);

impl Do
{
    /// Whether a thread whose next step this is can lose its CPU: between two
    /// calls, and at the switch of a wait it has committed. The kernel has the
    /// first alone. A switch at the second has to leave the wait as it is
    /// (`LeaveBlocked`).
    const fn is_gap(self) -> bool
    {
        matches!(self, Self::User | Self::Schedule(Switch::Park, None))
    }

    /// Whether interrupts open before this step, which goes on with an event in
    /// another hold.
    const fn is_window(self) -> bool
    {
        matches!(
            self,
            Self::Past(..) | Self::PastInSet(..) | Self::PostFull(..) | Self::Meet(_)
        )
    }

    /// Whether another thread waits for this step, or an event may be missed
    /// until it: the claim of a caller in hand, the leave of a queue, the rest
    /// of the way past waits that are over, what a claimed thread still needs
    /// until its wake, the hold of an object's lock that its end waits for, and
    /// the rest of the way into a wait.
    const fn is_awaited(self) -> bool
    {
        matches!(
            self,
            Self::Own(..)
                | Self::Strike(..)
                | Self::LeaveQueue(..)
                | Self::TryLeave(..)
                | Self::Past(..)
                | Self::PastInSet(..)
                | Self::PostLate(..)
                | Self::PostFull(..)
                | Self::Meet(_)
                | Self::CommitQueued
                | Self::Wake(..)
                | Self::LastTouch(_)
                | Self::Bind(..)
                | Self::CommitCall(_)
                | Self::HandOver(_)
                | Self::Finish(_)
                | Self::Schedule(_, Some(_))
                | Self::LinkPassed(_)
                | Self::Rebind(..)
                | Self::Seek(_, Some(_))
                | Self::ParkReceive(_)
                | Self::ListSleep
                | Self::WakeCaller(_)
        )
    }

    #[expect(
        clippy::wildcard_enum_match_arm,
        reason = "the other steps name neither"
    )]
    pub const fn kind(self) -> Kind
    {
        let (queue, mode) = match self
        {
            Self::Look(queue, _) | Self::Past(queue, _) => (Some(queue), None),
            Self::Cancel(_, mode) => (None, Some(mode)),
            _ => (None, None),
        };
        let mode = match mode
        {
            Some(mode) => Some(discriminant(&mode)),
            None => None,
        };
        (discriminant(&self), queue, mode)
    }
}

/// The steps still to take, the next one last.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Todo
{
    steps: [Do; DEPTH],
    len: u8,
}

impl Todo
{
    const NONE: Self = Self {
        steps: [Do::User; DEPTH],
        len: 0,
    };

    fn top(&self) -> Option<Do>
    {
        self.steps[..usize::from(self.len)].last().copied()
    }

    /// Have `steps` come next, in their order.
    fn then(&mut self, steps: &[Do])
    {
        for &step in steps.iter().rev()
        {
            self.steps[usize::from(self.len)] = step;
            self.len += 1;
        }
    }

    fn pop(&mut self)
    {
        self.len -= 1;
        // A spent entry must not tell two equal states apart.
        self.steps[usize::from(self.len)] = Do::User;
    }

    fn has(&self, test: impl Fn(Do) -> bool) -> bool
    {
        self.steps[..usize::from(self.len)]
            .iter()
            .any(|&step| test(step))
    }
}

impl core::fmt::Debug for Todo
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result
    {
        f.debug_list()
            .entries(self.steps[..usize::from(self.len)].iter().rev())
            .finish()
    }
}

/// Where the wait of a thread stands: a part of its word.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Phase
{
    /// It has none, or its last is over and nobody owes it a wake.
    Idle,
    Waiting,
    /// One event has ended it, and still owes the thread its wake.
    Ended,
}

/// How a queue, or a CPU's slot, has a thread.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Link
{
    None,
    Linked,
    /// Its wait is over, and somebody is about to take it off.
    Leaving,
    /// A call has its record in the slot, and has yet to end its wait.
    InHand,
}

/// What shows of a thread's word, and of what it names.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Word
{
    pub phase: Phase,
    pub link: Link,
    /// A server has it.
    pub bound: bool,
}

#[expect(
    clippy::struct_excessive_bools,
    reason = "marks of the protocol that change apart from each other"
)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Thread
{
    pub run: Run,
    /// The CPU whose queue links the thread, or that ran it last.
    pub on: u8,
    pub queued: bool,
    /// Its registers are saved: another CPU may run it.
    pub saved: bool,
    pub wait: Wait,
    pub linked: Option<Queue>,
    /// The number of its waits. The word does not hold it: it is there to check
    /// that no event ends another wait than the one it came for.
    number: u8,
    /// The tick that ends its wait, 0 for none.
    pub deadline: u8,
    timer: u8,
    listed: bool,
    pub upcall: bool,
    /// The caller that waits for its reply.
    pub owes: Option<T>,
    phase: Phase,
    told: Option<Told>,
    /// The label of the call it received last.
    answer: Option<u16>,
    pub hold: Hold,
    /// The hold found it running or waiting: it stops where it would next be
    /// ready.
    marked: bool,
    /// The wake of its fault, unhandled, let it through a hold: it only exits.
    exits: bool,
    /// Its server runs on its turn.
    lent: bool,
    /// A server has it on its reply link, or in hand on the way off it.
    bound: bool,
    /// It, or who ended its wait, is about to take it off its queue under the
    /// lock.
    leaving: bool,
    /// It ended its wait at its commit, and leaves its queue when it goes on.
    refused: bool,
    /// A call holds its record in a CPU's slot.
    held: bool,
    /// A queue links it, and its word does not say so.
    unmarked: bool,
    /// The threads its receive or its call has still to look at, in the queue
    /// it looks for a partner in: a bit for each.
    seen: u8,
    act: u8,
    pub said: [Option<Told>; ACTS],
    todo: Todo,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Cpu
{
    /// None for its idle thread.
    pub current: Option<T>,
    pub now: u8,
    ticks: u8,
    preempts: u8,
    /// The interrupts of a device it has still to take: each sends its bit.
    lines: u8,
    /// Its stop may still be asked for.
    stops: bool,
    /// It has stopped, and starts again at some point.
    stopped: bool,
    /// The steps of an interrupt or a switch, before those of its thread.
    todo: Todo,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Object
{
    capability: bool,
    refs: u8,
    pub freed: bool,
    /// The bits, or the entries, there to take.
    pub level: u8,
    member: bool,
}

/// The rest of an interrupt's event.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct Owed
{
    /// The CPU whose list holds the notification.
    cpu: u8,
    /// What goes on with it.
    step: Do,
    /// An interrupt came while it was on the list. The model takes each such
    /// interrupt as one that came after the finish began.
    again: bool,
    /// The CPU finished it as far as it was when it began, and may run user code
    /// before it goes on.
    later: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct State
{
    pub threads: [Thread; THREADS],
    pub cpus: [Cpu; CPUS],
    pub objects: [Object; 4],
    /// The endpoint's receive capability is closed, and counts no more.
    closed: bool,
    receivers: bool,
    /// The rest of an interrupt's event, which a CPU has on its list.
    owed: Option<Owed>,
    /// The notification is marked as listed, and is on no list.
    listed_late: bool,
    /// The ready ring of the wait set: the members that an arrival queued, by
    /// their places in the scene, the next one to look at first.
    ring: [Option<u8>; MEMBERS],
}

/// A guarantee that does not hold.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Broken
{
    /// Two events ended one wait.
    TwoEnds,
    /// An event ended another wait than the one it came for.
    WrongWait,
    /// A wait was given two results, or one by an event that did not end it.
    ForeignResult,
    /// A wait ended with no result.
    NoResult,
    /// A wake came for a wait that was over.
    LateWake,
    /// A queue links a thread that does not wait there.
    StaleLink,
    /// A run queue links a thread that is not ready, or that runs.
    StaleQueued,
    /// Two CPUs run one thread.
    TwoCpus,
    /// A CPU runs a thread whose registers are not saved.
    Unsaved,
    /// Freed memory is reached, or something still names what is freed.
    Freed,
    /// A CPU waits in the kernel for what does not come.
    Stuck,
    /// A thread waits for what has come.
    Missed,
    /// A CPU tries a lock again and again with interrupts masked, a timeout
    /// stays off while another CPU keeps a lock busy, or an event lasts for as
    /// long as others add to what it goes past.
    Unbounded,
    /// An upcall ended a call.
    CutCall,
    /// The cancel of a fault's wait ended its thread.
    LostFault,
    /// A held thread runs, or may, and not only to exit.
    HeldRuns,
    /// A teardown left the thread it woke behind its own waits.
    Stranded,
    /// A caller goes on while its server runs on its turn.
    LentOut,
}

/// A rule of the protocol: each keeps a past defect from coming back, but those
/// from [`Self::QuitBeforeNext`] on, which the end of a wait by one word needs.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Rule
{
    /// A change of priority moves the thread under its own lock.
    PriorityUnderLock,
    /// A CPU with a save of its own to publish waits for no other's.
    DeferUnsaved,
    /// A thread runs only once its registers are saved.
    AwaitSave,
    /// A server binds a queued caller in the hold that takes it off the queue.
    BindInHold,
    /// A schedule requeues no thread that waits.
    LeaveBlocked,
    /// A schedule requeues no thread another CPU has.
    LeaveOwned,
    /// A server that finds its caller's wait over takes its name off the caller
    /// before it lets the caller go.
    UnbindServer,
    /// A release is refused until the hold has seen the thread leave its CPU.
    ReleaseAfterHold,
    /// A dying server looks for its caller after the last call that ended its
    /// receive has bound one.
    BinderFirst,
    /// A teardown wakes a caller on another CPU than its own.
    WakeElsewhere,
    /// A poll never parks.
    PollIsNoWait,
    /// A cancel leaves the result it ended the wait with.
    CancelTells,
    /// A replier uses its caller only after it ended the caller's wait.
    ClaimBeforeUse,
    /// A fault's delivery pins its handler's endpoint.
    FaultPinsEndpoint,
    /// An upcall ends no call.
    UpcallSparesCalls,
    /// A fault whose wait is cancelled is delivered again.
    FaultMadeAgain,
    /// The wait of a dying thread ends in the hold that marks it exited.
    CancelBeforeExit,
    /// A receiver moved from a CPU's slot to the queue can be claimed all
    /// along.
    EvictedIsClaimable,
    /// Who takes a thread off its queue waits its turn for the lock, and does not
    /// try it again and again.
    WaitInTurn,
    /// A timer ends a wait with no lock of the object.
    TimerTakesNoLock,
    /// A thread leaves the queue of a wait that is over before it goes on.
    QuitBeforeNext,
    /// Who ends a wait from outside takes the thread off its queue, but a
    /// timer.
    OutsiderQuits,
    /// A thread that is about to leave its queue is left to do so, and the end
    /// of the object waits for it.
    SpareLeaving,
    /// A caller goes on only once no server has it in hand.
    AwaitServer,
    /// Who frees a thread waits for the wake that the event which ended its
    /// wait still owes it.
    AwaitWake,
    /// An event sets the phase of a thread that can run on to idle in the hold
    /// that lets it, and not after that.
    IdleInHold,
    /// A thread passed to a switch keeps its phase until the switch, or the
    /// link in its place.
    PinToSwitch,
    /// The phase of a thread that has ended goes as the last touch of it.
    TouchLast,
    /// A CPU is taken from a thread only between two of its calls, or once it
    /// has committed a wait and owes no other thread a step.
    StayOn,
    /// An event that goes on past waits in a wait set reads the set's name again
    /// from its object in each hold, which alone keeps the set.
    RereadSet,
    /// One hold takes a bounded number of waits that are over off a queue.
    PastInTurns,
    /// An event is at the object before it goes on past waits that are over.
    OfferFirst,
    /// An event goes past no wait that was linked after it came.
    StopAtLater,
    /// A claimant ends a wait in the hold in which it finds the thread: a wait
    /// needs no number.
    ClaimInHold,
    /// A thread leaves a CPU's slot only once no call holds its record there,
    /// which a call takes with no lock.
    AwaitRecord,
    /// The end of an event leaves the marks of the link in the word.
    KeepMarks,
    /// A post that finds no room goes past the waits that are over before it
    /// gives up.
    FullGoesPast,
    /// A post that finds room only in a later hold starts again with every thread
    /// that waits by then.
    StartAgain,
    /// A CPU finishes the event of an interrupt before it runs user code or
    /// halts.
    FinishEvent,
    /// The object of an interrupt's event is off the CPU's list in the hold that
    /// finds nothing left to do.
    UnlistInHold,
    /// A CPU does not stop while it owes an event the rest.
    StopClear,
    /// A CPU that finishes an event goes no further for an interrupt that came
    /// since it began: it runs on, and finishes that one's later.
    FinishOneRound,
    /// An idle CPU does not halt while it owes an event the rest: no tick comes
    /// to it.
    HaltClear,
    /// An event at a member of a wait set queues the member on the set's ready
    /// ring, whether a thread waits there or not: a wait looks nowhere else.
    QueueMember,
    /// A wait that takes a member's badge leaves the member its entry, since what
    /// the member holds is still there.
    KeepEntry,
}

/// What a scene leads to.
pub struct Explored
{
    pub kinds: Kinds,
    /// A CPU stopped with a thread in its queue, and one with a deadline on its
    /// timer.
    pub kept: bool,
    /// What the threads were told, for each way the scene ends.
    pub ends: HashSet<[[Option<Told>; ACTS]; THREADS]>,
}

/// A scene, and the protocol it runs under.
#[derive(Clone, Copy)]
pub struct Model
{
    pub scene: Scene,
    /// The times each CPU's timer preempts the thread it runs.
    pub preempts: [u8; CPUS],
    /// The interrupts of a device each CPU takes, each of which sends a bit.
    pub lines: [u8; CPUS],
    /// The CPUs that may be stopped once, whatever they queue.
    pub stops: [bool; CPUS],
    /// The entries the event queue has room for.
    pub room: u32,
    /// The rule taken away, if one is.
    pub without: Option<Rule>,
}

/// A number of a scene: a thread, a CPU, a tick, a bit.
pub fn small<N: TryInto<u8>>(n: N) -> u8
{
    n.try_into().ok().expect("a scene's numbers are small")
}

/// A word a thread was told: a label, some bits, an entry or a badge.
pub fn short<N: TryInto<u16>>(n: N) -> u16
{
    n.try_into().ok().expect("a scene's words are short")
}

/// The hash states are told apart by: that of the standard library costs more
/// than the steps do.
#[derive(Default)]
pub struct Mix(u64);

impl Hasher for Mix
{
    fn write(&mut self, bytes: &[u8])
    {
        for chunk in bytes.chunks(8)
        {
            let mut word = [0; 8];
            word[..chunk.len()].copy_from_slice(chunk);
            self.write_u64(u64::from_le_bytes(word));
        }
    }

    fn write_u8(&mut self, i: u8)
    {
        self.write_u64(u64::from(i));
    }

    fn write_u16(&mut self, i: u16)
    {
        self.write_u64(u64::from(i));
    }

    fn write_u64(&mut self, i: u64)
    {
        // Both halves of the product, so that every bit reaches every other.
        let product = u128::from(self.0 ^ i ^ 0x9E37_79B9_7F4A_7C15) * 0xD6E8_FEB8_6659_FD93;
        self.0 = (product as u64) ^ ((product >> 64) as u64);
    }

    fn finish(&self) -> u64
    {
        self.0
    }
}

/// What tells `state` from the others.
pub fn key_of(state: &State) -> u64
{
    BuildHasherDefault::<Mix>::default().hash_one(state)
}

/// The object whose lock a step takes.
#[expect(
    clippy::wildcard_enum_match_arm,
    reason = "every other kind of step takes no object's lock"
)]
const fn takes(step: Do) -> Option<On>
{
    match step
    {
        Do::Look(queue, _)
        | Do::LeaveQueue(_, queue)
        | Do::TryLeave(_, queue, _)
        | Do::Past(queue, _) => Some(queue.on()),
        Do::Peek(on) | Do::Detach(on) | Do::Drain(on) | Do::PastInSet(on, _) => Some(on),
        Do::Announce | Do::GoOn => Some(On::Notification),
        Do::Post(_) | Do::PostLate(..) | Do::PostFull(..) | Do::PollParked => Some(On::EventQueue),
        Do::Call(_) | Do::Seek(..) | Do::TryReceive | Do::Meet(_) => Some(On::Endpoint),
        _ => None,
    }
}

type Step = Result<(), Broken>;

/// Whose event goes past waits that are over.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Whose
{
    /// A thread's: it goes on by itself.
    Thread,
    /// An interrupt's: what one hold leaves of it, the CPU owes.
    Interrupt,
    /// The rest of an interrupt's, which the CPU owed.
    Owed,
}

/// A step under way: the state it changes, and what is added to the outcomes.
struct Taking<'a>
{
    model: &'a Model,
    s: State,
    cpu: usize,
    /// The step came from the CPU's own steps, not from its thread's.
    masked: bool,
    whose: Whose,
    out: &'a mut Vec<State>,
}

impl Thread
{
    pub fn word(&self) -> Word
    {
        let link = match self.linked
        {
            None => Link::None,
            Some(_) if self.held => Link::InHand,
            Some(_) if self.leaving => Link::Leaving,
            Some(_) => Link::Linked,
        };
        Word {
            phase: self.phase,
            link,
            bound: self.bound,
        }
    }

    /// How many acts have ended, and how the last one did.
    pub fn told_last(&self) -> (u8, Option<Told>)
    {
        let last = self.act.checked_sub(1);
        (self.act, last.and_then(|at| self.said[usize::from(at)]))
    }
}

impl Model
{
    /// The protocol as it is, in this scene.
    pub const fn of(scene: Scene) -> Self
    {
        Self {
            scene,
            preempts: [0; CPUS],
            lines: [0; CPUS],
            stops: [false; CPUS],
            room: u8::BITS,
            without: None,
        }
    }

    pub fn start(&self) -> State
    {
        let scene = &self.scene;
        let mut first = [None; CPUS];
        for (at, does) in scene.threads.iter().enumerate()
        {
            first[does.on].get_or_insert(small(at));
        }
        let mut idle = Todo::NONE;
        idle.then(&[Do::User]);
        State {
            threads: core::array::from_fn(|at| {
                let does = scene.threads.get(at);
                let on = does.map_or(0, |d| d.on);
                let runs = first[on] == Some(small(at));
                Thread {
                    run: match does
                    {
                        None => Run::Freed,
                        Some(_) if runs => Run::Running,
                        Some(_) => Run::Ready,
                    },
                    on: small(on),
                    queued: does.is_some() && !runs,
                    saved: true,
                    wait: Wait::None,
                    linked: None,
                    number: 0,
                    deadline: 0,
                    timer: 0,
                    listed: false,
                    upcall: false,
                    owes: None,
                    phase: Phase::Idle,
                    told: None,
                    answer: None,
                    hold: Hold::Free,
                    marked: false,
                    exits: false,
                    lent: false,
                    bound: false,
                    leaving: false,
                    refused: false,
                    held: false,
                    unmarked: false,
                    seen: 0,
                    act: 0,
                    said: [None; ACTS],
                    todo: if does.is_some() { idle } else { Todo::NONE },
                }
            }),
            cpus: core::array::from_fn(|cpu| Cpu {
                current: first[cpu],
                now: 0,
                ticks: small(scene.ticks.get(cpu).copied().unwrap_or(0)),
                preempts: self.preempts[cpu],
                lines: self.lines[cpu],
                stops: self.stops[cpu],
                stopped: false,
                todo: Todo::NONE,
            }),
            objects: [On::Notification, On::EventQueue, On::WaitSet, On::Endpoint].map(|on| {
                Object {
                    capability: true,
                    refs: 0,
                    freed: false,
                    level: 0,
                    member: scene.members.contains(&on),
                }
            }),
            closed: false,
            receivers: true,
            owed: None,
            listed_late: false,
            ring: [None; MEMBERS],
        }
    }

    fn keeps(&self, rule: Rule) -> bool
    {
        self.without != Some(rule)
    }

    fn acts(&self, at: T) -> &'static [Act]
    {
        self.scene.threads[usize::from(at)].acts
    }

    /// Whether the scene drops the object's capability: without that, its
    /// references are no steps.
    fn drops(&self, on: On) -> bool
    {
        (0..self.scene.threads.len()).any(|at| self.acts(small(at)).contains(&Act::Drop(on)))
    }

    /// Add to `out` every state that one step of `cpu` leads to.
    pub fn steps(&self, s: &State, cpu: usize, out: &mut Vec<State>) -> Step
    {
        let own = &s.cpus[cpu];
        let mut taking = Taking {
            model: self,
            s: *s,
            cpu,
            masked: true,
            whose: Whose::Thread,
            out,
        };
        if own.stopped
        {
            taking.start();
            return Ok(());
        }
        if let Some(step) = own.todo.top()
        {
            return taking.step(step);
        }
        let owes = s.owes_event(cpu);
        if owes && self.keeps(Rule::FinishEvent)
        {
            if own.lines > 0
            {
                taking.interrupt();
                taking.s = *s;
            }
            if own.current.is_none() && !self.keeps(Rule::StopClear)
            {
                taking.stop();
                taking.s = *s;
            }
            let later = s.owed.is_some_and(|owed| owed.later);
            if !later || own.current.is_some() || self.keeps(Rule::HaltClear)
            {
                taking.go_on()?;
            }
            if !later
            {
                return Ok(());
            }
            taking.s = *s;
        }
        let Some(current) = own.current
        else
        {
            if !owes
            {
                taking.stop();
                taking.s = *s;
            }
            if own.lines > 0
            {
                taking.interrupt();
                taking.s = *s;
            }
            if own.ticks > 0
            {
                taking.tick();
                taking.s = *s;
            }
            if s.threads
                .iter()
                .any(|th| th.queued && usize::from(th.on) == cpu)
            {
                taking.schedule(Switch::Yield, None)?;
            }
            return Ok(());
        };
        taking.masked = false;
        let th = &s.threads[usize::from(current)];
        let step = th.todo.top().expect("a running thread has a step");
        let gap = step.is_gap() && !th.todo.has(Do::is_awaited);
        // Who asks for the CPU's stop takes the thread off it too.
        if own.stops && gap || own.preempts > 0 && (gap || !self.keeps(Rule::StayOn))
        {
            let left = &mut taking.s.cpus[cpu].preempts;
            *left = left.saturating_sub(1);
            taking.then(&[Do::Schedule(Switch::Yield, None)]);
            taking.done();
            taking.s = *s;
        }
        taking.step(step)
    }

    /// Whether the next step of `cpu` neither reads nor changes what another
    /// CPU's step does, nor what a guarantee is about: the others may then wait
    /// for it, and no state is missed that tells.
    fn is_own(&self, s: &State, cpu: usize) -> bool
    {
        match s.next_of(cpu)
        {
            Some(Do::Say(_) | Do::MayYield) => true,
            Some(Do::Unpin(on)) => !self.drops(on),
            _ => false,
        }
    }

    /// The guarantees that hold in every state.
    fn check(s: &State) -> Step
    {
        for (at, th) in s.threads.iter().enumerate()
        {
            let runs_on = |cpu: &&Cpu| {
                cpu.current == Some(small(at))
                    && !cpu
                        .todo
                        .has(|step| matches!(step, Do::Dispatch(..) | Do::SwitchIn(_)))
            };
            if s.cpus.iter().filter(runs_on).count() > 1
            {
                return Err(Broken::TwoCpus);
            }
            if th.queued && th.run != Run::Ready
            {
                return Err(Broken::StaleQueued);
            }
            if th.hold == Hold::Held && !th.exits && matches!(th.run, Run::Ready | Run::Running)
            {
                return Err(Broken::HeldRuns);
            }
            let parks = th.todo.has(|step| {
                matches!(
                    step,
                    Do::ParkReceive(_)
                        | Do::Meet(_)
                        | Do::PastInSet(On::Endpoint, _)
                        | Do::CommitQueued
                )
            });
            // After a timeout, and after a wait that it ended itself, the thread
            // leaves its queue. Any other end from outside does it at once.
            let quits = th.told == Some(Told::Interrupted) && th.run != Run::Blocked && !th.refused;
            if let Some(queue) = th.linked
                && !(th.run == Run::Blocked && th.wait == Wait::At(queue)
                    || parks
                    || th.phase != Phase::Waiting && (!quits || th.leaving))
            {
                return Err(Broken::StaleLink);
            }
            if th.unmarked && th.linked.is_some()
            {
                return Err(Broken::StaleLink);
            }
            let runs = s.cpus.iter().any(|cpu| cpu.current == Some(small(at)));
            if !runs && th.todo.has(Do::is_awaited)
            {
                return Err(Broken::Unbounded);
            }
        }
        Ok(())
    }

    /// The guarantees of a state in which no CPU has a step to take, but a
    /// stopped one, which may start: only the threads it queues and the
    /// deadlines of its timer wait for that.
    fn check_end(&self, s: &State) -> Step
    {
        let stuck = |cpu: &Cpu| {
            cpu.todo.top().is_some()
                || cpu.current.is_some_and(|at| {
                    let th = &s.threads[usize::from(at)];
                    !matches!(th.todo.top(), Some(Do::Spin | Do::Hog))
                })
        };
        if s.cpus.iter().any(stuck)
        {
            return Err(Broken::Stuck);
        }
        if s.owed.is_some()
        {
            return Err(Broken::Missed);
        }
        let linked = |queue| {
            s.threads
                .iter()
                .any(|th| th.linked == Some(queue) && th.phase == Phase::Waiting)
        };
        // What a waiting thread could take there: of an endpoint, a call whose wait
        // is not over.
        let offered = |on| match on
        {
            On::Endpoint => linked(Queue::Send),
            On::Notification | On::EventQueue | On::WaitSet => s.is_ready(on),
        };
        for (at, th) in s.threads.iter().enumerate()
        {
            if th.run == Run::Ready
            {
                if th.queued && s.cpus[usize::from(th.on)].stopped
                {
                    continue;
                }
                return Err(Broken::Missed);
            }
            if th.run != Run::Blocked
            {
                continue;
            }
            let late = th.deadline != 0 && th.deadline <= s.cpus[usize::from(th.timer)].now;
            let came = match th.wait
            {
                Wait::None => th.deadline == 0,
                Wait::At(Queue::Send) => linked(Queue::Receive),
                Wait::At(Queue::WaitSet) => self
                    .scene
                    .members
                    .iter()
                    .any(|&on| s.objects[on as usize].member && offered(on)),
                Wait::At(queue) => th.linked != Some(queue) || offered(queue.on()),
                Wait::Reply(_) => !s.threads.iter().any(|by| by.owes == Some(small(at))),
            };
            if late || came
            {
                return Err(Broken::Missed);
            }
            if th.phase != Phase::Waiting || th.bound != matches!(th.wait, Wait::Reply(_))
            {
                return Err(Broken::Stuck);
            }
        }
        Ok(())
    }

    /// Visit every state the scene can reach, and return what it leads to, or a
    /// guarantee that does not hold and the way there.
    pub fn explore(&self, most: usize) -> Result<Explored, (Broken, String)>
    {
        let start = self.start();
        // By its hash: the CPU that took a step here, and from which state.
        let mut seen: HashMap<u64, (u64, u8)> = HashMap::new();
        let mut next = VecDeque::from([start]);
        seen.insert(key_of(&start), (0, 0));
        let mut kinds = Kinds::new();
        let mut ends = HashSet::new();
        let mut kept = false;
        let mut out = Vec::new();
        while let Some(state) = next.pop_front()
        {
            let from = key_of(&state);
            let fail = |broken, last: &State, seen: &HashMap<u64, (u64, u8)>| {
                Err((broken, self.way_to(from, last, seen)))
            };
            kept |= (0..self.scene.cpus).any(|cpu| state.is_kept(cpu));
            // No CPU has a step, but a stopped one: and not even such a one.
            let (mut rests, mut ended) = (true, true);
            let own = (0..self.scene.cpus).find(|&cpu| self.is_own(&state, cpu));
            let cpus = own.map_or(0..self.scene.cpus, |cpu| cpu..cpu + 1);
            for cpu in cpus
            {
                out.clear();
                if let Err(broken) = self.steps(&state, cpu, &mut out)
                {
                    return fail(broken, &state, &seen);
                }
                rests &= out.is_empty() || state.cpus[cpu].stopped;
                ended &= out.is_empty();
                if !out.is_empty()
                    && let Some(step) = state.next_of(cpu)
                {
                    kinds.entry(step.kind()).or_insert(step);
                }
                for &to in &out
                {
                    let key = key_of(&to);
                    if seen.contains_key(&key)
                    {
                        continue;
                    }
                    seen.insert(key, (from, small(cpu)));
                    if let Err(broken) = Self::check(&to)
                    {
                        return fail(broken, &to, &seen);
                    }
                    next.push_back(to);
                }
            }
            if rests && let Err(broken) = self.check_end(&state)
            {
                return fail(broken, &state, &seen);
            }
            if ended
            {
                ends.insert(state.threads.map(|th| th.said));
            }
            assert!(seen.len() <= most, "more than {most} states");
        }
        Ok(Explored { kinds, kept, ends })
    }

    /// The steps that led to the state of this hash, and the state `last`.
    fn way_to(&self, to: u64, last: &State, seen: &HashMap<u64, (u64, u8)>) -> String
    {
        let mut way = Vec::new();
        let mut at = to;
        while let Some(&(from, cpu)) = seen.get(&at)
            && from != 0
        {
            way.push((at, cpu));
            at = from;
        }
        let mut state = self.start();
        let mut out = Vec::new();
        let mut report = String::new();
        for (key, cpu) in way.into_iter().rev()
        {
            let cpu = usize::from(cpu);
            let _ = writeln!(report, "  cpu{cpu} {:?}", state.next_of(cpu));
            out.clear();
            let _ = self.steps(&state, cpu, &mut out);
            state = *out
                .iter()
                .find(|s| key_of(s) == key)
                .expect("the way back holds");
        }
        report + &format!("  {last:#?}")
    }
}

impl State
{
    /// Queue the member at `place` on the ready ring, unless it has its entry.
    fn queue_member(&mut self, place: u8)
    {
        if !self.ring.contains(&Some(place))
        {
            let end = self.ring.iter().position(Option::is_none);
            self.ring[end.expect("a place for each member")] = Some(place);
        }
    }

    /// Take the entry of the member at `place` off the ready ring, if it has one.
    fn drop_entry(&mut self, place: u8)
    {
        if let Some(at) = self.ring.iter().position(|&entry| entry == Some(place))
        {
            self.ring[at..].rotate_left(1);
            self.ring[MEMBERS - 1] = None;
        }
    }

    /// Whether `on` has something to take, as a wait set finds it: an endpoint has
    /// it while a caller is linked there, one whose wait is over included.
    fn is_ready(&self, on: On) -> bool
    {
        let object = &self.objects[on as usize];
        !object.freed
            && match on
            {
                On::Notification | On::EventQueue => object.level != 0,
                On::WaitSet => false,
                On::Endpoint => self.threads.iter().any(|th| th.linked == Some(Queue::Send)),
            }
    }

    /// The step `cpu` takes next, unless a tick comes first; none when idle.
    pub fn next_of(&self, cpu: usize) -> Option<Do>
    {
        let own = &self.cpus[cpu];
        own.todo.top().or_else(|| {
            if self.owes_event(cpu)
            {
                return Some(Do::GoOn);
            }
            own.current
                .and_then(|at| self.threads[usize::from(at)].todo.top())
        })
    }

    /// Whether `cpu` has stopped with a thread in its queue, and one with a
    /// deadline on its timer.
    fn is_kept(&self, cpu: usize) -> bool
    {
        let mine = |of: u8| usize::from(of) == cpu;
        self.cpus[cpu].stopped
            && self.threads.iter().any(|th| th.queued && mine(th.on))
            && self.threads.iter().any(|th| th.listed && mine(th.timer))
    }

    /// Whether `cpu` owes an interrupt's event the rest, and is idle or about to
    /// run user code.
    fn owes_event(&self, cpu: usize) -> bool
    {
        let returns = |at: T| {
            let next = self.threads[usize::from(at)].todo.top();
            matches!(next, Some(Do::User | Do::Spin | Do::Hog))
        };
        self.owed.is_some_and(|owed| usize::from(owed.cpu) == cpu)
            && self.cpus[cpu].current.is_none_or(returns)
    }

    /// Whether some CPU still has a step that satisfies `test`.
    fn any_step(&self, test: impl Fn(Do) -> bool) -> bool
    {
        self.cpus.iter().any(|cpu| cpu.todo.has(&test))
            || self.threads.iter().any(|th| th.todo.has(&test))
    }

    fn linked(&self, queue: Queue) -> Vec<T>
    {
        (0..THREADS)
            .filter(|&at| self.threads[at].linked == Some(queue))
            .map(small)
            .collect()
    }
}

#[cfg(test)]
mod tests
{
    use super::{Do, On, Partner, Queue, takes};

    // Defect guarded: a step that goes on past waits that are over, in a further hold
    // of its object's lock, was taken for one that holds none, so a scene without
    // `WaitInTurn` or `TimerTakesNoLock` found the lock free there.
    #[test]
    fn a_step_past_waits_that_are_over_takes_its_objects_lock()
    {
        for (step, on) in [
            (Do::Past(Queue::Notification, 0), On::Notification),
            (Do::Past(Queue::Events, 0), On::EventQueue),
            (Do::Past(Queue::Send, 0), On::Endpoint),
            (Do::PastInSet(On::Notification, 0), On::Notification),
            (Do::PastInSet(On::Endpoint, 0), On::Endpoint),
            (Do::PostLate(0, 0), On::EventQueue),
            (Do::PostFull(0, 0), On::EventQueue),
            (Do::Meet(Partner::Server), On::Endpoint),
            (Do::Meet(Partner::Caller(None)), On::Endpoint),
            (Do::GoOn, On::Notification),
        ]
        {
            assert_eq!(takes(step), Some(on), "{step:?}");
        }
    }
}
