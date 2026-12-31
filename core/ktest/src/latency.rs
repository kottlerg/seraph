// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/latency.rs

//! Interrupt-latency rig of the cases that show a syscall whose length the
//! caller chooses taking interrupts between its batches.
//!
//! A probe pinned to [`PROBE_CPU`] unmaps a page of ktest's address space in
//! a loop, each unmap a synchronous TLB shootdown of [`WORKER_CPU`], where a
//! worker makes the measured call ([`measure_call`]). A call passes when a probe
//! issued once it was under way was acknowledged before it returned, and no
//! stretch of it longer than [`LATENCY_BOUND_US`] went without an
//! acknowledgement ([`check_measured`]). A case makes several calls until one
//! passes ([`attempt_until_acked`]), each on a fixture grown until the call
//! outlasts the probe's delay when the case sizes its fixture
//! ([`attempt_growing`]).
//! A kernel that masks interrupts for the whole call acknowledges a probe
//! issued inside it only once the call returns, so it fails the first check
//! whatever the host's scheduling.
//!
//! The probe's delay is the host's: a host that holds the probe's vCPU off
//! leaves the call without a probe answered inside it whatever the kernel
//! does. The two causes leave different evidence. A kernel that masks the call
//! answers the probe in flight at the call's return, so that probe returns
//! within the margin of the worker's own end read; a host that held the probe
//! off shows as a probe issued late in the call, or one returned well past
//! its end. Only the first counts against the case's conclusive calls; the
//! second is inconclusive, and the attempts end on a wall-clock budget
//! ([`ATTEMPT_BUDGET_US`]) rather than a count. A long stretch without an
//! acknowledgement inside a call that goes on after it leaves no such evidence,
//! so repetition tells its cause: a batch of the kernel's that masks interrupts
//! for that long is in every call, and a host that holds a CPU off for that long
//! spares one of them. A call that may end inside
//! one host turn of the worker's CPU, on a fixture that cannot grow (the
//! registry walks of `unit::locked_windows`), is conclusive only when the host
//! runs the probe's CPU while it is under way; a host that runs the two in
//! turn can leave every call within the budget inconclusive and fail such a
//! case by `NO_CONCLUSIVE_CALL`.
//!
//! A call that opens other windows besides the ones under test is judged by
//! a [`Bracket`] instead ([`measure_bracketed`]): two reads of kernel state
//! that the stretch under test changes, so that only a probe acknowledged
//! between the stretch's first and last steps passes it. The worker's own exit
//! ([`measure_exit`]) never returns, so a [`Witness`] the exit's death posts
//! wake last takes its end.
//!
//! The cases are `unit::retype`'s page-pool and placement cases,
//! `unit::cap_batches`'s drain case, `unit::teardown_windows`'s
//! teardown cases and `unit::locked_windows`'s cases of the registry walks and
//! wake-all drains that hold a lock for one batch at a time, `unit::creation_windows`'s
//! event-queue creation, `unit::memory_zero`'s zero of a
//! large piece, and `unit::mapping_windows`'s map, unmap, reclaiming unmap and reprotect of a
//! large span. They run one at a time: the rig's words and the worker's
//! stack are this module's own.

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use syscall::{
    aspace_hold, cap_bind_death, cap_create_aspace, cap_create_cspace, cap_create_thread,
    cap_delete, event_queue_create_observed, event_recv_entry, mem_map, mem_protect, mem_unmap,
    mem_unmap_reclaim, system_info, thread_configure, thread_set_affinity, thread_start,
    thread_yield,
};
use syscall_abi::{MAP_WRITABLE, SystemInfoType};

use crate::{TestContext, TestResult};

/// Longest stretch of a passing call without an acknowledged probe
/// ([`Unacked`]), in microseconds (stretched by `scaled_bound`). Every
/// case keeps the call's longest masked stretch to one batch: a walk of
/// `unit::retype`'s holes, or one derivation-lock batch of constant-time
/// edits.
pub const LATENCY_BOUND_US: u64 = 250_000;
/// Bound on the whole measured call and on the worker's readiness, in
/// microseconds (stretched by `scaled_bound`).
const CALL_DEADLINE_US: u64 = 60_000_000;
/// Conclusive calls of one kind [`attempt_until_acked`] makes, each on a
/// fresh fixture, until a probe is acknowledged inside one. A call that lasts
/// a few milliseconds is not much longer than one probe's scheduling delay on
/// a contended host, so one call can see no probe land inside it with
/// interrupts taken; a kernel that masks them for the whole call lets no
/// probe land inside any.
///
/// The margin is the worker's own: eight of its syscall round trips and
/// 10 us, measured on its CPU before the call. A call is conclusive when its
/// probe had ample time to be answered inside it and returned no later than
/// the margin after the call's end: the first probe issued at least the margin
/// after the call's start, issued in the first half of the call (`issue_by`
/// of [`Measured::judge`]); or the probe already in flight when the call was
/// the margin under way, held past the point by which a kernel taking
/// interrupts would have answered it. A kernel that masks interrupts for the
/// call answers the probe in flight at the call's return, before the worker's
/// end read or within the margin after it, so such a call counts here.
///
/// A call is inconclusive, and does not count here, when its probe returned
/// more than the margin after the call's end (the probe's CPU was held off the
/// host past the point where any kernel would have answered it), or when no
/// probe was issued in the call's first half (the probe's CPU was off the host
/// as the call began). Neither tells anything about the kernel. A bracketed
/// call is judged by the same margin for the first probe issued inside its
/// stretch ([`Bracket`]); a call judged by its first half is conclusive only
/// when acknowledged ([`Measured::judged_by_first_half`]). An acknowledged call
/// with a stretch past [`LATENCY_BOUND_US`] is conclusive and does not pass. Only an
/// acknowledgement inside a call passes the case, so an inconclusive call
/// cannot hide a masked stretch: under a kernel
/// that masks the whole call no call passes, and the case fails once
/// `ATTEMPTS` calls were conclusive or [`ATTEMPT_BUDGET_US`] has passed.
pub const ATTEMPTS: u32 = 4;
/// Wall-clock time [`attempt_until_acked`] spends making calls of one kind,
/// in microseconds (stretched by `scaled_bound`), checked after each call:
/// the bound that fails the case when the host keeps every call inconclusive,
/// when a kernel that masks interrupts for the whole call leaves every call
/// inconclusive on such a host, or when a kernel masks interrupts through the
/// first half of every call judged by it, on any host
/// ([`Measured::judged_by_first_half`]), each with the message of a measure
/// with no conclusive call ([`Measured::conclusive_calls`]). Inconclusive calls do not
/// count against [`ATTEMPTS`], and a count of them would end a case on a
/// loaded host whose fast cell makes hundreds of calls in the time a slow cell
/// makes a few, so time, not a count, bounds them.
pub const ATTEMPT_BUDGET_US: u64 = 10_000_000;
/// Probe delays the call on a grown fixture is sized to last
/// ([`attempt_growing`]): the first probe issued inside a call is issued up to
/// one delay after its start and returns one delay later, and the other two
/// are margin for a delay that varies from probe to probe.
const GROWTH_DELAYS: u64 = 4;
/// The probe's page (crate docs § Scratch VAs).
const PROBE_VA: u64 = 0x1_6600_0000;
const PROBE_CPU: u32 = 0;
/// The CPU the worker makes the measured call on.
pub(crate) const WORKER_CPU: u32 = 1;
/// The CPU above the rig's two that the cases of `unit::locked_windows` pin
/// their parked waiters to when the guest has it.
const SPARE_CPU: u32 = 2;

/// The CPU the cases of `unit::locked_windows` pin their parked waiters to: one
/// other than `WORKER_CPU`, so the worker wakes each of them remotely and each
/// wake counts `THREAD_PLACEMENT_REMOTE_WAKES` of the waiter. It is
/// [`SPARE_CPU`] when the guest has one, so the woken waiters run beside the
/// probe's issue loop rather than on its CPU, and the probe's otherwise.
pub fn waiter_cpu() -> u32
{
    let cpus = system_info(SystemInfoType::CpuCount as u64).unwrap_or(1);
    if cpus > u64::from(SPARE_CPU)
    {
        SPARE_CPU
    }
    else
    {
        PROBE_CPU
    }
}

/// The call the worker makes, between two clock reads.
#[derive(Clone, Copy)]
pub enum Call
{
    /// `SYS_CAP_DELETE` of the cap.
    Delete(u64),
    /// `SYS_CAP_CREATE` of a `CSpace` from `memory` with `pages` pages.
    CreateCSpace
    {
        memory: u64, pages: u64
    },
    /// `SYS_CAP_CREATE` of an `AddressSpace` from `memory` with `pages` pages.
    CreateAspace
    {
        memory: u64, pages: u64
    },
    /// `SYS_ASPACE_HOLD` of the address-space cap.
    Hold(u64),
    /// `SYS_MEMORY_ZERO` of `pages` pages of `memory` from page `offset`, a
    /// piece mapped nowhere in ktest.
    Zero
    {
        memory: u64,
        offset: u64,
        pages: u64,
    },
    /// `SYS_MEM_MAP` of `pages` pages of `memory` into `aspace` at `va`,
    /// writable, an address space ktest never runs in.
    MapPages
    {
        memory: u64,
        aspace: u64,
        va: u64,
        pages: u64,
    },
    /// `SYS_MEM_UNMAP` with flags 0 of `pages` pages of `aspace` from `va`, an
    /// address space ktest never runs in.
    UnmapPages
    {
        aspace: u64, va: u64, pages: u64
    },
    /// `SYS_MEM_UNMAP` with `MEM_UNMAP_RECLAIM_PTS` of `pages` pages of
    /// `aspace` from `va`, an address space ktest never runs in.
    UnmapReclaim
    {
        aspace: u64, va: u64, pages: u64
    },
    /// `SYS_MEM_PROTECT` to read-only of `pages` pages of `memory` mapped in
    /// `aspace` at `va`, an address space ktest never runs in.
    ProtectPages
    {
        memory: u64,
        aspace: u64,
        va: u64,
        pages: u64,
    },
    /// `SYS_CAP_CREATE` from `memory` of a queue of `capacity`
    /// entries and `observers` observer nodes; the result is the new cap.
    CreateEventQueue
    {
        memory: u64,
        capacity: u32,
        observers: u32,
    },
    /// `SYS_THREAD_EXIT` of the worker itself, which never returns: made by
    /// [`measure_exit`] alone, whose [`Witness`] takes the time of the exit's
    /// last death post for the call's end.
    Exit,
}

impl Call
{
    /// The worker's words for the call: an op number and four arguments.
    fn encode(self) -> (u64, [u64; 4])
    {
        match self
        {
            Call::Delete(cap) => (1, [cap, 0, 0, 0]),
            Call::CreateCSpace { memory, pages } => (3, [memory, pages, 0, 0]),
            Call::CreateAspace { memory, pages } => (4, [memory, pages, 0, 0]),
            Call::Exit => (8, [0; 4]),
            Call::Hold(cap) => (9, [cap, 0, 0, 0]),
            Call::Zero {
                memory,
                offset,
                pages,
            } => (10, [memory, offset, pages, 0]),
            Call::MapPages {
                memory,
                aspace,
                va,
                pages,
            } => (11, [memory, aspace, va, pages]),
            Call::UnmapPages { aspace, va, pages } => (12, [aspace, va, pages, 0]),
            Call::UnmapReclaim { aspace, va, pages } => (13, [aspace, va, pages, 0]),
            Call::ProtectPages {
                memory,
                aspace,
                va,
                pages,
            } => (14, [memory, aspace, va, pages]),
            Call::CreateEventQueue {
                memory,
                capacity,
                observers,
            } => (15, [memory, u64::from(capacity), u64::from(observers), 0]),
        }
    }
}

/// Make the call the worker's words name; `Err` on its error, or on an
/// unknown op.
fn make_call(op: u64, args: [u64; 4]) -> Result<(u64, u64), i64>
{
    let [a0, a1, a2, a3] = args;
    match op
    {
        1 => cap_delete(a0).map(|()| (0, 0)),
        3 => cap_create_cspace(a0, a1).map(|c| (c, 0)),
        4 => cap_create_aspace(a0, a1).map(|c| (c, 0)),
        8 => syscall::thread_exit(),
        9 => aspace_hold(a0).map(|()| (0, 0)),
        // SAFETY: a `Call::Zero` names a piece mapped nowhere in ktest, so the
        // zero changes no memory ktest's program uses.
        10 => unsafe { syscall::memory_zero(a0, a1, a2) }.map(|()| (0, 0)),
        // SAFETY: a `Call::MapPages` names an address space ktest never runs
        // in, so the map changes no mapping of ktest's own.
        11 => unsafe { mem_map(a0, a1, a2, 0, a3, MAP_WRITABLE) }.map(|()| (0, 0)),
        // SAFETY: as for op 11, the span is in another address space.
        12 => unsafe { mem_unmap(a0, a1, a2) }.map(|()| (0, 0)),
        // SAFETY: as for op 11, the span is in another address space.
        13 => unsafe { mem_unmap_reclaim(a0, a1, a2) }.map(|()| (0, 0)),
        // SAFETY: as for op 11, the span is in another address space.
        14 => unsafe { mem_protect(a0, a1, a2, a3, 0) }.map(|()| (0, 0)),
        // Both counts were `u32`s (`Call::encode`).
        15 => match (u32::try_from(a1), u32::try_from(a2))
        {
            (Ok(capacity), Ok(observers)) =>
            {
                event_queue_create_observed(a0, capacity, observers).map(|c| (c, 0))
            }
            _ => Err(0),
        },
        _ => Err(0),
    }
}

static OP: AtomicU64 = AtomicU64::new(0);
static ARGS: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
/// The worker's shortest syscall round trip, in microseconds: how long its
/// CPU runs with interrupts enabled between two syscalls.
static GAP_US: AtomicU64 = AtomicU64::new(0);
static READY: AtomicBool = AtomicBool::new(false);
static GO: AtomicBool = AtomicBool::new(false);
/// `ElapsedUs` just before and just after the measured call; 0 until set.
static START: AtomicU64 = AtomicU64::new(0);
static END: AtomicU64 = AtomicU64::new(0);
/// The call's results: its return values, or `u64::MAX` in the first on an
/// error.
static RESULT: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
static mut STACK: crate::ChildStack = crate::ChildStack::ZERO;
static mut WITNESS_STACK: crate::ChildStack = crate::ChildStack::ZERO;
/// Whether the first probe issued inside the next bracketed call's stretch is
/// held past the call before its unmap ([`hold_next_inside_probe`]).
static HOLD_INSIDE_PROBE: AtomicBool = AtomicBool::new(false);

/// Worker entry: measure this CPU's syscall round trip, report ready, wait for
/// the probe, then make the call `OP` names between two clock reads.
extern "C" fn latency_worker(_arg: u64) -> !
{
    let mut gap = u64::MAX;
    let mut prev = crate::elapsed_us();
    for _ in 0..16
    {
        let now = crate::elapsed_us();
        gap = gap.min(now.saturating_sub(prev));
        prev = now;
    }
    GAP_US.store(gap, Ordering::Relaxed);
    READY.store(true, Ordering::Release);
    while !GO.load(Ordering::Acquire)
    {
        core::hint::spin_loop();
    }
    let op = OP.load(Ordering::Relaxed);
    let args = ARGS.each_ref().map(|word| word.load(Ordering::Relaxed));
    START.store(crate::elapsed_us(), Ordering::Release);
    let result = make_call(op, args);
    let end = crate::elapsed_us();
    let (first, second) = result.unwrap_or((u64::MAX, 0));
    RESULT[0].store(first, Ordering::Relaxed);
    RESULT[1].store(second, Ordering::Relaxed);
    END.store(end, Ordering::Release);
    syscall::thread_exit()
}

/// Witness entry: block on `queue` until the worker's exit posts its last
/// death entry there, write the time into `END`, and exit. A witness that
/// sees no post within the call's deadline writes nothing.
extern "C" fn latency_witness(queue: u64) -> !
{
    let timeout_ms = crate::scaled_bound(CALL_DEADLINE_US).div_ceil(1000);
    if event_recv_entry(queue, timeout_ms).is_ok()
    {
        END.store(crate::elapsed_us(), Ordering::Release);
    }
    syscall::thread_exit()
}

/// The end of the worker's exit, which never returns to read it: a thread
/// blocked on a queue the worker is bound to before the case binds its own
/// observers, so that the exit's death walk, which posts the newest binding
/// first, posts it last. Woken by that post, the witness writes the time
/// into `END`, so an exit's span comes from the worker's clock read and the
/// witness's, as a returning call's comes from the worker's two, and never
/// from the probe's, which a host may hold off ([`Bracket`]).
struct Witness
{
    queue: u64,
    thread: u64,
}

impl Witness
{
    /// Create the witness's queue, and the witness, blocked on it on
    /// `WORKER_CPU`, where it runs once the exit has left the worker's CPU.
    fn start(ctx: &TestContext) -> Result<Self, &'static str>
    {
        let queue = event_queue_create_observed(ctx.memory_base, 1, 1)
            .map_err(|_| "latency: create the witness's queue failed")?;
        let mut witness = Self { queue, thread: 0 };
        witness.thread =
            cap_create_thread(ctx.memory_base, ctx.aspace_cap, ctx.cspace_cap, 0, 0, 0)
                .map_err(|_| "latency: create the witness failed")?;
        // SAFETY: `WITNESS_STACK` is a static stack, reached only through
        // `addr_of!`.
        let stack = unsafe { crate::ChildStack::top(core::ptr::addr_of!(WITNESS_STACK)) };
        // SAFETY: the entry is an `extern "C" fn(u64) -> !` of the entry ABI,
        // and `WITNESS_STACK` is the witness's own stack, on which no other
        // live thread runs (one exit is measured at a time, and its witness is
        // deleted before the measure returns).
        unsafe {
            thread_configure(
                witness.thread,
                latency_witness as *const () as u64,
                stack,
                queue,
            )
        }
        .map_err(|_| "latency: configure the witness failed")?;
        thread_set_affinity(witness.thread, WORKER_CPU)
            .map_err(|_| "latency: pin the witness failed")?;
        thread_start(witness.thread).map_err(|_| "latency: start the witness failed")?;
        Ok(witness)
    }

    /// Wait until the witness has exited, its end written or not.
    fn finish(&self) -> TestResult
    {
        crate::spawn::wait_until_exited(self.thread, crate::scaled_polls(60_000)).map(|_| ())
    }
}

impl Drop for Witness
{
    fn drop(&mut self)
    {
        if self.thread != 0
        {
            cap_delete(self.thread).ok();
        }
        cap_delete(self.queue).ok();
    }
}

/// Hold the first probe issued inside the next bracketed call's stretch,
/// before its unmap, until the call has ended and longer than the whole call
/// has passed since its read of the bracket, as a host that keeps the probe's
/// CPU off that long would:
/// for the cases that show such a call judged inconclusive rather than
/// failed ([`Bracket`]).
pub fn hold_next_inside_probe()
{
    HOLD_INSIDE_PROBE.store(true, Ordering::Relaxed);
}

/// Spin until the call has ended, more than its span has passed since
/// `read` and more than `margin` since the call's end, or until the call's
/// deadline has passed since `read`.
fn hold_past_call(read: u64, margin: u64)
{
    let deadline = crate::scaled_bound(CALL_DEADLINE_US);
    loop
    {
        let now = crate::elapsed_us();
        let held = now.saturating_sub(read);
        let (start, end) = (START.load(Ordering::Acquire), END.load(Ordering::Acquire));
        let past = end != 0 && held > end.saturating_sub(start) && now > end.saturating_add(margin);
        if past || held > deadline
        {
            break;
        }
        core::hint::spin_loop();
    }
}

/// A stretch of the measured call that kernel state shows from outside it,
/// read through syscalls on the probe's CPU: `begun` reads true once the
/// stretch has made its first step, and `ended` once it has made its last;
/// each stays true from then on.
///
/// A probe is acknowledged inside the stretch when `begun` read true and
/// `ended` false before its unmap was issued, and `ended` read false again
/// once the unmap returned. The worker's CPU cannot take the shootdown before
/// it is sent, which is after the stretch's first step, and the unmap
/// returns only once that CPU has acknowledged it: had the CPU taken it after
/// the stretch's last step, the read after the acknowledgement would see that
/// step. So the CPU took it between two steps of the stretch, whatever the
/// host's scheduling and whatever windows the rest of the call opens. A call
/// in which no probe was issued inside the stretch is inconclusive.
///
/// A probe issued inside the stretch and answered only after it ended shows
/// a masked stretch only if the probe could have been answered inside it. A
/// host that holds the probe's CPU off for longer than the rest of the
/// stretch (a TCG guest's vCPU thread waiting out a host time slice) lets the
/// stretch end before the probe returns, whatever the kernel does, and since
/// probes run one at a time no other probe is issued inside it meanwhile. So
/// a call is inconclusive too when the first probe issued inside the stretch
/// returned more than the margin after the call ended ([`ATTEMPTS`]): a kernel
/// that masks interrupts for the stretch answers that probe at the call's next
/// window after the stretch, or at its end, so the probe returns by the margin
/// after the call's end unless its own CPU was off the host past it. The end is the worker's own clock read (a
/// [`Witness`]'s for an exit), never the probe's. The probe maps its page
/// before it reads the bracket, so that only its unmap, which the
/// acknowledgement ends, and the bracket's reads lie between the read and the
/// return. As for every inconclusive call ([`ATTEMPTS`]), a call misjudged so
/// costs an attempt and never passes a masked stretch, which only an
/// acknowledgement inside it does.
pub struct Bracket<'a>
{
    pub begun: &'a mut dyn FnMut() -> Result<bool, &'static str>,
    pub ended: &'a mut dyn FnMut() -> Result<bool, &'static str>,
}

impl Bracket<'_>
{
    /// Whether the stretch has made its first step and not its last.
    fn under_way(&mut self) -> Result<bool, &'static str>
    {
        Ok((self.begun)()? && !(self.ended)()?)
    }
}

/// What the probes saw of a [`Bracket`]'s stretch.
#[derive(Clone, Copy, Default)]
struct Bracketed
{
    /// A probe issued inside the stretch was acknowledged before it ended.
    acked: bool,
    /// The read time of the first probe issued inside the stretch, and its
    /// return time, taken after its read of the bracket's end.
    first: Option<(u64, u64)>,
}

impl Bracketed
{
    /// Whether a call that ended at `end` with this outcome tells nothing
    /// about the kernel: unacknowledged, with no probe issued inside the
    /// stretch or with the first one returned more than `margin` after the
    /// call ended ([`Bracket`]).
    fn inconclusive(&self, end: u64, margin: u64) -> bool
    {
        !self.acked
            && self
                .first
                .is_none_or(|(_, t1)| t1 > end.saturating_add(margin))
    }
}

/// The longest stretch of a call without an acknowledged probe.
///
/// It runs from one acknowledgement to the next, not from a probe's issue to its
/// return: a host that keeps the probe's CPU off between two probes while the
/// kernel masks interrupts leaves no probe that waited, and would hide the masked
/// stretch from a measure of the probes alone. The call's start and end bound it,
/// so a probe that returns long after the call counts to the call's end.
#[derive(Clone, Copy, Default)]
struct Unacked
{
    /// The latest acknowledgement noted; 0 before the first.
    last: u64,
    longest: u64,
}

impl Unacked
{
    /// Note an acknowledgement at `at` in a call that started at `start` and
    /// ended at `end`, each `0` while it has not; one before the start is not the
    /// call's.
    fn note(&mut self, (start, end): (u64, u64), at: u64)
    {
        if start == 0 || at < start
        {
            return;
        }
        let at = if end == 0 { at } else { at.min(end) };
        self.longest = self.longest.max(at.saturating_sub(self.last.max(start)));
        self.last = self.last.max(at);
    }
}

/// The probes that judge a call without a bracket ([`Measured::judge`]).
#[derive(Clone, Copy, Default)]
struct Probes
{
    /// The issue and acknowledgement times of the first probe issued
    /// `margin` after the call's start. Probes run one at a time, so it is
    /// also the first of them acknowledged.
    first: Option<(u64, u64)>,
    /// The issue and acknowledgement times of the probe in flight as the call
    /// got under way: issued before `margin` after its start, returned after
    /// it.
    held: Option<(u64, u64)>,
}

impl Probes
{
    /// Note a probe issued at `t0` and returned at `t1`, against a call that
    /// started at `start` (`0` while it has not) with the worker's `margin`.
    fn note(&mut self, start: u64, margin: u64, (t0, t1): (u64, u64))
    {
        if start == 0
        {
            return;
        }
        let under_way = start.saturating_add(margin);
        if t0 >= under_way && self.first.is_none()
        {
            self.first = Some((t0, t1));
        }
        if t0 < under_way && t1 >= under_way && self.held.is_none()
        {
            self.held = Some((t0, t1));
        }
    }
}

/// What the probe saw of one measured call.
pub struct Measured
{
    /// The call's duration.
    pub span_us: u64,
    /// The longest acknowledgement of a probe the call overlapped, which sizes
    /// the next fixture ([`attempt_growing`]).
    pub max_wait_us: u64,
    /// The longest stretch of the call without an acknowledged probe, which
    /// [`LATENCY_BOUND_US`] bounds.
    pub unacked_us: u64,
    /// Whether a probe issued once the call was under way was acknowledged
    /// before it returned.
    pub acked_inside: bool,
    /// Whether the call, unacknowledged, tells nothing about the kernel: its
    /// probe was issued too late in it, or returned more than the margin after
    /// the call ended ([`ATTEMPTS`]); for a bracketed call, the first probe
    /// issued inside its stretch ([`Bracket`]); for a call judged by its
    /// first half, any call without an acknowledgement in that half
    /// ([`Measured::judged_by_first_half`]).
    pub inconclusive: bool,
    /// When the probe the call was judged by returned, in microseconds from
    /// the call's start; `None` when no probe was issued inside it.
    pub judged_return_us: Option<u64>,
    /// How many of the calls this measure stands for were conclusive: 1 or 0
    /// for one call, and for [`attempt_until_acked`], the count over its
    /// attempts. [`check_measured`] fails a measure with none by its own
    /// message, the host's scheduling, a kernel that masks every whole call,
    /// and one that masks the first half of every call judged by it
    /// ([`Measured::judged_by_first_half`]) being the causes it cannot tell
    /// apart.
    pub conclusive_calls: u32,
    /// The call's return value, or `u64::MAX` on an error.
    pub result: u64,
    /// `ElapsedUs` just before and just after the call.
    start: u64,
    end: u64,
    /// How far from the call's ends a probe must be issued and acknowledged
    /// to count as inside it (`probe_worker`).
    margin: u64,
    /// The issue and acknowledgement times of the first probe issued
    /// `margin` after the call's start.
    first: Option<(u64, u64)>,
    /// The issue and acknowledgement times of the probe issued before
    /// `margin` after the call's start and returned after it: the probe in
    /// flight as the call got under way.
    held: Option<(u64, u64)>,
}

impl Measured
{
    /// Whether a stretch of the call past [`LATENCY_BOUND_US`] went without an
    /// acknowledged probe.
    fn past_bound(&self) -> bool
    {
        self.unacked_us > crate::scaled_bound(LATENCY_BOUND_US)
    }

    /// Judge the call by its probes: acknowledged inside when the first probe
    /// issued `margin` after its start was acknowledged by `ack_by`. When it
    /// was not, conclusive when that probe was issued by `issue_by`, or the
    /// probe in flight as the call got under way was held past `ack_by`, and
    /// either returned no later than `margin` after the call ended; otherwise
    /// inconclusive ([`ATTEMPTS`]).
    fn judge(&mut self, issue_by: u64, ack_by: u64)
    {
        let by_end = self.end.saturating_add(self.margin);
        self.acked_inside = self.first.is_some_and(|(_, t1)| t1 <= ack_by);
        let first = self.first.filter(|&(t0, _)| t0 <= issue_by);
        let held = self.held.filter(|&(_, t1)| t1 > ack_by);
        let answered_by_end = first.or(held).is_some_and(|(_, t1)| t1 <= by_end);
        self.inconclusive = !self.acked_inside && !answered_by_end;
        self.judged_return_us = first.or(held).map(|(_, t1)| t1.saturating_sub(self.start));
        self.conclusive_calls = u32::from(!self.inconclusive);
    }

    /// The measure of a call whose kernel opens an interrupt window near
    /// its end whatever the windows under test do, and whose stretch changes
    /// no state a [`Bracket`] could read (the registry walk of a
    /// `SYS_ASPACE_HOLD`): the first probe
    /// counts as acknowledged inside only when it was acknowledged in the
    /// first half of the call, and a call without such a probe is
    /// inconclusive. A kernel that masks interrupts until that late window
    /// holds every probe past the half, so it never passes: its calls are all
    /// inconclusive, and the case fails once [`ATTEMPT_BUDGET_US`] has passed,
    /// by the message of a measure with no conclusive call.
    ///
    /// No unacknowledged call is conclusive here, unlike a whole call
    /// ([`ATTEMPTS`]). A probe's return bounds its acknowledgement from above
    /// only: the probe's CPU sees the acknowledgement when the host next runs
    /// it. A whole call's probe counts against the kernel only when it
    /// returned within the margin of the call's end, a few of the worker's
    /// round trips, which a host that runs the two CPUs in turn rarely
    /// matches by chance. A probe here would count from the half on, a span of
    /// half the call, and such a host returns a probe answered at the call's
    /// first window anywhere in it.
    #[must_use]
    pub fn judged_by_first_half(mut self) -> Self
    {
        let quarter = self.span_us / 4;
        let issue_by = self
            .start
            .saturating_add(quarter)
            .min(self.end.saturating_sub(self.margin));
        let ack_by = self.start.saturating_add(quarter.saturating_mul(2));
        self.judge(issue_by, ack_by);
        self.inconclusive = !self.acked_inside;
        self.conclusive_calls = u32::from(self.acked_inside);
        self
    }
}

/// Make `call` on a worker pinned to `WORKER_CPU`, probing it from
/// `PROBE_CPU` with unmaps of a frame-pool frame at `PROBE_VA`. The harness
/// thread is pinned to `PROBE_CPU` for the call and unpinned afterwards.
pub fn measure_call(ctx: &TestContext, call: Call) -> Result<Measured, &'static str>
{
    if matches!(call, Call::Exit)
    {
        return Err("latency: an exit is measured by measure_exit");
    }
    measure(ctx, call, None, None)
}

/// [`measure_call`], judged by `bracket`: acknowledged inside when a probe
/// was acknowledged inside its stretch; otherwise inconclusive when no probe
/// was issued inside it, or when the first one issued inside it returned more
/// than the margin after the call ended ([`Bracket`]).
pub fn measure_bracketed(
    ctx: &TestContext,
    call: Call,
    bracket: &mut Bracket<'_>,
) -> Result<Measured, &'static str>
{
    if matches!(call, Call::Exit)
    {
        return Err("latency: an exit is measured by measure_exit");
    }
    measure(ctx, call, Some(bracket), None)
}

/// The worker's own `SYS_THREAD_EXIT` ([`Call::Exit`]), judged by `bracket` as
/// [`measure_bracketed`] judges a call, whose stretch must end at a death post
/// of the exit to an observer `setup` binds: `setup` is given the worker's
/// thread capability before the worker starts, the probes end once a read
/// after an acknowledgement sees the stretch ended, and a [`Witness`] takes
/// the call's end.
pub fn measure_exit(
    ctx: &TestContext,
    setup: &mut dyn FnMut(u64) -> TestResult,
    bracket: &mut Bracket<'_>,
) -> Result<Measured, &'static str>
{
    measure(ctx, Call::Exit, Some(bracket), Some(setup))
}

/// [`measure_call`], judged by `bracket` when there is one, with `setup`
/// given the worker's thread capability before it starts.
fn measure(
    ctx: &TestContext,
    call: Call,
    bracket: Option<&mut Bracket<'_>>,
    setup: Option<&mut dyn FnMut(u64) -> TestResult>,
) -> Result<Measured, &'static str>
{
    for word in [&GAP_US, &START, &END, &RESULT[0], &RESULT[1]]
    {
        word.store(0, Ordering::Relaxed);
    }
    READY.store(false, Ordering::Relaxed);
    GO.store(false, Ordering::Relaxed);
    let (op, args) = call.encode();
    for (word, arg) in ARGS.iter().zip(args)
    {
        word.store(arg, Ordering::Relaxed);
    }
    OP.store(op, Ordering::Release);

    let frame = crate::frame_pool::alloc().ok_or("latency: frame pool exhausted")?;
    let measured = thread_set_affinity(ctx.thread_cap, PROBE_CPU)
        .map_err(|_| "latency: pin the probe failed")
        .and_then(|()| {
            let measured = thread_yield()
                .map_err(|_| "latency: yield failed")
                .and_then(|()| probe_worker(ctx, frame, bracket, setup));
            let restore = thread_set_affinity(ctx.thread_cap, u32::MAX)
                .map_err(|_| "latency: restore the probe's affinity failed");
            let measured = measured?;
            restore?;
            Ok(measured)
        });
    // SAFETY: the frame came from frame_pool::alloc, and every probe map of it
    // was undone by its unmap, or failed.
    unsafe { crate::frame_pool::free(frame) };
    measured
}

/// Whether `bracket`'s stretch is under way, read by a probe whose page is
/// mapped: a failed read unmaps the page first, so that the probe's frame is
/// free of every map when [`measure`] frees it.
fn probe_inside(ctx: &TestContext, bracket: Option<&mut Bracket<'_>>)
-> Result<bool, &'static str>
{
    let Some(b) = bracket
    else
    {
        return Ok(false);
    };
    b.under_way().inspect_err(|_| {
        // SAFETY: `PROBE_VA` is a scratch VA (crate docs § Scratch VAs) that
        // only the probe maps.
        let _ = unsafe { mem_unmap(ctx.aspace_cap, PROBE_VA, 1) };
    })
}

/// Create the worker in ktest's own `CSpace`, so the handles in its words
/// are its own, bind it to the witness's queue when there is one, give its
/// thread capability to `setup`, and start it pinned to `WORKER_CPU`.
fn start_worker(
    ctx: &TestContext,
    witness: Option<&Witness>,
    setup: Option<&mut dyn FnMut(u64) -> TestResult>,
) -> Result<crate::spawn::SpawnedChild, &'static str>
{
    let worker = crate::spawn::SpawnedChild {
        th: cap_create_thread(ctx.memory_base, ctx.aspace_cap, ctx.cspace_cap, 0, 0, 0)
            .map_err(|_| "latency: create the worker failed")?,
        cs: 0,
    };
    // Bound before `setup` binds its observers, so the exit posts it last.
    if let Some(witness) = witness
    {
        cap_bind_death(worker.th, witness.queue, 0)
            .map_err(|_| "latency: bind the worker to the witness failed")?;
    }
    if let Some(setup) = setup
    {
        setup(worker.th)?;
    }
    // SAFETY: `STACK` is a static stack, reached only through `addr_of!`.
    let stack = unsafe { crate::ChildStack::top(core::ptr::addr_of!(STACK)) };
    // SAFETY: the entry is an `extern "C" fn(u64) -> !` of the entry ABI, and
    // `STACK` is this rig's own stack, on which no other live thread runs
    // (the cases run one at a time and reap the worker before returning).
    unsafe { thread_configure(worker.th, latency_worker as *const () as u64, stack, 0) }
        .map_err(|_| "latency: configure the worker failed")?;
    thread_set_affinity(worker.th, WORKER_CPU).map_err(|_| "latency: pin the worker failed")?;
    thread_start(worker.th).map_err(|_| "latency: start the worker failed")?;
    Ok(worker)
}

/// Wait until the worker reports ready, at most `deadline` microseconds from
/// `begun`, and return the margin of its call: a probe the worker's CPU could
/// acknowledge between two of its syscalls, just before or just after the call, is
/// not counted against the call.
fn await_ready(begun: u64, deadline: u64) -> Result<u64, &'static str>
{
    while !READY.load(Ordering::Acquire)
    {
        if crate::elapsed_us().saturating_sub(begun) > deadline
        {
            return Err("latency: the worker never reported ready");
        }
        thread_yield().ok();
    }
    GAP_US
        .load(Ordering::Relaxed)
        .checked_mul(8)
        .and_then(|gap| gap.checked_add(10))
        .ok_or("latency: probe margin out of range")
}

/// Start the worker ([`start_worker`]), probe it until its call returns, or
/// until its exit's bracketed stretch has ended, and reap it.
fn probe_worker(
    ctx: &TestContext,
    frame: u64,
    mut bracket: Option<&mut Bracket<'_>>,
    setup: Option<&mut dyn FnMut(u64) -> TestResult>,
) -> Result<Measured, &'static str>
{
    let hold = HOLD_INSIDE_PROBE.swap(false, Ordering::Relaxed);
    let exits = OP.load(Ordering::Relaxed) == 8;
    let witness = if exits
    {
        Some(Witness::start(ctx)?)
    }
    else
    {
        None
    };
    let mut worker = start_worker(ctx, witness.as_ref(), setup)?;

    let deadline = crate::scaled_bound(CALL_DEADLINE_US);
    let begun = crate::elapsed_us();
    let margin = await_ready(begun, deadline)?;

    let mut max_wait = 0u64;
    let mut unacked = Unacked::default();
    let mut seen = Probes::default();
    let mut bracketed = Bracketed::default();
    // Whether a read after an acknowledgement saw the stretch ended.
    let stretch_ended = core::cell::Cell::new(false);
    let mut probe = || -> TestResult {
        // SAFETY: `PROBE_VA` is a scratch VA (crate docs § Scratch VAs), so
        // the page holds no Rust object or IPC page of ktest.
        unsafe { mem_map(frame, ctx.aspace_cap, PROBE_VA, 0, 1, MAP_WRITABLE) }
            .map_err(|_| "latency: probe map failed")?;
        // Read after the map, so that the map is not between the read and the
        // unmap's issue ([`Bracket`]).
        let read = crate::elapsed_us();
        // Whether the stretch was under way before this probe's unmap.
        let inside = probe_inside(ctx, bracket.as_deref_mut())?;
        if hold && inside && bracketed.first.is_none()
        {
            hold_past_call(read, margin);
        }
        let t0 = crate::elapsed_us();
        // SAFETY: as for the map.
        let unmapped = unsafe { mem_unmap(ctx.aspace_cap, PROBE_VA, 1) };
        let t1 = crate::elapsed_us();
        unmapped.map_err(|_| "latency: probe unmap failed")?;
        if let Some(b) = bracket.as_mut()
        {
            let ended = (b.ended)()?;
            stretch_ended.set(ended);
            if inside
            {
                // The return the bracketed judgement uses: after the read that
                // decides the acknowledgement, so a hold before it counts too.
                bracketed.first.get_or_insert((read, crate::elapsed_us()));
                bracketed.acked |= !ended;
            }
        }
        let start = START.load(Ordering::Acquire);
        if start != 0 && t1 >= start
        {
            max_wait = max_wait.max(t1.wrapping_sub(t0));
        }
        unacked.note((start, END.load(Ordering::Acquire)), t1);
        seen.note(start, margin, (t0, t1));
        Ok(())
    };
    GO.store(true, Ordering::Release);
    let probed = loop
    {
        if END.load(Ordering::Acquire) != 0
        {
            break Ok(());
        }
        if exits && stretch_ended.get()
        {
            // The worker's exit never returns; the witness writes its end.
            break Ok(());
        }
        if let Err(e) = probe()
        {
            break Err(e);
        }
        if crate::elapsed_us().saturating_sub(begun) > deadline
        {
            break Err("latency: the measured call outlived its deadline");
        }
    };
    let exited = crate::spawn::wait_until_exited(worker.th, crate::scaled_polls(60_000));
    worker.delete_thread().ok();
    let witnessed = witness.as_ref().map_or(Ok(()), Witness::finish);
    probed?;
    exited?;
    witnessed?;
    if exits && END.load(Ordering::Acquire) == 0
    {
        return Err("latency: the exit's witness saw no death post");
    }
    // From the last acknowledgement to the call's end, which for an exit is the
    // witness's: the host can hold the probe's CPU between its last
    // acknowledgement and the read that ends the probing.
    let end = END.load(Ordering::Acquire);
    unacked.note((START.load(Ordering::Acquire), end), end);
    let mut measured = measured_from(
        margin,
        max_wait,
        seen,
        bracket.is_some().then_some(bracketed),
    );
    measured.unacked_us = unacked.longest;
    Ok(measured)
}

/// The measure of the call just probed, read from the worker's words:
/// judged by `bracketed`, what the probes saw of a bracket's stretch, when
/// there is one, and otherwise by `probes`: the first probe issued `margin`
/// after the call's start, and the probe in flight as the call got under way.
fn measured_from(
    margin: u64,
    max_wait: u64,
    probes: Probes,
    bracketed: Option<Bracketed>,
) -> Measured
{
    let call = (START.load(Ordering::Acquire), END.load(Ordering::Acquire));
    let mut measured = judged(call, margin, probes, bracketed);
    measured.max_wait_us = max_wait;
    measured.result = RESULT[0].load(Ordering::Relaxed);
    measured
}

/// The judgement of a call that started and ended at `call`'s times, with
/// the worker's `margin`, by `bracketed` when there is one and otherwise by
/// `probes` ([`measured_from`]); no probe wait, no stretch and no result.
fn judged(
    (start, end): (u64, u64),
    margin: u64,
    probes: Probes,
    bracketed: Option<Bracketed>,
) -> Measured
{
    let mut measured = Measured {
        span_us: end.saturating_sub(start),
        max_wait_us: 0,
        unacked_us: 0,
        acked_inside: false,
        inconclusive: false,
        judged_return_us: None,
        conclusive_calls: 0,
        result: 0,
        start,
        end,
        margin,
        first: probes.first,
        held: probes.held,
    };
    if let Some(bracketed) = bracketed
    {
        measured.acked_inside = bracketed.acked;
        measured.inconclusive = bracketed.inconclusive(end, margin);
        measured.judged_return_us = bracketed.first.map(|(_, t1)| t1.saturating_sub(start));
    }
    else
    {
        // A probe issued in the call's first half had at least half the call
        // to be answered in: enough for any kernel that opens its windows a
        // batch apart, so one answered only at the end shows a masked call.
        let inside_by = end.saturating_sub(margin);
        let issue_by = start.saturating_add(measured.span_us / 2).min(inside_by);
        measured.judge(issue_by, inside_by);
    }
    measured.conclusive_calls = u32::from(!measured.inconclusive);
    measured
}

/// The rig's judgement tells a kernel that masked a call from a host that
/// held the probe's CPU off, on synthetic probe times of a 10 ms call with a
/// 50 us margin: a probe answered at the call's end, issued early in it or in
/// flight as it began, is conclusive; one returned well past the end, or issued
/// in the call's second half, is inconclusive; one answered inside passes.
/// Judged by its first half ([`Measured::judged_by_first_half`]), the call
/// passes on a probe answered in that half and is inconclusive otherwise,
/// a probe returned after the half or at the end included.
pub fn judgement_separates_masking_from_a_held_probe(_ctx: &TestContext) -> TestResult
{
    let none = Probes::default();
    let plain = |first, held| Probes { first, held };
    let stretch = |first| {
        Some(Bracketed {
            acked: false,
            first,
        })
    };
    judged_as(
        plain(Some((1_100, 1_300)), None),
        None,
        (true, false),
        "answered inside",
    )?;
    judged_as(
        plain(None, Some((990, 11_010))),
        None,
        (false, false),
        "in flight, answered at the end",
    )?;
    judged_as(
        plain(Some((1_100, 10_990)), None),
        None,
        (false, false),
        "issued early, answered at the end",
    )?;
    judged_as(
        plain(Some((1_100, 16_000)), None),
        None,
        (false, true),
        "held off past the end",
    )?;
    judged_as(
        plain(Some((7_000, 11_010)), None),
        None,
        (false, true),
        "issued in the second half",
    )?;
    judged_as(
        plain(Some((1_300, 16_000)), Some((990, 1_200))),
        None,
        (false, true),
        "in flight, answered early",
    )?;
    judged_as(none, None, (false, true), "no probe")?;
    judged_as(
        none,
        stretch(Some((2_000, 11_040))),
        (false, false),
        "stretch probe answered at the end",
    )?;
    judged_as(
        none,
        stretch(Some((2_000, 11_051))),
        (false, true),
        "stretch probe held off past the end",
    )?;
    first_half_judged_as(
        plain(Some((1_100, 5_000)), None),
        (true, false),
        "first half: answered in the first half",
    )?;
    first_half_judged_as(
        plain(Some((1_100, 8_000)), None),
        (false, true),
        "first half: returned after the half, before the end",
    )?;
    first_half_judged_as(
        plain(Some((1_100, 10_990)), None),
        (false, true),
        "first half: answered at the end",
    )?;
    first_half_judged_as(
        plain(None, Some((990, 11_010))),
        (false, true),
        "first half: in flight, answered at the end",
    )
}

/// A stretch without an acknowledged probe runs from one acknowledgement to the
/// next, whatever part of it a probe was in flight for, and no further than the
/// call's own start and end ([`Unacked`]).
pub fn a_stretch_runs_between_acknowledgements(_ctx: &TestContext) -> TestResult
{
    let longest = |acks: &[((u64, u64), u64)]| {
        let mut unacked = Unacked::default();
        for &(call, at) in acks
        {
            unacked.note(call, at);
        }
        unacked.longest
    };
    let (under_way, over) = ((1_000, 0), (1_000, 11_000));
    let cases = [
        // Before the call began, then as it did.
        ([((0, 0), 900), (under_way, 950), (under_way, 1_200)], 200),
        // No probe in flight for most of the longest stretch.
        (
            [(under_way, 1_100), (under_way, 9_000), (over, 11_000)],
            7_900,
        ),
        // Returned long after the call's end.
        (
            [(under_way, 1_100), (under_way, 3_000), (over, 60_000)],
            8_000,
        ),
    ];
    for (acks, expected) in cases
    {
        let got = longest(&acks);
        if got != expected
        {
            crate::log_u64("latency stretch expected_us=", expected);
            crate::log_u64("latency stretch got_us=", got);
            return Err("latency: a stretch without an acknowledged probe was measured wrongly");
        }
    }
    Ok(())
}

/// A stretch past [`LATENCY_BOUND_US`] in one call, as a host that holds a CPU
/// off leaves, costs that call alone; one in every call, as a kernel that masks
/// interrupts for one long batch leaves, fails the case, although each call had a
/// probe acknowledged inside it.
pub fn a_long_stretch_fails_only_in_every_call(_ctx: &TestContext) -> TestResult
{
    let bound = crate::scaled_bound(LATENCY_BOUND_US);
    let answered = Probes {
        first: Some((1_100, 1_300)),
        held: None,
    };
    let call = |unacked_us| {
        let mut m = judged((1_000, 11_000), 50, answered, None);
        m.unacked_us = unacked_us;
        m
    };
    let mut calls = 0u32;
    let spared = attempt_until_acked(|| {
        calls = calls.saturating_add(1);
        Ok(call(
            if calls == 1
            {
                bound.saturating_add(1)
            }
            else
            {
                bound
            },
        ))
    })?;
    if calls != 2 || check_measured("latency synthetic call=held_once", &spared).is_err()
    {
        return Err("latency: a stretch of one call failed the case");
    }
    calls = 0;
    let masked = attempt_until_acked(|| {
        calls = calls.saturating_add(1);
        Ok(call(bound.saturating_add(1)))
    })?;
    if calls != ATTEMPTS || check_measured("latency synthetic call=masked", &masked).is_ok()
    {
        return Err("latency: a stretch of every call did not fail the case");
    }
    Ok(())
}

/// Judge a 10 ms call from 1000 us to 11000 us with a 50 us margin by
/// `probes`, or by `bracketed` when there is one, and check that it is judged
/// `(acknowledged inside, inconclusive)` as `expected`; log `what` when not.
#[inline(never)]
fn judged_as(
    probes: Probes,
    bracketed: Option<Bracketed>,
    expected: (bool, bool),
    what: &'static str,
) -> TestResult
{
    let m = judged((1_000, 11_000), 50, probes, bracketed);
    if (m.acked_inside, m.inconclusive) == expected
    {
        return Ok(());
    }
    crate::log(what);
    Err("latency: a synthetic call was judged wrongly")
}

/// [`judged_as`] for the call judged by its first half
/// ([`Measured::judged_by_first_half`]).
#[inline(never)]
fn first_half_judged_as(probes: Probes, expected: (bool, bool), what: &'static str) -> TestResult
{
    let m = judged((1_000, 11_000), 50, probes, None).judged_by_first_half();
    if (m.acked_inside, m.inconclusive) == expected && m.conclusive_calls == u32::from(!expected.1)
    {
        return Ok(());
    }
    crate::log(what);
    Err("latency: a synthetic call was judged wrongly")
}

/// The results of the worker's call, when it made the call: its return
/// values, or `u64::MAX` in the first on an error. `None` when the worker
/// never finished it, so the call's object was neither consumed (a delete) nor
/// created (a create). Read once [`measure_call`] has returned, whatever its
/// outcome: the worker is reaped by then, so the words no longer change.
pub fn worker_results() -> Option<(u64, u64)>
{
    (END.load(Ordering::Acquire) != 0).then(|| {
        (
            RESULT[0].load(Ordering::Relaxed),
            RESULT[1].load(Ordering::Relaxed),
        )
    })
}

/// Log `m`, the measure of `call` (a log line naming it), and check it against
/// the bounds.
pub fn check_measured(call: &'static str, m: &Measured) -> TestResult
{
    crate::log(call);
    crate::log_u64("latency span_us=", m.span_us);
    crate::log_u64("latency max_probe_wait_us=", m.max_wait_us);
    crate::log_u64("latency unacked_us=", m.unacked_us);
    crate::log_u64("latency acked_inside=", u64::from(m.acked_inside));
    crate::log_u64("latency inconclusive=", u64::from(m.inconclusive));
    crate::log_u64("latency conclusive_calls=", u64::from(m.conclusive_calls));
    if m.past_bound()
    {
        return Err(
            "latency: no call kept every stretch without an acknowledged probe within \
             LATENCY_BOUND_US",
        );
    }
    if !m.acked_inside && m.conclusive_calls == 0
    {
        return Err(NO_CONCLUSIVE_CALL);
    }
    if !m.acked_inside
    {
        return Err("latency: no probe was acknowledged while the call ran");
    }
    Ok(())
}

/// The failure of [`check_measured`] when no call was conclusive: the host
/// held the probe's CPU off in every call, the kernel masked interrupts for
/// every whole call, or, for a call judged by its first half, through the first
/// half of every call ([`Measured::judged_by_first_half`]). A case so failed fails as one whose calls were
/// conclusive does, so neither cause passes it; the message tells the reader
/// that its calls gave no conclusive evidence of the kernel, and names the
/// causes.
const NO_CONCLUSIVE_CALL: &str = "latency: no probe was acknowledged while the call ran, and no call was conclusive \
     (the probe's CPU held off in every call, or interrupts masked for every whole call \
     or, for a call judged by its first half, through the first half of every call)";

/// Whether the guest has the two CPUs the rig pins to; logs the skip, which
/// a one-CPU configuration alone takes.
pub fn cpus_present() -> bool
{
    let cpus = system_info(SystemInfoType::CpuCount as u64).unwrap_or(1);
    if cpus <= u64::from(WORKER_CPU)
    {
        crate::log("latency SKIP (need 2+ CPUs)");
        return false;
    }
    true
}

/// Make the calls `once` measures until one passes, with a probe acknowledged
/// inside it and no stretch past `LATENCY_BOUND_US` without an acknowledgement,
/// `ATTEMPTS` of them were conclusive, or `ATTEMPT_BUDGET_US` has passed since
/// the first began, and return the last call's measure. Only a conclusive call
/// counts against `ATTEMPTS`. A kernel that masks interrupts past the bound
/// in one batch of the call does so in every call, so none passes.
pub fn attempt_until_acked(
    mut once: impl FnMut() -> Result<Measured, &'static str>,
) -> Result<Measured, &'static str>
{
    let budget = crate::scaled_bound(ATTEMPT_BUDGET_US);
    let begun = crate::elapsed_us();
    let mut conclusive = 0u32;
    loop
    {
        let m = once()?;
        log_attempt(&m);
        let passed = m.acked_inside && !m.past_bound();
        let inconclusive = m.inconclusive;
        conclusive = conclusive.saturating_add(u32::from(!inconclusive));
        let last = Measured {
            conclusive_calls: conclusive,
            ..m
        };
        let spent = crate::elapsed_us().saturating_sub(begun);
        if passed || (!inconclusive && conclusive >= ATTEMPTS) || spent >= budget
        {
            return Ok(last);
        }
    }
}

/// [`attempt_until_acked`] over a fixture whose size the case chooses: `once`
/// makes one call on a fresh fixture of the size it is given, `first` for the
/// first call. A call inside which no probe was acknowledged gives the next
/// call a fixture sized to last [`GROWTH_DELAYS`] of the longest probe delay
/// seen in the calls so far, at least twice its own and at most `most`
/// ([`grown_size`]): the delay of a contended host varies from call to call,
/// and a fixture sized from a short one stays too short. So a host
/// whose probe delay outlasts the first call, which leaves every call of that
/// size inconclusive, still yields conclusive calls. Growth passes no call:
/// only an acknowledgement inside one does, so a kernel that masks interrupts
/// for the whole call fails at every size.
pub fn attempt_growing(
    first: u64,
    most: u64,
    mut once: impl FnMut(u64) -> Result<Measured, &'static str>,
) -> Result<Measured, &'static str>
{
    let mut size = first.min(most);
    let mut delay_us = 0u64;
    attempt_until_acked(|| {
        crate::log_u64("latency attempt size=", size);
        let m = once(size)?;
        delay_us = delay_us.max(probe_delay_us(&m));
        if !m.acked_inside
        {
            size = grown_size(size, most, delay_us, m.span_us);
        }
        Ok(m)
    })
}

/// Make calls `once` measures, each on a fresh fixture of the size it is
/// given (`first` for the first call), with the first probe issued inside
/// the call's stretch held past the call ([`hold_next_inside_probe`]),
/// until a call had a probe issued inside its stretch, and return that
/// call's measure. A call with none held nothing, so it shows nothing of how
/// a held probe is judged: the next call's fixture grows as
/// [`attempt_growing`]'s does.
///
/// # Errors
/// `once`'s; and a message that the hold was never exercised when no call
/// had a probe inside its stretch within [`ATTEMPT_BUDGET_US`].
pub fn attempt_held(
    first: u64,
    most: u64,
    mut once: impl FnMut(u64) -> Result<Measured, &'static str>,
) -> Result<Measured, &'static str>
{
    let budget = crate::scaled_bound(ATTEMPT_BUDGET_US);
    let begun = crate::elapsed_us();
    let mut size = first.min(most);
    let mut delay_us = 0u64;
    loop
    {
        crate::log_u64("latency held attempt size=", size);
        hold_next_inside_probe();
        let m = once(size)?;
        log_attempt(&m);
        if m.judged_return_us.is_some()
        {
            return Ok(m);
        }
        delay_us = delay_us.max(probe_delay_us(&m));
        size = grown_size(size, most, delay_us, m.span_us);
        if crate::elapsed_us().saturating_sub(begun) >= budget
        {
            return Err(
                "latency: no call had a probe inside its stretch, so the hold was never exercised",
            );
        }
    }
}

/// The probe delay a call with measure `m` showed: the longer of its longest
/// probe wait and the return of the probe it was judged by, counted from the
/// call's start.
fn probe_delay_us(m: &Measured) -> u64
{
    m.max_wait_us.max(m.judged_return_us.unwrap_or(0))
}

/// The fixture size after a call of `size` that lasted `span_us`, inside
/// which no probe was acknowledged: the size whose call, at that rate, lasts
/// [`GROWTH_DELAYS`] of `delay_us`, at least twice `size` and at most
/// `most`. A call with no span grows by twice.
fn grown_size(size: u64, most: u64, delay_us: u64, span_us: u64) -> u64
{
    let fitted = size
        .saturating_mul(delay_us.saturating_mul(GROWTH_DELAYS))
        .checked_div(span_us)
        .unwrap_or(0)
        .saturating_add(1);
    fitted.max(size.saturating_mul(2)).min(most)
}

/// Log one attempt's own measure.
fn log_attempt(m: &Measured)
{
    crate::log_u64("latency attempt span_us=", m.span_us);
    crate::log_u64("latency attempt max_probe_wait_us=", m.max_wait_us);
    crate::log_u64("latency attempt unacked_us=", m.unacked_us);
    crate::log_u64("latency attempt inconclusive=", u64::from(m.inconclusive));
    if let Some(returned) = m.judged_return_us
    {
        crate::log_u64("latency attempt judged_probe_return_us=", returned);
    }
}
