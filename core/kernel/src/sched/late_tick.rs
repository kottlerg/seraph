// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/sched/late_tick.rs

//! The late-tick record: each CPU's timer tick that entered a whole tick period
//! or more past the deadline it was due at, with the part of its lateness the
//! kernel can prove was the host's (core/kernel/docs/scheduler.md § Late
//! Ticks).
//!
//! Each tick compares its entry time with the deadline the previous tick armed,
//! or the one an idle CPU armed since in its place ([`set_due`]). A dispatch that
//! starts a stopped tick again past such a deadline records it as the tick would
//! have ([`restart`]), in kernel mode.
//! A tick a period or more late is classified by what it interrupted:
//!
//! - **User mode**, at a PC other than the one this CPU's last return to user
//!   mode resumed at ([`PerCpuData::user_resume_pc`](crate::percpu::PerCpuData),
//!   which every return to user mode stores, its low 32 bits): the CPU retired a
//!   user instruction with interrupts on after that return, and a tick pending
//!   at the return would have been taken before it, so the tick fell due in user
//!   time and all of its lateness is the host's. At the resume PC nothing is
//!   proved: all of it is the guest's, as it is at a PC that differs from the
//!   resume PC only above the low 32 bits the slot holds ([`pc_low`]).
//! - **The idle halt**, which the idle loop stamps with the clock right before
//!   it halts ([`note_halt`]) and which any other interrupt ends
//!   ([`end_halt`]): the lateness from the later of the deadline and the stamp
//!   is the host's, the rest the guest's. A wait that returned with no
//!   interrupt and no wake leaves the stamp suspended ([`suspend_halt`]) until
//!   the next wait, which goes on with the same halt ([`halt_goes_on`]).
//! - **Kernel mode** anywhere else, between two such waits included: all of it
//!   is the guest's.
//!
//! So the host part holds no guest time with interrupts masked, apart from the
//! handler of an NMI (x86-64) or SSE event (riscv64) taken in the idle halt,
//! which leaves the stamp in place (core/kernel/docs/scheduler.md § Late
//! Ticks). The record is
//! a ring of [`LATE_TICK_RING`] entries in the CPU's `CpuDiag`, written by
//! the CPU's own tick and [`restart`] and read by `SYS_SYSTEM_INFO(LateTicks)` on
//! the same CPU ([`query`]), all with interrupts masked, so neither interleaves with the
//! other. Each thread reads through its own cursor ([`LateTickCursor`]),
//! which a call on another CPU resets, so it reads only records written after
//! its first call on the CPU.
//!
//! The classification, the record's encoding and the cursor's arithmetic are
//! the pure functions [`classify`], [`LateTick::of`] and [`step`], tested
//! on the host; the glue that reads the clock, the per-CPU state and the
//! caller's TCB is kernel-only.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed};

/// Records each CPU's ring holds: a power of two, so a sequence number masked
/// to it names its slot. The record of a tick a millisecond or more late is
/// rare on a host that does not hold the vCPU; the ring keeps the latest 32,
/// and a reader learns how many it lost (`LATE_TICKS_LOST`).
pub const LATE_TICK_RING: usize = 32;

/// [`LATE_TICK_RING`] as the sequence numbers' type.
const RING_SEQ: u64 = LATE_TICK_RING as u64;

const _: () = assert!(
    LATE_TICK_RING.is_power_of_two(),
    "the ring is indexed by a mask"
);

/// The low 32 bits of a user PC: what `PerCpuData::user_resume_pc` holds of
/// the PC a return to user mode resumes at, in the word beside `return_work`
/// that keeps the struct's size. Two PCs that differ only above these bits
/// compare equal, which [`classify`] counts as the guest's, so the truncation
/// can hide a host hold and never excuses guest time.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the slot holds the low 32 bits of the PC by design (above)"
)]
pub const fn pc_low(pc: u64) -> u32
{
    pc as u32
}

/// What a tick interrupted, as [`classify`] reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Interrupted
{
    /// User mode at `pc`; `resume` is the PC this CPU's last return to user
    /// mode resumed at. Each is the low 32 bits of its PC ([`pc_low`]).
    User
    {
        /// The interrupted user PC, its low 32 bits.
        pc: u32,
        /// The PC of this CPU's last return to user mode, its low 32 bits.
        resume: u32,
    },
    /// The idle halt, stamped at clock value `stamp` before it halted.
    Halt
    {
        /// The clock when the idle loop halted.
        stamp: u64,
    },
    /// Kernel mode, outside the idle halt.
    Kernel,
}

/// The value of a CPU's halt stamp between two waits of one idle halt: the first
/// returned with no interrupt and no wake, as `mwait` and `wrs.nto` may for any
/// reason, and the idle loop is on its way to the next. No clock reads it.
const SUSPENDED: u64 = u64::MAX;

impl Interrupted
{
    /// What a tick taken in kernel mode interrupted, from the CPU's halt stamp:
    /// the idle halt only while the CPU waits in it, not between two waits.
    const fn in_kernel(stamp: u64) -> Self
    {
        match stamp
        {
            0 | SUSPENDED => Self::Kernel,
            _ => Self::Halt { stamp },
        }
    }
}

/// A tick's lateness and its host part, in clock units, for a tick that
/// entered at `entry` a whole `period` or more past the deadline `due` it
/// was armed for; `None` for a tick less late, for one with no deadline armed
/// yet (`due` 0) and before the timer has a period (`period` 0).
///
/// The host part is the whole lateness for a tick that interrupted user mode
/// away from its last resume PC, nothing for one at the resume PC or in kernel
/// mode, and for one that interrupted the idle halt the time from the later of
/// the deadline and the halt's stamp (module documentation).
pub fn classify(entry: u64, due: u64, period: u64, interrupted: Interrupted) -> Option<(u64, u64)>
{
    if due == 0 || period == 0
    {
        return None;
    }
    let late = entry.checked_sub(due)?;
    if late < period
    {
        return None;
    }
    let host = match interrupted
    {
        Interrupted::User { pc, resume } if pc != resume => late,
        Interrupted::User { .. } | Interrupted::Kernel => 0,
        Interrupted::Halt { stamp } => entry.saturating_sub(due.max(stamp)),
    };
    Some((late, host))
}

/// One record as `SYS_SYSTEM_INFO(LateTicks)` returns it: the deadline in
/// microseconds on the `ElapsedUs` clock, and the lateness and its host part
/// in microseconds, each saturating at [`SPAN_MAX`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LateTick
{
    /// The deadline the tick was due at, in microseconds since the timer's
    /// calibration (`ElapsedUs`'s clock).
    pub due: u64,
    /// The tick's lateness, in microseconds.
    pub late: u32,
    /// The part of `late` that was the host's, in microseconds; at most
    /// `late`.
    pub host: u32,
}

/// The bound of a record's lateness and host part, in microseconds: 2^31 - 1,
/// about 35.8 minutes. It keeps bit 63 of the `LATE_TICKS_SPAN` word clear, so
/// the word, which `SYS_SYSTEM_INFO` returns in the primary register, never
/// reads as a negative error code.
pub const SPAN_MAX: u32 = i32::MAX.cast_unsigned();

impl LateTick
{
    /// The record of a tick that entered at clock value `entry`, due at
    /// `due`, with host part `host` (clock units, at most `entry - due`),
    /// each time converted by `us`, the clock's conversion to microseconds
    /// since calibration (`timer::us_at`). Each microsecond figure is a
    /// difference of two converted times, so `host` never exceeds
    /// `late`. `None` when `us` converts none (before calibration), or
    /// for a deadline at microsecond 0, which `LATE_TICKS_NEXT` could not tell
    /// from no record.
    pub fn of(entry: u64, due: u64, host: u64, us: impl Fn(u64) -> Option<u64>) -> Option<Self>
    {
        let entry_us = us(entry)?;
        let due_us = us(due)?;
        let host_start_us = us(entry.saturating_sub(host))?;
        if due_us == 0
        {
            return None;
        }
        let narrow = |v: u64| u32::try_from(v.min(u64::from(SPAN_MAX))).unwrap_or(SPAN_MAX);
        Some(Self {
            due: due_us,
            late: narrow(entry_us.saturating_sub(due_us)),
            host: narrow(entry_us.saturating_sub(host_start_us.max(due_us))),
        })
    }

    /// The `LATE_TICKS_SPAN` word: `late` in the high half, `host` in
    /// the low.
    pub fn span(self) -> u64
    {
        (u64::from(self.late) << 32) | u64::from(self.host)
    }
}

/// The word of `SYS_SYSTEM_INFO(LateTicks)` that arg1 names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Word
{
    /// `LATE_TICKS_NEXT`: move to the next record, return its deadline.
    Next,
    /// `LATE_TICKS_SPAN`: the span word of the record `Next` last returned.
    Span,
    /// `LATE_TICKS_LOST`: the records the ring overwrote before the cursor
    /// reached them.
    Lost,
}

impl Word
{
    /// The word arg1 names, or `None` for a value that names none.
    pub fn of(arg: u64) -> Option<Self>
    {
        match arg
        {
            syscall::LATE_TICKS_NEXT => Some(Self::Next),
            syscall::LATE_TICKS_SPAN => Some(Self::Span),
            syscall::LATE_TICKS_LOST => Some(Self::Lost),
            _ => None,
        }
    }
}

/// A thread's read position in one CPU's ring, the values of
/// [`LateTickCursor`] as [`step`] reads and moves them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cursor
{
    /// The CPU whose ring the cursor reads; [`NO_CURSOR`] before the thread's
    /// first call.
    pub cpu: u32,
    /// Sequence number of the next record `Next` returns.
    pub next: u64,
    /// One past the sequence number of the record `Next` last returned; 0
    /// when it returned none.
    pub current: u64,
    /// Records skipped because the ring overwrote them before the cursor
    /// reached them.
    pub lost: u64,
}

/// [`Cursor::cpu`] of a thread that has made no `LateTicks` call: no CPU
/// index, since a CPU index is below `CPU_COUNT`.
pub const NO_CURSOR: u32 = u32::MAX;

/// The slot of the ring that holds record `seq`.
pub fn slot(seq: u64) -> usize
{
    (seq & (RING_SEQ - 1)) as usize
}

/// The answer to `word` for a thread whose cursor is `cursor`, made on CPU
/// `cpu`, whose ring has had `written` records written; `read` gives a
/// slot's deadline and span words. `None` is `InvalidState`.
///
/// A cursor that names another CPU (or none) is reset to this CPU's next
/// record and the call answers `None`, whatever the word, so a thread reads
/// only records written after its first call on the CPU. `Next` first skips
/// the records the ring overwrote ahead of the cursor, counting them lost,
/// then returns the next record's deadline and makes it current, or returns 0
/// and leaves none current when no record follows. `Span` returns the current
/// record's span, or `None` when there is none or the ring has overwritten it
/// since. `Lost` returns the records lost so far, those overwritten ahead of
/// the cursor included.
pub fn step(
    cursor: &mut Cursor,
    cpu: u32,
    written: u64,
    word: Word,
    read: impl Fn(usize) -> (u64, u64),
) -> Option<u64>
{
    if cursor.cpu != cpu
    {
        *cursor = Cursor {
            cpu,
            next: written,
            current: 0,
            lost: 0,
        };
        return None;
    }
    let oldest = written.saturating_sub(RING_SEQ);
    match word
    {
        Word::Next =>
        {
            if cursor.next < oldest
            {
                cursor.lost = cursor.lost.saturating_add(oldest.wrapping_sub(cursor.next));
                cursor.next = oldest;
            }
            if cursor.next >= written
            {
                cursor.current = 0;
                return Some(0);
            }
            let seq = cursor.next;
            cursor.next = seq.wrapping_add(1);
            cursor.current = cursor.next;
            Some(read(slot(seq)).0)
        }
        Word::Span =>
        {
            let seq = cursor.current.checked_sub(1)?;
            (seq >= oldest).then(|| read(slot(seq)).1)
        }
        Word::Lost => Some(
            cursor
                .lost
                .saturating_add(oldest.saturating_sub(cursor.next)),
        ),
    }
}

/// One slot of a CPU's ring: a record's deadline (`LateTick::due`) and its
/// span word (`LateTick::span`).
pub struct LateTickSlot
{
    due_us: AtomicU64,
    span: AtomicU64,
}

/// One CPU's late-tick state, a field of its `CpuDiag`: the deadline its
/// timer is armed for, the idle halt's stamp, and the ring. Every field is
/// written by this CPU alone (its tick, its idle loop, its other interrupts'
/// entry), with interrupts masked apart from the idle loop's two writes of the
/// stamp once its wait returns, which an interrupt can precede: [`end_halt`]
/// stores the 0 the interrupt does, and [`suspend_halt`]'s compare-exchange
/// keeps the interrupt's 0. The ring is read only by a syscall on this CPU, with interrupts
/// masked, so Relaxed loads and stores suffice. Zero
/// is every field's initial value: no deadline armed, no halt, no record.
pub struct LateTicks
{
    /// The clock value the next tick is due at: the previous tick's entry plus
    /// a period, or what an idle CPU armed since in its place ([`set_due`]); 0
    /// before the first tick. It is no register's value: the TSC
    /// deadline or `stimecmp` holds the counter value it converts to.
    armed: AtomicU64,
    /// The clock value at which the idle loop last halted this CPU, 0 when it
    /// is not halted, and [`SUSPENDED`] between two waits of one halt: set by
    /// [`note_halt`] and [`suspend_halt`], cleared by [`end_halt`] and by every
    /// tick.
    halt_stamp: AtomicU64,
    /// Records written since boot; record `n` is in slot `slot(n)` until
    /// record `n + LATE_TICK_RING` overwrites it.
    written: AtomicU64,
    /// The ring.
    ring: [LateTickSlot; LATE_TICK_RING],
}

/// A thread's [`Cursor`], a field of its TCB: read and written only by the
/// thread's own `SYS_SYSTEM_INFO(LateTicks)` call, on the CPU it runs on,
/// Relaxed (core/kernel/docs/scheduling-internals.md § Cross-CPU TCB
/// Ownership, the Late-tick cursor row).
pub struct LateTickCursor
{
    cpu: AtomicU32,
    next: AtomicU64,
    current: AtomicU64,
    lost: AtomicU64,
}

impl LateTickCursor
{
    /// A cursor that names no CPU: the thread's first call resets it.
    pub const fn new() -> Self
    {
        Self {
            cpu: AtomicU32::new(NO_CURSOR),
            next: AtomicU64::new(0),
            current: AtomicU64::new(0),
            lost: AtomicU64::new(0),
        }
    }

    fn load(&self) -> Cursor
    {
        Cursor {
            cpu: self.cpu.load(Relaxed),
            next: self.next.load(Relaxed),
            current: self.current.load(Relaxed),
            lost: self.lost.load(Relaxed),
        }
    }

    fn store(&self, cursor: Cursor)
    {
        self.cpu.store(cursor.cpu, Relaxed);
        self.next.store(cursor.next, Relaxed);
        self.current.store(cursor.current, Relaxed);
        self.lost.store(cursor.lost, Relaxed);
    }
}

impl Default for LateTickCursor
{
    fn default() -> Self
    {
        Self::new()
    }
}

/// When a tick entered and when it was due, both values of the clock
/// (`timer::clock_now`), and the timer's period in that clock's units: what
/// [`on_tick`] hands `sched::timer_tick`.
#[derive(Clone, Copy)]
pub struct TickTimes
{
    /// The clock at the tick's entry.
    pub entry: u64,
    /// The deadline the timer was armed for; 0 when none was, on a CPU's first
    /// tick after its timer started.
    pub due: u64,
    /// The tick period.
    pub period: u64,
}

/// The tick's part of the record: called by each architecture's timer
/// interrupt on entry with interrupts masked, `entry` the clock at entry,
/// `next_due` the deadline it arms for the next tick, `period` the tick
/// period in clock units, and `user_pc` the interrupted PC when the tick
/// interrupted user mode. Arms the next deadline and ends any idle halt's stamp;
/// a tick a period or more late takes the out-of-line [`record`]. Returns the
/// tick's times, for `sched::timer_tick`.
#[cfg(not(test))]
#[inline]
pub fn on_tick(entry: u64, next_due: u64, period: u64, user_pc: Option<u64>) -> TickTimes
{
    let state = &super::this_cpu_diag().late_ticks;
    let due = state.armed.load(Relaxed);
    state.armed.store(next_due, Relaxed);
    let stamp = state.halt_stamp.load(Relaxed);
    state.halt_stamp.store(0, Relaxed);
    if overdue(entry, due, period)
    {
        record(state, entry, due, period, stamp, user_pc);
    }
    TickTimes { entry, due, period }
}

/// Classify a late tick and write its record (the slow path of [`on_tick`] and
/// [`restart`]).
#[cfg(not(test))]
#[cold]
#[inline(never)]
fn record(state: &LateTicks, entry: u64, due: u64, period: u64, stamp: u64, user_pc: Option<u64>)
{
    let interrupted = match user_pc
    {
        Some(pc) =>
        {
            // SAFETY: the tick runs with interrupts masked on a CPU whose
            // per-CPU pointer is installed, so the entry is this CPU's.
            let percpu = unsafe { crate::percpu::this_cpu() };
            // SAFETY: the entry of the per-CPU slab, live for the boot.
            let percpu = unsafe { &*percpu };
            Interrupted::User {
                pc: pc_low(pc),
                resume: percpu.user_resume_pc.load(Relaxed),
            }
        }
        None => Interrupted::in_kernel(stamp),
    };
    let Some((_, host)) = classify(entry, due, period, interrupted)
    else
    {
        return;
    };
    let Some(tick) = LateTick::of(entry, due, host, crate::arch::current::timer::us_at)
    else
    {
        return;
    };
    let seq = state.written.load(Relaxed);
    let slot = state.ring.get(slot(seq));
    if let Some(slot) = slot
    {
        slot.due_us.store(tick.due, Relaxed);
        slot.span.store(tick.span(), Relaxed);
    }
    state.written.store(seq.wrapping_add(1), Relaxed);
}

/// Whether the halt the idle loop is about to take goes on from its last one,
/// which ended with no interrupt and no wake ([`suspend_halt`]) and which none
/// has ended since. Called with interrupts masked, before [`note_halt`].
#[cfg(not(test))]
#[inline]
pub fn halt_goes_on() -> bool
{
    super::this_cpu_diag().late_ticks.halt_stamp.load(Relaxed) == SUSPENDED
}

/// Mark this CPU's idle halt as one that may go on: called by the idle loop,
/// with interrupts enabled, when its wait returned and no waker ended it. An
/// interrupt that ended the halt cleared the stamp and leaves nothing to mark;
/// the compare-exchange keeps the clear of one taken here.
#[cfg(not(test))]
#[inline]
pub fn suspend_halt()
{
    let stamp = &super::this_cpu_diag().late_ticks.halt_stamp;
    let halted = stamp.load(Relaxed);
    if halted != 0
    {
        let _ = stamp.compare_exchange(halted, SUSPENDED, Relaxed, Relaxed);
    }
}

/// Stamp this CPU's idle halt with the clock: called by the idle loop with
/// interrupts masked, right before it halts.
#[cfg(not(test))]
#[inline]
pub fn note_halt()
{
    let now = crate::arch::current::timer::clock_now().max(1);
    super::this_cpu_diag()
        .late_ticks
        .halt_stamp
        .store(now, Relaxed);
}

/// End this CPU's idle halt: called by the idle loop when a waker ended its
/// wait and before it dispatches a thread, and by every interrupt other than
/// the tick taken in kernel mode, whose handler runs with interrupts masked, so
/// that a tick it delays is classified as kernel mode, not as the halt.
#[cfg(not(test))]
#[inline]
pub fn end_halt()
{
    super::this_cpu_diag()
        .late_ticks
        .halt_stamp
        .store(0, Relaxed);
}

/// Record that this CPU's timer is armed for `due` instead of the deadline
/// [`on_tick`] recorded, so its next tick is measured against that. Called with
/// interrupts masked, beside the write of the timer that stops the tick
/// (`sched::idle_tick`).
#[cfg(not(test))]
pub fn set_due(due: u64)
{
    super::this_cpu_diag().late_ticks.armed.store(due, Relaxed);
}

/// Record that this CPU's tick started again at clock `now` and is due next at
/// `next`, a period on. Another interrupt can bring the CPU here with the
/// stopped tick's deadline already past, and the write of the timer took that
/// deadline away: when it is a period or more past, the restart records it as the
/// tick would have, in kernel mode. Called as [`set_due`] is.
///
/// Returns how far `now` is past that deadline ([`past_due`]): time the next tick's
/// `due` no longer shows as lateness.
#[cfg(not(test))]
pub fn restart(now: u64, next: u64) -> u64
{
    let state = &super::this_cpu_diag().late_ticks;
    let due = state.armed.load(Relaxed);
    state.armed.store(next, Relaxed);
    let period = next.saturating_sub(now);
    if overdue(now, due, period)
    {
        record(state, now, due, period, 0, None);
    }
    past_due(now, due)
}

/// How far clock `now` is past the deadline `due`: 0 when it has not passed, or when
/// there was none (`due` 0).
#[inline]
const fn past_due(now: u64, due: u64) -> u64
{
    if due == 0
    {
        return 0;
    }
    now.saturating_sub(due)
}

/// Whether a tick at clock `entry` that was due at `due`, 0 when none was, comes a
/// whole `period` or more late.
#[inline]
const fn overdue(entry: u64, due: u64, period: u64) -> bool
{
    due != 0 && entry >= due.saturating_add(period)
}

/// Forget the deadline and the halt this CPU's next tick is measured against:
/// called as the CPU stops (`cpu_stop`), since no tick is due until its timer
/// starts again.
#[cfg(not(test))]
pub fn forget_due()
{
    let state = &super::this_cpu_diag().late_ticks;
    state.armed.store(0, Relaxed);
    state.halt_stamp.store(0, Relaxed);
}

/// `SYS_SYSTEM_INFO(LateTicks)`: the answer to the word arg1 names ([`step`])
/// from this CPU's ring through the calling thread's cursor: `InvalidArgument`
/// for a value that names no word, `InvalidState` where [`step`] answers none.
///
/// The ring and the cursor are this CPU's and the caller's: syscall context
/// is not preemptible and runs with interrupts masked
/// (core/kernel/docs/scheduler.md § Kernel-Mode Preemption Points), so no tick
/// writes the ring during the read and the CPU is the one the call entered on.
///
/// Kept out of line: inlined through `sys_system_info` into
/// `syscall::dispatch`, it changes that function's register allocation on
/// the path every syscall takes, which the gated icount rows count.
#[cfg(not(test))]
#[inline(never)]
pub fn query(arg: u64) -> Result<u64, syscall::SyscallError>
{
    let word = Word::of(arg).ok_or(syscall::SyscallError::InvalidArgument)?;
    let cpu = crate::arch::current::cpu::current_cpu();
    // SAFETY: the per-CPU pointer is installed on every CPU that takes a
    // syscall.
    let current = unsafe { crate::percpu::current_thread() };
    // SAFETY: non-null, `current` names the caller's TCB, this CPU's current
    // thread, which lives at least until the call returns.
    let caller = unsafe { current.as_ref() }.ok_or(syscall::SyscallError::InvalidState)?;
    let state = &super::this_cpu_diag().late_ticks;
    let mut cursor = caller.late_ticks.load();
    let answer = step(
        &mut cursor,
        cpu,
        state.written.load(Relaxed),
        word,
        |index| {
            state.ring.get(index).map_or((0, 0), |slot| {
                (slot.due_us.load(Relaxed), slot.span.load(Relaxed))
            })
        },
    );
    caller.late_ticks.store(cursor);
    answer.ok_or(syscall::SyscallError::InvalidState)
}

#[cfg(test)]
mod tests
{
    use super::*;

    const PERIOD: u64 = 1000;

    // Defect guarded: a tick less than a period late, or one before any
    // deadline was armed, recorded as late.
    #[test]
    fn a_tick_under_a_period_late_is_not_recorded()
    {
        assert_eq!(classify(10_999, 10_000, PERIOD, Interrupted::Kernel), None);
        assert_eq!(classify(9_000, 10_000, PERIOD, Interrupted::Kernel), None);
        assert_eq!(classify(50_000, 0, PERIOD, Interrupted::Kernel), None);
        assert_eq!(classify(50_000, 10_000, 0, Interrupted::Kernel), None);
        assert_eq!(
            classify(11_000, 10_000, PERIOD, Interrupted::Kernel),
            Some((1000, 0))
        );
    }

    // Defect guarded: a tick taken in user mode at the PC of the CPU's last
    // return to user mode (no user instruction retired since) excused as the
    // host's, or one taken after user code ran not excused.
    #[test]
    fn user_mode_is_host_only_away_from_the_resume_pc()
    {
        let moved = Interrupted::User {
            pc: 0x4010,
            resume: 0x4000,
        };
        let at_resume = Interrupted::User {
            pc: 0x4000,
            resume: 0x4000,
        };
        assert_eq!(classify(15_000, 10_000, PERIOD, moved), Some((5000, 5000)));
        assert_eq!(classify(15_000, 10_000, PERIOD, at_resume), Some((5000, 0)));
    }

    // Defect guarded: a tick at a PC that differs from the resume PC only above
    // the low 32 bits the slot holds excused as the host's: the two compare
    // equal, so the tick is the guest's.
    #[test]
    fn a_pc_that_differs_only_above_the_low_half_is_the_guests()
    {
        let aliased = Interrupted::User {
            pc: pc_low(0x1_0000_4000),
            resume: pc_low(0x4000),
        };
        assert_eq!(classify(15_000, 10_000, PERIOD, aliased), Some((5000, 0)));
        assert_eq!(pc_low(0x7fff_1234_5678), 0x1234_5678);
    }

    // Defect guarded: kernel time with interrupts masked counted as the host's.
    #[test]
    fn kernel_mode_is_all_guest()
    {
        assert_eq!(
            classify(15_000, 10_000, PERIOD, Interrupted::Kernel),
            Some((5000, 0))
        );
    }

    // Defect guarded: a restart that records a deadline still to come, or one a
    // CPU without a tick never had, and one that drops a deadline long past.
    #[test]
    fn a_deadline_is_overdue_from_a_period_past_it()
    {
        assert!(!overdue(5_000, 0, 1_000));
        assert!(!overdue(5_000, 9_000, 1_000));
        assert!(!overdue(5_999, 5_000, 1_000));
        assert!(overdue(6_000, 5_000, 1_000));
    }

    // Defect guarded: a restart with its deadline still to come, or with none armed,
    // that reports time past it.
    #[test]
    fn a_restart_is_past_only_a_deadline_that_was_armed_and_came()
    {
        assert_eq!(past_due(5_000, 0), 0);
        assert_eq!(past_due(5_000, 9_000), 0);
        assert_eq!(past_due(5_000, 5_000), 0);
        assert_eq!(past_due(5_400, 5_000), 400);
    }

    // Defect guarded: a tick taken between two waits of one idle halt, where the
    // stamp holds no clock value, classified as the halt.
    #[test]
    fn a_tick_between_two_waits_of_a_halt_is_in_the_kernel()
    {
        assert_eq!(Interrupted::in_kernel(SUSPENDED), Interrupted::Kernel);
        assert_eq!(Interrupted::in_kernel(0), Interrupted::Kernel);
        assert_eq!(
            Interrupted::in_kernel(8_000),
            Interrupted::Halt { stamp: 8_000 }
        );
    }

    // Defect guarded: the kernel's work before an idle halt counted as the
    // host's, or the halted time after the deadline not counted.
    #[test]
    fn the_idle_halt_is_host_from_the_later_of_deadline_and_stamp()
    {
        let halted_before = Interrupted::Halt { stamp: 8_000 };
        let halted_after = Interrupted::Halt { stamp: 12_000 };
        assert_eq!(
            classify(15_000, 10_000, PERIOD, halted_before),
            Some((5000, 5000))
        );
        assert_eq!(
            classify(15_000, 10_000, PERIOD, halted_after),
            Some((5000, 3000))
        );
    }

    /// A clock of 10 units per microsecond from calibration at 0.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "the converter LateTick::of takes returns an Option, None before calibration"
    )]
    fn us(clock: u64) -> Option<u64>
    {
        Some(clock / 10)
    }

    // Defect guarded: a record whose host part exceeds its lateness, a
    // lateness that wraps instead of saturating, or a record with a deadline
    // NEXT would read as "no record".
    #[test]
    fn a_record_converts_and_saturates()
    {
        let tick = LateTick::of(150_000, 100_000, 30_000, us);
        assert_eq!(
            tick,
            Some(LateTick {
                due: 10_000,
                late: 5_000,
                host: 3_000,
            })
        );
        assert_eq!(tick.map(LateTick::span), Some(5_000 * (1 << 32) + 3_000));

        let long = LateTick::of(u64::MAX, 10, u64::MAX, us).map(|t| (t.late, t.host));
        assert_eq!(long, Some((SPAN_MAX, SPAN_MAX)));

        assert_eq!(LateTick::of(100_000, 5, 0, us), None);
        assert_eq!(LateTick::of(100_000, 50_000, 0, |_| None), None);
    }

    // Defect guarded: a span word with bit 63 set, which the primary return
    // register carries as a negative error code, so a tick 2^31 us or more
    // late reads as a failed call rather than the record it is.
    #[test]
    fn a_span_word_is_never_negative()
    {
        let late_by = |late_us: u64| {
            LateTick::of((1 + late_us) * 10, 10, late_us * 10, us)
                .map(|t| (t.late, t.host, t.span()))
        };
        let below = u64::from(SPAN_MAX);
        assert_eq!(
            late_by(below).map(|(l, h, _)| (l, h)),
            Some((SPAN_MAX, SPAN_MAX))
        );
        for late_us in [below + 1, 1 << 31, 1 << 32, (1 << 32) + 7, u64::MAX / 20]
        {
            let (late, host, span) = late_by(late_us).expect("a record");
            assert_eq!((late, host), (SPAN_MAX, SPAN_MAX), "late {late_us} us");
            assert!(span.cast_signed() >= 0, "late {late_us} us: span {span:#x}");
        }
    }

    // Defect guarded: a record that carries anything beyond its deadline, its
    // lateness and the host part of it (core/kernel/docs/cross-boundary-
    // disclosure.md, the LateTicks row): the record is these three values and
    // the two words a reader receives are made of them alone.
    #[test]
    fn a_record_carries_due_late_and_host_only()
    {
        let tick = LateTick {
            due: 7,
            late: 2,
            host: 1,
        };
        let LateTick { due, late, host } = tick;
        assert_eq!(core::mem::size_of::<LateTick>(), 16);
        assert_eq!(due, 7);
        assert_eq!(tick.span(), (u64::from(late) << 32) | u64::from(host));
        assert_eq!(core::mem::size_of::<LateTickSlot>(), 16);
    }

    /// A ring whose slot `i` holds deadline `seq` and span `seq + 1000`
    /// for the latest record `seq` written there.
    fn ring(written: u64) -> impl Fn(usize) -> (u64, u64)
    {
        move |index| {
            let seq = (0..written).rev().find(|&s| slot(s) == index).unwrap_or(0);
            (seq, seq + 1000)
        }
    }

    // Defect guarded: a thread reading records from before its first call on a
    // CPU, or another CPU's ring through a cursor set elsewhere.
    #[test]
    fn a_first_call_or_another_cpu_resets_and_answers_invalid_state()
    {
        let mut cursor = LateTickCursor::new().load();
        assert_eq!(cursor.cpu, NO_CURSOR);
        for word in [Word::Next, Word::Span, Word::Lost]
        {
            let mut fresh = cursor;
            assert_eq!(step(&mut fresh, 3, 40, word, ring(40)), None);
            assert_eq!(
                fresh,
                Cursor {
                    cpu: 3,
                    next: 40,
                    current: 0,
                    lost: 0
                }
            );
        }
        assert_eq!(step(&mut cursor, 3, 40, Word::Next, ring(40)), None);
        assert_eq!(step(&mut cursor, 3, 40, Word::Next, ring(40)), Some(0));
        assert_eq!(step(&mut cursor, 4, 7, Word::Lost, ring(7)), None);
        assert_eq!(cursor.next, 7);
    }

    // Defect guarded: NEXT skipping or repeating a record, or SPAN answering
    // for a record NEXT did not return.
    #[test]
    fn next_walks_the_records_and_span_follows()
    {
        let mut cursor = Cursor {
            cpu: 0,
            next: 5,
            current: 0,
            lost: 0,
        };
        assert_eq!(step(&mut cursor, 0, 7, Word::Span, ring(7)), None);
        assert_eq!(step(&mut cursor, 0, 7, Word::Next, ring(7)), Some(5));
        assert_eq!(step(&mut cursor, 0, 7, Word::Span, ring(7)), Some(1005));
        assert_eq!(step(&mut cursor, 0, 7, Word::Next, ring(7)), Some(6));
        assert_eq!(step(&mut cursor, 0, 7, Word::Span, ring(7)), Some(1006));
        assert_eq!(step(&mut cursor, 0, 7, Word::Next, ring(7)), Some(0));
        assert_eq!(step(&mut cursor, 0, 7, Word::Span, ring(7)), None);
        assert_eq!(step(&mut cursor, 0, 8, Word::Next, ring(8)), Some(7));
        assert_eq!(step(&mut cursor, 0, 8, Word::Lost, ring(8)), Some(0));
    }

    // Defect guarded: a reader given an overwritten record as if current, or
    // not told how many it lost.
    #[test]
    fn overwritten_records_are_skipped_and_counted()
    {
        let ring_len = LATE_TICK_RING as u64;
        let mut cursor = Cursor {
            cpu: 1,
            next: 2,
            current: 0,
            lost: 0,
        };
        let written = ring_len + 10;
        assert_eq!(
            step(&mut cursor, 1, written, Word::Lost, ring(written)),
            Some(8)
        );
        assert_eq!(
            step(&mut cursor, 1, written, Word::Next, ring(written)),
            Some(10)
        );
        assert_eq!(
            step(&mut cursor, 1, written, Word::Lost, ring(written)),
            Some(8)
        );
        assert_eq!(
            step(&mut cursor, 1, written, Word::Span, ring(written)),
            Some(1010)
        );
        // The current record overwritten since NEXT returned it.
        let later = written + 1;
        assert_eq!(step(&mut cursor, 1, later, Word::Span, ring(later)), None);
        assert_eq!(
            step(&mut cursor, 1, later, Word::Next, ring(later)),
            Some(11)
        );
        // A record NEXT returned is not lost when the ring overwrites it
        // after; only its span is gone.
        assert_eq!(
            step(&mut cursor, 1, later, Word::Lost, ring(later)),
            Some(8)
        );
    }

    // Defect guarded: an unknown arg1 accepted as a word.
    #[test]
    fn words_are_the_abi_constants()
    {
        assert_eq!(Word::of(syscall::LATE_TICKS_NEXT), Some(Word::Next));
        assert_eq!(Word::of(syscall::LATE_TICKS_SPAN), Some(Word::Span));
        assert_eq!(Word::of(syscall::LATE_TICKS_LOST), Some(Word::Lost));
        assert_eq!(Word::of(3), None);
        assert_eq!(Word::of(u64::MAX), None);
    }

    /// The code of a source line, without its trailing comment.
    fn code(line: &str) -> &str
    {
        line.split("//").next().unwrap_or("")
    }

    /// The asm string literals of a source line's code, each trimmed of
    /// whitespace and its `\n`.
    fn literals(line: &str) -> Vec<String>
    {
        code(line)
            .split('"')
            .skip(1)
            .step_by(2)
            .map(|s| s.replace("\\n", "").trim().to_owned())
            .collect()
    }

    /// The asm instructions of a source line's code, in order: each literal
    /// split at its `\n` and `;` separators, its `\t` escapes read as
    /// spaces, each trimmed, the empty ones dropped, and each leading label
    /// (`1:`, `name:`) split off as an item of its own, so the walk refuses
    /// it as a label and reads the instruction after it.
    fn instructions(line: &str) -> Vec<String>
    {
        let mut out = Vec::new();
        let pieces = code(line)
            .split('"')
            .skip(1)
            .step_by(2)
            .flat_map(|s| s.split("\\n").flat_map(|i| i.split(';')));
        for piece in pieces
        {
            let piece = piece.replace("\\t", " ");
            let mut rest = piece.trim();
            while let Some((label, after)) = rest.split_once(':')
            {
                let is_label = !label.is_empty()
                    && label
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '$');
                if !is_label
                {
                    break;
                }
                out.push(format!("{label}:"));
                rest = after.trim();
            }
            if !rest.is_empty()
            {
                out.push(rest.to_owned());
            }
        }
        out
    }

    /// The returns to user mode in `src`: asm lines holding an instruction
    /// that is one of `mnemonics` ([`instructions`], so one inside a literal
    /// of several instructions or behind a label counts), less those whose
    /// comment marks them as not a return to user mode (`late_tick:`); and
    /// the uses of the store fragment.
    fn returns_and_stores(src: &str, mnemonics: &[&str]) -> (usize, usize, usize)
    {
        let mut returns = 0;
        let mut exempt = 0;
        let mut stores = 0;
        for line in src.lines()
        {
            let is_return = instructions(line)
                .iter()
                .any(|i| mnemonics.contains(&i.as_str()));
            if is_return && line.contains("// late_tick:")
            {
                exempt += 1;
            }
            else if is_return
            {
                returns += 1;
            }
            if code(line).contains("user_resume_store_asm!(")
            {
                stores += 1;
            }
        }
        (returns, exempt, stores)
    }

    /// Every `.rs` file under the kernel's `src/`, but this one (whose tests
    /// name the mnemonics in string literals), with its path relative to
    /// `src/`.
    fn kernel_sources() -> Vec<(String, String)>
    {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut dirs = vec![root.clone()];
        let mut files = Vec::new();
        while let Some(dir) = dirs.pop()
        {
            for entry in std::fs::read_dir(&dir).expect("read a kernel source directory")
            {
                let path = entry.expect("read a directory entry").path();
                if path.is_dir()
                {
                    dirs.push(path);
                }
                else if path.extension().is_some_and(|e| e == "rs")
                {
                    let rel = path
                        .strip_prefix(&root)
                        .expect("a path under src/")
                        .to_string_lossy()
                        .replace('\\', "/");
                    if rel != "sched/late_tick.rs"
                    {
                        let src = std::fs::read_to_string(&path).expect("read a kernel source");
                        files.push((rel, src));
                    }
                }
            }
        }
        files
    }

    /// The returns, exempt returns and stores of `mnemonics` summed over the
    /// kernel's sources whose path starts with `prefix`, and the returns found
    /// in the sources outside it.
    fn count_under(prefix: &str, mnemonics: &[&str]) -> ((usize, usize, usize), usize)
    {
        let (mut returns, mut exempt, mut stores, mut outside) = (0, 0, 0, 0);
        for (path, src) in kernel_sources()
        {
            let (r, e, s) = returns_and_stores(&src, mnemonics);
            if path.starts_with(prefix)
            {
                returns += r;
                exempt += e;
                stores += s;
            }
            else
            {
                outside += r + e;
            }
        }
        ((returns, exempt, stores), outside)
    }

    /// The registers an x86-64 instruction names when it writes `eax`'s
    /// register, the 64-bit one and each of its parts.
    const X86_RAX: [&str; 5] = ["rax", "eax", "ax", "al", "ah"];

    /// The x86-64 mnemonics the walk can read: each writes no register but
    /// its first operand, and the first four not even that. Any other
    /// mnemonic may write `rax` implicitly (`cpuid`, `rdmsr`, `cdqe`,
    /// `lodsq`, `xchg`, a call, ...), so the walk counts it as a write.
    const X86_EXPLICIT: [&str; 18] = [
        "cmp", "test", "push", "nop", "mov", "movzx", "movsx", "lea", "add", "sub", "and", "or",
        "xor", "pop", "shl", "shr", "inc", "dec",
    ];

    /// The riscv64 integer registers by number: the ABI name of `x<n>`.
    const RISCV_ABI: [&str; 32] = [
        "zero", "ra", "sp", "gp", "tp", "t0", "t1", "t2", "s0", "s1", "a0", "a1", "a2", "a3", "a4",
        "a5", "a6", "a7", "s2", "s3", "s4", "s5", "s6", "s7", "s8", "s9", "s10", "s11", "t3", "t4",
        "t5", "t6",
    ];

    /// The one name of riscv64 register `reg`, whichever it is written by: its
    /// ABI name for `x<n>` and for `fp` (`s0`); any other text as it is.
    fn riscv_register(reg: &str) -> &str
    {
        if reg == "fp"
        {
            return "s0";
        }
        reg.strip_prefix('x')
            .and_then(|n| n.parse::<usize>().ok())
            .and_then(|n| RISCV_ABI.get(n).copied())
            .unwrap_or(reg)
    }

    /// Whether `insn` (one asm instruction, trimmed) writes `reg`, or may: a
    /// write to the register as the first operand, an instruction that writes
    /// it implicitly, a call, or anything the walk cannot read.
    fn writes(insn: &str, reg: &str) -> bool
    {
        let (mnemonic, operands) = insn.split_once(char::is_whitespace).unwrap_or((insn, ""));
        let first = operands.split(',').next().unwrap_or("").trim();
        if reg == "eax"
        {
            // Control and fence instructions write no general register.
            let control = mnemonic.starts_with('j')
                || ["cli", "sti", "swapgs", "lfence", "mfence", "sfence", "verw"]
                    .contains(&mnemonic);
            if control
            {
                return false;
            }
            if !X86_EXPLICIT.contains(&mnemonic)
            {
                return true;
            }
            let reads_only = X86_EXPLICIT[..4].contains(&mnemonic);
            return !reads_only && X86_RAX.contains(&first);
        }
        if mnemonic == "call" || mnemonic == "jal" || mnemonic == "jalr"
        {
            return true;
        }
        let stores = ["sd", "sw", "sh", "sb", "fsd", "fsw"];
        let reads_only = stores.contains(&mnemonic)
            || mnemonic.starts_with('b')
            || mnemonic.starts_with("csrw")
            || mnemonic.starts_with("csrs")
            || mnemonic.starts_with("csrc")
            || mnemonic == "fence";
        !reads_only && riscv_register(first) == riscv_register(reg)
    }

    /// Check each store of a resume PC in `src`: walking back from it, the
    /// first instruction that writes (or may write) the stored register is a
    /// load matching `is_load`, with no label, no macro and nothing else that
    /// could write the register between the two. Returns the line index of
    /// each store's load, or the first store it refuses, with the reason.
    fn resume_pc_loads(src: &str, is_load: impl Fn(&str) -> bool) -> Result<Vec<usize>, String>
    {
        let lines: Vec<&str> = src.lines().collect();
        let mut loads = Vec::new();
        for (at, line) in lines.iter().enumerate()
        {
            if !code(line).contains("user_resume_store_asm!(")
            {
                continue;
            }
            let reg = literals(line)
                .into_iter()
                .next()
                .ok_or_else(|| format!("line {}: a store naming no register", at + 1))?;
            let mut found = None;
            for back in (0..at).rev()
            {
                let prev = code(lines[back]).trim();
                if prev.is_empty()
                {
                    continue;
                }
                let insns = instructions(lines[back]);
                // A macro's literal arguments are no instructions of its
                // expansion, which may write the register.
                if literals(lines[back]).is_empty() || prev.contains("!(")
                {
                    return Err(format!(
                        "line {}: the walk from the store met code it cannot read: {prev}",
                        back + 1
                    ));
                }
                for insn in insns.iter().rev()
                {
                    if insn.ends_with(':')
                    {
                        return Err(format!("line {}: a label between load and store", back + 1));
                    }
                    if writes(insn, &reg)
                    {
                        if is_load(insn)
                        {
                            found = Some(back);
                            break;
                        }
                        return Err(format!(
                            "line {}: {reg} last written by {insn}, not by the resume-PC load",
                            back + 1
                        ));
                    }
                }
                if found.is_some()
                {
                    break;
                }
            }
            loads.push(found.ok_or_else(|| format!("line {}: no load before the store", at + 1))?);
        }
        Ok(loads)
    }

    /// The x86-64 frames' resume-PC slot: the saved RIP at offset 120 of the
    /// trap frame, whichever register points at it.
    fn x86_rip_load(insn: &str) -> bool
    {
        ["rsp", "rdi", "rsi"]
            .iter()
            .any(|base| insn == format!("mov rax, [{base} + 120]"))
    }

    /// The riscv64 trap frame's resume-PC slot, the saved `sepc` at offset
    /// 248, loaded into `t0`.
    fn riscv_sepc_load(insn: &str) -> bool
    {
        insn == "ld t0, 248(sp)" || insn == "ld t0, 248(a0)"
    }

    // Defect guarded: a return to user mode that stores, as its resume PC, a
    // value other than the PC it resumes at (another register, a stale load,
    // a register clobbered between the load and the store), so a tick taken
    // at the return reads as the host's. Each store site of each architecture
    // must store the register last loaded from its frame's resume-PC slot,
    // and riscv64's syscall return must load `sepc` after the dispatcher
    // stepped it past the `ecall` (`trap_frame`, `a_step_moves_an_unchanged_
    // sepc_past_the_ecall`). The check reads the source, not the running
    // kernel.
    #[test]
    fn every_resume_pc_store_stores_the_frames_resume_pc()
    {
        // Every source under each architecture's directory is checked, and
        // the sites checked are all the stores the count test counts, so a
        // store added in any file is value-checked too.
        let sites_under = |prefix: &str, is_load: &dyn Fn(&str, &str) -> bool| {
            let mut sites = 0;
            for (path, src) in kernel_sources()
            {
                if path.starts_with(prefix)
                {
                    let loads = resume_pc_loads(&src, |i| is_load(&path, i)).expect(&path);
                    sites += loads.len();
                }
            }
            sites
        };
        let (x86, _) = count_under("arch/x86_64/", &["iretq", "sysretq"]);
        assert_eq!(sites_under("arch/x86_64/", &|_, i| x86_rip_load(i)), x86.2);
        // The SSE completion's frame holds the interrupted `sepc` at 256.
        let riscv_load = |path: &str, i: &str| {
            if path == "arch/riscv64/sse.rs"
            {
                i == "ld t1, 256(sp)"
            }
            else
            {
                riscv_sepc_load(i)
            }
        };
        let (riscv, _) = count_under("arch/riscv64/", &["sret"]);
        assert_eq!(sites_under("arch/riscv64/", &riscv_load), riscv.2);

        let src = kernel_sources()
            .into_iter()
            .find(|(p, _)| p == "arch/riscv64/interrupts.rs")
            .map(|(_, s)| s)
            .expect("the riscv64 trap source");
        let loads = resume_pc_loads(&src, riscv_sepc_load).expect("riscv64 interrupts.rs");
        assert_eq!(loads.len(), 1);
        let dispatch = src
            .lines()
            .position(|l| instructions(l).iter().any(|i| i == "call {syscall}"))
            .expect("the syscall dispatch call");
        assert!(
            dispatch < loads[0],
            "the trap exit loads sepc before the syscall's step"
        );
    }

    // Defect guarded: a value check that passes a wrong store. Each form of
    // the defect, on each architecture, is refused.
    #[test]
    fn a_wrong_resume_pc_store_is_refused()
    {
        let x86_ok = "\"mov rax, [rsp + 120]\",\n\"cli\",\nuser_resume_store_asm!(\"eax\"),";
        resume_pc_loads(x86_ok, x86_rip_load).expect("a correct store passes");
        for bad in [
            // The store above the load.
            "\"cli\",\nuser_resume_store_asm!(\"eax\"),\n\"mov rax, [rsp + 120]\",",
            // Another register stored.
            "\"mov rax, [rsp + 120]\",\nuser_resume_store_asm!(\"ecx\"),",
            // The register clobbered between.
            "\"mov rax, [rsp + 120]\",\n\"rdmsr\",\nuser_resume_store_asm!(\"eax\"),",
            // Another slot loaded.
            "\"mov rax, [rsp + 128]\",\nuser_resume_store_asm!(\"eax\"),",
            // A label a jump could reach between.
            "\"mov rax, [rsp + 120]\",\n\"1:\",\nuser_resume_store_asm!(\"eax\"),",
            // A clobber in an earlier literal of a line.
            "\"mov rax, [rsp + 120]\",\n\"rdmsr\", \"lfence\",\nuser_resume_store_asm!(\"eax\"),",
            // A clobber earlier in a literal of several instructions.
            "\"mov rax, [rsp + 120]\",\n\"cdqe\\n nop\",\nuser_resume_store_asm!(\"eax\"),",
            // An implicit writer the walk does not know.
            "\"mov rax, [rsp + 120]\",\n\"lodsd\",\nuser_resume_store_asm!(\"eax\"),",
        ]
        {
            assert!(resume_pc_loads(bad, x86_rip_load).is_err(), "{bad}");
        }
        let rv_ok = "\"ld t0, 248(sp)\",\n\"csrw sepc, t0\",\nuser_resume_store_asm!(\"t0\"),";
        resume_pc_loads(rv_ok, riscv_sepc_load).expect("a correct store passes");
        for bad in [
            "user_resume_store_asm!(\"t0\"),\n\"ld t0, 248(sp)\",",
            "\"ld t0, 248(sp)\",\nuser_resume_store_asm!(\"t1\"),",
            "\"ld t0, 248(sp)\",\n\"ld t0, 272(sp)\",\nuser_resume_store_asm!(\"t0\"),",
            // A clobber behind a label on its line, which a jump could reach.
            "\"ld t0, 248(sp)\",\n\"1: li t0, 0\",\nuser_resume_store_asm!(\"t0\"),",
            // A label alone before an unchanged load's store.
            "\"ld t0, 248(sp)\",\n\"2: csrw sepc, t0\",\nuser_resume_store_asm!(\"t0\"),",
            "\"ld t0, 248(sp)\",\n\"call {f}\",\nuser_resume_store_asm!(\"t0\"),",
            // A clobber through the register's number.
            "\"ld t0, 248(sp)\",\n\"addi x5, x5, 4\",\nuser_resume_store_asm!(\"t0\"),",
            "\"ld t0, 248(sp)\",\n\"mv x5, a0\",\nuser_resume_store_asm!(\"t0\"),",
            // A clobber with a tab after its mnemonic.
            "\"ld t0, 248(sp)\",\n\"li\\tt0, 0\",\nuser_resume_store_asm!(\"t0\"),",
            // A macro between, whose literal argument reads as no instruction.
            "\"ld t0, 248(sp)\",\nclobber!(\"t0\"),\nuser_resume_store_asm!(\"t0\"),",
        ]
        {
            assert!(resume_pc_loads(bad, riscv_sepc_load).is_err(), "{bad}");
        }
    }

    // Defect caught: the return count read a return only as a whole literal,
    // so one inside a literal of several instructions or behind a label was
    // not counted, and a return added that way without its store passed.
    #[test]
    fn a_return_inside_a_longer_literal_is_counted()
    {
        let src = "\"swapgs\\n sysretq\",\n\"87: iretq\",\n\"csrw sepc, t0; sret\",";
        assert_eq!(returns_and_stores(src, &["iretq", "sysretq"]), (2, 0, 0));
        assert_eq!(returns_and_stores(src, &["sret"]), (1, 0, 0));
    }

    // Defect guarded: a return to user mode added without the store of its
    // resume PC, which would leave the previous return's PC in the slot and
    // let a tick taken at the new return's PC read as the host's. Every file
    // of the kernel's `src/` is read, so a return added in any file counts.
    // Every `sysretq` and `iretq` of the x86-64 kernel (the fragments counted
    // once, as written) stores, apart from the three listed as not returning
    // to ring 3: the ring-0 path of `common_irq_trampoline`, `isr_spurious`
    // and the MSR probe's `#GP` handler. On riscv64 every `sret` stores, and
    // the SSE completion, which resumes through the firmware, stores once. No
    // file outside an architecture's directory holds one of its returns.
    #[test]
    fn every_return_to_user_mode_stores_its_resume_pc()
    {
        let (x86, x86_outside) = count_under("arch/x86_64/", &["iretq", "sysretq"]);
        assert_eq!(x86, (5, 3, 5));
        assert_eq!(x86_outside, 0);

        let (riscv, riscv_outside) = count_under("arch/riscv64/", &["sret"]);
        assert_eq!(riscv, (2, 0, 3));
        assert_eq!(riscv_outside, 0);
    }
}
