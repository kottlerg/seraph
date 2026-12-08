// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/sched/late_tick.rs

//! The late-tick record: each CPU's timer tick that entered a whole tick period
//! or more past the deadline it was due at, with the part of its lateness the
//! kernel can prove was the host's (core/kernel/docs/scheduler.md § Late
//! Ticks).
//!
//! Each tick compares its entry time with the deadline the previous tick armed.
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
//!   is the host's, the rest the guest's.
//! - **Kernel mode** anywhere else: all of it is the guest's.
//!
//! So the host part holds no guest time with interrupts masked, apart from the
//! handler of an NMI (x86-64) or SSE event (riscv64) taken in the idle halt,
//! which leaves the stamp in place (core/kernel/docs/scheduler.md § Late
//! Ticks). The record is
//! a ring of [`LATE_TICK_RING`] entries in the CPU's `CpuDiag`, written by
//! the CPU's own tick and read by `SYS_SYSTEM_INFO(LateTicks)` on the same CPU
//! ([`query`]), both with interrupts masked, so neither interleaves with the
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
/// in microseconds, each saturating at `u32::MAX` (over an hour).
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
        let narrow = |v: u64| u32::try_from(v).unwrap_or(u32::MAX);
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
/// entry), with interrupts masked apart from the idle loop's clear of the
/// stamp once its halt returns, which a tick can interrupt: both writers then
/// store 0. The ring is read only by a syscall on this CPU, with interrupts
/// masked, so Relaxed loads and stores suffice. Zero
/// is every field's initial value: no deadline armed, no halt, no record.
pub struct LateTicks
{
    /// The clock value the next tick is due at, as the previous tick armed it
    /// (the TSC-deadline value, the periodic timer's entry plus a period, or
    /// `stimecmp`); 0 before the first tick.
    armed: AtomicU64,
    /// The clock value at which the idle loop last halted this CPU, 0 when it
    /// is not halted: set by [`note_halt`], cleared by [`end_halt`] and by
    /// every tick.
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

/// The tick's part of the record: called by each architecture's timer
/// interrupt on entry with interrupts masked, `entry` the clock at entry,
/// `next_due` the deadline it arms for the next tick, `period` the tick
/// period in clock units, and `user_pc` the interrupted PC when the tick
/// interrupted user mode. Arms the next deadline and ends any idle halt's stamp;
/// a tick a period or more late takes the out-of-line [`record`].
#[cfg(not(test))]
#[inline]
pub fn on_tick(entry: u64, next_due: u64, period: u64, user_pc: Option<u64>)
{
    let state = &super::this_cpu_diag().late_ticks;
    let due = state.armed.load(Relaxed);
    state.armed.store(next_due, Relaxed);
    let stamp = state.halt_stamp.load(Relaxed);
    state.halt_stamp.store(0, Relaxed);
    if due != 0 && entry >= due.saturating_add(period)
    {
        record(state, entry, due, period, stamp, user_pc);
    }
}

/// Classify a late tick and write its record (`on_tick`'s slow path).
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
        None if stamp != 0 => Interrupted::Halt { stamp },
        None => Interrupted::Kernel,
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

/// End this CPU's idle-halt stamp: called by the idle loop once the halt
/// returns, and by every interrupt other than the tick taken in kernel mode,
/// whose handler runs with interrupts masked, so that a tick it delays is
/// classified as kernel mode, not as the halt.
#[cfg(not(test))]
#[inline]
pub fn end_halt()
{
    super::this_cpu_diag()
        .late_ticks
        .halt_stamp
        .store(0, Relaxed);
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
        assert_eq!(long, Some((u32::MAX, u32::MAX)));

        assert_eq!(LateTick::of(100_000, 5, 0, us), None);
        assert_eq!(LateTick::of(100_000, 50_000, 0, |_| None), None);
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

    /// The returns to user mode in `src`: asm lines that are one of
    /// `mnemonics`, less those whose comment marks them as not a return to
    /// user mode (`late_tick:`); and the uses of the store fragment.
    fn returns_and_stores(src: &str, mnemonics: &[&str]) -> (usize, usize, usize)
    {
        let mut returns = 0;
        let mut exempt = 0;
        let mut stores = 0;
        for line in src.lines()
        {
            let is_return = literals(line)
                .iter()
                .any(|l| mnemonics.contains(&l.as_str()));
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

    // Defect guarded: a return to user mode added without the store of its
    // resume PC, which would leave the previous return's PC in the slot and
    // let a tick taken at the new return's PC read as the host's. Every
    // `sysretq` and `iretq` of the x86-64 kernel (the fragments counted once,
    // as written) stores, apart from the three listed as not returning to
    // ring 3: the ring-0 path of `common_irq_trampoline`, `isr_spurious`
    // and the MSR probe's `#GP` handler. On riscv64 every `sret` stores, and
    // the SSE completion, which resumes through the firmware, stores once.
    #[test]
    fn every_return_to_user_mode_stores_its_resume_pc()
    {
        let x86 = [
            include_str!("../arch/x86_64/idt.rs"),
            include_str!("../arch/x86_64/syscall.rs"),
            include_str!("../arch/x86_64/context.rs"),
        ];
        let (mut returns, mut exempt, mut stores) = (0, 0, 0);
        for src in x86
        {
            let (r, e, s) = returns_and_stores(src, &["iretq", "sysretq"]);
            returns += r;
            exempt += e;
            stores += s;
        }
        assert_eq!((returns, exempt, stores), (5, 3, 5));

        let riscv = [
            include_str!("../arch/riscv64/interrupts.rs"),
            include_str!("../arch/riscv64/context.rs"),
        ];
        let (mut returns, mut exempt, mut stores) = (0, 0, 0);
        for src in riscv
        {
            let (r, e, s) = returns_and_stores(src, &["sret"]);
            returns += r;
            exempt += e;
            stores += s;
        }
        assert_eq!((returns, exempt, stores), (2, 0, 2));
        let sse = returns_and_stores(include_str!("../arch/riscv64/sse.rs"), &["sret"]);
        assert_eq!(sse, (0, 0, 1));
    }
}
