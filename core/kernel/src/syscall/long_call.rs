// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/syscall/long_call.rs

//! The test a caller-sized syscall makes between two batches of its work.
//!
//! A syscall whose work the caller sizes (`SYS_MEMORY_ZERO`,
//! `SYS_MEMORY_WRITE`, `SYS_MEMORY_COPY`) runs it in batches, with an
//! interrupt window between two batches and preemption disabled throughout,
//! so a tick that lands in a window does not switch the caller out. After
//! each window the call reads this CPU's return work and the caller's leave
//! mark ([`stops_after_batch`]) and ends early when the return to user mode
//! has work that may not wait for the rest of the call: a stop, an upcall, a
//! run-limit fault, a thread that outranks the caller or that a home pass
//! asked this CPU to run, or a thread queued in the caller's run queue or a
//! higher one owed the CPU for a slice that expired in a window
//! (core/kernel/docs/scheduler.md § Kernel-Mode Preemption Points).

/// The return-work bits on which a caller-sized call stops between two
/// batches whatever else holds: the caller is exited (`STOPPED`), it has an
/// upcall to take (`UPCALL_SYSCALL`, `UPCALL_ANY`), or a run-limit fault
/// (`RUN_LIMIT`). The return to user mode that follows handles each.
/// `PREEMPT` (posted by a local or a remote link, a stale level, a home pass,
/// a slice that expired in a window, or the wake IPI) stops the call only when
/// a thread queued on this CPU outranks the caller, a home pass's
/// displacement request names it, or the caller owes the CPU for an expired
/// slice ([`end_after_batch`]): on riscv64 every TLB shootdown IPI posts it
/// too, and a set bit with none of these would end the call for a return that
/// switches nothing. `RECLAIM` and `SOLE_REF` are housekeeping that the
/// return makes whenever the call ends, and do not stop it; nor does
/// `PMU_GRANT`, since the caller reads no counter while in the kernel and
/// the return applies its grant before it runs in user mode again. A stop to
/// `Stopped`, an address-space hold and a hard-affinity move post no bit, so
/// the call reads the caller's mark itself ([`end_after_batch`],
/// [`End::Leave`]).
pub(super) const STOP_WORK: u32 = {
    use crate::percpu::return_work::{RUN_LIMIT, STOPPED, UPCALL_ANY, UPCALL_SYSCALL};
    STOPPED | UPCALL_SYSCALL | UPCALL_ANY | RUN_LIMIT
};

/// What a caller-sized call does after a batch ([`end_after_batch`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum End
{
    /// It runs its next batch.
    Continue,
    /// It returns, for return work already posted on this CPU.
    Return,
    /// It returns, its caller being marked to leave its CPU, which no
    /// return-work bit records, whatever else ends it: the call posts
    /// `STOPPED`, so that the syscall's return deschedules the caller
    /// (`sched::leave_if_marked`).
    Leave,
}

/// What a caller-sized call does after a batch, given the return-work bits
/// `pending` on this CPU (`percpu::return_work_pending`). It leaves when
/// `leaving` says the caller is marked to leave its CPU
/// (`sched::current_leaves_cpu`: stopped, held, or moved by its affinity,
/// the test the tick makes), whatever else holds, so that every return of a
/// marked caller deschedules it. Else it returns on a bit of [`STOP_WORK`],
/// or on `PREEMPT` when `outranked`, consulted only then, says a thread
/// queued on this CPU outranks the caller (`PerCpuScheduler::outranked`, the
/// test the return's preemption decision makes first, true for any queued
/// thread while the level is stale), a home pass, a pull, or a tick that
/// found a tail thread due asks this CPU to displace it
/// (`PerCpuScheduler::owes_displacement`), or a tick expired its slice in a
/// window with a thread queued in its run queue or a higher one
/// (`PerCpuScheduler::slice_owed`), and otherwise goes on.
pub(super) fn end_after_batch(
    pending: u32,
    outranked: impl FnOnce() -> bool,
    leaving: impl FnOnce() -> bool,
) -> End
{
    if leaving()
    {
        End::Leave
    }
    else if pending & STOP_WORK != 0
        || (pending & crate::percpu::return_work::PREEMPT != 0 && outranked())
    {
        End::Return
    }
    else
    {
        End::Continue
    }
}

/// What a caller-sized call does between two batches: open an interrupt
/// window (`cap::object::interrupt_window`), then say whether the call
/// returns now ([`end_after_batch`]), posting `STOPPED` first when its
/// caller is marked to leave its CPU ([`End::Leave`]).
///
/// The caller holds no lock.
#[cfg(not(test))]
pub(super) fn stops_after_batch() -> bool
{
    crate::cap::object::interrupt_window();
    // SAFETY: syscall context, on a CPU whose per-CPU pointer is
    // installed; preemption is enabled again, but a syscall is not
    // preempted, so the word read is this CPU's.
    let pending = unsafe { crate::percpu::return_work_pending() };
    let end = end_after_batch(
        pending,
        || {
            // SAFETY: as for the word; the window has closed, so
            // interrupts are masked, as `PerCpuScheduler::outranked`,
            // `PerCpuScheduler::owes_displacement` and
            // `PerCpuScheduler::slice_owed` read them.
            let sched = unsafe { crate::percpu::current_scheduler() };
            // A displacement request, and a slice the caller owes, end the
            // call as a preemption does.
            sched.outranked() || sched.owes_displacement() || sched.slice_owed()
        },
        || {
            // SAFETY: syscall context on this CPU, between batches, with
            // no lock held.
            unsafe { crate::sched::current_leaves_cpu() }
        },
    );
    if end == End::Leave
    {
        // SAFETY: as for the word; interrupts are masked.
        unsafe { crate::percpu::post_return_work(crate::percpu::return_work::STOPPED) };
    }
    end != End::Continue
}

#[cfg(test)]
mod tests
{
    use super::{End, STOP_WORK, end_after_batch};
    use crate::percpu::return_work;

    /// The scheduler's test, for a call that must not consult it.
    fn not_consulted() -> bool
    {
        panic!("the outranked test was consulted")
    }

    /// Whether a call whose caller is not marked to leave returns.
    fn ends(pending: u32, outranked: impl FnOnce() -> bool) -> bool
    {
        end_after_batch(pending, outranked, || false) == End::Return
    }

    /// A call stops between batches for a stop, an upcall or a run-limit
    /// fault, alone or with others and whatever the scheduler says, and for
    /// none of the housekeeping kinds.
    #[test]
    fn a_call_stops_for_a_stop_an_upcall_and_a_run_limit_alone()
    {
        for bit in [
            return_work::STOPPED,
            return_work::UPCALL_SYSCALL,
            return_work::UPCALL_ANY,
            return_work::RUN_LIMIT,
        ]
        {
            assert!(ends(bit, not_consulted), "bit {bit:#x}");
            assert!(
                ends(bit | return_work::RECLAIM, not_consulted),
                "bit {bit:#x}"
            );
            assert!(ends(bit | return_work::PREEMPT, || false), "bit {bit:#x}");
        }
        assert!(!ends(0, not_consulted));
        assert!(!ends(return_work::RECLAIM, not_consulted));
        assert!(!ends(return_work::SOLE_REF, not_consulted));
        assert!(!ends(return_work::PMU_GRANT, not_consulted));
        assert!(!ends(
            return_work::RECLAIM | return_work::SOLE_REF | return_work::PMU_GRANT,
            not_consulted
        ));
        // Every kind a syscall's return handles is a stop, the preemption
        // the scheduler's test decides, or one of the kinds the return makes
        // whenever the call ends.
        assert_eq!(
            STOP_WORK
                | return_work::PREEMPT
                | return_work::RECLAIM
                | return_work::SOLE_REF
                | return_work::PMU_GRANT,
            return_work::AT_SYSCALL
        );
    }

    /// `PREEMPT` stops a call only when a queued thread outranks the caller,
    /// a displacement names it, or it owes an expired slice (the `outranked`
    /// test): a set bit with none of these (a shootdown IPI on riscv64, a link
    /// below the caller's level) lets the call go on.
    #[test]
    fn a_call_stops_on_preempt_only_when_outranked()
    {
        assert!(ends(return_work::PREEMPT, || true));
        assert!(!ends(return_work::PREEMPT, || false));
        assert!(ends(return_work::PREEMPT | return_work::RECLAIM, || true));
        assert!(!ends(return_work::PREEMPT | return_work::SOLE_REF, || {
            false
        }));
    }

    // The defect caught: a stop to `Stopped`, an address-space hold and a
    // hard-affinity move post no bit a call ends on, and the caller runs its
    // batches with preemption disabled between them, so the stop, hold or
    // move waited for the whole call, up to its page count, not one batch.
    #[test]
    fn a_call_leaves_for_a_caller_marked_to_leave()
    {
        assert_eq!(end_after_batch(0, not_consulted, || true), End::Leave);
        assert_eq!(
            end_after_batch(return_work::PREEMPT, || false, || true),
            End::Leave
        );
        assert_eq!(
            end_after_batch(return_work::RECLAIM, not_consulted, || true),
            End::Leave
        );
        assert_eq!(
            end_after_batch(return_work::RECLAIM, not_consulted, || false),
            End::Continue
        );
        // Posted work that ends the call by itself ends it as a leave when
        // the caller is marked too, so the return deschedules the caller
        // whatever ended the call: an upcall's return, or a preemption the
        // return then declines, would otherwise run the marked caller on.
        for bit in [
            return_work::STOPPED,
            return_work::UPCALL_SYSCALL,
            return_work::UPCALL_ANY,
            return_work::RUN_LIMIT,
        ]
        {
            assert_eq!(
                end_after_batch(bit, not_consulted, || true),
                End::Leave,
                "bit {bit:#x}"
            );
            assert_eq!(
                end_after_batch(bit, not_consulted, || false),
                End::Return,
                "bit {bit:#x}"
            );
        }
        assert_eq!(
            end_after_batch(return_work::PREEMPT, not_consulted, || true),
            End::Leave
        );
        assert_eq!(
            end_after_batch(return_work::PREEMPT, || true, || false),
            End::Return
        );
    }
}
