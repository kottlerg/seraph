// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/syscall/long_call.rs

//! The test a caller-sized syscall makes between two batches of its work.
//!
//! A syscall whose work the caller sizes runs it in batches: the direct-map
//! stores (`SYS_MEMORY_ZERO`, `SYS_MEMORY_WRITE`, `SYS_MEMORY_COPY`) in
//! batches of a few pages, and the mapping calls (`SYS_MEM_MAP`,
//! `SYS_MEM_UNMAP`, `SYS_MEM_PROTECT`, `SYS_MMIO_MAP`) in the 2 MiB pieces
//! of [`in_pieces`]. An interrupt window opens between two batches, with
//! preemption disabled throughout, so a tick that lands in a window does not
//! switch the caller out. After each window the call reads this CPU's return
//! work and the caller's leave mark ([`stops_after_batch`]) and ends early as
//! a continuation (core/kernel/docs/syscalls.md § Continued Syscalls), when the
//! return to user mode has work that may not wait for the rest of the call: the
//! caller's exit or hold, an upcall, a run-limit fault, a changed priority, a
//! thread that outranks the caller or
//! that a home pass asked this CPU to run, or a thread queued in the caller's
//! run queue or a higher one owed the CPU for a slice that expired in a window
//! (core/kernel/docs/scheduler.md § Kernel-Mode Preemption Points).

/// The return-work bits on which a caller-sized call stops between two
/// batches whatever else holds: the caller is exited (`STOPPED`), it has an
/// upcall to take (`UPCALL_SYSCALL`, `UPCALL_ANY`), a run-limit fault
/// (`RUN_LIMIT`), or a changed priority (`LEVEL`), without which this CPU
/// compares queued threads against the caller's old level. The return to user
/// mode that follows handles each.
/// `PREEMPT` (posted by a local or a remote link, a home pass,
/// a slice that expired in a window, or the wake IPI) stops the call only when
/// a thread queued on this CPU outranks the caller, a home pass's
/// displacement request names it, or the caller owes the CPU for an expired
/// slice ([`end_after_batch`]): on riscv64 every TLB shootdown IPI posts it
/// too, and a set bit with none of these would end the call for a return that
/// switches nothing. `SOLE_REF` is housekeeping that the return makes
/// whenever the call ends, and does not stop it; nor does `SIGNAL`, which the call's
/// own windows serve (`cap::object::interrupt_window`), nor
/// `PMU_GRANT`, since the caller reads no counter while in the kernel and
/// the return applies its grant before it runs in user mode again. An
/// address-space hold and a hard-affinity move post no bit, so
/// the call reads the caller's mark itself ([`end_after_batch`],
/// [`End::Leave`]).
pub(super) const STOP_WORK: u32 = {
    use crate::percpu::return_work::{LEVEL, RUN_LIMIT, STOPPED, UPCALL_ANY, UPCALL_SYSCALL};
    STOPPED | UPCALL_SYSCALL | UPCALL_ANY | RUN_LIMIT | LEVEL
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
/// `pending` on this CPU (`percpu::return_work_pending`). It leaves when `leaving`
/// says the caller is marked to leave its CPU (`sched::current_leaves_cpu`:
/// held, or moved by its affinity, the test the tick makes), whatever else
/// holds, so that every return of a marked caller deschedules it. Else it returns
/// on a bit of [`STOP_WORK`], or on `PREEMPT` when `outranked`, consulted only
/// then, says a thread queued on this CPU outranks the caller
/// (`PerCpuScheduler::outranked`, the test the return's preemption decision makes
/// first), a home pass, a pull, or a tick that found a tail thread due, or a
/// passed one waiting past its quantum, asks this CPU to displace it
/// (`PerCpuScheduler::owes_displacement`), or a tick expired its slice in a window
/// with a thread queued in its run queue or a higher one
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

/// How an entry of a call that works in pieces or batches ended ([`in_pieces`],
/// and the direct-map stores' `syscall::mem::store_run`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Pieces
{
    /// Every piece is done.
    Done,
    /// The entry stopped with this many pages done, before the piece or batch
    /// that starts at the next one; the call continues there.
    Stopped(usize),
}

/// Do the `page_count` pages from page-aligned `base` in the 2 MiB pieces of
/// `mm::address_space::region_pieces`, in order: `piece` is called with
/// each piece's first page, its page count, and the pages done before it.
/// Between two pieces `stops` (the syscall's [`stops_after_batch`]) says
/// whether the call returns now, which ends it with [`Pieces::Stopped`] and
/// the pages done. The first piece runs whatever `stops` would say, so
/// every entry of a continued call makes progress. A piece's error ends the
/// call with that error, the pieces before it done.
pub(super) fn in_pieces<E>(
    base: u64,
    page_count: usize,
    mut piece: impl FnMut(u64, usize, usize) -> Result<(), E>,
    mut stops: impl FnMut() -> bool,
) -> Result<Pieces, E>
{
    let mut done = 0usize;
    for (first, pages) in crate::mm::address_space::region_pieces(base, page_count)
    {
        // Every piece holds a page, so only the first finds nothing done.
        if done != 0 && stops()
        {
            return Ok(Pieces::Stopped(done));
        }
        piece(first, pages, done)?;
        // At most page_count: the pieces cover the span once.
        done = done.saturating_add(pages);
    }
    Ok(Pieces::Done)
}

#[cfg(test)]
mod tests
{
    use super::{End, Pieces, STOP_WORK, end_after_batch, in_pieces};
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

    /// A call stops between batches for the caller's exit, an upcall, a run-limit
    /// fault or a changed priority, alone or with others and whatever the scheduler says, and for
    /// none of the housekeeping kinds.
    #[test]
    fn a_call_stops_for_an_exit_an_upcall_a_run_limit_and_a_level_alone()
    {
        for bit in [
            return_work::STOPPED,
            return_work::UPCALL_SYSCALL,
            return_work::UPCALL_ANY,
            return_work::RUN_LIMIT,
            return_work::LEVEL,
        ]
        {
            assert!(ends(bit, not_consulted), "bit {bit:#x}");
            assert!(
                ends(bit | return_work::SOLE_REF, not_consulted),
                "bit {bit:#x}"
            );
            assert!(ends(bit | return_work::PREEMPT, || false), "bit {bit:#x}");
        }
        assert!(!ends(0, not_consulted));
        assert!(!ends(return_work::SOLE_REF, not_consulted));
        assert!(!ends(return_work::PMU_GRANT, not_consulted));
        assert!(!ends(return_work::SIGNAL, not_consulted));
        assert!(!ends(
            return_work::SOLE_REF | return_work::PMU_GRANT,
            not_consulted
        ));
        // Every kind a syscall's return handles is a stop, the preemption
        // the scheduler's test decides, or one of the kinds the return makes
        // whenever the call ends.
        assert_eq!(
            STOP_WORK
                | return_work::PREEMPT
                | return_work::SOLE_REF
                | return_work::PMU_GRANT
                | return_work::SIGNAL,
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
        assert!(ends(return_work::PREEMPT | return_work::SOLE_REF, || true));
        assert!(!ends(return_work::PREEMPT | return_work::SOLE_REF, || {
            false
        }));
    }

    // The defect caught: an address-space hold and a hard-affinity move post no
    // bit a call ends on, and the caller runs its batches with preemption
    // disabled between them, so the hold or move waited for the whole call, up
    // to its page count, not one batch.
    #[test]
    fn a_call_leaves_for_a_caller_marked_to_leave()
    {
        assert_eq!(end_after_batch(0, not_consulted, || true), End::Leave);
        assert_eq!(
            end_after_batch(return_work::PREEMPT, || false, || true),
            End::Leave
        );
        assert_eq!(
            end_after_batch(return_work::SOLE_REF, not_consulted, || true),
            End::Leave
        );
        assert_eq!(
            end_after_batch(return_work::SOLE_REF, not_consulted, || false),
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
            return_work::LEVEL,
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

    const PAGE: u64 = 4096;
    const PIECE: u64 = 2 * 1024 * 1024;

    /// A piece as `in_pieces` hands it over: its first page, its page count
    /// and the pages done before it.
    type Piece = (u64, usize, usize);

    /// The pieces a call did and what it returned, stopping before the
    /// `stop_at`-th test (counted from 0) or never.
    fn run(base: u64, pages: usize, stop_at: Option<usize>) -> (Vec<Piece>, Result<Pieces, ()>)
    {
        let mut done = Vec::new();
        let mut tests = 0usize;
        let end = in_pieces(
            base,
            pages,
            |first, count, before| {
                done.push((first, count, before));
                Ok::<(), ()>(())
            },
            || {
                let stop = Some(tests) == stop_at;
                tests += 1;
                stop
            },
        );
        (done, end)
    }

    /// A call that is never stopped does every piece once, each on a 2 MiB
    /// boundary but the span's ends, with the pages before it, and tests
    /// between two pieces only.
    #[test]
    fn a_call_does_its_pieces_in_order_and_tests_only_between_them()
    {
        let base = PIECE - 2 * PAGE;
        let (done, end) = run(base, 2 + 512 + 3, None);
        assert_eq!(end, Ok(Pieces::Done));
        assert_eq!(
            done,
            vec![(base, 2, 0), (PIECE, 512, 2), (2 * PIECE, 3, 514)]
        );
        let mut tests = 0;
        let one = in_pieces(
            PIECE,
            7,
            |_, _, _| Ok::<(), ()>(()),
            || {
                tests += 1;
                true
            },
        );
        assert_eq!(one, Ok(Pieces::Done));
        assert_eq!(tests, 0, "a one-piece call makes no test");
    }

    // The defect caught: a stop must leave the pages before it done and
    // name the first page not done, so that the continuation's rest covers
    // the span exactly once; and the first piece must run, so that a call
    // re-entered while its CPU still owes work makes progress.
    #[test]
    fn a_stop_names_the_pages_done_and_the_first_piece_always_runs()
    {
        let base = PIECE - 2 * PAGE;
        let (done, end) = run(base, 2 + 512 + 3, Some(0));
        assert_eq!(end, Ok(Pieces::Stopped(2)));
        assert_eq!(done, vec![(base, 2, 0)]);
        let (done, end) = run(base, 2 + 512 + 3, Some(1));
        assert_eq!(end, Ok(Pieces::Stopped(514)));
        assert_eq!(done.len(), 2);
        // The rest, run as the continuation runs it, covers what is left.
        let (rest, end) = run(base + 514 * PAGE, 3, Some(0));
        assert_eq!(end, Ok(Pieces::Done));
        assert_eq!(rest, vec![(2 * PIECE, 3, 0)]);
    }

    /// A piece's error ends the call with it, and no test follows.
    #[test]
    fn a_failed_piece_ends_the_call_with_its_error()
    {
        let mut calls = 0;
        let end = in_pieces(
            0,
            3 * 512,
            |_, _, before| {
                calls += 1;
                if before == 512 { Err(7) } else { Ok(()) }
            },
            || false,
        );
        assert_eq!(end, Err(7));
        assert_eq!(calls, 2);
    }

    /// An empty span, or one that passes the end of the address space, has
    /// no piece.
    #[test]
    fn an_empty_or_wrapping_span_does_nothing()
    {
        assert_eq!(run(PIECE, 0, None), (vec![], Ok(Pieces::Done)));
        assert_eq!(
            run(u64::MAX - PAGE + 1, 2, None),
            (vec![], Ok(Pieces::Done))
        );
    }
}
