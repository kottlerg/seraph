// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/ipc/interrupt_signals.rs

//! The signals of interrupts that a CPU has still to finish.
//!
//! An interrupt's signal runs with interrupts masked, a line's inside the delivery's
//! gate and the kernel log reader's ([`crate::klog::signal_pending`]) under the
//! binding's lock, in the timer's interrupt or in the idle loop. So
//! it goes past the waits that are over in one hold of the notification's lock and no
//! further ([`crate::ipc::pass`]). What is left the CPU does later, where it can open
//! an interrupt window: at the end of a long call's own window, unless the call has
//! disabled preemption ([`at_window_end`]), before it returns to user code
//! (`percpu::return_work::SIGNAL`), or in its idle loop. Until then the notification
//! stands on the CPU's list, which holds a reference to it.
//!
//! - A notification is on one CPU's list at most. Its mark says so, under its lock. A
//!   signal that finds it listed, on whatever CPU, sets the mark [`Mark::Again`], and
//!   the CPU that has it listed makes another pass for that signal.
//! - A finish ([`finish`]) makes one pass over what was listed when it began. A pass is
//!   bounded by the threads that waited when it began, so no client keeps a CPU at it.
//! - The windows of a finish start no other finish, so a CPU is in one at most.
//! - A CPU neither halts, nor stops, nor lets the machine sleep with a signal to finish
//!   ([`work_pending`]).
//!
//! core/kernel/docs/wait-protocol.md § An Event in an Interrupt has the protocol.

use core::ptr::{NonNull, null_mut};
use core::sync::atomic::{AtomicPtr, Ordering};

use super::notification::{NotificationState, finish_signal};
use crate::cap::object::{KernelObjectHeader, NotificationObject};
use crate::sched::thread::ThreadControlBlock;

/// What a CPU's list of unfinished signals says of a notification.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mark
{
    /// It is on no list.
    Unlisted,
    /// It is on one, or in the hand of the CPU that finishes it.
    Listed,
    /// As [`Self::Listed`], and a signal has come that the pass under way may not
    /// cover: another one follows it.
    Again,
}

/// A notification's place on a CPU's list of unfinished signals.
#[repr(C)]
pub struct Unfinished
{
    /// The next notification of the list, null for the last. Only the CPU whose list it
    /// is uses it.
    next: AtomicPtr<NotificationState>,
    /// Under the notification's lock.
    mark: Mark,
}

impl Unfinished
{
    /// The place of a notification on no list.
    pub const fn new() -> Self
    {
        Self {
            next: AtomicPtr::new(null_mut()),
            mark: Mark::Unlisted,
        }
    }

    /// The first hold of a finish: its pass covers every signal that has come.
    pub(super) fn begin_pass(&mut self)
    {
        debug_assert!(self.mark != Mark::Unlisted, "a finish of no listed signal");
        self.mark = Mark::Listed;
    }

    /// The last hold of a finish: whether a signal has come since the pass began, for
    /// which the notification stays marked and goes on the list again.
    pub(super) fn end_pass(&mut self) -> bool
    {
        let again = self.mark == Mark::Again;
        self.mark = if again { Mark::Listed } else { Mark::Unlisted };
        again
    }
}

/// The object that `sig` is the state of, which stands before it in its retype slot.
fn object_of(sig: *mut NotificationState) -> NonNull<KernelObjectHeader>
{
    // The wrapper is where the slot begins, so the address is never null.
    let object = sig.wrapping_byte_sub(size_of::<NotificationObject>());
    // SAFETY: as above.
    unsafe { NonNull::new_unchecked(object.cast()) }
}

/// The notifications whose signals one CPU has to finish, oldest first. Only that CPU
/// uses the list, with interrupts masked, but for [`Self::is_empty`].
pub struct SignalList
{
    first: AtomicPtr<NotificationState>,
    last: AtomicPtr<NotificationState>,
}

impl SignalList
{
    /// An empty list.
    pub const fn new() -> Self
    {
        Self {
            first: AtomicPtr::new(null_mut()),
            last: AtomicPtr::new(null_mut()),
        }
    }

    /// Whether the CPU has no signal to finish. It may ask with interrupts taken; one
    /// that comes after lists its notification after the answer.
    fn is_empty(&self) -> bool
    {
        self.first.load(Ordering::Relaxed).is_null()
    }

    /// Leave the rest of a signal of `sig` to a finish. Returns whether `sig` came on
    /// the list with it.
    ///
    /// A notification whose last reference is gone is not listed: its teardown ends the
    /// waits there and takes it off its wait set.
    ///
    /// # Safety
    /// This CPU's list, with interrupts masked. `sig` is the state of an object that
    /// stays allocated for the call, and its lock is held.
    unsafe fn leave(&self, sig: &mut NotificationState) -> bool
    {
        match sig.unfinished.mark
        {
            Mark::Unlisted =>
            {
                // SAFETY: the object is allocated (contract).
                if !unsafe { object_of(sig).as_ref() }.inc_ref_if_live()
                {
                    return false;
                }
                sig.unfinished.mark = Mark::Listed;
                // SAFETY: contract; the mark said that sig is on no list, and the
                // reference keeps it live on this one.
                unsafe { self.append(sig) };
                true
            }
            Mark::Listed | Mark::Again =>
            {
                sig.unfinished.mark = Mark::Again;
                false
            }
        }
    }

    /// Put `sig` at the end.
    ///
    /// # Safety
    /// This CPU's list, with interrupts masked. `sig` is on no list, and live while it
    /// is on this one.
    unsafe fn append(&self, sig: *mut NotificationState)
    {
        // SAFETY: sig is live (contract).
        unsafe { (*sig).unfinished.next.store(null_mut(), Ordering::Relaxed) };
        let last = self.last.load(Ordering::Relaxed);
        if last.is_null()
        {
            self.first.store(sig, Ordering::Relaxed);
        }
        else
        {
            // SAFETY: last is on this list, so live.
            unsafe { (*last).unfinished.next.store(sig, Ordering::Relaxed) };
        }
        self.last.store(sig, Ordering::Relaxed);
    }

    /// Take the oldest off.
    ///
    /// # Safety
    /// This CPU's list; interrupts may be taken.
    unsafe fn take(&self) -> Option<*mut NotificationState>
    {
        // SAFETY: kernel mode; the state is restored below.
        let saved = unsafe { crate::arch::current::cpu::save_and_disable_interrupts() };
        let first = self.first.load(Ordering::Relaxed);
        let found = (!first.is_null()).then(|| {
            // SAFETY: first is on this list, so live.
            let next = unsafe { (*first).unfinished.next.load(Ordering::Relaxed) };
            self.first.store(next, Ordering::Relaxed);
            if next.is_null()
            {
                self.last.store(null_mut(), Ordering::Relaxed);
            }
            first
        });
        // SAFETY: saved came from save_and_disable_interrupts above.
        unsafe { crate::arch::current::cpu::restore_interrupts(saved) };
        found
    }

    /// Finish the signals of the notifications that are listed now, each in one pass
    /// ([`finish_signal`]): `wake` gets the threads whose waits this ended, and
    /// `release` the reference to each notification that is done. One that was
    /// signalled again meanwhile goes to the end, and so do those that interrupts list
    /// while this runs. Returns whether there is one on the list then.
    ///
    /// # Safety
    /// This CPU's list, in a context that stays on this CPU for the call, holds no lock
    /// and runs where interrupts may be taken.
    unsafe fn finish(
        &self,
        mut wake: impl FnMut(*mut ThreadControlBlock),
        mut release: impl FnMut(NonNull<KernelObjectHeader>),
    ) -> bool
    {
        let newest = self.last.load(Ordering::Relaxed);
        // SAFETY: contract.
        while let Some(sig) = unsafe { self.take() }
        {
            let relist = |sig: &mut NotificationState| {
                // SAFETY: the hold of the notification's lock masks interrupts; sig was
                // taken off the list, whose reference it keeps.
                unsafe { self.append(sig) };
            };
            // SAFETY: the list's reference keeps sig live; the context is this
            // function's.
            let (woken, done) = unsafe { finish_signal(sig, relist) };
            if let Some(tcb) = woken
            {
                wake(tcb);
            }
            if done
            {
                release(object_of(sig));
            }
            if core::ptr::eq(sig, newest)
            {
                break;
            }
        }
        !self.is_empty()
    }
}

/// This CPU's list.
#[cfg(not(test))]
fn this_cpu_list() -> &'static SignalList
{
    // SAFETY: the per-CPU pointer is installed before the first interrupt, and before
    // the first pool, which opens the first window.
    let this = unsafe { crate::percpu::this_cpu() };
    // SAFETY: an entry of the slab, live for the kernel's lifetime; the list is reached
    // through shared references only.
    unsafe { &(*this).signals }
}

/// OR `bits` into `sig` for an interrupt and end the first live wait there, as far as
/// one hold of its lock goes; the rest is left to this CPU's next [`finish`]. Returns
/// the thread whose wait this ended, which the caller wakes.
///
/// # Safety
/// Interrupts are masked, in an interrupt or in the idle loop, and no lock is held that
/// comes at or after the notification's. `sig` is the state of a notification object,
/// which the binding that names it keeps allocated for the call.
#[cfg(not(test))]
pub unsafe fn signal(sig: *mut NotificationState, bits: u64) -> Option<*mut ThreadControlBlock>
{
    let leave = |sig: &mut NotificationState| {
        // SAFETY: contract; the caller of this closure holds the lock.
        if unsafe { this_cpu_list().leave(sig) }
        {
            // SAFETY: the per-CPU pointer is installed, as in this_cpu_list.
            unsafe { crate::percpu::post_return_work(crate::percpu::return_work::SIGNAL) };
        }
    };
    // SAFETY: contract.
    unsafe { super::notification::notification_send_once(sig, bits, leave) }
}

/// Whether this CPU has a signal to finish. Exact with interrupts masked.
#[cfg(not(test))]
pub fn work_pending() -> bool
{
    !this_cpu_list().is_empty()
}

/// Make `finish`, this CPU's [`finish`], at the end of an interrupt window
/// ([`crate::cap::object::interrupt_window`]), unless the caller has disabled
/// preemption. Such a caller is within one bounded step, which another CPU may be
/// waiting for (`cap::owed`), and the threads a finish goes past are as many as
/// clients queue. A later window, or the return to user code, finishes the signals: a
/// call that came here returns with [`crate::percpu::return_work::SIGNAL`] posted.
pub fn at_window_end(finish: impl FnOnce())
{
    if !crate::percpu::preemption_disabled()
    {
        finish();
    }
}

/// Finish the signals this CPU has listed: one load and a branch when there is none.
///
/// Called at the end of an interrupt window ([`at_window_end`]), by the return
/// work of a system call, of an interrupt and of an exception, and by the idle
/// loop. What came meanwhile stays for the CPU's next such point: a CPU that
/// runs a thread has its tick for the latest, and an idle one asks
/// [`work_pending`] before it halts.
///
/// # Safety
/// No lock is held, and the caller runs in kernel context where interrupts may be
/// taken, with interrupts or preemption disabled, or as the idle thread.
#[cfg(not(test))]
#[inline]
pub unsafe fn finish()
{
    if work_pending()
    {
        // SAFETY: contract.
        unsafe { finish_listed() };
    }
}

/// [`finish`], with a signal to finish.
///
/// # Safety
/// As for [`finish`].
#[cfg(not(test))]
#[cold]
#[inline(never)]
unsafe fn finish_listed()
{
    let wake = |tcb| {
        // SAFETY: the finish ended this thread's wait, and the wake it is owed keeps
        // its TCB valid; no lock is held.
        let cpu = unsafe { crate::sched::select_target_cpu(tcb) };
        // SAFETY: as above; cpu came from select_target_cpu.
        unsafe { crate::sched::enqueue_and_wake(tcb, cpu) };
    };
    let release = |object| {
        // SAFETY: the list's reference, which this consumes.
        if unsafe { crate::cap::object::LastRef::release(object) }.is_some()
        {
            // The threads that wait on the object, which a client numbers, are the
            // reaper's to end, not this return's.
            // SAFETY: the last reference is gone, so the object is this caller's to
            // give up, and it is on no list; the context is finish's.
            unsafe { crate::cap::reaper::hand_over(object) };
        }
    };
    // SAFETY: contract; a thread in the kernel, and the idle thread, stay on their CPU.
    if unsafe { this_cpu_list().finish(wake, release) }
    {
        // SAFETY: the per-CPU pointer is installed, as in this_cpu_list.
        unsafe { crate::percpu::post_return_work(crate::percpu::return_work::SIGNAL) };
    }
}

#[cfg(test)]
mod tests
{
    use std::cell::RefCell;
    use std::rc::Rc;

    use super::*;
    use crate::cap::object::ObjectType;
    use crate::cap::object::tests::while_queued_for_teardown;
    use crate::host::arch::with_interrupts;
    use crate::ipc::source::Source;
    use crate::ipc::wait_set::{WaitSetState, waitset_add, waitset_try_wait};
    use crate::klog::Binding;
    use crate::sched::thread::{TCB_MAGIC, begin_wait};
    use crate::sched::wait_word::{Ender, Named};

    /// A notification as its retype slot holds it.
    #[repr(C)]
    struct Slot
    {
        object: NotificationObject,
        state: NotificationState,
    }

    /// Notifications and threads of one test, and one CPU's list, all used on the
    /// test's thread alone and freed never.
    #[derive(Clone, Copy)]
    struct Bench
    {
        list: &'static SignalList,
        sigs: [*mut NotificationState; 2],
    }

    impl Bench
    {
        fn new() -> Self
        {
            let slot = || {
                let slot = Box::leak(Box::new(Slot {
                    object: NotificationObject {
                        header: KernelObjectHeader::with_ancestor(
                            ObjectType::Notification,
                            NonNull::dangling(),
                        ),
                        state: null_mut(),
                        deferred_next: null_mut(),
                    },
                    state: NotificationState::new(),
                }));
                let slot: *mut Slot = slot;
                slot.wrapping_byte_add(core::mem::offset_of!(Slot, state))
                    .cast::<NotificationState>()
            };
            Self {
                list: Box::leak(Box::new(SignalList::new())),
                sigs: [slot(), slot()],
            }
        }

        /// A thread that joins the queue of notification `n`, as a wait that finds no
        /// bit does.
        fn joins(self, n: usize) -> *mut ThreadControlBlock
        {
            // SAFETY: an all-zero TCB is a thread on no queue whose wait is idle.
            let mut tcb: Box<ThreadControlBlock> = Box::new(unsafe { core::mem::zeroed() });
            tcb.magic = TCB_MAGIC;
            let tcb = Box::into_raw(tcb);
            // SAFETY: the TCB is this test's, and begins its first wait.
            unsafe { begin_wait(tcb, Named::InQueue) };
            // SAFETY: no other reference to the state is live.
            let sig = unsafe { &mut *self.sigs[n] };
            sig.bits.store(0, Ordering::Relaxed);
            // SAFETY: the TCB is on no queue; one thread uses the state.
            unsafe { sig.header.waiters.push(tcb, sig.round) };
            sig.refresh_observer();
            tcb
        }

        /// A thread that joins as [`Self::joins`] and whose wait then times out.
        fn joins_and_times_out(self, n: usize)
        {
            let tcb = self.joins(n);
            // SAFETY: a TCB of this test.
            assert!(unsafe { (*tcb).wait.end(Ender::Timer) }.is_some());
        }

        /// An interrupt's signal, on the list's CPU.
        fn signal(self, n: usize) -> Option<*mut ThreadControlBlock>
        {
            self.signal_with(self.sigs[n], 1)
        }

        /// [`Self::signal`] of `bits` to `sig`, one of the test's.
        fn signal_with(
            self,
            sig: *mut NotificationState,
            bits: u64,
        ) -> Option<*mut ThreadControlBlock>
        {
            let left = |sig: &mut NotificationState| {
                // SAFETY: one thread uses the list and the state, whose object lives.
                unsafe { self.list.leave(sig) };
            };
            // SAFETY: the state lives for ever, and no lock is held.
            unsafe { super::super::notification::notification_send_once(sig, bits, left) }
        }

        fn references(self, n: usize) -> u32
        {
            // SAFETY: the object lives for ever.
            unsafe { object_of(self.sigs[n]).as_ref() }
                .ref_count
                .load(Ordering::Relaxed)
        }

        /// One finish: the threads it woke, how many references it gave up, and
        /// whether the CPU has a signal to finish after it.
        fn finish(self) -> (Vec<*mut ThreadControlBlock>, usize, bool)
        {
            let (mut woken, mut released) = (Vec::new(), 0);
            let release = |object: NonNull<KernelObjectHeader>| {
                // SAFETY: the object lives for ever; the test holds a reference too.
                assert_ne!(unsafe { object.as_ref() }.dec_ref(), 0);
                released += 1;
            };
            // SAFETY: one thread uses the list, and no lock is held.
            let more = unsafe { self.list.finish(|tcb| woken.push(tcb), release) };
            assert_eq!(more, !self.list.is_empty());
            (woken, released, more)
        }
    }

    // Defect guarded: an interrupt that goes past more waits that are over than one
    // hold may loses the thread behind them, or walks on in the interrupt.
    #[test]
    fn a_signal_that_is_left_reaches_the_waiter_behind_the_waits_that_are_over()
    {
        let bench = Bench::new();
        for _ in 0..3
        {
            bench.joins_and_times_out(0);
        }
        let waiter = bench.joins(0);
        assert_eq!(bench.signal(0), None);
        assert!(!bench.list.is_empty());
        assert_eq!(bench.references(0), 2);

        assert_eq!(bench.finish(), (vec![waiter], 1, false));
        // SAFETY: a TCB of this test.
        assert_eq!(unsafe { (*waiter).wakeup_value }, 1);
        assert_eq!(bench.references(0), 1);
        assert_eq!(bench.finish(), (vec![], 0, false));

        // The mark is gone, so the next signal that is left lists it again.
        bench.joins_and_times_out(0);
        bench.joins_and_times_out(0);
        assert_eq!(bench.signal(0), None);
        assert_eq!(bench.references(0), 2);
        assert_eq!(bench.finish(), (vec![], 1, false));
    }

    // Defect guarded: a window of a step that another CPU waits for, which goes past
    // every thread that clients queued at a notification.
    #[test]
    fn a_window_with_preemption_disabled_leaves_the_signal_to_a_later_one()
    {
        crate::host::one_cpu();
        let bench = Bench::new();
        for _ in 0..3
        {
            bench.joins_and_times_out(0);
        }
        let waiter = bench.joins(0);
        assert_eq!(bench.signal(0), None);

        crate::percpu::preempt_disable();
        at_window_end(|| panic!("a finish with preemption disabled"));
        crate::percpu::preempt_enable();

        let mut finished = None;
        at_window_end(|| finished = Some(bench.finish()));
        assert_eq!(finished, Some((vec![waiter], 1, false)));
    }

    // Defect guarded: the signal of an interrupt that comes during a finish counts as
    // covered by it, although a thread that joined after the finish began waits.
    #[test]
    fn a_signal_during_a_finish_gets_a_pass_of_its_own()
    {
        let bench = Bench::new();
        for _ in 0..4
        {
            bench.joins_and_times_out(0);
        }
        assert_eq!(bench.signal(0), None);
        let late = Rc::new(RefCell::new(None));
        let interrupt = {
            let late = Rc::clone(&late);
            move || {
                if late.borrow().is_none()
                {
                    *late.borrow_mut() = Some(bench.joins(0));
                    assert_eq!(bench.signal(0), None);
                }
            }
        };
        let first = with_interrupts(interrupt, || bench.finish());
        assert_eq!(first, (vec![], 0, true));
        assert_eq!(bench.references(0), 2, "one reference for the list");
        let late = late.borrow().expect("a window opened");
        assert_eq!(bench.finish(), (vec![late], 1, false));
        assert_eq!(bench.references(0), 1);
    }

    // Defect guarded: a finish that takes up what comes while it runs, which a client
    // whose waits time out and a line that goes on firing never let end.
    #[test]
    fn a_finish_ends_while_signals_of_two_notifications_come_in_its_windows()
    {
        let bench = Bench::new();
        for n in 0..2
        {
            for _ in 0..3
            {
                bench.joins_and_times_out(n);
            }
            assert_eq!(bench.signal(n), None);
        }
        let windows = Rc::new(RefCell::new(0));
        let interrupt = {
            let windows = Rc::clone(&windows);
            move || {
                *windows.borrow_mut() += 1;
                for n in 0..2
                {
                    bench.joins_and_times_out(n);
                    bench.joins_and_times_out(n);
                    assert_eq!(bench.signal(n), None);
                }
            }
        };
        for _ in 0..3
        {
            *windows.borrow_mut() = 0;
            let end = with_interrupts(interrupt.clone(), || bench.finish());
            assert_eq!(end, (vec![], 0, true));
            // More than the threads that ever wait before a finish here.
            assert!(*windows.borrow() < 200, "a finish has an end");
            assert_eq!((bench.references(0), bench.references(1)), (2, 2));
        }
        // Once they stop, one more finish does the rest.
        assert_eq!(bench.finish(), (vec![], 2, false));
    }

    // Defect guarded: a finish that takes a notification an interrupt listed while it
    // ran, or that loses it.
    #[test]
    fn a_notification_listed_during_a_finish_waits_for_the_next()
    {
        let bench = Bench::new();
        for n in [0, 0, 0, 1, 1]
        {
            bench.joins_and_times_out(n);
        }
        let waiter = bench.joins(1);
        assert_eq!(bench.signal(0), None);
        let mut signalled = false;
        let interrupt = move || {
            if !core::mem::replace(&mut signalled, true)
            {
                assert_eq!(bench.signal(1), None);
            }
        };
        let first = with_interrupts(interrupt, || bench.finish());
        assert_eq!(first, (vec![], 1, true));
        assert_eq!(bench.finish(), (vec![waiter], 1, false));
    }

    // Defect guarded: a signal of the kernel log's reader that is left unfinished and
    // lost when the log is bound to another notification, which leaves the first with
    // bits that its wait set was never told of.
    #[test]
    fn a_signal_that_is_left_outlives_the_log_binding_it_came_through()
    {
        // One member, and the ring's two places.
        let arrays: &'static mut [u64; 4] = Box::leak(Box::new([0; 4]));
        // SAFETY: room for a member of 24 bytes and two u16s, aligned, used by the set
        // alone and freed never.
        let set = unsafe { WaitSetState::new(1, arrays.as_mut_ptr().cast()) };
        let set: *mut WaitSetState = Box::leak(Box::new(set));
        let bench = Bench::new();
        for _ in 0..3
        {
            bench.joins_and_times_out(0);
        }
        // SAFETY: the set and the source live for ever, and no lock is held.
        unsafe { waitset_add(set, Source::of(bench.sigs[0]), 7) }.expect("room");

        let binding = Binding::new();
        binding.bind(bench.sigs[0], 1);
        assert_eq!(
            binding.signal(|sig, bits| bench.signal_with(sig, bits)),
            None
        );
        assert!(!bench.list.is_empty());
        binding.bind(bench.sigs[1], 1);

        assert_eq!(bench.finish(), (vec![], 1, false));
        // SAFETY: the set lives for ever, and no lock is held.
        assert_eq!(unsafe { waitset_try_wait(set) }, Some(7));
        assert_eq!(bench.references(0), 1);
    }

    // Defect guarded: a list that takes a reference to a notification whose teardown has
    // begun, which the finish gives up as the last one a second time.
    #[test]
    fn a_notification_without_a_reference_is_not_listed()
    {
        let bench = Bench::new();
        for _ in 0..3
        {
            bench.joins_and_times_out(0);
        }
        // SAFETY: the object lives for ever.
        assert_eq!(unsafe { object_of(bench.sigs[0]).as_ref() }.dec_ref(), 0);
        assert_eq!(bench.signal(0), None);
        assert!(bench.list.is_empty());
        assert_eq!(bench.references(0), 0);
        // SAFETY: the state lives for ever, and one thread uses it.
        let mark = unsafe { &*bench.sigs[0] }.unfinished.mark;
        assert_eq!(mark, Mark::Unlisted);
    }

    // Defect guarded: a list that reads the teardown's link as a live count, which
    // corrupts the link and lists an object that is then freed.
    #[test]
    fn a_notification_queued_for_its_teardown_is_not_listed()
    {
        let bench = Bench::new();
        for _ in 0..3
        {
            bench.joins_and_times_out(0);
        }
        let object = object_of(bench.sigs[0]);
        // SAFETY: the object lives for ever.
        assert_eq!(unsafe { object.as_ref() }.dec_ref(), 0);
        let signal = || {
            assert_eq!(bench.signal(0), None);
            assert!(bench.list.is_empty());
        };
        // SAFETY: the last reference is gone, and the object is on no stack.
        unsafe { while_queued_for_teardown(object, signal) };
        assert_eq!(bench.references(0), 0);
    }
}
