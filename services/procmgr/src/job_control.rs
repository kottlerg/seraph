// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/src/job_control.rs

//! Job control of one process and of a job: the stop, the continue, the
//! interrupt, the observers, the event queue and the stated end
//! (`procmgr_labels::STOP`, `CONTINUE`, `STOP_SELF`, `INTERRUPT`,
//! `OBSERVE`, `TAKE_EVENTS`, `EXIT_AS`; docs/process-lifecycle.md § Jobs
//! and Job Control), and the transitions of a process's holds a stop, a
//! capture and a crash dump share (`procmgr_labels::HOLD_FAULTED`; § Stop,
//! Capture and Dump Holds). A verb on a handle naming a job
//! acts on each of its members through the verb on one process.

use crate::process::{CapGuard, Tables};
use crate::request::Request;
use ipc::procmgr_errors;
use ipc::procmgr_labels::{
    ExitAsRequest, INTERRUPT_DEFAULT_APPLIED, INTERRUPT_POSTED, InterruptDefault, InterruptRequest,
    OBSERVE_CAUSE_JOB_ENDED, OBSERVE_CAUSE_REQUESTED, OBSERVE_EVENT_CONTINUE, OBSERVE_EVENT_END,
    OBSERVE_EVENT_STOP, ObserveRequest, ObserverEvent, TakenEvents,
};
use process_table::ends::End;
use process_table::holds::{
    Dump, HoldEvent, KernelAnswer, KernelCall, Outcome, Plan, Posted, StopCause,
};
use process_table::jobs::{JobVerbKind, MemberAnswers, StartStep};
use process_table::observers::Observer;
use process_table::{NamedThread, ProcessEntry};
use syscall_abi::SyscallError;

/// Make `event` on the holds of the process `badge` names
/// (`process_table::holds::SpaceHolds`), and return how it ended.
///
/// Under the table lock the event is planned: one another event of the
/// process has in flight is waited for, with the lock released; one that
/// needs no kernel call is committed at once. One that does is marked in
/// flight, and its call is made with no lock held, on `aspace`, a copy of the
/// process's space cap the caller holds, or else on a copy derived under the
/// lock and deleted after; then, under the lock again, the kernel's answer is
/// committed and the waiters woken. A stop or a continue that took effect is
/// posted to the process's observers that asked for them at its commit,
/// under the lock, so each receives them in the order of the transitions,
/// and none after the end, which takes the observers out with the entry.
///
/// A process a destroy has marked is refused every event but a capture's
/// end, which commits to it, so the capture's hold is released. An event in
/// flight across the process's end finds no entry in flight at its commit:
/// it releases a hold its call made, and answers [`Outcome::Ended`].
pub fn transition(tables: &Tables, badge: u64, event: HoldEvent, aspace: Option<u64>) -> Outcome
{
    let ends_capture = event == HoldEvent::CaptureEnds;
    let mut state = tables.lock();
    loop
    {
        let Some(entry) = state
            .table
            .find_mut_by_badge(badge)
            .filter(|e| ends_capture || !e.doomed)
        else
        {
            return Outcome::Ended;
        };
        let call = match entry.holds.plan(event)
        {
            Plan::Wait =>
            {
                state = tables.wait_holds(state);
                continue;
            }
            Plan::Done(outcome) =>
            {
                post_transition(entry, outcome);
                return outcome;
            }
            Plan::Call(call) => call,
        };
        let copy = match aspace
        {
            Some(_) => Ok(CapGuard::new(0)),
            None => syscall::cap_derive(entry.aspace_cap, syscall::RIGHTS_ALL).map(CapGuard::new),
        };
        let Ok(copy) = copy
        else
        {
            let outcome = entry.holds.commit(event, call, KernelAnswer::NotMade);
            drop(state);
            tables.notify_holds();
            return outcome;
        };
        drop(state);
        let cap = aspace.unwrap_or_else(|| copy.cap());
        let answer = kernel_call(call, cap);
        let mut state = tables.lock();
        let outcome = if let Some(entry) = state
            .table
            .find_mut_by_badge(badge)
            .filter(|e| e.holds.in_flight())
        {
            let outcome = entry.holds.commit(event, call, answer);
            post_transition(entry, outcome);
            outcome
        }
        else
        {
            if (call, answer) == (KernelCall::Hold, KernelAnswer::Made)
            {
                let _ = syscall::aspace_release(cap);
            }
            Outcome::Ended
        };
        drop(state);
        tables.notify_holds();
        return outcome;
    }
}

/// Make `call` on the space `aspace` names, and read the kernel's answer:
/// `InvalidState` (a hold refused by another, a release of no hold) and
/// `Interrupted` as [`KernelAnswer::Refused`], any other error as the space's
/// end.
fn kernel_call(call: KernelCall, aspace: u64) -> KernelAnswer
{
    let made = match call
    {
        KernelCall::Hold => syscall::aspace_hold(aspace),
        KernelCall::Release => syscall::aspace_release(aspace),
    };
    match made
    {
        Ok(()) => KernelAnswer::Made,
        Err(e)
            if e == SyscallError::InvalidState as i64 || e == SyscallError::Interrupted as i64 =>
        {
            KernelAnswer::Refused
        }
        Err(_) => KernelAnswer::Ended,
    }
}

/// Post the stop or the continue `outcome` made, if any, to the observers
/// of `entry` that asked for them ([`post`]), under the table lock the
/// caller holds. A post a full queue refuses is dropped, as the kernel drops
/// a death post.
fn post_transition(entry: &ProcessEntry, outcome: Outcome)
{
    let posted = match outcome
    {
        Outcome::Made(Some(Posted::Stopped(cause))) => ObserverEvent {
            event: OBSERVE_EVENT_STOP,
            cause: cause.observed(),
            code: cause.code(),
            stated: false,
        },
        Outcome::Made(Some(Posted::Continued)) => ObserverEvent {
            event: OBSERVE_EVENT_CONTINUE,
            cause: ipc::procmgr_labels::OBSERVE_CAUSE_REQUESTED,
            code: 0,
            stated: false,
        },
        Outcome::Made(None) | Outcome::SpaceHeld | Outcome::Ended | Outcome::NotMade => return,
    };
    entry
        .observers
        .iter()
        .for_each(|observer| post(observer, posted));
}

/// Post `event` to `observer`'s queue, tagged with its correlator, when the
/// observer takes it ([`Observer::takes`]): an end always, a stop or a
/// continue only to an observer that asked for them, so an observer that
/// did not is posted its end alone, which no transition crowds out of its
/// queue.
pub fn post(observer: &Observer, event: ObserverEvent)
{
    if !observer.takes(event.event)
    {
        return;
    }
    let entry = syscall::EventEntry {
        payload: event.payload(),
        tag: observer.correlator,
    };
    let _ = syscall::event_post_entry(observer.queue, entry);
}

/// Post the end of a job, `OBSERVE_CAUSE_JOB_ENDED` with code 0, to each of
/// `observers`, which the job's record held when its last member ended, and
/// delete each queue after its post. Called with no lock held.
pub fn post_job_end(observers: &[Observer])
{
    let ended = ObserverEvent {
        event: OBSERVE_EVENT_END,
        cause: OBSERVE_CAUSE_JOB_ENDED,
        code: 0,
        stated: false,
    };
    for observer in observers
    {
        post(observer, ended);
        let _ = syscall::cap_delete(observer.queue);
    }
}

/// Handle `STOP` or `CONTINUE` (`verb`) on a handle naming the job whose
/// first process's badge is `first` (`process_table::ProcessTable::job_named`):
/// under the table lock the job's state is recorded and its members taken
/// (`process_table::ProcessTable::begin_job_verb`), after a verb of the job
/// in flight has ended, and the job's observers that asked for them are
/// posted the stop or the continue, cause `OBSERVE_CAUSE_REQUESTED`, when it
/// changed the job's state ([`post`]); then each member makes the event as
/// `STOP` or `CONTINUE` makes it on one process ([`transition`]), its own
/// observers posted as for that verb. A member that ended meanwhile is passed
/// over, and one the event failed on leaves the rest to act. Returns the reply
/// code: `INVALID_BADGE` when the job has ended; `OUT_OF_MEMORY` when the heap
/// cannot hold the members, with nothing changed; the first failure of a
/// member's event (`SPACE_HELD` of a `STOP`, `OUT_OF_MEMORY`), with the job's
/// state recorded, so the same verb asked again acts on that member; else
/// `SUCCESS` ([`MemberAnswers::state_verb`]).
#[inline(never)]
pub fn job_stop_or_continue(tables: &Tables, first: u64, verb: JobVerbKind) -> u64
{
    let (posted, event) = match verb
    {
        JobVerbKind::Stop => (OBSERVE_EVENT_STOP, HoldEvent::Stop(StopCause::Requested)),
        JobVerbKind::Continue => (OBSERVE_EVENT_CONTINUE, HoldEvent::Continue),
    };
    let begun = {
        let mut state = tables.lock();
        loop
        {
            match state.table.begin_job_verb(first, verb)
            {
                Ok(Some(begun)) =>
                {
                    if begun.changed
                    {
                        let event = ObserverEvent {
                            event: posted,
                            cause: OBSERVE_CAUSE_REQUESTED,
                            code: 0,
                            stated: false,
                        };
                        state
                            .table
                            .job_observers(begun.id)
                            .for_each(|observer| post(observer, event));
                    }
                    break begun;
                }
                Ok(None) => state = tables.wait_holds(state),
                Err(code) => return code,
            }
        }
    };
    let mut answers = MemberAnswers::default();
    for &member in &begun.members
    {
        answers.add(transition(tables, member, event, None).code());
    }
    end_verb(tables, begun.id);
    answers.state_verb()
}

/// End the verb begun on the job `id`, and wake what waited for it. Called
/// with no lock held.
fn end_verb(tables: &Tables, id: u64)
{
    tables.lock().table.end_job_verb(id);
    tables.notify_holds();
}

/// Serve `START_PROCESS` on the process `badge` names, by `start`, which
/// starts it under the table lock. A process whose job's last verb was a
/// `STOP` starts held: its space is held, as `STOP` holds it, before its
/// thread starts, which the kernel then defers until the release. The start
/// is a verb of the job until its thread has started
/// (`process_table::ProcessTable::begin_start`), so the job's next verb acts
/// on the started process, which ends in the state that verb sets.
///
/// Returns the reply code: `start`'s, or a refused hold's (`SPACE_HELD`,
/// `OUT_OF_MEMORY`), which starts nothing, so no member of a stopped job runs.
/// A `start` that fails past the hold leaves the process stopped, as its job
/// is.
pub fn start_in_job(
    tables: &Tables,
    badge: u64,
    start: impl FnOnce(&mut process_table::ProcessTable) -> Result<(), u64>,
) -> u64
{
    let mut state = tables.lock();
    let job = loop
    {
        match state.table.begin_start(badge)
        {
            Ok(StartStep::Start) =>
            {
                return start(&mut state.table)
                    .err()
                    .unwrap_or(procmgr_errors::SUCCESS);
            }
            Ok(StartStep::Wait) => state = tables.wait_holds(state),
            Ok(StartStep::Hold(job)) => break job,
            Err(code) => return code,
        }
    };
    drop(state);
    let held = transition(tables, badge, HoldEvent::Stop(StopCause::Requested), None).code();
    let code = if held == procmgr_errors::SUCCESS
    {
        start(&mut tables.lock().table).err().unwrap_or(held)
    }
    else
    {
        held
    };
    end_verb(tables, job);
    code
}

/// Handle `HOLD_FAULTED`: hold the space of the process one of whose threads
/// `data[0]` names, for the dump of its fault, and keep `caps[0]`, the
/// dumper's thread, as the dump's watch ([`check_dumps`]). Returns the reply
/// code (`services/procmgr/docs/ipc-interface.md` § Label 64:
/// `HOLD_FAULTED`); the watch of a refused request is deleted.
pub fn handle_hold_faulted(req: &Request<'_>, tables: &Tables) -> u64
{
    let watch = CapGuard::new(req.cap(0));
    match hold_faulted(tables, req.word(0), watch.cap())
    {
        Ok(()) =>
        {
            // The entry keeps it, until `check_dumps` or the teardown.
            let _ = watch.disarm();
            procmgr_errors::SUCCESS
        }
        Err(code) => code,
    }
}

/// [`handle_hold_faulted`]'s hold. The fault is checked once the space is
/// held, when a thread at a fault stays there but for its handler's answer
/// and no debugger attaches (`ProcessEntry::takes_debugger`), so a dump that
/// stands is of a fault the requester can end.
///
/// # Errors
/// The reply code of the refusal.
fn hold_faulted(tables: &Tables, target: u64, watch: u64) -> Result<(), u64>
{
    if syscall::cap_info(watch, syscall_abi::CAP_INFO_THREAD_STATE).is_err()
    {
        return Err(procmgr_errors::INVALID_ARGUMENT);
    }
    let (badge, faulted, aspace) = dump_target(&mut tables.lock().table, target)?;
    let dump = Dump { watch, faulted };
    let outcome = transition(
        tables,
        badge,
        HoldEvent::DumpBegins(dump),
        Some(aspace.cap()),
    );
    if outcome != Outcome::Made(None)
    {
        return Err(outcome.code());
    }
    let stands = tables
        .lock()
        .table
        .find_by_badge(badge)
        .map(|entry| !entry.has_debugger() && held_at_fault(entry, faulted));
    match stands
    {
        Some(true) => Ok(()),
        Some(false) =>
        {
            let ends = HoldEvent::DumpEnds(dump);
            let _ = transition(tables, badge, ends, Some(aspace.cap()));
            Err(procmgr_errors::INVALID_ARGUMENT)
        }
        // The process ended since; its teardown took the dump with the entry.
        None => Err(procmgr_errors::INVALID_BADGE),
    }
}

/// The process and the thread `target` names in `table`, and a copy of its
/// address space's cap: one for the hold and its undoing, which then needs no
/// slot.
///
/// # Errors
/// The reply code of the refusal.
fn dump_target(
    table: &mut process_table::ProcessTable,
    target: u64,
) -> Result<(u64, NamedThread, CapGuard), u64>
{
    let (entry, faulted) =
        process_table::attach_target(table, target).map_err(process_table::AttachRefusal::code)?;
    let aspace = syscall::cap_derive(entry.aspace_cap, syscall::RIGHTS_ALL)
        .map(CapGuard::new)
        .map_err(|_| procmgr_errors::OUT_OF_MEMORY)?;
    Ok((entry.badge(), faulted, aspace))
}

/// Whether `thread` of `entry` reads held at a fault
/// (`syscall_abi::THREAD_REGS_FAULT`).
fn held_at_fault(entry: &ProcessEntry, thread: NamedThread) -> bool
{
    let mut head = [0u8; 8];
    thread.cap_in(entry).is_some_and(|cap| {
        syscall::thread_read_regs(cap, 0, &mut head)
            .is_ok_and(|read| read.held == syscall_abi::THREAD_REGS_FAULT)
    })
}

/// End the dump of every process whose dumper is gone, its thread destroyed
/// and its cap so revoked, while the fault the dump is of stands: another
/// handler holds it, and the process lives on by that handler's answer. A
/// fault the dumper itself had received ended with its thread, unhandled, and
/// ends the process, whose hold then stays until its own teardown; that
/// holds from the destruction on, not from the thread's exit, so an exited
/// watch alone ends no dump. A dump whose end could not be made is found again by
/// the next check. Every caller of `process::check_debuggers` calls this
/// after it, with the table lock released, since a transition takes it.
pub fn check_dumps(tables: &Tables)
{
    let mut gone: Vec<(u64, Dump)> = Vec::new();
    tables.lock().table.for_each(|entry| {
        if let Some(dump) = entry.holds.dump()
            && !entry.holds.in_flight()
            && syscall::cap_info(dump.watch, syscall_abi::CAP_INFO_THREAD_STATE).is_err()
            && held_at_fault(entry, dump.faulted)
            && gone.try_reserve(1).is_ok()
        {
            gone.push((entry.badge(), dump));
        }
    });
    for (badge, dump) in gone
    {
        if transition(tables, badge, HoldEvent::DumpEnds(dump), None) == Outcome::Made(None)
        {
            let _ = syscall::cap_delete(dump.watch);
        }
    }
}

/// Handle `STOP`, `CONTINUE` or `STOP_SELF` (`event`) on the process
/// `badge` names: the request gate admitted it with no word and no cap
/// (`procmgr_labels::TABLE`). Returns the reply code
/// (`services/procmgr/docs/ipc-interface.md` § Label 41: `STOP`, § Label 42:
/// `CONTINUE`, § Label 46: `STOP_SELF`).
pub fn handle_stop_or_continue(tables: &Tables, badge: u64, event: HoldEvent) -> u64
{
    transition(tables, badge, event, None).code()
}

/// How an `INTERRUPT` was served ([`handle_interrupt`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Interrupted
{
    /// The outcome word of a `SUCCESS`, `INTERRUPT_POSTED` or
    /// `INTERRUPT_DEFAULT_APPLIED`; or the code of a refusal.
    pub answer: Result<u64, u64>,
    /// Whether its default destroyed a process, of a job a refusal answers
    /// too.
    pub destroyed: bool,
}

impl Interrupted
{
    /// Refused with `code`, no process destroyed.
    const fn refused(code: u64) -> Self
    {
        Self {
            answer: Err(code),
            destroyed: false,
        }
    }
}

/// Handle `INTERRUPT` on the process the handle names
/// (`services/procmgr/docs/ipc-interface.md` § Label 43: `INTERRUPT`); the
/// request gate admitted it with two words and no cap.
///
/// Under the table lock the code is queued on the process's event queue
/// (`process_table::events`) and posted to its main thread as an
/// any-instruction upcall, so the thread cap the post names stays procmgr's
/// while it is made. The kernel holds the upcall of a held space until its
/// release, so a stopped process takes it after its `CONTINUE`, and a call
/// the thread has in flight is never cancelled by it. A post the kernel
/// refuses as `InvalidState` (no upcall class bound to the thread, or the
/// thread not running) or otherwise applies the request's default, after the
/// lock: the stop as `STOP` makes it, its cause the interrupt
/// ([`StopCause::Interrupted`]), or the destroy as `DESTROY_PROCESS` makes
/// it, its end the interrupt's (`process::destroy_interrupted`). An upcall
/// already pending (`QueueFull`) leaves the code queued for the process's
/// handler to take.
///
/// On a handle naming a job (`job`, its id), the interrupt is made on each
/// member no destroy has marked, as on one process, and the reply's outcome
/// is `INTERRUPT_DEFAULT_APPLIED` when any member's default applied, else
/// `INTERRUPT_POSTED`. A member that ended meanwhile is passed over, and one
/// whose default failed leaves the rest to be interrupted; its code, the first
/// one, is then the answer, and `INVALID_BADGE` when no member was left to
/// interrupt ([`MemberAnswers::interrupt`]).
pub fn handle_interrupt(
    req: &Request<'_>,
    job: Option<u64>,
    tables: &Tables,
    memmgr_ep: u64,
    ipc_buf: *mut u64,
) -> Interrupted
{
    let Some(request) = InterruptRequest::decode(req.message())
    else
    {
        return Interrupted::refused(procmgr_errors::INVALID_ARGUMENT);
    };
    let Some(job) = job
    else
    {
        return interrupt_one(req.badge(), request, tables, memmgr_ep, ipc_buf);
    };
    let members = tables.lock().table.job_members(job);
    let members = match members
    {
        Ok(members) => members,
        Err(code) => return Interrupted::refused(code),
    };
    let mut outcome = INTERRUPT_POSTED;
    let mut destroyed = false;
    let mut answers = MemberAnswers::default();
    for member in members
    {
        let one = interrupt_one(member, request, tables, memmgr_ep, ipc_buf);
        if one.answer == Ok(INTERRUPT_DEFAULT_APPLIED)
        {
            outcome = INTERRUPT_DEFAULT_APPLIED;
        }
        destroyed |= one.destroyed;
        answers.add(one.answer.err().unwrap_or(procmgr_errors::SUCCESS));
    }
    Interrupted {
        answer: answers.interrupt().map(|()| outcome),
        destroyed,
    }
}

/// Make the `INTERRUPT` `request` on the one process `badge` names, as
/// [`handle_interrupt`] describes.
fn interrupt_one(
    badge: u64,
    request: InterruptRequest,
    tables: &Tables,
    memmgr_ep: u64,
    ipc_buf: *mut u64,
) -> Interrupted
{
    let posted = {
        let mut state = tables.lock();
        let Some(entry) = state.table.find_mut_by_badge(badge).filter(|e| !e.doomed)
        else
        {
            return Interrupted::refused(procmgr_errors::INVALID_BADGE);
        };
        entry.events.push(request.code);
        let posted = syscall::thread_post_upcall(
            entry.thread_cap,
            u64::from(request.code),
            syscall_abi::UPCALL_ANY_INSTRUCTION,
        );
        drop(state);
        posted
    };
    match posted
    {
        Ok(()) =>
        {}
        Err(e) if e == SyscallError::QueueFull as i64 =>
        {}
        Err(_) => return apply_default(badge, request, tables, memmgr_ep, ipc_buf),
    }
    Interrupted {
        answer: Ok(INTERRUPT_POSTED),
        destroyed: false,
    }
}

/// Apply the default of the `INTERRUPT` `request` to the process `badge`
/// names, whose main thread could not take its upcall.
fn apply_default(
    badge: u64,
    request: InterruptRequest,
    tables: &Tables,
    memmgr_ep: u64,
    ipc_buf: *mut u64,
) -> Interrupted
{
    let applied = Interrupted {
        answer: Ok(INTERRUPT_DEFAULT_APPLIED),
        destroyed: request.default == InterruptDefault::Destroy,
    };
    match request.default
    {
        InterruptDefault::None => applied,
        InterruptDefault::Stop =>
        {
            let event = HoldEvent::Stop(StopCause::Interrupted(request.code));
            match transition(tables, badge, event, None).code()
            {
                procmgr_errors::SUCCESS => applied,
                code => Interrupted::refused(code),
            }
        }
        InterruptDefault::Destroy =>
        {
            if crate::process::destroy_interrupted(badge, request.code, memmgr_ep, ipc_buf, tables)
            {
                applied
            }
            else
            {
                Interrupted::refused(procmgr_errors::INVALID_BADGE)
            }
        }
    }
}

/// Handle `TAKE_EVENTS` on the sender's own cap: take its event queue's codes
/// and drop count, which the reply carries ([`TakenEvents`]), emptying it
/// (`services/procmgr/docs/ipc-interface.md` § Label 47: `TAKE_EVENTS`).
/// `Err(INVALID_BADGE)` when the badge names no live process.
pub fn handle_take_events(badge: u64, tables: &Tables) -> Result<TakenEvents, u64>
{
    tables
        .lock()
        .table
        .find_mut_by_badge(badge)
        .filter(|e| !e.doomed)
        .map(|entry| entry.events.take())
        .ok_or(procmgr_errors::INVALID_BADGE)
}

/// Handle `EXIT_AS` on the sender's own cap: end the sender with the cause
/// and code it states (`process::exit_as`;
/// `services/procmgr/docs/ipc-interface.md` § Label 48: `EXIT_AS`). Returns
/// the reply code, which reaches no caller once the sender ended.
pub fn handle_exit_as(req: &Request<'_>, tables: &Tables, memmgr_ep: u64, ipc_buf: *mut u64)
-> u64
{
    let Some(request) = ExitAsRequest::decode(req.message())
    else
    {
        return procmgr_errors::INVALID_ARGUMENT;
    };
    let end = End {
        reason: request.exit_reason(),
        observed: request.observed(),
    };
    if crate::process::exit_as(req.badge(), end, memmgr_ep, ipc_buf, tables)
    {
        procmgr_errors::SUCCESS
    }
    else
    {
        procmgr_errors::INVALID_BADGE
    }
}

/// Handle `OBSERVE`: bind `caps[0]`, an event queue's POST cap, as an
/// observer of the process the handle names, or of the job when it names one
/// (`job`, its id: `process_table::jobs::names_job`), with correlator
/// `data[0]` and, when `data[1]` carries `OBSERVE_TRANSITIONS`, the stops
/// and continues beside the end ([`ObserveRequest`];
/// `services/procmgr/docs/ipc-interface.md` § Label 44: `OBSERVE`). The
/// request gate admitted it with one or two words and one cap. Returns the
/// reply code: `INVALID_ARGUMENT` for a cap that is no queue POST or a flag
/// procmgr does not define. The queue of a refused request is deleted.
pub fn handle_observe(req: &Request<'_>, job: Option<u64>, tables: &Tables) -> u64
{
    let queue = CapGuard::new(req.cap(0));
    let Some(request) = ObserveRequest::decode(req.message())
    else
    {
        return procmgr_errors::INVALID_ARGUMENT;
    };
    if !is_post_queue(queue.cap())
    {
        return procmgr_errors::INVALID_ARGUMENT;
    }
    let observer = Observer {
        queue: queue.cap(),
        correlator: request.correlator,
        transitions: request.transitions,
    };
    let bound = {
        let mut state = tables.lock();
        if job.is_some()
        {
            state.table.observe_job(req.badge(), observer)
        }
        else
        {
            state.table.observe(req.badge(), observer)
        }
    };
    match bound
    {
        Ok(()) =>
        {
            // The entry owns the queue from here.
            let _ = queue.disarm();
            procmgr_errors::SUCCESS
        }
        Err(code) => code,
    }
}

/// Whether `cap` is an event queue cap with the right to post to it.
fn is_post_queue(cap: u64) -> bool
{
    cap != 0
        && syscall::cap_info(cap, syscall_abi::CAP_INFO_TAG_RIGHTS).is_ok_and(|packed| {
            let tag = (packed >> 32) & 0xFF;
            tag == u64::from(syscall_abi::CAP_TAG_EVENT_QUEUE)
                && packed & syscall_abi::RIGHTS_EQ_POST != 0
        })
}
