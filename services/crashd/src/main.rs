// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/crashd/src/main.rs

//! The crash service: reports each process that dies on a fault to the
//! system log, then ends the faulting thread as the kernel would have.
//!
//! crashd receives on procmgr's crash endpoint, which every process procmgr
//! creates has its exception class bound to and memmgr forwards its
//! unresolvable page faults to. For each fault it attaches to the process
//! (procmgr's `ATTACH_PROCESS`), reads what it can of the faulting thread,
//! logs the report block (services/crashd/docs/block-format.md), writes a
//! core of it to `/data/machine/crash` when its `CORE_DUMP` setting names the process
//! (services/crashd/docs/core-format.md), and declines the fault with the
//! report's id as the reason.
//!
//! When its `CRASHD_OOM_STALL_MS` setting gives a stall, crashd registers an
//! endpoint with memmgr, which redirects to it each page fault it would decline
//! for want of memory (the `hold` module). crashd holds such a fault, its thread
//! fault-blocked, resumes it when memmgr's memory is there (the level below
//! `CRITICAL`, for a commit overrun the draw room open, for a fault no free page
//! could back either), and forwards it to its thread's exception handler when the
//! stall passes first. The mechanism and its limits are in
//! services/crashd/docs/operation.md.

mod arch;
mod dump;
mod hold;
mod live;
mod sleeps;

use std::os::seraph::call_time_left;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use core_file::notes::Cause;
use core_file::policy::Policy;
use core_file::store::{self, Owner};
use crash_report::deliver::{Bounds, Log, Undelivered, await_end, deliver};
use crash_report::{Access, BlockLines, Fault, Image, Report, Status, Thread};
use ipc::badge::{Badge, Kind};
use ipc::gate::gate;
use ipc::log_query::{crash_origin, crash_origin_request};
use ipc::serve::{Reply, next_request};
use ipc::{IpcMessage, crashd_labels, procmgr_errors, procmgr_labels, stream_labels};
use syscall_abi::{
    FAULT_FORWARD_REASON_WORD, FAULT_KIND_VM, FAULT_REPLY_KILL, MAX_THREAD_MEM_COPY, PAGE_SIZE,
    SyscallError,
};

/// How long the reading and logging of one fault may take: the call
/// deadline its calls carry the time left of
/// (`std::os::seraph::with_call_deadline`), the attach, which can wait on a
/// procmgr that is itself waiting on the faulting process, and the log
/// writes, which can wait on a driver logd writes through.
pub(crate) const FAULT_BOUND: Duration = Duration::from_millis(2000);

/// How long crashd goes on, in all, after the decline, sending the lines of a
/// report the log did not take before it and waiting for logd to write the
/// block ([`finish_block`]), while the logd instance that took its lines
/// serves: as long as the log library waits for one call to be answered
/// (`LOG_CALL_TIMEOUT_MS`).
const OWED_BOUND: Duration = Duration::from_millis(5000);

/// How long it goes on while that instance is not known to serve, and once it
/// sends the whole block again because that instance has ended: twice
/// [`OWED_BOUND`], for logd's restart and then the block.
const AGAIN_BOUND: Duration = Duration::from_millis(10_000);

/// How long [`finish_block`] waits before it sends a line the log did not take
/// again.
const OWED_POLL: Duration = Duration::from_millis(20);

/// How long crashd waits, after it declines a fault, for procmgr to tear the
/// process down ([`await_teardown`]): reaping a declined process takes procmgr
/// a few milliseconds, so the bound only ends a wait on a procmgr that is not
/// reaping. When no badge names the process, it bounds the wait for the end of
/// the logd instance the process may have been ([`await_end_of`]).
const TEARDOWN_BOUND: Duration = Duration::from_millis(1000);

/// The interval at which [`await_teardown`] asks procmgr whether the process
/// it declined is still listed.
const TEARDOWN_POLL: Duration = Duration::from_millis(2);

/// Bytes of stack the walk scans, from the stack pointer up.
const STACK_SCAN_BYTES: u64 = 8192;

/// Bytes of heap crashd touches at start when it holds faults, so a report
/// made while memory is critical finds its heap pages backed: several times
/// a report's peak, the stack scan's buffer and the block's lines.
const HEAP_TOUCH_BYTES: usize = 64 * 1024;

/// Bytes of stack crashd's thread touches when it starts holding faults,
/// below the frame that starts its work, for the same reason: more than a
/// report goes down.
const STACK_TOUCH_BYTES: usize = 32 * 1024;

/// The instant `bound` from now, the deadline of a step of a fault's
/// handling ([`FAULT_BOUND`], [`dump::DUMP_BOUND`]).
fn deadline_in(bound: Duration) -> Instant
{
    let now = Instant::now();
    now.checked_add(bound).unwrap_or(now)
}

/// Whether the calling thread's call deadline has passed: the step under way
/// ran out of its bound, and none of its calls is made any more.
fn expired() -> bool
{
    call_time_left().is_some_and(|left| left.is_zero())
}

/// Run `log`, a log write outside a fault's report, under a call deadline
/// of [`FAULT_BOUND`], so a log write that waits on a stuck driver does not
/// stop crashd serving faults, live cores and holds.
fn bounded(log: impl FnOnce())
{
    std::os::seraph::with_call_deadline(deadline_in(FAULT_BOUND), log);
}

/// The `logd.flush` seed: a `LOG_FLUSH_AUTHORITY`-badged SEND on logd's
/// master log endpoint, which carries logd's flush barrier and nothing else
/// (`services/logd/docs/ipc-interface.md` § Flush barrier). Zero without the
/// seed. Set once in `main` before any fault is served.
static LOG_FLUSH: AtomicU64 = AtomicU64::new(0);

/// The wait-set badge of procmgr's crash endpoint.
const WAKE_FAULT: u64 = 0;

/// The wait-set badge of the live-core endpoint.
const WAKE_LIVE: u64 = 1;

/// How long crashd waits before it waits on its wait set again after the
/// wait failed with an error a retry does not clear at once.
const WAIT_RETRY_MS: u64 = 100;

/// crashd's thread's reply slot, with the crash endpoint, which its flush
/// receives on from the slot of the loop on that endpoint alone, crashd's one
/// receiver there ([`Reply::new`]). The loops that block in a wait set build
/// it with [`Reply::in_wait_set`], whose flush sends alone, and flush it
/// before each wait. Every reply crashd's thread makes goes through it, those
/// to the faults it receives from its hold endpoints too: the thread holds one
/// caller at a time, whichever endpoint it received from.
pub(crate) struct Slot
{
    reply: Reply,
    endpoint: u64,
}

impl Slot
{
    /// Leave `msg` as the reply to the thread's caller, for the loop to send.
    pub(crate) fn set(&mut self, msg: &IpcMessage)
    {
        self.reply.set(*msg);
    }

    /// Send the reply now, before work that follows it, and return whether it
    /// reached its caller ([`Reply::undelivered`]).
    pub(crate) fn flush(&mut self, ipc_buf: *mut u64) -> bool
    {
        // SAFETY: ipc_buf is the registered IPC buffer page, as every
        // caller's own contract states.
        unsafe { self.reply.flush(self.endpoint, ipc_buf) };
        !self.reply.undelivered()
    }

    /// [`Self::set`], then [`Self::flush`].
    pub(crate) fn send_now(&mut self, msg: &IpcMessage, ipc_buf: *mut u64) -> bool
    {
        self.set(msg);
        self.flush(ipc_buf)
    }
}

fn main() -> !
{
    std::os::seraph::log::register_name(b"crashd");
    let info = std::os::seraph::startup_info();
    #[expect(
        clippy::cast_ptr_alignment,
        reason = "the IPC buffer page is 4 KiB-aligned"
    )]
    let ipc_buf = info.ipc_buffer.cast::<u64>();

    // A debug-authority holder must not be stopped by another, nor bound to
    // the endpoint it receives on.
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let _ = unsafe { ipc::declare_no_debug(info.procmgr_endpoint, ipc_buf) };

    // The recipe's `provides` delivers the live-core endpoint's RECV in slot
    // 0, its seeds, `logd.flush`, `memmgr.hold` and `devmgr.phase`, in slots 1 to
    // 3, and its `debug_authority = yes` the authority cap in the slot after the
    // seeds.
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let (live, hold, authority) =
        match unsafe { ipc::bootstrap::request_slots::<5>(info.creator_endpoint, ipc_buf) }
        {
            Ok([live, flush, hold, phase, authority]) if authority != 0 =>
            {
                LOG_FLUSH.store(flush, Ordering::Relaxed);
                sleeps::learn(phase);
                (live, hold, authority)
            }
            _ =>
            {
                std::os::seraph::log!(error: "no debug authority delivered");
                syscall::thread_exit();
            }
        };
    if live == 0
    {
        std::os::seraph::log!(warn: "live cores off: no live-core endpoint delivered");
    }
    let policy = core_policy();
    dump::CORE_DIR_BYTES.store(core_dir_bytes(), Ordering::Relaxed);
    let stall_ms = stall_ms();
    let Some(endpoint) = register(authority, ipc_buf)
    else
    {
        syscall::thread_exit();
    };
    if stall_ms != 0
    {
        hold::serve(stall_ms, hold, endpoint, live, &policy, authority, ipc_buf);
    }
    std::os::seraph::log!("reporting crashes");
    if let Some(wait_set) = wait_set_of(endpoint, live)
    {
        serve_both(wait_set, endpoint, live, &policy, authority, ipc_buf);
    }

    let mut slot = Slot {
        reply: Reply::new(),
        endpoint,
    };
    let mut guard = ipc::recv_guard::RecvGuard::new(recv_pool::log_recv_failure);
    loop
    {
        // SAFETY: ipc_buf is the registered IPC buffer page.
        let msg = match unsafe { next_request(endpoint, &mut slot.reply, ipc_buf) }
        {
            Ok(msg) =>
            {
                guard.on_success();
                msg
            }
            Err(e) =>
            {
                guard.on_failure(e);
                continue;
            }
        };
        serve_fault(&msg, &policy, authority, ipc_buf, &mut slot);
    }
}

/// A wait set of the crash endpoint `endpoint` and the live-core endpoint
/// `live`; `None`, with nothing made, when `live` is 0 or the set cannot be
/// made, logged, for the loop on the crash endpoint alone.
fn wait_set_of(endpoint: u64, live: u64) -> Option<u64>
{
    if live == 0
    {
        return None;
    }
    let wait_set =
        std::os::seraph::object_slab_retype(std::os::seraph::wait_set_retype_bytes(2), |s| {
            syscall::wait_set_create(s, 2).ok()
        })
        .unwrap_or(0);
    let joined = wait_set != 0
        && syscall::wait_set_add(wait_set, endpoint, WAKE_FAULT).is_ok()
        && syscall::wait_set_add(wait_set, live, WAKE_LIVE).is_ok();
    if !joined
    {
        // Deleting the set removes the members it took.
        delete_caps(&[wait_set]);
        std::os::seraph::log!(warn: "live cores off: wait set not made");
        return None;
    }
    Some(wait_set)
}

/// Serve the crash endpoint `endpoint` and the live-core endpoint `live`
/// from `wait_set`, which holds both, one request at a time, as crashd's
/// main loop. A crash core delays the faults that arrive meanwhile until at
/// most the dump's bound ([`dump::DUMP_BOUND`]) after the end of the last
/// device phase of a system sleep that overlapped the core, or after its start
/// when none did, and a live core by the bound of its snapshot's release
/// ([`live::RELEASE_BOUND`]) more. Every receive
/// goes through a receive guard: the wait set returns a source whose message a
/// failed receive left queued again at once, so a failure that keeps repeating
/// ends crashd with `EXIT_RECV_WEDGE` for svcmgr's restart
/// (docs/ipc-design.md § Receive-Failure Policy).
fn serve_both(
    wait_set: u64,
    endpoint: u64,
    live: u64,
    policy: &Policy,
    authority: u64,
    ipc_buf: *mut u64,
) -> !
{
    let mut slot = Slot {
        reply: Reply::in_wait_set(),
        endpoint,
    };
    let mut guard = ipc::recv_guard::RecvGuard::new(recv_pool::log_recv_failure);
    loop
    {
        let _ = slot.flush(ipc_buf);
        match syscall::wait_set_wait(wait_set)
        {
            Ok(WAKE_FAULT) =>
            {
                // SAFETY: ipc_buf is the registered IPC buffer page.
                let received = unsafe { ipc::ipc_try_recv(endpoint, ipc_buf) };
                if let Some(msg) = guarded(&mut guard, &received)
                {
                    serve_fault(msg, policy, authority, ipc_buf, &mut slot);
                }
            }
            Ok(WAKE_LIVE) =>
            {
                // SAFETY: ipc_buf is the registered IPC buffer page.
                let received = unsafe { ipc::ipc_try_recv(live, ipc_buf) };
                if let Some(msg) = guarded(&mut guard, &received)
                {
                    live::serve(msg, authority, ipc_buf, Dump::Allowed, &mut slot);
                }
            }
            Ok(_) =>
            {}
            Err(e) if e == SyscallError::Interrupted as i64 =>
            {}
            Err(e) =>
            {
                bounded(|| std::os::seraph::log!(warn: "wait failed, err={e}"));
                std::thread::sleep(Duration::from_millis(WAIT_RETRY_MS));
            }
        }
    }
}

/// The message of a try-once receive's result `received`, fed to `guard`:
/// `None` for nothing queued (`WouldBlock`) and for a failure, after the
/// guard's backoff; a failure that keeps repeating does not return.
fn guarded<'a>(
    guard: &mut ipc::recv_guard::RecvGuard,
    received: &'a Result<IpcMessage, i64>,
) -> Option<&'a IpcMessage>
{
    match *received
    {
        Ok(ref msg) =>
        {
            guard.on_success();
            Some(msg)
        }
        Err(e) if e == SyscallError::WouldBlock as i64 => None,
        Err(e) =>
        {
            guard.on_failure(e);
            None
        }
    }
}

/// Answer `msg`, received on the crash endpoint, with no hold: report and
/// decline a fault the request gate admits (`crashd_labels::FAULT_TABLE`), and
/// answer any other message its refusal.
fn serve_fault(
    msg: &IpcMessage,
    policy: &Policy,
    authority: u64,
    ipc_buf: *mut u64,
    slot: &mut Slot,
)
{
    match gate(&crashd_labels::FAULT_TABLE, msg)
    {
        Ok(_) => handle_fault(msg, policy, authority, ipc_buf, || Dump::Allowed, slot),
        Err(refused) => slot.set(&refused.reply()),
    }
}

/// Register as the crash service: returns the `RECV` cap on procmgr's crash
/// endpoint, or `None`, logged, when procmgr refuses.
fn register(authority: u64, ipc_buf: *mut u64) -> Option<u64>
{
    // A copy of crashd's own procmgr cap, whose badge names its process.
    let Ok(own) = syscall::cap_derive(
        std::os::seraph::startup_info().procmgr_endpoint,
        syscall::RIGHTS_EP_SEND,
    )
    else
    {
        std::os::seraph::log!(error: "procmgr cap not derived");
        return None;
    };
    let msg = IpcMessage::builder(procmgr_labels::REGISTER_CRASH_SERVICE)
        .cap(own)
        .build();
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(authority, &msg, ipc_buf) };
    // The copy is gone whatever the outcome: one the call moved has a stale
    // handle, whose delete fails, and one a failed call or a refused
    // transfer left here is freed (docs/ipc-design.md § Message Format).
    let _ = syscall::cap_delete(own);
    match reply
    {
        Ok(r)
            if r.label == procmgr_errors::SUCCESS
                && r.caps().split_first().is_some_and(|(&c, _)| c != 0) =>
        {
            let (first, rest) = r.caps().split_first()?;
            delete_caps(rest);
            Some(*first)
        }
        Ok(r) =>
        {
            delete_caps(r.caps());
            std::os::seraph::log!(error: "REGISTER_CRASH_SERVICE refused, label={:#x}", r.label);
            None
        }
        Err(e) =>
        {
            std::os::seraph::log!(error: "REGISTER_CRASH_SERVICE failed, err={e}");
            None
        }
    }
}

/// The `CORE_DUMP` setting of crashd's environment, logged; a value that
/// does not parse writes no core.
fn core_policy() -> Policy
{
    let value = std::env::var("CORE_DUMP").ok();
    match Policy::parse(value.as_deref())
    {
        Ok(Policy::Off) =>
        {
            std::os::seraph::log!("core dumps off");
            Policy::Off
        }
        Ok(policy) =>
        {
            std::os::seraph::log!("core dumps for {}", value.unwrap_or_default());
            policy
        }
        Err(_) =>
        {
            std::os::seraph::log!(warn: "CORE_DUMP holds an empty name");
            Policy::Off
        }
    }
}

/// The core directory's budget crashd's `CORE_DIR_BYTES` setting gives, at
/// most [`dump::CORE_DIR_BYTES_MAX`], logged when it is cut to that or does
/// not parse; the most when it is absent or does not parse.
fn core_dir_bytes() -> u64
{
    let value = std::env::var("CORE_DIR_BYTES").ok();
    let Some(budget) = store::parse_budget(value.as_deref(), dump::CORE_DIR_BYTES_MAX)
    else
    {
        std::os::seraph::log!(warn: "CORE_DIR_BYTES is not a number of bytes");
        return dump::CORE_DIR_BYTES_MAX;
    };
    if budget.clamped
    {
        std::os::seraph::log!(
            warn: "CORE_DIR_BYTES clamped to {}",
            byte_size::ByteSize(dump::CORE_DIR_BYTES_MAX)
        );
    }
    budget.bytes
}

/// The stall of crashd's `CRASHD_OOM_STALL_MS` setting, in milliseconds,
/// logged when it is clamped or does not parse; 0, which holds no fault, when
/// it is absent or does not parse.
fn stall_ms() -> u64
{
    let value = std::env::var("CRASHD_OOM_STALL_MS").ok();
    let Ok(stall) = oom_hold::parse_stall(value.as_deref())
    else
    {
        std::os::seraph::log!(warn: "CRASHD_OOM_STALL_MS is not a number of milliseconds");
        return 0;
    };
    if stall.clamped
    {
        std::os::seraph::log!(
            warn: "CRASHD_OOM_STALL_MS clamped to {} ms",
            oom_hold::STALL_MAX_MS
        );
    }
    stall.ms
}

/// Touch [`HEAP_TOUCH_BYTES`] of heap and free them: the allocator keeps
/// the pages, and places later requests first fit from the heap's bottom.
fn touch_heap()
{
    drop(std::hint::black_box(vec![1u8; HEAP_TOUCH_BYTES]));
}

/// Whether a report may write a core of its process.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Dump
{
    /// As the policy says.
    Allowed,
    /// None: with a stall set, crashd holds a fault, or memmgr's level reads
    /// `CRITICAL` or its draw room is short (`hold::Hold::dump`), and a
    /// dump's buffers and file writes would need pages a report's do not.
    MemoryShort,
}

/// Report the fault `msg` and decline it: read what the attach request
/// reaches and log the block on the crash report's `SEND` ([`crash_reporter`]),
/// or on crashd's own log cap without one, and ask logd the owner a core is
/// filed under ([`report_owner`]), under a call deadline of [`FAULT_BOUND`],
/// write a core of the process when `policy` may name it, `dump`, asked once
/// the block is logged, allows one, and the report read it whole, under the dump's own deadline, and log
/// the dump's line, wait for logd to write what was logged
/// ([`LogdFlush::written`], within what is left of the report's deadline, since
/// the decline can kill logd itself, whose unwritten lines die with it),
/// then end the thread with the report id as the decline reason, and wait
/// until procmgr has torn the process down ([`await_end_of`]) before
/// logging anything more. The block's lines the log takes within the deadline
/// and the dump's line are logged before the decline, so the kernel's serial
/// diagnostic of the kill, which the decline triggers, does not land among
/// them. The block's logging stops at the first line the log does not take
/// within the deadline: its call failed, or logd refused it, past crashd's
/// window with less of the deadline left than the wait for room or because
/// another thread's exit had ended the process. That line and
/// the ones after it follow the teardown wait, when nothing can wait on the
/// faulting thread any more, on crashd's own log cap ([`finish_block`]), and
/// so does the whole block when the logd instance that took its lines has ended
/// with them unwritten, which a mark taken before the first line tells. So the
/// block reaches the log whole, short of the lines the log does not take or
/// write within the bound they share (services/crashd/docs/block-format.md
/// § Delivery). A report that passes its deadline ends there: the thread is
/// declined at once, with no dump. The decline goes through `slot` and is
/// sent at once, before the teardown wait.
fn handle_fault(
    msg: &IpcMessage,
    policy: &Policy,
    authority: u64,
    ipc_buf: *mut u64,
    dump: impl FnOnce() -> Dump,
    slot: &mut Slot,
)
{
    let id = report_id();
    let ip = msg.word(3);
    let (fault, cause) = decode(msg);
    let deadline = deadline_in(FAULT_BOUND);
    let (gathered, mut lines, mark, cancelled, reporter, owner) =
        std::os::seraph::with_call_deadline(deadline, || {
            let gathered = gather(msg.badge, ip, authority, ipc_buf);
            let reporter = crash_reporter(gathered.badge, authority, ipc_buf);
            let report = Report {
                id,
                badge: gathered.badge,
                arch: arch::current::ARCH,
                thread: gathered.thread,
                status: gathered.status,
                fault,
                ip,
                image: gathered.image,
                regs: &gathered.regs,
                code: &gathered.code,
                frames: &gathered.frames,
            };
            let mut lines = BlockLines::of(&report);
            // Before the first line, so an instance that serves with this mark
            // has taken every line logged since.
            let mark = LogdFlush::until(deadline, ipc_buf).mark();
            // The block's logging stops at the first line the log does not
            // take: its call failed at the deadline, or logd refused it, past
            // crashd's window with less of the deadline left than the wait for
            // room or because the process has ended, so the deadline may not
            // have passed yet. That line and the rest follow the decline.
            let _ = lines.send_until_refused(|line| report_line(reporter, line));
            // The owner a core is filed under, asked after the block so the
            // block has the deadline first; a report that ran out writes no core.
            let owner = if matches!(policy, Policy::Off)
            {
                Owner::None
            }
            else
            {
                report_owner(reporter, ipc_buf)
            };
            let cancelled = expired();
            (gathered, lines, mark, cancelled, reporter, owner)
        });

    // A dump only after a report that ran within its bound and read the
    // process: a step that ran out waits on something a dump would wait on
    // too.
    let core = match (&gathered.image, policy)
    {
        (_, Policy::Off) => None,
        (Some(image), _) if !cancelled && matches!(gathered.status, Status::Complete) =>
        {
            Some(dump::dump(
                policy,
                &dump::Target {
                    fault_badge: msg.badge,
                    process: gathered.badge,
                    ip,
                    cause,
                    load_bias: image.load_bias,
                    no_core: gathered.no_core,
                    // Asked here: memory that was there as the report began
                    // may be short again.
                    dump: dump(),
                    owner,
                },
                authority,
                ipc_buf,
            ))
        }
        _ => None,
    };

    // A dump ran only after a report within its bound, so its line, too,
    // precedes the decline and the kernel's diagnostic.
    if let Some(outcome) = core
    {
        bounded(|| log_core(id, &outcome));
    }
    // The next instance, or the lines still to be written, are for after the
    // decline (finish_block): what this wait shows changes nothing here.
    let _ = LogdFlush::until(deadline, ipc_buf).written();

    let decline = IpcMessage::builder(FAULT_REPLY_KILL).word(0, id).build();
    let _ = slot.send_now(&decline, ipc_buf);
    await_end_of(gathered.badge, mark, authority, ipc_buf);

    finish_block(id, &mut lines, mark, ipc_buf);
    delete_caps(&[reporter.unwrap_or(0)]);
}

/// Finish the block `id` after the decline, on crashd's own log cap: the
/// process has died, and logd retires the crash report's slot at the death,
/// after which it refuses every line on the `SEND`. The lines the log did not
/// take within the report's bound are sent, from the first on, and logd is
/// waited for until it has written the block. When the logd instance that gave
/// `mark` has ended, or none gave one, every line is sent again to the one that
/// serves ([`deliver`]), whatever a flush answered before the end: logd waits
/// for no sink that is stalled, so `FLUSHED` does not show the lines written.
/// [`OWED_BOUND`] and [`AGAIN_BOUND`] bound it all, so a log that answers
/// nothing holds crashd from the next fault no longer than that, and what is
/// not known to have reached the log by then is counted on a line of its own. A
/// reader counts once a line it finds twice.
fn finish_block(id: u64, lines: &mut BlockLines, mark: Option<u64>, ipc_buf: *mut u64)
{
    let bounds = Bounds {
        owed_ms: millis(OWED_BOUND),
        again_ms: millis(AGAIN_BOUND),
    };
    let mut log = OwnLog {
        start: Instant::now(),
        ipc_buf,
    };
    let left = deliver(lines, mark, bounds, &mut log);
    if !left.is_none()
    {
        let Undelivered { refused, unsure } = left;
        bounded(|| {
            // log-lint: allow(hex-prefix) the id in its crash block's form (block-format.md)
            std::os::seraph::log!(
                warn: "report id={id:016x} cut: {refused} lines not logged, {unsure} not known \
                       to be written"
            );
        });
    }
}

/// `time` in whole milliseconds.
fn millis(time: Duration) -> u64
{
    u64::try_from(time.as_millis()).unwrap_or(u64::MAX)
}

/// The log as [`finish_block`] uses it: lines on crashd's own log cap, and
/// logd's flush barrier for the rest.
struct OwnLog
{
    start: Instant,
    ipc_buf: *mut u64,
}

impl OwnLog
{
    /// The instant `until_ms` after the start.
    fn instant(&self, until_ms: u64) -> Instant
    {
        self.start
            .checked_add(Duration::from_millis(until_ms))
            .unwrap_or(self.start)
    }

    fn flush(&self, until_ms: u64) -> LogdFlush
    {
        LogdFlush::until(self.instant(until_ms), self.ipc_buf)
    }
}

impl Log for OwnLog
{
    fn elapsed_ms(&mut self) -> u64
    {
        millis(self.start.elapsed())
    }

    fn take(&mut self, line: &str, until_ms: u64) -> bool
    {
        std::os::seraph::with_call_deadline(self.instant(until_ms), || report_line(None, line))
    }

    fn mark(&mut self, until_ms: u64) -> Option<u64>
    {
        self.flush(until_ms).mark()
    }

    fn serves(&mut self, mark: u64, until_ms: u64) -> Option<bool>
    {
        self.flush(until_ms).serves(mark)
    }

    fn written(&mut self, until_ms: u64) -> bool
    {
        self.flush(until_ms).written()
    }

    fn pause(&mut self)
    {
        std::thread::sleep(OWED_POLL);
    }
}

/// The `SEND` a crash report about the process `badge` names is written on
/// (procmgr's `CRASH_REPORTER`, through the debug authority `authority`):
/// its lines are kept under the process's own origin, in a slot logd flags as
/// a crash report's (services/logd/docs/ipc-interface.md § Crash reports).
/// `None` when procmgr refuses or does not answer within the calling
/// thread's call deadline. The caller deletes it.
pub(crate) fn crash_reporter(badge: u64, authority: u64, ipc_buf: *mut u64) -> Option<u64>
{
    let request = IpcMessage::builder(procmgr_labels::CRASH_REPORTER)
        .word(0, badge)
        .build();
    let reply = call_within(authority, &request, ipc_buf)?;
    match (reply.label, reply.caps())
    {
        (procmgr_errors::SUCCESS, &[send]) => Some(send),
        (_, caps) =>
        {
            delete_caps(caps);
            None
        }
    }
}

/// The owner a core is filed under: the origin logd keeps the crash report
/// on `reporter` under (`CRASH_ORIGIN`), [`Owner::None`] with no reporter, no
/// answer within the calling thread's call deadline, or a reply that carries a
/// capability, which is deleted.
pub(crate) fn report_owner(reporter: Option<u64>, ipc_buf: *mut u64) -> Owner
{
    let origin = reporter
        .and_then(|cap| call_within(cap, &crash_origin_request(), ipc_buf))
        .and_then(|reply| {
            delete_caps(reply.caps());
            crash_origin(&reply)
        });
    Owner::of(origin)
}

/// One line of a crash block, at `notice`, on the crash report's `SEND`
/// `reporter`, or crashd's own log cap without one; whether the log took it
/// within the calling thread's call deadline
/// (`std::os::seraph::log::emit_line_on`).
fn report_line(reporter: Option<u64>, line: &str) -> bool
{
    match reporter
    {
        Some(cap) => std::os::seraph::log::emit_line_on(cap, stream_labels::LEVEL_NOTICE, line),
        None => std::os::seraph::log::emit_line(stream_labels::LEVEL_NOTICE, line),
    }
}

/// `request` on `cap` under the calling thread's call deadline, sent again
/// when interrupted; `None` when the call fails or the deadline passes.
fn call_within(cap: u64, request: &IpcMessage, ipc_buf: *mut u64) -> Option<IpcMessage>
{
    loop
    {
        let left = call_time_left();
        // SAFETY: ipc_buf is the registered IPC buffer page.
        match unsafe { ipc::ipc_call_within(cap, request, ipc_buf, left) }
        {
            Err(e) if e == SyscallError::Interrupted as i64 =>
            {}
            Ok(reply) => return Some(reply),
            Err(_) => return None,
        }
    }
}

/// logd's flush barrier, through [`LOG_FLUSH`]
/// (`services/logd/docs/ipc-interface.md` § Flush barrier), each use bounded
/// by one deadline; `ipc::log_flush` holds the steps. Without the seed crashd
/// cannot ask logd anything: every mark is 0, its instance is taken to serve,
/// and the lines logd took count as written.
struct LogdFlush
{
    cap: u64,
    start: Instant,
    bound_ms: u32,
    ipc_buf: *mut u64,
}

impl LogdFlush
{
    fn until(deadline: Instant, ipc_buf: *mut u64) -> Self
    {
        let start = Instant::now();
        let left = deadline.saturating_duration_since(start);
        Self {
            cap: LOG_FLUSH.load(Ordering::Relaxed),
            start,
            bound_ms: u32::try_from(left.as_millis()).unwrap_or(u32::MAX),
            ipc_buf,
        }
    }

    fn elapsed_ms(&self) -> u64
    {
        millis(self.start.elapsed())
    }

    fn call(&self, request: &IpcMessage, timeout_ms: u32) -> Option<IpcMessage>
    {
        // SAFETY: ipc_buf is the registered IPC buffer page.
        unsafe { ipc::ipc_call_timeout(self.cap, request, self.ipc_buf, timeout_ms) }.ok()
    }

    /// A mark of the logd instance that serves (`ipc::log_flush::mark`).
    fn mark(&self) -> Option<u64>
    {
        if self.cap == 0
        {
            return Some(0);
        }
        ipc::log_flush::mark(
            self.bound_ms,
            || self.elapsed_ms(),
            |request, timeout| self.call(request, timeout),
            |ms| std::thread::sleep(Duration::from_millis(ms)),
        )
    }

    /// Whether the instance that gave `mark` serves
    /// (`ipc::log_flush::issuer_serves`).
    fn serves(&self, mark: u64) -> Option<bool>
    {
        if self.cap == 0
        {
            return Some(true);
        }
        ipc::log_flush::issuer_serves(mark, |request| {
            let timeout = ipc::log_flush::call_timeout(self.elapsed_ms(), self.bound_ms)?;
            self.call(request, timeout)
        })
    }

    /// Wait for logd to write the lines it took before the wait to the sinks
    /// that hold the log: whether it did.
    fn written(&self) -> bool
    {
        self.cap == 0
            || ipc::log_flush::wait(
                self.bound_ms,
                ipc::log_flush::Flush::Barrier,
                || self.elapsed_ms(),
                |request, timeout| self.call(request, timeout),
                |ms| std::thread::sleep(Duration::from_millis(ms)),
            )
            .flushed
    }
}

/// Wait, after the decline, for the end of the process whose fault it was,
/// before a line is logged that a dying logd could take. `badge` is the process
/// badge, whether the attach named it or the fault carries it, and tells the end
/// ([`await_teardown`]). When the attach failed and the fault carries a thread's
/// crash badge, which names no listed process, only the process being logd
/// matters: its end is that of the instance that gave `mark`, the block's
/// ([`await_end`]), and every other process costs the whole
/// [`TEARDOWN_BOUND`].
fn await_end_of(badge: u64, mark: Option<u64>, authority: u64, ipc_buf: *mut u64)
{
    if Badge::from_raw(badge).kind() == Kind::CLIENT
    {
        await_teardown(badge, authority, ipc_buf);
        return;
    }
    let mut log = OwnLog {
        start: Instant::now(),
        ipc_buf,
    };
    await_end(mark, millis(TEARDOWN_BOUND), &mut log);
}

/// Wait, for at most [`TEARDOWN_BOUND`], until procmgr no longer lists the
/// process `badge` names, asking every [`TEARDOWN_POLL`]. procmgr
/// unlists a process only once it has stopped the process's threads
/// (`services/procmgr/docs/ipc-interface.md` § Label 23: `LIST_PROCESSES`),
/// so once the process is unlisted no thread of it runs. Until then the
/// threads of the process other than the declined one go on: a fault of logd's own leaves its owner thread
/// answering log calls with lines that die unwritten with the instance
/// (`services/logd/docs/ipc-interface.md` § Lines lost by decision). After
/// the wait, a line crashd logs waits on the log endpoint until logd's next
/// instance takes it, since svcmgr's master-log source keeps a Receive right
/// on the endpoint (`services/crashd/docs/operation.md` § Per Fault), so the
/// block of the next fault, and the rest of this one when its report ran out,
/// reach the log whole.
fn await_teardown(badge: u64, authority: u64, ipc_buf: *mut u64)
{
    std::os::seraph::with_call_deadline(deadline_in(TEARDOWN_BOUND), || {
        while dump::process_name(badge, authority, ipc_buf).is_ok() && !expired()
        {
            std::thread::sleep(TEARDOWN_POLL);
        }
    });
}

/// The fault `msg` reports, and the cause the core records for it.
fn decode(msg: &IpcMessage) -> (Fault, Cause)
{
    if msg.word(0) == FAULT_KIND_VM
    {
        let fault = Fault::Vm {
            access: Access::from_flags(msg.word(2)),
            addr: msg.word(1),
            pager_reason: (msg.word_count() > FAULT_FORWARD_REASON_WORD)
                .then(|| msg.word(FAULT_FORWARD_REASON_WORD)),
        };
        (fault, Cause::Vm)
    }
    else
    {
        let code = msg.word(1);
        let fault = Fault::Exception {
            code,
            aux: msg.word(2),
        };
        (fault, Cause::Exception(code))
    }
}

/// Log how the dump for the report `id` ended, after the lines of its block
/// the log took within the report's bound and before those that follow the
/// decline; a process the policy does not name gets no line.
fn log_core(id: u64, outcome: &dump::Outcome)
{
    match outcome
    {
        dump::Outcome::Written { name, bytes, .. } =>
        {
            // log-lint: allow(hex-prefix) the id in its crash block's form (block-format.md)
            std::os::seraph::log!(
                notice: "core id={id:016x} written /data/machine/crash/{name} size={}",
                byte_size::ByteSize(*bytes)
            );
        }
        dump::Outcome::Failed(why) =>
        {
            // log-lint: allow(hex-prefix) the id in its crash block's form (block-format.md)
            std::os::seraph::log!(warn: "core id={id:016x} not written: {why}");
        }
        dump::Outcome::Cancelled =>
        {
            // log-lint: allow(hex-prefix) the id in its crash block's form (block-format.md)
            std::os::seraph::log!(warn: "core id={id:016x} not written: timed out");
        }
        dump::Outcome::NotNamed => (),
    }
}

/// What [`gather`] read of a faulting process.
struct Gathered
{
    /// The process badge the attach reply names; the fault's own badge when
    /// no attach succeeded.
    badge: u64,
    status: Status,
    thread: Thread,
    image: Option<Image>,
    /// Whether the attach reply carried `ATTACH_FLAG_NO_CORE`: the process
    /// is on the core path, and no core of it is written.
    no_core: bool,
    regs: Vec<u64>,
    code: Vec<u8>,
    frames: Vec<u64>,
}

/// Why [`attach`] returned no reply.
pub(crate) enum AttachFailed
{
    /// procmgr refused with this label, or the call failed (`None`).
    Refused(Option<u64>),
    /// The calling thread's call deadline passed first.
    Expired,
}

/// Send `ATTACH_PROCESS` for `badge` from thread `first`, with the time
/// left of the calling thread's call deadline as the call's timeout, so no
/// attach waits past the bound, and none is sent once it has passed. An
/// interrupted call is sent again; an attach is a read, which procmgr may
/// serve twice.
pub(crate) fn attach(
    badge: u64,
    first: u64,
    authority: u64,
    ipc_buf: *mut u64,
) -> Result<IpcMessage, AttachFailed>
{
    let request = IpcMessage::builder(procmgr_labels::ATTACH_PROCESS)
        .word(0, badge)
        .word(1, first)
        .build();
    let reply = loop
    {
        // SAFETY: ipc_buf is the registered IPC buffer page.
        match unsafe { ipc::ipc_call_within(authority, &request, ipc_buf, call_time_left()) }
        {
            Err(e) if e == SyscallError::Interrupted as i64 =>
            {}
            other => break other,
        }
    };
    match reply
    {
        Ok(r) if r.label == procmgr_errors::SUCCESS => Ok(r),
        Ok(r) =>
        {
            delete_caps(r.caps());
            Err(AttachFailed::Refused(Some(r.label)))
        }
        Err(e) if e == SyscallError::WouldBlock as i64 => Err(AttachFailed::Expired),
        Err(_) => Err(AttachFailed::Refused(None)),
    }
}

/// Attach to the process the fault's `badge` names and read its faulting
/// thread: the thread the badge names, which the reply's named-thread word
/// gives the index of (the main thread for a process badge, a registered
/// thread for its crash badge), with its registers and stack walk when it is
/// held at a fault at `ip`, and the bytes at `ip`
/// (services/crashd/docs/operation.md § Per Fault).
fn gather(badge: u64, ip: u64, authority: u64, ipc_buf: *mut u64) -> Gathered
{
    let mut out = Gathered {
        badge,
        status: Status::Unattached,
        thread: Thread::Unidentified,
        image: None,
        no_core: false,
        regs: Vec::new(),
        code: Vec::new(),
        frames: Vec::new(),
    };
    let reply = match attach(badge, 0, authority, ipc_buf)
    {
        Ok(r) => r,
        Err(AttachFailed::Expired) =>
        {
            out.status = Status::Timeout;
            return out;
        }
        Err(AttachFailed::Refused(_)) => return out,
    };
    out.status = Status::Complete;
    out.badge = reply.word(procmgr_labels::ATTACH_WORD_PROCESS_BADGE);
    out.image = Some(Image {
        load_bias: reply.word(1),
        text_start: reply.word(2),
        text_end: reply.word(3),
    });
    out.no_core =
        reply.word(procmgr_labels::ATTACH_WORD_FLAGS) & procmgr_labels::ATTACH_FLAG_NO_CORE != 0;
    let named = reply.word(procmgr_labels::ATTACH_WORD_NAMED_THREAD);
    let kind = if named == 0
    {
        Thread::Main
    }
    else
    {
        Thread::Spawned
    };
    let Some(&first) = reply.caps().first()
    else
    {
        return out;
    };
    // The named thread's cap: in this page, or first in the page that starts
    // at it.
    let in_page = usize::try_from(named)
        .ok()
        .and_then(|i| reply.caps().get(i).copied());
    let thread = match in_page
    {
        Some(thread) => Some(thread),
        None => match page_at_named(badge, named, authority, ipc_buf)
        {
            Ok(thread) => thread,
            Err(AttachFailed::Expired) =>
            {
                out.status = Status::Timeout;
                None
            }
            Err(AttachFailed::Refused(_)) => None,
        },
    };
    match thread
    {
        Some(thread) => read_thread(thread, ip, kind, authority, ipc_buf, &mut out),
        // The bytes at `ip` through any thread: the threads share the space.
        None => out.code = read_code(first, ip),
    }
    delete_caps(reply.caps());
    if let Some(thread) = thread.filter(|t| !reply.caps().contains(t))
    {
        let _ = syscall::cap_delete(thread);
    }
    out
}

/// Attaches a named thread's index is chased through, at most: its index
/// moves only when threads listed before it exit between two attaches.
const NAMED_PAGE_TRIES: usize = 3;

/// The cap of the thread `named` indexes, from an attach whose page starts
/// at it; `Ok(None)` when the thread is not listed, or still moves after
/// [`NAMED_PAGE_TRIES`] attaches. A fault-blocked thread is never swept out
/// of the list, so its index moves only down, when threads before it exit,
/// and each reply's named-thread word gives where it is then.
fn page_at_named(
    badge: u64,
    mut named: u64,
    authority: u64,
    ipc_buf: *mut u64,
) -> Result<Option<u64>, AttachFailed>
{
    for _ in 0..NAMED_PAGE_TRIES
    {
        if named == procmgr_labels::ATTACH_NO_THREAD
        {
            return Ok(None);
        }
        let reply = attach(badge, named, authority, ipc_buf)?;
        let now = reply.word(procmgr_labels::ATTACH_WORD_NAMED_THREAD);
        match reply.caps().split_first()
        {
            Some((&thread, rest)) if now == named =>
            {
                delete_caps(rest);
                return Ok(Some(thread));
            }
            _ => delete_caps(reply.caps()),
        }
        named = now;
    }
    Ok(None)
}

/// Read the general registers of the thread `cap` names into `file`; whether
/// it is held at a fault. A thread stopped by a hold or blocked in a syscall
/// reads too, its frame naming no fault.
fn held_at_fault(cap: u64, file: &mut [u8; arch::current::REGS_SIZE]) -> bool
{
    syscall::thread_read_regs(cap, 0, file).is_ok_and(|read| {
        read.held == syscall_abi::THREAD_REGS_FAULT && read.copied == file.len() as u64
    })
}

/// Read the faulting thread `thread`, of kind `kind`, of the process
/// `out.badge` names, into `out`: its registers and stack walk when it is
/// held at a fault at `ip`, which checks the thread its badge named (a thread that
/// never registered carries its spawner's badge), and the bytes at `ip` in
/// any case, through the address space every thread of the process shares.
/// A stack page memmgr evicted is made resident through the debug authority
/// `authority` for the walk ([`read_stack`]), under a bound of the fault's:
/// at most `ipc::PENDING_TRIES` pauses over the whole walk, each request
/// under the fault's call deadline, and none once it has passed.
fn read_thread(
    thread: u64,
    ip: u64,
    kind: Thread,
    authority: u64,
    ipc_buf: *mut u64,
    out: &mut Gathered,
)
{
    let mut file = [0u8; arch::current::REGS_SIZE];
    let faulted_at_ip =
        held_at_fault(thread, &mut file) && word_at(&file, arch::current::IP_OFFSET) == ip;
    out.code = read_code(thread, ip);
    if !faulted_at_ip
    {
        return;
    }
    out.thread = kind;
    out.regs = file
        .as_chunks::<8>()
        .0
        .iter()
        .map(|&word| u64::from_le_bytes(word))
        .collect();
    out.frames.push(ip);
    if let Some(image) = out.image
    {
        let process = out.badge;
        let mut bound = ipc::ResidentBound::new(&call_time_left);
        let stack = read_stack(word_at(&file, arch::current::SP_OFFSET), |at, part| {
            // SAFETY: ipc_buf is the registered IPC buffer page.
            unsafe {
                ipc::read_mem_resident_bounded(
                    authority, process, thread, at, part, ipc_buf, &mut bound,
                )
            }
            .is_ok()
        });
        out.frames.extend(crash_report::walk::scan(
            &stack,
            image.text_start,
            image.text_end,
            crash_report::MAX_FRAMES - 1,
        ));
    }
}

/// The bytes at `ip`, at most `MAX_CODE_BYTES`, stopping at the end of its
/// page when the next page is not present; empty when `ip`'s own page is
/// not.
fn read_code(thread: u64, ip: u64) -> Vec<u8>
{
    let mut buf = [0u8; crash_report::MAX_CODE_BYTES];
    if syscall::thread_read_mem(thread, ip, &mut buf).is_ok()
    {
        return buf.to_vec();
    }
    let to_page_end =
        usize::try_from(PAGE_SIZE.saturating_sub(ip % PAGE_SIZE)).unwrap_or(buf.len());
    let len = to_page_end.min(buf.len());
    if let Some(head) = buf.get_mut(..len)
        && syscall::thread_read_mem(thread, ip, head).is_ok()
    {
        return head.to_vec();
    }
    Vec::new()
}

/// The stack from `sp` (rounded down to a word) up, at most
/// [`STACK_SCAN_BYTES`], read a page at a time with `read`, stopping at the
/// first page it does not read: one not present, which procmgr could not
/// make resident within the fault's bound ([`ipc::read_mem_resident_bounded`]).
fn read_stack(sp: u64, mut read: impl FnMut(u64, &mut [u8]) -> bool) -> Vec<u8>
{
    let mut stack = Vec::new();
    let mut at = sp & !7;
    let end = at.saturating_add(STACK_SCAN_BYTES);
    let mut chunk = [0u8; MAX_THREAD_MEM_COPY];
    while at < end
    {
        let page_end = (at | (PAGE_SIZE - 1)).saturating_add(1);
        // At most one page: a page's bytes fit `chunk` and a `usize`.
        let span = page_end.min(end).saturating_sub(at);
        let Ok(len) = usize::try_from(span)
        else
        {
            break;
        };
        let Some(part) = chunk.get_mut(..len)
        else
        {
            break;
        };
        if !read(at, part)
        {
            break;
        }
        stack.extend_from_slice(part);
        at = at.saturating_add(span);
    }
    stack
}

/// The register-file word at byte `offset`.
fn word_at(file: &[u8], offset: usize) -> u64
{
    offset
        .checked_add(8)
        .and_then(|end| file.get(offset..end))
        .map_or(0, le_word)
}

/// A little-endian word from 8 bytes.
fn le_word(bytes: &[u8]) -> u64
{
    let mut word = [0u8; 8];
    word.copy_from_slice(bytes);
    u64::from_le_bytes(word)
}

/// Delete each nonzero cap of `caps`.
pub(crate) fn delete_caps(caps: &[u64])
{
    for &cap in caps
    {
        if cap != 0
        {
            let _ = syscall::cap_delete(cap);
        }
    }
}

/// A fresh report id from the kernel's entropy; a time-derived one when the
/// draw fails, which still tells two blocks of one boot apart.
fn report_id() -> u64
{
    let mut bytes = [0u8; 8];
    if syscall::getrandom(&mut bytes).is_ok()
    {
        u64::from_le_bytes(bytes)
    }
    else
    {
        now_ms().rotate_left(32) ^ 0x5eed
    }
}

/// Milliseconds since the first call.
fn now_ms() -> u64
{
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    let start = START.get_or_init(Instant::now);
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}
