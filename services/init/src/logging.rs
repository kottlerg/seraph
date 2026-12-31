// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/init/src/logging.rs

//! Logging subsystem for init — the system's *interim* log mediator.
//!
//! Init owns the master log endpoint at boot and runs a dedicated thread
//! ("init-logd") that drains it until the svcmgr-launched real-logd takes it
//! over; init-logd's console role is specified in `docs/console-model.md`
//! (item 3) and the takeover in `services/logd/docs/handover-protocol.md`.
//!
//! Three halves:
//!
//! * **Sender side (init's own log line emission):** early boot writes
//!   directly to the serial port; once the log thread is up, init's main
//!   thread switches to the same `STREAM_BYTES` IPC path that std-built
//!   services use, through the `log` crate and so within its bounds
//!   (`shared/log/README.md` § Bounds), with a badged SEND cap carrying
//!   badge `LOG_BADGE_INIT` so the receiver attributes init's lines correctly.
//!
//! * **Receiver side (`log_receive_loop`):** the dedicated log thread
//!   takes every message sent to the master log endpoint. Each
//!   `STREAM_BYTES` message carries a badge (delivered by the kernel
//!   from the badged SEND cap they hold) and a length-prefixed payload.
//!   The thread serves only what the request gate admits
//!   (`ipc::init_log::TABLE`). It maintains a per-badge line buffer; on `\n` it emits
//!   `[sec.usfrac] LEVEL  [name] <line>\r\n` (`logd_codec::prefix`) to the
//!   serial port AND records the line in a bounded
//!   history for handover to real-logd ([`HISTORY`]). A `STREAM_RECORD` message is
//!   one complete record: the thread renders it as one line
//!   (`logd_codec::record`) and records it there too, leaving the
//!   sender's partial text line as it was. What one message and one sender
//!   write to the serial port is bounded (`init_sender_table::console`).
//!
//! * **Kernel log (`KernelReader`):** the log thread is the kernel log's
//!   first reader. A notification the kernel signals when it appends a line is
//!   the third member of the wait set the thread waits on. The thread writes
//!   each kernel line to the serial port as a `[kernel]` line among the
//!   senders' lines, and records it in the history under
//!   `LOG_BADGE_KERNEL` (`docs/console-model.md` item 3). It stops reading
//!   at the handover's first pull and leaves the rest to real-logd.
//!
//! * **Handover (`HANDOVER_PULL` + `HANDOVER_RELEASE`):** the receiver
//!   serves real-logd's drain of the badge table and history on an
//!   endpoint of its own, so no pull waits behind the senders, and
//!   exits on the release, as `services/logd/docs/handover-protocol.md`
//!   § Call shape and § Termination specify; the wire contract is
//!   `logd_codec::handover` (`services/logd/codec`).

use core::sync::atomic::{AtomicU64, Ordering};

use crate::PAGE_SIZE;
use crate::arch;
use crate::bootstrap::BootArena;
use init_protocol::InitInfo;
use init_sender_table::console::{Head, write_line};
use init_sender_table::{Registration, SenderSlot, SenderTable};

use ipc::gate::gate;
use ipc::init_log::HandoverOp;
use ipc::log_labels::{LogOp, StreamOp};
use ipc::log_record::{RECORD_MAX_BYTES, Record};
use ipc::serve::Reply;
use ipc::stream_labels::{
    LEVEL_CRITICAL, LEVEL_EMERGENCY, LEVEL_INFO, LEVEL_WARN, NAME_REFUSED, RECORD_ACCEPTED,
    RECORD_REJECTED, WINDOW_FULL, age_of, length_of, level_of,
};
use logd_codec::LINE_BUF_SIZE;
use logd_codec::handover::{self, NameResend};
use logd_codec::history::{BootHistory, ENTRY_MAX_BYTES, EntryKind};
use logd_codec::kernel::{Accept, Cursor, KERNEL_NAME, KernelLine};

// ── Constants ────────────────────────────────────────────────────────────────
//
// init's log-thread VAs sit one page above its main IPC buffer to keep
// the two adjacent for human readability of address dumps; both live in
// init's private no_std VA space (init does not use the std page-
// reservation allocator).

/// init log-thread IPC buffer (one page above the main IPC buffer).
const LOG_THREAD_IPC_BUF_VA: u64 = init_protocol::INIT_IPC_BUFFER_VA + crate::PAGE_SIZE;

/// init log-thread stack base.
///
/// The `process_abi::STACK_GUARD_PAGES` pages below it are its guard: init
/// maps nothing there, so a frame that overflows the stack faults
/// (docs/build-system.md § Custom Targets gives the span the guard covers).
const LOG_THREAD_STACK_VA: u64 = 0x0000_0000_D000_0000;

/// Lowest page of the log-thread stack's guard.
const LOG_THREAD_GUARD_VA: u64 =
    LOG_THREAD_STACK_VA - process_abi::STACK_GUARD_PAGES as u64 * crate::PAGE_SIZE;

// The guard lies above every other fixed VA of init's private plan, the
// highest of which below the stack is the log-thread IPC buffer page.
const _: () = assert!(LOG_THREAD_IPC_BUF_VA + crate::PAGE_SIZE <= LOG_THREAD_GUARD_VA);

/// Number of stack pages for the log thread (16 KiB). It bounds no log
/// capacity: [`SENDERS`] and [`HISTORY`] live in BSS, not on this stack.
pub(crate) const LOG_THREAD_STACK_PAGES: u64 = 4;

/// Maximum number of distinct sender badges the log receiver tracks at once.
/// Every process that logs before real-logd takes over the endpoint holds a
/// slot (33 in the largest boot measured, svctest's with its fixtures at one
/// CPU), and each registers its name once, so a table smaller than that count
/// evicts named senders, which then log as `[?]` for the rest of the boot.
/// About twice the measured peak leaves room for new boot-time services.
const MAX_SENDERS: usize = 72;

/// Bytes of init-logd's captured history, in which entries are packed by
/// length (`logd_codec::history`). The largest boot measured, svctest's with
/// its fixtures at one CPU, logs about 17 KB before the takeover, headers
/// included and its flooding fixture's lines apart, its largest sender 3.5 KB.
/// The rest is room for a crash report of the most lines
/// (`crash_report::MAX_LINES`) and for the lines a sender that floods the
/// history holds beside them, about as many bytes as the largest other sender.
/// A full history drops the oldest entries of the sender holding the most
/// bytes, so no sender's volume costs another its boot lines, and never drops
/// a sender or a live line.
const HISTORY_BYTES: usize = 32 * 1024;

/// Rows of the history's holder table: one for each sender the receiver
/// tracks, the kernel's, and the one any sender past them shares.
const HISTORY_HOLDERS: usize = MAX_SENDERS + 2;

/// init-logd's captured history.
type History = BootHistory<HISTORY_BYTES, HISTORY_HOLDERS>;

// ── Mutable state (sender side, main-thread bound) ──────────────────────────

/// IPC buffer pointer for the main thread (set after IPC buffer is mapped).
static mut MAIN_IPC_BUF: *mut u64 = core::ptr::null_mut();

// ── Public interface ─────────────────────────────────────────────────────────

/// The name init's own lines carry: the name it registers with init-logd,
/// and the one its lines written straight to the UART show.
pub(crate) const INIT_NAME: &[u8] = b"init";

/// Log `text` as one line at `level`, an `ipc::stream_labels::LEVEL_*`
/// severity (services/logd/docs/ipc-interface.md § Levels). Uses direct
/// serial before the log thread is running, then the IPC path through the
/// log thread; both show the line as `[sec.usfrac] LEVEL  [init] text`.
pub fn log(level: u64, text: &str)
{
    log_parts(level, &[text.as_bytes()]);
}

/// [`log`] of the line `args` formats, cut at `LINE_BUF_SIZE` bytes.
pub fn log_fmt(level: u64, args: core::fmt::Arguments<'_>)
{
    let mut text = logd_codec::BoundedStr::<LINE_BUF_SIZE>::new();
    // `BoundedStr` cuts rather than fails, so the write cannot fail.
    let _ = core::fmt::Write::write_fmt(&mut text, args);
    log(level, text.as_str());
}

/// [`log`] of one line made of `parts`, which need not be UTF-8 (a line of a
/// boot module's text among them) and hold no newline.
pub fn log_parts(level: u64, parts: &[&[u8]])
{
    // SAFETY: MAIN_IPC_BUF is written once, by this thread, the main one,
    // before any IPC log call.
    let ipc_buf = unsafe { MAIN_IPC_BUF };
    let cap = ::log::ensure_badged_cap(ipc_buf);

    if cap != 0 && !ipc_buf.is_null()
    {
        // The newline ends the line, so the receiver flushes it.
        for part in parts.iter().copied().chain([&b"\n"[..]])
        {
            // SAFETY: ipc_buf is the main thread's registered IPC buffer page
            // (`set_ipc_logging`), and only that thread logs here.
            unsafe { ::log::write_bytes(cap, ipc_buf, level, part) };
        }
    }
    else
    {
        serial_line(level, parts);
    }
}

/// Switch the main thread from direct serial to IPC-based logging, and
/// register [`INIT_NAME`] for its lines.
///
/// Must be called exactly once after the log thread has started. `cap` must
/// be a badged SEND cap on the log endpoint with the badge identifying the
/// sender (badge `1` — init's self-identity — for init's own diagnostics),
/// and `ipc_buf` the main thread's registered IPC buffer page. From here the
/// main thread's log calls are the `log` crate's, so none waits longer than
/// its bounds, whoever serves the endpoint, and none leaves a capability of a
/// reply behind.
pub fn set_ipc_logging(cap: u64, ipc_buf: *mut u64)
{
    ::log::install_badged_cap(cap);
    // SAFETY: the main thread, this one, is the only thread that names it.
    unsafe {
        MAIN_IPC_BUF = ipc_buf;
    }
    // SAFETY: the caller's `ipc_buf` is this thread's registered IPC buffer.
    unsafe { ::log::register_name(cap, ipc_buf, INIT_NAME) };
}

/// Send each later line of the main thread once. Called before
/// `HANDOVER_COMPLETE`, on which svcmgr starts real-logd: from then on the
/// endpoint's server is one that init does not wait for, since procmgr reaps
/// init only once the main thread has exited.
pub fn set_no_wait()
{
    ::log::set_no_wait();
}

// ── Serial output ────────────────────────────────────────────────────────────

/// Direct serial output of one line of init's main thread before init-logd
/// is up: the prefix init-logd gives init's lines (`logd_codec::prefix::write`,
/// stamped now, under [`INIT_NAME`]), then `parts` and `\r\n`; see
/// `docs/console-model.md` § Ownership across the boot lifecycle.
fn serial_line(level: u64, parts: &[&[u8]])
{
    let us = syscall::system_info(syscall_abi::SystemInfoType::ElapsedUs as u64).unwrap_or(0);
    logd_codec::prefix::write(us, level, INIT_NAME, 1, arch::current::serial_write_byte);
    for &b in parts.iter().copied().flatten()
    {
        if b == b'\n'
        {
            arch::current::serial_write_byte(b'\r');
        }
        arch::current::serial_write_byte(b);
    }
    arch::current::serial_write_byte(b'\r');
    arch::current::serial_write_byte(b'\n');
}

// ── Log thread ───────────────────────────────────────────────────────────────

/// Members of the log thread's wait set: the master log endpoint, the
/// handover endpoint and the kernel log's notification.
pub(crate) const LOG_WAIT_MEMBERS: u32 = 3;

/// What the log thread serves: the two endpoints, and the wait set both are
/// members of. Every capability is init's own.
pub struct LogEndpoints
{
    /// The master log endpoint, which every sender's SEND is on and real-logd
    /// receives on after init-logd.
    pub log: u64,
    /// The handover endpoint, on which init-logd alone receives and real-logd
    /// drains and releases it.
    pub handover: u64,
    /// The wait set.
    wait_set: u64,
}

/// Create what the log thread serves, from init's arena
/// (`bootstrap::init_retype_reserve_pages`). A failure ends the boot, as the
/// failure of any of init's endpoints does: with one thread, init-logd could
/// serve only one of the endpoints without the wait set, and so either no
/// sender or no handover.
pub fn create_endpoints() -> LogEndpoints
{
    fn made(what: &str, result: Result<u64, i64>) -> u64
    {
        result.unwrap_or_else(|_| {
            log_fmt(
                LEVEL_EMERGENCY,
                format_args!("FATAL: cannot create the {what}"),
            );
            syscall::thread_exit()
        })
    }
    let slab = crate::endpoint_slab();
    let log_ep = made("log endpoint", syscall::cap_create_endpoint(slab));
    let handover = made("log handover endpoint", syscall::cap_create_endpoint(slab));
    let wait_set = made(
        "log wait set",
        syscall::wait_set_create(slab, LOG_WAIT_MEMBERS).and_then(|ws| {
            syscall::wait_set_add(ws, log_ep, WS_LOG_EP)?;
            syscall::wait_set_add(ws, handover, WS_HANDOVER_EP)?;
            Ok(ws)
        }),
    );
    LogEndpoints {
        log: log_ep,
        handover,
        wait_set,
    }
}

/// The capabilities of [`LogEndpoints`] the log thread runs on, stored by
/// [`spawn_log_thread`] before the thread starts.
static LOG_EP: AtomicU64 = AtomicU64::new(0);
/// See [`LOG_EP`].
static HANDOVER_EP: AtomicU64 = AtomicU64::new(0);
/// See [`LOG_EP`].
static LOG_WAIT_SET: AtomicU64 = AtomicU64::new(0);

/// End the log thread's service as it exits, whatever ends it: no endpoint is
/// a member of its wait set any more, so real-logd can add the log endpoint to
/// its own, and every SEND on the handover endpoint, svcmgr's source among
/// them, is revoked. A logd started from here on is given none, and a call on
/// one it already holds fails at once instead of waiting for init's reap.
fn close_endpoints()
{
    let ws = LOG_WAIT_SET.swap(0, Ordering::Relaxed);
    let handover = HANDOVER_EP.swap(0, Ordering::Relaxed);
    if ws == 0
    {
        return;
    }
    let _ = syscall::wait_set_remove(ws, LOG_EP.load(Ordering::Relaxed));
    let _ = syscall::wait_set_remove(ws, handover);
    let _ = syscall::cap_delete(ws);
    let _ = syscall::cap_revoke_all(handover);
    let _ = syscall::cap_delete(handover);
}

/// Spawn a dedicated log-receiving thread so the main thread can continue
/// bootstrap orchestration (making IPC calls to vfsd etc.) without blocking
/// service log output.
///
/// Returns the init-logd Thread cap slot so the main thread can include it
/// in the post-Phase-3 reap-handoff (`procmgr.REGISTER_INIT_TEARDOWN`).
/// The cap survives init-logd's `sys_thread_exit` — the kernel marks the
/// TCB Exited but does not reclaim it until `cap_delete` drops the cap's
/// last reference.
///
/// `kernel_log_cap` is init's root `KernelLog` capability, 0 when init holds
/// none; the thread reads the kernel log through it (`KernelReader`).
///
/// # Safety
/// Called at most once, on init's main thread: it maps the log thread's stack
/// and IPC page at the fixed `LOG_THREAD_STACK_VA` and `LOG_THREAD_IPC_BUF_VA`
/// in init's own address space and starts the thread on them, so a second
/// call would remap a running thread's memory.
pub unsafe fn spawn_log_thread(
    info: &InitInfo,
    arena: &mut BootArena,
    endpoints: &LogEndpoints,
    ioport_cap: u64,
    kernel_log_cap: u64,
) -> u64
{
    KERNEL_LOG_CAP.store(kernel_log_cap, Ordering::Relaxed);
    LOG_EP.store(endpoints.log, Ordering::Relaxed);
    HANDOVER_EP.store(endpoints.handover, Ordering::Relaxed);
    LOG_WAIT_SET.store(endpoints.wait_set, Ordering::Relaxed);

    // Offset-map the log thread's stack pages from init's arena into init's
    // address space, writable (W^X: not executable). `place_page` maps the
    // full-rights arena cap directly with explicit protection, so no per-page
    // derived child cap is needed.
    for i in 0..LOG_THREAD_STACK_PAGES
    {
        // SAFETY: the log-thread stack pages are fixed VAs of init's private
        // plan (below the kernel-chosen windows of `process-layout`), which
        // only this once-only call maps.
        let placed = unsafe {
            arena.place_page(
                info.aspace_cap,
                // `i` is below `LOG_THREAD_STACK_PAGES`, so the page VA stays in the stack span.
                LOG_THREAD_STACK_VA.saturating_add(i.saturating_mul(PAGE_SIZE)),
                syscall::MAP_WRITABLE,
                |_| {},
            )
        };
        if placed.is_none()
        {
            log(LEVEL_EMERGENCY, "FATAL: cannot place log thread stack");
            syscall::thread_exit();
        }
    }

    // Offset-map the log thread's IPC buffer (zeroed by `place_page`).
    // SAFETY: LOG_THREAD_IPC_BUF_VA is a fixed page of init's private plan,
    // which only this once-only call maps.
    let placed = unsafe {
        arena.place_page(
            info.aspace_cap,
            LOG_THREAD_IPC_BUF_VA,
            syscall::MAP_WRITABLE,
            |_| {},
        )
    };
    if placed.is_none()
    {
        log(LEVEL_EMERGENCY, "FATAL: cannot place log thread IPC buffer");
        syscall::thread_exit();
    }

    // Create the log thread by retyping from the arena front, bound to init's
    // own address space and CSpace. The retype holds an ancestor reference on
    // the arena's MemoryObject, pinning it for the thread's life. Placed at
    // the init-logd level via init's root SchedControl, with the page placed
    // above as its IPC buffer.
    let Ok(thread_cap) = syscall::cap_create_thread(
        arena.cap,
        info.aspace_cap,
        info.cspace_cap,
        info.sched_control_cap,
        ipc::sched_policy::INIT_LOGD_PRIORITY,
        LOG_THREAD_IPC_BUF_VA,
    )
    else
    {
        log(LEVEL_EMERGENCY, "FATAL: cannot create log thread");
        syscall::thread_exit();
    };

    // Bind I/O ports to the log thread so it can write to the serial port.
    // On x86-64, I/O port access is per-thread via the TSS IOPB.
    // A log thread without the binding writes no serial, so serial output
    // stops for both threads rather than faulting the log thread.
    if ioport_cap != 0 && syscall::ioport_bind(thread_cap, ioport_cap).is_err()
    {
        log(LEVEL_CRITICAL, "log thread: ioport_bind failed");
        arch::current::serial_unbound();
    }

    let stack_top = LOG_THREAD_STACK_VA + LOG_THREAD_STACK_PAGES * PAGE_SIZE;

    // The thread's argument word is unused: it reads the statics stored above.
    let arg = 0;

    // SAFETY: `log_thread_entry` is an `extern "C" fn(u64) -> !`; `stack_top`
    // tops the stack pages placed above for this thread alone, which nothing
    // else uses for the thread's life; no TLS block is set. No Rust object
    // lives in its IPC buffer page, which the thread reaches only through the
    // raw `ipc_buf` pointer of its entry.
    let configured = unsafe {
        syscall::thread_configure(
            thread_cap,
            log_thread_entry as *const () as u64,
            stack_top,
            arg,
        )
    };
    if configured.is_err()
    {
        log(LEVEL_EMERGENCY, "FATAL: cannot configure log thread");
        syscall::thread_exit();
    }
    if crate::start_thread(thread_cap).is_err()
    {
        log(LEVEL_EMERGENCY, "FATAL: cannot start log thread");
        syscall::thread_exit();
    }
    thread_cap
}

/// Entry point for the log thread: the log receive loop. Never returns.
///
/// Called via `thread_configure`; its argument is unused.
extern "C" fn log_thread_entry(_arg: u64) -> !
{
    // LOG_THREAD_IPC_BUF_VA is the IPC buffer `spawn_log_thread` created this
    // thread with, page-aligned.
    let ipc_buf = LOG_THREAD_IPC_BUF_VA as *mut u64;

    log_receive_loop(ipc_buf);
}

// ── Log receive loop ─────────────────────────────────────────────────────────

/// Per-sender state, keyed by the kernel-delivered badge: the display name
/// registered via `STREAM_REGISTER_NAME` and the bytes accumulated since the
/// last newline. Too large for the log thread's 16 KiB stack (about 39 KiB
/// at [`MAX_SENDERS`], its name counts among them), so it sits in init's BSS
/// like [`HISTORY`]. The log thread is its only user; `log_receive_loop` takes
/// the one reference to it.
static mut SENDERS: SenderTable<MAX_SENDERS> = SenderTable::new();

/// Captured history: the completed log lines, the records `take_stream`
/// records and the kernel's lines, for handover to real-logd. When it is
/// full, the sender holding the most of it loses its oldest entries
/// (`logd_codec::history::BootHistory`). Too large for the log thread's 16 KiB
/// stack, so it sits in init's BSS like [`SENDERS`]. The log thread is its
/// only user; `log_receive_loop` takes the one reference to it.
static mut HISTORY: History = History::new();

/// How long, in milliseconds, init-logd waits for real-logd's next handover
/// call before it serves the senders again (`log_receive_loop`). real-logd
/// makes its next call as soon as it has stored the last one's reply, so the
/// wait runs out only when real-logd died in the drain or waits, in it, on a
/// service that waits on its own log call; serving the senders ends that wait.
const HANDOVER_HOLD_MS: u64 = 500;

const _: () = assert!(HANDOVER_HOLD_MS < handover::HANDOVER_CALL_TIMEOUT_MS as u64);

/// Microseconds since boot.
fn now_us() -> u64
{
    // Source: `SYS_SYSTEM_INFO(ElapsedUs)` — kernel handler returns
    // `unwrap_or(0)` and never errors.
    syscall::system_info(syscall_abi::SystemInfoType::ElapsedUs as u64).unwrap_or(0)
}

/// When the message labelled `label`, taken at `now_us`, was emitted, in
/// microseconds since boot, the time its line or record is stamped with: now,
/// less the age its sender gave it (`ipc::stream_labels::age_of`), which a
/// message sent from a queue carries (shared/log's `MessageQueue`) and any
/// other carries as 0.
fn emitted_at(label: u64, now_us: u64) -> u64
{
    now_us.saturating_sub(age_of(label))
}

/// `RecvGuard` diagnostic hook. Init's serial sink is direct, so emit
/// synthetic logd lines; the error code is dropped (the kernel's recv
/// diagnostic carries the cause).
fn recv_diag(stage: ipc::recv_guard::RecvFailureStage, _err: i64)
{
    match stage
    {
        ipc::recv_guard::RecvFailureStage::First =>
        {
            flush_synthetic_logd_line(b"log recv loop failing; backing off");
        }
        ipc::recv_guard::RecvFailureStage::Fatal =>
        {
            flush_synthetic_logd_line(b"log recv loop wedged; exiting");
            close_endpoints();
        }
    }
}

/// Serve the log and handover endpoints until real-logd's acknowledged
/// `HANDOVER_RELEASE`, then exit the thread.
///
/// On the log endpoint, byte-stream messages from services are written to the
/// serial port, each line prefixed with the sender's `[name]` (extracted from
/// the per-message kernel-delivered badge). The request gate decides each
/// message first (`ipc::init_log::TABLE`), and one it refuses is answered its
/// refusal, so only a sender real-logd serves gets a slot. The handover
/// endpoint (`ipc::init_log::HANDOVER_TABLE`) serves real-logd's
/// `HANDOVER_PULL` data drain and its terminal `HANDOVER_RELEASE`.
///
/// The loop tries the handover endpoint before each wait on the set, whose
/// turns alone would let the log endpoint and the kernel's log go before a call
/// that arrives in a turn of either. So real-logd's first pull waits for at most
/// the turn in hand, one sender's message or one kernel log read, however many
/// senders wait. From each pull the loop receives on the handover endpoint alone
/// until the release or [`HANDOVER_HOLD_MS`] with no call, so no later one waits
/// for a sender at all.
///
/// Every reply goes through one slot, which sends alone, at the loop's top
/// before the wait (`Reply::in_wait_set`). The acknowledged release is sent
/// alone before the exit (`Reply::send_last`), and nothing is written to the
/// UART after it.
#[expect(
    clippy::large_stack_frames,
    reason = "the received `recv` and the `reply` (`IpcMessage`s, 568 B each) and the copies of \
              them the calls make; on the log thread's 16 KiB stack"
)]
fn log_receive_loop(ipc_buf_raw: *mut u64) -> !
{
    let log_ep = LOG_EP.load(Ordering::Relaxed);
    let handover_ep = HANDOVER_EP.load(Ordering::Relaxed);
    let ws = LOG_WAIT_SET.load(Ordering::Relaxed);
    // SAFETY: the log thread runs this loop once and never returns from it,
    // and nothing else names SENDERS, so this is the only reference to it.
    let senders = unsafe { &mut *core::ptr::addr_of_mut!(SENDERS) };
    // SAFETY: as for SENDERS: nothing else names HISTORY.
    let history = unsafe { &mut *core::ptr::addr_of_mut!(HISTORY) };
    let mut drain = HandoverDrain::new();
    // Set at real-logd's first pull or release: from then on it may hold its
    // sinks and persistent store open, and a flush is deferred to it
    // (`handover::unserved_reply`).
    let mut drain_begun = false;
    // Whether the next receive is on the handover endpoint alone.
    let mut holding = false;
    let mut kernel = KernelReader::start(ws);
    kernel.drain(history);

    let mut reply = Reply::in_wait_set();
    let mut guard = ipc::recv_guard::RecvGuard::new(recv_diag);
    loop
    {
        // SAFETY: ipc_buf_raw is the log thread's registered IPC buffer page.
        unsafe { reply.flush(log_ep, ipc_buf_raw) };
        let wait = if holding
        {
            HANDOVER_HOLD_MS
        }
        else
        {
            syscall::WAIT_TRY_ONCE
        };
        holding = false;
        // SAFETY: ipc_buf_raw is the log thread's registered IPC buffer page.
        let mut received = unsafe { ipc::ipc_recv_timeout(handover_ep, ipc_buf_raw, wait) };
        let mut from_logd = true;
        if received.is_err()
        {
            // No call waits there, or its receive failed: a call that still
            // waits has its turn in the set, whose receive tells the guard.
            let ready = syscall::wait_set_wait(ws);
            if ready == Ok(WS_KERNEL_LOG)
            {
                // No receive, so it says nothing to the guard.
                kernel.wake(history);
                continue;
            }
            from_logd = ready == Ok(WS_HANDOVER_EP);
            let ep = if from_logd { handover_ep } else { log_ep };
            // A set that names an endpoint has a caller waiting on it, unless
            // the caller has gone since, so this receive takes it at once.
            received = ready.and_then(|_| {
                // SAFETY: ipc_buf_raw is the log thread's registered IPC
                // buffer page.
                unsafe { ipc::ipc_recv_timeout(ep, ipc_buf_raw, syscall::WAIT_TRY_ONCE) }
            });
        }
        let recv = match received
        {
            Ok(recv) => recv,
            Err(e) if e == syscall_abi::SyscallError::WouldBlock as i64 => continue,
            Err(e) =>
            {
                guard.on_failure(e);
                continue;
            }
        };
        guard.on_success();

        if from_logd
        {
            match gate(&ipc::init_log::HANDOVER_TABLE, &recv)
            {
                Ok(request) =>
                {
                    drain_begun = true;
                    // Real-logd reads the kernel log from here on: what this
                    // thread has written of it is in the history the drain
                    // sends, and a release with no pull before it (a pull the
                    // kernel dropped) hands it over too.
                    kernel.stop(ws);
                    let state = (&mut drain, &mut *senders, &mut *history);
                    if serve_handover(request.op(), state, &mut reply)
                    {
                        // SAFETY: ipc_buf_raw is the log thread's registered
                        // IPC buffer page.
                        unsafe { reply.send_last(|_| 0, ipc_buf_raw) };
                        close_endpoints();
                        arch::current::serial_release();
                        syscall::thread_exit();
                    }
                    holding = true;
                }
                Err(refused) => reply.set(refused.reply()),
            }
        }
        else
        {
            match gate(&ipc::init_log::TABLE, &recv)
            {
                Ok(request) => match request.op()
                {
                    LogOp::Stream(op) =>
                    {
                        take_stream(op, (&mut *senders, history), &mut drain, &recv, &mut reply);
                    }
                    op @ (LogOp::Read(_)
                    | LogOp::SinkList
                    | LogOp::SinkSet
                    | LogOp::Flush
                    | LogOp::CrashOrigin
                    | LogOp::Minter(_)) =>
                    {
                        // A label only real-logd serves: the answer its
                        // protocol reads as no logd serving it yet, or that
                        // holds of init-logd.
                        reply.set(handover::unserved_reply(drain_begun, op, &recv));
                    }
                },
                Err(refused) => reply.set(refused.reply()),
            }
        }
        delete_moved_caps(&recv);
    }
}

/// Take an admitted stream message at the time it arrived, and set the reply
/// to answer it with: the lines and names go to the sender's slot, which the
/// message's badge names. A line message of a sender past its console budget
/// is refused `WINDOW_FULL`, nothing of it taken, with the milliseconds after
/// which to send it again, as real-logd refuses one past its window.
fn take_stream(
    op: StreamOp,
    (senders, history): (&mut SenderTable<MAX_SENDERS>, &mut History),
    drain: &mut HandoverDrain,
    recv: &ipc::IpcMessage,
    reply: &mut Reply,
)
{
    let out = &mut arch::current::serial_write_byte;
    let (badge, now) = (recv.badge, now_us());
    let bytes = recv.data_bytes();
    let len = length_of(recv.label);
    let at = (level_of(recv.label), emitted_at(recv.label, now), now);
    if op == StreamOp::RegisterName
    {
        let name = bytes.get(..len.min(bytes.len())).unwrap_or_default();
        let status = match senders.register_name(badge, name)
        {
            Registration::Named(idx) =>
            {
                senders.announce(idx, now, out);
                drain.name_resend.note_name_change(idx);
                0
            }
            Registration::Unchanged => 0,
            Registration::Refused => NAME_REFUSED,
        };
        reply.set_status(status);
        return;
    }
    if let Some(hint) = senders.window_full(badge, now)
    {
        reply.set(
            ipc::IpcMessage::builder(WINDOW_FULL)
                .word(0, u64::from(hint))
                .build(),
        );
        return;
    }
    let new_name = if op == StreamOp::Record
    {
        // A payload longer than a record or than the message, or one that is
        // no record, is neither written nor recorded.
        let payload = bytes.get(..len).filter(|_| len <= RECORD_MAX_BYTES);
        let Some(record) = payload.and_then(|payload| Record::decode(payload).ok())
        else
        {
            reply.set_status(RECORD_REJECTED);
            return;
        };
        history.push_record(badge, at.1, at.0, record.payload());
        reply.set_status(RECORD_ACCEPTED);
        senders.take_record(badge, &record, at, out)
    }
    else
    {
        let text = bytes.get(..len.min(bytes.len())).unwrap_or_default();
        let record = |slot: &SenderSlot| {
            history.push(slot.badge(), at.1, slot.level(), slot.line());
        };
        reply.set_status(0);
        senders.take_bytes(badge, text, at, record, out)
    };
    if let Some(idx) = new_name
    {
        drain.name_resend.note_name_change(idx);
    }
}

/// Serve one of real-logd's two handover calls, setting the reply. Returns
/// whether it is the acknowledged release, on which the thread exits: the
/// sole trigger, independent of the data drain's progress
/// ([`release_status`]).
fn serve_handover(
    op: HandoverOp,
    (drain, senders, history): (
        &mut HandoverDrain,
        &mut SenderTable<MAX_SENDERS>,
        &mut History,
    ),
    reply: &mut Reply,
) -> bool
{
    match op
    {
        HandoverOp::Pull =>
        {
            reply.set(drain.next_chunk(senders, history));
            false
        }
        HandoverOp::Release =>
        {
            let status = release_status(drain, senders, history);
            reply.set_status(status);
            status == handover::RELEASE_ACK
        }
    }
}

/// The status to answer real-logd's `HANDOVER_RELEASE` with. A name that
/// changed after its slot was sent, or a history entry the drain has not sent
/// (a line taken after the last `DONE`), defers the release (a bounded number
/// of times): real-logd pulls again and the drain sends it. Otherwise the
/// release is acknowledged, and init-logd's last line goes out first:
/// real-logd writes its held self-log lines once acked
/// (`services/logd/docs/handover-protocol.md` § Startup ordering), and a line
/// of each written at once would interleave on the UART. An ack the bound
/// forces with entries unsent is counted in a line before the last, and so are
/// the lines left off the console that no line has counted yet.
fn release_status(
    drain: &mut HandoverDrain,
    senders: &SenderTable<MAX_SENDERS>,
    history: &History,
) -> u64
{
    let unsent = history.unsent();
    let status = drain.name_resend.release_status(unsent);
    if status == handover::RELEASE_ACK
    {
        if unsent != 0
        {
            write_init_logd_line(
                LEVEL_WARN,
                handover::unsent_text(unsent).as_str().as_bytes(),
            );
        }
        let left_out = senders.left_out();
        if left_out != 0
        {
            let mut text = logd_codec::BoundedStr::<LINE_BUF_SIZE>::new();
            let _ = core::fmt::Write::write_fmt(
                &mut text,
                format_args!("{left_out} more lines left off the console, past its bounds"),
            );
            write_init_logd_line(LEVEL_WARN, text.as_str().as_bytes());
        }
        flush_synthetic_logd_line(b"handover complete; init-logd thread exiting");
    }
    status
}

/// Delete every capability `recv` moved into init's `CSpace`. init-logd keeps
/// none, a `LOG_SUBSCRIBE`'s signal among them, so no sender fills init's
/// `CSpace` and with it the receive reserve the log loop receives into.
fn delete_moved_caps(recv: &ipc::IpcMessage)
{
    for &cap in recv.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
}

// ── Kernel log reader ────────────────────────────────────────────────────────

/// init's root `KernelLog` capability, stored by [`spawn_log_thread`] before
/// the log thread starts; 0 when init holds none.
static KERNEL_LOG_CAP: AtomicU64 = AtomicU64::new(0);

/// Wait-set badge of the master log endpoint.
const WS_LOG_EP: u64 = 1;

/// Wait-set badge of the kernel log's notification.
const WS_KERNEL_LOG: u64 = 2;

/// Wait-set badge of the handover endpoint.
const WS_HANDOVER_EP: u64 = 3;

/// The bit the kernel signals the kernel log's notification with.
const KERNEL_LOG_BIT: u64 = 1;

/// Bytes of one kernel log read: several records of the longest line, within
/// `KLOG_READ_MAX`.
const KERNEL_READ_BYTES: usize = 4096;

/// Reads one wake makes at most. A kernel that prints as fast as init-logd
/// writes cannot hold it: past the bound it signals its own notification, and
/// the wait set gives the endpoints their turns first.
const KERNEL_WAKE_READS: u32 = 1;

/// Reads the drain at the thread's start makes at most, before it serves its
/// first sender: the ring's bytes over a read's, many times over, so the drain
/// ends with the ring read.
const KERNEL_START_READS: u32 = 64;

/// The kernel log reads' buffer. Too large for the log thread's 16 KiB stack
/// beside the receive loop's messages, so it sits in BSS; the log thread is
/// its only user, through [`KernelReader`].
static mut KERNEL_READ_BUF: [u8; KERNEL_READ_BYTES] = [0; KERNEL_READ_BYTES];

/// init-logd as the kernel log's first reader (`docs/console-model.md`
/// item 3): it writes each kernel line to the serial port between the
/// senders' lines, so no kernel line lands inside one, and records it in the
/// history for real-logd.
struct KernelReader
{
    /// The `KernelLog` capability; 0 when there is none.
    cap: u64,
    /// The notification the kernel signals when it appends, a member of the
    /// log thread's wait set while the reader reads.
    ntf: u64,
    /// The records written so far.
    cursor: Cursor,
    /// Whether the reader reads: from a successful start to [`Self::stop`].
    reading: bool,
}

impl KernelReader
{
    /// Set up the reader: the notification, retyped from init's arena
    /// (`bootstrap::init_retype_reserve_pages`), a member of the log thread's
    /// wait set `ws` and bound as the kernel log's. A step that fails leaves
    /// no reader, says so in one line, and the kernel goes on writing its
    /// lines itself.
    fn start(ws: u64) -> Self
    {
        let mut reader = Self {
            cap: KERNEL_LOG_CAP.load(Ordering::Relaxed),
            ntf: 0,
            cursor: Cursor::new(),
            reading: false,
        };
        if reader.cap == 0
        {
            flush_synthetic_logd_line(b"klog: no KernelLog capability");
            return reader;
        }
        let ntf = match syscall::cap_create_notification(crate::endpoint_slab())
        {
            Ok(ntf) => ntf,
            Err(e) =>
            {
                flush_kernel_log_failed("notification create", e);
                return reader;
            }
        };
        let cap = reader.cap;
        let ready = syscall::wait_set_add(ws, ntf, WS_KERNEL_LOG)
            .map_err(|e| ("wait set add", e))
            .and_then(|()| {
                syscall::kernel_log_bind(cap, ntf, KERNEL_LOG_BIT).map_err(|e| ("bind", e))
            });
        if let Err((what, e)) = ready
        {
            let _ = syscall::wait_set_remove(ws, ntf);
            let _ = syscall::cap_delete(ntf);
            flush_kernel_log_failed(what, e);
            return reader;
        }
        reader.ntf = ntf;
        reader.reading = true;
        reader
    }

    /// The kernel signalled: take its bits and write what it appended.
    fn wake(&mut self, history: &mut History)
    {
        let _ = syscall::notification_try_wait(self.ntf);
        if !self.drain_reads(history, KERNEL_WAKE_READS)
        {
            // Records may remain: come back to them after the endpoints' turns.
            let _ = syscall::notification_send(self.ntf, KERNEL_LOG_BIT);
        }
    }

    /// Write every record the kernel holds, before the first sender is served.
    fn drain(&mut self, history: &mut History)
    {
        let _ = self.drain_reads(history, KERNEL_START_READS);
    }

    /// Read and write the kernel's records, at most `reads` reads, each
    /// acknowledging the records written before it. Returns whether a read
    /// found nothing more (or the reader does not read).
    fn drain_reads(&mut self, history: &mut History, reads: u32) -> bool
    {
        if !self.reading
        {
            return true;
        }
        // SAFETY: the log thread is KERNEL_READ_BUF's only user, and this is
        // its only reference while the drain runs.
        let buf = unsafe { &mut *core::ptr::addr_of_mut!(KERNEL_READ_BUF) };
        for _ in 0..reads
        {
            // `from_seq` 0: the records after the acknowledged one, less any a
            // kernel flush has written.
            let Ok(n) = syscall::kernel_log_read(self.cap, 0, self.cursor.ack(), buf)
            else
            {
                return true;
            };
            if n == 0
            {
                return true;
            }
            for record in syscall_abi::kernel_log_records(buf.get(..n).unwrap_or_default())
            {
                self.write(&record, history);
            }
        }
        false
    }

    /// Write `record` to the serial port as the kernel's line, stamped with
    /// its own time, in parts of at most `LINE_BUF_SIZE` bytes, and record each
    /// part in `history`. A gap before it is named in a line of init-logd's.
    fn write(&mut self, record: &syscall_abi::KernelLogRecord<'_>, history: &mut History)
    {
        match self.cursor.accept(record.seq)
        {
            Accept::Stale => return,
            Accept::InOrder =>
            {}
            Accept::AfterGap { first, last } =>
            {
                write_init_logd_line(
                    LEVEL_WARN,
                    logd_codec::kernel::gap_text(first, last)
                        .as_str()
                        .as_bytes(),
                );
            }
        }
        let level = logd_codec::kernel::level(record.level);
        let line = KernelLine::new(record);
        for part in line.parts()
        {
            history.push(ipc::log_badges::LOG_BADGE_KERNEL, record.us, level, part);
            let head = Head {
                us: record.us,
                level,
                name: KERNEL_NAME,
                instance: 1,
            };
            write_line(&head, part, &mut arch::current::serial_write_byte);
        }
    }

    /// Stop reading at the handover (`services/logd/docs/handover-protocol.md`
    /// § Kernel log): acknowledge what was written and unbind, so real-logd
    /// reads on from the record after the last one written. Nothing more is
    /// written here, since real-logd's call waits. A second call does nothing.
    fn stop(&mut self, ws: u64)
    {
        if !self.reading
        {
            return;
        }
        let _ = syscall::kernel_log_read(self.cap, 0, self.cursor.ack(), &mut []);
        let _ = syscall::kernel_log_bind(self.cap, 0, 0);
        let _ = syscall::wait_set_remove(ws, self.ntf);
        let _ = syscall::cap_delete(self.ntf);
        self.ntf = 0;
        self.reading = false;
    }
}

/// init-logd's progress through real-logd's `HANDOVER_PULL` drain, kept
/// across pulls so each returns a fresh chunk.
struct HandoverDrain
{
    /// Whether the `HEADER` chunk has been sent.
    header_sent: bool,
    /// The next slot-table index the slot pass sends.
    slot_idx: usize,
    /// Slots whose name changed after the slot pass began; the drain sends
    /// them again before it reports `DONE` or acks the release.
    name_resend: NameResend<MAX_SENDERS>,
    /// The next counted name the count pass sends; the pass ends with the
    /// overflow counter's chunk and runs again before each `DONE`.
    count_idx: usize,
    /// Whether this count pass has sent the overflow counter.
    overflow_sent: bool,
}

impl HandoverDrain
{
    const fn new() -> Self
    {
        Self {
            header_sent: false,
            slot_idx: 0,
            name_resend: NameResend::new(),
            count_idx: 0,
            overflow_sent: false,
        }
    }

    /// Build the next `HANDOVER_PULL` reply chunk and advance past it: the
    /// header, every occupied slot, every slot whose name changed after the
    /// slot pass began, the history entries, then the count of every name
    /// init-logd numbered and its overflow counter, so real-logd's numbering
    /// continues init-logd's. The count pass runs again before each `DONE`,
    /// so a later pull (a deferred release's) carries the counts that rose
    /// since. After the last chunk, the reply
    /// is `DONE`, meaning only "no more data": the init-logd thread
    /// terminates on a separate acknowledged [`HANDOVER_RELEASE`], not on
    /// this `DONE`, so a dropped data chunk cannot wedge init-logd (which
    /// would block procmgr's reap of init's memory caps).
    fn next_chunk(
        &mut self,
        senders: &SenderTable<MAX_SENDERS>,
        history: &mut History,
    ) -> ipc::IpcMessage
    {
        let slots = senders.slots();
        if !self.header_sent
        {
            let active = slots.iter().filter(|s| s.badge() != 0).count() as u64;
            self.header_sent = true;
            // From here a name change can land behind the slot pass; record
            // it so the drain sends that slot again.
            self.name_resend.start();
            return handover::encode_header(history.total(), active);
        }

        while let Some(slot) = slots.get(self.slot_idx)
        {
            // `slot_idx` indexed a slot, so it is below `MAX_SENDERS`.
            self.slot_idx = self.slot_idx.saturating_add(1);
            if slot.badge() != 0
            {
                return slot_chunk(slot);
            }
        }
        while let Some(i) = self.name_resend.take_next()
        {
            if let Some(slot) = slots.get(i)
                && slot.badge() != 0
            {
                return slot_chunk(slot);
            }
        }

        // History, oldest first: an entry dropped before it was sent is
        // skipped, and entries pushed after the drain caught up are sent by a
        // later pull, the further drain of the release they defer. An entry
        // sent leaves the history, so a reply real-logd did not take loses it.
        let mut bytes = [0u8; ENTRY_MAX_BYTES];
        if let Some(entry) = history.take_next(&mut bytes)
        {
            // `take_next` wrote `entry.len` of the bytes.
            let bytes = bytes.get(..entry.len).unwrap_or_default();
            return match entry.kind
            {
                EntryKind::Text => handover::encode_line(entry.badge, entry.us, entry.level, bytes),
                EntryKind::Record =>
                {
                    handover::encode_record(entry.badge, entry.us, entry.level, bytes)
                }
            };
        }

        let names = senders.names();
        if let Some(count) = names.counted().get(self.count_idx)
        {
            // `count_idx` indexed a counted name, so it is below their number.
            self.count_idx = self.count_idx.saturating_add(1);
            return handover::encode_count(count.name(), count.count());
        }
        if !self.overflow_sent
        {
            self.overflow_sent = true;
            return handover::encode_overflow(names.overflow());
        }
        self.count_idx = 0;
        self.overflow_sent = false;
        handover::encode_done()
    }
}

/// The `SLOT` handover chunk carrying `slot`'s badge, display name and the
/// name's instance number.
fn slot_chunk(slot: &SenderSlot) -> ipc::IpcMessage
{
    handover::encode_slot(slot.badge(), slot.name(), slot.instance())
}

/// Say, in a line of init-logd's, that step `what` of reading the kernel log
/// failed with the error code `err`.
fn flush_kernel_log_failed(what: &str, err: i64)
{
    flush_synthetic_logd_line(
        logd_codec::kernel::failed_text(what, err)
            .as_str()
            .as_bytes(),
    );
}

/// Emit `[sec.usfrac] INFO   [init-logd] <payload>\r\n` directly to the
/// serial port (`write_init_logd_line` at `LEVEL_INFO`).
fn flush_synthetic_logd_line(payload: &[u8])
{
    write_init_logd_line(LEVEL_INFO, payload);
}

/// Emit one line of init-logd's own at `level`, stamped now, directly to the
/// serial port, under the name `init-logd`. Used for the handover's and the
/// kernel log's lines; bypasses the per-badge slot/buffer machinery so it does
/// not collide with in-flight log streams. The `init-` prefix marks the
/// receiver as init's interim log thread; logd emits the same lines under bare
/// `[logd]`.
fn write_init_logd_line(level: u64, payload: &[u8])
{
    write_line(
        &Head::init_logd(now_us(), level),
        payload,
        &mut arch::current::serial_write_byte,
    );
}
