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
//!   services use, with a badged SEND cap carrying badge
//!   `LOG_BADGE_INIT` so the receiver attributes init's lines correctly.
//!
//! * **Receiver side (`log_receive_loop`):** the dedicated log thread
//!   loops on `ipc_recv` over the master log endpoint. Each
//!   `STREAM_BYTES` message carries a badge (delivered by the kernel
//!   from the badged SEND cap they hold) and a length-prefixed payload.
//!   The thread serves only what the request gate admits
//!   (`ipc::init_log::TABLE`). It maintains a per-badge line buffer; on `\n` it emits
//!   `[sec.usfrac] LEVEL  [name] <line>\r\n` (`logd_codec::prefix`) to the
//!   serial port AND records the line in a bounded
//!   history ring for handover to real-logd. A `STREAM_RECORD` message is
//!   one complete record: the thread renders it as one line
//!   (`logd_codec::record`) and records it in the same ring, leaving the
//!   sender's partial text line as it was.
//!
//! * **Kernel log (`KernelReader`):** the log thread is the kernel log's
//!   first reader. It waits on a wait set holding the master log endpoint
//!   and a notification the kernel signals when it appends a line, writes
//!   each kernel line to the serial port as a `[kernel]` line among the
//!   senders' lines, and records it in the history ring under
//!   `LOG_BADGE_KERNEL` (`docs/console-model.md` item 3). It stops reading
//!   at the handover's first pull, after one last read.
//!
//! * **Handover (`HANDOVER_PULL` + `HANDOVER_RELEASE`):** the receiver
//!   serves real-logd's drain of the badge table and history ring, and
//!   exits on the release, as `services/logd/docs/handover-protocol.md`
//!   § Call shape and § Termination specify; the wire contract is
//!   `logd_codec::handover` (`services/logd/codec`).

use crate::PAGE_SIZE;
use crate::arch;
use crate::bootstrap::BootArena;
use init_protocol::InitInfo;
use init_sender_table::{SenderSlot, SenderTable};

use ipc::gate::gate;
use ipc::init_log::InitLogOp;
use ipc::log_labels::{LogOp, StreamOp};
use ipc::log_record::{RECORD_MAX_BYTES, Record};
use ipc::serve::{Reply, next_request};
use ipc::stream_labels::{
    LEVEL_CRITICAL, LEVEL_EMERGENCY, LEVEL_INFO, LEVEL_WARN, RECORD_ACCEPTED, RECORD_REJECTED,
    STREAM_BYTES, age_of, length_bits, length_of, level_bits, level_of,
};
use logd_codec::LINE_BUF_SIZE;
use logd_codec::handover::{self, NameResend};
use logd_codec::history::{ENTRY_MAX_BYTES, EntryKind, HistoryCursor, HistoryRing};
use logd_codec::kernel::{Accept, Cursor, KERNEL_NAME, KernelLine};

// ── Constants ────────────────────────────────────────────────────────────────
//
// init's log-thread VAs sit one page above its main IPC buffer to keep
// the two adjacent for human readability of address dumps; both live in
// init's private no_std VA space (init does not use the std page-
// reservation allocator).

/// init log-thread IPC buffer (one page above the main IPC buffer).
const LOG_THREAD_IPC_BUF_VA: u64 = crate::INIT_IPC_BUF_VA + crate::PAGE_SIZE;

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

/// Max bytes per IPC chunk. Must match `MSG_DATA_WORDS_MAX * 8` from `syscall_abi`.
const STREAM_CHUNK_SIZE: usize = syscall_abi::MSG_DATA_WORDS_MAX * 8;

/// Maximum number of distinct sender badges the log receiver tracks at once.
/// Every process that logs before real-logd takes over the endpoint holds a
/// slot (boots peak at about 15), and each registers its name once, so a
/// table smaller than that count evicts named senders, which then log as
/// `[?]` for the rest of the boot. Twice the observed peak leaves room for
/// new boot-time services.
const MAX_SENDERS: usize = 32;

/// Bytes of init-logd's captured-history ring. Entries are packed by length
/// (`logd_codec::history`), so the ring holds about 160 entries of the 80-odd
/// bytes boot lines run to, against a pre-handover peak of about 50, and
/// still more than 50 lines at the full `LINE_BUF_SIZE`. A full ring drops
/// its oldest entries (FIFO), losing only boot history real-logd would
/// otherwise inherit, never a sender or a live line.
const HISTORY_RING_BYTES: usize = 16 * 1024;

// ── Mutable state (sender side, main-thread bound) ──────────────────────────

/// Badged SEND cap on the log endpoint that init's own `log()` writes to.
/// Set after the log thread is up. Zero before then; falls back to direct
/// serial output.
static mut INIT_LOG_SEND: u64 = 0;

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
    // SAFETY: INIT_LOG_SEND and MAIN_IPC_BUF are written once by the main
    // thread before any IPC log call; log thread only reads its own argument.
    let cap = unsafe { INIT_LOG_SEND };
    // SAFETY: see above.
    let ipc_buf = unsafe { MAIN_IPC_BUF };

    if cap != 0 && !ipc_buf.is_null()
    {
        for part in parts
        {
            ipc_log(cap, ipc_buf, level, part);
        }
        // The newline ends the line, so the receiver flushes it.
        ipc_log(cap, ipc_buf, level, b"\n");
    }
    else
    {
        serial_line(level, parts);
    }
}

/// Switch the main thread from direct serial to IPC-based logging.
///
/// Must be called exactly once after the log thread has started. `cap` must
/// be a badged SEND cap on the log endpoint with the badge identifying the
/// sender (badge `1` — init's self-identity — for init's own diagnostics).
pub fn set_ipc_logging(cap: u64, ipc_buf: *mut u64)
{
    // SAFETY: single main thread; log thread only reads its own argument.
    unsafe {
        INIT_LOG_SEND = cap;
    }
    // SAFETY: single main thread; log thread only reads its own argument.
    unsafe {
        MAIN_IPC_BUF = ipc_buf;
    }
}

/// Send a `STREAM_REGISTER_NAME` message on init's own log SEND cap so the
/// mediator labels `[init]` lines correctly. Must be called exactly once
/// after `set_ipc_logging`.
pub fn register_name(name: &[u8])
{
    // SAFETY: INIT_LOG_SEND and MAIN_IPC_BUF are written once by the main
    // thread; log thread only reads its own argument.
    let cap = unsafe { INIT_LOG_SEND };
    // SAFETY: see above.
    let ipc_buf = unsafe { MAIN_IPC_BUF };
    if cap == 0 || ipc_buf.is_null() || name.is_empty()
    {
        return;
    }
    let len = name.len().min(STREAM_CHUNK_SIZE);
    let label = ipc::stream_labels::STREAM_REGISTER_NAME | length_bits(len);
    let msg = ipc::IpcMessage::builder(label)
        // `len` is at most `name.len()`.
        .bytes(0, name.get(..len).unwrap_or_default())
        .build();
    // SAFETY: ipc_buf registered by main thread.
    let _ = unsafe { ipc::ipc_call(cap, &msg, ipc_buf) };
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

// ── Stream byte sender (matches ruststd's stdio path) ──────────────────────

/// Send up to `STREAM_CHUNK_SIZE` bytes per IPC call on `cap` using the
/// `STREAM_BYTES` label at `level` (`level_bits`). Sends multiple calls if
/// `bytes` exceeds the chunk size; the receiver concatenates each call's
/// payload in order and gives the line the level of its first byte's call.
fn ipc_log(cap: u64, ipc_buf: *mut u64, level: u64, bytes: &[u8])
{
    if bytes.is_empty()
    {
        return;
    }

    for chunk in bytes.chunks(STREAM_CHUNK_SIZE)
    {
        let chunk_len = chunk.len();
        let label = STREAM_BYTES | length_bits(chunk_len) | level_bits(level);
        let msg = ipc::IpcMessage::builder(label).bytes(0, chunk).build();
        // SAFETY: ipc_buf was registered by the caller (init main thread).
        let _ = unsafe { ipc::ipc_call(cap, &msg, ipc_buf) };
    }
}

// ── Log thread ───────────────────────────────────────────────────────────────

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
    log_ep: u64,
    ioport_cap: u64,
    kernel_log_cap: u64,
) -> u64
{
    KERNEL_LOG_CAP.store(kernel_log_cap, core::sync::atomic::Ordering::Relaxed);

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
    // the init-logd level via the still-unsplit root SchedControl —
    // `spawn_log_thread` runs before init's baseline split consumes that
    // slot in `run()`.
    let Ok(thread_cap) = syscall::cap_create_thread(
        arena.cap,
        info.aspace_cap,
        info.cspace_cap,
        info.sched_control_cap,
        ipc::sched_policy::INIT_LOGD_PRIORITY,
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

    // The thread's one argument word is log_ep's full handle.
    let arg = log_ep;

    // SAFETY: `log_thread_entry` is an `extern "C" fn(u64) -> !`; `stack_top`
    // tops the stack pages placed above for this thread alone, which nothing
    // else uses for the thread's life; no TLS block is set.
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

/// Entry point for the log thread. Registers its own IPC buffer then enters
/// the log receive loop. Never returns.
///
/// Called via `thread_configure` with `arg` = log endpoint cap slot (RECV).
extern "C" fn log_thread_entry(arg: u64) -> !
{
    // Register this thread's IPC buffer.
    // SAFETY: LOG_THREAD_IPC_BUF_VA is the page `spawn_log_thread` placed for
    // this thread alone; no Rust object lives in it, and the thread reaches
    // it only through the raw `ipc_buf` pointer below.
    if unsafe { syscall::ipc_buffer_set(LOG_THREAD_IPC_BUF_VA) }.is_err()
    {
        write_init_logd_line(LEVEL_CRITICAL, b"ipc_buffer_set failed");
        syscall::thread_exit();
    }

    let log_ep = arg;

    // LOG_THREAD_IPC_BUF_VA is the registered IPC buffer, page-aligned.
    let ipc_buf = LOG_THREAD_IPC_BUF_VA as *mut u64;

    log_receive_loop(log_ep, ipc_buf);
}

// ── Log receive loop ─────────────────────────────────────────────────────────

/// Per-sender state, keyed by the kernel-delivered badge: the display name
/// registered via `STREAM_REGISTER_NAME` and the bytes accumulated since the
/// last newline. Too large for the log thread's 16 KiB stack (about 10 KiB
/// at [`MAX_SENDERS`]), so it sits in init's BSS like [`HISTORY`]. The log
/// thread is its only user; `log_receive_loop` takes the one reference to it.
static mut SENDERS: SenderTable<MAX_SENDERS> = SenderTable::new();

/// Captured history: the completed log lines `consume_bytes` records and
/// the records `consume_record` records, for handover to real-logd, oldest
/// dropped first when full. Too large for the
/// log thread's 16 KiB stack, so it sits in init's BSS like [`SENDERS`]. The
/// log thread is its only user; `log_receive_loop` takes the one reference
/// to it.
static mut HISTORY: HistoryRing<HISTORY_RING_BYTES> = HistoryRing::new();

/// Set when init-logd acknowledges real-logd's `HANDOVER_RELEASE`. The
/// receive loop checks this on the next iteration and exits cleanly via
/// `sys_thread_exit`, terminating the init-logd thread. It writes nothing to
/// the UART on the way: its last line goes out before the acknowledgement.
static HANDOVER_COMPLETE: core::sync::atomic::AtomicBool =
    core::sync::atomic::AtomicBool::new(false);

/// Record a completed line, stamped `us`, in the history ring. Called from
/// `consume_bytes` for every newline-terminated or buffer-full payload.
fn history_push(history: &mut HistoryRing<HISTORY_RING_BYTES>, slot: &SenderSlot, us: u64)
{
    history.push(slot.badge(), us, slot.level(), slot.line());
}

/// When the message labelled `label` was emitted, in microseconds since
/// boot, the time its line or record is stamped with: now, less the age its
/// sender gave it (`ipc::stream_labels::age_of`), which a message sent from a
/// queue carries (shared/log's `MessageQueue`) and any other carries as 0.
fn emitted_at(label: u64) -> u64
{
    // Source: `SYS_SYSTEM_INFO(ElapsedUs)` — kernel handler returns
    // `unwrap_or(0)` and never errors.
    let now = syscall::system_info(syscall_abi::SystemInfoType::ElapsedUs as u64).unwrap_or(0);
    now.saturating_sub(age_of(label))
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
        }
    }
}

/// Receive byte-stream messages from services and write them to the serial
/// port, prefixing each line with the sender's `[name]` (extracted from the
/// per-message kernel-delivered badge). The request gate decides each message
/// first (`ipc::init_log::TABLE`), and one it refuses is answered its refusal,
/// so only a sender real-logd serves gets a slot. Also services real-logd's
/// `HANDOVER_PULL` data drain and its terminal `HANDOVER_RELEASE`; an
/// acknowledged release sets `HANDOVER_COMPLETE`, and the next loop
/// iteration self-terminates the thread. Every reply ends its turn and goes
/// through one slot: with the kernel log's wait set the slot sends alone, at
/// the loop's top before the wait (`Reply::in_wait_set`); without it the
/// loop is the endpoint's one receiver, and the reply rides the receive
/// (`Reply::new`). The acknowledged release is sent alone before the exit
/// (`Reply::send_last`).
#[expect(
    clippy::large_stack_frames,
    reason = "the received `recv`, the `reply` and the per-arm `IpcMessage::new` replies \
              (`IpcMessage`s, 568 B each); on the log thread's 16 KiB stack"
)]
fn log_receive_loop(log_ep: u64, ipc_buf_raw: *mut u64) -> !
{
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
    let mut kernel = KernelReader::start(log_ep);
    kernel.drain(history);

    let mut reply = if kernel.ws == 0
    {
        Reply::new()
    }
    else
    {
        Reply::in_wait_set()
    };
    let mut guard = ipc::recv_guard::RecvGuard::new(recv_diag);
    loop
    {
        if HANDOVER_COMPLETE.load(core::sync::atomic::Ordering::Acquire)
        {
            kernel.close(log_ep);
            arch::current::serial_release();
            syscall::thread_exit();
        }

        let received = if kernel.ws == 0
        {
            // SAFETY: ipc_buf_raw is the log thread's registered IPC buffer page.
            unsafe { next_request(log_ep, &mut reply, ipc_buf_raw) }
        }
        else
        {
            // SAFETY: ipc_buf_raw is the log thread's registered IPC buffer page.
            unsafe { reply.flush(log_ep, ipc_buf_raw) };
            match syscall::wait_set_wait(kernel.ws)
            {
                Ok(WS_KERNEL_LOG) =>
                {
                    guard.on_success();
                    kernel.wake(history);
                    continue;
                }
                // The endpoint is ready: a sender waits, so this takes its
                // message at once. Nothing else receives on the endpoint
                // while init-logd runs, so a sender gone meanwhile is the
                // only `WouldBlock`.
                // SAFETY: ipc_buf_raw is the log thread's registered IPC buffer page.
                Ok(_) => match unsafe { ipc::ipc_try_recv(log_ep, ipc_buf_raw) }
                {
                    Err(e) if e == syscall_abi::SyscallError::WouldBlock as i64 => continue,
                    other => other,
                },
                Err(e) => Err(e),
            }
        };
        let Ok(recv) = received.inspect_err(|&e| guard.on_failure(e))
        else
        {
            continue;
        };
        guard.on_success();

        let request = match gate(&ipc::init_log::TABLE, &recv)
        {
            Ok(request) => request,
            Err(refused) =>
            {
                reply.set(refused.reply());
                continue;
            }
        };
        match request.op()
        {
            InitLogOp::Log(LogOp::Stream(op)) =>
            {
                reply.set_status(take_stream(op, senders, history, &mut drain, &recv));
            }
            InitLogOp::HandoverPull =>
            {
                // The first pull ends the kernel log reading: the kernel's lines
                // so far are written and in the history this drain sends, and
                // real-logd reads the rest after the release.
                kernel.stop(history);
                drain_begun = true;
                reply.set(drain.next_chunk(senders, history));
            }
            InitLogOp::HandoverRelease =>
            {
                // Real-logd's terminal release: the sole init-logd exit trigger,
                // independent of the data drain's progress (`release_status`). On
                // an ack the next loop iteration self-terminates the thread.
                drain_begun = true;
                let status = release_status(&mut drain, &mut kernel, history);
                reply.set_status(status);
                if status == handover::RELEASE_ACK
                {
                    // The thread exits at the loop's top and receives no more, so
                    // the acknowledgement goes alone. No flush of this slot binds
                    // a call (one sends alone, and the other loop makes none), so
                    // none is held to refuse.
                    // SAFETY: ipc_buf_raw is the log thread's registered IPC buffer page.
                    unsafe { reply.send_last(|_| 0, ipc_buf_raw) };
                    HANDOVER_COMPLETE.store(true, core::sync::atomic::Ordering::Release);
                }
            }
            InitLogOp::Log(
                op @ (LogOp::Read(_)
                | LogOp::SinkList
                | LogOp::SinkSet
                | LogOp::Flush
                | LogOp::CrashOrigin
                | LogOp::Minter(_)),
            ) =>
            {
                // A label only real-logd serves: the answer its protocol reads as
                // no logd serving it yet, or that holds of init-logd.
                reply.set(handover::unserved_reply(drain_begun, op, &recv));
            }
        }
        delete_moved_caps(&recv);
    }
}

/// Take an admitted stream message, and return the status to answer it with:
/// the lines and names go to the sender's slot, which the message's badge
/// names.
fn take_stream(
    op: StreamOp,
    senders: &mut SenderTable<MAX_SENDERS>,
    history: &mut HistoryRing<HISTORY_RING_BYTES>,
    drain: &mut HandoverDrain,
    recv: &ipc::IpcMessage,
) -> u64
{
    let byte_len = length_of(recv.label);
    match op
    {
        StreamOp::Bytes =>
        {
            consume_bytes(senders, history, recv, recv.badge, byte_len);
            0
        }
        StreamOp::Record => consume_record(senders, history, recv, recv.badge, byte_len),
        StreamOp::RegisterName =>
        {
            if let Some(slot_idx) = register_sender_name(senders, recv, recv.badge, byte_len)
            {
                drain.name_resend.note_name_change(slot_idx);
            }
            0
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
/// forces with entries unsent is counted in a line before the last.
fn release_status(
    drain: &mut HandoverDrain,
    kernel: &mut KernelReader,
    history: &mut HistoryRing<HISTORY_RING_BYTES>,
) -> u64
{
    // A release with no pull before it (a pull the kernel dropped) ends the
    // kernel log reading too, before the unsent entries are counted, so the
    // kernel's last lines are among them.
    kernel.stop(history);
    let unsent = history.unread(&drain.history);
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
static KERNEL_LOG_CAP: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Wait-set badge of the master log endpoint.
const WS_LOG_EP: u64 = 1;

/// Wait-set badge of the kernel log's notification.
const WS_KERNEL_LOG: u64 = 2;

/// The bit the kernel signals the kernel log's notification with.
const KERNEL_LOG_BIT: u64 = 1;

/// Bytes of one kernel log read: several records of the longest line, within
/// `KLOG_READ_MAX`.
const KERNEL_READ_BYTES: usize = 4096;

/// Reads one wake makes at most. A kernel that prints as fast as init-logd
/// writes cannot hold it in the drain: past the bound it signals its own
/// notification, and the wait set gives the endpoint its turn first.
const KERNEL_WAKE_READS: u32 = 8;

/// Reads the last drain makes at most: the ring's bytes over a read's, many
/// times over, so the drain ends with the ring read.
const KERNEL_STOP_READS: u32 = 64;

/// The kernel log reads' buffer. Too large for the log thread's 16 KiB stack
/// beside the receive loop's messages, so it sits in BSS; the log thread is
/// its only user, through [`KernelReader`].
static mut KERNEL_READ_BUF: [u8; KERNEL_READ_BYTES] = [0; KERNEL_READ_BYTES];

/// init-logd as the kernel log's first reader (`docs/console-model.md`
/// item 3): it writes each kernel line to the serial port between the
/// senders' lines, so no kernel line lands inside one, and records it in the
/// history ring for real-logd.
struct KernelReader
{
    /// The `KernelLog` capability; 0 when there is none.
    cap: u64,
    /// The notification the kernel signals when it appends.
    ntf: u64,
    /// The wait set of the log endpoint and [`Self::ntf`]; 0 when the
    /// reader could not be set up, and the loop receives on the endpoint
    /// alone.
    ws: u64,
    /// The records written so far.
    cursor: Cursor,
    /// Whether the reader reads: from a successful start to [`Self::stop`].
    reading: bool,
}

impl KernelReader
{
    /// Set up the reader: the notification, bound as the kernel log's, and
    /// the wait set of the log endpoint and that notification, retyped from
    /// init's arena (`bootstrap::init_retype_reserve_pages`). A step that
    /// fails leaves no reader, says so in one line, and the kernel goes on
    /// writing its lines itself.
    fn start(log_ep: u64) -> Self
    {
        let mut reader = Self {
            cap: KERNEL_LOG_CAP.load(core::sync::atomic::Ordering::Relaxed),
            ntf: 0,
            ws: 0,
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
        let ws = match syscall::wait_set_create(crate::endpoint_slab(), 2)
        {
            Ok(ws) => ws,
            Err(e) =>
            {
                let _ = syscall::cap_delete(ntf);
                flush_kernel_log_failed("wait set create", e);
                return reader;
            }
        };
        let cap = reader.cap;
        let ready = syscall::wait_set_add(ws, log_ep, WS_LOG_EP)
            .and_then(|()| syscall::wait_set_add(ws, ntf, WS_KERNEL_LOG))
            .map_err(|e| ("wait set add", e))
            .and_then(|()| {
                syscall::kernel_log_bind(cap, ntf, KERNEL_LOG_BIT).map_err(|e| ("bind", e))
            });
        if let Err((what, e)) = ready
        {
            let _ = syscall::cap_delete(ws);
            let _ = syscall::cap_delete(ntf);
            flush_kernel_log_failed(what, e);
            return reader;
        }
        reader.ntf = ntf;
        reader.ws = ws;
        reader.reading = true;
        reader
    }

    /// The kernel signalled: take its bits and write what it appended.
    fn wake(&mut self, history: &mut HistoryRing<HISTORY_RING_BYTES>)
    {
        let _ = syscall::notification_try_wait(self.ntf);
        if !self.drain_reads(history, KERNEL_WAKE_READS)
        {
            // Records remain: come back to them after the endpoint's turn.
            let _ = syscall::notification_send(self.ntf, KERNEL_LOG_BIT);
        }
    }

    /// Write every record the kernel holds after the last one written.
    fn drain(&mut self, history: &mut HistoryRing<HISTORY_RING_BYTES>)
    {
        let _ = self.drain_reads(history, KERNEL_STOP_READS);
    }

    /// Read and write the kernel's records, at most `reads` reads, each
    /// acknowledging the records written before it. Returns whether a read
    /// found nothing more (or the reader does not read).
    fn drain_reads(&mut self, history: &mut HistoryRing<HISTORY_RING_BYTES>, reads: u32) -> bool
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
    fn write(
        &mut self,
        record: &syscall_abi::KernelLogRecord<'_>,
        history: &mut HistoryRing<HISTORY_RING_BYTES>,
    )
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
            write_line_prefix_at(KERNEL_NAME, 1, level, record.us);
            logd_codec::console::write_message(part, &mut arch::current::serial_write_byte);
            arch::current::serial_write_byte(b'\r');
            arch::current::serial_write_byte(b'\n');
        }
    }

    /// Stop reading at the handover (`services/logd/docs/handover-protocol.md`
    /// § Kernel log): write what the kernel holds, acknowledge it, and unbind,
    /// so real-logd reads on from the record after the last one written.
    /// A second call does nothing.
    fn stop(&mut self, history: &mut HistoryRing<HISTORY_RING_BYTES>)
    {
        if !self.reading
        {
            return;
        }
        self.drain(history);
        let _ = syscall::kernel_log_read(self.cap, 0, self.cursor.ack(), &mut []);
        let _ = syscall::kernel_log_bind(self.cap, 0, 0);
        let _ = syscall::wait_set_remove(self.ws, self.ntf);
        let _ = syscall::cap_delete(self.ntf);
        self.ntf = 0;
        self.reading = false;
    }

    /// Release the wait set as the thread exits, so the log endpoint, which
    /// real-logd receives on, is no member of it.
    fn close(&mut self, log_ep: u64)
    {
        if self.ws != 0
        {
            let _ = syscall::wait_set_remove(self.ws, log_ep);
            let _ = syscall::cap_delete(self.ws);
            self.ws = 0;
        }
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
    /// The next history entry to send.
    history: HistoryCursor,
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
            history: HistoryCursor::new(),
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
        history: &HistoryRing<HISTORY_RING_BYTES>,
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

        // History, by absolute push sequence: an entry evicted before it was
        // sent is skipped, and entries pushed after the drain caught up are
        // sent by a later pull, the further drain of the release they defer.
        let mut bytes = [0u8; ENTRY_MAX_BYTES];
        if let Some(entry) = history.read_next(&mut self.history, &mut bytes)
        {
            // `read_next` caps `entry.len` at the length of `bytes`.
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

/// Record a display name for the sender identified by `badge`. Called
/// from `log_receive_loop` when a `STREAM_REGISTER_NAME` message
/// arrives. The name is stored and its instance numbered as
/// [`SenderTable::register_name`] says:
///
/// * Re-registration by the same badge with its own current name is a
///   silent no-op (no map mutation, no synthetic line).
/// * Otherwise the name's stored form takes the name's next instance
///   number, which its lines show (`name` for the first, `name#n` for the
///   n-th).
/// * Every non-no-op registration emits a synthetic
///   `[init-logd] badge=<N> registered name='<label>'` line so the
///   full `badge → label` history is reconstructable from log output
///   alone.
///
/// Returns the index of the slot whose stored name changed, or `None` for a
/// no-op (empty request or unchanged name), so the caller can schedule the
/// slot to be sent again to real-logd if the handover is in progress.
fn register_sender_name(
    senders: &mut SenderTable<MAX_SENDERS>,
    msg: &ipc::IpcMessage,
    badge: u64,
    byte_len: usize,
) -> Option<usize>
{
    let bytes = msg.data_bytes();
    // The bound is at most `bytes.len()`, so the range is in bounds.
    let requested = bytes.get(..byte_len.min(bytes.len())).unwrap_or_default();
    let slot_idx = senders.register_name(badge, requested)?;
    if let Some(slot) = senders.slots().get(slot_idx)
    {
        emit_registration_event(badge, slot.name(), slot.instance());
    }
    Some(slot_idx)
}

/// Emit a synthetic registration-event line attributed to the receiver
/// itself: `[sec.usfrac] INFO   [init-logd] badge=<N> registered name='<label>'`,
/// the label of the instance `instance` of `name`
/// (`logd_codec::instance::write_label`). Bypasses the slot machinery so it
/// does not interfere with active senders' line buffers.
fn emit_registration_event(badge: u64, name: &[u8], instance: u32)
{
    let mut payload = [0u8; LINE_BUF_SIZE];
    let mut idx = 0usize;

    let prefix = b"badge=";
    for &b in prefix
    {
        idx = put_byte(&mut payload, idx, b);
    }
    idx = write_decimal_into(badge, &mut payload, idx);
    let middle = b" registered name='";
    for &b in middle
    {
        idx = put_byte(&mut payload, idx, b);
    }
    // The label, at most `MAX_NAME_LEN` + `SUFFIX_MAX` bytes, fits the line
    // after the text before it; `put_byte` drops a byte that would not.
    logd_codec::instance::write_label(name, instance, &mut |b| {
        idx = put_byte(&mut payload, idx, b);
    });
    idx = put_byte(&mut payload, idx, b'\'');

    // `idx` never exceeds the buffer length.
    flush_synthetic_logd_line(payload.get(..idx).unwrap_or_default());
}

/// Store `b` at `buf[idx]` and return the next index; a full buffer drops the
/// byte and returns `idx` unchanged.
fn put_byte(buf: &mut [u8], idx: usize, b: u8) -> usize
{
    if let Some(slot) = buf.get_mut(idx)
    {
        *slot = b;
        // `idx` indexed a slot, so it is below the buffer length.
        idx.saturating_add(1)
    }
    else
    {
        idx
    }
}

/// Write `value` as base-10 ASCII into `buf` starting at `start`,
/// returning the new write index. Caps at `buf.len()`.
fn write_decimal_into(value: u64, buf: &mut [u8; LINE_BUF_SIZE], start: usize) -> usize
{
    // Least-significant digit first; a `u64` has at most 20 digits.
    let mut digits = [0u8; 20];
    let mut dlen = 0usize;
    let mut n = value;
    for slot in &mut digits
    {
        *slot = b'0'.saturating_add((n % 10) as u8);
        // `dlen` indexed a slot, so it is below the array length.
        dlen = dlen.saturating_add(1);
        n /= 10;
        if n == 0
        {
            break;
        }
    }
    let mut idx = start;
    for &d in digits.get(..dlen).unwrap_or_default().iter().rev()
    {
        let Some(slot) = buf.get_mut(idx)
        else
        {
            break;
        };
        *slot = d;
        // `idx` indexed a slot, so it is below the buffer length.
        idx = idx.saturating_add(1);
    }
    idx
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

/// Emit one line of init-logd's own at `level` directly to the serial port:
/// the prefix (`logd_codec::prefix::write`) under the name `init-logd`, then
/// `payload` and `\r\n`. Used for registration events, saturation warnings
/// and the kernel log's own lines; bypasses the per-badge slot/buffer
/// machinery so it does not collide with in-flight log streams. The `init-`
/// prefix marks the receiver as init's interim log thread; logd emits the
/// same lines under bare `[logd]`.
fn write_init_logd_line(level: u64, payload: &[u8])
{
    let us = syscall::system_info(syscall_abi::SystemInfoType::ElapsedUs as u64).unwrap_or(0);
    logd_codec::prefix::write(us, level, b"init-logd", 1, arch::current::serial_write_byte);
    for &b in payload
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

/// Append `byte_len` bytes from the IPC buffer onto the slot for `badge`,
/// flushing complete lines (`\n`-terminated) to the serial port as `[name] <line>\r\n`.
/// A line takes the level of the message carrying its first byte
/// ([`SenderSlot::begin_byte`]). A sender new to a full table takes an
/// evicted slot ([`SenderTable::find_or_alloc`]), whose partial line is
/// dropped.
fn consume_bytes(
    senders: &mut SenderTable<MAX_SENDERS>,
    history: &mut HistoryRing<HISTORY_RING_BYTES>,
    msg: &ipc::IpcMessage,
    badge: u64,
    byte_len: usize,
)
{
    let len = byte_len.min(STREAM_CHUNK_SIZE);
    let bytes = msg.data_bytes();
    let copy_len = len.min(bytes.len());
    // `copy_len` is at most `bytes.len()`.
    let copied = bytes.get(..copy_len).unwrap_or_default();

    let level = level_of(msg.label);
    let us = emitted_at(msg.label);
    let slot_idx = senders.find_or_alloc(badge);
    let Some(slot) = senders.slot_mut(slot_idx)
    else
    {
        return;
    };
    for &b in copied
    {
        slot.begin_byte(level);
        // A newline ends the line; a full buffer is flushed too, to keep the
        // prefix visible.
        if b == b'\n' || slot.push_byte(b)
        {
            history_push(history, slot, us);
            flush_line(slot, us);
            slot.clear_line();
        }
    }
}

/// Render one `STREAM_RECORD` message's record as one line on the serial
/// port and record it in the history ring. The record does not touch the
/// sender's partial text line. Returns the reply label: `RECORD_ACCEPTED`, or
/// `RECORD_REJECTED` for a payload longer than a record or than the message,
/// or one `ipc::log_record` refuses, which is neither rendered nor recorded.
fn consume_record(
    senders: &mut SenderTable<MAX_SENDERS>,
    history: &mut HistoryRing<HISTORY_RING_BYTES>,
    msg: &ipc::IpcMessage,
    badge: u64,
    byte_len: usize,
) -> u64
{
    let bytes = msg.data_bytes();
    if byte_len > RECORD_MAX_BYTES || byte_len > bytes.len()
    {
        return RECORD_REJECTED;
    }
    let Some(body) = bytes.get(..byte_len)
    else
    {
        return RECORD_REJECTED;
    };
    let Ok(record) = Record::decode(body)
    else
    {
        return RECORD_REJECTED;
    };
    let level = level_of(msg.label);
    let us = emitted_at(msg.label);
    history.push_record(badge, us, level, record.payload());
    let slot_idx = senders.find_or_alloc(badge);
    let (name, instance) = senders
        .slots()
        .get(slot_idx)
        .map_or((&[][..], 0), |slot| (slot.name(), slot.instance()));
    write_line_prefix_at(name, instance, level, us);
    logd_codec::console::write_record(&record, &mut arch::current::serial_write_byte);
    arch::current::serial_write_byte(b'\r');
    arch::current::serial_write_byte(b'\n');
    RECORD_ACCEPTED
}

/// Emit the line's prefix, stamped `us` (`write_line_prefix_at`), its
/// buffered bytes with each control character written `\xNN`, as logd's
/// console lines write a message (`logd_codec::console::write_message`), and
/// `\r\n` to the serial port. `[label]` is the label of the display name
/// registered via `STREAM_REGISTER_NAME` with its instance number; senders
/// that have not registered yet render as `[?]`.
fn flush_line(slot: &SenderSlot, us: u64)
{
    write_line_prefix_at(slot.name(), slot.instance(), slot.level(), us);
    logd_codec::console::write_message(slot.line(), &mut arch::current::serial_write_byte);
    arch::current::serial_write_byte(b'\r');
    arch::current::serial_write_byte(b'\n');
}

/// Emit a line's prefix to the serial port, stamped `us` microseconds since
/// boot, the time its message was emitted ([`emitted_at`]): `[sec.usfrac] `,
/// the level's tag padded to six columns, and `[label] `, the label of the
/// instance `instance` of `name`, `[?]` for a sender with no registered
/// `name` (`logd_codec::prefix::write`).
fn write_line_prefix_at(name: &[u8], instance: u32, level: u64, us: u64)
{
    logd_codec::prefix::write(us, level, name, instance, arch::current::serial_write_byte);
}
