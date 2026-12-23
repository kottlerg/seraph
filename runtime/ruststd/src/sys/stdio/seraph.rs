// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// runtime/ruststd/src/sys/stdio/seraph.rs

//! Stdin/Stdout/Stderr for Seraph userspace, backed by shmem SPSC rings +
//! notification caps. Each direction is an independent
//! `sys::pipe::seraph::Pipe` end attached at child startup from the (memory,
//! data_notification, space_notification) triple the spawner installed via
//! `procmgr_labels::CONFIGURE_PIPE`.
//!
//! Cap topology per direction:
//!   * stdin:  child = Reader (parent writes into the ring).
//!   * stdout: child = Writer (child writes out; parent reads).
//!   * stderr: child = Writer.
//!
//! Memory cap zero in any direction means "no pipe attached":
//!   * stdout/stderr write returns Ok(buf.len()) (silent drop).
//!   * stdin read returns Ok(0) (immediate EOF).
//!
//! Panic output defaults to the system log endpoint (pre-seeded badged
//! SEND cap in `ProcessInfo.log_send_cap`); the stdio rings here do NOT
//! touch the log. A process that serves the log endpoint registers a
//! sink via `set_panic_sink` so its own panic / alloc-error output routes
//! elsewhere (logd → serial driver) rather than self-IPCing into the
//! endpoint it serves.

use crate::cell::UnsafeCell;
use crate::io::{self, BorrowedCursor, IoSlice, IoSliceMut};
use crate::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use crate::sys::pipe::seraph::{Pipe, Role};

use crate::os::seraph::current_ipc_buf;

// ── Child-side ring VAs ────────────────────────────────────────────────────
//
// One page per attached direction, drawn from the process's page-reservation
// arena (`sys::reserve::seraph`) so the rings inherit the arena's
// per-process randomised base (ASLR, #39). Reserving is pure VA bookkeeping
// (no syscall beyond the arena's one-time base draw), so it is safe this
// early in `_start`, before the heap exists.

// Process-global stdio Pipe ends. UnsafeCell behind a one-shot guard
// flag — `_start` is the unique writer; subsequent reads happen only
// after `STDIO_READY` flips to true, with Acquire ordering.

struct StdioCell(UnsafeCell<[Option<Pipe>; 3]>);

// SAFETY: `stdio_init` writes the slots once, from `_start` before any
// other thread runs and before `STDIO_READY` is set (Release); every later
// access is a shared borrow taken after the `STDIO_READY` Acquire load,
// and nothing writes or drops the slots again but the restore entry
// (`rebind_stdio`), which runs on the process's one thread with no borrow
// live: its frames above the quiesce point hold none across the call. The
// `&'static Pipe`s `pipe_for` hands out stay valid until then.
unsafe impl Sync for StdioCell {}

// restore: rebound
static STDIO: StdioCell = StdioCell(UnsafeCell::new([None, None, None]));
// restore: none
static STDIO_READY: AtomicBool = AtomicBool::new(false);

const IDX_STDIN: usize = 0;
const IDX_STDOUT: usize = 1;
const IDX_STDERR: usize = 2;

fn pipe_for(idx: usize) -> Option<&'static Pipe> {
    if !STDIO_READY.load(Ordering::Acquire) {
        return None;
    }
    // SAFETY: STDIO_READY = true means `stdio_init` finished writing
    // the slots before flipping the flag (Release). We hold a shared
    // reference that lasts the process lifetime; no further writes
    // occur after init.
    let slots = unsafe { STDIO.0.as_ref_unchecked() };
    slots.get(idx).and_then(|s| s.as_ref())
}

/// Install one direction's pipe if a memory cap was provided, reserving
/// its ring VA from the arena. Helper for `stdio_init`.
fn try_attach(
    memory: u64,
    data_notification: u64,
    space_notification: u64,
    role: Role,
    aspace: u64,
) -> Option<Pipe> {
    if memory == 0 {
        return None;
    }
    let reserved = crate::sys::reserve::reserve_pages(1).ok()?;
    let pipe = Pipe::attach_from_caps(
        memory,
        data_notification,
        space_notification,
        role,
        aspace,
        reserved,
    )
    .ok()?;
    // Never dropped: a quiesce point allows it (`os::seraph::checkpoint::STDIO_PIPES`).
    crate::os::seraph::checkpoint::STDIO_PIPES
        .fetch_add(1, crate::sync::atomic::Ordering::Relaxed);
    Some(pipe)
}

/// Install the stdio pipe ends from `ProcessInfo` cap triples. Called
/// once from `_start` after the IPC buffer is registered. Each direction
/// is independent: any combination of zero/non-zero memory caps is
/// tolerated.
#[expect(
    clippy::too_many_arguments,
    reason = "stdio_init takes the memory, data-signal and space-signal caps of each of three \
              streams plus the address space, one argument per cap"
)]
pub fn stdio_init(
    stdin_memory: u64,
    stdin_data_sig: u64,
    stdin_space_sig: u64,
    stdout_memory: u64,
    stdout_data_sig: u64,
    stdout_space_sig: u64,
    stderr_memory: u64,
    stderr_data_sig: u64,
    stderr_space_sig: u64,
    aspace: u64,
) {
    // SAFETY: single writer; runs before `STDIO_READY` is observed by
    // any other code path.
    unsafe {
        let slots = STDIO.0.as_mut_unchecked();
        slots[IDX_STDIN] = try_attach(
            stdin_memory,
            stdin_data_sig,
            stdin_space_sig,
            Role::Reader,
            aspace,
        );
        slots[IDX_STDOUT] = try_attach(
            stdout_memory,
            stdout_data_sig,
            stdout_space_sig,
            Role::Writer,
            aspace,
        );
        slots[IDX_STDERR] = try_attach(
            stderr_memory,
            stderr_data_sig,
            stderr_space_sig,
            Role::Writer,
            aspace,
        );
    }
    STDIO_READY.store(true, Ordering::Release);
}

/// Rebind stdio to the process a restore created
/// (docs/checkpoint-restore.md § Restore entry and handle rebinding): discard
/// the captured process's pipe ends unused (`Pipe::discard_restored`) and
/// attach the new process's, as `stdio_init` does. Runs on the restore
/// entry's one thread, with no `pipe_for` borrow live (`StdioCell`).
// restore: reset
#[expect(
    clippy::too_many_arguments,
    reason = "rebind_stdio takes stdio_init's arguments, one per cap"
)]
pub fn rebind_stdio(
    stdin_memory: u64,
    stdin_data_sig: u64,
    stdin_space_sig: u64,
    stdout_memory: u64,
    stdout_data_sig: u64,
    stdout_space_sig: u64,
    stderr_memory: u64,
    stderr_data_sig: u64,
    stderr_space_sig: u64,
    aspace: u64,
) {
    STDIO_READY.store(false, Ordering::Release);
    // SAFETY: the one thread, with no borrow of the slots live (above).
    let slots = unsafe { STDIO.0.as_mut_unchecked() };
    for slot in slots.iter_mut() {
        if let Some(pipe) = slot.take() {
            pipe.discard_restored();
            crate::os::seraph::checkpoint::STDIO_PIPES.fetch_sub(1, Ordering::Relaxed);
        }
    }
    stdio_init(
        stdin_memory,
        stdin_data_sig,
        stdin_space_sig,
        stdout_memory,
        stdout_data_sig,
        stdout_space_sig,
        stderr_memory,
        stderr_data_sig,
        stderr_space_sig,
        aspace,
    );
}

// ── Stdin ──────────────────────────────────────────────────────────────────

pub struct Stdin;

impl Stdin {
    pub const fn new() -> Stdin {
        Stdin
    }
}

impl io::Read for Stdin {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match pipe_for(IDX_STDIN) {
            Some(p) => p.read(buf),
            None => Ok(0),
        }
    }

    fn read_buf(&mut self, cursor: BorrowedCursor<'_, u8>) -> io::Result<()> {
        match pipe_for(IDX_STDIN) {
            Some(p) => p.read_buf(cursor),
            None => Ok(()),
        }
    }

    fn read_vectored(&mut self, bufs: &mut [IoSliceMut<'_>]) -> io::Result<usize> {
        match pipe_for(IDX_STDIN) {
            Some(p) => p.read_vectored(bufs),
            None => Ok(0),
        }
    }

    #[inline]
    fn is_read_vectored(&self) -> bool {
        false
    }
}

// ── Stdout ──────────────────────────────────────────────────────────────────

pub struct Stdout;

impl Stdout {
    pub const fn new() -> Stdout {
        Stdout
    }
}

impl io::Write for Stdout {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match pipe_for(IDX_STDOUT) {
            Some(p) => p.write(buf),
            None => Ok(buf.len()),
        }
    }

    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        match pipe_for(IDX_STDOUT) {
            Some(p) => p.write_vectored(bufs),
            None => Ok(bufs.iter().map(|b| b.len()).sum()),
        }
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        true
    }

    #[inline]
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// ── Stderr ──────────────────────────────────────────────────────────────────

pub struct Stderr;

impl Stderr {
    pub const fn new() -> Stderr {
        Stderr
    }
}

impl io::Write for Stderr {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match pipe_for(IDX_STDERR) {
            Some(p) => p.write(buf),
            None => Ok(buf.len()),
        }
    }

    fn write_vectored(&mut self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        match pipe_for(IDX_STDERR) {
            Some(p) => p.write_vectored(bufs),
            None => Ok(bufs.iter().map(|b| b.len()).sum()),
        }
    }

    #[inline]
    fn is_write_vectored(&self) -> bool {
        true
    }

    #[inline]
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// ── Module API expected by std::io::stdio ──────────────────────────────────

/// Buffer size for upstream std's `Stdin`. A streaming chunk that bounds no
/// input: a longer read refills the buffer from the stdin pipe.
pub const STDIN_BUF_SIZE: usize = 512;

/// Whether `err` means the stream does not exist, which std then reads as an
/// empty or swallowing one. Never: a direction with no pipe attached answers
/// so itself, with no error (`pipe_for`), and any error a pipe end returns,
/// the peer's close among them, is the caller's to see, as for a pipe on any
/// other target.
pub fn is_ebadf(_err: &io::Error) -> bool {
    false
}

/// Close all stdio pipe ends. Called from the process-exit path
/// (`sys::exit::exit` and the post-`main` epilogue in `os::seraph::
/// _start`) so the close protocol fires (header `closed = 1` + notification
/// kick) before the kernel destroys this aspace and the parent's
/// blocking read/write would otherwise hang. Idempotent — second call
/// is a no-op. First it sends what the process's log sender has not sent
/// (`os::seraph::log::flush_at_exit`), which every call does.
///
/// Other threads may still hold a `&'static Pipe` from `pipe_for` and be
/// inside a read or write, so the ends are only closed ([`Pipe::close`]),
/// never dropped: the ring stays mapped and the caps held until the kernel
/// tears the process down. A read or write already past `pipe_for` sees the
/// closed flag; a later stdio call finds `STDIO_READY` clear and takes the
/// no-pipe path.
pub fn close_all() {
    // The lines the log sender has not sent go out before the process ends.
    crate::os::seraph::log::flush_at_exit();
    if !STDIO_READY.swap(false, Ordering::AcqRel) {
        return;
    }
    // SAFETY: a shared borrow, like `pipe_for`'s; nothing writes the slots
    // after `stdio_init`.
    let slots = unsafe { STDIO.0.as_ref_unchecked() };
    for pipe in slots.iter().flatten() {
        pipe.close();
    }
}

/// Optional process-global panic-output sink. `0` means unset — panic
/// output then takes the default log-endpoint path. A non-zero value is a
/// `fn(&[u8])` pointer registered via [`set_panic_sink`]; panic output is
/// forwarded to it instead. A process that serves the log endpoint (logd)
/// registers a serial-driver sink so its own faults never self-IPC into
/// the endpoint it serves.
// restore: none
static PANIC_SINK: AtomicUsize = AtomicUsize::new(0);

/// Register `sink` as this process's panic-output sink. `sink` must be
/// non-allocating and must not itself panic: it runs from the panic hook
/// and from the non-unwinding `handle_alloc_error` / precondition paths,
/// which all share the [`panic_output`] chokepoint. Last writer wins.
pub fn set_panic_sink(sink: fn(&[u8])) {
    PANIC_SINK.store(sink as usize, Ordering::Release);
}

/// Panic-output sink. Prefers a registered [`set_panic_sink`] sink; absent
/// one, falls back to the system log endpoint via the process's pre-seeded
/// badged SEND cap from `ProcessInfo.log_send_cap` (installed by `_start`),
/// sending each `write` as `STREAM_BYTES` chunks at the error level, so the
/// log receiver tags each line of the panic message `ERROR`. Non-allocating —
/// `log::write_bytes` stages bytes into the per-thread IPC buffer, so
/// panics survive allocator failure. Silent-drops on a zero cap or any IPC
/// error.
pub struct PanicWriter;

impl io::Write for PanicWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let raw = PANIC_SINK.load(Ordering::Acquire);
        if raw != 0 {
            // SAFETY: the `raw != 0` guard is what licenses the *call*:
            // `set_panic_sink` only ever stores a valid `fn(&[u8])` (never a
            // null/dangling value), and a usize and a thin fn pointer are the
            // same width on this target, so the round-trip reproduces a live,
            // callable function.
            let sink: fn(&[u8]) = unsafe { crate::mem::transmute::<usize, fn(&[u8])>(raw) };
            sink(buf);
            return Ok(buf.len());
        }
        let ipc_ptr = current_ipc_buf();
        let cap = ::log::ensure_badged_cap(ipc_ptr);
        if cap == 0 || ipc_ptr.is_null() {
            return Ok(buf.len());
        }
        // Sent once: a panicking thread may hold locks other threads wait
        // for, so it never sleeps on logd's window (`log::write_bytes_once`).
        // SAFETY: `current_ipc_buf` is non-null (checked above), so it is
        // this thread's registered IPC buffer page (`_start` and the spawn
        // trampoline set it after registering).
        unsafe { ::log::write_bytes_once(cap, ipc_ptr, ::ipc::stream_labels::LEVEL_ERROR, buf) };
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub fn panic_output() -> Option<impl io::Write> {
    // A registered sink needs no IPC buffer; the log fallback does.
    if PANIC_SINK.load(Ordering::Acquire) == 0 && current_ipc_buf().is_null() {
        return None;
    }
    Some(PanicWriter)
}
