// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// runtime/ruststd/src/os/seraph.rs

//! Seraph-specific public surface. Lives under `std::os::seraph` so service
//! code written against std can reach the platform primitives:
//!
//!   * `_start` — the ELF entry symbol exported for std-built binaries; reads
//!     `ProcessInfo` at the VA delivered in the entry register, registers the
//!     IPC buffer, wires stdio caps, bootstraps the heap, then jumps to the
//!     rustc-synthesised `extern "C" fn main` which calls `std::rt::lang_start`
//!     and in turn the user's idiomatic `fn main`. When `main` returns, exits
//!     the process via `process_exit`, forwarding its code.
//!   * `startup_info()` / `try_startup_info()` — accessors for the
//!     `StartupInfo` stashed by `_start`. Services use these to obtain their
//!     initial caps.
//!   * `heap_bootstrap` / `heap_is_initialized` — allocator bring-up against
//!     memmgr.
//!   * `abort_thread` — placeholder thread terminator.

// std requires every public item to carry a stability attribute. Everything
// in `std::os::seraph` is specific to this target and not promoted through
// libs-api, so tag the module with an internal-only `stable` gate — the
// feature name is a placeholder and has no std-wide meaning.
#![stable(feature = "seraph_ext", since = "1.0.0")]

use crate::cell::{Cell, UnsafeCell};
use crate::mem::MaybeUninit;
use crate::path::PathBuf;
use crate::sync::Mutex;
use crate::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use crate::sys::alloc::seraph as pal_alloc;
use crate::sys::reserve as pal_reserve;
use crate::sys::stdio::seraph as pal_stdio;

use process_abi::{PROCESS_ABI_VERSION, process_info_ref};

/// The `.note.seraph.stack` ELF note a binary's [`stack_pages!`] emits, in
/// the on-disk layout of `process_abi::StackNote`: the note header
/// (`namesz` 7, `descsz` 8, `ntype` `NT_SERAPH_STACK`), the vendor name
/// `b"seraph\0\0"`, and the descriptor (the page count, then a reserved zero
/// word). The loaders read it before mapping the main-thread stack.
///
/// A std-local type rather than a re-export of `process_abi::StackNote`, for
/// the reason the retype-constant block below gives: an item reached through
/// the sysroot-private ABI crate is unstable (`rustc_private`) to std's
/// users. svctest's `stack_note_parsed` phase guards this copy's layout
/// (`abi/process-abi/README.md` § Stack-size note).
#[stable(feature = "seraph_ext", since = "1.0.0")]
#[repr(C)]
pub struct StackNote {
    namesz: u32,
    descsz: u32,
    ntype: u32,
    name: [u8; 8],
    pages: u32,
    reserved: u32,
}

impl StackNote {
    /// Build a stack-size note declaring `pages` 4 KiB pages.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    #[rustc_const_stable(feature = "seraph_ext", since = "1.0.0")]
    #[must_use]
    pub const fn new(pages: u32) -> Self {
        Self {
            namesz: 7,
            descsz: 8,
            ntype: process_abi::NT_SERAPH_STACK,
            name: process_abi::SERAPH_NOTE_NAME,
            pages,
            reserved: 0,
        }
    }
}

/// Startup information the kernel+procmgr hand to a process at spawn time,
/// materialised by `_start` from the read-only `ProcessInfo` page and made
/// available through [`startup_info`]. A std-local copy of the shape defined in
/// `process-abi`: users reach it through `std::os::seraph` instead of a
/// direct path dep on the ABI crate, so field access does not cross the
/// sysroot-private-dep boundary that `process-abi` sits behind.
#[stable(feature = "seraph_ext", since = "1.0.0")]
#[derive(Debug, Clone, Copy)]
pub struct StartupInfo {
    /// Virtual address of the main thread's pre-mapped IPC buffer page.
    /// Every other thread registers its own; IPC from any thread goes
    /// through [`current_ipc_buf`].
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub ipc_buffer: *mut u8,
    /// Cap slot of the SEND endpoint back to the creator, or 0 when absent.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub creator_endpoint: u64,
    /// Cap slot of the caller's own Thread object.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub self_thread: u64,
    /// Cap slot of the caller's own AddressSpace object.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub self_aspace: u64,
    /// Cap slot of the caller's own CSpace object.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub self_cspace: u64,
    /// Cap slot of a baseline `SchedControl` cap, or zero. Pass it as the
    /// `sched_cap` argument to [`crate::os::seraph::syscall`]-level
    /// `cap_create_thread` or `thread_set_priority` to give a thread a priority
    /// within the cap's band (`[1, band_max]`, chosen by the spawner — see `CommandExt::sched_max`).
    /// Zero means no scheduling authority was delegated.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub sched_control_cap: u64,
    /// Priority level the spawner placed this process's initial thread at.
    /// Always within the band of [`Self::sched_control_cap`] when that cap
    /// is present; `std::thread::spawn` creates further threads at this
    /// level. Zero only for pre-policy bootstrap processes.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub initial_priority: u8,
    /// Cap slot of a badged SEND cap on procmgr. Zero if procmgr is not
    /// reachable (the process is procmgr itself, or runs before procmgr
    /// exists). Used for process-lifecycle queries.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub procmgr_endpoint: u64,
    /// Cap slot of a badged SEND cap on memmgr. Zero if memmgr is not
    /// reachable (memmgr itself, init, or anything earlier in the boot
    /// chain). `_start` consumes this to bootstrap the heap.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub memmgr_endpoint: u64,
    /// Cap slot of a SEND cap on svcmgr's service endpoint, the
    /// system-wide service-discovery handle. Carries only the per-process
    /// badge (no `PUBLISH_AUTHORITY` right) so it can answer
    /// `svcmgr_labels::QUERY_ENDPOINT` but not `PUBLISH_ENDPOINT`.
    /// `_start` consumes this to install the cap into the
    /// `registry-client` cache, so later `registry_client::lookup(name)`
    /// calls resolve names to service caps. Zero if svcmgr is not
    /// reachable, and in a process in a session's tree.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub service_registry_cap: u64,
    /// Shmem memory cap backing `std::io::stdin`. Zero when no input
    /// pipe is attached; reads return `Ok(0)` (EOF).
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub stdin_memory_cap: u64,
    /// Shmem memory cap backing `std::io::stdout`. Zero when no sink is
    /// attached; writes silently drop.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub stdout_memory_cap: u64,
    /// Shmem memory cap backing `std::io::stderr`. Zero when no sink is
    /// attached; writes silently drop.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub stderr_memory_cap: u64,
    /// Badged SEND cap on vfsd's namespace endpoint at the synthetic
    /// system root. Installed by the spawner via
    /// `procmgr_labels::CONFIGURE_NAMESPACE` between create and start.
    /// Zero when no spawner-supplied cap was delivered (or vfsd is not
    /// reachable). Reachable application-side via [`root_dir_cap`].
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub system_root_cap: u64,
    /// Badged SEND cap on a namespace endpoint addressing the initial
    /// current working directory. Anchors relative-path resolution.
    /// Zero means relative paths are unsupported until the process
    /// installs one (e.g. via `std::env::set_current_dir`).
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub current_dir_cap: u64,
    /// Wakeup notification caps for the stdio pipes. See `process_abi::ProcessInfo`
    /// for full data-vs-space and writer-vs-reader semantics. Zero when
    /// the corresponding direction is not piped.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub stdin_data_notification_cap: u64,
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub stdin_space_notification_cap: u64,
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub stdout_data_notification_cap: u64,
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub stdout_space_notification_cap: u64,
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub stderr_data_notification_cap: u64,
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub stderr_space_notification_cap: u64,
    /// Badged SEND cap on the system log endpoint, pre-installed by
    /// procmgr at spawn time. Used by [`log!`] directly — no
    /// discovery roundtrip. Zero when no logger is reachable
    /// (init/memmgr/procmgr themselves, or anything earlier in the
    /// boot chain than the log endpoint); the macro silently drops.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub log_send_cap: u64,
    /// Virtual address of the `PT_TLS` template in the loaded image, or 0
    /// when the binary has no TLS segment.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub tls_template_vaddr: u64,
    /// Size of the initialised portion of the TLS template (`.tdata`).
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub tls_template_filesz: u64,
    /// Total size of the TLS template (`.tdata` + `.tbss`). Zero means
    /// no TLS.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub tls_template_memsz: u64,
    /// Required alignment of per-thread TLS blocks.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub tls_template_align: u64,
    /// Raw argv blob the spawner delivered, in the read-only argv/env
    /// region after the `ProcessInfo` page. Concatenation of `args_count` NUL-terminated UTF-8
    /// strings; total byte length `args_blob.len()`. Empty slice when no
    /// argv was provided. Application code should not read this
    /// directly — use `std::env::args()`.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub args_blob: &'static [u8],
    /// Number of NUL-terminated entries in [`Self::args_blob`].
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub args_count: usize,
    /// Raw env blob the spawner delivered, in the read-only argv/env
    /// region after the `ProcessInfo` page. Concatenation of `env_count` NUL-terminated UTF-8 strings
    /// of shape `KEY=VALUE`. Empty slice when no env was provided.
    /// Application code should not read this directly — use
    /// `std::env::{var, vars}`.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub env_blob: &'static [u8],
    /// Number of NUL-terminated `KEY=VALUE` entries in [`Self::env_blob`].
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub env_count: usize,
    /// Virtual address of the top of the main-thread stack — the value
    /// SP held at `_start`. The loader maps the stack's committed part,
    /// `[stack_top_vaddr - stack_pages * PAGE_SIZE, stack_top_vaddr)`. In a
    /// demand-paged process whose image is `ET_DYN`, `_start` may register
    /// a demand-growth range below it, under the conditions
    /// docs/userspace-memory-model.md § Bootstrap Cross-Boundary VAs states.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub stack_top_vaddr: u64,
    /// Number of 4 KiB pages the loader mapped for the main-thread stack, its
    /// committed part.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub stack_pages: u32,
    /// `Endpoint` cap on the process's demand-paging pager, or zero when
    /// the process is not demand-paged. procmgr binds it as the main thread's
    /// fault handler at creation, and each thread the process creates in its own
    /// address space starts with its creator's bindings, which carries it on;
    /// the runtime reads this field to tell that the process is demand-paged. See
    /// `process_abi::ProcessInfo::pager_endpoint_cap`.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub pager_endpoint_cap: u64,
    /// The derivation badge of [`Self::pager_endpoint_cap`], which the kernel
    /// stamps on this process's fault messages. Zero when not demand-paged.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub pager_badge: u64,
    /// Mapped base virtual address of the main thread's TLS block, or zero when
    /// the process has no TLS. See `process_abi::ProcessInfo::main_tls_vaddr`.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub main_tls_vaddr: u64,
}

// SAFETY: `ipc_buffer` points at a process-global page mapped for the life of
// the process; sharing the pointer is as safe as the static it refers to.
#[stable(feature = "seraph_ext", since = "1.0.0")]
unsafe impl Send for StartupInfo {}
#[stable(feature = "seraph_ext", since = "1.0.0")]
unsafe impl Sync for StartupInfo {}

// ── Per-thread IPC buffer pointer ──────────────────────────────────────────
//
// Each thread is created with its own 4 KiB IPC buffer page
// (`SYS_CAP_CREATE_THREAD`). The kernel writes IPC payload into this page on
// `ipc_recv` / `ipc_call` and reads from it on send; userspace IPC wrappers
// (`ipc::ipc_call`/`ipc_recv`/`ipc_reply`) need the same VA to stage/consume
// payloads. The VA is known only to the code that created the thread or runs its entry — `_start`
// for the main thread, the thread trampoline for spawned threads — so we
// stash it in a thread-local slot here and expose it via
// [`current_ipc_buf`].
//
// Every in-tree IPC-issuing subsystem (stdio, heap `grow`, future
// services) reads the buffer pointer from this TLS slot at the call
// site. Caching a buffer VA on behalf of another thread silently
// targets the wrong page from spawned threads, because the kernel
// services IPC from the caller thread's `tcb.ipc_buffer` — not the
// pointer user code passes in.

#[thread_local]
// restore: none
static IPC_BUF_TLS: Cell<*mut u64> = Cell::new(core::ptr::null_mut());

/// Record the current thread's IPC buffer VA. Called by `_start` and by the
/// thread trampoline before any IPC-using code runs.
///
/// # Safety
/// `buf` must be null or the calling thread's IPC buffer page as given
/// to `syscall::cap_create_thread`: std's IPC paths (`log!`, the stdio and
/// panic writers, registry lookups) pass [`current_ipc_buf`] to
/// `ipc::ipc_call`, whose contract requires exactly that.
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub unsafe fn set_current_ipc_buf(buf: *mut u64) {
    IPC_BUF_TLS.set(buf);
}

/// Return the current thread's registered IPC buffer VA, or null if the
/// current thread has not registered one. Safe accessor for code that issues
/// IPC from non-main threads (bootstrap workers, user-spawned threads).
///
/// Returns null if called before `_start` has completed on the main thread,
/// or before the thread trampoline has registered a buffer on a spawned
/// thread.
#[must_use]
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub fn current_ipc_buf() -> *mut u64 {
    IPC_BUF_TLS.get()
}

// ── Call deadline ───────────────────────────────────────────────────────────
//
// The calling thread's call deadline: the instant by which every IPC call
// the runtime makes on this thread is to have returned, set for the length
// of a closure by [`with_call_deadline`]. Thread-local, so a deadline bounds
// only the thread that set it.

#[thread_local]
// restore: none
static CALL_DEADLINE: Cell<Option<crate::time::Instant>> = Cell::new(None);

/// Run `f` with `deadline` as the calling thread's call deadline, and
/// return what it returns.
///
/// Every IPC call std makes on this thread inside `f` carries the time left
/// to the deadline as its `SYS_IPC_CALL` timeout, and once the deadline has
/// passed no such call is made: those of `std::fs` and of the
/// `std::os::seraph` file and namespace functions, `std::process`'s
/// spawn, `std::time::SystemTime::now`, [`registry::lookup`],
/// [`read_verified`], and the system log ([`log!`](crate::os::seraph::log),
/// stderr, a panic's message). A spawn's wait for its child's bootstrap
/// requests (`process::CommandExt::bootstrap_caps`) ends at the deadline
/// too. A call that reaches the deadline fails as the
/// API reports a failed call: an `io::Error` of kind `TimedOut` where it
/// returns `io::Result`; `UNIX_EPOCH` from `SystemTime::now`, `None` from
/// [`registry::lookup`], and a dropped line from the log, which report no
/// error. Such a call may have reached its server, which may have acted on
/// it and whose reply then finds no caller.
///
/// Not bounded by the deadline: the calls to memmgr (the heap, the stacks,
/// the registration of demand-paged regions, frames, the release of a
/// [`VerifiedData`]), since memmgr is this process's pager, which a stuck
/// memmgr stops at its next page fault whatever a call's bound, and a heap
/// call that failed would abort the process; the `DESTROY_PROCESS` with
/// which a spawn that failed tears its child down, and the one with which a
/// `Child` dropped without a wait tears its child down, which nothing else
/// can do, so a spawn whose deadline passed, or such a drop, may still wait
/// for that teardown (`Child::kill` is bounded, and fails `TimedOut`); the
/// `QUIESCE` calls with which [`checkpoint::quiesce`] enters and ends its
/// point, since a call the deadline cut could leave procmgr recording a
/// point the thread has left, and the release of a [`checkpoint::Checkpoint`]
/// on its drop, which nothing else releases; and every wait that is not an
/// IPC call (a thread join, a child's
/// wait, a pipe, a sleep, a lock). A caller that needs a bound on its own
/// calls takes [`call_time_left`] for them, as `ipc::ipc_call_within` does.
///
/// A deadline set inside `f` takes effect only when it is earlier than this
/// one. The deadline in force before the call is in force again once `f`
/// returns, unwinds, or returns early. A thread `f` spawns does not inherit
/// the deadline, apart from the registration with procmgr of one of the
/// runtime's own threads, which the spawn waits for
/// ([`thread::runtime_spawn`]).
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub fn with_call_deadline<R>(deadline: crate::time::Instant, f: impl FnOnce() -> R) -> R {
    /// Restores the deadline in force before the scope when dropped.
    struct Restore(Option<crate::time::Instant>);
    impl Drop for Restore {
        fn drop(&mut self) {
            CALL_DEADLINE.set(self.0);
        }
    }
    let outer = CALL_DEADLINE.get();
    let _restore = Restore(outer);
    CALL_DEADLINE.set(Some(outer.map_or(deadline, |outer| outer.min(deadline))));
    f()
}

/// The time left to the calling thread's call deadline
/// ([`with_call_deadline`]): `None` outside every deadline, zero once it has
/// passed.
#[must_use]
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub fn call_time_left() -> Option<crate::time::Duration> {
    CALL_DEADLINE.get().map(|deadline| deadline.saturating_duration_since(crate::time::Instant::now()))
}

/// The calling thread's call deadline ([`with_call_deadline`]), `None`
/// outside every deadline; read by `sys::thread::Thread::new` for the
/// registration of one of the runtime's own threads
/// ([`thread::runtime_spawn`]).
pub(crate) fn call_deadline() -> Option<crate::time::Instant> {
    CALL_DEADLINE.get()
}

/// `ipc::ipc_call` under the calling thread's call deadline
/// ([`with_call_deadline`], `ipc::ipc_call_within`): the call every runtime
/// IPC call site makes, apart from the two below.
///
/// # Safety
/// `ipc_buf` is the calling thread's registered IPC buffer page.
pub(crate) unsafe fn deadline_call(
    ep: u64,
    msg: &ipc::IpcMessage,
    ipc_buf: *mut u64,
) -> Result<ipc::IpcMessage, i64> {
    // SAFETY: the caller passes the registered IPC buffer page.
    unsafe { ipc::ipc_call_within(ep, msg, ipc_buf, call_time_left()) }
}

/// The pauses between the attempts of a request the view service does not
/// admit while other calls wait on servers: a launch refused `CWD_BUSY`, and a
/// path walk or a listing answered `Busy` (`viewd_labels::busy_pause`). One
/// refused because a system sleep holds the disks, `CWD_HELD` or `Held`, is
/// waited for as long as the sleep lasts.
pub(crate) struct BusyWait {
    started: crate::time::Instant,
    pause: u64,
}

impl BusyWait {
    /// A wait that starts now, at the request's first attempt or refusal.
    pub(crate) fn new() -> Self {
        Self { started: crate::time::Instant::now(), pause: 0 }
    }

    /// Pause before the request is sent again; `false`, at once, when it is
    /// not to be: `viewd_labels::BUSY_WAIT_MS` have passed since the start, or
    /// since the last refusal that was for a sleep, as this one is when `held`,
    /// or the next pause would reach the thread's call deadline, so that the
    /// refusal, not the deadline, ends the request.
    pub(crate) fn pause(&mut self, held: bool) -> bool {
        if held {
            self.started = crate::time::Instant::now();
        }
        let ms = |d: crate::time::Duration| u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
        let left = call_time_left().map(ms);
        let Some(pause) =
            ipc::viewd_labels::busy_pause(self.pause, ms(self.started.elapsed()), left)
        else {
            return false;
        };
        self.pause = pause;
        crate::thread::sleep(crate::time::Duration::from_millis(pause));
        true
    }
}

/// [`deadline_call`] of a request procmgr may refuse `BUSY` while the
/// sender, or other senders, have requests waiting on servers they chose
/// (`ipc::procmgr_busy`): sent again with the capabilities each refusal
/// carries back, after a pause, until procmgr answers otherwise or the
/// thread's call deadline passes. `msg`'s capabilities are then those of the
/// last attempt, for the caller to delete.
///
/// # Safety
/// `ipc_buf` is the calling thread's registered IPC buffer page.
pub(crate) unsafe fn procmgr_busy_call(
    ep: u64,
    msg: &mut ipc::IpcMessage,
    ipc_buf: *mut u64,
) -> Result<ipc::IpcMessage, i64> {
    // SAFETY: the caller passes the registered IPC buffer page.
    unsafe { ipc::procmgr_busy::call(ep, msg, ipc_buf, call_time_left) }
}

/// The error for a runtime IPC call that failed with `code`, `what` naming
/// the call: `TimedOut` when the thread's call deadline passed first
/// (`WouldBlock`, [`deadline_call`]), `BrokenPipe` when no thread can
/// receive on the endpoint again (`NoReceiver`: the server is gone), `Other`
/// otherwise.
pub(crate) fn call_failed(code: i64, what: &'static str) -> crate::io::Error {
    let kind = if code == syscall_abi::SyscallError::WouldBlock as i64 {
        crate::io::ErrorKind::TimedOut
    } else if code == syscall_abi::SyscallError::NoReceiver as i64 {
        crate::io::ErrorKind::BrokenPipe
    } else {
        crate::io::ErrorKind::Other
    };
    crate::io::Error::new(kind, what)
}

/// `ipc::ipc_call` to memmgr, `memmgr_ep`, outside the call deadline: the
/// runtime's one call to memmgr, which no deadline bounds
/// ([`with_call_deadline`]).
///
/// # Safety
/// `ipc_buf` is the calling thread's registered IPC buffer page.
pub(crate) unsafe fn memmgr_call(
    memmgr_ep: u64,
    msg: &ipc::IpcMessage,
    ipc_buf: *mut u64,
) -> Result<ipc::IpcMessage, i64> {
    // SAFETY: the caller passes the registered IPC buffer page.
    unsafe { ipc::ipc_call(memmgr_ep, msg, ipc_buf) }
}

/// `DESTROY_PROCESS` on `process_handle`, outside the call deadline: the
/// teardown of a child a spawn created and could not finish, or whose
/// `Child` was dropped without a wait, which nothing else releases
/// ([`with_call_deadline`]).
///
/// # Safety
/// `ipc_buf` is the calling thread's registered IPC buffer page.
pub(crate) unsafe fn destroy_process_call(
    process_handle: u64,
    ipc_buf: *mut u64,
) -> Result<ipc::IpcMessage, i64> {
    let msg = ipc::IpcMessage::new(ipc::procmgr_labels::DESTROY_PROCESS);
    // SAFETY: the caller passes the registered IPC buffer page.
    unsafe { ipc::ipc_call(process_handle, &msg, ipc_buf) }
}

#[thread_local]
// restore: rebound
static SELF_THREAD_TLS: Cell<u64> = Cell::new(0);

/// Record the current thread's own Thread capability. Called by the thread
/// trampoline of a spawned thread with the cap its spawner created.
pub(crate) fn set_current_thread_cap(cap: u64) {
    SELF_THREAD_TLS.set(cap);
}

/// The current thread's own Thread capability: the one recorded by
/// [`set_current_thread_cap`] for a spawned thread, else the process's
/// initial thread ([`StartupInfo::self_thread`]), or 0 before `_start` has
/// read the startup info.
pub(crate) fn current_thread_cap() -> u64 {
    let cap = SELF_THREAD_TLS.get();
    if cap != 0 { cap } else { try_startup_info().map_or(0, |info| info.self_thread) }
}

/// Register a process-global panic-output sink. When set, std's panic
/// machinery routes panic bytes to `sink` instead of the system log
/// endpoint — covering the default hook AND the non-unwinding
/// `handle_alloc_error` / precondition paths, which share one
/// `panic_output()` chokepoint.
///
/// A process that serves the log endpoint (logd) registers a sink that
/// writes to the serial driver, so its own faults never self-IPC into the
/// endpoint it serves. Processes that leave it unset keep the default
/// log-endpoint path. `sink` must be non-allocating and must not itself
/// panic.
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub fn set_panic_sink(sink: fn(&[u8])) {
    pal_stdio::set_panic_sink(sink);
}

// ── Address-space size ──────────────────────────────────────────────────────

/// Exclusive top of this process's user half, read once by `_start` through
/// `SystemInfoType::UserVaTop` before any heap or reservation zone is placed.
/// Zero before `_start` reads it, or when the kernel did not answer.
// restore: none
static USER_VA_TOP: AtomicU64 = AtomicU64::new(0);

/// Exclusive top of this process's user half: the first virtual address the
/// kernel refuses to map (`SystemInfoType::UserVaTop`), fixed per architecture
/// and boot paging mode. `_start` reads it once; zero before that, or when the
/// kernel did not answer.
#[must_use]
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub fn user_va_top() -> u64 {
    USER_VA_TOP.load(Ordering::Acquire)
}

/// The heap, reservation-arena, and image zones sized to this process's
/// address space ([`user_va_top`]); the zones valid under every paging mode
/// while the size is unknown.
pub(crate) fn growth_zones() -> process_layout::AddressSpaceZones {
    process_layout::growth_zones(user_va_top())
}

// ── Startup storage ─────────────────────────────────────────────────────────

struct StartupCell(UnsafeCell<MaybeUninit<StartupInfo>>);

// SAFETY: the cell is written exactly once by `_start`, which runs before any
// other Rust code in the process; subsequent accesses are reads guarded by
// `STARTUP_READY`.
unsafe impl Sync for StartupCell {}

// restore: rebound
static STARTUP: StartupCell = StartupCell(UnsafeCell::new(MaybeUninit::uninit()));
// restore: none
static STARTUP_READY: AtomicBool = AtomicBool::new(false);

/// Returns a reference to the captured [`StartupInfo`] for this process.
/// `_start` installs the bundle once before user `main` runs; this accessor
/// reads it.
///
/// Panics if called before `_start` has installed the startup data. Safe to
/// call from anywhere in user `main` and thereafter.
#[must_use]
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub fn startup_info() -> &'static StartupInfo {
    try_startup_info()
        .expect("std::os::seraph::startup_info() called before _start initialised it")
}

/// Returns the captured [`StartupInfo`] if it has been installed, or `None`
/// otherwise. Useful from early panic paths that must not themselves panic.
#[must_use]
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub fn try_startup_info() -> Option<&'static StartupInfo> {
    if STARTUP_READY.load(Ordering::Acquire) {
        // SAFETY: `STARTUP_READY` is only set by `_start` after writing the
        // cell, with Release ordering matched by our Acquire load above.
        Some(unsafe { STARTUP.0.as_ref_unchecked().assume_init_ref() })
    } else {
        None
    }
}

// ── Entry point ─────────────────────────────────────────────────────────────

/// Voluntary exit code reported when `_start` aborts before user `main` runs
/// because the `ProcessInfo` ABI version is unrecognised. In the voluntary
/// range (`< EXIT_FAULT_BASE`) and distinct from plausible application codes, so
/// a supervisor sees a defined startup failure rather than a false success-`0`.
const STARTUP_FAIL_BAD_ABI: u32 = 0x0F01;

/// Voluntary exit code reported when `_start` aborts because the heap bootstrap
/// failed (typically memmgr frame-pool exhaustion). See [`STARTUP_FAIL_BAD_ABI`].
const STARTUP_FAIL_HEAP: u32 = 0x0F02;

/// Process entry point. Exported with the conventional ELF entry symbol name
/// so the linker sets `e_entry` here and procmgr jumps directly in.
///
/// `info_ptr` is the virtual address of the read-only `ProcessInfo` page,
/// delivered by procmgr in the entry register (`rdi`/`a0`). Reads the page,
/// registers the pre-mapped IPC buffer, stashes the derived [`StartupInfo`] in
/// process-global storage, then hands off to the rustc-synthesised
/// `extern "C" fn main` which in turn drives `std::rt::lang_start` and the
/// user's `fn main`. When `main` returns, this function exits the process via
/// `process_exit`, forwarding `main`'s `i32` return (the `ExitCode`/`lang_start`
/// value) so the parent's `ExitStatus` carries it; the process never re-enters
/// kernel entry code.
///
/// # Safety
///
/// Called by the kernel with `info_ptr` pointing at a valid `ProcessInfo` page
/// and a pre-mapped IPC buffer at the VA it records. The function itself is safe
/// to export.
#[unsafe(no_mangle)]
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub extern "C" fn _start(info_ptr: u64) -> ! {
    // SAFETY: procmgr maps a valid `ProcessInfo` page and delivers its VA in
    // `info_ptr` before starting the first thread; the page remains mapped for
    // the process's lifetime.
    let info = unsafe { process_info_ref(info_ptr) };

    if info.version != PROCESS_ABI_VERSION {
        syscall::process_exit(STARTUP_FAIL_BAD_ABI);
    }

    // Learn the address space's size before stdio, the heap, or anything else
    // places a heap or reservation zone (`growth_zones`). A kernel that
    // does not answer leaves zero, which selects the zones valid in every
    // paging mode.
    USER_VA_TOP.store(syscall::user_va_top().unwrap_or(0), Ordering::Release);

    // SAFETY: `ipc_buffer_vaddr` is the page the creator mapped for the main
    // thread and created it with, outside every image, stack, heap and TLS
    // mapping (docs/userspace-memory-model.md).
    unsafe { set_current_ipc_buf(info.ipc_buffer_vaddr as *mut u64) };

    // Build the argv and env slices from the argv/env region procmgr mapped
    // after the ProcessInfo page. Each offset is a byte offset from the page
    // base; `blob_span` confines the slice to the region's largest extent.
    // Any inconsistency (bogus ABI version, a span outside the region) falls
    // through to an empty slice rather than an out-of-bounds read.
    let region_end = process_abi::ARGV_ENV_REGION_OFFSET + process_abi::ARGV_ENV_MAX_BYTES;
    let blob = |offset: u64, bytes: u64, count: u64| -> &'static [u8] {
        match argv_env::blob_span(
            offset,
            bytes,
            count,
            process_abi::ARGV_ENV_REGION_OFFSET,
            region_end,
        ) {
            Some((offset, len)) => {
                // SAFETY: the creator maps the region's pages read-only for
                // the process's lifetime, covering every byte of each blob
                // it records, and `blob_span` keeps the slice inside the
                // region, clear of every other surface the layout places.
                // Bytes are plain data.
                unsafe { core::slice::from_raw_parts((info_ptr as usize + offset) as *const u8, len) }
            }
            None => &[],
        }
    };
    let args_blob = blob(info.args_offset, info.args_bytes, info.args_count);
    let env_blob = blob(info.env_offset, info.env_bytes, info.env_count);

    let startup = StartupInfo {
        ipc_buffer: info.ipc_buffer_vaddr as *mut u8,
        creator_endpoint: info.creator_endpoint_cap,
        self_thread: info.self_thread_cap,
        self_aspace: info.self_aspace_cap,
        self_cspace: info.self_cspace_cap,
        sched_control_cap: info.sched_control_cap,
        initial_priority: info.initial_priority,
        procmgr_endpoint: info.procmgr_endpoint_cap,
        memmgr_endpoint: info.memmgr_endpoint_cap,
        service_registry_cap: info.service_registry_cap,
        stdin_memory_cap: info.stdin_memory_cap,
        stdout_memory_cap: info.stdout_memory_cap,
        stderr_memory_cap: info.stderr_memory_cap,
        system_root_cap: info.system_root_cap,
        current_dir_cap: info.current_dir_cap,
        stdin_data_notification_cap: info.stdin_data_notification_cap,
        stdin_space_notification_cap: info.stdin_space_notification_cap,
        stdout_data_notification_cap: info.stdout_data_notification_cap,
        stdout_space_notification_cap: info.stdout_space_notification_cap,
        stderr_data_notification_cap: info.stderr_data_notification_cap,
        stderr_space_notification_cap: info.stderr_space_notification_cap,
        log_send_cap: info.log_send_cap,
        tls_template_vaddr: info.tls_template_vaddr,
        tls_template_filesz: info.tls_template_filesz,
        tls_template_memsz: info.tls_template_memsz,
        tls_template_align: info.tls_template_align,
        args_blob,
        args_count: info.args_count as usize,
        env_blob,
        env_count: info.env_count as usize,
        stack_top_vaddr: info.stack_top_vaddr,
        stack_pages: info.stack_pages,
        pager_endpoint_cap: info.pager_endpoint_cap,
        pager_badge: info.pager_badge,
        main_tls_vaddr: info.main_tls_vaddr,
    };

    PROCESS_INFO_VA.store(info_ptr, Ordering::Release);

    // A process a restore created resumes its checkpoint's quiesce point
    // instead of running `main` (`restore_entry`).
    if info.restore_sp != 0 {
        restore_entry(info, startup);
    }

    // SAFETY: single writer; we are the only code running at this point.
    unsafe { STARTUP.0.as_mut_unchecked().write(startup) };
    STARTUP_READY.store(true, Ordering::Release);

    // Wire the object-slab refill path against memmgr before anything maps:
    // a funded map (`mem_map_funded`: a child's stdio ring pages below, the
    // heap floor) tops the page-table pool up from memory the slab requests,
    // and allocates nothing, so it can run before the heap exists. Cap-create
    // syscalls retype out of a slab Memory cap acquired lazily on first use.
    // Zero `memmgr_endpoint_cap` (memmgr itself, init, or something earlier in
    // the chain) leaves the path unwired.
    if info.memmgr_endpoint_cap != 0 {
        pal_alloc::object_slab_init(info.memmgr_endpoint_cap);
    }

    // Wire the three stdio pipes before the heap bootstrap. Each
    // direction takes (memory_cap, data_notification_cap, space_notification_cap);
    // zero memory caps are tolerated (writes silently drop / reads
    // return EOF), matching the "no pipe attached" state for processes
    // born without `Stdio::piped()`.
    pal_stdio::stdio_init(
        info.stdin_memory_cap,
        info.stdin_data_notification_cap,
        info.stdin_space_notification_cap,
        info.stdout_memory_cap,
        info.stdout_data_notification_cap,
        info.stdout_space_notification_cap,
        info.stderr_memory_cap,
        info.stderr_data_notification_cap,
        info.stderr_space_notification_cap,
        info.self_aspace_cap,
    );

    // Install the pre-seeded badged log SEND cap procmgr placed in
    // ProcessInfo. `seraph::log!` uses it directly with no discovery
    // roundtrip. Zero is tolerated (the macro silently drops in
    // processes without a logger).
    ::log::install_badged_cap(info.log_send_cap);
    // Each log call is bounded by its thread's call deadline too.
    ::log::install_time_left(call_time_left);
    // A thread that holds its log lines queues them (`log::hold`).
    ::log::install_hold_source(crate::os::seraph::log::with_held);
    // The most verbose level `seraph::log!` sends: the one the process's
    // `SERAPH_LOG` environment entry names, read once here, else info.
    if let Some(level) = argv_env::env_value(env_blob, info.env_count as usize, ::log::LEVEL_ENV_KEY)
        .and_then(::log::parse_level)
    {
        ::log::set_max_level(level);
    }

    // Install the per-process svcmgr SEND cap into the registry-client
    // cache. Zero is tolerated (processes spawned before svcmgr exists,
    // or whose parent did not derive the cap, see lookups return
    // `None`).
    ::registry_client::install_registry_cap(info.service_registry_cap);

    // Stash the system-root namespace cap so `std::fs` (or any other
    // namespace-walking surface) can reach it. Zero passes through
    // unchanged — `root_dir_cap()` returning 0 means "no system root
    // attached", and the reading side degrades.
    set_root_dir_cap(info.system_root_cap);
    // Same for the cwd cap. Zero means "no cwd attached"; relative
    // paths through `std::fs` return `Unsupported` until set.
    set_current_dir_cap(info.current_dir_cap);

    // Bootstrap the heap so `fn main()` can allocate from its first line
    // (lazy `LineWriter` behind `std::io::stdout`, `String::new`, any `Vec`
    // push, etc.). Zero `memmgr_endpoint_cap` means we are memmgr itself,
    // init, or something earlier in the chain; such processes manage their
    // own storage and do not use std collections.
    //
    // Hard-fail with a visible diagnostic when bootstrap attempts to run
    // but memmgr refuses (frame-pool exhaustion is the common cause). An
    // uninitialised heap surfaces later as a cryptic `handle_alloc_error`
    // deep inside `lang_start`; exiting here puts the failure in context.
    if info.memmgr_endpoint_cap != 0 {
        let ok = pal_alloc::heap_bootstrap(
            info.memmgr_endpoint_cap,
            info.self_aspace_cap,
        );
        if !ok {
            // SAFETY: `_start` registered `info.ipc_buffer_vaddr` and
            // installed it as `current_ipc_buf` above.
            unsafe { ::log::emit(
                current_ipc_buf(),
                ::ipc::stream_labels::LEVEL_ERROR,
                format_args!(
                    "std::os::seraph: FATAL: heap_bootstrap failed (memmgr_ep={}); \
                     likely memmgr frame-pool exhaustion — aborting",
                    info.memmgr_endpoint_cap,
                ),
            ) };
            syscall::process_exit(STARTUP_FAIL_HEAP);
        }
        // Register for memmgr's memory-pressure signal, so every std process
        // can wait on it with no call of its own. A failure leaves the
        // process unregistered; nothing else depends on it.
        pal_alloc::register_pressure();
        // Take the CSpace slot reserve, from which a grant whose reply finds
        // no free slot grows the CSpace. A refused request leaves the process
        // without one until a top-up takes it.
        pal_alloc::refill_cspace_reserve();

        // The cwd's path, as the spawner named it in the `PWD` entry
        // (`argv_env::WORKING_DIR_KEY`), so `std::env::current_dir` reports it
        // from `main`'s first line. Read once the heap exists, since the path
        // is held as a `PathBuf`, and only with a cwd cap, the directory the
        // path names. It is not checked against the cap: the spawner chose
        // both, and a walk to compare them would cost every start a lookup.
        if info.current_dir_cap != 0 {
            if let Some(path) =
                argv_env::env_value(env_blob, info.env_count as usize, argv_env::WORKING_DIR_KEY)
                    .and_then(argv_env::working_dir)
            {
                *CURRENT_DIR_PATH.lock().unwrap_or_else(|p| p.into_inner()) =
                    Some(PathBuf::from(path));
            }
        }
    }

    // In a demand-paged process, let the main-thread stack grow on demand below
    // the pages the loader mapped. A failure leaves the stack at its committed
    // size, an overflow of which faults as before; nothing else depends on it.
    if info.pager_endpoint_cap != 0 {
        let _ = register_main_stack_growth(info.stack_top_vaddr, info.stack_pages);
    }

    // Take the creator's named rounds, so what it serves by name is found from
    // `main`'s first line (`bootstrap_cap`). A creator of the program's own
    // rounds (`CREATOR_ROUNDS_OWN`, any value but the named one) is left to
    // the program.
    if info.creator_rounds == process_abi::CREATOR_ROUNDS_NAMED && info.creator_endpoint_cap != 0 {
        take_named_rounds(info.creator_endpoint_cap);
    }

    unsafe extern "C" {
        fn main(argc: isize, argv: *const *const u8) -> i32;
    }

    // SAFETY: `main` is rustc-synthesised for any bin crate that defines
    // `fn main` (i.e., not `#![no_main]`). It invokes `lang_start` and the
    // user's `fn main`, returning the `ExitCode`/`lang_start` value as `i32`.
    let code = unsafe { main(0, core::ptr::null()) };

    // Close every File main left open, so the fs driver drops its opens.
    crate::sys::fs::close_open_files();

    // Close stdio pipes before exit so the close protocol fires
    // (header `closed` flag + notification kick) and any parent blocked on
    // a read/write returns cleanly.
    pal_stdio::close_all();

    // Exit the process carrying `main`'s code; the kernel encodes it into the
    // exit reason so the parent's `ExitStatus` reflects it.
    syscall::process_exit(code as u32);
}

/// The restore entry (docs/checkpoint-restore.md § Restore entry and handle
/// rebinding): in a process a restore created, rebind each runtime state that
/// names a capability of the captured process to the new process's caps,
/// using none of the captured ones, then resume the quiesce point the
/// checkpoint was taken at, where `checkpoint::quiesce` returns
/// `Restored`. `_start` runs it below the restore stack pointer, on the
/// restored stack, once it has registered the IPC buffer and read `startup`
/// from the new `ProcessInfo`. It runs on the process's one thread, and no
/// runtime lock is held: the quiesce point holds none, nor does a runtime
/// thread at its wait, where the point has every one of them, the log sender
/// by a drain (`checkpoint::quiesce`), and the threads of the captured
/// process are not in this one. Every runtime static the restore must not
/// keep as captured is reset here or by a function called here, which the `src-restore-class` rule of `cargo xtask lint-docs` checks
/// (runtime/ruststd/README.md § Restore classes).
// restore: entry
fn restore_entry(info: &process_abi::ProcessInfo, startup: StartupInfo) -> ! {
    // SAFETY: the one thread; the startup info is read through
    // `startup_info`, and none of its borrows is live across the write
    // (docs/checkpoint-restore.md § Restore entry and handle rebinding).
    unsafe { STARTUP.0.as_mut_unchecked().write(startup) };
    checkpoint::count_restore();
    SELF_THREAD_TLS.set(0);
    // The allocator first: the steps after it retype and map through its
    // slabs, which then draw on the new process's memmgr.
    pal_alloc::rebind_alloc(info.memmgr_endpoint_cap, info.self_aspace_cap);
    pal_stdio::rebind_stdio(
        info.stdin_memory_cap,
        info.stdin_data_notification_cap,
        info.stdin_space_notification_cap,
        info.stdout_memory_cap,
        info.stdout_data_notification_cap,
        info.stdout_space_notification_cap,
        info.stderr_memory_cap,
        info.stderr_data_notification_cap,
        info.stderr_space_notification_cap,
        info.self_aspace_cap,
    );
    crate::sys::thread::rebind_threads();
    crate::sys::fs::rebind_fs_sessions();
    crate::sys::time::rebind_timed();
    ::log::rebind_log(info.log_send_cap);
    log::rebind_log_sender();
    ::registry_client::install_registry_cap(info.service_registry_cap);
    PROCESS_INFO_VA.store(core::ptr::from_ref(info).addr() as u64, Ordering::Release);
    ROOT_DIR_CAP.store(info.system_root_cap, Ordering::Release);
    CURRENT_DIR_CAP.store(info.current_dir_cap, Ordering::Release);
    // The path named the captured process's cwd cap, as at a fresh start.
    *CURRENT_DIR_PATH.lock().unwrap_or_else(crate::sync::PoisonError::into_inner) = None;
    crate::sys::random::reseed_hashmap_keys();
    // The captured process's named caps are slots of its CSpace, and a
    // restore takes no named rounds.
    BOOTSTRAP_NAMES.lock().unwrap_or_else(crate::sync::PoisonError::into_inner).clear();
    // Take anew what a fresh `_start` takes after the heap bootstrap; the
    // heap itself is kept.
    if info.memmgr_endpoint_cap != 0 {
        pal_alloc::register_pressure();
        pal_alloc::refill_cspace_reserve();
    }
    // SAFETY: `restore_sp` is the resume record `quiesce` saved on this
    // stack, which the restore brought back with the frames above it.
    unsafe { checkpoint::__seraph_checkpoint_resume(info.restore_sp, checkpoint::RESUMED) }
}

// ── Bootstrap caps found by name ────────────────────────────────────────────

/// The most capabilities the runtime keeps from its creator's named rounds;
/// an entry past it, or under a name already kept, is deleted on arrival.
pub(crate) const BOOTSTRAP_NAMES_MAX: usize = 32;

/// The capabilities the creator's named rounds gave this process, each under
/// its name (`ipc::bootstrap`, named rounds), taken by `_start` before
/// `main` when `ProcessInfo.creator_rounds` is `CREATOR_ROUNDS_NAMED`.
/// They are slots of this process's `CSpace`, so `restore_entry` clears it.
// restore: rebound
static BOOTSTRAP_NAMES: Mutex<::ipc::bootstrap::NameTable<BOOTSTRAP_NAMES_MAX>> =
    Mutex::new(::ipc::bootstrap::NameTable::new());

/// Drain the named rounds the creator serves on `creator` into
/// [`BOOTSTRAP_NAMES`]. A failed drain keeps none of the round's caps, and
/// is logged; `main` runs without them.
fn take_named_rounds(creator: u64) {
    let ipc_buf = current_ipc_buf();
    if ipc_buf.is_null() {
        return;
    }
    let mut names = BOOTSTRAP_NAMES.lock().unwrap_or_else(|p| p.into_inner());
    // SAFETY: `_start` registered `ipc_buf` as this thread's IPC buffer and
    // installed it as `current_ipc_buf`; no other thread runs yet.
    let taken = unsafe { ::ipc::bootstrap::request_named(creator, ipc_buf, &mut names) };
    drop(names);
    if let Err(code) = taken {
        // SAFETY: as above.
        unsafe {
            ::log::emit(
                ipc_buf,
                ::ipc::stream_labels::LEVEL_WARN,
                format_args!("std::os::seraph: the creator's named rounds failed (code {code:#x})"),
            )
        };
    }
}

/// The capability this process was given under `name`: by its creator in
/// its named rounds, which `_start` takes before `main`, or else by the
/// view installer in its granted table, which `ProcessInfo` holds
/// (runtime/ruststd/README.md § Bootstrap caps). The capability stays the
/// runtime's entry: a caller that deletes it, or moves it away, leaves the
/// name naming an empty slot. `None` when neither names it: no round named
/// it, the process's creator serves no named rounds or the rounds failed, and
/// no view installer granted it. Nothing of either reaches a child the
/// process spawns unless the process passes it.
#[must_use]
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub fn bootstrap_cap(name: &str) -> Option<u64> {
    let named = BOOTSTRAP_NAMES.lock().unwrap_or_else(|p| p.into_inner()).get(name.as_bytes());
    named.or_else(|| process_info()?.granted_cap(name.as_bytes()))
}

/// This process's `ProcessInfo` page, once `_start` has recorded its address
/// ([`process_info_va`]); `None` before.
pub(crate) fn process_info() -> Option<&'static process_abi::ProcessInfo> {
    let va = process_info_va();
    // SAFETY: a non-zero `PROCESS_INFO_VA` is the address of this process's
    // `ProcessInfo` page, which `_start` (or a restore's entry) recorded and
    // which stays mapped read-only for the process's lifetime.
    (va != 0).then(|| unsafe { process_info_ref(va) })
}

/// The identifier [`own_app`] answers, once procmgr's answer was definite:
/// `Some(None)` in a process it records none on.
// restore: none
static OWN_APP: crate::sync::OnceLock<Option<String>> = crate::sync::OnceLock::new();

/// The identifier of the app this process belongs to, as procmgr records it
/// (`QUERY_IDENTITY`, `IDENTITY_OF_APP`): the app whose entry made it, a
/// program of that app's own included, or for an agent
/// (`procmgr_labels::CREATE_UNSEALED`) its creator's app, whose view, and so
/// whose bundle and `/self`, it shares. It names the app's tree at
/// `/apps/<identifier>` in the view, by which a working directory under
/// `/self` is named in the session (`argv_env::app::write_canonical_cwd`).
/// `None` in a process that holds no bundle: neither an app's entry nor an
/// app's agent made it.
///
/// # Errors
///
/// The `QUERY_IDENTITY` call's failure (`call_failed`), or `Other` for an
/// answer that is not one; the next call asks again.
pub(crate) fn own_app() -> crate::io::Result<Option<&'static str>> {
    if let Some(known) = OWN_APP.get() {
        return Ok(known.as_deref());
    }
    let unanswered = || crate::io::Error::other("std::os::seraph: procmgr gave no identity answer");
    if process_info().ok_or_else(unanswered)?.bundle_cap == 0 {
        return Ok(OWN_APP.get_or_init(|| None).as_deref());
    }
    let known = recorded_identifier()?;
    Ok(OWN_APP.get_or_init(|| known).as_deref())
}

/// The identifier procmgr records on this process (`QUERY_IDENTITY`,
/// `IDENTITY_OF_APP`): its own app's, or for an agent its creator's; `None`
/// when it records none.
///
/// # Errors
///
/// As [`own_app`].
fn recorded_identifier() -> crate::io::Result<Option<String>> {
    let unanswered = || crate::io::Error::other("std::os::seraph: procmgr gave no identity answer");
    let procmgr = try_startup_info().ok_or_else(unanswered)?.procmgr_endpoint;
    let ipc_buf = current_ipc_buf();
    if procmgr == 0 || ipc_buf.is_null() {
        return Err(unanswered());
    }
    let query = ::ipc::IpcMessage::builder(::ipc::procmgr_labels::QUERY_IDENTITY)
        .word(0, ::ipc::procmgr_labels::IDENTITY_OF_APP)
        .build();
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
    let reply = unsafe { deadline_call(procmgr, &query, ipc_buf) }
        .map_err(|code| call_failed(code, "std::os::seraph: QUERY_IDENTITY failed"))?;
    for &cap in reply.caps() {
        let _ = syscall::cap_delete(cap);
    }
    if reply.label != ::ipc::procmgr_errors::SUCCESS {
        return Err(unanswered());
    }
    let known = match ::ipc::procmgr_labels::IdentityAnswer::decode(&reply).ok_or_else(unanswered)? {
        ::ipc::procmgr_labels::IdentityAnswer::Recorded(record) => {
            Some(String::from_utf8(record.identifier.to_vec()).map_err(|_| unanswered())?)
        }
        ::ipc::procmgr_labels::IdentityAnswer::Unrecorded => None,
    };
    Ok(known)
}

// Force the linker to keep `_start` in the final binary even when the std
// rlib is otherwise dead-code-stripped. Rlibs are archives of object files
// pulled in by undefined-symbol resolution; the linker does resolve `_start`
// as the default ELF entry, but on some link configurations it is possible
// for the object containing `_start` to be dropped before that resolution
// pass. `#[used]` plus an explicit reference from a static bakes the
// reference into `.data` and guarantees retention.
#[used]
#[cfg_attr(target_os = "seraph", unsafe(link_section = ".data.rel.ro"))]
// restore: none
static _START_REF: unsafe extern "C" fn(u64) -> ! = _start;

// ── Public helpers surfaced on std::os::seraph ──────────────────────────────

/// Initialise the process heap against memmgr.
///
/// `_start` calls this before `main`, with `ProcessInfo.memmgr_endpoint_cap`
/// as `memmgr_ep`, whenever that cap is non-zero. Only the first call does
/// work; a later call returns whether that first call installed the heap.
///
/// `self_aspace` is the process's own `AddressSpace` cap slot. The
/// bootstrap IPC round uses the calling thread's registered IPC buffer
/// (read from TLS via [`current_ipc_buf`]); `_start` populates that
/// slot before invoking `heap_bootstrap`.
///
/// Returns `true` if the heap is usable after this call.
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub fn heap_bootstrap(memmgr_ep: u64, self_aspace: u64) -> bool {
    pal_alloc::heap_bootstrap(memmgr_ep, self_aspace)
}

/// Returns `true` once `heap_bootstrap` has completed successfully.
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub fn heap_is_initialized() -> bool {
    pal_alloc::heap_is_initialized()
}

/// Abort the calling thread via `SYS_THREAD_EXIT`.
///
/// Preserved as a convenience for services that want an explicit terminator
/// without going through `std::process::exit`.
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub fn abort_thread() -> ! {
    pal_alloc::abort_thread()
}

// ── The ProcessInfo page ────────────────────────────────────────────────────

/// The address of this process's `ProcessInfo` page, which `_start` is
/// given; a restore's entry rebinds it to the new process's page.
// restore: rebound
static PROCESS_INFO_VA: AtomicU64 = AtomicU64::new(0);

/// The address of this process's `ProcessInfo` page, mapped read-only for
/// the process's lifetime, whose layout `abi/process-abi` defines
/// (`process_abi::process_info_ref` reads it); zero before `_start` ran.
/// The page holds what the creator handed this process, the view installer's
/// granted table among it, and its address gives no authority the page's
/// capabilities do not.
#[must_use]
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub fn process_info_va() -> u64 {
    PROCESS_INFO_VA.load(Ordering::Acquire)
}

// ── System root namespace cap ──────────────────────────────────────────────
//
// Badged SEND on vfsd's namespace endpoint addressing the synthetic
// system root (`NodeId::ROOT`). `_start` reads
// `ProcessInfo.system_root_cap` and installs it here; namespace-walking
// code (`std::fs::File::open` once converted, plus any cap-native
// service code) reads it via [`root_dir_cap`]. Zero means "no system
// root attached" — the reading side degrades.

// restore: rebound
static ROOT_DIR_CAP: crate::sync::atomic::AtomicU64 =
    crate::sync::atomic::AtomicU64::new(0);

// restore: rebound
static CURRENT_DIR_CAP: crate::sync::atomic::AtomicU64 =
    crate::sync::atomic::AtomicU64::new(0);

// String-form mirror of the cwd cap. Held under a Mutex so that
// `set_current_dir` updates the cap and the path atomically (readers
// of the pair never see a torn (new cap, old path) intermediate).
//
// `_start` installs `CURRENT_DIR_CAP` from `ProcessInfo.current_dir_cap`,
// which carries no path string, and records the path the spawner named in
// the `PWD` entry, when it names one (`std::process::Command` does whenever
// it knows the child's cwd path). `None` is the state with no such entry:
// until the process calls `set_current_dir`, `current_dir_path()` returns
// `None` and `std::env::current_dir()` reports `Unsupported`.
// restore: rebound
static CURRENT_DIR_PATH: Mutex<Option<PathBuf>> = Mutex::new(None);

/// Install the process-wide root-directory namespace cap. Called by
/// `_start` from `ProcessInfo.system_root_cap`. Demoted to crate-internal
/// visibility because the only legitimate writer is std's own startup
/// path; tier-2 callers must obtain a namespace cap through the spawner
/// (`procmgr_labels::CONFIGURE_NAMESPACE`), not by overwriting this slot.
pub(crate) fn set_root_dir_cap(cap: u64) {
    ROOT_DIR_CAP.store(cap, crate::sync::atomic::Ordering::Release);
}

/// Read the installed root-directory namespace cap, or zero if unset.
/// Used by namespace-walking code to anchor `NS_LOOKUP` walks.
#[must_use]
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub fn root_dir_cap() -> u64 {
    ROOT_DIR_CAP.load(crate::sync::atomic::Ordering::Acquire)
}

/// Install the process-wide current-directory namespace cap. Called by
/// `_start` from `ProcessInfo.current_dir_cap` and by
/// `std::env::set_current_dir`; both writers are inside std. Tier-2
/// callers update cwd via `std::env::set_current_dir` (which performs
/// the namespace walk and stores the result here).
pub(crate) fn set_current_dir_cap(cap: u64) {
    CURRENT_DIR_CAP.store(cap, crate::sync::atomic::Ordering::Release);
}

/// Read the installed current-directory namespace cap, or zero if
/// unset. Used by relative-path resolution in `std::fs`.
#[must_use]
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub fn current_dir_cap() -> u64 {
    CURRENT_DIR_CAP.load(crate::sync::atomic::Ordering::Acquire)
}

/// Snapshot of the cwd path string: the one the most recent successful
/// `set_current_dir` recorded, or else the one the spawner named in the
/// `PWD` entry at start. Returns `None` while neither exists — the startup
/// cap installed from `ProcessInfo.current_dir_cap` carries no string label.
///
/// Backs `std::env::current_dir()` on seraph through
/// `crate::sys::env::seraph::getcwd`.
pub(crate) fn current_dir_path() -> Option<PathBuf> {
    CURRENT_DIR_PATH
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .clone()
}

/// A copy of the cwd cap in `cspace`, with `rights`, and the path recorded
/// for it, taken under the path lock, so the pair is the one
/// [`set_current_dir`] last installed even while another thread changes
/// directory: `set_current_dir` swaps the cap and the path under the same
/// lock and deletes the cap it replaced only after releasing it. The copy is
/// the caller's to delete. `(0, None)` with no cwd cap, or when the copy
/// fails; the path is `None` without a recorded one.
pub(crate) fn current_dir_copy(cspace: u64, rights: u64) -> (u64, Option<PathBuf>) {
    let guard = CURRENT_DIR_PATH.lock().unwrap_or_else(|p| p.into_inner());
    let cap = CURRENT_DIR_CAP.load(crate::sync::atomic::Ordering::Acquire);
    if cap == 0 {
        return (0, None);
    }
    match syscall::cap_copy(cap, cspace, rights) {
        Ok(slot) => (slot, guard.clone()),
        Err(_) => (0, None),
    }
}

/// Walk `path` from `root_dir_cap()` and install the resolved
/// directory cap as the process-wide current-directory cap. Also
/// records `path` as the string mirror returned by
/// [`current_dir_path`]; the cap and the path are updated under one
/// held lock so concurrent readers never observe a (new cap, old
/// path) intermediate.
///
/// The seraph-native cwd primitive: cwd is a held cap, with a path
/// string kept alongside only for `std::env::current_dir()` to echo.
/// The existing cap (if any) is `cap_delete`'d and replaced.
///
/// `std::env::set_current_dir(impl AsRef<Path>)` delegates to this
/// function on seraph via the env-imp dispatch overlay; this remains
/// the direct entry point for cap-native callers who already hold a
/// `&str` path.
///
/// # Errors
/// - `Unsupported` if `root_dir_cap()` is zero.
/// - Errors from the namespace walk (`NotFound`, `PermissionDenied`,
///   `NotADirectory`).
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub fn set_current_dir(path: &str) -> crate::io::Result<()> {
    let root = root_dir_cap();
    if root == 0 {
        return Err(crate::io::Error::new(
            crate::io::ErrorKind::Unsupported,
            "seraph: set_current_dir called with no root_dir_cap configured",
        ));
    }
    let ipc_buf = current_ipc_buf();
    if ipc_buf.is_null() {
        return Err(crate::io::Error::other(
            "seraph: set_current_dir called before IPC buffer registered",
        ));
    }
    let walked = crate::sys::fs::walk_path_to_dir(root, path, ipc_buf)?;
    let mut guard = CURRENT_DIR_PATH.lock().unwrap_or_else(|p| p.into_inner());
    let prev = CURRENT_DIR_CAP.swap(walked.dir_cap, crate::sync::atomic::Ordering::AcqRel);
    *guard = Some(PathBuf::from(path));
    drop(guard);
    if prev != 0 {
        let _ = syscall::cap_delete(prev);
    }
    Ok(())
}

/// Walk `path` from the supplied namespace cap via `NS_LOOKUP` and return
/// the resolved file's badged SEND cap and its size hint.
///
/// Each non-final path component must resolve to a directory; the final
/// component must resolve to a file. The returned cap is freshly derived
/// — caller takes ownership and must `cap_delete` when done. On any
/// error no cap is returned.
///
/// Used by services that hold an attenuated namespace cap and need to
/// resolve a binary path before issuing `procmgr_labels::CREATE_FROM_FILE`.
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub fn namespace_lookup_file(root_cap: u64, path: &str) -> crate::io::Result<(u64, u64)> {
    let ipc_buf = current_ipc_buf();
    if ipc_buf.is_null() {
        return Err(crate::io::Error::other("seraph: IPC buffer not registered"));
    }
    let walked = crate::sys::fs::walk_path_to_file(root_cap, path, ipc_buf)?;
    Ok((walked.file_cap, walked.size))
}

/// Walk `path` from the supplied namespace cap via `NS_LOOKUP`,
/// requesting `requested_rights` per hop, and return the resolved
/// directory's badged SEND cap.
///
/// Every hop (including the final) must resolve to a directory. The
/// returned cap carries at most `requested_rights` intersected with
/// each parent's rights and each entry's `max_rights` — see
/// `shared/namespace-protocol`. Used by spawners that walk-and-
/// attenuate a subtree cap before installing it on a child via
/// `CONFIGURE_NAMESPACE`. Callers wanting the full rights chain pass
/// `0xFFFF`. A path with no components (empty or `/`) names the anchor
/// itself, which no hop narrows: it resolves to a copy of `root_cap` only
/// when `requested_rights` includes every defined namespace right, and to
/// `InvalidInput` otherwise.
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub fn namespace_lookup_dir(
    root_cap: u64,
    path: &str,
    requested_rights: u64,
) -> crate::io::Result<u64> {
    let ipc_buf = current_ipc_buf();
    if ipc_buf.is_null() {
        return Err(crate::io::Error::other("seraph: IPC buffer not registered"));
    }
    let walked =
        crate::sys::fs::walk_path_to_dir_with_rights(root_cap, path, requested_rights, ipc_buf)?;
    Ok(walked.dir_cap)
}

// ── Verified data files (procmgr's READ_VERIFIED) ──────────────────────────

/// A data file procmgr read and verified for this process
/// (`procmgr_labels::READ_VERIFIED`, docs/signing.md § Verifier Discipline):
/// its verified body, mapped read-only from frames on this process's memmgr
/// account that no other process but memmgr holds a cap on. Dropping it
/// unmaps the frames, deletes the cap and returns the frames to memmgr
/// (`RELEASE_MEMORY_CAPS`).
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub struct VerifiedData {
    range: Option<ReservedRange>,
    pages: u64,
    len: usize,
    cap: u64,
    region: u64,
    /// The SHA-512 of the body, which procmgr's verification checked.
    digest: [u8; 64],
    /// The pin of the trust anchor that verified the file.
    pin: [u8; 64],
    /// The run's cap, which a quiesce point refuses.
    _held: checkpoint::Held<{ checkpoint::CAP }>,
}

#[stable(feature = "seraph_ext", since = "1.0.0")]
impl VerifiedData {
    /// The verified body: the bytes the file was signed over, its trailer
    /// excluded.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        let Some(range) = &self.range else {
            return &[];
        };
        // SAFETY: `read_verified` mapped the run's `pages` pages read-only
        // from `va_start` before it built `self`, and `len` is at most those
        // pages' bytes (checked there); no process holds a cap that can write
        // the frames (procmgr derived a map-only cap and deleted its own), and
        // the slice borrows `self`, so it ends before `Drop` unmaps them.
        unsafe { crate::slice::from_raw_parts(range.va_start() as *const u8, self.len) }
    }

    /// The slot of the Memory cap on the run, which carries `RIGHTS_MEM_MAP`
    /// alone and holds the whole file procmgr verified, its trailer after the
    /// body. The value keeps the slot and deletes it when dropped: a caller
    /// that hands the run on, such as a `CREATE_PROCESS` of a verified
    /// driver image, sends a copy it derives, never this slot.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    #[must_use]
    pub fn cap(&self) -> u64 {
        self.cap
    }

    /// The SHA-512 of the body: the signed attribute procmgr's verification
    /// compared with the hash of the bytes it read
    /// (`procmgr_labels::READ_VERIFIED_DIGEST_WORD`). A directory index's
    /// line is compared with it (docs/signing.md § Configuration, Directory
    /// index), with no second hash of the body.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    #[must_use]
    pub fn body_digest(&self) -> &[u8; 64] {
        &self.digest
    }

    /// The pin of the trust anchor the file's record chained to: the SHA-512
    /// of its public key (docs/signing.md § Trust Store), as procmgr's reply
    /// gives it (`procmgr_labels::READ_VERIFIED_PIN_WORD`). A reader that
    /// admits the file only from given roots compares it with their pins;
    /// procmgr takes no expected root.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    #[must_use]
    pub fn root_pin(&self) -> &[u8; 64] {
        &self.pin
    }
}

#[stable(feature = "seraph_ext", since = "1.0.0")]
impl Drop for VerifiedData {
    fn drop(&mut self) {
        let self_aspace = startup_info().self_aspace;
        let mut unmapped = true;
        if let Some(range) = self.range.take() {
            // SAFETY: the span is this value's own reservation, which only
            // `bytes`'s borrows of `self` reach, and none is live here.
            unmapped = unsafe { syscall::mem_unmap(self_aspace, range.va_start(), self.pages) }
                .is_ok();
            if unmapped {
                unreserve_pages(range);
            }
        }
        let _ = syscall::cap_delete(self.cap);
        let ipc_buf = current_ipc_buf();
        let memmgr_ep = startup_info().memmgr_endpoint;
        // A run still mapped would sit on memmgr's deferred list; it is left
        // on the account instead, which this process's exit releases.
        if unmapped && !ipc_buf.is_null() && memmgr_ep != 0 {
            let msg = ipc::IpcMessage::builder(ipc::memmgr_labels::RELEASE_MEMORY_CAPS)
                .word(0, 1)
                .word(1, self.region)
                .build();
            // SAFETY: current_ipc_buf returns the registered IPC buffer page;
            // a release is safe to repeat (memmgr ignores an id it has
            // taken back).
            let _ = unsafe { memmgr_call_until_answered(memmgr_ep, &msg, ipc_buf) };
        }
    }
}

/// The role a file read through [`read_verified`] must be signed in
/// (docs/signing.md § Signed Attributes).
#[stable(feature = "seraph_ext", since = "1.0.0")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VerifiedRole {
    /// A data file: a platform description table, a test fixture.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    Data,
    /// A policy-bearing configuration file, or a configuration directory's
    /// index.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    Configuration,
    /// A driver image whose declaration the reader parses before it creates
    /// the driver from the same run (docs/driver-binding.md § Driver
    /// Declarations); procmgr admits it only from a process whose signature
    /// policy loads drivers.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    Driver,
    /// A file of a machine's provisioning statement, or its index.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    MachineConfiguration,
    /// An owner's trust file, the index of its trust directory, or its set.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    OwnerTrust,
    /// A file signed in boot-configuration: the per-machine storage
    /// statement, or the bundle's boot policy or its index as a machine's
    /// local signer signs them.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    BootConfiguration,
}

impl VerifiedRole {
    /// The role word of a `READ_VERIFIED` request for this role.
    const fn word(self) -> u64 {
        match self {
            Self::Data => ipc::procmgr_labels::READ_VERIFIED_DATA,
            Self::Configuration => ipc::procmgr_labels::READ_VERIFIED_CONFIGURATION,
            Self::Driver => ipc::procmgr_labels::READ_VERIFIED_DRIVER,
            Self::MachineConfiguration => {
                ipc::procmgr_labels::READ_VERIFIED_MACHINE_CONFIGURATION
            }
            Self::OwnerTrust => ipc::procmgr_labels::READ_VERIFIED_OWNER_TRUST,
            Self::BootConfiguration => ipc::procmgr_labels::READ_VERIFIED_BOOT_CONFIGURATION,
        }
    }
}

/// Have procmgr read the file `file_cap` names, `len` bytes long (the size
/// hint of the lookup that resolved it, [`namespace_lookup_file`]), verify it
/// as signed in `role` under the install path `name`, and map the verified
/// body read-only (`procmgr_labels::READ_VERIFIED`), with the pin of the
/// root that verified it ([`VerifiedData::root_pin`]). The
/// file cap moves to procmgr, which deletes it, and is deleted here when the
/// request is not delivered; the caller holds it no longer either way.
///
/// The copy is charged to this process's memmgr account while the returned
/// value lives.
///
/// # Errors
/// `InvalidInput` for a length of zero or past the role's bound
/// (`procmgr_labels::READ_VERIFIED_MAX`, or `READ_VERIFIED_IMAGE_MAX` for a
/// driver image), or a name procmgr does not take;
/// `InvalidData` when the file does not verify; `QuotaExceeded` when the max
/// of this process's budget node or of an ancestor refuses the copy;
/// `OutOfMemory` when the copy or its mapping cannot be had otherwise;
/// `PermissionDenied` when procmgr does not
/// know this process, or its signature policy loads no driver and `role` is
/// [`VerifiedRole::Driver`]; `Other` for a failed read or IPC.
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub fn read_verified(
    file_cap: u64,
    len: u64,
    name: &str,
    role: VerifiedRole,
) -> crate::io::Result<VerifiedData> {
    use crate::io::{Error, ErrorKind};
    let ipc_buf = current_ipc_buf();
    let info = startup_info();
    let builder = ipc::IpcMessage::builder(ipc::procmgr_labels::READ_VERIFIED)
        .word(0, len)
        .word(ipc::procmgr_labels::READ_VERIFIED_ROLE_WORD, role.word());
    let builder = ipc::with_name_block(
        builder,
        ipc::procmgr_labels::READ_VERIFIED_NAME_WORD,
        name.as_bytes(),
        ipc::procmgr_labels::CREATE_NAME_MAX,
    );
    let (Some(builder), false, true) = (builder, ipc_buf.is_null(), info.procmgr_endpoint != 0)
    else {
        let _ = syscall::cap_delete(file_cap);
        return Err(Error::new(ErrorKind::InvalidInput, "seraph: verified read not sendable"));
    };
    let mut msg = builder.cap(file_cap).build();
    // SAFETY: ipc_buf is the calling thread's registered IPC buffer page.
    let reply = unsafe { procmgr_busy_call(info.procmgr_endpoint, &mut msg, ipc_buf) };
    // The file cap is gone whatever the outcome: the handle the last attempt
    // sent, which a refusal returned, is stale once the call moved it, whose
    // delete fails, and one a failed call or a refused transfer left here is
    // freed (docs/ipc-design.md § Message Format). procmgr releases the run
    // a reply it could not deliver carried.
    for &cap in msg.caps() {
        let _ = syscall::cap_delete(cap);
    }
    let reply = reply.map_err(|e| call_failed(e, "seraph: verified read IPC failed"))?;
    verified_data(&reply, "seraph: verified read refused")
}

/// Have procmgr read the member `name` of the machine's provisioning
/// statement through the verified-index handle `handle`
/// (`procmgr_labels::READ_MEMBER`), which an `OPEN_INDEX` reply carried:
/// the file the index names under `name`, verified in the
/// machine-configuration role under a root among the handle's pins, its body
/// checked against the index's line, and mapped read-only as
/// [`read_verified`] maps a file. The call sends a copy of `handle`, which
/// the caller keeps.
///
/// The copy is charged to this process's memmgr account while the returned
/// value lives.
///
/// # Errors
/// `InvalidInput` for a name empty or past
/// `procmgr_labels::READ_MEMBER_NAME_MAX`, or one procmgr does not take;
/// `NotFound` for a name the index does not hold; `InvalidData` when the
/// file does not verify, verifies under a root none of the pins names, or its
/// body is not the one the index names; `PermissionDenied` for a handle that
/// is closed or of another kind; `QuotaExceeded` and `OutOfMemory` as
/// [`read_verified`]; `Other` for a failed read or IPC.
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub fn read_member(handle: u64, name: &str) -> crate::io::Result<VerifiedData> {
    use crate::io::{Error, ErrorKind};
    let ipc_buf = current_ipc_buf();
    let info = startup_info();
    let request = ipc::procmgr_labels::ReadMemberRequest { name: name.as_bytes() };
    let (Some(builder), false, true) =
        (request.builder(), ipc_buf.is_null(), info.procmgr_endpoint != 0)
    else {
        return Err(Error::new(ErrorKind::InvalidInput, "seraph: member read not sendable"));
    };
    let Ok(copy) = syscall::cap_copy(handle, info.self_cspace, syscall::RIGHTS_EP_SEND) else {
        return Err(Error::other("seraph: member read handle not copied"));
    };
    let mut msg = builder.cap(copy).build();
    // SAFETY: ipc_buf is the calling thread's registered IPC buffer page.
    let reply = unsafe { procmgr_busy_call(info.procmgr_endpoint, &mut msg, ipc_buf) };
    // As in `read_verified`: the copy is gone whatever the outcome.
    for &cap in msg.caps() {
        let _ = syscall::cap_delete(cap);
    }
    let reply = reply.map_err(|e| call_failed(e, "seraph: member read IPC failed"))?;
    verified_data(&reply, "seraph: member read refused")
}

/// Have procmgr copy the index of the machine's provisioning statement that
/// the verified-index handle `handle` holds (`procmgr_labels::READ_INDEX`):
/// the index's body, verified when the handle opened, mapped read-only as
/// [`read_verified`] maps a file, with the pin of the root that verified it.
/// The call sends a copy of `handle`, which the caller keeps.
///
/// The copy is charged to this process's memmgr account while the returned
/// value lives.
///
/// # Errors
/// `PermissionDenied` for a handle that is closed or of another kind;
/// `QuotaExceeded` and `OutOfMemory` as [`read_verified`]; `Other` for a
/// failed IPC.
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub fn read_index(handle: u64) -> crate::io::Result<VerifiedData> {
    use crate::io::{Error, ErrorKind};
    let ipc_buf = current_ipc_buf();
    let info = startup_info();
    if ipc_buf.is_null() || info.procmgr_endpoint == 0 {
        return Err(Error::new(ErrorKind::InvalidInput, "seraph: index read not sendable"));
    }
    let Ok(copy) = syscall::cap_copy(handle, info.self_cspace, syscall::RIGHTS_EP_SEND) else {
        return Err(Error::other("seraph: index read handle not copied"));
    };
    let mut msg = ipc::IpcMessage::builder(ipc::procmgr_labels::READ_INDEX).cap(copy).build();
    // SAFETY: ipc_buf is the calling thread's registered IPC buffer page.
    let reply = unsafe { procmgr_busy_call(info.procmgr_endpoint, &mut msg, ipc_buf) };
    // As in `read_verified`: the copy is gone whatever the outcome.
    for &cap in msg.caps() {
        let _ = syscall::cap_delete(cap);
    }
    let reply = reply.map_err(|e| call_failed(e, "seraph: index read IPC failed"))?;
    verified_data(&reply, "seraph: index read refused")
}

/// The verified body a `READ_VERIFIED` or `READ_MEMBER` reply `reply`
/// carries, mapped read-only; a refusal as the error kind its code maps to,
/// with the message `refused`. Every cap the reply carries is the value's
/// or deleted.
fn verified_data(
    reply: &ipc::IpcMessage,
    refused: &'static str,
) -> crate::io::Result<VerifiedData> {
    use crate::io::{Error, ErrorKind};
    let info = startup_info();
    let caps = reply.caps();
    if reply.label != ipc::procmgr_errors::SUCCESS {
        for &cap in caps {
            let _ = syscall::cap_delete(cap);
        }
        let kind = match reply.label {
            ipc::procmgr_errors::INVALID_ARGUMENT => ErrorKind::InvalidInput,
            ipc::procmgr_errors::NOT_IN_INDEX => ErrorKind::NotFound,
            ipc::procmgr_errors::SIGNATURE_REFUSED
            | ipc::procmgr_errors::NOT_ADMITTED
            | ipc::procmgr_errors::FILE_MISMATCH => ErrorKind::InvalidData,
            ipc::procmgr_errors::OUT_OF_MEMORY | ipc::procmgr_errors::MAP_FAILED => {
                ErrorKind::OutOfMemory
            }
            ipc::procmgr_errors::INVALID_BADGE | ipc::procmgr_errors::UNAUTHORIZED => {
                ErrorKind::PermissionDenied
            }
            ipc::procmgr_errors::LIMIT => ErrorKind::QuotaExceeded,
            _ => ErrorKind::Other,
        };
        return Err(Error::new(kind, refused));
    }
    let answer = ipc::procmgr_labels::ReadVerifiedReply::decode(reply.words());
    let (Some(answer), [cap]) = (answer, caps) else {
        for &cap in caps {
            let _ = syscall::cap_delete(cap);
        }
        return Err(Error::other("seraph: verified read reply malformed"));
    };
    // From here the value owns the cap and the region, so every exit
    // releases them.
    let cap = *cap;
    let ipc::procmgr_labels::ReadVerifiedReply { body_len, region, pages, digest, pin } = answer;
    let mut data = VerifiedData {
        range: None,
        pages,
        len: 0,
        cap,
        region,
        digest,
        pin,
        _held: checkpoint::Held::new(),
    };
    let bytes = pages.checked_mul(syscall_abi::PAGE_SIZE);
    let whole = bytes.is_some_and(|bytes| {
        syscall::cap_info(cap, syscall::CAP_INFO_MEMORY_SIZE) == Ok(bytes) && body_len <= bytes
    });
    let len = usize::try_from(body_len).ok().filter(|_| whole && pages != 0);
    let Some(len) = len else {
        return Err(Error::other("seraph: verified read reply malformed"));
    };
    let range = reserve_pages(pages).map_err(|_| Error::from(ErrorKind::OutOfMemory))?;
    let va = range.va_start();
    data.range = Some(range);
    // SAFETY: `[va, va + pages * PAGE_SIZE)` is the fresh reservation `data`
    // now owns, VA no Rust object or IPC page occupies.
    let mapped =
        unsafe { mem_map_funded(cap, info.self_aspace, va, 0, pages, syscall::MAP_READ) };
    if mapped.is_err() {
        return Err(Error::from(ErrorKind::OutOfMemory));
    }
    data.len = len;
    Ok(data)
}

// Raw retype debits the kernel charges for one object of each kind, the
// `min_bytes` to pass to `object_slab_retype`. Each constant is defined as the
// ABI crate's item and the function forwards to the ABI crate's, so each
// equals the ABI value by construction; the kernel pins those values to its
// real object sizes, and a size change is an ABI-visible change by design. An
// endpoint's debit depends on the boot's CPU count, so it is read from the
// kernel instead (`endpoint_retype_bytes`).
// They are defined here rather than re-exported because an item reached
// through the sysroot-private ABI crate is unstable (`rustc_private`) to
// std's users: build-std compiles std's dependencies with
// `-Zforce-unstable-if-unmarked`. The same holds for `ruststd-death-queues`,
// which std uses internally and services take as a path dependency instead.

/// Raw retype debit of one `Endpoint` on this boot, in bytes
/// (`SystemInfoType::EndpointRetypeBytes`): fixed for the boot, since the
/// boot's CPU count sizes it. Queried from the kernel once and cached; `None`
/// if the query fails.
#[stable(feature = "seraph_ext", since = "1.0.0")]
#[must_use]
pub fn endpoint_retype_bytes() -> Option<u64> {
    pal_alloc::endpoint_retype_bytes()
}

/// Create one `Endpoint` out of the runtime's object-slab machinery:
/// `cap_create_endpoint` against a slab pool of the size class
/// [`endpoint_retype_bytes`] takes, at every class the boot's CPU count gives
/// it (a page above 1696 CPUs included), so an endpoint deleted mid-life
/// returns its bytes to the pool. Returns the new endpoint's cap slot, which
/// holds every endpoint right.
///
/// Returns `None` if the debit query fails, memmgr is unreachable or refuses
/// the request, or the retype fails.
#[stable(feature = "seraph_ext", since = "1.0.0")]
#[must_use]
pub fn create_endpoint() -> Option<u64> {
    pal_alloc::create_endpoint()
}

/// Raw retype debit of one `Notification`, in bytes (`syscall_abi`'s
/// `NOTIFICATION_RETYPE_BYTES`).
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub const NOTIFICATION_RETYPE_BYTES: u64 = syscall_abi::NOTIFICATION_RETYPE_BYTES;

/// Raw retype debit of one `WaitSet` of `capacity` members, in bytes
/// (`syscall_abi`'s `wait_set_retype_bytes`).
#[stable(feature = "seraph_ext", since = "1.0.0")]
#[must_use]
pub fn wait_set_retype_bytes(capacity: u64) -> u64 {
    syscall_abi::wait_set_retype_bytes(capacity)
}

/// Raw retype debit of one `EventQueue` of `capacity` entries and `observers`
/// death-observer nodes, in bytes (`syscall_abi`'s `event_queue_retype_bytes`).
#[stable(feature = "seraph_ext", since = "1.0.0")]
#[must_use]
pub fn event_queue_retype_bytes(capacity: u64, observers: u64) -> u64 {
    syscall_abi::event_queue_retype_bytes(capacity, observers)
}

/// Retype one kernel object out of the runtime's object-slab machinery.
///
/// `min_bytes` is the full raw debit the kernel charges for the object the
/// caller is about to create, the object wrapper plus its state:
/// [`NOTIFICATION_RETYPE_BYTES`],
/// [`wait_set_retype_bytes`]`(capacity)`, or
/// [`event_queue_retype_bytes`]`(capacity, observers)`, or
/// the byte size of a page-granular object. The runtime rounds it up to the
/// kernel's size class, so the request covers the kernel's debit. An
/// `Endpoint` is created with [`create_endpoint`] instead, which pools its
/// class at every CPU count. `retype` is called at most once with a Memory-cap
/// slot whose `available_bytes` covers that class and must perform exactly one
/// `cap_create_*` syscall against the slot, returning `Some` on success.
///
/// # Closure contract
///
/// Sub-page classes run `retype` under the slab pool's spinlock: exactly
/// one retype syscall and nothing else — no allocation, no blocking, no
/// panicking, no re-entry into the slab APIs — and the slot must not
/// escape the closure. Page-aligned classes draw a fresh dedicated grant
/// whose cap slot the runtime reclaims afterwards (the retyped object
/// keeps its own ancestor reference on the backing memory).
///
/// Returns `None` if memmgr is unreachable, refuses the request, or
/// `retype` itself fails.
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub fn object_slab_retype<T>(min_bytes: u64, retype: impl FnOnce(u64) -> Option<T>) -> Option<T> {
    pal_alloc::object_slab_retype(min_bytes, retype)
}

/// The dedicated memmgr grant behind one page-granular object retype, as
/// [`object_slab_retype_reclaimable`] returns it: what [`object_slab_release`]
/// needs to return the grant's run to memmgr's pool once the object is
/// deleted.
///
/// Neither `Clone` nor `Copy`: [`object_slab_release`] consumes it, so one
/// grant is released once.
#[stable(feature = "seraph_ext", since = "1.0.0")]
#[derive(Debug, PartialEq, Eq)]
pub struct ObjectGrant {
    region_id: u64,
}

/// [`object_slab_retype`] for an object the caller deletes mid-life: also
/// returns the [`ObjectGrant`] of the dedicated grant a page-granular class
/// draws, so [`object_slab_release`] can return its run to memmgr's pool once
/// the object is deleted. Deleting the object alone leaves that run charged
/// to the process until it dies. `None` in the grant's place for a sub-page
/// class: its pooled page is the runtime's to reclaim.
///
/// `min_bytes` and `retype` are [`object_slab_retype`]'s, under the same
/// closure contract.
///
/// Returns `None` if memmgr is unreachable, refuses the request, or
/// `retype` itself fails.
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub fn object_slab_retype_reclaimable<T>(
    min_bytes: u64,
    retype: impl FnOnce(u64) -> Option<T>,
) -> Option<(T, Option<ObjectGrant>)> {
    pal_alloc::object_slab_retype_reclaimable(min_bytes, retype)
        .map(|(out, region_id)| (out, region_id.map(|region_id| ObjectGrant { region_id })))
}

/// Return `grant`'s run to memmgr's pool. The caller MUST have deleted the
/// object retyped from it first. A release while the object is live still
/// succeeds and takes the run off the process's ledger at once, but memmgr
/// holds it on its deferred list, granted to no one, until the object is
/// deleted (`services/memmgr/docs/memory-pool.md` § Reclamation).
/// The release is made again for as long as the call is interrupted; only a
/// call that memmgr never answers leaves the run charged to the process until
/// it dies.
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub fn object_slab_release(grant: ObjectGrant) {
    pal_alloc::slab_release_fresh(grant.region_id);
}

/// memmgr's current free-pool size in bytes, or `None` if memmgr is
/// unreachable or refuses the query: memmgr serves the full pool status to a
/// process outside every session tree alone
/// (`ipc::memmgr_labels::POOL_STATUS`). Thin wrapper over the
/// `QUERY_POOL_STATUS` aggregate query; used by tests asserting that a churn
/// loop holds a bounded memmgr-pool footprint.
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub fn memmgr_pool_free_bytes() -> Option<u64> {
    pal_alloc::memmgr_query_free_bytes()
}

/// memmgr's memory-pressure level: how close its free pool is to the growth
/// floor, the system reserve and, while chunks are swapped, the restore
/// headroom memmgr keeps above it (`QUERY_PRESSURE` `data[0]`;
/// `services/memmgr/docs/memory-pool.md` § Memory pressure). The
/// level is advisory: a process that holds memory it can give back, such as
/// a cache, releases some on `Low` and more on `Critical`.
#[stable(feature = "seraph_ext", since = "1.0.0")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum MemoryPressure {
    /// The free pool is at or above the low threshold.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    Normal,
    /// The free pool is below the low threshold.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    Low,
    /// The free pool is at or below the growth floor: memmgr refuses a grant
    /// charged to a budget node outside the reserve.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    Critical,
}

/// memmgr's current memory-pressure level, or `None` if memmgr is
/// unreachable. Every process may read it (`QUERY_PRESSURE`).
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub fn memory_pressure() -> Option<MemoryPressure> {
    match pal_alloc::memmgr_query_pressure()?.level {
        ipc::memmgr_labels::PRESSURE_NORMAL => Some(MemoryPressure::Normal),
        ipc::memmgr_labels::PRESSURE_LOW => Some(MemoryPressure::Low),
        ipc::memmgr_labels::PRESSURE_CRITICAL => Some(MemoryPressure::Critical),
        _ => None,
    }
}

/// memmgr's draw room, read in one `QUERY_PRESSURE` reply, which every
/// process may read and which carries no size ([`commit_draw_room`];
/// `services/memmgr/docs/memory-pool.md` § Commit, Overcommit).
#[stable(feature = "seraph_ext", since = "1.0.0")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommitDrawRoom {
    /// Whether the draw room is open: what a fault on a committed page of a
    /// process outside the system reserve may take from the free pool now is
    /// a demand chunk's bytes (`ipc::memmgr_labels::DEMAND_CHUNK_BYTES`) or
    /// more, the most one committed draw takes. A fault memmgr declined as a
    /// commit overrun can be backed once it is open, which write-out to swap
    /// brings about while the level stays `Critical`; memmgr signals its
    /// opening ([`COMMIT_DRAW_ROOM_BIT`]) and not its closing.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub open: bool,
    /// Whether memmgr evicts for a committed draw it found short since the
    /// draw room last opened, which opens the room again; it stops at the
    /// opening, so a room another draw closed after it reads short with this
    /// false.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub evicting: bool,
}

/// memmgr's draw room and whether it evicts for a short committed draw
/// ([`CommitDrawRoom`]), one snapshot. `None` if memmgr is unreachable.
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub fn commit_draw_room() -> Option<CommitDrawRoom> {
    let status = pal_alloc::memmgr_query_pressure()?;
    Some(CommitDrawRoom { open: status.draw_open, evicting: status.draw_short })
}

/// The bit memmgr sends on [`memory_pressure_notification`] when the
/// memory-pressure level changes.
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub const MEMORY_PRESSURE_BIT: u64 = pal_alloc::PRESSURE_BIT;

/// The bit memmgr sends on [`memory_pressure_notification`] when its draw
/// room opens ([`commit_draw_room`]).
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub const COMMIT_DRAW_ROOM_BIT: u64 = pal_alloc::DRAW_ROOM_BIT;

/// The Notification memmgr sends [`MEMORY_PRESSURE_BIT`] on when the
/// memory-pressure level changes, and [`COMMIT_DRAW_ROOM_BIT`] when its draw
/// room opens, with every right, so a server can add it to its wait set;
/// `None` when the process is not registered (a process with no memmgr
/// endpoint, or one whose registration at start failed).
///
/// `_start` registers it, so the process makes no call of its own. A send
/// coalesces with one not yet taken, so each bit a wake carries says that
/// its event happened at least once since the last wake: the level changed
/// at least once, perhaps back to where it was, or the draw room opened;
/// [`memory_pressure`] and [`commit_draw_room`] then read them.
/// A process that registers another Notification with memmgr itself
/// (`memmgr_labels::REGISTER_PRESSURE`) replaces this one, which is then
/// signalled no more.
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub fn memory_pressure_notification() -> Option<u64> {
    pal_alloc::pressure_notification()
}

/// Block until memmgr sends [`MEMORY_PRESSURE_BIT`], at a change of the
/// memory-pressure level, or `timeout` passes, and return the level then. A
/// wake that carries only [`COMMIT_DRAW_ROOM_BIT`] is taken and waited past,
/// so a return says that the level changed at least once since the bit was
/// last taken; since the signals coalesce, the level it returns can be the
/// one before, changed and changed back. `None` waits without bound;
/// `Some(Duration::ZERO)` takes a signal already sent without blocking.
///
/// Each signal wakes one waiter of the process: a thread that waits here
/// takes both bits from every other. A stop of the waiting thread, or an
/// upcall to it, does not end the wait: it waits again for what is left of
/// `timeout` (`docs/fault-handling.md` § Asynchronous Upcalls).
///
/// # Errors
/// `Unsupported` when the process is not registered
/// ([`memory_pressure_notification`]), `TimedOut` when no signal came in
/// `timeout`, and another error when the wait or the read of the level fails.
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub fn wait_memory_pressure(
    timeout: Option<crate::time::Duration>,
) -> crate::io::Result<MemoryPressure> {
    let sig = memory_pressure_notification().ok_or_else(|| {
        crate::io::Error::new(
            crate::io::ErrorKind::Unsupported,
            "seraph: no memory-pressure registration",
        )
    })?;
    let timed_out = || {
        crate::io::Error::new(crate::io::ErrorKind::TimedOut, "seraph: no memory-pressure change")
    };
    let start = crate::time::Instant::now();
    loop {
        let timeout_ms = match timeout {
            None => 0,
            Some(d) => match d.checked_sub(start.elapsed()) {
                // Whatever remains rounds up to whole milliseconds, since 0
                // means no bound; `WAIT_TRY_ONCE` (`u64::MAX`) is kept apart.
                Some(left) if !left.is_zero() => {
                    u64::try_from(left.as_nanos().div_ceil(1_000_000))
                        .unwrap_or(u64::MAX)
                        .min(u64::MAX - 1)
                }
                // Nothing left: take a change already signalled, without
                // blocking.
                _ => syscall::WAIT_TRY_ONCE,
            },
        };
        match syscall::notification_wait_timeout(sig, timeout_ms) {
            // A zero-bit return is the timeout, which a wait with no bound
            // has none of.
            Ok(0) if timeout.is_none() => {}
            Ok(0) => return Err(timed_out()),
            Ok(bits) if bits & MEMORY_PRESSURE_BIT != 0 => break,
            // An opening of the draw room alone: no change of the level.
            Ok(_) => {}
            Err(e) if e == syscall_abi::SyscallError::WouldBlock as i64 => {
                return Err(timed_out());
            }
            // A stop or an upcall cancelled the wait; the kernel restarts
            // nothing, so wait again.
            Err(e) if e == syscall_abi::SyscallError::Interrupted as i64 => {}
            Err(_) => return Err(crate::io::Error::other("seraph: memory-pressure wait failed")),
        }
    }
    memory_pressure()
        .ok_or_else(|| crate::io::Error::other("seraph: memory-pressure level unreadable"))
}

/// Fund `self_aspace`'s page-table growth budget to cover mapping a
/// `region_pages`-page foreign-memory region (MMIO, DMA) into a
/// retype-backed `AddressSpace`.
///
/// Requests Memory backing from memmgr, in runs of any length, and retypes each
/// run onto the AS's PT pool via `pool_donate`, so a map of
/// the region draws its intermediate page tables from this caller-funded,
/// memmgr-accounted budget rather than the fixed kernel PT reserve. Only the pool's shortfall against
/// the region's worst case is donated.
///
/// The pool is shared by every mapping of the process, the pager's included,
/// so the top-up is not reserved for the region: another thread's mapping can
/// draw it first, and the map then fails with `OutOfMemory` rather than
/// silently drawing on the reserve. A map into the process's own address
/// space therefore goes through [`mem_map_funded`] or [`mmio_map_funded`],
/// which top up and map again while the map finds the pool exhausted, rather
/// than calling this first and mapping once. This call alone serves a top-up
/// that no map of the caller's follows, such as one ahead of a demand region
/// the pager maps.
///
/// `region_pages == 0` is a no-op success. Returns `false` only when a top-up
/// was needed and could not be had: memmgr is unreachable or refuses the grant,
/// or the kernel refuses the donation. A pool that reads short after donations
/// that were made is no failure.
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub fn fund_aspace_pt_budget(self_aspace: u64, region_pages: u64) -> bool {
    pal_alloc::fund_aspace_pt_budget(self_aspace, region_pages)
}

/// Map `pages` pages of the Memory cap `memory_cap`, from its page `offset`,
/// at `va` in `self_aspace`, the calling process's own address space, with
/// protection `prot` (`syscall::mem_map`'s arguments), funding the page tables
/// the map needs.
///
/// The first map is made as it stands, so a page-table pool that already
/// covers the span costs nothing more. A map refused with `OutOfMemory` tops
/// the pool up ([`fund_aspace_pt_budget`] for `pages`) and is made again, up
/// to four top-ups, since another thread's mapping or the pager can draw a
/// top-up before the map runs. Every map std makes into its own address space
/// goes through the same loop.
///
/// # Errors
/// The last map's error: `OutOfMemory` when a top-up could not be had or the
/// pool was still exhausted after the last one, else the error of a map
/// refused for another reason (`syscall::mem_map` § Errors).
///
/// # Safety
/// The contract of `syscall::mem_map` for the span `[va, va + pages *
/// PAGE_SIZE)` of the calling program's own address space, which covers the
/// span even when the call fails: a refused map can leave pages before the
/// failing one mapped.
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub unsafe fn mem_map_funded(
    memory_cap: u64,
    self_aspace: u64,
    va: u64,
    offset: u64,
    pages: u64,
    prot: u64,
) -> Result<(), i64> {
    // SAFETY: the caller's contract is this function's own.
    unsafe { pal_alloc::mem_map_funded(memory_cap, self_aspace, va, offset, pages, prot) }
}

/// Map the `Mmio` region `mmio_cap`, `pages` pages long, at `va` in
/// `self_aspace`, the calling process's own address space
/// (`syscall::mmio_map`), funding the page tables the map needs as
/// [`mem_map_funded`] does: made as it stands first, then topped up for
/// `pages` pages and made again while it is refused with `OutOfMemory`, up to
/// four top-ups. A refused `mmio_map` keeps the mapping's record and the pages
/// it mapped, and the next map at the same `va` reuses them.
///
/// `pages` only sizes the top-ups; the map covers the whole region the cap
/// names.
///
/// # Errors
/// The last map's error: `OutOfMemory` when a top-up could not be had or the
/// page-table pool was still exhausted after the last one, else the error of a
/// map refused for another reason (`syscall::mmio_map` § Errors).
/// `QuotaExceeded`, when the region is mapped at 4 other places already, is one
/// no top-up lifts: a capability derived for the same range has 4 places of its
/// own.
///
/// # Safety
/// The contract of `syscall::mmio_map` for the span the region covers at `va`
/// in the calling program's own address space, which covers the span even
/// when the call fails.
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub unsafe fn mmio_map_funded(
    self_aspace: u64,
    mmio_cap: u64,
    va: u64,
    pages: u64,
) -> Result<(), i64> {
    // SAFETY: the caller's contract is this function's own.
    unsafe { pal_alloc::mmio_map_funded(self_aspace, mmio_cap, va, pages) }
}

/// Free slots of `self_cspace` a general capability allocation may still
/// take without growing it: `CAP_INFO_CSPACE_CAPACITY` less
/// `CAP_INFO_CSPACE_USED` and the IPC receive reserve
/// (`CSPACE_IPC_RECV_RESERVE`). Zero when the queries fail. A service that
/// holds headroom above a low-water mark compares this against the mark and
/// calls [`fund_cspace_slot_budget`] when it falls below.
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub fn cspace_slot_headroom(self_cspace: u64) -> u64 {
    pal_alloc::cspace_general_headroom(self_cspace)
}

/// Fund `self_cspace`'s slot-page pool so at least `slots` general
/// capability allocations succeed without further growth, with one page of
/// growth budget left beyond them for the `CSpace`'s body arena.
///
/// A `CSpace` keeps its last `CSPACE_IPC_RECV_RESERVE` free slots for IPC
/// capability transfer, so general allocations (`cap_create_*`, `cap_copy`,
/// `cap_derive`, memory splits, received grants that a handler then derives
/// from) fail with `OutOfMemory` first. A memory split, a message-signaled
/// `Interrupt`, and a derivation of an `Mmio`, `IoPort`, or `Interrupt`
/// capability or of part of a `SchedControl` one also take a body from the
/// `CSpace`'s arena, which draws whole pages from the same growth budget.
/// This helper measures the headroom above the reserve and the budget and, when
/// either is short (`syscall_abi::cspace_topup_pages`), requests Memory from
/// memmgr, in runs of any length, and donates each run to the pool via
/// `pool_donate`.
///
/// After a success, `slots` general allocations succeed and the arena can still
/// take one more page, 31 bodies (`CSPACE_BODIES_PER_PAGE`). No greater `slots`
/// promises it a second one, since the headroom counts the free slots of pages
/// the `CSpace` already has, which hold no body: a burst of more such operations
/// calls this before each 31 of them. Call it before a known burst of cap
/// acquisitions (a cache filling its slots) or periodically to hold headroom
/// above a low-water mark.
///
/// The headroom is shared by every capability allocation of the process, so
/// another thread's allocations can take the donated slots before the
/// caller's burst; an allocation that then finds the headroom spent fails
/// with the refillable `OutOfMemory`.
///
/// A `CSpace` with no free slot is funded too: the grant whose reply cannot
/// land there is recovered by growing the process's `CSpace` from the
/// runtime's slot reserve, a grant every std process holds from start and
/// takes again after spending it (runtime/ruststd/README.md § CSpace slot
/// headroom).
///
/// `slots == 0` still keeps the arena's page. Returns `false` only when a
/// top-up was needed and could not be had: memmgr is unreachable or refuses
/// the grant, or the kernel refuses the donation. A headroom that reads short
/// after donations that were made is no failure.
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub fn fund_cspace_slot_budget(self_cspace: u64, slots: u64) -> bool {
    pal_alloc::fund_cspace_slot_budget(self_cspace, slots, 0)
}

/// A `CSpace` held above a low-water mark of general slots by every thread of
/// a process that serves a load whose capabilities grow with it: a service
/// holding a few capabilities per client, device or child it serves.
///
/// A `CSpace` its creator seeded holds a fixed count of slots, and its growth
/// pool grows only by donation ([`fund_cspace_slot_budget`]). A service that
/// holds one of these as a `static` and calls [`hold`](Self::hold) before
/// each operation that allocates slots keeps its headroom
/// ([`cspace_slot_headroom`]) at or above `low_water`, with a page of growth
/// budget beyond it for the body arena, or the pages of the bodies
/// [`with_bodies`](Self::with_bodies) states
/// (`syscall_abi::cspace_topup_pages_for`): below either, the hold funds the
/// pool for `topup_slots` and those pages from memmgr. The mark is sized to cover every allocation the process's threads can make
/// while one of them tops up, since:
///
/// - one thread at a time reads and funds the pool; a thread that finds
///   another doing so goes on at once, without waiting;
/// - a refused top-up is retried at the next hold, and
///   [`failure_to_report`](Self::failure_to_report) answers `true` once per
///   run of refused top-ups, so the caller that may log does so once,
///   whichever thread's top-up was refused.
///
/// Nothing is logged here: a thread that serves logd (or a driver logd
/// writes through) must not log while logd waits on its reply, so the caller
/// chooses which of its threads reports.
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub struct CSpaceHeadroom {
    low_water: u64,
    topup_slots: u64,
    bodies: u64,
    state: pool_funding::LowWaterHold,
}

impl CSpaceHeadroom {
    /// A hold of `low_water` general slots, funding `topup_slots` when the
    /// headroom falls below it. `topup_slots` above `low_water` spaces the
    /// top-ups apart; at or below it, every hold short of the mark tops up.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    #[rustc_const_stable(feature = "seraph_ext", since = "1.0.0")]
    // The state's constructor is `ruststd-pool-funding`'s, a crate std
    // depends on as `rustc_private`; it is a plain `const fn` of two atomics.
    #[rustc_allow_const_fn_unstable(rustc_private)]
    #[must_use]
    pub const fn new(low_water: u64, topup_slots: u64) -> Self {
        Self { low_water, topup_slots, bodies: 0, state: pool_funding::LowWaterHold::new() }
    }

    /// The hold, keeping growth budget for the arena pages of `bodies` bodies
    /// beyond `low_water` instead of one page: for a service whose threads make
    /// more than a page of them (`CSPACE_BODIES_PER_PAGE`) between two holds. No
    /// slot mark stands in for them, since the headroom also counts the free
    /// slots of pages the `CSpace` already has, which hold no body.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    #[rustc_const_stable(feature = "seraph_ext", since = "1.0.0")]
    #[must_use]
    pub const fn with_bodies(mut self, bodies: u64) -> Self {
        self.bodies = bodies;
        self
    }

    /// Hold `self_cspace`, the calling process's own `CSpace`, above the
    /// mark: unless another thread is holding it, top it up for
    /// `topup_slots` when its headroom or its growth budget is short of the
    /// mark. A refused top-up is recorded for
    /// [`failure_to_report`](Self::failure_to_report).
    ///
    /// Returns `false` when the `CSpace` was short of the mark and the top-up
    /// was refused, else `true` (a thread that found another holding counts
    /// the mark as held, since the mark covers it). After `false`, the general
    /// headroom ([`cspace_slot_headroom`]) is all the operation may take: a
    /// capability received by IPC takes a general slot while one is free and
    /// then a slot of the IPC receive reserve, and the next top-up's own
    /// reply needs that reserve, or else the runtime's slot reserve
    /// ([`fund_cspace_slot_budget`]), which recovers one such top-up and is
    /// taken again only by a grant the memory a refused top-up lacked may
    /// refuse too. So an operation that receives capabilities goes on only
    /// while the headroom covers what it receives, and otherwise fails as if
    /// refused for memory.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    #[must_use = "a refused top-up leaves the CSpace short of the mark: act on it, or say why the caller's capability intake is bounded"]
    pub fn hold(&self, self_cspace: u64) -> bool {
        !self
            .state
            .hold(
                || {
                    pal_alloc::cspace_below_low_water(self_cspace, self.low_water, self.bodies)
                },
                || {
                    pal_alloc::fund_cspace_slot_budget(self_cspace, self.topup_slots, self.bodies)
                },
            )
            .is_refused()
    }

    /// Whether a run of refused top-ups is under way that no caller has
    /// reported: `true` at most once per run, to the first caller that asks.
    /// A hold that finds the pool covered or tops it up ends the run.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    #[must_use]
    pub fn failure_to_report(&self) -> bool {
        self.state.take_report()
    }
}

// ── Page-reservation allocator ──────────────────────────────────────────────
//
// Re-exports from `crate::sys::reserve`. See that module for the per-process
// arena layout and concurrency model. Used for foreign Memory mappings —
// MMIO from devmgr, DMA buffers from drivers, shmem backings, file
// pages lent by fs drivers, ELF-load scratch in procmgr — i.e. every
// page-granular VA need that is not the byte heap.

#[stable(feature = "seraph_ext", since = "1.0.0")]
pub use pal_reserve::{ReserveError, ReservedRange, reserve_pages, unreserve_pages};

/// Reserve `pages` of unbacked virtual address space and register it as a
/// read-write demand-paged region with the process's pager (memmgr).
///
/// The range maps lazily: the first access to each page faults, the pager
/// backs it read-write, and the access retries transparently. Its base is
/// aligned to `process_layout::demand_region_align` (64 KiB), so each whole
/// demand chunk of it is one aligned 64 KiB window. The process
/// must be demand-paged — the system default; not created with
/// `procmgr_labels::CREATE_PINNED` — otherwise the first fault kills the
/// thread.
///
/// On any failure the reservation is released. On success the caller owns the
/// range and tears it down with [`unregister_demand_paged`] when done; neither
/// `mem_unmap` nor `unreserve_pages` alone releases it, since memmgr keeps the
/// region and every frame it backed there until the region is unregistered.
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub fn register_demand_paged(pages: u64) -> crate::io::Result<ReservedRange> {
    let ipc_buf = current_ipc_buf();
    if ipc_buf.is_null() {
        return Err(crate::io::Error::other("seraph: IPC buffer not registered"));
    }
    let info = startup_info();
    let memmgr_ep = info.memmgr_endpoint;
    if memmgr_ep == 0 {
        return Err(crate::io::Error::other("seraph: no pager (memmgr unreachable)"));
    }
    let range =
        pal_reserve::reserve_pages_aligned(pages, process_layout::demand_region_align(pages), 0)
            .map_err(|_| crate::io::Error::other("seraph: VA reservation failed"))?;
    // Top up this address space's page-table growth budget for the region, as
    // best effort. The pager maps frames into this AS on fault through the
    // kernel's pooled map path, which draws intermediate page tables from the AS's
    // own retype-backed pool. The funding is not reserved for the region,
    // since any other mapping of the process may draw it first; the pager
    // funds the pool itself when a fault finds it exhausted
    // (services/memmgr/docs/memory-pool.md § Client page-table funding), so
    // the top-up only keeps the common fault off that path, and its outcome
    // does not decide the registration.
    let _ = fund_aspace_pt_budget(info.self_aspace, pages);
    // SAFETY: current_ipc_buf returns the registered IPC buffer page.
    if !unsafe { register_rw_region(memmgr_ep, ipc_buf, range.va_start(), pages) } {
        unreserve_pages(range);
        return Err(crate::io::Error::other("seraph: REGISTER_REGION rejected"));
    }
    Ok(range)
}

/// Tear down a range [`register_demand_paged`] returned: unregister it with
/// memmgr (`UNREGISTER_REGION`, made again for as long as the call is
/// interrupted), which unmaps every page it backed there and reclaims the
/// frames, then release the reservation.
///
/// The reservation is released only once memmgr has answered. When no answer
/// comes, memmgr may still hold the region, so the range stays reserved for
/// the process's lifetime rather than handed to a later reservation whose
/// pages memmgr would back, and the call returns an error.
///
/// # Safety
/// No live Rust reference and no registered IPC buffer lies in `range`:
/// memmgr unmaps every page of it, as `mem_unmap` would.
///
/// # Errors
/// Returns an error when the calling thread has no IPC buffer, the process
/// has no pager, or memmgr did not answer.
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub unsafe fn unregister_demand_paged(range: ReservedRange) -> crate::io::Result<()> {
    let len = range.page_count().saturating_mul(syscall_abi::PAGE_SIZE);
    let va = range.va_start();
    if unregister_then_unreserve(range, va, len) {
        Ok(())
    } else {
        Err(crate::io::Error::other("seraph: UNREGISTER_REGION unanswered; range kept reserved"))
    }
}

/// Unregister `[va, va + len)` with memmgr ([`unregister_rw_region`]), then
/// release `range`, the reservation that holds it, once memmgr has answered.
/// When there is no IPC buffer, no pager, or no answer, memmgr may still hold
/// the region, so `range` stays reserved for the process's lifetime rather than
/// handed to a later reservation whose pages memmgr would back. Returns whether
/// memmgr answered.
fn unregister_then_unreserve(range: ReservedRange, va: u64, len: u64) -> bool {
    let ipc_buf = current_ipc_buf();
    let memmgr_ep = startup_info().memmgr_endpoint;
    let answered = !ipc_buf.is_null() && memmgr_ep != 0 && {
        // SAFETY: current_ipc_buf returns the registered IPC buffer page.
        unsafe { unregister_rw_region(memmgr_ep, ipc_buf, va, len) }
    };
    if answered {
        unreserve_pages(range);
    }
    answered
}

/// [`memmgr_call`], made again for as long as it returns `Interrupted`, so the
/// result is memmgr's reply or an error no stop caused.
///
/// A stop cancels a blocked call with `Interrupted`, which does not mean the
/// request went undelivered (docs/fault-handling.md
/// § Asynchronous Upcalls › Blocking syscalls): a caller of this helper sends
/// only a request that is safe to repeat once the server may have carried it
/// out. Allocates nothing.
///
/// # Safety
/// `ipc_buf` is the calling thread's registered IPC buffer page.
pub(crate) unsafe fn memmgr_call_until_answered(
    ep: u64,
    msg: &ipc::IpcMessage,
    ipc_buf: *mut u64,
) -> Result<ipc::IpcMessage, i64> {
    loop {
        // SAFETY: the caller passes the registered IPC buffer page.
        match unsafe { memmgr_call(ep, msg, ipc_buf) } {
            Err(e) if e == syscall_abi::SyscallError::Interrupted as i64 => {}
            result => return result,
        }
    }
}

/// Register `[va, va + pages * PAGE_SIZE)` with memmgr (`REGISTER_REGION`) as
/// a read-write demand-paged region of this process. Returns whether memmgr
/// holds the registration. Allocates nothing, so the heap bootstrap can
/// register its floor before the heap exists.
///
/// The range is the caller's alone (a fresh reservation, or a range of the
/// process layout that only `_start` registers), so no other registration
/// of it exists. An interrupted call may still have registered it, and memmgr
/// refuses the repeat as an overlap; after such a refusal the range is
/// unregistered ([`unregister_rw_region`]) and registered again, so the reply
/// that decides is one no interruption preceded.
///
/// # Safety
/// `ipc_buf` is the calling thread's registered IPC buffer page.
pub(crate) unsafe fn register_rw_region(
    memmgr_ep: u64,
    ipc_buf: *mut u64,
    va: u64,
    pages: u64,
) -> bool {
    let len = pages.saturating_mul(syscall_abi::PAGE_SIZE);
    let msg = ipc::IpcMessage::builder(ipc::memmgr_labels::REGISTER_REGION)
        .word(0, va)
        .word(1, len)
        .word(2, syscall_abi::MAP_WRITABLE)
        .word(3, 0)
        .build();
    let mut interrupted = false;
    loop {
        // SAFETY: the caller passes the registered IPC buffer page.
        match unsafe { memmgr_call(memmgr_ep, &msg, ipc_buf) } {
            Ok(reply) if reply.label == ipc::memmgr_errors::SUCCESS => return true,
            Err(e) if e == syscall_abi::SyscallError::Interrupted as i64 => interrupted = true,
            Ok(reply) if interrupted && reply.label == ipc::memmgr_errors::INVALID_ARGUMENT => {
                // SAFETY: as above.
                if !unsafe { unregister_rw_region(memmgr_ep, ipc_buf, va, len) } {
                    return false;
                }
                interrupted = false;
            }
            _ => return false,
        }
    }
}

/// Unregister the region `[va, va + len)` this process registered with
/// memmgr (`UNREGISTER_REGION`), memmgr unmapping and reclaiming every frame
/// it backed there. memmgr takes the region from its top a bounded span a
/// call and replies the length left, so the call is made again until that is
/// 0 (services/memmgr/docs/ipc-interface.md § Label 9). Returns `true` once
/// memmgr has answered so, when the range is no longer registered: a refusal
/// means no region matches the range, which is also the outcome of a repeat
/// after an interrupted call that memmgr carried out to the end. Returns
/// `false` when no answer came, and the range may still be registered.
///
/// # Safety
/// `ipc_buf` is the calling thread's registered IPC buffer page.
unsafe fn unregister_rw_region(memmgr_ep: u64, ipc_buf: *mut u64, va: u64, len: u64) -> bool {
    let msg = ipc::IpcMessage::builder(ipc::memmgr_labels::UNREGISTER_REGION)
        .word(0, va)
        .word(1, len)
        .build();
    loop {
        // SAFETY: the caller passes the registered IPC buffer page.
        match unsafe { memmgr_call_until_answered(memmgr_ep, &msg, ipc_buf) } {
            Ok(reply) if reply.label == ipc::memmgr_errors::SUCCESS && reply.word(0) != 0 => {}
            Ok(reply) => {
                return reply.label == ipc::memmgr_errors::SUCCESS
                    || reply.label == ipc::memmgr_errors::INVALID_ARGUMENT;
            }
            Err(_) => return false,
        }
    }
}

/// Default usable pages of a demand-paged stack (2 MiB), for a spawned thread
/// and for the main thread alike. Lazily backed — only touched pages cost RAM —
/// so this floor is generous without eager allocation. A larger
/// `Builder::stack_size` raises a spawned thread's, and a larger
/// `stack_pages!` note the main thread's.
pub(crate) const DEFAULT_DEMAND_STACK_PAGES: u64 = 512;

// lld synthesises `__ehdr_start` at the image's ELF header, which the
// image's first load segment maps read-only for the process's lifetime.
unsafe extern "C" {
    // restore: none
    static __ehdr_start: [u8; 18];
}

/// `e_type` of a position-independent (`ET_DYN`) ELF image.
const ET_DYN: u16 = 3;

/// Whether this process's own image is position-independent (`ET_DYN`), the
/// only kind for which the main-thread stack reservation holds
/// (docs/userspace-memory-model.md § Bootstrap Cross-Boundary VAs).
fn own_image_is_position_independent() -> bool {
    // SAFETY: `__ehdr_start` is this image's ELF header, mapped read-only for
    // the process's lifetime; its first 18 bytes hold `e_ident` and the
    // little-endian `e_type`, both architectures being little-endian.
    let header = unsafe { &*core::ptr::addr_of!(__ehdr_start) };
    u16::from_le_bytes([header[16], header[17]]) == ET_DYN
}

/// Register the main thread's demand-growth range with the pager: the pages of
/// a [`DEFAULT_DEMAND_STACK_PAGES`]-page stack ending at `stack_top` below the
/// `committed_pages` the loader mapped (`process_layout::main_stack_growth`).
/// At least `process_abi::STACK_GUARD_PAGES` pages below the range stay
/// unregistered as the guard, inside the reservation the creator's layout
/// leaves below every stack top, so an overflow past it faults on an address
/// the pager declines. On an error the stack keeps only its committed pages,
/// the pages below which the pager declines in the same way.
///
/// For a demand-paged process only: a pinned one has no pager to back the
/// range.
fn register_main_stack_growth(stack_top: u64, committed_pages: u32) -> crate::io::Result<()> {
    use crate::io::{ErrorKind, const_error};
    if !own_image_is_position_independent() {
        return Err(const_error!(ErrorKind::Other, "seraph: ET_EXEC image; no stack reservation"));
    }
    let (base, pages) = process_layout::main_stack_growth(
        stack_top,
        u64::from(committed_pages),
        DEFAULT_DEMAND_STACK_PAGES,
    )
    .ok_or(const_error!(ErrorKind::Other, "seraph: committed stack leaves no growth range"))?;
    let ipc_buf = current_ipc_buf();
    if ipc_buf.is_null() {
        return Err(const_error!(ErrorKind::Other, "seraph: IPC buffer not registered"));
    }
    let info = startup_info();
    if info.memmgr_endpoint == 0 {
        return Err(const_error!(ErrorKind::Other, "seraph: no pager (memmgr unreachable)"));
    }
    // The pager maps the range's frames from this address space's page-table
    // pool, which the loader's mappings did not fund for it. Best effort, as
    // for every demand region (`register_demand_paged`): the pager funds the
    // pool itself when a fault finds it exhausted.
    let _ = fund_aspace_pt_budget(info.self_aspace, pages);
    // SAFETY: current_ipc_buf returns the registered IPC buffer page.
    if !unsafe { register_rw_region(info.memmgr_endpoint, ipc_buf, base, pages) } {
        return Err(const_error!(ErrorKind::Other, "seraph: REGISTER_REGION rejected"));
    }
    Ok(())
}

/// A guarded demand-paged thread stack: a reserved VA window whose upper
/// `usable_pages` are registered RW-demand and whose lowest `guard_pages` are
/// reserved but left unregistered. Because the stack grows down, an overflow
/// past the usable region faults in the guard hole; the pager declines the
/// unregistered address and the kernel kills the thread (and, via the
/// address-space death-observer, the whole process) instead of letting the
/// stack silently grow into adjacent memory.
pub(crate) struct GuardedStack {
    /// The whole reservation (guard + usable), released on teardown.
    range: ReservedRange,
    /// Base of the usable (registered) region — `range.va_start +
    /// guard_pages * PAGE_SIZE`.
    usable_base: u64,
    usable_pages: u64,
}

impl GuardedStack {
    /// Top of the usable region — the initial stack pointer (the stack grows
    /// down from here toward the guard).
    pub(crate) fn usable_top(&self) -> u64 {
        self.usable_base + self.usable_pages * syscall_abi::PAGE_SIZE
    }
}

/// Reserve a guarded demand-paged stack: `guard_pages` unregistered pages below
/// `usable_pages` of RW demand-paged stack. The process must be demand-paged
/// (the system default; not `CREATE_PINNED`). On any failure the reservation is
/// released.
///
/// Composes [`register_demand_paged`]'s steps but registers only the upper
/// `usable_pages`, leaving the guard hole below to fault fatally. Pairs with
/// [`unregister_guarded_stack`].
pub(crate) fn reserve_guarded_stack(
    usable_pages: u64,
    guard_pages: u64,
) -> crate::io::Result<GuardedStack> {
    let ipc_buf = current_ipc_buf();
    if ipc_buf.is_null() {
        return Err(crate::io::Error::other("seraph: IPC buffer not registered"));
    }
    let info = startup_info();
    let memmgr_ep = info.memmgr_endpoint;
    if memmgr_ep == 0 {
        return Err(crate::io::Error::other("seraph: no pager (memmgr unreachable)"));
    }
    let total = guard_pages
        .checked_add(usable_pages)
        .filter(|&t| t != 0 && usable_pages != 0)
        .ok_or_else(|| crate::io::Error::other("seraph: invalid stack geometry"))?;
    // The usable region is the demand region, so its base, above the guard,
    // takes the demand alignment.
    let guard_bytes = guard_pages * syscall_abi::PAGE_SIZE;
    let range = pal_reserve::reserve_pages_aligned(
        total,
        process_layout::demand_region_align(usable_pages),
        guard_bytes,
    )
    .map_err(|_| crate::io::Error::other("seraph: VA reservation failed"))?;
    let usable_base = range.va_start() + guard_bytes;
    // Fund this address space's page-table growth budget for the usable region
    // only — the guard is never backed — so the stack's first faults stay off
    // the pager's own funding path. Best effort: the funding is not reserved
    // for the stack, since another thread's mapping may draw it first, and the
    // pager funds the pool itself when a fault finds it exhausted
    // (services/memmgr/docs/memory-pool.md § Client page-table funding). A
    // shortfall, such as a concurrent spawn's stack drawing the pool between
    // this top-up and its check, therefore does not fail the spawn.
    let _ = fund_aspace_pt_budget(info.self_aspace, usable_pages);
    // SAFETY: current_ipc_buf returns the registered IPC buffer page.
    if !unsafe { register_rw_region(memmgr_ep, ipc_buf, usable_base, usable_pages) } {
        unreserve_pages(range);
        return Err(crate::io::Error::other("seraph: REGISTER_REGION rejected"));
    }
    Ok(GuardedStack {
        range,
        usable_base,
        usable_pages,
    })
}

/// Tear down a guarded stack: UNREGISTER_REGION the usable region (memmgr unmaps
/// every frame it backed and returns them to the pool), then release the VA.
/// Call only once the thread has left user-mode — its stack is no longer in use.
///
/// The VA is released only once memmgr has answered the unregister. When no
/// answer comes, memmgr may still hold the region, so the reservation is kept
/// for the process's lifetime rather than handed to a later reservation whose
/// pages memmgr would back.
pub(crate) fn unregister_guarded_stack(stack: GuardedStack) {
    let usable_len = stack.usable_pages.saturating_mul(syscall_abi::PAGE_SIZE);
    unregister_then_unreserve(stack.range, stack.usable_base, usable_len);
}

// ── System log macro surface ────────────────────────────────────────────────
//
// The badged SEND cap procmgr seeds at process create-time (recorded in
// `StartupInfo::log_send_cap` and installed via `::log::install_badged_cap`
// during `_start`) is the destination of every `seraph::log!` call. No
// discovery roundtrip; the cap is live from the first instruction of
// user code.

/// System-log access surface. Re-exports the `shared/log` wire-format
/// helpers wrapped against the calling thread's registered IPC buffer.
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub mod log {
    use super::current_ipc_buf;
    use crate::boxed::Box;
    use crate::cell::{Cell, RefCell};
    use crate::marker::PhantomData;

    crate::thread_local! {
        /// The calling thread's held queue ([`hold`]): allocated at the
        /// thread's first hold and kept for its life. Dropped with the thread,
        /// it counts any lines still queued as dropped (`::log::HeldQueue`).
        /// Its first read registers its destructor, which allocates, so only
        /// [`hold`], and a log call while [`HOLD`] says the thread holds or
        /// has queued lines, read it.
        // restore: none
        static HELD: RefCell<Option<Box<::log::HeldQueue>>> = const { RefCell::new(None) };
    }

    /// The calling thread's holds, and whether its queue holds lines to send
    /// (`::log::HoldState`). A native thread-local without a destructor, so
    /// every log call, and every hold a server takes on each turn, reads it
    /// at the cost of a load, before the heap exists or after it failed
    /// included.
    #[thread_local]
    // restore: none
    static HOLD: Cell<::log::HoldState> = Cell::new(::log::HoldState::new());

    /// Whether [`HELD`] holds the thread's queue: set by the first hold whose
    /// allocation succeeded.
    #[thread_local]
    // restore: none
    static HAS_QUEUE: Cell<bool> = Cell::new(false);

    /// The source of the calling thread's held queue that `_start` installs
    /// (`::log::install_hold_source`): runs `f` on the queue while the thread
    /// holds its lines, and marks whether the queue holds lines to send after
    /// it. `false`, `f` not run, on a thread that holds none, and on one
    /// already inside a use of its queue: a panic while the queue is being
    /// sent then sends its own lines at once.
    pub(crate) fn with_held(f: &mut dyn FnMut(&mut ::log::HeldQueue)) -> bool {
        let mut state = HOLD.get();
        if !state.holding() {
            return false;
        }
        let used = HELD
            .try_with(|held| {
                let Ok(mut held) = held.try_borrow_mut() else {
                    return false;
                };
                let Some(queue) = held.as_deref_mut() else {
                    return false;
                };
                f(queue);
                if queue.is_empty() {
                    let _ = state.take_pending();
                } else {
                    state.mark_queued();
                }
                true
            })
            .unwrap_or(false);
        if used {
            HOLD.set(state);
        }
        used
    }

    /// Send the calling thread's queue, which holds lines (`::log::release_held`).
    /// Kept out of line, as [`allocate_queue`] is.
    #[cold]
    #[inline(never)]
    fn release() {
        let _ = HELD.try_with(|held| {
            if let Ok(mut held) = held.try_borrow_mut()
                && let Some(queue) = held.as_deref_mut()
            {
                // SAFETY: `current_ipc_buf` is null or this thread's
                // registered IPC buffer page (`_start` and the spawn
                // trampoline set it after registering).
                unsafe { ::log::release_held(queue, current_ipc_buf()) };
            }
        });
    }

    /// The calling thread's hold of its log lines, from [`hold`] until it is
    /// dropped.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    #[must_use = "the lines are held only until the hold is dropped"]
    pub struct LogHold {
        /// The hold was begun, so its drop ends one.
        began: bool,
        /// A hold is the calling thread's: it is neither `Send` nor `Sync`.
        _thread: PhantomData<*const ()>,
    }

    /// Hold the calling thread's log lines until the returned [`LogHold`] is
    /// dropped: each `log!`, with fields or without, the thread makes
    /// meanwhile is queued, in order, and the drop of the outermost hold sends
    /// the queue, so none of them makes a log call, which may wait on the log
    /// receiver for `::log::LOG_CALL_TIMEOUT_MS` when logd is not receiving,
    /// until then. [`emit_line`] and [`emit_line_on`] are not held: each
    /// sends its line at once, ahead of the held ones, and may wait so.
    ///
    /// It serves the rule that a server makes no log call while it holds a
    /// lock its request path needs: a server takes a hold with the lock and
    /// drops it after the lock (`runtime/ruststd/README.md` § Held log
    /// lines). Holds nest, and only the outermost's drop sends the queue. The
    /// queue keeps `::log::HELD_BYTES` bytes of messages; a line that does
    /// not fit is dropped and counted, and the process's next log call reports
    /// the count, as it reports a line logd refused. A panic sends the queue
    /// first, then its own message. A thread's first hold allocates its queue;
    /// when that allocation fails, the hold holds nothing and the thread's
    /// lines are sent as they are logged. A name registration
    /// ([`register_name`]) is never held.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    #[inline]
    pub fn hold() -> LogHold {
        if !HAS_QUEUE.get() && !allocate_queue() {
            return LogHold { began: false, _thread: PhantomData };
        }
        let mut state = HOLD.get();
        state.begin();
        HOLD.set(state);
        LogHold { began: true, _thread: PhantomData }
    }

    /// Allocate the calling thread's held queue, at its first hold; `false`
    /// when it cannot be allocated, and the hold is then not begun. Kept out
    /// of line, so [`hold`], inlined into a server's per-request lock, is a
    /// few loads and stores.
    #[cold]
    #[inline(never)]
    fn allocate_queue() -> bool {
        let allocated = HELD
            .try_with(|held| {
                let Ok(mut held) = held.try_borrow_mut() else {
                    return false;
                };
                if held.is_none() {
                    // SAFETY: all-zero bytes are an empty queue
                    // (`::log::HeldQueue`): every field is an integer, a
                    // `bool` or a byte array. The queue is allocated zeroed
                    // because it is too large to build on a stack.
                    *held = Box::<::log::HeldQueue>::try_new_zeroed()
                        .ok()
                        .map(|queue| unsafe { queue.assume_init() });
                }
                held.is_some()
            })
            .unwrap_or(false);
        if allocated {
            HAS_QUEUE.set(true);
        }
        allocated
    }

    #[stable(feature = "seraph_ext", since = "1.0.0")]
    impl Drop for LogHold {
        /// End the hold; the end of the outermost sends the thread's queue
        /// when it holds lines (`::log::release_held`).
        #[inline]
        fn drop(&mut self) {
            if !self.began {
                return;
            }
            let mut state = HOLD.get();
            let send = state.end();
            // The state is stored before the send: a log call the send makes
            // is not held.
            HOLD.set(state);
            if send {
                release();
            }
        }
    }

    /// Send the calling thread's held lines now, in order, without ending its
    /// holds: for a thread about to end the process (`std::process::exit`) or
    /// itself inside a hold, whose queued lines would otherwise be lost. It
    /// makes the log calls a hold defers, so a server calls it under its lock
    /// only on a path that serves no further request. A thread that holds no
    /// lines sends nothing.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub fn send_held() {
        let mut state = HOLD.get();
        if !state.take_pending() {
            return;
        }
        HOLD.set(state);
        release();
    }

    /// The process's log sender ([`send_from_thread`]): the queue of every
    /// thread's log messages, which its thread sends.
    struct Sender {
        state: crate::sync::Mutex<SenderState>,
        /// Signalled when a message is queued; the sender waits on it.
        more: crate::sync::Condvar,
        /// Signalled when the sender has sent all it held; a drain
        /// ([`sender_drain`]) waits on it.
        idle: crate::sync::Condvar,
    }

    /// What [`Sender`]'s lock guards.
    struct SenderState {
        queue: Box<::log::SenderQueue>,
        /// The sender has taken a message off the queue and may still be
        /// sending it.
        sending: bool,
    }

    /// The process's log sender, one reference to its `Arc` that is never
    /// given back; null before [`send_from_thread`] starts it, and in a process
    /// a restore created, whose captured sender thread is not in it
    /// ([`rebind_log_sender`]).
    // restore: rebound
    static SENDER: crate::sync::atomic::AtomicPtr<Sender> =
        crate::sync::atomic::AtomicPtr::new(crate::ptr::null_mut());

    /// The calling thread is inside a use of the sender's queue: a log call a
    /// panic there makes is sent from the thread rather than queued, and a
    /// drain does not wait, since the thread holds the queue's lock.
    #[thread_local]
    // restore: none
    static IN_SENDER_QUEUE: Cell<bool> = Cell::new(false);

    /// The calling thread is the log sender, which never waits for itself.
    #[thread_local]
    // restore: none
    static IS_SENDER: Cell<bool> = Cell::new(false);

    /// The running log sender, if any.
    fn sender() -> Option<&'static Sender> {
        let raw = SENDER.load(crate::sync::atomic::Ordering::Acquire);
        // SAFETY: a non-null `SENDER` came from `Arc::into_raw` in
        // `send_from_thread`, whose reference is never given back, so the
        // `Sender` is never freed.
        (!raw.is_null()).then(|| unsafe { &*raw })
    }

    /// The source of the sender's queue that [`send_from_thread`] installs
    /// (`::log::install_sender`): runs `f` on the queue under its lock and
    /// wakes the sender when `f` left messages queued. `false`, `f` not
    /// run, with no sender, and on a thread already inside a use of the queue.
    fn sender_source(f: &mut dyn FnMut(&mut ::log::SenderQueue)) -> bool {
        let Some(sender) = sender() else {
            return false;
        };
        if IN_SENDER_QUEUE.get() {
            return false;
        }
        IN_SENDER_QUEUE.set(true);
        let mut state = sender.state.lock().unwrap_or_else(crate::sync::PoisonError::into_inner);
        f(&mut state.queue);
        let queued = !state.queue.is_empty();
        drop(state);
        IN_SENDER_QUEUE.set(false);
        if queued {
            sender.more.notify_one();
        }
        true
    }

    /// Wait, for at most `bound_ms`, until the sender has sent every queued
    /// message and is sending none, and return whether the time ran out first
    /// (`::log::SenderDrain`); `false` at once without a sender, on the
    /// sender's thread and on one inside a use of the queue. A sender that has
    /// sent everything is at its wait for the next message, or does nothing
    /// before it but park: it holds no lock but its own queue's, which a
    /// restore drops with the queue ([`rebind_log_sender`]), and allocates
    /// nothing ([`sender_main`]), which a quiesce point needs
    /// (`super::checkpoint::quiesce`).
    pub(super) fn sender_drain(bound_ms: u32) -> bool {
        let Some(sender) = sender() else {
            return false;
        };
        if IS_SENDER.get() || IN_SENDER_QUEUE.get() {
            return false;
        }
        let end = crate::time::Instant::now()
            + crate::time::Duration::from_millis(u64::from(bound_ms));
        let mut state = sender.state.lock().unwrap_or_else(crate::sync::PoisonError::into_inner);
        while !state.queue.is_empty() || state.sending {
            let Some(left) = end.checked_duration_since(crate::time::Instant::now()) else {
                return true;
            };
            state = sender
                .idle
                .wait_timeout(state, left)
                .unwrap_or_else(crate::sync::PoisonError::into_inner)
                .0;
        }
        false
    }

    /// The log sender's thread: wait for a queued message, send it
    /// (`::log::send_next`), and again. It signals its spawner right before
    /// its first wait, with the queue empty, since nothing queues on it until
    /// the spawn has returned and the source is installed. What that wait
    /// needs, the thread's park notification, it has by then, so the wait
    /// takes no memory from the heap (`runtime/ruststd/README.md` § Runtime
    /// threads).
    fn sender_main(sender: &Sender, started: crate::os::seraph::thread::StartSignal) {
        IS_SENDER.set(true);
        let ipc_buf = current_ipc_buf();
        if ipc_buf.is_null() {
            // No IPC buffer, so the thread cannot send; it ends without
            // signalling, which fails the spawn.
            drop(started);
            return;
        }
        // A park of no time makes the notification and does not block.
        crate::thread::park_timeout(crate::time::Duration::ZERO);
        let mut started = Some(started);
        loop {
            let mut state =
                sender.state.lock().unwrap_or_else(crate::sync::PoisonError::into_inner);
            while state.queue.is_empty() {
                if state.sending {
                    state.sending = false;
                    sender.idle.notify_all();
                }
                if let Some(started) = started.take() {
                    started.send();
                }
                state = sender.more.wait(state).unwrap_or_else(crate::sync::PoisonError::into_inner);
            }
            state.sending = true;
            drop(state);
            // SAFETY: `ipc_buf` is this thread's registered IPC buffer page
            // (the spawn trampoline set it after registering; checked
            // non-null above).
            let _ = unsafe { ::log::send_next(ipc_buf) };
        }
    }

    /// Have the process's log sender, a runtime thread, send every log
    /// message the process's threads log from now on, so no thread of the
    /// process waits on the log receiver (`runtime/ruststd/README.md` § Held
    /// log lines): each message is queued, with the time it was emitted, on
    /// one queue of `::log::SENDER_BYTES`, and goes out with its age, so logd
    /// stamps it when it was emitted. A message that does not fit is dropped
    /// and counted. A panic, and the process's exit, give the sender
    /// `::log::LOG_CALL_TIMEOUT_MS` to send what it holds and send the rest
    /// from the calling thread. For a server a restart of logd waits on
    /// through bounded calls, which calls it once at its start; there is no
    /// way back, and a second call does nothing. When the sender cannot be
    /// started, the process sends its lines as it logs them, and says so in
    /// one line.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub fn send_from_thread() {
        if sender().is_some() {
            return;
        }
        // SAFETY: all-zero bytes are an empty queue (`::log::MessageQueue`):
        // every field is an integer, a `bool` or a byte array. It is
        // allocated zeroed because it is too large to build on a stack.
        let Ok(queue) = Box::<::log::SenderQueue>::try_new_zeroed()
            .map(|queue| unsafe { queue.assume_init() })
        else {
            not_started(format_args!("no memory for its queue"));
            return;
        };
        let sender = crate::sync::Arc::new(Sender {
            state: crate::sync::Mutex::new(SenderState { queue, sending: false }),
            more: crate::sync::Condvar::new(),
            idle: crate::sync::Condvar::new(),
        });
        let threads = crate::sync::Arc::clone(&sender);
        let spawned = crate::os::seraph::thread::runtime_spawn("seraph-log-sender", move |started| {
            sender_main(&threads, started);
        });
        match spawned {
            Ok(_detached) => {
                SENDER.store(
                    crate::sync::Arc::into_raw(sender).cast_mut(),
                    crate::sync::atomic::Ordering::Release,
                );
                ::log::install_sender(sender_source, sender_drain);
            }
            Err(err) => not_started(format_args!("{err}")),
        }
    }

    /// Log, once per failed [`send_from_thread`], that the process's log
    /// sender was not started and why.
    #[cold]
    fn not_started(why: core::fmt::Arguments<'_>) {
        __emit_at(
            ::ipc::stream_labels::LEVEL_WARN,
            format_args!("log sender not started ({why}); lines are sent as they are logged"),
        );
    }

    /// Send what the process's log sender has not sent, after the calling
    /// thread's held lines, and return once logd took each line, or once the
    /// bound ran out: `log::LOG_CALL_TIMEOUT_MS` for the sender and as long
    /// again for what this thread then sends itself, less when the calling
    /// thread's call deadline ([`super::with_call_deadline`]) is nearer
    /// (runtime/ruststd/README.md § Log sender). Without a log sender only the
    /// thread's held lines are sent. A line logd has not taken by the end of
    /// the bound is lost.
    ///
    /// The exit paths call it, `_start`'s after `main` and
    /// `std::process::exit`'s, through `sys::stdio::close_all`. A process
    /// calls it itself before a step that ends it, or the machine, without its
    /// exit, when its lines are to be kept.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub fn flush() {
        // SAFETY: `current_ipc_buf` is null or this thread's registered IPC
        // buffer page (`_start` and the spawn trampoline set it after
        // registering).
        unsafe { ::log::flush_sender(current_ipc_buf()) };
    }

    /// Whether this process's log sender has room for `messages` more messages,
    /// each a line of at most `log::CHUNK_SIZE` bytes, so logging them now
    /// drops none of them (`::log::queue_takes`); `true` without a log sender.
    /// The answer holds until another thread of the process logs, so it serves
    /// a process that logs on one thread, or whose threads log in turns. svcmgr
    /// asks before it logs the lines it held for logd's death
    /// (runtime/ruststd/README.md § Log sender).
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    #[must_use]
    pub fn queue_takes(messages: usize) -> bool {
        ::log::queue_takes(messages)
    }

    /// Forget the log sender in a process a restore created
    /// (docs/checkpoint-restore.md § Restore entry and handle rebinding): its
    /// thread is not in the new process. The captured sender is left unfreed
    /// and unused, and `::log::rebind_log` uninstalls its source; a later
    /// [`send_from_thread`] starts another.
    // restore: reset
    pub(crate) fn rebind_log_sender() {
        SENDER.store(crate::ptr::null_mut(), crate::sync::atomic::Ordering::Release);
    }

    /// Return the cached badged SEND cap on the system log endpoint
    /// (pre-installed at `_start` from `ProcessInfo.log_send_cap`).
    /// Returns `0` when no log cap was seeded for this process (init,
    /// memmgr, procmgr themselves, or processes spawned before logd
    /// existed).
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub fn acquire() -> u64 {
        ::log::ensure_badged_cap(current_ipc_buf())
    }

    /// The env entry that gives a child this process's level: `SERAPH_LOG=<name>`
    /// and its terminating NUL, one entry of an env blob, for a spawner whose
    /// children inherit its level (`services/logd/docs/ipc-interface.md`
    /// § Levels). `None` while the process logs at info, the level a child
    /// without the entry takes.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub fn inherited_level_entry() -> Option<crate::vec::Vec<u8>> {
        let level = ::log::max_level();
        if level == ::ipc::stream_labels::LEVEL_INFO {
            return None;
        }
        let mut entry = [0u8; ::log::LEVEL_ENTRY_MAX];
        let len = ::log::level_entry(level, &mut entry)?;
        Some(entry.get(..len)?.to_vec())
    }

    /// Register a display name for this process's log stream.
    /// Idempotent — re-registration with the same name is a silent
    /// no-op at the receiver. Names longer than the receiver's
    /// per-slot buffer are truncated. init-logd, before the handover, and
    /// logd number each instance of a display name: the first shows as
    /// `[name]`, a later one as `[name#n]`, and a `#` in a registered
    /// name is stored, and shown, as `_`
    /// (`ipc::stream_labels::STREAM_REGISTER_NAME`;
    /// `services/logd/docs/sinks.md` § Display names). The process keeps
    /// the name and registers it again whenever logd answers a log call
    /// that it holds none, as a restarted logd does, so one registration
    /// names every later line (`::log::register_name`).
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub fn register_name(name: &[u8]) {
        let buf = current_ipc_buf();
        let cap = ::log::ensure_badged_cap(buf);
        // SAFETY: `current_ipc_buf` is null or this thread's registered IPC
        // buffer page (`_start` and the spawn trampoline set it after
        // registering).
        unsafe { ::log::register_name(cap, buf, name) };
    }

    /// Tell this process's log client that a new log receiver has started
    /// on the log endpoint in place of one that stopped receiving, so the
    /// next log call waits the full bound again even when an earlier one
    /// timed out (`::log::receiver_restarted`). svcmgr calls it once it has
    /// restarted logd, and again before it writes the lines it held for
    /// logd's death.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub fn receiver_restarted() {
        ::log::receiver_restarted();
    }

    /// Make every log call of this process send its line once, dropping and
    /// counting a line logd refuses past the process's window rather than
    /// waiting to send it again, and charge every call's wait to the process's
    /// patience with logd, to which an answer within
    /// `::log::LOG_CALL_PROMPT_MS` gives that much back
    /// (`::log::set_no_wait`): for a service logd's own progress waits on,
    /// which calls it once at start.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub fn set_no_wait() {
        ::log::set_no_wait();
    }

    /// Send `line` at `level` (an `ipc::stream_labels::LEVEL_*` code) as one
    /// log line, as a levelled `log!` sends it, and report whether the log
    /// took it, for a sender that owes a run of lines whole: crashd's report
    /// blocks (`::log::emit_line`). `false` when the line's call failed, after
    /// which logd may still hold it, so a line sent again can arrive twice, or
    /// when logd refused it past the process's window and the wait for room
    /// would pass the call's bound or the thread's call deadline: a line
    /// refused so is handed back, not counted as dropped, for the caller to
    /// send again. `true` when the call was answered, and when nothing is
    /// owed: no log cap is installed, or the process does not log at `level`.
    /// A line longer than one message, 512 bytes with its newline, is cut to
    /// fit it. The line is sent at once, past the thread's `hold` and the
    /// process's log sender (`send_from_thread`), so it can reach logd before
    /// lines logged ahead of it.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    #[must_use]
    pub fn emit_line(level: u64, line: &str) -> bool {
        // SAFETY: `current_ipc_buf` is null or this thread's registered IPC
        // buffer page (`_start` and the spawn trampoline set it after
        // registering).
        unsafe { ::log::emit_line(current_ipc_buf(), level, line) }
    }

    /// [`emit_line`] on the log `SEND` `cap` in place of the process's own
    /// log cap (`::log::emit_line_on`), under the same bounds, the calling
    /// thread's call deadline among them, the same level filter, and the same
    /// meaning of its result; `true`, with nothing sent, for a `cap` of 0,
    /// and `false` for a crash report's `SEND` once logd has retired the
    /// report's slot at its process's end, from when it takes no line on it.
    /// crashd writes a report block on the `SEND` procmgr mints for the crash
    /// report with it.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    #[must_use]
    pub fn emit_line_on(cap: u64, level: u64, line: &str) -> bool {
        // SAFETY: `current_ipc_buf` is null or this thread's registered IPC
        // buffer page (`_start` and the spawn trampoline set it after
        // registering).
        unsafe { ::log::emit_line_on(cap, current_ipc_buf(), level, line) }
    }

    /// Macro entry point of a bare `log!`: [`__emit_at`] at the info
    /// level.
    #[doc(hidden)]
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub fn __emit(args: core::fmt::Arguments<'_>) {
        __emit_at(::ipc::stream_labels::LEVEL_INFO, args);
    }

    /// Macro entry point of a levelled `log!`. Resolves the calling
    /// thread's IPC buffer and the process-global badged cap, then formats
    /// `args` and emits one line at `level` (an
    /// `ipc::stream_labels::LEVEL_*` code) as `STREAM_BYTES` messages
    /// (split across IPC chunks if longer than 512 bytes). Silently drops
    /// when no log cap is acquirable.
    #[doc(hidden)]
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub fn __emit_at(level: u64, args: core::fmt::Arguments<'_>) {
        // SAFETY: `current_ipc_buf` is null or this thread's registered IPC
        // buffer page (`_start` and the spawn trampoline set it after
        // registering).
        unsafe { ::log::emit(current_ipc_buf(), level, args) };
    }

    /// Macro entry point of a `log!` with fields. Resolves the calling
    /// thread's IPC buffer and the process-global badged cap, then builds a
    /// record of `message` and `fields` (`ipc::log_record`) and emits it at
    /// `level` as one `STREAM_RECORD` message, clipped to the record limit.
    /// Silently drops when no log cap is acquirable.
    #[doc(hidden)]
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub fn __emit_record(
        level: u64,
        message: core::fmt::Arguments<'_>,
        fields: &[(&str, &dyn core::fmt::Display)],
    ) {
        // SAFETY: `current_ipc_buf` is null or this thread's registered IPC
        // buffer page (`_start` and the spawn trampoline set it after
        // registering).
        unsafe { ::log::emit_record(current_ipc_buf(), level, message, fields) };
    }

    /// Whether `key` is a valid field key, `[a-z0-9_]` of 1 to
    /// `ipc::log_record::KEY_MAX_LEN` bytes. `log!` checks each key with it
    /// at compile time.
    ///
    /// This is `ipc::log_record::is_valid_key` restated: a const-stable std
    /// function cannot call a const function of a crate outside std's staged
    /// API. The assertion below holds the two to the same answers.
    #[doc(hidden)]
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    #[rustc_const_stable(feature = "seraph_ext", since = "1.0.0")]
    #[must_use]
    pub const fn __valid_key(key: &str) -> bool {
        let key = key.as_bytes();
        if key.is_empty() || key.len() > ::ipc::log_record::KEY_MAX_LEN {
            return false;
        }
        let mut i = 0;
        while i < key.len() {
            let b = key[i];
            if !(b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_') {
                return false;
            }
            i += 1;
        }
        true
    }

    // `__valid_key` and `ipc::log_record::is_valid_key` agree on each class
    // of key: valid, empty, too long, and each kind of refused byte.
    const _: () = {
        const KEYS: [&str; 9] = [
            "exit_reason",
            "a0_",
            "",
            "abcdefghijklmnopqrstuvwxyz_01234",
            "abcdefghijklmnopqrstuvwxyz_012345",
            "Badge",
            "r#type",
            "a-b",
            "caf\u{e9}",
        ];
        let mut i = 0;
        while i < KEYS.len() {
            assert!(
                __valid_key(KEYS[i]) == ::ipc::log_record::is_valid_key(KEYS[i].as_bytes())
            );
            i += 1;
        }
    };

    // The level codes `log!`'s arms pass to `__emit_at` and `__emit_record`
    // as literals, since the macro expands in crates that cannot name `ipc`.
    const _: () = assert!(
        ::ipc::stream_labels::LEVEL_EMERGENCY == 0
            && ::ipc::stream_labels::LEVEL_ALERT == 1
            && ::ipc::stream_labels::LEVEL_CRITICAL == 2
            && ::ipc::stream_labels::LEVEL_ERROR == 3
            && ::ipc::stream_labels::LEVEL_WARN == 4
            && ::ipc::stream_labels::LEVEL_NOTICE == 5
            && ::ipc::stream_labels::LEVEL_INFO == 6
            && ::ipc::stream_labels::LEVEL_DEBUG == 7
    );
}

/// Service-registry client surface. Re-exports
/// [`::registry_client::lookup`] against the std-built instance of
/// registry-client — direct dependents would otherwise pull in their
/// own compile of the crate and miss the `REGISTRY_CAP` static that
/// `_start` installed.
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub mod registry {
    use super::current_ipc_buf;

    /// Look up `name` in svcmgr's discovery registry. Returns
    /// `Some(cap)` where the cap is a fresh SEND derived by svcmgr;
    /// `None` on any failure.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub fn lookup(name: &[u8]) -> Option<u64> {
        let buf = current_ipc_buf();
        if buf.is_null() {
            return None;
        }
        // SAFETY: current_ipc_buf returns the registered IPC buffer page.
        unsafe { ::registry_client::lookup_within(name, buf, super::call_time_left()) }
            .ok()
            .flatten()
    }

    /// Return the installed registry cap, or zero if `_start` did not
    /// seed one (e.g. process spawned before svcmgr existed, or a process
    /// in a session's tree).
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub fn registry_cap() -> u64 {
        ::registry_client::registry_cap()
    }
}

/// System-log macro. Formats and emits one log line on the process's
/// badged SEND cap, which `_start` installs from `ProcessInfo.log_send_cap`.
/// The receiver tags each line with the registered display name
/// (default `[?]`); see [`log::register_name`].
///
/// `log!("fmt", args…)` logs at the info level. A leading keyword, one of
/// the eight RFC 5424 severities `emergency:`, `alert:`, `critical:`,
/// `error:`, `warn:`, `notice:`, `info:` or `debug:`, sets the level, as
/// in `log!(warn: "retrying {name}")`; the receiver tags every line with its
/// level (`services/logd/docs/ipc-interface.md` § Levels).
///
/// Give each line the level that document's § Levels rule gives it:
/// emergency when the system cannot go on, alert when an operator must act
/// now, critical for a component lost with the system degrading around it,
/// error for a failure the component does not recover from, warn for an
/// anomaly it recovers from, notice for a significant normal event shown
/// once, info for lifecycle shown once per event and for every test-harness
/// line, and debug for per-request, per-step or per-message detail. A line
/// an xtask check or a CI pattern
/// matches stays at info unless the check changes with it, and so does a
/// line a document says the component logs or tells its reader to read.
///
/// Non-allocating — stages the text in a 512-byte stack buffer that is
/// sent in chunks as it fills, so a message of any length is sent in full;
/// a failed send drops the chunks after it, and the receiver may emit a
/// long message as several lines.
///
/// A `;` after the format string and its positional arguments starts a
/// list of fields, as in `log!(warn: "retrying {}", path; attempt = n,
/// errno = e)`. Each value is formatted with `Display`, and the line is
/// sent as one record whose message and values reach the receiver
/// length-delimited, so no value or message text can read as a further
/// field (`services/logd/docs/ipc-interface.md`
/// § `stream_labels::STREAM_RECORD`). A key is `[a-z0-9_]{1,32}` and is
/// checked at compile time; a key may repeat. This form takes no named
/// format arguments. A record is at most `ipc::log_record::RECORD_MAX_BYTES`
/// long, staged on the stack: a message or value that does not fit is cut on
/// a character boundary, a field with no room for its key is dropped, and
/// once anything is cut or dropped every later field is dropped too.
#[macro_export]
#[stable(feature = "seraph_ext", since = "1.0.0")]
macro_rules! __seraph_log {
    // The literal codes are `ipc::stream_labels::LEVEL_*`, which
    // `std::os::seraph::log` asserts. The arms with fields come before the
    // plain arms they would otherwise reach.
    (emergency: $fmt:literal $(, $arg:expr)* ; $($key:ident = $val:expr),+ $(,)?) => {{
        $crate::__seraph_log!(@record 0, $fmt $(, $arg)* ; $($key = $val),+)
    }};
    (alert: $fmt:literal $(, $arg:expr)* ; $($key:ident = $val:expr),+ $(,)?) => {{
        $crate::__seraph_log!(@record 1, $fmt $(, $arg)* ; $($key = $val),+)
    }};
    (critical: $fmt:literal $(, $arg:expr)* ; $($key:ident = $val:expr),+ $(,)?) => {{
        $crate::__seraph_log!(@record 2, $fmt $(, $arg)* ; $($key = $val),+)
    }};
    (error: $fmt:literal $(, $arg:expr)* ; $($key:ident = $val:expr),+ $(,)?) => {{
        $crate::__seraph_log!(@record 3, $fmt $(, $arg)* ; $($key = $val),+)
    }};
    (warn: $fmt:literal $(, $arg:expr)* ; $($key:ident = $val:expr),+ $(,)?) => {{
        $crate::__seraph_log!(@record 4, $fmt $(, $arg)* ; $($key = $val),+)
    }};
    (notice: $fmt:literal $(, $arg:expr)* ; $($key:ident = $val:expr),+ $(,)?) => {{
        $crate::__seraph_log!(@record 5, $fmt $(, $arg)* ; $($key = $val),+)
    }};
    (info: $fmt:literal $(, $arg:expr)* ; $($key:ident = $val:expr),+ $(,)?) => {{
        $crate::__seraph_log!(@record 6, $fmt $(, $arg)* ; $($key = $val),+)
    }};
    (debug: $fmt:literal $(, $arg:expr)* ; $($key:ident = $val:expr),+ $(,)?) => {{
        $crate::__seraph_log!(@record 7, $fmt $(, $arg)* ; $($key = $val),+)
    }};
    (@record $lvl:literal, $fmt:literal $(, $arg:expr)* ; $($key:ident = $val:expr),+) => {{
        $(
            const _: () = ::core::assert!(
                $crate::os::seraph::log::__valid_key(::core::stringify!($key)),
                ::core::concat!(
                    "seraph::log!: field key `",
                    ::core::stringify!($key),
                    "` is not 1 to 32 of [a-z0-9_]"
                ),
            );
        )+
        $crate::os::seraph::log::__emit_record(
            $lvl,
            ::core::format_args!($fmt $(, $arg)*),
            &[$((::core::stringify!($key), &$val as &dyn ::core::fmt::Display)),+],
        )
    }};
    (emergency: $($arg:tt)+) => {{
        $crate::os::seraph::log::__emit_at(0, ::core::format_args!($($arg)+))
    }};
    (alert: $($arg:tt)+) => {{
        $crate::os::seraph::log::__emit_at(1, ::core::format_args!($($arg)+))
    }};
    (critical: $($arg:tt)+) => {{
        $crate::os::seraph::log::__emit_at(2, ::core::format_args!($($arg)+))
    }};
    (error: $($arg:tt)+) => {{
        $crate::os::seraph::log::__emit_at(3, ::core::format_args!($($arg)+))
    }};
    (warn: $($arg:tt)+) => {{
        $crate::os::seraph::log::__emit_at(4, ::core::format_args!($($arg)+))
    }};
    (notice: $($arg:tt)+) => {{
        $crate::os::seraph::log::__emit_at(5, ::core::format_args!($($arg)+))
    }};
    (info: $($arg:tt)+) => {{
        $crate::os::seraph::log::__emit_at(6, ::core::format_args!($($arg)+))
    }};
    (debug: $($arg:tt)+) => {{
        $crate::os::seraph::log::__emit_at(7, ::core::format_args!($($arg)+))
    }};
    ($fmt:literal $(, $arg:expr)* ; $($key:ident = $val:expr),+ $(,)?) => {{
        $crate::__seraph_log!(@record 6, $fmt $(, $arg)* ; $($key = $val),+)
    }};
    ($($arg:tt)*) => {{
        $crate::os::seraph::log::__emit(::core::format_args!($($arg)*))
    }};
}

// Re-export the macro at `std::os::seraph::log!` as well as the
// crate-root `std::__seraph_log!` placement that `#[macro_export]`
// generated. Macros and modules live in separate namespaces, so this
// re-export coexists with the `pub mod log { … }` above.
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub use crate::__seraph_log as log;

// ── Stack-size declaration macro ────────────────────────────────────────────
//
// Mirrors `process_abi::stack_pages!` but expands to a static typed via
// `std::os::seraph::StackNote` (std's copy of the `process_abi::StackNote`
// layout), so std-using binaries can declare a custom main-thread stack
// without adding `process-abi` to their Cargo manifest.

/// Declare the main-thread stack size for this binary as `$pages` 4 KiB
/// pages. Expands to a `#[used]` static placed in
/// `.note.seraph.stack`; loaders read it before mapping the child's
/// stack. Binaries that omit the macro inherit
/// `process_abi::DEFAULT_PROCESS_STACK_PAGES`.
#[macro_export]
#[stable(feature = "seraph_ext", since = "1.0.0")]
macro_rules! __seraph_stack_pages {
    ($pages:expr) => {
        #[used]
        #[unsafe(link_section = ".note.seraph.stack")]
        // restore: none
        static __SERAPH_STACK_NOTE: $crate::os::seraph::StackNote =
            $crate::os::seraph::StackNote::new($pages);
    };
}

#[stable(feature = "seraph_ext", since = "1.0.0")]
pub use crate::__seraph_stack_pages as stack_pages;

// ── Spawned-thread priority (BuilderExt) ────────────────────────────────────

/// Seraph-specific extensions to `std::thread`.
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub mod thread {
    use crate::cell::Cell;
    use crate::io;
    use crate::sync::atomic::{AtomicU8, Ordering};
    use crate::thread::{Builder, JoinHandle};

    /// The level the next spawn from the current thread places its child at,
    /// set for the length of one [`BuilderExt::spawn_at_priority`] call; 0
    /// when no spawn of this thread asks for one, and the child takes the
    /// process's `initial_priority`. Thread-local, since [`Builder::spawn`]
    /// creates the kernel thread (`sys::thread::Thread::new`) on the spawning
    /// thread before it returns.
    #[thread_local]
    // restore: none
    static SPAWN_PRIORITY: Cell<u8> = Cell::new(0);

    /// The level a [`BuilderExt::spawn_at_priority`] in progress on the
    /// current thread asks for, or 0; read by `sys::thread::Thread::new`.
    pub(crate) fn requested_spawn_priority() -> u8 {
        SPAWN_PRIORITY.get()
    }

    /// Whether the spawn in progress on the current thread is one of the
    /// runtime's own threads ([`runtime_spawn`]).
    #[thread_local]
    // restore: none
    static RUNTIME_SPAWN: Cell<bool> = Cell::new(false);

    /// [`StartSignal`] state: the new thread has not signalled yet.
    const STARTING: u8 = 0;
    /// [`StartSignal`] state: the new thread has reached the point its spawn
    /// waits for.
    const SENT: u8 = 1;
    /// [`StartSignal`] state: the new thread's main returned or unwound
    /// before it signalled.
    const ENDED: u8 = 2;

    /// The new thread's half of [`spawn_signalled`]'s wait. Its main calls
    /// [`StartSignal::send`] at the point its spawner waits for: a runtime
    /// thread right before the wait it idles at ([`runtime_spawn`]), a backed
    /// thread once its stack is touched ([`BuilderExt::spawn_backed`]). A
    /// signal dropped without that call, by a main that returned or unwound
    /// first, ends the spawner's wait with an error, so the wait ends on every
    /// path of the thread that does not end the process.
    pub(crate) struct StartSignal {
        state: crate::sync::Arc<AtomicU8>,
        /// The spawner, parked in [`spawn_signalled`] until the state leaves
        /// [`STARTING`]. The handle keeps its Parker, and the Parker's
        /// notification, alive for the `unpark` that follows the store.
        spawner: crate::thread::Thread,
        sent: bool,
    }

    impl StartSignal {
        /// Tell the spawner that this thread has reached the point its spawn
        /// waits for. A runtime thread calls it right before its first
        /// blocking wait, with nothing between the call and the wait but the
        /// call's own store and wake.
        pub(crate) fn send(mut self) {
            self.sent = true;
        }
    }

    impl Drop for StartSignal {
        fn drop(&mut self) {
            let state = if self.sent { SENT } else { ENDED };
            self.state.store(state, Ordering::Release);
            self.spawner.unpark();
        }
    }

    /// Spawn `main` with `builder`, handing it a [`StartSignal`], and return
    /// once it has sent the signal. `runtime` marks the thread as one of the
    /// runtime's own ([`runtime_spawn`]); a `level` other than 0 places it at
    /// that scheduling level, which the caller has checked
    /// ([`BuilderExt::spawn_at_priority`]). `what` names the thread in the
    /// error of a main that ended before it signalled.
    ///
    /// The wait has no bound of its own, and it ends on every path of the
    /// thread that does not end the process: `main` signals, or drops its
    /// signal when it returns or unwinds. A fault that kills the thread, a
    /// refused stack fault among them, ends the process, this thread with it
    /// (docs/process-lifecycle.md § Exit reason).
    fn spawn_signalled<F, T>(
        builder: Builder,
        runtime: bool,
        level: u8,
        what: &str,
        main: F,
    ) -> io::Result<JoinHandle<T>>
    where
        F: FnOnce(StartSignal) -> T + Send + 'static,
        T: Send + 'static,
    {
        let state = crate::sync::Arc::new(AtomicU8::new(STARTING));
        let signal = StartSignal {
            state: state.clone(),
            spawner: crate::thread::current(),
            sent: false,
        };
        let previous_runtime = RUNTIME_SPAWN.replace(runtime);
        let previous_level = (level != 0).then(|| SPAWN_PRIORITY.replace(level));
        let spawned = builder.spawn(move || main(signal));
        if let Some(previous) = previous_level {
            SPAWN_PRIORITY.set(previous);
        }
        RUNTIME_SPAWN.set(previous_runtime);
        let handle = spawned?;
        loop {
            match state.load(Ordering::Acquire) {
                SENT => return Ok(handle),
                ENDED => {
                    return Err(io::Error::other(crate::format!(
                        "seraph: thread {what} ended before it signalled its spawner"
                    )));
                }
                // Not signalled yet. A park may return early or spuriously,
                // which the loop's recheck absorbs.
                _ => crate::thread::park(),
            }
        }
    }

    /// Spawn one of the runtime's own threads (the log sender, a child's death
    /// bridge), named `name`, to run `main`, and return once it is at its wait
    /// (`main` calls [`StartSignal::send`] right before it). Every page the
    /// thread touches on its way there, its stack's first chunk among them, is
    /// charged to the process before this returns, so a caller that reads its
    /// own account afterwards finds the spawn's whole charge
    /// (runtime/ruststd/README.md § Runtime threads). The thread is not counted
    /// among the application's (`checkpoint::quiesce`).
    ///
    /// The wait covers the thread's registration with procmgr (README
    /// § Thread registration), which the thread makes under the caller's call
    /// deadline (`with_call_deadline`), if any, so a deadline that bounds the
    /// caller's calls bounds the wait too (README § Call deadline); the wait
    /// has no bound of its own, and ends as [`spawn_signalled`]'s does.
    ///
    /// # Errors
    /// The spawn's own error, or an error when `main` returned or unwound
    /// before it reached its wait.
    pub(crate) fn runtime_spawn(
        name: &str,
        main: impl FnOnce(StartSignal) + Send + 'static,
    ) -> io::Result<JoinHandle<()>> {
        spawn_signalled(Builder::new().name(name.into()), true, 0, name, main)
    }

    /// Whether the spawn in progress on the current thread is the runtime's
    /// own ([`runtime_spawn`]); read by `sys::thread::Thread::new`.
    pub(crate) fn spawning_runtime_thread() -> bool {
        RUNTIME_SPAWN.get()
    }

    /// The calling thread's own Thread capability, in the process's `CSpace`:
    /// the cap the runtime created a spawned thread with (`RIGHTS_THREAD`),
    /// or the process's initial thread's (`StartupInfo::self_thread`). 0
    /// before `_start` has read the startup info. A thread hands it to
    /// another of the process's threads to have that thread bind its fault
    /// or upcall handlers, read its registers, or post it an upcall
    /// (`docs/fault-handling.md` § Asynchronous Upcalls).
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub fn current_thread_cap() -> u64 {
        super::current_thread_cap()
    }

    /// The most bytes of stack [`touch_stack`] and [`BuilderExt::spawn_backed`]
    /// touch: half a demand chunk (`memmgr_labels::DEMAND_CHUNK_BYTES`,
    /// 64 KiB). A spawned thread's demand stack ends in a whole chunk, which
    /// the thread's first instruction backs, so a touch of at most this much
    /// below the frames that start the thread lies within that chunk and costs
    /// no page past it; the other half is left for those frames. A larger
    /// touch fails to compile.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    #[expect(
        clippy::cast_possible_truncation,
        reason = "half a demand chunk, 32 KiB, fits a usize"
    )]
    pub const MAX_STACK_TOUCH_BYTES: usize = (ipc::memmgr_labels::DEMAND_CHUNK_BYTES / 2) as usize;

    /// Touch `BYTES` of the calling thread's stack below the caller's frame,
    /// so the pages they lie in are backed when the call returns: a thread
    /// that has to run when memory is short calls it before it acts, and its
    /// frames down to that depth then take no new page from memmgr. A thread
    /// this process spawns that has to run so gets the same touch from
    /// [`BuilderExt::spawn_backed`] instead, before its spawn returns; this
    /// function is for the main thread, and for a thread whose touch comes
    /// after other work.
    ///
    /// A demand-paged stack is backed in whole demand chunks, so the touch
    /// backs every chunk the span reaches. On a spawned thread's stack, from
    /// the frames that start the thread, that is the stack's top chunk alone.
    /// On the main thread, whose loader-committed pages lie above its demand
    /// range, the span can reach into the range's top chunk and the one below
    /// it, each backed whole (runtime/ruststd/README.md § Backed thread
    /// stacks). A `BYTES` above [`MAX_STACK_TOUCH_BYTES`] fails to compile.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    #[inline(never)]
    pub fn touch_stack<const BYTES: usize>() {
        const {
            assert!(
                BYTES <= MAX_STACK_TOUCH_BYTES,
                "a stack touch past MAX_STACK_TOUCH_BYTES, half a demand chunk"
            );
        }
        // The std targets emit inline stack probes, which write each page of
        // the frame in turn as it is made; the zeroed array, which the
        // `black_box` makes the compiler keep, writes the rest.
        let mut probe = [0u8; BYTES];
        crate::hint::black_box(&mut probe);
    }

    /// Refuse a spawn level of 0, and a level in a process with no
    /// `SchedControl` cap, which has no band to place a thread in.
    fn check_level(level: u8) -> io::Result<()> {
        let has_sched = super::try_startup_info().is_some_and(|i| i.sched_control_cap != 0);
        if level == 0 || !has_sched {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "seraph: no priority level or no scheduling authority",
            ));
        }
        Ok(())
    }

    /// [`BuilderExt::spawn_backed`] at `level`, 0 for the process's own.
    fn spawn_backed_at<const BYTES: usize, F, T>(
        builder: Builder,
        level: u8,
        f: F,
    ) -> io::Result<JoinHandle<T>>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        spawn_signalled(builder, false, level, "with a backed stack", move |started| {
            touch_stack::<BYTES>();
            started.send();
            f()
        })
    }

    /// Seraph-specific extensions to [`Builder`].
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub trait BuilderExt {
        /// Spawn `f` as [`Builder::spawn`] does, with the new thread placed
        /// at scheduling level `level` instead of the process's
        /// `initial_priority`, within the band of the process's
        /// `SchedControl` cap (`StartupInfo::sched_control_cap`). A server
        /// thread that a higher-level client blocks on is placed at that
        /// client's level this way (`core/kernel/docs/scheduler.md`
        /// § Priority Inversion Mitigation).
        ///
        /// # Errors
        /// `InvalidInput` for a `level` of 0 or a process with no
        /// `SchedControl` cap; otherwise [`Builder::spawn`]'s errors, which
        /// include the kernel's refusal of a level outside the band.
        #[stable(feature = "seraph_ext", since = "1.0.0")]
        fn spawn_at_priority<F, T>(self, level: u8, f: F) -> io::Result<JoinHandle<T>>
        where
            F: FnOnce() -> T + Send + 'static,
            T: Send + 'static;

        /// Spawn `f` as [`Builder::spawn`] does, on a thread whose first
        /// action is a touch of `BYTES` of its stack ([`touch_stack`]), and
        /// return only once the touch is done. A thread that has to run when
        /// memory is short, one that waits on memory pressure or acts at
        /// `Critical`, is spawned this way: its stack's pages down to that
        /// depth are charged to the process before the spawn returns, so it
        /// takes no stack page from memmgr when it first runs, which can be
        /// when memory is already short (runtime/ruststd/README.md § Backed
        /// thread stacks). The touch lies within the stack's top demand chunk,
        /// which the thread's first instruction backs in any case, so it costs
        /// no page past that chunk; a `BYTES` above [`MAX_STACK_TOUCH_BYTES`]
        /// fails to compile.
        ///
        /// The wait covers the thread's registration with procmgr
        /// (runtime/ruststd/README.md § Thread registration) and has no bound
        /// of its own. A fault that kills the thread before its touch is done,
        /// a stack fault the pager refuses among them, ends the process.
        ///
        /// # Errors
        /// [`Builder::spawn`]'s errors.
        #[stable(feature = "seraph_ext", since = "1.0.0")]
        fn spawn_backed<const BYTES: usize, F, T>(self, f: F) -> io::Result<JoinHandle<T>>
        where
            F: FnOnce() -> T + Send + 'static,
            T: Send + 'static;

        /// [`BuilderExt::spawn_backed`] with the new thread placed at
        /// scheduling level `level`, as [`BuilderExt::spawn_at_priority`]
        /// places it.
        ///
        /// # Errors
        /// [`BuilderExt::spawn_at_priority`]'s errors.
        #[stable(feature = "seraph_ext", since = "1.0.0")]
        fn spawn_backed_at_priority<const BYTES: usize, F, T>(
            self,
            level: u8,
            f: F,
        ) -> io::Result<JoinHandle<T>>
        where
            F: FnOnce() -> T + Send + 'static,
            T: Send + 'static;
    }

    #[stable(feature = "seraph_ext", since = "1.0.0")]
    impl BuilderExt for Builder {
        fn spawn_at_priority<F, T>(self, level: u8, f: F) -> io::Result<JoinHandle<T>>
        where
            F: FnOnce() -> T + Send + 'static,
            T: Send + 'static,
        {
            check_level(level)?;
            let previous = SPAWN_PRIORITY.replace(level);
            let spawned = self.spawn(f);
            SPAWN_PRIORITY.set(previous);
            spawned
        }

        fn spawn_backed<const BYTES: usize, F, T>(self, f: F) -> io::Result<JoinHandle<T>>
        where
            F: FnOnce() -> T + Send + 'static,
            T: Send + 'static,
        {
            spawn_backed_at::<BYTES, F, T>(self, 0, f)
        }

        fn spawn_backed_at_priority<const BYTES: usize, F, T>(
            self,
            level: u8,
            f: F,
        ) -> io::Result<JoinHandle<T>>
        where
            F: FnOnce() -> T + Send + 'static,
            T: Send + 'static,
        {
            check_level(level)?;
            spawn_backed_at::<BYTES, F, T>(self, level, f)
        }
    }
}

// ── Checkpoint (quiesce point and checkpoint) ────────────────────────────────

/// The cooperative checkpoint protocol (docs/checkpoint-restore.md): a
/// process quiesces at a point it chooses ([`quiesce`]), and its controller
/// captures it there ([`take`]) into a memory object a restore can later
/// create it from.
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub mod checkpoint {
    use crate::io;
    use crate::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use crate::time::{Duration, Instant};

    /// [`Held`] kind: a thread the application spawned that has not ended;
    /// the runtime's own threads are not counted
    /// ([`super::thread::runtime_spawn`]).
    pub(crate) const THREAD: usize = 0;
    /// [`Held`] kind: an open `std::fs::File`.
    pub(crate) const FILE: usize = 1;
    /// [`Held`] kind: a held `std::process::Child`.
    pub(crate) const CHILD: usize = 2;
    /// [`Held`] kind: an open pipe end, the process's own stdio among them
    /// ([`STDIO_PIPES`]).
    pub(crate) const PIPE: usize = 3;
    /// [`Held`] kind: any other std value that holds a capability of the
    /// process: the join handle of a thread the application spawned, until
    /// it is joined or dropped, a `std::fs::ReadDir`, a
    /// [`super::VerifiedData`], a [`Checkpoint`].
    pub(crate) const CAP: usize = 4;

    /// The count of each [`Held`] kind.
    // restore: none
    static HELD: [AtomicUsize; 5] = [const { AtomicUsize::new(0) }; 5];

    /// The process's own stdio pipe ends, attached at startup and never
    /// dropped, which a quiesce point allows.
    // restore: none
    pub(crate) static STDIO_PIPES: AtomicUsize = AtomicUsize::new(0);

    /// The restores the process has run: 0 in a process no restore created,
    /// one more for each restore entry (`super::restore_entry`). A runtime
    /// value that holds a capability past a quiesce point, which only the
    /// main thread's `Parker` does, records the count it was made under and
    /// drops the capability unused once the count moved on.
    // restore: none
    static RESTORES: AtomicU64 = AtomicU64::new(0);

    /// The restores the process has run ([`RESTORES`]).
    pub(crate) fn restores() -> u64 {
        RESTORES.load(Ordering::Acquire)
    }

    /// Count the restore entry running now ([`RESTORES`]).
    pub(super) fn count_restore() {
        RESTORES.fetch_add(1, Ordering::AcqRel);
    }

    /// One resource of kind `KIND` a quiesce point refuses, counted for the
    /// life of the value: its constructor counts it, and its `Drop`, which
    /// runs whenever the value that holds it is dropped, releases the count.
    /// A value leaked with `mem::forget` keeps its count, and every later
    /// quiesce of the process is refused. It takes no room in the value that
    /// holds it.
    #[derive(Debug)]
    pub(crate) struct Held<const KIND: usize>(());

    impl<const KIND: usize> Held<KIND> {
        /// Count one more of `KIND` until the value drops.
        pub(crate) fn new() -> Self {
            HELD[KIND].fetch_add(1, Ordering::Relaxed);
            Held(())
        }
    }

    impl<const KIND: usize> Drop for Held<KIND> {
        fn drop(&mut self) {
            HELD[KIND].fetch_sub(1, Ordering::Relaxed);
        }
    }

    /// How a quiesce point ended.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Quiesced {
        /// A complete checkpoint of the point reached the process's
        /// controller.
        #[stable(feature = "seraph_ext", since = "1.0.0")]
        Captured,
        /// No checkpoint was delivered before the point ended. A capture
        /// whose hold began before the end may still deliver one.
        #[stable(feature = "seraph_ext", since = "1.0.0")]
        NotCaptured,
        /// The process is a new one, restored from a checkpoint of this
        /// point (docs/checkpoint-restore.md § Rollback notice): every
        /// capability it held before the point is gone, every request it
        /// made is void, the checkpoint may have been restored any number of
        /// times, and time moved on.
        #[stable(feature = "seraph_ext", since = "1.0.0")]
        Restored(RollbackNotice),
    }

    /// What a restored process learns of the point it resumed from
    /// ([`Quiesced::Restored`]).
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct RollbackNotice {
        quiesced_at: Instant,
    }

    impl RollbackNotice {
        /// The monotonic time of the quiesce point, on the clock the process
        /// now reads on from the time of the restore.
        #[stable(feature = "seraph_ext", since = "1.0.0")]
        pub fn quiesced_at(&self) -> Instant {
            self.quiesced_at
        }
    }

    /// Quiesce the process at this call for at most `timeout`, so its
    /// controller can take a checkpoint of it ([`take`];
    /// docs/checkpoint-restore.md § Quiesce point).
    ///
    /// The call is refused, capturing nothing, unless the caller is the main
    /// thread, the process is demand-paged with its heap in memmgr regions,
    /// and no std value that holds a capability of the process is alive but
    /// its stdio pipes: no thread the application spawned is alive or
    /// unjoined, no `std::fs::File` or `std::fs::ReadDir` is open, no
    /// `std::process::Child`, [`super::VerifiedData`], [`Checkpoint`],
    /// [`super::process::ArgvEnvCap`] or [`super::process::SessionStdio`] is
    /// held, no `std::process::Command` holds a cap it has not sent (a cap
    /// override or bootstrap caps), and no other pipe is open. A process with
    /// a log sender ([`super::log::send_from_thread`]) first gives it
    /// `::log::LOG_CALL_TIMEOUT_MS` of `timeout` to send what it holds, and
    /// is refused when it has not, since the sender would write the process's
    /// memory through the point. While it waits
    /// the thread writes no memory but its own stack below this call's resume
    /// record and its IPC buffer, and it returns only after procmgr ended the
    /// point.
    ///
    /// It returns [`Quiesced::Restored`] in a process restored from a
    /// checkpoint of the point, once the runtime has rebound itself to the
    /// new process (docs/checkpoint-restore.md § Restore entry and handle
    /// rebinding).
    ///
    /// # Errors
    /// `ResourceBusy` when a value above is held, or the log sender still
    /// holds a line; `InvalidInput` off the main thread; `Unsupported` for
    /// a process that is not demand-paged or whose heap grows by grants,
    /// outside the regions a restore makes again, or that procmgr refuses as
    /// one no restore can reproduce (created pinned, phys-class or with a DMA
    /// hold); `OutOfMemory` when the Notification
    /// cannot be had; a failed call's error.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub fn quiesce(timeout: Duration) -> io::Result<Quiesced> {
        let begun = Instant::now();
        let info = super::startup_info();
        if super::current_thread_cap() != info.self_thread {
            return Err(io::const_error!(
                io::ErrorKind::InvalidInput,
                "seraph: quiesce off the main thread"
            ));
        }
        if info.pager_endpoint_cap == 0 || !crate::sys::alloc::seraph::heap_in_regions() {
            return Err(io::const_error!(
                io::ErrorKind::Unsupported,
                "seraph: quiesce of a process that is not demand-paged"
            ));
        }
        let held = HELD[THREAD].load(Ordering::Relaxed)
            | HELD[FILE].load(Ordering::Relaxed)
            | HELD[CHILD].load(Ordering::Relaxed)
            | HELD[CAP].load(Ordering::Relaxed)
            | HELD[PIPE]
                .load(Ordering::Relaxed)
                .saturating_sub(STDIO_PIPES.load(Ordering::Relaxed));
        if held != 0 {
            return Err(io::const_error!(
                io::ErrorKind::ResourceBusy,
                "seraph: quiesce with a thread, file, child, pipe or other capability held"
            ));
        }
        // The main thread is the only one that logs, so a sender that has sent
        // everything stays at its wait until this call returns.
        let drain_ms = u32::try_from(timeout.as_millis())
            .unwrap_or(u32::MAX)
            .min(::log::LOG_CALL_TIMEOUT_MS);
        if super::log::sender_drain(drain_ms) {
            return Err(io::const_error!(
                io::ErrorKind::ResourceBusy,
                "seraph: quiesce with log lines the log sender has not sent"
            ));
        }
        let notification = crate::sys::alloc::seraph::object_slab_retype(
            syscall_abi::NOTIFICATION_RETYPE_BYTES,
            |slab| syscall::cap_create_notification(slab).ok(),
        )
        .ok_or(io::const_error!(io::ErrorKind::OutOfMemory, "seraph: quiesce notification"))?;
        let Ok(notify) = syscall::cap_derive(notification, syscall_abi::RIGHTS_NTF_NOTIFY) else {
            let _ = syscall::cap_delete(notification);
            return Err(io::const_error!(
                io::ErrorKind::OutOfMemory,
                "seraph: quiesce notification"
            ));
        };
        let quiesced_at = Instant::now();
        let mut point = Point {
            procmgr: info.procmgr_endpoint,
            notification,
            notify,
            timeout: timeout.saturating_sub(begun.elapsed()),
            ipc_buf: super::current_ipc_buf(),
            outcome: None,
        };
        // SAFETY: `point` lives in this frame, above the resume record, for
        // the whole call; `at_point_body` is the body the routine runs.
        let resumed =
            unsafe { __seraph_checkpoint_at_point((&raw mut point).cast(), at_point_body) };
        if resumed == RESUMED {
            // A new process: `point` holds the captured process's caps, which
            // name nothing here.
            return Ok(Quiesced::Restored(RollbackNotice { quiesced_at }));
        }
        point.outcome.unwrap_or_else(|| {
            Err(io::const_error!(io::ErrorKind::Other, "seraph: quiesce point lost its outcome"))
        })
    }

    /// What [`__seraph_checkpoint_at_point`] returns to a quiesce resumed
    /// in a restored process ([`super::restore_entry`]); the body returns
    /// 0.
    pub(super) const RESUMED: u64 = 1;

    /// The quiesce point's inputs and outcome, in [`quiesce`]'s frame above
    /// the resume record.
    struct Point {
        procmgr: u64,
        notification: u64,
        notify: u64,
        timeout: Duration,
        ipc_buf: *mut u64,
        outcome: Option<io::Result<Quiesced>>,
    }

    unsafe extern "C" {
        /// Save the resume record on the stack, the callee-saved registers
        /// and the return address, and call `body(ctx, restore_sp)` below
        /// it, `restore_sp` the record's address; return `body`'s value,
        /// or, in a process restored from a checkpoint taken while `body`
        /// ran, the value [`__seraph_checkpoint_resume`] passes.
        fn __seraph_checkpoint_at_point(
            ctx: *mut u8,
            body: unsafe extern "C" fn(*mut u8, u64) -> u64,
        ) -> u64;

        /// Load the resume record at `restore_sp` and return from the
        /// [`__seraph_checkpoint_at_point`] call that saved it, with
        /// `value`.
        pub(super) fn __seraph_checkpoint_resume(restore_sp: u64, value: u64) -> !;
    }

    // The resume record, at the restore stack pointer and 16-aligned, holds
    // the callee-saved state the calling convention keeps across the call
    // and, above it, the return address the call pushed: on x86-64 MXCSR and
    // the x87 control word, r15, r14, r13, r12, rbx and rbp; on riscv64 ra,
    // s0 to s11, fs0 to fs11 and fcsr.
    #[cfg(target_arch = "x86_64")]
    core::arch::global_asm!(
        ".pushsection .text.__seraph_checkpoint,\"ax\",@progbits",
        ".globl __seraph_checkpoint_at_point",
        ".type __seraph_checkpoint_at_point,@function",
        "__seraph_checkpoint_at_point:",
        "    push rbp",
        "    push rbx",
        "    push r12",
        "    push r13",
        "    push r14",
        "    push r15",
        "    sub rsp, 8",
        "    stmxcsr dword ptr [rsp]",
        "    fnstcw word ptr [rsp + 4]",
        "    mov rax, rsi",
        "    mov rsi, rsp",
        "    call rax",
        "    add rsp, 8",
        "    pop r15",
        "    pop r14",
        "    pop r13",
        "    pop r12",
        "    pop rbx",
        "    pop rbp",
        "    ret",
        ".size __seraph_checkpoint_at_point, . - __seraph_checkpoint_at_point",
        ".globl __seraph_checkpoint_resume",
        ".type __seraph_checkpoint_resume,@function",
        "__seraph_checkpoint_resume:",
        "    mov rsp, rdi",
        "    ldmxcsr dword ptr [rsp]",
        "    fldcw word ptr [rsp + 4]",
        "    mov rax, rsi",
        "    add rsp, 8",
        "    pop r15",
        "    pop r14",
        "    pop r13",
        "    pop r12",
        "    pop rbx",
        "    pop rbp",
        "    ret",
        ".size __seraph_checkpoint_resume, . - __seraph_checkpoint_resume",
        ".popsection",
    );

    #[cfg(target_arch = "riscv64")]
    core::arch::global_asm!(
        ".pushsection .text.__seraph_checkpoint,\"ax\",@progbits",
        ".globl __seraph_checkpoint_at_point",
        ".type __seraph_checkpoint_at_point,@function",
        "__seraph_checkpoint_at_point:",
        "    addi sp, sp, -208",
        "    sd ra, 0(sp)",
        "    sd s0, 8(sp)",
        "    sd s1, 16(sp)",
        "    sd s2, 24(sp)",
        "    sd s3, 32(sp)",
        "    sd s4, 40(sp)",
        "    sd s5, 48(sp)",
        "    sd s6, 56(sp)",
        "    sd s7, 64(sp)",
        "    sd s8, 72(sp)",
        "    sd s9, 80(sp)",
        "    sd s10, 88(sp)",
        "    sd s11, 96(sp)",
        "    fsd fs0, 104(sp)",
        "    fsd fs1, 112(sp)",
        "    fsd fs2, 120(sp)",
        "    fsd fs3, 128(sp)",
        "    fsd fs4, 136(sp)",
        "    fsd fs5, 144(sp)",
        "    fsd fs6, 152(sp)",
        "    fsd fs7, 160(sp)",
        "    fsd fs8, 168(sp)",
        "    fsd fs9, 176(sp)",
        "    fsd fs10, 184(sp)",
        "    fsd fs11, 192(sp)",
        "    frcsr t0",
        "    sd t0, 200(sp)",
        "    mv t1, a1",
        "    mv a1, sp",
        "    jalr t1",
        "    ld ra, 0(sp)",
        "    ld s0, 8(sp)",
        "    ld s1, 16(sp)",
        "    ld s2, 24(sp)",
        "    ld s3, 32(sp)",
        "    ld s4, 40(sp)",
        "    ld s5, 48(sp)",
        "    ld s6, 56(sp)",
        "    ld s7, 64(sp)",
        "    ld s8, 72(sp)",
        "    ld s9, 80(sp)",
        "    ld s10, 88(sp)",
        "    ld s11, 96(sp)",
        "    addi sp, sp, 208",
        "    ret",
        ".size __seraph_checkpoint_at_point, . - __seraph_checkpoint_at_point",
        ".globl __seraph_checkpoint_resume",
        ".type __seraph_checkpoint_resume,@function",
        "__seraph_checkpoint_resume:",
        "    mv sp, a0",
        "    ld t0, 200(sp)",
        "    fscsr t0",
        "    ld ra, 0(sp)",
        "    ld s0, 8(sp)",
        "    ld s1, 16(sp)",
        "    ld s2, 24(sp)",
        "    ld s3, 32(sp)",
        "    ld s4, 40(sp)",
        "    ld s5, 48(sp)",
        "    ld s6, 56(sp)",
        "    ld s7, 64(sp)",
        "    ld s8, 72(sp)",
        "    ld s9, 80(sp)",
        "    ld s10, 88(sp)",
        "    ld s11, 96(sp)",
        "    fld fs0, 104(sp)",
        "    fld fs1, 112(sp)",
        "    fld fs2, 120(sp)",
        "    fld fs3, 128(sp)",
        "    fld fs4, 136(sp)",
        "    fld fs5, 144(sp)",
        "    fld fs6, 152(sp)",
        "    fld fs7, 160(sp)",
        "    fld fs8, 168(sp)",
        "    fld fs9, 176(sp)",
        "    fld fs10, 184(sp)",
        "    fld fs11, 192(sp)",
        "    mv a0, a1",
        "    addi sp, sp, 208",
        "    ret",
        ".size __seraph_checkpoint_resume, . - __seraph_checkpoint_resume",
        ".popsection",
    );

    /// The quiesce point itself, run by [`__seraph_checkpoint_at_point`]
    /// below the resume record: send procmgr `QUIESCE` with `restore_sp`,
    /// the record's address, wait, end the point, and leave the outcome in
    /// the [`Point`] `ctx` addresses. Returns 0.
    ///
    /// # Safety
    /// `ctx` addresses a live [`Point`] no other reference reaches.
    unsafe extern "C" fn at_point_body(ctx: *mut u8, restore_sp: u64) -> u64 {
        // SAFETY: the caller's contract.
        let point = unsafe { &mut *ctx.cast::<Point>() };
        let outcome = at_point(point, restore_sp);
        // From the end's reply on the thread may write above the record.
        point.outcome = Some(outcome);
        0
    }

    /// [`at_point_body`]'s point: until the end's reply it writes nothing
    /// but its own frame, below the record, and the IPC buffer.
    fn at_point(point: &Point, restore_sp: u64) -> io::Result<Quiesced> {
        let (ipc_buf, notification, notify) = (point.ipc_buf, point.notification, point.notify);
        let enter = ipc::IpcMessage::builder(ipc::procmgr_labels::QUIESCE)
            .word(0, restore_sp)
            .cap(notify)
            .build();
        // Outside any call deadline, as the end below: a deadline that cut
        // the entry's wait for its reply would leave procmgr recording a point
        // the thread has left.
        // SAFETY: ipc_buf is the calling thread's registered IPC buffer page.
        let entered = unsafe { quiesce_call(point.procmgr, &enter, ipc_buf) };
        // The copy is gone whatever the outcome: one the call moved has a
        // stale handle, whose delete fails, and one a failed call or a
        // refused transfer left here is freed (docs/ipc-design.md § Message
        // Format). A refused transfer delivers an entry with no cap, which
        // procmgr refuses `INVALID_ARGUMENT`: it takes the refusal path below.
        let _ = syscall::cap_delete(notify);
        match entered {
            Ok(reply) if reply.label == ipc::procmgr_errors::SUCCESS => {}
            other => {
                if other.is_err() {
                    // The call may have reached procmgr before it failed:
                    // end any point it recorded. An end with none is
                    // answered `SUCCESS`.
                    // SAFETY: ipc_buf is the calling thread's registered IPC
                    // buffer page.
                    let _ = unsafe { end_point(point.procmgr, ipc_buf) };
                }
                let _ = syscall::cap_delete(notification);
                return Err(match other {
                    Ok(reply) if reply.label == ipc::procmgr_errors::NOT_RESTORABLE => {
                        io::const_error!(
                            io::ErrorKind::Unsupported,
                            "seraph: quiesce of a process no restore can reproduce"
                        )
                    }
                    Ok(_) => io::const_error!(io::ErrorKind::Other, "seraph: quiesce refused"),
                    Err(e) => super::call_failed(e, "seraph: quiesce IPC failed"),
                });
            }
        }
        // At the point: from here to the end's reply nothing but this frame
        // and the IPC buffer is written, and nothing is allocated.
        let signalled = wait_signal(notification, point.timeout);
        // SAFETY: ipc_buf is the calling thread's registered IPC buffer page.
        let ended = unsafe { end_point(point.procmgr, ipc_buf) };
        let signalled =
            signalled || syscall::notification_try_wait(notification).is_ok_and(|bits| bits != 0);
        let _ = syscall::cap_delete(notification);
        match ended {
            Ok(reply) if reply.label == ipc::procmgr_errors::SUCCESS => {}
            Ok(_) => {
                return Err(io::const_error!(io::ErrorKind::Other, "seraph: quiesce end refused"));
            }
            Err(e) => return Err(super::call_failed(e, "seraph: quiesce end IPC failed")),
        }
        Ok(if signalled { Quiesced::Captured } else { Quiesced::NotCaptured })
    }

    /// A `QUIESCE` on the process's own procmgr cap, outside any call
    /// deadline: the entry of a quiesce point and its end
    /// (`super::with_call_deadline`).
    ///
    /// # Safety
    /// `ipc_buf` is the calling thread's registered IPC buffer page.
    unsafe fn quiesce_call(
        procmgr_ep: u64,
        msg: &ipc::IpcMessage,
        ipc_buf: *mut u64,
    ) -> Result<ipc::IpcMessage, i64> {
        // SAFETY: the caller passes the registered IPC buffer page.
        unsafe { ipc::ipc_call(procmgr_ep, msg, ipc_buf) }
    }

    /// The `QUIESCE` that ends the process's quiesce point, outside any call
    /// deadline and made again while it is `Interrupted`: the thread must not
    /// return while procmgr still records the point
    /// (`super::with_call_deadline`).
    ///
    /// # Safety
    /// `ipc_buf` is the calling thread's registered IPC buffer page.
    unsafe fn end_point(procmgr_ep: u64, ipc_buf: *mut u64) -> Result<ipc::IpcMessage, i64> {
        let end = ipc::IpcMessage::builder(ipc::procmgr_labels::QUIESCE).build();
        loop {
            // SAFETY: the caller passes the registered IPC buffer page.
            match unsafe { quiesce_call(procmgr_ep, &end, ipc_buf) } {
                Err(e) if e == syscall_abi::SyscallError::Interrupted as i64 => {}
                result => return result,
            }
        }
    }

    /// Whether `notification` is signalled within `timeout`, an interrupted
    /// wait waiting again for the time left.
    fn wait_signal(notification: u64, timeout: Duration) -> bool {
        let deadline = Instant::now().checked_add(timeout);
        loop {
            // `0` waits without bound and `u64::MAX` is `WAIT_TRY_ONCE`, so a
            // deadline past `Instant`'s range waits with `0`, and a finite
            // one waits at most `u64::MAX - 1` ms at a time.
            let wait_ms = match deadline {
                None => 0,
                Some(d) => {
                    let left = d.saturating_duration_since(Instant::now()).as_millis();
                    if left == 0 {
                        return false;
                    }
                    u64::try_from(left).unwrap_or(u64::MAX).min(u64::MAX - 1)
                }
            };
            match syscall::notification_wait_timeout(notification, wait_ms) {
                Ok(bits) if bits != 0 => return true,
                Ok(_) => {}
                Err(e) if e == syscall_abi::SyscallError::Interrupted as i64 => {}
                Err(_) => return false,
            }
        }
    }

    /// A checkpoint of a process at its quiesce point: a memory object
    /// charged to the taker's memmgr account, whose layout is the snapshot
    /// layout with a checkpoint section (`ipc::procmgr_snapshot`). Dropping
    /// it releases the object.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    #[derive(Debug)]
    pub struct Checkpoint {
        handle: u64,
        pages: u64,
        complete: bool,
        /// The object handle, which a quiesce point refuses.
        _held: Held<CAP>,
    }

    impl Checkpoint {
        /// The object's pages.
        #[stable(feature = "seraph_ext", since = "1.0.0")]
        pub fn pages(&self) -> u64 {
            self.pages
        }

        /// Whether the capture is complete (`SNAPSHOT_COMPLETE`): no page of
        /// the process is absent. Only a complete checkpoint signals the
        /// process.
        #[stable(feature = "seraph_ext", since = "1.0.0")]
        pub fn is_complete(&self) -> bool {
            self.complete
        }

        /// The object's handle, borrowed: the cap a restore takes
        /// (`std::os::seraph::process::CommandExt::restore`), which stays
        /// the checkpoint's.
        #[stable(feature = "seraph_ext", since = "1.0.0")]
        pub fn handle(&self) -> u64 {
            self.handle
        }

        /// The object's handle, a memmgr object handle the caller now owns
        /// and releases (`OBJECT_RELEASE`), and its pages.
        #[stable(feature = "seraph_ext", since = "1.0.0")]
        pub fn into_raw(self) -> (u64, u64) {
            let raw = (self.handle, self.pages);
            let this = crate::mem::ManuallyDrop::new(self);
            // The value is consumed without its `Drop`: its count is released
            // here, as the drop would.
            // SAFETY: `this` is never used or dropped again.
            drop(unsafe { crate::ptr::read(&this._held) });
            raw
        }
    }

    #[stable(feature = "seraph_ext", since = "1.0.0")]
    impl Drop for Checkpoint {
        fn drop(&mut self) {
            let release = ipc::IpcMessage::builder(ipc::memmgr_labels::OBJECT_RELEASE).build();
            let ipc_buf = super::current_ipc_buf();
            // Outside any call deadline and made again while a stop
            // interrupts it: nothing else releases the object, whose frames
            // stay charged to the account until it is released
            // (`super::with_call_deadline`). A repeat after memmgr released it
            // is refused.
            // SAFETY: the IPC buffer is the calling thread's registered page.
            let _ = unsafe { super::memmgr_call_until_answered(self.handle, &release, ipc_buf) };
            let _ = syscall::cap_delete(self.handle);
        }
    }

    /// Take a checkpoint of the process `process_handle` names, a process
    /// handle (`std::os::seraph::process::ChildExt::process_handle`), at its
    /// quiesce point, charged to the caller's own memmgr account
    /// (`procmgr_labels::CHECKPOINT`; docs/checkpoint-restore.md
    /// § Checkpoint). A request procmgr refuses `BUSY`, while requests that
    /// wait on servers their senders chose fill its places, is sent again
    /// after a pause until procmgr answers otherwise or the thread's call
    /// deadline passes (`ipc::procmgr_busy`).
    ///
    /// # Errors
    /// `ResourceBusy` when the process is at no quiesce point
    /// (`NOT_QUIESCED`); `NotFound` when it ended; `PermissionDenied` when
    /// the cap is not a process handle, which a launcher handle is not either;
    /// `QuotaExceeded` when the account's max refused the frames, or the
    /// process's memory is split into more regions and runs than a layout
    /// holds (`ipc::procmgr_snapshot::ENTRIES_MAX`);
    /// `Unsupported` when memmgr refused the checkpoint mark, so no restore
    /// would accept the object (`NOT_RESTORABLE`); `WouldBlock` when another capture holds the
    /// process's space, or the hold was interrupted, so the caller may ask
    /// again (`SPACE_HELD`); `OutOfMemory` otherwise; a failed call's error,
    /// `TimedOut` among them when the call deadline passed while procmgr
    /// refused the request `BUSY`.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub fn take(process_handle: u64) -> io::Result<Checkpoint> {
        use ipc::procmgr_errors as e;
        let info = super::startup_info();
        let account =
            syscall::cap_copy(info.memmgr_endpoint, info.self_cspace, syscall::RIGHTS_EP_SEND)
                .map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))?;
        let mut msg =
            ipc::IpcMessage::builder(ipc::procmgr_labels::CHECKPOINT).cap(account).build();
        let ipc_buf = super::current_ipc_buf();
        // procmgr refuses the request `BUSY` while other requests that wait
        // on servers their senders chose hold its places; it is sent again
        // with the account each refusal carries back.
        // SAFETY: the IPC buffer is the calling thread's registered page.
        let reply = unsafe { super::procmgr_busy_call(process_handle, &mut msg, ipc_buf) };
        // The account copy the last attempt sent, or the last refusal carried
        // back, is gone whatever the outcome: one the call moved has a stale
        // handle, whose delete fails, and one a failed call or a refused
        // transfer left here is freed (docs/ipc-design.md § Message Format).
        // procmgr deletes one it received.
        for &cap in msg.caps() {
            let _ = syscall::cap_delete(cap);
        }
        let reply =
            reply.map_err(|code| super::call_failed(code, "seraph: checkpoint IPC failed"))?;
        let caps = reply.caps();
        let refused = match reply.label {
            e::SUCCESS => None,
            e::NOT_QUIESCED => Some(io::ErrorKind::ResourceBusy),
            e::INVALID_BADGE => Some(io::ErrorKind::NotFound),
            ipc::gate::REQUEST_REFUSED => Some(io::ErrorKind::PermissionDenied),
            e::LIMIT => Some(io::ErrorKind::QuotaExceeded),
            e::NOT_RESTORABLE => Some(io::ErrorKind::Unsupported),
            e::SPACE_HELD => Some(io::ErrorKind::WouldBlock),
            _ => Some(io::ErrorKind::OutOfMemory),
        };
        match (refused, caps) {
            (None, &[handle]) => Ok(Checkpoint {
                handle,
                pages: reply.word(0),
                complete: reply.word(1) & ipc::procmgr_snapshot::SNAPSHOT_COMPLETE != 0,
                _held: Held::new(),
            }),
            (kind, caps) => {
                for &cap in caps {
                    let _ = syscall::cap_delete(cap);
                }
                let kind = kind.unwrap_or(io::ErrorKind::Other);
                Err(io::Error::new(kind, "seraph: checkpoint refused"))
            }
        }
    }
}

// ── Directory entries (DirEntryExt) ─────────────────────────────────────────

/// Seraph-specific extensions to `std::fs`.
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub mod fs {
    use crate::ffi::OsStr;
    use crate::fs::DirEntry;
    use crate::sys::AsInner;

    /// Seraph-specific extensions to [`DirEntry`].
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub trait DirEntryExt {
        /// The entry's file name, borrowed from the entry. Unlike
        /// [`DirEntry::file_name`] and [`DirEntry::path`], which copy it, this
        /// allocates nothing, so a caller that must handle out-of-memory can
        /// read a directory listing's names.
        #[stable(feature = "seraph_ext", since = "1.0.0")]
        fn file_name_ref(&self) -> &OsStr;
    }

    #[stable(feature = "seraph_ext", since = "1.0.0")]
    impl DirEntryExt for DirEntry {
        fn file_name_ref(&self) -> &OsStr {
            self.as_inner().file_name_ref()
        }
    }

    /// A SEND-only copy of this process's filesystem session cap with the
    /// driver of the node cap `node_cap`, starting the session when there is
    /// none (runtime/ruststd/README.md § Filesystem sessions), for a client
    /// that sends `FS_OPEN` itself: the request carries it in `caps[0]`
    /// (services/fs/docs/fs-driver-protocol.md § Label 18). The caller owns
    /// the copy. `std::fs::File::open` takes the same session.
    ///
    /// # Errors
    /// `QuotaExceeded` when the max of this process's node, or of an
    /// ancestor's, refuses the session's first page, or when this process's
    /// node is already `MAX_NODE_DEPTH` deep; `OutOfMemory` when
    /// memmgr cannot make the session's node; the error of a failed
    /// `FS_SESSION`, or of the kernel's inquiry about `node_cap`:
    /// `StaleNetworkFileHandle` when its slot holds no capability (a node an
    /// unmount revoked), `Other` when the cap is live but names no driver.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub fn session_for(node_cap: u64) -> crate::io::Result<u64> {
        crate::sys::fs::session_copy(node_cap, super::current_ipc_buf())
    }

    /// The memmgr calls the calling thread has made for the write frames of
    /// `std::fs::File`: one `REQUEST_MEMORY_CAPS` for each frame a write took
    /// and one `RELEASE_MEMORY_CAPS` for each frame returned. A `File` takes
    /// its frame at its first write larger than the inline `FS_WRITE`
    /// threshold, keeps it across later writes, and returns it when it drops
    /// (runtime/ruststd/README.md § File write frames). A count that only
    /// moves up, wrapping; a caller reads the difference across the writes it
    /// measures.
    #[must_use]
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub fn write_frame_memmgr_calls() -> u64 {
        crate::sys::fs::write_frame_memmgr_calls()
    }

    /// The `NS_LOOKUP` calls the calling thread's path walks have made:
    /// `std::fs` opens, metadata, removals and directory walks, and the
    /// binary and directory walks of `std::process::Command::spawn`. A walk
    /// sends as many of its path's remaining components as one request
    /// carries, and the server walks every one it owns
    /// (shared/namespace-protocol/README.md § `NS_LOOKUP`), so a path whose
    /// components one server owns costs one call. A count that only moves
    /// up, wrapping; a caller reads the difference across the walks it
    /// measures.
    #[must_use]
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub fn ns_lookup_calls() -> u64 {
        crate::sys::fs::ns_lookup_calls()
    }
}

// ── Pipe counters ───────────────────────────────────────────────────────────

/// Seraph-specific counters of the pipes behind `Stdio::piped()`.
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub mod pipe {
    /// The notifications the calling thread's pipe ends have sent: a write's
    /// doorbell to a reader, a read's to a writer, and a close's kick to the
    /// peer (runtime/ruststd/README.md § Pipes). A count that only moves up,
    /// wrapping; a caller reads the difference across the operations it
    /// measures.
    #[must_use]
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub fn notification_sends() -> u64 {
        crate::sys::pipe::seraph::notification_sends()
    }

    /// The times the calling thread's pipe ends found their ring empty (a
    /// reader) or full (a writer) and announced a wait for the peer to ring
    /// (runtime/ruststd/README.md § Pipes), whether or not they then blocked. A count that only moves up,
    /// wrapping, read as [`notification_sends`] is.
    #[must_use]
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub fn waits() -> u64 {
        crate::sys::pipe::seraph::waits()
    }
}

// ── Per-spawn namespace caps (CommandExt) ───────────────────────────────────
//
// Sandboxed spawns: caller walks-and-attenuates a namespace cap into a
// reduced-rights sub-cap, then attaches it to the `Command` so the child's
// `ProcessInfo.system_root_cap` / `ProcessInfo.current_dir_cap` carries
// the attenuated cap rather than the parent-inherit default. Wire shape
// lives in `procmgr_labels::CONFIGURE_NAMESPACE`.

/// Seraph-specific extensions to `std::process::Command`.
#[stable(feature = "seraph_ext", since = "1.0.0")]
pub mod process {
    use crate::process::{Child, Command};
    use crate::sys::{AsInner, AsInnerMut};

    /// Seraph-specific extensions to [`Command`].
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub trait CommandExt {
        /// Override the namespace cap delivered to the child via
        /// `ProcessInfo.system_root_cap`. Cap ownership transfers to the
        /// `Command`: the next `spawn` sends it to procmgr, whose
        /// `CONFIGURE_NAMESPACE` handler installs it for the child, and a
        /// later one takes the default unless it is set again; a `spawn`
        /// that fails before it is sent keeps it for the next. One replaced,
        /// or still held when the `Command` is dropped, is deleted. Without this
        /// call, the child inherits the spawner's `root_dir_cap()` by
        /// `cap_copy`. Passing `0` reverts to the parent-inherit default and
        /// deletes the override held.
        #[stable(feature = "seraph_ext", since = "1.0.0")]
        fn namespace_cap(&mut self, cap: u64) -> &mut Self;

        /// Override the cwd cap delivered to the child via
        /// `ProcessInfo.current_dir_cap`. Same lifetime contract as
        /// [`Self::namespace_cap`]. Without this call, the child's
        /// cwd cap is computed in `spawn` from (in priority order):
        /// the path stored by `Command::cwd`, or the spawner's own
        /// `current_dir_cap()`, or zero. Passing `0` reverts to that
        /// default chain.
        #[stable(feature = "seraph_ext", since = "1.0.0")]
        fn cwd_dir_cap(&mut self, cap: u64) -> &mut Self;

        /// Create the child *pinned*: eager-mapped, with no system pager.
        /// By default a child is demand-paged — procmgr binds its main thread's
        /// fault handler to the system pager (memmgr) and delegates the child
        /// address space, and the runtime inherits the pager onto threads the
        /// child spawns, so the child can back regions lazily via
        /// [`super::register_demand_paged`]. Set `pinned(true)` only for a
        /// child that cannot depend on the fault path — e.g. one doing DMA.
        /// Defaults to off.
        #[stable(feature = "seraph_ext", since = "1.0.0")]
        fn pinned(&mut self, on: bool) -> &mut Self;

        /// Load the child's image private (the `CREATE_PRIVATE_IMAGE` label
        /// flag). By default a demand-paged child attaches its text and
        /// read-only data shared with the binary's other instances. A child
        /// that holds keys sets `private_image(true)`: text it shares lets
        /// other processes that map it observe by cache timing which of its
        /// code runs. Defaults to off.
        #[stable(feature = "seraph_ext", since = "1.0.0")]
        fn private_image(&mut self, on: bool) -> &mut Self;

        /// Make the next spawn a restore of the checkpoint whose memmgr
        /// object handle `object` is (the `CREATE_RESTORE` label flag;
        /// docs/checkpoint-restore.md § Restore creation), such as
        /// [`super::checkpoint::Checkpoint::handle`]. The spawn sends a copy
        /// of the handle, which stays the caller's. The child is a new
        /// process of the program, which must be the checkpoint's binary; it
        /// takes the checkpoint's argv and env, so the `Command`'s are not
        /// sent, and resumes the quiesce point. `0` (the default) creates
        /// the child from its binary. Only the next spawn restores: it takes
        /// the setting whatever its outcome, so a later spawn of the same
        /// `Command` creates the child from its binary unless `restore` is
        /// called again. A spawn refused because the object is
        /// no checkpoint of the program fails `Unsupported`
        /// (`NOT_RESTORABLE`); one that also asks for a pinned child fails
        /// `InvalidInput`.
        #[stable(feature = "seraph_ext", since = "1.0.0")]
        fn restore(&mut self, object: u64) -> &mut Self;

        /// Request the priority level the child's initial thread is created
        /// at (the `CREATE_PRIORITY` label field). `0` (the default)
        /// reverts to procmgr's policy default, clamped to the child's
        /// band. A level above the spawner's own band ceiling — or above
        /// the child's band — makes procmgr reject the spawn with
        /// `InvalidInput`; a level that does not fit the 5-bit label field
        /// (> 31) is rejected by `spawn` itself with `InvalidInput`.
        #[stable(feature = "seraph_ext", since = "1.0.0")]
        fn priority(&mut self, level: u8) -> &mut Self;

        /// Request the upper bound of the `SchedControl` band delegated to
        /// the child (the `CREATE_BAND_MAX` label field; the child's band
        /// is `[1, level]`). `0` (the default) delegates a copy of the
        /// spawner's own band. A bound above the spawner's ceiling makes
        /// procmgr reject the spawn with `InvalidInput`; a bound that does
        /// not fit the 5-bit label field (> 31) is rejected by `spawn`
        /// itself with `InvalidInput`.
        #[stable(feature = "seraph_ext", since = "1.0.0")]
        fn sched_max(&mut self, level: u8) -> &mut Self;

        /// Hand the child `slots` over the bootstrap protocol
        /// (`ipc::bootstrap`): positional caps, `0` for an absent slot,
        /// which the child takes with `ipc::bootstrap::request_slots` on its
        /// `creator_endpoint` ([`super::StartupInfo`]), as a child svcmgr
        /// launches takes its recipe's seeds. The caps' ownership transfers to
        /// the `Command`: the next `spawn` moves them to the child, and
        /// deletes those it does not deliver, as dropping the `Command` does;
        /// a later call replaces the list and deletes the earlier caps.
        ///
        /// `spawn` then gives the child a creator endpoint, serves its rounds
        /// once it has started (one per `MSG_CAP_SLOTS_MAX` slots), and
        /// returns once the child has taken them all. A child that dies first,
        /// or a call deadline ([`super::with_call_deadline`]) that passes
        /// first, fails the spawn (`TimedOut` for the deadline) and tears the
        /// child down. With no deadline set, `spawn` waits for a live child
        /// that does not ask, so the child takes its caps before it writes
        /// enough to fill a piped stdio stream. An empty list, the default,
        /// gives the child no creator endpoint at all.
        ///
        /// The serve receives on the calling thread, and a receive releases
        /// any reply the thread still owes (docs/ipc-design.md § The
        /// Call/Reply Model): a server thread replies to its caller before
        /// it spawns a child with bootstrap caps. A receive an upcall or a
        /// thread stop cancels is received again.
        #[stable(feature = "seraph_ext", since = "1.0.0")]
        fn bootstrap_caps(&mut self, slots: &[u64]) -> &mut Self;

        /// Pass the child `cap` as its descriptor `number`, which it finds
        /// under `fd.<number>` among its named caps
        /// ([`super::bootstrap_cap`]) and opens at `/dev/fd/<number>` with
        /// `std::fs` (runtime/ruststd/README.md § Descriptors). The cap's
        /// ownership transfers to the `Command`: the next `spawn` moves it to
        /// the child, and deletes it if it does not, as dropping the `Command`
        /// does; a later call for the same `number` deletes the earlier cap,
        /// and `0` passes nothing under it.
        ///
        /// `spawn` serves the descriptors to the child in named rounds once it
        /// has started, and returns once the child has taken them, waiting as
        /// [`Self::bootstrap_caps`] does. It refuses with `InvalidInput` a
        /// number below 3, the stdio streams'; more than 32 descriptors, what a
        /// child's named caps hold; descriptors beside bootstrap caps or a
        /// restore; and descriptors for another app's entry or a command,
        /// whose view is built from what its job holds and never from its
        /// spawner's (docs/application-model.md § Principles). A file's child,
        /// an agent included, and a program of the spawner's own app, which
        /// runs in the spawner's view, take them; on a badge
        /// [`Self::job_badge`] names, the own program is launched as its
        /// app's entry and a file by the runner entry, each refused as an
        /// entry.
        #[stable(feature = "seraph_ext", since = "1.0.0")]
        fn descriptor(&mut self, number: u32, cap: u64) -> &mut Self;

        /// Resolve and launch an app's entry or a command on the job badge
        /// `badge` (runtime/ruststd/README.md § Spawning): a badge of the kind
        /// `JOB` that a session's leader made with `JOB_BADGE` on its
        /// `viewd.resolver`, naming the ceiling it chose for the job
        /// (services/viewd/docs/launch.md § Jobs and badges). The badge stays
        /// the caller's: the spawn sends calls on it and deletes nothing, as
        /// [`Self::restore`]'s handle does. With one, a leader's spawn of a
        /// `/commands` or `/apps` path launches as a job's process's spawn
        /// does on its `viewd.job`, its own app's programs as entries, since
        /// a leader runs its own app as a job; without one, the default `0`,
        /// the spawn takes the process's own `viewd.job`, and a leader's,
        /// which holds none, is refused `Unsupported`. A path outside the
        /// apps and `/commands` launches the runner, the entry `run` of the
        /// base app `seraph.run`, in that job, which creates the file as its
        /// agent; a bare name's `PATH` search passes over the directories
        /// outside them.
        ///
        /// The leader's badge launches its job's first process once: a launch
        /// it installs a view for marks the job launched, and a later launch on
        /// it is refused; one the view service refuses or refers leaves it
        /// unlaunched for the next. A launch the view service refers waits, as
        /// on `viewd.job`, for the referral's end, which on the leader's own
        /// badge only the leader's `REFERRALS` gives before the deadline: a
        /// leader that spawns on a badge serves `REFERRALS` on another thread,
        /// or the spawn waits twice `REFERRAL_TIMEOUT_MS` and fails
        /// `PermissionDenied`.
        #[stable(feature = "seraph_ext", since = "1.0.0")]
        fn job_badge(&mut self, badge: u64) -> &mut Self;
    }

    #[stable(feature = "seraph_ext", since = "1.0.0")]
    impl CommandExt for Command {
        fn namespace_cap(&mut self, cap: u64) -> &mut Command {
            self.as_inner_mut().set_namespace_cap(cap);
            self
        }

        fn cwd_dir_cap(&mut self, cap: u64) -> &mut Command {
            self.as_inner_mut().set_cwd_dir_cap(cap);
            self
        }

        fn pinned(&mut self, on: bool) -> &mut Command {
            self.as_inner_mut().set_pinned(on);
            self
        }

        fn private_image(&mut self, on: bool) -> &mut Command {
            self.as_inner_mut().set_private_image(on);
            self
        }

        fn restore(&mut self, object: u64) -> &mut Command {
            self.as_inner_mut().set_restore(object);
            self
        }

        fn priority(&mut self, level: u8) -> &mut Command {
            self.as_inner_mut().set_priority(level);
            self
        }

        fn sched_max(&mut self, level: u8) -> &mut Command {
            self.as_inner_mut().set_sched_max(level);
            self
        }

        fn bootstrap_caps(&mut self, slots: &[u64]) -> &mut Command {
            self.as_inner_mut().set_bootstrap_caps(slots);
            self
        }

        fn descriptor(&mut self, number: u32, cap: u64) -> &mut Command {
            self.as_inner_mut().set_descriptor(number, cap);
            self
        }

        fn job_badge(&mut self, badge: u64) -> &mut Command {
            self.as_inner_mut().set_job_badge(badge);
            self
        }
    }

    /// The number this process's spawner gave itself when it started this
    /// process (`ProcessInfo::parent_number`), as [`crate::process::id`] is
    /// the number it gave this process: the spawner's own
    /// `std::process::id()`. A name, which grants nothing; zero when the
    /// creator numbered none, or numbered itself none.
    #[must_use]
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub fn parent_id() -> u32 {
        super::process_info().map_or(0, |info| info.parent_number)
    }

    /// Seraph-specific extensions to [`Child`].
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub trait ChildExt {
        /// The child's procmgr handle: the full capability handle (slot index
        /// and generation) in this process's `CSpace`, for the procmgr labels
        /// that take one (`QUERY_PROCESS`, a `cap_derive` to delegate it).
        /// For a child created from its file by a process with no identity
        /// (`CREATE_FROM_FILE`) it is the process handle; for an app's entry
        /// or program (`/apps`, `/self/bundle`, `/commands`), and for an
        /// agent, a file a process with an identity runs (`CREATE_UNSEALED`),
        /// it is the launcher handle, which starts, queries, pipes and
        /// destroys the child and nothing else
        /// (services/procmgr/docs/ipc-interface.md § Label 39). [`Child::id`] is the child's number instead, which
        /// names it and acts on nothing.
        #[stable(feature = "seraph_ext", since = "1.0.0")]
        fn process_handle(&self) -> u64;

        /// The child's main-thread capability (with every Thread right,
        /// `CONTROL` among them), the full handle in this process's
        /// `CSpace`: what a debugger passes to the thread syscalls, the
        /// register and memory access of `SYS_THREAD_READ_MEM` and
        /// `SYS_THREAD_WRITE_MEM` among them (docs/fault-handling.md
        /// § Debugging). Valid until the [`Child`] drops, or until procmgr
        /// reaps the child, whose teardown revokes it. Zero for an app's entry
        /// or program and for an agent, whose creator procmgr gives no thread
        /// cap (services/procmgr/docs/ipc-interface.md § Label 39).
        #[stable(feature = "seraph_ext", since = "1.0.0")]
        fn main_thread_cap(&self) -> u64;
    }

    #[stable(feature = "seraph_ext", since = "1.0.0")]
    impl ChildExt for Child {
        fn process_handle(&self) -> u64 {
            self.as_inner().process_handle()
        }

        fn main_thread_cap(&self) -> u64 {
            self.as_inner().main_thread_cap()
        }
    }

    /// Pages of the spawner's argv/env run [`ArgvEnvCap::new`] maps at once
    /// while it writes the blobs: one window of this many pages, re-mapped for
    /// every chunk. The window bounds the spawner's page-table cost to the
    /// tables one 256 KiB span needs, whatever the blobs' size; a larger
    /// window only saves map calls.
    const ARGV_ENV_WRITE_WINDOW_PAGES: u64 = 64;

    /// A spawner's argv and env, packed into a Memory cap for a procmgr create
    /// request (`procmgr_labels::CREATE_ARGV_ENV`): one contiguous run of the
    /// pages both blobs fill, granted to this process by memmgr, holding the argv
    /// blob at byte 0 and the env blob directly after it.
    ///
    /// [`Self::cap`] is a map-only derivation the request moves into
    /// procmgr, which deletes its copy before it replies. Dropping the value,
    /// once the create call has returned, deletes the derivation if the call
    /// did not move it, deletes this process's cap on the run, and returns the
    /// run to memmgr (`RELEASE_MEMORY_CAPS`). Two cases withhold the run
    /// instead, so that it stays charged to this process until it exits
    /// rather than going back to memmgr's pool while pages of it may still be
    /// mapped: a [`Self::new`] whose write window it cannot unmap, and a
    /// create procmgr answers `ARGV_ENV_STILL_MAPPED` ([`Self::settle`]).
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub struct ArgvEnvCap {
        original: u64,
        transfer: u64,
        region_id: u64,
        header: ipc::procmgr_labels::ArgvEnvHeader,
        /// Counted for a quiesce point to refuse (docs/checkpoint-restore.md
        /// § Quiesce point); ended before a withheld run is forgotten.
        held: Option<crate::os::seraph::checkpoint::Held<{ crate::os::seraph::checkpoint::CAP }>>,
    }

    impl ArgvEnvCap {
        /// Pack `args` (`args_count` NUL-terminated strings) and `env`
        /// (`env_count` NUL-terminated `KEY=VALUE` strings) into a fresh Memory
        /// cap. `Ok(None)` when both blobs are empty: the request then carries no
        /// argv/env cap.
        ///
        /// # Errors
        /// `ArgumentListTooLong` when the blobs together exceed
        /// `process_abi::ARGV_ENV_MAX_BYTES` or memmgr refuses this process the
        /// contiguous run they fill; `Unsupported` when the process has no memmgr
        /// endpoint or IPC buffer; `Other` when the run cannot be mapped to be
        /// written.
        #[stable(feature = "seraph_ext", since = "1.0.0")]
        pub fn new(
            args: &[u8],
            args_count: u64,
            env: &[u8],
            env_count: u64,
        ) -> crate::io::Result<Option<Self>> {
            let total = (args.len() + env.len()) as u64;
            if total == 0 {
                return Ok(None);
            }
            let too_long = |why| crate::io::Error::new(crate::io::ErrorKind::ArgumentListTooLong, why);
            if total > process_abi::ARGV_ENV_MAX_BYTES {
                return Err(too_long("argv and env exceed the process ABI's argv/env region"));
            }
            let (memmgr_ep, aspace) = spawner_memmgr()?;
            let pages = total.div_ceil(syscall_abi::PAGE_SIZE);
            let (original, _, region_id) =
                crate::sys::alloc::seraph::slab_request_pages(memmgr_ep, pages)
                    .ok_or_else(|| too_long("argv and env exceed what the spawner can fund"))?;
            let header = ipc::procmgr_labels::ArgvEnvHeader {
                args_bytes: args.len() as u64,
                args_count,
                env_bytes: env.len() as u64,
                env_count,
            };
            let mut this = Self {
                original,
                transfer: 0,
                region_id,
                header,
                held: Some(super::checkpoint::Held::new()),
            };
            if let Err(still_mapped) = write_argv_env(aspace, original, pages, args, env) {
                if still_mapped {
                    // A run this process may still have mapped stays charged
                    // to it until it exits, rather than going back to
                    // memmgr's pool.
                    let _ = syscall::cap_delete(this.original);
                    this.held = None;
                    crate::mem::forget(this);
                }
                return Err(crate::io::Error::other("argv/env: mapping the blob pages failed"));
            }
            this.transfer = syscall::cap_derive(original, syscall::RIGHTS_MEM_MAP)
                .map_err(|_| crate::io::Error::other("argv/env: deriving the transfer cap failed"))?;
            Ok(Some(this))
        }

        /// The `ipc::procmgr_labels::ArgvEnvHeader` the request carries, as its
        /// data words in wire order, from word
        /// `ipc::procmgr_labels::CREATE_FIRST_WORD` (1) for either create label.
        #[stable(feature = "seraph_ext", since = "1.0.0")]
        pub fn header_words(&self) -> [u64; ipc::procmgr_labels::ARGV_ENV_HEADER_WORDS] {
            self.header.to_words()
        }

        /// The map-only cap the request transfers to procmgr, the last cap
        /// before a death relay.
        #[stable(feature = "seraph_ext", since = "1.0.0")]
        pub fn cap(&self) -> u64 {
            self.transfer
        }

        /// Settle the run after the create call returned `reply_label`:
        /// withhold it when procmgr replied
        /// `procmgr_errors::ARGV_ENV_STILL_MAPPED` (procmgr may still map its
        /// pages, so it stays charged to this process until it exits and
        /// never returns to memmgr's pool), and otherwise drop it, returning
        /// the run to memmgr.
        #[stable(feature = "seraph_ext", since = "1.0.0")]
        pub fn settle(mut self, reply_label: u64) {
            if reply_label == ipc::procmgr_errors::ARGV_ENV_STILL_MAPPED {
                if self.transfer != 0 {
                    let _ = syscall::cap_delete(self.transfer);
                }
                let _ = syscall::cap_delete(self.original);
                self.held = None;
                crate::mem::forget(self);
            }
        }
    }

    #[stable(feature = "seraph_ext", since = "1.0.0")]
    impl crate::fmt::Debug for ArgvEnvCap {
        fn fmt(&self, f: &mut crate::fmt::Formatter<'_>) -> crate::fmt::Result {
            f.debug_struct("ArgvEnvCap")
                .field("header", &self.header)
                .finish_non_exhaustive()
        }
    }

    #[stable(feature = "seraph_ext", since = "1.0.0")]
    impl Drop for ArgvEnvCap {
        fn drop(&mut self) {
            // A call that moved the derivation left a stale handle here, whose
            // delete the per-slot generation refuses; one that did not, or a
            // value built before the derivation (slot 0), leaves it to delete.
            if self.transfer != 0 {
                let _ = syscall::cap_delete(self.transfer);
            }
            let _ = syscall::cap_delete(self.original);
            crate::sys::alloc::seraph::slab_release_fresh(self.region_id);
        }
    }

    /// The standard streams of a session's leader, made by the interface
    /// that opens the session through sessiond
    /// (`services/sessiond/docs/ipc-interface.md`): three pipes, the leader's
    /// stdin, stdout and stderr, and the event queue procmgr posts the
    /// leader's end to, its death relay.
    ///
    /// The interface hands sessiond [`Self::relay`] with `OPEN_SESSION` and
    /// each stream's caps ([`Self::handoff`]) with `SESSION_STDIO`; sessiond
    /// passes them on to procmgr for the leader it creates. The interface
    /// keeps its ends ([`Self::take_stdin`], [`Self::take_stdout`],
    /// [`Self::take_stderr`]) and learns the leader's end with [`Self::wait`].
    ///
    /// Each ring page is a grant of this process's, returned to memmgr once
    /// both its end here is dropped and no leader can map it: after
    /// [`Self::wait`] has returned, since procmgr posts the relay only once it
    /// has torn the leader down, or after [`Self::refused`], when no leader
    /// was made. Dropped with neither, the grants stay accounted to this
    /// process until it exits, since a leader may still map the rings.
    #[stable(feature = "seraph_ext", since = "1.0.0")]
    pub struct SessionStdio {
        relay: u64,
        stdin: Option<crate::sys::process::ChildPipe>,
        stdout: Option<crate::sys::process::ChildPipe>,
        stderr: Option<crate::sys::process::ChildPipe>,
        handoff: [Option<crate::sys::pipe::seraph::PipeCaps>; 3],
        wakes: [(u64, u64); 3],
        releases: [Option<crate::sync::Arc<crate::sys::pipe::seraph::RingRelease>>; 3],
        peer_dead: crate::sync::Arc<crate::sync::atomic::AtomicBool>,
        /// The leader's end, once [`Self::wait`] has read it.
        ended: Option<u64>,
        /// Counted for a quiesce point to refuse, since the value holds the
        /// relay queue (docs/checkpoint-restore.md § Quiesce point).
        _held: crate::os::seraph::checkpoint::Held<{ crate::os::seraph::checkpoint::CAP }>,
    }

    /// Entries the relay queue holds: procmgr's one post of the leader's end,
    /// and one spare.
    const RELAY_CAPACITY: u32 = 2;

    impl SessionStdio {
        /// Make the relay queue and the three pipes: the leader's stdin,
        /// written here, and its stdout and stderr, read here.
        ///
        /// # Errors
        /// The error of the object or pipe that could not be made; nothing
        /// made before it is kept.
        #[stable(feature = "seraph_ext", since = "1.0.0")]
        pub fn new() -> crate::io::Result<Self> {
            use crate::sys::pipe::seraph::{Pipe, Role};

            let bytes = syscall_abi::event_queue_retype_bytes(u64::from(RELAY_CAPACITY), 0);
            let relay = crate::sys::alloc::seraph::object_slab_retype(bytes, |slab| {
                syscall::event_queue_create(slab, RELAY_CAPACITY).ok()
            })
            .ok_or_else(|| crate::io::Error::other("session: relay queue not made"))?;
            let mut this = Self {
                relay,
                stdin: None,
                stdout: None,
                stderr: None,
                handoff: [None; 3],
                wakes: [(0, 0); 3],
                releases: [None, None, None],
                peer_dead: crate::sync::Arc::new(crate::sync::atomic::AtomicBool::new(false)),
                ended: None,
                _held: super::checkpoint::Held::new(),
            };
            for (index, role) in [Role::Writer, Role::Reader, Role::Reader].into_iter().enumerate() {
                // An error drops `this` while no release is armed, so each
                // end made before it returns its ring when dropped: no
                // leader has them.
                let (mut pipe, caps) = Pipe::create_for_child(role)?;
                pipe.set_peer_dead(this.peer_dead.clone());
                if let Some(wake) = this.wakes.get_mut(index) {
                    *wake = (pipe.data_notification_cap(), pipe.space_notification_cap());
                }
                if let Some(slot) = this.handoff.get_mut(index) {
                    *slot = Some(caps);
                }
                let pipe = Some(crate::boxed::Box::new(pipe));
                match index {
                    0 => this.stdin = pipe,
                    1 => this.stdout = pipe,
                    _ => this.stderr = pipe,
                }
            }
            // From here a leader may map the rings, so each ring returns only
            // once its end is dropped and the peer is reported gone
            // (`Self::wait` or `Self::refused`).
            let ends = [&this.stdin, &this.stdout, &this.stderr];
            for (release, end) in this.releases.iter_mut().zip(ends) {
                *release = end.as_ref().and_then(|pipe| pipe.arm_ring_release());
            }
            Ok(this)
        }

        /// A POST cap on the relay queue, for `OPEN_SESSION`'s `caps[0]`.
        ///
        /// # Errors
        /// When the kernel refuses the derivation.
        #[stable(feature = "seraph_ext", since = "1.0.0")]
        pub fn relay(&self) -> crate::io::Result<u64> {
            syscall::cap_derive(self.relay, syscall::RIGHTS_EQ_POST)
                .map_err(|_| crate::io::Error::other("session: relay POST not derived"))
        }

        /// The caps of the stream `direction` names
        /// (`ipc::procmgr_labels::PIPE_DIR_STDIN`, `PIPE_DIR_STDOUT` or
        /// `PIPE_DIR_STDERR`), for `SESSION_STDIO`'s `caps[0..3]`: the ring's
        /// memory cap and its data and space notifications. `None` for
        /// another direction, or once taken: the call that carries them moves
        /// them.
        #[stable(feature = "seraph_ext", since = "1.0.0")]
        pub fn handoff(&mut self, direction: u64) -> Option<[u64; 3]> {
            let caps = self.handoff.get_mut(usize::try_from(direction).ok()?)?.take()?;
            Some([caps.memory, caps.data_notification, caps.space_notification])
        }

        /// The byte capacity of each ring, for `SESSION_STDIO`'s `data[3]`.
        #[stable(feature = "seraph_ext", since = "1.0.0")]
        pub fn ring_capacity(&self) -> u64 {
            u64::from(crate::sys::pipe::seraph::RING_CAPACITY)
        }

        /// The end that writes the leader's stdin; `None` once taken.
        #[stable(feature = "seraph_ext", since = "1.0.0")]
        pub fn take_stdin(&mut self) -> Option<crate::process::ChildStdin> {
            use crate::sys::FromInner;
            self.stdin.take().map(crate::process::ChildStdin::from_inner)
        }

        /// The end that reads the leader's stdout; `None` once taken.
        #[stable(feature = "seraph_ext", since = "1.0.0")]
        pub fn take_stdout(&mut self) -> Option<crate::process::ChildStdout> {
            use crate::sys::FromInner;
            self.stdout.take().map(crate::process::ChildStdout::from_inner)
        }

        /// The end that reads the leader's stderr; `None` once taken.
        #[stable(feature = "seraph_ext", since = "1.0.0")]
        pub fn take_stderr(&mut self) -> Option<crate::process::ChildStderr> {
            use crate::sys::FromInner;
            self.stderr.take().map(crate::process::ChildStderr::from_inner)
        }

        /// Wait for procmgr's post of the leader's end to the relay, and
        /// return it: the leader's exit status, its fault, or `EXIT_KILLED`
        /// for a leader a destroy tore down. The ends here then read EOF once
        /// drained and write `BrokenPipe`, and each ring returns to memmgr
        /// once its end is dropped. A wait after the first returns the same
        /// status at once.
        ///
        /// # Errors
        /// When the relay cannot be read: the ends stay as they are.
        #[stable(feature = "seraph_ext", since = "1.0.0")]
        pub fn wait(&mut self) -> crate::io::Result<crate::process::ExitStatus> {
            use crate::sys::FromInner;

            let reason = match self.ended {
                Some(reason) => reason,
                None => self.receive_end()?,
            };
            Ok(crate::process::ExitStatus::from_inner(
                crate::sys::process::ExitStatus::from_reason(reason),
            ))
        }

        /// Receive the leader's end from the relay, then end the peer.
        fn receive_end(&mut self) -> crate::io::Result<u64> {
            use syscall_abi::SyscallError;

            let reason = loop {
                match syscall::event_recv(self.relay) {
                    Ok(reason) => break reason,
                    // A stop of this thread, or an upcall to it.
                    Err(e) if e == SyscallError::Interrupted as i64 => {}
                    Err(_) => return Err(crate::io::Error::other("session: relay unreadable")),
                }
            };
            self.end_peer();
            self.ended = Some(reason);
            Ok(reason)
        }

        /// The session was refused, so no leader holds the rings: mark the
        /// peer gone, so each ring returns to memmgr once its end is dropped.
        /// Call it only on a definite refusal, one after which no leader
        /// exists (sessiond's replies say which).
        #[stable(feature = "seraph_ext", since = "1.0.0")]
        pub fn refused(mut self) {
            self.end_peer();
        }

        /// Mark the peer gone, wake every end blocked on its ring, and report
        /// the peer's end to each ring's release, sending the release of a
        /// ring whose end is already dropped.
        fn end_peer(&mut self) {
            self.peer_dead.store(true, crate::sync::atomic::Ordering::Release);
            for &(data, space) in &self.wakes {
                let _ = syscall::notification_send(data, 1);
                let _ = syscall::notification_send(space, 1);
            }
            for release in self.releases.iter_mut().filter_map(Option::take) {
                if release.on_peer_death() {
                    crate::sys::alloc::seraph::slab_release_fresh(release.region_id());
                }
            }
        }
    }

    #[stable(feature = "seraph_ext", since = "1.0.0")]
    impl crate::fmt::Debug for SessionStdio {
        fn fmt(&self, f: &mut crate::fmt::Formatter<'_>) -> crate::fmt::Result {
            f.debug_struct("SessionStdio").field("ended", &self.ended).finish_non_exhaustive()
        }
    }

    #[stable(feature = "seraph_ext", since = "1.0.0")]
    impl Drop for SessionStdio {
        fn drop(&mut self) {
            // Caps no call moved: a moved one is a stale handle here, whose
            // delete the per-slot generation refuses.
            for caps in self.handoff.iter_mut().filter_map(Option::take) {
                let _ = syscall::cap_delete(caps.memory);
                let _ = syscall::cap_delete(caps.data_notification);
                let _ = syscall::cap_delete(caps.space_notification);
            }
            let _ = syscall::cap_delete(self.relay);
        }
    }

    /// The spawning process's memmgr endpoint and address space.
    fn spawner_memmgr() -> crate::io::Result<(u64, u64)> {
        let info = super::try_startup_info().ok_or_else(|| {
            crate::io::Error::new(
                crate::io::ErrorKind::Unsupported,
                "argv/env: startup info not installed",
            )
        })?;
        if info.memmgr_endpoint == 0 || super::current_ipc_buf().is_null() {
            return Err(crate::io::Error::new(
                crate::io::ErrorKind::Unsupported,
                "argv/env: spawning process has no memmgr endpoint or IPC buffer",
            ));
        }
        Ok((info.memmgr_endpoint, info.self_aspace))
    }

    /// Write `args` then `env` from byte 0 of `memory`'s first `pages` pages,
    /// and zero the tail, through one [`ARGV_ENV_WRITE_WINDOW_PAGES`]-page
    /// window of `aspace` re-mapped per chunk (`argv_env::fill_window` fills
    /// each). `Err(still_mapped)` when the reservation, the derivation or a
    /// map fails (`false`), or an unmap does (`true`: a chunk may still be
    /// mapped here, so the caller withholds the run from memmgr).
    fn write_argv_env(
        aspace: u64,
        memory: u64,
        pages: u64,
        args: &[u8],
        env: &[u8],
    ) -> Result<(), bool> {
        use crate::sys::reserve::{reserve_pages, unreserve_pages};

        let rw = syscall::cap_derive(memory, syscall::RIGHTS_MEM_MAP_RW).map_err(|_| false)?;
        let Ok(window) = reserve_pages(ARGV_ENV_WRITE_WINDOW_PAGES) else {
            let _ = syscall::cap_delete(rw);
            return Err(false);
        };
        let va = window.va_start();
        let mut offset = 0;
        let mut result = Ok(());
        while offset < pages {
            let chunk = (pages - offset).min(ARGV_ENV_WRITE_WINDOW_PAGES);
            // SAFETY: `va` is the base of a window reserved just above from the
            // per-process reservation arena (`sys::reserve`), which hands out VA
            // no Rust object or IPC page occupies; this call owns it, and
            // `chunk` is at most its size. `aspace` is this process's own.
            let mapped = unsafe {
                crate::sys::alloc::seraph::mem_map_funded(
                    rw,
                    aspace,
                    va,
                    offset,
                    chunk,
                    syscall::MAP_WRITABLE,
                )
            };
            if mapped.is_err() {
                // The kernel maps page by page and stops at the first
                // failure, so pages before it may be mapped: unmap the whole
                // chunk (unmapping a page that was never mapped is harmless).
                // When that unmap fails too, the run is withheld from memmgr
                // (`Err(true)`) and the window stays reserved, rather than
                // returning a run still partly mapped here.
                // SAFETY: the span is this call's own window; nothing
                // references it.
                if unsafe { syscall::mem_unmap(aspace, va, chunk) }.is_err() {
                    let _ = syscall::cap_delete(rw);
                    return Err(true);
                }
                result = Err(false);
                break;
            }
            let base = (offset * syscall_abi::PAGE_SIZE) as usize;
            let len = (chunk * syscall_abi::PAGE_SIZE) as usize;
            // SAFETY: the `chunk` pages at `va` are mapped writable just above,
            // for this process alone (no other mapping of the fresh run exists),
            // and stay mapped until the unmap below, after the slice's last use.
            let dst = unsafe { crate::slice::from_raw_parts_mut(va as *mut u8, len) };
            argv_env::fill_window(dst, base, args, env);
            // SAFETY: the span is this call's own window, mapped above; no slice
            // over it outlives the fill.
            if unsafe { syscall::mem_unmap(aspace, va, chunk) }.is_err() {
                // The window stays reserved, so no later reservation lands on
                // the still-mapped pages.
                let _ = syscall::cap_delete(rw);
                return Err(true);
            }
            offset += chunk;
        }
        let _ = syscall::cap_delete(rw);
        unreserve_pages(window);
        result
    }
}
