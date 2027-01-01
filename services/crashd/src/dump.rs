// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/crashd/src/dump.rs

//! The core dump: once the report block is logged, write an ELF core of the
//! faulting process to the core directory, under the dump's own bound, when
//! the `CORE_DUMP` setting names the process and the process did not declare
//! itself on the core path (services/crashd/docs/operation.md § Core Dump;
//! the file is specified in services/crashd/docs/core-format.md).
//!
//! The capture has procmgr hold the process's address space
//! (`HOLD_FAULTED`), reads each listed thread's registers and extended state,
//! lists the space's pages,
//! lays the core out within its byte budget, makes room in the directory by
//! deleting cores by owner, the oldest of the owner holding the most bytes
//! first, and writes the file under a `.part` name,
//! renamed once complete. The dump runs under a call deadline of its bound
//! (`std::os::seraph::with_call_deadline`): each request it makes, its own
//! and those the runtime makes for it (a file's write, its close as it is
//! dropped), carries the time left as its timeout, and none is sent once the
//! deadline has passed, so the dump ends within the bound whatever the
//! process or the storage path does. The device phase of a system sleep, during
//! which no disk is written, is not counted: a core that one cut off is written
//! again from its start once the phase is over ([`written`]).

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use core_file::layout::{self, Core, LayoutError, Run};
use core_file::notes::{self, Auxv, Cause, Process, Thread};
use core_file::policy::Policy;
use core_file::store::{self, Kind, Owner, StoreError};
use held_disk::Wait;
use ipc::{IpcMessage, procmgr_errors, procmgr_labels, svcmgr_labels};
use syscall_abi::{MAX_PAGE_RUNS, MAX_THREAD_MEM_COPY, PAGE_SIZE, PageRun, SyscallError};

use crate::{
    AttachFailed, FAULT_BOUND, arch, attach, deadline_in, expired, held_at_fault, word_at,
};

/// How long one dump may take: the call deadline it runs under, which ends
/// the request it waits in. The faulting thread stays held for its length, so the
/// bound, from the end of the last device phase that overlapped the dump, is the
/// most a dump delays the process's teardown. It covers a core of
/// [`CORE_BYTES_MAX`] written at half the slowest rate measured through the
/// FAT driver, about 75 KB/s under QEMU, one page per write
/// (services/crashd/docs/operation.md § Bounds).
pub const DUMP_BOUND: Duration = Duration::from_secs(60);

/// Most bytes of one core: its head (headers and notes) and the page runs
/// it keeps, sized to what [`DUMP_BOUND`] writes.
pub const CORE_BYTES_MAX: u64 = 2 << 20;

/// Most bytes of the cores the directory holds together, and the budget
/// when crashd's `CORE_DIR_BYTES` setting gives none; cores leave by
/// owner until a new core fits ([`store::evict`]).
pub const CORE_DIR_BYTES_MAX: u64 = 64 << 20;

/// The core directory's budget: [`CORE_DIR_BYTES_MAX`], or less when
/// crashd's `CORE_DIR_BYTES` setting gives less (`crate::core_dir_bytes`).
pub static CORE_DIR_BYTES: AtomicU64 = AtomicU64::new(CORE_DIR_BYTES_MAX);

/// Most threads a core records: the faulting thread, then the others in
/// list order. The hold stops every thread, recorded or not.
pub const CORE_THREADS_MAX: usize = 256;

/// The core directory, the root of crashd's namespace (its recipe's
/// `subtree:/data/machine/crash`).
const CORE_DIR: &str = "/";

/// Bytes copied per write: 16 pages, one `SYS_THREAD_READ_MEM` each.
const COPY_BYTES: usize = 16 * MAX_THREAD_MEM_COPY;

/// Bytes of the ELF header read at the load bias for `NT_AUXV`.
pub const EHDR_BYTES: usize = 64;

/// The faulting process, as the fault message and the report's attach give
/// it.
pub struct Target
{
    /// The fault message's badge: the process badge, or the crash badge of
    /// the registered thread that faulted.
    pub fault_badge: u64,
    /// The process badge.
    pub process: u64,
    /// The faulting instruction's address.
    pub ip: u64,
    /// Why the process dies.
    pub cause: Cause,
    /// The image's load bias.
    pub load_bias: u64,
    /// Whether the process declared itself on the core path: no core of it
    /// is written, since the dump would wait on it.
    pub no_core: bool,
    /// Whether a core may be written at all.
    pub dump: crate::Dump,
    /// The owner the core is filed under.
    pub owner: Owner,
}

/// How a dump ended, for its log line.
pub enum Outcome
{
    /// The policy does not name the process.
    NotNamed,
    /// The core was written under `name`, with sequence number `seq`,
    /// `bytes` long.
    Written
    {
        name: String, seq: u64, bytes: u64
    },
    /// No core was written, for this reason; a `.part` file may remain.
    Failed(&'static str),
    /// The bound passed; a `.part` file may remain.
    Cancelled,
}

/// Dump `target` under `policy`, under a call deadline of its own:
/// [`DUMP_BOUND`], or [`FAULT_BOUND`] when no core may be written, since the
/// dump then only asks procmgr for the process's name, and crashd may hold a
/// fault of procmgr's. A dump that fails because the deadline passed ends
/// [`Outcome::Cancelled`]. The process is stopped once; its core is written as
/// often as a device phase cuts it off ([`written`]).
pub fn dump(policy: &Policy, target: &Target, authority: u64, ipc_buf: *mut u64) -> Outcome
{
    let mut held = Vec::new();
    let wait = crate::sleeps::wait(match target.dump
    {
        crate::Dump::Allowed => DUMP_BOUND,
        crate::Dump::MemoryShort => FAULT_BOUND,
    });
    let stopped = within(&wait, || {
        stop(policy, target, authority, ipc_buf, &mut held).map_err(in_time)
    });
    let outcome = match stopped
    {
        Ok(name) =>
        {
            let mut seq = None;
            written(&wait, || {
                capture(target, &name, &held, authority, ipc_buf, &mut seq)
            })
        }
        Err(outcome) => outcome,
    };
    for thread in &held
    {
        let _ = syscall::cap_delete(thread.cap);
    }
    outcome
}

/// `steps`, those of a dump that are taken once, under the time `wait` has left.
pub fn within<T>(wait: &Wait<'_>, steps: impl FnOnce() -> T) -> T
{
    std::os::seraph::with_call_deadline(deadline_in(wait.left()), steps)
}

/// The end of `write`, which writes a core whole, under the time `wait` has left:
/// made again, with the whole bound from the phase's end, when it failed and a
/// device phase overlapped it. Any failure counts, since what a held disk made
/// fail is not told apart. Each phase makes it once more at most
/// (`held_disk::judge`), devmgr bounds each phase, and only a holder of
/// `SLEEP_AUTHORITY` opens one, so the dump ends [`DUMP_BOUND`] after the last.
pub fn written(wait: &Wait<'_>, mut write: impl FnMut() -> Outcome) -> Outcome
{
    let ended = wait.run(
        |_| true,
        || match write()
        {
            done @ Outcome::Written { .. } => Ok(done),
            failed @ (Outcome::NotNamed | Outcome::Failed(_) | Outcome::Cancelled) =>
            {
                Err(in_time(failed))
            }
        },
    );
    match ended
    {
        Ok(outcome) | Err(outcome) => outcome,
    }
}

/// `outcome`, or [`Outcome::Cancelled`] for a failure once the calling thread's
/// call deadline has passed, which is what failed it.
fn in_time(outcome: Outcome) -> Outcome
{
    if matches!(outcome, Outcome::Failed(_)) && expired()
    {
        return Outcome::Cancelled;
    }
    outcome
}

/// One thread the core records.
struct Held
{
    cap: u64,
    regs: Vec<u8>,
    ext: Vec<u8>,
}

/// The dump's first steps, in order: the name of the process, once `policy` names
/// it and a core of it may be written, with the process held and its listed
/// threads read into `held`, at least one. The caller deletes their caps.
fn stop(
    policy: &Policy,
    target: &Target,
    authority: u64,
    ipc_buf: *mut u64,
    held: &mut Vec<Held>,
) -> Result<Vec<u8>, Outcome>
{
    let name = process_name(target.process, authority, ipc_buf)?;
    if !policy.dumps(&name)
    {
        return Err(Outcome::NotNamed);
    }
    if target.no_core
    {
        return Err(Outcome::Failed("the process is on the core path"));
    }
    if target.dump == crate::Dump::MemoryShort
    {
        return Err(Outcome::Failed("memory is short"));
    }
    hold_process(target.fault_badge, authority, ipc_buf)?;
    if !read_threads(target, authority, ipc_buf, held)?
    {
        return Err(NOT_LISTED);
    }
    Ok(name)
}

/// Read the pages of the held process `target`, named `name`, whose threads are
/// `held`, and write its core, numbered `seq` once it has a number
/// ([`write_core`]).
fn capture(
    target: &Target,
    name: &[u8],
    held: &[Held],
    authority: u64,
    ipc_buf: *mut u64,
    seq: &mut Option<u64>,
) -> Outcome
{
    let Some(reader) = held.first().map(|t| t.cap)
    else
    {
        return Outcome::Failed("no thread of the process could be read");
    };
    // The fault's instruction first, then each thread's stack: the layout
    // keeps the runs holding them first.
    let first: Vec<u64> = core::iter::once(target.ip)
        .chain(
            held.iter()
                .map(|t| word_at(&t.regs, arch::current::SP_OFFSET)),
        )
        .collect();
    // One bound for every resident request of one writing: a swap service that
    // is down costs it one bound's pauses, about a second, each request
    // carries the time left of the dump's deadline, and none is sent once it
    // has passed.
    let mut bound = ipc::ResidentBound::new(&std::os::seraph::call_time_left);
    // The list holds only mapped pages: first have memmgr restore, with the
    // threads held, what the core keeps first.
    restore_first(&first, target.process, authority, ipc_buf, &mut bound);
    let runs = match list_runs(reader, &first)
    {
        Ok(runs) => runs,
        Err(outcome) => return outcome,
    };

    // The header lies on the image's shared read-only data, which the process
    // may never have read, so memmgr maps it first when it is not present.
    let mut header = [0u8; EHDR_BYTES];
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let auxv = unsafe {
        ipc::read_mem_resident_bounded(
            authority,
            target.process,
            reader,
            target.load_bias,
            &mut header,
            ipc_buf,
            &mut bound,
        )
    }
    .ok()
    .and_then(|()| Auxv::from_header(&header, target.load_bias));
    let threads: Vec<Thread<'_>> = held
        .iter()
        .zip(1u32..)
        .map(|(t, tid)| Thread {
            tid,
            regs: &t.regs,
            ext: &t.ext,
        })
        .collect();
    let process = Process {
        pid: u32::try_from(target.process & u64::from(u32::MAX)).unwrap_or(0),
        name,
        cause: target.cause,
        auxv,
    };
    let core = match lay_out(&process, &threads, &runs, &first)
    {
        Ok(core) => core,
        Err(outcome) => return outcome,
    };
    let source = Source {
        reader,
        process: target.process,
        authority,
        ipc_buf,
    };
    write_core(&core, name, target.owner, seq, |file| {
        write_loads(file, &core, &source, &mut bound)
    })
}

/// The core of `process`, its `threads` and `runs`, laid out within
/// [`CORE_BYTES_MAX`], the runs that hold the addresses of `first` first.
///
/// # Errors
/// [`Outcome::Failed`] when the notes alone exceed that budget, or the heap
/// refuses the layout.
pub fn lay_out(
    process: &Process<'_>,
    threads: &[Thread<'_>],
    runs: &[Run],
    first: &[u64],
) -> Result<Core, Outcome>
{
    let machine = arch::current::MACHINE;
    notes::encode(machine, process, threads, CORE_BYTES_MAX)
        .and_then(|notes| layout::plan(machine, &notes, runs, first, CORE_BYTES_MAX))
        .map_err(|error| {
            Outcome::Failed(match error
            {
                LayoutError::HeadOverBudget => "the notes alone exceed the core budget",
                LayoutError::Memory => "no memory for the core's layout",
            })
        })
}

/// Have memmgr restore the chunks it evicted of `process` from the page of
/// each address of `first` up, an equal share of the core's budget each
/// (`ipc::make_resident_bounded`), so the list of mapped pages holds them and
/// the core records them. A chunk on disk memmgr asks the swap service to
/// restore, and this pauses and asks again under the dump's `bound`, which
/// the dump's reads of its pages share ([`write_loads`]): at most
/// `ipc::PENDING_TRIES` pauses over the whole dump; a chunk the swap service
/// does not restore by then is left out, as one not present, and the rest of
/// each range is still restored. No more is restored: the core keeps at most
/// [`CORE_BYTES_MAX`] of pages, and a restore for a process about to die
/// spends the free pages, and other processes' idle chunks, that memmgr keeps
/// for restores. A chunk memmgr cannot restore, for want of memory, is left
/// out of the list, as it is not present. The bound stops once the dump's
/// deadline has passed, so a dump past its bound starts no more requests.
fn restore_first(
    first: &[u64],
    process: u64,
    authority: u64,
    ipc_buf: *mut u64,
    bound: &mut ipc::ResidentBound<'_>,
)
{
    let anchors = u64::try_from(first.len()).unwrap_or(u64::MAX);
    let share = CORE_BYTES_MAX
        .checked_div(anchors)
        .unwrap_or(CORE_BYTES_MAX)
        .max(PAGE_SIZE)
        & !(PAGE_SIZE - 1);
    for &anchor in first
    {
        let at = anchor & !(PAGE_SIZE - 1);
        let len = at.saturating_add(share).saturating_sub(at);
        // memmgr does a bounded part of the range per request and replies
        // where it stopped; a refusal, a reply that made no progress, or the
        // bound's stop ends this range, and once the dump's pauses are spent
        // its chunks on disk are passed over.
        // SAFETY: ipc_buf is the registered IPC buffer page.
        let _ = unsafe { ipc::make_resident_bounded(authority, process, at, len, ipc_buf, bound) };
        if bound.stopped()
        {
            return;
        }
    }
}

/// Where a dump reads the process's pages: through the held thread `reader`,
/// asking procmgr through `authority` to make a page memmgr evicted since
/// the pages were listed resident again, under the dump's bound
/// ([`ipc::read_mem_resident_bounded`]).
struct Source
{
    reader: u64,
    /// The process badge.
    process: u64,
    authority: u64,
    ipc_buf: *mut u64,
}

/// The name of the process `badge` names, from `LIST_PROCESSES`, sent with
/// the time left of the calling thread's call deadline as its timeout: the
/// dump's, or the teardown wait's (`crate::await_teardown`).
pub fn process_name(badge: u64, authority: u64, ipc_buf: *mut u64) -> Result<Vec<u8>, Outcome>
{
    // A page that resumes after `badge - 1` starts at `badge` while it lives.
    let request = IpcMessage::builder(procmgr_labels::LIST_PROCESSES)
        .word(0, 1)
        .word(1, badge.wrapping_sub(1))
        .build();
    let reply = loop
    {
        let left = std::os::seraph::call_time_left();
        // SAFETY: ipc_buf is the registered IPC buffer page.
        match unsafe { ipc::ipc_call_within(authority, &request, ipc_buf, left) }
        {
            Err(e) if e == SyscallError::Interrupted as i64 =>
            {}
            Err(e) if e == SyscallError::WouldBlock as i64 => return Err(Outcome::Cancelled),
            Ok(r) if r.label == procmgr_errors::SUCCESS => break r,
            _ => return Err(Outcome::Failed("the process list was not read")),
        }
    };
    let mut name = [0u8; svcmgr_labels::NAME_MAX];
    match procmgr_labels::unpack_list_entry(reply.words(), 0, &mut name)
    {
        Some((listed, len)) if listed == badge => Ok(name.get(..len).unwrap_or_default().to_vec()),
        _ => Err(Outcome::Failed("the process is no longer listed")),
    }
}

/// Have procmgr hold the address space of the process whose thread
/// `fault_badge` names, this thread its watch, for the dump of that thread's
/// fault (`HOLD_FAULTED`), under the dump's deadline. The hold stands until
/// the process's teardown: the decline that follows the dump ends the process,
/// and no thread of it runs before that. When the faulted thread runs in
/// another process's space, the decline ends that process instead, and procmgr
/// then ends the hold, so the held process runs again: everything the dump
/// reads of it is read before the decline.
fn hold_process(fault_badge: u64, authority: u64, ipc_buf: *mut u64) -> Result<(), Outcome>
{
    const NOT_HELD: Outcome = Outcome::Failed("the process was not held");
    const NOT_AT_FAULT: Outcome =
        Outcome::Failed("the named thread is at no fault or a debugger is attached");
    let mut resent = false;
    loop
    {
        let watch = syscall::cap_derive(
            std::os::seraph::thread::current_thread_cap(),
            syscall_abi::RIGHTS_THREAD_OBSERVE,
        )
        .map_err(|_| NOT_HELD)?;
        let request = IpcMessage::builder(procmgr_labels::HOLD_FAULTED)
            .word(0, fault_badge)
            .cap(watch)
            .build();
        let left = std::os::seraph::call_time_left();
        // SAFETY: ipc_buf is the registered IPC buffer page.
        let reply = unsafe { ipc::ipc_call_within(authority, &request, ipc_buf, left) };
        // The copy is gone whatever the outcome, as in `crate::register`.
        let _ = syscall::cap_delete(watch);
        match reply.map(|r| r.label)
        {
            Ok(procmgr_errors::SUCCESS) => return Ok(()),
            // crashd dumps one process at a time and is the one dumper, so
            // the hold that stands is the one its interrupted call made.
            Ok(procmgr_errors::SPACE_HELD) if resent => return Ok(()),
            // The badge is the spawner's of a thread that never registered, or
            // a debugger is attached; the watch is a Thread cap.
            Ok(procmgr_errors::INVALID_ARGUMENT) => return Err(NOT_AT_FAULT),
            Err(e) if e == SyscallError::Interrupted as i64 => resent = true,
            Err(e) if e == SyscallError::WouldBlock as i64 => return Err(Outcome::Cancelled),
            _ => return Err(NOT_HELD),
        }
    }
}

/// The outcome of a dump whose faulting thread the attach does not list: a
/// thread that never registered faults under its spawner's badge.
const NOT_LISTED: Outcome = Outcome::Failed("the faulting thread is not listed");

/// Read the registers and extended state of every thread the attach lists,
/// at most [`CORE_THREADS_MAX`], the faulting thread first; whether the
/// faulting thread was among them. The faulting thread is the one the fault's
/// badge names when it is held at the fault's instruction.
fn read_threads(
    target: &Target,
    authority: u64,
    ipc_buf: *mut u64,
    held: &mut Vec<Held>,
) -> Result<bool, Outcome>
{
    let mut first: u64 = 0;
    let mut found = false;
    loop
    {
        let reply = match attach(target.fault_badge, first, authority, ipc_buf)
        {
            Ok(reply) => reply,
            Err(AttachFailed::Expired) => return Err(Outcome::Cancelled),
            Err(AttachFailed::Refused(_)) => return Err(Outcome::Failed("the attach was refused")),
        };
        let count = reply.word(0);
        let named = reply.word(procmgr_labels::ATTACH_WORD_NAMED_THREAD);
        let caps = reply.caps();
        for (&cap, index) in caps.iter().zip(first..)
        {
            let faulting = index == named && held_at(cap, target.ip);
            if (faulting || held.len() < CORE_THREADS_MAX)
                && let Some(thread) = read_thread(cap)
            {
                if faulting
                {
                    found = true;
                    held.insert(0, thread);
                    if held.len() > CORE_THREADS_MAX
                        && let Some(dropped) = held.pop()
                    {
                        let _ = syscall::cap_delete(dropped.cap);
                    }
                }
                else
                {
                    held.push(thread);
                }
                continue;
            }
            let _ = syscall::cap_delete(cap);
        }
        first = first.saturating_add(caps.len() as u64);
        if caps.is_empty() || first >= count
        {
            return Ok(found);
        }
    }
}

/// Whether the thread `cap` names is held at a fault of the instruction at
/// `ip`.
fn held_at(cap: u64, ip: u64) -> bool
{
    let mut file = [0u8; arch::current::REGS_SIZE];
    held_at_fault(cap, &mut file) && word_at(&file, arch::current::IP_OFFSET) == ip
}

/// The registers and extended state of the held thread `cap`, its register
/// image (`SYS_THREAD_READ_REGS`) split where the general registers end;
/// `None` when it does not read. Extended state that cannot be read whole is
/// left empty, and the core then carries the general registers alone.
fn read_thread(cap: u64) -> Option<Held>
{
    let mut image = Vec::new();
    let mut chunk = [0u8; MAX_THREAD_MEM_COPY];
    let whole = loop
    {
        let Ok(read) = syscall::thread_read_regs(cap, image.len() as u64, &mut chunk)
        else
        {
            break false;
        };
        // `copied` is at most the chunk's length.
        let copied = usize::try_from(read.copied).unwrap_or(0);
        image.extend_from_slice(chunk.get(..copied).unwrap_or_default());
        if copied == 0 || image.len() as u64 >= read.size
        {
            break true;
        }
    };
    let (regs, ext) = image.split_at_checked(arch::current::REGS_SIZE)?;
    Some(Held {
        cap,
        regs: regs.to_vec(),
        ext: if whole { ext.to_vec() } else { Vec::new() },
    })
}

/// The mapped pages of the space `reader` executes in, as runs in address
/// order: of more than a core records, those that hold an address of `first`
/// past the others ([`layout::list`]).
fn list_runs(reader: u64, first: &[u64]) -> Result<Vec<Run>, Outcome>
{
    let mut page = vec![PageRun::default(); usize::try_from(MAX_PAGE_RUNS).unwrap_or(1)];
    layout::list(first, |start, most, out| {
        if expired()
        {
            return Err(Outcome::Cancelled);
        }
        let most = most.min(page.len());
        let into = page.get_mut(..most).unwrap_or_default();
        let Ok((n, resume)) = syscall::thread_list_pages(reader, start, into)
        else
        {
            return Err(Outcome::Failed("the pages were not listed"));
        };
        out.extend(into.iter().take(n).map(|listed| Run {
            va: listed.va,
            pages: listed.pages,
            prot: listed.prot,
        }));
        Ok(resume)
    })
}

/// Write `core` for the process named `name`, filed under `owner`, its
/// loads' bytes written by `write_loads` after the head: make room for it,
/// write it under its `.part` name, and rename it once complete. `numbered` is
/// its sequence number once one is taken: a core written again keeps it, so it is
/// written under the same names, and one whose rename was carried out with the
/// answer lost is found written.
pub fn write_core(
    core: &layout::Core,
    name: &[u8],
    owner: Owner,
    numbered: &mut Option<u64>,
    write_loads: impl FnOnce(&mut File) -> Result<(), Outcome>,
) -> Outcome
{
    let (seq, renamed) = match make_room(core.size, owner, *numbered)
    {
        Ok(Room::Made { next }) => (*numbered.get_or_insert(next), false),
        Ok(Room::Written { seq }) => (seq, true),
        Err(outcome) => return outcome,
    };
    let (core_name, partial_name) = store::names(seq, owner, name);
    if renamed
    {
        return Outcome::Written {
            name: core_name,
            seq,
            bytes: core.size,
        };
    }
    let partial = format!("{CORE_DIR}{partial_name}");
    if expired()
    {
        return Outcome::Cancelled;
    }
    let Ok(mut file) = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&partial)
    else
    {
        return Outcome::Failed("the core file was not created");
    };
    if let Err(outcome) = write_bounded(&mut file, &core.head)
    {
        return outcome;
    }
    if let Err(outcome) = write_loads(&mut file)
    {
        return outcome;
    }
    drop(file);
    if expired()
    {
        return Outcome::Cancelled;
    }
    if fs::rename(&partial, format!("{CORE_DIR}{core_name}")).is_err()
    {
        return Outcome::Failed("the core file was not renamed");
    }
    Outcome::Written {
        name: core_name,
        seq,
        bytes: core.size,
    }
}

/// What [`make_room`] found.
enum Room
{
    /// The core fits; `next` is the next free sequence number.
    Made
    {
        next: u64
    },
    /// The core is there whole: an earlier try renamed it.
    Written
    {
        seq: u64
    },
}

/// Delete the `.part` files earlier dumps left, and an earlier try of this one,
/// and the cores [`store::evict`] chooses, until a core of `size` bytes of
/// `owner` fits [`CORE_DIR_BYTES`]. A core of that size numbered `numbered`,
/// which an earlier try took, is this one.
fn make_room(size: u64, owner: Owner, numbered: Option<u64>) -> Result<Room, Outcome>
{
    if expired()
    {
        return Err(Outcome::Cancelled);
    }
    let Ok(dir) = fs::read_dir(CORE_DIR)
    else
    {
        return Err(Outcome::Failed("the core directory was not read"));
    };
    let mut entries = Vec::new();
    let mut cores = Vec::new();
    for item in dir
    {
        if expired()
        {
            return Err(Outcome::Cancelled);
        }
        let Ok(item) = item
        else
        {
            continue;
        };
        let file = item.file_name();
        let Some(entry) = file.to_str().and_then(store::classify)
        else
        {
            continue;
        };
        entries.push(entry);
        let path = format!("{CORE_DIR}{}", file.to_string_lossy());
        match entry.kind
        {
            Kind::Partial =>
            {
                let _ = fs::remove_file(&path);
            }
            Kind::Core =>
            {
                let bytes = item.metadata().map_or(0, |m| m.len());
                if numbered == Some(entry.seq) && bytes == size
                {
                    return Ok(Room::Written { seq: entry.seq });
                }
                cores.push((
                    store::Held {
                        seq: entry.seq,
                        owner: entry.owner,
                        bytes,
                    },
                    path,
                ));
            }
        }
    }
    let held: Vec<store::Held> = cores.iter().map(|(core, _)| *core).collect();
    let budget = CORE_DIR_BYTES.load(Ordering::Relaxed);
    let evicted = match store::evict(&held, owner, size, budget)
    {
        Ok(evicted) => evicted,
        Err(StoreError::TooLarge) =>
        {
            return Err(Outcome::Failed("the core exceeds the directory budget"));
        }
    };
    for (_, path) in evicted.iter().filter_map(|&index| cores.get(index))
    {
        if expired()
        {
            return Err(Outcome::Cancelled);
        }
        if fs::remove_file(path).is_err()
        {
            return Err(Outcome::Failed("an older core was not deleted"));
        }
    }
    Ok(Room::Made {
        next: store::next_seq(&entries),
    })
}

/// Write the file bytes of each load of `core` to `file`, reading them from
/// `source` one page at a time; a page the kernel refuses to copy, and
/// procmgr cannot make resident under the dump's `bound`, is written as
/// zeros. The bound's pauses are the dump's ([`restore_first`]), and once the
/// dump's deadline has passed no page is asked for: the next write ends the
/// dump.
fn write_loads(
    file: &mut File,
    core: &layout::Core,
    source: &Source,
    bound: &mut ipc::ResidentBound<'_>,
) -> Result<(), Outcome>
{
    let mut buf = vec![0u8; COPY_BYTES];
    for load in core.loads.iter().filter(|l| l.file_bytes > 0)
    {
        let mut va = load.run.va;
        let end = va.saturating_add(load.file_bytes);
        while va < end
        {
            let len = usize::try_from(end.saturating_sub(va))
                .map_or(buf.len(), |left| left.min(buf.len()));
            let Some(part) = buf.get_mut(..len)
            else
            {
                break;
            };
            for (page, at) in part
                .chunks_mut(MAX_THREAD_MEM_COPY)
                .zip((va..).step_by(MAX_THREAD_MEM_COPY))
            {
                // SAFETY: `source.ipc_buf` is the registered IPC buffer page.
                let read = unsafe {
                    ipc::read_mem_resident_bounded(
                        source.authority,
                        source.process,
                        source.reader,
                        at,
                        page,
                        source.ipc_buf,
                        bound,
                    )
                };
                if read.is_err()
                {
                    page.fill(0);
                }
            }
            write_bounded(file, part)?;
            va = va.saturating_add(len as u64);
        }
    }
    Ok(())
}

/// Write all of `bytes` to `file`, under the dump's deadline: a write the
/// deadline ends fails `TimedOut` and ends the dump [`Outcome::Cancelled`],
/// and any other failure ends it too.
pub fn write_bounded(file: &mut File, mut bytes: &[u8]) -> Result<(), Outcome>
{
    while !bytes.is_empty()
    {
        match file.write(bytes)
        {
            Ok(n) if n > 0 => bytes = bytes.get(n..).unwrap_or_default(),
            Err(e) if e.kind() == std::io::ErrorKind::TimedOut =>
            {
                return Err(Outcome::Cancelled);
            }
            _ => return Err(Outcome::Failed("the core file was not written")),
        }
    }
    Ok(())
}
