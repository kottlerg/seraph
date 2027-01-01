// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/crashd/src/live.rs

//! A live core: an ELF core of a process that keeps running, written on a
//! request on crashd's live-core endpoint (`ipc::crashd_labels::LIVE_CORE`)
//! from a procmgr `SNAPSHOT` of the process (services/crashd/docs/operation.md
//! § Live Core; the file is specified in services/crashd/docs/core-format.md).
//!
//! crashd finds the process the request names in procmgr's list, refuses it at
//! once when it declared no core before the request, and otherwise asks
//! procmgr, through its debug authority, for a snapshot charged to the account
//! the requester presents, so the capture's pages are the requester's, not
//! crashd's reserve. procmgr holds the process for the capture alone and
//! records each listed thread's registers as the hold left them; crashd then
//! reads nothing of the process. It attaches the object read-only a window at
//! a time, lays the core out within the per-core budget from the object's
//! layout and thread records, writes it to the core directory as a crash core
//! is written, and releases the object. The whole runs under the dump's bound
//! ([`dump::DUMP_BOUND`]), the release under its own ([`RELEASE_BOUND`]). A core
//! the device phase of a system sleep cut off is written again from the object
//! ([`dump::written`]), and the snapshot is not taken again.

use std::fs::File;
use std::time::{Duration, Instant};

use core_file::layout;
use core_file::notes::{Auxv, Cause, Process, Thread};
use core_file::snapshot::{Snapshot, SnapshotError};
use core_file::store::Owner;
use held_disk::Wait;
use ipc::gate::{Admitted, gate};
use ipc::procmgr_snapshot::{ENTRIES_MAX, ENTRY_BYTES, HEADER_BYTES};
use ipc::{
    IpcMessage, crashd_errors, crashd_labels, memmgr_errors, memmgr_labels, procmgr_errors,
    procmgr_labels, procmgr_snapshot, svcmgr_labels,
};
use syscall_abi::{PAGE_SIZE, SyscallError};

use crate::dump::{self, CORE_BYTES_MAX, CORE_THREADS_MAX, EHDR_BYTES, Outcome};
use crate::{Dump, Slot, arch, deadline_in, delete_caps, expired, word_at};

/// Pages of the object crashd attaches at once to copy a run's bytes: 64,
/// 256 KiB. Its pages count against crashd's budget node's max while
/// attached (services/memmgr/docs/ipc-interface.md § Label 28:
/// `ATTACH_OBJECT`), so it bounds what a live core holds of crashd's
/// budget besides the layout and the thread records.
const WINDOW_PAGES: u64 = 64;

/// Most pages of an object's layout crashd attaches: every region and run a
/// layout holds, and thread records of as many bytes as a core may take. The
/// server behind the requester's account can hand crashd an object it sealed
/// itself, whose layout says how long it is, and attached pages count against
/// crashd's budget node's max. A longer layout is no error: the records past
/// it are those of threads a core has no room for, or that
/// [`CORE_THREADS_MAX`] leaves out.
const LAYOUT_PAGES_MAX: u64 =
    1 + (ENTRIES_MAX * ENTRY_BYTES as u64 + CORE_BYTES_MAX).div_ceil(PAGE_SIZE);
const _: () = assert!(HEADER_BYTES as u64 <= PAGE_SIZE);

/// How long the release of a snapshot object may take: 10 s, as procmgr
/// waits on the same call (services/procmgr/docs/ipc-interface.md § Label 33:
/// `SNAPSHOT`). The object's handle is a cap of the server behind the
/// requester's account, which may never answer, so the wait has a bound of
/// its own past the live core's ([`dump::DUMP_BOUND`]).
pub const RELEASE_BOUND: Duration = Duration::from_secs(10);

/// A live core written.
struct Written
{
    /// The process badge.
    process: u64,
    /// The core's file name, its sequence number, and its bytes.
    file: String,
    seq: u64,
    bytes: u64,
    /// Whether the snapshot holds every page it listed.
    complete: bool,
}

/// Why no live core was written, as the reply and the log line give it.
enum Fail
{
    /// No live process carries the name, or it ended before crashd could
    /// check its declarations after the snapshot.
    NotFound,
    /// The process declared that no core of it is written
    /// (`DECLARE_NO_CORE`).
    NoCore,
    /// procmgr refused the snapshot with this label.
    Refused(u64),
    /// procmgr refused the attach after the capture with this label.
    AttachRefused(u64),
    /// The core was not written, for this reason; a `.part` file may remain.
    NotWritten(&'static str),
    /// The bound passed.
    TimedOut,
}

impl Fail
{
    /// Why a core that ended `outcome` was not written.
    const fn of(outcome: &Outcome) -> Self
    {
        match outcome
        {
            Outcome::Failed(why) => Self::NotWritten(why),
            Outcome::Cancelled => Self::TimedOut,
            Outcome::NotNamed | Outcome::Written { .. } =>
            {
                Self::NotWritten("the core was not named")
            }
        }
    }
}

/// Serve the request `msg` from crashd's live-core endpoint and reply to it:
/// write a live core of the process it names when the request gate admits it
/// (`crashd_labels::TABLE`), its name block and account are well formed, and
/// `dump` allows a core, then log how it ended. The account it carries is
/// deleted before the reply, once procmgr has taken it when it is used. The reply, the
/// turn's last act, is left in `slot` for the loop to send.
pub fn serve(msg: &IpcMessage, authority: u64, ipc_buf: *mut u64, dump: Dump, slot: &mut Slot)
{
    let request = match gate(&crashd_labels::TABLE, msg)
    {
        Ok(request) => request,
        Err(refused) =>
        {
            slot.set(&refused.reply());
            return;
        }
    };
    let reply = match check(&request, dump)
    {
        Err(code) =>
        {
            delete_caps(request.caps());
            IpcMessage::new(code)
        }
        Ok((name, account)) =>
        {
            let ended = write(&name, account, authority, ipc_buf);
            log(&name, &ended);
            match ended
            {
                Ok(core) => IpcMessage::builder(crashd_errors::SUCCESS)
                    .word(0, core.process)
                    .word(1, core.seq)
                    .word(2, core.bytes)
                    .word(
                        3,
                        u64::from(core.complete) * crashd_labels::LIVE_CORE_COMPLETE,
                    )
                    .build(),
                Err(Fail::NotFound) => IpcMessage::new(crashd_errors::NOT_FOUND),
                Err(Fail::NoCore) => IpcMessage::new(crashd_errors::NO_CORE),
                Err(Fail::Refused(label) | Fail::AttachRefused(label)) =>
                {
                    IpcMessage::builder(crashd_errors::SNAPSHOT_REFUSED)
                        .word(0, label)
                        .build()
                }
                Err(Fail::NotWritten(_)) => IpcMessage::new(crashd_errors::NOT_WRITTEN),
                Err(Fail::TimedOut) => IpcMessage::new(crashd_errors::TIMED_OUT),
            }
        }
    };
    slot.set(&reply);
}

/// The name and the account of an admitted request crashd may serve now, or
/// the refusal's label.
fn check(request: &Admitted<'_, crashd_labels::Op>, dump: Dump) -> Result<(Vec<u8>, u64), u64>
{
    let name = svcmgr_labels::unpack_name_block(request.words())
        .as_ref()
        .and_then(|(name, len)| name.get(..*len))
        .ok_or(crashd_errors::INVALID_ARGUMENT)?
        .to_vec();
    // The authority carries GRANT, so its holder can pass any cap: only an
    // endpoint SEND goes on to procmgr, which bounds each call on it.
    let account = request
        .caps()
        .first()
        .copied()
        .filter(|&cap| {
            cap != 0
                && syscall::cap_info(cap, syscall::CAP_INFO_TAG_RIGHTS).is_ok_and(|packed| {
                    packed >> 32 == u64::from(syscall::CAP_TAG_ENDPOINT)
                        && packed & syscall::RIGHTS_EP_SEND != 0
                })
        })
        .ok_or(crashd_errors::INVALID_ARGUMENT)?;
    // A core's buffers and file writes need pages: none while memory is
    // short, as for a crash core.
    let critical = dump == Dump::MemoryShort
        || matches!(
            std::os::seraph::memory_pressure(),
            Some(std::os::seraph::MemoryPressure::Critical)
        );
    if critical
    {
        return Err(crashd_errors::MEMORY_CRITICAL);
    }
    Ok((name, account))
}

/// Log how the live core of the process named `name` ended.
fn log(name: &[u8], ended: &Result<Written, Fail>)
{
    let name = String::from_utf8_lossy(name);
    crate::bounded(|| match ended
    {
        Ok(core) => std::os::seraph::log!(
            notice: "live core of {name} badge={} written /data/machine/crash/{} size={}{}",
            core.process,
            core.file,
            byte_size::ByteSize(core.bytes),
            if core.complete { "" } else { ", incomplete" }
        ),
        Err(Fail::NotFound) =>
        {
            std::os::seraph::log!(warn: "live core of {name} not written: no such process");
        }
        Err(Fail::NoCore) =>
        {
            std::os::seraph::log!(warn: "live core of {name} not written: no core declared");
        }
        Err(Fail::Refused(label)) => std::os::seraph::log!(
            warn: "live core of {name} not written: {}, label={label:#x}",
            refusal(*label)
        ),
        Err(Fail::AttachRefused(label)) => std::os::seraph::log!(
            warn: "live core of {name} not written: {}, label={label:#x}",
            attach_refusal(*label)
        ),
        Err(Fail::NotWritten(why)) =>
        {
            std::os::seraph::log!(warn: "live core of {name} not written: {why}");
        }
        Err(Fail::TimedOut) =>
        {
            std::os::seraph::log!(warn: "live core of {name} not written: timed out");
        }
    });
}

/// Write a live core of the process named `name`, its snapshot charged to
/// `account`, which this takes, under a call deadline of [`dump::DUMP_BOUND`]
/// of its own. A step that fails because the deadline passed ends
/// [`Fail::TimedOut`].
fn write(name: &[u8], account: u64, authority: u64, ipc_buf: *mut u64) -> Result<Written, Fail>
{
    let wait = crate::sleeps::wait(dump::DUMP_BOUND);
    let captured = dump::within(&wait, || match capture(name, account, authority, ipc_buf)
    {
        Err(Fail::NotWritten(_) | Fail::NotFound) if expired() => Err(Fail::TimedOut),
        other => other,
    })?;
    let outcome = write_object(&captured, &wait, ipc_buf);
    let Captured {
        process,
        object,
        layout,
        ..
    } = captured;
    let complete = object.complete;
    drop(layout);
    object.release(ipc_buf);
    match outcome
    {
        Outcome::Written { name, seq, bytes } => Ok(Written {
            process,
            file: name,
            seq,
            bytes,
            complete,
        }),
        Outcome::NotNamed | Outcome::Failed(_) | Outcome::Cancelled => Err(Fail::of(&outcome)),
    }
}

/// A process's snapshot, checked, and what else its core is made from.
struct Captured
{
    /// The process badge.
    process: u64,
    /// The name `LIST_PROCESSES` lists.
    name: Vec<u8>,
    /// The owner the core is filed under.
    owner: Owner,
    object: Object,
    /// The object's layout, and the window that holds it.
    layout: (Snapshot, Window),
    auxv: Option<Auxv>,
}

/// The live core's steps before its file, in order.
fn capture(name: &[u8], account: u64, authority: u64, ipc_buf: *mut u64) -> Result<Captured, Fail>
{
    let (process, listed) = match find_process(name, authority, ipc_buf)
    {
        Ok(found) => found,
        Err(fail) =>
        {
            let _ = syscall::cap_delete(account);
            return Err(fail);
        }
    };
    if let Err(fail) = declared_no_core(process, authority, ipc_buf)
    {
        let _ = syscall::cap_delete(account);
        return Err(fail);
    }
    // The owner the core is filed under, its crash report's origin.
    let reporter = crate::crash_reporter(process, authority, ipc_buf);
    let owner = crate::report_owner(reporter, ipc_buf);
    delete_caps(&[reporter.unwrap_or(0)]);
    let object = snapshot(process, account, authority, ipc_buf)?;
    let checked = read_layout(&object, ipc_buf)
        .map_err(|outcome| Fail::of(&outcome))
        .and_then(|layout| {
            let auxv = vet(process, layout.0.load_bias(), authority, ipc_buf)?;
            Ok((layout, auxv))
        });
    match checked
    {
        Ok((layout, auxv)) => Ok(Captured {
            process,
            name: listed,
            owner,
            object,
            layout,
            auxv,
        }),
        Err(fail) =>
        {
            object.release(ipc_buf);
            Err(fail)
        }
    }
}

/// The badge and the listed name of the first live process, in badge order,
/// that `name` names: the whole name `LIST_PROCESSES` lists, or its last path
/// component, as the `CORE_DUMP` setting names processes
/// ([`core_file::policy::names`]). Each page is asked for with the time left of
/// the deadline as its timeout, and an interrupted call is sent again; a list
/// is a read, which procmgr may serve twice.
fn find_process(name: &[u8], authority: u64, ipc_buf: *mut u64) -> Result<(u64, Vec<u8>), Fail>
{
    let mut cursor = None;
    loop
    {
        let request = IpcMessage::builder(procmgr_labels::LIST_PROCESSES)
            .word(0, u64::from(cursor.is_some()))
            .word(1, cursor.unwrap_or(0))
            .build();
        let reply = loop
        {
            let left = std::os::seraph::call_time_left();
            // SAFETY: ipc_buf is the registered IPC buffer page.
            match unsafe { ipc::ipc_call_within(authority, &request, ipc_buf, left) }
            {
                Err(e) if e == SyscallError::Interrupted as i64 =>
                {}
                Err(e) if e == SyscallError::WouldBlock as i64 => return Err(Fail::TimedOut),
                Ok(r) if r.label == procmgr_errors::SUCCESS => break r,
                _ => return Err(Fail::NotWritten("the process list was not read")),
            }
        };
        let words = reply.words();
        let count = usize::try_from(words.first().copied().unwrap_or(0)).unwrap_or(0);
        let mut listed = [0u8; svcmgr_labels::NAME_MAX];
        for index in 0..count
        {
            let Some((badge, len)) = procmgr_labels::unpack_list_entry(words, index, &mut listed)
            else
            {
                return Err(Fail::NotWritten("the process list does not decode"));
            };
            let listed = listed.get(..len).unwrap_or_default();
            if core_file::policy::names(name, listed)
            {
                return Ok((badge, listed.to_vec()));
            }
            cursor = Some(badge);
        }
        if count < procmgr_labels::LIST_PROCESSES_PAGE
        {
            return Err(Fail::NotFound);
        }
    }
}

/// The first thread index the attach before the snapshot asks for: past every
/// attach list, so procmgr derives no thread cap and the reply carries none
/// (procmgr's `ATTACH_PROCESS`, none past the count).
const NO_THREADS: u64 = u64::MAX;

/// Refuse a live core of `process` before any snapshot when it declared no
/// core before the request: procmgr's `ATTACH_PROCESS`, with no thread asked
/// for and no debugger watch, so it leaves nothing held in procmgr or in
/// crashd. The declaration is one-way, so a flag set now holds for the whole
/// request. Every other answer of the attach leaves the reply to the
/// snapshot, whose refusal procmgr gives as it would have given it without
/// this attach: a process that ended, or that declared itself undebuggable,
/// is refused there.
///
/// # Errors
/// [`Fail::NoCore`] when the process declared no core; [`Fail::TimedOut`]
/// when the bound passed first.
fn declared_no_core(process: u64, authority: u64, ipc_buf: *mut u64) -> Result<(), Fail>
{
    match crate::attach(process, NO_THREADS, authority, ipc_buf)
    {
        Ok(reply) =>
        {
            delete_caps(reply.caps());
            if reply.word(procmgr_labels::ATTACH_WORD_FLAGS) & procmgr_labels::ATTACH_FLAG_NO_CORE
                != 0
            {
                return Err(Fail::NoCore);
            }
            Ok(())
        }
        Err(crate::AttachFailed::Expired) => Err(Fail::TimedOut),
        Err(crate::AttachFailed::Refused(_)) => Ok(()),
    }
}

/// The object a `SNAPSHOT` returned: its handle and its pages.
struct Object
{
    handle: u64,
    pages: u64,
    /// Whether no run of its layout is absent.
    complete: bool,
}

impl Object
{
    /// Drop the object (`OBJECT_RELEASE`) and delete its handle, so its
    /// pages go back to the account once no window attaches them. A server
    /// that does not answer within [`RELEASE_BOUND`] keeps the pages charged
    /// to the account, which is its own.
    fn release(self, ipc_buf: *mut u64)
    {
        // The release is not bounded by the dump's deadline, as a window's
        // detach is not: the handle is crashd's only one, so a request past
        // its bound still returns the capture's pages to the account. An
        // interrupted call is sent again, within the release's own bound; a
        // second release of a released object is refused, and changes nothing.
        let msg = IpcMessage::new(memmgr_labels::OBJECT_RELEASE);
        let deadline = deadline_in(RELEASE_BOUND);
        loop
        {
            let left = deadline.saturating_duration_since(Instant::now());
            // SAFETY: ipc_buf is the registered IPC buffer page.
            match unsafe { ipc::ipc_call_within(self.handle, &msg, ipc_buf, Some(left)) }
            {
                Err(e) if e == SyscallError::Interrupted as i64 =>
                {}
                Ok(reply) =>
                {
                    // memmgr's reply carries no cap; another server's may.
                    delete_caps(reply.caps());
                    break;
                }
                Err(_) => break,
            }
        }
        let _ = syscall::cap_delete(self.handle);
    }
}

/// Ask procmgr for a snapshot of `process` on `account`, which the call
/// takes.
fn snapshot(process: u64, account: u64, authority: u64, ipc_buf: *mut u64) -> Result<Object, Fail>
{
    let mut msg = IpcMessage::builder(procmgr_labels::SNAPSHOT)
        .word(0, process)
        .cap(account)
        .build();
    // A snapshot is not asked for twice: a call that failed may have been
    // served, and its object would be charged to the account until the
    // requester exits. A `BUSY` refusal served nothing and carried the
    // account back, and is sent again until the dump's deadline
    // (ipc::procmgr_busy).
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let reply = unsafe {
        ipc::procmgr_busy::call(
            authority,
            &mut msg,
            ipc_buf,
            std::os::seraph::call_time_left,
        )
    };
    // The account the last attempt sent, or the last refusal carried back:
    // stale once procmgr received it, crashd's own otherwise.
    for &cap in msg.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
    let reply = match reply
    {
        Ok(reply) => reply,
        Err(e) if e == SyscallError::WouldBlock as i64 => return Err(Fail::TimedOut),
        Err(_) => return Err(Fail::NotWritten("the snapshot call failed")),
    };
    match (reply.label, reply.caps())
    {
        (procmgr_errors::SUCCESS, &[handle]) => Ok(Object {
            handle,
            pages: reply.word(0),
            complete: reply.word(1) & procmgr_snapshot::SNAPSHOT_COMPLETE != 0,
        }),
        (procmgr_errors::SUCCESS, caps) =>
        {
            delete_caps(caps);
            Err(Fail::NotWritten("the snapshot reply carried no object"))
        }
        (procmgr_errors::INVALID_BADGE, caps) =>
        {
            delete_caps(caps);
            Err(Fail::NotFound)
        }
        (code, caps) =>
        {
            delete_caps(caps);
            Err(Fail::Refused(code))
        }
    }
}

/// Why procmgr refused a snapshot, for the log line.
fn refusal(code: u64) -> &'static str
{
    match code
    {
        procmgr_errors::NOT_ATTACHABLE => "undebuggable",
        procmgr_errors::SPACE_HELD => "held by another capture",
        procmgr_errors::LIMIT => "snapshot over the account's max or a layout's most entries",
        procmgr_errors::OUT_OF_MEMORY => "snapshot not funded",
        _ => "snapshot refused",
    }
}

/// Why procmgr refused the attach after the capture, for the log line.
fn attach_refusal(code: u64) -> &'static str
{
    match code
    {
        procmgr_errors::NOT_ATTACHABLE => "undebuggable since the capture",
        procmgr_errors::OUT_OF_MEMORY => "attach failed",
        _ => "attach refused",
    }
}

/// Lay out the core of `captured`, and write it within `wait`.
fn write_object(captured: &Captured, wait: &Wait<'_>, ipc_buf: *mut u64) -> Outcome
{
    let (snap, window) = &captured.layout;
    let records = match snap.threads(window.bytes(), CORE_THREADS_MAX)
    {
        Ok(records) => records,
        Err(error) => return not_read(error, "the snapshot's thread records do not decode"),
    };
    let threads: Vec<Thread<'_>> = records
        .iter()
        .map(|r| Thread {
            // The list index, 0 for the main thread, made nonzero.
            tid: u32::try_from(r.index.saturating_add(1)).unwrap_or(u32::MAX),
            regs: r.regs,
            ext: r.ext,
        })
        .collect();
    // The main thread's instruction first, then each thread's stack: the
    // layout keeps the runs holding them first.
    let first: Vec<u64> = threads
        .first()
        .map(|t| word_at(t.regs, arch::current::IP_OFFSET))
        .into_iter()
        .chain(
            threads
                .iter()
                .map(|t| word_at(t.regs, arch::current::SP_OFFSET)),
        )
        .collect();
    let process = Process {
        pid: u32::try_from(captured.process & u64::from(u32::MAX)).unwrap_or(0),
        name: &captured.name,
        cause: Cause::Live,
        auxv: captured.auxv,
    };
    let core = match dump::lay_out(&process, &threads, snap.runs(), &first)
    {
        Ok(core) => core,
        Err(outcome) => return outcome,
    };
    let mut seq = None;
    dump::written(wait, || {
        dump::write_core(&core, &captured.name, captured.owner, &mut seq, |file| {
            write_loads(file, &core, &captured.object, snap, ipc_buf)
        })
    })
}

/// The outcome of a snapshot whose layout `core_file` refused with `error`,
/// `malformed` for one that is not laid out as its header says.
fn not_read(error: SnapshotError, malformed: &'static str) -> Outcome
{
    Outcome::Failed(match error
    {
        SnapshotError::TooLarge => "the snapshot's layout exceeds the core budget",
        SnapshotError::Memory => "no memory for the snapshot's layout",
        SnapshotError::Header
        | SnapshotError::Truncated
        | SnapshotError::Run(_)
        | SnapshotError::Thread(_) => malformed,
    })
}

/// The object's layout, checked, and the window that holds it: its first
/// page, for the header, then its layout pages, at most [`LAYOUT_PAGES_MAX`].
fn read_layout(object: &Object, ipc_buf: *mut u64) -> Result<(Snapshot, Window), Outcome>
{
    let pages = {
        let head = Window::attach(object, 0, 1, ipc_buf)?;
        ipc::procmgr_snapshot::Header::decode(head.bytes())
            .ok_or(Outcome::Failed("the snapshot's layout does not decode"))?
            .layout_pages
    };
    let layout = Window::attach(object, 0, pages.min(LAYOUT_PAGES_MAX), ipc_buf)?;
    let snap = Snapshot::decode(
        layout.bytes(),
        object.pages,
        layout::loads_within(CORE_BYTES_MAX),
    )
    .map_err(|e| not_read(e, "the snapshot's layout does not decode"))?;
    Ok((snap, layout))
}

/// Check, after the capture, that the process `process` allows a core, and
/// read its image's placement for `NT_AUXV` from the ELF header at the load
/// bias `bias` (procmgr's `ATTACH_PROCESS`, then
/// `ipc::read_mem_resident_bounded` through its main thread, as for a crash
/// core: the header lies on the image's shared pages, which the snapshot
/// names but does not hold, and which no process writes without taking a page
/// of its own). A declaration the process made before the capture's hold is
/// always seen here, one made since [`declared_no_core`] read its flags among
/// them. The caps the attach returns are deleted.
///
/// # Errors
/// [`Fail::NoCore`] when the process declared no core; [`Fail::NotFound`]
/// when it ended before the attach, its declarations then unknown;
/// [`Fail::AttachRefused`] with procmgr's label when procmgr refused the attach
/// otherwise (`NOT_ATTACHABLE` for a process that declared itself
/// undebuggable since the capture); [`Fail::NotWritten`] when the call
/// failed; [`Fail::TimedOut`] when the bound passed first.
fn vet(process: u64, bias: u64, authority: u64, ipc_buf: *mut u64) -> Result<Option<Auxv>, Fail>
{
    let reply = match crate::attach(process, 0, authority, ipc_buf)
    {
        Ok(reply) => reply,
        Err(crate::AttachFailed::Expired) => return Err(Fail::TimedOut),
        Err(crate::AttachFailed::Refused(Some(procmgr_errors::INVALID_BADGE))) =>
        {
            return Err(Fail::NotFound);
        }
        Err(crate::AttachFailed::Refused(Some(label))) => return Err(Fail::AttachRefused(label)),
        Err(crate::AttachFailed::Refused(None)) =>
        {
            return Err(Fail::NotWritten("the process's declarations were not read"));
        }
    };
    let no_core =
        reply.word(procmgr_labels::ATTACH_WORD_FLAGS) & procmgr_labels::ATTACH_FLAG_NO_CORE != 0;
    let auxv = match reply.caps().first()
    {
        Some(&reader) if !no_core =>
        {
            let mut header = [0u8; EHDR_BYTES];
            let mut bound = ipc::ResidentBound::new(&std::os::seraph::call_time_left);
            // SAFETY: ipc_buf is the registered IPC buffer page.
            unsafe {
                ipc::read_mem_resident_bounded(
                    authority,
                    process,
                    reader,
                    bias,
                    &mut header,
                    ipc_buf,
                    &mut bound,
                )
            }
            .ok()
            .and_then(|()| Auxv::from_header(&header, bias))
        }
        _ => None,
    };
    delete_caps(reply.caps());
    if no_core
    {
        return Err(Fail::NoCore);
    }
    Ok(auxv)
}

/// Write the file bytes of each load of `core` to `file`, from the object
/// pages the snapshot holds them in, a window at a time. The core was laid out
/// from the snapshot's runs, so a load's index is its run's there.
fn write_loads(
    file: &mut File,
    core: &layout::Core,
    object: &Object,
    snap: &Snapshot,
    ipc_buf: *mut u64,
) -> Result<(), Outcome>
{
    for load in core.loads.iter().filter(|l| l.file_bytes > 0)
    {
        let Some(base) = snap.object_page(load.index)
        else
        {
            return Err(Outcome::Failed("a kept run has no bytes in the snapshot"));
        };
        let pages = load.file_bytes / PAGE_SIZE;
        let mut done = 0u64;
        while done < pages
        {
            if expired()
            {
                return Err(Outcome::Cancelled);
            }
            let count = pages.saturating_sub(done).min(WINDOW_PAGES);
            let window = Window::attach(object, base.saturating_add(done), count, ipc_buf)?;
            dump::write_bounded(file, window.bytes())?;
            done = done.saturating_add(count);
        }
    }
    Ok(())
}

/// Pages of the object attached read-only in crashd's space, detached when
/// the value drops.
struct Window
{
    range: Option<std::os::seraph::ReservedRange>,
    pages: u64,
    ipc_buf: *mut u64,
}

impl Window
{
    /// Attach `pages` pages of `object` from object page `first` (none for
    /// `pages` 0), shared and read-only.
    fn attach(object: &Object, first: u64, pages: u64, ipc_buf: *mut u64) -> Result<Self, Outcome>
    {
        let mut window = Self {
            range: None,
            pages: 0,
            ipc_buf,
        };
        if pages == 0
        {
            return Ok(window);
        }
        let range = std::os::seraph::reserve_pages(pages)
            .map_err(|_| Outcome::Failed("no address range for the snapshot"))?;
        let len = pages.saturating_mul(PAGE_SIZE);
        let Ok(handle) = syscall::cap_copy(
            object.handle,
            std::os::seraph::startup_info().self_cspace,
            syscall::RIGHTS_EP_SEND,
        )
        else
        {
            std::os::seraph::unreserve_pages(range);
            return Err(Outcome::Failed("the object handle was not copied"));
        };
        let msg = IpcMessage::builder(memmgr_labels::ATTACH_OBJECT)
            .word(0, range.va_start())
            .word(1, len)
            .word(2, syscall_abi::MAP_READ)
            .word(3, first)
            .word(4, 0)
            .cap(handle)
            .build();
        let memmgr = std::os::seraph::startup_info().memmgr_endpoint;
        // SAFETY: ipc_buf is the registered IPC buffer page.
        let reply = unsafe {
            ipc::ipc_call_within(memmgr, &msg, ipc_buf, std::os::seraph::call_time_left())
        };
        match reply
        {
            Ok(r) if r.label == memmgr_errors::SUCCESS =>
            {
                window.range = Some(range);
                window.pages = pages;
                Ok(window)
            }
            other =>
            {
                // memmgr took the handle copy, or the call never sent it.
                let _ = syscall::cap_delete(handle);
                std::os::seraph::unreserve_pages(range);
                Err(match other
                {
                    Err(e) if e == syscall_abi::SyscallError::WouldBlock as i64 =>
                    {
                        Outcome::Cancelled
                    }
                    _ => Outcome::Failed("the snapshot was not attached"),
                })
            }
        }
    }

    /// The window's bytes.
    fn bytes(&self) -> &[u8]
    {
        let Some(range) = self.range.as_ref()
        else
        {
            return &[];
        };
        let len = usize::try_from(self.pages.saturating_mul(PAGE_SIZE)).unwrap_or(0);
        // SAFETY: the range's `pages` pages are attached read-only to the
        // object, which is immutable and lives while attached; they stay
        // attached while `self` lives, and the slice borrows it.
        unsafe { core::slice::from_raw_parts(range.va_start() as *const u8, len) }
    }
}

impl Drop for Window
{
    fn drop(&mut self)
    {
        let Some(range) = self.range.take()
        else
        {
            return;
        };
        let msg = IpcMessage::builder(memmgr_labels::UNREGISTER_REGION)
            .word(0, range.va_start())
            .word(1, self.pages.saturating_mul(PAGE_SIZE))
            .build();
        let memmgr = std::os::seraph::startup_info().memmgr_endpoint;
        // The detach is not bounded by the dump's deadline: a range left
        // attached would hold the object, and crashd's budget, for good.
        // memmgr detaches at most a bounded span a call and replies the
        // length left, so the call is made again until that is 0
        // (services/memmgr/docs/ipc-interface.md § Label 9).
        let detached = loop
        {
            // SAFETY: ipc_buf is the registered IPC buffer page.
            match unsafe { ipc::ipc_call(memmgr, &msg, self.ipc_buf) }
            {
                Ok(r) if r.label == memmgr_errors::SUCCESS && r.word(0) != 0 =>
                {}
                Ok(r) => break r.label == memmgr_errors::SUCCESS,
                Err(_) => break false,
            }
        };
        // A range memmgr did not detach stays reserved, so no later
        // reservation lands on an attached page.
        if detached
        {
            std::os::seraph::unreserve_pages(range);
        }
    }
}
