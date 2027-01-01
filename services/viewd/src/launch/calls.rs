// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/src/launch/calls.rs

//! The calls a launch makes: procmgr's record of the child's app
//! (`QUERY_IDENTITY`), the app's manifest under its recorded seal
//! (`READ_APP_FILE`), the install of the child's view (`INSTALL_VIEW`), its
//! job badge and named capabilities among it, and the observer of its end
//! (`OBSERVE`). The kernel confirms that the handle the launcher passed is
//! procmgr's before any call on it, as it confirms that the view installer
//! sessiond handed over is ([`check_adoption`]), and every round names the child by a
//! handle of the view service's own ([`Child`]). A call on either is bounded
//! by `bound::CALL_TIMEOUT_MS` (`bound::call_left`). Under the call deadline of
//! an `ADOPT_LEADER`'s answer every call of these is bounded by what remains
//! of it as well.

use ipc::{IpcMessage, procmgr_errors, procmgr_labels, viewd_errors};
use objsig::app::store;
use std::os::seraph::{root_dir_cap, startup_info};

use crate::bound::{self, Bound, CALL_TIMEOUT_MS};
use crate::resolve::DIRECTORY_RIGHTS;
use crate::walk;

/// What procmgr recorded of the app a process was created from.
pub(super) struct Identity
{
    /// The pin of the root its seal chains to.
    pub(super) pin: [u8; 64],
    /// The seal hash procmgr verified.
    pub(super) seal_hash: [u8; 64],
    /// The app's identifier.
    pub(super) identifier: Vec<u8>,
    /// The entry's name.
    pub(super) entry: Vec<u8>,
    /// The record's flags (`procmgr_labels::IDENTITY_FLAGS`).
    pub(super) flags: u64,
}

/// Check that `installer` and `query`, the capabilities of an
/// `ADOPT_LEADER`, are both on procmgr's endpoint, before a call on either:
/// the kernel compares `installer`, which procmgr mints with the right to be
/// a key (`RIGHTS_EP_IDENTIFY`), with the procmgr capability procmgr itself
/// gave the view service at its creation, then `query` with `installer`. The
/// record `query` is asked for is then procmgr's, and every later check
/// against the installer ([`Child::of`]) one against procmgr.
///
/// # Errors
///
/// `NOT_ADMITTED` for a capability on another endpoint, and for an
/// `installer` that is no key, logged.
pub(super) fn check_adoption(installer: u64, query: u64) -> Result<(), u64>
{
    if [startup_info().procmgr_endpoint, query]
        .into_iter()
        .all(|cap| syscall::endpoint_identify(installer, cap) == Ok(true))
    {
        return Ok(());
    }
    std::os::seraph::log!(
        warn: "adopt: the installer or the leader's handle is not procmgr's"
    );
    Err(viewd_errors::NOT_ADMITTED)
}

/// Delete each of `caps`, a reply's, which no caller keeps.
fn delete_all(caps: &[u64])
{
    for &cap in caps
    {
        let _ = syscall::cap_delete(cap);
    }
}

/// The handle a launch's rounds and its observer name the child by: a
/// job-control handle carrying `JOB_RIGHT_OBSERVE` alone, which procmgr made
/// for the view service (`NARROW`), so nothing the launcher revokes reaches
/// it and an install once open can always be ended. Dropping it deletes it.
pub(super) struct Child
{
    handle: u64,
}

impl Drop for Child
{
    fn drop(&mut self)
    {
        let _ = syscall::cap_delete(self.handle);
    }
}

impl Child
{
    /// The handle of the child `launcher` names. The kernel confirms first
    /// that `launcher` reaches the endpoint of `installer`, procmgr's
    /// (`SYS_ENDPOINT_IDENTIFY`), so this call and every later one on
    /// `launcher` waits on procmgr, never on a server the caller chose.
    ///
    /// # Errors
    ///
    /// `NOT_ADMITTED` for a cap on another endpoint and for a `NARROW` that
    /// fails or is refused, as on a handle without Send,
    /// `LAUNCHER_RIGHT_NARROW` or `LAUNCHER_RIGHT_OBSERVE`, or one naming
    /// neither a live process nor a live job, logged; `OUT_OF_MEMORY` when
    /// procmgr cannot make the handle.
    fn of(installer: u64, launcher: u64, ipc_buf: *mut u64) -> Result<Self, u64>
    {
        if syscall::endpoint_identify(installer, launcher) != Ok(true)
        {
            std::os::seraph::log!(warn: "launch: the launcher is no handle of procmgr's");
            return Err(viewd_errors::NOT_ADMITTED);
        }
        let request = procmgr_labels::NarrowRequest {
            kind: procmgr_labels::JOB_CONTROL_HANDLE,
            rights: procmgr_labels::JOB_RIGHT_OBSERVE,
        };
        let msg = IpcMessage::builder(procmgr_labels::NARROW)
            .words(0, &request.words())
            .build();
        // SAFETY: `ipc_buf` is this thread's registered IPC buffer.
        let reply =
            unsafe { ipc::ipc_call_within(launcher, &msg, ipc_buf, Some(bound::call_left())) }
                .map_err(|_| viewd_errors::NOT_ADMITTED)?;
        match (reply.label, reply.caps())
        {
            (procmgr_errors::SUCCESS, &[handle]) => Ok(Self { handle }),
            (code, caps) =>
            {
                delete_all(caps);
                std::os::seraph::log!(warn: "launch: procmgr did not narrow the launcher, code {code:#x}");
                Err(
                    if code == procmgr_errors::OUT_OF_MEMORY
                    {
                        viewd_errors::OUT_OF_MEMORY
                    }
                    else
                    {
                        viewd_errors::NOT_ADMITTED
                    },
                )
            }
        }
    }

    /// End the install open on the child, its staged caps with it. The
    /// handle itself moves, so no copy that cannot be made leaves the
    /// install open.
    fn abort(self, installer: u64, ipc_buf: *mut u64)
    {
        // The call deletes the handle.
        let handle = core::mem::ManuallyDrop::new(self).handle;
        let msg = procmgr_labels::install_step(handle, procmgr_labels::INSTALL_ABORT);
        let _ = call_moving(installer, &msg, ipc_buf);
    }
}

/// The child `launcher` names, once procmgr confirms on `installer` that it
/// is one its `CREATE_FROM_APP` or `CREATE_UNSEALED` made in the
/// installer's tree and has not started: an `INSTALL_VIEW` open that stages
/// nothing, then its abort, both on the view service's own handle
/// ([`Child`]).
///
/// # Errors
///
/// Those of [`Child::of`]; `NOT_ADMITTED` when procmgr refuses the open,
/// its code logged, as for a child that has started, that no app's entry
/// made, or whose view an install holds or committed; `INSTALL_REFUSED`
/// when it refuses the abort; `OUT_OF_MEMORY` when a copy of the handle
/// cannot be made; `IO_ERROR` when a call fails, after the install it may
/// have opened is aborted.
pub(super) fn check_child(installer: u64, launcher: u64, ipc_buf: *mut u64) -> Result<Child, u64>
{
    let child = Child::of(installer, launcher, ipc_buf)?;
    let opener = copy(child.handle)?;
    let msg = procmgr_labels::install_open(opener, None, None, None);
    match call_moving(installer, &msg, ipc_buf)
    {
        Ok(()) =>
        {}
        Err(Failure::Refused(code)) =>
        {
            std::os::seraph::log!(warn: "launch: procmgr refused the launcher, code {code:#x}");
            return Err(viewd_errors::NOT_ADMITTED);
        }
        Err(Failure::Failed) =>
        {
            child.abort(installer, ipc_buf);
            return Err(viewd_errors::IO_ERROR);
        }
    }
    let Ok(closer) = copy(child.handle)
    else
    {
        child.abort(installer, ipc_buf);
        return Err(viewd_errors::OUT_OF_MEMORY);
    };
    let msg = procmgr_labels::install_step(closer, procmgr_labels::INSTALL_ABORT);
    match call_moving(installer, &msg, ipc_buf)
    {
        Ok(()) => Ok(child),
        Err(failure) =>
        {
            child.abort(installer, ipc_buf);
            Err(refused("the check's abort", failure))
        }
    }
}

/// `QUERY_IDENTITY` of the record `of` (`procmgr_labels::IDENTITY_OF_APP`
/// or `IDENTITY_OF_INTERPRETER`) on the handle `handle`: the record, or
/// `None` when the process has none.
///
/// # Errors
///
/// `NOT_ADMITTED` when the call fails or is refused, as on a handle that
/// names no live process; `IO_ERROR` for a reply that does not decode.
pub(super) fn identity(handle: u64, of: u64, ipc_buf: *mut u64) -> Result<Option<Identity>, u64>
{
    let msg = IpcMessage::builder(procmgr_labels::QUERY_IDENTITY)
        .word(0, of)
        .build();
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer.
    let reply = unsafe { ipc::ipc_call_within(handle, &msg, ipc_buf, Some(bound::call_left())) }
        .map_err(|_| viewd_errors::NOT_ADMITTED)?;
    delete_all(reply.caps());
    if reply.label != procmgr_errors::SUCCESS
    {
        return Err(viewd_errors::NOT_ADMITTED);
    }
    match procmgr_labels::IdentityAnswer::decode(&reply).ok_or(viewd_errors::IO_ERROR)?
    {
        procmgr_labels::IdentityAnswer::Unrecorded => Ok(None),
        procmgr_labels::IdentityAnswer::Recorded(record) => Ok(Some(Identity {
            pin: record.pin,
            seal_hash: record.seal_hash,
            identifier: record.identifier.to_vec(),
            entry: record.entry.to_vec(),
            flags: record.flags,
        })),
    }
}

/// Where a manifest read stands among the view service's requests to
/// procmgr, which serves them one at a time (`crate::PROCMGR_ORDER`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Order
{
    /// The main thread's: the jobs threads' reads are held back while it
    /// waits.
    First,
    /// A jobs thread's: held back while any other request waits.
    Yields,
}

/// The manifest of the app whose store directory is `directory`, read by
/// procmgr under the seal `identity` records (`READ_APP_FILE`), so
/// its bytes are those the verified seal commits.
///
/// # Errors
///
/// `MANIFEST_REFUSED` when procmgr refuses the read, its code logged, or
/// the manifest is longer than `app_manifest::MANIFEST_MAX`; `IO_ERROR`
/// when the directory is not reached, a call fails, or the run does not
/// map. A `BUSY` refusal is sent again for `viewd_apps::PROCMGR_BUSY_WAIT_MS`
/// at most, or to the thread's call deadline when it comes first, and one
/// still standing then is refused `MANIFEST_REFUSED`, logged as `BUSY`. The
/// requests that wait out a sleep's device phase keep procmgr's places taken,
/// so a refusal a phase overlapped is waited for again after it.
/// A read of `order` [`Order::Yields`] is held back while any other of
/// the view service's requests to procmgr waits; one of [`Order::First`]
/// holds those back for its whole wait.
pub(super) fn read_manifest(
    directory: &[u8],
    identity: &Identity,
    order: Order,
    ipc_buf: *mut u64,
) -> Result<Vec<u8>, u64>
{
    let bound = Bound::start(CALL_TIMEOUT_MS);
    loop
    {
        if let Some(read) = manifest_read(directory, identity, order, ipc_buf)
        {
            return read;
        }
        if !bound.goes_on()
        {
            std::os::seraph::log!(
                warn: "launch: the manifest's read was refused BUSY for {} ms or to the call deadline",
                viewd_apps::PROCMGR_BUSY_WAIT_MS
            );
            return Err(viewd_errors::MANIFEST_REFUSED);
        }
    }
}

/// [`read_manifest`]'s read, once; `None` when procmgr still refused it `BUSY`
/// at the end of its wait.
fn manifest_read(
    directory: &[u8],
    identity: &Identity,
    order: Order,
    ipc_buf: *mut u64,
) -> Option<Result<Vec<u8>, u64>>
{
    let bound = Bound::start(CALL_TIMEOUT_MS);
    let Ok(cap) = walk::directory(&bound, root_dir_cap(), directory, DIRECTORY_RIGHTS, ipc_buf)
    else
    {
        return Some(Err(viewd_errors::IO_ERROR));
    };
    let request = procmgr_labels::ReadAppFileRequest {
        pin: identity.pin,
        seal_hash: identity.seal_hash,
        path: store::MANIFEST.as_bytes(),
    };
    let mut words = [0u64; procmgr_labels::READ_APP_FILE_MAX_WORDS];
    let Some(count) = request.encode(&mut words)
    else
    {
        let _ = syscall::cap_delete(cap);
        return Some(Err(viewd_errors::IO_ERROR));
    };
    let mut msg = IpcMessage::builder(procmgr_labels::READ_APP_FILE)
        .words(0, words.get(..count).unwrap_or_default())
        .cap(cap)
        .build();
    // procmgr bounds the read itself (`APP_REQUEST_DEADLINE_MS`), and refuses
    // it `BUSY` while the view service's process tree has no free place
    // among the requests that wait on a sender's server: the request is then
    // sent again after `ipc::procmgr_busy`'s pause, for
    // `viewd_apps::PROCMGR_BUSY_WAIT_MS` at most, or to the thread's call
    // deadline when one is set and comes first (`viewd_apps::wait_admitted`).
    // Each attempt is bounded by the call deadline alone, as read for it by
    // `wait_admitted`.
    let procmgr = startup_info().procmgr_endpoint;
    let yields = order == Order::Yields;
    let order = &crate::PROCMGR_ORDER;
    let first = (!yields).then(|| order.first());
    let start = std::time::Instant::now();
    let reply = viewd_apps::wait_admitted(
        &mut msg,
        // SAFETY: `ipc_buf` is this thread's registered IPC buffer.
        |msg, until| unsafe { ipc::ipc_call_within(procmgr, msg, ipc_buf, until) },
        || yields && order.holds_back(),
        |ms| {
            let _ = syscall::thread_sleep(ms);
        },
        delete_all,
        || start.elapsed(),
        std::os::seraph::call_time_left,
    );
    // The directory cap is gone whatever the outcome: the request's cap is
    // the one the last attempt sent, or the one the last refusal carried
    // back; one the call moved has a stale handle, whose delete fails, and
    // one a failed call left here is freed (docs/ipc-design.md § Message
    // Format).
    drop(first);
    delete_all(msg.caps());
    let reply = match reply
    {
        Ok(reply) => reply,
        Err(viewd_apps::Unadmitted::Busy) => return None,
        Err(viewd_apps::Unadmitted::Failed(_)) => return Some(Err(viewd_errors::IO_ERROR)),
    };
    let answer = procmgr_labels::ReadVerifiedReply::decode(reply.words());
    let (procmgr_errors::SUCCESS, Some(answer), &[run]) = (reply.label, answer, reply.caps())
    else
    {
        delete_all(reply.caps());
        std::os::seraph::log!(warn: "launch: the manifest's read was refused, code {:#x}", reply.label);
        return Some(Err(viewd_errors::MANIFEST_REFUSED));
    };
    let (body, unmapped) = copy_run(run, &answer);
    let _ = syscall::cap_delete(run);
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer; the run's
    // cap is deleted above and, `unmapped` read first, nothing of it is
    // mapped.
    let released = unmapped
        && unsafe {
            fs_session::charged::release_regions(
                startup_info().memmgr_endpoint,
                &[answer.region],
                ipc_buf,
            )
        };
    if !released
    {
        std::os::seraph::log!(warn: "launch: a manifest's run was not given back");
    }
    Some(body)
}

/// The bytes of the run `run` a `READ_APP_FILE` reply `answer` describes,
/// copied out of a read-only mapping of it, and whether nothing of the run is
/// mapped any more, so that it may be given back.
fn copy_run(run: u64, answer: &procmgr_labels::ReadVerifiedReply) -> (Result<Vec<u8>, u64>, bool)
{
    let len = match usize::try_from(answer.body_len)
    {
        Ok(len) if len <= app_manifest::MANIFEST_MAX => len,
        _ => return (Err(viewd_errors::MANIFEST_REFUSED), true),
    };
    let aspace = startup_info().self_aspace;
    let pages = answer.pages;
    let Ok(range) = std::os::seraph::reserve_pages(pages)
    else
    {
        return (Err(viewd_errors::IO_ERROR), true);
    };
    let va = range.va_start();
    // SAFETY: `range` is a fresh reservation owned here, VA no Rust object
    // occupies.
    let mapped =
        unsafe { std::os::seraph::mem_map_funded(run, aspace, va, 0, pages, syscall::MAP_READ) };
    let body = mapped.map_err(|_| viewd_errors::IO_ERROR).map(|()| {
        // SAFETY: the run is mapped read-only at `va` for `pages` pages,
        // which hold `body_len` bytes (procmgr's reply, and the mapping's
        // success), and nothing writes it while the slice lives.
        unsafe { core::slice::from_raw_parts(va as *const u8, len) }.to_vec()
    });
    // A refused map can leave the pages before the failing one mapped, so the
    // whole span is unmapped in either case, and stays reserved when that
    // fails, so that no later reservation lands on a mapped page.
    // SAFETY: the span is the reservation above; no reference into it outlives
    // the copy.
    let unmapped = unsafe { syscall::mem_unmap(aspace, va, pages) }.is_ok();
    if unmapped
    {
        std::os::seraph::unreserve_pages(range);
    }
    (body, unmapped)
}

/// A copy of the handle or node cap `cap` for one request, which the request
/// moves.
fn copy(cap: u64) -> Result<u64, u64>
{
    syscall::cap_derive(cap, syscall::RIGHTS_EP_SEND).map_err(|_| viewd_errors::OUT_OF_MEMORY)
}

/// Why a call to procmgr did not succeed: procmgr's codes and the view
/// service's share their values, so the two are kept apart.
#[derive(Clone, Copy)]
enum Failure
{
    /// procmgr refused it with this `procmgr_errors` code.
    Refused(u64),
    /// The call itself failed.
    Failed,
}

/// Call `ep` with `msg`, whose caps the call moves: those a failed call
/// left here are deleted, as are those of the reply.
fn call_moving(ep: u64, msg: &IpcMessage, ipc_buf: *mut u64) -> Result<(), Failure>
{
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer.
    let reply = unsafe { ipc::ipc_call_within(ep, msg, ipc_buf, Some(bound::call_left())) };
    delete_all(msg.caps());
    let reply = reply.map_err(|_| Failure::Failed)?;
    delete_all(reply.caps());
    match reply.label
    {
        procmgr_errors::SUCCESS => Ok(()),
        code => Err(Failure::Refused(code)),
    }
}

/// What an install stages for the child: its root, a node cap on the launch
/// view's root, its working directory when the launch names one, its bundle, the root of its own app tree, and its job badge,
/// each moved by the install.
#[derive(Clone, Copy)]
pub(super) struct Staged
{
    /// The launch view's root.
    pub(super) root: u64,
    /// The working directory, when the launch names one.
    pub(super) cwd: Option<u64>,
    /// The app's bundle.
    pub(super) bundle: u64,
    /// The job badge, granted as `viewd_labels::JOB_NAME`.
    pub(super) job: u64,
}

/// Why an install failed: the code a launch answers, and whether the
/// observer of the child's end was, or may have been, bound before it, so
/// procmgr posts the child's end.
#[derive(Clone, Copy)]
pub(super) struct Failed
{
    /// The code the launch answers.
    pub(super) code: u64,
    /// Whether the observer was bound, or may have been.
    pub(super) observed: bool,
}

/// Install the view `staged` of `child` on `installer` (`INSTALL_VIEW`),
/// with a copy of each of `granted`, the named capabilities granted, each
/// name with the view's original, in the child's granted table
/// ([`grant_named`]), binding the observer `correlator` on the event queue
/// `queue` before the commit, so no install is committed whose end goes
/// unposted. Every cap of `staged` is gone afterwards, and every copy made of
/// `granted`.
///
/// # Errors
///
/// `INSTALL_REFUSED` when procmgr refuses a round or the observer, its code
/// logged, and `IO_ERROR` when a call fails, after the install is aborted;
/// `OUT_OF_MEMORY` when a copy of the child's handle cannot be made; each
/// with whether the observer was bound.
pub(super) fn install(
    installer: u64,
    child: Child,
    staged: Staged,
    granted: &[(&[u8], u64)],
    (queue, correlator): (u64, u64),
    ipc_buf: *mut u64,
) -> Result<(), Failed>
{
    let Staged {
        root,
        cwd,
        bundle,
        job,
    } = staged;
    let unobserved = |code| Failed {
        code,
        observed: false,
    };
    let Ok(opener) = copy(child.handle)
    else
    {
        delete_all(&[root, bundle, job]);
        delete_all(cwd.as_slice());
        return Err(unobserved(viewd_errors::OUT_OF_MEMORY));
    };
    let msg = procmgr_labels::install_open(opener, Some(root), cwd, Some(bundle));
    if let Err(failure) = call_moving(installer, &msg, ipc_buf)
    {
        delete_all(&[job]);
        // A call that failed may have opened the install.
        if matches!(failure, Failure::Failed)
        {
            child.abort(installer, ipc_buf);
        }
        return Err(unobserved(refused("the open", failure)));
    }
    let names: [&[u8]; 1] = [ipc::viewd_labels::JOB_NAME.as_bytes()];
    let mut observed = false;
    let outcome = copy(child.handle)
        .inspect_err(|_| delete_all(&[job]))
        .and_then(|moved| {
            let msg = procmgr_labels::install_grants(moved, &names, &[job]);
            if msg.is_none()
            {
                delete_all(&[moved, job]);
            }
            let msg = msg.ok_or(viewd_errors::OUT_OF_MEMORY)?;
            call_moving(installer, &msg, ipc_buf).map_err(|failure| refused("the grants", failure))
        })
        .and_then(|()| grant_named(installer, &child, granted, ipc_buf))
        .and_then(|()| {
            observe(child.handle, queue, correlator, ipc_buf).map_err(|(code, bound)| {
                observed = bound;
                code
            })
        })
        .inspect(|()| observed = true)
        .and_then(|()| {
            let moved = copy(child.handle)?;
            let msg = procmgr_labels::install_step(moved, procmgr_labels::INSTALL_COMMIT);
            call_moving(installer, &msg, ipc_buf).map_err(|failure| refused("the commit", failure))
        });
    if outcome.is_err()
    {
        child.abort(installer, ipc_buf);
    }
    outcome.map_err(|code| Failed { code, observed })
}

/// The named capabilities a launch grants, each name with the view's
/// original, of which the install grants copies.
pub(super) type Granted<'a> = [(&'a [u8], u64)];

/// Stage a copy of each of `granted`, the named capabilities a launch grants,
/// each name with the view's original, in the install of `child` on
/// `installer`: `INSTALL_GRANTS` rounds of up to
/// `procmgr_labels::INSTALL_GRANTS_MAX` copies, each copy at every right its
/// original carries. A round moves its copies; those of a round not sent are
/// deleted.
///
/// # Errors
///
/// `OUT_OF_MEMORY` when a copy, of an original or of the child's handle,
/// cannot be made, and `INSTALL_REFUSED` and `IO_ERROR` as for the job
/// badge's round.
fn grant_named(
    installer: u64,
    child: &Child,
    granted: &[(&[u8], u64)],
    ipc_buf: *mut u64,
) -> Result<(), u64>
{
    for window in granted.chunks(procmgr_labels::INSTALL_GRANTS_MAX)
    {
        let mut names: Vec<&[u8]> = Vec::with_capacity(window.len());
        let mut copies: Vec<u64> = Vec::with_capacity(window.len());
        for &(name, original) in window
        {
            let Ok(copy) = syscall::cap_derive(original, syscall::RIGHTS_ALL)
            else
            {
                delete_all(&copies);
                return Err(viewd_errors::OUT_OF_MEMORY);
            };
            names.push(name);
            copies.push(copy);
        }
        let moved = copy(child.handle).inspect_err(|_| delete_all(&copies))?;
        let Some(msg) = procmgr_labels::install_grants(moved, &names, &copies)
        else
        {
            delete_all(&copies);
            delete_all(&[moved]);
            return Err(viewd_errors::OUT_OF_MEMORY);
        };
        call_moving(installer, &msg, ipc_buf)
            .map_err(|failure| refused("the named grants", failure))?;
    }
    Ok(())
}

/// The code a launch answers `failure` of the install's step `what` with:
/// `INSTALL_REFUSED` for procmgr's refusal, its code logged, and
/// `IO_ERROR` for a call that failed.
fn refused(what: &str, failure: Failure) -> u64
{
    match failure
    {
        Failure::Refused(code) =>
        {
            std::os::seraph::log!(warn: "launch: procmgr refused {what} of an install, code {code:#x}");
            viewd_errors::INSTALL_REFUSED
        }
        Failure::Failed => viewd_errors::IO_ERROR,
    }
}

/// `OBSERVE` on the handle `handle`: procmgr posts the end of the process
/// it names, or of the job when it names a job's first process, to the
/// queue `queue`, tagged `correlator`.
///
/// # Errors
///
/// The code the launch answers, with whether the observer may be bound: a call
/// that failed after it may have reached procmgr, as at its timeout or an
/// interruption (`ipc::call_may_have_reached`), may have bound it, and procmgr
/// then posts the end, so it counts as bound; procmgr's refusal, a call the
/// kernel refused before delivering it, and a call not made, past its deadline
/// or for want of its cap, do not.
fn observe(handle: u64, queue: u64, correlator: u64, ipc_buf: *mut u64) -> Result<(), (u64, bool)>
{
    let left = bound::call_left();
    if left.is_zero()
    {
        return Err((refused("the observer", Failure::Failed), false));
    }
    let post = syscall::cap_derive(queue, syscall::RIGHTS_EQ_POST)
        .map_err(|_| (viewd_errors::OUT_OF_MEMORY, false))?;
    let msg = IpcMessage::builder(procmgr_labels::OBSERVE)
        .word(0, correlator)
        .cap(post)
        .build();
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer.
    let reply = unsafe { ipc::ipc_call_within(handle, &msg, ipc_buf, Some(left)) };
    delete_all(&[post]);
    let reply = reply.map_err(|err| {
        (
            refused("the observer", Failure::Failed),
            ipc::call_may_have_reached(err),
        )
    })?;
    delete_all(reply.caps());
    match reply.label
    {
        procmgr_errors::SUCCESS => Ok(()),
        code => Err((refused("the observer", Failure::Refused(code)), false)),
    }
}
