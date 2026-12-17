// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/src/trust.rs

//! The machine scope of a session's tree (docs/signing.md § Scopes).
//!
//! When image policy admits a provisioning statement (its
//! `machine-config = admit` line, `sessiond_config::policy::MachineConfig`),
//! the start of each session whose profile's `trust` rule names the machine
//! scope opens the statement at [`STATEMENT_DIR`] under the admitted pins and
//! counts (procmgr's `OPEN_INDEX`), and builds the
//! session's tree's set of the roots in its `trust/` directory on the session
//! creator (`TRUST_EXTEND` of `TRUST_DIR_MACHINE`), charged to the
//! session's node: the tree creator the reply carries is the session's
//! (`sessiond_table::Session::tree`), on which its view service and its
//! leader are created, and which is released at the session's end
//! ([`release`]). The view service reads the machine set through a copy of
//! the handle in its `INIT` (`crate::view`), after which the handle is
//! closed. A statement procmgr refuses, or a step that fails, is logged and
//! leaves the session on the session creator, with no machine set: the
//! session runs on the image's sets.
//!
//! procmgr holds a process to `procmgr_labels::INDEX_HANDLES_PER_PROCESS`
//! open handles, so each start holds one of as many permits from the open to
//! the handle's close; a start past them waits for one.
//!
//! The machine-set mark is the highest `sequence` of the machine set a view
//! service accepted this boot: each `INIT` carries it, a view service refuses
//! a set below it, and its reply raises it ([`Trust::raise`]).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

use ipc::procmgr_labels::{
    INDEX_ADMIT_MAX, INDEX_HANDLES_PER_PROCESS, OPEN_INDEX, OPEN_INDEX_MAX_WORDS, OpenIndexRequest,
    RELEASE_TREE_CREATOR, TRUST_DIR_MACHINE, TRUST_EXTEND,
};
use ipc::{IpcMessage, procmgr_errors};
use sessiond_config::policy::MachineConfig;

use crate::calls;

/// The directory of the machine's provisioning statement
/// (docs/filesystem-layout.md).
pub const STATEMENT_DIR: &str = "/data/machine/config";

/// The rights the statement's directory is looked up with: procmgr looks its
/// files up and reads them.
const DIRECTORY_RIGHTS: u64 =
    (namespace_protocol::rights::LOOKUP | namespace_protocol::rights::READ) as u64;

/// What image policy admits: the pins a statement may be signed under, and
/// the trust-file counts `OPEN_INDEX` takes.
#[derive(Clone, Copy)]
pub struct Admission
{
    pins: [[u8; 64]; INDEX_ADMIT_MAX],
    count: usize,
    trust: u64,
    owner_trust: u64,
}

impl Admission
{
    /// The admission of image policy's `machine`.
    pub fn of(machine: &MachineConfig<'_>) -> Self
    {
        let (pins, count) = machine.pins();
        Self {
            pins,
            count,
            trust: machine.trust,
            owner_trust: machine.owner_trust,
        }
    }
}

/// The admission, the open handles' permits, and the machine-set mark.
pub struct Trust
{
    admission: Option<Admission>,
    /// The permits taken.
    taken: Mutex<usize>,
    /// Notified, under no lock, when a permit is given back.
    freed: Condvar,
    mark: AtomicU64,
}

impl Trust
{
    /// The trust of sessiond's sessions under image policy's `admission`
    /// (`None`: policy admits no statement).
    pub fn new(admission: Option<&Admission>) -> Self
    {
        Self {
            admission: admission.copied(),
            taken: Mutex::new(0),
            freed: Condvar::new(),
            mark: AtomicU64::new(0),
        }
    }

    /// The permits taken, locked; each section is a count's change, so a
    /// poisoned lock is taken as it is.
    fn taken(&self) -> MutexGuard<'_, usize>
    {
        self.taken.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The machine-set mark: the highest machine-set `sequence` a view
    /// service accepted this boot.
    pub fn mark(&self) -> u64
    {
        self.mark.load(Ordering::Acquire)
    }

    /// Raise the mark to `sequence`, a view service's `INIT` answer.
    pub fn raise(&self, sequence: u64)
    {
        self.mark.fetch_max(sequence, Ordering::AcqRel);
    }

    /// Open the statement for a session's start: its handle, held with a
    /// permit, waited for when every permit is taken, until dropped; `None`
    /// when image policy admits no statement, and when procmgr refuses it or
    /// a step fails, logged.
    pub fn open(&self) -> Option<Opened<'_>>
    {
        let admission = self.admission.as_ref()?;
        {
            let mut taken = self.taken();
            while *taken >= INDEX_HANDLES_PER_PROCESS
            {
                taken = self
                    .freed
                    .wait(taken)
                    .unwrap_or_else(PoisonError::into_inner);
            }
            *taken = taken.saturating_add(1);
        }
        let held = Permit(self);
        let handle = open_index(admission)
            .inspect_err(|code| {
                std::os::seraph::log!(
                    warn: "the machine's statement was refused, code {code:#x}: the session runs on the image's sets"
                );
            })
            .ok()?;
        Some(Opened {
            handle,
            _permit: held,
        })
    }
}

/// A permit taken of [`Trust`]'s, given back when dropped.
struct Permit<'a>(&'a Trust);

impl Drop for Permit<'_>
{
    fn drop(&mut self)
    {
        {
            let mut taken = self.0.taken();
            *taken = taken.saturating_sub(1);
        }
        self.0.freed.notify_one();
    }
}

/// An open statement: its verified-index handle, closed when dropped, which
/// gives its permit back.
pub struct Opened<'a>
{
    handle: u64,
    // Dropped after `Drop::drop` has closed the handle.
    _permit: Permit<'a>,
}

impl Opened<'_>
{
    /// A copy of the handle, for the view service's `INIT`, which moves it;
    /// `None` when it cannot be made.
    pub fn handle_copy(&self) -> Option<u64>
    {
        copy(self.handle)
    }

    /// Build the set of the session whose node is `node` on the session
    /// creator `creator` (`TRUST_EXTEND` of the machine directory): the tree
    /// creator, or `None`, logged, when procmgr refuses it or a step fails.
    pub fn extend(&self, creator: u64, node: u64) -> Option<u64>
    {
        trust_extend(creator, self.handle, node)
            .inspect_err(|code| {
                std::os::seraph::log!(
                    warn: "the machine's trust was not extended to a session, code {code:#x}: it runs on the image's sets"
                );
            })
            .ok()
    }
}

impl Drop for Opened<'_>
{
    fn drop(&mut self)
    {
        let _ = calls::call(
            self.handle,
            &IpcMessage::new(ipc::procmgr_labels::CLOSE_INDEX),
        );
        let _ = syscall::cap_delete(self.handle);
    }
}

/// A copy of the verified-index handle `handle`, which procmgr reads the
/// handle's record from.
fn copy(handle: u64) -> Option<u64>
{
    syscall::cap_copy(
        handle,
        std::os::seraph::startup_info().self_cspace,
        syscall::RIGHTS_EP_SEND,
    )
    .ok()
}

/// `OPEN_INDEX` of the statement at [`STATEMENT_DIR`] under `admission`:
/// the handle, or procmgr's code (0 for a step of sessiond's own).
fn open_index(admission: &Admission) -> Result<u64, u64>
{
    let pins = admission.pins.get(..admission.count).unwrap_or_default();
    let request =
        OpenIndexRequest::new(admission.trust, admission.owner_trust, pins).ok_or(0u64)?;
    let mut words = [0u64; OPEN_INDEX_MAX_WORDS];
    let len = request.encode(&mut words);
    let dir = std::os::seraph::namespace_lookup_dir(
        std::os::seraph::root_dir_cap(),
        STATEMENT_DIR,
        DIRECTORY_RIGHTS,
    )
    .map_err(|_| procmgr_errors::FILE_MISMATCH)?;
    let msg = IpcMessage::builder(OPEN_INDEX)
        .words(0, words.get(..len).unwrap_or_default())
        .cap(dir)
        .build();
    let reply = busy_call(std::os::seraph::startup_info().procmgr_endpoint, msg)?;
    match (reply.label, reply.caps())
    {
        (procmgr_errors::SUCCESS, &[handle]) => Ok(handle),
        (code, caps) =>
        {
            for &cap in caps
            {
                let _ = syscall::cap_delete(cap);
            }
            Err(code)
        }
    }
}

/// `TRUST_EXTEND` of the machine directory through the handle `handle` on
/// the session creator `creator`, the set charged to the node `node`: the
/// tree creator, or procmgr's code (memmgr's for the charge handle, 0 for a
/// step of sessiond's own).
fn trust_extend(creator: u64, handle: u64, node: u64) -> Result<u64, u64>
{
    let charge = crate::vfsd::charge_handle(node)?;
    let Some(handle) = copy(handle)
    else
    {
        let _ = syscall::cap_delete(charge);
        return Err(0);
    };
    let msg = IpcMessage::builder(TRUST_EXTEND)
        .word(0, TRUST_DIR_MACHINE)
        .cap(handle)
        .cap(charge)
        .build();
    let reply = busy_call(creator, msg)?;
    match (reply.label, reply.caps())
    {
        (procmgr_errors::SUCCESS, &[tree]) => Ok(tree),
        (code, caps) =>
        {
            for &cap in caps
            {
                let _ = syscall::cap_delete(cap);
            }
            Err(
                if code == procmgr_errors::SUCCESS
                {
                    0
                }
                else
                {
                    code
                },
            )
        }
    }
}

/// Call procmgr's `ep` with `msg`, asked again while procmgr refuses it
/// `BUSY` (`ipc::procmgr_busy`): the reply, or 0 when the call failed.
/// Every cap `msg` carries is moved to procmgr or deleted.
fn busy_call(ep: u64, mut msg: IpcMessage) -> Result<IpcMessage, u64>
{
    // SAFETY: current_ipc_buf is the calling thread's registered IPC buffer
    // page (`calls::call`).
    let reply = unsafe {
        ipc::procmgr_busy::call(ep, &mut msg, std::os::seraph::current_ipc_buf(), || None)
    };
    // The caps of the last attempt: those procmgr received have stale
    // handles, whose delete the kernel refuses; a call that failed before
    // delivery left them here.
    for &cap in msg.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
    reply.map_err(|_| 0)
}

/// End the tree creator `tree` of an ended session (0 for none)
/// (`RELEASE_TREE_CREATOR`), and delete it: its set lives on while a
/// process created on it does.
pub fn release(tree: u64)
{
    if tree != 0
    {
        let _ = calls::call(tree, &IpcMessage::new(RELEASE_TREE_CREATOR));
        let _ = syscall::cap_delete(tree);
    }
}
