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
//! Every open, a session's and the configuration reader's
//! (`crate::statement`), compares the `sequence` procmgr verified with two
//! bounds (`sessiond_owners::sequence::Bounds`) and refuses an index below
//! either as no machine configuration, so a statement rolled back to an
//! earlier one configures nothing. sessiond parses no trust material to do
//! so, and no view service has a part in it. The mark is the highest
//! `sequence` a session of this boot was started on; each session's open
//! that passes raises it, whether or not the rest of the start succeeds
//! ([`Trust::open`]). The floor is the highest statement `sequence`
//! sessiond has applied, which its machine state records
//! (`sessiond_owners::sequence`). A damaged record refuses every statement
//! (`sequence::Floor::Damaged`).
//!
//! The statement's directory and the record lie on a filesystem whose driver
//! may never answer, so the walk to the directory, and each read or write of
//! the record, runs within [`STATE_TIMEOUT_MS`]. The lock on the bounds is
//! held across neither; the configuration reader holds its own lock across
//! the walk and the record's write (`crate::statement`).

use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use ipc::procmgr_labels::{
    INDEX_ADMIT_MAX, INDEX_HANDLES_PER_PROCESS, LocalRoot, OPEN_INDEX, OPEN_INDEX_MAX_WORDS,
    OpenIndexReply, OpenIndexRequest, RELEASE_TREE_CREATOR, TRUST_DIR_MACHINE, TRUST_EXTEND,
};
use ipc::{IpcMessage, procmgr_errors};
use sessiond_config::policy::MachineConfig;
use sessiond_owners::sequence::{self, Bounds};

use crate::calls;

/// The directory of the machine's provisioning statement
/// (docs/filesystem-layout.md).
pub const STATEMENT_DIR: &str = "/data/machine/config";

/// How long the walk to [`STATEMENT_DIR`], and a read or a write of the
/// sequence record, wait for the filesystem's answers, in milliseconds
/// (docs/limits.md).
const STATE_TIMEOUT_MS: u64 = 10_000;

/// The rights the statement's directory is looked up with: procmgr looks its
/// files up and reads them.
const DIRECTORY_RIGHTS: u64 =
    (namespace_protocol::rights::LOOKUP | namespace_protocol::rights::READ) as u64;

/// What image policy admits: whether the machine's local root and which pins
/// a statement may be signed under, and the trust-file counts `OPEN_INDEX`
/// takes.
#[derive(Clone, Copy)]
pub struct Admission
{
    local: LocalRoot,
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
            local: if machine.local()
            {
                LocalRoot::Admitted
            }
            else
            {
                LocalRoot::Excluded
            },
            pins,
            count,
            trust: machine.trust,
            owner_trust: machine.owner_trust,
        }
    }
}

/// `op`, its calls bounded together by [`STATE_TIMEOUT_MS`].
fn bounded<R>(op: impl FnOnce() -> R) -> R
{
    let now = Instant::now();
    let until = now.checked_add(Duration::from_millis(STATE_TIMEOUT_MS));
    std::os::seraph::with_call_deadline(until.unwrap_or(now), op)
}

/// The floor sessiond's machine state records, read once at start.
#[derive(Clone, Copy)]
pub struct Floor(sequence::Floor);

impl Floor
{
    /// Read the record; logged when it is damaged.
    pub fn read() -> Self
    {
        use sessiond_owners::sequence::{Floor, PATH, SIZE, decode};
        Self(match bounded(|| crate::state::read(PATH, SIZE))
        {
            Ok(None) => Floor::Absent,
            // Created, and ended before its first write.
            Ok(Some(bytes)) if bytes.is_empty() => Floor::Absent,
            Ok(Some(bytes)) => match decode(&bytes)
            {
                Ok(sequence) => Floor::At(sequence),
                Err(damage) =>
                {
                    std::os::seraph::log!(
                        warn: "{PATH} damaged ({damage:?}): every statement is refused until it is rewritten"
                    );
                    Floor::Damaged
                }
            },
            Err(e) =>
            {
                std::os::seraph::log!(
                    warn: "{PATH} not read ({:?}): every statement is refused",
                    e.kind()
                );
                Floor::Damaged
            }
        })
    }
}

/// Why an open gave no handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused
{
    /// Image policy admits no statement.
    Policy,
    /// procmgr refused the index with this code, or a step of sessiond's own
    /// failed (0).
    Index(u64),
    /// The index's `sequence`, this one, is below the floor or the mark, or
    /// the floor is damaged.
    Sequence(u64),
}

/// The admission, the open handles' permits, and the floor and the mark.
pub struct Trust
{
    admission: Option<Admission>,
    /// The permits taken.
    taken: Mutex<usize>,
    /// Notified, under no lock, when a permit is given back.
    freed: Condvar,
    /// The floor and the mark; each section is a compare or a raise.
    bounds: Mutex<Bounds>,
}

impl Trust
{
    /// The trust of sessiond's sessions under image policy's `admission`
    /// (`None`: policy admits no statement), held to `floor`.
    pub fn new(admission: Option<&Admission>, floor: Floor) -> Self
    {
        Self {
            admission: admission.copied(),
            taken: Mutex::new(0),
            freed: Condvar::new(),
            bounds: Mutex::new(Bounds::new(floor.0)),
        }
    }

    /// The floor and the mark, locked; each section is a compare or a raise,
    /// so a poisoned lock is taken as it is.
    fn bounds(&self) -> MutexGuard<'_, Bounds>
    {
        self.bounds.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Record `sequence`, a statement's sessiond applied, as the floor: in
    /// the machine state first, then here. A record not written is logged,
    /// and the floor stays as it was. One statement is applied in a boot
    /// (`Sessiond::apply`), so no two writes overlap.
    pub fn record(&self, sequence: u64)
    {
        use sessiond_owners::sequence::{PATH, encode};
        if !self.bounds().records(sequence)
        {
            return;
        }
        match bounded(|| crate::state::write(PATH, &encode(sequence)))
        {
            Ok(()) => self.bounds().recorded(sequence),
            Err(e) => std::os::seraph::log!(
                warn: "{PATH} not written ({:?}): the floor stays below sequence {sequence}",
                e.kind()
            ),
        }
    }

    /// The permits taken, locked; each section is a count's change, so a
    /// poisoned lock is taken as it is.
    fn taken(&self) -> MutexGuard<'_, usize>
    {
        self.taken.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Slots a session's start takes of the statement, none of which the
    /// session keeps: the directory `OPEN_INDEX` moves, the handle, held
    /// until the view service has read the machine set, and the charge
    /// handle and the handle's copy `TRUST_EXTEND` moves.
    pub const OPEN_SLOTS: u64 = 4;

    /// Open the statement for a session's start: its handle, held with a
    /// permit, waited for when every permit is taken, until dropped, and the
    /// mark raised to its `sequence`; `None` when image policy admits no
    /// statement, and when procmgr refuses it, its `sequence` is below the
    /// floor or the mark or a step fails, logged.
    pub fn open(&self) -> Option<Opened<'_>>
    {
        self.open_index()
            .and_then(|opened| {
                // Compared again as it is raised: another session's start may
                // have raised the mark since the open's compare.
                if self.bounds().start(opened.sequence)
                {
                    Ok(opened)
                }
                else
                {
                    Err(Refused::Sequence(opened.sequence))
                }
            })
            .inspect_err(|refused| match refused
            {
                Refused::Policy => (),
                Refused::Index(code) => std::os::seraph::log!(
                    warn: "the machine's statement was refused, code {code:#x}: the session runs on the image's sets"
                ),
                Refused::Sequence(sequence) => std::os::seraph::log!(
                    warn: "the machine's statement of sequence {sequence} is below one applied or one a session of this boot ran on: the session runs on the image's sets"
                ),
            })
            .ok()
    }

    /// Open the statement as [`Self::open`] does, for the configuration
    /// reader's run, which raises no mark: the handle, or why there is none,
    /// not logged.
    pub fn open_index(&self) -> Result<Opened<'_>, Refused>
    {
        let admission = self.admission.as_ref().ok_or(Refused::Policy)?;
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
        let (handle, reply) = open_index(admission).map_err(Refused::Index)?;
        let opened = Opened {
            handle,
            sequence: reply.sequence,
            pin: reply.pin,
            _permit: held,
        };
        let passes = self.bounds().passes(reply.sequence);
        if passes
        {
            Ok(opened)
        }
        else
        {
            Err(Refused::Sequence(reply.sequence))
        }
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
    /// The index's `sequence`, which procmgr verified.
    sequence: u64,
    /// The pin of the root that verified the index.
    pin: [u8; 64],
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

    /// The index's `sequence`, which procmgr verified.
    pub const fn sequence(&self) -> u64
    {
        self.sequence
    }

    /// The pin of the root that verified the index.
    pub const fn pin(&self) -> &[u8; 64]
    {
        &self.pin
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
/// the handle and the reply's words, or procmgr's code (0 for a step of
/// sessiond's own). The walk to the directory is bounded
/// ([`STATE_TIMEOUT_MS`]): it holds a permit.
fn open_index(admission: &Admission) -> Result<(u64, OpenIndexReply), u64>
{
    let pins = admission.pins.get(..admission.count).unwrap_or_default();
    let request = OpenIndexRequest::new(
        admission.trust,
        admission.owner_trust,
        admission.local,
        pins,
    )
    .ok_or(0u64)?;
    let mut words = [0u64; OPEN_INDEX_MAX_WORDS];
    let len = request.encode(&mut words);
    let dir = bounded(|| {
        std::os::seraph::namespace_lookup_dir(
            std::os::seraph::root_dir_cap(),
            STATEMENT_DIR,
            DIRECTORY_RIGHTS,
        )
    })
    .map_err(|_| procmgr_errors::FILE_MISMATCH)?;
    let msg = IpcMessage::builder(OPEN_INDEX)
        .words(0, words.get(..len).unwrap_or_default())
        .cap(dir)
        .build();
    let reply = busy_call(std::os::seraph::startup_info().procmgr_endpoint, msg)?;
    match (reply.label, reply.caps(), OpenIndexReply::decode(&reply))
    {
        (procmgr_errors::SUCCESS, &[handle], Some(words)) => Ok((handle, words)),
        (code, caps, _) =>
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
