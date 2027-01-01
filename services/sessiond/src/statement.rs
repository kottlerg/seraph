// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/src/statement.rs

//! The configuration reader's run (docs/session-supervision.md § The
//! configuration reader).
//!
//! sessiond opens the statement at `/data/machine/config` (`crate::trust`),
//! makes a budget node of [`READER_PAGES_MAX`] pages under its own and a
//! buffer of `record::BUFFER_SIZE` bytes charged to it, and creates the
//! reader on the session creator, suspended, contained and charged to that
//! node. The reader's creator endpoint is a SEND on a round endpoint of this
//! module's, badged with the run's identity, and its one named round gives it
//! a copy of the index handle and a copy of the buffer's cap with map and
//! write rights. The running thread observes the reader's end on a death
//! queue of its own, in one wait set with the round endpoint, so it serves
//! the round and waits for the end itself, bounded by [`READER_DEADLINE_MS`],
//! after which it destroys the reader. One reader runs at a time.
//!
//! sessiond reads the buffer only after the reader's observed exit of 0, so no
//! writer is alive while it decodes: the buffer's writable copy was held by the
//! reader alone, whose `CSpace` died with it, and sessiond revokes every copy
//! derived from its own cap, to the revoke's end, before it maps the buffer,
//! read-only, and copies it out once (`shmem::PeerMemory`). A crash, an exit
//! other than 0, the deadline, a stop or a failed revoke refuses the statement,
//! logged, and decodes nothing of it. On every outcome sessiond deletes its cap
//! on the buffer, gives the buffer back to memmgr, and releases the reader's
//! node.

use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use death_set::DeathSet;
use ipc::badge::{Badge, Kind, Rights};
use ipc::bootstrap;
use ipc::gate::gate;
use ipc::procmgr_labels::{LogSource, OBSERVE_CAUSE_EXITED, OBSERVE_EVENT_END, ObserverEvent};
use ipc::serve::Reply;
use ipc::{IpcMessage, bootstrap_errors, memmgr_errors, memmgr_labels, sessiond_labels as sl};
use sessiond_config::launch::LeaderCreate;
use sessiond_config::record::BUFFER_SIZE;
use syscall_abi::SyscallError;

use sessiond_config::profile::Start;
use sessiond_table::Restarts;
use sessiond_table::waits::until_ended;

use crate::ends::Ends;
use crate::profiles::{Machine, Record};
use crate::trust::{self, Opened};
use crate::{Sessiond, calls, machine};

/// The reader's install path.
const READER_PATH: &str = "/system/services/sessiond-reader";

/// The service fixture a services-layer read of `READ_FAULT` creates in the
/// reader's place, a service as the reader is, and the mode in which it
/// faults at once.
const CRASH_FIXTURE: (&str, &[&str]) = ("/system/tests/fixtures/service-modes", &["fault"]);

/// The service fixture a services-layer read of `READ_HANG` creates in the
/// reader's place, in the mode in which it waits for good.
const HANG_FIXTURE: (&str, &[&str]) = ("/system/tests/fixtures/service-modes", &["hang"]);

/// The max of the reader's budget node in pages (docs/limits.md): its image,
/// stacks and heap, the index and each file procmgr reads for it, and the
/// buffer.
pub const READER_PAGES_MAX: u64 = 1024;

/// How long the reader may run before sessiond destroys it (docs/limits.md), a
/// device phase of a system sleep not counted (`crate::sleeps`).
pub const READER_DEADLINE_MS: u64 = 10_000;

/// The pages of the buffer.
const BUFFER_PAGES: u64 = (BUFFER_SIZE as u64).div_ceil(syscall_abi::PAGE_SIZE);

/// Wait-set badge of the round endpoint.
const WAKE_ROUND: u64 = 0;
/// Wait-set badge of the reader's death queue.
const WAKE_READER: u64 = 1;

/// Ring entries of the reader's death queue: one reader at a time, and an
/// earlier run's end that arrives late.
const DEATH_ENTRIES: u32 = 4;
/// Observer nodes of the reader's death queue.
const DEATH_OBSERVERS: u32 = 2;

/// How a read is made: `sessiond_labels::READ_PLAIN` and the services
/// layer's other modes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode
{
    /// As sessiond's boot read makes it.
    Plain,
    /// The crash fixture in the reader's place.
    Fault,
    /// Judged as image policy's `machine-config = refuse` judges it.
    AsRefuse,
    /// The hanging fixture in the reader's place.
    Hang,
}

impl Mode
{
    /// The mode of `READ_STATEMENT`'s word `word`.
    pub const fn of(word: u64) -> Option<Self>
    {
        match word
        {
            sl::READ_PLAIN => Some(Self::Plain),
            sl::READ_FAULT => Some(Self::Fault),
            sl::READ_AS_REFUSE => Some(Self::AsRefuse),
            sl::READ_HANG => Some(Self::Hang),
            _ => None,
        }
    }
}

/// Why a read refused the statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal
{
    /// Image policy admits no statement.
    Policy,
    /// procmgr refused the index with this code, or none is there.
    Index(u64),
    /// The index's `sequence`, this one, is below the floor or the mark, or
    /// the floor is damaged (`crate::trust`).
    Sequence(u64),
    /// The reader ended other than by an exit of 0 (a fault, an interrupt or
    /// a destroy, a stop by oomd included): the
    /// `procmgr_labels::ObserverEvent` word of its end.
    Reader(u64),
    /// The reader outlived its deadline.
    Deadline,
    /// The records did not decode (`crate::machine::Unjudged`).
    Records,
    /// A step of sessiond's own failed, with the code it carries (0 for one
    /// of sessiond's own).
    Unmade(u64),
}

impl Refusal
{
    /// The cause and the code `STATEMENT_REFUSED` carries.
    pub const fn words(self) -> (u64, u64)
    {
        match self
        {
            Self::Policy => (sl::REFUSED_POLICY, 0),
            Self::Index(code) => (sl::REFUSED_INDEX, code),
            Self::Sequence(sequence) => (sl::REFUSED_SEQUENCE, sequence),
            Self::Reader(reason) => (sl::REFUSED_READER, reason),
            Self::Deadline => (sl::REFUSED_READER, 0),
            Self::Records => (sl::REFUSED_RECORDS, 0),
            Self::Unmade(code) => (sl::REFUSED_UNMADE, code),
        }
    }
}

/// The round endpoint, the reader's death queue and their wait set, and the
/// address range the buffer is mapped at after the reader's exit.
struct Rounds
{
    endpoint: u64,
    deaths: DeathSet,
    /// The first address of [`BUFFER_PAGES`] pages reserved for the
    /// buffer's mapping, never given back.
    va: u64,
    /// The identity of the last run's badge and observation; each run takes
    /// the next, so a late end of an earlier reader names none of a later.
    identity: u64,
}

/// The reader that runs, for the stop source, until its stop or its end.
#[derive(Clone, Copy, Default)]
pub struct Running
{
    /// Its process handle, 0 when none runs.
    pub handle: u64,
    /// Its budget node.
    pub node: u64,
    /// The stop key its run is listed under (`sessiond_table::reader_key`).
    pub key: u64,
}

/// The configuration reader's rounds, held for a whole run, and the reader
/// that runs.
pub struct Reader
{
    /// Held for a whole read, from the open to the apply, so reads and
    /// applies are made one at a time.
    serial: Mutex<()>,
    /// This instance's random draw, which its runs' stop keys start from.
    seed: u64,
    /// Boxed, so the death set's ring adds nothing to sessiond's state on
    /// the stack of its start.
    rounds: Mutex<Option<Box<Rounds>>>,
    /// What each run's SEND is made and ended through.
    ends: Ends,
    /// Set for each run's life. The stop thread destroys the reader under
    /// it and clears it, so a stopped reader is no candidate, and the run
    /// clears it before it deletes the handle, so no destroy names a deleted
    /// slot.
    running: Mutex<Running>,
}

impl Reader
{
    /// Make the round endpoint, the death queue and the wait set, and reserve
    /// the mapping's range; a part not made is logged, and every read is then
    /// refused `Unmade`. The runs' stop keys start from `seed`, a random draw
    /// of this instance's.
    pub fn new(seed: u64, ends: Ends) -> Self
    {
        let rounds = std::os::seraph::create_endpoint().and_then(|endpoint| {
            let deaths = DeathSet::new(
                endpoint,
                WAKE_ROUND,
                0,
                WAKE_READER,
                DEATH_ENTRIES,
                DEATH_OBSERVERS,
            );
            let range = std::os::seraph::reserve_pages(BUFFER_PAGES).ok();
            if let (Some(deaths), Some(range)) = (deaths, range)
            {
                Some(Box::new(Rounds {
                    endpoint,
                    deaths,
                    va: range.va_start(),
                    identity: 0,
                }))
            }
            else
            {
                let _ = syscall::cap_delete(endpoint);
                None
            }
        });
        if rounds.is_none()
        {
            std::os::seraph::log!(warn: "the configuration reader's rounds were not made: no statement is read");
        }
        Self {
            serial: Mutex::new(()),
            seed,
            rounds: Mutex::new(rounds),
            ends,
            running: Mutex::new(Running::default()),
        }
    }

    /// The reader that runs, locked. Each section is a read, a set, or the
    /// stop thread's destroy, so a poisoned lock is taken as it is.
    pub fn running(&self) -> MutexGuard<'_, Running>
    {
        self.running.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Run a reader on the statement `opened` and copy out its records:
    /// created on `creator` in `mode`. Held for the run, so one reader runs
    /// at a time.
    ///
    /// # Errors
    /// [`Refusal::Reader`], [`Refusal::Deadline`] or [`Refusal::Unmade`].
    pub fn run(
        &self,
        creator: u64,
        opened: &Opened<'_>,
        mode: Mode,
    ) -> Result<Box<[u8; BUFFER_SIZE]>, Refusal>
    {
        let mut guard = self.rounds.lock().unwrap_or_else(PoisonError::into_inner);
        let rounds = guard.as_deref_mut().ok_or(Refusal::Unmade(0))?;
        rounds.identity = rounds.identity.wrapping_add(1).max(1);
        let node = calls::create_node(READER_PAGES_MAX).map_err(Refusal::Unmade)?;
        let outcome = Buffer::grant(node).and_then(|buffer| {
            let read = self
                .create(rounds, creator, (node, &buffer), opened, mode)
                .and_then(|()| buffer.copy_out(rounds.va));
            buffer.release();
            read
        });
        drop(guard);
        calls::release_node(node);
        outcome
    }

    /// Create the reader charged to `node`, serve its round of `opened`'s
    /// handle and `buffer`, and wait for its end; `Ok` on an exit of 0.
    fn create(
        &self,
        rounds: &Rounds,
        creator: u64,
        (node, buffer): (u64, &Buffer),
        opened: &Opened<'_>,
        mode: Mode,
    ) -> Result<(), Refusal>
    {
        let program = match mode
        {
            Mode::Fault => CRASH_FIXTURE,
            Mode::Hang => HANG_FIXTURE,
            Mode::Plain | Mode::AsRefuse => (READER_PATH, &[][..]),
        };
        let options = LeaderCreate {
            private_image: false,
            relay: false,
            priority: calls::LEADER_PRIORITY,
        };
        let (handle, thread) =
            calls::create_file(creator, program, node, 0, options).map_err(Refusal::Unmade)?;
        let _ = syscall::cap_delete(thread);
        let identity = rounds.identity;
        let badge = Badge::new(Kind::CLIENT, Rights::NONE, identity).map(Badge::raw);
        let send = badge
            .and_then(|badge| {
                self.ends.make(|| {
                    syscall::cap_derive_badge(rounds.endpoint, syscall::RIGHTS_EP_SEND, badge).ok()
                })
            })
            .unwrap_or(0);
        // Observed before it runs, so no end of it goes unposted; procmgr
        // takes a copy of `send`, which stays here, so its end ends the
        // copy procmgr installed.
        let configured = (send != 0)
            .then_some(())
            .ok_or(0)
            .and_then(|()| {
                rounds
                    .deaths
                    .bind_with(|queue| calls::observe(handle, queue, identity))
                    .map_err(|_| 0)
            })
            .and_then(|()| syscall::cap_derive(send, syscall::RIGHTS_EP_SEND).map_err(|_| 0))
            .and_then(|copy| {
                calls::configure_creator(handle, copy, process_abi::CREATOR_ROUNDS_NAMED)
            })
            // The reader's lines carry the system's origin: it reads the
            // machine's statement for sessiond, not for a session.
            .and_then(|()| calls::state_log_source(creator, handle, LogSource::System));
        let outcome = configured.map_err(Refusal::Unmade).and_then(|()| {
            *self.running() = Running {
                handle,
                node,
                key: sessiond_table::reader_key(self.seed, identity),
            };
            calls::start(handle).map_err(Refusal::Unmade)?;
            // The run goes on over a sleep that holds what the reader reads.
            let mut owed = Owed::of(opened, buffer);
            let ended = wait(rounds, &mut owed);
            owed.delete();
            ended
        });
        // Cleared before the handle goes, so a stop in hand finishes first.
        *self.running() = Running::default();
        calls::destroy_process(handle);
        let _ = syscall::cap_delete(handle);
        self.ends.end(send);
        outcome
    }
}

/// The caps the reader's round gives it, until it takes them.
struct Owed
{
    /// The index handle's copy and the buffer's writable copy; 0 when not
    /// made or taken.
    caps: [u64; 2],
}

impl Owed
{
    /// Copies of `opened`'s handle and of `buffer`'s cap with map and write
    /// rights; a copy not made is left 0, and the reader finds it missing.
    fn of(opened: &Opened<'_>, buffer: &Buffer) -> Self
    {
        let index = opened.handle_copy().unwrap_or(0);
        let records = syscall::cap_derive(buffer.cap, syscall::RIGHTS_MEM_MAP_RW).unwrap_or(0);
        Self {
            caps: [index, records],
        }
    }

    /// The round's reply to the request `msg`: the gate refuses what
    /// `bootstrap::TABLE` does not admit, and an admitted request of the
    /// run's `identity` takes the caps, once.
    fn answer(&mut self, msg: &IpcMessage, identity: u64) -> IpcMessage
    {
        let request = match gate(&bootstrap::TABLE, msg)
        {
            Ok(request) => request,
            Err(refused) => return refused.reply(),
        };
        if request.identity() != identity || self.caps == [0, 0]
        {
            return IpcMessage::new(bootstrap_errors::NO_CHILD);
        }
        let caps = core::mem::take(&mut self.caps);
        let names = [
            sl::READER_INDEX_NAME.as_bytes(),
            sl::READER_RECORDS_NAME.as_bytes(),
        ];
        let Some(packed) = bootstrap::pack_named(&names, &caps)
        else
        {
            for cap in caps.into_iter().filter(|&cap| cap != 0)
            {
                let _ = syscall::cap_delete(cap);
            }
            return IpcMessage::new(bootstrap_errors::INVALID);
        };
        let label = bootstrap::pack_reply_label(true, packed.caps().len(), packed.data().len());
        let mut builder = IpcMessage::builder(label).words(0, packed.data());
        for &cap in packed.caps()
        {
            builder = builder.cap(cap);
        }
        builder.build()
    }

    /// Delete the copies the reader did not take.
    fn delete(&mut self)
    {
        for cap in core::mem::take(&mut self.caps)
        {
            if cap != 0
            {
                let _ = syscall::cap_delete(cap);
            }
        }
    }
}

/// Serve the reader's round on `rounds` from `owed` and wait for its end, for
/// at most [`READER_DEADLINE_MS`], a device phase not counted: `Ok` on an exit
/// of 0. The round and the end are served during a phase too, so a reader that
/// ends in one, oomd's stop included, is let go at once.
fn wait(rounds: &Rounds, owed: &mut Owed) -> Result<(), Refusal>
{
    until_ended(
        crate::sleeps::clock(),
        Duration::from_millis(READER_DEADLINE_MS),
        |left| turn(rounds, owed, left),
    )
    .unwrap_or(Err(Refusal::Deadline))
}

/// One turn of [`wait`], of at most `left`: wait for a request of the round and
/// answer it, or for the reader's end, which the turn that sees it returns. The
/// answer is sent within the turn, since no later turn is certain and the send
/// deletes the caps the reader did not get.
fn turn(rounds: &Rounds, owed: &mut Owed, left: Duration) -> Option<Result<(), Refusal>>
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let left = u64::try_from(left.as_millis()).unwrap_or(u64::MAX).max(1);
    match syscall::wait_set_wait_timeout(rounds.deaths.ws_cap(), left)
    {
        Ok(WAKE_ROUND) =>
        {
            // SAFETY: ipc_buf is this thread's registered IPC buffer page.
            if let Ok(msg) = unsafe { ipc::ipc_try_recv(rounds.endpoint, ipc_buf) }
            {
                let mut reply = Reply::in_wait_set();
                reply.set_or_delete_caps(owed.answer(&msg, rounds.identity));
                // SAFETY: ipc_buf is this thread's registered IPC buffer page.
                unsafe { reply.flush(rounds.endpoint, ipc_buf) };
            }
        }
        Ok(WAKE_READER) =>
        {
            while let Some(death) = rounds.deaths.try_recv()
            {
                let ended = ObserverEvent::decode(death.exit_reason)
                    .filter(|event| event.event == OBSERVE_EVENT_END);
                match ended
                {
                    Some(event) if death.correlator == rounds.identity =>
                    {
                        return Some(
                            if event.cause == OBSERVE_CAUSE_EXITED && event.code == 0
                            {
                                Ok(())
                            }
                            else
                            {
                                Err(Refusal::Reader(death.exit_reason))
                            },
                        );
                    }
                    // An earlier run's end, or no end.
                    Some(_) | None =>
                    {}
                }
            }
        }
        Ok(_) =>
        {}
        Err(e) if e == SyscallError::Interrupted as i64 || e == SyscallError::WouldBlock as i64 =>
        {
        }
        Err(e) => return Some(Err(Refusal::Unmade(e.unsigned_abs()))),
    }
    None
}

/// The buffer: `BUFFER_PAGES` contiguous pages charged to the reader's
/// node, the cap sessiond keeps on them and their region's id.
struct Buffer
{
    cap: u64,
    region: u64,
}

impl Buffer
{
    /// Ask memmgr for the buffer, charged to `node`.
    fn grant(node: u64) -> Result<Self, Refusal>
    {
        let info = std::os::seraph::startup_info();
        let copy = syscall::cap_copy(node, info.self_cspace, syscall::RIGHTS_EP_SEND)
            .map_err(|_| Refusal::Unmade(0))?;
        let flags = memmgr_labels::REQUIRE_CONTIGUOUS | memmgr_labels::REQUEST_CHARGE_NODE;
        let msg = IpcMessage::builder(memmgr_labels::REQUEST_MEMORY_CAPS)
            .word(0, BUFFER_PAGES | (u64::from(flags) << 32))
            .cap(copy)
            .build();
        let reply = calls::call(info.memmgr_endpoint, &msg);
        // A moved copy's slot names nothing, so its delete fails; a failed
        // call left it here.
        let _ = syscall::cap_delete(copy);
        let reply = reply.map_err(|_| Refusal::Unmade(0))?;
        let cap = reply.caps().first().copied();
        let region = match ipc::memmgr_grant_layout(&reply)
        {
            Some((&[BUFFER_PAGES], &[region])) => region,
            _ => 0,
        };
        if let (Some(cap), 1..) = (cap, region)
        {
            return Ok(Self { cap, region });
        }
        for &cap in reply.caps()
        {
            let _ = syscall::cap_delete(cap);
        }
        let code = if reply.label == memmgr_errors::SUCCESS
        {
            0
        }
        else
        {
            reply.label
        };
        Err(Refusal::Unmade(code))
    }

    /// Copy the buffer out, once its writer has exited: revoke every copy
    /// derived from sessiond's cap, map the buffer read-only at `va`, copy it,
    /// and unmap it. The revoke is made to its end here, since no copy may be
    /// left at the map, and the read's thread serves nobody meanwhile.
    fn copy_out(&self, va: u64) -> Result<Box<[u8; BUFFER_SIZE]>, Refusal>
    {
        syscall::cap_revoke_all(self.cap).map_err(|e| Refusal::Unmade(e.unsigned_abs()))?;
        let mut out = Vec::new();
        out.try_reserve_exact(BUFFER_SIZE)
            .map_err(|_| Refusal::Unmade(0))?;
        out.resize(BUFFER_SIZE, 0);
        let mut out: Box<[u8; BUFFER_SIZE]> = out
            .into_boxed_slice()
            .try_into()
            .map_err(|_| Refusal::Unmade(0))?;
        let aspace = std::os::seraph::startup_info().self_aspace;
        // SAFETY: `va` begins `BUFFER_PAGES` pages reserved for this mapping
        // alone (`Rounds::va`), unmapped between runs, where no Rust object
        // or IPC page lies.
        let mapped = unsafe {
            std::os::seraph::mem_map_funded(
                self.cap,
                aspace,
                va,
                0,
                BUFFER_PAGES,
                syscall::MAP_READ,
            )
        };
        if let Err(code) = mapped
        {
            // A map refused partway leaves the pages before the refusal.
            // SAFETY: the reserved range, which no Rust reference reaches.
            let _ = unsafe { syscall::mem_unmap(aspace, va, BUFFER_PAGES) };
            return Err(Refusal::Unmade(code.unsigned_abs()));
        }
        // SAFETY: the mapping above covers `BUFFER_SIZE` bytes at `va`, read
        // only, until the unmap below; no reference is formed over it, and
        // every read of it is a copy through `PeerMemory`.
        let peer = unsafe { shmem::PeerMemory::new(va as *const u8, BUFFER_SIZE) };
        let copied = peer.read(0, out.as_mut_slice());
        // SAFETY: the mapping above, which no Rust reference reaches.
        let _ = unsafe { syscall::mem_unmap(aspace, va, BUFFER_PAGES) };
        copied.map_err(|_| Refusal::Unmade(0))?;
        Ok(out)
    }

    /// Delete sessiond's cap and give the buffer back to memmgr, which
    /// returns its charge to the reader's node; a refused release is logged.
    fn release(self)
    {
        let _ = syscall::cap_delete(self.cap);
        let msg = IpcMessage::builder(memmgr_labels::RELEASE_MEMORY_CAPS)
            .word(0, 1)
            .word(1, self.region)
            .build();
        let released = calls::call(std::os::seraph::startup_info().memmgr_endpoint, &msg)
            .is_ok_and(|reply| reply.label == memmgr_errors::SUCCESS);
        if !released
        {
            std::os::seraph::log!(warn: "the configuration reader's buffer was not given back");
        }
    }
}

/// What a read took.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Read
{
    /// The statement's `sequence`.
    pub sequence: u64,
    /// The machine profiles taken.
    pub taken: usize,
    /// The records refused, each logged.
    pub refused: usize,
    /// Whether the read applied them: the first read sessiond accepts does,
    /// and a later one only judges.
    pub applied: bool,
}

impl Sessiond
{
    /// sessiond's read of the statement at boot, after the image's boot
    /// profiles have started: logged, whatever its outcome.
    pub(crate) fn read_at_boot(&self)
    {
        match self.read_statement(Mode::Plain)
        {
            Ok(read) => std::os::seraph::log!(
                "statement of sequence {} read: {} machine profiles taken, {} refused",
                read.sequence,
                read.taken,
                read.refused
            ),
            Err(Refusal::Policy) =>
            {
                std::os::seraph::log!(debug: "image policy admits no statement");
            }
            Err(refusal) => std::os::seraph::log!(
                warn: "the machine's statement was refused: {refusal:?}; the sessions run on the image's configuration"
            ),
        }
    }

    /// `READ_STATEMENT` of the mode `word`: refused `INVALID_ARGUMENT`
    /// outside the services layer's hold, and for a word that is no mode.
    pub(crate) fn read_statement_hook(&self, word: u64) -> IpcMessage
    {
        let Some(mode) = Mode::of(word).filter(|_| self.hold)
        else
        {
            return IpcMessage::new(sl::INVALID_ARGUMENT);
        };
        // The read receives on the reader's rounds endpoint, and a receive on
        // the thread that holds this request's pending reply would release
        // the caller with `Interrupted` (docs/ipc-design.md § The Call/Reply Model): the
        // read runs on a thread of its own while this one waits to reply.
        let read = std::thread::scope(|scope| {
            std::thread::Builder::new()
                .spawn_scoped(scope, || self.read_statement(mode))
                .map_err(|_| Refusal::Unmade(0))
                .and_then(|reader| reader.join().map_err(|_| Refusal::Unmade(0)))
        })
        .and_then(|read| read);
        match read
        {
            Ok(read) => IpcMessage::builder(sl::SUCCESS)
                .word(0, read.sequence)
                .word(1, u64::try_from(read.taken).unwrap_or(u64::MAX))
                .word(2, u64::try_from(read.refused).unwrap_or(u64::MAX))
                .word(3, u64::from(read.applied))
                .build(),
            Err(refusal) =>
            {
                std::os::seraph::log!(warn: "the machine's statement was refused: {refusal:?}");
                let (cause, code) = refusal.words();
                IpcMessage::builder(sl::STATEMENT_REFUSED)
                    .word(0, cause)
                    .word(1, code)
                    .build()
            }
        }
    }

    /// Read the statement in `mode`, and apply its machine profiles when no
    /// read has yet.
    ///
    /// # Errors
    /// The [`Refusal`] of the statement as a whole.
    pub(crate) fn read_statement(&self, mode: Mode) -> Result<Read, Refusal>
    {
        let _serial = self
            .reader
            .serial
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if mode == Mode::AsRefuse
        {
            return Err(Refusal::Policy);
        }
        let opened = self.trust.open_index().map_err(|refused| match refused
        {
            trust::Refused::Policy => Refusal::Policy,
            trust::Refused::Index(code) => Refusal::Index(code),
            trust::Refused::Sequence(sequence) => Refusal::Sequence(sequence),
        })?;
        let buffer = self.reader.run(self.session_creator, &opened, mode)?;
        let (sequence, pin) = (opened.sequence(), *opened.pin());
        drop(opened);
        // One bound on the new owners' writes together: this thread holds
        // the reader's lock and the registry's until the last is made.
        let judged = machine::judge(
            &self.loaded,
            &buffer,
            (sequence, &pin),
            self.named.test_seeds_held(),
            &mut machine::Owners {
                registry: &mut self.registry(),
                writes: trust::state_wait(),
            },
        )
        .map_err(|unjudged| {
            std::os::seraph::log!(warn: "the configuration reader's records refused: {unjudged:?}");
            Refusal::Records
        })?;
        drop(buffer);
        let taken = judged.machine.records.len();
        let applied = self.apply(judged.machine);
        Ok(Read {
            sequence,
            taken,
            refused: judged.refused,
            applied,
        })
    }

    /// Apply `machine` when no statement is applied yet: its profiles'
    /// restarts entered in the tables and its endpoints made before its
    /// records are seen, then its sequence recorded as the floor and its boot
    /// profiles started. Whether it was applied.
    fn apply(&self, machine: Machine) -> bool
    {
        if self.loaded.statement.get().is_some()
        {
            return false;
        }
        let base = self.loaded.records.len();
        let mut restarts = Vec::new();
        if restarts
            .try_reserve_exact(base.saturating_add(machine.records.len()))
            .is_err()
        {
            std::os::seraph::log!(warn: "no memory to apply the statement's machine profiles");
            return false;
        }
        {
            let mut tables = self.tables();
            restarts.extend_from_slice(&tables.restarts);
            restarts.extend(machine.records.iter().map(restarts_of));
            core::mem::swap(&mut tables.restarts, &mut restarts);
        }
        // The image profiles' restarts, freed outside the lock.
        drop(restarts);
        self.endpoints.make_machine(&machine.records);
        let order = machine.order.clone();
        let sequence = machine.sequence;
        if self.loaded.statement.set(machine).is_err()
        {
            return false;
        }
        self.trust.record(sequence);
        for profile in order
        {
            self.start_boot(profile);
        }
        true
    }
}

/// The restarts of the profile `record`: only a server restarts, and a
/// server starts at boot.
pub fn restarts_of(record: &Record) -> Restarts
{
    record
        .restart
        .filter(|_| record.start == Start::Boot)
        .map_or_else(Restarts::default, |r| Restarts::new(r.limit))
}
