// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/src/service.rs

//! The service endpoint's handlers, the drain of the death queues and the
//! interfaces' ends: the work of sessiond's service threads.
//!
//! An open takes its session's slot before it makes anything, so the quota
//! and the reserve are decided once (`sessiond_table::Tables::open`); the
//! slot's entry is busy and pinned for the opener, which fills it once the
//! leader is made, or destroys the leader itself when the session was retired
//! meanwhile (its interface ended, or `END_SESSIONS`).

use ipc::badge::Rights;
use ipc::gate::Admitted;
use ipc::procmgr_process_state::EXITED;
use ipc::{IpcMessage, procmgr_labels, sessiond_labels as sl};
use sessiond_table::{Interface, Refused, Storage};
use syscall::DeathEvent;
use syscall_abi::SyscallError;

use crate::calls::{self, cap_is};
use crate::{GROW_TRIES, Sessiond, WAKE_INTERFACE};

/// How a request's work on a session ended ([`Sessiond::settle`]).
#[derive(Clone, Copy)]
enum Settled
{
    /// The leader is made, or its stdio installed: not started yet.
    Pending,
    /// `START_SESSION` started the leader.
    Started,
}

impl Sessiond
{
    // ── Interfaces ───────────────────────────────────────────────────────

    /// `REGISTER_INTERFACE`: `nonce` from `data[0]`, `rights` the badge's, a
    /// local console's when they carry the console right, `caps[0]` the end
    /// queue's RECV cap, kept on success.
    #[inline(never)]
    pub(crate) fn register(&self, nonce: u64, rights: Rights, caps: &mut [u64]) -> IpcMessage
    {
        let console = rights.contains(sl::CONSOLE_AUTHORITY);
        let queue = caps.first().copied().unwrap_or(0);
        if nonce == 0
            || !cap_is(
                queue,
                syscall_abi::CAP_TAG_EVENT_QUEUE,
                syscall::RIGHTS_EQ_RECV,
            )
        {
            return IpcMessage::new(sl::INVALID_ARGUMENT);
        }
        if self.hold && nonce == sl::HOLD_NONCE
        {
            // The services layer's held request: this thread waits, holding
            // no lock, until the interface posts its end queue.
            std::os::seraph::log!("holding a registration until its end queue is posted");
            let _ = syscall::event_recv(queue);
        }
        let inserted = {
            let mut tables = self.tables();
            if tables.interface_of(nonce).is_some()
            {
                return IpcMessage::new(sl::INVALID_ARGUMENT);
            }
            tables.interfaces.insert(Interface {
                nonce,
                end_queue: queue,
                console,
                sessions: 0,
            })
        };
        let Ok(key) = inserted
        else
        {
            return IpcMessage::new(sl::TABLE_FULL);
        };
        let slot = sessiond_table::slot_of_key(key);
        let wake = WAKE_INTERFACE.saturating_add(u64::try_from(slot).unwrap_or(0));
        // The entry holds the cap from here on: its last pin deletes it.
        if let Some(cap) = caps.first_mut()
        {
            *cap = 0;
        }
        if self.deaths().add_member(queue, wake).is_err()
        {
            // An open may have found the interface meanwhile: end it as an
            // interface that ended, its sessions with it.
            self.end_interface(key);
            return IpcMessage::new(sl::INVALID_ARGUMENT);
        }
        std::os::seraph::log!(
            "interface {slot} registered{}",
            if console { " (console)" } else { "" }
        );
        IpcMessage::new(sl::SUCCESS)
    }

    /// The end queue of the interface in `slot` is ready: an entry is the
    /// interface's end, which ends its sessions.
    pub(crate) fn interface_woke(&self, slot: usize)
    {
        let pinned = {
            let mut tables = self.tables();
            tables.interfaces.key_at(slot).and_then(|key| {
                let pin = tables.interfaces.pin(key)?;
                Some((key, pin, tables.interfaces.at(pin)?.end_queue))
            })
        };
        let Some((key, pin, queue)) = pinned
        else
        {
            return;
        };
        let ended = match syscall::event_recv_entry(queue, syscall::WAIT_TRY_ONCE)
        {
            Err(e)
                if e == SyscallError::WouldBlock as i64
                    || e == SyscallError::Interrupted as i64 =>
            {
                false
            }
            // The end, or a queue sessiond can no longer read, which would
            // wake the set without end.
            _ => true,
        };
        if ended
        {
            self.end_interface(key);
        }
        self.release_interface(pin);
    }

    /// Give up a pin on the interface in `slot`; when that gives the entry
    /// back, take its end queue out of the wait set and delete it. The death
    /// set's lock is held across the unpin and the removal, so a registration
    /// that takes the freed slot adds its own queue only once the old one has
    /// left the wait set's reserved members.
    fn release_interface(&self, slot: usize)
    {
        let deaths = self.deaths();
        let entry = self.tables().interfaces.unpin(slot);
        if let Some(interface) = &entry
        {
            let _ = deaths.remove_member(interface.end_queue);
        }
        drop(deaths);
        if let Some(interface) = entry
        {
            let _ = syscall::cap_delete(interface.end_queue);
        }
    }

    /// Retire the interface `key` names, and end each of its sessions.
    fn end_interface(&self, key: u64)
    {
        let Some(pin) = self.tables().interfaces.retire(key)
        else
        {
            return;
        };
        loop
        {
            let retired = self.tables().retire_first(|s| s.interface == key);
            let Some(slot) = retired
            else
            {
                break;
            };
            self.end_retired(slot, "its interface ended");
        }
        std::os::seraph::log!("interface {pin} ended");
        self.release_interface(pin);
    }

    // ── Sessions ─────────────────────────────────────────────────────────

    /// `OPEN_SESSION`: `caps[0]` the relay, moved to procmgr with the
    /// leader's create, or deleted.
    #[inline(never)]
    pub(crate) fn open(&self, nonce: u64, caps: &mut [u64]) -> IpcMessage
    {
        let relay = caps.first().copied().unwrap_or(0);
        if !cap_is(
            relay,
            syscall_abi::CAP_TAG_EVENT_QUEUE,
            syscall::RIGHTS_EQ_POST,
        )
        {
            return IpcMessage::new(sl::INVALID_ARGUMENT);
        }
        // A session opened now is a candidate oomd stops before any service,
        // so an interface that reopens a stopped one would undo the stop.
        if std::os::seraph::memory_pressure() == Some(std::os::seraph::MemoryPressure::Critical)
        {
            return IpcMessage::new(sl::MEMORY_CRITICAL);
        }
        let (key, slot) = match self.take_slot(nonce)
        {
            Ok(taken) => taken,
            Err(label) => return IpcMessage::new(label),
        };
        if let Some(cap) = caps.first_mut()
        {
            *cap = 0;
        }
        // The services layer's silent leaders are given the creator
        // endpoint for rounds of their own, which they never ask for.
        let rounds = if self.hold && nonce == sl::SILENT_NONCE
        {
            process_abi::CREATOR_ROUNDS_OWN
        }
        else
        {
            process_abi::CREATOR_ROUNDS_NAMED
        };
        match self.create_leader(key, slot, relay, rounds)
        {
            Ok(()) =>
            {
                std::os::seraph::log!(debug: "session {slot} opened");
                IpcMessage::builder(sl::SUCCESS).word(0, key).build()
            }
            Err(Some(code)) =>
            {
                std::os::seraph::log!(warn: "session not opened, code={code:#x}");
                IpcMessage::builder(sl::CREATE_FAILED).word(0, code).build()
            }
            Err(None) => IpcMessage::new(sl::SHUTTING_DOWN),
        }
    }

    /// Take a session slot for the interface registered under `nonce`,
    /// growing the session table when it has no slot free to that interface:
    /// the key and the slot, pinned for the caller, or the label of the reply
    /// refusing the open.
    fn take_slot(&self, nonce: u64) -> Result<(u64, usize), u64>
    {
        for _ in 0..GROW_TRIES
        {
            let wanted = {
                let mut tables = self.tables();
                let interface = tables.interface_of(nonce).ok_or(sl::UNKNOWN_INTERFACE)?;
                match tables.open(interface)
                {
                    Ok(key) =>
                    {
                        let slot = tables.sessions.pin(key).ok_or(sl::TABLE_FULL)?;
                        return Ok((key, slot));
                    }
                    Err(Refused::Full) => tables.room_wanted(interface).ok_or(sl::TABLE_FULL)?,
                    Err(Refused::Closing) => return Err(sl::SHUTTING_DOWN),
                    Err(Refused::UnknownInterface) => return Err(sl::UNKNOWN_INTERFACE),
                    Err(Refused::Quota) => return Err(sl::TABLE_FULL),
                }
            };
            // Made outside the lock, installed under it, and the old room
            // freed outside it again.
            let room = Storage::with_capacity(wanted).ok_or(sl::TABLE_FULL)?;
            let old = self.tables().sessions.adopt(room);
            drop(old);
        }
        Err(sl::TABLE_FULL)
    }

    /// Make the node and the leader of the session `key` names, in `slot`,
    /// busy and pinned for the caller, with the death relay `relay`, and the
    /// session's SEND on the bootstrap endpoint; mark the leader a job root,
    /// fill its entry with what was made and the job-root capability, install a
    /// copy of the SEND as the leader's creator endpoint serving `rounds`, and
    /// watch the leader's end; the pin is given up whatever the outcome.
    /// `Err(Some)` with the code `CREATE_FAILED` carries, nothing left made
    /// and the relay deleted or posted; `Err(None)` when the
    /// session was retired meanwhile, by the shutdown step or its interface's
    /// end, what was made destroyed.
    #[inline(never)]
    fn create_leader(
        &self,
        key: u64,
        slot: usize,
        relay: u64,
        rounds: u32,
    ) -> Result<(), Option<u64>>
    {
        let made = calls::create_node().inspect_err(|_| {
            let _ = syscall::cap_delete(relay);
        });
        let made = made.and_then(|node| {
            calls::create_process(self.session_creator, &self.leader, node, relay)
                .map(|(handle, thread)| (node, handle, thread))
                .inspect_err(|_| calls::release_node(node))
        });
        let (node, handle, thread) = match made
        {
            Ok(made) => made,
            Err(code) =>
            {
                self.end_session(key, "its leader was not made");
                self.release_session(slot);
                return Err(Some(code));
            }
        };
        // Its badge names the session; 0 when it cannot be made, which
        // fails the install below.
        let bootstrap = crate::rounds::leader_badge(key)
            .and_then(|badge| {
                syscall::cap_derive_badge(self.bootstrap, syscall::RIGHTS_EP_SEND, badge).ok()
            })
            .unwrap_or(0);
        // Each create of the leader starts a job of its own, which the
        // job-root capability lists and destroys (§ Stop Sources).
        let marked = calls::mark_job_root(self.session_creator, handle);
        let jobs = *marked.as_ref().unwrap_or(&0);
        let filled = {
            let mut tables = self.tables();
            tables
                .sessions
                .get_mut(key)
                .map(|session| {
                    session.node = node;
                    session.handle = handle;
                    session.thread = thread;
                    session.bootstrap = bootstrap;
                    session.jobs = jobs;
                })
                .is_some()
        };
        if !filled
        {
            calls::destroy_process(handle);
            crate::finish(&sessiond_table::Session {
                node,
                handle,
                thread,
                bootstrap,
                jobs,
                ..sessiond_table::Session::default()
            });
            self.release_session(slot);
            return Err(None);
        }
        if let Err(code) = marked
        {
            self.end_session(key, "its leader was not marked a job root");
            self.release_session(slot);
            return Err(Some(code));
        }
        // The leader's copy descends from the entry's SEND, so the revoke
        // that ends the rounds or the session removes it.
        let installed = syscall::cap_derive(bootstrap, syscall::RIGHTS_EP_SEND)
            .map_err(|_| 0u64)
            .and_then(|copy| calls::configure_creator(handle, copy, rounds));
        if let Err(code) = installed
        {
            self.end_session(key, "its creator endpoint was not installed");
            self.release_session(slot);
            return Err(Some(code));
        }
        if let Err(code) = self.watch(key, handle, thread)
        {
            self.end_session(key, "its death could not be watched");
            self.release_session(slot);
            return Err(Some(code));
        }
        self.settle(key, slot, Settled::Pending);
        Ok(())
    }

    /// Bind the death set to the leader's main thread and, through procmgr,
    /// to its address space, both with the session's key as the correlator,
    /// so either end of the leader posts the key; the code `CREATE_FAILED`
    /// carries when a binding fails.
    fn watch(&self, key: u64, handle: u64, thread: u64) -> Result<(), u64>
    {
        // The death set's lock is held across procmgr's BIND_DEATH_OBSERVER,
        // since the bind lands on a queue the set may replace: a departure
        // from docs/ipc-design.md § Multi-threaded servers, taken because
        // procmgr never calls sessiond, so the call cannot wait on a thread
        // that waits for this lock; only the service threads take it.
        let deaths = self.deaths();
        deaths.bind_thread(thread, key).map_err(|_| 0u64)?;
        deaths
            .bind_with(|queue| calls::bind_aspace_death(handle, queue, key))
            .map_err(|_| 0u64)
    }

    /// The leader's handle of the session `key` names, and its slot, pinned
    /// and busy for the caller, when it belongs to the interface registered
    /// under `nonce`, has not started, and no other request works on it; the
    /// label of the reply refusing it otherwise.
    fn pending(&self, nonce: u64, key: u64) -> Result<(u64, usize), u64>
    {
        let mut tables = self.tables();
        let interface = tables.interface_of(nonce).ok_or(sl::UNKNOWN_INTERFACE)?;
        let free = tables
            .sessions
            .get(key)
            .is_some_and(|s| s.interface == interface && !s.started && !s.busy);
        if !free
        {
            return Err(sl::NO_SESSION);
        }
        let slot = tables.sessions.pin(key).ok_or(sl::NO_SESSION)?;
        let session = tables.sessions.get_mut(key).ok_or(sl::NO_SESSION)?;
        session.busy = true;
        let handle = session.handle;
        drop(tables);
        Ok((handle, slot))
    }

    /// End a request's work on the session `key` names, in `slot`: no longer
    /// busy, started when `settled` says so, its leader's rounds then bounded
    /// by `sessiond_labels::LEADER_ROUND_DEADLINE_MS` from now, and the
    /// request's pin given up.
    fn settle(&self, key: u64, slot: usize, settled: Settled)
    {
        let started = matches!(settled, Settled::Started);
        // Read before the lock, which no syscall is made under.
        let deadline =
            crate::rounds::now_ms(self.epoch).saturating_add(sl::LEADER_ROUND_DEADLINE_MS);
        {
            let mut tables = self.tables();
            if let Some(session) = tables.sessions.get_mut(key)
            {
                session.busy = false;
                session.started |= started;
            }
            if started
            {
                tables.arm(key, deadline);
            }
        }
        self.release_session(slot);
    }

    /// `SESSION_STDIO`: `data[0..4]` the nonce, the key, the direction and
    /// the ring capacity, `caps[0..3]` the ring's caps, moved to procmgr. A
    /// session whose stdio is refused is ended, so its relay is posted.
    #[inline(never)]
    pub(crate) fn stdio(&self, msg: &Admitted<'_, sl::ServiceOp>, caps: &mut [u64]) -> IpcMessage
    {
        let key = msg.word(1);
        let (handle, slot) = match self.pending(msg.word(0), key)
        {
            Ok(pending) => pending,
            Err(label) => return IpcMessage::new(label),
        };
        let direction = msg.word(2);
        let ring = match *caps
        {
            [memory, data, space, ..] => [memory, data, space],
            _ => [0; 3],
        };
        let [memory, data, space] = ring;
        let notification = syscall::RIGHTS_NTF_NOTIFY | syscall::RIGHTS_NTF_WAIT;
        let reply = if direction > procmgr_labels::PIPE_DIR_STDERR
            || !cap_is(memory, syscall::CAP_TAG_MEMORY, syscall::RIGHTS_MEM_MAP_RW)
            || !cap_is(data, syscall::CAP_TAG_NOTIFICATION, notification)
            || !cap_is(space, syscall::CAP_TAG_NOTIFICATION, notification)
        {
            self.end_session(key, "its stdio request was malformed");
            IpcMessage::new(sl::INVALID_ARGUMENT)
        }
        else
        {
            match calls::configure_pipe(handle, direction, msg.word(3), ring)
            {
                Ok(()) =>
                {
                    // The call moved them.
                    if let Some(moved) = caps.get_mut(..3)
                    {
                        moved.fill(0);
                    }
                    IpcMessage::new(sl::SUCCESS)
                }
                Err(code) =>
                {
                    self.end_session(key, "its stdio was refused");
                    IpcMessage::builder(sl::CREATE_FAILED).word(0, code).build()
                }
            }
        };
        self.settle(key, slot, Settled::Pending);
        reply
    }

    /// `START_SESSION`: hand the leader sessiond's namespace root and start
    /// it; a session whose start fails is ended.
    #[inline(never)]
    pub(crate) fn start_session(&self, nonce: u64, key: u64) -> IpcMessage
    {
        let (handle, slot) = match self.pending(nonce, key)
        {
            Ok(pending) => pending,
            Err(label) => return IpcMessage::new(label),
        };
        match calls::configure_and_start(handle)
        {
            Ok(()) =>
            {
                self.settle(key, slot, Settled::Started);
                std::os::seraph::log!("session {slot} started");
                IpcMessage::new(sl::SUCCESS)
            }
            Err(code) =>
            {
                self.end_session(key, "its start failed");
                self.settle(key, slot, Settled::Pending);
                IpcMessage::builder(sl::CREATE_FAILED).word(0, code).build()
            }
        }
    }

    /// `END_SESSIONS`: refuse every open from now on, and end every session.
    /// A session whose open is still making its leader is retired with the
    /// rest, and its opener destroys the leader once it is made.
    #[inline(never)]
    pub(crate) fn end_sessions(&self) -> IpcMessage
    {
        self.tables().close();
        let mut ended: u64 = 0;
        loop
        {
            let retired = self.tables().retire_first(|_| true);
            let Some(slot) = retired
            else
            {
                break;
            };
            self.end_retired(slot, "the machine is shutting down");
            ended = ended.saturating_add(1);
        }
        std::os::seraph::log!(notice: "every session ended for shutdown ({ended} ended)");
        IpcMessage::builder(sl::SUCCESS).word(0, ended).build()
    }

    /// `RESUME_SESSIONS`: the power-off or reset did not take effect, so
    /// opens are admitted again; the sessions `END_SESSIONS` ended stay ended.
    pub(crate) fn resume_sessions(&self) -> IpcMessage
    {
        self.tables().reopen();
        std::os::seraph::log!(notice: "sessions open again: the machine did not go down");
        IpcMessage::new(sl::SUCCESS)
    }

    // ── Deaths ───────────────────────────────────────────────────────────

    /// End the session of each death the queues hold. An entry whose key
    /// names no live session is of a leader sessiond ended already. The line
    /// says how the leader ended by the reason procmgr gives the process
    /// ([`calls::leader_end`]), not by the entry's: the first entry may be
    /// the main thread's own end, which is the process's only when it is the
    /// first. A drain that may have missed a death, a queue having filled or
    /// the batch not having had room, is followed by a resync.
    pub(crate) fn drain_deaths(&self)
    {
        let mut events: Vec<DeathEvent> = Vec::new();
        let mut missed = false;
        let full = self.deaths().drain(|death| {
            if events.try_reserve(1).is_ok()
            {
                events.push(death);
            }
            else
            {
                missed = true;
            }
        });
        for death in events
        {
            let retired = {
                let mut tables = self.tables();
                tables.retire_session(death.correlator).map(|slot| {
                    let handle = tables.sessions.at(slot).map_or(0, |s| s.handle);
                    (slot, handle)
                })
            };
            let Some((slot, handle)) = retired
            else
            {
                continue;
            };
            let why = if handle != 0 && calls::leader_end(handle, death.exit_reason) == 0
            {
                "its leader exited"
            }
            else
            {
                "its leader ended abnormally"
            };
            self.end_retired(slot, why);
        }
        if full || missed
        {
            self.resync();
        }
    }

    /// End every session whose leader procmgr reports exited: the deaths a
    /// full queue dropped.
    fn resync(&self)
    {
        let mut from = 0;
        loop
        {
            let next = self.tables().sessions.pin_next(from, |s| s.handle != 0);
            let Some((slot, key)) = next
            else
            {
                break;
            };
            let handle = self.tables().sessions.at(slot).map_or(0, |s| s.handle);
            let exited = calls::query_process(handle).is_some_and(|(state, _)| state == EXITED);
            if exited
            {
                self.end_session(key, "its leader ended");
            }
            self.release_session(slot);
            from = slot.saturating_add(1);
        }
    }
}
