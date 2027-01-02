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
//! meanwhile (its interface ended, or `END_SESSIONS`). A session sessiond
//! starts at boot, or restarts, takes its slot the same way, with no
//! interface (`sessiond_table::Tables::open_boot`).

use std::time::{Duration, Instant};

use ipc::gate::Admitted;
use ipc::log_labels::{Class, OwnerId, Scope};
use ipc::procmgr_labels::{OBSERVE_CAUSE_EXITED, OBSERVE_EVENT_END, ObserverEvent};
use ipc::procmgr_process_state::has_ended;
use ipc::{IpcMessage, procmgr_labels, sessiond_labels as sl, vfsd_errors};
use sessiond_config::launch::{Budget, LeaderCreate};
use sessiond_config::profile::{Administration, LogScope, OnExit, Restart, Start};
use sessiond_table::{
    HangUp, Hung, Interface, OwnerStorage, Refused, Session, Settled, Storage, Tables,
    Unregistered, Watched,
};
use syscall::DeathEvent;
use syscall_abi::SyscallError;

use crate::calls::{self, cap_is};
use crate::profiles::LeaderRecord;
use crate::{GROW_TRIES, Sessiond, WAKE_INTERFACE, view};

/// The longest the restart of a session waits for the pressure level to
/// change before it reads the level again.
const PRESSURE_WAIT: Duration = Duration::from_secs(1);

/// How long [`Sessiond::end_sessions`] waits, before it answers, for logd to
/// take the lines sessiond logged (docs/limits.md). A line takes well under a
/// millisecond; a logd that takes none costs the step this much of the margin
/// it keeps after its grace (`policy::SHUTDOWN_DESTROY_MARGIN_MS`).
const SHUTDOWN_LOG_MS: u64 = 100;

/// How long a service thread waits before it waits on a wait set again that
/// holds a revoked end queue and that memory was short to replace
/// (docs/limits.md): short, since the threads serve every other source
/// between two such wakes.
const STRAY_RETRY_MS: u64 = 10;

/// What an open asked that no slot was taken for.
enum Unopened
{
    /// The reply's label refuses it.
    Label(u64),
    /// Image policy binds the profile to no interface of this one's id, or
    /// it starts at boot (`PROFILE_REFUSED`), logged.
    Profile,
    /// A profile it requires has no started session (`NOT_READY`).
    NotReady,
}

/// What a session's start waits for, when it cannot start now.
#[derive(Clone, Copy)]
enum Waits
{
    /// A profile it requires has no started session.
    Requirement,
    /// It uses owner storage, and no mount is at `/data/owners`.
    OwnerStorage,
}

/// Why a start at boot took no session slot.
#[derive(Clone, Copy)]
enum Untaken
{
    /// The start is held for a profile it requires or for owner storage, or
    /// the shutdown step dropped it; why, for the log.
    Unready(&'static str),
    /// The session table has no slot for it and cannot grow.
    Full,
}

/// The budget nodes of a session, made under sessiond's own node.
#[derive(Clone, Copy)]
struct Nodes
{
    /// The session's node.
    session: u64,
    /// The services node, under it.
    services: u64,
    /// The jobs node, under it, to which the leader is charged.
    jobs: u64,
}

/// Why the leader of a session was not made; nothing is left made.
enum Unmade
{
    /// A step failed: the code `CREATE_FAILED` carries, memmgr's,
    /// procmgr's or vfsd's refusal, or 0 for a step of sessiond's own.
    Failed(u64),
    /// The profile uses owner storage, and a loss of `/data/owners`, or
    /// no mount there, explains vfsd's refusal of the owner's root
    /// (`NO_MOUNT`) or was read while the session was opened: the open is
    /// refused `OWNERS_ABSENT`, and a boot start is held for the mount,
    /// its end charging no restart.
    OwnersAbsent,
    /// vfsd refused the owner's root `NO_MOUNT` while its last report finds
    /// the mount there with no loss since, as while the mount's driver
    /// restarts: the open is refused `OWNERS_ABSENT` all the same, and a
    /// boot start's end is charged to its restarts, so their limit and
    /// backoff bound the retries.
    OwnersBusy,
    /// The session was retired meanwhile, by the shutdown step or its
    /// interface's end.
    Retired,
}

/// How [`Sessiond::fill`] found the session it filled in.
enum Filled
{
    /// The entry holds what was made.
    Done,
    /// The session was retired meanwhile; its entry is gone.
    Retired,
    /// The entry holds what was made, an owner root among it, and a loss of
    /// `/data/owners` was read since the root was minted: the session is
    /// refused.
    OwnersLost,
}

/// Log that the making of the session in `slot` has done `step`. The calls it makes
/// to memmgr, procmgr, vfsd and logd carry no timeout, so one that never returns
/// stops it without a word: that call is among those between the step of its last
/// line and the step of the line that would come next, which can be several. Its
/// calls to the view service are bounded (`view::INIT_TIMEOUT_MS` and its like).
#[inline(never)]
fn log_step(slot: usize, step: &str)
{
    std::os::seraph::log!("session {slot}: {step}");
}

impl Sessiond
{
    // ── Interfaces ───────────────────────────────────────────────────────

    /// `REGISTER_INTERFACE`: `data[0]` the nonce, the interface a local
    /// console's when the badge carries the console right, `caps[0]` the end
    /// queue's RECV cap, kept on success.
    #[inline(never)]
    pub(crate) fn register(&self, msg: &Admitted<'_, sl::ServiceOp>, caps: &mut [u64])
    -> IpcMessage
    {
        let nonce = msg.word(0);
        let console = msg.rights().contains(sl::CONSOLE_AUTHORITY);
        let id = sl::interface_id(msg.rights());
        let queue = caps.first().copied().unwrap_or(0);
        if !cap_is(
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
        // Pinned, so that the queue's capability stays while it is used below,
        // though a wake left over from the slot's last interface has another
        // thread end this one meanwhile.
        let registered = self.tables().register_pinned(Interface {
            badge: msg.badge(),
            nonce,
            end_queue: queue,
            console,
            id,
        });
        let (key, slot) = match registered
        {
            Ok(registered) => registered,
            Err(Unregistered::Nonce) => return IpcMessage::new(sl::INVALID_ARGUMENT),
            Err(Unregistered::Quota | Unregistered::Full) =>
            {
                return IpcMessage::new(sl::TABLE_FULL);
            }
        };
        let wake = WAKE_INTERFACE.saturating_add(u64::try_from(slot).unwrap_or(0));
        // The entry holds the cap from here on: its last pin deletes it.
        if let Some(cap) = caps.first_mut()
        {
            *cap = 0;
        }
        let watched = {
            let deaths = self.deaths();
            sessiond_table::watch_end_queue(
                || deaths.add_member(queue, wake).is_ok(),
                || self.tables().interfaces.get(key).is_some(),
                || {
                    let _ = deaths.remove_member(queue);
                },
            )
        };
        if watched == Watched::Refused
        {
            // An open may have found the interface meanwhile: end it as an
            // interface that ended, its sessions with it.
            self.end_interface(key);
        }
        self.release_interface(slot);
        if watched != Watched::Added
        {
            return IpcMessage::new(sl::INVALID_ARGUMENT);
        }
        std::os::seraph::log!(
            "interface {slot} registered as {}{}",
            id.unwrap_or("no interface id"),
            if console { ", console" } else { "" }
        );
        IpcMessage::new(sl::SUCCESS)
    }

    /// The end queue of the interface in `slot` is ready: an entry is the
    /// interface's end, which ends its sessions. A wake for a slot with no
    /// live interface, or whose interface's queue is empty, is of a queue whose
    /// capability its interface revoked, so it could not leave the wait set,
    /// which wakes for it as long as the queue holds an entry, under the badge
    /// of the slot a later interface may have taken: the set is replaced
    /// without it.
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
            // Nothing is replaced when the interface is ending and another
            // thread has yet to take its queue out.
            self.drop_strays();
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
            // The end, or a queue sessiond can no longer read, whose
            // interface revoked it.
            _ => true,
        };
        if ended
        {
            self.end_interface(key);
        }
        self.release_interface(pin);
        if !ended
        {
            // Nothing is replaced when another thread took the wake's entry.
            self.drop_strays();
        }
    }

    /// Replace the wait set when it holds a source that could not be taken out
    /// of it, and wait `STRAY_RETRY_MS` when memory is short for the new set:
    /// the source wakes the threads again.
    fn drop_strays(&self)
    {
        let dropped = self.deaths().drop_strays();
        if dropped.is_err()
        {
            let _ = syscall::thread_sleep(STRAY_RETRY_MS);
        }
    }

    /// The wait set to wait on next, once every interface whose end queue the
    /// last replacement of the set could not carry is ended: its holder revoked
    /// the queue or waits on it itself, so its end would wake no thread.
    pub(crate) fn wait_set(&self) -> u64
    {
        loop
        {
            let deaths = self.deaths();
            let Some(wake) = deaths.take_lost()
            else
            {
                return deaths.ws_cap();
            };
            // The set's own sources are sessiond's to revoke, so only an
            // interface's queue is lost.
            let Some(slot) = wake.checked_sub(WAKE_INTERFACE)
            else
            {
                std::os::seraph::log!(error: "the wait set lost its source {wake}");
                continue;
            };
            let key = usize::try_from(slot)
                .ok()
                .and_then(|slot| self.tables().interfaces.key_at(slot));
            // Held until the key is read: the queue is in the set's account
            // until its interface's end takes it out, before the slot is free.
            // An interface another thread is ending has no key here.
            drop(deaths);
            if let Some(key) = key
            {
                std::os::seraph::log!(warn: "an interface's end queue is out of reach: it counts as ended");
                self.end_interface(key);
            }
        }
    }

    /// Give up a pin on the interface in `slot`, and delete its end queue's
    /// capability when that gives the entry back; its end took the queue out
    /// of the wait set ([`Self::end_interface`]).
    fn release_interface(&self, slot: usize)
    {
        let entry = self.tables().interfaces.unpin(slot);
        if let Some(interface) = entry
        {
            let _ = syscall::cap_delete(interface.end_queue);
        }
    }

    /// Retire the interface `key` names, take its end queue out of the wait
    /// set, and end each of its sessions. The queue goes first, so entries left
    /// in it wake no thread meanwhile, and a registration that takes the slot,
    /// free once the last pin is given up, finds the set's place free.
    fn end_interface(&self, key: u64)
    {
        let Some(pin) = self.tables().interfaces.retire(key)
        else
        {
            return;
        };
        let queue = self.tables().interfaces.at(pin).map(|i| i.end_queue);
        if let Some(queue) = queue
        {
            // A failure leaves a queue no capability names in the set, which
            // its next wake replaces ([`Self::interface_woke`]).
            let _ = self.deaths().remove_member(queue);
        }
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

    /// `OPEN_SESSION`: the words the nonce and the profile's name block,
    /// `caps[0]` the relay, moved to procmgr with the leader's create, or
    /// deleted.
    #[inline(never)]
    pub(crate) fn open(&self, msg: &Admitted<'_, sl::ServiceOp>, caps: &mut [u64]) -> IpcMessage
    {
        let Some((nonce, name, len)) = sl::unpack_open(msg.words())
        else
        {
            return IpcMessage::new(sl::INVALID_ARGUMENT);
        };
        let name = name.get(..len).unwrap_or_default();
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
        let (key, slot, profile, recovered) = match self.take_slot((msg.badge(), nonce), name)
        {
            Ok(taken) => taken,
            Err(Unopened::Label(label)) => return IpcMessage::new(label),
            Err(Unopened::Profile) =>
            {
                std::os::seraph::log!(
                    warn: "an open of profile {:?} refused: image policy does not bind it to the interface",
                    String::from_utf8_lossy(name)
                );
                return IpcMessage::new(sl::PROFILE_REFUSED);
            }
            Err(Unopened::NotReady) => return IpcMessage::new(sl::NOT_READY),
        };
        if let Some(cap) = caps.first_mut()
        {
            *cap = 0;
        }
        match self.create_leader(key, slot, (profile, Class::Interactive), relay)
        {
            Ok(()) if recovered =>
            {
                let recovery = self.loaded.record(profile).map_or("", |r| r.name.as_str());
                std::os::seraph::log!(
                    "session {slot} of profile {recovery} opened as the recovery console in place of {}: no mount is at /data/owners",
                    String::from_utf8_lossy(name)
                );
                IpcMessage::builder(sl::SUCCESS)
                    .word(0, key)
                    .word(1, sl::OPENED_RECOVERY)
                    .build()
            }
            Ok(()) =>
            {
                std::os::seraph::log!(debug: "session {slot} opened");
                IpcMessage::builder(sl::SUCCESS)
                    .word(0, key)
                    .word(1, sl::OPENED_ASKED)
                    .build()
            }
            Err(Unmade::Failed(code)) =>
            {
                std::os::seraph::log!(warn: "session not opened, code={code:#x}");
                IpcMessage::builder(sl::CREATE_FAILED).word(0, code).build()
            }
            Err(Unmade::OwnersAbsent | Unmade::OwnersBusy) => IpcMessage::new(sl::OWNERS_ABSENT),
            Err(Unmade::Retired) => IpcMessage::new(sl::SHUTTING_DOWN),
        }
    }

    /// The recovery console of the interface of the id `id`: the profile
    /// image policy names it, when sessiond took it (`check_profile` refuses
    /// one that starts at boot or uses owner storage).
    fn recovery(&self, id: Option<&str>) -> Option<usize>
    {
        let id = id?;
        self.loaded.all().position(|record| {
            record.recovers(id)
                && record.start == Start::Open
                && record.owner_storage == OwnerStorage::Unused
        })
    }

    /// The profile named `name` that an interface of the id `id` may open:
    /// one image policy binds to that id that starts on an open.
    fn openable(&self, id: Option<&str>, name: &[u8]) -> Option<usize>
    {
        let id = id?;
        let profile = self.loaded.find(name)?;
        let record = self.loaded.record(profile)?;
        (record.start == Start::Open && record.binds(id)).then_some(profile)
    }

    /// Take a session slot of the profile `name` for the interface `named`
    /// names by its badge and nonce, growing the session table when it has no
    /// slot free to that interface: the key, the slot, pinned for the caller,
    /// the profile's index, and whether it is the interface's recovery
    /// console, opened in its place, or what refuses the open. A profile that
    /// waits for owner storage is opened as the interface's recovery console,
    /// or refused `OWNERS_ABSENT` when image policy names none
    /// (docs/session-supervision.md § Session end, Loss of owners' storage).
    fn take_slot(
        &self,
        named: (u64, u64),
        name: &[u8],
    ) -> Result<(u64, usize, usize, bool), Unopened>
    {
        let label = Unopened::Label;
        for _ in 0..GROW_TRIES
        {
            let wanted = {
                let mut tables = self.tables();
                let interface = tables
                    .interface_of(named.0, named.1)
                    .ok_or(label(sl::UNKNOWN_INTERFACE))?;
                let id = tables.interfaces.get(interface).and_then(|i| i.id);
                let asked = self.openable(id, name).ok_or(Unopened::Profile)?;
                let profile = match self.waits(&tables, asked)
                {
                    Some(Waits::Requirement) => return Err(Unopened::NotReady),
                    Some(Waits::OwnerStorage) =>
                    {
                        let recovery = self.recovery(id).ok_or(label(sl::OWNERS_ABSENT))?;
                        if self.waits(&tables, recovery).is_some()
                        {
                            return Err(Unopened::NotReady);
                        }
                        recovery
                    }
                    None => asked,
                };
                let rank = self.loaded.record(profile).map_or(0, |r| r.rank);
                match tables.open(interface, profile, rank)
                {
                    Ok(key) =>
                    {
                        let slot = tables.sessions.pin(key).ok_or(label(sl::TABLE_FULL))?;
                        return Ok((key, slot, profile, profile != asked));
                    }
                    Err(Refused::Full) =>
                    {
                        tables.room_wanted(interface).ok_or(label(sl::TABLE_FULL))?
                    }
                    Err(Refused::Closing) => return Err(label(sl::SHUTTING_DOWN)),
                    Err(Refused::UnknownInterface) => return Err(label(sl::UNKNOWN_INTERFACE)),
                    Err(Refused::Quota) => return Err(label(sl::TABLE_FULL)),
                }
            };
            self.grow(wanted).ok_or(label(sl::TABLE_FULL))?;
        }
        Err(label(sl::TABLE_FULL))
    }

    /// What a session of the profile `profile` waits for before it starts:
    /// `None` when the owner storage it uses is present and each profile it
    /// requires has a started session. The owner storage is asked first, so
    /// an open of a profile that uses it is answered with the recovery
    /// console while no mount is at `/data/owners`, whatever its
    /// requirements, which wait for the mount too when they use it.
    fn waits(&self, tables: &Tables, profile: usize) -> Option<Waits>
    {
        let Some(record) = self.loaded.record(profile)
        else
        {
            return Some(Waits::Requirement);
        };
        if !tables.may_start(&[], record.owner_storage)
        {
            Some(Waits::OwnerStorage)
        }
        else if !tables.may_start(&record.requires, OwnerStorage::Unused)
        {
            Some(Waits::Requirement)
        }
        else
        {
            None
        }
    }

    /// Grow the session table to `wanted` slots: the room made outside the
    /// lock, installed under it, and the old room freed outside it again;
    /// `None` when the room cannot be made.
    fn grow(&self, wanted: usize) -> Option<()>
    {
        let room = Storage::with_capacity(wanted)?;
        let old = self.tables().sessions.adopt(room);
        drop(old);
        Some(())
    }

    /// Take a session slot of the profile `profile`, which starts at boot,
    /// with no interface, growing the session table when it has no slot free:
    /// the key and the slot, pinned for the caller, or why none was taken
    /// ([`Untaken`]).
    fn take_boot_slot(&self, profile: usize) -> Result<(u64, usize), Untaken>
    {
        let rank = self.loaded.record(profile).map_or(0, |r| r.rank);
        for _ in 0..GROW_TRIES
        {
            let wanted = {
                let mut tables = self.tables();
                match self.waits(&tables, profile)
                {
                    Some(Waits::Requirement) =>
                    {
                        tables.hold_start(profile);
                        return Err(Untaken::Unready(
                            "it waits for a profile it requires to start",
                        ));
                    }
                    Some(Waits::OwnerStorage) =>
                    {
                        tables.hold_start(profile);
                        return Err(Untaken::Unready("it waits for /data/owners to be mounted"));
                    }
                    None => (),
                }
                match tables.open_boot(profile, rank)
                {
                    Ok(key) =>
                    {
                        let slot = tables.sessions.pin(key).ok_or(Untaken::Full)?;
                        return Ok((key, slot));
                    }
                    Err(Refused::Closing) =>
                    {
                        return Err(Untaken::Unready("the machine is shutting down"));
                    }
                    Err(_) => tables.room_wanted_boot(profile).ok_or(Untaken::Full)?,
                }
            };
            self.grow(wanted).ok_or(Untaken::Full)?;
        }
        Err(Untaken::Full)
    }

    /// Start a session of the profile `profile`, which starts at boot: its
    /// leader made with no relay and no stdio, then started at once. A
    /// session not started is logged, and ended. A start refused a slot is
    /// charged as an end is, so it comes again after the backoff while the
    /// profile has a restart left, and closes the profile's endpoints
    /// otherwise; one the shutdown step dropped closes them
    /// ([`Self::close_dropped`]).
    pub(crate) fn start_boot(&self, profile: usize)
    {
        let name = self.loaded.record(profile).map_or("", |r| r.name.as_str());
        let (key, slot) = match self.take_boot_slot(profile)
        {
            Ok(taken) => taken,
            Err(Untaken::Unready(why)) =>
            {
                std::os::seraph::log!(warn: "profile {name} not started: {why}");
                self.close_dropped();
                return;
            }
            Err(Untaken::Full) =>
            {
                std::os::seraph::log!(warn: "profile {name} not started: the session table is full and cannot grow");
                self.charge_unopened(profile);
                return;
            }
        };
        match self.create_leader(key, slot, (profile, Class::Server), 0)
        {
            Ok(()) => (),
            Err(Unmade::Failed(code)) =>
            {
                std::os::seraph::log!(warn: "profile {name} not started, code={code:#x}");
                return;
            }
            Err(Unmade::OwnersAbsent) =>
            {
                // vfsd's loss reached the open before sessiond read it: the
                // start waits for the mount, as one held before its open does.
                // The mount may have returned since, before the start was held,
                // so its notice found no start to take: the boot thread is
                // told to look again.
                self.tables().hold_start(profile);
                self.changed.notify_all();
                self.close_dropped();
                std::os::seraph::log!(warn: "profile {name} not started: it waits for /data/owners to be mounted");
                return;
            }
            Err(Unmade::OwnersBusy) =>
            {
                std::os::seraph::log!(warn: "profile {name} not started: vfsd cannot serve /data/owners yet");
                return;
            }
            Err(Unmade::Retired) =>
            {
                std::os::seraph::log!(warn: "profile {name} not started: its session was retired");
                return;
            }
        }
        let Ok((handle, slot)) = self.claim(key, 0)
        else
        {
            // Ended or hung up since it was made: its end is, or will be,
            // charged as any other.
            std::os::seraph::log!(warn: "profile {name} not started: its session ended or was hung up");
            return;
        };
        match self.start_claimed(key, handle, slot)
        {
            Ok(()) => std::os::seraph::log!("session {slot} of profile {name} started at boot"),
            Err(code) => std::os::seraph::log!(warn: "profile {name} not started, code={code:#x}"),
        }
    }

    /// The boot thread: start every boot profile in start order, then start
    /// each profile whose start waits for one it requires once that one has
    /// started, and restart each session whose profile has a restart due,
    /// once the pressure level is below critical. Never returns.
    pub(crate) fn run_boot(&'static self) -> !
    {
        for &profile in &self.loaded.order
        {
            self.start_boot(profile);
        }
        // The statement is read once the image's boot profiles have
        // started, the console among them, and on a thread of its own, so a
        // reader's run delays no restart; under the services layer's hold
        // only `READ_STATEMENT` reads it.
        if !self.hold
            && let Err(e) = crate::headroom::spawn(crate::headroom::Thread::Statement, move || {
                self.read_at_boot();
            })
        {
            std::os::seraph::log!(warn: "statement thread not started, no statement is read: {e}");
        }
        loop
        {
            let profile = self.next_start();
            // The wait for the level to fall is not charged: a restart is
            // spent already, and the backoff has passed.
            while std::os::seraph::memory_pressure()
                == Some(std::os::seraph::MemoryPressure::Critical)
            {
                if let Err(e) = std::os::seraph::wait_memory_pressure(Some(PRESSURE_WAIT))
                    && e.kind() != std::io::ErrorKind::TimedOut
                {
                    std::thread::sleep(PRESSURE_WAIT);
                }
            }
            self.start_boot(profile);
        }
    }

    /// Wait until a boot profile's start is due, and take it: the index of
    /// its profile. A start that waits for a profile it requires is due once
    /// each has a started session, which [`Self::settle`] notifies, and one
    /// that waits for owner storage once vfsd reports `/data/owners` mounted
    /// again, which [`Self::owners_woke`] notifies; a restart once its
    /// backoff has passed.
    fn next_start(&self) -> usize
    {
        loop
        {
            // Read before the lock, which no syscall is made under.
            let now = crate::deadline::now_ms(self.epoch);
            let mut tables = self.tables();
            let ready = tables.take_ready(|profile| {
                self.loaded
                    .record(profile)
                    .map_or((&[][..], OwnerStorage::Unused), |r| {
                        (r.requires.as_slice(), r.owner_storage)
                    })
            });
            if let Some(profile) = ready.or_else(|| tables.take_due_restart(now))
            {
                return profile;
            }
            let wait = tables.next_restart().map(|due| due.saturating_sub(now));
            self.wait_changed(tables, wait);
        }
    }

    /// Wait on [`Self::changed`] with `tables`, the tables' lock, which the
    /// wait gives up and takes again, for at most `ms` milliseconds when
    /// `ms` is `Some`; the lock is given up on return.
    fn wait_changed(&self, tables: std::sync::MutexGuard<'_, Tables>, ms: Option<u64>)
    {
        let taken = match ms
        {
            Some(ms) => self
                .changed
                .wait_timeout(tables, Duration::from_millis(ms))
                .map_or_else(|e| e.into_inner().0, |(t, _)| t),
            None => self
                .changed
                .wait(tables)
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        };
        drop(taken);
    }

    /// Close the endpoints the profile `profile`, whose record is `record`,
    /// declares, logged when it declares any.
    fn close_endpoints(&self, profile: usize, record: &crate::profiles::Record)
    {
        if self.endpoints.close(profile)
        {
            std::os::seraph::log!(
                "profile {} will not restart: its endpoints are closed",
                record.name
            );
        }
    }

    /// Close the endpoints of each profile whose start the shutdown step
    /// dropped ([`Tables::take_dropped`]): it will not start again, also when
    /// the machine does not go down.
    fn close_dropped(&self)
    {
        loop
        {
            let dropped = self.tables().take_dropped();
            let Some(profile) = dropped
            else
            {
                return;
            };
            if let Some(record) = self.loaded.record(profile)
            {
                self.close_endpoints(profile, record);
            }
        }
    }

    /// Charge the end of a session of the profile `profile` to its
    /// restarts, logged when a restart is now due, and renew its endpoints
    /// when it restarts and its `endpoint_restart` is `revoke`
    /// (`endpoints::Endpoints::renew`), before the restart is made due or its
    /// start held, so no session of it opens on the originals the renewal
    /// revokes. An end of a session of a profile that
    /// uses owner storage, hung up for the loss of `/data/owners`
    /// (`HangUp::OwnersLost`) or ended while no mount is there, is charged to no
    /// restart: its start is held for the mount's return
    /// ([`Tables::hold_start`]), so a server is not spent by the loss of
    /// storage it has no part in. A profile that will not restart again,
    /// having no restart left or the shutdown step begun, is closed: its
    /// declared endpoints' originals are revoked
    /// (`endpoints::Endpoints::close`).
    pub(crate) fn charge_restart(&self, profile: usize, hung_up: HangUp)
    {
        let Some(record) = self.loaded.record(profile)
        else
        {
            return;
        };
        let Some(restart) = record.restart.filter(|_| record.start == Start::Boot)
        else
        {
            self.close_endpoints(profile, record);
            return;
        };
        // Renewed before the restart is made due or its start held, and
        // outside the tables' lock, so the boot thread opens the next session
        // on the new originals; when no restart follows, the close revokes
        // them.
        if self.endpoints.renew(profile, record)
        {
            std::os::seraph::log!(
                "profile {}'s endpoints renewed: its clients resolve them again",
                record.name
            );
        }
        if record.owner_storage == OwnerStorage::Used
        {
            let held = {
                let mut tables = self.tables();
                let held = !tables.is_closing()
                    && (hung_up == HangUp::OwnersLost || !tables.owners_present());
                if held
                {
                    tables.hold_start(profile);
                }
                let left = held.then(|| tables.restarts.get(profile).map_or(0, |r| r.left));
                drop(tables);
                left
            };
            if let Some(left) = held
            {
                std::os::seraph::log!(
                    "profile {} restarts once /data/owners is mounted again, uncharged ({left} restarts left)",
                    record.name
                );
                return;
            }
        }
        self.charge(profile, record, restart);
    }

    /// Charge a start of the profile `profile` that was refused a session
    /// slot to its restarts, as its session's end is charged but for the
    /// renewal of its endpoints, which no session received on, and have the
    /// boot thread wait for the restart it makes due.
    fn charge_unopened(&self, profile: usize)
    {
        let Some(record) = self.loaded.record(profile)
        else
        {
            return;
        };
        match record.restart.filter(|_| record.start == Start::Boot)
        {
            Some(restart) => self.charge(profile, record, restart),
            None => self.close_endpoints(profile, record),
        }
        self.changed.notify_all();
    }

    /// Spend one of the restarts of the profile `profile`, whose record is
    /// `record` and restart rule `restart`, and make the next start due after
    /// its backoff, logged; with none left, or the shutdown step begun, close
    /// its endpoints.
    fn charge(&self, profile: usize, record: &crate::profiles::Record, restart: Restart)
    {
        let now = crate::deadline::now_ms(self.epoch);
        let (left, spent) = {
            let mut tables = self.tables();
            let charged = tables.charge_restart(profile, now, restart.backoff_ms);
            let left = charged.then(|| tables.restarts.get(profile).map_or(0, |r| r.left));
            (left, !charged && tables.restarts_spent(profile))
        };
        if spent
        {
            self.close_endpoints(profile, record);
        }
        if let Some(left) = left
        {
            std::os::seraph::log!(
                "profile {} restarts in {} ms ({left} restarts left)",
                record.name,
                restart.backoff_ms
            );
        }
    }

    /// End the session `key` names, in `slot`, before anything of it is
    /// made, for `why`: the relay `relay` (0 for none) is deleted and the
    /// pin given up.
    fn unmade_before(&self, key: u64, slot: usize, relay: u64, why: &str) -> Unmade
    {
        if relay != 0
        {
            let _ = syscall::cap_delete(relay);
        }
        self.end_session(key, why);
        self.release_session(slot);
        Unmade::Failed(0)
    }

    /// Make what the session `key` names runs on, of the profile `profile`,
    /// in `slot`, busy and pinned for the caller, in this order: its budget
    /// nodes; its vfsd endpoint and root, its record charged to the services
    /// node (`vfsd::Vfsd::open`), and its owner root ([`Self::open_vfsd`]);
    /// its log endpoint, of the origin class `class` ([`Self::open_logd`]);
    /// its tree creator, when the profile's `trust` rule names the machine
    /// scope, image policy admits the machine's statement and procmgr takes it
    /// (`crate::trust`); its view service, started and its view composed, with
    /// the machine set when the tree holds the statement
    /// (`Sessiond::start_view`), and its log source the session's endpoint
    /// with the service flag; and its leader, with the death relay `relay` (0
    /// for none), charged to the jobs node ([`Self::make_leader`]); the view
    /// service and the leader on the tree creator when there is one. The view
    /// comes before the leader, since an app leader is created from the row
    /// the view resolves and installed with the view's root. Then configure
    /// the leader's tree (a job root, the no-opt-out mark when the profile
    /// denies the opt-out, the unsealed mark when it allows unsealed code, and
    /// its log source the session's endpoint), fill the entry with what was
    /// made and the job-root capability, and observe the leader; the pin is
    /// given up whatever the outcome. On an error nothing is left made, and
    /// the relay is deleted or posted ([`Unmade`]).
    #[inline(never)]
    fn create_leader(
        &self,
        key: u64,
        slot: usize,
        (profile, class): (usize, Class),
        relay: u64,
    ) -> Result<(), Unmade>
    {
        let Some(record) = self.loaded.record(profile)
        else
        {
            return Err(self.unmade_before(key, slot, relay, "its profile is gone"));
        };
        if !crate::headroom::hold()
        {
            return Err(self.unmade_before(key, slot, relay, "sessiond's CSpace was not funded"));
        }
        self.endpoints.replenish(profile, record);
        let options = LeaderCreate {
            private_image: record.private_image,
            relay: relay != 0,
            priority: calls::LEADER_PRIORITY,
        };
        let nodes = make_nodes(record.budget).map_err(|code| {
            let _ = self.unmade_before(key, slot, relay, "its budget nodes were not made");
            Unmade::Failed(code)
        })?;
        // Read before the owner root is minted: a loss read after it refuses
        // the session when its entry is filled in.
        let losses = self.tables().owners_losses();
        let (vfsd, owner_root) = self.open_vfsd(key, slot, record, &nodes, relay, losses)?;
        let opened = Session {
            node: nodes.session,
            services_node: nodes.services,
            jobs_node: nodes.jobs,
            vfsd_endpoint: vfsd.endpoint,
            vfsd_parent: vfsd.parent,
            vfsd_session: vfsd.session,
            vfsd_root: vfsd.root,
            owner_root,
            ..Session::default()
        };
        let opened = self.open_logd(key, slot, (record, class), &opened, relay)?;
        let viewed = self.open_tree_view(key, slot, record, &opened, relay)?;
        // Derived last, so no failure before leaves a parent no entry holds.
        let viewed = Session {
            held: self.endpoints.open(profile, record, key, slot),
            ..viewed
        };
        let handle = self
            .make_leader((profile, record), &viewed, relay, options)
            .map_err(|code| {
                self.finish(&viewed);
                self.end_session(key, "its leader was not made");
                self.release_session(slot);
                Unmade::Failed(code)
            })?;
        // Each create of the leader starts a job of its own, which the
        // job-root capability lists and destroys (§ Stop Sources).
        let marked = crate::logd::source(viewed.log_parent).and_then(|log| {
            calls::mark_job_root(
                self.session_creator,
                handle,
                (record.opt_out(), record.unsealed()),
                log,
            )
        });
        let jobs = *marked.as_ref().unwrap_or(&0);
        let made = Session {
            handle,
            jobs,
            ..viewed
        };
        match self.fill(key, &made, losses)
        {
            Filled::Done => (),
            Filled::Retired =>
            {
                calls::destroy_process(handle);
                self.finish(&made);
                self.release_session(slot);
                return Err(Unmade::Retired);
            }
            Filled::OwnersLost =>
            {
                self.end_held(key, "/data/owners was lost while it was opened");
                self.release_session(slot);
                return Err(Unmade::OwnersAbsent);
            }
        }
        // An end of the view service before the entry was filled in found no
        // view to hang up, and a full queue may have dropped one the resync,
        // which visits filled-in entries alone, could not find: ask procmgr.
        let view_exited =
            calls::query_process(made.view.handle).is_some_and(|(state, _)| has_ended(state));
        if let Err(code) = marked
        {
            self.end_session(key, "its leader's tree was not configured");
            self.release_session(slot);
            return Err(Unmade::Failed(code));
        }
        if let Err((why, code)) = self.connect_leader((key, slot), record, &made)
        {
            self.end_session(key, why);
            self.release_session(slot);
            return Err(Unmade::Failed(code));
        }
        if view_exited && self.hang_up(key, slot, HangUp::Other)
        {
            std::os::seraph::log!(warn: "session {slot} hung up: its view service ended");
        }
        self.settle(key, slot, Settled::Pending);
        Ok(())
    }

    /// Connect the leader of the session `key`, in `slot`, of the profile `record`,
    /// made as `made` holds: observe it, and hand the view service an
    /// installer over it, with which it installs the views of the leader's
    /// children. Why it failed, as the session's end states it, and the code
    /// its create carries otherwise.
    fn connect_leader(
        &self,
        (key, slot): (u64, usize),
        record: &crate::profiles::Record,
        made: &Session,
    ) -> Result<(), (&'static str, u64)>
    {
        log_step(slot, "its leader is made and its tree configured");
        self.watch(key, made.handle)
            .map_err(|_| ("its leader could not be observed", 0))?;
        crate::view::adopt_leader(
            self.session_creator,
            made.view.request,
            made.handle,
            &record.name,
        )
        .map_err(|code| ("its view service did not adopt its leader", code))?;
        log_step(slot, "its leader is observed and adopted");
        Ok(())
    }

    /// Open the session `key`'s vfsd endpoint on its services node and,
    /// when the profile `record` uses owner storage, have vfsd mint the
    /// root of its owner's directory under `/data/owners` on it
    /// (`OWNER_ROOT`), which vfsd makes on the owner's first session:
    /// what was opened and that root (0 for none), which sessiond holds and
    /// the leader is not given. When either fails, the relay `relay` (0 for
    /// none) is deleted, the budget nodes `nodes` released, the session
    /// ended and its slot `slot` released. When vfsd reports no mount at
    /// `/data/owners` (`NO_MOUNT`), sessiond reads vfsd's state of the mount
    /// at once ([`Self::owners_refresh`]): a loss read since the report that
    /// counted `losses`, or no mount, explains the refusal, which is
    /// [`Unmade::OwnersAbsent`] and charges no restart; otherwise it is
    /// [`Unmade::OwnersBusy`], charged. Any other refusal is the code to
    /// reply.
    fn open_vfsd(
        &self,
        key: u64,
        slot: usize,
        record: &crate::profiles::Record,
        nodes: &Nodes,
        relay: u64,
        losses: u64,
    ) -> Result<(crate::vfsd::Opened, u64), Unmade>
    {
        let unmade = |why: &str, held: bool| {
            if relay != 0
            {
                let _ = syscall::cap_delete(relay);
            }
            self.finish(&Session {
                node: nodes.session,
                services_node: nodes.services,
                jobs_node: nodes.jobs,
                ..Session::default()
            });
            if held
            {
                self.end_held(key, why);
            }
            else
            {
                self.end_session(key, why);
            }
            self.release_session(slot);
        };
        let opened = self.vfsd.open(nodes.services).map_err(|code| {
            unmade("its vfsd endpoint was not opened", false);
            Unmade::Failed(code)
        })?;
        if record.owner_storage == OwnerStorage::Unused
        {
            return Ok((opened, 0));
        }
        match self
            .vfsd
            .owner_root(opened.session, record.owner.to_bytes())
        {
            Ok(root) => Ok((opened, root)),
            Err(code) =>
            {
                self.vfsd.close(&opened, &[opened.root]);
                if code == vfsd_errors::NO_MOUNT
                {
                    if self.owners_refresh(losses)
                    {
                        unmade("no mount is at /data/owners", true);
                        Err(Unmade::OwnersAbsent)
                    }
                    else
                    {
                        unmade(
                            "vfsd refused its owner's root while the mount is there",
                            false,
                        );
                        Err(Unmade::OwnersBusy)
                    }
                }
                else
                {
                    unmade("its owner's root was not made", false);
                    Err(Unmade::Failed(code))
                }
            }
        }
    }

    /// Open the session `key`'s log endpoint, of the profile `record` and the
    /// origin class `class` (`logd::Logd::open`): `opened`, what was made for
    /// the session so far, with the endpoint. When it fails, the
    /// relay `relay` (0 for none) is deleted, what `opened` holds deleted,
    /// the session ended and its slot `slot` released, and the code
    /// `CREATE_FAILED` carries is 0: logd's code is logged.
    fn open_logd(
        &self,
        key: u64,
        slot: usize,
        (record, class): (&crate::profiles::Record, Class),
        opened: &Session,
        relay: u64,
    ) -> Result<Session, Unmade>
    {
        log_step(slot, "its vfsd endpoint is open");
        match self.logd.open(
            class,
            record.owner.to_bytes(),
            &record.name,
            self.read_scope(record),
        )
        {
            Ok(log) => Ok(Session {
                log_endpoint: log.endpoint,
                log_parent: log.parent,
                ..*opened
            }),
            Err(code) =>
            {
                std::os::seraph::log!(warn: "logd refused a session's log endpoint, code {code:#x}");
                if relay != 0
                {
                    let _ = syscall::cap_delete(relay);
                }
                self.finish(opened);
                self.end_session(key, "its log endpoint was not opened");
                self.release_session(slot);
                Err(Unmade::Failed(0))
            }
        }
    }

    /// The read scope of a session of the profile `record`, as its
    /// `log_scope` names it (`LogScope::read_scope`), each profile a
    /// `sessions` scope names resolved to its owner among the profiles
    /// sessiond holds, image or machine; a name of none is logged and adds no
    /// owner.
    fn read_scope(&self, record: &crate::profiles::Record) -> Scope
    {
        LogScope::of_value(&record.log_scope).read_scope(OwnerId(record.owner.to_bytes()), |name| {
            let owner = self
                .loaded
                .all()
                .find(|named| named.name == name)
                .map(|named| OwnerId(named.owner.to_bytes()));
            if owner.is_none()
            {
                std::os::seraph::log!(
                    warn: "profile {}: log_scope names {name}, which no profile is",
                    record.name
                );
            }
            owner
        })
    }

    /// Give the session `key` names, in `slot`, of the profile `record`, its
    /// tree creator, when the profile's `trust` names the machine scope,
    /// image policy admits the machine's statement and procmgr takes it
    /// (`crate::trust`), and start its view service
    /// ([`Self::open_view`]), with the machine set when its tree holds the
    /// statement: `opened`, what was made for the session so far, with the
    /// two. The statement is open, and its permit taken, until the view
    /// service has read the machine set. On an error as `Self::open_view`.
    fn open_tree_view(
        &self,
        key: u64,
        slot: usize,
        record: &crate::profiles::Record,
        opened: &Session,
        relay: u64,
    ) -> Result<Session, Unmade>
    {
        log_step(slot, "its log endpoint is open");
        // A session whose profile excludes the machine scope reads nothing
        // of the statement: no set, and no machine set in its view.
        let statement = if record.trust.machine
        {
            self.trust.open()
        }
        else
        {
            None
        };
        let tree = statement
            .as_ref()
            .and_then(|statement| statement.extend(self.session_creator, opened.node))
            .unwrap_or(0);
        let made = Session { tree, ..*opened };
        let machine = statement.as_ref().filter(|_| tree != 0);
        let view = self.open_view(key, slot, record, &made, relay, machine)?;
        log_step(slot, "its view service serves its view");
        Ok(Session { view, ..made })
    }

    /// Start the view service of the session `key` names, in `slot`, of the
    /// profile `record` (`Sessiond::start_view`), in the services node of
    /// `made`, what was made for the session so far, over its vfsd root and
    /// owner root, its session-scratch node under the jobs node of `made`, on
    /// its creator ([`Self::creator`]), with the machine set of `machine`,
    /// the statement open for its tree when it holds one, and, for a profile
    /// whose `administration` names the machine, the crash-read capability
    /// vfsd mints on the session's vfsd session ([`Self::crash_read`]). When it fails, the
    /// relay `relay` (0 for none) is deleted, what `made` holds deleted, the
    /// session ended and its slot released, and the code `CREATE_FAILED`
    /// carries returned.
    fn open_view(
        &self,
        key: u64,
        slot: usize,
        record: &crate::profiles::Record,
        made: &Session,
        relay: u64,
        machine: Option<&crate::trust::Opened<'_>>,
    ) -> Result<sessiond_table::ViewCaps, Unmade>
    {
        let crash = self.crash_read(made.vfsd_session, record);
        let roots = (made.vfsd_root, made.owner_root, made.log_parent, crash);
        let nodes = (made.services_node, made.jobs_node);
        let spaces = crate::spaces::roots(&self.vfsd, &self.loaded, made.vfsd_session, record);
        let started = self.start_view(
            key,
            record,
            nodes,
            (roots, &spaces),
            (self.creator(made), machine),
        );
        // The view service holds copies; each root ends with the session's
        // vfsd session wherever it went (`vfsd::Vfsd::close`).
        for &(_, root) in &spaces
        {
            let _ = syscall::cap_delete(root);
        }
        if crash != 0
        {
            let _ = syscall::cap_delete(crash);
        }
        started.map_err(|code| {
            if relay != 0
            {
                let _ = syscall::cap_delete(relay);
            }
            self.finish(made);
            self.end_session(key, "its view service was not started");
            self.release_session(slot);
            Unmade::Failed(code)
        })
    }

    /// The crash-read capability of a session of the profile `record` on the
    /// vfsd session `session` (`vfsd::Vfsd::crash_root`) when its
    /// `administration` names the machine; 0 for any other profile. A root
    /// vfsd refuses is logged and left out, and the session opens without
    /// it, as a space's is (`crate::spaces::roots`).
    fn crash_read(&self, session: u64, record: &crate::profiles::Record) -> u64
    {
        if record.administration != Administration::Machine
        {
            return 0;
        }
        match self.vfsd.crash_root(session)
        {
            Ok(root) => root,
            Err(code) =>
            {
                std::os::seraph::log!(
                    warn: "a session of {}: crashd.read left out, vfsd refused its root, code {code:#x}",
                    record.name
                );
                0
            }
        }
    }

    /// The creator the session `made` holds so far creates its processes on:
    /// its tree creator, when it holds one, so each is created with its
    /// tree's set; the session creator otherwise.
    fn creator(&self, made: &Session) -> u64
    {
        if made.tree == 0
        {
            self.session_creator
        }
        else
        {
            made.tree
        }
    }

    /// Make the app leader of the profile `record`, of index `profile`, in
    /// the session `made` holds so far ([`Self::create_app_leader`]),
    /// charged to its jobs node, on its creator ([`Self::creator`]), with
    /// the options `options` and the relay `relay` (0 for none). Its
    /// launcher handle, or the code `CREATE_FAILED` carries, logged, no
    /// leader left and the relay deleted or posted.
    fn make_leader(
        &self,
        (profile, record): (usize, &crate::profiles::Record),
        made: &Session,
        relay: u64,
        options: LeaderCreate,
    ) -> Result<u64, u64>
    {
        let LeaderRecord { identifier, entry } = &record.leader;
        let made_leader = self.create_app_leader((profile, record), made, relay, options);
        if let Err(code) = made_leader
        {
            std::os::seraph::log!(
                warn: "an app leader ({identifier} {entry}) was not made, code {code:#x}"
            );
        }
        made_leader
    }

    /// Slots [`Self::create_app_leader`] holds itself, beyond those of the
    /// calls it makes: the store directory and the interpreter's directory
    /// `RESOLVE_APP` replies, the app tree it walks to, and the probe of a held
    /// parent ([`Self::leader_grants`]).
    pub(crate) const APP_LEADER_SLOTS: u64 = 4;

    /// [`Self::make_leader`]'s steps: resolve the leader's entry on the
    /// session's view service (`RESOLVE_APP`), whose answer is the row of
    /// the session's sets that names the app; create it from that row
    /// (`CREATE_FROM_APP`); and install its view (`calls::install_view`):
    /// the view's root, the app's tree the view serves as
    /// `/apps/<identifier>` as its bundle (`view::app_tree`), and its
    /// granted table ([`Self::leader_grants`]).
    fn create_app_leader(
        &self,
        (profile, record): (usize, &crate::profiles::Record),
        made: &Session,
        relay: u64,
        options: LeaderCreate,
    ) -> Result<u64, u64>
    {
        let LeaderRecord { identifier, entry } = &record.leader;
        let resolved =
            view::resolve_app(made.view.resolver, identifier, entry).inspect_err(|_| {
                if relay != 0
                {
                    let _ = syscall::cap_delete(relay);
                }
            })?;
        let directories = (resolved.directory, resolved.interpreter);
        let given = [Some(resolved.directory), resolved.interpreter, Some(relay)];
        let forget = || {
            for cap in given.into_iter().flatten().filter(|&cap| cap != 0)
            {
                let _ = syscall::cap_delete(cap);
            }
        };
        // `view::resolve_app` read it.
        let Some(answer) = ipc::viewd_labels::ResolveAnswer::from_reply(&resolved.reply)
        else
        {
            forget();
            return Err(0);
        };
        // The leader's bundle is the view's `/apps/<identifier>`, whose
        // blocks the view service checks against the seal; the store
        // directory, which nothing checks, goes to procmgr's create alone,
        // which checks what it reads itself.
        let Ok(bundle) = view::app_tree(made.view.root, identifier)
        else
        {
            forget();
            return Err(0);
        };
        let handle = calls::create_from_app(
            self.creator(made),
            &answer,
            directories,
            made.jobs_node,
            relay,
            options,
        )
        .inspect_err(|_| {
            let _ = syscall::cap_delete(bundle);
        })?;
        let grants = self.leader_grants((profile, record), made);
        if let Err(code) = calls::install_view(
            self.session_creator,
            handle,
            (made.view.root, bundle),
            &grants,
        )
        {
            calls::destroy_process(handle);
            let _ = syscall::cap_delete(handle);
            return Err(code);
        }
        Ok(handle)
    }

    /// The granted table of the leader of the profile `record`, of index
    /// `profile`, in the session `made` holds so far, each name with the
    /// original its copy is derived from: sessiond's named entries and the
    /// session's resolver (`named::Named::granted`), then each capability
    /// the session holds on a server-session endpoint (`Held::caps`), under
    /// the name `crate::endpoints` gives it. The install fails whole on a
    /// grant it cannot copy, so a held capability no copy can be derived
    /// from, one its server profile's close revoked, is logged and left
    /// out, and the session runs without it. The held ones are this open's, not
    /// yet in the entry, so no session's end deletes them meanwhile.
    fn leader_grants<'a>(
        &'a self,
        (profile, record): (usize, &'a crate::profiles::Record),
        made: &Session,
    ) -> Vec<(&'a str, u64)>
    {
        let mut grants = self.named.granted(made.view.resolver);
        for (side, cap) in made.held.caps()
        {
            let Some(name) = self.endpoints.name(profile, record, side)
            else
            {
                continue;
            };
            match syscall::cap_derive(cap, syscall::RIGHTS_ALL)
            {
                Ok(probe) =>
                {
                    let _ = syscall::cap_delete(probe);
                    grants.push((name, cap));
                }
                Err(_) =>
                {
                    std::os::seraph::log!(warn: "a leader's {name} is left out of its granted table");
                }
            }
        }
        grants
    }

    /// Fill the entry of the session `key` names with what `made` holds,
    /// and say how it was found: retired meanwhile, or holding an owner root
    /// with a loss of `/data/owners` read since vfsd's report that counted
    /// `losses`, read before the root was minted (`Tables::owners_held`),
    /// since that loss's hangup may have passed the entry. The check is made
    /// under the lock the fill takes, so a loss read after it finds the
    /// entry.
    fn fill(&self, key: u64, made: &Session, losses: u64) -> Filled
    {
        let mut tables = self.tables();
        let held = made.owner_root == 0 || tables.owners_held(losses);
        let filled = tables
            .sessions
            .get_mut(key)
            .map(|session| {
                session.node = made.node;
                session.services_node = made.services_node;
                session.jobs_node = made.jobs_node;
                session.handle = made.handle;
                session.jobs = made.jobs;
                session.vfsd_endpoint = made.vfsd_endpoint;
                session.vfsd_parent = made.vfsd_parent;
                session.vfsd_session = made.vfsd_session;
                session.vfsd_root = made.vfsd_root;
                session.owner_root = made.owner_root;
                session.log_endpoint = made.log_endpoint;
                session.log_parent = made.log_parent;
                session.tree = made.tree;
                session.held = made.held;
                session.view = made.view;
            })
            .is_some();
        drop(tables);
        match (filled, held)
        {
            (false, _) => Filled::Retired,
            (true, true) => Filled::Done,
            (true, false) => Filled::OwnersLost,
        }
    }

    /// Observe the leader through procmgr (`OBSERVE`), posting to a death
    /// queue with the session's key as the correlator, so the leader's end
    /// posts the key.
    fn watch(&self, key: u64, handle: u64) -> Result<(), i64>
    {
        // The death set's lock is held across procmgr's OBSERVE, since the
        // observer posts to a queue the set may replace: a departure from
        // docs/ipc-design.md § Multi-threaded servers, taken because procmgr
        // never calls sessiond, so the call cannot wait on a thread that waits
        // for this lock; the threads that open sessions and the service threads
        // take it, the stop thread and the shutdown thread never do.
        self.deaths()
            .bind_with(|queue| calls::observe(handle, queue, key))
    }

    /// The leader's handle of the session `key` names, and its slot, pinned
    /// and busy for the caller, when it belongs to the interface the request
    /// `msg` names by its badge and `data[0]`, its nonce, has not started, is
    /// not hung up, and no other request works on it; the label of the reply
    /// refusing it otherwise.
    fn pending(&self, msg: &Admitted<'_, sl::ServiceOp>, key: u64) -> Result<(u64, usize), u64>
    {
        let interface = self
            .tables()
            .interface_of(msg.badge(), msg.word(0))
            .ok_or(sl::UNKNOWN_INTERFACE)?;
        self.claim(key, interface)
    }

    /// The leader's handle of the session `key` names, and its slot, claimed
    /// for the caller (`sessiond_table::Tables::claim`) from the interface
    /// `interface` (0: it was started at boot); `NO_SESSION` otherwise.
    fn claim(&self, key: u64, interface: u64) -> Result<(u64, usize), u64>
    {
        let mut tables = self.tables();
        let slot = tables.claim(key, interface).ok_or(sl::NO_SESSION)?;
        let handle = tables.sessions.at(slot).map_or(0, |s| s.handle);
        drop(tables);
        Ok((handle, slot))
    }

    /// End a request's work on the session `key` names, in `slot`: no longer
    /// busy, started when `settled` says so and [`Self::changed`] then
    /// notified, so a start waiting for its profile is taken, and the
    /// request's pin given up. A session hung up while the request started it
    /// is posted `HANGUP_CODE` here, under the pin: the hangup found no started
    /// leader to post it to ([`Self::hang_up`]).
    fn settle(&self, key: u64, slot: usize, settled: Settled)
    {
        let (hung_up, handle) = {
            let mut tables = self.tables();
            let hung_up = tables.settle(key, settled);
            (hung_up, tables.sessions.at(slot).map_or(0, |s| s.handle))
        };
        if settled == Settled::Started
        {
            self.changed.notify_all();
        }
        if hung_up && handle != 0
        {
            let _ = calls::interrupt(handle, sl::HANGUP_CODE);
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
        let (handle, slot) = match self.pending(msg, key)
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

    /// `START_SESSION`: `data[0..2]` the nonce and the key. Start the leader,
    /// whose view its create installed; a session whose start fails is ended.
    #[inline(never)]
    pub(crate) fn start_session(&self, msg: &Admitted<'_, sl::ServiceOp>) -> IpcMessage
    {
        let key = msg.word(1);
        let (handle, slot) = match self.pending(msg, key)
        {
            Ok(pending) => pending,
            Err(label) => return IpcMessage::new(label),
        };
        match self.start_claimed(key, handle, slot)
        {
            Ok(()) =>
            {
                let profile = self.tables().sessions.get(key).map(|s| s.profile);
                let name = profile
                    .and_then(|profile| self.loaded.record(profile))
                    .map_or("", |r| r.name.as_str());
                std::os::seraph::log!("session {slot} of profile {name} started");
                IpcMessage::new(sl::SUCCESS)
            }
            Err(code) => IpcMessage::builder(sl::CREATE_FAILED).word(0, code).build(),
        }
    }

    /// Start the leader `handle` names of the session `key` names, claimed
    /// in `slot`, whose view its create installed, giving up the claim; a
    /// session whose start fails is ended, and the code `CREATE_FAILED`
    /// carries returned.
    fn start_claimed(&self, key: u64, handle: u64, slot: usize) -> Result<(), u64>
    {
        match calls::start(handle)
        {
            Ok(()) =>
            {
                self.settle(key, slot, Settled::Started);
                Ok(())
            }
            Err(code) =>
            {
                self.end_session(key, "its start failed");
                self.settle(key, slot, Settled::Pending);
                Err(code)
            }
        }
    }

    /// `END_SESSIONS`: refuse every open and restart from now on; end every
    /// session not started; post `TERMINATE_CODE` to each started leader
    /// through `INTERRUPT`, which destroys a leader that takes no upcall;
    /// wait for the sessions to end, up to the longest shutdown grace of
    /// their profiles from the step's start, so the ends left and the reply
    /// fall within pwrmgr's deadline; then end every session left. A session whose open is
    /// still making its leader is retired with the rest, and its opener
    /// destroys the leader once it is made.
    #[inline(never)]
    pub(crate) fn end_sessions(&self) -> IpcMessage
    {
        let start = crate::deadline::now_ms(self.epoch);
        self.tables().close();
        self.close_dropped();
        let mut ended: u64 = 0;
        loop
        {
            let retired = self.tables().retire_first(|s| !s.started);
            let Some(slot) = retired
            else
            {
                break;
            };
            self.end_retired(slot, "the machine is shutting down");
            ended = ended.saturating_add(1);
        }
        let (terminated, grace_ms) = self.terminate_started();
        ended = ended.saturating_add(terminated);
        let deadline = start.saturating_add(grace_ms);
        loop
        {
            let now = crate::deadline::now_ms(self.epoch);
            let tables = self.tables();
            if now >= deadline || tables.sessions.iter().next().is_none()
            {
                break;
            }
            self.wait_changed(tables, Some(deadline.saturating_sub(now)));
        }
        loop
        {
            let retired = self.tables().retire_first(|_| true);
            let Some(slot) = retired
            else
            {
                break;
            };
            self.end_retired(slot, "its grace for shutdown ran out");
        }
        std::os::seraph::log!(notice: "every session ended for shutdown ({ended} ended)");
        // pwrmgr has logd write out what it took, then the machine goes down:
        // a line still queued for the log sender then would be lost.
        let now = Instant::now();
        let bound = now.checked_add(Duration::from_millis(SHUTDOWN_LOG_MS));
        std::os::seraph::with_call_deadline(bound.unwrap_or(now), std::os::seraph::log::flush);
        IpcMessage::builder(sl::SUCCESS).word(0, ended).build()
    }

    /// Post `TERMINATE_CODE` to the leader of every started session:
    /// how many were posted to, and the longest shutdown grace of their
    /// profiles, in milliseconds.
    fn terminate_started(&self) -> (u64, u64)
    {
        let mut terminated: u64 = 0;
        let mut grace_ms = 0;
        let mut from = 0;
        loop
        {
            let next = self
                .tables()
                .sessions
                .pin_next(from, |s| s.started && s.handle != 0);
            let Some((slot, _)) = next
            else
            {
                break;
            };
            let session = self.tables().sessions.at(slot).copied().unwrap_or_default();
            if calls::interrupt(session.handle, sl::TERMINATE_CODE)
            {
                terminated = terminated.saturating_add(1);
                let grace = self
                    .loaded
                    .record(session.profile)
                    .map_or(0, |r| r.grace_ms);
                grace_ms = grace_ms.max(grace);
            }
            self.release_session(slot);
            from = slot.saturating_add(1);
        }
        (terminated, grace_ms)
    }

    /// `RESUME_SESSIONS`: the power-off or reset did not take effect, so
    /// opens are admitted again; the sessions `END_SESSIONS` ended stay ended.
    pub(crate) fn resume_sessions(&self) -> IpcMessage
    {
        self.tables().reopen();
        std::os::seraph::log!(notice: "sessions open again: the machine did not go down");
        IpcMessage::new(sl::SUCCESS)
    }

    // ── Owner storage ────────────────────────────────────────────────────

    /// vfsd set an owners notice: read its state of `/data/owners`, which
    /// decides what changed, whatever bits the notice carried. A loss hangs
    /// up every session that holds owner storage; a return notifies
    /// [`Self::changed`], so the starts held for it are taken. A state that
    /// cannot be read holds every start that uses owner storage, and hangs up
    /// nothing, until a later notice's is. The service threads share the
    /// notice, so one thread at a time takes it, reads the state and applies
    /// it ([`Self::owners`]).
    pub(crate) fn owners_woke(&self)
    {
        let _watch = self
            .owners
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !self.vfsd.take_notice()
        {
            return;
        }
        self.owners_apply();
    }

    /// vfsd refused an owner root `NO_MOUNT`: read vfsd's state of
    /// `/data/owners` now and apply it as a notice's is, and say whether it
    /// explains the refusal: no mount, or a loss read since the report that
    /// counted `losses`, which a notice not read yet may carry. A start held
    /// for the mount then waits on a current report rather than being taken
    /// again on a stale one; the notice, still set, is read later and finds
    /// no change. A refusal the state does not explain comes from a mount
    /// that vfsd counts as there but cannot serve, as while its driver
    /// restarts.
    fn owners_refresh(&self, losses: u64) -> bool
    {
        let _watch = self
            .owners
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.owners_apply();
        !self.tables().owners_held(losses)
    }

    /// Read vfsd's state of `/data/owners` and apply it, the caller
    /// holding [`Self::owners`] (`Self::owners_woke`).
    fn owners_apply(&self)
    {
        let Some(state) = self.vfsd.owners_state()
        else
        {
            self.tables().owners_unknown();
            std::os::seraph::log!(warn: "/data/owners counts as absent: its state was not read");
            return;
        };
        let change = self
            .tables()
            .owners_read(crate::vfsd::mount_of(&state), state.losses);
        if change.lost
        {
            let hung = self.hang_up_owner_sessions();
            std::os::seraph::log!(
                notice: "/data/owners was lost ({} losses): {hung} sessions hung up",
                state.losses
            );
        }
        if change.returned
        {
            std::os::seraph::log!(notice: "/data/owners is mounted again");
            self.changed.notify_all();
        }
    }

    /// Hang up every session that holds owner storage and is not hung up
    /// already ([`Self::hang_up`]); how many were hung up.
    fn hang_up_owner_sessions(&self) -> u64
    {
        let mut hung: u64 = 0;
        let mut from = 0;
        loop
        {
            let next = self
                .tables()
                .sessions
                .pin_next(from, |s| s.owner_root != 0 && s.hangup_ms == 0);
            let Some((slot, key)) = next
            else
            {
                break;
            };
            if self.hang_up(key, slot, HangUp::OwnersLost)
            {
                hung = hung.saturating_add(1);
            }
            self.release_session(slot);
            from = slot.saturating_add(1);
        }
        hung
    }

    /// Hang up the session `key` names, pinned in `slot` for the caller,
    /// when it is not hung up already: arm its end at its profile's
    /// `hangup_grace` from now, marked with `why` (for the loss of
    /// `/data/owners`, the end is charged to no restart,
    /// [`Self::charge_restart`]), then post `HANGUP_CODE` to its leader through
    /// `INTERRUPT`, which destroys a leader that takes no upcall, when it had
    /// started as the end was armed. A leader that had not is never started,
    /// or is posted the code by the request that was starting it
    /// ([`Self::settle`]). Whether it was hung up.
    fn hang_up(&self, key: u64, slot: usize, why: HangUp) -> bool
    {
        let profile = self.tables().sessions.at(slot).map(|s| s.profile);
        let grace = profile
            .and_then(|profile| self.loaded.record(profile))
            .map_or(0, |r| r.hangup_ms);
        // A deadline of 0 reads as no hangup, so the earliest is 1.
        let deadline = crate::deadline::now_ms(self.epoch)
            .saturating_add(grace)
            .max(1);
        let (hung, handle) = {
            let mut tables = self.tables();
            let hung = tables.hang_up(key, deadline, why);
            (hung, tables.sessions.at(slot).map_or(0, |s| s.handle))
        };
        if hung == Some(Hung::Started) && handle != 0
        {
            let _ = calls::interrupt(handle, sl::HANGUP_CODE);
        }
        hung.is_some()
    }

    /// The view service of the session whose bootstrap identity is
    /// `identity` ended: hang the session up, so it ends after its profile's
    /// `hangup_grace` (docs/session-supervision.md § Session end). A view
    /// service is never restarted alone.
    fn view_ended(&self, identity: u64)
    {
        let pinned = {
            let mut tables = self.tables();
            // A session whose view service is not yet filled in is still
            // being made: its maker asks procmgr once it has filled the
            // entry in, or ends it on a failed start, whose destroyed view
            // service's end is no hangup.
            tables
                .view_ended(identity)
                .and_then(|key| tables.sessions.pin(key).map(|slot| (key, slot)))
        };
        let Some((key, slot)) = pinned
        else
        {
            return;
        };
        // The end may be that of a view service this one was started in place of
        // (`Sessiond::start_view`), under the same identity.
        let view = self.tables().sessions.at(slot).map_or(0, |s| s.view.handle);
        let runs = calls::query_process(view).is_some_and(|(state, _)| !has_ended(state));
        if !runs && self.hang_up(key, slot, HangUp::Other)
        {
            std::os::seraph::log!(warn: "session {slot} hung up: its view service ended");
        }
        self.release_session(slot);
    }

    /// `HOLD_ROOTS`: copies of the vfsd roots, the leader's root and the
    /// launcher's SEND of the session `data[1]` names, of the interface the
    /// badge and `data[0]`, its nonce, name, derived from sessiond's under a
    /// pin on its slot; refused `INVALID_ARGUMENT` without the
    /// services layer's test hooks.
    #[inline(never)]
    pub(crate) fn hold_roots(&self, msg: &Admitted<'_, sl::ServiceOp>) -> IpcMessage
    {
        if !self.hold
        {
            return IpcMessage::new(sl::INVALID_ARGUMENT);
        }
        let key = msg.word(1);
        let mut tables = self.tables();
        let Some(interface) = tables.interface_of(msg.badge(), msg.word(0))
        else
        {
            return IpcMessage::new(sl::UNKNOWN_INTERFACE);
        };
        let theirs = tables
            .sessions
            .get(key)
            .is_some_and(|s| s.interface == interface && s.vfsd_root != 0);
        let pinned = theirs
            .then(|| tables.sessions.pin(key))
            .flatten()
            .and_then(|slot| tables.sessions.at(slot).copied().map(|s| (slot, s)));
        drop(tables);
        let Some((slot, session)) = pinned
        else
        {
            return IpcMessage::new(sl::NO_SESSION);
        };
        let mut builder = IpcMessage::builder(sl::SUCCESS);
        for root in [
            session.vfsd_root,
            session.owner_root,
            session.view.root,
            session.view.resolver,
        ]
        {
            if let Some(copy) = (root != 0)
                .then(|| syscall::cap_derive(root, syscall::RIGHTS_ALL).ok())
                .flatten()
            {
                builder = builder.cap(copy);
            }
        }
        self.release_session(slot);
        builder.build()
    }

    // ── Deaths ───────────────────────────────────────────────────────────

    /// End the session of each leader end the queues hold: each entry is an
    /// `ObserverEvent` procmgr posted, tagged with the session's key: the
    /// leader's end alone, since the observation asks for no stop or
    /// continue, and an entry of another kind is skipped. An end whose key
    /// names no live session is of a leader sessiond ended already. A drain
    /// that may have missed an end, a queue having filled or the batch not
    /// having had room, is followed by a resync.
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
            let Some(event) = ObserverEvent::decode(death.exit_reason)
                .filter(|event| event.event == OBSERVE_EVENT_END)
            else
            {
                continue;
            };
            // A view service's end is posted under its session's bootstrap
            // identity, which never carries the session-key bit.
            if death.correlator & sessiond_table::SESSION_KEY_BIT == 0
            {
                self.view_ended(death.correlator);
                continue;
            }
            let retired = self.tables().retire_session(death.correlator);
            let Some(slot) = retired
            else
            {
                continue;
            };
            let why = if event.cause == OBSERVE_CAUSE_EXITED && event.code == 0
            {
                "its leader exited"
            }
            else
            {
                "its leader ended abnormally"
            };
            self.end_by_leader(slot, why);
        }
        if full || missed
        {
            self.resync();
        }
    }

    /// End the session in `slot`, retired for its leader's end (`why`, for
    /// the log), then power the system off when its profile's `on_exit` is
    /// `shutdown`, as the usertest image's test profile's is. The call to
    /// pwrmgr holds this service thread: the shutdown thread serves the
    /// `END_SESSIONS` pwrmgr's shutdown asks for, and with the power off no
    /// reply comes. A reply, pwrmgr's refusal, is logged, and the system runs
    /// on.
    fn end_by_leader(&self, slot: usize, why: &str)
    {
        let profile = self
            .tables()
            .sessions
            .at(slot)
            .map_or(usize::MAX, |s| s.profile);
        self.end_retired(slot, why);
        let shutdown = self
            .loaded
            .record(profile)
            .is_some_and(|record| record.on_exit == OnExit::Shutdown);
        // A profile of `on_exit = shutdown` is taken only while sessiond holds
        // the seed (`profiles::load`, `machine::judge`).
        let seed = self.named.shutdown_seed();
        if !shutdown || seed == 0
        {
            return;
        }
        std::os::seraph::log!(notice: "powering off: its profile's on_exit is shutdown");
        let request = IpcMessage::builder(ipc::pwrmgr_labels::SHUTDOWN)
            .word(0, 0)
            .build();
        let reply = calls::call(seed, &request);
        match reply
        {
            Ok(reply) => std::os::seraph::log!(
                warn: "pwrmgr answered the power-off, label {:#x}",
                reply.label
            ),
            Err(e) => std::os::seraph::log!(warn: "the power-off call failed: {e}"),
        }
    }

    /// End every session whose leader procmgr reports ended, and hang up
    /// every session whose view service it does: the deaths a full queue
    /// dropped.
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
            let (handle, view) = self
                .tables()
                .sessions
                .at(slot)
                .map_or((0, 0), |s| (s.handle, s.view.handle));
            let exited = |handle: u64| {
                handle != 0
                    && calls::query_process(handle).is_some_and(|(state, _)| has_ended(state))
            };
            if exited(handle)
            {
                let retired = self.tables().retire_session(key);
                if let Some(retired) = retired
                {
                    self.end_by_leader(retired, "its leader ended");
                }
            }
            else if exited(view)
            {
                self.view_ended(sessiond_table::bootstrap_identity(key));
            }
            self.release_session(slot);
            from = slot.saturating_add(1);
        }
    }
}

/// Make a session's budget nodes for `budget`: the session's node under
/// sessiond's own, then its services and jobs nodes under it; the code
/// `CREATE_FAILED` carries, nothing left made, on a failure.
fn make_nodes(budget: Budget) -> Result<Nodes, u64>
{
    let session = calls::create_node(budget.session)?;
    let services = calls::create_child_node(session, budget.services).inspect_err(|_| {
        calls::release_node(session);
    })?;
    let jobs = calls::create_child_node(session, budget.jobs).inspect_err(|_| {
        calls::release_node(services);
        calls::release_node(session);
    })?;
    Ok(Nodes {
        session,
        services,
        jobs,
    })
}
