// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svcmgr/svc-defs/src/stop_board.rs

//! The board svcmgr's stop thread serves the stop authority from: what a stop
//! and a list need of each supervised service, copied out of the service table,
//! which the main thread alone reads and writes.
//!
//! The board has a row for each slot of the service table, at the slot's
//! index. The main thread describes the service of a slot once
//! ([`StopBoard::describe`]), publishes each instance of it once it is started
//! ([`StopBoard::publish`]), and withdraws the instance before it deletes a
//! capability of it ([`StopBoard::withdraw`]), so a capability the board names
//! is one svcmgr holds. The stop thread reads the rows, and takes an instance it
//! stopped off the board ([`StopBoard::stopped`]).
//!
//! The capabilities are the numbers svcmgr knows them by. Nothing here makes a
//! system call: whether the kernel shows an instance dead is asked of the
//! caller, and the caller's lock keeps an answer's capabilities held.

use ipc::svcmgr_labels::NAME_MAX;

use crate::DeathTag;
use crate::stop::{StopClass, StopRefusal};

/// A service's name, held in the row so a reply and a line take no memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Name
{
    bytes: [u8; NAME_MAX],
    len: usize,
}

impl Name
{
    /// The name `name`; `None` when it is empty or longer than [`NAME_MAX`],
    /// which no list can carry.
    #[must_use]
    pub fn new(name: &str) -> Option<Self>
    {
        let mut bytes = [0; NAME_MAX];
        if name.is_empty()
        {
            return None;
        }
        bytes
            .get_mut(..name.len())?
            .copy_from_slice(name.as_bytes());
        Some(Self {
            bytes,
            len: name.len(),
        })
    }

    /// The name as text.
    #[must_use]
    pub fn as_str(&self) -> &str
    {
        core::str::from_utf8(self.as_bytes()).unwrap_or_default()
    }

    /// The name's bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8]
    {
        self.bytes.get(..self.len).unwrap_or_default()
    }
}

/// What does not change between a service's instances.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Service
{
    /// The service's name.
    pub name: Name,
    /// Why svcmgr never stops the service (`crate::stop::stop_refusal`); `None`
    /// for one it stops.
    pub refusal: Option<StopRefusal>,
    /// The class of the stop source the service is, when its recipe sets
    /// `stop_source`.
    pub class: Option<StopClass>,
}

/// A running instance of a service, by the capabilities svcmgr holds on it; `0`
/// for one it does not hold.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Instance
{
    /// The instance's number, which its [`DeathTag`] carries.
    pub number: u32,
    /// Its process handle.
    pub process: u64,
    /// Its main thread.
    pub thread: u64,
    /// Its address space, held only on memmgr and procmgr.
    pub aspace: u64,
    /// The node handle of its memory budget.
    pub node: u64,
    /// The endpoint it serves its stop labels on, when it is a stop source.
    pub endpoint: u64,
}

/// The row of one slot of the service table.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Row
{
    service: Option<Service>,
    instance: Option<Instance>,
}

/// Why the stop of a key is refused, in the order [`StopBoard::check`] tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused
{
    /// The key's slot holds no service.
    NoService,
    /// The eligibility rule refuses the service.
    Rule(Name, StopRefusal),
    /// The service has no running instance.
    NotRunning(Name),
    /// The key names an instance other than the running one, whose number is
    /// given.
    InstanceGone(Name, u32),
    /// memmgr or procmgr is dead, or svcmgr holds no process handle of the
    /// instance, so it cannot be destroyed.
    NotCallable(Name),
}

/// A service a stop would stop now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Candidate
{
    /// The service's name.
    pub name: Name,
    /// The running instance, whose correlator is the candidate's key.
    pub tag: DeathTag,
    /// The node handle its memory usage is read through.
    pub node: u64,
}

/// A running stop source.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Source
{
    /// The service's name.
    pub name: Name,
    /// The class of the candidates it stops.
    pub class: StopClass,
    /// The endpoint it serves the stop labels on.
    pub endpoint: u64,
}

/// The rows, one for each slot of the service table.
#[derive(Debug, Default)]
pub struct StopBoard
{
    rows: Vec<Row>,
}

impl StopBoard
{
    /// A board with no row, for a table with no slot.
    #[must_use]
    pub const fn new() -> Self
    {
        Self { rows: Vec::new() }
    }

    /// The rows of the board, one for each slot.
    #[must_use]
    pub fn len(&self) -> usize
    {
        self.rows.len()
    }

    /// Whether the board has no row.
    #[must_use]
    pub fn is_empty(&self) -> bool
    {
        self.rows.is_empty()
    }

    /// Add the row of the next slot, with no service; `false`, adding none,
    /// when the board has no room for it, which takes no memory here:
    /// [`Self::widen`] gives it room.
    pub fn push(&mut self) -> bool
    {
        if self.rows.len() == self.rows.capacity()
        {
            return false;
        }
        self.rows.push(Row::default());
        true
    }

    /// Move the rows into `wider`, an empty list with room for them, and return
    /// the list they leave, so the caller takes and frees the memory of both
    /// outside its lock. A `wider` without the room is returned unused.
    #[must_use]
    pub fn widen(&mut self, mut wider: Vec<Row>) -> Vec<Row>
    {
        if wider.capacity().saturating_sub(wider.len()) >= self.rows.len()
        {
            wider.extend_from_slice(&self.rows);
            core::mem::swap(&mut self.rows, &mut wider);
        }
        wider
    }

    /// Record `service` as the service of slot `slot`, whose row it finds.
    pub fn describe(&mut self, slot: usize, service: Service)
    {
        if let Some(row) = self.rows.get_mut(slot)
        {
            row.service = Some(service);
        }
    }

    /// Record `instance` as the running instance of the service of slot
    /// `slot`.
    pub fn publish(&mut self, slot: usize, instance: Instance)
    {
        if let Some(row) = self.rows.get_mut(slot)
        {
            row.instance = Some(instance);
        }
    }

    /// Take the instance whose process handle is `process` off the board, for
    /// the caller to delete its capabilities; `0` names none.
    pub fn withdraw(&mut self, process: u64)
    {
        if process == 0
        {
            return;
        }
        for row in &mut self.rows
        {
            if row.instance.is_some_and(|i| i.process == process)
            {
                row.instance = None;
            }
        }
    }

    /// Whether every instance svcmgr holds the address space of, memmgr's and
    /// procmgr's, runs, so a call to either is answered.
    pub fn core_alive(&self, dead: impl Fn(&Instance) -> bool) -> bool
    {
        self.rows
            .iter()
            .filter_map(|row| row.instance.as_ref())
            .filter(|instance| instance.aspace != 0)
            .all(|instance| !dead(instance))
    }

    /// The service and the running instance `tag` names when svcmgr may stop
    /// it now, `dead` telling whether the kernel shows an instance dead.
    ///
    /// # Errors
    /// The first [`Refused`], in its order, that holds.
    pub fn check(
        &self,
        tag: DeathTag,
        dead: impl Fn(&Instance) -> bool,
    ) -> Result<(Name, Instance), Refused>
    {
        let row = self.rows.get(tag.index()).ok_or(Refused::NoService)?;
        let service = row.service.ok_or(Refused::NoService)?;
        if let Some(refusal) = service.refusal
        {
            return Err(Refused::Rule(service.name, refusal));
        }
        let instance = row
            .instance
            .filter(|instance| !dead(instance))
            .ok_or(Refused::NotRunning(service.name))?;
        if instance.number != tag.instance
        {
            return Err(Refused::InstanceGone(service.name, instance.number));
        }
        if instance.process == 0 || !self.core_alive(dead)
        {
            return Err(Refused::NotCallable(service.name));
        }
        Ok((service.name, instance))
    }

    /// Whether the board holds the instance `tag` names: from its
    /// [`Self::publish`] until it is withdrawn or stopped.
    #[must_use]
    pub fn holds(&self, tag: DeathTag) -> bool
    {
        self.rows
            .get(tag.index())
            .and_then(|row| row.instance)
            .is_some_and(|instance| instance.number == tag.instance)
    }

    /// Take the instance `tag` names off the board: it is stopped, so no list
    /// names it and a further stop of its key is refused.
    pub fn stopped(&mut self, tag: DeathTag)
    {
        if self.holds(tag)
            && let Some(row) = self.rows.get_mut(tag.index())
        {
            row.instance = None;
        }
    }

    /// The service of slot `slot` when a stop would stop it now and its memory
    /// usage can be asked for; `None` otherwise.
    pub fn candidate(&self, slot: usize, dead: impl Fn(&Instance) -> bool) -> Option<Candidate>
    {
        let row = self.rows.get(slot)?;
        let service = row.service.filter(|service| service.refusal.is_none())?;
        let instance = row
            .instance
            .filter(|instance| instance.node != 0 && !dead(instance))?;
        Some(Candidate {
            name: service.name,
            tag: DeathTag::new(slot, instance.number)?,
            node: instance.node,
        })
    }

    /// The service of slot `slot` when it is a stop source, runs, and has an
    /// endpoint to stop its candidates on; `None` otherwise.
    pub fn source(&self, slot: usize, dead: impl Fn(&Instance) -> bool) -> Option<Source>
    {
        let row = self.rows.get(slot)?;
        let service = row.service?;
        let instance = row
            .instance
            .filter(|instance| instance.endpoint != 0 && !dead(instance))?;
        Some(Source {
            name: service.name,
            class: service.class?,
            endpoint: instance.endpoint,
        })
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    /// A thread capability the tests' kernel shows dead.
    const DEAD: u64 = 99;

    fn dead(instance: &Instance) -> bool
    {
        instance.thread == DEAD
    }

    fn service(name: &str, refusal: Option<StopRefusal>) -> Service
    {
        Service {
            name: Name::new(name).unwrap(),
            refusal,
            class: None,
        }
    }

    fn instance(number: u32, process: u64) -> Instance
    {
        Instance {
            number,
            process,
            thread: 1,
            aspace: 0,
            node: process + 100,
            endpoint: 0,
        }
    }

    /// A board of `slots` rows with no service.
    fn board(slots: usize) -> StopBoard
    {
        let mut board = StopBoard::new();
        assert_eq!(board.widen(Vec::with_capacity(slots)), []);
        for _ in 0..slots
        {
            assert!(board.push());
        }
        board
    }

    /// A board whose slot 1 runs instance 4 of a service a stop may stop, and
    /// whose slot 0 is procmgr.
    fn running() -> StopBoard
    {
        let mut board = board(3);
        board.describe(0, service("procmgr", Some(StopRefusal::NotLaunched)));
        board.publish(
            0,
            Instance {
                thread: 5,
                aspace: 6,
                ..Instance::default()
            },
        );
        board.describe(1, service("memhog", None));
        board.publish(1, instance(4, 40));
        board
    }

    const TAG: DeathTag = DeathTag {
        slot: 1,
        instance: 4,
    };

    // Defect caught: a stop that destroys a service the rule protects, or an
    // instance other than the one the holder listed, or one refused for a
    // reason that is not its own.
    #[test]
    fn a_stop_is_refused_for_the_first_reason_that_holds()
    {
        let name = Name::new("memhog").unwrap();
        let mut board = running();
        assert_eq!(board.check(TAG, dead), Ok((name, instance(4, 40))));
        for slot in [2, 3, u32::MAX]
        {
            let tag = DeathTag { slot, instance: 4 };
            assert_eq!(board.check(tag, dead), Err(Refused::NoService));
        }
        let older = DeathTag { instance: 3, ..TAG };
        assert_eq!(
            board.check(older, dead),
            Err(Refused::InstanceGone(name, 4))
        );
        let core = DeathTag {
            slot: 0,
            instance: 0,
        };
        assert_eq!(
            board.check(core, dead),
            Err(Refused::Rule(
                Name::new("procmgr").unwrap(),
                StopRefusal::NotLaunched
            ))
        );
        board.publish(
            1,
            Instance {
                process: 0,
                ..instance(4, 40)
            },
        );
        assert_eq!(board.check(TAG, dead), Err(Refused::NotCallable(name)));
        board.publish(
            1,
            Instance {
                thread: DEAD,
                ..instance(4, 40)
            },
        );
        assert_eq!(board.check(TAG, dead), Err(Refused::NotRunning(name)));
    }

    // Defect caught: a call made to a dead procmgr, which the stop thread would
    // wait on for good.
    #[test]
    fn no_stop_is_made_once_the_core_is_dead()
    {
        let mut board = running();
        assert!(board.core_alive(dead));
        board.publish(
            0,
            Instance {
                thread: DEAD,
                aspace: 6,
                ..Instance::default()
            },
        );
        assert!(!board.core_alive(dead));
        assert!(matches!(
            board.check(TAG, dead),
            Err(Refused::NotCallable(_))
        ));
    }

    // Defect caught: a capability the main thread is about to delete, whose
    // number another object may take, still on the board.
    #[test]
    fn a_withdrawn_instance_is_neither_listed_nor_stopped()
    {
        let mut board = running();
        board.withdraw(0);
        board.withdraw(41);
        assert!(board.candidate(1, dead).is_some());
        board.withdraw(40);
        assert_eq!(board.candidate(1, dead), None);
        assert!(matches!(
            board.check(TAG, dead),
            Err(Refused::NotRunning(_))
        ));
        // memmgr and procmgr have no process handle, and stay.
        board.withdraw(0);
        assert!(!board.core_alive(|_| true));
    }

    // Defect caught: a stopped instance listed again, or stopped twice, before
    // the main thread routes its death; or a stop that takes the instance the
    // main thread published since off the board; or an instance stopped in its
    // bootstrap rounds that the main thread still reads as running, and one
    // that runs read as stopped.
    #[test]
    fn a_stopped_instance_leaves_the_board_and_its_successor_stays()
    {
        let mut board = running();
        assert!(board.holds(TAG));
        board.stopped(TAG);
        assert!(!board.holds(TAG));
        assert_eq!(board.candidate(1, dead), None);
        assert!(matches!(
            board.check(TAG, dead),
            Err(Refused::NotRunning(_))
        ));
        board.publish(1, instance(5, 50));
        board.stopped(TAG);
        let next = DeathTag { instance: 5, ..TAG };
        assert!(board.holds(next) && !board.holds(TAG));
        assert_eq!(
            board.candidate(1, dead),
            Some(Candidate {
                name: Name::new("memhog").unwrap(),
                tag: next,
                node: 150,
            })
        );
    }

    // Defect caught: a protected or dead service, or one whose usage cannot be
    // read, offered as a candidate.
    #[test]
    fn only_a_running_eligible_service_with_a_node_is_a_candidate()
    {
        let mut board = running();
        assert_eq!(board.candidate(0, dead), None);
        assert_eq!(board.candidate(2, dead), None);
        assert_eq!(board.candidate(3, dead), None);
        for gone in [
            Instance {
                thread: DEAD,
                ..instance(4, 40)
            },
            Instance {
                node: 0,
                ..instance(4, 40)
            },
        ]
        {
            board.publish(1, gone);
            assert_eq!(board.candidate(1, dead), None);
        }
    }

    // Defect caught: a stop source handed out while it is down or has no
    // endpoint, or a service that is none.
    #[test]
    fn a_source_is_a_running_service_with_a_class_and_an_endpoint()
    {
        let mut board = running();
        assert_eq!(board.source(1, dead), None);
        let sessiond = Service {
            class: Some(StopClass::Program),
            ..service("sessiond", Some(StopRefusal::CoreRole))
        };
        board.describe(2, sessiond);
        assert_eq!(board.source(2, dead), None);
        board.publish(2, instance(0, 60));
        assert_eq!(board.source(2, dead), None);
        let up = Instance {
            endpoint: 7,
            ..instance(0, 60)
        };
        board.publish(2, up);
        assert_eq!(
            board.source(2, dead),
            Some(Source {
                name: sessiond.name,
                class: StopClass::Program,
                endpoint: 7,
            })
        );
        board.publish(2, Instance { thread: DEAD, ..up });
        assert_eq!(board.source(2, dead), None);
    }

    // Defect caught: a row that takes memory under the lock, which the stop
    // thread then waits for, or rows lost when the board is widened.
    #[test]
    fn the_board_grows_only_into_the_room_it_is_given()
    {
        let mut board = running();
        while board.push()
        {}
        let len = board.len();
        let short = board.widen(Vec::with_capacity(1));
        assert!(short.is_empty() && !board.push());
        let old = board.widen(Vec::with_capacity(len + 1));
        assert_eq!(old.len(), len);
        assert!(board.push());
        assert_eq!(board.len(), len + 1);
        assert_eq!(
            board.check(TAG, dead),
            Ok((Name::new("memhog").unwrap(), instance(4, 40)))
        );
    }

    // Defect caught: a name cut or padded in a reply or a line.
    #[test]
    fn a_name_is_held_whole_or_refused()
    {
        let longest = "n".repeat(NAME_MAX);
        for name in ["svctest", &longest]
        {
            assert_eq!(Name::new(name).unwrap().as_str(), name);
        }
        assert_eq!(Name::new(""), None);
        assert_eq!(Name::new(&"n".repeat(NAME_MAX + 1)), None);
    }
}
