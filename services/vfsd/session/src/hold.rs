// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/vfsd/session/src/hold.rs

//! What vfsd adds to the rule of a held disk (the `held-disk` crate;
//! `services/vfsd/docs/namespace-composition.md` § A Held Disk).
//!
//! What waits a device phase out is a thread that serves clients, so an
//! endpoint's threads are counted ([`Places`]) and its last free one never does.
//! [`Server`] says which endpoint's a wait counts against, and [`on_own`] has the
//! further waits of a request that keeps its place count against none.
//!
//! A request whose call the bound ended is sent again, and the first one may have
//! been carried out with its answer lost: [`added`], [`ended`] and [`unmounted`]
//! read what the driver answers a second one. A walk is made again the same way,
//! and [`walk`] tells one given up for the others' sake from one that failed.

use core::cell::Cell;

use held_disk::Sending;
use ipc::fs_errors;
use ipc::fs_labels::{EndpointReply, UnmountReply};
use namespace_protocol::NsError;

use crate::refusal::driver_error;

/// The threads of one endpoint, and how many of them are in a request that
/// waits for filesystem drivers.
#[derive(Debug)]
pub struct Places
{
    threads: usize,
    taken: usize,
    /// Of those taken, the ones whose request cannot be given up. Always fewer
    /// than `threads`, so with every thread taken there is one to give up.
    kept: usize,
}

impl Places
{
    /// An endpoint of `threads` threads.
    #[must_use]
    pub const fn new(threads: usize) -> Self
    {
        Self {
            threads,
            taken: 0,
            kept: 0,
        }
    }

    /// Take a place for the calling thread's request, which waits for a driver
    /// from here on, when that leaves a thread for the others. `false`, nothing
    /// taken, for one that would be the last: it is refused in an open phase, and
    /// otherwise takes its place all the same ([`Places::take`]). It counts for
    /// nobody until then, so it makes no request that waits give up.
    pub fn enter(&mut self) -> bool
    {
        let spare = self.taken.saturating_add(1) < self.threads;
        if spare
        {
            self.take();
        }
        spare
    }

    /// Take a place, the last one or not, with no phase open.
    pub fn take(&mut self)
    {
        self.taken = self.taken.saturating_add(1);
    }

    /// Keep the place of a request that entered, which cannot be given up from
    /// here on and waits a phase out whatever the others do. `false`, nothing
    /// kept, for one that would leave no request to give up.
    pub fn keep(&mut self) -> bool
    {
        let kept = self.kept.saturating_add(1);
        let spare = kept < self.threads;
        if spare
        {
            self.kept = kept;
        }
        spare
    }

    /// Whether a request that entered, and keeps no place, may wait an open phase
    /// out. One that would leave the endpoint no free thread leaves its place in
    /// the same step, so of several that ask at once only as many are given up as
    /// it takes.
    pub fn stay(&mut self) -> bool
    {
        let free = self.free();
        if !free
        {
            self.leave();
        }
        free
    }

    /// A request that entered, and kept no place, is over.
    pub fn leave(&mut self)
    {
        self.taken = self.taken.saturating_sub(1);
    }

    /// A request that kept its place is over.
    pub fn leave_kept(&mut self)
    {
        self.kept = self.kept.saturating_sub(1);
        self.leave();
    }

    /// Whether a thread of the endpoint is in no such request.
    #[must_use]
    pub const fn free(&self) -> bool
    {
        self.taken < self.threads
    }
}

/// Which requests a thread serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Server
{
    /// One of the service endpoint's.
    Service,
    /// One of the namespace endpoint's.
    Namespace,
    /// Those of neither: a session wait set's thread, a restart's, and the main
    /// thread. No other thread waits behind it, so it may wait a phase out. Also
    /// one of the service endpoint's for the rest of a request whose place is kept
    /// ([`on_own`]).
    Own,
}

impl Server
{
    /// Of the `service` endpoint's and the `namespace` endpoint's, the one a wait
    /// of this thread counts against; `None` for a thread of neither.
    pub fn counted<T>(self, service: T, namespace: T) -> Option<T>
    {
        match self
        {
            Self::Service => Some(service),
            Self::Namespace => Some(namespace),
            Self::Own => None,
        }
    }
}

/// Carry out the rest of a request that keeps its place ([`Places::keep`]) as
/// `rest`, whose waits that place covers: until it returns, the thread that
/// `serving` is of waits as [`Server::Own`], so none of them takes a place of its
/// own or is refused one.
pub fn on_own<T>(serving: &Cell<Server>, rest: impl FnOnce() -> T) -> T
{
    let served = serving.replace(Server::Own);
    let came_to = rest();
    serving.set(served);
    came_to
}

/// Make the walk `attempt` again after an `IoError` or a `Held` for as long as
/// `again`, asked with that error, says so; `refused` is whether it was the
/// request that was given up, to keep a thread free.
///
/// # Errors
///
/// The walk's. `Held` for a request that was given up, and for no other: one
/// that `attempt` still came to at its end is a server's own, which says nothing
/// of a sleep ([`driver_error`]).
pub fn walk<T>(
    mut attempt: impl FnMut() -> Result<T, NsError>,
    mut again: impl FnMut(NsError) -> bool,
    refused: impl Fn() -> bool,
) -> Result<T, NsError>
{
    loop
    {
        match attempt()
        {
            Err(error @ (NsError::IoError | NsError::Held)) =>
            {
                if !again(error)
                {
                    return Err(
                        if refused()
                        {
                            NsError::Held
                        }
                        else
                        {
                            driver_error(error)
                        },
                    );
                }
            }
            walked => return walked,
        }
    }
}

/// Whether the driver holds the endpoint an `FS_ADD_SESSION_ENDPOINT` offered,
/// by its answer. A key is offered once, so `EXISTS` to one sent again says
/// that the first was carried out.
#[must_use]
pub fn added(answer: Option<EndpointReply>, sending: Sending) -> bool
{
    answer == Some(EndpointReply::Done)
        || (sending == Sending::Again && answer == Some(EndpointReply::Refused(fs_errors::EXISTS)))
}

/// Whether the driver has ended the endpoint an `FS_END_SESSION_ENDPOINT`
/// named, by its answer. `NOT_FOUND` to one sent again says that the first was
/// carried out.
#[must_use]
pub fn ended(answer: Option<EndpointReply>, sending: Sending) -> bool
{
    answer == Some(EndpointReply::Done)
        || (sending == Sending::Again
            && answer == Some(EndpointReply::Refused(fs_errors::NOT_FOUND)))
}

/// What is known of an `FS_UNMOUNT` before it is sent as `sending`:
/// a driver that has exited carried the first one out, since that is how it
/// ends one. `None` when it has to be asked.
pub fn unmounted(sending: Sending, exited: impl FnOnce() -> bool) -> Option<UnmountReply>
{
    (sending == Sending::Again && exited()).then_some(UnmountReply::Done)
}

#[cfg(test)]
mod tests
{
    use std::cell::{Cell, RefCell};
    use std::vec::Vec;

    use held_disk::send;

    use super::*;

    /// Whether a wait for a driver that a thread serving `serving` begins in an open
    /// phase goes on.
    fn waits(serving: &Cell<Server>, service: &RefCell<Places>) -> bool
    {
        let unshared = RefCell::new(Places::new(2));
        serving
            .get()
            .counted(service, &unshared)
            .is_none_or(|places| {
                let mut places = places.borrow_mut();
                places.enter() && places.stay()
            })
    }

    /// Whether a request of the service endpoint that keeps its place may begin.
    fn begins(service: &RefCell<Places>) -> bool
    {
        let mut places = service.borrow_mut();
        places.enter() && places.keep()
    }

    // Defect caught: a mount whose later waits are counted nowhere, so every
    // thread is held through a phase, or each against the endpoint again, so one
    // that has begun is given up half done.
    #[test]
    fn a_request_that_keeps_its_place_waits_on_it_to_its_end()
    {
        let service = RefCell::new(Places::new(4));
        let serving = Cell::new(Server::Service);
        assert!(
            begins(&service) && begins(&service),
            "two others have begun"
        );
        assert!(begins(&service), "a third leaves one thread");
        let came_to = on_own(&serving, || {
            for _ in 0..10
            {
                assert!(waits(&serving, &service), "a begun mount was given up");
            }
            // The one thread left is refused any wait.
            let fourth = Cell::new(Server::Service);
            assert!(!waits(&fourth, &service), "the last free thread waits");
            7
        });
        assert_eq!(came_to, 7);
        assert_eq!(
            serving.get(),
            Server::Service,
            "its next request is counted"
        );
        service.borrow_mut().leave_kept();
        assert!(waits(&serving, &service), "the place is free again");
    }

    // Defect caught: a driver that answers `Held` of its own accord, with no sleep
    // open, whose walk ends as one given up for a sleep, which the client sends
    // again in place of ending.
    #[test]
    fn a_walk_a_driver_answers_held_ends_as_a_failure_at_its_bound()
    {
        let mut walks = 0;
        let mut left = 3;
        let walked: Result<(), _> = walk(
            || {
                walks += 1;
                Err(NsError::Held)
            },
            |error| {
                assert_eq!(error, NsError::Held);
                left -= 1;
                left > 0
            },
            || false,
        );
        assert_eq!(walked, Err(NsError::IoError));
        assert_eq!(walks, 3);
    }

    // Defect caught: a walk given up to keep a thread free that reads as a failed
    // driver, or one that goes on past its answer.
    #[test]
    fn a_walk_given_up_is_held_and_an_answered_one_is_its_answer()
    {
        for error in [NsError::IoError, NsError::Held]
        {
            let walked: Result<(), _> = walk(|| Err(error), |_| false, || true);
            assert_eq!(walked, Err(NsError::Held));
        }
        let mut answers = [Err(NsError::IoError), Err(NsError::Held), Ok(7)].into_iter();
        assert_eq!(walk(|| answers.next().unwrap(), |_| true, || false), Ok(7));
        let absent: Result<(), _> = walk(
            || Err(NsError::NotFound),
            |_| panic!("asked again"),
            || false,
        );
        assert_eq!(absent, Err(NsError::NotFound));
    }

    // Defect caught: the last thread of an endpoint counted as free, or a place
    // kept by a request that is over.
    #[test]
    fn the_last_free_thread_of_an_endpoint_keeps_no_place()
    {
        let mut places = Places::new(3);
        assert!(places.enter());
        assert!(places.enter());
        assert!(!places.enter());
        // No phase is open, so it takes the last one.
        places.take();
        assert!(!places.free());
        // Of the three, one is given up and two wait.
        assert!(!places.stay());
        assert!(places.stay());
        assert!(places.stay());
        places.leave();
        places.leave();
        assert!(places.enter());
    }

    // Defect caught: a request that is refused itself, and makes one that waits
    // give up beside it while it asks whether a phase is open.
    #[test]
    fn a_request_that_is_refused_a_place_displaces_no_other()
    {
        let mut places = Places::new(3);
        assert!(places.enter() && places.enter());
        assert!(!places.enter());
        assert!(places.stay() && places.stay());
        assert!(!places.enter());
        assert!(places.free());
    }

    // Defect caught: a request that cannot be given up holding the last thread of
    // its endpoint through a phase, with nobody to give up in its place, or its
    // hold outliving it.
    #[test]
    fn one_request_can_always_be_given_up()
    {
        let mut places = Places::new(3);
        assert!(places.enter() && places.keep());
        assert!(places.enter() && places.keep());
        places.take();
        assert!(!places.keep());
        assert!(!places.stay());
        assert!(places.free());
        places.leave_kept();
        assert!(places.enter() && places.keep());
        places.take();
        assert!(!places.keep());
    }

    /// A filesystem driver that carries a verb out and may not get its answer
    /// back in time.
    #[derive(Default)]
    struct Driver
    {
        keys: Vec<u64>,
        carried_out: u32,
        exited: bool,
        directories: Vec<&'static str>,
    }

    impl Driver
    {
        fn add(&mut self, key: u64) -> EndpointReply
        {
            if self.keys.contains(&key)
            {
                return EndpointReply::Refused(fs_errors::EXISTS);
            }
            self.keys.push(key);
            self.carried_out += 1;
            EndpointReply::Done
        }

        fn end(&mut self, key: u64) -> EndpointReply
        {
            let Some(at) = self.keys.iter().position(|&k| k == key)
            else
            {
                return EndpointReply::Refused(fs_errors::NOT_FOUND);
            };
            self.keys.remove(at);
            self.carried_out += 1;
            EndpointReply::Done
        }

        fn unmount(&mut self) -> UnmountReply
        {
            assert!(!self.exited, "a call to a driver that has exited");
            self.exited = true;
            self.carried_out += 1;
            UnmountReply::Done
        }

        fn mkdir(&mut self, name: &'static str) -> Result<(), u64>
        {
            if self.directories.contains(&name)
            {
                return Err(fs_errors::EXISTS);
            }
            self.directories.push(name);
            self.carried_out += 1;
            Ok(())
        }
    }

    /// Send a verb twice, the first carried out and its answer lost: what the
    /// second came to.
    fn twice<T>(mut verb: impl FnMut(Sending) -> T) -> Option<T>
    {
        let sent = Cell::new(0);
        send(
            |sending| {
                let answer = verb(sending);
                sent.set(sent.get() + 1);
                (sent.get() == 2).then_some(answer)
            },
            || sent.get() < 2,
        )
    }

    // Defect caught: a verb the driver carried out, sent again after a sleep,
    // read as one it refused: a session without its endpoint, an endpoint
    // reported as not ended, an unmount that waits for a driver that is gone, or
    // an owner's directory that is not found.
    #[test]
    fn a_verb_carried_out_with_its_answer_lost_is_done_when_sent_again()
    {
        let driver = RefCell::new(Driver::default());
        assert_eq!(
            twice(|sending| added(Some(driver.borrow_mut().add(7)), sending)),
            Some(true)
        );
        assert_eq!(
            twice(|sending| ended(Some(driver.borrow_mut().end(7)), sending)),
            Some(true)
        );
        // The mount probe reads the volume's header and changes nothing.
        assert_eq!(twice(|_| driver.borrow().exited), Some(false));
        // A directory that is there already is walked to.
        let made = twice(|_| match driver.borrow_mut().mkdir("files")
        {
            Ok(()) => true,
            Err(code) => code == fs_errors::EXISTS,
        });
        assert_eq!(made, Some(true));
        assert_eq!(
            twice(|sending| {
                let exited = driver.borrow().exited;
                unmounted(sending, || exited).unwrap_or_else(|| driver.borrow_mut().unmount())
            }),
            Some(UnmountReply::Done)
        );
        assert_eq!(
            driver.borrow().carried_out,
            4,
            "a verb was carried out twice"
        );
    }

    // Defect caught: a refusal of a first request taken for its success.
    #[test]
    fn a_first_refusal_stands()
    {
        assert!(!added(
            Some(EndpointReply::Refused(fs_errors::EXISTS)),
            Sending::First
        ));
        assert!(!ended(
            Some(EndpointReply::Refused(fs_errors::NOT_FOUND)),
            Sending::First
        ));
        assert!(!added(
            Some(EndpointReply::Refused(fs_errors::NOT_FOUND)),
            Sending::Again
        ));
        assert!(!ended(
            Some(EndpointReply::Refused(fs_errors::EXISTS)),
            Sending::Again
        ));
        assert!(!added(None, Sending::Again) && !ended(None, Sending::Again));
        assert_eq!(unmounted(Sending::First, || true), None);
        assert_eq!(unmounted(Sending::Again, || false), None);
        assert_eq!(send(|_| None::<()>, || false), None);
    }
}
