// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/gdbstub/src/attach.rs

//! The stub's walk of procmgr's `ATTACH_PROCESS`, apart from the syscalls
//! that carry it out (`services/procmgr/docs/ipc-interface.md` § Label 20):
//! the pages of the target's thread list, and the debugger watch, without
//! which an attach that asks for it fails.

extern crate alloc;

use alloc::vec::Vec;

use ipc::IpcMessage;

use crate::session::Page;

/// The syscalls the walk makes.
pub trait Procmgr
{
    /// A copy of the Thread cap `thread` that carries `OBSERVE` alone:
    /// procmgr only reads the watched thread's state, which takes no right.
    fn derive_watch(&mut self, thread: u64) -> Option<u64>;

    /// Ask procmgr for the threads of the process `badge` names from index
    /// `first` (`ATTACH_PROCESS`), giving it `watch`; its reply, `None` when
    /// it refused or the call failed.
    fn attach(&mut self, badge: u64, first: u64, watch: Option<u64>) -> Option<IpcMessage>;

    /// Have procmgr end the attach to the process `badge` names
    /// (`DETACH_PROCESS`).
    fn detach(&mut self, badge: u64);

    /// Delete `cap`; whether the stub still held it.
    fn delete(&mut self, cap: u64) -> bool;
}

/// What [`attach_process`] took from procmgr.
#[derive(Debug, PartialEq, Eq)]
pub struct AttachPage
{
    /// The image's load bias.
    pub bias: u64,
    /// The page of the thread list, at most the room given.
    pub page: Page,
}

/// Attach to the process `badge` names (`ATTACH_PROCESS`), paging its
/// thread list from index `first`, at most `room` threads. With `watch`, the
/// stub's own main thread goes to procmgr with the first page as the debugger
/// watch, so the target's crash bindings come back if the stub dies attached.
/// `None` when a page is refused or its call failed, or when the watch could
/// not be derived or did not reach procmgr: the caps already taken are
/// deleted, and procmgr drops a watch it was given (`DETACH_PROCESS`).
pub fn attach_process(
    k: &mut impl Procmgr,
    badge: u64,
    first: u64,
    watch: Option<u64>,
    room: usize,
) -> Option<AttachPage>
{
    let mut watch = watch;
    let watched = watch.is_some();
    let mut caps = Vec::new();
    let mut next = first;
    loop
    {
        let sent = match watch
        {
            Some(thread) => Some(k.derive_watch(thread)?),
            None => None,
        };
        let reply = k.attach(badge, next, sent);
        // A cap the call moved has a stale handle, whose delete fails. One
        // still here is of a failed call, or of a transfer the kernel left
        // out of a request it delivered all the same (docs/ipc-design.md
        // § Message Format), so the attach stands without its watch.
        let kept = sent.is_some_and(|cap| k.delete(cap));
        let Some(reply) = reply
        else
        {
            delete_all(k, &caps);
            if watched && watch.is_none()
            {
                k.detach(badge);
            }
            return None;
        };
        if kept
        {
            delete_all(k, reply.caps());
            return None;
        }
        watch = None;
        let count = reply.word(0);
        let page = reply.caps();
        for &cap in page
        {
            if caps.len() < room
            {
                caps.push(cap);
            }
            else
            {
                k.delete(cap);
            }
        }
        next = next.saturating_add(page.len() as u64);
        if page.is_empty() || next >= count || caps.len() >= room
        {
            return Some(AttachPage {
                bias: reply.word(1),
                page: Page {
                    count,
                    complete: first.saturating_add(caps.len() as u64) >= count,
                    caps,
                },
            });
        }
    }
}

/// Delete `caps`.
fn delete_all(k: &mut impl Procmgr, caps: &[u64])
{
    for &cap in caps
    {
        k.delete(cap);
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    const BADGE: u64 = 0x77;
    const BIAS: u64 = 0x1000;
    /// The stub's main thread, and the copy sent as the watch.
    const SELF: u64 = 1;
    const WATCH: u64 = 2;
    /// The first cap procmgr hands out.
    const FIRST_CAP: u64 = 100;

    /// procmgr over a target of `threads` threads.
    #[derive(Default)]
    struct Sim
    {
        threads: u64,
        /// The derive of the watch fails.
        no_derive: bool,
        /// The kernel delivers a request without its caps.
        caps_left_out: bool,
        /// The call of this ordinal, from 0, is refused.
        refused: Option<usize>,
        calls: usize,
        /// procmgr keeps a watch.
        watch: bool,
        /// Caps the stub holds.
        held: Vec<u64>,
    }

    impl Procmgr for Sim
    {
        fn derive_watch(&mut self, thread: u64) -> Option<u64>
        {
            assert_eq!(thread, SELF);
            if self.no_derive
            {
                return None;
            }
            self.held.push(WATCH);
            Some(WATCH)
        }

        fn attach(&mut self, badge: u64, first: u64, watch: Option<u64>) -> Option<IpcMessage>
        {
            assert_eq!(badge, BADGE);
            let ordinal = self.calls;
            self.calls += 1;
            let moved = watch.is_some() && !self.caps_left_out;
            if moved
            {
                self.held.retain(|&cap| Some(cap) != watch);
            }
            if self.refused == Some(ordinal)
            {
                return None;
            }
            self.watch |= moved;
            let to = self.threads.min(first + 4);
            let mut reply = IpcMessage::builder(0).word(0, self.threads).word(1, BIAS);
            for i in first..to
            {
                self.held.push(FIRST_CAP + i);
                reply = reply.cap(FIRST_CAP + i);
            }
            Some(reply.build())
        }

        fn detach(&mut self, badge: u64)
        {
            assert_eq!(badge, BADGE);
            self.calls += 1;
            self.watch = false;
        }

        fn delete(&mut self, cap: u64) -> bool
        {
            let held = self.held.contains(&cap);
            self.held.retain(|&c| c != cap);
            held
        }
    }

    #[test]
    fn a_walk_takes_every_page_up_to_the_room_and_leaves_the_watch()
    {
        for (threads, room, taken) in [(1, 32, 1), (4, 32, 4), (9, 32, 9), (9, 6, 6)]
        {
            let mut sim = Sim {
                threads,
                ..Sim::default()
            };
            let got = attach_process(&mut sim, BADGE, 0, Some(SELF), room).unwrap();
            let caps: Vec<u64> = (FIRST_CAP..FIRST_CAP + taken).collect();
            assert_eq!(got.bias, BIAS);
            assert_eq!(got.page.caps, caps);
            assert_eq!(got.page.count, threads);
            assert_eq!(got.page.complete, taken == threads);
            assert!(sim.watch);
            assert_eq!(sim.held, caps, "a cap outside the page is left");
        }
    }

    // Defect caught: an attach sent without its watch, or taken as watched
    // when the watch never reached procmgr, so the target's crash bindings
    // did not come back when the stub died attached.
    #[test]
    fn an_attach_that_cannot_give_its_watch_fails_and_keeps_nothing()
    {
        for (no_derive, caps_left_out, calls) in [(true, false, 0), (false, true, 1)]
        {
            let mut sim = Sim {
                threads: 9,
                no_derive,
                caps_left_out,
                ..Sim::default()
            };
            assert_eq!(attach_process(&mut sim, BADGE, 0, Some(SELF), 32), None);
            assert_eq!(sim.calls, calls);
            assert!(sim.held.is_empty(), "left: {:?}", sim.held);
        }
    }

    // Defect caught: the caps of the pages before a refusal, or the watch
    // procmgr was given, left behind.
    #[test]
    fn a_refused_page_leaves_no_cap_and_no_watch()
    {
        for (refused, calls) in [(0, 1), (1, 3), (2, 4)]
        {
            let mut sim = Sim {
                threads: 9,
                refused: Some(refused),
                ..Sim::default()
            };
            assert_eq!(attach_process(&mut sim, BADGE, 0, Some(SELF), 32), None);
            assert!(sim.held.is_empty(), "left: {:?}", sim.held);
            assert!(!sim.watch);
            assert_eq!(sim.calls, calls, "a detach only of a watch given");
        }
    }

    // Defect caught: a refresh's walk, which gives no watch, detaching the
    // target it is attached to when a page is refused.
    #[test]
    fn a_walk_without_a_watch_never_detaches()
    {
        let mut sim = Sim {
            threads: 9,
            watch: true,
            refused: Some(1),
            ..Sim::default()
        };
        assert_eq!(attach_process(&mut sim, BADGE, 0, None, 32), None);
        assert!(sim.watch && sim.held.is_empty());
        assert_eq!(sim.calls, 2);
    }
}
