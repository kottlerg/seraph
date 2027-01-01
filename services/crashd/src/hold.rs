// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/crashd/src/hold.rs

//! The hold of faults memmgr declined for want of memory
//! (services/crashd/docs/operation.md § Hold).
//!
//! With a stall set (`CRASHD_OOM_STALL_MS`), crashd registers an endpoint with
//! memmgr (`memmgr_labels::HOLD_REGISTER`), which redirects to it each fault it
//! would decline for want of memory, and crashd's thread waits on a wait set of
//! that endpoint, procmgr's crash endpoint, the live-core endpoint and the
//! runtime's memory-pressure Notification, with a timeout of the time the next
//! hold ends. memmgr alone has a SEND on the hold endpoint, so what a fault
//! there says of its process and its decline ([`HoldFault`]) is memmgr's. A
//! fault on the crash endpoint is reported and declined whatever its reason
//! word says, since its process may have written the word.
//!
//! crashd redirects a fault it holds (`FAULT_REPLY_REDIRECT`) to one of
//! [`SLOTS_MADE`] endpoints it made at start, where the fault waits queued, its
//! thread fault-blocked, and no thread of crashd's waits on it. The fault
//! reaches that endpoint only when its thread next runs, so the endpoint is in
//! the wait set from the redirect until the fault arrives, and out of it while
//! the fault waits there. When the memory a held fault waits for is there,
//! which memmgr signals on the Notification, crashd receives each such fault
//! that has arrived and resumes it. When a hold's stall passes first, or its
//! slot is needed for another process's fault, crashd forwards the fault to its
//! thread's exception handler with memmgr's code, as memmgr would have: to the
//! crash endpoint, where crashd reports it, to a debugger's or the process's
//! own, or, for the fault of a kernel copy, to the syscall, which fails. A fault
//! that has not arrived by then has its slot's endpoint replaced, so a slot's
//! endpoint only ever queues the one fault crashd holds there.
//!
//! memmgr signals the draw room's opening and not its closing, so crashd reads
//! memmgr's memory again for each fault that reaches the hold endpoint, and for
//! each held commit overrun that reaches its slot. A held commit overrun that
//! has arrived while the room reads short and memmgr not evicting for a short
//! draw is re-asked after each read ([`Hold::end_ready`]). No core is written
//! while a fault is held or memmgr's memory is short ([`Hold::dump`]).
//!
//! A held fault can be a service's crashd calls itself, so while a fault is
//! held each of those calls has a bound, and a turn of the loop sends the
//! replies of the holds that end before it logs them ([`Event`])
//! (services/crashd/docs/operation.md § Bounds). Every receive crashd makes
//! goes through one receive guard, so a receive that keeps failing ends crashd
//! for its restart rather than spinning on a source the wait set keeps
//! returning (`docs/ipc-design.md` § Receive-Failure Policy). The decisions are
//! [`oom_hold`]'s, host-tested.

use core_file::policy::Policy;
use ipc::gate::gate;
use ipc::memmgr_labels::HoldFault;
use ipc::recv_guard::RecvGuard;
use ipc::serve::Reply;
use ipc::{IpcMessage, crashd_labels, memmgr_errors, memmgr_labels};
use oom_hold::{
    Admit, Ended, Fault, Found, Held, Holds, Key, Room, Rooms, SLOTS_MADE, Turn, Waits, Why,
};
use syscall_abi::{
    FAULT_FORWARD_REASON_WORD, FAULT_REPLY_FORWARD, FAULT_REPLY_REDIRECT, FAULT_REPLY_RESUME,
    PAGE_SIZE, SyscallError,
};

use crate::{
    Dump, Slot, WAIT_RETRY_MS, WAKE_FAULT, WAKE_LIVE, bounded, delete_caps, guarded, handle_fault,
    now_ms,
};

/// The wait-set badge of the memory-pressure Notification.
const WAKE_PRESSURE: u64 = 2;

/// The wait-set badge of the hold endpoint.
const WAKE_HOLD: u64 = 3;

/// The wait-set badge of slot 0's endpoint; slot `n`'s is this plus `n`.
const WAKE_SLOT: u64 = 4;

/// One past the wait-set badge of the last slot's endpoint.
const WAKE_SLOT_END: u64 = WAKE_SLOT + SLOTS_MADE as u64;

/// Members of the wait set: the crash endpoint, the live-core endpoint, the
/// Notification, the hold endpoint, and each slot's endpoint.
#[expect(
    clippy::cast_possible_truncation,
    reason = "SLOTS_MADE is 17; the sum fits a u32 at compile time"
)]
const WAIT_SET_MEMBERS: u32 = 4 + SLOTS_MADE as u32;

/// Events one turn of the loop logs at most, for which the queue is made once:
/// the fault it dispatched, two for each slot whose hold it ended before that
/// fault took one, and two for each it ended after.
const EVENTS_MAX: usize = 1 + 4 * SLOTS_MADE;

/// What the loop did in a turn, for its line. A turn's lines follow its
/// replies, under one bound: the fault that holds up the log may be one a reply
/// resumes.
#[derive(Clone, Copy)]
enum Event
{
    /// A first fault of its page is held.
    Held(Held),
    /// A fault was resumed, its memory there when it arrived.
    ResumedAtOnce(Fault),
    /// A fault was forwarded: every slot holds another process's.
    NoSlot(Fault),
    /// The redirect to a slot was not delivered: the reply claimed the fault,
    /// which is unhandled, its thread killed.
    NotRedirected(Fault),
    /// A hold ended.
    Ended
    {
        ended: Ended,
        why: Why,
        slot: usize,
        held_ms: u64,
    },
    /// A slot's endpoint did not join the wait set: its fault's arrival goes
    /// unseen, and the hold ends at its deadline.
    NotWatched
    {
        slot: usize, err: i64
    },
    /// A slot is out of use: no endpoint replaced the one it lost.
    Retired(usize),
}

/// crashd's side of the hold: the slots' state, their endpoints, and the wait
/// set the thread waits on.
struct Hold
{
    /// On the heap: the slots' state, kept beside the endpoints, would put
    /// crashd's serving frame past the stack-frame bound.
    holds: Box<Holds>,
    /// The endpoint memmgr redirects to; memmgr alone holds a SEND on it.
    endpoint: u64,
    /// The endpoint each slot's fault is redirected to; crashd alone holds a
    /// cap to it.
    slots: [u64; SLOTS_MADE],
    wait_set: u64,
    /// A wait set of its own for one look at a slot's endpoint
    /// ([`Hold::is_queued`]).
    probe: u64,
    /// The runtime's memory-pressure Notification, in the wait set.
    pressure: u64,
    /// memmgr's level and draw room as the last read gave them; memmgr
    /// signals `pressure` on every change of the level and every opening of
    /// the draw room, so the level holds until the Notification carries a
    /// bit, and the draw room only while it reads short: a fault that reaches
    /// the hold endpoint reads it again ([`Hold::dispatch_held`]).
    rooms: Rooms,
    /// The guard of every receive crashd's thread makes.
    guard: RecvGuard,
    /// What this turn did and has not logged.
    events: Vec<Event>,
}

/// Serve the crash endpoint `endpoint` with the hold of faults for at most
/// `stall_ms` each, registered with memmgr on the `memmgr.hold` seed
/// `register`, and the live-core endpoint `live` when it is nonzero, as crashd's
/// main loop, after touching the thread's stack and the heap a report under
/// `CRITICAL` uses; return, with nothing made, when the hold cannot start,
/// logged, for the loop without it.
pub fn serve(
    stall_ms: u64,
    register: u64,
    endpoint: u64,
    live: u64,
    policy: &Policy,
    authority: u64,
    ipc_buf: *mut u64,
)
{
    let hold = match Hold::start(stall_ms, register, endpoint, live, ipc_buf)
    {
        Ok(hold) => hold,
        Err(why) =>
        {
            bounded(|| std::os::seraph::log!(warn: "fault hold off: {why}"));
            return;
        }
    };
    std::os::seraph::thread::touch_stack::<{ crate::STACK_TOUCH_BYTES }>();
    crate::touch_heap();
    bounded(|| {
        std::os::seraph::log!("fault hold on, deadline_ms={stall_ms}");
        std::os::seraph::log!("reporting crashes");
    });
    hold.serve(endpoint, live, policy, authority, ipc_buf);
}

/// Make a wait set of `capacity` members; `None` when the kernel refuses it.
fn wait_set(capacity: u32) -> Option<u64>
{
    std::os::seraph::object_slab_retype(
        std::os::seraph::wait_set_retype_bytes(u64::from(capacity)),
        |s| syscall::wait_set_create(s, capacity).ok(),
    )
}

/// Register `endpoint` with memmgr as the hold's (`HOLD_REGISTER`) through
/// `register`: whether memmgr took it. The request gives memmgr the one SEND on
/// the endpoint, and a copy of crashd's own SEND on memmgr's, which names the
/// process whose faults memmgr redirects none of.
fn register_endpoint(register: u64, endpoint: u64, ipc_buf: *mut u64) -> bool
{
    let own = std::os::seraph::startup_info().memmgr_endpoint;
    let Ok(send) = syscall::cap_derive(endpoint, syscall::RIGHTS_EP_SEND)
    else
    {
        return false;
    };
    let Ok(own) = syscall::cap_derive(own, syscall::RIGHTS_EP_SEND)
    else
    {
        delete_caps(&[send]);
        return false;
    };
    let msg = IpcMessage::builder(memmgr_labels::HOLD_REGISTER)
        .cap(send)
        .cap(own)
        .build();
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(register, &msg, ipc_buf) };
    // The copies are gone whatever the outcome, as in `crate::register`.
    delete_caps(&[send, own]);
    reply.is_ok_and(|r| r.label == memmgr_errors::SUCCESS)
}

impl Hold
{
    /// Make the hold endpoint, the slots' endpoints and the wait set of the
    /// crash endpoint `endpoint`, the live-core endpoint `live` when it is
    /// nonzero, the hold endpoint and the pressure Notification, read memmgr's
    /// memory, and register the hold endpoint with memmgr; the reason, with
    /// nothing left made, when the process has no pressure registration, an
    /// object cannot be made, or memmgr refuses the endpoint.
    fn start(
        stall_ms: u64,
        register: u64,
        endpoint: u64,
        live: u64,
        ipc_buf: *mut u64,
    ) -> Result<Self, &'static str>
    {
        let pressure = std::os::seraph::memory_pressure_notification()
            .ok_or("no memory-pressure registration")?;
        if register == 0
        {
            return Err("no hold authority delivered");
        }
        let mut hold = Self {
            holds: Box::new(Holds::new(stall_ms)),
            endpoint: std::os::seraph::create_endpoint().unwrap_or(0),
            slots: core::array::from_fn(|_| std::os::seraph::create_endpoint().unwrap_or(0)),
            wait_set: wait_set(WAIT_SET_MEMBERS).unwrap_or(0),
            probe: wait_set(1).unwrap_or(0),
            pressure,
            rooms: read_rooms(),
            guard: RecvGuard::new(recv_pool::log_recv_failure),
            events: Vec::with_capacity(EVENTS_MAX),
        };
        let started = hold.join(endpoint, live).and_then(|()| {
            if register_endpoint(register, hold.endpoint, ipc_buf)
            {
                Ok(())
            }
            else
            {
                Err("memmgr refused the hold endpoint")
            }
        });
        if let Err(why) = started
        {
            // Deleting the set removes the members it took.
            delete_caps(&[hold.wait_set, hold.probe, hold.endpoint]);
            delete_caps(&hold.slots);
            return Err(why);
        }
        // A change signalled before now is in the read made here.
        hold.read_rooms_now();
        Ok(hold)
    }

    /// Join the sources every wait covers to the wait set; the reason when an
    /// object was not made or does not join.
    fn join(&self, endpoint: u64, live: u64) -> Result<(), &'static str>
    {
        if self.endpoint == 0 || self.slots.contains(&0)
        {
            return Err("hold endpoints not made");
        }
        let joined = self.wait_set != 0
            && self.probe != 0
            && syscall::wait_set_add(self.wait_set, endpoint, WAKE_FAULT).is_ok()
            && syscall::wait_set_add(self.wait_set, self.pressure, WAKE_PRESSURE).is_ok()
            && syscall::wait_set_add(self.wait_set, self.endpoint, WAKE_HOLD).is_ok()
            && (live == 0 || syscall::wait_set_add(self.wait_set, live, WAKE_LIVE).is_ok());
        if joined
        {
            Ok(())
        }
        else
        {
            Err("hold wait set not made")
        }
    }

    /// Serve the crash endpoint `endpoint` with the hold, and the live-core
    /// endpoint `live`: end each hold whose memory is there, whose slot is
    /// needed or whose stall passed, then wait for a fault, a live-core request,
    /// a signal from memmgr, or the next end. A report delays the holds' ends
    /// and the faults that arrive meanwhile by at most its bounds, and a core,
    /// which none is written of while a fault is held, delays the faults that
    /// arrive meanwhile until at most the dump's ([`crate::dump::DUMP_BOUND`])
    /// after the end of the last device phase of a system sleep that overlapped
    /// the core, or after its start when none did, and a live one by the bound of
    /// its snapshot's release more ([`crate::live::RELEASE_BOUND`]). Each reply
    /// goes through one slot that sends alone ([`Reply::in_wait_set`]), and a
    /// turn's last reply is sent at the loop's top, before the holds' ends
    /// receive from their endpoints, since a receive would release a caller
    /// whose reply is still owed.
    fn serve(
        mut self,
        endpoint: u64,
        live: u64,
        policy: &Policy,
        authority: u64,
        ipc_buf: *mut u64,
    ) -> !
    {
        let mut reply = Slot {
            reply: Reply::in_wait_set(),
            endpoint,
        };
        loop
        {
            let _ = reply.flush(ipc_buf);
            self.refresh_rooms();
            self.end_ready(ipc_buf, &mut reply);
            self.log_events();
            // 0 waits without bound; an end due within the millisecond waits
            // one.
            let timeout = self
                .holds
                .next_end(self.rooms)
                .map_or(0, |at| at.saturating_sub(now_ms()).max(1));
            match syscall::wait_set_wait_timeout(self.wait_set, timeout)
            {
                Ok(WAKE_FAULT) =>
                {
                    // SAFETY: ipc_buf is the registered IPC buffer page.
                    let received = unsafe { ipc::ipc_try_recv(endpoint, ipc_buf) };
                    if let Some(msg) = guarded(&mut self.guard, &received)
                    {
                        self.dispatch(msg, policy, authority, ipc_buf, &mut reply);
                    }
                }
                Ok(WAKE_LIVE) =>
                {
                    // SAFETY: ipc_buf is the registered IPC buffer page.
                    let received = unsafe { ipc::ipc_try_recv(live, ipc_buf) };
                    if let Some(msg) = guarded(&mut self.guard, &received)
                    {
                        let dump = self.dump();
                        crate::live::serve(msg, authority, ipc_buf, dump, &mut reply);
                    }
                }
                Ok(WAKE_HOLD) =>
                {
                    // SAFETY: ipc_buf is the registered IPC buffer page.
                    let received = unsafe { ipc::ipc_try_recv(self.endpoint, ipc_buf) };
                    if let Some(msg) = guarded(&mut self.guard, &received)
                    {
                        self.dispatch_held(msg, ipc_buf, &mut reply);
                    }
                }
                // A held fault reached its slot's endpoint; memory that came
                // back for it is acted on at the loop's top.
                Ok(badge) if (WAKE_SLOT..WAKE_SLOT_END).contains(&badge) =>
                {
                    let slot =
                        usize::try_from(badge.saturating_sub(WAKE_SLOT)).unwrap_or(usize::MAX);
                    self.arrived(slot);
                }
                // A signal from memmgr, read at the loop's top; then an end
                // that is due.
                Ok(_) =>
                {}
                Err(e)
                    if e == SyscallError::WouldBlock as i64
                        || e == SyscallError::Interrupted as i64 =>
                {}
                Err(e) =>
                {
                    bounded(|| std::os::seraph::log!(warn: "hold wait failed, err={e}"));
                    std::thread::sleep(std::time::Duration::from_millis(WAIT_RETRY_MS));
                }
            }
        }
    }

    /// Take a signal from memmgr and read its level and draw room.
    fn refresh_rooms(&mut self)
    {
        if syscall::notification_try_wait(self.pressure).is_ok()
        {
            self.rooms = read_rooms();
        }
    }

    /// Read memmgr's level and draw room, which a signal taken with it is in.
    fn read_rooms_now(&mut self)
    {
        let _ = syscall::notification_try_wait(self.pressure);
        self.rooms = read_rooms();
    }

    /// Whether a report that has logged its block, or a live core, may write a
    /// core now: not while crashd holds a fault, nor while memmgr's level reads
    /// `CRITICAL` or its draw room is short, read now, since memmgr does not
    /// signal the draw room's closing. A dump's buffers and the file system's writes need
    /// pages, and a fault of the file system's threads that memmgr declines for
    /// want of them comes to crashd, which serves nothing until the dump ends,
    /// so a held fault would outlast its stall and the dump would wait on it.
    fn dump(&mut self) -> Dump
    {
        self.read_rooms_now();
        let short = self.rooms.level == Room::Short || self.rooms.draw == Room::Short;
        if short || self.holds.any()
        {
            Dump::MemoryShort
        }
        else
        {
            Dump::Allowed
        }
    }

    /// Answer `msg` from the crash endpoint: a message the request gate does
    /// not admit (`crashd_labels::FAULT_TABLE`) with its refusal; report and
    /// decline every fault. Its reason word decides nothing: it is that of the
    /// process's own handler as well as memmgr's.
    fn dispatch(
        &mut self,
        msg: &IpcMessage,
        policy: &Policy,
        authority: u64,
        ipc_buf: *mut u64,
        reply: &mut Slot,
    )
    {
        if let Err(refused) = gate(&crashd_labels::FAULT_TABLE, msg)
        {
            reply.set(&refused.reply());
            return;
        }
        handle_fault(msg, policy, authority, ipc_buf, || self.dump(), reply);
    }

    /// Answer `msg` from the hold endpoint, a fault memmgr declined for want of
    /// memory and redirected: hold it, resume it at once when the memory it
    /// waits for came back since, or forward it when no slot is free for it.
    fn dispatch_held(&mut self, msg: &IpcMessage, ipc_buf: *mut u64, reply: &mut Slot)
    {
        if let Err(refused) = gate(&crashd_labels::FAULT_TABLE, msg)
        {
            reply.set(&refused.reply());
            return;
        }
        let said = HoldFault::from_word(msg.word(FAULT_FORWARD_REASON_WORD));
        let addr = msg.word(1);
        let fault = Fault {
            key: Key {
                process: said.process,
                page: addr & !(PAGE_SIZE - 1),
            },
            addr,
            code: u64::from(said.code),
        };
        if self.holds.nearly_full()
        {
            self.free_withdrawn();
        }
        // memmgr does not signal the draw room's closing, and its decline of
        // this fault may have closed it since the last read; a stale open would
        // resume the fault into the same decline.
        self.read_rooms_now();
        match self.holds.admit(now_ms(), fault, self.rooms)
        {
            Admit::Hold { slot, .. } => self.redirect(slot, fault, ipc_buf, reply),
            Admit::Resume =>
            {
                let _ = reply.send_now(&IpcMessage::new(FAULT_REPLY_RESUME), ipc_buf);
                self.events.push(Event::ResumedAtOnce(fault));
            }
            Admit::Full =>
            {
                let _ = reply.send_now(&forward(&fault), ipc_buf);
                self.events.push(Event::NoSlot(fault));
            }
        }
    }

    /// End the hold of each fault the kernel withdrew from its slot after it
    /// arrived, so its slot is free. It receives nothing: the reply to the
    /// fault being dispatched is owed.
    fn free_withdrawn(&mut self)
    {
        for slot in self.holds.arrived_slots()
        {
            if self.is_queued(slot)
            {
                continue;
            }
            if let Some(ended) = self.holds.end(slot, Why::Crowded, Found::Nothing)
            {
                self.events.push(ended_event(ended, Why::Crowded, slot));
            }
        }
    }

    /// Whether a fault is queued on `slot`'s endpoint, which has left the wait
    /// set, found without receiving it; true when the endpoint does not join
    /// the probe's set.
    fn is_queued(&self, slot: usize) -> bool
    {
        let Some(&target) = self.slots.get(slot)
        else
        {
            return true;
        };
        if syscall::wait_set_add(self.probe, target, 0).is_err()
        {
            return true;
        }
        let ready = syscall::wait_set_try_wait(self.probe);
        let _ = syscall::wait_set_remove(self.probe, target);
        ready != Err(SyscallError::WouldBlock as i64)
    }

    /// Redirect `fault`, whose reply crashd holds, to `slot`'s endpoint, which
    /// [`Holds::admit`] gave it, through `reply`, sent at once: its outcome
    /// decides the hold.
    fn redirect(&mut self, slot: usize, fault: Fault, ipc_buf: *mut u64, reply: &mut Slot)
    {
        let Some(&target) = self.slots.get(slot)
        else
        {
            return;
        };
        // The slot reaches the endpoint as the delivery's word 4.
        let redirect = IpcMessage::builder(FAULT_REPLY_REDIRECT)
            .word(0, u64::try_from(slot).unwrap_or(u64::MAX))
            .cap(target)
            .build();
        // The endpoint's cap stays crashd's when the reply is not delivered:
        // the slot keeps it.
        if !reply.send_now(&redirect, ipc_buf)
        {
            let _ = self.holds.cancel(slot);
            self.events.push(Event::NotRedirected(fault));
            return;
        }
        // Until the fault arrives, memory coming back does not end the hold.
        let badge = WAKE_SLOT.saturating_add(u64::try_from(slot).unwrap_or(u64::MAX));
        if let Err(err) = syscall::wait_set_add(self.wait_set, target, badge)
        {
            self.events.push(Event::NotWatched { slot, err });
        }
        // A repeat's line is that of the first hold of its page.
        if let Some(held) = self.holds.held(slot).filter(|h| h.logged)
        {
            self.events.push(Event::Held(held));
        }
    }

    /// End each hold that ends now: the one whose slot the next fault needs
    /// ([`Holds::crowded`]), every one whose memory is there and whose fault has
    /// arrived, every one whose stall passed, and then re-ask every held commit
    /// overrun that has arrived while the last read gives the draw room short
    /// and memmgr not evicting for it ([`Holds::reasks`]). Each read crashd
    /// makes is followed by this, at the loop's top: after a signal from
    /// memmgr, after a fault it dispatched, and after a held fault arrived.
    fn end_ready(&mut self, ipc_buf: *mut u64, reply: &mut Slot)
    {
        if let Some(slot) = self.holds.crowded()
        {
            self.end(slot, Why::Crowded, ipc_buf, reply);
        }
        let now = now_ms();
        for slot in self.holds.opened(now, self.rooms)
        {
            self.end(slot, Why::RoomOpened, ipc_buf, reply);
        }
        for slot in self.holds.due(now)
        {
            self.end(slot, Why::Due, ipc_buf, reply);
        }
        for slot in self.holds.reasks(now, self.rooms)
        {
            self.end(slot, Why::Reask, ipc_buf, reply);
        }
    }

    /// Receive the held fault from its slot's endpoint `target` without waiting:
    /// whether it was queued there, or `None` when the receive settled nothing
    /// and the hold stays. A message the gate refuses is answered its refusal
    /// through `reply` and is not the held fault, which may still come.
    fn receive(&mut self, target: u64, ipc_buf: *mut u64, reply: &mut Slot) -> Option<Found>
    {
        // SAFETY: ipc_buf is the registered IPC buffer page.
        match unsafe { ipc::ipc_try_recv(target, ipc_buf) }
        {
            Ok(msg) =>
            {
                self.guard.on_success();
                if let Err(refused) = gate(&crashd_labels::FAULT_TABLE, &msg)
                {
                    let _ = reply.send_now(&refused.reply(), ipc_buf);
                    return None;
                }
                Some(Found::Fault)
            }
            Err(e) if e == SyscallError::WouldBlock as i64 => Some(Found::Nothing),
            // A receive that failed says nothing of the fault, which may
            // still be queued, and a failure that keeps repeating ends crashd.
            Err(e) =>
            {
                self.guard.on_failure(e);
                None
            }
        }
    }

    /// End the hold in `slot` because `why`: receive its fault from the slot's
    /// endpoint, and resume or forward it, or, when it is no longer queued
    /// there, free the slot, or, when it has not arrived by its end, replace the
    /// slot's endpoint. Memory that came back before the fault arrived leaves
    /// the hold as it is. The fault's reply goes through `reply`, empty here,
    /// and is sent at once, since the next end's receive would release its
    /// caller.
    fn end(&mut self, slot: usize, why: Why, ipc_buf: *mut u64, reply: &mut Slot)
    {
        let Some(&target) = self.slots.get(slot)
        else
        {
            return;
        };
        let Some(found) = self.receive(target, ipc_buf, reply)
        else
        {
            return;
        };
        let Some(ended) = self.holds.end(slot, why, found)
        else
        {
            return;
        };
        // Not a member once its fault arrived; the error is then ignored.
        let _ = syscall::wait_set_remove(self.wait_set, target);
        self.events.push(ended_event(ended, why, slot));
        match ended
        {
            Ended::Resume(_) =>
            {
                let _ = reply.send_now(&IpcMessage::new(FAULT_REPLY_RESUME), ipc_buf);
            }
            Ended::Forward(held) =>
            {
                let _ = reply.send_now(&forward(&held.fault), ipc_buf);
            }
            Ended::Withdrawn(_) =>
            {}
            Ended::Undelivered(_) => self.replace(slot),
        }
    }

    /// Record that `slot`'s fault reached its endpoint, and take the endpoint
    /// out of the wait set, which would otherwise return it on every wait
    /// while the fault waits there.
    fn arrived(&mut self, slot: usize)
    {
        let Some(&target) = self.slots.get(slot)
        else
        {
            return;
        };
        let _ = syscall::wait_set_remove(self.wait_set, target);
        self.holds.arrived(slot);
        // memmgr may have stopped evicting for this fault since crashd read
        // the room for it ([`Hold::end_ready`]).
        if self
            .holds
            .held(slot)
            .is_some_and(|h| h.waits == Waits::DrawRoom)
        {
            self.read_rooms_now();
        }
    }

    /// Give `slot` a new endpoint in place of the one its undelivered fault
    /// was redirected to. The endpoint leaves the wait set and crashd's cap
    /// goes, so a late delivery's own reference is that endpoint's last, and
    /// the fault is released unhandled when it parks there
    /// (docs/fault-handling.md § Liveness, rule 1). With no new endpoint the
    /// slot is retired.
    fn replace(&mut self, slot: usize)
    {
        let Some(cell) = self.slots.get_mut(slot)
        else
        {
            return;
        };
        let _ = syscall::wait_set_remove(self.wait_set, *cell);
        delete_caps(&[*cell]);
        *cell = std::os::seraph::create_endpoint().unwrap_or(0);
        if *cell == 0
        {
            self.holds.retire(slot);
            self.events.push(Event::Retired(slot));
        }
    }

    /// Log what this turn did, its replies sent, under one bound over all the
    /// lines.
    fn log_events(&mut self)
    {
        if self.events.is_empty()
        {
            return;
        }
        bounded(|| self.events.iter().for_each(log_event));
        self.events.clear();
    }
}

/// The reply that forwards `fault` to its thread's exception handler with
/// memmgr's code, as memmgr would have declined it.
fn forward(fault: &Fault) -> IpcMessage
{
    IpcMessage::builder(FAULT_REPLY_FORWARD)
        .word(0, fault.code)
        .build()
}

/// The event of the hold in `slot` that ended because `why`.
fn ended_event(ended: Ended, why: Why, slot: usize) -> Event
{
    let (Ended::Resume(held)
    | Ended::Forward(held)
    | Ended::Withdrawn(held)
    | Ended::Undelivered(held)) = ended;
    Event::Ended {
        ended,
        why,
        slot,
        held_ms: now_ms().saturating_sub(held.since),
    }
}

/// Log `event`, a hold's deadline given as the time from its start. A held
/// fault is named by memmgr's identity of its process (`HoldFault`), which is
/// not the badge a report names it by.
fn log_event(event: &Event)
{
    match *event
    {
        Event::Held(held) => std::os::seraph::log!(
            "fault held: {}, process={} addr={:#x} reason={} deadline_ms={}",
            short_of(held.waits),
            held.fault.key.process,
            held.fault.addr,
            held.fault.code,
            held.deadline.saturating_sub(held.since)
        ),
        Event::ResumedAtOnce(fault) => std::os::seraph::log!(
            "fault resumed at once: {}, process={} addr={:#x}",
            came_back(oom_hold::waits_on(fault.code)),
            fault.key.process,
            fault.addr
        ),
        Event::NoSlot(fault) => std::os::seraph::log!(
            warn: "fault not held: no free hold slot, process={} addr={:#x}",
            fault.key.process,
            fault.addr
        ),
        Event::NotRedirected(fault) => std::os::seraph::log!(
            warn: "fault not held: redirect not delivered, process={} addr={:#x}",
            fault.key.process,
            fault.addr
        ),
        Event::Ended {
            ended,
            why,
            slot,
            held_ms,
        } => log_ended(ended, why, slot, held_ms),
        Event::NotWatched { slot, err } =>
        {
            std::os::seraph::log!(warn: "hold slot {slot} not watched, err={err}");
        }
        Event::Retired(slot) =>
        {
            std::os::seraph::log!(warn: "hold slot {slot} retired: no endpoint made");
        }
    }
}

/// Log how the hold in `slot` ended after `held_ms`. A fault that only waited
/// out the pause before its resume ([`Turn::Retry`]) is resumed with no line,
/// so one memmgr goes on declining does not fill the log.
fn log_ended(ended: Ended, why: Why, slot: usize, held_ms: u64)
{
    match ended
    {
        Ended::Resume(held) if held.turn == Turn::Retry =>
        {}
        Ended::Resume(held) if why == Why::Reask => std::os::seraph::log!(
            "fault re-asked: no commit draw room without eviction, process={} addr={:#x} \
             held_ms={held_ms}",
            held.fault.key.process,
            held.fault.addr
        ),
        Ended::Resume(held) => std::os::seraph::log!(
            "fault resumed: {}, process={} addr={:#x} held_ms={held_ms}",
            came_back(held.waits),
            held.fault.key.process,
            held.fault.addr
        ),
        Ended::Forward(held) if why == Why::Crowded => std::os::seraph::log!(
            warn: "fault hold cut: slot needed, process={} addr={:#x} held_ms={held_ms}",
            held.fault.key.process,
            held.fault.addr
        ),
        Ended::Forward(held) => std::os::seraph::log!(
            warn: "fault hold timed out, process={} addr={:#x} held_ms={held_ms}",
            held.fault.key.process,
            held.fault.addr
        ),
        Ended::Withdrawn(held) => std::os::seraph::log!(
            "fault withdrawn, process={} addr={:#x} held_ms={held_ms}",
            held.fault.key.process,
            held.fault.addr
        ),
        Ended::Undelivered(held) => std::os::seraph::log!(
            warn: "fault not delivered to its hold, process={} addr={:#x} held_ms={held_ms} slot={slot}",
            held.fault.key.process,
            held.fault.addr
        ),
    }
}

/// memmgr's memory: the level, short at `CRITICAL`, and the draw room, short
/// until it is open, room for the most one committed draw takes
/// (`std::os::seraph::CommitDrawRoom::open`), with whether memmgr evicts for
/// a short committed draw, read in the same reply; each short, and memmgr taken as
/// evicting, when it cannot be read, so a held fault is forwarded at its
/// deadline rather than resumed into another decline.
fn read_rooms() -> Rooms
{
    let level = match std::os::seraph::memory_pressure()
    {
        Some(std::os::seraph::MemoryPressure::Critical) | None => Room::Short,
        Some(_) => Room::Open,
    };
    let room = std::os::seraph::commit_draw_room();
    let draw = match room
    {
        Some(r) if r.open => Room::Open,
        Some(_) | None => Room::Short,
    };
    Rooms {
        level,
        draw,
        evicting: room.is_none_or(|r| r.evicting),
    }
}

/// What a held fault that waits for `waits` is short of, as its hold's line
/// names it.
const fn short_of(waits: Waits) -> &'static str
{
    match waits
    {
        Waits::Level => "memory critical",
        Waits::DrawRoom => "no commit draw room",
        Waits::LevelOrDrawRoom => "memory critical and no commit draw room",
    }
}

/// What came back for a fault that waits for `waits`, as its resume's line
/// names it.
const fn came_back(waits: Waits) -> &'static str
{
    match waits
    {
        Waits::Level => "memory no longer critical",
        Waits::DrawRoom => "commit draw room open",
        Waits::LevelOrDrawRoom => "memory no longer critical or commit draw room open",
    }
}
