// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/terminal/src/session.rs

//! The terminal as an interface of sessiond
//! (services/sessiond/docs/ipc-interface.md): it registers itself once per
//! sessiond instance, and opens each session through the `sessiond.console`
//! SEND, handing over the leader's three pipes and the relay its end is
//! posted to.
//!
//! The terminal's end reaches sessiond through an end queue the terminal
//! registers on itself with procmgr once, and of which it hands sessiond a
//! receive right at each registration: sessiond then ends the terminal's
//! sessions whatever ends the terminal.

use std::os::seraph::process::SessionStdio;
use std::time::Duration;

use ipc::{IpcMessage, procmgr_errors, procmgr_labels, sessiond_labels as sl};

/// How long the terminal waits before it asks again after a refusal other
/// than memory pressure.
const RETRY: Duration = Duration::from_secs(1);

/// The longest the terminal waits for the pressure level to change before it
/// asks again, while sessiond refuses to open for critical memory.
const PRESSURE_WAIT: Duration = Duration::from_secs(1);

/// Entries the end queue holds: procmgr's one post of the terminal's end.
const END_QUEUE_CAPACITY: u32 = 1;

/// The profile the terminal opens: the one image policy binds to the console
/// interface (`sessiond_labels::CONSOLE_INTERFACE`).
const PROFILE: &[u8] = b"console";

/// What became of a session that sessiond opened but did not start.
enum Unstarted
{
    /// sessiond replied: the session is ended, or was lost with the instance
    /// that opened it, and its relay is posted.
    Ended,
    /// A call failed, or sessiond's request gate refused it, so the relay
    /// may never be posted.
    Lost,
}

/// The terminal's standing with sessiond.
pub(crate) struct Client
{
    /// The `sessiond.console` SEND.
    operator: u64,
    /// The end queue registered with procmgr; 0 until it is.
    end_queue: u64,
    /// The nonce sessiond knows the terminal by; 0 while unregistered.
    nonce: u64,
    /// Whether the wait for memory pressure to change was logged.
    pressure_logged: bool,
    /// Whether sessiond's refusal to open while the machine goes down was
    /// logged.
    shutdown_logged: bool,
    /// Whether sessiond's refusal of the profile, or its wait for a profile
    /// the console's requires or for owner storage, was logged.
    profile_logged: bool,
}

impl Client
{
    pub(crate) fn new(operator: u64) -> Self
    {
        Self {
            operator,
            end_queue: 0,
            nonce: 0,
            pressure_logged: false,
            shutdown_logged: false,
            profile_logged: false,
        }
    }

    /// Open and start a session, asking again until sessiond does; its
    /// leader's streams and relay.
    pub(crate) fn open(&mut self) -> SessionStdio
    {
        loop
        {
            if let Some(stdio) = self.try_open()
            {
                self.pressure_logged = false;
                return stdio;
            }
        }
    }

    /// One attempt of [`Self::open`]: `None`, after the wait the refusal
    /// asks for, when no session started.
    fn try_open(&mut self) -> Option<SessionStdio>
    {
        if self.nonce == 0 && !self.register()
        {
            std::thread::sleep(RETRY);
            return None;
        }
        let mut stdio = match SessionStdio::new()
        {
            Ok(stdio) => stdio,
            Err(e) =>
            {
                std::os::seraph::log!(warn: "session streams not made: {e}");
                std::thread::sleep(RETRY);
                return None;
            }
        };
        let Ok(relay) = stdio.relay()
        else
        {
            stdio.refused();
            std::thread::sleep(RETRY);
            return None;
        };
        // No ring is handed over before the open succeeds, so after any
        // refusal no leader holds one.
        let reply = self.request_open(relay);
        let Some(reply) = reply
        else
        {
            stdio.refused();
            std::os::seraph::log!(warn: "OPEN_SESSION call failed");
            std::thread::sleep(RETRY);
            return None;
        };
        if reply.label != sl::SUCCESS
        {
            stdio.refused();
            self.wait_after_refusal(reply.label, reply.word(0));
            return None;
        }
        self.profile_logged = false;
        match self.hand_over(&mut stdio, reply.word(0))
        {
            Ok(()) => Some(stdio),
            Err(unstarted) =>
            {
                if matches!(unstarted, Unstarted::Ended)
                {
                    // The relay is posted: read it on a thread of its own, so
                    // the rings return once no leader maps them.
                    let _ = std::thread::Builder::new()
                        .name(String::from("terminal-unstarted"))
                        .spawn(move || {
                            let _ = stdio.wait();
                        });
                }
                std::thread::sleep(RETRY);
                None
            }
        }
    }

    /// After sessiond refused an open with `label` and the code `code`: log
    /// the refusal, once for a refusal that repeats, and wait what it asks
    /// before the next attempt.
    fn wait_after_refusal(&mut self, label: u64, code: u64)
    {
        match label
        {
            // A new sessiond instance: register with it.
            sl::UNKNOWN_INTERFACE => self.nonce = 0,
            sl::MEMORY_CRITICAL =>
            {
                if !self.pressure_logged
                {
                    self.pressure_logged = true;
                    std::os::seraph::log!("OPEN_SESSION refused, memory critical");
                }
                // A process with no pressure registration cannot wait for a
                // change: it asks again after the plain retry wait.
                if let Err(e) = std::os::seraph::wait_memory_pressure(Some(PRESSURE_WAIT))
                    && e.kind() != std::io::ErrorKind::TimedOut
                {
                    std::thread::sleep(RETRY);
                }
            }
            sl::PROFILE_REFUSED | sl::NOT_READY | sl::OWNERS_ABSENT =>
            {
                // Image policy binds no console profile to the console, a
                // profile it requires has not started yet, or no mount is at
                // `/data/owners` for the owner storage it uses: ask again.
                if !self.profile_logged
                {
                    self.profile_logged = true;
                    std::os::seraph::log!(
                        warn: "OPEN_SESSION of the console profile refused, label={label:#x}"
                    );
                }
                std::thread::sleep(RETRY);
            }
            sl::SHUTTING_DOWN =>
            {
                // sessiond has ended every session for a power-off or reset:
                // the machine goes down, and the terminal asks again only in
                // case it does not.
                if !self.shutdown_logged
                {
                    self.shutdown_logged = true;
                    std::os::seraph::log!("OPEN_SESSION refused, shutting down");
                }
                std::thread::sleep(RETRY);
            }
            _ =>
            {
                std::os::seraph::log!(warn: "OPEN_SESSION refused, label={label:#x}, code={code}");
                std::thread::sleep(RETRY);
            }
        }
    }

    /// `OPEN_SESSION` of [`PROFILE`] with the relay `relay`: sessiond's
    /// reply, or `None` when the call failed. The relay derivation is gone
    /// whatever the outcome ([`Self::ask`]).
    fn request_open(&self, relay: u64) -> Option<IpcMessage>
    {
        let Some((words, count)) = sl::pack_open(self.nonce, PROFILE)
        else
        {
            let _ = syscall::cap_delete(relay);
            return None;
        };
        let mut req = IpcMessage::builder(sl::OPEN_SESSION)
            .words(0, words.get(..count).unwrap_or_default())
            .cap(relay)
            .build();
        self.ask(&mut req)
    }

    /// Send `req` to sessiond until it is answered otherwise than `BUSY`,
    /// which sessiond answers, the request's capabilities carried back, while
    /// the operator's place among its requests in flight is taken
    /// (`sessiond_labels::BUSY`, which has procmgr's code): the answer, or
    /// `None` when a call failed. The capabilities of `req` are gone whatever
    /// the outcome: one a call moved has a stale handle, whose delete fails,
    /// and one a failed call or a refused transfer left here is freed
    /// (docs/ipc-design.md § Message Format).
    fn ask(&self, req: &mut IpcMessage) -> Option<IpcMessage>
    {
        let ipc_buf = std::os::seraph::current_ipc_buf();
        // SAFETY: ipc_buf is this thread's registered IPC buffer page.
        let reply = unsafe { ipc::procmgr_busy::call(self.operator, req, ipc_buf, || None) }.ok();
        for &cap in req.caps()
        {
            let _ = syscall::cap_delete(cap);
        }
        reply
    }

    /// Hand sessiond the leader's three streams, then start the session `key`
    /// names.
    fn hand_over(&mut self, stdio: &mut SessionStdio, key: u64) -> Result<(), Unstarted>
    {
        for direction in [
            procmgr_labels::PIPE_DIR_STDIN,
            procmgr_labels::PIPE_DIR_STDOUT,
            procmgr_labels::PIPE_DIR_STDERR,
        ]
        {
            self.hand_stream(stdio, key, direction)?;
        }
        let mut req = IpcMessage::builder(sl::START_SESSION)
            .word(0, self.nonce)
            .word(1, key)
            .build();
        self.expect_success(&mut req, "START_SESSION")
    }

    /// Hand sessiond the leader's stream `direction` of the session `key`
    /// names.
    fn hand_stream(
        &mut self,
        stdio: &mut SessionStdio,
        key: u64,
        direction: u64,
    ) -> Result<(), Unstarted>
    {
        let Some([memory, data, space]) = stdio.handoff(direction)
        else
        {
            return Err(Unstarted::Lost);
        };
        let mut req = IpcMessage::builder(sl::SESSION_STDIO)
            .word(0, self.nonce)
            .word(1, key)
            .word(2, direction)
            .word(3, stdio.ring_capacity())
            .cap(memory)
            .cap(data)
            .cap(space)
            .build();
        self.expect_success(&mut req, "SESSION_STDIO")
    }

    /// Ask `req` ([`Self::ask`]; `what`, for the log) and map its reply: any
    /// refusal ends the session.
    fn expect_success(&mut self, req: &mut IpcMessage, what: &str) -> Result<(), Unstarted>
    {
        let Some(reply) = self.ask(req)
        else
        {
            std::os::seraph::log!(warn: "{what} call failed");
            return Err(Unstarted::Lost);
        };
        match reply.label
        {
            sl::SUCCESS => Ok(()),
            // The request gate refused the request, which changed nothing:
            // the session is not ended, so its relay is not posted.
            ipc::gate::REQUEST_REFUSED =>
            {
                std::os::seraph::log!(
                    warn: "{what} refused by sessiond's gate: {:?}",
                    ipc::gate::refusal_of(&reply)
                );
                Err(Unstarted::Lost)
            }
            label =>
            {
                if label == sl::UNKNOWN_INTERFACE
                {
                    self.nonce = 0;
                }
                std::os::seraph::log!(
                    warn: "{what} refused, label={label:#x}, code={}",
                    reply.word(0)
                );
                Err(Unstarted::Ended)
            }
        }
    }

    /// Register with sessiond under a fresh nonce, first registering the end
    /// queue with procmgr if it is not yet; `false`, logged, on a failure.
    fn register(&mut self) -> bool
    {
        if self.end_queue == 0
        {
            self.end_queue = register_end_queue().unwrap_or(0);
            if self.end_queue == 0
            {
                std::os::seraph::log!(warn: "end queue not registered");
                return false;
            }
        }
        let nonce = match syscall::random_u64()
        {
            Ok(nonce) if nonce != 0 => nonce,
            _ => return false,
        };
        let Ok(recv) = syscall::cap_derive(self.end_queue, syscall::RIGHTS_EQ_RECV)
        else
        {
            return false;
        };
        let req = IpcMessage::builder(sl::REGISTER_INTERFACE)
            .word(0, nonce)
            .cap(recv)
            .build();
        let label = call(self.operator, &req).map(|r| r.label);
        // The copy is gone whatever the outcome: one the call moved has a
        // stale handle, whose delete fails, and one a failed call or a
        // refused transfer left here is freed (docs/ipc-design.md § Message
        // Format). sessiond deletes the copy of a request it refuses.
        let _ = syscall::cap_delete(recv);
        match label
        {
            Some(sl::SUCCESS) =>
            {
                self.nonce = nonce;
                true
            }
            other =>
            {
                std::os::seraph::log!(warn: "REGISTER_INTERFACE refused: {other:?}");
                false
            }
        }
    }
}

/// Make an event queue and register it with procmgr as the terminal's end
/// queue (`procmgr_labels::REGISTER_END_QUEUE`); its RECV cap, kept for
/// the terminal's life.
fn register_end_queue() -> Option<u64>
{
    let queue = std::os::seraph::object_slab_retype(
        std::os::seraph::event_queue_retype_bytes(u64::from(END_QUEUE_CAPACITY), 0),
        |s| syscall::event_queue_create(s, END_QUEUE_CAPACITY).ok(),
    )?;
    let Ok(post) = syscall::cap_derive(queue, syscall::RIGHTS_EQ_POST)
    else
    {
        let _ = syscall::cap_delete(queue);
        return None;
    };
    let req = IpcMessage::builder(procmgr_labels::REGISTER_END_QUEUE)
        .word(0, 0)
        .cap(post)
        .build();
    let ep = std::os::seraph::startup_info().procmgr_endpoint;
    let registered = call(ep, &req).is_some_and(|r| r.label == procmgr_errors::SUCCESS);
    // The copy is gone whatever the outcome: one the call moved has a stale
    // handle, whose delete fails, and one a failed call or a refused
    // transfer left here is freed (docs/ipc-design.md § Message Format).
    let _ = syscall::cap_delete(post);
    if registered
    {
        Some(queue)
    }
    else
    {
        let _ = syscall::cap_delete(queue);
        None
    }
}

/// `ipc_call` on this thread's IPC buffer; `None` when the call fails.
fn call(ep: u64, req: &IpcMessage) -> Option<IpcMessage>
{
    // SAFETY: current_ipc_buf is this thread's registered IPC buffer page.
    unsafe { ipc::ipc_call(ep, req, std::os::seraph::current_ipc_buf()) }.ok()
}
