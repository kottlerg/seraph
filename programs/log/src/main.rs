// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/log/src/main.rs

//! `log`: shows and follows logd's history in logd's console format, and
//! lists and sets logd's sinks (programs/log/README.md). It takes its two
//! authorities from its spawner over the bootstrap protocol, slot 0
//! `logd.query` and slot 1 `logd.control`, either absent.

use std::io::Write;
use std::process::ExitCode;

use ipc::IpcMessage;
use ipc::log_query::{QUERY_STALE, Subscribed, subscribe_request};
use log_cli::{
    Command, Error, Filter, Follow, Show, Slots, USAGE, last, list_sinks, parse_args, read_up,
    set_sink,
};
use syscall_abi::SyscallError;

/// The wait-set badge of the subscription's signal.
const WAKE_SIGNAL: u64 = 1;

/// The wait-set badge of the event queue the token's observer posts to.
const WAKE_END: u64 = 2;

/// Observer nodes, and entries, of the event queue: the current
/// subscription's binding, and an ended one's whose post is still to come.
const OBSERVERS: u32 = 4;

/// Exit code of a refused or failed run.
const FAILED: u8 = 1;

/// Exit code of a command line `log` does not take.
const USAGE_FAILED: u8 = 2;

fn main() -> ExitCode
{
    let command = match parse_args(std::env::args().skip(1))
    {
        Ok(command) => command,
        Err(e) =>
        {
            eprintln!("log: {e}\n{USAGE}");
            return ExitCode::from(USAGE_FAILED);
        }
    };
    if command == Command::Help
    {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let [query, control] = authorities();
    let (cap, name) = match command
    {
        Command::Show(_) => (query, "logd.query"),
        Command::Sinks | Command::SinkSet { .. } | Command::Help => (control, "logd.control"),
    };
    if cap == 0
    {
        if query == 0 && control == 0
        {
            eprintln!("log: no log authority");
        }
        else
        {
            eprintln!("log: no {name} authority");
        }
        return ExitCode::from(FAILED);
    }
    let mut call = |msg: &IpcMessage| call_on(cap, msg);
    let outcome = match command
    {
        Command::Show(show) => run_show(&show, &mut call),
        Command::Sinks => list_sinks(&mut call).map(|lines| {
            let mut out = std::io::stdout().lock();
            for line in lines
            {
                // A closed stdout ends the listing; nothing is left to report.
                if writeln!(out, "{line}").is_err()
                {
                    break;
                }
            }
        }),
        Command::SinkSet { name, key, value } => set_sink(&name, &key, &value, &mut call),
        Command::Help => Ok(()),
    };
    match outcome
    {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) =>
        {
            eprintln!("log: {e}");
            ExitCode::from(FAILED)
        }
    }
}

/// The two bootstrap slots, slot 0 `logd.query` and slot 1 `logd.control`,
/// `0` for an absent one; both `0` for a process
/// spawned with no creator endpoint, or whose bootstrap fails.
fn authorities() -> [u64; 2]
{
    let creator = std::os::seraph::startup_info().creator_endpoint;
    if creator == 0
    {
        return [0, 0];
    }
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
    unsafe { ipc::bootstrap::request_slots::<2>(creator, ipc_buf) }.unwrap_or([0, 0])
}

/// The IPC call of `msg` on `cap`.
fn call_on(cap: u64, msg: &IpcMessage) -> Result<IpcMessage, i64>
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
    unsafe { ipc::ipc_call(cap, msg, ipc_buf) }
}

/// Write `bytes` to stdout and flush them, so a follower's reader sees each
/// page as it comes. A closed stdout is not reported: the reader is gone.
fn emit(bytes: &[u8])
{
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(bytes).and_then(|()| out.flush());
}

/// Show the history `show` asks for and, with `-f`, follow it.
fn run_show(
    show: &Show,
    call: &mut dyn FnMut(&IpcMessage) -> Result<IpcMessage, i64>,
) -> Result<(), Error>
{
    let filter = Filter::of(show);
    if show.follow == Follow::Yes
    {
        return follow(show, &filter, call);
    }
    let mut slots = Slots::read(call)?;
    if let Some(sender) = show.sender.as_ref().filter(|s| !slots.any(s))
    {
        eprintln!("log: no sender matches {sender}");
    }
    match show.count
    {
        Some(count) =>
        {
            emit(&last(count, None, &filter, &mut slots, call)?.concat());
            Ok(())
        }
        None => read_up(&mut 0, 0, None, &filter, &mut slots, call, &mut emit),
    }
}

/// A follower's kernel objects: the Notification logd signals, the event
/// queue the token's sole-reference observer posts to, and the wait set
/// of the two.
struct Follower
{
    signal: u64,
    events: u64,
    wait: u64,
    /// The current subscription's binding of the token's observer, the
    /// correlator its post carries; a post of an earlier one is stale.
    binding: u64,
    token: u64,
}

impl Follower
{
    /// Make the three objects; `None` when memmgr funds none of them.
    fn new() -> Option<Self>
    {
        use std::os::seraph::{
            NOTIFICATION_RETYPE_BYTES, event_queue_retype_bytes, object_slab_retype,
            wait_set_retype_bytes,
        };
        let signal = object_slab_retype(NOTIFICATION_RETYPE_BYTES, |slab| {
            syscall::cap_create_notification(slab).ok()
        })?;
        let events = object_slab_retype(
            event_queue_retype_bytes(u64::from(OBSERVERS), u64::from(OBSERVERS)),
            |slab| syscall::event_queue_create_observed(slab, OBSERVERS, OBSERVERS).ok(),
        )?;
        let wait = object_slab_retype(wait_set_retype_bytes(2), |slab| {
            syscall::wait_set_create(slab, 2).ok()
        })?;
        syscall::wait_set_add(wait, signal, WAKE_SIGNAL).ok()?;
        syscall::wait_set_add(wait, events, WAKE_END).ok()?;
        Some(Self {
            signal,
            events,
            wait,
            binding: 0,
            token: 0,
        })
    }

    /// Subscribe on `query`, ending the subscription held, and observe the
    /// new token, whose fall to this reference says logd has gone or ended
    /// the subscription (services/logd/docs/ipc-interface.md § Subscriptions).
    fn subscribe(
        &mut self,
        call: &mut dyn FnMut(&IpcMessage) -> Result<IpcMessage, i64>,
    ) -> Result<Subscribed, Error>
    {
        if self.token != 0
        {
            // The token is this process's own slot; a failed delete leaves a
            // subscription logd ends when this process exits.
            let _ = syscall::cap_delete(self.token);
            self.token = 0;
        }
        let signal =
            syscall::cap_derive(self.signal, syscall::RIGHTS_NTF_NOTIFY).map_err(Error::Call)?;
        let reply = call(&subscribe_request(signal)).map_err(Error::Call)?;
        let sub = Subscribed::decode(&reply).map_err(Error::Refused)?;
        self.token = sub.token;
        self.binding = self.binding.wrapping_add(1);
        syscall::cap_bind_sole_reference(sub.token, self.events, self.binding)
            .map_err(Error::Call)?;
        Ok(sub)
    }

    /// Wait for the next wake: `true` once logd has retained entries,
    /// `false` once the current subscription's token has fallen to this
    /// reference.
    fn wait(&self) -> Result<bool, Error>
    {
        loop
        {
            match syscall::wait_set_wait(self.wait)
            {
                Ok(WAKE_SIGNAL) =>
                {
                    // Clear the signal before the read, so an entry retained
                    // during the read wakes the next wait.
                    let _ = syscall::notification_try_wait(self.signal);
                    return Ok(true);
                }
                Ok(WAKE_END) =>
                {
                    if self.current_ended()
                    {
                        return Ok(false);
                    }
                }
                Ok(_) => (),
                // An upcall or a stop interrupts the wait; it is taken again.
                Err(e) if e == SyscallError::Interrupted as i64 => (),
                Err(e) => return Err(Error::Call(e)),
            }
        }
    }

    /// Take every post the event queue holds; whether one is the current
    /// binding's.
    fn current_ended(&self) -> bool
    {
        let mut ended = false;
        while let Ok(post) = syscall::event_recv_entry(self.events, syscall_abi::WAIT_TRY_ONCE)
        {
            ended |= post.tag == self.binding;
        }
        ended
    }
}

/// The logd instance a follow reads: its epoch, its slot table, and the
/// `seq` to read from.
struct Reading
{
    epoch: u64,
    slots: Option<Slots>,
    cursor: u64,
}

/// Whether `e` says the logd a call reached has ended: a read refused as
/// another instance's, or a call its server's death woke
/// (core/kernel/docs/ipc-internals.md). A stop of this process wakes a call
/// the same way, which subscribing again also handles.
fn logd_ended(e: Error) -> bool
{
    e == Error::Refused(QUERY_STALE) || e == Error::Call(SyscallError::Interrupted as i64)
}

/// Follow the history: subscribe, write the history before the reply's
/// next `seq`, then each entry logd retains, until killed. A logd that ends,
/// said by its token's post, a `QUERY_STALE` read or an interrupted call at
/// any point, is subscribed to again; a new instance is followed from its
/// oldest entry with its own slots (services/logd/docs/sinks.md § External
/// sinks).
fn follow(
    show: &Show,
    filter: &Filter,
    call: &mut dyn FnMut(&IpcMessage) -> Result<IpcMessage, i64>,
) -> Result<(), Error>
{
    let mut follower = Follower::new().ok_or(Error::Call(SyscallError::OutOfMemory as i64))?;
    let mut reading = None;
    loop
    {
        match follow_one(&mut follower, &mut reading, show, filter, call)
        {
            Ok(()) => (),
            Err(e) if logd_ended(e) => (),
            Err(e) => return Err(e),
        }
    }
}

/// One subscription of a follow: subscribe, write what `reading` has not
/// yet shown, then read on each signal; `Ok` once the subscription's token
/// falls. `reading` is `None` until the first history is written, and
/// keeps the place a failed read reached.
fn follow_one(
    follower: &mut Follower,
    reading: &mut Option<Reading>,
    show: &Show,
    filter: &Filter,
    call: &mut dyn FnMut(&IpcMessage) -> Result<IpcMessage, i64>,
) -> Result<(), Error>
{
    let sub = follower.subscribe(call)?;
    if reading.as_ref().is_some_and(|r| r.epoch != sub.epoch)
    {
        eprintln!("log: logd restarted");
        *reading = Some(Reading {
            epoch: sub.epoch,
            slots: None,
            cursor: sub.oldest,
        });
    }
    let r = if let Some(r) = reading
    {
        r
    }
    else
    {
        // The slots are read once subscribed, so they are the
        // subscribed instance's.
        let mut slots = Slots::read(call)?;
        let mut cursor = 0;
        if let Some(count) = show.count
        {
            let lines = last(count, Some(sub.next), filter, &mut slots, call)?;
            // A newest-first walk carries no epoch: a logd that ended
            // during it may have answered as another instance.
            if follower.current_ended()
            {
                return Ok(());
            }
            emit(&lines.concat());
            cursor = sub.next;
        }
        reading.insert(Reading {
            epoch: sub.epoch,
            slots: Some(slots),
            cursor,
        })
    };
    let slots = match &mut r.slots
    {
        Some(slots) => slots,
        None => r.slots.insert(Slots::read(call)?),
    };
    loop
    {
        read_up(&mut r.cursor, r.epoch, None, filter, slots, call, &mut emit)?;
        if !follower.wait()?
        {
            return Ok(());
        }
    }
}
