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
use log_cli::{
    Command, Error, Filter, Follow, Show, Slots, USAGE, last, list_sinks, parse_args, read_up,
    set_sink,
};
use log_follow::Follower;
use syscall_abi::SyscallError;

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
    // A subscription names the instance the read is checked against, so a
    // logd that restarts during it ends the read with an error rather than
    // mixing its entries, named through the old slots, into the output. With
    // no free subscription the read goes on unchecked.
    let mut follower = Follower::new().ok_or(Error::Call(SyscallError::OutOfMemory as i64))?;
    let sub = match follower.subscribe(call)
    {
        Ok(sub) => Some(sub),
        Err(log_follow::Error::Refused(ipc::log_query::QUERY_FULL)) =>
        {
            eprintln!("log: logd has no free subscription; a restart during the read goes unseen");
            None
        }
        Err(e) => return Err(e.into()),
    };
    // Read once subscribed, so they are the subscribed instance's.
    let mut slots = Slots::read(call)?;
    if let Some(sender) = show.sender.as_ref().filter(|s| !s.any_in(&slots))
    {
        eprintln!("log: no sender matches {sender}");
    }
    let Some(count) = show.count
    else
    {
        let epoch = sub.as_ref().map_or(0, |s| s.epoch);
        return read_up(&mut 0, epoch, &filter, &mut slots, call, &mut emit);
    };
    let lines = last(
        count,
        sub.as_ref().map(|s| s.next),
        &filter,
        &mut slots,
        call,
    )?;
    // A newest-first walk carries no epoch: the subscription's end says
    // whether logd ended during it.
    if sub.is_some() && follower.current_ended()
    {
        return Err(Error::Refused(ipc::log_query::QUERY_STALE));
    }
    emit(&lines.concat());
    Ok(())
}

/// The logd instance a follow reads: its epoch, its slot table, and the
/// `seq` to read from.
struct Reading
{
    epoch: u64,
    slots: Option<Slots>,
    cursor: u64,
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
            Err(e) if e.ends_instance() => (),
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
        read_up(&mut r.cursor, r.epoch, filter, slots, call, &mut emit)?;
        if !follower.wait()?
        {
            return Ok(());
        }
    }
}
