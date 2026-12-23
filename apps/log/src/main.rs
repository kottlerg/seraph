// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// apps/log/src/main.rs

//! `log`: shows and follows logd's history in logd's console format, and
//! lists and sets logd's sinks (apps/log/README.md). It finds its two
//! authorities by name, `logd.read` and `logd.control`, the named
//! capabilities its entry asks for, either absent where the session's image
//! grants do not grant it.

use std::io::Write;
use std::process::ExitCode;

use ipc::IpcMessage;
use ipc::log_query::Subscribed;
use log_cli::{
    Command, Error, Filter, Follow, Show, Slots, USAGE, authority, last, list_senders, list_sinks,
    parse_args, read_up, set_sink,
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
    let named = |name: &str| std::os::seraph::bootstrap_cap(name);
    let found = authority(&command, |name| named(name).is_some())
        .and_then(|name| named(name).ok_or_else(|| format!("no {name} authority")));
    let cap = match found
    {
        Ok(cap) => cap,
        Err(refusal) =>
        {
            eprintln!("log: {refusal}");
            return ExitCode::from(FAILED);
        }
    };
    let mut call = |msg: &IpcMessage| call_on(cap, msg);
    let outcome = match command
    {
        Command::Show(show) => run_show(&show, &mut call),
        Command::Senders => run_senders(&mut call),
        Command::Sinks => list_sinks(&mut call).map(|lines| print_lines(&lines)),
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

/// Write each of `lines` to stdout. A closed stdout ends the listing; nothing
/// is left to report.
fn print_lines(lines: &[String])
{
    let mut out = std::io::stdout().lock();
    for line in lines
    {
        if writeln!(out, "{line}").is_err()
        {
            break;
        }
    }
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

/// Subscribe `follower` for a read of one logd instance, whose end then says
/// that the read may mix two instances' answers. With no free subscription
/// the read goes on unchecked, `None`, and stderr says so.
fn subscribe_for_read(
    follower: &mut Follower,
    call: &mut dyn FnMut(&IpcMessage) -> Result<IpcMessage, i64>,
) -> Result<Option<Subscribed>, Error>
{
    match follower.subscribe(call)
    {
        Ok(sub) => Ok(Some(sub)),
        Err(log_follow::Error::Refused(ipc::log_query::QUERY_FULL)) =>
        {
            eprintln!("log: logd has no free subscription; a restart during the read goes unseen");
            Ok(None)
        }
        Err(e) => Err(e.into()),
    }
}

/// List the senders of the logd instance subscribed to before the first read.
fn run_senders(call: &mut dyn FnMut(&IpcMessage) -> Result<IpcMessage, i64>) -> Result<(), Error>
{
    let mut follower = Follower::new().ok_or(Error::Call(SyscallError::OutOfMemory as i64))?;
    let subscribed = subscribe_for_read(&mut follower, call)?.is_some();
    let lines = list_senders(call, &mut || subscribed && follower.current_ended())?;
    print_lines(&lines);
    Ok(())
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
    // mixing its entries, named through the old slots, into the output.
    let mut follower = Follower::new().ok_or(Error::Call(SyscallError::OutOfMemory as i64))?;
    let sub = subscribe_for_read(&mut follower, call)?;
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
