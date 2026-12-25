// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svcmgr/src/emergency.rs

//! svcmgr's emergency print: its lines written to the serial driver itself,
//! when no log sink will take them. svcmgr makes it when the log sink is down
//! for good with no init-logd known to serve, when an instance it reports has not
//! opened its gate within its bound, when an instance with no receiver certain
//! before its gate dies before it opens it, when it kills an instance as hung with no
//! init-logd known to serve (`svcmgr_defs::sink_watch::kill_lines`), and when
//! the log sink ends down after a kill inside an instance's handover whose
//! destroy procmgr does not make
//! (`svcmgr_defs::sink_watch::not_destroyed_lines`)
//! (`services/svcmgr/docs/restart-protocol.md` § Log sink start and
//! emergency print, § Hung log sink). The bytes and the calls are `svcmgr_defs::emergency`'s.
//! Every call is bounded, and the whole print too (`PRINT_BOUND_MS`); the
//! print logs nothing, and it stops at the first call that fails or once its
//! bound is spent, so it holds svcmgr's main loop no longer than that bound.

use ipc::IpcMessage;
use ipc::serial_labels::{SERIAL_WRITE_BYTES, SERIAL_WRITE_SENT};
use registry::Resolver;
use svcmgr_defs::class::class_publication;
use svcmgr_defs::emergency::{
    Call, PRINT_BOUND_MS, Reach, call_bound_ms, calls, log_unprinted, render_all,
};
use svcmgr_defs::held_lines::Line;
use svcmgr_defs::sink_watch::KillLines;

use crate::registry_lookup_derived;

/// Write `lines` as `how` says: logged ([`log_bounded`]) while init-logd
/// still serves the log endpoint, printed ([`print`]) when no init-logd is
/// known to serve it, for `KillLines::PrintedElseLogged` printed and logged
/// instead when the print reached no serial driver
/// (`svcmgr_defs::emergency::log_unprinted`), and not at all for
/// `KillLines::Held`, whose lines go with a later write. Either way they
/// take no longer than `PRINT_BOUND_MS`, the fallback's log calls bounded by
/// what the print left of it, which the hung log sink's kill counts
/// (`svcmgr_defs::sink_watch::SINK_START_CAP_MS`).
pub(crate) fn write<'a>(
    how: KillLines,
    registry: &mut registry::Registry,
    ipc_buf: *mut u64,
    lines: impl IntoIterator<Item = Line<'a>>,
)
{
    let deadline = std::time::Instant::now()
        .checked_add(std::time::Duration::from_millis(u64::from(PRINT_BOUND_MS)));
    match how
    {
        KillLines::Logged => log_until(deadline, lines),
        KillLines::Printed =>
        {
            print(registry, ipc_buf, lines);
        }
        KillLines::PrintedElseLogged =>
        {
            let lines: Vec<Line<'a>> = lines.into_iter().collect();
            let reach = print(registry, ipc_buf, lines.iter().copied());
            if log_unprinted(how, reach)
            {
                log_until(deadline, lines);
            }
        }
        KillLines::Held =>
        {}
    }
}

/// Log `lines`, their log calls bounded together by `deadline`, the end of
/// the `PRINT_BOUND_MS` the print's calls are bounded by
/// (`std::os::seraph::with_call_deadline`), so a receiver that does not
/// answer holds svcmgr's main loop no longer than the print would; a line
/// the bound cuts is dropped.
fn log_until<'a>(deadline: Option<std::time::Instant>, lines: impl IntoIterator<Item = Line<'a>>)
{
    let log = || {
        for line in lines
        {
            crate::restart::log_line(&line);
        }
    };
    match deadline
    {
        Some(deadline) => std::os::seraph::with_call_deadline(deadline, log),
        None => log(),
    }
}

/// Print `lines`, each above debug, on the serial driver, stamped with the
/// time since boot, each call bounded by what `call_bound_ms` leaves it.
/// Nothing is printed when the serial class or its driver cannot be resolved
/// within the bound: then, and only then, the print returns
/// [`Reach::NoDriver`], and [`Reach::Driver`] once it has the driver, whatever
/// its write calls do.
pub(crate) fn print<'a>(
    registry: &mut registry::Registry,
    ipc_buf: *mut u64,
    lines: impl IntoIterator<Item = Line<'a>>,
) -> Reach
{
    let began_ns = crate::now_ns();
    let left = || call_bound_ms(crate::now_ns().saturating_sub(began_ns));
    let us = syscall::system_info(syscall_abi::SystemInfoType::ElapsedUs as u64).unwrap_or(0);
    let bytes = render_all(us, lines);
    let Some(class) = class_publication(b"serial")
        .and_then(|name| registry_lookup_derived(registry, &name, Resolver::Seed).ok())
    else
    {
        return Reach::NoDriver;
    };
    // SAFETY: ipc_buf is svcmgr's main thread's registered IPC buffer.
    let driver = unsafe { ipc::first_device_from_within(class, 0, ipc_buf, left) };
    let _ = syscall::cap_delete(class);
    let Ok((_, driver)) = driver
    else
    {
        return Reach::NoDriver;
    };
    for call in calls(&bytes)
    {
        let Some(ms) = left()
        else
        {
            break;
        };
        let msg = match call
        {
            Call::Bytes(chunk) =>
            {
                let label = SERIAL_WRITE_BYTES | ((chunk.len() as u64) << 16);
                IpcMessage::builder(label).bytes(0, chunk).build()
            }
            Call::Barrier => IpcMessage::new(SERIAL_WRITE_BYTES | SERIAL_WRITE_SENT),
        };
        // SAFETY: ipc_buf is svcmgr's main thread's registered IPC buffer.
        match unsafe { ipc::ipc_call_timeout(driver, &msg, ipc_buf, ms) }
        {
            Ok(reply)
                if ipc::reply::take::<0, 0>(&reply, &[ipc::serial_errors::BAD_LENGTH]).is_ok() =>
            {}
            _ => break,
        }
    }
    let _ = syscall::cap_delete(driver);
    Reach::Driver
}
