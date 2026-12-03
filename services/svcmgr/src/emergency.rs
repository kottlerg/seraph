// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svcmgr/src/emergency.rs

//! svcmgr's emergency print: its lines written to the serial driver itself,
//! when no log sink will take them. svcmgr makes it when the log sink is down
//! for good with no init-logd serving, and when a restarted one has not
//! opened its gate within its bound
//! (`services/svcmgr/docs/restart-protocol.md` § Log sink start and
//! emergency print). The bytes and the calls are `svcmgr_defs::emergency`'s.
//! Every call is bounded, and the whole print too (`PRINT_BOUND_MS`); the
//! print logs nothing, and it stops at the first call that fails or once its
//! bound is spent, so it holds svcmgr's main loop no longer than that bound.

use ipc::IpcMessage;
use ipc::serial_labels::{SERIAL_WRITE_BYTES, SERIAL_WRITE_SENT};
use registry::Resolver;
use svcmgr_defs::class::class_publication;
use svcmgr_defs::emergency::{Call, call_bound_ms, calls, render_all};
use svcmgr_defs::held_lines::Line;

use crate::registry_lookup_derived;

/// Print `lines`, each above debug, on the serial driver, stamped with the
/// time since boot, each call bounded by what `call_bound_ms` leaves it.
/// Nothing is printed when the serial class or its driver cannot be resolved
/// within the bound.
pub(crate) fn print<'a>(
    registry: &mut registry::Registry,
    ipc_buf: *mut u64,
    lines: impl IntoIterator<Item = Line<'a>>,
)
{
    let began_ns = crate::now_ns();
    let left = || call_bound_ms(crate::now_ns().saturating_sub(began_ns));
    let us = syscall::system_info(syscall_abi::SystemInfoType::ElapsedUs as u64).unwrap_or(0);
    let bytes = render_all(us, lines);
    let Some(class) = class_publication(b"serial")
        .and_then(|name| registry_lookup_derived(registry, &name, Resolver::Seed).ok())
    else
    {
        return;
    };
    // SAFETY: ipc_buf is svcmgr's main thread's registered IPC buffer.
    let driver = unsafe { ipc::first_device_from_within(class, 0, ipc_buf, left) };
    let _ = syscall::cap_delete(class);
    let Ok((_, driver)) = driver
    else
    {
        return;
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
            Ok(reply) if reply.label == ipc::serial_errors::SUCCESS =>
            {}
            _ => break,
        }
    }
    let _ = syscall::cap_delete(driver);
}
