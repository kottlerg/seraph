// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/arch/x86_64/ioport_syscalls.rs

//! Tier 1 (x86-64): `SYS_IOPORT_BIND`, and `SYS_CAP_DERIVE` over a range of
//! ports, on the `IoPort` cap of the initial capability set.

use syscall::{cap_create_cspace, cap_create_thread, cap_derive, cap_derive_range, cap_info};
use syscall_abi::{CAP_INFO_TAG_RIGHTS, RIGHTS_ALL, SyscallError};

use crate::{TestContext, TestResult};

/// `ioport_bind` binds an I/O port range to a thread: binds ktest's root `IoPort`
/// cap ([`super::io_port_cap`]) to a test thread. If ktest holds no `IoPort`
/// cap, the test is skipped.
pub fn bind(ctx: &TestContext) -> TestResult
{
    // Create a thread to receive the port range and scan for a cap.
    let cs = cap_create_cspace(ctx.memory_base, 4)
        .map_err(|_| "create_cspace for ioport_bind test failed")?;
    let th = cap_create_thread(ctx.memory_base, ctx.aspace_cap, cs, 0, 0, 0)
        .map_err(|_| "cap_create_thread for ioport_bind test failed")?;

    let result = match bind_root(th)
    {
        Ok(Some(_)) => Ok(()),
        Ok(None) =>
        {
            crate::log("hw::ioport_bind SKIP (no IoPort cap)");
            Ok(())
        }
        Err(e) => Err(e),
    };
    syscall::cap_delete(th).ok();
    syscall::cap_delete(cs).ok();
    result
}

/// Bind ktest's root `IoPort` cap ([`super::io_port_cap`]) to `th`; returns
/// its handle, or `None` when ktest holds none. `OutOfMemory`, the table's three pages missing
/// from `th`'s `CSpace` pool, and any other refusal fail the test.
fn bind_root(th: u64) -> Result<Option<u64>, &'static str>
{
    let Some(cap) = super::io_port_cap()
    else
    {
        return Ok(None);
    };
    match syscall::ioport_bind(th, cap)
    {
        Ok(()) => Ok(Some(cap)),
        Err(e) if e == SyscallError::OutOfMemory as i64 =>
        {
            Err("hw::ioport_bind: the binding table could not be funded")
        }
        Err(_) => Err("hw::ioport_bind: the bind of the root IoPort cap was refused"),
    }
}

/// A thread's port-binding table comes from its own `CSpace`'s pool, and that
/// `CSpace`'s teardown returns it when the `CSpace` dies before the thread
/// ([core/kernel/docs/capability-internals.md § `IoPort`
/// Bindings](../../../../kernel/docs/capability-internals.md#ioport-bindings)):
/// after the `CSpace`, then the thread, are deleted, `memory_base` has every
/// byte back. A bind of the thread its `CSpace`'s death left `Exited` is
/// refused with `InvalidCapability`.
pub fn bind_table_outlives_no_pool(ctx: &TestContext) -> TestResult
{
    let available =
        || syscall::cap_info(ctx.memory_base, syscall_abi::CAP_INFO_MEMORY_AVAILABLE).unwrap_or(0);
    let before = available();
    // Three pool pages, exactly the table's.
    let cs = cap_create_cspace(ctx.memory_base, 4)
        .map_err(|_| "hw::ioport_bind_teardown: cap_create_cspace failed")?;
    let Ok(th) = cap_create_thread(ctx.memory_base, ctx.aspace_cap, cs, 0, 0, 0)
    else
    {
        syscall::cap_delete(cs).ok();
        return Err("hw::ioport_bind_teardown: cap_create_thread failed");
    };
    let bound = bind_root(th);
    // The CSpace goes first: its teardown stops the thread and frees its table.
    let deleted = syscall::cap_delete(cs);
    let rebind = match bound
    {
        Ok(Some(slot)) => Some(syscall::ioport_bind(th, slot)),
        _ => None,
    };
    syscall::cap_delete(th).ok();
    let after = available();
    match bound
    {
        Err(e) => return Err(e),
        Ok(None) =>
        {
            crate::log("hw::ioport_bind_teardown SKIP (no IoPort cap)");
            return Ok(());
        }
        Ok(Some(_)) =>
        {}
    }
    if deleted.is_err()
    {
        return Err("hw::ioport_bind_teardown: cap_delete(cs) failed");
    }
    if rebind != Some(Err(SyscallError::InvalidCapability as i64))
    {
        return Err("hw::ioport_bind_teardown: a bind of an Exited thread was not refused");
    }
    if after != before
    {
        return Err("hw::ioport_bind_teardown: the CSpace's pages did not all come back");
    }
    Ok(())
}

/// A child of the root `IoPort` cap over one port, and one over a part of a
/// child's own range, are made while the source stays whole; a range that does
/// not lie in the source's is refused with `InvalidArgument`, one an offset
/// counted from port 0 would reach included, and so is a child over ports for
/// a Memory cap. If ktest holds no `IoPort` cap, the test is skipped.
pub fn derive_range(ctx: &TestContext) -> TestResult
{
    const REFUSED: Result<u64, i64> = Err(SyscallError::InvalidArgument as i64);
    /// First port of the outer child, and its count.
    const OUTER: (u16, u16) = (0x4E0, 4);
    let Some(outer) = super::ioport::derive_ports(OUTER.0, OUTER.1)
    else
    {
        crate::log("hw::ioport_derive_range SKIP (no IoPort cap over the test's ports)");
        return Ok(());
    };
    let inner = cap_derive_range(outer, RIGHTS_ALL, 1, 2);
    // Each would fit had the offset been a port number, or had the range been
    // checked against the root's.
    let refused = [(3, 2), (4, 1), (0x4E1, 1), (u64::MAX, 2), (1 << 16, 1)]
        .iter()
        .all(|&(offset, length)| cap_derive_range(outer, RIGHTS_ALL, offset, length) == REFUSED);
    let whole = cap_derive(outer, RIGHTS_ALL);
    let memory = cap_derive_range(ctx.memory_base, RIGHTS_ALL, 0, 1);
    // The revoke reaches both children.
    let revoked = syscall::cap_revoke_all(outer);
    let reached = inner.is_ok_and(|cap| cap_info(cap, CAP_INFO_TAG_RIGHTS).is_err())
        && whole.is_ok_and(|cap| cap_info(cap, CAP_INFO_TAG_RIGHTS).is_err());
    syscall::cap_delete(outer).ok();
    if !refused
    {
        return Err("hw::ioport_derive_range: a range outside the source's was not refused");
    }
    if memory != REFUSED
    {
        return Err("hw::ioport_derive_range: a range of a Memory cap was not refused");
    }
    if inner.is_err() || whole.is_err() || revoked.is_err() || !reached
    {
        return Err("hw::ioport_derive_range: the children were not made, or outlived the revoke");
    }
    Ok(())
}
