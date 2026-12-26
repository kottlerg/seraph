// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/arch/x86_64/ioport.rs

//! Per-thread I/O port access for ktest (x86-64).
//!
//! Records the kernel-minted root [`CapType::IoPort`] cap and derives a cap
//! over the ports each consumer (`serial`, `acpi_shutdown`, the port tests)
//! asks for, so each grant is confined to the ports its consumer drives.
//!
//! Once `ioport_bind` succeeds for a thread, the grant lasts as long as the
//! cap it was made through: deleting that cap or revoking an ancestor of it
//! withdraws it
//! ([capability-model.md](../../../../../docs/capability-model.md) § `IoPort` (x86-64 only)).
//! The caps a consumer binds therefore stay in ktest's `CSpace`.

use init_protocol::{CapType, InitInfo};

/// The root `IoPort` cap and the port range it covers.
#[derive(Clone, Copy)]
struct RootCap
{
    /// The cap's handle, or 0 when ktest holds none.
    cap: u64,
    /// First port covered by the cap.
    base: u64,
    /// Ports covered by the cap.
    ports: u64,
}

// ktest is single-threaded on every path that touches this.
static mut ROOT: RootCap = RootCap {
    cap: 0,
    base: 0,
    ports: 0,
};

/// Record the root `IoPort` cap that `info` describes. Called once from
/// `main::run`, before any consumer.
pub fn init(info: &InitInfo)
{
    let Some(d) = crate::init_info::descriptors(info)
        .iter()
        .find(|d| d.cap_type == CapType::IoPort)
    else
    {
        return;
    };
    // SAFETY: ktest is single-threaded on this initialisation path.
    unsafe {
        ROOT = RootCap {
            cap: d.slot,
            base: d.aux0,
            ports: d.aux1,
        };
    }
}

/// The root cap's handle, or `None` when ktest holds none. A bind through it
/// grants every port it covers.
pub fn root_cap() -> Option<u64>
{
    // SAFETY: ktest is single-threaded.
    let cap = unsafe { ROOT }.cap;
    (cap != 0).then_some(cap)
}

/// Bind `[port, port + count)` to `thread_cap` through a cap over exactly
/// those ports ([`derive_ports`]), which stays in ktest's `CSpace` so the
/// binding lasts. Returns `true` on success.
pub fn bind_port_range(thread_cap: u64, port: u16, count: u16) -> bool
{
    derive_ports(port, count).is_some_and(|cap| syscall::ioport_bind(thread_cap, cap).is_ok())
}

/// Derive an `IoPort` cap over exactly `[port, port + count)` from the root
/// cap; `None` when `count` is 0, ktest holds no root cap, or the root does
/// not cover the range.
pub fn derive_ports(port: u16, count: u16) -> Option<u64>
{
    // SAFETY: ktest is single-threaded.
    let RootCap { cap, base, ports } = unsafe { ROOT };
    let offset = u64::from(port).checked_sub(base)?;
    if cap == 0 || offset.saturating_add(u64::from(count)) > ports
    {
        return None;
    }
    syscall::cap_derive_range(cap, syscall::RIGHTS_ALL, offset, u64::from(count)).ok()
}
