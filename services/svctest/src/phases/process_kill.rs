// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/process_kill.rs

//! What the phases that kill a process share: the kill through the debug
//! authority, and the IOMMU driver's name on this architecture.

use super::swap::attach;
use crate::suspend::Suspender;

/// The IOMMU driver's name in `LIST_PROCESSES` on this architecture; it runs
/// only where the platform has an IOMMU.
#[cfg(target_arch = "x86_64")]
pub(super) const IOMMU_NAME: &str = "/system/services/drivers/iommu-vtd";
/// The IOMMU driver's name in `LIST_PROCESSES` on this architecture; it runs
/// only where the platform has an IOMMU.
#[cfg(target_arch = "riscv64")]
pub(super) const IOMMU_NAME: &str = "/system/services/drivers/iommu-riscv";

/// Kill the process `process` through an attach: its main thread takes a fault
/// no handler resolves ([`Suspender::fault`]). A failure panics naming
/// `phase` and `what`.
pub(super) fn kill(authority: u64, process: u64, what: &str, phase: &str)
{
    let threads = attach(authority, process, what);
    let main = *threads.first().expect("the attach returned a thread");
    let what = format!("{phase}: {what}");
    Suspender::new(&what).fault(main, &what);
    for cap in threads
    {
        let _ = syscall::cap_delete(cap);
    }
}
