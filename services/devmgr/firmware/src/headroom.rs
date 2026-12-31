// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/devmgr/firmware/src/headroom.rs

//! The requests and hotplug jobs devmgr refuses while its own `CSpace` is
//! short of its slot headroom and a top-up was refused
//! (`services/devmgr/docs/responsibilities.md` § `CSpace` headroom).
//!
//! A refused request keeps none of the capabilities it carried, so the slots
//! left, and the IPC receive reserve the next top-up's reply needs, stay
//! free. Only the requests and jobs whose kept capabilities grow with
//! requests are refused; the others keep none, or a fixed number that a
//! repeat does not add to. acpid's `ACPI_REGION_GRANT` is refused in its job,
//! for a memory page devmgr does not keep yet alone
//! ([`crate::acpid::Grants::room`]).

use ipc::{devmgr_dma_errors, devmgr_dma_labels, devmgr_errors, devmgr_labels};

/// Whether serving `op` may take a slot of devmgr's `CSpace`, so that the
/// registry holds its headroom first, which can call memmgr for a top-up.
/// `QUERY_DEVICE_PHASE` answers two words from a record, so a run of them, which
/// devmgr does not bound, costs it no more than the answers.
#[must_use]
pub fn registry_takes_slots(op: devmgr_labels::RegistryOp) -> bool
{
    op != devmgr_labels::RegistryOp::DevicePhase
}

/// The error devmgr's registry refuses `op` with while its `CSpace` is
/// short: `OUT_OF_RESOURCES` for `WATCH_CLASS`, each of which keeps a
/// Notification; `None` for every other operation. `SET_DRIVERS_DIR` keeps
/// two directory caps at most, the drivers directory's and the platform
/// tables', once per boot, `BIND_DRIVERS` one while its pass is pending;
/// `ACPI_REGION_GRANT` is judged in its job, once it is known whether its page
/// is kept already ([`crate::acpid::Grants::room`]); and the rest keep nothing
/// past the reply, or what a repeat does not add to.
#[must_use]
pub fn registry_refusal(op: devmgr_labels::RegistryOp) -> Option<u64>
{
    use devmgr_labels::RegistryOp as Op;
    match op
    {
        Op::WatchClass => Some(devmgr_errors::OUT_OF_RESOURCES),
        Op::AcpiTable
        | Op::HostBridge
        | Op::SetDriversDir
        | Op::ShutdownDevice
        | Op::BindDrivers
        | Op::MintClassSend
        | Op::AcpiResources
        | Op::RegionGrant
        | Op::PciConfig
        | Op::OscResult
        | Op::BridgeWindows
        | Op::PrtTable
        | Op::Hotplug
        | Op::Device
        | Op::DeclineRestart
        | Op::DeviceLocation
        | Op::DevicePhase
        | Op::SleepStep
        | Op::WakeStep
        | Op::AbortStep => None,
    }
}

/// The error devmgr's DMA thread refuses `op` with while its `CSpace` is
/// short: `OUT_OF_RESOURCES` for `DMA_MAP`, which keeps the mapped Memory
/// cap; `None` for `DMA_UNMAP` and `DMA_FAULTS`, which keep nothing.
#[must_use]
pub fn dma_refusal(op: devmgr_dma_labels::Op) -> Option<u64>
{
    match op
    {
        devmgr_dma_labels::Op::Map => Some(devmgr_dma_errors::OUT_OF_RESOURCES),
        devmgr_dma_labels::Op::Unmap | devmgr_dma_labels::Op::Faults => None,
    }
}

/// The error devmgr refuses a hotplug job of `event` with while its
/// `CSpace` is short, acpid's `ACPI_HOTPLUG` and the poller's alike:
/// `OUT_OF_RESOURCES` for `HOTPLUG_ADDED`, whose add job keeps the
/// configuration page of each function it reads and the held pages of each
/// function's BARs; `None` for `HOTPLUG_REMOVED` and every other event. A
/// removal job runs for a card that is leaving: it frees the capabilities of
/// each driver it withdraws, and keeps at most the configuration page of each
/// function it quiesces, which devmgr keeps once per function for the boot,
/// so a repeat adds none.
#[must_use]
pub fn hotplug_refusal(event: u64) -> Option<u64>
{
    (event == devmgr_labels::HOTPLUG_ADDED).then_some(devmgr_errors::OUT_OF_RESOURCES)
}

#[cfg(test)]
mod tests
{
    use super::*;

    #[test]
    fn only_a_hotplug_add_job_is_refused()
    {
        assert_eq!(
            hotplug_refusal(devmgr_labels::HOTPLUG_ADDED),
            Some(devmgr_errors::OUT_OF_RESOURCES)
        );
        assert_eq!(hotplug_refusal(devmgr_labels::HOTPLUG_REMOVED), None);
        for event in 2..=64
        {
            assert_eq!(hotplug_refusal(event), None, "event {event}");
        }
    }

    // Defect caught: a run of phase queries that has devmgr call memmgr, or a
    // request that keeps a capability served with no headroom held.
    #[test]
    fn only_the_phase_query_takes_no_slot()
    {
        for row in devmgr_labels::REGISTRY_TABLE.rows()
        {
            assert_eq!(
                registry_takes_slots(row.op),
                row.opcode != devmgr_labels::QUERY_DEVICE_PHASE,
                "label {}",
                row.opcode
            );
        }
    }

    #[test]
    fn the_registry_refuses_only_a_class_watch()
    {
        for row in devmgr_labels::REGISTRY_TABLE.rows()
        {
            let refusal = (row.opcode == devmgr_labels::WATCH_CLASS)
                .then_some(devmgr_errors::OUT_OF_RESOURCES);
            assert_eq!(registry_refusal(row.op), refusal, "label {}", row.opcode);
        }
    }

    #[test]
    fn the_dma_thread_refuses_only_a_map()
    {
        use devmgr_dma_labels::Op;
        assert_eq!(
            dma_refusal(Op::Map),
            Some(devmgr_dma_errors::OUT_OF_RESOURCES)
        );
        assert_eq!(dma_refusal(Op::Unmap), None);
        assert_eq!(dma_refusal(Op::Faults), None);
    }
}
