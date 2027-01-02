// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/devmgr/firmware/src/headroom.rs

//! The marks devmgr holds its own `CSpace` above, one of slots and one of
//! bodies, and the requests and hotplug jobs it refuses while the `CSpace` is
//! short of either and a top-up was refused
//! (`services/devmgr/docs/responsibilities.md` § `CSpace` headroom).
//!
//! A refused request keeps none of the capabilities it carried, so the slots
//! left, and the IPC receive reserve the next top-up's reply needs, stay
//! free. Only the requests and jobs whose kept capabilities grow with
//! requests are refused; the others keep none, or a fixed number that a
//! repeat does not add to. acpid's `ACPI_REGION_GRANT` is refused in its job,
//! for a memory page devmgr does not keep yet alone
//! ([`crate::acpid::Grants::room`]).

use driver_binding::resources::{END_SLOTS, MAX_RESOURCES};
use ipc::{devmgr_dma_errors, devmgr_dma_labels, devmgr_errors, devmgr_labels};
use syscall_abi::CSPACE_SLOTS_PER_PAGE;

/// Capabilities one bound driver's resource takes in devmgr's `CSpace` while
/// it is bound: devmgr's own cap, carved for the record, and the driver's
/// copy, derived at the spawn. Each is also a body of the `CSpace`'s arena
/// (an `Mmio`, `IoPort`, or `Interrupt` capability).
const CAPS_PER_RESOURCE: u64 = 2;

/// The other capabilities of a bind that are bodies too, an `Mmio` one each:
/// the function's configuration page, which devmgr keeps once per function,
/// the bind's copy of it, and the pages of its MSI-X table. A bind given a
/// wired line makes no table cap, and the line's held cap in its place.
const DEVICE_BODIES: u64 = 3;

/// The other slots a bind takes before its spawn: devmgr's DMA capability of
/// the device, the driver's service and control endpoints, each with a slab it
/// may be retyped from, devmgr's SEND on the second, and the copy of the
/// driver's binary.
const BIND_SLOTS: u64 = 7;

/// Slots a spawn holds beyond its resources' copies: the end round's
/// endpoints ([`END_SLOTS`]), the badged creator, the argv and env, the three
/// caps of procmgr's create reply, and the death-observer `POST` copy.
const SPAWN_SLOTS: u64 = END_SLOTS as u64 + 6;

/// Slots the registry's workers and the DMA thread take while one thread
/// tops up: a few each, for
/// [`REGISTRY_WORKERS`](crate::waits::REGISTRY_WORKERS) workers and the DMA
/// thread. Each may be a body: on x86-64 a worker derives the `IoPort` cap a
/// `QUERY_ACPI_RESOURCES` of a fixed register block answers with.
const CONCURRENT_SLOTS: u64 = 16;

/// The bodies one record's bind makes at most, its carves and its driver's
/// spawn, at the declaration bound of resources ([`MAX_RESOURCES`]), with
/// those the other threads make meanwhile: 163, six arena pages. devmgr holds those pages as growth budget beyond
/// [`CSPACE_LOW_WATER`] (`syscall_abi::cspace_topup_pages_for`): slots free in
/// pages the `CSpace` already has hold no body.
pub const CSPACE_BODIES: u64 =
    CAPS_PER_RESOURCE * MAX_RESOURCES as u64 + DEVICE_BODIES + CONCURRENT_SLOTS;

/// General-allocation headroom of devmgr's `CSpace`, beyond the arena pages of
/// [`CSPACE_BODIES`], below which it tops the pool up: the slots one record's
/// bind takes at most and those the other threads take meanwhile, each body's
/// among them, and a page's slots for the directory page the `CSpace` may
/// spend as it grows, which its capacity counts as slots. 236 slots.
pub const CSPACE_LOW_WATER: u64 = CSPACE_BODIES + BIND_SLOTS + SPAWN_SLOTS + CSPACE_SLOTS_PER_PAGE;

/// Headroom a top-up funds: three times the mark, so a top-up comes only after
/// several dozen more bound drivers of a few resources each. With the arena
/// pages, about 19 pages.
pub const CSPACE_TOPUP_SLOTS: u64 = 3 * CSPACE_LOW_WATER;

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
/// function it quiesces and of the function 0 of a card not read before, which
/// devmgr keeps once per function for the boot, so a repeat adds none.
#[must_use]
pub fn hotplug_refusal(event: u64) -> Option<u64>
{
    (event == devmgr_labels::HOTPLUG_ADDED).then_some(devmgr_errors::OUT_OF_RESOURCES)
}

#[cfg(test)]
mod tests
{
    use super::*;
    use syscall_abi::{CSPACE_BODIES_PER_PAGE, PAGE_SIZE, cspace_topup_pages_for};

    /// A `CSpace` as the kernel allocates from it: free slots of the pages it
    /// has, and growth pages, which back slots or bodies. The arena has no
    /// free body, and the first slot page it adds spends a directory page.
    #[derive(Clone, Copy, Debug)]
    struct CSpace
    {
        free: u64,
        budget: u64,
        bodies: u64,
        directory: bool,
    }

    impl CSpace
    {
        fn new(free: u64, budget: u64) -> Self
        {
            Self {
                free,
                budget,
                bodies: 0,
                directory: false,
            }
        }

        /// Whether devmgr's hold goes on with no top-up.
        fn held(&self) -> bool
        {
            let headroom = self.free + self.budget * CSPACE_SLOTS_PER_PAGE;
            let budget = self.budget * PAGE_SIZE;
            cspace_topup_pages_for(headroom, budget, CSPACE_LOW_WATER, CSPACE_BODIES) == 0
        }

        fn page(&mut self) -> Option<()>
        {
            self.budget = self.budget.checked_sub(1)?;
            Some(())
        }

        fn slot(&mut self) -> Option<()>
        {
            if self.free == 0
            {
                if !self.directory
                {
                    self.page()?;
                    self.directory = true;
                }
                self.page()?;
                self.free = CSPACE_SLOTS_PER_PAGE;
            }
            self.free -= 1;
            Some(())
        }

        fn body(&mut self) -> Option<()>
        {
            if self.bodies == 0
            {
                self.page()?;
                self.bodies = CSPACE_BODIES_PER_PAGE;
            }
            self.bodies -= 1;
            self.slot()
        }

        /// One bind at the declaration bound, the other threads' bodies among
        /// its own, `before` of its slots that are
        /// no body's taken ahead of the bodies and `after` of them past them.
        fn bind(mut self, before: u64, after: u64) -> Option<()>
        {
            (0..before).try_for_each(|_| self.slot())?;
            (0..CSPACE_BODIES).try_for_each(|_| self.body())?;
            (0..after).try_for_each(|_| self.slot())
        }
    }

    // Defect caught: free slots of the pages the `CSpace` has counted as room
    // for the arena, so the hold asks for no top-up and a derivation of the
    // bind it admitted fails for want of a second arena page.
    #[test]
    fn a_bind_the_hold_admits_never_lacks_a_slot_or_a_body()
    {
        let others = BIND_SLOTS + SPAWN_SLOTS;
        let mut admitted = 0;
        for free in 0..=2 * CSPACE_TOPUP_SLOTS
        {
            for budget in 0..=24
            {
                let cspace = CSpace::new(free, budget);
                if !cspace.held()
                {
                    continue;
                }
                admitted += 1;
                for (before, after) in [(0, others), (others, 0)]
                {
                    assert_eq!(
                        cspace.bind(before, after),
                        Some(()),
                        "{before} slots before the bodies, {after} after: {cspace:?}"
                    );
                }
            }
        }
        assert_ne!(admitted, 0, "no CSpace was admitted");
    }

    // Defect caught: a mark no top-up reaches, so every hold tops up again.
    #[test]
    fn a_top_up_leaves_the_mark_held()
    {
        for free in [0, CSPACE_LOW_WATER, 4 * CSPACE_TOPUP_SLOTS]
        {
            let pages = cspace_topup_pages_for(free, 0, CSPACE_TOPUP_SLOTS, CSPACE_BODIES);
            // The donation may spend one page on its record.
            assert!(
                CSpace::new(free, pages - 1).held(),
                "from {free} free slots"
            );
        }
    }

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
