// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/acpid/src/devmgr.rs

//! acpid's calls to devmgr over the `devmgr.acpi` SEND: the tables, the
//! fixed register blocks, the event devices' lines, the region grants and
//! configuration-space accesses the evaluator asks for, and the pushes of each
//! host bridge's results.

use std::cell::Cell;
use std::marker::PhantomData;

use acpid::event_device::Interrupt;
use ipc::{IpcMessage, devmgr_busy, devmgr_errors, devmgr_labels};

pub use acpid::CallError;

/// A table served by `QUERY_ACPI_TABLE`: a read-only Memory capability over
/// its region and where the table sits in it.
pub struct TableView
{
    /// The Memory capability, acpid's to delete.
    pub memory_cap: u64,
    /// The region's physical base.
    pub region_base: u64,
    /// The region's size.
    pub region_size: u64,
    /// The table's physical address.
    pub table_phys: u64,
}

/// A region granted by `ACPI_REGION_GRANT`.
pub struct Grant
{
    /// An `IoPort` over the ports, or an `Mmio` over the pages.
    pub cap: u64,
    /// The first port, or the first page's address.
    pub base: u64,
    /// The length in ports or bytes.
    pub len: u64,
}

/// An event device's line served by `QUERY_ACPI_RESOURCES`.
pub struct EventLineGrant
{
    /// An `Interrupt` capability on the line, acpid's to register.
    pub cap: u64,
    /// The line's GSI.
    pub gsi: u64,
    /// The `SYS_IRQ_REGISTER` mode the line is routed in.
    pub mode: u64,
}

/// One thread's calls through acpid's SEND on devmgr's registry endpoint, from
/// that thread's IPC buffer. A handle is neither copied nor shared between
/// threads, and there are [`devmgr_labels::ACPI_CALLERS`] of them
/// ([`Self::handles`]), the requests of acpid's badge devmgr admits at a time,
/// so a further calling thread needs that count raised with it.
pub struct Devmgr
{
    registry: u64,
    /// Keeps a handle to one thread at a time.
    _one_thread: PhantomData<Cell<()>>,
}

impl Devmgr
{
    /// A handle on the `devmgr.acpi` SEND `registry` for each thread that
    /// calls devmgr. acpid makes them once.
    pub fn handles(registry: u64) -> [Self; devmgr_labels::ACPI_CALLERS]
    {
        std::array::from_fn(|_| Self {
            registry,
            _one_thread: PhantomData,
        })
    }

    /// Call `label` with `words` from the calling thread's IPC buffer; the
    /// reply when devmgr answers `SUCCESS`. A devmgr that is `BUSY`, with
    /// other clients' requests waiting, is asked again until it admits the
    /// request ([`devmgr_busy::call`]).
    pub fn call(&self, label: u64, words: &[u64]) -> Result<IpcMessage, CallError>
    {
        let msg = IpcMessage::builder(label).words(0, words).build();
        let ipc_buf = std::os::seraph::current_ipc_buf();
        // SAFETY: `current_ipc_buf` is the calling thread's registered IPC
        // buffer.
        let reply = unsafe { devmgr_busy::call(self.registry, &msg, ipc_buf, None) }
            .map_err(CallError::Transport)?;
        if reply.label == devmgr_errors::SUCCESS
        {
            Ok(reply)
        }
        else
        {
            // A refusal carries no capability; delete any a reply carried.
            for &cap in reply.caps()
            {
                let _ = syscall::cap_delete(cap);
            }
            Err(CallError::Status(reply.label))
        }
    }

    /// The table of signature `signature` the XSDT lists at `index`
    /// among those of that signature (`DSDT` names the FADT's DSDT).
    pub fn table(&self, signature: [u8; 4], index: u64) -> Result<TableView, CallError>
    {
        let sig = u64::from(u32::from_le_bytes(signature));
        let reply = self.call(devmgr_labels::QUERY_ACPI_TABLE, &[sig, 0, index])?;
        let memory_cap = *reply.caps().first().ok_or(CallError::Malformed)?;
        Ok(TableView {
            memory_cap,
            region_base: reply.word(0),
            region_size: reply.word(1),
            table_phys: reply.word(2),
        })
    }

    /// A grant of the region `[base, base + len)` of `space`
    /// (`ACPI_SPACE_MEMORY` or `ACPI_SPACE_IO`).
    pub fn grant(&self, space: u64, base: u64, len: u64) -> Result<Grant, CallError>
    {
        let reply = self.call(devmgr_labels::ACPI_REGION_GRANT, &[space, base, len])?;
        let cap = *reply.caps().first().ok_or(CallError::Malformed)?;
        Ok(Grant {
            cap,
            base: reply.word(0),
            len: reply.word(1),
        })
    }

    /// The line of an event device's `interrupt`.
    pub fn event_line(&self, interrupt: Interrupt) -> Result<EventLineGrant, CallError>
    {
        let kind = if interrupt.isa
        {
            devmgr_labels::ACPI_EVENT_LINE_ISA
        }
        else
        {
            devmgr_labels::ACPI_EVENT_LINE_GSI
        };
        let reply = self.call(
            devmgr_labels::QUERY_ACPI_RESOURCES,
            &[
                devmgr_labels::ACPI_EVENT_LINE,
                u64::from(interrupt.number),
                kind,
            ],
        )?;
        let cap = *reply.caps().first().ok_or(CallError::Malformed)?;
        Ok(EventLineGrant {
            cap,
            gsi: reply.word(0),
            mode: reply.word(1),
        })
    }

    /// One configuration-space access: `op` (`ACPI_CONFIG_READ` or
    /// `ACPI_CONFIG_WRITE`) of `width` bytes at `offset` of the function
    /// `function` (`devmgr_labels::pci_function`); the value read.
    pub fn config(
        &self,
        op: u64,
        function: u64,
        offset: u64,
        width: u64,
        value: u64,
    ) -> Result<u64, CallError>
    {
        self.call(
            devmgr_labels::ACPI_PCI_CONFIG,
            &[op, function, offset, width, value],
        )
        .map(|reply| reply.word(0))
    }

    /// Ask devmgr to run the hotplug job of the slot below the port
    /// `port` (`devmgr_labels::pci_function`) for `event`
    /// (`devmgr_labels::HOTPLUG_ADDED` or `HOTPLUG_REMOVED`). Returns once
    /// the job ended, with the functions it recorded or removed.
    pub fn acpi_hotplug(&self, event: u64, port: u64) -> Result<u64, CallError>
    {
        self.call(devmgr_labels::ACPI_HOTPLUG, &[event, port])
            .map(|reply| reply.word(0))
    }

    /// Push one bridge's results with `label`: `words` follow its segment
    /// and bus.
    pub fn push(&self, label: u64, segment: u16, bus: u8, words: &[u64]) -> Result<(), CallError>
    {
        let mut all = Vec::with_capacity(words.len().saturating_add(2));
        all.extend([u64::from(segment), u64::from(bus)]);
        all.extend_from_slice(words);
        self.call(label, &all).map(drop)
    }
}
