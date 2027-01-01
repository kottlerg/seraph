// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/devmgr_labels.rs

//! IPC labels for the device manager (`devmgr`).
//!
//! devmgr serves them on two endpoints, each with its table: the registry
//! endpoint ([`REGISTRY_TABLE`]) and the private endpoint of a settle batch's
//! drivers ([`DRIVER_TABLE`]). It checks every request against the endpoint's
//! table first, and then what the request's words name. The labels of its
//! DMA endpoint are [`crate::devmgr_dma_labels`].

// Under `rustc-dep-of-std` the crate root is `no_core`, and a submodule needs
// its own prelude import (see `recv_guard.rs`).
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::badge::{Badge, Kind, Rights};
use crate::gate::{Admitted, BadgeLayout, Count, Need, Row, Table, WHOLE_LABEL};
use crate::{
    IpcMessage, blk_labels, devmgr_errors, fb_labels, input_labels, rtc_labels, serial_labels,
};

/// Query the served driver of a device class: the one class SEND
/// ([`MINT_CLASS_SEND`]) reaches.
///
/// The class and the rights of the reply come from the caller's badge
/// ([`class_badge`]), not from the message; a badge of the class kind that
/// names no class devmgr interned gets [`super::devmgr_errors::UNAUTHORIZED`].
/// Request: `data[0]` = the instance ordinal, 0 the first. Reply
/// ([`super::devmgr_errors::SUCCESS`]): `caps[0]` = a `SEND_GRANT` cap on the
/// driver's service endpoint badged [`driver_badge`] of the class SEND's
/// rights.
///
/// An ordinal counts the class's served drivers in the order devmgr
/// served them (a settle batch's drivers in spawn order, PCI drivers in
/// PCI segment, bus, device, function order), not stable across boots. A
/// driver is served once it has reported its device ready
/// ([`DRIVER_READY`]); one whose spawn failed, or that died or did not
/// report within devmgr's settle bound, counts in no ordinal. A served
/// driver that dies later is withdrawn, its ordinal replies
/// [`super::devmgr_errors::WITHDRAWN`] for the rest of the boot, and the
/// ordinals after it keep their drivers, so a client probing ordinals 0,
/// 1, ... passes a `WITHDRAWN` reply and stops at the first other reply
/// that is not `SUCCESS`. A driver devmgr restarts after its death
/// (services/devmgr/docs/responsibilities.md § Driver Restart) is a new
/// instance, served at the class's next ordinal: its clients find it as
/// they find any driver served later. Replies [`super::devmgr_errors::NO_DEVICE`]
/// past the last served driver, which before [`SET_DRIVERS_DIR`] includes
/// every ordinal of a class whose drivers devmgr spawns from disk, and
/// `INVALID_REQUEST` when the derivation fails. A query received once
/// a bind pass is posted ([`SET_DRIVERS_DIR`]'s or [`BIND_DRIVERS`]'s),
/// whose answer would name no driver, waits until that pass and the
/// settle of its drivers are done and is then answered from the settled
/// drivers; so does one received once devmgr has taken the death of a
/// driver of the class it restarts, until the restart's settle is done, or
/// until the dead driver's withdrawal has taken 10 s of the query's time
/// (docs/limits.md, `WITHDRAWAL_WAIT`): it is then answered from the drivers
/// there are, and a later start signals [`WATCH_CLASS`]. A query received
/// once devmgr has withdrawn a driver of the class for a system sleep waits,
/// with no such limit, until the device phase is over and the settle of the
/// driver's new instance is done; the 10 s count only while the withdrawal
/// itself is under way. devmgr bounds the queries and acpid requests that
/// wait, per badge ([`ACPI_CALLERS`]) and in all, and replies
/// [`super::devmgr_errors::BUSY`] to one past the bound, which its caller
/// sends again ([`super::devmgr_busy::call`]). A query that names a served
/// driver is answered at once.
///
/// The handler logs nothing: logd is a caller, blocked in this call
/// outside its log loop, so a log call that waited on it here would deadlock.
pub const QUERY_DEVICE: u64 = 20;
/// Watch a device class: register a Notification devmgr signals,
/// without blocking, each time the class gains a served driver (a new
/// ordinal) and each time one of its drivers is withdrawn.
///
/// Served on a class SEND ([`MINT_CLASS_SEND`]) alone, which carries no grant
/// right: devmgr creates the Notification and keeps it, so a caller moves no
/// cap. Request: no data. Reply ([`super::devmgr_errors::SUCCESS`]): `caps[0]`
/// = the Notification, with the wait right only; `data[0]` = the ordinals the
/// class has served when the watch is registered, withdrawn ones included,
/// which is the ordinal the class's next driver takes. A change after the
/// registration signals [`WATCH_CLASS_CHANGED`], so a caller that registers and
/// then probes [`QUERY_DEVICE`] misses none; the bits accumulate until the
/// caller waits, so several changes can wake it once.
///
/// The holder of a class SEND ([`class_badge`]) has at most
/// [`MAX_HOLDER_WATCHES`] watches of the class, and a class holds at most
/// [`MAX_CLASS_WATCHERS`]; a registration past either gets
/// [`super::devmgr_errors::WATCHERS_FULL`]. A watch lasts while the caller
/// holds a copy of its Notification: once devmgr's own copy is the only
/// reference left (the caller deleted its copies, or exited), devmgr drops the
/// watch the next time it signals the class or refuses a registration for one
/// of the two bounds. [`super::devmgr_errors::OUT_OF_RESOURCES`] when devmgr
/// cannot create the Notification, or its `CSpace` is short of its slot
/// headroom and a top-up was refused, since each watch keeps a slot. The
/// handler logs nothing, as [`QUERY_DEVICE`]'s does not.
pub const WATCH_CLASS: u64 = 23;
/// The bit devmgr signals on a [`WATCH_CLASS`] Notification.
pub const WATCH_CLASS_CHANGED: u64 = 1;
/// The most [`WATCH_CLASS`] watches one class holds.
pub const MAX_CLASS_WATCHERS: usize = 8;
/// The most [`WATCH_CLASS`] watches of one class that one holder of a class
/// SEND has, so a holder leaves places to the others.
pub const MAX_HOLDER_WATCHES: usize = 2;
const _: () = assert!(MAX_HOLDER_WATCHES < MAX_CLASS_WATCHERS);
/// Query a device's startup-info payload from devmgr's catalog.
///
/// Served only while a driver's spawn batch settles, on that batch's
/// private driver endpoint, which every devmgr-spawned driver's query
/// cap names (see [`DRIVER_READY`]); the registry endpoint's gate refuses it.
///
/// The caller's badge identifies the device: a badge of the [`DEVICE`] kind
/// whose identity indexes devmgr's `DeviceCatalog` ([`device_badge`]); a
/// badge that indexes no entry, or an entry that carries no startup info (the serial driver's,
/// the goldfish RTC driver's, a CMOS RTC driver's when the FADT names no
/// register of it, and that of a PCI function whose driver declares no
/// `VirtIO` status reset, and so is given no `VirtIO` register layout),
/// gets `INVALID_REQUEST`. A CMOS RTC driver's entry
/// otherwise carries [`super::device_info_kind::RTC_REGISTERS`]. The
/// catalog only grows (the entry of a driver that failed to spawn or was
/// withdrawn stays), so a badge is never recycled and its `u64` width
/// bounds no catalog size. No right is checked. Devmgr stores the
/// payload bytes opaquely; the per-class shape lives in the driver crate.
/// Reply schema (generic for every kind):
/// - `word[0]` = `kind` discriminant ([`super::device_info_kind`])
/// - `word[1]` = `version` (per-kind payload schema version)
/// - `word[2]` = `byte_len` (valid bytes in the payload)
/// - `word[3..3 + byte_len.div_ceil(8)]` = payload bytes packed as
///   `u64` words (`repr(C)` of the kind's struct).
///
/// The driver verifies `kind` and `version` before deserialising
/// the payload. Devmgr does not interpret payload bytes.
pub const QUERY_DEVICE_INFO: u64 = 2;
/// svcmgr-only handshake: install the
/// `LOOKUP | READ | READDIR`-attenuated `/system/services/drivers/` namespace
/// cap from which devmgr lists, reads the declarations of, and walks to
/// its on-disk driver binaries.
///
/// Request: `caps[0]` = badged SEND on the `/system/services/drivers/`
/// directory node, which svcmgr walks from its system root via
/// `namespace_lookup_dir(root_dir_cap, …, LOOKUP | READ | READDIR)` (so the
/// node is served by the root filesystem, and devmgr can list it with
/// `NS_READDIR`); from word [`DRIVERS_DIR_PATH_WORD`], the directory's absolute
/// path (`/system/services/drivers`) as a name block (`crate::with_name_block`,
/// at most [`DRIVERS_DIR_PATH_MAX`] bytes), under which devmgr names each entry
/// it starts, `<path>/<entry>`, the name procmgr verifies the entry was signed
/// under (docs/signing.md § Signed Attributes); optionally `caps[1]` = the
/// `LOOKUP | READ | READDIR` directory cap of [`PLATFORM_TABLES_PATH`], walked
/// the same way, which svcmgr sends when the walk succeeds (an architecture
/// that installs no platform description table has no such directory). The
/// badge must carry [`DRIVERS_DIR_AUTHORITY`]. Replies
/// [`super::devmgr_errors::INVALID_REQUEST`], deleting the caps, when the path
/// is not a name block that ends the words. A repeated request keeps the first
/// caps and path, releases its own, and replies `SUCCESS`.
///
/// Devmgr stashes the caps and replies
/// [`super::devmgr_errors::SUCCESS`] **before** doing any spawn
/// work, so svcmgr never blocks on driver bring-up. Unless a platform
/// description table among its boot modules matched the machine, devmgr
/// first reads the tables of the `caps[1]` directory, each through
/// [`super::procmgr_labels::READ_VERIFIED`] under
/// `<PLATFORM_TABLES_PATH>/<entry>`, takes the one whose OEM table ID is
/// the XSDT's and adds its device records, then deletes the cap
/// (docs/driver-binding.md § Platform Description Tables). The
/// drivers-directory pass (procmgr's read and verification of the
/// directory's signed index, `/system/services/drivers/index`
/// ([`super::procmgr_labels::READ_VERIFIED`] in the configuration role),
/// procmgr's read and verification of each entry the index names, in the
/// driver role, accepted only when its body's SHA-512 is the index line's,
/// devmgr's read of its declaration from the verified body, a listing that
/// only reports files the index does not name, and the bind of every PCI
/// device and platform device record still unbound that a declaration
/// matches, the RTC's among them), the
/// [`super::procmgr_labels::CREATE_PROCESS`] calls from the verified runs
/// and the bootstrap rounds they make, and the settle that waits for each driver to
/// report ready ([`DRIVER_READY`]), run on devmgr's control thread
/// after the reply, while its registry workers go on serving. A
/// [`QUERY_DEVICE`] whose answer would name no driver waits until that
/// work is done, and then sees the served drivers (or the
/// sticky-failure state); one that names a driver is answered at
/// once.
///
/// Each spawn is attempted once per boot, with two exceptions: a restart
/// after a served driver's death, and a start whose verified read or
/// create procmgr refused with an error a later one can outlive, which
/// devmgr retries a bounded number of times, as it does a read of the index
/// refused so (`services/devmgr/docs/responsibilities.md` § Create retry). A directory
/// with no index, or one procmgr refuses otherwise, binds no driver of the
/// directory (docs/driver-binding.md § Driver Declarations). On a failure
/// that is not retried (missing binary, ELF corrupt, carve failure, a
/// refused signature, a driver that died or did not report
/// ready within the settle bound, etc.), or once the retries are given
/// up, devmgr marks the driver unavailable for this boot and replies
/// [`super::devmgr_errors::NO_DEVICE`] to a subsequent [`QUERY_DEVICE`]
/// for it; the retry rule is [`super::devmgr_errors::NO_DEVICE`]'s.
pub const SET_DRIVERS_DIR: u64 = 6;

/// The data word of [`SET_DRIVERS_DIR`] and [`BIND_DRIVERS`] that holds
/// the length of the directory's path, whose bytes follow
/// (`crate::with_name_block`).
pub const DRIVERS_DIR_PATH_WORD: usize = 0;

/// The absolute path of the directory of platform description tables
/// whose cap [`SET_DRIVERS_DIR`] carries as `caps[1]`; devmgr names each
/// table it reads `<PLATFORM_TABLES_PATH>/<entry>`, its install path, the
/// name procmgr verifies it was signed under in the data role.
pub const PLATFORM_TABLES_PATH: &str = "/system/config/devmgr/platform";

/// Longest drivers-directory path, in bytes, [`SET_DRIVERS_DIR`] and
/// [`BIND_DRIVERS`] carry: the longest name procmgr verifies an object
/// under (`procmgr_labels::CREATE_NAME_MAX`), which a driver's name,
/// the path and an entry, must also fit.
pub const DRIVERS_DIR_PATH_MAX: usize = super::procmgr_labels::CREATE_NAME_MAX;

/// Locate an ACPI table and serve a read-only view of it.
///
/// devmgr is the sole owner of ACPI data and the only service that
/// navigates the table tree (RSDP → XSDT). A caller that needs a table
/// (acpid, for the DSDT and every SSDT it loads) requests it here rather
/// than holding ACPI Memory caps of its own.
///
/// Request: `data[0]` = 4-byte table signature packed little-endian (e.g.
/// `FACP`), or `0` to look up by physical address; `data[1]` = table physical
/// address (used when `data[0] == 0`, e.g. the DSDT, whose address the caller
/// reads from the FADT); `data[2]` = the index of the table among those the
/// XSDT lists with the signature, 0 the first (`SSDT` has one table per index).
/// The signature `DSDT`, which the XSDT does not list, names the DSDT the FADT
/// points to, at index 0 alone. The badge must carry
/// [`REGISTRY_QUERY_AUTHORITY`].
///
/// Reply ([`super::devmgr_errors::SUCCESS`]): `caps[0]` = a derived
/// **read-only-intended** Memory cap on the ACPI region containing the table
/// (the caller maps it read-only); `data[0]` = region physical base, `data[1]`
/// = region size in bytes, `data[2]` = the table's physical address. The caller
/// maps the region and reads the table at `table_phys - region_base`. devmgr
/// reads only the directory (RSDP/XSDT) and table headers (signatures) to
/// locate the table — never a table body. Replies
/// [`super::devmgr_errors::NO_DEVICE`] when the table is not found (an index
/// past the last table of the signature included), the signature and the
/// address are both zero, or the signature has bits above its low 32, and
/// [`super::devmgr_errors::INVALID_REQUEST`] when deriving the reply's Memory
/// cap from the region fails.
pub const QUERY_ACPI_TABLE: u64 = 7;

/// Serve the platform's firmware shutdown authority (RISC-V).
///
/// devmgr is the hardware authority and performs no shutdown logic. On
/// RISC-V the power manager (`pwrmgr`) powers off and resets through
/// SBI SRST; on x86-64 it reaches the ACPI sleep and reset registers
/// through acpid ([`super::acpid_labels`]), and devmgr serves nothing
/// here.
///
/// Request: no data. The badge must carry [`SHUTDOWN_DEVICE_AUTHORITY`].
///
/// Reply ([`super::devmgr_errors::SUCCESS`], RISC-V): `caps[0]` = a
/// derivation of devmgr's `SbiControl` cap with the Reset right (SBI SRST)
/// and the Suspend right (the kernel's sleep call), derived on every call, so a
/// pwrmgr restart re-acquires it.
///
/// Replies [`super::devmgr_errors::NO_DEVICE`] on x86-64 and when the
/// `SbiControl` cap is absent, and [`super::devmgr_errors::INVALID_REQUEST`]
/// when the derivation fails.
pub const QUERY_SHUTDOWN_DEVICE: u64 = 8;

/// Serve acpid the capability over one fixed ACPI register block the FADT
/// declares, the SCI's `Interrupt` (x86-64), or the `Interrupt` of a line of a
/// Generic Event Device.
///
/// Request: `data[0]` = the block ([`ACPI_PM1A_EVT`], [`ACPI_PM1A_CNT`],
/// [`ACPI_GPE0`], [`ACPI_SMI_CMD`], [`ACPI_RESET`], [`ACPI_SLEEP_CONTROL`],
/// or [`ACPI_SLEEP_STATUS`]), [`ACPI_SCI`], or [`ACPI_EVENT_LINE`]. For
/// [`ACPI_EVENT_LINE`] alone two more words follow: `data[1]` = the
/// interrupt's number, below 2^32, as the event device's `_CRS` gives it;
/// `data[2]` = the descriptor that gives it, [`ACPI_EVENT_LINE_GSI`] or
/// [`ACPI_EVENT_LINE_ISA`]. The badge must carry [`ACPI_AUTHORITY`].
///
/// Reply ([`super::devmgr_errors::SUCCESS`]) for a register block:
/// `caps[0]` = a narrow `IoPort` over the block, derived from devmgr's
/// full-rights `IoPort` on every call, or, for `RESET_REG` or a sleep
/// register in the memory space, an `Mmio` over the page that holds it, a
/// derivation of the grant of that page devmgr keeps for acpid, as
/// [`ACPI_REGION_GRANT`] keeps it; `data[0]` = its first port, or the
/// register's physical address; `data[1]` = its port or byte count;
/// `data[2]` = the FADT's `ACPI_ENABLE` value for [`ACPI_SMI_CMD`], its
/// `RESET_VALUE` for [`ACPI_RESET`], and 0 for the others; `data[3]` =
/// its space, [`ACPI_SPACE_IO`], or [`ACPI_SPACE_MEMORY`] for a register
/// in the memory space. The sleep registers, served only for a FADT that
/// sets `HW_REDUCED_ACPI`, and a `RESET_REG` in the memory space are checked
/// as [`ACPI_REGION_GRANT`] checks a range, and a register a holder overlaps
/// is refused, logged, with [`super::devmgr_errors::REFUSED`]. For
/// [`ACPI_SCI`]: `caps[0]` = an `Interrupt` cap carrying `RIGHTS_IRQ_NOTIFY`
/// on the SCI's line, a derivation of the line devmgr holds for the boot,
/// made on every call; `data[0]` = the line's GSI; `data[1]` = the
/// `SYS_IRQ_REGISTER` mode it is routed in; `data[2]` = 1 when devmgr served
/// the SCI earlier in this boot (the caller is a restarted acpid), else 0.
/// For [`ACPI_EVENT_LINE`]: `caps[0]` = an `Interrupt` cap carrying
/// `RIGHTS_IRQ_NOTIFY` on the interrupt's line, derived as the SCI's is;
/// `data[0]` = the line's GSI, or its interrupt id on RISC-V; `data[1]` = the
/// `SYS_IRQ_REGISTER` mode it is routed in. devmgr serves only an interrupt
/// that its own reading of the DSDT and the SSDTs, which evaluates no AML,
/// finds in the `_CRS` of a device identified `ACPI0013`, and takes the line
/// and its mode from that reading. It replies, logged,
/// [`super::devmgr_errors::REFUSED`] for any other interrupt, and for one
/// whose line the event devices describe with two modes.
/// Replies [`super::devmgr_errors::NO_DEVICE`] when the platform has no such
/// block or SCI (on RISC-V, which has no I/O space and no SCI, all but a
/// register in the memory space; a zero FADT field, a hardware-reduced FADT
/// for the fixed blocks and the SCI, a FADT that is not hardware-reduced or
/// names no usable 8-bit register for the sleep registers, a clear
/// `RESET_REG_SUP`, a zero port or one past 0xFFFF in the I/O space, or no
/// usable 8-bit register in the memory space for `RESET_REG`), the FADT
/// cannot be read, or the carve, the route or the derivation fails, and
/// [`super::devmgr_errors::INVALID_REQUEST`] for an unknown block and for
/// words other than the ones its block takes.
/// The SCI, an event device's line, `RESET_REG` and the sleep registers are
/// answered on devmgr's control thread, [`super::devmgr_errors::BUSY`] past
/// the requests it admits to wait there ([`ACPI_CALLERS`]), and for the two
/// interrupts while the devices are asleep; the other blocks on the registry
/// worker that receives the request.
pub const QUERY_ACPI_RESOURCES: u64 = 24;
/// [`QUERY_ACPI_RESOURCES`] block: `PM1a_EVT_BLK`, `PM1_EVT_LEN` ports.
pub const ACPI_PM1A_EVT: u64 = 1;
/// [`QUERY_ACPI_RESOURCES`] block: `PM1a_CNT_BLK`, `PM1_CNT_LEN` ports.
pub const ACPI_PM1A_CNT: u64 = 2;
/// [`QUERY_ACPI_RESOURCES`] block: `GPE0_BLK`, `GPE0_BLK_LEN` ports.
pub const ACPI_GPE0: u64 = 3;
/// [`QUERY_ACPI_RESOURCES`] block: the `SMI_CMD` port.
pub const ACPI_SMI_CMD: u64 = 4;
/// [`QUERY_ACPI_RESOURCES`] block: the FADT's `RESET_REG`, one byte in the
/// memory or the I/O space, with its `RESET_VALUE`.
pub const ACPI_RESET: u64 = 5;
/// [`QUERY_ACPI_RESOURCES`] resource: the SCI, the FADT's `SCI_INT` line.
pub const ACPI_SCI: u64 = 6;
/// [`QUERY_ACPI_RESOURCES`] block: the FADT's `SLEEP_CONTROL_REG`, one
/// byte in the memory or the I/O space, on a hardware-reduced platform.
pub const ACPI_SLEEP_CONTROL: u64 = 7;
/// [`QUERY_ACPI_RESOURCES`] block: the FADT's `SLEEP_STATUS_REG`, one
/// byte in the memory or the I/O space, on a hardware-reduced platform.
pub const ACPI_SLEEP_STATUS: u64 = 8;
/// [`QUERY_ACPI_RESOURCES`] resource: a line of a Generic Event Device
/// (`ACPI0013`), named by the two words that follow.
pub const ACPI_EVENT_LINE: u64 = 9;
/// [`ACPI_EVENT_LINE`] descriptor: an `Interrupt ()`, whose number is a GSI on
/// x86-64 and an interrupt id on RISC-V.
pub const ACPI_EVENT_LINE_GSI: u64 = 0;
/// [`ACPI_EVENT_LINE`] descriptor: an `IRQ ()`, whose number is an ISA IRQ,
/// which the MADT's overrides route on x86-64.
pub const ACPI_EVENT_LINE_ISA: u64 = 1;

/// Grant acpid part of an operation region it evaluated: a `SystemIO`
/// range, or the `SystemMemory` page an access reaches, that no device
/// record but a resource container's, no driver and not the kernel holds.
///
/// Request: `data[0]` = the space, [`ACPI_SPACE_MEMORY`] or [`ACPI_SPACE_IO`];
/// `data[1]` = the base; `data[2]` = the length. A memory request lies within
/// one page, and is granted that page. The badge must carry [`ACPI_AUTHORITY`].
///
/// devmgr refuses, logged, a range that overlaps a resource of any device
/// record but a resource container's (a PCI BAR, a platform record's `Mmio`
/// or `IoPort`), an interrupt controller the MADT describes or a legacy port
/// the kernel drives, the configuration-mechanism ports 0xCF8-0xCFF, or the
/// FACS, and memory that no `Mmio` aperture devmgr still holds covers (RAM,
/// ACPI NVS, and the ranges devmgr has carved for itself or a driver). A
/// resource container's range (docs/driver-binding.md § Device Records) is
/// refused only where one of the others overlaps it. A memory page granted is
/// kept by devmgr, so it is granted again to a restarted acpid; devmgr keeps a
/// bounded number of them (docs/limits.md), and refuses a page it does not yet
/// keep past that bound, and while its `CSpace` headroom is short. The policy
/// is services/acpid/README.md § Region grants.
///
/// Reply ([`super::devmgr_errors::SUCCESS`]): `caps[0]` = an `IoPort` over
/// exactly the range, or an `Mmio` over the page; `data[0]` = the grant's base
/// (the page's address for memory); `data[1]` = its length. Replies
/// [`super::devmgr_errors::REFUSED`] for a refused range,
/// [`super::devmgr_errors::OUT_OF_RESOURCES`], logged, for a page devmgr
/// cannot keep, [`super::devmgr_errors::BUSY`] past the requests devmgr admits
/// to wait for its control thread ([`ACPI_CALLERS`]), and
/// [`super::devmgr_errors::INVALID_REQUEST`] for an unknown space, an empty or
/// overflowing range, memory that crosses a page boundary, a port range past
/// 0xFFFF, or a failed carve or derivation.
pub const ACPI_REGION_GRANT: u64 = 25;
/// [`ACPI_REGION_GRANT`] space: `SystemMemory` (ACPI address space 0).
pub const ACPI_SPACE_MEMORY: u64 = 0;
/// [`ACPI_REGION_GRANT`] space: `SystemIO` (ACPI address space 1).
pub const ACPI_SPACE_IO: u64 = 1;

/// Read or write one register of a PCI function's configuration space
/// for acpid, one access per call.
///
/// Request: `data[0]` = [`ACPI_CONFIG_READ`] or [`ACPI_CONFIG_WRITE`];
/// `data[1]` = the function, [`pci_function`]'s packing; `data[2]` = the
/// offset; `data[3]` = the width in bytes, 1, 2 or 4; `data[4]` = the value
/// written. The badge must carry [`ACPI_AUTHORITY`].
///
/// A read of any function is allowed; one of a function no device record holds
/// reads all-ones, as an absent function does, without an access. A write is
/// allowed only at offset 0x40 and above of a function whose record is unbound:
/// no driver has been started for it, and devmgr has not taken it as a RISC-V
/// IOMMU unit or as a managed hotplug slot's port. A write that reaches a
/// register of a capability devmgr reserves is refused there too: those that
/// give the function a message to signal (MSI, MSI-X), that choose where its
/// requests go (Access Control Services), that place or forward its memory
/// (SR-IOV, Resizable BAR, Enhanced Allocation, Multicast, Flattening Portal
/// Bridge), or that reach its BARs (the `VirtIO` configuration access
/// capability); services/acpid/docs/devmgr.md § Configuration access. Any other
/// write is refused, logged. The access runs on devmgr's control thread, so no
/// bind of the function interleaves with it.
///
/// Reply ([`super::devmgr_errors::SUCCESS`]): `data[0]` = the value read (0 for
/// a write). Replies [`super::devmgr_errors::REFUSED`] for a refused write,
/// [`super::devmgr_errors::BUSY`] past the requests devmgr admits to wait for
/// its control thread ([`ACPI_CALLERS`]), and
/// [`super::devmgr_errors::INVALID_REQUEST`] for an unknown operation, a width
/// other than 1, 2 or 4, an offset not aligned to the width or past the
/// 4096-byte configuration space, or a configuration page devmgr cannot map.
pub const ACPI_PCI_CONFIG: u64 = 26;
/// [`ACPI_PCI_CONFIG`] operation: read.
pub const ACPI_CONFIG_READ: u64 = 0;
/// [`ACPI_PCI_CONFIG`] operation: write.
pub const ACPI_CONFIG_WRITE: u64 = 1;

/// The word devmgr's labels name a PCI function by ([`ACPI_PCI_CONFIG`],
/// [`QUERY_DEVICE_LOCATION`]'s reply, among others): the segment in bits
/// 16..=31, the bus in bits 8..=15, the device in bits 3..=7 and the
/// function in bits 0..=2. [`PciLocation::from_word`] reads it.
#[must_use]
pub const fn pci_function(segment: u16, bus: u8, device: u8, function: u8) -> u64
{
    ((segment as u64) << 16)
        | ((bus as u64) << 8)
        | (((device & 0x1F) as u64) << 3)
        | ((function & 0x7) as u64)
}

/// Where a PCI function sits: its segment group, bus, device and function,
/// the address devmgr reads its configuration space at
/// (services/devmgr/docs/pci-enumeration.md § ECAM Configuration Space).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PciLocation
{
    /// The PCI segment group.
    pub segment: u16,
    /// The bus number.
    pub bus: u8,
    /// The device number, 0 to 31.
    pub device: u8,
    /// The function number, 0 to 7.
    pub function: u8,
}

impl PciLocation
{
    /// The location packed as [`pci_function`] packs it, which keeps the
    /// device's low 5 bits and the function's low 3.
    #[must_use]
    pub const fn word(self) -> u64
    {
        pci_function(self.segment, self.bus, self.device, self.function)
    }

    /// The location [`pci_function`] packed into `word`; `None` when a bit
    /// above the segment is set, which no packing sets.
    #[must_use]
    pub fn from_word(word: u64) -> Option<Self>
    {
        if word >> 32 != 0
        {
            return None;
        }
        let field = |shift: u32, mask: u64| (word >> shift) & mask;
        Some(Self {
            segment: u16::try_from(field(16, 0xFFFF)).ok()?,
            bus: u8::try_from(field(8, 0xFF)).ok()?,
            device: u8::try_from(field(3, 0x1F)).ok()?,
            function: u8::try_from(field(0, 0x7)).ok()?,
        })
    }
}

/// Push the `_OSC` result of one PCI host bridge from acpid.
///
/// Request: `data[0]` = the bridge's segment (`_SEG`); `data[1]` = its bus
/// (`_BBN`); `data[2]` = 1 when `_OSC` was evaluated, 0 when the bridge has
/// none or its evaluation failed; `data[3]` = the status dword `_OSC` returned;
/// `data[4]` = the control dword it returned, the features whose native control
/// the firmware grants; `data[5]` = the control dword acpid asked for. The
/// badge must carry [`ACPI_AUTHORITY`].
///
/// devmgr keeps the first result of each bridge for the boot and logs a later
/// one that differs from it, so an acpid restart cannot change a grant devmgr
/// acts on. It records a bridge only on a bus an ECAM window it scanned
/// decodes, and at most a bounded number of them (docs/limits.md). Reply:
/// [`super::devmgr_errors::SUCCESS`]; [`super::devmgr_errors::REFUSED`],
/// logged, for a bus no window decodes;
/// [`super::devmgr_errors::OUT_OF_RESOURCES`], logged, for a bridge devmgr
/// cannot record; [`super::devmgr_errors::BUSY`] past the requests devmgr
/// admits to wait for its control thread ([`ACPI_CALLERS`]);
/// [`super::devmgr_errors::INVALID_REQUEST`] for a dword wider than 32 bits.
pub const OSC_RESULT: u64 = 27;

/// Push the `_CRS` windows of one PCI host bridge from acpid: the buses,
/// I/O ports, and memory it decodes.
///
/// Request: `data[0]` = the bridge's segment; `data[1]` = its bus; `data[2]` =
/// the window count, at most [`MAX_BRIDGE_WINDOWS`]; `data[3..]` = one `(kind,
/// base, length)` triple per window, `kind` being [`WINDOW_MEMORY`],
/// [`WINDOW_IO`], or [`WINDOW_BUS`], the base and length on the bus side of the
/// bridge. The badge must carry [`ACPI_AUTHORITY`].
///
/// devmgr checks the windows against its boot records: every boot function on a
/// bus of the bus window, each memory BAR inside a memory window and inside an
/// aperture devmgr was given at boot, each I/O BAR inside an I/O window. It
/// keeps the first windows of each bridge that pass, for the boot, and logs a
/// later push that differs. Reply: [`super::devmgr_errors::SUCCESS`] when
/// devmgr holds the bridge's windows; [`super::devmgr_errors::REFUSED`],
/// logged, for windows that fail the check, which is fail-closed: the bridge
/// has no windows from acpid until a push passes;
/// [`super::devmgr_errors::INVALID_REQUEST`] for a count past
/// [`MAX_BRIDGE_WINDOWS`] or other than the triples sent, or an unknown kind;
/// and for the bus, a bridge devmgr cannot record and a busy control thread as
/// [`OSC_RESULT`].
pub const BRIDGE_WINDOWS: u64 = 28;
/// The most windows one [`BRIDGE_WINDOWS`] push carries.
pub const MAX_BRIDGE_WINDOWS: usize = 16;
/// [`BRIDGE_WINDOWS`] kind: a memory window.
pub const WINDOW_MEMORY: u64 = 0;
/// [`BRIDGE_WINDOWS`] kind: an I/O port window.
pub const WINDOW_IO: u64 = 1;
/// [`BRIDGE_WINDOWS`] kind: a bus number range.
pub const WINDOW_BUS: u64 = 2;

/// Push the interrupt routes of one bus from acpid: a `_PRT`, each entry's
/// link device resolved to the line its current resources name. The bus is a
/// PCI host bridge's root bus, or the secondary bus of a PCI-to-PCI bridge
/// below it that the namespace gives a `_PRT` of its own (ACPI 6.5 § 6.2.13).
///
/// Request: `data[0]` = the host bridge's segment; `data[1]` = its bus;
/// `data[2]` = [`PRT_ROUTES`] or [`PRT_PIC_MODE`]; `data[3]` = [`PRT_ROOT_BUS`]
/// for the host bridge's own `_PRT`, else the PCI-to-PCI bridge's address,
/// packed as [`pci_function`] packs it; `data[4..36]` = one word per device 0
/// to 31, holding the line of pin `INTA` to `INTD` in its 16-bit lanes 0 to 3
/// (bits `16 * pin` up), [`PRT_NO_ROUTE`] for a pin the table does not route.
/// The badge must carry [`ACPI_AUTHORITY`].
///
/// A function's interrupt is routed by the table of the nearest PCI-to-PCI
/// bridge above it that acpid pushed one for, at the device and pin its
/// interrupt reaches that bridge's secondary bus with (swizzled at each bridge
/// between), or, with none, by its host bridge's table at the device and pin
/// its interrupt reaches the root bus with. devmgr checks one mode's table
/// against the boot functions with an interrupt pin that it routes: for a host
/// bridge, those on the buses of its windows ([`BRIDGE_WINDOWS`]) that no
/// PCI-to-PCI bridge's table routes, so acpid pushes the tables of the
/// PCI-to-PCI bridges, the deepest first, before the host bridge's. It checks,
/// on x86-64, the [`PRT_PIC_MODE`] table against each function's Interrupt Line
/// register, which the firmware programmed in that model; on RISC-V the
/// [`PRT_ROUTES`] table against the line devmgr gives each function. It keeps
/// the first table of each bridge and mode that passes, for the boot, and logs
/// a later push that differs; on x86-64 it keeps a [`PRT_ROUTES`] table only
/// once it holds the bridge's [`PRT_PIC_MODE`] table, the same `_PRT` read in
/// the other model, whose routes it checks only for being routed and reads for
/// nothing else. On x86-64 it also routes a function whose Interrupt Line is
/// unset (one hot-added) by the [`PRT_PIC_MODE`] table that routes it. A
/// refusal is fail-closed: the bridge has no table of the mode from acpid until
/// a push passes, and a PCI-to-PCI bridge, which devmgr records at its first
/// push, routes the functions below it by its own tables alone, so by none
/// until one passes. Reply: [`super::devmgr_errors::SUCCESS`] when devmgr holds
/// the bridge's table of the mode; [`super::devmgr_errors::REFUSED`], logged,
/// for a table that fails the check, a host bridge's that comes before its
/// windows, one that comes before the table it waits for, or one of a
/// PCI-to-PCI bridge in another segment or where devmgr records no configured
/// bridge; [`super::devmgr_errors::INVALID_REQUEST`] for an unknown mode, a
/// mode the architecture does not serve, or a `data[3]` with a bit above the
/// segment set; and for the bus, a bridge devmgr cannot record and a busy
/// control thread as [`OSC_RESULT`].
pub const PRT_TABLE: u64 = 29;
/// [`PRT_TABLE`] mode: the routes of the interrupt model acpid selected
/// (`_PIC(1)`, the APIC model, on x86-64; the only model on RISC-V),
/// whose lines are GSIs.
pub const PRT_ROUTES: u64 = 0;
/// [`PRT_TABLE`] mode, x86-64: the routes evaluated before `_PIC(1)`, in
/// the PIC model the firmware hands over in, whose link devices read the
/// PIRQ routing the firmware programmed and wrote into each function's
/// Interrupt Line register.
pub const PRT_PIC_MODE: u64 = 1;
/// [`PRT_TABLE`] lane value: no route.
pub const PRT_NO_ROUTE: u64 = 0xFFFF;
/// [`PRT_TABLE`] `data[3]`: the table is the host bridge's, of its root bus.
pub const PRT_ROOT_BUS: u64 = u64::MAX;
/// The `data` words of a [`PRT_TABLE`] push: the header and one word per
/// device.
pub const PRT_TABLE_WORDS: usize = 4 + 32;

/// Read what devmgr holds for one PCI host bridge from acpid's pushes:
/// whether the firmware granted the OS native control of each PCI Express
/// feature (`_OSC`), and whether devmgr trusts the bridge's interrupt
/// routes and windows.
///
/// A service that drives a PCI Express port feature (native hotplug,
/// AER, PME) reads here whether the OS owns that feature on its bridge;
/// svctest reads it to check acpid's evaluation on every boot.
///
/// Request: `data[0]` = the bridge's ordinal among the bridges devmgr holds a
/// push for, in segment, then bus order. The badge must carry
/// [`REGISTRY_QUERY_AUTHORITY`].
///
/// Reply ([`super::devmgr_errors::SUCCESS`]): `data[0]` = the segment;
/// `data[1]` = the bus; `data[2]` = 1 when devmgr holds the bridge's
/// [`OSC_RESULT`] and `_OSC` was evaluated; `data[3]` = its status dword;
/// `data[4]` = its control dword; `data[5]` = 1 when devmgr holds the
/// bridge's [`PRT_ROUTES`] table; `data[6]` = the boot functions the
/// routes check covered; `data[7]` = 1 when devmgr holds its
/// [`BRIDGE_WINDOWS`]; `data[8]` = the boot functions the windows check
/// covered. Replies [`super::devmgr_errors::NO_DEVICE`] past the last
/// bridge, and [`super::devmgr_errors::BUSY`] past the requests devmgr admits
/// to wait for its control thread ([`ACPI_CALLERS`]).
pub const QUERY_HOST_BRIDGE: u64 = 30;

/// A hotplug event of a slot whose firmware drives hotplug, from acpid:
/// the `Notify` of a device below a PCI Express port, which acpid
/// resolved to the port (services/acpid/README.md § Hotplug). devmgr runs
/// the slot's add or removal job (services/devmgr/docs/hotplug.md) and
/// replies once it is done, so a removal's reply tells acpid it may run
/// `_EJ0`.
///
/// Request: `data[0]` = [`HOTPLUG_ADDED`] or [`HOTPLUG_REMOVED`]; `data[1]` =
/// the port's address, packed as [`pci_function`] packs it. The badge must
/// carry [`ACPI_AUTHORITY`].
///
/// Reply ([`super::devmgr_errors::SUCCESS`]): `data[0]` = the functions the job
/// recorded or removed; an add on a slot whose functions are recorded already
/// records none. [`super::devmgr_errors::NO_DEVICE`], logged, when the port is
/// not a hotplug slot devmgr's boot scan found;
/// [`super::devmgr_errors::REFUSED`], logged, when the slot's hotplug is not
/// the firmware's (devmgr manages it natively, has no grant for it yet, or
/// could not hold it); [`super::devmgr_errors::OUT_OF_RESOURCES`], logged, for
/// an add while devmgr's `CSpace` headroom is short, or once the slot's budget
/// of adds is spent for its window (services/devmgr/docs/hotplug.md), either
/// of which records nothing; [`super::devmgr_errors::WITHDRAWING`], logged, for
/// an add while a driver behind the slot is being withdrawn, which records
/// nothing, and for a removal whose drivers' withdrawals run past devmgr's wait,
/// or are under way as a system sleep's device phase opens
/// (services/devmgr/docs/hotplug.md § ACPI Hotplug), which goes on;
/// [`super::devmgr_errors::BUSY`] past the requests devmgr admits to wait for
/// its control thread ([`ACPI_CALLERS`]), and for every request while the
/// device phase of a system sleep is open;
/// [`super::devmgr_errors::INVALID_REQUEST`] for an unknown event or a
/// malformed address.
pub const ACPI_HOTPLUG: u64 = 31;
/// [`ACPI_HOTPLUG`] event: a card is present in the slot (a device check).
pub const HOTPLUG_ADDED: u64 = 0;
/// [`ACPI_HOTPLUG`] event: the slot's card is to be ejected (an eject
/// request).
pub const HOTPLUG_REMOVED: u64 = 1;

/// Mint a class SEND: a SEND on the registry endpoint whose badge names
/// a device class and the rights its [`QUERY_DEVICE`] replies carry
/// ([`class_badge`]), and nothing else, so its holder reaches that
/// class's drivers and no other registry label.
///
/// Request: `data[0]` = the rights the class grants on the driver endpoint, the
/// raw rights field ([`Rights::raw`]), within [`CLASS_RIGHTS`] and possibly
/// empty; the class SEND's queries return SENDs badged [`driver_badge`] of
/// them; `data[1]` = the class name's length, 1 to [`MAX_CLASS_NAME_BYTES`];
/// `data[2..]` = the name's bytes, packed little-endian, lowercase ASCII
/// letters, digits, `-`, and `_` (docs/driver-binding.md § Device Classes). The
/// badge must carry [`CLASS_AUTHORITY`].
///
/// devmgr interns the name in its class table, which only grows, and
/// marks the class configured.
/// Reply ([`super::devmgr_errors::SUCCESS`]): `caps[0]` = the class SEND,
/// of holder 0; `data[0]` = its badge, from which a caller that keeps the
/// badge-0 registry source gives each client it serves a class SEND of a
/// holder of its own ([`class_badge::for_holder`]).
/// `INVALID_REQUEST` for rights outside [`CLASS_RIGHTS`], a bad name,
/// a full class table, or a failed derivation. The handler logs nothing, as [`QUERY_DEVICE`]'s does not.
pub const MINT_CLASS_SEND: u64 = 21;
/// Longest class name [`MINT_CLASS_SEND`] carries: the declaration
/// format's class-name bound.
pub const MAX_CLASS_NAME_BYTES: usize = 32;

/// Bind the drivers of a directory the caller names to the devices no
/// driver is bound to: the on-demand bind, for a driver installed after
/// the drivers-directory pass (docs/driver-binding.md § Matching).
///
/// Request: `caps[0]` = a SEND on a directory node carrying `LOOKUP | READ |
/// READDIR`, as [`SET_DRIVERS_DIR`]'s does; from word
/// [`DRIVERS_DIR_PATH_WORD`], the directory's absolute path as a name block, as
/// [`SET_DRIVERS_DIR`]'s, under which devmgr names each entry it starts. The
/// badge must carry [`BIND_AUTHORITY`].
///
/// devmgr replies [`super::devmgr_errors::SUCCESS`] before any bind work, as
/// for [`SET_DRIVERS_DIR`]; its control thread then runs a drivers-directory
/// pass over the directory, under that pass's declaration bounds (the auxiliary
/// tier, no physical access, no IOMMU family key), against the device records
/// still unbound, starts each driver it binds in a settle batch of its own, and
/// serves the batch once it settles ([`SETTLE_TIMEOUT_MS`]). A
/// [`QUERY_DEVICE`] whose answer would name no driver waits until that pass and
/// its settle are done. A pass binds a record at most once for the function
/// that holds it, and none binds it again once its driver is withdrawn, so a
/// device whose driver was started before (served, failed, or withdrawn) is
/// not bound again. A hotplug arrival at a removed function's address takes its
/// record over, unbound again, so a later pass may bind that record; a second
/// request over the same directory, with no arrival since, binds nothing. A
/// driver this pass
/// starts is never restarted, since it is not installed in the drivers
/// directory. devmgr deletes the directory cap once the pass ends. Replies
/// `INVALID_REQUEST`, deleting the cap, when the path is not a name block that
/// ends the words, before [`SET_DRIVERS_DIR`] (whose pass binds first), and
/// while an earlier request's pass or settle is not done.
pub const BIND_DRIVERS: u64 = 22;
/// Decline the restart of a served driver: the caller cannot run on without
/// it, so devmgr withdraws it at its death and starts no new instance
/// (services/devmgr/docs/responsibilities.md § Driver Restart). vfsd sends
/// it for the disk its root filesystem sits on, once it has mounted the
/// root and before it serves anything (services/vfsd/README.md).
///
/// Served on a class SEND ([`MINT_CLASS_SEND`]) alone. Request: `data[0]` = the
/// instance ordinal of the class's driver. Reply:
/// [`super::devmgr_errors::SUCCESS`] once the driver is marked;
/// [`super::devmgr_errors::REFUSED`] once [`SET_DRIVERS_DIR`] has arrived, from
/// which point devmgr can restart a driver, so the marks a restart reads are
/// sealed and a class SEND holder can decline a driver's restart only in the
/// bootstrap window; [`super::devmgr_errors::WITHDRAWN`] at a withdrawn
/// driver's ordinal and [`super::devmgr_errors::NO_DEVICE`] past the last
/// served driver. A mark lasts as long as the driver it marks. The handler logs
/// nothing, as [`QUERY_DEVICE`]'s does not.
pub const DECLINE_RESTART: u64 = 32;
/// Query where the device of a class's served driver sits: the
/// [`PciLocation`] of the PCI function devmgr bound the driver to. An
/// instance ordinal only counts the class's drivers in the order devmgr
/// served them; the location names the device itself. vfsd asks it of each
/// disk it holds (services/vfsd/README.md).
///
/// Served on a class SEND ([`MINT_CLASS_SEND`]) alone, as [`QUERY_DEVICE`] is.
/// Request: `data[0]` = the instance ordinal. Reply
/// ([`super::devmgr_errors::SUCCESS`]): `data[0]` = the location, packed as
/// [`pci_function`] packs it ([`PciLocation::from_word`]); no cap.
/// [`super::devmgr_errors::NO_LOCATION`] for a driver devmgr bound to a
/// platform device, which the firmware tables describe and which is no PCI
/// function (the serial, framebuffer and RTC drivers' devices);
/// [`super::devmgr_errors::WITHDRAWN`] at a withdrawn driver's ordinal; and
/// [`super::devmgr_errors::NO_DEVICE`] past the last served driver. A query
/// whose answer would name no driver waits, or is refused
/// [`super::devmgr_errors::BUSY`], as [`QUERY_DEVICE`]'s does. The
/// handler logs nothing, as [`QUERY_DEVICE`]'s does not.
pub const QUERY_DEVICE_LOCATION: u64 = 33;
/// Take the drivers one step nearer a system sleep: withdraw one driver that
/// is not kept, suspend one that is, or, at the last step, turn every PCI
/// function's bus mastering off (docs/power-management.md § Devices). The
/// first call opens the device phase, and the badge it came with owns the
/// phase until it is over.
///
/// Served on a client badge holding [`SLEEP_AUTHORITY`]. Request: `data[0]` =
/// the time to the timed wake in milliseconds, 0 for none; the call that opens
/// the phase sets it, and later ones repeat it. Reply
/// ([`super::devmgr_errors::SUCCESS`]): `data[0]` = 1 when another step
/// follows, 0 at the last; `data[1]` = the wake sources the drivers set,
/// [`WAKE_RTC_ALARM`] or none, stated by the last step alone. A step that
/// failed replies [`super::devmgr_errors::DRIVER_REFUSED`],
/// [`super::devmgr_errors::DRIVER_MISSED`],
/// [`super::devmgr_errors::STILL_MASTER`], or, with a function's
/// configuration not saved, [`super::devmgr_errors::REFUSED`], after which
/// only [`ABORT_STEP`] is taken. A first call on a machine devmgr could not
/// bring back replies `REFUSED` too, with nothing changed and no phase open.
///
/// All three step labels reply [`super::devmgr_errors::NOT_OWNER`] to
/// another badge than the owner's, and
/// [`super::devmgr_errors::OUT_OF_ORDER`] to a step that does not follow the
/// last one. An owner that sends no step for [`STEP_TIMEOUT_MS`] is taken as
/// gone, and devmgr ends the phase itself.
pub const SLEEP_STEP: u64 = 34;
/// Take the devices one step back after the wake: the configuration space
/// restored, one attempt at the IOMMU, or one kept driver resumed. Follows the
/// last [`SLEEP_STEP`] alone.
///
/// Served on a client badge holding [`SLEEP_AUTHORITY`]. Request: no data.
/// Reply ([`super::devmgr_errors::SUCCESS`]): `data[0]` as
/// [`SLEEP_STEP`]'s; devmgr starts the withdrawn drivers again after the last
/// step's reply. [`super::devmgr_errors::NO_INTERRUPT_ROUTE`] when the IOMMU is
/// lost on a machine whose interrupts need it, which every later step is
/// answered too, and
/// [`super::devmgr_errors::ROOT_DISK_LOST`] when the root disk's driver did not
/// resume: no step follows either.
pub const WAKE_STEP: u64 = 35;
/// Take the devices one step back without a sleep: bus mastering given back,
/// or one suspended driver resumed. Follows any [`SLEEP_STEP`], a failed one
/// included, and no [`WAKE_STEP`].
///
/// Served on a client badge holding [`SLEEP_AUTHORITY`]. Request: no data.
/// Reply as [`WAKE_STEP`]'s:
/// [`super::devmgr_errors::NO_INTERRUPT_ROUTE`] when devmgr, taking its owner
/// for gone, has taken the steps after the wake itself and lost the IOMMU.
pub const ABORT_STEP: u64 = 36;
/// Query whether a system sleep holds the disks: whether a device phase
/// ([`SLEEP_STEP`]) is open, or how long ago the last one ended. A `block`
/// driver is kept through the phase and answers nothing of a held disk until
/// it is resumed, so a client that bounds its waits on a server of files asks
/// here before it takes a silent one for a failed one (shared/held-disk).
///
/// Served on a client badge holding [`PHASE_QUERY`]. Request: no data. Reply
/// ([`super::devmgr_errors::SUCCESS`]): `data[0..2]` as [`DevicePhase::words`]
/// packs them; no cap, and nothing that names a device or the phase's owner.
/// The phase is open from before the first driver is suspended until the last
/// one is resumed or lost. devmgr answers it during the phase too, never makes
/// it wait, and takes no capability slot for it. The handler logs nothing, as
/// [`QUERY_DEVICE`]'s does not.
pub const QUERY_DEVICE_PHASE: u64 = 37;

/// What [`QUERY_DEVICE_PHASE`] answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DevicePhase
{
    /// No device phase has been open since devmgr started.
    Never,
    /// One is open.
    Open,
    /// None is open, and the last one ended `ago_ms` milliseconds before the
    /// answer.
    Ended
    {
        ago_ms: u64
    },
}

impl DevicePhase
{
    /// The words of the reply that states the phase: 0, 1 or 2 for the
    /// variants in their order, and the time since the end.
    #[must_use]
    pub const fn words(self) -> [u64; 2]
    {
        match self
        {
            Self::Never => [0, 0],
            Self::Open => [1, 0],
            Self::Ended { ago_ms } => [2, ago_ms],
        }
    }

    /// The phase `words` state; `None` for a first word [`Self::words`] does
    /// not produce.
    #[must_use]
    pub const fn from_words(words: [u64; 2]) -> Option<Self>
    {
        match words[0]
        {
            0 => Some(Self::Never),
            1 => Some(Self::Open),
            2 => Some(Self::Ended { ago_ms: words[1] }),
            _ => None,
        }
    }
}

/// The wake source of [`SLEEP_STEP`]: a real-time clock's alarm is set and its
/// interrupt wakes the machine.
pub const WAKE_RTC_ALARM: u64 = 1;
/// How long devmgr waits for the owner's next step once it has answered one.
/// A clock that stands while the machine sleeps does not count the sleep.
pub const STEP_TIMEOUT_MS: u64 = 60_000;
/// The bound of a bind pass's settle, in milliseconds: how long devmgr
/// waits, from the start of a batch's settle (after its last spawn), for
/// each of the batch's drivers to report ready or die before it destroys
/// the drivers still pending. The time devmgr spends in the settle
/// withdrawing a driver of an earlier batch that died does not count, so the
/// settle, and a query that waits for it ([`QUERY_DEVICE`]), can last longer
/// than this past the batch's spawns: it is no bound on a client's wait.
pub const SETTLE_TIMEOUT_MS: u64 = 10_000;

/// Driver-only: report that the driver has set its device up and is
/// entering its service loop, so devmgr may serve its endpoint.
///
/// Sent by every driver devmgr spawns (a driver bound to a PCI device by its
/// declaration, and the serial, framebuffer, and RTC drivers) on its devmgr
/// query cap, a SEND badged with its device badge on the private driver
/// endpoint of its spawn batch; the registry endpoint's gate refuses it.
/// Request: no data. Reply: `SUCCESS` when the badge names a driver of the
/// batch that has not died (a repeated report included); `INVALID_REQUEST`
/// otherwise, and the driver then exits, since devmgr will not serve it. devmgr
/// serves the label only until the batch settles, every driver of it having
/// reported ready or died, or until devmgr's settle bound elapses, and then
/// revokes the private endpoint; a driver that has not reported by then is
/// destroyed and never served.
/// [`report_driver_ready`](super::report_driver_ready) sends it.
pub const DRIVER_READY: u64 = 13;

/// Right of a client badge on the registry endpoint gating [`QUERY_ACPI_TABLE`]
/// and [`QUERY_HOST_BRIDGE`], right 0 of kind 0 (docs/capability-model.md §
/// Kind and rights pattern). svcmgr mints it on its `devmgr.registry`,
/// `devmgr.shutdown`, `devmgr.bind`, and `devmgr.acpi` publications; a class
/// SEND ([`MINT_CLASS_SEND`]) and the device SENDs drivers hold for
/// [`QUERY_DEVICE_INFO`] are of other kinds. It admits no device query: a
/// device is reached through its class SEND alone.
pub const REGISTRY_QUERY_AUTHORITY: Rights = Rights::bit::<0>();
/// Right gating [`SET_DRIVERS_DIR`]. svcmgr mints a SEND carrying it from
/// the devmgr-registry source cap init endows it with at handover; the
/// copy svcmgr publishes seed-only as `devmgr.registry` (which recipes
/// seed) carries [`REGISTRY_QUERY_AUTHORITY`] alone, so no seeding consumer
/// can call `SET_DRIVERS_DIR`.
pub const DRIVERS_DIR_AUTHORITY: Rights = Rights::bit::<1>();
/// Right gating [`QUERY_SHUTDOWN_DEVICE`]. svcmgr mints it, beside
/// [`REGISTRY_QUERY_AUTHORITY`], only onto the SEND it publishes seed-only
/// as [`crate::published_names::DEVMGR_SHUTDOWN`], which pwrmgr alone seeds
/// and `QUERY_ENDPOINT` refuses, so no other process holds the right.
pub const SHUTDOWN_DEVICE_AUTHORITY: Rights = Rights::bit::<2>();
/// Right gating [`BIND_DRIVERS`]. svcmgr mints it, beside
/// [`REGISTRY_QUERY_AUTHORITY`], only onto the SEND it publishes seed-only
/// as [`crate::published_names::DEVMGR_BIND`], which svctest alone seeds.
pub const BIND_AUTHORITY: Rights = Rights::bit::<3>();
/// Right gating [`MINT_CLASS_SEND`], which decides which classes' drivers
/// a SEND reaches. init and svcmgr mint it from the devmgr-registry sources
/// they hold, only onto a SEND they call `MINT_CLASS_SEND` on and then
/// delete; no consumer holds it.
pub const CLASS_AUTHORITY: Rights = Rights::bit::<4>();
/// Right gating the labels acpid alone calls: [`QUERY_ACPI_RESOURCES`],
/// [`ACPI_REGION_GRANT`], [`ACPI_PCI_CONFIG`], [`OSC_RESULT`],
/// [`BRIDGE_WINDOWS`], [`PRT_TABLE`], and [`ACPI_HOTPLUG`], which has
/// devmgr add or remove a firmware-driven slot's devices and withdraw their
/// drivers. svcmgr mints it, beside [`REGISTRY_QUERY_AUTHORITY`], only onto
/// the SEND it publishes seed-only as
/// [`crate::published_names::DEVMGR_ACPI`], which acpid alone seeds.
pub const ACPI_AUTHORITY: Rights = Rights::bit::<5>();
/// Right gating the device phase of a system sleep, [`SLEEP_STEP`],
/// [`WAKE_STEP`] and [`ABORT_STEP`]. svcmgr mints it, alone, only onto the SEND
/// it publishes seed-only as [`crate::published_names::DEVMGR_SLEEP`], which
/// pwrmgr alone seeds, and svctest in its images.
pub const SLEEP_AUTHORITY: Rights = Rights::bit::<6>();
/// Right gating [`QUERY_DEVICE_PHASE`], and nothing else. Every holder has it
/// alone: vfsd and procmgr, for which init mints it from the devmgr-registry
/// source it holds; svcmgr, which mints its own from the source init hands it;
/// whoever seeds [`crate::published_names::DEVMGR_PHASE`], the seed-only name
/// svcmgr publishes it as; and each session's view service, to which sessiond,
/// one of those, gives a copy (docs/capability-model.md).
pub const PHASE_QUERY: Rights = Rights::bit::<7>();
/// The threads of acpid that call devmgr, each with one request at a time: its
/// evaluation thread and its hotplug thread. acpid makes exactly this many
/// handles on its SEND, one per thread, and devmgr admits as many requests of
/// one badge at a time to wait for its control thread or for a job, so an
/// acpid that runs as built is refused [`super::devmgr_errors::BUSY`] only
/// while other clients' requests wait, and, in the device phase of a system
/// sleep, for what that phase does not serve: an [`ACPI_HOTPLUG`] throughout,
/// and the interrupts of [`QUERY_ACPI_RESOURCES`] while the devices are asleep.
pub const ACPI_CALLERS: usize = 2;

/// Every right a client badge on the registry endpoint may carry.
pub const CLIENT_RIGHTS: Rights = REGISTRY_QUERY_AUTHORITY
    .union(DRIVERS_DIR_AUTHORITY)
    .union(SHUTDOWN_DEVICE_AUTHORITY)
    .union(BIND_AUTHORITY)
    .union(CLASS_AUTHORITY)
    .union(ACPI_AUTHORITY)
    .union(SLEEP_AUTHORITY)
    .union(PHASE_QUERY);

/// The class kind of the registry endpoint: a class SEND
/// ([`MINT_CLASS_SEND`]), whose identity is the class's slot in devmgr's
/// class table and a holder number, and whose rights are those its [`QUERY_DEVICE`] replies
/// carry on the driver endpoint ([`class_badge`]).
pub const CLASS: Kind = Kind::new::<1>();

/// Every right a class badge may carry: every right a client badge on a
/// driver endpoint a class reaches defines (a block device, a serial
/// port, a framebuffer, an input device, an RTC, and a hardware RNG, whose
/// one right is right 0 like the others'). A class may grant none of them,
/// as the test classes that check a driver's refusal do.
pub const CLASS_RIGHTS: Rights = blk_labels::CLIENT_RIGHTS
    .union(serial_labels::CLIENT_RIGHTS)
    .union(fb_labels::CLIENT_RIGHTS)
    .union(input_labels::CLIENT_RIGHTS)
    .union(rtc_labels::CLIENT_RIGHTS);

/// The device kind: the badge of a driver's devmgr query cap, a SEND on its
/// spawn batch's private driver endpoint, whose identity is the device's
/// entry in devmgr's catalog ([`device_badge`]). It carries no right.
pub const DEVICE: Kind = Kind::new::<2>();

/// The identity of every client badge devmgr mints on a driver endpoint, the
/// SEND a [`QUERY_DEVICE`] reply carries, reserved there by every driver
/// whose endpoint mints client badges of its own (a block driver's partition
/// badges): nonzero, so the reply of a class that grants no right is not the
/// un-badged source's badge, which its holder could badge at will.
pub const DRIVER_CLIENT_IDENTITY: u64 = 1;

/// The client badge devmgr mints on a driver endpoint for a class granting
/// `rights`: `rights` over [`DRIVER_CLIENT_IDENTITY`].
#[must_use]
pub const fn driver_badge(rights: Rights) -> u64
{
    Badge::with_identity_bits(Kind::CLIENT, rights, DRIVER_CLIENT_IDENTITY).raw()
}

/// The client badge carrying `rights` over identity 0, as svcmgr and init
/// mint it on a registry SEND.
#[must_use]
pub const fn authority_badge(rights: Rights) -> u64
{
    Badge::with_identity_bits(Kind::CLIENT, rights, 0).raw()
}

/// The operations of the registry endpoint, one for each label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistryOp
{
    /// [`QUERY_ACPI_TABLE`].
    AcpiTable,
    /// [`QUERY_HOST_BRIDGE`].
    HostBridge,
    /// [`SET_DRIVERS_DIR`].
    SetDriversDir,
    /// [`QUERY_SHUTDOWN_DEVICE`].
    ShutdownDevice,
    /// [`BIND_DRIVERS`].
    BindDrivers,
    /// [`MINT_CLASS_SEND`].
    MintClassSend,
    /// [`QUERY_ACPI_RESOURCES`].
    AcpiResources,
    /// [`ACPI_REGION_GRANT`].
    RegionGrant,
    /// [`ACPI_PCI_CONFIG`].
    PciConfig,
    /// [`OSC_RESULT`].
    OscResult,
    /// [`BRIDGE_WINDOWS`].
    BridgeWindows,
    /// [`PRT_TABLE`].
    PrtTable,
    /// [`ACPI_HOTPLUG`].
    Hotplug,
    /// [`SLEEP_STEP`].
    SleepStep,
    /// [`WAKE_STEP`].
    WakeStep,
    /// [`ABORT_STEP`].
    AbortStep,
    /// [`QUERY_DEVICE`].
    Device,
    /// [`WATCH_CLASS`].
    WatchClass,
    /// [`DECLINE_RESTART`].
    DeclineRestart,
    /// [`QUERY_DEVICE_LOCATION`].
    DeviceLocation,
    /// [`QUERY_DEVICE_PHASE`].
    DevicePhase,
}

/// The row of a client label: a client badge carrying `right`, and no cap.
const fn client_row(op: RegistryOp, opcode: u64, right: Rights, words: Count) -> Row<RegistryOp>
{
    Row {
        op,
        opcode,
        mask: WHOLE_LABEL,
        kind: Kind::CLIENT,
        rights: Need::Every(right),
        words,
        caps: Count::exactly(0),
    }
}

/// The row of a label that hands devmgr a directory: a client badge carrying
/// `right`, the directory's path, and `caps`.
const fn dir_row(op: RegistryOp, opcode: u64, right: Rights, caps: Count) -> Row<RegistryOp>
{
    Row {
        caps,
        ..client_row(op, opcode, right, DIR_PATH_WORDS)
    }
}

/// The row of a class label: a badge of the [`CLASS`] kind, whose rights are
/// the driver endpoint's and gate nothing here, and no cap.
const fn class_row(op: RegistryOp, opcode: u64, words: u8) -> Row<RegistryOp>
{
    Row {
        op,
        opcode,
        mask: WHOLE_LABEL,
        kind: CLASS,
        rights: Need::Nothing,
        words: Count::exactly(words),
        caps: Count::exactly(0),
    }
}

/// The words of a directory's path: the length, and a path of 1 to
/// [`DRIVERS_DIR_PATH_MAX`] bytes.
const DIR_PATH_WORDS: Count = Count::between(2, 33);
const _: () = core::assert!(
    DIR_PATH_WORDS.most() as usize == DRIVERS_DIR_PATH_WORD + 1 + DRIVERS_DIR_PATH_MAX.div_ceil(8)
);

/// The words of a [`MINT_CLASS_SEND`]: the rights, the length, and a name of
/// 1 to [`MAX_CLASS_NAME_BYTES`] bytes.
const MINT_WORDS: Count = Count::between(3, 6);
const _: () = core::assert!(
    MINT_WORDS.most() as usize == CLASS_NAME_WORD + 1 + MAX_CLASS_NAME_BYTES.div_ceil(8)
);

/// The words of a [`BRIDGE_WINDOWS`]: the bridge, the count, and up to
/// [`MAX_BRIDGE_WINDOWS`] triples.
const WINDOWS_WORDS: Count = Count::between(3, 51);
const _: () = core::assert!(WINDOWS_WORDS.most() as usize == 3 + 3 * MAX_BRIDGE_WINDOWS);

/// The words of a [`PRT_TABLE`].
const PRT_WORDS: Count = Count::exactly(36);
const _: () = core::assert!(PRT_WORDS.most() as usize == PRT_TABLE_WORDS);

/// The registry endpoint's gate rows.
const REGISTRY_ROWS: [Row<RegistryOp>; 21] = [
    client_row(
        RegistryOp::AcpiTable,
        QUERY_ACPI_TABLE,
        REGISTRY_QUERY_AUTHORITY,
        Count::exactly(3),
    ),
    client_row(
        RegistryOp::HostBridge,
        QUERY_HOST_BRIDGE,
        REGISTRY_QUERY_AUTHORITY,
        Count::exactly(1),
    ),
    dir_row(
        RegistryOp::SetDriversDir,
        SET_DRIVERS_DIR,
        DRIVERS_DIR_AUTHORITY,
        Count::between(1, 2),
    ),
    client_row(
        RegistryOp::ShutdownDevice,
        QUERY_SHUTDOWN_DEVICE,
        SHUTDOWN_DEVICE_AUTHORITY,
        Count::exactly(0),
    ),
    dir_row(
        RegistryOp::BindDrivers,
        BIND_DRIVERS,
        BIND_AUTHORITY,
        Count::exactly(1),
    ),
    client_row(
        RegistryOp::MintClassSend,
        MINT_CLASS_SEND,
        CLASS_AUTHORITY,
        MINT_WORDS,
    ),
    client_row(
        RegistryOp::AcpiResources,
        QUERY_ACPI_RESOURCES,
        ACPI_AUTHORITY,
        Count::between(1, 3),
    ),
    client_row(
        RegistryOp::RegionGrant,
        ACPI_REGION_GRANT,
        ACPI_AUTHORITY,
        Count::exactly(3),
    ),
    client_row(
        RegistryOp::PciConfig,
        ACPI_PCI_CONFIG,
        ACPI_AUTHORITY,
        Count::exactly(5),
    ),
    client_row(
        RegistryOp::OscResult,
        OSC_RESULT,
        ACPI_AUTHORITY,
        Count::exactly(6),
    ),
    client_row(
        RegistryOp::BridgeWindows,
        BRIDGE_WINDOWS,
        ACPI_AUTHORITY,
        WINDOWS_WORDS,
    ),
    client_row(RegistryOp::PrtTable, PRT_TABLE, ACPI_AUTHORITY, PRT_WORDS),
    client_row(
        RegistryOp::Hotplug,
        ACPI_HOTPLUG,
        ACPI_AUTHORITY,
        Count::exactly(2),
    ),
    client_row(
        RegistryOp::SleepStep,
        SLEEP_STEP,
        SLEEP_AUTHORITY,
        Count::exactly(1),
    ),
    client_row(
        RegistryOp::WakeStep,
        WAKE_STEP,
        SLEEP_AUTHORITY,
        Count::exactly(0),
    ),
    client_row(
        RegistryOp::AbortStep,
        ABORT_STEP,
        SLEEP_AUTHORITY,
        Count::exactly(0),
    ),
    client_row(
        RegistryOp::DevicePhase,
        QUERY_DEVICE_PHASE,
        PHASE_QUERY,
        Count::exactly(0),
    ),
    class_row(RegistryOp::Device, QUERY_DEVICE, 1),
    class_row(RegistryOp::WatchClass, WATCH_CLASS, 0),
    class_row(RegistryOp::DeclineRestart, DECLINE_RESTART, 1),
    class_row(RegistryOp::DeviceLocation, QUERY_DEVICE_LOCATION, 1),
];

/// The table devmgr checks every request on the registry endpoint against:
/// each client label on a client badge carrying its right, each class label
/// on a badge of the [`CLASS`] kind, and no label on the [`DEVICE`] kind.
/// devmgr checks too that a class badge is one [`class_badge::decode`] reads
/// and names an interned class.
pub const REGISTRY_TABLE: Table<RegistryOp, BadgeLayout> = Table::new(&REGISTRY_ROWS);

/// Every label the registry endpoint serves.
pub const REGISTRY_LABELS: [u64; 21] = [
    QUERY_ACPI_TABLE,
    QUERY_HOST_BRIDGE,
    SET_DRIVERS_DIR,
    QUERY_SHUTDOWN_DEVICE,
    BIND_DRIVERS,
    MINT_CLASS_SEND,
    QUERY_ACPI_RESOURCES,
    ACPI_REGION_GRANT,
    ACPI_PCI_CONFIG,
    OSC_RESULT,
    BRIDGE_WINDOWS,
    PRT_TABLE,
    ACPI_HOTPLUG,
    SLEEP_STEP,
    WAKE_STEP,
    ABORT_STEP,
    QUERY_DEVICE_PHASE,
    QUERY_DEVICE,
    WATCH_CLASS,
    DECLINE_RESTART,
    QUERY_DEVICE_LOCATION,
];

const _: () = core::assert!(
    REGISTRY_TABLE.serves_labels(&REGISTRY_LABELS),
    "a registry label has no row, or a row no label"
);

/// The operations of a settle batch's private driver endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriverOp
{
    /// [`QUERY_DEVICE_INFO`].
    DeviceInfo,
    /// [`DRIVER_READY`].
    Ready,
}

/// The row of a driver label: a badge of the [`DEVICE`] kind, no word and no
/// cap.
const fn driver_row(op: DriverOp, opcode: u64) -> Row<DriverOp>
{
    Row {
        op,
        opcode,
        mask: WHOLE_LABEL,
        kind: DEVICE,
        rights: Need::Nothing,
        words: Count::exactly(0),
        caps: Count::exactly(0),
    }
}

/// The private driver endpoint's gate rows.
const DRIVER_ROWS: [Row<DriverOp>; 2] = [
    driver_row(DriverOp::DeviceInfo, QUERY_DEVICE_INFO),
    driver_row(DriverOp::Ready, DRIVER_READY),
];

/// The table devmgr checks every request on a settle batch's private driver
/// endpoint against. devmgr checks too that the badge names a device of its
/// catalog or a driver of the batch.
pub const DRIVER_TABLE: Table<DriverOp, BadgeLayout> = Table::new(&DRIVER_ROWS);

/// Every label the private driver endpoint serves.
pub const DRIVER_LABELS: [u64; 2] = [QUERY_DEVICE_INFO, DRIVER_READY];

const _: () = core::assert!(
    DRIVER_TABLE.serves_labels(&DRIVER_LABELS),
    "a driver label has no row, or a row no label"
);

/// The data word of a [`MINT_CLASS_SEND`] that holds the length of the
/// class's name, whose bytes follow.
const CLASS_NAME_WORD: usize = 1;

/// The name block at word `at` of `admitted`'s words, in place, which must
/// end them: its length word, 1 to `max`, then its bytes, packed little-endian
/// and zero-padded to a whole word. `None` otherwise, so a block read is the
/// one `crate::with_name_block` builds of its bytes.
fn last_block<'a>(admitted: &'a Admitted<'_, RegistryOp>, at: usize, max: usize)
-> Option<&'a [u8]>
{
    let len = usize::try_from(*admitted.words().get(at)?).ok()?;
    if len == 0 || len > max
    {
        return None;
    }
    let held = admitted
        .data_bytes()
        .get(at.checked_add(1)?.checked_mul(8)?..)?;
    if held.len() != len.checked_next_multiple_of(8)?
    {
        return None;
    }
    let (bytes, padding) = held.split_at_checked(len)?;
    padding.iter().all(|&b| b == 0).then_some(bytes)
}

/// Read the directory's path of a [`SET_DRIVERS_DIR`] or [`BIND_DRIVERS`] the
/// gate admitted, in place.
///
/// # Errors
///
/// [`devmgr_errors::INVALID_REQUEST`] for a path that is not a name block of 1
/// to [`DRIVERS_DIR_PATH_MAX`] bytes that ends the words.
pub fn decode_dir_path<'a>(admitted: &'a Admitted<'_, RegistryOp>) -> Result<&'a [u8], u64>
{
    last_block(admitted, DRIVERS_DIR_PATH_WORD, DRIVERS_DIR_PATH_MAX)
        .ok_or(devmgr_errors::INVALID_REQUEST)
}

/// A [`MINT_CLASS_SEND`]'s words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MintRequest<'a>
{
    /// The rights the class grants on its drivers' endpoints, within
    /// [`CLASS_RIGHTS`].
    pub rights: Rights,
    /// The class's name, 1 to [`MAX_CLASS_NAME_BYTES`] bytes of any value.
    pub name: &'a [u8],
}

/// Read a [`MINT_CLASS_SEND`] the gate admitted, its name in place.
///
/// # Errors
///
/// [`devmgr_errors::INVALID_REQUEST`] for a rights word outside
/// [`CLASS_RIGHTS`], or a name that is not a name block of 1 to
/// [`MAX_CLASS_NAME_BYTES`] bytes that ends the words.
pub fn decode_mint<'a>(admitted: &'a Admitted<'_, RegistryOp>) -> Result<MintRequest<'a>, u64>
{
    let rights = u16::try_from(admitted.word(0))
        .ok()
        .and_then(Rights::from_raw)
        .filter(|&r| CLASS_RIGHTS.contains(r));
    let name = last_block(admitted, CLASS_NAME_WORD, MAX_CLASS_NAME_BYTES);
    match (rights, name)
    {
        (Some(rights), Some(name)) => Ok(MintRequest { rights, name }),
        _ => Err(devmgr_errors::INVALID_REQUEST),
    }
}

/// The message of a [`MINT_CLASS_SEND`] of the class `name` granting
/// `rights`; `None` when `name` is empty or longer than
/// [`MAX_CLASS_NAME_BYTES`].
#[must_use]
pub fn mint_message(name: &[u8], rights: Rights) -> Option<IpcMessage>
{
    crate::with_name_block(
        IpcMessage::builder(MINT_CLASS_SEND).word(0, u64::from(rights.raw())),
        CLASS_NAME_WORD,
        name,
        MAX_CLASS_NAME_BYTES,
    )
    .map(crate::IpcMessageBuilder::build)
}

/// The badge of a class SEND ([`MINT_CLASS_SEND`]): a badge of the [`CLASS`]
/// kind whose identity is the class's slot in devmgr's class table and the
/// number of the client it was made for, its holder, and whose rights, within
/// [`CLASS_RIGHTS`], are those its [`QUERY_DEVICE`] replies carry on the driver
/// endpoint ([`driver_badge`]). Its kind is not the client kind, so a class
/// badge reaches `QUERY_DEVICE`, `WATCH_CLASS`, `DECLINE_RESTART` and
/// `QUERY_DEVICE_LOCATION` alone, and no registry SEND of the client kind reads
/// as a class badge.
///
/// devmgr bounds what it keeps for a client of a class by its badge, and
/// clients that hold copies of one class SEND share one bound, so whoever hands
/// class SENDs out gives each client one of its own holder number.
pub mod class_badge
{
    #[cfg(feature = "rustc-dep-of-std")]
    use core::prelude::rust_2024::*;

    use super::{CLASS, CLASS_RIGHTS};
    use crate::badge::{Badge, IDENTITY_BITS, Rights};

    /// Slots the badge encoding can name. devmgr's class table is bounded
    /// lower, by `MAX_CLASSES` (64) of
    /// `services/devmgr/firmware/src/classes.rs`.
    pub const MAX_SLOTS: usize = 0xFFFF;
    /// The slot's part of the identity, its low 16 bits; the holder number
    /// has the 32 above.
    const SLOT_MASK: u64 = 0xFFFF;
    const HOLDER_SHIFT: u32 = 16;
    const _: () = assert!(HOLDER_SHIFT + u32::BITS == IDENTITY_BITS);

    /// What a class badge names.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct ClassBadge
    {
        /// The class's slot in devmgr's class table.
        pub slot: usize,
        /// The rights its [`super::QUERY_DEVICE`] replies carry.
        pub rights: Rights,
        /// The client the SEND was made for: 0 on the SEND a
        /// [`super::MINT_CLASS_SEND`] reply carries.
        pub holder: u32,
    }

    /// The badge `class` describes; `None` when its slot is past
    /// [`MAX_SLOTS`] or its rights are not within [`CLASS_RIGHTS`].
    #[must_use]
    pub fn encode(class: ClassBadge) -> Option<u64>
    {
        let ClassBadge {
            slot,
            rights,
            holder,
        } = class;
        if slot >= MAX_SLOTS || !CLASS_RIGHTS.contains(rights)
        {
            return None;
        }
        let identity = u64::try_from(slot).ok()? | (u64::from(holder) << HOLDER_SHIFT);
        Badge::new(CLASS, rights, identity).map(Badge::raw)
    }

    /// What `badge` names; `None` for a badge [`encode`] does not produce.
    #[must_use]
    pub fn decode(badge: u64) -> Option<ClassBadge>
    {
        let badge = Badge::from_raw(badge);
        let rights = badge.rights();
        if badge.kind() != CLASS || !CLASS_RIGHTS.contains(rights)
        {
            return None;
        }
        let slot = usize::try_from(badge.identity() & SLOT_MASK).ok()?;
        let holder = u32::try_from(badge.identity() >> HOLDER_SHIFT).ok()?;
        (slot < MAX_SLOTS).then_some(ClassBadge {
            slot,
            rights,
            holder,
        })
    }

    /// The class badge `badge` with the holder number `holder` in place of
    /// its own; `None` when `badge` is no class badge.
    #[must_use]
    pub fn for_holder(badge: u64, holder: u32) -> Option<u64>
    {
        encode(ClassBadge {
            holder,
            ..decode(badge)?
        })
    }
}

/// The badge of a driver's devmgr query cap: a badge of the [`DEVICE`] kind
/// whose identity is the device's index in devmgr's catalog, with no right.
/// The catalog only grows, so a badge is never recycled.
pub mod device_badge
{
    #[cfg(feature = "rustc-dep-of-std")]
    use core::prelude::rust_2024::*;

    use super::DEVICE;
    use crate::badge::{Badge, Rights};

    /// The badge naming catalog entry `index`; `None` when `index` is past
    /// the identity field.
    #[must_use]
    pub fn encode(index: usize) -> Option<u64>
    {
        Badge::new(DEVICE, Rights::NONE, u64::try_from(index).ok()?).map(Badge::raw)
    }

    /// The catalog index `badge` names; `None` for a badge [`encode`] does
    /// not produce.
    #[must_use]
    pub fn decode(badge: u64) -> Option<usize>
    {
        let badge = Badge::from_raw(badge);
        if badge.kind() != DEVICE || badge.rights().raw() != 0
        {
            return None;
        }
        usize::try_from(badge.identity()).ok()
    }
}

#[cfg(kani)]
mod proofs
{
    //! The contract of a PCI function word, of the two endpoints' gate tables
    //! and of the registry's variable-length requests (`crate::property`).

    use super::{BadgeLayout, REGISTRY_ROWS, RegistryOp, Table};
    use crate::property;

    /// Every PCI function word is read exactly or refused, and round-trips.
    /// No loop.
    #[kani::proof]
    fn every_pci_word_is_read_exactly()
    {
        property::devmgr::pci_location_holds(kani::any());
    }

    /// Every label, badge, capability set and request of up to 6 data words is
    /// decided by the first check of the registry endpoint's table that fails,
    /// its badge decoded at its bits, its capabilities deleted when it is
    /// refused, and its reply the refusal's. The longest loop is the byte
    /// compare of the admitted request's 6 data words with the message's, 48
    /// bytes, so an unwind bound of 50 covers it, the search of the table's
    /// rows and the walks of the 4 capabilities.
    #[kani::proof]
    #[kani::unwind(50)]
    fn every_registry_request_is_decided_by_the_first_failing_check()
    {
        property::request_gate_holds(
            &super::REGISTRY_TABLE,
            &property::any_message::<6>(),
            kani::any(),
            kani::any(),
        );
    }

    /// As the registry endpoint's proof, on the private driver endpoint's
    /// table.
    #[kani::proof]
    #[kani::unwind(50)]
    fn every_driver_request_is_decided_by_the_first_failing_check()
    {
        property::request_gate_holds(
            &super::DRIVER_TABLE,
            &property::any_message::<6>(),
            kani::any(),
            kani::any(),
        );
    }

    /// The `BIND_DRIVERS` and `MINT_CLASS_SEND` rows of
    /// [`super::REGISTRY_TABLE`], whose requests the two block decoders read:
    /// `SET_DRIVERS_DIR` is read as `BIND_DRIVERS` is.
    const BLOCKS: Table<RegistryOp, BadgeLayout> =
        Table::new(REGISTRY_ROWS.split_at(BLOCK_ROWS).1.split_at(2).0);

    /// The index of [`super::REGISTRY_TABLE`]'s `BIND_DRIVERS` row; the
    /// `MINT_CLASS_SEND` row follows it.
    const BLOCK_ROWS: usize = 4;
    const _: () = assert!(REGISTRY_ROWS[BLOCK_ROWS].opcode == super::BIND_DRIVERS);
    const _: () = assert!(REGISTRY_ROWS[BLOCK_ROWS + 1].opcode == super::MINT_CLASS_SEND);

    /// Every directory path and every class name with its rights is read
    /// exactly or refused, on every request of up to 6 data words, which holds
    /// a class name of every length and a path of up to 40 bytes. The longest
    /// loop is the walk of a block's bytes, at most 48, so an unwind bound of
    /// 50 covers it.
    #[kani::proof]
    #[kani::unwind(50)]
    fn every_block_request_is_read_exactly()
    {
        property::devmgr::registry_requests_hold_on(&BLOCKS, &property::any_message::<6>());
    }
}

#[cfg(test)]
mod tests
{
    extern crate std;

    use std::vec;
    use std::vec::Vec;

    use crate::badge::{Badge, Rights};
    use crate::gate::{Refusal, gate_with};
    use crate::{IpcMessage, blk_labels, devmgr_errors, devmgr_labels, serial_labels};

    /// The badge of a class SEND of slot `slot` carrying `rights`, as devmgr
    /// mints it: of holder 0.
    fn class_send_badge(slot: usize, rights: Rights) -> u64
    {
        use devmgr_labels::class_badge::{ClassBadge, encode};
        encode(ClassBadge {
            slot,
            rights,
            holder: 0,
        })
        .unwrap()
    }

    #[test]
    fn a_pci_location_round_trips_through_its_word()
    {
        use devmgr_labels::PciLocation;
        let location = PciLocation {
            segment: 0xABCD,
            bus: 0xEF,
            device: 0x15,
            function: 6,
        };
        assert_eq!(PciLocation::from_word(location.word()), Some(location));
    }

    #[test]
    fn a_word_with_a_bit_above_the_segment_is_no_pci_location()
    {
        use devmgr_labels::{PciLocation, pci_function};
        let word = pci_function(0xFFFF, 0xFF, 31, 7);
        assert!(PciLocation::from_word(word).is_some());
        for bit in [32, 63]
        {
            assert_eq!(PciLocation::from_word(word | (1 << bit)), None, "bit {bit}");
        }
    }

    // Defect caught: a class badge whose slot or rights do not survive the
    // round trip, or that reads as a client badge.
    #[test]
    fn a_class_badge_round_trips_and_is_no_client_badge()
    {
        use devmgr_labels::class_badge::{ClassBadge, MAX_SLOTS, decode, encode};
        let rights = serial_labels::CLIENT_RIGHTS;
        for (slot, holder) in [
            (0, 0),
            (1, u32::MAX),
            (63, 1),
            (MAX_SLOTS - 1, 0),
            (MAX_SLOTS - 1, u32::MAX),
        ]
        {
            let class = ClassBadge {
                slot,
                rights,
                holder,
            };
            let badge = encode(class).unwrap();
            assert_eq!(
                Badge::from_raw(badge).kind(),
                devmgr_labels::CLASS,
                "slot {slot}"
            );
            assert_eq!(decode(badge), Some(class));
            assert_eq!(
                devmgr_labels::REGISTRY_TABLE
                    .admit(devmgr_labels::QUERY_ACPI_TABLE, badge, 3, 0)
                    .err(),
                Some(Refusal::WrongKind)
            );
        }
        let every = ClassBadge {
            slot: 5,
            rights: devmgr_labels::CLASS_RIGHTS,
            holder: 0,
        };
        assert_eq!(decode(encode(every).unwrap()), Some(every));
    }

    // Defect caught: two clients of a class with one badge, so one client's
    // use of what devmgr bounds by badge leaves the other nothing; or a
    // holder number that changes the class or the rights.
    #[test]
    fn a_class_badge_names_the_holder_it_is_made_for()
    {
        use devmgr_labels::class_badge::{ClassBadge, decode, encode, for_holder};
        let minted = ClassBadge {
            slot: 3,
            rights: serial_labels::CLIENT_RIGHTS,
            holder: 0,
        };
        let badge = encode(minted).unwrap();
        let one = for_holder(badge, 1).unwrap();
        let two = for_holder(one, 2).unwrap();
        assert_ne!(badge, one);
        assert_ne!(one, two);
        assert_eq!(
            decode(two),
            Some(ClassBadge {
                holder: 2,
                ..minted
            })
        );
        assert_eq!(for_holder(badge, 0), Some(badge));
        let query = devmgr_labels::authority_badge(devmgr_labels::REGISTRY_QUERY_AUTHORITY);
        assert_eq!(for_holder(query, 1), None);
        assert_eq!(for_holder(0, 1), None);
    }

    // Defect caught: a class badge minted past the table or with a right no
    // driver endpoint defines, or a client badge, a device
    // badge or a class badge with a foreign right read as one.
    #[test]
    fn a_class_badge_refuses_what_it_cannot_name()
    {
        use devmgr_labels::class_badge::{ClassBadge, MAX_SLOTS, decode, encode};
        let class = |slot, rights| ClassBadge {
            slot,
            rights,
            holder: 0,
        };
        assert_eq!(encode(class(MAX_SLOTS, blk_labels::MOUNT_AUTHORITY)), None);
        assert_eq!(encode(class(0, Rights::bit::<11>())), None);
        // A class granting no right is a class badge still.
        let none = class(4, Rights::NONE);
        assert_eq!(decode(encode(none).unwrap()), Some(none));
        for badge in [
            0,
            devmgr_labels::authority_badge(devmgr_labels::REGISTRY_QUERY_AUTHORITY),
            devmgr_labels::authority_badge(devmgr_labels::CLIENT_RIGHTS),
            devmgr_labels::device_badge::encode(3).unwrap(),
        ]
        {
            assert_eq!(decode(badge), None, "badge {badge:#x}");
        }
        let foreign = Badge::new(devmgr_labels::CLASS, Rights::bit::<11>(), 2)
            .unwrap()
            .raw();
        assert_eq!(decode(foreign), None);
        let past = Badge::new(devmgr_labels::CLASS, blk_labels::MOUNT_AUTHORITY, 0xFFFF)
            .unwrap()
            .raw();
        assert_eq!(decode(past), None);
    }

    // Defect caught: a driver badge that is the un-badged 0 for a class that
    // grants no right, or that loses the class's rights.
    #[test]
    fn a_driver_badge_is_never_the_unbadged_badge()
    {
        use devmgr_labels::{DRIVER_CLIENT_IDENTITY, driver_badge};
        assert_ne!(driver_badge(Rights::NONE), 0);
        let badge = Badge::from_raw(driver_badge(serial_labels::CLIENT_RIGHTS));
        assert_eq!(badge.kind(), crate::badge::Kind::CLIENT);
        assert_eq!(badge.rights(), serial_labels::CLIENT_RIGHTS);
        assert_eq!(badge.identity(), DRIVER_CLIENT_IDENTITY);
    }

    // Defect caught: a device badge whose index does not survive the round
    // trip, or a client or class badge read as a device badge.
    #[test]
    fn a_device_badge_round_trips_and_refuses_other_kinds()
    {
        use devmgr_labels::device_badge::{decode, encode};
        for index in [0, 1, 4096]
        {
            assert_eq!(decode(encode(index).unwrap()), Some(index));
        }
        assert_eq!(decode(0), None);
        assert_eq!(decode(1), None);
        assert_eq!(
            decode(class_send_badge(0, blk_labels::MOUNT_AUTHORITY)),
            None
        );
        let with_right = Badge::new(devmgr_labels::DEVICE, Rights::bit::<0>(), 0)
            .unwrap()
            .raw();
        assert_eq!(decode(with_right), None);
    }

    /// Each registry label with the right it needs of a client badge (`None`
    /// for a class label), and the fewest and most words and capabilities it
    /// takes.
    type Expected = (u64, Option<Rights>, [usize; 2], [usize; 2]);

    /// What the registry endpoint serves, stated apart from its table.
    fn registry_labels() -> [Expected; 21]
    {
        use devmgr_labels::*;
        let acpi = Some(ACPI_AUTHORITY);
        [
            (
                QUERY_ACPI_TABLE,
                Some(REGISTRY_QUERY_AUTHORITY),
                [3, 3],
                [0, 0],
            ),
            (
                QUERY_HOST_BRIDGE,
                Some(REGISTRY_QUERY_AUTHORITY),
                [1, 1],
                [0, 0],
            ),
            (
                SET_DRIVERS_DIR,
                Some(DRIVERS_DIR_AUTHORITY),
                [2, 33],
                [1, 2],
            ),
            (
                QUERY_SHUTDOWN_DEVICE,
                Some(SHUTDOWN_DEVICE_AUTHORITY),
                [0, 0],
                [0, 0],
            ),
            (BIND_DRIVERS, Some(BIND_AUTHORITY), [2, 33], [1, 1]),
            (MINT_CLASS_SEND, Some(CLASS_AUTHORITY), [3, 6], [0, 0]),
            (QUERY_ACPI_RESOURCES, acpi, [1, 3], [0, 0]),
            (ACPI_REGION_GRANT, acpi, [3, 3], [0, 0]),
            (ACPI_PCI_CONFIG, acpi, [5, 5], [0, 0]),
            (OSC_RESULT, acpi, [6, 6], [0, 0]),
            (BRIDGE_WINDOWS, acpi, [3, 51], [0, 0]),
            (PRT_TABLE, acpi, [36, 36], [0, 0]),
            (ACPI_HOTPLUG, acpi, [2, 2], [0, 0]),
            (SLEEP_STEP, Some(SLEEP_AUTHORITY), [1, 1], [0, 0]),
            (WAKE_STEP, Some(SLEEP_AUTHORITY), [0, 0], [0, 0]),
            (ABORT_STEP, Some(SLEEP_AUTHORITY), [0, 0], [0, 0]),
            (QUERY_DEVICE_PHASE, Some(PHASE_QUERY), [0, 0], [0, 0]),
            (QUERY_DEVICE, None, [1, 1], [0, 0]),
            (WATCH_CLASS, None, [0, 0], [0, 0]),
            (DECLINE_RESTART, None, [1, 1], [0, 0]),
            (QUERY_DEVICE_LOCATION, None, [1, 1], [0, 0]),
        ]
    }

    // Defect caught: a registry label served on a badge without its right, on
    // the class or device kind, or a class label served on a client badge.
    #[test]
    fn each_registry_label_is_admitted_on_its_kind_and_right_alone()
    {
        use devmgr_labels::*;
        let class = class_send_badge(1, Rights::NONE);
        let device = device_badge::encode(1).unwrap();
        for (label, right, [words, _], [caps, _]) in registry_labels()
        {
            let decide = |badge| REGISTRY_TABLE.admit(label, badge, words, caps).err();
            assert_eq!(decide(device), Some(Refusal::WrongKind), "label {label}");
            let Some(right) = right
            else
            {
                assert_eq!(decide(class), None, "label {label}");
                assert_eq!(
                    decide(authority_badge(CLIENT_RIGHTS)),
                    Some(Refusal::WrongKind),
                    "label {label}"
                );
                continue;
            };
            assert_eq!(decide(class), Some(Refusal::WrongKind), "label {label}");
            assert_eq!(decide(authority_badge(right)), None, "label {label}");
            let others = Rights::from_raw(CLIENT_RIGHTS.raw() & !right.raw()).unwrap();
            for badge in [authority_badge(others), 0]
            {
                assert_eq!(decide(badge), Some(Refusal::MissingRight), "label {label}");
            }
        }
        for label in [0x40, QUERY_DEVICE_INFO, DRIVER_READY]
        {
            assert_eq!(
                REGISTRY_TABLE.admit(label, device, 0, 0).err(),
                Some(Refusal::UnknownLabel),
                "label {label}"
            );
        }
    }

    // Defect caught: the right to ask about a sleep reaching a driver, a class or
    // a step of the sleep too.
    #[test]
    fn the_phase_right_admits_the_phase_query_alone()
    {
        use devmgr_labels::*;
        let badge = authority_badge(PHASE_QUERY);
        for (label, right, words, caps) in registry_labels()
        {
            let expected = match right
            {
                Some(PHASE_QUERY) => None,
                Some(_) => Some(Refusal::MissingRight),
                None => Some(Refusal::WrongKind),
            };
            assert_eq!(expected.is_none(), label == QUERY_DEVICE_PHASE);
            // Of its own shape, and of any other, which is judged later.
            for (words, caps) in [(words[0], caps[0]), (64, 4)]
            {
                let refusal = REGISTRY_TABLE.admit(label, badge, words, caps).err();
                let expected = expected.or((words == 64).then_some(Refusal::WordCount));
                assert_eq!(refusal, expected, "label {label}, {words} words");
            }
        }
    }

    // Defect caught: a row that admits fewer words than its handler reads,
    // more than its layout has, or a capability no handler takes or deletes.
    #[test]
    fn each_registry_label_is_admitted_with_its_words_and_caps_alone()
    {
        use devmgr_labels::*;
        for (label, right, words, caps) in registry_labels()
        {
            let badge = right.map_or_else(|| class_send_badge(1, CLASS_RIGHTS), authority_badge);
            for sent in 0..=64
            {
                let refusal = (sent < words[0] || sent > words[1]).then_some(Refusal::WordCount);
                assert_eq!(
                    REGISTRY_TABLE.admit(label, badge, sent, caps[0]).err(),
                    refusal,
                    "label {label}, {sent} words"
                );
            }
            for sent in 0..=4
            {
                let refusal = (sent < caps[0] || sent > caps[1]).then_some(Refusal::CapCount);
                assert_eq!(
                    REGISTRY_TABLE.admit(label, badge, words[0], sent).err(),
                    refusal,
                    "label {label}, {sent} caps"
                );
            }
        }
    }

    // Defect caught: a driver label served on a badge that names no device, or
    // with a word or a capability, or a registry label served on the private
    // endpoint.
    #[test]
    fn the_driver_endpoint_admits_its_two_labels_on_a_device_badge_alone()
    {
        use devmgr_labels::*;
        let device = device_badge::encode(1).unwrap();
        let class = class_send_badge(1, Rights::NONE);
        for label in [QUERY_DEVICE_INFO, DRIVER_READY]
        {
            let decide = |badge, words, caps| DRIVER_TABLE.admit(label, badge, words, caps).err();
            assert_eq!(decide(device, 0, 0), None, "label {label}");
            assert_eq!(
                decide(device, 1, 0),
                Some(Refusal::WordCount),
                "label {label}"
            );
            assert_eq!(
                decide(device, 0, 1),
                Some(Refusal::CapCount),
                "label {label}"
            );
            for badge in [class, authority_badge(CLIENT_RIGHTS), 0]
            {
                assert_eq!(
                    decide(badge, 0, 0),
                    Some(Refusal::WrongKind),
                    "label {label}"
                );
            }
        }
        for (label, ..) in registry_labels()
        {
            assert_eq!(
                DRIVER_TABLE.admit(label, device, 0, 0).err(),
                Some(Refusal::UnknownLabel),
                "label {label}"
            );
        }
    }

    // Defect caught: a phase that reads back as another one, so that a client
    // waits for a phase that is over or gives up a driver a phase holds.
    #[test]
    fn a_device_phase_reads_back_as_devmgr_stated_it()
    {
        use devmgr_labels::DevicePhase;
        for phase in [
            DevicePhase::Never,
            DevicePhase::Open,
            DevicePhase::Ended { ago_ms: 0 },
            DevicePhase::Ended { ago_ms: u64::MAX },
        ]
        {
            assert_eq!(DevicePhase::from_words(phase.words()), Some(phase));
        }
        assert_eq!(DevicePhase::from_words([3, 0]), None);
    }

    /// What devmgr decodes of `msg`, sent on a client badge with every right:
    /// the rights word and the block of the label's request.
    fn decoded(msg: &IpcMessage) -> Result<(u16, Vec<u8>), u64>
    {
        use devmgr_labels::*;
        let msg = IpcMessage {
            badge: authority_badge(CLIENT_RIGHTS),
            ..*msg
        };
        let admitted = gate_with(&REGISTRY_TABLE, &msg, |_| {}).unwrap();
        if admitted.op() == RegistryOp::MintClassSend
        {
            decode_mint(&admitted).map(|m| (m.rights.raw(), m.name.to_vec()))
        }
        else
        {
            decode_dir_path(&admitted).map(|path| (0, path.to_vec()))
        }
    }

    // Defect caught: a class name or its rights that does not reach devmgr as
    // the client sent it, or a name the client sends that devmgr refuses.
    #[test]
    fn a_mint_reads_back_as_its_client_built_it()
    {
        use devmgr_labels::{MAX_CLASS_NAME_BYTES, mint_message};
        let rights = serial_labels::CLIENT_RIGHTS;
        for len in 1..=MAX_CLASS_NAME_BYTES
        {
            let name = vec![b'a'; len];
            let msg = mint_message(&name, rights).unwrap();
            assert_eq!(decoded(&msg), Ok((rights.raw(), name)), "{len} bytes");
        }
        for len in [0, MAX_CLASS_NAME_BYTES + 1]
        {
            assert!(
                mint_message(&vec![b'a'; len], rights).is_none(),
                "{len} bytes"
            );
        }
    }

    // Defect caught: a mint whose rights no class grants, whose name is not
    // where its length says, or that carries a word or a byte past its name.
    #[test]
    fn a_mint_with_other_rights_or_another_block_is_refused()
    {
        let mint = |words: &[u64]| {
            let mut builder = IpcMessage::builder(devmgr_labels::MINT_CLASS_SEND);
            for (i, &word) in words.iter().enumerate()
            {
                builder = builder.word(i, word);
            }
            decoded(&builder.build())
        };
        let refused = Err(devmgr_errors::INVALID_REQUEST);
        assert_eq!(mint(&[0, 1, 0x61]), Ok((0, b"a".to_vec())));
        // A right no driver endpoint defines, and bits above the rights field.
        assert_eq!(mint(&[1 << 11, 1, 0x61]), refused);
        assert_eq!(mint(&[1 << 16, 1, 0x61]), refused);
        // No name, one past the words sent, and one past the limit.
        assert_eq!(mint(&[0, 0, 0x61]), refused);
        assert_eq!(mint(&[0, 9, 0x61]), refused);
        assert_eq!(mint(&[0, 33, 1, 1, 1, 1]), refused);
        assert_eq!(mint(&[0, u64::MAX, 0x61]), refused);
        // A byte after the name in its last word, and a word after it.
        assert_eq!(mint(&[0, 1, 0x6161]), refused);
        assert_eq!(mint(&[0, 1, 0x61, 0]), refused);
    }

    // Defect caught: a directory path that does not read back, or one that
    // does not end the words read as a shorter one.
    #[test]
    fn a_directory_path_reads_back_and_ends_the_words()
    {
        use devmgr_labels::{
            BIND_DRIVERS, DRIVERS_DIR_PATH_MAX, DRIVERS_DIR_PATH_WORD, SET_DRIVERS_DIR,
        };
        for label in [SET_DRIVERS_DIR, BIND_DRIVERS]
        {
            for len in [1, 8, 9, DRIVERS_DIR_PATH_MAX]
            {
                let path = vec![b'/'; len];
                let msg = crate::with_name_block(
                    IpcMessage::builder(label).cap(3),
                    DRIVERS_DIR_PATH_WORD,
                    &path,
                    DRIVERS_DIR_PATH_MAX,
                )
                .unwrap()
                .build();
                assert_eq!(decoded(&msg), Ok((0, path)), "label {label}, {len} bytes");
            }
            for words in [[0, 0], [9, 0x2F], [1, 0x2F2F]]
            {
                let msg = IpcMessage::builder(label)
                    .cap(3)
                    .word(0, words[0])
                    .word(1, words[1])
                    .build();
                assert_eq!(
                    decoded(&msg),
                    Err(devmgr_errors::INVALID_REQUEST),
                    "label {label}, {words:?}"
                );
            }
        }
    }
}
