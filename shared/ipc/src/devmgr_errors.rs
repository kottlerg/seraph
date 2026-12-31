// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/devmgr_errors.rs

//! Error replies from devmgr.

/// Request handled.
pub const SUCCESS: u64 = 0;
/// The request cannot be served: a reply-cap derivation failed, the
/// badge indexes no catalog entry with startup info
/// (`QUERY_DEVICE_INFO`), a `DRIVER_READY` badge names no live driver of
/// the batch, or a label-specific argument was rejected (see
/// `SET_DRIVERS_DIR`, `MINT_CLASS_SEND`, `QUERY_ACPI_TABLE`, and
/// `QUERY_SHUTDOWN_DEVICE`), or the class SEND of a `QUERY_DEVICE_PHASE` is of
/// another class than `block`.
pub const INVALID_REQUEST: u64 = 1;
/// The class badge of a `QUERY_DEVICE`, `WATCH_CLASS`, `DECLINE_RESTART`,
/// `QUERY_DEVICE_LOCATION` or `QUERY_DEVICE_PHASE` names no interned class
/// (`devmgr_labels::class_badge`).
pub const UNAUTHORIZED: u64 = 2;
/// Requested device or table is unavailable. Returned by `QUERY_DEVICE`
/// when the requested instance ordinal is past the last served driver
/// of the class, which it is for every ordinal while devmgr either (a)
/// has not yet received [`super::devmgr_labels::SET_DRIVERS_DIR`], so
/// it has not spawned the class's on-disk drivers, or (b) attempted the
/// disk-walked spawn and failed (missing binary, ELF corrupt, hardware
/// carve failed, OOM, the driver died or did not report ready within
/// the settle bound, etc.), or (c) binds no driver of the class on this
/// machine. A query received while the drivers-directory pass or its
/// settle runs waits until both are done and gets no case (a) reply.
/// Case (a) ends once `SET_DRIVERS_DIR` arrives. Case (b) ends when
/// devmgr's retry of a start whose verified read or create procmgr
/// refused with an error a later one can outlive starts the driver,
/// within `CREATE_RETRY_LIMIT` retries
/// (services/devmgr/docs/responsibilities.md § Create retry),
/// and (b) and (c) end when a later bind pass serves a driver of the
/// class (`BIND_DRIVERS`). A client can foresee neither: a client with
/// a no-device path (timed) MUST treat the reply as terminal and take
/// that path, and a client that cannot proceed without the device
/// waits on a `WATCH_CLASS` watch and queries again when it is
/// signalled ([`super::await_device`]), never polling `QUERY_DEVICE`.
/// `QUERY_DEVICE_LOCATION` returns it at the same ordinals. Also returned
/// by `QUERY_ACPI_TABLE` (table not found) and `QUERY_SHUTDOWN_DEVICE` (no
/// SBI authority to serve; always on x86-64).
pub const NO_DEVICE: u64 = 4;
/// The driver the query names was served and has since died, so devmgr
/// withdrew it: its service endpoint is revoked, and callers queued on
/// it returned. Returned by `QUERY_DEVICE` and `QUERY_DEVICE_LOCATION` at
/// the withdrawn driver's instance ordinal, which stays held for the rest of the boot so the
/// ordinals after it keep their drivers (a client probing ordinals
/// continues at the next one). Sticky for the boot: a driver devmgr
/// restarts after its death is a new instance, served at the class's next
/// ordinal (services/devmgr/docs/responsibilities.md § Driver Restart).
pub const WITHDRAWN: u64 = 5;
/// The holder of the class SEND has `devmgr_labels::MAX_HOLDER_WATCHES` watches
/// of the class, or the class holds `devmgr_labels::MAX_CLASS_WATCHERS`, and
/// none of them is gone (`WATCH_CLASS`).
pub const WATCHERS_FULL: u64 = 6;
/// A well-formed request devmgr's policy refuses: an `ACPI_REGION_GRANT`
/// range, a `QUERY_ACPI_RESOURCES` resource, an `ACPI_PCI_CONFIG` write, an
/// `OSC_RESULT`, `PRT_TABLE` or `BRIDGE_WINDOWS` push that fails devmgr's
/// check, an `ACPI_HOTPLUG` event of a slot whose hotplug is not the
/// firmware's, a `SLEEP_STEP` on a machine devmgr could not bring back, or a
/// `DECLINE_RESTART` once `SET_DRIVERS_DIR` has arrived. The refusal is
/// logged, except of `DECLINE_RESTART`: devmgr logs nothing of a request on a
/// class SEND, since logd holds one.
pub const REFUSED: u64 = 7;
/// devmgr could not hold what the request would keep: its own `CSpace` is
/// short of its slot headroom and a top-up from memmgr was refused
/// (services/devmgr/docs/responsibilities.md § `CSpace` headroom), an
/// allocation failed, or devmgr holds as many of its kind as it keeps for one
/// client. Not a policy refusal, and permanent only at that last bound: the
/// caller may send the request again. Returned by `WATCH_CLASS`,
/// `ACPI_REGION_GRANT`, `OSC_RESULT`, `BRIDGE_WINDOWS`, `PRT_TABLE` and
/// `ACPI_HOTPLUG`.
pub const OUT_OF_RESOURCES: u64 = 8;
/// The driver a `QUERY_DEVICE_LOCATION` names serves a platform device,
/// one the firmware tables describe, which is no PCI function and so has no
/// PCI location.
pub const NO_LOCATION: u64 = 9;
/// The request would hold a registry worker while it waits, for devmgr's
/// control thread or for a job that can still change its answer, and the
/// caller, or all callers together, already have as many waiting as devmgr
/// admits (services/devmgr/docs/responsibilities.md § Registry Workers).
/// devmgr did not act on it: the caller sends it again after a pause, as
/// [`super::devmgr_busy::call`] does.
pub const BUSY: u64 = 10;
/// A step of the device phase (`SLEEP_STEP`, `WAKE_STEP`, `ABORT_STEP`) on
/// another badge than the one that opened the phase.
pub const NOT_OWNER: u64 = 11;
/// A step of the device phase that does not follow the last one, such as an
/// `ABORT_STEP` with no phase open. devmgr did nothing.
pub const OUT_OF_ORDER: u64 = 12;
/// A kept driver refused to suspend (`SLEEP_STEP`).
pub const DRIVER_REFUSED: u64 = 13;
/// A kept driver did not answer `SUSPEND` within its bound (`SLEEP_STEP`).
pub const DRIVER_MISSED: u64 = 14;
/// A PCI function's bus mastering reads back on after it was turned off
/// (`SLEEP_STEP`), or a driver withdrawn before the step still has copies of
/// its device's capabilities below the ones devmgr keeps, by which a holder could
/// turn it on again, past the time devmgr waits for their end
/// (services/devmgr/docs/responsibilities.md § Withdrawal).
pub const STILL_MASTER: u64 = 15;
/// The IOMMU did not come back, and the machine's interrupts need it
/// (`WAKE_STEP`). The devices stay without bus mastering, and no step
/// follows.
pub const NO_INTERRUPT_ROUTE: u64 = 16;
/// The driver of the root disk did not resume and is not started again, which
/// ends the system (`WAKE_STEP`, `ABORT_STEP`). No step follows: devmgr
/// resumes the other kept drivers itself.
pub const ROOT_DISK_LOST: u64 = 17;
/// A driver behind the slot an `ACPI_HOTPLUG` event names is still being
/// withdrawn. A device check recorded nothing. An eject request has run past the
/// time devmgr waits: it goes on, and one posted later is answered once it is
/// done.
pub const WITHDRAWING: u64 = 18;
