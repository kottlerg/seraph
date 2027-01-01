// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/pwrmgr_errors.rs

//! Error replies from pwrmgr.

/// Request handled: for SUSPEND, the machine slept and woke, and its devices
/// are back (never observed for SHUTDOWN / REBOOT, whose success path does
/// not return).
pub const SUCCESS: u64 = 0;
/// An authorised SHUTDOWN / REBOOT could not be carried out: pwrmgr has
/// no platform actuator (its startup acquisition from devmgr failed), or
/// the platform call returned without powering off or resetting
/// (`services/pwrmgr/README.md`).
pub const INVALID_REQUEST: u64 = 2;
/// Another SUSPEND is under way, the machine shuts down, or acpid has not yet
/// answered pwrmgr since its start.
pub const BUSY: u64 = 3;
/// A SUSPEND nothing would have ended: with a delay, no real-time clock's
/// alarm was set, or without one, no button and no device event was armed.
pub const NO_WAKE_SOURCE: u64 = 4;
/// Something wanted the machine awake before a SUSPEND put it to sleep: a
/// press of the power button, another event, or a SHUTDOWN or REBOOT.
pub const INTERRUPTED: u64 = 5;
/// A driver or devmgr did not take a step of a SUSPEND before the sleep.
pub const DEVICES_REFUSED: u64 = 6;
/// The platform offers no sleep, or pwrmgr holds no authority over it.
pub const NOT_SUPPORTED: u64 = 7;
/// A SUSPEND ended in no other way: acpid did not answer or could not
/// prepare the sleep, or the root disk's driver did not come back after
/// the wake, upon which the system shuts down.
pub const FAILED: u64 = 8;
