// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/pwrmgr_errors.rs

//! Error replies from pwrmgr.

/// Request handled (never observed for SHUTDOWN / REBOOT, whose
/// success path does not return).
pub const SUCCESS: u64 = 0;
/// An authorised SHUTDOWN / REBOOT could not be carried out: pwrmgr has
/// no platform actuator (its startup acquisition from devmgr failed), or
/// the platform call returned without powering off or resetting
/// (`services/pwrmgr/README.md`).
pub const INVALID_REQUEST: u64 = 2;
