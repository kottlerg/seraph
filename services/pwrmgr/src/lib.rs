// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/pwrmgr/src/lib.rs

//! Host-testable parts of pwrmgr. Of its power-off on the death of a core
//! service (docs/supervision.md § Core Set and System Death): the allocation
//! guard the power-off runs under ([`guard`]), the reading of the core-death
//! queue's entries ([`core_death`]), and the reading of the register the
//! x86-64 power-off writes ([`power_off`]). And the event thread's watch for
//! the power button ([`events`]), and the order of a system sleep with what
//! the button means during one ([`suspend`]).
//!
//! The binary (`main.rs`) installs the guard as its global allocator and
//! drains the queue svcmgr serves it into a [`core_death::Deaths`].

#![cfg_attr(not(test), no_std)]

pub mod core_death;
pub mod events;
pub mod guard;
pub mod power_off;
pub mod suspend;
