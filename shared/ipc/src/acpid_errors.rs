// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/acpid_errors.rs

//! Error replies from acpid.

/// The request was carried out and the platform still runs.
pub const SUCCESS: u64 = 0;
/// A [`super::acpid_labels::SLEEP`] or [`super::acpid_labels::QUERY_SLEEP`]
/// state acpid does not serve, or a [`super::acpid_labels::SLEEP`] or
/// [`super::acpid_labels::RESET`] end it does not know.
pub const INVALID_REQUEST: u64 = 2;
/// The platform has no register or object the request needs.
pub const NO_DEVICE: u64 = 4;
/// A [`super::acpid_labels::WAIT_EVENT`] was superseded by a later one
/// before an event arrived.
pub const SUPERSEDED: u64 = 5;
/// A [`super::acpid_labels::SLEEP_PREPARE`] refused since an event wants the
/// machine awake.
pub const EVENT_PENDING: u64 = 6;
/// A [`super::acpid_labels::SLEEP_PREPARE`] whose sources name the clock's
/// alarm, refused since the alarm wakes the machine through the fixed
/// hardware's RTC event, and acpid holds no such event.
pub const ALARM_NOT_ARMED: u64 = 7;
