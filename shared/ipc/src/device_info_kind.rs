// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/device_info_kind.rs

//! Device-info kind discriminants for [`devmgr_labels::QUERY_DEVICE_INFO`](crate::devmgr_labels::QUERY_DEVICE_INFO)
//! replies. Each driver class owns a fixed value; devmgr stores payload
//! bytes against this discriminant in its `DeviceCatalog` and replies
//! with the discriminant as `word[0]` so callers can verify the type
//! before deserialising.

/// `VirtIO` PCI device startup info
/// (`virtio_core::VirtioPciStartupInfo`).
pub const VIRTIO_PCI: u32 = 1;
/// Linear framebuffer geometry (`boot_protocol::FramebufferInfo`).
pub const FRAMEBUFFER: u32 = 2;
/// The CMOS RAM indices of a CMOS RTC's registers that only the FADT names: a
/// three-byte payload, its `DAY_ALRM`, `MON_ALRM` and `CENTURY` fields, each 0
/// for none. Absent when the FADT names none of them.
pub const RTC_REGISTERS: u32 = 3;
/// Schema version of the [`RTC_REGISTERS`] payload.
pub const RTC_REGISTERS_VERSION: u32 = 2;
