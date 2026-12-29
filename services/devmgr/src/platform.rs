// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/devmgr/src/platform.rs

//! The platform enumerators: the device records of everything the firmware
//! describes other than a PCI function and an IOMMU
//! ([docs/driver-binding.md](../../../docs/driver-binding.md) § Device
//! Records).
//!
//! In record order: the boot framebuffer, the static `Device` objects of the
//! DSDT and every SSDT, the SPCR's console UART, and the devices of the
//! platform description table whose OEM table ID is the XSDT's. That table
//! is a boot module's when one matches; otherwise devmgr reads the tables
//! installed on the root filesystem once `SET_DRIVERS_DIR` hands it their
//! directory, each through procmgr's verified read ([`read_tables`]), and
//! appends the matching one's records then
//! ([docs/driver-binding.md](../../../docs/driver-binding.md) § Platform
//! Description Tables). Each enumerator knows its firmware standard and no
//! driver; the parsing is in the host-tested `devmgr-firmware` crate
//! (`aml`, `platform`, `records`).

use firmware::aml::{self, CrsResource};
use firmware::platform::{PlatformResource, PlatformTable, table_name};
use firmware::records::{Added, DeviceInfo, Identity, PlatformKey, PlatformRecords};
use firmware_tables::spcr::{SpcrBase, spcr};
use ipc::devmgr_labels::PLATFORM_TABLES_PATH;
use syscall_abi::PAGE_SIZE;

use crate::decls::IndexUnread;
use crate::{bind, caps, decls, tables};

/// How often devmgr reads the tables' directory when a reading found no table
/// of this machine and an error a later one can outlive ended the listing or
/// kept a table from being read: a device only a table describes has no driver
/// for the boot when the table is never read.
const TABLE_READINGS: u32 = 3;

/// The ACPI identifiers of the CMOS-compatible RTC, some of whose registers the
/// FADT names by CMOS RAM index (ACPI 6.x section 5.2.9).
const CMOS_RTC_IDS: [&[u8]; 3] = [b"PNP0B00", b"PNP0B01", b"PNP0B02"];

/// Enumerate the platform device records. `tables_found` are the platform
/// description tables among the boot modules; the one whose OEM table ID is
/// the XSDT's describes the devices the machine's tables do not, and whether
/// the machine grants devmgr native control of its PCI Express hotplug slots
/// (`pcie_native_hotplug`), which is returned beside the records: `None`
/// when no boot module's table matches, so the tables are read from the root
/// filesystem later ([`read_tables`]). Every record is logged.
pub fn enumerate(
    caps: &caps::DevmgrCaps,
    tables_found: &[PlatformTable],
) -> (PlatformRecords, Option<bool>)
{
    let mut records = PlatformRecords::new();
    boot_framebuffer(caps, &mut records);
    let acpi = tables::platform_tables(&caps.firmware);
    for &block in &acpi.definition_blocks
    {
        let read = tables::with_acpi_table(&caps.firmware, block, |bytes| {
            Some(aml::devices(bytes, |device| {
                add_namespace_device(device, &mut records);
            }))
        });
        if read.is_none()
        {
            std::os::seraph::log!(warn: "ACPI definition block at {:#x} not read", block);
        }
    }
    describe_cmos(caps, &mut records);
    if let Some(spcr) = acpi
        .spcr
        .and_then(|t| tables::with_acpi_table(&caps.firmware, t, spcr))
    {
        let identity = Identity {
            spcr: Some(spcr.interface),
            ..Identity::default()
        };
        let base = match spcr.base
        {
            // A 16550-compatible register block: one page of MMIO, eight
            // ports of I/O.
            SpcrBase::Mmio(base) => CrsResource::Mmio {
                base,
                size: PAGE_SIZE,
            },
            SpcrBase::IoPort(base) => CrsResource::IoPort { base, count: 8 },
        };
        let interrupt = spcr.interrupt.map(|i| CrsResource::Interrupt {
            line: i.line,
            mode: if i.isa { 0 } else { syscall::IRQ_MODE_LEVEL },
            shared: false,
            isa: i.isa,
            wake: false,
        });
        add(
            &mut records,
            identity,
            core::iter::once(base).chain(interrupt),
        );
    }
    let native_hotplug = acpi
        .oem_table_id
        .and_then(|id| tables_found.iter().find(|t| t.is_for(&id)))
        .map(|table| platform_table(table, &mut records));
    for (index, record) in records.records().iter().enumerate()
    {
        log_record(index, record);
    }
    (records, native_hotplug)
}

/// The boot framebuffer's record: its linear framebuffer's pages, keyed
/// `boot-framebuffer`, with its geometry as device info.
fn boot_framebuffer(caps: &caps::DevmgrCaps, records: &mut PlatformRecords)
{
    let Some(fb) = caps.fb_info
    else
    {
        return;
    };
    let info = boot_protocol::FramebufferInfo {
        physical_base: fb.physical_base,
        width: fb.width,
        height: fb.height,
        stride: fb.stride,
        pixel_format: match fb.pixel_format
        {
            0 => boot_protocol::PixelFormat::Rgbx8,
            _ => boot_protocol::PixelFormat::Bgrx8,
        },
    };
    let mut buf = [0u8; boot_protocol::FramebufferInfo::SIZE];
    let info = info.to_bytes(&mut buf).and_then(|()| {
        DeviceInfo::new(
            ipc::device_info_kind::FRAMEBUFFER,
            boot_protocol::FRAMEBUFFER_INFO_VERSION,
            &buf,
        )
    });
    // The pages covering [physical_base, physical_base + stride * height),
    // the range the bootloader seeded into the MMIO apertures.
    let base = fb.physical_base & !(PAGE_SIZE - 1);
    let end = fb
        .physical_base
        .saturating_add(u64::from(fb.stride).saturating_mul(u64::from(fb.height)))
        .div_ceil(PAGE_SIZE)
        .saturating_mul(PAGE_SIZE);
    let identity = Identity {
        boot_framebuffer: true,
        ..Identity::default()
    };
    let mmio = CrsResource::Mmio {
        base,
        size: end.saturating_sub(base),
    };
    if let (Added::New(i), Some(info)) = (add(records, identity, [mmio]), info)
        && let Some(record) = records.get_mut(i)
    {
        record.set_info(info);
    }
}

/// Add the namespace device `device` with the resources its `_CRS` gives.
fn add_namespace_device(device: &aml::AmlDevice<'_>, records: &mut PlatformRecords)
{
    let identity = Identity {
        hid: device.hid,
        cids: device.cids,
        ..Identity::default()
    };
    let mut resources = [None; firmware::records::MAX_RECORD_RESOURCES];
    let mut count = 0;
    if let Some(crs) = device.crs
    {
        aml::crs_resources(crs, |r| {
            if let Some(slot) = resources.get_mut(count)
            {
                *slot = Some(r);
                count = count.saturating_add(1);
            }
        });
    }
    add(records, identity, resources.into_iter().flatten());
}

/// Give every record that carries a CMOS RTC identifier what the FADT says of
/// the RTC: the indices of its alarm date and century registers as device info,
/// and a wake mark on its line when its alarm wakes the machine through the
/// fixed RTC event, which no `_CRS` says.
fn describe_cmos(caps: &caps::DevmgrCaps, records: &mut PlatformRecords)
{
    let Some((registers, wakes)) =
        tables::locate_table_by_sig(&caps.firmware, *b"FACP").and_then(|fadt| {
            tables::with_acpi_table(&caps.firmware, fadt, |table| {
                Some((
                    firmware_tables::fadt::fadt_rtc_registers(table),
                    firmware_tables::fadt::fadt_rtc_wakes(table),
                ))
            })
        })
    else
    {
        return;
    };
    let info = registers.and_then(|indices| {
        DeviceInfo::new(
            ipc::device_info_kind::RTC_REGISTERS,
            ipc::device_info_kind::RTC_REGISTERS_VERSION,
            &indices,
        )
    });
    for i in 0..records.records().len()
    {
        let Some(existing) = records.records().get(i)
        else
        {
            break;
        };
        let identity = existing.identity();
        let cmos = identity
            .hid
            .iter()
            .chain(identity.cids.iter().flatten())
            .any(|id| CMOS_RTC_IDS.contains(&id.as_bytes()));
        if cmos && let Some(record) = records.get_mut(i)
        {
            if let Some(info) = info
            {
                record.set_info(info);
            }
            if wakes
            {
                record.mark_wake();
            }
        }
    }
}

/// Read the platform description tables installed in the directory
/// `dir_cap` names (`PLATFORM_TABLES_PATH`, the `LOOKUP | READ | READDIR`
/// cap `SET_DRIVERS_DIR` carried; 0 when it carried none), take the first
/// whose OEM table ID is the XSDT's, append its devices to `records`, each
/// logged, and return whether it grants native PCI Express hotplug control.
/// Each table is read through procmgr's verified read
/// (`std::os::seraph::read_verified`) under its install path,
/// `PLATFORM_TABLES_PATH/<entry>`, and only the body procmgr returns is
/// parsed (docs/signing.md § Verifier Discipline). The directory is read again,
/// at most [`TABLE_READINGS`] times in all, when it may hold a table a later
/// reading finds. A table procmgr refuses,
/// or whose body is not a table, is logged and passed over. With no matching
/// table no device is added, logged once, and nothing is granted. `dir_cap`
/// is deleted.
pub fn read_tables(
    firmware: &caps::Firmware,
    dir_cap: u64,
    records: &mut bind::Records,
    ipc_buf: *mut u64,
) -> bool
{
    let oem_table_id = tables::platform_tables(firmware).oem_table_id;
    let mut found: Option<PlatformTable> = None;
    if let (Some(id), true) = (oem_table_id, dir_cap != 0)
    {
        for _ in 0..TABLE_READINGS
        {
            let mut unread = false;
            let listed = decls::list_dir(dir_cap, ipc_buf, |entry| {
                if found.is_none()
                {
                    match read_table(dir_cap, entry, &id, ipc_buf)
                    {
                        Ok(table) => found = table,
                        Err(IndexUnread::Transient) => unread = true,
                        Err(IndexUnread::Final) =>
                        {}
                    }
                }
            });
            if let Err(e) = listed
            {
                std::os::seraph::log!(warn: "{PLATFORM_TABLES_PATH}: listing ended, err={e:?}");
                unread |= decls::walk_unread(e) == IndexUnread::Transient;
            }
            if found.is_some() || !unread
            {
                break;
            }
        }
    }
    if dir_cap != 0
    {
        let _ = syscall::cap_delete(dir_cap);
    }
    let Some(table) = found
    else
    {
        std::os::seraph::log!(
            warn: "no platform description table"
        );
        return false;
    };
    let appended = records.append_platform(table.devices().len(), |platform| {
        let first = platform.records().len();
        let grant = platform_table(&table, platform);
        for (index, record) in platform.records().iter().enumerate().skip(first)
        {
            log_record(index, record);
        }
        grant
    });
    appended.unwrap_or_else(|| {
        std::os::seraph::log!(warn: "platform table records not added: no memory");
        false
    })
}

/// The platform description table at `entry` of the tables' directory
/// `dir_cap`, read through procmgr's verified read under its install path,
/// when it parses and its OEM table ID is `oem_table_id`; `None` when it is
/// another machine's, or the entry is the directory's own `.` or its parent's
/// `..`, which are no tables.
///
/// # Errors
/// Logged: [`IndexUnread::Transient`] when the entry was not opened or read
/// with an error a later read can outlive, [`IndexUnread::Final`] when it was
/// refused otherwise or is no table.
fn read_table(
    dir_cap: u64,
    entry: &[u8],
    oem_table_id: &[u8; 8],
    ipc_buf: *mut u64,
) -> Result<Option<PlatformTable>, IndexUnread>
{
    let entry = match table_name(entry)
    {
        Ok(Some(name)) => name,
        Ok(None) => return Ok(None),
        Err(e) =>
        {
            std::os::seraph::log!(warn: "platform table: entry name refused, err={e:?}");
            return Err(IndexUnread::Final);
        }
    };
    let path = format!("{PLATFORM_TABLES_PATH}/{entry}");
    let requested_rights = u64::from(namespace_protocol::rights::READ);
    // SAFETY: `ipc_buf` is devmgr's registered IPC buffer.
    let walked = unsafe {
        ns_client::walk_to_file(
            dir_cap,
            entry.as_bytes(),
            requested_rights,
            ipc::fs_labels::FS_ANSWER_TIMEOUT_MS,
            ipc_buf,
        )
    };
    let walked = walked.map_err(|e| {
        std::os::seraph::log!(warn: "platform table {}: not opened, err={e:?}", path);
        decls::walk_unread(e)
    })?;
    let data = match std::os::seraph::read_verified(
        walked.file_cap,
        walked.size,
        &path,
        std::os::seraph::VerifiedRole::Data,
    )
    {
        Ok(data) => data,
        Err(e) =>
        {
            std::os::seraph::log!(
                warn: "platform table {}: verified read refused, err={:?}",
                path,
                e.kind()
            );
            return Err(
                if decls::read_retryable(e.kind())
                {
                    IndexUnread::Transient
                }
                else
                {
                    IndexUnread::Final
                },
            );
        }
    };
    match firmware::platform::parse_body(data.bytes())
    {
        Ok(table) if table.is_for(oem_table_id) =>
        {
            std::os::seraph::log!("platform table {}: read for this machine", path);
            Ok(Some(table))
        }
        Ok(_) => Ok(None),
        Err(e) =>
        {
            std::os::seraph::log!(warn: "platform table {}: rejected, err={:?}", path, e);
            Err(IndexUnread::Final)
        }
    }
}

/// Add the devices of the platform description table `table` to `records`,
/// and return whether it grants native PCI Express hotplug control.
fn platform_table(table: &PlatformTable, records: &mut PlatformRecords) -> bool
{
    for device in table.devices()
    {
        let Some(key) = PlatformKey::new(device.key())
        else
        {
            continue;
        };
        let identity = Identity {
            platform: Some(key),
            ..Identity::default()
        };
        let resources = device.resources().map(|r| match r
        {
            PlatformResource::Mmio { base, size } => CrsResource::Mmio { base, size },
            PlatformResource::IoPort { base, count } => CrsResource::IoPort { base, count },
            PlatformResource::Wired { line, mode, wake } => CrsResource::Interrupt {
                line,
                mode,
                shared: false,
                isa: false,
                wake,
            },
        });
        add(records, identity, resources);
    }
    table.pcie_native_hotplug()
}

/// Add a device to `records` ([`PlatformRecords::add`]), logging one the
/// full set drops; a device with no base or no key is no record to log.
fn add(
    records: &mut PlatformRecords,
    identity: Identity,
    resources: impl IntoIterator<Item = CrsResource>,
) -> Added
{
    let added = records.add(identity, resources);
    if added == Added::Full
    {
        std::os::seraph::log!(
            warn: "platform device not recorded: record set full at {} records",
            firmware::records::MAX_PLATFORM_RECORDS
        );
    }
    added
}

/// Log record `index`: its first key and its resources.
fn log_record(index: usize, record: &firmware::records::PlatformRecord)
{
    let key = record.with_keys(|k| {
        let mut name = [0u8; 32];
        let src: &[u8] = k
            .acpi_hid
            .or(k.platform)
            .or_else(|| k.acpi_cids.first().copied())
            .unwrap_or(
                if k.boot_framebuffer
                {
                    b"boot-framebuffer"
                }
                else
                {
                    b"spcr"
                },
            );
        let n = src.len().min(name.len());
        if let (Some(out), Some(bytes)) = (name.get_mut(..n), src.get(..n))
        {
            out.copy_from_slice(bytes);
        }
        (name, n)
    });
    let name = key
        .0
        .get(..key.1)
        .and_then(|bytes| core::str::from_utf8(bytes).ok())
        .unwrap_or("?");
    std::os::seraph::log!(debug: "platform record {}: {}", index, name);
    for r in record.resources()
    {
        match r
        {
            CrsResource::Mmio { base, size } =>
            {
                std::os::seraph::log!(
                    debug: "  mmio={:#x}..{:#x}",
                    base,
                    base.saturating_add(size)
                );
            }
            CrsResource::IoPort { base, count } =>
            {
                std::os::seraph::log!(debug: "  io={:#x}..{:#x}", base, base.saturating_add(count));
            }
            CrsResource::Interrupt {
                line,
                mode,
                isa,
                wake,
                ..
            } =>
            {
                std::os::seraph::log!(
                    debug: "  irq={} mode={:#x} isa={} wake={}",
                    line,
                    mode,
                    isa,
                    wake
                );
            }
        }
    }
}
