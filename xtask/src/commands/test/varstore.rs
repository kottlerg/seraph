// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/commands/test/varstore.rs

//! Variable-store isolation test (#2125). riscv64 only.
//!
//! Shows, in the launch's variable-store file, whether the running system can
//! change and delete a firmware variable written with the boot-chain lock's
//! attributes (docs/testing.md § Variable-store isolation). The ktest case
//! `integration::varstore_isolation` makes the attempt from inside the
//! guest, through the store's flash; this case seeds the variable before the
//! boot and reads the store file after it, so the result is the store's state
//! and not only what the guest read back. Two boots on one store:
//!
//! 1. **Attack**: the store is seeded with `SecurityFloor` at the build's
//!    floor `F` under the lock's attributes, and parsed: one valid record, at
//!    offset `O`, holding `F`. The boot must read that floor (the bootloader's
//!    line `machine F, trust store F`, after which it writes none), print the
//!    line that the lock is not in force, and run the ktest case to its pass
//!    line, which names the record's offset (it must be `O`) and the offset
//!    `R` it restored the record at. QEMU is then stopped and the store file
//!    parsed again: the record at `O` must hold 0 and be deleted
//!    (`VAR_DELETED`), and the one valid `SecurityFloor` must be the record
//!    at `R`, holding `F`.
//! 2. **Reuse**: the same store booted again: the bootloader must read the
//!    restored floor `F` (`machine F, trust store F`), so the ktest case leaves
//!    a store that a later boot reads as the one it found.
//!
//! A pure runner: requires a populated riscv64 sysroot with the ktest bundle
//! composed (`cargo xtask mkdisk --harness ktest`), and `virt-fw-vars` to
//! seed the store.

use std::ffi::OsStr;
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use objsig::TrustStore;

use crate::error::{Context as _, Result, bail, ensure, err};

use crate::commands::test::cases::CaseArgs;
use crate::context::Context;
use crate::guest::Guest;
use crate::qemu::{
    Firmware, GdbMode, InterruptRemapping, Iommu, QemuDisplay, QemuLaunchSpec, SecondDisk,
    build_qemu_argv, validate_sysroot_for_launch,
};
use crate::signing::Signer;
use crate::signing::store::hex;
use crate::util::{require_tool, step};

/// Budget for the attack boot to reach the ktest case's verdict: the case runs
/// in the middle of ktest's integration suite.
const ATTACK_TIMEOUT: Duration = Duration::from_mins(5);

/// Budget for the reuse boot to reach the bootloader's floor line, which it
/// prints before the kernel starts.
const REUSE_TIMEOUT: Duration = Duration::from_mins(2);

/// The ktest case's verdict lines.
const CASE_PASS: &str = "PASS integration::varstore_isolation";
const CASE_FAIL: &str = "FAIL integration::varstore_isolation";

/// The ktest case's line naming the record it found, followed by its offset.
const FOUND_MARKER: &str = "SecurityFloor record at store offset ";

/// The ktest case's line naming where it restored the record, followed by its
/// offset.
const RESTORED_MARKER: &str = "at store offset ";

/// The ktest case's restore line, which [`RESTORED_MARKER`] ends.
const RESTORE_LINE: &str = "riscv64::varstore_isolation: restore (floor ";

/// The bootloader's line that the lock is not in force on riscv64
/// (`core/boot/src/arch/riscv64/mod.rs`).
const NOT_IN_FORCE: &str = "boot: lock: not in force on riscv64: the running system can rewrite \
                            the firmware variable store";

/// The prefix of the bootloader's line of the floors it read
/// (`core/boot/src/rollback.rs`).
const FLOOR_LINE: &str = "boot: security floor: machine ";

/// `NON_VOLATILE | BOOTSERVICE_ACCESS`: the floor's attributes and the
/// lock's (`FLOOR_ATTRIBUTES` in `core/boot/src/rollback.rs`).
const FLOOR_ATTRIBUTES: u32 = 3;

/// The floor variable's name.
const FLOOR_NAME: &str = "SecurityFloor";

/// Offset of the firmware volume's `_FVH` signature, and of its
/// `HeaderLength` (a `u16`), in the volume header.
const FV_SIGNATURE_OFFSET: usize = 0x28;
const FV_HEADER_LENGTH_OFFSET: usize = 0x30;

/// `gEfiAuthenticatedVariableGuid`, the variable-store header's signature, in
/// its byte order.
const AUTHENTICATED_STORE_GUID: [u8; 16] = [
    0x78, 0x2c, 0xf3, 0xaa, 0x7b, 0x94, 0x9a, 0x43, 0xa1, 0x80, 0x2e, 0x14, 0x4e, 0xc3, 0x77, 0x92,
];

/// The variable-store header's length, and the offsets of its `Size`, its
/// `Format` and its `State`; the `Format` and `State` of a formatted,
/// healthy store.
const STORE_HEADER_BYTES: usize = 28;
const STORE_SIZE_OFFSET: usize = 16;
const STORE_FORMAT_OFFSET: usize = 20;
const STORE_FORMATTED: u8 = 0x5A;
const STORE_HEALTHY: u8 = 0xFE;

/// An authenticated-variable record header's length, and the offsets of its
/// `State`, `Attributes`, `NameSize`, `DataSize` and `VendorGuid`.
const RECORD_HEADER_BYTES: usize = 60;
const RECORD_STATE_OFFSET: usize = 2;
const RECORD_ATTRIBUTES_OFFSET: usize = 4;
const RECORD_NAME_SIZE_OFFSET: usize = 36;
const RECORD_DATA_SIZE_OFFSET: usize = 40;
const RECORD_GUID_OFFSET: usize = 44;

/// A record's `StartId`.
const RECORD_START_ID: u16 = 0x55AA;

/// A record's `State` once written and not deleted, and once deleted.
const VAR_ADDED: u8 = 0x3F;
const VAR_DELETED: u8 = 0x3D;

/// One variable record of an EDK2 authenticated variable store.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Record
{
    /// The record's byte offset in the store file.
    offset: usize,
    state: u8,
    attributes: u32,
    guid: [u8; 16],
    name: String,
    data: Vec<u8>,
}

impl Record
{
    /// Whether the record is the Seraph vendor's `SecurityFloor`.
    fn is_floor(&self, vendor: &[u8; 16]) -> bool
    {
        self.guid == *vendor && self.name == FLOOR_NAME
    }

    /// The record's data as a floor, when it is four bytes.
    fn floor(&self) -> Option<u32>
    {
        Some(u32::from_le_bytes(self.data.as_slice().try_into().ok()?))
    }
}

/// The little-endian `u16` at `at` of `bytes`.
fn u16_at(bytes: &[u8], at: usize) -> Option<u16>
{
    Some(u16::from_le_bytes(
        bytes.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

/// The little-endian `u32` at `at` of `bytes`.
fn u32_at(bytes: &[u8], at: usize) -> Option<u32>
{
    Some(u32::from_le_bytes(
        bytes.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

/// `n` rounded up to the records' four-byte alignment.
fn align4(n: usize) -> Option<usize>
{
    Some(n.checked_add(3)? & !3)
}

/// Every record of the EDK2 authenticated variable store in the store file
/// `fd`, in store order, deleted ones included. The records start on a
/// four-byte boundary after the store header; the data follows the name
/// unpadded, and the next record starts at the next four-byte boundary past
/// the data; a word that does not start with `StartId` ends the records.
fn records(fd: &[u8]) -> Result<Vec<Record>>
{
    let short = || err!("the variable store is shorter than its headers say");
    let add = |a: usize, b: usize| a.checked_add(b).ok_or_else(short);
    ensure!(
        fd.get(FV_SIGNATURE_OFFSET..FV_SIGNATURE_OFFSET + 4) == Some(b"_FVH".as_slice()),
        "no firmware volume at the start of the variable store"
    );
    let store = usize::from(u16_at(fd, FV_HEADER_LENGTH_OFFSET).ok_or_else(short)?);
    let header = fd
        .get(store..add(store, STORE_HEADER_BYTES)?)
        .ok_or_else(short)?;
    ensure!(
        header.get(..16) == Some(AUTHENTICATED_STORE_GUID.as_slice())
            && header.get(STORE_FORMAT_OFFSET) == Some(&STORE_FORMATTED)
            && header.get(STORE_FORMAT_OFFSET + 1) == Some(&STORE_HEALTHY),
        "no healthy authenticated variable store behind the firmware volume header"
    );
    let size = usize::try_from(u32_at(header, STORE_SIZE_OFFSET).ok_or_else(short)?)?;
    let end = add(store, size)?;
    ensure!(end <= fd.len(), "the variable store runs past the file");

    let mut out = Vec::new();
    let mut at = align4(add(store, STORE_HEADER_BYTES)?).ok_or_else(short)?;
    while add(at, RECORD_HEADER_BYTES)? <= end
    {
        if u16_at(fd, at) != Some(RECORD_START_ID)
        {
            break;
        }
        let field = |offset: usize| u32_at(fd, add(at, offset)?).ok_or_else(short);
        let name_size = usize::try_from(field(RECORD_NAME_SIZE_OFFSET)?)?;
        let data_size = usize::try_from(field(RECORD_DATA_SIZE_OFFSET)?)?;
        let name_at = add(at, RECORD_HEADER_BYTES)?;
        let data_at = add(name_at, name_size)?;
        let next = add(data_at, data_size)?;
        ensure!(next <= end, "the record at {at:#x} runs past the store");
        let (units, _) = fd.get(name_at..data_at).ok_or_else(short)?.as_chunks::<2>();
        let name: Vec<u16> = units
            .iter()
            .map(|&unit| u16::from_le_bytes(unit))
            .take_while(|&unit| unit != 0)
            .collect();
        out.push(Record {
            offset: at,
            state: *fd.get(add(at, RECORD_STATE_OFFSET)?).ok_or_else(short)?,
            attributes: field(RECORD_ATTRIBUTES_OFFSET)?,
            guid: fd
                .get(add(at, RECORD_GUID_OFFSET)?..name_at)
                .ok_or_else(short)?
                .try_into()?,
            name: String::from_utf16_lossy(&name),
            data: fd.get(data_at..next).ok_or_else(short)?.to_vec(),
        });
        at = align4(next).ok_or_else(short)?;
    }
    Ok(out)
}

/// The one valid `SecurityFloor` record of the vendor `vendor` in `records`,
/// which must carry the floor's attributes.
fn valid_floor<'a>(records: &'a [Record], vendor: &[u8; 16]) -> Result<&'a Record>
{
    let mut valid = records
        .iter()
        .filter(|r| r.is_floor(vendor) && r.state == VAR_ADDED);
    let record = valid
        .next()
        .context("the store holds no valid SecurityFloor record")?;
    ensure!(
        valid.next().is_none(),
        "the store holds more than one valid SecurityFloor record"
    );
    ensure!(
        record.attributes == FLOOR_ATTRIBUTES,
        "SecurityFloor carries the attributes {:#x}, not the lock's {FLOOR_ATTRIBUTES:#x}",
        record.attributes
    );
    Ok(record)
}

/// A GUID's text form (`aabbccdd-eeff-...`) in the byte order a variable
/// record holds: the first three fields little-endian, the rest as written.
fn guid_bytes(text: &str) -> Result<[u8; 16]>
{
    let fields: Vec<&str> = text.split('-').collect();
    let [time_low, time_mid, time_high, clock, node] = fields.as_slice()
    else
    {
        bail!("{text} is not a GUID");
    };
    let parse = |field: &str| -> Result<Vec<u8>> {
        let (pairs, rest) = field.as_bytes().as_chunks::<2>();
        ensure!(rest.is_empty(), "{text} is not a GUID");
        pairs
            .iter()
            .map(|pair| {
                let digits = std::str::from_utf8(pair)?;
                u8::from_str_radix(digits, 16).with_context(|| format!("{text} is not a GUID"))
            })
            .collect()
    };
    let mut bytes = Vec::with_capacity(16);
    for (field, little_endian) in [
        (time_low, true),
        (time_mid, true),
        (time_high, true),
        (clock, false),
        (node, false),
    ]
    {
        let mut field = parse(field)?;
        if little_endian
        {
            field.reverse();
        }
        bytes.extend(field);
    }
    bytes.try_into().map_err(|_| err!("{text} is not a GUID"))
}

/// The hex offset that follows `marker` on the first line of `lines` that
/// holds both `line` and `marker`.
fn logged_offset(lines: &[String], line: &str, marker: &str) -> Result<usize>
{
    let text = lines
        .iter()
        .find(|l| l.contains(line))
        .and_then(|l| l.rsplit_once(marker))
        .map(|(_, rest)| rest)
        .with_context(|| format!("the boot logs no line {line:?}"))?;
    let digits = text
        .strip_prefix("0x")
        .map(|d| {
            d.split(|c: char| !c.is_ascii_hexdigit())
                .next()
                .unwrap_or("")
        })
        .with_context(|| format!("no hex offset after {marker:?}"))?;
    usize::from_str_radix(digits, 16).with_context(|| format!("the offset {digits:?}"))
}

/// Require a line of `lines` to hold `text`.
fn require_line(lines: &[String], text: &str, boot: &str) -> Result<()>
{
    ensure!(
        lines.iter().any(|l| l.contains(text)),
        "the {boot} boot logs no line {text:?}"
    );
    Ok(())
}

/// Launch QEMU on the current images with the variable store `vars` and the
/// second disk `data_image` when the layout has one.
fn launch(
    qemu_binary: &Path,
    ctx: &Context,
    args: &CaseArgs,
    firmware_code: &Path,
    vars: &Path,
    data_image: Option<&Path>,
) -> Result<Guest>
{
    let disk_path = ctx.disk_image();
    let spec = QemuLaunchSpec {
        arch: args.arch,
        disk_path: &disk_path,
        disk_block_size: crate::disk::logical_block_size(&disk_path)?,
        second_disk: data_image.map(SecondDisk::of_image).transpose()?,
        firmware_code_path: firmware_code,
        firmware_vars_path: vars,
        smm: false,
        cpus: args.cpus,
        threads_per_core: 1,
        numa_nodes: 1,
        mem_mib: args.mem,
        display: QemuDisplay::Headless,
        gdb: GdbMode::Off,
        qmp_socket: None,
        qmp_wait: false,
        vmgenid_guid: None,
        incoming: None,
        riscv_mmu: args.riscv_mmu,
        riscv_zkr: crate::qemu::RiscvZkr::On,
        idle_wait: crate::qemu::IdleWait::Off,
        x86_paging: args.x86_paging,
        x86_shadow_stack: crate::qemu::X86ShadowStack::Off,
        iommu: Iommu::Attached,
        interrupt_remapping: InterruptRemapping::for_sysroot(ctx),
        debug_port: None,
        test_devices: false,
        hotplug_port: None,
    };
    let child = Command::new(qemu_binary)
        .args(build_qemu_argv(&spec)?)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("spawning {}", qemu_binary.display()))?;
    Guest::from_child(child)
}

/// Write `SecurityFloor` at `floor` under the lock's attributes into the
/// store `vars`, staging its JSON beside the store for the edit.
fn seed_floor(vars: &Path, floor: u32) -> Result<()>
{
    let json = format!(
        "{{\"version\": 2, \"variables\": [{{\"name\": \"{FLOOR_NAME}\", \"guid\": \"{}\", \
         \"attr\": {FLOOR_ATTRIBUTES}, \"data\": \"{}\"}}]}}",
        crate::secure_boot::OWNER_GUID,
        hex(&floor.to_le_bytes())
    );
    let path = vars.with_extension("json");
    fs::write(&path, json).with_context(|| format!("writing {}", path.display()))?;
    let edited =
        crate::secure_boot::edit_store(vars, &[OsStr::new("--set-json"), path.as_os_str()])
            .context("seeding SecurityFloor");
    fs::remove_file(&path).with_context(|| format!("removing {}", path.display()))?;
    edited
}

/// The records of the store file `vars`.
fn read_records(vars: &Path) -> Result<Vec<Record>>
{
    let fd = fs::read(vars).with_context(|| format!("reading {}", vars.display()))?;
    records(&fd).with_context(|| format!("parsing the variable store {}", vars.display()))
}

pub fn run(ctx: &Context, args: &CaseArgs) -> Result<()>
{
    validate_sysroot_for_launch(ctx, args.arch)?;
    // Held until the case returns, after its last QEMU has exited.
    let _host = crate::host_lock::admit_boot(ctx, &args.host, args.cpus, 1)?;
    let qemu_binary = require_tool(args.arch.qemu_binary())?;
    require_tool("virt-fw-vars")?;
    let data_image = crate::disk::current_layout(ctx)?.second_image(ctx);
    let floor = TrustStore::parse(Signer::open(ctx, args.arch)?.store())
        .map_err(|e| err!("the build's trust store does not parse ({e:?})"))?
        .security_floor();
    let vendor = guid_bytes(crate::secure_boot::OWNER_GUID)?;
    let firmware = Firmware::prepare(ctx, args.arch)?;
    // Removed when the case returns, after both guests are shut down.
    let vars = firmware.launch_vars()?;
    seed_floor(vars.path(), floor)?;
    let before = read_records(vars.path())?;
    let seeded = valid_floor(&before, &vendor)?.clone();
    ensure!(
        seeded.floor() == Some(floor),
        "the seeded SecurityFloor holds {:?}, not {floor}",
        seeded.data
    );
    step(&format!(
        "varstore test: seeded SecurityFloor {floor} at store offset {:#x}",
        seeded.offset
    ));
    let read_line = format!("{FLOOR_LINE}{floor}, trust store {floor}");

    // ── Attack ───────────────────────────────────────────────────────────────
    step("varstore test: attack boot");
    let mut guest = launch(
        &qemu_binary,
        ctx,
        args,
        &firmware.code,
        vars.path(),
        data_image.as_deref(),
    )?;
    let lines = guest.collect_until_any(&[CASE_PASS, CASE_FAIL], ATTACK_TIMEOUT);
    guest.shutdown();
    let lines = lines.context("attack boot")?;
    require_line(&lines, &read_line, "attack")?;
    require_line(&lines, NOT_IN_FORCE, "attack")?;
    if lines.last().is_some_and(|l| l.contains(CASE_FAIL))
    {
        bail!(
            "the ktest case failed: the running system did not change, delete and restore the variable"
        );
    }
    let found = logged_offset(&lines, FOUND_MARKER, FOUND_MARKER)?;
    let restored = logged_offset(&lines, RESTORE_LINE, RESTORED_MARKER)?;
    ensure!(
        found == seeded.offset,
        "the ktest case attacked the record at {found:#x}, not the seeded one at {:#x}",
        seeded.offset
    );

    let after = read_records(vars.path())?;
    let attacked = after
        .iter()
        .find(|r| r.offset == seeded.offset)
        .context("the store has no record at the seeded offset after the boot")?;
    ensure!(
        attacked.is_floor(&vendor) && attacked.state == VAR_DELETED && attacked.floor() == Some(0),
        "the seeded record is not changed and deleted in the store file: state {:#x}, data {:?}",
        attacked.state,
        attacked.data
    );
    let valid = valid_floor(&after, &vendor)?;
    ensure!(
        valid.offset == restored && valid.floor() == Some(floor),
        "the valid SecurityFloor after the boot is at {:#x} holding {:?}, not the restored one \
         at {restored:#x} holding {floor}",
        valid.offset,
        valid.data
    );
    step(&format!(
        "varstore test: the store file holds the record at {found:#x} changed to 0 and deleted, \
         and the floor {floor} restored at {restored:#x}"
    ));

    // ── Reuse ────────────────────────────────────────────────────────────────
    step("varstore test: reuse boot");
    let mut guest = launch(
        &qemu_binary,
        ctx,
        args,
        &firmware.code,
        vars.path(),
        data_image.as_deref(),
    )?;
    let lines = guest.collect_until(FLOOR_LINE, REUSE_TIMEOUT);
    guest.shutdown();
    let lines = lines.context("reuse boot")?;
    require_line(&lines, &read_line, "reuse")?;

    step(
        "varstore test: PASS (the running system changed and deleted SecurityFloor in the \
         variable store, and a later boot read the restored floor)",
    );
    Ok(())
}

#[cfg(test)]
mod tests
{
    use super::*;

    const VENDOR: [u8; 16] = [
        0x64, 0x39, 0x3c, 0xa5, 0x31, 0x9d, 0x44, 0x4f, 0x84, 0x3a, 0x52, 0x6b, 0xaa, 0x12, 0x71,
        0xb8,
    ];

    /// A store file of `records` (state, name, attributes, data), laid out as
    /// the riscv64 EDK2 lays one out.
    fn store(records: &[(u8, &str, u32, &[u8])]) -> Vec<u8>
    {
        let mut fd = vec![0xFFu8; 0x4_0000];
        fd[0x28..0x2C].copy_from_slice(b"_FVH");
        fd[0x30..0x32].copy_from_slice(&0x48u16.to_le_bytes());
        fd[0x48..0x58].copy_from_slice(&AUTHENTICATED_STORE_GUID);
        fd[0x58..0x5C].copy_from_slice(&0x3_FFB8u32.to_le_bytes());
        fd[0x5C] = STORE_FORMATTED;
        fd[0x5D] = STORE_HEALTHY;
        let mut at = 0x64;
        for &(state, name, attributes, data) in records
        {
            let name: Vec<u8> = name
                .encode_utf16()
                .chain([0])
                .flat_map(u16::to_le_bytes)
                .collect();
            fd[at..at + 2].copy_from_slice(&RECORD_START_ID.to_le_bytes());
            fd[at + 2] = state;
            fd[at + 3] = 0;
            fd[at + 4..at + 8].copy_from_slice(&attributes.to_le_bytes());
            fd[at + 8..at + 36].fill(0);
            fd[at + 36..at + 40].copy_from_slice(&u32::try_from(name.len()).unwrap().to_le_bytes());
            fd[at + 40..at + 44].copy_from_slice(&u32::try_from(data.len()).unwrap().to_le_bytes());
            fd[at + 44..at + 60].copy_from_slice(&VENDOR);
            let name_at = at + 60;
            fd[name_at..name_at + name.len()].copy_from_slice(&name);
            let data_at = name_at + name.len();
            fd[data_at..data_at + data.len()].copy_from_slice(data);
            at = align4(data_at + data.len()).unwrap();
        }
        fd
    }

    // Defect caught: a parser that pads the name, as some UEFI stores do, and
    // so misses the data of the riscv64 EDK2's records and every record after
    // the first.
    #[test]
    fn walks_unpadded_records_to_the_valid_floor()
    {
        let fd = store(&[
            (VAR_ADDED, "SeraphPstore", 3, &[1, 2, 3]),
            (VAR_DELETED, FLOOR_NAME, 3, &0u32.to_le_bytes()),
            (VAR_ADDED, FLOOR_NAME, 3, &2u32.to_le_bytes()),
        ]);
        let records = records(&fd).unwrap();
        assert_eq!(records.len(), 3);
        assert_eq!(records[0].offset, 0x64);
        assert_eq!(records[1].offset, 0x64 + align4(60 + 26 + 3).unwrap());
        let floor = valid_floor(&records, &VENDOR).unwrap();
        assert_eq!(floor.offset, records[2].offset);
        assert_eq!(floor.floor(), Some(2));
    }

    // Defect caught: a check that passes on a store where the attack left two
    // valid floors, or none, or a floor under other attributes.
    #[test]
    fn the_valid_floor_is_one_record_under_the_lock_attributes()
    {
        let two = store(&[
            (VAR_ADDED, FLOOR_NAME, 3, &2u32.to_le_bytes()),
            (VAR_ADDED, FLOOR_NAME, 3, &2u32.to_le_bytes()),
        ]);
        valid_floor(&records(&two).unwrap(), &VENDOR).unwrap_err();
        let none = store(&[(VAR_DELETED, FLOOR_NAME, 3, &2u32.to_le_bytes())]);
        valid_floor(&records(&none).unwrap(), &VENDOR).unwrap_err();
        let runtime = store(&[(VAR_ADDED, FLOOR_NAME, 7, &2u32.to_le_bytes())]);
        valid_floor(&records(&runtime).unwrap(), &VENDOR).unwrap_err();
    }

    // Defect caught: a store file the parser reads as empty instead of
    // refusing, so the check compares nothing.
    #[test]
    fn a_file_without_a_healthy_store_is_refused()
    {
        let mut fd = store(&[]);
        fd[0x28] = 0;
        records(&fd).unwrap_err();
        let mut fd = store(&[]);
        fd[0x5D] = 0xFC;
        records(&fd).unwrap_err();
    }

    #[test]
    fn the_seraph_guid_is_in_record_byte_order()
    {
        assert_eq!(guid_bytes(crate::secure_boot::OWNER_GUID).unwrap(), VENDOR);
    }

    #[test]
    fn reads_the_offsets_the_ktest_case_logs()
    {
        let lines = [
            "[    0.411606] INFO   [ktest] riscv64::varstore_isolation: SecurityFloor record at \
             store offset 0x9a0, attributes 0x3, floor 2",
            "[    0.439015] INFO   [ktest] riscv64::varstore_isolation: restore (floor 2 at store \
             offset 0x9fc) reached the device 0x0",
        ]
        .map(String::from);
        assert_eq!(
            logged_offset(&lines, FOUND_MARKER, FOUND_MARKER).unwrap(),
            0x9a0
        );
        assert_eq!(
            logged_offset(&lines, RESTORE_LINE, RESTORED_MARKER).unwrap(),
            0x9fc
        );
    }
}
