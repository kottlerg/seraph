// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/commands/test/storage_roles.rs

//! Storage roles test: vfsd gives each storage role to the boot disk, the
//! disk at the PCI location the bootloader reported that carries the boot
//! ESP, or to the partition the signed storage statement names on the disk
//! it binds it to, and to no other disk (docs/storage.md § GPT Role-GUID
//! Discovery). Both arches.
//!
//! Six boots of the default boot set, each to the terminal's
//! [`READY_MARKER`], the start of the terminal's session, and swapd's taking
//! of the swap partition, or its line that it has none ([`NO_SWAP_MARKER`]),
//! read the block layer's lines, which name the location of each disk it holds
//! (services/blockd/README.md § Disks), and vfsd's: the boot
//! controller it was told of, the boot disk it found there, and, for each
//! role (the root, `/esp`, `/data/owners` and swap), the partition it took
//! and the location of its disk, or why it took none. Each location vfsd
//! gives a disk is one the block layer holds a disk at. Every boot also shows
//! the machine's state on the root partition: svcmgr walked crashd's
//! `/data/machine/crash` and logdisk's `/data/machine/log`, and logdisk
//! used its directory ([`machine_state`]), whether or not the data partition
//! was taken. A boot that took the data partition starts the terminal's
//! session of the console profile; one that did not starts the recovery
//! console in its place, which sessiond logs ([`console`];
//! docs/session-supervision.md § Session end, Loss of owners' storage).
//!
//! 1. **Split**: the images in the split-data layout, `disk-data.img` on the
//!    second slot. The statement the layout stages names `/data/owners` and
//!    swap on the disk at that slot's location: the root and `/esp` are on
//!    the boot disk, `/data/owners` and swap named on the second disk.
//! 2. **Moved**: the same images, `disk-data.img` at another slot
//!    (`SecondSlot::Moved`). The root and `/esp` are on the boot disk;
//!    `/data/owners` and swap are not taken, vfsd naming the disk it saw their
//!    partitions on, and swapd has no partition. `/data/owners` is then the
//!    empty directory vfsd seals it as (docs/storage.md § GPT Role-GUID
//!    Discovery), which svctest's unmount phase shows refusing a walk; the
//!    machine's state is on the root all the same, and the terminal's session
//!    is the recovery console.
//! 3. **Overlap**: the same images, and in place of `disk-data.img`, at the slot
//!    the statement names, a copy of it whose table, in both copies, ends the
//!    data partition in the first block of the swap partition
//!    ([`crate::disk::create_overlapping_data_image`]). The block layer refuses
//!    the table, logging the disk and the two partition numbers, so
//!    `/data/owners` and swap are not taken and the rest is as in the moved boot.
//! 4. **Foreign, higher priority**: the single image, and on the second slot a
//!    foreign disk ([`crate::disk::create_foreign_image`]) whose ESP, root,
//!    data and swap partitions carry priority `0xFFFF`, above `disk.img`'s.
//! 5. **Foreign, equal priority**: the same at `disk.img`'s priority, 0.
//! 6. **Copy**: the single image, and a copy of `disk.img` on the second
//!    slot, which carries the boot ESP too.
//!
//! In the last three, every role is on the boot disk, and the boot disk is
//! the disk at the boot controller: a role given to the second disk, or no
//! boot disk, fails the case.
//!
//! A pure runner: requires a populated sysroot from `cargo xtask build`. The
//! split boot repacks the images in the split-data layout when they are not
//! in it, and the images are repacked in the layout they had afterwards.

use std::collections::BTreeSet;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::error::{Context as _, Result, bail};

use crate::arch::Arch;
use crate::commands::test::cases::CaseArgs;
use crate::context::Context;
use crate::disk::{DataDisk, DataPlacement, DiskLayout};
use crate::guest::Guest;
use crate::qemu::{
    Firmware, GdbMode, InterruptRemapping, Iommu, QemuDisplay, QemuLaunchSpec, SecondDisk,
    SecondSlot, build_qemu_argv, validate_sysroot_for_launch,
};
use crate::util::{require_tool, step};

/// The terminal's line once the boot set is up.
const READY_MARKER: &str = "terminal: READY for injection";

/// sessiond's line once the terminal's session of the console profile
/// started. Kept in sync with `start_session` in
/// `services/sessiond/src/service.rs`.
const CONSOLE_STARTED: &str = "of profile console started";

/// sessiond's line once the terminal's session of the recovery console
/// started.
const RECOVERY_STARTED: &str = "of profile recovery started";

/// sessiond's line when it opened the recovery console in place of the
/// console profile. Kept in sync with `open` in
/// `services/sessiond/src/service.rs`.
const RECOVERY_OPENED: &str =
    "of profile recovery opened as the recovery console in place of console";

/// swapd's line once it took the swap partition and registered it.
const SWAP_MARKER: &str = "swap partition: ";

/// swapd's line when vfsd hands it no swap partition. Kept in sync with
/// `services/swapd/src/main.rs`.
const NO_SWAP_MARKER: &str = "] no swap partition";

/// The text of vfsd's line for a role whose named partition is not on the
/// disk the statement binds it to, after the role's name and up to that
/// disk. Kept in sync with `resolve_role` in `services/vfsd/src/main.rs`.
const ELSEWHERE_MARKER: &str = ": no partition named by the storage statement, bound=";

/// The text of vfsd's line for a role whose named partition no held disk
/// carries, after the role's name and up to the disk the statement binds it
/// to; the line then ends in [`NONE_FOUND`]. Kept in sync with `resolve_role`
/// in `services/vfsd/src/main.rs`.
const ABSENT_MARKER: &str = ": no partition named by the storage statement on ";

/// The end of the line [`ABSENT_MARKER`] starts.
const NONE_FOUND: &str = ", none found";

/// The text of the block layer's line for a disk both of whose GPT copies it
/// refuses, after the disk's name, for the overlap boot's table. Kept in sync with
/// `used_entries` in `services/blockd/src/read.rs` and `GptFault` in
/// `services/blockd/gpt/src/lib.rs`.
const OVERLAP_MARKER: &str = ": GPT parse failed: primary partitions 1 and 2 overlap; backup \
                              partitions 1 and 2 overlap";

/// The block layer's line naming the location of a disk it holds, up to the
/// disk's name. Kept in sync with `disk_location` in
/// `services/blockd/src/main.rs`.
const HELD_DISK_MARKER: &str = "[blockd] disk ";

/// vfsd's line naming the location the bootloader reported, its text from
/// `PCI ` on.
const CONTROLLER_MARKER: &str = "boot controller: ";

/// vfsd's line naming the boot disk and its location.
const BOOT_DISK_MARKER: &str = "boot disk found, ";

/// vfsd's line when it found no boot disk.
const NO_BOOT_DISK_MARKER: &str = "no boot disk: ";

/// svcmgr's line when the namespace walk of a launch fails, up to the path,
/// for a path under the machine's tree. Kept in sync with
/// `configure_namespace` in `services/svcmgr/src/definitions/launch.rs` and
/// `apply_namespace_policy` in `services/svcmgr/src/restart.rs`.
const MACHINE_WALK_FAILED: &str = "subtree walk \"/data/machine/";

/// logdisk's line when its directory cannot be used. Kept in sync with
/// `services/logdisk/src/main.rs`.
const LOG_DIR_UNUSABLE: &str = "log directory not usable";

/// Wall-clock budget of one boot, to every marker.
const TIMEOUT: Duration = Duration::from_mins(4);

/// The roles a boot resolves, as vfsd's lines name them.
const ROLES: [&str; 4] = ["root", "/esp", "/data/owners", "swap"];

/// Where a boot must find a role's partition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum On
{
    /// On the boot disk, by type and priority (the ESP: the one the
    /// firmware booted).
    BootDisk,
    /// On the second disk, named by the storage statement.
    Named,
    /// Taken by no partition: its named partition is on a disk outside the
    /// place the statement binds it to.
    Untaken,
    /// Taken by no partition: the block layer refused the table of the disk the
    /// statement binds it to, for two partitions that overlap.
    Refused,
}

impl On
{
    /// Whether a partition takes the role.
    fn is_taken(self) -> bool
    {
        match self
        {
            Self::BootDisk | Self::Named => true,
            Self::Untaken | Self::Refused => false,
        }
    }
}

/// One boot of the case.
struct Boot<'a>
{
    label: &'a str,
    /// The disk on the second slot.
    second: &'a Path,
    /// The second slot.
    slot: SecondSlot,
    /// Where each of [`ROLES`] must be found.
    roles: [On; 4],
}

pub fn run(ctx: &Context, args: &CaseArgs) -> Result<()>
{
    validate_sysroot_for_launch(ctx, args.arch)?;
    // Held until the case returns, after its last QEMU has exited.
    let _host = crate::host_lock::admit_boot(ctx, &args.host, args.cpus, 1)?;
    let qemu_binary = require_tool(args.arch.qemu_binary())?;
    // Read before any repack, so a failed repack cannot change the layout the
    // restore writes.
    let layout = crate::disk::current_layout(ctx)?;
    let firmware = Firmware::prepare(ctx, args.arch)?;
    let scratch = ctx.target_dir.join("xtask").join("storage-roles");
    std::fs::create_dir_all(&scratch).with_context(|| format!("creating {}", scratch.display()))?;

    let boot = |boot: &Boot<'_>| -> Result<()> {
        step(&format!("storage-roles test: {}", boot.label));
        // Removed when the boot returns, after the guest is shut down.
        let vars = firmware.launch_vars()?;
        let mut guest = launch(
            &qemu_binary,
            ctx,
            args,
            &firmware.code,
            vars.path(),
            boot.second,
            boot.slot,
        )?;
        let lines = collect(&mut guest);
        guest.shutdown();
        let lines = lines?;
        check(&lines, boot.roles)
            .and_then(|()| console(&lines, boot.roles))
            .with_context(|| boot.label.to_owned())
    };

    let split = DiskLayout {
        block_size: layout.block_size,
        data: DataPlacement::SecondImage(DataDisk::Slot),
    };
    let single = DiskLayout {
        block_size: layout.block_size,
        data: DataPlacement::MainImage,
    };
    let overlap = scratch.join("overlap.img");
    let foreign = scratch.join("foreign.img");
    let copy = scratch.join("disk-copy.img");
    let result = (|| -> Result<()> {
        crate::disk::create_disk_image(ctx, args.arch, split)
            .context("packing the split layout")?;
        boot(&Boot {
            label: "split: /data/owners and swap named on the second disk",
            second: &ctx.data_disk_image(),
            slot: SecondSlot::Named,
            roles: [On::BootDisk, On::BootDisk, On::Named, On::Named],
        })?;
        boot(&Boot {
            label: "moved: /data/owners and swap named on a disk at another slot",
            second: &ctx.data_disk_image(),
            slot: SecondSlot::Moved,
            roles: [On::BootDisk, On::BootDisk, On::Untaken, On::Untaken],
        })?;
        crate::disk::create_overlapping_data_image(
            &ctx.data_disk_image(),
            &overlap,
            layout.block_size,
        )?;
        boot(&Boot {
            label: "overlap: /data/owners and swap named on a disk where they share a block",
            second: &overlap,
            slot: SecondSlot::Named,
            roles: [On::BootDisk, On::BootDisk, On::Refused, On::Refused],
        })?;
        crate::disk::create_disk_image(ctx, args.arch, single)
            .context("packing the single image")?;
        for (label, priority) in [
            ("a foreign disk at priority 0xFFFF", 0xFFFF),
            ("a foreign disk at equal priority", 0),
        ]
        {
            crate::disk::create_foreign_image(&foreign, args.arch, layout.block_size, priority)?;
            boot(&Boot {
                label,
                second: &foreign,
                slot: SecondSlot::Named,
                roles: [On::BootDisk; 4],
            })?;
        }
        std::fs::copy(ctx.disk_image(), &copy)
            .with_context(|| format!("copying the boot disk to {}", copy.display()))?;
        boot(&Boot {
            label: "a copy of the boot disk",
            second: &copy,
            slot: SecondSlot::Named,
            roles: [On::BootDisk; 4],
        })
    })();
    let _ = std::fs::remove_dir_all(&scratch);
    // Restore before reporting the boots' result: a later case boots the
    // layout it found.
    crate::disk::create_disk_image(ctx, args.arch, layout).context("restoring the images")?;
    result?;
    step(
        "storage-roles test: PASS (roles on the boot disk or named; none on another disk or an overlapping table)",
    );
    Ok(())
}

/// Launch QEMU on the current `disk.img` with `second` at `slot`, and the
/// variable store `firmware_vars`.
fn launch(
    qemu_binary: &Path,
    ctx: &Context,
    args: &CaseArgs,
    firmware_code: &Path,
    firmware_vars: &Path,
    second: &Path,
    slot: SecondSlot,
) -> Result<Guest>
{
    let disk_path = ctx.disk_image();
    let spec = QemuLaunchSpec {
        arch: args.arch,
        disk_path: &disk_path,
        disk_block_size: crate::disk::logical_block_size(&disk_path)?,
        second_disk: Some(SecondDisk {
            slot,
            ..SecondDisk::of_image(second)?
        }),
        firmware_code_path: firmware_code,
        firmware_vars_path: firmware_vars,
        smm: false,
        cpus: args.cpus,
        threads_per_core: 1,
        numa_nodes: 1,
        mem_mib: args.mem,
        display: QemuDisplay::Headless,
        gdb: GdbMode::Off,
        qmp_socket: None,
        qmp_wait: false,
        vmgenid_guid: (args.arch == Arch::X86_64).then_some("auto"),
        incoming: None,
        riscv_mmu: args.riscv_mmu,
        riscv_zkr: crate::qemu::RiscvZkr::On,
        riscv_zicfiss: crate::qemu::RiscvZicfiss::On,
        idle_wait: crate::qemu::IdleWait::Off,
        x86_paging: args.x86_paging,
        x86_shadow_stack: crate::qemu::X86ShadowStack::Off,
        iommu: Iommu::Attached,
        interrupt_remapping: InterruptRemapping::for_sysroot(ctx),
        debug_port: None,
        test_devices: false,
        hotplug_port: None,
    };
    let qemu_args = build_qemu_argv(&spec)?;
    let child = Command::new(qemu_binary)
        .args(&qemu_args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("spawning {}", qemu_binary.display()))?;
    Guest::from_child(child)
}

/// The marker that stands for `marker` in [`collect`]'s wait, when
/// another line ends the same wait: [`NO_SWAP_MARKER`] for [`SWAP_MARKER`],
/// [`RECOVERY_STARTED`] for [`CONSOLE_STARTED`].
fn alternative(marker: &str) -> Option<&'static str>
{
    match marker
    {
        SWAP_MARKER => Some(NO_SWAP_MARKER),
        CONSOLE_STARTED => Some(RECOVERY_STARTED),
        _ => None,
    }
}

/// The boot's serial lines up to [`READY_MARKER`], [`CONSOLE_STARTED`] or
/// [`RECOVERY_STARTED`], and [`SWAP_MARKER`] or [`NO_SWAP_MARKER`], in any
/// order, within [`TIMEOUT`]; ended early by vfsd's [`NO_BOOT_DISK_MARKER`],
/// which halts the boot.
fn collect(guest: &mut Guest) -> Result<Vec<String>>
{
    let start = std::time::Instant::now();
    let mut lines = Vec::new();
    let mut pending = vec![READY_MARKER, CONSOLE_STARTED, SWAP_MARKER];
    while !pending.is_empty()
    {
        let mut awaited = pending.clone();
        awaited.push(NO_BOOT_DISK_MARKER);
        awaited.extend(pending.iter().filter_map(|marker| alternative(marker)));
        let read = guest.collect_until_any(&awaited, TIMEOUT.saturating_sub(start.elapsed()))?;
        let last = read.last().cloned().unwrap_or_default();
        lines.extend(read);
        if last.contains(NO_BOOT_DISK_MARKER)
        {
            break;
        }
        pending.retain(|marker| {
            !(last.contains(marker) || alternative(marker).is_some_and(|alt| last.contains(alt)))
        });
    }
    Ok(lines)
}

/// Check the terminal's session in a boot's `lines`: of the console profile,
/// and no recovery console, when `roles` take `/data/owners`; of the
/// recovery console, which sessiond logs it opened in place of the console
/// profile, and no session of the console profile, when they do not.
fn console(lines: &[String], roles: [On; 4]) -> Result<()>
{
    let holds = |marker: &str| lines.iter().any(|line| line.contains(marker));
    if roles.get(2).is_some_and(|on| !on.is_taken())
    {
        if !holds(RECOVERY_OPENED) || !holds(RECOVERY_STARTED)
        {
            bail!("without /data/owners the terminal's session is not the recovery console");
        }
        if holds(CONSOLE_STARTED)
        {
            bail!("a session of the console profile started without /data/owners");
        }
    }
    else if !holds(CONSOLE_STARTED) || holds(RECOVERY_OPENED)
    {
        bail!("with /data/owners the terminal's session is not of the console profile");
    }
    Ok(())
}

/// Check a boot's `lines`: the block layer holds the two disks of the boot, at
/// two locations, one of them the boot controller, and every disk vfsd names is at
/// one of them; vfsd found the boot disk at the boot controller,
/// and each of [`ROLES`] where `roles` says: on the boot disk, at its
/// location; named, by the statement and at another; untaken, its named
/// partition seen on a disk at another location than the one the statement
/// binds it to and not taken, and for swap, swapd given none; refused, its
/// disk's table refused for the overlap ([`refused`]); and the
/// machine's state on the root ([`machine_state`]).
fn check(lines: &[String], roles: [On; 4]) -> Result<()>
{
    machine_state(lines)?;
    if let Some(line) = lines.iter().find(|line| line.contains(NO_BOOT_DISK_MARKER))
    {
        bail!("vfsd found no boot disk: {line}");
    }
    let controller = after(lines, CONTROLLER_MARKER).context("vfsd logged no boot controller")?;
    if !controller.starts_with("PCI ")
    {
        bail!("the boot controller has no PCI location: {controller}");
    }
    let held = held_at(lines);
    if held.len() != 2 || !held.contains(controller)
    {
        bail!(
            "the block layer does not hold the boot disk, at {controller}, and another: {held:?}"
        );
    }
    let boot_disk = after(lines, BOOT_DISK_MARKER).context("vfsd logged no boot disk")?;
    let boot_at = location(boot_disk).context("the boot disk line names no location")?;
    if boot_at != controller
    {
        bail!("the boot disk is at {boot_at}, not at the boot controller, {controller}");
    }
    for (role, on) in ROLES.into_iter().zip(roles)
    {
        let marker = format!("{role}: partition ");
        if !on.is_taken()
        {
            if let Some(line) = after(lines, &marker)
            {
                bail!("{role} was taken where no partition may take it: {line}");
            }
            if on == On::Refused
            {
                refused(lines, role, controller)?;
            }
            else
            {
                untaken(lines, role, controller, &held)?;
            }
            no_swap(lines, role)?;
            continue;
        }
        let line = after(lines, &marker)
            .with_context(|| format!("vfsd logged no partition for {role}"))?;
        let at = location(line).with_context(|| format!("{role}: no location in {line}"))?;
        if !held.contains(at)
        {
            bail!("{role} is on a disk the block layer does not hold: {line}");
        }
        let named = line.starts_with("named by the storage statement");
        match on
        {
            On::BootDisk if named || at != controller =>
            {
                bail!("{role} is not on the boot disk ({controller}): {line}")
            }
            On::Named if !named || at == controller =>
            {
                bail!("{role} is not the statement's partition on the second disk: {line}")
            }
            On::BootDisk | On::Named | On::Untaken | On::Refused =>
            {}
        }
    }
    Ok(())
}

/// The locations at which the block layer's `lines` say it holds a disk.
fn held_at(lines: &[String]) -> BTreeSet<&str>
{
    lines
        .iter()
        .filter_map(|line| line.split_once(HELD_DISK_MARKER)?.1.split_once(": at "))
        .map(|(_, at)| at.trim_end())
        .filter(|at| at.starts_with("PCI "))
        .collect()
}

/// Check that `role` took no partition for the reason the moved boot
/// stages: vfsd's line places the named partition on a disk the block layer
/// holds (`held`) at another location than the one the statement binds it to,
/// where it holds none, neither being the boot controller's.
fn untaken(lines: &[String], role: &str, controller: &str, held: &BTreeSet<&str>) -> Result<()>
{
    let line = after(lines, &format!("{role}{ELSEWHERE_MARKER}"))
        .with_context(|| format!("vfsd logged no sighting of {role}'s named partition"))?;
    let (bound, seen) = line
        .split_once(" seen_disk=")
        .and_then(|(bound, rest)| Some((bound, rest.split_once(" seen_location=")?.1)))
        .with_context(|| format!("{role}: no bound disk and sighting in {line}"))?;
    if !bound.starts_with("PCI ")
        || held.contains(bound)
        || !held.contains(seen)
        || seen == controller
    {
        bail!(
            "{role}: the named partition is not seen off its disk, apart from the boot disk: {line}"
        );
    }
    Ok(())
}

/// Check that `role` took no partition for the reason the overlap boot
/// stages: vfsd's line finds the named partition on no disk, and the block layer
/// refused both tables of the disk it holds at the location the statement binds
/// it to, which is not the boot controller's, for the overlap
/// ([`OVERLAP_MARKER`]).
fn refused(lines: &[String], role: &str, controller: &str) -> Result<()>
{
    let line = after(lines, &format!("{role}{ABSENT_MARKER}"))
        .with_context(|| format!("vfsd logged no missing partition for {role}"))?;
    let bound = line
        .strip_suffix(NONE_FOUND)
        .with_context(|| format!("{role}: the named partition was found in {line}"))?;
    let (disk, _) = lines
        .iter()
        .find_map(|line| {
            line.split_once(HELD_DISK_MARKER)?
                .1
                .split_once(OVERLAP_MARKER)
        })
        .context("the block layer refused no disk for partitions that overlap")?;
    let at = after(lines, &format!("{HELD_DISK_MARKER}{disk}: at "))
        .with_context(|| format!("the block layer gave disk {disk} no location"))?;
    if !bound.starts_with("PCI ") || at != bound || at == controller
    {
        bail!("{role}: the disk refused is at {at}, and the statement binds it to {bound}");
    }
    Ok(())
}

/// Check, when `role` is swap, that swapd logged that it has no swap
/// partition.
fn no_swap(lines: &[String], role: &str) -> Result<()>
{
    if role == "swap" && !lines.iter().any(|line| line.contains(NO_SWAP_MARKER))
    {
        bail!("swapd did not log that it has no swap partition");
    }
    Ok(())
}

/// Check that a boot's `lines` show the machine's state on the root
/// partition: no namespace walk of svcmgr under `/data/machine` failed
/// ([`MACHINE_WALK_FAILED`]), so crashd and logdisk were launched on their
/// directories there, and logdisk could use its directory
/// ([`LOG_DIR_UNUSABLE`]).
fn machine_state(lines: &[String]) -> Result<()>
{
    if let Some(line) = lines
        .iter()
        .find(|line| line.contains(MACHINE_WALK_FAILED) || line.contains(LOG_DIR_UNUSABLE))
    {
        bail!("the machine's state is not on the root partition: {line}");
    }
    Ok(())
}

/// The text after `marker` on the first of `lines` that holds it.
fn after<'a>(lines: &'a [String], marker: &str) -> Option<&'a str>
{
    lines
        .iter()
        .find_map(|line| line.split_once(marker).map(|(_, rest)| rest.trim_end()))
}

/// The location a vfsd line ends in: the text after its last ` location=`.
fn location(line: &str) -> Option<&str>
{
    line.rsplit_once(" location=").map(|(_, at)| at)
}

#[cfg(test)]
mod tests
{
    use super::*;

    /// The location of the second disk on its named slot, and on the moved one.
    const SECOND: &str = "PCI 0000:00:12.0";
    const MOVED: &str = "PCI 0000:00:11.0";

    /// vfsd's lines `text`, after the block layer's of a boot whose second disk is
    /// at `second`.
    fn lines(second: &str, text: &[&str]) -> Vec<String>
    {
        let held = ["PCI 0000:00:10.0", second];
        (0..)
            .zip(held)
            .map(|(disk, at)| format!("[    0.4] INFO   [blockd] disk {disk}: at {at}"))
            .chain(text.iter().map(|line| format!("[vfsd] {line}")))
            .collect()
    }

    const CONTROLLER: &str = "boot controller: PCI 0000:00:10.0";
    const BOOT_DISK: &str = "boot disk found, disk=0 location=PCI 0000:00:10.0";
    const ROOT: &str =
        "root: partition on the boot disk, first_lba=133120 disk=0 location=PCI 0000:00:10.0";
    const ESP: &str =
        "/esp: partition on the boot disk, first_lba=2048 disk=0 location=PCI 0000:00:10.0";

    // Defect caught: a role given to the second disk, or a boot disk away
    // from the boot controller, read as a pass.
    #[test]
    fn a_role_on_another_disk_than_it_must_fails()
    {
        let on_boot = lines(
            SECOND,
            &[
                CONTROLLER,
                BOOT_DISK,
                ROOT,
                ESP,
                "/data/owners: partition on the boot disk, first_lba=264192 disk=0 location=PCI 0000:00:10.0",
                "swap: partition on the boot disk, first_lba=395264 disk=0 location=PCI 0000:00:10.0",
            ],
        );
        check(&on_boot, [On::BootDisk; 4]).unwrap();
        check(&on_boot, [On::BootDisk, On::BootDisk, On::Named, On::Named]).unwrap_err();

        let named = lines(
            SECOND,
            &[
                CONTROLLER,
                BOOT_DISK,
                ROOT,
                ESP,
                "/data/owners: partition named by the storage statement, first_lba=2048 disk=1 location=PCI 0000:00:12.0",
                "swap: partition named by the storage statement, first_lba=133120 disk=1 location=PCI 0000:00:12.0",
            ],
        );
        check(&named, [On::BootDisk, On::BootDisk, On::Named, On::Named]).unwrap();
        check(&named, [On::BootDisk; 4]).unwrap_err();

        let stray = lines(
            SECOND,
            &[
                CONTROLLER,
                BOOT_DISK,
                "root: partition on the boot disk, first_lba=133120 disk=1 location=PCI 0000:00:12.0",
                ESP,
                "/data/owners: partition on the boot disk, first_lba=264192 disk=0 location=PCI 0000:00:10.0",
                "swap: partition on the boot disk, first_lba=395264 disk=0 location=PCI 0000:00:10.0",
            ],
        );
        check(&stray, [On::BootDisk; 4]).unwrap_err();

        let elsewhere = lines(
            SECOND,
            &[
                CONTROLLER,
                "boot disk found, disk=1 location=PCI 0000:00:12.0",
                ROOT,
                ESP,
            ],
        );
        check(&elsewhere, [On::BootDisk; 4]).unwrap_err();

        // The same lines with a disk the block layer does not hold, or holds at
        // another location than vfsd says.
        let mut alone = on_boot.clone();
        alone.remove(1);
        check(&alone, [On::BootDisk; 4]).unwrap_err();
        let mut apart = named;
        apart[1] = format!("[blockd] disk 1: at {MOVED}");
        check(&apart, [On::BootDisk, On::BootDisk, On::Named, On::Named]).unwrap_err();
    }

    // Defect caught: a role taken from a disk at another location than its
    // statement binds it to, or untaken with no line naming where its
    // partition was seen, read as the moved boot's pass.
    #[test]
    fn a_role_named_off_its_disk_must_be_untaken_and_seen()
    {
        let moved = [On::BootDisk, On::BootDisk, On::Untaken, On::Untaken];
        let mut untaken = lines(
            MOVED,
            &[
                CONTROLLER,
                BOOT_DISK,
                ROOT,
                ESP,
                "/data/owners: no partition named by the storage statement, bound=PCI 0000:00:12.0 seen_disk=1 seen_location=PCI 0000:00:11.0",
                "swap: no partition named by the storage statement, bound=PCI 0000:00:12.0 seen_disk=1 seen_location=PCI 0000:00:11.0",
            ],
        );
        untaken.push("[swapd] no swap partition".into());
        check(&untaken, moved).unwrap();
        check(&untaken[..untaken.len() - 1], moved).unwrap_err();
        check(&untaken, [On::BootDisk; 4]).unwrap_err();

        let taken = lines(
            MOVED,
            &[
                CONTROLLER,
                BOOT_DISK,
                ROOT,
                ESP,
                "/data/owners: partition named by the storage statement, first_lba=2048 disk=1 location=PCI 0000:00:11.0",
                "swap: no partition named by the storage statement, bound=PCI 0000:00:12.0 seen_disk=1 seen_location=PCI 0000:00:11.0",
                "[swapd] no swap partition",
            ],
        );
        check(&taken, moved).unwrap_err();

        let unseen = lines(
            MOVED,
            &[
                CONTROLLER,
                BOOT_DISK,
                ROOT,
                ESP,
                "/data/owners: no partition named by the storage statement on PCI 0000:00:12.0, none found",
                "swap: no partition named by the storage statement, bound=PCI 0000:00:12.0 seen_disk=1 seen_location=PCI 0000:00:11.0",
                "[swapd] no swap partition",
            ],
        );
        check(&unseen, moved).unwrap_err();
    }

    // Defect caught: a boot that took a role off a disk whose partitions
    // overlap, or whose disk was refused for another reason, in one copy or as
    // another disk, read as the overlap boot's pass.
    #[test]
    fn a_role_on_an_overlapping_table_must_be_untaken_and_its_disk_refused()
    {
        const REFUSED: &str = "[blockd] disk 1: GPT parse failed: primary partitions 1 and 2 overlap; backup partitions 1 and 2 overlap";
        const DATA: &str = "/data/owners: no partition named by the storage statement on PCI 0000:00:12.0, none found";
        const SWAP: &str =
            "swap: no partition named by the storage statement on PCI 0000:00:12.0, none found";
        const NO_SWAP: &str = "[swapd] no swap partition";
        let roles = [On::BootDisk, On::BootDisk, On::Refused, On::Refused];
        let judge = |rest: &[&str]| {
            let mut text = vec![CONTROLLER, BOOT_DISK, ROOT, ESP];
            text.extend(rest);
            check(&lines(SECOND, &text), roles)
        };
        judge(&[REFUSED, DATA, SWAP, NO_SWAP]).unwrap();
        judge(&[DATA, SWAP, NO_SWAP]).unwrap_err();
        judge(&[REFUSED, DATA, SWAP]).unwrap_err();
        judge(&[REFUSED, SWAP, NO_SWAP]).unwrap_err();
        let corrupt = REFUSED.replace("partitions 1 and 2 overlap", "entry-array CRC32 mismatch");
        judge(&[&corrupt, DATA, SWAP, NO_SWAP]).unwrap_err();
        let boot_disk = REFUSED.replace("disk 1:", "disk 0:");
        judge(&[&boot_disk, DATA, SWAP, NO_SWAP]).unwrap_err();
        judge(&[
            REFUSED,
            "/data/owners: partition named by the storage statement, first_lba=2048 disk=1 location=PCI 0000:00:12.0",
            DATA,
            SWAP,
            NO_SWAP,
        ])
        .unwrap_err();
    }

    // Defect caught: a boot whose crashd or logdisk directory under
    // /data/machine was not reached, read as a pass.
    #[test]
    fn a_machine_directory_not_reached_fails()
    {
        let on_boot = |extra: &str| {
            let mut all = lines(
                SECOND,
                &[
                    CONTROLLER,
                    BOOT_DISK,
                    ROOT,
                    ESP,
                    "/data/owners: partition on the boot disk, first_lba=264192 disk=0 location=PCI 0000:00:10.0",
                    "swap: partition on the boot disk, first_lba=395264 disk=0 location=PCI 0000:00:10.0",
                ],
            );
            all.push(extra.to_owned());
            all
        };
        check(&on_boot("[crashd] reporting crashes"), [On::BootDisk; 4]).unwrap();
        for failed in [
            "WARN   [svcmgr] launch crashd: subtree walk \"/data/machine/crash\" failed: not found",
            "WARN   [svcmgr] ns policy: subtree walk \"/data/machine/log\" failed: not found",
            "ERROR  [logdisk] log directory not usable, not found",
        ]
        {
            let error = format!(
                "{:#}",
                check(&on_boot(failed), [On::BootDisk; 4]).unwrap_err()
            );
            assert!(error.contains("not on the root partition"), "{error}");
        }
    }

    // Defect caught: a boot that took /data/owners passed with the recovery
    // console or no console session, or one that did not passed without the
    // recovery console in the console's place.
    #[test]
    fn the_terminal_session_is_the_recovery_console_without_owners_storage()
    {
        const OPENED: &str = "[sessiond] session 0 of profile recovery opened as the recovery console in place of console: no mount is at /data/owners";
        const RECOVERY: &str = "[sessiond] session 0 of profile recovery started";
        const CONSOLE: &str = "[sessiond] session 0 of profile console started";
        let moved = [On::BootDisk, On::BootDisk, On::Untaken, On::Untaken];
        let of = |text: &[&str]| {
            text.iter()
                .map(|line| (*line).to_owned())
                .collect::<Vec<_>>()
        };
        console(&of(&[OPENED, RECOVERY]), moved).unwrap();
        console(&of(&[RECOVERY]), moved).unwrap_err();
        console(&of(&[OPENED]), moved).unwrap_err();
        console(&of(&[OPENED, RECOVERY, CONSOLE]), moved).unwrap_err();
        console(&of(&[CONSOLE]), [On::BootDisk; 4]).unwrap();
        console(&of(&[]), [On::BootDisk; 4]).unwrap_err();
        console(&of(&[OPENED, RECOVERY]), [On::BootDisk; 4]).unwrap_err();
        console(&of(&[OPENED, CONSOLE]), [On::BootDisk; 4]).unwrap_err();
        let refused = [On::BootDisk, On::BootDisk, On::Refused, On::Refused];
        console(&of(&[OPENED, RECOVERY]), refused).unwrap();
        console(&of(&[CONSOLE]), refused).unwrap_err();
        assert_eq!(alternative(CONSOLE_STARTED), Some(RECOVERY_STARTED));
        assert_eq!(alternative(SWAP_MARKER), Some(NO_SWAP_MARKER));
        assert_eq!(alternative(READY_MARKER), None);
    }

    // Defect caught: a boot with no boot disk, or a role vfsd logged no
    // partition for, read as a pass.
    #[test]
    fn no_boot_disk_or_a_missing_role_fails()
    {
        let none = lines(
            SECOND,
            &[
                CONTROLLER,
                "no boot disk: no disk at the reported location, controller=PCI 0000:00:10.0",
            ],
        );
        check(&none, [On::BootDisk; 4]).unwrap_err();
        let missing = lines(SECOND, &[CONTROLLER, BOOT_DISK, ROOT, ESP]);
        check(&missing, [On::BootDisk; 4]).unwrap_err();
    }
}
