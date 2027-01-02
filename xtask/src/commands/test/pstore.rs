// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/commands/test/pstore.rs

//! Persistent-store test. Both arches.
//!
//! Proves the 64 KiB persistent-store region of RAM keeps its bytes across a
//! warm reset at the same base, the boot count rises, and the
//! `\EFI\seraph\nopstore` knob switches the region off:
//!
//! 1. **First QEMU**, on a fresh copy of the firmware variable store and
//!    without `-no-reboot`, so a QMP `system_reset` restarts the guest on the
//!    same serial stream. Boot 1 must show the bootloader placing the region
//!    fresh, the kernel zeroing it as fresh, and ktest finding boot count 0 and
//!    no previous record. After the reset, boot 2 must show the bootloader
//!    keeping the region (the base the `SeraphPstore` variable remembers), the
//!    kernel keeping it at boot count 1, and ktest finding boot count 1 and the
//!    record boot 1 wrote.
//! 2. **Second QEMU** with the `nopstore` knob staged: the bootloader reports the
//!    knob, the kernel finds no region, and so does ktest. The knob is removed
//!    on every path.
//!
//! Every boot's serial log is saved under `target/xtask/test/pstore/<arch>/`. A
//! pure runner: requires a populated sysroot with the ktest bundle composed
//! (`cargo xtask mkdisk --harness ktest`). The lines needed come early in a boot, so
//! the case does not wait for ktest to finish.

use std::fs;
use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::error::{Context as _, Result, bail};

use crate::commands::test::cases::CaseArgs;
use crate::context::Context;
use crate::esp::{Knob, remove_knob, stage_knob};
use crate::guest::Guest;
use crate::qemu::{
    Firmware, GdbMode, InterruptRemapping, Iommu, QemuDisplay, QemuLaunchSpec, SecondDisk,
    build_qemu_argv, validate_sysroot_for_launch,
};
use crate::qmp;
use crate::socket_dir::SocketDir;
use crate::util::{require_tool, step};

/// Prefix of ktest's pstore line, in both of its forms.
const KTEST_MARKER: &str = "[ktest] pstore:";

/// Wall-clock budget per boot to reach ktest's pstore line, which ktest
/// prints early; allows for slow firmware / TCG startup.
const BOOT_TIMEOUT: Duration = Duration::from_mins(3);

/// Budget for QEMU to exit after `quit`.
const EXIT_TIMEOUT: Duration = Duration::from_secs(30);

/// What the bootloader's pstore line says.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum BootloaderLine
{
    Kept,
    PlacedFresh,
    SwitchedOff,
    NotReserved,
}

/// What the kernel's pstore line says.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub(super) enum KernelLine
{
    NoRegion,
    Refused,
    ZeroedFresh,
    ZeroedInvalid,
    Kept
    {
        boot_count: u32,
    },
}

/// What ktest's pstore line says.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum KtestLine
{
    NoRegion,
    Region
    {
        boot_count: u32,
        previous_found: bool,
    },
}

/// The pstore lines of one boot.
#[derive(Debug, PartialEq, Eq)]
struct Boot
{
    bootloader: Option<BootloaderLine>,
    kernel: Option<KernelLine>,
    ktest: Option<KtestLine>,
}

/// The text after `pstore: ` in `line` when the tag is the kernel's own: not
/// the bootloader's (`boot: pstore:`) and not ktest's (`[ktest] pstore:`).
fn kernel_text(line: &str) -> Option<&str>
{
    let (before, rest) = line.split_once("pstore: ")?;
    (!before.ends_with("boot: ") && !before.ends_with("[ktest] ")).then_some(rest)
}

/// Parse a bootloader line `… boot: pstore: <words>`; `None` for any other line.
fn parse_bootloader_line(line: &str) -> Option<BootloaderLine>
{
    let rest = line.split_once("boot: pstore: ")?.1;
    if rest.starts_with("64 KiB region kept")
    {
        Some(BootloaderLine::Kept)
    }
    else if rest.starts_with("64 KiB region placed fresh")
    {
        Some(BootloaderLine::PlacedFresh)
    }
    else if rest.starts_with("switched off by the nopstore knob")
    {
        Some(BootloaderLine::SwitchedOff)
    }
    else if rest.starts_with("region not reserved")
    {
        Some(BootloaderLine::NotReserved)
    }
    else
    {
        None
    }
}

/// Parse a kernel line `pstore: <words>`; `None` for any other line.
pub(super) fn parse_kernel_line(line: &str) -> Option<KernelLine>
{
    let rest = kernel_text(line)?;
    if rest.starts_with("no region")
    {
        return Some(KernelLine::NoRegion);
    }
    if rest.starts_with("region refused")
    {
        return Some(KernelLine::Refused);
    }
    let rest = rest.split_once(" KiB region ")?.1;
    if rest.starts_with("zeroed, fresh")
    {
        Some(KernelLine::ZeroedFresh)
    }
    else if rest.starts_with("zeroed, header invalid")
    {
        Some(KernelLine::ZeroedInvalid)
    }
    else
    {
        let count = rest.strip_prefix("kept, boot count ")?;
        let digits: String = count.chars().take_while(char::is_ascii_digit).collect();
        Some(KernelLine::Kept {
            boot_count: digits.parse().ok()?,
        })
    }
}

/// Parse a ktest line `… [ktest] pstore: <words>`; `None` for any other line.
fn parse_ktest_line(line: &str) -> Option<KtestLine>
{
    let rest = line.split_once(KTEST_MARKER)?.1.trim_start();
    if rest.starts_with("no region")
    {
        return Some(KtestLine::NoRegion);
    }
    let rest = rest.strip_prefix("64 KiB region, boot count ")?;
    let (count, rest) = rest.split_once(", previous record ")?;
    let previous_found = match rest.split_whitespace().next()?
    {
        "found" => true,
        "absent" => false,
        _ => return None,
    };
    Some(KtestLine::Region {
        boot_count: count.parse().ok()?,
        previous_found,
    })
}

/// The pstore lines among `lines`, the first of each kind.
fn parse_boot(lines: &[String]) -> Boot
{
    Boot {
        bootloader: lines.iter().find_map(|l| parse_bootloader_line(l)),
        kernel: lines.iter().find_map(|l| parse_kernel_line(l)),
        ktest: lines.iter().find_map(|l| parse_ktest_line(l)),
    }
}

/// Fail naming the line that is missing or wrong when `boot` is not `want`.
fn judge(label: &str, boot: &Boot, want: &Boot) -> Result<()>
{
    if boot.bootloader != want.bootloader
    {
        bail!(
            "{label}: the bootloader's pstore line is {:?}, expected {:?}",
            boot.bootloader,
            want.bootloader
        );
    }
    if boot.kernel != want.kernel
    {
        bail!(
            "{label}: the kernel's pstore line is {:?}, expected {:?}",
            boot.kernel,
            want.kernel
        );
    }
    if boot.ktest != want.ktest
    {
        bail!(
            "{label}: ktest's pstore line is {:?}, expected {:?}",
            boot.ktest,
            want.ktest
        );
    }
    Ok(())
}

/// A guest's serial stream, each line saved to a log and kept for judging.
pub(super) struct Serial
{
    pub(super) guest: Guest,
    pub(super) log: fs::File,
}

impl Serial
{
    /// Read lines until one holds `marker`, or `timeout` passes; the lines of
    /// this call are returned.
    pub(super) fn until(&mut self, marker: &str, timeout: Duration) -> Result<Vec<String>>
    {
        let start = Instant::now();
        let mut read = Vec::new();
        loop
        {
            let left = timeout.saturating_sub(start.elapsed());
            let Some(line) = self.guest.line_within(left)?
            else
            {
                bail!("timed out waiting for a line holding {marker:?}");
            };
            writeln!(self.log, "{line}").context("writing the serial log")?;
            let done = line.contains(marker);
            read.push(line);
            if done
            {
                return Ok(read);
            }
        }
    }
}

/// What a reset of the guest does to the QEMU [`launch`] starts.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum OnReset
{
    /// The guest restarts in the same QEMU.
    Restart,
    /// QEMU exits (`-no-reboot`).
    Exit,
}

/// Launch QEMU on the current images, `vars` its variable store, with a QMP socket,
/// the gdbstub as `gdb` says, and a reset of the guest handled as `on_reset`
/// says.
#[expect(
    clippy::too_many_arguments,
    reason = "each is one input of the launch the two pstore cases and fs-persist share; a \
              struct would only rename them"
)]
pub(super) fn launch(
    qemu_binary: &Path,
    ctx: &Context,
    args: &CaseArgs,
    firmware: &Firmware,
    vars: &Path,
    data_image: Option<&Path>,
    sock: &Path,
    gdb: GdbMode<'_>,
    on_reset: OnReset,
) -> Result<Guest>
{
    let disk_path = ctx.disk_image();
    let spec = QemuLaunchSpec {
        arch: args.arch,
        disk_path: &disk_path,
        disk_block_size: crate::disk::logical_block_size(&disk_path)?,
        second_disk: data_image.map(SecondDisk::of_image).transpose()?,
        firmware_code_path: &firmware.code,
        firmware_vars_path: vars,
        smm: false,
        cpus: args.cpus,
        threads_per_core: 1,
        numa_nodes: 1,
        mem_mib: args.mem,
        display: QemuDisplay::Headless,
        gdb,
        qmp_socket: Some(sock),
        qmp_wait: false,
        vmgenid_guid: None,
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
    // Under -no-reboot QEMU turns a reset into a shutdown.
    let qemu_args: Vec<String> = build_qemu_argv(&spec)?
        .into_iter()
        .filter(|a| on_reset == OnReset::Exit || a != "-no-reboot")
        .collect();

    let child = Command::new(qemu_binary)
        .args(&qemu_args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("spawning {}", qemu_binary.display()))?;
    Guest::from_child(child)
}

/// Open the serial log `<dir>/<name>.log`.
pub(super) fn open_log(dir: &Path, name: &str) -> Result<fs::File>
{
    let path = dir.join(format!("{name}.log"));
    fs::File::create(&path).with_context(|| format!("creating {}", path.display()))
}

/// The two boots of one QEMU across a warm reset.
fn reset_boots(
    qemu_binary: &Path,
    ctx: &Context,
    args: &CaseArgs,
    firmware: &Firmware,
    data_image: Option<&Path>,
    dir: &Path,
) -> Result<()>
{
    // Declared before the guest, so it is removed after QEMU is reaped.
    let sockets = SocketDir::create()?;
    let sock = sockets.socket("pstore.qmp")?;
    // Removed after the guest is reaped.
    let vars = firmware.launch_vars()?;
    let guest = launch(
        qemu_binary,
        ctx,
        args,
        firmware,
        vars.path(),
        data_image,
        &sock,
        GdbMode::Off,
        OnReset::Restart,
    )?;
    let mut serial = Serial {
        guest,
        log: open_log(dir, "reset")?,
    };

    step("pstore test: boot 1 (a fresh region)");
    let one = serial.until(KTEST_MARKER, BOOT_TIMEOUT).context("boot 1")?;
    judge(
        "boot 1",
        &parse_boot(&one),
        &Boot {
            bootloader: Some(BootloaderLine::PlacedFresh),
            kernel: Some(KernelLine::ZeroedFresh),
            ktest: Some(KtestLine::Region {
                boot_count: 0,
                previous_found: false,
            }),
        },
    )?;

    step("pstore test: warm reset");
    qmp::system_reset(&sock)?;
    // Boot 2 is the lines read after the reset.
    let two = serial.until(KTEST_MARKER, BOOT_TIMEOUT).context("boot 2")?;
    judge(
        "boot 2",
        &parse_boot(&two),
        &Boot {
            bootloader: Some(BootloaderLine::Kept),
            kernel: Some(KernelLine::Kept { boot_count: 1 }),
            ktest: Some(KtestLine::Region {
                boot_count: 1,
                previous_found: true,
            }),
        },
    )?;

    qmp::quit(&sock)?;
    serial.guest.wait_exit(EXIT_TIMEOUT)?;
    Ok(())
}

/// The boot with the `nopstore` knob on the image.
fn knob_boot(
    qemu_binary: &Path,
    ctx: &Context,
    args: &CaseArgs,
    firmware: &Firmware,
    data_image: Option<&Path>,
    dir: &Path,
) -> Result<()>
{
    let sockets = SocketDir::create()?;
    let sock = sockets.socket("pstore-knob.qmp")?;
    let vars = firmware.launch_vars()?;
    let guest = launch(
        qemu_binary,
        ctx,
        args,
        firmware,
        vars.path(),
        data_image,
        &sock,
        GdbMode::Off,
        OnReset::Restart,
    )?;
    let mut serial = Serial {
        guest,
        log: open_log(dir, "nopstore")?,
    };
    step("pstore test: nopstore boot");
    let lines = serial
        .until(KTEST_MARKER, BOOT_TIMEOUT)
        .context("nopstore boot")?;
    judge(
        "nopstore boot",
        &parse_boot(&lines),
        &Boot {
            bootloader: Some(BootloaderLine::SwitchedOff),
            kernel: Some(KernelLine::NoRegion),
            ktest: Some(KtestLine::NoRegion),
        },
    )
}

pub fn run(ctx: &Context, args: &CaseArgs) -> Result<()>
{
    validate_sysroot_for_launch(ctx, args.arch)?;
    let dir = ctx
        .target_dir
        .join("xtask")
        .join("test")
        .join("pstore")
        .join(args.arch.to_string());
    match fs::remove_dir_all(&dir)
    {
        Ok(()) =>
        {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound =>
        {}
        Err(e) => return Err(e).with_context(|| format!("removing {}", dir.display())),
    }
    fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;

    // Held until the case returns, after its last QEMU has exited.
    let _host = crate::host_lock::admit_boot(ctx, &args.host, args.cpus, 1)?;
    let qemu_binary = require_tool(args.arch.qemu_binary())?;
    // Read before staging, so a failed staging repack cannot change the one
    // the restore writes.
    let layout = crate::disk::current_layout(ctx)?;
    let data_image = layout.second_image(ctx);
    let firmware = Firmware::prepare(ctx, args.arch)?;

    let reset = reset_boots(
        &qemu_binary,
        ctx,
        args,
        &firmware,
        data_image.as_deref(),
        &dir,
    );
    // Stage the knob, always remove it, even on failure.
    let knob = stage_knob(ctx, Knob::NoPstore)
        .context("staging nopstore knob")
        .and_then(|()| {
            crate::disk::create_disk_image(ctx, args.arch, layout)
                .context("repacking disk with knob")
        })
        .and_then(|()| {
            knob_boot(
                &qemu_binary,
                ctx,
                args,
                &firmware,
                data_image.as_deref(),
                &dir,
            )
        });
    // Restore first and surface its failure ahead of the boots': a knob left
    // staged would switch the region off for later runs.
    remove_knob(ctx, Knob::NoPstore)
        .and_then(|()| crate::disk::create_disk_image(ctx, args.arch, layout))
        .context("restoring the image without the knob")?;

    reset.with_context(|| format!("pstore test: FAIL (logs under {})", dir.display()))?;
    knob.with_context(|| format!("pstore test: FAIL (logs under {})", dir.display()))?;
    step(
        "pstore test: PASS (region kept across a warm reset, boot count rose, knob switches it off)",
    );
    Ok(())
}

#[cfg(test)]
mod tests
{
    use super::*;

    fn lines(text: &[&str]) -> Vec<String>
    {
        text.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn parses_each_bootloader_line()
    {
        let p = |s| parse_bootloader_line(&format!("[--------] boot: pstore: {s}"));
        assert_eq!(p("64 KiB region kept"), Some(BootloaderLine::Kept));
        assert_eq!(
            p("64 KiB region placed fresh, recorded base taken"),
            Some(BootloaderLine::PlacedFresh)
        );
        assert_eq!(
            p("switched off by the nopstore knob"),
            Some(BootloaderLine::SwitchedOff)
        );
        assert_eq!(
            p("region not reserved, allocation failed"),
            Some(BootloaderLine::NotReserved)
        );
        assert_eq!(p("something else"), None);
        assert_eq!(parse_bootloader_line("pstore: 64 KiB region kept"), None);
    }

    #[test]
    fn parses_each_kernel_line()
    {
        let p = |s| parse_kernel_line(&format!("[    0.100000] INFO   [kernel] pstore: {s}"));
        assert_eq!(p("no region"), Some(KernelLine::NoRegion));
        assert_eq!(p("region refused, bad size"), Some(KernelLine::Refused));
        assert_eq!(
            p("64 KiB region zeroed, fresh"),
            Some(KernelLine::ZeroedFresh)
        );
        assert_eq!(
            p("64 KiB region zeroed, header invalid"),
            Some(KernelLine::ZeroedInvalid)
        );
        assert_eq!(
            p("64 KiB region kept, boot count 12"),
            Some(KernelLine::Kept { boot_count: 12 })
        );
        assert_eq!(p("64 KiB region kept, boot count x"), None);
    }

    // Defect caught: a bootloader or ktest line read as the kernel's.
    #[test]
    fn the_kernel_parser_skips_the_other_tags()
    {
        assert_eq!(
            parse_kernel_line("[--------] boot: pstore: 64 KiB region kept"),
            None
        );
        assert_eq!(
            parse_kernel_line("[    0.100000] INFO   [ktest] pstore: no region"),
            None
        );
    }

    #[test]
    fn parses_each_ktest_line()
    {
        assert_eq!(
            parse_ktest_line("[    0.300000] INFO   [ktest] pstore: no region"),
            Some(KtestLine::NoRegion)
        );
        assert_eq!(
            parse_ktest_line(
                "[    0.300000] INFO   [ktest] pstore: 64 KiB region, boot count 0, previous record absent"
            ),
            Some(KtestLine::Region {
                boot_count: 0,
                previous_found: false
            })
        );
        assert_eq!(
            parse_ktest_line(
                "[    0.300000] INFO   [ktest] pstore: 64 KiB region, boot count 1, previous record found"
            ),
            Some(KtestLine::Region {
                boot_count: 1,
                previous_found: true
            })
        );
        assert_eq!(
            parse_ktest_line(
                "[    0.300000] INFO   [ktest] pstore: 64 KiB region, boot count 1, previous record maybe"
            ),
            None
        );
        assert_eq!(parse_ktest_line("pstore: no region"), None);
    }

    #[test]
    fn judges_a_boot_by_its_lines()
    {
        let boot = parse_boot(&lines(&[
            "[--------] boot: pstore: 64 KiB region kept",
            "[    0.200000] INFO   [kernel] pstore: 64 KiB region kept, boot count 1",
            "[    0.300000] INFO   [ktest] pstore: 64 KiB region, boot count 1, previous record found",
        ]));
        let want = Boot {
            bootloader: Some(BootloaderLine::Kept),
            kernel: Some(KernelLine::Kept { boot_count: 1 }),
            ktest: Some(KtestLine::Region {
                boot_count: 1,
                previous_found: true,
            }),
        };
        judge("b", &boot, &want).unwrap();
        let wrong = Boot {
            bootloader: Some(BootloaderLine::PlacedFresh),
            ..want
        };
        let err = judge("b", &boot, &wrong).unwrap_err();
        assert!(
            format!("{err:#}").contains("the bootloader's pstore line"),
            "{err:#}"
        );
    }
}
