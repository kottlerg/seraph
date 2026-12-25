// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/commands/test/wedge.rs

//! Interrupts-off wedge test: CPUs of a running system are wedged in the
//! kernel with interrupts off, and the softlockup watchdog must report them
//! (core/kernel/docs/scheduling-internals.md § Softlockup Watchdog).
//!
//! The wedge is made at the hardware boundary, so the kernel carries no test
//! code: the production image boots with QEMU's gdbstub on a unix socket, and
//! once the system is idle the host stops the VM over the GDB remote serial
//! protocol, finds the chosen CPU halted in the idle loop, moves its program
//! counter to the kernel's `halt_loop` (which masks interrupts and halts for
//! good), and resumes the VM. A CPU is moved only when its program counter is
//! the one after the idle loop's halt instruction, a point where the idle
//! thread holds no lock ([`is_idle_halt`]), so the wedge leaves no lock held
//! for the other CPUs to spin on.
//!
//! The halt boots: one wedges the highest-numbered AP, which the BSP's
//! `ap_silence_check` reports; the other wedges the BSP, which an AP's
//! `bsp_stall_check` reports. Each boot passes on the watchdog's whole
//! report. On `x86_64` the report also holds the wedged CPU's own frame,
//! printed from the NMI the observer sends it, with its `rip` inside
//! `halt_loop`; on riscv64, which has no supervisor-mode NMI, it holds none.
//!
//! The spin boots ([`spin_execution`]): in one stop, with every CPU found
//! halted in the idle loop, the host writes a jump to itself over
//! `halt_loop`'s halt instruction, so a CPU moved there spins in the kernel
//! with interrupts masked, counting cycles, and moves every CPU there, an
//! all-CPU wedge no heartbeat check can see. Each CPU's
//! hardlockup detector must report it: its own frame, with the pc inside
//! `halt_loop`, and its detector line, with one dump. One boot runs at the
//! case's CPU count, one at a single CPU. riscv64 boots them under icount,
//! since QEMU's plain TCG fires the overflow late, and `x86_64` on the host's
//! accelerator, since only a KVM guest with a virtual PMU has the counter the
//! detector overflows (docs/testing.md § Interrupts-off wedge). A boot whose
//! log says the detector did not arm for a reason of the platform
//! ([`PLATFORM_REASONS`]), as an `x86_64` boot under TCG says, skips the spin
//! boots, the second unmade; any other reason fails it.
//!
//! A pure runner like the `terminal` case: it neither builds nor stages, and boots
//! the default boot set (`terminal.svc` autostarted), idle once the terminal
//! prints its READY marker. A gdbstub that cannot be reached fails the test.

use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use crate::error::{Context as _, Result, bail};
use object::{Object as _, ObjectSymbol as _, SymbolKind};

use crate::arch::Arch;
use crate::commands::test::cases::CaseArgs;
use crate::context::Context;
use crate::guest::Guest;
use crate::qemu::{
    Execution, Firmware, GdbMode, InterruptRemapping, Iommu, QemuDisplay, QemuLaunchSpec, RiscvMmu,
    RiscvZicfiss, RiscvZkr, X86Paging, X86ShadowStack, build_qemu_argv_for,
    validate_sysroot_for_launch,
};
use crate::qemu_gdb::{Span, Stub, bytes_hex, field_hex, function_path, le_hex, spin_instruction};
use crate::socket_dir::SocketDir;
use crate::util::{require_tool, step};

/// Marker the guest `terminal` prints once the default boot is up. Kept in
/// sync with `services/terminal`.
const READY_MARKER: &str = "terminal: READY for injection";

/// The kernel's serial-only layout line (`core/kernel/src/main.rs`).
const KASLR_MARKER: &str = "kaslr: slide=";

/// The Phase 8 lines naming each logical CPU's hardware id
/// (`core/kernel/src/main.rs`): `smp: starting N AP(s); BSP is CPU 0
/// (hardware id 0x..)` and `smp: AP K (hardware id 0x..) online`.
const BSP_LINE: &str = "smp: starting ";
const AP_LINE: &str = "smp: AP ";

/// The kernel's line of a boot with one CPU, which starts no AP and prints
/// no `smp: starting` line. QEMU numbers its only CPU 0, its hardware id.
const SINGLE_CPU_LINE: &str = "scheduler initialised, 1 CPU";
const HW_ID_FIELD: &str = "hardware id ";

/// The last line of a watchdog report (`sched::watchdog_dump`).
const END_MARKER: &str = "=== END WATCHDOG ===";

/// The x86-64 NMI handler's frame line (`idt::print_nmi_frame`).
const NMI_LINE: &str = "NMI BACKTRACE: cpu=";

/// The riscv64 SSE handler's frame line (`arch::riscv64::sse::print_frame`).
const SSE_LINE: &str = "SSE FRAME: cpu=";

/// The boot CPU's hardlockup lines (`sched::hardlockup::log_arming`):
/// `hardlockup: armed period=N cycles` or `hardlockup: not armed reason=R`,
/// and an AP's `hardlockup: cpuK not armed reason=R`, which an AP prints only
/// on a boot whose boot CPU armed.
const ARMED_LINE: &str = "hardlockup: armed period=";
const NOT_ARMED: &str = " not armed reason=";
const HARDLOCKUP_TOPIC: &str = "hardlockup: ";

/// The reasons a detector does not arm that are the platform's, not the
/// kernel's: no counter overflow interrupt (Sscofpmf), no SBI PMU or SSE
/// extension, or no kernel's counter (on `x86_64`, no PMU the detector can
/// program).
const PLATFORM_REASONS: [&str; 4] = ["no-sscofpmf", "no-sbi-pmu", "no-sse", "no-counter"];

/// The hardlockup dump's header and each CPU's detector line
/// (`sched::hardlockup::on_overflow`).
const HARDLOCKUP_HEADER: &str =
    "=== WATCHDOG: hardlockup: heartbeat stalled with interrupts masked";
const HARDLOCKUP_DETECTOR: &str = " hardlocked (last=";

/// Budget for an icount boot to reach [`READY_MARKER`]: single-threaded TCG
/// counting instructions, which reached it in about 25 s at 4 CPUs where a
/// plain TCG boot takes about 15 s, given the plain boot's margin twice.
const ICOUNT_BOOT_TIMEOUT: Duration = Duration::from_mins(10);

/// Budget from an all-CPU wedge to every CPU's detector line: twice the
/// heartbeat grace (16 s of guest time at up to 255 CPUs) and one overflow
/// period, with every vCPU spinning on one host thread.
const SPIN_REPORT_TIMEOUT: Duration = Duration::from_mins(5);

const BOOT_TIMEOUT: Duration = Duration::from_mins(5);

/// Time after [`READY_MARKER`] for the boot's last services to go idle.
const SETTLE: Duration = Duration::from_secs(2);

/// Budget from the wedge to the end of the report: the heartbeat checks wait
/// 8 s of guest time at up to 128 CPUs, and an emulated guest's time runs
/// slower than the host's on a loaded host.
const REPORT_TIMEOUT: Duration = Duration::from_mins(2);

/// Budget for one gdbstub reply.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(20);

/// How many times the host stops the VM looking for the CPU halted in the
/// idle loop, and the pause between tries, during which the VM runs.
const MOVE_ATTEMPTS: u32 = 100;
const MOVE_RETRY: Duration = Duration::from_millis(100);

/// Which CPU a boot wedges.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Victim
{
    /// The highest-numbered AP, halted, reported by the BSP.
    Ap,
    /// The BSP, halted, reported by an AP.
    Bsp,
    /// Every CPU, spinning, each reported by its own hardlockup detector.
    Every,
}

/// What the boot log says of the hardlockup detector.
#[derive(Debug, PartialEq, Eq)]
enum Detector
{
    /// Armed on every CPU.
    Armed,
    /// Not armed on the boot CPU, for this reason.
    NotArmed(String),
    /// Armed on the boot CPU but not on an AP: the AP's line.
    ApNotArmed(String),
    /// No line names it.
    Unnamed,
}

/// How a boot ended.
#[derive(Debug, PartialEq, Eq)]
enum Outcome
{
    Reported,
    /// A spin boot whose detector did not arm, for a platform reason.
    Skipped(String),
}

/// The kernel functions the test needs, at their link addresses.
#[derive(Debug)]
pub(super) struct Image
{
    /// `arch::<arch>::cpu::halt_loop`, where the victim is moved.
    halt_loop: Span,
    /// The idle loop (`sched::idle_thread_entry`) and the halt primitive it
    /// calls (`arch::<arch>::cpu::halt_until_interrupt`), when not inlined.
    idle: Vec<Span>,
}

/// What the boot printed before the system went idle.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Boot
{
    pub(super) slide: u64,
    /// `(logical index, hardware id)` of every CPU, the BSP first.
    pub(super) cpus: Vec<(u32, u32)>,
    detector: Detector,
}

pub fn run(ctx: &Context, args: &CaseArgs) -> Result<()>
{
    if args.cpus < 2
    {
        bail!("the wedge case needs at least 2 CPUs: the wedged CPU is reported by another");
    }
    validate_sysroot_for_launch(ctx, args.arch)?;
    let kernel_path = ctx.sysroot_efi_seraph().join("kernel");
    let kernel = std::fs::read(&kernel_path)
        .with_context(|| format!("reading {}", kernel_path.display()))?;
    let image = image_spans(&kernel)
        .with_context(|| format!("finding the kernel functions in {}", kernel_path.display()))?;
    // Held until the case returns, after its last QEMU has exited.
    let _host = crate::host_lock::admit_boot(ctx, &args.host, args.cpus, 1)?;

    for victim in [Victim::Ap, Victim::Bsp]
    {
        boot_once(ctx, args, &image, victim, args.cpus)
            .with_context(|| format!("wedging the {victim:?}"))?;
    }
    let mut spun = Vec::new();
    let mut skipped = None;
    for cpus in [args.cpus, 1]
    {
        // A platform that did not arm the detector at one CPU count does
        // not arm it at the other: the second boot is skipped unmade.
        let outcome = match &skipped
        {
            Some(reason) => Outcome::Skipped(String::clone(reason)),
            None => boot_once(ctx, args, &image, Victim::Every, cpus)
                .with_context(|| format!("wedging every CPU of {cpus} spinning"))?,
        };
        spun.push(match outcome
        {
            Outcome::Reported => format!("{cpus} CPU(s) spinning reported"),
            Outcome::Skipped(reason) =>
            {
                let line = format!("{cpus} CPU(s) spinning skipped: {reason}");
                skipped = Some(reason);
                line
            }
        });
    }
    step(&format!(
        "interrupts-off wedge test: PASS (AP and BSP reported; {})",
        spun.join("; ")
    ));
    Ok(())
}

/// How QEMU runs the spin boots of `arch`: riscv64 under icount, where the
/// cycle counter and its overflow agree, at the coarse shift, at which the
/// detector reports in at most a quarter of the instructions shift 0 takes
/// ([`Execution::CoarseIcount`]); `x86_64` on the host's accelerator, since
/// TCG offers no PMU, so the boot arms only under KVM with a virtual PMU and
/// otherwise skips (docs/testing.md § Interrupts-off wedge).
fn spin_execution(arch: Arch) -> Execution
{
    match arch
    {
        Arch::Riscv64 => Execution::CoarseIcount,
        Arch::X86_64 => Execution::Standard,
    }
}

/// How long a boot run as `execution` says may take to reach the idle system.
fn boot_timeout(execution: Execution) -> Duration
{
    match execution
    {
        Execution::Icount | Execution::CoarseIcount => ICOUNT_BOOT_TIMEOUT,
        Execution::Standard => BOOT_TIMEOUT,
    }
}

/// One boot of `cpus` CPUs: wait for the idle system, wedge `victim`, check
/// the report.
fn boot_once(
    ctx: &Context,
    args: &CaseArgs,
    image: &Image,
    victim: Victim,
    cpus: u32,
) -> Result<Outcome>
{
    let execution = match victim
    {
        Victim::Every => spin_execution(args.arch),
        Victim::Ap | Victim::Bsp => Execution::Standard,
    };
    let firmware = Firmware::prepare(ctx, args.arch)?;
    let vars = firmware.launch_vars()?;
    let disk_path = ctx.disk_image();
    // Declared before the guest, so it is removed after QEMU is reaped.
    let sockets = SocketDir::create()?;
    let sock_path = sockets.socket("wedge.gdb")?;

    let spec = QemuLaunchSpec {
        arch: args.arch,
        disk_path: &disk_path,
        disk_block_size: crate::disk::logical_block_size(&disk_path)?,
        second_disk: None,
        firmware_code_path: &firmware.code,
        firmware_vars_path: vars.path(),
        smm: firmware.smm,
        cpus,
        threads_per_core: 1,
        numa_nodes: 1,
        mem_mib: args.mem,
        display: QemuDisplay::Headless,
        gdb: GdbMode::Unix(&sock_path),
        qmp_socket: None,
        qmp_wait: false,
        vmgenid_guid: Some("auto"),
        incoming: None,
        riscv_mmu: RiscvMmu::Sv48,
        riscv_zkr: RiscvZkr::On,
        riscv_zicfiss: RiscvZicfiss::On,
        idle_wait: crate::qemu::IdleWait::Off,
        x86_paging: X86Paging::Four,
        x86_shadow_stack: X86ShadowStack::Off,
        iommu: Iommu::Attached,
        interrupt_remapping: InterruptRemapping::for_sysroot(ctx),
        debug_port: None,
        test_devices: false,
        hotplug_port: None,
    };
    let qemu_args = build_qemu_argv_for(&spec, execution)?;
    let qemu_binary = require_tool(args.arch.qemu_binary())?;

    step(&format!(
        "Launching QEMU for the interrupts-off wedge test ({victim:?}, gdbstub on {})",
        sock_path.display()
    ));
    let child = Command::new(&qemu_binary)
        .args(&qemu_args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("spawning {}", args.arch.qemu_binary()))?;
    let mut guest = Guest::from_child(child)?;

    let result = (|| {
        let lines = guest.collect_until(READY_MARKER, boot_timeout(execution))?;
        let boot = parse_boot(&lines)?;
        if victim == Victim::Every
        {
            return spin_once(&mut guest, &sock_path, args.arch, image, &boot);
        }
        let &(logical, hw_id) = match victim
        {
            Victim::Ap => boot.cpus.iter().max_by_key(|&&(cpu, _)| cpu),
            Victim::Bsp | Victim::Every => boot.cpus.first(),
        }
        .context("the boot named no CPU")?;
        if victim == Victim::Ap && logical == 0
        {
            bail!("the boot brought no AP online");
        }
        thread::sleep(SETTLE);

        let pc = wedge(&sock_path, args.arch, hw_id, image, boot.slide)?;
        step(&format!(
            "Moved CPU {logical} (hardware id {hw_id:#x}) from the idle halt at {pc:#x} to \
             halt_loop; waiting for the watchdog"
        ));
        let report = guest.collect_until(END_MARKER, REPORT_TIMEOUT)?;
        check_report(
            args.arch,
            victim,
            logical,
            &report,
            image.halt_loop.slid(boot.slide),
        )?;
        Ok(Outcome::Reported)
    })();
    guest.shutdown();
    let outcome = result?;
    match &outcome
    {
        Outcome::Reported => step(&format!("wedge test: {victim:?} of {cpus} reported")),
        Outcome::Skipped(reason) => step(&format!(
            "wedge test: {victim:?} of {cpus} skipped, the hardlockup detector did not arm (reason={reason})"
        )),
    }
    Ok(outcome)
}

/// A spin boot from the idle system: check that the detector armed, make the
/// all-CPU wedge, and check every CPU's report.
fn spin_once(
    guest: &mut Guest,
    sock: &Path,
    arch: Arch,
    image: &Image,
    boot: &Boot,
) -> Result<Outcome>
{
    match &boot.detector
    {
        Detector::Armed =>
        {}
        Detector::NotArmed(reason) if PLATFORM_REASONS.contains(&reason.as_str()) =>
        {
            return Ok(Outcome::Skipped(reason.clone()));
        }
        Detector::NotArmed(reason) =>
        {
            bail!("the hardlockup detector did not arm: reason={reason}")
        }
        Detector::ApNotArmed(line) => bail!("an AP did not arm the hardlockup detector: {line}"),
        Detector::Unnamed =>
        {
            bail!("the boot log does not say whether the hardlockup detector armed")
        }
    }
    thread::sleep(SETTLE);
    wedge_every(sock, arch, &boot.cpus, image, boot.slide)?;
    let logical: Vec<u32> = boot.cpus.iter().map(|&(cpu, _)| cpu).collect();
    step(&format!(
        "Moved every CPU ({}) from the idle halt to a spinning halt_loop; waiting for the \
         hardlockup detectors",
        logical.len()
    ));
    let report = collect_every(guest, &logical, SPIN_REPORT_TIMEOUT)?;
    check_every_report(arch, &logical, &report, image.halt_loop.slid(boot.slide))?;
    Ok(Outcome::Reported)
}

/// Read serial lines until every CPU of `logical` has printed its detector
/// line and the dump has ended, or `timeout` passes.
fn collect_every(guest: &mut Guest, logical: &[u32], timeout: Duration) -> Result<Vec<String>>
{
    let start = std::time::Instant::now();
    let mut lines: Vec<String> = Vec::new();
    loop
    {
        let missing: Vec<u32> = logical
            .iter()
            .copied()
            .filter(|cpu| !lines.iter().any(|l| l.contains(&detector_line(*cpu))))
            .collect();
        let ended = lines.iter().any(|l| l.contains(END_MARKER));
        if missing.is_empty() && ended
        {
            return Ok(lines);
        }
        let remaining = timeout.saturating_sub(start.elapsed());
        match guest.line_within(remaining)?
        {
            Some(line) => lines.push(line),
            None => bail!(
                "timed out waiting for the hardlockup reports: CPUs {missing:?} unreported, \
                 dump {}",
                if ended { "ended" } else { "not ended" }
            ),
        }
    }
}

/// The detector line of CPU `cpu`, up to its values.
fn detector_line(cpu: u32) -> String
{
    format!("watchdog: cpu{cpu}{HARDLOCKUP_DETECTOR}")
}

/// The frame line's prefix and pc field on `arch` for CPU `cpu`.
fn frame_line(arch: Arch, cpu: u32) -> (String, &'static str)
{
    match arch
    {
        Arch::X86_64 => (format!("{NMI_LINE}{cpu} "), "rip="),
        Arch::Riscv64 => (format!("{SSE_LINE}{cpu} "), "pc="),
    }
}

/// Check an all-CPU wedge's report: one hardlockup dump, ended, and for each
/// CPU of `logical` its own frame, with the pc inside `halt_loop` (its
/// runtime span), ahead of its detector line.
fn check_every_report(arch: Arch, logical: &[u32], lines: &[String], halt_loop: Span)
-> Result<()>
{
    let find = |needle: &str| lines.iter().position(|l| l.contains(needle));
    let headers = lines
        .iter()
        .filter(|l| l.contains(HARDLOCKUP_HEADER))
        .count();
    if headers != 1
    {
        bail!("the report has {headers} `{HARDLOCKUP_HEADER}` headers, not one");
    }
    let (Some(header_at), Some(end_at)) = (find(HARDLOCKUP_HEADER), find(END_MARKER))
    else
    {
        bail!("the hardlockup dump has no `{END_MARKER}` line");
    };
    if end_at < header_at
    {
        bail!("the dump's end precedes its header");
    }
    for &cpu in logical
    {
        let detector = detector_line(cpu);
        let Some(detector_at) = find(&detector)
        else
        {
            bail!("CPU {cpu} has no `{detector}` line");
        };
        let (prefix, field) = frame_line(arch, cpu);
        let Some(frame_at) = find(&prefix)
        else
        {
            bail!("CPU {cpu} has no `{prefix}` frame");
        };
        if frame_at > detector_at
        {
            bail!("CPU {cpu}'s frame follows its detector line");
        }
        let pc = lines
            .get(frame_at)
            .and_then(|l| field_hex(l, field))
            .with_context(|| format!("CPU {cpu}'s frame line has no {field}"))?;
        if !halt_loop.contains(pc)
        {
            bail!(
                "CPU {cpu}'s frame {field}{pc:#x} is outside halt_loop ({:#x}..{:#x})",
                halt_loop.start,
                halt_loop.end
            );
        }
    }
    Ok(())
}

/// Stop the VM until every CPU of `cpus` (`(logical index, hardware id)`) is
/// halted in the idle loop in the same stop, and in that stop write a jump
/// to itself over `halt_loop`'s halt instruction, move them all to
/// `halt_loop`, and resume the VM.
fn wedge_every(
    sock: &Path,
    arch: Arch,
    cpus: &[(u32, u32)],
    image: &Image,
    slide: u64,
) -> Result<()>
{
    for _ in 0..MOVE_ATTEMPTS
    {
        // Connecting stops the VM; detaching resumes it.
        let mut stub = Stub::connect(sock, ANSWER_TIMEOUT)?;
        stub.request(b"?")?;
        let moved = wedge_every_in_stop(&mut stub, arch, cpus, image, slide)?;
        stub.detach()?;
        if moved
        {
            return Ok(());
        }
        drop(stub);
        thread::sleep(MOVE_RETRY);
    }
    bail!("the CPUs were not all halted in the idle loop in any of {MOVE_ATTEMPTS} stops")
}

/// One stop of [`wedge_every`]: when every CPU of `cpus` is halted in the
/// idle loop, write the jump through the first of them, move them all to
/// `halt_loop`, and return `true`; otherwise touch nothing and return
/// `false`.
///
/// The jump is written by `halt_loop`'s kernel virtual address, which only a
/// CPU in the kernel translates: QEMU translates a debug access through the
/// selected CPU's current mode, and a CPU stopped in user mode, or on riscv64
/// in the firmware's M-mode, which takes the address as physical, has the
/// access refused. So it goes through a CPU selected and found in the idle
/// halt in this stop, and only in the stop that moves the CPUs, so nothing
/// runs the jump before the move.
fn wedge_every_in_stop(
    stub: &mut Stub,
    arch: Arch,
    cpus: &[(u32, u32)],
    image: &Image,
    slide: u64,
) -> Result<bool>
{
    let pc_reg = gdb_arch(arch).pc_regnum();
    let halt = halt_instruction(arch);
    for &(_, hw_id) in cpus
    {
        if idle_halt_pc(stub, pc_reg, hw_id, image, slide, halt)?.is_none()
        {
            return Ok(false);
        }
    }
    let halt_loop = image.halt_loop.slid(slide);
    let mut patched = false;
    for &(_, hw_id) in cpus
    {
        select_cpu(stub, hw_id)?;
        if !patched
        {
            let len = usize::try_from(halt_loop.end.saturating_sub(halt_loop.start))
                .context("halt_loop's size")?;
            let code = stub.read_memory(halt_loop.start, len)?;
            let spin = spin_instruction(arch);
            let at = spin_patch_at(&code, halt, instruction_align(arch), spin)?;
            stub.expect_ok(
                format!(
                    "M{:x},{:x}:{}",
                    halt_loop.start.wrapping_add(at as u64),
                    spin.len(),
                    bytes_hex(spin)
                )
                .as_bytes(),
            )?;
            patched = true;
        }
        stub.expect_ok(format!("P{pc_reg:x}={}", le_hex(halt_loop.start)).as_bytes())?;
    }
    Ok(true)
}

/// The offset in `code`, `halt_loop`'s bytes, at which `spin` replaces its
/// first `halt` instruction ([`find_halt`]); refused when there is none, or
/// when the spin, longer than the halt on x86-64, would run past
/// `halt_loop`'s end.
fn spin_patch_at(code: &[u8], halt: &[u8], align: usize, spin: &[u8]) -> Result<usize>
{
    let at = find_halt(code, halt, align).context("no halt instruction in halt_loop")?;
    if at.saturating_add(spin.len()) > code.len()
    {
        bail!(
            "the spin's {} bytes at halt_loop's halt (offset {at}) would run past its {} bytes",
            spin.len(),
            code.len()
        );
    }
    Ok(at)
}

/// The offset of the first `halt` instruction in `code` at an offset that is
/// a multiple of `align`.
fn find_halt(code: &[u8], halt: &[u8], align: usize) -> Option<usize>
{
    code.windows(halt.len())
        .enumerate()
        .find(|&(at, window)| at.checked_rem(align) == Some(0) && window == halt)
        .map(|(at, _)| at)
}

/// The architecture's instruction alignment: 1 on x86-64, 2 on riscv64
/// (compressed instructions).
fn instruction_align(arch: Arch) -> usize
{
    match arch
    {
        Arch::X86_64 => 1,
        Arch::Riscv64 => 2,
    }
}

/// Move the CPU with hardware id `hw_id` from the idle loop's halt to
/// `halt_loop` ([`move_idle_cpu`]). Returns the program counter it was moved
/// from.
fn wedge(sock: &Path, arch: Arch, hw_id: u32, image: &Image, slide: u64) -> Result<u64>
{
    move_idle_cpu(
        sock,
        arch,
        hw_id,
        image,
        slide,
        image.halt_loop.slid(slide).start,
    )
}

/// Stop the VM until the CPU with hardware id `hw_id` is halted in the idle
/// loop, move its program counter to `to` (the wedge's `halt_loop`; the
/// `pstore-logd` case's unmapped address), and resume the VM. Returns the
/// program counter it was moved from.
///
/// QEMU numbers a CPU's GDB thread one past its CPU index, which under a
/// plain `-smp N` is its hardware id (the x86-64 APIC id, the riscv64 hart
/// id); [`check_report`] confirms the mapping, since the report names the
/// logical CPU that went silent.
pub(super) fn move_idle_cpu(
    sock: &Path,
    arch: Arch,
    hw_id: u32,
    image: &Image,
    slide: u64,
    to: u64,
) -> Result<u64>
{
    let pc_reg = gdb_arch(arch).pc_regnum();
    let halt = halt_instruction(arch);
    for _ in 0..MOVE_ATTEMPTS
    {
        // Connecting stops the VM; detaching resumes it.
        let mut stub = Stub::connect(sock, ANSWER_TIMEOUT)?;
        stub.request(b"?")?;
        if let Some(pc) = idle_halt_pc(&mut stub, pc_reg, hw_id, image, slide, halt)?
        {
            stub.expect_ok(format!("P{pc_reg:x}={}", le_hex(to)).as_bytes())?;
            stub.detach()?;
            return Ok(pc);
        }
        stub.detach()?;
        drop(stub);
        thread::sleep(MOVE_RETRY);
    }
    bail!(
        "the CPU with hardware id {hw_id:#x} was not halted in the idle loop in any of \
         {MOVE_ATTEMPTS} stops"
    )
}

/// Select the CPU with hardware id `hw_id` for the register and memory
/// requests that follow.
fn select_cpu(stub: &mut Stub, hw_id: u32) -> Result<()>
{
    stub.expect_ok(format!("Hg{:x}", u64::from(hw_id).wrapping_add(1)).as_bytes())?;
    // Reading the whole register block has QEMU fetch the CPU's state from the
    // accelerator (KVM) and write it back on resume; the single register and
    // memory accesses that follow do not, and would otherwise read a stale
    // state and have a write lost.
    stub.request(b"g")?;
    Ok(())
}

/// Select the CPU with hardware id `hw_id` and return its program counter
/// when it is halted in the idle loop ([`is_idle_halt`]).
///
/// The code below the program counter is read only once the program counter
/// lies in the idle loop: the CPU is then in the kernel, and the read is
/// translated as the kernel's. A CPU elsewhere may be in user mode at a
/// page's first instruction, whose page below can be unmapped, or in the
/// firmware, and such a read would be refused where the stop only has to be
/// tried again.
fn idle_halt_pc(
    stub: &mut Stub,
    pc_reg: usize,
    hw_id: u32,
    image: &Image,
    slide: u64,
    halt: &[u8],
) -> Result<Option<u64>>
{
    select_cpu(stub, hw_id)?;
    let pc = stub.read_register(pc_reg)?;
    if !in_idle(image, slide, pc)
    {
        return Ok(None);
    }
    let before = stub.read_memory(pc.wrapping_sub(halt.len() as u64), halt.len())?;
    Ok(is_idle_halt(image, slide, pc, &before, halt).then_some(pc))
}

/// Whether a CPU stopped at `pc`, with `before` the bytes just below it, is
/// halted in the idle loop: `pc` lies in the idle loop or its halt primitive
/// and follows a halt instruction. At that point the idle loop has read its
/// flags and run queue lock-free and holds no lock
/// (`sched::idle_thread_entry`), and nothing else halts there.
fn is_idle_halt(image: &Image, slide: u64, pc: u64, before: &[u8], halt: &[u8]) -> bool
{
    before == halt && in_idle(image, slide, pc)
}

/// Whether `pc` lies in the idle loop or its halt primitive.
fn in_idle(image: &Image, slide: u64, pc: u64) -> bool
{
    let link = pc.wrapping_sub(slide);
    image.idle.iter().any(|span| span.contains(link))
}

/// The architecture's halt instruction as it lies in memory: `hlt` on
/// x86-64, `wfi` on riscv64 (little-endian).
fn halt_instruction(arch: Arch) -> &'static [u8]
{
    match arch
    {
        Arch::X86_64 => &[0xF4],
        Arch::Riscv64 => &[0x73, 0x00, 0x50, 0x10],
    }
}

fn gdb_arch(arch: Arch) -> gdb_rsp::target::Arch
{
    match arch
    {
        Arch::X86_64 => gdb_rsp::target::Arch::X86_64,
        Arch::Riscv64 => gdb_rsp::target::Arch::Riscv64,
    }
}

/// Check the watchdog report the wedge produced: `lines` run from the wedge
/// to the report's last line. `halt_loop` is the function's runtime span.
fn check_report(
    arch: Arch,
    victim: Victim,
    logical: u32,
    lines: &[String],
    halt_loop: Span,
) -> Result<()>
{
    let (detector, header) = match victim
    {
        Victim::Every => bail!("an all-CPU wedge's report is checked by check_every_report"),
        Victim::Ap => (
            format!("watchdog: cpu{logical} timer heartbeat stalled"),
            "=== WATCHDOG: AP timer heartbeat stalled",
        ),
        Victim::Bsp => (
            "observes BSP heartbeat stalled".to_owned(),
            "=== WATCHDOG: BSP timer heartbeat stalled",
        ),
    };
    let find = |needle: &str| lines.iter().position(|l| l.contains(needle));
    let Some(detector_at) = find(&detector)
    else
    {
        bail!("the report has no `{detector}` line");
    };
    if find(header).is_none()
    {
        bail!("the report has no `{header}` header");
    }
    let nmi_prefix = format!("{NMI_LINE}{logical} ");
    let frame = find(&nmi_prefix);
    match arch
    {
        Arch::X86_64 =>
        {
            let Some(frame_at) = frame
            else
            {
                bail!("the report has no `{nmi_prefix}` frame from the wedged CPU");
            };
            if frame_at > detector_at
            {
                bail!("the wedged CPU's frame follows the observer's report");
            }
            let rip = lines
                .get(frame_at)
                .and_then(|l| field_hex(l, "rip="))
                .context("the NMI frame line has no rip")?;
            if !halt_loop.contains(rip)
            {
                bail!(
                    "the NMI frame's rip {rip:#x} is outside halt_loop ({:#x}..{:#x})",
                    halt_loop.start,
                    halt_loop.end
                );
            }
            expect_own_frame(lines.get(detector_at), "true")
        }
        Arch::Riscv64 =>
        {
            if frame.is_some()
            {
                bail!("an NMI frame on riscv64, which has no supervisor-mode NMI");
            }
            expect_own_frame(lines.get(detector_at), "false")
        }
    }
}

fn expect_own_frame(line: Option<&String>, want: &str) -> Result<()>
{
    let field = format!("own_frame={want})");
    if line.is_some_and(|l| l.contains(&field))
    {
        Ok(())
    }
    else
    {
        bail!("the detector's line does not end with `{field}`: {line:?}")
    }
}

/// Read the KASLR slide and the CPU map from the boot's lines.
pub(super) fn parse_boot(lines: &[String]) -> Result<Boot>
{
    let slide = lines
        .iter()
        .find_map(|l| field_hex(l, KASLR_MARKER))
        .context("no `kaslr: slide=` line before the READY marker")?;
    let bsp = lines
        .iter()
        .filter(|l| l.contains(BSP_LINE))
        .find_map(|l| field_hex(l, HW_ID_FIELD))
        .or_else(|| {
            lines
                .iter()
                .any(|l| l.trim_end().ends_with(SINGLE_CPU_LINE))
                .then_some(0)
        })
        .context("no `smp: starting` line naming the BSP's hardware id")?;
    let mut cpus = vec![(0, u32::try_from(bsp).context("the BSP's hardware id")?)];
    for line in lines
    {
        let Some((_, rest)) = line.split_once(AP_LINE)
        else
        {
            continue;
        };
        let (Some(logical), Some(hw)) = (
            rest.split_whitespace().next().and_then(|n| n.parse().ok()),
            field_hex(rest, HW_ID_FIELD),
        )
        else
        {
            continue;
        };
        cpus.push((logical, u32::try_from(hw).context("an AP's hardware id")?));
    }
    Ok(Boot {
        slide,
        cpus,
        detector: parse_detector(lines),
    })
}

/// What the boot's hardlockup lines say of the detector.
fn parse_detector(lines: &[String]) -> Detector
{
    let topic = |l: &&String| l.contains(HARDLOCKUP_TOPIC);
    if let Some(ap) = lines
        .iter()
        .filter(topic)
        .find(|l| l.contains(&format!("{HARDLOCKUP_TOPIC}cpu")) && l.contains(NOT_ARMED))
    {
        return Detector::ApNotArmed(ap.clone());
    }
    for line in lines.iter().filter(topic)
    {
        if line.contains(ARMED_LINE)
        {
            return Detector::Armed;
        }
        if let Some((_, rest)) = line.split_once(&format!("{HARDLOCKUP_TOPIC}not armed reason="))
        {
            return Detector::NotArmed(rest.split_whitespace().next().unwrap_or("").to_owned());
        }
    }
    Detector::Unnamed
}

/// Find `halt_loop` and the idle loop in the kernel's symbol table.
pub(super) fn image_spans(data: &[u8]) -> Result<Image>
{
    let file = object::File::parse(data).context("parsing the kernel ELF")?;
    let mut halt_loop = None;
    let mut idle = Vec::new();
    for sym in file.symbols()
    {
        if sym.kind() != SymbolKind::Text || !sym.is_definition() || sym.size() == 0
        {
            continue;
        }
        let Ok(raw) = sym.name()
        else
        {
            continue;
        };
        let name = crate::symbolize::demangle(raw);
        let span = Span {
            start: sym.address(),
            end: sym.address().saturating_add(sym.size()),
        };
        match function_path(&name)
        {
            p if p.ends_with("::cpu::halt_loop") =>
            {
                if halt_loop.replace(span).is_some_and(|s| s != span)
                {
                    bail!("two halt_loop symbols");
                }
            }
            p if p.ends_with("::sched::idle_thread_entry")
                || p.ends_with("::cpu::halt_until_interrupt") =>
            {
                idle.push(span);
            }
            _ =>
            {}
        }
    }
    let halt_loop = halt_loop.context("no halt_loop symbol (is it inlined?)")?;
    if idle.is_empty()
    {
        bail!("no idle_thread_entry symbol");
    }
    Ok(Image { halt_loop, idle })
}

#[cfg(test)]
mod tests
{
    use super::*;

    fn lines(text: &str) -> Vec<String>
    {
        text.lines().map(str::to_owned).collect()
    }

    const BOOT_LOG: &str = "\
[------------] INFO   [kernel] kaslr: slide=0x1f200000 image_base=0xffffffff9f200000 dm_base=0xff00000000000000
[    0.010000] INFO   [kernel] smp: starting 3 AP(s); BSP is CPU 0 (hardware id 0x2)
[    0.020000] INFO   [kernel] smp: AP 1 (hardware id 0x0) online
[    0.030000] INFO   [kernel] smp: AP 2 (hardware id 0x1) online
[    0.040000] INFO   [kernel] smp: AP 3 (hardware id 0x3) online
terminal: READY for injection";

    #[test]
    fn the_boot_lines_give_the_slide_and_the_cpu_map()
    {
        let boot = parse_boot(&lines(BOOT_LOG)).unwrap();
        assert_eq!(boot.slide, 0x1f20_0000);
        assert_eq!(boot.cpus, [(0, 2), (1, 0), (2, 1), (3, 3)]);
    }

    #[test]
    fn a_boot_without_the_layout_or_the_bsp_line_is_refused()
    {
        parse_boot(&lines(
            "smp: starting 1 AP(s); BSP is CPU 0 (hardware id 0x0)",
        ))
        .unwrap_err();
        parse_boot(&lines("kaslr: slide=0x0 image_base=0x0")).unwrap_err();
        parse_boot(&lines(
            "kaslr: slide=0x0 image_base=0x0\n[    1.000000] INFO   [kernel] scheduler \
                initialised, 2 CPUs",
        ))
        .unwrap_err();
    }

    #[test]
    fn a_one_cpu_boot_is_its_bsp_alone()
    {
        let boot = parse_boot(&lines(
            "[------------] INFO   [kernel] kaslr: slide=0x200000 image_base=0x0\n\
             [    0.190000] INFO   [kernel] scheduler initialised, 1 CPU",
        ))
        .unwrap();
        assert_eq!(boot.slide, 0x20_0000);
        assert_eq!(boot.cpus, [(0, 0)]);
    }

    fn image() -> Image
    {
        Image {
            halt_loop: Span {
                start: 0x1000,
                end: 0x1010,
            },
            idle: vec![Span {
                start: 0x2000,
                end: 0x2100,
            }],
        }
    }

    #[test]
    fn only_a_cpu_just_past_the_idle_halt_is_moved()
    {
        let img = image();
        let slide = 0x10_0000;
        let hlt = halt_instruction(Arch::X86_64);
        assert!(is_idle_halt(&img, slide, 0x10_2042, &[0xF4], hlt));
        // Past a different instruction, or outside the idle loop.
        assert!(!is_idle_halt(&img, slide, 0x10_2042, &[0x90], hlt));
        assert!(!is_idle_halt(&img, slide, 0x10_1008, &[0xF4], hlt));
        // The slide is applied: the link address itself is not the idle loop.
        assert!(!is_idle_halt(&img, slide, 0x2042, &[0xF4], hlt));
        let wfi = halt_instruction(Arch::Riscv64);
        assert!(is_idle_halt(
            &img,
            0,
            0x2044,
            &[0x73, 0x00, 0x50, 0x10],
            wfi
        ));
        assert!(!is_idle_halt(
            &img,
            0,
            0x2044,
            &[0x73, 0x00, 0x00, 0x10],
            wfi
        ));
    }

    /// What a CPU of [`scripted_stub`] runs at the stop.
    #[derive(Clone, Copy)]
    enum Mode
    {
        /// The firmware: riscv64's M-mode, which translates no address.
        Firmware,
        /// User mode, whose pages start at its program counter's page.
        User,
        /// The kernel, whose half of the address space holds `wfi` words.
        Kernel,
    }

    /// The kernel's slide in the scripted stops: its code at the top of the
    /// address space, as QEMU's riscv64 boots place it.
    const SLIDE: u64 = 0xffff_ffff_8000_0000;

    /// A CPU's program counter just past a `wfi` of the idle loop of [`image`].
    const IDLE_PC: u64 = SLIDE + 0x2044;

    /// Whether `mode` translates `len` bytes at `addr` for a CPU at `pc`.
    fn maps(mode: Mode, pc: u64, addr: u64, len: u64) -> bool
    {
        let end = addr.saturating_add(len);
        match mode
        {
            Mode::Firmware => end <= 0x1_0000_0000,
            Mode::User => addr >= pc & !0xfff && end <= 0x8000_0000_0000,
            Mode::Kernel => addr >= SLIDE,
        }
    }

    /// Serve one stop of QEMU's riscv64 gdbstub over a socket pair: `Hg`
    /// selects a CPU (the first until then), `p` reads its program counter,
    /// `P` sets it, and `m` and `M` access memory through its translation,
    /// refused with `E14` as QEMU refuses an address its mode does not
    /// translate. The thread yields every request, in order, once the stub
    /// is dropped.
    fn scripted_stub(mut cpus: Vec<(Mode, u64)>) -> (Stub, thread::JoinHandle<Vec<String>>)
    {
        use std::io::{Read as _, Write as _};

        use gdb_rsp::frame::{Event, PacketReader, PacketWriter};

        let (near, mut far) = std::os::unix::net::UnixStream::pair().unwrap();
        let server = thread::spawn(move || {
            let mut reader = PacketReader::<{ gdb_rsp::PACKET_SIZE }>::new();
            let mut seen = Vec::new();
            let mut selected = 0;
            let mut byte = [0u8; 1];
            while far.read(&mut byte).is_ok_and(|n| n == 1)
            {
                let Some(Event::Packet(body)) = reader.push(byte[0])
                else
                {
                    continue;
                };
                let request = String::from_utf8(body.to_vec()).unwrap();
                let (mode, pc) = cpus[selected];
                let memory = |text: &str| {
                    let (addr, len) = text.split_once(',').unwrap();
                    let len = len.split(':').next().unwrap();
                    let (addr, len) = (
                        u64::from_str_radix(addr, 16).unwrap(),
                        u64::from_str_radix(len, 16).unwrap(),
                    );
                    maps(mode, pc, addr, len).then_some((addr, len))
                };
                let reply = match request.as_bytes()[0]
                {
                    b'?' => "S05".to_owned(),
                    b'H' =>
                    {
                        selected = usize::from_str_radix(&request[2..], 16).unwrap() - 1;
                        "OK".to_owned()
                    }
                    b'g' => "00".to_owned(),
                    b'p' => le_hex(pc),
                    b'P' =>
                    {
                        let value = request.split_once('=').unwrap().1;
                        cpus[selected].1 = crate::qemu_gdb::le_u64(value.as_bytes()).unwrap();
                        "OK".to_owned()
                    }
                    b'm' => match memory(&request[1..])
                    {
                        // The kernel's code is `wfi` words; the rest zeros.
                        Some((addr, len)) => (addr..addr + len)
                            .map(|a| match mode
                            {
                                Mode::Kernel =>
                                {
                                    format!("{:02x}", [0x73, 0x00, 0x50, 0x10][(a % 4) as usize])
                                }
                                Mode::Firmware | Mode::User => "00".to_owned(),
                            })
                            .collect(),
                        None => "E14".to_owned(),
                    },
                    b'M' => match memory(&request[1..])
                    {
                        Some(_) => "OK".to_owned(),
                        None => "E14".to_owned(),
                    },
                    b'D' => "OK".to_owned(),
                    _ => String::new(),
                };
                seen.push(request.clone());
                let mut buf = vec![0u8; 2 * gdb_rsp::PACKET_SIZE];
                let mut w = PacketWriter::new(&mut buf);
                w.bytes(reply.as_bytes());
                let len = w.finish().unwrap();
                far.write_all(b"+").unwrap();
                far.write_all(&buf[..len]).unwrap();
            }
            seen
        });
        (
            Stub::over_unix(near, Duration::from_secs(5)).unwrap(),
            server,
        )
    }

    /// One stop of the spin boot's wedge over `scripted_stub(cpus)`: whether
    /// it moved the CPUs, and the requests it made.
    fn every_in_stop(cpus: Vec<(Mode, u64)>) -> (Result<bool>, Vec<String>)
    {
        let hw: Vec<(u32, u32)> = (0..u32::try_from(cpus.len()).unwrap())
            .map(|i| (i, i))
            .collect();
        let (mut stub, server) = scripted_stub(cpus);
        let moved = wedge_every_in_stop(&mut stub, Arch::Riscv64, &hw, &image(), SLIDE);
        stub.detach().unwrap();
        drop(stub);
        (moved, server.join().unwrap())
    }

    // Defect caught: the spin boot's first stop read and wrote `halt_loop` by
    // its kernel address on the gdbstub's default CPU before finding where it
    // was, so a CPU stopped in riscv64's firmware had the read refused with
    // `E14` and failed the case; and a CPU stopped in user mode at a page's
    // first instruction had the read below its program counter refused.
    #[test]
    fn the_spin_wedge_reaches_the_kernel_only_through_an_idle_cpu()
    {
        // The default CPU in the firmware: tried again, nothing written.
        let (moved, seen) =
            every_in_stop(vec![(Mode::Firmware, 0x8000_1234), (Mode::Kernel, IDLE_PC)]);
        assert!(!moved.unwrap(), "{seen:?}");
        assert!(
            !seen
                .iter()
                .any(|r| r.starts_with('M') || r.starts_with('P')),
            "{seen:?}"
        );

        // A CPU in user mode at a page's first instruction: tried again.
        let (moved, seen) = every_in_stop(vec![(Mode::Kernel, IDLE_PC), (Mode::User, 0x40_0000)]);
        assert!(!moved.unwrap(), "{seen:?}");
        assert!(
            !seen
                .iter()
                .any(|r| r.starts_with('M') || r.starts_with('P')),
            "{seen:?}"
        );

        // Every CPU idle: the jump written through the first, selected, over
        // halt_loop's first `wfi`, then every CPU moved to halt_loop.
        let (moved, seen) = every_in_stop(vec![(Mode::Kernel, IDLE_PC), (Mode::Kernel, IDLE_PC)]);
        assert!(moved.unwrap(), "{seen:?}");
        let halt_loop = image().halt_loop.slid(SLIDE).start;
        let to = format!("P20={}", le_hex(halt_loop));
        let write = seen.iter().position(|r| r.starts_with('M')).unwrap();
        assert_eq!(seen[write], format!("M{halt_loop:x},4:6f000000"));
        let moves_at: Vec<usize> = (0..seen.len()).filter(|&i| seen[i] == to).collect();
        assert_eq!(moves_at.len(), 2, "{seen:?}");
        assert!(
            seen[..write].ends_with(&[
                "Hg1".to_owned(),
                "g".to_owned(),
                format!("m{halt_loop:x},10")
            ]),
            "{seen:?}"
        );
        assert!(write < moves_at[0], "{seen:?}");
    }

    // Defect caught: the halt boots' wedge read below a CPU's program counter
    // before finding it in the idle loop, so a CPU in user mode at a page's
    // first instruction failed the case instead of being tried again.
    #[test]
    fn a_cpu_is_read_below_its_pc_only_in_the_idle_loop()
    {
        let halt = halt_instruction(Arch::Riscv64);
        let (mut stub, server) = scripted_stub(vec![(Mode::User, 0x40_0000)]);
        let pc = idle_halt_pc(&mut stub, 32, 0, &image(), SLIDE, halt).unwrap();
        stub.detach().unwrap();
        drop(stub);
        assert_eq!(pc, None);
        assert!(!server.join().unwrap().iter().any(|r| r.starts_with('m')));

        let (mut stub, server) = scripted_stub(vec![(Mode::Kernel, IDLE_PC)]);
        let pc = idle_halt_pc(&mut stub, 32, 0, &image(), SLIDE, halt).unwrap();
        stub.detach().unwrap();
        drop(stub);
        assert_eq!(pc, Some(IDLE_PC));
        assert_eq!(
            server.join().unwrap(),
            ["Hg1", "g", "p20", &format!("m{:x},4", IDLE_PC - 4), "D"]
        );
    }

    const HALT_LOOP: Span = Span {
        start: 0xffff_ffff_8010_0000,
        end: 0xffff_ffff_8010_0010,
    };

    #[test]
    fn an_x86_ap_report_needs_the_wedged_cpus_frame_first()
    {
        let report = lines(
            "[    1.000000] CRIT   [kernel] NMI BACKTRACE: cpu=3 rip=0xffffffff80100004 rsp=0x0 \
                rbp=0x0 cs=0x8 rflags=0x2
[    1.000000] CRIT   [kernel] watchdog: cpu3 timer heartbeat stalled (last=1 now=9000 own_frame=true)
[    1.000000] CRIT   [kernel] === WATCHDOG: AP timer heartbeat stalled ===
[    1.000000] CRIT   [kernel] === END WATCHDOG ===",
        );
        check_report(Arch::X86_64, Victim::Ap, 3, &report, HALT_LOOP).unwrap();
        // Another CPU named, or the frame outside halt_loop.
        assert!(check_report(Arch::X86_64, Victim::Ap, 2, &report, HALT_LOOP).is_err());
        let elsewhere = Span {
            start: 0x1000,
            end: 0x2000,
        };
        assert!(check_report(Arch::X86_64, Victim::Ap, 3, &report, elsewhere).is_err());
        // The frame after the observer's line, or missing.
        let mut late = report.clone();
        late.swap(0, 1);
        assert!(check_report(Arch::X86_64, Victim::Ap, 3, &late, HALT_LOOP).is_err());
        assert!(check_report(Arch::X86_64, Victim::Ap, 3, &report[1..], HALT_LOOP).is_err());
    }

    // Defect caught: a spin boot run on a detector that did not arm, skipped
    // for a kernel failure, or passed with an AP that did not arm.
    #[test]
    fn the_boot_lines_say_whether_the_detector_armed()
    {
        let armed = lines(
            "[    1.000000] INFO   [kernel] pmu: counters=15 width=64 \
                events=0xc3\n[    1.000000] INFO   [kernel] hardlockup: armed period=6400 cycles",
        );
        assert_eq!(parse_detector(&armed), Detector::Armed);
        let no_sse = lines("[    1.000000] WARN   [kernel] hardlockup: not armed reason=no-sse");
        assert_eq!(
            parse_detector(&no_sse),
            Detector::NotArmed("no-sse".to_owned())
        );
        let refused = lines(
            "[    1.000000] WARN   [kernel] hardlockup: not armed reason=sse-register error=-0x2",
        );
        assert_eq!(
            parse_detector(&refused),
            Detector::NotArmed("sse-register".to_owned())
        );
        assert!(!PLATFORM_REASONS.contains(&"sse-register"));
        let ap = lines(
            "[    1.000000] INFO   [kernel] hardlockup: armed period=6400 cycles\n[    1.000000] \
                WARN   [kernel] hardlockup: cpu3 not armed reason=sse-enable error=-0x6",
        );
        assert!(matches!(parse_detector(&ap), Detector::ApNotArmed(_)));
        assert_eq!(
            parse_detector(&lines("[    1.000000] INFO   [kernel] pmu: no counters")),
            Detector::Unnamed
        );
        let boot = parse_boot(&lines(&format!(
            "{BOOT_LOG}\n[    1.000000] INFO   [kernel] hardlockup: armed period=1 cycles"
        )))
        .unwrap();
        assert_eq!(boot.detector, Detector::Armed);
    }

    // Defect caught: the spin written over another instruction, or at an odd
    // offset a compressed stream cannot hold.
    #[test]
    fn the_spin_replaces_halt_loops_halt()
    {
        let wfi = halt_instruction(Arch::Riscv64);
        // c.nop, an odd-offset false match, then the wfi.
        let code = [0x01, 0x00, 0x73, 0x00, 0x50, 0x10, 0x73, 0x00, 0x50, 0x10];
        assert_eq!(find_halt(&code, wfi, 2), Some(2));
        let shifted = [0x00, 0x73, 0x00, 0x50, 0x10, 0x00];
        assert_eq!(find_halt(&shifted, wfi, 2), None);
        assert_eq!(
            find_halt(&[0x90, 0xF4], halt_instruction(Arch::X86_64), 1),
            Some(1)
        );
        assert!(spin_instruction(Arch::Riscv64).len() <= wfi.len());
        // On x86-64 the spin covers the byte after `hlt`, which must lie in
        // halt_loop.
        let (hlt, jmp) = (
            halt_instruction(Arch::X86_64),
            spin_instruction(Arch::X86_64),
        );
        assert_eq!(
            spin_patch_at(&[0x90, 0xF4, 0xEB, 0xFD], hlt, 1, jmp).unwrap(),
            1
        );
        spin_patch_at(&[0x90, 0xF4], hlt, 1, jmp).unwrap_err();
        spin_patch_at(&[0x90, 0x90], hlt, 1, jmp).unwrap_err();
        assert_eq!(bytes_hex(spin_instruction(Arch::Riscv64)), "6f000000");
        assert_eq!(bytes_hex(spin_instruction(Arch::X86_64)), "ebfe");
    }

    const SPIN_REPORT: &str = "\
[    1.000000] CRIT   [kernel] SSE FRAME: cpu=1 pc=0xffffffff80100004 ra=0x0 sp=0x0 sstatus=0x100
[    1.000000] CRIT   [kernel] watchdog: cpu1 hardlocked (last=900 now=9100)
[    1.000000] CRIT   [kernel] === WATCHDOG: hardlockup: heartbeat stalled with interrupts masked ===
[    1.000000] CRIT   [kernel] === END WATCHDOG ===
[    1.000000] CRIT   [kernel] SSE FRAME: cpu=0 pc=0xffffffff80100004 ra=0x0 sp=0x0 sstatus=0x100
[    1.000000] CRIT   [kernel] watchdog: cpu0 hardlocked (last=900 now=9101)";

    // Defect caught: an x86-64 all-CPU wedge failed on its NMI frame lines, or
    // passed on a frame that is not the wedged CPU's.
    #[test]
    fn an_x86_all_cpu_report_takes_each_cpus_nmi_frame()
    {
        let report = lines(
            "[    1.000000] CRIT   [kernel] NMI BACKTRACE: cpu=0 rip=0xffffffff80100004 rsp=0x0 \
                rbp=0x0 cs=0x8 rflags=0x2
[    1.000000] CRIT   [kernel] watchdog: cpu0 hardlocked (last=900 now=9100)
[    1.000000] CRIT   [kernel] === WATCHDOG: hardlockup: heartbeat stalled with interrupts masked ===
[    1.000000] CRIT   [kernel] === END WATCHDOG ===
[    1.000000] CRIT   [kernel] NMI BACKTRACE: cpu=1 rip=0xffffffff80100004 rsp=0x0 rbp=0x0 cs=0x8 rflags=0x2
[    1.000000] CRIT   [kernel] watchdog: cpu1 hardlocked (last=900 now=9101)",
        );
        check_every_report(Arch::X86_64, &[0, 1], &report, HALT_LOOP).unwrap();
        assert!(check_every_report(Arch::Riscv64, &[0, 1], &report, HALT_LOOP).is_err());
        let mut foreign = report.clone();
        foreign[4] = foreign[4].replace("cpu=1", "cpu=2");
        assert!(check_every_report(Arch::X86_64, &[0, 1], &foreign, HALT_LOOP).is_err());
    }

    // Defect caught: an all-CPU wedge passed with a CPU unreported, a frame
    // outside halt_loop or after its line, or a second dump.
    #[test]
    fn an_all_cpu_report_needs_every_cpus_frame_and_one_dump()
    {
        let report = lines(SPIN_REPORT);
        check_every_report(Arch::Riscv64, &[0, 1], &report, HALT_LOOP).unwrap();
        assert!(check_every_report(Arch::Riscv64, &[0, 1, 2], &report, HALT_LOOP).is_err());
        let elsewhere = Span {
            start: 0x1000,
            end: 0x2000,
        };
        assert!(check_every_report(Arch::Riscv64, &[0, 1], &report, elsewhere).is_err());
        let mut late = report.clone();
        late.swap(4, 5);
        assert!(check_every_report(Arch::Riscv64, &[0, 1], &late, HALT_LOOP).is_err());
        let mut twice = report.clone();
        twice.push(report[2].clone());
        assert!(check_every_report(Arch::Riscv64, &[0, 1], &twice, HALT_LOOP).is_err());
        // An x86-64 report takes the NMI frame line.
        assert!(check_every_report(Arch::X86_64, &[0, 1], &report, HALT_LOOP).is_err());
        assert!(check_every_report(Arch::Riscv64, &[0, 1], &report[..4], HALT_LOOP).is_err());
    }

    #[test]
    fn a_riscv_bsp_report_is_the_observers_alone()
    {
        let report = lines(
            "[    1.000000] CRIT   [kernel] watchdog: cpu2 observes BSP heartbeat stalled (bsp=5 \
                now=9000 own_frame=false)
[    1.000000] CRIT   [kernel] === WATCHDOG: BSP timer heartbeat stalled — sleep wakeups and BSP detectors dead ===
[    1.000000] CRIT   [kernel] === END WATCHDOG ===",
        );
        check_report(Arch::Riscv64, Victim::Bsp, 0, &report, HALT_LOOP).unwrap();
        // The AP detector's report does not pass for the BSP's.
        assert!(check_report(Arch::Riscv64, Victim::Ap, 0, &report, HALT_LOOP).is_err());
        // An x86-64 report needs the frame this one lacks.
        assert!(check_report(Arch::X86_64, Victim::Bsp, 0, &report, HALT_LOOP).is_err());
    }
}
