// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/commands/test/zicfiss.rs

//! `cargo xtask test zicfiss`: the kernel's Zicfiss supervisor shadow stacks, on
//! riscv64 under TCG. On a CPU that has them, a kernel return address changed in
//! memory raises a software-check exception instead of being followed; on a
//! CPU that has not, the same kernel runs without them
//! (core/kernel/docs/return-address-integrity.md).
//!
//! Two boots of the current sysroot, which must hold the composed ktest
//! bundle (`cargo xtask mkdisk --harness ktest`):
//!
//! 1. With `zicfiss=on` and QEMU's gdbstub, wait for ktest to start with
//!    shadow stacks on, stop a CPU where `syscall::dispatch` reloads its return
//!    address, overwrite the saved address in memory, and let it run. The
//!    kernel must report a software-check exception with the shadow-stack
//!    code at an address in `dispatch`. The kernel's tables, read from
//!    physical memory at the `satp` the report prints, must then map the
//!    page of the reported `ssp` as a shadow-stack page: QEMU does not fault
//!    a push to an ordinary page, so no boot shows that by itself.
//! 2. With `zicfiss=off`, run ktest to its pass marker without shadow stacks.
//!
//! ktest passing on shadow stacks is what the cell's own boot shows: every
//! riscv64 launch has `zicfiss=on` unless it asks otherwise
//! ([`RiscvZicfiss`]).

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::Duration;

use crate::arch::Arch;
use crate::commands::test::cases::CaseArgs;
use crate::commands::test::cet::{corrupted, dispatch_span};
use crate::context::Context;
use crate::error::{Context as _, Result, bail};
use crate::guest::Guest;
use crate::qemu::{
    Firmware, GdbMode, InterruptRemapping, Iommu, QemuDisplay, QemuLaunchSpec, RiscvMmu,
    RiscvZicfiss, RiscvZkr, X86Paging, X86ShadowStack, build_qemu_argv,
    validate_sysroot_for_launch,
};
use crate::qemu_gdb::{Span, Stub, field_hex, stop_thread};
use crate::socket_dir::SocketDir;
use crate::util::{require_tool, step};
use object::{Object as _, ObjectSection as _};

/// The kernel's line once shadow stacks are on (`kernel_entry_post_rebase`).
const ON_MARKER: &str = "shadow stacks: on";

/// The bootloader's hart-capability field when the CPU has no Zicfiss.
const NO_ZICFISS: &str = "zicfiss=false";

/// The kernel's serial-only layout line.
const KASLR_MARKER: &str = "kaslr: slide=";

/// ktest's first line, by which the system is making system calls.
const KTEST_STARTED: &str = "[ktest] starting";

/// ktest's terminal pass marker, and the lines that end a boot as a failure.
const PASS_MARKER: &str = "[ktest] ALL TESTS PASSED";
const FAIL_MARKERS: [&str; 4] = ["SOME TESTS FAILED", EXCEPTION_MARKER, FATAL_MARKER, "PANIC"];

/// The kernel's exception report line, the fault the test expects, and the
/// line that ends the report (`crate::fatal`).
const EXCEPTION_MARKER: &str = "KERNEL EXCEPTION";
const SOFTWARE_CHECK: &str = "(scause=0x12)";
const FATAL_MARKER: &str = "FATAL:";

/// `stval` of a software-check exception a shadow-stack mismatch raises.
const SHADOW_STACK_FAULT: u64 = 3;

/// Budget for boot 2's ktest run, and for boot 1 to reach ktest.
const BOOT_TIMEOUT: Duration = Duration::from_mins(10);

/// Budget for one gdbstub reply, the breakpoint's hit included.
const ANSWER_TIMEOUT: Duration = Duration::from_mins(1);

/// How long the host waits for the report of the changed return.
const FAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// The `riscv64` GDB register numbers of the stack pointer and the pc.
const SP: usize = 2;
const PC: usize = 32;

/// A Sv39, Sv48 or Sv57 page-table entry's bits.
const PTE_V: u64 = 1 << 0;
const PTE_R: u64 = 1 << 1;
const PTE_W: u64 = 1 << 2;
const PTE_X: u64 = 1 << 3;
const PTE_U: u64 = 1 << 4;
/// The bits of an entry and of `satp` that hold a physical page number, moved
/// down.
const PPN: u64 = (1 << 44) - 1;

pub fn run(ctx: &Context, args: &CaseArgs) -> Result<()>
{
    validate_sysroot_for_launch(ctx, Arch::Riscv64)?;
    let kernel_path = ctx.sysroot_efi_seraph().join("kernel");
    let kernel = std::fs::read(&kernel_path)
        .with_context(|| format!("reading {}", kernel_path.display()))?;
    let dispatch = dispatch_span(&kernel)
        .and_then(|span| Ok((span, return_reloads(code_at(&kernel, span)?, span.start))))
        .with_context(|| format!("finding syscall::dispatch in {}", kernel_path.display()))?;
    // Held until the case returns, after its last QEMU has exited.
    let _host = crate::host_lock::admit_boot(ctx, &args.host, args.cpus, 1)?;

    corrupt_boot(ctx, args, dispatch.0, &dispatch.1).context("boot 1, a changed return address")?;
    step("Zicfiss boot 1: a changed return address raised the software-check exception");
    off_boot(ctx, args).context("boot 2, ktest without Zicfiss")?;
    step("Zicfiss shadow-stack test: PASS (software check on a changed return; ktest without)");
    Ok(())
}

/// Boot the current sysroot on a CPU with or without Zicfiss.
fn launch(ctx: &Context, args: &CaseArgs, zicfiss: RiscvZicfiss, gdb: GdbMode<'_>)
-> Result<Guest>
{
    let firmware = Firmware::prepare(ctx, Arch::Riscv64)?;
    let vars = firmware.launch_vars()?;
    let disk_path = ctx.disk_image();
    let qemu_args = build_qemu_argv(&QemuLaunchSpec {
        arch: Arch::Riscv64,
        disk_path: &disk_path,
        disk_block_size: crate::disk::logical_block_size(&disk_path)?,
        second_disk: None,
        firmware_code_path: &firmware.code,
        firmware_vars_path: vars.path(),
        smm: false,
        cpus: args.cpus,
        threads_per_core: 1,
        numa_nodes: 1,
        mem_mib: args.mem,
        display: QemuDisplay::Headless,
        gdb,
        qmp_socket: None,
        qmp_wait: false,
        vmgenid_guid: Some("auto"),
        incoming: None,
        riscv_mmu: RiscvMmu::Sv48,
        riscv_zkr: RiscvZkr::On,
        riscv_zicfiss: zicfiss,
        idle_wait: crate::qemu::IdleWait::Off,
        x86_paging: X86Paging::Four,
        x86_shadow_stack: X86ShadowStack::Off,
        iommu: Iommu::Attached,
        interrupt_remapping: InterruptRemapping::for_sysroot(ctx),
        debug_port: None,
        test_devices: false,
        hotplug_port: None,
    })?;
    let child = Command::new(require_tool(Arch::Riscv64.qemu_binary())?)
        .args(&qemu_args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("spawning {}", Arch::Riscv64.qemu_binary()))?;
    Ok(Guest::from_child(child)?.holding(vars))
}

/// Boot 1: change a `dispatch` return address and expect the exception, on a
/// shadow stack the kernel mapped as one.
fn corrupt_boot(ctx: &Context, args: &CaseArgs, dispatch: Span, reloads: &[Reload]) -> Result<()>
{
    // Declared before the launch, so it is removed after QEMU is reaped.
    let sockets = SocketDir::create()?;
    let sock = sockets.socket("zicfiss.gdb")?;
    step(&format!(
        "Launching QEMU for the Zicfiss boot (gdbstub on {})",
        sock.display()
    ));
    let mut guest = launch(ctx, args, RiscvZicfiss::On, GdbMode::Unix(&sock))?;
    let result = (|| {
        let lines = guest.collect_until_any(&[KTEST_STARTED, FATAL_MARKER], BOOT_TIMEOUT)?;
        let slide = check_started(&lines)?;
        let from = change_one_return(&sock, reloads, slide)?;
        step(&format!(
            "Changed the saved return address {from:#x} of syscall::dispatch; waiting for the \
             software-check exception"
        ));
        let report = guest.collect_until(FATAL_MARKER, FAULT_TIMEOUT)?;
        let fault = check_fault(&report, dispatch.slid(slide))?;
        let mut stub = Stub::connect(&sock, ANSWER_TIMEOUT)?;
        stub.expect_ok(b"Qqemu.PhyMemMode:1")?;
        let leaf = leaf_of(fault.satp, fault.ssp, |phys| stub.read_u64(phys))?;
        check_leaf(fault.ssp, leaf)
    })();
    guest.shutdown();
    result
}

/// Boot 2: ktest to its pass marker on a CPU without Zicfiss.
fn off_boot(ctx: &Context, args: &CaseArgs) -> Result<()>
{
    step("Launching QEMU for the ktest boot without Zicfiss");
    let mut guest = launch(ctx, args, RiscvZicfiss::Off, GdbMode::Off)?;
    let mut ends = vec![PASS_MARKER];
    ends.extend(FAIL_MARKERS);
    let lines = guest.collect_until_any(&ends, BOOT_TIMEOUT);
    guest.shutdown();
    check_off(&lines?)
}

/// Boot 2's verdict on its lines, the last of them the end marker.
fn check_off(lines: &[String]) -> Result<()>
{
    let last = lines.last().map_or("", String::as_str);
    if !lines.iter().any(|l| l.contains(NO_ZICFISS))
    {
        bail!("the bootloader did not report a CPU without Zicfiss (`{NO_ZICFISS}`)");
    }
    if lines.iter().any(|l| l.contains(ON_MARKER))
    {
        bail!("the kernel turned shadow stacks on on a CPU without Zicfiss");
    }
    if !last.contains(PASS_MARKER)
    {
        bail!("ktest did not pass without shadow stacks: {last}");
    }
    Ok(())
}

/// Boot 1's lines up to ktest's start: shadow stacks on, no fault yet, and
/// the KASLR slide.
fn check_started(lines: &[String]) -> Result<u64>
{
    if let Some(fault) = lines
        .iter()
        .find(|l| l.contains(EXCEPTION_MARKER) || l.contains(FATAL_MARKER))
    {
        bail!("the kernel faulted before ktest started: {fault}");
    }
    if !lines.iter().any(|l| l.contains(ON_MARKER))
    {
        bail!("the kernel did not turn shadow stacks on (no `{ON_MARKER}` line)");
    }
    lines
        .iter()
        .find_map(|l| field_hex(l, KASLR_MARKER))
        .context("no `kaslr: slide=` line before ktest started")
}

/// Stop the VM where a CPU reloads `dispatch`'s return address, at one of
/// `reloads` slid by `slide`, overwrite the address on its stack, and
/// resume. Returns the address overwritten.
fn change_one_return(sock: &Path, reloads: &[Reload], slide: u64) -> Result<u64>
{
    // Connecting stops the VM; detaching resumes it.
    let mut stub = Stub::connect(sock, ANSWER_TIMEOUT)?;
    stub.request(b"?")?;
    for reload in reloads
    {
        let at = reload.address.wrapping_add(slide);
        stub.expect_ok(format!("Z1,{at:x},2").as_bytes())?;
    }
    let stop = stub.request(b"c")?;
    let thread = stop_thread(&stop).with_context(|| {
        format!(
            "the stop reply `{}` names no thread",
            String::from_utf8_lossy(&stop)
        )
    })?;
    stub.expect_ok(format!("Hg{thread:x}").as_bytes())?;
    let pc = stub.read_register(PC)?;
    let reload = reloads
        .iter()
        .find(|reload| reload.address.wrapping_add(slide) == pc)
        .with_context(|| format!("the VM stopped at {pc:#x}, not at a reload of dispatch's"))?;
    let slot = stub.read_register(SP)?.wrapping_add(reload.offset);
    let from = stub.read_u64(slot)?;
    stub.write_u64(slot, corrupted(from))?;
    for reload in reloads
    {
        let at = reload.address.wrapping_add(slide);
        stub.expect_ok(format!("z1,{at:x},2").as_bytes())?;
    }
    stub.detach()?;
    Ok(from)
}

/// An instruction that loads the return address from `offset(sp)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Reload
{
    address: u64,
    offset: u64,
}

/// The bytes of `span` in the kernel image `data`.
fn code_at(data: &[u8], span: Span) -> Result<&[u8]>
{
    let file = object::File::parse(data).context("parsing the kernel ELF")?;
    for section in file.sections()
    {
        let len = span.end.wrapping_sub(span.start);
        if let Some(code) = section.data_range(span.start, len)?
        {
            return Ok(code);
        }
    }
    bail!("no section holds {:#x}..{:#x}", span.start, span.end)
}

/// Every `ld ra, offset(sp)` of `code`, the instructions at `start`.
fn return_reloads(code: &[u8], start: u64) -> Vec<Reload>
{
    let mut out = Vec::new();
    let mut address = start;
    let mut rest = code;
    while let Some((half, tail)) = rest.split_first_chunk::<2>()
    {
        let half = u16::from_le_bytes(*half);
        let mut offset = None;
        let mut len = 2;
        rest = tail;
        if half & 3 == 3
        {
            let Some((upper, tail)) = tail.split_first_chunk::<2>()
            else
            {
                break;
            };
            // ld ra, imm(sp): the opcode, rd, funct3 and rs1.
            if half == 0x3083 && upper[0] & 0xf == 1
            {
                offset = Some(u64::from(u16::from_le_bytes(*upper) >> 4));
            }
            len = 4;
            rest = tail;
        }
        else if half & 0xef83 == 0x6082
        {
            // c.ldsp ra: imm[5] at bit 12, imm[4:3] at 5, imm[8:6] at 2.
            let half = u64::from(half);
            offset = Some(
                (((half >> 12) & 1) << 5) | (((half >> 5) & 3) << 3) | (((half >> 2) & 7) << 6),
            );
        }
        if let Some(offset) = offset
        {
            out.push(Reload { address, offset });
        }
        address = address.wrapping_add(len);
    }
    out
}

/// What boot 1 reads from the exception report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Fault
{
    satp: u64,
    ssp: u64,
}

/// Boot 1's verdict on the kernel's exception report: a shadow-stack
/// software-check exception at a `sepc` inside `dispatch` (its runtime span).
fn check_fault(report: &[String], dispatch: Span) -> Result<Fault>
{
    let start = report
        .iter()
        .position(|l| l.contains(EXCEPTION_MARKER))
        .with_context(|| format!("no exception report: {}", report.join(" | ")))?;
    let lines = report.get(start..).unwrap_or_default();
    let exception = lines.first().map_or("", String::as_str);
    if !exception.contains(SOFTWARE_CHECK)
    {
        bail!("the fault is not a software check `{SOFTWARE_CHECK}`: {exception}");
    }
    let field = |key: &str| {
        lines
            .iter()
            .find_map(|l| field_hex(l, key))
            .with_context(|| format!("the exception report has no `{key}`"))
    };
    let stval = field("stval=")?;
    if stval != SHADOW_STACK_FAULT
    {
        bail!("the software check is not a shadow-stack mismatch: stval={stval:#x}");
    }
    let sepc = field("sepc=")?;
    if !dispatch.contains(sepc)
    {
        bail!(
            "the exception's sepc {sepc:#x} is outside syscall::dispatch ({:#x}..{:#x})",
            dispatch.start,
            dispatch.end
        );
    }
    Ok(Fault {
        satp: field("satp=")?,
        ssp: field("ssp=")?,
    })
}

/// A leaf of the page tables, and the level it lies at (0: a 4 KiB page).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Leaf
{
    level: u32,
    entry: u64,
}

/// The leaf that maps `virt` in the tables `satp` names, each entry read by
/// `read` at its physical address.
fn leaf_of(satp: u64, virt: u64, mut read: impl FnMut(u64) -> Result<u64>) -> Result<Leaf>
{
    // The levels, each with the bit its index starts at in an address.
    const LEVELS: [(u32, u32); 5] = [(4, 48), (3, 39), (2, 30), (1, 21), (0, 12)];

    let top = match satp >> 60
    {
        8 => 2,
        9 => 3,
        10 => 4,
        mode => bail!("satp {satp:#x} names no paging mode the kernel uses ({mode})"),
    };
    let mut table = satp & PPN;
    for (level, shift) in LEVELS.into_iter().filter(|&(level, _)| level <= top)
    {
        let index = (virt >> shift) & 0x1ff;
        let entry = read((table << 12) | (index << 3))?;
        if entry & PTE_V == 0
        {
            bail!("{virt:#x} is not mapped: entry {entry:#x} at level {level}");
        }
        if entry & (PTE_R | PTE_W | PTE_X) != 0
        {
            return Ok(Leaf { level, entry });
        }
        table = (entry >> 10) & PPN;
    }
    bail!("{virt:#x} has a table entry at the last level")
}

/// Fail unless `leaf`, which maps `ssp`, is a 4 KiB supervisor shadow-stack
/// page: writable, and neither readable nor executable.
fn check_leaf(ssp: u64, leaf: Leaf) -> Result<()>
{
    if leaf.level != 0 || leaf.entry & (PTE_R | PTE_W | PTE_X | PTE_U) != PTE_W
    {
        bail!(
            "ssp {ssp:#x} is on no shadow-stack page: leaf {:#x} at level {}",
            leaf.entry,
            leaf.level
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests
{
    use super::*;

    fn lines(text: &str) -> Vec<String>
    {
        text.lines().map(str::to_owned).collect()
    }

    const DISPATCH: Span = Span {
        start: 0xffff_ffff_8002_8be4,
        end: 0xffff_ffff_8002_a000,
    };

    fn report(scause: &str, sepc: &str, stval: &str) -> Vec<String>
    {
        lines(&format!(
            "[ktest] a line of another CPU\n\
             [    9.000000] EMERG  [kernel] KERNEL EXCEPTION: cpu=1 cause=software check \
             (scause={scause})\n\
             [    9.000000] EMERG  [kernel]   sepc={sepc}  stval={stval}\n\
             [    9.000000] EMERG  [kernel]   sstatus=0x200000120\n\
             [    9.000000] EMERG  [kernel]   satp=0x9000000000081234\n\
             [    9.000000] EMERG  [kernel]   ssp=0xffff800084321fe0\n\
             [    9.000000] EMERG  [kernel] FATAL: unhandled kernel exception"
        ))
    }

    // Defect caught: a fault of another kind, or at another place, taken for
    // the shadow stack's refusal of the changed return address.
    #[test]
    fn only_a_shadow_stack_fault_inside_dispatch_passes()
    {
        let inside = "0xffffffff80028c6c";
        assert_eq!(
            check_fault(&report("0x12", inside, "0x3"), DISPATCH).unwrap(),
            Fault {
                satp: 0x9000_0000_0008_1234,
                ssp: 0xffff_8000_8432_1fe0
            }
        );
        // A page fault, a landing-pad fault, and a fault elsewhere.
        for (scause, sepc, stval) in [
            ("0xf", inside, "0x3"),
            ("0x12", inside, "0x2"),
            ("0x12", "0xffffffff8002a000", "0x3"),
        ]
        {
            check_fault(&report(scause, sepc, stval), DISPATCH).unwrap_err();
        }
        check_fault(&lines("FATAL: something else"), DISPATCH).unwrap_err();
    }

    // Defect caught: a boot whose shadow stacks are off passing, or a slide
    // read from a boot that already faulted.
    #[test]
    fn the_started_boot_gives_the_slide_once_shadow_stacks_are_on()
    {
        let kaslr = "[1.0] INFO   [kernel] kaslr: slide=0x47600000 image_base=0xffffffffc7600000";
        let on = "[1.0] INFO   [kernel] shadow stacks: on";
        let start = "[1.0] INFO   [ktest] starting";
        let started = lines(&format!("{kaslr}\n{on}\n{start}"));
        assert_eq!(check_started(&started).unwrap(), 0x4760_0000);
        check_started(&lines(&format!("{kaslr}\n{start}"))).unwrap_err();
        check_started(&lines(&format!("{on}\n{start}"))).unwrap_err();
        check_started(&lines(&format!("{kaslr}\n{on}\nFATAL: x"))).unwrap_err();
    }

    // Defect caught: a boot that never lost Zicfiss, or that failed, counted as
    // the boot without it.
    #[test]
    fn the_boot_without_zicfiss_passes_only_without_shadow_stacks()
    {
        let caps = "[--------] boot: hart caps: sstc=true, zicfiss=false";
        let pass = "[ktest] ALL TESTS PASSED";
        check_off(&lines(&format!("{caps}\n{pass}"))).unwrap();
        check_off(&lines(pass)).unwrap_err();
        check_off(&lines(&format!("{caps}\nshadow stacks: on\n{pass}"))).unwrap_err();
        check_off(&lines(&format!("{caps}\n[ktest] SOME TESTS FAILED"))).unwrap_err();
    }

    // Defect caught: the return address overwritten in the wrong slot, so
    // the function returns as before and no fault comes.
    #[test]
    fn the_reloads_of_the_return_address_are_found()
    {
        let mut code = Vec::new();
        // c.sspush ra; c.sdsp ra, 248(sp); ld a0, 8(sp); c.ldsp ra, 248(sp).
        for half in [0x6081u16, 0xfd86, 0x3503, 0x0081, 0x70ee]
        {
            code.extend(half.to_le_bytes());
        }
        // ld ra, 1000(sp); c.ldsp s0, 240(sp); ld ra, 8(a0).
        for half in [0x3083u16, 0x3e81, 0x740e, 0x3083, 0x0085]
        {
            code.extend(half.to_le_bytes());
        }
        assert_eq!(
            return_reloads(&code, 0x1000),
            [
                Reload {
                    address: 0x1008,
                    offset: 248
                },
                Reload {
                    address: 0x100a,
                    offset: 1000
                }
            ]
        );
    }

    /// A physical memory of page tables: the entry at each address named.
    fn walk(satp: u64, virt: u64, memory: &[(u64, u64)]) -> Result<Leaf>
    {
        leaf_of(satp, virt, |phys| {
            Ok(memory
                .iter()
                .find(|&&(at, _)| at == phys)
                .map_or(0, |&(_, entry)| entry))
        })
    }

    // Defect caught: a shadow stack on an ordinary page, which QEMU lets the
    // kernel push to, passing for a protected one.
    #[test]
    fn only_a_shadow_stack_leaf_of_4_kib_passes()
    {
        // Sv48: indices 256, 1, 2 and 3 through the tables at 0x1000 to 0x4000.
        let virt = 0xffff_8000_4040_3ff8;
        let table = |phys: u64| (phys >> 12 << 10) | PTE_V;
        let tables = |leaf| {
            [
                (0x1000 + 256 * 8, table(0x2000)),
                (0x2000 + 8, table(0x3000)),
                (0x3000 + 2 * 8, table(0x4000)),
                (0x4000 + 3 * 8, leaf),
            ]
        };
        let satp = (9 << 60) | 1;
        let shadow = 0xc7 & !PTE_R | PTE_V;
        let leaf = walk(satp, virt, &tables(shadow)).unwrap();
        assert_eq!(
            leaf,
            Leaf {
                level: 0,
                entry: shadow
            }
        );
        check_leaf(virt, leaf).unwrap();
        // An ordinary page, a read-only one, and a user shadow stack.
        for entry in [0xc7, 0x43, shadow | PTE_U]
        {
            check_leaf(virt, walk(satp, virt, &tables(entry)).unwrap()).unwrap_err();
        }
        // The same encoding on a 2 MiB page, and no mapping at all.
        let mut large = tables(0);
        large[2].1 = shadow;
        check_leaf(virt, walk(satp, virt, &large).unwrap()).unwrap_err();
        walk(satp, virt, &tables(0)).unwrap_err();
        walk(0, virt, &tables(shadow)).unwrap_err();
    }
}
