// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/arch/x86_64/idt.rs

//! Interrupt Descriptor Table for x86-64.
//!
//! Provides:
//! - A 256-entry IDT in BSS.
//! - Naked ISR stubs for exception vectors 0–31 (macro-generated).
//! - Stubs for the APIC timer (vector 32) and spurious (vector 255).
//! - A common terminal exception path that kills the faulting thread for a
//!   userspace fault, and prints diagnostics and halts this CPU for a kernel
//!   fault or for a hardware NMI, `#DF` or `#MC` from either ring.
//!
//! Every ring-3 entry at which a thread can be stopped (exception, `#PF`, and
//! ring-3 IRQ; a ring-3 NMI is terminal or returns) builds the one canonical
//! [`TrapFrame`] on the kernel stack via `tf_build_asm` and writes it back on
//! exit via `tf_restore_asm` (inside `tf_resume_asm` for the normal stubs,
//! `paranoid_exit_asm` for the paranoid ones); the fault redirect points
//! `tcb->trap_frame` at that live frame with no copy. See the "Unified entry
//! frame" section.
//!
//! # Entry and exit discipline
//! Every stub that runs kernel code clears DF and AC (`cld`, `clac`) on entry and
//! runs that code on the kernel GS base; in debug builds the exception, `#PF`,
//! and IRQ handler bodies assert AC, DF and TF clear first
//! (`cpu::debug_assert_kernel_entry_flags`). The normal stubs swap GS when the saved
//! CS is ring 3 (`entry_swapgs_asm` / `exit_swapgs_asm`, and the ring-3 path of
//! `common_irq_trampoline`). The paranoid stubs (NMI, `#DB`, `#DF`, `#MC`) can
//! arrive between a ring-3 entry and its `swapgs`, so they decide the swap from
//! `IA32_GS_BASE` instead (`paranoid_entry_asm` / `paranoid_exit_asm`). Every
//! entry-side swap decision is followed by `lfence`. The spurious-interrupt stub
//! (vector 255) runs only `iretq`: it executes no kernel code, touches no GS
//! state, and loads nothing but the frame the CPU pushed, so it needs no
//! transient-execution control. Every other stub, from ring 3, runs the entry
//! routine (`IBRS`, the IBPB and the fill after it, and the branch history
//! clearing) before its handler, the paranoid ones the IBPB from ring 0 as well, and
//! the `IA32_SPEC_CTRL` write and `VERW` before its `iretq`, where the
//! selection asks for them (`enter_from_user_asm`, `tf_resume_asm`, `exit_swapgs_asm`,
//! `paranoid_entry_asm`, `paranoid_exit_asm`;
//! core/kernel/docs/transient-execution.md § Controls).
//!
//! # Exception vector groups
//! Vectors with a hardware-pushed error code: 8, 10, 11, 12, 13, 14, 17, 21, 29, 30.
//! All others: a dummy 0 is pushed by the stub to keep the frame layout uniform.
//!
//! # IST assignments
//! - Vector 8  (Double Fault): IST1
//! - Vector 18 (Machine Check): IST1
//! - Vector 2  (NMI):          IST2
//!
//! # Modification notes
//! - Device IRQs need no per-device code here: every device vector
//!   (`ioapic::DEVICE_VECTOR_BASE..=ioapic::DEVICE_VECTOR_LAST`) has a generated stub
//!   (`device_irq_stubs`), and `irq_dispatch` passes the vector's slot entry in this
//!   CPU's row (`ioapic::slot_for_vector`) to `irq::dispatch_device_irq`, which names
//!   an I/O-APIC-routed line, a message-signaled target, or no source.
//! - To change IST assignments: change the `ist` argument of that vector's
//!   `set(vector, stub, ist)` call in `init()` and ensure the matching IST stack
//!   is configured in the TSS. Vector 3 (`#BP`) has no `set` call: `init()`
//!   installs it directly, with DPL 3, so a user `int3` reaches it.

#![cfg_attr(
    not(test),
    expect(
        clippy::cast_possible_truncation,
        reason = "every narrowing cast here is bounded — the IDTR limit (256 * 16 - 1 fits u16), \
                  the masked/shifted handler-offset splits in `IdtEntry::new`, the \
                  probe table's limit and the masked/shifted MSR value halves in \
                  `msr_recovering`, and the \
                  device-range vector-to-u8 cast in `irq_dispatch`; the code it covers is compiled \
                  out of the host test build, so the lint fires outside it alone"
    )
)]

use super::gdt::KERNEL_CS;
use super::trap_frame::TrapFrame;
#[cfg(not(test))]
use crate::fatal;
use crate::klog::Level;
#[cfg(not(test))]
use crate::mm::paging::UserAccess;

// ── IdtEntry ──────────────────────────────────────────────────────────────────

/// A single 128-bit (16-byte) IDT gate descriptor.
///
/// Encodes the handler offset (split into three parts), code segment selector,
/// IST index, gate type, DPL, and present bit.
#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct IdtEntry
{
    /// Handler offset bits [15:0].
    offset_low: u16,
    /// Code segment selector (must be a 64-bit code segment).
    selector: u16,
    /// IST index (bits [2:0]); 0 = use RSP from TSS, 1–7 = IST stack.
    ist: u8,
    /// Type and attributes: P | DPL | 0 | `gate_type`.
    type_attr: u8,
    /// Handler offset bits [31:16].
    offset_mid: u16,
    /// Handler offset bits [63:32].
    offset_high: u32,
    /// Reserved, must be zero.
    _reserved: u32,
}

impl IdtEntry
{
    /// Construct a present interrupt gate pointing to `handler`.
    ///
    /// - `ist`: 0 = use RSP0 from TSS, 1–7 = use IST[ist] from TSS.
    /// - `dpl`: descriptor privilege level (0 for kernel-only gates).
    /// - Type = 0xE (64-bit interrupt gate, clears IF on entry).
    pub fn new(handler: u64, ist: u8, dpl: u8) -> Self
    {
        Self {
            offset_low: (handler & 0xFFFF) as u16,
            selector: KERNEL_CS,
            ist: ist & 0x7,
            // P=1, DPL, 0, type=0xE (64-bit interrupt gate)
            type_attr: 0x80 | ((dpl & 3) << 5) | 0x0E,
            offset_mid: ((handler >> 16) & 0xFFFF) as u16,
            offset_high: (handler >> 32) as u32,
            _reserved: 0,
        }
    }
}

// ── IDT storage ───────────────────────────────────────────────────────────────

/// 256-entry IDT in BSS. 256 is the whole x86 vector space (vectors are 8-bit).
///
/// Written only during single-threaded boot init.
#[cfg(not(test))]
static mut IDT: [IdtEntry; 256] = [IdtEntry {
    offset_low: 0,
    selector: 0,
    ist: 0,
    type_attr: 0,
    offset_mid: 0,
    offset_high: 0,
    _reserved: 0,
}; 256];

// ── IDTR ──────────────────────────────────────────────────────────────────────

#[repr(C, packed)]
struct Idtr
{
    limit: u16,
    base: u64,
}

// ── Unified entry frame ─────────────────────────────────────────────────────
//
// Every ring-3 entry at which a thread can be stopped — syscall (syscall.rs),
// exception/#PF, and ring-3 IRQ (a ring-3 NMI is terminal or returns) —
// lands on the one canonical `TrapFrame` (the userspace register ABI). The
// fault redirect points `tcb->trap_frame` at the live on-stack frame directly
// (symmetric with `redirect_user_fault` in
// core/kernel/src/arch/riscv64/interrupts.rs), so there is no
// second frame type and no copy.
//
// The CPU + each stub leave a uniform stub frame on entry to a trampoline
// (S = rsp at the trampoline label):
//
//   [S+0]   vector       (pushed by the stub)
//   [S+8]   error_code   (hardware where the vector has one, else a stub-pushed 0)
//   [S+16]  rip          (hardware)
//   [S+24]  cs           (hardware)
//   [S+32]  rflags       (hardware)
//   [S+40]  rsp          (hardware — always present in long mode)
//   [S+48]  ss           (hardware — always present in long mode)
//
// `tf_build_asm` reserves the 168-byte TrapFrame below this stub frame (leaving
// it intact for `iretq`) and fills it; `tf_resume_asm` writes any handler-edited
// CPU-state back into the stub frame and `iretq`s. The two-word error_code +
// vector stub prologue is load-bearing for 16-byte `call` alignment — see the
// stub macros.
//
// vector/error_code are passed to handlers as arguments, not stored in the
// frame: they are consumed at fault-classification time only. cr2 is read via
// `mov reg, cr2` in the handler. fs_base is zeroed (the authoritative TLS base
// lives in SavedState.fs_base; see trap_frame.rs).

/// Naked-asm fragment: build the canonical [`TrapFrame`] from the stub frame.
///
/// On entry rsp = `S` (stub-frame layout above). Reserves 168 bytes with
/// `sub rsp` and fills every field with explicit `mov`s (the `syscall_entry`
/// pattern — chosen over `push qword ptr [rsp+disp]` because the
/// effective-address timing of an rsp-relative `push` source is error-prone).
/// `rax` is saved first, then reused as the copy scratch. After the fragment
/// rsp = `S-168` = `TrapFrame` base; the stub frame sits at `[rsp+168 ..=
/// rsp+216]`.
///
/// Last, it runs the entry routine from ring 3 ([`enter_from_user_asm`]).
/// A stub that runs it so must have cleared DF and AC and swapped to the
/// kernel GS base first (`entry_swapgs_asm`, or the ring-3 path of
/// `common_irq_trampoline`); a paranoid stub, which decides its swap only
/// after the frame is saved, runs [`tf_save_asm`], [`paranoid_entry_asm`] and
/// then [`enter_from_user_asm`] instead.
#[cfg(not(test))]
macro_rules! tf_build_asm {
    () => {
        concat!(tf_save_asm!(), enter_from_user_asm!())
    };
}

/// Naked-asm fragment: the frame-saving part of [`tf_build_asm`], every
/// `mov` of it and nothing else, so it reads no GS-relative memory and no
/// user memory and runs whatever DF, AC and the GS base are.
#[cfg(not(test))]
macro_rules! tf_save_asm {
    () => {
        concat!(
            "sub rsp, 168\n",
            "mov [rsp + 0], rax\n",
            "mov [rsp + 8], rbx\n",
            "mov [rsp + 16], rcx\n",
            "mov [rsp + 24], rdx\n",
            "mov [rsp + 32], rsi\n",
            "mov [rsp + 40], rdi\n",
            "mov [rsp + 48], rbp\n",
            "mov [rsp + 56], r8\n",
            "mov [rsp + 64], r9\n",
            "mov [rsp + 72], r10\n",
            "mov [rsp + 80], r11\n",
            "mov [rsp + 88], r12\n",
            "mov [rsp + 96], r13\n",
            "mov [rsp + 104], r14\n",
            "mov [rsp + 112], r15\n",
            "mov rax, [rsp + 184]\n", // stub rip
            "mov [rsp + 120], rax\n",
            "mov rax, [rsp + 200]\n", // stub rflags
            "mov [rsp + 128], rax\n",
            "mov rax, [rsp + 208]\n", // stub rsp
            "mov [rsp + 136], rax\n",
            "mov rax, [rsp + 192]\n", // stub cs
            "mov [rsp + 144], rax\n",
            "mov rax, [rsp + 216]\n", // stub ss
            "mov [rsp + 152], rax\n",
            "mov qword ptr [rsp + 160], 0\n", // fs_base
        )
    };
}

/// Naked-asm fragment, run with rsp at the `TrapFrame` base: from ring 3 (the
/// saved CS has a non-zero RPL), call `mitigation::seraph_enter_from_user`,
/// which sets `IBRS`, issues the IBPB and the fill after it, and clears the
/// branch history where the transient-execution selection asks for them,
/// before the trampoline reaches any `ret` or indirect branch
/// (core/kernel/docs/transient-execution.md § Controls). Every stub runs it
/// after its `cld`, `clac` and swap to the kernel GS base, so the routine
/// runs as all kernel code does (§ Entry and exit discipline in the module
/// docs). The call clobbers `rax`, `rcx`, `rdx` and the flags, all saved or
/// dead by then.
#[cfg(not(test))]
macro_rules! enter_from_user_asm {
    () => {
        concat!(
            "test byte ptr [rsp + 144], 0x3\n", // saved CS RPL; 0 => ring 0
            "jz 85f\n",
            "call seraph_enter_from_user\n",
            "85:\n",
        )
    };
}

/// Naked-asm fragment: write the (possibly handler-edited) `TrapFrame`
/// CPU-state back into the stub frame, restore all GPRs from the frame, and drop
/// the frame + stub prologue. Inverse of `tf_build_asm`; rsp on entry =
/// `TrapFrame` base, on exit the stub frame's hardware iret words are at the top
/// of stack. `rax` is the copy scratch, then restored from the frame.
#[cfg(not(test))]
macro_rules! tf_restore_asm {
    () => {
        concat!(
            "mov rax, [rsp + 120]\n", // rip
            "mov [rsp + 184], rax\n",
            "mov rax, [rsp + 128]\n", // rflags
            "mov [rsp + 200], rax\n",
            "mov rax, [rsp + 136]\n", // rsp
            "mov [rsp + 208], rax\n",
            "mov rax, [rsp + 144]\n", // cs
            "mov [rsp + 192], rax\n",
            "mov rax, [rsp + 152]\n", // ss
            "mov [rsp + 216], rax\n",
            "mov rax, [rsp + 0]\n",
            "mov rbx, [rsp + 8]\n",
            "mov rcx, [rsp + 16]\n",
            "mov rdx, [rsp + 24]\n",
            "mov rsi, [rsp + 32]\n",
            "mov rdi, [rsp + 40]\n",
            "mov rbp, [rsp + 48]\n",
            "mov r8, [rsp + 56]\n",
            "mov r9, [rsp + 64]\n",
            "mov r10, [rsp + 72]\n",
            "mov r11, [rsp + 80]\n",
            "mov r12, [rsp + 88]\n",
            "mov r13, [rsp + 96]\n",
            "mov r14, [rsp + 104]\n",
            "mov r15, [rsp + 112]\n",
            "add rsp, 184\n", // drop frame (168) + vector + error_code (16)
        )
    };
}

/// Naked-asm fragment: store `$reg`, the 32-bit register that holds the low
/// half of the user RIP a return to ring 3 resumes at, in this CPU's
/// `PerCpuData::user_resume_pc` (`gs:[{resume_pc}]`, the `resume_pc` operand
/// being `percpu::PERCPU_USER_RESUME_PC_OFFSET`), for the late-tick record's
/// test of a tick taken in ring 3 (`sched::late_tick`).
/// Every return to ring 3 runs it with interrupts off, on the kernel GS base,
/// after its last return work, so the slot always holds the low half of the
/// RIP of this CPU's latest return to ring 3; a stub that returns to ring 0 runs it never, and
/// the paranoid exit only for a ring-3 frame. A host test
/// (`sched::late_tick`'s) counts its uses against the ring-3 return
/// instructions.
#[cfg(not(test))]
macro_rules! user_resume_store_asm {
    ($reg:literal) => {
        concat!("mov gs:[{resume_pc}], ", $reg, "\n")
    };
}
#[cfg(not(test))]
pub(super) use user_resume_store_asm;

/// Naked-asm fragment: disable interrupts and, on a return to ring 3 (the
/// frame's CS at `[rsp + 144]` has a non-zero RPL), store the frame's RIP as
/// this CPU's resume PC ([`user_resume_store_asm`]) and write the user-mode
/// `IA32_SPEC_CTRL` value where the selection asks for it
/// (`mitigation::ibrs_exit_asm`, which clobbers registers the frame restores);
/// then [`tf_restore_asm`], the ring-3 GS exit ([`exit_swapgs_asm`], keyed on
/// the iret frame's CS at `[rsp + 8]`), and `iretq`. The return tail of every
/// trampoline that entered through [`entry_swapgs_asm`].
#[cfg(not(test))]
macro_rules! tf_resume_asm {
    () => {
        concat!(
            "cli\n",
            "test byte ptr [rsp + 144], 0x3\n",
            "jz 86f\n",
            "mov rax, [rsp + 120]\n", // the frame's RIP, restored with the frame below
            user_resume_store_asm!("eax"),
            super::mitigation::ibrs_exit_asm!(),
            "86:\n",
            tf_restore_asm!(),
            exit_swapgs_asm!("8"),
            "iretq\n",
        )
    };
}

/// Naked-asm fragment run first in a trampoline, before any GS-relative access:
/// swap to the kernel GS base when the interrupted context was ring 3 (the saved
/// CS at `[rsp + $cs]` has a non-zero RPL), then clear DF and AC so kernel code
/// runs with the string-instruction direction and SMAP enforcement it expects,
/// whatever the interrupted context set. The `lfence` after the conditional swap
/// keeps a mispredicted branch from running later GS-relative loads
/// speculatively on the wrong base (the SWAPGS speculation pattern,
/// CVE-2019-1125).
///
/// While user code runs the kernel's per-CPU pointer lives in
/// `IA32_KERNEL_GS_BASE` (see `syscall.rs` § Entry contract). A stub that can
/// arrive between a ring-3 entry and its `swapgs` (NMI, `#MC`, `#DF`, `#DB`)
/// cannot trust the saved CS and uses [`paranoid_entry_asm`] instead.
#[cfg(not(test))]
macro_rules! entry_swapgs_asm {
    ($cs:literal) => {
        concat!(
            "test byte ptr [rsp + ",
            $cs,
            "], 0x3\n",
            "jz 81f\n",
            "swapgs\n",
            "81:\n",
            "lfence\n",
            "cld\n",
            "clac\n",
        )
    };
}

/// Naked-asm fragment run last before `iretq`: disable interrupts, then swap back
/// to the user GS base when returning to ring 3 (the iret frame's CS at
/// `[rsp + $cs]` has a non-zero RPL). Interrupts stay off from the swap to the
/// `iretq` (which restores the interrupted context's IF), and the `iretq` itself
/// does not fault. A 64-bit `iretq` raises `#GP` in ring 0 only on a
/// non-canonical return RIP or an invalid CS or SS selector; it does not check
/// the RSP it pops (Intel SDM Vol. 2A, IRET), so a non-canonical user RSP faults
/// in ring 3, at the thread's first stack access. Every ring-3 return carries
/// valid selectors and a canonical user RIP:
///
/// - The selectors are `USER_CS` and `USER_DS`. The kernel writes them in a
///   thread's first frame and in a syscall's. An interrupt or trap from ring 3
///   saves those the last return to ring 3 loaded, by `iretq` from a frame or
///   by `sysretq` from `syscall::STAR_VALUE`, since the GDT gives ring 3 no
///   other code or stack segment.
/// - `SYS_THREAD_WRITE_REGS`, which writes a thread's first frame too,
///   sanitizes the frame via `TrapFrame::sanitize_for_user_resume`.
/// - The RIP the hardware saves on a ring-3 interrupt or trap is canonical
///   because `paging::user_va_top` keeps the top user page unmappable, so no
///   user instruction ends at the canonical boundary, and `syscall_entry`
///   diverts a non-canonical return RIP to a user `#GP` instead of `sysretq`.
///
/// So no stub can enter with a ring-0 frame on the user GS base.
///
/// On the ring-3 path the swap is followed by `mitigation::verw_asm`, the
/// `VERW` of the transient-execution selection, the last memory access before
/// the `iretq`; it clobbers only the flags, which the `iretq` reloads.
#[cfg(not(test))]
macro_rules! exit_swapgs_asm {
    ($cs:literal) => {
        concat!(
            "cli\n",
            "test byte ptr [rsp + ",
            $cs,
            "], 0x3\n",
            "jz 82f\n",
            "swapgs\n",
            super::mitigation::verw_asm!(),
            "82:\n",
        )
    };
}

/// Naked-asm fragment for stubs that can arrive between a ring-3 entry and its
/// `swapgs` (NMI, `#MC`, `#DF`, `#DB`). Runs after [`tf_save_asm`] (the
/// registers it clobbers are saved) and before [`enter_from_user_asm`], so
/// the entry routine runs with DF and AC clear and on the kernel GS base. Decides from the active GS base rather than
/// the saved CS: a user GS base comes only from a flat GDT descriptor (base 0)
/// and is never a kernel-half address (`cpu::enable_smep_smap` keeps
/// `CR4.FSGSBASE` clear on every CPU, so ring 3 has no `wrgsbase`), so a clear
/// sign bit in `IA32_GS_BASE` means the user base is active. Swaps if so and records it in `r12`
/// (callee-saved across the handler call) for [`paranoid_exit_asm`]. Then,
/// where the selection asks for IBRS on entry, it saves the interrupted
/// `IA32_SPEC_CTRL` in `r13` and writes the kernel's value
/// (`mitigation::ibrs_paranoid_entry_asm`): the stub may have interrupted a
/// return after its user-mode write, or an entry before its kernel one. Last,
/// when the stub interrupted ring 0, it issues the IBPB on entry and the fill
/// after it where the selection asks for them (`mitigation::ibpb_asm`): the
/// stub may have interrupted an entry from user mode before its IBPB, and its
/// handler's returns would otherwise take the predictions user mode trained.
/// From ring 3, [`enter_from_user_asm`] after it issues them. The `lfence` after
/// it keeps a mispredicted test of the saved CS or a flag from running on.
#[cfg(not(test))]
macro_rules! paranoid_entry_asm {
    () => {
        concat!(
            "cld\n",
            "clac\n",
            "mov ecx, 0xC0000101\n", // IA32_GS_BASE
            "rdmsr\n",
            "xor r12d, r12d\n",
            "test edx, edx\n",
            "js 83f\n",
            "swapgs\n",
            "mov r12d, 1\n",
            "83:\n",
            "lfence\n", // see `entry_swapgs_asm`
            super::mitigation::ibrs_paranoid_entry_asm!(),
            "test byte ptr [rsp + 144], 0x3\n", // saved CS RPL; 0 => ring 0
            "jnz 78f\n",
            super::mitigation::ibpb_asm!(),
            "78:\n",
            "lfence\n",
        )
    };
}

/// Naked-asm fragment: on a return to ring 3 (the saved CS at `[rsp + 144]`
/// has a non-zero RPL), store the frame's RIP as this CPU's resume PC
/// ([`user_resume_store_asm`]); a stub that interrupted ring 0, possibly between
/// another return's store and its `sysretq` or `iretq`, stores nothing. Then
/// undo [`paranoid_entry_asm`]'s `IA32_SPEC_CTRL` write
/// (`mitigation::ibrs_paranoid_exit_asm`: the user-mode value on a return to
/// ring 3, the saved one otherwise) and its swap (if it swapped), then restore
/// the frame, run `mitigation::verw_asm`, and `iretq`.
///
/// The `VERW` runs on a return to ring 0 as well: a paranoid stub can
/// interrupt a return to user mode after its own `VERW` (an NMI or `#MC`
/// between that `VERW` and the `sysretq` or `iretq`), and the handler's
/// loads would otherwise reach user mode uncleared. The stubs are rare, so the
/// unconditional clear costs little.
#[cfg(not(test))]
macro_rules! paranoid_exit_asm {
    () => {
        concat!(
            "cli\n",
            "test byte ptr [rsp + 144], 0x3\n", // saved CS RPL; 0 => ring 0
            "jz 87f\n",
            "mov rax, [rsp + 120]\n", // the frame's RIP, restored with the frame below
            user_resume_store_asm!("eax"),
            "87:\n",
            super::mitigation::ibrs_paranoid_exit_asm!("144"),
            "test r12, r12\n",
            "jz 84f\n",
            "swapgs\n",
            "84:\n",
            tf_restore_asm!(),
            super::mitigation::verw_asm!(),
            "iretq\n",
        )
    };
}

// ── Common exception handler ──────────────────────────────────────────────────

/// The terminal exception path: a fault that no fault handler resolved. Invoked
/// (and never returned from) by [`exception_handler`], [`page_fault_handler`],
/// and the NMI handler once they determine the fault is unrecoverable, and by
/// `syscall_entry` (as a user `#GP`) for a non-canonical return RIP that
/// `sysretq` would fault on in ring 0.
///
/// If the fault originated in userspace (CPL != 0), the faulting thread is
/// terminated and a death notification is posted (if bound). If the fault
/// originated in the kernel, or is a hardware NMI, `#DF`, or `#MC` from either
/// ring, diagnostics are printed and this CPU halts (`fatal`); the interrupted
/// thread is not killed and stays `current` here. The other CPUs keep running
/// until one needs this CPU: it acks no further IPI, so the next TLB shootdown
/// that names it ends in the IPI watchdog's `fatal`.
///
/// The dump prints `fault_addr` as `cr2`: the faulting address of a `#PF`, which
/// [`page_fault_handler`] reads from CR2 at the fault's entry, and 0 for every
/// other vector. CR2 is not read here: a page fault delivered to a fault
/// handler that declined it reaches this path only after the thread blocked on
/// the handler, by which time other page faults on the CPU have overwritten
/// CR2.
///
/// # Safety
/// `tf` must point to a valid user-or-kernel [`TrapFrame`] on the current kernel
/// stack; `vector` and `error_code` classify the fault (taken from the stub
/// frame, or synthesized by `syscall_entry` for a non-canonical return RIP).
#[cfg(not(test))]
pub(super) unsafe extern "C" fn common_exception_handler(
    tf: *const TrapFrame,
    vector: u64,
    error_code: u64,
    fault_addr: u64,
) -> !
{
    // SAFETY: tf is valid per this function's contract — built on this kernel
    // stack by an exception trampoline or by syscall_entry's register save.
    let f = unsafe { &*tf };
    let cr2 = fault_addr;

    // Check if the fault came from userspace (CPL 3) or kernel (CPL 0). A
    // hardware NMI, #DF, and #MC take the fatal path whatever ring they
    // interrupted: none is the interrupted thread's own fault to kill it for, a
    // machine check leaves MCG_STATUS.MCIP set (nothing here clears it,
    // and a second one while it is set shuts the processor down), and each
    // runs on an IST stack that the kill path's reschedule cannot leave.
    let is_userspace = (f.cs & 3) != 0 && !matches!(vector, 2 | 8 | 18);

    // Disable interrupts before printing to prevent serial interleaving.
    // SAFETY: ring 0 context; this is a crash path.
    unsafe { super::cpu::disable_interrupts() };

    if is_userspace
    {
        /// `#PF` error code's present bit (Intel SDM Vol 3 §4.7).
        const ERR_PRESENT: u64 = 1 << 0;

        // SAFETY: current_tcb() returns this CPU's running thread; valid in
        // exception context because we entered from a running user thread.
        let tcb = unsafe { crate::syscall::current_tcb() };
        let tid = if tcb.is_null()
        {
            0
        }
        else
        {
            // SAFETY: tcb validated non-null.
            unsafe { (*tcb).thread_id }
        };

        let cpu = super::cpu::current_cpu();
        // The line reaches the kernel log's reader, so it carries the error
        // code the fault message carries: for a page fault at a kernel-half
        // CR2 the present bit would tell which kernel VAs are mapped
        // (core/kernel/docs/cross-boundary-disclosure.md § Kernel console
        // diagnostics).
        let err = if vector == 14 && cr2 >= crate::mm::user_va_top()
        {
            error_code & !ERR_PRESENT
        }
        else
        {
            error_code
        };
        crate::kprintln_fault!(
            warn: "USERSPACE FAULT: tid={} cpu={} cause={} (vec={} err={:#x})",
            tid,
            cpu,
            x86_exception_name(vector),
            vector,
            err,
        );
        // Include fs_base (IA32_FS_BASE) to aid TLS-plumbing diagnosis.
        // SAFETY: interrupts are disabled above; rdmsr on IA32_FS_BASE is
        // always legal in ring 0 and has no side effects.
        let fs_base: u64 = unsafe {
            let low: u32;
            let high: u32;
            core::arch::asm!(
                "rdmsr",
                in("ecx") 0xc000_0100u32,
                out("eax") low,
                out("edx") high,
                options(nomem, nostack, preserves_flags),
            );
            (u64::from(high) << 32) | u64::from(low)
        };
        crate::kprintln_fault!(
            warn: "  rip={:#018x}  cr2={:#018x}  fs_base={:#018x}",
            f.rip,
            cr2,
            fs_base
        );
        dump_x86_regs(f, Level::Warn, crate::klog::print_fault);

        if !tcb.is_null()
        {
            // Commit Exited under the thread's sched_lock and this CPU's
            // scheduler lock, so a concurrent dealloc observes a coherent
            // state. See
            // core/kernel/docs/thread-lifecycle-and-sleep.md § Lifecycle State Machine.
            // The reason (`EXIT_FAULT_BASE + vector`) is written in the same
            // hold. A refusal means the thread is already `Exited` (an
            // object-teardown stop recorded `EXIT_KILLED`, or a
            // `dealloc_object(Thread)` committed `Exited`); the posts below
            // still carry the fault class (no death walk posts `EXIT_KILLED`).
            // A vector is below 256, so the reason stays in the fault range.
            let reason = syscall::EXIT_FAULT_BASE.saturating_add(vector);

            // Terminal fault (no handler bound, or a Kill outcome: the handler
            // replied KILL or its side cancelled the episode; see docs/fault-handling.md
            // § Delivery, Resume, and Kill): record it on the faulting thread's
            // address space before the `Exited` commit, so a holder that reads
            // the thread `Exited` also reads the space ended
            // (core/kernel/docs/syscalls.md § `SYS_CAP_INFO`); its observers are
            // posted below. Reached only on the terminal path; normal
            // thread_exit never lands here.
            // SAFETY: tcb validated non-null.
            let aspace = unsafe { (*tcb).address_space };
            // SAFETY: address_space may be null for kernel threads, which
            // record_aspace_end handles; no death_lock is held.
            let aspace_post = unsafe { crate::sched::record_aspace_end(aspace, reason) };

            // SAFETY: tcb validated non-null.
            let _ = unsafe { crate::sched::exit_current(tcb, reason) };

            // Post death notification if bound (exit_reason = EXIT_FAULT_BASE + vector).
            // SAFETY: tcb is valid; post_death_notification handles null check.
            // No lock is held, and this fault came from ring 3 on the thread's
            // own kernel stack (no IST), so the walk may take interrupts
            // between batches of observers, with preemption disabled: the
            // thread stays on this CPU until the schedule below.
            unsafe {
                crate::sched::post_death_notification(tcb, reason);
            }

            // Notify the address-space observers recorded above with the fault
            // class so procmgr can tear the whole process down.
            // SAFETY: aspace_post comes from this path's record, and the
            // thread has stayed on this CPU since (the post above takes
            // interrupts with preemption disabled); it is now Exited and no
            // lock is held. Its walk takes interrupts the same way.
            unsafe {
                crate::sched::post_aspace_death_notification(&aspace_post);
            }
        }

        // SAFETY: schedule(Requeue::IfRunnable) context-switches away; the exited thread
        // is never re-enqueued.
        unsafe {
            crate::sched::schedule(crate::sched::Requeue::IfRunnable);
        }
        crate::arch::current::cpu::halt_loop();
    }
    let cpu = super::cpu::current_cpu();
    if vector == 18
    {
        // SAFETY: ring 0, interrupts disabled above; the read above needed the
        // per-CPU pointer too.
        unsafe { super::machine_check::report() };
    }
    crate::kprintln_direct!(
        emergency: "KERNEL EXCEPTION: cpu={} cause={} (vec={} err={:#x})",
        cpu,
        x86_exception_name(vector),
        vector,
        error_code,
    );
    // `rip`, `cr2` and the register file can hold kernel VAs, and `fatal`
    // halts only this CPU: serial only
    // (core/kernel/docs/cross-boundary-disclosure.md § Kernel console
    // diagnostics).
    crate::kprintln_serial!(emergency: "  rip={:#018x}  cr2={:#018x}", f.rip, cr2);
    crate::kprintln_direct!(emergency: "  cs={:#x}  rflags={:#018x}", f.cs, f.rflags,);
    dump_x86_regs(f, Level::Emergency, crate::console::print_serial);
    super::shadow_stack::report_registers();
    fatal(
        if (f.cs & 3) != 0
        {
            "hardware NMI or abort taken from ring 3"
        }
        else
        {
            "unhandled kernel exception"
        },
    );
}

/// Generic exception dispatch for vectors routed through
/// [`common_exception_trampoline`] or [`paranoid_exception_trampoline`] (every
/// ring-3-reachable vector except `#PF` and NMI, which have dedicated stubs;
/// `#DB`, `#DF`, and `#MC` take the paranoid trampoline).
///
/// A userspace exception whose thread has a bound fault handler is redirected to
/// it ([`redirect_user_exception`]); on a resume reply this returns and the
/// trampoline's `iretq` resumes at the reported pointer: it re-executes a
/// faulting instruction, continues after a trapping one (`#BP`, `#DB`), or
/// continues from a handler-modified PC. Every other case — no/declined handler, the
/// non-restartable abort vectors, or any kernel exception — is handed to the
/// diverging [`common_exception_handler`], so this returns only on a
/// resolved-and-resumed userspace fault.
///
/// Mirrors the call-from-naked-asm pattern of [`page_fault_handler`]: the
/// trampoline upholds the precondition that `tf` is a valid, writable
/// [`TrapFrame`] on the current stack, so this is a safe `extern "C"` fn.
/// `vector`/`error_code` are the trap metadata from the stub frame. A return
/// to ring 3 runs the return work, whose preemption decision follows [`resolve_exception`]
/// (`sched::exception_return_work`), since fault delivery can link a
/// thread on this CPU and absorb a wake IPI in a preemption-disabled window.
#[cfg(not(test))]
extern "C" fn exception_handler(tf: *mut TrapFrame, vector: u64, error_code: u64)
{
    // SAFETY: tf is constructed by common_exception_trampoline or
    // paranoid_exception_trampoline on this stack; a single read.
    let from_user = (unsafe { (*tf).cs } & 3) != 0;
    resolve_exception(tf, vector, error_code);
    if from_user
    {
        let deliver = || {
            // A pending run-limit fault, then an upcall
            // (core/kernel/docs/scheduler.md § Run Limit).
            // SAFETY: ring-3 origin, so tf is the thread's live user frame
            // on its kernel stack; no lock is held, IF=0.
            unsafe { crate::sched::run_limit::deliver_at_interrupt(tf) };
            // SAFETY: as for the delivery above.
            unsafe { crate::ipc::upcall::deliver_at_interrupt(tf) };
        };
        // SAFETY: the end of an exception from ring 3 that resolve_exception
        // resumed, on the thread's kernel stack (#DF and #MC, on IST1, never
        // return), its frame published; no lock is held, IF=0.
        unsafe { crate::sched::exception_return_work(deliver) };
    }
}

/// [`exception_handler`]'s body: returns only when the thread resumes at the
/// frame, every other case diverging.
#[cfg(not(test))]
fn resolve_exception(tf: *mut TrapFrame, vector: u64, error_code: u64)
{
    super::cpu::debug_assert_kernel_entry_flags();
    // SAFETY: tf is constructed by common_exception_trampoline or
    // paranoid_exception_trampoline on this stack.
    let f = unsafe { &*tf };
    let from_user = (f.cs & 3) != 0;
    // A ring-3 #GP after `gdt::invalidate_all_iopbs` invalidated this CPU's I/O
    // permission bitmap (an IoPort withdrawal, or a bind of another thread):
    // reload the running thread's current bitmap and retry the instruction. A
    // port the thread is granted then succeeds; one it lacks faults again and
    // is handled below.
    // SAFETY: #GP from ring 3, on the thread's kernel stack with interrupts
    // disabled and no lock held.
    if from_user && vector == 13 && unsafe { super::gdt::reload_invalidated_iopb() }
    {
        return;
    }
    // #DF and #MC run on the IST1 stack and are terminal; every other vector's
    // frame from user mode is on the thread's kernel stack.
    if from_user && vector != 8 && vector != 18
    {
        // SAFETY: tf is the live user frame on the current kernel stack.
        unsafe { publish_user_frame(tf) };
    }
    // #DF (8) and #MC (18) are non-restartable aborts; both run on the IST1 stack,
    // which is not re-entrant across the reschedule a redirect performs. They are
    // never delivered to a fault handler, and common_exception_handler halts this
    // CPU for both, whatever ring they interrupted.
    let redirectable = vector != 8 && vector != 18;
    if from_user && redirectable
    {
        // SAFETY: from_user implies a running user thread; current_tcb is valid
        // in exception context (the kill path uses it too).
        let tcb = unsafe { crate::syscall::current_tcb() };
        // SAFETY: tcb is the running user thread; has_handler only reads the
        // atomic binding of the exception class.
        let handler_bound = !tcb.is_null()
            && unsafe { crate::ipc::fault::has_handler(tcb, syscall::FAULT_KIND_EXCEPTION) };
        if handler_bound
        {
            // SAFETY: tf is the live TrapFrame; the redirect points the TCB at it
            // for the block and returns whether to resume.
            if unsafe { redirect_user_exception(tcb, tf, vector, error_code) }
            {
                return;
            }
            // Handler declined (Kill) — fall through to terminate the thread.
        }
        else
        {
            // SAFETY: tcb is the running user thread or null.
            unsafe { crate::ipc::fault::report_unbound_kill(tcb) };
        }
    }

    // Not resumed by a handler — kill (userspace) or fatal (kernel, or #DF/#MC
    // from either ring).
    // SAFETY: tf valid; common_exception_handler never returns.
    unsafe {
        common_exception_handler(tf.cast_const(), vector, error_code, 0);
    }
}

// ── Fault diagnostics ────────────────────────────────────────────────────────

/// Human-readable name for an x86-64 exception vector.
fn x86_exception_name(vector: u64) -> &'static str
{
    match vector
    {
        0 => "#DE divide error",
        1 => "#DB debug",
        2 => "NMI",
        3 => "#BP breakpoint",
        4 => "#OF overflow",
        5 => "#BR bound range",
        6 => "#UD invalid opcode",
        7 => "#NM device not available",
        8 => "#DF double fault",
        10 => "#TS invalid TSS",
        11 => "#NP segment not present",
        12 => "#SS stack fault",
        13 => "#GP general protection",
        14 => "#PF page fault",
        16 => "#MF x87 FP error",
        17 => "#AC alignment check",
        18 => "#MC machine check",
        19 => "#XM SIMD FP error",
        20 => "#VE virtualization",
        21 => "#CP control protection",
        _ => "unknown",
    }
}

/// Dump all general-purpose registers from an x86-64 trap frame through
/// `print`, at the `level` of the report they belong to: `console::print_serial` for a kernel trap, whose registers can hold
/// kernel VAs, and `klog::print_fault` for a user-mode trap, whose registers
/// are the thread's own (core/kernel/docs/cross-boundary-disclosure.md
/// § Kernel console diagnostics).
fn dump_x86_regs(f: &TrapFrame, level: Level, print: fn(Level, core::fmt::Arguments))
{
    print(
        level,
        format_args!(
            "  rax={:#018x}  rbx={:#018x}  rcx={:#018x}  rdx={:#018x}",
            f.rax, f.rbx, f.rcx, f.rdx
        ),
    );
    print(
        level,
        format_args!(
            "  rsi={:#018x}  rdi={:#018x}  rbp={:#018x}  rsp={:#018x}",
            f.rsi, f.rdi, f.rbp, f.rsp
        ),
    );
    print(
        level,
        format_args!(
            "   r8={:#018x}   r9={:#018x}  r10={:#018x}  r11={:#018x}",
            f.r8, f.r9, f.r10, f.r11
        ),
    );
    print(
        level,
        format_args!(
            "  r12={:#018x}  r13={:#018x}  r14={:#018x}  r15={:#018x}",
            f.r12, f.r13, f.r14, f.r15
        ),
    );
}

// ── ISR stub macro ────────────────────────────────────────────────────────────

/// Generate a naked ISR stub for `$vector`.
///
/// If `$has_error_code` is `false`, the stub pushes a dummy 0 before the
/// vector so the stack frame is uniform for `common_exception_trampoline`.
///
/// Stack on entry to the common handler (from RSP downward):
/// ```text
/// [rsp]    vector (u64)
/// [rsp+8]  error_code (u64)   — hardware or dummy
/// [rsp+16] rip / cs / rflags  — hardware
/// ```
macro_rules! isr_stub {
    ($name:ident, $vector:expr, has_error_code = false) => {
        #[cfg(not(test))]
        #[unsafe(naked)]
        unsafe extern "custom" fn $name()
        {
            core::arch::naked_asm!(
                "push 0",                     // dummy error code
                concat!("push ", $vector),    // vector number
                "jmp {handler}",
                handler = sym common_exception_trampoline,
            );
        }
    };
    ($name:ident, $vector:expr, has_error_code = true) => {
        #[cfg(not(test))]
        #[unsafe(naked)]
        unsafe extern "custom" fn $name()
        {
            core::arch::naked_asm!(
                concat!("push ", $vector), // vector number (error code already on stack)
                "jmp {handler}",
                handler = sym common_exception_trampoline,
            );
        }
    };
}

/// Common trampoline: builds the canonical [`TrapFrame`] (`tf_build_asm`),
/// calls [`exception_handler`] with the frame pointer + trap metadata, then —
/// reached only when a userspace exception was redirected to a bound fault
/// handler that resolved it — writes back the (possibly handler-edited) register
/// state and `iretq`s (`tf_resume_asm`), re-executing the faulting instruction
/// (or continuing from a handler-modified PC). Every terminal fault (no/declined
/// handler, or any kernel exception) diverges inside [`exception_handler`] →
/// `common_exception_handler`, so the resume tail is dead for those.
///
/// At entry the stack holds the stub frame (vector + `error_code` + hardware iret
/// frame); the build reserves the `TrapFrame` below it and the resume tail leaves
/// the hardware iret frame at the top of stack for `iretq`.
#[cfg(not(test))]
#[unsafe(naked)]
unsafe extern "custom" fn common_exception_trampoline()
{
    core::arch::naked_asm!(
        concat!(
            entry_swapgs_asm!("24"),
            tf_build_asm!(),
            "mov rdi, rsp\n",          // arg0 = *mut TrapFrame
            "mov rsi, [rsp + 168]\n",  // arg1 = vector
            "mov rdx, [rsp + 176]\n",  // arg2 = error_code
            "call {handler}\n",
            tf_resume_asm!(),
        ),
        handler = sym exception_handler,
        resume_pc = const crate::percpu::PERCPU_USER_RESUME_PC_OFFSET,
    );
}

/// [`common_exception_trampoline`] for the vectors that can arrive between a
/// ring-3 entry and its `swapgs` (`#DB`, `#DF`, `#MC`): identical except that the
/// GS swap is decided by [`paranoid_entry_asm`] / [`paranoid_exit_asm`], after
/// the frame is saved ([`tf_save_asm`]) and before the entry routine
/// ([`enter_from_user_asm`]).
///
/// # Safety
/// Reached only as the jump target of a [`paranoid_isr_stub`] stub, with the
/// vector and error-code words pushed above a hardware interrupt frame; never
/// called directly. The GS decision requires that no user GS base is a
/// kernel-half address (see [`paranoid_entry_asm`]).
#[cfg(not(test))]
#[unsafe(naked)]
unsafe extern "custom" fn paranoid_exception_trampoline()
{
    core::arch::naked_asm!(
        concat!(
            tf_save_asm!(),
            paranoid_entry_asm!(),
            enter_from_user_asm!(),
            "mov rdi, rsp\n",          // arg0 = *mut TrapFrame
            "mov rsi, [rsp + 168]\n",  // arg1 = vector
            "mov rdx, [rsp + 176]\n",  // arg2 = error_code
            "call {handler}\n",
            paranoid_exit_asm!(),
        ),
        handler = sym exception_handler,
        resume_pc = const crate::percpu::PERCPU_USER_RESUME_PC_OFFSET,
    );
}

/// Generate a naked ISR stub that enters through
/// [`paranoid_exception_trampoline`]; otherwise as [`isr_stub`].
///
/// The generated `unsafe extern "custom" fn` is an IDT gate target only: it is
/// never called, and its contract is the hardware interrupt frame it is entered with
/// (`# Safety` of [`paranoid_exception_trampoline`]).
macro_rules! paranoid_isr_stub {
    ($name:ident, $vector:expr, has_error_code = false) => {
        #[cfg(not(test))]
        #[unsafe(naked)]
        unsafe extern "custom" fn $name()
        {
            core::arch::naked_asm!(
                "push 0",                     // dummy error code
                concat!("push ", $vector),    // vector number
                "jmp {handler}",
                handler = sym paranoid_exception_trampoline,
            );
        }
    };
    ($name:ident, $vector:expr, has_error_code = true) => {
        #[cfg(not(test))]
        #[unsafe(naked)]
        unsafe extern "custom" fn $name()
        {
            core::arch::naked_asm!(
                concat!("push ", $vector), // vector number (error code already on stack)
                "jmp {handler}",
                handler = sym paranoid_exception_trampoline,
            );
        }
    };
}

// ── Exception stubs ───────────────────────────────────────────────────────────
// Vectors with hardware error codes: 8, 10, 11, 12, 13, 14, 17, 21, 29, 30.

isr_stub!(isr0, 0, has_error_code = false);
paranoid_isr_stub!(isr1, 1, has_error_code = false); // #DB
// NMI (vector 2) uses nmi_stub instead of the generic isr_stub! — see
// `nmi_stub` below.
isr_stub!(isr3, 3, has_error_code = false);
isr_stub!(isr4, 4, has_error_code = false);
isr_stub!(isr5, 5, has_error_code = false);
isr_stub!(isr6, 6, has_error_code = false);
// #NM: CR0.TS and CR0.EM stay clear, so no instruction raises it; one that
// arrives anyway is an unexpected exception like any other.
isr_stub!(isr7, 7, has_error_code = false);
paranoid_isr_stub!(isr8, 8, has_error_code = true); // Double Fault — IST1
isr_stub!(isr9, 9, has_error_code = false);
isr_stub!(isr10, 10, has_error_code = true);
isr_stub!(isr11, 11, has_error_code = true);
isr_stub!(isr12, 12, has_error_code = true);
isr_stub!(isr13, 13, has_error_code = true);
// Vector 14 (#PF) has a dedicated stub — see `isr_page_fault` below — so a
// spurious stale-TLB fault can be resolved and retried instead of killing.
isr_stub!(isr15, 15, has_error_code = false);
isr_stub!(isr16, 16, has_error_code = false);
isr_stub!(isr17, 17, has_error_code = true);
paranoid_isr_stub!(isr18, 18, has_error_code = false); // #MC
isr_stub!(isr19, 19, has_error_code = false);
isr_stub!(isr20, 20, has_error_code = false);
isr_stub!(isr21, 21, has_error_code = true);
isr_stub!(isr22, 22, has_error_code = false);
isr_stub!(isr23, 23, has_error_code = false);
isr_stub!(isr24, 24, has_error_code = false);
isr_stub!(isr25, 25, has_error_code = false);
isr_stub!(isr26, 26, has_error_code = false);
isr_stub!(isr27, 27, has_error_code = false);
isr_stub!(isr28, 28, has_error_code = false);
isr_stub!(isr29, 29, has_error_code = true);
isr_stub!(isr30, 30, has_error_code = true);
isr_stub!(isr31, 31, has_error_code = false);

// ── Shared IRQ trampoline ─────────────────────────────────────────────────────

/// Point the current thread's `trap_frame` at `frame`, the live frame an
/// interrupt or exception trampoline built on its kernel stack for an entry
/// from user mode (the rule, and the entries that publish nothing, are in
/// `core/kernel/docs/arch-interface.md` § `trap_frame`). After configuration the running
/// thread is the only writer; the register syscalls read the pointer only once
/// the thread is off every CPU with its save published
/// (`sched::with_held_frame`).
///
/// # Safety
/// `frame` must be the live frame an entry from user mode built on the current
/// thread's kernel stack, not an IST stack.
#[cfg(not(test))]
pub(super) unsafe fn publish_user_frame(frame: *mut TrapFrame)
{
    // SAFETY: interrupt or exception context; current_tcb is the thread whose
    // kernel stack holds `frame`.
    let tcb = unsafe { crate::syscall::current_tcb() };
    if !tcb.is_null()
    {
        // SAFETY: tcb is the running thread; it alone writes its trap_frame.
        unsafe {
            (*tcb)
                .trap_frame
                .store(frame, core::sync::atomic::Ordering::Relaxed);
        };
    }
}

/// Route a device/timer/IPI interrupt by its IDT vector to the existing handler.
///
/// Called from [`common_irq_trampoline`] with the stub-pushed vector and, for an
/// interrupt taken from user mode, the live user frame (null otherwise), which
/// it publishes as the thread's `trap_frame` first ([`publish_user_frame`]).
/// Each handler performs its own EOI; this only dispatches, then, for an
/// interrupt from user mode, makes the interrupt delivery point of a pending
/// upcall (`ipc::upcall::deliver_at_interrupt`) and the wake-preemption decision
/// (`sched::interrupt_return_work`, § Return Work). A device vector's slot entry
/// in this CPU's vector row (`ioapic::slot_for_vector`), which names a GSI the
/// I/O APIC routes, a message-signaled target, or no source, is passed to
/// `irq::dispatch_device_irq`; an entry with no source (an interrupt latched
/// before its route was cleared or its target freed) is acknowledged and
/// dropped there.
#[cfg(not(test))]
extern "C" fn irq_dispatch(vector: u64, user_frame: *mut TrapFrame)
{
    super::cpu::debug_assert_kernel_entry_flags();
    if !user_frame.is_null()
    {
        // SAFETY: the ring-3 trampoline path passes the frame it built on the
        // current thread's kernel stack.
        unsafe { publish_user_frame(user_frame) };
    }
    else if vector != u64::from(super::timer::TIMER_VECTOR)
    {
        // An interrupt from ring 0 other than the tick ends any idle halt's
        // stamp: its handler runs masked, and a tick it delays is the
        // guest's (sched::late_tick).
        crate::sched::late_tick::end_halt();
    }
    match vector
    {
        v if v == u64::from(super::timer::TIMER_VECTOR) =>
        {
            // SAFETY: a non-null frame is the live user frame the ring-3 path
            // built (above); a single read.
            let user_pc = (!user_frame.is_null()).then(|| unsafe { (*user_frame).rip });
            super::timer::timer_isr(user_pc);
        }
        v if (u64::from(super::ioapic::DEVICE_VECTOR_BASE)
            ..=u64::from(super::ioapic::DEVICE_VECTOR_LAST))
            .contains(&v) =>
        {
            // The range check above bounds `v` below 256.
            match super::ioapic::slot_for_vector(v as u8)
            {
                Some(entry) =>
                {
                    // SAFETY: IRQ-handler context at ring 0 with interrupts
                    // disabled, and `entry` is a slot of this CPU's row;
                    // `dispatch_device_irq` masks a line and EOIs internally.
                    unsafe { crate::irq::dispatch_device_irq(entry) };
                }
                None => super::interrupts::acknowledge(0),
            }
        }
        v if v == u64::from(super::interrupts::IPI_VECTOR_TLB_SHOOTDOWN) =>
        {
            ipi_tlb_shootdown_handler();
        }
        v if v == u64::from(super::interrupts::IPI_VECTOR_WAKEUP) => ipi_wakeup_handler(),
        // No routed vector falls here; matches the spurious vector's no-EOI policy.
        _ =>
        {}
    }
    if !user_frame.is_null()
    {
        // The return to ring 3, when this CPU's return-work word owes it work:
        // a sole-reference pass, the delivery of a pending run-limit fault
        // (core/kernel/docs/scheduler.md § Run Limit), the interrupt delivery
        // point of an upcall posted with UPCALL_ANY_INSTRUCTION
        // (docs/fault-handling.md § Asynchronous Upcalls), each handler above
        // having sent its EOI,
        // then the wake preemption of a thread the handler, or a wake IPI's
        // sender, linked on this CPU above the interrupted one
        // (core/kernel/docs/scheduler.md § Wake Preemption;
        // core/kernel/docs/scheduling-internals.md § Return Work).
        let deliver = || {
            // SAFETY: ring-3 origin, so user_frame is the interrupted
            // thread's live frame on its kernel stack; no lock is held,
            // IF=0.
            unsafe { crate::sched::run_limit::deliver_at_interrupt(user_frame) };
            // SAFETY: as for the delivery above.
            unsafe { crate::ipc::upcall::deliver_at_interrupt(user_frame) };
        };
        // SAFETY: the end of an interrupt from ring 3 on the interrupted
        // thread's kernel stack, its frame published, each handler above
        // having sent its EOI; no lock is held, IF=0.
        unsafe { crate::sched::interrupt_return_work(deliver) };
    }
}

/// Shared trampoline for device/timer/IPI interrupts (vectors routed through
/// [`irq_dispatch`]). Branches on the interrupted privilege level (saved CS RPL):
///
/// - **Ring-3 origin** (a user thread was preempted): builds the canonical
///   [`TrapFrame`] (`tf_build_asm`) so a complete, live user register snapshot
///   exists on the kernel stack (the invariant a userspace debugger consumes —
///   see #233), dispatches, then returns frame-authoritatively (`tf_resume_asm`) —
///   all GPRs are restored from the frame, not from the implicit call-chain
///   preservation.
/// - **Ring-0 origin** (the kernel/idle was interrupted): the interrupted context
///   carries no user state (any in-flight user state lives in the `TrapFrame`
///   built at the thread's ring-3 entry), so only caller-clobbered registers are
///   saved.
///
/// Each stub enters via `push 0; push <vector>; jmp` — the two-word prologue keeps
/// the `call` 16-byte aligned (identical parity to the exception stubs).
#[cfg(not(test))]
#[unsafe(naked)]
unsafe extern "custom" fn common_irq_trampoline()
{
    core::arch::naked_asm!(
        concat!(
            "cld\n",
            "clac\n",
            "test byte ptr [rsp + 24], 0x3\n", // saved CS RPL; 0 => ring 0
            "jz 2f\n",
            // ── ring-3: build TrapFrame, dispatch, frame-authoritative return ──
            "swapgs\n", // kernel GS base (see `entry_swapgs_asm`)
            "lfence\n",
            tf_build_asm!(),
            "mov rdi, [rsp + 168]\n", // arg0 = vector
            "mov rsi, rsp\n",         // arg1 = *mut TrapFrame (the live user frame)
            "call {dispatch}\n",
            tf_resume_asm!(),
            // ── ring-0: minimal save (no user state) ──
            "2:\n",
            "lfence\n", // ring-0 path of the swap decision (see `entry_swapgs_asm`)
            "push rax\n",
            "push rcx\n",
            "push rdx\n",
            "push rsi\n",
            "push rdi\n",
            "push r8\n",
            "push r9\n",
            "push r10\n",
            "push r11\n",
            "mov rdi, [rsp + 72]\n", // arg0 = vector
            "xor esi, esi\n",        // arg1 = null: no user frame
            "call {dispatch}\n",
            "pop r11\n",
            "pop r10\n",
            "pop r9\n",
            "pop r8\n",
            "pop rdi\n",
            "pop rsi\n",
            "pop rdx\n",
            "pop rcx\n",
            "pop rax\n",
            "add rsp, 16\n", // drop vector + placeholder
            "iretq\n", // late_tick: ring 0 only, not a return to user mode
        ),
        dispatch = sym irq_dispatch,
        resume_pc = const crate::percpu::PERCPU_USER_RESUME_PC_OFFSET,
    );
}

// ── Device IRQ stubs ──────────────────────────────────────────────────────────

/// Byte stride of the device IRQ stubs in [`device_irq_stubs`]: each is aligned to
/// it (`.p2align 4`). A stub's longest encoding is 12 bytes (`push imm8`, `push
/// imm32`, `jmp rel32`), so none spills into the next slot.
#[cfg(not(test))]
const DEVICE_STUB_STRIDE: usize = 16;

/// One naked device IRQ stub per device vector, generated by the assembler:
/// stub `i` handles vector `ioapic::DEVICE_VECTOR_BASE + i` and starts at
/// [`DEVICE_STUB_STRIDE`]` * i` past the first, which is the function's address
/// rounded up to the stride.
///
/// Each stub pushes the two-word `placeholder + vector` prologue and jumps to
/// [`common_irq_trampoline`], which builds the [`TrapFrame`] (ring-3 origin) and
/// routes to `irq::dispatch_device_irq` via [`irq_dispatch`], which passes it
/// the vector's slot entry. `dispatch_device_irq` handles masking, notification
/// delivery, and EOI. Nothing calls the function itself; `init` installs the
/// stubs' addresses as gates.
#[cfg(not(test))]
#[unsafe(naked)]
unsafe extern "custom" fn device_irq_stubs()
{
    // The `.set` counter gives each repetition its vector; `offset` makes the
    // assembler symbol's value an immediate, where a bare symbol in Intel
    // syntax is a memory operand. No register is clobbered: the stub only
    // pushes the two words and jumps.
    core::arch::naked_asm!(
        ".p2align 4",
        ".set seraph_device_vector, {first}",
        ".rept {count}",
        "push 0",
        "push offset seraph_device_vector",
        "jmp {tramp}",
        ".p2align 4",
        ".set seraph_device_vector, seraph_device_vector + 1",
        ".endr",
        first = const super::ioapic::DEVICE_VECTOR_BASE,
        count = const super::ioapic::DEVICE_VECTOR_COUNT,
        tramp = sym common_irq_trampoline,
    );
}

// The device vectors lie between the timer vector and the IPI and spurious
// vectors, and the stubs' `.p2align 4` matches DEVICE_STUB_STRIDE.
const _: () = assert!(
    super::ioapic::DEVICE_VECTOR_BASE > super::timer::TIMER_VECTOR
        && super::ioapic::DEVICE_VECTOR_LAST < super::interrupts::IPI_VECTOR_TLB_SHOOTDOWN
        && super::ioapic::DEVICE_VECTOR_LAST < super::interrupts::IPI_VECTOR_WAKEUP
);
#[cfg(not(test))]
const _: () = assert!(DEVICE_STUB_STRIDE == 1 << 4);

// ── Timer and spurious stubs ──────────────────────────────────────────────────

/// APIC timer ISR stub (vector 32).
///
/// Pushes the `placeholder + vector` prologue and jumps to
/// [`common_irq_trampoline`], which (ring-3 origin) builds the [`TrapFrame`] and
/// routes to `timer::timer_isr` via [`irq_dispatch`] — `timer_isr` re-arms the
/// TSC deadline (deadline mode), sends EOI, and calls `sched::timer_tick`, which
/// may preempt.
#[cfg(not(test))]
#[unsafe(naked)]
pub unsafe extern "custom" fn isr_timer()
{
    core::arch::naked_asm!(
        "push 0",  // placeholder
        "push 32", // vector
        "jmp {tramp}",
        tramp = sym common_irq_trampoline,
    );
}

/// Spurious interrupt handler (vector 255).
///
/// Spurious interrupts are not acknowledged via EOI — see Intel SDM §10.9.
#[cfg(not(test))]
#[unsafe(naked)]
unsafe extern "custom" fn isr_spurious()
{
    core::arch::naked_asm!("iretq"); // late_tick: transparent, stores no resume PC
}

/// Page-fault (`#PF`, vector 14) stub.
///
/// Builds the canonical [`TrapFrame`] (`tf_build_asm`; the hardware already
/// pushed the error code, this stub pushes the vector), calls
/// [`page_fault_handler`], then — reached when the fault was a resolved spurious
/// stale-TLB fault (a user one, or a kernel write through a stale read-only
/// translation), a userspace fault a bound handler resolved, or a kernel
/// `copy_user` fault, whose copy the handler ended in place — writes back the
/// (possibly edited) register state and `iretq`s (`tf_resume_asm`) to the same
/// kernel `rip`, as a shadow stack requires. For every terminal fault the
/// handler diverges (`common_exception_handler` never returns) and the resume
/// tail is dead.
#[cfg(not(test))]
#[unsafe(naked)]
unsafe extern "custom" fn isr_page_fault()
{
    core::arch::naked_asm!(
        concat!(
            "push 14\n", // vector (hardware already pushed the error code)
            entry_swapgs_asm!("24"),
            tf_build_asm!(),
            "mov rdi, rsp\n",          // arg0 = *mut TrapFrame
            "mov rsi, [rsp + 176]\n",  // arg1 = error_code (vector is implicit 14)
            "call {handler}\n",
            tf_resume_asm!(),
        ),
        handler = sym page_fault_handler,
        resume_pc = const crate::percpu::PERCPU_USER_RESUME_PC_OFFSET,
    );
}

/// Page-fault (`#PF`, vector 14) handler.
///
/// Classifies the fault before the diverging common handler runs: a userspace
/// fault whose faulting address (CR2) is mapped with permissions covering the
/// access is a stale-TLB *spurious* fault — the live page tables already
/// satisfy it (e.g. after a remote map/widen whose shootdown was elided). Such
/// faults are resolved by a local `invlpg` and a return-to-retry; the stub's
/// `iretq` re-executes the faulting instruction. A genuine userspace fault whose
/// thread has a bound fault handler is redirected to it
/// ([`redirect_user_page_fault`]). A ring-0 write through the read-only
/// translation a CPU kept of a former shadow-stack page
/// (`paging::kernel_write_fault_is_spurious`) is flushed and retried. A kernel
/// fault inside the `copy_user` region ends the copy in place: `rax` gets the
/// bytes not copied, `rcx` is set to 0, and `rip` is left as it was, since a
/// ring-0 `iretq` to another address raises `#CP` while shadow stacks are on.
/// Every other fault is handed to [`common_exception_handler`], which never
/// returns. A return to ring 3 runs the return work, whose preemption decision follows
/// [`resolve_page_fault`] (`sched::exception_return_work`), since
/// fault delivery can link a thread on this CPU and absorb a wake IPI in a
/// preemption-disabled window.
#[cfg(not(test))]
extern "C" fn page_fault_handler(tf: *mut TrapFrame, error_code: u64)
{
    // SAFETY: tf is constructed by isr_page_fault on this stack; a single read.
    let from_user = (unsafe { (*tf).cs } & 3) != 0;
    resolve_page_fault(tf, error_code);
    if from_user
    {
        let deliver = || {
            // A pending run-limit fault, then an upcall
            // (core/kernel/docs/scheduler.md § Run Limit).
            // SAFETY: ring-3 origin, so tf is the thread's live user frame
            // on its kernel stack; no lock is held, IF=0.
            unsafe { crate::sched::run_limit::deliver_at_interrupt(tf) };
            // SAFETY: as for the delivery above.
            unsafe { crate::ipc::upcall::deliver_at_interrupt(tf) };
        };
        // SAFETY: the end of a page fault from ring 3 that resolve_page_fault
        // resumed, on the thread's kernel stack, its frame published; no lock
        // is held, IF=0.
        unsafe { crate::sched::exception_return_work(deliver) };
    }
}

/// [`page_fault_handler`]'s body: returns only when the faulting context
/// resumes at the frame, every other case diverging.
#[cfg(not(test))]
fn resolve_page_fault(tf: *mut TrapFrame, error_code: u64)
{
    /// `#PF` error-code bits (Intel SDM Vol 3 §4.7).
    const ERR_PRESENT: u64 = 1 << 0;
    const ERR_WRITE: u64 = 1 << 1;
    const ERR_RSVD: u64 = 1 << 3;
    const ERR_INSTR: u64 = 1 << 4;

    /// The access a `#PF` error code reports: an instruction fetch, else a
    /// write, else a read (a fetch never sets the write bit).
    fn access_of(error_code: u64) -> UserAccess
    {
        if error_code & ERR_INSTR != 0
        {
            UserAccess::Fetch
        }
        else if error_code & ERR_WRITE != 0
        {
            UserAccess::Store
        }
        else
        {
            UserAccess::Load
        }
    }

    super::cpu::debug_assert_kernel_entry_flags();

    // The faulting address, read once at entry: a delivery to a fault handler
    // blocks this thread, and other page faults on the CPU overwrite CR2 before
    // a declined fault reaches the kill path's dump.
    let cr2: u64;
    // SAFETY: CR2 holds the faulting linear address for a #PF; read-only at
    // ring 0, and no fault has been taken since entry (the interrupt gate left
    // IF=0).
    unsafe {
        core::arch::asm!("mov {}, cr2", out(reg) cr2, options(nostack, nomem));
    }

    // SAFETY: tf is constructed by isr_page_fault on this stack.
    let f = unsafe { &*tf };
    let from_user = (f.cs & 3) != 0;
    if from_user
    {
        // SAFETY: tf is the live user frame on the current kernel stack.
        unsafe { publish_user_frame(tf) };
    }
    // A reserved-bit violation is never a stale-TLB fault; only well-formed
    // present/permission faults from userspace are retry candidates.
    if from_user && error_code & ERR_RSVD == 0
    {
        let access = access_of(error_code);
        // SAFETY: ring 0; the faulting thread's CR3 is still active (no context
        // switch since entry — the interrupt gate left IF=0).
        if unsafe { super::paging::user_fault_is_spurious(cr2, access) }
        {
            // SAFETY: ring 0; drops the stale TLB entry so the retried
            // instruction re-walks the now-satisfying mapping.
            unsafe {
                super::paging::flush_page(cr2);
            }
            return;
        }

        // Genuine userspace page fault. If the faulting thread has a fault
        // handler bound, redirect the fault to it; on a resume reply the stub's
        // `iretq` re-executes the faulting instruction (now satisfiable) or
        // continues from a handler-modified PC.
        // SAFETY: from_user implies a running user thread; current_tcb is valid
        // in exception context (the kill path uses it too).
        let tcb = unsafe { crate::syscall::current_tcb() };
        // SAFETY: tcb is the running user thread; has_handler only reads the
        // atomic binding of the VM class.
        let handler_bound = !tcb.is_null()
            && unsafe { crate::ipc::fault::has_handler(tcb, syscall::FAULT_KIND_VM) };
        if handler_bound
        {
            // The hardware P bit is reported only for a user-half CR2. The
            // kernel half is mapped supervisor-only in every address space, so
            // for a kernel-half CR2 the bit would tell a process acting as its
            // own fault handler which kernel VAs are mapped, defeating KASLR
            // (core/kernel/docs/cross-boundary-disclosure.md § Surface inventory,
            // fault messages).
            let present = error_code & ERR_PRESENT != 0 && cr2 < crate::mm::user_va_top();
            // SAFETY: tf is the live TrapFrame; the redirect points the TCB at it
            // for the block and returns whether to resume.
            if unsafe { redirect_user_page_fault(tcb, tf, cr2, access, present) }
            {
                return;
            }
            // Handler declined (Kill) — fall through to terminate the thread.
        }
        else
        {
            // SAFETY: tcb is the running user thread or null.
            unsafe { crate::ipc::fault::report_unbound_kill(tcb) };
        }
    }

    // A kernel write through the read-only translation this CPU kept of a
    // shadow stack the direct map has since made ordinary memory again: flush
    // it and retry. Ahead of the copy recovery, since a copy's kernel side can
    // be such a page.
    // SAFETY: ring 0.
    if !from_user && unsafe { super::paging::kernel_write_fault_is_spurious(cr2, error_code) }
    {
        // SAFETY: ring 0; drops this CPU's stale entry for the kernel page.
        unsafe { super::paging::flush_kernel_page(cr2) };
        return;
    }

    // In-kernel user-copy fault recovery: a fault taken at CPL 0 whose RIP lies in
    // the `copy_user` faultable region is an unmapped or read-only user buffer.
    // End the copy where it stands — the routine then closes the SMAP window and
    // returns the bytes not copied — instead of panicking.
    // The return RIP is left as it was: a ring-0 `iretq` to another address
    // raises #CP while shadow stacks are on. A userspace fault that reaches here
    // (no handler, or handler declined) has a RIP outside the kernel copy region,
    // so this is a no-op for it.
    // SAFETY: tf is valid; rip is read-only here.
    if super::cpu::in_user_copy(unsafe { (*tf).rip })
    {
        // A copy fault the live tables already satisfy is a stale TLB entry,
        // as for a user-mode fault above: flush it and retry the copy, so a
        // page a fault handler has just mapped is not failed or delivered
        // again (docs/fault-handling.md § Kernel Copies).
        if error_code & ERR_RSVD == 0
        {
            // A copy's fault is a data access, which decodes as a load or a store.
            // SAFETY: ring 0 in the copying thread's context; its CR3 is still
            // active (the interrupt gate left IF=0).
            if unsafe { super::paging::user_fault_is_spurious(cr2, access_of(error_code)) }
            {
                // SAFETY: ring 0; drops the stale entry so the retried copy
                // re-walks the satisfying mapping.
                unsafe { super::paging::flush_page(cr2) };
                return;
            }
        }
        // The bytes not copied (`rep movsb`'s count at the fault, at least 1)
        // become the return value, and a zero count makes the resumed
        // instruction copy nothing more.
        // SAFETY: tf is the live frame on this stack; the stub restores rax and
        // rcx from it before the iretq.
        let frame = unsafe { &mut *tf };
        frame.rax = frame.rcx;
        frame.rcx = 0;
        return;
    }

    // Not a recoverable spurious fault and not resumed by a handler — kill
    // (userspace) or fatal (kernel).
    // SAFETY: tf is valid; common_exception_handler never returns.
    unsafe {
        common_exception_handler(tf.cast_const(), 14, error_code, cr2);
    }
}

/// Redirect a genuine userspace page fault to the faulting thread's bound fault
/// handler. Builds the `FAULT_KIND_VM` message describing the access and delegates
/// the block to [`redirect_user_fault`]. Returns `true` to resume, `false` to
/// terminate (handler declined or binding severed).
///
/// # Safety
/// `tcb` is the current user thread and has a bound handler; `frame` is the live
/// `#PF` [`TrapFrame`] on the current kernel stack; no lock is held.
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "`present` is data: the P bit of the `#PF` error code, which the function encodes as \
              `FAULT_ACCESS_PRESENT` in the fault message"
)]
#[cfg(not(test))]
unsafe fn redirect_user_page_fault(
    tcb: *mut crate::sched::thread::ThreadControlBlock,
    frame: *mut TrapFrame,
    cr2: u64,
    access: UserAccess,
    present: bool,
) -> bool
{
    let mut bits = access.fault_access_bit();
    if present
    {
        bits |= syscall::FAULT_ACCESS_PRESENT;
    }

    // SAFETY: frame is valid.
    let rip = unsafe { (*frame).rip };
    let info = crate::ipc::fault::FaultInfo {
        kind: syscall::FAULT_KIND_VM,
        d1: cr2,
        d2: bits,
        ip: rip,
    };

    // SAFETY: preconditions forwarded — handler bound, live frame, no lock held.
    unsafe { redirect_user_fault(tcb, frame, &info) }
}

/// Redirect a genuine userspace CPU exception (any vector routed through
/// [`exception_handler`]) to the faulting thread's bound fault handler. Builds the
/// `FAULT_KIND_EXCEPTION` message (normalized class + hardware error code +
/// faulting `rip`) and delegates the block to [`redirect_user_fault`]. Returns
/// `true` to resume, `false` to terminate.
///
/// # Safety
/// `tcb` is the current user thread and has a bound handler; `frame` is the live
/// exception [`TrapFrame`] on the current kernel stack; `vector`/`error_code` are
/// the trap metadata from the stub frame; no lock is held.
#[cfg(not(test))]
unsafe fn redirect_user_exception(
    tcb: *mut crate::sched::thread::ThreadControlBlock,
    frame: *mut TrapFrame,
    vector: u64,
    error_code: u64,
) -> bool
{
    // SAFETY: frame is valid.
    let ip = unsafe { (*frame).rip };
    let info = crate::ipc::fault::FaultInfo {
        kind: syscall::FAULT_KIND_EXCEPTION,
        d1: normalize_x86_exception(vector),
        d2: error_code,
        ip,
    };

    // SAFETY: preconditions forwarded — handler bound, live frame, no lock held.
    unsafe { redirect_user_fault(tcb, frame, &info) }
}

/// Map an x86-64 exception vector to the architecture-neutral
/// [`syscall::FAULT_EXC_UNKNOWN`]-family normalized code delivered in a
/// `FAULT_KIND_EXCEPTION` message. Vectors with a dedicated path (`#PF` = 14,
/// NMI = 2) never reach here; `#NM` (7), which CR0.TS and CR0.EM clear keep
/// from occurring, maps to `FAULT_EXC_UNKNOWN`.
#[cfg(not(test))]
fn normalize_x86_exception(vector: u64) -> u64
{
    match vector
    {
        0 => syscall::FAULT_EXC_DIVIDE,              // #DE
        1 => syscall::FAULT_EXC_DEBUG,               // #DB
        3 => syscall::FAULT_EXC_BREAKPOINT,          // #BP
        4 => syscall::FAULT_EXC_OVERFLOW,            // #OF
        5 => syscall::FAULT_EXC_BOUND_RANGE,         // #BR
        6 => syscall::FAULT_EXC_ILLEGAL_INSTRUCTION, // #UD
        10..=13 => syscall::FAULT_EXC_PROTECTION,    // #TS #NP #SS #GP
        16 | 19 => syscall::FAULT_EXC_FP,            // #MF #XM
        17 => syscall::FAULT_EXC_ALIGNMENT,          // #AC
        _ => syscall::FAULT_EXC_UNKNOWN,
    }
}

/// Deliver `info` to `tcb`'s bound handler and block until it resolves the fault
/// or the binding is severed. Returns `true` if the thread should resume
/// (re-execute the faulting instruction, or continue from a handler-modified PC),
/// `false` if the fault is terminal, after printing its cause
/// (`ipc::fault::report_user_kill`) ahead of the kill path's diagnostic.
///
/// `frame` is the live canonical [`TrapFrame`] the entry trampoline built on the
/// kernel stack — the same layout the register syscalls operate on — so
/// `(*tcb).trap_frame` is pointed at it directly with no copy. The kernel stack
/// (and thus the frame) is preserved across the block: the context switch saves
/// and restores the kernel rsp, so the pointer stays valid while the faulter is
/// descheduled. The handler's `SYS_THREAD_READ_REGS` / `SYS_THREAD_WRITE_REGS`
/// see and edit the live frame; on resume the trampoline's restore tail
/// (`tf_restore_asm`, reached through `tf_resume_asm` or `paranoid_exit_asm`)
/// writes any edits back into the iret frame. Symmetric with
/// `core/kernel/src/arch/riscv64/interrupts.rs::redirect_user_fault`.
///
/// # Safety
/// `tcb` is the current user thread and has a bound handler; `frame` is the live
/// [`TrapFrame`] on the current kernel stack; no lock is held.
#[cfg(not(test))]
unsafe fn redirect_user_fault(
    tcb: *mut crate::sched::thread::ThreadControlBlock,
    frame: *mut TrapFrame,
    info: &crate::ipc::fault::FaultInfo,
) -> bool
{
    // SAFETY: tcb valid; repoint trap_frame at the live frame for the duration of
    // the block, restoring the prior pointer afterward.
    let saved_tf = unsafe {
        (*tcb)
            .trap_frame
            .load(core::sync::atomic::Ordering::Relaxed)
    };
    // SAFETY: tcb valid; trap_frame is the live-frame pointer read/edited by the
    // register syscalls while this thread is BlockedOnFault.
    unsafe {
        (*tcb)
            .trap_frame
            .store(frame, core::sync::atomic::Ordering::Relaxed);
    }

    // SAFETY: handler bound; trap_frame points at the live frame; no lock held.
    let outcome = unsafe { crate::ipc::fault::fault_dispatch(tcb, info) };

    // SAFETY: restore the prior trap_frame pointer.
    unsafe {
        (*tcb)
            .trap_frame
            .store(saved_tf, core::sync::atomic::Ordering::Relaxed);
    }

    match outcome
    {
        crate::ipc::fault::FaultOutcome::Resume => true,
        crate::ipc::fault::FaultOutcome::Kill(cause) =>
        {
            // SAFETY: tcb valid (this fn's contract); thread_id is fixed at
            // creation.
            crate::ipc::fault::report_user_kill(unsafe { (*tcb).thread_id }, cause);
            false
        }
    }
}

/// TLB shootdown IPI handler stub (vector 250).
///
/// Pushes the `placeholder + vector` prologue and jumps to
/// [`common_irq_trampoline`], which routes to `ipi_tlb_shootdown_handler` via
/// [`irq_dispatch`] — the handler services any shootdown request naming this CPU,
/// clears its acknowledgement bit, and EOIs.
#[cfg(not(test))]
#[unsafe(naked)]
unsafe extern "custom" fn ipi_tlb_shootdown_stub()
{
    core::arch::naked_asm!(
        "push 0",   // placeholder
        "push 250", // vector
        "jmp {tramp}",
        tramp = sym common_irq_trampoline,
    );
}

/// NMI stub (vector 2 with IST=2).
///
/// Saves the canonical [`TrapFrame`] (`tf_save_asm`) — unconditionally, since
/// an NMI interrupts whatever ran (kernel or user) and the long-mode iret frame is
/// always present — then enters through [`paranoid_entry_asm`]: an NMI can arrive
/// between a ring-3 entry and its `swapgs`, so the GS swap is decided from
/// `IA32_GS_BASE` rather than the saved CS, and whether it swapped is kept in
/// `r12` (callee-saved) across the call. From ring 3 it then runs the entry
/// routine ([`enter_from_user_asm`]). It calls the returning [`nmi_handler`],
/// then exits through [`paranoid_exit_asm`], which undoes the swap, writes the
/// frame back (`tf_restore_asm`), and `iretq`s. The handler decides at runtime
/// what the NMI carries: a watchdog backtrace request, the hardlockup
/// detector's counter overflow, or both (it returns normally, and the iretq
/// fires), or no known source, a hardware NMI (it falls through to
/// `common_exception_handler`, which never returns, so the resume tail is
/// unreachable in that case). The two-word `placeholder + vector` prologue
/// matches the exception stubs' alignment parity.
#[cfg(not(test))]
#[unsafe(naked)]
unsafe extern "custom" fn nmi_stub()
{
    core::arch::naked_asm!(
        concat!(
            "push 0\n", // placeholder (NMI has no error code)
            "push 2\n", // vector
            tf_save_asm!(),
            paranoid_entry_asm!(),
            enter_from_user_asm!(),
            "mov rdi, rsp\n",         // arg0 = *mut TrapFrame
            "mov rsi, [rsp + 168]\n", // arg1 = vector (= 2)
            "mov rdx, [rsp + 176]\n", // arg2 = error_code (= placeholder 0)
            "call {handler}\n",
            paranoid_exit_asm!(),
        ),
        handler = sym nmi_handler,
        resume_pc = const crate::percpu::PERCPU_USER_RESUME_PC_OFFSET,
    );
}

/// `RFLAGS.IF` (bit 9): the interrupted context took maskable interrupts.
#[cfg(not(test))]
const RFLAGS_IF: u64 = 1 << 9;

/// The requested privilege level of a saved `CS` (bits 1:0): 0 for a frame
/// the kernel's code pushed.
#[cfg(not(test))]
const CS_RPL: u64 = 0b11;

/// NMI body. NMIs coalesce, so each one checks every source
/// (`pmu::nmi_plan`): a watchdog backtrace request, taken from the per-CPU
/// `nmi_backtrace_request` count (each NMI takes one pending request, so a
/// ping that arrives after another sender's ping was taken is still a ping),
/// and the overflow of the hardlockup detector's counter
/// (`pmu::nmi_sources`). On a request it prints the saved frame and counts
/// the backtrace in `interrupts::NMI_BACKTRACES_PRINTED` after its last
/// line. On an overflow it runs the detector's check on the interrupted
/// context (`sched::hardlockup::on_overflow`: kernel mode is a CPL 0 `CS`,
/// interrupts masked a clear `RFLAGS.IF`), then re-arms the counter
/// (`pmu::rearm_hardlockup`). With no source (a hardware NMI) it tail-calls
/// `common_exception_handler`, which never returns, unless an earlier NMI
/// that served both sources owes it (`pmu::nmi_plan`'s credit), which it
/// serves as nothing.
///
/// NMI is not APIC-EOI'd, so no `acknowledge()` call.
#[cfg(not(test))]
extern "C" fn nmi_handler(tf: *const TrapFrame, vector: u64, error_code: u64)
{
    let cpu = super::cpu::current_cpu() as usize;
    let requested = super::interrupts::nmi_backtrace_request(cpu).is_some_and(|pending| {
        pending
            .try_update(
                core::sync::atomic::Ordering::AcqRel,
                core::sync::atomic::Ordering::Acquire,
                |n| n.checked_sub(1),
            )
            .is_ok()
    });
    // SAFETY: tf constructed by nmi_stub above.
    let f = unsafe { &*tf };
    // SAFETY: NMI context on this CPU.
    let super::pmu::NmiPlan::Serve {
        backtrace,
        overflow,
        ..
    } = (unsafe { super::pmu::nmi_sources(cpu, requested) })
    else
    {
        // Hardware NMI — defer to the standard fatal path.
        // SAFETY: tf constructed by nmi_stub above.
        unsafe { common_exception_handler(tf, vector, error_code, 0) }
    };
    if backtrace
    {
        print_nmi_frame(cpu, f);
        // The frame is printed: release a watchdog waiting on it
        // (`interrupts::dump_remote_frame`).
        super::interrupts::NMI_BACKTRACES_PRINTED
            .fetch_add(1, core::sync::atomic::Ordering::Release);
    }
    if overflow
    {
        crate::sched::hardlockup::on_overflow(
            f.cs & CS_RPL == 0,
            f.rflags & RFLAGS_IF == 0,
            &|| {
                print_nmi_frame(cpu, f);
            },
        );
        // SAFETY: NMI context on this CPU, whose counter overflowed.
        unsafe { super::pmu::rearm_hardlockup(cpu) };
    }
}

/// Print an NMI's saved frame through `kprintln_nmi!`: the NMI-safe console
/// path, where `CONSOLE_LOCK` is swapped and restored rather than
/// spin-acquired, so an NMI that interrupts the lock holder does not deadlock.
#[cfg(not(test))]
fn print_nmi_frame(cpu: usize, f: &TrapFrame)
{
    crate::kprintln_nmi!(
        critical: "NMI BACKTRACE: cpu={} rip={:#018x} rsp={:#018x} rbp={:#018x} cs={:#x} rflags={:#018x}",
        cpu,
        f.rip,
        f.rsp,
        f.rbp,
        f.cs,
        f.rflags
    );
    crate::kprintln_nmi!(
        critical: "  rax={:#018x} rbx={:#018x} rcx={:#018x} rdx={:#018x}",
        f.rax,
        f.rbx,
        f.rcx,
        f.rdx
    );
    crate::kprintln_nmi!(
        critical: "  rsi={:#018x} rdi={:#018x} rbp={:#018x} rsp={:#018x}",
        f.rsi,
        f.rdi,
        f.rbp,
        f.rsp
    );
    crate::kprintln_nmi!(
        critical: "   r8={:#018x}  r9={:#018x} r10={:#018x} r11={:#018x}",
        f.r8,
        f.r9,
        f.r10,
        f.r11
    );
    crate::kprintln_nmi!(
        critical: "  r12={:#018x} r13={:#018x} r14={:#018x} r15={:#018x}",
        f.r12,
        f.r13,
        f.r14,
        f.r15
    );
}

/// Wakeup IPI handler stub (vector 251).
///
/// Breaks idle CPUs out of `hlt` when work is enqueued. Pushes the
/// `placeholder + vector` prologue and jumps to [`common_irq_trampoline`], which
/// routes to `ipi_wakeup_handler` via [`irq_dispatch`]; the handler just sends EOI
/// (the interrupt itself wakes the CPU).
#[cfg(not(test))]
#[unsafe(naked)]
unsafe extern "custom" fn ipi_wakeup_stub()
{
    core::arch::naked_asm!(
        "push 0",   // placeholder
        "push 251", // vector
        "jmp {tramp}",
        tramp = sym common_irq_trampoline,
    );
}

/// TLB shootdown IPI handler.
///
/// Services every per-CPU shootdown request that names this CPU (flush the
/// requested VA, clear this CPU's acknowledgement bit), then sends EOI. The
/// dedicated vector means every delivery is a shootdown; a re-sent or stale IPI
/// that finds no request naming this CPU simply does no flush.
#[cfg(not(test))]
extern "C" fn ipi_tlb_shootdown_handler()
{
    let cpu_id = super::cpu::current_cpu() as usize;
    // SAFETY: IPI-handler context on cpu_id at ring 0; issuing TLB flushes here
    // is valid.
    unsafe {
        crate::mm::tlb_shootdown::service_shootdowns(cpu_id);
    }

    // Send EOI to local APIC.
    // Vector 250 is the TLB shootdown vector.
    super::interrupts::eoi();
}

/// Wakeup IPI handler (vector 251).
///
/// The interrupt itself breaks `hlt`, and the idle loop checks for runnable
/// threads immediately after it returns. A wake IPI follows every link another
/// CPU makes on this one while it runs a thread (a link that clears its idle
/// wake flag instead precedes its idle loop's dispatch;
/// core/kernel/docs/scheduling-internals.md § Wake Protocol Invariants,
/// invariant 4), so the handler posts this CPU's
/// `percpu::return_work::PREEMPT`: the return to user mode that follows takes
/// the full preemption decision, with the sender's link visible, even when the
/// sender's own test of the link read this CPU's level before a dispatch here
/// changed it (core/kernel/docs/scheduling-internals.md § Return Work).
#[cfg(not(test))]
extern "C" fn ipi_wakeup_handler()
{
    // SAFETY: interrupt context on a CPU whose per-CPU pointer is installed.
    unsafe { crate::percpu::post_return_work(crate::percpu::return_work::PREEMPT) };
    // Send EOI to local APIC. Vector 251 is the wakeup IPI vector.
    super::interrupts::eoi();
}

// ── IDT population ────────────────────────────────────────────────────────────

/// Populate the IDT and execute `lidt`.
///
/// Must be called once during boot from a single-threaded context, after
/// the GDT is loaded (since gate descriptors reference `KERNEL_CS`).
///
/// # Safety
/// Must execute at ring 0.
#[cfg(not(test))]
pub unsafe fn init()
{
    // SAFETY: single-threaded boot.
    let idt = unsafe { &mut *core::ptr::addr_of_mut!(IDT) };

    // Helper: set gate for `vec` pointing to `handler` (a naked entry stub,
    // taken as an `unsafe extern "custom" fn` pointer) with IST index `ist`.
    // Casts through `*const ()` to avoid lint.
    // Every vector below is below 256, the table's length.
    let mut set = |vec: usize, handler: unsafe extern "custom" fn(), ist: u8| {
        if let Some(entry) = idt.get_mut(vec)
        {
            *entry = IdtEntry::new(handler as *const () as u64, ist, 0);
        }
    };

    // Exception gates (vectors 0–31).
    set(0, isr0, 0);
    set(1, isr1, 0);
    // NMI — IST2. Dedicated stub: demultiplexes a watchdog backtrace
    // request, the hardlockup counter's overflow and a hardware NMI (see
    // nmi_handler).
    set(2, nmi_stub, 2);
    // Vector 3 (#BP) is installed below with DPL 3.
    set(4, isr4, 0);
    set(5, isr5, 0);
    set(6, isr6, 0);
    set(7, isr7, 0);
    set(8, isr8, 1); // Double Fault — IST1
    set(9, isr9, 0);
    set(10, isr10, 0);
    set(11, isr11, 0);
    set(12, isr12, 0);
    set(13, isr13, 0);
    set(14, isr_page_fault, 0); // #PF — spurious stale-TLB faults retry
    set(15, isr15, 0);
    set(16, isr16, 0);
    set(17, isr17, 0);
    // #MC shares IST1 with #DF: both halt the faulting CPU from either ring,
    // and an IST stack keeps a machine check in the SYSCALL entry window off
    // the user RSP.
    set(18, isr18, 1);
    set(19, isr19, 0);
    set(20, isr20, 0);
    set(21, isr21, 0);
    set(22, isr22, 0);
    set(23, isr23, 0);
    set(24, isr24, 0);
    set(25, isr25, 0);
    set(26, isr26, 0);
    set(27, isr27, 0);
    set(28, isr28, 0);
    set(29, isr29, 0);
    set(30, isr30, 0);
    set(31, isr31, 0);

    // APIC timer and spurious.
    set(32, isr_timer, 0);
    set(255, isr_spurious, 0);

    // TLB shootdown IPI.
    set(
        usize::from(super::interrupts::IPI_VECTOR_TLB_SHOOTDOWN),
        ipi_tlb_shootdown_stub,
        0,
    );

    // Wakeup IPI.
    set(
        usize::from(super::interrupts::IPI_VECTOR_WAKEUP),
        ipi_wakeup_stub,
        0,
    );

    // Device IRQ stubs, one per device vector (`device_irq_stubs`).
    let stubs = (device_irq_stubs as *const () as usize).next_multiple_of(DEVICE_STUB_STRIDE);
    let device_gates = idt
        .iter_mut()
        .skip(usize::from(super::ioapic::DEVICE_VECTOR_BASE))
        .take(super::ioapic::DEVICE_VECTOR_COUNT);
    for (entry, stub) in device_gates.zip((stubs..).step_by(DEVICE_STUB_STRIDE))
    {
        *entry = IdtEntry::new(stub as u64, 0, 0);
    }

    // #BP with DPL 3: `int3` checks the gate's DPL against the CPL and raises
    // #GP(vector * 8 + 2) when it is lower (Intel SDM Vol. 3A § 6.12.1.1), so a
    // DPL-0 gate would turn a user breakpoint into a protection fault. With DPL
    // 3 a user `int3` raises #BP, which reaches a fault handler as
    // `FAULT_EXC_BREAKPOINT` (docs/fault-handling.md § Fault Message). Every
    // other exception gate keeps DPL 0: the CPU raises those itself, whatever
    // the gate's DPL, and no user `int n` may reach them.
    idt[3] = IdtEntry::new(isr3 as *const () as u64, 0, 3);

    // Load IDTR.
    let idtr = Idtr {
        // The table is not empty, so the limit does not saturate.
        limit: core::mem::size_of_val(idt).saturating_sub(1) as u16,
        base: idt.as_ptr() as u64,
    };
    // SAFETY: lidt is a valid ring-0 instruction; idtr is live on stack; IDT in BSS valid forever.
    unsafe {
        core::arch::asm!(
            "lidt [{0}]",
            in(reg) core::ptr::addr_of!(idtr),
            options(readonly, nostack, preserves_flags),
        );
    }
}

/// Load the already-populated IDT on the current CPU (AP startup path).
///
/// Unlike [`init`], this function does not re-populate the IDT — it only
/// executes `lidt` to load the shared BSS IDT on a new CPU. Must be called
/// after the AP has loaded its own GDT (since gate descriptors reference
/// `KERNEL_CS` which must be valid in the loaded GDT).
///
/// # Safety
/// Ring 0. GDT must be loaded before calling. IDT must have been populated by
/// [`init`] on the BSP first.
#[cfg(not(test))]
pub unsafe fn load()
{
    // SAFETY: IDT is in BSS and was populated by init(); valid for kernel lifetime.
    let idt = unsafe { &*core::ptr::addr_of!(IDT) };
    let idtr = Idtr {
        // The table is not empty, so the limit does not saturate.
        limit: core::mem::size_of_val(idt).saturating_sub(1) as u16,
        base: idt.as_ptr() as u64,
    };
    // SAFETY: lidt is valid at ring 0; idtr is live on stack; IDT in BSS is valid forever.
    unsafe {
        core::arch::asm!(
            "lidt [{0}]",
            in(reg) core::ptr::addr_of!(idtr),
            options(readonly, nostack, preserves_flags),
        );
    }
}

// ── Fault-tolerant MSR access ─────────────────────────────────────────────────

/// Gates of the probe table: every architectural exception vector through
/// `#MC` (18), so that an NMI, `#DF` or `#MC` arriving during a probe on a
/// CPU that has loaded [`IDT`] still reaches its handler.
#[cfg(not(test))]
const PROBE_GATES: usize = 19;

/// `#GP`.
#[cfg(not(test))]
const GP_VECTOR: usize = 13;

// The probe table's `#GP` handler. Same CPL, IST 0: the CPU pushed SS, RSP,
// RFLAGS, CS, RIP and the error code on the probing code's stack. It drops the
// error code, replaces the saved RIP with R11, which the probe set to its
// recovery label, and returns there.
#[cfg(not(test))]
core::arch::global_asm!(
    ".pushsection .text.seraph_msr_probe, \"ax\"",
    ".global seraph_msr_probe_gp",
    ".p2align 4",
    "seraph_msr_probe_gp:",
    "    add rsp, 8",
    "    mov [rsp], r11",
    "    iretq", // late_tick: ring 0 only, not a return to user mode
    ".popsection",
);

#[cfg(not(test))]
unsafe extern "C" {
    /// The probe table's `#GP` handler (the `global_asm!` above). Not
    /// callable: only its address is taken, for the gate.
    fn seraph_msr_probe_gp();
}

/// An `rdmsr` (`value` `None`) or a `wrmsr` of `value` to `msr` that
/// recovers from the `#GP` the CPU, or a hypervisor, raises for an MSR or a
/// value it does not implement: `Some` with the value read (the value
/// written, for a write) when the access completed, `None` when it faulted.
///
/// For the one instruction, the CPU runs on a probe table built on the stack:
/// its `#GP` gate resumes at the probe's recovery label (`seraph_msr_probe_gp`),
/// on [`KERNEL_CS`], and its other gates are copied from
/// [`IDT`] where that is the table loaded, and absent otherwise. The table
/// loaded before is loaded again after. In Phase 1 on the boot CPU, before
/// [`init`], no kernel handler exists to copy, so an NMI or `#MC` during the
/// probe ends the boot as it would anywhere else in that phase.
///
/// # Safety
/// Ring 0, on the kernel's GDT (`gdt::load_boot_segments` on the boot CPU,
/// `gdt::init_ap` on an AP), whose code-segment descriptor the gate's delivery
/// reads; interrupts off; and no supervisor shadow stack on this CPU: the
/// handler's `iretq` returns to an address other than the one the CPU saved,
/// which a shadow stack would refuse with `#CP`. Callers run in Phase 1 and in
/// an AP's bring-up, before `shadow_stack::enable`. A write that completes has
/// its architectural effect, so `value` must be one the caller means to write.
#[cfg(not(test))]
pub unsafe fn msr_recovering(msr: u32, value: Option<u64>) -> Option<u64>
{
    debug_assert!(
        !super::interrupts::are_enabled(),
        "MSR probe with interrupts on"
    );
    debug_assert!(
        super::cpu::shadow_stack_pointer() == 0,
        "MSR probe on a shadow stack"
    );
    let mut saved = Idtr { limit: 0, base: 0 };
    // SAFETY: `sidt` stores the 10-byte IDTR into `saved`, a live local.
    unsafe {
        core::arch::asm!(
            "sidt [{0}]",
            in(reg) core::ptr::addr_of_mut!(saved),
            options(nostack, preserves_flags),
        );
    }
    let mut gates = [IdtEntry::default(); PROBE_GATES];
    // SAFETY: [`IDT`] is written only during single-threaded boot init, by
    // [`init`] on the boot CPU before any AP runs, and read here after it.
    let kernel = unsafe { &*core::ptr::addr_of!(IDT) };
    let saved_base = saved.base;
    if saved_base == kernel.as_ptr() as u64
    {
        gates.copy_from_slice(&kernel[..PROBE_GATES]);
    }
    #[cfg(debug_assertions)]
    {
        let cs: u16;
        // SAFETY: reads the CS selector into a register.
        unsafe {
            core::arch::asm!("mov {0:x}, cs", out(reg) cs, options(nomem, nostack, preserves_flags));
        }
        debug_assert_eq!(cs, KERNEL_CS, "MSR probe off the kernel's GDT");
    }
    gates[GP_VECTOR] = IdtEntry::new(seraph_msr_probe_gp as *const () as u64, 0, 0);
    let probe = Idtr {
        // 19 gates of 16 bytes: the limit fits u16 and does not saturate.
        limit: core::mem::size_of_val(&gates).saturating_sub(1) as u16,
        base: gates.as_ptr() as u64,
    };
    let faulted: u32;
    if let Some(value) = value
    {
        // SAFETY: the caller's contract: ring 0, interrupts off, no shadow
        // stack. `probe` and `gates` are live locals for the whole block,
        // and `saved` is the table loaded before it, loaded again on both
        // paths. A `#GP` from the `wrmsr` enters `seraph_msr_probe_gp` on
        // this stack (`nostack` is absent: the CPU pushes its frame below
        // RSP), which resumes at label 2 with RSP and RFLAGS restored.
        unsafe {
            core::arch::asm!(
                "lea r11, [rip + 2f]",
                "lidt [{probe}]",
                "xor {faulted:e}, {faulted:e}",
                "wrmsr",
                "jmp 3f",
                "2:",
                "mov {faulted:e}, 1",
                "3:",
                "lidt [{saved}]",
                probe = in(reg) core::ptr::addr_of!(probe),
                saved = in(reg) core::ptr::addr_of!(saved),
                faulted = out(reg) faulted,
                in("ecx") msr,
                in("eax") (value & 0xFFFF_FFFF) as u32,
                in("edx") (value >> 32) as u32,
                out("r11") _,
            );
        }
        (faulted == 0).then_some(value)
    }
    else
    {
        let lo: u32;
        let hi: u32;
        // SAFETY: as for the write; the `rdmsr` writes EAX and EDX only
        // when it completes, and they are ignored when it faulted.
        unsafe {
            core::arch::asm!(
                "lea r11, [rip + 2f]",
                "lidt [{probe}]",
                "xor {faulted:e}, {faulted:e}",
                "rdmsr",
                "jmp 3f",
                "2:",
                "mov {faulted:e}, 1",
                "3:",
                "lidt [{saved}]",
                probe = in(reg) core::ptr::addr_of!(probe),
                saved = in(reg) core::ptr::addr_of!(saved),
                faulted = out(reg) faulted,
                in("ecx") msr,
                out("eax") lo,
                out("edx") hi,
                out("r11") _,
            );
        }
        (faulted == 0).then_some((u64::from(hi) << 32) | u64::from(lo))
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests
{
    use super::*;

    /// A gate is encoded as a present ring-0 interrupt gate on `KERNEL_CS`
    /// with the given IST index and a zero reserved word.
    #[test]
    fn idt_entry_new_present_interrupt_gate()
    {
        let e = IdtEntry::new(0xDEAD_BEEF_1234_5678, 3, 0);
        // Present bit (bit 7 of type_attr).
        assert!(e.type_attr & 0x80 != 0, "P not set");
        // Gate type = 0xE in low nibble.
        assert_eq!(e.type_attr & 0x0F, 0xE, "should be interrupt gate");
        // DPL = 0.
        assert_eq!((e.type_attr >> 5) & 3, 0);
        assert_eq!(e.ist & 0x7, 3);
        assert_eq!(e.selector, KERNEL_CS);
        #[expect(
            clippy::used_underscore_binding,
            reason = "the test checks the reserved word the CPU requires to be zero"
        )]
        let reserved = e._reserved;
        assert_eq!(reserved, 0);
    }

    #[test]
    fn idt_entry_offset_split_correctly()
    {
        let handler: u64 = 0x1234_5678_9ABC_DEF0;
        let e = IdtEntry::new(handler, 0, 0);
        assert_eq!(u64::from(e.offset_low), handler & 0xFFFF);
        assert_eq!(u64::from(e.offset_mid), (handler >> 16) & 0xFFFF);
        assert_eq!(u64::from(e.offset_high), (handler >> 32) & 0xFFFF_FFFF);
    }
}
