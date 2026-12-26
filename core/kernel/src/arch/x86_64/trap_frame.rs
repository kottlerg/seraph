// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/arch/x86_64/trap_frame.rs

//! x86-64 trap/syscall frame — full user-mode register snapshot.
//!
//! [`TrapFrame`] is built on the kernel stack by `syscall_entry`
//! (`core/kernel/src/arch/x86_64/syscall.rs`, for `SYSCALL`-initiated entries)
//! and by `tf_build_asm` (`core/kernel/src/arch/x86_64/idt.rs`, for exceptions
//! and ring-3 interrupts). Both reserve 168 bytes with `sub rsp, 168` and fill
//! each field with an explicit `mov` at the offsets below.
//!
//! ## Layout (168 bytes)
//!
//! ```text
//! offset   0: rax
//! offset   8: rbx
//! offset  16: rcx   (= user RIP after SYSCALL; not a true argument register)
//! offset  24: rdx
//! offset  32: rsi
//! offset  40: rdi
//! offset  48: rbp
//! offset  56: r8
//! offset  64: r9
//! offset  72: r10
//! offset  80: r11   (= user RFLAGS after SYSCALL)
//! offset  88: r12
//! offset  96: r13
//! offset 104: r14
//! offset 112: r15
//! offset 120: rip     (explicit user RIP; = rcx on SYSCALL entry)
//! offset 128: rflags  (explicit user RFLAGS; = r11 on SYSCALL entry)
//! offset 136: rsp     (user RSP saved before switching to kernel stack)
//! offset 144: cs      (user code segment selector)
//! offset 152: ss      (user stack segment selector)
//! offset 160: fs_base (zeroed on entry; the TLS base is SavedState.fs_base)
//! ```
//!
//! After `syscall_entry` reserves the frame (`sub rsp, 168`), RSP points at
//! `rax` (offset 0), which is the address passed to `crate::syscall::dispatch`
//! as the `TrapFrame` pointer.
//!
//! ## Syscall argument mapping (x86-64)
//!
//! Register roles are defined in [syscalls.md](../../../docs/syscalls.md)
//! § Calling Convention; [`TrapFrame::arg`] and [`TrapFrame::syscall_nr`]
//! read them from the frame.
//!
//! `syscall_entry` stores the `SYSCALL`-clobbered `rcx`/`r11` in both their
//! GPR slots and the dedicated `rip`/`rflags` fields; `sysretq` returns
//! through the `rip`/`rflags` fields.

#![expect(
    clippy::cast_sign_loss,
    reason = "`set_return` stores the i64 syscall result into rax as raw u64 bits; the sign \
              reinterpretation is intentional"
)]
#![expect(clippy::cast_lossless, reason = "u16→u64 segment register widening")]

/// Full user-mode register snapshot saved on the kernel stack at every
/// kernel entry (syscall, exception, or interrupt from ring-3).
///
/// `#[repr(C)]` with size 168 bytes and 8-byte alignment. Field offsets
/// must match the offsets `syscall_entry` (`syscall.rs`) and
/// `tf_build_asm`/`tf_resume_asm` (`idt.rs`) store and load; do not reorder fields.
#[repr(C)]
pub struct TrapFrame
{
    // ── General-purpose registers ─────────────────────────────────────────
    // Offsets 0-112: lowest virtual addresses in the frame.
    /// rax — syscall number on entry; primary return value on exit.
    pub rax: u64,
    pub rbx: u64,
    /// rcx — clobbered by SYSCALL (holds user RIP). See `rip` field.
    pub rcx: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rbp: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    /// r11 — clobbered by SYSCALL (holds user RFLAGS). See `rflags` field.
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,

    // ── CPU-state fields ──────────────────────────────────────────────────
    // Offsets 120-160: highest virtual addresses in the frame.
    /// User-mode instruction pointer (= rcx on SYSCALL entry; = RIP in interrupt frame).
    pub rip: u64,
    /// User-mode RFLAGS (= r11 on SYSCALL entry).
    pub rflags: u64,
    /// User-mode stack pointer (from `PerCpuData::user_rsp` on SYSCALL entry;
    /// from the hardware interrupt frame on exception/IRQ entry).
    pub rsp: u64,
    /// User code segment selector (e.g. 0x23 = `USER_CS`, ring 3).
    pub cs: u64,
    /// User stack segment selector (e.g. 0x1B = `USER_DS`, ring 3).
    pub ss: u64,
    /// Zeroed on every entry: the thread's TLS base is `SavedState.fs_base`,
    /// which `SYS_THREAD_READ_REGS` reports in this word of the register file.
    pub fs_base: u64,
}

// ABI contract: `SYS_THREAD_READ_REGS` / `SYS_THREAD_WRITE_REGS` copy this struct
// as the user register file, whose size and IP, SP, flags, rax, rdi and
// fs_base offsets `abi/syscall` publishes; userspace edits the frame at those
// offsets.
const _: () = {
    assert!(core::mem::size_of::<TrapFrame>() == syscall::REGS_X86_64_SIZE);
    assert!(core::mem::offset_of!(TrapFrame, rip) == syscall::REGS_X86_64_IP_OFFSET);
    assert!(core::mem::offset_of!(TrapFrame, rsp) == syscall::REGS_X86_64_SP_OFFSET);
    assert!(core::mem::offset_of!(TrapFrame, rflags) == syscall::REGS_X86_64_FLAGS_OFFSET);
    assert!(core::mem::offset_of!(TrapFrame, rax) == syscall::REGS_X86_64_RAX_OFFSET);
    assert!(core::mem::offset_of!(TrapFrame, rdi) == syscall::REGS_X86_64_RDI_OFFSET);
    assert!(core::mem::offset_of!(TrapFrame, fs_base) == syscall::REGS_X86_64_FS_BASE_OFFSET);
};

/// Length of the `syscall` instruction (`0F 05`).
const SYSCALL_INSN_BYTES: u64 = 2;

// ── Syscall / IPC accessors ───────────────────────────────────────────────────

impl TrapFrame
{
    /// Syscall number (rax on x86-64).
    pub fn syscall_nr(&self) -> u64
    {
        self.rax
    }

    /// Write the primary syscall return value (rax).
    pub fn set_return(&mut self, val: i64)
    {
        self.rax = val as u64;
    }

    /// Read syscall argument `n` (0-indexed).
    /// Mapping: 0=rdi, 1=rsi, 2=rdx, 3=r10, 4=r8, 5=r9. Six is the syscall
    /// register convention's argument count.
    pub fn arg(&self, n: usize) -> u64
    {
        match n
        {
            0 => self.rdi,
            1 => self.rsi,
            2 => self.rdx,
            3 => self.r10,
            4 => self.r8,
            5 => self.r9,
            _ => 0,
        }
    }

    /// Write syscall argument `n` (0-indexed, mapped as for [`arg`](Self::arg)),
    /// which the thread reads back in user mode: a continued syscall's rest
    /// (core/kernel/docs/syscalls.md § Continued Syscalls). An index past the
    /// six argument registers writes nothing.
    pub fn set_arg(&mut self, n: usize, val: u64)
    {
        match n
        {
            0 => self.rdi = val,
            1 => self.rsi = val,
            2 => self.rdx = val,
            3 => self.r10 = val,
            4 => self.r8 = val,
            5 => self.r9 = val,
            _ =>
            {}
        }
    }

    /// Write IPC return values: primary in rax, label in rdx.
    pub fn set_ipc_return(&mut self, primary: u64, label: u64)
    {
        self.rax = primary;
        self.rdx = label;
    }

    /// Write IPC return values with badge: primary in rax, label in rdx, badge in rsi.
    pub fn set_ipc_return_with_badge(&mut self, primary: u64, label: u64, badge: u64)
    {
        self.rax = primary;
        self.rdx = label;
        self.rsi = badge;
    }

    /// Write `SYS_IPC_CALL` return values: primary in rax, reply label in
    /// rdx, the reply's delivered count word (`syscall::ipc_delivered_counts`)
    /// in r10. Matches `shared/syscall`'s `syscall_ipc_call`.
    pub fn set_ipc_call_return(&mut self, primary: u64, reply_label: u64, counts: u64)
    {
        self.rax = primary;
        self.rdx = reply_label;
        self.r10 = counts;
    }

    /// Write `SYS_IPC_RECV` return values: primary in rax, label in rdx,
    /// badge in rsi, the delivered count word (`syscall::ipc_delivered_counts`)
    /// in r10. Matches `shared/syscall`'s `syscall_ipc_recv`.
    pub fn set_ipc_recv_return(&mut self, primary: u64, label: u64, badge: u64, counts: u64)
    {
        self.rax = primary;
        self.rdx = label;
        self.rsi = badge;
        self.r10 = counts;
    }

    /// The message registers MR0..MR5 (r8, r9, r12, r13, r14, r15): the data
    /// words of a message of at most `syscall::MSG_REGS_DATA_MAX` words.
    pub fn msg_regs(&self) -> [u64; syscall::MSG_REGS_DATA_MAX]
    {
        [self.r8, self.r9, self.r12, self.r13, self.r14, self.r15]
    }

    /// Write `words` to the message registers from MR0 on; a word past MR5 is
    /// dropped, and a register past the last word keeps its value.
    pub fn set_msg_regs(&mut self, words: &[u64])
    {
        let regs = [
            &mut self.r8,
            &mut self.r9,
            &mut self.r12,
            &mut self.r13,
            &mut self.r14,
            &mut self.r15,
        ];
        for (reg, &word) in regs.into_iter().zip(words)
        {
            *reg = word;
        }
    }

    /// Initialise the frame for first entry to user mode.
    ///
    /// Sets the user entry point (`rip`), user stack (`rsp`), segment
    /// selectors (ring-3 CS/SS), and RFLAGS (IF=1). All other fields remain
    /// zero.
    pub fn init_user(&mut self, entry: u64, stack: u64)
    {
        self.rip = entry;
        self.rsp = stack;
        self.cs = super::gdt::USER_CS as u64;
        self.ss = super::gdt::USER_DS as u64;
        self.rflags = 0x202; // IF=1, reserved bit 1 set
    }

    /// Set the first argument register (rdi) in the frame.
    /// `sched::enter` passes
    /// init's argument with it.
    pub fn set_arg0(&mut self, val: u64)
    {
        self.rdi = val;
    }

    /// The TLS base a register write names, its `fs_base` word, which
    /// `context::seed_tls_base` stores in the saved switch state: the frame's
    /// own word is loaded by no return to user mode.
    pub fn tls_base(&self) -> u64
    {
        self.fs_base
    }

    /// Put the thread's TLS base, which its saved switch state `saved` holds
    /// and every entry leaves out of the frame, into a copy of its frame.
    pub fn report_tls_base(&mut self, saved: &super::context::SavedState)
    {
        self.fs_base = saved.fs_base;
    }

    /// User-mode instruction pointer (`rip`). Used by diagnostics that report
    /// where a thread last entered the kernel.
    pub fn instruction_pointer(&self) -> u64
    {
        self.rip
    }

    /// Point a syscall frame at the `syscall` instruction the thread entered
    /// through, so a return to user mode re-executes it, and return that
    /// address. `rip` holds the next instruction (SYSCALL saved it in `rcx`),
    /// and `syscall` is two bytes (`0F 05`).
    pub fn rewind_syscall(&mut self) -> u64
    {
        // Address arithmetic: wraps, as the instruction pointer does.
        self.rip = self.rip.wrapping_sub(SYSCALL_INSN_BYTES);
        self.rip
    }

    /// Undo [`rewind_syscall`](Self::rewind_syscall), whose result was `at`,
    /// when the syscall completes instead of re-executing: the thread
    /// continues past the instruction, unless its instruction pointer was
    /// rewritten since (a fault handler's `SYS_THREAD_WRITE_REGS`), which
    /// stands.
    pub fn complete_rewound_syscall(&mut self, at: u64)
    {
        if self.rip == at
        {
            self.rip = at.wrapping_add(SYSCALL_INSN_BYTES);
        }
    }

    /// Step the frame of a completed syscall past the `syscall` instruction the
    /// thread entered through, `at` being `rip` at the syscall's entry. Nothing
    /// to do: `rip` names the next instruction for the whole syscall (SYSCALL
    /// saved it in `rcx`).
    #[expect(
        clippy::unused_self,
        reason = "the method is the x86-64 half of a cross-architecture `TrapFrame` method \
                  (core/kernel/docs/arch-interface.md § `trap_frame`), whose riscv64 half writes \
                  `sepc`; x86-64 needs no write"
    )]
    pub fn step_past_syscall(&mut self, _at: u64) {}

    /// Validate and sanitize a user-supplied register snapshot before it is
    /// resumed in user mode: reject a non-canonical instruction pointer, stack
    /// pointer or TLS base (which the context switch writes to `IA32_FS_BASE`,
    /// where a non-canonical value is a `#GP` in ring 0), force ring-3 segment
    /// selectors, and clear privilege bits from RFLAGS.
    ///
    /// Returns `Err(())` if `rip`, `rsp` or `fs_base` is non-canonical; the
    /// caller maps this to `SyscallError::InvalidArgument`.
    pub fn sanitize_for_user_resume(&mut self) -> Result<(), ()>
    {
        // Canonical user address: below the boot paging depth's lower-half
        // limit (`1 << 47`, or `1 << 56` under `CR4.LA57`).
        let limit = super::paging::user_canonical_limit();
        if self.rip >= limit || self.rsp >= limit || self.fs_base >= limit
        {
            return Err(());
        }

        // Force segment selectors to user-mode values (ring 3, RPL=3).
        self.cs = super::gdt::USER_CS as u64;
        self.ss = super::gdt::USER_DS as u64;

        // rflags: force IF (bit 9) and reserved bit 1 on. Clear IOPL (bits 12-13),
        // NT (bit 14), reserved bit 15, RF (bit 16), VM (bit 17), and VIP (bit 20).
        // AC (bit 18) and VIF (bit 19) are not cleared by this mask.
        self.rflags = (self.rflags | 0x202) & !0x0013_F000;
        Ok(())
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests
{
    use super::*;
    use core::mem::{offset_of, size_of};

    // ABI contract: the trap entry/exit assembly saves and restores registers at these
    // exact TrapFrame offsets. Layout and asm MUST agree, or a fault corrupts user state.
    #[test]
    fn trap_frame_layout_matches_asm()
    {
        assert_eq!(size_of::<TrapFrame>(), 168);
        assert_eq!(offset_of!(TrapFrame, rax), 0);
        assert_eq!(offset_of!(TrapFrame, rbx), 8);
        assert_eq!(offset_of!(TrapFrame, rcx), 16);
        assert_eq!(offset_of!(TrapFrame, rdx), 24);
        assert_eq!(offset_of!(TrapFrame, rsi), 32);
        assert_eq!(offset_of!(TrapFrame, rdi), 40);
        assert_eq!(offset_of!(TrapFrame, rbp), 48);
        assert_eq!(offset_of!(TrapFrame, r8), 56);
        assert_eq!(offset_of!(TrapFrame, r9), 64);
        assert_eq!(offset_of!(TrapFrame, r10), 72);
        assert_eq!(offset_of!(TrapFrame, r11), 80);
        assert_eq!(offset_of!(TrapFrame, r12), 88);
        assert_eq!(offset_of!(TrapFrame, r13), 96);
        assert_eq!(offset_of!(TrapFrame, r14), 104);
        assert_eq!(offset_of!(TrapFrame, r15), 112);
        assert_eq!(offset_of!(TrapFrame, rip), 120);
        assert_eq!(offset_of!(TrapFrame, rflags), 128);
        assert_eq!(offset_of!(TrapFrame, rsp), 136);
        assert_eq!(offset_of!(TrapFrame, cs), 144);
        assert_eq!(offset_of!(TrapFrame, ss), 152);
        assert_eq!(offset_of!(TrapFrame, fs_base), 160);
    }

    /// A syscall frame whose saved `rip` (the instruction after `syscall`) is
    /// `rip`.
    fn syscall_frame(rip: u64) -> TrapFrame
    {
        // SAFETY: every field is a `u64`, for which zero is valid.
        let mut tf: TrapFrame = unsafe { core::mem::zeroed() };
        tf.rip = rip;
        tf
    }

    // Defect caught: a rewind by the wrong length restarts at the wrong
    // instruction, and an undo that misses the rewind returns into the
    // `syscall` again, re-executing a syscall that already failed.
    #[test]
    fn a_rewind_names_the_syscall_instruction_and_its_undo_returns_past_it()
    {
        let mut tf = syscall_frame(0x40_1002);
        assert_eq!(tf.rewind_syscall(), 0x40_1000);
        assert_eq!(tf.rip, 0x40_1000);
        tf.complete_rewound_syscall(0x40_1000);
        assert_eq!(tf.rip, 0x40_1002);
    }

    // Defect caught: a step that moves `rip`, which already names the
    // instruction after `syscall`, skips an instruction of the caller.
    #[test]
    fn a_step_leaves_rip_past_the_syscall()
    {
        let mut tf = syscall_frame(0x40_1002);
        tf.step_past_syscall(0x40_1002);
        assert_eq!(tf.rip, 0x40_1002);
    }

    // Defect caught: an undo that resets a rewritten `rip` discards the
    // instruction pointer a fault handler wrote before declining the fault.
    #[test]
    fn an_undo_leaves_an_instruction_pointer_rewritten_since_the_rewind()
    {
        let mut tf = syscall_frame(0x40_1002);
        let at = tf.rewind_syscall();
        tf.rip = 0x40_5000;
        tf.complete_rewound_syscall(at);
        assert_eq!(tf.rip, 0x40_5000);
    }

    // Defect caught: a written TLS base outside the user half reaching the
    // saved switch state, whose `WRMSR IA32_FS_BASE` at the next switch-in then
    // faults in the kernel on a non-canonical value.
    #[test]
    fn sanitize_refuses_a_tls_base_outside_the_user_half()
    {
        let limit = super::super::paging::user_canonical_limit();
        let mut tf = syscall_frame(0x40_1000);
        tf.fs_base = limit - 1;
        assert_eq!(tf.sanitize_for_user_resume(), Ok(()));
        for refused in [limit, 0x8000_0000_0000_0000, u64::MAX]
        {
            tf.fs_base = refused;
            assert_eq!(tf.sanitize_for_user_resume(), Err(()), "{refused:#x}");
        }
    }
}
