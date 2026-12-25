// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/arch/riscv64/trap_frame.rs

//! RISC-V 64-bit trap frame — full user-mode register snapshot.
//!
//! [`TrapFrame`] is saved/restored by the supervisor trap handler on every
//! U-mode → S-mode transition (ecall, exception, or interrupt).
//!
//! ## Layout (280 bytes)
//!
//! Registers x1–x31 (31 × 8 = 248 bytes) + sepc (8) + scause (8) + stval (8)
//! + sstatus (8) = 280 bytes. x0 (zero) is not stored.
//!
//! The layout exactly matches the push sequence in `trap_entry` in
//! `interrupts.rs` — do not reorder fields.
//!
//! ## RISC-V ecall argument mapping
//!
//! The ecall register roles are defined in `core/kernel/docs/syscalls.md`
//! § Calling Convention (RISC-V); the accessors below implement them.

/// Full user-mode register snapshot for RISC-V 64-bit.
///
/// `#[repr(C)]` with size 280 bytes and 8-byte alignment. Field offsets
/// must match the `trap_entry` store sequence; do not reorder fields.
#[repr(C)]
pub struct TrapFrame
{
    // ── General-purpose registers x1–x31 ────────────────────────────────────
    // x0 (zero) is not stored.
    pub ra: u64,  // x1
    pub sp: u64,  // x2
    pub gp: u64,  // x3
    pub tp: u64,  // x4
    pub t0: u64,  // x5
    pub t1: u64,  // x6
    pub t2: u64,  // x7
    pub s0: u64,  // x8
    pub s1: u64,  // x9
    pub a0: u64,  // x10 — arg0 / return value
    pub a1: u64,  // x11
    pub a2: u64,  // x12
    pub a3: u64,  // x13
    pub a4: u64,  // x14
    pub a5: u64,  // x15
    pub a6: u64,  // x16
    pub a7: u64,  // x17 — syscall number
    pub s2: u64,  // x18
    pub s3: u64,  // x19
    pub s4: u64,  // x20
    pub s5: u64,  // x21
    pub s6: u64,  // x22
    pub s7: u64,  // x23
    pub s8: u64,  // x24
    pub s9: u64,  // x25
    pub s10: u64, // x26
    pub s11: u64, // x27
    pub t3: u64,  // x28
    pub t4: u64,  // x29
    pub t5: u64,  // x30
    pub t6: u64,  // x31

    // ── Control/status registers ─────────────────────────────────────────────
    /// Supervisor exception PC — user-mode program counter at trap entry.
    /// Set to `entry_point` before `return_to_user`; stepped past the `ecall` at
    /// the end of a completed syscall ([`TrapFrame::step_past_syscall`]).
    pub sepc: u64,
    /// Supervisor cause register (scause at trap entry).
    pub scause: u64,
    /// Supervisor trap value (faulting address or instruction).
    pub stval: u64,
    /// Supervisor status register at trap entry.
    /// Saved so that SPP and SPIE are correctly restored after a context
    /// switch, which can change sstatus on the physical CPU.
    pub sstatus: u64,
}

// ABI contract: `SYS_THREAD_READ_REGS` / `SYS_THREAD_WRITE_REGS` copy this struct
// as the user register file, whose size and IP, SP and x1 offsets `abi/syscall`
// publishes; userspace reads and edits the frame at those offsets.
const _: () = {
    assert!(core::mem::size_of::<TrapFrame>() == syscall::REGS_RISCV64_SIZE);
    assert!(core::mem::offset_of!(TrapFrame, sepc) == syscall::REGS_RISCV64_IP_OFFSET);
    assert!(core::mem::offset_of!(TrapFrame, sp) == syscall::REGS_RISCV64_SP_OFFSET);
    assert!(core::mem::offset_of!(TrapFrame, ra) == syscall::REGS_RISCV64_X1_OFFSET);
};

// ── Syscall / IPC accessors ───────────────────────────────────────────────────

impl TrapFrame
{
    /// Syscall number (a7 on RISC-V).
    pub fn syscall_nr(&self) -> u64
    {
        self.a7
    }

    /// Write the primary syscall return value (a0).
    pub fn set_return(&mut self, val: i64)
    {
        // Negative error codes are stored as their two's-complement bit pattern;
        // userspace reads `a0` back as i64.
        self.a0 = val.cast_unsigned();
    }

    /// Read syscall argument `n` (0-indexed).
    /// Mapping: 0=a0, 1=a1, 2=a2, 3=a3, 4=a4, 5=a5. Six is the syscall
    /// register convention's argument count.
    pub fn arg(&self, n: usize) -> u64
    {
        match n
        {
            0 => self.a0,
            1 => self.a1,
            2 => self.a2,
            3 => self.a3,
            4 => self.a4,
            5 => self.a5,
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
            0 => self.a0 = val,
            1 => self.a1 = val,
            2 => self.a2 = val,
            3 => self.a3 = val,
            4 => self.a4 = val,
            5 => self.a5 = val,
            _ =>
            {}
        }
    }

    /// Write IPC return values: primary in a0, label in a1.
    pub fn set_ipc_return(&mut self, primary: u64, label: u64)
    {
        self.a0 = primary;
        self.a1 = label;
    }

    /// Write IPC return values with badge: primary in a0, label in a1, badge in a2.
    pub fn set_ipc_return_with_badge(&mut self, primary: u64, label: u64, badge: u64)
    {
        self.a0 = primary;
        self.a1 = label;
        self.a2 = badge;
    }

    /// Write `SYS_IPC_CALL` return values: primary in a0, reply label in a1,
    /// the reply's delivered count word (`syscall::ipc_delivered_counts`) in
    /// a2. Matches `shared/syscall`'s `syscall_ipc_call`.
    pub fn set_ipc_call_return(&mut self, primary: u64, reply_label: u64, counts: u64)
    {
        self.a0 = primary;
        self.a1 = reply_label;
        self.a2 = counts;
    }

    /// Write `SYS_IPC_RECV` return values: primary in a0, label in a1,
    /// badge in a2, the delivered count word (`syscall::ipc_delivered_counts`)
    /// in a3. Matches `shared/syscall`'s `syscall_ipc_recv`.
    pub fn set_ipc_recv_return(&mut self, primary: u64, label: u64, badge: u64, counts: u64)
    {
        self.a0 = primary;
        self.a1 = label;
        self.a2 = badge;
        self.a3 = counts;
    }

    /// The message registers MR0..MR5 (a4, a5, a6, t0, t1, t2): the data
    /// words of a message of at most `syscall::MSG_REGS_DATA_MAX` words.
    pub fn msg_regs(&self) -> [u64; syscall::MSG_REGS_DATA_MAX]
    {
        [self.a4, self.a5, self.a6, self.t0, self.t1, self.t2]
    }

    /// Write `words` to the message registers from MR0 on; a word past MR5 is
    /// dropped, and a register past the last word keeps its value.
    pub fn set_msg_regs(&mut self, words: &[u64])
    {
        let regs = [
            &mut self.a4,
            &mut self.a5,
            &mut self.a6,
            &mut self.t0,
            &mut self.t1,
            &mut self.t2,
        ];
        for (reg, &word) in regs.into_iter().zip(words)
        {
            *reg = word;
        }
    }

    /// Initialise the frame for first entry to user mode.
    ///
    /// Sets the supervisor exception PC (`sepc`, the user entry point) and
    /// user stack pointer (`sp` = x2). All other fields remain zero;
    /// `return_to_user` sets `sstatus` (SPP=0, SPIE=1) immediately before
    /// `sret`.
    pub fn init_user(&mut self, entry: u64, stack: u64)
    {
        self.sepc = entry;
        self.sp = stack; // x2 = user stack pointer
    }

    /// Set the first argument register (a0 = x10) in the frame.
    /// `sched::enter`
    /// passes init's argument with it.
    pub fn set_arg0(&mut self, val: u64)
    {
        self.a0 = val;
    }

    /// The TLS base a register write names, its `tp` (x4), which
    /// `return_to_user` and the `trap_entry` U-mode return path restore from
    /// the frame on every U-mode entry.
    pub fn tls_base(&self) -> u64
    {
        self.tp
    }

    /// Put the thread's TLS base into a copy of its frame: a no-op, since the
    /// frame's `tp` is the TLS base on riscv64.
    #[expect(
        clippy::unused_self,
        clippy::needless_pass_by_ref_mut,
        reason = "the method is the riscv64 half of a cross-architecture `TrapFrame` method \
                  (core/kernel/docs/arch-interface.md § `trap_frame`), whose x86-64 half writes \
                  `fs_base`; riscv64 needs no write"
    )]
    pub fn report_tls_base(&mut self, _saved: &super::context::SavedState) {}

    /// User-mode instruction pointer (`sepc`). Used by diagnostics that report
    /// where a thread last entered the kernel.
    pub fn instruction_pointer(&self) -> u64
    {
        self.sepc
    }

    /// Point a syscall frame at the `ecall` the thread entered through, so a
    /// return to user mode re-executes it, and return that address. `sepc`
    /// already holds the `ecall`: the syscall dispatcher steps it past only at
    /// the end of a syscall that completed
    /// ([`step_past_syscall`](Self::step_past_syscall)).
    pub fn rewind_syscall(&mut self) -> u64
    {
        self.sepc
    }

    /// Undo [`rewind_syscall`](Self::rewind_syscall), whose result was `at`,
    /// when the syscall completes instead of re-executing. Nothing to undo: the
    /// syscall dispatcher steps an unchanged `sepc` past the `ecall` at the end
    /// of a completed syscall ([`step_past_syscall`](Self::step_past_syscall)),
    /// and leaves a rewritten one (a fault handler's `SYS_THREAD_WRITE_REGS`) to
    /// stand.
    #[expect(
        clippy::unused_self,
        reason = "the method is the riscv64 half of a cross-architecture `TrapFrame` method \
                  (core/kernel/docs/arch-interface.md § `trap_frame`), whose x86-64 half writes \
                  `rip`; riscv64 needs no write"
    )]
    pub fn complete_rewound_syscall(&mut self, _at: u64) {}

    /// Step the frame of a completed syscall past the `ecall` the thread
    /// entered through, `at` being `sepc` at the syscall's entry, unless `sepc`
    /// was rewritten since (a fault handler's `SYS_THREAD_WRITE_REGS`), which
    /// stands. Until this step `sepc` names the `ecall`, as
    /// `SYS_THREAD_READ_REGS` of the blocked thread and the handler of a
    /// syscall-point upcall read it (docs/fault-handling.md § Delivery points).
    pub fn step_past_syscall(&mut self, at: u64)
    {
        if self.sepc == at
        {
            // Address arithmetic: wraps, as the program counter does.
            self.sepc = at.wrapping_add(ECALL_INSN_BYTES);
        }
    }

    /// Validate and sanitize a user-supplied register snapshot before it is
    /// resumed in user mode: reject a non-user `sepc`, clear the
    /// kernel-internal trap-cause fields, and replace `sstatus` with the value
    /// `return_to_user` gives a first entry (SPIE set, every other field clear).
    ///
    /// The `trap_entry` epilogue restores `sstatus` from the frame before
    /// `sret`, and no `sstatus` field is the user's to choose: a supplied SPP
    /// would `sret` to S-mode at a user `sepc`, SUM or MXR would widen the
    /// kernel's own access to user pages, and an FS or VS chosen by the caller
    /// could turn the units on for a thread whose state is not loaded. A
    /// thread whose frame is written is switched out, so its own FS/VS are
    /// already Off; its switch-in sets them from its extended state, and a
    /// first entry left Off takes the first-use trap, which finds its state.
    ///
    /// Returns `Err(())` if `sepc` is not a user address; the caller maps this
    /// to `SyscallError::InvalidArgument`.
    pub fn sanitize_for_user_resume(&mut self) -> Result<(), ()>
    {
        if self.sepc >= crate::mm::user_va_top()
        {
            return Err(());
        }

        // scause and stval are kernel-internal; zero them out to prevent
        // spurious fault handling on resume.
        self.scause = 0;
        self.stval = 0;
        self.sstatus = SSTATUS_USER_RESUME;
        Ok(())
    }
}

/// Bytes of the `ecall` instruction (`0x0000_0073`), which has no compressed
/// form.
const ECALL_INSN_BYTES: u64 = 4;

/// The `sstatus` a user thread resumes with: SPIE (bit 5) set so `sret`
/// enables interrupts, SPP (bit 8) clear so it returns to U-mode, and SIE,
/// SUM, MXR, FS, and VS clear. The value `return_to_user` writes for a first
/// entry.
const SSTATUS_USER_RESUME: u64 = 1 << 5;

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
        assert_eq!(size_of::<TrapFrame>(), 280);
        // a0 = x10 (10th GPR saved), a7 = x17 (17th); the CSRs trail the GPRs.
        assert_eq!(offset_of!(TrapFrame, a0), 72);
        assert_eq!(offset_of!(TrapFrame, a7), 128);
        assert_eq!(offset_of!(TrapFrame, sepc), 248);
        assert_eq!(offset_of!(TrapFrame, scause), 256);
        assert_eq!(offset_of!(TrapFrame, stval), 264);
    }

    /// A syscall frame whose saved `sepc` (the `ecall`) is `sepc`.
    fn syscall_frame(sepc: u64) -> TrapFrame
    {
        // SAFETY: every field is a `u64`, for which zero is valid.
        let mut tf: TrapFrame = unsafe { core::mem::zeroed() };
        tf.sepc = sepc;
        tf
    }

    // Defect caught: a step that misses a completed syscall re-executes its
    // `ecall`, and a step by the wrong length resumes inside or past the next
    // instruction.
    #[test]
    fn a_step_moves_an_unchanged_sepc_past_the_ecall()
    {
        let mut tf = syscall_frame(0x40_1000);
        tf.step_past_syscall(0x40_1000);
        assert_eq!(tf.sepc, 0x40_1004);
    }

    // Defect caught: a step that resets a rewritten `sepc` discards the
    // instruction pointer a fault handler wrote while the thread was blocked
    // in the syscall.
    #[test]
    fn a_step_leaves_a_sepc_rewritten_since_the_entry()
    {
        let mut tf = syscall_frame(0x40_1000);
        tf.sepc = 0x40_5000;
        tf.step_past_syscall(0x40_1000);
        assert_eq!(tf.sepc, 0x40_5000);
    }

    // Defect caught: a WRITE_REGS frame carrying SPP, SUM, MXR, or a live FS/VS
    // reaching hardware through the trap epilogue's `sstatus` restore.
    #[test]
    fn sanitize_replaces_supplied_sstatus_with_the_user_resume_value()
    {
        // SAFETY: TrapFrame is a plain struct of u64 fields; all-zero is valid.
        let mut tf: TrapFrame = unsafe { core::mem::zeroed() };
        tf.sepc = 0x1000;
        // SIE | SPP | SUM | MXR | FS = Dirty | VS = Dirty, SPIE clear.
        tf.sstatus = (1 << 1) | (1 << 8) | (1 << 18) | (1 << 19) | (0x3 << 13) | (0x3 << 9);
        assert_eq!(tf.sanitize_for_user_resume(), Ok(()));
        assert_eq!(tf.sstatus, 1 << 5);
    }

    // The defect caught: a bound that admits an address no paging mode's user half
    // holds, so a write that names one is accepted.
    #[test]
    fn sanitize_refuses_a_pc_outside_the_user_half()
    {
        let top = crate::mm::user_va_top();
        for (sepc, admitted) in [
            (top - 2, true),
            (top, false),
            (1 << 56, false),
            (1 << 63, false),
        ]
        {
            // SAFETY: TrapFrame is a plain struct of u64 fields; all-zero is valid.
            let mut tf: TrapFrame = unsafe { core::mem::zeroed() };
            tf.sepc = sepc;
            assert_eq!(tf.sanitize_for_user_resume().is_ok(), admitted, "{sepc:#x}");
        }
    }
}
