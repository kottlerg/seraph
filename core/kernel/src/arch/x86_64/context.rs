// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/arch/x86_64/context.rs

//! x86-64 thread context management.
//!
//! `SavedState` holds the kernel-mode callee-saved register set for one thread.
//! `new_state` constructs the initial state for a new thread.
//!
//! `switch` saves the current thread's callee-saved registers to `*current`
//! and restores them from `*next`, then jumps to `next.rip`; with shadow
//! stacks on it switches the shadow stack too and returns to `next.rip`.
//!
//! `return_to_user` builds an `iretq` frame from a [`TrapFrame`] on the
//! current kernel stack and transitions to ring-3 user mode.

use crate::arch::ThreadKind;

// ── SavedState ────────────────────────────────────────────────────────────────

/// Kernel-mode callee-saved register state for one thread.
///
/// On each context switch only this minimal set is saved/restored (see
/// `core/kernel/docs/scheduler.md` § What Gets Saved and Restored). Caller-saved
/// registers are the calling code's responsibility per the System V AMD64 ABI.
///
/// ## Field offsets (used by assembly in `switch`)
///
/// | Offset | Field       |
/// |--------|-------------|
/// |  0     | `rip`       |
/// |  8     | `rsp`       |
/// | 16     | `rbx`       |
/// | 24     | `rbp`       |
/// | 32     | `r12`       |
/// | 40     | `r13`       |
/// | 48     | `r14`       |
/// | 56     | `r15`       |
/// | 64     | `fs_base`   |
/// | 72     | `rflags`    |
/// | 80     | `ssp`       |
/// | 88     | `ssp_token` |
///
/// The offsets are checked at compile time below the struct.
#[derive(Debug, Default, Clone, Copy)]
#[repr(C)]
pub struct SavedState
{
    /// Instruction pointer — where execution resumes after `switch` returns.
    pub rip: u64,
    /// Stack pointer.
    pub rsp: u64,
    /// Callee-saved general-purpose registers.
    pub rbx: u64,
    pub rbp: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    /// FS.base MSR — per-thread TLS pointer (0 for kernel threads).
    pub fs_base: u64,
    /// RFLAGS at the moment of the switch.
    pub rflags: u64,
    /// With shadow stacks on (`shadow_stack::enabled`), the address of the
    /// restore token `switch` restores the thread's shadow stack from: one
    /// word below the shadow-stack pointer of its last switch-out, or the
    /// token of its fresh stack (`shadow_stack::fresh_words`). 0 otherwise.
    pub ssp: u64,
    /// With shadow stacks on, the address of the thread's supervisor token,
    /// which `switch` loads into `IA32_PL0_SSP`. 0 otherwise.
    pub ssp_token: u64,
}

// The offsets `switch` addresses the fields at.
const _: () = {
    use core::mem::offset_of;
    assert!(offset_of!(SavedState, rip) == 0);
    assert!(offset_of!(SavedState, rsp) == 8);
    assert!(offset_of!(SavedState, rbx) == 16);
    assert!(offset_of!(SavedState, rbp) == 24);
    assert!(offset_of!(SavedState, r12) == 32);
    assert!(offset_of!(SavedState, r13) == 40);
    assert!(offset_of!(SavedState, r14) == 48);
    assert!(offset_of!(SavedState, r15) == 56);
    assert!(offset_of!(SavedState, fs_base) == 64);
    assert!(offset_of!(SavedState, rflags) == 72);
    assert!(offset_of!(SavedState, ssp) == 80);
    assert!(offset_of!(SavedState, ssp_token) == 88);
};

impl SavedState
{
    /// Return the thread's resume instruction pointer.
    ///
    /// For a newly created thread this is the entry function address; for a
    /// resumed thread it is the return address from the previous `switch` call.
    pub fn entry_point(&self) -> u64
    {
        self.rip
    }

    /// Return the initial user-mode argument stored at thread creation.
    ///
    /// `new_state` stashes `arg` in `rbx`; `sched::enter` reads it back here
    /// and forwards it to the user-mode `TrapFrame` via `set_arg0`.
    pub fn user_arg(&self) -> u64
    {
        self.rbx
    }
}

/// Seed the initial TLS base for a thread being configured.
///
/// x86-64 carries the canonical per-thread TLS pointer in
/// `SavedState.fs_base`. The first `switch()` into this thread loads the
/// value into `IA32_FS_BASE` via `wrmsr` before jumping to the user-thread
/// trampoline; subsequent switches `rdmsr` the live MSR on save and `wrmsr`
/// on restore.
#[inline]
pub fn seed_tls_base(saved: &mut SavedState, tls_base: u64)
{
    saved.fs_base = tls_base;
}

/// Record the base of the thread's kernel stack. A no-op on x86-64: no code
/// reads a stack floor, since a fault on a kernel stack's guard page
/// escalates to a double fault on IST1 (riscv64 writes it to the per-CPU
/// floor its trap entry checks).
#[inline]
pub fn set_stack_floor(_saved: &mut SavedState, _floor: u64) {}

/// Record a new thread's fresh shadow stack (`shadow_stack::init_stack`),
/// which `switch` enters on the thread's first switch-in.
#[inline]
pub fn set_shadow_stack(saved: &mut SavedState, stack: super::shadow_stack::ShadowStack)
{
    saved.ssp = stack.ssp;
    saved.ssp_token = stack.token;
}

/// The thread's supervisor shadow-stack token, for a first run that is not a
/// switch-in (`sched::enter`, `shadow_stack::load_thread_token`); 0 with
/// shadow stacks off.
#[inline]
pub fn shadow_stack_token(saved: &SavedState) -> u64
{
    saved.ssp_token
}

/// Round a user-supplied stack pointer to the ABI alignment expected at an
/// `extern "C"` entry point. On x86-64 `SysV`, `rsp` ≡ 8 (mod 16) at function
/// entry — the 8 accounts for the return address a normal `call` would have
/// pushed — so the first 16-byte-aligned SSE/AVX access in the callee (e.g. a
/// compiler-emitted `vmovaps (%rsp)`) does not `#GP`.
#[inline]
pub fn align_initial_stack(sp: u64) -> u64
{
    (sp & !0xF).wrapping_sub(8)
}

// ── new_state ─────────────────────────────────────────────────────────────────

/// Construct the initial [`SavedState`] for a new thread.
///
/// `entry`     — virtual address of the thread's entry function.
/// `stack_top` — top of the thread's kernel stack (RSP starts here).
/// `arg`       — first argument; stashed in `rbx`. `switch` only restores `rbx`;
///               `sched::enter` reads it back via [`SavedState::user_arg`] for
///               init, and the idle entry ignores it.
/// `kind`      — selects the initial RFLAGS (interrupt-enable) for the first
///               dispatch; see below.
pub fn new_state(entry: u64, stack_top: u64, arg: u64, kind: ThreadKind) -> SavedState
{
    // User threads start with IF=0 (0x002) so the first-dispatch trampoline runs
    // interrupts-masked; kernel threads (idle) start with IF=1 (0x200) to wake from
    // `hlt`. See core/kernel/docs/scheduling-internals.md § Cross-CPU TCB Ownership
    // (first-dispatch trampoline, #160).
    let rflags = match kind
    {
        ThreadKind::User => 0x002,
        ThreadKind::Kernel => 0x200,
    };
    SavedState {
        rip: entry,
        rsp: stack_top,
        rbx: arg, // carried to entry via rbx; idle ignores it
        rflags,
        ..SavedState::default()
    }
}

// ── switch ────────────────────────────────────────────────────────────────────

/// Save the current thread's kernel registers to `*current` and restore
/// the next thread's registers from `*next`, then jump to `next.rip`.
///
/// For a thread's first run, `next.rip` is its entry function; for a resumed
/// thread, `next.rip` is the return address of the previous `switch` call.
///
/// With shadow stacks on (`shadow_stack::enabled`), `switch` also moves the
/// shadow-stack pointer to next's shadow stack through the restore token
/// `next.ssp` names, leaves a restore token on the outgoing one and records
/// it in `current.ssp`, loads `IA32_PL0_SSP` with `next.ssp_token`, and
/// resumes by `ret`, so the shadow stack checks `next.rip`
/// (core/kernel/docs/return-address-integrity.md § x86-64 Mechanism). When
/// `current` and `next` are the same thread, the shadow stack stays as it is.
/// Without shadow stacks it resumes through the retpoline thunk
/// (`__x86_indirect_thunk_r11`). On next's stack it fills the return stack
/// buffer first where the transient-execution selection asks for it
/// (`mitigation`, `SPECULATION_CONTROL_RSB_FILL_SWITCH`), which it does only
/// with shadow stacks off.
///
/// # Safety
/// Both pointers must be valid, aligned `SavedState` values. The caller
/// must have already released the scheduler lock (`schedule()` calls
/// `sched.lock.release_lock_only()` before invoking `switch()`) and must
/// have interrupts disabled. `save_flag` is the outgoing thread's `context_saved`;
/// `switch` writes `1` to it after every store into `*current` completes (a null
/// pointer skips the write). Its cross-CPU protocol is
/// `core/kernel/docs/scheduling-internals.md` § Cross-CPU TCB Ownership.
#[cfg(not(test))]
#[unsafe(naked)]
pub unsafe extern "C" fn switch(
    current: *mut SavedState,
    next: *const SavedState,
    save_flag: *const core::sync::atomic::AtomicU32,
)
{
    // rdi = current, rsi = next, rdx = save_flag
    core::arch::naked_asm!(
        // ── Save current thread ───────────────────────────────────────────
        // Pop return address into rax; the caller will "return" to it when this
        // thread is resumed. This is the standard rip-via-ret trick.
        "pop rax",
        "mov [rdi + 0],  rax", // rip  = return address
        "mov [rdi + 8],  rsp", // rsp  (after pop; matches what restore expects)
        "mov [rdi + 16], rbx",
        "mov [rdi + 24], rbp",
        "mov [rdi + 32], r12",
        "mov [rdi + 40], r13",
        "mov [rdi + 48], r14",
        "mov [rdi + 56], r15",
        // rflags
        "pushfq",
        "pop rax",
        "mov [rdi + 72], rax",
        // ── Save fs_base ──────────────────────────────────────────────────
        // saved_state.fs_base (offset 64) is the last save-side field
        // written. rdmsr clobbers rdx (which carries the save_flag
        // pointer), so we stash it in r11 (caller-saved per System V
        // AMD64; not part of SavedState). The `context_saved = 1`
        // publication and the `popfq` that re-enables interrupts are
        // both delayed until after the rsp swap (see #117 ordering note
        // below in the restore phase).
        "mov r11, rdx", // r11 = save_flag (rdx clobbered by rdmsr)
        // fs_base: read the currently-live user TLS base from IA32_FS_BASE
        // (MSR 0xc0000100). rdmsr returns high 32 bits in edx, low 32 in
        // eax; combine into rax.
        "mov ecx, 0xc0000100",
        "rdmsr",
        "shl rdx, 32",
        "or  rax, rdx",
        "mov [rdi + 64], rax", // saved_state.fs_base
        // ── Shadow stack (only while shadow stacks are on) ────────────────
        // SSP names the shadow copy of the return address popped above. Save
        // the word below it, where `saveprevssp` leaves the outgoing stack's
        // restore token; move SSP to next's stack through the restore token
        // its `ssp` names (`rstorssp` faults when there is none); and point
        // IA32_PL0_SSP at next's supervisor token. Both tokens are written
        // before the `context_saved` publication below, so a CPU that resumes
        // the outgoing thread finds its restore token. A switch to the running
        // thread itself (`schedule` falls back from idle to idle) keeps the
        // shadow stack as it is: no restore token lies below its SSP yet, so
        // `rstorssp` would fault, and the `ret` below checks the shadow copy
        // its own call of `switch` pushed.
        "cmp byte ptr [rip + {shadow}], 0",
        "je 2f",
        "cmp rdi, rsi",
        "je 2f",
        "rdsspq rax",
        "sub rax, 8",
        "mov [rdi + 80], rax", // saved_state.ssp
        "mov rax, [rsi + 80]",
        "rstorssp [rax]",
        "saveprevssp",
        "mov rax, [rsi + 88]", // next.ssp_token
        "mov rdx, rax",
        "shr rdx, 32",
        "mov ecx, {pl0_ssp}",
        "wrmsr",
        "2:",
        // ── Restore next thread ───────────────────────────────────────────
        // #117 ordering invariant: the `context_saved = 1` publication and `popfq` MUST
        // both stay below the rsp swap (`mov rsp, [rsi + 8]`); see
        // core/kernel/docs/scheduling-internals.md § Cross-CPU TCB Ownership.
        // Restore fs_base into IA32_FS_BASE before any register the wrmsr
        // clobbers (rcx/rdx/rax) is finalised for the jump.
        "mov rax, [rsi + 64]",
        "mov rdx, rax",
        "shr rdx, 32", // edx = high 32 bits
        "mov ecx, 0xc0000100",
        "wrmsr", // IA32_FS_BASE = next.fs_base
        "mov r15, [rsi + 56]",
        "mov r14, [rsi + 48]",
        "mov r13, [rsi + 40]",
        "mov r12, [rsi + 32]",
        "mov rbp, [rsi + 24]",
        "mov rbx, [rsi + 16]",
        "mov rsp, [rsi + 8]", // restore stack pointer — now on next's kstack
        // Publish context_saved = 1 only AFTER the rsp swap (see ordering
        // note above). A null save_flag skips the publication; `schedule()`, the
        // only caller, always passes a non-null flag.
        "test r11, r11",
        "jz 1f",
        "mov dword ptr [r11], 1", // *save_flag = 1
        "1:",
        // Fill the return stack buffer with 32 entries that trap speculation
        // (`int3`), where the transient-execution selection asks for it: on a
        // part whose returns fall back to the branch target buffer when the
        // buffer underflows, the retpoline build would otherwise leave next's
        // returns to a prediction the outgoing thread trained
        // (core/kernel/docs/transient-execution.md § Controls). Each iteration
        // makes two calls and drops their return addresses from the stack.
        // The fill is selected only with the retpoline sequence, which keeps
        // shadow stacks off (`mitigation::Controls::rewrites_returns`), so no
        // shadow-stack copy is left to drop. The `lfence` at the join stops a
        // mispredicted test from running past it. Clobbers rcx and the flags;
        // r11 is dead after the publication above.
        "cmp byte ptr [rip + {rsb_fill}], 0",
        "je 5f",
        "mov ecx, 16",
        "6:",
        "call 7f",
        "int3",
        "7:",
        "call 8f",
        "int3",
        "8:",
        "add rsp, 16",
        "dec ecx",
        "jnz 6b",
        "5:",
        "lfence",
        // Restore rflags (may re-enable IF). Doing this AFTER the rsp
        // swap means an interrupt taken between popfq and the jump pushes
        // its iretq frame to next's kstack, not the outgoing one.
        "mov rax, [rsi + 72]",
        "push rax",
        "mov rax, [rsi + 0]", // rip (resume address)
        "cmp byte ptr [rip + {shadow}], 0",
        "je 3f",
        // With shadow stacks on, resume by `ret`: the top of next's shadow
        // stack holds the same address (its last call of `switch`, or the
        // entry a fresh stack holds), and a mismatch raises #CP.
        "popfq",
        "push rax",
        "ret",
        "3:",
        "popfq",
        // Jump to next thread's rip through the retpoline thunk, as the
        // compiler's own indirect branches go (`mitigation`).
        "mov r11, rax",
        "jmp __x86_indirect_thunk_r11",
        shadow = sym super::shadow_stack::ENABLED,
        rsb_fill = sym super::mitigation::RSB_FILL_ON_SWITCH,
        pl0_ssp = const super::shadow_stack::IA32_PL0_SSP,
    );
}

// ── return_to_user ────────────────────────────────────────────────────────────

/// Restore full user register state from `tf` and enter ring-3 via `iretq`.
///
/// Builds an iretq frame (SS / RSP / RFLAGS / CS / RIP) on the current
/// kernel stack from the corresponding `tf` fields, restores all GPRs, then
/// executes `iretq`. Never returns.
///
/// Called by `sched::user_thread_trampoline` on a user thread's first dispatch,
/// on that thread's kernel stack after `schedule()` has activated its address
/// space and set the kernel trap stack. Init's first entry goes through
/// [`first_entry_to_user`] instead.
///
/// # Safety
/// `tf` must point to a valid [`TrapFrame`] on the kernel stack for the
/// thread being activated. TSS RSP0 must already be set correctly.
#[cfg(not(test))]
#[unsafe(naked)]
pub unsafe extern "C" fn return_to_user(tf: *const super::trap_frame::TrapFrame) -> !
{
    // rdi = tf (*const TrapFrame)
    // TrapFrame field offsets (core/kernel/src/arch/x86_64/trap_frame.rs `TrapFrame`):
    //   rax=0, rbx=8, rcx=16, rdx=24, rsi=32, rdi=40, rbp=48,
    //   r8=56, r9=64, r10=72, r11=80, r12=88, r13=96, r14=104, r15=112,
    //   rip=120, rflags=128, rsp=136, cs=144, ss=152, fs_base=160
    core::arch::naked_asm!(
        // Switch RSP to the TrapFrame base before building the iretq frame: if RSP
        // were near kernel_stack_top (above the TrapFrame), the five pushes below
        // would overwrite TrapFrame fields before they are read (e.g., the CS field
        // at kst-24 gets clobbered by the RFLAGS push).
        //
        // Setting RSP = tf_ptr (= rdi) places the iretq frame at
        // [tf_ptr-40, tf_ptr-1], entirely below the TrapFrame, which is safe
        // because the TrapFrame occupies [tf_ptr, tf_ptr+167].
        // tf_ptr is on the dispatched thread's kernel stack (direct map).
        "lea rsp, [rdi]",
        // Interrupts off until the iretq restores the user's IF (see
        // `syscall.rs` § Entry contract), then the user-mode IA32_SPEC_CTRL
        // value where the selection asks for it, before the registers it
        // clobbers (eax, ecx, edx) are restored.
        "cli",
        super::mitigation::ibrs_exit_asm!(),
        // Build the iretq frame on the current kernel stack.
        // iretq pops (low → high address): RIP, CS, RFLAGS, RSP, SS.
        // We push in reverse order: SS first, RIP last.
        "mov rax, [rdi + 152]", // ss
        "push rax",
        "mov rax, [rdi + 136]", // rsp (user stack)
        "push rax",
        "mov rax, [rdi + 128]", // rflags
        "push rax",
        "mov rax, [rdi + 144]", // cs
        "push rax",
        "mov rax, [rdi + 120]", // rip (user entry point)
        super::idt::user_resume_store_asm!("rax"),
        "push rax",
        // Restore GPRs from TrapFrame (rdi restored last).
        "mov rax, [rdi + 0]",
        "mov rbx, [rdi + 8]",
        "mov rcx, [rdi + 16]",
        "mov rdx, [rdi + 24]",
        "mov rsi, [rdi + 32]",
        "mov rbp, [rdi + 48]",
        "mov r8,  [rdi + 56]",
        "mov r9,  [rdi + 64]",
        "mov r10, [rdi + 72]",
        "mov r11, [rdi + 80]",
        "mov r12, [rdi + 88]",
        "mov r13, [rdi + 96]",
        "mov r14, [rdi + 104]",
        "mov r15, [rdi + 112]",
        "mov rdi, [rdi + 40]", // restore rdi last (was TrapFrame pointer)
        // User GS base back in place for ring 3, then the selection's VERW,
        // which clobbers only the flags.
        "swapgs",
        super::mitigation::verw_asm!(),
        "iretq",
        resume_pc = const crate::percpu::PERCPU_USER_RESUME_PC_OFFSET,
    );
}

// ── first_entry_to_user ───────────────────────────────────────────────────────

/// Switch to a new (tagged) address space and enter user mode for the first
/// time.
///
/// Architecture-neutral entry point for `sched::enter`. The CR3 write happens
/// inside the naked [`switch_and_enter_user`], after RSP moves to init's
/// direct-mapped kernel stack, so the iretq frame is built on that stack. This
/// does the tagged bookkeeping (claim a tag, record the per-CPU sync) in Rust
/// here, on the boot stack, then hands the composed CR3 value (root | PCID) to
/// the naked switch. With tagging
/// disabled it passes the bare root (a full-flush CR3 load).
///
/// # Safety
/// `aspace` must be a valid `AddressSpace` already marked active on this CPU.
/// Otherwise the [`switch_and_enter_user`] contract: TSS RSP0 and
/// `PerCpuData::kernel_rsp` (set via `syscall::set_kernel_rsp`) must already be
/// set to init's `kernel_stack_top`.
#[cfg(not(test))]
pub unsafe fn first_entry_to_user(
    aspace: *const crate::mm::address_space::AddressSpace,
    tf: *const super::trap_frame::TrapFrame,
) -> !
{
    use core::sync::atomic::Ordering;

    // SAFETY: aspace is a valid AddressSpace (caller's contract).
    let root = unsafe { (*aspace).root_phys };
    let cr3 = if crate::mm::tag_allocator::tagging_enabled()
    {
        // Claim init's tag and record this CPU's sync for it. The CR3 write in
        // switch_and_enter_user has bit 63 clear, so it flushes PCID `tag`
        // (correct for the first use of the tag), and the recorded sync makes
        // init's next activate elide.
        // SAFETY: aspace is a valid AddressSpace (caller's contract); it is
        // active on this CPU (the scheduler marked it), so claim cannot pick it
        // as its own eviction victim.
        let space = unsafe { &*aspace };
        let tag = crate::mm::tag_allocator::claim(space);
        let cpu = super::cpu::current_cpu() as usize;
        let tag_gen = space.tag_gen.load(Ordering::Acquire);
        let tlb_gen = space.tlb_gen.load(Ordering::Acquire);
        // SAFETY: tagging enabled; the per-CPU slab is initialised, cpu is the
        // current CPU and tag (from claim) is below num_tags.
        unsafe {
            crate::mm::tag_allocator::set_tag_state(cpu, tag, tag_gen, tlb_gen);
        }
        root | u64::from(tag)
    }
    else
    {
        root
    };

    // SAFETY: cr3 is a valid CR3 value (root table + optional PCID, bit 63 clear);
    // tf satisfies switch_and_enter_user's contract; TSS RSP0 and
    // PerCpuData::kernel_rsp are set (caller's contract).
    unsafe { switch_and_enter_user(cr3, tf) }
}

// ── switch_and_enter_user ─────────────────────────────────────────────────────

/// Switch page tables and enter user mode for the first time.
///
/// Moves RSP to init's direct-mapped kernel stack, writes CR3 (root plus any
/// PCID composed by `first_entry_to_user`), and builds the `iretq` frame on
/// that stack. The rebased boot stack also lies in the direct map, which every
/// user address space shares, so the ordering is not needed to keep it mapped.
///
/// # Parameters
/// - `cr3` (rdi): the CR3 value to load — init's root table, optionally OR'd with
///   a PCID in bits \[11:0\] (bit 63 clear, so the load flushes that PCID).
/// - `tf` (rsi): pointer to the zeroed-and-filled [`TrapFrame`] on init's
///   kernel stack (at `kernel_stack_top - sizeof(TrapFrame)`).
///
/// # Safety
/// - `cr3` must encode a valid 4 KiB-aligned root table that maps the kernel upper
///   half (entries 256–511) and the direct map; any PCID bits require
///   `CR4.PCIDE` set.
/// - `tf` must point to a `TrapFrame` on the direct-mapped init kernel stack,
///   with `rip`, `rsp`, `cs`, `ss`, and `rflags` set for user-mode entry.
/// - TSS RSP0 and `PerCpuData::kernel_rsp` (set via `syscall::set_kernel_rsp`)
///   must be set to init's `kernel_stack_top` before this call.
#[cfg(not(test))]
#[unsafe(naked)]
pub unsafe extern "C" fn switch_and_enter_user(
    cr3: u64,
    tf: *const super::trap_frame::TrapFrame,
) -> !
{
    // rdi = cr3 value, rsi = tf (*const TrapFrame)
    // TrapFrame field offsets (core/kernel/src/arch/x86_64/trap_frame.rs `TrapFrame`):
    //   rax=0, rbx=8, rcx=16, rdx=24, rsi=32, rdi=40, rbp=48,
    //   r8=56, r9=64, r10=72, r11=80, r12=88, r13=96, r14=104, r15=112,
    //   rip=120, rflags=128, rsp=136, cs=144, ss=152, fs_base=160
    core::arch::naked_asm!(
        // 1. Switch RSP to just below the TrapFrame on init's kernel stack,
        //    where the iretq frame (5 × 8 = 40 bytes) is built at [rsi-40, rsi-1].
        //    The rebased boot stack is direct-mapped too, so this order does not
        //    keep the stack mapped across the CR3 write.
        "mov rsp, rsi",
        // 2. Switch page tables. RSP now points to the direct-mapped init
        //    kernel stack, which is covered by the copied kernel-upper entries.
        "mov cr3, rdi",
        // Interrupts off until the iretq restores the user's IF (see
        // `syscall.rs` § Entry contract), then the user-mode IA32_SPEC_CTRL
        // value where the selection asks for it, before the registers it
        // clobbers (eax, ecx, edx) are restored.
        "cli",
        super::mitigation::ibrs_exit_asm!(),
        // 3. Build iretq frame below TrapFrame (RSP = tf_ptr = rsi).
        //    iretq pops (low → high address): RIP, CS, RFLAGS, RSP, SS.
        "mov rax, [rsi + 152]",
        "push rax", // ss
        "mov rax, [rsi + 136]",
        "push rax", // rsp (user stack)
        "mov rax, [rsi + 128]",
        "push rax", // rflags
        "mov rax, [rsi + 144]",
        "push rax", // cs
        "mov rax, [rsi + 120]",
        super::idt::user_resume_store_asm!("rax"),
        "push rax", // rip (user entry point)
        // 4. Restore GPRs from TrapFrame (rsi and rdi restored last).
        "mov rax, [rsi + 0]",
        "mov rbx, [rsi + 8]",
        "mov rcx, [rsi + 16]",
        "mov rdx, [rsi + 24]",
        "mov rbp, [rsi + 48]",
        "mov r8,  [rsi + 56]",
        "mov r9,  [rsi + 64]",
        "mov r10, [rsi + 72]",
        "mov r11, [rsi + 80]",
        "mov r12, [rsi + 88]",
        "mov r13, [rsi + 96]",
        "mov r14, [rsi + 104]",
        "mov r15, [rsi + 112]",
        "mov rdi, [rsi + 40]", // restore rdi before rsi
        "mov rsi, [rsi + 32]", // restore rsi last (was TrapFrame pointer)
        // User GS base back in place for ring 3, then the selection's VERW,
        // which clobbers only the flags.
        "swapgs",
        super::mitigation::verw_asm!(),
        "iretq",
        resume_pc = const crate::percpu::PERCPU_USER_RESUME_PC_OFFSET,
    );
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests
{
    use super::*;

    /// RFLAGS.IF, the interrupt-enable bit `switch`'s `popfq` restores.
    const RFLAGS_IF: u64 = 1 << 9;

    // Defect caught: a user thread whose first dispatch runs the kernel-side
    // trampoline with IF set (a timer preempting it mid-trampoline corrupts the
    // resume, #160), or an idle thread that starts with IF clear and never wakes
    // from `hlt`.
    #[test]
    fn new_state_masks_interrupts_only_for_user_threads()
    {
        let user = new_state(0x1000, 0x2000, 0, ThreadKind::User);
        let kernel = new_state(0x1000, 0x2000, 0, ThreadKind::Kernel);
        assert_eq!(user.rflags & RFLAGS_IF, 0);
        assert_ne!(kernel.rflags & RFLAGS_IF, 0);
    }
}
