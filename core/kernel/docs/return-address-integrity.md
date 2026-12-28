# Return-Address Integrity

Specifies how the kernel protects its own return addresses on each architecture: the threat it
answers beside Rust's memory safety and the kernel-stack guard pages, the options evaluated, the
direction chosen per architecture, and the verified state of the toolchain, the firmware, and
the emulator that direction depends on.

---

## Scope

This document covers backward-edge control-flow integrity for kernel (supervisor) code: that a
kernel function returns only to the address its caller's call left. It is authoritative for the
per-architecture choice of mechanism and for the conditions under which each is built.

Out of scope:

- Forward-edge control-flow integrity (indirect calls and jumps): x86-64 IBT, RISC-V Zicfilp,
  and KCFI. They are evaluated in § Options for completeness and not pursued.
- Return-address integrity for userspace programs.
- The feature classification itself, which
  [docs/platform-requirements.md](../../../docs/platform-requirements.md) owns.

Implementation status: both mechanisms are implemented, as § riscv64 Mechanism and § x86-64
Mechanism describe.

---

## Threat Model

The kernel is written in Rust, so safe code cannot write out of bounds or through a dangling
pointer. What remains is the `unsafe` code (the architecture layer, the page tables, the
assembly entry paths), a compiler or library defect, and hardware faults that corrupt memory. A
write from any of them that lands on a saved return address turns a memory error into control of
the kernel's execution.

The kernel-stack guard pages (`mm/stack_guard.rs`;
[memory-internals.md](memory-internals.md) § Kernel Stack Guards) stop one class of such writes:
a stack that grows past its bottom faults on the unmapped page below it instead of writing the
memory beneath. A guard catches a downward linear overflow. It does not catch a write inside the
stack's bounds, such as an overrun of a local buffer onto the return address of the same frame,
or a write through a stray pointer that lands on a stack.

A shadow stack catches both. Each call records the return address a second time, in memory that
ordinary stores cannot write, and each return compares the two copies and faults on a mismatch.
The guard pages and the shadow stack are complementary, and neither replaces the other. A shadow
stack does not stop a corruption of data, of a function pointer, or of an indirect-branch target,
and it does not stop an attacker who can write the shadow-stack memory itself, which is why that
memory has no ordinary writable mapping (§ riscv64 Mechanism).

---

## Options

Toolchain statements are for the pinned `nightly-2026-11-10` (rustc 1.102.0-nightly `ac8310ba6`,
LLVM 23.1.5) and were verified as § Verification Record states; QEMU statements are for the
QEMU versions named there.

| Option | Protects | Toolchain | Hardware | Under QEMU TCG |
|---|---|---|---|---|
| Stack canary (`-Zstack-protector`) | A linear overrun of a frame's local array onto its saved state | rustc offers only the strategy (`all`, `strong`, `basic`, `none`) and no option for the guard's location, so no per-CPU or per-thread guard exists | Any | Testable |
| rustc ShadowCallStack (`-Zsanitizer=shadow-call-stack`) | Return addresses, in a second stack addressed by `gp` | Supported by the built-in riscv64 targets; not by `x86_64-unknown-none` (which supports only `kcfi` and `kernel-address`) | Any riscv64 hart | Testable |
| x86-64 CET shadow stack (SHSTK) | Return addresses, in shadow-stack pages written only by `CALL` and the shadow-stack instructions | Needs no instrumentation: `CALL` pushes the return address to both stacks and `RET` compares the copies and raises a control-protection fault on a mismatch ([Linux x86 shadow stack documentation](https://docs.kernel.org/arch/x86/shstk.html)) | Present on the development host, a 12th-generation Intel Core (`user_shstk` in `/proc/cpuinfo`); its spread across the x86-64 platform floor was not verified | Not testable: TCG refuses `cet-ss` |
| x86-64 CET IBT | Indirect-branch targets (forward edge) | `-Zcf-protection=branch` | Not verified | Not testable: TCG refuses `cet-ibt` |
| RISC-V Zicfiss | Return addresses, in shadow-stack (SS) pages that only shadow-stack instructions can write | The compiler must emit `sspush` and `sspopchk`; the pinned rustc has no option for it, and LLVM emits them for a function whose `hw-shadow-stack` attribute the build sets (§ Verification Record, check 1) | An RVA23 expansion option, not mandatory (check 4); the instructions are Zimop and Zcmop encodings, mandatory in RVA23, and run as no-ops where Zicfiss is absent or not enabled | Testable: TCG enforces the return-address check and the SS-page protection (check 3) |
| RISC-V Zicfilp | Indirect-branch targets (forward edge) | Not evaluated; [rust-lang/rust#165215](https://github.com/rust-lang/rust/pull/165215) reports that `-Zcf-protection=branch` crashes rustc on RISC-V | An RVA23 expansion option | Not evaluated |

The software ShadowCallStack keeps its shadow stack in ordinary writable memory, at an address
held in a register every function can read: it raises the cost of an attack, and an arbitrary
write still defeats it. The canary detects only a linear overrun that crosses the canary, and
one value is shared by every thread and every CPU. The hardware shadow stacks are the
only options whose second copy ordinary stores cannot reach.

---

## Direction

The maintainer decided the direction per architecture, both mechanisms opportunistic: used where
the hardware has the feature, with the kernel running unprotected and otherwise unchanged where
it does not
([docs/platform-requirements.md](../../../docs/platform-requirements.md) § Feature Classes). On
x86-64 a selected transient-execution control that rewrites a return takes precedence over the
feature (§ x86-64 Mechanism, Decision):

- **riscv64: Zicfiss supervisor shadow stacks.** The shadow-stack instructions are Zimop and
  Zcmop encodings, which RVA23 mandates, so one kernel image serves every RVA23 hart: with
  Zicfiss enabled they enforce, and without it they do nothing. The path is testable under the
  emulator CI uses.
- **x86-64: CET supervisor shadow stacks (SHSTK)**, tracked in
  [#1083](https://github.com/kottlerg/seraph/issues/1083). CI can validate only the path without
  CET: TCG does not emulate CET, and no CI runner tried gives a guest both `CET_SS` and an IBRS the
  kernel takes in place of the retpoline sequence (check 7). A local KVM boot on CET hardware
  validates the enabled path.
- **No software ShadowCallStack on either architecture.** On riscv64 it is a compile-time
  alternative to Zicfiss, not a complement: both instrument the same prologues and epilogues, and
  the software form protects less (§ Options). On x86-64 the toolchain does not offer it.

Forward-edge CFI (IBT, Zicfilp) is not pursued.

No option of the pinned rustc emits the Zicfiss instructions (check 1), so the build has LLVM mark
each function itself (§ riscv64 Mechanism, Code generation), and the linked image is checked rather
than the compiler trusted (Image check, there). When the pinned toolchain's `-Zcf-protection=return`
marks the functions on riscv64, the change
[rust-lang/rust#165215](https://github.com/rust-lang/rust/pull/165215) proposes (open when this was
verified), that flag replaces the build's own marking, and the image check, the kernel code and the
tests stay. The x86-64 mechanism does not depend on it, since CET SHSTK needs no compiler
instrumentation.

Downsides of the direction:

- A riscv64 machine on which any hart lacks Zicfiss gets no protection on any hart, and Zicfiss
  is optional in RVA23 (check 4).
- x86-64 hardware without CET gets no protection.
- x86-64 hardware with CET whose transient-execution selection rewrites a return gets none
  either. Among released parts that is AMD Zen 3, which reports `CET_SS` without Automatic IBRS
  (APM2 § 3.1.7) and so takes the retpoline sequence AMD recommends for it (AMD-SB-1036), and a
  guest whose hypervisor passes `CET_SS` but hides enhanced IBRS or Automatic IBRS. Intel's
  parts with `CET_SS` (Tiger Lake and later) enumerate enhanced IBRS, and AMD's from Zen 4
  Automatic IBRS, so they keep shadow stacks
  ([transient-execution.md](transient-execution.md) § Branch target injection). IBRS on entry,
  which an Intel part whose returns fall back to the branch target buffer takes in place of
  enhanced IBRS, and the IBPB on entry, which an AMD part takes for branch type confusion and
  speculative return stack overflow, rewrite no return and keep them.
- The x86-64 enabled path lies outside the CI gate.
- The riscv64 path depends on an LLVM option meant for debugging (`-forceattrs-csv-path`), on the
  names the compiler gives its functions, and on a target feature LLVM still names experimental
  (`experimental-zicfiss`). The image check fails the build when any of them stops protecting a
  function.
- Each unit of the riscv64 kernel build is compiled twice, and the debug kernel as one codegen unit.
- On both architectures another CPU that had the page cached can write a new thread's shadow stack
  until that CPU's next timer tick, at most 1 ms of its running time later, and longer while it runs
  with interrupts masked; an idle CPU ends it before it next waits. A TLB shootdown at each thread's
  creation would end that sooner. It interrupts every online CPU, and measured on x86-64 it costs
  2.6 times the rest of the thread's life at 4 CPUs and 14 times at 16, on a host where an interrupt
  between CPUs is dearer than on bare metal (check 9).
- While shadow stacks are on, a CPU that is behind the guard epoch flushes its whole TLB at the
  tick, at most once a tick, or, when idle, before it waits. What the refill after it costs was not
  measured ([memory-internals.md](memory-internals.md) § Shadow-Stack Pages).

---

## riscv64 Mechanism

Implemented in `arch/riscv64/shadow_stack.rs`, with the context switch, the trap and SSE entries,
the return to user mode, and the direct-map edits it relies on. The architectural facts are from the
RISC-V privileged and unprivileged specifications' CFI chapters and the SBI specification's Firmware
Features (FWFT) extension, as § Verification Record cites them.

- **Code generation.** The kernel target (`xtask/targets/riscv64imac-seraph-none.json`) has
  `+zimop`, `+zcmop` and `+experimental-zicfiss`, and the build gives every function of the kernel
  image, `core`, `alloc` and `compiler_builtins` included, LLVM's `hw-shadow-stack` attribute
  ([docs/build-system.md](../../../docs/build-system.md) § riscv64 Kernel Shadow Stacks). LLVM then
  emits `sspush ra` in the prologue of each function that saves `ra`, and `sspopchk ra` after it
  reloads it. A function that never writes `ra` to memory gets neither, since its return address
  never leaves the register. The target features make Zimop and Zcmop required on riscv64: a hart
  without them takes an illegal-instruction exception at the first such encoding, so the bootloader
  refuses the boot unless the firmware names both for every hart
  ([docs/platform-requirements.md](../../../docs/platform-requirements.md#boot-time-feature-gate)
  § Boot-Time Feature Gate). RVA23 mandates both, so the requirement excludes no hardware inside the
  floor. The kernel's own assembly writes
  the instructions as their encodings.
- **Image check.** `cargo xtask build` decodes each function of the linked kernel and follows every
  path through it (`xtask/src/shadow_stack_check.rs`). It fails the build unless each path that
  leaves a function by a return or a tail call has the caller's return address in `ra`, never
  overwritten or checked by `sspopchk` since, with nothing of the function's own left on the
  shadow stack, and unless every executable byte lies in a function. It names no exception. It does
  not judge a function no path of which returns: a push missing there changes nothing, and the trap
  and SSE entries, which leave by `sret` and by an SBI call, are held by review.
- **Decision.** Shadow stacks are on for every hart or for none, since a thread migrates between
  harts with a live call chain. The boot hart decides once, in Phase 4 (`shadow_stack::decide`),
  before any shadow-stack page is laid out. They are on when the bootloader confirmed Zicfiss on
  every enabled hart (`HART_CAP_ZICFISS` in `KernelMmio::hart_caps`, from the DTB nodes or the
  ACPI RHCT ISA strings) and the firmware grants them. To learn that, the boot hart asks M-mode to
  turn the FWFT feature `SHADOW_STACK` (2) on, without the `LOCK` flag, and off again, in one
  assembly sequence that pushes nothing. A refusal means off, whatever its error, except when the
  firmware reports the feature on already: firmware that locked it on refuses the request too, and
  the instructions push whatever the kernel decides. The kernel logs a refusal on harts that have
  Zicfiss. Firmware that turns the feature on and refuses to turn it off leaves no state the kernel
  can run in, and the hart stops there.
- **Enable.** `shadow_stack::enable` asks M-mode for `SHADOW_STACK` with the `LOCK` flag, so nothing
  can clear `menvcfg.SSE` before the hart resets, and writes `ssp`. `ssp` cannot be written before
  (with `menvcfg.SSE` clear an access to it is an illegal instruction), and every push after the
  request stores at `ssp`, so both are in one assembly sequence with no call between them, made with
  interrupts disabled. A frame that began before the enable has no copy of its return address, so
  the callers are functions that never return:
  - The boot hart enables in Phase 5, in `kernel_entry_post_rebase`, on the handoff stack's shadow
    stack (`shadow_stack::prepare_boot_cpu`), and logs `shadow stacks: on`.
  - A secondary hart enables in `kernel_entry_ap`, on its idle shadow stack. A refusal there, after
    the boot hart's request succeeded, contradicts the hardware description, and halts the boot, as
    a secondary hart with a different vector length does
    ([docs/platform-requirements.md](../../../docs/platform-requirements.md) § riscv64
    Classification).

  The kernel relies on the reset value of the feature, which the SBI specification gives as 0: its
  entry runs with the instructions as no-ops until the enable.
- **User mode.** U-mode runs without shadow stacks: `senvcfg.SSE` is 0 on every hart, so U-mode
  cannot access `ssp` and runs the Zicfiss instructions as no-ops. The kernel writes `senvcfg` whole
  with 0 on each hart before the enable (`cpu::disable_unswitched_user_state`), and `enable` writes
  it again, reads it back, and halts when a bit stayed set, since the `SSE` field takes effect only
  once `menvcfg.SSE` is set. ktest's `integration::user_mode_controls` reads `ssp` from user mode on
  the harts it visits and requires the illegal-instruction exception. `SYS_SBI_CALL` refuses the
  FWFT extension (`syscall/sbi.rs`), since a forwarded FWFT call would reach these settings.
- **Shadow-stack memory.** Every shadow stack is one 4 KiB page, which holds 512 return addresses:
  one per Thread, the last page of its retype slot (`sched/thread_slot.rs`); one per idle thread and
  one for the reaper, from the spare of its stack's block; one for the handoff stack; and one for
  the overflow stack the trap entry switches to. While shadow stacks are on, the page's direct-map
  leaf is a shadow-stack (SS) leaf (`W=1`, `R=0`, `X=0`; `PageTableEntry::new_shadow_stack_page`),
  and no other mapping of the page exists. Only shadow-stack instructions write it. An ordinary load
  may read it, and an ordinary store raises a store/AMO access fault. When a thread is created,
  another hart that had the page cached as ordinary memory can still write it until that hart's next
  timer tick, at most 1 ms later, and longer while it runs with interrupts masked
  ([memory-internals.md](memory-internals.md) § Shadow-Stack Pages). A chain deeper than the page
  runs into the page below, an ordinary page, where the push raises the same fault
  ([memory-internals.md](memory-internals.md) § Shadow-Stack Pages).
- **`ssp`.** The top word of a thread that is switched out is the address it resumes at.
  - `context::switch` pushes its return address, saves `ssp` in `SavedState::ssp`, loads the
    incoming thread's, and checks the address it is about to return to against the word there. Both
    moves of `ssp` precede the publication that lets another hart run the outgoing thread. A new
    thread's page is laid out with its entry address on top, so its first run is checked too.
  - The trap entry runs on the interrupted thread's shadow stack, as it runs on its kernel stack.
    For a trap from S-mode it pushes the interrupted `sepc` and `ra` and checks both before `sret`.
    A handler that resumes at a landing pad instead (a faulting user copy, a probe of the `seed` CSR
    or of a CSR the firmware grants) returns its address in a register, and the entry drops the copy
    of `sepc`. The SSE entry pushes and checks the interrupted `sepc` and `ra` the same way.
  - The return to user mode empties the running shadow stack: the frames live there never return,
    and the next trap from U-mode starts at its top.
- **Faults.** A mismatch at `sspopchk` raises the software-check exception (cause 18) with `stval` 3
  (shadow-stack fault). A shadow-stack instruction whose `ssp` points outside an SS page raises a
  store/AMO access fault. Both are kernel faults and halt with the kernel exception report, which
  ends with `ssp` when shadow stacks are on, serial-only. Where `ssp` itself is what faults, each
  handler faults again at its first push until the kernel stack overflows, and the overflow path
  halts the hart on the overflow stack's own shadow stack.
- **Without Zicfiss.** The instructions are no-ops, `ssrdp` reads 0, and the assembly that writes
  `ssp` is skipped by a branch on that value. No page is kept or converted, and the Thread slot
  keeps its size.
- **Test.** Every riscv64 launch gives the hart Zicfiss unless the run asks otherwise
  (`--riscv-zicfiss`), so every riscv64 CI cell runs the kernel on shadow stacks. `cargo xtask test
  zicfiss` ([docs/testing.md](../../../docs/testing.md) § Zicfiss shadow stacks (`zicfiss` case))
  boots ktest twice. In the first boot the host overwrites the saved return address of
  `syscall::dispatch` through QEMU's gdbstub, and the kernel must report the software-check
  exception, with `ssp` in a 4 KiB SS leaf of the page tables it ran on: TCG does not fault a
  shadow-stack access outside an SS page (check 3), so no boot under it shows an `ssp` that points
  at ordinary memory. In the second the hart has no Zicfiss, and ktest must pass. The host tests of
  `shadow_stack.rs` cover the decision for each answer of the firmware.

---

## x86-64 Mechanism

Implemented in `arch/x86_64/shadow_stack.rs`, with the context switch, the syscall path, and the
direct-map edits it relies on. The architectural facts are from the Intel SDM's CET chapter
(Volume 1, chapter 17) and its instruction pages for `RSTORSSP`, `SAVEPREVSSP`, `SETSSBSY`,
`CLRSSBSY`, `CALL`, `RET`, and `IRET`. The protection needs no compiler instrumentation, since
`CALL` and `RET` maintain the shadow stack (§ Options); the kernel image is the same with
shadow stacks on or off.

- **Decision.** In Phase 4 the boot CPU decides, once, that shadow stacks are on when it reports
  `CET_SS` (`CPUID.(EAX=7,ECX=0):ECX[7]`) and no transient-execution control the kernel selected
  in Phase 1 rewrites a return (`shadow_stack::decide`, `mitigation::Controls::rewrites_returns`),
  before any shadow-stack page is laid out. The maintainer decided that the mitigation of an
  enumerated vulnerability takes precedence over shadow stacks: a control whose code returns to
  an address the shadow stack does not hold would raise `#CP`, and the rule names such
  controls as a class, not one by one. The retpoline sequence is one: its `ret` goes to the
  branch target
  ([transient-execution.md](transient-execution.md) § Branch target injection). IBRS on entry
  is not: it writes `IA32_SPEC_CTRL` on entry and exit, and the entry routine's calls and
  returns pair up (transient-execution.md § Return predictions). The IBPB on entry is not
  either: the fill after it drops its calls' entries from both stacks together
  (transient-execution.md § IBPB on entry). Where the CPU
  reports `CET_SS` and the selection keeps shadow stacks off, `decide` logs it. They are on
  for every CPU or for none, since a thread migrates between CPUs with a
  live call chain: an AP that lacks `CET_SS` when the boot CPU has it halts the boot
  (`shadow_stack::prepare_ap`), and
  [docs/platform-requirements.md](../../../docs/platform-requirements.md) § x86-64
  Classification states the condition. The kernel does not read `CET_SSS`
  (`CPUID.(EAX=7,ECX=1):EDX[18]`), which says that the processor never marks a supervisor
  token busy before an event delivery completes. KVM does not report it to a guest, and the
  kernel enables shadow stacks without it, so under a hypervisor whose event delivery is
  interrupted midway a token can be left busy and the next delivery through it faults.
- **Shadow-stack memory.** Every shadow stack is one 4 KiB page, which holds 512 return
  addresses, and an event taken in ring 0 takes three words of it (below). A deeper chain runs
  into the page below, which faults for a Thread's and the idle thread's (an ordinary page there,
  to which no shadow-stack access is allowed).
  - Each Thread's is the last page of its retype slot (`sched/thread_slot.rs`), above its
    extended-state area, and the slot grows by one page while shadow stacks are on: the slot size
    a Thread retype debits, and `SystemInfoType::ThreadRetypeBytes`, include it.
  - Each CPU keeps three pages from the top of its idle-stack block's spare, directly below the
    guard page: the idle thread's shadow stack, lowest; the IST1 shadow stack (`#DF`, `#MC`),
    with the interrupt SSP table in the first eight words of its page; and the IST2 shadow
    stack (NMI). A shadow stack that outgrows its page runs on into the page below, where no
    fault stops it when that page is a shadow stack too; the idle thread's, which nests every
    interrupt taken while the CPU idles, is the lowest, so the page below it is never one of
    the three, and an IST stack holds one event.
  - The handoff stack's is one page the boot CPU takes from the buddy in Phase 5 and keeps.

  Each page's direct-map leaf has the shadow-stack encoding: present, not writable, dirty,
  supervisor, never executable (`PageTableEntry::new_shadow_stack_page`). Ordinary stores to it
  fault, and shadow-stack accesses succeed, since every table entry above the leaf is
  writable. The 2 MiB direct-map leaf is split first, from the guard-page reserve of
  `mm/stack_guard.rs` ([memory-internals.md](memory-internals.md) § Shadow-Stack Pages). A
  Thread's page gets the encoding in `stack_guard::hole`, after its guard is unmapped and before
  the guard epoch advances, with no lock held.
  The creating CPU drops its translation of the page there, and every other CPU at its next timer
  tick, or before it runs the thread. Until that tick, at most 1 ms later and longer while the CPU
  runs with interrupts masked, a CPU that had the page cached can still write it through that
  translation, which no correct store does. A shootdown at creation, which would end the window
  sooner, costs 44,000 cycles a thread at 4 CPUs and 259,000 at 16 (check 9, with what those
  figures leave out; [memory-internals.md](memory-internals.md) § Shadow-Stack Pages). Thread
  destruction (`stack_guard::close`) maps the page read-write again, flushes only its own CPU and
  advances the guard epoch: a CPU that kept the read-only translation and writes the page faults,
  and the page-fault handler's spurious-write retry (a supervisor write to a kernel-half page whose
  live leaf is present and writable) flushes the entry and re-executes the store. The per-CPU and
  handoff pages get the encoding while only the boot CPU runs, and keep it.
- **Tokens and the switch.** A fresh shadow stack whose top is `T` holds three words
  (`shadow_stack::fresh_words`): the supervisor token at `T - 8` (its own address, busy bit
  clear), the address the thread first runs at at `T - 16`, and a restore token at `T - 24`
  holding `(T - 16) | 1`. The thread's `SavedState` gains `ssp` (the address of the restore token
  its next switch-in restores from, `T - 24` for a fresh stack) and `ssp_token` (its supervisor
  token, `T - 8`). `context::switch` reads the outgoing shadow-stack pointer (`rdsspq`), stores
  the word below it in `current.ssp`, moves to the incoming stack through the restore token at
  `next.ssp` (`rstorssp`), leaves a restore token on the outgoing stack at that word
  (`saveprevssp`), and loads `IA32_PL0_SSP` with `next.ssp_token`, all before the outgoing
  thread's `context_saved = 1` publication, so a CPU that resumes it finds its restore token. It
  resumes the incoming thread with `ret`, so the shadow stack checks the resume address, where
  without shadow stacks it jumps. A switch whose outgoing and incoming states are the same thread
  (the scheduler's idle-to-idle fallback) leaves the shadow stack as it is: no restore token lies
  below the running SSP, so `rstorssp` would fault.
- **Enable.** `shadow_stack::enable` sets `IA32_S_CET.SH_STK_EN` and runs `setssbsy`, which
  takes the supervisor token `IA32_PL0_SSP` names, marks it busy, and starts an empty shadow
  stack below it; it returns by a jump, since that stack holds no copy of its return address.
  No frame that began before the enable may return after it, so it is called only from functions
  that never return:
  - The boot CPU enables in Phase 5, in `kernel_entry_post_rebase` after the tagged-TLB setup and
    before the SYSCALL MSRs and the timer, on the handoff shadow stack
    (`shadow_stack::prepare_boot_cpu` lays out its token, points `IA32_PL0_SSP` at it and
    `IA32_INTERRUPT_SSP_TABLE_ADDR` at the boot CPU's table, and sets `CR4.CET`). The GDT reload's
    far return precedes it. The kernel logs `shadow stacks: on`.
  - An AP enables in `kernel_entry_ap` before its SYSCALL MSRs, on its idle shadow stack, whose
    supervisor token `shadow_stack::prepare_ap` loads.
  - `sched::enter` loads `IA32_PL0_SSP` with init's token before init's first run, which is not
    a switch-in.
- **Kernel entry and exit.** An interrupt or exception from ring 3 loads the shadow-stack
  pointer from `IA32_PL0_SSP`, the running thread's supervisor token, and marks it busy, and the
  `IRET` back to ring 3 clears the busy bit. `SYSCALL` does neither: `syscall_entry` runs
  `setssbsy` once it is on the kernel stack, and the exit runs `clrssbsy` on the token at the
  shadow-stack pointer before `SYSRETQ`, with interrupts disabled from before the restores. An
  event taken in ring 0 pushes its `CS`, return address, and shadow-stack pointer to the shadow
  stack, and `IRET` checks them, so no handler may resume a ring-0 frame at a different address:
  a fault inside `copy_user` ends the copy in place (`rcx` 0, `rax` the bytes left) instead of
  moving `rip` to a fixup. `#DF`, `#MC` (IST1), and NMI (IST2) switch to the per-CPU IST shadow
  stack the interrupt SSP table names. User mode runs without shadow stacks: the kernel writes
  `IA32_U_CET` 0 on every CPU that has CET (`cpu::set_user_msr_controls`;
  [cross-boundary-disclosure.md](cross-boundary-disclosure.md) § User-mode hardware controls).
- **Faults.** A mismatch raises the control-protection fault (`#CP`, vector 21): error code 1
  for `RET`, 2 for `IRET`, 4 for `RSTORSSP`, 5 for `SETSSBSY`. It is a kernel fault and halts
  with the kernel exception report. Whenever `CR4.CET` is set, that report ends with the CPU's
  `IA32_S_CET`, interrupt SSP table address, and `IA32_PL0_SSP`, serial-only
  (`shadow_stack::report_registers`). The kernel writes a non-zero table address before it sets
  `CR4.CET`, and writes `IA32_S_CET` only in `shadow_stack::enable`, with `SH_STK_EN` set. A
  report with `CR4.CET` set, `SH_STK_EN` clear, and a zero table address therefore shows CET
  state lost outside the kernel, as on a host that is itself a guest of another hypervisor it
  can be lost at run time (§ Verification Record), while a kernel path that left `SH_STK_EN`
  clear on a CPU it armed shows a non-zero table address. Once `SH_STK_EN` is lost, the next
  `setssbsy` or `rstorssp` raises `#UD`.
- **Without CET.** `CR4.CET` stays clear and every shadow-stack instruction of the switch and
  the syscall path is skipped by a branch on `shadow_stack::ENABLED`. No page is kept or
  converted, and the Thread slot keeps its size.
- **Test.** `cargo xtask test cet` ([docs/testing.md](../../../docs/testing.md) § CET shadow
  stacks (`cet` case)) boots the kernel under KVM with `-cpu host,cet-ss=on,enforce`. ktest must
  pass with `shadow stacks: on`, and a return address of `syscall::dispatch` that the host
  overwrites through QEMU's gdbstub must raise `#CP` with error code 1. The kernel carries no test
  code for it. QEMU refuses to start where KVM cannot give the guest `CET_SS`, and the command then
  fails, naming the feature. A boot whose exception report shows the CET state lost outside the
  kernel, as the Faults item above describes, is inconclusive on a host that is itself a guest, by
  the CPUID hypervisor bit, and is run again, up to four runs, passing only on a run without it; on
  any other host it fails. The host tests of `shadow_stack.rs` model `RSTORSSP`, `SAVEPREVSSP`,
  `CALL`, and `RET` over the token layout.

---

## Verification Record

The four facts the riscv64 implementation depends on (checks 1 to 4), the x86-64 mechanism on
hardware (checks 5 to 7), the riscv64 mechanism under TCG (check 8), and the cost of a shootdown at
thread creation (check 9), each verified as stated.
Probes were throwaway and are not in the tree.

1. **The pinned toolchain does not emit Zicfiss instructions.** A two-function `no_core` crate
   and `core` were compiled for a copy of `xtask/targets/riscv64imac-seraph-none.json` with
   `+zimop,+zcmop,+experimental-zicfiss`, and the assembly was read:
   - With `supported-sanitizers: ["shadow-call-stack"]` and `-Zsanitizer=shadow-call-stack`,
     LLVM emits the software shadow call stack through `gp` (`addi gp, gp, 8` and
     `sd ra, -8(gp)` in the prologue), not `sspush`.
   - With `-Zcf-protection=return`, rustc sets the `cf-protection-return` module flag and LLVM
     emits nothing for it. LLVM 23 emits `sspush` and `sspopchk` only in a function carrying the
     `hw-shadow-stack` attribute: the toolchain's own `llc` emits them once that attribute is
     added to rustc's IR, and clang 23 adds it under `-fcf-protection=return`. The string
     `hw-shadow-stack` occurs in the toolchain's `libLLVM` and not in `librustc_driver`.
   - LLVM's `-forceattrs-csv-path` option (its ForceFunctionAttrs pass), given through
     `-Cllvm-args`, sets an attribute on each function a file names. With every function of each
     crate of the kernel named for `hw-shadow-stack=true`, LLVM emits the pair in each function that
     saves `ra`, clones and merged functions included, and the image check (§ riscv64 Mechanism)
     finds no other return.
   - Upstream, [rust-lang/rust#165215](https://github.com/rust-lang/rust/pull/165215) makes
     `-Zcf-protection=return` add `hw-shadow-stack` on RISC-V (requiring the `zimop` target
     feature); it was open, so no nightly carries it.
2. **The OpenSBI in the boot path implements FWFT `SHADOW_STACK`.** QEMU's `-machine virt`
   runs its bundled OpenSBI below the EDK2 firmware. The CI boot log (the riscv64 ktest cells
   on `ubuntu-26.04`, QEMU 11.1.4) prints `OpenSBI v1.8`, `Runtime SBI Version : 3.0`, and `fwft`
   among the standard SBI extensions; QEMU 11.1.3 as packaged on the development host bundles
   OpenSBI v1.8.1. OpenSBI v1.8's `lib/sbi/sbi_fwft.c` implements `SHADOW_STACK` as
   `menvcfg.SSE`, reported as supported only on a hart with Zicfiss, and `lib/sbi/sbi_hart.c`
   delegates the software-check exception to S-mode on a platform with the `medeleg` feature,
   which the CI log reports. [docs/platform-requirements.md](../../../docs/platform-requirements.md)
   names no OpenSBI version; it requires SBI HSM and RFENCE only.
3. **QEMU TCG enforces S-mode shadow stacks, with one gap.** A bare S-mode program, entered by
   the OpenSBI v1.8.1 that QEMU 11.1.3 bundles, on `-machine virt` with
   `-cpu rv64,zimop=on,zcmop=on,zicfiss=on` under TCG (OpenSBI reported `zicfiss` among the
   hart's extensions), observed:
   - Before any FWFT call, with `satp` Bare, `c.sspush ra` and `sspopchk ra` ran as no-ops, and
     reading `ssp` raised an illegal-instruction exception.
   - FWFT `GET` of `SHADOW_STACK` returned 0, `SET` to 1 returned success, and a second `GET`
     returned 1.
   - Under Sv39, with `ssp` at the top of an SS page: a matching `sspush` and `sspopchk` (both
     the 32-bit and the compressed push) left `ssp` where it started; a return address changed
     between them raised the software-check exception (cause 18) with `stval` 3 and left `ssp`
     unincremented; an ordinary store to the SS page raised a store/AMO access fault (cause 7);
     an ordinary load from it succeeded; a jump into it raised an instruction access fault.
   - The gap: with `ssp` on an ordinary readable and writable page, `sspush` stored and
     decremented `ssp` without a fault, and `sspopchk` raised the software-check exception
     instead of the store/AMO access fault the privileged specification requires. QEMU's page
     walk (`get_physical_address` in `target/riscv/tcg/cpu_helper.c` at 11.1.4) refuses a
     shadow-stack access only to a read-only page. Under TCG a test can therefore rely on the
     mismatch fault and on the protection of SS pages from ordinary stores, and not on the fault of
     a shadow-stack access outside an SS page.

   The program was not run on the QEMU 11.1.4 and OpenSBI v1.8 of the CI image; their sources were
   read as checks 2 and 3 cite them. QEMU 11.1.3 under TCG also refuses the x86-64 `cet-ss` and
   `cet-ibt` CPU properties ("TCG doesn't support requested feature").
4. **Zicfiss is optional in RVA23.** The RVA23 profile text lists Zicfiss under RVA23U64
   Optional Extensions, Expansion Options, and states that RVA23S64 has the same unprivileged
   options as RVA23U64. It lists Zimop and Zcmop among the RVA23U64 mandatory extensions, which
   RVA23S64 includes.
5. **KVM gives a guest supervisor shadow stacks, and the x86-64 mechanism enforces them.**
   `cargo xtask test cet` ([docs/testing.md](../../../docs/testing.md) § CET shadow stacks (`cet`
   case)) ran
   at 4 vCPUs under KVM with QEMU 11.1.3 on a CET-capable Intel part, on a host that is itself a
   guest of another hypervisor (nested virtualization). With `-cpu host,cet-ss=on,enforce` QEMU
   started, the kernel printed `shadow stacks: on`, and ktest passed. In a second boot, a return
   address of `syscall::dispatch` overwritten on the ordinary stack through QEMU's gdbstub raised
   `#CP` with error code 1 (`NEAR-RET`) at the first attempt.
6. **On a host that is itself a guest, a guest's CET state can be lost at run time.** On that
   host, 8 of 47 x86_64 ktest boots at 4 vCPUs on shadow stacks, the `cet` case's first boot among
   them, ended in a kernel `#UD` at `setssbsy` or `rstorssp`. Each report showed `CR4.CET` set,
   `SH_STK_EN` clear, and the interrupt SSP table address 0. The kernel writes `IA32_S_CET` and
   that address once per CPU and never with 0 (§ x86-64 Mechanism, Faults), so the state was
   lost outside the kernel, and the `cet` case counts such a boot as inconclusive on a host that is
   itself a guest (§ x86-64 Mechanism, Test). The kernel has not run on shadow stacks on a host
   that is not a guest ([#1160](https://github.com/kottlerg/seraph/issues/1160)).
7. **No CI runner tried runs the kernel on shadow stacks.** The runners are GitHub's `ubuntu-26.04`
   ones, themselves guests, tried in December 2026 with QEMU 11.1.4 under KVM. The AMD ones (EPYC
   7763, 9V74 and 9V45) give the guest `cet-ss` and report no Automatic IBRS (CPUID leaf
   0x80000021, EAX bit 8, is clear): the 7763, a Zen 3 part, has none, and the hypervisor hides it
   on the later two. On all six jobs that booted the kernel as it is, on a 7763 or a 9V74, it
   logged `shadow stacks: off, CET_SS reported but the retpoline sequence is selected`. The Intel
   one (Xeon 6975P-C) has enhanced IBRS, and its KVM does not give the guest `cet-ss`, so QEMU
   refused to start. A throwaway build whose selection left the retpoline sequence out ran on
   shadow stacks on two 9V45 runners and one 7763: `cargo xtask test cet` passed on each, and of 21
   ktest boots none lost the CET state as check 6 describes and one failed, in a test case's Memory
   donation. On the AMD runners the missing IBRS, not CET, keeps the enabled path out of CI.
8. **The kernel runs on Zicfiss shadow stacks under TCG.** In the debug and the release profile,
   under QEMU 11.1.3 and its OpenSBI v1.8.1 with `zicfiss=on` at 4 harts, the kernel printed
   `shadow stacks: on`, and ktest, svctest with the test devices, and usertest each passed. In both
   profiles `cargo xtask test zicfiss` passed: the changed return address raised the software-check
   exception with `stval` 3, on a shadow stack mapped by an SS leaf, and ktest passed on harts
   without Zicfiss. No hart in silicon with Zicfiss has run the kernel, and TCG does not fault a
   shadow-stack access outside an SS page (check 3), so that the page below a shadow stack stops an
   overflow of it rests on the specification alone.
9. **A TLB shootdown at each thread's creation costs more than the rest of the thread's life.** On
   the host of check 6, ktest's `thread_lifecycle` benchmark (create, start, exit and delete one
   thread), in a release build raised to 1000 iterations a boot, timed two x86-64 kernels on shadow
   stacks: one whose other CPUs drop their translation of the new shadow page at their next tick, as
   § x86-64 Mechanism describes, and one that shoots the page down on every online CPU at creation.
   A third set of boots ran with shadow stacks off. Each figure is the lowest median of five boots
   under KVM, in cycles of a 3.199 GHz TSC, with the other CPUs idle:

   | CPUs | Shadow stacks off | On, dropped at the tick | On, shootdown |
   |---|---|---|---|
   | 4 | 13,342 | 16,920 | 60,874 |
   | 8 | 13,656 | 17,479 | 108,139 |
   | 16 | 14,462 | 17,875 | 276,513 |

   With a user-mode spinner on each other CPU the figures were within a fifth of these. The host is
   itself a guest without interrupt virtualization, so each interrupt between CPUs exits through two
   hypervisors, and the shootdown costs less on bare metal, by an amount not measured. That it
   interrupts every online CPU, and so grows with their number, holds on any host. The refill after
   the whole-TLB flush at a tick was not measured: the spinners touch almost no memory.

Sources read: the CFI chapters of the RISC-V ISA manual (`src/unpriv/cfi.adoc` and
`src/priv/cfi.adoc` of `riscv/riscv-isa-manual`), the Firmware Features extension of the SBI
specification (`src/ext-firmware-features.adoc` of `riscv-non-isa/riscv-sbi-doc`), the RVA23
profile (`src/rva23-profile.adoc` of `riscv/riscv-profiles`), OpenSBI at tag v1.8, and QEMU's
`target/riscv` at tags v9.0.0, v9.1.0, v9.2.0 and v10.2.0 and on its development branch, each as
published in November 2026, and at release 11.1.4, read in December 2026.

---

## Summarized By

[core/kernel/README.md](../README.md),
[Platform Requirements](../../../docs/platform-requirements.md),
[Threat Model](../../../docs/threat-model.md)
