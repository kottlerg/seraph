# Syscall Interface Specification

This document defines the complete syscall ABI for Seraph: calling convention,
entry/exit mechanism, the full syscall table, per-call argument and return
specifications, error codes, and atomicity guarantees.

**Code counterparts:**
- [`abi/syscall/`](../../../abi/syscall/README.md) — `SYS_*` constants, `SyscallError`
  enum, scheduling and message constants. This is the binary contract: explicit stable
  reprs (`#[repr(C)]` structs, integer-repr enums), `no_std`, no deps outside `core`. Both
  the kernel and userspace depend on it. Changes here are ABI breaks.
- [`shared/syscall/`](../../../shared/syscall/README.md) — Rust wrapper functions for
  userspace. Thin inline-asm wrappers around the abi constants. No stability
  obligation; internal code reuse only.

---

## Calling Convention

### x86-64

Seraph uses the `SYSCALL`/`SYSRET` instructions on x86-64.

| Register | Role |
|---|---|
| `rax` | Syscall number (in); return value (out) |
| `rdi` | Argument 0 |
| `rsi` | Argument 1 |
| `rdx` | Argument 2 |
| `r10` | Argument 3 (not `rcx` — `SYSCALL` clobbers `rcx` with the return address) |
| `r8` | Argument 4 |
| `r9` | Argument 5 |
| `rcx` | Clobbered by `SYSCALL` (holds return address); not an argument register |
| `r11` | Clobbered by `SYSCALL` (holds saved rflags); not an argument register |

All other registers are preserved across a syscall, except the extra return registers
the IPC calls name (`r10` for `SYS_IPC_CALL`; `rsi` and `r10` for `SYS_IPC_RECV` and
`SYS_IPC_REPLY_RECV`; `rsi` for `SYS_EVENT_RECV`) and the message registers a delivered message
writes (below), and the argument registers of a continued call (§ Continued Syscalls), which
hold unspecified values on return. The callee-saved set matches the System V AMD64 ABI (`rbx`,
`rbp`, `r12`–`r15`), so a wrapper of `SYS_IPC_CALL`, `SYS_IPC_RECV` or `SYS_IPC_REPLY_RECV`
declares `r12`–`r15` among its outputs.

**Message registers:** MR0..MR5 are `r8`, `r9`, `r12`, `r13`, `r14` and `r15`. A message of
at most `MSG_REGS_DATA_MAX` (6) data words carries them all in these registers: a sent message's
word *i* is read from MR*i* (`SYS_IPC_CALL`, `SYS_IPC_REPLY`, the reply of
`SYS_IPC_REPLY_RECV`), and a delivered message's word *i* is written to MR*i* (the reply at a
`SYS_IPC_CALL`'s return, the message at a `SYS_IPC_RECV`'s or a `SYS_IPC_REPLY_RECV`'s), the
registers past the data count keeping their values. A message of more
words travels in the IPC buffer page: its message registers are ignored on input and left
unchanged on output (§ `SYS_IPC_CALL` (0)).

**Return values:**

- `rax`: primary return value. On error, `rax` holds a negative `SyscallError` code.
  On success, `rax` holds the non-negative result (or zero if the call has no result).
- `rdx`: secondary return value (e.g. the label from `ipc_recv`, the acquired bits from
  `notification_wait`). A call with no secondary result leaves `rdx` unchanged. The IPC
  calls also return values in `rsi`, `r10` and the message registers: see § `SYS_IPC_CALL` (0),
  § `SYS_IPC_RECV` (2), § `SYS_IPC_REPLY_RECV` (77), and § `SYS_EVENT_RECV` (6).

**Errno convention:** The kernel returns the error code directly in `rax` as a
negative `i64`. There is no `errno` global — callers check the sign of `rax`.

### RISC-V

Seraph uses the `ECALL` instruction on RISC-V. The trap handler in `stvec` dispatches
`ecall` from U-mode to the syscall path.

| Register | Role |
|---|---|
| `a7` | Syscall number (in) |
| `a0` | Argument 0; primary return value (out) |
| `a1` | Argument 1; secondary return value (out) |
| `a2` | Argument 2 |
| `a3` | Argument 3 |
| `a4` | Argument 4 |
| `a5` | Argument 5 |

All other registers are preserved, except the extra return registers the IPC calls name
(`a2` for `SYS_IPC_CALL`; `a2` and `a3` for `SYS_IPC_RECV` and `SYS_IPC_REPLY_RECV`; `a2` for
`SYS_EVENT_RECV`)
and the message registers a delivered message writes (below), and the argument registers of a
continued call (§ Continued Syscalls), which hold unspecified values on return.
Callee-saved registers are `s0`–`s11` and `sp` (matching the RISC-V calling convention); the
kernel also restores `ra`.

**Message registers:** MR0..MR5 are `a4`, `a5`, `a6`, `t0`, `t1` and `t2`, used as on x86-64
(above): a message of at most `MSG_REGS_DATA_MAX` (6) data words carries them all in these
registers, in both directions.

**Return values:** `a0` is the primary return value (negative on error). `a1` is the
secondary return value where applicable.

---

## Syscall Entry and Exit

### x86-64

On `SYSCALL`:
1. `rcx` ← `rip` (return address); `r11` ← `rflags`; the `rflags` bits in `SFMASK`
   are cleared
2. Transition to CPL 0 with kernel code segment
3. The entry stub's first instruction is `swapgs`: the kernel per-CPU GS base becomes
   active and the user GS base moves to `IA32_KERNEL_GS_BASE`
4. The stub saves the user `rsp` to `PerCpuData::user_rsp` and loads `rsp` from the
   per-CPU kernel stack pointer (`PerCpuData::kernel_rsp`, read through GS); `SYSCALL`
   itself does not change `rsp`, and TSS `RSP0` serves only interrupt and exception entry.
   With shadow stacks on (`SYSCALL` leaves the shadow-stack pointer 0), the stub then runs
   `setssbsy`, which takes the thread's supervisor token from `IA32_PL0_SSP` and marks it
   busy ([return-address-integrity.md](return-address-integrity.md) § x86-64 Mechanism)
5. Kernel saves the user register file (including `rcx` and `r11`) onto the kernel stack
6. Kernel calls `syscall::dispatch(tf)` with a pointer to the saved `TrapFrame`;
   `dispatch` reads the number from `rax` and arguments 0–5 from `rdi`, `rsi`, `rdx`,
   `r10`, `r8`, `r9`
7. Kernel writes return values into the saved register frame, except for a
   restarted syscall (§ Restartable Syscalls) or a continued one (§ Continued Syscalls), whose
   frame `rip` it rewinds to the `SYSCALL` instruction
8. `cli`: interrupts stay off until `SYSRET` restores the user's `IF`. With shadow stacks
   on, `clrssbsy` releases the thread's supervisor token, which the shadow-stack pointer
   names again once every call has returned, and the pointer becomes 0
9. Kernel restores the user register file, switches to the user `rsp`, and runs `swapgs`:
   the user GS base is back in place
10. `SYSRET` restores `rip` from `rcx`, `rflags` from `r11`, transitions to CPL 3 and
    derives the user `cs` and `ss` from `STAR[63:48]`. The field holds RPL 3, because an
    Intel CPU forces that RPL into both selectors and an AMD CPU into `cs` only

No non-canonical return `rip` (at or above the boot paging depth's lower-half limit,
`1 << 47`, or `1 << 56` under `CR4.LA57`) can reach `SYSRET`, which on an Intel CPU would fault in
ring 0 on the user stack: the top user page is unmappable (`user_va_top`, see
[arch-interface.md](arch-interface.md) § `paging`), so the address after a `SYSCALL`
instruction is canonical, and `SYS_THREAD_CONFIGURE` and `SYS_THREAD_WRITE_REGS` reject
a non-canonical `rip`. The exit path still checks: a frame failing the check would
indicate a kernel defect, and the thread is terminated as for an unhandled user `#GP`
(vector 13) without the fault being offered to a bound fault handler, since no handler
action can make that frame's return valid. The GS-base exchange on every ring-3 entry
and exit follows [arch-interface.md](arch-interface.md) § `cpu`.

`SFMASK` clears `IF`, `TF`, `DF`, `AC`, `NT` and `IOPL` on `SYSCALL` entry, whatever
the user set: interrupts stay off until the kernel enables them, `DF` clear is the
string-instruction direction `copy_user` relies on, and `AC` clear keeps SMAP
enforced. Interrupts stay masked for the whole syscall, except in bounded
preempt-disabled, interrupt-enabled windows (see § Atomicity and Preemption Guarantees
and [scheduling-internals.md](scheduling-internals.md) § Lock Hierarchy).

### RISC-V

On `ECALL` from U-mode:
1. `sepc` ← `pc` (address of the `ecall` instruction)
2. `sstatus.SPP` ← 0 (was U-mode); `sstatus.SPIE` ← `sstatus.SIE`; `sstatus.SIE` ← 0
3. Execution jumps to `stvec` (the kernel trap handler)
4. Trap handler saves the full user register file to the per-thread trap frame
5. Trap handler checks `scause` — if it is an ecall from U-mode, it calls
   `syscall::dispatch(tf)` itself, with a pointer to the saved `TrapFrame`, as the x86-64
   entry stub does; every other cause goes through `trap_dispatch`
6. `dispatch` reads the number from `a7` and arguments 0–5 from `a0`–`a5`
7. `dispatch` writes return values into the saved register frame (`a0`, `a1`, and for
   the IPC calls `a2`/`a3`), except for a restarted syscall (§ Restartable Syscalls) or a
   continued one (§ Continued Syscalls)
8. After the syscall's return work, `dispatch` advances the saved `sepc` by 4, past the
   `ecall`, unless the syscall is restarted or continued, or `sepc` was rewritten since its entry
   (`SYS_THREAD_WRITE_REGS`); until then `sepc` names the `ecall`
9. The trap handler checks that `sepc` is a user address (a kernel-half `sepc` is a
   corrupt frame, which halts the hart with a report) and restores the user register file
10. `SRET` restores `pc` from `sepc`, restores `sstatus.SIE` from `sstatus.SPIE`,
    returns to U-mode (`sstatus.SPP` = 0)

### Restartable Syscalls

`SYS_GETRANDOM`, `SYS_ENTROPY_CONTRIBUTE`, `SYS_THREAD_READ_REGS`, `SYS_THREAD_WRITE_REGS`,
`SYS_THREAD_READ_MEM`, `SYS_THREAD_WRITE_MEM`, `SYS_ASPACE_HARVEST`, `SYS_THREAD_LIST_PAGES`,
`SYS_THREAD_READ_EXT_REGS`, `SYS_KERNEL_LOG_READ`, and `SYS_MEMORY_WRITE` (on the first page of each
entry, § `SYS_MEMORY_WRITE`) are restartable: a fault of the kernel's copy to or from the caller's
buffer is handled as [docs/fault-handling.md § Kernel
Copies](../../../docs/fault-handling.md#kernel-copies) specifies. With a fault handler bound to the
caller, the fault is delivered as `FAULT_KIND_VM` from the syscall instruction, and on
`FAULT_REPLY_RESUME` the syscall re-executes from its start: `dispatch` writes no return value, and
the frame's instruction pointer names the syscall instruction (x86-64 rewinds `rip` by the two bytes
of `SYSCALL`; RISC-V leaves `sepc` at the `ecall`). An unhandled fault, and every fault with no
handler bound, fails the syscall with `InvalidAddress`, as does, before any copy and with no fault
delivered, a buffer not wholly in the user range (§ Memory Syscalls). A restartable syscall changes
nothing visible outside the call before its copy and writes no register of the caller's frame, so
the re-execution sees its argument registers as the first call did (on x86-64, the `rcx` and `r11`
that `SYSCALL` overwrites carry no argument); a syscall made restartable MUST meet the same rule. A
copy fault the live tables already satisfy (a stale TLB entry, or on riscv64 a leaf that lacks the A
or D bit the access needs, which the kernel sets) is retried in the kernel and reaches neither the
handler nor the caller. The IPC buffer copies are not restartable: their faults fail or lose the
transfer as § `SYS_IPC_BUFFER_SET` states.

### Continued Syscalls

`SYS_MEM_MAP`, `SYS_MEM_UNMAP`, `SYS_MEM_PROTECT` and `SYS_MMIO_MAP` work on the pages the
caller names in 2 MiB pieces: each piece is at most 512 pages and ends at a 2 MiB boundary of the
virtual address or at the span's end. `SYS_MEMORY_ZERO`, `SYS_MEMORY_WRITE` and
`SYS_MEMORY_COPY`, the stores, work on the pages the caller names in batches of 16 pages. Between
two pieces or batches the call takes the interrupts pending on its CPU, then tests the CPU's return
work (a stop, a hold or an affinity move of the caller, an upcall, a run-limit fault, a thread that
outranks the caller or that a displacement names, or a thread owed the CPU for a slice that expired
during the call; § `SYS_MEMORY_ZERO` (79)). When the test finds work that may not wait, the call is
continued: `dispatch` writes no return value, rewrites the argument registers that name the span
so that they name the pages not yet done, and leaves the frame's instruction pointer at the syscall
instruction, as for a restarted syscall. The return work runs (it switches, stops or delivers),
and when the thread next runs in user mode it executes the syscall instruction again, which makes
the rest of the call as a new entry: the capabilities are resolved and the arguments checked
again. Every entry does at least one piece or batch, so a call always advances. To its caller a
continued call is one call, which returns once, with the result of its last entry. An entry that
fails ends the call with that error, the pages of the pieces before it done. A store's entry that
has stored pages and then meets a batch it cannot store (the batch's checks fail, or, for
`SYS_MEMORY_WRITE`, a source page stops the walk) is continued the same way, at the first page it
did not store, and the next entry, whose first page that is, returns the error or takes the fault:
a store's error comes only from an entry that stored nothing, the pages before that entry's first
page stored.

| Syscall | Arguments a continuation advances by the pages done |
|---|---|
| `SYS_MEM_MAP` | `virt` (argument 2), `offset_pages` (3), `page_count` (4) |
| `SYS_MEM_UNMAP` | `virt` (1), `page_count` (2) |
| `SYS_MEM_PROTECT` | `virt` (2), `page_count` (3) |
| `SYS_MMIO_MAP` | `offset_pages` (4) |
| `SYS_MEMORY_ZERO` | `offset_pages` (1), `page_count` (2) |
| `SYS_MEMORY_WRITE` | `offset_pages` (1), `page_count` (2), `src_va` (3) |
| `SYS_MEMORY_COPY` | `dst_offset` (1), `page_count` (2), `src_offset` (4) |

Every other register keeps what the thread entered with, the syscall number's among them (`rax`
on x86-64, `a7` on RISC-V). The argument registers of these seven calls are therefore not
preserved, and a caller declares them all clobbered, as `shared/syscall`'s wrappers do. No lock and
no pin is held from one entry to the next: another thread of the address space may map, unmap or
protect pages of the span in between, as between two calls.

A continuation is a delivery point for a run-limit fault and an upcall
([docs/fault-handling.md](../../../docs/fault-handling.md#delivery-points) § Delivery points):
the fault's or the upcall's instruction pointer is the syscall instruction, and the registers hold
the advanced arguments, so a handler that resumes the thread resumes the call, and one that
rewrites those registers changes what the call does next, as it could change any syscall the
thread has not made yet. A thread stopped or held at a continuation shows the same state:
`SYS_THREAD_READ_REGS` reports the syscall instruction's address as its instruction pointer, with
the advanced arguments. A `SYS_THREAD_WRITE_REGS` of those registers of a thread
`SYS_THREAD_STOP` stopped there changes the rest of the call; a held thread's registers are read,
but a write to them is refused (§ `SYS_ASPACE_HOLD` (71)).

---

## Syscall Numbers

**Authoritative source:** `abi/syscall/src/lib.rs` — the constants defined there
are the single source of truth. This table must match that file exactly.

Syscall numbers are ABI. A new syscall takes the next free number. While
the ABI is pre-1.0 (unstable), a number left vacant by a removed syscall may be
reclaimed for a new one, but a number in active use is never reassigned.

```
 0  SYS_IPC_CALL                 26  SYS_WAIT_SET_ADD
 1  SYS_IPC_REPLY                27  SYS_WAIT_SET_REMOVE
 2  SYS_IPC_RECV                 28  SYS_WAIT_SET_WAIT
 3  SYS_NOTIFICATION_SEND        29  SYS_IRQ_ACK
 4  SYS_NOTIFICATION_WAIT        30  SYS_IRQ_REGISTER
 5  SYS_EVENT_POST               31  SYS_CAP_DELETE
 6  SYS_EVENT_RECV               32  SYS_THREAD_SET_FAULT_HANDLER
 7  SYS_CAP_CREATE_ENDPOINT      33  SYS_MEMORY_SPLIT
 8  SYS_CAP_CREATE_NOTIFICATION  34  SYS_MMIO_MAP
 9  SYS_CAP_CREATE_EVENT_Q       35  SYS_IOPORT_BIND
10  SYS_CAP_CREATE_THREAD        36  SYS_CAP_INFO
11  SYS_CAP_CREATE_ASPACE        37  SYS_THREAD_SET_PRIORITY
12  SYS_CAP_CREATE_CSPACE        38  SYS_THREAD_SET_AFFINITY
13  SYS_CAP_CREATE_WAIT_SET      39  SYS_THREAD_READ_REGS
14  SYS_CAP_DERIVE               40  SYS_THREAD_WRITE_REGS
15  SYS_CAP_REVOKE               41  SYS_ASPACE_QUERY
16  SYS_MEM_MAP                  42  SYS_IPC_BUFFER_SET
17  SYS_MEM_UNMAP                43  SYS_SYSTEM_INFO
18  SYS_MEM_PROTECT              44  SYS_SBI_CALL
19  SYS_THREAD_START             45  SYS_MMIO_SPLIT
20  SYS_THREAD_STOP              46  SYS_THREAD_SLEEP
21  SYS_THREAD_YIELD             47  SYS_THREAD_BIND_NOTIFICATION
22  SYS_THREAD_EXIT              48  SYS_CAP_DERIVE_BADGE
23  SYS_THREAD_CONFIGURE         49  SYS_IRQ_SPLIT
24  SYS_CAP_COPY                 50  SYS_MEMORY_MERGE
25  SYS_CAP_MOVE                 51  SYS_IOPORT_SPLIT
                                 52  SYS_SCHED_SPLIT
                                 53  SYS_ASPACE_BIND_NOTIFICATION
                                 54  SYS_ASPACE_EXIT
                                 55  SYS_GETRANDOM
                                 56  SYS_THREAD_GET_FAULT_HANDLER
                                 57  SYS_THREAD_INHERIT_FAULT_HANDLER
                                 58  SYS_THREAD_POST_UPCALL
                                 59  SYS_THREAD_SET_UPCALL_MASK
                                 60  SYS_THREAD_READ_MEM
                                 61  SYS_THREAD_WRITE_MEM
                                 62  SYS_IRQ_MSG_ALLOC
                                 63  SYS_IRQ_ROUTE
                                 64  SYS_IRQ_REMAP
                                 65  SYS_ENTROPY_CONTRIBUTE
                                 66  SYS_ASPACE_HARVEST
                                 67  SYS_THREAD_LIST_PAGES
                                 68  SYS_THREAD_READ_EXT_REGS
                                 69  SYS_ENDPOINT_BADGE
                                 70  SYS_MMIO_MERGE
                                 71  SYS_ASPACE_HOLD
                                 72  SYS_ASPACE_RELEASE
                                 73  SYS_ENDPOINT_IDENTIFY
                                 74  SYS_CAP_BIND_SOLE_REFERENCE
                                 75  SYS_KERNEL_LOG_READ
                                 76  SYS_KERNEL_LOG_BIND
                                 77  SYS_IPC_REPLY_RECV
                                 78  SYS_THREAD_SET_RUN_LIMIT
                                 79  SYS_MEMORY_ZERO
                                 80  SYS_PMU_INFO
                                 81  SYS_PMU_CONFIGURE
                                 82  SYS_PMU_BIND
                                 83  SYS_MEMORY_WRITE
                                 84  SYS_MEMORY_COPY
```

**Implementation status.** Every number 0–84 has a handler; every number at or past
`SYSCALL_NR_BOUND` (85) returns `UnknownSyscall`.

### Dispatch

The kernel refuses a number at or past `SYSCALL_NR_BOUND`, reads the number clamped as data
([capability-internals.md](capability-internals.md) § Speculative-Execution Hardening), and
matches it against the hot syscalls below, calling a hot syscall's handler directly. Every other
number goes to one out-of-line `match` of the cold syscalls, which calls its handler directly
too. The hot `match` holds the hot numbers alone and the cold arms are in another function, so a
hot syscall's dispatch instructions do not depend on how many syscalls exist or how they are
numbered. A cold syscall pays the hot `match`'s miss and one more call.

The hot syscalls are `SYS_IPC_CALL`, `SYS_IPC_REPLY`, `SYS_IPC_RECV`, `SYS_IPC_REPLY_RECV`,
`SYS_NOTIFICATION_SEND`, `SYS_NOTIFICATION_WAIT`, `SYS_EVENT_POST`, `SYS_EVENT_RECV`,
`SYS_WAIT_SET_WAIT`, `SYS_THREAD_YIELD` and `SYS_SYSTEM_INFO`. A syscall is hot when a loop
makes it once per message, per wakeup or per clock read: a server's or a client's message loop,
an event or wait-set loop, a yield, and the clock read behind std's `Instant` and the log's
timestamps (`SYS_SYSTEM_INFO(ElapsedUs)`). Every other syscall is cold. A syscall joins the hot
set only by a decision this list records, since each hot number adds to the compares of every
hot syscall's dispatch as the set grows, and to the miss every cold syscall pays.

Both `match`es and a build-time check of their numbers come from one list in two parts, `hot`
and `cold` (`syscall_handlers!` in `syscall/mod.rs`). A list that leaves a number below the
bound without a handler, gives one two, or names one at or past the bound fails the kernel's
build.

---

## Error Codes

A syscall that inserts a capability into a CSpace (every `SYS_CAP_CREATE_*`, `SYS_CAP_COPY`,
`SYS_CAP_DERIVE`, `SYS_CAP_DERIVE_BADGE`, `SYS_CAP_MOVE`, the split syscalls, and
`SYS_MMIO_MERGE`) leaves the destination's IPC receive reserve (`CSPACE_IPC_RECV_RESERVE` free
slots) untouched. Its "slot-page pool exhausted" `OutOfMemory`, and its structural-ceiling
`QuotaExceeded`, therefore arise while that many slots are still free; only IPC capability
transfer takes them ([capability-internals.md](capability-internals.md) § IPC Receive Reserve).

All syscalls return one of these error codes on failure. The value is negative in
`rax`/`a0`. Zero and positive values are success.

**Authoritative source:** `abi/syscall/src/lib.rs` — the `SyscallError` enum there
is the single source of truth. This block must match it exactly.

```rust
/// Syscall error codes returned in `rax` / `a0` as negative `i64` values.
///
/// On success the return value is `>= 0`. On error it is one of these
/// negative values. Userspace wrappers check `rax < 0` to detect errors.
#[repr(i64)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyscallError
{
    /// Syscall number is not valid.
    UnknownSyscall = -1,
    /// Capability slot index is out of range, the slot is null, or the
    /// handle's generation is stale.
    InvalidCapability = -2,
    /// Caller does not hold sufficient rights for this operation.
    InsufficientRights = -3,
    /// A pointer argument does not satisfy alignment or range requirements.
    InvalidAddress = -4,
    /// An integer argument is out of the valid range for this call.
    InvalidArgument = -5,
    /// The operation would block but the caller requested non-blocking mode.
    WouldBlock = -6,
    /// Reserved; not returned by the current kernel.
    ObjectGone = -7,
    /// No memory available to satisfy the request.
    OutOfMemory = -8,
    /// The operation is not supported: on this object type, on this
    /// architecture, or (for a diagnostic query) in this boot.
    NotSupported = -9,
    /// The capability rights bitmask violates the W^X constraint.
    WxViolation = -10,
    /// Reserved; not returned by the current kernel.
    MsgTooLarge = -11,
    /// Reserved; not returned by the current kernel.
    Deadlock = -12,
    /// Event queue is full; post would be lost.
    QueueFull = -13,
    // -14 retired (`DmaUnsafe`, removed with `SYS_DMA_GRANT`); never reuse.
    /// The target object is not in the required state for this operation
    /// (e.g. a running thread for `read_regs`/`write_regs`), or the
    /// calling thread has no `IdleHalts` or `FairTicks` mark, or no
    /// `LateTicks` cursor, on its CPU, the one the call queries, or no current
    /// `LateTicks` record for `LATE_TICKS_SPAN`.
    InvalidState = -15,
    /// A blocking operation was cancelled: the thread was stopped or
    /// interrupted by an upcall, the notification, event queue, or wait set it
    /// was blocked on was destroyed, or, for a call, the server received
    /// again, or was destroyed, before replying. The thread sees this as the
    /// return value of its blocked syscall. `SYS_THREAD_START` also returns
    /// it when its caller is stopped while the start waits for the target to
    /// settle (nothing is started).
    /// Batched capability operations (revoke, delete, move, a range split)
    /// also return it at their liveness backstop; each syscall's entry in
    /// core/kernel/docs/syscalls.md gives the state the backstop leaves.
    Interrupted = -16,
    /// A structural per-object ceiling was reached (e.g. a `CSpace`'s
    /// directory is full, or the object a new capability or a retype would
    /// reference already holds 2^30 references). Unlike `OutOfMemory`,
    /// donating memory (augment mode) cannot satisfy the request.
    QuotaExceeded = -17,
    /// No capability with the Receive right on the endpoint is left, so no
    /// thread can receive on it again. A call on such an endpoint fails with
    /// it at once, and a call queued on the endpoint, or a receive parked on
    /// it, when its last such capability goes is released with it. A call a
    /// server had already received is not affected.
    NoReceiver = -18,
}
```

---

## IPC Syscalls

### `SYS_IPC_CALL` (0)

Send a message to an endpoint and block until a reply is received, or until an optional
timeout elapses.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `endpoint_cap` | Send capability to an IPC endpoint |
| 1 | `label` | Message label (opaque word; passed to server as-is) |
| 2 | `data_count`, `timeout_ms` | Bits 0–31: number of data words (0–MSG_DATA_WORDS_MAX). Bits 32–63: `timeout_ms`, `0` = no timeout (`syscall_abi::ipc_call_count_arg` packs both) |
| 3 | `cap_count` | Number of capabilities to transfer (0–MSG_CAP_SLOTS_MAX) |
| 4, 5 | (unused) | Ignored as arguments: their registers are MR0 and MR1 (**Data words** below) |

**Timeout:** A non-zero `timeout_ms` bounds the whole call, its wait for a receiver and its
wait for the reply, at timer-tick granularity. On expiry the call returns `WouldBlock`: a
caller still queued leaves the endpoint's send queue, and a caller already received loses its
reply binding, so the server's later `SYS_IPC_REPLY` finds no pending caller and returns
`InvalidCapability`. The request may therefore have been received, and acted on, when the call
times out. The field has no try-once value: every non-zero value is a bound in milliseconds.

**Capability handles:** When `cap_count` > 0, the kernel reads the `cap_count`
**full** cap handles (slot index plus per-slot generation, one `u64` per word) from
the caller's registered IPC buffer page, handle `i` at word
`MSG_CAP_HANDLES_WORD + i` (`MSG_DATA_WORDS_MAX + 1`), and copies them once before
validating them. The kernel generation-validates the sender's named slots: a stale
handle to a recycled slot is rejected (`InvalidCapability`) instead of transmitting
the slot's current occupant (see [capability-model.md](../../../docs/capability-model.md)
§ Capability Handle Format). The delivered destination handles are reported through
the result block in the receiver's IPC buffer page, at the same word offsets (see
[ipc-design.md](../../../docs/ipc-design.md) § Message Format). The kernel writes the result
block only when it delivers a capability; with none delivered, the block's count word is
unspecified, and the returned count register's cap count is the authority.

**Data words:** A message of at most `MSG_REGS_DATA_MAX` (6) data words travels in the
message registers (§ Calling Convention): the kernel reads the caller's words from MR0 onward and
needs no IPC buffer page for them. A message of more words is read from the caller's registered
IPC buffer page (`SYS_IPC_BUFFER_SET`), from word 0, and the syscall fails with
`InvalidArgument` if none is registered. The reply's data words come back the same way, by the
reply's own count: in the message registers when at most `MSG_REGS_DATA_MAX`, in the same page
otherwise. No arbitrary user pointer is dereferenced (see
[ipc-design.md](../../../docs/ipc-design.md) § Message Format).

**Return:**

- `rax`/`a0`: 0 on success; `SyscallError` on failure
- `rdx`/`a1`: reply label (valid on success)
- `r10`/`a2`: the delivered counts: the reply's data-word count in bits 0–7 and the count of
  capabilities delivered with it in bits 8–15 (`syscall_abi::ipc_delivered_data_count` and
  `ipc_delivered_cap_count` read them)
- MR0..MR5: the reply's data words, when it carries at most `MSG_REGS_DATA_MAX`

**Capability requirement:** `endpoint_cap` must have Send rights, plus Grant
when the message carries capabilities.

**Errors:** `InvalidCapability` (also: a cap slot is stale or Null),
`InsufficientRights`, `InvalidArgument` (a cap slot repeated in one message, or
`data_count` above `MSG_REGS_DATA_MAX` or `cap_count` > 0 with no IPC buffer page registered;
a `data_count` or `cap_count` above its maximum is clamped, not refused),
`InvalidAddress` (registered IPC buffer page unmapped), `InvalidState` (a cap
slot is pinned by an in-flight `SYS_CAP_REVOKE`, `SYS_CAP_MOVE`, IPC capability
transfer, or range split), `QuotaExceeded` (a cap's object has its reference count at its 2^30
ceiling), `NoReceiver` (no capability with the Receive right on the endpoint exists when the call
begins, or the last one goes while the call is queued and not yet received), `Interrupted` (the call
was cancelled while blocked, including by the receiving thread receiving again before it replied;
see `SYS_IPC_RECV`), `WouldBlock` (the timeout elapsed before the reply). Cap-slot problems are
rejected before the caller blocks; a refusal that arises only afterwards degrades to delivery with
zero caps (the caller keeps its capabilities; see [ipc-design.md](../../../docs/ipc-design.md) §
Message Format). A capability whose derived children take more than one lock hold to migrate is
moved in batches after the message commits (see [capability-internals.md](capability-internals.md) §
Move); if an ancestor's revoke frees it meanwhile it arrives as handle 0 (the permanently null
slot), as it does when the receiver's CSpace is torn down meanwhile — the sender then keeps it; if a
concurrent deriver keeps its child list growing past the batch backstop it arrives live while the
sender's slot survives as its derivation parent.

---

### `SYS_IPC_REPLY` (1)

Send a reply to the caller bound to this thread by its most recent `SYS_IPC_RECV`.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `label` | Reply label |
| 1 | `data_count` | Number of data words (0–MSG_DATA_WORDS_MAX) |
| 2 | `cap_count` | Number of capabilities to transfer (0–MSG_CAP_SLOTS_MAX) |
| 3, 4 | (unused) | Ignored as arguments: argument 4's register is MR0 (data words below) |

The reply's cap handles travel as for `SYS_IPC_CALL`: full handles in the server's
IPC buffer page from word `MSG_CAP_HANDLES_WORD`, so a stale reply slot is rejected
rather than resolved to its current occupant (see
[capability-model.md](../../../docs/capability-model.md) § Capability Handle Format).

**Return:** `rax`/`a0`: 0 on success; `SyscallError` on failure.

The reply capability is implicit — it is the caller binding held in the calling
thread (`reply_tcb`, a per-thread field outside the CSpace, set at `SYS_IPC_RECV`
time; see [capability-internals.md](capability-internals.md) § Capability Transfer
in IPC). It is consumed by this syscall whether it succeeds or fails. If no reply
capability is present (this thread holds no pending caller: it received none, or the
caller was cancelled), the syscall returns `InvalidCapability`, unless a payload or cap
check fails first: `data_count` above `MSG_REGS_DATA_MAX` or `cap_count` > 0 with no IPC
buffer page registered returns `InvalidArgument`, an unmapped IPC buffer page `InvalidAddress`, and
an invalid reply cap slot its own error.

Data words follow the same rules as `SYS_IPC_CALL`: a reply of at most
`MSG_REGS_DATA_MAX` words is read from this thread's message registers and written to the
original caller's, and a longer one is read from this thread's registered IPC buffer page and
written to the caller's page; when `cap_count` > 0 the handles are read from the same page's
cap block.

**Capability requirement:** Implicit reply capability bound in the calling thread
(`reply_tcb`).

**Errors:** `InvalidCapability` (no pending reply, or a reply cap slot went
stale), `InvalidArgument` (a cap slot repeated in one reply, or `data_count` above
`MSG_REGS_DATA_MAX` or `cap_count` > 0 with no IPC buffer page registered), `InvalidAddress`
(registered IPC buffer page unmapped), `InvalidState` (a reply cap slot is
pinned by an in-flight `SYS_CAP_REVOKE`, `SYS_CAP_MOVE`, IPC capability transfer, or range split),
`QuotaExceeded` (caller's CSpace
directory structurally full for reply cap transfer, or a transferred cap's object has its
reference count at its 2^30 ceiling), `OutOfMemory`
(slot-page pool exhausted); a `data_count` or `cap_count` above its maximum is clamped, not
refused, and the call never blocks, so it never returns `Interrupted`. Every payload or cap
failure while
a caller is pending — the data-path errors above included — consumes the
pending reply and wakes the caller with the `IPC_REPLY_TRANSFER_FAILED` label
and zero caps while the server receives the error (see
[ipc-design.md](../../../docs/ipc-design.md) § Message Format). A fault reply moves no
capability, and the label alone carries the disposition; a `FAULT_REPLY_KILL`
or `FAULT_REPLY_FORWARD` reply's data word 0, when sent, is read as the handler's decline reason
for the kernel's kill diagnostic or the forwarded message, and an unreadable word is dropped
rather than failing the reply (see
[fault-handling.md § Reply](../../../docs/fault-handling.md#reply)). A `FAULT_REPLY_REDIRECT`
reply's one cap handle names, in the server's CSpace, the Endpoint the fault is delivered to next,
with that cap's badge and the reply's data word 0 (dropped as above when unreadable) as the
redirected message's data word 4; the cap is not moved. That reply fails with `InvalidArgument`
for a `cap_count` other than one (the clamp above applies first) or no IPC buffer page registered,
`InvalidAddress` for an unmapped one, and `InvalidCapability` for a stale handle or a cap other
than an Endpoint; the reply still consumes the pending fault, which takes the unhandled outcome
(the thread is killed, or its restartable syscall fails with `InvalidAddress`).

---

### `SYS_IPC_RECV` (2)

Wait for a call on an endpoint, with an optional bounded wait.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `endpoint_cap` | Receive capability to an IPC endpoint |
| 1 | `timeout_ms` | Wait policy: the sentinels of `SYS_EVENT_RECV` (below) |

| Value | Behaviour |
|---|---|
| `0` | Block until a caller arrives |
| `u64::MAX` (`WAIT_TRY_ONCE`) | Non-blocking try-once: take a queued caller, or return `WouldBlock` at once |
| `1 ..= MAX-1` | Block until a caller arrives or `timeout_ms` ms elapse, then return `WouldBlock` (at timer-tick granularity) |

**Return:**

- `rax`/`a0`: 0 on success; `SyscallError` on failure
- `rdx`/`a1`: label from the incoming message
- `rsi`/`a2`: badge of the incoming message (0 if unbadged)
- `r10`/`a3`: the delivered counts, packed as for `SYS_IPC_CALL`: the data-word count in
  bits 0–7 and the count of capabilities delivered in bits 8–15
- MR0..MR5: the message's data words, when it carries at most `MSG_REGS_DATA_MAX`

The message's data words are written to the receiver's message registers when there are at most
`MSG_REGS_DATA_MAX` of them, kernel-synthesized fault messages included, and to its registered IPC
buffer page otherwise. The cap-transfer result block (count, then the delivered destination handles)
at word offset `MSG_DATA_WORDS_MAX` of that page is written only when a capability is delivered;
with none delivered its count word is unspecified, and the returned count register's cap count is
the authority. The kernel binds the caller to the receiving thread as its reply capability (the
per-thread `reply_tcb` field); `SYS_IPC_REPLY` consumes this binding implicitly. A receive that
passes its capability check and cap-slot pre-allocation while a reply is still pending first
releases the pending caller (a receive refused before then leaves the binding, and so does a
try-once that finds no caller, which therefore leaves the reply owed; a try-once that finds one
releases the pending caller as it binds the new one, and a bounded receive releases it before it
waits, whether or not the wait then times out): its `SYS_IPC_CALL` returns `Interrupted`, a
fault-blocked caller is killed as for any fault episode its handler's side cancels (for the fault
of a restartable syscall's user copy, that syscall fails with `InvalidAddress`), and a caller
blocked in an upcall delivery has its upcall dropped and resumes
([fault-handling.md](../../../docs/fault-handling.md#asynchronous-upcalls) § Asynchronous Upcalls).
The binding is therefore never overwritten ([ipc-design.md](../../../docs/ipc-design.md) § The
Call/Reply Model).

For a call, the badge is the value attached to the sender's endpoint capability via
`SYS_CAP_DERIVE_BADGE`; it identifies the caller without a forgeable PID. For a
kernel-synthesized fault message (`FAULT_LABEL`), the badge is the one attached to the
Endpoint capability bound by `SYS_THREAD_SET_FAULT_HANDLER` (see
§ `SYS_THREAD_SET_FAULT_HANDLER` and [fault-handling.md](../../../docs/fault-handling.md)
§ Security).

**Capability requirement:** `endpoint_cap` must have Receive rights.

**Errors:** `InvalidCapability`, `InsufficientRights`, `QuotaExceeded` (server's CSpace
directory cannot supply `MSG_CAP_SLOTS_MAX` free slots), `OutOfMemory` (fewer than
`MSG_CAP_SLOTS_MAX` slots free and the slot-page pool exhausted) — both checked before the
receive parks, whether or not a message carries caps. The free slots counted include the IPC
receive reserve that general allocations leave free
([capability-internals.md](capability-internals.md) § IPC Receive Reserve), so only received
caps that have spent the reserve fail a receive
(see [ipc-design.md](../../../docs/ipc-design.md) § Receive-Failure Policy),
`NoReceiver` (the last capability with the Receive right on the endpoint went while the
receive was parked, in any timeout mode), `Interrupted`, `WouldBlock` (a try-once found no
caller, or a bounded wait elapsed). If an
already-queued sender's cap transfer is refused (a source slot went stale
or is pinned by an in-flight `SYS_CAP_REVOKE`, `SYS_CAP_MOVE`, IPC capability transfer, or range
split, a cap's object has its reference count at its 2^30 ceiling, or the server's CSpace cannot
supply the destination slots, which the pre-park grow makes unlikely but does not reserve), the
message is still delivered — with zero caps; the sender keeps its capabilities (see
[ipc-design.md](../../../docs/ipc-design.md) § Message Format and § Receive-Failure Policy).

---

### `SYS_IPC_REPLY_RECV` (77)

Reply to the caller bound to this thread, as `SYS_IPC_REPLY` does, then wait for a call on an
endpoint, as `SYS_IPC_RECV` does, in one syscall. The reply's caller is woken only once the
receive has bound a caller, parked, or failed, so its placement follows what the server does next
([scheduler.md](scheduler.md) § Thread Assignment).

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `endpoint_cap` | Receive capability to the IPC endpoint the receive waits on |
| 1 | `label` | Reply label |
| 2 | `data_count`, `cap_count` | The reply's counts: bits 0–31 its number of data words (0–MSG_DATA_WORDS_MAX), bits 32–63 its number of capabilities to transfer (0–MSG_CAP_SLOTS_MAX) (`syscall_abi::ipc_reply_recv_count_arg` packs both) |
| 3 | `timeout_ms` | The receive's wait policy, as for `SYS_IPC_RECV` |
| 4, 5 | (unused) | Ignored as arguments: their registers are MR0 and MR1 |

The reply's data words and cap handles are read as for `SYS_IPC_REPLY`, and the received
message is written as for `SYS_IPC_RECV`: a message of at most `MSG_REGS_DATA_MAX` words in the
message registers in both directions, a longer one in this thread's registered IPC buffer page,
which a longer received message overwrites from word 0 (§ Calling Convention).

**Return:** as for `SYS_IPC_RECV`:

- `rax`/`a0`: 0 on success; `SyscallError` on failure
- `rdx`/`a1`: label from the incoming message
- `rsi`/`a2`: badge of the incoming message (0 if unbadged)
- `r10`/`a3`: the delivered counts, packed as for `SYS_IPC_CALL`
- MR0..MR5: the message's data words, when it carries at most `MSG_REGS_DATA_MAX`

**Order.** The syscall runs in three parts, and an error of each returns before the next:

1. The receive's capability check and its cap-slot pre-allocation, as for `SYS_IPC_RECV`. An
   error here replies nothing and leaves the binding, so the reply is still owed.
2. The reply, as `SYS_IPC_REPLY`: it consumes the binding whether it succeeds or fails, and its
   errors are `SYS_IPC_REPLY`'s, with the same wake of a pending caller with the
   `IPC_REPLY_TRANSFER_FAILED` label on a payload or cap failure. A reply to a fault-blocked thread
   wakes it after part 3, as it wakes a caller, apart from a refused `FAULT_REPLY_REDIRECT`,
   which wakes it here with no placement hint, as a failed transfer wakes a caller. An error here
   returns without receiving.
3. The receive, as `SYS_IPC_RECV`, with every timeout mode. The binding was consumed in part 2, so
   the receive releases no pending caller.

The reply's caller is then woken, with what is left of its turn ([scheduler.md](scheduler.md) § Time
Slice Policy): onto this thread's CPU when the receive parked, under the guard of a synchronous
wake, and otherwise (the receive bound a queued caller, a try-once found none, or the receive
failed) with this thread running on. A fair caller is then passed, whatever this thread's class:
linked in the front segment of this CPU's fair queue, it runs when this thread blocks or, being
fair, has run its quantum ([scheduler.md](scheduler.md) § Timer-Driven Preemption), and this thread
does not yield; a fair caller pinned to another CPU is passed home instead, linked in the
front segment of that CPU's fair queue, and that CPU displaces the fair thread it runs
([scheduler.md](scheduler.md) § Wake Preemption). Any other caller goes by the placement rules
([scheduling-internals.md](scheduling-internals.md) § Target CPU selection); one placed at the tail
of this thread's CPU, at this thread's level or above, runs before this thread returns to user mode.
When this thread outranks an RT caller, the reply wake leaves this thread's CPU out unless the
caller is pinned to it. A call that finds this thread parked in the receive runs it on the caller's
CPU when that CPU queues nothing else, even when this thread outranks the caller, provided the
caller has no hard affinity, since a reply sent this way places the
caller's wake by whether the receive parks ([scheduler.md](scheduler.md) § Thread Assignment).

**Capability requirement:** `endpoint_cap` must have Receive rights; the reply needs the implicit
reply capability, as for `SYS_IPC_REPLY`.

**Errors:** those of part 1: `InvalidCapability`, `InsufficientRights`, `QuotaExceeded`,
`OutOfMemory` (as for `SYS_IPC_RECV`); those of part 2: every error of `SYS_IPC_REPLY`,
`InvalidCapability` included when no reply is pending; those of part 3: `NoReceiver`,
`Interrupted`, `WouldBlock` (as for `SYS_IPC_RECV`). An error of part 3 is returned after the
reply has been made.

---

### `SYS_NOTIFICATION_SEND` (3)

OR bits into a notification object. Non-blocking; if threads are waiting and pending bits
remain when the send claims them, wakes the longest-waiting one with every pending bit. A send
whose bits an arriving wait or a concurrent send already took wakes no waiter (see
`SYS_NOTIFICATION_WAIT` and [ipc-design.md](../../../docs/ipc-design.md) § Notifications).

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `notification_cap` | Notification capability with Notify rights |
| 1 | `bits` | Bitmask to OR into the notification word |

**Return:** `rax`/`a0`: 0 on success; `SyscallError` on failure.

**Capability requirement:** `notification_cap` must have Notify rights.

**Errors:** `InvalidCapability`, `InsufficientRights`, `InvalidArgument` (bits == 0).

---

### `SYS_NOTIFICATION_WAIT` (4)

Block until at least one bit is set in the notification object, or until the
optional millisecond timeout elapses. Returns and atomically clears the
entire bitmask (see [ipc-design.md](../../../docs/ipc-design.md) § Notifications).

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `notification_cap` | Notification capability with Wait rights |
| 1 | `timeout_ms` | Wait policy: see sentinels below |

| Value | Behaviour |
|---|---|
| `0` | Block until a bit is set |
| `u64::MAX` (`WAIT_TRY_ONCE`) | Non-blocking try-once: return the pending bits, clearing them, or `WouldBlock` at once when none are set; the caller joins neither the notification's wait queue nor the sleep list |
| `1 ..= MAX-1` | Block until a bit is set, or return a zero bitmask once `timeout_ms` ms have elapsed (at timer-tick granularity; the kernel's sleep list has no capacity to refuse the wait, [thread-lifecycle-and-sleep.md § Sleep List Invariants](thread-lifecycle-and-sleep.md#sleep-list-invariants), invariant 4) |

**Return:**

- `rax`/`a0`: 0 on success; `SyscallError` on failure
- `rdx`/`a1`: acquired bitmask on success (non-zero on notification wake,
  because `SYS_NOTIFICATION_SEND` rejects zero-bit sends; `0` when the wait's
  timeout elapsed)

Same register layout as `SYS_EVENT_RECV`. The split avoids aliasing
bit-63-set bitmasks with the dispatcher's negative-Err encoding, so the
full 64-bit bitmask range is usable.

**Capability requirement:** `notification_cap` must have Wait rights.

**Errors:** `InvalidCapability`, `InsufficientRights`, `Interrupted` (the caller was stopped or
interrupted by an upcall, or the notification was destroyed while the caller waited),
`WouldBlock` (a try-once found no bit set; an elapsed bounded wait returns a zero bitmask
instead).

Several threads may wait on one notification. They queue in arrival order, and each delivery wakes
the longest-waiting one with every pending bit. A wait that enters while bits are pending takes
them at once, ahead of any queued waiter.

---

### `SYS_EVENT_POST` (5)

Append one entry to an event queue. Non-blocking; returns `QueueFull` if at capacity
(see [ipc-design.md](../../../docs/ipc-design.md) § Event Queues). An entry is two words, a
payload word and a tag word; any value of either, 0 included, is valid.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `queue_cap` | Event queue capability with Post rights |
| 1 | `payload` | Payload word of the entry |
| 2 | `tag` | Tag word of the entry |

**Return:** `rax`/`a0`: 0 on success; `SyscallError` on failure.

**Capability requirement:** `queue_cap` must have Post rights.

**Errors:** `InvalidCapability`, `InsufficientRights`, `QueueFull`.

---

### `SYS_EVENT_RECV` (6)

Dequeue the next entry from an event queue with optional bounded wait.

**Arguments:**

| # | Name         | Description                                             |
|---|--------------|---------------------------------------------------------|
| 0 | `queue_cap`  | Event queue capability with Recv rights                 |
| 1 | `timeout_ms` | Wait policy: see sentinels below                        |

`timeout_ms` sentinels, shared by `SYS_IPC_RECV`, the receive of `SYS_IPC_REPLY_RECV`,
`SYS_NOTIFICATION_WAIT`, and `SYS_WAIT_SET_WAIT` (`u64::MAX` is `syscall_abi::WAIT_TRY_ONCE`; an
elapsed `SYS_NOTIFICATION_WAIT` returns a zero bitmask rather than `WouldBlock`):

| Value             | Behaviour                                                       |
|-------------------|-----------------------------------------------------------------|
| `0`               | Block forever until a post arrives                              |
| `u64::MAX`        | Non-blocking try-once; return `WouldBlock` if empty             |
| `1 ..= MAX-1`     | Block until post arrives or `timeout_ms` ms elapse |

**Return:**

- `rax`/`a0`: 0 on success; `SyscallError` on failure
- `rdx`/`a1`: payload word of the dequeued entry (valid on success)
- `rsi`/`a2`: tag word of the dequeued entry (valid on success)

**Capability requirement:** `queue_cap` must have Recv rights.

**Errors:** `InvalidCapability`, `InsufficientRights`, `WouldBlock`, `Interrupted` (the caller was
stopped or interrupted by an upcall, or the queue was destroyed while the caller was parked).

Blocked receivers queue in arrival order; each post wakes the longest-waiting one.

`WouldBlock` covers both the try-once-empty case and the timer-fired case;
the caller already knows which mode it asked for. The kernel uses an
out-of-band marker (the park disposition `PARK_DISPOSITION_TIMED_OUT`) rather than an in-band
`wakeup_value` sentinel because event-queue payloads may be any `u64`
(0 included; see [ipc-internals.md](ipc-internals.md) § Event Queue, Recv Path)
— contrast `SYS_NOTIFICATION_WAIT`, where a notification wake never carries
0 bits because `SYS_NOTIFICATION_SEND` rejects zero-bit sends, so a `0` result
means the wait's timeout elapsed.

---

## Capability Handles

A capability handle — the `u64` value passed in and returned through the cap
argument and return registers, the full width of each — packs a per-slot
generation with the slot index: `handle = (generation << 32) | index`. The low 32
bits are the `CSpace` slot index; bits 32 to 62 are the slot's generation, which
the kernel bumps each time the slot is freed and recycled, wrapping at 2^31, so
bit 63 is always clear and a handle in the primary return register never reads as
a negative error code. Every cap-bearing syscall checks the handle's generation
against the slot's current generation and returns `InvalidCapability` on mismatch
(a handle with bit 63 set never matches) — a handle held across a free/reallocate
of its slot fails closed rather than aliasing the unrelated capability now at that
index (#349), unless it is held across exactly a multiple of 2^31 recycles of the
index. A never-recycled slot has generation 0, so its handle equals the bare index,
and a `0` handle means "no capability". An explicit destination index
(`SYS_CAP_COPY` and `SYS_CAP_MOVE`) is a bare slot index, not a handle: a value that
does not fit 32 bits returns `InvalidArgument`. Range-split syscalls return their two
child handles in the primary and secondary return registers. See
[capability-model.md](../../../docs/capability-model.md) § Capability Handle
Format.

---

## Capability Syscalls

Every `SYS_CAP_CREATE_*` call below, in create-mode and in augment-mode, carves the new object's
bytes from `memory_cap`'s region, and never from a page that some address space maps: a carve
whose bytes would advance the region's retype bump cursor over a page any user mapping still
names fails with `OutOfMemory` and changes nothing (the region's available bytes, retype cursor,
and free lists are as before the call). The page becomes retypable once every mapping of it is
gone, by `SYS_MEM_UNMAP` or by the destruction of the address space that maps it (see
[docs/capability-model.md § Typed Memory](../../../docs/capability-model.md#typed-memory)). Each
call's `OutOfMemory` for its Memory cap region covers this refusal.

### `SYS_CAP_CREATE_ENDPOINT` (7)

Retype a Memory capability into a new IPC endpoint. Returns a capability with
Send + Receive + Grant + Identify rights.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `memory_cap` | Memory capability (Retype rights) the endpoint object is carved from |
| 1 | `anchor` | Endpoint capability the new capability is created beneath in the derivation tree, or 0 for a derivation root |

The retype debit is `SYS_SYSTEM_INFO(EndpointRetypeBytes)`, fixed for a boot: the 24-byte object
wrapper, the 48-byte endpoint state, and the slot hints of the CPUs' parked-receiver tables, two
bits for each CPU of the boot, zeroed at creation ([ipc-internals.md](ipc-internals.md) § Object
Structure). The kernel rounds it up to its size class: the 128-byte bin up to 224 CPUs, the
512-byte bin up to 1760, and whole pages above.

**Return:**

- `rax`/`a0`: new capability descriptor on success (positive); `SyscallError` on failure

**Anchor.** With `anchor` 0 the new capability is a derivation root, as every other create makes
one. With a non-zero `anchor` it is created as a child of the anchor in the derivation tree, so a
`SYS_CAP_REVOKE` of the anchor or of any ancestor of it frees the new capability, every copy and
derivation of it in every CSpace, and the object, whose bytes `memory_cap` funds and gets back as
without an anchor. A wait-set membership holds no reference on its source, so an object the revoke
frees while it is a member of a wait set leaves the set as it is freed (`SYS_WAIT_SET_ADD`). The
anchor must be an Endpoint capability in the caller's CSpace and needs no right, as
`SYS_CAP_DERIVE`'s source needs none; the new capability's rights are the creation rights above, not
narrowed by the anchor's. The anchor is resolved before anything is carved, so a stale, null, or
non-Endpoint anchor fails with `InvalidCapability` and debits nothing. It is revalidated under the
derivation lock before the new slot is linked beneath it, as `SYS_CAP_DERIVE` revalidates its
source: an anchor freed meanwhile fails with `InvalidCapability`, and one with a `SYS_CAP_REVOKE`,
`SYS_CAP_MOVE`, IPC capability transfer, or range split in flight with `InvalidState`. A refused
call leaves no object, no slot, and no debit. Only this call and `SYS_CAP_CREATE_NOTIFICATION` take
an anchor ([capability-internals.md](capability-internals.md) § Anchored Creation).

**Capability requirement:** `memory_cap` must have Retype rights; a non-zero `anchor` must be an
Endpoint capability, of any rights.

**Errors:** `InvalidCapability` (`memory_cap` invalid, or a non-zero `anchor` stale, null, not an
Endpoint, or freed meanwhile), `InvalidState` (a `SYS_CAP_REVOKE`, a `SYS_CAP_MOVE`, an IPC
capability transfer, or a range split is in flight on the anchor), `InsufficientRights` (source
Memory cap lacks Retype), `OutOfMemory` (Memory cap region or slot-page pool exhausted),
`QuotaExceeded` (caller's CSpace directory structurally full, or the Memory object's reference
count is at its 2^30 ceiling).

---

### `SYS_CAP_CREATE_NOTIFICATION` (8)

Retype a Memory capability into a new notification object. Returns a capability with
Notify + Wait rights.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `memory_cap` | Memory capability (Retype rights) the notification object is carved from |
| 1 | `anchor` | Endpoint capability the new capability is created beneath in the derivation tree, or 0 for a derivation root |

**Return:** `rax`/`a0`: new capability descriptor on success; `SyscallError` on failure.

The anchor is as for [`SYS_CAP_CREATE_ENDPOINT`](#sys_cap_create_endpoint-7): an Endpoint
capability of any rights, under which the new capability is created so that the anchor's revoke
reaches it, refused as that call refuses it, with nothing left behind.

**Capability requirement:** `memory_cap` must have Retype rights; a non-zero `anchor` must be an
Endpoint capability, of any rights.

**Errors:** `InvalidCapability` (`memory_cap` invalid, or a non-zero `anchor` stale, null, not an
Endpoint, or freed meanwhile), `InvalidState` (a `SYS_CAP_REVOKE`, a `SYS_CAP_MOVE`, an IPC
capability transfer, or a range split is in flight on the anchor), `InsufficientRights` (source
Memory cap lacks Retype), `OutOfMemory` (Memory cap region or slot-page pool exhausted),
`QuotaExceeded` (caller's CSpace directory structurally full, or the Memory object's reference
count is at its 2^30 ceiling).

---

### `SYS_CAP_CREATE_EVENT_Q` (9)

Retype a Memory capability into a new event queue with a fixed capacity and a fixed pool of
observer nodes.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `memory_cap` | Memory capability (Retype rights) the event queue is carved from |
| 1 | `capacity` | Ring buffer capacity in entries (1–EVENT_QUEUE_MAX_CAPACITY) |
| 2 | `observers` | Observer nodes in the queue's pool (0–EVENT_QUEUE_MAX_CAPACITY) |

The retype debit is `event_queue_retype_bytes(capacity, observers)`: the ring, and one node per
observer, live inline in the queue's retype slot. Each `SYS_THREAD_BIND_NOTIFICATION`,
`SYS_ASPACE_BIND_NOTIFICATION` or `SYS_CAP_BIND_SOLE_REFERENCE` onto the queue holds one node
while its binding lives; a queue that receives no observer posts takes `observers = 0`. The ring
and the pool are as large as the caller asks, so the call zeroes the ring and builds the pool in
batches of 64 KiB of stores, the retype free clear's, and takes the interrupts pending on its CPU
between them (`interrupt_window`), before the queue is reachable.

**Return:** `rax`/`a0`: new capability descriptor (Post + Recv rights) on success;
`SyscallError` on failure.

**Capability requirement:** `memory_cap` must have Retype rights.

**Errors:** `InvalidArgument` (`capacity`, the full register, is 0 or exceeds
`EVENT_QUEUE_MAX_CAPACITY`, or `observers` exceeds it), `InvalidCapability`,
`InsufficientRights` (source Memory cap lacks Retype), `OutOfMemory` (Memory cap region
or slot-page pool exhausted), `QuotaExceeded` (caller's CSpace directory structurally full,
or the Memory object's reference count is at its 2^30 ceiling).

---

### `SYS_CAP_CREATE_THREAD` (10)

Retype a Memory capability into a new thread bound to an existing address space and
CSpace.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `memory_cap` | Memory capability (Retype rights); supplies the thread's kernel stack, its guard page, TCB, FPU save area, and with shadow stacks on its shadow-stack page: `SystemInfoType::ThreadRetypeBytes` bytes |
| 1 | `aspace_cap` | Address space capability (Map rights) the thread executes in |
| 2 | `cspace_cap` | CSpace capability (Insert rights) the thread is bound to |
| 3 | `sched_cap` | `SchedControl` capability governing the creation priority, or 0 |
| 4 | `priority` | Initial priority, or 0 |

**Return:** `rax`/`a0`: new thread capability (Control + Observe + Upcall rights) on success;
`SyscallError` on failure.

The thread is created in the `Created` state; it does not begin execution until
`SYS_THREAD_START` is called. The entry point, stack pointer, argument register, and
TLS base are not set here — they are supplied by `SYS_THREAD_CONFIGURE` before start.
The creation priority is stated at creation: with `sched_cap` = 0, `priority` must
also be 0 and the thread is created at the floor (`PRIORITY_MIN`) — floor-only
creation needs no scheduling authority. With a `SchedControl` cap, `priority` = 0
selects the cap's band floor (`min`), and a nonzero `priority` must lie within the
cap's `[min, max]` band. Later changes go through `SYS_THREAD_SET_PRIORITY`.

**Capability requirements:** `memory_cap` (Retype), `aspace_cap` (Map), `cspace_cap`
(Insert), and — only to create above the floor — `sched_cap` (presence, band covering
`priority`). Map is intentionally reused for `aspace_cap`: a process that can modify an
address space's mappings is inherently trusted to create threads that execute within it.

**Errors:** `InvalidCapability`, `InsufficientRights` (a source cap lacks Retype/Map/Insert
respectively, or `priority` is outside `sched_cap`'s band), `InvalidArgument` (nonzero
`priority` without a `SchedControl` cap, or `priority` > `PRIORITY_MAX`), `OutOfMemory`
(Memory cap region or slot-page pool exhausted, or the kernel's guard-table reserve, which its
sizing makes unreachable; [memory-internals.md](memory-internals.md) § Kernel Stack Guards),
`QuotaExceeded` (caller's CSpace
directory structurally full, or the Memory object's reference count is at its 2^30 ceiling).

---

### `SYS_CAP_CREATE_ASPACE` (11)

Retype a Memory capability into a new, empty address space (create-mode), or donate
carved pages to an existing address space's page-table growth pool (augment-mode). The
kernel's higher-half mapping is shared into a newly created address space automatically.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `memory_cap` | Memory capability (Retype rights) the address space slab is carved from |
| 1 | `augment_cap` | `0` for create-mode; otherwise an AddressSpace cap (Map rights) whose PT growth pool receives the carved pages |
| 2 | `init_pages` | Pages to carve (create-mode requires `>= 2`: wrapper + root PT, remainder seed the PT growth pool) |

**Return:** `rax`/`a0`: create-mode — new address space capability (Map + Control + Hold
rights, plus Read when `memory_cap` carries the Memory `Phys` right); augment-mode — `0`.
`SyscallError` on failure.

Read gates only `SYS_ASPACE_QUERY`, which returns physical addresses, so it is minted only
from a source that already lets its holder read its frames' physical base
(`CAP_INFO_MEMORY_PHYS_BASE`): an address space a process creates from memory without the
`Phys` right cannot translate the pages it maps into it
([cross-boundary-disclosure.md](cross-boundary-disclosure.md) § Physical-address surfaces).

Augment-mode donations are unbounded in count. Once the target's inline donation
records are full, the kernel keeps its bookkeeping in the donations themselves: once per
record page (see [capability-internals.md](capability-internals.md) § Page Pools)
a donation's first page becomes that bookkeeping and only `init_pages − 1` pages reach
the pool, so a one-page donation can leave the budget unchanged. Read the budget back via
`SYS_CAP_INFO` rather than assuming `init_pages` were added.

`Control` lets the creator register terminal-end death observers via
`SYS_ASPACE_BIND_NOTIFICATION`, and `Hold` lets it hold and release the space's threads
(`SYS_ASPACE_HOLD`, `SYS_ASPACE_RELEASE`). Copies handed to other components drop `Hold`,
and `Control` where they only map, through the copy or derive rights mask (see
[capability-model.md](../../../docs/capability-model.md) § Address Space).

**Capability requirements:** `memory_cap` (Retype); in augment-mode, `augment_cap` (Map).

**Errors:** `InvalidArgument` (`init_pages` 0, overflow, or create-mode `init_pages < 2`),
`InvalidCapability`, `InsufficientRights` (source Memory cap lacks Retype, or augment
target lacks Map), `OutOfMemory` (Memory cap region or slot-page pool exhausted),
`QuotaExceeded` (caller's CSpace directory structurally full, or the Memory object's reference
count is at its 2^30 ceiling).

---

### `SYS_CAP_CREATE_CSPACE` (12)

Retype a Memory capability into a new, empty CSpace (create-mode), or donate carved
pages to an existing CSpace's slot-page pool (augment-mode).

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `memory_cap` | Memory capability (Retype rights) the CSpace slab is carved from |
| 1 | `augment_cap` | `0` for create-mode; otherwise a CSpace cap (Insert rights) whose slot-page pool receives the carved pages |
| 2 | `init_pages` | Pages to carve (create-mode: page 0 is the wrapper and pages `1..init_pages` seed the slot-page pool; augment-mode: every page goes to the target's pool, less a record page where one is opened) |
| 3 | — | Reserved (formerly `max_slots`); MUST be `0` in both modes, else `InvalidArgument` |

**Return:** `rax`/`a0`: create-mode — new CSpace capability (Insert + Delete + Derive
rights); augment-mode — `0`. `SyscallError` on failure.

Augment-mode donations are unbounded in count, with the same bookkeeping as
`SYS_CAP_CREATE_ASPACE`: once per record page a donation's first page is kept by
the kernel and only `init_pages − 1` pages reach the pool (see
[capability-internals.md](capability-internals.md) § Donation Records).

**Capability requirements:** `memory_cap` (Retype); in augment-mode, `augment_cap` (Insert).

**Errors:** `InvalidArgument` (`init_pages` 0 or overflow, or arg 3 non-zero),
`InvalidCapability`, `InsufficientRights` (source Memory cap lacks Retype, or augment
target lacks Insert), `OutOfMemory` (Memory cap region or slot-page pool exhausted, or,
in create-mode, every id of the kernel's `CSpace` registry live, which the registry's
one id per DRAM page puts past the memory that pays for the `CSpace`s; see
[capability-internals.md](capability-internals.md) § CSpace Registry),
`QuotaExceeded` (caller's CSpace directory structurally full, or the Memory object's reference
count is at its 2^30 ceiling).

---

### `SYS_CAP_CREATE_WAIT_SET` (13)

Retype a Memory capability into a new wait set of a fixed member capacity.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `memory_cap` | Memory capability (Retype rights) the wait set is carved from |
| 1 | `capacity` | Member capacity (1–`WAIT_SET_MAX_MEMBERS`, 1024) |

The retype debit is `wait_set_retype_bytes(capacity)`: the member slots and the ready ring live
inline in the set's retype slot. `SYS_WAIT_SET_ADD` past `capacity` members is refused.

**Return:** `rax`/`a0`: new wait set capability (Modify + Wait rights) on success;
`SyscallError` on failure.

**Capability requirement:** `memory_cap` must have Retype rights.

**Errors:** `InvalidArgument` (`capacity`, the full register, is 0 or exceeds
`WAIT_SET_MAX_MEMBERS`), `InvalidCapability`, `InsufficientRights` (source Memory cap lacks
Retype), `OutOfMemory` (Memory cap region or slot-page pool exhausted), `QuotaExceeded`
(caller's CSpace directory structurally full, or the Memory object's reference count is at
its 2^30 ceiling).

---

### `SYS_CAP_DERIVE` (14)

Derive a new capability from an existing one, with equal or fewer rights.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `source_cap` | Source capability descriptor |
| 1 | `rights_mask` | Rights bitmask for the derived capability |

**Return:** `rax`/`a0`: new capability descriptor on success; `SyscallError` on failure.

The derived capability references the same kernel object, except that a derived `Mmio`,
`IoPort`, or `Interrupt` capability references a fresh object over the same range, so the
mappings, port bindings, and interrupt binding made through it are withdrawn when it goes (see
[capability-model.md](../../../docs/capability-model.md) § Interrupt, § Mmio, and § IoPort
(x86-64 only)); a fresh `Interrupt` object starts unbound. The
effective rights are `rights_mask & source_rights` — bits requested beyond what the source holds
are silently masked off rather than rejected, so derivation can only attenuate. The derivation is
recorded in the global derivation tree for revocation tracking.

The source is revalidated under the derivation lock before the new slot is
linked beneath it (see [capability-internals.md](capability-internals.md)
§ Global Derivation Lock): a source a concurrent delete, move, or revoke freed
meanwhile fails with `InvalidCapability`, and one with a `SYS_CAP_REVOKE`,
`SYS_CAP_MOVE`, IPC capability transfer, or range split in flight with `InvalidState`, rather than
leaving the new capability an unlinked derivation root.

**Errors:** `InvalidCapability` (source invalid, null, or freed meanwhile),
`InvalidState` (a `SYS_CAP_REVOKE`, a `SYS_CAP_MOVE`, an IPC capability transfer, or a range split
is in flight on the source), `OutOfMemory` (slot-page pool exhausted, or, for an `Mmio`, `IoPort`,
or `Interrupt` source, the caller's `CSpace` pool cannot back the fresh object; see
[capability-internals.md](capability-internals.md) § Body Arena), `QuotaExceeded` (caller's CSpace
directory structurally full; for an `Mmio`, `IoPort`, or `Interrupt` source, its range already has
`RANGE_COPY_LIMIT` (2^31 - 1) live copies; for any other source, the object's reference count is at
its 2^30 ceiling).

If the source capability has a non-zero badge, the derived capability inherits it.

---

### `SYS_CAP_DERIVE_BADGE` (48)

Derive a new capability with an attached badge value.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `source_cap` | Source capability descriptor |
| 1 | `rights_mask` | Rights bitmask for the derived capability (ANDed with the source's rights, as for `SYS_CAP_DERIVE`) |
| 2 | `badge` | Badge value to attach (must be non-zero) |

**Return:** `rax`/`a0`: new capability descriptor on success; `SyscallError` on failure.

The badge is an immutable `u64` value stored in the capability slot. When the
badged capability is used for IPC (via `SYS_IPC_CALL`), the kernel delivers
the badge to the receiver as the third return value of `SYS_IPC_RECV`.

Badges are generic — any capability type can carry a badge, not just endpoints.
For non-endpoint types, the badge is stored but not delivered via any kernel
mechanism; userspace can use it for bookkeeping (see
[capability-model.md](../../../docs/capability-model.md) § Badges).

The source capability must have `badge == 0`. Re-badging (setting a new badge
on an already-badged cap) returns `InvalidArgument`. Derivation via
`SYS_CAP_DERIVE` inherits the source's badge (see
[capability-model.md](../../../docs/capability-model.md) § Badges). Source revalidation
under the derivation lock, and the fresh object of an `Mmio`, `IoPort`, or `Interrupt`
derivation: as for `SYS_CAP_DERIVE`.

**Errors:** `InvalidArgument` (badge is zero or source already badged),
`InvalidCapability` (source invalid, null, or freed meanwhile), `InvalidState` (a
`SYS_CAP_REVOKE`, a `SYS_CAP_MOVE`, an IPC capability transfer, or a range split is in flight on the
source), `OutOfMemory` and `QuotaExceeded` (as for `SYS_CAP_DERIVE`).

---

### `SYS_ENDPOINT_BADGE` (69)

Read the badge of an Endpoint capability the caller holds, to a caller that proves, with a
capability carrying Receive on the same endpoint, that it serves that endpoint (see
[capability-model.md](../../../docs/capability-model.md) § Badges).

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `recv_cap` | Endpoint capability (Receive rights), the proof |
| 1 | `cap` | Endpoint capability (any rights) whose badge is read |

**Return:** `rax`/`a0`: `0` on success, or a `SyscallError`; on success `rdx`/`a1` carries the
badge of `cap` (`0` for an un-badged cap).

The call succeeds only when both capabilities name the same Endpoint object. A server mints the
badges on its endpoint, or gives an un-badged source only to minters it trusts, so the badge of a
capability on its own endpoint names to it what the same badge names on its receive path: a client
can hand a server a capability, and the server reads which of its badges the capability carries.
The same-object test keeps the read to the endpoint's server: a badge read from a capability on
another endpoint would prove nothing, since any holder of an un-badged source mints any badge. The
call creates no capability, changes neither slot, and returns no kernel address (see
[cross-boundary-disclosure.md](cross-boundary-disclosure.md)).

**Capability requirement:** `recv_cap` MUST have Receive rights; `cap` needs none.

**Errors:** `InvalidCapability` (either handle null, stale, empty, or not an Endpoint
capability), `InsufficientRights` (`recv_cap` lacks Receive), `InvalidArgument` (the two
capabilities name different endpoints).

---

### `SYS_ENDPOINT_IDENTIFY` (73)

Answer whether a capability the caller holds names the endpoint of an Endpoint capability carrying
Identify, and nothing else (see [capability-model.md](../../../docs/capability-model.md) § IPC
Endpoint).

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `key` | Endpoint capability (Identify rights) |
| 1 | `cap` | Capability of any type, the one asked about |

**Return:** `rax`/`a0`: `1` when `cap` names the Endpoint object `key` names, `0` otherwise, or
a `SyscallError`.

A capability on another endpoint and a capability of another type both answer `0`, so the call
tells its caller only whether `cap` reaches the endpoint of `key`. Only the creator's capability
carries Identify at creation, and a copy or derive keeps it only where its mask does, so a holder
recognizes an endpoint only where the endpoint's owner handed the right on: an owner that withholds
it leaves every capability on its endpoint opaque. The call creates no capability, changes neither
slot, and returns no badge, rights word, or kernel address (see
[cross-boundary-disclosure.md](cross-boundary-disclosure.md)).

**Capability requirement:** `key` MUST have Identify rights; `cap` needs none.

**Errors:** `InvalidCapability` (`key` null, stale, empty, or not an Endpoint capability; `cap`
null, stale, or empty), `InsufficientRights` (`key` lacks Identify).

---

### `SYS_CAP_BIND_SOLE_REFERENCE` (74)

Bind an observer to the object a capability names. The kernel posts the two-word entry
`(0, correlator)` to the bound event queue once: the first time it finds the object at exactly
one reference after the bind, or at the object's death.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `cap` | Capability of any type, naming the observed object |
| 1 | `eventq_cap` | Event queue capability (Post rights) the post goes to |
| 2 | `correlator` | Caller-chosen `u64` routing tag, delivered unchanged as the tag word |

**Return:** `rax`/`a0`: 0 on success; `SyscallError` on failure.

**What counts:** a reference is what `CAP_INFO_SOLE_REFERENCE` counts (§ `SYS_CAP_INFO` (36)):
every slot naming the object in every `CSpace`, and every kernel-internal reference to it. The
binding binds the object, not the slot, and takes no reference on it. The call's own pin on the
object counts until it returns: when the slot `cap` names is the only other reference, the pin's
release is the fall to one, and a drain posts it as for any other release.

**When it posts:** a release that leaves one reference marks the object for the kernel's drain,
which runs at the next return to user mode of the CPU that made the release, or of any CPU after
its next timer tick, each when its `SOLE_REF` return-work bit is set, and in the idle loop, after
the deferred reclaim; the post is made when a
drain finds the object still at one reference. That drain may run on another CPU, so the post can
reach the queue just after the call that made the release returns: a binder waits for it on the
queue (`SYS_EVENT_RECV` with a timeout or none), and does not poll once. A drain posts at most
`POST_BUDGET` (64) bindings; the rest wait for the next drain: the next return to user mode of
the CPU that left them, or of any CPU after its next timer tick, or an idle CPU before it halts.
The next pass comes within a timer tick while any CPU runs user code or idles, and at the first
such return or idle pass when every CPU is in the kernel across a tick; each posts at most
`POST_BUDGET` more. A count that falls to one and
rises again before the drain looks is found at its next fall to one or at the object's death, which
posts every binding the object still has. The binding posts once and then ends. No post is made
while a copy of the capability is in an IPC transfer: a queued message holds a slot handle, not a
reference, and the move at rendezvous takes the destination's reference before it frees the source
([capability-internals.md](capability-internals.md#sole-reference-observers) § Sole-Reference
Observers). A post says the object held one reference at some instant; the remaining reference may
be the binder's slot or any other holder's, so a binder makes `correlator` name its slot and a
generation, and drops a post for a slot it has since reused.

**Lifetime and nodes:** each binding holds one observer node of `eventq_cap`'s pool
(§ `SYS_CAP_CREATE_EVENT_Q` (9), argument 2) and a reference on the event queue object until it
posts, so deleting every capability to the queue leaves it live for the post, and the queue is
freed after it. Several bindings on one object each post once.

**Capability requirements:** `eventq_cap` (Post); `cap` needs none.

**Errors:** `InvalidCapability` (`cap` null, stale, or empty; `eventq_cap` null, stale, empty,
or not an event queue capability), `InsufficientRights` (`eventq_cap` lacks Post), `OutOfMemory`
(the event queue has no free observer node), `QuotaExceeded` (the event queue's reference count
is at its 2^30 ceiling).

---

### `SYS_CAP_REVOKE` (15)

Revoke all capabilities derived from a capability, across all processes.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `cap` | Capability whose descendants to revoke |

**Return:** `rax`/`a0`: 0 on success; `SyscallError` on failure.

Every descendant in the derivation tree is invalidated; the target capability itself
is preserved. Mappings established through a revoked Mmio descendant are unmapped,
with TLB shootdown, and IoPort bindings made through a revoked IoPort descendant
withdrawn, before the call returns; while a concurrent syscall holds the descendant's
object (any syscall naming it, which pins it), all of that object's mappings and
bindings are withdrawn when that syscall releases it instead; mappings established
through a revoked Memory descendant are not withdrawn; a server verifies their withdrawal
with `SYS_CAP_INFO`'s `CAP_INFO_MEMORY_MAPPINGS` (see
[capability-model.md](../../../docs/capability-model.md) § Memory).
Underlying kernel objects are not freed unless a revoked capability was the last
reference (see [capability-model.md](../../../docs/capability-model.md) § Revocation);
such a teardown can fail to complete as `SYS_CAP_DELETE` describes for a thread left
on a halted CPU. While the revoke is in flight, `SYS_CAP_DELETE`, `SYS_CAP_MOVE`,
`SYS_CAP_COPY`, `SYS_CAP_DERIVE`, `SYS_CAP_DERIVE_BADGE`, `SYS_MEMORY_SPLIT`,
`SYS_MEMORY_MERGE`, the range splits, `SYS_MMIO_MERGE`, `SYS_IRQ_MSG_ALLOC` naming it as its
authority, and a further `SYS_CAP_REVOKE` on the target slot (and IPC transfer of it) are refused
with `InvalidState`. A `SYS_CAP_MOVE` or IPC transfer in flight pins its source and destination
slots the same way, and a range split in flight its two children (see
[capability-internals.md](capability-internals.md) § Revocation Algorithm).

**Errors:** `InvalidCapability`; `InvalidState` (another revoke, a move, an IPC
capability transfer, or a range split is already in flight on this slot, or a corrupted derivation
link was found — the revoke is incomplete and the dangling chain was cut); `Interrupted` (liveness
backstop, after `MAX_REVOKE_BATCHES` batches: the subtree was larger than they cover, or concurrent
derivation kept extending it — everything revoked so far stays revoked; retry to continue).

---

### `SYS_CAP_DELETE` (31)

Delete a single capability from the caller's CSpace. Does not affect derived capabilities.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `cap` | Capability descriptor to delete |

**Return:** `rax`/`a0`: 0 on success; `SyscallError` on failure.

If this is the last reference to the underlying object, the object is freed. Every `Mmio` and
`IoPort` capability references an object of its own, so deleting one frees it, which unmaps the
mappings and withdraws the port bindings made through it (see § `SYS_MMIO_MAP` and §
`SYS_IOPORT_BIND`). Freeing a `CSpace` or an `AddressSpace` first stops every thread bound to it
(each becomes `Exited` with retained exit reason `EXIT_KILLED`; its Thread object is freed when its
own last capability goes), so a process's threads never outlive either object (see
[scheduling-internals.md](scheduling-internals.md) § Thread Registry). **The stop includes the
caller**: a thread deleting the last capability to its own `CSpace` or `AddressSpace` — directly, or
because the deleted object's teardown cascades into it — is stopped by that delete and the call does
not return; the object is reclaimed once the thread is off its CPU. When another thread's syscall
holds a pin on the object at the delete (see below), the delete is not the last release: it returns
0, and the stop and the free happen when that syscall drops its pin, through the deferred reclaim of
the dropping thread's CPU. An `AddressSpace` an Mmio capability's object has recorded a mapping into
(§ `SYS_MMIO_MAP`) is likewise not released by the delete of its last capability: the delete returns
0, and the stop and the free happen when that Mmio object is freed and its record releases the
space. A teardown of a Thread left `current` on a CPU that `fatal` halted never completes (see
[thread-lifecycle-and-sleep.md](thread-lifecycle-and-sleep.md#dealloc_objectthread-drain-protocol) §
`dealloc_object(Thread)` Drain Protocol, invariant 3), nor does one of a `CSpace` or `AddressSpace`
with such a thread bound (see [scheduling-internals.md](scheduling-internals.md) § Thread Registry):
the call does not return, or, when the deleter is itself stopped and the teardown is deferred, the
deferred drain on its CPU never completes. An object another thread's syscall is still using is not
freed under it: the syscall holds a pin on it until it drops it (see
[capability-internals.md](capability-internals.md#storage-hybrid-radix-directory) § Storage: Hybrid
Radix Directory), and a stopped thread's teardown reaches the IPC source it was parked on only
through a binding that proves the source live (see
[thread-lifecycle-and-sleep.md](thread-lifecycle-and-sleep.md#dealloc_objectthread-drain-protocol) §
`dealloc_object(Thread)` Drain Protocol, step 11); a waker that claimed the thread holds the source
live until its wake completes (device IRQ delivery through the reference its binding holds on the
Notification, fault delivery through its pin on the endpoint, the death post through the observer
binding's reference; see
[capability-internals.md](capability-internals.md#kernel-object-reference-counting) § Kernel Object
Reference Counting). The caller's own `Thread` object is treated differently, as below.

Refused for two cases, both returning `InvalidState` with the capability left in
place: a thread may not delete any capability to its **own running**
`Thread` object, last reference or not (always an aliased/stale-cap bug — deleting
the last one would tear the calling thread down mid-syscall; the object is reclaimed
normally when a different thread later releases it), and a slot with a
`SYS_CAP_REVOKE`, `SYS_CAP_MOVE`, IPC capability transfer, or range split
in flight may not be deleted until that operation completes.

Capabilities derived from the deleted slot are re-linked under its own derivation parent, so
they stay revocable from above (see
[capability-internals.md](capability-internals.md) § Revocation Algorithm). That re-linking runs
in batches with the derivation lock released between them (a slot can have arbitrarily many
children); between batches the slot stays live with its remaining children still under it. A
`SYS_CAP_REVOKE` that starts on the slot between batches stops the delete with `InvalidState`
(children already moved stay under the parent — still inside every ancestor's subtree); a
concurrent delete or move of the same slot that frees it first makes this call return 0 (the
generation no longer matches; nothing is released). A concurrent deriver extending the child
list faster than one batch per hold returns `Interrupted`; a retry continues from the remaining
children.

**Errors:** `InvalidCapability`; `InvalidState` (per above); `Interrupted`
(concurrent re-derivation backstop).

---

### `SYS_CAP_INFO` (36)

Read a single scalar field of a capability (or a system-wide diagnostic counter),
selected by a field code. Read-only inquiry.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `cap` | Capability handle to inspect |
| 1 | `field` | Field selector (`CAP_INFO_*` constant) |
| 2 | `first_page` / `credential` / `view` | `CAP_INFO_MEMORY_MAPPINGS`: first page of the window, from the region's base. `CAP_INFO_MEMORY_PHYS_BASE`: a Memory cap of the caller's carrying the `Phys` right, presented for a `cap` that lacks it, or `0` for none. `CAP_INFO_THREAD_PLACEMENT`: the view (`THREAD_PLACEMENT_*`) |
| 3 | `pages` | `CAP_INFO_MEMORY_MAPPINGS` only: window length in pages (1–`CAP_INFO_MEMORY_MAPPINGS_MAX_PAGES`) |

**Return:** `rax`/`a0`: the requested field value on success; `SyscallError` on failure.
Some fields pack two values into the word — e.g. `TAG_RIGHTS` returns `(tag << 32) |
rights`, and `THREAD_STATE` returns `(state << 32) | (exit_reason & 0xFFFFFFFF)`.

`CAP_INFO_MEMORY_MAPPINGS` (12) returns, for a Memory cap, the number of user page-table
leaves in every address space that name a frame of the queried window of its region, summed over
the window's frames (the frame map table's counts; see
[memory-internals.md § Frame Map Table](memory-internals.md#frame-map-table)). A frame's
count falls only once every CPU has dropped the leaf, so a value equal to the mappings the
caller itself holds means no other address space can reach the region; the value is a
snapshot, which stays current only while no one else holds a capability that can map the
region. The kernel answers only through a Memory cap the caller holds, and counts only the
window arguments 2 and 3 name, at most `CAP_INFO_MEMORY_MAPPINGS_MAX_PAGES` (512) pages, so the
walk stays bounded; a larger region is read window by window.

`CAP_INFO_MEMORY_NODE` (21) returns, for a Memory cap, the NUMA node every byte of its region
lies in, or `MEMORY_NODE_NONE` (`0xFFFF_FFFF`) when no one node holds it: a region across a node
boundary, or one outside every range the firmware gives a node, as a firmware table or a boot
module can be. Every region is in node 0 on a machine with no topology. The kernel answers from the
region's physical span, so a split, a merge or a retype's child reports the node of the memory it
names; the RAM caps init receives never span two nodes ([initialization.md](initialization.md) §
Phase 7). Holding the slot suffices: the node is a placement fact of a few bits, not the address
([cross-boundary-disclosure.md](cross-boundary-disclosure.md)). A non-Memory cap answers
`InvalidArgument`.

`CAP_INFO_MEMORY_PHYS_BASE` (8) returns, for a Memory cap, the physical address of its region's
first byte, and answers only a holder of the Memory `Phys` right
([capability-model.md](../../../docs/capability-model.md#memory) § Memory): the queried cap carries
it, or argument 2 names a Memory cap in the caller's `CSpace` that does, the credential, pinned for
the check alone. A holder of any `Phys` cap therefore reads the base of every Memory cap it holds,
those other processes send it included; memmgr grants `Phys` only to devmgr and the IOMMU drivers,
which need the physical addresses of the frames they map for devices
([cross-boundary-disclosure.md](cross-boundary-disclosure.md) § Physical-address surfaces).
A queried cap without the right and no credential (`0`), or a credential without it, is refused
`InsufficientRights`; a credential that is not a live Memory cap, `InvalidCapability`.

`CAP_INFO_SOLE_REFERENCE` (13) returns, for a capability of any type, `1` when the queried slot is
the only reference to the object it names and `0` otherwise. It reads the object's reference count,
which holds every capability slot naming the object in every `CSpace` and every kernel-internal
reference to it (a retype lease, a page-pool donation, a fault-handler or death-observer binding,
a syscall in flight; see [capability-internals.md § Kernel Object Reference
Counting](capability-internals.md#kernel-object-reference-counting)), and answers `1` when the count
is the queried slot's reference plus the inquiry's own pin. The count is read under the caller's
`CSpace` lock with the slot re-checked, so a delete or revoke of the queried slot racing the inquiry
answers `InvalidCapability`, never a false `1`. The derivations of a Memory capability name one
object, so a Memory cap is sole only when no derivation of it, no object retyped from it, and no
donation of it remains; a split child or a range-capability copy is an object of its own. Once `1`,
the answer stays `1` until the caller itself takes a further reference through the slot (a
derivation, copy, retype, donation, binding, or a syscall of its own in flight), since no other
process holds a capability through which to add one. A wait-set membership is no reference: a
source added to a set reads as before, and the set does not keep it allocated. A user mapping is not
a reference (`CAP_INFO_MEMORY_MAPPINGS` counts those). memmgr reads it before it returns a reclaimed
frame to its pool
([memory-pool.md § Reclamation](../../../services/memmgr/docs/memory-pool.md#reclamation)).

`CAP_INFO_ASPACE_END` (14) returns, for an AddressSpace cap, `0` while the address space has not
ended, and otherwise `ASPACE_ENDED` (bit 32) ORed with the retained reason of its first terminal
end: a terminal fault of any of its threads (`EXIT_FAULT_BASE` plus the fault vector or cause, or
`EXIT_RUN_LIMIT` for a run-limit fault) or a `SYS_ASPACE_EXIT` (the encoded code, `0` for a clean
exit, which the flag tells from no end).
Later ends do not overwrite it; `syscall_abi::aspace_end_reason` decodes the answer. It is the
reason a `SYS_ASPACE_BIND_NOTIFICATION` observer of the space receives, read under the same lock
that serialises the end's record and the bind, so a holder that missed the post reads the outcome
back here. The kernel records the end before it commits the ending thread's `Exited` state, and
posts it to the observers after, so a holder that has read a thread of the space `Exited` by a
terminal fault or a `SYS_ASPACE_EXIT` (`CAP_INFO_THREAD_STATE`) reads the space ended here.

`CAP_INFO_IRQ_MSG_ADDRESS` (15) and `CAP_INFO_IRQ_MSG_DATA` (16) return, for an Interrupt cap
naming a message-signaled target (§ `SYS_IRQ_MSG_ALLOC`), the message a device writes to raise it:
the physical address and the 32-bit data word devmgr programs into the device's MSI capability or
MSI-X table entry before it delivers the driver a copy of the cap, which the driver only binds
([docs/device-management.md](../../../docs/device-management.md#message-signaled-interrupts)
§ Message-Signaled Interrupts). On x86-64, with interrupt remapping off (§ `SYS_IRQ_REMAP`), the
address is the target CPU's compatibility-format local APIC address (`0xFEE0_0000 | apic_id << 12`,
physical destination, no redirection hint) and the data its vector (fixed delivery,
edge-triggered); with it on, the address is in the remappable format, naming the handle of the
target's remapping entry (`CAP_INFO_IRQ_REMAP_ENTRY`: `0xFEE` in bits 31:20, handle bits 14:0 in
bits 19:5, the format bit 4, the subhandle-valid bit 3 and handle bit 15 in bit 2), and the data is
the subhandle, 0; on RISC-V the address is the target hart's
supervisor-level IMSIC interrupt file and the data the interrupt identity, written to the file's
`seteipnum_le` register. The address is an interrupt controller's, never RAM
([cross-boundary-disclosure.md](cross-boundary-disclosure.md)), so holding the cap answers it. An
Interrupt cap naming a wired line, or a range, answers `InvalidArgument`.

`CAP_INFO_IRQ_REMAP_ENTRY` (17) returns, for a single-id Interrupt cap naming a routed line
(§ `SYS_IRQ_ROUTE`) or a message-signaled target, the interrupt remapping entry the source needs
while the kernel's remappable formats are on (§ `SYS_IRQ_REMAP`): the entry's handle in bits 15:0,
the vector the entry must deliver in bits 23:16, and the destination CPU's APIC id in bits 55:24
(`remap_entry_unpack` in `abi/syscall`), bits 63:56 zero, so the word is non-negative whatever
the APIC id and no wrapper reads it as an error. The handle is the vector's place among every
CPU's device vectors laid end to end, `cpu * 217 + (vector - 33)`, so the entry stays the
source's from its route or mint until its release. devmgr reads it and has the IOMMU driver write
the entry before a device can raise the source
([docs/device-management.md](../../../docs/device-management.md#iommu-discovery-and-programming)
§ IOMMU Discovery and Programming). It answers `InvalidState` with remapping off or for a line not
routed.
`CAP_INFO_IRQ_REMAP_HANDLES` (18) returns, for any Interrupt cap, how many handles the boot's CPUs
can use, every handle below it: `min(cpu_count, 302) * 217`, 302 being the CPUs whose 217 device
vectors each fit the 16-bit handle. A remapping table needs that many entries. Both answer
`NotSupported` on RISC-V, whose IMSIC files the IOMMU confines without remapping.

`CAP_INFO_THREAD_UPCALL` (19) returns, for a Thread cap, the thread's upcall state as flags, read
in one hold of its scheduling lock: `THREAD_UPCALL_PENDING` (1) while an upcall is posted and not
yet delivered, `THREAD_UPCALL_MASKED` (2) while the thread masks upcalls
(`SYS_THREAD_SET_UPCALL_MASK`), and `THREAD_UPCALL_IN_CALL` (4) while it is `Blocked` in a
`SYS_IPC_CALL`, queued on the endpoint or awaiting the reply. An upcall waits out a call
([fault-handling.md](../../../docs/fault-handling.md#asynchronous-upcalls) § Asynchronous Upcalls,
Blocking syscalls), so a thread read with `IN_CALL` and `PENDING` and not `MASKED` runs no user
instruction before its upcall is delivered at the call's return; a debugger counts it stopped. The
flags are a snapshot: the next post, unmask, delivery or return can change them.

`CAP_INFO_THREAD_PLACEMENT` (20) returns, for a Thread cap, the view of the thread's placement that
argument 2 names: `THREAD_PLACEMENT_CPU` (0), the CPU the thread was last linked on a run queue of
or dispatched on, the one a wake of it next prefers, read under its scheduling lock; or one of its
placement counters ([scheduler.md](scheduler.md#placement-counters) § Placement Counters):
`THREAD_PLACEMENT_REMOTE_WAKES` (1), `THREAD_PLACEMENT_IDLE_WAKES` (2),
`THREAD_PLACEMENT_WAKE_MOVES` (3), `THREAD_PLACEMENT_PULLS` (4), `THREAD_PLACEMENT_SYNC_WAKES` (5),
`THREAD_PLACEMENT_SYNC_LOCAL` (6) and `THREAD_PLACEMENT_FRONT_STEALS` (7). A counter is a
free-running 32-bit count that wraps, read without a lock, a snapshot, so a reader takes the
wrapping difference of two reads. They are diagnostics: ktest's round-trip benchmarks and ubench's
`pipeline` read them to report where their two threads ran, and `sync_ipc_placement` reads the
synchronous wake rule's two to judge each wake the rule decided, and `load_balance_handoff_steal`
the pull counters ([core/ktest/README.md](../../ktest/README.md),
[services/ubench/README.md](../../../services/ubench/README.md)). An unknown view answers
`InvalidArgument`.

**Capability requirement:** None for every selector but `CAP_INFO_MEMORY_PHYS_BASE`, which
needs the Memory `Phys` right on the queried cap or the credential; `cap_info` otherwise reads
the slot without a rights check.

**Errors:** `InvalidCapability` (null/stale handle, empty slot, a referenced target object is gone,
or a `CAP_INFO_MEMORY_PHYS_BASE` credential that is not a live Memory cap), `InsufficientRights`
(`CAP_INFO_MEMORY_PHYS_BASE` with neither the queried cap nor the credential carrying `Phys`),
`InvalidArgument` (field requires a different capability type, the selector is unknown, a
`CAP_INFO_MEMORY_MAPPINGS` window is empty, longer than `CAP_INFO_MEMORY_MAPPINGS_MAX_PAGES` pages,
or runs past the region, or a `CAP_INFO_IRQ_MSG_ADDRESS` or `CAP_INFO_IRQ_MSG_DATA` cap names no
message-signaled target, a `CAP_INFO_IRQ_REMAP_ENTRY` cap is a range, or a
`CAP_INFO_THREAD_PLACEMENT` view is unknown), `InvalidState` (`CAP_INFO_IRQ_REMAP_ENTRY` with
remapping off or on a line not routed), `NotSupported` (either `CAP_INFO_IRQ_REMAP_*` selector on
RISC-V).

---

## Memory Syscalls

The user range a mapping syscall accepts, and in which every user buffer a syscall copies must lie,
is `[USER_VA_FLOOR, user_va_top)`: `USER_VA_FLOOR` (64 KiB, `abi/syscall`) keeps the lowest pages
of every address space unmapped (see
[docs/memory-model.md § Userspace Layout](../../../docs/memory-model.md#userspace-layout)), and
`user_va_top` is the top of the user half (`SystemInfoType::UserVaTop`).

### `SYS_MEM_MAP` (16)

Map pages from a physical memory capability into an address space.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `memory_cap` | Memory capability (Map rights) |
| 1 | `aspace_cap` | Address space capability (Map rights) |
| 2 | `virt` | Virtual address to map at (page-aligned, user range) |
| 3 | `offset_pages` | Page offset into the frame |
| 4 | `page_count` | Number of pages to map (nonzero) |
| 5 | `prot_bits` | Protection bits: bit 0 = READ, bit 1 = WRITE, bit 2 = EXECUTE; if none of them is set, derived from memory cap rights. Bit 8 = `MAP_SHARED_TEXT`, the shared-text mark. Any other bit is refused |

**Return:** `rax`/`a0`: 0 on success; `SyscallError` on failure. The call maps its span in 2 MiB
pieces and is continued between two of them (§ Continued Syscalls).

If `prot_bits` sets a permission bit, the requested permissions must be a subset of the memory
cap's rights. W^X is enforced: WRITE and EXECUTE may not both be set. Bit 0 (READ)
carries no permission of its own; it makes an otherwise-empty read-only request
explicit, so that path is taken instead of deriving from the cap's rights.

If `prot_bits` sets no permission bit, permissions are derived from the memory cap's rights
directly. This fails with `WxViolation` if the memory cap has both WRITE and EXECUTE rights.

`MAP_SHARED_TEXT` marks every frame the call maps as shared text: a `SYS_THREAD_WRITE_MEM` text
write to a read-only page whose frame carries the mark is refused, however many mappings the frame
has, and the mark lasts until the frame's last mapping is removed, whatever flags its other
mappings were made with. A mapper passes it for a frame other processes may map later, such as a
page of a shared image, which a process's own thread capability must not patch while it alone maps
it. The flag only restricts, so any mapper may pass it; it is not a permission, and it does not
make the derivation above take `prot_bits` as explicit. A piece's frames are marked once every check
has passed and before the piece's first page is mapped, so a call a check refuses marks nothing;
one that fails partway (out of memory, or a check of a later piece, below), leaving the pages
before the failing one mapped, leaves the mark on each frame of its range that a mapping still
holds (see
[memory-internals.md § Frame Map Table](memory-internals.md#frame-map-table-mmframe_maprs),
Shared-text mark).

Each page records the memory cap's WRITE and EXECUTE rights, whatever `prot_bits` asks for: the
most a later `SYS_MEM_PROTECT` may make of the page, and what a `THREAD_MEM_TEXT` write of
`SYS_THREAD_WRITE_MEM` needs of it when it is read-only (see
[memory-internals.md § Leaf Grant](memory-internals.md#leaf-grant)). A page mapped through a
Map-only cap stays read-only and never executable.

Each page takes its frame's memory type: write-through inside the persistent-store region
(`InitInfo.pstore_memory_cap`, and any cap derived from it), write-back elsewhere, whatever cap
maps it (see [arch-interface.md § `paging`](arch-interface.md#paging--archcurrentpaging)).

Once a piece is mapped, the 2 MiB window it completed, when its 512 pages are now one translation
(contiguous frames from a 2 MiB-aligned one, the same rights, grant and write-back memory type,
and on x86-64 not executable), becomes one large leaf; the call checks only when its `virt` and
frame are congruent modulo 2 MiB. Every later call still works on 4 KiB pages: an unmap, protect
or remap of part of the window makes it 512 leaves again first (see
[memory-internals.md § Large Leaves](memory-internals.md#large-leaves)).

An executable mapping synchronises instruction fetch on every CPU before its first leaf is
installed, so bytes written to its frames before the call run as written (see
[docs/memory-model.md § Instruction-Fetch Coherence](../../../docs/memory-model.md#instruction-fetch-coherence)).

The mapping may not reach bytes the memory cap has retyped into kernel objects: the range must
start at or above the cap's retype bump cursor rounded up to a page, the bound `SYS_MEMORY_SPLIT`
applies to its split offset (see
[docs/capability-model.md § Typed Memory](../../../docs/capability-model.md#typed-memory)). While
the mapping lives, no retype carves its pages (see [Capability Syscalls](#capability-syscalls)).
A call that races a retype advancing the cursor over the requested range may fail with
`InvalidArgument` even when that retype is itself refused. Each piece is checked and counted on
its own: under the Memory object's read lock its frames are counted in the frame map, and the
piece must still lie inside the object's current size and at or above the page-rounded retype
cursor; then the call resolves `memory_cap` again, and it fails with `InvalidCapability` if the
capability was revoked or deleted in between. A revoke therefore either stops the map or is
followed by a mappings count that includes it (see
[memory-internals.md § Frame Map Table](memory-internals.md#frame-map-table)). A split that
shrinks the object below a later piece, a retype that reaches one, or a revoke or delete of
`memory_cap` between two pieces ends the call with that error, the pages of the pieces before it
mapped.

**Capability requirements:** `memory_cap` (Map), `aspace_cap` (Map).

**Errors:** `InvalidAddress` (unaligned `virt`, non-canonical address, `virt` below
`USER_VA_FLOOR`, or mapping range leaves the user half), `InvalidArgument` (`prot_bits` sets a
bit other than READ, WRITE, EXECUTE and `MAP_SHARED_TEXT`, checked before the capabilities; zero
page count,
size/offset overflow, `offset_pages` + `page_count` past the end of the memory cap's region, or
`offset_pages` below the page-rounded retype bump cursor; also a piece the object no longer
covers, or that a retype reached, while the call runs), `InvalidCapability` (also:
`memory_cap` revoked or deleted while the call runs), `InsufficientRights` (requested prot
exceeds cap rights), `WxViolation` (both WRITE and EXECUTE requested), `OutOfMemory` (page table
allocation failure, or a frame already named by 2^31 - 1 user mappings).

---

### `SYS_MEM_UNMAP` (17)

Remove a mapping from an address space.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `aspace_cap` | Address space capability (Map rights) |
| 1 | `virt` | Virtual address to unmap (page-aligned, user range) |
| 2 | `page_count` | Number of pages to unmap (nonzero) |
| 3 | `flags` | Bit `MEM_UNMAP_RECLAIM_PTS`: also reclaim the intermediate page tables the unmap leaves empty |

**Return:** `rax`/`a0`: 0 on success; `SyscallError` on failure. The call is continued between
two of its 2 MiB pieces (§ Continued Syscalls).

The physical frame is not freed — only the virtual mapping is removed. The memory
capability continues to exist. The call clears its span in 2 MiB pieces, passing over an absent
page table whole, each piece that changed a translation invalidated on every CPU running threads
in `aspace_cap` before the next begins, with one more invalidation each time the piece's cleared
frames overflow the frame-map release batch (see [memory-internals.md](memory-internals.md) § SMP
TLB Shootdown).

**Capability requirement:** `aspace_cap` must have Map rights.

**Errors:** `InvalidAddress` (unaligned `virt`, `virt` below `USER_VA_FLOOR`, or range leaves the
user half), `InvalidArgument` (zero page count or size/range overflow), `InvalidCapability`,
`InsufficientRights` (cap lacks Map).

---

### `SYS_MEM_PROTECT` (18)

Change the permission flags on an existing range of mappings without altering the
physical addresses.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `memory_cap` | Memory capability (Map rights) authorising the requested permission level |
| 1 | `aspace_cap` | Address space capability (Map rights) |
| 2 | `virt` | Virtual address of the mapping (page-aligned, user range) |
| 3 | `page_count` | Number of pages to reprotect (nonzero) |
| 4 | `prot_bits` | New protection bits: bit 1 = WRITE, bit 2 = EXECUTE; bit 0 (READ) grants nothing of its own. Any other bit, `MAP_SHARED_TEXT` included, is refused |

**Return:** `rax`/`a0`: 0 on success; `SyscallError` on failure.

W^X is enforced on the new flags. The requested permissions must be a subset of the
`memory_cap`'s rights, which are re-checked here. `memory_cap` authorises the call; it need not
cover the frames under the range. Each page is bounded besides by the rights of the capability
that mapped it, which `SYS_MEM_MAP` and `SYS_MMIO_MAP` record in the page (see
[memory-internals.md § Leaf Grant](memory-internals.md#leaf-grant)): a page becomes writable only
if that capability carried WRITE, and executable only if it carried EXECUTE, so a `SYS_MMIO_MAP`
page never becomes executable, and one mapped through a Map-only cap stays read-only. Pages are
changed in order, in 2 MiB pieces, each piece whose pages lost a right invalidated once on the
other CPUs running the space before the next begins, and the call is continued between two pieces
(§ Continued Syscalls); a page that refuses ends the call with the pages before it already
changed. Only the permissions change: each page keeps its memory type, so an uncacheable
`SYS_MMIO_MAP` page stays uncacheable. A protect that changes the rights of part of a large leaf
makes it 512 leaves first, and once a piece is changed each 2 MiB window of it that is one
translation again becomes one large leaf (see
[memory-internals.md § Large Leaves](memory-internals.md#large-leaves)).

A protect to executable synchronises instruction fetch on every CPU before the first leaf turns
executable, also when the pages are executable already: a process that wrote code through a
writable alias of an executable frame makes the code visible this way (see
[docs/memory-model.md § Instruction-Fetch Coherence](../../../docs/memory-model.md#instruction-fetch-coherence)).

**Capability requirements:** `memory_cap` (Map), `aspace_cap` (Map).

**Errors:** `InvalidAddress` (unaligned `virt`, `virt` below `USER_VA_FLOOR`, range leaves the
user half, or a page in the range is not mapped), `InvalidArgument` (`prot_bits` sets a bit other
than READ, WRITE and EXECUTE, checked before the capabilities; zero page count, size/range
overflow, or no free frame during the page-table walk), `WxViolation` (both WRITE and EXECUTE
requested), `InvalidCapability`, `InsufficientRights` (requested perms exceed `memory_cap`
rights, or a page's mapping capability lacks WRITE or EXECUTE the request asks for).

---

### `SYS_MEMORY_SPLIT` (33)

Carve a virgin tail off a Memory capability at a page boundary. The parent
capability stays in its slot and shrinks; a new capability covering the tail is
inserted in the caller's CSpace.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `memory_cap` | Memory capability to split (Map rights) |
| 1 | `split_offset` | Byte offset of the split: page-aligned, `> 0`, `< size`, and at or above the cap's retype bump offset rounded up to a page boundary |
| 2 | — | Reserved |

**Return:** `rax`/`a0`: capability descriptor for the tail
(`[base + split_offset, base + size)`) on success; `SyscallError` on failure.

The parent's `size` shrinks to `split_offset`; when it carries `RETYPE`, its
`available_bytes` debits by the carved length. The tail inherits the parent's
rights and ownership flag and is linked as a derivation sibling of the parent
(a child of the parent's derivation parent; a root when the parent is one).
Live retypes against the parent always sit below its bump offset, so the tail
is virgin.

A Memory object is split only through the one capability slot that names it. A derivation or
copy of a Memory cap names the source's object, so shrinking that object in place would shrink
what every other slot naming it reaches; the call refuses `memory_cap` while any other slot, in
any `CSpace`, names its object: a derivation parent, a sibling, a child, or a slot that still
shares the object once the derivation edge between them is gone (deleting a parentless root
leaves its children as unlinked roots). The kernel counts the slots that name each Memory object
(`MemoryObject::slot_count`, exact under the derivation lock the call holds). Retype leases,
donations, and other syscalls' pins are not slots and do not refuse the split.

The parent is revalidated under the derivation lock before its object is
touched and the tail is linked beside it (see
[capability-internals.md](capability-internals.md) § Global Derivation Lock): a
parent a concurrent delete freed meanwhile fails with `InvalidCapability`, and
one with a `SYS_CAP_REVOKE`, `SYS_CAP_MOVE`, IPC capability transfer, or range split in flight
with `InvalidState`.

**Capability requirement:** `memory_cap` must have Map rights.

**Errors:** `InvalidArgument` (`split_offset` not page-aligned, zero, `>= size`,
leaving fewer than one page on the upper side, below the bump boundary, or another
slot names the parent's object), `InvalidCapability`, `InvalidState` (per
above), `InsufficientRights` (cap lacks Map), `OutOfMemory` (the caller's
`CSpace` pool cannot back the tail's body or its slot; see
[capability-internals.md](capability-internals.md) § Body Arena), `QuotaExceeded` (caller's CSpace
directory structurally full).

---

### `SYS_MMIO_MAP` (34)

Map an MMIO region capability into an address space. MMIO mappings use uncacheable
page attributes (PCD|PWT strong-uncacheable on x86-64; Svpbmt PBMT=IO on RISC-V)
rather than the default writeback caching (see
[arch-interface.md](arch-interface.md) § `paging`).

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `aspace_cap` | Address space capability (Map rights) |
| 1 | `mmio_cap` | MMIO region capability (Map rights) |
| 2 | `virt` | Virtual address to map at (page-aligned, user range) |
| 3 | `flags` | Reserved (cache-mode overrides, etc.); ignored today |
| 4 | `offset_pages` | First page of the region to map, at `virt + offset_pages * 4096`; 0 maps the whole region. A continuation advances it (§ Continued Syscalls) |

**Return:** `rax`/`a0`: 0 on success; `SyscallError` on failure. The call maps the region's pages
from `offset_pages` on in 2 MiB pieces and is continued between two of them (§ Continued
Syscalls).

MMIO mappings are never executable, and mapping writability is derived from the
`mmio_cap`'s Write right, not from `flags`. The kernel forces the uncacheable
attribute unconditionally. Each page records the same rights as its most, so no
`SYS_MEM_PROTECT` makes it executable, or writable when `mmio_cap` lacks Write (see
[memory-internals.md § Leaf Grant](memory-internals.md#leaf-grant)).

The `mmio_cap`'s object records the mapping, holding a reference on the address space, before any
page is mapped. When the object is freed, because `mmio_cap` (or the copy it is) was deleted,
consumed by a split or a merge, or revoked through an ancestor, every recorded mapping is unmapped
with TLB shootdown, except a page the address space has since remapped to other memory (see
[capability-model.md](../../../docs/capability-model.md) § Mmio). One object records
`MMIO_INLINE_MAPPINGS` (4) mappings inline and each further one in a spill chunk funded by the
caller's `CSpace` (see [capability-internals.md](capability-internals.md) § Mmio Mappings); mapping
it again at the same `virt` of the same address space reuses its record. A call that fails with
`OutOfMemory` after the record is taken keeps the record and the pages it mapped (both go when the
object is freed); a retry at the same `virt` reuses the record.

**Capability requirements:** `aspace_cap` (Map), `mmio_cap` (Map).

**Errors:** `InvalidAddress` (unaligned or non-canonical `virt`, `virt` below `USER_VA_FLOOR`, or
range leaves the user half), `InvalidCapability`, `InsufficientRights` (a cap lacks Map),
`InvalidArgument` (MMIO region size zero or not page-aligned, size overflow, or `offset_pages` not
below the region's page count), `OutOfMemory`
(page table allocation failure, or the caller's `CSpace` pool cannot fund a spill chunk for a
mapping past the inline records), `QuotaExceeded` (the address space's reference count is at its
2^30 ceiling, which the record's reference is checked against; nothing is recorded or mapped).

---

### `SYS_MMIO_SPLIT` (45)

Split an MMIO region capability into two non-overlapping child capabilities at a
page-aligned byte offset. The original capability is consumed, which frees its object and
unmaps every mapping made through it as § `SYS_MMIO_MAP` describes.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `mmio_cap` | MMIO region capability to split (Map rights) |
| 1 | `split_offset` | Page-aligned byte offset to split at; `0 < split_offset < size`, with at least one page on each side |

**Return:**

- `rax`/`a0`: capability descriptor for the lower region `[base, base+split_offset)` on
  success; `SyscallError` on failure
- `rdx`/`a1`: capability descriptor for the upper region `[base+split_offset, end)` on
  success

Both children inherit the original's rights and flags and are reparented to the
original's derivation parent. The original `mmio_cap` is consumed: its object is freed, so every
`SYS_MMIO_MAP` mapping made through it is unmapped, with TLB shootdown, before the call returns
(unless a concurrent syscall pins the object, then when that syscall releases it). A caller that
needs the region mapped maps it again through a child.

**Capability requirement:** `mmio_cap` must have Map rights.

The original is revalidated under the derivation lock before it is consumed
(see [capability-internals.md](capability-internals.md) § Revocation Algorithm):
if a concurrent delete removed it, or a `SYS_CAP_REVOKE`, a `SYS_CAP_MOVE`, an IPC capability
transfer, or a range split is in flight on it, the split fails with `InvalidState` and both children
are rolled back. Its children are re-linked under its derivation parent in batches (lock released
between them, and the CPU's pending interrupts taken there); a concurrent deriver extending that
list faster than it is moved returns `Interrupted`. Both children are inserted and linked under the
original's derivation parent in the first derivation-lock hold, and from the first release of the
lock until the split returns both are pinned as a `SYS_CAP_REVOKE` root is: the operations listed
under `SYS_CAP_REVOKE` (a further split, a merge, a delete, a move, a copy, a derive, and an IPC
transfer of a child among them) refuse a child with `InvalidState`, while a syscall that uses a
child's object (a map, a bind, an acknowledgement, `SYS_CAP_INFO`) acts on it. So no concurrent move
carries a child out of the grantor's revoke reach and nothing is derived from one before the split
returns. A `SYS_CAP_REVOKE` on an ancestor still reaches both children: one it frees before the
split returns stays freed, and its returned handle carries the generation minted at insert, so it no
longer resolves even if the slot has since been refilled. A split that fails after at least one
batch leaves the children already moved under the original's derivation parent, where they stay: the
surviving original no longer holds revoke authority over them, as after a `SYS_CAP_DELETE` of an
intermediate. The three other range splits (`SYS_IRQ_SPLIT`, `SYS_IOPORT_SPLIT`, `SYS_SCHED_SPLIT`)
share this tail and these two errors.

**Errors:** `InvalidState`, `Interrupted` (per above), `InvalidArgument` (`split_offset` not
page-aligned, zero, `>= size`, or fewer than one page on the upper side), `InvalidCapability`,
`InsufficientRights` (cap lacks Map), `OutOfMemory` (the caller's `CSpace` pool cannot back the
children's bodies or slots), `QuotaExceeded` (caller's CSpace directory structurally full).

---

### `SYS_MEMORY_MERGE` (50)

Absorb a virgin, physically-adjacent tail Memory capability back into its parent — the
inverse of `SYS_MEMORY_SPLIT`. The parent's size grows to cover both ranges; the tail
capability is consumed and its slot freed.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `parent_cap` | Parent (physically-lower) Memory capability (Map rights); remains valid with grown size |
| 1 | `tail_cap` | Tail (physically-upper) Memory capability (Map rights); consumed |

**Return:** `rax`/`a0`: 0 on success; `SyscallError` on failure.

The two capabilities must be derivation siblings with identical rights, be physically
contiguous (`parent.base + parent.size == tail.base`), and the tail must be virgin
(no live retypes: its retype bump cursor is at its base and its `available_bytes` equals
its size when it carries `RETYPE`, zero otherwise; a tail whose retyped objects have all
been freed qualifies). Both must carry the same memory-ownership flag, and each object must be
named by its own slot alone, under the rule of § `SYS_MEMORY_SPLIT`: growing the parent would
grow what another slot naming it reaches, and consuming the tail would leave another slot
naming it over a range the parent then owns.

**Capability requirements:** `parent_cap` (Map), `tail_cap` (Map); rights must match.

Both capabilities are revalidated under the derivation lock before either
object is touched and the tail is unlinked and freed (see
[capability-internals.md](capability-internals.md) § Global Derivation Lock): a
cap a concurrent delete freed meanwhile fails with `InvalidCapability`, and one
with a `SYS_CAP_REVOKE`, `SYS_CAP_MOVE`, IPC capability transfer, or range split in flight with
`InvalidState`.

**Errors:** `InvalidArgument` (same slot/object, rights mismatch, ownership-flag
mismatch, not contiguous, tail not virgin, not siblings, or another slot names either
object),
`InvalidCapability`,
`InvalidState` (per above), `InsufficientRights` (either cap lacks Map).

---

### `SYS_MEMORY_ZERO` (79)

Zero pages of a Memory capability through the kernel's direct map, with no mapping of them. A
pager zeroes the frames it hands out this way, with no window of its own address space to map
them at and unmap them from.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `memory_cap` | Memory capability (Map and Write rights) |
| 1 | `offset_pages` | First page to zero, in pages from the start of the region |
| 2 | `page_count` | Pages to zero; nonzero |

**Return:** `rax`/`a0`: 0 on success, every page of the range zeroed; `SyscallError` on
failure. The call is continued between two batches (§ Continued Syscalls, below), so it returns
once, when the whole range is zeroed or an entry fails.

**Capability requirements:** `memory_cap` (Map and Write). Zeroing is what a writable mapping
and stores through it could do, so the call asks for the rights `SYS_MEM_MAP` asks of a writable
mapping.

The whole range `[offset_pages, offset_pages + page_count)` must lie inside the region's current
size, checked before any page is zeroed. The call then zeroes it in batches of 16 pages, the
kernel's clear batch ([memory-internals.md](memory-internals.md) § Kernel Object Memory). Each
batch is checked and committed under `SYS_MEM_MAP`'s protocol for its range: under the Memory
object's read lock the batch is bounded by the current size, its frames are pinned in the frame
map, it must lie at or above the page-rounded retype cursor (so no kernel object is ever zeroed),
and the handle must still name the same object with Map and Write; only then are its pages zeroed
([memory-internals.md](memory-internals.md) § Frame Map Table). No lock and no pin is held from
one batch to the next.

Between two batches the call takes the interrupts pending on its CPU and then, when that CPU's
return work holds a stop, an upcall, or a run-limit fault, or a preemption with a thread queued on
the CPU that outranks the caller, with a displacement request naming the caller
([scheduler.md](scheduler.md) § Wake Preemption, A displacement), or with the caller owing the CPU
for a slice that expired during the call ([scheduler.md](scheduler.md) § Kernel-Mode Preemption
Points), or when the caller is marked to leave the CPU (stopped by
`SYS_THREAD_STOP`, held by `SYS_ASPACE_HOLD`, or moved by a hard-affinity change;
[scheduling-internals.md](scheduling-internals.md) § Return Work), ends the entry as a continuation
at the next batch (§ Continued Syscalls); the return to user mode that follows switches, stops or
delivers, and deschedules a caller marked to leave before it runs in user mode again.
The return work is read only between batches, so every entry zeroes at least one batch, and a caller
that is always outranked still advances. A tick that lands in a window between batches refills an
expired slice without rescheduling, as in every preemption-disabled window (§ `SYS_THREAD_STOP`,
Latency contract), and when a thread other than the idle thread is queued on the CPU in the
caller's run queue or a higher one (for a fair caller, any fair thread, whatever its level) it
records that the caller owes the CPU, which ends the entry at its next batch. The return switches to
a thread that outranks the caller; when the caller owes an expired slice, to the thread the CPU's
dispatch takes with the caller at its queue's tail, so every thread of the caller's queue queued at
the expiry runs before it; or, when a displacement names the
caller, to the thread the CPU's dispatch takes then: for a home pass, a pull, or a tick that found
the caller past its quantum with a passed thread waiting, the head of the CPU's front segment, whose
passes run in the order of their links before the caller, which is linked behind them; for a tick
that found a thread at the tail of the fair queue due, the first thread behind the segment
([scheduler.md](scheduler.md) § Run Queue Structure). A thread of the caller's own queue therefore
runs within the rest of the caller's slice and one batch, or, linked just after an expiry, within
one more slice and one batch, not when the call returns. A batch after an entry's first whose checks
fail (a split shrank the region, a retype reached the range, the handle was revoked or deleted) also
ends the entry as a continuation at that batch, and the next entry, whose first batch it is, returns
the error.

The call issues no instruction-fetch synchronisation. A page it zeroes that a mapping shows
executable holds code written through a writable alias, which the holder synchronises with
`SYS_MEM_PROTECT` to executable ([memory-internals.md](memory-internals.md)
§ Instruction-Fetch Synchronisation).

**Errors:** returned only by an entry that zeroed no page; the pages before that entry's first page
stay zeroed. `InvalidArgument` (`page_count` zero, the range overflows or lies past the region's
end, or the entry's first batch lies below the retype cursor), `InvalidCapability` (also a handle
deleted or revoked before the entry's first batch),
`InsufficientRights` (the cap lacks Map or Write), `OutOfMemory` (a frame's mapping count is
saturated).

---

### `SYS_MEMORY_WRITE` (83)

Copy pages of the caller's own memory into pages of a Memory capability through the kernel's
direct map, with no mapping of the destination. A pager fills the frames it hands out this way
(a file's bytes, a copy-on-write page's old contents) with no window of its own address space to
map them at and unmap them from.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `memory_cap` | Memory capability (Map and Write rights), the destination |
| 1 | `offset_pages` | First page to write, in pages from the start of the region |
| 2 | `page_count` | Pages to write; nonzero |
| 3 | `src_va` | Page-aligned start of the source in the caller's address space |

**Return:** `rax`/`a0`: 0 on success, every page of the range written; `SyscallError` on
failure. Page `offset_pages + i` receives the page at `src_va + i * PAGE_SIZE`. The call is
continued between two batches, and at a source page that stops it after a page was written
(§ Continued Syscalls, below), so it returns once, when the whole range is written or an entry
fails.

**Capability requirements:** `memory_cap` (Map and Write), as for § `SYS_MEMORY_ZERO`: the
call stores what a writable mapping could. The source needs no capability: it is read as the
caller could read it, each page through the caller's own page tables.

The source range `[src_va, src_va + page_count * PAGE_SIZE)` must be page-aligned and lie wholly
in the user range, at or above `USER_VA_FLOOR` and ending at or below the user top, checked
before the destination is looked up; a source that fails the check writes nothing. The
destination range is checked whole and written in batches of 16 pages exactly as
§ `SYS_MEMORY_ZERO` checks and zeroes its range: each batch under `SYS_MEM_MAP`'s protocol for
its range, no lock and no pin held from one batch to the next, and the same continuation between two
batches, read only there, so an entry ends early only after a whole batch.

**Source pages.** Each batch first translates its source pages in ascending order through the
caller's page tables under the caller's page-table lock, holding no lock of the destination, and
raises each page's frame count in the frame map, a pin as § `SYS_MEM_MAP` takes of its range
([memory-internals.md](memory-internals.md) § Frame Map Table). It then releases the page-table
lock and, holding the destination's pins and the Memory object's read lock, copies each pinned
frame through the direct map into the destination's, so the call takes no user access and no
fault in the kernel, and takes no page-table lock under a Memory object's lock. A source
page must be mapped by a 4 KiB user leaf that grants read, of normal memory (a write-back or
write-through leaf, as `SYS_MEM_MAP` installs; never a `SYS_MMIO_MAP` mapping, whose leaf is
uncacheable), naming a
frame below the top of RAM. The kernel reads no device memory for the call, and a batch copies
at most 16 pages of RAM with interrupts masked. The walk stops at the first page that fails these
conditions, and the batch copies the pages before it. A pinned frame stays reserved until the
batch's copy ends, whatever happens to the leaf that named it meanwhile: the call reads the frame
that page named when the batch translated it, whether or not another thread of the caller has
unmapped the page since, and no retype carves the frame under the copy. The pin counts in the
frame's mapping count, so a server that revokes a capability and then waits for its
`CAP_INFO_MEMORY_MAPPINGS` to fall
([docs/capability-model.md § Memory](../../../docs/capability-model.md#memory)) sees the pin
until the batch's copy ends.

**Order and overlap.** Pages are copied in ascending order, each read from its source page as
that page stands when it is read. A source page that maps a page of the destination range (the
caller's own mapping of the cap) is therefore well defined: a source page that is the destination
page of the same index is left unchanged, one that is an earlier destination page reads what the
call wrote there, and one that is a later destination page reads what it held before the call.
With both ranges page-aligned, a source page and a destination page are the same frame or share
no byte, so these are the only overlaps.

**Source faults.** A source page that no user leaf maps, or whose leaf does not grant read, is a
fault of the call's read of it, the kernel's walk finding it instead of a user access taking it
([docs/fault-handling.md § Kernel Copies](../../../docs/fault-handling.md#kernel-copies)). A
fault after the entry wrote at least one page ends the entry as a continuation at the faulting
page (§ Continued Syscalls): the faulting page and the pages after it are untouched, and the next
entry meets the faulting page as its first. A fault on an entry's first page is a restartable
copy's fault (§ Restartable Syscalls): delivered to a bound fault handler as `FAULT_KIND_VM`, a
read of the faulting page's first byte, from the syscall instruction with the arguments naming the
faulting page as the first of the rest, and on `FAULT_REPLY_RESUME` the entry re-executes from its
start; with no handler bound, or declined, the call fails with `InvalidAddress`, the pages before
the faulting page written. Each entry meets that section's rule for the path: before it reads its
first page it changes nothing outside the call and has written no register. A source page of
device memory or of a frame at or above the top of RAM is no fault: it ends the entry the same way
after a page was written, and as an entry's first page it fails the call with `InvalidAddress`,
with no fault delivered.

The call issues no instruction-fetch synchronisation, as § `SYS_MEMORY_ZERO` issues none: a page
it writes that a mapping shows executable holds code written through a writable alias, which the
holder synchronises with `SYS_MEM_PROTECT` to executable
([memory-internals.md](memory-internals.md) § Instruction-Fetch Synchronisation).

**Errors:** returned only by an entry that wrote no page; the pages before that entry's first page
stay written. `InvalidArgument` (`page_count` zero, checked first; the source or the destination
range overflows; the destination range lies past the region's end; or the entry's first batch lies
below the retype cursor), `InvalidAddress` (`src_va` not page-aligned, the source range not
wholly in the user range, the entry's first source page faults with no handler to resolve it, or
it is device memory or a frame at or above the top of RAM), `InvalidCapability` (also a handle
deleted or revoked before the entry's first batch), `InsufficientRights` (the cap lacks Map or
Write), `OutOfMemory` (the mapping count of a destination frame, or of the entry's first source
page's frame, is saturated).

---

### `SYS_MEMORY_COPY` (84)

Copy pages of one Memory capability into pages of another through the kernel's direct map, with
no mapping of either. A pager fills the frames it hands out from frames it holds this way (a
copy-on-write page's old contents, a private copy of a shared object's page) with no window of
its own address space to map them at and unmap them from.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `dst_cap` | Memory capability (Map and Write rights), the destination |
| 1 | `dst_offset` | First destination page, in pages from the start of its region |
| 2 | `page_count` | Pages to copy; nonzero |
| 3 | `src_cap` | Memory capability (Map right), the source |
| 4 | `src_offset` | First source page, in pages from the start of its region |

**Return:** `rax`/`a0`: 0 on success, every page of the range copied; `SyscallError` on
failure. Destination page `dst_offset + i` receives source page `src_offset + i` as that page
stands when its batch copies it. The call is continued between two batches (§ Continued
Syscalls, below), so it returns once, when the whole range is copied or an entry fails.

**Capability requirements:** `dst_cap` (Map and Write), as for § `SYS_MEMORY_ZERO`: the call
stores what a writable mapping could. `src_cap` (Map): the call reads what a read-only mapping
could, as § `SYS_MEM_MAP` asks of one.

Each range is checked whole before the first batch: it lies inside its region's current size,
the source's checked first, and a range that overflows or passes its region's end copies
nothing. The source range must also lie wholly below the top of RAM, which the direct map the
call reads through covers; a Memory capability over firmware memory, such as the ACPI RSDP page,
can lie above it, and a source there copies nothing. The two ranges must share no frame, whether
the capabilities name one object or two; two ranges of one object that do not overlap are a
valid copy, and the object's lock is then taken once. The pages are then copied in batches of 16
exactly as § `SYS_MEMORY_ZERO` zeroes its range, with no lock and no pin held from one batch to
the next and the same continuation between two batches, read only there, so an entry ends early
only after a whole batch. Each batch takes both Memory objects' read locks, the lower object
address first ([scheduling-internals.md](scheduling-internals.md) § Lock Hierarchy), and under
them checks each range under `SYS_MEM_MAP`'s protocol for its range, the source's first: inside
the current size, frames pinned in the frame map, at or above the page-rounded retype cursor, and
the handle resolved again, with the rights above, after the pins
([memory-internals.md](memory-internals.md) § Frame Map Table). Only then does it copy, all of
its pages or none.

A source page therefore reads exactly what a read-only mapping of `src_cap` would show at that
instant, less the pages at or above the top of RAM: no page holding a live kernel object, and no
page after the handle's revoke or the region's split. Pages freed by a retype read as a mapping
shows them, zeroed apart from the retype allocator's free-list words, which are region offsets
and page counts ([cross-boundary-disclosure.md](cross-boundary-disclosure.md) § Kernel state in
donated memory). The pins count in each frame's mapping count, so a server that revokes either
capability and then waits for its `CAP_INFO_MEMORY_MAPPINGS` to fall
([docs/capability-model.md § Memory](../../../docs/capability-model.md#memory)) sees them until
the batch's copy ends.

The call has no source fault: every source frame is RAM inside a Memory object, so it is not
restartable. It issues no instruction-fetch synchronisation, as § `SYS_MEMORY_ZERO` issues none
([memory-internals.md](memory-internals.md) § Instruction-Fetch Synchronisation).

**Errors:** returned only by an entry that copied no page; the pages before that entry's first
destination page stay copied. `InvalidArgument` (`page_count` zero, checked first; either range
overflows or lies past its region's end; the two ranges share a frame; or the entry's first batch
lies below either retype cursor), `InvalidAddress` (the source range is not wholly below the top of
RAM), `InvalidCapability` (either handle, also one deleted or revoked before the entry's first
batch), `InsufficientRights` (`src_cap` lacks Map, or `dst_cap` lacks Map or Write), `OutOfMemory`
(the mapping count of a frame of either range is saturated). A batch after an entry's first that
fails its checks ends the entry as a continuation there, and the next entry returns the error.

---

### `SYS_MMIO_MERGE` (70)

Merge two MMIO region capabilities over adjacent ranges into one capability over the joined
range: the inverse of `SYS_MMIO_SPLIT`. Both capabilities are consumed, which frees their
objects and unmaps every mapping made through either as § `SYS_MMIO_MAP` describes.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `lower_cap` | MMIO region capability over the lower range (Map rights); consumed |
| 1 | `upper_cap` | MMIO region capability over the upper range (Map rights); consumed |
| 2 | — | Reserved |

**Return:** `rax`/`a0`: capability descriptor for the joined region
`[lower.base, upper.base + upper.size)` on success; `SyscallError` on failure.

The two capabilities must be distinct slots of the caller's CSpace, carry identical rights and
flags, cover adjacent ranges in argument order (`lower.base + lower.size == upper.base`), and be
derivation siblings: the same derivation parent, or no parent for both. Neither may have a
derivation child: a capability derived or copied from one is refused rather than moved, so the
merge is one bounded edit of the derivation tree, and a holder revokes what it delegated before
merging. Merging a chain of adjacent siblings takes one call per neighbour.

The joined capability references a fresh object, a lineage root funded by the caller's CSpace as
a split child is (see [capability-internals.md](capability-internals.md) § Copies and Lineages),
and carries the two capabilities' rights. It is inserted in the caller's CSpace and linked under
their derivation parent, a root when they had none, in the same derivation-lock hold that unlinks
and frees both: every ancestor's revoke reach covers the joined capability exactly as it covered
the two, and no other thread observes the joined capability beside either of them. Both objects
are freed, so every `SYS_MMIO_MAP` mapping made through either is unmapped, with TLB shootdown,
before the call returns (unless a concurrent syscall pins an object, then when that syscall
releases it). A caller that needs the region mapped maps it again through the joined capability.
A call that fails changes neither capability.

Both capabilities are revalidated under the derivation lock before the joined capability is
inserted (see [capability-internals.md](capability-internals.md) § Global Derivation Lock): a
capability a concurrent delete freed meanwhile fails with `InvalidCapability`, and one with a
`SYS_CAP_REVOKE`, `SYS_CAP_MOVE`, IPC capability transfer, or range split in flight with
`InvalidState`.

**Capability requirements:** `lower_cap` (Map), `upper_cap` (Map); rights must match.

**Errors:** `InvalidArgument` (the same slot twice, rights or flags differ, the ranges are not
adjacent in argument order, or the capabilities are not derivation siblings),
`InvalidCapability`, `InsufficientRights` (either cap lacks Map), `InvalidState` (either cap
has a derivation child, or per above), `OutOfMemory` (the caller's `CSpace` pool cannot back the
joined capability's body or slot; see [capability-internals.md](capability-internals.md) § Body
Arena), `QuotaExceeded` (caller's CSpace directory structurally full; the joined capability's
slot is taken before the two are freed).

---

## Thread and Process Syscalls

### `SYS_THREAD_START` (19)

Transition a thread from `Created` or `Stopped` state to `Ready` and enqueue it for scheduling,
or, with `THREAD_START_SUSPENDED`, a configured `Created` thread to `Stopped`.
Starting a thread whose fault or upcall delivery a stop cancelled (before any reply claimed it)
delivers it again, under the binding current then, and the delivery takes the outcome its handler
gives it (§ `SYS_THREAD_STOP` (20)). Starting a thread whose handler's claiming reply was
`FAULT_REPLY_KILL` (or a `FAULT_REPLY_FORWARD` of a delivery other
than a virtual-memory one, of one with no exception handler bound, or of the fault of a
restartable syscall's user copy, or a `FAULT_REPLY_REDIRECT` that named no endpoint), kills it as
an unhandled fault, which posts its death observers and, when the fault is its address space's
first terminal end (no earlier fault or `SYS_ASPACE_EXIT` of any of its threads), the space's
observers, or, for the fault of a restartable syscall's user
copy, fails that syscall with `InvalidAddress` (see
[docs/fault-handling.md](../../../docs/fault-handling.md#delivery-resume-and-kill) § Delivery,
Resume, and Kill). Starting one whose claiming reply was a `FAULT_REPLY_REDIRECT` that named an
endpoint delivers the fault to that endpoint. An upcall delivery (`FAULT_KIND_UPCALL`) is no fault:
one that the claiming reply declined (`FAULT_REPLY_KILL`, or `FAULT_REPLY_FORWARD`, which is a
decline for an upcall) drops the upcall, and the start resumes the thread at its registers
([docs/fault-handling.md](../../../docs/fault-handling.md#asynchronous-upcalls) § Asynchronous
Upcalls).
A stopped thread whose blocked syscall a waker claimed before the stop is restarted only once that
waker's wake has landed, so the resumed syscall returns the delivered result (see
[thread-lifecycle-and-sleep.md](thread-lifecycle-and-sleep.md) § `sys_thread_stop` Cross-CPU Stop
Protocol, invariant 4).
A start of a thread of a held address space returns 0 and is deferred: the release starts it
(§ `SYS_ASPACE_HOLD` (71)).

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `thread_cap` | Thread capability (Control rights) |
| 1 | `flags` | `THREAD_START_SUSPENDED`, or `0`; every other bit is reserved and MUST be clear |

**Return:** `rax`/`a0`: 0 on success; `SyscallError` on failure.

**Suspended start.** With `THREAD_START_SUSPENDED`, a configured `Created` thread becomes `Stopped`
instead of `Ready`: it is linked on no run queue and executes no user instruction. Its register
file is the one `SYS_THREAD_CONFIGURE` built (the entry as its instruction pointer), which
`SYS_THREAD_READ_REGS` and `SYS_THREAD_WRITE_REGS` read and write as for any `Stopped` thread, and
a later `SYS_THREAD_START` without the flag resumes it; `SYS_THREAD_STOP` of it returns
`InvalidState`, as for any `Stopped` thread. The flag is valid only for a `Created` target: the
state and the configured frame are decided under the target's `sched_lock`, which
`SYS_THREAD_CONFIGURE` and every start and teardown commit also take, so a start or teardown that
lands first leaves the target other than `Created` and the suspended start is refused (see
[thread-lifecycle-and-sleep.md](thread-lifecycle-and-sleep.md) § Lifecycle State Machine).

**Capability requirement:** `thread_cap` must have Control rights.

**Errors:** `InvalidArgument` (`flags` sets a reserved bit; checked before the capability),
`InvalidCapability`, `InsufficientRights` (cap lacks Control),
`InvalidArgument` (the target is the caller, is not yet configured, or is not in Created/Stopped
state under the locked commit — including one a concurrent start already resumed, or one that
exited or was killed by an object teardown after the first check — or was stopped by an
address-space hold, § `SYS_ASPACE_HOLD` (71), or, for a suspended start, is not `Created` when it
commits), `Interrupted` (the caller was itself stopped while the start waited
for the target to leave its CPU or for an owed wake; never for a suspended start, which waits for
nothing). Each
stop admits at most one start commit: absent an intervening stop, exactly one of several
concurrent starts of one stopped thread succeeds. A start that a concurrent `SYS_THREAD_STOP`
overtakes after its commit succeeds and leaves the thread `Stopped`, and a later start can then
commit again.

---

### `SYS_THREAD_STOP` (20)

Stop a running or runnable thread. The thread transitions to `Stopped` state. A stop that
lands while the target is inside its own exit (`SYS_THREAD_EXIT`, `SYS_ASPACE_EXIT`, or a
terminal fault) still returns 0, but the exit then commits `Exited` over the `Stopped` mark, so
the target never runs again and a later `SYS_THREAD_START` returns `InvalidArgument`.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `thread_cap` | Thread capability (Control rights) |

**Return:** `rax`/`a0`: 0 on success; `SyscallError` on failure.

A fault-blocked target's fault episode, unless the handler's reply claimed it first, is cancelled
for redelivery (no syscall returns) and the thread is left `Stopped`. A handler that received the
cancelled delivery finds no pending reply (its `SYS_IPC_REPLY` fails with `InvalidCapability`),
and the next `SYS_THREAD_START` delivers the fault again under the binding current then, as a
binding change does
([docs/fault-handling.md](../../../docs/fault-handling.md#delivery-resume-and-kill) § Delivery,
Resume, and Kill): the handler bound then receives the fault message with the badge of the cap
bound then, and the fault takes the outcome that handler's reply gives it. A stop and a start
therefore never kill a thread whose fault a handler would have resolved: a demand-paged thread's
page fault is served, and a restartable syscall's copy fault restarts the syscall on a resume.
The redelivered message reports the fault as the thread took it, whatever registers
`SYS_THREAD_WRITE_REGS` wrote while the thread was stopped; those take effect at the resume that
follows the redelivery's reply, so a debugger that moves a stopped thread off its fault takes the
fault itself by binding the fault's class to its own endpoint before the start
([docs/fault-handling.md](../../../docs/fault-handling.md#debugging) § Debugging). A thread whose
handler's reply claimed the
fault first keeps that reply's outcome: when next started it resumes its faulting instruction on
`FAULT_REPLY_RESUME`, takes the unhandled outcome on `FAULT_REPLY_KILL`, and on
`FAULT_REPLY_FORWARD` delivers the fault through its exception class when the reply answered the
virtual-memory class's delivery of a fault other than a kernel copy's and an exception handler is
bound, and otherwise takes the unhandled outcome; on `FAULT_REPLY_REDIRECT` it delivers the fault to
the endpoint the reply named, or takes the unhandled outcome when the reply named none (see
[docs/fault-handling.md](../../../docs/fault-handling.md#delivery-resume-and-kill) § Delivery,
Resume, and Kill). A target blocked in an upcall delivery (`FAULT_KIND_UPCALL`) is killed in
neither case: a stop that cancels the delivery delivers the upcall again at the next start, its
cookie unchanged, and any other reply that claimed it first settles it, so the thread resumes at
its registers once the upcall is settled; after a
`FAULT_REPLY_REDIRECT` that named an endpoint, the start delivers the upcall there instead, and the
thread stays fault-blocked until that endpoint's reply disposes of it, then resumes at its
registers (for a delivery at the syscall point, its syscall returns its own result;
[docs/fault-handling.md](../../../docs/fault-handling.md#asynchronous-upcalls) § Asynchronous
Upcalls). If the thread is blocked (on IPC or in `SYS_THREAD_SLEEP`), the block is
cancelled (the blocked syscall on the target thread returns `Interrupted`, unless a genuine waker
or the elapsed deadline of a sleep or a timed wait claimed it first).
A target that blocks while the stop is in progress is cancelled the same way, never left registered
as a waiter (see [thread-lifecycle-and-sleep.md](thread-lifecycle-and-sleep.md) § `sys_thread_stop`
Cross-CPU Stop Protocol). A target waiting on an endpoint (queued to send or receive), a
notification, an event queue, or a wait set whose last capability is deleted concurrently is
claimed either by the stop or by the object's teardown. On restart its syscall returns
`Interrupted` either way. A queued fault sender the stop claimed delivers its fault again at the
start, as above; one the endpoint's teardown claimed takes the unhandled outcome: it is killed, a
restartable syscall's copy fault fails that syscall with `InvalidAddress`, and a queued upcall
delivery has its upcall dropped and resumes
([docs/fault-handling.md](../../../docs/fault-handling.md#asynchronous-upcalls) § Asynchronous
Upcalls). A thread running on another CPU is marked `Stopped` under its `sched_lock` and its
resident CPU's scheduler lock, and the call returns once that CPU has descheduled it and published
its register save, at its next timer tick, at its preemption by an outranking thread at a return
to user mode
([scheduler.md § Wake Preemption](scheduler.md#wake-preemption)), or at the thread's own
park or yield, or once an object teardown has committed `Exited` over it; the
inter-processor interrupt sent to that CPU only forces a trap. A thread left `current` on a CPU that
`fatal` halted is never descheduled: a stop of it does not return through the drain until a
teardown commits `Exited` over it, and that teardown never completes (see
[thread-lifecycle-and-sleep.md](thread-lifecycle-and-sleep.md#dealloc_objectthread-drain-protocol)
§ `dealloc_object(Thread)` Drain Protocol, invariant 3). A caller that is itself stopped while
it waits deschedules in place; once restarted it re-resolves `thread_cap`, and its call completes
when the target has left its CPU and published its register save, or at once when that slot no
longer names the target with Control rights — the target may then still be executing, and
`SYS_THREAD_READ_REGS` and `SYS_THREAD_WRITE_REGS` refuse it with `InvalidState` until it has left
its CPU with its save published (see [thread-lifecycle-and-sleep.md](thread-lifecycle-and-sleep.md)
§ `sys_thread_stop` Cross-CPU Stop Protocol).

**Latency contract:** a stop of a thread running on another CPU completes at the first timer tick
of the target's CPU with preemption enabled, which deschedules a `Stopped` thread whatever its
slice or turn ([scheduler.md § Timer-Driven Preemption](scheduler.md#timer-driven-preemption)),
or earlier at its preemption by a thread queued on its CPU that outranks it, at a return to user
mode, or at its own park or yield, not within the inter-processor-interrupt latency: the
interrupt's return path deschedules a `Stopped` current thread only when a queued thread outranks
it. That is within one tick, inside the bound callers budget against: the target's remaining time
slice (at most the longest slice, 20 timer ticks, that of fair level 20; `TIME_SLICE_TICKS`, 10,
for a target dispatched at an RT level; see
[scheduler.md § Time Slice Policy](scheduler.md#time-slice-policy)), except when the target runs a
preemption-disabled kernel section with interrupts enabled (a TLB-shootdown or drain spin, or a
page-pool seeding, teardown, explicit-placement pre-grow, registry-walk, waiter-drain,
retype free-clear, event-queue creation, or derivation-lock window between batches,
`interrupt_window`):
`timer_tick` then deschedules nothing, and `preempt_enable` does not reschedule, so the stop
completes at the first tick with preemption enabled after the section, or at the target's next
return to user mode when a thread queued on its CPU outranks it. Callers that need a bounded stop
latency MUST budget a slice for each slice expiry the target can spend in such a section. A target
inside `SYS_MEMORY_ZERO`, `SYS_MEMORY_WRITE` or `SYS_MEMORY_COPY`, or inside `SYS_MEM_MAP`,
`SYS_MEM_UNMAP`, `SYS_MEM_PROTECT` or `SYS_MMIO_MAP`, is the exception among the batched calls: the
call reads the stop at its next batch or 2 MiB piece and ends the entry as a continuation (§
Continued Syscalls), and its return deschedules the target, so the stop completes within one batch
or piece of the call. A target stopped at a continuation, started again, makes the rest of the call.
A stop that lands in the call's last batch or piece finds no next one: the call returns, and the
stop completes at the target's first tick after the return.

**Capability requirement:** `thread_cap` must have Control rights.

**Errors:** `InvalidCapability`, `InsufficientRights` (cap lacks Control),
`InvalidState` (thread not yet started, already stopped other than by an address-space hold
(§ `SYS_ASPACE_HOLD` (71), which a stop overrides), or exited when the call reads it,
including one killed by an object teardown concurrently with the call; two concurrent stops of one
running thread can both succeed).

---

### `SYS_THREAD_YIELD` (21)

Voluntarily yield the remainder of the current thread's time slice.

**Arguments:** None.

**Return:** `rax`/`a0`: always 0.

The calling thread moves from `Running` to `Ready` and is re-enqueued at its current
priority. No
capability is required — this syscall acts on the calling thread implicitly.

**Errors:** None (this syscall cannot fail).

---

### `SYS_THREAD_EXIT` (22)

Exit the calling thread. The thread is marked `Exited` and another thread is
scheduled; it is never re-enqueued. This is the correct way for an individual
thread (e.g. a `std::thread`) to terminate itself. It posts the thread's death
observers only, never its address space's. To end the whole process with a
code, use `SYS_ASPACE_EXIT`.

**Arguments:** None.

**Return:** Does not return.

**Errors:** None (this syscall cannot fail).

---

### `SYS_ASPACE_EXIT` (54)

End the caller's address space with a voluntary exit code, from any of its threads (the
`std::process::exit` / `main`-return path, and a receive loop's fatal exit). The kernel encodes
`code` via `syscall_abi::encode_exit_code` into the exit-reason space (`0` clean, `1..=0x0FFF`
verbatim with larger codes saturating to `0x0FFF`; disjoint from the fault range
`0x1000..=0x1FFF`; see [process-lifecycle.md](../../../docs/process-lifecycle.md) § Exit reason)
and records it as the address space's terminal end, as a terminal fault does: the first end of the
space, fault or exit, wins, and `CAP_INFO_ASPACE_END` reads it back (§ `SYS_CAP_INFO`). It then
commits the calling thread `Exited` with the same reason, posts the reason to the thread's death
observers (§ `SYS_THREAD_BIND_NOTIFICATION`), and, when this end is the space's first, to the
space's (§ `SYS_ASPACE_BIND_NOTIFICATION`): procmgr's observer reaps the process whichever thread
ended it. The record precedes the `Exited` commit and the posts follow it, in the terminal-fault
path's order; the calling thread stays on its CPU from the record to the posts, and the
address-space post reads only the observers snapshotted with the record, so a reap the first post
wakes cannot free what the second reads. The kernel has no notion of a main thread and does not
enumerate or stop the other threads of the space: procmgr's cap-revoke teardown stops them (see
[process-lifecycle.md](../../../docs/process-lifecycle.md) § Process Death).

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `code` | Voluntary exit code (`u32`); `0` = success |

**Return:** Does not return.

**Errors:** None (this syscall cannot fail).

---

### `SYS_THREAD_SET_PRIORITY` (37)

Change a thread's scheduling priority after creation.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `thread_cap` | Thread capability (Control rights): selects *which* thread |
| 1 | `priority` | New priority (1–`PRIORITY_MAX`); a register value above 255 is out of range |
| 2 | `sched_cap` | `SchedControl` capability whose `[min, max]` band covers `priority`: governs *which level*. Always required |

**Return:** `rax`/`a0`: 0 on success; `SyscallError` on failure.

Assigning a priority is capability-gated with no ambient authority. `thread_cap`
(Control) authorises mutating the target thread; `sched_cap` must be a
`SchedControl` whose band includes `priority`. A process holding no `SchedControl`
(or one whose band excludes the requested level) cannot set any priority — there
is no free "normal" range. The kernel defines no normal/elevated boundary; that
partition is userspace policy expressed through `SchedControl` band distribution
(see [scheduler.md § Priority Authority](scheduler.md#priority-authority)).

Priority 0 (idle) and priority 31 (reserved) cannot be requested. Levels 21–`PRIORITY_MAX`
are scheduled by strict priority and levels 1–20 fairly, at a weight of the level
([scheduler.md § Scheduling Classes](scheduler.md#scheduling-classes)); that split is the
kernel's scheduling discipline, not an authority boundary. A `Ready` thread is re-linked at the
new level at once. A running thread's CPU records the new level at its first return to user mode
with a thread queued, or at the thread's next dispatch, whichever comes first: the caller's own
change at this syscall's return, another CPU's at the return the change's prod forces. From that
record the thread ranks at the new level, yielding at once to a queued thread that now outranks it
([scheduler.md § Wake Preemption](scheduler.md#wake-preemption)), and its slice length follows
from the first timer tick after it
([scheduler.md § Time Slice Policy](scheduler.md#time-slice-policy)).

**Capability requirements:** `thread_cap` (Control rights); `sched_cap` (a
`SchedControl` whose band covers `priority`).

**Errors:** `InvalidCapability` (bad `thread_cap`, or no valid `SchedControl` at
`sched_cap`), `InsufficientRights` (`thread_cap` lacks Control, or band does not cover
`priority`), `InvalidArgument` (priority 0, priority 31, or out of range).

---

### `SYS_THREAD_SET_RUN_LIMIT` (78)

Set a thread's run limit: the timer ticks it may run between two reset points before the kernel
raises a run-limit fault on it ([scheduler.md § Run Limit](scheduler.md#run-limit)).

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `thread_cap` | Thread capability (Control rights) |
| 1 | `sched_cap` | `SchedControl` capability; presence only, no band is checked |
| 2 | `ticks` | The limit in timer ticks, 0 for none; a register value above `u32::MAX` is out of range |

**Return:** `rax`/`a0`: 0 on success; `SyscallError` on failure.

Sets the limit, sets the thread's count to zero, and drops a run-limit fault pending on it. A
thread's limit is 0 from its creation. The fault is `FAULT_KIND_EXCEPTION` with
`FAULT_EXC_RUN_LIMIT`, delivered through the thread's exception binding; with none bound, or a
handler that declines it, the thread ends with `EXIT_RUN_LIMIT`
([fault-handling.md § Run-Limit Faults](../../../docs/fault-handling.md#run-limit-faults)). The
syscalls that reset the count are listed under § Atomicity and Preemption Guarantees.

**Capability requirements:** `thread_cap` (Control rights); `sched_cap` (a `SchedControl`).

**Errors:** `InvalidCapability` (bad `thread_cap`, or no valid `SchedControl` at `sched_cap`),
`InsufficientRights` (`thread_cap` lacks Control), `InvalidArgument` (`ticks` above
`u32::MAX`).

---

### `SYS_SCHED_SPLIT` (52)

Split a `SchedControl` capability into two children covering disjoint priority
bands. Mirrors the range-split shape of `SYS_IRQ_SPLIT` / `SYS_MMIO_SPLIT` /
`SYS_IOPORT_SPLIT`.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `sched_cap` | `SchedControl` capability to split |
| 1 | `split_at` | Lowest priority level of the upper child; must satisfy `min < split_at <= max` on the cap being split (a register value above 255 is outside it) |

**Return:**

- `rax`/`a0`: lower-child capability descriptor on success; `SyscallError` on failure
- `rdx`/`a1`: upper-child capability descriptor on success

The lower child covers `[min, split_at - 1]`, the upper child `[split_at, max]`.
The original cap is consumed; both children are reparented to the original's
derivation parent and carry the same (absent) rights. This is the only way to
narrow a band — `SYS_CAP_DERIVE` attenuates rights and cannot shrink a range (see
[capability-model.md](../../../docs/capability-model.md) § SchedControl).

**Capability requirements:** `sched_cap` must be a `SchedControl` (presence-only;
no rights bit).

Original revalidation, batched re-linking with both children pinned between batches,
`InvalidState`, and `Interrupted`: as for `SYS_MMIO_SPLIT`.

**Errors:** `InvalidState`, `Interrupted` (per above),
`InvalidCapability` (not a `SchedControl`), `InvalidArgument`
(`split_at` outside `(min, max]`), `OutOfMemory` (the caller's `CSpace` pool cannot back the
children's bodies or slots), `QuotaExceeded` (caller's CSpace directory structurally full).

---

### `SYS_THREAD_SET_AFFINITY` (38)

Set or change a thread's CPU affinity.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `thread_cap` | Thread capability (Control rights) |
| 1 | `cpu_id` | Target CPU ID, or `AFFINITY_ANY` (u32::MAX) to clear affinity; a register value above `u32::MAX` is rejected |

**Return:** `rax`/`a0`: 0 on success; `SyscallError` on failure.

Setting a hard affinity prevents future migration by the load balancer and
takes effect immediately:

- A **Ready** thread queued on a different CPU is migrated to the new
  target CPU's run queue (`sched::migrate_ready_thread`).
- A **Running** thread on a different CPU is notified via a reschedule IPI
  and routed cross-CPU on its next `schedule()` entry. The IPI does not
  itself call `schedule()`; the running thread observes the new affinity
  at its next timer tick, voluntary yield, or IPC block, or at its
  preemption by an outranking thread at a return to user mode.
  Worst-case latency is one time slice of the thread (see
  [scheduler.md](scheduler.md) § Active migration on affinity change).
- A **Blocked / Stopped / Created** thread observes the new affinity on
  its next enqueue (a wake, or `SYS_THREAD_START` on start or resume).

If `cpu_id` names an offline CPU, the call fails with `InvalidArgument`.

The call writes `cpu_affinity`, reads the target's `resident_cpu` and `state`, and performs the
migration under the target's `sched_lock`, so the decision cannot race another CPU's scheduler
path. The target Thread is pinned for the call
([capability-internals.md](capability-internals.md#storage-hybrid-radix-directory) § Storage:
Hybrid Radix Directory), so a concurrent delete of its last capability frees it only after the call
returns.

**Capability requirement:** `thread_cap` MUST have Control rights.

**Errors:** `InvalidCapability`, `InsufficientRights` (cap lacks Control),
`InvalidArgument` (CPU offline or out of range).

---

### `SYS_THREAD_READ_REGS` (39)

Read the full register state of a stopped or blocked thread into a caller-supplied buffer.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `thread_cap` | Thread capability (Observe rights) |
| 1 | `buf_ptr` | Pointer to buffer in caller's address space |
| 2 | `buf_size` | Size of the buffer in bytes |

**Return:** `rax`/`a0`: number of bytes written on success; `rdx`/`a1`: the state the thread
was held in, written only after the copy: `THREAD_REGS_STOPPED` (0), `THREAD_REGS_FAULT` (1) or
`THREAD_REGS_SYSCALL` (2); `SyscallError` on failure.

The thread MUST be `Stopped` (`THREAD_REGS_STOPPED`), or `Blocked`: in a fault or an upcall
delivery (`THREAD_REGS_FAULT`), awaiting a fault-handler reply (`BlockedOnFault`), which lets a
bound fault handler inspect the faulting registers (see
[`docs/fault-handling.md`](../../../docs/fault-handling.md)), or queued for the handler's receive
(`BlockedOnSend` with the delivery marked), or blocked in a syscall in any other state
(`THREAD_REGS_SYSCALL`): a call, a receive, a wait, or a sleep. The kernel decides the reported
state under the same scheduling-lock hold as its copy of the frame, so the two agree. A thread an
address-space hold stopped inside a delivery or a syscall is reported as that delivery or syscall,
which it resumes at the release ([`SYS_ASPACE_HOLD`](#sys_aspace_hold-71)). The frame of
a thread blocked in a syscall is the one its syscall entry saved: its instruction pointer is as that
frame holds it, past the `syscall` instruction on x86-64 and at the `ecall` on riscv64, as for a
fault-blocked thread at a syscall-point upcall
([docs/fault-handling.md § Delivery points](../../../docs/fault-handling.md#delivery-points)), and
its result registers are unspecified until the syscall returns, since they still hold what the
thread entered the syscall with. A read of a blocked thread races its wake: the call returns the
frame or `InvalidState`, never a torn frame, so an observer that meets `InvalidState` looks at the
thread again.
The buffer receives the kernel's architecture-specific `TrapFrame`
(`core/kernel/src/arch/x86_64/trap_frame.rs`, `core/kernel/src/arch/riscv64/trap_frame.rs`);
`abi/syscall` publishes its size and its instruction- and stack-pointer offsets per architecture, on
x86-64 its `rflags`, `rax`, `rdi` and `fs_base` offsets, and on riscv64 its `x1` offset, the base
of the integer registers (`REGS_X86_64_*`, `REGS_RISCV64_*`), and the kernel asserts its
`TrapFrame` against them at compile time. On x86-64 every entry zeroes the frame's `fs_base` word,
since the kernel keeps a thread's TLS base in its saved switch state, and the call fills that word
of the file with the base; a write of the file ignores it. On riscv64 the TLS base is `tp`, which
the frame holds. If `buf_size` is smaller than the required size, the call fails with
`InvalidArgument`.

A thread stopped while it runs on another CPU is `Stopped` from the stop's commit, but it executes
until that CPU deschedules it, so the call refuses it with `InvalidState` until it is `current` on
no CPU with its last register save published; the access then runs under the target's scheduling
lock, which every dispatch, start, and stop takes. The stop call that stopped the thread returns
only once it has left its CPU with its save published (see
[`SYS_THREAD_STOP`](#sys_thread_stop-20)), except a restarted
stopper's call whose slot no longer names the target, so a caller that issues this after its own
stop returns is not refused for this reason. A `Blocked` thread is accessed once it is `current`
on no CPU with its save published; a call that finds it still switching out waits for that switch
to finish.

**Capability requirement:** `thread_cap` MUST have Observe rights.

**Errors:** `InvalidCapability`, `InsufficientRights` (cap lacks Observe), `InvalidState`
(thread neither stopped and descheduled nor blocked), `InvalidArgument` (buffer too small,
null pointer, or no register frame), `InvalidAddress` (buffer outside the user range, or a fault on
it that is unhandled; restartable, § Restartable Syscalls).

---

### `SYS_THREAD_WRITE_REGS` (40)

Write register state into a stopped thread from a caller-supplied buffer.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `thread_cap` | Thread capability (Control rights) |
| 1 | `buf_ptr` | Pointer to register file buffer in caller's address space |
| 2 | `buf_size` | Size of the buffer in bytes |

**Return:** `rax`/`a0`: 0 on success; `SyscallError` on failure.

The thread MUST be in `Stopped` state, or fault-blocked awaiting a fault-handler
reply (`BlockedOnFault`) — the latter lets a bound fault handler advance the PC
or otherwise edit the faulting thread before replying (see
[`docs/fault-handling.md`](../../../docs/fault-handling.md)). A write to a thread a stop left in a
cancelled fault or upcall delivery takes effect when the handler of the delivery the next start
makes resumes it; that delivery's message still reports the fault as taken
([`SYS_THREAD_STOP`](#sys_thread_stop-20)). A thread blocked in a syscall in any
other state, which `SYS_THREAD_READ_REGS` reads, is refused with `InvalidState`: the syscall's
return still writes the frame. So is a thread an address-space hold stopped, which resumes its
delivery or syscall at the release ([`SYS_ASPACE_HOLD`](#sys_aspace_hold-71)). The kernel sanitizes
the frame per architecture ([arch-interface.md](arch-interface.md) § `trap_frame` —
`arch::current::trap_frame`): a non-user instruction pointer (on x86-64, also a non-user
stack pointer) is rejected with `InvalidArgument`; x86-64 forces ring-3 selectors and
clears privileged RFLAGS bits; RISC-V discards the supplied `sstatus` and resumes the thread
with the value a first entry gets (SPIE set; SPP, SIE, SUM, and MXR clear; FS and VS Off). The
thread's next switch-in sets FS and VS Clean when the thread uses F, D or V, so it resumes with its
state live; a thread that has not used them resumes with them Off, and its first F/D/V
instruction traps and makes its state live.

A thread stopped while it runs on another CPU is `Stopped` from the stop's commit, but it executes
until that CPU deschedules it, so the call refuses it with `InvalidState` until it is `current` on
no CPU with its last register save published; the access then runs under the target's scheduling
lock, which every dispatch, start, and stop takes. The stop call that stopped the thread returns
only once it has left its CPU with its save published (see
[`SYS_THREAD_STOP`](#sys_thread_stop-20)), except a restarted
stopper's call whose slot no longer names the target, so a caller that issues this after its own
stop returns is not refused for this reason. A fault-blocked thread is accessed once it is
`current` on no CPU with its save published; a call that finds it still switching out waits for
that switch to finish.

**Capability requirement:** `thread_cap` MUST have Control rights.

**Errors:** `InvalidCapability`, `InsufficientRights` (cap lacks Control), `InvalidState`
(thread neither stopped and descheduled nor fault-blocked, a thread blocked in a syscall
included, or stopped by an address-space hold), `InvalidArgument` (buffer too small, null
pointer, no register frame, or illegal register values), `InvalidAddress` (buffer outside
the user range, or a fault on it that is unhandled; restartable, § Restartable Syscalls).

---

### `SYS_THREAD_READ_MEM` (60)

Copy bytes from the address space a thread executes in into a caller-supplied buffer.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `thread_cap` | Thread capability (Control rights) |
| 1 | `va` | Source address in the thread's address space |
| 2 | `buf_ptr` | Destination buffer in the caller's address space |
| 3 | `len` | Byte count, `1..=MAX_THREAD_MEM_COPY` (4096) |

**Return:** `rax`/`a0`: `len` on success; `SyscallError` on failure.

The thread need not be stopped: the copy reads the thread's address space, not the thread, so a
debugger stops the thread (and the space's other threads) for a view no store of theirs changes
mid-copy ([docs/fault-handling.md § Debugging](../../../docs/fault-handling.md#debugging)). The
kernel pins the address space while the thread is not `Exited`, then, under the space's page-table
lock, checks that every page of `[va, va + len)` is mapped by a 4 KiB user leaf of normal memory and
copies the range into the CPU's syscall scratch buffer (`syscall::scratch`), all of it or none; the
lock keeps an unmap from running between the check and the copy. It then copies the scratch buffer
to `buf_ptr`. Pages are read
through the kernel's mapping of their frames, so the thread's own read permission does not gate the
read (an execute-only page reads). A page that is not present fails the call: the kernel does not
fault a page in, and the target's pager is not asked. Device memory (an uncacheable mapping, such as
an `SYS_MMIO_MAP` one, which `SYS_MEM_PROTECT` leaves uncacheable) is refused, since its frame need
not be RAM the kernel's mapping covers, and so is a page whose frame lies at or above the top of
RAM, which that mapping does not cover. On an error the buffer's contents are unspecified.

**Capability requirement:** `thread_cap` MUST have Control rights. Read access needs `CONTROL`, not
`OBSERVE`, because the space's memory holds whatever the process keeps, which register state does
not ([docs/capability-model.md § Thread](../../../docs/capability-model.md#thread)).

**Errors:** `InvalidCapability`, `InsufficientRights` (cap lacks Control), `InvalidState` (the
thread has exited, has no address space, or its address space's teardown has begun),
`InvalidArgument` (`len` 0 or above `MAX_THREAD_MEM_COPY`), `InvalidAddress` (`[va, va + len)` or
the buffer not wholly in the user range, a page of the range not present, mapped by
no 4 KiB leaf, device memory, or above the top of RAM, the buffer on a page of device memory or
above the top of RAM, which the kernel copies only through its map of RAM, or a fault on the buffer
that is unhandled; restartable, § Restartable Syscalls).

---

### `SYS_THREAD_WRITE_MEM` (61)

Copy bytes from a caller-supplied buffer into the address space a thread executes in.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `thread_cap` | Thread capability (Control rights) |
| 1 | `va` | Destination address in the thread's address space |
| 2 | `buf_ptr` | Source buffer in the caller's address space |
| 3 | `len` | Byte count, `1..=MAX_THREAD_MEM_COPY` (4096) |
| 4 | `flags` | `THREAD_MEM_TEXT` (bit 0), or 0; every other bit is refused |

**Return:** `rax`/`a0`: 0 on success; `SyscallError` on failure.

The kernel copies the buffer into the CPU's syscall scratch buffer (`syscall::scratch`) first,
then pins the address space as
`SYS_THREAD_READ_MEM` does and, under the space's page-table lock, checks every page of
`[va, va + len)` before it writes any: each MUST be mapped by a 4 KiB user leaf of normal memory
whose frame lies below the top of RAM, and either writable by the thread, or read-only with
`THREAD_MEM_TEXT` set, mapped through a capability that carried WRITE or EXECUTE, and the page's
frame mapped exactly once across every address space and not marked as shared text (§ `SYS_MEM_MAP`
(16), `MAP_SHARED_TEXT`). The write is all or nothing. A read-only
page needs the flag so that a write to text, such as a software breakpoint, is asked for; a
mapping capability with WRITE or EXECUTE, since one with neither (a firmware table, a page lent
read-only) gave its holder no right to change or run what the page holds (see
[memory-internals.md § Leaf Grant](memory-internals.md#leaf-grant)); and its frame mapped once and
unmarked, since a frame mapped elsewhere too may be another process's text or data, and a marked
frame is text its mapper shares with any process that maps it later, which the write would change
through this thread's capability. procmgr's ELF loader maps text through an Execute-bearing
capability ([services/procmgr/README.md](../../../services/procmgr/README.md) § Responsibilities),
so the text of a process whose image is its own, a private or pinned one, takes the write. Text a
process shares with the other instances of its binary carries the shared-text mark memmgr maps it
with and refuses it, however many instances map it, until memmgr gives the process a copy of its own
of the page (`MAKE_PRIVATE`), and its read-only data
segments, mapped through Map-only capabilities, refuse it always. The frame is
written through the kernel's mapping of it; the thread's mapping is not changed, so W^X holds for
every user mapping. Every write synchronises instruction fetch on every CPU before the call returns,
whatever the target's leaves grant, since a writable page's frame may be mapped executable elsewhere
([memory-model.md § Instruction-Fetch
Coherence](../../../docs/memory-model.md#instruction-fetch-coherence)).

A thread of the space that runs during the write may run or read old or new bytes, and on x86-64 a
thread running on another CPU may run an instruction it had fetched before the write; a debugger
stops the space's threads around a text write
([docs/fault-handling.md § Debugging](../../../docs/fault-handling.md#debugging)).

**Capability requirement:** `thread_cap` MUST have Control rights.

**Errors:** `InvalidCapability`, `InsufficientRights` (cap lacks Control, or a page is read-only
and `THREAD_MEM_TEXT` is clear or its mapping capability carried neither WRITE nor EXECUTE),
`InvalidState` (the thread has exited, has no address space, or
its address space's teardown has begun, or a read-only page's frame is mapped more than once or
marked as shared text),
`InvalidArgument` (`len` 0 or above `MAX_THREAD_MEM_COPY`, or an undefined `flags` bit),
`InvalidAddress` (as for `SYS_THREAD_READ_MEM`; a fault on the buffer is restartable,
§ Restartable Syscalls).

---

### `SYS_THREAD_LIST_PAGES` (67)

List the mapped user pages of the address space a thread executes in, with each page's protection,
as runs of pages. A core writer calls it to find what a dump holds
([docs/fault-handling.md § Debugging](../../../docs/fault-handling.md#debugging)).

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `thread_cap` | Thread capability (Control rights) |
| 1 | `start` | Page-aligned first address to list, at most the top of the user half |
| 2 | `runs_ptr` | Destination array of `PageRun` in the caller's address space |
| 3 | `max_runs` | Runs the array holds, `1..=MAX_PAGE_RUNS` (128) |

**Return:** `rax`/`a0`: the number of runs written; `rdx`/`a1`: the resume address, the first
address the call did not list; `SyscallError` on failure.

A `PageRun` (`abi/syscall`, `#[repr(C)]`) is three `u64`s: `va`, the first page's address;
`pages`, at least 1; and `prot`, the protection every page of the run has. `prot` carries
`PAGE_RUN_READ` (bit 0), `PAGE_RUN_WRITE` (bit 1) and `PAGE_RUN_EXECUTE` (bit 2), the bits of
`MAP_READ`, `MAP_WRITABLE` and `MAP_EXECUTABLE`, as the thread's leaf grants them; and
`PAGE_RUN_NO_COPY` (bit 3) for a page `SYS_THREAD_READ_MEM` refuses (device memory, or a frame at
or above the top of RAM), whose bytes a core writer leaves out. No physical address is reported.

The kernel pins the address space as `SYS_THREAD_READ_MEM` does, then, under the space's page-table
lock, walks the page table from `start` toward the top of the user half in ascending address order
and builds the runs in the CPU's syscall scratch buffer (`syscall::scratch`): a present 4 KiB user
leaf (on riscv64, each page of a NAPOT group; each page of a large leaf) that follows the open run's
last page with its protection extends that run, and any other opens one. The walk examines at most
`PAGE_SCAN_BUDGET` (4096) page-table entries, at any level, a call, each page of a large leaf
counting as one, as the 4 KiB leaf it stands for would ([docs/limits.md](../../../docs/limits.md)),
so the lock is held for a bounded time, and it stops
early when a page needs a run past `max_runs`. The kernel then copies the runs to `runs_ptr`, and
only after that copy writes the resume address. The resume address is the page the call stopped
at, the start of the table span the budget stopped before, or the top of the user half once the
walk has reached it; a call that returns no run below the top has spent its budget on unmapped
space. A caller lists a whole space by calling again from each resume address until a call returns
no run and its own `start`, which only a call at the top does. Runs are written in ascending
address order and two runs of one call are never adjacent with one protection; the last run of one
call and the first of the next may be, and a caller joins them.

The thread need not be stopped. The listing is a snapshot of each page-table entry when the walk
read it, and a space whose threads run, or whose mappings change, between calls can list a layout
no single instant held; a core writer stops the space's threads first.

**Capability requirement:** `thread_cap` MUST have Control rights, as for `SYS_THREAD_READ_MEM`:
the layout belongs to the space, not to the thread.

**Errors:** `InvalidCapability`, `InsufficientRights` (cap lacks Control), `InvalidState` (as for
`SYS_THREAD_READ_MEM`), `InvalidArgument` (`max_runs` 0 or above `MAX_PAGE_RUNS`),
`InvalidAddress` (`start` not page-aligned or above the top of the user half, the array
not wholly in the user range or on a page of device memory or above the top of RAM, or a fault
on it that is unhandled; restartable, § Restartable Syscalls).

---

### `SYS_THREAD_READ_EXT_REGS` (68)

Copy part of a stopped or blocked thread's extended register state (floating point, SIMD and
vector) into a caller-supplied buffer.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `thread_cap` | Thread capability (Observe rights) |
| 1 | `offset` | Byte offset into the state's image |
| 2 | `buf_ptr` | Destination buffer in the caller's address space |
| 3 | `len` | Byte count, `1..=MAX_THREAD_MEM_COPY` (4096) |

**Return:** `rax`/`a0`: the bytes copied, `min(len, size - offset)`, or 0 for an `offset` at or past
the image's end; `rdx`/`a1`: `size`, the image's size in bytes; `SyscallError` on failure.

The image is the thread's extended-state save area, which every switch-out of a thread that used
the state writes. On x86-64 it is the XSAVE area, in standard format, for the components of
`EXT_REGS_X86_64_XCR0` (x87, SSE and AVX): `xmm`*i* at byte 160 + 16*i*, `XSTATE_BV` at 512, and
the upper halves of `ymm`*i* at 576 + 16*i*, 832 bytes in all (Intel SDM Vol. 1 § 13.4); a
component whose `XSTATE_BV` bit is clear holds its initial value whatever its bytes say, apart from
`MXCSR` (bytes 24..28), which the image always holds (Intel SDM Vol. 1 § 13.7 and § 13.8.1). On
riscv64 it is `f0`..`f31` from `EXT_REGS_RISCV64_F0_OFFSET`, then `fcsr`, `vstart`, `vl`, `vtype`
and `vcsr` as one `u64` each at their `EXT_REGS_RISCV64_*` offsets, then `v0`..`v31` from
`EXT_REGS_RISCV64_V0_OFFSET`, `vlenb` bytes each, so `size` is that offset plus 32 `vlenb`, and
`vlenb` is a 32nd of the bytes past it. Thread creation writes the initial state into the area, so
a thread that has not used the state reads that state, which its first load starts from: on x86-64
`XSTATE_BV` 0 (every component initial), the x87 control word 0x037F, `MXCSR` 0x1F80 (every SIMD
floating-point exception masked; XRSTOR loads `MXCSR` whatever `XSTATE_BV` holds), and every other
byte zero; on riscv64 every byte zero (`fcsr` 0, `vl` 0 and `vtype` 0). The image holds nothing but
the thread's own register state. The image is read in parts because riscv64's grows with `VLEN`
past what one call copies.

The thread MUST be held still as for `SYS_THREAD_READ_REGS`: `Stopped` and `current` on no CPU
with its last save published, or `Blocked` (fault-blocked, or blocked in a syscall), which the call
waits to finish switching out; the state it was held in is reported by `SYS_THREAD_READ_REGS`, not
here. The kernel copies the requested bytes into the
CPU's syscall scratch buffer under the target's scheduling lock, then copies them to `buf_ptr` and
writes `size` only after that copy.

**Capability requirement:** `thread_cap` MUST have Observe rights, as for `SYS_THREAD_READ_REGS`:
the state is register state.

**Errors:** `InvalidCapability`, `InsufficientRights` (cap lacks Observe), `InvalidState` (thread
neither stopped and descheduled nor blocked), `InvalidArgument` (`len` 0 or above
`MAX_THREAD_MEM_COPY`, or the thread has no save area), `InvalidAddress` (the buffer not
wholly in the user range or on a page of device memory or above the top of RAM, or a fault on it
that is unhandled; restartable, § Restartable Syscalls).

---

### `SYS_THREAD_SET_FAULT_HANDLER` (32)

Bind (or clear) the per-thread fault-handler endpoint for the fault classes a mask selects. A
kernel-unresolvable fault on the target thread is delivered as a synchronous, kernel-originated
IPC to the receiver of its class's endpoint, suspending the thread until the handler replies; with
no handler bound for its class the fault takes its unhandled outcome: the thread is killed, or a
restartable syscall's copy fails with `InvalidAddress`
([Restartable Syscalls](#restartable-syscalls)), and an upcall is not posted or is dropped. See
[`docs/fault-handling.md`](../../../docs/fault-handling.md).

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `thread_cap` | Thread capability (Control rights) — the thread whose handler is set |
| 1 | `endpoint_cap` | `Endpoint` capability, or `0` to unbind |
| 2 | `reserved` | MUST be `0` |
| 3 | `fault_class_mask` | Fault classes bound or unbound: `FAULT_CLASS_ALL`, or a nonzero combination of `FAULT_CLASS_VM`, `FAULT_CLASS_EXCEPTION`, and `FAULT_CLASS_UPCALL`; the classes left out keep their bindings |

**Return:** `rax`/`a0`: 0 on success; `SyscallError` on failure.

Each selected class's binding takes its own reference on the endpoint object for the binding's
lifetime; that class's rebinding or unbinding, or thread destruction, releases it (see
[fault-handling.md](../../../docs/fault-handling.md) § Liveness). The target Thread and the endpoint
are pinned for the call
([capability-internals.md](capability-internals.md#storage-hybrid-radix-directory) § Storage: Hybrid
Radix Directory), so a concurrent delete of either one's last capability frees it only after the
binding is published. A class's endpoint and badge are published as one unit under the target
thread's `sched_lock`; fault delivery reads them once under the same lock and pins the endpoint
until the faulting thread parks, so a concurrent rebind or unbind neither pairs one binding's
endpoint with another's badge nor frees the endpoint mid-delivery, and a delivery that finds the
binding cleared leaves the fault unhandled (the thread is killed, or a restartable syscall's copy
fault fails the syscall with `InvalidAddress`, § Restartable Syscalls, or, for the upcall class,
the upcall is dropped and the thread continues)
([capability-internals.md](capability-internals.md#kernel-object-reference-counting) § Kernel Object
Reference Counting). A change of a class's binding (an unbind, or a bind to another
endpoint or with another badge) cancels the fault delivery of that class in flight through the
binding it replaces, unless a
reply or another cancellation claimed it first: a queued fault message is withdrawn, a handler that
received it finds no pending reply (`SYS_IPC_REPLY` fails with `InvalidCapability`), and the
faulting thread delivers the fault again under the binding current when it next runs, the fault
being unhandled when none is bound. The call returns once the delivery is cancelled, waiting, with
interrupts enabled, for a faulting thread that read the old binding to commit its park. A bind to
the same endpoint with the same badge cancels nothing (see
[fault-handling.md](../../../docs/fault-handling.md) § Delivery, Resume, and Kill). Binding requires
only a valid `Endpoint` cap — `Control` on the thread is the authority; the endpoint cap names where
the thread's faults are delivered and, by its derivation badge (`0` for an unbadged cap), how they
are attributed: the fault message carries that badge, which the binder cannot choose. The kernel
synthesizes fault delivery via the binding and distributes no send capability to the endpoint, so a
handler that hands out no `SEND` to it receives `FAULT_LABEL` only from the kernel; a handler that
also serves clients on that
endpoint attributes the message by badge, with the guarantees of an ordinary send's badge (see
[fault-handling.md](../../../docs/fault-handling.md) § Security).

Page faults (`FAULT_KIND_VM`), the faults of a restartable syscall's user copy among them
(§ Restartable Syscalls), are routed to the handler of `FAULT_CLASS_VM`, and other
kernel-unresolvable ring-3 exceptions (`FAULT_KIND_EXCEPTION`) to the handler of
`FAULT_CLASS_EXCEPTION`, and posted upcalls (`FAULT_KIND_UPCALL`) to the handler of
`FAULT_CLASS_UPCALL` (§ `SYS_THREAD_POST_UPCALL`); a handler bound for several classes dispatches on
the fault kind and replies `FAULT_REPLY_KILL` for kinds it does not handle (see
[fault-handling.md](../../../docs/fault-handling.md) § Fault-Handler Binding and
§ Implementation Status).

**Capability requirement:** `thread_cap` MUST have Control rights; `endpoint_cap`
(when non-zero) MUST refer to an `Endpoint`.

**Errors:** `InvalidArgument` (`reserved` nonzero, or `fault_class_mask` zero or with a bit no
class defines; checked first), `InvalidCapability` (bad thread or endpoint cap),
`InsufficientRights` (thread lacks Control).

---

### `SYS_THREAD_GET_FAULT_HANDLER` (56)

Read a thread's fault-handler binding for one fault class (see
[fault-handling.md](../../../docs/fault-handling.md) § Fault-Handler Binding).

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `thread_cap` | Thread capability (Control rights) |
| 1 | `class` | Exactly one class bit: `FAULT_CLASS_VM`, `FAULT_CLASS_EXCEPTION`, or `FAULT_CLASS_UPCALL` |

**Return:** `rax`/`a0`: `1` when the class is bound, `0` when it is not, or a `SyscallError`;
on success `rdx`/`a1` carries the bound badge (`0` when unbound).

The class's endpoint and badge are read once under the target thread's `sched_lock`, where the
binders publish them, so the badge is the one bound with the endpoint the flag reports. The call
creates no capability and returns no endpoint or kernel address; the badge is the derivation badge
of the cap a binder bound or the copy of one (see
[cross-boundary-disclosure.md](cross-boundary-disclosure.md)).

**Capability requirement:** `thread_cap` MUST have Control rights.

**Errors:** `InvalidArgument` (`class` is not exactly one class bit; checked first),
`InvalidCapability` (bad thread cap), `InsufficientRights` (the cap lacks Control).

---

### `SYS_THREAD_INHERIT_FAULT_HANDLER` (57)

Copy one thread's fault-handler bindings, per class, onto another (see
[fault-handling.md](../../../docs/fault-handling.md) § Fault-Handler Binding and § Inheritance is
userspace policy).

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `dst_thread_cap` | Thread capability (Control rights), the thread bound |
| 1 | `src_thread_cap` | Thread capability (Control rights), the thread whose bindings are copied |
| 2 | `fault_class_mask` | Classes copied, as for `SYS_THREAD_SET_FAULT_HANDLER` |

**Return:** `rax`/`a0`: 0 on success; `SyscallError` on failure.

For each selected class the destination is bound to the source's endpoint with the source's badge,
or unbound where the source has none. The source's bindings are read once under its `sched_lock`,
each endpoint pinned there by a reference that becomes the destination binding's own, and the
destination's are published under its `sched_lock` as `SYS_THREAD_SET_FAULT_HANDLER` publishes
them, with the same cancellation of a delivery in flight under a changed binding. A copy from a
thread onto itself changes nothing. The binder needs no capability to the endpoint.

**Capability requirement:** both thread caps MUST have Control rights.

**Errors:** `InvalidArgument` (refused `fault_class_mask`; checked first), `InvalidCapability`
(a bad thread cap), `InsufficientRights` (a thread cap lacks Control).

---

### `SYS_THREAD_POST_UPCALL` (58)

Post an asynchronous upcall to a thread, delivered to the receiver of its `FAULT_CLASS_UPCALL`
binding at the thread's next delivery point (see
[fault-handling.md](../../../docs/fault-handling.md) § Asynchronous Upcalls).

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `thread_cap` | Thread capability (Upcall rights; Control rights too for `UPCALL_ANY_INSTRUCTION`) |
| 1 | `cookie` | Delivered uninterpreted as the upcall message's data word 1 |
| 2 | `flags` | `0`, or `UPCALL_ANY_INSTRUCTION` to deliver at an interrupt's return to user mode as well as at a syscall's return |

**Return:** `rax`/`a0`: 0 on success; `SyscallError` on failure.

The post makes the upcall pending on the thread, written under the thread's `sched_lock` with its
cookie and flag. Unless the thread masks upcalls (§ `SYS_THREAD_SET_UPCALL_MASK`), a block of the
thread in a blocking syscall other than `SYS_IPC_CALL` is cancelled as `SYS_THREAD_STOP` cancels
it, and the thread is woken: the syscall returns `Interrupted` and the upcall is delivered at its
return. A park the thread commits after the post is refused the same way, and a call's park in
either phase is neither cancelled nor refused, so the upcall is delivered at the call's return. A
fault or upcall delivery in progress is left to resolve (see
[thread-lifecycle-and-sleep.md](thread-lifecycle-and-sleep.md) § Upcall Cancel-and-Wake
Protocol). Otherwise an `UPCALL_ANY_INSTRUCTION` post prods a CPU that runs the thread, so the
thread reaches an interrupt's return. The delivery is a fault delivery of
`FAULT_KIND_UPCALL`, data words `[kind, cookie, point, ip]`, with `point` `UPCALL_POINT_SYSCALL` or
`UPCALL_POINT_INTERRUPT`; any reply resumes the thread, and a decline or a cancellation drops the
upcall.

**Capability requirement:** `thread_cap` MUST have Upcall rights, and Control rights as well for
`UPCALL_ANY_INSTRUCTION`.

**Errors:** `InvalidArgument` (a `flags` bit other than `UPCALL_ANY_INSTRUCTION`; checked first),
`InvalidCapability` (bad thread cap), `InsufficientRights` (a right above is missing),
`InvalidState` (the thread is `Created` or `Exited`, or has no handler bound for
`FAULT_CLASS_UPCALL`), `QueueFull` (an upcall is already pending on the thread).

---

### `SYS_THREAD_SET_UPCALL_MASK` (59)

Set or clear the calling thread's upcall mask (see
[fault-handling.md](../../../docs/fault-handling.md) § Asynchronous Upcalls).

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `masked` | `1` to mask upcalls, `0` to unmask them |

**Return:** `rax`/`a0`: the previous mask (`0` or `1`); `SyscallError` on failure.

While the mask is set a posted upcall stays pending, is not delivered, and cancels no block of the
thread. Clearing the mask delivers a pending upcall at this syscall's return. The mask is written
under the thread's own `sched_lock`, where a post and a park commit read it.

No capability is required — this syscall acts on the calling thread implicitly.

**Errors:** `InvalidArgument` (`masked` is neither `0` nor `1`).

---

### `SYS_THREAD_SLEEP` (46)

Block the calling thread for a bounded duration. The timer wakes it at the deadline.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `ms` | Sleep duration in milliseconds; `0` returns immediately |

**Return:** `rax`/`a0`: 0 on wake, and also 0 at once, without sleeping, when a
pending coalesced wake refuses the park (see
[thread-lifecycle-and-sleep.md](thread-lifecycle-and-sleep.md) § `sys_thread_sleep` and the
Plain-Sleep Path), so a caller that needs the full duration re-checks elapsed time;
`SyscallError` on failure.

No capability is required — this syscall acts on the calling thread implicitly.

**Errors:** `InvalidCapability` (no current thread), `Interrupted` (the thread was stopped, or
interrupted by an upcall, before or during the sleep, unless the timer had already claimed its
elapsed deadline). The kernel's sleep list has no capacity to exhaust, so a sleep never fails for
room ([thread-lifecycle-and-sleep.md §
Sleep List Invariants](thread-lifecycle-and-sleep.md#sleep-list-invariants), invariant 4).

---

### `SYS_THREAD_BIND_NOTIFICATION` (47)

Register a death observer on a thread. When the target exits or faults terminally, the
kernel posts the two-word entry `(exit_reason, correlator)` to the bound event queue: the full
`u64` exit reason as the payload word and the full `u64` correlator as the tag word
(§ `SYS_EVENT_POST` (5)).

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `thread_cap` | Thread capability (Control rights) to observe |
| 1 | `eventq_cap` | Event queue capability (Post rights) the death notification is posted to |
| 2 | `correlator` | Caller-chosen `u64` routing tag, delivered unchanged as the tag word |

**Return:** `rax`/`a0`: 0 on success; `SyscallError` on failure. If the target has
already exited, the retained reason is delivered immediately and the call still returns 0.

**Lifetime:** a binding holds a reference on the event queue object from the bind until the
target thread is destroyed (its Thread object freed), so deleting every capability to the queue
leaves it live: the death post still reaches it, and the queue is freed after the post, when the
thread's teardown releases the binding's reference. A bind onto an already-exited thread posts at
once and holds no reference
([capability-internals.md](capability-internals.md#kernel-object-reference-counting) § Kernel
Object Reference Counting).

**Capability requirements:** `thread_cap` (Control), `eventq_cap` (Post).

**Observer nodes:** each live binding holds one death-observer node of `eventq_cap`'s pool
(§ `SYS_CAP_CREATE_EVENT_Q` (9), argument 2) until the target thread is destroyed; a bind onto an
already-exited thread takes none.

**Errors:** `InvalidCapability`, `InsufficientRights` (thread lacks Control or event
queue lacks Post), `OutOfMemory` (the event queue has no free observer node), `QuotaExceeded`
(the event queue's reference count is at its 2^30 ceiling).

---

## Wait Set Syscalls

### `SYS_WAIT_SET_ADD` (26)

Add an IPC primitive to a wait set.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `wait_set_cap` | Wait set capability (Modify rights) |
| 1 | `source_cap` | Capability to an endpoint, notification, or event queue |
| 2 | `badge` | Opaque u64 returned to the caller when this source is ready |

**Return:** `rax`/`a0`: 0 on success; `SyscallError` on failure.

The `badge` is chosen by the caller to identify the source in a subsequent
`SYS_WAIT_SET_WAIT` result. The kernel does not interpret it.

The member holds no reference on the source, so the set does not keep the source allocated: when
the source's last capability goes, its teardown removes the member, with any readiness it had
queued, and the member's slot takes a new add. When the set's last capability goes first, the
source leaves it and can be added to another set (see [ipc-internals.md](ipc-internals.md)
§ Wait Set Add/Remove).

**Capability requirements:** `wait_set_cap` (Modify), `source_cap` (the receive-side
right matching its type: Receive on an Endpoint, Wait on a Notification, Recv on an
EventQueue).

**Errors:** `InvalidCapability`, `InsufficientRights` (wait set lacks Modify, or source
lacks Receive/Wait/Recv), `InvalidArgument` (every member slot of the wait set's capacity is
occupied, or source already in a wait set).

---

### `SYS_WAIT_SET_REMOVE` (27)

Remove a previously added source from a wait set.

A member needs no removal for its source to be freed: when the source's last capability goes, its
teardown removes the member (`SYS_WAIT_SET_ADD`). A removal names its source through a capability,
which keeps that source allocated for the call, so it never reaches a freed one.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `wait_set_cap` | Wait set capability (Modify rights) |
| 1 | `source_cap` | Capability identifying the source to remove |

**Return:** `rax`/`a0`: 0 on success; `SyscallError` on failure.

**Capability requirements:** `wait_set_cap` (Modify).

**Errors:** `InvalidCapability` (bad cap, or source not in this wait set),
`InsufficientRights` (wait set lacks Modify).

---

### `SYS_WAIT_SET_WAIT` (28)

Block until any member of the wait set becomes ready, with an optional bounded wait.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `wait_set_cap` | Wait set capability (Wait rights) |
| 1 | `timeout_ms` | Wait policy: the sentinels of `SYS_EVENT_RECV` |

| Value | Behaviour |
|---|---|
| `0` | Block until a member is ready |
| `u64::MAX` (`WAIT_TRY_ONCE`) | Non-blocking try-once: return a ready member's badge, or `WouldBlock` at once |
| `1 ..= MAX-1` | Block until a member is ready or `timeout_ms` ms elapse, then return `WouldBlock` (at timer-tick granularity; a badge is any `u64`, so no in-band value marks the expiry) |

**Return:**

- `rax`/`a0`: 0 on success; `SyscallError` on failure
- `rdx`/`a1`: badge of the ready source (valid on success)

Only one ready source is returned per call (wake-one semantics). If multiple sources
are ready simultaneously, subsequent calls return them in turn without blocking, a
source that stays ready again after the others (see
[ipc-internals.md](ipc-internals.md) § Multiple Ready Sources).

Any number of threads may wait on one wait set. They queue in arrival order, and each
arrival of work on a member (a call queued on an endpoint, an entry posted to an event queue,
a send to a notification that wakes no direct waiter) wakes the longest-waiting one with that
member's badge; the others stay parked. A wake hands that one arrival to that one thread, and
no other thread is woken for it: if the woken thread does not take the work (it is stopped or
destroyed after the wake, or receives from another source first), the work stays ready on
the set, and the next thread to enter the wait, or the thread the next arrival on any member
wakes, is returned it. A pool whose other threads are all parked leaves that work untaken
until one of those happens (see [ipc-internals.md](ipc-internals.md) § Wait Set Readiness
Model, P1).

The badge names a source that was ready when the wait returned, or when its readiness
woke the caller; a source whose readiness lapsed before the call (an endpoint whose
queued sender was stopped or destroyed, a notification a direct wait drained) is not
returned for it, nor a source freed while it was a member, whose member went with it. Readiness can
still lapse between the return and the caller's receive on the source, so that receive can find
nothing: the badge reserves nothing, and another thread waiting on the same set can take what made
the source ready. A source stays queued on the set while it is ready, so a wait by another thread
before the first one receives returns the same source (see [ipc-internals.md](ipc-internals.md) §
Wait Path and § Wait Set Readiness Model, P2).

**Capability requirement:** `wait_set_cap` must have Wait rights.

**Errors:** `InvalidCapability`, `InsufficientRights` (cap lacks Wait), `Interrupted` (the
caller was stopped or interrupted by an upcall, or the wait set was destroyed while the caller
waited), `WouldBlock` (a try-once found no member ready, or a bounded wait elapsed).

---

## Interrupt Syscalls

### `SYS_IRQ_ACK` (29)

Acknowledge a hardware interrupt line after handling, through the capability's own binding.
Re-enables the line at the interrupt controller once no binding on it owes an acknowledgement.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `irq_cap` | Interrupt capability for the line to acknowledge |

**Return:** `rax`/`a0`: 0 on success; `SyscallError` on failure.

The kernel masks the interrupt line before delivering to the bindings on it, and marks every
binding as owing an acknowledgement (see [docs/architecture.md](../../../docs/architecture.md)
— Driver Model, and § `SYS_IRQ_REGISTER`). The driver must call `SYS_IRQ_ACK` to re-enable the
line. `SYS_IRQ_ACK` clears the acknowledgement owed by the binding of `irq_cap`'s own object (each
copy of an Interrupt capability is an object of its own), and unmasks the line only when no
binding on it owes one, so a shared line is re-enabled once every receiver signalled since the
last unmask has acknowledged. A new binding owes from the start, so the driver's first
`SYS_IRQ_ACK` after registering is what lets the line deliver. An acknowledgement is
idempotent: a repeated one, or one with no delivery since the last (a driver's timeout-wake
acknowledgement), clears nothing and unmasks only when no binding owes; with a single binding
on the line it unmasks whether or not an interrupt has been delivered since. Through an object
with no binding (never registered) the call changes nothing and returns 0: deleting a bound
Notification's capabilities leaves the binding, which still owes its acknowledgements
(§ `SYS_IRQ_REGISTER`, Unbind). A message-signaled target (§ `SYS_IRQ_MSG_ALLOC`) is never masked,
so through its capability the call changes nothing and returns 0.

**Capability requirement:** `irq_cap` MUST be a valid interrupt capability for the
specific line.

**Errors:** `InvalidCapability`, `InsufficientRights` (cap lacks Notify),
`InvalidArgument` (cap covers more than one line).

---

### `SYS_IRQ_REGISTER` (30)

Bind a notification to a hardware interrupt line through an Interrupt capability. When the
interrupt fires, the kernel delivers it by ORing a notification bit into every notification
bound to the line.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `irq_cap` | Interrupt capability for the line to register |
| 1 | `notification_cap` | Notification capability (Notify rights) to notify on interrupt |
| 2 | `mode` | The line's trigger and polarity: `IRQ_MODE_LEVEL` (bit 0, level-triggered; clear, edge) and `IRQ_MODE_ACTIVE_LOW` (bit 1, asserts low; clear, high), from `abi/syscall`; 0 is edge-triggered, active-high |

**Return:** `rax`/`a0`: 0 on success; `SyscallError` on failure.

The binding lives in `irq_cap`'s own object: a copy or derivation of an Interrupt capability
references a fresh object over the same line (see
[capability-model.md](../../../docs/capability-model.md) § Interrupt), so a line holds one binding
per bound object, up to `MAX_IRQ_BINDINGS` (64), and receivers sharing a wired line each bind
through their own capability.

- **Bind.** Through an object with no binding the call adds one, on a line already routed
  (§ `SYS_IRQ_ROUTE`) and with the mode the route recorded; the route gave the line its CPU and left
  it masked, and it keeps both while a route holder or a binding remains, so every receiver on the
  line is signalled from that CPU. The binding holds a counted reference on the notification's
  object, which keeps the Notification from being freed while the binding names it. The line's
  first binding returns once the delivery running on the line's CPU, if any, has finished, so that
  delivery's mask cannot land after the receiver's first `SYS_IRQ_ACK`. A later binding masks the
  line. Every new binding owes an acknowledgement, so the line stays masked until its receiver's
  first `SYS_IRQ_ACK`.
- **Rebind.** Through an object already bound, the call, which must pass the route's mode,
  rebinds that binding to `notification_cap`'s notification, keeping whether it owes an
  acknowledgement and leaving the line's mask as it is. The binding's reference moves to the new
  notification's object and the replaced notification's is given up, once no delivery can still
  hold it: the call returns once the delivery running on the line's CPU, if any, has finished.
- **Deliver.** Each interrupt marks every binding on it as owing an acknowledgement, masks the
  line, completes at the controller, and then ORs bit 0 into each bound notification. An
  interrupt the controller forwarded before the mask took effect is delivered too, so a receiver
  can be signalled again before it acknowledges. A receiver whose device did not raise the
  interrupt finds nothing in its device's status and acknowledges. The driver MUST call
  `SYS_IRQ_ACK` (see [architecture.md](../../../docs/architecture.md) § Driver Model); the line is
  unmasked once no binding owes.
- **Unbind.** A binding is removed when its Interrupt object is freed (its last capability deleted,
  consumed by a split, revoked through an ancestor, or torn down with its holder's CSpace); the
  removal gives up the binding's reference on its notification's object and waits out the delivery
  running on the line's CPU. Deleting a Notification's capabilities removes no binding: the bindings
  stay, and keep the Notification, until their Interrupt objects rebind or are freed. The line
  is then unmasked if bindings remain and none owes, so a receiver that goes cannot hold a shared
  line masked; with no binding left it stays masked while a route holder remains, and is released at
  its controller once none does (§ `SYS_IRQ_ROUTE`).

A message-signaled target (§ `SYS_IRQ_MSG_ALLOC`) binds through the same call with three
differences. Its CPU and slot were taken at its mint, so it needs no `SYS_IRQ_ROUTE`. It
takes one binding, in mode 0 (a device's message is an edge). It is never masked: each message
ORs bit 0 into the bound notification and completes at the local APIC (x86-64) or needs no
completion (the IMSIC claim, RISC-V), and its `SYS_IRQ_ACK` changes nothing; a driver that must
hold its device's messages off does so at the device, through the device's own interrupt controls,
since devmgr alone writes the MSI-X table and its per-vector masks
([docs/device-management.md](../../../docs/device-management.md#message-signaled-interrupts)
§ Message-Signaled Interrupts). Removing
its binding frees no slot: the target stays the capability's until the capability is gone.

On x86-64 the route programs the line's I/O APIC redirection entry with its mode: bit 15 set
for level-triggered, bit 13 for active-low. A level-triggered entry whose device still asserts at
the unmask delivers again, so an assertion while the line is masked is not lost (see
[docs/device-management.md](../../../docs/device-management.md) § Interrupt Delivery for what an
edge-triggered entry loses on a shared level-triggered line). On RISC-V the line's APLIC
source mode is programmed with it: Edge1 (rising edge), Edge0 (falling edge), Level1
(active-high) or Level0 (active-low). The APLIC in MSI delivery mode clears a source's pending
bit when it forwards it, so the unmask of a level-sensitive source pends it again through
`setipnum_le`, which takes only while the source is still asserted: an assertion held across
the acknowledgements is delivered again, as on x86-64.

**Capability requirements:** `irq_cap` (Notify rights; single-line), `notification_cap`
(Notify rights).

**Errors:** `InvalidCapability`, `InsufficientRights` (a cap lacks Notify),
`InvalidArgument` (IRQ cap covers more than one line, or names an id outside the lines the
discovered interrupt controllers implement: on x86-64 a GSI above the highest an I/O APIC reports,
where the root Interrupt cap spans 32768 GSIs; on RISC-V an id above the highest an admitted APLIC
domain implements, where the root Interrupt cap spans 32768 ids; or `mode` sets a bit outside
`IRQ_MODE_MASK`, differs from the mode the line is routed in, or is not 0 for a message-signaled
target), `InvalidState` (the line is not routed, § `SYS_IRQ_ROUTE`; an id within those bounds
that no controller implements, an x86-64 GSI between two I/O APICs' ranges, or a RISC-V id between
two domains' ranges or of a domain the boot refused, never is),
`QuotaExceeded` (the notification's object holds as many references as it may
(`REF_COUNT_LIMIT`); the line already holds `MAX_IRQ_BINDINGS` bindings, through other objects; or
a message-signaled target already holds its one binding, through another object). Nothing changes
on an error.

---

### `SYS_IOPORT_BIND` (35)

Bind an IoPort capability to a thread, granting that thread permission to
execute `in`/`out` instructions for the capability's port range via the TSS I/O
Permission Bitmap (IOPB).

**x86-64 only.** On RISC-V this syscall returns `NotSupported`.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `thread_cap` | Thread capability (Control rights) |
| 1 | `ioport_cap` | IoPort capability (Use rights) |

**Return:** `rax`/`a0`: 0 on success; `SyscallError` on failure.

Multiple bindings may be made to the same thread, each authorising a different port range; a
thread records at most `MAX_IOPORT_BINDINGS` (252) bindings, and binding the same
`ioport_cap` object again reuses its record. A bind takes effect at the target's next port
access even when the target is running on another CPU (every CPU's TSS IOPB is invalidated
and reloaded lazily). The thread records each binding against the `ioport_cap`'s object.
When that object is freed, because `ioport_cap` (or the copy it is) was deleted, consumed by
a split, or revoked through an ancestor, the binding is withdrawn from the thread, whose
bitmap is rebuilt from its remaining bindings, and every CPU reloads its TSS IOPB before its
next port access, a CPU running the thread included (see
[capability-model.md](../../../docs/capability-model.md) § IoPort (x86-64 only)).

**Capability requirements:** `thread_cap` (Control rights), `ioport_cap` (Use rights).

**Errors:** `NotSupported` (RISC-V — no I/O ports), `InvalidCapability` (also for a thread
already `Exited`),
`InsufficientRights` (a cap lacks Control/Use), `QuotaExceeded` (the thread already records
`MAX_IOPORT_BINDINGS` bindings through other objects), `OutOfMemory` (the first bind's
binding table, three pages, cannot be taken from the target thread's `CSpace` pool; see
[capability-internals.md](capability-internals.md) § IoPort Bindings).

---

### `SYS_IRQ_SPLIT` (49)

Split an interrupt range capability into two non-overlapping child capabilities at an
IRQ id. The original capability is consumed.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `irq_cap` | Interrupt range capability to split (Notify rights) |
| 1 | `split_at` | IRQ id to split at; `start < split_at < start + count` |

**Return:**

- `rax`/`a0`: capability descriptor for the lower range `[start, split_at)` on success;
  `SyscallError` on failure
- `rdx`/`a1`: capability descriptor for the upper range `[split_at, start+count)` on
  success

Both children inherit the original's rights and are reparented to the original's
derivation parent. The original `irq_cap` is consumed.

**Capability requirement:** `irq_cap` must have Notify rights.

Original revalidation, batched re-linking with both children pinned between batches,
`InvalidState`, and `Interrupted`: as for `SYS_MMIO_SPLIT`.

**Errors:** `InvalidState`, `Interrupted` (per above), `InvalidArgument` (`split_at` outside
`(start, start+count)`), `InvalidCapability`, `InsufficientRights` (cap lacks Notify), `OutOfMemory`
(the caller's `CSpace` pool cannot back the children's bodies or slots), `QuotaExceeded` (caller's
CSpace directory structurally full).

---

### `SYS_IOPORT_SPLIT` (51)

Split an IoPort capability into two non-overlapping child capabilities at a port number.
The original capability is consumed, which withdraws every binding made through it as
§ `SYS_IOPORT_BIND` describes.

**x86-64 only.** On RISC-V this syscall returns `NotSupported`.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `ioport_cap` | IoPort capability to split (Use rights) |
| 1 | `split_at` | Port number to split at; `1 <= split_at <= 0xFFFF` and `base < split_at < base + size` |

**Return:**

- `rax`/`a0`: capability descriptor for the lower range `[base, split_at)` on success;
  `SyscallError` on failure
- `rdx`/`a1`: capability descriptor for the upper range `[split_at, base+size)` on
  success

Both children inherit the original's rights and are reparented to the original's
derivation parent. The original `ioport_cap` is consumed: every binding made through it is
withdrawn from every bound thread (the caller included), its bitmap rebuilt and every CPU's TSS
IOPB invalidated, before the call returns (unless a concurrent syscall pins the object, then when
that syscall releases it). A caller that needs the ports binds a child afterwards.

**Capability requirement:** `ioport_cap` must have Use rights.

Original revalidation, batched re-linking with both children pinned between batches,
`InvalidState`, and `Interrupted`: as for `SYS_MMIO_SPLIT`.

**Errors:** `InvalidState`, `Interrupted` (per above), `NotSupported` (RISC-V — no I/O ports),
`InvalidArgument` (`split_at` 0, `> 0xFFFF`, or outside `(base, base+size)`), `InvalidCapability`,
`InsufficientRights` (cap lacks Use), `OutOfMemory` (the caller's `CSpace` pool cannot back the
children's bodies or slots), `QuotaExceeded` (caller's CSpace directory structurally full).

---

### `SYS_IRQ_MSG_ALLOC` (62)

Mint one message-signaled Interrupt capability: a delivery target a device raises by writing a
message (MSI or MSI-X) rather than by asserting a wired line.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `authority_cap` | Interrupt capability carrying `RIGHTS_IRQ_MINT` |

**Return:** `rax`/`a0`: the new capability's handle on success; `SyscallError` on failure.

The kernel takes a free slot of the next CPU in turn that has one
([arch-interface.md](arch-interface.md) § `interrupts`); the target's id, past every wired line, is
computed from its CPU and slot.
On x86-64 the slot is a device IDT vector of a CPU the kernel's message format can name: with
interrupt remapping off, a CPU whose APIC id is below `0xFF`, the widest a compatibility-format
message address names; with it on, a CPU whose index is below 302, whose device vectors have
remapping handles, and whose APIC id is below `0xFF` unless remapping was turned on with 32-bit
destinations (§ `SYS_IRQ_REMAP`). On RISC-V it is an interrupt identity in the hart's
supervisor-level IMSIC file. Wired lines take their slots
from the same spaces. The call inserts into the caller's `CSpace` an Interrupt capability over
that one id, unbound, carrying `RIGHTS_IRQ_NOTIFY` only, as a derivation child of
`authority_cap`, so revoking the authority deletes it.

The holder reads the message through `SYS_CAP_INFO` (`CAP_INFO_IRQ_MSG_ADDRESS`,
`CAP_INFO_IRQ_MSG_DATA`), programs it into its device, and binds the capability with
`SYS_IRQ_REGISTER` in mode 0 (§ `SYS_IRQ_REGISTER` for how a message-signaled target delivers).
A copy of the capability names the same target. The target is held from the mint until neither
the capability nor any copy of it remains, whether or not it is bound, and is then free for a
later mint.

One call mints one target; a caller needing K targets (a device with K MSI-X vectors) calls K
times. The target's state is the lineage root of the capability the call creates, funded from the
caller's `CSpace` pool and returned there when the last capability to the target is gone; the
kernel reserves nothing per target at boot beyond the CPUs' slot rows
([docs/limits.md](../../../docs/limits.md)), so targets run out only with the CPUs' slots.

The kernel mints the root Interrupt capability with `RIGHTS_IRQ_MINT`
([capability-model.md](../../../docs/capability-model.md) § Interrupt); a minted capability does
not carry it.

**Capability requirement:** `authority_cap` must be an Interrupt capability with Mint rights.

**Errors:** `InvalidCapability` (`authority_cap` names no Interrupt capability),
`InsufficientRights` (it lacks Mint), `QuotaExceeded` (no CPU a message can reach has a free slot;
or the caller's `CSpace` directory is structurally full), `OutOfMemory` (the caller's `CSpace` pool
cannot fund the capability's body or slot; a refill cures it), `InvalidState` (the authority's slot
is held by an in-flight revoke, move, transfer, or range split). Nothing changes on an error.

---

### `SYS_IRQ_ROUTE` (63)

Route a wired interrupt line at its controller, and hold the route through the capability's object.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `irq_cap` | Interrupt capability for one wired line, carrying `RIGHTS_IRQ_MINT` |
| 1 | `mode` | The line's trigger and polarity, as § `SYS_IRQ_REGISTER` argument 2 |

**Return:** `rax`/`a0`: 0 on success; `SyscallError` on failure.

A line not routed is routed in `mode`, masked, to one CPU, the next in turn that the kernel's
current formats can name and that has a free slot ([arch-interface.md](arch-interface.md)
§ `interrupts`). On x86-64 the line's GSI is given a device IDT vector of that CPU and its I/O
APIC redirection entry is programmed: with interrupt remapping off (§ `SYS_IRQ_REMAP`) in the
compatibility format, naming the CPU's APIC id; with it on in the remappable format, naming the
handle of the vector's remapping entry (`CAP_INFO_IRQ_REMAP_ENTRY`; handle bits 14:0 in entry
bits 63:49, the format bit 48, handle bit 15 in bit 11, and the vector kept in bits 7:0, which an
I/O APIC matches against an EOI). On RISC-V the interrupt id's APLIC source is given a target
hart and an interrupt identity in that hart's supervisor-level IMSIC file. `irq_cap`'s own object
becomes the route's holder.

A line already routed in `mode` gains the object as a further holder; through an object that holds
the route already the call changes nothing. The route, and so the line's CPU, slot and mode, lasts
until neither a holder nor a binding remains: a holder holds it until its object is freed (its
last capability deleted, consumed by a split, revoked through an ancestor, or torn down with its
holder's CSpace), and a binding until its own object is (§ `SYS_IRQ_REGISTER`, Unbind). The
release masks the line, frees its slot and forgets its mode, so the next route may take another
CPU and record another mode.

Routing is separate from binding so that the line's target is fixed before any receiver can
unmask it: devmgr routes each line when it carves it from the root Interrupt capability, has the
IOMMU driver write the line's remapping entry, keeps the routed capability, and hands drivers
derivations that bind
([docs/device-management.md](../../../docs/device-management.md#interrupt-delivery)
§ Interrupt Delivery). A line bound and unbound by drivers therefore keeps its target for the
boot.

**Capability requirement:** `irq_cap` must be a single-line Interrupt capability with Mint rights.

**Errors:** `InvalidCapability` (`irq_cap` names no Interrupt capability), `InsufficientRights`
(it lacks Mint), `InvalidArgument` (it covers more than one id, or names a message-signaled
target, or an id no discovered interrupt controller implements: on x86-64 a GSI no I/O APIC
reports, where the root Interrupt cap spans 32768 GSIs; on RISC-V an id outside those an
admitted APLIC domain implements, where the root Interrupt cap spans 32768 ids;
see [arch-interface.md](arch-interface.md) § Module-level constants and free functions; or `mode`
sets a bit outside `IRQ_MODE_MASK`, or differs from the mode the line is routed in),
`QuotaExceeded` (no CPU the current formats can name has a free slot: on x86-64 a device IDT
vector, each CPU having 217, shared with the message-signaled targets on it; on RISC-V an IMSIC
interrupt identity; a slot is freed at its line's release; or the line holds as many holders as it
may). Nothing changes on an error.

---

### `SYS_IRQ_REMAP` (64)

Switch the formats the kernel programs into I/O APIC entries and hands out as message addresses
to those of an IOMMU's interrupt remapping. x86-64 only.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `authority_cap` | Interrupt capability carrying `RIGHTS_IRQ_MINT` |
| 1 | `setting` | `IRQ_REMAP_OFF` (0), `IRQ_REMAP_ON` (1), or `IRQ_REMAP_ON_EXTENDED` (2), from `abi/syscall` |

**Return:** `rax`/`a0`: 0 on success; `SyscallError` on failure.

With remapping off, an I/O APIC entry (§ `SYS_IRQ_ROUTE`) and a message
(`CAP_INFO_IRQ_MSG_ADDRESS`) name their CPU's APIC id and vector in the compatibility formats.
With it on, each names the handle of the remapping entry of its CPU and vector,
`cpu * 217 + (vector - 33)`, and the IOMMU delivers what that entry holds; devmgr reads each
source's entry (`CAP_INFO_IRQ_REMAP_ENTRY`) and has the IOMMU driver write it before a device can
raise the source. A source is then placed only on a CPU whose index is below 302, the CPUs whose
device vectors fit the 16-bit handle; `IRQ_REMAP_ON` also keeps it to APIC ids below `0xFF`, for
a table whose entries hold 8-bit destinations, and `IRQ_REMAP_ON_EXTENDED` does not, for one whose
entries hold 32-bit (x2APIC) destinations.

The switch is taken only while no source exists, no line routed and no message-signaled target
minted, so nothing the kernel programmed or handed out is ever in the other format. devmgr turns
remapping on once the IOMMU driver has enabled the remapping table, before it routes a line or
mints a target; when the switch is refused, it has the driver take the table down again
([docs/device-management.md](../../../docs/device-management.md#iommu-discovery-and-programming)
§ IOMMU Discovery and Programming).

**Capability requirement:** `authority_cap` must be an Interrupt capability with Mint rights.

**Errors:** `InvalidCapability` (`authority_cap` names no Interrupt capability),
`InsufficientRights` (it lacks Mint), `InvalidArgument` (another setting), `InvalidState` (a line
is routed or a message-signaled target is minted), `NotSupported` (RISC-V, where the IOMMU
confines a device's messages to the IMSIC files its domain maps and the kernel programs no
remapping). Nothing changes on an error.

---

## Thread Configuration Syscalls

### `SYS_THREAD_CONFIGURE` (23)

Set the entry point, initial stack pointer, first-argument register, and TLS base for
a thread in the `Created` state. Must be called after `SYS_CAP_CREATE_THREAD` (which
binds the thread's address space and CSpace) and before `SYS_THREAD_START`.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `thread_cap` | Thread capability (Control rights) |
| 1 | `entry` | Virtual address of the thread entry point |
| 2 | `stack_top` | Initial stack pointer (rounded to the entry ABI's stack alignment) |
| 3 | `arg` | Value passed in the first argument register |
| 4 | `tls_base` | Initial TLS base (`fs_base` on x86-64; `tp` on RISC-V) |

**Return:** `rax`/`a0`: 0 on success; `SyscallError` on failure.

The thread must be in the `Created` state; calling on a thread in any other state
returns `InvalidArgument`. The initial trap frame is built on the thread's kernel
stack so the first scheduler switch enters user mode at `entry`.

**Capability requirement:** `thread_cap` must have Control rights.

**Errors:** `InvalidCapability`, `InsufficientRights` (cap lacks Control),
`InvalidArgument` (thread not in the Created state, `entry` or `tls_base` at or above the
user VA top, or `stack_top`, as passed or after rounding to the entry ABI's alignment, above
it; on x86-64 the rounding is `(stack_top & !0xF) - 8`, so a `stack_top` below 16 wraps
above it).

---

## Cross-CSpace Syscalls

### `SYS_CAP_COPY` (24)

Copy a capability from the caller's CSpace into another CSpace, creating a new
derivation tree node (child of the source slot).

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `src_cap` | Capability to copy (source slot in caller's CSpace) |
| 1 | `dst_cspace_cap` | Target CSpace capability (Insert rights) |
| 2 | `dst_slot` | Destination slot index in the target CSpace, or `0` to let the kernel allocate a free slot (slot 0 is permanently null, so it is a safe "kernel picks" sentinel) |
| 3 | `rights_mask` | Rights for the copy; the effective rights are `rights_mask & source_rights` (bits the source lacks are silently masked off, not rejected) |

**Return:** `rax`/`a0`: the destination capability handle (slot index plus generation) on
success; `SyscallError` on failure.

The copy is a derivation (child of `src_cap` in the tree). Both the original and
the copy remain valid. The copy of an `Mmio`, `IoPort`, or `Interrupt` capability references a
fresh object, as for `SYS_CAP_DERIVE`. With `dst_slot == 0` the kernel auto-allocates a free
slot (and returns it); with a non-zero `dst_slot` the cap is placed at that
caller-chosen index — the path init uses to populate well-known slots in new
service CSpaces before starting their threads. This caller-chosen-slot mode
absorbed the former `SYS_CAP_INSERT`, whose number 32 `SYS_THREAD_SET_FAULT_HANDLER` now
reuses.

A high explicit `dst_slot` materialises every intermediate leaf page up to
its own, drawn from the destination's slot-page pool (donor-funded, in
bounded batches outside the heavyweight locks, with interrupts taken between
batches). When the pool cannot cover
the required growth the call fails with `OutOfMemory` before consuming any
pool page. Leaves grown for a placement that then fails — the target slot
turns out to be occupied, or a concurrent pool consumer starves the final
grow — stay behind as ordinary free capacity, and the pool pages they
consumed stay spent (see [capability-internals.md](capability-internals.md) § Storage:
Hybrid Radix Directory).

**Capability requirements:** `src_cap` (any non-null capability; no right is checked),
`dst_cspace_cap` (Insert).

The source is revalidated under the derivation lock before the copy is linked
beneath it (see [capability-internals.md](capability-internals.md) § Global
Derivation Lock): a source a concurrent delete, move, or revoke freed meanwhile
fails with `InvalidCapability`, and one with a `SYS_CAP_REVOKE`, a `SYS_CAP_MOVE`, an IPC
capability transfer, or a range split in flight with `InvalidState`. With a non-zero `dst_slot`, if
every other reference to the
destination CSpace goes while the call is backing the leaves up to that index,
the call reclaims that CSpace and fails with `InvalidCapability`; a caller bound
to it is stopped and the call never returns (see
[capability-model.md](../../../docs/capability-model.md) § "Kill process" pattern).

**Errors:** `InvalidCapability`, `InvalidState` (a `SYS_CAP_REVOKE`, a `SYS_CAP_MOVE`, an IPC
capability transfer, or a range split is in flight on the source), `InsufficientRights` (dst CSpace
lacks Insert), `InvalidArgument` (dst_slot occupied or out of range), `OutOfMemory` (slot-page pool
exhausted, or the dst CSpace pool cannot back an `Mmio`, `IoPort`, or `Interrupt` copy's object),
`QuotaExceeded` (dst CSpace directory structurally full, an `Mmio`, `IoPort`, or `Interrupt`
source's range already has `RANGE_COPY_LIMIT` (2^31 - 1) live copies, or any other source's object
has its reference count at its 2^30 ceiling).

---

### `SYS_CAP_MOVE` (25)

Move a capability from the caller's CSpace into another CSpace (or within its
own). Transfer semantics: the source slot is cleared; the destination inherits
the source's derivation position, including every capability derived from it.
An explicit high `dst_slot` follows `SYS_CAP_COPY`'s growth contract (every
intermediate leaf materialised from the destination's pool; `OutOfMemory`
without consumption when the pool cannot cover it).

The derived children are re-linked under the destination in batches with the
derivation lock released between them (a slot can have arbitrarily many
children; see [capability-internals.md](capability-internals.md) § Move).
Between batches both slots are pinned exactly as a `SYS_CAP_REVOKE` root is,
so the operations listed under `SYS_CAP_REVOKE` refuse them with
`InvalidState`; a `SYS_CAP_REVOKE` on an ancestor still reaches every node.
A concurrent deriver extending the child list faster than it is moved returns
`Interrupted`, leaving the capability live in both slots with the destination
a derived child of the source — a `SYS_CAP_REVOKE` on the source reclaims
it, so nothing is left outside the caller's reach even when the destination
index was auto-allocated. A CSpace whose teardown drain has begun is
draining, and the move treats it as gone (see
[capability-internals.md](capability-internals.md) § Teardown Drain). When the
destination CSpace dies, the move fails with `InvalidState`: the source keeps
the capability and every child, the drain re-linking the migrated children
under the source. When the source CSpace dies, the move completes where it
stands, and the drain re-links the destination and the source's unmigrated
children under the source's parent.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `src_cap` | Capability to move (source slot in caller's CSpace) |
| 1 | `dst_cspace_cap` | Target CSpace capability (Insert rights) |
| 2 | `dst_slot` | Destination slot index in the target CSpace, or `0` to let the kernel allocate a free slot |

**Return:** `rax`/`a0`: the destination capability handle on success;
`SyscallError` on failure.

**Capability requirements:** `src_cap` (any), `dst_cspace_cap` (Insert).

With a non-zero `dst_slot`, if every other reference to the destination CSpace
goes while the call is backing the leaves up to that index, the call reclaims
that CSpace and fails with `InvalidCapability`; a caller bound to it is stopped
and the call never returns (see
[capability-model.md](../../../docs/capability-model.md) § "Kill process" pattern).

**Errors:** `InvalidCapability` (also: an ancestor's revoke freed the
capability while the move was in flight), `InsufficientRights` (dst CSpace
lacks Insert), `InvalidArgument` (dst_slot occupied or out of range),
`OutOfMemory` (slot-page pool exhausted), `QuotaExceeded` (dst CSpace directory
structurally full, or the object's reference count is at its 2^30 ceiling: the destination takes
its reference before the source releases its own), `InvalidState` (a `SYS_CAP_REVOKE`, another
`SYS_CAP_MOVE`, an IPC capability transfer, or a range split is in flight on the source slot; or
the destination slot was freed while the move was in flight — the source keeps the capability),
`Interrupted` (liveness backstop, per above).

---

## Address Space Syscalls

### `SYS_ASPACE_QUERY` (41)

Translate a user virtual address to its mapped physical address.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `aspace_cap` | AddressSpace cap slot (must have `READ` right) |
| 1 | `virt` | Page-aligned virtual address to translate (user half only) |

**Return:** `rax`/`a0`: the mapped physical address on success; negative
`SyscallError` on failure.

**Capability requirement:** `READ` right on the AddressSpace cap, which
`SYS_CAP_CREATE_ASPACE` mints only from a source Memory cap carrying the `Phys`
right, so only a process that may read physical addresses translates its pages.

**Errors:**
- `InvalidAddress` — `virt` is not page-aligned, outside the user half
  (at or above `user_va_top`: `(1 << 47) - 4096` on x86-64, `(1 << 56) - 4096` under
  5-level paging; on riscv64 the active paging mode's boundary, `1 << 38` / `1 << 47` /
  `1 << 56`), or not currently mapped.
- `InvalidCapability` — cap slot is null, wrong type, or the object is gone.
- `InsufficientRights` — cap does not have the `READ` right.

---

### `SYS_ASPACE_BIND_NOTIFICATION` (53)

Bind a terminal-end death observer to an address space. On the first terminal end of the space, a
terminal fault or a `SYS_ASPACE_EXIT` of any of its threads (see
[capability-model.md](../../../docs/capability-model.md) § "Kill process" pattern for the
triggers), the kernel posts the two-word entry `(exit reason, correlator)` to the bound event
queue, as § `SYS_THREAD_BIND_NOTIFICATION` (47) lays it out. The address space ends once: a later
terminal fault or `SYS_ASPACE_EXIT` of another of its threads, on any CPU, exits that thread and
posts nothing to these observers, so a binding receives one entry in its life, carrying the
retained reason that `CAP_INFO_ASPACE_END` reads back (§ `SYS_CAP_INFO`). Voluntary
`SYS_THREAD_EXIT` does not fire these observers (see
[capability-model.md](../../../docs/capability-model.md) § "Kill process" pattern).

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `aspace_cap` | AddressSpace capability (Control rights) to observe |
| 1 | `eventq_cap` | Event queue capability (Post rights) the end notification is posted to |
| 2 | `correlator` | Caller-chosen `u64` routing tag, delivered unchanged as the tag word |

**Return:** `rax`/`a0`: 0 on success; `SyscallError` on failure. If the space has
already ended, the retained reason is delivered immediately and the call
still returns 0.

**Lifetime:** a binding holds a reference on the event queue object from the bind until the
address space is destroyed, so deleting every capability to the queue leaves it live for the
terminal-end post; the address space's teardown releases the reference. A bind onto an
already-ended space posts at once and holds no reference
([capability-internals.md](capability-internals.md#kernel-object-reference-counting) § Kernel
Object Reference Counting).

**Capability requirements:** `aspace_cap` (Control), `eventq_cap` (Post).

**Observer nodes:** each live binding holds one death-observer node of `eventq_cap`'s pool
(§ `SYS_CAP_CREATE_EVENT_Q` (9), argument 2) until the address space is destroyed; a bind onto an
already-ended space takes none.

**Errors:** `InvalidCapability`, `InsufficientRights` (address space lacks Control or
event queue lacks Post), `OutOfMemory` (the event queue has no free observer node),
`QuotaExceeded` (the event queue's reference count is at its 2^30 ceiling).

---

### `SYS_ASPACE_HARVEST` (66)

Report which pages of a range have been accessed since their previous harvest, and clear their
accessed bits. A pager calls it to find cold pages.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `aspace_cap` | AddressSpace capability (Map rights) |
| 1 | `va` | Page-aligned first page of the range (user range) |
| 2 | `pages` | Page count, `1..=MAX_HARVEST_PAGES` (4096) |
| 3 | `bitmap_ptr` | Destination of the `pages.div_ceil(8)`-byte bitmap in the caller's address space |
| 4 | `flags` | `HARVEST_SPLIT` (bit 0), or 0; any other bit is refused |

**Return:** `rax`/`a0`: the number of pages reported accessed; `SyscallError` on failure.

Under the space's page-table lock the kernel reads the accessed (A) bit of each page's user leaf,
changing none. Page `i` of the range is bit `i % 8` of byte `i / 8`, set when the page's A bit is
set. On riscv64 a page whose leaf is a member of a 64 KiB NAPOT group reads set when the A bit of
any member of its group is set, since a hart may set A on whichever member it read: the report is
per group there. A page of a large leaf, the one translation the kernel makes of a 2 MiB window of
512 uniform pages ([memory-internals.md § Large Leaves](memory-internals.md#large-leaves)), reads
set when the large leaf's A bit is set: the report is per window there. A page with no leaf reads
clear, and so do the bits of the last byte past `pages`.
The kernel copies the bitmap to `bitmap_ptr`, then takes the lock again and clears A on each
reported page that is still mapped. A page that gains A between the read and the clear was not
reported and keeps the bit for the next harvest; a reported page accessed again in that window loses
that access. A group's members are cleared in place, without demoting the group, and only when the
range covers the group and the read reported every page of it, since a hart may have recorded an
access to a page outside the range, or to one not reported (a group formed between the read and the
clear), on a member that would be cleared: the group reads set until such a harvest, an
over-report, never an under-report. A large leaf is cleared the same way, in place and only when the
range covers its window and the read reported every page of it. With `HARVEST_SPLIT`, each large
leaf whose A bit is set and of which a page was reported is instead made 512 leaves again, with A
clear on its reported pages and the large leaf's A kept on the others, and the call ends with one
invalidation of the space's translations on every CPU that runs it, so the next harvest reads the
bit of each page; a pager passes it to learn which pages of a warm window are cold. A later
`SYS_MEM_PROTECT` or `SYS_MEM_MAP` that leaves the window one translation makes it one large leaf
again. No TLB entry is flushed, apart from that invalidation, so a CPU that still caches a page's
translation completes its accesses without setting A, and the next harvest can under-report the
page. Every leaf the kernel installs or rewrites (`SYS_MEM_MAP`, `SYS_MEM_PROTECT`) carries A, so a
page mapped or reprotected since the previous harvest reads accessed. A set bit therefore means the
page was accessed or its leaf written; a clear bit is a hint that it was not. On riscv64 the kernel
sets A in its fault path when the hart does not ([memory-internals.md § Accessed
Bits](memory-internals.md#accessed-bits)).

**Capability requirement:** `aspace_cap` MUST have the Map right. A holder of Map can already
observe access to a page by unmapping it and waiting for the fault, so the call discloses nothing
the right does not.

**Errors:** `InvalidCapability`, `InsufficientRights` (cap lacks Map), `InvalidArgument` (`flags`
sets a bit other than `HARVEST_SPLIT`, `pages` 0 or above `MAX_HARVEST_PAGES`, or the range's end
overflows), `InvalidAddress` (`va` not page-aligned, the range or the bitmap not wholly in the user
range, or a fault on the bitmap that is unhandled; restartable, § Restartable Syscalls). A failed
call clears no accessed bit.

---

### `SYS_ASPACE_HOLD` (71)

Hold an address space: stop every thread of it without cancelling any park, and defer every start
of one, until `SYS_ASPACE_RELEASE`. While the space is held none of its threads executes a user
instruction, so its memory and its threads' registers can be read as of one point.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `aspace_cap` | AddressSpace capability (Hold rights) to hold |

**Return:** `rax`/`a0`: 0 on success; `SyscallError` on failure.

The kernel finds the space's threads by the thread-registry walk an object teardown makes
([scheduling-internals.md](scheduling-internals.md) § Thread Registry), so a thread no user-space
registry knows of is held too. Each thread is decided under its `sched_lock` by its state:

- `Ready`: stopped at once, its run-queue link removed.
- `Running`: marked, and left running until it next leaves its CPU runnable (its next timer tick, a
  preemption, or a yield), where it stops instead of being requeued. A marked thread that parks
  first is then a parked thread.
- `Blocked` (on IPC, in `SYS_THREAD_SLEEP`, in a fault or an upcall delivery): marked and left
  parked. Its park is not cancelled: the wake that ends it (a reply, a delivery, a fault reply, a
  cancellation, an upcall post, or the expiry of its deadline) deposits its outcome in the thread
  as it would, and leaves the thread stopped instead of runnable. Its syscall returns that outcome
  after the release; a timed call whose deadline passed during the hold returns `WouldBlock`.
- `Created`, `Stopped` and `Exited`: left as they are.

A `SYS_THREAD_START` of a thread of a held space, `Created` or stopped by `SYS_THREAD_STOP`,
returns 0 and is deferred: the thread stays `Stopped` until the release starts it. A suspended
start (`THREAD_START_SUSPENDED`) is not deferred: it leaves the thread `Stopped`, as it does
outside a hold, and the release does not start it.

The call returns once no thread of the space is `current` on any CPU and each one's register
save has published, so `SYS_THREAD_READ_REGS` and `SYS_THREAD_READ_MEM` read the held state. A
marked thread running on another CPU leaves it at its next timer tick with preemption enabled
or its own park or yield, so the call takes up to the stop latency of § `SYS_THREAD_STOP` (20),
its latency contract, for the slowest thread of the space. The caller spins meanwhile, preemption
disabled and interrupts enabled.

`SYS_THREAD_READ_REGS` reports each thread of a held space as the state it resumes in at the
release. A marked `Blocked` thread is reported as any `Blocked` thread is. A thread the hold
stopped inside a fault or an upcall delivery is reported `THREAD_REGS_FAULT`. One it stopped
inside a syscall (its park's wake came during the hold, or it was runnable in the kernel) is
reported `THREAD_REGS_SYSCALL`, its result registers unspecified until the syscall returns after
the release. One it stopped in user mode is reported `THREAD_REGS_STOPPED`.
`SYS_THREAD_WRITE_REGS` refuses a thread the hold stopped with `InvalidState`, since the
delivery or syscall it resumes at the release still writes its frame.

No kernel path writes a held space's user memory on behalf of its threads. A wake's deposit stays
in the thread's kernel state (an IPC reply in its message staging, a fault reply as its fault
outcome, a timeout or a cancellation as its park disposition), and the thread copies a reply into
its IPC buffer itself when it resumes after the release. Writes by other agents still land: a
`SYS_THREAD_WRITE_MEM`, a `SYS_MEM_MAP`, `SYS_MEM_UNMAP` or `SYS_MEM_PROTECT` through a
capability to the space, and any write to a frame the space shares with another address space
that is not held too.

**Stops and ends during a hold.** A thread the hold stopped is running to its starter and its
stopper: `SYS_THREAD_START` of it returns `InvalidArgument`, and `SYS_THREAD_STOP` of it returns
0 and leaves it stopped for good, so the release does not start it. A thread `SYS_THREAD_STOP`
stopped before the hold, or during it, stays stopped at the release. A thread that exits or is
killed during the hold stays `Exited`. Deleting the space's last capability during the hold tears
it down as any other space, killing its threads (§ `SYS_CAP_DELETE`). A hold has no timeout: the
space stays held until a holder of a Hold capability to it releases it. Only the space's creator
and the copies it keeps carry Hold ([capability-model.md](../../../docs/capability-model.md)
§ Address Space), so no copy a process holds of its own space, or passes on, holds or releases it.

**Cost.** The walk holds the thread registry's lock, with interrupts disabled on the calling CPU,
for one batch of threads at a time (`REGISTRY_BATCH_COST`, 64: a thread passed costs 1, one acted
on 8) and opens an interrupt window between batches. For each `Ready` thread of the space it takes
the scheduler lock of the one CPU the thread resides on, as `SYS_THREAD_STOP` does, and each pass of
the wait is one more walk, which takes that lock for each thread of the space: O(threads) per walk,
whatever the CPU count.

**Capability requirement:** `aspace_cap` must have Hold rights.

**Errors:** `InvalidCapability`, `InsufficientRights` (cap lacks Hold), `InvalidArgument` (the
caller's own address space, whose hold would wait for its caller), `InvalidState` (the space is
held, or a hold or a release of it is in progress), `Interrupted` (the caller was stopped, killed,
or marked by a hold of its own space while it waited; the hold was undone, as a release undoes it,
and the caller left its CPU. Two threads holding each other's spaces cannot wait for each other:
at least one of them is interrupted).

---

### `SYS_ASPACE_RELEASE` (72)

End the hold of an address space (§ `SYS_ASPACE_HOLD` (71)). The release starts exactly the
threads the hold stopped, stopped at a wake or at their CPU's reschedule, or whose start it
deferred; each resumes where it stopped, with the outcome a wake deposited for it during the hold.
A marked thread still parked is unmarked, and the wake that ends its park makes it runnable as
usual.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `aspace_cap` | AddressSpace capability (Hold rights) to release |

**Return:** `rax`/`a0`: 0 on success; `SyscallError` on failure.

A thread to start that is still switching out of a CPU, or whose waker has not finished its wake,
is started once it has; the call waits for it, spinning with interrupts enabled. That wait is the
tail of a switch or a wake already under way, which no other thread's progress gates. The walk
costs what the hold's does, with the scheduler lock of the CPU a thread resides on taken once for
each thread started.

**Capability requirement:** `aspace_cap` must have Hold rights.

**Errors:** `InvalidCapability`, `InsufficientRights` (cap lacks Hold), `InvalidState` (the
space is not held: no hold was made, a release ended it, or a hold of it has not yet returned).

---

## IPC Buffer Syscall

### `SYS_IPC_BUFFER_SET` (42)

Register the per-thread IPC buffer page. This is the page the kernel uses for
IPC data words (`SYS_IPC_CALL`, `SYS_IPC_REPLY`, and `SYS_IPC_RECV` delivery,
whenever `data_count` exceeds `MSG_REGS_DATA_MAX`; a shorter message travels in the message
registers of § Calling Convention), for the cap handles a `SYS_IPC_CALL` or
`SYS_IPC_REPLY` transfers (whenever `cap_count` > 0), and for the cap-transfer
result block (whenever a capability is delivered). A thread whose messages carry at most
`MSG_REGS_DATA_MAX` data words and no capabilities needs no page.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `virt` | Page-aligned virtual address of the IPC buffer page |

**Return:** `rax`/`a0`: 0 on success; `SyscallError` on failure.

The page at `virt` must already be mapped in the calling thread's address space with
at least read+write permissions. The kernel records the address in the calling
thread's TCB. The page must remain mapped for the duration of any IPC that uses it.
The error surface is read-side only: a *sending* IPC that carries more than
`MSG_REGS_DATA_MAX` data words, or caps, fails with `InvalidArgument` when no page is
registered and `InvalidAddress` when the registered page is unmapped, while delivery-side
writes are best-effort — a receiver with no usable page silently misses a longer message's data
words and the cap-result block. Transferred capabilities are still moved into that receiver's
CSpace; without the result block it cannot learn their handles, so the slots
stay consumed until the CSpace is torn down.

Calling `SYS_IPC_BUFFER_SET` again replaces the previous registration. Passing 0
deregisters the IPC buffer page (sending IPC that carries more than `MSG_REGS_DATA_MAX`
data words, or caps, then fails with `InvalidArgument`).

**Capability requirement:** None — acts on the calling thread implicitly.

**Errors:** `InvalidAddress` (non-zero `virt` not page-aligned, or outside the user
range), `InvalidCapability` (no current thread).

---

## System Info Syscalls

### `SYS_SYSTEM_INFO` (43)

Query a scalar system value. Returns a single `u64` in `rax`/`a0` — no buffer required.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `info_type` | Which value to query (see `SystemInfoType` below) |
| 1 | `class`, `view`, `cpu`, `from` or `word` | `StackHighWater`: the stack class (`STACK_CLASS_IDLE` 0, `STACK_CLASS_THREAD` 1, `STACK_CLASS_HANDOFF` 2). `SpeculationControls`: the view (`SPECULATION_VIEW_INPUTS` 0, `SPECULATION_VIEW_SELECTED` 1, `SPECULATION_VIEW_IN_EFFECT` 2). `SmtSibling`: the CPU index. `CpuNode`: the CPU index. `NodeDistance`: the node to measure from. `SchedStages`: the word (`SCHED_STAGE_LOCK` 0 to `SCHED_STAGE_SWITCH` 8, `SCHED_STAGES_SWITCHES` 9, `SCHED_STAGES_RESUMES` 10, `SCHED_STAGES_ARM` 11). `LateTicks`: the word (`LATE_TICKS_NEXT` 0, `LATE_TICKS_SPAN` 1, `LATE_TICKS_LOST` 2). Ignored by every other `info_type`, for which the `shared/syscall` wrapper passes 0 |
| 2 | `to` | `NodeDistance`: the node to measure to. Ignored by every other `info_type` |

**Return:** `rax`/`a0`: the queried value on success; negative `SyscallError` on failure.

**Capability requirement:** None.

**Errors:** `InvalidArgument` (unknown `info_type`, unknown `class` for `StackHighWater`,
unknown `view` for `SpeculationControls`, a `SmtSibling` index at or past `CpuCount`, an unknown
`word` for `SchedStages` or `LateTicks`, a `CpuNode` index at or past `CpuCount`, a
`NodeDistance` node at or past `NodeCount`, or `SchedStages` from a kernel built without its
`sched-stages` feature);
`NotSupported` (`StackHighWater` handoff class, when the kernel could not locate the handoff
stack; `SpeculationControls` on riscv64); `InvalidState` (`IdleHalts`, `FairTicks` or `LateTicks`,
when the calling thread has made no call of that query, or made its previous one on another CPU;
`LATE_TICKS_SPAN`, when the last `LATE_TICKS_NEXT` returned no record or the ring has overwritten
it since).

### `SystemInfoType`

```rust
#[repr(u64)]
pub enum SystemInfoType
{
    /// Kernel version packed as `(major as u64) << 32 | (minor as u64) << 16 | patch`.
    ///
    /// Equals the Seraph project version (the workspace `version`), parsed from
    /// `CARGO_PKG_VERSION` at build time; see `docs/conventions.md` for its
    /// semantics. It does not gate syscall-ABI compatibility.
    ///
    /// Userspace extracts components with:
    ///   major = version >> 32
    ///   minor = (version >> 16) & 0xFFFF
    ///   patch = version & 0xFFFF
    KernelVersion       = 0,

    /// Number of logical CPUs initialised at boot.
    CpuCount            = 1,

    // Discriminants 2 and 3 are reserved and MUST NOT be reused; these values
    // are a stable wire contract.

    /// Size of a physical page in bytes (always 4096 on supported platforms).
    PageSize            = 4,

    /// Boot protocol version used by the bootloader (see `abi/boot-protocol`).
    /// Userspace can use this to interpret fields in the boot info struct.
    BootProtocolVersion = 5,

    /// Microseconds elapsed since kernel timer initialisation. Returns 0 if
    /// the timer has not been initialised yet.
    ElapsedUs           = 6,

    /// Index of the CPU on which the calling thread is currently executing.
    /// Useful for diagnostics and for verifying affinity / migration
    /// behaviour from userspace.
    CurrentCpu          = 7,

    /// Exclusive top of the user half: the first virtual address a mapping
    /// syscall refuses (`user_va_top`). Fixed per architecture and boot paging
    /// mode: `(1 << 47) - 4096` or `(1 << 56) - 4096` on x86-64 at 4- or
    /// 5-level paging, whose top user page is unmappable; `1 << 38`, `1 << 47`,
    /// or `1 << 56` under riscv64 Sv39, Sv48, or Sv57.
    /// ruststd sizes a process's heap and reservation-arena zones from it.
    UserVaTop           = 8,

    /// Deepest use, in bytes, of the kernel stack class in arg1, measured from
    /// the paint the stack was filled with at allocation, a lower bound on the
    /// depth reached within the limit of the scan
    /// ([memory-internals.md](memory-internals.md) § Kernel Stack Depth):
    /// `STACK_CLASS_IDLE` — the deepest idle stack, scanned at the call;
    /// `STACK_CLASS_THREAD` — the deepest of every freed thread's kernel stack
    /// and the caller's own, scanned at the call; `STACK_CLASS_HANDOFF` — the
    /// bootloader's handoff stack, recorded when the BSP left it, or the error
    /// `NotSupported` when its base mark was not found. A diagnostic, read by
    /// ktest.
    StackHighWater      = 9,

    /// Raw retype debit of one `Thread`, in bytes, and so the size of the
    /// Memory capability `SYS_CAP_CREATE_THREAD` needs: one guard page, the
    /// kernel stack, one page holding the object wrapper and the TCB, and the
    /// extended-state (FPU, SIMD, vector) save area, and, when the kernel runs
    /// on shadow stacks, the thread's shadow-stack page, all whole pages. The
    /// guard page is the caller's memory, debited with the rest, and unusable while
    /// the thread exists: the kernel unmaps it below the stack so an overflow
    /// faults. The save area is the boot CPU's, sized once at Phase 5: on
    /// x86-64 the XSAVE size of the components XCR0 enables (CPUID leaf 0xD),
    /// on riscv64 `304 + 32 * vlenb`, each rounded up to pages, at least one.
    /// Fixed for a boot, not across machines; ruststd, procmgr and init size
    /// every Thread slab from it.
    ThreadRetypeBytes   = 10,

    /// Number of `CSpace` ids in use system-wide: ids of the kernel's `CSpace`
    /// registry allocated at a `CSpace`'s creation and not yet returned by its
    /// teardown (`free_cspace_id`), the root `CSpace`'s included
    /// ([capability-internals.md](capability-internals.md) § CSpace Registry).
    /// A diagnostic count, read by ktest to check that a teardown returns its
    /// id; it counts every process's `CSpace`s.
    LiveCSpaceCount     = 11,

    /// Number of instruction-fetch synchronisations the kernel has issued
    /// since boot, one per call, not per page: one at boot for init's image,
    /// one for each `SYS_MEM_MAP` that asks for an executable mapping and each
    /// `SYS_MEM_PROTECT` to executable (counted once the call reaches the
    /// synchronisation, before it maps or protects, so a call that then fails
    /// is counted too), and one for each `SYS_THREAD_WRITE_MEM` that writes
    /// ([docs/memory-model.md](../../../docs/memory-model.md) § Instruction-Fetch
    /// Coherence). Each is a local `fence.i`, a data fence and then an SBI
    /// `remote_fence_i` on every hart on RISC-V, and is counted and does nothing on x86-64. A
    /// diagnostic count, read by ktest to check that each such path
    /// synchronises, since emulation does not fail when one does not.
    InstructionCacheSyncs = 12,

    /// One word of the x86-64 transient-execution mitigation state, the view in
    /// arg1: the inputs the kernel selected the user-to-kernel controls from
    /// (`SPECULATION_INPUT_*`: the classes the boot CPU's vulnerability table
    /// gives kernel action, its predictor behaviours, the control bits it
    /// enumerates and whether SMT is on, with those a kernel built to force
    /// its return mitigations forces), the controls it selected at boot (`SPECULATION_CONTROL_*`),
    /// or the controls in effect on the calling CPU (`SPECULATION_CONTROL_*`),
    /// read from its MSRs and from the flags the entry and exit code test
    /// ([transient-execution.md](transient-execution.md) § Controls).
    /// `NotSupported` on riscv64, which defines no enumeration of the classes.
    SpeculationControls = 13,

    /// The next CPU of the core that the CPU index in arg1 belongs to, in
    /// ascending index order, wrapping: arg1 itself when its core has no other
    /// CPU. `InvalidArgument` for an index at or past `CpuCount`. A fact of the
    /// machine's topology, the same for every caller, which names no address or
    /// secret. On riscv64 every hart is its own core.
    SmtSibling          = 14,

    /// Number of times the idle thread of the CPU the call runs on has halted
    /// that CPU since the calling thread's previous IdleHalts call, when that
    /// call ran on the same CPU: one per stretch in which the CPU found no
    /// thread to run, and one more for each interrupt or wake that ends a halt,
    /// or monitored wait, and leaves it with none. Counted before the halt, so
    /// a thread whose wake ends it reads it. Each call marks its CPU and that CPU's count
    /// in the calling thread's TCB, which a thread's creation leaves unmarked,
    /// so a thread reads only the halts between two of its own calls on one
    /// CPU, never a count since boot. InvalidState when the thread has made no
    /// call, or made its previous one on another CPU: that call marks its CPU
    /// too, and the next call there answers. Takes no argument and answers for
    /// no other CPU. A diagnostic, readable by any process with no capability;
    /// a benchmark pinned to one CPU calls it before and after its measured
    /// loop, so that its result line says whether a timed window waited with
    /// the CPU idle (shared/bench/README.md § Idle halts).
    IdleHalts           = 15,

    /// Raw retype debit of one Endpoint, in bytes: the 24-byte object
    /// wrapper, the 48-byte endpoint state, and the slot hints of the CPUs'
    /// parked-receiver tables, two bits for each CPU of the boot. Fixed for a
    /// boot, not across machines; the kernel rounds it up to its size class.
    /// ruststd sizes every endpoint's slab request from it
    /// (`std::os::seraph::create_endpoint`).
    EndpointRetypeBytes = 16,

    /// One word of the `schedule()` stage breakdown of a kernel built with its
    /// `sched-stages` feature, the word arg1 names: a stage's cycles summed
    /// over the context switches made on the collecting CPU (`SCHED_STAGE_*`),
    /// the number of switches those sums cover (`SCHED_STAGES_SWITCHES`,
    /// `SCHED_STAGES_RESUMES`), or, for `SCHED_STAGES_ARM`, a reset that
    /// zeroes every sum and count and makes the calling CPU the collecting CPU,
    /// returning 0; no CPU collects before the first reset. The cycles are the
    /// cycle counter's (`rdtsc` on x86-64, `cycle` on riscv64), the counter
    /// the benchmarks read. A measurement aid for a benchmark pinned to one
    /// CPU (scheduler.md § Stage Breakdown): a kernel built without
    /// the feature answers `InvalidArgument`, as it does for an unknown word.
    SchedStages         = 17,

    /// Number of NUMA nodes, at least 1. Nodes are numbered densely from 0 in
    /// the ascending order of the firmware's own numbering (the ACPI SRAT's
    /// proximity domains, the device tree's `numa-node-id`s), and each holds
    /// a CPU or RAM. A machine whose firmware names no topology, or names one
    /// the kernel refuses as malformed, is one node 0 holding every CPU and
    /// all RAM. A fact of the machine's topology, the same for every caller,
    /// readable by any process with no capability.
    NodeCount           = 18,

    /// The NUMA node of the CPU named in arg1, below `NodeCount`. A CPU the
    /// firmware gives no node is on node 0. `InvalidArgument` for an index
    /// at or past `CpuCount`.
    CpuNode             = 19,

    /// The relative distance from the NUMA node named in arg1 to the one named
    /// in arg2, on the scale of the ACPI SLIT: 10 from a node to itself, more
    /// between two, larger for farther. Without firmware distances, 20
    /// between two distinct nodes. `InvalidArgument` for a node at or past
    /// `NodeCount`.
    NodeDistance        = 20,

    /// Number of ticks of the timer of the CPU the call runs on that found a
    /// fair thread other than that CPU's idle thread running there since the
    /// calling thread's previous FairTicks call, when that call ran on the
    /// same CPU: the CPU's fair clock, the unit in which the scheduler bounds
    /// the wait of a fair thread linked at the tail of its queue (scheduler.md
    /// § Run Queue Structure, "The due point"). A tick that finds a
    /// strict-priority thread or the idle thread running is not counted. Each
    /// call marks its CPU and that CPU's count in the calling thread's TCB,
    /// which a thread's creation leaves unmarked, so a thread reads only the
    /// ticks between two of its own calls on one CPU, never a count since
    /// boot. InvalidState when the thread has made no call, or made its
    /// previous one on another CPU: that call marks its CPU too, and the next
    /// call there answers. Takes no argument and answers for no other CPU. A
    /// diagnostic, readable by any process with no capability; ktest's
    /// fair_wake_behind_callers reads it across each round of a sleeper
    /// pinned to one CPU to judge the round's wait in the scheduler's unit.
    FairTicks           = 21,

    /// One word of the late-tick record of the CPU the call runs on, the word
    /// arg1 names, read through the calling thread's cursor on that CPU. The
    /// record holds each tick of that CPU's timer that came a whole tick
    /// period or more past its deadline: the deadline in microseconds on the
    /// ElapsedUs clock, the tick's lateness in microseconds, and the part of
    /// the lateness that was the host's (a hold of the vCPU, or firmware time
    /// on bare metal), which includes no time the kernel ran with interrupts
    /// masked beyond the handler of an NMI or SSE event taken in the idle halt
    /// (scheduler.md § Late Ticks). LATE_TICKS_NEXT (0)
    /// moves the cursor to the next record and returns its deadline, never 0,
    /// or 0 when no record follows; records the ring overwrote before the
    /// cursor reached them are skipped and counted. LATE_TICKS_SPAN (1)
    /// returns the record NEXT last returned as (late_us << 32) | host_us,
    /// each saturating at i32::MAX, so the word is never negative, host_us at
    /// most late_us; InvalidState when NEXT returned none or the ring has
    /// overwritten it since.
    /// LATE_TICKS_LOST (2) returns the records skipped since the cursor was
    /// set on this CPU. A thread's first call on a CPU, whatever the word,
    /// and a call after its cursor was set on another CPU set the cursor at
    /// that CPU's next record and return InvalidState, so a thread reads only
    /// the records written after its first call there, never a record since
    /// boot. Answers for no other CPU. A diagnostic, readable by any process
    /// with no capability, with which a test pinned to a CPU tells a host hold
    /// of that vCPU from a delay the guest caused.
    LateTicks           = 22,
}
```

### `SYS_SBI_CALL` (44)

Forward an SBI firmware call that the kernel floor admits to M-mode on RISC-V, gated by a
per-extension `SbiControl` capability right.

**RISC-V only.** On x86-64 this syscall returns `NotSupported`.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `sbi_cap` | `SbiControl` capability carrying the extension's required right |
| 1 | `extension` | SBI extension ID |
| 2 | `function` | SBI function ID |
| 3 | `arg_a0` | SBI call argument `a0` |
| 4 | `arg_a1` | SBI call argument `a1` |
| 5 | `arg_a2` | SBI call argument `a2` (no admitted function takes it; the kernel forwards 0) |

**Return:** a call the kernel forwards returns a status in `rax`/`a0` and the firmware's word,
at full width, in `rdx`/`a1`: `SBI_CALL_DONE` (0) with `sbiret.value` when the firmware
succeeds, or `SBI_CALL_FIRMWARE_ERROR` (1) with `sbiret.error`, an SBI error code, when it
refuses the call. The primary register never holds the firmware's word, so no firmware value reads
as a `SyscallError`. A call the kernel refuses returns a negative `SyscallError` in `rax`/`a0`
and leaves `rdx`/`a1` unchanged. `abi/syscall`'s `sbi_call_return_words` and
`sbi_call_result` define the encoding.

The kernel floor forwards only System Reset (SRST) function 0 with a reset type and reason the SBI
specification defines, under the Reset right, and Base functions 0 to 6, under the Base right; the
table of admitted calls is in [capability-model.md](../../../docs/capability-model.md) § SbiControl
(RISC-V only). The kernel forwards 0 in every register a function does not take. Every other
extension, function and argument value is rejected before the cap is inspected: System Suspend
(SUSP) and the Debug Console (DBCN), whose arguments name physical addresses, CPPC, and any function
or value a later specification or firmware adds.

**Capability requirement:** `sbi_cap` must be an `SbiControl` cap holding the right of the
call's extension.

**Errors:** `NotSupported` (x86-64), `InvalidArgument`
(extension, function or argument value outside the kernel floor), `InvalidCapability`,
`InsufficientRights`
(`SbiControl` cap lacks the extension's required right).

---

### `SYS_GETRANDOM` (55)

Fill a user buffer with CSPRNG-quality random bytes drawn from the kernel
entropy pool (see [entropy.md](entropy.md)). Each call draws fresh from the
kernel's per-CPU forward-secure generator; userspace holds no generator state.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `buf` | Destination buffer VA (must lie wholly in the user range) |
| 1 | `len` | Bytes to write (`1..=MAX_GETRANDOM_LEN`; `0` is a no-op) |

**Return:** `rax`/`a0`: the number of bytes written (always `len` on success —
the kernel never blocks for entropy once the pool is seeded, which happens
before any userspace process runs — see [entropy.md](entropy.md) § Boot-time entropy);
negative `SyscallError` on failure.

**Capability requirement:** None (ambient, like `SYS_SYSTEM_INFO`). Random bytes
name no object and confer no authority; the call is draw-only and injects no
entropy.

**Errors:** `InvalidArgument` (`len > MAX_GETRANDOM_LEN`); `InvalidAddress`
(a span not wholly within the user range, or a fault on the span that is unhandled; restartable,
§ Restartable Syscalls); `WouldBlock` (pool not yet seeded — unreachable in practice).

Callers fill larger buffers by looping in `MAX_GETRANDOM_LEN`-byte chunks; the per-call
cap bounds the per-call interrupt-off window of the kernel draw (see
[entropy.md](entropy.md) § Draw API and consumers).

---

### `SYS_ENTROPY_CONTRIBUTE` (65)

Mix a user buffer into the kernel entropy pool (see [entropy.md](entropy.md) § Sources and
graceful degradation, the contributed source class). The kernel copies the bytes to its stack,
absorbs them into the central pool, and wipes its copy. It gives them no entropy credit and never
marks the pool seeded on their account.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `entropy_cap` | `EntropyControl` capability carrying `Contribute` |
| 1 | `buf` | Source buffer VA (must lie wholly in the user range) |
| 2 | `len` | Bytes to contribute (`1..=MAX_ENTROPY_CONTRIBUTE_LEN`, 256; `0` is a no-op) |

**Return:** `rax`/`a0`: 0 on success; negative `SyscallError` on failure. A call absorbs all
`len` bytes or none.

**Capability requirement:** `entropy_cap` must be an `EntropyControl` cap holding `Contribute`
([capability-model.md](../../../docs/capability-model.md) § `EntropyControl`). A contribution
changes the pool, a kernel-managed resource, so unlike `SYS_GETRANDOM` the call is not ambient.

**Errors**, checked in this order: `InvalidCapability` (the handle names no `EntropyControl`
cap); `InsufficientRights` (the cap lacks `Contribute`); `InvalidArgument`
(`len > MAX_ENTROPY_CONTRIBUTE_LEN`); `InvalidAddress` (a span not wholly within the user
range); `WouldBlock` (pool not yet seeded; unreachable from userspace, since the pool is
seeded in Phase 5, before any process runs); `InvalidAddress` (a fault on the span that is
unhandled; restartable, § Restartable Syscalls).

Callers contribute larger buffers by looping in `MAX_ENTROPY_CONTRIBUTE_LEN`-byte chunks; the
per-call cap bounds the stack copy and the interrupts-off hold of the pool lock (see
[entropy.md](entropy.md) § Central pool and multi-source mixing).

---

## Kernel Log Syscalls

The kernel log and its reader protocol are specified in [kernel-log.md](kernel-log.md).

### `SYS_KERNEL_LOG_READ` (75)

Copy kernel log records into a user buffer, acknowledge the reader's progress, and attach the
caller as the log's reader ([kernel-log.md](kernel-log.md) § Readers).

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `klog_cap` | `KernelLog` capability carrying `Read` |
| 1 | `from_seq` | Sequence number of the first record wanted; `0` for the one after the committed mark |
| 2 | `ack_seq` | The last record the reader has written or given up |
| 3 | `buf` | Destination buffer VA (must lie wholly in the user range) |
| 4 | `len` | Buffer length: `0`, or `KLOG_RECORD_MAX..=KLOG_READ_MAX` |

The call first raises the committed mark to `ack_seq`, never past the newest record and never
down, and then chooses the first record: `from_seq`, or the one after the mark when `from_seq` is
`0`. It copies whole records, oldest first, while the next fits in `len`. A record the ring no
longer holds is skipped, so the first sequence number returned can be past the one asked for; a
gap is a lost line. After the copy the caller is the attached reader. A `len` of `0` copies
nothing: the call acknowledges and attaches.

Each record is a 24-byte header of three little-endian words — the sequence number, the kernel's
time in microseconds when the line was formed, and a word holding the level (RFC 5424 severity)
in bits 0-7, the `KLOG_FLAG_*` flags in bits 8-15 and the text length in bits 16-31 — then the
text, UTF-8 with no line end, padded with zero bytes to a whole word.
`syscall_abi::kernel_log_records` walks a buffer of them.

**Return:** `rax`/`a0`: the bytes written on success; negative `SyscallError` on failure.

**Capability requirement:** `klog_cap` must be a `KernelLog` cap holding `Read`
([capability-model.md](../../../docs/capability-model.md) § `KernelLog`).

**Errors**, checked in this order: `InvalidCapability` (the handle names no `KernelLog` cap);
`InsufficientRights` (the cap lacks `Read`); `InvalidArgument` (`len` past `KLOG_READ_MAX`, or
non-zero and below `KLOG_RECORD_MAX`); `InvalidAddress` (`len > 0` and a span
not wholly within the user range, or on a page of device memory or above the top of RAM);
`InvalidAddress` (a fault on the span that is unhandled; restartable, § Restartable Syscalls). The
acknowledgement only raises the mark, and the attach follows every copy, so a faulted call that
re-executes changes nothing twice.

---

### `SYS_KERNEL_LOG_BIND` (76)

Name the notification the kernel signals when it appends a kernel log record
([kernel-log.md](kernel-log.md) § Reader notification).

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `klog_cap` | `KernelLog` capability carrying `Read` |
| 1 | `ntf_cap` | Notification capability carrying `Notify`, or `0` to unbind |
| 2 | `bits` | Bits to signal; non-zero unless unbinding |

The binding replaces any earlier one, whoever made it. The kernel signals the bound notification
from the first timer tick after an append: one signal for all the records appended since the tick
before.
The binding holds no reference on the notification: freeing the notification ends it.

**Return:** `rax`/`a0`: 0 on success; negative `SyscallError` on failure.

**Capability requirement:** `klog_cap` must be a `KernelLog` cap holding `Read`, and a non-zero
`ntf_cap` a Notification cap holding `Notify`.

**Errors**, checked in this order: `InvalidCapability` (the first handle names no `KernelLog`
cap); `InsufficientRights` (it lacks `Read`); `InvalidCapability` (a non-zero `ntf_cap` names
no Notification); `InsufficientRights` (the Notification cap lacks `Notify`);
`InvalidArgument` (a Notification with `bits == 0`).

## Performance Counter Syscalls

The counters, the grant and the per-CPU state behind these calls are specified in
[perfmon.md](perfmon.md). Each call takes a `PmuControl` capability carrying `Configure`
([capability-model.md](../../../docs/capability-model.md) § `PmuControl`) and acts on the calling
CPU's counters. The register packing is stated once in `abi/syscall` (the `PMU_*` constants) and
read and written by [shared/pmu](../../../shared/pmu/README.md). A configuration takes at most
`PMU_CONFIGURE_MAX` (8) events and returns 8-bit read handles: both are limits of this version of
the calls, whose event and handle words carry one byte per entry.

The events are portable ids (`PMU_EVENT_*`): `Cycles` (0), `Instructions` (1),
`LlcReferences` (2), `LlcMisses` (3), `BranchInstructions` (4), `BranchMisses` (5),
`DtlbMisses` (6) and `ItlbMisses` (7). Which of them a CPU counts is its own; `SYS_PMU_INFO`
reports it.

### `SYS_PMU_INFO` (80)

Describe the calling CPU's performance counters.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `pmu_cap` | `PmuControl` capability carrying `Configure` |

**Return:** `rax`/`a0`: the description on success, packed at the `PMU_INFO_*` shifts: the user
counters a configuration may take (bits 0-7), their width in bits (bits 8-15), and the events the
CPU counts, bit `i` for event id `i` (bits 16-31); negative `SyscallError` on failure. Each CPU
describes its own counters, so CPUs of a hybrid part, and riscv64 harts that differ in Sscofpmf
or its delegation, can answer differently.

**Errors**, checked in this order: `InvalidCapability` (the handle names no `PmuControl` cap);
`InsufficientRights` (it lacks `Configure`); `NotSupported` (the CPU has no counters the kernel
drives: x86-64 other than Intel architectural performance monitoring or AMD family 17h and later,
QEMU's TCG among them; riscv64 without the SBI PMU extension or a programmable counter, or on a
hart whose `sie.LCOFIE` probe shows no Sscofpmf with its overflow interrupt delegated to S-mode;
[perfmon.md](perfmon.md)).

---

### `SYS_PMU_CONFIGURE` (81)

Program the calling CPU's user counters, or release them.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `pmu_cap` | `PmuControl` capability carrying `Configure` |
| 1 | `events` | Event ids, one per byte from the low byte up; the bytes past the `n`th are ignored |
| 2 | `n` | Number of events, `0..=PMU_CONFIGURE_MAX`; `0` releases the counters |
| 3 | `mode` | `PMU_MODE_USER`, `PMU_MODE_KERNEL`, or both; read only when `n > 0` |

The configuration replaces the CPU's previous one, whoever made it, and its counters start from
zero. The caller's hard affinity must name the CPU it runs on: a thread that set its affinity
moves there at its next schedule, so it yields once before configuring. A counter counts all work
on the CPU in the mode, not the caller's alone ([perfmon.md](perfmon.md) § What a value means). A
thread's grant is in effect only while the CPU holds a configuration, so a release ends it on the
CPU and a configuration that holds counters starts it for the bound threads that run there
([perfmon.md](perfmon.md) § The grant).

**Return:** `rax`/`a0`: the read handles on success, one per byte in the order of the events (the
`RDPMC` index on x86-64, the counter CSR's offset from `cycle` on riscv64), `0` for a release;
negative `SyscallError` on failure.

**Errors**, checked in this order: `InvalidCapability`, `InsufficientRights` (as for
`SYS_PMU_INFO`); `InvalidArgument` (`n` past `PMU_CONFIGURE_MAX`, an id that names no event, an
event named twice, or, with `n > 0`, a `mode` that is not one of the three); `NotSupported` (the CPU
has no counters); `InvalidState` (the caller's hard affinity does not name the CPU it runs on);
`NotSupported` (the CPU has fewer than `n` user counters, or does not count one of the events). A
refused configuration leaves the previous one in place, except on riscv64 when the firmware claims
no counter for an event the CPU reports, which leaves the CPU with none ([perfmon.md](perfmon.md)
§ Counters).

---

### `SYS_PMU_BIND` (82)

Grant or revoke a thread's direct user-mode reads of the counters of the CPU it runs on. On
x86-64 the grant is `CR4.PCE`, all-or-nothing: a bound thread can `RDPMC` every counter `RDPMC`
names, the fixed counters, the kernel's reserved counter and, on AMD, the Data Fabric and L3
counters included, not only the configured ones; riscv64 grants the configured counters'
`scounteren` bits alone.

**Arguments:**

| # | Name | Description |
|---|---|---|
| 0 | `pmu_cap` | `PmuControl` capability carrying `Configure` |
| 1 | `thread_cap` | Thread capability carrying `Control` |
| 2 | `on` | `1` to grant, `0` to revoke |

A thread without the grant, or one with it on a CPU that has no user configuration, that reads a
counter takes the CPU's fault (`#GP(0)` on x86-64, an illegal-instruction exception on riscv64),
delivered as its own fault. The change holds before the caller's next instruction when the thread is
the caller; from the thread's first return to user mode after the kernel's interrupt reaches its
CPU when it runs on another; and from its next dispatch otherwise ([perfmon.md](perfmon.md)
§ The grant). The grant holds until a bind revokes it or the thread exits: revoking the
`PmuControl` capability does not end it.

**Return:** `rax`/`a0`: 0 on success; negative `SyscallError` on failure.

**Errors**, checked in this order: `InvalidCapability`, `InsufficientRights` (as for
`SYS_PMU_INFO`); `InvalidCapability` (`thread_cap` names no Thread); `InsufficientRights` (the
Thread cap lacks `Control`); `InvalidArgument` (`on` is neither 0 nor 1); `NotSupported` (the
calling CPU has no counters).

---

## Revocation Notes

### `SYS_CAP_REVOKE` targets the caller's own CSpace

`SYS_CAP_REVOKE` takes a capability in the caller's own CSpace and invalidates
all capabilities derived from it, across all processes; the target slot itself is
preserved. It cannot target a capability in a remote process's CSpace directly —
to revoke authority delegated to another process, revoke the intermediary
capability held in the caller's own CSpace.

### Delegating with the "derive twice" pattern

To delegate authority that can later be revoked without losing your own access:

```
1. Hold capability C (the original)
2. Derive C1 from C — you retain C1 as an intermediary
3. Derive C2 from C1 — C2 is the delegated capability
4. Transfer C2 to the child process via SYS_CAP_COPY or IPC
5. To revoke: call SYS_CAP_REVOKE(C1) — destroys every descendant of C1,
   including C2. You still hold C and C1, ready to re-delegate.
```

This pattern works because revocation is subtree-local: revoking C1 removes C1's
descendants (including C2) but leaves C1 itself, C, and any other children of C
intact (see [capability-internals.md](capability-internals.md) § Safe Delegation: the
"Derive Twice" Pattern).

---

## Atomicity and Preemption Guarantees

- **Capability transfer is all-or-nothing at commit.** Either every capability's
  move begins with the message or none does. A refusal that arises after the sender
  blocked delivers the message with zero capabilities, and the sender keeps them (see
  [ipc-design.md](../../../docs/ipc-design.md) § Message Format). The per-capability
  outcomes of a move batched after commit are specified in
  [capability-internals.md](capability-internals.md) § Move.

- **Capability operations complete before a successful return.** Derivation, deletion, and
  revocation each complete fully before the syscall returns success; the `Interrupted` and
  `InvalidState` returns of `SYS_CAP_DELETE` and `SYS_CAP_REVOKE` leave the work partially
  done (see those sections). A revocation that affects capabilities in other processes
  completes before `SYS_CAP_REVOKE` returns success; a large revocation proceeds in bounded
  batches, so other CPUs can observe not-yet-revoked descendants (still usable) mid-syscall —
  the fully revoked state is guaranteed only at a successful return (see
  [capability-internals.md](capability-internals.md) § Revocation Algorithm).

- **Memory mapping operations are atomic with respect to the address space.** After
  `SYS_MEM_MAP`, `SYS_MEM_UNMAP`, or `SYS_MEM_PROTECT` returns, every CPU observes the
  updated mapping on its next access. Rewrites that could leave a dangerous stale entry (unmap,
  permission narrowing, frame replacement) complete a synchronous cross-CPU TLB
  shootdown before returning; fresh maps and permission widenings instead rely on the
  page-fault handler's spurious-fault retry, which re-walks the live page table on
  first remote access (see [memory-internals.md](memory-internals.md) § SMP TLB Shootdown).
  Either way the end state is coherent before the access completes. A call continued between its
  2 MiB pieces (§ Continued Syscalls) is not atomic for its whole span: until it returns, another
  thread can observe the pieces done changed and the rest not, and each piece completes its
  shootdown before the next begins.

- **Syscalls are not preempted.** Syscall context runs with interrupts masked.
  Long-running operations (revocation traversal, SMP TLB shootdown waits) proceed in
  bounded batches or in preempt-disabled, interrupt-enabled windows, and re-check
  state between batches (see [scheduling-internals.md](scheduling-internals.md)
  § Lock Hierarchy). `SYS_MEM_MAP`, `SYS_MEM_UNMAP`, `SYS_MEM_PROTECT` and `SYS_MMIO_MAP`, and
  `SYS_MEMORY_ZERO`, `SYS_MEMORY_WRITE` and `SYS_MEMORY_COPY`, whose pages the caller names,
  take the interrupts pending on their CPU between their 2 MiB pieces or 16-page batches, and are
  continued there when a thread may outrank the caller, a displacement names it (a home pass, a
  pull that keeps a pass, or a tick that finds a tail thread due or a passed one waiting past the
  caller's quantum), or the caller owes the CPU for a
  slice that expired during the call with a thread queued in its run queue or a higher one
  (§ Continued Syscalls, § `SYS_MEMORY_ZERO`; [memory-internals.md](memory-internals.md)
  § Interrupt Windows of the Mapping Syscalls).

- **Blocking syscalls are interruptible.** Any syscall that can block (`SYS_IPC_CALL`,
  `SYS_IPC_RECV`, `SYS_IPC_REPLY_RECV`, `SYS_NOTIFICATION_WAIT`, `SYS_EVENT_RECV`,
  `SYS_WAIT_SET_WAIT`, `SYS_THREAD_SLEEP`) returns `Interrupted` if the calling thread is stopped
  via `SYS_THREAD_STOP`, or, `SYS_IPC_CALL` apart, is posted an upcall it does not mask
  (`SYS_THREAD_POST_UPCALL`), unless its wake (a delivery, or the elapsed deadline of a sleep or a
  timed wait) was claimed first. `SYS_IPC_CALL` is atomic with respect to upcalls: an upcall posted
  to a thread queued on the endpoint or awaiting its reply, or pending when the call begins, ends
  neither wait, and is delivered at the call's own return with the call's result in the registers
  ([fault-handling.md](../../../docs/fault-handling.md#asynchronous-upcalls) § Asynchronous Upcalls,
  Blocking syscalls; [thread-lifecycle-and-sleep.md](thread-lifecycle-and-sleep.md) § Upcall
  Cancel-and-Wake Protocol). `SYS_NOTIFICATION_WAIT`, `SYS_EVENT_RECV`, and `SYS_WAIT_SET_WAIT` also
  return `Interrupted` when the object waited on is destroyed under the caller, and `SYS_IPC_CALL`
  returns it when the receiving thread receives again before replying or is destroyed before
  replying. `SYS_IPC_CALL`, `SYS_IPC_RECV` and `SYS_IPC_REPLY_RECV` queued on an endpoint return
  `NoReceiver`, not `Interrupted`, when the last capability with the Receive right goes or the
  endpoint is destroyed under them. `SYS_IPC_REPLY_RECV` returns these errors, and `WouldBlock`,
  from its receive, after its reply was delivered and its caller woken: a retry receives with
  `SYS_IPC_RECV` and does not reply again. `SYS_THREAD_START` returns `Interrupted` when its caller
  is stopped while the start waits for the target to settle; nothing is started.

- **Blocking syscalls and `SYS_THREAD_YIELD` reset the run-limit count.** Entry to each syscall
  the bullet above names as one that can block, whether or not it then blocks, and to
  `SYS_THREAD_YIELD`, sets the calling thread's run-limit count to zero; no other syscall does
  ([scheduler.md § Run Limit](scheduler.md#run-limit)).

---

## Constants

| Constant | Value | Meaning |
|---|---|---|
| `MSG_DATA_WORDS_MAX` | 64 | Maximum data words per message |
| `MSG_CAP_SLOTS_MAX` | 4 | Maximum capabilities per message |
| `WAIT_TRY_ONCE` | `u64::MAX` | The `timeout_ms` that makes `SYS_IPC_RECV`, the receive of `SYS_IPC_REPLY_RECV`, `SYS_NOTIFICATION_WAIT`, `SYS_EVENT_RECV`, or `SYS_WAIT_SET_WAIT` a non-blocking try-once |
| `IPC_CALL_TIMEOUT_SHIFT` | 32 | Bit position of `SYS_IPC_CALL`'s `timeout_ms` in its arg 2, above `data_count` |
| `CSPACE_IPC_RECV_RESERVE` | 4 | Free slots every CSpace keeps back from general allocations for IPC capability transfer (§ Error Codes) |
| `CSPACE_SLOTS_PER_PAGE` | 56 | Capability slots one donated CSpace slot page backs |
| `CSPACE_BODIES_PER_PAGE` | 31 | Capability bodies one page of a CSpace's body arena holds |
| `IOPORT_BINDING_TABLE_PAGES` | 3 | Most CSpace growth-budget pages a thread's first `ioport_bind` takes for its port-binding table |
| `PRIORITY_MIN` | 1 | Lowest priority a userspace thread may be assigned (0 is the idle band) |
| `PRIORITY_MAX` | 30 | Maximum priority for userspace threads |
| `EVENT_QUEUE_MAX_CAPACITY` | 2^20 | Maximum entries, and maximum observer nodes, in an event queue |
| `MAX_THREAD_MEM_COPY` | 4096 | Most bytes one `SYS_THREAD_READ_MEM`, `SYS_THREAD_WRITE_MEM` or `SYS_THREAD_READ_EXT_REGS` copies |
| `MAX_PAGE_RUNS` | 128 | Most runs one `SYS_THREAD_LIST_PAGES` writes |
| `MAX_HARVEST_PAGES` | 4096 | Most pages one `SYS_ASPACE_HARVEST` reports |
| `KLOG_LINE_MAX` | 512 | Most text bytes of one kernel log record; a longer line is cut and flagged |
| `KLOG_RECORD_MAX` | 536 | Bytes of a kernel log record at its longest: the 24-byte header and `KLOG_LINE_MAX` |
| `KLOG_READ_MAX` | 16384 | Most bytes one `SYS_KERNEL_LOG_READ` writes |
| `KLOG_STALL_MS` | 1000 | Milliseconds an attached kernel log reader may leave a record unread, measured from its append or from the reader's last read of a new record when that came later, before the kernel writes its lines directly |
| `PMU_CONFIGURE_MAX` | 8 | Most events one `SYS_PMU_CONFIGURE` takes |
| `BOOT_PROTOCOL_VERSION` | 32 | Expected version in `BootInfo.version` |

The values are those of the [`abi/syscall`](../../../abi/syscall/src/lib.rs) and
[`abi/boot-protocol`](../../../abi/boot-protocol/src/lib.rs) crates, which are the
source of truth.

---

## Summarized By

[Kernel Handoff Contract](../../boot/docs/kernel-handoff.md), [core/kernel/README.md](../README.md),
[Architecture Abstraction Layer](arch-interface.md),
[Capability Subsystem Internals](capability-internals.md),
[Kernel Cross-Boundary Disclosure Inventory](cross-boundary-disclosure.md),
[Kernel Entropy Subsystem](entropy.md), [IPC Subsystem Internals](ipc-internals.md),
[Memory Subsystem Internals](memory-internals.md), [Kernel Performance Counters](perfmon.md),
[Scheduler Internals](scheduler.md),
[SMP Scheduling and Locking Invariants](scheduling-internals.md),
[Thread Lifecycle and Sleep List Invariants](thread-lifecycle-and-sleep.md),
[core/ktest/README.md](../../ktest/README.md),
[Capability Model](../../../docs/capability-model.md),
[Device Management](../../../docs/device-management.md), [IPC Design](../../../docs/ipc-design.md),
[Process Lifecycle](../../../docs/process-lifecycle.md),
[Supervision](../../../docs/supervision.md),
[Testing](../../../docs/testing.md),
[runtime/ruststd/README.md](../../../runtime/ruststd/README.md),
[services/drivers/serial/README.md](../../../services/drivers/serial/README.md),
[memmgr Memory Pool](../../../services/memmgr/docs/memory-pool.md),
[Restart Protocol](../../../services/svcmgr/docs/restart-protocol.md),
[shared/syscall/README.md](../../../shared/syscall/README.md)




