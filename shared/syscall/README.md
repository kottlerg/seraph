# shared/syscall

Userspace Rust wrapper functions for the Seraph syscall interface.

Thin `no_std` wrappers that issue the architecture-specific instruction (`SYSCALL` on x86-64,
`ECALL` on RISC-V) and return the kernel result, per the [syscall
specification](../../core/kernel/docs/syscalls.md). All syscall numbers, error codes, and constants
come from [`abi/syscall/`](../../abi/syscall/README.md). Beyond the inline-assembly invocation
layer, a few wrappers do work in userspace. Five reject, without issuing the syscall, a zero the
kernel would read as an argument left out: `cap_create_endpoint_anchored` and
`cap_create_notification_anchored` return `InvalidCapability` for an anchor of 0 ("no anchor") and
`cap_copy` for a destination `CSpace` of 0 ("the caller's own"), and `cap_derive_badge` returns
`InvalidArgument` for a badge of 0 ("inherit") and `cap_derive_range` for a length of 0 ("the
whole"). Others compose calls: `cap_revoke_all` repeats `cap_revoke` while it reports `Interrupted`,
yielding the CPU before each further call, and `random_u64` draws through `getrandom` and returns
`InvalidState` on a short count. `thread_configure` and `thread_configure_with_tls` build the
register file a thread starts with and write it through `SYS_THREAD_WRITE_REGS`. Untyped entries
(`raw_syscall3` to `raw_syscall6`) pass their argument registers as given, for harness tests of the
kernel's argument validation that need register values the typed wrappers cannot express;
`getrandom_raw`, `entropy_contribute_raw`, `thread_read_regs_raw`, `thread_write_regs_raw`,
`thread_read_mem_raw`, `thread_write_mem_raw`, and `aspace_harvest_raw` likewise take a raw buffer
pointer for the kernel's buffer-validation tests.

A wrapper is safe when nothing it can make the kernel do reaches memory a live Rust object
occupies: buffers the kernel writes or reads are slices (`getrandom`, `thread_read_regs`,
`thread_read_mem`, `aspace_harvest`, `thread_list_pages`). The
`cap_create_*` retype wrappers are safe on that rule because the kernel never carves a page some
address space maps, so a retype cannot overwrite bytes the caller reaches through a mapping; one
that would fails with `OutOfMemory`, as § Capability Syscalls of
[core/kernel/docs/syscalls.md](../../core/kernel/docs/syscalls.md#capability-syscalls)
states. The wrappers whose effect the types cannot bound are `unsafe fn`, each with a
`# Safety` contract:
`mem_map`,
`mem_unmap`, `mem_unmap_reclaim`, `mem_protect` and `mmio_map` (on the caller's own address
space, no live object or thread's IPC buffer page in the span, where a part of a live object counts
only when the program accesses it after the call or a live reference or `Box` covers it; for
`mmio_map`, also no Rust reference into the mapping, which any ancestor holder can withdraw, so
`cap_delete` and `cap_revoke` stay safe), and `thread_configure`,
`thread_configure_with_tls` and `thread_write_regs` (a thread of the caller's address space
starts or resumes only on code, a stack, a TLS block, and the IPC buffer page it was created with
dedicated to it), and `thread_write_mem`
(when the thread runs in the caller's address space, the range holds no object the written bytes
invalidate and no reference into it is live, holds no code the program may execute unless the
bytes are code it is entitled to run there and no thread executes the range during the write,
and no other access to the range, through any pointer or atomic, runs concurrently).

No stability obligation. Not used by the kernel.

---

## Source Layout

```
shared/syscall/
├── Cargo.toml
├── README.md
└── src/
    ├── lib.rs                  # Public syscall wrappers
    └── arch/
        ├── mod.rs              # Per-architecture selection; the raw-wrapper safety contract
        ├── x86_64/mod.rs       # SYSCALL raw wrappers
        └── riscv64/mod.rs      # ECALL raw wrappers
```

---

## Relevant Design Documents

| Document | Content |
|---|---|
| [core/kernel/docs/syscalls.md](../../core/kernel/docs/syscalls.md) | Syscall ABI the wrappers issue |
| [docs/coding-standards.md](../../docs/coding-standards.md) | Arch-dispatch rule this crate follows |

---

## Summarized By

[Syscall Interface Specification](../../core/kernel/docs/syscalls.md),
[Build System](../../docs/build-system.md),
[Capability Model](../../docs/capability-model.md),
[runtime/ruststd/README.md](../../runtime/ruststd/README.md)
