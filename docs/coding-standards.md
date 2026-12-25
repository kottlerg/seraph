# Coding Standards

This document specifies the coding conventions and safety rules that apply to all
source code in the Seraph project.

---

## A. Tooling Invariants

### Formatters

The following tools are mandatory and authoritative. Each is configured at the repo root.

| Language | Tool | Config |
|---|---|---|
| Rust | `cargo fmt` | `rustfmt.toml` |
| C | `clang-format -i <file>` | `.clang-format` |

Formatters MUST be run before committing. Rules enforced by these tools are not
restated in this document. Developers MUST NOT disable or bypass these tools.

`cargo xtask build` and `cargo xtask test` enforce the Rust rule: each runs `cargo fmt --check`
and fails on a file `cargo fmt` would change, naming its file and line, without rewriting it.
CI runs `cargo xtask test` on every pull request, and `cargo xtask build` in each cell the change
owes ([build-system.md](build-system.md) § Continuous Integration).
No check enforces the C rule.

`.editorconfig` is authoritative for editor-level settings (indentation, line endings,
trailing whitespace). Editors MUST respect it.

### Clippy

Clippy defines the baseline for correct Rust code. The following lint groups are mandatory:

- `clippy::all`
- `clippy::pedantic`
- `clippy::cargo`

The following individual lints are additionally mandatory:

- `clippy::unwrap_used`
- `clippy::expect_used`
- `clippy::undocumented_unsafe_blocks`
- From `clippy::restriction`: `allow_attributes`, `allow_attributes_without_reason`,
  `arithmetic_side_effects`, `as_pointer_underscore`, `as_underscore`,
  `assertions_on_result_states`, `dbg_macro`, `default_union_representation`,
  `empty_enum_variants_with_brackets`, `empty_structs_with_brackets`, `fn_to_numeric_cast_any`,
  `get_unwrap`, `indexing_slicing`, `infinite_loop`, `inline_asm_x86_att_syntax`,
  `iter_over_hash_type`, `mem_forget`, `mixed_read_write_in_expression`,
  `multiple_unsafe_ops_per_block`, `panic`, `panic_in_result_fn`, `pointer_format`,
  `precedence_bits`, `pub_without_shorthand`, `renamed_function_params`,
  `rest_pat_in_fully_bound_structs`, `self_named_module_files`, `separated_literal_suffix`,
  `string_slice`, `suspicious_xor_used_as_pow`, `tests_outside_test_module`, `todo`, `try_err`,
  `unimplemented`, `unnecessary_rest_pattern`, `unnecessary_safety_comment`,
  `unnecessary_safety_doc`, `unnecessary_self_imports`, `unneeded_field_pattern`, `unreachable`,
  `unwrap_in_result`, and `wildcard_enum_match_arm`.
- From `clippy::nursery`: `as_ptr_cast_mut`, `collection_is_never_read`,
  `debug_assert_with_mut_call`, `fallible_impl_from`, `large_stack_frames`,
  `literal_string_with_formatting_args`, `non_send_fields_in_send_ty`, `read_zero_byte_vec`,
  `significant_drop_in_scrutinee`, `significant_drop_tightening`, `trailing_empty_array`,
  `transmute_undefined_repr`, `uninhabited_references`, and `volatile_composites`.

`pub_without_shorthand` keeps the `pub(crate)` form, `self_named_module_files` the
`mod.rs` form of a module with children, `separated_literal_suffix` the unseparated
literal suffix (`0u8`), and `tests_outside_test_module` every test in the `#[cfg(test)]` module of
§ D Form.

Each of the lints below, those listed above and `fn_params_excessive_bools` of `clippy::pedantic`,
checks a rule this document states, and a site the rule permits carries an item-level
`#[expect(<lint>, reason = "...")]` (§ E) whose reason gives what the rule asks of it. The rules of
`panic`, `unreachable`, `unwrap_in_result` and `panic_in_result_fn` are in § Error Handling, of
`fn_params_excessive_bools` in § Function Design, of `multiple_unsafe_ops_per_block` in
§ Unsafe Code, of `allow_attributes` and `allow_attributes_without_reason` in § E, of
`non_send_fields_in_send_ty` in § Concurrency, of `pointer_format` in § Cross-Boundary Data
Hygiene, and of `inline_asm_x86_att_syntax` in § C. The others:

- `wildcard_enum_match_arm`: a match on an enum the tree defines names every variant it handles,
  the variants of a shared arm included, so that adding a variant fails the build at every match
  that must decide what to do with it. A wildcard arm remains only over an enum defined outside
  the tree, and its `#[expect]` says so.
- `volatile_composites`: a volatile access reads or writes one primitive at a time (a field, an
  element or a register) at the width the device, the protocol or the memory defines. An array or
  a struct is accessed field by field or element by element, a scrub included.
- `string_slice`: a `str` is split by a pattern method (`strip_prefix`, `split_once`,
  `char_indices`) or by `str::get` with a path for `None`, not by a byte index. An index no such
  form expresses carries an `#[expect]` that says why it lies on a character boundary.
- `significant_drop_tightening`: a lock guard is dropped at its last use, by `drop` or by a
  narrower scope. A guard held past it carries an `#[expect]` naming what the longer hold
  serialises.
- `large_stack_frames`: Clippy estimates a frame as the sum of the function's locals, an upper
  bound on the compiled frame. A function whose estimate exceeds its crate's threshold (below)
  moves its large local off the stack or is split; a frame that stays large carries an
  `#[expect]` naming the large local, its size, and the stack that holds it.

`cargo xtask build` runs Clippy with all warnings treated as errors. Code that does not pass this
configuration is non-compliant. Lint levels live in `[workspace.lints]` in the root `Cargo.toml`,
and all member crates opt in via `[lints] workspace = true`; lint settings live in `clippy.toml`
(below). A crate-root or module-root lint level MUST NOT enable a Clippy lint: a Clippy lint the
project enforces is enforced in `[workspace.lints]`, for every crate.

Two of the lints take a setting from Clippy's configuration file, `clippy.toml`. The root
`clippy.toml` sets `max-fn-params-bools = 0`, so that `fn_params_excessive_bools` reports every
function with a `bool` parameter in every crate, and `stack-size-threshold`, the frame above which
`large_stack_frames` reports. The threshold is a quarter of the smallest stack any of the crate's
code runs on. The root `clippy.toml` sets 8192 bytes, a quarter of the 32 KiB a process's main
thread is given unless it declares its own stack (`DEFAULT_PROCESS_STACK_PAGES`,
`abi/process-abi`): the stack a userspace crate's code can count on, since a `std` main thread's
growth past it is not guaranteed. A crate whose smallest stack differs takes its threshold from a
`clippy.toml` in its own directory, or in a directory above it whose crates all share that stack,
and the file's comment names the stack: `core/boot` and `core/kernel`; the `abi/` and `shared/`
crates and every other crate init links, which run on the 16 KiB of a kernel stack or of init
(`INIT_STACK_PAGES`); a service that declares a larger stack with `stack_pages!`; and the host
crates under `xtask/`. A stack that a crate sizes for one entry function of its own, a test
fixture, does not set the crate's threshold: the fixture's sizing answers for that function. Clippy
reads only the nearest `clippy.toml`, searching upward from the crate's manifest directory, and
merges none, so every other `clippy.toml` restates each setting of the root file,
`max-fn-params-bools` with the root's value, which a host test of `cargo xtask test` checks.

`cargo xtask test` runs Clippy over test code before it runs the tests: the test configuration
(`cargo clippy --tests`) of every package it tests, once for each architecture's Linux target
(`x86_64-unknown-linux-gnu` and `riscv64gc-unknown-linux-gnu`), so test code gated on either
architecture is linted on any host, with all warnings treated as errors. `xtask`, which builds only
against the prebuilt `std` (§ Dependencies), is linted for the host target alone. Test code is held
to the configuration above except for nine lints, which that pass allows: `unwrap_used`,
`expect_used`, `unwrap_in_result`, `panic`, `unreachable`, `panic_in_result_fn`, `indexing_slicing`,
`string_slice` and `arithmetic_side_effects`. In a test, an unwrapped error, an explicit panic, a
panic in a function that returns `Result`, an out-of-range index, a slice off a character boundary
and an overflow each fail the test, which is how a test reports a defect; the lints exist to keep
those outcomes out of production code (§ Error Handling). The list `TEST_RELAXED_LINTS` in
`xtask/src/commands/test/host.rs` is the one place the relaxation is stated, and a test does not
suppress these lints at its own site. The pass sees the code outside the test modules too, as
the test configuration compiles it; the build's pass lints that code without the relaxation.

A site that `indexing_slicing` or `arithmetic_side_effects` reports is fixed by a checked, wrapping
or saturating operation chosen for the meaning the code already has, a `get` with an error path
the function already returns, or a restructuring that removes the index; a fix that sends an
out-of-range input down a different path carries a host test of that input (§ D). A site none of
these can express is a suppression under § E.

### Markdown

Markdown source MUST be soft-wrapped to the project column limit (100 characters). Exempt, since
the syntax cannot break them: a Markdown table row; a line consisting of one link, image, badge,
or bare URL construct, optionally preceded by a list-item marker and followed by sentence
punctuation or closing parentheses; and a leading YAML front-matter block, which is metadata
rather than Markdown source. Cells and link text SHOULD stay short. `cargo xtask lint-docs`
([xtask/README.md](../xtask/README.md)) checks the limit.
Paragraphs are separated by exactly one blank line.
Hard line breaks MUST NOT be used for visual layout only.

### Dependencies

No crate from a registry is a dependency anywhere in the workspace: a `Cargo.toml` MUST NOT name
one as a dependency of any kind. Code the pinned toolchain ships (std and the crates its sysroot
and `rust-src` carry) is inside the trust boundary, as it already is for the OS, whose std embeds
vendored `libc`, `hashbrown` and `rustc_demangle`. A host crate reaches a crate of the sysroot by
`extern crate` under `#![feature(rustc_private)]`, with no Cargo entry; such a crate builds only
against the prebuilt `std`, never beside a `std` built from source (`-Zbuild-std`), and only on a
host whose `std` carries that crate ([build-system.md](build-system.md#toolchain) § Toolchain).

---

## B. Safety and Correctness Invariants

### File Headers

Every source file MUST open with a license block, a path line, and a brief description.
Author names and dates MUST NOT appear in file headers — version control handles that.

#### Structure

Elements appear in this order, each separated by a blank line:

1. **License block** — SPDX identifier, then copyright line(s)
2. **Path** — repository-relative path to this file
3. **Description** — brief summary of the file's purpose

For shell scripts with a shebang, the shebang MUST precede the license block on line 1.

#### License Block

```
SPDX-License-Identifier: GPL-2.0-only
Copyright (C) <year> <name> <email>
```

Comment syntax follows the file type: `//` for Rust and assembly, `#` for shell and YAML. Files
using block comments use the `/* * ... */` style throughout, headers included.

#### Description in Rust Files

Rust files MUST use `//!` inner doc comments for the description rather than plain
comments. These are the module's rustdoc entry. The first `//!` line is the short
summary shown in module index views; additional paragraphs, separated by a blank `//!`
line, appear only on the module's own page. Crate-level attributes (`#![no_std]`,
`#![cfg_attr(...)]`) follow the `//!` block.

#### Third-Party Attribution

Files derived from third-party sources list the original copyright first, with a note
identifying the source. Add your own copyright only for meaningful original contributions.

---

### Naming

#### General Rules (All Languages)

- `snake_case` for variables, functions, and modules
- `SCREAMING_SNAKE_CASE` for constants and macros
- Names SHOULD be self-describing. If a name requires a comment to explain what it refers
  to, rename it instead.
- Abbreviations SHOULD be used only when universally understood in context (`addr`, `buf`,
  `len`, `idx`). Avoid novel abbreviations.

#### Rust

| Item | Convention | Example |
|---|---|---|
| Variables, functions, methods | `snake_case` | `frame_count` |
| Modules | `snake_case` | `memory::paging` |
| Types (structs, enums, unions) | `PascalCase` | `PageTable` |
| Traits | `PascalCase` | `FrameAllocator` |
| Constants and statics | `SCREAMING_SNAKE_CASE` | `MAX_ORDER` |
| Enum variants | `PascalCase` | `Error::OutOfMemory` |

#### C

| Item | Convention | Example |
|---|---|---|
| Variables and functions | `snake_case` | `map_region` |
| Typedef'd structs and enums | `snake_case_t` | `process_t` |
| Macros and constants | `SCREAMING_SNAKE_CASE` | `PAGE_SIZE` |

Struct and enum tags use plain `snake_case` without `_t`:

```c
typedef struct process
{
    pid_t pid;
    char* name;
} process_t;
```

#### Assembly

Follow the target architecture's register naming conventions. Labels use `snake_case`.
Global symbols are prefixed with the component name to avoid collisions
(e.g. `kernel_entry`, `boot_gdt`).

---

### Function Design

- Functions SHOULD do one thing. If a function needs a comment to separate phases, split it.
- Functions SHOULD be under 50 lines. Functions over 100 lines require strong justification.
- A `bool` parameter that chooses what the function does MUST NOT be used: the choice is an
  enum whose variants name the behaviours, or separate functions where every caller fixes the
  choice. A `bool` parameter that is data, a value the function stores, encodes, compares or
  reports (a bit of a register or of a message word, a field of a record, an outcome it
  records), is permitted and carries `#[expect(clippy::fn_params_excessive_bools, reason =
  "...")]` naming the value, since the lint reports every `bool` parameter (§ Clippy) and cannot
  tell the two apart.

---

### Error Handling

#### Rust

- All fallible operations MUST return `Result`. Callers MUST handle errors explicitly.
- `unwrap()` and `expect()` MUST NOT be used in production code paths. Permitted in tests
  and in `const` contexts where the value is statically guaranteed.
- `panic!` and `unreachable!` MUST NOT be used in production code. A failure the caller can act
  on is an error the function returns, and a condition whose failure means the code is wrong is
  an assertion (§ Assertions). In a function that returns `Result` or `Option`, a check whose
  failure the function can report is that error, not an assertion or an `expect`. A panic is the
  last resort for an unrecoverable state neither form expresses, such as a match arm the code's
  invariants exclude; the site carries `#[expect(clippy::panic, reason = "...")]` (or
  `clippy::unreachable`) whose reason names that state. `clippy::panic`, `clippy::unreachable`,
  `clippy::panic_in_result_fn` and `clippy::unwrap_in_result` check this (§ Clippy); test code
  reports a defect by panicking and is exempt as § Clippy and § E state.
- Error types are defined per-subsystem and carry enough context for the caller to decide
  without inspecting internal state.

#### C

- Functions that can fail MUST return a status code or a sentinel error value. Error paths
  MUST be documented in the function comment.
- Return values from fallible functions MUST NOT be silently discarded. If intentionally
  ignored, document why.

---

### Assertions

Assertions communicate invariants — conditions that must hold for the program to be
correct. They are not error handling.

- `debug_assert!` / `assert()` in debug builds: use liberally for internal invariants.
  Removed in release builds.
- `assert!` / unconditional `assert()`: use only for invariants whose violation indicates
  an unrecoverable correctness failure. Remain in release builds; use sparingly.
- External values (user input, hardware registers, boot info) MUST NOT be asserted on.
  Return an error instead.

---

### Unsafe Code

- Unsafe blocks MUST be as small as possible — wrap only the lines that require it.
- An unsafe block MUST hold one unsafe operation (a raw-pointer dereference, a call of an unsafe
  function or method, an access to a mutable static, an inline-assembly invocation, or a read of
  a union field), so that each operation has a SAFETY comment of its own;
  `clippy::multiple_unsafe_ops_per_block` checks this (§ Clippy). A block that holds several is
  split, and each new block carries its own SAFETY comment.
- Several operations MAY share one block when one invariant is the whole justification of each,
  so that the SAFETY comment any one of them would carry alone states that invariant and nothing
  else, and when each is an access to memory or registers the invariant names, at a place it
  fixes, or the offset of a pointer by a constant to such a place: a run of field accesses through
  pointers to the objects one held lock serialises, or of accesses at constant offsets to the
  registers of one device under one mapping. An operation that needs a fact of its own takes a
  block of its own: a pointer offset by a computed value, whose bound is that fact; a call whose
  `# Safety` contract asks more than the invariant, the call of a function pointer loaded through
  a raw pointer among them; and an operation that relies on an earlier one of the block, such as
  a slice formed over memory the block has just zeroed. The shared block carries
  `#[expect(clippy::multiple_unsafe_ops_per_block, reason = "...")]` on the statement or
  expression that holds it, above its `// SAFETY:` comment, since
  `clippy::undocumented_unsafe_blocks` reads the comment only directly above the block. The
  `reason` names the shared invariant and is the rationale § E requires; the SAFETY comment shows
  that the invariant holds.
- Every unsafe block MUST be preceded by a `// SAFETY:` comment explaining why the
  operation is sound: what invariants hold, what has been checked, and why safe Rust
  cannot express it.
- Unsafe SHOULD NOT be used to work around a design problem — reconsider the design
  first. No lint checks this rule, and the pre-merge review reports it only where the
  workaround is a defect ([conventions.md](conventions.md) § Findings): a safety contract
  the code does not uphold, or one its callers cannot.
- `unsafe fn` MUST document their safety contract under a `# Safety` rustdoc heading.

```rust
// SAFETY: `ptr` is non-null and correctly aligned, and we hold the exclusive
// lock on this region for the duration of this call.
let value = unsafe { ptr.read() };

#[expect(
    clippy::multiple_unsafe_ops_per_block,
    reason = "every write is to a COM1 register, which the caller's contract gives this function"
)]
// SAFETY: the caller runs in ring 0 and calls this once, before any other COM1 access.
unsafe {
    outb(COM1 + 1, 0x00); // disable all interrupts
    outb(COM1 + 3, 0x80); // DLAB = 1 (access divisor latch)
}
```

---

### Memory Allocation

- All allocation paths MUST handle failure explicitly — no silent OOM.
- In the kernel, prefer static or pool allocation on hot paths. Document why dynamic
  allocation is acceptable at each site where it appears.
- Allocation MUST NOT occur inside interrupt handlers.

---

### Kernel Stack Frames

Every function of the riscv64 kernel image MUST have a fixed stack frame of at most 2032 bytes
(`RISCV64_KERNEL_FRAME_MAX` in `xtask/src/stack_sizes.rs`). On riscv64 a `call` writes nothing to
the stack, and a larger frame's split prologue leaves up to 6120 bytes below its return-address
save unwritten (the rest of its first, 2032-byte adjustment and up to a page of the second, which
no probe touches), so a larger frame can step over a kernel stack's one-page guard without
touching it. With every frame within the
bound, two consecutive stack stores are less than 4064 bytes apart and no guard page lies between
them; 2032 bytes is also the largest frame LLVM allocates in one adjustment, so no frame within
the bound is split.
[memory-internals.md § Kernel Stack Guards](../core/kernel/docs/memory-internals.md#kernel-stack-guards)
states the guarantee for each architecture.

- A value too large for the bound is not built on the stack. It is written in place into the
  memory it is handed over in, held in a static or in the per-CPU syscall scratch buffer
  (`core/kernel/src/syscall/scratch.rs`) when its context makes that storage exclusive, or
  split into smaller values held by different functions.
- `cargo xtask build` builds the riscv64 kernel with `-Z emit-stack-sizes` and fails, naming each
  function and its frame, when the image's `.stack_sizes` section records a frame above the
  bound, in debug and release builds alike. Clippy's `large_stack_frames` (§ Clippy) estimates
  frames before code generation and is an earlier, coarser signal; the build's check is the
  rule's test.
- The bound binds the kernel's riscv64 image only. On x86-64 a `call` pushes its return address
  and the probes touch every page a frame spans, so a frame of any size meets the guard.

---

### Concurrency

- Shared mutable state MUST be protected by an explicit synchronisation primitive. Use
  `Mutex<T>` rather than a bare `T` with a separate lock — the type system should enforce
  the invariant. The exception is a kernel field whose owner a design document records:
  - a thread-control-block field whose owner
    [scheduling-internals.md § Cross-CPU TCB Ownership](../core/kernel/docs/scheduling-internals.md#cross-cpu-tcb-ownership)
    names (the TCB's own `sched_lock`, a CPU's `scheduler.lock`, the resident-CPU hold of a
    lifecycle commit, `THREAD_REGISTRY_LOCK`, the lock of the source or wait set the thread is
    parked on, the sleep-list lock of the thread's `sleep_cpu` for its sleep-list node, the timer
    pop's batch for the expiry snapshot that batch takes, or, for a field that table assigns to it,
    the claim on the thread's park episode);
  - a field of an IPC object, a source or a wait set, that the object's own `lock` serialises, as
    the object's § Object Structure in [ipc-internals.md](../core/kernel/docs/ipc-internals.md)
    records;
  - a death-observer node's link and correlator, which the lock of the list holding the node
    serialises (its queue's `lock` on the free list, the owner thread's `sched_lock` or the owner
    address space's `death_lock` on an owner chain, the sole-reference table's `lock` on a table
    chain), as
    [ipc-internals.md § Event Queue](../core/kernel/docs/ipc-internals.md#event-queue-corekernelsrcipcevent_queuers)
    records;
  - a field of a per-CPU scheduler that its `lock` serialises, as
    [scheduling-internals.md § Lock Hierarchy](../core/kernel/docs/scheduling-internals.md#lock-hierarchy)
    records;
  - an address space's terminal-end observer state, which its `death_lock` serialises, as
    [memory-internals.md § Address Space Objects](../core/kernel/docs/memory-internals.md#address-space-objects-mmaddress_spacers)
    records.

  Such a field MAY be a bare `T` when a rustdoc names that owner: the field's own for a
  thread-control-block field, whose owners differ field by field; for any other object, the
  object's rustdoc, or the field's own, names the lock that owns it.
- An `unsafe impl Send` for a type with fields that are not `Send` carries
  `#[expect(clippy::non_send_fields_in_send_ty, reason = "...")]` naming the lock, or the owner
  rule above, that serialises those fields; its SAFETY comment shows that the rule holds.
- Prefer message passing over shared memory; shared memory is a deliberate optimisation,
  not the default; every read of it follows § Peer-Writable Memory.
- Lock ordering MUST be documented and consistent. When acquiring multiple locks, always
  take them in the documented order.
- A lock SHOULD NOT be held across an IPC call or any operation that may block.

---

### CPU-Count Width

These rules bind the kernel and the bootloader (`core/kernel/`, `core/boot/`) and every in-tree
crate either one depends on. They keep the CPU count a single definition, the boot's `cpu_count`,
bounded by the sanity ceiling `MAX_CPUS`, so a width defect is visible in review rather than only
in a boot at the boundary CPU counts ([testing.md](testing.md#coverage-tiers) § Coverage tiers).

- A structure with one entry or one bit per CPU MUST take its width from the boot's CPU count: a
  per-CPU slab the kernel's `alloc_per_cpu_slab` sizes at the boot CPU count, or a CPU set
  (`AtomicCpuMask`, `cpu_count.div_ceil(64)` words held with its object). `MAX_CPUS` MUST NOT
  size one. A literal (`64`, `256`, or any other) MUST NOT stand in for the CPU count or a
  CPU-set width, and a fixed-width integer (`u64`, `u128`) MUST NOT hold a set of CPUs.
- A CPU index or CPU count MUST NOT be converted with `as` to an integer type that cannot
  represent `MAX_CPUS` (an `as u8` truncates at 256 CPUs).
- A fixed-width window an external interface defines (the SBI `hart_mask` and `hart_mask_base`
  pair) is not a set of CPUs the kernel holds; the code filling it MUST reject or split an index
  the window cannot hold.

---

### Cross-Boundary Data Hygiene

Kernel virtual addresses, kernel pointers, and any value derived from one — a
pointer cast to an integer, a fixed kernel VA, a kernel return address, a saved
kernel stack pointer — MUST NOT cross into userspace. This covers every
cross-boundary output: syscall return registers, IPC label/badge/data/cap-slot
fields, fault and exception messages, exit and death reasons, `SYS_CAP_INFO` /
`SYS_SYSTEM_INFO` selectors, and `SYS_ASPACE_QUERY` results.

- Kernel-minted identifiers observed across the boundary MUST be opaque and
  unguessable — drawn from the entropy root (`entropy::next_u32` /
  `entropy::fill_bytes`), never a monotonic counter that leaks creation counts or
  rates.
- A value that must cross and cannot be made opaque MUST be fixed by ABI contract
  (an enum discriminant, a constant, or a count) and documented as such.
- A physical address MAY cross only where an ABI contract requires it and the caller
  already holds the capability the address describes; the kernel virtual mapping of
  that physical address MUST NOT be exposed.
- Kernel-pointer values MAY appear only in kernel-owned console diagnostics that
  userspace cannot read back: the serial-only class
  [docs/console-model.md](console-model.md) § Ownership across the boot lifecycle
  defines, with the known sites listed in
  [core/kernel/docs/cross-boundary-disclosure.md](../core/kernel/docs/cross-boundary-disclosure.md)
  § Kernel console diagnostics. They MUST NOT reach a userspace IPC or log channel. Each format
  of a kernel pointer (`{:p}`, or `{:?}` of a raw pointer) carries
  `#[expect(clippy::pointer_format, reason = "...")]` naming the serial-only sink it prints
  through, such as a panic or assertion message, which the panic handler prints through
  `console::panic_write_fmt`.

New or changed cross-boundary outputs MUST be classified in the kernel
cross-boundary disclosure inventory (`core/kernel/docs/cross-boundary-disclosure.md`)
in the same change.

### Peer-Writable Memory

Memory is peer-writable to the code that reads it when another party can write it during the
read: a mapping of a Memory capability that another process can also write (memory a client lends
a server, a shared ring, a page mapped from a capability another process holds writable), memory
a device writes by DMA (a virtqueue's used ring, a buffer a device fills), and, for the kernel,
user memory, which another thread of the process can write. Memory is not peer-writable to the
reader when every other party that can write it is one no read form defends against: a holder of a
Thread capability with `RIGHTS_THREAD_CONTROL` on one of the reader's threads, which can write any
page of the reader's address space (`SYS_THREAD_WRITE_MEM`), and memmgr for a page it allocated,
to which it keeps a writable capability and which, as its allocator, it could hand to any party. A
device's registers are not memory; § C and `volatile_composites` (§ Clippy) govern their reads.
These rules bind every read of peer-writable memory, whatever the reader's trust in the peer:

- Each value MUST be read once, into a local or into memory the peer cannot reach, before any
  check of it.
- Every check and every use of the value MUST read that copy. A read of the same bytes again
  yields a new value, which MUST be checked again before it is used.
- The read MUST be an atomic load, a volatile read of one primitive, or a copy that runs once by
  construction: `shmem::PeerMemory` in userspace, which copies into private memory, loads a word
  once, and loads a header word once and clamps it, and, in the kernel, `uaccess::copy_from_user`
  and its restartable form, through the caller's mapping, and `cpu::copy_once`, through the direct
  map, each an assembly copy the compiler cannot repeat. A plain load, a dereference,
  `copy_nonoverlapping` and a slice formed over the memory MUST NOT be used: the compiler may
  repeat such a read, or replace a later read of the copy with a read of the source, which makes
  one read two.
- A Rust reference (`&T`, `&mut T`, `&[T]`) MUST NOT be formed over peer-writable memory, apart
  from a shared reference to an atomic type or to a `#[repr(C)]` struct whose every field is
  atomic (`SpscHeader`), which MAY be formed: a reference asserts that no other party writes the
  bytes while it lives, which the peer can break at will.
- A field the peer writes and the reader uses to size, place or count an access (an index, a
  length, a count, an offset) MUST be read by an atomic load where the project defines its layout,
  and MAY be read by a volatile read where a device specification does.
- Such a field MUST be clamped to, or checked against, a bound held in the reader's own memory
  (the size it mapped, the requests it has outstanding) before that use. The bound MUST NOT come
  from peer-writable memory.

[docs/peer-writable-memory.md](peer-writable-memory.md) states how the sites that read
peer-writable memory are found and lists each, marked as following these rules or not. A change
that adds a site, removes one, or changes how one reads MUST update the list in the same change.

---

### Documentation

- All public APIs MUST have rustdoc comments covering behaviour, arguments, return value,
  and all error variants.
- Comments explain *why*, not *what*. Self-evident code needs no comment; non-obvious
  logic must explain its reasoning.
- TODO comments follow [documentation-standards.md](documentation-standards.md) § Incomplete
  Work Markers and MUST additionally state why the work was deferred.
- Architecture decisions not obvious from the code belong in the relevant `docs/` file,
  not only in inline comments.
- Comments and rustdoc MUST reference code by stable identifier (symbol, function, const,
  type, or behaviour), never by line number. A `path:line` reference rots silently as files
  shift; reserve it for review and chat. A bare file path (no line) is acceptable for
  cross-file navigation.

### Log Messages

A log message is the text a call site gives a log call (`seraph::log!`, a kernel print): the
console line without the prefix its sink adds (the timestamp, the level and the sender's name).
The levels, and which one a line takes, are in
[services/logd/docs/ipc-interface.md § Levels](../services/logd/docs/ipc-interface.md#levels),
including the lines an xtask check or a CI pattern matches, which change only with their check.
These rules govern every new or changed message; existing messages are brought to them
separately. In every crate, `cargo xtask build` checks the rules that a message's literal
shows by itself, in the log calls it reads
([xtask/README.md](../xtask/README.md#cargo-xtask-build) § `cargo xtask build`).

- A message MUST report one event: what happened, to what, and the values needed to act on it,
  and nothing else.
- A report of one event that takes several lines (a register dump, a crash report, a scheduler
  dump) states the event on its first line; each later line carries only values of it, as
  `key=value`, and the rules on what a message reports apply to the report as a whole.
- A message MUST NOT explain: no definition of a term, no reason a value is what it is, no list
  of examples in parentheses, no "etc.", no advice. What a thing means belongs in the
  documentation.
- A message MUST NOT repeat what the line's prefix shows: the sender's name, the level as a word
  (`error:`, `warning:`), or the time.
- A message starts in lower case (an acronym, a unit or an identifier keeps its own case), ends
  with no period and no exclamation mark, and is at most one clause. An optional topic, a
  subsystem's name in lower case, comes first, followed by a colon (`mmio: 261 MiB outside DRAM`).
- A value MUST take its one form: a size in the largest binary unit that gives a whole number
  (`4 KiB`, `261 MiB`); an address, a mask, a reply label or a hardware status in hexadecimal
  with `0x`; an error code in the form its definition gives it (a syscall error as its signed
  decimal, `err=-5`); a count or an id in decimal; a duration with its unit (`12 ms`). A message
  that carries more than two values gives each named value as `key=value`.
- The same event MUST have the same words wherever it is logged, and no variable part splits
  them, so that one search for those words finds every instance. The values follow them; only the
  name of what the event happened to, or the size or count it concerns, comes before them.
- The level says how much a line matters, and the wording MUST NOT: `failed` at ERROR, not
  `error: failed!!`. Each step of a sequence is at DEBUG; INFO is a state change an operator
  wants in a boot log, logged once. A failure message names what failed and the error value, and
  says what the system does about it only when that is not the default. A test harness's lines
  take the level ipc-interface.md § Levels gives them.
- A line that exists only to show that code was reached is at DEBUG, or is removed.

A marker a tool matches is part of its line: a line of the kind the document that defines the
marker names carries it, exactly as that document gives it, and the rules above on the prefix, on
case and punctuation, and on the level do not apply to the marker itself. Two are the terminal
pass markers ([testing.md](testing.md#reporting-marker) § Reporting marker) and the `FATAL:`
marker, which a line reporting the system halting carries, and on which `cargo xtask run` fails a
boot ([xtask/README.md](../xtask/README.md#cargo-xtask-run) § `cargo xtask run`).

Each example shows a line before and after these rules, the after line as the console shows it.
init-logd and logd render a line as `[sec.usfrac] LEVEL  [name] <line>`, the seconds
right-aligned to five columns and the tag padded to six columns, as ipc-interface.md § Levels
states, and render each record they read from the kernel's log ring the same way, as a
`[kernel]` line. A line the kernel writes to the console itself, as its print macros do before a
reader attaches (the first example), as an NMI handler does, and in a panic's report, takes the
same shape at its own level, its stamp `[------------]` before the kernel's timer is calibrated
([shared/console-prefix](../shared/console-prefix/README.md);
[core/kernel/src/console.rs](../core/kernel/src/console.rs) `prefix`). So does a line init's
main thread writes to the UART itself before init-logd is spawned, as an `[init]` line at its
level ([services/init/src/logging.rs](../services/init/src/logging.rs) `serial_line`), and every
line ktest writes, as a `[ktest]` line at info
([core/ktest/src/main.rs](../core/ktest/src/main.rs) `write_prefix`). A panic's
report starts with a line whose text begins `PANIC at` or `PANIC:` and continues on lines whose
text is indented. A line longer than the column limit continues on an indented line.

```
kernel: MMIO: 261 MiB address-space windows outside DRAM (PCIe MMCFG / LAPIC / APLIC / CLINT /
    etc. — not RAM)
[------------] INFO   [kernel] mmio: 261 MiB outside DRAM

[6.308457] WARN   [svcmgr] svcmgr: crasher-boot died during its bootstrap (exit reason 0x2000)
[    6.308457] WARN   [svcmgr] crasher-boot died in bootstrap, exit reason 0x2000
```

---

## C. Architecture Invariants

- All architecture-specific behaviour MUST be behind a trait or module boundary.
  No `#[cfg(target_arch)]` blocks in architecture-neutral code.
- Arch-specific code in a crate MUST live under an `arch/<target>/` submodule
  (for example `arch/x86_64/`, `arch/riscv64/`). A sibling `arch/mod.rs` (or
  equivalent parent module) MUST expose the arch-dispatch surface — traits,
  type aliases, or re-exports — so that arch-neutral callers reach arch
  behaviour through a single anchor module.
- Each function in the arch-dispatch surface MUST be defined on every
  supported architecture. A function present on one architecture and
  absent on another is not permitted; the dispatch surface is the contract.
- Where a surface function has no meaningful behaviour on an architecture
  because the underlying hardware concept does not apply (for example,
  x86-64 GDT/IDT setup on RISC-V), the implementation MAY be a no-op stub.
  The stub's rustdoc MUST state that it is a no-op and briefly explain why
  the concept does not apply on that architecture. Silent no-op stubs
  without a documented reason are not permitted.
- `#[cfg(target_arch = ...)]` MUST appear only at arch-module declaration
  sites (for example, on `mod x86_64;` in `arch/mod.rs`). Items inside
  `arch/<target>/` inherit the parent's cfg gate and MUST NOT carry their
  own `cfg(target_arch)` attribute. The one exception is a lint suppression
  whose lint fires on one architecture only,
  `#[cfg_attr(target_arch = "...", expect(...))]` (§ E): it changes no
  compiled code and is permitted at any site outside `arch/<target>/`.
- Inline assembly MUST be isolated to dedicated functions or modules; never inlined
  alongside logic.
- Every inline assembly block MUST comment what it does, what registers it clobbers,
  and what constraints it assumes.
- x86-64 inline assembly (`asm!`, `naked_asm!` and `global_asm!`) MUST use the Intel syntax,
  the default of Rust's inline assembly, and MUST NOT pass `options(att_syntax)`; the
  `inline_asm_x86_att_syntax` lint checks it.
- A naked function that Rust code never calls MUST be declared `unsafe extern "custom"`: an entry
  point the hardware enters through a vector table or an entry register (an IDT gate,
  `IA32_LSTAR`, `stvec`), and a routine only assembly reaches, by `jmp` or `call`. Its calling
  convention is the one its assembly states, which no Rust ABI string names, and the compiler
  refuses a Rust call of a `custom`-ABI function. Its address is taken by coercion to an
  `unsafe extern "custom" fn()` pointer, and assembly names it with `sym`. A naked function that
  Rust code calls keeps the `extern` ABI its callers use. No lint checks the declaration.
- When adding a new architecture, do not diverge from the interface contract without
  updating every implementation.

---

## D. Testing Invariants

For how to run host tests and the build/test mechanism, see
[build-system.md](build-system.md#testing). For the booted harnesses (`ktest`, `svctest`,
`usertest`), see [testing.md](testing.md).

### Scope

These invariants govern host-side `#[cfg(test)]` unit tests in every crate — kernel,
services, programs, and runtime alike, not the kernel alone. Host unit tests cover **pure,
host-reachable logic**: parsers, encoders, allocators, table walkers, state machines,
arithmetic, and validation. Logic reachable only through a syscall, IPC, real hardware, or a
booted runtime is exercised by the harnesses in [testing.md](testing.md), not by host unit
tests. Mocking the kernel ABI to manufacture a host test is forbidden — such a test exercises
the mock, not the system.

Where a component's pure logic is non-trivial — a parser of external input, a codec, an
allocator, a state machine — it SHOULD be factored so that logic is host-reachable: a
`no_std` library crate, or a trait boundary that injects the platform, rather than logic
entangled with IPC, syscall, or `std::os::seraph` calls. The goal is keeping the algorithmic
core separable from mechanism, as the kernel already does for its allocators and capability
tree ([build-system.md](build-system.md#kernel-testing-strategy)); host-testability is the
symptom of that separation, not the goal. This is a SHOULD that applies to non-trivial logic —
it is not a mandate to extract trivial glue into crates.

### Tests assert behaviour, not surface area

Coverage is the set of behaviours and failure modes that can no longer regress silently. It
is never the count of functions or fields that carry a test. Test count is not a quality
metric. Removing a test that guards nothing, adding none in its place, is a valid and
expected outcome of a test-touching change.

A test MUST be able to fail for a real reason: at least one of its failure modes must
correspond to a genuine defect in the code under test. A test whose only red path is a
constant edited in two places, or the standard library, a `derive` macro, or the compiler's
layout rules changing, guards nothing and MUST NOT exist. Before adding a test, state in one
sentence the defect it would catch; if that sentence is "someone changed the literal," do not
add it.

### Form

Unit tests live in a `#[cfg(test)]` module at the bottom of each source file:

```rust
#[cfg(test)]
mod tests
{
    use super::*;

    #[test]
    fn alloc_fails_when_no_regions_added()
    {
        let mut alloc = BuddyAllocator::new();
        assert_eq!(alloc.alloc(0), None);
    }
}
```

- Each test MUST cover one logical behaviour — one invariant, one transition, or one round
  trip. A behaviour whose correctness spans several fields or several assertions (a round
  trip, a multi-field constructor, a state-machine step) is one test, not one test per field
  or per assertion. Unrelated behaviours MUST NOT be bundled into one test.
- Test names read as a sentence describing the behaviour, and stay accurate after
  consolidation — name the behaviour, not the function.
- Tests MUST be independent, order-independent, and deterministic — no randomness, no timing,
  no external or shared mutable state.
- In test code, `assert!`, `assert_eq!`, `assert_ne!`, `unwrap()`, and `expect()` are all
  permitted, and indexing and arithmetic need no checked form (§ Clippy names the lints relaxed
  for test code).

### What Must Be Tested

- Non-trivial logic: every function containing a branch, loop, arithmetic, or state
  transition MUST have a success-path test for each materially distinct outcome.
- Every `Result::Err` variant, or `None`-as-failure, a function can return MUST be exercised
  by an input that provokes it.
- Boundary conditions: empty input, maximum-size input, and off-by-one cases where behaviour
  changes at the boundary.
- Modules containing `unsafe` blocks MUST have tests confirming the safe wrapper upholds its
  documented invariants under normal use.
- Serialization and wire round trips (`to_bytes`/`from_bytes`, encode/decode, cross-boundary
  marshalling) MUST have a round-trip test on a populated value.

A function with no branch and no failure mode — a plain constructor, a getter, a derived
`Default` — does not require a dedicated test. Exercising it incidentally as setup for a
behaviour test is sufficient.

### What Must Not Be Tested

These cannot fail for a real reason. They MUST NOT be added, and existing instances are
removed or consolidated:

- Tautologies and constant mirrors: asserting a constant equals its own literal, or that one
  constant bounds another by definition.
- Language- or library-guaranteed behaviour: `derive` output, `bitflags!`-generated
  operators, standard operator overloads, enum-discriminant values already pinned by
  `#[repr]`, or the compiler-guaranteed layout of an internal struct.
- Per-field fragmentation of a single behaviour.
- Duplicate-input redundancy: several tests driving one code path with inputs that exercise
  no new branch or boundary.
- Private implementation details not visible through the public interface, and trivial getters
  and setters with no logic.

### Layout and ABI Assertions

A `size_of`, `offset_of`, or alignment assertion is legitimate only when it guards an external
stability contract — a layout some consumer outside the Rust struct definition depends on:

- An ABI or wire format shared across the boot boundary or with userspace.
- A layout read from assembly or via raw-pointer cast (a per-CPU field offset; a header
  required at offset zero for a concrete-to-header pointer cast).
- A hard size budget asserted elsewhere (a structure that must fit one page or chunk).

Such an assertion is forbidden when the layout is purely internal and no external consumer
depends on it; that is a constant mirror that breaks on any benign field reorder. When
legitimate, layout assertions MUST be consolidated into one test per struct family or module,
named for the contract, with a comment naming the consumer that depends on the layout. A hard
size budget is the one exception: it MAY instead be a build-time `const` assertion beside its
type, with a comment naming the consumer that depends on the budget, so that an overflow fails
the build. That assertion is the one assertion for that budget, and the consolidated test does
not repeat it:

```rust
// Hard size budget: the bootloader writes BootInfo into one page, and the kernel
// validates and reads it there.
const _: () = assert!(size_of::<BootInfo>() <= 4096);

// ABI contract: the bootloader writes these structures into the BootInfo page and the
// kernel reads them back by offset; their sizes are part of BOOT_PROTOCOL_VERSION.
#[test]
fn boot_protocol_struct_sizes_are_stable()
{
    assert_eq!(size_of::<ReclaimRange>(), 16);
    assert_eq!(size_of::<MmioAperture>(), 16);
}
```

The same rule extends to **enum-discriminant values that form a cross-boundary contract** — a
kernel enum whose discriminants are mirrored by a userspace or ABI enum or constant. Such an
assertion is legitimate, but it MUST be anchored to the authoritative ABI definition (assert the
two sides agree), never a re-stated literal, so that drift on either side trips the test. A bare
`assert_eq!(MyEnum::Variant as u8, 3)` that mirrors the enum's own definition is a constant
mirror and is forbidden; `assert_eq!(KernelTag::X as u8, abi::Tag::X as u8)` is the legitimate
form.

### Proof Harnesses

A bounded proof ([testing.md](testing.md#bounded-verification) § Bounded verification) is a
`#[kani::proof]` function in a `#[cfg(kani)] mod proofs` at the bottom of the source file whose
code it verifies, beside the file's `#[cfg(test)] mod tests`. It covers the code § Scope gives
host unit tests, where that code is sequential.

- A harness that reaches a loop MUST carry an explicit `#[kani::unwind(N)]` and a comment stating
  its bounds (the sizes and counts it fixes) and why they cover the property. Kani's unwinding
  assertions stay on, so a loop the bound does not cover fails the harness; `cargo xtask kani`
  passes no `--default-unwind`.
- `kani::stub` MAY replace only a leaf Kani cannot model, inline assembly or a read of hardware or
  MMIO, and the stub returns a nondeterministic value over every value the hardware can return. A
  stub MUST NOT stand in for the behaviour of code under verification, as § Scope forbids a mock
  of the kernel ABI.

Only `cargo kani` sets `cfg(kani)`, so no Clippy pass compiles a proof module.

---

## E. Exception Policy

Any suppression of compiler warnings, Clippy lints, static analysis checks, or
formatter behavior MUST:

- Be as narrowly scoped as possible (prefer item-level `#[expect(...)]` over
  module-level `#![expect(...)]`).
- Carry a rationale explaining why the rule is inapplicable at this site.

Blanket or module-wide suppressions are forbidden without explicit justification.

A crate that exists only to test reports a defect by panicking: a booted harness (`svctest`,
`usertest`), a per-program tester, a test fixture under `services/fixtures/`, and the `ubench`
benchmark suite under `services/ubench/`. Its
crate root MAY suppress, of `unwrap_used`, `expect_used`, `panic`, `unreachable`,
`unwrap_in_result` and `panic_in_result_fn`, those that fire in it, with one
`#![expect(.., reason = "...")]` whose reason names the crate's role and how it reports a
failure. That is the justified module-wide suppression the rule above admits; any other
suppression in such a crate is item-level.

A lint is suppressed with `#[expect(<lint>, reason = "<rationale>")]`, MUST NOT be suppressed
with `#[allow(...)]`, and its `reason` carries the rationale; a comment immediately preceding the
attribute MAY extend it. An `#[expect]` whose lint no longer fires at the site fails the build,
so a suppression that is no longer needed is removed. A suppression with no `reason` field (a
formatter skip such as `#[rustfmt::skip]`) carries its rationale in a comment immediately
preceding it. Clippy's `allow_attributes` and `allow_attributes_without_reason` check this form
(§ Clippy).

Test code is linted (§ Clippy), and a suppression in it follows this section like one in
production code. A suppression whose lint fires only in some build configurations (a feature, one
architecture, the test configuration where an item's only callers are compiled out) is
permitted; its rationale MUST name the configuration in which the lint fires, and it MUST be
gated on that configuration's predicate, either with `#[cfg_attr(<predicate>, expect(...))]` or
by sitting on an item that is itself gated on the predicate, since an `#[expect]` fails a linted
build in which its lint does not fire. A lint that fires on one architecture only takes
`#[cfg_attr(target_arch = "<arch>", expect(<lint>, reason = "..."))]`, which § C permits at any
site; inside `arch/<target>/` the module's own gate suffices and the attribute is unconditional.

A suppression in code that is compiled with no lint check takes the same form: the `std` overlay
under `runtime/ruststd/src/`, and the code a workspace crate compiles only under its
`rustc-dep-of-std` feature, which only the `std` build enables, with lints capped. No build checks
that its lint still fires there, so the review of a change to that code does.

```rust
#[cfg_attr(
    target_arch = "riscv64",
    expect(
        dead_code,
        reason = "`capacity` is part of the public contract on every architecture; \
                  no riscv64 code reads it, and it MUST NOT be removed"
    )
)]
capacity: usize,
```

---

## Build and CI

`cargo xtask build` is the single mandatory build command; it runs Clippy with the
mandated lint groups and treats all warnings as errors. The command's options are listed
in [xtask/README.md](../xtask/README.md) § `cargo xtask build`. `cargo xtask test` runs Clippy
over test code the same way (§ Clippy) before it runs the unit tests. Both check the formatting
of the Rust source first (§ Formatters), and `cargo xtask build` then the log messages of every
crate (§ Log Messages).

---

## Summarized By

[core/boot/README.md](../core/boot/README.md),
[Architecture Abstraction Layer](../core/kernel/docs/arch-interface.md),
[Kernel Cross-Boundary Disclosure Inventory](../core/kernel/docs/cross-boundary-disclosure.md),
[Peer-Writable Memory Inventory](peer-writable-memory.md), [Threat Model](threat-model.md),
[shared/shmem/README.md](../shared/shmem/README.md), [xtask/README.md](../xtask/README.md)
