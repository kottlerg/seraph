// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/syscall/src/arch/mod.rs

//! Architecture dispatch module: selects the active architecture's raw syscall
//! wrappers as `current`.
//!
//! This is the only file in this crate permitted to contain
//! `#[cfg(target_arch)]` guards (`docs/coding-standards.md` § C. Architecture
//! Invariants). Every architecture defines the same wrappers: `syscall2` to
//! `syscall6` (primary return only), `syscall5_ret2`, `syscall6_ret2`,
//! `syscall2_ret3`, `syscall4_ret3`, the IPC wrappers `syscall_ipc_call`,
//! `syscall_ipc_recv`, `syscall_ipc_reply` and `syscall_ipc_reply_recv` (which
//! carry the message registers MR0..MR5), `syscall6_any` (every register the
//! kernel can write declared clobbered, behind the untyped `raw_syscall3`,
//! `raw_syscall4` and `raw_syscall6`), and
//! `syscall3_continued` to `syscall6_continued` (every argument register
//! declared clobbered), which serve the continued syscalls of
//! `core/kernel/docs/syscalls.md` § Continued Syscalls. Beside them,
//! `entry_regs` builds the register file a thread starts with, whose layout and
//! stack alignment are the architecture's.
//!
//! # Safety
//!
//! Every wrapper is an `unsafe fn` with one contract: `nr` must be a syscall
//! number the kernel defines, and the remaining arguments must be that call's
//! arguments, in the order `core/kernel/docs/syscalls.md` gives. A continued
//! syscall (`SYS_MEM_MAP`, `SYS_MEM_UNMAP`, `SYS_MEM_PROTECT`, `SYS_MMIO_MAP`,
//! `SYS_MEMORY_ZERO`, `SYS_MEMORY_WRITE`, `SYS_MEMORY_COPY`), whose
//! continuation rewrites its argument registers, goes only through a
//! `*_continued` wrapper or `syscall6_any`; every other wrapper keeps an
//! argument register it does not return a value in as an input only, and must
//! not issue it. Beyond that, the call's effects on memory must leave every live
//! Rust object intact:
//!
//! - a pointer argument must be valid for the access the call's contract specifies;
//! - a call that reads or writes the calling thread's IPC buffer page
//!   (`SYS_IPC_CALL` reads it for the request and writes it with the reply,
//!   `SYS_IPC_RECV` writes it, `SYS_IPC_REPLY` reads it, `SYS_IPC_REPLY_RECV`
//!   reads it for the reply and writes it with the received message, each for a
//!   message of more than `MSG_REGS_DATA_MAX` data words or with capabilities)
//!   must hold no Rust reference into that page across the call; the page is
//!   the one the thread was created with, dedicated to it by the contract of
//!   `crate::thread_configure_with_tls`;
//! - a call that changes mappings of the caller's own address space
//!   (`SYS_MEM_MAP`, `SYS_MEM_UNMAP`, `SYS_MEM_PROTECT`, `SYS_MMIO_MAP`) must
//!   change none that a live Rust object or the IPC buffer page
//!   occupies, where a part of a live object counts only when the program
//!   accesses it after the call or a live reference or `Box` covers it (a
//!   part reached only through raw pointers that never touch the changed
//!   pages does not);
//! - a call that sets the entry state of a thread of the caller's own address
//!   space (`SYS_THREAD_WRITE_REGS`) must start or resume it only on code, a
//!   stack, and a TLS block the program dedicates to that thread.
//!
//! The exception is `syscall6_any`, which accepts any `nr` and arguments under
//! its own `# Safety`. Each wrapper's asm declares the registers the kernel
//! writes for the calls the wrapper may issue: a syscall that writes a register
//! other than the result goes only through a wrapper that declares it an
//! output or a clobber.

#[cfg(target_arch = "x86_64")]
#[path = "x86_64/mod.rs"]
pub(crate) mod current;

#[cfg(target_arch = "riscv64")]
#[path = "riscv64/mod.rs"]
pub(crate) mod current;
