// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/arch/mod.rs

//! ktest's architecture-dispatch surface.
//!
//! One module per architecture, selected here by `target_arch` (the arch-module
//! declaration site, per docs/coding-standards.md § C). Each exposes the same
//! entry points, constants, and modules; all architecture-specific ktest code
//! lives behind them, and no `#[cfg(target_arch)]` appears elsewhere in ktest.
//!
//! - `fpu`, `callee_saved`, `code_stub`, `user_controls`: the per-architecture
//!   halves of arch-neutral tests (register-file probes, machine-code stubs,
//!   the denied user-mode counters).
//! - `serial`: the UART behind `crate::serial`.
//! - `init_io_ports`, `shutdown`: harness services.
//! - `io_port_cap`: an `IoPort` capability to bind, where the architecture has
//!   ports.
//! - `core_key`: the core the running CPU reports, for `integration::smt_siblings`.
//! - `sleep`: the authority over the system sleep, whether the machine has one,
//!   and the alarm that wakes it, for `unit::system_sleep` and
//!   `integration::system_sleep`.
//! - `varstore`: where the firmware variable store's flash lies and how it is
//!   programmed, for `integration::varstore_isolation`.
//! - `run_unit`, `run_integration`, `run_icount`: architecture-only Tier 1, Tier 2
//!   and Tier I tests.

#[cfg(target_arch = "x86_64")]
#[path = "x86_64/mod.rs"]
mod current;

#[cfg(target_arch = "riscv64")]
#[path = "riscv64/mod.rs"]
mod current;

pub use current::{
    ARG1_OFFSET, BREAKPOINT_RESUME_ADVANCE, FAULT_REPORTS_PRESENT, FB_WINDOW_END, HAS_IO_PORTS,
    HAS_SPECULATION_CONTROLS, ILLEGAL_INSTRUCTION_VECTOR, IP_OFFSET, MMIO_PROBE_OFFSET,
    MMIO_PROBE_PHYS, MSG_INJECTABLE, NON_USER_STACK_AND_TLS_REFUSED, PAGE_FAULT_LOAD_VECTOR,
    PAGE_FAULT_STORE_VECTOR, ROUTABLE_HIGH_IRQ_IDS, SP_OFFSET, SYSCALL_NR_OFFSET, TLS_OFFSET,
    TRAP_FRAME_BYTES, UNASSIGNED_ACCESS_FAULTS, UNROUTABLE_IRQ_IDS, breakpoint_reported_ip,
    callee_saved, code_stub, core_key, entry_stack_pointer, fpu, fresh_range_root,
    illegal_instruction, init_io_ports, io_port_cap, msi_message_plausible, run_icount,
    run_integration, run_unit, serial, shutdown, sleep, software_breakpoint, user_controls,
    varstore, yield_reporting_ip,
};
