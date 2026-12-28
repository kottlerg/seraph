// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/host/mod.rs

//! The machine the kernel's wait code runs on in a host test.
//!
//! The wait code of `ipc` and `sched` is compiled into the host tests as it
//! is. What it asks of the hardware comes from here: the per-CPU register, the
//! interrupt flag, the context switch, the clock, and the atomics through which
//! the CPUs see each other. A test builds a [`World`] of a few CPUs, gives
//! each kernel thread a host thread, and [`explore`]s the interleavings: one
//! host thread runs at a time, and every access to a lock or a watched atomic
//! is a point where another CPU may run instead.
//!
//! A host thread stands for a kernel thread, not for a CPU: the stand-in for
//! `context::switch` ([`arch::switch`]) hands the CPU to the host thread of
//! the kernel thread switched to, so the kernel's own `schedule()` runs, with
//! the outgoing thread suspended inside it.
//!
//! A test with no world sees none of this: the locks and atomics are plain, and
//! the per-CPU statics are the process's own.
//!
//! What the exploration does not cover: accesses that are neither a lock nor a
//! watched atomic run together with the step before them, and memory is
//! sequentially consistent (the store-buffer cases have models of their own:
//! `ipc/recv_park/model.rs`, `sched/idle_wake.rs`).

pub mod arch;
pub mod atomic;
mod explore;
mod world;

pub use explore::{
    before_lock, before_look, before_release, before_serving, before_ticket, before_try, choose,
    explore, idle, spin_loop,
};
pub use world::{Actor, World, one_cpu, own};
