// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/host/proof.rs

//! What stands in for the world in a bounded proof, which Kani builds in the
//! test configuration: one CPU, and nothing explored. A proof checks sequential
//! code, so a lock or an atomic is the kernel's own and takes no step.
//!
//! No function here may reach a host thread. Kani 0.68.0 cannot compile
//! `catch_unwind` and stops with an internal error, for the whole crate, when a
//! harness's code can reach it. `std::thread::park` reaches it: the thread
//! handle it makes registers a clean-up that catches a panic. A step of the
//! exploration waits for its turn there, so a harness whose code takes a lock or
//! uses a watched atomic would reach it.

use crate::arch::current::context::SavedState;
use crate::sync::Spinlock;
pub use core::hint::spin_loop;
pub use core::sync::atomic;

/// The per-CPU data of a test. The tests are compiled into a proof's build, and
/// none of them runs there.
pub fn one_cpu() {}

/// The world a test enters without exploring it, so that the test is compiled
/// into a proof's build too.
pub struct World;

impl World
{
    /// No proof has a world: a harness that comes here fails.
    pub fn enter(_cpus: usize) -> &'static Self
    {
        panic!("a world in a proof");
    }
}

/// The static itself: a proof has no world to keep a value of its own.
pub fn own<A>(shared: &A) -> &A
{
    shared
}

/// The one CPU.
pub fn current_cpu() -> usize
{
    0
}

/// The clock, which does not advance.
pub fn now() -> u64
{
    0
}

/// No proof switches threads: a harness that comes here fails.
pub fn switch_to(_next: *const SavedState)
{
    panic!("a context switch in a proof");
}

pub fn before_lock(_lock: &Spinlock) {}
pub fn before_ticket(_lock: &Spinlock) {}
pub fn before_serving(_lock: &Spinlock, _ticket: u32) {}
pub fn before_try(_lock: &Spinlock) {}
pub fn before_look(_lock: &Spinlock) {}
pub fn before_release(_lock: &Spinlock) {}
