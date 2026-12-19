// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fixtures/service-modes/src/fault.rs

//! The fault test fixture: a service that faults at once with a write to the
//! null pointer (services/fixtures/service-modes/README.md#fault). It stands
//! in for a service whose process dies before it serves anything, such as
//! sessiond's configuration reader.

pub fn main() -> !
{
    std::os::seraph::log::register_name(b"fault");
    std::os::seraph::log!("faulting");
    // SAFETY: deliberately invalid: the write faults and the kernel kills the
    // process.
    unsafe {
        core::ptr::write_volatile(core::ptr::null_mut::<u8>(), 0x42);
    }

    // SAFETY: unreachable: the write above faults and the kernel kills this
    // thread.
    unsafe { core::hint::unreachable_unchecked() }
}
