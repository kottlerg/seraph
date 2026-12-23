// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// apps/hello/src/main.rs

//! Hello-world app. Idiomatic Rust, no Seraph cap awareness.
//!
//! Demonstrates that a binary built against `std` with zero `std::os::seraph`
//! imports can produce stdout output via `println!`. The spawner attaches a
//! pipe as the child's stdout and reads what `println!` writes; with no pipe
//! attached the write is dropped. Standard output never goes to the system log,
//! which a program writes with `std::os::seraph::log!`.

fn main()
{
    println!("hello from seraph userspace");
}
