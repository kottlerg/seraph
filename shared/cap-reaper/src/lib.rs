// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/cap-reaper/src/lib.rs

//! A thread that ends the capabilities a server's clients can derive from.
//!
//! A client derives what it likes from a capability a server gave it, so how
//! long the server's revoke of that capability takes is the client's choice:
//! the kernel frees what one `cap_revoke` covers and returns `Interrupted`
//! while descendants are left. A server's thread that serves other clients
//! therefore hands the capabilities ([`Reap`]) to a [`Reaper`], whose thread
//! gives each end handed over one call that is cut short, then the next end
//! its turn. A server above the fair class has that thread make the calls in the
//! fair class, so a client's capabilities keep no thread below the server from
//! the CPU. Room for an end is promised when the server makes the capability
//! ([`Reaper::promise`]), so handing one over never fails.

mod queue;
mod reap;
mod reaper;
mod release;

pub use reap::{End, Incomplete, Reap};
pub use reaper::Reaper;
