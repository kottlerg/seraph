// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/fb_errors.rs

//! Error replies from the framebuffer device driver.

/// Request handled.
pub const SUCCESS: u64 = 0;
/// `FB_WRITE_BYTES` named more bytes in its label than its data words carry.
/// Nothing was drawn.
pub const BAD_LENGTH: u64 = 2;
