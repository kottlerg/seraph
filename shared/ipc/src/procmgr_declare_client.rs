// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/procmgr_declare_client.rs

//! A process's declaration that it is undebuggable
//! (`procmgr_labels::DECLARE_NO_DEBUG`), asked again until it is complete,
//! re-exported at the crate root.

// Under `rustc-dep-of-std` the crate root is `no_core`, and a submodule needs
// its own prelude import (see `recv_guard.rs`).
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::{IpcMessage, ipc_call, procmgr_labels};

/// Declare the calling process undebuggable, on `procmgr`, its own procmgr cap,
/// and return procmgr's reply label: `procmgr_errors::SUCCESS` once no debugger
/// holds the cap of a thread the process registered.
///
/// It asks again while procmgr answers `procmgr_labels::DECLARE_MORE`, without
/// a bound of its own. No debugger is given a cap after the first request, and
/// while a revoke has not ended each derive in the system first ends two of the
/// capabilities a revoke is to end (`SYS_CAP_REVOKE`), so a debugger that goes on
/// deriving copies shortens what is left, and the requests come to an end.
///
/// # Errors
/// The first call's that fails.
///
/// # Safety
/// `ipc_buf` must point to the calling thread's registered IPC buffer page.
pub unsafe fn declare_no_debug(procmgr: u64, ipc_buf: *mut u64) -> Result<u64, i64>
{
    let request = IpcMessage::new(procmgr_labels::DECLARE_NO_DEBUG);
    until_declared(|| {
        // SAFETY: the caller guarantees `ipc_buf` is the registered IPC buffer.
        unsafe { ipc_call(procmgr, &request, ipc_buf) }.map(|reply| reply.label)
    })
}

/// [`declare_no_debug`] through `ask`, which sends one request and returns its
/// reply's label.
fn until_declared(mut ask: impl FnMut() -> Result<u64, i64>) -> Result<u64, i64>
{
    loop
    {
        let label = ask()?;
        if label != procmgr_labels::DECLARE_MORE
        {
            return Ok(label);
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::procmgr_errors;

    // Defect caught: a declaration taken for complete, or for refused, while a
    // debugger still holds a thread's cap, or one asked again past its answer.
    #[test]
    fn a_declaration_is_asked_again_while_there_is_more()
    {
        for end in [
            Ok(procmgr_errors::SUCCESS),
            Ok(procmgr_errors::UNAUTHORIZED),
            Err(-16),
        ]
        {
            let mut asked = 0;
            let answer = until_declared(|| {
                asked += 1;
                if asked < 4
                {
                    Ok(procmgr_labels::DECLARE_MORE)
                }
                else
                {
                    end
                }
            });
            assert_eq!((answer, asked), (end, 4));
        }
    }
}
