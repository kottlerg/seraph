// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/registry-client/src/lib.rs

//! Client-side helper for the svcmgr name→cap discovery registry.
//!
//! Every process outside a session's tree holds at most one cap on svcmgr's
//! service endpoint — the per-process `service_registry_cap` procmgr seeded into
//! [`process_abi::ProcessInfo`] at spawn. This crate caches that cap in
//! a process-global atomic so callers can issue `QUERY_ENDPOINT` without
//! threading it through every API surface (mirrors the
//! `shared/log` cap-install pattern).
//!
//! Concurrency: the install is single-writer (set once in `_start`
//! before any other thread is alive); `lookup` is reentrant and
//! concurrency-safe — the cached registry cap is loaded with
//! `Ordering::Acquire`, and the only mutation `lookup` performs is to
//! the IPC buffer the caller hands in. svcmgr derives a fresh SEND on
//! every lookup; callers cache the returned cap themselves if they wish
//! to avoid repeating the registry hit.

// In build-std mode (`rustc-dep-of-std`), cargo passes
// `--extern rustc_std_workspace_core=…` instead of providing `core` in
// the target sysroot. Switch the crate to `no_core` so the
// workspace-core stub's `pub extern crate core;` re-export is what
// resolves `use core::…`. Same incantation as `shared/log`,
// `shared/ipc`, etc.
#![cfg_attr(feature = "rustc-dep-of-std", feature(no_core))]
#![cfg_attr(
    feature = "rustc-dep-of-std",
    expect(
        internal_features,
        reason = "`no_core` is an internal feature, needed to build as a dependency of std"
    )
)]
#![cfg_attr(not(any(feature = "rustc-dep-of-std", test)), no_std)]
#![cfg_attr(feature = "rustc-dep-of-std", no_core)]

// Without `#![no_std]`, the prelude is implicit. With `no_core`, it is
// not — we must re-alias the workspace-core stub as `core` and pull
// the prelude in explicitly. Mirrors `shared/log`.
#[cfg(feature = "rustc-dep-of-std")]
extern crate rustc_std_workspace_core as core;

// Cargo records no source file of a `-Z build-std` unit, only the environment variables it
// reads: reading xtask's digest of the sources of every crate std depends on makes a change to
// any of them rebuild this unit (docs/build-system.md § Build Output: the Sysroot).
#[cfg(feature = "rustc-dep-of-std")]
const _: &str = core::env!("SERAPH_STD_DEPS_DIGEST");
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use core::sync::atomic::{AtomicU64, Ordering};
use core::time::Duration;

use ipc::{IpcMessage, svcmgr_errors, svcmgr_labels};

/// The svcmgr protocol's one name limit and its packing, shared with svcmgr,
/// its registry, and init's endowment: a name longer than [`NAME_MAX`] is
/// refused before any IPC.
pub use ipc::svcmgr_labels::{NAME_MAX, NAME_WORDS, pack_name};

/// Per-process cached SEND cap on svcmgr's service endpoint. Zero means
/// "no registry available" — `_start` did not install one, or the
/// process was spawned before svcmgr existed. `AtomicU64` because a cap
/// handle is `u64` in the syscall ABI.
// restore: rebound
static REGISTRY_CAP: AtomicU64 = AtomicU64::new(0);

/// Install the per-process registry cap. Called by `_start` from
/// `ProcessInfo.service_registry_cap`, and by its restore entry with the new
/// process's (docs/checkpoint-restore.md § Restore entry and handle
/// rebinding). Idempotent; last writer wins.
// restore: reset
pub fn install_registry_cap(cap: u64)
{
    REGISTRY_CAP.store(cap, Ordering::Release);
}

/// Return the installed registry cap, or zero if none.
pub fn registry_cap() -> u64
{
    REGISTRY_CAP.load(Ordering::Acquire)
}

/// Look up `name` in svcmgr's discovery registry. Returns `Some(cap)`
/// where the cap is a fresh SEND derived by svcmgr; `None` on any
/// failure (no registry cap installed, invalid name, IPC error,
/// name absent).
///
/// # Safety
/// `ipc_buf` must point at the registered IPC buffer page for this
/// thread.
#[must_use]
pub unsafe fn lookup(name: &[u8], ipc_buf: *mut u64) -> Option<u64>
{
    // SAFETY: the caller's contract is lookup_within's.
    unsafe { lookup_within(name, ipc_buf, None) }.ok().flatten()
}

/// [`lookup`] with `left` of the caller's call deadline to run, `None` for
/// none, as `ipc::ipc_call_within` bounds the query. `Ok(Some(cap))` for a
/// fresh SEND svcmgr derived; `Ok(None)` when no registry cap is installed,
/// the name is invalid, or svcmgr refused or does not hold it; `Err` with the
/// call's error code when the query's call failed, `WouldBlock` when the
/// deadline passed first, in which case svcmgr may have received the query.
///
/// # Safety
/// `ipc_buf` must point at the registered IPC buffer page for this
/// thread.
///
/// # Errors
/// The error code of the failed call (`ipc::ipc_call_within`).
#[expect(
    clippy::large_stack_frames,
    reason = "the request and reply `IpcMessage`s (568 B each) and the builder's copies, one per \
              name word; on its caller's stack, 32 KiB at the smallest (a std process's main \
              thread)"
)]
pub unsafe fn lookup_within(
    name: &[u8],
    ipc_buf: *mut u64,
    left: Option<Duration>,
) -> Result<Option<u64>, i64>
{
    let registry = REGISTRY_CAP.load(Ordering::Acquire);
    if registry == 0 || name.is_empty()
    {
        return Ok(None);
    }
    // `pack_name` refuses a name longer than NAME_MAX.
    let mut words = [0u64; NAME_WORDS];
    let Some(word_count) = pack_name(name, &mut words)
    else
    {
        return Ok(None);
    };

    let mut builder =
        IpcMessage::builder(svcmgr_labels::QUERY_ENDPOINT | ((name.len() as u64) << 16));
    for (i, &w) in words.iter().take(word_count).enumerate()
    {
        builder = builder.word(i, w);
    }
    let request = builder.build();

    // SAFETY: ipc_buf is the caller-supplied registered IPC buffer.
    let reply = unsafe { ipc::ipc_call_within(registry, &request, ipc_buf, left) }?;
    if reply.label != svcmgr_errors::SUCCESS
    {
        return Ok(None);
    }
    Ok(reply.caps().first().copied().filter(|&c| c != 0))
}
