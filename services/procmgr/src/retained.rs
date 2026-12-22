// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/src/retained.rs

//! The verified bodies of app executables procmgr retains between creates
//! (services/procmgr/README.md § Image Sharing, Retained bodies).
//!
//! `CREATE_FROM_APP` names an executable by a line of a verified seal: its
//! SHA-512 and its length. A create that may share looks them up here before
//! it reads the file ([`find`]), and hands a body it finds to the loader as
//! one just read and checked. A body read, checked against its line and loaded
//! is copied here for the next create ([`keep`]).
//!
//! The copies are procmgr's own memory, read-only once written
//! ([`RetainedBody`]), in frames charged to the image store's account
//! (`crate::image_cache`), so no session's budget holds them; the bound on
//! their pages ([`process_table::retained::RETAINED_PAGES_MAX`]) is the only
//! limit on them. They sit beside the shared image objects and change
//! nothing of those: a body is retained whether or not an instance runs.
//!
//! A thread waits on memmgr's pressure signal ([`start`]) and releases every
//! body at `Low` or `Critical`; none is added until the level is `Normal`
//! again. A create that holds a body keeps its frames until it is done.

use std::os::seraph::MemoryPressure;
use std::sync::{Arc, Mutex};

use process_table::image_share::{ImageKey, Sharing};
use process_table::retained::{Offer, RetainedBodies};
use syscall_abi::PAGE_SIZE;

use crate::image::RetainedBody;
use crate::{image_cache, lock};

/// The retained bodies. Its holder makes no IPC call but the one a growth of
/// the table's entries can make for procmgr's heap, and takes no other lock,
/// so a body that leaves the table is dropped after the lock.
static BODIES: Mutex<RetainedBodies<Arc<RetainedBody>>> = Mutex::new(RetainedBodies::new());

/// The retained body of `key`, for a create of `sharing`; `None` for a
/// private create.
pub fn find(key: &ImageKey, sharing: Sharing) -> Option<Arc<RetainedBody>>
{
    lock(&BODIES).get(key, sharing)
}

/// Retain a copy of `body`, which a create of `sharing` checked against
/// `key` and loaded, evicting the least recently used bodies for it. A body the
/// table does not want, or whose copy cannot be had, is not retained: the
/// next create reads the file again.
pub fn keep(self_aspace: u64, key: &ImageKey, sharing: Sharing, body: &[u8], ipc_buf: *mut u64)
{
    let pages = (body.len() as u64).div_ceil(PAGE_SIZE);
    let Some(store) = image_cache::store()
    else
    {
        return;
    };
    // Asked before the copy is made; the offer asks again under its lock.
    if !lock(&BODIES).wants(key, sharing, pages)
    {
        return;
    }
    let Ok(copy) = RetainedBody::copy_of(self_aspace, store, body, ipc_buf)
    else
    {
        return;
    };
    let copy = Arc::new(copy);
    loop
    {
        let offer = lock(&BODIES).offer(key, sharing, pages, &copy);
        match offer
        {
            Offer::Evicted(evicted) => drop(evicted),
            Offer::Kept | Offer::Refused => break,
        }
    }
}

/// Start the thread that follows memmgr's level. Without it, or without a
/// registration for pressure, no body is ever retained. procmgr is not
/// demand-paged, so the thread holds its whole stack from its spawn and takes
/// no page when memory is short.
pub fn start()
{
    if std::thread::Builder::new()
        .name("procmgr-pressure".into())
        .spawn(follow_pressure)
        .is_err()
    {
        std::os::seraph::log!(warn: "pressure thread not started; no app body retained");
    }
}

/// Follow memmgr's level: retain bodies at `Normal`, and release every one
/// at `Low`, at `Critical` and when the level cannot be learned. The level is
/// read before the first wait, since a change before it may have been
/// signalled to no one. Ends when the wait fails.
fn follow_pressure()
{
    let mut level = std::os::seraph::memory_pressure();
    loop
    {
        if level == Some(MemoryPressure::Normal)
        {
            lock(&BODIES).resume();
        }
        else
        {
            release_all();
        }
        match std::os::seraph::wait_memory_pressure(None)
        {
            Ok(changed) => level = Some(changed),
            Err(e) =>
            {
                std::os::seraph::log!(
                    warn: "memory-pressure wait failed, {e}; no app body retained"
                );
                release_all();
                return;
            }
        }
    }
}

/// Retain no body from now on and drop every one held, one at a time and
/// each with the lock released, since a drop calls memmgr. Allocates nothing.
fn release_all()
{
    lock(&BODIES).suspend();
    loop
    {
        let body = lock(&BODIES).pop();
        let Some(body) = body
        else
        {
            return;
        };
        drop(body);
    }
}
