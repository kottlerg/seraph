// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/fs_client_bounds.rs

//! `fs_client_bounds`: what the root filesystem's driver holds for one client
//! is bounded, and a client at its bounds refuses no other
//! (services/fs/session/README.md § Bounds on a client).
//!
//! A client here is a session of vfsd's that svctest opens through
//! `vfsd.sessions.test`, which reaches the driver on an endpoint of its own.
//! The first takes filesystem sessions until `FS_SESSION` is refused
//! `TOO_MANY_OPEN`, then pages lent until `FS_READ_MEMORY` is refused the same
//! on an open that holds fewer than an open may: its slots are at their bound.
//! An inline read, which takes no slot, is still served, and a page given back
//! makes room for one. With the first client at both bounds, a second's
//! session, open and lent-page read succeed, and so do an open and a read
//! svctest makes through std on the service endpoint. Once the first session
//! ends, every page charged to its node comes back.
//!
//! The bounds grow with the machine's RAM. Past [`SESSIONS_MAX`] sessions for
//! one client the phase does nothing but log that, since reaching them would
//! take more of the boot than they are worth there.

use std::io::Read;
use std::time::Instant;

use ipc::fs_errors;
use ipc::vfsd_errors;

use super::fs_sessions::{NO_MAX, charge_handle, settles_to, sub_node};
use super::unmount::fund_copies;
use super::vfsd_sessions::{ALL, Session, end, minter_of, open, path_root};
use crate::bootstrap::Caps;
use crate::ipc_util::fs::{
    fs_open_in, fs_read_bytes, fs_read_memory, fs_release_memory, fs_session,
};
use crate::ipc_util::ns::ns_lookup;
use crate::runner::Phase;

const PHASE: &str = "fs_client_bounds";

pub fn phases() -> &'static [Phase]
{
    &[Phase {
        name: PHASE,
        run: client_bounds_phase,
    }]
}

/// The most filesystem sessions the phase takes for one client: what one holds
/// on a machine of 2 GiB.
const SESSIONS_MAX: u64 = 4096;

/// The fewest pages of RAM the driver's limits are made from
/// (`fs_session::share::limit_ram`).
const RAM_FLOOR: u64 = 1 << 16;

/// The pages of RAM for each session a client alone may hold: a quarter of the
/// sessions' share, which is one for 32 pages.
const PAGES_PER_SESSION: u64 = 4 * 32;

/// The pages of RAM for each capability slot a client alone may hold: a
/// quarter of the sessions' share, which is one for 8 pages.
const PAGES_PER_SLOT: u64 = 4 * 8;

/// The pages lent one open holds at most (docs/limits.md § Filesystem,
/// `PAGES_PER_OPEN`).
const PAGES_PER_OPEN: u64 = 16;

/// The directory of the file the phase reads, and the file, more than a page.
const DIRECTORY: &str = "/system/tests";
const FILE: &str = "svctest";

/// A page the driver lent: its open, its cookie and the client's cap of it.
type Lent = (u64, u64, u64);

/// A client of the root filesystem's driver.
struct Client
{
    /// Its vfsd session.
    session: Session,
    /// Its node cap on [`FILE`], on its own endpoint to the driver.
    file: u64,
    /// The node its filesystem sessions are charged to.
    node: u64,
}

impl Client
{
    fn open(minter: u64) -> Self
    {
        let session = open(minter, PHASE);
        let directory =
            path_root(minter, &session, DIRECTORY, ALL, vfsd_errors::SUCCESS).unwrap_or(0);
        let ipc_buf = std::os::seraph::current_ipc_buf();
        let (file, _, _) = ns_lookup(directory, FILE.as_bytes(), u64::from(ALL), ipc_buf)
            .unwrap_or_else(|e| panic!("{PHASE}: NS_LOOKUP of {FILE} replied {e:#x}"));
        let _ = syscall::cap_delete(directory);
        let memmgr = std::os::seraph::startup_info().memmgr_endpoint;
        Self {
            session,
            file,
            node: sub_node(memmgr, NO_MAX, PHASE),
        }
    }

    /// A filesystem session charged to the client's node: its session cap and
    /// its liveness cap.
    fn session(&self, ipc_buf: *mut u64) -> Result<(u64, u64), u64>
    {
        fs_session(self.file, charge_handle(self.node, PHASE), ipc_buf)
    }

    /// Delete `caps`, end the client's vfsd session, and wait for the pages of
    /// its filesystem sessions to come back.
    fn end(self, minter: u64, caps: &[u64])
    {
        for &cap in caps
        {
            let _ = syscall::cap_delete(cap);
        }
        let _ = syscall::cap_delete(self.file);
        end(minter, &self.session, PHASE);
        assert!(
            settles_to(self.node, 0, PHASE),
            "{PHASE}: an ended client's pages are still charged"
        );
        let _ = syscall::cap_delete(self.node);
    }
}

/// The pages of RAM memmgr reports (`QUERY_POOL_STATUS`).
fn ram_pages() -> u64
{
    let req = ipc::IpcMessage::builder(ipc::memmgr_labels::QUERY_POOL_STATUS).build();
    let memmgr = std::os::seraph::startup_info().memmgr_endpoint;
    // SAFETY: the buffer is this thread's registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(memmgr, &req, std::os::seraph::current_ipc_buf()) }
        .unwrap_or_else(|e| panic!("{PHASE}: QUERY_POOL_STATUS failed ({e})"));
    assert_eq!(
        reply.label,
        ipc::memmgr_errors::SUCCESS,
        "{PHASE}: QUERY_POOL_STATUS status"
    );
    reply.word(0) / syscall_abi::PAGE_SIZE
}

/// Take filesystem sessions for `client` until one is refused, which has to
/// come before more than `most`: each one's caps, in `caps`; the first one's
/// session cap, and how many.
fn take_sessions(client: &Client, most: u64, caps: &mut Vec<u64>, ipc_buf: *mut u64) -> (u64, u64)
{
    let (first, liveness) = client
        .session(ipc_buf)
        .unwrap_or_else(|e| panic!("{PHASE}: the first FS_SESSION replied {e:#x}"));
    caps.extend([first, liveness]);
    let mut taken: u64 = 1;
    let refusal = loop
    {
        match client.session(ipc_buf)
        {
            Ok((session, liveness)) => caps.extend([session, liveness]),
            Err(code) => break code,
        }
        taken = taken.saturating_add(1);
        assert!(taken <= most, "{PHASE}: one client holds {taken} sessions");
    };
    assert_eq!(
        refusal,
        fs_errors::TOO_MANY_OPEN,
        "{PHASE}: FS_SESSION past {taken} sessions replied {refusal:#x}"
    );
    (first, taken)
}

/// Hold pages lent in `session` of `client`, no more on each open than an open
/// may, until a request is refused, which has to come before more than `most`
/// pages: the cap of each open, in `caps`, and each page's open, cookie and
/// cap.
fn take_pages(client: &Client, session: u64, most: u64, caps: &mut Vec<u64>) -> Vec<Lent>
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let mut pages = Vec::new();
    let refusal = 'full: loop
    {
        // An open can need a slot too, for a further page of records.
        let open = match fs_open_in(client.file, session, ipc_buf)
        {
            Ok(open) => open,
            Err(code) => break code,
        };
        caps.push(open);
        for cookie in 0..PAGES_PER_OPEN
        {
            match fs_read_memory(open, 0, cookie, ipc_buf)
            {
                Ok((page, _)) => pages.push((open, cookie, page)),
                Err(code) => break 'full code,
            }
            assert!(
                pages.len() as u64 <= most,
                "{PHASE}: one client holds {} lent pages",
                pages.len()
            );
        }
    };
    assert_eq!(
        refusal,
        fs_errors::TOO_MANY_OPEN,
        "{PHASE}: a request beside {} lent pages replied {refusal:#x}",
        pages.len()
    );
    pages
}

/// Check that `client`, which holds `pages` and no slot more, is served what
/// takes no slot, and a page again once it gives one back.
fn served_at_the_bound(pages: &mut Vec<Lent>)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let (open, cookie, page) = pages
        .pop()
        .unwrap_or_else(|| panic!("{PHASE}: the client was lent no page"));
    assert_eq!(
        fs_read_bytes(open, 0, 16, ipc_buf).map(|bytes| bytes.len()),
        Ok(16),
        "{PHASE}: an inline read at the slots' bound"
    );
    let _ = syscall::cap_delete(page);
    assert_eq!(
        fs_release_memory(open, cookie, ipc_buf),
        fs_errors::SUCCESS,
        "{PHASE}: FS_RELEASE_MEMORY at the slots' bound"
    );
    let (page, _) = fs_read_memory(open, 0, cookie, ipc_buf)
        .unwrap_or_else(|e| panic!("{PHASE}: a page given back made no room: {e:#x}"));
    pages.push((open, cookie, page));
}

/// See the module documentation.
fn client_bounds_phase(caps: &Caps)
{
    let minter = minter_of(caps, PHASE);
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let ram = ram_pages().max(RAM_FLOOR);
    let (sessions_most, slots_most) = (ram / PAGES_PER_SESSION, ram / PAGES_PER_SLOT);
    if sessions_most > SESSIONS_MAX
    {
        std::os::seraph::log!(
            "{PHASE}: skipped, one client may hold {sessions_most} sessions on this machine"
        );
        return;
    }
    // Each session hands two caps over, and each slot of the driver's at most
    // one more.
    fund_copies(
        usize::try_from(slots_most.saturating_add(sessions_most)).unwrap_or(usize::MAX),
        PHASE,
    );

    let begun = Instant::now();
    let greedy = Client::open(minter);
    let mut held = Vec::new();
    let (first, sessions) = take_sessions(&greedy, sessions_most, &mut held, ipc_buf);
    let mut pages = take_pages(&greedy, first, slots_most, &mut held);
    served_at_the_bound(&mut pages);
    let filled = begun.elapsed().as_millis();

    let other = Client::open(minter);
    let (session, liveness) = other.session(ipc_buf).unwrap_or_else(|e| {
        panic!("{PHASE}: another client's FS_SESSION replied {e:#x}");
    });
    let open = fs_open_in(other.file, session, ipc_buf)
        .unwrap_or_else(|e| panic!("{PHASE}: another client's FS_OPEN replied {e:#x}"));
    let (page, bytes) = fs_read_memory(open, 0, 0, ipc_buf)
        .unwrap_or_else(|e| panic!("{PHASE}: another client's FS_READ_MEMORY replied {e:#x}"));
    assert_eq!(
        bytes,
        syscall_abi::PAGE_SIZE,
        "{PHASE}: the page lent another client"
    );
    let mut start = [0; 16];
    std::fs::File::open(format!("{DIRECTORY}/{FILE}"))
        .and_then(|mut file| file.read_exact(&mut start))
        .unwrap_or_else(|e| panic!("{PHASE}: a read on the service endpoint failed: {e}"));

    other.end(minter, &[page, open, session, liveness]);
    let lent = pages.len();
    held.extend(pages.iter().map(|&(_, _, page)| page));
    greedy.end(minter, &held);
    std::os::seraph::log!(
        "{PHASE}: one client refused past {sessions} sessions and {lent} lent pages, reached in \
         {filled} ms, while another and std were served"
    );
}
