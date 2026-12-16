// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/src/view.rs

//! A session's view service (docs/session-supervision.md § A session's
//! services; services/viewd/README.md).
//!
//! sessiond creates it on the session creator, contained and charged to the
//! session's services node, from [`VIEWD_PATH`]; makes its two endpoints and
//! keeps their originals, so the session's end revokes every capability made
//! from them; gives it the RECV of the request endpoint and the namespace
//! endpoint in the one named bootstrap round it serves it; installs the
//! session's vfsd root as its root and starts it; and initialises the view
//! (`INIT`) with the profile's sets and view flags and a copy of the owner
//! root. The view's root node the reply carries is the leader's root, which
//! the leader's start installs (`Sessiond::start_claimed`), and a launcher's
//! SEND on the request endpoint is the leader's `viewd.resolver`.
//!
//! The opening thread serves the round and waits for the `INIT` reply
//! itself, each wait bounded ([`ROUND_MS`], [`INIT_TIMEOUT_MS`]): the view
//! service is a process of the session, so no wait on it is unbounded, and
//! its round is served on an endpoint made for it alone, so no other thread
//! waits on it. procmgr posts its end to a death queue under the session's
//! bootstrap identity, which no session key is, so the drain tells it from a
//! leader's end ([`Sessiond::view_ended`]).

use std::time::{Duration, Instant};

use ipc::badge::{Badge, Kind, Rights};
use ipc::{bootstrap, viewd_labels as vl};
use sessiond_config::launch::LeaderCreate;
use sessiond_table::ViewCaps;

use crate::Sessiond;
use crate::calls;
use crate::profiles::Record;

/// The view service's install path.
const VIEWD_PATH: &str = "/system/services/viewd";

/// How long the opening thread waits for the view service's bootstrap
/// request, in milliseconds (docs/limits.md).
const ROUND_MS: u64 = 10_000;

/// How long the opening thread waits for the reply to `INIT`, in
/// milliseconds (docs/limits.md).
const INIT_TIMEOUT_MS: u32 = 10_000;

/// The identity of the badge on the view service's creator endpoint, a SEND
/// on an endpoint made for its round alone: any identity names it, and a
/// nonzero one makes a badge the kernel derives.
const ROUND_IDENTITY: u64 = 1;

/// End what sessiond holds of a session's view service, `view`: destroy
/// it, delete the leader's root and the resolver, and revoke and delete both
/// endpoints' originals, so every capability made from them dies, wherever
/// it went.
pub fn end(view: &ViewCaps)
{
    if view.handle != 0
    {
        calls::destroy_process(view.handle);
        let _ = syscall::cap_delete(view.handle);
    }
    for cap in [view.root, view.resolver]
    {
        if cap != 0
        {
            let _ = syscall::cap_delete(cap);
        }
    }
    for endpoint in [view.request, view.namespace]
    {
        if endpoint != 0
        {
            let _ = syscall::cap_revoke_all(endpoint);
            let _ = syscall::cap_delete(endpoint);
        }
    }
}

impl Sessiond
{
    /// Start the view service of the session `key` names, of the profile
    /// `record`, charged to its services node `node`, its root a copy of
    /// the session's vfsd root `vfsd_root`, and initialise its view with
    /// the profile's sets and view flags and a copy of the owner root
    /// `owner_root` (0 for none); observe its end. What sessiond holds of
    /// it, or the code `CREATE_FAILED` carries (0 for a step of sessiond's
    /// own, or a wait that ran out), nothing left made.
    pub(crate) fn start_view(
        &self,
        key: u64,
        record: &Record,
        node: u64,
        (vfsd_root, owner_root): (u64, u64),
    ) -> Result<ViewCaps, u64>
    {
        let mut view = ViewCaps::default();
        let started = self.make_view(key, record, node, (vfsd_root, owner_root), &mut view);
        if let Err(code) = started
        {
            std::os::seraph::log!(warn: "a view service was not started, code {code:#x}");
            end(&view);
        }
        started.map(|()| view)
    }

    /// [`Self::start_view`]'s steps, each made thing kept in `view`, which
    /// the caller ends on an error.
    fn make_view(
        &self,
        key: u64,
        record: &Record,
        node: u64,
        (vfsd_root, owner_root): (u64, u64),
        view: &mut ViewCaps,
    ) -> Result<(), u64>
    {
        view.request = std::os::seraph::create_endpoint().ok_or(0u64)?;
        view.namespace = std::os::seraph::create_endpoint().ok_or(0u64)?;
        // Shared text, whatever the profile asks of its leader's tree: the
        // view service is sessiond's, not the session's program.
        let options = LeaderCreate {
            private_image: false,
            relay: false,
            priority: calls::LEADER_PRIORITY,
        };
        let (handle, thread) =
            calls::create_process(self.session_creator, VIEWD_PATH, node, 0, options)?;
        view.handle = handle;
        // Observed before it runs, so no end of it goes unposted.
        let identity = sessiond_table::bootstrap_identity(key);
        let observed = self
            .deaths()
            .bind_with(|queue| calls::observe(handle, queue, identity));
        let served = observed
            .map_err(|_| 0u64)
            .and_then(|()| serve_round(handle, thread, view, vfsd_root));
        let _ = syscall::cap_delete(thread);
        served?;
        view.root = init(view.request, record, owner_root)?;
        view.resolver =
            syscall::cap_derive_badge(view.request, syscall::RIGHTS_EP_SEND, vl::RESOLVER_BADGE)
                .map_err(|_| 0u64)?;
        Ok(())
    }
}

/// Install a SEND on an endpoint made for the round as the creator endpoint
/// of the view service `handle` names, serving named rounds, its root a copy
/// of `vfsd_root`; start it; and serve it its one named round: copies of
/// the RECV of `view.request` and of `view.namespace`. The wait for its
/// request ends when its main thread `thread` dies or after [`ROUND_MS`].
/// The endpoint is revoked and deleted after, so the view service keeps no
/// SEND on it.
fn serve_round(handle: u64, thread: u64, view: &ViewCaps, vfsd_root: u64) -> Result<(), u64>
{
    let endpoint = std::os::seraph::create_endpoint().ok_or(0u64)?;
    let served = serve_on(endpoint, handle, thread, view, vfsd_root);
    let _ = syscall::cap_revoke_all(endpoint);
    let _ = syscall::cap_delete(endpoint);
    served
}

/// [`serve_round`] on `endpoint`.
#[inline(never)]
fn serve_on(
    endpoint: u64,
    handle: u64,
    thread: u64,
    view: &ViewCaps,
    vfsd_root: u64,
) -> Result<(), u64>
{
    let badge = Badge::new(Kind::CLIENT, Rights::NONE, ROUND_IDENTITY)
        .map(Badge::raw)
        .ok_or(0u64)?;
    let send =
        syscall::cap_derive_badge(endpoint, syscall::RIGHTS_EP_SEND, badge).map_err(|_| 0u64)?;
    calls::configure_creator(handle, send, process_abi::CREATOR_ROUNDS_NAMED)?;
    calls::configure_and_start(handle, vfsd_root)?;
    let request =
        syscall::cap_derive(view.request, syscall::RIGHTS_EP_RECEIVE).map_err(|_| 0u64)?;
    let Ok(namespace) = syscall::cap_derive(view.namespace, syscall::RIGHTS_ALL)
    else
    {
        let _ = syscall::cap_delete(request);
        return Err(0);
    };
    let caps = [request, namespace];
    let names = [vl::REQUEST_NAME.as_bytes(), vl::NAMESPACE_NAME.as_bytes()];
    let deadline = Instant::now().checked_add(Duration::from_millis(ROUND_MS));
    let served = bootstrap::pack_named(&names, &caps).is_some_and(|packed| {
        // SAFETY: current_ipc_buf is the calling thread's registered IPC
        // buffer page (`calls::call`).
        unsafe {
            bootstrap::serve_round_until(
                endpoint,
                badge,
                std::os::seraph::current_ipc_buf(),
                true,
                packed.caps(),
                packed.data(),
                bootstrap::WATCH_POLL_MS,
                || bootstrap::thread_cap_death(thread),
                || {
                    deadline
                        .is_none_or(|deadline| Instant::now() >= deadline)
                        .then_some(())
                },
            )
        }
        .is_ok()
    });
    if !served
    {
        // A round not delivered left its copies here; a delivered one moved
        // them, and the delete of a moved handle is refused.
        for cap in caps
        {
            let _ = syscall::cap_delete(cap);
        }
        return Err(0);
    }
    Ok(())
}

/// Send the view service `INIT` on a SEND of sessiond's kind on its request
/// endpoint `request`: the sets and view flags of `record` and a copy of
/// `owner_root` (0 for none). The leader's root the reply carries, or the
/// reply's label (0 when the call failed or ran out, or the reply was not
/// `INIT`'s).
fn init(request: u64, record: &Record, owner_root: u64) -> Result<u64, u64>
{
    let send = syscall::cap_derive_badge(request, syscall::RIGHTS_EP_SEND, vl::SESSIOND_BADGE)
        .map_err(|_| 0u64)?;
    let initialised = init_on(send, record, owner_root);
    let _ = syscall::cap_delete(send);
    initialised
}

/// [`init`] on sessiond's SEND `send`.
#[inline(never)]
fn init_on(send: u64, record: &Record, owner_root: u64) -> Result<u64, u64>
{
    // The profile's decoder holds the list within SETS_MAX.
    let mut sets: [&[u8]; vl::SETS_MAX] = [&[]; vl::SETS_MAX];
    let mut count = 0usize;
    for (slot, set) in sets.iter_mut().zip(&record.sets)
    {
        *slot = set.as_bytes();
        count = count.saturating_add(1);
    }
    let owner = match owner_root
    {
        0 => None,
        root => Some(syscall::cap_derive(root, syscall::RIGHTS_ALL).map_err(|_| 0u64)?),
    };
    let delete_owner = || {
        if let Some(copy) = owner
        {
            let _ = syscall::cap_delete(copy);
        }
    };
    let Some(request) = vl::InitRequest::new(
        record.view_flags,
        sets.get(..count).unwrap_or_default(),
        owner,
    )
    else
    {
        delete_owner();
        return Err(0);
    };
    let msg = vl::init_message(&request);
    // SAFETY: current_ipc_buf is the calling thread's registered IPC buffer
    // page (`calls::call`).
    let reply = unsafe {
        ipc::ipc_call_timeout(
            send,
            &msg,
            std::os::seraph::current_ipc_buf(),
            INIT_TIMEOUT_MS,
        )
    };
    let Ok(reply) = reply
    else
    {
        // A call that failed before delivery left the copy here; a
        // delivered one moved it, and the delete of a moved handle is
        // refused.
        delete_owner();
        return Err(0);
    };
    if let Some((answer, root)) = vl::InitAnswer::from_reply(&reply)
    {
        std::os::seraph::log!(
            "a view composed: {} apps, {} commands, {} set rows refused",
            answer.apps,
            answer.commands,
            answer.refused
        );
        return Ok(root);
    }
    for &cap in reply.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
    Err(reply.label)
}
