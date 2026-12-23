// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/vfsd_caps.rs

//! Caps that pass through vfsd's namespace endpoint: vfsd deletes every cap a
//! request on it carries, whatever the request's label and whatever it
//! answers (services/vfsd/docs/namespace-composition.md § Two endpoints, one
//! process), and the node cap of a fall-through lookup reply its caller
//! cannot take.
//!
//! A cap reaches that endpoint only through the cap vfsd mints for a
//! synthetic intermediate directory, `SEND_GRANT`; the system root is `SEND`
//! alone. The phase mounts the data partition over [`SHADOWED_DIR`], which
//! makes `/system/config` such a directory, with a fall-through to the root
//! filesystem's `/system/config`. Each request carries the Receive right of fresh
//! endpoints, and once it is answered a call on each endpoint must fail with
//! `NoReceiver`: the kernel fails it at once when no capability with the
//! Receive right is left (docs/ipc-design.md § Endpoints), and queues it while
//! vfsd keeps one.
//!
//! The stray-caps phase runs after the unmount phases and leaves `/data/owners`
//! mounted, with svctest's cwd set to it, as it found it.

use std::os::seraph::{current_ipc_buf, startup_info};

use ipc::{IpcMessage, IpcMessageBuilder};
use namespace_protocol::{NamespaceRights, NsError, forward_rights_word};
use syscall_abi::MSG_CAP_SLOTS_MAX;

use super::unmount::{
    SHADOWED_DIR, UNFORCED, data_named_for_data_path, force_unmount_data, mount_data, unmount,
};
use crate::bootstrap::Caps;
use crate::ipc_util::ns::ns_lookup;
use crate::runner::Phase;

pub fn phases() -> &'static [Phase]
{
    &[
        Phase {
            name: "vfsd_namespace_stray_caps",
            run: stray_caps_phase,
        },
        Phase {
            name: "vfsd_undelivered_lookup_caps",
            run: undelivered_lookup_phase,
        },
    ]
}

/// Child-mode dispatch for the argv token this module owns: an
/// `undelivered-lookup-child` exits with its result; on a miss control
/// returns to the caller.
pub fn reentry_main(role: &str)
{
    if role == UNDELIVERED_LOOKUP_CHILD_ROLE
    {
        undelivered_lookup_child_main();
    }
}

/// Bound on the call that checks an endpoint has no Receive right left, and
/// on each fall-through lookup of the undelivered-lookup phase: a bound for a
/// hang, not a timing. A probe call fails at once with `NoReceiver`; it waits
/// out the bound only when vfsd kept the endpoint's Receive right. A lookup
/// waits it out only when vfsd no longer receives.
const PROBE_BOUND_MS: u32 = 30_000;

/// `NS_FORWARD` of `path` (none for a re-mint of the node itself) asking
/// every right, within a bound of every right.
fn forward_request(path: &[u8]) -> IpcMessageBuilder
{
    let all = NamespaceRights::ALL;
    IpcMessage::builder(ipc::ns_labels::NS_FORWARD | ((path.len() as u64) << 16))
        .word(0, forward_rights_word(all, all))
        .bytes(1, path)
}

/// `NS_LOOKUP` of `name` asking every right the parent allows.
fn lookup_request(name: &[u8]) -> IpcMessageBuilder
{
    IpcMessage::builder(ipc::ns_labels::NS_LOOKUP | ((name.len() as u64) << 16))
        .word(0, 0xFFFF)
        .bytes(1, name)
}

/// One request sent with stray caps, and the reply label vfsd must give.
struct Case
{
    what: &'static str,
    request: fn() -> IpcMessageBuilder,
    expected: u64,
}

/// The requests on `/system/config`: a label outside `NS_*` (`FS_SESSION`, which
/// std's create sends through a parent directory's cap), and each path of the
/// namespace dispatcher: a lookup, a forwarded walk and a listing served by the
/// fall-through to the root filesystem, and a lookup, a re-mint and a stat
/// served by vfsd's own tree.
const CASES: [Case; 7] = [
    Case {
        what: "FS_SESSION",
        request: || IpcMessage::builder(ipc::fs_labels::FS_SESSION),
        expected: NsError::NotSupported.as_label(),
    },
    Case {
        what: "NS_LOOKUP of devmgr (fall-through)",
        request: || lookup_request(b"devmgr"),
        expected: 0,
    },
    Case {
        what: "NS_FORWARD of devmgr (fall-through relay)",
        request: || forward_request(b"devmgr"),
        expected: 0,
    },
    Case {
        // Index 0 is the local child `svcmgr`; index 1 is the root
        // filesystem's first entry it does not shadow.
        what: "NS_READDIR at index 1 (fall-through)",
        request: || IpcMessage::builder(ipc::ns_labels::NS_READDIR).word(0, 1),
        expected: 0,
    },
    Case {
        what: "NS_LOOKUP of svcmgr (local child)",
        request: || lookup_request(b"svcmgr"),
        expected: 0,
    },
    Case {
        what: "NS_FORWARD with no path (re-mint)",
        request: || forward_request(b""),
        expected: 0,
    },
    Case {
        what: "NS_STAT",
        request: || IpcMessage::builder(ipc::ns_labels::NS_STAT),
        expected: 0,
    },
];

/// A new endpoint, whose cap holds its only Receive right.
fn new_endpoint() -> u64
{
    std::os::seraph::create_endpoint().expect("vfsd_namespace_stray_caps: endpoint creation failed")
}

/// Send `case`'s request on `dir` carrying the Receive rights of
/// `MSG_CAP_SLOTS_MAX` fresh endpoints, check its reply label, and check that
/// none of the endpoints has a Receive right left once it is answered.
fn send_with_stray_caps(dir: u64, case: &Case, ipc_buf: *mut u64)
{
    let what = case.what;
    let mut probes = Vec::with_capacity(MSG_CAP_SLOTS_MAX);
    let mut builder = (case.request)();
    for _ in 0..MSG_CAP_SLOTS_MAX
    {
        let ep = new_endpoint();
        probes.push(
            syscall::cap_derive(ep, syscall::RIGHTS_EP_SEND)
                .expect("vfsd_namespace_stray_caps: deriving the probe Send cap failed"),
        );
        builder = builder.cap(ep);
    }
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(dir, &builder.build(), ipc_buf) }
        .unwrap_or_else(|e| panic!("vfsd_namespace_stray_caps: {what}: ipc_call failed: {e}"));
    for &cap in reply.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
    assert_eq!(
        reply.label, case.expected,
        "vfsd_namespace_stray_caps: {what}: reply label"
    );
    for (slot, probe) in probes.into_iter().enumerate()
    {
        // SAFETY: as above.
        let answer =
            unsafe { ipc::ipc_call_timeout(probe, &IpcMessage::new(0), ipc_buf, PROBE_BOUND_MS) };
        assert_eq!(
            answer.err(),
            Some(syscall_abi::SyscallError::NoReceiver as i64),
            "vfsd_namespace_stray_caps: {what}: vfsd kept caps[{slot}], an endpoint's \
             Receive right"
        );
        let _ = syscall::cap_delete(probe);
    }
}

/// Mount the data partition over [`SHADOWED_DIR`], send each of [`CASES`]
/// with stray caps on the synthetic `/system/config`, then mount the partition at
/// `/data/owners` again and set the cwd to it. With the data partition named for
/// `/data/owners` alone ([`data_named_for_data_path`]) nothing can make `/system/config`
/// synthetic, and the phase is skipped.
fn stray_caps_phase(caps: &Caps)
{
    assert_ne!(
        caps.vfsd_mount, 0,
        "vfsd_namespace_stray_caps: no vfsd.mount seed"
    );
    if data_named_for_data_path()
    {
        std::os::seraph::log!(
            "phase=vfsd_namespace_stray_caps skipped: storage statement names the data partition \
             for /data/owners"
        );
        return;
    }
    force_unmount_data(caps);
    mount_data(caps, SHADOWED_DIR);

    let ipc_buf = current_ipc_buf();
    let root = std::os::seraph::root_dir_cap();
    assert_ne!(root, 0, "vfsd_namespace_stray_caps: no root_dir_cap");
    let (system, kind, _) = ns_lookup(root, b"system", 0xFFFF, ipc_buf)
        .unwrap_or_else(|e| panic!("vfsd_namespace_stray_caps: NS_LOOKUP(/, system): {e:#x}"));
    assert_eq!(
        kind, 1,
        "vfsd_namespace_stray_caps: /system must be a directory"
    );
    let (config, kind, _) = ns_lookup(system, b"config", 0xFFFF, ipc_buf).unwrap_or_else(|e| {
        panic!("vfsd_namespace_stray_caps: NS_LOOKUP(/system, config): {e:#x}")
    });
    let _ = syscall::cap_delete(system);
    assert_eq!(
        kind, 1,
        "vfsd_namespace_stray_caps: /system/config must be a directory"
    );
    for case in &CASES
    {
        send_with_stray_caps(config, case, ipc_buf);
    }
    let _ = syscall::cap_delete(config);

    let reply = unmount(caps.vfsd_mount, SHADOWED_DIR, UNFORCED);
    assert_eq!(
        reply.label,
        ipc::vfsd_errors::SUCCESS,
        "vfsd_namespace_stray_caps: UNMOUNT of {SHADOWED_DIR} (got {:#x})",
        reply.label
    );
    mount_data(caps, super::unmount::OWNERS);
    super::unmount::set_cwd_to_owners();
    std::os::seraph::log!(
        "vfsd_namespace_stray_caps: vfsd deleted the caps of {} requests on /system/config",
        CASES.len()
    );
}

/// Role token for [`undelivered_lookup_child_main`].
const UNDELIVERED_LOOKUP_CHILD_ROLE: &str = "undelivered-lookup-child";

/// An entry of the root filesystem's `/` that no mount shadows, so vfsd
/// answers its lookup on the system root through the fall-through call to the
/// root filesystem.
const FALLTHROUGH_NAME: &[u8] = b"system";

/// Fall-through lookups the child makes with no slot free for the reply's
/// node cap. Each such reply, left with the cap in vfsd's `CSpace`, would
/// keep a slot there, so the count is above the slots vfsd can have free here:
/// at most the headroom one top-up leaves, below three times
/// `CSPACE_LOW_WATER` (`services/vfsd/src/headroom.rs`; about 680 slots, so
/// about 2040), and the slots ended sessions gave back, ten or fewer for each
/// of the 65 sessions `vfsd_session_driver_sets` holds at once. vfsd tops its
/// `CSpace` up at a session's operations and at a thread's spawn, and a lookup
/// makes neither, so nothing refills it while the child runs. Kept caps would
/// spend the free slots, then the IPC receive reserve, after which vfsd's
/// receive fails and vfsd, a critical service, exits.
const UNDELIVERED_LOOKUPS: u32 = 4096;

/// The child's `NS_LOOKUP` of [`FALLTHROUGH_NAME`] on `root`, bounded by
/// [`PROBE_BOUND_MS`]: the reply's label, its cap count and its first cap (0
/// for none), `None` when the call fails.
fn fallthrough_lookup(root: u64, ipc_buf: *mut u64) -> Option<(u64, usize, u64)>
{
    let msg = lookup_request(FALLTHROUGH_NAME).build();
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call_timeout(root, &msg, ipc_buf, PROBE_BOUND_MS) }.ok()?;
    Some((
        reply.label,
        reply.caps().len(),
        reply.caps().first().copied().unwrap_or(0),
    ))
}

/// An `undelivered-lookup-child`: check that a fall-through lookup on the
/// system root lands, then exhaust this process's `CSpace`, its IPC receive
/// reserve included, and make [`UNDELIVERED_LOOKUPS`] fall-through lookups,
/// each of whose replies must fail its transfer. Exit codes: 2 = the first
/// lookup, 3 = `CSpace` exhaustion, 4 = a lookup reply landed or was refused,
/// 5 = a lookup call failed or was not answered within [`PROBE_BOUND_MS`].
fn undelivered_lookup_child_main() -> !
{
    let ipc_buf = current_ipc_buf();
    let root = std::os::seraph::root_dir_cap();
    match fallthrough_lookup(root, ipc_buf)
    {
        Some((0, 1, cap)) =>
        {
            let _ = syscall::cap_delete(cap);
        }
        _ => std::process::exit(2),
    }

    // Fill every general slot with copies of the root cap, then spend the IPC
    // receive reserve, which general allocations leave free, on one-page
    // memmgr grants: each lands until the reserve is gone.
    while syscall::cap_derive(root, syscall::RIGHTS_EP_SEND).is_ok()
    {}
    let grant = IpcMessage::builder(ipc::memmgr_labels::REQUEST_MEMORY_CAPS)
        .word(0, 1)
        .build();
    let mut exhausted = false;
    for _ in 0..=syscall_abi::CSPACE_IPC_RECV_RESERVE
    {
        // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
        match unsafe { ipc::ipc_call(startup_info().memmgr_endpoint, &grant, ipc_buf) }
        {
            Ok(reply) if reply.label == syscall::IPC_REPLY_TRANSFER_FAILED =>
            {
                exhausted = true;
                break;
            }
            Ok(reply) if reply.label == ipc::memmgr_errors::SUCCESS && !reply.caps().is_empty() =>
            {
            }
            _ => std::process::exit(3),
        }
    }
    if !exhausted
    {
        std::process::exit(3);
    }

    for _ in 0..UNDELIVERED_LOOKUPS
    {
        match fallthrough_lookup(root, ipc_buf)
        {
            Some((label, _, _)) if label == syscall::IPC_REPLY_TRANSFER_FAILED =>
            {}
            Some(_) => std::process::exit(4),
            None => std::process::exit(5),
        }
    }
    std::process::exit(0);
}

/// vfsd deletes the node cap of a fall-through `NS_LOOKUP` reply that is not
/// delivered: after an `undelivered-lookup-child`, whose `CSpace` cannot
/// take a reply's cap, made [`UNDELIVERED_LOOKUPS`] fall-through lookups,
/// more than vfsd's `CSpace` has slots free, vfsd still answers a
/// fall-through lookup with a node cap. vfsd once left each such cap in its
/// own `CSpace`, so any holder of a namespace cap could fill it.
fn undelivered_lookup_phase(_: &Caps)
{
    let status = std::process::Command::new("/system/tests/svctest")
        .arg(UNDELIVERED_LOOKUP_CHILD_ROLE)
        .status()
        .expect("vfsd_undelivered_lookup_caps: spawning undelivered-lookup-child failed");
    assert!(
        status.success(),
        "vfsd_undelivered_lookup_caps: undelivered-lookup-child exited {status} (2 = the first \
         lookup, 3 = CSpace exhaustion, 4 = a lookup reply landed or was refused, 5 = a lookup \
         call failed or timed out)"
    );

    let ipc_buf = current_ipc_buf();
    let root = std::os::seraph::root_dir_cap();
    assert_ne!(root, 0, "vfsd_undelivered_lookup_caps: no root_dir_cap");
    let answer = fallthrough_lookup(root, ipc_buf);
    if let Some((_, _, cap)) = answer
        && cap != 0
    {
        let _ = syscall::cap_delete(cap);
    }
    assert!(
        matches!(answer, Some((0, 1, _))),
        "vfsd_undelivered_lookup_caps: after {UNDELIVERED_LOOKUPS} undelivered fall-through \
         lookups, a lookup of /{} answered (label, caps) {:?}: vfsd kept their node caps",
        String::from_utf8_lossy(FALLTHROUGH_NAME),
        answer.map(|(label, caps, _)| (label, caps))
    );
    std::os::seraph::log!(
        "vfsd_undelivered_lookup_caps: vfsd answered a fall-through lookup after \
         {UNDELIVERED_LOOKUPS} undelivered ones"
    );
}
