// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/src/main.rs

//! viewd: the view service of one session (services/viewd/README.md,
//! docs/namespace-model.md § Session view).
//!
//! sessiond creates one per session, in the session's services node, before
//! the session's leader, with the session's vfsd root as its namespace root,
//! and hands it its four endpoints in named bootstrap rounds:
//! [`REQUEST_NAME`], the RECV of the request endpoint, on which sessiond's
//! `INIT` and the launchers' `RESOLVE_COMMAND` arrive,
//! [`NAMESPACE_NAME`], the namespace endpoint, whose node caps viewd mints
//! and serves, [`TMPFS_NAME`], the tmpfs endpoint, on which the
//! session's in-memory trees are served (`tmpfs`), and [`APPS_NAME`], the
//! apps endpoint, on which the view's app trees are served from the store,
//! each block checked against the app's seal (`apps`). Before `INIT`,
//! sessiond may hand it named capabilities in `NAMED_CAPS` requests, which
//! it holds in one table (`viewd_compose::named`) that `INIT` seals: a launch
//! grants a child a copy of each its entry asks for under an ask the launch's
//! rules grant (`launch`); and the roots of the session's spaces in `SPACES`
//! requests, which it holds in one table (`viewd_compose::spaces`) that
//! `INIT` seals and places under `/spaces` (`tree`). `INIT` names the
//! session's sets, its view flags, the charge-only handles of the
//! session-scratch node and the jobs node, its owner root, and, when the
//! session's tree holds the machine's statement, a verified-index handle on
//! it; viewd makes the in-memory trees, reads the sets through procmgr's
//! verified read and the machine set through the handle (`machine`), composes
//! them (`viewd_compose`), logs every row and name the composition refuses,
//! and answers with the leader's root, a node cap on the root of the view
//! (`tree`). A view whose flags keep the owner storage in memory
//! (`VIEW_OWNER_IN_MEMORY`) has its owner root on the owner tree.
//!
//! Every request passes the request gate on `viewd_labels::TABLE` before a
//! handler sees it; one admitted on the endpoint its operation is not served
//! on (`ViewOp::served_on`) is refused as of the wrong kind.
//!
//! # Threads and locks
//!
//! The main thread is the request endpoint's one receiver, which serves
//! sessiond and the leader alone. Once `INIT` has composed the view,
//! [`NAMESPACE_THREADS`] threads receive on the namespace endpoint, a
//! launch view's calls through a forwarded entry admitted so that
//! `viewd_compose::forwards::LEADER_SHARE` of them always serves the
//! leader; [`JOB_THREADS`] on the jobs endpoint, which the view service
//! makes and mints every launch view's job badge on; one on the tmpfs
//! endpoint, one on the apps endpoint, and one drains the ends of launched
//! processes and jobs, whose locks are their own (`tmpfs`, `apps`,
//! `launch`); and one waits for memmgr's donation-end signal
//! ([`start_donation_end`]). The view is read-only after `INIT`
//! apart from two tables, each behind its own lock, held for a lookup or an
//! insert in it, never across a call and never with the other: the
//! forwarded entries' caps and the session's volumes (`tree::Viewd`); the spaces
//! `SPACES` handed over are sealed with it. Each thread calls on its own IPC
//! buffer.

mod apps;
mod launch;
mod machine;
mod resolve;
mod sets;
mod tmpfs;
mod tree;
mod volumes;
mod walk;

use ipc::gate::{Admitted, REQUEST_REFUSED, Refusal, gate};
use ipc::serve::{Reply, next_request};
use ipc::viewd_labels::{
    self as vl, APPS_NAME, Endpoint, NAMESPACE_NAME, REQUEST_NAME, TMPFS_NAME, ViewOp,
};
use ipc::{IpcMessage, viewd_errors};
use namespace_protocol::{NamespaceRights, NodeId};

use crate::tree::Viewd;

/// The threads that receive on the namespace endpoint: a walk may wait on a
/// forward for up to [`walk::CALL_TIMEOUT_MS`], and a launch view's are
/// admitted so that one job holds at most
/// `viewd_compose::forwards::FORWARDS_PER_JOB` of them and the leader's
/// walks always find one.
const NAMESPACE_THREADS: usize = viewd_compose::forwards::NAMESPACE_THREADS;

/// The threads that receive on the jobs endpoint, which every launch
/// view's job badge is minted on. A job's request waits on a server only in
/// the walk to its child's working directory, and those walks are admitted
/// to one less than these (`viewd_compose::forwards::LAUNCH_WALKS_MAX`), so
/// one thread always serves the requests that wait on none.
pub(crate) const JOB_THREADS: usize = viewd_compose::forwards::JOB_THREADS;

// Every thread that installs a view may hold an install open over the
// leader's root at once: the main thread and the jobs threads.
const _: () = assert!(JOB_THREADS < ipc::procmgr_labels::INSTALLS_OPEN_MAX as usize);

/// The order of the view service's requests to procmgr, which serves them
/// one at a time: a jobs thread's manifest read yields to every other
/// (`viewd_apps::Precedence`).
static PROCMGR_ORDER: viewd_apps::Precedence = viewd_apps::Precedence::new();

/// The rights of the leader's root: every right a node of the view can
/// carry; each entry's own ceiling narrows them.
const LEADER_RIGHTS: NamespaceRights = NamespaceRights::from_raw(
    namespace_protocol::rights::DEFINED_MASK & !namespace_protocol::rights::ADMIN,
);

// A command name the request carries is one name of `/commands`.
const _: () = assert!(vl::COMMAND_NAME_MAX == namespace_protocol::MAX_NAME_LEN);

// A launch or a job ceiling names `/` and every root entry within the bound.
const _: () = assert!(viewd_compose::launch::ENTRIES < vl::PATHS_MAX);

fn main() -> !
{
    std::os::seraph::log::register_name(b"viewd");
    let (Some(request), Some(namespace), Some(tmpfs), Some(apps)) = (
        std::os::seraph::bootstrap_cap(REQUEST_NAME),
        std::os::seraph::bootstrap_cap(NAMESPACE_NAME),
        std::os::seraph::bootstrap_cap(TMPFS_NAME),
        std::os::seraph::bootstrap_cap(APPS_NAME),
    )
    else
    {
        std::os::seraph::log!(
            error: "no endpoint ({REQUEST_NAME}, {NAMESPACE_NAME}, {TMPFS_NAME}, {APPS_NAME})"
        );
        syscall::thread_exit();
    };
    serve_requests(
        request,
        Endpoints {
            request,
            namespace,
            tmpfs,
            apps,
        },
    )
}

/// The refusal of a request admitted on the endpoint its operation is not
/// served on.
fn wrong_kind() -> IpcMessage
{
    IpcMessage::builder(REQUEST_REFUSED)
        .word(0, Refusal::WrongKind.code())
        .build()
}

/// Delete each of `caps`, the request's, which no handler keeps.
fn delete_caps(caps: &[u64])
{
    for &cap in caps
    {
        let _ = syscall::cap_delete(cap);
    }
}

/// The endpoints `INIT` starts serving: the namespace endpoint, the tmpfs
/// endpoint and the apps endpoint; and the request endpoint, which the
/// leader's job badges are minted on and the jobs endpoint is created
/// beneath.
#[derive(Clone, Copy)]
struct Endpoints
{
    request: u64,
    namespace: u64,
    tmpfs: u64,
    apps: u64,
}

/// Serve the request endpoint `request` for viewd's lifetime: `NAMED_CAPS`
/// and `SPACES` before `INIT`, `INIT` once, then `RESOLVE_COMMAND`, `RESOLVE_APP`, `ADOPT_LEADER`, `JOB_BADGE`,
/// `LAUNCH_VIEW`, `REFERRALS`, `TICKET`, `VOLUME_PLACER` and `ADD_VOLUME`. A receive that keeps failing exits viewd
/// (`ipc::recv_guard`), and sessiond ends the session.
fn serve_requests(request: u64, endpoints: Endpoints) -> !
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let mut guard = ipc::recv_guard::RecvGuard::new(recv_pool::log_recv_failure);
    let mut reply = Reply::new();
    let mut viewd: Option<&'static Viewd> = None;
    let mut pending = Pending::default();
    loop
    {
        // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer.
        let msg = match unsafe { next_request(request, &mut reply, ipc_buf) }
        {
            Ok(msg) => msg,
            Err(e) =>
            {
                guard.on_failure(e);
                continue;
            }
        };
        guard.on_success();
        match gate(&vl::TABLE, &msg)
        {
            Ok(admitted) => answer(
                &admitted,
                (&mut viewd, &mut pending),
                endpoints,
                ipc_buf,
                &mut reply,
            ),
            Err(refused) => reply.set(refused.reply()),
        }
    }
}

/// What sessiond hands the view service before `INIT`, which `INIT` moves
/// into the view: the named capabilities (`NAMED_CAPS`) and the spaces'
/// roots (`SPACES`).
#[derive(Default)]
struct Pending
{
    named: viewd_compose::named::Table,
    spaces: viewd_compose::spaces::Table,
}

/// Answer the request `admitted` on the request endpoint into `reply`:
/// `NAMED_CAPS` and `SPACES` add to `pending` before `INIT`, and `INIT`
/// moves `pending` into the view, sets `viewd` and starts the threads of
/// `endpoints`.
#[inline(never)]
fn answer(
    admitted: &Admitted<'_, ViewOp>,
    (viewd, pending): (&mut Option<&'static Viewd>, &mut Pending),
    endpoints: Endpoints,
    ipc_buf: *mut u64,
    reply: &mut Reply,
)
{
    if !admitted.op().served_on(Endpoint::Request)
    {
        delete_caps(admitted.caps());
        reply.set(wrong_kind());
        return;
    }
    match (admitted.op(), *viewd)
    {
        (ViewOp::Init | ViewOp::NamedCaps | ViewOp::Spaces, Some(_)) =>
        {
            delete_caps(admitted.caps());
            reply.set_status(viewd_errors::ALREADY_INIT);
        }
        (ViewOp::Init, None) => init_into(admitted, (viewd, pending), endpoints, reply),
        (ViewOp::NamedCaps, None) => named_into(admitted, &mut pending.named, reply),
        (ViewOp::Spaces, None) => spaces_into(admitted, &mut pending.spaces, reply),
        (
            ViewOp::Resolve | ViewOp::ResolveApp | ViewOp::ResolveInJob | ViewOp::ResolveAppInJob,
            None,
        ) => reply.set_status(viewd_errors::NOT_INIT),
        (
            ViewOp::Resolve | ViewOp::ResolveApp | ViewOp::ResolveInJob | ViewOp::ResolveAppInJob,
            Some(viewd),
        ) =>
        {
            resolve_into(admitted, viewd, ipc_buf, reply);
        }
        (
            ViewOp::JobBadge
            | ViewOp::LaunchView
            | ViewOp::AdoptLeader
            | ViewOp::Referrals
            | ViewOp::Ticket
            | ViewOp::VolumePlacer
            | ViewOp::AddVolume
            | ViewOp::InheritView,
            None,
        ) =>
        {
            delete_caps(admitted.caps());
            reply.set_status(viewd_errors::NOT_INIT);
        }
        (ViewOp::JobBadge, Some(viewd)) =>
        {
            match launch::job_badge(viewd, admitted, endpoints.request)
            {
                Ok(answer) => reply.set_or_delete_caps(answer),
                Err(code) => reply.set_status(code),
            }
        }
        (ViewOp::LaunchView | ViewOp::InheritView | ViewOp::Ticket, Some(viewd)) =>
        {
            answer_job(admitted, viewd, ipc_buf, reply);
        }
        (ViewOp::AdoptLeader, Some(viewd)) =>
        {
            // The answer is due within `ADOPT_DEADLINE_MS`: every call the
            // adopt makes is bounded by what remains of it.
            let now = std::time::Instant::now();
            let due = std::time::Duration::from_millis(u64::from(vl::ADOPT_DEADLINE_MS));
            let outcome =
                std::os::seraph::with_call_deadline(now.checked_add(due).unwrap_or(now), || {
                    launch::adopt_leader(viewd, admitted, ipc_buf)
                });
            reply.set_status(outcome.err().unwrap_or(viewd_errors::SUCCESS));
        }
        (ViewOp::Referrals, Some(viewd)) => referrals_into(admitted, viewd, reply),
        (ViewOp::VolumePlacer | ViewOp::AddVolume, Some(viewd)) =>
        {
            volumes_into(admitted, viewd, endpoints.request, reply);
        }
        // `Endpoint::Request` holds only the operations above.
        (ViewOp::Lookup | ViewOp::Stat | ViewOp::Readdir | ViewOp::Forward, _) =>
        {
            reply.set(wrong_kind());
        }
    }
}

/// Answer the request `admitted` on a job badge into `reply`:
/// `LAUNCH_VIEW`, `INHERIT_VIEW`, `TICKET`, and `RESOLVE_COMMAND` and
/// `RESOLVE_APP` in the view the badge names, the operations a job badge
/// admits, on the request endpoint for the leader's badge and on the jobs
/// endpoint for a launch view's; any other is refused as of the wrong kind.
#[inline(never)]
fn answer_job(admitted: &Admitted<'_, ViewOp>, viewd: &Viewd, ipc_buf: *mut u64, reply: &mut Reply)
{
    if !admitted.op().served_on(Endpoint::Jobs)
    {
        delete_caps(admitted.caps());
        reply.set(wrong_kind());
        return;
    }
    match admitted.op()
    {
        ViewOp::LaunchView => match launch::launch_view(viewd, admitted, ipc_buf)
        {
            Ok(launch::Outcome::Installed) => reply.set_status(viewd_errors::SUCCESS),
            Ok(launch::Outcome::Referred(ticket)) => reply.set(vl::pending_reply(ticket)),
            Err(code) => reply.set_status(code),
        },
        ViewOp::InheritView =>
        {
            let outcome = launch::inherit_view(viewd, admitted, ipc_buf);
            reply.set_status(outcome.err().unwrap_or(viewd_errors::SUCCESS));
        }
        ViewOp::Ticket => reply.set_status(launch::ticket(viewd, admitted)),
        ViewOp::ResolveInJob | ViewOp::ResolveAppInJob =>
        {
            resolve_into(admitted, viewd, ipc_buf, reply);
        }
        ViewOp::Init
        | ViewOp::Resolve
        | ViewOp::ResolveApp
        | ViewOp::JobBadge
        | ViewOp::AdoptLeader
        | ViewOp::Referrals
        | ViewOp::VolumePlacer
        | ViewOp::AddVolume
        | ViewOp::NamedCaps
        | ViewOp::Spaces
        | ViewOp::Lookup
        | ViewOp::Stat
        | ViewOp::Readdir
        | ViewOp::Forward =>
        {
            delete_caps(admitted.caps());
            reply.set(wrong_kind());
        }
    }
}

/// Answer the first `INIT` `admitted` into `reply`: on success, move
/// `pending` into the view, set `viewd` and start the threads of
/// `endpoints`.
fn init_into(
    admitted: &Admitted<'_, ViewOp>,
    (viewd, pending): (&mut Option<&'static Viewd>, &mut Pending),
    endpoints: Endpoints,
    reply: &mut Reply,
)
{
    let decoded = vl::decode_init(admitted);
    match decoded.and_then(|init| init_view(&init, endpoints, pending))
    {
        Ok((started, answer)) =>
        {
            // The view keeps every cap of the request but the
            // handle, which the composition is done with.
            if let Ok(vl::InitRequest {
                machine: Some(machine),
                ..
            }) = decoded
            {
                let _ = syscall::cap_delete(machine);
            }
            *viewd = Some(started);
            reply.set_or_delete_caps(answer);
            start_namespace_threads(started, endpoints.namespace);
            launch::start(started);
            start_job_threads(started, endpoints.request);
            std::os::seraph::log!("serving the view: {} pages charged", own_pages());
        }
        Err(code) =>
        {
            delete_caps(admitted.caps());
            reply.set_status(code);
        }
    }
}

/// Answer the `NAMED_CAPS` `admitted` into `reply`, adding its caps to
/// `named` under their names, all or none: the table keeps them on success,
/// and every other path deletes them.
#[inline(never)]
fn named_into(
    admitted: &Admitted<'_, ViewOp>,
    named: &mut viewd_compose::named::Table,
    reply: &mut Reply,
)
{
    use viewd_compose::named::Refused;
    let added = vl::decode_named_caps(admitted).and_then(|window| {
        let pairs: Vec<(&[u8], u64)> = window.entries().collect();
        named.add(&pairs).map_err(|refused| match refused
        {
            Refused::Invalid => viewd_errors::INVALID_ARGUMENT,
            Refused::Limit => viewd_errors::LIMIT,
            Refused::Memory => viewd_errors::OUT_OF_MEMORY,
        })
    });
    if added.is_err()
    {
        delete_caps(admitted.caps());
    }
    reply.set_status(added.err().unwrap_or(viewd_errors::SUCCESS));
}

/// Answer the `SPACES` `admitted` into `reply`, adding its roots to
/// `spaces` under their spaces' names, all or none: the table keeps them on
/// success, and every other path deletes them. A root must be a node cap
/// (`volumes::is_node_root`).
#[inline(never)]
fn spaces_into(
    admitted: &Admitted<'_, ViewOp>,
    spaces: &mut viewd_compose::spaces::Table,
    reply: &mut Reply,
)
{
    use viewd_compose::spaces::Refused;
    let added = vl::decode_spaces(admitted).and_then(|window| {
        let pairs: Vec<(&[u8], u64)> = window.entries().collect();
        if !pairs.iter().all(|&(_, root)| volumes::is_node_root(root))
        {
            return Err(viewd_errors::INVALID_ARGUMENT);
        }
        spaces.add(&pairs).map_err(|refused| match refused
        {
            Refused::Invalid => viewd_errors::INVALID_ARGUMENT,
            Refused::Limit => viewd_errors::LIMIT,
            Refused::Memory => viewd_errors::OUT_OF_MEMORY,
        })
    });
    if added.is_err()
    {
        delete_caps(admitted.caps());
    }
    reply.set_status(added.err().unwrap_or(viewd_errors::SUCCESS));
}

/// Answer the `REFERRALS` `admitted` on `viewd`'s view into `reply`: kept
/// out of [`answer`], whose frame would otherwise hold its answer's message
/// beside the other arms'.
#[inline(never)]
fn referrals_into(admitted: &Admitted<'_, ViewOp>, viewd: &Viewd, reply: &mut Reply)
{
    match launch::referrals(viewd, admitted)
    {
        Ok(answer) => reply.set(answer),
        Err(code) => reply.set_status(code),
    }
}

/// Answer the `VOLUME_PLACER` or `ADD_VOLUME` `admitted` on `viewd`'s view
/// into `reply`, a placer minted on `request`: kept out of [`answer`], as
/// [`referrals_into`] is.
#[inline(never)]
fn volumes_into(admitted: &Admitted<'_, ViewOp>, viewd: &Viewd, request: u64, reply: &mut Reply)
{
    if admitted.op() == ViewOp::VolumePlacer
    {
        match volumes::volume_placer(request)
        {
            Ok(answer) => reply.set_or_delete_caps(answer),
            Err(code) => reply.set_status(code),
        }
    }
    else
    {
        let outcome = volumes::add_volume(viewd, admitted);
        reply.set_status(outcome.err().unwrap_or(viewd_errors::SUCCESS));
    }
}

/// Answer the `RESOLVE_COMMAND` or `RESOLVE_APP` `admitted` on `viewd`'s
/// view into `reply`: on the leader's resolver in the session view, on a
/// job badge in the view it names.
#[inline(never)]
fn resolve_into(
    admitted: &Admitted<'_, ViewOp>,
    viewd: &Viewd,
    ipc_buf: *mut u64,
    reply: &mut Reply,
)
{
    let op = admitted.op();
    let asker = if matches!(op, ViewOp::ResolveInJob | ViewOp::ResolveAppInJob)
    {
        launch::resolvable(viewd, admitted.identity())
            .map(|(commands, apps)| resolve::Asker::Job { commands, apps })
    }
    else
    {
        Ok(resolve::Asker::leader(viewd))
    };
    let answer = asker.and_then(|asker| {
        if matches!(op, ViewOp::ResolveApp | ViewOp::ResolveAppInJob)
        {
            vl::decode_resolve_app(admitted).and_then(|(identifier, by)| {
                resolve::resolve_app(viewd, &asker, identifier, by, ipc_buf)
            })
        }
        else
        {
            vl::decode_resolve(admitted)
                .and_then(|name| resolve::resolve(viewd, &asker, name, ipc_buf))
        }
    });
    match answer
    {
        Ok(answer) => reply.set_or_delete_caps(answer),
        Err(code) => reply.set_status(code),
    }
}

/// Compose the view `init` names, start its in-memory trees on the tmpfs
/// endpoint and its app trees on the apps endpoint, and mint the leader's root on the namespace endpoint: the view,
/// kept for viewd's lifetime, and the `INIT` reply; the error code
/// otherwise. The view keeps `init`'s owner root, the trees its charge
/// handles, and the named capabilities and the spaces of `pending`, which a
/// view it makes takes; the caller deletes its machine set's handle.
fn init_view(
    init: &vl::InitRequest<'_>,
    endpoints: Endpoints,
    pending: &mut Pending,
) -> Result<(&'static Viewd, IpcMessage), u64>
{
    let namespace = endpoints.namespace;
    let composed = sets::compose(init.sets(), init.machine)?;
    let view = composed.view;
    for notice in view.notices()
    {
        sets::log_notice(notice, &composed.paths);
    }
    let answer = vl::InitAnswer {
        apps: view.apps().len() as u64,
        commands: view.commands().len() as u64,
        refused: view
            .notices()
            .iter()
            .filter(|n| sets::is_refused_row(n))
            .count() as u64,
    };
    let owner_storage = if init.flags & vl::VIEW_OWNER_IN_MEMORY == 0
    {
        tmpfs::pages::OwnerStorage::OnDisk
    }
    else
    {
        tmpfs::pages::OwnerStorage::InMemory
    };
    let [scratch, jobs] = init.charges;
    let window = tmpfs::session_window_pages(jobs)?;

    let ends = fs_session::ends::start("viewd-reaper").map_err(|e| {
        std::os::seraph::log!(error: "the reaper thread was not started: {e}");
        viewd_errors::OUT_OF_MEMORY
    })?;
    let tmpfs = tmpfs::Tmpfs::start(
        endpoints.tmpfs,
        init.charges,
        owner_storage,
        (window, ends.clone()),
    )?;
    let owner = if owner_storage == tmpfs::pages::OwnerStorage::InMemory
    {
        // The owner storage's root: every right a node of it can carry, as
        // an owner root vfsd mints carries.
        Some(
            tmpfs
                .root(tmpfs::pages::OWNER, LEADER_RIGHTS)
                .ok_or(viewd_errors::OUT_OF_MEMORY)?,
        )
    }
    else
    {
        init.owner_root
    };
    let root = syscall::cap_derive_badge(
        namespace,
        syscall_abi::RIGHTS_EP_SEND_GRANT,
        namespace_protocol::pack(NodeId::ROOT, LEADER_RIGHTS),
    )
    .map_err(|_| viewd_errors::OUT_OF_MEMORY)?;
    std::os::seraph::log!(
        "view of {} sets: {} apps, {} commands, {} rows refused",
        composed.paths.len(),
        answer.apps,
        answer.commands,
        answer.refused
    );
    let places = view
        .apps()
        .iter()
        .map(|app| apps::Place {
            directory: composed.stores.get(app.set).map_or_else(Vec::new, |store| {
                viewd_compose::store_dir(store, &app.seal_hash)
            }),
            pin: app.pin,
            seal_hash: app.seal_hash,
            identifier: app.identifier.clone(),
        })
        .collect();
    let apps = apps::Apps::start(endpoints.apps, scratch, (window, ends.clone()), places)?;
    start_donation_end(tmpfs, apps);
    let rules = viewd_compose::rules::SessionRules {
        image: init.grants.as_ref().and_then(sets::read_grants),
        machine: init
            .grants
            .as_ref()
            .zip(init.machine)
            .and_then(|(grants, machine)| machine::read_grants(grants, machine)),
        roots: composed.roots,
    };
    let viewd = Viewd::new(
        view,
        composed.stores,
        (owner, tmpfs, apps),
        namespace,
        (rules, core::mem::take(&mut pending.named)),
        (
            core::mem::take(&mut pending.spaces),
            init.flags & vl::VIEW_SERVER != 0,
        ),
        ends,
    );
    Ok((Box::leak(Box::new(viewd)), answer.reply(root)))
}

/// Bytes of stack the donation-end thread touches at its spawn
/// (`std::os::seraph::thread::BuilderExt::spawn_backed`): more than its wait,
/// its wake calls and a log line go down, so it takes no stack page when it
/// first runs, which can be when memory is short.
const DONATION_END_STACK_TOUCH_BYTES: usize = 32 * 1024;

/// Have memmgr signal viewd the end of every donation it holds pages on, and
/// start the thread that then has the tmpfs thread and the apps thread end the
/// sessions whose client is gone. memmgr keeps one registration a process, so
/// both endpoints share it. Without it, logged, such sessions are ended by
/// the sweeps their endpoint's `FS_SESSION` requests make.
fn start_donation_end(tmpfs: &'static tmpfs::Tmpfs, apps: &'static apps::Apps)
{
    fs_session::donation::spawn_for_loops::<DONATION_END_STACK_TOUCH_BYTES>(
        "viewd-donation-end",
        &[tmpfs.sweep_loop(), apps.sweep_loop()],
    );
}

/// The pages memmgr charges viewd's own account (`QUERY_MEMORY_USAGE`
/// `data[0]`), the measure of a session's view service that its `INIT` log
/// carries; 0 when memmgr does not answer it.
fn own_pages() -> u64
{
    let request = IpcMessage::new(ipc::memmgr_labels::QUERY_MEMORY_USAGE);
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer.
    match unsafe {
        ipc::ipc_call(
            std::os::seraph::startup_info().memmgr_endpoint,
            &request,
            std::os::seraph::current_ipc_buf(),
        )
    }
    {
        Ok(reply) if reply.label == ipc::memmgr_errors::SUCCESS => reply.word(0),
        _ => 0,
    }
}

/// Make the jobs endpoint beneath `request`, viewd's copy of the request
/// endpoint ([`jobs_endpoint`]), and start its receivers on `viewd`'s view,
/// then mint every launch view's job badge on it. An endpoint that cannot be
/// made, or no thread started, is logged, and every `LAUNCH_VIEW` is then
/// refused `OUT_OF_MEMORY`; a thread that cannot be made is logged, and
/// the rest serve.
fn start_job_threads(viewd: &'static Viewd, request: u64)
{
    let Some(jobs) = jobs_endpoint(request)
    else
    {
        std::os::seraph::log!(error: "no jobs endpoint: no launch view is installed");
        return;
    };
    let started = (0..JOB_THREADS)
        .filter(|_| {
            std::thread::Builder::new()
                .spawn(move || serve_jobs(viewd, jobs))
                .inspect_err(|e| std::os::seraph::log!(error: "jobs thread not started: {e}"))
                .is_ok()
        })
        .count();
    if started == 0
    {
        std::os::seraph::log!(error: "no jobs thread started: no launch view is installed");
        return;
    }
    viewd.launches().serve_jobs_on(jobs);
}

/// The jobs endpoint, created beneath `anchor`, viewd's copy of the request
/// endpoint, in the derivation tree (`SYS_CAP_CREATE`'s anchor),
/// so sessiond's revoke of the request endpoint's original at the session's
/// end frees it and every job badge minted on it, wherever the badge went
/// (docs/session-supervision.md § Per-session endpoints). `None` when no
/// slab is had or the kernel refuses the create.
fn jobs_endpoint(anchor: u64) -> Option<u64>
{
    let bytes = std::os::seraph::endpoint_retype_bytes()?;
    std::os::seraph::object_slab_retype(bytes, |slab| {
        syscall::cap_create_endpoint_anchored(slab, anchor).ok()
    })
}

/// Serve the jobs endpoint `jobs` on `viewd`'s view for viewd's lifetime,
/// beside the other receivers. A receive that keeps failing exits viewd
/// (`ipc::recv_guard`), and sessiond ends the session.
fn serve_jobs(viewd: &'static Viewd, jobs: u64) -> !
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let mut guard = ipc::recv_guard::RecvGuard::new(recv_pool::log_recv_failure);
    // The other receivers (`JOB_THREADS`) receive on it too.
    let mut reply = Reply::pooled();
    loop
    {
        // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer.
        let msg = match unsafe { next_request(jobs, &mut reply, ipc_buf) }
        {
            Ok(msg) => msg,
            Err(e) =>
            {
                guard.on_failure(e);
                continue;
            }
        };
        guard.on_success();
        match gate(&vl::TABLE, &msg)
        {
            Ok(admitted) => answer_job(&admitted, viewd, ipc_buf, &mut reply),
            Err(refused) => reply.set(refused.reply()),
        }
    }
}

/// Start the namespace endpoint's receivers on `viewd`'s view; a thread that
/// cannot be made is logged, and the rest serve.
fn start_namespace_threads(viewd: &'static Viewd, namespace: u64)
{
    let started = (0..NAMESPACE_THREADS)
        .filter(|_| {
            std::thread::Builder::new()
                .spawn(move || tree::serve_namespace(viewd, namespace))
                .inspect_err(|e| std::os::seraph::log!(error: "namespace thread not started: {e}"))
                .is_ok()
        })
        .count();
    if started == 0
    {
        std::os::seraph::log!(error: "no namespace thread started: the view answers no walk");
    }
}
