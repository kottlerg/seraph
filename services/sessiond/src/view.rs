// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/src/view.rs

//! A session's view service (docs/session-supervision.md § A session's
//! services; services/viewd/README.md).
//!
//! sessiond creates it on the session's tree creator when the session holds
//! one (`crate::trust`), on the session creator otherwise, contained and
//! charged to the session's services node, from [`VIEWD_PATH`]; makes its four endpoints
//! and keeps their originals, so the session's end revokes every capability
//! made from them; gives it the RECV of the request endpoint, the namespace
//! endpoint, the tmpfs endpoint and the apps endpoint in the one named
//! bootstrap round it serves it; installs the session's vfsd root as its root and starts it; makes the
//! session-scratch node (`crate::scratch`); hands it a copy of each of the
//! floor's capabilities sessiond holds, `timed`'s endpoint, which every
//! install it makes carries, and of each test seed the profile's `seeds`
//! names, which a launch grants an entry its image grant grants it to,
//! and, for a profile whose `administration` names the machine, of the
//! crash-read capability (`NAMED_CAPS`); hands it a copy of the root of each space granted to the
//! profile, named by the space's name (`SPACES`, `crate::spaces`), which the
//! view places at `/spaces/<name>`; and initialises the view
//! (`INIT`) with the profile's sets and view flags, charge-only handles to
//! the session-scratch node and the jobs node, a copy of the owner root, and,
//! when the session's tree holds the machine's statement, a copy of the
//! statement's handle. The view's root node the reply carries is the
//! leader's root, which the leader's start installs
//! (`Sessiond::start_claimed`), and a launcher's SEND on the request endpoint
//! is the leader's `viewd.resolver`, which may start jobs
//! (`viewd_labels::LEADER_RESOLVER_BADGE`). Once the leader is
//! made, sessiond hands the view service a view installer over it
//! ([`adopt_leader`]), with which the view service installs the views of
//! the children the leader launches.
//!
//! The round is served by a thread of its own, the view round thread, on an
//! endpoint of its own ([`ViewRounds`]): the opening thread holds its
//! caller's pending reply, and a receive of its own would release that
//! caller (docs/ipc-design.md § The Call/Reply Model), so it only calls. Its
//! first call, a `NAMED_CAPS`, a `SPACES` or the `INIT`, waits for the view service to
//! have taken its round and to receive, and its calls together are bounded by
//! [`INIT_TIMEOUT_MS`]: the view service is a process of
//! the session, so no wait on it is unbounded, and the round thread answers
//! every round at once, so no service thread waits on another. procmgr posts
//! the view service's end to a death queue under the session's bootstrap
//! identity, which no session key is, so the drain tells it from a leader's
//! end ([`Sessiond::view_ended`]).

use std::sync::{Mutex, MutexGuard, PoisonError};

use ipc::badge::{Badge, Kind, Rights};
use ipc::gate::gate;
use ipc::serve::{Reply, next_request};
use ipc::{IpcMessage, bootstrap, bootstrap_errors, viewd_labels as vl};
use sessiond_config::launch::LeaderCreate;
use sessiond_config::profile::Preset;
use sessiond_table::{OwnerStorage, ViewCaps};
use syscall_abi::SyscallError;

use crate::Sessiond;
use crate::calls;
use crate::profiles::Record;
use crate::scratch;
use crate::trust::Opened;

/// The view service's install path.
const VIEWD_PATH: &str = "/system/services/viewd";

/// How long the opening thread waits for the replies to its `NAMED_CAPS`
/// requests and `INIT`, all from the view service's start, its round
/// included, in milliseconds (docs/limits.md).
const INIT_TIMEOUT_MS: u32 = 10_000;

// A profile's name is a label, which an INIT's grants carry whole.
const _: () = assert!(sessiond_owners::LABEL_MAX <= vl::PROFILE_NAME_MAX);

/// How long an app leader's create waits for the view service's answer to
/// its `RESOLVE_APP`, in milliseconds (docs/limits.md): the answer reads the
/// app's seal from its store. The walk to the leader's app tree
/// ([`app_tree`]) has the same bound.
const RESOLVE_TIMEOUT_MS: u32 = 10_000;

/// How long a leader's create waits for the view service's answer to its
/// `ADOPT_LEADER`, in milliseconds (docs/limits.md): the view service
/// answers within `viewd_labels::ADOPT_DEADLINE_MS`, its calls for an app
/// leader bounded by what remains of it, and the wait lies 10 s above that,
/// for the answer's own steps once its calls are done and its delivery on a
/// loaded machine.
const ADOPT_TIMEOUT_MS: u32 = vl::ADOPT_DEADLINE_MS + 10_000;

/// How long the view round thread waits before it receives again after a
/// receive that failed, in milliseconds.
const RECV_RETRY_MS: u64 = 10;

/// The view services' named rounds: the endpoint the view round thread
/// receives them on, and the rounds owed, each a view service's four
/// endpoint copies under the bootstrap identity of its session, which its
/// creator endpoint's badge carries. An opening thread enters its view
/// service's round before the start and takes it out after `INIT`, so the
/// table holds at most one round for each thread that opens a session.
pub struct ViewRounds
{
    endpoint: u64,
    owed: Mutex<Vec<Owed>>,
}

/// One view service's round, owed until it asks for it.
struct Owed
{
    identity: u64,
    request: u64,
    namespace: u64,
    tmpfs: u64,
    apps: u64,
}

impl ViewRounds
{
    /// Make the endpoint; `None`, logged, when it cannot be made.
    pub fn new() -> Option<Self>
    {
        let Some(endpoint) = std::os::seraph::create_endpoint()
        else
        {
            std::os::seraph::log!(error: "view round endpoint not made");
            return None;
        };
        Some(Self {
            endpoint,
            owed: Mutex::new(Vec::new()),
        })
    }

    /// The rounds owed, locked. Each section is one push or one removal, so
    /// a poisoned lock is taken as it is.
    fn owed(&self) -> MutexGuard<'_, Vec<Owed>>
    {
        self.owed.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Owe the round of the view service whose creator endpoint carries
    /// `identity`: copies, at receive, send and grant rights, of `view`'s
    /// request, namespace, tmpfs and apps endpoints. The view service's creator
    /// endpoint, a SEND on the round endpoint badged with `identity`; `None`,
    /// nothing left made, when a copy, the badge or the table's room cannot be
    /// made.
    fn owe(&self, identity: u64, view: &ViewCaps) -> Option<u64>
    {
        let badge = Badge::new(Kind::CLIENT, Rights::NONE, identity).map(Badge::raw)?;
        let send = syscall::cap_derive_badge(self.endpoint, syscall::RIGHTS_EP_SEND, badge).ok()?;
        // SEND|GRANT too: the view service mints its job badges on it.
        let request = syscall::cap_derive(view.request, syscall::RIGHTS_ALL).ok();
        let namespace = syscall::cap_derive(view.namespace, syscall::RIGHTS_ALL).ok();
        let tmpfs = syscall::cap_derive(view.tmpfs, syscall::RIGHTS_ALL).ok();
        let apps = syscall::cap_derive(view.apps, syscall::RIGHTS_ALL).ok();
        let mut owed = self.owed();
        if let (Some(request), Some(namespace), Some(tmpfs), Some(apps), Ok(())) =
            (request, namespace, tmpfs, apps, owed.try_reserve(1))
        {
            owed.push(Owed {
                identity,
                request,
                namespace,
                tmpfs,
                apps,
            });
            return Some(send);
        }
        drop(owed);
        for cap in [Some(send), request, namespace, tmpfs, apps]
            .into_iter()
            .flatten()
        {
            let _ = syscall::cap_delete(cap);
        }
        None
    }

    /// End the round of `identity` and its view service's creator endpoint
    /// `send`, which sessiond holds: the copies of a round not taken are
    /// deleted, and the revoke of `send` removes the copy derived from it
    /// that procmgr installed, so the view service holds no SEND on the round
    /// endpoint after.
    fn settle(&self, identity: u64, send: u64)
    {
        let left = {
            let mut owed = self.owed();
            owed.iter()
                .position(|o| o.identity == identity)
                .map(|at| owed.swap_remove(at))
        };
        if let Some(left) = left
        {
            for cap in [left.request, left.namespace, left.tmpfs, left.apps]
            {
                let _ = syscall::cap_delete(cap);
            }
        }
        let _ = syscall::cap_revoke_all(send);
        let _ = syscall::cap_delete(send);
    }

    /// The view round thread: serve the round endpoint, whose one receiver it
    /// is, so it sends each reply with its next receive (`Reply::new`).
    pub fn serve(&self) -> !
    {
        let ipc_buf = std::os::seraph::current_ipc_buf();
        let mut reply = Reply::new();
        loop
        {
            // SAFETY: ipc_buf is this thread's registered IPC buffer page.
            match unsafe { next_request(self.endpoint, &mut reply, ipc_buf) }
            {
                Ok(msg) => reply.set_or_delete_caps(self.answer(&msg)),
                Err(e) if e == SyscallError::Interrupted as i64 =>
                {}
                Err(e) =>
                {
                    std::os::seraph::log!(warn: "view round receive failed, err={e}");
                    let _ = syscall::thread_sleep(RECV_RETRY_MS);
                }
            }
        }
    }

    /// Answer one request on the round endpoint: the gate refuses what
    /// `bootstrap::TABLE` does not admit, with its caps deleted; an admitted
    /// request takes the one round owed under its badge's identity, whose
    /// four copies the reply moves, and `NO_CHILD` when none is owed.
    fn answer(&self, msg: &IpcMessage) -> IpcMessage
    {
        let request = match gate(&bootstrap::TABLE, msg)
        {
            Ok(request) => request,
            Err(refused) => return refused.reply(),
        };
        let taken = {
            let mut owed = self.owed();
            owed.iter()
                .position(|o| o.identity == request.identity())
                .map(|at| owed.swap_remove(at))
        };
        let Some(round) = taken
        else
        {
            return IpcMessage::new(bootstrap_errors::NO_CHILD);
        };
        let caps = [round.request, round.namespace, round.tmpfs, round.apps];
        let names = [
            vl::REQUEST_NAME.as_bytes(),
            vl::NAMESPACE_NAME.as_bytes(),
            vl::TMPFS_NAME.as_bytes(),
            vl::APPS_NAME.as_bytes(),
        ];
        let Some(packed) = bootstrap::pack_named(&names, &caps)
        else
        {
            for cap in caps
            {
                let _ = syscall::cap_delete(cap);
            }
            return IpcMessage::new(bootstrap_errors::INVALID);
        };
        let label = bootstrap::pack_reply_label(true, packed.caps().len(), packed.data().len());
        let mut builder = IpcMessage::builder(label).words(0, packed.data());
        for &cap in packed.caps()
        {
            builder = builder.cap(cap);
        }
        builder.build()
    }
}

/// End what sessiond holds of a session's view service, `view`: destroy
/// it, delete the leader's root and the resolver, revoke and delete its
/// four endpoints' originals, so every capability made from them dies,
/// wherever it went, and release the session-scratch node, whose charges the
/// view service's end gave back.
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
    for endpoint in [view.request, view.namespace, view.tmpfs, view.apps]
    {
        if endpoint != 0
        {
            let _ = syscall::cap_revoke_all(endpoint);
            let _ = syscall::cap_delete(endpoint);
        }
    }
    scratch::release(view.scratch);
}

/// Slots a view service's start takes beyond what the session keeps of it
/// (`Sessiond::start_view`): its create's ([`calls::CREATE_FILE_SLOTS`]),
/// its main thread's cap, a bind of its
/// observation ([`calls::OBSERVE_SLOTS`]), its round's SEND and the four
/// endpoint copies the round holds until the view service takes it, the copy
/// of the SEND its creator endpoint moves, the log source and a round's copy
/// of its handle that stating the log source moves
/// ([`calls::CONFIGURE_TREE_SLOTS`]), the root copy its start moves, the
/// two charge handles, the SEND it is initialised on, the session's read
/// capability, the crash-read capability, a `NAMED_CAPS` or `SPACES` request's copies, up to a
/// message's caps, and the owner root's and the statement handle's copies
/// `INIT` moves.
pub const START_SLOTS: u64 = calls::CREATE_FILE_SLOTS
    + 1
    + calls::OBSERVE_SLOTS
    + 6
    + calls::CONFIGURE_TREE_SLOTS
    + 6
    + syscall_abi::MSG_CAP_SLOTS_MAX as u64
    + 2;

impl Sessiond
{
    /// Start the view service of the session `key` names, of the profile
    /// `record`, charged to its services node `services`, its root a copy of
    /// the session's vfsd root `vfsd_root`, and initialise its view with
    /// the profile's sets and view flags, charge handles to a session-scratch
    /// node it makes under the jobs node `jobs` and to `jobs`, a copy of
    /// the owner root `owner_root` (0 for none), a copy of each of `spaces`,
    /// the roots of the session's spaces by name, and the machine set of
    /// `machine`, the statement open for the session's tree when it holds
    /// one; its log source the session's log endpoint, of the service kind,
    /// from the parent `log`, and the session's read capability, a SEND of
    /// logd's reader kind on that endpoint derived from `log`, named
    /// `logd.read` among the named capabilities, which the session's end
    /// revokes with the parent, and a copy of the crash-read capability
    /// `crash` (0 for none), named `crashd.read`; create it on `creator`, the session's tree creator or the
    /// session creator; observe its end. What sessiond holds of it, or the
    /// code `CREATE_FAILED` carries (0 for a step of sessiond's own, or a
    /// wait that ran out), nothing left made.
    pub(crate) fn start_view(
        &self,
        key: u64,
        record: &Record,
        (services, jobs): (u64, u64),
        roots: ((u64, u64, u64, u64), NamedCaps<'_>),
        (creator, machine): (u64, Option<&Opened<'_>>),
    ) -> Result<ViewCaps, u64>
    {
        let mut view = ViewCaps::default();
        let started = self.make_view(
            key,
            record,
            (services, jobs),
            roots,
            (creator, machine),
            &mut view,
        );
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
        (node, jobs): (u64, u64),
        ((vfsd_root, owner_root, log, crash), spaces): ((u64, u64, u64, u64), NamedCaps<'_>),
        (creator, machine): (u64, Option<&Opened<'_>>),
        view: &mut ViewCaps,
    ) -> Result<(), u64>
    {
        view.request =
            std::os::seraph::create_endpoint().ok_or_else(|| failed("its request endpoint"))?;
        view.namespace =
            std::os::seraph::create_endpoint().ok_or_else(|| failed("its namespace endpoint"))?;
        view.tmpfs =
            std::os::seraph::create_endpoint().ok_or_else(|| failed("its tmpfs endpoint"))?;
        view.apps =
            std::os::seraph::create_endpoint().ok_or_else(|| failed("its apps endpoint"))?;
        view.scratch = scratch::make(jobs, record.budget.jobs)?;
        // Shared text, whatever the profile asks of its leader's tree: the
        // view service is sessiond's, not the session's program.
        let options = LeaderCreate {
            private_image: false,
            relay: false,
            priority: calls::LEADER_PRIORITY,
        };
        let (handle, thread) = calls::create_process(creator, VIEWD_PATH, node, 0, options)?;
        view.handle = handle;
        // Observed before it runs, so no end of it goes unposted.
        let identity = sessiond_table::bootstrap_identity(key);
        let observed = self
            .deaths()
            .bind_with(|queue| calls::observe(handle, queue, identity));
        let _ = syscall::cap_delete(thread);
        observed.map_err(|_| failed("its observation"))?;
        // GRANT: a reader's subscription carries its signal. Derived from the
        // parent, so the revoke that ends the session's sources ends every
        // copy the view service hands on.
        let reader = syscall::cap_derive_badge(
            log,
            syscall::RIGHTS_EP_SEND_GRANT,
            ipc::log_labels::READER_BADGE,
        )
        .map_err(|_| failed("its session's read capability"))?;
        let Some(send) = self.view_rounds.owe(identity, view)
        else
        {
            let _ = syscall::cap_delete(reader);
            return Err(failed("its round"));
        };
        // procmgr takes a copy, which the call moves: `send` stays here, so
        // the revoke that settles the round ends the copy procmgr installed.
        let initialised = syscall::cap_derive(send, syscall::RIGHTS_EP_SEND)
            .map_err(|_| failed("its creator endpoint"))
            .and_then(|copy| {
                calls::configure_creator(handle, copy, process_abi::CREATOR_ROUNDS_NAMED)
            })
            .and_then(|()| crate::logd::service_source(log))
            .and_then(|log| calls::state_log_source(self.session_creator, handle, log))
            .and_then(|()| calls::configure_and_start(handle, vfsd_root))
            .and_then(|()| scratch::charges(view.scratch, jobs))
            .and_then(|charges| {
                let machine = machine.map(|opened| (opened, self.loaded.ceiling.as_ref()));
                let mut seeds: Vec<_> = self
                    .named
                    .floor()
                    .chain(self.named.test_seeds(record.seeds))
                    .collect();
                seeds.push((READ_NAME, reader));
                if crash != 0
                {
                    seeds.push((CRASH_READ_NAME, crash));
                }
                init(
                    view.request,
                    record,
                    (charges, &seeds, spaces),
                    owner_root,
                    machine,
                )
            });
        // `hand_named` handed a copy; the view service holds the one it keeps.
        let _ = syscall::cap_delete(reader);
        self.view_rounds.settle(identity, send);
        view.root = initialised?;
        // Grant, since the leader hands the view service its signal on it
        // (`REFERRALS` `REFERRAL_WATCH`); the gate refuses, and deletes,
        // a cap on every other request it sends.
        view.resolver = syscall::cap_derive_badge(
            view.request,
            syscall::RIGHTS_EP_SEND_GRANT,
            vl::LEADER_RESOLVER_BADGE,
        )
        .map_err(|_| failed("its resolver"))?;
        Ok(())
    }
}

/// Log that the step `what` of a view service's start failed, and return
/// the code such a failure carries: 0, a step of sessiond's own.
fn failed(what: &str) -> u64
{
    std::os::seraph::log!(warn: "a view service's start failed at {what}");
    0
}

/// What the view service answered an app leader's `RESOLVE_APP`: the reply,
/// which holds the app block (`viewd_labels::ResolveAnswer`), and the store
/// directories it carries, which the holder moves or deletes.
pub struct Resolved
{
    /// The reply, which `ResolveAnswer::from_reply` reads.
    pub reply: IpcMessage,
    /// The app's store directory.
    pub directory: u64,
    /// The interpreter's store directory, for an interpreted entry.
    pub interpreter: Option<u64>,
}

/// Resolve the entry `entry` of the app `identifier` on the view service's
/// resolver `resolver` (`RESOLVE_APP`), bounded by [`RESOLVE_TIMEOUT_MS`]:
/// what it answered, or the reply's label (0 when the call failed or ran
/// out). An answer that does not read, or that names another app or entry
/// than the one asked for (`ResolveAnswer::answers`), is refused with 0,
/// logged: the leader is the entry the profile names.
#[inline(never)]
pub fn resolve_app(resolver: u64, identifier: &str, entry: &str) -> Result<Resolved, u64>
{
    let Some(msg) = vl::resolve_app_message(identifier.as_bytes(), entry.as_bytes())
    else
    {
        return Err(failed("its leader's RESOLVE_APP request"));
    };
    // SAFETY: current_ipc_buf is the calling thread's registered IPC buffer
    // page (`calls::call`).
    let reply = unsafe {
        ipc::ipc_call_timeout(
            resolver,
            &msg,
            std::os::seraph::current_ipc_buf(),
            RESOLVE_TIMEOUT_MS,
        )
    };
    let reply = match reply
    {
        Ok(reply) => reply,
        Err(e) =>
        {
            std::os::seraph::log!(warn: "a view service's RESOLVE_APP not answered: {e:?}");
            return Err(0);
        }
    };
    // `from_reply` checks the caps against the flags.
    let answered = vl::ResolveAnswer::from_reply(&reply)
        .is_some_and(|answer| answer.answers(identifier.as_bytes(), entry.as_bytes()));
    match (answered, reply.caps())
    {
        (true, &[directory]) => Ok(Resolved {
            reply,
            directory,
            interpreter: None,
        }),
        (true, &[directory, interpreter]) => Ok(Resolved {
            reply,
            directory,
            interpreter: Some(interpreter),
        }),
        (_, caps) =>
        {
            for &cap in caps
            {
                let _ = syscall::cap_delete(cap);
            }
            if reply.label != ipc::viewd_errors::SUCCESS
            {
                return Err(reply.label);
            }
            std::os::seraph::log!(
                warn: "a view service's RESOLVE_APP of {identifier} {entry} did not answer it"
            );
            Err(0)
        }
    }
}

/// The codes the view service refuses an `ADOPT_LEADER` with
/// (services/viewd/docs/ipc-interface.md § Label 6: `ADOPT_LEADER`).
const ADOPT_REFUSALS: [u64; 7] = [
    ipc::viewd_errors::INVALID_ARGUMENT,
    ipc::viewd_errors::NOT_INIT,
    ipc::viewd_errors::ALREADY_ADOPTED,
    ipc::viewd_errors::NOT_ADMITTED,
    ipc::viewd_errors::MANIFEST_REFUSED,
    ipc::viewd_errors::LIMIT,
    ipc::viewd_errors::IO_ERROR,
];

/// Slots [`adopt_leader`] takes: the launcher handle it narrows, the
/// installer and the handle's copy its mint moves, and the SEND it calls on.
pub const ADOPT_SLOTS: u64 = 4;

/// Hand the view service on the request endpoint `request` a view installer
/// over the leader `handle` names, minted on the session creator `creator`
/// (`ADOPT_LEADER`), bounded by [`ADOPT_TIMEOUT_MS`]: the authority its
/// `LAUNCH_VIEW` installs the views of the leader's children with. With it
/// go the session's instance `instance`, its profile's name, which keys
/// the containers, and a launcher handle over the leader carrying
/// `LAUNCHER_RIGHT_QUERY` alone, with which the view service finds the
/// leader's app as procmgr recorded it. The view
/// service's code when it refused, procmgr's when the mint or the narrowing
/// was refused, or 0 for a step of sessiond's own, a call that failed or
/// ran out, or a reply that is not `ADOPT_LEADER`'s.
#[inline(never)]
pub fn adopt_leader(creator: u64, request: u64, handle: u64, instance: &str) -> Result<(), u64>
{
    let query = crate::calls::query_handle(handle)?;
    let unmade = |code: u64, caps: &[u64]| {
        for &cap in caps.iter().chain([query].iter())
        {
            let _ = syscall::cap_delete(cap);
        }
        code
    };
    let installer =
        crate::calls::mint_view_installer(creator, handle).map_err(|code| unmade(code, &[]))?;
    // GRANT: the request carries the installer.
    let Ok(send) =
        syscall::cap_derive_badge(request, syscall::RIGHTS_EP_SEND_GRANT, vl::SESSIOND_BADGE)
    else
    {
        return Err(unmade(failed("its ADOPT_LEADER send"), &[installer]));
    };
    // A profile's name is of the entry-name form (`sessiond_config`), so
    // the request is built.
    let Some(msg) = vl::adopt_leader_message(instance.as_bytes(), installer, query)
    else
    {
        let _ = syscall::cap_delete(send);
        return Err(unmade(failed("its ADOPT_LEADER instance"), &[installer]));
    };
    // SAFETY: current_ipc_buf is the calling thread's registered IPC buffer
    // page (`calls::call`).
    let reply = unsafe {
        ipc::ipc_call_timeout(
            send,
            &msg,
            std::os::seraph::current_ipc_buf(),
            ADOPT_TIMEOUT_MS,
        )
    };
    let _ = syscall::cap_delete(send);
    // The caps are gone whatever the outcome: one the call moved has a
    // stale handle, whose delete fails, and one a failed call left here is
    // freed (docs/ipc-design.md § Message Format).
    let _ = unmade(0, &[installer]);
    let reply = match reply
    {
        Ok(reply) => reply,
        Err(e) =>
        {
            std::os::seraph::log!(warn: "a view service's ADOPT_LEADER not answered: {e:?}");
            return Err(0);
        }
    };
    // A capability the reply carries is deleted.
    match ipc::reply::take::<0, 0>(&reply, &ADOPT_REFUSALS)
    {
        Ok(_) => Ok(()),
        Err(ipc::reply::Fault::Refused(code)) => Err(code),
        Err(ipc::reply::Fault::Malformed) => Err(failed("its ADOPT_LEADER reply")),
    }
}

/// The app tree the view at `root` serves as `/apps/<identifier>`, walked
/// to on the view's root (`NS_LOOKUP`) within [`RESOLVE_TIMEOUT_MS`]: the
/// node the view service mints on its apps endpoint, each block of whose
/// files it checks against the app's seal before it hands it over
/// (services/viewd/docs/apps.md § Block checks). The node, or 0, the code of
/// a step of sessiond's own, when the walk failed or ran out.
#[inline(never)]
pub fn app_tree(root: u64, identifier: &str) -> Result<u64, u64>
{
    let bound = std::time::Duration::from_millis(u64::from(RESOLVE_TIMEOUT_MS));
    let now = std::time::Instant::now();
    let path = format!("apps/{identifier}");
    // 0xFFFF asks every right the walk's hops allow: the view narrows
    // `/apps` and its entries to reading.
    std::os::seraph::with_call_deadline(now.checked_add(bound).unwrap_or(now), || {
        std::os::seraph::namespace_lookup_dir(root, &path, 0xFFFF)
    })
    .map_err(|e| {
        std::os::seraph::log!(warn: "a view service's /apps/{identifier} not walked: {e}");
        0
    })
}

/// The statement open for a session's tree, whose handle an `INIT` carries
/// for the machine set, and the digest of image policy's grants
/// ceiling when the statement's grants reach the session
/// (`profiles::Loaded::ceiling`).
type Machine<'a, 'b> = Option<(&'a Opened<'b>, Option<&'a [u8; 64]>)>;

/// Send the view service, on a SEND of sessiond's kind on its request
/// endpoint `request`, a copy of each of `seeds`, the floor's entries
/// sessiond holds and the test seeds `record` names, in `NAMED_CAPS`
/// requests, and a copy of each of `spaces`, the roots of the session's
/// spaces by name, in `SPACES` requests ([`hand_named`]), then `INIT`: the sets
/// and view flags of `record`, the charge-only handles `charges`, which the
/// request moves, a copy of `owner_root` (0 for
/// none), and of `machine`, a copy of the statement's handle
/// (`viewd_labels::VIEW_MACHINE_SET`), and with a ceiling the digest it is
/// taken at (`viewd_labels::VIEW_MACHINE_GRANTS`). A profile whose sessions keep no owner
/// storage has the view keep it in memory
/// (`viewd_labels::VIEW_OWNER_IN_MEMORY`). The leader's root the reply
/// carries, or the reply's label (0 when the
/// call failed or ran out, or the reply was not `INIT`'s).
fn init(
    request: u64,
    record: &Record,
    (charges, seeds, spaces): ([u64; 2], NamedCaps<'_>, NamedCaps<'_>),
    owner_root: u64,
    machine: Machine<'_, '_>,
) -> Result<u64, u64>
{
    // GRANT: the request carries the charge handles and the owner root.
    let Ok(send) =
        syscall::cap_derive_badge(request, syscall::RIGHTS_EP_SEND_GRANT, vl::SESSIOND_BADGE)
    else
    {
        for handle in charges
        {
            let _ = syscall::cap_delete(handle);
        }
        return Err(failed("its INIT send"));
    };
    // The calls together wait at most INIT_TIMEOUT_MS from here, the first
    // of them for the view service's round.
    let now = std::time::Instant::now();
    let bound = std::time::Duration::from_millis(u64::from(INIT_TIMEOUT_MS));
    let until = now.checked_add(bound).unwrap_or(now);
    let handed = hand_named(send, seeds, until, NAMED_CAPS)
        .and_then(|()| hand_named(send, spaces, until, SPACES));
    let initialised = match handed
    {
        Ok(()) => init_on(send, record, charges, owner_root, (machine, until)),
        Err(code) =>
        {
            for handle in charges
            {
                let _ = syscall::cap_delete(handle);
            }
            Err(code)
        }
    };
    let _ = syscall::cap_delete(send);
    initialised
}

/// The milliseconds left to `until`, at least 1, as a call's timeout, which
/// 0 would leave unbounded.
fn left_ms(until: std::time::Instant) -> u32
{
    let left = until.saturating_duration_since(std::time::Instant::now());
    u32::try_from(left.as_millis()).unwrap_or(u32::MAX).max(1)
}

/// Caps each under a name, as [`hand_named`] hands them.
type NamedCaps<'a> = &'a [(&'a str, u64)];

/// A request of the named-round form [`hand_named`] sends: its message's
/// builder and its label's name, for the log.
type Named = (fn(&[&[u8]], &[u64]) -> Option<IpcMessage>, &'static str);

/// `NAMED_CAPS`: the floor's entries sessiond holds, each under its
/// `process_abi::FLOOR_NAMES` name, the test seeds, each under its
/// `sessiond_labels::TEST_SEEDS` name, the session's read capability,
/// under [`READ_NAME`], and the crash-read capability, under
/// [`CRASH_READ_NAME`], when the session holds one.
const NAMED_CAPS: Named = (vl::named_caps_message, "NAMED_CAPS");

/// The name the session's read capability is handed under among the named
/// capabilities, which a profile's image grants grant its apps by
/// (services/logd/docs/ipc-interface.md § Session readers).
const READ_NAME: &str = "logd.read";

/// The name the crash-read capability, a read-only root on the crash
/// service's directory, is handed under among the named capabilities, which
/// a profile's image grants grant its apps by
/// (docs/session-supervision.md § Profiles).
const CRASH_READ_NAME: &str = "crashd.read";

/// `SPACES`: the roots of the session's spaces, each under its space's name.
const SPACES: Named = (vl::spaces_message, "SPACES");

/// Hand the view service, on sessiond's SEND `send`, a copy of each of
/// `caps`, each under its name, in requests of the form `request` of up
/// to `MSG_CAP_SLOTS_MAX`, each call bounded by what remains to `until`. A
/// request moves its copies, and the view service deletes those it refuses;
/// a copy not sent is deleted here.
///
/// # Errors
///
/// 0, the code of a step of sessiond's own, when a copy or a request cannot
/// be made or a call failed or ran out; the view service's code when it
/// refuses a request.
fn hand_named(
    send: u64,
    caps: &[(&str, u64)],
    until: std::time::Instant,
    (message, label): Named,
) -> Result<(), u64>
{
    for window in caps.chunks(syscall_abi::MSG_CAP_SLOTS_MAX)
    {
        let mut names: Vec<&[u8]> = Vec::with_capacity(window.len());
        let mut copies: Vec<u64> = Vec::with_capacity(window.len());
        let delete = |copies: &[u64]| {
            for &copy in copies
            {
                let _ = syscall::cap_delete(copy);
            }
        };
        for &(name, cap) in window
        {
            let Ok(copy) = syscall::cap_derive(cap, syscall::RIGHTS_ALL)
            else
            {
                delete(&copies);
                return Err(failed("a named capability's copy"));
            };
            names.push(name.as_bytes());
            copies.push(copy);
        }
        let Some(msg) = message(&names, &copies)
        else
        {
            delete(&copies);
            return Err(failed(label));
        };
        // SAFETY: current_ipc_buf is the calling thread's registered IPC
        // buffer page (`calls::call`).
        let reply = unsafe {
            ipc::ipc_call_timeout(
                send,
                &msg,
                std::os::seraph::current_ipc_buf(),
                left_ms(until),
            )
        };
        // As for INIT's copies: a delivered request moved them, and their
        // handles name nothing here, so only copies a failed call left are
        // deleted.
        delete(&copies);
        let reply = match reply
        {
            Ok(reply) => reply,
            Err(e) =>
            {
                std::os::seraph::log!(warn: "a view service's {label} not answered: {e:?}");
                return Err(0);
            }
        };
        for &cap in reply.caps()
        {
            let _ = syscall::cap_delete(cap);
        }
        if reply.label != ipc::viewd_errors::SUCCESS
        {
            std::os::seraph::log!(
                warn: "a view service refused {label}, code {:#x}",
                reply.label
            );
            return Err(reply.label);
        }
    }
    Ok(())
}

/// The flags of an `INIT` that `record` alone decides.
fn record_flags(record: &Record) -> u64
{
    let mut flags = if record.owner_storage == OwnerStorage::Unused
    {
        vl::VIEW_OWNER_IN_MEMORY
    }
    else
    {
        0
    };
    // The view reads the profile's image grants and takes them only at the
    // digest sessiond accepted under the directory's signed index.
    if record.grants.is_some()
    {
        flags |= vl::VIEW_GRANTS;
    }
    // A server session's view holds no more than its leader's entry is
    // composed to, before the leader runs.
    if record.preset == Preset::Server
    {
        flags |= vl::VIEW_SERVER;
    }
    flags
}

/// [`init`]'s `INIT` on sessiond's SEND `send`, its call bounded by what
/// remains to `until`.
#[inline(never)]
fn init_on(
    send: u64,
    record: &Record,
    charges: [u64; 2],
    owner_root: u64,
    (machine, until): (Machine<'_, '_>, std::time::Instant),
) -> Result<u64, u64>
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
        root =>
        {
            let Ok(copy) = syscall::cap_derive(root, syscall::RIGHTS_ALL)
            else
            {
                for handle in charges
                {
                    let _ = syscall::cap_delete(handle);
                }
                return Err(failed("its owner root"));
            };
            Some(copy)
        }
    };
    // A handle that cannot be copied leaves the view on the image's sets
    // and grants.
    let (machine, ceiling) = machine
        .and_then(|(opened, ceiling)| opened.handle_copy().map(|handle| (handle, ceiling)))
        .map_or((None, None), |(machine, ceiling)| (Some(machine), ceiling));
    let delete_given = || {
        for cap in charges.into_iter().chain(owner).chain(machine)
        {
            let _ = syscall::cap_delete(cap);
        }
    };
    let mut flags = record_flags(record);
    if machine.is_some()
    {
        flags |= vl::VIEW_MACHINE_SET;
    }
    // The view reads the statement's grants of the profile under the
    // ceiling, and takes them only at the digest sessiond accepted.
    if ceiling.is_some()
    {
        flags |= vl::VIEW_MACHINE_GRANTS;
    }
    let grants = (record.grants.is_some() || ceiling.is_some()).then_some(vl::Grants {
        profile: record.name.as_bytes(),
        image: record.grants.as_ref(),
        ceiling,
    });
    let Some(request) = vl::InitRequest::new(
        flags,
        sets.get(..count).unwrap_or_default(),
        charges,
        owner,
        machine,
        grants,
    )
    else
    {
        delete_given();
        return Err(failed("its INIT request"));
    };
    let msg = vl::init_message(&request);
    // SAFETY: current_ipc_buf is the calling thread's registered IPC buffer
    // page (`calls::call`).
    let reply = unsafe {
        ipc::ipc_call_timeout(
            send,
            &msg,
            std::os::seraph::current_ipc_buf(),
            left_ms(until),
        )
    };
    // A delivered request moved the copies, whose handles name nothing here
    // from then on, even once their slots hold another thread's capabilities:
    // a handle carries its slot's generation. So this deletes only what a
    // call that failed or ran out undelivered left.
    delete_given();
    let reply = match reply
    {
        Ok(reply) => reply,
        Err(e) =>
        {
            std::os::seraph::log!(warn: "a view service's INIT not answered: {e:?}");
            return Err(0);
        }
    };
    // The view service logs what it composed.
    if let Some((_, root)) = vl::InitAnswer::from_reply(&reply)
    {
        return Ok(root);
    }
    for &cap in reply.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
    Err(reply.label)
}
