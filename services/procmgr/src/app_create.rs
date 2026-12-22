// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/src/app_create.rs

//! `CREATE_FROM_APP`, `QUERY_IDENTITY` and `QUERY_ROOT`
//! (services/procmgr/docs/ipc-interface.md § Label 39: `CREATE_FROM_APP`,
//! § Label 40: `QUERY_IDENTITY`, § Label 59: `QUERY_ROOT`).
//!
//! A create from an app names the app by the pin of the root its seal chains
//! to, its identifier and its seal hash, as the session's set gives them, and
//! passes the app's directory. procmgr finds the seal's root in its seal cache
//! under (seal hash, pin, the usage the child's anchors give the pin's root)
//! when it names the identifier, or reads the directory's `seal` once on the
//! child's account and verifies it in the app role under that identifier and
//! pin, against the boot store and the child's set
//! (`objsig::app::verify_seal`); finds
//! the entry, and for an interpreted entry the interpreter's seal in the
//! interpreter's directory, verified under the triple the entry names, whose
//! entry must be marked `interpreter`; finds the executable by its line in the
//! seal among the bodies it retains (`crate::retained`), or reads it once and
//! checks it against the line; and loads it as `CREATE_FROM_FILE` loads a
//! verified body. The child's identity is recorded on its entry, which
//! `QUERY_IDENTITY` answers, with the scope the process's tree gives the
//! record's root, read from the boot store and the tree's set as it answers;
//! `QUERY_ROOT` answers that scope of any root for the sender's own tree.
//!
//! Every server the create calls is one its sender chose, as for
//! `READ_APP_FILE` (`crate::app_read`): each call is bounded by what remains
//! of the request's deadline, and the create is counted as the sender's one
//! request in flight that waits on a server it chose (`crate::client_wait`).

use crate::app_read::{AppRead, FileLine};
use crate::client_wait::ClientWait;
use crate::process::CapGuard;
use crate::trust::SetHold;
use crate::{CreateRequest, Object, ProcmgrCtx, image, process, release_caps, retained};
use ipc::serve::Reply;
use ipc::{IpcMessage, procmgr_errors, procmgr_labels};
use objsig::app::{Digest, Seal, ident};
use objsig::enrol::Pin;
use objsig::{AnchorSet, Scoped};
use process_table::app_create::{
    AppIdentity, AppRecord, RecordedRoot, hidden_admitted, root_scope, split_app_caps,
};
use process_table::app_read::{
    APP_REQUEST_DEADLINE_MS, Deadline, is_line_file, line_is_readable, reads_apps,
};
use process_table::image_share::{ImageKey, Sharing};
use std::sync::Arc;

// The child's `ProcessInfo` names its executable by every identifier and
// seal path the seal format allows (`LoadedApp::exec_name`).
const _: () = assert!(process_abi::EXEC_IDENTIFIER_MAX == ident::IDENTIFIER_MAX);
const _: () = assert!(process_abi::EXEC_PATH_MAX == ident::PATH_MAX);

/// The app a checked `CREATE_FROM_APP` request creates from.
pub enum AppSource<'a>
{
    /// The entry `entry` of the app (`pin`, `seal_hash`, `identifier`)
    /// names.
    Entry
    {
        pin: Pin,
        seal_hash: Digest,
        identifier: &'a [u8],
        entry: &'a [u8],
        /// Whether the request may start a hidden entry: it came on a
        /// session creator carrying the hidden-entry right, or from a creator
        /// whose recorded identity is the app's ([`hidden_admitted`]).
        may_start_hidden: bool,
    },
    /// The program at `path` of the creator's own app, the child's identity
    /// `identity` ([`AppIdentity::own_program_of`]), whose app record names
    /// the seal.
    OwnProgram
    {
        path: &'a [u8],
        identity: AppIdentity,
    },
}

/// What [`load`] reads an app's executable from: the request's app, its
/// directory and the interpreter's, the request's deadline, and the anchor
/// set the child is recorded with, held for the load. The guards delete the
/// directories' caps when the object drops.
pub struct AppObject<'a>
{
    pub source: AppSource<'a>,
    pub directory: CapGuard,
    /// The interpreter's app directory; `0` for a request that flags none.
    pub interpreter: CapGuard,
    pub deadline: Deadline,
    /// The child's set (`process_table::ProcessTable::trust_set_for`), whose
    /// roots the seals verify against beside the store; `None` for none.
    pub set: Option<SetHold<'a>>,
}

/// An app's executable, checked against its line.
pub enum AppBody
{
    /// Read by this create, on the child's account.
    Read(image::ImageBuffer),
    /// Read and checked by an earlier create of the same line, and retained
    /// (`crate::retained`).
    Retained(Arc<image::RetainedBody>),
}

impl AppBody
{
    /// The executable's bytes.
    pub fn bytes(&self) -> &[u8]
    {
        match self
        {
            Self::Read(buffer) => buffer.bytes(),
            Self::Retained(body) => body.bytes(),
        }
    }
}

/// An app's executable, with what the create keeps of it.
pub struct LoadedApp
{
    /// The executable, checked against its line.
    pub body: AppBody,
    /// The executable's SHA-512 and length, which name its image.
    pub key: ImageKey,
    /// The identity the child's entry records.
    pub identity: AppIdentity,
    /// The executable's path in its app, which a refused release check
    /// names, and the child's `ProcessInfo` with it ([`Self::exec_name`]).
    pub exec: Vec<u8>,
}

impl LoadedApp
{
    /// The executable's name the child's `ProcessInfo` carries: the
    /// identifier of the app whose seal lists it, the interpreter's for an
    /// interpreted entry and the app's own otherwise, a program of the
    /// creator's own app among them, and its seal path there.
    pub fn exec_name(&self) -> process::ExecName<'_>
    {
        let app = self
            .identity
            .interpreter
            .as_ref()
            .unwrap_or(&self.identity.app);
        process::ExecName {
            identifier: app.identifier(),
            path: &self.exec,
        }
    }
}

/// Handle `CREATE_FROM_APP` (wire layout:
/// [`procmgr_labels::CREATE_FROM_APP`]), once procmgr's request gate admitted
/// it, `req` carrying the badge it is served under
/// (`process_table::request_badge`), `sender` the badge as received, or the
/// session creator's a tree creator stands for, and `given` that tree
/// creator's set (`crate::trust::tree_create`).
/// procmgr owns every transferred cap: the directories are deleted once
/// the executable is found, and the rest as for `CREATE_FROM_FILE`
/// (`crate::handle_create`); every cap of a refused request is deleted here,
/// but those of a `BUSY` refusal, which carries them back
/// ([`ClientWait::admit`]).
///
/// Kept out of line, so its symbol stays in the binary: the core-death
/// shutdown case breaks on it by name, the create an app's launch takes
/// (`xtask/src/commands/test/shutdown/core_death.rs`).
#[inline(never)]
pub fn handle_create_from_app(
    req: &IpcMessage,
    sender: u64,
    given: Option<u64>,
    ipc_buf: *mut u64,
    ctx: &ProcmgrCtx,
    reply: &mut Reply,
)
{
    let label = req.label;
    let all_caps = req.caps();
    let split = if process_table::app_create::label_refused(label)
    {
        None
    }
    else
    {
        split_app_caps(all_caps, label)
    };
    let Some((interpreter, caps)) = split
    else
    {
        release_caps(all_caps);
        reply.set_status(procmgr_errors::INVALID_ARGUMENT);
        return;
    };
    let checked = match check(req, sender, given, caps.argv_env, ctx)
    {
        Ok(checked) => checked,
        Err(code) =>
        {
            release_caps(all_caps);
            reply.set_status(code);
            return;
        }
    };
    // Admitted under the bound on the requests waiting on servers their
    // senders chose before anything is read from one, or refused `BUSY`
    // with every cap it delivered, before procmgr releases any of them.
    let Some(wait) = ClientWait::admit(req, ctx, ipc_buf, reply)
    else
    {
        return;
    };
    // The child's set, held for the load; a set that ended since the check
    // refuses the create as its reservation would.
    let Ok(set) = checked
        .set
        .map(|id| SetHold::take(ctx, id, ipc_buf))
        .transpose()
    else
    {
        drop(wait);
        release_caps(all_caps);
        reply.set_status(procmgr_errors::INVALID_ARGUMENT);
        return;
    };
    release_caps(caps.extra);
    let mut sched = checked.sched;
    sched.budget.charge = caps.charge;
    sched.on = crate::create_on(sender);
    sched.sign_roles = process_table::sign_policy::create_roles(sched.sign_roles, sched.on);
    sched.trust_set = given;
    let request = CreateRequest {
        label,
        object: Object::App(AppObject {
            source: checked.source,
            directory: CapGuard::new(caps.source),
            interpreter: CapGuard::new(interpreter),
            deadline: Deadline::after(crate::now_ns(), APP_REQUEST_DEADLINE_MS),
            set,
        }),
        creator_ep: caps.creator,
        argv_env: checked.argv_env,
        argv_env_cap: caps.argv_env,
        snapshot: 0,
        relay: caps.relay,
    };
    let result = crate::create_child(ctx, request, &mut sched, ipc_buf);
    // The servers the sender chose are done with: the reply waits on none.
    drop(wait);
    crate::answer_create(label, result, &caps, sched, ipc_buf, ctx, reply);
}

/// A `CREATE_FROM_APP` request that passed [`check`].
struct CheckedApp<'a>
{
    /// The child's placement, with its creator's signature policy.
    sched: process::ChildSched,
    /// The checked argv/env request; `None` without `CREATE_ARGV_ENV`.
    argv_env: Option<process::ArgvEnvRequest>,
    source: AppSource<'a>,
    /// The set the child is recorded with
    /// (`process_table::ProcessTable::trust_set_for`).
    set: Option<u64>,
}

/// The checks a `CREATE_FROM_APP` request passes before procmgr acquires
/// anything for the child: its app block ([`procmgr_labels::AppTarget`]),
/// whose names must be in the seal format's forms; its creator, scheduling
/// fields and memory max as a create's (`crate::resolve_create_sched`), the
/// label's refused flags among its reserved bits; a creator policy that
/// holds the app role; for a program of the creator's own app, a recorded
/// identity of the creator's and no interpreter; and the argv/env header
/// against the cap that holds it. The creator's recorded identity is read
/// under the table lock once; `sender` is the request's badge as received,
/// whose kind and rights decide with that identity whether a hidden entry may
/// start ([`hidden_admitted`]); the child's set is the one `given` names, a
/// tree creator's, or else the creator's own.
///
/// # Errors
///
/// `INVALID_ARGUMENT` for a request that does not decode or a check above
/// other than the next two; `UNAUTHORIZED` for a creator whose policy lacks
/// the app role, or a program path from a creator with no recorded identity;
/// `OUT_OF_MEMORY` when the heap cannot hold the child's identity.
fn check<'a>(
    req: &'a IpcMessage,
    sender: u64,
    given: Option<u64>,
    argv_env_cap: u64,
    ctx: &ProcmgrCtx,
) -> Result<CheckedApp<'a>, u64>
{
    let target = procmgr_labels::AppTarget::decode(req).ok_or(procmgr_errors::INVALID_ARGUMENT)?;
    let (sched, source, set) = {
        let tables = ctx.tables.lock();
        let table = &tables.table;
        let sched = crate::resolve_create_sched(
            req,
            table,
            procmgr_labels::CREATE_APP_RESERVED_MASK | procmgr_labels::CREATE_APP_REFUSED,
            0,
        )
        .ok_or(procmgr_errors::INVALID_ARGUMENT)?;
        if !reads_apps(sched.sign_roles)
        {
            return Err(procmgr_errors::UNAUTHORIZED);
        }
        let creator = table.app_of(req.badge);
        let source = match target
        {
            procmgr_labels::AppTarget::Entry {
                pin,
                seal_hash,
                identifier,
                entry,
            } =>
            {
                if !ident::is_identifier(identifier) || !ident::is_entry_name(entry)
                {
                    return Err(procmgr_errors::INVALID_ARGUMENT);
                }
                AppSource::Entry {
                    pin,
                    seal_hash,
                    identifier,
                    entry,
                    may_start_hidden: hidden_admitted(sender, creator, &pin, identifier),
                }
            }
            procmgr_labels::AppTarget::OwnProgram { path } =>
            {
                if !ident::is_path(path) || req.label & procmgr_labels::CREATE_APP_INTERPRETER != 0
                {
                    return Err(procmgr_errors::INVALID_ARGUMENT);
                }
                let creator = creator.ok_or(procmgr_errors::UNAUTHORIZED)?;
                let identity =
                    AppIdentity::own_program_of(creator).ok_or(procmgr_errors::OUT_OF_MEMORY)?;
                AppSource::OwnProgram { path, identity }
            }
        };
        let set = table.trust_set_for(req.badge, given);
        drop(tables);
        (sched, source, set)
    };
    let argv_env = if req.label & procmgr_labels::CREATE_ARGV_ENV == 0
    {
        None
    }
    else
    {
        let checked = process::check_argv_env(req, 0, argv_env_cap);
        Some(checked.map_err(|refusal| {
            std::os::seraph::log!(warn: "app create argv/env refused: {refusal:?}");
            procmgr_errors::INVALID_ARGUMENT
        })?)
    };
    Ok(CheckedApp {
        sched,
        argv_env,
        source,
        set,
    })
}

/// Find the executable of the app `object` names, retained or read once into
/// a buffer on the child's `account`, for a create of `sharing`, and delete
/// the object's directory caps: the entry's, or for an interpreted entry its
/// interpreter's ([`interpreted`]), or the creator's own program; each
/// checked against its line in the verified seal ([`executable`]).
///
/// # Errors
///
/// For the app's seal, `SEAL_MISMATCH` and `SIGNATURE_REFUSED` as
/// [`AppRead::named_seal`] gives them; `NOT_IN_SEAL` for an entry the seal
/// does not hold, or an executable that is no program line of it;
/// `UNAUTHORIZED` for a hidden entry from a creator of another identity, not
/// sent on a session creator carrying the hidden-entry right;
/// `INTERPRETER_REFUSED` when the request's interpreter flag disagrees with
/// the entry, and as [`interpreted`] gives it; `INVALID_ARGUMENT` and
/// `FILE_MISMATCH` as [`executable`] gives them; the reads' codes;
/// `OUT_OF_MEMORY` when the heap cannot hold the identity.
pub fn load(
    ctx: &ProcmgrCtx,
    object: AppObject<'_>,
    account: image::Account,
    sharing: Sharing,
    ipc_buf: *mut u64,
) -> Result<LoadedApp, u64>
{
    let scope = object.set.as_ref().map(SetHold::set).transpose()?;
    let read = AppRead {
        ctx,
        directory: object.directory.cap(),
        account,
        ipc_buf,
        deadline: object.deadline,
        scope,
    };
    let (pin, seal_hash, identifier, entry, may_start_hidden) = match object.source
    {
        AppSource::OwnProgram { path, identity } =>
        {
            let app = &identity.app;
            let root = read.named_seal(&app.pin(), &app.seal_hash(), app.identifier())?;
            let line = line_of(&read, &root, path)?;
            let recorded = recorded_root(&read, &app.pin());
            return executable(&read, path, &line, sharing, identity.with_root(recorded));
        }
        AppSource::Entry {
            pin,
            seal_hash,
            identifier,
            entry,
            may_start_hidden,
        } => (pin, seal_hash, identifier, entry, may_start_hidden),
    };
    let root = read.named_seal(&pin, &seal_hash, identifier)?;
    // The root verified, here or when it was cached.
    let seal = Seal::parse(&root).map_err(|_| procmgr_errors::SIGNATURE_REFUSED)?;
    let found = seal.entry(entry).ok_or(procmgr_errors::NOT_IN_SEAL)?;
    if found.hidden && !may_start_hidden
    {
        return Err(procmgr_errors::UNAUTHORIZED);
    }
    if found.interpreted.is_some() != (object.interpreter.cap() != 0)
    {
        return Err(procmgr_errors::INTERPRETER_REFUSED);
    }
    let app =
        AppRecord::new(&pin, &seal_hash, identifier, entry).ok_or(procmgr_errors::OUT_OF_MEMORY)?;
    // An entry whose seal carries `runs-unsealed` may create agents, which
    // only a tree marked unsealed admits.
    let identity = AppIdentity {
        creates_agents: found.runs_unsealed,
        ..AppIdentity::new(app, None)
    }
    .with_root(recorded_root(&read, &pin));
    if let Some(named) = found.interpreted
    {
        let interpreter = AppRead {
            directory: object.interpreter.cap(),
            ..read
        };
        return interpreted(&interpreter, &named, sharing, identity);
    }
    let line = read.line(&seal, found.exec)?;
    executable(&read, found.exec, &line, sharing, identity)
}

/// Read the executable of the interpreter `named` names, from the
/// interpreter's directory `read` reads, for an interpreted entry of `app`:
/// the seal there, verified under the triple's root pin and identifier
/// ([`AppRead::found_seal`]), must hold an entry of the triple's name marked
/// `interpreter` and itself uninterpreted, whose executable is retained or
/// read ([`executable`]). The child's identity is `app`'s, the entry's
/// identity, run by that entry.
///
/// # Errors
///
/// `INTERPRETER_REFUSED` when the seal does not verify under the triple, or
/// holds no such entry; [`executable`]'s codes; the reads' codes;
/// `OUT_OF_MEMORY` when the heap cannot hold the record.
fn interpreted(
    read: &AppRead<'_>,
    named: &objsig::app::Interpreter<'_>,
    sharing: Sharing,
    app: AppIdentity,
) -> Result<LoadedApp, u64>
{
    let (root, seal_hash) = read
        .found_seal(named.pin, named.identifier)
        .map_err(interpreter_refusal)?;
    let seal = Seal::parse(&root).map_err(|_| procmgr_errors::INTERPRETER_REFUSED)?;
    // One level: the interpreter runs its own code, never another's.
    let entry = seal
        .entry(named.entry)
        .filter(|entry| entry.interpreter && entry.interpreted.is_none())
        .ok_or(procmgr_errors::INTERPRETER_REFUSED)?;
    let record = AppRecord::new(named.pin, &seal_hash, named.identifier, named.entry)
        .ok_or(procmgr_errors::OUT_OF_MEMORY)?;
    let line = read.line(&seal, entry.exec)?;
    let identity = AppIdentity {
        interpreter: Some(record),
        ..app
    };
    executable(read, entry.exec, &line, sharing, identity)
}

/// The line of `path` in the verified seal root `root`.
fn line_of(read: &AppRead<'_>, root: &[u8], path: &[u8]) -> Result<FileLine, u64>
{
    let seal = Seal::parse(root).map_err(|_| procmgr_errors::SIGNATURE_REFUSED)?;
    read.line(&seal, path)
}

/// The scope the child's tree gives the root `pin` pins, and the root's
/// label, as `QUERY_IDENTITY` answers it while the child lives
/// ([`root_scope`]): read from the boot store and the set `read` verifies
/// against, the child's own, which it keeps for its whole life.
fn recorded_root(read: &AppRead<'_>, pin: &Pin) -> RecordedRoot
{
    let scoped = Scoped {
        store: read.ctx.trust_store,
        set: read.scope.unwrap_or(AnchorSet::EMPTY),
    };
    RecordedRoot::of(root_scope(
        objsig::root_holder(&scoped, pin).map(|(holder, anchor)| (holder, anchor.label)),
    ))
}

/// The code a refused read of the interpreter's seal answers: a seal that
/// does not verify under the triple the entry names is the interpreter's
/// refusal; a read that failed keeps its own code.
fn interpreter_refusal(code: u64) -> u64
{
    if code == procmgr_errors::SIGNATURE_REFUSED
    {
        procmgr_errors::INTERPRETER_REFUSED
    }
    else
    {
        code
    }
}

/// The executable at `path` of `read`'s directory, which `line` names, for
/// a create of `sharing`: the retained body of the line's SHA-512 and length,
/// or the file read once on the child's account and checked against the line.
///
/// Either way the directory must hold a file of the line's length at `path`.
/// With a retained body the file is neither opened nor read, so one whose
/// bytes changed at that length is not noticed, and the body the line names
/// runs.
///
/// # Errors
///
/// `NOT_IN_SEAL` for a line that is no program; `INVALID_ARGUMENT` for a
/// line of no bytes or past `procmgr_labels::READ_VERIFIED_IMAGE_MAX`;
/// `FILE_MISMATCH` for a file that differs from the line; the read's codes.
fn executable(
    read: &AppRead<'_>,
    path: &[u8],
    line: &FileLine,
    sharing: Sharing,
    identity: AppIdentity,
) -> Result<LoadedApp, u64>
{
    if !line.program
    {
        return Err(procmgr_errors::NOT_IN_SEAL);
    }
    if !line_is_readable(line.length, procmgr_labels::READ_VERIFIED_IMAGE_MAX)
    {
        return Err(procmgr_errors::INVALID_ARGUMENT);
    }
    let key = ImageKey {
        hash: line.digest,
        len: line.length,
    };
    let node = read.sized_node(path, line.length)?;
    let body = if let Some(body) = retained::find(&key, sharing)
    {
        AppBody::Retained(body)
    }
    else
    {
        let buffer = read.read_sized_node(node, line.length, image::Shape::BestEffort)?;
        if !is_line_file(buffer.bytes(), line.length, &line.digest)
        {
            return Err(procmgr_errors::FILE_MISMATCH);
        }
        AppBody::Read(buffer)
    };
    let mut exec = Vec::new();
    exec.try_reserve_exact(path.len())
        .map_err(|_| procmgr_errors::OUT_OF_MEMORY)?;
    exec.extend_from_slice(path);
    Ok(LoadedApp {
        body,
        key,
        identity,
        exec,
    })
}

/// The anchor set `hold` keeps, the tree's whose process it was taken for;
/// the set of no root for a tree given none, which verifies against the boot
/// store alone.
///
/// # Errors
/// `SIGNATURE_REFUSED` as [`SetHold::set`].
fn held_set<'h>(hold: Option<&'h SetHold<'_>>) -> Result<AnchorSet<'h>, u64>
{
    Ok(hold
        .map(SetHold::set)
        .transpose()?
        .unwrap_or(AnchorSet::EMPTY))
}

/// Handle `QUERY_IDENTITY` (wire layout: [`procmgr_labels::QUERY_IDENTITY`]),
/// once procmgr's request gate admitted it, on `badge`, the sender's own or
/// the child's a process handle names: the identity the process's entry
/// records ([`process_table::app_create::answer`]), its record's root given
/// the scope the process's tree gives it ([`root_scope`]), read from the boot
/// store and the tree's set, held for the answer. The un-badged creator,
/// which no app started, has none. `INVALID_BADGE` when no live process has
/// the badge, `INVALID_ARGUMENT` for an unknown selector.
pub fn handle_query_identity(
    req: &IpcMessage,
    ipc_buf: *mut u64,
    ctx: &ProcmgrCtx,
    reply: &mut Reply,
)
{
    let hold = SetHold::of_process(ctx, req.badge, ipc_buf);
    let set = match held_set(hold.as_ref())
    {
        Ok(set) => set,
        Err(code) =>
        {
            reply.set_status(code);
            return;
        }
    };
    let scoped = Scoped {
        store: ctx.trust_store,
        set,
    };
    let scope = |pin: &Pin| {
        root_scope(objsig::root_holder(&scoped, pin).map(|(holder, anchor)| (holder, anchor.label)))
    };
    let mut words = [0u64; procmgr_labels::IDENTITY_REPLY_MAX_WORDS];
    // The answer borrows the entry's record, so it is written under the lock.
    let tables = ctx.tables.lock();
    let identity = if req.badge == 0
    {
        Some(None)
    }
    else
    {
        tables
            .table
            .find_by_badge(req.badge)
            .map(|entry| entry.app.as_ref())
    };
    let count = identity.map(|identity| {
        process_table::app_create::answer(identity, req.word(0), scope)
            .and_then(|answer| answer.encode(&mut words))
    });
    drop(tables);
    match count
    {
        None => reply.set_status(procmgr_errors::INVALID_BADGE),
        Some(Some(count)) => reply.set(
            IpcMessage::builder(procmgr_errors::SUCCESS)
                .words(0, words.get(..count).unwrap_or_default())
                .build(),
        ),
        Some(None) => reply.set_status(procmgr_errors::INVALID_ARGUMENT),
    }
    // The set's hold ends here, after the table's lock, which its drop takes.
    drop(hold);
}

/// Handle `QUERY_SENDER_IDENTITY` (wire layout:
/// [`procmgr_labels::QUERY_SENDER_IDENTITY`]), once procmgr's request gate
/// admitted it on a client badge carrying `DEATH_EQ_AUTHORITY`: the
/// `IDENTITY_OF_APP` answer of the process that held the request's badge at
/// its moment, live or among the ended processes the table keeps
/// ([`process_table::ProcessTable::sender_identity`]), its root given the
/// scope recorded at its create. It reads no set and allocates nothing, under
/// one hold of the table lock. `INVALID_BADGE` when no process procmgr knows
/// of held the badge then.
pub fn handle_query_sender_identity(req: &IpcMessage, ctx: &ProcmgrCtx, reply: &mut Reply)
{
    let Some(request) = procmgr_labels::SenderIdentityRequest::decode(req)
    else
    {
        reply.set_status(procmgr_errors::INVALID_ARGUMENT);
        return;
    };
    let mut words = [0u64; procmgr_labels::IDENTITY_REPLY_MAX_WORDS];
    let tables = ctx.tables.lock();
    let state = &*tables;
    let count = state
        .table
        .sender_identity(&state.ended_identities, request.badge, request.at_us)
        .map(|answer| answer.encode(&mut words));
    drop(tables);
    match count
    {
        None => reply.set_status(procmgr_errors::INVALID_BADGE),
        Some(Some(count)) => reply.set(
            IpcMessage::builder(procmgr_errors::SUCCESS)
                .words(0, words.get(..count).unwrap_or_default())
                .build(),
        ),
        Some(None) => reply.set_status(procmgr_errors::INVALID_ARGUMENT),
    }
}

/// Handle `QUERY_ROOT` (wire layout: [`procmgr_labels::QUERY_ROOT`]), once
/// procmgr's request gate admitted it on the sender's own cap: the scope the
/// sender's own tree gives the root the request pins, and its label
/// ([`root_scope`]), read from the boot store and the sender's tree's set. It
/// reads no other tree's set and allocates nothing. `UNAUTHORIZED` when the
/// sender's signature policy does not hold the app role ([`reads_apps`]),
/// `INVALID_BADGE` when no live process has the badge.
pub fn handle_query_root(req: &IpcMessage, ipc_buf: *mut u64, ctx: &ProcmgrCtx, reply: &mut Reply)
{
    let Some(request) = procmgr_labels::QueryRootRequest::decode(req)
    else
    {
        reply.set_status(procmgr_errors::INVALID_ARGUMENT);
        return;
    };
    let policy = ctx
        .tables
        .lock()
        .table
        .find_by_badge(req.badge)
        .map(|entry| entry.sign_roles);
    match policy
    {
        None =>
        {
            reply.set_status(procmgr_errors::INVALID_BADGE);
            return;
        }
        Some(policy) if !reads_apps(policy) =>
        {
            reply.set_status(procmgr_errors::UNAUTHORIZED);
            return;
        }
        Some(_) =>
        {}
    }
    let hold = SetHold::of_process(ctx, req.badge, ipc_buf);
    let answer = held_set(hold.as_ref()).and_then(|set| {
        let scoped = Scoped {
            store: ctx.trust_store,
            set,
        };
        let root = root_scope(
            objsig::root_holder(&scoped, &request.pin)
                .map(|(holder, anchor)| (holder, anchor.label)),
        );
        let mut words = [0u64; procmgr_labels::ROOT_SCOPE_WORDS];
        root.encode(&mut words, 0)
            .map(|_| words)
            .ok_or(procmgr_errors::INVALID_ARGUMENT)
    });
    drop(hold);
    match answer
    {
        Ok(words) => reply.set(
            IpcMessage::builder(procmgr_errors::SUCCESS)
                .words(0, &words)
                .build(),
        ),
        Err(code) => reply.set_status(code),
    }
}
