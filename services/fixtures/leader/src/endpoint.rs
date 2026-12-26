// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fixtures/leader/src/endpoint.rs

//! The leader's side of a server-session endpoint
//! (services/sessiond/README.md § Server endpoints): it serves
//! [`SERVED`] when its granted table holds one, and its `call`, `give`,
//! `probe`, `view`, `job` and `refused` commands call an endpoint the table
//! holds a SEND on, or the SEND its `resolve` command last resolved under the
//! name.
//!
//! The endpoint's protocol, which only this fixture speaks, each request on a
//! client's badge, any rights, and through the request gate ([`TABLE`]), which
//! refuses every other:
//!
//! - [`ECHO`]: the reply's word 0 is the caller's badge.
//! - [`KEEP`]: the message carries one capability, which the server keeps;
//!   the reply's word 0 is its index among those kept.
//! - [`PROBE`]: word 0 is an index among those kept; the reply's word 0 is
//!   1 while the capability kept there names an object, 0 once it is gone.
//! - [`VIEW`]: the reply's word 0 is 1 when the server's view lists
//!   `files` at its root, word 1 how a lookup of `/files` answers, and
//!   word 2 how a lookup of `/temp` answers ([`looked`]).
//! - [`JOB`]: the reply's word 0 is the code the server's view service
//!   answers a `RESOLVE_APP` of the server's own app with, on a job badge the
//!   server mints for it ([`own_app_on_a_job`]).
//!
//! A name whose server's profile renews its endpoints
//! (`endpoint_restart = revoke`) is granted as a resolver, on which
//! `resolve` asks sessiond for a SEND on the endpoint's current original
//! (`ipc::sessiond_labels::RESOLVE_ENDPOINT`).

use std::fmt::Write as _;
use std::sync::Mutex;
use std::thread;

use ipc::badge::{Badge, Kind};
use ipc::gate::{Admitted, BadgeLayout, Count, Need, Row, Table, WHOLE_LABEL, gate, refusal_of};
use ipc::{IpcMessage, viewd_labels};
use std::os::seraph::current_ipc_buf;

use crate::granted;
use crate::job::{self, Jobs};

/// The name the granted table holds the receive side of a declared endpoint
/// `echo` under, the endpoint the leader serves.
pub const SERVED: &str = ":echo";

/// Reply with the caller's badge.
const ECHO: u64 = 1;
/// Keep the capability the message carries.
const KEEP: u64 = 2;
/// Whether a kept capability still names an object.
const PROBE: u64 = 3;
/// What the server's view holds of `/files` and `/temp`.
const VIEW: u64 = 4;
/// How the server's view service resolves the server's own app on a job
/// badge.
const JOB: u64 = 5;
/// A label the endpoint does not serve.
const UNSERVED: u64 = 6;

/// The operations of the endpoint, one for each label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op
{
    /// [`ECHO`].
    Echo,
    /// [`KEEP`].
    Keep,
    /// [`PROBE`].
    Probe,
    /// [`VIEW`].
    View,
    /// [`JOB`].
    Job,
}

/// The row of one label: any client badge, `words` data words and `caps`
/// capabilities.
const fn row(op: Op, opcode: u64, words: u8, caps: u8) -> Row<Op>
{
    Row {
        op,
        opcode,
        mask: WHOLE_LABEL,
        kind: Kind::CLIENT,
        rights: Need::Nothing,
        words: Count::exactly(words),
        caps: Count::exactly(caps),
    }
}

/// The table the endpoint checks every request against.
const TABLE: Table<Op, BadgeLayout> = Table::new(&[
    row(Op::Echo, ECHO, 0, 0),
    row(Op::Keep, KEEP, 0, 1),
    row(Op::Probe, PROBE, 1, 0),
    row(Op::View, VIEW, 0, 0),
    row(Op::Job, JOB, 0, 0),
]);

const _: () = assert!(
    TABLE.serves_labels(&[ECHO, KEEP, PROBE, VIEW, JOB]),
    "a label has no row, or a row no label"
);

/// The app of the server that answers [`JOB`], the `app-server` profile's
/// leader (`rootfs/system/config/sessiond/tests/app-server.profile`).
const SERVER_APP: &[u8] = b"test.seraph.server";
/// The entry of [`SERVER_APP`] that serves.
const SERVER_ENTRY: &[u8] = b"server";
/// How long the server's view service may take to answer a [`JOB`]'s
/// resolve, in ms: far over the time of an answer, and bounded, so that one
/// that never comes is refused to the client instead of holding it.
const JOB_RESOLVE_MS: u32 = 5000;
/// The ceiling of the job a [`JOB`]'s badge is for: an entry the profile's
/// image grants give the server's view, which does not hold the root.
const JOB_CEILING: &[u8] = b"/temp";

/// The reply label of a request served.
const OK: u64 = 0;
/// The reply label of a request refused.
const REFUSED: u64 = 1;

/// The capabilities callers gave with [`KEEP`], in order.
static KEPT: Mutex<Vec<u64>> = Mutex::new(Vec::new());

/// The jobs [`JOB`] mints its badges for.
static JOBS: Mutex<Jobs> = Mutex::new(Jobs::new());

/// The SEND each `resolve` last resolved, by the name it resolved.
static RESOLVED: Mutex<Vec<(String, u64)>> = Mutex::new(Vec::new());

/// How a lookup answered, in a [`VIEW`] reply: found.
const FOUND: u64 = 0;
/// How a lookup answered: not found.
const NOT_FOUND: u64 = 1;
/// How a lookup answered: refused or failed otherwise.
const OTHER: u64 = 2;

/// Serve [`SERVED`] on a thread of its own when the granted table holds it.
pub fn serve_if_given()
{
    if let Some(endpoint) = granted(SERVED)
    {
        thread::spawn(move || serve(endpoint));
    }
}

/// Receive each request on `endpoint` and answer it, one the gate refuses
/// with its refusal, until a receive fails. A receive that ended with
/// `Interrupted` is made again: the endpoint outlives the session whose leader
/// serves it, so another session's end can take its capability to the endpoint
/// while this one waits (docs/ipc-design.md § Receive-Failure Policy).
fn serve(endpoint: u64) -> !
{
    let buf = current_ipc_buf();
    loop
    {
        // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer.
        let request = match unsafe { ipc::ipc_recv(endpoint, buf) }
        {
            Ok(request) => request,
            Err(e) if e == syscall_abi::SyscallError::Interrupted as i64 => continue,
            Err(_) => loop
            {
                thread::park();
            },
        };
        let reply = match gate(&TABLE, &request)
        {
            Ok(request) =>
            {
                let (label, words) = answer(&request);
                IpcMessage::builder(label).words(0, &words).build()
            }
            Err(refused) => refused.reply(),
        };
        // SAFETY: as above.
        let _ = unsafe { ipc::ipc_reply(&reply, buf) };
    }
}

/// The reply label and words 0 to 2 for the admitted `request`.
fn answer(request: &Admitted<'_, Op>) -> (u64, [u64; 3])
{
    let kept = || {
        KEPT.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    };
    match request.op()
    {
        Op::Echo => (OK, [request.badge(), 0, 0]),
        Op::Keep =>
        {
            // The gate admits exactly one.
            let &[cap] = request.caps()
            else
            {
                return (REFUSED, [0; 3]);
            };
            let index = {
                let mut kept = kept();
                kept.push(cap);
                kept.len().saturating_sub(1)
            };
            (OK, [u64::try_from(index).unwrap_or(u64::MAX), 0, 0])
        }
        Op::Probe =>
        {
            let cap = usize::try_from(request.word(0))
                .ok()
                .and_then(|index| kept().get(index).copied());
            cap.map_or((REFUSED, [0; 3]), |cap| {
                let alive = syscall::cap_info(cap, syscall_abi::CAP_INFO_TAG_RIGHTS).is_ok();
                (OK, [u64::from(alive), 0, 0])
            })
        }
        Op::View =>
        {
            let listed = std::fs::read_dir("/").is_ok_and(|entries| {
                entries
                    .filter_map(Result::ok)
                    .any(|entry| entry.file_name() == "files")
            });
            (OK, [u64::from(listed), looked("/files"), looked("/temp")])
        }
        Op::Job => own_app_on_a_job().map_or((REFUSED, [0; 3]), |code| (OK, [code, 0, 0])),
    }
}

/// How a lookup of `path` in the server's view answers: [`FOUND`],
/// [`NOT_FOUND`] or [`OTHER`].
fn looked(path: &str) -> u64
{
    match std::fs::metadata(path)
    {
        Ok(_) => FOUND,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => NOT_FOUND,
        Err(_) => OTHER,
    }
}

/// The code the server's view service answers a `RESOLVE_APP` of the
/// server's own app with, on a job badge minted for it, whose view is the
/// server session's; `None` when no badge is minted, or no answer comes
/// within [`JOB_RESOLVE_MS`].
fn own_app_on_a_job() -> Option<u64>
{
    let badge = JOBS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .mint(JOB_CEILING)
        .ok()?;
    let reply = viewd_labels::resolve_app_message(SERVER_APP, SERVER_ENTRY).and_then(|msg| {
        // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer.
        unsafe { ipc::ipc_call_timeout(badge, &msg, current_ipc_buf(), JOB_RESOLVE_MS) }.ok()
    });
    let _ = syscall::cap_delete(badge);
    let reply = reply?;
    job::delete_caps(&reply);
    Some(reply.label)
}

/// The SEND `resolve` last resolved under `name`, or else the one the
/// granted table holds under it.
fn endpoint_of(name: &str) -> Option<u64>
{
    RESOLVED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .iter()
        .find(|(held, _)| held == name)
        .map(|&(_, cap)| cap)
        .or_else(|| granted(name))
}

/// Call the endpoint `name` names ([`endpoint_of`]) with `msg`: its
/// reply, or the line saying why there is none.
fn call_reply(name: &str, msg: &IpcMessage) -> Result<IpcMessage, String>
{
    let Some(endpoint) = endpoint_of(name)
    else
    {
        return Err(format!("{name} missing"));
    };
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer.
    match unsafe { ipc::ipc_call(endpoint, msg, current_ipc_buf()) }
    {
        Ok(reply) if reply.label == OK => Ok(reply),
        Ok(reply) => Err(format!("{name} refused {:#x}", reply.label)),
        Err(e) => Err(format!("{name} failed {e}")),
    }
}

/// Call the endpoint `name` names ([`endpoint_of`]) with `msg`: its
/// reply's word 0, or the line saying why there is none.
fn call(name: &str, msg: &IpcMessage) -> Result<u64, String>
{
    call_reply(name, msg).map(|reply| reply.word(0))
}

/// `call <name>`: `<name> identity=<hex> rights=<hex> kind=<n>`, the badge
/// the server saw on the leader's SEND.
pub fn call_line(name: &str) -> String
{
    match call(name, &IpcMessage::new(ECHO))
    {
        Ok(word) =>
        {
            let badge = Badge::from_raw(word);
            let mut line = String::new();
            let _ = write!(
                line,
                "{name} identity={:#x} rights={:#x} kind={}",
                badge.identity(),
                badge.rights().raw(),
                badge.kind().code()
            );
            line
        }
        Err(line) => line,
    }
}

/// `give <name>`: give the server a copy of the leader's SEND under
/// `name`; `<name> kept=<index>`.
pub fn give_line(name: &str) -> String
{
    let Some(endpoint) = endpoint_of(name)
    else
    {
        return format!("{name} missing");
    };
    let Ok(copy) = syscall::cap_derive(endpoint, syscall::RIGHTS_EP_SEND)
    else
    {
        return format!("{name} not copied");
    };
    let msg = IpcMessage::builder(KEEP).cap(copy).build();
    match call(name, &msg)
    {
        Ok(index) => format!("{name} kept={index}"),
        Err(line) => line,
    }
}

/// `resolve <name>`: ask sessiond, on the resolver the granted table holds
/// under `name`, for a SEND on the endpoint's current original, which the
/// endpoint commands then call under `name` in place of the one the last
/// `resolve` gave; `<name> resolved`, `<name> resolve refused <code>` or
/// `<name> resolve failed <error>`.
pub fn resolve_line(name: &str) -> String
{
    let Some(resolver) = granted(name)
    else
    {
        return format!("{name} missing");
    };
    let msg = IpcMessage::new(ipc::sessiond_labels::RESOLVE_ENDPOINT);
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer.
    let reply = match unsafe { ipc::ipc_call(resolver, &msg, current_ipc_buf()) }
    {
        Ok(reply) => reply,
        Err(e) => return format!("{name} resolve failed {e}"),
    };
    let cap = match (reply.label, reply.caps())
    {
        (ipc::sessiond_labels::SUCCESS, &[cap]) => cap,
        (ipc::sessiond_labels::SUCCESS, _) => return format!("{name} resolve malformed"),
        (code, _) => return format!("{name} resolve refused {code}"),
    };
    let old = {
        let mut table = RESOLVED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(entry) = table.iter_mut().find(|(held, _)| held == name)
        {
            Some(std::mem::replace(&mut entry.1, cap))
        }
        else
        {
            table.push((String::from(name), cap));
            None
        }
    };
    if let Some(old) = old
    {
        let _ = syscall::cap_delete(old);
    }
    format!("{name} resolved")
}

/// `view <name>`: ask the server of that endpoint what its view holds;
/// `<name> view listed=<0|1> files=<how> temp=<how>`, each `<how>`
/// `found`, `not-found` or `other` ([`looked`]).
pub fn view_line(name: &str) -> String
{
    let how = |word: u64| match word
    {
        FOUND => "found",
        NOT_FOUND => "not-found",
        _ => "other",
    };
    match call_reply(name, &IpcMessage::new(VIEW))
    {
        Ok(reply) => format!(
            "{name} view listed={} files={} temp={}",
            reply.word(0),
            how(reply.word(1)),
            how(reply.word(2))
        ),
        Err(line) => line,
    }
}

/// `job <name>`: ask the server of that endpoint how its view service
/// resolves the server's own app on a job badge; `<name> job resolve=<hex>`,
/// the view service's code, `0x0` for an app the badge's view lists.
pub fn job_line(name: &str) -> String
{
    match call(name, &IpcMessage::new(JOB))
    {
        Ok(code) => format!("{name} job resolve={code:#x}"),
        Err(line) => line,
    }
}

/// Bound, in ms, on the call that checks an endpoint has no Receive right
/// left, which fails at once with `NoReceiver` and waits the bound out only
/// when the server kept the Receive right.
const DELETED_CHECK_MS: u32 = 30_000;

/// How `endpoint` answers `label` with `words` zero words and `cap`: the name
/// of the gate's refusal, the label of any other reply, or the call's error.
/// Its own frame holds the message.
#[inline(never)]
fn refusal(endpoint: u64, label: u64, words: &[u64], cap: Option<u64>) -> String
{
    let mut builder = IpcMessage::builder(label).words(0, words);
    if let Some(cap) = cap
    {
        builder = builder.cap(cap);
    }
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer.
    match unsafe { ipc::ipc_call(endpoint, &builder.build(), current_ipc_buf()) }
    {
        Ok(reply) =>
        {
            job::delete_caps(&reply);
            refusal_of(&reply).map_or_else(
                || format!("{:#x}", reply.label),
                |refusal| format!("{refusal:?}"),
            )
        }
        Err(e) => format!("failed({e})"),
    }
}

/// How `endpoint` answers an [`ECHO`] that carries the Receive right of a
/// fresh endpoint ([`refusal`]), and whether that right is gone once it has;
/// `None` when the fresh endpoint cannot be made.
fn refusal_of_extra_cap(endpoint: u64) -> Option<(String, bool)>
{
    let carried = std::os::seraph::create_endpoint()?;
    let Ok(send) = syscall::cap_derive(carried, syscall::RIGHTS_EP_SEND)
    else
    {
        let _ = syscall::cap_delete(carried);
        return None;
    };
    let refused = refusal(endpoint, ECHO, &[], Some(carried));
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer.
    let answer = unsafe {
        ipc::ipc_call_timeout(
            send,
            &IpcMessage::new(0),
            current_ipc_buf(),
            DELETED_CHECK_MS,
        )
    };
    let _ = syscall::cap_delete(send);
    let deleted = answer.is_err_and(|e| e == syscall_abi::SyscallError::NoReceiver as i64);
    Some((refused, deleted))
}

/// `refused <name>`: send that endpoint a request of each shape its table
/// ([`TABLE`]) refuses on the badge the leader calls it on: an unserved label,
/// a [`PROBE`] without its word, an [`ECHO`] with a word, a [`KEEP`] without its
/// capability and an [`ECHO`] with one; `<name> refused unserved=<how>
/// no-word=<how> extra-word=<how> no-cap=<how> extra-cap=<how> deleted=<0|1>`,
/// each `<how>` what [`refusal`] gives, and `deleted` whether the extra
/// capability was deleted.
pub fn refused_line(name: &str) -> String
{
    let Some(endpoint) = endpoint_of(name)
    else
    {
        return format!("{name} missing");
    };
    let Some((extra_cap, deleted)) = refusal_of_extra_cap(endpoint)
    else
    {
        return format!("{name} no endpoint to carry");
    };
    format!(
        "{name} refused unserved={} no-word={} extra-word={} no-cap={} extra-cap={extra_cap} \
         deleted={}",
        refusal(endpoint, UNSERVED, &[], None),
        refusal(endpoint, PROBE, &[], None),
        refusal(endpoint, ECHO, &[0], None),
        refusal(endpoint, KEEP, &[], None),
        u8::from(deleted)
    )
}

/// `probe <name> <index>`: `<name> kept <index> alive` or `... dead`.
pub fn probe_line(name: &str, index: &str) -> String
{
    let Ok(index) = index.parse::<u64>()
    else
    {
        return format!("{name} bad index {index}");
    };
    let msg = IpcMessage::builder(PROBE).word(0, index).build();
    match call(name, &msg)
    {
        Ok(1) => format!("{name} kept {index} alive"),
        Ok(_) => format!("{name} kept {index} dead"),
        Err(line) => line,
    }
}
