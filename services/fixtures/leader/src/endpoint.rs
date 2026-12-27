// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fixtures/leader/src/endpoint.rs

//! The leader's side of a server-session endpoint
//! (services/sessiond/README.md § Server endpoints): it serves
//! [`SERVED`] when its granted table holds one, and its `call`, `give`,
//! `probe`, `view`, `job`, `refused` and `leaks` commands call an endpoint the
//! table holds a SEND on, or the SEND its `resolve` command last resolved
//! under the name. Its `wedge` command serves an endpoint it cannot receive on.
//!
//! The endpoint's protocol, which only this fixture speaks, each request on a
//! client's badge, any rights, and through the request gate ([`TABLE`]), which
//! refuses every other:
//!
//! - [`ECHO`]: the reply's word 0 is the caller's badge.
//! - [`KEEP`]: the message carries one capability, which the server keeps;
//!   the reply's word 0 is its index among those kept. One past [`KEPT_MAX`]
//!   is refused and deleted.
//! - [`PROBE`]: word 0 is an index among those kept; the reply's word 0 is
//!   1 while the capability kept there names an object, 0 once it is gone.
//! - [`VIEW`]: the reply's word 0 is 1 when the server's view lists
//!   `files` at its root, word 1 how a lookup of `/files` answers, and
//!   word 2 how a lookup of `/temp` answers ([`looked`]).
//! - [`JOB`]: the reply's word 0 is the code the server's view service
//!   answers a `RESOLVE_APP` of the server's own app with, on a job badge the
//!   server minted for it ([`own_app_on_a_job`]).
//! - [`GIFT`]: the reply carries a capability, which no reply of the protocol
//!   may: what a server that means its client harm would send.
//!
//! A name whose server's profile renews its endpoints
//! (`endpoint_restart = revoke`) is granted as a resolver, on which
//! `resolve` asks sessiond for a SEND on the endpoint's current original
//! (`ipc::sessiond_labels::RESOLVE_ENDPOINT`).

use std::fmt::Write as _;
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

use ipc::badge::{Badge, Kind};
use ipc::gate::{Admitted, BadgeLayout, Count, Need, Row, Table, WHOLE_LABEL, gate, refusal_of};
use ipc::recv_guard::RecvGuard;
use ipc::reply::{self, Fault};
use ipc::serve::{Reply, next_request};
use ipc::{IpcMessage, sessiond_labels, viewd_labels};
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
/// Reply with a capability the caller did not ask for.
const GIFT: u64 = 6;
/// A label the endpoint does not serve.
const UNSERVED: u64 = 7;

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
    /// [`GIFT`].
    Gift,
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
    row(Op::Gift, GIFT, 0, 0),
]);

const _: () = assert!(
    TABLE.serves_labels(&[ECHO, KEEP, PROBE, VIEW, JOB, GIFT]),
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

/// Most capabilities the server keeps for [`KEEP`], few enough that no client
/// fills its `CSpace`. svctest gives one instance one more and sees it refused.
const KEPT_MAX: usize = 16;

/// The capabilities callers gave with [`KEEP`], in order, at most
/// [`KEPT_MAX`].
static KEPT: Mutex<Vec<u64>> = Mutex::new(Vec::new());

/// The jobs [`JOB`] mints its badge for.
static JOBS: Mutex<Jobs> = Mutex::new(Jobs::new());

/// The job badge every [`JOB`] resolves on, minted by the first. No launch
/// spends it, and its job holds one of the view service's job places until the
/// session ends (services/viewd/docs/launch.md § Bounds), so one badge for each
/// request would leave no place after `JOBS_MAX` of them.
static JOB_BADGE: Mutex<Option<u64>> = Mutex::new(None);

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

/// Receive each request on `endpoint`, whose one receiver this thread is, and
/// answer it, one the gate refuses with its refusal. A receive that keeps
/// failing ends the process with `EXIT_RECV_WEDGE` (docs/ipc-design.md,
/// Receive-Failure Policy), so that the session ends and sessiond can restart
/// the server; one that ended with `Interrupted` is made again: the endpoint
/// outlives the session whose leader serves it, so another session's end can
/// take its capability to the endpoint while this one waits. sessiond holds the
/// endpoint's original (services/sessiond/README.md § Server endpoints), so the
/// process's end leaves the endpoint a receiver and fails no caller that waits
/// in its queue: the server's next session takes that call, or it ends with
/// `NoReceiver` once sessiond closes the endpoint, or renews it for the next
/// session. A call this process had taken ends with `Interrupted`.
fn serve(endpoint: u64) -> !
{
    let buf = current_ipc_buf();
    let mut reply = Reply::new();
    let mut receives = RecvGuard::new(recv_pool::log_recv_failure);
    loop
    {
        // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer.
        match unsafe { next_request(endpoint, &mut reply, buf) }
        {
            Ok(request) =>
            {
                receives.on_success();
                reply.set_or_delete_caps(respond(&request));
            }
            Err(e) => receives.on_failure(e),
        }
    }
}

/// The reply to `request`.
fn respond(request: &IpcMessage) -> IpcMessage
{
    match gate(&TABLE, request)
    {
        Ok(request) if request.op() == Op::Gift => gift(),
        Ok(request) =>
        {
            let (label, words) = answer(&request);
            IpcMessage::builder(label).words(0, &words).build()
        }
        Err(refused) => refused.reply(),
    }
}

/// The reply to a [`GIFT`]: success, with a fresh endpoint nobody asked for;
/// refused when none can be made.
fn gift() -> IpcMessage
{
    std::os::seraph::create_endpoint().map_or_else(
        || IpcMessage::new(REFUSED),
        |cap| IpcMessage::builder(OK).cap(cap).build(),
    )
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
            let mut kept = kept();
            let index = kept.len();
            if index >= KEPT_MAX
            {
                drop(kept);
                let _ = syscall::cap_delete(cap);
                return (REFUSED, [0; 3]);
            }
            kept.push(cap);
            drop(kept);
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
        // [`respond`] answers it, with the capability this answer has none of.
        Op::Gift => (REFUSED, [0; 3]),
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
/// server's own app with, on the job badge minted for it ([`JOB_BADGE`]),
/// whose view is the server session's; `None` when no badge is minted, or no
/// answer comes within [`JOB_RESOLVE_MS`]. The badge is minted once: its job is
/// never launched, so it does not end before the session.
fn own_app_on_a_job() -> Option<u64>
{
    let held = *JOB_BADGE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let badge = if let Some(badge) = held
    {
        badge
    }
    else
    {
        let badge = JOBS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .mint(JOB_CEILING)
            .ok()?;
        *JOB_BADGE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(badge);
        badge
    };
    resolve_own_app(badge)
}

/// The view service's code for a `RESOLVE_APP` of the server's own app on
/// `badge`, what its reply delivers deleted; `None` when no answer comes
/// within [`JOB_RESOLVE_MS`].
fn resolve_own_app(badge: u64) -> Option<u64>
{
    let msg = viewd_labels::resolve_app_message(SERVER_APP, SERVER_ENTRY)?;
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer.
    let reply =
        unsafe { ipc::ipc_call_timeout(badge, &msg, current_ipc_buf(), JOB_RESOLVE_MS) }.ok()?;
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
/// reply's words 0 to 2, or the line saying why there is none.
fn call_words(name: &str, msg: &IpcMessage) -> Result<[u64; 3], String>
{
    let Some(endpoint) = endpoint_of(name)
    else
    {
        return Err(format!("{name} missing"));
    };
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer.
    let answer = unsafe { ipc::ipc_call(endpoint, msg, current_ipc_buf()) };
    served(name, &answer)
}

/// Words 0 to 2 of the success reply `answer` gives of the endpoint `name`
/// names, or the line saying why there is none. No reply of the protocol
/// carries a capability: one that does is malformed, and what it delivered is
/// deleted.
fn served(name: &str, answer: &Result<IpcMessage, i64>) -> Result<[u64; 3], String>
{
    let answer = answer.as_ref().map_err(|e| format!("{name} failed {e}"))?;
    match reply::capless(answer)
    {
        Ok(_) if answer.label == OK => Ok([0, 1, 2].map(|index| answer.word(index))),
        Ok(_) => Err(format!("{name} refused {:#x}", answer.label)),
        Err(fault) => Err(format!("{name} {fault}")),
    }
}

/// Call the endpoint `name` names ([`endpoint_of`]) with `msg`: its
/// reply's word 0, or the line saying why there is none.
fn call(name: &str, msg: &IpcMessage) -> Result<u64, String>
{
    call_words(name, msg).map(|[word, ..]| word)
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
    endpoint_of(name).map_or_else(
        || format!("{name} missing"),
        |endpoint| give(name, endpoint),
    )
}

/// The line of a `give` to `endpoint`, which it calls `name`.
fn give(name: &str, endpoint: u64) -> String
{
    let Ok(copy) = syscall::cap_derive(endpoint, syscall::RIGHTS_EP_SEND)
    else
    {
        return format!("{name} not copied");
    };
    let msg = IpcMessage::builder(KEEP).cap(copy).build();
    match served(name, &job::call_giving(endpoint, &msg, copy))
    {
        Ok([index, ..]) => format!("{name} kept={index}"),
        Err(line) => line,
    }
}

/// The codes sessiond refuses a `RESOLVE_ENDPOINT` with
/// (services/sessiond/docs/ipc-interface.md § Label 13).
const RESOLVE_REFUSALS: [u64; 4] = [
    sessiond_labels::INVALID_ARGUMENT,
    sessiond_labels::CREATE_FAILED,
    sessiond_labels::NO_SESSION,
    sessiond_labels::ENDPOINT_CLOSED,
];

/// `resolve <name>`: ask sessiond, on the resolver the granted table holds
/// under `name`, for a SEND on the endpoint's current original, which the
/// endpoint commands then call under `name` in place of the one the last
/// `resolve` gave; `<name> resolved`, `<name> resolve refused, code=<code>`,
/// `<name> resolve malformed reply` or `<name> resolve failed <error>`.
pub fn resolve_line(name: &str) -> String
{
    let Some(resolver) = granted(name)
    else
    {
        return format!("{name} missing");
    };
    let msg = IpcMessage::new(sessiond_labels::RESOLVE_ENDPOINT);
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer.
    let reply = match unsafe { ipc::ipc_call(resolver, &msg, current_ipc_buf()) }
    {
        Ok(reply) => reply,
        Err(e) => return format!("{name} resolve failed {e}"),
    };
    let cap = match reply::take::<0, 1>(&reply, &RESOLVE_REFUSALS)
    {
        Ok(([], [cap])) => cap,
        Err(fault) => return format!("{name} resolve {fault}"),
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
    match call_words(name, &IpcMessage::new(VIEW))
    {
        Ok([listed, files, temp]) => format!(
            "{name} view listed={listed} files={} temp={}",
            how(files),
            how(temp)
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

/// How `endpoint` answers `label` with `words` zero words and no capability
/// ([`refusal_named`]). Its own frame holds the message.
#[inline(never)]
fn refusal(endpoint: u64, label: u64, words: &[u64]) -> String
{
    let msg = IpcMessage::builder(label).words(0, words).build();
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer.
    let answer = unsafe { ipc::ipc_call(endpoint, &msg, current_ipc_buf()) };
    refusal_named(&answer)
}

/// What `answer` says of a request the gate refuses, what it delivered
/// deleted: the name of the gate's refusal, the label of any other reply, or
/// the call's error.
fn refusal_named(answer: &Result<IpcMessage, i64>) -> String
{
    match answer
    {
        Ok(reply) =>
        {
            job::delete_caps(reply);
            refusal_of(reply).map_or_else(
                || format!("{:#x}", reply.label),
                |refusal| format!("{refusal:?}"),
            )
        }
        Err(e) => format!("failed({e})"),
    }
}

/// How `endpoint` answers an [`ECHO`] that carries the Receive right of a
/// fresh endpoint ([`refusal_named`]), and whether that right is gone once it
/// has, `false` for a call that failed; `None` when the fresh endpoint cannot
/// be made.
#[inline(never)]
fn refusal_of_extra_cap(endpoint: u64) -> Option<(String, bool)>
{
    let carried = std::os::seraph::create_endpoint()?;
    let Ok(send) = syscall::cap_derive(carried, syscall::RIGHTS_EP_SEND)
    else
    {
        let _ = syscall::cap_delete(carried);
        return None;
    };
    let msg = IpcMessage::builder(ECHO).cap(carried).build();
    let answer = job::call_giving(endpoint, &msg, carried);
    if answer.is_err()
    {
        // The request reached no server, so there is no delete of its to check.
        let _ = syscall::cap_delete(send);
        return Some((refusal_named(&answer), false));
    }
    let refused = refusal_named(&answer);
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer.
    let check = unsafe {
        ipc::ipc_call_timeout(
            send,
            &IpcMessage::new(0),
            current_ipc_buf(),
            DELETED_CHECK_MS,
        )
    };
    let _ = syscall::cap_delete(send);
    if let Ok(reply) = &check
    {
        // The server kept the right and answered on it.
        job::delete_caps(reply);
    }
    let deleted = check.is_err_and(|e| e == syscall_abi::SyscallError::NoReceiver as i64);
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
        refusal(endpoint, UNSERVED, &[]),
        refusal(endpoint, PROBE, &[]),
        refusal(endpoint, ECHO, &[0]),
        refusal(endpoint, KEEP, &[]),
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

/// How often [`leaks_line`] makes each call it counts the slots of.
const LEAK_ROUNDS: usize = 4;

/// `leaks <name>`: make each call that could leave a capability in the
/// leader's `CSpace` [`LEAK_ROUNDS`] times and count the slots it leaves:
/// a [`GIFT`] of that endpoint's server, and a `give` to and an [`ECHO`]
/// with a capability of an endpoint no one receives on, whose call fails;
/// `<name> leaks gift=<n> give=<n> extra-cap=<n>`, or the line of a call that
/// did not answer as it must.
pub fn leaks_line(name: &str) -> String
{
    let Some(unserved) = unserved_endpoint()
    else
    {
        return format!("{name} leaks no endpoint to call");
    };
    let counted = count_leaks(name, unserved);
    let _ = syscall::cap_delete(unserved);
    counted.unwrap_or_else(|line| line)
}

/// The line of [`leaks_line`] for the endpoint `name` names and the SEND
/// `unserved`.
fn count_leaks(name: &str, unserved: u64) -> Result<String, String>
{
    let malformed = format!("{name} {}", Fault::Malformed);
    let no_receiver = syscall_abi::SyscallError::NoReceiver as i64;
    let gift = slots_left(&malformed, || {
        call(name, &IpcMessage::new(GIFT))
            .map_or_else(|line| line, |word| format!("{name} gift taken {word:#x}"))
    })?;
    let give = slots_left(&format!("{name} failed {no_receiver}"), || {
        give(name, unserved)
    })?;
    let extra = slots_left(&format!("failed({no_receiver}) deleted=false"), || {
        refusal_of_extra_cap(unserved).map_or_else(
            || format!("{name} no endpoint to carry"),
            |(refused, deleted)| format!("{refused} deleted={deleted}"),
        )
    })?;
    Ok(format!(
        "{name} leaks gift={gift} give={give} extra-cap={extra}"
    ))
}

/// The slots of this process's `CSpace` that [`LEAK_ROUNDS`] of `call` leave
/// populated. One call before them has the runtime take the memory it keeps
/// for the objects made.
///
/// # Errors
///
/// The line `call` gives when it is not `expected`, or a count the kernel
/// refuses.
fn slots_left(expected: &str, mut call: impl FnMut() -> String) -> Result<u64, String>
{
    let mut round = || {
        let line = call();
        if line == expected { Ok(()) } else { Err(line) }
    };
    round()?;
    let before = slots_used()?;
    for _ in 0..LEAK_ROUNDS
    {
        round()?;
    }
    Ok(slots_used()?.saturating_sub(before))
}

/// The populated slots of this process's `CSpace`.
fn slots_used() -> Result<u64, String>
{
    syscall::cap_info(
        std::os::seraph::startup_info().self_cspace,
        syscall_abi::CAP_INFO_CSPACE_USED,
    )
    .map_err(|e| format!("leader: CSpace not counted: {e}"))
}

/// A SEND on a fresh endpoint whose Receive right is gone, so that every call
/// on it fails with `NoReceiver`.
fn unserved_endpoint() -> Option<u64>
{
    let endpoint = std::os::seraph::create_endpoint()?;
    let send = syscall::cap_derive(endpoint, syscall::RIGHTS_EP_SEND_GRANT).ok();
    let _ = syscall::cap_delete(endpoint);
    send
}

/// How long [`wedge`] waits for the serving thread to end the process: far
/// over the guard's streak, about 3 s.
const WEDGE_WAIT: Duration = Duration::from_secs(15);

/// `wedge`: serve an endpoint this process holds no Receive right on, as
/// [`serve_if_given`] serves [`SERVED`], so that every receive fails. The
/// serving thread ends the process with `EXIT_RECV_WEDGE`; the line of a
/// thread that has not by [`WEDGE_WAIT`].
pub fn wedge_line() -> String
{
    let Some(endpoint) = unserved_endpoint()
    else
    {
        return String::from("wedge no endpoint to serve");
    };
    thread::spawn(move || serve(endpoint));
    thread::sleep(WEDGE_WAIT);
    String::from("wedge still served")
}
