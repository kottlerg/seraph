// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svcmgr/src/stop.rs

//! The stop authority, served on an endpoint and by a thread of its own: the
//! shared stop labels, for the service class (`stop_labels::STOP_CANDIDATE` and
//! `stop_labels::LIST_CANDIDATES`), and `svcmgr_labels::LIST_STOP_SOURCES`, by
//! the stop endpoint's gate table (`svcmgr_labels::STOP_TABLE`). A stop is asked
//! for when memory is short, and the main thread can then be inside a restart
//! that waits for memory, so no stop waits for the main thread's work.
//!
//! svcmgr stops a service only when the eligibility rule
//! (`svcmgr_defs::stop::stop_refusal`) allows it and the instance the key
//! names runs; it destroys the process through the handle it holds as the
//! service's creator, so kill authority never leaves svcmgr, and has the main
//! thread route the death through the service's restart policy as
//! `EXIT_KILLED`. A refusal is logged and changes nothing. The list reports each
//! service a stop would stop with the pages its budget node and subtree hold,
//! read through the node handle svcmgr asked procmgr for at the service's
//! create. The list of sources hands out, per running `stop_source` service, a
//! SEND badged with the stop bit on its stop endpoint, or on its service
//! endpoint when it has none. See
//! `services/svcmgr/docs/ipc-interface.md` § Stop authority.
//!
//! # What the two threads share
//!
//! - The board (`svcmgr_defs::stop_board`), under [`BOARD`]'s lock, is all the
//!   stop thread knows of the services. The main thread takes the lock only to
//!   set, change, clear or look at an entry, and makes no call and takes no
//!   memory with it held. The stop thread holds it across at most one call to
//!   procmgr or memmgr, so a capability the call names is not deleted under it,
//!   and never across a page of them; before each hold it gives way to a main
//!   thread that waits (`svcmgr_defs::board_lock`). So the main thread waits for
//!   one such call at most.
//! - The log sink's instance is never on the board ([`publish`]), so the main
//!   thread ends a hung one without that wait, which a procmgr that does not
//!   answer would make without end.
//! - The stop thread logs each line in its turn (`crate::log_turn`), with the
//!   board's lock not held, so it takes none of the room in the log sender's
//!   queue that the main thread holds for the lines about the log sink's death.
//! - No call of the stop thread waits for svcmgr: neither procmgr nor memmgr
//!   calls it.
//! - The stop thread takes no memory while it serves: its replies are built in
//!   fixed arrays, its stack is touched before its spawn returns, each thread
//!   parks once at the start, so the Notification its waits for the lock park on
//!   is made before memory is short, and a line goes to the log sender's queue.
//!   The slots of the SENDs one `LIST_STOP_SOURCES` reply carries are held free
//!   by the main thread (`crate::headroom`).
//! - The main thread alone routes deaths. The teardown of a stopped process ends
//!   its threads with no kernel death post, so the stop thread posts the death
//!   to svcmgr's first death queue, under the instance's tag. While the main
//!   thread serves the instance's bootstrap rounds, and so drains no queue, it
//!   finds the stop on the board instead ([`is_stopped`]). When the queue is
//!   full, the drain that empties it resyncs, which finds the instance dead as
//!   it does for a kernel post the queue dropped (`resync_deaths` in
//!   `main.rs`).
//! - The stop thread's fault or exit by panic is svcmgr's death, as the main
//!   thread's is (docs/supervision.md § Core Set and System Death).

use std::os::seraph::thread::BuilderExt;
use std::sync::MutexGuard;
use std::time::Duration;

use ipc::gate::gate;
use ipc::recv_guard::{RecvFailureStage, RecvGuard};
use ipc::serve::{Reply, next_request};
use ipc::svcmgr_labels::StopOp;
use ipc::{IpcMessage, memmgr_errors, memmgr_labels, procmgr_errors, procmgr_labels};
use ipc::{stop_labels, svcmgr_errors, svcmgr_labels};
use svcmgr_defs::DeathTag;
use svcmgr_defs::board_lock::BoardLock;
use svcmgr_defs::stop::{ListCursor, StopFacts, core_role, stop_refusal};
use svcmgr_defs::stop_board::{Instance, Name, Refused, Service, Source, StopBoard};
use syscall::DeathEvent;

use crate::restart::caps_death;
use crate::service::{POLICY_NEVER, RestartRecipe, ServiceEntry};

/// Bytes of its stack the stop thread touches before its spawn returns, so its
/// list and stop paths fault no new stack page while memory is critical.
const STACK_TOUCH_BYTES: usize = 16 * 1024;

/// Rows the board first gets room for; each further room is twice the last.
const FIRST_ROWS: usize = 16;

/// How long the stop thread sleeps before it looks again whether the main
/// thread has had the board.
const GIVE_WAY: Duration = Duration::from_millis(1);

/// What the stop thread knows of the supervised services.
static BOARD: BoardLock<StopBoard> = BoardLock::new(StopBoard::new());

/// Whether the kernel shows `instance` dead.
fn dead(instance: &Instance) -> bool
{
    caps_death(instance.thread, instance.aspace).is_some()
}

// ── The main thread's side ──────────────────────────────────────────────────

/// Create the stop endpoint and start the stop thread on it, before any service
/// that takes the stop authority is launched, and return the endpoint, from
/// which svcmgr mints each such service's SEND
/// (`crate::restart::mint_stop_authority`). `None`, logged, when either
/// cannot be made: the stop authority would then reach no one, so svcmgr's
/// start has failed.
pub(crate) fn start(deaths: &death_set::DeathSet) -> Option<u64>
{
    // The first blocking park makes this thread's Notification; make it now, so
    // a wait for the board's lock while memory is critical takes none. Nothing
    // unparks this thread yet, so the park waits its 1 ms.
    std::thread::park_timeout(Duration::from_millis(1));
    let Some(endpoint) = std::os::seraph::create_endpoint()
    else
    {
        std::os::seraph::log!(error: "stop endpoint not created");
        return None;
    };
    let post = match deaths.post_cap()
    {
        Ok(post) => post,
        Err(e) =>
        {
            std::os::seraph::log!(error: "no death-queue POST for the stop thread, err={e}");
            return None;
        }
    };
    let spawned = std::thread::Builder::new()
        .name("stop".into())
        .spawn_backed::<STACK_TOUCH_BYTES, _, _>(move || serve(endpoint, post));
    if let Err(e) = spawned
    {
        std::os::seraph::log!(error: "stop thread not started: {e}");
        return None;
    }
    Some(endpoint)
}

/// Add the board's row of the service table's next slot; `false`, changing
/// nothing, when the heap cannot hold it. The memory is taken and freed with
/// the lock not held.
#[must_use]
pub(crate) fn add_row() -> bool
{
    let rows = {
        let mut board = BOARD.first();
        if board.push()
        {
            return true;
        }
        board.len()
    };
    let mut wider = Vec::new();
    if wider
        .try_reserve_exact(rows.saturating_mul(2).max(FIRST_ROWS))
        .is_err()
    {
        return false;
    }
    let mut board = BOARD.first();
    let old = board.widen(wider);
    let added = board.push();
    drop(board);
    drop(old);
    added
}

/// Record the service of slot `idx` on the board from its entry and recipe:
/// its name, whether the eligibility rule refuses it, and its stop-source
/// class. No instance of it is listed or stopped before [`publish`].
pub(crate) fn describe(idx: usize, svc: &ServiceEntry, recipe: &RestartRecipe)
{
    let facts = StopFacts {
        launched: svc.launched,
        restart_never: svc.restart_policy == POLICY_NEVER,
        critical: svc.system_critical,
        core_role: core_role(
            recipe.log_sink,
            recipe.debug_authority,
            recipe.stop_authority,
            recipe.entropy_authority,
            recipe.pmu_authority,
            recipe.reserve,
            recipe.shutdown_actuator,
            recipe.stop_source.is_some(),
        ),
        oom_stop: recipe.oom_stop,
    };
    // The parser bounds a recipe's name to what the board holds.
    let Some(name) = Name::new(svc.name_str())
    else
    {
        return;
    };
    BOARD.first().describe(
        idx,
        Service {
            name,
            refusal: stop_refusal(&facts),
            class: recipe.stop_source,
        },
    );
}

/// Put the running instance `tag` names, the one `svc` holds, on the board:
/// from here it is listed and can be stopped, in its bootstrap round too, which
/// then ends as one whose child died ([`is_stopped`]).
///
/// The caller leaves out the log sink's instance, whose kill must not wait for
/// the lock (`crate::restart::kill_hung_sink`). The stop thread needs no
/// instance of it: the rule refuses its stop whether it runs or not, since the
/// log sink is of the core set, and it is no stop source, having no endpoint
/// svcmgr made.
pub(crate) fn publish(tag: DeathTag, svc: &ServiceEntry)
{
    publish_instance(
        tag,
        Instance {
            number: tag.instance,
            process: svc.process_handle,
            thread: svc.thread_cap,
            aspace: svc.aspace_cap,
            node: svc.node_handle,
            endpoint: source_endpoint(svc.provided_endpoint, svc.stop_endpoint),
        },
    );
}

/// [`publish`], for a first launch, whose entry holds the instance only once
/// its bootstrap rounds are served.
pub(crate) fn publish_instance(tag: DeathTag, instance: Instance)
{
    BOARD.first().publish(tag.index(), instance);
}

/// Whether the instance `tag` names, which the main thread published and has not
/// withdrawn, was stopped. procmgr's teardown, after which the kernel shows the
/// instance dead, runs after its reply to the stop, with no bound, so the round
/// that serves the instance asks here too.
pub(crate) fn is_stopped(tag: DeathTag) -> bool
{
    !BOARD.first().holds(tag)
}

/// Take the instance whose process handle is `process_handle` off the board,
/// before the caller deletes a capability of it. When this returns, no call of
/// the stop thread names one.
pub(crate) fn withdraw(process_handle: u64)
{
    BOARD.first().withdraw(process_handle);
}

/// The endpoint a stop source is stopped on: its stop endpoint, apart from the
/// requests of its service endpoint, when its recipe has svcmgr make one.
pub(crate) const fn source_endpoint(provided_endpoint: u64, stop_endpoint: u64) -> u64
{
    if stop_endpoint == 0
    {
        provided_endpoint
    }
    else
    {
        stop_endpoint
    }
}

// ── The stop thread's side ──────────────────────────────────────────────────

/// The board, for the stop thread, once the main thread does not wait for it.
fn board() -> MutexGuard<'static, StopBoard>
{
    BOARD.yielding(|| std::thread::sleep(GIVE_WAY))
}

/// The stop thread: serve the stop endpoint `endpoint`, whose one receiver it
/// is, so it sends each reply with its next receive ([`Reply::new`]). `deaths`
/// is a `POST` copy of svcmgr's first death queue.
fn serve(endpoint: u64, deaths: u64) -> !
{
    // As the main thread does in [`start`].
    std::thread::park_timeout(Duration::from_millis(1));
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let mut reply = Reply::new();
    let mut receives = RecvGuard::new(log_recv_failure);
    loop
    {
        // SAFETY: ipc_buf is this thread's registered IPC buffer page.
        match unsafe { next_request(endpoint, &mut reply, ipc_buf) }
        {
            Ok(msg) =>
            {
                receives.on_success();
                dispatch(&msg, deaths, ipc_buf, &mut reply);
            }
            Err(e) => receives.on_failure(e),
        }
    }
}

/// Answer one request on the stop endpoint: the gate refuses what
/// `svcmgr_labels::STOP_TABLE` does not admit, its caps deleted; no admitted
/// request carries a cap.
fn dispatch(msg: &IpcMessage, deaths: u64, ipc_buf: *mut u64, reply: &mut Reply)
{
    let request = match gate(&svcmgr_labels::STOP_TABLE, msg)
    {
        Ok(request) => request,
        Err(refused) =>
        {
            reply.set(refused.reply());
            return;
        }
    };
    let word = request.word(0);
    match request.op()
    {
        StopOp::Stop => reply.set_status(stop(DeathTag::from_correlator(word), deaths, ipc_buf)),
        StopOp::List => list_candidates(ListCursor::new(word), ipc_buf, reply),
        StopOp::ListSources => list_sources(ListCursor::new(word), reply),
    }
}

/// Log a line of the stop thread, in its turn (`crate::log_turn`).
macro_rules! log_in_turn {
    ($($line:tt)*) => {{
        let turn = crate::log_turn::take();
        std::os::seraph::log!($($line)*);
        drop(turn);
    }};
}

/// `recv_pool::log_recv_failure`, in the stop thread's turn at logging.
fn log_recv_failure(stage: RecvFailureStage, err: i64)
{
    let _turn = crate::log_turn::take();
    recv_pool::log_recv_failure(stage, err);
}

/// Handle `stop_labels::STOP_CANDIDATE`: stop the service whose table slot and
/// instance `tag`, read from the request's key, names, and return the reply's
/// code.
///
/// In order: a key whose slot holds no service, or a service the rule refuses,
/// or that has no running instance, or whose instance is not the one running,
/// is `NO_CANDIDATE`; and, when memmgr or procmgr is down, so that the destroy
/// would not be answered, or procmgr does not destroy, `UNAVAILABLE`. Each
/// refusal is logged and changes nothing.
///
/// Otherwise svcmgr destroys the process through its handle
/// (`procmgr_labels::DESTROY_PROCESS`), takes it off the board, and posts its
/// death to `deaths` as `EXIT_KILLED`, for the main thread to route: the
/// restart policy and budget decide whether the service restarts. The reply is
/// `SUCCESS`, and does not wait for the restart. A death svcmgr has routed by
/// another post carries the same instance, and one of the two is dropped.
fn stop(tag: DeathTag, deaths: u64, ipc_buf: *mut u64) -> u64
{
    // The lock is held across the one call: the main thread deletes the handle
    // it names only once it has withdrawn it.
    let stopped = {
        let mut board = board();
        board.check(tag, dead).map(|(name, instance)| {
            let destroyed = destroy(instance.process, ipc_buf);
            if destroyed
            {
                board.stopped(tag);
            }
            (name, destroyed)
        })
    };
    match stopped
    {
        Ok((name, true)) =>
        {
            let death = DeathEvent {
                exit_reason: syscall_abi::EXIT_KILLED,
                correlator: tag.correlator(),
            };
            // A full queue drops the post, and the drain that empties it finds
            // the death by its resync.
            let _ = syscall::event_post_entry(deaths, death.into_entry());
            log_in_turn!(
                notice: "stop {}: stopped for a stop-authority holder",
                name.as_str()
            );
            stop_labels::SUCCESS
        }
        Ok((name, false)) =>
        {
            log_in_turn!(
                warn: "stop {} refused: procmgr did not destroy the process",
                name.as_str()
            );
            stop_labels::UNAVAILABLE
        }
        Err(refused) => refuse(tag, &refused),
    }
}

/// Destroy the process whose handle is `process`; whether procmgr did. The
/// caller holds procmgr alive, since the call blocks until procmgr answers.
fn destroy(process: u64, ipc_buf: *mut u64) -> bool
{
    let msg = IpcMessage::new(procmgr_labels::DESTROY_PROCESS);
    // SAFETY: ipc_buf is this thread's registered IPC buffer.
    let reply = unsafe { ipc::ipc_call(process, &msg, ipc_buf) };
    matches!(reply, Ok(r) if r.label == procmgr_errors::SUCCESS)
}

/// Log why the stop of `tag` is refused, and return the reply's code.
fn refuse(tag: DeathTag, refused: &Refused) -> u64
{
    match refused
    {
        Refused::NoService =>
        {
            log_in_turn!(
                warn: "stop of key {:#x} refused: no service in slot {}",
                tag.correlator(),
                tag.slot
            );
        }
        Refused::Rule(name, refusal) =>
        {
            log_in_turn!(
                warn: "stop {} refused: {}",
                name.as_str(),
                refusal.reason()
            );
        }
        Refused::NotRunning(name) =>
        {
            log_in_turn!(warn: "stop {} refused: not running", name.as_str());
        }
        Refused::InstanceGone(name, running) =>
        {
            log_in_turn!(
                warn: "stop {} refused: instance gone, asked={} running={running}",
                name.as_str(),
                tag.instance
            );
        }
        Refused::NotCallable(name) =>
        {
            log_in_turn!(
                warn: "stop {} refused: procmgr cannot be called",
                name.as_str()
            );
            return stop_labels::UNAVAILABLE;
        }
    }
    stop_labels::NO_CANDIDATE
}

/// The pages the budget node `node_handle` names and its subtree hold
/// (`memmgr_labels::NODE_QUERY_USAGE`, `data[2]`), or `None` when memmgr
/// refuses the query or the call fails. The caller holds memmgr alive, since
/// the call blocks until memmgr answers.
fn node_usage(node_handle: u64, ipc_buf: *mut u64) -> Option<u64>
{
    let msg = IpcMessage::new(memmgr_labels::NODE_QUERY_USAGE);
    // SAFETY: ipc_buf is this thread's registered IPC buffer.
    let reply = unsafe { ipc::ipc_call(node_handle, &msg, ipc_buf) }.ok()?;
    (reply.label == memmgr_errors::SUCCESS).then(|| reply.word(2))
}

/// The `SUCCESS` (`code`) reply of a page: the page's `count`, the `next`
/// cursor, the entries in `words` past the header, `per_entry` words each,
/// and `caps`.
fn page(
    code: u64,
    words: &mut [u64],
    count: usize,
    next: u64,
    per_entry: usize,
    caps: &[u64],
) -> IpcMessage
{
    let used = count.saturating_mul(per_entry).saturating_add(2);
    if let [count_word, next_word, ..] = words
    {
        *count_word = count as u64;
        *next_word = next;
    }
    let mut builder = IpcMessage::builder(code).words(0, words.get(..used).unwrap_or_default());
    for &cap in caps
    {
        builder = builder.cap(cap);
    }
    builder.build()
}

/// Handle `stop_labels::LIST_CANDIDATES`: one page of the services a stop
/// would stop now, from the slot cursor `cursor`, each with its key, rank
/// `RANK_SERVICE`, and subtree usage.
///
/// The usage is read from memmgr, so when memmgr or procmgr is down the reply
/// is `UNAVAILABLE`. Slots are examined in table order from the cursor, each
/// under the lock with its one call; a service is listed when a stop would stop
/// it (`StopBoard::candidate`) and its usage is read, and one whose usage memmgr
/// does not give is logged and left out. The page ends at
/// `stop_labels::LIST_CANDIDATES_PAGE` entries, or at the table's end, and
/// the reply's `data[1]` is the next call's cursor ([`ListCursor::next`]).
/// Slots are never reused, so a cursor names the same place for svcmgr's
/// lifetime.
fn list_candidates(cursor: ListCursor, ipc_buf: *mut u64, reply: &mut Reply)
{
    let len = {
        let board = board();
        if !board.core_alive(dead)
        {
            reply.set_status(stop_labels::UNAVAILABLE);
            return;
        }
        board.len()
    };
    let mut words = [0u64; syscall_abi::MSG_DATA_WORDS_MAX];
    let mut count = 0usize;
    let mut next = cursor.next(len);
    for slot in cursor.slots(len)
    {
        if count >= stop_labels::LIST_CANDIDATES_PAGE
        {
            next = cursor.next(slot);
            break;
        }
        let read = {
            let board = board();
            board
                .candidate(slot, dead)
                .map(|candidate| (candidate, node_usage(candidate.node, ipc_buf)))
        };
        let Some((candidate, pages)) = read
        else
        {
            continue;
        };
        let Some(pages) = pages
        else
        {
            log_in_turn!(
                warn: "list candidates: no usage for {}",
                candidate.name.as_str()
            );
            continue;
        };
        if stop_labels::pack_candidate(
            &mut words,
            count,
            candidate.tag.correlator(),
            stop_labels::RANK_SERVICE,
            pages,
            candidate.name.as_bytes(),
        )
        {
            count = count.saturating_add(1);
        }
    }
    reply.set(page(
        stop_labels::SUCCESS,
        &mut words,
        count,
        next,
        stop_labels::CANDIDATE_WORDS,
        &[],
    ));
}

/// The stop source of slot `slot`, when one runs there, with a SEND badged
/// `stop_labels::STOP_BADGE` on its endpoint, derived under the lock, so of the
/// endpoint the board names; `None` in its place when it cannot be derived.
fn source_send(slot: usize) -> Option<(Source, Option<u64>)>
{
    let board = board();
    let source = board.source(slot, dead)?;
    let send = syscall::cap_derive_badge(
        source.endpoint,
        syscall::RIGHTS_EP_SEND,
        stop_labels::STOP_BADGE,
    );
    drop(board);
    Some((source, send.ok()))
}

/// Handle `svcmgr_labels::LIST_STOP_SOURCES`: one page of the running
/// services whose recipes set `stop_source`, from the slot cursor
/// `cursor`, each with its class and, in the cap slot of its index, a SEND of
/// the stop kind on its stop endpoint when its recipe sets `stop_endpoint` and
/// on its service endpoint otherwise ([`source_send`]).
///
/// Slots are examined in table order from the cursor; a source whose SEND
/// svcmgr cannot derive is logged and left out. The page ends at
/// `svcmgr_labels::LIST_STOP_SOURCES_PAGE` entries, one per cap a message
/// carries, or at the table's end, and the reply's `data[1]` is the next
/// call's cursor ([`ListCursor::next`]). The reply moves each SEND out of
/// svcmgr's `CSpace`; a reply that does not deliver deletes them.
fn list_sources(cursor: ListCursor, reply: &mut Reply)
{
    let len = board().len();
    let mut words = [0u64; syscall_abi::MSG_DATA_WORDS_MAX];
    let mut caps = [0u64; svcmgr_labels::LIST_STOP_SOURCES_PAGE];
    let mut count = 0usize;
    let mut next = cursor.next(len);
    for slot in cursor.slots(len)
    {
        if count >= svcmgr_labels::LIST_STOP_SOURCES_PAGE
        {
            next = cursor.next(slot);
            break;
        }
        let Some((source, send)) = source_send(slot)
        else
        {
            continue;
        };
        let Some(send) = send
        else
        {
            log_in_turn!(
                warn: "list stop sources: no SEND for {}",
                source.name.as_str()
            );
            continue;
        };
        let packed = svcmgr_labels::pack_stop_source(
            &mut words,
            count,
            source.class.code(),
            source.name.as_bytes(),
        );
        match caps.get_mut(count)
        {
            Some(cap) if packed =>
            {
                *cap = send;
                count = count.saturating_add(1);
            }
            _ =>
            {
                let _ = syscall::cap_delete(send);
            }
        }
    }
    let sent = caps.get(..count).unwrap_or_default();
    reply.set_or_delete_caps(page(
        svcmgr_errors::SUCCESS,
        &mut words,
        count,
        next,
        svcmgr_labels::STOP_SOURCE_WORDS,
        sent,
    ));
}
