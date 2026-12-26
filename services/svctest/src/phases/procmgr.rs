// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/procmgr.rs

//! procmgr / `std::process::Command` surface.
//!
//! Hosts the child-mode entries `cwd_child_main` (spawned by
//! `command_cwd_inherit_phase`), `blobs_large_child_main` (spawned by
//! `command_blobs_large_phase`), `park_child_main` (spawned by
//! `command_from_spawned_thread_phase`), `undeliverable_reply_child_main`
//! (spawned by `procmgr_refusals_phase`), `busy_sibling_child_main` (spawned
//! by `procmgr_concurrent_spawn_phase`), and `logd_reclaim_child_main`
//! (spawned by `logd_death_forward_phase`).

use std::os::seraph::process::ChildExt;
use std::os::seraph::startup_info;
use std::time::Duration;

use syscall_abi::SyscallError;

use super::job_leader::JobLeader;
use crate::bootstrap::Caps;
use crate::ipc_util::gate::GateCheck;
use crate::runner::Phase;

/// The install path of the program most create requests here name.
pub(crate) const SPAWN_TARGET_PATH: &str = "/system/tests/fixtures/programs/spawn-target";

/// `head` followed by `rest`: the data words of a create request before its
/// name block.
pub(crate) fn with_head(head: u64, rest: &[u64]) -> Vec<u64>
{
    std::iter::once(head).chain(rest.iter().copied()).collect()
}

/// A create request labelled `label` carrying data words `words` (the
/// object's length first), then the name block for `name`, and `caps`.
pub(crate) fn create_request(label: u64, words: &[u64], name: &str, caps: &[u64])
-> ipc::IpcMessage
{
    let builder = ipc::IpcMessage::builder(label).words(0, words);
    let builder = ipc::procmgr_labels::with_create_name(builder, label, name.as_bytes())
        .expect("a create name is nonempty and within CREATE_NAME_MAX");
    caps.iter().fold(builder, |b, &cap| b.cap(cap)).build()
}

/// Send procmgr the [`create_request`] of these arguments through `target`
/// ([`crate::ipc_util::procmgr_call`]), and return its answer.
pub(crate) fn create_call(
    target: u64,
    label: u64,
    words: &[u64],
    name: &str,
    caps: &[u64],
) -> Result<ipc::IpcMessage, i64>
{
    let msg = create_request(label, words, name, caps);
    let reply = crate::ipc_util::procmgr_call(target, &msg);
    // Every cap the request carries is gone whatever the outcome: one the
    // call moved has a stale handle, whose delete fails, and one a failed
    // call or a refused transfer left here is freed (docs/ipc-design.md
    // § Message Format).
    for &cap in msg.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
    reply
}

/// [`create_call`] and assert procmgr replies `want`.
pub(crate) fn expect_create(
    target: u64,
    label: u64,
    words: &[u64],
    name: &str,
    caps: &[u64],
    want: u64,
    what: &str,
)
{
    let reply = create_call(target, label, words, name, caps)
        .unwrap_or_else(|e| panic!("{what}: ipc_call failed ({e})"));
    assert_eq!(reply.label, want, "{what}: procmgr replied {}", reply.label);
}

/// `spawn_phase` runs before the namespace cluster.
pub fn spawn_only() -> &'static [Phase]
{
    &[Phase {
        name: "spawn",
        run: spawn_phase,
    }]
}

/// The logd death-forward check, run just after [`spawn_only`].
pub fn logd_forward() -> &'static [Phase]
{
    &[Phase {
        name: "logd_death_forward",
        run: logd_death_forward_phase,
    }]
}

/// The log name [`logd_death_forward_phase`]'s child registers, by which the
/// phase finds the child's slot. No other process registers it. It holds a
/// forged `exit_reason` field, which logd's `reclaim:` line must carry inside
/// the quoted name, never as a field of its own.
const LOGD_RECLAIM_NAME: &[u8] = b"svctest-logd-reclaim exit_reason=0x0";

/// The code [`logd_death_forward_phase`]'s child exits with, which logd
/// reports as the exit reason of the child's retired slot. Nonzero, so the
/// check also sees that the forward carries the exit reason, not only the
/// badge.
const LOGD_RECLAIM_EXIT_CODE: i32 = 0x17;

/// Role token of [`logd_death_forward_phase`]'s child.
const LOGD_RECLAIM_ROLE: &str = "logd-reclaim-child";

/// Register [`LOGD_RECLAIM_NAME`], log under it, and exit with
/// [`LOGD_RECLAIM_EXIT_CODE`]. The registration is a synchronous call, so
/// logd holds the named slot before the child can exit.
///
/// Between the halves of one text line, [`LOGD_PARTIAL_TEXT`] then
/// [`LOGD_RESUMED_TEXT`], the child sends a malformed record, which logd must
/// refuse, and a record with a `code` field of [`LOGD_RECLAIM_EXIT_CODE`].
/// The phase reads the record from logd's history, and the text line whole
/// after it: a record leaves a sender's pending text line as it was. A
/// refused registration or record, or a failed send, panics, so the exit
/// code differs. Every send, the registration and the records among them, is
/// a raw stream message through [`logd_child_send`], since the std client
/// drops a send logd leaves unanswered without telling the child.
fn logd_reclaim_child_main() -> !
{
    use ipc::stream_labels::{
        LEVEL_INFO, RECORD_ACCEPTED, RECORD_REJECTED, STREAM_BYTES, STREAM_RECORD,
        STREAM_REGISTER_NAME, length_bits, level_bits,
    };

    let cap = std::os::seraph::log::acquire();
    let send = |id: u64, bytes: &[u8]| {
        let label = id | length_bits(bytes.len()) | level_bits(LEVEL_INFO);
        let msg = ipc::IpcMessage::builder(label).bytes(0, bytes).build();
        logd_child_send(cap, &msg, "logd_reclaim child").label
    };
    assert_eq!(
        send(STREAM_REGISTER_NAME, LOGD_RECLAIM_NAME),
        0,
        "logd_reclaim child: logd refused the name"
    );
    send(STREAM_BYTES, LOGD_PARTIAL_TEXT);
    // A message length of 5 with no message bytes after it.
    assert_eq!(
        send(STREAM_RECORD, &[5, 0]),
        RECORD_REJECTED,
        "logd_reclaim child: logd accepted a malformed record"
    );
    let mut record = ipc::log_record::RecordWriter::new(format_args!("logd-reclaim child exiting"));
    record.field("code", format_args!("{LOGD_RECLAIM_EXIT_CODE}"));
    assert_eq!(
        send(STREAM_RECORD, record.as_bytes()),
        RECORD_ACCEPTED,
        "logd_reclaim child: logd refused the code record"
    );
    send(STREAM_BYTES, LOGD_RESUMED_TEXT);
    std::process::exit(LOGD_RECLAIM_EXIT_CODE)
}

/// The first half of the text line [`logd_reclaim_child_main`] splits around
/// its records; the phase reads the line whole ([`LOGD_WHOLE_TEXT`]).
const LOGD_PARTIAL_TEXT: &[u8] = b"partial text ";

/// The second half, which ends the line.
const LOGD_RESUMED_TEXT: &[u8] = b"line resumed\n";

/// The text line logd retains from the two halves, without its newline.
const LOGD_WHOLE_TEXT: &[u8] = b"partial text line resumed";

/// The message of the child's record.
const LOGD_RECORD_MESSAGE: &[u8] = b"logd-reclaim child exiting";

/// Instances of [`LOGD_RECLAIM_NAME`] [`logd_death_forward_phase`] runs, one
/// after the other: the second shows that logd numbers a later instance of a
/// name apart from the first.
const LOGD_RECLAIM_CHILDREN: u32 = 2;

/// Spawn a child that registers [`LOGD_RECLAIM_NAME`] with logd and exits
/// with [`LOGD_RECLAIM_EXIT_CODE`], and assert that code; then a second
/// child the same, once the first's slot is retired. procmgr's teardown
/// forwards each death to logd's death queue (`forward_death_to_logd`), and
/// logd evicts the child's slot into its retired slots
/// (`services/logd/docs/ipc-interface.md` § Retired slots). Through the
/// `logd.query` seed the phase reads logd's slots (`QUERY_SLOTS`) until the
/// child's slot is retired by a death, then checks that each child's slot is
/// retired once, with exit reason [`LOGD_RECLAIM_EXIT_CODE`], that no live
/// slot keeps their name, and that logd numbered the children's instances of
/// the name 1 and 2, in the order they ran, as the console shows them
/// (`[name]`, `[name#2]`; `services/logd/docs/sinks.md` § The console
/// format): the phase runs on a logd whose table has numbered no instance of
/// the name. For each child it reads the child's history (`QUERY_HISTORY`),
/// newest first: the whole text line [`LOGD_WHOLE_TEXT`], then the record
/// with its `code` field, and nothing older, so logd retained neither the
/// malformed record nor a part of the split line. Last, a query on svctest's
/// own log cap, whose process badge carries no `LOG_QUERY_AUTHORITY`, must
/// be refused by logd's request gate for the missing right; it runs after the
/// eviction is seen, when logd, not init-logd, holds the endpoint.
pub fn logd_death_forward_phase(caps: &Caps)
{
    use ipc::gate::{Refusal, refusal_of};
    use ipc::log_query::slots_request;

    assert_ne!(caps.logd_query, 0, "logd_death_forward: no logd.query seed");
    let mut status = None;
    for children in 1..=LOGD_RECLAIM_CHILDREN
    {
        let exited = std::process::Command::new("/system/tests/svctest")
            .arg(LOGD_RECLAIM_ROLE)
            .status()
            .expect("logd_death_forward: spawn failed");
        assert_ne!(
            exited.code(),
            Some(LOGD_UNANSWERED_EXIT_CODE),
            "logd_death_forward: logd did not answer the child's send within {} ms",
            logd_call_bound_ms()
        );
        assert_eq!(
            exited.code(),
            Some(LOGD_RECLAIM_EXIT_CODE),
            "logd_death_forward: child exit code not propagated: {exited}"
        );
        status = Some(exited);

        let retired = logd_await_retired(caps.logd_query, children);
        let numbers: Vec<u32> = retired.iter().map(|&(_, instance)| instance).collect();
        assert!(
            numbers.iter().copied().eq(1..=children),
            "logd_death_forward: the children's retired slots are numbered {numbers:?}, not 1 \
             to {children}"
        );
        let newest = retired
            .iter()
            .find(|&&(_, instance)| instance == children)
            .map(|&(badge, _)| badge)
            .expect("logd_death_forward: no retired slot of the newest child");
        check_logd_history(&logd_history(caps.logd_query, Some(newest)));
    }

    let own = std::os::seraph::log::acquire();
    let denied = logd_query_call(own, &slots_request(None));
    assert_eq!(
        refusal_of(&denied),
        Some(Refusal::MissingRight),
        "logd_death_forward: a query without LOG_QUERY_AUTHORITY was not refused ({:#x})",
        denied.label
    );
    let status = status.expect("logd_death_forward: no child ran");
    std::os::seraph::log!(
        "logd_death_forward: children 1 to {LOGD_RECLAIM_CHILDREN} retired with their history, \
         status={status}"
    );
}

/// One logd query call on `cap`; a failed call panics.
pub(crate) fn logd_query_call(cap: u64, msg: &ipc::IpcMessage) -> ipc::IpcMessage
{
    try_logd_query_call(cap, msg).unwrap_or_else(|e| panic!("{e}"))
}

/// How long svctest waits for logd to answer one call: a query of
/// [`try_logd_query_call`], or a stream send of a child of svctest's
/// ([`logd_child_send`]). A served logd answers in milliseconds; one with no
/// receiver on the master endpoint, as while svcmgr restarts it, answers
/// none, and an unbounded call would hold svctest from its failure line and
/// its shutdown request. The bound svctest's log client gives a line
/// (`log::LOG_CALL_TIMEOUT_MS`). A test wait bound.
pub(crate) const LOGD_CALL_BOUND: Duration = Duration::from_millis(5000);

/// [`LOGD_CALL_BOUND`] in milliseconds, as `ipc::ipc_call_timeout` takes it.
pub(crate) fn logd_call_bound_ms() -> u32
{
    u32::try_from(LOGD_CALL_BOUND.as_millis()).unwrap_or(u32::MAX)
}

/// The code a child of svctest exits with when logd does not answer one of
/// its stream sends within [`LOGD_CALL_BOUND`] ([`logd_child_send`]).
pub(crate) const LOGD_UNANSWERED_EXIT_CODE: i32 = 0x3d;

/// One stream send of a child of svctest's to logd on `cap`, bounded by
/// [`LOGD_CALL_BOUND`]: the reply, or, unanswered, an exit with
/// [`LOGD_UNANSWERED_EXIT_CODE`], which the parent names. Any other failure
/// panics. `what` names the child in a failure.
pub(crate) fn logd_child_send(cap: u64, msg: &ipc::IpcMessage, what: &str) -> ipc::IpcMessage
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
    match unsafe { ipc::ipc_call_timeout(cap, msg, ipc_buf, logd_call_bound_ms()) }
    {
        Ok(reply) => reply,
        Err(e) if e == SyscallError::WouldBlock as i64 =>
        {
            std::process::exit(LOGD_UNANSWERED_EXIT_CODE)
        }
        Err(e) => panic!("{what}: log send failed ({e})"),
    }
}

/// One logd query call on `cap`, bounded by [`LOGD_CALL_BOUND`], or the
/// failure.
pub(crate) fn try_logd_query_call(
    cap: u64,
    msg: &ipc::IpcMessage,
) -> Result<ipc::IpcMessage, String>
{
    logd_query_call_quiet(cap, msg, logd_call_bound_ms()).map_err(|failure| failure.to_string())
}

/// [`try_logd_query_call`] bounded by `bound_ms`, with its failure as a
/// [`QueryFailure`], so it allocates nothing.
fn logd_query_call_quiet(
    cap: u64,
    msg: &ipc::IpcMessage,
    bound_ms: u32,
) -> Result<ipc::IpcMessage, QueryFailure>
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
    unsafe { ipc::ipc_call_timeout(cap, msg, ipc_buf, bound_ms) }.map_err(|err| {
        QueryFailure::Call {
            label: msg.label,
            err,
            bound_ms,
        }
    })
}

/// Why a logd query failed, or a walk of logd's history ended before its last
/// page. It holds no allocation, so a phase that reads logd while the pool
/// stands at the growth floor gets its failure without allocating; its
/// `Display` is the text the `String` forms of these reads return.
#[derive(Clone, Copy, Debug)]
pub(crate) enum QueryFailure
{
    /// The call with `label` failed with `err`, `WouldBlock` when logd did
    /// not answer it within its bound, `bound_ms`.
    Call
    {
        /// The query's label.
        label: u64,
        /// The call's error.
        err: i64,
        /// The call's bound in milliseconds.
        bound_ms: u32,
    },
    /// logd refused `QUERY_HISTORY` with this reply label.
    Refused(u64),
    /// A one-badge walk returned an entry of another badge's slot.
    OtherBadge,
    /// A page held no entry and said that more follow.
    EmptyPage,
}

impl core::fmt::Display for QueryFailure
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result
    {
        match *self
        {
            Self::Call {
                label,
                err,
                bound_ms,
            } if err == SyscallError::WouldBlock as i64 =>
            {
                write!(f, "logd query {label:#x} not answered within {bound_ms} ms")
            }
            Self::Call { label, err, .. } => write!(f, "logd query {label:#x} failed, err={err}"),
            Self::Refused(label) =>
            {
                write!(f, "logd_death_forward: QUERY_HISTORY refused ({label:#x})")
            }
            Self::OtherBadge => f.write_str("logd_death_forward: another badge's entry"),
            Self::EmptyPage => f.write_str("logd_death_forward: QUERY_HISTORY page empty but more"),
        }
    }
}

/// Every slot named [`LOGD_RECLAIM_NAME`], live or retired, as (badge, state,
/// exit reason, instance number).
fn logd_named_slots(query: u64) -> Vec<(u64, u8, u64, u32)>
{
    logd_slot_entries(query)
        .into_iter()
        .filter(|entry| entry.name() == LOGD_RECLAIM_NAME)
        .map(|entry| (entry.badge, entry.state, entry.exit_reason, entry.instance))
        .collect()
}

/// Every slot, live or retired, as (badge, state, exit reason, name), read
/// across every `QUERY_SLOTS` page.
pub(crate) fn logd_slots(query: u64) -> Vec<(u64, u8, u64, Vec<u8>)>
{
    logd_slot_entries(query)
        .into_iter()
        .map(|entry| {
            (
                entry.badge,
                entry.state,
                entry.exit_reason,
                entry.name().to_vec(),
            )
        })
        .collect()
}

/// Every slot entry, live or retired, read across every `QUERY_SLOTS` page.
fn logd_slot_entries(query: u64) -> Vec<ipc::log_query::SlotEntry>
{
    use ipc::log_query::{QUERY_OK, reply_more, reply_status, slot_entry, slots_request};

    let mut found = Vec::new();
    let mut after = None;
    loop
    {
        let reply = logd_query_call(query, &slots_request(after));
        assert_eq!(
            reply_status(reply.label),
            QUERY_OK,
            "logd_death_forward: QUERY_SLOTS refused ({:#x})",
            reply.label
        );
        let mut index = 0usize;
        while let Some(entry) = slot_entry(&reply, index)
        {
            after = Some(entry.cursor());
            found.push(entry);
            index = index
                .checked_add(1)
                .expect("QUERY_SLOTS entry count overflowed");
        }
        if !reply_more(reply.label)
        {
            return found;
        }
        assert!(
            index > 0,
            "logd_death_forward: QUERY_SLOTS page empty but more"
        );
    }
}

/// The slot serials of `badge`'s live slot and its retired slot, either
/// `None` when it has none, read across the `QUERY_SLOTS` pages without
/// allocating, or a failed or refused read.
fn try_logd_serials_of(query: u64, badge: u64) -> Result<[Option<u64>; 2], String>
{
    use ipc::log_query::{
        QUERY_OK, SLOT_LIVE, reply_more, reply_status, slot_entry, slots_request,
    };

    let mut serials = [None; 2];
    let mut after = None;
    loop
    {
        let reply = try_logd_query_call(query, &slots_request(after))?;
        if reply_status(reply.label) != QUERY_OK
        {
            return Err(format!(
                "logd_death_forward: QUERY_SLOTS refused ({:#x})",
                reply.label
            ));
        }
        let mut index = 0usize;
        while let Some(entry) = slot_entry(&reply, index)
        {
            if entry.badge == badge
                && let Some(slot) = serials.get_mut(usize::from(entry.state != SLOT_LIVE))
            {
                *slot = Some(entry.serial);
            }
            after = Some(entry.cursor());
            index = index
                .checked_add(1)
                .expect("QUERY_SLOTS entry count overflowed");
        }
        if !reply_more(reply.label) || index == 0
        {
            return Ok(serials);
        }
    }
}

/// Poll logd's slots until `children` slots of the children's name are
/// retired by a death, check that they are the slots of that name, each
/// retired with [`LOGD_RECLAIM_EXIT_CODE`], and return each one's badge and
/// instance number, by number.
fn logd_await_retired(query: u64, children: u32) -> Vec<(u64, u32)>
{
    use ipc::log_query::{SLOT_EVICTED_DEATH, SLOT_LIVE};

    const POLL_INTERVAL_MS: u64 = 10;
    // 30 s, as `init_cspace_released` polls: procmgr posts the death after
    // its teardown, and logd drains it on its next wake.
    const MAX_POLLS: u32 = 3000;

    let mut retired = false;
    for _ in 0..MAX_POLLS
    {
        let dead = logd_named_slots(query)
            .iter()
            .filter(|&&(_, state, _, _)| state == SLOT_EVICTED_DEATH)
            .count();
        if u32::try_from(dead).is_ok_and(|dead| dead >= children)
        {
            retired = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(POLL_INTERVAL_MS));
    }
    assert!(
        retired,
        "logd_death_forward: child's slot not evicted within the poll budget"
    );
    // A walk is no snapshot: the one that saw the retired slot may have read
    // the live slot on an earlier page, before logd retired it. Once retired,
    // the dead child's badge sends nothing more, so a fresh walk is stable.
    let found = logd_named_slots(query);
    assert!(
        u32::try_from(found.len()).is_ok_and(|n| n == children),
        "logd_death_forward: expected each child's one retired slot, found {found:?}"
    );
    assert!(
        !found.iter().any(|&(_, state, _, _)| state == SLOT_LIVE),
        "logd_death_forward: a live slot keeps the child's name"
    );
    for &(_, _, exit_reason, _) in &found
    {
        assert_eq!(
            exit_reason,
            u64::from(LOGD_RECLAIM_EXIT_CODE.unsigned_abs()),
            "logd_death_forward: retired slot carries exit reason {exit_reason:#x}"
        );
    }
    let mut retired: Vec<(u64, u32)> = found
        .iter()
        .map(|&(badge, _, _, instance)| (badge, instance))
        .collect();
    retired.sort_unstable_by_key(|&(_, instance)| instance);
    retired
}

/// The history of `badge`, or of every badge for `None`, newest first, as
/// (kind, bytes), read across every `QUERY_HISTORY` page.
pub(crate) fn logd_history(query: u64, badge: Option<u64>) -> Vec<(u8, Vec<u8>)>
{
    logd_history_with(query, badge, |entry| (entry.kind, entry.bytes.to_vec()))
}

/// The history of `badge`, or of every badge for `None`, newest first, each
/// entry as `map` gives it, read across every `QUERY_HISTORY` page.
pub(crate) fn logd_history_with<T>(
    query: u64,
    badge: Option<u64>,
    map: impl Fn(&ipc::log_query::HistoryEntryView<'_>) -> T,
) -> Vec<T>
{
    let mut history = Vec::new();
    logd_history_each(query, badge, |entry| {
        history.push(map(entry));
        true
    });
    history
}

/// Give each entry of the history of `badge`, or of every badge for `None`,
/// newest first, to `each`, across the `QUERY_HISTORY` pages, until `each`
/// returns `false` or the history ends. It allocates nothing, so a phase may
/// read the history while the pool stands at the growth floor.
pub(crate) fn logd_history_each(
    query: u64,
    badge: Option<u64>,
    each: impl FnMut(&ipc::log_query::HistoryEntryView<'_>) -> bool,
)
{
    try_logd_history_of(query, badge, each).unwrap_or_else(|e| panic!("{e}"));
}

/// [`logd_history_each`], but return a failed or refused read, an
/// unanswered one included ([`LOGD_CALL_BOUND`]), instead of panicking, so
/// a phase that polls a restarting logd can read it again.
pub(crate) fn try_logd_history_of(
    query: u64,
    badge: Option<u64>,
    each: impl FnMut(&ipc::log_query::HistoryEntryView<'_>) -> bool,
) -> Result<(), String>
{
    // An entry names its slot by serial: the badge's slots, live and retired,
    // are the ones a one-badge walk may return.
    let serials = match badge
    {
        Some(b) => Some(try_logd_serials_of(query, b)?),
        None => None,
    };
    walk_history(query, badge, serials, each)
}

/// Give each entry of the whole history, newest first, to `each`, as
/// [`logd_history_each`] does for `None`, but return a failed or refused
/// read instead of panicking, so a phase can judge it at a point of its own.
pub(crate) fn try_logd_history_each(
    query: u64,
    each: impl FnMut(&ipc::log_query::HistoryEntryView<'_>) -> bool,
) -> Result<(), String>
{
    walk_history(query, None, None, each)
}

/// The walk of [`logd_history_each`]: the history of `badge`, whose entries
/// must name one of `serials` when it is given, or of every badge for `None`.
fn walk_history(
    query: u64,
    badge: Option<u64>,
    serials: Option<[Option<u64>; 2]>,
    each: impl FnMut(&ipc::log_query::HistoryEntryView<'_>) -> bool,
) -> Result<(), String>
{
    walk_history_quiet(query, badge, serials, logd_call_bound_ms(), each)
        .map_err(|failure| failure.to_string())
}

/// [`try_logd_history_each`], each call bounded by `bound_ms`, with its
/// failure as a [`QueryFailure`]: it allocates nothing, on a failure too, so
/// a phase may poll a restarting logd with it while the pool stands at the
/// growth floor.
pub(crate) fn logd_history_quiet(
    query: u64,
    bound_ms: u32,
    each: impl FnMut(&ipc::log_query::HistoryEntryView<'_>) -> bool,
) -> Result<(), QueryFailure>
{
    walk_history_quiet(query, None, None, bound_ms, each)
}

/// [`walk_history`], each call bounded by `bound_ms`, with its failure as a
/// [`QueryFailure`].
fn walk_history_quiet(
    query: u64,
    badge: Option<u64>,
    serials: Option<[Option<u64>; 2]>,
    bound_ms: u32,
    mut each: impl FnMut(&ipc::log_query::HistoryEntryView<'_>) -> bool,
) -> Result<(), QueryFailure>
{
    use ipc::log_query::{
        HistoryEntries, HistoryRequest, QUERY_OK, Walk, reply_more, reply_status,
    };

    let mut req = HistoryRequest {
        badge,
        ..HistoryRequest::default()
    };
    loop
    {
        let reply = logd_query_call_quiet(query, &req.message(), bound_ms)?;
        if reply_status(reply.label) != QUERY_OK
        {
            return Err(QueryFailure::Refused(reply.label));
        }
        let mut read = false;
        for entry in HistoryEntries::new(&reply)
        {
            if !serials.is_none_or(|s| s.contains(&Some(entry.serial)))
            {
                return Err(QueryFailure::OtherBadge);
            }
            if !each(&entry)
            {
                return Ok(());
            }
            read = true;
            req.walk = Walk::Down {
                before: Some(entry.seq),
            };
        }
        if !reply_more(reply.label)
        {
            return Ok(());
        }
        if !read
        {
            return Err(QueryFailure::EmptyPage);
        }
    }
}

/// Check the child's history, newest first: exactly the whole text line
/// [`LOGD_WHOLE_TEXT`], then the record [`LOGD_RECORD_MESSAGE`] with its
/// `code` field.
fn check_logd_history(history: &[(u8, Vec<u8>)])
{
    use ipc::log_query::{ENTRY_RECORD, ENTRY_TEXT};

    let [(text_kind, text), (record_kind, record)] = history
    else
    {
        panic!(
            "logd_death_forward: expected the child's text line and record, found {} entries",
            history.len()
        );
    };
    assert_eq!(
        *text_kind, ENTRY_TEXT,
        "logd_death_forward: newest entry is not text"
    );
    assert_eq!(
        text.as_slice(),
        LOGD_WHOLE_TEXT,
        "logd_death_forward: text line not retained whole"
    );
    assert_eq!(
        *record_kind, ENTRY_RECORD,
        "logd_death_forward: older entry is not a record"
    );
    let record = ipc::log_record::Record::decode(record)
        .unwrap_or_else(|e| panic!("logd_death_forward: retained record does not decode ({e:?})"));
    assert_eq!(
        record.message(),
        LOGD_RECORD_MESSAGE,
        "logd_death_forward: record message"
    );
    let fields: Vec<(&[u8], &[u8])> = record.fields().map(|f| (f.key, f.value)).collect();
    assert_eq!(
        fields,
        [(&b"code"[..], &b"23"[..])],
        "logd_death_forward: record fields"
    );
}

/// The init-reap release check. Registered late (see [`super::all`]) so
/// init's reap has almost always run; the phase polls for it in any case.
pub fn init_reap() -> &'static [Phase]
{
    &[Phase {
        name: "init_cspace_released",
        run: init_cspace_released_phase,
    }]
}

/// Wait for init's reap, then assert that it released init's `CSpace`:
/// procmgr's release probe, an endpoint it moved into init's `CSpace` just
/// before deleting its last cap on that `CSpace`, must have been freed with
/// it (`QUERY_INIT_REAP` reports `INIT_REAP_PROBE_RELEASED`; see
/// `services/procmgr/docs/ipc-interface.md` § `QUERY_INIT_REAP`). A kernel
/// that kept init's `CSpace` alive past its last capability reports
/// `INIT_REAP_PROBE_HELD`. The reap waits for init-logd's exit after
/// real-logd's handover, which races svctest's startup, so the phase polls.
pub fn init_cspace_released_phase(_: &Caps)
{
    use ipc::{IpcMessage, procmgr_errors, procmgr_labels};

    const POLL_INTERVAL_MS: u64 = 10;
    // 30 s: far past the handover on every CI cell, short enough to fail
    // rather than hang when the reap never runs.
    const MAX_POLLS: u32 = 3000;

    let procmgr = startup_info().procmgr_endpoint;
    let query = IpcMessage::builder(procmgr_labels::QUERY_INIT_REAP).build();
    for _ in 0..MAX_POLLS
    {
        // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
        let reply = unsafe { ipc::ipc_call(procmgr, &query, std::os::seraph::current_ipc_buf()) }
            .unwrap_or_else(|e| panic!("QUERY_INIT_REAP: ipc_call failed ({e})"));
        assert_eq!(
            reply.label,
            procmgr_errors::SUCCESS,
            "QUERY_INIT_REAP: procmgr replied {}",
            reply.label
        );
        if reply.word(0) != 0
        {
            assert_eq!(
                reply.word(1),
                procmgr_labels::INIT_REAP_PROBE_RELEASED,
                "init's CSpace was not released at its reap (probe outcome {})",
                reply.word(1)
            );
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(POLL_INTERVAL_MS));
    }
    panic!("init_cspace_released: init's reap did not run within the poll budget");
}

/// `command_*`, `stdio_file_unsupported`, `procmgr_refusals`, `crash_endpoint`,
/// `procmgr_dma_hold`, `create_process_verifies_module`, and `death_queue_growth` run after the
/// namespace cluster has established attenuation invariants.
pub fn command_phases() -> &'static [Phase]
{
    &[
        Phase {
            name: "command_cwd_inherit",
            run: command_cwd_inherit_phase,
        },
        Phase {
            name: "command_cwd_missing",
            run: command_cwd_missing_phase,
        },
        Phase {
            name: "command_invalid_elf_loop",
            run: command_invalid_elf_loop_phase,
        },
        Phase {
            name: "command_blobs_large",
            run: command_blobs_large_phase,
        },
        Phase {
            name: "command_non_utf8_refused",
            run: command_non_utf8_refused_phase,
        },
        Phase {
            name: "command_from_spawned_thread",
            run: command_from_spawned_thread_phase,
        },
        Phase {
            name: "stdio_file_unsupported",
            run: stdio_file_unsupported_phase,
        },
        Phase {
            name: "procmgr_refusals",
            run: procmgr_refusals_phase,
        },
        Phase {
            name: "procmgr_program_narrowing",
            run: procmgr_program_narrowing_phase,
        },
        Phase {
            name: "crash_endpoint",
            run: super::crash::crash_endpoint_phase,
        },
        Phase {
            name: "procmgr_dma_hold",
            run: procmgr_dma_hold_phase,
        },
        Phase {
            name: "create_process_verifies_module",
            run: create_process_verifies_module_phase,
        },
        Phase {
            name: "create_from_file_refuses_wrong_name",
            run: create_from_file_refuses_wrong_name_phase,
        },
        Phase {
            name: "procmgr_release_refusals",
            run: procmgr_release_refusals_phase,
        },
        Phase {
            name: "death_queue_growth",
            run: death_queue_growth_phase,
        },
    ]
}

/// `procmgr_concurrent_spawn`, a member of the concurrent group
/// (`super::CONCURRENT`): its wait is procmgr's bound on the stalled creates.
pub fn concurrent_spawn() -> &'static [Phase]
{
    &[Phase {
        name: "procmgr_concurrent_spawn",
        run: procmgr_concurrent_spawn_phase,
    }]
}

/// Child-mode dispatch for argv tokens this module owns. Matching
/// arms diverge: each child function exits through `std::process::exit`,
/// except `park-child`'s, which parks until its spawner tears it down. On
/// a miss control returns to the caller.
pub fn reentry_main(role: &str)
{
    if role == "cwd-child"
    {
        cwd_child_main();
    }
    if role == BLOBS_LARGE_ROLE
    {
        blobs_large_child_main();
    }
    if role == PARK_ROLE
    {
        park_child_main();
    }
    if role == UNDELIVERABLE_ROLE
    {
        undeliverable_reply_child_main();
    }
    if role == BUSY_SIBLING_ROLE
    {
        busy_sibling_child_main();
    }
    if role == LOGD_RECLAIM_ROLE
    {
        logd_reclaim_child_main();
    }
}

/// Children [`death_queue_growth_phase`] holds alive at once. procmgr binds
/// two death observers per live process on its death queues, the first of
/// which holds `FIRST_POOL_OBSERVERS` nodes: half that many children take the
/// whole pool, and svctest's own two nodes, live while the phase runs, push
/// the binds into a further queue whatever else is live.
const GROWTH_CHILDREN: usize = process_table::death_queues::FIRST_POOL_OBSERVERS as usize / 2;

/// Hold [`GROWTH_CHILDREN`] children alive at once, so procmgr's death
/// binds outgrow its first death queue's pool, then let each exit and check
/// its clean exit and procmgr's `QUERY_PROCESS` answer (`EXITED`, reason 0).
/// Each child is `/system/tests/fixtures/programs/stdiotest`, blocked on its piped stdin until the
/// phase writes a line to it. A procmgr whose pool did not grow refuses the
/// spawns past it. The phase cannot observe which queue a bind landed on, so
/// it tests growth only while [`GROWTH_CHILDREN`] follows procmgr's pool.
pub fn death_queue_growth_phase(_: &Caps)
{
    use std::io::{Read, Write};
    use std::process::{Command, Stdio};

    let mut children = Vec::with_capacity(GROWTH_CHILDREN);
    for i in 0..GROWTH_CHILDREN
    {
        let child = Command::new("/system/tests/fixtures/programs/stdiotest")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| {
                panic!("death_queue_growth: spawn {i} of {GROWTH_CHILDREN} failed: {e}")
            });
        children.push(child);
    }
    for child in &mut children
    {
        assert!(
            child
                .try_wait()
                .expect("death_queue_growth: try_wait failed")
                .is_none(),
            "death_queue_growth: a child exited before its stdin was written"
        );
    }
    std::os::seraph::log!("death_queue_growth: {GROWTH_CHILDREN} children alive at once");

    for mut child in children
    {
        child
            .stdin
            .take()
            .expect("piped child must have stdin handle")
            .write_all(b"x\n")
            .expect("death_queue_growth: write to stdin failed");
        let mut out = String::new();
        child
            .stdout
            .take()
            .expect("piped child must have stdout handle")
            .read_to_string(&mut out)
            .expect("death_queue_growth: read stdout failed");
        assert!(
            out.contains("PASS"),
            "death_queue_growth: child stdout missing PASS: {out:?}"
        );
        let status = child.wait().expect("death_queue_growth: wait failed");
        assert!(
            status.success(),
            "death_queue_growth: child did not exit cleanly: {status}"
        );
        let query = ipc::IpcMessage::new(ipc::procmgr_labels::QUERY_PROCESS);
        // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
        let reply = unsafe {
            ipc::ipc_call(
                child.process_handle(),
                &query,
                std::os::seraph::current_ipc_buf(),
            )
        }
        .expect("death_queue_growth: QUERY_PROCESS call failed");
        assert_eq!(
            (reply.label, reply.word(0), reply.word(1)),
            (
                ipc::procmgr_errors::SUCCESS,
                ipc::procmgr_process_state::EXITED,
                0
            ),
            "death_queue_growth: QUERY_PROCESS after wait"
        );
    }
    std::os::seraph::log!("death_queue_growth: every child exited cleanly");
}

/// argv[1] of a child that parks until it is torn down; the
/// `command_from_spawned_thread` cells kill and drop it.
const PARK_ROLE: &str = "park-child";

fn park_child_main() -> !
{
    loop
    {
        std::thread::park();
    }
}

fn cwd_child_main() -> !
{
    if std::os::seraph::current_dir_cap() == 0
    {
        std::process::exit(4);
    }
    match std::fs::File::open("test.txt")
    {
        Ok(_) => std::process::exit(0),
        Err(_) => std::process::exit(5),
    }
}

pub fn spawn_phase(_: &Caps)
{
    use std::process::Command;

    let mut child = Command::new("/system/tests/fixtures/programs/spawn-target")
        .arg("one")
        .arg("two")
        .env("SPAWNED_BY", "svctest")
        .spawn()
        .expect("spawn /system/tests/fixtures/programs/spawn-target failed");

    let id = child.process_handle();
    std::os::seraph::log!("spawned /system/tests/fixtures/programs/spawn-target handle={id}");

    {
        let ipc_buf = std::os::seraph::current_ipc_buf();
        let id = child.process_handle();
        let query = ipc::IpcMessage::new(ipc::procmgr_labels::QUERY_PROCESS);
        // SAFETY: `ipc_buf` is the kernel-registered IPC buffer page.
        let reply =
            unsafe { ipc::ipc_call(id, &query, ipc_buf) }.expect("QUERY_PROCESS call failed");
        assert_eq!(
            reply.label,
            ipc::procmgr_errors::SUCCESS,
            "QUERY_PROCESS non-success label"
        );
        let state = reply.word(0);
        let exit_reason = reply.word(1);
        match state
        {
            s if s == ipc::procmgr_process_state::ALIVE =>
            {
                assert_eq!(exit_reason, 0, "ALIVE process must report exit_reason=0");
            }
            s if s == ipc::procmgr_process_state::EXITED =>
            {
                assert_eq!(
                    exit_reason, 0,
                    "clean child must report exit_reason=0, got {exit_reason:#x}"
                );
            }
            other => panic!("expected ALIVE or EXITED, got {other}"),
        }
        std::os::seraph::log!("spawn: query_process before the wait, state={state}");
    }

    let status = child.wait().expect("child wait failed");
    std::os::seraph::log!("spawn: child exited: {status}");
    assert!(
        status.success(),
        "child /system/tests/fixtures/programs/spawn-target did not exit cleanly: {status}"
    );

    let again = child.try_wait().expect("try_wait after wait failed");
    assert!(
        again.is_some(),
        "try_wait after wait must surface cached status"
    );
    std::os::seraph::log!("spawn: try_wait passed");

    {
        let ipc_buf = std::os::seraph::current_ipc_buf();
        let query = ipc::IpcMessage::new(ipc::procmgr_labels::QUERY_PROCESS);
        // SAFETY: `ipc_buf` is the kernel-registered IPC buffer page.
        let reply =
            unsafe { ipc::ipc_call(id, &query, ipc_buf) }.expect("QUERY_PROCESS call failed");
        assert_eq!(
            reply.label,
            ipc::procmgr_errors::SUCCESS,
            "QUERY_PROCESS non-success label after auto-reap"
        );
        let state = reply.word(0);
        let exit_reason = reply.word(1);
        assert_eq!(
            state,
            ipc::procmgr_process_state::EXITED,
            "expected EXITED after auto-reap, got {state}"
        );
        assert_eq!(
            exit_reason, 0,
            "clean child must report exit_reason=0, got {exit_reason:#x}"
        );
        std::os::seraph::log!("spawn: auto_reap passed");
    }
}

pub fn command_cwd_inherit_phase(_: &Caps)
{
    use std::process::Command;

    let mut child = Command::new("/system/tests/svctest")
        .arg("cwd-child")
        .current_dir("/system/tests/data")
        .spawn()
        .expect("Command::cwd(/system/tests/data) must spawn cleanly");
    let status = child.wait().expect("wait on cwd-inherit child failed");
    let code = status.code().unwrap_or(-1);
    assert_eq!(
        code, 0,
        "cwd-inherit child exit code {code}: \
         4=current_dir_cap zero, 5=relative open failed (see cwd_child_main)"
    );
}

pub fn command_cwd_missing_phase(_: &Caps)
{
    use std::process::Command;

    let err = Command::new("/system/tests/svctest")
        .arg("cwd-child")
        .current_dir("/this/does/not/exist")
        .spawn()
        .expect_err("Command::cwd on unreachable path must fail");
    assert_eq!(
        err.kind(),
        std::io::ErrorKind::NotFound,
        "expected NotFound from cwd walk failure, got {err:?}",
    );
}

pub fn command_invalid_elf_loop_phase(_: &Caps)
{
    use std::process::Command;

    for i in 0..16
    {
        let err = Command::new("/system/tests/data/test.txt")
            .spawn()
            .expect_err("spawning a non-ELF path must fail");
        let _ = i;
        let _ = err;
    }

    let mut child = Command::new("/system/tests/fixtures/programs/spawn-target")
        .spawn()
        .expect("legitimate spawn after invalid-ELF loop failed");
    let status = child
        .wait()
        .expect("wait on spawn-target after loop failed");
    assert_eq!(
        status.code().unwrap_or(-1),
        0,
        "spawn-target after invalid-ELF loop exited non-zero",
    );
}

/// Fixture the blob cells spawn: svctest itself, re-entered through
/// [`reentry_main`] as [`BLOBS_LARGE_ROLE`] so the child can check what
/// reached it. Its path is argv[0] on the wire.
const BLOB_FIXTURE: &str = "/system/tests/svctest";
/// argv[1] of the large-blob cell's child; dispatches to
/// `blobs_large_child_main`.
const BLOBS_LARGE_ROLE: &str = "blobs-large-child";
/// Bytes of the one long argv token, 3 MiB: past the 512 pages a child's
/// seed page-table pool covers (so procmgr funds the child's page tables for
/// the region), across many of procmgr's and the spawner's 64-page copy
/// windows, and far past the 256 B a whole argv blob once had.
const BLOBS_FILLER_BYTES: usize = 3 << 20;
/// Short argv tokens after the long one, past the 255 an 8-bit count field
/// once held.
const BLOBS_EXTRA_ARGS: usize = 300;
/// Bytes of the value of the long env entry, `K`.
const BLOBS_ENV_VALUE_BYTES: usize = 5000;
/// Short env entries beside `K`, past the 255 an 8-bit count field once held.
const BLOBS_EXTRA_ENVS: usize = 260;
/// Exit code of the large-blob child when argv is not what the parent packed.
const BLOBS_CHILD_BAD_ARGV: i32 = 6;
/// Exit code of the large-blob child when env is not what the parent packed.
const BLOBS_CHILD_BAD_ENV: i32 = 7;

/// The argv the large-blob child must see, argv[0] first: about 3 MiB in
/// 303 strings.
fn blobs_large_args() -> Vec<String>
{
    let mut args = vec![
        String::from(BLOB_FIXTURE),
        String::from(BLOBS_LARGE_ROLE),
        "a".repeat(BLOBS_FILLER_BYTES),
    ];
    args.extend((0..BLOBS_EXTRA_ARGS).map(|i| format!("t{i}")));
    args
}

/// The env the large-blob child must see, sorted by key: about 7 KiB in 261
/// entries.
fn blobs_large_env() -> Vec<(String, String)>
{
    let mut env: Vec<(String, String)> = (0..BLOBS_EXTRA_ENVS)
        .map(|i| (format!("E{i:03}"), i.to_string()))
        .collect();
    env.push((String::from("K"), "v".repeat(BLOBS_ENV_VALUE_BYTES)));
    env.sort();
    env
}

/// Child main of the large-blob cell. Exits `0` only when argv and env
/// reproduce, entry for entry, what [`command_blobs_large_phase`] packed; a
/// blob procmgr truncated or degraded would otherwise still look like a
/// clean exit to the parent.
fn blobs_large_child_main() -> !
{
    let args: Vec<String> = std::env::args().collect();
    if args != blobs_large_args()
    {
        let lens: Vec<usize> = args.iter().map(String::len).take(4).collect();
        std::os::seraph::log!(
            "blobs-large-child: argv mismatch, {} tokens, first lengths {lens:?}",
            args.len()
        );
        std::process::exit(BLOBS_CHILD_BAD_ARGV);
    }
    let mut vars: Vec<(String, String)> = std::env::vars().collect();
    vars.sort();
    if vars != blobs_large_env()
    {
        std::os::seraph::log!("blobs-large-child: env mismatch, {} entries", vars.len());
        std::process::exit(BLOBS_CHILD_BAD_ENV);
    }
    std::process::exit(0);
}

/// argv and env far past the 256 B per blob and 255 strings per count that
/// once rode inline in the create message: `Command::spawn` packs them into a
/// Memory cap, procmgr copies them into the child's argv/env region, and the
/// child (`blobs_large_child_main`) must see both intact — it exits
/// [`BLOBS_CHILD_BAD_ARGV`] or [`BLOBS_CHILD_BAD_ENV`] when either was
/// degraded or truncated on the way. `env_clear` keeps svctest's own
/// `SERAPH_*` entries out of the comparison.
pub fn command_blobs_large_phase(_: &Caps)
{
    let mut child = std::process::Command::new(BLOB_FIXTURE)
        .args(blobs_large_args().iter().skip(1))
        .env_clear()
        .envs(blobs_large_env())
        .spawn()
        .expect("argv and env past the former inline limits must spawn");
    let status = child.wait().expect("wait on the large-blob child failed");
    assert_eq!(
        status.code(),
        Some(0),
        "large-blob child exit {status}: {BLOBS_CHILD_BAD_ARGV}=argv mismatch, \
         {BLOBS_CHILD_BAD_ENV}=env mismatch (see blobs_large_child_main)"
    );
}

/// The process ABI defines argv and env as UTF-8 strings, so std refuses a
/// non-UTF-8 argument or env value with `InvalidInput` before any child is
/// created.
pub fn command_non_utf8_refused_phase(_: &Caps)
{
    // SAFETY: safe Rust cannot build a non-UTF-8 `OsString` here, since
    // `std::os::seraph` offers no `OsStringExt::from_vec`. This target's
    // `OsStr` uses std's byte-string encoding, which accepts every byte
    // sequence, so `[0xFF]` is a validly encoded `OsStr` on it.
    let invalid = unsafe { std::ffi::OsString::from_encoded_bytes_unchecked(vec![0xFF]) };

    let err = std::process::Command::new(BLOB_FIXTURE)
        .arg(&invalid)
        .spawn()
        .expect_err("a non-UTF-8 argument must not spawn");
    assert_eq!(
        err.kind(),
        std::io::ErrorKind::InvalidInput,
        "a non-UTF-8 argument must surface as InvalidInput, got {err:?}"
    );

    let err = std::process::Command::new(BLOB_FIXTURE)
        .env("SVCTEST_NON_UTF8", &invalid)
        .spawn()
        .expect_err("a non-UTF-8 env value must not spawn");
    assert_eq!(
        err.kind(),
        std::io::ErrorKind::InvalidInput,
        "a non-UTF-8 env value must surface as InvalidInput, got {err:?}"
    );
}

/// `Command::spawn`, `Child::kill`, and dropping an unwaited `Child` each
/// call procmgr through the calling thread's IPC buffer, so all three must
/// work from a spawned thread as from main. The kill and drop cells use an
/// unpiped child, which has no death bridge to tear it down instead, and
/// check through procmgr that the child is gone.
pub fn command_from_spawned_thread_phase(_: &Caps)
{
    use ipc::procmgr_process_state::EXITED;
    use std::process::Command;

    let spawner = std::thread::Builder::new()
        .name("command_spawner".into())
        .spawn(|| {
            let output = Command::new("/system/tests/fixtures/programs/spawn-target")
                .output()
                .expect("Command::output from a spawned thread failed");
            assert!(
                output.status.success(),
                "spawn-target spawned from a thread did not exit cleanly: {}",
                output.status
            );
            assert!(
                !output.stdout.is_empty(),
                "spawn-target spawned from a thread produced no stdout"
            );

            let mut child = Command::new("/system/tests/svctest")
                .arg(PARK_ROLE)
                .spawn()
                .expect("spawning the park child to kill failed");
            child
                .kill()
                .expect("Child::kill from a spawned thread failed");
            let status = child.wait().expect("wait on the killed park child failed");
            assert_eq!(
                status.to_string(),
                "killed",
                "a killed child must report killed, got {status}"
            );
            // `Child::kill` sends `DESTROY_PROCESS`, which records the exit:
            // the parked child answers `EXITED` with `EXIT_KILLED`.
            let (state, reason) = process_state_and_reason(child.process_handle());
            assert_eq!(
                (state, reason),
                (EXITED, syscall_abi::EXIT_KILLED),
                "Child::kill from a spawned thread left the child in state {state} (reason {reason:#x})"
            );

            let unwaited = Command::new("/system/tests/svctest")
                .arg(PARK_ROLE)
                .spawn()
                .expect("spawning the park child to drop failed");
            let handle = syscall::cap_derive(unwaited.process_handle(), syscall::RIGHTS_ALL)
                .expect("copying the unwaited child's process handle failed");
            // Dropping an unwaited `Child` destroys it (`DESTROY_PROCESS`),
            // which records the exit as the kill cell's does.
            drop(unwaited);
            let (state, reason) = process_state_and_reason(handle);
            let _ = syscall::cap_delete(handle);
            assert_eq!(
                (state, reason),
                (EXITED, syscall_abi::EXIT_KILLED),
                "dropping an unwaited Child on a spawned thread left the child in state {state} (reason {reason:#x})"
            );
        })
        .expect("command_from_spawned_thread spawn failed");
    spawner
        .join()
        .expect("command_from_spawned_thread child panicked");
}

/// The `procmgr_process_state` value and exit reason procmgr reports for the
/// process behind `handle`, asked through the calling thread's IPC buffer.
/// After a destroy or reap procmgr still answers on the handle, with
/// `EXITED` while it holds the exit record (the recent-exit window, best
/// effort) and `UNKNOWN` after, so a failed call or a refusal is a test
/// failure, not a sign the process is gone.
fn process_state_and_reason(handle: u64) -> (u64, u64)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let query = ipc::IpcMessage::new(ipc::procmgr_labels::QUERY_PROCESS);
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(handle, &query, ipc_buf) }
        .expect("QUERY_PROCESS on the child's process handle failed");
    assert_eq!(
        reply.label,
        ipc::procmgr_errors::SUCCESS,
        "QUERY_PROCESS refused the child's process handle"
    );
    (reply.word(0), reply.word(1))
}

pub fn stdio_file_unsupported_phase(_: &Caps)
{
    use std::fs::File;
    use std::io::ErrorKind;
    use std::process::{Command, Stdio};

    let file = File::open("/system/tests/data/test.txt")
        .expect("open /system/tests/data/test.txt for stdio probe");
    let err = Command::new("/system/tests/fixtures/programs/spawn-target")
        .stdout(Stdio::from(file))
        .spawn()
        .expect_err("Stdio::from(File) must surface as Unsupported on seraph");
    assert_eq!(
        err.kind(),
        ErrorKind::Unsupported,
        "Stdio::from(File) spawn error must be Unsupported, got {err:?}"
    );
}

/// Rounds of each refused request in [`procmgr_refusals_phase`]: the phase
/// repeats every request, as a client flooding procmgr would.
const REFUSAL_ROUNDS: usize = 16;

/// Threads that spawn at once in [`procmgr_concurrent_spawn_phase`].
const CONCURRENT_SPAWNERS: usize = 4;

/// Spawns each of those threads makes, one after another.
const SPAWNS_PER_THREAD: usize = 3;

/// The size the stalled create names for its file: any nonzero size, since
/// procmgr opens the file before it reads the size.
pub(super) const STALLED_FILE_SIZE: u64 = 4096;

/// argv[1] of [`procmgr_concurrent_spawn_phase`]'s second sender; see
/// [`busy_sibling_child_main`].
const BUSY_SIBLING_ROLE: &str = "busy-sibling-child";

/// How long a request [`procmgr_concurrent_spawn_phase`] expects procmgr to
/// admit may go on being refused `BUSY` before the phase fails it. Other
/// processes' requests can fill procmgr's total for a moment; a refusal by
/// svctest's own held request lasts as long as the phase holds it, which is
/// longer. A test wait bound: it limits only how long a wrong refusal takes
/// to fail the phase.
const ADMIT_WAIT: Duration = Duration::from_secs(5);

/// procmgr serves at most one request per sender that waits on a server the
/// sender chose, at most one per process tree of the senders other than the
/// fatal services, and a few in all, and refuses one past the bound `BUSY`,
/// carrying back the request's caps (services/procmgr/docs/ipc-interface.md
/// § Requests that wait on a sender's server). A thread of svctest serves an
/// endpoint whose SEND cap is the file cap of a `CREATE_FROM_FILE` another
/// thread makes, and holds procmgr's first call, the `FS_SESSION` of the
/// read's session, unanswered ([`SessionStall`]). While it is held:
///
/// - each of [`REFUSAL_ROUNDS`] `CREATE_FROM_FILE` and `READ_VERIFIED`
///   requests of svctest is refused `BUSY` at once, and the refusal carries
///   back the caps it carried, two for the create and one for the read, in
///   their order, and keeps no copy of them
///   ([`expect_busy_returns`]);
/// - a child of svctest, another sender of svctest's tree
///   ([`busy_sibling_child_main`]), has a `CREATE_FROM_FILE` and a
///   `READ_VERIFIED` refused `BUSY` the same way: the tree holds every place
///   it may hold, whatever places are free;
/// - a sender of another tree, the leader of a `job-leader` session
///   (`super::job_leader`), whose tree sessiond's create of it roots, has a
///   `CREATE_FROM_FILE` that svctest sends through it admitted, and holds it
///   ([`SessionStall`] on the relay), so two trees hold a request each,
///   as many as the bound admits from senders other than the fatal services;
/// - the reserve-creator fixture, a sender of a third tree in the system
///   reserve that is not a fatal service, is then refused `BUSY` too: the
///   place the bound keeps is the fatal services' alone
///   (`critical_creates::reserve_create_once`). The host tests of
///   `process_table::client_waits` show a fatal service admitted beside full
///   places, and the order in which waiting trees take freed places; svctest
///   has no fatal sender.
///
/// The last check alone is skipped, by a line that names the fixture, under a
/// fixture set that does not stage `reserve-creator`; the `job-leader` profile
/// is part of the services layer, so the check before it always runs. The
/// servers then refuse the held `FS_SESSION`s, the held creates fail with
/// `IO_ERROR`, and svctest's own two requests are admitted again. Last, a
/// second stalled create ([`ReadStall`]): its file server answers `FS_SESSION`
/// and `FS_OPEN`, lends the first page of
/// `/system/tests/fixtures/programs/spawn-target` through `FS_READ_MEMORY`,
/// then leaves the read of the second page unanswered, and that create must
/// fail with `IO_ERROR` once procmgr's bound on the call passes
/// (`FILE_CAP_CALL_TIMEOUT_MS`, services/procmgr/docs/ipc-interface.md § Label
/// 13). While it is held, [`CONCURRENT_SPAWNERS`] threads each spawn
/// `/system/tests/fixtures/programs/spawn-target` [`SPAWNS_PER_THREAD`] times,
/// at once: std's spawn sends its create again while procmgr refuses it, so
/// every child must start once the stall ends and exit cleanly. A closer
/// thread answers procmgr's `FS_CLOSE`, so the close does not wait out a
/// second bound.
pub fn procmgr_concurrent_spawn_phase(caps: &Caps)
{
    use std::process::{Command, Stdio};

    // The second sender of svctest's tree starts before svctest holds a
    // request: its spawn is one of svctest's own creates.
    let sibling = Command::new("/system/tests/svctest")
        .arg(BUSY_SIBLING_ROLE)
        .stdin(Stdio::piped())
        .spawn()
        .expect("procmgr_concurrent_spawn: spawning the second sender failed");
    // The session opens before svctest holds a request: sessiond's creates
    // of its processes are senders of other trees too.
    let leader = JobLeader::open(caps, "procmgr_concurrent_spawn");

    let held = SessionStall::start(startup_info().procmgr_endpoint);
    for _ in 0..REFUSAL_ROUNDS
    {
        expect_busy_returns(
            startup_info().procmgr_endpoint,
            2,
            |caps| {
                create_request(
                    ipc::procmgr_labels::CREATE_FROM_FILE,
                    &[STALLED_FILE_SIZE],
                    SPAWN_TARGET_PATH,
                    caps,
                )
            },
            "CREATE_FROM_FILE beside the held create",
        );
        expect_busy_returns(
            startup_info().procmgr_endpoint,
            1,
            |caps| verified_read_request(STALLED_FILE_SIZE, caps),
            "READ_VERIFIED beside the held create",
        );
    }

    same_tree_beside_held(sibling);
    other_trees_beside_held(&leader);

    held.refuse();
    expect_admitted(
        |node| {
            create_request(
                ipc::procmgr_labels::CREATE_FROM_FILE,
                &[STALLED_FILE_SIZE],
                SPAWN_TARGET_PATH,
                &[node],
            )
        },
        "svctest's CREATE_FROM_FILE after its held create ended",
    );
    expect_admitted(
        |node| verified_read_request(STALLED_FILE_SIZE, &[node]),
        "svctest's READ_VERIFIED after its held create ended",
    );
    leader.close("procmgr_concurrent_spawn");

    let read_stall = ReadStall::start().await_stall();
    let spawners: Vec<_> = (0..CONCURRENT_SPAWNERS)
        .map(|i| {
            std::thread::Builder::new()
                .name(format!("spawner-{i}"))
                .spawn(move || {
                    for n in 0..SPAWNS_PER_THREAD
                    {
                        let status = std::process::Command::new(SPAWN_TARGET_PATH)
                            .status()
                            .unwrap_or_else(|e| {
                                panic!("spawner {i}: spawn {n} beside a stalled create failed: {e}")
                            });
                        assert!(
                            status.success(),
                            "spawner {i}: spawn-target {n} beside a stalled create exited {status}"
                        );
                    }
                })
                .expect("procmgr_concurrent_spawn: spawner thread spawn failed")
        })
        .collect();
    read_stall.finish();
    for spawner in spawners
    {
        spawner
            .join()
            .expect("procmgr_concurrent_spawn: a spawner panicked");
    }
}

/// Run [`procmgr_concurrent_spawn_phase`]'s second sender of svctest's tree
/// (`sibling`, [`busy_sibling_child_main`]) while svctest holds a create:
/// start it, and check that it exited 0, each of its requests refused `BUSY`.
fn same_tree_beside_held(mut sibling: std::process::Child)
{
    use std::io::Write;

    let mut to_sibling = sibling
        .stdin
        .take()
        .expect("procmgr_concurrent_spawn: the second sender has no stdin");
    to_sibling
        .write_all(b"go\n")
        .expect("procmgr_concurrent_spawn: starting the second sender failed");
    drop(to_sibling);
    let status = sibling
        .wait()
        .expect("procmgr_concurrent_spawn: waiting for the second sender failed");
    assert!(
        status.success(),
        "the second sender of svctest's tree exited {status}: one of its requests was not \
         refused BUSY beside svctest's held create, though the tree holds a place"
    );
}

/// The senders of other trees beside svctest's held create: hold a create
/// sent through the relay of `leader`, the leader of a `job-leader`
/// session (`super::job_leader`), which procmgr counts as the session's, a
/// sender of another tree; check that the reserve-creator fixture, a sender
/// of a third, is refused `BUSY` beside the two held requests; then refuse
/// the relayed create.
fn other_trees_beside_held(leader: &JobLeader)
{
    let other = SessionStall::start(leader.relay());
    // Two trees of senders other than the fatal services now hold a request
    // each, as many as the bound admits from them: a system-reserve sender
    // of a third tree is one of them too, and is refused.
    match super::critical_creates::reserve_create_once("procmgr_concurrent_spawn")
    {
        Some(label) => assert_eq!(
            label,
            ipc::procmgr_errors::BUSY,
            "a system-reserve sender's CREATE_FROM_FILE beside the held requests of two trees \
             of senders other than the fatal services replied {label}, not BUSY: it took the \
             fatal services' place"
        ),
        None => super::fixtures::skip(
            "procmgr_concurrent_spawn (fatal services' place)",
            svctest_fixtures::Fixture::ReserveCreator,
        ),
    }
    other.refuse();
}

/// A `READ_VERIFIED` of `len` bytes in the data role, under the canonical
/// install path of svctest's signed fixture, so that procmgr's checks admit
/// it, carrying `caps`: the file cap first.
fn verified_read_request(len: u64, caps: &[u64]) -> ipc::IpcMessage
{
    use ipc::procmgr_labels::{
        CREATE_NAME_MAX, READ_VERIFIED, READ_VERIFIED_DATA, READ_VERIFIED_NAME_WORD,
        READ_VERIFIED_ROLE_WORD,
    };

    let builder = ipc::IpcMessage::builder(READ_VERIFIED)
        .word(0, len)
        .word(READ_VERIFIED_ROLE_WORD, READ_VERIFIED_DATA);
    let builder = ipc::with_name_block(
        builder,
        READ_VERIFIED_NAME_WORD,
        super::verified_read::VERIFIED_PATH.as_bytes(),
        CREATE_NAME_MAX,
    )
    .expect("a verified-read name is nonempty and within CREATE_NAME_MAX");
    caps.iter().fold(builder, |b, &cap| b.cap(cap)).build()
}

/// A file server on a fresh endpoint that refuses each of `calls` calls on
/// it `fs_errors::IO_ERROR`, deleting every cap a call carries: the node cap
/// (SEND with Grant, as a node cap is, since procmgr's `FS_SESSION` moves a
/// cap on it), and the server thread, which returns the labels it received.
fn refusing_server(calls: usize) -> (u64, std::thread::JoinHandle<Vec<u64>>)
{
    let endpoint = std::os::seraph::create_endpoint().expect("refusing file server: no endpoint");
    let node = syscall::cap_derive(endpoint, syscall::RIGHTS_EP_SEND_GRANT)
        .expect("refusing file server: deriving the node cap failed");
    let server = std::thread::Builder::new()
        .name("refusing-fs".into())
        .spawn(move || {
            let ipc_buf = std::os::seraph::current_ipc_buf();
            let labels = (0..calls)
                .map(|_| {
                    // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
                    let req = unsafe { ipc::ipc_recv(endpoint, ipc_buf) }
                        .expect("refusing file server: receive failed");
                    for &cap in req.caps()
                    {
                        let _ = syscall::cap_delete(cap);
                    }
                    let refusal = ipc::IpcMessage::new(ipc::fs_errors::IO_ERROR);
                    // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
                    unsafe { ipc::ipc_reply(&refusal, ipc_buf) }
                        .expect("refusing file server: reply failed");
                    req.label
                })
                .collect();
            let _ = syscall::cap_delete(endpoint);
            labels
        })
        .expect("refusing file server: thread spawn failed");
    (node, server)
}

/// Send procmgr the request `build` makes around the node cap of a
/// [`refusing_server`], through the `BUSY` retry (`ipc::procmgr_busy::call`)
/// bounded by [`ADMIT_WAIT`], and check that procmgr admitted it: its one
/// `FS_SESSION` reached the server, and its answer is the server's refusal,
/// `IO_ERROR`.
fn expect_admitted(build: impl FnOnce(u64) -> ipc::IpcMessage, what: &str)
{
    let (node, server) = refusing_server(1);
    let mut msg = build(node);
    let deadline = std::time::Instant::now()
        .checked_add(ADMIT_WAIT)
        .expect("the admission wait's deadline is representable");
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let reply = unsafe {
        ipc::procmgr_busy::call(
            startup_info().procmgr_endpoint,
            &mut msg,
            std::os::seraph::current_ipc_buf(),
            || Some(deadline.saturating_duration_since(std::time::Instant::now())),
        )
    };
    // Stale once procmgr received them; the caller's own otherwise.
    for &cap in msg.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
    let reply = reply.unwrap_or_else(|e| panic!("{what}: not admitted within the wait ({e})"));
    for &cap in reply.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
    assert_eq!(
        reply.label,
        ipc::procmgr_errors::IO_ERROR,
        "{what}: procmgr answered {}, not the file server's refusal",
        reply.label
    );
    let labels = server
        .join()
        .unwrap_or_else(|_| panic!("{what}: the file server panicked"));
    assert_eq!(
        labels,
        [ipc::fs_labels::FS_SESSION],
        "{what}: the file server received {labels:?}"
    );
}

/// A cap a refused request carries, on an endpoint of its own with no other
/// cap that may receive on it, and a SEND cap on that endpoint svctest keeps.
struct Probe
{
    carried: u64,
    send: u64,
    /// The carried cap's `CAP_INFO_TAG_RIGHTS`.
    info: u64,
}

impl Probe
{
    /// A probe whose carried cap has `rights`, a subset of the fresh
    /// endpoint cap's, or all of them for `RIGHTS_ALL`.
    fn new(rights: u64) -> Self
    {
        let endpoint = std::os::seraph::create_endpoint().expect("probe: no endpoint");
        let carried = if rights == syscall::RIGHTS_ALL
        {
            endpoint
        }
        else
        {
            let carried =
                syscall::cap_derive(endpoint, rights).expect("probe: deriving the cap failed");
            // A delete leaves the derived cap as a root.
            syscall::cap_delete(endpoint).expect("probe: deleting the endpoint cap failed");
            carried
        };
        let send = syscall::cap_derive(carried, syscall::RIGHTS_EP_SEND)
            .expect("probe: deriving the kept SEND failed");
        let info = syscall::cap_info(carried, syscall::CAP_INFO_TAG_RIGHTS)
            .expect("probe: reading the carried cap's rights failed");
        Self {
            carried,
            send,
            info,
        }
    }
}

/// The rights of the probe caps [`expect_busy_returns`] sends, in the order
/// the request carries them: each differs, so the caps can be told apart.
const PROBE_RIGHTS: [u64; 2] = [
    syscall::RIGHTS_ALL,
    syscall::RIGHTS_EP_RECEIVE | syscall::RIGHTS_EP_SEND,
];

/// Make the request `build` makes around the first `count` probe caps
/// ([`PROBE_RIGHTS`]), as many as its gate row admits, once, through
/// `target`, and check that procmgr refuses it `BUSY` with no data words, carrying back the caps in
/// the order the request carried them, and keeps no copy of any: once
/// svctest deletes the cap it got back, a call on its kept SEND fails
/// `NoReceiver`, which it does only when no cap that may receive on the
/// endpoint is left anywhere.
pub(super) fn expect_busy_returns(
    target: u64,
    count: usize,
    build: impl FnOnce(&[u64]) -> ipc::IpcMessage,
    what: &str,
)
{
    let probes: Vec<Probe> = PROBE_RIGHTS
        .into_iter()
        .take(count)
        .map(Probe::new)
        .collect();
    if let [first, second] = probes.as_slice()
    {
        assert_ne!(
            first.info, second.info,
            "{what}: the two probe caps' rights do not tell them apart"
        );
    }
    let carried: Vec<u64> = probes.iter().map(|probe| probe.carried).collect();
    let msg = build(&carried);
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(target, &msg, ipc_buf) }
        .unwrap_or_else(|e| panic!("{what}: ipc_call failed ({e})"));
    assert_eq!(
        (reply.label, reply.words().len(), reply.caps().len()),
        (ipc::procmgr_errors::BUSY, 0, probes.len()),
        "{what}: procmgr's reply is not BUSY carrying back the request's caps"
    );
    for (n, (probe, &back)) in probes.iter().zip(reply.caps()).enumerate()
    {
        assert_eq!(
            syscall::cap_info(back, syscall::CAP_INFO_TAG_RIGHTS),
            Ok(probe.info),
            "{what}: cap {n} of the refusal is not cap {n} of the request"
        );
        syscall::cap_delete(back).expect("deleting a cap the refusal carried back failed");
        // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
        let after = unsafe { ipc::ipc_call(probe.send, &ipc::IpcMessage::new(0), ipc_buf) };
        assert_eq!(
            after.map(|reply| reply.label),
            Err(SyscallError::NoReceiver as i64),
            "{what}: a cap that may receive on carried cap {n}'s endpoint outlived the refusal"
        );
        let _ = syscall::cap_delete(probe.send);
    }
}

/// A held create of [`procmgr_concurrent_spawn_phase`], and of
/// `super::app_create`'s view-tree creates: a `CREATE_FROM_FILE` whose file
/// server holds procmgr's `FS_SESSION` unanswered until told to refuse it, so
/// the sender's process tree holds one of procmgr's places for the requests
/// that wait on a sender's server meanwhile.
pub(super) struct SessionStall
{
    endpoint: u64,
    refuse_tx: std::sync::mpsc::Sender<()>,
    server: std::thread::JoinHandle<()>,
    create: std::thread::JoinHandle<u64>,
}

impl SessionStall
{
    /// Start the server and the create, sent on `target` (procmgr's
    /// endpoint, or a relay to it) and sent again while procmgr refuses it
    /// `BUSY`, and return once the server holds procmgr's `FS_SESSION`, so
    /// the create is admitted and in flight.
    pub(super) fn start(target: u64) -> Self
    {
        use std::sync::mpsc;

        let endpoint =
            std::os::seraph::create_endpoint().expect("a stalled create: endpoint creation failed");
        // With Grant, as a node cap is: procmgr's FS_SESSION moves a cap on it.
        let file = syscall::cap_derive(endpoint, syscall::RIGHTS_EP_SEND_GRANT)
            .expect("a stalled create: deriving the file cap failed");

        let (opened_tx, opened_rx) = mpsc::channel::<u64>();
        let (refuse_tx, refuse_rx) = mpsc::channel::<()>();
        let server = std::thread::Builder::new()
            .name("stalled-fs".into())
            .spawn(move || {
                let ipc_buf = std::os::seraph::current_ipc_buf();
                // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
                let req = unsafe { ipc::ipc_recv(endpoint, ipc_buf) }
                    .expect("stalled file server: receive failed");
                for &cap in req.caps()
                {
                    let _ = syscall::cap_delete(cap);
                }
                opened_tx
                    .send(req.label)
                    .expect("stalled file server: report failed");
                refuse_rx
                    .recv()
                    .expect("stalled file server: release failed");
                let refusal = ipc::IpcMessage::new(ipc::fs_errors::IO_ERROR);
                // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
                unsafe { ipc::ipc_reply(&refusal, ipc_buf) }
                    .expect("stalled file server: refusal failed");
            })
            .expect("a stalled create: server thread spawn failed");

        let create = std::thread::Builder::new()
            .name("stalled-create".into())
            .spawn(move || {
                create_call(
                    target,
                    ipc::procmgr_labels::CREATE_FROM_FILE,
                    &[STALLED_FILE_SIZE],
                    SPAWN_TARGET_PATH,
                    &[file],
                )
                .expect("stalled CREATE_FROM_FILE call failed")
                .label
            })
            .expect("a stalled create: create thread spawn failed");

        let label = opened_rx
            .recv()
            .expect("a stalled create: the stalled server never reported");
        assert_eq!(
            label,
            ipc::fs_labels::FS_SESSION,
            "the stalled file server received label {label}, not FS_SESSION"
        );
        Self {
            endpoint,
            refuse_tx,
            server,
            create,
        }
    }

    /// Refuse the held `FS_SESSION`, check that the create fails with
    /// `IO_ERROR`, join both threads, and delete the endpoint.
    pub(super) fn refuse(self)
    {
        self.refuse_tx
            .send(())
            .expect("a stalled create: releasing the server failed");
        self.server
            .join()
            .expect("a stalled create: the stalled server panicked");
        let code = self
            .create
            .join()
            .expect("a stalled create: the stalled create panicked");
        assert_eq!(
            code,
            ipc::procmgr_errors::IO_ERROR,
            "a create whose FS_SESSION was refused replied {code}, not IO_ERROR"
        );
        let _ = syscall::cap_delete(self.endpoint);
    }
}

/// Child role: the second sender of svctest's tree in
/// [`procmgr_concurrent_spawn_phase`]. Once svctest, which holds a request of
/// its own, writes a line to its stdin, it sends procmgr a `CREATE_FROM_FILE`
/// and a `READ_VERIFIED`, and checks that procmgr refuses each `BUSY` at once,
/// carrying back its caps ([`expect_busy_returns`]): the bound admits one
/// request per tree. Exits 0 when both were refused, and panics otherwise.
fn busy_sibling_child_main() -> !
{
    let mut line = String::new();
    let read = std::io::stdin()
        .read_line(&mut line)
        .expect("busy sibling: reading stdin failed");
    assert_ne!(read, 0, "busy sibling: svctest never started it");
    expect_busy_returns(
        startup_info().procmgr_endpoint,
        2,
        |caps| {
            create_request(
                ipc::procmgr_labels::CREATE_FROM_FILE,
                &[STALLED_FILE_SIZE],
                SPAWN_TARGET_PATH,
                caps,
            )
        },
        "CREATE_FROM_FILE of another sender of svctest's tree beside its held create",
    );
    expect_busy_returns(
        startup_info().procmgr_endpoint,
        1,
        |caps| verified_read_request(STALLED_FILE_SIZE, caps),
        "READ_VERIFIED of another sender of svctest's tree beside its held create",
    );
    std::process::exit(0);
}

/// The second stalled create of [`procmgr_concurrent_spawn_phase`]: a file
/// server that lends procmgr the first page of `/system/tests/fixtures/programs/spawn-target` and
/// then leaves the read of the second unanswered.
struct ReadStall
{
    endpoint: u64,
    stalled_rx: std::sync::mpsc::Receiver<(u64, u64)>,
    release_tx: std::sync::mpsc::Sender<()>,
    server: std::thread::JoinHandle<()>,
    create: std::thread::JoinHandle<u64>,
}

/// A [`ReadStall`] whose stalled request has been seen and whose closer runs.
struct ReadStallHeld
{
    endpoint: u64,
    release_tx: std::sync::mpsc::Sender<()>,
    server: std::thread::JoinHandle<()>,
    create: std::thread::JoinHandle<u64>,
    closer: std::thread::JoinHandle<u64>,
}

/// A one-page grant holding the first page of `data`, a file longer than a
/// page: the grant, its region id, and the bytes it holds.
fn first_page_of(data: &[u8]) -> (u64, u64, usize)
{
    let first_page = usize::try_from(syscall_abi::PAGE_SIZE).expect("a page size fits a usize");
    assert!(
        first_page < data.len(),
        "procmgr_concurrent_spawn: /system/tests/fixtures/programs/spawn-target fits one page"
    );
    let (page, region) = super::memmgr::try_request_contiguous(1)
        .unwrap_or_else(|label| panic!("REQUEST_MEMORY_CAPS status {label:#x}"));
    edit_grant(page, 1, first_page, &|dst| {
        dst.copy_from_slice(
            data.get(..first_page)
                .expect("the first page lies in the file"),
        );
    });
    (page, region, first_page)
}

/// Serve a read-stall create's session and open on `endpoint`: answer
/// procmgr's `FS_SESSION` with `session` and `liveness`, and its `FS_OPEN`,
/// which must carry the session cap, with `open`; every carried cap is
/// deleted.
fn serve_read_session(endpoint: u64, session: u64, liveness: u64, open: u64, ipc_buf: *mut u64)
{
    use ipc::IpcMessage;

    // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
    let req = unsafe { ipc::ipc_recv(endpoint, ipc_buf) }
        .expect("read-stall file server: FS_SESSION receive failed");
    assert_eq!(
        req.label,
        ipc::fs_labels::FS_SESSION,
        "read-stall file server: procmgr's first call is not FS_SESSION"
    );
    for &cap in req.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
    let started = IpcMessage::builder(0).cap(session).cap(liveness).build();
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
    unsafe { ipc::ipc_reply(&started, ipc_buf) }
        .expect("read-stall file server: FS_SESSION reply failed");

    // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
    let req = unsafe { ipc::ipc_recv(endpoint, ipc_buf) }
        .expect("read-stall file server: FS_OPEN receive failed");
    assert_eq!(
        (req.label, req.caps().len()),
        (ipc::fs_labels::FS_OPEN, 1),
        "read-stall file server: procmgr's open is not FS_OPEN carrying its session"
    );
    for &cap in req.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
    let opened = IpcMessage::builder(0).cap(open).build();
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
    unsafe { ipc::ipc_reply(&opened, ipc_buf) }
        .expect("read-stall file server: FS_OPEN reply failed");
}

impl ReadStall
{
    /// Start the file server and the create against it.
    fn start() -> Self
    {
        use ipc::{IpcMessage, procmgr_labels};
        use std::sync::mpsc;

        let data = std::fs::read("/system/tests/fixtures/programs/spawn-target").expect(
            "procmgr_concurrent_spawn: reading /system/tests/fixtures/programs/spawn-target failed",
        );
        let len = data.len() as u64;
        let (page, region, first_page) = first_page_of(&data);

        let endpoint = std::os::seraph::create_endpoint()
            .expect("procmgr_concurrent_spawn: read-stall endpoint creation failed");
        let derive = |rights| {
            syscall::cap_derive(endpoint, rights)
                .expect("procmgr_concurrent_spawn: deriving a read-stall cap failed")
        };
        // With Grant, as a node cap is: procmgr's FS_SESSION and FS_OPEN move
        // a cap on it.
        let node = derive(syscall::RIGHTS_EP_SEND_GRANT);
        let session = derive(syscall::RIGHTS_EP_SEND);
        let liveness = derive(syscall::RIGHTS_EP_SEND);
        let open = derive(syscall::RIGHTS_EP_SEND);

        let (stalled_tx, stalled_rx) = mpsc::channel::<(u64, u64)>();
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let server = std::thread::Builder::new()
            .name("read-stall-fs".into())
            .spawn(move || {
                let ipc_buf = std::os::seraph::current_ipc_buf();
                serve_read_session(endpoint, session, liveness, open, ipc_buf);

                // procmgr's first read: spawn-target's first page, lent from a page
                // of svctest's own as an fs driver lends a cache page.
                // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
                let req = unsafe { ipc::ipc_recv(endpoint, ipc_buf) }
                    .expect("read-stall file server: FS_READ_MEMORY receive failed");
                assert_eq!(
                    (req.label, req.word(0)),
                    (ipc::fs_labels::FS_READ_MEMORY, 0),
                    "read-stall file server: procmgr's first read is not FS_READ_MEMORY at 0"
                );
                let lent = syscall::cap_derive(page, syscall::RIGHTS_MEM_MAP)
                    .expect("read-stall file server: lending the page failed");
                let reply = IpcMessage::builder(0)
                    .word(0, first_page as u64)
                    .word(2, 0)
                    .cap(lent)
                    .build();
                // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
                unsafe { ipc::ipc_reply(&reply, ipc_buf) }
                    .expect("read-stall file server: FS_READ_MEMORY reply failed");
                // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
                let req = unsafe { ipc::ipc_recv(endpoint, ipc_buf) }
                    .expect("read-stall file server: FS_RELEASE_MEMORY receive failed");
                assert_eq!(
                    req.label,
                    ipc::fs_labels::FS_RELEASE_MEMORY,
                    "read-stall file server: procmgr did not release the page it read"
                );
                // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
                unsafe { ipc::ipc_reply(&IpcMessage::new(0), ipc_buf) }
                    .expect("read-stall file server: FS_RELEASE_MEMORY reply failed");

                // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
                let req = unsafe { ipc::ipc_recv(endpoint, ipc_buf) }
                    .expect("read-stall file server: stalled receive failed");
                stalled_tx
                    .send((req.label, req.word(0)))
                    .expect("read-stall file server: report failed");
                release_rx
                    .recv()
                    .expect("read-stall file server: release failed");
                super::memmgr::release_grant(page, region);
            })
            .expect("procmgr_concurrent_spawn: read-stall server thread spawn failed");

        let create = std::thread::Builder::new()
            .name("read-stall-create".into())
            .spawn(move || {
                create_call(
                    startup_info().procmgr_endpoint,
                    procmgr_labels::CREATE_FROM_FILE,
                    &[len],
                    SPAWN_TARGET_PATH,
                    &[node],
                )
                .expect("read-stall CREATE_FROM_FILE call failed")
                .label
            })
            .expect("procmgr_concurrent_spawn: read-stall create thread spawn failed");

        Self {
            endpoint,
            stalled_rx,
            release_tx,
            server,
            create,
        }
    }

    /// Wait for the stalled request, check it, and start the closer that
    /// answers procmgr's `FS_CLOSE`.
    fn await_stall(self) -> ReadStallHeld
    {
        let (label, offset) = self
            .stalled_rx
            .recv()
            .expect("procmgr_concurrent_spawn: the read-stall server never reported");
        assert_eq!(
            (label, offset),
            (ipc::fs_labels::FS_READ_MEMORY, syscall_abi::PAGE_SIZE),
            "the read-stall file server held label {label} at offset {offset}, not \
             FS_READ_MEMORY of the second page"
        );
        let endpoint = self.endpoint;
        let closer = std::thread::Builder::new()
            .name("read-stall-closer".into())
            .spawn(move || {
                let ipc_buf = std::os::seraph::current_ipc_buf();
                // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
                let req = unsafe { ipc::ipc_recv(endpoint, ipc_buf) }
                    .expect("read-stall closer: receive failed");
                for &cap in req.caps()
                {
                    let _ = syscall::cap_delete(cap);
                }
                // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
                unsafe { ipc::ipc_reply(&ipc::IpcMessage::new(0), ipc_buf) }
                    .expect("read-stall closer: reply failed");
                req.label
            })
            .expect("procmgr_concurrent_spawn: read-stall closer thread spawn failed");
        ReadStallHeld {
            endpoint,
            release_tx: self.release_tx,
            server: self.server,
            create: self.create,
            closer,
        }
    }
}

impl ReadStallHeld
{
    /// Check the create's reply and the close, release the server, join every
    /// thread, and delete the endpoint.
    fn finish(self)
    {
        let code = self
            .create
            .join()
            .expect("procmgr_concurrent_spawn: the read-stall create panicked");
        assert_eq!(
            code,
            ipc::procmgr_errors::IO_ERROR,
            "a create whose read of its second page went unanswered replied {code}, not IO_ERROR"
        );
        let closed = self
            .closer
            .join()
            .expect("procmgr_concurrent_spawn: the read-stall closer panicked");
        assert_eq!(
            closed,
            ipc::fs_labels::FS_CLOSE,
            "the read-stall closer received label {closed}, not FS_CLOSE"
        );
        self.release_tx
            .send(())
            .expect("procmgr_concurrent_spawn: releasing the read-stall server failed");
        self.server
            .join()
            .expect("procmgr_concurrent_spawn: the read-stall server panicked");
        let _ = syscall::cap_delete(self.endpoint);
    }
}

/// A cap to attach to a request: a SEND copy of svctest's own procmgr cap,
/// which the call moves into procmgr's `CSpace`.
fn spare_cap() -> u64
{
    syscall::cap_derive(startup_info().procmgr_endpoint, syscall::RIGHTS_EP_SEND)
        .expect("deriving a spare cap to attach failed")
}

/// Call `target` with `msg` and assert procmgr replies `want`. The caps
/// `msg` carries are gone afterwards, whatever the outcome.
fn expect_reply(target: u64, msg: &ipc::IpcMessage, want: u64, what: &str)
{
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(target, msg, std::os::seraph::current_ipc_buf()) };
    // A cap the call moved has a stale handle, whose delete fails, and one a
    // refused transfer left here is freed: procmgr gives several of the
    // refusals asserted here to a request with no cap too
    // (docs/ipc-design.md § Message Format).
    for &cap in msg.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
    let reply = reply.unwrap_or_else(|e| panic!("{what}: ipc_call failed ({e})"));
    assert_eq!(reply.label, want, "{what}: procmgr replied {}", reply.label);
}

/// procmgr refuses a `CREATE_FROM_FILE` asking `CREATE_PHYS_ACCESS` from
/// svctest, which is not phys-class, with `INVALID_ARGUMENT`
/// (`services/procmgr/docs/ipc-interface.md` § Label 1, **Physical-address
/// flag**).
fn phys_access_refused(procmgr: u64)
{
    use ipc::{procmgr_errors, procmgr_labels};

    let (file, size) = spawn_target_file();
    expect_create(
        procmgr,
        procmgr_labels::CREATE_FROM_FILE | procmgr_labels::CREATE_PHYS_ACCESS,
        &[size],
        SPAWN_TARGET_PATH,
        &[file],
        procmgr_errors::INVALID_ARGUMENT,
        "CREATE_FROM_FILE with CREATE_PHYS_ACCESS from a creator that is not phys-class",
    );
}

/// procmgr's request gate, as `send`'s badge meets it.
fn procmgr_gate(
    send: u64,
) -> GateCheck<'static, ipc::procmgr_labels::ProcmgrOp, ipc::gate::BadgeLayout>
{
    GateCheck {
        table: &ipc::procmgr_labels::TABLE,
        send,
        server: "procmgr",
        phase: "procmgr_refusals",
    }
}

/// procmgr's request gate (`services/procmgr/docs/ipc-interface.md`
/// § Messages) refuses, on svctest's own procmgr cap (a client badge with no
/// right) and on the process handle of a child never started: a label it has
/// no row for, a request with a data word or a capability more or fewer than
/// its rows admit, a label its rows serve on another kind of badge, and each
/// label of the death-queue and debug authorities. [`GateCheck`] fails the
/// phase unless each reply is the gate's for that reason and every
/// capability of the request is gone.
fn gate_refusals(procmgr: u64)
{
    use ipc::procmgr_labels as pl;

    let client = procmgr_gate(procmgr);
    client.refuses_unknown_label();
    // Label 4 is unassigned.
    client.refuses_other_label(4);
    client.refuses_too_few_words(pl::CREATE_FROM_FILE);
    client.refuses_too_few_words(pl::READ_VERIFIED);
    client.refuses_extra_words(pl::DECLARE_NO_DEBUG);
    client.refuses_too_few_caps(pl::REGISTER_THREAD);
    client.refuses_too_few_caps(pl::REGISTER_END_QUEUE);
    client.refuses_extra_caps(pl::DECLARE_NO_CORE);
    client.refuses_extra_caps(pl::INIT_TEARDOWN_DONE);
    for label in [
        pl::START_PROCESS,
        pl::DESTROY_PROCESS,
        pl::QUERY_PROCESS,
        pl::RELEASE_HOLD,
        pl::BIND_DEATH_OBSERVER,
        pl::CHECKPOINT,
    ]
    {
        client.refuses_wrong_kind(label);
    }
    for label in [
        pl::REGISTER_DEATH_EQ,
        pl::QUERY_LIVE_PROCESSES,
        pl::REGISTER_CRASH_SERVICE,
        pl::ATTACH_PROCESS,
        pl::DETACH_PROCESS,
        pl::LIST_PROCESSES,
        pl::MAKE_RESIDENT,
        pl::MAKE_PRIVATE,
        pl::QUERY_RESIDENCY,
        pl::SNAPSHOT,
        pl::HOLD_FAULTED,
    ]
    {
        client.refuses_missing_right(label);
    }

    let (file, size) = spawn_target_file();
    let reply = create_call(
        procmgr,
        pl::CREATE_FROM_FILE,
        &[size],
        SPAWN_TARGET_PATH,
        &[file],
    )
    .expect("raw CREATE_FROM_FILE call failed");
    let (ipc::procmgr_errors::SUCCESS, &[process, thread]) = (reply.label, reply.caps())
    else
    {
        panic!(
            "procmgr_refusals: the gate's child was answered {:#x} with {} caps",
            reply.label,
            reply.caps().len()
        )
    };
    let handle = procmgr_gate(process);
    handle.refuses_unknown_label();
    handle.refuses_too_few_words(pl::CONFIGURE_PIPE);
    handle.refuses_extra_words(pl::QUERY_PROCESS);
    handle.refuses_too_few_caps(pl::CONFIGURE_NAMESPACE);
    handle.refuses_extra_caps(pl::DESTROY_PROCESS);
    for label in [
        pl::RELEASE_HOLD,
        pl::DECLARE_NO_DEBUG,
        pl::REGISTER_THREAD,
        pl::REGISTER_END_QUEUE,
        pl::QUIESCE,
        pl::ATTACH_PROCESS,
        pl::REGISTER_DEATH_EQ,
    ]
    {
        handle.refuses_wrong_kind(label);
    }
    // The refused destroy left the child as it was.
    assert_eq!(
        process_state_and_reason(process).0,
        ipc::procmgr_process_state::CREATED,
        "procmgr_refusals: a request the gate refused ended the child"
    );
    expect_reply(
        process,
        &ipc::IpcMessage::new(pl::DESTROY_PROCESS),
        ipc::procmgr_errors::SUCCESS,
        "DESTROY_PROCESS of the gate's child",
    );
    let _ = syscall::cap_delete(thread);
    let _ = syscall::cap_delete(process);
}

/// Look up `/system/tests/fixtures/programs` and return its directory cap. Each hop's intermediate
/// cap is deleted once the next is held.
pub(crate) fn fixture_programs_dir() -> u64
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let mut dir = std::os::seraph::root_dir_cap();
    let mut held = false;
    for name in [
        &b"system"[..],
        &b"tests"[..],
        &b"fixtures"[..],
        &b"programs"[..],
    ]
    {
        let (next, _, _) = crate::ipc_util::ns::ns_lookup(dir, name, 0xFFFF, ipc_buf)
            .unwrap_or_else(|e| {
                panic!(
                    "ns_lookup {} failed: {e:?}",
                    core::str::from_utf8(name).unwrap_or("?")
                )
            });
        if held
        {
            let _ = syscall::cap_delete(dir);
        }
        dir = next;
        held = true;
    }
    dir
}

/// A program narrows what its creator may start: as a program, which may
/// start programs only (docs/signing.md § Signature Policy in procmgr), the
/// `narrow` mode of the shared program fixture starts the service image
/// `/system/tests/fixtures/service-modes` and is refused `PermissionDenied`. It reports
/// the outcome on its stdout and by its exit status.
///
/// Defect guarded: a program starting an image in a role its creator's
/// signature policy does not admit, a service here.
fn procmgr_program_narrowing_phase(_caps: &Caps)
{
    use std::process::{Command, Stdio};

    let phase = "procmgr_program_narrowing";
    let output = Command::new(super::PROGRAM_MODES_PATH)
        .arg("narrow")
        .stdout(Stdio::piped())
        .output()
        .unwrap_or_else(|e| panic!("{phase}: spawn {} narrow: {e}", super::PROGRAM_MODES_PATH));
    let out = String::from_utf8_lossy(&output.stdout);
    for line in out.lines()
    {
        std::os::seraph::log!("{phase}: program-modes narrow: {line}");
    }
    assert!(
        output.status.success(),
        "{phase}: the program's start of a service was not refused PermissionDenied \
         ({}): {out:?}",
        output.status
    );
}

/// Look up `/system/tests/fixtures/programs/spawn-target` and return `(file_cap, size)`.
pub(crate) fn spawn_target_file() -> (u64, u64)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let programs = fixture_programs_dir();
    let (file, _, size) =
        crate::ipc_util::ns::ns_lookup(programs, b"spawn-target", 0xFFFF, ipc_buf)
            .expect("ns_lookup /system/tests/fixtures/programs/spawn-target failed");
    let _ = syscall::cap_delete(programs);
    (file, size)
}

/// procmgr refuses requests whose sender or shape its wire contract does not
/// admit, and deletes every cap they carried (see
/// `services/procmgr/docs/ipc-interface.md` § Capability Transfer): what its
/// request gate refuses ([`gate_refusals`]), and of what the gate admits, the
/// init-reap labels (`REGISTER_INIT_TEARDOWN`, `INIT_TEARDOWN_DONE`) from
/// any badged sender, a `CREATE_FROM_FILE` that sets
/// `CREATE_DEATH_RELAY` on a message whose only cap is the file cap, a
/// `CREATE_FROM_FILE` asking `CREATE_PHYS_ACCESS` (a phys-class child) from
/// svctest, which is not phys-class,
/// and a `CONFIGURE_PIPE` with an unknown
/// direction or for a direction already configured, and the refusals of
/// `BIND_DEATH_OBSERVER` ([`bind_death_observer_cells`]). procmgr's slot
/// count is not observable from a client, so
/// each cell of a request the gate admits asserts the refusal reply, and a
/// spawn afterwards shows procmgr still serves. The phase then checks that
/// procmgr destroys a child whose create reply it cannot deliver
/// ([`undeliverable_reply_child_main`]).
#[expect(
    clippy::large_stack_frames,
    reason = "the 3 request `IpcMessage`s of its refused calls (568 B each) and their replies; on \
              the 32 KiB main-thread stack of svctest"
)]
pub fn procmgr_refusals_phase(_: &Caps)
{
    use ipc::{IpcMessage, procmgr_errors, procmgr_labels};

    let procmgr = startup_info().procmgr_endpoint;
    for _ in 0..REFUSAL_ROUNDS
    {
        gate_refusals(procmgr);
        expect_reply(
            procmgr,
            &IpcMessage::builder(procmgr_labels::REGISTER_INIT_TEARDOWN)
                .word(0, 1)
                .cap(spare_cap())
                .cap(spare_cap())
                .cap(spare_cap())
                .cap(spare_cap())
                .build(),
            procmgr_errors::UNAUTHORIZED,
            "REGISTER_INIT_TEARDOWN first round from a badged sender",
        );
        expect_reply(
            procmgr,
            &IpcMessage::builder(procmgr_labels::REGISTER_INIT_TEARDOWN)
                .word(0, 0)
                .cap(spare_cap())
                .build(),
            procmgr_errors::UNAUTHORIZED,
            "REGISTER_INIT_TEARDOWN donation round from a badged sender",
        );
        expect_reply(
            procmgr,
            &IpcMessage::new(procmgr_labels::INIT_TEARDOWN_DONE),
            procmgr_errors::UNAUTHORIZED,
            "INIT_TEARDOWN_DONE from a badged sender",
        );
        let (file, size) = spawn_target_file();
        expect_create(
            procmgr,
            procmgr_labels::CREATE_FROM_FILE | procmgr_labels::CREATE_DEATH_RELAY,
            &[size],
            SPAWN_TARGET_PATH,
            &[file],
            procmgr_errors::INVALID_ARGUMENT,
            "CREATE_FROM_FILE with the relay flag and only the file cap",
        );
        phys_access_refused(procmgr);
    }

    configure_pipe_refusals();
    bind_death_observer_cells();
    argv_env_refusals();

    let status = std::process::Command::new("/system/tests/fixtures/programs/spawn-target")
        .status()
        .expect("spawn after the refused requests failed");
    assert!(
        status.success(),
        "spawn-target after the refused requests exited {status}"
    );

    let status = std::process::Command::new("/system/tests/svctest")
        .arg(UNDELIVERABLE_ROLE)
        .status()
        .expect("spawning the undeliverable-reply child failed");
    assert_eq!(
        status.code(),
        Some(0),
        "undeliverable-reply child exit {status}: {UNDELIVERABLE_LOOKUP_FAILED}=lookup failed, \
         {UNDELIVERABLE_REPLY_DELIVERED}=create reply delivered or not refused, \
         {UNDELIVERABLE_POOL_QUERY_FAILED}=pool query failed, \
         {UNDELIVERABLE_NEVER_RECLAIMED}=the child's pages were never reclaimed, \
         {UNDELIVERABLE_CALL_FAILED}=the create call failed, \
         {UNDELIVERABLE_GRANT_FAILED}=a reserve-spending grant failed"
    );
}

/// procmgr refuses, with `INVALID_ARGUMENT`, a `CREATE_FROM_FILE` whose argv
/// and env it cannot deliver intact (see
/// `services/procmgr/docs/ipc-interface.md` § Label 1: `CREATE_PROCESS`,
/// **argv and env**). Before it acquires anything for the child: a header
/// longer than its cap, a count of strings in an empty blob, an argv/env cap
/// that is not a Memory cap, and the flag without the cap; its request gate
/// refuses a label still
/// carrying the former inline argv fields in bits `[32..64]`. During the
/// copy, after it registers the child with memmgr: a Memory cap the kernel
/// will not map for it, and, on the child's copy, a blob whose NULs disagree
/// with its count or that lacks its final NUL. [`create_process_argv_env_refusals`] covers the `CREATE_PROCESS`
/// side. A spawn afterwards in [`procmgr_refusals_phase`] shows procmgr still
/// serves.
fn argv_env_refusals()
{
    use ipc::{procmgr_errors, procmgr_labels};
    use std::os::seraph::process::ArgvEnvCap;

    let procmgr = startup_info().procmgr_endpoint;
    let label = procmgr_labels::CREATE_FROM_FILE | procmgr_labels::CREATE_ARGV_ENV;
    let blob = b"/system/tests/fixtures/programs/spawn-target\0";
    let len = blob.len() as u64;
    let page = syscall_abi::PAGE_SIZE;
    let cells: [(&str, [u64; 4]); 4] = [
        ("a header longer than its one-page cap", [page + 1, 1, 0, 0]),
        ("an argv count on empty blobs", [0, 5, 0, 0]),
        ("an argv count its NULs disagree with", [len, 2, 0, 0]),
        (
            "an argv blob without its final NUL",
            [
                len.checked_sub(1).expect("blob holds its final NUL"),
                1,
                0,
                0,
            ],
        ),
    ];
    for (what, header) in cells
    {
        let argv_env = ArgvEnvCap::new(blob, 1, b"", 0)
            .expect("building the argv/env cap failed")
            .expect("a nonempty argv builds a cap");
        let (file, size) = spawn_target_file();
        expect_create(
            procmgr,
            label,
            &with_head(size, &header),
            SPAWN_TARGET_PATH,
            &[file, argv_env.cap()],
            procmgr_errors::INVALID_ARGUMENT,
            what,
        );
    }

    let (file, size) = spawn_target_file();
    expect_create(
        procmgr,
        label,
        &[size, len, 1, 0, 0],
        SPAWN_TARGET_PATH,
        &[file],
        procmgr_errors::INVALID_ARGUMENT,
        "CREATE_ARGV_ENV with only the file cap",
    );

    let (file, size) = spawn_target_file();
    expect_create(
        procmgr,
        label,
        &[size, len, 1, 0, 0],
        SPAWN_TARGET_PATH,
        &[file, spare_cap()],
        procmgr_errors::INVALID_ARGUMENT,
        "CREATE_ARGV_ENV with an endpoint cap as the argv/env cap",
    );

    // A Memory cap with no rights passes the size check (`cap_info` needs
    // none), and the kernel then refuses procmgr's map of it.
    let argv_env = ArgvEnvCap::new(blob, 1, b"", 0)
        .expect("building the argv/env cap failed")
        .expect("a nonempty argv builds a cap");
    let no_rights =
        syscall::cap_derive(argv_env.cap(), 0).expect("deriving a rights-free argv/env cap failed");
    let (file, size) = spawn_target_file();
    expect_create(
        procmgr,
        label,
        &[size, len, 1, 0, 0],
        SPAWN_TARGET_PATH,
        &[file, no_rights],
        procmgr_errors::INVALID_ARGUMENT,
        "CREATE_ARGV_ENV with a Memory cap that has no map right",
    );

    let (file, size) = spawn_target_file();
    expect_create(
        procmgr,
        procmgr_labels::CREATE_FROM_FILE | (len << 32) | (1 << 48),
        &[size],
        SPAWN_TARGET_PATH,
        &[file],
        ipc::gate::REQUEST_REFUSED,
        "a create label with the former inline argv fields",
    );

    create_process_argv_env_refusals();
}

/// The `CREATE_PROCESS` side of [`argv_env_refusals`]: the same split and
/// header checks, with the header at data word 1 after the object's length.
/// Each refusal comes before procmgr maps the module, so a spare cap stands
/// in for it, and no cell here spawns a child.
fn create_process_argv_env_refusals()
{
    use ipc::{procmgr_errors, procmgr_labels};
    use std::os::seraph::process::ArgvEnvCap;

    let procmgr = startup_info().procmgr_endpoint;
    let label = procmgr_labels::CREATE_PROCESS | procmgr_labels::CREATE_ARGV_ENV;
    let blob = b"/system/tests/fixtures/programs/spawn-target\0";
    let len = blob.len() as u64;
    let page = syscall_abi::PAGE_SIZE;
    let cells: [(&str, [u64; 4]); 3] = [
        (
            "CREATE_PROCESS with a header longer than its cap",
            [page + 1, 1, 0, 0],
        ),
        (
            "CREATE_PROCESS with an argv count on empty blobs",
            [0, 5, 0, 0],
        ),
        (
            "CREATE_PROCESS with an argv count its NULs disagree with",
            [len, 2, 0, 0],
        ),
    ];
    for (what, header) in cells
    {
        let argv_env = ArgvEnvCap::new(blob, 1, b"", 0)
            .expect("building the argv/env cap failed")
            .expect("a nonempty argv builds a cap");
        expect_create(
            procmgr,
            label,
            &with_head(len, &header),
            SPAWN_TARGET_PATH,
            &[spare_cap(), argv_env.cap()],
            procmgr_errors::INVALID_ARGUMENT,
            what,
        );
    }
    expect_create(
        procmgr,
        label,
        &[len, len, 1, 0, 0],
        SPAWN_TARGET_PATH,
        &[spare_cap()],
        procmgr_errors::INVALID_ARGUMENT,
        "CREATE_PROCESS with CREATE_ARGV_ENV and only the module cap",
    );
}

/// Sample windows [`procmgr_dma_hold_phase`] retries: memmgr's free-pool size
/// is system-wide, and other processes (crasher shares the boot) can move it
/// inside one.
const DMA_HOLD_WINDOWS: u32 = 8;
/// Pool queries per window: while the held child's pages must stay out of
/// the pool, and after the release until they are back. A test wait bound: it
/// limits only how long a window polls.
const DMA_HOLD_POLLS: u32 = 256;
/// `QUERY_PROCESS` polls for the held child's exit. A test wait bound.
const DMA_HOLD_EXIT_POLLS: u32 = 100_000;

/// The caps the create reply of a `CREATE_DMA_HOLD` child carries.
struct HeldSpawnTarget
{
    handle: u64,
    thread: u64,
    /// The release token, the only cap `RELEASE_HOLD` releases on.
    token: u64,
}

impl HeldSpawnTarget
{
    /// Delete the three caps.
    fn delete(&self)
    {
        for cap in [self.thread, self.handle, self.token]
        {
            let _ = syscall::cap_delete(cap);
        }
    }
}

/// Create `/system/tests/fixtures/programs/spawn-target` through raw `CREATE_FROM_FILE` with
/// `CREATE_DMA_HOLD` and return its reply caps, the release token among them.
fn create_held_spawn_target() -> HeldSpawnTarget
{
    use ipc::{procmgr_errors, procmgr_labels};

    let (file, size) = spawn_target_file();
    let reply = create_call(
        startup_info().procmgr_endpoint,
        procmgr_labels::CREATE_FROM_FILE | procmgr_labels::CREATE_DMA_HOLD,
        &[size],
        SPAWN_TARGET_PATH,
        &[file],
    )
    .expect("CREATE_FROM_FILE with CREATE_DMA_HOLD call failed");
    assert_eq!(
        reply.label,
        procmgr_errors::SUCCESS,
        "CREATE_FROM_FILE with CREATE_DMA_HOLD refused"
    );
    match reply.caps()
    {
        &[handle, thread, token] => HeldSpawnTarget {
            handle,
            thread,
            token,
        },
        other => panic!(
            "CREATE_FROM_FILE with CREATE_DMA_HOLD replied {} caps",
            other.len()
        ),
    }
}

/// memmgr's free-pool size, asserting the query succeeds.
fn pool_free() -> u64
{
    std::os::seraph::memmgr_pool_free_bytes().expect("memmgr QUERY_POOL_STATUS failed")
}

/// Whether memmgr's free pool reads `level` within [`DMA_HOLD_POLLS`] polls.
fn pool_returns_to(level: u64) -> bool
{
    for _ in 0..DMA_HOLD_POLLS
    {
        if pool_free() == level
        {
            return true;
        }
        std::thread::yield_now();
    }
    false
}

/// Start the held child behind `handle`, wait for it to exit, and destroy it,
/// so procmgr has torn it down before the call returns.
fn run_held_child_to_teardown(handle: u64)
{
    use ipc::{IpcMessage, procmgr_errors, procmgr_labels, procmgr_process_state};

    expect_reply(
        handle,
        &IpcMessage::new(procmgr_labels::START_PROCESS),
        procmgr_errors::SUCCESS,
        "START_PROCESS of the held child",
    );
    let exited = (0..DMA_HOLD_EXIT_POLLS).any(|_| {
        let exited = process_state_and_reason(handle).0 == procmgr_process_state::EXITED;
        if !exited
        {
            std::thread::yield_now();
        }
        exited
    });
    assert!(exited, "the held child did not exit");
    expect_reply(
        handle,
        &IpcMessage::new(procmgr_labels::DESTROY_PROCESS),
        procmgr_errors::SUCCESS,
        "DESTROY_PROCESS of the exited held child",
    );
}

/// procmgr's held reclaim (`CREATE_DMA_HOLD`, `RELEASE_HOLD`;
/// `services/procmgr/docs/ipc-interface.md` § Label 1 and § Label 3): a held
/// child that was started keeps its pages out of memmgr's free pool after its
/// teardown, until its creator's `RELEASE_HOLD` on the release token, which
/// returns them, and a second release finds nothing; `RELEASE_HOLD` on the
/// process handle, whose badge is of another kind than the release token's
/// (`RELEASE_TOKEN`) as every copy of the child's own procmgr cap's is, is
/// refused and the hold stays; `RELEASE_HOLD` on a live child, or on one
/// never started, finds nothing to release; `DESTROY_PROCESS` on the token,
/// a badge of another kind than the label's, is refused and leaves the child; and a held child destroyed before
/// its start is reclaimed at once. This is the procmgr
/// side of devmgr's order for a DMA-capable driver (docs/process-lifecycle.md
/// § Process Death); no boot can kill a `VirtIO` driver with a request in
/// flight and observe its frames reused
/// (services/devmgr/docs/responsibilities.md § Responsibilities).
pub fn procmgr_dma_hold_phase(_: &Caps)
{
    use ipc::{IpcMessage, procmgr_errors, procmgr_labels};

    let release = IpcMessage::new(procmgr_labels::RELEASE_HOLD);

    // Never started: no hold, reclaimed at its destroy.
    let unstarted = (0..DMA_HOLD_WINDOWS).any(|_| {
        let before = pool_free();
        let child = create_held_spawn_target();
        expect_reply(
            child.token,
            &release,
            procmgr_errors::INVALID_BADGE,
            "RELEASE_HOLD on a live held child",
        );
        // The token is a badge of its own kind, served `RELEASE_HOLD` alone:
        // a destroy sent on it is refused, and the child is untouched.
        expect_reply(
            child.token,
            &IpcMessage::new(procmgr_labels::DESTROY_PROCESS),
            ipc::gate::REQUEST_REFUSED,
            "DESTROY_PROCESS on a held child's release token",
        );
        assert_eq!(
            process_state_and_reason(child.handle).0,
            ipc::procmgr_process_state::CREATED,
            "a DESTROY_PROCESS sent on a held child's release token ended the child"
        );
        expect_reply(
            child.handle,
            &IpcMessage::new(procmgr_labels::DESTROY_PROCESS),
            procmgr_errors::SUCCESS,
            "DESTROY_PROCESS of the never-started held child",
        );
        expect_reply(
            child.token,
            &release,
            procmgr_errors::INVALID_BADGE,
            "RELEASE_HOLD on a never-started held child",
        );
        child.delete();
        pool_returns_to(before)
    });
    assert!(
        unstarted,
        "a held child destroyed before its start was not reclaimed in {DMA_HOLD_WINDOWS} windows"
    );

    // Started: held across the teardown until the release on the token.
    let mut held_seen = false;
    let started = (0..DMA_HOLD_WINDOWS).any(|_| {
        let before = pool_free();
        let child = create_held_spawn_target();
        run_held_child_to_teardown(child.handle);
        let held = !pool_returns_to(before);
        expect_reply(
            child.handle,
            &release,
            ipc::gate::REQUEST_REFUSED,
            "RELEASE_HOLD on the held child's process handle",
        );
        let still_held = !pool_returns_to(before);
        expect_reply(
            child.token,
            &release,
            procmgr_errors::SUCCESS,
            "RELEASE_HOLD on the torn-down held child's token",
        );
        expect_reply(
            child.token,
            &release,
            procmgr_errors::INVALID_BADGE,
            "second RELEASE_HOLD on the released child's token",
        );
        child.delete();
        held_seen |= held && still_held;
        held && still_held && pool_returns_to(before)
    });
    assert!(
        held_seen,
        "a started held child's pages returned to the pool before the release on its token in \
         every window"
    );
    assert!(
        started,
        "a held child's pages were not back in the pool after RELEASE_HOLD in any of \
         {DMA_HOLD_WINDOWS} windows"
    );
}

/// `QUERY_PROCESS` polls for the verified module's child to exit. A test wait bound.
const VERIFIED_MODULE_EXIT_POLLS: u32 = 100_000;

/// Map `grant` (`pages` pages) writable, run `edit` over its first `len`
/// bytes, and unmap it.
pub(super) fn edit_grant(grant: u64, pages: u64, len: usize, edit: &dyn Fn(&mut [u8]))
{
    let aspace = startup_info().self_aspace;
    let range = std::os::seraph::reserve_pages(pages).expect("reserve_pages for the module");
    let va = range.va_start();
    // SAFETY: `range` is a fresh reservation of `pages` pages from the
    // per-process arena, owned here: VA no Rust object or IPC page occupies.
    unsafe { std::os::seraph::mem_map_funded(grant, aspace, va, 0, pages, syscall::MAP_WRITABLE) }
        .expect("mapping the module grant writable failed");
    {
        // SAFETY: the `pages` pages at `va` were just mapped writable, and
        // `len` is at most their length; the slice ends before the unmap below.
        let dst = unsafe { core::slice::from_raw_parts_mut(va as *mut u8, len) };
        edit(dst);
    }
    // SAFETY: the span is `range`, mapped above; the slice over it is dead.
    unsafe { syscall::mem_unmap(aspace, va, pages) }.expect("unmapping the module grant failed");
    std::os::seraph::unreserve_pages(range);
}

/// Send `CREATE_PROCESS` of a map-only derivation of `grant` with object
/// length `len`, under `name` (no name block when `None`), and return the reply.
fn create_process_of_grant(grant: u64, len: u64, name: Option<&str>) -> ipc::IpcMessage
{
    create_process_of_grant_at(startup_info().procmgr_endpoint, grant, len, name)
}

/// [`create_process_of_grant`] sent on `procmgr`, svctest's own cap or a
/// relay's.
pub(super) fn create_process_of_grant_at(
    procmgr: u64,
    grant: u64,
    len: u64,
    name: Option<&str>,
) -> ipc::IpcMessage
{
    let transfer = syscall::cap_derive(grant, syscall::RIGHTS_MEM_MAP)
        .expect("deriving the module's transfer cap failed");
    if let Some(name) = name
    {
        create_call(
            procmgr,
            ipc::procmgr_labels::CREATE_PROCESS,
            &[len],
            name,
            &[transfer],
        )
    }
    else
    {
        let msg = ipc::IpcMessage::builder(ipc::procmgr_labels::CREATE_PROCESS)
            .word(0, len)
            .cap(transfer)
            .build();
        // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
        let reply = unsafe { ipc::ipc_call(procmgr, &msg, std::os::seraph::current_ipc_buf()) };
        // A derivation a failed call or a refused transfer left here is freed;
        // a moved one's handle is stale (docs/ipc-design.md § Message Format).
        let _ = syscall::cap_delete(transfer);
        reply
    }
    .expect("CREATE_PROCESS from the module grant: ipc_call failed")
}

/// Assert `reply` is the refusal `want` and carries no child.
fn assert_refused(reply: &ipc::IpcMessage, want: u64, what: &str)
{
    assert_eq!(reply.label, want, "{what}: procmgr replied {}", reply.label);
    assert!(
        reply.caps().is_empty(),
        "{what}: the refusal carried {} caps",
        reply.caps().len()
    );
}

/// Start the child `reply` created, wait for its clean exit, and destroy it.
fn run_created_child(reply: &ipc::IpcMessage)
{
    use ipc::{IpcMessage, procmgr_errors, procmgr_labels, procmgr_process_state};

    let &[handle, thread] = reply.caps()
    else
    {
        panic!("CREATE_PROCESS replied {} caps", reply.caps().len());
    };
    expect_reply(
        handle,
        &IpcMessage::new(procmgr_labels::START_PROCESS),
        procmgr_errors::SUCCESS,
        "START_PROCESS of the verified-module child",
    );
    let exit = (0..VERIFIED_MODULE_EXIT_POLLS).find_map(|_| {
        let (state, reason) = process_state_and_reason(handle);
        if state == procmgr_process_state::EXITED
        {
            return Some(reason);
        }
        std::thread::yield_now();
        None
    });
    let reason = exit.expect("the verified-module child did not exit");
    assert_eq!(
        reason, 0,
        "the verified-module child exited with reason {reason:#x}"
    );
    expect_reply(
        handle,
        &IpcMessage::new(procmgr_labels::DESTROY_PROCESS),
        procmgr_errors::SUCCESS,
        "DESTROY_PROCESS of the exited verified-module child",
    );
    for cap in [thread, handle]
    {
        let _ = syscall::cap_delete(cap);
    }
}

/// A module procmgr creates from is verified before it is parsed, under the
/// creator-supplied name and length (`services/procmgr/docs/ipc-interface.md`
/// § Label 1). svctest holds no boot module, so it copies
/// `/system/tests/fixtures/programs/spawn-target` into a contiguous memmgr grant and creates from
/// map-only derivations of it.
pub fn create_process_verifies_module_phase(_: &Caps)
{
    use ipc::procmgr_errors;

    let image = std::fs::read(SPAWN_TARGET_PATH)
        .expect("reading /system/tests/fixtures/programs/spawn-target failed");
    let len = image.len() as u64;
    // One byte past the image too, so the overlong request below fails on
    // the object's trailer, not on the grant's end.
    let pages = len.saturating_add(1).div_ceil(syscall_abi::PAGE_SIZE);
    let (grant, region_id) =
        super::memmgr::try_request_contiguous(u32::try_from(pages).expect("page count fits u32"))
            .unwrap_or_else(|label| panic!("REQUEST_MEMORY_CAPS status {label:#x}"));
    edit_grant(grant, pages, image.len(), &|dst| {
        dst.copy_from_slice(&image);
    });

    // Defect guarded: a module under its own name and exact length is not
    // accepted, or the child it yields does not run.
    let reply = create_process_of_grant(grant, len, Some(SPAWN_TARGET_PATH));
    assert_eq!(
        reply.label,
        procmgr_errors::SUCCESS,
        "CREATE_PROCESS of the module under its own name replied {}",
        reply.label
    );
    run_created_child(&reply);

    // Defect guarded: a module is accepted under a name other than the one it
    // was signed under.
    let reply = create_process_of_grant(
        grant,
        len,
        Some("/system/tests/fixtures/programs/spawn-targer"),
    );
    assert_refused(
        &reply,
        procmgr_errors::SIGNATURE_REFUSED,
        "CREATE_PROCESS under a different name",
    );

    // Defect guarded: a create without a name block reaches the module.
    let reply = create_process_of_grant(grant, len, None);
    assert_refused(
        &reply,
        procmgr_errors::INVALID_ARGUMENT,
        "CREATE_PROCESS without a name block",
    );

    // Defect guarded: a zero length reaches the module's bytes.
    let reply = create_process_of_grant(grant, 0, Some(SPAWN_TARGET_PATH));
    assert_refused(
        &reply,
        procmgr_errors::INVALID_ARGUMENT,
        "CREATE_PROCESS with a zero length",
    );

    // Defect guarded: the creator-supplied length is not part of what is
    // verified; an object end one byte later leaves its trailer unparsed.
    let longer = len.checked_add(1).expect("the length plus one fits a u64");
    let reply = create_process_of_grant(grant, longer, Some(SPAWN_TARGET_PATH));
    assert_refused(
        &reply,
        procmgr_errors::SIGNATURE_REFUSED,
        "CREATE_PROCESS with a length one byte too long",
    );

    // Defect guarded: a module whose body changed after signing is accepted.
    let at = image.len() / 2;
    let flip = |dst: &mut [u8]| {
        let byte = dst.get_mut(at).expect("the flipped byte lies in the image");
        *byte ^= 0xFF;
    };
    edit_grant(grant, pages, image.len(), &flip);
    let reply = create_process_of_grant(grant, len, Some(SPAWN_TARGET_PATH));
    assert_refused(
        &reply,
        procmgr_errors::SIGNATURE_REFUSED,
        "CREATE_PROCESS of a module with one changed byte",
    );
    edit_grant(grant, pages, image.len(), &flip);

    super::memmgr::release_grant(grant, region_id);
    std::os::seraph::log!("create_process_verifies_module: {pages} pages verified");
}

/// procmgr refuses a `CREATE_FROM_FILE` of `/system/tests/fixtures/programs/spawn-target` under
/// another name with `SIGNATURE_REFUSED` and creates no child.
pub fn create_from_file_refuses_wrong_name_phase(_: &Caps)
{
    use ipc::{procmgr_errors, procmgr_labels};

    let (file, size) = spawn_target_file();
    // Defect guarded: a file is accepted under a name other than the one it
    // was signed under.
    let reply = create_call(
        startup_info().procmgr_endpoint,
        procmgr_labels::CREATE_FROM_FILE,
        &[size],
        "/system/tests/fixtures/programs/spawn-targer",
        &[file],
    )
    .expect("raw CREATE_FROM_FILE call failed");
    assert_refused(
        &reply,
        procmgr_errors::SIGNATURE_REFUSED,
        "CREATE_FROM_FILE under a different name",
    );
}

/// procmgr refuses to create a process from a binary that declares no release
/// this image serves, with `RELEASE_NOT_SERVED` and no child, whatever the
/// create: a `CREATE_FROM_FILE` and a `CREATE_PROCESS` from a grant of each
/// release fixture (`svctest_fixtures::RELEASE_FIXTURES`), signed like every
/// fixture, so each passes the signature check and reaches the release check.
/// Every outcome is logged before any is asserted, so one run shows them all.
pub fn procmgr_release_refusals_phase(_: &Caps)
{
    use ipc::{procmgr_errors, procmgr_labels};

    let procmgr = startup_info().procmgr_endpoint;
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let mut outcomes = Vec::new();
    for fixture in svctest_fixtures::RELEASE_FIXTURES
    {
        let name = fixture.path.rsplit('/').next().unwrap_or(fixture.path);
        let programs = fixture_programs_dir();
        let (file, _, size) =
            crate::ipc_util::ns::ns_lookup(programs, name.as_bytes(), 0xFFFF, ipc_buf)
                .unwrap_or_else(|e| panic!("ns_lookup {} failed ({e:?})", fixture.path));
        let _ = syscall::cap_delete(programs);
        let reply = create_call(
            procmgr,
            procmgr_labels::CREATE_FROM_FILE,
            &[size],
            fixture.path,
            &[file],
        )
        .expect("raw CREATE_FROM_FILE call failed");
        outcomes.push((format!("CREATE_FROM_FILE of {}", fixture.path), reply));

        let image = std::fs::read(fixture.path)
            .unwrap_or_else(|e| panic!("reading {} failed ({e})", fixture.path));
        let len = image.len() as u64;
        let pages = len.div_ceil(syscall_abi::PAGE_SIZE);
        let (grant, region_id) = super::memmgr::try_request_contiguous(
            u32::try_from(pages).expect("page count fits u32"),
        )
        .unwrap_or_else(|label| panic!("REQUEST_MEMORY_CAPS status {label:#x}"));
        edit_grant(grant, pages, image.len(), &|dst| {
            dst.copy_from_slice(&image);
        });
        let reply = create_process_of_grant(grant, len, Some(fixture.path));
        super::memmgr::release_grant(grant, region_id);
        outcomes.push((format!("CREATE_PROCESS of {}", fixture.path), reply));
    }
    for (what, reply) in &outcomes
    {
        std::os::seraph::log!(
            "procmgr_release_refusals: {what}: replied {} with {} caps",
            reply.label,
            reply.caps().len()
        );
    }
    // Defect guarded: a binary with no release note, one that does not
    // decode, or one of a release the image does not serve, created by
    // either create.
    for (what, reply) in &outcomes
    {
        assert_refused(reply, procmgr_errors::RELEASE_NOT_SERVED, what);
    }
}

/// `CONFIGURE_PIPE` cells on a child created (and never started) through raw
/// `CREATE_FROM_FILE`: an unknown direction is refused, the first stdout
/// configuration succeeds, and a second one for stdout is refused, since an
/// installed triple cannot be replaced. procmgr does not check the caps'
/// types, so spare caps stand in for the shmem page and notifications.
fn configure_pipe_refusals()
{
    use ipc::{IpcMessage, procmgr_errors, procmgr_labels};

    let (file, size) = spawn_target_file();
    let reply = create_call(
        startup_info().procmgr_endpoint,
        procmgr_labels::CREATE_FROM_FILE,
        &[size],
        SPAWN_TARGET_PATH,
        &[file],
    )
    .expect("raw CREATE_FROM_FILE call failed");
    assert_eq!(
        reply.label,
        procmgr_errors::SUCCESS,
        "raw CREATE_FROM_FILE refused"
    );
    let (handle, thread) = match reply.caps()
    {
        &[handle, thread] => (handle, thread),
        other => panic!("CREATE_FROM_FILE replied {} caps", other.len()),
    };
    let pipe = |direction: u64| {
        IpcMessage::builder(procmgr_labels::CONFIGURE_PIPE)
            .word(0, direction)
            .word(1, 0)
            .cap(spare_cap())
            .cap(spare_cap())
            .cap(spare_cap())
            .build()
    };
    expect_reply(
        handle,
        &pipe(7),
        procmgr_errors::INVALID_ARGUMENT,
        "CONFIGURE_PIPE with an unknown direction",
    );
    expect_reply(
        handle,
        &pipe(procmgr_labels::PIPE_DIR_STDOUT),
        procmgr_errors::SUCCESS,
        "first CONFIGURE_PIPE for stdout",
    );
    expect_reply(
        handle,
        &pipe(procmgr_labels::PIPE_DIR_STDOUT),
        procmgr_errors::INVALID_ARGUMENT,
        "second CONFIGURE_PIPE for stdout",
    );
    expect_reply(
        handle,
        &IpcMessage::new(procmgr_labels::DESTROY_PROCESS),
        procmgr_errors::SUCCESS,
        "DESTROY_PROCESS of the never-started child",
    );
    let _ = syscall::cap_delete(thread);
    let _ = syscall::cap_delete(handle);
}

/// procmgr serves `BIND_DEATH_OBSERVER` as
/// `services/procmgr/docs/ipc-interface.md` § Label 25 specifies: refused by
/// the request gate on svctest's own procmgr cap, which is no process handle,
/// and on a handle without a queue cap; `INVALID_ARGUMENT` with a cap that
/// lacks `POST`; bound on a handle with a `POST` cap, which takes the queue's one
/// observer node, so a second bind is refused `OUT_OF_MEMORY`; and
/// `INVALID_BADGE` once the child is destroyed. Each refused request carries
/// a cap, which procmgr deletes. A fault's post through such a binding is
/// checked end to end by the devmgr on-demand bind phase.
fn bind_death_observer_cells()
{
    use ipc::{IpcMessage, procmgr_errors, procmgr_labels};

    let queue =
        std::os::seraph::object_slab_retype(syscall_abi::event_queue_retype_bytes(1, 1), |slab| {
            syscall::event_queue_create_observed(slab, 1, 1).ok()
        })
        .expect("BIND_DEATH_OBSERVER: event queue creation failed");
    let post = || {
        syscall::cap_derive(queue, syscall::RIGHTS_EQ_POST)
            .expect("deriving a POST cap on the queue failed")
    };
    let bind = |cap: Option<u64>| {
        let builder = IpcMessage::builder(procmgr_labels::BIND_DEATH_OBSERVER).word(0, 0x5EED);
        match cap
        {
            Some(cap) => builder.cap(cap).build(),
            None => builder.build(),
        }
    };
    let procmgr = startup_info().procmgr_endpoint;
    expect_reply(
        procmgr,
        &bind(Some(post())),
        ipc::gate::REQUEST_REFUSED,
        "BIND_DEATH_OBSERVER on svctest's own procmgr cap",
    );

    let (file, size) = spawn_target_file();
    let reply = create_call(
        procmgr,
        procmgr_labels::CREATE_FROM_FILE,
        &[size],
        SPAWN_TARGET_PATH,
        &[file],
    )
    .expect("raw CREATE_FROM_FILE call failed");
    assert_eq!(
        reply.label,
        procmgr_errors::SUCCESS,
        "raw CREATE_FROM_FILE refused"
    );
    let (handle, thread) = match reply.caps()
    {
        &[handle, thread] => (handle, thread),
        other => panic!("CREATE_FROM_FILE replied {} caps", other.len()),
    };
    expect_reply(
        handle,
        &bind(None),
        ipc::gate::REQUEST_REFUSED,
        "BIND_DEATH_OBSERVER without a queue cap",
    );
    let recv_only = syscall::cap_derive(queue, syscall::RIGHTS_EQ_RECV)
        .expect("deriving a RECV-only cap on the queue failed");
    expect_reply(
        handle,
        &bind(Some(recv_only)),
        procmgr_errors::INVALID_ARGUMENT,
        "BIND_DEATH_OBSERVER with a queue cap lacking POST",
    );
    expect_reply(
        handle,
        &bind(Some(post())),
        procmgr_errors::SUCCESS,
        "BIND_DEATH_OBSERVER on a process handle",
    );
    expect_reply(
        handle,
        &bind(Some(post())),
        procmgr_errors::OUT_OF_MEMORY,
        "BIND_DEATH_OBSERVER past the queue's observer nodes",
    );
    expect_reply(
        handle,
        &IpcMessage::new(procmgr_labels::DESTROY_PROCESS),
        procmgr_errors::SUCCESS,
        "DESTROY_PROCESS of the observed child",
    );
    expect_reply(
        handle,
        &bind(Some(post())),
        procmgr_errors::INVALID_BADGE,
        "BIND_DEATH_OBSERVER on the handle of a destroyed child",
    );
    for cap in [thread, handle, queue]
    {
        let _ = syscall::cap_delete(cap);
    }
}

/// argv[1] of the child that checks procmgr destroys a child whose create
/// reply it cannot deliver; see [`undeliverable_reply_child_main`].
const UNDELIVERABLE_ROLE: &str = "undeliverable-reply-child";
/// Exit code: a namespace lookup failed.
const UNDELIVERABLE_LOOKUP_FAILED: i32 = 2;
/// Exit code: the create reply reached the child, or procmgr refused the
/// create, instead of the reply transfer failing.
const UNDELIVERABLE_REPLY_DELIVERED: i32 = 3;
/// Exit code: a `QUERY_POOL_STATUS` call to memmgr failed.
const UNDELIVERABLE_POOL_QUERY_FAILED: i32 = 4;
/// Exit code: memmgr's free pool never returned to its level before the
/// create, in any window, so the created child's pages stayed accounted.
const UNDELIVERABLE_NEVER_RECLAIMED: i32 = 5;
/// Exit code: the `CREATE_FROM_FILE` call itself failed.
const UNDELIVERABLE_CALL_FAILED: i32 = 6;
/// Exit code: a memmgr grant spending the IPC receive reserve neither landed
/// nor failed its transfer.
const UNDELIVERABLE_GRANT_FAILED: i32 = 7;
/// Sample windows the child retries: memmgr's free-pool size is system-wide,
/// and other processes (crasher shares the boot) can move it inside one.
const UNDELIVERABLE_WINDOWS: u32 = 8;
/// Pool queries per window while procmgr's teardown of the created child
/// reaches memmgr. A test wait bound: it limits only how long a window polls.
const UNDELIVERABLE_POLLS: u32 = 256;

/// Child role: exhaust this process's `CSpace`, its IPC receive reserve
/// included, so procmgr's two-cap create reply cannot land, issue
/// `CREATE_FROM_FILE`, and check that the reply transfer fails and that
/// procmgr then destroys the child it created —
/// memmgr's free pool returns to its level before the create, which it does
/// not while the suspended child holds its pages. Runs without heap
/// allocation after the exhaustion, since a heap refill needs a free slot.
fn undeliverable_reply_child_main() -> !
{
    use ipc::{IpcMessage, procmgr_labels};

    let info = startup_info();
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let lookup = |dir: u64, name: &[u8]| {
        crate::ipc_util::ns::ns_lookup(dir, name, 0xFFFF, ipc_buf)
            .unwrap_or_else(|_| std::process::exit(UNDELIVERABLE_LOOKUP_FAILED))
    };
    let mut programs = std::os::seraph::root_dir_cap();
    for name in [
        &b"system"[..],
        &b"tests"[..],
        &b"fixtures"[..],
        &b"programs"[..],
    ]
    {
        let next = lookup(programs, name).0;
        if programs != std::os::seraph::root_dir_cap()
        {
            let _ = syscall::cap_delete(programs);
        }
        programs = next;
    }
    let (mut file, _, size) = lookup(programs, b"spawn-target");

    // Fill every general slot, then spend the IPC receive reserve, which
    // general allocations leave free, on one-page memmgr grants: each lands
    // until the reserve is gone. The create call then moves the file cap
    // out, freeing one slot, and the reply's two caps cannot both land.
    while syscall::cap_derive(info.procmgr_endpoint, syscall::RIGHTS_EP_SEND).is_ok()
    {}
    for _ in 0..=syscall_abi::CSPACE_IPC_RECV_RESERVE
    {
        let grant = IpcMessage::builder(ipc::memmgr_labels::REQUEST_MEMORY_CAPS)
            .word(0, 1)
            .build();
        // SAFETY: `ipc_buf` is the kernel-registered IPC buffer page.
        match unsafe { ipc::ipc_call(info.memmgr_endpoint, &grant, ipc_buf) }
        {
            Ok(reply) if reply.label == syscall::IPC_REPLY_TRANSFER_FAILED => break,
            Ok(reply) if reply.label == ipc::memmgr_errors::SUCCESS && !reply.caps().is_empty() =>
            {
            }
            _ => std::process::exit(UNDELIVERABLE_GRANT_FAILED),
        }
    }

    for window in 0..UNDELIVERABLE_WINDOWS
    {
        if window > 0
        {
            // The slot the previous create freed takes the new file cap.
            file = lookup(programs, b"spawn-target").0;
        }
        let Some(before) = std::os::seraph::memmgr_pool_free_bytes()
        else
        {
            std::process::exit(UNDELIVERABLE_POOL_QUERY_FAILED);
        };
        match create_call(
            info.procmgr_endpoint,
            procmgr_labels::CREATE_FROM_FILE,
            &[size],
            SPAWN_TARGET_PATH,
            &[file],
        )
        {
            Ok(reply) if reply.label == syscall::IPC_REPLY_TRANSFER_FAILED =>
            {}
            Ok(_) => std::process::exit(UNDELIVERABLE_REPLY_DELIVERED),
            Err(_) => std::process::exit(UNDELIVERABLE_CALL_FAILED),
        }
        for _ in 0..UNDELIVERABLE_POLLS
        {
            match std::os::seraph::memmgr_pool_free_bytes()
            {
                Some(now) if now == before => std::process::exit(0),
                Some(_) => std::thread::yield_now(),
                None => std::process::exit(UNDELIVERABLE_POOL_QUERY_FAILED),
            }
        }
    }
    std::process::exit(UNDELIVERABLE_NEVER_RECLAIMED);
}
