// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/property/procmgr.rs

//! procmgr's protocols. procmgr reads a create or `READ_VERIFIED` request's
//! name ([`create_name`], [`read_verified_name`]) and a `READ_VERIFIED`
//! request's words ([`ReadVerifiedRequest::decode`]), a `READ_APP_FILE`
//! request's ([`ReadAppFileRequest::decode`]), a `CREATE_FROM_APP` request's app
//! block ([`AppTarget::decode`]), a `QUERY_ROOT` request's pin
//! ([`QueryRootRequest::decode`]), a `QUERY_SENDER_IDENTITY` request's words
//! ([`SenderIdentityRequest::decode`]), an `OBSERVE` request's
//! ([`ObserveRequest::decode`]), a `START_PROCESS` request's numbers
//! ([`start_numbers`]) and a create's argv/env header
//! ([`ArgvEnvHeader::from_words`]). Its clients read its list entries
//! ([`unpack_list_entry`], [`unpack_child_entry`]), a `READ_VERIFIED` reader its
//! reply ([`ReadVerifiedReply::decode`]), a launcher its `QUERY_IDENTITY` answer
//! ([`IdentityAnswer::decode`]), a view service its `QUERY_ROOT` answer
//! ([`RootScope::decode`]), a process handle's holder its `QUERY_PROCESS` answer
//! ([`process_reason`]), a debugger its `MAKE_RESIDENT` and `MAKE_PRIVATE`
//! replies and the step after each ([`debug_replies_hold`]), and a caller it
//! refuses `BUSY` the caps the refusal returns ([`busy_reply_holds`]). The
//! layout of its snapshot object is `super::snapshot`'s.

use syscall_abi::{MSG_CAP_SLOTS_MAX, MSG_DATA_WORDS_MAX};

use super::{Input, WORD, byte, le64, message, packs_name, same_bytes, same_words, word_of};
use crate::badge::{Kind, Rights};
use crate::bootstrap::unpack_named;
use crate::procmgr_busy::{self, Step};
use crate::procmgr_debug_client::{
    Next as ResidentNext, PENDING_TRIES, ResidentStep, next as resident_next, private_reply,
    resident_reply,
};
use crate::procmgr_labels::{
    self, APP_TARGET_MAX_WORDS, ARGV_ENV_HEADER_WORDS, AppTarget, ArgvEnvHeader,
    CREATE_APP_ENTRY_MAX, CREATE_APP_IDENTIFIER_MAX, CREATE_APP_OWN_PROGRAM, CREATE_APP_PATH_MAX,
    CREATE_ARGV_ENV, CREATE_MEMORY_MAX, CREATE_NAME_MAX, EVENTS_MAX, EXIT_AS_WORDS, ExitAsRequest,
    IDENTITY_FLAGS, IDENTITY_RECORDED, IDENTITY_REPLY_MAX_WORDS, IDENTITY_TARGET_WORD,
    INDEX_ADMIT_LOCAL, INDEX_ADMIT_MAX, INTERRUPT_WORDS, IdentityAnswer, InterruptRequest,
    LIST_CHILDREN_WORDS_PER_ENTRY, LIST_PROCESSES_PAGE, LIST_PROCESSES_WORDS_PER_ENTRY, LocalRoot,
    NARROW_WORDS, NarrowRequest, OBSERVE_TRANSITIONS, OPEN_INDEX_MAX_WORDS, OPEN_INDEX_REPLY_WORDS,
    ObserveRequest, OpenIndexReply, OpenIndexRequest, QUERY_ROOT_WORDS, QueryRootRequest,
    READ_APP_FILE_MAX_WORDS, READ_APP_FILE_PATH_MAX, READ_APP_FILE_PATH_WORD, READ_MEMBER,
    READ_MEMBER_NAME_MAX, READ_VERIFIED_REPLY_WORDS, ROOT_SCOPE_WORDS, ReadAppFileRequest,
    ReadMemberRequest, ReadVerifiedReply, ReadVerifiedRequest, RootScope, SENDER_IDENTITY_WORDS,
    SenderIdentityRequest, TRUST_COUNT_MAX, TRUST_DIR_MACHINE, TRUST_SCOPE_MACHINE,
    TRUST_SCOPE_OWNER, TRUST_SCOPE_SYSTEM, TakenEvents, create_name, pack_child_entry,
    pack_list_entry, read_verified_name, start_numbers, trust_dirs, unpack_child_entry,
    unpack_list_entry,
};
use crate::procmgr_process_state::{EXITED, process_reason};
use crate::svcmgr_labels::NAME_MAX;
use crate::{IpcMessage, memmgr_labels, name_block, procmgr_errors};

/// The checks of procmgr's protocols on `input`: its request tables, its
/// requests, its replies, its processes', children's and jobs' list entries,
/// and each data word read as an observer event's payload.
pub(super) fn holds(input: &Input<'_>)
{
    let (msg, data) = (input.message(), input.data());
    input.gate_holds(&procmgr_labels::TABLE);
    input.gate_holds(&procmgr_labels::CRASH_TABLE);
    input.gate_holds(&procmgr_labels::DEBUGGER_TABLE);
    procmgr_names_hold(msg);
    verified_requests_hold(msg);
    procmgr_replies_hold(msg, input.caps(), data, input.datum(0), input.shape());
    debug_replies_hold(
        msg,
        input.datum(3),
        input.datum(4),
        u32::from(input.shape_pair(4)),
    );
    process_reason_holds(input.datum(0), input.datum(1), input.label());
    for index in 0..=LIST_PROCESSES_PAGE
    {
        list_entry_holds(data, index);
        list_entry_round_trip_holds(data, index);
        child_entry_holds(data, index);
        child_entry_round_trip_holds(data, index);
        job_entry_holds(data, index);
    }
    for &word in data
    {
        observer_event_holds(word);
    }
}

/// [`create_name`] reads the name block of a create request at word 1, past
/// [`ARGV_ENV_HEADER_WORDS`] more words when the label sets
/// [`CREATE_ARGV_ENV`] and one more when it sets [`CREATE_MEMORY_MAX`], at
/// most [`CREATE_NAME_MAX`] bytes, and `procmgr_labels::unsealed_path` the
/// same block of a `CREATE_UNSEALED` request, at most
/// `procmgr_labels::CREATE_UNSEALED_PATH_MAX` bytes; [`read_verified_name`]
/// the block at word 2 of a `READ_VERIFIED` request, to the same limit as a
/// create's name. An argv/env header's
/// words read back as the header they carry.
pub(crate) fn procmgr_names_hold(req: &IpcMessage)
{
    let mut at: usize = 1;
    if req.label & CREATE_ARGV_ENV != 0
    {
        at = at.saturating_add(ARGV_ENV_HEADER_WORDS);
    }
    if req.label & CREATE_MEMORY_MAX != 0
    {
        at = at.saturating_add(1);
    }
    let same = |a: Option<&[u8]>, b: Option<&[u8]>| match (a, b)
    {
        (None, None) => true,
        (Some(a), Some(b)) => core::ptr::eq(a, b),
        _ => false,
    };
    assert!(
        same(create_name(req), name_block(req, at, CREATE_NAME_MAX)),
        "a create request's name was misplaced"
    );
    assert!(
        same(read_verified_name(req), name_block(req, 2, CREATE_NAME_MAX)),
        "a READ_VERIFIED request's name was misplaced"
    );
    assert!(
        same(
            crate::procmgr_labels::unsealed_path(req),
            name_block(req, at, crate::procmgr_labels::CREATE_UNSEALED_PATH_MAX)
        ),
        "a CREATE_UNSEALED request's path was misplaced"
    );
    let words = [
        word_of(req, 1),
        word_of(req, 2),
        word_of(req, 3),
        word_of(req, 4),
    ];
    let header = ArgvEnvHeader::from_words(words);
    assert_eq!(
        (
            header.args_bytes,
            header.args_count,
            header.env_bytes,
            header.env_count
        ),
        (words[0], words[1], words[2], words[3]),
        "an argv/env header was misread"
    );
    assert!(
        header.to_words().iter().zip(&words).all(|(a, b)| a == b),
        "an argv/env header does not round-trip"
    );
}

/// [`ReadVerifiedRequest::decode`] takes a request exactly when its length,
/// word 0, is not zero and its name block at word 2 is read
/// ([`read_verified_name`]), and then reads word 0, word 1 and that block.
pub(crate) fn read_verified_request_holds(req: &IpcMessage)
{
    let name = name_block(req, 2, CREATE_NAME_MAX);
    let expected = name.filter(|_| word_of(req, 0) != 0);
    let decoded = ReadVerifiedRequest::decode(req);
    assert_eq!(
        decoded.is_some(),
        expected.is_some(),
        "a READ_VERIFIED request was judged otherwise"
    );
    if let (Some(read), Some(name)) = (decoded, expected)
    {
        assert!(
            read.len == word_of(req, 0)
                && read.role == word_of(req, 1)
                && core::ptr::eq(read.name, name),
            "a READ_VERIFIED request's words were misread"
        );
    }
}

/// [`ReadVerifiedReply::decode`] takes a reply of at least 19 data words and
/// reads words 0 to 2 as the body's length, the region and the pages, and
/// words 3 to 10 and 11 to 18 as the body's SHA-512 and the root's pin, each
/// word's bytes in little-endian order; [`ReadVerifiedReply::words`] gives
/// back the 19 words read.
pub(crate) fn read_verified_reply_holds(words: &[u64])
{
    let decoded = ReadVerifiedReply::decode(words);
    assert_eq!(
        decoded.is_some(),
        words.len() >= 19,
        "a READ_VERIFIED reply's length was judged otherwise"
    );
    let Some(reply) = decoded
    else
    {
        return;
    };
    let at = |i: usize| words.get(i).copied().unwrap_or(0);
    // A 64-byte field is walked as its 8 words of 8 bytes each, so no loop
    // runs past the harness's unwind bound.
    let field_is = |held: &[u8; 64], first: usize| {
        (0..64 / WORD).all(|w| {
            (0..WORD).all(|b| {
                held.get(w.saturating_mul(WORD).saturating_add(b)).copied()
                    == Some(byte(at(first.saturating_add(w)), b))
            })
        })
    };
    assert!(
        reply.body_len == at(0)
            && reply.region == at(1)
            && reply.pages == at(2)
            && field_is(&reply.digest, 3)
            && field_is(&reply.pin, 11),
        "a READ_VERIFIED reply's words were misread"
    );
    // Word by word, so no loop runs past the harness's unwind bound, as a
    // slice comparison's walk of the reply's bytes would.
    let encoded = reply.words();
    assert!(
        (0..READ_VERIFIED_REPLY_WORDS).all(|i| encoded.get(i) == words.get(i)),
        "a READ_VERIFIED reply does not round-trip"
    );
}

/// [`procmgr_busy::step`] judges a reply to a request that carried
/// `request`'s caps an answer unless its label is `BUSY`, a retry when a
/// `BUSY` reply carries back as many caps as the request sent, and a
/// mismatch otherwise; [`procmgr_busy::take_reply`] judges it the same and
/// writes the reply's caps into the request, in their order, on a retry
/// only, and changes nothing else of the request.
pub(crate) fn busy_reply_holds(request: &IpcMessage, reply: &IpcMessage)
{
    let sent = request.caps().len();
    let expected = if reply.label != procmgr_errors::BUSY
    {
        Step::Answer
    }
    else if reply.caps().len() == sent
    {
        Step::Retry
    }
    else
    {
        Step::Mismatched
    };
    assert_eq!(
        procmgr_busy::step(sent, reply),
        expected,
        "a reply to a BUSY-refusable request was judged otherwise"
    );
    let mut taken = *request;
    assert_eq!(
        procmgr_busy::take_reply(&mut taken, reply),
        expected,
        "a reply taken into its request was judged otherwise"
    );
    let caps = if expected == Step::Retry
    {
        reply.caps()
    }
    else
    {
        request.caps()
    };
    // Word by word and cap by cap, so no loop runs past the harness's unwind
    // bound.
    assert!(
        taken.label == request.label
            && taken.badge == request.badge
            && taken.word_count() == request.word_count()
            && (0..request.word_count()).all(|i| taken.word(i) == request.word(i)),
        "taking a reply changed the request's label, badge or words"
    );
    assert!(
        taken.caps().len() == caps.len()
            && (0..caps.len()).all(|i| taken.caps().get(i) == caps.get(i)),
        "taking a reply left the request other caps than it should"
    );
}

/// The checks of procmgr's replies: `READ_VERIFIED`'s words, and
/// [`busy_reply_holds`] of `reply` to a request labelled `label` with the
/// data words `data` that carried the first caps of `caps`, as many as the
/// shape's byte 3 names.
fn procmgr_replies_hold(reply: &IpcMessage, caps: &[u64], data: &[u64], label: u64, shape: u64)
{
    read_verified_reply_holds(data);
    let sent = usize::from(byte(shape, 3)) % (MSG_CAP_SLOTS_MAX + 1);
    busy_reply_holds(
        &message(label, caps.get(..sent).unwrap_or(caps), data),
        reply,
    );
}

/// The checks of procmgr's verified-read requests: `READ_VERIFIED`'s and
/// `READ_APP_FILE`'s.
fn verified_requests_hold(msg: &IpcMessage)
{
    read_verified_request_holds(msg);
    read_app_file_request_holds(msg);
    app_requests_hold(msg);
}

/// [`ReadAppFileRequest::decode`] takes a request exactly when its name
/// block at word 16 is read (`name_block`, at most 255 bytes), and then
/// reads words 0 to 7 as the root's pin and words 8 to 15 as the seal hash,
/// each word's bytes in little-endian order, and the block as the path; what
/// it reads, sent again as [`ReadAppFileRequest::encode`] writes it, is read
/// back the same.
pub(crate) fn read_app_file_request_holds(req: &IpcMessage)
{
    let path = name_block(req, READ_APP_FILE_PATH_WORD, READ_APP_FILE_PATH_MAX);
    let decoded = ReadAppFileRequest::decode(req);
    assert_eq!(
        decoded.is_some(),
        path.is_some(),
        "a READ_APP_FILE request was judged otherwise"
    );
    let (Some(read), Some(path)) = (decoded, path)
    else
    {
        return;
    };
    // A 64-byte field is walked as its 8 words of 8 bytes each, so no loop
    // runs past the harness's unwind bound.
    let field_is = |held: &[u8; 64], first: usize| {
        (0..64 / WORD).all(|w| {
            (0..WORD).all(|b| {
                held.get(w.saturating_mul(WORD).saturating_add(b)).copied()
                    == Some(byte(word_of(req, first.saturating_add(w)), b))
            })
        })
    };
    assert!(
        field_is(&read.pin, 0) && field_is(&read.seal_hash, 8) && core::ptr::eq(read.path, path),
        "a READ_APP_FILE request's words were misread"
    );
    let mut words = [0u64; READ_APP_FILE_MAX_WORDS];
    let sent = read
        .encode(&mut words)
        .and_then(|count| words.get(..count))
        .map(|words| IpcMessage::builder(req.label).words(0, words).build());
    let again = sent.as_ref().and_then(ReadAppFileRequest::decode);
    // The 64-byte fields are compared a word's 8 bytes at a time, so no
    // comparison runs past the harness's unwind bound.
    let same = |a: &[u8; 64], b: &[u8; 64]| {
        a.as_chunks::<8>()
            .0
            .iter()
            .zip(b.as_chunks::<8>().0)
            .all(|(a, b)| a == b)
    };
    assert!(
        again.is_some_and(|again| same(&again.pin, &read.pin)
            && same(&again.seal_hash, &read.seal_hash)
            && again.path == read.path),
        "a READ_APP_FILE request was not read back as it was built"
    );
}

/// [`OpenIndexRequest::decode`] takes a request exactly when its word count
/// is 3 plus 8 for each pin, its word 2 sets no bit above
/// [`INDEX_ADMIT_LOCAL`] and holds below it the number of pins, 0 to
/// [`INDEX_ADMIT_MAX`] with that flag and 1 to [`INDEX_ADMIT_MAX`] without
/// it, and its words 0 and 1 (the counts) are each at most
/// [`TRUST_COUNT_MAX`], and then reads the counts from words 0 and 1, the
/// flag from word 2 and the pins from word 3 on, each word's bytes in
/// little-endian order; what it reads, sent again as
/// [`OpenIndexRequest::encode`] writes it, is read back the same and is the
/// words read.
pub(crate) fn open_index_request_holds(req: &IpcMessage)
{
    if let Some(read) = open_index_request_read_holds(req)
    {
        open_index_round_trip_holds(req, &read);
        open_index_built_holds(
            read.machine_count,
            read.owner_count,
            read.local,
            read.pins(),
        );
    }
}

/// The reading of [`open_index_request_holds`], without the write back:
/// [`OpenIndexRequest::decode`] takes `req` exactly when the layout holds
/// it and reads its counts and pins from their words; gives what it read.
pub(crate) fn open_index_request_read_holds(req: &IpcMessage) -> Option<OpenIndexRequest>
{
    let flags = word_of(req, 2);
    let local = flags & INDEX_ADMIT_LOCAL != 0;
    let pins = flags & (INDEX_ADMIT_LOCAL - 1);
    let layout = req.word_count() >= 3
        && flags >> 9 == 0
        && (u64::from(!local)..=INDEX_ADMIT_MAX as u64).contains(&pins)
        && req.word_count() as u64 == pins.saturating_mul(8).saturating_add(3)
        && word_of(req, 0) <= TRUST_COUNT_MAX
        && word_of(req, 1) <= TRUST_COUNT_MAX;
    let decoded = OpenIndexRequest::decode(req);
    assert_eq!(
        decoded.is_some(),
        layout,
        "an OPEN_INDEX request was judged otherwise"
    );
    let read = decoded?;
    assert!(
        read.machine_count == word_of(req, 0)
            && read.owner_count == word_of(req, 1)
            && read.local.is_admitted() == local
            && read.pins().len() as u64 == pins,
        "an OPEN_INDEX request's counts were misread"
    );
    let mut at = 3;
    for pin in read.pins()
    {
        assert!(
            digest_is(pin, req, at),
            "an OPEN_INDEX request's pin was misread"
        );
        at = at.saturating_add(8);
    }
    Some(read)
}

/// [`OpenIndexRequest::new`] builds a request exactly when each count is at
/// most [`TRUST_COUNT_MAX`] and `pins` are at most [`INDEX_ADMIT_MAX`] and
/// at least 1 without `local`, and what it builds, written by
/// [`OpenIndexRequest::encode`], is 3 words, the counts and the number of
/// pins with [`INDEX_ADMIT_LOCAL`] when `local` admits the local root, and 8
/// words for each pin,
/// each word's bytes in little-endian order, with the pins it was given. That
/// a request so written is read back whole is
/// [`open_index_request_read_holds`]'s.
pub(crate) fn open_index_built_holds(
    machine_count: u64,
    owner_count: u64,
    local: LocalRoot,
    pins: &[[u8; 64]],
)
{
    let built = OpenIndexRequest::new(machine_count, owner_count, local, pins);
    let expected = machine_count <= TRUST_COUNT_MAX
        && owner_count <= TRUST_COUNT_MAX
        && (usize::from(!local.is_admitted())..=INDEX_ADMIT_MAX).contains(&pins.len());
    assert_eq!(
        built.is_some(),
        expected,
        "an OPEN_INDEX request was built otherwise"
    );
    let Some(built) = built
    else
    {
        return;
    };
    let mut words = [0u64; OPEN_INDEX_MAX_WORDS];
    let count = built.encode(&mut words);
    let word = |i: usize| words.get(i).copied();
    let flag = if local.is_admitted()
    {
        INDEX_ADMIT_LOCAL
    }
    else
    {
        0
    };
    assert!(
        count == pins.len().saturating_mul(8).saturating_add(3)
            && word(0) == Some(machine_count)
            && word(1) == Some(owner_count)
            && word(2) == Some(pins.len() as u64 | flag),
        "an OPEN_INDEX request's counts were not written as they were built"
    );
    for (i, pin) in pins.iter().enumerate()
    {
        let first = i.saturating_mul(8).saturating_add(3);
        assert!(
            (0..8usize).all(|w| le64(pin, w.saturating_mul(WORD)) == word(first.saturating_add(w))),
            "an OPEN_INDEX request's pin was not written as it was built"
        );
    }
}

/// What `req` was read as, `read`, written as [`OpenIndexRequest::encode`]
/// does is the words of `req`, and read back is `read`.
#[inline(never)]
fn open_index_round_trip_holds(req: &IpcMessage, read: &OpenIndexRequest)
{
    let mut words = [0u64; OPEN_INDEX_MAX_WORDS];
    let count = read.encode(&mut words);
    assert!(
        count == req.word_count() && words.get(..count) == Some(req.words()),
        "an OPEN_INDEX request was not written as it was read"
    );
    let sent = IpcMessage::builder(req.label)
        .words(0, words.get(..count).unwrap_or_default())
        .build();
    assert!(
        OpenIndexRequest::decode(&sent) == Some(*read),
        "an OPEN_INDEX request was not read back as it was built"
    );
}

/// [`OpenIndexReply::decode`] takes a reply exactly when it carries at least
/// [`OPEN_INDEX_REPLY_WORDS`] data words, and reads word 0 as the sequence
/// and words 1 to 8 as the pin, each word's bytes in little-endian order;
/// [`OpenIndexReply::words`] gives back the words read.
pub(crate) fn open_index_reply_holds(reply: &IpcMessage)
{
    let decoded = OpenIndexReply::decode(reply);
    assert_eq!(
        decoded.is_some(),
        reply.word_count() >= 9,
        "an OPEN_INDEX reply was judged otherwise"
    );
    let Some(read) = decoded
    else
    {
        return;
    };
    assert!(
        read.sequence == word_of(reply, 0) && digest_is(&read.pin, reply, 1),
        "an OPEN_INDEX reply's words were misread"
    );
    let words = read.words();
    assert!(
        words.len() == OPEN_INDEX_REPLY_WORDS
            && (0..OPEN_INDEX_REPLY_WORDS).all(|i| words.get(i) == Some(&word_of(reply, i))),
        "an OPEN_INDEX reply was not written as it was read"
    );
}

/// [`ReadMemberRequest::decode`] takes a request exactly when its name block
/// at word 0 is read (`name_block`, at most [`READ_MEMBER_NAME_MAX`] bytes),
/// and then reads the block as the name; what it reads, sent again as
/// [`ReadMemberRequest::builder`] builds it, is labelled [`READ_MEMBER`] and
/// read back the same.
pub(crate) fn read_member_request_holds(req: &IpcMessage)
{
    let name = name_block(req, 0, READ_MEMBER_NAME_MAX);
    let decoded = ReadMemberRequest::decode(req);
    assert_eq!(
        decoded.is_some(),
        name.is_some(),
        "a READ_MEMBER request was judged otherwise"
    );
    let (Some(read), Some(name)) = (decoded, name)
    else
    {
        return;
    };
    assert!(
        core::ptr::eq(read.name, name),
        "a READ_MEMBER request's name was misplaced"
    );
    let sent = read.builder().map(crate::IpcMessageBuilder::build);
    assert!(
        sent.as_ref().is_some_and(|sent| sent.label == READ_MEMBER
            && sent.word_count() == name.len().div_ceil(WORD).saturating_add(1)
            && ReadMemberRequest::decode(sent)
                .is_some_and(|again| same_bytes(again.name, read.name))),
        "a READ_MEMBER request was not read back as it was built"
    );
}

/// [`trust_dirs`] takes a request exactly when it carries one data word and
/// that word is [`TRUST_DIR_MACHINE`], the one directory procmgr serves, and
/// gives that word.
pub(crate) fn trust_dirs_holds(req: &IpcMessage)
{
    let expected = (req.word_count() == 1 && word_of(req, 0) == TRUST_DIR_MACHINE)
        .then_some(TRUST_DIR_MACHINE);
    assert!(
        trust_dirs(req) == expected,
        "a TRUST_EXTEND request's directories were judged otherwise"
    );
}

/// The checks of procmgr's app and handle requests and replies:
/// `CREATE_FROM_APP`'s app block, `QUERY_IDENTITY`'s answer, a launcher's
/// `NARROW`, `OBSERVE`, a `START_PROCESS`'s numbers, `INTERRUPT`, `EXIT_AS`,
/// an `INSTALL_VIEW` round, a `CONFIGURE_TREE` round, `LIST_JOBS`, the other
/// listings' cursor, `CONFIGURE_PIPE`'s direction, `ATTACH_PROCESS`,
/// `QUIESCE`, `TAKE_EVENTS`'s reply, an `OPEN_INDEX` request and reply, a
/// `READ_MEMBER` request, a `TRUST_EXTEND` request's directories, a
/// `QUERY_ROOT` request and reply, and a `QUERY_SENDER_IDENTITY` request.
fn app_requests_hold(msg: &IpcMessage)
{
    open_index_request_holds(msg);
    open_index_reply_holds(msg);
    read_member_request_holds(msg);
    trust_dirs_holds(msg);
    tree_round_holds(msg);
    list_jobs_request_holds(msg);
    list_request_holds(msg);
    pipe_direction_holds(msg);
    attach_request_holds(msg);
    quiesce_request_holds(msg);
    create_from_app_request_holds(msg);
    identity_answer_holds(msg);
    query_root_request_holds(msg);
    sender_identity_request_holds(msg);
    root_scope_holds(msg);
    narrow_request_holds(msg);
    observe_request_holds(msg);
    start_numbers_holds(msg.words());
    interrupt_request_holds(msg);
    exit_as_request_holds(msg);
    install_round_holds(msg);
    taken_events_holds(msg);
}

/// [`NarrowRequest::decode`] takes a request exactly when it carries
/// [`NARROW_WORDS`] data words, word 0 a kind code `procmgr_labels::narrowed_rights`
/// gives rights for and word 1 rights within them, and reads them as that
/// kind and those rights; what it reads, sent again as
/// [`NarrowRequest::words`] writes it, is read back the same.
pub(crate) fn narrow_request_holds(req: &IpcMessage)
{
    let decoded = NarrowRequest::decode(req);
    let kind = u8::try_from(req.word(0)).ok().and_then(Kind::from_code);
    let rights = u16::try_from(req.word(1)).ok().and_then(Rights::from_raw);
    let expected = match (kind, rights)
    {
        (Some(kind), Some(rights)) if req.word_count() == NARROW_WORDS =>
        {
            crate::procmgr_labels::narrowed_rights(kind)
                .is_some_and(|defined| defined.contains(rights))
                .then_some(NarrowRequest { kind, rights })
        }
        _ => None,
    };
    assert!(decoded == expected, "a NARROW request was judged otherwise");
    if let Some(read) = decoded
    {
        let words = read.words();
        let again = IpcMessage::builder(req.label)
            .word(0, words[0])
            .word(1, words[1])
            .build();
        assert!(
            NarrowRequest::decode(&again) == Some(read)
                && words[0] == req.word(0)
                && words[1] == req.word(1),
            "a NARROW request was not read back as it was built"
        );
    }
}

/// [`ObserveRequest::decode`] takes a request exactly when word 1 sets no bit
/// but [`OBSERVE_TRANSITIONS`], a word the request does not carry read as 0,
/// and reads word 0 as the correlator and that bit as whether the observer
/// asks for the stops and continues; what it reads, sent again as
/// [`ObserveRequest::words`] writes it, is read back the same.
pub(crate) fn observe_request_holds(req: &IpcMessage)
{
    let expected = match req.word(1)
    {
        flags @ (0 | OBSERVE_TRANSITIONS) => Some(ObserveRequest {
            correlator: req.word(0),
            transitions: flags != 0,
        }),
        _ => None,
    };
    let decoded = ObserveRequest::decode(req);
    assert!(
        decoded == expected,
        "an OBSERVE request was judged otherwise"
    );
    if let Some(read) = decoded
    {
        let words = read.words();
        let again = IpcMessage::builder(req.label)
            .word(0, words[0])
            .word(1, words[1])
            .build();
        assert!(
            ObserveRequest::decode(&again) == Some(read)
                && words[0] == req.word(0)
                && words[1] == req.word(1),
            "an OBSERVE request was not read back as it was built"
        );
    }
}

/// [`start_numbers`] reads no number for no word and the pair for two words
/// that each fit a `u32`, in their order, and refuses every other request
/// `INVALID_ARGUMENT`.
pub(crate) fn start_numbers_holds(words: &[u64])
{
    let small = |word: u64| word >> 32 == 0;
    let read = start_numbers(words);
    let holds = match (words, read)
    {
        ([], Ok(None)) => true,
        (&[number, parent], Ok(Some(pair))) =>
        {
            small(number)
                && small(parent)
                && u64::from(pair.0) == number
                && u64::from(pair.1) == parent
        }
        (&[number, parent], Err(code)) =>
        {
            code == crate::procmgr_errors::INVALID_ARGUMENT && !(small(number) && small(parent))
        }
        (&[_] | &[_, _, _, ..], Err(code)) => code == crate::procmgr_errors::INVALID_ARGUMENT,
        _ => false,
    };
    assert!(holds, "a START_PROCESS's numbers were read otherwise");
}

/// [`ObserverEvent::decode`] takes a payload exactly when bits 49..64 are
/// zero, its event (bits 32..40) and cause (bits 40..48) are a pair the
/// format admits (an end exited, destroyed or interrupted, a stop requested,
/// the process's own or interrupted, a continue requested), and its stated
/// flag (bit 48) is clear or the event an end; or when it is a job's end
/// (`OBSERVE_CAUSE_JOB_ENDED`), code 0 and not stated. It reads bits 0..32
/// as the code, and what it reads is posted as the same payload
/// (`services/procmgr/docs/ipc-interface.md` § Label 44: `OBSERVE`).
pub(crate) fn observer_event_holds(payload: u64)
{
    use crate::procmgr_labels::{
        OBSERVE_CAUSE_DESTROYED, OBSERVE_CAUSE_EXITED, OBSERVE_CAUSE_INTERRUPTED,
        OBSERVE_CAUSE_JOB_ENDED, OBSERVE_CAUSE_REQUESTED, OBSERVE_CAUSE_SELF,
        OBSERVE_EVENT_CONTINUE, OBSERVE_EVENT_END, OBSERVE_EVENT_STOP, ObserverEvent,
    };
    let event = byte(payload, 4);
    let cause = byte(payload, 5);
    let stated = byte(payload, 6);
    let admitted = (payload >> 49 == 0
        && matches!(
            (event, cause),
            (
                OBSERVE_EVENT_END,
                OBSERVE_CAUSE_EXITED | OBSERVE_CAUSE_DESTROYED | OBSERVE_CAUSE_INTERRUPTED
            ) | (
                OBSERVE_EVENT_STOP,
                OBSERVE_CAUSE_REQUESTED | OBSERVE_CAUSE_SELF | OBSERVE_CAUSE_INTERRUPTED
            ) | (OBSERVE_EVENT_CONTINUE, OBSERVE_CAUSE_REQUESTED)
        )
        && (stated == 0 || event == OBSERVE_EVENT_END))
        || ((event, cause) == (OBSERVE_EVENT_END, OBSERVE_CAUSE_JOB_ENDED)
            && payload.trailing_zeros() >= 32
            && stated == 0
            && payload >> 49 == 0);
    let decoded = ObserverEvent::decode(payload);
    assert_eq!(
        decoded.is_some(),
        admitted,
        "an observer event was judged otherwise"
    );
    if let Some(read) = decoded
    {
        assert!(
            u64::from(read.code) == payload & 0xFFFF_FFFF
                && read.event == event
                && read.cause == cause
                && read.stated == (stated == 1)
                && read.payload() == payload,
            "an observer event was misread"
        );
    }
}

/// [`InterruptRequest::decode`] takes a request exactly when it carries
/// [`INTERRUPT_WORDS`] data words, word 0 below 2^32 and word 1 a default's
/// code (0 none, 1 stop, 2 destroy), and reads them as that code and default;
/// what it reads, sent again as [`InterruptRequest::words`] writes it, is
/// read back the same.
pub(crate) fn interrupt_request_holds(req: &IpcMessage)
{
    use crate::procmgr_labels::InterruptDefault;
    let decoded = InterruptRequest::decode(req);
    let default = match req.word(1)
    {
        0 => Some(InterruptDefault::None),
        1 => Some(InterruptDefault::Stop),
        2 => Some(InterruptDefault::Destroy),
        _ => None,
    };
    let expected = match (u32::try_from(req.word(0)).ok(), default)
    {
        (Some(code), Some(default)) if req.word_count() == INTERRUPT_WORDS =>
        {
            Some(InterruptRequest { code, default })
        }
        _ => None,
    };
    assert!(
        decoded == expected,
        "an INTERRUPT request was judged otherwise"
    );
    if let Some(read) = decoded
    {
        let words = read.words();
        let again = IpcMessage::builder(req.label)
            .word(0, words[0])
            .word(1, words[1])
            .build();
        assert!(
            InterruptRequest::decode(&again) == Some(read)
                && words[0] == req.word(0)
                && words[1] == req.word(1),
            "an INTERRUPT request was not read back as it was built"
        );
    }
}

/// `procmgr_labels::InstallRound::decode` takes a request exactly when it
/// carries cap[0], the child, no cap of `0`, and a round word: `INSTALL_OPEN` with one more
/// word, flags within `VIEW_FLAGS`, and a cap after cap[0] for each flag
/// set; `INSTALL_GRANTS` with 1 to `INSTALL_GRANTS_MAX` caps after cap[0]
/// that the words after the round word name as `bootstrap::unpack_named`
/// reads a round; `INSTALL_COMMIT` or `INSTALL_ABORT` alone with cap[0].
/// What it reads, built again by `install_open`, `install_grants` or
/// `install_step`, carries the request's words and caps, and is read back
/// the same.
#[expect(
    clippy::large_stack_frames,
    reason = "the rebuilt request (576 B) and the names and caps it is built from; on a host \
              test's or a fuzz target's stack"
)]
pub(crate) fn install_round_holds(req: &IpcMessage)
{
    use crate::procmgr_labels::{
        INSTALL_ABORT, INSTALL_COMMIT, INSTALL_GRANTS_MAX, InstallRound, install_grants,
        install_open, install_step,
    };
    let caps = req.caps();
    let words = req.words();
    let after = caps.get(1..).unwrap_or_default();
    let (Some(read), Some(&child)) = (install_round_judged(req), caps.first())
    else
    {
        return;
    };
    let again = match &read
    {
        InstallRound::Open { root, cwd, bundle } =>
        {
            let mut rest = after.iter().copied();
            let mut take = |set: bool| if set { rest.next() } else { None };
            let (root, cwd, bundle) = (take(*root), take(*cwd), take(*bundle));
            Some(install_open(child, root, cwd, bundle))
        }
        InstallRound::Grants(window) =>
        {
            let mut names: [&[u8]; INSTALL_GRANTS_MAX] = [&[]; INSTALL_GRANTS_MAX];
            let mut named_caps = [0u64; INSTALL_GRANTS_MAX];
            for ((slot, cap_slot), (name, cap)) in names
                .iter_mut()
                .zip(named_caps.iter_mut())
                .zip(window.entries())
            {
                *slot = name;
                *cap_slot = cap;
            }
            let count = window.len();
            names
                .get(..count)
                .zip(named_caps.get(..count))
                .and_then(|(names, named_caps)| install_grants(child, names, named_caps))
        }
        InstallRound::Commit => Some(install_step(child, INSTALL_COMMIT)),
        InstallRound::Abort => Some(install_step(child, INSTALL_ABORT)),
    };
    assert!(
        again.is_some_and(|again| again.words() == words
            && again.caps() == caps
            && InstallRound::decode(&again).is_some()),
        "an INSTALL_VIEW round was not read back as it was built"
    );
}

/// The judgment of [`install_round_holds`] alone: `InstallRound::decode`
/// takes `req` exactly when its layout holds a round. Returns what it read.
fn install_round_judged(req: &IpcMessage) -> Option<crate::procmgr_labels::InstallRound>
{
    use crate::procmgr_labels::{
        INSTALL_ABORT, INSTALL_COMMIT, INSTALL_GRANTS, INSTALL_GRANTS_MAX, INSTALL_OPEN,
        InstallRound, VIEW_FLAGS,
    };
    let caps = req.caps();
    let words = req.words();
    let after = caps.get(1..).unwrap_or_default();
    let unpacks = || {
        let mut round = crate::bootstrap::BootstrapRound {
            caps: [0; MSG_CAP_SLOTS_MAX],
            cap_count: after.len(),
            data: [0; MSG_DATA_WORDS_MAX],
            data_words: words.len().saturating_sub(1),
            done: true,
        };
        let copied = round
            .caps
            .get_mut(..after.len())
            .map(|slots| slots.copy_from_slice(after))
            .and_then(|()| round.data.get_mut(..round.data_words))
            .zip(words.get(1..))
            .map(|(slots, rest)| slots.copy_from_slice(rest));
        copied.is_some() && unpack_named(&round).is_ok()
    };
    let flags = word_of(req, 1);
    let expected = !caps.is_empty()
        && (0..MSG_CAP_SLOTS_MAX).all(|i| caps.get(i) != Some(&0))
        && match words.first()
        {
            Some(&INSTALL_OPEN) =>
            {
                words.len() == 2
                    && flags & !VIEW_FLAGS == 0
                    && usize::try_from(flags.count_ones()) == Ok(after.len())
            }
            Some(&INSTALL_GRANTS) =>
            {
                !after.is_empty() && after.len() <= INSTALL_GRANTS_MAX && unpacks()
            }
            Some(&INSTALL_COMMIT | &INSTALL_ABORT) => words.len() == 1 && after.is_empty(),
            _ => false,
        };
    let decoded = InstallRound::decode(req);
    assert_eq!(
        decoded.is_some(),
        expected,
        "an INSTALL_VIEW round was judged otherwise"
    );
    decoded
}

/// [`install_round_holds`]'s judgment without the request built again, whose
/// pack of a named round the bootstrap proofs and the host tests cover.
#[cfg(kani)]
pub(crate) fn install_round_read_holds(req: &IpcMessage)
{
    let _ = install_round_judged(req);
}

/// [`TreeRound::decode`] takes a request exactly when it carries one data
/// word, `TREE_JOB_ROOT`, `TREE_COMMIT`, `TREE_NO_OPT_OUT` or
/// `TREE_UNSEALED`, and one cap,
/// the handle naming the process; or the two words `TREE_LOG_SOURCE` and
/// `LOG_SOURCE_SYSTEM` and that one cap; or `TREE_LOG_SOURCE` and
/// `LOG_SOURCE_SESSION` or `LOG_SOURCE_SERVICE` and two caps, the handle and
/// the session's endpoint; and no cap of it is 0. What it reads, built again by `tree_round` over
/// the handle, carries the request's words and caps, and is read back the
/// same.
///
/// [`TreeRound::decode`]: crate::procmgr_labels::TreeRound::decode
pub(crate) fn tree_round_holds(req: &IpcMessage)
{
    use crate::procmgr_labels::{
        LOG_SOURCE_SERVICE, LOG_SOURCE_SESSION, LOG_SOURCE_SYSTEM, TREE_COMMIT, TREE_JOB_ROOT,
        TREE_LOG_SOURCE, TREE_NO_OPT_OUT, TREE_UNSEALED, TreeRound, tree_round,
    };
    let expected = matches!(
        (req.words(), req.caps().len()),
        (
            &[TREE_JOB_ROOT | TREE_COMMIT | TREE_NO_OPT_OUT | TREE_UNSEALED]
                | &[TREE_LOG_SOURCE, LOG_SOURCE_SYSTEM],
            1
        ) | (
            &[TREE_LOG_SOURCE, LOG_SOURCE_SESSION | LOG_SOURCE_SERVICE],
            2
        )
    ) && req.caps().iter().all(|&cap| cap != 0);
    let decoded = TreeRound::decode(req);
    assert_eq!(
        decoded.is_some(),
        expected,
        "a CONFIGURE_TREE round was judged otherwise"
    );
    // Compared word by word: a slice comparison of `u64`s is a `memcmp`
    // over their bytes, whose loop the harness's unwind bound does not cover.
    let same = |a: &[u64], b: &[u64]| a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x == y);
    if let (Some(round), Some(&handle)) = (decoded, req.caps().first())
    {
        let again = tree_round(handle, round);
        assert!(
            same(again.words(), req.words())
                && same(again.caps(), req.caps())
                && TreeRound::decode(&again) == Some(round),
            "a CONFIGURE_TREE round was not read back as it was built"
        );
    }
}

/// `procmgr_labels::list_jobs_after` takes a request exactly when its data
/// words are `[0]`, a listing's first page, or `[1, key]`, the page after
/// `key`, and reads that.
pub(crate) fn list_jobs_request_holds(req: &IpcMessage)
{
    let expected = match req.words()
    {
        [0] => Some(None),
        [1, key] => Some(Some(*key)),
        _ => None,
    };
    assert_eq!(
        crate::procmgr_labels::list_jobs_after(req),
        expected,
        "a LIST_JOBS request was misread"
    );
}

/// `procmgr_labels::list_after` starts a listing at its first page exactly
/// when word 0 is zero, resumes it after word 1 exactly when word 0 is 1, and
/// takes no other request, whatever words follow; a word a request does not
/// carry reads zero.
pub(crate) fn list_request_holds(req: &IpcMessage)
{
    let after = crate::procmgr_labels::list_after(req);
    assert!(
        match word_of(req, 0)
        {
            0 => after == Some(None),
            1 => after == Some(Some(word_of(req, 1))),
            _ => after.is_none(),
        },
        "a listing's cursor was misread"
    );
}

/// `procmgr_labels::pipe_direction` gives word 0 exactly when it is one of the
/// three directions, 0 to 2.
pub(crate) fn pipe_direction_holds(req: &IpcMessage)
{
    let word = word_of(req, 0);
    assert!(
        crate::procmgr_labels::pipe_direction(req) == (word <= 2).then_some(word),
        "a CONFIGURE_PIPE direction was misread"
    );
}

/// `procmgr_labels::AttachRequest::decode` reads word 0 as the target and word
/// 1 as the first thread to list, whatever words follow; a word a request does
/// not carry reads zero.
pub(crate) fn attach_request_holds(req: &IpcMessage)
{
    let read = crate::procmgr_labels::AttachRequest::decode(req);
    assert!(
        read.target == word_of(req, 0) && u64::try_from(read.first) == Ok(word_of(req, 1)),
        "an ATTACH_PROCESS request was misread"
    );
}

/// `procmgr_labels::QuiesceRequest::decode` takes a request exactly when it
/// carries both a nonzero word 0 and a nonzero cap[0], which it reads as the
/// point's stack pointer and Notification, or neither, which ends the point.
pub(crate) fn quiesce_request_holds(req: &IpcMessage)
{
    use crate::procmgr_labels::QuiesceRequest;
    let sp = word_of(req, 0);
    let cap = req.caps().first().copied().unwrap_or(0);
    let holds = match QuiesceRequest::decode(req)
    {
        Some(QuiesceRequest::Enter { restore_sp, notify }) =>
        {
            sp != 0 && cap != 0 && restore_sp == sp && notify == cap
        }
        Some(QuiesceRequest::End) => sp == 0 && cap == 0,
        None => (sp == 0) != (cap == 0),
    };
    assert!(holds, "a QUIESCE request was misread");
}

/// `procmgr_labels::unpack_job_entry` reads entry `index` of a `LIST_JOBS`
/// reply as [`unpack_child_entry`] reads a `LIST_CHILDREN` reply's, the
/// job's key in the badge's place, which [`child_entry_holds`] holds to its
/// contract; and `procmgr_labels::pack_job_entry` writes what it read as
/// [`pack_child_entry`] writes it.
pub(crate) fn job_entry_holds(words: &[u64], index: usize)
{
    use crate::procmgr_labels::{LIST_JOBS_WORDS_PER_ENTRY, pack_job_entry, unpack_job_entry};
    let (mut job_name, mut child_name) = ([0u8; NAME_MAX], [0u8; NAME_MAX]);
    let job = unpack_job_entry(words, index, &mut job_name);
    assert!(
        job == unpack_child_entry(words, index, &mut child_name) && job_name == child_name,
        "a job list entry was read otherwise than a child's"
    );
    let Some((key, len, pages)) = job
    else
    {
        return;
    };
    let name = job_name.get(..len).unwrap_or_default();
    let mut as_job = [0u64; 1 + LIST_JOBS_WORDS_PER_ENTRY];
    let mut as_child = [0u64; 1 + LIST_CHILDREN_WORDS_PER_ENTRY];
    assert!(
        pack_job_entry(&mut as_job, 0, key, name, pages)
            && pack_child_entry(&mut as_child, 0, key, name, pages)
            && same_words(&as_job, &as_child),
        "a job list entry was written otherwise than a child's"
    );
}

/// [`ExitAsRequest::decode`] takes a request exactly when it carries
/// [`EXIT_AS_WORDS`] data words, word 0 an end's cause (exited, destroyed,
/// interrupted) and word 1 below 2^32, and reads them as that cause and code;
/// what it reads is read back the same from [`ExitAsRequest::words`]; its exit
/// reason is the code for an exit with a code below `EXIT_FAULT_BASE` and
/// `EXIT_KILLED` otherwise, so no stated end reads as a fault; and the event
/// its observers are posted is a stated end of that cause and code
/// (`services/procmgr/docs/ipc-interface.md` § Label 48: `EXIT_AS`).
pub(crate) fn exit_as_request_holds(req: &IpcMessage)
{
    use crate::procmgr_labels::{
        OBSERVE_CAUSE_DESTROYED, OBSERVE_CAUSE_EXITED, OBSERVE_CAUSE_INTERRUPTED,
        OBSERVE_EVENT_END, ObserverEvent,
    };
    let decoded = ExitAsRequest::decode(req);
    let cause = u8::try_from(req.word(0)).ok().filter(|cause| {
        *cause == OBSERVE_CAUSE_EXITED
            || *cause == OBSERVE_CAUSE_DESTROYED
            || *cause == OBSERVE_CAUSE_INTERRUPTED
    });
    let expected = match (cause, u32::try_from(req.word(1)).ok())
    {
        (Some(cause), Some(code)) if req.word_count() == EXIT_AS_WORDS =>
        {
            Some(ExitAsRequest { cause, code })
        }
        _ => None,
    };
    assert!(
        decoded == expected,
        "an EXIT_AS request was judged otherwise"
    );
    if let Some(read) = decoded
    {
        let words = read.words();
        let again = IpcMessage::builder(req.label)
            .word(0, words[0])
            .word(1, words[1])
            .build();
        assert!(
            ExitAsRequest::decode(&again) == Some(read)
                && words[0] == req.word(0)
                && words[1] == req.word(1),
            "an EXIT_AS request was not read back as it was built"
        );
        let voluntary = read.cause == OBSERVE_CAUSE_EXITED
            && u64::from(read.code) < syscall_abi::EXIT_FAULT_BASE;
        let reason = if voluntary
        {
            u64::from(read.code)
        }
        else
        {
            syscall_abi::EXIT_KILLED
        };
        assert_eq!(
            read.exit_reason(),
            reason,
            "an EXIT_AS request was given another reason"
        );
        assert!(
            read.observed()
                == ObserverEvent {
                    event: OBSERVE_EVENT_END,
                    cause: read.cause,
                    code: read.code,
                    stated: true,
                },
            "an EXIT_AS request was posted as another event"
        );
    }
}

/// [`TakenEvents::decode`] reads a reply exactly when it carries the count
/// word and at most [`EVENTS_MAX`] codes after it, each below 2^32, and reads
/// word 0 as the count and the rest as the codes in their order; what it
/// reads is written back as the same words by [`TakenEvents::words`], and
/// built again from its count and codes by [`TakenEvents::new`]
/// (`services/procmgr/docs/ipc-interface.md` § Label 47: `TAKE_EVENTS`).
pub(crate) fn taken_events_holds(reply: &IpcMessage)
{
    let count = reply.word_count();
    let fits = (1..=EVENTS_MAX + 1).contains(&count);
    let codes_fit = (1..count).all(|i| u32::try_from(reply.word(i)).is_ok());
    let decoded = TakenEvents::decode(reply);
    assert_eq!(
        decoded.is_some(),
        fits && codes_fit,
        "a TAKE_EVENTS reply was judged otherwise"
    );
    if let Some(read) = decoded
    {
        let (words, len) = read.words();
        assert!(
            len == count
                && read.dropped == reply.word(0)
                && read.codes().len().checked_add(1) == Some(count)
                && (0..count).all(|i| words.get(i).copied() == Some(reply.word(i))),
            "a TAKE_EVENTS reply was misread"
        );
        // Compared field by field, code by code: the derived equality
        // compares the whole code array as one memcmp, a loop of its bytes
        // past the harness's unwind bound.
        let codes = read.codes();
        assert!(
            TakenEvents::new(read.dropped, codes).is_some_and(|built| {
                built.dropped == read.dropped
                    && built.codes().len() == codes.len()
                    && (0..codes.len()).all(|i| built.codes().get(i) == codes.get(i))
            }),
            "a TAKE_EVENTS reply was not built back as it was read"
        );
    }
}

/// Whether the 64 bytes `held` are the [`APP_DIGEST_WORDS`] words of `msg`
/// from word `first`, each word's bytes in little-endian order. A field is
/// walked as its 8 words of 8 bytes each, so no loop runs past a harness's
/// unwind bound.
fn digest_is(held: &[u8; 64], msg: &IpcMessage, first: usize) -> bool
{
    (0..64 / WORD).all(|w| {
        (0..WORD).all(|b| {
            held.get(w.saturating_mul(WORD).saturating_add(b)).copied()
                == Some(byte(word_of(msg, first.saturating_add(w)), b))
        })
    })
}

/// Whether two 64-byte fields are equal, compared a word's 8 bytes at a time
/// so no comparison runs past a harness's unwind bound.
fn same_digest(a: &[u8; 64], b: &[u8; 64]) -> bool
{
    a.as_chunks::<8>()
        .0
        .iter()
        .zip(b.as_chunks::<8>().0)
        .all(|(a, b)| a == b)
}

/// The identifier's and the entry's name blocks of `msg` from word `at`, as
/// `CREATE_FROM_APP` and `QUERY_IDENTITY` lay them out: the identifier's
/// block (`name_block`, at most 255 bytes) at `at`, and the entry's (at most
/// 64 bytes) at the word after the identifier's last word.
fn entry_blocks(msg: &IpcMessage, at: usize) -> Option<(&[u8], &[u8])>
{
    let identifier = name_block(msg, at, CREATE_APP_IDENTIFIER_MAX)?;
    let words = identifier.len().div_ceil(WORD);
    let entry = name_block(
        msg,
        at.saturating_add(1).saturating_add(words),
        CREATE_APP_ENTRY_MAX,
    )?;
    Some((identifier, entry))
}

/// [`AppTarget::decode`] reads a `CREATE_FROM_APP` request's app block at the
/// word after the argv/env header and the memory max its label flags (4
/// words and 1): with `CREATE_APP_OWN_PROGRAM` exactly the name block there
/// (at most 255 bytes) as the path; otherwise exactly when the identifier's
/// and the entry's name blocks follow the 16 words of the pin and the hash,
/// which it reads as their words' bytes in little-endian order. What it
/// reads, encoded by [`AppTarget::encode`] and placed at the same word of a
/// request of the same label, is read back the same.
pub(crate) fn create_from_app_request_holds(req: &IpcMessage)
{
    if let Some((at, read)) = create_from_app_request_decoded(req)
    {
        app_target_round_trip_holds(req.label, at, read);
    }
}

/// The decode half of [`create_from_app_request_holds`]: [`AppTarget::decode`]
/// reads `req`'s app block as that function states. Returns the word the
/// block starts at and what was read, for the round trip.
pub(crate) fn create_from_app_request_decoded(req: &IpcMessage) -> Option<(usize, AppTarget<'_>)>
{
    let mut at = 0usize;
    if req.label & CREATE_ARGV_ENV != 0
    {
        at = at.saturating_add(ARGV_ENV_HEADER_WORDS);
    }
    if req.label & CREATE_MEMORY_MAX != 0
    {
        at = at.saturating_add(1);
    }
    let decoded = AppTarget::decode(req);
    if req.label & CREATE_APP_OWN_PROGRAM != 0
    {
        let path = name_block(req, at, CREATE_APP_PATH_MAX);
        assert!(
            match (decoded, path)
            {
                (Some(AppTarget::OwnProgram { path: read }), Some(path)) =>
                {
                    core::ptr::eq(read, path)
                }
                (None, None) => true,
                _ => false,
            },
            "a CREATE_FROM_APP program path was misread"
        );
    }
    else
    {
        let names = entry_blocks(req, at.saturating_add(16));
        assert_eq!(
            decoded.is_some(),
            names.is_some(),
            "a CREATE_FROM_APP request was judged otherwise"
        );
        if let (
            Some(AppTarget::Entry {
                pin,
                seal_hash,
                identifier,
                entry,
            }),
            Some((id, name)),
        ) = (decoded, names)
        {
            assert!(
                digest_is(&pin, req, at)
                    && digest_is(&seal_hash, req, at.saturating_add(8))
                    && core::ptr::eq(identifier, id)
                    && core::ptr::eq(entry, name),
                "a CREATE_FROM_APP request's words were misread"
            );
        }
    }
    decoded.map(|read| (at, read))
}

/// [`AppTarget::encode`] of `read`, placed at word `at` of a request
/// labelled `label`, is read back by [`AppTarget::decode`] as `read`.
pub(crate) fn app_target_round_trip_holds(label: u64, at: usize, read: AppTarget<'_>)
{
    let mut block = [0u64; APP_TARGET_MAX_WORDS];
    let count = read.encode(&mut block);
    let sent = count
        .and_then(|count| block.get(..count))
        .map(|block| IpcMessage::builder(label).words(at, block).build());
    let again = sent.as_ref().and_then(AppTarget::decode);
    let same = match (again, read)
    {
        (Some(AppTarget::OwnProgram { path: a }), AppTarget::OwnProgram { path: b }) => a == b,
        (
            Some(AppTarget::Entry {
                pin: a_pin,
                seal_hash: a_hash,
                identifier: a_id,
                entry: a_entry,
            }),
            AppTarget::Entry {
                pin: b_pin,
                seal_hash: b_hash,
                identifier: b_id,
                entry: b_entry,
            },
        ) =>
        {
            same_digest(&a_pin, &b_pin)
                && same_digest(&a_hash, &b_hash)
                && a_id == b_id
                && a_entry == b_entry
        }
        _ => false,
    };
    assert!(
        same,
        "a CREATE_FROM_APP request was not read back as it was built"
    );
}

/// [`IdentityAnswer::decode`] reads a `QUERY_IDENTITY` reply's flags word 0:
/// none when the reply delivers no word or the flags hold a bit outside the
/// four (`IDENTITY_FLAGS`); `Unrecorded` when they are zero; none when they are not zero but
/// lack `IDENTITY_RECORDED`; and otherwise a record exactly when a root scope
/// reads at words 1 to 5 ([`root_scope_read`]) and the identifier's and the
/// entry's name blocks follow the pin at words 6 to 13 and the hash at words
/// 14 to 21, read as their words' bytes in little-endian order. What it reads, encoded by
/// [`IdentityAnswer::encode`], is read back the same.
pub(crate) fn identity_answer_holds(reply: &IpcMessage)
{
    if let Some(read) = identity_answer_decoded(reply)
    {
        identity_round_trip_holds(reply.label, read);
    }
}

/// The decode half of [`identity_answer_holds`]: [`IdentityAnswer::decode`]
/// reads `reply` as that function states. Returns what was read, for the
/// round trip.
pub(crate) fn identity_answer_decoded(reply: &IpcMessage) -> Option<IdentityAnswer<'_>>
{
    let decoded = IdentityAnswer::decode(reply);
    let flags = reply.word(0);
    let expected = if reply.word_count() == 0 || flags & !IDENTITY_FLAGS != 0
    {
        None
    }
    else if flags == 0
    {
        Some(true)
    }
    else if flags & IDENTITY_RECORDED == 0
    {
        None
    }
    else
    {
        root_scope_read(reply, 1)
            .and(entry_blocks(reply, 22))
            .map(|_| false)
    };
    let judged = matches!(
        (decoded, expected),
        (None, None)
            | (Some(IdentityAnswer::Unrecorded), Some(true))
            | (Some(IdentityAnswer::Recorded(_)), Some(false))
    );
    assert!(judged, "a QUERY_IDENTITY reply was judged otherwise");
    if let Some(IdentityAnswer::Recorded(record)) = decoded
    {
        let names = entry_blocks(reply, 22);
        assert!(
            record.flags == flags
                && root_scope_is(&record.root, reply, 1)
                && digest_is(&record.pin, reply, IDENTITY_TARGET_WORD)
                && digest_is(&record.seal_hash, reply, 14)
                && names.is_some_and(|(id, name)| core::ptr::eq(record.identifier, id)
                    && core::ptr::eq(record.entry, name)),
            "a QUERY_IDENTITY record's words were misread"
        );
    }
    decoded
}

/// [`IdentityAnswer::encode`] of `read` in a reply labelled `label` is read
/// back by [`IdentityAnswer::decode`] as `read`.
pub(crate) fn identity_round_trip_holds(label: u64, read: IdentityAnswer<'_>)
{
    let mut words = [0u64; IDENTITY_REPLY_MAX_WORDS];
    let sent = read
        .encode(&mut words)
        .and_then(|count| words.get(..count))
        .map(|words| IpcMessage::builder(label).words(0, words).build());
    let again = sent.as_ref().and_then(IdentityAnswer::decode);
    let same = match (again, read)
    {
        (Some(IdentityAnswer::Unrecorded), IdentityAnswer::Unrecorded) => true,
        (Some(IdentityAnswer::Recorded(a)), IdentityAnswer::Recorded(b)) =>
        {
            a.flags == b.flags
                && a.root == b.root
                && same_digest(&a.pin, &b.pin)
                && same_digest(&a.seal_hash, &b.seal_hash)
                && a.identifier == b.identifier
                && a.entry == b.entry
        }
        _ => false,
    };
    assert!(
        same,
        "a QUERY_IDENTITY reply was not read back as it was built"
    );
}

/// Byte `i` of the label of a root scope at word `at` of `msg`: byte
/// `i % 8` of word `at + 1 + i / 8`.
fn label_byte(msg: &IpcMessage, at: usize, i: usize) -> u8
{
    byte(
        word_of(msg, at.saturating_add(1).saturating_add(i / WORD)),
        i % WORD,
    )
}

/// The expected read of a root scope at word `at` of `msg`
/// (`procmgr_labels::RootScope`): the scope word and the label's length,
/// the count of bytes before the first NUL of the label's 32, when `msg`
/// delivers the 5 words, every byte after that NUL is NUL, and either the
/// scope is 0 and the label empty or the scope is one of the three scope
/// bits and the label is not empty.
pub(crate) fn root_scope_read(msg: &IpcMessage, at: usize) -> Option<(u64, usize)>
{
    if at.saturating_add(5) > msg.word_count()
    {
        return None;
    }
    let scope = word_of(msg, at);
    let len = (0..32).find(|&i| label_byte(msg, at, i) == 0).unwrap_or(32);
    let padded = (0..32).all(|i| i < len || label_byte(msg, at, i) == 0);
    let named = matches!(
        scope,
        TRUST_SCOPE_SYSTEM | TRUST_SCOPE_MACHINE | TRUST_SCOPE_OWNER
    );
    (padded && (scope == 0 && len == 0 || named && len > 0)).then_some((scope, len))
}

/// Whether `read` is the root scope at word `at` of `msg`: its scope the
/// scope word, its label the message's own bytes of the label before the
/// first NUL, borrowed in place.
pub(super) fn root_scope_is(read: &RootScope<'_>, msg: &IpcMessage, at: usize) -> bool
{
    root_scope_read(msg, at).is_some_and(|(scope, len)| {
        let first = at.saturating_add(1).saturating_mul(WORD);
        read.scope == scope
            && msg
                .data_bytes()
                .get(first..first.saturating_add(len))
                .is_some_and(|label| core::ptr::eq(read.label, label))
    })
}

/// [`RootScope::decode`] reads a `QUERY_ROOT` reply's words 0 to 4 exactly
/// as [`root_scope_read`] does, and what it reads, encoded by
/// [`RootScope::encode`], is read back the same.
pub(crate) fn root_scope_holds(reply: &IpcMessage)
{
    if let Some(read) = root_scope_decoded(reply)
    {
        root_scope_round_trip_holds(reply.label, read);
    }
}

/// The decode half of [`root_scope_holds`]: [`RootScope::decode`] reads
/// `reply`'s words 0 to 4 exactly as [`root_scope_read`] does. Returns what
/// was read, which is a valid scope ([`RootScope::is_valid`]), for the
/// round trip.
pub(crate) fn root_scope_decoded(reply: &IpcMessage) -> Option<RootScope<'_>>
{
    let decoded = RootScope::decode(reply, 0);
    let expected = root_scope_read(reply, 0);
    assert!(
        decoded.is_some() == expected.is_some()
            && decoded.is_none_or(|read| root_scope_is(&read, reply, 0)),
        "a root scope was judged otherwise"
    );
    decoded
}

/// [`RootScope::encode`] of `read` in a reply labelled `label` writes it
/// exactly when it is a valid scope ([`RootScope::is_valid`]), and what it
/// writes [`RootScope::decode`] reads back as `read`.
pub(crate) fn root_scope_round_trip_holds(label: u64, read: RootScope<'_>)
{
    let mut words = [0u64; ROOT_SCOPE_WORDS];
    let encoded = read.encode(&mut words, 0);
    assert!(
        encoded.is_some() == read.is_valid(),
        "a root scope was encoded otherwise"
    );
    if encoded.is_some()
    {
        let sent = IpcMessage::builder(label).words(0, &words).build();
        assert!(
            RootScope::decode(&sent, 0) == Some(read),
            "a root scope was not read back as it was built"
        );
    }
}

/// [`QueryRootRequest::decode`] reads a request of exactly 8 data words as
/// the pin those words hold, little-endian, and nothing else; what it reads
/// is read back the same.
pub(crate) fn query_root_request_holds(req: &IpcMessage)
{
    let decoded = QueryRootRequest::decode(req);
    assert!(
        decoded.is_some() == (req.word_count() == QUERY_ROOT_WORDS)
            && decoded.is_none_or(|read| digest_is(&read.pin, req, 0)),
        "a QUERY_ROOT request was judged otherwise"
    );
    if let Some(read) = decoded
    {
        let again = IpcMessage::builder(req.label)
            .words(0, &read.words())
            .build();
        assert!(
            QueryRootRequest::decode(&again)
                .is_some_and(|again| same_digest(&again.pin, &read.pin)),
            "a QUERY_ROOT request was not read back as it was built"
        );
    }
}

/// [`SenderIdentityRequest::decode`] reads a request of exactly 2 data words
/// as the badge in `data[0]` and the moment in `data[1]`, and nothing else;
/// what it reads is read back the same.
pub(crate) fn sender_identity_request_holds(req: &IpcMessage)
{
    let decoded = SenderIdentityRequest::decode(req);
    assert!(
        decoded.is_some() == (req.word_count() == SENDER_IDENTITY_WORDS)
            && decoded.is_none_or(|read| read.badge == req.word(0) && read.at_us == req.word(1)),
        "a QUERY_SENDER_IDENTITY request was judged otherwise"
    );
    if let Some(read) = decoded
    {
        let again = IpcMessage::builder(req.label)
            .words(0, &read.words())
            .build();
        assert!(
            SenderIdentityRequest::decode(&again) == Some(read),
            "a QUERY_SENDER_IDENTITY request was not read back as it was built"
        );
    }
}

/// The expected read of entry `index` of a list reply's `words` whose
/// entries take `stride` words: the entry's words when `index` is below the
/// count in `words[0]` and the entry, past the count word and `index`
/// entries, lies in `words`.
fn list_entry(words: &[u64], index: usize, stride: usize) -> Option<&[u64]>
{
    let count = *words.first()?;
    if u64::try_from(index).ok()? >= count
    {
        return None;
    }
    let base = index.checked_mul(stride)?.checked_add(1)?;
    words.get(base..)?.get(..stride)
}

/// The badge and name of a named entry's words: the badge, the name's
/// length, at most [`NAME_MAX`], and the name's bytes from the third word,
/// little-endian, a word at a time.
fn named(entry: &[u64]) -> Option<(u64, usize, [u8; NAME_MAX])>
{
    let len = usize::try_from(*entry.get(1)?)
        .ok()
        .filter(|&l| l <= NAME_MAX)?;
    let mut name = [0u8; NAME_MAX];
    for (chunk, word) in name.chunks_mut(WORD).zip(entry.get(2..)?)
    {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    let tail = name.get_mut(len..).unwrap_or_default();
    tail.fill(0);
    Some((*entry.first()?, len, name))
}

/// [`unpack_list_entry`] reads entry `index` of a `LIST_PROCESSES` reply
/// (each [`LIST_PROCESSES_WORDS_PER_ENTRY`] words past the count): the badge
/// and the name, written to the front of the buffer. It refuses an index at
/// or past the count, an entry not all in `words` and a length past
/// [`NAME_MAX`].
pub(crate) fn list_entry_holds(words: &[u64], index: usize)
{
    let mut name = [0u8; NAME_MAX];
    let got = unpack_list_entry(words, index, &mut name);
    let expected = list_entry(words, index, LIST_PROCESSES_WORDS_PER_ENTRY).and_then(named);
    assert_eq!(
        got.is_some(),
        expected.is_some(),
        "a process list entry was misjudged"
    );
    if let (Some((badge, len)), Some((want_badge, want_len, want_name))) = (got, expected)
    {
        assert!(
            badge == want_badge && len == want_len && same_bytes(&name, &want_name),
            "a process list entry was misread"
        );
    }
}

/// A process entry [`unpack_list_entry`] reads, which [`list_entry_holds`]
/// holds to its contract, [`pack_list_entry`] writes as entry 0 into the
/// words that contract reads it from: the badge, the length and the name's
/// words; so, by that contract, the entry reads the same.
pub(crate) fn list_entry_round_trip_holds(words: &[u64], index: usize)
{
    let mut name = [0u8; NAME_MAX];
    let Some((badge, len)) = unpack_list_entry(words, index, &mut name)
    else
    {
        return;
    };
    let mut out = [0u64; 1 + LIST_PROCESSES_WORDS_PER_ENTRY];
    assert!(
        pack_list_entry(&mut out, 0, badge, name.get(..len).unwrap_or_default()),
        "a process list entry did not fit its entry"
    );
    let entry = out.get(1..).unwrap_or_default();
    assert!(
        same_words(entry.get(..2).unwrap_or_default(), &[badge, len as u64])
            && packs_name(entry.get(2..).unwrap_or_default(), &name),
        "a process list entry does not round-trip"
    );
}

/// [`unpack_child_entry`] reads entry `index` of a `LIST_CHILDREN` reply
/// (each [`LIST_CHILDREN_WORDS_PER_ENTRY`] words past the count) as
/// [`list_entry_holds`] reads a process entry, followed by the subtree's
/// pages.
pub(crate) fn child_entry_holds(words: &[u64], index: usize)
{
    let mut name = [0u8; NAME_MAX];
    let got = unpack_child_entry(words, index, &mut name);
    let expected = list_entry(words, index, LIST_CHILDREN_WORDS_PER_ENTRY).and_then(|e| {
        let (pages, rest) = e.split_last()?;
        let (badge, len, name) = named(rest)?;
        Some((badge, len, *pages, name))
    });
    assert_eq!(
        got.is_some(),
        expected.is_some(),
        "a child list entry was misjudged"
    );
    if let (Some((badge, len, pages)), Some((want_badge, want_len, want_pages, want_name))) =
        (got, expected)
    {
        assert!(
            (badge, len, pages) == (want_badge, want_len, want_pages)
                && same_bytes(&name, &want_name),
            "a child list entry was misread"
        );
    }
}

/// A child entry [`unpack_child_entry`] reads, which [`child_entry_holds`]
/// holds to its contract, [`pack_child_entry`] writes as entry 0 into the
/// words that contract reads it from: the badge, the length, the name's words
/// and the pages; so, by that contract, the entry reads the same.
pub(crate) fn child_entry_round_trip_holds(words: &[u64], index: usize)
{
    let mut name = [0u8; NAME_MAX];
    let Some((badge, len, pages)) = unpack_child_entry(words, index, &mut name)
    else
    {
        return;
    };
    let mut out = [0u64; 1 + LIST_CHILDREN_WORDS_PER_ENTRY];
    assert!(
        pack_child_entry(
            &mut out,
            0,
            badge,
            name.get(..len).unwrap_or_default(),
            pages
        ),
        "a child list entry did not fit its entry"
    );
    let entry = out.get(1..).unwrap_or_default();
    let (named_words, last) = entry.split_at(entry.len().saturating_sub(1));
    assert!(
        same_words(
            named_words.get(..2).unwrap_or_default(),
            &[badge, len as u64]
        ) && packs_name(named_words.get(2..).unwrap_or_default(), &name)
            && same_words(last, &[pages]),
        "a child list entry does not round-trip"
    );
}

/// [`process_reason`] takes the reason of an answer whose state is
/// [`EXITED`] and the posted reason for any other answer or none.
pub(crate) fn process_reason_holds(state: u64, reason: u64, posted: u64)
{
    let expected = if state == EXITED { reason } else { posted };
    assert_eq!(
        process_reason(Some((state, reason)), posted),
        expected,
        "a process's end was given the wrong reason"
    );
    assert_eq!(
        process_reason(None, posted),
        posted,
        "a failed query replaced the posted reason"
    );
}

/// [`resident_reply`] and [`private_reply`] read a `SUCCESS` (0) reply's
/// `data[0]` as where memmgr stopped, and `MAKE_RESIDENT`'s `data[1]` as
/// pending when it is `RESIDENT_PENDING` and `data[2]` as where its walk
/// stopped; a refusal gives `None`. [`next`] then judges the step for a
/// reader at `at` of a range ending at `end` that has paused `paused`
/// times, as [`next_expected`] states it.
pub(crate) fn debug_replies_hold(reply: &IpcMessage, at: u64, end: u64, paused: u32)
{
    let ok = reply.label == 0;
    let step = ResidentStep {
        reached: word_of(reply, 0),
        pending: word_of(reply, 1) == memmgr_labels::RESIDENT_PENDING,
        walked: word_of(reply, 2),
    };
    assert!(
        resident_reply(reply) == ok.then_some(step),
        "a MAKE_RESIDENT reply was misread"
    );
    assert!(
        private_reply(reply) == ok.then_some(word_of(reply, 0)),
        "a MAKE_PRIVATE reply was misread"
    );
    assert!(
        resident_next(at, end, step, paused) == next_expected(at, end, step, paused),
        "a resident step was misjudged"
    );
}

/// The move after `step`: for a pending step, give up unless it stopped in
/// `[at, end)`, then pause there while pauses remain, then pass over to
/// where the walk stopped if that is past where it stopped, else give up;
/// for one not pending, done at or past `end`, give up at or below `at`,
/// and ask again from where it stopped otherwise.
fn next_expected(at: u64, end: u64, step: ResidentStep, paused: u32) -> ResidentNext
{
    let reached = step.reached;
    if step.pending
    {
        if !(at..end).contains(&reached)
        {
            ResidentNext::GiveUp
        }
        else if paused < PENDING_TRIES
        {
            ResidentNext::Pause(reached)
        }
        else if step.walked > reached
        {
            ResidentNext::PassOver(step.walked)
        }
        else
        {
            ResidentNext::GiveUp
        }
    }
    else if reached >= end
    {
        ResidentNext::Done
    }
    else if reached > at
    {
        ResidentNext::From(reached)
    }
    else
    {
        ResidentNext::GiveUp
    }
}

#[cfg(test)]
mod tests
{
    extern crate std;

    use std::vec::Vec;

    use super::super::seeds::{badged_seeds, input_message, named_seeds, reach, seed_messages};
    use super::super::word_of;
    use crate::IpcMessage;
    use crate::badge::Kind;
    use crate::procmgr_debug_client::{
        Next as ResidentNext, next as resident_next, resident_reply,
    };
    use crate::procmgr_labels::{
        CREATE_ARGV_ENV, CREATE_MEMORY_MAX, ExitAsRequest, InterruptRequest, READ_VERIFIED_DATA,
        ReadVerifiedReply, ReadVerifiedRequest, TakenEvents, create_name, read_verified_name,
        unpack_child_entry, unpack_list_entry,
    };
    use crate::svcmgr_labels::NAME_MAX;

    // Defect caught: seeds that no longer reach a decoder of procmgr's
    // requests, replies or list entries (a changed format leaves each refused
    // at its first check), so the search starts from no input past that
    // refusal.
    #[test]
    fn the_seeds_reach_the_name_verified_read_and_list_decoders()
    {
        let messages = seed_messages();
        let reaches =
            |f: &dyn Fn(&IpcMessage, &[u64]) -> bool| messages.iter().any(|(m, d)| f(m, d));
        assert!(reaches(&|m, _| m.label & CREATE_ARGV_ENV != 0
            && m.label & CREATE_MEMORY_MAX != 0
            && create_name(m).is_some()));
        assert!(reaches(&|m, _| read_verified_name(m).is_some()));
        assert!(reaches(
            &|m, _| ReadVerifiedRequest::decode(m).is_some_and(|r| r.role == READ_VERIFIED_DATA)
        ));
        assert!(reaches(&|_, d| ReadVerifiedReply::decode(d).is_some()));
        assert!(reaches(&|m, _| resident_reply(m).is_some_and(|step| {
            resident_next(word_of(m, 3), word_of(m, 4), step, 0)
                == ResidentNext::Pause(step.reached)
        })));
        assert!(reaches(&|m, _| InterruptRequest::decode(m).is_some()));
        assert!(reaches(&|m, _| ExitAsRequest::decode(m).is_some()));
        assert!(reaches(
            &|m, _| TakenEvents::decode(m).is_some_and(|taken| taken.codes().len() > 1)
        ));
        assert!(reaches(
            &|_, d| unpack_list_entry(d, 0, &mut [0; NAME_MAX]).is_some()
        ));
        assert!(reaches(&|_, d| unpack_child_entry(
            d,
            0,
            &mut [0; NAME_MAX]
        )
        .is_some()));
    }

    // Defect caught: seeds that no longer reach a sender-identity request
    // admitted on the death-queue authority, so the search starts from no
    // input past the row's right check.
    #[test]
    fn the_seeds_reach_the_sender_identity_row()
    {
        let reached = badged_seeds().iter().any(|msg| {
            crate::gate::gate_with(&crate::procmgr_labels::TABLE, msg, |_| {}).is_ok_and(
                |admitted| admitted.op() == crate::procmgr_labels::ProcmgrOp::QuerySenderIdentity,
            )
        });
        assert!(reached);
    }

    // Defect caught: seeds that no longer reach a CRASH_REPORTER admitted on
    // the debug authority, so the search starts from no input past the row's
    // right check.
    #[test]
    fn the_seeds_reach_the_crash_reporter_row()
    {
        let reached = badged_seeds().iter().any(|msg| {
            crate::gate::gate_with(&crate::procmgr_labels::TABLE, msg, |_| {}).is_ok_and(
                |admitted| admitted.op() == crate::procmgr_labels::ProcmgrOp::CrashReporter,
            )
        });
        assert!(reached);
    }

    // Defect caught: seeds that no longer reach the creates admitted on a
    // session creator, of an app's entry and of a file, with and without the
    // flag for a creator endpoint that serves named rounds, so the search
    // starts from no input past the gate's kind check there.
    #[test]
    fn the_seeds_reach_the_session_creator_rows()
    {
        use crate::procmgr_labels::{CREATE_CREATOR_NAMED, ProcmgrOp, SESSION_CREATOR, TABLE};
        for (op, named) in [
            (ProcmgrOp::CreateFromApp, false),
            (ProcmgrOp::CreateFromApp, true),
            (ProcmgrOp::CreateFromFile, false),
            (ProcmgrOp::CreateFromFile, true),
        ]
        {
            assert!(
                badged_seeds().iter().any(|msg| {
                    (msg.label & CREATE_CREATOR_NAMED != 0) == named
                        && crate::gate::gate_with(&TABLE, msg, |_| {}).is_ok_and(|admitted| {
                            admitted.op() == op && admitted.kind().code() == SESSION_CREATOR.code()
                        })
                }),
                "no seed reaches {op:?}, named {named}"
            );
        }
    }

    // Defect caught: seeds that no longer reach the rows of a client badge's
    // and a process handle's labels, on the badge kind and the right each
    // asks for, so the search starts from no input past the gate's checks.
    #[test]
    fn the_seeds_reach_the_client_and_process_handle_rows()
    {
        use crate::procmgr_labels::{PROCESS_HANDLE, ProcmgrOp, TABLE};
        for (kind, ops) in [
            (
                Kind::CLIENT,
                &[
                    ProcmgrOp::CreateFromFile,
                    ProcmgrOp::ReadVerified,
                    ProcmgrOp::RegisterEndQueue,
                    ProcmgrOp::RegisterInitTeardown,
                    ProcmgrOp::DeclareNoDebug,
                    ProcmgrOp::RegisterThread,
                    ProcmgrOp::QueryLiveProcesses,
                    ProcmgrOp::AttachProcess,
                    ProcmgrOp::ListProcesses,
                    ProcmgrOp::MakeResident,
                    ProcmgrOp::QueryResidency,
                    ProcmgrOp::Snapshot,
                ][..],
            ),
            (
                PROCESS_HANDLE,
                &[
                    ProcmgrOp::ConfigurePipe,
                    ProcmgrOp::ConfigureCreator,
                    ProcmgrOp::BindDeathObserver,
                    ProcmgrOp::ListChildren,
                    ProcmgrOp::DestroyChild,
                ][..],
            ),
        ]
        {
            for &op in ops
            {
                assert!(
                    badged_seeds().iter().any(|msg| {
                        crate::gate::gate_with(&TABLE, msg, |_| {}).is_ok_and(|admitted| {
                            admitted.op() == op && admitted.kind().code() == kind.code()
                        })
                    }),
                    "no seed reaches {op:?}"
                );
            }
        }
    }

    // Defect caught: seeds that no longer reach the crash endpoint's rows of
    // a fault, or the refusal of a fault on a binding
    // procmgr's decliner never receives, which a debugger's table admits, so
    // the search starts from no message of either endpoint past the gate's
    // kind check.
    #[test]
    fn the_seeds_reach_the_crash_rows()
    {
        use crate::gate::{Refusal, gate_with};
        use crate::procmgr_labels::{CRASH_TABLE, CrashOp, DEBUGGER_TABLE};
        let decided: Vec<Result<CrashOp, Refusal>> = badged_seeds()
            .iter()
            .map(|msg| {
                gate_with(&CRASH_TABLE, msg, |_| {})
                    .map(|admitted| admitted.op())
                    .map_err(|refused| refused.refusal())
            })
            .collect();
        for reached in [Ok(CrashOp::Fault), Err(Refusal::WrongKind)]
        {
            assert!(decided.contains(&reached), "no seed reaches {reached:?}");
        }
        assert!(reach(&DEBUGGER_TABLE));
    }

    // Defect caught: seeds that no longer reach the launcher's
    // START_PROCESS row with the two words of a spawner's numbers, or the
    // decoder's read of two numbers, so the search starts from no numbered
    // start the row admits or none past the numbers' form.
    #[test]
    fn the_seeds_reach_a_numbered_start()
    {
        use crate::procmgr_labels::{LAUNCHER_HANDLE, START_PROCESS, TABLE};
        let launcher = LAUNCHER_HANDLE.code();
        assert!(badged_seeds().iter().any(|msg| {
            msg.label == START_PROCESS
                && msg.words().len() == 2
                && crate::gate::gate_with(&TABLE, msg, |_| {})
                    .is_ok_and(|admitted| admitted.kind().code() == launcher)
        }));
        assert!(named_seeds().iter().any(|(_, bytes)| {
            let msg = input_message(bytes);
            msg.label == START_PROCESS
                && matches!(
                    crate::procmgr_labels::start_numbers(msg.words()),
                    Ok(Some(_))
                )
        }));
    }

    // Defect caught: seeds that no longer reach the view installer's row of
    // INSTALL_VIEW, or the session creator's row of MINT_VIEW_INSTALLER past
    // its kind and right, so the search starts from no input the rows admit.
    #[test]
    fn the_seeds_reach_the_view_installer_rows()
    {
        use crate::gate::Refusal;
        use crate::procmgr_labels::{InstallRound, MINT_VIEW_INSTALLER, ProcmgrOp, TABLE};
        let messages = badged_seeds();
        assert!(messages.iter().any(|m| {
            crate::gate::gate_with(&TABLE, m, |_| {})
                .is_ok_and(|admitted| admitted.op() == ProcmgrOp::InstallView)
        }));
        // Past the gate, the round decoder reads an OPEN with a root and a
        // GRANTS round.
        assert!(messages.iter().any(|m| matches!(
            InstallRound::decode(m),
            Some(InstallRound::Open { root: true, .. })
        )));
        assert!(
            messages
                .iter()
                .any(|m| matches!(InstallRound::decode(m), Some(InstallRound::Grants(_))))
        );
        // MINT_VIEW_INSTALLER carries no data word, so its seed's badge word
        // is past the row's count: refused for the count, after its kind and
        // right held.
        assert!(messages.iter().any(|m| {
            m.label == MINT_VIEW_INSTALLER
                && crate::gate::gate_with(&TABLE, m, |_| {})
                    .is_err_and(|refused| refused.refusal() == Refusal::WordCount)
        }));
    }

    // Defect caught: no seed that asks an ATTACH_PROCESS for a page past the
    // first, so the search starts from none whose index the decoder reads.
    #[test]
    fn the_seeds_reach_an_attach_past_its_first_page()
    {
        use crate::procmgr_labels::{ATTACH_PROCESS, ATTACH_THREADS_PAGE, AttachRequest};
        assert!(badged_seeds().iter().any(|m| {
            let read = AttachRequest::decode(m);
            m.label == ATTACH_PROCESS && read.target != 0 && read.first == ATTACH_THREADS_PAGE
        }));
    }

    // Defect caught: seeds that no longer reach the rows of CONFIGURE_TREE,
    // LIST_JOBS and DESTROY_JOB past their kind and right, nor the decoders
    // behind them, so the search starts from no input they admit.
    #[test]
    fn the_seeds_reach_the_job_rows_and_decoders()
    {
        use crate::procmgr_labels::{
            LogSource, OBSERVE, OBSERVE_CAUSE_JOB_ENDED, ObserveRequest, ObserverEvent, ProcmgrOp,
            TABLE, TreeRound, list_jobs_after, unpack_job_entry,
        };
        let seeds = badged_seeds();
        for op in [
            ProcmgrOp::ConfigureTree,
            ProcmgrOp::ListJobs,
            ProcmgrOp::DestroyJob,
        ]
        {
            assert!(
                seeds.iter().any(|m| {
                    crate::gate::gate_with(&TABLE, m, |_| {})
                        .is_ok_and(|admitted| admitted.op() == op)
                }),
                "no seed reaches {op:?}"
            );
        }
        for round in [TreeRound::JobRoot, TreeRound::Commit, TreeRound::NoOptOut]
        {
            assert!(seeds.iter().any(|m| TreeRound::decode(m) == Some(round)));
        }
        assert!(
            seeds
                .iter()
                .any(|m| { TreeRound::decode(m) == Some(TreeRound::LogSource(LogSource::System)) })
        );
        assert!(seeds.iter().any(|m| {
            matches!(
                TreeRound::decode(m),
                Some(TreeRound::LogSource(LogSource::Session {
                    service: false,
                    ..
                }))
            )
        }));
        assert!(seeds.iter().any(|m| {
            matches!(
                TreeRound::decode(m),
                Some(TreeRound::LogSource(LogSource::Session {
                    service: true,
                    ..
                }))
            )
        }));
        assert!(
            seeds
                .iter()
                .any(|m| matches!(list_jobs_after(m), Some(Some(_))))
        );
        assert!(seeds.iter().any(|m| {
            m.words().iter().any(|&w| {
                ObserverEvent::decode(w).is_some_and(|e| e.cause == OBSERVE_CAUSE_JOB_ENDED)
            })
        }));
        assert!(seeds.iter().any(|m| {
            m.label == OBSERVE && ObserveRequest::decode(m).is_some_and(|r| r.transitions)
        }));
        assert!(seeds.iter().any(|m| {
            let mut name = [0u8; NAME_MAX];
            m.label == 0 && unpack_job_entry(m.words(), 0, &mut name).is_some()
        }));
    }

    // Defect caught: seeds that no longer reach the rows of OPEN_INDEX,
    // READ_MEMBER, CLOSE_INDEX, TRUST_EXTEND and RELEASE_TREE_CREATOR past
    // their kind and right, the tree creator's refusal of TRUST_EXTEND, nor
    // the decoders behind them, so the search starts from no input they admit.
    #[test]
    fn the_seeds_reach_the_trust_rows_and_decoders()
    {
        use crate::gate::Refusal;
        use crate::procmgr_labels::{
            OpenIndexReply, OpenIndexRequest, ProcmgrOp, ReadMemberRequest, TABLE, TREE_CREATOR,
            TRUST_EXTEND,
        };
        let seeds = badged_seeds();
        for op in [
            ProcmgrOp::OpenIndex,
            ProcmgrOp::ReadMember,
            ProcmgrOp::TrustExtend,
            ProcmgrOp::CloseIndex,
            ProcmgrOp::ReleaseTreeCreator,
        ]
        {
            assert!(
                seeds.iter().any(|m| {
                    crate::gate::gate_with(&TABLE, m, |_| {})
                        .is_ok_and(|admitted| admitted.op() == op)
                }),
                "no seed reaches {op:?}"
            );
        }
        // A tree creator is never served TRUST_EXTEND.
        assert!(seeds.iter().any(|m| {
            m.label == TRUST_EXTEND
                && m.badge >> 60 == u64::from(TREE_CREATOR.code())
                && crate::gate::gate_with(&TABLE, m, |_| {})
                    .is_err_and(|refused| refused.refusal() == Refusal::WrongKind)
        }));
        assert!(seeds.iter().any(|m| OpenIndexRequest::decode(m).is_some()));
        // One admits the local root beside a pin, one the local root alone.
        assert!(seeds.iter().any(|m| {
            OpenIndexRequest::decode(m)
                .is_some_and(|r| r.local.is_admitted() && r.pins().len() == 1)
        }));
        assert!(seeds.iter().any(|m| {
            OpenIndexRequest::decode(m)
                .is_some_and(|r| r.local.is_admitted() && r.pins().is_empty())
        }));
        assert!(
            seeds
                .iter()
                .any(|m| m.label == 0 && OpenIndexReply::decode(m).is_some_and(|r| r.sequence != 0))
        );
        assert!(
            seeds
                .iter()
                .any(|m| ReadMemberRequest::decode(m).is_some_and(|r| r.name.contains(&b'/')))
        );
    }
}
