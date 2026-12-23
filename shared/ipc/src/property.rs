// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/property.rs

//! The contract of this crate's parsers of hostile input as one property over
//! any input, [`ipc_holds`], which the fuzz target `ipc` (`xtask/fuzz/targets`)
//! drives, the replay test of the checked-in inputs under `fuzz/ipc/` runs on
//! every `cargo xtask test`, and the `proofs` module of each decoder's file
//! checks on every input up to its bounds (docs/testing.md § Fuzzing, § Bounded
//! verification).
//!
//! The decoders read what another process sent across an IPC boundary: logd
//! reads a `STREAM_RECORD` payload ([`Record::decode`]), its label
//! ([`level_of`], [`sender_named`]), the query requests
//! ([`decode_slots_request`], [`HistoryRequest::decode`],
//! [`decode_subscribe_request`]), the sink control requests
//! ([`decode_list_request`], [`SetRequest::decode`]) and a flush request
//! ([`flush::decode_request`]); a client reads logd's replies ([`slot_entry`],
//! [`HistoryEntries`], [`Subscribed::decode`], [`decode_list_reply`],
//! [`FlushAnswer::decode`]); a core writer or a restorer reads procmgr's
//! snapshot object ([`Header::decode`] and the entries after it); svcmgr reads
//! a client's name ([`unpack_name`]), sessiond an open's profile name
//! ([`sessiond_labels::unpack_open`]), and a stop holder svcmgr's stop-source
//! list ([`unpack_stop_source`]) and a stop source's candidates
//! ([`unpack_candidate`]); procmgr reads memmgr's capture descriptors
//! ([`Descriptor::decode`]) and a create or `READ_VERIFIED` request's name
//! ([`create_name`], [`read_verified_name`], through [`name_block`]) and a
//! `READ_VERIFIED` request's words ([`ReadVerifiedRequest::decode`]), a
//! `READ_APP_FILE` request's ([`ReadAppFileRequest::decode`]) and a
//! `CREATE_FROM_APP` request's app block ([`AppTarget::decode`]), and
//! a `READ_VERIFIED` reader procmgr's reply ([`ReadVerifiedReply::decode`]),
//! a launcher procmgr's `QUERY_IDENTITY` answer ([`IdentityAnswer::decode`])
//! and a view service its `QUERY_ROOT` answer ([`RootScope::decode`]),
//! procmgr a `QUERY_ROOT` request's pin ([`QueryRootRequest::decode`]) and a
//! `QUERY_SENDER_IDENTITY` request's words ([`SenderIdentityRequest::decode`]),
//! an `OBSERVE` request's words ([`ObserveRequest::decode`]), a
//! `START_PROCESS` request's numbers ([`start_numbers`]) and a create's
//! argv/env header ([`ArgvEnvHeader::from_words`]), and its clients its list
//! entries ([`unpack_list_entry`], [`unpack_child_entry`]); memmgr reads a
//! request's destination ([`dest_spans`]) and classes its labels
//! ([`is_node_label`], [`node_label_right`], [`is_object_label`]) and gates
//! them on a badge's kind and rights ([`served_on`]), svcmgr, logd, vfsd,
//! devmgr and the other verb-gated endpoints gate their labels likewise
//! ([`svcmgr_labels::served_on`], [`log_labels::served_on`],
//! [`vfsd_labels::served_on`], [`devmgr_labels::served_on`],
//! [`client_gates_hold`]'s gates), and
//! its client its grant reply ([`memmgr_grant_layout`]); vfsd reads its boot
//! device record ([`BootDevice::from_words`]), devmgr a PCI function word
//! ([`PciLocation::from_word`]) and a `MINT_CLASS_SEND` request's class name
//! ([`class_name_of`]), an input client an event word
//! ([`unpack_event`]), and a process handle's holder procmgr's answer to
//! `QUERY_PROCESS` ([`process_reason`]). Each check states the contract from the module's
//! documentation and the protocol document it names, by its own reading of the
//! bits and bytes, never through the code it checks, save that a check of a
//! walk runs the walk's step, which a check of its own holds to its contract,
//! and that a round trip runs the encoder of the same format.
//!
//! The syscall wrappers take their verdicts from pure decoders this property
//! checks too: a child its creator's bootstrap round ([`round_holds`]), its
//! named round ([`named_round_holds`]) and the positional slots of a round
//! or window ([`spread_holds`]), a creator a
//! child's request ([`request_refusal_holds`]), a driver devmgr's replies to
//! its ready, class and DMA calls ([`devmgr_replies_hold`],
//! [`dma_replies_hold`]), and a debugger procmgr's `MAKE_RESIDENT` and
//! `MAKE_PRIVATE` replies and the step after each ([`debug_replies_hold`]).
//!
//! The kind and rights badge layout (docs/capability-model.md § Kind and
//! rights pattern), through which procmgr and memmgr read their badges,
//! reads any badge as a kind, rights and an identity ([`Badge::from_raw`],
//! [`badge_holds`]) and encodes them ([`Badge::new`],
//! [`badge_round_trip_holds`]), over a whole word's identity bits too
//! ([`Badge::with_identity_bits`], [`badge_identity_bits_hold`]), and the
//! request gate decides a request on its table as the rows say
//! ([`gate::gate`], [`request_gate_holds`]), its any-of rights through
//! [`Rights::intersects`] ([`rights_intersect_holds`]).

use syscall_abi::{
    FAULT_LABEL, FAULT_REPLY_KILL, MSG_CAP_SLOTS_MAX, MSG_DATA_WORDS_MAX, PAGE_SIZE,
};

use crate::badge::{Badge, Kind, Rights};

use crate::bootstrap::{
    self, BootstrapRound, NameTable, NamedWindow, SlotAccumulator, request_refusal, round_of,
    spread_slots, unpack_named, unpack_slots,
};
use crate::devmgr_client::{
    ClassCallError, ClassWatch, ReadyError, class_call_cap, class_call_location, class_name_of,
    decline_reply, ready_reply, watch_reply,
};
use crate::devmgr_dma_client::{DmaError, DmaFaults, faults_reply, map_reply, unmap_reply};
use crate::devmgr_labels::{MAX_CLASS_NAME_BYTES, PciLocation};
use crate::gate::{self, BadgeLayout, Need, REQUEST_REFUSED, Refusal, Row, Table};
use crate::keysym::{pack_event, unpack_event};
use crate::log_control::{
    SETTINGS_TEXT_MAX, SINK_NAME_MAX, SetRequest, SinkView, decode_list_reply, decode_list_request,
    list_request,
};
use crate::log_flush::{
    self as flush, FLUSH_INVALID, FLUSH_PENDING, FLUSH_VERSION_MISMATCH, FLUSHED, Flush,
    FlushAnswer, FlushRequest, Next,
};
use crate::log_query::{
    HISTORY_HEADER_WORDS, HistoryEntries, HistoryEntryView, HistoryPage, HistoryRequest,
    QUERY_INVALID, QUERY_OK, QUERY_VERSION_MISMATCH, SLOT_ENTRY_WORDS, SLOT_NAME_MAX, SLOTS_PAGE,
    SlotCursor, SlotFields, SlotPage, Subscribed, Walk, decode_slots_request,
    decode_subscribe_request, reply_count, reply_label, reply_more, reply_status, slot_entry,
    slots_request, subscribe_request,
};
use crate::log_record::{
    FieldSpan, Fields, KEY_MAX_LEN, Malformed, RECORD_MAX_BYTES, Record, RecordWriter, Span,
    field_at, is_valid_key, len_prefixed_at,
};
use crate::memmgr_capture::{Chunk, DESCRIPTOR_WORDS, Descriptor, Region, RegionClass, dest_spans};
use crate::memmgr_labels::{
    NODE_CHARGE_HANDLE, NODE_CHARGE_ONLY, NODE_HANDLE_RIGHTS, NODE_QUERY_USAGE, NODE_REGISTER,
    NODE_RELEASE, NODE_SET_MAX, NODE_SET_RECLAIM, OBJECT_RELEASE, PHYS_CLASS, POOL_STATUS,
    PRESSURE_CRITICAL, PRESSURE_WORDS, Pressure, QUERY_POOL_STATUS, QUERY_PRESSURE, REGISTER_FLAGS,
    REGISTER_PHYS_CLASS, REGISTER_POOL_STATUS, decode_pressure, is_node_label, is_object_label,
    node_label_right, pressure_reply, register_rights, served_on,
};
use crate::procmgr_busy::{self, Step};
use crate::procmgr_debug_client::{
    Next as ResidentNext, PENDING_TRIES, ResidentStep, next as resident_next, private_reply,
    resident_reply,
};
use crate::procmgr_labels::{
    APP_TARGET_MAX_WORDS, ARGV_ENV_HEADER_WORDS, AppTarget, ArgvEnvHeader, CREATE_APP_ENTRY_MAX,
    CREATE_APP_IDENTIFIER_MAX, CREATE_APP_OWN_PROGRAM, CREATE_APP_PATH_MAX, CREATE_ARGV_ENV,
    CREATE_MEMORY_MAX, CREATE_NAME_MAX, EVENTS_MAX, EXIT_AS_WORDS, ExitAsRequest, IDENTITY_FLAGS,
    IDENTITY_RECORDED, IDENTITY_REPLY_MAX_WORDS, IDENTITY_TARGET_WORD, INTERRUPT_WORDS,
    IdentityAnswer, InterruptRequest, LIST_CHILDREN_WORDS_PER_ENTRY, LIST_PROCESSES_PAGE,
    LIST_PROCESSES_WORDS_PER_ENTRY, NARROW_WORDS, NarrowRequest, OBSERVE_TRANSITIONS,
    ObserveRequest, QUERY_ROOT_WORDS, QueryRootRequest, READ_APP_FILE_MAX_WORDS,
    READ_APP_FILE_PATH_MAX, READ_APP_FILE_PATH_WORD, READ_VERIFIED_REPLY_WORDS, ROOT_SCOPE_WORDS,
    ReadAppFileRequest, ReadVerifiedReply, ReadVerifiedRequest, RootScope, SENDER_IDENTITY_WORDS,
    SenderIdentityRequest, TRUST_SCOPE_MACHINE, TRUST_SCOPE_OWNER, TRUST_SCOPE_SYSTEM, TakenEvents,
    create_name, pack_child_entry, pack_list_entry, read_verified_name, start_numbers,
    unpack_child_entry, unpack_list_entry,
};
use crate::procmgr_labels::{
    INDEX_ADMIT_LOCAL, INDEX_ADMIT_MAX, LocalRoot, OPEN_INDEX_MAX_WORDS, OPEN_INDEX_REPLY_WORDS,
    OpenIndexReply, OpenIndexRequest, READ_MEMBER, READ_MEMBER_NAME_MAX, ReadMemberRequest,
    TRUST_COUNT_MAX, TRUST_DIR_MACHINE, trust_dirs,
};
use crate::procmgr_process_state::{EXITED, process_reason};
use crate::procmgr_snapshot::{
    CHECKPOINT_BYTES, Checkpoint, ENTRY_BYTES, HEADER_BYTES, Header, IMAGE_HASH_BYTES,
    LAYOUT_VERSION, MAGIC, RegionEntry, Run, THREAD_HEAD_BYTES, ThreadRecord, checkpoint_offset,
    layout_pages, threads_offset,
};
use crate::stop_labels::LIST_CANDIDATES_PAGE;
use crate::stop_labels::{
    CANDIDATE_WORDS, Candidate, HEADER_WORDS, pack_candidate, unpack_candidate,
};
use crate::stream_labels::{
    LEVEL_INFO, age_bits, age_of, length_bits, length_of, level_bits, level_of, sender_named,
    with_age, with_length,
};
use crate::svcmgr_labels::{
    LIST_STOP_SOURCES_PAGE, NAME_MAX, NAME_WORDS, STOP_SOURCE_WORDS, STOP_SOURCES_HEADER_WORDS,
    pack_name, pack_stop_source, unpack_name, unpack_stop_source,
};
use crate::vfsd_bootstrap::{BOOT_DEVICE_WORDS, BootDevice};
use crate::{
    IpcMessage, LOG_LABELS_VERSION, acpid_labels, bootstrap_errors, crashd_labels,
    devmgr_dma_labels, devmgr_errors, devmgr_labels, fb_labels, fs_labels, input_labels,
    log_labels, memmgr_errors, memmgr_grant_layout, memmgr_labels, name_block, procmgr_errors,
    pwrmgr_labels, rtc_labels, serial_labels, sessiond_labels, stop_labels, stream_labels,
    svcmgr_labels, swapd_labels, vfsd_labels,
};

/// Words of an input before a message's data words: its label, its shape
/// (the count of its capabilities, and the indices and offsets the checks
/// read it at), and its [`MSG_CAP_SLOTS_MAX`] capabilities.
pub(crate) const META_WORDS: usize = 2 + MSG_CAP_SLOTS_MAX;

/// The input's words: the meta words and a whole message's data words.
const MAX_WORDS: usize = META_WORDS + MSG_DATA_WORDS_MAX;

/// Bytes of one word.
const WORD: usize = 8;

/// The longest input the property reads: [`MAX_WORDS`] words. A longer one
/// is read to this length.
pub const MAX_INPUT: usize = MAX_WORDS * WORD;

/// Check the parsers' contract on `input`, read to [`MAX_INPUT`] bytes: as
/// bytes, a record's payload and a snapshot object's layout; and as up to
/// [`MAX_WORDS`] little-endian words, a last partial word zero-padded, the
/// meta words of a message, then its data words.
///
/// # Panics
///
/// When a parser breaks its contract on `input`: a defect of the parser.
pub fn ipc_holds(input: &[u8])
{
    let input = input.get(..MAX_INPUT).unwrap_or(input);
    let mut words = [0u64; MAX_WORDS];
    for (word, chunk) in words.iter_mut().zip(input.chunks(WORD))
    {
        *word = u64::from_le_bytes(padded(chunk));
    }
    let words = words.get(..input.len().div_ceil(WORD)).unwrap_or_default();
    let shape = words.get(1).copied().unwrap_or(0);
    bytes_hold(input, shape);
    messages_hold(words, shape);
}

/// The checks of the byte formats: the record codec, over the whole input
/// and over the bytes of its data words, and procmgr's snapshot object.
fn bytes_hold(input: &[u8], shape: u64)
{
    let body = input.get(META_WORDS * WORD..).unwrap_or_default();
    record_holds(input);
    record_holds(body);
    record_round_trip_holds(input);
    record_round_trip_holds(body);
    writer_holds(input);
    let payload = input.get(..RECORD_MAX_BYTES).unwrap_or(input);
    for off in 0..=payload.len().saturating_add(1)
    {
        prefixed_holds(payload, off, 1);
        prefixed_holds(payload, off, 2);
        field_holds(payload, off);
        fields_step_holds(payload, off);
    }
    for len in 0..=KEY_MAX_LEN.saturating_add(1)
    {
        key_holds(input.get(..len).unwrap_or(input));
    }
    span_holds(
        u16::from_le_bytes([byte(shape, 2), byte(shape, 3)]),
        u16::from_le_bytes([byte(shape, 4), byte(shape, 5)]),
        input,
    );
    pack_holds(body);

    header_holds(input);
    for at in (0..=input.len()).step_by(WORD)
    {
        checkpoint_holds(input, at);
        thread_holds(input, at);
        thread_round_trip_holds::<MAX_INPUT>(input, at);
    }
    for index in 0..=input.len() / ENTRY_BYTES
    {
        region_holds::<MAX_INPUT>(input, index);
        run_holds::<MAX_INPUT>(input, u64::from(byte(shape, 1)), index);
    }
}

/// The checks of the message formats, over the message the meta words and
/// the data words make, and over the data words alone.
fn messages_hold(words: &[u64], shape: u64)
{
    let at = |i: usize| words.get(i).copied().unwrap_or(0);
    let cap_count = usize::from(byte(shape, 0)) % (MSG_CAP_SLOTS_MAX + 1);
    let caps = words.get(2..).unwrap_or_default();
    let caps = caps.get(..cap_count).unwrap_or(caps);
    let data = words.get(META_WORDS..).unwrap_or_default();
    let msg = message(at(0), caps, data);

    // logd's query requests and replies.
    reply_label_holds(at(0), usize::from(byte(shape, 2)), shape >> 24);
    slots_request_holds(&msg);
    history_request_holds(&msg);
    subscribe_request_holds(&msg);
    subscribed_holds(&msg);
    for index in 0..=SLOTS_PAGE
    {
        slot_entry_holds(&msg, index);
        slot_round_trip_holds(&msg, index);
    }
    origin_wire_holds(&msg);
    crash_origin_wire_holds(&msg);
    slot_identity_request_holds(&msg);
    slot_identity_reply_holds(&msg);
    history_holds(&msg);
    history_round_trip_holds(&msg);
    for offset in 0..=data.len()
    {
        history_step_holds(&msg, offset, usize::from(byte(shape, 4)));
    }

    // procmgr's snapshot layout.
    layout_holds(at(0), shape);

    // svcmgr's names and stop sources.
    for len in 0..=NAME_MAX.saturating_add(1)
    {
        name_holds(data, len);
        name_round_trip_holds(data, len);
    }

    // sessiond's open of a profile.
    open_holds(
        data.get(..sessiond_labels::OPEN_WORDS_MAX.saturating_add(1))
            .unwrap_or(data),
    );
    for index in 0..=LIST_STOP_SOURCES_PAGE
    {
        stop_source_holds(data, index);
        stop_source_round_trip_holds(data, index);
    }

    // memmgr's capture descriptors and destination.
    for window in data.windows(DESCRIPTOR_WORDS)
    {
        if let Ok(window) = window.try_into()
        {
            descriptor_holds(window);
        }
    }
    let pages = data.get(5..).unwrap_or_default();
    dest_spans_holds(
        at(META_WORDS + 4),
        pages.get(..cap_count).unwrap_or(pages),
        at(META_WORDS + 1),
        at(META_WORDS + 2),
    );

    // A request's name block, procmgr's create and READ_VERIFIED names, and
    // devmgr's MINT_CLASS_SEND class name.
    name_block_holds(
        &msg,
        usize::from(byte(shape, 6)),
        usize::from(byte(shape, 7)) * 2,
    );
    procmgr_names_hold(&msg);
    verified_requests_hold(&msg);
    procmgr_replies_hold(&msg, caps, data, at(META_WORDS), shape);
    class_name_holds(&msg, 2);
    class_name_holds(&msg, usize::from(byte(shape, 6)));

    // The decoders of the syscall wrappers: a creator's bootstrap round and
    // a child's request, a round's positional slots, devmgr's call replies,
    // and procmgr's MAKE_RESIDENT and MAKE_PRIVATE replies.
    bootstrap_rounds_hold(&msg, at(META_WORDS), shape, caps);
    request_refusal_holds(&msg, u64::from(byte(shape, 3)));
    spread_holds(caps, at(META_WORDS));
    devmgr_replies_hold(&msg);
    dma_replies_hold(&msg);
    debug_replies_hold(
        &msg,
        at(META_WORDS + 3),
        at(META_WORDS + 4),
        u32::from(u16::from_le_bytes([byte(shape, 4), byte(shape, 5)])),
    );

    // logd's sink control and flush labels.
    list_request_holds(&msg);
    list_reply_holds(&msg);
    list_reply_round_trip_holds(&msg);
    set_request_holds(&msg);
    set_request_round_trip_holds(&msg);
    flush_request_holds(&msg);
    flush_answer_holds(
        &msg,
        u64::from(u16::from_le_bytes([byte(shape, 4), byte(shape, 5)])),
        u32::from(u16::from_le_bytes([byte(shape, 6), byte(shape, 7)])),
    );

    // memmgr's grant reply and label classes, a stream label, a PCI function
    // word, and each data word as a word of its own.
    grant_layout_holds(&msg);
    memmgr_label_holds(at(0));
    memmgr_register_holds(at(META_WORDS));
    memmgr_pressure_holds(data);
    gates_hold(at(0), at(META_WORDS), shape);
    request_gates_hold(&msg, at(META_WORDS), shape);
    stream_label_holds(at(0));
    pci_location_holds(at(0));
    process_reason_holds(at(META_WORDS), at(META_WORDS + 1), at(0));
    data_words_hold(data);

    list_replies_hold(data);
}

/// `data` read as vfsd's boot device record, a stop source's candidates and
/// procmgr's list entries: its processes', its children's and its jobs'.
fn list_replies_hold(data: &[u64])
{
    boot_device_holds(data);
    for index in 0..=LIST_CANDIDATES_PAGE
    {
        candidate_holds(data, index);
        candidate_round_trip_holds(data, index);
    }
    for index in 0..=LIST_PROCESSES_PAGE
    {
        list_entry_holds(data, index);
        list_entry_round_trip_holds(data, index);
        child_entry_holds(data, index);
        child_entry_round_trip_holds(data, index);
        job_entry_holds(data, index);
    }
}

/// Each data word read as an input event word, an observer event's payload,
/// a PCI function word and a badge of a verb-gated endpoint, and its top byte, next two bytes and whole
/// value as a kind code, a rights value and an identity to encode as a badge,
/// and, cut to the kind and rights fields, as the badge over the word's
/// identity bits.
fn data_words_hold(data: &[u64])
{
    for &word in data
    {
        event_holds(word);
        observer_event_holds(word);
        pci_location_holds(word);
        badge_holds(word);
        badge_round_trip_holds(
            byte(word, 7),
            u16::from_le_bytes([byte(word, 5), byte(word, 6)]),
            word,
        );
        badge_identity_bits_hold(
            byte(word, 7) & 0xF,
            u16::from_le_bytes([byte(word, 5), byte(word, 6)]) & 0xFFF,
            word,
        );
    }
}

/// Up to eight bytes of `chunk`, zero-padded to eight.
fn padded(chunk: &[u8]) -> [u8; WORD]
{
    let mut le = [0u8; WORD];
    le.iter_mut().zip(chunk).for_each(|(dst, &src)| *dst = src);
    le
}

/// Byte `i` of `word`, little-endian.
fn byte(word: u64, i: usize) -> u8
{
    word.to_le_bytes().get(i).copied().unwrap_or(0)
}

/// A received message: `label`, `data` (to [`MSG_DATA_WORDS_MAX`] words) and
/// `caps` (to [`MSG_CAP_SLOTS_MAX`]).
pub(crate) fn message(label: u64, caps: &[u64], data: &[u64]) -> IpcMessage
{
    let data = data.get(..MSG_DATA_WORDS_MAX).unwrap_or(data);
    let caps = caps.get(..MSG_CAP_SLOTS_MAX).unwrap_or(caps);
    caps.iter()
        .fold(IpcMessage::builder(label).words(0, data), |b, &cap| {
            b.cap(cap)
        })
        .build()
}

/// A message of any label, up to `N` data words of any value and up to
/// [`MSG_CAP_SLOTS_MAX`] capabilities, for the proofs of the decoders of
/// received messages.
#[cfg(kani)]
pub(crate) fn any_message<const N: usize>() -> IpcMessage
{
    let data: [u64; N] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= N);
    let caps: [u64; MSG_CAP_SLOTS_MAX] = kani::any();
    let count: usize = kani::any();
    kani::assume(count <= MSG_CAP_SLOTS_MAX);
    message(kani::any(), &caps[..count], &data[..len])
}

/// Any name of 1 to `N` bytes of any value, for the proofs of the app
/// blocks' encoders: `N` past a word reaches a block of two words.
#[cfg(kani)]
pub(crate) fn any_name<const N: usize>(bytes: &[u8; N]) -> &[u8]
{
    let len: usize = kani::any();
    kani::assume(len >= 1 && len <= N);
    &bytes[..len]
}

/// Data word `i` of `msg`, or 0 past its count (`IpcMessage::word`'s
/// contract).
fn word_of(msg: &IpcMessage, i: usize) -> u64
{
    msg.words().get(i).copied().unwrap_or(0)
}

/// The little-endian value of the `width` bytes (at most 8) at `at`, if they
/// are all in `bytes`.
fn le(bytes: &[u8], at: usize, width: usize) -> Option<u64>
{
    let raw = bytes.get(at..)?.get(..width.min(WORD))?;
    Some(u64::from_le_bytes(padded(raw)))
}

/// The little-endian word at byte `at`, if it is all in `bytes`.
fn le64(bytes: &[u8], at: usize) -> Option<u64>
{
    le(bytes, at, WORD)
}

/// Whether `a` and `b` hold the same bytes, compared a word at a time, so a
/// bounded proof unwinds a loop of a word's 8 bytes rather than one of the
/// whole length.
fn same_bytes(a: &[u8], b: &[u8]) -> bool
{
    a.len() == b.len()
        && a.chunks(WORD)
            .zip(b.chunks(WORD))
            .all(|(x, y)| padded(x) == padded(y))
}

/// Whether `a` and `b` are the same bytes of one buffer: the same start and
/// length.
fn same(a: &[u8], b: &[u8]) -> bool
{
    core::ptr::eq(a, b)
}

// ── log_record: the STREAM_RECORD payload ───────────────────────────────────

/// Whether `key` is a key: 1 to [`KEY_MAX_LEN`] bytes of `[a-z0-9_]`.
fn key_ok(key: &[u8]) -> bool
{
    (1..=KEY_MAX_LEN).contains(&key.len())
        && key
            .iter()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_'))
}

/// [`is_valid_key`] takes exactly the keys of the key alphabet and length.
pub(crate) fn key_holds(key: &[u8])
{
    assert_eq!(is_valid_key(key), key_ok(key), "a field key was misjudged");
}

/// [`Span::of`] names the `len` bytes of `payload` from `start`, or none when
/// they reach past its end.
pub(crate) fn span_holds(start: u16, len: u16, payload: &[u8])
{
    let got = Span { start, len }.of(payload);
    match payload
        .get(usize::from(start)..)
        .and_then(|rest| rest.get(..usize::from(len)))
    {
        Some(bytes) => assert!(same(got, bytes), "a span named other bytes"),
        None => assert!(got.is_empty(), "a span past its payload named bytes"),
    }
}

/// One length-prefixed part by its own reading: the `width`-byte (1 or 2)
/// little-endian length at `off`, and the bytes it counts, inside `payload`.
fn part(payload: &[u8], off: usize, width: usize) -> Result<(Span, usize), Malformed>
{
    let at = |i: usize| {
        off.checked_add(i)
            .and_then(|at| payload.get(at))
            .copied()
            .ok_or(Malformed::Overrun)
    };
    let len = if width == 1
    {
        usize::from(at(0)?)
    }
    else
    {
        usize::from(u16::from_le_bytes([at(0)?, at(1)?]))
    };
    let start = off.checked_add(width).ok_or(Malformed::Overrun)?;
    let end = start
        .checked_add(len)
        .filter(|&end| end <= payload.len())
        .ok_or(Malformed::Overrun)?;
    let span = Span {
        start: u16::try_from(start).map_err(|_| Malformed::Overrun)?,
        len: u16::try_from(len).map_err(|_| Malformed::Overrun)?,
    };
    Ok((span, end))
}

/// One field by its own reading: a one-byte key length, the key, which must
/// be a key, a two-byte value length, the value.
fn field(payload: &[u8], off: usize) -> Result<(FieldSpan, usize), Malformed>
{
    let (key, off) = part(payload, off, 1)?;
    if !key_ok(key.of(payload))
    {
        return Err(Malformed::BadKey);
    }
    let (value, end) = part(payload, off, 2)?;
    Ok((FieldSpan { key, value }, end))
}

/// The length prefix of a record's message (`width` 2) and of a field's key
/// (1) and value (2): read at any offset of a payload of at most
/// [`RECORD_MAX_BYTES`], it is refused exactly when the length or its bytes
/// overrun the payload, and else names those bytes and the offset past them.
pub(crate) fn prefixed_holds(payload: &[u8], off: usize, width: usize)
{
    if payload.len() <= RECORD_MAX_BYTES
    {
        assert_eq!(
            len_prefixed_at(payload, off, width),
            part(payload, off, width),
            "a length prefix was misread"
        );
    }
}

/// The step of a record's walk: a field read at any offset of a payload of at
/// most [`RECORD_MAX_BYTES`] is refused as an overrun when a length or its
/// bytes overrun the payload and as a bad key when its key is not one, and
/// else names its key and value and the offset past them.
pub(crate) fn field_holds(payload: &[u8], off: usize)
{
    if payload.len() <= RECORD_MAX_BYTES
    {
        assert_eq!(
            field_at(payload, off),
            field(payload, off),
            "a record's field was misread"
        );
    }
}

/// The step of [`Fields`]: from any offset of a payload of at most
/// [`RECORD_MAX_BYTES`], it ends at the payload's end and at a field it
/// cannot read, and else yields that field's key, value and spans and moves
/// past it.
pub(crate) fn fields_step_holds(payload: &[u8], off: usize)
{
    if payload.len() > RECORD_MAX_BYTES
    {
        return;
    }
    let mut fields = Fields::at(payload, off);
    let got = fields.next();
    let expected = if off < payload.len()
    {
        field(payload, off).ok()
    }
    else
    {
        None
    };
    let Some((spans, end)) = expected
    else
    {
        assert!(
            got.is_none(),
            "a field walk yielded past its end or a bad field"
        );
        return;
    };
    assert!(got.is_some(), "a readable field ended the walk");
    let Some(got) = got
    else
    {
        return;
    };
    assert_eq!(got.spans, spans, "a field's spans were misread");
    assert!(
        same(got.key, spans.key.of(payload)),
        "a field's key was misread"
    );
    assert!(
        same(got.value, spans.value.of(payload)),
        "a field's value was misread"
    );
    assert_eq!(
        fields.offset(),
        end,
        "a field walk did not move past its field"
    );
}

/// A whole record: [`Record::decode`] refuses a payload longer than
/// [`RECORD_MAX_BYTES`], then one whose message or fields it cannot read, and
/// one whose last field ends before the payload does; it takes every other,
/// whose message and fields, in order, are those of the payload.
pub(crate) fn record_holds(payload: &[u8])
{
    let got = Record::decode(payload);
    if payload.len() > RECORD_MAX_BYTES
    {
        assert_eq!(
            got.map(|_| ()),
            Err(Malformed::TooLong),
            "an over-long record was taken"
        );
        return;
    }
    let (message, mut off) = match part(payload, 0, 2)
    {
        Ok(message) => message,
        Err(fault) =>
        {
            assert_eq!(
                got.map(|_| ()),
                Err(fault),
                "a record's message was misread"
            );
            return;
        }
    };
    let start = off;
    while off < payload.len()
    {
        match field(payload, off)
        {
            Ok((_, next)) => off = next,
            Err(fault) =>
            {
                assert_eq!(got.map(|_| ()), Err(fault), "a record's field was misread");
                return;
            }
        }
    }
    let record = match got
    {
        Ok(record) => record,
        Err(fault) =>
        {
            assert_eq!(Some(fault), None, "a well-formed record was refused");
            return;
        }
    };
    assert!(same(record.payload(), payload), "a record kept other bytes");
    assert_eq!(
        record.message_span(),
        message,
        "a record's message was misplaced"
    );
    assert!(
        same(record.message(), message.of(payload)),
        "a record's message was misread"
    );
    let mut off = start;
    for got in record.fields()
    {
        let expected = field(payload, off);
        assert_eq!(
            expected.map(|(spans, _)| spans),
            Ok(got.spans),
            "a record's field was misplaced"
        );
        let Ok((_, next)) = expected
        else
        {
            return;
        };
        off = next;
    }
    assert_eq!(
        off,
        payload.len(),
        "a record's walk stopped before its last field"
    );
}

/// A record [`Record::decode`] takes, [`RecordWriter`] writes again to the
/// same bytes from its message and fields, unclipped.
pub(crate) fn record_round_trip_holds(payload: &[u8])
{
    let Ok(record) = Record::decode(payload)
    else
    {
        return;
    };
    let mut writer = RecordWriter::with_message_bytes(record.message());
    for field in record.fields()
    {
        writer.field_bytes(field.key, field.value);
    }
    assert!(!writer.clipped(), "a record did not fit its own writer");
    assert_eq!(
        writer.as_bytes(),
        payload,
        "a record does not re-encode to itself"
    );
}

/// The part of `input` at `at`: its length byte and the bytes it counts, cut
/// at the input's end, and the offset past them.
fn take(input: &[u8], at: usize) -> (&[u8], usize)
{
    let len = usize::from(input.get(at).copied().unwrap_or(0));
    let from = at.saturating_add(1).min(input.len());
    let to = from.saturating_add(len).min(input.len());
    (input.get(from..to).unwrap_or_default(), to)
}

/// [`RecordWriter`] writes a record of the message and fields `input` names
/// (a length byte and the message, then for each field a length byte and the
/// key, a length byte and the value): its output is a record of at most
/// [`RECORD_MAX_BYTES`] whose message is a prefix of the message, whose fields
/// are, in order, a prefix of the named fields with a key, each value a
/// prefix of its own, and which says it was clipped exactly when a part was
/// cut or dropped.
pub(crate) fn writer_holds(input: &[u8])
{
    let (message, first) = take(input, 0);
    let mut writer = RecordWriter::with_message_bytes(message);
    let mut at = first;
    while at < input.len()
    {
        let (key, next) = take(input, at);
        let (value, next) = take(input, next);
        writer.field_bytes(key, value);
        at = next;
    }
    let bytes = writer.as_bytes();
    assert!(
        bytes.len() <= RECORD_MAX_BYTES,
        "a written record is too long"
    );
    let decoded = Record::decode(bytes);
    assert_eq!(
        decoded.map(|_| ()),
        Ok(()),
        "a written record does not decode"
    );
    let Ok(record) = decoded
    else
    {
        return;
    };
    assert!(
        message.starts_with(record.message()),
        "a written message was changed"
    );
    let mut cut = record.message().len() != message.len();
    let mut fields = record.fields();
    let mut at = first;
    while at < input.len()
    {
        let (key, next) = take(input, at);
        let (value, next) = take(input, next);
        at = next;
        if !key_ok(key)
        {
            continue;
        }
        match fields.next()
        {
            Some(got) =>
            {
                assert_eq!(got.key, key, "a written key was changed");
                assert!(value.starts_with(got.value), "a written value was changed");
                assert!(!cut, "a field was written after a cut");
                cut = got.value.len() != value.len();
            }
            None => cut = true,
        }
    }
    assert!(
        fields.next().is_none(),
        "a record holds a field not written"
    );
    assert_eq!(writer.clipped(), cut, "a writer misreported its clipping");
}

// ── log_query: logd's query requests and replies ────────────────────────────

/// Bits of a `QUERY_HISTORY` request's `data[1]`
/// (`services/logd/docs/ipc-interface.md` § Queries): one badge, resume
/// before a `seq`, ascending from one, at a least level.
const ONE_BADGE: u64 = 1;
const RESUME: u64 = 2;
const ASCENDING: u64 = 4;
const LEAST: u64 = 8;

/// The receiver's version, as a request's `data[0]` carries it.
const VERSION: u64 = LOG_LABELS_VERSION as u64;

/// A reply label carries its status in bits 0..16, its count in 16..32 and
/// its more bit in 32, and reads them back; the label [`reply_label`] builds
/// of a status, a count and the more bit (bit 0 of `more`) carries them.
pub(crate) fn reply_label_holds(label: u64, count: usize, more: u64)
{
    let more = more & 1 == 1;
    assert_eq!(
        reply_status(label),
        label & 0xFFFF,
        "a reply's status was misread"
    );
    assert_eq!(
        u64::try_from(reply_count(label)).ok(),
        Some((label >> 16) & 0xFFFF),
        "a reply's count was misread"
    );
    assert_eq!(
        reply_more(label),
        label & (1 << 32) != 0,
        "a reply's more bit was misread"
    );
    let built = reply_label(label, count, more);
    assert_eq!(
        reply_status(built),
        label & 0xFFFF,
        "a reply label lost its status"
    );
    assert_eq!(
        reply_count(built),
        count & 0xFFFF,
        "a reply label lost its count"
    );
    assert_eq!(reply_more(built), more, "a reply label lost its more bit");
}

/// [`decode_slots_request`] refuses another version, then a `data[1]` other
/// than 0 (from the start) or 1 (resume after the badge, or a previous
/// slot's serial, `data[2]` and the state `data[3]`), and a state no slot
/// has; the request [`slots_request`]
/// builds of what it takes reads the same.
pub(crate) fn slots_request_holds(msg: &IpcMessage)
{
    let expected = if word_of(msg, 0) == VERSION
    {
        match (word_of(msg, 1), word_of(msg, 3))
        {
            (0, _) => Ok(None),
            (1, state @ 0..=3) => Ok(Some(SlotCursor {
                badge: word_of(msg, 2),
                state: byte(state, 0),
            })),
            _ => Err(QUERY_INVALID),
        }
    }
    else
    {
        Err(QUERY_VERSION_MISMATCH)
    };
    assert_eq!(
        decode_slots_request(msg),
        expected,
        "a slots request was misread"
    );
    if let Ok(after) = expected
    {
        assert_eq!(
            decode_slots_request(&slots_request(after)),
            Ok(after),
            "a slots request does not round-trip"
        );
    }
}

/// [`HistoryRequest::decode`] refuses another version, then a `data[1]` with
/// a bit past the four the label defines or with both the resume and the
/// ascending bit, and a least level past `LEVEL_DEBUG` (7); it reads the badge
/// from `data[2]`, the `seq` from `data[3]`, the level from `data[4]` and the
/// epoch from `data[5]`, each only under its bit; the request
/// [`HistoryRequest::message`] builds of what it takes reads the same.
pub(crate) fn history_request_holds(msg: &IpcMessage)
{
    let flags = word_of(msg, 1);
    let expected = if word_of(msg, 0) != VERSION
    {
        Err(QUERY_VERSION_MISMATCH)
    }
    else if flags & !(ONE_BADGE | RESUME | ASCENDING | LEAST) != 0
        || flags & (RESUME | ASCENDING) == RESUME | ASCENDING
        || (flags & LEAST != 0 && word_of(msg, 4) > crate::stream_labels::LEVEL_DEBUG)
    {
        Err(QUERY_INVALID)
    }
    else
    {
        let walk = if flags & ASCENDING == 0
        {
            Walk::Down {
                before: (flags & RESUME != 0).then(|| word_of(msg, 3)),
            }
        }
        else
        {
            Walk::Up {
                from: word_of(msg, 3),
                epoch: word_of(msg, 5),
            }
        };
        Ok(HistoryRequest {
            badge: (flags & ONE_BADGE != 0).then(|| word_of(msg, 2)),
            walk,
            least: (flags & LEAST != 0).then(|| byte(word_of(msg, 4), 0)),
        })
    };
    assert_eq!(
        HistoryRequest::decode(msg),
        expected,
        "a history request was misread"
    );
    if let Ok(request) = expected
    {
        assert_eq!(
            HistoryRequest::decode(&request.message()),
            Ok(request),
            "a history request does not round-trip"
        );
    }
}

/// [`decode_subscribe_request`] refuses another version, then a request
/// without exactly one capability, and else takes that capability; the
/// request [`subscribe_request`] builds reads the same.
pub(crate) fn subscribe_request_holds(msg: &IpcMessage)
{
    let expected = match (word_of(msg, 0) == VERSION, msg.caps())
    {
        (false, _) => Err(QUERY_VERSION_MISMATCH),
        (true, &[signal]) => Ok(signal),
        (true, _) => Err(QUERY_INVALID),
    };
    assert_eq!(
        decode_subscribe_request(msg),
        expected,
        "a subscribe request was misread"
    );
    if let Ok(signal) = expected
    {
        assert_eq!(
            decode_subscribe_request(&subscribe_request(signal)),
            Ok(signal),
            "a subscribe request does not round-trip"
        );
    }
}

/// [`Subscribed::decode`] returns a reply's status when it is not
/// [`QUERY_OK`], refuses a [`QUERY_OK`] reply without exactly one capability,
/// and else reads the token and the four words; the reply
/// [`Subscribed::reply`] builds of it reads the same.
pub(crate) fn subscribed_holds(msg: &IpcMessage)
{
    let expected = match (msg.label & 0xFFFF, msg.caps())
    {
        (QUERY_OK, &[token]) => Ok(Subscribed {
            token,
            index: word_of(msg, 0),
            epoch: word_of(msg, 1),
            oldest: word_of(msg, 2),
            next: word_of(msg, 3),
        }),
        (QUERY_OK, _) => Err(QUERY_INVALID),
        (status, _) => Err(status),
    };
    assert_eq!(
        Subscribed::decode(msg),
        expected,
        "a subscribe reply was misread"
    );
    if let Ok(subscribed) = expected
    {
        assert_eq!(
            Subscribed::decode(&subscribed.reply()),
            Ok(subscribed),
            "a subscribe reply does not round-trip"
        );
    }
}

/// [`slot_entry`] reads entry `index` of a `QUERY_SLOTS` reply from its
/// [`SLOT_ENTRY_WORDS`] words from word `index * SLOT_ENTRY_WORDS`: the
/// badge, the state (bits 0..8 of the second word), the name length (bits
/// 8..16), the service flag (bit 16), the no-origin flag (bit 17), the
/// crash-report flag (bit 18) and the instance number (bits 32..64),
/// the exit reason, the name's six words, the serial, and the generation
/// (bits 0..32 of the last word) and the session reference (bits 32..64). It
/// refuses an index at or past the label's count or the reply's words and a
/// name longer than [`SLOT_NAME_MAX`]; a page
/// [`SlotPage::push`] writes of what it reads reads the same.
pub(crate) fn slot_entry_holds(reply: &IpcMessage, index: usize)
{
    let got = slot_entry(reply, index);
    // The entry's words, read once, so the checks below index a copy.
    let words: Option<[u64; SLOT_ENTRY_WORDS]> = index
        .checked_mul(SLOT_ENTRY_WORDS)
        .and_then(|base| reply.words().get(base..)?.get(..SLOT_ENTRY_WORDS))
        .and_then(|w| w.try_into().ok());
    let entry_words = words.unwrap_or_default();
    let at = |i: usize| entry_words.get(i).copied().unwrap_or(0);
    let name_len = usize::from(byte(at(1), 1));
    let taken = u64::try_from(index).is_ok_and(|i| i < (reply.label >> 16) & 0xFFFF)
        && words.is_some()
        && name_len <= SLOT_NAME_MAX;
    let Some(entry) = got
    else
    {
        assert!(!taken, "a well-formed slot entry was refused");
        return;
    };
    assert!(taken, "an ill-formed slot entry was taken");
    assert_eq!(
        (entry.badge, entry.state, entry.exit_reason, entry.serial),
        (at(0), byte(at(1), 0), at(2), at(9)),
        "a slot entry was misread"
    );
    assert_eq!(
        (
            u64::from(entry.generation),
            u64::from(entry.instance),
            u64::from(entry.session),
            entry.service,
            entry.unowned,
            entry.crash_report
        ),
        (
            at(10) & 0xFFFF_FFFF,
            at(1) >> 32,
            at(10) >> 32,
            at(1) & (1 << 16) != 0,
            at(1) & (1 << 17) != 0,
            at(1) & (1 << 18) != 0
        ),
        "a slot's generation, instance number or origin was misread"
    );
    let mut name = [0u8; SLOT_NAME_MAX];
    for (chunk, &w) in name
        .chunks_mut(WORD)
        .zip(entry_words.get(3..).unwrap_or_default())
    {
        chunk.copy_from_slice(w.to_le_bytes().get(..chunk.len()).unwrap_or_default());
    }
    assert!(
        name.get(..name_len)
            .is_some_and(|expected| same_bytes(entry.name(), expected)),
        "a slot's name was misread"
    );
}

/// A slot entry [`slot_entry`] takes, pushed to a page by [`SlotPage::push`],
/// is read again from the page's reply as it was ([`slot_push_holds`]).
pub(crate) fn slot_round_trip_holds(reply: &IpcMessage, index: usize)
{
    if let Some(entry) = slot_entry(reply, index)
    {
        slot_push_holds(&SlotFields {
            badge: entry.badge,
            state: entry.state,
            exit_reason: entry.exit_reason,
            serial: entry.serial,
            generation: entry.generation,
            instance: entry.instance,
            session: entry.session,
            service: entry.service,
            unowned: entry.unowned,
            crash_report: entry.crash_report,
            name: entry.name(),
        });
    }
}

/// A [`QUERY_ORIGIN`] request [`log_query::decode_origin_request`] takes
/// names a session reference other than 0 and is built again the same by
/// [`log_query::origin_request`]; a reply [`log_query::origin_entry`] reads
/// is read again the same from what [`log_query::origin_reply`] builds of it.
///
/// [`QUERY_ORIGIN`]: crate::log_labels::QUERY_ORIGIN
pub(crate) fn origin_wire_holds(msg: &IpcMessage)
{
    use crate::log_query::{decode_origin_request, origin_entry, origin_reply, origin_request};
    if let Ok(session) = decode_origin_request(msg)
    {
        assert!(session != 0, "the system's origin was taken as a session's");
        assert_eq!(
            decode_origin_request(&origin_request(session)),
            Ok(session),
            "an origin request does not round-trip"
        );
    }
    if let Some(origin) = origin_entry(msg)
    {
        assert_eq!(
            origin_entry(&origin_reply(&origin)),
            Some(origin),
            "an origin does not round-trip"
        );
    }
}

/// A [`CRASH_ORIGIN`] request [`log_query::decode_crash_origin_request`] takes
/// carries the version, as [`log_query::crash_origin_request`] builds it; a
/// reply [`log_query::crash_origin`] reads is read again the same from what
/// [`log_query::crash_origin_reply`] builds of it, and names the system's
/// origin only with no owner.
///
/// [`CRASH_ORIGIN`]: crate::log_labels::CRASH_ORIGIN
pub(crate) fn crash_origin_wire_holds(msg: &IpcMessage)
{
    use crate::log_query::{
        CrashOrigin, crash_origin, crash_origin_reply, crash_origin_request,
        decode_crash_origin_request,
    };
    if decode_crash_origin_request(msg).is_ok()
    {
        assert_eq!(
            msg.word(0),
            crash_origin_request().word(0),
            "a crash origin request of another version was taken"
        );
    }
    if let Some(origin) = crash_origin(msg)
    {
        assert!(
            origin != CrashOrigin::System || (msg.word(1) == 0 && msg.word(2) == 0),
            "the system's origin was read with an owner"
        );
        assert_eq!(
            crash_origin(&crash_origin_reply(&origin)),
            Some(origin),
            "a crash origin does not round-trip"
        );
    }
}

/// A [`QUERY_SLOT_IDENTITY`] request [`log_query::decode_slot_identity_request`]
/// takes names a slot serial other than 0 and is built again the same by
/// [`log_query::slot_identity_request`].
///
/// [`QUERY_SLOT_IDENTITY`]: crate::log_labels::QUERY_SLOT_IDENTITY
pub(crate) fn slot_identity_request_holds(msg: &IpcMessage)
{
    use crate::log_query::{decode_slot_identity_request, slot_identity_request};
    if let Ok(serial) = decode_slot_identity_request(msg)
    {
        assert!(serial != 0, "serial 0 was taken as a slot's");
        assert_eq!(
            decode_slot_identity_request(&slot_identity_request(serial)),
            Ok(serial),
            "a slot identity request does not round-trip"
        );
    }
}

/// A [`QUERY_SLOT_IDENTITY`] reply [`log_query::SlotIdentity::decode`] reads
/// is built again by [`log_query::SlotIdentity::reply`] and read again the
/// same.
///
/// [`QUERY_SLOT_IDENTITY`]: crate::log_labels::QUERY_SLOT_IDENTITY
pub(crate) fn slot_identity_reply_holds(msg: &IpcMessage)
{
    if let Some(identity) = crate::log_query::SlotIdentity::decode(msg)
    {
        let reply = identity.reply();
        assert!(
            reply.is_some(),
            "a slot identity that decodes does not encode"
        );
        if let Some(reply) = reply
        {
            assert_eq!(
                crate::log_query::SlotIdentity::decode(&reply),
                Some(identity),
                "a slot identity does not round-trip"
            );
        }
    }
}

/// A slot entry's fields [`SlotPage::push`] pushes to an empty page are read
/// again from the page's reply by [`slot_entry`] as they were pushed, the
/// name cut to [`SLOT_NAME_MAX`] bytes.
pub(crate) fn slot_push_holds(fields: &SlotFields<'_>)
{
    let mut page = SlotPage::default();
    assert!(page.push(fields), "a slot entry did not fit an empty page");
    let again = slot_entry(&page.reply(false), 0);
    assert!(again.is_some(), "a pushed slot entry does not decode");
    let Some(again) = again
    else
    {
        return;
    };
    assert_eq!(
        (
            again.badge,
            again.state,
            again.exit_reason,
            again.serial,
            again.generation,
            again.instance,
            again.session,
            again.service,
            again.unowned,
            again.crash_report
        ),
        (
            fields.badge,
            fields.state,
            fields.exit_reason,
            fields.serial,
            fields.generation,
            fields.instance,
            fields.session,
            fields.service,
            fields.unowned,
            fields.crash_report
        ),
        "a slot entry does not round-trip"
    );
    let name = fields.name.get(..SLOT_NAME_MAX).unwrap_or(fields.name);
    assert!(
        same_bytes(again.name(), name),
        "a slot's name does not round-trip"
    );
}

/// One history entry by its own reading, at word `offset` of `reply`: its
/// four header words (`seq`, `us`, the serial, and the level in bits 0..8,
/// the kind in 8..12, the origin in 12..16, the byte length in 16..32 and the
/// generation in 32..64), then its bytes. `Err(true)` when the header is not
/// all in the reply, `Err(false)` when the bytes are not, else the entry and
/// the word past its bytes.
fn history_entry(reply: &IpcMessage, offset: usize) -> Result<(HistoryEntryView<'_>, usize), bool>
{
    let header = reply
        .words()
        .get(offset..)
        .and_then(|rest| rest.get(..HISTORY_HEADER_WORDS))
        .ok_or(true)?;
    let at = |i: usize| header.get(i).copied().unwrap_or(0);
    let meta = at(3);
    let len = usize::from(u16::from_le_bytes([byte(meta, 2), byte(meta, 3)]));
    let body = offset.saturating_add(HISTORY_HEADER_WORDS);
    let bytes = body
        .checked_mul(WORD)
        .and_then(|start| reply.data_bytes().get(start..)?.get(..len))
        .ok_or(false)?;
    let view = HistoryEntryView {
        seq: at(0),
        us: at(1),
        serial: at(2),
        generation: u32::from_le_bytes([
            byte(meta, 4),
            byte(meta, 5),
            byte(meta, 6),
            byte(meta, 7),
        ]),
        level: byte(meta, 0),
        kind: byte(meta, 1) & 0xF,
        origin: byte(meta, 1) >> 4,
        bytes,
    };
    Ok((view, body.saturating_add(len.div_ceil(WORD))))
}

/// An entry's header fields, without its bytes, which a check compares by
/// their place rather than their contents.
fn head(view: &HistoryEntryView<'_>) -> (u64, u64, u64, u32, u8, u8, u8)
{
    (
        view.seq,
        view.us,
        view.serial,
        view.generation,
        view.level,
        view.kind,
        view.origin,
    )
}

/// The step of [`HistoryEntries`]: from any word offset with any count
/// left, it ends with none left, and at an entry whose header is not all in
/// the reply; it ends at one whose bytes are not, with none left after; and it
/// else yields that entry, moves past its bytes and counts it.
pub(crate) fn history_step_holds(reply: &IpcMessage, offset: usize, left: usize)
{
    let mut entries = HistoryEntries::at(reply, offset, left);
    let got = entries.next();
    let expected = if left == 0
    {
        Err(true)
    }
    else
    {
        history_entry(reply, offset)
    };
    match expected
    {
        Err(true) =>
        {
            assert!(
                got.is_none(),
                "a walk read an entry with none left or no header"
            );
            assert_eq!(entries.state(), (offset, left), "a walk that ended moved");
        }
        Err(false) =>
        {
            assert!(got.is_none(), "a walk read an entry past its reply");
            assert_eq!(entries.state().1, 0, "a walk that overran did not end");
        }
        Ok((view, next)) =>
        {
            assert!(got.is_some(), "a walk ended at a readable entry");
            let Some(got) = got
            else
            {
                return;
            };
            assert!(same(got.bytes, view.bytes), "an entry's bytes were misread");
            assert_eq!(head(&got), head(&view), "an entry's header was misread");
            assert_eq!(
                entries.state(),
                (next, left.saturating_sub(1)),
                "a walk did not move past its entry"
            );
        }
    }
}

/// A whole `QUERY_HISTORY` reply: [`HistoryEntries`] yields its entries from
/// word 0, at most the label's count, each as its own reading gives it.
pub(crate) fn history_holds(reply: &IpcMessage)
{
    let mut offset = 0;
    let mut read = 0usize;
    for got in HistoryEntries::new(reply)
    {
        let entry = history_entry(reply, offset);
        assert!(entry.is_ok(), "a walk yielded an unreadable entry");
        let Ok((view, next)) = entry
        else
        {
            return;
        };
        assert!(same(got.bytes, view.bytes), "an entry's bytes were misread");
        assert_eq!(head(&got), head(&view), "an entry's header was misread");
        offset = next;
        read = read.saturating_add(1);
    }
    assert!(
        read <= reply_count(reply.label),
        "a walk yielded past its count"
    );
}

/// The entries of a `QUERY_HISTORY` reply, pushed to a page by
/// [`HistoryPage::push`], are read again from the page's reply as they were.
pub(crate) fn history_round_trip_holds(reply: &IpcMessage)
{
    let mut page = HistoryPage::default();
    for got in HistoryEntries::new(reply)
    {
        assert!(page.push(&got), "an entry of a reply did not fit a page");
    }
    let again = page.reply(false);
    let mut rebuilt = HistoryEntries::new(&again);
    for got in HistoryEntries::new(reply)
    {
        assert_eq!(rebuilt.next(), Some(got), "an entry does not round-trip");
    }
    assert!(
        rebuilt.next().is_none(),
        "a rebuilt page holds an entry not read"
    );
}

// ── procmgr_snapshot: the SNAPSHOT object's layout ──────────────────────────

/// The header's flags: complete, image, checkpoint
/// (`services/procmgr/docs/ipc-interface.md` § Snapshot object layout).
const SNAPSHOT_FLAGS: u64 = 0b111;

/// The checkpoint flag.
const CHECKPOINT: u64 = 0b100;

/// A checkpoint's declarations: no debug, no core, private image.
const DECLARATIONS: u64 = 0b111;

/// The byte after the image's hash in the header.
const HASH_END: usize = 64 + IMAGE_HASH_BYTES;

/// Page size as a `u128`, for the layout's arithmetic.
const PAGE: u128 = PAGE_SIZE as u128;

/// The pages `bytes` take, by a shift rather than a division, which a bounded
/// proof checks much faster.
fn pages_of(bytes: u128) -> u128
{
    bytes.saturating_add(PAGE - 1) >> PAGE_SIZE.trailing_zeros()
}

/// A layout's size by its own reading, in bytes, of `entries` regions and
/// runs and `tail` bytes after them: the header, 32 bytes an entry, the tail.
fn layout_bytes(entries: u128, tail: u128) -> u128
{
    // An entry is 32 bytes, so the product is a shift; `entries` is at most
    // `2 * u64::MAX` here, so it cannot overflow.
    entries
        .checked_shl(ENTRY_BYTES.trailing_zeros())
        .unwrap_or(u128::MAX)
        .saturating_add(HEADER_BYTES as u128)
        .saturating_add(tail)
}

/// [`layout_pages`] counts the pages of a layout of `entries` entries and
/// `tail` bytes, refusing a byte count past `u64::MAX`; [`threads_offset`]
/// and [`checkpoint_offset`] place the thread records after the entries and
/// the checkpoint section after the records, refusing an offset past
/// `usize::MAX`.
pub(crate) fn layout_holds(entries: u64, tail: u64)
{
    let bytes = layout_bytes(entries.into(), tail.into());
    let pages = u64::try_from(bytes)
        .ok()
        .and_then(|_| u64::try_from(pages_of(bytes)).ok());
    assert_eq!(
        layout_pages(entries, tail),
        pages,
        "a layout's pages were miscounted"
    );
    assert_eq!(
        threads_offset(entries),
        usize::try_from(layout_bytes(entries.into(), 0)).ok(),
        "the thread records were misplaced"
    );
    assert_eq!(
        checkpoint_offset(entries, tail),
        usize::try_from(bytes).ok(),
        "the checkpoint section was misplaced"
    );
}

/// [`Header::decode`] reads the header's eight words from byte 0, the
/// image's hash at bytes 64..128 and three words after it; it refuses a header
/// not all in `bytes`, another magic or version, a flag past the three it
/// defines, a layout of no page, and a header whose entries, thread records
/// and checkpoint section do not fit its layout pages; [`Header::encode`]
/// writes a header it takes to the same bytes.
pub(crate) fn header_holds(bytes: &[u8])
{
    let got = Header::decode(bytes);
    let w = |at: usize| le64(bytes, at).unwrap_or(0);
    let flags = w(16);
    let section = if flags & CHECKPOINT == 0
    {
        0
    }
    else
    {
        CHECKPOINT_BYTES as u128
    };
    let entries = u128::from(w(40)).saturating_add(u128::from(w(48)));
    let tail = u128::from(w(HASH_END.saturating_add(16))).saturating_add(section);
    let need = layout_bytes(entries, tail);
    let taken = bytes.len() >= HEADER_BYTES
        && w(0) == MAGIC
        && w(8) == LAYOUT_VERSION
        && flags & !SNAPSHOT_FLAGS == 0
        && w(24) != 0
        && need <= u128::from(u64::MAX)
        && pages_of(need) <= u128::from(w(24));
    let Some(header) = got
    else
    {
        assert!(!taken, "a well-formed snapshot header was refused");
        return;
    };
    assert!(taken, "an ill-formed snapshot header was taken");
    let mut out = [0u8; HEADER_BYTES];
    assert!(
        header.encode(&mut out).is_some(),
        "a header did not fit its own size"
    );
    assert_eq!(
        Some(&out[..]),
        bytes.get(..HEADER_BYTES),
        "a header does not re-encode to itself"
    );
}

/// [`Checkpoint::decode`] reads a section of thirteen words and the image's
/// hash at byte `at`, refusing one not all in `bytes` and declarations past
/// the three defined; [`Checkpoint::encode`] writes a section it takes to the
/// same bytes.
pub(crate) fn checkpoint_holds(bytes: &[u8], at: usize)
{
    let got = Checkpoint::decode(bytes, at);
    let section = bytes
        .get(at..)
        .and_then(|rest| rest.get(..CHECKPOINT_BYTES));
    let taken = section.is_some_and(|s| le64(s, 11 * WORD).is_some_and(|d| d & !DECLARATIONS == 0));
    let Some(checkpoint) = got
    else
    {
        assert!(!taken, "a well-formed checkpoint section was refused");
        return;
    };
    assert!(taken, "an ill-formed checkpoint section was taken");
    let mut out = [0u8; CHECKPOINT_BYTES];
    assert!(
        checkpoint.encode(&mut out, 0).is_some(),
        "a section did not fit its own size"
    );
    assert_eq!(
        Some(&out[..]),
        section,
        "a checkpoint section does not re-encode to itself"
    );
}

/// The 32 bytes of entry `index` of the layout `bytes`, from byte
/// `HEADER_BYTES + 32 * index`.
fn entry_in(bytes: &[u8], index: Option<usize>) -> Option<&[u8]>
{
    let off = index?.checked_mul(ENTRY_BYTES)?.checked_add(HEADER_BYTES)?;
    bytes.get(off..)?.get(..ENTRY_BYTES)
}

/// The four words of an entry's bytes.
fn entry_words(entry: &[u8]) -> [u64; 4]
{
    [0, WORD, 2 * WORD, 3 * WORD].map(|at| le64(entry, at).unwrap_or(0))
}

/// [`RegionEntry::decode`] reads region `index` as the four words of entry
/// `index`, refusing an entry not all in `bytes`; [`RegionEntry::encode`]
/// writes what it takes to the same bytes, into a buffer of `N` bytes, at
/// least `bytes.len()`.
pub(crate) fn region_holds<const N: usize>(bytes: &[u8], index: usize)
{
    let mut out = [0u8; N];
    let out = out.get_mut(..bytes.len()).unwrap_or_default();
    let region = entry_in(bytes, Some(index));
    let Some(got) = RegionEntry::decode(bytes, index)
    else
    {
        assert!(region.is_none(), "a region entry was refused");
        return;
    };
    assert!(region.is_some(), "a region entry past the layout was taken");
    let entry = region.unwrap_or_default();
    assert_eq!(
        [got.va, got.pages, got.flags, got.first_page],
        entry_words(entry),
        "a region entry was misread"
    );
    assert!(
        got.encode(out, index).is_some(),
        "a region entry did not fit its place"
    );
    assert_eq!(
        entry_in(out, Some(index)),
        region,
        "a region entry does not round-trip"
    );
}

/// [`Run::decode`] reads run `index` after `regions` regions as the four
/// words of entry `regions + index`, refusing an entry not all in `bytes`;
/// [`Run::encode`] writes what it takes to the same bytes, into a buffer of
/// `N` bytes, at least `bytes.len()`.
pub(crate) fn run_holds<const N: usize>(bytes: &[u8], regions: u64, index: usize)
{
    let mut out = [0u8; N];
    let out = out.get_mut(..bytes.len()).unwrap_or_default();
    let at = usize::try_from(regions)
        .ok()
        .and_then(|r| r.checked_add(index));
    let run = entry_in(bytes, at);
    let Some(got) = Run::decode(bytes, regions, index)
    else
    {
        assert!(run.is_none(), "a run entry was refused");
        return;
    };
    assert!(run.is_some(), "a run entry past the layout was taken");
    let entry = run.unwrap_or_default();
    assert_eq!(
        [got.va, got.pages, got.flags, got.object_page],
        entry_words(entry),
        "a run entry was misread"
    );
    assert!(
        got.encode(out, regions, index).is_some(),
        "a run entry did not fit its place"
    );
    assert_eq!(entry_in(out, at), run, "a run entry does not round-trip");
}

/// [`ThreadRecord::decode`] reads the record at byte `at`: its four head
/// words (the index, the state, and the register file's and the extended
/// state's byte lengths), the register file after the head, and the extended
/// state after the register file padded to 8; it refuses a record not all in
/// `bytes` with its padding, and returns the byte after the padded extended
/// state.
pub(crate) fn thread_holds(bytes: &[u8], at: usize)
{
    let got = ThreadRecord::decode(bytes, at);
    let w = |i: usize| {
        i.checked_mul(WORD)
            .and_then(|off| at.checked_add(off))
            .and_then(|off| le64(bytes, off))
    };
    let place = || -> Option<[usize; 5]> {
        let regs = usize::try_from(w(2)?).ok()?;
        let ext = usize::try_from(w(3)?).ok()?;
        let regs_at = at.checked_add(THREAD_HEAD_BYTES)?;
        let ext_at = regs_at.checked_add(regs.checked_next_multiple_of(WORD)?)?;
        let end = ext_at.checked_add(ext.checked_next_multiple_of(WORD)?)?;
        (end <= bytes.len()).then_some([regs_at, regs, ext_at, ext, end])
    };
    let Some([regs_at, regs, ext_at, ext, end]) = place()
    else
    {
        assert!(got.is_none(), "an ill-formed thread record was taken");
        return;
    };
    assert!(got.is_some(), "a well-formed thread record was refused");
    let Some((record, next)) = got
    else
    {
        return;
    };
    assert_eq!(next, end, "a thread record's end was misplaced");
    assert_eq!(
        (Some(record.index), Some(record.state)),
        (w(0), w(1)),
        "a thread record's head was misread"
    );
    assert!(
        bytes
            .get(regs_at..)
            .and_then(|r| r.get(..regs))
            .is_some_and(|r| same(record.regs, r)),
        "a thread's register file was misread"
    );
    assert!(
        bytes
            .get(ext_at..)
            .and_then(|r| r.get(..ext))
            .is_some_and(|r| same(record.ext, r)),
        "a thread's extended state was misread"
    );
}

/// A thread record [`ThreadRecord::decode`] takes at byte `at`, which
/// [`thread_holds`] holds to its contract, [`ThreadRecord::encode`] writes
/// to the same head and bytes, its padding zeroed, ending at the same byte,
/// into a buffer of `N` bytes, at least `bytes.len()`.
pub(crate) fn thread_round_trip_holds<const N: usize>(bytes: &[u8], at: usize)
{
    let Some((record, end)) = ThreadRecord::decode(bytes, at)
    else
    {
        return;
    };
    let place = || -> Option<[usize; 2]> {
        let regs_at = at.checked_add(THREAD_HEAD_BYTES)?;
        let ext_at = regs_at.checked_add(record.regs.len().checked_next_multiple_of(WORD)?)?;
        Some([regs_at, ext_at])
    };
    let Some([regs_at, ext_at]) = place()
    else
    {
        return;
    };
    let mut out = [0xA5u8; N];
    let out = out.get_mut(..bytes.len()).unwrap_or_default();
    assert_eq!(
        record.encode(out, at),
        Some(end),
        "a thread record re-encoded to another end"
    );
    assert_eq!(
        out.get(at..regs_at),
        bytes.get(at..regs_at),
        "a thread record's head does not round-trip"
    );
    assert_eq!(
        out.get(regs_at..).and_then(|r| r.get(..record.regs.len())),
        Some(record.regs),
        "a register file does not round-trip"
    );
    assert_eq!(
        out.get(ext_at..).and_then(|r| r.get(..record.ext.len())),
        Some(record.ext),
        "an extended state does not round-trip"
    );
    for (from, to) in [
        (regs_at.saturating_add(record.regs.len()), ext_at),
        (ext_at.saturating_add(record.ext.len()), end),
    ]
    {
        assert!(
            out.get(from..to)
                .is_some_and(|pad| pad.iter().all(|&b| b == 0)),
            "a thread record's padding was not zeroed"
        );
    }
}

// ── svcmgr_labels: names and stop sources ───────────────────────────────────

/// [`unpack_name`] reads a `len`-byte name from `words`, byte `i` from byte
/// `i % 8` of word `i / 8`, zero-padded to [`NAME_MAX`]; it refuses a length
/// of 0 or past [`NAME_MAX`] and words too few for the length.
pub(crate) fn name_holds(words: &[u64], len: usize)
{
    let got = unpack_name(words, len);
    let taken = (1..=NAME_MAX).contains(&len) && words.len() >= len.div_ceil(WORD);
    let Some(name) = got
    else
    {
        assert!(!taken, "a well-formed name was refused");
        return;
    };
    assert!(taken, "an ill-formed name was taken");
    for (w, chunk) in name.chunks(WORD).enumerate()
    {
        let word = words.get(w).copied().unwrap_or(0);
        for (j, &b) in chunk.iter().enumerate()
        {
            let i = w.saturating_mul(WORD).saturating_add(j);
            let expected = if i < len { byte(word, j) } else { 0 };
            assert_eq!(b, expected, "a name's bytes were misread");
        }
    }
}

/// [`sessiond_labels::unpack_open`] reads an `OPEN_SESSION`'s data words
/// `words` as the label states them: the nonce in word 0 and a name of word
/// 1's length, 1 to [`NAME_MAX`] bytes, in exactly the words after it, every
/// byte past the length zero; it refuses every other. A request it reads
/// packs back by [`sessiond_labels::pack_open`] to the same words.
pub(crate) fn open_holds(words: &[u64])
{
    let len = words
        .get(1)
        .and_then(|&len| usize::try_from(len).ok())
        .filter(|len| (1..=NAME_MAX).contains(len));
    let name = words.get(2..).unwrap_or_default();
    let well_formed = len.is_some_and(|len| {
        name.len() == len.div_ceil(WORD)
            && name.iter().enumerate().all(|(w, &word)| {
                (0..WORD)
                    .all(|j| w.saturating_mul(WORD).saturating_add(j) < len || byte(word, j) == 0)
            })
    });
    let Some((nonce, bytes, got_len)) = sessiond_labels::unpack_open(words)
    else
    {
        assert!(!well_formed, "a well-formed open was refused");
        return;
    };
    assert!(well_formed, "an ill-formed open was taken");
    assert_eq!(Some(got_len), len, "an open's name read at another length");
    // A refused pack is no words, which no read open is.
    let (packed, count) =
        sessiond_labels::pack_open(nonce, bytes.get(..got_len).unwrap_or_default())
            .unwrap_or_default();
    assert_eq!(count, words.len(), "an open packed to another word count");
    // Word by word, so the proof's unwind bound covers the comparison.
    for (got, want) in packed.iter().zip(words)
    {
        assert_eq!(got, want, "an open does not round-trip");
    }
}

/// A name [`unpack_name`] reads, which [`name_holds`] holds to its
/// contract, [`pack_name`] packs to the words it was read from, the bytes
/// past its length zero.
pub(crate) fn name_round_trip_holds(words: &[u64], len: usize)
{
    let Some(name) = unpack_name(words, len)
    else
    {
        return;
    };
    let mut packed = [0u64; NAME_WORDS];
    assert_eq!(
        pack_name(name.get(..len).unwrap_or_default(), &mut packed),
        Some(len.div_ceil(WORD)),
        "a name packed to another length"
    );
    for (w, &got) in packed.iter().enumerate()
    {
        // The bytes of word `w` the name holds; the rest pack as zero.
        let held = len.saturating_sub(w.saturating_mul(WORD)).min(WORD);
        let mask = u32::try_from(WORD.saturating_sub(held).saturating_mul(8))
            .ok()
            .and_then(|shift| u64::MAX.checked_shr(shift))
            .unwrap_or(0);
        assert_eq!(
            got,
            words.get(w).copied().unwrap_or(0) & mask,
            "a name does not round-trip"
        );
    }
}

/// [`pack_name`] refuses a name past [`NAME_MAX`], leaving its words zero, and
/// packs every other into its words, byte `i` at byte `i % 8` of word `i / 8`,
/// the bytes past it zero.
pub(crate) fn pack_holds(name: &[u8])
{
    let mut packed = [u64::MAX; NAME_WORDS];
    let got = pack_name(name, &mut packed);
    if name.len() > NAME_MAX
    {
        assert_eq!(got, None, "an over-long name was packed");
        assert!(
            packed.iter().all(|&w| w == 0),
            "a refused name left its words set"
        );
        return;
    }
    assert_eq!(
        got,
        Some(name.len().div_ceil(WORD)),
        "a name packed to another length"
    );
    for (i, &w) in packed.iter().enumerate()
    {
        for (j, &b) in w.to_le_bytes().iter().enumerate()
        {
            let at = i.saturating_mul(WORD).saturating_add(j);
            assert_eq!(
                b,
                name.get(at).copied().unwrap_or(0),
                "a name was mispacked"
            );
        }
    }
}

/// Whether two read stop sources are the same: the class, the length and the
/// name's bytes, compared a word at a time.
fn same_entry(
    a: Option<(u64, [u8; NAME_MAX], usize)>,
    b: Option<(u64, [u8; NAME_MAX], usize)>,
) -> bool
{
    match (a, b)
    {
        (None, None) => true,
        (Some((class_a, name_a, len_a)), Some((class_b, name_b, len_b))) =>
        {
            class_a == class_b && len_a == len_b && same_bytes(&name_a, &name_b)
        }
        _ => false,
    }
}

/// [`unpack_stop_source`] reads entry `index` of a `LIST_STOP_SOURCES` reply
/// as the [`STOP_SOURCE_WORDS`] words after the two header words and `index`
/// entries: the class, the name's length and the name; it refuses an index at
/// or past the count `words[0]`, an entry not all in `words` and a name
/// [`unpack_name`] refuses.
pub(crate) fn stop_source_holds(words: &[u64], index: usize)
{
    let got = unpack_stop_source(words, index);
    let count = words.first().copied().unwrap_or(0);
    let entry = index
        .checked_mul(STOP_SOURCE_WORDS)
        .and_then(|i| i.checked_add(STOP_SOURCES_HEADER_WORDS))
        .and_then(|base| words.get(base..)?.get(..STOP_SOURCE_WORDS));
    let expected = entry
        .filter(|_| u64::try_from(index).is_ok_and(|i| i < count))
        .and_then(|e| {
            let len = usize::try_from(*e.get(1)?).ok()?;
            let name = unpack_name(e.get(2..)?, len)?;
            Some((*e.first()?, name, len))
        });
    assert!(same_entry(got, expected), "a stop source was misread");
}

/// A stop source [`unpack_stop_source`] reads, which [`stop_source_holds`]
/// holds to its contract, [`pack_stop_source`] writes to an entry that reads
/// the same.
pub(crate) fn stop_source_round_trip_holds(words: &[u64], index: usize)
{
    let got = unpack_stop_source(words, index);
    let Some((class, name, len)) = got
    else
    {
        return;
    };
    let mut out = [0u64; STOP_SOURCES_HEADER_WORDS + STOP_SOURCE_WORDS];
    assert!(
        pack_stop_source(&mut out, 0, class, name.get(..len).unwrap_or_default()),
        "a stop source did not fit its entry"
    );
    if let Some(count) = out.first_mut()
    {
        *count = 1;
    }
    assert!(
        same_entry(unpack_stop_source(&out, 0), got),
        "a stop source does not round-trip"
    );
}

// ── memmgr_capture: CAPTURE_CHUNKS descriptors and destination ──────────────

/// The class a region's code names.
fn class_of(code: u64) -> RegionClass
{
    match code
    {
        0 => RegionClass::Demand,
        1 => RegionClass::Image,
        2 => RegionClass::Zero,
        3 => RegionClass::Object,
        other => RegionClass::Unknown(other),
    }
}

/// [`Descriptor::decode`] reads the four words, the address, the pages, the
/// kind word and the extra word (`services/memmgr/docs/ipc-interface.md`
/// § Label 31): it refuses no page and an address off a page boundary; of
/// kind 0, a region: its protection in bits 8..16 of the kind word, its class
/// in 16..20 and its flags in 20..23, its first object page the extra word; of
/// kind 1, a chunk: its backed mask in 16..32, its written mask in 32..48 and
/// its pending bit 48, with a zero extra word, at most 16 pages and no mask
/// bit at or past them; of kind 2, a range, with no other bit and a zero extra
/// word; it refuses a bit no field of the kind has and every other kind.
/// [`Descriptor::encode`] writes what it takes to the same words.
pub(crate) fn descriptor_holds(words: [u64; DESCRIPTOR_WORDS])
{
    let [va, pages, kind, extra] = words;
    let field = |shift: u32, mask: u64| (kind >> shift) & mask;
    let expected = if pages == 0 || va & (PAGE_SIZE - 1) != 0
    {
        None
    }
    else
    {
        match kind & 0xF
        {
            0 if kind & !0x7F_FF0F == 0 => Some(Descriptor::Region(Region {
                va,
                pages,
                class: class_of(field(16, 0xF)),
                prot: field(8, 0xFF),
                flags: field(20, 0b111),
                first_page: extra,
            })),
            1 if kind & !0x1_FFFF_FFFF_000F == 0 && extra == 0 && pages <= 16 =>
            {
                let backed = u16::try_from(field(16, 0xFFFF)).unwrap_or(u16::MAX);
                let written = u16::try_from(field(32, 0xFFFF)).unwrap_or(u16::MAX);
                let past = u32::MAX.wrapping_shl(u32::try_from(pages).unwrap_or(u32::MAX));
                (u32::from(backed | written) & past == 0).then_some(Descriptor::Chunk(Chunk {
                    va,
                    pages,
                    backed,
                    written,
                    pending: kind & (1 << 48) != 0,
                }))
            }
            2 if kind == 2 && extra == 0 => Some(Descriptor::Range { va, pages }),
            _ => None,
        }
    };
    let got = Descriptor::decode(words);
    assert_eq!(got, expected, "a capture descriptor was misread");
    if let Some(descriptor) = got
    {
        assert_eq!(
            descriptor.encode(),
            words,
            "a descriptor does not re-encode to itself"
        );
    }
}

/// [`dest_spans`] refuses a destination whose caps' pages sum past `u64::MAX`,
/// a `from + count` past it, and a `from + count` past the pages the caps
/// hold; it else gives, in cap order, each cap's share of pages
/// `from..from + count` of the run that is not empty: the cap, the page
/// offset into it (from page `offset` of the first cap, saturating at
/// `u64::MAX`, and from page 0 of each later one) and the pages.
pub(crate) fn dest_spans_holds(offset: u64, pages: &[u64], from: u64, count: u64)
{
    let total = pages
        .iter()
        .fold(0u128, |sum, &p| sum.saturating_add(u128::from(p)));
    let end = u128::from(from).saturating_add(u128::from(count));
    let taken = total <= u128::from(u64::MAX) && end <= total;
    let Some(mut spans) = dest_spans(offset, pages, from, count)
    else
    {
        assert!(!taken, "a destination that holds the pages was refused");
        return;
    };
    assert!(
        taken,
        "a destination that does not hold the pages was taken"
    );
    let mut base = 0u128;
    for (i, &held) in pages.iter().enumerate()
    {
        let top = base.saturating_add(u128::from(held));
        let (lo, hi) = (base.max(u128::from(from)), top.min(end));
        if lo < hi
        {
            let first = if i == 0 { u128::from(offset) } else { 0 };
            let at =
                u64::try_from(first.saturating_add(lo.saturating_sub(base))).unwrap_or(u64::MAX);
            let len = u64::try_from(hi.saturating_sub(lo)).unwrap_or(u64::MAX);
            assert_eq!(
                spans.next(),
                Some((i, at, len)),
                "a destination span was misplaced"
            );
        }
        base = top;
    }
    assert_eq!(
        spans.next(),
        None,
        "a destination gave a span past its pages"
    );
}

// ── lib: the name block of a request ────────────────────────────────────────

/// The name of the block at word `at` of `req`: the length in word `at`,
/// which must be delivered, from 1 to `max`, and as many bytes from word
/// `at + 1`, which the delivered words must cover; and else `None`.
fn block_at(req: &IpcMessage, at: usize, max: usize) -> Option<&[u8]>
{
    if at >= req.words().len()
    {
        return None;
    }
    let start = at.saturating_add(1).saturating_mul(WORD);
    usize::try_from(word_of(req, at))
        .ok()
        .filter(|&len| len != 0 && len <= max)
        .and_then(|len| {
            req.data_bytes()
                .get(start..)
                .and_then(|rest| rest.get(..len))
        })
}

/// [`name_block`] reads the name of the block at word `at` of `req` as
/// [`block_at`] states it.
pub(crate) fn name_block_holds(req: &IpcMessage, at: usize, max: usize)
{
    let expected = block_at(req, at, max);
    let got = name_block(req, at, max);
    assert_eq!(
        got.map(<[u8]>::len),
        expected.map(<[u8]>::len),
        "a name block's length was misread"
    );
    if let (Some(got), Some(expected)) = (got, expected)
    {
        assert!(
            core::ptr::eq(got, expected),
            "a name block's bytes were misplaced"
        );
    }
}

// ── devmgr_client: a MINT_CLASS_SEND request's class name ─────────────────

/// [`class_name_of`] reads the class name at word `at` of `req` as a
/// name block of at most [`MAX_CLASS_NAME_BYTES`] bytes ([`block_at`]):
/// devmgr reads it at word 2 of every `MINT_CLASS_SEND` request.
pub(crate) fn class_name_holds(req: &IpcMessage, at: usize)
{
    let expected = block_at(req, at, MAX_CLASS_NAME_BYTES);
    let got = class_name_of(req, at);
    assert_eq!(
        got.map(<[u8]>::len),
        expected.map(<[u8]>::len),
        "a class name's length was misread"
    );
    if let (Some(got), Some(expected)) = (got, expected)
    {
        assert!(
            core::ptr::eq(got, expected),
            "a class name's bytes were misplaced"
        );
    }
}

// ── log_control: SINK_LIST and SINK_SET ─────────────────────────────────────

/// The bytes of a name of `first_len` bytes and a settings string of
/// `second_len` bytes packed from byte `at` of `bytes`, the name padded to
/// a whole word, if both lie in `bytes`.
fn two_runs(bytes: &[u8], at: usize, first_len: usize, second_len: usize)
-> Option<(&[u8], &[u8])>
{
    let second_at = at.checked_add(first_len.div_ceil(WORD).checked_mul(WORD)?)?;
    Some((
        bytes.get(at..)?.get(..first_len)?,
        bytes.get(second_at..)?.get(..second_len)?,
    ))
}

/// [`decode_list_request`] refuses another version and else reads the index
/// in `data[1]`; the request [`list_request`] builds reads the same.
pub(crate) fn list_request_holds(msg: &IpcMessage)
{
    let expected = if word_of(msg, 0) == VERSION
    {
        Ok(word_of(msg, 1))
    }
    else
    {
        Err(QUERY_VERSION_MISMATCH)
    };
    assert_eq!(
        decode_list_request(msg),
        expected,
        "a sink list request was misread"
    );
    let index = word_of(msg, 1);
    assert_eq!(
        decode_list_request(&list_request(index)),
        Ok(index),
        "a sink list request does not round-trip"
    );
}

/// [`decode_list_reply`] returns a reply's status when it is not
/// [`QUERY_OK`] (bits 0..16 of the label), `None` for a count (bits 16..32)
/// of 0, and else reads the entry: the state in bits 0..8 of `data[0]`, the
/// name's length in 8..16 and the settings' in 16..32, at most
/// [`SINK_NAME_MAX`] and [`SETTINGS_TEXT_MAX`], the cursor and the drops in
/// `data[1]` and `data[2]`, the name from `data[3]` and the settings from
/// the word after it, both inside the delivered words, else
/// [`QUERY_INVALID`]; with the more bit, bit 32 of the label.
pub(crate) fn list_reply_holds(reply: &IpcMessage)
{
    let status = reply.label & 0xFFFF;
    let count = (reply.label >> 16) & 0xFFFF;
    let head = word_of(reply, 0);
    let (name_len, settings_len) = (
        usize::try_from((head >> 8) & 0xFF).unwrap_or(usize::MAX),
        usize::try_from((head >> 16) & 0xFFFF).unwrap_or(usize::MAX),
    );
    let got = decode_list_reply(reply);
    let expected_view = two_runs(reply.data_bytes(), 3 * WORD, name_len, settings_len)
        .filter(|_| name_len <= SINK_NAME_MAX && settings_len <= SETTINGS_TEXT_MAX)
        .map(|(name, settings)| SinkView {
            state: (head & 0xFF) as u8,
            cursor: word_of(reply, 1),
            drops: word_of(reply, 2),
            name,
            settings,
        });
    let more = reply.label & (1 << 32) != 0;
    match (status, count, expected_view)
    {
        (QUERY_OK, 0, _) => assert!(got == Ok(None), "an empty sink list reply was misread"),
        (QUERY_OK, _, None) => assert!(
            got == Err(QUERY_INVALID),
            "a sink list reply past its words was taken"
        ),
        (QUERY_OK, _, Some(view)) =>
        {
            assert!(
                matches!(got, Ok(Some((g, m))) if m == more
                    && (g.state, g.cursor, g.drops) == (view.state, view.cursor, view.drops)
                    && same(g.name, view.name)
                    && same(g.settings, view.settings)),
                "a sink list reply was misread"
            );
        }
        (status, _, _) => assert!(got == Err(status), "a sink list reply's status was misread"),
    }
}

/// [`SetRequest::decode`] refuses another version, then lengths (`data[1]`:
/// the name's in bits 0..16, the settings' in 16..32, nothing above) past
/// [`SINK_NAME_MAX`] or [`SETTINGS_TEXT_MAX`] or past the delivered words,
/// and else reads the name from `data[2]` and the settings from the word
/// after it.
pub(crate) fn set_request_holds(msg: &IpcMessage)
{
    let lengths = word_of(msg, 1);
    let (name_len, settings_len) = (
        usize::try_from(lengths & 0xFFFF).unwrap_or(usize::MAX),
        usize::try_from((lengths >> 16) & 0xFFFF).unwrap_or(usize::MAX),
    );
    let runs = two_runs(msg.data_bytes(), 2 * WORD, name_len, settings_len).filter(|_| {
        lengths >> 32 == 0 && name_len <= SINK_NAME_MAX && settings_len <= SETTINGS_TEXT_MAX
    });
    let got = SetRequest::decode(msg);
    match (word_of(msg, 0) == VERSION, runs)
    {
        (false, _) => assert!(
            got == Err(QUERY_VERSION_MISMATCH),
            "a sink set request of another version was taken"
        ),
        (true, None) => assert!(
            got == Err(QUERY_INVALID),
            "a bad sink set request was taken"
        ),
        (true, Some((name, settings))) => assert!(
            got.is_ok_and(|r| same(r.name, name) && same(r.settings, settings)),
            "a sink set request was misread"
        ),
    }
}

/// Whether `words` hold `first`, zero-padded to a whole word, then
/// `second`, zero-padded likewise, and nothing after: the words a request or
/// a reply packs two byte runs into, compared a word at a time.
fn packs_two(words: &[u64], first: &[u8], second: &[u8]) -> bool
{
    let first_words = first.len().div_ceil(WORD);
    let second_words = second.len().div_ceil(WORD);
    let (Some(head), Some(tail)) = (
        words.get(..first_words),
        words.get(first_words..).filter(|t| t.len() == second_words),
    )
    else
    {
        return false;
    };
    head.iter()
        .zip(first.chunks(WORD))
        .chain(tail.iter().zip(second.chunks(WORD)))
        .all(|(&word, chunk)| word == u64::from_le_bytes(padded(chunk)))
}

/// A sink set request [`SetRequest::decode`] reads, which
/// [`set_request_holds`] holds to its contract, is built by
/// [`SetRequest::message`] into the words that contract reads it from: the
/// version, the lengths, and the name and the settings packed from `data[2]`;
/// so, by that contract, the built request reads the same.
pub(crate) fn set_request_round_trip_holds(msg: &IpcMessage)
{
    let Ok(request) = SetRequest::decode(msg)
    else
    {
        return;
    };
    let built = request.message();
    assert!(
        built.as_ref().is_some_and(|b| {
            let (name, settings) = (request.name, request.settings);
            word_of(b, 0) == VERSION
                && word_of(b, 1) == name.len() as u64 | ((settings.len() as u64) << 16)
                && packs_two(b.words().get(2..).unwrap_or_default(), name, settings)
        }),
        "a sink set request does not round-trip"
    );
}

/// A sink [`decode_list_reply`] reads, which [`list_reply_holds`] holds to
/// its contract, is built by [`SinkView::reply`] into the reply that
/// contract reads it from: [`QUERY_OK`], a count of 1 and the more bit in
/// the label, the state and the lengths, the cursor, the drops, and the name
/// and the settings packed from `data[3]`; so, by that contract, the built
/// reply reads the same.
pub(crate) fn list_reply_round_trip_holds(reply: &IpcMessage)
{
    let Ok(Some((view, more))) = decode_list_reply(reply)
    else
    {
        return;
    };
    let built = view.reply(more);
    assert!(
        built.as_ref().is_some_and(|b| {
            b.label == QUERY_OK | (1 << 16) | (u64::from(more) << 32)
                && word_of(b, 0)
                    == u64::from(view.state)
                        | ((view.name.len() as u64) << 8)
                        | ((view.settings.len() as u64) << 16)
                && (word_of(b, 1), word_of(b, 2)) == (view.cursor, view.drops)
                && packs_two(
                    b.words().get(3..).unwrap_or_default(),
                    view.name,
                    view.settings,
                )
        }),
        "a sink list reply does not round-trip"
    );
}

// ── log_flush: LOG_FLUSH ────────────────────────────────────────────────────

/// [`decode_request`] refuses another version, reads a new flush for a
/// `data[1]` whose bit 0 is clear and the token in `data[2]` for one whose
/// bit 0 is set, an orderly end for one whose bit 1 is set and a resume for
/// one whose bit 2 is set, and refuses a `data[1]` with any other bit set,
/// or with both bits 1 and 2; the request [`request`] builds reads the same.
pub(crate) fn flush_request_holds(msg: &IpcMessage)
{
    let flags = word_of(msg, 1);
    let kind = match flags & 6
    {
        0 => Some(Flush::Barrier),
        2 => Some(Flush::OrderlyEnd),
        4 => Some(Flush::Resume),
        _ => None,
    };
    let token = (flags & 1 == 1).then(|| word_of(msg, 2));
    let expected = match (word_of(msg, 0) == VERSION, kind)
    {
        (false, _) => Err(FLUSH_VERSION_MISMATCH),
        (true, Some(kind)) if flags <= 7 => Ok(FlushRequest { token, kind }),
        (true, _) => Err(FLUSH_INVALID),
    };
    assert_eq!(
        flush::decode_request(msg),
        expected,
        "a flush request was misread"
    );
    if let Ok(read) = expected
    {
        assert_eq!(
            flush::decode_request(&flush::request(read.token, read.kind)),
            Ok(read),
            "a flush request does not round-trip"
        );
    }
}

/// [`FlushAnswer::decode`] reads a label of [`FLUSHED`] as flushed for the
/// token in `data[0]`, one of [`FLUSH_PENDING`] as pending for that token
/// with the hint in `data[1]`, at most `u32::MAX`, and any other label as
/// its refusal; the reply [`FlushAnswer::reply`] builds reads the same.
/// [`next`] ends the wait on any answer but a pending one, and on a pending
/// one once no time is left, and else asks again with its token after the
/// hint clamped to 1 ms and the time left.
pub(crate) fn flush_answer_holds(reply: &IpcMessage, elapsed_ms: u64, bound_ms: u32)
{
    let token = word_of(reply, 0);
    let retry_ms = u32::try_from(word_of(reply, 1)).unwrap_or(u32::MAX);
    let expected = match reply.label
    {
        FLUSHED => Ok(FlushAnswer::Flushed { token }),
        FLUSH_PENDING => Ok(FlushAnswer::Pending { token, retry_ms }),
        status => Err(status),
    };
    assert_eq!(
        FlushAnswer::decode(reply),
        expected,
        "a flush reply was misread"
    );
    if let Ok(answer) = expected
    {
        assert_eq!(
            FlushAnswer::decode(&answer.reply()),
            Ok(answer),
            "a flush reply does not round-trip"
        );
    }
    let left = u64::from(bound_ms).saturating_sub(elapsed_ms);
    let then = match expected
    {
        Ok(FlushAnswer::Pending { .. }) if left > 0 => Next::Again {
            token,
            wait_ms: u64::from(retry_ms).max(1).min(left),
        },
        _ => Next::Done,
    };
    assert_eq!(
        flush::next(Some(reply), elapsed_ms, bound_ms),
        then,
        "a flush wait misjudged its next step"
    );
    assert_eq!(
        flush::next(None, elapsed_ms, bound_ms),
        Next::Done,
        "a flush wait went on after no answer"
    );
}

// ── memmgr_grant: REQUEST_MEMORY_CAPS's reply ───────────────────────────────

/// [`memmgr_grant_layout`] takes a [`SUCCESS`](memmgr_errors::SUCCESS)
/// reply of at least one capability whose `data[0]` declares their count and
/// whose words cover that many page counts from `data[1]` and as many region
/// ids after them, and returns those two runs of the reply's words; any other
/// reply, `None`.
pub(crate) fn grant_layout_holds(reply: &IpcMessage)
{
    let words = reply.words();
    let count = reply.caps().len();
    let expected = if reply.label == memmgr_errors::SUCCESS
        && count != 0
        && words.first() == Some(&(count as u64))
    {
        words
            .get(1..)
            .and_then(|rest| Some((rest.get(..count)?, rest.get(count..)?.get(..count)?)))
    }
    else
    {
        None
    };
    let got = memmgr_grant_layout(reply);
    assert_eq!(
        got.is_some(),
        expected.is_some(),
        "a grant reply was misjudged"
    );
    if let (Some((counts, ids)), Some((want_counts, want_ids))) = (got, expected)
    {
        assert!(
            core::ptr::eq(counts, want_counts) && core::ptr::eq(ids, want_ids),
            "a grant reply's runs were misplaced"
        );
    }
}

// ── keysym: an INPUT_READ_EVENTS event word ─────────────────────────────────

/// [`unpack_event`] reads an event word's keysym in bits 0..32, its modifier
/// mask in bits 32..63 and its press bit in bit 63; the word [`pack_event`]
/// packs of them reads the same.
pub(crate) fn event_holds(word: u64)
{
    let expected = (
        (word & 0xFFFF_FFFF) as u32,
        ((word >> 32) & 0x7FFF_FFFF) as u32,
        word >> 63 == 1,
    );
    assert_eq!(unpack_event(word), expected, "an input event was misread");
    let (keysym, modifiers, pressed) = expected;
    assert_eq!(
        pack_event(keysym, modifiers, pressed),
        word,
        "an input event does not round-trip"
    );
}

// ── memmgr_labels: the badge discipline's label classes ─────────────────────

/// [`is_node_label`] takes exactly [`NODE_SET_MAX`] to [`NODE_RELEASE`],
/// [`NODE_SET_RECLAIM`] and [`NODE_CHARGE_HANDLE`], each needing one right of
/// a full handle's ([`node_label_right`]) other than [`NODE_REGISTER`]; a
/// charge-only handle ([`NODE_CHARGE_ONLY`]) carries the rights of exactly
/// [`NODE_QUERY_USAGE`] and [`NODE_CHARGE_HANDLE`]; [`is_object_label`]
/// takes exactly [`OBJECT_RELEASE`], no node label
/// (`services/memmgr/docs/ipc-interface.md` § Badge Discipline).
pub(crate) fn memmgr_label_holds(opcode: u64)
{
    let node = (NODE_SET_MAX..=NODE_RELEASE).contains(&opcode)
        || opcode == NODE_SET_RECLAIM
        || opcode == NODE_CHARGE_HANDLE;
    let charge_only = opcode == NODE_QUERY_USAGE || opcode == NODE_CHARGE_HANDLE;
    let object = opcode == OBJECT_RELEASE;
    assert_eq!(is_node_label(opcode), node, "a node label was misjudged");
    let right = node_label_right(opcode);
    assert!(
        right.is_none_or(|r| r.raw().is_power_of_two()
            && NODE_HANDLE_RIGHTS.contains(r)
            && r != NODE_REGISTER),
        "a node label's right is not one right of a full handle"
    );
    assert_eq!(
        right.is_some_and(|r| NODE_CHARGE_ONLY.contains(r)),
        charge_only,
        "a charge-only label was misjudged"
    );
    assert_eq!(
        is_object_label(opcode),
        object,
        "an object label was misjudged"
    );
    assert!(!(object && node), "an object label is a node label");
}

/// [`served_on`] serves a label only on a badge of the label's own kind:
/// a node handle for a node label, a client badge for every label but the
/// node and object labels, an object handle for the object label; and a badge
/// carrying more rights of its kind is served every label the badge is
/// (docs/ipc-design.md § Request Contract;
/// `services/memmgr/docs/ipc-interface.md` § Badge Discipline).
pub(crate) fn memmgr_gate_holds(opcode: u64, raw: u64, more: u16)
{
    let badge = Badge::from_raw(raw);
    if served_on(opcode, raw)
    {
        let kind = if is_node_label(opcode)
        {
            memmgr_labels::NODE_HANDLE
        }
        else if is_object_label(opcode)
        {
            memmgr_labels::OBJECT_HANDLE
        }
        else
        {
            Kind::CLIENT
        };
        assert!(badge.kind() == kind, "a label was served on another kind");
        assert!(
            opcode != QUERY_POOL_STATUS || badge.rights().contains(POOL_STATUS),
            "the full pool status was served without its right"
        );
        let Some(more) = Rights::from_raw(more)
        else
        {
            return;
        };
        let wider =
            Badge::with_identity_bits(badge.kind(), badge.rights().union(more), badge.identity());
        assert!(
            served_on(opcode, wider.raw()),
            "a badge with more rights was refused a label"
        );
    }
}

/// [`register_rights`] mints [`PHYS_CLASS`] for [`REGISTER_PHYS_CLASS`] and
/// [`POOL_STATUS`] for [`REGISTER_POOL_STATUS`] and no other right, and
/// refuses a flags word setting a bit outside [`REGISTER_FLAGS`]; and every
/// badge it gives rights for is served the coarse status, the full one only
/// with [`REGISTER_POOL_STATUS`] (`services/memmgr/docs/ipc-interface.md`
/// § Label 3).
pub(crate) fn memmgr_register_holds(flags: u64)
{
    let rights = register_rights(flags);
    assert_eq!(
        rights.is_some(),
        flags & !REGISTER_FLAGS == 0,
        "an unknown register flag was judged wrongly"
    );
    let Some(rights) = rights
    else
    {
        return;
    };
    let mut want = Rights::NONE;
    if flags & REGISTER_PHYS_CLASS != 0
    {
        want = want.union(PHYS_CLASS);
    }
    if flags & REGISTER_POOL_STATUS != 0
    {
        want = want.union(POOL_STATUS);
    }
    assert!(
        rights == want,
        "a register flag minted a right it does not name"
    );
    let badge = Badge::with_identity_bits(Kind::CLIENT, rights, 0x40).raw();
    assert!(
        served_on(QUERY_PRESSURE, badge),
        "a registered process was refused the coarse status"
    );
    assert_eq!(
        served_on(QUERY_POOL_STATUS, badge),
        flags & REGISTER_POOL_STATUS != 0,
        "the full pool status was served against its flag"
    );
}

/// [`pressure_reply`] writes a level and two flags, every word bounded by
/// [`PRESSURE_CRITICAL`], so no reply carries a size, a count or a total,
/// whatever status it is given; [`decode_pressure`] reads back what it
/// wrote, and accepts only words of that form
/// (`services/memmgr/docs/ipc-interface.md` § Label 40).
pub(crate) fn memmgr_pressure_holds(words: &[u64])
{
    let word = |i: usize| words.get(i).copied().unwrap_or(0);
    let status = Pressure {
        level: word(0),
        draw_open: word(1) & 1 != 0,
        draw_short: word(2) & 1 != 0,
    };
    let reply = pressure_reply(status);
    assert!(
        reply.iter().all(|&w| w <= PRESSURE_CRITICAL),
        "a coarse reply word carries a quantity"
    );
    assert!(
        decode_pressure(&reply)
            == Some(Pressure {
                level: status.level.min(PRESSURE_CRITICAL),
                ..status
            }),
        "a coarse reply did not read back"
    );
    if let Some(read) = decode_pressure(words)
    {
        assert!(
            words.get(..PRESSURE_WORDS) == Some(&pressure_reply(read)[..]),
            "a coarse reply was read from words of another form"
        );
    }
}

/// Whether a badge with more rights of its kind is still served `opcode` by
/// `gate`, the additive half of each kind-and-rights gate's contract.
fn wider_still_served(gate: fn(u64, u64) -> bool, opcode: u64, badge: Badge, more: u16)
{
    let Some(more) = Rights::from_raw(more)
    else
    {
        return;
    };
    let wider =
        Badge::with_identity_bits(badge.kind(), badge.rights().union(more), badge.identity());
    assert!(
        gate(opcode, wider.raw()),
        "a badge with more rights was refused a label"
    );
}

/// [`svcmgr_labels::served_on`] serves the stop labels on the stop kind
/// alone, and the client labels on a client badge carrying the label's right:
/// handover on [`svcmgr_labels::HANDOVER_AUTHORITY`], publish on
/// [`svcmgr_labels::PUBLISH_AUTHORITY`], query on any; no other label is
/// served; and a badge carrying more rights of its kind is served every label
/// the badge is (`services/svcmgr/docs/ipc-interface.md` § Badge discipline).
pub(crate) fn svcmgr_gate_holds(opcode: u64, raw: u64, more: u16)
{
    let badge = Badge::from_raw(raw);
    if !svcmgr_labels::served_on(opcode, raw)
    {
        return;
    }
    let defined = match opcode
    {
        svcmgr_labels::HANDOVER_COMPLETE => Some((Kind::CLIENT, svcmgr_labels::HANDOVER_AUTHORITY)),
        svcmgr_labels::PUBLISH_ENDPOINT => Some((Kind::CLIENT, svcmgr_labels::PUBLISH_AUTHORITY)),
        svcmgr_labels::QUERY_ENDPOINT => Some((Kind::CLIENT, Rights::NONE)),
        svcmgr_labels::LIST_STOP_SOURCES
        | stop_labels::STOP_CANDIDATE
        | stop_labels::LIST_CANDIDATES => Some((stop_labels::STOP_AUTHORITY, Rights::NONE)),
        _ => None,
    };
    assert!(
        defined.is_some(),
        "svcmgr served a label it does not define"
    );
    let Some((kind, right)) = defined
    else
    {
        return;
    };
    assert!(badge.kind() == kind, "a label was served on another kind");
    assert!(
        badge.rights().contains(right),
        "a label was served without its right"
    );
    wider_still_served(svcmgr_labels::served_on, opcode, badge, more);
}

/// [`log_labels::served_on`] serves the stream labels on any client badge
/// and on a crash report's badge, `CRASH_ORIGIN` on a crash report's badge
/// alone, the query labels on a client badge carrying the query or the follow
/// right, the sink labels on one carrying the control right and the flush
/// label on one carrying the flush right; no label on another kind, the
/// session minter among them; and a badge carrying more rights of its kind is
/// served every label the badge is (`services/logd/docs/ipc-interface.md`
/// § Endpoint).
pub(crate) fn log_gate_holds(label_id: u64, raw: u64, more: u16)
{
    let badge = Badge::from_raw(raw);
    assert!(
        !(badge.kind() == log_labels::SESSION_MINTER && log_labels::served_on(label_id, raw)),
        "a label was served on the session minter"
    );
    if !log_labels::served_on(label_id, raw)
    {
        return;
    }
    let crash = badge.kind() == log_labels::CRASH_REPORT;
    assert!(
        badge.kind() == Kind::CLIENT || crash,
        "a label was served on another kind"
    );
    assert!(
        !crash
            || matches!(
                label_id,
                stream_labels::STREAM_BYTES
                    | stream_labels::STREAM_RECORD
                    | stream_labels::STREAM_REGISTER_NAME
                    | log_labels::CRASH_ORIGIN
            ),
        "a crash report's badge was served a label but its stream's and CRASH_ORIGIN"
    );
    let rights = badge.rights();
    let defined = match label_id
    {
        stream_labels::STREAM_BYTES
        | stream_labels::STREAM_RECORD
        | stream_labels::STREAM_REGISTER_NAME => true,
        log_labels::CRASH_ORIGIN =>
        {
            assert!(crash, "CRASH_ORIGIN was served on a client badge");
            true
        }
        log_labels::QUERY_SLOTS
        | log_labels::QUERY_HISTORY
        | log_labels::QUERY_ORIGIN
        | log_labels::QUERY_SLOT_IDENTITY
        | log_labels::LOG_SUBSCRIBE =>
        {
            assert!(
                rights.contains(log_labels::LOG_QUERY_AUTHORITY)
                    || rights.contains(log_labels::LOG_FOLLOW_AUTHORITY),
                "a query was served without the query or follow right"
            );
            true
        }
        log_labels::SINK_LIST | log_labels::SINK_SET =>
        {
            assert!(
                rights.contains(log_labels::LOG_CONTROL_AUTHORITY),
                "a sink label was served without the control right"
            );
            true
        }
        log_labels::LOG_FLUSH =>
        {
            assert!(
                rights.contains(log_labels::LOG_FLUSH_AUTHORITY),
                "a flush was served without the flush right"
            );
            true
        }
        _ => false,
    };
    assert!(defined, "logd served a label it does not define");
    wider_still_served(log_labels::served_on, label_id, badge, more);
}

/// [`vfsd_labels::served_on`] serves each service label on a client badge
/// carrying the label's right (mount for `MOUNT` and `UNMOUNT`, seed for
/// `GET_SYSTEM_ROOT_CAP`, swap for `GET_SWAP_PARTITION`); no label on another
/// kind, the session minter among them; and a badge carrying more rights of
/// its kind is served every label the badge is
/// (`services/vfsd/docs/vfs-ipc-interface.md` § Service endpoint badges).
pub(crate) fn vfsd_gate_holds(opcode: u64, raw: u64, more: u16)
{
    let badge = Badge::from_raw(raw);
    if !vfsd_labels::served_on(opcode, raw)
    {
        return;
    }
    let defined = match opcode
    {
        vfsd_labels::MOUNT | vfsd_labels::UNMOUNT => Some(vfsd_labels::MOUNT_AUTHORITY),
        vfsd_labels::GET_SYSTEM_ROOT_CAP => Some(vfsd_labels::SEED_AUTHORITY),
        vfsd_labels::GET_SWAP_PARTITION => Some(vfsd_labels::SWAP_AUTHORITY),
        _ => None,
    };
    assert!(defined.is_some(), "vfsd served a label it does not define");
    let Some(right) = defined
    else
    {
        return;
    };
    assert!(
        badge.kind() == Kind::CLIENT,
        "a label was served on another kind"
    );
    assert!(
        badge.rights().contains(right),
        "a label was served without its right"
    );
    wider_still_served(vfsd_labels::served_on, opcode, badge, more);
}

/// Every endpoint's gate over `opcode` on badge `raw`, each widened by
/// rights a byte of `shape` names.
fn gates_hold(opcode: u64, raw: u64, shape: u64)
{
    let more = |i: usize| u16::from(byte(shape, i)) << 4;
    memmgr_gate_holds(opcode, raw, more(4));
    svcmgr_gate_holds(opcode, raw, more(5));
    log_gate_holds(opcode, raw, more(6));
    vfsd_gate_holds(opcode, raw, more(7));
    client_gates_hold(opcode, raw, more(1));
    devmgr_gate_holds(opcode, raw, more(2));
}

/// `gate` serves each label of `labels` on a client badge carrying the
/// label's right; no other label, and no label on another kind; and a badge
/// carrying more rights of its kind is served every label the badge is.
fn client_gate_holds(
    gate: fn(u64, u64) -> bool,
    labels: &[(&[u64], Rights)],
    opcode: u64,
    raw: u64,
    more: u16,
)
{
    if !gate(opcode, raw)
    {
        return;
    }
    let badge = Badge::from_raw(raw);
    let right = labels
        .iter()
        .find(|(defined, _)| defined.contains(&opcode))
        .map(|&(_, right)| right);
    assert!(right.is_some(), "a gate served a label it does not define");
    let Some(right) = right
    else
    {
        return;
    };
    assert!(
        badge.kind() == Kind::CLIENT,
        "a label was served on another kind"
    );
    assert!(
        badge.rights().contains(right),
        "a label was served without its right"
    );
    wider_still_served(gate, opcode, badge, more);
}

/// Every gate of an endpoint whose labels need a right of the client kind
/// alone holds as [`client_gate_holds`] says: pwrmgr's, acpid's, crashd's,
/// the framebuffer's, input's, the RTC's, serial's, and swapd's redirected
/// fault (docs/capability-model.md § Kind and
/// rights pattern).
pub(crate) fn client_gates_hold(opcode: u64, raw: u64, more: u16)
{
    use acpid_labels as a;
    use serial_labels as s;
    client_gate_holds(
        pwrmgr_labels::served_on,
        &[(
            &[pwrmgr_labels::SHUTDOWN, pwrmgr_labels::REBOOT],
            pwrmgr_labels::SHUTDOWN_AUTHORITY,
        )],
        opcode,
        raw,
        more,
    );
    client_gate_holds(
        a::served_on,
        &[(
            &[a::SLEEP, a::RESET, a::WAIT_EVENT, a::QUERY_SLEEP],
            a::POWER_AUTHORITY,
        )],
        opcode,
        raw,
        more,
    );
    client_gate_holds(
        crashd_labels::served_on,
        &[(
            &[crashd_labels::LIVE_CORE],
            crashd_labels::LIVE_CORE_AUTHORITY,
        )],
        opcode,
        raw,
        more,
    );
    client_gate_holds(
        fb_labels::served_on,
        &[(
            &[fb_labels::FB_WRITE_BYTES, fb_labels::FB_SET_ATTRS],
            fb_labels::WRITE_AUTHORITY,
        )],
        opcode,
        raw,
        more,
    );
    client_gate_holds(
        input_labels::served_on,
        &[(
            &[input_labels::INPUT_READ_EVENTS],
            input_labels::READ_AUTHORITY,
        )],
        opcode,
        raw,
        more,
    );
    client_gate_holds(
        rtc_labels::served_on,
        &[(
            &[rtc_labels::RTC_GET_EPOCH_TIME],
            rtc_labels::READ_AUTHORITY,
        )],
        opcode,
        raw,
        more,
    );
    client_gate_holds(
        s::served_on,
        &[
            (&[s::SERIAL_WRITE_BYTES], s::WRITE_AUTHORITY),
            (
                &[s::SERIAL_READ_BYTES, s::SERIAL_REGISTER_RX_NOTIFY],
                s::READ_AUTHORITY,
            ),
        ],
        opcode,
        raw,
        more,
    );
    // swapd names no label: its gate reads the badge alone, and admits the
    // redirect right over identity 0 alone.
    client_gate_holds(
        |_, badge| swapd_labels::redirect_admitted(badge),
        &[(&[opcode], swapd_labels::REDIRECT_AUTHORITY)],
        opcode,
        raw,
        more,
    );
}

/// [`request_gate_holds`] of every request-gate table on `msg`, badged
/// `badge`, with `more` further rights.
fn request_tables_hold(msg: &IpcMessage, badge: u64, more: u16)
{
    request_gate_holds(&sessiond_labels::SERVICE_TABLE, msg, badge, more);
    request_gate_holds(&sessiond_labels::STOP_TABLE, msg, badge, more);
    request_gate_holds(&sessiond_labels::RESOLVE_TABLE, msg, badge, more);
    request_gate_holds(&sessiond_labels::BOOTSTRAP_TABLE, msg, badge, more);
    request_gate_holds(&vfsd_labels::MINTER_TABLE, msg, badge, more);
    request_gate_holds(&crate::log_labels::MINTER_TABLE, msg, badge, more);
    request_gate_holds(&crate::log_labels::SESSION_TABLE, msg, badge, more);
    request_gate_holds(&crate::procmgr_labels::APP_TABLE, msg, badge, more);
    request_gate_holds(&crate::procmgr_labels::HANDLE_TABLE, msg, badge, more);
    request_gate_holds(&fs_labels::ENDPOINT_TABLE, msg, badge, more);
    request_gate_holds(&crate::viewd_labels::TABLE, msg, badge, more);
}

/// The request gate's checks on `msg`, badged `badge`: each table of
/// sessiond's, its service endpoint's, its stop endpoint's, its resolve
/// endpoint's and its round endpoints', vfsd's session-minter table, logd's
/// session-minter table and its session-endpoint table, procmgr's app table
/// and its handle table, an fs driver's per-session endpoint table, and the
/// view service's table, decides it as [`request_gate_holds`] says, a badge
/// holding `shape`'s bytes 6 and 7 as rights too admitted as one without
/// them, and `shape`'s bytes 2 to 5 read as two rights sets intersect as
/// [`rights_intersect_holds`] says.
fn request_gates_hold(msg: &IpcMessage, badge: u64, shape: u64)
{
    let more = u16::from_le_bytes([byte(shape, 6), byte(shape, 7)]);
    request_tables_hold(msg, badge, more);
    minter_requests_hold(msg, badge);
    fs_endpoint_requests_hold(msg);
    // Four session-minter requests carry no data word, so no input whose
    // `data[0]` is a minter's badge reaches their decode: each request is
    // also checked on both minters' badges.
    for minter in [
        vfsd_labels::SESSION_MINTER_BADGE,
        vfsd_labels::SESSION_MINTER_TEST_BADGE,
    ]
    {
        minter_requests_hold(msg, minter);
    }
    log_minter_requests_hold(msg, badge);
    for minter in [
        crate::log_labels::SESSION_MINTER_BADGE,
        crate::log_labels::SESSION_MINTER_TEST_BADGE,
    ]
    {
        log_minter_requests_hold(msg, minter);
    }
    // A reader's request holds its version, not a badge, in `data[0]`: each
    // is also checked on the reader's badge.
    let reader = crate::log_labels::READER_BADGE;
    request_gate_holds(&crate::log_labels::SESSION_TABLE, msg, reader, more);
    log_session_endpoint_holds(msg, reader);
    // A request-endpoint request carries no badge in its words either: each
    // is also checked on both request-endpoint badges.
    viewd_requests_hold(msg, badge);
    for holder in [
        crate::viewd_labels::SESSIOND_BADGE,
        crate::viewd_labels::RESOLVER_BADGE,
        crate::viewd_labels::LEADER_RESOLVER_BADGE,
        crate::viewd_labels::VOLUME_PLACER_BADGE,
        viewd_job_badge(),
    ]
    {
        viewd_requests_hold(msg, holder);
    }
    viewd_replies_hold(msg);
    viewd_referral_replies_hold(msg);
    viewd_resolve_answer_in_place_holds(msg);
    // The view service's requests built of the message's bytes: a name, and
    // up to two set paths split where the shape says.
    let bytes = msg.data_bytes();
    let cut = usize::from(byte(shape, 1))
        .min(crate::viewd_labels::SET_PATH_MAX.saturating_add(1))
        .min(bytes.len());
    let (first, second) = bytes.split_at(cut);
    viewd_resolve_round_trip_holds(first);
    viewd_resolve_round_trip_holds(bytes);
    viewd_resolve_app_round_trip_holds(first, second);
    let paths = [first, second];
    let flags = msg.word(0) & crate::viewd_labels::VIEW_FLAGS;
    viewd_init_round_trip_holds(
        flags,
        paths
            .get(..usize::from(byte(shape, 0)) % 3)
            .unwrap_or_default(),
        [
            msg.caps().first().copied().unwrap_or(0),
            msg.caps().get(1).copied().unwrap_or(0),
        ],
        msg.caps().get(2).copied(),
        (flags & crate::viewd_labels::VIEW_MACHINE_SET != 0).then(|| {
            crate::viewd_labels::MachineSet {
                handle: msg.caps().get(3).copied().unwrap_or(0),
                mark: msg.word(1),
            }
        }),
        (flags & (crate::viewd_labels::VIEW_GRANTS | crate::viewd_labels::VIEW_MACHINE_GRANTS)
            != 0)
            .then(|| crate::viewd_labels::Grants {
                profile: second,
                image: (flags & crate::viewd_labels::VIEW_GRANTS != 0).then(|| {
                    bytes
                        .first_chunk()
                        .unwrap_or(&[0; 8 * crate::viewd_labels::GRANTS_DIGEST_WORDS])
                }),
                ceiling: (flags & crate::viewd_labels::VIEW_MACHINE_GRANTS != 0).then(|| {
                    bytes
                        .last_chunk()
                        .unwrap_or(&[0; 8 * crate::viewd_labels::GRANTS_DIGEST_WORDS])
                }),
            }),
    );
    viewd_paths_round_trip_holds(
        paths
            .get(..usize::from(byte(shape, 1)) % 3)
            .unwrap_or_default(),
        (byte(shape, 2) & 1 == 1).then_some(first),
        byte(shape, 2) & 4 == 4,
    );
    viewd_inherit_round_trip_holds((byte(shape, 2) & 2 == 2).then_some(first));
    viewd_adopt_round_trip_holds(first);
    viewd_add_volume_round_trip_holds(first, msg.caps().first().copied().unwrap_or(0));
    viewd_referrals_round_trip_holds(msg.word(0), msg.caps().first().copied().unwrap_or(0));
    viewd_referral_answer_round_trip_holds(msg.word(0), (msg.word(1), msg.word(2)), first, second);
    rights_intersect_holds(
        u16::from_le_bytes([byte(shape, 2), byte(shape, 3)]),
        u16::from_le_bytes([byte(shape, 4), byte(shape, 5)]),
    );
}

/// The view service's requests (`services/viewd/docs/ipc-interface.md`), on
/// `msg` badged `badge`: a request [`viewd_labels::TABLE`] admits is read
/// by its operation's decoder or refused `INVALID_ARGUMENT`, and what it
/// reads is the request's own words: each name the name block
/// [`view_block_at`] finds at its place, borrowed in place, and no word past
/// the last block. A namespace request is left to `namespace_protocol`. That
/// a request built is read back is [`viewd_init_round_trip_holds`]'s and
/// [`viewd_resolve_round_trip_holds`]'s; the replies are
/// [`viewd_replies_hold`]'s and [`viewd_referral_replies_hold`]'s.
pub(crate) fn viewd_requests_hold(msg: &IpcMessage, badge: u64)
{
    viewd_requests_hold_on(&crate::viewd_labels::TABLE, msg, badge, VIEW_READS_ALL);
}

/// The requests [`viewd_requests_hold_on`] reads back: `INIT`,
/// `RESOLVE_COMMAND` and `RESOLVE_APP`.
pub(crate) const VIEW_READS_SESSION: u16 = 1;
/// [`VIEW_READS_SESSION`] for `JOB_BADGE`.
pub(crate) const VIEW_READS_JOB_BADGE: u16 = 2;
/// [`VIEW_READS_SESSION`] for `LAUNCH_VIEW`.
pub(crate) const VIEW_READS_LAUNCH: u16 = 4;
/// [`VIEW_READS_SESSION`] for `ADOPT_LEADER`.
pub(crate) const VIEW_READS_ADOPT: u16 = 8;
/// [`VIEW_READS_SESSION`] for `REFERRALS` and `TICKET`.
pub(crate) const VIEW_READS_REFERRALS: u16 = 16;
/// [`VIEW_READS_SESSION`] for `VOLUME_PLACER` and `ADD_VOLUME`.
pub(crate) const VIEW_READS_VOLUMES: u16 = 32;
/// [`VIEW_READS_SESSION`] for `INHERIT_VIEW`.
pub(crate) const VIEW_READS_INHERIT: u16 = 64;
/// [`VIEW_READS_SESSION`] for `RESOLVE_COMMAND` and `RESOLVE_APP` on a job
/// badge.
pub(crate) const VIEW_READS_JOB_RESOLVE: u16 = 128;
/// [`VIEW_READS_SESSION`] for `NAMED_CAPS` and `SPACES`.
pub(crate) const VIEW_READS_NAMED: u16 = 256;
/// Every request [`viewd_requests_hold_on`] can read back.
pub(crate) const VIEW_READS_ALL: u16 = VIEW_READS_SESSION
    | VIEW_READS_JOB_BADGE
    | VIEW_READS_LAUNCH
    | VIEW_READS_ADOPT
    | VIEW_READS_REFERRALS
    | VIEW_READS_VOLUMES
    | VIEW_READS_INHERIT
    | VIEW_READS_JOB_RESOLVE
    | VIEW_READS_NAMED;

/// [`viewd_requests_hold`] for the requests `table`, a table of rows of
/// [`viewd_labels::TABLE`], admits. Two rows of one kind never match one
/// label (`gate::Table::new`), so a table of some of its rows admits a
/// request exactly as [`viewd_labels::TABLE`] does when it holds the row
/// the request is admitted on, and refuses it otherwise: the proofs split
/// the rows across tables whose gate walks fewer of them. `reads` names the
/// requests whose reading is checked, of the `VIEW_READS_*` sets, and a
/// request `table` admits outside it fails the property as one not read in
/// place: a proof passes the
/// sets of its table's rows, a constant, so that the checks of the other
/// rows are not part of its problem.
pub(crate) fn viewd_requests_hold_on(
    table: &Table<crate::viewd_labels::ViewOp, BadgeLayout>,
    msg: &IpcMessage,
    badge: u64,
    reads: u16,
)
{
    use crate::viewd_labels::{
        COMMAND_NAME_MAX, INSTANCE_MAX, Paths, VOLUME_NAME_MAX, ViewOp, decode_add_volume,
        decode_adopt, decode_inherit, decode_init, decode_launch, decode_paths, decode_referrals,
        decode_resolve, decode_resolve_app, decode_ticket, named_window,
    };
    let sent = IpcMessage { badge, ..*msg };
    let placed_paths = |paths: &Paths<'_>, count: u64| view_paths_placed(&sent, paths, count);
    let Ok(admitted) = gate::gate_with(table, &sent, |_| {})
    else
    {
        return;
    };
    let session = reads & VIEW_READS_SESSION != 0;
    let job_badge = reads & VIEW_READS_JOB_BADGE != 0;
    let launch = reads & VIEW_READS_LAUNCH != 0;
    let adopt = reads & VIEW_READS_ADOPT != 0;
    let referrals = reads & VIEW_READS_REFERRALS != 0;
    let volumes = reads & VIEW_READS_VOLUMES != 0;
    let inherit = reads & VIEW_READS_INHERIT != 0;
    let job_resolve = reads & VIEW_READS_JOB_RESOLVE != 0;
    let named = reads & VIEW_READS_NAMED != 0;
    let resolve_placed = |name: &[u8]| {
        view_block_at(&sent, 0, COMMAND_NAME_MAX)
            .is_some_and(|(block, next)| same(block, name) && next == sent.word_count())
    };
    let read = match admitted.op()
    {
        ViewOp::Init if session =>
        {
            decode_init(&admitted).map(|request| view_init_placed(&sent, &request))
        }
        ViewOp::Resolve if session => decode_resolve(&admitted).map(resolve_placed),
        ViewOp::ResolveInJob if job_resolve => decode_resolve(&admitted).map(resolve_placed),
        ViewOp::ResolveApp if session => decode_resolve_app(&admitted)
            .map(|(identifier, by)| view_resolve_app_placed(&sent, identifier, by)),
        ViewOp::ResolveAppInJob if job_resolve => decode_resolve_app(&admitted)
            .map(|(identifier, by)| view_resolve_app_placed(&sent, identifier, by)),
        ViewOp::JobBadge if job_badge => decode_paths(&admitted).map(|paths| {
            let (placed, at) = placed_paths(&paths, sent.word(0));
            placed && at == sent.word_count()
        }),
        ViewOp::LaunchView if launch =>
        {
            decode_launch(&admitted).map(|request| view_launch_placed(&sent, &request))
        }
        ViewOp::AdoptLeader if adopt => decode_adopt(&admitted).map(|instance| {
            view_block_at(&sent, 0, INSTANCE_MAX)
                .is_some_and(|(block, next)| same(block, instance) && next == sent.word_count())
        }),
        ViewOp::Referrals if referrals =>
        {
            decode_referrals(&admitted).map(|request| view_referrals_placed(&sent, request))
        }
        ViewOp::Ticket if referrals => Ok(view_ticket_placed(&sent, &decode_ticket(&admitted))),
        // The placer's request is its label alone: the gate admits no word and
        // no cap.
        ViewOp::VolumePlacer if volumes => Ok(sent.word_count() == 0 && sent.caps().is_empty()),
        ViewOp::AddVolume if volumes => decode_add_volume(&admitted).map(|(name, root)| {
            view_block_at(&sent, 0, VOLUME_NAME_MAX).is_some_and(|(block, next)| {
                same(block, name) && next == sent.word_count() && sent.caps() == [root].as_slice()
            })
        }),
        ViewOp::InheritView if inherit =>
        {
            decode_inherit(&admitted).map(|cwd| view_inherit_placed(&sent, cwd))
        }
        // One read for both labels, as `decode_named_caps` and
        // `decode_spaces` each make it: a proof unrolls it once.
        ViewOp::NamedCaps | ViewOp::Spaces if named =>
        {
            named_window(&admitted).map(|window| view_named_placed(&sent, &window))
        }
        ViewOp::Lookup | ViewOp::Stat | ViewOp::Readdir | ViewOp::Forward => Ok(true),
        ViewOp::Init
        | ViewOp::Resolve
        | ViewOp::ResolveApp
        | ViewOp::JobBadge
        | ViewOp::LaunchView
        | ViewOp::AdoptLeader
        | ViewOp::Referrals
        | ViewOp::Ticket
        | ViewOp::VolumePlacer
        | ViewOp::AddVolume
        | ViewOp::InheritView
        | ViewOp::ResolveInJob
        | ViewOp::ResolveAppInJob
        | ViewOp::NamedCaps
        | ViewOp::Spaces => Ok(false),
    };
    match read
    {
        Ok(placed) => assert!(placed, "a view-service request was not read in place"),
        Err(code) => assert!(
            code == crate::viewd_errors::INVALID_ARGUMENT,
            "a view-service request was refused with another code"
        ),
    }
}

/// Whether `window`, the named caps of a `NAMED_CAPS` the gate admitted, is
/// `sent` read in place: one entry for each of its caps, in order, each the
/// cap at its place, its name the bytes after the length word at the place
/// the lengths before it end, of the length byte `data[0]` gives it, no two
/// names alike, and the names' bytes ending in the last word.
fn view_named_placed(sent: &IpcMessage, window: &crate::bootstrap::NamedWindow) -> bool
{
    let caps = sent.caps();
    let lengths = sent.word(0).to_le_bytes();
    if window.len() != caps.len()
    {
        return false;
    }
    let mut at = 0usize;
    for i in 0..crate::MSG_CAP_SLOTS_MAX
    {
        let Some((name, cap)) = window.entry(i)
        else
        {
            continue;
        };
        let placed = caps.get(i) == Some(&cap)
            && lengths.get(i).map(|&len| usize::from(len)) == Some(name.len())
            && name.iter().enumerate().all(|(k, &byte)| {
                let j = at.saturating_add(k);
                let word = sent.word(1usize.saturating_add(j / 8));
                word.to_le_bytes().get(j % 8) == Some(&byte)
            })
            && (0..i).all(|earlier| window.entry(earlier).is_none_or(|(other, _)| other != name));
        if !placed
        {
            return false;
        }
        at = at.saturating_add(name.len());
    }
    at.div_ceil(8).saturating_add(1) == sent.word_count()
}

/// Whether `request`, an `INIT` the gate admitted, is `sent` read in place:
/// its flags and set count in words 0 and 1, with the machine set its mark
/// in word 2 and its handle the last cap, the owner root, if any, the cap
/// before it, its set names the blocks after, and with the grants their
/// profile name the block after the sets' and each digest they carry, the
/// image grants' first, in the words after it.
fn view_init_placed(sent: &IpcMessage, request: &crate::viewd_labels::InitRequest<'_>) -> bool
{
    use crate::viewd_labels::{
        GRANTS_DIGEST_WORDS, PROFILE_NAME_MAX, SET_PATH_MAX, VIEW_FLAGS, VIEW_GRANTS,
        VIEW_MACHINE_GRANTS, VIEW_MACHINE_SET, VIEW_OWNER_IN_MEMORY,
    };
    // With the machine set, its mark is word 2 and its handle the
    // last cap; the owner root, if any, the cap before it.
    let machine_set = request.flags & VIEW_MACHINE_SET != 0;
    let caps = sent.caps();
    let (owner, handle) = match (machine_set, caps.len())
    {
        (true, 4) => (caps.get(2).copied(), caps.get(3).copied()),
        (true, _) => (None, caps.get(2).copied()),
        (false, _) => (caps.get(2).copied(), None),
    };
    let machine_read =
        request.machine.map(|m| (m.handle, m.mark)) == handle.map(|handle| (handle, sent.word(2)));
    let mut at = if machine_set { 3 } else { 2 };
    let mut count = 0u64;
    let mut placed = true;
    for set in request.sets()
    {
        let block = view_block_at(sent, at, SET_PATH_MAX);
        placed &= block.is_some_and(|(name, _)| same(name, set));
        at = block.map_or(at, |(_, next)| next);
        count = count.saturating_add(1);
    }
    // With the grants, the profile's name block after the sets' and each
    // digest's words after it, the image grants' first.
    let grants_read = match request.grants
    {
        Some(grants) =>
        {
            let block = view_block_at(sent, at, PROFILE_NAME_MAX);
            let named = block.is_some_and(|(name, _)| same(name, grants.profile));
            at = block.map_or(at, |(_, next)| next);
            let mut digests = true;
            for digest in [grants.image, grants.ceiling].into_iter().flatten()
            {
                let end = at.saturating_add(GRANTS_DIGEST_WORDS);
                let read = sent
                    .data_bytes()
                    .get(at.saturating_mul(WORD)..end.saturating_mul(WORD));
                at = end;
                digests &= read.is_some_and(|read| same(read, digest));
            }
            named && digests && (grants.image.is_some() || grants.ceiling.is_some())
        }
        None => true,
    };
    placed
        && grants_read
        && (request.flags & VIEW_GRANTS != 0) == request.grants.is_some_and(|g| g.image.is_some())
        && (request.flags & VIEW_MACHINE_GRANTS != 0)
            == request.grants.is_some_and(|g| g.ceiling.is_some())
        && (request.flags & VIEW_MACHINE_GRANTS == 0 || machine_set)
        && request.flags == sent.word(0)
        && request.flags & !VIEW_FLAGS == 0
        && count == sent.word(1)
        && at == sent.word_count()
        && sent.caps().first() == request.charges.first()
        && sent.caps().get(1) == request.charges.get(1)
        && request.owner_root == owner
        && machine_read
        && (machine_set || caps.len() <= 3)
        && !(request.flags & VIEW_OWNER_IN_MEMORY != 0 && request.owner_root.is_some())
}

/// Whether `request`, a `REFERRALS` the gate admitted, is `sent` read in
/// place: its verb in word 0, its argument in word 1, and `WATCH`'s signal
/// the one cap.
fn view_referrals_placed(sent: &IpcMessage, request: crate::viewd_labels::ReferralsRequest)
-> bool
{
    use crate::viewd_labels::{REFERRAL_NEXT, REFERRAL_REFUSE, REFERRAL_WATCH, ReferralsRequest};
    let (verb, argument, signal) = match request
    {
        ReferralsRequest::Next { after } => (REFERRAL_NEXT, after, None),
        ReferralsRequest::Refuse { ticket } => (REFERRAL_REFUSE, ticket, None),
        ReferralsRequest::Watch { signal } => (REFERRAL_WATCH, 0, Some(signal)),
    };
    verb == sent.word(0)
        && argument == sent.word(1)
        && signal == sent.caps().first().copied()
        && sent.caps().len() <= 1
        && sent.word_count() == 2
}

/// Whether `request`, a `TICKET` the gate admitted, is `sent` read in
/// place: its ticket in word 0 and its signal, if any, the one cap.
fn view_ticket_placed(sent: &IpcMessage, request: &crate::viewd_labels::TicketRequest) -> bool
{
    request.ticket == sent.word(0)
        && request.signal == sent.caps().first().copied()
        && sent.caps().len() <= 1
        && sent.word_count() == 1
}

/// Whether `paths`, `count` of them, are `sent`'s name blocks from
/// `data[1]` on, each in place, with the word after the last.
fn view_paths_placed(
    sent: &IpcMessage,
    paths: &crate::viewd_labels::Paths<'_>,
    count: u64,
) -> (bool, usize)
{
    let mut at = 1;
    let mut read = 0u64;
    let mut placed = true;
    for path in paths.iter()
    {
        let block = view_block_at(sent, at, crate::viewd_labels::SESSION_PATH_MAX);
        placed &= block.is_some_and(|(name, _)| same(name, path));
        at = block.map_or(at, |(_, next)| next);
        read = read.saturating_add(1);
    }
    (placed && read == count, at)
}

/// Whether the `RESOLVE_APP` of `identifier` and `by` read from `sent` is
/// the identifier's name block at `data[0]`, its length the word's bits
/// below `RESOLVE_BY_EXEC`, then the entry name's block, or the executable
/// path's exactly when `data[0]` sets `RESOLVE_BY_EXEC`, each in place, with
/// the word after the last.
fn view_resolve_app_placed(
    sent: &IpcMessage,
    identifier: &[u8],
    by: crate::viewd_labels::EntryBy<'_>,
) -> bool
{
    use crate::procmgr_labels::{CREATE_APP_ENTRY_MAX, CREATE_APP_IDENTIFIER_MAX};
    use crate::viewd_labels::{EntryBy, RESOLVE_BY_EXEC, RESOLVE_EXEC_MAX};
    let head = sent.word(0);
    let (second, max, by_exec) = match by
    {
        EntryBy::Name(name) => (name, CREATE_APP_ENTRY_MAX, false),
        EntryBy::Exec(path) => (path, RESOLVE_EXEC_MAX, true),
    };
    (head & RESOLVE_BY_EXEC != 0) == by_exec
        && view_block_of(sent, 0, head & !RESOLVE_BY_EXEC, CREATE_APP_IDENTIFIER_MAX).is_some_and(
            |(block, next)| {
                same(block, identifier)
                    && view_block_at(sent, next, max)
                        .is_some_and(|(block, end)| same(block, second) && end == sent.word_count())
            },
        )
}

/// Whether the `LAUNCH_VIEW` `request` read from `sent` is its paths' name
/// blocks from `data[1]` on, each in place, then its working directory's
/// exactly when `data[0]` sets `LAUNCH_CWD`, with the word after the last,
/// and grants the entry's asks exactly when `data[0]` sets `LAUNCH_ASKS`.
fn view_launch_placed(sent: &IpcMessage, request: &crate::viewd_labels::LaunchRequest<'_>) -> bool
{
    use crate::viewd_labels::{CWD_PATH_MAX, LAUNCH_ASKS, LAUNCH_CWD};
    let head = sent.word(0);
    if request.asks != (head & LAUNCH_ASKS != 0)
    {
        return false;
    }
    let (placed, at) = view_paths_placed(sent, &request.paths, head & !(LAUNCH_CWD | LAUNCH_ASKS));
    let end = match request.cwd
    {
        None => (head & LAUNCH_CWD == 0).then_some(at),
        Some(cwd) => view_block_at(sent, at, CWD_PATH_MAX)
            .filter(|(block, _)| head & LAUNCH_CWD != 0 && same(block, cwd))
            .map(|(_, next)| next),
    };
    placed && end == Some(sent.word_count())
}

/// Whether the `INHERIT_VIEW` working directory `cwd` read from `sent` is
/// its name block from `data[1]`, in place, exactly when `data[0]` is
/// `LAUNCH_CWD`, with the word after it the last.
fn view_inherit_placed(sent: &IpcMessage, cwd: Option<&[u8]>) -> bool
{
    use crate::viewd_labels::{CWD_PATH_MAX, LAUNCH_CWD};
    let head = sent.word(0);
    let end = match cwd
    {
        None => (head == 0).then_some(1),
        Some(cwd) => view_block_at(sent, 1, CWD_PATH_MAX)
            .filter(|(block, _)| head == LAUNCH_CWD && same(block, cwd))
            .map(|(_, next)| next),
    };
    end == Some(sent.word_count())
}

/// A job badge of the view service's, as a [`viewd_labels::JOB_BADGE`]
/// reply hands the leader one: [`viewd_labels::JOB`] carrying both its
/// rights, the job and the view in its identity.
fn viewd_job_badge() -> u64
{
    use crate::viewd_labels::{JOB, JOB_RIGHT_LAUNCH, JOB_RIGHT_LEADER};
    crate::badge::Badge::with_identity_bits(JOB, JOB_RIGHT_LAUNCH.union(JOB_RIGHT_LEADER), 1 << 24)
        .raw()
}

/// A [`viewd_labels::JOB_BADGE`] and a [`viewd_labels::LAUNCH_VIEW`] of
/// `paths`, the latter naming the working directory `cwd` and granting the
/// entry's asks or not as `asks` says, are built
/// exactly when there are at most [`viewd_labels::PATHS_MAX`] paths, each 1
/// to [`viewd_labels::SESSION_PATH_MAX`] bytes, a `cwd` of 1 to
/// [`viewd_labels::CWD_PATH_MAX`] bytes, and their blocks fit one message;
/// and one built is admitted on the leader's badge and on a job badge, and
/// read back as it was built.
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "`asks` is the launch's `LAUNCH_ASKS` flag, encoded in bit 33 of `data[0]`"
)]
pub(crate) fn viewd_paths_round_trip_holds(paths: &[&[u8]], cwd: Option<&[u8]>, asks: bool)
{
    use crate::viewd_labels::{
        CWD_PATH_MAX, LEADER_RESOLVER_BADGE, LaunchRequest, PATHS_MAX, Paths, SESSION_PATH_MAX,
        TABLE, decode_launch, decode_paths, job_badge_message,
    };
    let words = |names: &mut dyn Iterator<Item = &[u8]>| {
        names.fold(1usize, |words, name| {
            words
                .saturating_add(1)
                .saturating_add(name.len().div_ceil(8))
        })
    };
    let paths_words = words(&mut paths.iter().copied());
    let Some(built) = Paths::new(paths)
    else
    {
        assert!(
            paths.len() > PATHS_MAX
                || paths
                    .iter()
                    .any(|path| path.is_empty() || path.len() > SESSION_PATH_MAX)
                || paths_words > MSG_DATA_WORDS_MAX,
            "the paths of a JOB_BADGE in range were not built"
        );
        return;
    };
    let same_paths = |read: crate::viewd_labels::Paths<'_>| {
        read.iter().count() == paths.len()
            && read
                .iter()
                .zip(paths)
                .all(|(read, path)| same_bytes(read, path))
    };
    let mut badge = job_badge_message(&built, 1);
    badge.badge = LEADER_RESOLVER_BADGE;
    assert!(
        gate::gate_with(&TABLE, &badge, |_| {})
            .is_ok_and(|admitted| decode_paths(&admitted).is_ok_and(same_paths)),
        "a JOB_BADGE was not read back as it was built"
    );
    let request = LaunchRequest {
        paths: built,
        cwd,
        asks,
    };
    let Some(mut launch) = request.message(1)
    else
    {
        assert!(
            cwd.is_some_and(|cwd| {
                cwd.is_empty()
                    || cwd.len() > CWD_PATH_MAX
                    || words(&mut paths.iter().copied().chain([cwd])) > MSG_DATA_WORDS_MAX
            }),
            "a LAUNCH_VIEW in range was not built"
        );
        return;
    };
    launch.badge = viewd_job_badge();
    assert!(
        gate::gate_with(&TABLE, &launch, |_| {}).is_ok_and(|admitted| {
            decode_launch(&admitted).is_ok_and(|read| {
                same_paths(read.paths)
                    && read.asks == asks
                    && match (read.cwd, cwd)
                    {
                        (None, None) => true,
                        (Some(read), Some(cwd)) => same_bytes(read, cwd),
                        _ => false,
                    }
            })
        }),
        "a LAUNCH_VIEW was not read back as it was built"
    );
}

/// An [`viewd_labels::INHERIT_VIEW`] naming the working directory `cwd`, if
/// any, is built exactly when `cwd` is none or 1 to
/// [`viewd_labels::CWD_PATH_MAX`] bytes, and one built is admitted on a job
/// badge and read back as it was built.
pub(crate) fn viewd_inherit_round_trip_holds(cwd: Option<&[u8]>)
{
    use crate::viewd_labels::{CWD_PATH_MAX, TABLE, ViewOp, decode_inherit, inherit_view_message};
    let Some(mut inherit) = inherit_view_message(cwd, 1)
    else
    {
        assert!(
            cwd.is_some_and(|cwd| cwd.is_empty() || cwd.len() > CWD_PATH_MAX),
            "an INHERIT_VIEW in range was not built"
        );
        return;
    };
    inherit.badge = viewd_job_badge();
    assert!(
        gate::gate_with(&TABLE, &inherit, |_| {}).is_ok_and(|admitted| {
            admitted.op() == ViewOp::InheritView
                && decode_inherit(&admitted).is_ok_and(|read| match (read, cwd)
                {
                    (None, None) => true,
                    (Some(read), Some(cwd)) => same_bytes(read, cwd),
                    _ => false,
                })
        }),
        "an INHERIT_VIEW was not read back as it was built"
    );
}

/// An [`viewd_labels::ADOPT_LEADER`] of `instance` is built exactly when
/// the instance is 1 to [`viewd_labels::INSTANCE_MAX`] bytes, and one built
/// is admitted on sessiond's badge and read back as it was built.
pub(crate) fn viewd_adopt_round_trip_holds(instance: &[u8])
{
    use crate::viewd_labels::{
        INSTANCE_MAX, SESSIOND_BADGE, TABLE, adopt_leader_message, decode_adopt,
    };
    let Some(mut built) = adopt_leader_message(instance, 1, 2)
    else
    {
        assert!(
            instance.is_empty() || instance.len() > INSTANCE_MAX,
            "an ADOPT_LEADER in range was not built"
        );
        return;
    };
    built.badge = SESSIOND_BADGE;
    assert!(
        gate::gate_with(&TABLE, &built, |_| {}).is_ok_and(|admitted| {
            decode_adopt(&admitted).is_ok_and(|read| same_bytes(read, instance))
        }),
        "an ADOPT_LEADER was not read back as it was built"
    );
}

/// An [`viewd_labels::ADD_VOLUME`] of `name` and `root` is built exactly
/// when the name is 1 to [`viewd_labels::VOLUME_NAME_MAX`] bytes, and one
/// built is admitted on a placer's badge and read back as it was built.
pub(crate) fn viewd_add_volume_round_trip_holds(name: &[u8], root: u64)
{
    use crate::viewd_labels::{
        TABLE, VOLUME_NAME_MAX, VOLUME_PLACER_BADGE, add_volume_message, decode_add_volume,
    };
    let Some(mut built) = add_volume_message(name, root)
    else
    {
        assert!(
            name.is_empty() || name.len() > VOLUME_NAME_MAX,
            "an ADD_VOLUME in range was not built"
        );
        return;
    };
    built.badge = VOLUME_PLACER_BADGE;
    assert!(
        gate::gate_with(&TABLE, &built, |_| {}).is_ok_and(|admitted| {
            decode_add_volume(&admitted)
                .is_ok_and(|(read, cap)| same_bytes(read, name) && cap == root)
        }),
        "an ADD_VOLUME was not read back as it was built"
    );
}

/// The name block at word `at` of `req` as the view service reads one: the
/// name [`block_at`] finds there, the bytes after it to the end of its last
/// word all zero, and the word after that word; else `None`.
fn view_block_at(req: &IpcMessage, at: usize, max: usize) -> Option<(&[u8], usize)>
{
    let name = block_at(req, at, max)?;
    let first = at.saturating_add(1);
    let next = first.saturating_add(name.len().div_ceil(WORD));
    let padding = req
        .data_bytes()
        .get(first.saturating_mul(WORD).saturating_add(name.len())..next.saturating_mul(WORD))?;
    padding.iter().all(|&b| b == 0).then_some((name, next))
}

/// The name block at word `at` of `req` as [`view_block_at`] states it, its
/// length `len` given in place of word `at`'s, which carries flags beside it.
fn view_block_of(req: &IpcMessage, at: usize, len: u64, max: usize) -> Option<(&[u8], usize)>
{
    let len = usize::try_from(len)
        .ok()
        .filter(|&len| len != 0 && len <= max)?;
    if at >= req.words().len()
    {
        return None;
    }
    let first = at.saturating_add(1).saturating_mul(WORD);
    let name = req.data_bytes().get(first..)?.get(..len)?;
    let next = at.saturating_add(1).saturating_add(len.div_ceil(WORD));
    let padding = req
        .data_bytes()
        .get(first.saturating_add(len)..next.saturating_mul(WORD))?;
    padding.iter().all(|&b| b == 0).then_some((name, next))
}

/// An `INIT` of `flags`, `sets`, `charges`, `owner_root`, `machine` and
/// `grants` that `viewd_labels::InitRequest::new` takes is admitted on
/// sessiond's badge and read back as it was built.
pub(crate) fn viewd_init_round_trip_holds(
    flags: u64,
    sets: &[&[u8]],
    charges: [u64; 2],
    owner_root: Option<u64>,
    machine: Option<crate::viewd_labels::MachineSet>,
    grants: Option<crate::viewd_labels::Grants<'_>>,
)
{
    use crate::viewd_labels::{InitRequest, SESSIOND_BADGE, TABLE, decode_init, init_message};
    let Some(request) = InitRequest::new(flags, sets, charges, owner_root, machine, grants)
    else
    {
        return;
    };
    let msg = IpcMessage {
        badge: SESSIOND_BADGE,
        ..init_message(&request)
    };
    assert!(
        gate::gate_with(&TABLE, &msg, |_| {}).is_ok_and(|admitted| {
            decode_init(&admitted).is_ok_and(|read| {
                read.flags == flags
                    && read.charges == charges
                    && read.owner_root == owner_root
                    && read.machine == machine
                    && read
                        .grants
                        .map(|g| (g.profile, g.image.copied(), g.ceiling.copied()))
                        == grants.map(|g| (g.profile, g.image.copied(), g.ceiling.copied()))
                    && read.sets().count() == sets.len()
                    && read
                        .sets()
                        .zip(sets)
                        .all(|(read, set)| same_bytes(read, set))
            })
        }),
        "an INIT was not read back as it was built"
    );
}

/// A `RESOLVE_COMMAND` of `name` is built exactly when `name` is 1 to
/// `COMMAND_NAME_MAX` bytes, and one built is admitted on a launcher's badge
/// and read back as it was built.
pub(crate) fn viewd_resolve_round_trip_holds(name: &[u8])
{
    use crate::viewd_labels::{
        COMMAND_NAME_MAX, RESOLVER_BADGE, TABLE, decode_resolve, resolve_message,
    };
    let Some(msg) = resolve_message(name)
    else
    {
        assert!(
            name.is_empty() || name.len() > COMMAND_NAME_MAX,
            "a RESOLVE_COMMAND of a name in range was not built"
        );
        return;
    };
    let msg = IpcMessage {
        badge: RESOLVER_BADGE,
        ..msg
    };
    assert!(
        gate::gate_with(&TABLE, &msg, |_| {}).is_ok_and(|admitted| {
            decode_resolve(&admitted).is_ok_and(|read| same_bytes(read, name))
        }),
        "a RESOLVE_COMMAND was not read back as it was built"
    );
}

/// A `RESOLVE_APP` of `identifier` and the entry name `second`, and one of
/// `identifier` and the executable path `second`, are each built exactly
/// when both are in range and, for the path, their blocks fit one message;
/// and one built is admitted on the leader's resolver and on a job badge,
/// each as its row's, and read back as it was built.
pub(crate) fn viewd_resolve_app_round_trip_holds(identifier: &[u8], second: &[u8])
{
    use crate::procmgr_labels::{CREATE_APP_ENTRY_MAX, CREATE_APP_IDENTIFIER_MAX};
    use crate::viewd_labels::{
        EntryBy, RESOLVE_EXEC_MAX, RESOLVER_BADGE, TABLE, ViewOp, decode_resolve_app,
        resolve_app_message, resolve_exec_message,
    };
    let in_range = |name: &[u8], max: usize| !name.is_empty() && name.len() <= max;
    let blocks = |name: &[u8]| name.len().div_ceil(WORD).saturating_add(1);
    let fits = blocks(identifier).saturating_add(blocks(second)) <= MSG_DATA_WORDS_MAX;
    let id_in_range = in_range(identifier, CREATE_APP_IDENTIFIER_MAX);
    let read_back = |msg: &IpcMessage, by: EntryBy<'_>| {
        [
            (RESOLVER_BADGE, ViewOp::ResolveApp),
            (viewd_job_badge(), ViewOp::ResolveAppInJob),
        ]
        .into_iter()
        .all(|(badge, op)| {
            let msg = IpcMessage { badge, ..*msg };
            gate::gate_with(&TABLE, &msg, |_| {}).is_ok_and(|admitted| {
                admitted.op() == op
                    && decode_resolve_app(&admitted).is_ok_and(|(read_identifier, read_by)| {
                        same_bytes(read_identifier, identifier)
                            && match (read_by, by)
                            {
                                (EntryBy::Name(read), EntryBy::Name(built))
                                | (EntryBy::Exec(read), EntryBy::Exec(built)) =>
                                {
                                    same_bytes(read, built)
                                }
                                _ => false,
                            }
                    })
            })
        })
    };
    match resolve_app_message(identifier, second)
    {
        Some(msg) => assert!(
            read_back(&msg, EntryBy::Name(second)),
            "a RESOLVE_APP was not read back as it was built"
        ),
        None => assert!(
            !id_in_range || !in_range(second, CREATE_APP_ENTRY_MAX),
            "a RESOLVE_APP of names in range was not built"
        ),
    }
    match resolve_exec_message(identifier, second)
    {
        Some(msg) => assert!(
            read_back(&msg, EntryBy::Exec(second)),
            "a RESOLVE_APP by executable was not read back as it was built"
        ),
        None => assert!(
            !id_in_range || !in_range(second, RESOLVE_EXEC_MAX) || !fits,
            "a RESOLVE_APP of an identifier and a path in range was not built"
        ),
    }
}

/// A reply `viewd_labels::ResolveAnswer::from_reply` reads is read in place:
/// `SUCCESS`, the flags word of known flags, the pin and the seal hash from
/// their words, the identifier's and the entry's name blocks at their places,
/// each zero-padded ([`view_block_at`]), no word after them, and the caps the
/// flags call for. That the reply read is the one built is
/// [`viewd_replies_hold`]'s.
pub(crate) fn viewd_resolve_answer_in_place_holds(reply: &IpcMessage)
{
    use crate::procmgr_labels::{
        APP_DIGEST_WORDS, CREATE_APP_ENTRY_MAX, CREATE_APP_IDENTIFIER_MAX,
    };
    use crate::viewd_labels::{RESOLVED_INTERPRETED, ResolveAnswer};
    let Some(answer) = ResolveAnswer::from_reply(reply)
    else
    {
        return;
    };
    let digest_at = |digest: &[u8; 64], first: usize| {
        digest.chunks(WORD).enumerate().all(|(i, chunk)| {
            u64::from_le_bytes(padded(chunk)) == reply.word(first.saturating_add(i))
        })
    };
    let names = 1 + 2 * APP_DIGEST_WORDS;
    let identifier = view_block_at(reply, names, CREATE_APP_IDENTIFIER_MAX);
    let entry = identifier.and_then(|(_, next)| view_block_at(reply, next, CREATE_APP_ENTRY_MAX));
    let flags = reply.word(0);
    let caps = if answer.interpreted { 2 } else { 1 };
    assert!(
        reply.label == crate::viewd_errors::SUCCESS
            && flags & !RESOLVED_INTERPRETED == 0
            && answer.interpreted == (flags != 0)
            && digest_at(&answer.pin, 1)
            && digest_at(&answer.seal_hash, 1 + APP_DIGEST_WORDS)
            && identifier.is_some_and(|(name, _)| same(name, answer.identifier))
            && entry.is_some_and(|(name, next)| {
                same(name, answer.entry) && next == reply.word_count()
            })
            && reply.caps().len() == caps,
        "a resolve answer was not read in place"
    );
}

/// A [`viewd_labels::REFERRALS`] of each verb and a [`viewd_labels::TICKET`]
/// built of `word` and `signal` are admitted on the leader's resolver badge
/// and on a job badge, read back as they were built, and refused on a
/// resolver badge without `RESOLVER_RIGHT_JOBS`.
pub(crate) fn viewd_referrals_round_trip_holds(word: u64, signal: u64)
{
    use crate::viewd_labels::{
        LEADER_RESOLVER_BADGE, RESOLVER_BADGE, ReferralsRequest, TABLE, TicketRequest, ViewOp,
        decode_referrals, decode_ticket, referrals_message, ticket_message,
    };
    for request in [
        ReferralsRequest::Next { after: word },
        ReferralsRequest::Refuse { ticket: word },
        ReferralsRequest::Watch { signal },
    ]
    {
        let msg = referrals_message(request);
        let on_leader = IpcMessage {
            badge: LEADER_RESOLVER_BADGE,
            ..msg
        };
        let read = gate::gate_with(&TABLE, &on_leader, |_| {}).is_ok_and(|admitted| {
            admitted.op() == ViewOp::Referrals && decode_referrals(&admitted) == Ok(request)
        });
        assert!(read, "a referrals request was not read back as built");
        let on_resolver = IpcMessage {
            badge: RESOLVER_BADGE,
            ..msg
        };
        assert!(
            gate::gate_with(&TABLE, &on_resolver, |_| {}).is_err(),
            "a referrals request was admitted without the jobs right"
        );
    }
    for signal in [None, Some(signal)]
    {
        let request = TicketRequest {
            ticket: word,
            signal,
        };
        let msg = IpcMessage {
            badge: viewd_job_badge(),
            ..ticket_message(request)
        };
        let read = gate::gate_with(&TABLE, &msg, |_| {}).is_ok_and(|admitted| {
            admitted.op() == ViewOp::Ticket && decode_ticket(&admitted) == request
        });
        assert!(read, "a ticket request was not read back as built");
    }
}

/// A [`viewd_labels::ReferralAnswer`] of the ticket `ticket`, the masks
/// `masks` (read-write, read-only), the identifier `identifier` and the
/// entry name `entry` is built exactly when it is valid, and its reply is
/// read back as it was built.
pub(crate) fn viewd_referral_answer_round_trip_holds(
    ticket: u64,
    masks: (u64, u64),
    identifier: &[u8],
    entry: &[u8],
)
{
    use crate::viewd_labels::ReferralAnswer;
    let answer = ReferralAnswer {
        ticket,
        read_write: masks.0,
        read_only: masks.1,
        identifier,
        entry,
    };
    let reply = answer.reply();
    assert!(
        reply.is_some() == answer.is_valid(),
        "a referral answer was built when it is not valid, or not when it is"
    );
    if let Some(reply) = reply
    {
        let read = ReferralAnswer::from_reply(&reply);
        assert!(
            read.is_some_and(|read| read.ticket == ticket
                && read.read_write == masks.0
                && read.read_only == masks.1
                && same_bytes(read.identifier, identifier)
                && same_bytes(read.entry, entry)),
            "a referral answer was not read back as built"
        );
    }
}

/// The view service's referral replies: a reply
/// `viewd_labels::ReferralAnswer` reads is the reply of the answer it
/// reads, and a reply `viewd_labels::pending_ticket` reads the reply of its
/// ticket.
pub(crate) fn viewd_referral_replies_hold(msg: &IpcMessage)
{
    use crate::viewd_labels::{ReferralAnswer, pending_reply, pending_ticket};
    if let Some(answer) = ReferralAnswer::from_reply(msg)
    {
        let same = answer.reply().is_some_and(|reply| {
            reply.label == msg.label
                && same_words(reply.words(), msg.words())
                && reply.caps().is_empty()
        });
        assert!(
            same,
            "a referral answer was not the reply of the answer it read"
        );
    }
    if let Some(ticket) = pending_ticket(msg)
    {
        let reply = pending_reply(ticket);
        assert!(
            reply.label == msg.label && same_words(reply.words(), msg.words()),
            "a pending reply was not the reply of the ticket it read"
        );
    }
}

/// The view service's replies: a reply `viewd_labels::ResolveAnswer` or
/// `viewd_labels::InitAnswer` reads is the reply of the answer it reads.
pub(crate) fn viewd_replies_hold(msg: &IpcMessage)
{
    use crate::viewd_labels::{InitAnswer, ResolveAnswer};
    if let Some(answer) = ResolveAnswer::from_reply(msg)
    {
        let caps = msg.caps();
        let same = answer
            .reply(caps.first().copied().unwrap_or(0), caps.get(1).copied())
            .is_some_and(|reply| {
                reply.label == msg.label
                    && same_words(reply.words(), msg.words())
                    && same_words(reply.caps(), caps)
            });
        assert!(
            same,
            "a resolve answer was not the reply of the answer it read"
        );
    }
    if let Some((answer, root)) = InitAnswer::from_reply(msg)
    {
        let reply = answer.reply(root);
        assert!(
            same_words(reply.words(), msg.words()) && same_words(reply.caps(), msg.caps()),
            "an init answer was not the reply of the answer it read"
        );
    }
}

/// vfsd's session-minter requests and replies
/// (`services/vfsd/docs/vfs-ipc-interface.md` § Session minter), on `msg`
/// badged `badge`: a request [`vfsd_labels::MINTER_TABLE`] admits is read by
/// [`vfsd_labels::decode_minter`] as the badge's minter, or refused with one
/// of its three codes; what it reads, sent again as
/// [`vfsd_labels::minter_message`] builds it, is read back the same; an
/// owner id's name is 32 lower-case hexadecimal digits that spell its bytes;
/// `data[0]` read as an owners notice holds exactly the bits it names; and a
/// reply [`vfsd_labels::OwnersState::from_reply`] reads is the reply of the
/// state it reads.
pub(crate) fn minter_requests_hold(msg: &IpcMessage, badge: u64)
{
    minter_request_reads_back(msg, badge);
    owner_name_spells_its_bytes(msg);
    owners_wire_reads_what_it_carries(msg);
}

/// [`minter_requests_hold`]'s first part: a request the minter table admits
/// is read as its badge's minter and back as it was built, or refused with
/// one of the decoder's codes.
pub(crate) fn minter_request_reads_back(msg: &IpcMessage, badge: u64)
{
    use vfsd_labels::{MINTER_TABLE, decode_minter, minter_message};
    let Some((minter, request)) = minter_request_decodes(msg, badge)
    else
    {
        return;
    };
    let sent = IpcMessage {
        badge,
        ..minter_message(&request)
    };
    assert!(
        sent.label == msg.label && sent.caps() == msg.caps(),
        "a session-minter request was built with another label or other caps"
    );
    let again = gate::gate_with(&MINTER_TABLE, &sent, |_| {})
        .ok()
        .and_then(|admitted| decode_minter(&admitted).ok());
    assert!(
        again == Some((minter, request)),
        "a session-minter request was not read back as it was built"
    );
}

/// A request on `msg` badged `badge` that the minter table admits is read
/// as its badge's minter, or refused with one of the decoder's codes: the
/// read, when there is one.
pub(crate) fn minter_request_decodes(
    msg: &IpcMessage,
    badge: u64,
) -> Option<(vfsd_labels::Minter, vfsd_labels::MinterRequest)>
{
    use vfsd_labels::{MINTER_TABLE, Minter, decode_minter};
    let msg = IpcMessage { badge, ..*msg };
    let admitted = gate::gate_with(&MINTER_TABLE, &msg, |_| {}).ok()?;
    match decode_minter(&admitted)
    {
        Ok((minter, request)) =>
        {
            assert!(
                Minter::from_identity(badge & BADGE_IDENTITY) == Some(minter),
                "a session-minter request was read as another minter's"
            );
            Some((minter, request))
        }
        Err(code) =>
        {
            assert!(
                matches!(
                    code,
                    crate::vfsd_errors::UNAUTHORIZED
                        | crate::vfsd_errors::INVALID_ARGUMENT
                        | crate::vfsd_errors::NO_SESSION
                ),
                "a session-minter request was refused with another code"
            );
            None
        }
    }
}

/// logd's session-minter requests (`services/logd/docs/ipc-interface.md`
/// § Session minter), on `msg` badged `badge`: a request
/// [`crate::log_labels::MINTER_TABLE`] admits is read by
/// [`crate::log_labels::decode_minter`] as the badge's minter, or refused
/// with one of its two codes; what it reads, sent again as
/// [`crate::log_labels::minter_message`] builds it, is read back the same,
/// its profile name of the name form; and a message
/// [`crate::log_labels::SESSION_TABLE`] admits on `badge` is as
/// [`log_session_endpoint_holds`] says.
pub(crate) fn log_minter_requests_hold(msg: &IpcMessage, badge: u64)
{
    use crate::log_labels::{MINTER_TABLE, decode_minter, minter_message};
    log_session_endpoint_holds(msg, badge);
    let Some((minter, request)) = log_minter_request_decodes(msg, badge)
    else
    {
        return;
    };
    let sent = IpcMessage {
        badge,
        ..minter_message(&request)
    };
    assert!(
        sent.label == msg.label && sent.caps() == msg.caps(),
        "a logd session-minter request was built with another label or other caps"
    );
    let again = gate::gate_with(&MINTER_TABLE, &sent, |_| {})
        .ok()
        .and_then(|admitted| decode_minter(&admitted).ok());
    assert!(
        again == Some((minter, request)),
        "a logd session-minter request was not read back as it was built"
    );
}

/// A request on `msg` badged `badge` that logd's minter table admits is
/// read as its badge's minter, an `OPEN_SESSION`'s profile name of the name
/// form, or refused with one of the decoder's codes: the read, when there is
/// one.
pub(crate) fn log_minter_request_decodes(
    msg: &IpcMessage,
    badge: u64,
) -> Option<(crate::log_labels::Minter, crate::log_labels::MinterRequest)>
{
    use crate::log_labels::{
        MINTER_TABLE, Minter, MinterRequest, PROFILE_NAME_MAX, SESSION_INVALID,
        SESSION_UNAUTHORIZED, decode_minter,
    };
    let msg = IpcMessage { badge, ..*msg };
    let admitted = gate::gate_with(&MINTER_TABLE, &msg, |_| {}).ok()?;
    match decode_minter(&admitted)
    {
        Ok((minter, request)) =>
        {
            assert!(
                Minter::from_identity(badge & BADGE_IDENTITY) == Some(minter),
                "a logd session-minter request was read as another minter's"
            );
            if let MinterRequest::Open(open) = request
            {
                let name = open.profile.as_bytes();
                assert!(
                    !name.is_empty()
                        && name.len() <= PROFILE_NAME_MAX
                        && name.iter().all(|&b| b.is_ascii_lowercase()
                            || b.is_ascii_digit()
                            || matches!(b, b'.' | b'_' | b'+' | b'-')),
                    "a profile name outside the name form was read"
                );
            }
            Some((minter, request))
        }
        Err(code) =>
        {
            assert!(
                code == SESSION_UNAUTHORIZED || code == SESSION_INVALID,
                "a logd session-minter request was refused with another code"
            );
            None
        }
    }
}

/// A message on `msg` badged `badge` that a session's log endpoint admits
/// ([`crate::log_labels::SESSION_TABLE`]) is a stream label, its low 16 bits
/// and no bit of the shared labels, with no cap, on a client or a
/// session-service badge, or a crash report's; `END_SESSION` whole, with no
/// data word and no cap, on a session-minter badge; a reader's request whole,
/// on a reader badge, with no cap but `LOG_SUBSCRIBE`'s one at most; or
/// `CRASH_ORIGIN` whole, with one data word and no cap, on a crash report's
/// badge.
pub(crate) fn log_session_endpoint_holds(msg: &IpcMessage, badge: u64)
{
    use crate::log_labels::{
        CRASH_ORIGIN, CRASH_REPORT, END_SESSION, LOG_SUBSCRIBE, QUERY_HISTORY, QUERY_ORIGIN,
        QUERY_SLOT_IDENTITY, QUERY_SLOTS, SESSION_MINTER, SESSION_READER, SESSION_SERVICE,
        SESSION_TABLE, SessionOp,
    };
    use crate::stream_labels::{STREAM_BYTES, STREAM_RECORD, STREAM_REGISTER_NAME};
    let msg = IpcMessage { badge, ..*msg };
    let Ok(admitted) = gate::gate_with(&SESSION_TABLE, &msg, |_| {})
    else
    {
        return;
    };
    let kind = crate::badge::Badge::from_raw(badge).kind();
    let opcode = msg.label & 0xFFFF;
    let stream =
        kind == crate::badge::Kind::CLIENT || kind == SESSION_SERVICE || kind == CRASH_REPORT;
    let read = |label: u64| kind == SESSION_READER && msg.label == label && msg.caps().is_empty();
    let holds = match admitted.op()
    {
        SessionOp::Bytes => stream && opcode == STREAM_BYTES && msg.caps().is_empty(),
        SessionOp::Record => stream && opcode == STREAM_RECORD && msg.caps().is_empty(),
        SessionOp::RegisterName =>
        {
            stream && opcode == STREAM_REGISTER_NAME && msg.caps().is_empty()
        }
        SessionOp::End =>
        {
            kind == SESSION_MINTER
                && msg.label == END_SESSION
                && msg.word_count() == 0
                && msg.caps().is_empty()
        }
        SessionOp::Slots => read(QUERY_SLOTS),
        SessionOp::History => read(QUERY_HISTORY),
        SessionOp::Origin => read(QUERY_ORIGIN),
        SessionOp::SlotIdentity => read(QUERY_SLOT_IDENTITY),
        SessionOp::Subscribe =>
        {
            kind == SESSION_READER && msg.label == LOG_SUBSCRIBE && msg.caps().len() <= 1
        }
        SessionOp::CrashOrigin =>
        {
            kind == CRASH_REPORT
                && msg.label == CRASH_ORIGIN
                && msg.word_count() == 1
                && msg.caps().is_empty()
        }
    } && msg.label & gate::SHARED_LABELS != gate::SHARED_LABELS;
    assert!(holds, "a session's log endpoint admitted another message");
}

/// An fs driver's per-session endpoint requests and replies
/// (`services/fs/docs/fs-driver-protocol.md` § Per-session endpoints), on
/// `msg`: an un-badged request [`fs_labels::ENDPOINT_TABLE`] admits is read
/// by [`fs_labels::decode_endpoint`] with a nonzero key, or refused with one
/// of its two codes; what it reads, sent again as
/// [`fs_labels::endpoint_message`] builds it, is read back the same; and
/// [`fs_labels::endpoint_reply`] reads a reply as done exactly when it is
/// `SUCCESS` with no data word and no cap, and as refused exactly when its
/// label is one of [`fs_labels::ENDPOINT_REFUSALS`] with neither.
pub(crate) fn fs_endpoint_requests_hold(msg: &IpcMessage)
{
    fs_endpoint_request_reads_back(msg);
    fs_endpoint_reply_reads_what_it_carries(msg);
}

/// [`fs_endpoint_requests_hold`]'s first part: a request the table admits
/// is read back as it was built, or refused with one of the decoder's codes.
pub(crate) fn fs_endpoint_request_reads_back(msg: &IpcMessage)
{
    use fs_labels::{ENDPOINT_TABLE, decode_endpoint, endpoint_message};
    let Some(request) = fs_endpoint_request_decodes(msg)
    else
    {
        return;
    };
    let sent = endpoint_message(&request);
    assert!(
        sent.label == msg.label && sent.caps() == msg.caps(),
        "a per-session endpoint request was built with another label or other caps"
    );
    let again = gate::gate_with(&ENDPOINT_TABLE, &sent, |_| {})
        .ok()
        .and_then(|admitted| decode_endpoint(&admitted).ok());
    assert!(
        again == Some(request),
        "a per-session endpoint request was not read back as it was built"
    );
}

/// An un-badged request on `msg` that the per-session endpoint table admits
/// is read with a nonzero key, or refused with one of the decoder's codes:
/// the read, when there is one.
pub(crate) fn fs_endpoint_request_decodes(msg: &IpcMessage) -> Option<fs_labels::EndpointRequest>
{
    use fs_labels::{ENDPOINT_TABLE, EndpointRequest, decode_endpoint};
    let msg = IpcMessage { badge: 0, ..*msg };
    let admitted = gate::gate_with(&ENDPOINT_TABLE, &msg, |_| {}).ok()?;
    match decode_endpoint(&admitted)
    {
        Ok(request) =>
        {
            let (EndpointRequest::Add { key, .. } | EndpointRequest::End { key }) = request;
            assert!(
                key != 0 && key == msg.word(1),
                "a per-session endpoint request was read with another key"
            );
            assert!(
                msg.word(0) == u64::from(crate::FS_LABELS_VERSION),
                "a per-session endpoint request of another version was read"
            );
            Some(request)
        }
        Err(code) =>
        {
            assert!(
                matches!(
                    code,
                    crate::fs_errors::LABEL_VERSION_MISMATCH | crate::fs_errors::INVALID_ARGUMENT
                ),
                "a per-session endpoint request was refused with another code"
            );
            None
        }
    }
}

/// [`fs_endpoint_requests_hold`]'s second part: `msg` read as a driver's
/// reply to a per-session endpoint request is done, refused or failed by its
/// label, its data words and its caps alone.
pub(crate) fn fs_endpoint_reply_reads_what_it_carries(msg: &IpcMessage)
{
    use fs_labels::{ENDPOINT_REFUSALS, EndpointReply, endpoint_reply};
    let bare = msg.word_count() == 0 && msg.caps().is_empty();
    let expected = if !bare
    {
        None
    }
    else if msg.label == crate::fs_errors::SUCCESS
    {
        Some(EndpointReply::Done)
    }
    else if ENDPOINT_REFUSALS.contains(&msg.label)
    {
        Some(EndpointReply::Refused(msg.label))
    }
    else
    {
        None
    };
    assert!(
        endpoint_reply(msg) == expected,
        "a driver's per-session endpoint reply was read as other than it carries"
    );
}

/// The value of the lower-case hexadecimal digit `d`.
fn hex_digit(d: u8) -> Option<u8>
{
    match d
    {
        b'0'..=b'9' => d.checked_sub(b'0'),
        b'a'..=b'f' => d.checked_sub(b'a').and_then(|v| v.checked_add(10)),
        _ => None,
    }
}

/// [`minter_requests_hold`]'s second part: the owner id `data[0]` and
/// `data[1]` carry round-trips its words, and its name spells its bytes.
pub(crate) fn owner_name_spells_its_bytes(msg: &IpcMessage)
{
    use vfsd_labels::OwnerId;
    let owner = OwnerId::from_words(msg.word(0), msg.word(1));
    let [low, high] = owner.words();
    assert!(
        OwnerId::from_words(low, high) == owner,
        "an owner id did not round-trip its words"
    );
    let hex = owner.hex();
    for ([high, low], byte) in hex.as_chunks::<2>().0.iter().zip(owner.0)
    {
        let spelled = hex_digit(*high)
            .zip(hex_digit(*low))
            .map(|(h, l)| (h << 4) | l);
        assert!(
            spelled == Some(byte),
            "an owner id's name did not spell its bytes"
        );
    }
}

/// [`minter_requests_hold`]'s third part: `data[0]` read as an owners
/// notice holds exactly the bits it names, and a reply read as an owners
/// state is the reply of that state.
pub(crate) fn owners_wire_reads_what_it_carries(msg: &IpcMessage)
{
    use vfsd_labels::{OWNERS_LOST, OWNERS_RETURNED, OwnersNotice, OwnersState};
    let bits = msg.word(0);
    match OwnersNotice::from_bits(bits)
    {
        Some(notice) =>
        {
            let lost = if notice.lost { OWNERS_LOST } else { 0 };
            let returned = if notice.returned { OWNERS_RETURNED } else { 0 };
            assert!(
                lost | returned == bits,
                "an owners notice did not read its bits"
            );
        }
        None =>
        {
            assert!(
                bits == 0 || bits & !(OWNERS_LOST | OWNERS_RETURNED) != 0,
                "an owners notice was refused"
            );
        }
    }
    if let Some(state) = OwnersState::from_reply(msg)
    {
        let reply = state.reply();
        assert!(
            OwnersState::from_reply(&reply) == Some(state) && reply.words() == msg.words(),
            "an owners state reply was not the reply of the state it read"
        );
    }
}

/// The request gate ([`crate::gate`], docs/ipc-design.md § Admission) decides
/// `msg`, badged `badge`, on `table` as the table's rows say, by its own
/// reading of the badge's bits: refused for the first check that fails, with
/// every capability deleted and the refusal's reply, or admitted by the first
/// row of its label and kind with the request's fields; and a badge of the
/// same kind and identity holding the rights `more` too is admitted as the
/// one without them.
pub(crate) fn request_gate_holds<Op>(
    table: &Table<Op, BadgeLayout>,
    msg: &IpcMessage,
    badge: u64,
    more: u16,
) where
    Op: Copy + PartialEq,
{
    let msg = IpcMessage { badge, ..*msg };
    let kind = badge >> 60;
    let rights = (badge >> 48) & 0xFFF;
    let expected = expected_admission(table.rows(), &msg, kind, rights);
    let mut deleted = [0u64; MSG_CAP_SLOTS_MAX];
    let mut count = 0usize;
    let decided = gate::gate_with(table, &msg, |cap| {
        if let Some(slot) = deleted.get_mut(count)
        {
            *slot = cap;
        }
        count = count.saturating_add(1);
    });
    assert!(
        decided.is_ok() == expected.is_ok(),
        "the gate's decision was not its table's"
    );
    match (decided, expected)
    {
        (Ok(admitted), Ok(op)) =>
        {
            assert!(
                admitted.op() == op && count == 0,
                "a request was admitted by another row, or its capabilities deleted"
            );
            assert!(
                admitted.label() == msg.label
                    && admitted.identity() == badge & BADGE_IDENTITY
                    && u64::from(admitted.kind().code()) == kind
                    && u64::from(admitted.rights().raw()) == rights
                    && admitted.words() == msg.words()
                    && admitted.caps() == msg.caps(),
                "an admitted request's fields were not the message's"
            );
        }
        (Err(refused), Err(refusal)) =>
        {
            assert!(
                refused.refusal() == refusal,
                "a request was refused for another check than the first that fails"
            );
            assert!(
                deleted.get(..count) == Some(msg.caps()),
                "a refused request's capabilities were not each deleted"
            );
            let reply = refused.reply();
            let reply_holds = if msg.label == FAULT_LABEL
            {
                reply.label == FAULT_REPLY_KILL && reply.word_count() == 0
            }
            else
            {
                reply.label == REQUEST_REFUSED && reply.words() == [refusal.code()]
            };
            assert!(
                reply_holds && reply.caps().is_empty(),
                "a refusal's reply was not the refusal's"
            );
        }
        (Ok(_), Err(_)) | (Err(_), Ok(_)) =>
        {}
    }
    if let Ok(op) = expected
    {
        let wider = badge | (u64::from(more & 0xFFF) << 48);
        assert!(
            expected_admission(table.rows(), &msg, kind, (wider >> 48) & 0xFFF) == Ok(op)
                && table
                    .admit(msg.label, wider, msg.word_count(), msg.caps().len())
                    .map(|admission| admission.op)
                    == Ok(op),
            "adding a right refused a request"
        );
    }
}

/// The decision docs/ipc-design.md § Admission orders over `rows` for `msg`
/// from a badge of kind code `kind` and rights bits `rights`.
///
/// The rows are searched in one plain loop that visits each once: the same
/// search written with `filter` and `find` is unwound by Kani once for
/// each row it filters, which puts procmgr's handle-table proof past the
/// time limit of docs/testing.md § Bounded verification.
fn expected_admission<Op: Copy>(
    rows: &[Row<Op>],
    msg: &IpcMessage,
    kind: u64,
    rights: u64,
) -> Result<Op, Refusal>
{
    let mut labelled = false;
    let mut first = None;
    for row in rows
    {
        if msg.label & row.mask == row.opcode
        {
            labelled = true;
            if first.is_none() && u64::from(row.kind.code()) == kind
            {
                first = Some(row);
            }
        }
    }
    let row = match first
    {
        Some(row) => row,
        None if labelled => return Err(Refusal::WrongKind),
        None => return Err(Refusal::UnknownLabel),
    };
    let met = match row.rights
    {
        Need::Every(needed) => rights & u64::from(needed.raw()) == u64::from(needed.raw()),
        Need::Any(needed) => rights & u64::from(needed.raw()) != 0,
        Need::Nothing => true,
    };
    let within = |count: usize, bounds: gate::Count| {
        usize::from(bounds.least()) <= count && count <= usize::from(bounds.most())
    };
    if !met
    {
        Err(Refusal::MissingRight)
    }
    else if !within(msg.word_count(), row.words)
    {
        Err(Refusal::WordCount)
    }
    else if !within(msg.caps().len(), row.caps)
    {
        Err(Refusal::CapCount)
    }
    else
    {
        Ok(row.op)
    }
}

/// [`Rights::intersects`] holds exactly when two sets share a right, either
/// way round, and a set that holds every right of a non-empty set shares one
/// with it.
pub(crate) fn rights_intersect_holds(a: u16, b: u16)
{
    let (Some(left), Some(right)) = (Rights::from_raw(a & 0xFFF), Rights::from_raw(b & 0xFFF))
    else
    {
        return;
    };
    assert!(
        left.intersects(right) == (a & b & 0xFFF != 0)
            && left.intersects(right) == right.intersects(left),
        "two rights sets were misjudged as sharing a right"
    );
    assert!(
        !left.contains(right) || right == Rights::NONE || left.intersects(right),
        "a set holding a non-empty set's rights shared none with it"
    );
}

/// [`devmgr_labels::served_on`] serves each client label of the registry
/// as [`client_gate_holds`] says, and each class label on a badge of the
/// class kind whose rights are within [`devmgr_labels::CLASS_RIGHTS`] and whose identity is a slot below
/// [`devmgr_labels::class_badge::MAX_SLOTS`], a class badge with more rights
/// within those still served; no label on the device kind
/// (`services/devmgr/docs/responsibilities.md`).
pub(crate) fn devmgr_gate_holds(opcode: u64, raw: u64, more: u16)
{
    use devmgr_labels as d;
    let class_labels = [
        d::QUERY_DEVICE,
        d::WATCH_CLASS,
        d::DECLINE_RESTART,
        d::QUERY_DEVICE_LOCATION,
    ];
    if !class_labels.contains(&opcode)
    {
        client_gate_holds(
            d::served_on,
            &[
                (
                    &[d::QUERY_ACPI_TABLE, d::QUERY_HOST_BRIDGE],
                    d::REGISTRY_QUERY_AUTHORITY,
                ),
                (&[d::SET_DRIVERS_DIR], d::DRIVERS_DIR_AUTHORITY),
                (&[d::QUERY_SHUTDOWN_DEVICE], d::SHUTDOWN_DEVICE_AUTHORITY),
                (&[d::BIND_DRIVERS], d::BIND_AUTHORITY),
                (&[d::MINT_CLASS_SEND], d::CLASS_AUTHORITY),
                (
                    &[
                        d::QUERY_ACPI_RESOURCES,
                        d::ACPI_REGION_GRANT,
                        d::ACPI_PCI_CONFIG,
                        d::OSC_RESULT,
                        d::BRIDGE_WINDOWS,
                        d::PRT_TABLE,
                        d::ACPI_HOTPLUG,
                    ],
                    d::ACPI_AUTHORITY,
                ),
            ],
            opcode,
            raw,
            more,
        );
        return;
    }
    if !d::served_on(opcode, raw)
    {
        return;
    }
    let badge = Badge::from_raw(raw);
    assert!(
        badge.kind() == d::CLASS,
        "a class label was served on another kind"
    );
    assert!(
        d::CLASS_RIGHTS.contains(badge.rights()),
        "a class label was served on rights no class grants"
    );
    assert!(
        usize::try_from(badge.identity()).is_ok_and(|slot| slot < d::class_badge::MAX_SLOTS),
        "a class label was served on a slot past the table"
    );
    let more = Rights::from_raw(more & d::CLASS_RIGHTS.raw()).unwrap_or(Rights::NONE);
    wider_still_served(d::served_on, opcode, badge, more.raw());
}

// ── stream_labels: a STREAM_BYTES or STREAM_RECORD label ────────────────────

/// [`level_of`] reads a label's level field (bits 26..30) of 1 to 8 as that
/// field less one and any other as [`LEVEL_INFO`]; the field [`level_bits`]
/// gives that level reads it back. [`sender_named`] reads bit 30,
/// [`length_of`] bits 16..26 and [`age_of`] bits 31..48 in units of
/// 1024 µs, each of which its writer ([`length_bits`], [`age_bits`]) gives
/// back. No field a writer sets reaches bit 48, and a rewrite of the length
/// or the age ([`with_length`], [`with_age`]) keeps every other bit.
pub(crate) fn stream_label_holds(label: u64)
{
    assert_eq!(
        age_of(label),
        ((label >> 31) & 0x1_FFFF) << 10,
        "a stream label's age was misread"
    );
    assert_eq!(
        age_of(age_bits(age_of(label))),
        age_of(label),
        "a stream age does not round-trip"
    );
    assert!(age_of(age_bits(label)) <= label, "a stream age grew");
    assert_eq!(age_bits(label) >> 48, 0, "a stream age reaches bit 48");
    assert_eq!(
        length_of(label),
        usize::try_from((label >> 16) & 0x3FF).unwrap_or(usize::MAX),
        "a stream label's length was misread"
    );
    let len = usize::try_from(label).unwrap_or(usize::MAX);
    assert_eq!(
        length_of(length_bits(length_of(label))),
        length_of(label),
        "a stream length does not round-trip"
    );
    assert_eq!(
        length_bits(len) >> 26,
        0,
        "a stream length leaves its field"
    );
    let field = (label >> 26) & 0xF;
    let level = if (1..=8).contains(&field)
    {
        field.saturating_sub(1)
    }
    else
    {
        LEVEL_INFO
    };
    assert_eq!(level_of(label), level, "a stream label's level was misread");
    assert_eq!(
        level_of(level_bits(level)),
        level,
        "a stream level does not round-trip"
    );
    assert_eq!(
        sender_named(label),
        label & (1 << 30) != 0,
        "a stream label's named bit was misread"
    );
    let age_field = 0x1_FFFF << 31;
    assert_eq!(
        with_age(label, label) & !age_field,
        label & !age_field,
        "an age rewrite changed another field"
    );
    let length_field = 0x3FF << 16;
    assert_eq!(
        with_length(label, len) & !length_field,
        label & !length_field,
        "a length rewrite changed another field"
    );
}

// ── vfsd_bootstrap: round 1's boot device record ────────────────────────────

/// [`BootDevice::from_words`] reads the record of the first
/// [`BOOT_DEVICE_WORDS`] words: the ESP when flag bit 0 of `data[0]` is set,
/// its partition number in bits 32..64, nonzero, its first block and its size
/// in `data[1]` and `data[2]`, the size nonzero and the extent inside the
/// 64-bit block range, its GUID in `data[3]` and `data[4]`; the PCI location
/// when flag bit 1 is set, from `data[5]` (segment 0..16, bus 16..24, device
/// 24..32 at most 31, function 32..40 at most 7). It refuses fewer words,
/// another flag bit or a bit of `data[5]` past 40, and a field of an absent
/// part that is not zero. The words [`BootDevice::to_words`] writes of the
/// record read the same.
pub(crate) fn boot_device_holds(words: &[u64])
{
    let got = BootDevice::from_words(words);
    let Some(w) = words.get(..BOOT_DEVICE_WORDS)
    else
    {
        assert!(got.is_none(), "a short boot device record was taken");
        return;
    };
    let at = |i: usize| w.get(i).copied().unwrap_or(0);
    let flags = at(0) & 0xFFFF_FFFF;
    let esp_ok = if flags & 1 == 0
    {
        at(0) >> 32 == 0 && (1..5).all(|i| at(i) == 0)
    }
    else
    {
        at(0) >> 32 != 0 && at(2) != 0 && at(1).checked_add(at(2).saturating_sub(1)).is_some()
    };
    let pci_ok = if flags & 2 == 0
    {
        at(5) == 0
    }
    else
    {
        (at(5) >> 24) & 0xFF <= 31 && (at(5) >> 32) & 0xFF <= 7
    };
    let valid = flags >> 2 == 0 && at(5) >> 40 == 0 && esp_ok && pci_ok;
    assert_eq!(got.is_some(), valid, "a boot device record was misjudged");
    let Some(device) = got
    else
    {
        return;
    };
    let esp = device.esp;
    assert_eq!(esp.is_some(), flags & 1 != 0, "a boot ESP was misread");
    if let Some(esp) = esp
    {
        let mut guid = [0u8; 16];
        guid.iter_mut()
            .zip(at(3).to_le_bytes().into_iter().chain(at(4).to_le_bytes()))
            .for_each(|(d, s)| *d = s);
        assert!(
            u64::from(esp.partition_number) == at(0) >> 32
                && esp.start_lba == at(1)
                && esp.size_lba == at(2)
                && same_bytes(&esp.partition_guid, &guid),
            "a boot ESP's fields were misread"
        );
    }
    let location = device.location;
    assert_eq!(
        location.is_some(),
        flags & 2 != 0,
        "a boot PCI location was misread"
    );
    if let Some(pci) = location
    {
        assert!(
            u64::from(pci.segment) == at(5) & 0xFFFF
                && u64::from(pci.bus) == (at(5) >> 16) & 0xFF
                && u64::from(pci.device) == (at(5) >> 24) & 0xFF
                && u64::from(pci.function) == (at(5) >> 32) & 0xFF,
            "a boot PCI location's fields were misread"
        );
    }
    assert!(
        device.to_words().iter().zip(w).all(|(a, b)| a == b),
        "a boot device record does not round-trip"
    );
}

// ── stop_labels: a LIST_CANDIDATES reply ────────────────────────────────────

/// Whether two read candidates are the same, their names compared a word at
/// a time.
fn same_candidate(a: Option<Candidate>, b: Option<Candidate>) -> bool
{
    match (a, b)
    {
        (None, None) => true,
        (Some(a), Some(b)) =>
        {
            (a.key, a.rank, a.pages, a.len) == (b.key, b.rank, b.pages, b.len)
                && same_bytes(&a.name, &b.name)
        }
        _ => false,
    }
}

/// [`unpack_candidate`] reads entry `index` of a `LIST_CANDIDATES` reply as
/// the [`CANDIDATE_WORDS`] words after the [`HEADER_WORDS`] header words and
/// `index` entries: the key, the rank, the pages, the name's length and the
/// name; it refuses an index at or past the count `words[0]`, an entry not
/// all in `words` and a name [`unpack_name`] refuses.
pub(crate) fn candidate_holds(words: &[u64], index: usize)
{
    let count = words.first().copied().unwrap_or(0);
    let expected = index
        .checked_mul(CANDIDATE_WORDS)
        .and_then(|i| i.checked_add(HEADER_WORDS))
        .and_then(|base| words.get(base..)?.get(..CANDIDATE_WORDS))
        .filter(|_| u64::try_from(index).is_ok_and(|i| i < count))
        .and_then(|e| {
            let len = usize::try_from(*e.get(3)?).ok()?;
            Some(Candidate {
                key: *e.first()?,
                rank: *e.get(1)?,
                pages: *e.get(2)?,
                name: unpack_name(e.get(4..)?, len)?,
                len,
            })
        });
    assert!(
        same_candidate(unpack_candidate(words, index), expected),
        "a stop candidate was misread"
    );
}

/// Whether `a` and `b` are the same words, compared one at a time, so a
/// bounded proof unwinds a loop of their length rather than a byte
/// comparison of the whole.
fn same_words(a: &[u64], b: &[u64]) -> bool
{
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x == y)
}

/// Whether `words` are the [`NAME_WORDS`] words a name zero-padded to
/// [`NAME_MAX`] bytes packs to, little-endian, compared a word at a time.
fn packs_name(words: &[u64], name: &[u8; NAME_MAX]) -> bool
{
    words.len() == NAME_WORDS
        && name
            .chunks(WORD)
            .zip(words)
            .all(|(chunk, &word)| word == u64::from_le_bytes(padded(chunk)))
}

/// A candidate [`unpack_candidate`] reads, which [`candidate_holds`] holds
/// to its contract, [`pack_candidate`] writes as entry 0 into the words that
/// contract reads it from: the key, the rank, the pages, the length and the
/// name's words after the header; so, by that contract, the entry reads the
/// same.
pub(crate) fn candidate_round_trip_holds(words: &[u64], index: usize)
{
    let Some(c) = unpack_candidate(words, index)
    else
    {
        return;
    };
    let mut out = [0u64; HEADER_WORDS + CANDIDATE_WORDS];
    assert!(
        pack_candidate(
            &mut out,
            0,
            c.key,
            c.rank,
            c.pages,
            c.name.get(..c.len).unwrap_or_default()
        ),
        "a stop candidate did not fit its entry"
    );
    let entry = out.get(HEADER_WORDS..).unwrap_or_default();
    assert!(
        same_words(
            entry.get(..4).unwrap_or_default(),
            &[c.key, c.rank, c.pages, c.len as u64]
        ) && packs_name(entry.get(4..).unwrap_or_default(), &c.name),
        "a stop candidate does not round-trip"
    );
}

// ── procmgr_labels: create and READ_VERIFIED names, list entries ────────────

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
/// an `INSTALL_VIEW` round, a `CONFIGURE_TREE` round, `LIST_JOBS`,
/// `TAKE_EVENTS`'s reply, an `OPEN_INDEX` request and reply, a `READ_MEMBER`
/// request, a `TRUST_EXTEND` request's directories, a `QUERY_ROOT` request and
/// reply, and a `QUERY_SENDER_IDENTITY` request.
fn app_requests_hold(msg: &IpcMessage)
{
    open_index_request_holds(msg);
    open_index_reply_holds(msg);
    read_member_request_holds(msg);
    trust_dirs_holds(msg);
    tree_round_holds(msg);
    list_jobs_request_holds(msg);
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
/// the session's endpoint. What it reads, built again by `tree_round` over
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
    );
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
fn root_scope_is(read: &RootScope<'_>, msg: &IpcMessage, at: usize) -> bool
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

// ── procmgr_process_state: a QUERY_PROCESS answer ───────────────────────────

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

// ── devmgr_labels: a PCI function word ──────────────────────────────────────

/// [`PciLocation::from_word`] refuses a word with a bit set past bit 31 and
/// else reads the segment in bits 16..32, the bus in 8..16, the device in
/// 3..8 and the function in 0..3; the word [`PciLocation::word`] packs of it
/// reads the same.
pub(crate) fn pci_location_holds(word: u64)
{
    let expected = (word >> 32 == 0).then_some(PciLocation {
        segment: (word >> 16) as u16,
        bus: (word >> 8) as u8,
        device: ((word >> 3) & 0x1F) as u8,
        function: (word & 0x7) as u8,
    });
    assert_eq!(
        PciLocation::from_word(word),
        expected,
        "a PCI function word was misread"
    );
    if let Some(pci) = expected
    {
        assert_eq!(pci.word(), word, "a PCI function word does not round-trip");
    }
}

// ── bootstrap: a creator's round, a child's request, positional slots ──────

/// [`round_of`] reads a creator's reply to [`bootstrap::REQUEST`]: the low
/// byte of the label is the base, bits 8 to 15 the cap count and bits 16 to
/// 23 the data word count it declares. A base other than `MORE` or `DONE`
/// is the creator's code, returned as it is; a declared cap count that is not
/// the delivered one, or a declared word count past `MSG_DATA_WORDS_MAX`, is
/// `INVALID`; and else the round holds the delivered caps and words, as many
/// valid words as both counts allow, and `done` for `DONE`. The round's
/// positional slots are checked as [`slots_of_round_holds`] states them.
pub(crate) fn round_holds(reply: &IpcMessage)
{
    let base = reply.label & 0xFF;
    let declared_caps = (reply.label >> 8) & 0xFF;
    let declared_words = (reply.label >> 16) & 0xFF;
    let got = round_of(reply);
    if base != bootstrap::MORE && base != bootstrap::DONE
    {
        assert!(
            got.as_ref().err() == Some(&base),
            "a refused round's code was misread"
        );
        return;
    }
    let caps = reply.caps();
    let words = reply.words();
    if u64::try_from(caps.len()).ok() != Some(declared_caps)
        || declared_words > u64::try_from(MSG_DATA_WORDS_MAX).unwrap_or(u64::MAX)
    {
        assert!(
            got.as_ref().err() == Some(&bootstrap_errors::INVALID),
            "a round whose label disagrees with its payload was taken"
        );
        return;
    }
    assert!(got.is_ok(), "a well-formed round was refused");
    if let Ok(round) = got
    {
        assert!(
            round.cap_count == caps.len()
                && same_words(round.caps.get(..round.cap_count).unwrap_or_default(), caps),
            "a round's caps were misread"
        );
        assert!(
            same_words(round.data.get(..words.len()).unwrap_or_default(), words),
            "a round's words were misread"
        );
        let valid = usize::try_from(declared_words)
            .unwrap_or(usize::MAX)
            .min(words.len());
        assert_eq!(round.data_words, valid, "a round's word count was misread");
        assert_eq!(
            round.done,
            base == bootstrap::DONE,
            "a round's last flag was misread"
        );
        slots_of_round_holds(&round);
    }
}

/// [`unpack_slots`] spreads a round's caps by the presence word in its
/// `data[0]`: `INVALID` for a round with no valid data word, and else as
/// [`spread_holds`] states it.
fn slots_of_round_holds(round: &BootstrapRound)
{
    let caps = round.caps.get(..round.cap_count).unwrap_or_default();
    match round.data.get(..round.data_words).and_then(<[u64]>::first)
    {
        None => assert!(
            same_spread(unpack_slots(round), Err(bootstrap_errors::INVALID)),
            "a round with no presence word was spread"
        ),
        Some(&presence) => assert!(
            same_spread(unpack_slots(round), spread_expected(caps, presence)),
            "a round's slots were misspread"
        ),
    }
}

/// The slots `caps` fill by `presence`: `INVALID` when `presence` sets a
/// bit at or above `MSG_CAP_SLOTS_MAX` or names a number of caps other than
/// `caps` holds; else slot `i` takes the next cap when bit `i` is set and
/// is `0` otherwise.
fn spread_expected(caps: &[u64], presence: u64) -> Result<[u64; MSG_CAP_SLOTS_MAX], u64>
{
    let set = usize::try_from(presence.count_ones()).unwrap_or(usize::MAX);
    if presence >> MSG_CAP_SLOTS_MAX != 0 || set != caps.len()
    {
        return Err(bootstrap_errors::INVALID);
    }
    let mut slots = [0u64; MSG_CAP_SLOTS_MAX];
    let mut taken = 0usize;
    for (i, slot) in slots.iter_mut().enumerate()
    {
        if (presence >> i) & 1 == 1
        {
            *slot = caps.get(taken).copied().unwrap_or(0);
            taken = taken.saturating_add(1);
        }
    }
    Ok(slots)
}

/// Whether two spreads agree, compared a slot at a time, so a bounded
/// proof unwinds no comparison of the whole array.
fn same_spread(
    a: Result<[u64; MSG_CAP_SLOTS_MAX], u64>,
    b: Result<[u64; MSG_CAP_SLOTS_MAX], u64>,
) -> bool
{
    match (a, b)
    {
        (Ok(a), Ok(b)) => same_words(&a, &b),
        (Err(a), Err(b)) => a == b,
        _ => false,
    }
}

/// [`spread_slots`] spreads `caps` by `presence` as [`spread_expected`]
/// states it, and a [`SlotAccumulator`] of 6 slots given the same window
/// twice fills slots 0 to 3 from the first and 4 and 5 from the second,
/// handing the second window's caps past slot 5 to its overflow in order,
/// or records nothing and hands nothing over for a window that does not
/// spread.
pub(crate) fn spread_holds(caps: &[u64], presence: u64)
{
    let expected = spread_expected(caps, presence);
    assert!(
        same_spread(spread_slots(caps, presence), expected),
        "a window was misspread"
    );

    let mut acc = SlotAccumulator::<6>::new();
    let mut spilled = [0u64; MSG_CAP_SLOTS_MAX];
    let mut spills = 0usize;
    let first = acc.push(caps, presence, |cap| {
        if let Some(place) = spilled.get_mut(spills)
        {
            *place = cap;
        }
        spills = spills.saturating_add(1);
    });
    let second = acc.push(caps, presence, |cap| {
        if let Some(place) = spilled.get_mut(spills)
        {
            *place = cap;
        }
        spills = spills.saturating_add(1);
    });
    match expected
    {
        Err(code) =>
        {
            assert!(
                first == Err(code) && second == Err(code),
                "a bad window was pushed"
            );
            assert!(
                spills == 0 && acc.slots().iter().all(|&slot| slot == 0),
                "a bad window filled a slot or spilled a cap"
            );
        }
        Ok(window) =>
        {
            assert!(first.is_ok() && second.is_ok(), "a good window was refused");
            let slots = acc.slots();
            let [w0, w1, w2, w3] = window;
            assert!(
                same_words(slots, &[w0, w1, w2, w3, w0, w1]),
                "a window landed in the wrong slots"
            );
            let past: [u64; 2] = [w2, w3];
            let mut expect_spill = past.iter().copied().filter(|&cap| cap != 0);
            let (a, b) = (expect_spill.next(), expect_spill.next());
            let wanted = usize::from(a.is_some()).saturating_add(usize::from(b.is_some()));
            assert!(
                spills == wanted
                    && a.is_none_or(|cap| spilled.first() == Some(&cap))
                    && b.is_none_or(|cap| spilled.get(1) == Some(&cap)),
                "a cap past the slots was lost or misordered"
            );
        }
    }
}

/// [`request_refusal`] answers a bootstrap request: `NO_CHILD` for a badge
/// other than `expected_badge`, else `INVALID` when the low 16 bits of the
/// label are not `REQUEST`, else nothing.
pub(crate) fn request_refusal_holds(request: &IpcMessage, expected_badge: u64)
{
    let expected = if request.badge != expected_badge
    {
        Some(bootstrap_errors::NO_CHILD)
    }
    else if request.label & 0xFFFF != bootstrap::REQUEST
    {
        Some(bootstrap_errors::INVALID)
    }
    else
    {
        None
    };
    assert!(
        request_refusal(request, expected_badge) == expected,
        "a bootstrap request was misjudged"
    );
}

/// [`unpack_named`] reads a named round as [`bootstrap::pack_named`] states
/// its format: byte `i` of `data[0]` the length of name `i`, from 1 to
/// [`bootstrap::NAME_MAX`] for each delivered cap and `0` past them, then
/// the names' bytes, each visible ASCII, 8 to a word little-endian, the rest
/// of the last word zero, in exactly `1 + ceil(total / 8)` words; any other
/// round is `INVALID`. A round it reads names each delivered cap in order,
/// packs back to the same words, and to the same caps with a stand-in for
/// each cap of `0` ([`named_pack_holds`]), and fills a table as
/// [`named_table_holds`] states. A delivered cap of `0`, the handle the
/// kernel delivers for a cap a revoke freed in transfer, is read and named
/// like any other, though no pack makes it.
pub(crate) fn named_round_holds(reply: &IpcMessage)
{
    if let Ok(round) = round_of(reply)
    {
        named_of_round_holds(&round);
    }
}

/// The read of [`named_round_holds`] alone: [`unpack_named`] reads every
/// round as that format states, without the pack back and the table, which
/// [`named_pack_round_trip_holds`] proves for small names.
#[cfg(kani)]
pub(crate) fn named_read_holds(reply: &IpcMessage)
{
    if let Ok(round) = round_of(reply)
    {
        let _ = named_read_of_round(&round);
    }
}

/// A creator's rounds: [`round_holds`] and [`named_round_holds`] on `msg`,
/// and [`named_pack_round_trip_holds`] on its `caps`, each named by a slot
/// of 2 bytes of `word` cut to the length from 0 to 2 that `shape`'s top
/// byte gives it, or by the whole word for a length of 3, so an empty name,
/// which the pack refuses, is reached too.
fn bootstrap_rounds_hold(msg: &IpcMessage, word: u64, shape: u64, caps: &[u64])
{
    round_holds(msg);
    named_round_holds(msg);
    let bytes = word.to_le_bytes();
    let mut names: [&[u8]; MSG_CAP_SLOTS_MAX] = [&[]; MSG_CAP_SLOTS_MAX];
    let mut lengths = byte(shape, 7);
    for (name, slot) in names.iter_mut().zip(bytes.chunks(2))
    {
        *name = slot.get(..usize::from(lengths & 3)).unwrap_or(&bytes);
        lengths >>= 2;
    }
    named_pack_round_trip_holds(names.get(..caps.len()).unwrap_or_default(), caps);
}

/// [`bootstrap::pack_named`] packs `names` and `caps` exactly when they
/// pair one to one, hold at most `MSG_CAP_SLOTS_MAX` entries, every cap is
/// non-zero and every name [`bootstrap::valid_name`]; the round a child
/// receives for a packed round reads back to the same entries in order, as
/// [`named_round_holds`] states the read.
pub(crate) fn named_pack_round_trip_holds(names: &[&[u8]], caps: &[u64])
{
    let valid = names.len() == caps.len()
        && caps.len() <= MSG_CAP_SLOTS_MAX
        && caps.iter().all(|&cap| cap != 0)
        && names.iter().all(|name| bootstrap::valid_name(name));
    let packed = bootstrap::pack_named(names, caps);
    assert!(
        packed.is_some() == valid,
        "a named round was packed or refused wrongly"
    );
    let Some(packed) = packed
    else
    {
        return;
    };
    let mut round = BootstrapRound {
        caps: [0; MSG_CAP_SLOTS_MAX],
        cap_count: packed.caps().len(),
        data: [0; MSG_DATA_WORDS_MAX],
        data_words: packed.data().len(),
        done: true,
    };
    for (dst, &cap) in round.caps.iter_mut().zip(packed.caps())
    {
        *dst = cap;
    }
    for (dst, &word) in round.data.iter_mut().zip(packed.data())
    {
        *dst = word;
    }
    let window = named_read_of_round(&round);
    assert!(
        window.is_some_and(|window| {
            window.len() == names.len()
                && names
                    .iter()
                    .zip(caps)
                    .enumerate()
                    .all(|(i, (&name, &cap))| window.entry(i) == Some((name, cap)))
        }),
        "a packed named round does not read back to its entries"
    );
}

/// [`named_table_holds`] on the window of `names[i]` naming `caps[i]`.
#[cfg(kani)]
pub(crate) fn named_table_of_holds(names: &[&[u8]], caps: &[u64])
{
    if let Some(window) = NamedWindow::of(names, caps)
    {
        named_table_holds(&window, names, caps);
    }
}

/// [`named_round_holds`] on a received `round`.
fn named_of_round_holds(round: &BootstrapRound)
{
    let Some(window) = named_read_of_round(round)
    else
    {
        return;
    };
    let caps = round.caps.get(..round.cap_count).unwrap_or_default();
    let words = round.data.get(..round.data_words).unwrap_or_default();
    let mut names: [&[u8]; MSG_CAP_SLOTS_MAX] = [&[]; MSG_CAP_SLOTS_MAX];
    for (slot, (name, _)) in names.iter_mut().zip(window.entries())
    {
        *slot = name;
    }
    let names = names.get(..window.len()).unwrap_or_default();
    named_pack_holds(names, caps, words);
    named_table_holds(&window, names, caps);
}

/// The read of [`named_round_holds`] on a received `round`: the window
/// [`unpack_named`] reads, checked against the format, or `None` for a
/// round it refuses as malformed.
fn named_read_of_round(round: &BootstrapRound) -> Option<NamedWindow>
{
    let caps = round.caps.get(..round.cap_count).unwrap_or_default();
    let words = round.data.get(..round.data_words).unwrap_or_default();
    let got = unpack_named(round);
    let Some(lengths) = named_lengths(caps, words)
    else
    {
        assert!(
            matches!(got, Err(bootstrap_errors::INVALID)),
            "a malformed named round was read"
        );
        return None;
    };
    assert!(got.is_ok(), "a well-formed named round was refused");
    let window = got.ok()?;
    assert_eq!(
        window.len(),
        caps.len(),
        "a named round's count was misread"
    );
    // Each slot: a delivered cap is named, by a name of its length, and no
    // entry lies past the delivered caps.
    for (i, &len) in lengths.iter().enumerate()
    {
        let read = match (window.entry(i), caps.get(i))
        {
            (Some((name, cap)), Some(&want)) => cap == want && name.len() == len,
            (None, None) => true,
            _ => false,
        };
        assert!(read, "a named round's entry was misread");
    }
    // One pass over the names' bytes: byte `j` is byte `k` of name `entry`.
    let total = lengths
        .iter()
        .fold(0usize, |sum, &len| sum.saturating_add(len));
    let (mut entry, mut k) = (0usize, 0usize);
    for j in 0..total
    {
        let name = window.entry(entry).map_or(&[][..], |(name, _)| name);
        assert!(
            name.get(k) == Some(&named_byte(words, j)),
            "a named round's name was misread"
        );
        k = k.saturating_add(1);
        if k >= name.len()
        {
            entry = entry.saturating_add(1);
            k = 0;
        }
    }
    Some(window)
}

/// [`bootstrap::pack_named`] packs the entries of a named round back to the
/// round's own words, and to its caps with a stand-in for each cap of `0`.
fn named_pack_holds(names: &[&[u8]], caps: &[u64], words: &[u64])
{
    // No pack sends a cap of `0`, which the kernel delivers for a cap freed
    // in transfer, so a stand-in packs in its place: the words do not depend
    // on the caps.
    let mut sent = [0u64; MSG_CAP_SLOTS_MAX];
    for (dst, &cap) in sent.iter_mut().zip(caps)
    {
        *dst = if cap == 0 { 1 } else { cap };
    }
    let sent = sent.get(..caps.len()).unwrap_or_default();
    assert!(
        bootstrap::pack_named(names, sent)
            .is_some_and(|p| same_words(p.caps(), sent) && same_words(p.data(), words)),
        "a named round does not pack back to itself"
    );
}

/// A table of two entries takes a named round's entries in order, the first
/// cap of each name until it is full, and hands every other cap back.
fn named_table_holds(window: &NamedWindow, names: &[&[u8]], caps: &[u64])
{
    let mut table = NameTable::<2>::new();
    let mut handed_back = 0usize;
    table.push(window, |_| handed_back = handed_back.saturating_add(1));
    let mut kept = 0usize;
    for (i, &name) in names.iter().enumerate()
    {
        let first = names.iter().position(|&other| other == name) == Some(i);
        if first && kept < 2
        {
            kept = kept.saturating_add(1);
            assert!(
                table.get(name) == caps.get(i).copied(),
                "a named table lost a name's first cap"
            );
        }
    }
    assert!(
        table.len() == kept && handed_back == caps.len().saturating_sub(kept),
        "a named table kept or handed back the wrong caps"
    );
}

/// The name lengths of a named round with `caps` delivered and `words`
/// valid, by the format [`named_round_holds`] states, or `None` for a
/// round that breaks it.
fn named_lengths(caps: &[u64], words: &[u64]) -> Option<[usize; MSG_CAP_SLOTS_MAX]>
{
    let first = *words.first()?;
    let mut lengths = [0usize; MSG_CAP_SLOTS_MAX];
    let mut total = 0usize;
    for i in 0..8usize
    {
        let len = usize::from(byte(first, i));
        if (i < caps.len()) != (len != 0) || len > bootstrap::NAME_MAX
        {
            return None;
        }
        if let Some(slot) = lengths.get_mut(i)
        {
            *slot = len;
        }
        total = total.saturating_add(len);
    }
    let name_words = words.len().saturating_sub(1);
    if name_words != total.div_ceil(8)
    {
        return None;
    }
    for j in 0..name_words.saturating_mul(8)
    {
        let b = named_byte(words, j);
        let fits = if j < total
        {
            (0x21..=0x7E).contains(&b)
        }
        else
        {
            b == 0
        };
        if !fits
        {
            return None;
        }
    }
    Some(lengths)
}

/// Byte `j` of the names a named round's `words` carry after its length
/// word, little-endian, or `0` past them.
fn named_byte(words: &[u64], j: usize) -> u8
{
    byte(
        words
            .get(1usize.saturating_add(j / 8))
            .copied()
            .unwrap_or(0),
        j % 8,
    )
}

// ── devmgr_client, devmgr_dma_client: the replies of devmgr's calls ────────

/// The replies of devmgr's driver-facing calls: each reads its label
/// against `SUCCESS` (0), refusing with the label otherwise; a class call
/// needs a first cap that is not `0`; a watch takes the ordinals in
/// `data[0]`, a location the PCI word in `data[0]`.
pub(crate) fn devmgr_replies_hold(reply: &IpcMessage)
{
    let ok = reply.label == 0;
    let refusal = reply.label;
    assert!(
        ready_reply(reply)
            == if ok
            {
                Ok(())
            }
            else
            {
                Err(ReadyError::Refused(refusal))
            },
        "a driver-ready reply was misread"
    );
    assert!(
        decline_reply(reply)
            == if ok
            {
                Ok(())
            }
            else
            {
                Err(ClassCallError::Refused(refusal))
            },
        "a decline-restart reply was misread"
    );
    let first_cap = reply.caps().first().copied().unwrap_or(0);
    let cap = if !ok
    {
        Err(ClassCallError::Refused(refusal))
    }
    else if first_cap == 0
    {
        Err(ClassCallError::NoCap)
    }
    else
    {
        Ok(first_cap)
    };
    assert!(
        class_call_cap(reply) == cap,
        "a class call's cap was misread"
    );
    assert!(
        watch_reply(reply)
            == cap.map(|note| ClassWatch {
                note,
                ordinals: word_of(reply, 0),
            }),
        "a watch reply was misread"
    );
    let location = if ok
    {
        PciLocation::from_word(word_of(reply, 0))
            .ok_or(ClassCallError::Refused(devmgr_errors::INVALID_REQUEST))
    }
    else
    {
        Err(ClassCallError::Refused(refusal))
    };
    assert!(
        class_call_location(reply) == location,
        "a location reply was misread"
    );
}

/// [`map_reply`], [`unmap_reply`] and [`faults_reply`] read a `SUCCESS`
/// (0) reply as the device address in `data[0]`, done, or the faults: confined
/// when `data[0]` is `DMA_CONFINED`, the count in `data[1]` and the latest
/// IOVA in `data[2]`; and any other label as devmgr's refusal.
pub(crate) fn dma_replies_hold(reply: &IpcMessage)
{
    let ok = reply.label == 0;
    let dma_refusal = DmaError::Refused(reply.label);
    assert!(
        map_reply(reply)
            == if ok
            {
                Ok(word_of(reply, 0))
            }
            else
            {
                Err(dma_refusal)
            },
        "a DMA map reply was misread"
    );
    assert!(
        unmap_reply(reply) == if ok { Ok(()) } else { Err(dma_refusal) },
        "a DMA unmap reply was misread"
    );
    let faults = DmaFaults {
        confined: word_of(reply, 0) == devmgr_dma_labels::DMA_CONFINED,
        count: word_of(reply, 1),
        last_iova: word_of(reply, 2),
    };
    assert!(
        faults_reply(reply) == if ok { Ok(faults) } else { Err(dma_refusal) },
        "a DMA faults reply was misread"
    );
}

// ── procmgr_debug_client: MAKE_RESIDENT and MAKE_PRIVATE replies ──────────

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

// ── badge: the kind and rights badge layout ────────────────────────────────

/// The width of the identity field, by the layout's own statement
/// (docs/capability-model.md § Kind and rights pattern): bits 0 to 47.
const BADGE_IDENTITY: u64 = (1 << 48) - 1;

/// [`Badge::from_raw`] reads any word as a kind in bits 60 to 63, rights in
/// bits 48 to 59 and an identity in bits 0 to 47, each within its width, and
/// the three fields encode back to the word.
pub(crate) fn badge_holds(raw: u64)
{
    let badge = Badge::from_raw(raw);
    let (kind, rights, identity) = (badge.kind(), badge.rights(), badge.identity());
    assert!(
        kind.code() < 16 && rights.raw() < 1 << 12 && identity <= BADGE_IDENTITY,
        "a badge's field was read past its width"
    );
    assert!(
        u64::from(kind.code()) == raw >> 60
            && u64::from(rights.raw()) == (raw >> 48) & 0xFFF
            && identity == raw & BADGE_IDENTITY,
        "a badge's field was read off its bits"
    );
    assert!(
        Badge::new(kind, rights, identity).map(Badge::raw) == Some(raw),
        "a badge's fields did not encode back to it"
    );
}

/// [`Kind::from_code`] takes exactly the codes below 16, [`Rights::from_raw`]
/// exactly the values below 2^12, and [`Badge::new`] exactly the identities
/// of 48 bits; a badge built of fields it takes holds each at its bits and
/// decodes to them.
pub(crate) fn badge_round_trip_holds(code: u8, raw_rights: u16, identity: u64)
{
    let kind = Kind::from_code(code);
    let rights = Rights::from_raw(raw_rights);
    assert!(
        kind.is_some() == (code < 16) && rights.is_some() == (raw_rights < 1 << 12),
        "a kind code or a rights value was misjudged"
    );
    let (Some(kind), Some(rights)) = (kind, rights)
    else
    {
        return;
    };
    match Badge::new(kind, rights, identity)
    {
        None => assert!(identity > BADGE_IDENTITY, "a 48-bit identity was refused"),
        Some(badge) =>
        {
            assert!(
                identity <= BADGE_IDENTITY
                    && badge.raw()
                        == (u64::from(code) << 60) | (u64::from(raw_rights) << 48) | identity,
                "a badge was encoded off its fields' bits"
            );
            assert!(
                badge.kind() == kind && badge.rights() == rights && badge.identity() == identity,
                "a badge did not decode to the fields it was built of"
            );
        }
    }
}

/// [`Badge::with_identity_bits`] over any word is the badge [`Badge::new`]
/// builds over the word's low 48 bits, with the same kind and rights.
pub(crate) fn badge_identity_bits_hold(code: u8, raw_rights: u16, word: u64)
{
    let (Some(kind), Some(rights)) = (Kind::from_code(code), Rights::from_raw(raw_rights))
    else
    {
        return;
    };
    assert!(
        Some(Badge::with_identity_bits(kind, rights, word))
            == Badge::new(kind, rights, word & BADGE_IDENTITY),
        "a word's bits past the identity field reached the badge"
    );
}

#[cfg(test)]
mod tests
{
    extern crate std;

    use std::vec::Vec;

    use std::string::String;

    use syscall_abi::MSG_CAP_SLOTS_MAX;

    use super::{
        MAX_INPUT, MAX_WORDS, META_WORDS, WORD, byte, ipc_holds, message, padded, word_of,
    };
    use crate::IpcMessage;
    use crate::bootstrap::{self, request_refusal, round_of, unpack_named, unpack_slots};
    use crate::devmgr_client::{class_call_cap, class_call_location, class_name_of};
    use crate::devmgr_dma_client::faults_reply;
    use crate::devmgr_labels::MINT_CLASS_SEND;
    use crate::log_control::{SetRequest, decode_list_reply};
    use crate::log_flush::{self as flush, FlushAnswer};
    use crate::log_query::{HistoryRequest, decode_slots_request, decode_subscribe_request};
    use crate::log_record::Record;
    use crate::memmgr_grant_layout;
    use crate::procmgr_debug_client::{
        Next as ResidentNext, next as resident_next, resident_reply,
    };
    use crate::procmgr_labels::{
        CREATE_ARGV_ENV, CREATE_MEMORY_MAX, READ_VERIFIED_DATA, ReadVerifiedReply,
        ReadVerifiedRequest, create_name, read_verified_name, unpack_child_entry,
        unpack_list_entry,
    };
    use crate::procmgr_snapshot::Header;
    use crate::stop_labels::unpack_candidate;
    use crate::svcmgr_labels::NAME_MAX;
    use crate::vfsd_bootstrap::BootDevice;
    use crate::vfsd_labels::{MINTER_TABLE, MinterRequest, decode_minter};

    /// The checked-in inputs of the fuzz target `ipc` of the `kinds` given
    /// (`seeds`, `regressions`).
    fn fuzz_inputs(kinds: &[&str]) -> Vec<Vec<u8>>
    {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/ipc");
        let mut inputs = Vec::new();
        for kind in kinds
        {
            let Ok(entries) = std::fs::read_dir(dir.join(kind))
            else
            {
                continue;
            };
            for entry in entries
            {
                inputs.push(std::fs::read(entry.unwrap().path()).unwrap());
            }
        }
        inputs
    }

    // Defect caught: a decoder change that breaks its contract on an input
    // the fuzz target once found or started from; `cargo xtask test` replays
    // every checked-in input of fuzz/ipc/ on each change.
    #[test]
    fn every_checked_in_fuzz_input_holds_the_parser_contract()
    {
        let inputs = fuzz_inputs(&["seeds", "regressions"]);
        assert!(!inputs.is_empty(), "no checked-in input under fuzz/ipc");
        for bytes in &inputs
        {
            ipc_holds(bytes);
        }
    }

    // Defect caught: seeds that no longer reach a record with a field or a
    // snapshot header the decoders take, so the search starts from no input
    // of the two byte formats past their first refusals.
    #[test]
    fn the_seeds_reach_a_record_and_a_snapshot_header()
    {
        let inputs = fuzz_inputs(&["seeds"]);
        assert!(
            inputs
                .iter()
                .any(|i| Record::decode(i).is_ok_and(|r| r.fields().count() > 0))
        );
        assert!(inputs.iter().any(|i| Header::decode(i).is_some()));
    }

    // Defect caught: seeds that no longer reach a message one of the
    // decoders of received messages accepts (a version bump leaves every
    // request seed refused at its version word), so the search starts from
    // no input past that decoder's first refusal.
    /// Each seed as the fuzz target reads it: its message and its data words.
    fn seed_messages() -> Vec<(IpcMessage, Vec<u64>)>
    {
        fuzz_inputs(&["seeds"])
            .iter()
            .map(|input| {
                let mut words = [0u64; MAX_WORDS];
                for (word, chunk) in words.iter_mut().zip(input.chunks(WORD))
                {
                    *word = u64::from_le_bytes(padded(chunk));
                }
                let words = words.get(..input.len().div_ceil(WORD)).unwrap_or_default();
                let at = |i: usize| words.get(i).copied().unwrap_or(0);
                let cap_count = usize::from(byte(at(1), 0)) % (MSG_CAP_SLOTS_MAX + 1);
                let caps = words.get(2..).unwrap_or_default();
                let caps = caps.get(..cap_count).unwrap_or(caps);
                let data = words.get(META_WORDS..).unwrap_or_default();
                (message(at(0), caps, data), data.to_vec())
            })
            .collect()
    }

    #[test]
    fn the_seeds_reach_each_message_decoder()
    {
        let messages = seed_messages();
        let reaches =
            |f: &dyn Fn(&IpcMessage, &[u64]) -> bool| messages.iter().any(|(m, d)| f(m, d));
        assert!(reaches(&|m, _| decode_slots_request(m).is_ok()));
        assert!(reaches(&|m, _| HistoryRequest::decode(m).is_ok()));
        assert!(reaches(&|m, _| matches!(
            crate::log_query::SlotIdentity::decode(m),
            Some(crate::log_query::SlotIdentity::Recorded { .. })
        )));
        assert!(reaches(&|m, _| SetRequest::decode(m)
            .is_ok_and(|r| !r.name.is_empty() && !r.settings.is_empty())));
        assert!(reaches(
            &|m, _| decode_list_reply(m).is_ok_and(|r| r.is_some())
        ));
        assert!(reaches(&|m, _| flush::decode_request(m)
            .is_ok_and(
                |r| r.token == Some(word_of(m, 2)) && r.kind == flush::Flush::OrderlyEnd
            )));
        assert!(reaches(&|m, _| flush::decode_request(m)
            .is_ok_and(
                |r| r.token == Some(word_of(m, 2)) && r.kind == flush::Flush::Resume
            )));
        assert!(reaches(&|m, _| matches!(
            FlushAnswer::decode(m),
            Ok(FlushAnswer::Pending { .. })
        )));
        assert!(reaches(&|m, _| m.label & CREATE_ARGV_ENV != 0
            && m.label & CREATE_MEMORY_MAX != 0
            && create_name(m).is_some()));
        assert!(reaches(&|m, _| read_verified_name(m).is_some()));
        assert!(reaches(
            &|m, _| ReadVerifiedRequest::decode(m).is_some_and(|r| r.role == READ_VERIFIED_DATA)
        ));
        assert!(reaches(&|_, d| ReadVerifiedReply::decode(d).is_some()));
        assert!(reaches(
            &|m, _| m.label == MINT_CLASS_SEND && class_name_of(m, 2).is_some()
        ));
        assert!(reaches(&|m, _| memmgr_grant_layout(m).is_some()));
        assert!(reaches(&|m, _| round_of(m).is_ok_and(|r| r.done
            && r.cap_count == 1
            && unpack_slots(&r).is_ok())));
        assert!(reaches(
            &|m, _| m.label == bootstrap::REQUEST && request_refusal(m, 0).is_none()
        ));
        assert!(reaches(
            &|m, _| round_of(m).is_ok_and(|r| unpack_named(&r).is_ok_and(|w| w.len() == 2))
        ));
        assert!(reaches(&|m, _| class_call_cap(m).is_ok()
            && class_call_location(m).is_ok()
            && faults_reply(m).is_ok_and(|f| f.confined)));
        assert!(reaches(&|m, _| resident_reply(m).is_some_and(|step| {
            resident_next(word_of(m, 3), word_of(m, 4), step, 0)
                == ResidentNext::Pause(step.reached)
        })));
        assert!(reaches(&|_, d| BootDevice::from_words(d)
            .is_some_and(|b| b.esp.is_some() && b.location.is_some())));
        assert!(reaches(&|_, d| unpack_candidate(d, 0).is_some()));
        assert!(reaches(&|m, _| super::InterruptRequest::decode(m).is_some()));
        assert!(reaches(&|m, _| super::ExitAsRequest::decode(m).is_some()));
        assert!(reaches(
            &|m, _| super::TakenEvents::decode(m).is_some_and(|taken| taken.codes().len() > 1)
        ));
        // A session-minter request on the minter's badge, as
        // `request_gates_hold` checks it.
        assert!(reaches(&|m, _| {
            let badged = IpcMessage {
                badge: crate::vfsd_labels::SESSION_MINTER_BADGE,
                ..*m
            };
            crate::gate::gate_with(&MINTER_TABLE, &badged, |_| {})
                .ok()
                .and_then(|admitted| decode_minter(&admitted).ok())
                .is_some_and(|(_, request)| matches!(request, MinterRequest::Open { .. }))
        }));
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

    // Defect caught: seeds that no longer reach logd's session decoders (an
    // OPEN_SESSION, one with a read scope naming owners, a RESET_SESSIONS, a
    // session endpoint's END_SESSION, stream bytes and a reader's request, a
    // QUERY_ORIGIN request), so the search starts from no input past their
    // gate or version word.
    #[test]
    fn the_seeds_reach_logds_session_decoders()
    {
        let messages = seed_messages();
        let reaches =
            |f: &dyn Fn(&IpcMessage, &[u64]) -> bool| messages.iter().any(|(m, d)| f(m, d));
        // logd's session-minter requests and a session endpoint's messages,
        // as `request_gates_hold` checks them.
        let log_minter = |m: &IpcMessage| {
            let badged = IpcMessage {
                badge: crate::log_labels::SESSION_MINTER_BADGE,
                ..*m
            };
            crate::gate::gate_with(&crate::log_labels::MINTER_TABLE, &badged, |_| {})
                .ok()
                .and_then(|admitted| crate::log_labels::decode_minter(&admitted).ok())
                .map(|(_, request)| request)
        };
        assert!(reaches(&|m, _| matches!(
            log_minter(m),
            Some(crate::log_labels::MinterRequest::Open(_))
        )));
        assert!(reaches(&|m, _| matches!(
            log_minter(m),
            Some(crate::log_labels::MinterRequest::Open(open))
                if open.scope.system && open.scope.owners().len() > 1
        )));
        assert!(reaches(&|m, _| {
            let badged = IpcMessage {
                badge: crate::log_labels::READER_BADGE,
                ..*m
            };
            crate::gate::gate_with(&crate::log_labels::SESSION_TABLE, &badged, |_| {})
                .is_ok_and(|admitted| admitted.op() == crate::log_labels::SessionOp::History)
        }));
        assert!(reaches(
            &|m, _| log_minter(m) == Some(crate::log_labels::MinterRequest::Reset)
        ));
        assert!(reaches(&|m, _| {
            let badged = IpcMessage {
                badge: crate::log_labels::END_BADGE,
                ..*m
            };
            crate::gate::gate_with(&crate::log_labels::SESSION_TABLE, &badged, |_| {})
                .is_ok_and(|admitted| admitted.op() == crate::log_labels::SessionOp::End)
        }));
        assert!(reaches(&|m, _| {
            crate::gate::gate_with(&crate::log_labels::SESSION_TABLE, m, |_| {})
                .is_ok_and(|admitted| admitted.op() == crate::log_labels::SessionOp::Bytes)
        }));
        assert!(reaches(
            &|m, _| crate::log_query::decode_origin_request(m).is_ok()
        ));
        // A crash report's stream and CRASH_ORIGIN, admitted on its badge,
        // which `request_gates_hold` reads from `data[0]`.
        let crash_op = |m: &IpcMessage| {
            let badged = IpcMessage {
                badge: m.word(0),
                ..*m
            };
            crate::gate::gate_with(&crate::log_labels::SESSION_TABLE, &badged, |_| {})
                .ok()
                .filter(|_| crate::log_labels::is_crash_report(badged.badge))
                .map(|admitted| admitted.op())
        };
        assert!(reaches(
            &|m, _| crash_op(m) == Some(crate::log_labels::SessionOp::Bytes)
        ));
        assert!(reaches(
            &|m, _| crash_op(m) == Some(crate::log_labels::SessionOp::CrashOrigin)
        ));
        assert!(reaches(&|m, _| {
            crate::log_query::crash_origin(m).is_some_and(|origin| {
                matches!(origin, crate::log_query::CrashOrigin::Session { .. })
            })
        }));
    }

    // Defect caught: seeds that no longer reach a sender-identity request
    // admitted on the death-queue authority, so the search starts from no
    // input past the row's right check.
    #[test]
    fn the_seeds_reach_the_sender_identity_row()
    {
        let reached = named_seeds().iter().any(|(_, bytes)| {
            let msg = input_message(bytes);
            let msg = IpcMessage {
                badge: word_of(&msg, 0),
                ..msg
            };
            crate::gate::gate_with(&crate::procmgr_labels::APP_TABLE, &msg, |_| {})
                .is_ok_and(|admitted| admitted.op() == crate::procmgr_labels::AppOp::QuerySender)
        });
        assert!(reached);
    }

    // Defect caught: seeds that no longer reach a CRASH_REPORTER admitted on
    // the debug authority, so the search starts from no input past the row's
    // right check.
    #[test]
    fn the_seeds_reach_the_crash_reporter_row()
    {
        let reached = named_seeds().iter().any(|(_, bytes)| {
            let msg = input_message(bytes);
            let msg = IpcMessage {
                badge: word_of(&msg, 0),
                ..msg
            };
            crate::gate::gate_with(&crate::procmgr_labels::APP_TABLE, &msg, |_| {})
                .is_ok_and(|admitted| admitted.op() == crate::procmgr_labels::AppOp::CrashReporter)
        });
        assert!(reached);
    }

    // Defect caught: seeds that no longer reach a create admitted on a
    // session creator, through either table that serves one, so the search
    // starts from no input past the gate's kind check there.
    #[test]
    fn the_seeds_reach_the_session_creator_rows()
    {
        let creator = crate::procmgr_labels::SESSION_CREATOR.code();
        // `request_gates_hold` reads the badge from `data[0]`.
        let messages: Vec<IpcMessage> = named_seeds()
            .iter()
            .map(|(_, bytes)| {
                let msg = input_message(bytes);
                IpcMessage {
                    badge: word_of(&msg, 0),
                    ..msg
                }
            })
            .collect();
        assert!(messages.iter().any(|m| {
            crate::gate::gate_with(&crate::procmgr_labels::HANDLE_TABLE, m, |_| {})
                .is_ok_and(|admitted| admitted.kind().code() == creator)
        }));
        assert!(messages.iter().any(|m| {
            crate::gate::gate_with(&crate::procmgr_labels::APP_TABLE, m, |_| {})
                .is_ok_and(|admitted| admitted.kind().code() == creator)
        }));
        // A create whose creator endpoint serves named rounds, on each table.
        let named = crate::procmgr_labels::CREATE_CREATOR_NAMED;
        assert!(messages.iter().any(|m| {
            m.label & named != 0
                && crate::gate::gate_with(&crate::procmgr_labels::HANDLE_TABLE, m, |_| {})
                    .is_ok_and(|admitted| admitted.kind().code() == creator)
        }));
        assert!(messages.iter().any(|m| {
            m.label & named != 0
                && crate::gate::gate_with(&crate::procmgr_labels::APP_TABLE, m, |_| {})
                    .is_ok_and(|admitted| admitted.kind().code() == creator)
        }));
    }

    // Defect caught: seeds that no longer reach a coarse pool-status reply
    // that reads back, or a register flags word minting the pool-status
    // right, so the search starts from neither past the form checks.
    #[test]
    fn the_seeds_reach_a_coarse_reply_and_the_pool_status_flag()
    {
        use crate::memmgr_labels::{POOL_STATUS, decode_pressure, register_rights};
        let messages: Vec<IpcMessage> = named_seeds()
            .iter()
            .map(|(_, bytes)| input_message(bytes))
            .collect();
        assert!(
            messages
                .iter()
                .any(|m| decode_pressure(m.words()).is_some_and(|p| p.draw_open))
        );
        assert!(
            messages.iter().any(|m| {
                register_rights(word_of(m, 0)).is_some_and(|r| r.contains(POOL_STATUS))
            })
        );
    }

    // Defect caught: seeds that no longer reach the launcher's
    // START_PROCESS row with the two words of a spawner's numbers, or the
    // decoder's read of two numbers, so the search starts from no numbered
    // start the row admits or none past the numbers' form.
    #[test]
    fn the_seeds_reach_a_numbered_start()
    {
        use crate::procmgr_labels::{HANDLE_TABLE, LAUNCHER_HANDLE, START_PROCESS};
        let launcher = LAUNCHER_HANDLE.code();
        // `request_gates_hold` reads the badge from `data[0]`.
        assert!(named_seeds().iter().any(|(_, bytes)| {
            let msg = input_message(bytes);
            let msg = IpcMessage {
                badge: word_of(&msg, 0),
                ..msg
            };
            msg.label == START_PROCESS
                && msg.words().len() == 2
                && crate::gate::gate_with(&HANDLE_TABLE, &msg, |_| {})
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

    // Defect caught: no seed that reaches the row of sessiond's resolve
    // endpoint, so the search starts from no input its gate admits.
    #[test]
    fn the_seeds_reach_the_resolve_row()
    {
        assert!(named_seeds().iter().any(|(_, bytes)| {
            let msg = input_message(bytes);
            // `ipc_holds` reads an absent `data[0]` as badge 0.
            let msg = IpcMessage {
                badge: word_of(&msg, 0),
                ..msg
            };
            crate::gate::gate_with(&crate::sessiond_labels::RESOLVE_TABLE, &msg, |_| {}).is_ok()
        }));
    }

    // Defect caught: seeds that no longer reach the view installer's row of
    // INSTALL_VIEW, or the session creator's row of MINT_VIEW_INSTALLER past
    // its kind and right, so the search starts from no input the rows admit.
    #[test]
    fn the_seeds_reach_the_view_installer_rows()
    {
        use crate::gate::Refusal;
        use crate::procmgr_labels::{HANDLE_TABLE, HandleOp, InstallRound, MINT_VIEW_INSTALLER};
        // `request_gates_hold` reads the badge from `data[0]`.
        let messages: Vec<IpcMessage> = named_seeds()
            .iter()
            .map(|(_, bytes)| {
                let msg = input_message(bytes);
                IpcMessage {
                    badge: word_of(&msg, 0),
                    ..msg
                }
            })
            .collect();
        assert!(messages.iter().any(|m| {
            crate::gate::gate_with(&HANDLE_TABLE, m, |_| {})
                .is_ok_and(|admitted| admitted.op() == HandleOp::InstallView)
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
                && crate::gate::gate_with(&HANDLE_TABLE, m, |_| {})
                    .is_err_and(|refused| refused.refusal() == Refusal::WordCount)
        }));
    }

    // Defect caught: seeds that no longer reach the rows of CONFIGURE_TREE,
    // LIST_JOBS and DESTROY_JOB past their kind and right, nor the decoders
    // behind them, so the search starts from no input they admit.
    #[test]
    fn the_seeds_reach_the_job_rows_and_decoders()
    {
        use crate::procmgr_labels::{
            HANDLE_TABLE, HandleOp, LogSource, OBSERVE, OBSERVE_CAUSE_JOB_ENDED, ObserveRequest,
            ObserverEvent, TreeRound, list_jobs_after, unpack_job_entry,
        };
        let seeds: Vec<IpcMessage> = named_seeds()
            .iter()
            .map(|(_, bytes)| input_message(bytes))
            .collect();
        // `request_gates_hold` reads the badge from `data[0]`.
        let badged = |m: &IpcMessage| IpcMessage {
            badge: word_of(m, 0),
            ..*m
        };
        for op in [
            HandleOp::ConfigureTree,
            HandleOp::ListJobs,
            HandleOp::DestroyJob,
        ]
        {
            assert!(
                seeds.iter().any(|m| {
                    crate::gate::gate_with(&HANDLE_TABLE, &badged(m), |_| {})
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
            HANDLE_TABLE, HandleOp, OpenIndexReply, OpenIndexRequest, ReadMemberRequest,
            TREE_CREATOR, TRUST_EXTEND, VERIFIED_INDEX,
        };
        let seeds: Vec<IpcMessage> = named_seeds()
            .iter()
            .map(|(_, bytes)| input_message(bytes))
            .collect();
        // `request_gates_hold` reads the badge from `data[0]`.
        let badged = |m: &IpcMessage| IpcMessage {
            badge: word_of(m, 0),
            ..*m
        };
        for op in [
            HandleOp::OpenIndex,
            HandleOp::ReadMember,
            HandleOp::TrustExtend,
        ]
        {
            assert!(
                seeds.iter().any(|m| {
                    crate::gate::gate_with(&HANDLE_TABLE, &badged(m), |_| {})
                        .is_ok_and(|admitted| admitted.op() == op)
                }),
                "no seed reaches {op:?}"
            );
        }
        // CLOSE_INDEX and RELEASE_TREE_CREATOR carry no data word, so no
        // seed's `data[0]` is the badge of a handle of their kind: each is
        // admitted on the badge of its kind, as the table's rows say.
        for (op, kind) in [
            (HandleOp::CloseIndex, VERIFIED_INDEX),
            (HandleOp::ReleaseTreeCreator, TREE_CREATOR),
        ]
        {
            assert!(
                seeds.iter().any(|m| {
                    let m = IpcMessage {
                        badge: (u64::from(kind.code()) << 60) | 5,
                        ..*m
                    };
                    crate::gate::gate_with(&HANDLE_TABLE, &m, |_| {})
                        .is_ok_and(|admitted| admitted.op() == op)
                }),
                "no seed reaches {op:?}"
            );
        }
        // A tree creator is never served TRUST_EXTEND.
        assert!(seeds.iter().any(|m| {
            m.label == TRUST_EXTEND
                && word_of(m, 0) >> 60 == u64::from(TREE_CREATOR.code())
                && crate::gate::gate_with(&HANDLE_TABLE, &badged(m), |_| {})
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

    // Defect caught: seeds that no longer reach the view service's
    // INHERIT_VIEW decoder on a job badge, with and without a working
    // directory, so the search starts from no input it reads.
    #[test]
    fn the_seeds_reach_the_inherit_view_row()
    {
        use crate::viewd_labels::{TABLE, ViewOp, decode_inherit};
        let inherits = |m: &IpcMessage, cwd: bool| {
            let m = IpcMessage {
                badge: crate::property::viewd_job_badge(),
                ..*m
            };
            crate::gate::gate_with(&TABLE, &m, |_| {}).is_ok_and(|admitted| {
                admitted.op() == ViewOp::InheritView
                    && decode_inherit(&admitted).is_ok_and(|read| read.is_some() == cwd)
            })
        };
        let seeds: Vec<IpcMessage> = named_seeds()
            .iter()
            .map(|(_, bytes)| input_message(bytes))
            .collect();
        assert!(seeds.iter().any(|m| inherits(m, false)));
        assert!(seeds.iter().any(|m| inherits(m, true)));
    }

    // Defect caught: seeds that no longer reach an INIT naming the session's
    // image grants, so the search starts from no input that reads them.
    #[test]
    fn the_seeds_reach_an_init_with_image_grants()
    {
        use crate::viewd_labels::{SESSIOND_BADGE, TABLE, decode_init};
        let reads_grants = |m: &IpcMessage| {
            let m = IpcMessage {
                badge: SESSIOND_BADGE,
                ..*m
            };
            crate::gate::gate_with(&TABLE, &m, |_| {}).is_ok_and(|admitted| {
                decode_init(&admitted).is_ok_and(|request| request.grants.is_some())
            })
        };
        assert!(
            named_seeds()
                .iter()
                .any(|(_, bytes)| reads_grants(&input_message(bytes)))
        );
    }

    // Defect caught: no seed reaching an INIT that names both the image
    // grants and the machine grants' ceiling, so the search starts from no
    // input that reads the second digest.
    #[test]
    fn the_seeds_reach_an_init_with_machine_grants()
    {
        use crate::viewd_labels::{SESSIOND_BADGE, TABLE, decode_init};
        let reads_both = |m: &IpcMessage| {
            let m = IpcMessage {
                badge: SESSIOND_BADGE,
                ..*m
            };
            crate::gate::gate_with(&TABLE, &m, |_| {}).is_ok_and(|admitted| {
                decode_init(&admitted).is_ok_and(|request| {
                    request
                        .grants
                        .is_some_and(|g| g.image.is_some() && g.ceiling.is_some())
                })
            })
        };
        assert!(
            named_seeds()
                .iter()
                .any(|(_, bytes)| reads_both(&input_message(bytes)))
        );
    }

    // Defect caught: seeds that no longer reach the view service's INIT,
    // RESOLVE_COMMAND, RESOLVE_APP, JOB_BADGE, LAUNCH_VIEW and ADOPT_LEADER
    // decoders on their kinds, a node cap's row, or its answers, so the
    // search starts from no input they read.
    #[test]
    fn the_seeds_reach_the_view_service_rows_and_decoders()
    {
        use crate::viewd_labels::{
            InitAnswer, LEADER_RESOLVER_BADGE, RESOLVER_BADGE, ResolveAnswer, SESSIOND_BADGE,
            TABLE, VOLUME_PLACER_BADGE, ViewOp, decode_add_volume, decode_adopt, decode_inherit,
            decode_init, decode_launch, decode_named_caps, decode_paths, decode_referrals,
            decode_resolve, decode_resolve_app, decode_spaces, decode_ticket,
        };
        let seeds: Vec<IpcMessage> = named_seeds()
            .iter()
            .map(|(_, bytes)| input_message(bytes))
            .collect();
        let admitted = |m: &IpcMessage, badge: u64, op: ViewOp| {
            let m = IpcMessage { badge, ..*m };
            crate::gate::gate_with(&TABLE, &m, |_| {}).is_ok_and(|admitted| {
                admitted.op() == op
                    && match op
                    {
                        ViewOp::Init => decode_init(&admitted).is_ok(),
                        ViewOp::Resolve | ViewOp::ResolveInJob => decode_resolve(&admitted).is_ok(),
                        ViewOp::ResolveApp | ViewOp::ResolveAppInJob =>
                        {
                            decode_resolve_app(&admitted).is_ok()
                        }
                        ViewOp::JobBadge => decode_paths(&admitted).is_ok(),
                        ViewOp::LaunchView => decode_launch(&admitted).is_ok(),
                        ViewOp::AdoptLeader => decode_adopt(&admitted).is_ok(),
                        ViewOp::InheritView => decode_inherit(&admitted).is_ok(),
                        ViewOp::Referrals => decode_referrals(&admitted).is_ok(),
                        ViewOp::Ticket => decode_ticket(&admitted).signal.is_some(),
                        ViewOp::AddVolume => decode_add_volume(&admitted).is_ok(),
                        ViewOp::NamedCaps => decode_named_caps(&admitted).is_ok(),
                        ViewOp::Spaces => decode_spaces(&admitted).is_ok(),
                        ViewOp::VolumePlacer
                        | ViewOp::Lookup
                        | ViewOp::Stat
                        | ViewOp::Readdir
                        | ViewOp::Forward => true,
                    }
            })
        };
        for (badge, op) in [
            (SESSIOND_BADGE, ViewOp::Init),
            (RESOLVER_BADGE, ViewOp::Resolve),
            (RESOLVER_BADGE, ViewOp::ResolveApp),
            (LEADER_RESOLVER_BADGE, ViewOp::JobBadge),
            (crate::property::viewd_job_badge(), ViewOp::LaunchView),
            (SESSIOND_BADGE, ViewOp::AdoptLeader),
            (LEADER_RESOLVER_BADGE, ViewOp::VolumePlacer),
            (VOLUME_PLACER_BADGE, ViewOp::AddVolume),
            (SESSIOND_BADGE, ViewOp::Spaces),
        ]
        {
            assert!(seeds.iter().any(|m| admitted(m, badge, op)), "{op:?}");
        }
        // An INIT that names several sets and no machine set, so its set
        // paths are read.
        assert!(seeds.iter().any(|m| {
            let m = IpcMessage {
                badge: SESSIOND_BADGE,
                ..*m
            };
            crate::gate::gate_with(&TABLE, &m, |_| {}).is_ok_and(|admitted| {
                admitted.op() == ViewOp::Init
                    && decode_init(&admitted)
                        .is_ok_and(|init| init.sets().count() >= 2 && init.machine.is_none())
            })
        }));
        // A launch naming a working directory.
        assert!(seeds.iter().any(|m| {
            let m = IpcMessage {
                badge: crate::property::viewd_job_badge(),
                ..*m
            };
            crate::gate::gate_with(&TABLE, &m, |_| {}).is_ok_and(|admitted| {
                admitted.op() == ViewOp::LaunchView
                    && decode_launch(&admitted).is_ok_and(|launch| launch.cwd.is_some())
            })
        }));
        // `request_gates_hold` reads the badge from `data[0]`.
        assert!(
            seeds
                .iter()
                .any(|m| admitted(m, word_of(m, 0), ViewOp::Lookup))
        );
        assert!(
            seeds
                .iter()
                .any(|m| ResolveAnswer::from_reply(m).is_some_and(|a| a.interpreted))
        );
        assert!(seeds.iter().any(|m| InitAnswer::from_reply(m).is_some()));
    }

    // Defect caught: seeds that no longer reach a resolve on a job badge's
    // rows, a RESOLVE_APP naming an entry by its executable, or a
    // LAUNCH_VIEW granting the entry's asks, so the search starts from no
    // input that reads them.
    #[test]
    fn the_seeds_reach_the_job_resolves_and_the_launch_asks()
    {
        use crate::viewd_labels::{
            EntryBy, RESOLVER_BADGE, TABLE, ViewOp, decode_launch, decode_resolve,
            decode_resolve_app,
        };
        let seeds: Vec<IpcMessage> = named_seeds()
            .iter()
            .map(|(_, bytes)| input_message(bytes))
            .collect();
        let reads = |badge: u64, read: &dyn Fn(&crate::gate::Admitted<'_, ViewOp>) -> bool| {
            seeds.iter().any(|m| {
                let m = IpcMessage { badge, ..*m };
                crate::gate::gate_with(&TABLE, &m, |_| {}).is_ok_and(|admitted| read(&admitted))
            })
        };
        let job = crate::property::viewd_job_badge();
        assert!(reads(job, &|admitted| admitted.op()
            == ViewOp::ResolveInJob
            && decode_resolve(admitted).is_ok()));
        assert!(reads(job, &|admitted| admitted.op()
            == ViewOp::ResolveAppInJob
            && decode_resolve_app(admitted).is_ok()));
        assert!(reads(RESOLVER_BADGE, &|admitted| {
            admitted.op() == ViewOp::ResolveApp
                && matches!(decode_resolve_app(admitted), Ok((_, EntryBy::Exec(_))))
        }));
        assert!(reads(job, &|admitted| {
            admitted.op() == ViewOp::LaunchView
                && decode_launch(admitted).is_ok_and(|launch| launch.asks)
        }));
    }

    // Defect caught: a referral answer's round trip that compared the names
    // it read back by address, which no valid answer passes.
    #[test]
    fn a_referral_answer_round_trip_holds_on_valid_and_refused_answers()
    {
        use super::viewd_referral_answer_round_trip_holds as holds;
        use crate::viewd_labels::REFERRED_FILES;
        let files = REFERRED_FILES;
        holds(1, (files, 0), b"app", b"e");
        holds(u64::MAX, (0, files), b"test.seraph.asks.files", b"files");
        holds(7, (files, 0), b"a", b"two-words");
        holds(0, (files, 0), b"app", b"e");
        holds(1, (0, 0), b"app", b"e");
        holds(1, (files, files), b"app", b"e");
        holds(1, (files, 0), b"", b"e");
    }

    // Defect caught: an ADD_VOLUME round trip that compared the name it read
    // back by address, or that built a message of an empty or overlong name.
    #[test]
    fn an_add_volume_round_trip_holds_on_valid_and_refused_names()
    {
        use super::viewd_add_volume_round_trip_holds as holds;
        use crate::viewd_labels::VOLUME_NAME_MAX;
        holds(b"m", 9);
        holds(b"media-card", u64::MAX);
        holds(&[b'v'; VOLUME_NAME_MAX], 0);
        holds(b"", 9);
        holds(&[b'v'; VOLUME_NAME_MAX + 1], 9);
    }

    // Defect caught: seeds that no longer reach the view service's REFERRALS
    // decoder on the verb that reads and the verb that takes a cap, its
    // TICKET decoder with a signal, or the two replies of a referral, so the
    // search starts from no input they read.
    #[test]
    fn the_seeds_reach_the_referral_rows_and_decoders()
    {
        use crate::viewd_labels::{
            LEADER_RESOLVER_BADGE, ReferralAnswer, ReferralsRequest, TABLE, ViewOp,
            decode_referrals, decode_ticket, pending_ticket,
        };
        let seeds: Vec<IpcMessage> = named_seeds()
            .iter()
            .map(|(_, bytes)| input_message(bytes))
            .collect();
        for verb in [
            crate::viewd_labels::REFERRAL_NEXT,
            crate::viewd_labels::REFERRAL_WATCH,
        ]
        {
            assert!(seeds.iter().any(|m| {
                let m = IpcMessage {
                    badge: LEADER_RESOLVER_BADGE,
                    ..*m
                };
                crate::gate::gate_with(&TABLE, &m, |_| {}).is_ok_and(|admitted| {
                    admitted.op() == ViewOp::Referrals
                        && decode_referrals(&admitted).is_ok_and(|request| {
                            matches!(
                                (request, verb),
                                (
                                    ReferralsRequest::Next { .. },
                                    crate::viewd_labels::REFERRAL_NEXT
                                ) | (
                                    ReferralsRequest::Watch { .. },
                                    crate::viewd_labels::REFERRAL_WATCH
                                )
                            )
                        })
                })
            }));
        }
        assert!(seeds.iter().any(|m| {
            let m = IpcMessage {
                badge: crate::property::viewd_job_badge(),
                ..*m
            };
            crate::gate::gate_with(&TABLE, &m, |_| {}).is_ok_and(|admitted| {
                admitted.op() == ViewOp::Ticket && decode_ticket(&admitted).signal.is_some()
            })
        }));
        assert!(
            seeds
                .iter()
                .any(|m| ReferralAnswer::from_reply(m).is_some())
        );
        assert!(seeds.iter().any(|m| pending_ticket(m).is_some()));
    }

    /// The seeds of the fuzz target `ipc`, each with its file name.
    fn named_seeds() -> Vec<(String, Vec<u8>)>
    {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/ipc/seeds");
        std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| {
                let path = entry.unwrap().path();
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                (name, std::fs::read(&path).unwrap())
            })
            .collect()
    }

    /// The message the fuzz target reads `input` as ([`ipc_holds`]): its
    /// label, the capabilities its shape word counts, and its data words.
    fn input_message(input: &[u8]) -> IpcMessage
    {
        let input = input.get(..MAX_INPUT).unwrap_or(input);
        let words: Vec<u64> = input
            .chunks(WORD)
            .map(|chunk| u64::from_le_bytes(padded(chunk)))
            .collect();
        let shape = words.get(1).copied().unwrap_or(0);
        let cap_count = usize::from(byte(shape, 0)) % (MSG_CAP_SLOTS_MAX + 1);
        let caps = words.get(2..).unwrap_or_default();
        let caps = caps.get(..cap_count).unwrap_or(caps);
        let data = words.get(META_WORDS..).unwrap_or_default();
        message(words.first().copied().unwrap_or(0), caps, data)
    }

    /// The prefixes of the file names of the seeds written for logd's query
    /// requests, each of which carries `LOG_LABELS_VERSION` in `data[0]`, in
    /// the order [`request_decoded`] reads them.
    const REQUEST_PREFIXES: [&str; 6] = [
        "slots-request",
        "history-request",
        "subscribe-request",
        "origin-request",
        "slot-identity-request",
        "crash-origin-request",
    ];

    /// The outcome of the decoder of the request a seed named `name` was
    /// written for, or `None` for a seed of no logd query request.
    fn request_decoded(name: &str, msg: &IpcMessage) -> Option<Result<(), u64>>
    {
        let [
            slots,
            history,
            subscribe,
            origin,
            slot_identity,
            crash_origin,
        ] = REQUEST_PREFIXES;
        if name.starts_with(slots)
        {
            Some(decode_slots_request(msg).map(drop))
        }
        else if name.starts_with(history)
        {
            Some(HistoryRequest::decode(msg).map(drop))
        }
        else if name.starts_with(subscribe)
        {
            Some(decode_subscribe_request(msg).map(drop))
        }
        else if name.starts_with(origin)
        {
            Some(crate::log_query::decode_origin_request(msg).map(drop))
        }
        else if name.starts_with(slot_identity)
        {
            Some(crate::log_query::decode_slot_identity_request(msg).map(drop))
        }
        else if name.starts_with(crash_origin)
        {
            Some(crate::log_query::decode_crash_origin_request(msg))
        }
        else
        {
            None
        }
    }

    // Defect caught: a bump of `LOG_LABELS_VERSION` that left a request seed
    // on the old version, so the search started from the version refusal
    // and never from the request paths the seed was written for.
    #[test]
    fn every_log_query_request_seed_is_decoded()
    {
        let mut decoded = [0usize; REQUEST_PREFIXES.len()];
        for (name, bytes) in named_seeds()
        {
            let msg = input_message(&bytes);
            if let Some(outcome) = request_decoded(&name, &msg)
            {
                assert_eq!(
                    outcome,
                    Ok(()),
                    "seed {name} is refused by its request's decoder"
                );
                for (count, prefix) in decoded.iter_mut().zip(REQUEST_PREFIXES)
                {
                    *count += usize::from(name.starts_with(prefix));
                }
            }
        }
        let [slots, history, _, origin, slot_identity, crash_origin] = decoded;
        assert!(
            slots > 0 && history > 0 && origin > 0 && slot_identity > 0 && crash_origin > 0,
            "no seed of a slots, a history, an origin, a slot identity or a crash origin \
             request: {decoded:?}"
        );
    }
}
