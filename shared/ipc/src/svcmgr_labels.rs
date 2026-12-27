// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/svcmgr_labels.rs

//! IPC labels for the service manager (`svcmgr`).
//!
//! svcmgr serves two endpoints, each through the request gate
//! ([`crate::gate`]) and a table of its own: its service endpoint by
//! [`TABLE`], and its stop endpoint, on which it is the service class's stop
//! source and lists the other sources, by [`STOP_TABLE`]. A table holds each
//! label's badge kind, right, data words and capabilities, and the gate refuses
//! any other request, the other endpoint's labels among them, with
//! [`crate::gate::REQUEST_REFUSED`], deleting its capabilities. The refusals a
//! label's own documentation names are svcmgr's, of a request the gate
//! admitted.

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines functions, imports the prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::badge::{Badge, Kind, Rights};
use crate::gate::{BadgeLayout, Count, Need, Row, Table, WHOLE_LABEL};
use crate::stop_labels;

/// The one name limit of the svcmgr protocol, in bytes: a service name
/// (a `.svc` file's stem and a `SUBSTRATE` round's name), a published
/// registry name, and a `PUBLISH_ENDPOINT` / `QUERY_ENDPOINT` name. Set
/// by the encoding, not by a pool: [`NAME_WORDS`] words beside the label
/// and the round header fit one message with room to spare, and every
/// holder stores a name at its own length or in one per-entry buffer.
/// The longest name in use is 15 bytes.
pub const NAME_MAX: usize = 64;

/// Data words a [`NAME_MAX`]-byte name occupies, packed by
/// [`pack_name`].
pub const NAME_WORDS: usize = NAME_MAX.div_ceil(8);

const _: () = core::assert!(NAME_WORDS + 2 <= super::MSG_DATA_WORDS_MAX);

/// Pack `name` into data words (byte `i` occupies bits `(i%8)*8..` of
/// word `i/8`), overwriting all of `out`, the encoding every svcmgr name
/// rides in. Returns the number of words used, or `None` (leaving `out`
/// zeroed) when `name` is longer than [`NAME_MAX`]; [`unpack_name`] is
/// its inverse.
#[must_use]
pub fn pack_name(name: &[u8], out: &mut [u64; NAME_WORDS]) -> Option<usize>
{
    *out = [0; NAME_WORDS];
    if name.len() > NAME_MAX
    {
        return None;
    }
    for (word, chunk) in out.iter_mut().zip(name.chunks(8))
    {
        *word = u64::from_le_bytes(crate::padded_word(chunk));
    }
    Some(name.len().div_ceil(8))
}

/// Unpack a `len`-byte name from `words` as [`pack_name`] packed it,
/// returning the name zero-padded to [`NAME_MAX`]. `None` when `len` is 0
/// or over [`NAME_MAX`], or `words` holds fewer than its words; the name
/// is wire input, so nothing is read past either bound.
#[must_use]
pub fn unpack_name(words: &[u64], len: usize) -> Option<[u8; NAME_MAX]>
{
    if len == 0 || len > NAME_MAX || words.len() < len.div_ceil(8)
    {
        return None;
    }
    let mut out = [0u8; NAME_MAX];
    for (chunk, word) in out.get_mut(..len)?.chunks_mut(8).zip(words)
    {
        for (byte, src) in chunk.iter_mut().zip(word.to_le_bytes())
        {
            *byte = src;
        }
    }
    Some(out)
}

/// Unpack the `len`-byte name `words` hold and nothing else, zero-padded to
/// [`NAME_MAX`]: [`unpack_name`], and `None` as well unless `words` are
/// exactly the words [`pack_name`] uses for it, the bytes past `len` in the
/// last one zero. The decoder of a request's name, whose words end its body, so
/// one name has one encoding.
#[must_use]
pub fn unpack_exact_name(words: &[u64], len: usize) -> Option<[u8; NAME_MAX]>
{
    let name = unpack_name(words, len)?;
    if words.len() != len.div_ceil(8)
    {
        return None;
    }
    let tail_bits = (len % 8).saturating_mul(8);
    if tail_bits != 0 && words.last().is_some_and(|&last| last >> tail_bits != 0)
    {
        return None;
    }
    Some(name)
}

/// The name in the name block `words`, zero-padded to [`NAME_MAX`], with its
/// length: `words[0]` the length in bytes and the words after it exactly the
/// name's ([`unpack_exact_name`]), as [`crate::with_name_block`] writes it at
/// the end of a request. `None` for any other words.
#[must_use]
pub fn unpack_name_block(words: &[u64]) -> Option<([u8; NAME_MAX], usize)>
{
    let (&len, name) = words.split_first()?;
    let len = usize::try_from(len).ok()?;
    Some((unpack_exact_name(name, len)?, len))
}

/// The name of an admitted [`PUBLISH_ENDPOINT`] or [`QUERY_ENDPOINT`] of label
/// `label` and data words `words`, zero-padded to [`NAME_MAX`], with its
/// length, which the label's bits 16 to 31 carry; `None` unless the words are
/// exactly the name's ([`unpack_exact_name`]).
#[must_use]
pub fn unpack_named_request(label: u64, words: &[u64]) -> Option<([u8; NAME_MAX], usize)>
{
    let len = usize::try_from((label & NAME_LEN_FIELD) >> 16).ok()?;
    Some((unpack_exact_name(words, len)?, len))
}

// The services init started before svcmgr existed (memmgr, procmgr,
// devmgr, vfsd) are handed to svcmgr over init's bootstrap-round
// endowment, not a dedicated label (svcmgr launches logd itself, from
// its recipe). The `CAPS` rounds carry svcmgr's own endpoints plus the source
// caps it needs for its publish role (`rootfs.root` SEND,
// devmgr-registry `SEND|GRANT` source, `vfsd.mount`, `vfsd.deny`, and
// `vfsd.swap` SENDs), the `EntropyControl` source it gives the
// `entropy_authority` service a copy of, the `PmuControl` source it gives
// the `pmu_authority` service a copy of; each `SUBSTRATE` round carries one `(name, thread_cap, observer)`
// triple svcmgr parks in its pending-registration table; a final
// `LOGD_SOURCES` round carries the master-log, procmgr death-auth,
// `KernelLog` and persistent-store `Memory` sources svcmgr launches logd
// with. On `HANDOVER_COMPLETE` svcmgr reconciles every parked name
// against `/system/config/svcmgr/services/`: a parked name with a definition is
// bound and supervised using the on-disk recipe; a defined name not parked is launched by svcmgr
// itself; a parked name with no definition is a hard error (svcmgr
// has no recipe to restart it). The round kinds and the encoding of
// the endowment are the `svcmgr-endowment` crate
// (`services/svcmgr/endowment`); see
// `services/svcmgr/docs/ipc-interface.md` and
// `services/svcmgr/docs/service-definitions.md` for the spec. The
// bootstrap rounds svcmgr serves each child it launches (the `seed` and
// `log_sink` rounds) split its positional slots into windows of
// `MSG_CAP_SLOTS_MAX`, one round each, carrying only the present caps
// and a presence word in `data[0]` (`bootstrap::slot_rounds` /
// `bootstrap::request_slots`); the endowment's `CAPS` slot list spans
// rounds the same way.

/// Internal namespace-policy descriptor stored on `ServiceEntry`
/// (one of the values below). Parsed by svcmgr from each
/// service's `namespace = ...` line in `/system/config/svcmgr/services/<name>.svc`.
///
/// Namespace-policy descriptor: hand the child a `cap_copy` of
/// svcmgr's own root cap at full rights. Reserved for the services
/// that need genuine root authority: the `sessiond` recipe and the
/// `svctest`, `stopsrc`, `hotplug-check-disk`, `reserve-creator` and
/// `ubench` test recipes select it.
pub const NS_POLICY_UNIVERSAL: u8 = 0;
/// Namespace-policy descriptor: do not deliver any namespace
/// cap. The child's `ProcessInfo.system_root_cap` stays zero
/// (`Unsupported` on absolute-path fs ops in std). Default for
/// services that own only hardware / IPC authority and never
/// touch the filesystem.
pub const NS_POLICY_NONE: u8 = 1;
/// Namespace-policy descriptor: walk svcmgr's root for a
/// per-service path with a per-service rights mask, and hand
/// the resulting directory cap as the child's namespace root.
/// Path and rights come from the `namespace = subtree:<path>:<rights>`
/// line in `/system/config/svcmgr/services/<name>.svc` so attenuation survives a
/// crash-restart cycle.
pub const NS_POLICY_SUBTREE: u8 = 2;
/// Notification that init handover is complete, from a client badge carrying
/// [`HANDOVER_AUTHORITY`]; no data word and no capability. Honoured once:
/// svcmgr replies [`svcmgr_errors::UNAUTHORIZED`] to a repeat.
pub const HANDOVER_COMPLETE: u64 = 2;
/// Right of a client badge on svcmgr's service endpoint, right 1 of kind 0,
/// authorising [`HANDOVER_COMPLETE`]. init alone mints it, as
/// [`HANDOVER_BADGE`], on a SEND it derives for the handover call and
/// deletes after. Only svcmgr and its trusted minters hold an unbadged SEND
/// on svcmgr's endpoint (init, and procmgr's per-child source), which is what
/// keeps the right theirs: every other SEND on the endpoint is already badged
/// (a badge is set once) without it — devmgr's with [`PUBLISH_AUTHORITY`],
/// the published `svcmgr` name's
/// with [`PUBLISHED_SEND_BADGE`], and each per-process
/// `service_registry_cap` with a process badge, a client badge with no rights
/// over 48 bits of identity.
pub const HANDOVER_AUTHORITY: Rights = Rights::bit::<1>();
/// The badge init derives its handover SEND with: a client badge carrying
/// [`HANDOVER_AUTHORITY`] over identity 0, which names nothing.
pub const HANDOVER_BADGE: u64 =
    Badge::with_identity_bits(Kind::CLIENT, HANDOVER_AUTHORITY, 0).raw();
/// Badge on the SEND svcmgr publishes on its own endpoint under the
/// `svcmgr` name: a client badge with no rights over the reserved identity
/// 1, so a consumer can `QUERY_ENDPOINT` through it but cannot re-badge it
/// to mint [`HANDOVER_AUTHORITY`] or [`PUBLISH_AUTHORITY`].
pub const PUBLISHED_SEND_BADGE: u64 = 1;
const _: () = core::assert!(
    PUBLISHED_SEND_BADGE == Badge::with_identity_bits(Kind::CLIENT, Rights::NONE, 1).raw()
);
/// Publish a named endpoint into the discovery registry.
///
/// Label bits 16..31 carry `name_len`; data words from 0 carry the name
/// bytes packed little-endian, exactly the name's words with the bytes past
/// it zero ([`unpack_named_request`]), and label bits 32 and up are zero.
/// `caps[0]` is the endpoint the name resolves to. The 16-bit field exceeds
/// [`NAME_MAX`], so that constant, not the field width, bounds a name.
pub const PUBLISH_ENDPOINT: u64 = 3;
/// Look up a named public endpoint; on success the reply carries a
/// freshly derived SEND cap.
///
/// Label bits 16..31 carry `name_len`; data words from 0 carry the name
/// bytes packed little-endian, as for [`PUBLISH_ENDPOINT`] ([`pack_name`]
/// is the reference encoder). Reply attaches a freshly derived SEND cap
/// on success. On failure it carries no cap and returns
/// `svcmgr_errors::INVALID_NAME` if `name_len` is 0 or exceeds
/// [`NAME_MAX`], or the data words are not exactly the name's
/// ([`unpack_named_request`]); `svcmgr_errors::UNKNOWN_NAME` on miss and for a seed-only name
/// (one whose cap carries authority, or
/// [`crate::published_names::VFSD_DENY`] or
/// [`crate::published_names::SVCMGR_GRANT`], svctest's test twins, which
/// carry none; a seed-only name reaches only the recipes seeding it;
/// see [`crate::published_names`]);
/// or `svcmgr_errors::INSUFFICIENT_CAPS` if svcmgr cannot derive a SEND
/// from the published endpoint: when the endpoint is gone it drops the
/// entry, so a later query of the name gets `UNKNOWN_NAME`, and when svcmgr
/// is short of a slot the entry stays and a later query may succeed.
pub const QUERY_ENDPOINT: u64 = 4;

/// Right of a client badge on svcmgr's service endpoint, right 0 of kind 0,
/// authorising [`PUBLISH_ENDPOINT`] by an *external* publisher (no
/// per-publisher identity: server-side auth is binary, have the right or
/// don't). svcmgr publishes the well-known names it owns (those listed in
/// `services/svcmgr/docs/ipc-interface.md` § Handover endowment, each device
/// class's `devmgr.class.<stem>` name, and each provider's `provides`
/// names) directly into its own registry, so those need no badge. The gate
/// exists for a future external publisher — devmgr holds a SEND badged
/// [`PUBLISH_BADGE`] from its bootstrap bundle, reserved for driver
/// registrations.
///
/// The SEND distributed to every process outside a session's tree via
/// `ProcessInfo.service_registry_cap` carries the child's per-process badge,
/// a client badge with no rights, so it is accepted for `QUERY_ENDPOINT`
/// only; svcmgr's gate refuses a publish whose badge lacks the right. See `docs/capability-model.md`
/// § Kind and rights pattern.
///
/// Per-publisher attenuation (e.g. name-prefix restrictions in the badge's
/// identity, so a session daemon can publish only `user.*`) is the
/// future-work shape — see GitHub issue #76.
pub const PUBLISH_AUTHORITY: Rights = Rights::bit::<0>();

/// The badge init derives devmgr's publish SEND with: a client badge carrying
/// [`PUBLISH_AUTHORITY`] over identity 0, which names nothing.
pub const PUBLISH_BADGE: u64 = Badge::with_identity_bits(Kind::CLIENT, PUBLISH_AUTHORITY, 0).raw();

/// Every right a client badge on svcmgr's service endpoint may carry:
/// [`PUBLISH_AUTHORITY`] and [`HANDOVER_AUTHORITY`]
/// (docs/capability-model.md § Kind and rights pattern).
pub const CLIENT_RIGHTS: Rights = PUBLISH_AUTHORITY.union(HANDOVER_AUTHORITY);

/// The packed field of a [`PUBLISH_ENDPOINT`] or [`QUERY_ENDPOINT`] label: bits
/// 16 to 31, the name's length in bytes.
const NAME_LEN_FIELD: u64 = 0xFFFF << 16;

/// The operations of svcmgr's service endpoint, one for each label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op
{
    /// [`HANDOVER_COMPLETE`].
    HandoverComplete,
    /// [`PUBLISH_ENDPOINT`].
    PublishEndpoint,
    /// [`QUERY_ENDPOINT`].
    QueryEndpoint,
}

/// The operations of svcmgr's stop endpoint, one for each label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopOp
{
    /// [`LIST_STOP_SOURCES`].
    ListSources,
    /// [`stop_labels::STOP_CANDIDATE`].
    Stop,
    /// [`stop_labels::LIST_CANDIDATES`].
    List,
}

const _: () = core::assert!(
    NAME_WORDS == 8,
    "a name request's row admits 1 to NAME_WORDS words"
);

/// The row of a client label that carries a name, its length in the label's
/// [`NAME_LEN_FIELD`]: a client badge meeting `rights`, 1 to [`NAME_WORDS`]
/// data words and `caps` capabilities.
const fn named(op: Op, opcode: u64, rights: Need, caps: u8) -> Row<Op>
{
    Row {
        op,
        opcode,
        mask: !NAME_LEN_FIELD,
        kind: Kind::CLIENT,
        rights,
        words: Count::between(1, 8),
        caps: Count::exactly(caps),
    }
}

/// The service endpoint's gate rows: the client labels.
const ROWS: [Row<Op>; 3] = [
    Row {
        op: Op::HandoverComplete,
        opcode: HANDOVER_COMPLETE,
        mask: WHOLE_LABEL,
        kind: Kind::CLIENT,
        rights: Need::Every(HANDOVER_AUTHORITY),
        words: Count::exactly(0),
        caps: Count::exactly(0),
    },
    named(
        Op::PublishEndpoint,
        PUBLISH_ENDPOINT,
        Need::Every(PUBLISH_AUTHORITY),
        1,
    ),
    named(Op::QueryEndpoint, QUERY_ENDPOINT, Need::Nothing, 0),
];

/// The stop endpoint's gate rows: the list of stop sources, and the stop
/// protocol's as every stop source serves them.
const STOP_ROWS: [Row<StopOp>; 3] = {
    let [stop, list] = stop_labels::rows(StopOp::Stop, StopOp::List);
    [
        Row {
            op: StopOp::ListSources,
            opcode: LIST_STOP_SOURCES,
            mask: WHOLE_LABEL,
            kind: stop_labels::STOP_AUTHORITY,
            rights: Need::Nothing,
            words: Count::exactly(1),
            caps: Count::exactly(0),
        },
        stop,
        list,
    ]
};

/// The table svcmgr's service endpoint checks every request against
/// (`services/svcmgr/docs/ipc-interface.md` § Badge discipline).
pub const TABLE: Table<Op, BadgeLayout> = Table::new(&ROWS);

/// Every label svcmgr's service endpoint serves.
pub const LABELS: [u64; 3] = [HANDOVER_COMPLETE, PUBLISH_ENDPOINT, QUERY_ENDPOINT];

const _: () = core::assert!(
    TABLE.serves_labels(&LABELS),
    "a svcmgr label has no row, or a row no label"
);

/// The table svcmgr's stop endpoint checks every request against
/// (`services/svcmgr/docs/ipc-interface.md` § Stop authority).
pub const STOP_TABLE: Table<StopOp, BadgeLayout> = Table::new(&STOP_ROWS);

/// Every label svcmgr's stop endpoint serves.
pub const STOP_LABELS: [u64; 3] = [
    LIST_STOP_SOURCES,
    stop_labels::STOP_CANDIDATE,
    stop_labels::LIST_CANDIDATES,
];

const _: () = core::assert!(
    STOP_TABLE.serves_labels(&STOP_LABELS),
    "a label of svcmgr's stop endpoint has no row, or a row no label"
);

/// List the stop sources: the running services whose recipes set
/// `stop_source`, each with its class and a SEND, on its stop endpoint when its
/// recipe sets `stop_endpoint` and on its service endpoint otherwise,
/// badged [`crate::stop_labels::STOP_BADGE`], of the stop kind, through which
/// the holder lists and stops that source's candidates. Served on svcmgr's stop
/// endpoint alone, only on a badge of the stop kind.
///
/// `data[0]` is the cursor: 0 starts the walk, and each reply's `data[1]`
/// is the cursor that resumes it, greater than the one asked, as
/// [`crate::stop_labels::LIST_CANDIDATES`]' is. The reply carries the page's
/// count in `data[0]`, the next cursor in `data[1]`, then per entry
/// [`STOP_SOURCE_WORDS`] words: the class
/// ([`crate::stop_labels::CLASS_PROGRAM`]), the service name's length,
/// and the name's bytes ([`pack_stop_source`]); `caps[i]` is entry
/// `i`'s SEND. At most [`LIST_STOP_SOURCES_PAGE`] entries, and a page
/// shorter than that ends the walk. Specified in
/// `services/svcmgr/docs/ipc-interface.md` § Label 7: `LIST_STOP_SOURCES`.
pub const LIST_STOP_SOURCES: u64 = 7;

/// Data words one [`LIST_STOP_SOURCES`] entry takes: the class, the
/// name's length, and the name in [`NAME_MAX`] bytes.
pub const STOP_SOURCE_WORDS: usize = 2 + NAME_WORDS;

/// Data words of a [`LIST_STOP_SOURCES`] reply before its first entry:
/// the count and the next cursor.
pub const STOP_SOURCES_HEADER_WORDS: usize = 2;

/// Entries one [`LIST_STOP_SOURCES`] reply carries at most: one per cap
/// a message carries.
pub const LIST_STOP_SOURCES_PAGE: usize = super::MSG_CAP_SLOTS_MAX;

const _: () = core::assert!(
    STOP_SOURCES_HEADER_WORDS + LIST_STOP_SOURCES_PAGE * STOP_SOURCE_WORDS
        <= super::MSG_DATA_WORDS_MAX
);

/// Write entry `index` of a [`LIST_STOP_SOURCES`] reply into `words` (the
/// reply's data words, whose header the caller sets): the class, the
/// name's length, and the name's bytes as [`pack_name`] packs them,
/// zero-padded. Returns `false`, writing nothing, when `name` is empty or
/// longer than [`NAME_MAX`], or the entry does not fit `words`.
pub fn pack_stop_source(words: &mut [u64], index: usize, class: u64, name: &[u8]) -> bool
{
    let mut packed = [0; NAME_WORDS];
    if name.is_empty() || pack_name(name, &mut packed).is_none()
    {
        return false;
    }
    let Some([class_word, len_word, name_words @ ..]) = stop_source_base(index)
        .and_then(|base| words.get_mut(base..)?.get_mut(..STOP_SOURCE_WORDS))
    else
    {
        return false;
    };
    *class_word = class;
    *len_word = name.len() as u64;
    name_words.copy_from_slice(&packed);
    true
}

/// Read entry `index` of a [`LIST_STOP_SOURCES`] reply's data words
/// `words`: the class, and the name, zero-padded to [`NAME_MAX`], with its
/// length. `None` when `index` is past the reply's count or its words, or
/// the entry's length is 0 or past [`NAME_MAX`]; the reply is wire input,
/// so nothing is read past either bound.
#[must_use]
pub fn unpack_stop_source(words: &[u64], index: usize) -> Option<(u64, [u8; NAME_MAX], usize)>
{
    let count = usize::try_from(*words.first()?).ok()?;
    if index >= count
    {
        return None;
    }
    let [class, len_word, name_words @ ..] = words
        .get(stop_source_base(index)?..)?
        .get(..STOP_SOURCE_WORDS)?
    else
    {
        return None;
    };
    let len = usize::try_from(*len_word).ok()?;
    let name = unpack_name(name_words, len)?;
    Some((*class, name, len))
}

/// The first data word of entry `index` of a [`LIST_STOP_SOURCES`]
/// reply, past the header; `None` when it does not fit a `usize`.
fn stop_source_base(index: usize) -> Option<usize>
{
    index
        .checked_mul(STOP_SOURCE_WORDS)?
        .checked_add(STOP_SOURCES_HEADER_WORDS)
}

#[cfg(test)]
mod tests
{
    use crate::badge::{Badge, Kind, Rights};
    use crate::gate::{BadgeLayout, Refusal, Table};
    use crate::{MSG_CAP_SLOTS_MAX, MSG_DATA_WORDS_MAX, stop_labels, svcmgr_labels};

    /// The badge of kind `kind` carrying `rights`.
    fn badge(kind: Kind, rights: Rights) -> u64
    {
        Badge::new(kind, rights, 0x40).unwrap().raw()
    }

    // Defect caught: a row that serves a label on a badge of the wrong kind
    // or without its right (a stop holder publishing, a process badge
    // completing the handover), or refuses one a badge's kind and rights admit.
    #[test]
    fn each_label_is_admitted_on_its_kind_and_right()
    {
        use svcmgr_labels::{
            CLIENT_RIGHTS, HANDOVER_AUTHORITY, HANDOVER_BADGE, HANDOVER_COMPLETE,
            PUBLISH_AUTHORITY, PUBLISH_BADGE, PUBLISH_ENDPOINT, PUBLISHED_SEND_BADGE,
            QUERY_ENDPOINT, STOP_LABELS, STOP_TABLE, TABLE,
        };
        let process = badge(Kind::CLIENT, Rights::NONE);
        let both = badge(Kind::CLIENT, PUBLISH_AUTHORITY.union(HANDOVER_AUTHORITY));
        // A stop-kind badge carrying a client right gains no client label.
        let stop_with_rights = badge(stop_labels::STOP_AUTHORITY, CLIENT_RIGHTS);
        let other = badge(Kind::new::<2>(), CLIENT_RIGHTS);
        let (right, kind) = (Err(Refusal::MissingRight), Err(Refusal::WrongKind));
        // Each label with its words and caps, then its decision on a process
        // badge, the published SEND's, the publish and the handover badge, and
        // both rights.
        let client = [
            (
                HANDOVER_COMPLETE,
                0,
                0,
                [right, right, right, Ok(()), Ok(())],
            ),
            (
                PUBLISH_ENDPOINT | (5 << 16),
                1,
                1,
                [right, right, Ok(()), right, Ok(())],
            ),
            (QUERY_ENDPOINT | (5 << 16), 1, 0, [Ok(()); 5]),
        ];
        for (label, words, caps, decisions) in client
        {
            let decide = |badge| TABLE.admit(label, badge, words, caps).map(|_| ());
            let badges = [
                process,
                PUBLISHED_SEND_BADGE,
                PUBLISH_BADGE,
                HANDOVER_BADGE,
                both,
            ];
            for (badge, decision) in badges.into_iter().zip(decisions)
            {
                assert_eq!(decide(badge), decision, "label {label:#x} on {badge:#x}");
            }
            for badge in [stop_labels::STOP_BADGE, stop_with_rights, other]
            {
                assert_eq!(decide(badge), kind, "label {label:#x} on {badge:#x}");
            }
        }
        for label in STOP_LABELS
        {
            let decide = |badge| STOP_TABLE.admit(label, badge, 1, 0).map(|_| ());
            assert_eq!(decide(stop_labels::STOP_BADGE), Ok(()), "label {label}");
            for badge in [process, PUBLISH_BADGE, HANDOVER_BADGE, both, other]
            {
                assert_eq!(decide(badge), kind, "label {label} on {badge:#x}");
            }
        }
    }

    // Defect caught: a stop label the service endpoint still serves, whose
    // requests then wait for a restart on the main thread, or a client label on
    // the stop endpoint, which the stop thread cannot serve.
    #[test]
    fn each_endpoint_refuses_the_others_labels()
    {
        use svcmgr_labels::{LABELS, STOP_LABELS, STOP_TABLE, TABLE};
        let unknown = Err(Refusal::UnknownLabel);
        for badge in [
            stop_labels::STOP_BADGE,
            badge(Kind::CLIENT, svcmgr_labels::CLIENT_RIGHTS),
        ]
        {
            for label in STOP_LABELS
            {
                assert_eq!(TABLE.admit(label, badge, 1, 0).map(|_| ()), unknown);
            }
            for label in LABELS
            {
                assert_eq!(STOP_TABLE.admit(label, badge, 1, 0).map(|_| ()), unknown);
            }
        }
    }

    // Defect caught: a row that admits a request without the words or the cap
    // its handler reads, or with some it does not read, whose caps would stay
    // in svcmgr's CSpace; or one that reads a label's stray high bits as the
    // label.
    #[test]
    fn each_label_is_admitted_with_its_words_and_caps_alone()
    {
        use svcmgr_labels::{
            HANDOVER_BADGE, HANDOVER_COMPLETE, NAME_WORDS, PUBLISH_BADGE, PUBLISH_ENDPOINT,
            QUERY_ENDPOINT, STOP_LABELS, STOP_TABLE, TABLE,
        };
        assert_shapes(
            &TABLE,
            &[
                (HANDOVER_COMPLETE, HANDOVER_BADGE, 0..=0, 0),
                (PUBLISH_ENDPOINT, PUBLISH_BADGE, 1..=NAME_WORDS, 1),
                (QUERY_ENDPOINT, 1, 1..=NAME_WORDS, 0),
            ],
        );
        assert_shapes(
            &STOP_TABLE,
            &STOP_LABELS.map(|label| (label, stop_labels::STOP_BADGE, 1..=1, 0)),
        );
        // Only a name request's label carries a length.
        assert_eq!(
            TABLE.admit(HANDOVER_COMPLETE | (1 << 16), HANDOVER_BADGE, 0, 0),
            Err(Refusal::UnknownLabel)
        );
    }

    /// Check that `table` admits each of `shapes`, a label and its badge, with
    /// the words and the caps the shape names alone, and not the label with a
    /// stray high bit.
    fn assert_shapes<Op: Copy + PartialEq + core::fmt::Debug>(
        table: &Table<Op, BadgeLayout>,
        shapes: &[(u64, u64, core::ops::RangeInclusive<usize>, usize)],
    )
    {
        use svcmgr_labels::NAME_WORDS;
        for (label, badge, words, caps) in shapes
        {
            let (label, badge, caps) = (*label, *badge, *caps);
            for sent_words in 0..=NAME_WORDS + 1
            {
                for sent_caps in 0..=2
                {
                    let decision = if !words.contains(&sent_words)
                    {
                        Err(Refusal::WordCount)
                    }
                    else if sent_caps != caps
                    {
                        Err(Refusal::CapCount)
                    }
                    else
                    {
                        Ok(())
                    };
                    assert_eq!(
                        table.admit(label, badge, sent_words, sent_caps).map(|_| ()),
                        decision,
                        "label {label}, {sent_words} words, {sent_caps} caps"
                    );
                }
            }
            assert_eq!(
                table.admit(label | (1 << 32), badge, *words.start(), caps),
                Err(Refusal::UnknownLabel)
            );
        }
    }

    // Defect caught: a name read past its words, at another length, or with
    // stray bytes, so an endpoint is published or found under a name the
    // caller did not send, or one name has two encodings.
    #[test]
    fn a_name_request_carries_exactly_its_name()
    {
        use svcmgr_labels::{
            NAME_MAX, NAME_WORDS, QUERY_ENDPOINT, pack_name, unpack_name_block,
            unpack_named_request,
        };
        for name in [&b"logd.flush"[..], b"timed", b"sessiond", &[b'n'; NAME_MAX]]
        {
            // The name's words after a length word, which the block carries.
            let mut words = [0u64; NAME_WORDS + 2];
            let mut packed = [0u64; NAME_WORDS];
            let used = pack_name(name, &mut packed).unwrap();
            words[0] = name.len() as u64;
            words[1..=NAME_WORDS].copy_from_slice(&packed);
            let label = QUERY_ENDPOINT | ((name.len() as u64) << 16);
            let named = |words: &[u64]| {
                unpack_named_request(label, &words[1..]).map(|(n, len)| n[..len].to_vec())
            };
            let block = |words: &[u64]| unpack_name_block(words).map(|(n, len)| n[..len].to_vec());
            let exact = &words[..=used];
            assert_eq!(named(exact).as_deref(), Some(name));
            assert_eq!(block(exact).as_deref(), Some(name));
            for wrong in [&words[..used], &words[..used + 2]]
            {
                assert_eq!(named(wrong), None, "{} words", wrong.len());
                assert_eq!(block(wrong), None, "{} words", wrong.len());
            }
            if name.len() % 8 != 0
            {
                let mut dirty = words;
                dirty[used] |= 1 << 63;
                assert_eq!(named(&dirty[..=used]), None, "a padding byte set");
                assert_eq!(block(&dirty[..=used]), None, "a padding byte set");
            }
        }
        assert_eq!(unpack_named_request(QUERY_ENDPOINT, &[]), None);
        assert_eq!(
            unpack_named_request(QUERY_ENDPOINT | ((NAME_MAX as u64 + 1) << 16), &[0; 9]),
            None
        );
        assert_eq!(unpack_name_block(&[]), None);
        assert_eq!(unpack_name_block(&[0]), None);
        assert_eq!(unpack_name_block(&[u64::MAX, 0]), None);
    }

    #[test]
    fn a_stop_source_page_round_trips_and_holds_one_entry_per_cap()
    {
        use svcmgr_labels::{
            LIST_STOP_SOURCES_PAGE, NAME_MAX, STOP_SOURCE_WORDS, pack_stop_source,
            unpack_stop_source,
        };
        assert_eq!(LIST_STOP_SOURCES_PAGE, MSG_CAP_SLOTS_MAX);
        let long = [b'y'; NAME_MAX];
        let names: [&[u8]; 2] = [b"sessiond", &long];
        let mut words = [0u64; MSG_DATA_WORDS_MAX];
        for (i, name) in names.iter().enumerate()
        {
            assert!(pack_stop_source(&mut words, i, 1 + i as u64, name));
        }
        words[0] = names.len() as u64;
        for (i, name) in names.iter().enumerate()
        {
            let (class, out, len) = unpack_stop_source(&words, i).unwrap();
            assert_eq!((class, &out[..len]), (1 + i as u64, *name));
        }
        assert!(unpack_stop_source(&words, names.len()).is_none());
        assert!(!pack_stop_source(&mut words, 0, 1, b""));
        assert!(pack_stop_source(
            &mut words,
            LIST_STOP_SOURCES_PAGE - 1,
            1,
            b"a"
        ));
        // A claimed length past NAME_MAX is refused, and an index whose
        // offset overflows writes and reads nothing.
        words[0] = 1;
        words[3] = NAME_MAX as u64 + 1;
        assert!(unpack_stop_source(&words, 0).is_none());
        let index = usize::MAX / STOP_SOURCE_WORDS + 1;
        let mut empty = [0u64; MSG_DATA_WORDS_MAX];
        assert!(!pack_stop_source(&mut empty, index, 1, b"a"));
        assert_eq!(empty, [0; MSG_DATA_WORDS_MAX]);
        empty[0] = u64::MAX;
        assert!(unpack_stop_source(&empty, index).is_none());
    }

    #[test]
    fn svcmgr_name_round_trips_at_every_length_to_name_max()
    {
        use svcmgr_labels::{NAME_MAX, NAME_WORDS, pack_name, unpack_name};
        let source: [u8; NAME_MAX] = core::array::from_fn(|i| b'a' + (i % 26) as u8);
        for len in 1..=NAME_MAX
        {
            let mut words = [u64::MAX; NAME_WORDS];
            assert_eq!(pack_name(&source[..len], &mut words), Some(len.div_ceil(8)));
            let back = unpack_name(&words, len).expect("packed name unpacks");
            assert_eq!(&back[..len], &source[..len]);
            assert!(back[len..].iter().all(|&b| b == 0));
        }
    }

    #[test]
    fn svcmgr_name_codec_refuses_lengths_outside_one_to_name_max()
    {
        use svcmgr_labels::{NAME_MAX, NAME_WORDS, pack_name, unpack_name};
        let mut words = [u64::MAX; NAME_WORDS];
        assert_eq!(pack_name(&[b'a'; NAME_MAX + 1], &mut words), None);
        assert_eq!(words, [0; NAME_WORDS]);
        assert_eq!(unpack_name(&words, 0), None);
        assert_eq!(unpack_name(&words, NAME_MAX + 1), None);
        // A length whose words the message does not carry.
        assert_eq!(unpack_name(&words[..1], 9), None);
    }
}

#[cfg(kani)]
mod proofs
{
    //! The contract of svcmgr's names and stop sources (`crate::property`)
    //! on every input up to the bounds below, each covering every length a
    //! name can take and one past it. A `LIST_STOP_SOURCES` reply's walk over
    //! its entries is the caller's and lies outside these harnesses.

    use super::{NAME_MAX, NAME_WORDS, STOP_SOURCE_WORDS, STOP_SOURCES_HEADER_WORDS};
    use crate::property;

    /// Every label, badge, capability set and request of up to 6 data words is
    /// decided by the table's first check that fails, its badge decoded at its
    /// bits, its capabilities deleted when it is refused, and its reply the
    /// refusal's. The longest loop is the byte compare of the admitted
    /// request's 6 data words with the message's, 48 bytes, so an unwind
    /// bound of 50 covers it, the search of the table's rows and the walks of
    /// the 4 capabilities.
    #[kani::proof]
    #[kani::unwind(50)]
    fn every_request_is_decided_by_the_first_failing_check()
    {
        property::request_gate_holds(
            &super::TABLE,
            &property::any_message::<6>(),
            kani::any(),
            kani::any(),
        );
    }

    /// As [`every_request_is_decided_by_the_first_failing_check`], over the
    /// stop endpoint's table.
    #[kani::proof]
    #[kani::unwind(50)]
    fn every_stop_request_is_decided_by_the_first_failing_check()
    {
        property::request_gate_holds(
            &super::STOP_TABLE,
            &property::any_message::<6>(),
            kani::any(),
            kani::any(),
        );
    }

    /// A name request's or a name block's name of any length is read from any
    /// words of up to one past [`NAME_WORDS`], and refused unless they are
    /// exactly its own. Unwind bound as for the read.
    #[kani::proof]
    #[kani::unwind(10)]
    fn every_exact_name_is_read_exactly()
    {
        let words: [u64; NAME_WORDS + 1] = kani::any();
        let count: usize = kani::any();
        kani::assume(count <= words.len());
        property::svcmgr::exact_name_holds(&words[..count], kani::any());
    }

    /// Every name request's label gives its bits 16 to 31 as the length of the
    /// name the words hold, which are read exactly. Unwind bound as for the
    /// read.
    #[kani::proof]
    #[kani::unwind(10)]
    fn every_named_request_is_read_at_its_length()
    {
        let words: [u64; NAME_WORDS + 1] = kani::any();
        let count: usize = kani::any();
        kani::assume(count <= words.len());
        property::svcmgr::named_request_holds(kani::any(), &words[..count]);
    }

    /// Every name block's first word is the length of the name the words after
    /// it hold, which are read exactly. Unwind bound as for the read.
    #[kani::proof]
    #[kani::unwind(10)]
    fn every_name_block_is_read_at_its_length()
    {
        let words: [u64; NAME_WORDS + 1] = kani::any();
        let count: usize = kani::any();
        kani::assume(count <= words.len());
        property::svcmgr::name_block_words_hold(&words[..count]);
    }

    /// The longest reply the stop-source harness reads: the header, one
    /// entry and a word of a second.
    const STOP_BASE: usize = STOP_SOURCES_HEADER_WORDS + STOP_SOURCE_WORDS + 1;

    /// A name of any length is read exactly from any words of up to one
    /// past [`NAME_WORDS`]. The longest loop is the walk of a name's words,
    /// at most `NAME_WORDS + 1`, or of a word's 8 bytes, so an unwind bound
    /// of `NAME_WORDS + 2` covers it.
    #[kani::proof]
    #[kani::unwind(10)]
    fn every_name_is_read_exactly()
    {
        const _: () = assert!(NAME_WORDS + 2 == 10);
        let words: [u64; NAME_WORDS + 1] = kani::any();
        let count: usize = kani::any();
        kani::assume(count <= words.len());
        property::svcmgr::name_holds(&words[..count], kani::any());
    }

    /// A name of any length read from any words of up to one past
    /// [`NAME_WORDS`] packs to the words it was read from. Unwind bound as
    /// for the read.
    #[kani::proof]
    #[kani::unwind(10)]
    fn every_name_round_trips()
    {
        let words: [u64; NAME_WORDS + 1] = kani::any();
        let count: usize = kani::any();
        kani::assume(count <= words.len());
        property::svcmgr::name_round_trip_holds(&words[..count], kani::any());
    }

    /// Every name of up to one byte past [`NAME_MAX`] is packed exactly or
    /// refused. The longest loop is the walk of the name's words or of a
    /// word's 8 bytes, so an unwind bound of `NAME_WORDS + 2` covers it.
    #[kani::proof]
    #[kani::unwind(10)]
    fn every_name_is_packed_exactly()
    {
        let name: [u8; NAME_MAX + 1] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= name.len());
        property::svcmgr::pack_holds(&name[..len]);
    }

    /// An entry of any index of any reply of up to `STOP_BASE` words is read
    /// exactly: entry 0 is all in a reply of that length, entry 1 is cut, later
    /// ones are past it, and a shorter reply cuts them at every word. The
    /// decoder reads an entry by its index, the count `words[0]` and the
    /// reply's word count only, so a longer reply moves the same bounds. The
    /// longest loop is the walk of a name's words or of a word's 8 bytes, so
    /// an unwind bound of `NAME_WORDS + 2` covers it.
    #[kani::proof]
    #[kani::unwind(10)]
    fn every_stop_source_is_read_exactly()
    {
        let words: [u64; STOP_BASE] = kani::any();
        let count: usize = kani::any();
        kani::assume(count <= words.len());
        property::svcmgr::stop_source_holds(&words[..count], kani::any());
    }

    /// Every entry a reply's first entry can hold is written to an entry that
    /// reads the same. An entry's place in a reply is checked by the harness
    /// above, so one of the header and [`STOP_SOURCE_WORDS`] words at index
    /// 0 covers every entry's fields. Unwind bound as for the read.
    #[kani::proof]
    #[kani::unwind(10)]
    fn every_stop_source_round_trips()
    {
        let words: [u64; STOP_SOURCES_HEADER_WORDS + STOP_SOURCE_WORDS] = kani::any();
        property::svcmgr::stop_source_round_trip_holds(&words, 0);
    }
}
