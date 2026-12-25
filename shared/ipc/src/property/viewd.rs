// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/property/viewd.rs

//! The view service's protocol (`services/viewd/docs/ipc-interface.md`): its
//! request table, its requests as they are read and built, and its replies.

use syscall_abi::MSG_DATA_WORDS_MAX;

use super::{Input, WORD, block_at, byte, padded, same, same_bytes, same_words};
use crate::IpcMessage;
use crate::gate::{self, BadgeLayout, Table};

/// The checks of the view service's protocol on `input`.
pub(super) fn holds(input: &Input<'_>)
{
    let msg = input.message();
    input.gate_holds(&crate::viewd_labels::TABLE);
    // A request-endpoint request carries no badge in its words either: each
    // is also checked on both request-endpoint badges.
    viewd_requests_hold(msg, input.badge());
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
    round_trips_hold(msg, input.shape());
}

/// The view service's requests and referral answers built of `msg`'s bytes,
/// split and chosen as `shape` says, and read back.
fn round_trips_hold(msg: &IpcMessage, shape: u64)
{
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

#[cfg(test)]
mod tests
{
    extern crate std;

    use std::vec::Vec;

    use super::super::seeds::{input_message, named_seeds};
    use super::super::word_of;
    use crate::IpcMessage;

    // Defect caught: seeds that no longer reach the view service's
    // INHERIT_VIEW decoder on a job badge, with and without a working
    // directory, so the search starts from no input it reads.
    #[test]
    fn the_seeds_reach_the_inherit_view_row()
    {
        use crate::viewd_labels::{TABLE, ViewOp, decode_inherit};
        let inherits = |m: &IpcMessage, cwd: bool| {
            let m = IpcMessage {
                badge: super::viewd_job_badge(),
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
            (super::viewd_job_badge(), ViewOp::LaunchView),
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
                badge: super::viewd_job_badge(),
                ..*m
            };
            crate::gate::gate_with(&TABLE, &m, |_| {}).is_ok_and(|admitted| {
                admitted.op() == ViewOp::LaunchView
                    && decode_launch(&admitted).is_ok_and(|launch| launch.cwd.is_some())
            })
        }));
        // `ipc_holds` reads the badge from `data[0]`.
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
        let job = super::viewd_job_badge();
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
                badge: super::viewd_job_badge(),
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
}
