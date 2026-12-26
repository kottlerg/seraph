// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/bootstrap.rs

//! Bootstrap IPC protocol — child-side and creator-side primitives.
//!
//! A child reaches its creator through `creator_endpoint_cap` (in
//! `process_abi::ProcessInfo`, beside the other caps the handover page
//! carries). The child calls [`request_round`] in a loop on that cap; the
//! creator serves each request with [`reply_round`] or [`reply_error`],
//! transferring up to `MSG_CAP_SLOTS_MAX` caps plus payload words per round.
//! When the creator sets the `done` flag, the child stops. Every creator's
//! bootstrap endpoint admits a request through the request gate by one table,
//! [`TABLE`], and refuses any other message with
//! [`crate::gate::REQUEST_REFUSED`], deleting its capabilities.
//!
//! Per-(creator, child-type) payload formats are defined in each child's
//! crate. Beside the generic protocol, this module owns one shared payload
//! codec, for caps that fill positional slots that may be absent:
//! [`pack_slots`] / [`unpack_slots`] for one round, and [`slot_rounds`] /
//! [`SlotAccumulator`] / [`request_slots`] for a slot list split over as
//! many rounds as it needs (the rounds svcmgr serves the children it
//! launches, those std's `Command::spawn` serves a child given bootstrap
//! caps, and init's `CAPS` endowment of svcmgr). It owns the named rounds
//! too, for caps a child finds by name rather than by position:
//! [`pack_named`] / [`unpack_named`] for one round, and [`NameTable`] /
//! [`request_named`] for the rounds a creator serves when it installs its
//! endpoint with `procmgr_labels::CONFIGURE_CREATOR` naming
//! `CREATOR_ROUNDS_NAMED` (the view services and the configuration reader
//! sessiond creates) or names it on the create with
//! `procmgr_labels::CREATE_CREATOR_NAMED` (std's spawn with descriptors),
//! which std's `_start` drains before `main`.

// When this crate is compiled as a std dep via rustc-dep-of-std, the
// crate root is `no_core` and the usual prelude is not auto-imported.
// The crate-root `use core::prelude::rust_2024::*;` only covers the
// root module; submodules need their own import. Harmless no-op
// otherwise.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::badge::{Badge, Kind};
use crate::gate::{BadgeLayout, Count, Need, Row, Table, WHOLE_LABEL, gate_with};
use crate::{IpcMessage, bootstrap_errors};
use syscall_abi::{MSG_CAP_SLOTS_MAX, MSG_DATA_WORDS_MAX, SyscallError};

// ── Protocol labels ─────────────────────────────────────────────────────────

/// Child → creator: request the next batch of startup caps, on the client
/// badge the creator minted for the child, with no data word and no capability.
pub const REQUEST: u64 = 1;

/// The operations of a creator's bootstrap endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op
{
    /// [`REQUEST`].
    Request,
}

/// A bootstrap endpoint's gate row: a child's request for its next round, on
/// a client badge; no word and no cap.
const ROWS: [Row<Op>; 1] = [Row {
    op: Op::Request,
    opcode: REQUEST,
    mask: WHOLE_LABEL,
    kind: Kind::CLIENT,
    rights: Need::Nothing,
    words: Count::exactly(0),
    caps: Count::exactly(0),
}];

/// The table every creator's bootstrap endpoint checks every request against.
/// Which child a request is from, by its badge, is the creator's to check.
pub const TABLE: Table<Op, BadgeLayout> = Table::new(&ROWS);

/// Every label a bootstrap endpoint serves.
pub const LABELS: [u64; 1] = [REQUEST];

const _: () = core::assert!(
    TABLE.serves_labels(&LABELS),
    "the bootstrap request has no row, or a row no label"
);

/// Draw the badge a creator mints for one child on its bootstrap endpoint: the
/// badge [`TABLE`] admits, a client badge with no right over a random nonzero
/// identity ([`Badge::draw_client`]), by which the creator tells its
/// children's requests apart. `None` when the kernel's entropy draw fails.
#[must_use]
pub fn draw_child_badge() -> Option<u64>
{
    Badge::draw_client().map(Badge::raw)
}

/// Creator → child: caps delivered; more rounds pending.
pub const MORE: u64 = 0;

/// Creator → child: caps delivered; bootstrap complete.
pub const DONE: u64 = 1;

// ── Round data ──────────────────────────────────────────────────────────────

/// One round's worth of data delivered to a child.
///
/// Owns its payload: `data[..data_words]` is a stack-owned snapshot of the
/// data words delivered in this round. Subsequent IPC cannot clobber it.
pub struct BootstrapRound
{
    /// Capability handles of the received caps in the child's `CSpace`. Only
    /// the first `cap_count` entries are valid.
    pub caps: [u64; MSG_CAP_SLOTS_MAX],
    /// Number of valid handles in `caps`.
    pub cap_count: usize,
    /// Owned data words delivered with this round. Only the first
    /// `data_words` entries are valid.
    pub data: [u64; MSG_DATA_WORDS_MAX],
    /// Number of valid data words in `data`.
    pub data_words: usize,
    /// `true` when this is the final round.
    pub done: bool,
}

// ── Label packing ───────────────────────────────────────────────────────────

/// Pack a successful reply label: base (`MORE`/`DONE`) + cap count + data count.
/// Each field is 8 bits, which holds the base labels, `MSG_CAP_SLOTS_MAX`
/// and `MSG_DATA_WORDS_MAX`, so the widths bound no round.
#[must_use]
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "`done` is the reply label's terminal bit, encoded as `DONE` or `MORE`"
)]
pub const fn pack_reply_label(done: bool, cap_count: usize, data_words: usize) -> u64
{
    let base = if done { DONE } else { MORE };
    base | ((cap_count as u64) << 8) | ((data_words as u64) << 16)
}

/// Extract the base label (`MORE`/`DONE` or error code) from a packed label.
#[must_use]
pub const fn unpack_base(label: u64) -> u64
{
    label & 0xFF
}

/// Extract cap count from a packed success label.
#[must_use]
pub const fn unpack_cap_count(label: u64) -> usize
{
    ((label >> 8) & 0xFF) as usize
}

/// Extract data word count from a packed success label.
#[must_use]
pub const fn unpack_data_words(label: u64) -> usize
{
    ((label >> 16) & 0xFF) as usize
}

// ── Positional slots ────────────────────────────────────────────────────────

/// A round's positional cap slots packed for the wire: the present caps in
/// slot order and the presence word naming the slot each fills.
///
/// The kernel refuses a message carrying a null cap slot, so a round whose
/// consumer reads its caps by position cannot carry an absent cap as `0`.
/// Such a round transfers [`PackedSlots::caps`] and carries
/// [`PackedSlots::presence`] in `data[0]`: bit `i` is set when slot `i`
/// holds a cap. The child spreads the caps back over their slots with
/// [`unpack_slots`].
pub struct PackedSlots
{
    caps: [u64; MSG_CAP_SLOTS_MAX],
    cap_count: usize,
    /// A `u64` mask covers every slot of a round, which carries at most
    /// `MSG_CAP_SLOTS_MAX` caps.
    presence: u64,
}

impl PackedSlots
{
    /// The caps the round transfers, in slot order, none of them `0`.
    #[must_use]
    pub fn caps(&self) -> &[u64]
    {
        // `pack_slots` keeps `cap_count <= MSG_CAP_SLOTS_MAX`, so `get` always
        // finds the range.
        self.caps.get(..self.cap_count).unwrap_or_default()
    }

    /// The presence word, carried in the round's `data[0]`.
    #[must_use]
    pub fn presence(&self) -> u64
    {
        self.presence
    }
}

/// Pack positional `slots`, where `0` marks an absent cap, into the caps a
/// round transfers and its presence word. Slots past `MSG_CAP_SLOTS_MAX`
/// are not packed; a longer slot list is split over rounds by
/// [`slot_rounds`].
#[must_use]
pub fn pack_slots(slots: &[u64]) -> PackedSlots
{
    let mut packed = PackedSlots {
        caps: [0; MSG_CAP_SLOTS_MAX],
        cap_count: 0,
        presence: 0,
    };
    let mut out = packed.caps.iter_mut();
    for (i, &cap) in slots.iter().take(MSG_CAP_SLOTS_MAX).enumerate()
    {
        // At most `MSG_CAP_SLOTS_MAX` slots are read, so `out` holds one
        // place for each present cap.
        if cap != 0
            && let Some(place) = out.next()
        {
            *place = cap;
            packed.cap_count = packed.cap_count.saturating_add(1);
            packed.presence |= 1 << i;
        }
    }
    packed
}

/// Spread a received round's caps over its positional slots by the presence
/// word in `data[0]`: slot `i` takes the next delivered cap when bit `i` is
/// set and is `0` otherwise.
///
/// # Errors
/// [`bootstrap_errors::INVALID`] when the round carries no presence word,
/// the word sets a bit at or above `MSG_CAP_SLOTS_MAX`, or it names a
/// different number of caps than the round delivered, or the round's
/// `cap_count` or `data_words` is past its array.
pub fn unpack_slots(round: &BootstrapRound) -> Result<[u64; MSG_CAP_SLOTS_MAX], u64>
{
    let (caps, presence) = round_slots(round).ok_or(bootstrap_errors::INVALID)?;
    spread_slots(caps, presence)
}

/// A round's delivered caps and the presence word in its `data[0]`; `None`
/// when it carries no data word, or its `cap_count` or `data_words` is past
/// its array.
fn round_slots(round: &BootstrapRound) -> Option<(&[u64], u64)>
{
    let caps = round.caps.get(..round.cap_count)?;
    let presence = *round.data.get(..round.data_words)?.first()?;
    Some((caps, presence))
}

/// Spread one round's delivered `caps` over its `MSG_CAP_SLOTS_MAX`
/// positional slots by `presence`: slot `i` takes the next cap when bit `i`
/// is set and is `0` otherwise. [`unpack_slots`] reads `presence` from
/// `data[0]`; a protocol that carries it in another word calls this
/// directly.
///
/// # Errors
/// [`bootstrap_errors::INVALID`] when `presence` sets a bit at or above
/// `MSG_CAP_SLOTS_MAX` or names a different number of caps than `caps`
/// holds.
pub fn spread_slots(caps: &[u64], presence: u64) -> Result<[u64; MSG_CAP_SLOTS_MAX], u64>
{
    if presence >> MSG_CAP_SLOTS_MAX != 0 || presence.count_ones() as usize != caps.len()
    {
        return Err(bootstrap_errors::INVALID);
    }
    let mut slots = [0u64; MSG_CAP_SLOTS_MAX];
    let mut next = caps.iter();
    for (i, slot) in slots.iter_mut().enumerate()
    {
        if presence & (1 << i) != 0
        {
            *slot = next.next().copied().ok_or(bootstrap_errors::INVALID)?;
        }
    }
    Ok(slots)
}

/// The number of rounds that carry `slot_count` positional slots: one per
/// `MSG_CAP_SLOTS_MAX`-slot window, and one empty round for no slots.
#[must_use]
pub const fn slot_round_count(slot_count: usize) -> usize
{
    if slot_count == 0
    {
        1
    }
    else
    {
        slot_count.div_ceil(MSG_CAP_SLOTS_MAX)
    }
}

/// Split positional `slots` (`0` marks an absent cap) over consecutive
/// rounds: round `k` packs the window `slots[k * MSG_CAP_SLOTS_MAX..]` of at
/// most `MSG_CAP_SLOTS_MAX` slots with [`pack_slots`], so its presence word
/// is relative to that window. Yields [`slot_round_count`] rounds; no slots
/// still yield one empty round. A child concatenates the rounds with
/// [`SlotAccumulator`].
pub fn slot_rounds(slots: &[u64]) -> impl Iterator<Item = PackedSlots> + '_
{
    let empty = slots.is_empty().then(|| pack_slots(&[]));
    empty
        .into_iter()
        .chain(slots.chunks(MSG_CAP_SLOTS_MAX).map(pack_slots))
}

/// Concatenates the windows of consecutive slot rounds (see
/// [`slot_rounds`]) into `N` positional slots: the `k`-th pushed round fills
/// slots `k * MSG_CAP_SLOTS_MAX` onwards. A slot no round filled is `0`.
pub struct SlotAccumulator<const N: usize>
{
    slots: [u64; N],
    rounds: usize,
}

impl<const N: usize> Default for SlotAccumulator<N>
{
    fn default() -> Self
    {
        Self::new()
    }
}

impl<const N: usize> SlotAccumulator<N>
{
    /// An accumulator with no round pushed and every slot `0`.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            slots: [0; N],
            rounds: 0,
        }
    }

    /// Add the next round's window from its delivered `caps` and its
    /// `presence` word. A present cap whose slot lies at or past `N` is
    /// handed to `overflow`, so the caller can release a cap it has no slot
    /// for instead of leaking it.
    ///
    /// # Errors
    /// [`bootstrap_errors::INVALID`] when the window does not decode (see
    /// [`spread_slots`]); nothing is recorded and no cap reaches
    /// `overflow`, so every cap of that round is still the caller's.
    pub fn push(
        &mut self,
        caps: &[u64],
        presence: u64,
        mut overflow: impl FnMut(u64),
    ) -> Result<(), u64>
    {
        let window = spread_slots(caps, presence)?;
        let base = self.rounds.saturating_mul(MSG_CAP_SLOTS_MAX);
        for (i, &cap) in window.iter().enumerate()
        {
            if cap == 0
            {
                continue;
            }
            match self.slots.get_mut(base.saturating_add(i))
            {
                Some(slot) => *slot = cap,
                None => overflow(cap),
            }
        }
        // A saturated count puts every later cap past `N`, to `overflow`.
        self.rounds = self.rounds.saturating_add(1);
        Ok(())
    }

    /// The slots filled so far.
    #[must_use]
    pub fn slots(&self) -> &[u64; N]
    {
        &self.slots
    }
}

// ── Child side ──────────────────────────────────────────────────────────────

/// Request the next bootstrap round from the creator.
///
/// Blocks until the creator replies. On a `MORE`/`DONE` reply, returns a
/// [`BootstrapRound`] whose `caps` and `data` fields are stack-owned copies
/// of the received payload — the per-thread IPC buffer is scratch after
/// return and nested IPC cannot clobber the round.
///
/// # Safety
/// `ipc_buf` must point to the caller thread's registered IPC buffer page.
///
/// # Errors
/// * `Err(code)` with the low byte of any reply label other than
///   [`MORE`] / [`DONE`]: the creator's [`bootstrap_errors::NO_CHILD`] or
///   [`bootstrap_errors::INVALID`], `0xFD` when the creator's request gate refused the request
///   ([`crate::gate::REQUEST_REFUSED`]), or `0xFF` when the kernel's
///   reply-cap transfer failed (`IPC_REPLY_TRANSFER_FAILED`). Any caps such
///   a reply delivered are deleted.
/// * `Err(bootstrap_errors::INVALID)` if the underlying IPC fails, or if
///   the reply's label disagrees with its payload: the delivered cap count
///   differs from the count the label declares, or the label declares more
///   data words than a message carries. The caps such a reply delivered
///   are deleted.
#[expect(
    clippy::large_stack_frames,
    reason = "the request and reply `IpcMessage`s (568 B each) and the returned `BootstrapRound` \
              (568 B) with its `caps` and `data` copies; on its caller's stack, 32 KiB at the \
              smallest (a std process's main thread)"
)]
pub unsafe fn request_round(creator_ep: u64, ipc_buf: *mut u64) -> Result<BootstrapRound, u64>
{
    let request = IpcMessage::new(REQUEST);
    // SAFETY: caller guarantees `ipc_buf` is the registered IPC buffer.
    let reply = unsafe { crate::ipc_call(creator_ep, &request, ipc_buf) }
        .map_err(|_| bootstrap_errors::INVALID)?;
    // A refused or malformed reply's caps reach no caller; release them
    // rather than leak them.
    round_of(&reply).inspect_err(|_| delete_slots(reply.caps()))
}

/// The round a creator's reply to [`REQUEST`] gives: on a [`MORE`] or
/// [`DONE`] base, the delivered caps and the delivered data words, of which
/// the first `min(declared, delivered)` are valid, and whether it is the
/// last. The reply's other bases are the creator's error code, returned as
/// it is.
///
/// # Errors
/// The reply's base when it is neither `MORE` nor `DONE`, and
/// [`bootstrap_errors::INVALID`] when its label disagrees with its payload:
/// the delivered cap count differs from the count the label declares, or the
/// label declares more data words than a message carries.
pub(crate) fn round_of(reply: &IpcMessage) -> Result<BootstrapRound, u64>
{
    let base = unpack_base(reply.label);
    if base != MORE && base != DONE
    {
        return Err(base);
    }
    let reply_caps = reply.caps();
    let data_words = unpack_data_words(reply.label);
    // The label is the creator's word; a mismatch with what the kernel
    // delivered is refused in every build.
    if reply_caps.len() != unpack_cap_count(reply.label) || data_words > MSG_DATA_WORDS_MAX
    {
        return Err(bootstrap_errors::INVALID);
    }
    // `IpcMessage` holds at most `MSG_CAP_SLOTS_MAX` caps and
    // `MSG_DATA_WORDS_MAX` words, so each copy covers its source.
    let mut caps = [0u64; MSG_CAP_SLOTS_MAX];
    for (dst, &src) in caps.iter_mut().zip(reply_caps)
    {
        *dst = src;
    }
    let mut data = [0u64; MSG_DATA_WORDS_MAX];
    let words = reply.words();
    for (dst, &src) in data.iter_mut().zip(words)
    {
        *dst = src;
    }
    Ok(BootstrapRound {
        caps,
        cap_count: reply_caps.len(),
        data,
        data_words: data_words.min(words.len()),
        done: base == DONE,
    })
}

/// Drain a creator's slot rounds (see [`slot_rounds`]) into `N` positional
/// slots: request rounds until one is marked [`DONE`], spreading each over
/// the next `MSG_CAP_SLOTS_MAX` slots by the presence word in its `data[0]`.
/// A slot no round filled is `0`; a delivered cap past slot `N` is deleted.
///
/// The round loop has no count bound: the creator serving it created this
/// process and already holds full authority over it, so an endless stream of
/// rounds grants it nothing it lacks.
///
/// # Safety
/// `ipc_buf` must point to the caller thread's registered IPC buffer page.
///
/// # Errors
/// The [`request_round`] error of a failed round, or
/// [`bootstrap_errors::INVALID`] for a round with no presence word or one
/// that does not decode. On an error every cap received so far is deleted.
pub unsafe fn request_slots<const N: usize>(
    creator_ep: u64,
    ipc_buf: *mut u64,
) -> Result<[u64; N], u64>
{
    let mut acc = SlotAccumulator::<N>::new();
    loop
    {
        // SAFETY: caller guarantees `ipc_buf` is the registered IPC buffer.
        let round = match unsafe { request_round(creator_ep, ipc_buf) }
        {
            Ok(round) => round,
            Err(code) =>
            {
                delete_slots(acc.slots());
                return Err(code);
            }
        };
        // `request_round` keeps `cap_count <= MSG_CAP_SLOTS_MAX`.
        let delivered = round.caps.get(..round.cap_count).unwrap_or_default();
        let pushed = match round_slots(&round)
        {
            Some((caps, presence)) => acc.push(caps, presence, |cap| {
                let _ = syscall::cap_delete(cap);
            }),
            None => Err(bootstrap_errors::INVALID),
        };
        if let Err(code) = pushed
        {
            delete_slots(delivered);
            delete_slots(acc.slots());
            return Err(code);
        }
        if round.done
        {
            return Ok(acc.slots);
        }
    }
}

/// Delete every non-zero cap in `caps`.
fn delete_slots(caps: &[u64])
{
    for &cap in caps
    {
        if cap != 0
        {
            let _ = syscall::cap_delete(cap);
        }
    }
}

// ── Creator side ────────────────────────────────────────────────────────────

/// Reply to a pending [`REQUEST`] with the next round. Caps past
/// `MSG_CAP_SLOTS_MAX` are silently dropped.
///
/// # Safety
/// `ipc_buf` must point to the caller thread's registered IPC buffer page.
///
/// # Errors
/// Returns a negative kernel error code from the underlying IPC.
///
/// # Panics
/// Panics when `data` is longer than `MSG_DATA_WORDS_MAX` words.
#[expect(
    clippy::large_stack_frames,
    reason = "the message builder, its copies and the built `msg` (an `IpcMessage`, 568 B each); \
              on its caller's stack, 16 KiB at the smallest (init's)"
)]
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "`done` is the round's terminal flag, sent in the reply label"
)]
pub unsafe fn reply_round(
    done: bool,
    cap_slots: &[u64],
    data: &[u64],
    ipc_buf: *mut u64,
) -> Result<(), i64>
{
    let cap_count = cap_slots.len().min(MSG_CAP_SLOTS_MAX);
    let label = pack_reply_label(done, cap_count, data.len());
    let mut builder = IpcMessage::builder(label);
    if !data.is_empty()
    {
        builder = builder.words(0, data);
    }
    for &slot in cap_slots.iter().take(cap_count)
    {
        builder = builder.cap(slot);
    }
    let msg = builder.build();
    // SAFETY: caller guarantees `ipc_buf` is the registered IPC buffer.
    unsafe { crate::ipc_reply(&msg, ipc_buf) }
}

/// Reply to a pending [`REQUEST`] with an error code.
///
/// # Safety
/// `ipc_buf` must point to the caller thread's registered IPC buffer page.
///
/// # Errors
/// Returns a negative kernel error code from the underlying IPC.
pub unsafe fn reply_error(code: u64, ipc_buf: *mut u64) -> Result<(), i64>
{
    let msg = IpcMessage::new(code);
    // SAFETY: caller guarantees `ipc_buf` is the registered IPC buffer.
    unsafe { crate::ipc_reply(&msg, ipc_buf) }
}

/// The interval, in milliseconds, at which a creator's watched wait for a
/// child's bootstrap request ([`serve_round_watched`]) reads whether the
/// child has died. A tuning value that bounds no capacity: a request wakes the
/// wait at once, so the interval is only how late a child that died before its
/// request is seen, at one liveness read per expiry, and per other sender's
/// request, while a live child is slow to ask. Every creator that serves
/// through [`serve_round_watched`] waits at this interval.
pub const WATCH_POLL_MS: u64 = 50;

/// The longest, in milliseconds, from a child's `START_PROCESS` to the end of
/// its last bootstrap round before a fatal service that created it ends the
/// rounds ([`serve_round_until`]) and takes the child as hung: a tuning bound,
/// twice the worst healthy start to a bootstrap request measured under load
/// (docs/limits.md).
pub const ROUNDS_BOUND_MS: u64 = 12_000;

/// The exit reason of a thread whose `cap_info(CAP_INFO_THREAD_STATE)` read,
/// `state`, shows it dead, else `None`. An exited thread gives the reason the
/// kernel recorded, the low half of the packed state. A cap that no longer
/// resolves gives `EXIT_KILLED`, since procmgr's teardown of a process revokes
/// the caps on its threads. A thread that runs or has not started shows
/// nothing.
#[must_use]
pub fn thread_death(state: Result<u64, i64>) -> Option<u64>
{
    match state
    {
        Ok(packed) if packed >> 32 == u64::from(syscall_abi::THREAD_STATE_EXITED) =>
        {
            Some(packed & 0xFFFF_FFFF)
        }
        Ok(_) => None,
        Err(_) => Some(syscall_abi::EXIT_KILLED),
    }
}

/// [`thread_death`] of the thread `thread_cap` names, read with `cap_info`:
/// the liveness check a creator gives [`serve_round_watched`] for a child
/// whose main-thread cap it holds.
#[must_use]
pub fn thread_cap_death(thread_cap: u64) -> Option<u64>
{
    thread_death(syscall::cap_info(
        thread_cap,
        syscall_abi::CAP_INFO_THREAD_STATE,
    ))
}

/// Why [`serve_round_watched`] ended without its round delivered.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ServeFailure
{
    /// The round failed, the child still alive: the request gate refused the
    /// child's own message, the reply that carried the round failed, which has
    /// woken the child with an error, or the receive itself failed. Another
    /// sender's request never fails a round.
    Refused,
    /// The child died before the round reached it: its exit reason, as the
    /// caller's liveness check read it.
    ChildDied(u64),
}

/// Why [`serve_round_until`] ended without its round delivered.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RoundEnd<X>
{
    /// The round failed or the child died, as for [`serve_round_watched`].
    Failed(ServeFailure),
    /// The caller's `stop` ended the wait for the child's request, with its
    /// reason: the child lives and none was received from it. Its request can
    /// be queued, unanswered, behind other senders'.
    Stopped(X),
}

/// Receive the bootstrap request of the child badged `expected_badge`, a
/// client badge, on `bootstrap_ep` and answer it with the round (caps, data
/// and the `done` flag) when the request gate admits it by [`TABLE`]. A
/// message the gate refuses is answered its refusal, its capabilities deleted;
/// one of the child's own fails the round.
///
/// The endpoint can serve many children, and each keeps its SEND on it after
/// its rounds, so a message on another badge says nothing about this child: it
/// is answered its refusal, or [`bootstrap_errors::NO_CHILD`] when the gate
/// admits it, and the wait goes on.
///
/// The child can die before its request, so the wait for the request is a
/// receive bounded at `poll_ms` milliseconds, and after each one that expires
/// or takes another sender's message `child_death` is read, which gives the
/// child's exit reason once it has died and `None` while it lives. A dead
/// child ends the wait, however many messages the other senders queue. A
/// receive an upcall or a thread stop cancels (`Interrupted`) took no request,
/// and is read as an expiry and received again. A round that fails is
/// read against `child_death` as well, so a child that died after its request,
/// before the reply reached it, is a death and not a refusal. A live child that
/// sends no request is waited for without end, `poll_ms` at a time.
///
/// `poll_ms` is taken between 1 and one below `syscall::WAIT_TRY_ONCE`, so
/// the receive neither waits without bound (`0`) nor spins (`WAIT_TRY_ONCE`).
///
/// # Safety
/// `ipc_buf` must point to the caller thread's registered IPC buffer page.
///
/// # Errors
/// * `Err(ServeFailure::ChildDied(reason))` — the child died before the round
///   reached it.
/// * `Err(ServeFailure::Refused)` — the round failed, and the child lives.
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "`done` is the round's terminal flag, sent in the reply label"
)]
#[expect(
    clippy::too_many_arguments,
    reason = "the round's six, and the poll interval and the liveness check the watch adds"
)]
pub unsafe fn serve_round_watched(
    bootstrap_ep: u64,
    expected_badge: u64,
    ipc_buf: *mut u64,
    done: bool,
    caps: &[u64],
    data: &[u64],
    poll_ms: u64,
    child_death: impl FnMut() -> Option<u64>,
) -> Result<(), ServeFailure>
{
    // SAFETY: caller guarantees `ipc_buf` is the registered IPC buffer.
    let served = unsafe {
        serve_round_until(
            bootstrap_ep,
            expected_badge,
            ipc_buf,
            done,
            caps,
            data,
            poll_ms,
            child_death,
            || None::<core::convert::Infallible>,
        )
    };
    served.map_err(|end| match end
    {
        RoundEnd::Failed(failure) => failure,
        RoundEnd::Stopped(never) => match never {},
    })
}

/// [`serve_round_watched`] with a caller's end to the wait: after each
/// receive that expires or takes another sender's message, `child_death` is
/// read first, then `stop`, and a `stop` that gives a reason ends the wait
/// with it ([`RoundEnd::Stopped`]). A creator bounds the round so: `stop`
/// gives a reason once its deadline has passed. The deadline is so kept to
/// within one `poll_ms`, whatever the other senders queue. A child that dies
/// by then is a death, not a stop.
///
/// # Safety
/// `ipc_buf` must point to the caller thread's registered IPC buffer page.
///
/// # Errors
/// * `Err(RoundEnd::Failed(_))` — as [`serve_round_watched`]'s errors.
/// * `Err(RoundEnd::Stopped(x))` — `stop` gave `x` before a request of the
///   child's was received; the child lives, and its request can be queued
///   already, behind other senders', or still come.
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "`done` is the round's terminal flag, sent in the reply label"
)]
#[expect(
    clippy::too_many_arguments,
    reason = "the round's six, and the poll interval, the liveness check and the stop the \
              watch adds"
)]
pub unsafe fn serve_round_until<X>(
    bootstrap_ep: u64,
    expected_badge: u64,
    ipc_buf: *mut u64,
    done: bool,
    caps: &[u64],
    data: &[u64],
    poll_ms: u64,
    mut child_death: impl FnMut() -> Option<u64>,
    mut stop: impl FnMut() -> Option<X>,
) -> Result<(), RoundEnd<X>>
{
    let poll_ms = poll_ms.clamp(1, syscall::WAIT_TRY_ONCE.saturating_sub(1));
    await_request(
        expected_badge,
        // SAFETY: caller guarantees `ipc_buf` is the registered IPC buffer.
        || unsafe { crate::ipc_recv_timeout(bootstrap_ep, ipc_buf, poll_ms) },
        |refusal| {
            // A sender that is gone takes no refusal, and none is owed it.
            // SAFETY: same invariant.
            let _ = unsafe { crate::ipc_reply(refusal, ipc_buf) };
        },
        |cap| {
            // A delete that fails leaves nothing to act on, as in `gate::gate`.
            let _ = syscall::cap_delete(cap);
        },
        &mut child_death,
        &mut stop,
    )?;
    // SAFETY: same invariant.
    unsafe { reply_round(done, caps, data, ipc_buf) }
        .map_err(|_| RoundEnd::Failed(failure(&mut child_death)))
}

/// Wait for the request of the child badged `expected_badge`, which the
/// caller then answers with the round. Each message `recv` gives that is not
/// it is refused as [`request_refusal`] says, through `refuse` and `delete`.
/// A refused message of the child's own ends the wait as the round's failure;
/// one of another sender's does not.
///
/// `child_death`, then `stop`, is read after each `recv` that did not end the
/// wait: one that expired (`WouldBlock`), was cancelled (`Interrupted`, which
/// took no request), or took another sender's message, so no flood of those
/// keeps a dead child or a passed deadline from being seen. A dead child ends
/// the wait with its exit reason, and a `stop` that gives a reason with that
/// reason. Any other error of `recv` fails the round, or is the child's death
/// when it has died.
fn await_request<X>(
    expected_badge: u64,
    mut recv: impl FnMut() -> Result<IpcMessage, i64>,
    mut refuse: impl FnMut(&IpcMessage),
    mut delete: impl FnMut(u64),
    child_death: &mut impl FnMut() -> Option<u64>,
    stop: &mut impl FnMut() -> Option<X>,
) -> Result<(), RoundEnd<X>>
{
    loop
    {
        match recv()
        {
            Ok(request) =>
            {
                let Some(refusal) = request_refusal(&request, expected_badge, &mut delete)
                else
                {
                    return Ok(());
                };
                refuse(&refusal);
                if request.badge == expected_badge
                {
                    return Err(RoundEnd::Failed(failure(child_death)));
                }
            }
            Err(e)
                if e == SyscallError::WouldBlock as i64
                    || e == SyscallError::Interrupted as i64 =>
            {}
            Err(_) => return Err(RoundEnd::Failed(failure(child_death))),
        }
        if let Some(reason) = child_death()
        {
            return Err(RoundEnd::Failed(ServeFailure::ChildDied(reason)));
        }
        if let Some(reason) = stop()
        {
            return Err(RoundEnd::Stopped(reason));
        }
    }
}

/// A round that failed, as a [`ServeFailure`]: the child's death when
/// `child_death` shows it dead, since no round reaches a dead child.
fn failure(child_death: &mut impl FnMut() -> Option<u64>) -> ServeFailure
{
    child_death().map_or(ServeFailure::Refused, ServeFailure::ChildDied)
}

/// The refusal a creator answers a received bootstrap `request` with; `None`
/// for the request it serves. A message [`TABLE`] does not admit gets the
/// gate's refusal, each capability it carries passed to `delete`, and an
/// admitted request whose badge is not `expected_badge`
/// [`bootstrap_errors::NO_CHILD`].
pub(crate) fn request_refusal(
    request: &IpcMessage,
    expected_badge: u64,
    delete: impl FnMut(u64),
) -> Option<IpcMessage>
{
    match gate_with(&TABLE, request, delete)
    {
        Err(refused) => Some(refused.reply()),
        Ok(_) if request.badge != expected_badge =>
        {
            Some(IpcMessage::new(bootstrap_errors::NO_CHILD))
        }
        Ok(_) => None,
    }
}

// ── Named rounds ────────────────────────────────────────────────────────────

/// The longest name a named round gives a capability, in bytes: the bound
/// of a published service name (`svcmgr_labels::NAME_MAX`), so a creator
/// can name a capability by the service name it reached it under.
pub const NAME_MAX: usize = 64;

/// The bytes of the names one named round carries at most:
/// `MSG_CAP_SLOTS_MAX` names of `NAME_MAX` bytes.
const NAMED_ROUND_BYTES: usize = MSG_CAP_SLOTS_MAX * NAME_MAX;

/// Data words a named round carries at most: the length word and the
/// names' bytes, 8 to a word.
pub const NAMED_ROUND_WORDS: usize = 1 + NAMED_ROUND_BYTES.div_ceil(8);

// A named round fits a message, each name's length fits its byte of
// `data[0]`, and the lengths of a round's caps fit the word.
const _: () = assert!(NAMED_ROUND_WORDS <= MSG_DATA_WORDS_MAX);
const _: () = assert!(NAME_MAX <= 0xFF);
const _: () = assert!(MSG_CAP_SLOTS_MAX <= 8);

/// Whether `name` may name a capability in a named round: 1 to
/// [`NAME_MAX`] bytes, each visible ASCII (`0x21..=0x7E`), so no name is
/// empty, cut short by a NUL, or holds a space or a control byte.
#[must_use]
pub fn valid_name(name: &[u8]) -> bool
{
    !name.is_empty() && name.len() <= NAME_MAX && name.iter().all(|b| (0x21..=0x7E).contains(b))
}

/// One round of named capabilities packed for the wire by [`pack_named`]:
/// the caps the round transfers and the data words that name them.
pub struct NamedRound
{
    caps: [u64; MSG_CAP_SLOTS_MAX],
    cap_count: usize,
    data: [u64; NAMED_ROUND_WORDS],
    data_words: usize,
}

impl NamedRound
{
    /// The caps the round transfers, none of them `0`.
    #[must_use]
    pub fn caps(&self) -> &[u64]
    {
        // `pack_named` keeps `cap_count <= MSG_CAP_SLOTS_MAX`.
        self.caps.get(..self.cap_count).unwrap_or_default()
    }

    /// The round's data words: the length word, then the names' bytes.
    #[must_use]
    pub fn data(&self) -> &[u64]
    {
        // `pack_named` keeps `data_words <= NAMED_ROUND_WORDS`.
        self.data.get(..self.data_words).unwrap_or_default()
    }
}

/// Pack one round of named capabilities, `names[i]` naming `caps[i]`.
///
/// Byte `i` of `data[0]` is the length of name `i`, and `0` past the
/// round's last cap. The names' bytes follow in `data[1..]`, concatenated
/// in cap order, 8 to a word, little-endian, the last word padded with zero
/// bytes; the round carries exactly `1 + ceil(total / 8)` data words, one
/// for a round with no caps, which a creator sends as the `DONE` round of a
/// child it names nothing to. A creator with more than `MSG_CAP_SLOTS_MAX`
/// entries sends them in windows of that many, the last marked `DONE`, and
/// the child gathers them with [`request_named`].
///
/// Returns `None` when `names` and `caps` differ in length, hold more than
/// `MSG_CAP_SLOTS_MAX` entries, a cap is `0`, or a name is not
/// [`valid_name`].
#[must_use]
pub fn pack_named(names: &[&[u8]], caps: &[u64]) -> Option<NamedRound>
{
    if names.len() != caps.len() || caps.len() > MSG_CAP_SLOTS_MAX
    {
        return None;
    }
    let mut bytes = [0u8; NAMED_ROUND_BYTES];
    let mut total = 0usize;
    let mut round = NamedRound {
        caps: [0; MSG_CAP_SLOTS_MAX],
        cap_count: caps.len(),
        data: [0; NAMED_ROUND_WORDS],
        data_words: 1,
    };
    let mut lengths = [0u8; 8];
    for (i, (&name, &cap)) in names.iter().zip(caps).enumerate()
    {
        if cap == 0 || !valid_name(name)
        {
            return None;
        }
        *round.caps.get_mut(i)? = cap;
        *lengths.get_mut(i)? = u8::try_from(name.len()).ok()?;
        let end = total.checked_add(name.len())?;
        bytes.get_mut(total..end)?.copy_from_slice(name);
        total = end;
    }
    *round.data.first_mut()? = u64::from_le_bytes(lengths);
    let name_words = total.div_ceil(8);
    let words = round.data.get_mut(1..name_words.checked_add(1)?)?;
    for (word, chunk) in words.iter_mut().zip(bytes.chunks(8))
    {
        let mut le = [0u8; 8];
        le.copy_from_slice(chunk);
        *word = u64::from_le_bytes(le);
    }
    round.data_words = name_words.checked_add(1)?;
    Some(round)
}

/// One named round as a child reads it with [`unpack_named`]: the caps it
/// delivered and the name of each.
pub struct NamedWindow
{
    caps: [u64; MSG_CAP_SLOTS_MAX],
    names: [[u8; NAME_MAX]; MSG_CAP_SLOTS_MAX],
    lengths: [u8; MSG_CAP_SLOTS_MAX],
    count: usize,
}

impl NamedWindow
{
    /// The number of named caps the round delivered.
    #[must_use]
    pub fn len(&self) -> usize
    {
        self.count
    }

    /// Whether the round delivered no cap.
    #[must_use]
    pub fn is_empty(&self) -> bool
    {
        self.count == 0
    }

    /// The window of `names[i]` naming `caps[i]`, as [`unpack_named`] reads
    /// a round packed from them, for the proofs of a [`NameTable`]; `None`
    /// when they differ in length, hold more than `MSG_CAP_SLOTS_MAX`
    /// entries, or a name is longer than [`NAME_MAX`].
    #[cfg(kani)]
    pub(crate) fn of(names: &[&[u8]], caps: &[u64]) -> Option<Self>
    {
        if names.len() != caps.len() || caps.len() > MSG_CAP_SLOTS_MAX
        {
            return None;
        }
        let mut window = Self {
            caps: [0; MSG_CAP_SLOTS_MAX],
            names: [[0; NAME_MAX]; MSG_CAP_SLOTS_MAX],
            lengths: [0; MSG_CAP_SLOTS_MAX],
            count: caps.len(),
        };
        for (i, ((slot_name, slot_len), slot_cap)) in window
            .names
            .iter_mut()
            .zip(window.lengths.iter_mut())
            .zip(window.caps.iter_mut())
            .enumerate()
        {
            if let (Some(&name), Some(&cap)) = (names.get(i), caps.get(i))
            {
                slot_name.get_mut(..name.len())?.copy_from_slice(name);
                *slot_len = u8::try_from(name.len()).ok()?;
                *slot_cap = cap;
            }
        }
        Some(window)
    }

    /// Entry `i` of the round: its name and the cap it names, or `None` past
    /// the round's caps.
    #[must_use]
    pub fn entry(&self, i: usize) -> Option<(&[u8], u64)>
    {
        if i >= self.count
        {
            return None;
        }
        let len = usize::from(*self.lengths.get(i)?);
        Some((self.names.get(i)?.get(..len)?, *self.caps.get(i)?))
    }

    /// The round's entries in cap order: each name and the cap it names.
    pub fn entries(&self) -> impl Iterator<Item = (&[u8], u64)>
    {
        self.names
            .iter()
            .zip(self.lengths)
            .zip(self.caps)
            .take(self.count)
            .map(|((name, len), cap)| (name.get(..usize::from(len)).unwrap_or_default(), cap))
    }
}

/// Read a named round (see [`pack_named`]) from a received round.
///
/// # Errors
/// [`bootstrap_errors::INVALID`] when the round's `cap_count` or
/// `data_words` is past its array, it carries no data word, the length of
/// a delivered cap's name is `0` or past [`NAME_MAX`], a length byte past
/// the delivered caps is not `0`, the round carries other than
/// `1 + ceil(total / 8)` data words, a name's byte is not visible ASCII, or
/// a padding byte is not `0`. The round's caps stay the caller's. A
/// delivered cap of `0`, the handle the kernel delivers for a cap a revoke
/// freed in transfer, is read and named like any other, though no pack
/// makes it.
pub fn unpack_named(round: &BootstrapRound) -> Result<NamedWindow, u64>
{
    let invalid = bootstrap_errors::INVALID;
    let caps = round.caps.get(..round.cap_count).ok_or(invalid)?;
    let words = round.data.get(..round.data_words).ok_or(invalid)?;
    let (&length_word, name_words) = words.split_first().ok_or(invalid)?;
    let lengths = length_word.to_le_bytes();
    let mut total = 0usize;
    for (i, &len) in lengths.iter().enumerate()
    {
        let named = i < caps.len();
        if named != (len != 0) || usize::from(len) > NAME_MAX
        {
            return Err(invalid);
        }
        total = total.saturating_add(usize::from(len));
    }
    if name_words.len() != total.div_ceil(8)
    {
        return Err(invalid);
    }
    // The names' words hold `total` bytes and fewer than 8 of padding.
    for i in 0..name_words.len().saturating_mul(8)
    {
        let byte = name_byte(name_words, i);
        let good = if i < total
        {
            (0x21..=0x7E).contains(&byte)
        }
        else
        {
            byte == 0
        };
        if !good
        {
            return Err(invalid);
        }
    }
    let mut window = NamedWindow {
        caps: [0; MSG_CAP_SLOTS_MAX],
        names: [[0; NAME_MAX]; MSG_CAP_SLOTS_MAX],
        lengths: [0; MSG_CAP_SLOTS_MAX],
        count: caps.len(),
    };
    for (i, (slot_cap, slot_len)) in window
        .caps
        .iter_mut()
        .zip(window.lengths.iter_mut())
        .enumerate()
    {
        if let Some(&cap) = caps.get(i)
        {
            *slot_cap = cap;
            *slot_len = *lengths.get(i).ok_or(invalid)?;
        }
    }
    // One pass over the names' bytes: byte `j` is byte `k` of name `entry`.
    // Every delivered name holds at least one byte, so `entry` stays below
    // the round's count while `j` is below `total`.
    let (mut entry, mut k) = (0usize, 0usize);
    for j in 0..total
    {
        let len = usize::from(*window.lengths.get(entry).ok_or(invalid)?);
        *window
            .names
            .get_mut(entry)
            .and_then(|name| name.get_mut(k))
            .ok_or(invalid)? = name_byte(name_words, j);
        k = k.saturating_add(1);
        if k >= len
        {
            entry = entry.saturating_add(1);
            k = 0;
        }
    }
    Ok(window)
}

/// Byte `i` of a named round's names, 8 to a word of `words`, little-endian;
/// `0` past the words.
fn name_byte(words: &[u64], i: usize) -> u8
{
    words
        .get(i / 8)
        .and_then(|word| word.to_le_bytes().get(i % 8).copied())
        .unwrap_or(0)
}

/// One capability of a [`NameTable`] and its name.
#[derive(Clone, Copy)]
struct NameEntry
{
    name: [u8; NAME_MAX],
    len: u8,
    cap: u64,
}

impl NameEntry
{
    const EMPTY: Self = Self {
        name: [0; NAME_MAX],
        len: 0,
        cap: 0,
    };

    fn name(&self) -> &[u8]
    {
        self.name.get(..usize::from(self.len)).unwrap_or_default()
    }
}

/// The capabilities a child's named rounds gave it, found by name: at most
/// `N` entries, one per name, which the table owns.
pub struct NameTable<const N: usize>
{
    entries: [NameEntry; N],
    count: usize,
}

impl<const N: usize> Default for NameTable<N>
{
    fn default() -> Self
    {
        Self::new()
    }
}

impl<const N: usize> NameTable<N>
{
    /// A table with no entry.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            entries: [NameEntry::EMPTY; N],
            count: 0,
        }
    }

    /// Add a round's entries in order. An entry whose name the table already
    /// holds, or one that finds the table full, is handed to `overflow`, so
    /// the caller releases a cap it has no place for instead of leaking it;
    /// the first entry of a name keeps the name.
    pub fn push(&mut self, window: &NamedWindow, mut overflow: impl FnMut(u64))
    {
        for (name, cap) in window.entries()
        {
            if self.get(name).is_some()
            {
                overflow(cap);
                continue;
            }
            let (Some(entry), Ok(len)) =
                (self.entries.get_mut(self.count), u8::try_from(name.len()))
            else
            {
                overflow(cap);
                continue;
            };
            let Some(dst) = entry.name.get_mut(..name.len())
            else
            {
                overflow(cap);
                continue;
            };
            dst.copy_from_slice(name);
            entry.len = len;
            entry.cap = cap;
            self.count = self.count.saturating_add(1);
        }
    }

    /// The cap the table holds under `name`, which stays the table's.
    #[must_use]
    pub fn get(&self, name: &[u8]) -> Option<u64>
    {
        self.held()
            .iter()
            .find(|entry| entry.name() == name)
            .map(|entry| entry.cap)
    }

    /// The number of entries the table holds.
    #[must_use]
    pub fn len(&self) -> usize
    {
        self.count
    }

    /// Whether the table holds no entry.
    #[must_use]
    pub fn is_empty(&self) -> bool
    {
        self.count == 0
    }

    /// Every cap the table holds, in the order its entries arrived.
    pub fn caps(&self) -> impl Iterator<Item = u64> + '_
    {
        self.held().iter().map(|entry| entry.cap)
    }

    /// Forget every entry without releasing its cap: for a table whose caps
    /// the caller has released, or whose slots name nothing it holds.
    pub fn clear(&mut self)
    {
        *self = Self::new();
    }

    fn held(&self) -> &[NameEntry]
    {
        self.entries.get(..self.count).unwrap_or_default()
    }
}

/// Drain a creator's named rounds into `table`: request rounds until one is
/// marked [`DONE`], reading each with [`unpack_named`] and adding its
/// entries with [`NameTable::push`], which deletes a cap whose name the
/// table holds or that finds it full.
///
/// The round loop has no count bound, as [`request_slots`]'s has none: the
/// creator serving it created this process and holds full authority over it.
///
/// # Safety
/// `ipc_buf` must point to the caller thread's registered IPC buffer page.
///
/// # Errors
/// The [`request_round`] error of a failed round, or
/// [`bootstrap_errors::INVALID`] for a round that does not decode. On an
/// error the caps of the failed round and every cap `table` holds are
/// deleted, and `table` is cleared.
pub unsafe fn request_named<const N: usize>(
    creator_ep: u64,
    ipc_buf: *mut u64,
    table: &mut NameTable<N>,
) -> Result<(), u64>
{
    let failed = |table: &mut NameTable<N>, code: u64| {
        for cap in table.caps()
        {
            let _ = syscall::cap_delete(cap);
        }
        table.clear();
        Err(code)
    };
    loop
    {
        // SAFETY: caller guarantees `ipc_buf` is the registered IPC buffer.
        let round = match unsafe { request_round(creator_ep, ipc_buf) }
        {
            Ok(round) => round,
            Err(code) => return failed(table, code),
        };
        match unpack_named(&round)
        {
            Ok(window) => table.push(&window, |cap| {
                let _ = syscall::cap_delete(cap);
            }),
            Err(code) =>
            {
                // `request_round` keeps `cap_count <= MSG_CAP_SLOTS_MAX`.
                delete_slots(round.caps.get(..round.cap_count).unwrap_or_default());
                return failed(table, code);
            }
        }
        if round.done
        {
            return Ok(());
        }
    }
}

#[cfg(kani)]
mod proofs
{
    //! The contract of a creator's round reply, a child's request and a
    //! round's positional slots and names (`crate::property`): every reply of
    //! any label and up to 4 data words, every named round of up to 2, every
    //! request of any label and badge against any expected badge, and every
    //! window of up to `MSG_CAP_SLOTS_MAX` caps under any presence word.

    use crate::property;

    /// Every round reply is read exactly. The longest loops are the builder's
    /// walk of the capabilities and the copies and spread of at most
    /// `MSG_CAP_SLOTS_MAX` caps and 4 words, which an unwind bound of
    /// `MSG_CAP_SLOTS_MAX + 2` covers.
    #[kani::proof]
    #[kani::unwind(6)]
    fn every_round_is_read_exactly()
    {
        property::bootstrap::round_holds(&property::any_message::<4>());
    }

    /// Every named round of up to 2 data words, a length word and 8 bytes
    /// of names, is read exactly. The longest loops are the 8 length bytes
    /// and the 8 name bytes, which an unwind bound of 10 covers. The pack
    /// and the table of `named_round_holds` are proved by the two harnesses
    /// below: the three in one problem exhaust the solver's memory.
    #[kani::proof]
    #[kani::unwind(10)]
    fn every_named_round_is_read_exactly()
    {
        property::bootstrap::named_read_holds(&property::any_message::<2>());
    }

    /// Every round of `MSG_CAP_SLOTS_MAX` caps, each named by one byte, is
    /// packed exactly (a cap of `0` and a byte that is not visible ASCII
    /// refused) and reads back to its entries; longer names and other
    /// counts are read by `every_named_round_is_read_exactly`, and every
    /// round of the replay and the fuzz target is also packed back. The
    /// longest loops are the 8 length bytes, which an unwind bound of 10
    /// covers.
    #[kani::proof]
    #[kani::unwind(10)]
    fn every_named_round_packs_and_reads_back()
    {
        let bytes: [u8; syscall_abi::MSG_CAP_SLOTS_MAX] = kani::any();
        let caps: [u64; syscall_abi::MSG_CAP_SLOTS_MAX] = kani::any();
        let mut names: [&[u8]; syscall_abi::MSG_CAP_SLOTS_MAX] =
            [&[]; syscall_abi::MSG_CAP_SLOTS_MAX];
        for (name, byte) in names.iter_mut().zip(bytes.chunks(1))
        {
            *name = byte;
        }
        property::bootstrap::named_pack_round_trip_holds(&names, &caps);
    }

    /// A table of 2 entries takes the window of `MSG_CAP_SLOTS_MAX` caps,
    /// each named by one byte, as stated: 4 entries reach a full table, a
    /// repeated name, and a cap handed back. The window is built from its
    /// entries, without the codec the harnesses above prove, so the longest
    /// loops are the 4 entries and the 2 held names, which an unwind bound
    /// of 6 covers.
    #[kani::proof]
    #[kani::unwind(6)]
    fn every_named_table_keeps_each_first_cap()
    {
        let bytes: [u8; syscall_abi::MSG_CAP_SLOTS_MAX] = kani::any();
        let caps: [u64; syscall_abi::MSG_CAP_SLOTS_MAX] = kani::any();
        let mut names: [&[u8]; syscall_abi::MSG_CAP_SLOTS_MAX] =
            [&[]; syscall_abi::MSG_CAP_SLOTS_MAX];
        for (name, byte) in names.iter_mut().zip(bytes.chunks(1))
        {
            *name = byte;
        }
        property::bootstrap::named_table_of_holds(&names, &caps);
    }

    /// Every label, badge, capability set and request of up to 6 data words is
    /// decided by the bootstrap table's first check that fails, its badge
    /// decoded at its bits, its capabilities deleted when it is refused, and
    /// its reply the refusal's. The longest loop is the byte compare of the
    /// admitted request's 6 data words with the message's, 48 bytes, so an
    /// unwind bound of 50 covers it and the walks of the 4 capabilities.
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

    /// Every request of up to one data word is answered as its table and the
    /// badge expected of it say. The longest loops are the walks of the 4
    /// capabilities, which an unwind bound of 6 covers.
    #[kani::proof]
    #[kani::unwind(6)]
    fn every_request_is_judged_exactly()
    {
        let mut request = property::any_message::<1>();
        request.badge = kani::any();
        property::bootstrap::request_refusal_holds(&request, kani::any());
    }

    /// Every window spreads exactly, and a 6-slot accumulator takes it twice
    /// exactly. The longest loop is the comparison of the 6 slots, which an
    /// unwind bound of 7 covers.
    #[kani::proof]
    #[kani::unwind(7)]
    fn every_window_spreads_exactly()
    {
        let caps: [u64; syscall_abi::MSG_CAP_SLOTS_MAX] = kani::any();
        let count: usize = kani::any();
        kani::assume(count <= syscall_abi::MSG_CAP_SLOTS_MAX);
        property::bootstrap::spread_holds(&caps[..count], kani::any());
    }
}

#[cfg(test)]
mod tests
{
    extern crate std;

    use std::vec::Vec;

    use super::*;

    /// The round a child receives for `packed`, as `request_round` builds it.
    fn received(packed: &PackedSlots) -> BootstrapRound
    {
        let mut round = BootstrapRound {
            caps: [0; MSG_CAP_SLOTS_MAX],
            cap_count: packed.caps().len(),
            data: [0; MSG_DATA_WORDS_MAX],
            data_words: 1,
            done: true,
        };
        round.caps[..packed.caps().len()].copy_from_slice(packed.caps());
        round.data[0] = packed.presence();
        round
    }

    #[test]
    fn slots_round_trip_with_every_slot_present_or_absent()
    {
        for mask in 0u32..(1 << MSG_CAP_SLOTS_MAX)
        {
            let mut slots = [0u64; MSG_CAP_SLOTS_MAX];
            for (i, slot) in slots.iter_mut().enumerate()
            {
                if mask & (1 << i) != 0
                {
                    *slot = 0x40 + i as u64;
                }
            }
            let packed = pack_slots(&slots);
            assert_eq!(unpack_slots(&received(&packed)), Ok(slots));
        }
    }

    // The kernel refuses a message carrying a null cap slot, so an absent
    // slot must leave the cap list rather than ride in it as `0`.
    #[test]
    fn an_absent_slot_is_left_off_the_cap_list()
    {
        let packed = pack_slots(&[0x41, 0, 0x43]);
        assert_eq!(packed.caps(), &[0x41, 0x43]);
        assert_eq!(packed.presence(), 0b101);
    }

    #[test]
    fn a_round_without_its_presence_word_is_invalid()
    {
        let mut round = received(&pack_slots(&[0x41]));
        round.data_words = 0;
        assert_eq!(unpack_slots(&round), Err(bootstrap_errors::INVALID));
    }

    // The defect caught: a round whose public counts are past their arrays,
    // which panicked on the slice instead of reading as malformed.
    #[test]
    fn a_round_with_a_count_past_its_array_is_invalid()
    {
        let mut caps_past = received(&pack_slots(&[0x41]));
        caps_past.cap_count = MSG_CAP_SLOTS_MAX + 1;
        assert_eq!(unpack_slots(&caps_past), Err(bootstrap_errors::INVALID));

        let mut words_past = received(&pack_slots(&[0x41]));
        words_past.data_words = MSG_DATA_WORDS_MAX + 1;
        assert_eq!(unpack_slots(&words_past), Err(bootstrap_errors::INVALID));
    }

    #[test]
    fn a_presence_word_disagreeing_with_the_delivered_caps_is_invalid()
    {
        let mut more_bits = received(&pack_slots(&[0x41]));
        more_bits.data[0] = 0b11;
        assert_eq!(unpack_slots(&more_bits), Err(bootstrap_errors::INVALID));

        let mut fewer_bits = received(&pack_slots(&[0x41, 0x42]));
        fewer_bits.data[0] = 0b01;
        assert_eq!(unpack_slots(&fewer_bits), Err(bootstrap_errors::INVALID));
    }

    /// The slots a child holds after pushing every round of `slot_rounds`,
    /// and the caps handed to `overflow` (the crate is `no_std`, so a fixed
    /// buffer and its fill count).
    fn concatenated<const N: usize>(slots: &[u64]) -> ([u64; N], [u64; 8], usize)
    {
        let mut acc = SlotAccumulator::<N>::new();
        let mut dropped = [0u64; 8];
        let mut dropped_count = 0;
        for round in slot_rounds(slots)
        {
            acc.push(round.caps(), round.presence(), |cap| {
                dropped[dropped_count] = cap;
                dropped_count += 1;
            })
            .unwrap();
        }
        (*acc.slots(), dropped, dropped_count)
    }

    #[test]
    fn slots_past_one_round_split_into_windows_and_concatenate_back()
    {
        // Six slots, absent ones in both windows: two rounds, the second's
        // presence word relative to its own window.
        let slots = [0x41, 0, 0x43, 0x44, 0, 0x46];
        assert_eq!(slot_rounds(&slots).count(), 2);
        let second = slot_rounds(&slots).nth(1).unwrap();
        assert_eq!(second.caps(), &[0x46]);
        assert_eq!(second.presence(), 0b10);
        let (received, _, dropped) = concatenated::<6>(&slots);
        assert_eq!(received, slots);
        assert_eq!(dropped, 0);
    }

    #[test]
    fn no_slots_still_yield_one_empty_round()
    {
        assert_eq!(slot_rounds(&[]).count(), 1);
        let only = slot_rounds(&[]).next().unwrap();
        assert_eq!(only.caps(), []);
        assert_eq!(only.presence(), 0);
    }

    // A child that expects fewer slots than the creator sent must be handed
    // the extra caps to release, not lose them.
    #[test]
    fn caps_past_the_childs_slots_go_to_overflow()
    {
        let (slots, dropped, count) = concatenated::<2>(&[0x41, 0x42, 0x43, 0, 0x45]);
        assert_eq!(slots, [0x41, 0x42]);
        assert_eq!(&dropped[..count], &[0x43, 0x45]);
    }

    #[test]
    fn a_malformed_later_round_is_refused_and_records_nothing()
    {
        let mut acc = SlotAccumulator::<8>::new();
        acc.push(&[0x41], 0b1, |_| panic!("no overflow")).unwrap();
        assert_eq!(
            acc.push(&[0x45], 0b11, |_| panic!("no overflow")),
            Err(bootstrap_errors::INVALID)
        );
        assert_eq!(acc.slots(), &[0x41, 0, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn a_presence_bit_with_no_slot_is_invalid()
    {
        let mut round = received(&pack_slots(&[0x41]));
        round.cap_count = 2;
        round.caps[1] = 0x42;
        round.data[0] = 0b1 | (1 << MSG_CAP_SLOTS_MAX);
        assert_eq!(unpack_slots(&round), Err(bootstrap_errors::INVALID));
    }

    /// The badge of the child whose request a wait is for, and another
    /// sender's.
    const CHILD: u64 = 9;
    const OTHER: u64 = 8;

    const EXPIRED: Result<IpcMessage, i64> = Err(SyscallError::WouldBlock as i64);
    const INTERRUPTED: Result<IpcMessage, i64> = Err(SyscallError::Interrupted as i64);
    const BAD_CAP: Result<IpcMessage, i64> = Err(SyscallError::InvalidCapability as i64);

    /// A well-formed bootstrap request on `badge`.
    fn request(badge: u64) -> IpcMessage
    {
        IpcMessage {
            badge,
            ..IpcMessage::new(REQUEST)
        }
    }

    /// A request the gate refuses on `badge`, with two capabilities.
    fn malformed(badge: u64) -> IpcMessage
    {
        IpcMessage {
            badge,
            ..IpcMessage::builder(REQUEST).cap(0x41).cap(0x42).build()
        }
    }

    /// A `recv` that gives each of `results` in turn, then panics.
    fn script(
        results: impl IntoIterator<Item = Result<IpcMessage, i64>>,
    ) -> impl FnMut() -> Result<IpcMessage, i64>
    {
        let mut next = results.into_iter();
        move || next.next().expect("await_request received past its script")
    }

    /// Wait for the request of the child badged `expected`: how the wait
    /// ended, the label of each refusal it answered, and how many
    /// capabilities it deleted.
    fn wait<X>(
        expected: u64,
        recv: impl FnMut() -> Result<IpcMessage, i64>,
        mut child_death: impl FnMut() -> Option<u64>,
        mut stop: impl FnMut() -> Option<X>,
    ) -> (Result<(), RoundEnd<X>>, Vec<u64>, usize)
    {
        let mut refused = Vec::new();
        let mut deleted = 0;
        let end = await_request(
            expected,
            recv,
            |refusal| refused.push(refusal.label),
            |_| deleted += 1,
            &mut child_death,
            &mut stop,
        );
        (end, refused, deleted)
    }

    /// A `child_death` of a child that lives.
    fn alive() -> Option<u64>
    {
        None
    }

    /// A `stop` that never ends the wait.
    fn no_stop() -> Option<core::convert::Infallible>
    {
        None
    }

    /// A `child_death` or `stop` that gives `reason` from its `nth` read on.
    fn at_read<T: Copy>(nth: u32, reason: T) -> impl FnMut() -> Option<T>
    {
        let mut reads = 0;
        move || {
            reads += 1;
            (reads >= nth).then_some(reason)
        }
    }

    const DIED: u64 = 0x100e;

    #[test]
    fn a_request_after_expiries_is_answered_while_the_child_lives()
    {
        let mut reads = 0u32;
        let (end, ..) = wait(
            CHILD,
            script([EXPIRED, EXPIRED, Ok(request(CHILD))]),
            || {
                reads += 1;
                None
            },
            no_stop,
        );
        assert_eq!(end, Ok(()));
        assert_eq!(reads, 2, "the child is read once per expiry");
    }

    // The defect caught: a child that died before its request left the
    // creator's receive waiting for good.
    #[test]
    fn a_child_dead_at_an_expiry_ends_the_wait_with_its_reason()
    {
        let (end, ..) = wait(CHILD, script([EXPIRED, EXPIRED]), at_read(2, DIED), no_stop);
        assert_eq!(end, Err(RoundEnd::Failed(ServeFailure::ChildDied(DIED))));
    }

    #[test]
    fn a_failed_receive_is_a_refusal_unless_the_child_died()
    {
        let (end, ..) = wait(CHILD, script([BAD_CAP]), alive, no_stop);
        assert_eq!(end, Err(RoundEnd::Failed(ServeFailure::Refused)));
        let (end, ..) = wait(CHILD, script([BAD_CAP]), at_read(1, DIED), no_stop);
        assert_eq!(end, Err(RoundEnd::Failed(ServeFailure::ChildDied(DIED))));
    }

    // The defect caught: an upcall or a stop that cancelled the creator's
    // receive failed the round and tore down a live child that had not yet
    // asked.
    #[test]
    fn an_interrupted_receive_is_received_again_while_the_child_lives()
    {
        let mut reads = 0u32;
        let (end, ..) = wait(
            CHILD,
            script([INTERRUPTED, EXPIRED, Ok(request(CHILD))]),
            || {
                reads += 1;
                None
            },
            no_stop,
        );
        assert_eq!(end, Ok(()));
        assert_eq!(
            reads, 2,
            "the child is read once per cancelled or expired receive"
        );

        let (end, ..) = wait(CHILD, script([INTERRUPTED]), at_read(1, DIED), no_stop);
        assert_eq!(end, Err(RoundEnd::Failed(ServeFailure::ChildDied(DIED))));
    }

    // The defect caught (#1896): a log-sink instance that hung before its
    // bootstrap request held svcmgr's round, and with it svcmgr's only thread,
    // for good. The creator's stop ends the wait.
    #[test]
    fn a_stop_ends_the_wait_for_a_live_child_after_an_expiry()
    {
        let (end, ..) = wait(
            CHILD,
            script([EXPIRED, INTERRUPTED]),
            alive,
            at_read(2, 7u8),
        );
        assert_eq!(end, Err(RoundEnd::Stopped(7)));
    }

    #[test]
    fn a_child_dead_at_the_stop_is_a_death()
    {
        let (end, ..) = wait(CHILD, script([EXPIRED]), at_read(1, DIED), at_read(1, ()));
        assert_eq!(end, Err(RoundEnd::Failed(ServeFailure::ChildDied(DIED))));
    }

    #[test]
    fn a_request_is_answered_whatever_the_stop()
    {
        let (end, ..) = wait(CHILD, script([Ok(request(CHILD))]), alive, at_read(1, ()));
        assert_eq!(end, Ok(()));
    }

    // The defect caught: another child's request, queued before a child's
    // first round, between its rounds or after its last, failed the round it
    // was received in, so the creator destroyed the child it awaited.
    #[test]
    fn another_senders_request_costs_no_awaited_child_its_round()
    {
        const NEXT_CHILD: u64 = 10;
        let mut queue = script([
            Ok(request(OTHER)),
            Ok(request(CHILD)),
            Ok(request(OTHER)),
            Ok(malformed(OTHER)),
            Ok(request(CHILD)),
            Ok(request(CHILD)),
            Ok(request(NEXT_CHILD)),
        ]);
        let no_child = bootstrap_errors::NO_CHILD;
        for (expected, refused, deleted) in [
            (CHILD, &[no_child][..], 0),
            (CHILD, &[no_child, crate::gate::REQUEST_REFUSED], 2),
            (NEXT_CHILD, &[no_child], 0),
        ]
        {
            let (end, answers, dropped) = wait(expected, &mut queue, alive, no_stop);
            assert_eq!(end, Ok(()), "the round of the child badged {expected}");
            assert_eq!(answers, refused);
            assert_eq!(dropped, deleted);
        }
    }

    #[test]
    fn a_refused_message_of_the_childs_own_fails_its_round()
    {
        let (end, refused, deleted) = wait(CHILD, script([Ok(malformed(CHILD))]), alive, no_stop);
        assert_eq!(end, Err(RoundEnd::Failed(ServeFailure::Refused)));
        assert_eq!(refused, [crate::gate::REQUEST_REFUSED]);
        assert_eq!(deleted, 2);
    }

    // The defect caught: a wait that reads the clock and the child only when a
    // receive expires never expires under a flood, so other senders hold the
    // creator past its deadline or its child's death.
    #[test]
    fn a_flood_of_other_senders_requests_outruns_neither_the_stop_nor_a_death()
    {
        let flood = || script(core::iter::repeat_with(|| Ok(request(OTHER))).take(5));
        let (end, refused, _) = wait(CHILD, flood(), alive, at_read(5, 7u8));
        assert_eq!(end, Err(RoundEnd::Stopped(7)));
        assert_eq!(refused.len(), 5, "each request before the stop is answered");
        let (end, ..) = wait(CHILD, flood(), at_read(5, DIED), no_stop);
        assert_eq!(end, Err(RoundEnd::Failed(ServeFailure::ChildDied(DIED))));
    }

    // Defect caught: a bootstrap endpoint admitting a request with words or
    // caps, whose caps would stay in the creator's CSpace, on another kind, or
    // under another label; or one that serves another child the round.
    #[test]
    fn a_bootstrap_endpoint_answers_the_expected_child_alone()
    {
        use crate::gate::{REQUEST_REFUSED, Refusal};
        let decide = |label, badge, words, caps| {
            let mut request = IpcMessage::builder(label);
            for i in 0..words
            {
                request = request.word(i, 7);
            }
            for cap in 0..caps
            {
                request = request.cap(0x41 + cap);
            }
            let request = IpcMessage {
                badge,
                ..request.build()
            };
            let mut deleted = 0;
            let refusal = request_refusal(&request, CHILD, |_| deleted += 1);
            (refusal.map(|reply| (reply.label, reply.word(0))), deleted)
        };
        assert_eq!(decide(REQUEST, CHILD, 0, 0), (None, 0));
        assert_eq!(
            decide(REQUEST, OTHER, 0, 0),
            (Some((bootstrap_errors::NO_CHILD, 0)), 0)
        );
        let stop = crate::stop_labels::STOP_BADGE;
        for (label, badge, words, caps, why) in [
            (REQUEST + 1, CHILD, 0, 2, Refusal::UnknownLabel),
            (REQUEST | (1 << 16), CHILD, 0, 0, Refusal::UnknownLabel),
            (REQUEST, CHILD, 1, 1, Refusal::WordCount),
            (REQUEST, CHILD, 0, 1, Refusal::CapCount),
            (REQUEST, OTHER, 0, 1, Refusal::CapCount),
            (REQUEST, stop, 0, 0, Refusal::WrongKind),
        ]
        {
            assert_eq!(
                decide(label, badge, words, caps),
                (Some((REQUEST_REFUSED, why.code())), caps),
                "label {label:#x} on {badge:#x}, {words} words, {caps} caps"
            );
        }
    }

    #[test]
    fn an_exited_thread_gives_its_recorded_reason()
    {
        let exited = (u64::from(syscall_abi::THREAD_STATE_EXITED) << 32) | 0x1003;
        assert_eq!(thread_death(Ok(exited)), Some(0x1003));
    }

    // A child torn down by procmgr leaves its creator a revoked cap, not an
    // exited thread: that too is its death.
    #[test]
    fn a_cap_that_no_longer_resolves_is_a_kill()
    {
        assert_eq!(
            thread_death(Err(SyscallError::InvalidCapability as i64)),
            Some(syscall_abi::EXIT_KILLED)
        );
    }

    #[test]
    fn a_running_or_unstarted_thread_shows_no_death()
    {
        for state in [
            syscall_abi::THREAD_STATE_ALIVE,
            syscall_abi::THREAD_STATE_CREATED,
        ]
        {
            assert_eq!(thread_death(Ok(u64::from(state) << 32)), None);
        }
    }

    #[test]
    fn a_failed_round_to_a_dead_child_is_its_death()
    {
        assert_eq!(failure(&mut || None), ServeFailure::Refused);
        assert_eq!(
            failure(&mut || Some(0x1003)),
            ServeFailure::ChildDied(0x1003)
        );
    }

    /// The round a child receives for `packed`, as `request_round` builds it.
    fn received_named(packed: &NamedRound) -> BootstrapRound
    {
        let mut round = BootstrapRound {
            caps: [0; MSG_CAP_SLOTS_MAX],
            cap_count: packed.caps().len(),
            data: [0; MSG_DATA_WORDS_MAX],
            data_words: packed.data().len(),
            done: true,
        };
        round.caps[..packed.caps().len()].copy_from_slice(packed.caps());
        round.data[..packed.data().len()].copy_from_slice(packed.data());
        round
    }

    // Defect guarded: a name split at the wrong word or byte, a length read
    // from the wrong byte, or a cap paired with another's name, so a child
    // finds a capability under the wrong name.
    #[test]
    fn named_rounds_round_trip_at_every_name_length()
    {
        let long = [b'x'; NAME_MAX];
        for len in [1, 7, 8, 9, 15, 16, 17, NAME_MAX]
        {
            let name = &long[..len];
            let names: [&[u8]; 4] = [b"a", name, b"svc.queue", name];
            let caps = [0x41, 0x42, 0x43, 0x44];
            for count in 0..=MSG_CAP_SLOTS_MAX
            {
                let packed = pack_named(&names[..count], &caps[..count]).unwrap();
                let total: usize = names[..count].iter().map(|n| n.len()).sum();
                assert_eq!(packed.data().len(), 1 + total.div_ceil(8));
                assert_eq!(packed.caps(), &caps[..count]);
                let window = unpack_named(&received_named(&packed)).unwrap();
                assert!(
                    window.entries().eq(names[..count]
                        .iter()
                        .copied()
                        .zip(caps[..count].iter().copied()))
                );
                assert_eq!(window.len(), count);
            }
        }
    }

    // Defect guarded: a creator that sends an empty, overlong or
    // non-printable name, a null cap, or names and caps that do not pair.
    #[test]
    fn pack_named_refuses_what_a_child_would_refuse()
    {
        let long = [b'x'; NAME_MAX + 1];
        assert!(pack_named(&[b""], &[1]).is_none());
        assert!(pack_named(&[&long], &[1]).is_none());
        assert!(pack_named(&[b"a b"], &[1]).is_none());
        assert!(pack_named(&[b"a\0"], &[1]).is_none());
        assert!(pack_named(&[b"a"], &[0]).is_none());
        assert!(pack_named(&[b"a"], &[1, 2]).is_none());
        assert!(pack_named(&[b"a".as_slice(); 5], &[1; 5]).is_none());
        assert!(pack_named(&[&long[..NAME_MAX]], &[1]).is_some());
    }

    // Defect guarded: a decoder that takes a round whose lengths, word count,
    // bytes or padding disagree, so a name is read from bytes the creator did
    // not mean as it, or two encodings of one round both decode.
    #[test]
    fn malformed_named_rounds_are_invalid()
    {
        let packed = pack_named(&[b"ab", b"cde"], &[0x41, 0x42]).unwrap();
        let good = received_named(&packed);
        unpack_named(&good).unwrap();
        let invalid = |edit: &dyn Fn(&mut BootstrapRound)| {
            let mut round = received_named(&packed);
            edit(&mut round);
            assert!(
                matches!(unpack_named(&round), Err(bootstrap_errors::INVALID)),
                "a malformed named round decoded"
            );
        };
        // No length word.
        invalid(&|r| r.data_words = 0);
        // A delivered cap with no name, and a name with no cap.
        invalid(&|r| r.data[0] = 2);
        invalid(&|r| r.data[0] |= 1 << 16);
        invalid(&|r| r.data[0] |= 1 << 56);
        // A name past `NAME_MAX`.
        invalid(&|r| r.data[0] = (NAME_MAX as u64 + 1) | (3 << 8));
        // One word too many, and one too few.
        invalid(&|r| r.data_words = 3);
        invalid(&|r| r.data_words = 1);
        // A space, a control byte, and a nonzero padding byte.
        invalid(&|r| r.data[1] = (r.data[1] & !0xFF) | 0x20);
        invalid(&|r| r.data[1] = (r.data[1] & !0xFF) | 0x7F);
        invalid(&|r| r.data[1] |= 1 << 40);
        // A cap count past the array.
        invalid(&|r| r.cap_count = MSG_CAP_SLOTS_MAX + 1);
    }

    #[test]
    fn a_round_with_no_names_is_one_zero_word()
    {
        let packed = pack_named(&[], &[]).unwrap();
        assert_eq!(packed.data(), &[0]);
        assert_eq!(packed.caps().len(), 0);
        assert!(unpack_named(&received_named(&packed)).unwrap().is_empty());
    }

    // Defect guarded: a table that lets a later round replace a name's cap,
    // or drops a cap it has no place for instead of handing it back, so a
    // creator's duplicate or excess leaks a slot or swaps a capability.
    #[test]
    fn a_name_table_keeps_the_first_cap_of_a_name_and_hands_back_the_rest()
    {
        let mut table = NameTable::<3>::new();
        let mut released = [0u64; 4];
        let mut handed = 0;
        let first = pack_named(&[b"a", b"b"], &[0x41, 0x42]).unwrap();
        table.push(&unpack_named(&received_named(&first)).unwrap(), |c| {
            released[handed] = c;
            handed += 1;
        });
        let second = pack_named(&[b"a", b"c", b"d"], &[0x51, 0x53, 0x54]).unwrap();
        table.push(&unpack_named(&received_named(&second)).unwrap(), |c| {
            released[handed] = c;
            handed += 1;
        });
        assert_eq!(&released[..handed], &[0x51, 0x54]);
        assert_eq!(table.len(), 3);
        assert_eq!(table.get(b"a"), Some(0x41));
        assert_eq!(table.get(b"b"), Some(0x42));
        assert_eq!(table.get(b"c"), Some(0x53));
        assert_eq!(table.get(b"d"), None);
        assert_eq!(table.get(b"ab"), None);
        assert!(table.caps().eq([0x41, 0x42, 0x53]));
        table.clear();
        assert!(table.is_empty() && table.get(b"a").is_none());
    }
}
