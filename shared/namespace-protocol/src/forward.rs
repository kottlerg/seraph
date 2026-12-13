// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/namespace-protocol/src/forward.rs

//! The forwarded entry's walk (`README.md` § Forwarded entries) and the
//! `NS_FORWARD` rights word.
//!
//! A walk that reaches an [`EntryTarget::Forwarded`](crate::EntryTarget)
//! entry stops there, and the components after it go to the entry's cap in
//! one `NS_FORWARD` request ([`ForwardedWalk::request`]). That request walks
//! them as a cap of the rights composed for the entry would, and with no
//! component left mints the cap of the node itself at those rights.
//! [`ForwardedWalk::reply`] answers the original request from the outcome:
//! the reply's cap passes through unchanged, and its consumed count and
//! failing index are moved into the original path's numbering.
//!
//! `NS_FORWARD`'s `data[0]` carries two rights masks
//! ([`forward_rights_word`]): the rights the request asks for, in bits
//! 0..24, and the bound on the rights the walk acts with, in bits 32..56;
//! bits 24..32 and 56..64 are reserved and must be zero. The receiving
//! server walks as a cap of its badge's rights within the bound would.
//! A server that relays a request it cannot resolve to another server's cap
//! of wider rights (vfsd's fall-through) sends it as `NS_FORWARD` with the
//! word [`relay_rights_word`] builds, so the walk on the other server acts
//! with no more than the caller's own rights.

// Under `rustc-dep-of-std` the crate root is `no_core` and the usual
// prelude is not auto-imported into submodules. Mirrors the
// `shared/ipc/src/bootstrap.rs` shape; no-op on regular no_std builds.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::badge::unpack;
use crate::rights::{self, NamespaceRights, RIGHTS_MASK};
use crate::{NodeKind, NsError, WalkEnd, WalkError, decode_caller_requested};

/// Bit offset, in `NS_FORWARD`'s `data[0]`, of the acting bound's mask.
const BOUND_SHIFT: u32 = 32;

/// The bits of `NS_FORWARD`'s `data[0]` that carry neither mask; a request
/// that sets one is refused.
const RESERVED_BITS: u64 = !((RIGHTS_MASK as u64) | ((RIGHTS_MASK as u64) << BOUND_SHIFT));

/// The `data[0]` of an `NS_FORWARD` request: `requested` in bits 0..24, the
/// acting bound `bound` in bits 32..56.
#[must_use]
pub const fn forward_rights_word(requested: NamespaceRights, bound: NamespaceRights) -> u64
{
    (requested.raw() as u64) | ((bound.raw() as u64) << BOUND_SHIFT)
}

/// The requested rights and the acting bound an `NS_FORWARD` request's
/// `data[0]` carries, or `None` when it sets a reserved bit.
#[must_use]
pub(crate) const fn decode_forward_word(word: u64) -> Option<(NamespaceRights, NamespaceRights)>
{
    if word & RESERVED_BITS != 0
    {
        return None;
    }
    #[expect(
        clippy::cast_possible_truncation,
        reason = "range-safe: each mask is 24 bits wide once the reserved bits are known clear"
    )]
    let (requested, bound) = (word as u32, (word >> BOUND_SHIFT) as u32);
    Some((
        NamespaceRights::from_raw(requested),
        NamespaceRights::from_raw(bound),
    ))
}

/// The `data[0]` with which a server relays the request `label`, received
/// on a cap of badge `badge` with `data[0]` `word0`, as an `NS_FORWARD`
/// carrying the same path to another server's cap.
///
/// The bound is the caller's rights: the badge's, within the request's own
/// bound for an `NS_FORWARD`. The requested rights are the request's, the
/// `NS_LOOKUP` sentinel `0xFFFF` written out as every defined right. The
/// other server then walks as the caller's cap would, however wide the cap
/// the request is relayed to: a relay neither widens the caller's rights
/// nor reveals an entry the caller's rights hide.
///
/// # Errors
///
/// [`NsError::NotSupported`] when `label` is neither `NS_LOOKUP` nor
/// `NS_FORWARD`, or is an `NS_FORWARD` whose `word0` sets a reserved bit.
pub fn relay_rights_word(label: u64, badge: u64, word0: u64) -> Result<u64, NsError>
{
    let (_, held) = unpack(badge);
    match label & 0xFFFF
    {
        ipc::ns_labels::NS_LOOKUP => Ok(forward_rights_word(decode_caller_requested(word0), held)),
        ipc::ns_labels::NS_FORWARD =>
        {
            let (requested, bound) = decode_forward_word(word0).ok_or(NsError::NotSupported)?;
            Ok(forward_rights_word(requested, held & bound))
        }
        _ => Err(NsError::NotSupported),
    }
}

/// How an `NS_FORWARD` request starts, decided from its label, badge and
/// `data[0]` alone.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub(crate) enum ForwardStart
{
    /// No path: mint the cap of the addressed node itself at these rights.
    Node(NamespaceRights),
    /// Walk the path from the addressed node with `acting` as its rights,
    /// requesting `requested`.
    Walk
    {
        /// The badge's rights within the request's bound.
        acting: NamespaceRights,
        /// The rights the request asks for.
        requested: NamespaceRights,
    },
}

/// Decide how an `NS_FORWARD` request starts (`README.md` § `NS_FORWARD`).
///
/// # Errors
///
/// [`NsError::NotSupported`] when `word0` sets a reserved bit;
/// [`NsError::PermissionDenied`] when the request has no path and the
/// badge's rights within the bound and the request are empty, or has a path
/// and the badge's rights within the bound lack `LOOKUP`.
pub(crate) fn forward_start(label: u64, badge: u64, word0: u64) -> Result<ForwardStart, NsError>
{
    let (requested, bound) = decode_forward_word(word0).ok_or(NsError::NotSupported)?;
    let (_, held) = unpack(badge);
    let acting = held & bound;
    let path_len = (label >> 16) & 0xFFFF;
    if path_len == 0
    {
        let minted = acting & requested;
        if minted.is_empty()
        {
            return Err(NsError::PermissionDenied);
        }
        return Ok(ForwardStart::Node(minted));
    }
    if !acting.contains(rights::LOOKUP)
    {
        return Err(NsError::PermissionDenied);
    }
    Ok(ForwardStart::Walk { acting, requested })
}

/// A walk that reached a forwarded entry, to be finished by the server that
/// minted the entry's cap ([`crate::dispatch_request_or_forward`]).
///
/// The server sends [`Self::request`] to [`Self::cap`] by `ipc_call`,
/// bounding the call's time itself, and passes the outcome to
/// [`Self::reply`]. The walk borrows the path of the request it was
/// dispatched from. Dropping it unanswered leaves the caller with no reply.
#[must_use = "a forwarded walk is answered only by its `reply`"]
pub struct ForwardedWalk<'m>
{
    /// The entry's cap, the forwarding server's.
    cap: u64,
    /// The rights composed for the entry: the request's requested rights
    /// and bound.
    rights: NamespaceRights,
    /// The components after the entry, joined by `/`: empty when the entry
    /// ends the path.
    rest: &'m [u8],
    /// Components this server consumed, the entry's own included: at least 1.
    skip: u64,
    /// Components `rest` holds.
    carried: u64,
    /// The entry's kind, the reply's when the entry ends the path.
    kind: NodeKind,
    /// The entry's size hint, the reply's when the entry ends the path.
    size_hint: u64,
}

impl<'m> ForwardedWalk<'m>
{
    /// The walk that `end` reached in `path`, at an entry forwarded to
    /// `cap`.
    pub(crate) fn new(cap: u64, path: &'m [u8], end: &WalkEnd) -> Self
    {
        let skip = end.consumed;
        let rest = path_after(path, skip);
        // A path holds at most `MAX_LOOKUP_PATH_LEN` components, so the count
        // fits.
        let carried = if rest.is_empty()
        {
            0
        }
        else
        {
            u64::try_from(rest.split(|&b| b == b'/').count()).unwrap_or(u64::MAX)
        };
        Self {
            cap,
            rights: end.rights,
            rest,
            skip,
            carried,
            kind: end.entry.kind,
            size_hint: end.entry.size_hint,
        }
    }

    /// A walk of the given shape, carrying no path and no cap, for the checks
    /// of [`Self::composed`].
    #[cfg(any(test, kani, fuzzing))]
    pub(crate) const fn of_parts(skip: u64, carried: u64, kind: NodeKind, size_hint: u64) -> Self
    {
        Self {
            cap: 0,
            rights: NamespaceRights::NONE,
            rest: &[],
            skip,
            carried,
            kind,
            size_hint,
        }
    }

    /// The forwarded entry's cap, to which [`Self::request`] goes. The cap
    /// stays the forwarding server's.
    #[must_use]
    pub const fn cap(&self) -> u64
    {
        self.cap
    }

    /// The `NS_FORWARD` request to send to [`Self::cap`]: the components
    /// after the entry, none when the entry ends the path, with the rights
    /// composed for the entry as both the requested rights and the bound.
    #[must_use]
    pub fn request(&self) -> ipc::IpcMessage
    {
        // `rest` is part of a path of at most `MAX_LOOKUP_PATH_LEN` bytes, so
        // its length fits the label's 16-bit field.
        let len = self.rest.len() as u64;
        ipc::IpcMessage::builder(ipc::ns_labels::NS_FORWARD | (len << 16))
            .word(0, forward_rights_word(self.rights, self.rights))
            .bytes(1, self.rest)
            .build()
    }

    /// Leave in `reply` the answer to the original request: from
    /// `upstream`, the reply to [`Self::request`], or the error the call
    /// failed with (its time bound's included).
    ///
    /// A well-formed upstream reply is answered with its cap and its counts
    /// moved into the original path's numbering ([`Self::composed`]). A
    /// malformed one is answered [`NsError::IoError`] at the entry's
    /// component and its caps are deleted, as are an undelivered reply's.
    pub fn reply(self, upstream: Result<ipc::IpcMessage, NsError>, reply: &mut ipc::serve::Reply)
    {
        match upstream
        {
            Err(error) => reply.set(self.at_entry(error).reply()),
            Ok(msg) =>
            {
                let answer = self.composed(&msg);
                if answer.caps().is_empty()
                {
                    for &cap in msg.caps()
                    {
                        // A cap the reply does not carry is the upstream
                        // server's mint, held by no one else; a failed
                        // delete leaves a slot for the server's teardown.
                        let _ = syscall::cap_delete(cap);
                    }
                }
                reply.set_or_delete_caps(answer);
            }
        }
    }

    /// The reply to the original request that `upstream`, the reply to
    /// [`Self::request`], gives ([`Self::outcome`]).
    pub(crate) fn composed(&self, upstream: &ipc::IpcMessage) -> ipc::IpcMessage
    {
        match self.outcome(upstream)
        {
            Ok(reached) => ipc::IpcMessage::builder(0)
                .word(0, reached.kind)
                .word(1, reached.size_hint)
                .word(2, reached.consumed)
                .cap(reached.cap)
                .build(),
            Err(failed) => failed.reply(),
        }
    }

    /// What `upstream`, the reply to [`Self::request`], gives the original
    /// request: the upstream cap with the consumed count offset by
    /// [`Self::skip`], or the upstream error with its index offset the same
    /// way; the entry's own kind, size hint and component when the entry ends
    /// the path. Anything else is [`NsError::IoError`] at the entry's
    /// component.
    fn outcome(&self, upstream: &ipc::IpcMessage) -> Result<Reached, WalkError>
    {
        let malformed = self.at_entry(NsError::IoError);
        if upstream.label == 0
        {
            let &[cap] = upstream.caps()
            else
            {
                return Err(malformed);
            };
            let consumed = upstream.word(2);
            if self.carried == 0
            {
                if consumed != 0
                {
                    return Err(malformed);
                }
                return Ok(Reached {
                    kind: self.kind as u64,
                    size_hint: self.size_hint,
                    consumed: self.skip,
                    cap,
                });
            }
            let kind = upstream.word(0);
            let kinds = [NodeKind::File as u64, NodeKind::Dir as u64];
            if consumed == 0 || consumed > self.carried || !kinds.contains(&kind)
            {
                return Err(malformed);
            }
            return Ok(Reached {
                kind,
                size_hint: upstream.word(1),
                consumed: self.skip.saturating_add(consumed),
                cap,
            });
        }
        let error = NsError::from_label(upstream.label).ok_or(malformed)?;
        let index = upstream.word(0);
        if !upstream.caps().is_empty()
        {
            return Err(malformed);
        }
        if self.carried == 0
        {
            return Err(
                if index == 0
                {
                    self.at_entry(error)
                }
                else
                {
                    malformed
                },
            );
        }
        if index >= self.carried
        {
            return Err(malformed);
        }
        Err(WalkError {
            error,
            component: self.skip.saturating_add(index),
        })
    }

    /// The reply of a server that does not forward: [`NsError::NotSupported`]
    /// at the entry's component ([`crate::dispatch_request`]).
    pub(crate) fn unserved(&self) -> ipc::IpcMessage
    {
        self.at_entry(NsError::NotSupported).reply()
    }

    /// The failure `error` at the entry's component.
    const fn at_entry(&self, error: NsError) -> WalkError
    {
        WalkError {
            error,
            component: self.skip.saturating_sub(1),
        }
    }
}

/// A success a forwarded walk passes on: the reply's words and its cap.
struct Reached
{
    kind: u64,
    size_hint: u64,
    consumed: u64,
    cap: u64,
}

/// The part of the validated `path` after its first `skip` components:
/// empty when `path` has no more.
fn path_after(path: &[u8], skip: u64) -> &[u8]
{
    let mut slashes = path
        .iter()
        .enumerate()
        .filter(|&(_, &b)| b == b'/')
        .map(|(i, _)| i);
    // `skip` is at least 1: the walk consumed the entry's component.
    let nth = usize::try_from(skip.saturating_sub(1)).unwrap_or(usize::MAX);
    match slashes.nth(nth)
    {
        Some(slash) => path.get(slash.saturating_add(1)..).unwrap_or_default(),
        None => &[],
    }
}

/// Proofs of the forward's contract (docs/testing.md § Bounded verification,
/// Parser proofs), each on every input.
#[cfg(kani)]
mod proofs
{
    use crate::{MAX_LOOKUP_PATH_LEN, NodeKind, property};

    /// Every `NS_FORWARD` rights word is read, and every relayed request's
    /// word built, as README § `NS_FORWARD` says, for every label, badge and
    /// word. No loop.
    #[kani::proof]
    fn every_forward_rights_word_is_read_as_its_masks()
    {
        property::forward_rights_holds(kani::any(), kani::any(), kani::any());
    }

    /// Every upstream reply to a forwarded walk is answered as README
    /// § Forwarded entries says, for every walk shape a path allows, every
    /// label and first three words, and up to two caps. The longest loop is the
    /// builder's of two caps, so an unwind bound of 3 covers it.
    #[kani::proof]
    #[kani::unwind(3)]
    fn every_upstream_reply_to_a_forwarded_walk_is_answered_by_contract()
    {
        let max = MAX_LOOKUP_PATH_LEN as u64;
        let skip: u64 = kani::any();
        let carried: u64 = kani::any();
        kani::assume((1..=max).contains(&skip) && carried <= max);
        let kind = if kani::any()
        {
            NodeKind::Dir
        }
        else
        {
            NodeKind::File
        };
        let mut upstream = ipc::IpcMessage::builder(kani::any())
            .word(0, kani::any())
            .word(1, kani::any())
            .word(2, kani::any());
        let caps: u8 = kani::any();
        kani::assume(caps <= 2);
        for _ in 0..caps
        {
            upstream = upstream.cap(kani::any());
        }
        property::forward_reply_holds(skip, carried, kind, kani::any(), &upstream.build());
    }
}
