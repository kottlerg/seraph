// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/reply.rs

//! The reply gate: a reply of a server its client does not trust is judged
//! whole before any of it is used, and every capability of one the protocol
//! does not allow is deleted here (docs/supervision.md § Fatal Services).
//!
//! It is the reply's counterpart of the request gate ([`crate::gate`]). A
//! protocol states, for each request, how many data words and capabilities
//! its success reply carries and the codes it refuses with, and its client
//! passes each reply to [`take`]. What a word may hold is the caller's to
//! check. A reply that carries a count and that many items of a fixed size
//! goes to [`take_items`]; a reply of any other varying length has a decoder
//! of its own in its protocol's module. A decoder of a reply that never
//! carries a capability reads what [`capless`] passes it, so that the
//! capabilities a server sends all the same are deleted here too.

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines functions, imports the prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::IpcMessage;
use crate::gate::{REQUEST_REFUSED, Refusal};

/// The label of every success reply [`take`] reads: each protocol's
/// `*_errors::SUCCESS`.
pub const SUCCESS: u64 = 0;

/// Why a reply carries no result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault
{
    /// The server refused the request with this code, one the client named:
    /// one its protocol states, or [`REQUEST_REFUSED`], the request gate's.
    Refused(u64),
    /// The reply is none the protocol allows: another label, the request
    /// gate's refusal among them when the client did not name it, or a count of
    /// data words or capabilities its label does not carry. The client takes it
    /// as the server's failure.
    Malformed,
}

impl core::fmt::Display for Fault
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result
    {
        match self
        {
            Self::Refused(code) => core::write!(f, "refused, code={code}"),
            Self::Malformed => f.write_str("malformed reply"),
        }
    }
}

/// Delete `cap`, a capability a reply delivered that its client did not ask
/// for. A delete that fails leaves nothing the client can act on: the slot is
/// already empty or the `CSpace` gone. A client whose decoder takes its
/// `delete` as an argument, so that a host test can count the deletions,
/// passes this one.
pub fn delete(cap: u64)
{
    let _ = syscall::cap_delete(cap);
}

/// `reply`, to a request none of whose replies carries a capability, for the
/// decoder of its protocol to read.
///
/// # Errors
///
/// [`Fault::Malformed`] for a reply that carries a capability; every
/// capability it delivered is deleted first.
pub fn capless(reply: &IpcMessage) -> Result<&IpcMessage, Fault>
{
    capless_with(reply, delete)
}

/// [`capless`], deleting each capability with `delete`: for the host tests
/// of a client, which have no `CSpace`.
///
/// # Errors
///
/// As [`capless`].
pub fn capless_with(reply: &IpcMessage, delete: impl FnMut(u64)) -> Result<&IpcMessage, Fault>
{
    if reply.caps().is_empty()
    {
        return Ok(reply);
    }
    Err(refuse(reply, &[], delete))
}

/// The `WORDS` data words and `CAPS` capabilities of the success reply
/// `reply`, which the caller then owns.
///
/// # Errors
///
/// [`Fault::Refused`] for a label in `refusals` in the shape a refusal has: no
/// capability and no data word, or, for [`REQUEST_REFUSED`], the one data word
/// that is a [`Refusal`]'s code (docs/ipc-design.md § Refusal reply).
/// [`Fault::Malformed`] for any other reply; every capability the reply
/// delivered is deleted first.
pub fn take<const WORDS: usize, const CAPS: usize>(
    reply: &IpcMessage,
    refusals: &[u64],
) -> Result<([u64; WORDS], [u64; CAPS]), Fault>
{
    take_with(reply, refusals, delete)
}

/// [`take`], deleting each capability of a reply that carries no result with
/// `delete`: for a client's decoder that host tests run, which have no
/// `CSpace`.
///
/// # Errors
///
/// As [`take`].
pub fn take_with<const WORDS: usize, const CAPS: usize>(
    reply: &IpcMessage,
    refusals: &[u64],
    delete: impl FnMut(u64),
) -> Result<([u64; WORDS], [u64; CAPS]), Fault>
{
    if reply.label == SUCCESS
        && let (Ok(words), Ok(caps)) = (reply.words().try_into(), reply.caps().try_into())
    {
        return Ok((words, caps));
    }
    Err(refuse(reply, refusals, delete))
}

/// The items of the success reply `reply`, which carries their count as its
/// first data word, then `ITEM` words for each, and no capability.
///
/// # Errors
///
/// As [`take`]; a count that is not the count of the items that follow is
/// [`Fault::Malformed`].
pub fn take_items<'r, const ITEM: usize>(
    reply: &'r IpcMessage,
    refusals: &[u64],
) -> Result<&'r [[u64; ITEM]], Fault>
{
    take_items_with(reply, refusals, delete)
}

/// [`take_items`], deleting each capability of a reply that carries no
/// result with `delete`.
pub(crate) fn take_items_with<'r, const ITEM: usize>(
    reply: &'r IpcMessage,
    refusals: &[u64],
    delete: impl FnMut(u64),
) -> Result<&'r [[u64; ITEM]], Fault>
{
    const { assert!(ITEM > 0, "an item has no word") };
    if reply.label == SUCCESS
        && reply.caps().is_empty()
        && let Some((&count, rest)) = reply.words().split_first()
        && let (items, []) = rest.as_chunks::<ITEM>()
        && count == items.len() as u64
    {
        return Ok(items);
    }
    Err(refuse(reply, refusals, delete))
}

/// Delete every capability of `reply`, which carries no result, with
/// `delete`, and say why it carries none: refused by a nonzero label of
/// `refusals` in the shape [`take`] states, malformed otherwise.
pub(crate) fn refuse(reply: &IpcMessage, refusals: &[u64], delete: impl FnMut(u64)) -> Fault
{
    let shaped = reply.caps().is_empty()
        && match (reply.label, reply.words())
        {
            (REQUEST_REFUSED, &[code]) => Refusal::from_code(code).is_some(),
            (SUCCESS | REQUEST_REFUSED, _) => false,
            (_, words) => words.is_empty(),
        };
    reply.caps().iter().copied().for_each(delete);
    if shaped && refusals.contains(&reply.label)
    {
        Fault::Refused(reply.label)
    }
    else
    {
        Fault::Malformed
    }
}

#[cfg(kani)]
mod proofs
{
    //! The reply gate's contract (`crate::property`).

    use crate::property;

    /// Any reply of up to 3 data words is taken with exactly its words and
    /// capabilities, refused with its code, or malformed, by its label, its
    /// counts and the reason of a gate's refusal alone, and its capabilities
    /// are deleted exactly when it is not taken
    /// (`property::reply_is_taken_whole`), for a request whose success reply
    /// carries `WORDS` words and `CAPS` capabilities, and any 3 refusal codes.
    /// The proofs below call it with each shape a fatal service takes from a
    /// block, IOMMU or file server and from a memmgr a client names, two or
    /// three shapes to a proof, since the seven together pass the memory a
    /// proof is given. The longest loop walks the 4 capabilities, so an unwind
    /// bound of 5 covers it.
    fn taken_whole<const WORDS: usize, const CAPS: usize>()
    {
        let msg = property::any_message::<3>();
        let refusals: [u64; 3] = kani::any();
        property::reply_is_taken_whole::<WORDS, CAPS>(&msg, &refusals);
    }

    /// The shapes that carry no data word ([`taken_whole`]).
    #[kani::proof]
    #[kani::unwind(5)]
    fn every_reply_of_capabilities_is_taken_whole_or_not_at_all()
    {
        taken_whole::<0, 0>();
        taken_whole::<0, 1>();
        taken_whole::<0, 2>();
    }

    /// The shapes that carry no capability ([`taken_whole`]).
    #[kani::proof]
    #[kani::unwind(5)]
    fn every_reply_of_words_is_taken_whole_or_not_at_all()
    {
        taken_whole::<1, 0>();
        taken_whole::<2, 0>();
    }

    /// The shapes that carry both ([`taken_whole`]).
    #[kani::proof]
    #[kani::unwind(5)]
    fn every_reply_of_words_and_capabilities_is_taken_whole_or_not_at_all()
    {
        taken_whole::<1, 1>();
        taken_whole::<3, 1>();
    }

    /// Any reply of up to 3 data words is passed to its decoder as delivered
    /// when it carries no capability, and is otherwise malformed with each of
    /// its capabilities deleted (`property::capless_reply_holds`). Unwind
    /// bound as for the shapes above.
    #[kani::proof]
    #[kani::unwind(5)]
    fn every_reply_with_an_unasked_capability_is_malformed()
    {
        property::capless_reply_holds(&property::any_message::<3>());
    }

    /// Every reply of up to 5 data words, read as a count and items of two
    /// words, the shape of a take of the IOMMU's faults, is taken with
    /// exactly its items, refused with its code, or malformed, by its label, its
    /// counts and the reason of a gate's refusal alone, and its capabilities
    /// are deleted exactly when it is not taken
    /// (`property::items_are_taken_whole`). The longest loop is the walk of the
    /// 5 data words, so an unwind bound of 10 covers it.
    #[kani::proof]
    #[kani::unwind(10)]
    fn every_counted_reply_is_taken_whole_or_not_at_all()
    {
        let msg = property::any_message::<5>();
        let refusals: [u64; 3] = kani::any();
        property::items_are_taken_whole::<2>(&msg, &refusals);
    }
}

#[cfg(test)]
mod tests
{
    extern crate std;

    use super::*;

    /// What [`take_with`] gives for a shape of two words and one capability.
    type Judged = Result<([u64; 2], [u64; 1]), Fault>;

    /// `reply` taken as two words and one capability, and what was deleted.
    fn judge(reply: &IpcMessage) -> (Judged, std::vec::Vec<u64>)
    {
        let mut deleted = std::vec::Vec::new();
        let taken = take_with(reply, &[5, 6], |cap| deleted.push(cap));
        (taken, deleted)
    }

    // Defect caught: a capability of a refused, malformed or over-full reply
    // left in the client's CSpace, or one of a taken reply deleted.
    #[test]
    fn capabilities_are_deleted_exactly_when_the_reply_is_not_taken()
    {
        let shaped = |label, words: &[u64], caps: &[u64]| {
            caps.iter()
                .fold(IpcMessage::builder(label).words(0, words), |b, &c| b.cap(c))
                .build()
        };
        let cases = [
            (shaped(SUCCESS, &[7, 8], &[9]), Ok(([7, 8], [9]))),
            (shaped(SUCCESS, &[7, 8], &[9, 10]), Err(Fault::Malformed)),
            (shaped(SUCCESS, &[7, 8], &[]), Err(Fault::Malformed)),
            (shaped(SUCCESS, &[7], &[9]), Err(Fault::Malformed)),
            (shaped(5, &[], &[]), Err(Fault::Refused(5))),
            (shaped(5, &[], &[9]), Err(Fault::Malformed)),
            (shaped(5, &[7], &[]), Err(Fault::Malformed)),
            (shaped(4, &[], &[9, 10]), Err(Fault::Malformed)),
            (shaped(REQUEST_REFUSED, &[1], &[]), Err(Fault::Malformed)),
        ];
        for (reply, expected) in cases
        {
            let (taken, deleted) = judge(&reply);
            assert_eq!(taken, expected, "label {}", reply.label);
            let left: &[u64] = if expected.is_ok() { &[] } else { reply.caps() };
            assert_eq!(deleted, left, "label {}", reply.label);
        }
    }

    // Defect caught: the request gate's refusal, which carries its reason,
    // read as a malformed reply by a client that names it, so that the client
    // takes its own request's fault for the server's; or a reply in a shape no
    // gate sends read as one.
    #[test]
    fn a_named_gate_refusal_is_refused_in_the_shape_the_gate_sends()
    {
        let judge = |reply: &IpcMessage| {
            let mut deleted = std::vec::Vec::new();
            let taken = take_with::<0, 0>(reply, &[5, REQUEST_REFUSED], |cap| deleted.push(cap));
            assert_eq!(deleted, reply.caps());
            taken
        };
        for refusal in [
            Refusal::UnknownLabel,
            Refusal::WrongKind,
            Refusal::MissingRight,
            Refusal::WordCount,
            Refusal::CapCount,
        ]
        {
            assert_eq!(
                judge(
                    &IpcMessage::builder(REQUEST_REFUSED)
                        .word(0, refusal.code())
                        .build()
                ),
                Err(Fault::Refused(REQUEST_REFUSED)),
                "{refusal:?}"
            );
        }
        let sent = |words: &[u64]| IpcMessage::builder(REQUEST_REFUSED).words(0, words);
        for reply in [
            sent(&[]).build(),
            sent(&[0]).build(),
            sent(&[6]).build(),
            sent(&[1, 0]).build(),
            sent(&[1]).cap(9).build(),
        ]
        {
            assert_eq!(judge(&reply), Err(Fault::Malformed), "{:?}", reply.words());
        }
    }

    // Defect caught: a capability on a reply whose protocol carries none left
    // in the client's CSpace, or the rest of such a reply read as an answer.
    #[test]
    fn a_capability_no_reply_carries_makes_it_malformed_and_is_deleted()
    {
        let bare = IpcMessage::builder(7).word(0, 1).build();
        let read = capless_with(&bare, |_| panic!("deleted"));
        assert_eq!(
            read.map(|read| (read.label, read.word(0))).ok(),
            Some((7, 1))
        );
        for caps in [&[9][..], &[9, 10, 11, 12]]
        {
            let reply = caps
                .iter()
                .fold(IpcMessage::builder(SUCCESS), |b, &cap| b.cap(cap))
                .build();
            let mut deleted = std::vec::Vec::new();
            let read = capless_with(&reply, |cap| deleted.push(cap));
            assert_eq!(read.err(), Some(Fault::Malformed));
            assert_eq!(deleted, caps);
        }
    }

    // Defect caught: a count taken at its word past the items that came, so
    // its reader reads words the server did not send, or items past the count
    // or part of one dropped unseen.
    #[test]
    fn a_counted_reply_is_taken_only_with_exactly_its_items()
    {
        let counted = |words: &[u64]| IpcMessage::builder(SUCCESS).words(0, words).build();
        let taken = |words: &[u64]| {
            take_items_with::<2>(&counted(words), &[5], |_| {}).map(<[[u64; 2]]>::to_vec)
        };
        assert_eq!(taken(&[0]), Ok(std::vec![]));
        assert_eq!(taken(&[2, 1, 2, 3, 4]), Ok(std::vec![[1, 2], [3, 4]]));
        for words in [
            &[][..],
            &[1],
            &[1, 7],
            &[1, 7, 8, 9],
            &[0, 7, 8],
            &[u64::MAX, 7, 8],
        ]
        {
            assert_eq!(taken(words), Err(Fault::Malformed), "{words:?}");
        }
        let refused = IpcMessage::new(5);
        assert_eq!(
            take_items_with::<2>(&refused, &[5], |_| {}),
            Err(Fault::Refused(5))
        );
        let mut deleted = std::vec::Vec::new();
        let with_cap = IpcMessage::builder(SUCCESS).word(0, 0).cap(9).build();
        let got = take_items_with::<2>(&with_cap, &[], |cap| deleted.push(cap));
        assert_eq!((got, deleted), (Err(Fault::Malformed), std::vec![9]));
    }

    // Defect caught: a refusal list that names the success label turning a
    // malformed success into a refusal with code 0.
    #[test]
    fn a_success_is_never_a_refusal()
    {
        let taken = take_with::<1, 0>(&IpcMessage::new(SUCCESS), &[SUCCESS], |_| {});
        assert_eq!(taken, Err(Fault::Malformed));
    }
}
