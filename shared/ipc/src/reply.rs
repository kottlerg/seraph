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
//! check. A reply whose length varies has a decoder of its own in its
//! protocol's module.

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines functions, imports the prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::IpcMessage;

/// The label of every success reply [`take`] reads: each protocol's
/// `*_errors::SUCCESS`.
pub const SUCCESS: u64 = 0;

/// Why a reply carries no result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault
{
    /// The server refused the request with this code, one its protocol
    /// states.
    Refused(u64),
    /// The reply is none the protocol allows: another label, the request
    /// gate's refusal among them, or a count of data words or capabilities
    /// its label does not carry. The client takes it as the server's failure.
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

/// The `WORDS` data words and `CAPS` capabilities of the success reply
/// `reply`, which the caller then owns.
///
/// # Errors
///
/// [`Fault::Refused`] for a label in `refusals` with no data word and no
/// capability, [`Fault::Malformed`] for any other reply; every capability the
/// reply delivered is deleted first.
pub fn take<const WORDS: usize, const CAPS: usize>(
    reply: &IpcMessage,
    refusals: &[u64],
) -> Result<([u64; WORDS], [u64; CAPS]), Fault>
{
    take_with(reply, refusals, |cap| {
        // A delete that fails leaves nothing the client can act on: the slot
        // is already empty or the CSpace gone.
        let _ = syscall::cap_delete(cap);
    })
}

/// [`take`], deleting each capability of a reply that carries no result with
/// `delete`.
pub(crate) fn take_with<const WORDS: usize, const CAPS: usize>(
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
    let bare = reply.word_count() == 0 && reply.caps().is_empty();
    reply.caps().iter().copied().for_each(delete);
    Err(
        if bare && reply.label != SUCCESS && refusals.contains(&reply.label)
        {
            Fault::Refused(reply.label)
        }
        else
        {
            Fault::Malformed
        },
    )
}

#[cfg(kani)]
mod proofs
{
    //! The reply gate's contract (`crate::property`).

    use crate::property;

    /// Every reply of up to 3 data words is taken with exactly its words and
    /// capabilities, refused with its code, or malformed, by its label and
    /// counts alone, and its capabilities are deleted exactly when it is not
    /// taken (`property::reply_is_taken_whole`), for each shape the block and
    /// IOMMU protocols state and any 3 refusal codes. The longest loop is the
    /// walk of the 4 capabilities, so an unwind bound of 10 covers it.
    #[kani::proof]
    #[kani::unwind(10)]
    fn every_reply_is_taken_whole_or_not_at_all()
    {
        let msg = property::any_message::<3>();
        let refusals: [u64; 3] = kani::any();
        property::reply_is_taken_whole::<0, 0>(&msg, &refusals);
        property::reply_is_taken_whole::<0, 1>(&msg, &refusals);
        property::reply_is_taken_whole::<0, 2>(&msg, &refusals);
        property::reply_is_taken_whole::<1, 0>(&msg, &refusals);
        property::reply_is_taken_whole::<2, 0>(&msg, &refusals);
    }
}

#[cfg(test)]
mod tests
{
    extern crate std;

    use super::*;
    use crate::gate::REQUEST_REFUSED;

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

    // Defect caught: a refusal list that names the success label turning a
    // malformed success into a refusal with code 0.
    #[test]
    fn a_success_is_never_a_refusal()
    {
        let taken = take_with::<1, 0>(&IpcMessage::new(SUCCESS), &[SUCCESS], |_| {});
        assert_eq!(taken, Err(Fault::Malformed));
    }
}
