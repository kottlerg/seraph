// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/property/sessiond.rs

//! sessiond's protocols: an open's profile name
//! ([`sessiond_labels::unpack_open`]), and the request tables of its service,
//! stop, resolve and round endpoints.

use super::{Input, WORD, byte};
use crate::sessiond_labels;
use crate::svcmgr_labels::NAME_MAX;

/// The checks of sessiond's protocols on `input`.
pub(super) fn holds(input: &Input<'_>)
{
    let data = input.data();
    open_holds(
        data.get(..sessiond_labels::OPEN_WORDS_MAX.saturating_add(1))
            .unwrap_or(data),
    );
    input.gate_holds(&sessiond_labels::SERVICE_TABLE);
    input.gate_holds(&sessiond_labels::STOP_TABLE);
    input.gate_holds(&sessiond_labels::RESOLVE_TABLE);
    input.gate_holds(&sessiond_labels::BOOTSTRAP_TABLE);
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

#[cfg(test)]
mod tests
{
    use super::super::seeds::{input_message, named_seeds};
    use super::super::word_of;
    use crate::IpcMessage;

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
}
