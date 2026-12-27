// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/process-table/src/no_lend.rs

//! The steps of a no-lend mark: procmgr asks memmgr to mark a process no-lend
//! (`memmgr_labels::MARK_NO_LEND`) and memmgr walks the process's lent chunks
//! a bounded number at a time, so procmgr asks again from where each step
//! stopped until one says the walk is done
//! (`services/memmgr/docs/ipc-interface.md` § Label 38: `MARK_NO_LEND`).
//!
//! A declaration removes the crash binding only once the mark succeeded, and
//! the mark succeeds only on the reply that says the walk is done: until then
//! a chunk of the process may still be lent, and memmgr's code-11 decline of
//! its restore would end the crash service, or hold a process it waits on.

use ipc::{IpcMessage, memmgr_errors, procmgr_errors};

/// What one `MARK_NO_LEND` reply says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step
{
    /// Every lent chunk of the process is unlent.
    Done,
    /// The walk stopped at its bound; the next request goes on from this
    /// address.
    From(u64),
    /// memmgr holds no record of the badge.
    Unknown,
    /// The call failed, or memmgr refused it otherwise.
    Failed,
}

/// The step a `MARK_NO_LEND` reply reports; `None` for a call that failed.
#[must_use]
pub fn step_of(reply: Option<&IpcMessage>) -> Step
{
    match reply
    {
        Some(r) if r.label == memmgr_errors::SUCCESS && r.word(0) != 0 => Step::Done,
        Some(r) if r.label == memmgr_errors::SUCCESS => Step::From(r.word(1)),
        Some(r) if r.label == memmgr_errors::INVALID_ARGUMENT => Step::Unknown,
        _ => Step::Failed,
    }
}

/// Mark a process no-lend through `call`, which sends one `MARK_NO_LEND`
/// request asking memmgr to go on from the address it is given and returns
/// its reply's step: the first from 0, each next from where the last stopped.
/// Returns `SUCCESS` once a step is done; `INVALID_BADGE` when memmgr holds no
/// record; `OUT_OF_MEMORY` when a call failed, or a step did not move the walk
/// on, which no memmgr reply does, so a broken reply cannot loop procmgr.
pub fn mark(mut call: impl FnMut(u64) -> Step) -> u64
{
    let mut from = 0;
    loop
    {
        match call(from)
        {
            Step::Done => return procmgr_errors::SUCCESS,
            Step::From(at) if at > from => from = at,
            Step::Unknown => return procmgr_errors::INVALID_BADGE,
            Step::From(_) | Step::Failed => return procmgr_errors::OUT_OF_MEMORY,
        }
    }
}

#[cfg(test)]
mod tests
{
    extern crate std;

    use std::vec;
    use std::vec::Vec;

    use super::*;

    fn reply(label: u64, words: [u64; 2]) -> IpcMessage
    {
        IpcMessage::builder(label)
            .word(0, words[0])
            .word(1, words[1])
            .build()
    }

    /// Drive `mark` over scripted steps, returning its code and the
    /// addresses each request asked from.
    fn drive(steps: &[Step]) -> (u64, Vec<u64>)
    {
        let mut asked = vec![];
        let mut it = steps.iter();
        let code = mark(|from| {
            asked.push(from);
            *it.next().expect("asked past the script")
        });
        (code, asked)
    }

    #[test]
    fn a_reply_says_done_resume_unknown_or_failed()
    {
        assert_eq!(
            step_of(Some(&reply(memmgr_errors::SUCCESS, [1, 0]))),
            Step::Done
        );
        assert_eq!(
            step_of(Some(&reply(memmgr_errors::SUCCESS, [0, 0x5000]))),
            Step::From(0x5000)
        );
        assert_eq!(
            step_of(Some(&reply(memmgr_errors::INVALID_ARGUMENT, [0, 0]))),
            Step::Unknown
        );
        assert_eq!(
            step_of(Some(&reply(ipc::gate::REQUEST_REFUSED, [1, 0]))),
            Step::Failed
        );
        assert_eq!(step_of(None), Step::Failed);
    }

    // The order a declaration relies on: it removes the crash binding only
    // when the mark returns SUCCESS, so no outcome but a done reply may.
    #[test]
    fn the_mark_succeeds_only_on_the_reply_that_says_done()
    {
        let (code, asked) = drive(&[Step::From(0x4000), Step::From(0x9000), Step::Done]);
        assert_eq!(code, procmgr_errors::SUCCESS);
        assert_eq!(asked, [0, 0x4000, 0x9000]);
        assert_eq!(drive(&[Step::Done]), (procmgr_errors::SUCCESS, vec![0]));
        // A step that ends the walk short of done is no success.
        assert_eq!(
            drive(&[Step::From(0x4000), Step::Failed]).0,
            procmgr_errors::OUT_OF_MEMORY
        );
        assert_eq!(
            drive(&[Step::From(0x4000), Step::Unknown]).0,
            procmgr_errors::INVALID_BADGE
        );
        assert_eq!(drive(&[Step::Unknown]).0, procmgr_errors::INVALID_BADGE);
    }

    #[test]
    fn a_step_that_does_not_move_the_walk_on_fails_the_mark()
    {
        assert_eq!(
            drive(&[Step::From(0x4000), Step::From(0x4000)]),
            (procmgr_errors::OUT_OF_MEMORY, vec![0, 0x4000])
        );
        assert_eq!(
            drive(&[Step::From(0x4000), Step::From(0x1000)]).0,
            procmgr_errors::OUT_OF_MEMORY
        );
        assert_eq!(drive(&[Step::From(0)]).0, procmgr_errors::OUT_OF_MEMORY);
    }
}
