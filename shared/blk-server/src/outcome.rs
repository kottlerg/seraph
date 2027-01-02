// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/blk-server/src/outcome.rs

//! How a request on a server's storage ended ([`Outcome`]).

use ipc::blk_errors;

/// How a request the server made of what it serves from, a device or another
/// block server, ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome
{
    /// It was carried out.
    Done,
    /// The device reported an error in carrying it out.
    DeviceError,
    /// The device does not support the request.
    Unsupported,
    /// It had no usable result: it was not made, its result was none the
    /// server's device defines, or it was lost.
    Failed,
}

impl Outcome
{
    /// The label of the reply to the client's request. A server maps its device's
    /// own status to an outcome and never forwards it, so no status reads as
    /// another code.
    #[must_use]
    pub const fn reply_label(self) -> u64
    {
        match self
        {
            Outcome::Done => blk_errors::SUCCESS,
            Outcome::DeviceError => blk_errors::DEVICE_STATUS_IOERR,
            Outcome::Unsupported => blk_errors::DEVICE_STATUS_UNSUPP,
            Outcome::Failed => blk_errors::DEVICE_FAULT,
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect caught: an outcome answered with another's code, so that a client
    // takes a failed transfer for done, or a device's refusal for its fault.
    #[test]
    fn each_outcome_replies_with_its_own_code()
    {
        for (outcome, label) in [
            (Outcome::Done, blk_errors::SUCCESS),
            (Outcome::DeviceError, blk_errors::DEVICE_STATUS_IOERR),
            (Outcome::Unsupported, blk_errors::DEVICE_STATUS_UNSUPP),
            (Outcome::Failed, blk_errors::DEVICE_FAULT),
        ]
        {
            assert_eq!(outcome.reply_label(), label, "{outcome:?}");
        }
    }
}
