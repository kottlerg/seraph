// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/drivers/virtio/blk/src/request.rs

//! The requests the driver makes of its device (`VirtIO` 1.2 § 5.2.6): each one's
//! header and descriptor chain ([`Request`]), the features they need
//! ([`block_features`]), and the requests that carry out a client's
//! ([`carry_out`]).

use core::time::Duration;

use crate::{IoOutcome, VIRTIO_BLK_S_OK};

/// `VIRTIO_BLK_F_BLK_SIZE` feature bit: the device reports its logical block
/// size in the `blk_size` config field (`VirtIO` 1.2 § 5.2.3).
pub const VIRTIO_BLK_F_BLK_SIZE: u64 = 1 << 6;

/// `VIRTIO_BLK_F_FLUSH` feature bit: the device serves a flush request
/// (`VirtIO` 1.2 § 5.2.3). Once the driver accepted it, a completed write is
/// durable only after a flush (§ 5.2.5.1).
pub const VIRTIO_BLK_F_FLUSH: u64 = 1 << 9;

/// The block-device features the driver accepts of those the device `offered`:
/// its block size and its flush.
#[must_use]
pub const fn block_features(offered: u64) -> u64
{
    offered & (VIRTIO_BLK_F_BLK_SIZE | VIRTIO_BLK_F_FLUSH)
}

/// Block request type: read.
const VIRTIO_BLK_T_IN: u32 = 0;
/// Block request type: write.
const VIRTIO_BLK_T_OUT: u32 = 1;
/// Block request type: flush.
const VIRTIO_BLK_T_FLUSH: u32 = 4;

/// Length in bytes of a request's header.
const HEADER_LEN: u32 = 16;

/// The descriptors of the longest chain, which the device's queue has to hold:
/// the header, the data and the status byte.
pub const MAX_CHAIN: u16 = 3;

/// The data of a transfer: the `VirtIO` sector (512-byte units, whatever the
/// logical block size) it starts at on the device, the device address of its
/// bytes, and their length, a non-zero multiple of the logical block size.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Data
{
    pub sector: u64,
    pub addr: u64,
    pub len: u32,
}

/// One request of the device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Request
{
    /// The device writes the blocks into the data buffer.
    Read(Data),
    /// The device reads the blocks from the data buffer.
    Write(Data),
    /// The device makes every write it completed before this durable.
    Flush,
}

/// A descriptor chain: each segment's device address, its length, and whether the
/// device writes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Chain
{
    segments: [(u64, u32, bool); MAX_CHAIN as usize],
    count: usize,
}

impl Chain
{
    /// The chain's segments, in order.
    #[must_use]
    pub fn segments(&self) -> &[(u64, u32, bool)]
    {
        self.segments.get(..self.count).unwrap_or_default()
    }
}

impl Request
{
    /// The request's name in a log line.
    #[must_use]
    pub const fn name(self) -> &'static str
    {
        match self
        {
            Request::Read(_) => "read",
            Request::Write(_) => "write",
            Request::Flush => "flush",
        }
    }

    /// The type and the sector the request's header carries. A flush names no
    /// sector, and its field is 0 (`VirtIO` 1.2 § 5.2.6.1).
    #[must_use]
    pub const fn header(self) -> (u32, u64)
    {
        match self
        {
            Request::Read(data) => (VIRTIO_BLK_T_IN, data.sector),
            Request::Write(data) => (VIRTIO_BLK_T_OUT, data.sector),
            Request::Flush => (VIRTIO_BLK_T_FLUSH, 0),
        }
    }

    /// The request's descriptor chain: the header at the device address `header`,
    /// the data of a transfer, and the status byte at `status`, which the device
    /// writes.
    #[must_use]
    pub const fn chain(self, header: u64, status: u64) -> Chain
    {
        let header = (header, HEADER_LEN, false);
        let status = (status, 1, true);
        let (data, device_writes) = match self
        {
            Request::Read(data) => (data, true),
            Request::Write(data) => (data, false),
            Request::Flush =>
            {
                return Chain {
                    segments: [header, status, (0, 0, false)],
                    count: 2,
                };
            }
        };
        Chain {
            segments: [header, (data.addr, data.len, device_writes), status],
            count: 3,
        }
    }
}

/// Carry out `request`, and then `follow` when there is one, with `run`, which has
/// the device do one request within a bound and returns how it ended and how long
/// it took. A durable write is a write followed by a flush, since `VirtIO` has no
/// write that is durable by itself.
///
/// `follow` is sent only after a `request` the device completed with success, and
/// both share `budget`, so a client waits no longer for a durable write than for
/// another. Returns how the last request ended.
pub fn carry_out(
    request: Request,
    follow: Option<Request>,
    budget: Duration,
    mut run: impl FnMut(Request, Duration) -> (IoOutcome, Duration),
) -> IoOutcome
{
    let (outcome, took) = run(request, budget);
    let done = IoOutcome::Completed {
        status: VIRTIO_BLK_S_OK,
    };
    match follow
    {
        Some(follow) if outcome == done => run(follow, budget.saturating_sub(took)).0,
        _ => outcome,
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::{VIRTIO_BLK_S_IOERR, VIRTIO_BLK_S_UNSUPP};

    const DATA: Data = Data {
        sector: 2048,
        addr: 0x9_1000,
        len: 8192,
    };

    // Defect caught: a transfer whose data the device reads where it should write or
    // writes where it should read, a header or a status byte the device may write or
    // not as the other, or a header of another type.
    #[test]
    fn a_transfer_is_a_header_its_data_and_a_status_byte()
    {
        for (request, kind, device_writes) in [
            (Request::Read(DATA), 0, true),
            (Request::Write(DATA), 1, false),
        ]
        {
            assert_eq!(request.header(), (kind, 2048));
            assert_eq!(
                request.chain(0x5000, 0x5400).segments(),
                [
                    (0x5000, 16, false),
                    (0x9_1000, 8192, device_writes),
                    (0x5400, 1, true),
                ]
            );
        }
    }

    // Defect caught: a flush with a data segment, which the device refuses or takes
    // the status byte from, or one that names a sector.
    #[test]
    fn a_flush_is_a_header_and_a_status_byte()
    {
        assert_eq!(Request::Flush.header(), (4, 0));
        assert_eq!(
            Request::Flush.chain(0x5000, 0x5400).segments(),
            [(0x5000, 16, false), (0x5400, 1, true)]
        );
    }

    // Defect caught: a feature accepted that the device did not offer, which fails
    // the negotiation, or one the driver does not serve; or the flush left out, so
    // no flush reaches the device.
    #[test]
    fn the_block_features_are_those_offered_of_the_two_the_driver_uses()
    {
        assert_eq!(VIRTIO_BLK_F_FLUSH, 0x200);
        for offered in [
            0,
            VIRTIO_BLK_F_BLK_SIZE,
            VIRTIO_BLK_F_FLUSH,
            VIRTIO_BLK_F_BLK_SIZE | VIRTIO_BLK_F_FLUSH,
        ]
        {
            assert_eq!(block_features(offered), offered);
        }
        assert_eq!(
            block_features(u64::MAX),
            VIRTIO_BLK_F_BLK_SIZE | VIRTIO_BLK_F_FLUSH
        );
        assert_eq!(block_features(!VIRTIO_BLK_F_FLUSH), VIRTIO_BLK_F_BLK_SIZE);
    }

    /// The requests `carry_out` has the device do, with the bound of each, when they
    /// end as `ends` says, and its outcome.
    fn requests(
        request: Request,
        follow: Option<Request>,
        ends: &[(IoOutcome, u64)],
    ) -> (Vec<(Request, u64)>, IoOutcome)
    {
        let mut made = Vec::new();
        let outcome = carry_out(
            request,
            follow,
            Duration::from_secs(50),
            |request, bound| {
                let (outcome, took) = ends[made.len()];
                made.push((request, bound.as_secs()));
                (outcome, Duration::from_secs(took))
            },
        );
        (made, outcome)
    }

    // Defect caught: a durable write answered before a flush, after one that failed,
    // or after one sent before the write had ended; a flush that hides the write's
    // failure; or a durable write given twice the time a client waits for.
    #[test]
    fn a_durable_write_is_the_write_and_then_a_flush()
    {
        let done = |status| IoOutcome::Completed { status };
        let ok = done(VIRTIO_BLK_S_OK);
        let write = Request::Write(DATA);
        let both = vec![(write, 50), (Request::Flush, 20)];
        assert_eq!(
            requests(write, Some(Request::Flush), &[(ok, 30), (ok, 1)]),
            (both.clone(), ok)
        );
        for failed in [
            done(VIRTIO_BLK_S_IOERR),
            done(VIRTIO_BLK_S_UNSUPP),
            done(0xFF),
            IoOutcome::NotQueued,
            IoOutcome::Lost,
        ]
        {
            assert_eq!(
                requests(write, Some(Request::Flush), &[(failed, 1)]),
                (vec![(write, 50)], failed)
            );
            assert_eq!(
                requests(write, Some(Request::Flush), &[(ok, 30), (failed, 1)]),
                (both.clone(), failed)
            );
        }
        assert_eq!(
            requests(
                write,
                Some(Request::Flush),
                &[(ok, 51), (IoOutcome::Lost, 0)]
            )
            .0[1],
            (Request::Flush, 0)
        );
        for request in [write, Request::Read(DATA), Request::Flush]
        {
            assert_eq!(
                requests(request, None, &[(ok, 1)]),
                (vec![(request, 50)], ok)
            );
        }
    }
}
