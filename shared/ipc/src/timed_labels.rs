// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/timed_labels.rs

//! IPC labels for the wall-clock service (`services/timed`).
//!
//! `timed` is RTC-source-agnostic: at startup and after each system sleep it
//! resolves the RTC SEND via [`devmgr_labels::QUERY_DEVICE`](crate::devmgr_labels::QUERY_DEVICE) on the `rtc` class, queries the driver
//! via [`rtc_labels::RTC_GET_EPOCH_TIME`](crate::rtc_labels::RTC_GET_EPOCH_TIME), computes its offset
//! against the kernel's monotonic clock, and serves wall-clock queries
//! from `offset + system_info(ElapsedUs)`. New RTC chip support never
//! changes timed; only the chip driver behind devmgr's lookup changes
//! per platform.
//!
//! timed's request gate admits a request by [`TABLE`] and refuses any other
//! with [`crate::gate::REQUEST_REFUSED`], deleting its capabilities.

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines a type, imports the prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::badge::Kind;
use crate::gate::{BadgeLayout, Count, Need, Row, Table, WHOLE_LABEL};

/// Request the current wall-clock time.
///
/// Wire format: no data word and no capability, on any client badge, since the
/// time is every process's to read. Reply: `data[0]` is `u64` microseconds
/// since the Unix epoch. Reply label carries a status code in the
/// lower 16 bits.
pub const GET_WALL_TIME: u64 = 1;

/// The operations of timed's service endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op
{
    /// [`GET_WALL_TIME`].
    GetWallTime,
}

/// The service endpoint's gate row.
const ROWS: [Row<Op>; 1] = [Row {
    op: Op::GetWallTime,
    opcode: GET_WALL_TIME,
    mask: WHOLE_LABEL,
    kind: Kind::CLIENT,
    rights: Need::Nothing,
    words: Count::exactly(0),
    caps: Count::exactly(0),
}];

/// The table timed's service endpoint checks every request against.
pub const TABLE: Table<Op, BadgeLayout> = Table::new(&ROWS);

/// Every label timed's service endpoint serves.
pub const LABELS: [u64; 1] = [GET_WALL_TIME];

const _: () = core::assert!(
    TABLE.serves_labels(&LABELS),
    "a timed label has no row, or a row no label"
);

#[cfg(kani)]
mod proofs
{
    //! The endpoint's gate table, through `property::request_gate_holds`.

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
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::gate::Refusal;
    use crate::stop_labels::STOP_BADGE;

    // Defect caught: a row that refuses a client the time, or one that admits
    // another kind, a word or a cap, which would stay in timed's CSpace.
    #[test]
    fn the_wall_time_is_admitted_on_a_client_badge_with_no_word_or_cap()
    {
        let decide = |badge, words, caps| {
            TABLE
                .admit(GET_WALL_TIME, badge, words, caps)
                .map(|admitted| admitted.op)
        };
        assert_eq!(decide(0, 0, 0), Ok(Op::GetWallTime));
        assert_eq!(decide(1, 0, 0), Ok(Op::GetWallTime));
        assert_eq!(decide(STOP_BADGE, 0, 0), Err(Refusal::WrongKind));
        assert_eq!(decide(1, 1, 0), Err(Refusal::WordCount));
        assert_eq!(decide(1, 0, 1), Err(Refusal::CapCount));
        assert_eq!(
            TABLE.admit(GET_WALL_TIME + 1, 1, 0, 0),
            Err(Refusal::UnknownLabel)
        );
    }
}
