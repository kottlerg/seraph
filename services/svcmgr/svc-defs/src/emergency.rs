// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svcmgr/svc-defs/src/emergency.rs

//! The bytes of svcmgr's emergency print, and the serial-driver calls that
//! write them. When no log sink will take svcmgr's lines (the log sink is down
//! for good with no init-logd serving, an instance svcmgr reports has not
//! opened its gate within its bound, an instance with no receiver certain
//! before its gate dies before it opens it, an instance is killed as hung with no init-logd
//! known to serve: `crate::sink_watch::kill_lines`, or the log sink ends down
//! after a kill inside an instance's handover whose destroy procmgr does not
//! make: `crate::sink_watch::not_destroyed_lines`),
//! svcmgr writes its held lines to the serial driver itself
//! (`docs/console-model.md` § Ownership across the boot lifecycle). Each line
//! is the bytes logd's serial sink would write for it in the default fields:
//! `logd_codec::prefix`'s `[sec.usfrac] LEVEL  [svcmgr] `, the message, and
//! `\r\n`. A line at debug is not printed.

use ipc::stream_labels::LEVEL_INFO;

use crate::held_lines::Line;
use crate::sink_watch::KillLines;

/// The bound, in milliseconds, on each call of the print: the devmgr query
/// for the serial driver, each write, and the barrier. A wedged devmgr or
/// driver holds svcmgr's main loop no longer than this per call. A tuning
/// bound.
pub const PRINT_CALL_MS: u32 = 1000;

/// The bound, in milliseconds, on one whole print: its devmgr queries, its
/// writes and its barrier together. Each call is bounded by the smaller of
/// [`PRINT_CALL_MS`] and what is left of this ([`call_bound_ms`]), and the
/// print stops once nothing is left, so one print holds svcmgr's main loop no
/// longer than this, however many bytes it writes and however slowly a driver
/// answers. svcmgr gives its log sender as long to send what it still holds
/// before it asks the shutdown actuator to power the system off. A tuning
/// bound, which the hung log sink's kill counts
/// (`crate::sink_watch::SINK_START_CAP_MS`).
pub const PRINT_BOUND_MS: u32 = 2000;

const _: () = assert!(PRINT_CALL_MS <= PRINT_BOUND_MS);

/// Nanoseconds per millisecond.
const NS_PER_MS: u64 = 1_000_000;

/// The bound, in milliseconds, on the print's next call when `elapsed_ns`
/// have passed since the print began: [`PRINT_CALL_MS`], or what is left of
/// [`PRINT_BOUND_MS`] when that is less. `None` once less than a
/// millisecond is left: the print makes no further call.
#[must_use]
pub fn call_bound_ms(elapsed_ns: u64) -> Option<u32>
{
    let left_ms = u64::from(PRINT_BOUND_MS)
        .saturating_mul(NS_PER_MS)
        .saturating_sub(elapsed_ns)
        / NS_PER_MS;
    let ms = u32::try_from(left_ms)
        .unwrap_or(u32::MAX)
        .min(PRINT_CALL_MS);
    (ms > 0).then_some(ms)
}

/// The most bytes one `SERIAL_WRITE_BYTES` call carries: the whole data area
/// of a message (`ipc::serial_labels::SERIAL_WRITE_BYTES`).
pub const PRINT_CHUNK: usize = 512;

/// The sender name the printed lines carry, svcmgr's registered name.
pub const SENDER: &[u8] = b"svcmgr";

/// Whether the print writes `line`: every line above debug.
#[must_use]
pub const fn printed(line: &Line<'_>) -> bool
{
    line.level() <= LEVEL_INFO
}

/// Append `line` stamped `us` microseconds since boot to `out`, as logd's
/// serial sink writes a line of svcmgr's in the default fields.
pub fn render(us: u64, line: &Line<'_>, out: &mut Vec<u8>)
{
    logd_codec::prefix::write(us, line.level(), SENDER, 1, |b| out.push(b));
    out.extend_from_slice(line.to_string().as_bytes());
    out.extend_from_slice(b"\r\n");
}

/// The bytes of every printed line of `lines` ([`printed`]), each stamped
/// `us`.
#[must_use]
pub fn render_all<'a>(us: u64, lines: impl IntoIterator<Item = Line<'a>>) -> Vec<u8>
{
    let mut out = Vec::new();
    for line in lines.into_iter().filter(printed)
    {
        render(us, &line, &mut out);
    }
    out
}

/// One serial-driver call of the print.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Call<'a>
{
    /// A plain `SERIAL_WRITE_BYTES` of these bytes.
    Bytes(&'a [u8]),
    /// The zero-length `SERIAL_WRITE_BYTES | SERIAL_WRITE_SENT` that ends the
    /// print, answered once every byte is on the line.
    Barrier,
}

/// The calls that write `bytes`: one per [`PRINT_CHUNK`] bytes, then the
/// barrier. svcmgr stops at the first call that fails.
pub fn calls(bytes: &[u8]) -> impl Iterator<Item = Call<'_>>
{
    bytes
        .chunks(PRINT_CHUNK)
        .map(Call::Bytes)
        .chain(core::iter::once(Call::Barrier))
}

/// How far one print of svcmgr's went (`crate::emergency::print` in
/// svcmgr).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Reach
{
    /// The serial class or its driver was not resolved within the bound: no
    /// write call was made, so no byte of the print reached the UART.
    NoDriver,
    /// The driver was resolved and the print's write calls were made, until
    /// the first that failed or the bound was spent.
    Driver,
}

/// Whether svcmgr logs lines it writes as `how` says after their print went
/// as `reach`: only for [`KillLines::PrintedElseLogged`] when the print
/// reached no driver, so a line is never both printed and logged, and a
/// print that made a write call, whole or cut short, is not followed by a
/// log.
#[must_use]
pub const fn log_unprinted(how: KillLines, reach: Reach) -> bool
{
    matches!(
        (how, reach),
        (KillLines::PrintedElseLogged, Reach::NoDriver)
    )
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::held_lines::{Down, HeldLines, Service};
    use crate::sink_watch::{NotOpenLine, Reached};

    // A print that reached no driver is followed by a log only when the lines
    // allow it; one that reached a driver, whole or cut short, never is.
    #[test]
    fn only_an_unprinted_fallback_print_is_logged()
    {
        assert!(log_unprinted(KillLines::PrintedElseLogged, Reach::NoDriver));
        assert!(!log_unprinted(KillLines::PrintedElseLogged, Reach::Driver));
        for how in [KillLines::Printed, KillLines::Logged, KillLines::Held]
        {
            for reach in [Reach::NoDriver, Reach::Driver]
            {
                assert!(!log_unprinted(how, reach), "{how:?} {reach:?}");
            }
        }
    }

    #[test]
    fn a_line_is_logd_s_console_line()
    {
        let mut out = Vec::new();
        render(117_386_042, &Line::Died { service: "logd" }, &mut out);
        assert_eq!(
            out,
            b"[  117.386042] INFO   [svcmgr] service died: logd\r\n"
        );
        let mut out = Vec::new();
        render(
            5_000_000,
            &Line::NotOpen(NotOpenLine {
                service: "logd",
                reached: Reached::Round,
            }),
            &mut out,
        );
        assert_eq!(
            out,
            b"[    5.000000] ERROR  [svcmgr] log sink not open: logd reached=round bound=8000 ms\r\n"
        );
    }

    #[test]
    fn a_debug_line_is_not_printed()
    {
        let held = HeldLines {
            hangs: crate::held_lines::Hangs::default(),
            routed_reason: 0x2000,
            bootstrap_deaths: 0,
            last_reason: 0x2000,
            waited: None,
        };
        let bytes = render_all(0, held.restarted("logd", 1));
        let text = String::from_utf8(bytes).expect("ascii");
        assert_eq!(text.lines().count(), 2);
        assert!(!text.contains("restarting"));
        let bytes = render_all(
            0,
            held.down(
                Service {
                    name: "logd",
                    critical: true,
                },
                Down::BudgetSpent,
            ),
        );
        let text = String::from_utf8(bytes).expect("ascii");
        assert!(text.ends_with("ALERT  [svcmgr] critical service unrecoverable: logd\r\n"));
    }

    #[test]
    fn the_print_is_cut_at_the_chunk_and_ends_with_the_barrier()
    {
        let bytes = vec![b'x'; PRINT_CHUNK * 2 + 3];
        let calls: Vec<Call<'_>> = calls(&bytes).collect();
        assert_eq!(calls.len(), 4);
        assert!(matches!(calls[0], Call::Bytes(c) if c.len() == PRINT_CHUNK));
        assert!(matches!(calls[1], Call::Bytes(c) if c.len() == PRINT_CHUNK));
        assert!(matches!(calls[2], Call::Bytes(c) if c.len() == 3));
        assert_eq!(calls[3], Call::Barrier);
        // Nothing to write is the barrier alone.
        assert_eq!(super::calls(&[]).collect::<Vec<_>>(), [Call::Barrier]);
    }

    #[test]
    fn a_call_takes_the_call_bound_or_what_is_left_of_the_print_s()
    {
        assert_eq!(call_bound_ms(0), Some(PRINT_CALL_MS));
        let late = u64::from(PRINT_BOUND_MS - 300) * NS_PER_MS;
        assert_eq!(call_bound_ms(late), Some(300));
        // Less than a millisecond left, or none: no further call.
        let bound = u64::from(PRINT_BOUND_MS) * NS_PER_MS;
        assert_eq!(call_bound_ms(bound - NS_PER_MS + 1), None);
        assert_eq!(call_bound_ms(bound), None);
        assert_eq!(call_bound_ms(u64::MAX), None);
    }

    // However many calls the bytes need and however slowly each is answered,
    // the print ends within its bound.
    #[test]
    fn calls_that_each_take_their_whole_bound_end_within_the_print_s()
    {
        let bound = u64::from(PRINT_BOUND_MS) * NS_PER_MS;
        for lag in [0, 1, NS_PER_MS / 2, NS_PER_MS - 1]
        {
            let mut elapsed: u64 = 0;
            let mut made: u32 = 0;
            while let Some(ms) = call_bound_ms(elapsed)
            {
                // The call times out at its bound; svcmgr reads the clock a
                // little later.
                elapsed += u64::from(ms) * NS_PER_MS + lag;
                made += 1;
                assert!(made <= PRINT_BOUND_MS, "the calls end");
            }
            assert!(elapsed <= bound + u64::from(made) * lag, "{elapsed} ns");
        }
    }

    #[test]
    fn the_chunk_is_the_whole_data_area()
    {
        assert_eq!(PRINT_CHUNK, syscall_abi::MSG_DATA_WORDS_MAX * 8);
    }
}
