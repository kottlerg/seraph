// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svcmgr/svc-defs/src/emergency.rs

//! The bytes of svcmgr's emergency print, and the serial-driver calls that
//! write them. When no log sink will take svcmgr's lines (the log sink is down
//! for good with no init-logd serving, or a restarted one has not opened its
//! gate within its bound),
//! svcmgr writes its held lines to the serial driver itself
//! (`docs/console-model.md` § Ownership across the boot lifecycle). Each line
//! is the bytes logd's serial sink would write for it in the default fields:
//! `logd_codec::prefix`'s `[sec.usfrac] LEVEL  [svcmgr] `, the message, and
//! `\r\n`. A line at debug is not printed.

use ipc::stream_labels::LEVEL_INFO;

use crate::held_lines::Line;

/// The bound, in milliseconds, on each call of the print: the devmgr query
/// for the serial driver, each write, and the barrier. A wedged devmgr or
/// driver holds svcmgr's main loop no longer than this per call. A tuning
/// bound.
pub const PRINT_CALL_MS: u32 = 1000;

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

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::held_lines::{Down, HeldLines, Service};
    use crate::sink_watch::{NotOpenLine, Reached};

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
            hang: None,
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
        assert!(text.ends_with(
            "ERROR  [svcmgr] critical service unrecoverable: logd; initiating graceful shutdown\r\n"
        ));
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
    fn the_chunk_is_the_whole_data_area()
    {
        assert_eq!(PRINT_CHUNK, syscall_abi::MSG_DATA_WORDS_MAX * 8);
    }
}
