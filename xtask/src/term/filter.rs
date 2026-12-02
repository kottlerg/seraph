// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/term/filter.rs

//! Byte-stream control-sequence filter for QEMU output.
//!
//! `FilterWriter` is a `Write` adapter that strips terminal-control
//! sequences known to corrupt the host tty when emitted unsolicited.
//! The primary offender is OVMF (x86-64) and EDK2 (RISC-V), which emit
//! xterm window-manipulation and DEC private-mode sequences over the
//! serial console during firmware init. A misbehaving Seraph print
//! site can hit the same failure mode by accident; filtering both
//! paths makes that fail loudly rather than corrupt the user's shell.
//!
//! What is dropped (rationale, blocklist):
//!
//! - `CSI ... t` — xterm window manipulation. OVMF emits
//!   `ESC[8;rows;colst` which resizes (or asks the emulator to resize)
//!   the host terminal. No legitimate kernel/userspace use.
//! - `CSI ? ... h` / `l` for modes 47, 1047, 1049 — alternate-screen
//!   buffer toggles. Leaving the alt buffer active hides subsequent
//!   output from scrollback.
//! - `CSI ? 5 h` / `l` — DECSCNM (full-screen reverse video).
//! - `CSI ? 9 h` / `l` and `CSI ? 1000`–`1006 h` / `l` — mouse-tracking
//!   modes. Leaving these enabled feeds mouse-move bytes into the next
//!   program's stdin.
//! - `OSC 0;…`, `OSC 1;…`, `OSC 2;…` (terminated by BEL or ST) —
//!   window/icon title set. Persists after the run.
//! - `ESC c` — RIS (full reset). Clears scrollback in many emulators.
//!
//! What is passed through:
//!
//! - SGR (`CSI ... m`) — colors and text attributes.
//! - Cursor positioning, line/screen clear within current screen, and
//!   any other CSI sequence not in the drop list.
//! - DEC private modes outside the blocklist (notably `?25` cursor
//!   visibility).
//! - All plain bytes including `\r`, `\n`, `\t`, `\b`.
//! - `ESC X` for `X` other than `[`, a string introducer and `c`
//!   (charset selection, etc.).
//!
//! Conservative composition rule: when one CSI private-mode sequence
//! mixes blocklisted and non-blocklisted modes (e.g. `CSI ? 25;1049 h`),
//! the whole sequence is dropped. Combining safe and unsafe modes in
//! one sequence is not idiomatic and is safer to discard wholesale than
//! to attempt to rewrite.
//!
//! String sequences: an OSC (`ESC ]`) and the other control strings, DCS
//! (`ESC P`), SOS (`ESC X`), PM (`ESC ^`) and APC (`ESC _`), are buffered
//! until their terminator, ST (`ESC \`), or BEL for an OSC. Only the OSC
//! titles above are dropped; every other complete string passes through.
//!
//! What is lost: the filter drops only a complete sequence on the lists
//! above. A sequence that does not complete is abandoned and written
//! without its leading `ESC`: every other byte of it reaches the inner
//! writer as text, and nothing of it can act on a tty as a sequence. A
//! sequence is abandoned at:
//!
//! - an `ESC` inside it that does not end it (in a string, an `ESC` not
//!   followed by `\`). That `ESC` opens a fresh sequence, screened on its
//!   own, so a blocklisted sequence cannot reach the tty nested inside
//!   another (`ESC ESC c`, `ESC [ ESC c`, `ESC ] 4;x ESC c`);
//! - a byte its grammar does not carry: after `ESC` or in a CSI, a C0
//!   control (`0x00`-`0x1f`) or `0x7f` and above; in a string, a C0
//!   control other than an OSC's BEL. A terminal runs such a control inside
//!   the sequence and goes on with it, but a title or a control string a
//!   firmware sends carries none, so a sequence holding one is noise or two
//!   writers' bytes interleaved;
//! - the byte that would take it past `MAX_PENDING_BYTES`;
//! - the end of the stream ([`FilterWriter::finish`]).
//!
//! The byte that ends an abandoned sequence is then handled as the first
//! byte after it. So a malformed sequence costs one byte, its `ESC`: a
//! console line that two writers interleave, one's `ESC` landing before
//! the other's `]` as an OSC opener, keeps its text up to its line end,
//! where buffering it to the cap would drop the rest of a boot's output.
//!
//! The filter is a pure byte-stream parser — no I/O beyond the wrapped
//! writer, no platform code, no allocation beyond a small reusable
//! scratch buffer that holds at most one in-flight sequence. It is
//! unit-tested in isolation against the full CSI/OSC grammar and
//! split-across-write boundaries.
//!
//! Scope limits:
//!
//! - **7-bit only.** Only the `ESC X` introducer is recognized; the
//!   8-bit C1 forms (e.g. `0x9B` for CSI, `0x9D` for OSC) are passed
//!   through unchanged. OVMF / EDK2 emit the 7-bit forms exclusively,
//!   so this is not a real gap today; if Seraph itself ever emits C1
//!   bytes the filter will not screen them.
//! - **CSI private markers other than `?` pass through.** Sequences
//!   like `CSI = 3 h` (legacy video-mode set) are not in the drop
//!   list. If any such sequence ever leaves the tty in a bad state,
//!   `TerminalGuard` (`term/guard.rs`) restores termios + winsize on
//!   drop as a catch-all.
//! - **Pending buffer is bounded** (`MAX_PENDING_BYTES`). A producer
//!   that opens a sequence and never finishes it cannot make the filter
//!   grow without limit: the sequence is abandoned at the cap, as above.

use std::io::{self, Write};

/// Maximum bytes the parser will buffer for a single in-progress
/// sequence. A well-formed CSI is ~10 bytes and a well-formed OSC
/// title is ~100 bytes; 64 KiB is two orders of magnitude beyond any
/// real producer. A sequence that reaches the cap is abandoned (see the
/// module docs) rather than grown without limit.
const MAX_PENDING_BYTES: usize = 64 * 1024;

/// `ESC`, which opens every sequence the filter screens.
const ESC: u8 = 0x1b;

/// BEL, which ends an OSC as ST does.
const BEL: u8 = 0x07;

/// CSI / string parser state. Bytes that arrive mid-sequence are
/// buffered in `FilterWriter::pending` until the sequence completes; at
/// that point the buffered bytes are either emitted to the inner writer
/// or dropped as a unit, and a sequence that does not complete is
/// abandoned ([`FilterWriter::abandon`]).
#[derive(Clone, Copy, PartialEq, Eq)]
enum State
{
    /// Outside any escape sequence. Bytes pass through directly.
    Ground,
    /// Saw `ESC`. The next byte selects the sequence type
    /// (`[` = CSI, `]` = OSC, `P` `X` `^` `_` = the other strings,
    /// `c` = RIS, `ESC` = restart, anything else = pass through).
    Esc,
    /// Saw `ESC [`, collecting params / intermediates until a final
    /// byte in `0x40..=0x7e` ends the CSI sequence.
    Csi,
    /// Saw a string introducer (`ESC ]`, `ESC P`, `ESC X`, `ESC ^`,
    /// `ESC _`), collecting its body until ST (`ESC \`), or BEL for an
    /// OSC.
    Str,
    /// Saw a string's body and then `ESC`, waiting for the `\` that
    /// completes the ST terminator.
    StrEsc,
}

/// Whether `b`, after `ESC`, opens a string sequence: OSC, DCS, SOS,
/// PM or APC.
const fn opens_string(b: u8) -> bool
{
    matches!(b, b']' | b'P' | b'X' | b'^' | b'_')
}

/// Whether `b` is a byte the escape and CSI grammar does not carry: a
/// C0 control, `ESC` among them, or `0x7f` and above.
const fn foreign_to_csi(b: u8) -> bool
{
    b < 0x20 || b >= 0x7f
}

/// `Write` adapter that drops dangerous terminal-control sequences
/// from the byte stream and passes everything else through, losing at
/// most the `ESC` of a sequence that does not complete.
///
/// See the module docs for the full drop / pass-through rules. Call
/// [`Self::finish`] at the end of the stream, so a sequence still open
/// there reaches the inner writer as text.
pub struct FilterWriter<W: Write>
{
    inner: W,
    state: State,
    /// Bytes consumed since the start of an in-progress sequence,
    /// including the leading `ESC`. Empty in `State::Ground`. An `ESC`
    /// is held only at its start and, in `State::StrEsc`, at its end.
    pending: Vec<u8>,
}

impl<W: Write> FilterWriter<W>
{
    /// Wrap `inner` in a filter. Bytes written to the returned writer
    /// are screened against the blocklist and the remainder forwarded
    /// to `inner`.
    pub fn new(inner: W) -> Self
    {
        FilterWriter {
            inner,
            state: State::Ground,
            pending: Vec::new(),
        }
    }

    /// End the stream: abandon a sequence still open, so its bytes after
    /// the `ESC` reach the inner writer, and flush the inner writer.
    pub fn finish(&mut self) -> io::Result<()>
    {
        if self.state != State::Ground
        {
            self.abandon()?;
            // The `ESC` a string's `ESC` reopened is alone: nothing follows it.
            self.pending.clear();
            self.state = State::Ground;
        }
        self.inner.flush()
    }

    /// Abandon the in-progress sequence: write its bytes after the
    /// leading `ESC` to the inner writer as text and return to `Ground`.
    /// In `StrEsc`, the trailing `ESC` is not written: it opens a fresh
    /// sequence (`State::Esc`), as an `ESC` that ends a sequence does.
    fn abandon(&mut self) -> io::Result<()>
    {
        let reopen = self.state == State::StrEsc;
        if reopen
        {
            self.pending.pop();
        }
        let result = match self.pending.get(1..)
        {
            Some(text) if !text.is_empty() => self.inner.write_all(text),
            _ => Ok(()),
        };
        self.pending.clear();
        self.state = State::Ground;
        if reopen
        {
            self.pending.push(ESC);
            self.state = State::Esc;
        }
        result
    }

    /// Resolve a completed escape sequence: emit it to `inner` if
    /// permitted, or drop the buffered bytes otherwise. Always clears
    /// `pending` and returns to `Ground`.
    fn complete(&mut self) -> io::Result<()>
    {
        let result = if should_drop(&self.pending)
        {
            Ok(())
        }
        else
        {
            self.inner.write_all(&self.pending)
        };
        self.pending.clear();
        self.state = State::Ground;
        result
    }

    /// Handle one byte outside a run of ground bytes: an `ESC` in
    /// `Ground`, a byte inside a sequence, or the byte that ended an
    /// abandoned one.
    fn byte(&mut self, b: u8) -> io::Result<()>
    {
        if self.state != State::Ground && self.pending.len() >= MAX_PENDING_BYTES
        {
            self.abandon()?;
        }
        match self.state
        {
            State::Ground =>
            {
                if b == ESC
                {
                    self.pending.push(b);
                    self.state = State::Esc;
                    Ok(())
                }
                else
                {
                    self.inner.write_all(&[b])
                }
            }
            State::Esc => self.esc_byte(b),
            State::Csi =>
            {
                if foreign_to_csi(b)
                {
                    // An `ESC` opens a fresh sequence once this one is
                    // abandoned; any other byte is written as text.
                    self.abandon()?;
                    return self.byte(b);
                }
                self.pending.push(b);
                // Final byte (0x40..=0x7e) ends the CSI sequence.
                if (0x40..=0x7e).contains(&b)
                {
                    self.complete()?;
                }
                Ok(())
            }
            State::Str =>
            {
                let osc = self.pending.get(1) == Some(&b']');
                if b == BEL && osc
                {
                    self.pending.push(b);
                    return self.complete();
                }
                if b == ESC
                {
                    self.pending.push(b);
                    self.state = State::StrEsc;
                    return Ok(());
                }
                if b < 0x20
                {
                    self.abandon()?;
                    return self.byte(b);
                }
                self.pending.push(b);
                Ok(())
            }
            State::StrEsc =>
            {
                if b == b'\\'
                {
                    // Proper ST: resolve the string as a unit.
                    self.pending.push(b);
                    return self.complete();
                }
                // The ESC did not start an ST: the string is abandoned, and
                // the ESC opens a fresh sequence whose next byte is `b`.
                self.abandon()?;
                self.esc_byte(b)
            }
        }
    }

    /// Handle `b`, the byte after an `ESC`; `pending` holds that `ESC`.
    fn esc_byte(&mut self, b: u8) -> io::Result<()>
    {
        if foreign_to_csi(b)
        {
            // `ESC ESC`: the first, a lone `ESC`, is abandoned (it holds no
            // other byte) and the second restarts the escape. A control or a
            // high byte abandons the `ESC` and is written as text, so the
            // `ESC` cannot combine with what follows (`ESC CR c` is a RIS to
            // a terminal, which runs the CR inside the escape).
            self.abandon()?;
            return self.byte(b);
        }
        self.pending.push(b);
        match b
        {
            b'[' => self.state = State::Csi,
            _ if opens_string(b) => self.state = State::Str,
            b'c' =>
            {
                // RIS — full terminal reset. Drop.
                self.pending.clear();
                self.state = State::Ground;
            }
            // Other ESC X — pass through (charset switches, etc.).
            _ => self.complete()?,
        }
        Ok(())
    }
}

impl<W: Write> Write for FilterWriter<W>
{
    fn write(&mut self, buf: &[u8]) -> io::Result<usize>
    {
        // Batch contiguous Ground bytes into a single inner.write_all to
        // avoid per-byte syscalls on the common no-escape path.
        let mut ground_start: Option<usize> = None;

        for (i, &b) in buf.iter().enumerate()
        {
            if self.state == State::Ground && b != ESC
            {
                ground_start.get_or_insert(i);
                continue;
            }
            if let Some(start) = ground_start.take()
            {
                self.inner.write_all(ground_run(buf, start..i)?)?;
            }
            self.byte(b)?;
        }

        if let Some(start) = ground_start
        {
            self.inner.write_all(ground_run(buf, start..buf.len())?)?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()>
    {
        // Mid-sequence pending bytes stay buffered across flush; only
        // the inner writer is flushed. CSI/string bytes that have not yet
        // reached a final byte have ambiguous emit/drop status and must
        // not leak; [`Self::finish`] resolves them at the end.
        self.inner.flush()
    }
}

/// The bytes of `buf` in `range`, which a write's ground run always lies
/// within.
fn ground_run(buf: &[u8], range: std::ops::Range<usize>) -> io::Result<&[u8]>
{
    buf.get(range)
        .ok_or_else(|| io::Error::other("ground run outside the write buffer"))
}

/// Decide whether a completed escape sequence should be dropped.
/// `seq` always begins with `ESC` (`0x1b`).
fn should_drop(seq: &[u8]) -> bool
{
    match seq
    {
        [_, b'c', ..] => true,
        [_, b'[', body @ ..] => csi_should_drop(body),
        [_, b']', body @ ..] => osc_should_drop(body),
        _ => false,
    }
}

/// Drop-decision for a CSI body (everything after `ESC [`).
/// Body ends with the final byte (`0x40..=0x7e`).
fn csi_should_drop(body: &[u8]) -> bool
{
    let Some((&final_byte, params)) = body.split_last()
    else
    {
        return false;
    };

    match (final_byte, params)
    {
        (b't', _) => true,
        (b'h' | b'l', [b'?', modes @ ..]) => any_blocklisted_dec_mode(modes),
        _ => false,
    }
}

/// Returns true if any semicolon-separated decimal in `params`
/// matches a blocklisted DEC private mode.
fn any_blocklisted_dec_mode(params: &[u8]) -> bool
{
    for chunk in params.split(|&b| b == b';')
    {
        let Ok(s) = std::str::from_utf8(chunk)
        else
        {
            continue;
        };
        let Ok(n) = s.parse::<u32>()
        else
        {
            continue;
        };
        if is_blocklisted_dec_mode(n)
        {
            return true;
        }
    }
    false
}

/// DEC private modes that must not be left enabled in the host tty.
/// Strictly enumerated rather than ranged-with-exceptions so the
/// blocklist is self-documenting in the failure case.
fn is_blocklisted_dec_mode(n: u32) -> bool
{
    matches!(
        n,
        47       // legacy alternate screen
      | 1047    // alternate screen (DECRPM-style)
      | 1049    // alternate screen + save cursor
      | 5       // DECSCNM (reverse video, entire screen)
      | 9       // X10 mouse reporting
      | 1000..=1006 // xterm mouse modes (button, any-event, focus, utf8, sgr, urxvt)
    )
}

/// Drop-decision for an OSC body (everything after `ESC ]`).
/// `body` includes the terminator (BEL or `ESC \`) at the end.
fn osc_should_drop(body: &[u8]) -> bool
{
    let trimmed = body
        .split(|&b| b == 0x07 || b == 0x1b)
        .next()
        .unwrap_or_default();
    let prefix = trimmed.split(|&b| b == b';').next().unwrap_or_default();
    // OSC 0 = icon + window title, 1 = icon title, 2 = window title.
    matches!(prefix, b"0" | b"1" | b"2")
}

#[cfg(test)]
mod tests
{
    use super::*;

    /// Run `input` through a fresh `FilterWriter` as a whole stream
    /// ([`FilterWriter::finish`] at its end) and return the bytes that
    /// reached the inner writer.
    fn run(input: &[u8]) -> Vec<u8>
    {
        let mut out = Vec::new();
        {
            let mut w = FilterWriter::new(&mut out);
            w.write_all(input).unwrap();
            w.finish().unwrap();
        }
        out
    }

    /// Like `run`, but writes one byte at a time. Exercises mid-sequence
    /// state preservation across `write` boundaries.
    fn run_one_byte_at_a_time(input: &[u8]) -> Vec<u8>
    {
        let mut out = Vec::new();
        {
            let mut w = FilterWriter::new(&mut out);
            for &b in input
            {
                w.write_all(&[b]).unwrap();
            }
            w.finish().unwrap();
        }
        out
    }

    /// `input` without its `ESC` bytes: what the filter writes of a
    /// stream whose only sequences it abandons.
    fn without_esc(input: &[u8]) -> Vec<u8>
    {
        input.iter().copied().filter(|&b| b != ESC).collect()
    }

    #[test]
    fn plain_ascii_passes_through_unchanged()
    {
        assert_eq!(run(b"hello world\n"), b"hello world\n");
    }

    #[test]
    fn empty_input_produces_empty_output()
    {
        assert_eq!(run(b""), b"");
    }

    #[test]
    fn sgr_color_passes_through()
    {
        let input = b"\x1b[31mred\x1b[0m";
        assert_eq!(run(input), input);
    }

    #[test]
    fn cursor_positioning_passes_through()
    {
        let input = b"\x1b[10;20H";
        assert_eq!(run(input), input);
    }

    #[test]
    fn clear_to_end_of_line_passes_through()
    {
        let input = b"\x1b[K";
        assert_eq!(run(input), input);
    }

    #[test]
    fn cursor_visibility_is_preserved()
    {
        // DEC ?25 — show / hide cursor — is NOT in the blocklist.
        assert_eq!(run(b"\x1b[?25h"), b"\x1b[?25h");
        assert_eq!(run(b"\x1b[?25l"), b"\x1b[?25l");
    }

    #[test]
    fn window_manipulation_is_stripped()
    {
        let input = b"before\x1b[8;24;80tafter";
        assert_eq!(run(input), b"beforeafter");
    }

    #[test]
    fn window_manipulation_without_params_is_stripped()
    {
        // CSI t with no params still has 't' as the final byte; drop.
        assert_eq!(run(b"\x1b[t"), b"");
    }

    #[test]
    fn alternate_screen_1049_is_stripped()
    {
        assert_eq!(run(b"\x1b[?1049h"), b"");
        assert_eq!(run(b"\x1b[?1049l"), b"");
    }

    #[test]
    fn alternate_screen_legacy_47_is_stripped()
    {
        assert_eq!(run(b"\x1b[?47h"), b"");
        assert_eq!(run(b"\x1b[?47l"), b"");
    }

    #[test]
    fn alternate_screen_1047_is_stripped()
    {
        assert_eq!(run(b"\x1b[?1047h"), b"");
        assert_eq!(run(b"\x1b[?1047l"), b"");
    }

    #[test]
    fn reverse_video_decscnm_is_stripped()
    {
        assert_eq!(run(b"\x1b[?5h"), b"");
        assert_eq!(run(b"\x1b[?5l"), b"");
    }

    #[test]
    fn x10_mouse_mode_is_stripped()
    {
        assert_eq!(run(b"\x1b[?9h"), b"");
    }

    #[test]
    fn xterm_mouse_modes_are_stripped()
    {
        for n in 1000u32..=1006
        {
            let seq = format!("\x1b[?{n}h");
            assert!(
                run(seq.as_bytes()).is_empty(),
                "failed to strip mouse mode {n}"
            );
        }
    }

    #[test]
    fn mixed_safe_and_blocklisted_dec_modes_drop_whole_sequence()
    {
        // ?25 is safe (cursor visibility), ?1049 is blocked (alt screen).
        // Conservative rule: drop the whole sequence.
        assert_eq!(run(b"\x1b[?25;1049h"), b"");
        assert_eq!(run(b"\x1b[?1049;25h"), b"");
    }

    #[test]
    fn ris_full_reset_is_stripped()
    {
        let input = b"before\x1bcafter";
        assert_eq!(run(input), b"beforeafter");
    }

    #[test]
    fn osc_window_title_bel_terminated_is_stripped()
    {
        let input = b"hi\x1b]0;some title\x07bye";
        assert_eq!(run(input), b"hibye");
    }

    #[test]
    fn osc_icon_title_bel_terminated_is_stripped()
    {
        let input = b"\x1b]1;icon\x07";
        assert_eq!(run(input), b"");
    }

    #[test]
    fn osc_window_title_st_terminated_is_stripped()
    {
        // ST = ESC \. ECMA-48 canonical OSC terminator.
        let input = b"\x1b]2;title\x1b\\";
        assert_eq!(run(input), b"");
    }

    #[test]
    fn osc_outside_blocklist_passes_through()
    {
        // OSC 4 is the xterm palette query/response — not in the blocklist.
        let input = b"\x1b]4;0;rgb:00/00/00\x07";
        assert_eq!(run(input), input);
    }

    #[test]
    fn esc_followed_by_unknown_byte_passes_through()
    {
        // ESC ( B — switch G0 to ASCII. Uncommon but legitimate.
        let input = b"\x1b(B";
        assert_eq!(run(input), input);
    }

    #[test]
    fn split_window_resize_across_writes_is_stripped()
    {
        let input = b"foo\x1b[8;30;100tbar";
        assert_eq!(run_one_byte_at_a_time(input), b"foobar");
    }

    #[test]
    fn split_alternate_screen_across_writes_is_stripped()
    {
        assert_eq!(run_one_byte_at_a_time(b"\x1b[?1049h"), b"");
    }

    #[test]
    fn split_sgr_across_writes_passes_through()
    {
        let input = b"\x1b[31;1mred\x1b[0m";
        assert_eq!(run_one_byte_at_a_time(input), input);
    }

    #[test]
    fn split_osc_title_across_writes_is_stripped()
    {
        let input = b"\x1b]0;split title\x07";
        assert_eq!(run_one_byte_at_a_time(input), b"");
    }

    #[test]
    fn write_returns_full_input_length_on_drop()
    {
        let mut out = Vec::new();
        let mut w = FilterWriter::new(&mut out);
        let n = w.write(b"\x1b[?1049h").unwrap();
        assert_eq!(n, 8);
    }

    #[test]
    fn write_returns_full_input_length_on_passthrough()
    {
        let mut out = Vec::new();
        let mut w = FilterWriter::new(&mut out);
        let n = w.write(b"hello").unwrap();
        assert_eq!(n, 5);
    }

    #[test]
    fn multiple_sequences_in_one_write_are_handled()
    {
        // SGR + window-resize + plain text + alt-screen + SGR-reset.
        let input = b"\x1b[31mhi\x1b[8;1;1tworld\x1b[?1049h\x1b[0m";
        assert_eq!(run(input), b"\x1b[31mhiworld\x1b[0m");
    }

    #[test]
    fn pending_buffer_is_bounded_against_runaway_sequence()
    {
        // Open an OSC and emit MAX_PENDING_BYTES+16 bytes without a
        // terminator. The parser must abandon the sequence at the cap,
        // writing its bytes after the ESC, rather than grow without
        // limit. After it, a fresh well-formed blocklisted sequence is
        // recognized and stripped, proving the state machine is
        // functional again.
        let mut input = Vec::with_capacity(MAX_PENDING_BYTES + 64);
        input.extend_from_slice(b"\x1b]0;");
        input.resize(MAX_PENDING_BYTES + 16, b'A');
        input.extend_from_slice(b"\x1b[?1049h");
        input.extend_from_slice(b"hello\n");

        let out = run(&input);

        assert!(
            out.ends_with(b"hello\n"),
            "expected trailing plaintext, got tail {:?}",
            std::str::from_utf8(&out[out.len().saturating_sub(40)..]).unwrap_or("<non-utf8>"),
        );
        assert!(
            !out.windows(5).any(|w| w == b"1049h"),
            "post-resync alt-screen sequence leaked",
        );
        let mut kept = input[1..MAX_PENDING_BYTES + 16].to_vec();
        kept.extend_from_slice(b"hello\n");
        assert!(out == kept, "the abandoned OSC lost bytes");
    }

    #[test]
    fn overflow_on_esc_inside_osc_resyncs_to_ground()
    {
        // Fill `pending` to the cap with an unterminated OSC so that the
        // next byte, an ESC, is the one that overflows it. The parser must
        // abandon the OSC and let that ESC open a fresh sequence rather
        // than enter `StrEsc`: there, a following `ESC c` (RIS) would be
        // emitted raw, a lone ESC as a one-byte "sequence" and the `c` as
        // plain text, resetting the host tty.
        let mut input = Vec::with_capacity(MAX_PENDING_BYTES + 16);
        input.extend_from_slice(b"\x1b]0;");
        input.resize(MAX_PENDING_BYTES, b'A');
        input.push(0x1b);
        input.extend_from_slice(b"\x1bcok");

        let mut expected = input[1..MAX_PENDING_BYTES].to_vec();
        expected.extend_from_slice(b"ok");
        assert_eq!(run(&input), expected);
    }

    #[test]
    fn esc_esc_restarts_the_escape_and_screens_the_second()
    {
        // A terminal runs `ESC ESC c` as RIS (the second ESC restarts the
        // escape), so emitting the first pair raw would let the reset out.
        assert_eq!(run(b"\x1b\x1bcok"), b"ok");
    }

    #[test]
    fn esc_inside_csi_cancels_it_and_screens_the_new_sequence()
    {
        // Buffered as a CSI parameter, the inner ESC would make `c` (RIS)
        // or `[` the CSI's final byte and let the inner sequence out. The
        // abandoned CSI keeps its `[`.
        assert_eq!(run(b"\x1b[\x1bcok"), b"[ok");
        assert_eq!(run(b"\x1b[\x1b[8;24;80tok"), b"[ok");
    }

    #[test]
    fn osc_interrupted_by_esc_is_abandoned_and_the_new_sequence_screened()
    {
        // An ESC not followed by `\` does not end the OSC as ST; emitted
        // with the OSC 4 it interrupted, `ESC c` or the alt-screen toggle
        // would reach the tty. The OSC's text is kept without its ESC, and
        // a safe sequence after it still passes.
        assert_eq!(run(b"\x1b]4;x\x1bcok"), b"]4;xok");
        assert_eq!(run_one_byte_at_a_time(b"\x1b]4;x\x1b[?1049hok"), b"]4;xok");
        assert_eq!(run(b"\x1b]4;x\x1b[31mred"), b"]4;x\x1b[31mred");
    }

    #[test]
    fn realistic_ovmf_resize_burst_is_stripped()
    {
        // Approximate one of the bursts OVMF emits during init:
        // request 80×25 terminal, set cursor pos, clear screen, SGR
        // reset. Only the window-manipulation should be removed.
        let input = b"\x1b[8;25;80t\x1b[1;1H\x1b[2J\x1b[0m";
        assert_eq!(run(input), b"\x1b[1;1H\x1b[2J\x1b[0m");
    }

    #[test]
    fn interleaved_esc_before_a_bracket_keeps_the_rest_of_the_line()
    {
        // Two writers drive the UART at once, one a log line directly and
        // the other `ESC [ 0 m` through the serial driver, and their bytes
        // interleave: the ESC lands before the line's `]`, so the stream
        // holds `ESC ]`, an OSC opener no terminator follows. That line and
        // every line after it, the pass marker included, reach the log
        // without the ESC.
        let input = b"[    2.109791] INFO   [svcmgr\x1b] svcmgr: bi[0mnd only: vfsd\r\n\
                      [    2.893401] INFO   [usertest] ALL TESTS PASSED\r\n";
        assert_eq!(run(input), without_esc(input));
        assert_eq!(run_one_byte_at_a_time(input), without_esc(input));
    }

    #[test]
    fn unterminated_strings_keep_their_text()
    {
        // OSC, DCS, SOS, PM, APC: a string a line end interrupts is
        // abandoned at the control, and only its ESC is lost.
        for &intro in b"]PX^_"
        {
            let mut input = b"a\x1b".to_vec();
            input.push(intro);
            input.extend_from_slice(b"body\r\nrest of the run\r\n");
            assert_eq!(
                run(&input),
                without_esc(&input),
                "introducer {}",
                intro as char
            );
            assert_eq!(
                run_one_byte_at_a_time(&input),
                without_esc(&input),
                "introducer {}",
                intro as char
            );
        }
    }

    #[test]
    fn strings_open_at_end_of_stream_keep_their_text()
    {
        for &intro in b"]PX^_"
        {
            let mut input = b"a\x1b".to_vec();
            input.push(intro);
            input.extend_from_slice(b"0;open at the end");
            assert_eq!(
                run(&input),
                without_esc(&input),
                "introducer {}",
                intro as char
            );
        }
        // An ST cut after its ESC loses that ESC too.
        assert_eq!(run(b"a\x1bPbody\x1b"), b"aPbody");
        assert_eq!(run(b"a\x1b"), b"a");
        assert_eq!(run(b"a\x1b[12;"), b"a[12;");
    }

    #[test]
    fn terminated_strings_outside_the_blocklist_pass_through()
    {
        for &intro in b"PX^_"
        {
            let mut input = b"\x1b".to_vec();
            input.push(intro);
            input.extend_from_slice(b"payload\x1b\\after");
            assert_eq!(run(&input), input, "introducer {}", intro as char);
            assert_eq!(
                run_one_byte_at_a_time(&input),
                input,
                "introducer {}",
                intro as char
            );
        }
    }

    #[test]
    fn bel_ends_only_an_osc()
    {
        // BEL is an OSC's terminator; in another string it is a control
        // that abandons it.
        assert_eq!(run(b"\x1bPdcs\x07rest"), b"Pdcs\x07rest");
        assert_eq!(run(b"\x1b]0;title\x07rest"), b"rest");
    }

    #[test]
    fn a_title_osc_broken_by_a_control_is_abandoned_not_emitted()
    {
        // The abandoned title reaches the inner writer as text, without
        // the ESC that would make a tty take it as a title.
        assert_eq!(run(b"\x1b]0;evil\ntitle\x07ok"), b"]0;evil\ntitle\x07ok");
    }

    #[test]
    fn a_control_or_high_byte_after_esc_abandons_it()
    {
        // A terminal runs the CR inside the escape, so emitted raw the pair
        // would make the next `c` a RIS.
        assert_eq!(run(b"\x1b\rc"), b"\rc");
        assert_eq!(run(b"\x1b\xc3\xa9"), b"\xc3\xa9");
    }

    #[test]
    fn a_csi_holding_a_control_or_high_byte_is_abandoned()
    {
        assert_eq!(run(b"\x1b[3\n1m"), b"[3\n1m");
        assert_eq!(run(b"\x1b[8;\xff24;80t"), b"[8;\xff24;80t");
        // A blocklisted CSI cut by a control is abandoned as text, never
        // emitted as the sequence.
        assert!(!run(b"\x1b[?10\r49h").contains(&ESC));
    }
}
