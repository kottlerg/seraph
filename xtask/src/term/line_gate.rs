// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/term/line_gate.rs

//! Line-level marker gate for QEMU output.
//!
//! `LineGate` is a `Write` adapter that buffers incoming bytes line by
//! line and suppresses all output until the first line containing a
//! configured marker is seen. From that line onward — the marker line
//! included — every byte is forwarded to the inner writer unchanged.
//!
//! The default Seraph launch flow points this at `"[--------] boot:"`,
//! which is the first line the bootloader emits after firmware exits.
//! Without the gate, the user sees thousands of lines of EDK2 / OVMF
//! initialization spam before anything Seraph-related; with the gate,
//! they see Seraph's own output and nothing else. Verbose mode skips
//! installing the gate altogether.
//!
//! The gate is intentionally line-granular rather than byte-granular:
//! a partial line cannot be classified, and EDK2 / OVMF lines that
//! contain `[--------] boot:` as a substring after garbage on the same
//! byte-line would be rare to nonexistent. Once the marker is seen,
//! the gate becomes a transparent pass-through forever.
//!
//! The in-progress line is bounded (`MAX_LINE_BYTES`), as
//! `FilterWriter`'s in-flight sequence is: a producer that emits no
//! `\n` before the marker (firmware progress output driven by `\r` or
//! cursor positioning, or a guest that hangs mid-line) cannot make the
//! gate grow without limit. A line that reaches the cap and already
//! holds the marker opens the gate there, without waiting for its `\n`.
//! One that does not has its head discarded, keeping only the trailing
//! `marker.len() - 1` bytes, so a marker that straddles the cut still
//! matches; the marker line the gate then emits starts at the kept tail.
//!
//! Composition with `FilterWriter`: the gate wraps the filter (the
//! filter wraps the host stdout), so QEMU's bytes reach the gate first.
//! The gate matches the marker in the raw stream, which is correct
//! because the marker line is plain ASCII, and every byte the gate
//! passes is then screened for control sequences by the filter, whose
//! end of stream the caller marks through `LineGate::get_mut`. A debug
//! assertion in `LineGate::new` enforces the marker is plain ASCII with
//! no `ESC` byte, locking in this invariant.

use std::io::{self, Write};

/// Maximum bytes the gate buffers for the in-progress line before the
/// marker is seen. The marker line is a short ASCII log line, so 64 KiB,
/// the figure `FilterWriter` caps its in-flight sequence at, is far
/// beyond any line the gate must classify.
const MAX_LINE_BYTES: usize = 64 * 1024;

/// `Write` adapter that drops bytes until the first complete line
/// containing `marker` is seen (or a line holding it reaches
/// `MAX_LINE_BYTES`), then passes everything through.
///
/// See the module docs for the line-vs-byte rationale and ordering
/// rule relative to `FilterWriter`.
pub struct LineGate<W: Write>
{
    inner: W,
    marker: Vec<u8>,
    /// Bytes of the current (in-progress) line. Empty after each `\n`.
    line: Vec<u8>,
    /// Once true, the gate is a transparent pass-through.
    opened: bool,
}

impl<W: Write> LineGate<W>
{
    /// Wrap `inner` in a gate keyed on `marker`. Bytes are dropped
    /// until the first complete line whose content (terminated by `\n`)
    /// contains `marker`, or until a line containing it reaches
    /// `MAX_LINE_BYTES` unterminated.
    ///
    /// `marker` must be plain ASCII with no `ESC` byte; combining the
    /// gate with a CSI/OSC-bearing marker would interact badly with
    /// `FilterWriter` upstream. Violations panic in debug builds and
    /// are silently honored (i.e. the gate may never open) in release
    /// builds.
    pub fn new(inner: W, marker: &[u8]) -> Self
    {
        debug_assert!(!marker.is_empty(), "LineGate marker must be non-empty");
        debug_assert!(
            marker.iter().all(|&b| b.is_ascii() && b != 0x1b),
            "LineGate marker must be plain ASCII with no ESC byte",
        );
        LineGate {
            inner,
            marker: marker.to_vec(),
            line: Vec::new(),
            opened: false,
        }
    }

    /// The wrapped writer, to end its stream once the gate's input has
    /// ended (`FilterWriter::finish`).
    pub fn get_mut(&mut self) -> &mut W
    {
        &mut self.inner
    }
}

impl<W: Write> Write for LineGate<W>
{
    fn write(&mut self, buf: &[u8]) -> io::Result<usize>
    {
        if self.opened
        {
            return self.inner.write_all(buf).map(|()| buf.len());
        }

        let mut unread = buf;
        while let Some((&b, rest)) = unread.split_first()
        {
            unread = rest;
            self.line.push(b);
            let at_cap = self.line.len() >= MAX_LINE_BYTES;
            if b != b'\n' && !at_cap
            {
                continue;
            }
            if contains_subsequence(&self.line, &self.marker)
            {
                // Emit the marker line (in full, or as far as it has
                // come when the cap is reached first), then drain any
                // remaining bytes from this write batch directly into
                // the inner writer.
                self.inner.write_all(&self.line)?;
                self.line.clear();
                self.opened = true;
                if !rest.is_empty()
                {
                    self.inner.write_all(rest)?;
                }
                return Ok(buf.len());
            }
            if b == b'\n'
            {
                // No marker on this line — discard and continue.
                self.line.clear();
            }
            else
            {
                // Runaway line without the marker: keep only the tail a
                // marker straddling the cut could still need.
                let keep = self.marker.len().saturating_sub(1);
                let cut = self.line.len().saturating_sub(keep);
                self.line.drain(..cut);
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()>
    {
        // In-progress (no `\n` yet) bytes stay buffered: a marker may
        // still appear before the line terminates. Only the inner
        // writer is flushed.
        self.inner.flush()
    }
}

/// Returns true if `needle` appears as a contiguous subsequence of `haystack`.
fn contains_subsequence(haystack: &[u8], needle: &[u8]) -> bool
{
    if needle.is_empty() || needle.len() > haystack.len()
    {
        return needle.is_empty();
    }
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

#[cfg(test)]
mod tests
{
    use super::*;

    const MARKER: &[u8] = b"[--------] boot:";

    fn run(input: &[u8]) -> Vec<u8>
    {
        let mut out = Vec::new();
        {
            let mut g = LineGate::new(&mut out, MARKER);
            g.write_all(input).unwrap();
        }
        out
    }

    fn run_one_byte_at_a_time(input: &[u8]) -> Vec<u8>
    {
        let mut out = Vec::new();
        {
            let mut g = LineGate::new(&mut out, MARKER);
            for &b in input
            {
                g.write_all(&[b]).unwrap();
            }
        }
        out
    }

    #[test]
    fn drops_all_lines_before_marker()
    {
        let input = b"firmware spam\nmore spam\nstill no marker\n";
        assert_eq!(run(input), b"");
    }

    #[test]
    fn emits_marker_line_in_full()
    {
        let input = b"junk\n[--------] boot: hello\n";
        assert_eq!(run(input), b"[--------] boot: hello\n");
    }

    #[test]
    fn passes_through_all_lines_after_marker()
    {
        let input = b"junk\n[--------] boot: hi\nafter1\nafter2\n";
        assert_eq!(run(input), b"[--------] boot: hi\nafter1\nafter2\n",);
    }

    #[test]
    fn marker_in_first_line_emits_immediately()
    {
        let input = b"[--------] boot: starting\n";
        assert_eq!(run(input), b"[--------] boot: starting\n");
    }

    #[test]
    fn marker_with_prefix_on_same_line_emits_whole_line()
    {
        // The byte-line that contains the marker may have leading
        // garbage if firmware output ran together with the bootloader
        // line; gate emits the full line, not just from the marker on.
        let input = b"firmware garbage [--------] boot: hi\n";
        assert_eq!(run(input), b"firmware garbage [--------] boot: hi\n");
    }

    #[test]
    fn marker_split_across_writes_is_detected()
    {
        let input = b"junk\n[--------] boot: split\n";
        assert_eq!(run_one_byte_at_a_time(input), b"[--------] boot: split\n",);
    }

    #[test]
    fn marker_without_newline_does_not_open_gate()
    {
        // Marker present but the line is unterminated and below
        // `MAX_LINE_BYTES`: the gate must not open yet.
        let input = b"[--------] boot: no newline yet";
        assert_eq!(run(input), b"");
    }

    #[test]
    fn missing_marker_drops_everything()
    {
        let input = b"line one\nline two\nline three\n";
        assert_eq!(run(input), b"");
    }

    #[test]
    fn empty_input_produces_empty_output()
    {
        assert_eq!(run(b""), b"");
    }

    #[test]
    fn write_returns_full_input_length_before_marker()
    {
        let mut out = Vec::new();
        let mut g = LineGate::new(&mut out, MARKER);
        let n = g.write(b"pre-marker garbage\n").unwrap();
        assert_eq!(n, 19);
    }

    #[test]
    fn write_returns_full_input_length_after_marker()
    {
        let mut out = Vec::new();
        let mut g = LineGate::new(&mut out, MARKER);
        g.write_all(b"[--------] boot: x\n").unwrap();
        let n = g.write(b"hello\n").unwrap();
        assert_eq!(n, 6);
    }

    #[test]
    fn bytes_after_marker_line_in_same_write_are_forwarded()
    {
        // Marker line and a subsequent line arrive in the same write.
        let input = b"[--------] boot: hi\nimmediate next line\n";
        assert_eq!(run(input), b"[--------] boot: hi\nimmediate next line\n",);
    }

    #[test]
    fn marker_appears_on_second_attempt_after_close_call()
    {
        // A near-miss line that contains a substring of the marker but
        // not the full marker must not open the gate.
        let input = b"[--------] boo\n[--------] boot: real\n";
        assert_eq!(run(input), b"[--------] boot: real\n");
    }

    #[test]
    fn pre_open_line_buffer_is_bounded_against_runaway_line()
    {
        // A producer that never emits `\n` before the marker must not grow
        // the in-progress line past the cap.
        let mut out = Vec::new();
        let mut g = LineGate::new(&mut out, MARKER);
        let chunk = vec![b'A'; 4096];
        for _ in 0..(3 * MAX_LINE_BYTES / chunk.len())
        {
            g.write_all(&chunk).unwrap();
            assert!(g.line.len() <= MAX_LINE_BYTES);
        }
    }

    #[test]
    fn marker_straddling_the_line_cap_still_opens_gate()
    {
        // The line reaches the cap five bytes into the marker; the trim
        // must keep enough of the line for the marker to match once its
        // remaining bytes arrive.
        let mut input = vec![b'A'; MAX_LINE_BYTES - 5];
        input.extend_from_slice(b"[--------] boot: x\n");

        let out = run(&input);

        assert!(out.ends_with(b"[--------] boot: x\n"));
        assert!(out.len() < MAX_LINE_BYTES);
    }

    #[test]
    fn marker_complete_when_the_line_reaches_the_cap_opens_gate()
    {
        // A marker already whole when the line hits the cap, whether it
        // ends exactly at the cap or earlier, must open the gate rather
        // than be cut by the runaway-line trim; every byte then passes.
        let mut ends_at_cap = vec![b'A'; MAX_LINE_BYTES - MARKER.len()];
        ends_at_cap.extend_from_slice(b"[--------] boot: x\nafter\n");
        assert_eq!(run(&ends_at_cap), ends_at_cap);

        let mut runs_past_cap = b"[--------] boot: x".to_vec();
        runs_past_cap.resize(2 * MAX_LINE_BYTES, b'A');
        runs_past_cap.extend_from_slice(b"\nafter\n");
        assert_eq!(run(&runs_past_cap), runs_past_cap);
    }

    #[test]
    fn subsequence_helper_handles_edge_cases()
    {
        assert!(contains_subsequence(b"abcdef", b"cd"));
        assert!(contains_subsequence(b"abcdef", b"abcdef"));
        assert!(!contains_subsequence(b"abcdef", b"xy"));
        assert!(!contains_subsequence(b"ab", b"abc"));
        assert!(contains_subsequence(b"abc", b""));
    }

    #[test]
    #[should_panic(expected = "LineGate marker must be non-empty")]
    fn empty_marker_panics_in_debug()
    {
        let mut sink = Vec::new();
        let _ = LineGate::new(&mut sink, b"");
    }

    #[test]
    #[should_panic(expected = "plain ASCII with no ESC byte")]
    fn marker_containing_esc_panics_in_debug()
    {
        let mut sink = Vec::new();
        let _ = LineGate::new(&mut sink, b"\x1b[boot");
    }
}
