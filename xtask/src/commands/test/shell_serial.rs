// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/commands/test/shell_serial.rs

//! The serial line of a case that types commands at the default boot's shell
//! and judges the lines the guest writes, while the case throttles the boot
//! disk: the `blk-stall` and `launch-stall` cases. A worker thread reads
//! QEMU's stdout, since std pipes have no read deadline, and passes what it
//! reads, not whole lines, since the shell's prompt has no newline after it.
//! A [`REQUEST_LOST`] line of the virtio-blk driver, or the end of the
//! stream (QEMU's exit), fails every wait.

use std::io::{Read as _, Write as _};
use std::process::{ChildStdin, ChildStdout};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::error::{Context as _, Result, bail};
use crate::util::step;

/// The shell's prompt, rendered to serial via the terminal. It is written
/// with no newline after it, so a wait looks for it in the unfinished line
/// too, and it can come before the terminal's READY line, which passes through
/// logd's journal while the prompt goes to the serial driver directly.
pub(super) const PROMPT: &str = "$ ";

/// The line the virtio-blk driver logs for a request it gave up on, reset the
/// device for and faulted. Seeing it at any point fails the case: a case
/// holds a request for less than the driver's bound.
pub(super) const REQUEST_LOST: &str = "request lost";

/// Start reading QEMU's stdout `stdout` on a worker thread; `stdin` is QEMU's
/// stdin, the guest UART's receive path (`-serial stdio` is bidirectional).
/// `case` names the case in the steps the line prints, and a line holding one
/// of `fail_on` fails every wait, as a [`REQUEST_LOST`] line does. Returns the
/// line and the thread, which ends once QEMU's stdout closes.
pub(super) fn start(
    mut stdout: ChildStdout,
    stdin: ChildStdin,
    case: &'static str,
    fail_on: &'static [&'static str],
) -> (Serial, JoinHandle<()>)
{
    let (tx, rx) = mpsc::channel::<String>();
    let reader = thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while let Ok(n) = stdout.read(&mut buf)
        {
            let Some(bytes) = buf.get(..n).filter(|bytes| !bytes.is_empty())
            else
            {
                break;
            };
            if tx
                .send(String::from_utf8_lossy(bytes).into_owned())
                .is_err()
            {
                break;
            }
        }
    });
    let serial = Serial {
        rx,
        stdin,
        partial: String::new(),
        prompted: false,
        case,
        fail_on,
    };
    (serial, reader)
}

/// The guest's serial stream, and the line to its receive path.
pub(super) struct Serial
{
    /// What the guest wrote to serial, in the pieces it was read in.
    rx: mpsc::Receiver<String>,
    /// The guest's serial receive line.
    stdin: ChildStdin,
    /// The unfinished line.
    partial: String,
    /// Whether the shell's prompt came since the last command was typed.
    prompted: bool,
    /// The case's name, for the steps the line prints.
    case: &'static str,
    /// Text whose line fails every wait, besides [`REQUEST_LOST`].
    fail_on: &'static [&'static str],
}

impl Serial
{
    /// Type `command` and Enter at the shell. The unfinished line, the prompt
    /// the shell has waited at, is dropped first, so a prompt seen after it is
    /// the next one.
    pub(super) fn type_line(&mut self, command: &str) -> Result<()>
    {
        self.partial.clear();
        self.prompted = false;
        step(&format!("{} test: typing \"{command}\"", self.case));
        self.stdin
            .write_all(format!("{command}\r").as_bytes())
            .and_then(|()| self.stdin.flush())
            .with_context(|| format!("typing \"{command}\" on the serial line"))
    }

    /// Take serial until `found` accepts a line, or `bound` passes. `found`
    /// sees each finished line with `true`, and the unfinished one with
    /// `false` each time more of it arrives. A [`REQUEST_LOST`] line fails the
    /// wait, and so does the end of the stream, QEMU's exit.
    pub(super) fn wait(
        &mut self,
        bound: Duration,
        mut found: impl FnMut(&str, bool) -> bool,
    ) -> Result<()>
    {
        let start = Instant::now();
        loop
        {
            if self.scan(&mut found)?
            {
                return Ok(());
            }
            self.receive(start, bound)?;
        }
    }

    /// Take serial until the shell's prompt has come since the last command
    /// was typed, or `bound` passes.
    pub(super) fn wait_prompt(&mut self, bound: Duration) -> Result<()>
    {
        let start = Instant::now();
        loop
        {
            self.scan(&mut |_, _| false)?;
            if self.prompted
            {
                return Ok(());
            }
            self.receive(start, bound)?;
        }
    }

    /// Present the finished lines held, and then the unfinished one, to
    /// `found`; return whether it accepted one. A line is dropped once
    /// presented.
    fn scan(&mut self, found: &mut impl FnMut(&str, bool) -> bool) -> Result<bool>
    {
        while let Some(end) = self.partial.find('\n')
        {
            let line: String = self.partial.drain(..=end).collect();
            let line = line.trim_end_matches(['\r', '\n']);
            if line.contains(REQUEST_LOST)
            {
                bail!("the driver logged \"{REQUEST_LOST}\": {line}");
            }
            if let Some(text) = self.fail_on.iter().find(|text| line.contains(**text))
            {
                bail!("the guest logged \"{text}\": {line}");
            }
            self.prompted |= line.contains(PROMPT);
            if found(line, true)
            {
                return Ok(true);
            }
        }
        self.prompted |= self.partial.contains(PROMPT);
        Ok(found(&self.partial, false))
    }

    /// Take the next piece of serial, waiting until `start` + `bound` for it.
    fn receive(&mut self, start: Instant, bound: Duration) -> Result<()>
    {
        let left = bound.saturating_sub(start.elapsed());
        match self.rx.recv_timeout(left)
        {
            Ok(piece) =>
            {
                print!("{piece}");
                self.partial.push_str(&piece);
                Ok(())
            }
            Err(RecvTimeoutError::Timeout) => bail!("not seen within {}s", bound.as_secs()),
            Err(RecvTimeoutError::Disconnected) =>
            {
                bail!("QEMU's serial stream ended: QEMU exited early")
            }
        }
    }
}
