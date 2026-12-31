// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/init/sender-table/src/console.rs

//! What init-logd writes to the console, and how much of it one message and
//! one sender may cause.
//!
//! init-logd writes each byte to a polled UART, 87 µs a byte at 115200 baud,
//! on the one thread that takes every sender's messages. The bytes a message
//! makes it write are therefore its other senders' wait, and a sender chooses
//! them: a byte of text can cost a line's prefix or a four-byte escape. Two
//! bounds hold them, both counted in bytes, so what they leave out depends on
//! what a sender sends and never on the host's load:
//!
//! * [`MESSAGE_CONSOLE_BYTES`]: the lines of one message past it are left off
//!   the console and stay in the history ([`MessageRoom`]).
//! * [`BURST_BYTES`], refilled one byte each [`US_PER_BYTE`]: the bytes a
//!   sender's messages may write ahead of the refill ([`Budget`]). A message
//!   past it is refused whole (`ipc::stream_labels::WINDOW_FULL`), and its
//!   sender sends it again.

use logd_codec::prefix::PREFIX_MAX;

/// The name of init-logd's own lines.
pub const INIT_LOGD_NAME: &[u8] = b"init-logd";

/// Bytes a line's end takes, `\r\n`.
const LINE_END: usize = 2;

/// Console bytes the text lines of one `STREAM_BYTES` message may take: two
/// lines, the most a full message holds of lines of the longest length, with
/// the longest prefix and every byte of the message written as a four-byte
/// `\xNN` escape. A message of ordinary lines stays inside it down to lines
/// of about ten bytes each. At 115200 baud it is about 0.2 s of the UART.
pub const MESSAGE_CONSOLE_BYTES: usize =
    4 * syscall_abi::MSG_DATA_WORDS_MAX * 8 + 2 * (PREFIX_MAX + LINE_END);

/// Console bytes a sender may write ahead of the refill. The largest total
/// any one sender wrote before the handover, in the saved boots of both
/// architectures, is under 5 KiB (the crash reports, taken together), and the
/// largest of one badge under 3 KiB, so no boot service meets the bound. At
/// 115200 baud it is about 1.4 s of the UART.
pub const BURST_BYTES: u64 = 16 * 1024;

/// Microseconds in which a sender's budget takes back one byte: two byte
/// times of a 115200 baud UART (ten bits a byte, 86.8 µs), so a sender that
/// never stops leaves the other half of the UART's time.
pub const US_PER_BYTE: u64 = 174;

/// The most console bytes init-logd's lines of one sender's text take in
/// `elapsed_us`, however many messages the sender offers: the burst, what the
/// refill pays off meanwhile, and the last message, which is taken for any
/// room at all.
#[must_use]
pub const fn most_taken_in(elapsed_us: u64) -> u64
{
    BURST_BYTES
        .saturating_add(elapsed_us.div_ceil(US_PER_BYTE))
        .saturating_add(MESSAGE_CONSOLE_BYTES as u64)
}

/// A sender's debt of console bytes, as the time by which the refill has paid
/// it off.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Budget
{
    paid_at_us: u64,
}

impl Budget
{
    /// A sender that owes nothing.
    pub(crate) const fn new() -> Self
    {
        Self { paid_at_us: 0 }
    }

    /// `None` while the sender owes less than [`BURST_BYTES`] at `now_us`,
    /// so its next message is taken, whatever it then costs; otherwise the
    /// milliseconds, at least 1, after which it does.
    pub(crate) fn wait_ms(self, now_us: u64) -> Option<u32>
    {
        let over = self
            .paid_at_us
            .saturating_sub(now_us)
            .checked_sub(BURST_BYTES * US_PER_BYTE)?;
        // One microsecond past the bound's edge, rounded up to a millisecond.
        let ms = over.saturating_add(1).div_ceil(1000);
        Some(u32::try_from(ms).unwrap_or(u32::MAX))
    }

    /// Charge `bytes` written at `now_us`.
    pub(crate) fn spend(&mut self, bytes: usize, now_us: u64)
    {
        self.paid_at_us = self
            .paid_at_us
            .max(now_us)
            .saturating_add((bytes as u64).saturating_mul(US_PER_BYTE));
    }
}

/// The console bytes one message may still write.
pub(crate) struct MessageRoom
{
    left: usize,
}

impl MessageRoom
{
    /// A message's whole room.
    pub(crate) const fn new() -> Self
    {
        Self {
            left: MESSAGE_CONSOLE_BYTES,
        }
    }

    /// Take a line of `bytes` out of the room. `false` when it does not fit,
    /// after which none does, so the console shows the message's first lines
    /// and no later one out of its place.
    pub(crate) fn take(&mut self, bytes: usize) -> bool
    {
        let left = self.left.checked_sub(bytes);
        self.left = left.unwrap_or(0);
        left.is_some()
    }
}

/// The fields a console line's prefix shows (`logd_codec::prefix::write`).
#[derive(Clone, Copy)]
pub struct Head<'a>
{
    /// The line's stamp, in microseconds since boot.
    pub us: u64,
    /// The line's level, an `ipc::stream_labels::LEVEL_*` code.
    pub level: u64,
    /// The sender's stored name, empty for one with none.
    pub name: &'a [u8],
    /// The name's instance number.
    pub instance: u32,
}

impl Head<'_>
{
    /// The head of a line of init-logd's own at `level`, stamped `us`.
    #[must_use]
    pub const fn init_logd(us: u64, level: u64) -> Self
    {
        Self {
            us,
            level,
            name: INIT_LOGD_NAME,
            instance: 1,
        }
    }
}

/// Write one console line through `out`: the prefix of `head`, what `body`
/// writes, and `\r\n`. Returns the bytes written.
pub fn write_line_with(
    head: &Head<'_>,
    body: impl FnOnce(&mut dyn FnMut(u8)),
    out: &mut impl FnMut(u8),
) -> usize
{
    let mut written = 0usize;
    let mut put = |b| {
        out(b);
        written = written.saturating_add(1);
    };
    logd_codec::prefix::write(head.us, head.level, head.name, head.instance, &mut put);
    body(&mut put);
    put(b'\r');
    put(b'\n');
    written
}

/// [`write_line_with`] of the text `msg`, each control character in it
/// written `\xNN`, as logd's console lines write a message
/// (`logd_codec::console::write_message`).
pub fn write_line(head: &Head<'_>, msg: &[u8], out: &mut impl FnMut(u8)) -> usize
{
    write_line_with(
        head,
        |mut put| logd_codec::console::write_message(msg, &mut put),
        out,
    )
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect caught: a budget that never refuses, one that refuses for good,
    // or a hint after which the sender is refused again.
    #[test]
    fn a_spent_budget_refuses_until_its_hint_has_passed()
    {
        let mut budget = Budget::new();
        assert_eq!(budget.wait_ms(0), None);
        let now = 5_000_000;
        for _ in 0..8
        {
            assert_eq!(budget.wait_ms(now), None);
            budget.spend(usize::try_from(BURST_BYTES / 8).unwrap(), now);
        }
        assert_eq!(budget.wait_ms(now), Some(1));
        budget.spend(1000, now);
        let ms = budget.wait_ms(now).expect("spent");
        assert_eq!(ms, 175);
        assert!(budget.wait_ms(now + u64::from(ms - 1) * 1000).is_some());
        assert_eq!(budget.wait_ms(now + u64::from(ms) * 1000), None);
    }

    // Defect caught: time a sender was silent saved up past one burst.
    #[test]
    fn a_silent_sender_saves_one_burst_and_no_more()
    {
        let mut budget = Budget::new();
        let now = 3_600_000_000;
        budget.spend(usize::try_from(BURST_BYTES).unwrap(), now);
        assert!(budget.wait_ms(now).is_some());
    }

    // Defect caught: a stated ceiling below what the budget lets a sender that
    // never pauses write, or so far above it that a budget that refuses
    // nothing keeps to it.
    #[test]
    fn a_flood_takes_at_most_the_stated_bytes()
    {
        let mut budget = Budget::new();
        let start = 5_000_000;
        let (mut taken, mut offered) = (0, 0);
        for elapsed in (0..10_000_000).step_by(1000)
        {
            offered += MESSAGE_CONSOLE_BYTES as u64;
            if budget.wait_ms(start + elapsed).is_none()
            {
                budget.spend(MESSAGE_CONSOLE_BYTES, start + elapsed);
                taken += MESSAGE_CONSOLE_BYTES as u64;
            }
            assert!(taken <= most_taken_in(elapsed), "{taken} in {elapsed} us");
        }
        let most = most_taken_in(10_000_000);
        assert!(taken + 2 * MESSAGE_CONSOLE_BYTES as u64 > most);
        assert!(offered > 100 * most);
    }

    #[test]
    fn a_line_past_the_room_closes_it()
    {
        let mut room = MessageRoom::new();
        assert!(room.take(MESSAGE_CONSOLE_BYTES - 10));
        assert!(!room.take(11));
        assert!(!room.take(1));
    }

    #[test]
    fn a_line_is_counted_as_it_is_written()
    {
        let head = Head::init_logd(1_500_000, ipc::stream_labels::LEVEL_WARN);
        let mut line = Vec::new();
        let n = write_line(&head, b"a\x01b", &mut |b| line.push(b));
        assert_eq!(line, b"[    1.500000] WARN   [init-logd] a\\x01b\r\n");
        assert_eq!(n, line.len());
    }
}
