// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/logdisk.rs

//! logd's disk sink, logdisk (services/logdisk/README.md), as svctest's
//! recipe of it runs it (rootfs/system/config/svcmgr/tests/logdisk.svc): files of
//! [`FILE_BYTES`] in `/data/machine/log`, at most [`FILES`] of them.
//!
//! The phase sends [`LINES`] lines of its own at debug on its log cap, past
//! svctest's own level, info, which would filter them before they reach
//! logd; logdisk writes them and the serial sink does not show them. Each
//! names the run by the uptime the phase started at, since a disk image keeps
//! the files of its earlier boots.
//! It logs them [`BATCH`] at a time and waits for each batch's last line in
//! the files, so the lines outrun neither svctest's share of logd's history
//! nor logdisk. It then reads the files in their numbers' order and requires:
//!
//! - their numbers consecutive, at most [`FILES`] of them; each the running
//!   logdisk wrote opening with its layout line, [`LAYOUT_LINE`], which the
//!   checks below read past, as they do a layout line of any version;
//! - each within [`FILE_BYTES`] unless it holds one line; and each the
//!   running logdisk wrote, but the newest, a run of whole lines left only
//!   for a line that would take it past the bound, or at a failed write
//!   (svctest's memory phases can fail one), whose file may end in a cut
//!   line and whose lines the drop line opening the next file after its
//!   layout line counts;
//! - the phase's lines in the order logged, each one missing after a drop
//!   line, and the first and the last in different files: a rotation at the
//!   size bound within them.
//!
//! It then kills logdisk through the debug authority, as `timed_rtc_restart`
//! kills timed, and waits for svcmgr's restart of it (`restart =
//! on_failure`). A start line is written to the files alone, never through
//! logd, so the first file past the killed logdisk's start file (past the
//! oldest file held, once the count kept has deleted that one) that opens
//! with one after its layout line is the restarted logdisk's: the file before it is the newest the
//! killed one left, and stays as it was, unless the count kept has since
//! deleted it, while a line the phase sends after the restart reaches the
//! files.

use std::time::{Duration, Instant};

use ipc::stream_labels::LEVEL_DEBUG;

use crate::bootstrap::Caps;
use crate::runner::Phase;

pub fn phases() -> &'static [Phase]
{
    &[Phase {
        name: "logdisk",
        run: logdisk_phase,
    }]
}

/// The directory svctest's recipe of logdisk grants it.
const DIR: &str = "/data/machine/log";
/// The files kept: `LOGDISK_FILES` in svctest's recipe.
const FILES: u64 = 64;
/// A file's size bound: `LOGDISK_FILE_BYTES` in svctest's recipe.
const FILE_BYTES: usize = 32_768;
/// The lines the phase logs: about 150 bytes each as logdisk writes them, so
/// together more than one file holds.
const LINES: usize = 320;
/// The lines logged before each wait for the last of them.
const BATCH: usize = 16;
/// logdisk's process name: the first word of its recipe's `argv`.
const NAME: &[u8] = b"logdisk";
/// The message of logdisk's start line.
const START: &str = "disk: started";
/// The line logdisk opens each console-format file with, the layout of the
/// lines after it (services/logdisk/README.md § Files).
const LAYOUT_LINE: &str = "# logdisk layout 2\n";
/// The start of a layout line of any version.
const LAYOUT: &str = "# logdisk layout ";
/// The end of the message of logdisk's drop line, `disk: <n> lines dropped`.
const DROPPED: &str = " lines dropped";
/// How long the phase waits, at most, for a line to reach the files, and for
/// logdisk's restart.
const WAIT: Duration = Duration::from_secs(60);
/// The pause between looks.
const POLL: Duration = Duration::from_millis(10);

/// The number of the sink's file `name`, `<n>.log`, its suffix in any case, as
/// logdisk reads it (services/logdisk/README.md § Files).
fn number(name: &str) -> Option<u64>
{
    let split = name.len().checked_sub(4)?;
    let digits = name.get(..split)?;
    if !name.get(split..)?.eq_ignore_ascii_case(".log")
    {
        return None;
    }
    if digits.is_empty() || digits.starts_with('0') || !digits.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    digits.parse().ok()
}

/// The numbers of the sink's files, ascending.
fn numbers() -> Vec<u64>
{
    let entries =
        std::fs::read_dir(DIR).unwrap_or_else(|e| panic!("logdisk: listing {DIR} failed ({e})"));
    let mut out: Vec<u64> = entries
        .filter_map(|entry| {
            let entry = entry.unwrap_or_else(|e| panic!("logdisk: listing {DIR} failed ({e})"));
            entry.file_name().to_str().and_then(number)
        })
        .collect();
    out.sort_unstable();
    out
}

/// The text of the file numbered `n`; `None` once deleted.
fn read(n: u64) -> Option<String>
{
    std::fs::read(format!("{DIR}/{n}.log"))
        .ok()
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
}

/// Every file, with its number, in the numbers' order. A file deleted between
/// the listing and its read, the oldest, which a rotation deleted, is left out.
fn files() -> Vec<(u64, String)>
{
    numbers()
        .into_iter()
        .filter_map(|n| read(n).map(|text| (n, text)))
        .collect()
}

/// Wait until `text` is in one of the two newest files.
fn await_text(text: &str, what: &str)
{
    let start_at = Instant::now();
    loop
    {
        let held = numbers();
        if held
            .iter()
            .rev()
            .take(2)
            .any(|&n| read(n).is_some_and(|t| t.contains(text)))
        {
            return;
        }
        assert!(
            start_at.elapsed() < WAIT,
            "logdisk: {what} not in {DIR}'s files within {WAIT:?} (files {held:?})"
        );
        std::thread::sleep(POLL);
    }
}

/// Send `text` as one line at debug on svctest's log cap, unfiltered by
/// svctest's own level.
fn send(text: &str)
{
    let mut line = text.as_bytes().to_vec();
    line.push(b'\n');
    let cap = std::os::seraph::log::acquire();
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is this thread's registered IPC buffer page.
    unsafe { log::write_bytes(cap, ipc_buf, LEVEL_DEBUG, &line) };
}

/// The lines of `text` after its layout line, when it opens with one.
fn content(text: &str) -> &str
{
    match text.split_inclusive('\n').next()
    {
        Some(first) if first.starts_with(LAYOUT) => text.get(first.len()..).unwrap_or_default(),
        _ => text,
    }
}

/// Whether `text` opens with a start line of logdisk's, after its layout
/// line.
fn opens_with_start(text: &str) -> bool
{
    content(text)
        .lines()
        .next()
        .is_some_and(|l| l.contains(START))
}

/// Whether `line`, its newline stripped, is a drop line of logdisk's.
fn is_drop(line: &str) -> bool
{
    line.contains("disk: ") && line.ends_with(DROPPED)
}

/// Whether `text` opens with a drop line after its layout line: the file
/// before it was left at a failed write.
fn opens_with_drop(text: &str) -> bool
{
    content(text).lines().next().is_some_and(is_drop)
}

/// The phase's line `index` of the run `run`, about 100 bytes.
fn line(run: u64, index: usize) -> String
{
    format!("logdisk phase {run}: line {index:03}, written to the disk sink's files in seq order")
}

/// The index of the phase's line of the run `run` that `text` holds.
fn index_in(text: &str, run: u64) -> Option<usize>
{
    let prefix = format!("logdisk phase {run}: line ");
    let rest = text.split(prefix.as_str()).nth(1)?;
    rest.get(..3)?.parse().ok()
}

/// Require the files' numbers, lines and bounds (see the module
/// documentation).
fn check_files(held: &[(u64, String)])
{
    let numbers: Vec<u64> = held.iter().map(|(n, _)| *n).collect();
    assert!(
        !held.is_empty()
            && u64::try_from(held.len()).is_ok_and(|count| count <= FILES)
            && numbers
                .windows(2)
                .all(|pair| matches!(pair, [a, b] if a.checked_add(1) == Some(*b))),
        "logdisk: files {numbers:?}, not at most {FILES} consecutive numbers"
    );
    for (n, text) in held
    {
        assert!(
            text.len() <= FILE_BYTES || content(text).split_inclusive('\n').count() == 1,
            "logdisk: {n}.log holds {} bytes, past the {FILE_BYTES}-byte bound",
            text.len()
        );
    }
    // The files from the running logdisk's start on: an earlier boot's last
    // file may end in a line its power-off cut.
    let current = held
        .iter()
        .rposition(|(_, text)| opens_with_start(text))
        .and_then(|start| held.get(start..))
        .unwrap_or(held);
    let newest = numbers.last().copied();
    for (n, text) in current
    {
        assert!(
            text.is_empty() || text.starts_with(LAYOUT_LINE),
            "logdisk: {n}.log does not open with {LAYOUT_LINE:?}"
        );
    }
    for (i, (n, text)) in current.iter().enumerate()
    {
        let failed = current
            .get(i.saturating_add(1))
            .is_some_and(|(_, next)| opens_with_drop(next));
        assert!(
            Some(*n) == newest || failed || text.is_empty() || text.ends_with('\n'),
            "logdisk: {n}.log does not end in a whole line"
        );
    }
    for pair in current.windows(2)
    {
        let [(n, text), (_, next)] = pair
        else
        {
            continue;
        };
        let Some(first) = content(next)
            .split_inclusive('\n')
            .next()
            .filter(|l| l.ends_with('\n'))
        else
        {
            continue;
        };
        assert!(
            first.contains(START)
                || is_drop(first.trim_end_matches('\n'))
                || text.len().saturating_add(first.len()) > FILE_BYTES,
            "logdisk: {n}.log left at {} bytes for a line of {} ({:.60?}), within the \
             {FILE_BYTES}-byte bound",
            text.len(),
            first.len(),
            first
        );
    }
}

/// Require the phase's lines of the run `run` in the order logged, each one
/// missing after a drop line, the last present, and the first and the last in
/// different files.
fn check_lines(held: &[(u64, String)], run: u64)
{
    let mut next = 0usize;
    let mut dropped = false;
    let mut first_file = None;
    let mut last_file = None;
    for (n, text) in held
    {
        for l in text.lines()
        {
            if is_drop(l)
            {
                dropped = true;
                continue;
            }
            let Some(index) = index_in(l, run)
            else
            {
                continue;
            };
            assert!(
                index == next || (index > next && dropped),
                "logdisk: line {index} written where line {next} was due, with no drop line \
                 before it"
            );
            next = index.saturating_add(1);
            dropped = false;
            first_file.get_or_insert(*n);
            last_file = Some(*n);
        }
    }
    assert_eq!(next, LINES, "logdisk: the phase's last line not written");
    assert!(
        first_file < last_file,
        "logdisk: the phase's lines all in {first_file:?}.log, which no rotation left"
    );
}

/// Log the phase's lines, check the files, kill logdisk and check its
/// restart (see the module documentation).
pub fn logdisk_phase(caps: &Caps)
{
    let authority = caps.debug_authority;
    assert_ne!(authority, 0, "logdisk: no debug authority");
    let run = super::oom::elapsed_us();

    let lines: Vec<String> = (0..LINES).map(|i| line(run, i)).collect();
    for batch in lines.chunks(BATCH)
    {
        for l in batch
        {
            send(l);
        }
        if let Some(last) = batch.last()
        {
            await_text(last, "a logged line");
        }
    }
    let held = files();
    check_files(&held);
    check_lines(&held, run);

    // The running logdisk's start file: no file past it opens with a start
    // line until a restart writes one. When the count kept has deleted it,
    // every file held is the running logdisk's, and the search starts below
    // the oldest.
    let started = match held.iter().rev().find(|(_, text)| opens_with_start(text))
    {
        Some((n, _)) => *n,
        None => held
            .first()
            .map(|(n, _)| n.saturating_sub(1))
            .expect("logdisk: no file held"),
    };
    let killed = super::crash::badge_named(authority, NAME)
        .expect("logdisk: LIST_PROCESSES lists no logdisk");
    super::logd_sinks::kill(authority, killed, "logdisk");
    super::logd_sinks::await_gone(authority, killed, NAME, "logdisk");
    let start_at = Instant::now();
    while super::crash::badge_named(authority, NAME).is_none_or(|b| b == killed)
    {
        assert!(
            start_at.elapsed() < WAIT,
            "logdisk: svcmgr did not restart logdisk within {WAIT:?}"
        );
        std::thread::sleep(POLL);
    }

    let start_at = Instant::now();
    let (opened, newest) = loop
    {
        let held = numbers();
        let opened = held
            .iter()
            .copied()
            .filter(|&n| n > started)
            .find(|&n| read(n).is_some_and(|t| opens_with_start(&t)));
        if let (Some(opened), Some(&newest)) = (opened, held.last())
        {
            break (opened, newest);
        }
        assert!(
            start_at.elapsed() < WAIT,
            "logdisk: the restarted logdisk opened no file past {started}.log within {WAIT:?}"
        );
        std::thread::sleep(POLL);
    };
    let left = opened
        .checked_sub(1)
        .expect("logdisk: the restarted logdisk's file numbered 0");
    let pruned = |n: u64| newest >= n.saturating_add(FILES);
    assert!(
        left >= started,
        "logdisk: the restarted logdisk's first file, {opened}.log, not one past the killed \
         logdisk's files from {started}.log"
    );
    let text = read(left);
    assert!(
        text.is_some() || pruned(left),
        "logdisk: {left}.log, the killed logdisk's last, deleted within the count kept"
    );

    let after = format!("logdisk phase {run}: a line after the restart");
    send(&after);
    await_text(&after, "the line logged after the restart");
    let newest = numbers().last().copied().unwrap_or(newest);
    let now = read(left);
    assert!(
        now == text || (now.is_none() && newest >= left.saturating_add(FILES)),
        "logdisk: {left}.log, the killed logdisk's last, changed after the restart"
    );
    std::os::seraph::log!(
        "logdisk: lines={LINES} first_file={:?} newest_file={newest} reopened={opened}.log",
        held.first().map(|(n, _)| *n)
    );
}
