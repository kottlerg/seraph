// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/crash_check.rs

//! The check of the crash service's report blocks in a boot's log.
//!
//! No harness can read the system log from inside the guest, so the reports
//! crashd logs are checked on the host, in a boot's serial log
//! (docs/testing.md § Crash reports), by `cargo xtask run --crash-reports` on
//! each passing run's log. Every block in the log must be complete and hold the
//! fields its kind, thread, and status require (`crash_report::Block::check`,
//! the parser of the format crashd emits, services/crashd/docs/block-format.md).
//!
//! One span is exempt, as for `--whole-lines`: while the kernel's log reader is
//! detached after a stall, the kernel writes its lines directly to the UART and
//! can tear a line, or cut it short (docs/console-model.md;
//! `whole_lines::stall_lines`). No line there is known to be whole. A marker or
//! a field it still ends in is read where no line outside gives it, and its value
//! is held against nothing. A line that cannot be read counts as a line of the
//! block it is in, its value not required: its bytes do not tell which line it
//! was, but each leaves a torn log line of its own ([`read_lines`]), so a block
//! may lack as many lines as there are torn ones between its markers
//! ([`take_torn_lines`]). A line that is absent beyond those, or torn anywhere
//! else, leaves its block incomplete, and so does a marker torn within its own
//! bytes. The kernel's own lines are read the same way ([`KernelLines`]): a value
//! of its decline line or register dump that lies in such a span, or that a torn
//! line there may have held, is held against no block.
//!
//! A block may be incomplete when svctest's own log line says that it did not
//! check it (`crash_report::UNCHECKED_TAG`), since logd's restart took so long
//! that crashd's bounds passed (services/svctest/README.md). The phase that wrote
//! the line had measured the times, and the block then holds what crashd sent
//! until it gave up. Three phases write the line ([`UNCHECKED_PHASES`]), each once
//! at the most, and a log with another of them fails. crashd sends a block's
//! lines in order and stops at the first the log does not take, so such a block
//! is excused its last lines and nothing else
//! (`crash_report::Block::check_cut`): one with an end marker, a required field
//! missing before the last field it holds, a malformed value, or copies that
//! differ fails. The run's report names each ([`Summary::note`]).
//!
//! With [`CrashReportExpect::Reports`], the log must also hold, for the
//! `crashme` fixture the svctest boot runs, one `vm` and one `exception`
//! block of its main thread and one `exception` block of a spawned thread,
//! each complete, its walk starting at its instruction pointer, matched by
//! the kernel's decline line naming the block's id, and carrying the stack
//! pointer the kernel's register dump of that declined thread prints (and, in
//! the `vm` block, the faulting address that dump prints). A block
//! is tied to `crashme` through its `badge`, which logd's `reclaim:` line at
//! the process's death names. With [`CrashReportExpect::None`], the log must
//! hold no block: the boot of an image that does not stage crashd.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::error::{Context as _, Result, bail};
use crash_report::{BEGIN_TAG, Block, Defect, END_TAG, FIELD_TAG, UNCHECKED_TAG, VERSION};

use crate::cli::CrashReportExpect;
use crate::crash_log::reclaimed_names;
use crate::whole_lines::{KERNEL_NAME, StallLine, console_line, is_subsequence, stall_lines};

/// The log name of the fixture whose three reports the svctest boot leaves.
const FIXTURE: &str = "crashme";

/// The log name of the service test, whose line names a block it did not check.
const SVCTEST: &str = "svctest";

/// The svctest phases that write that line, each about the one report it reads
/// (`services/svctest/src/phases/crash_block.rs`).
const UNCHECKED_PHASES: [&str; 3] = ["logd_reserve", "logd_restart", "logd_crash_block"];

/// The kernel's decline line, up to its reason
/// (`report_user_kill` in `core/kernel/src/ipc/fault.rs`).
const DECLINE_TAG: &str = "handler declined, reason=0x";

/// The kernel's register dump header of a thread it kills on a fault, up to
/// the thread's id.
const DUMP_TAG: &str = "USERSPACE FAULT: tid=";

/// The fixture's blocks the svctest boot must leave, by kind and thread:
/// `crashme vm`, `crashme exception`, and `crashme worker`'s spawned thread.
const FIXTURE_BLOCKS: [(&str, &str); 3] = [
    ("vm", "main"),
    ("exception", "main"),
    ("exception", "spawned"),
];

/// The report each phase's line in `log` says it did not check, by phase: its
/// block's id, `None` where the line gives none.
///
/// # Errors
/// A line of another phase than [`UNCHECKED_PHASES`], or a phase's second.
fn unchecked_reports(log: &str) -> Result<BTreeMap<&'static str, Option<u64>>>
{
    let mut reports = BTreeMap::new();
    for (name, text) in log.lines().filter_map(console_line)
    {
        let Some((before, after)) = text.split_once(UNCHECKED_TAG).filter(|_| name == SVCTEST)
        else
        {
            continue;
        };
        let phase = before.split_once(": ").map_or(before, |(phase, _)| phase);
        let Some(phase) = UNCHECKED_PHASES.into_iter().find(|own| *own == phase)
        else
        {
            bail!("svctest's line of a report not checked is of the phase {phase:?}");
        };
        let id = after
            .get(..16)
            .and_then(|id| u64::from_str_radix(id, 16).ok());
        if reports.insert(phase, id).is_some()
        {
            bail!("the svctest phase {phase} says of two reports that it did not check them");
        }
    }
    Ok(reports)
}

/// The decimal number directly after `tag` in `line`.
fn number_after(line: &str, tag: &str) -> Option<u64>
{
    let (_, after) = line.split_once(tag)?;
    let digits: String = after.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

/// What the kernel's lines say of a value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Said
{
    /// The value they hold, if one is read.
    value: Option<u64>,
    /// Whether the value, or that there is none, is known: no line it was read
    /// from, or may be missing from, lies in a closed stall span.
    sure: bool,
}

/// The lines of a log, as the kernel's facts are read from them.
struct KernelLines<'a>
{
    /// Each line, and what it is when it lies in a closed stall span.
    lines: Vec<(&'a str, Option<StallLine>)>,
    /// Whether a line of such a span is torn, so that one of the kernel's may be
    /// in none whole.
    torn: bool,
}

impl<'a> KernelLines<'a>
{
    fn of(log: &'a str) -> Self
    {
        let stalled = stall_lines(log);
        Self {
            lines: (1usize..)
                .zip(log.lines())
                .map(|(number, line)| (line, stalled.get(&number).copied()))
                .collect(),
            torn: stalled.values().any(|kind| *kind == StallLine::Broken),
        }
    }

    /// The best of what was read: a sure value, else a doubtful one, else none,
    /// which is sure only where no torn line can have held it.
    fn best(&self, mut read: impl Iterator<Item = Said>) -> Said
    {
        let mut doubtful = None;
        read.find(|said| {
            doubtful = doubtful.or(Some(*said).filter(|said| !said.sure));
            said.sure
        })
        .or(doubtful)
        .unwrap_or(Said {
            value: None,
            sure: !self.torn,
        })
    }

    /// The tid the kernel's `fault unhandled` decline line of `reason` names.
    fn declined_tid(&self, reason: u64) -> Said
    {
        self.best(self.lines.iter().filter_map(|(line, stalled)| {
            let (_, after) = line.split_once(DECLINE_TAG)?;
            let hex: String = after.chars().take_while(char::is_ascii_hexdigit).collect();
            let own = u64::from_str_radix(&hex, 16).ok()? == reason;
            Some(Said {
                value: Some(number_after(line, "tid=").filter(|_| own)?),
                sure: stalled.is_none(),
            })
        }))
    }

    /// The register `name` of the kernel's `USERSPACE FAULT` dump of thread
    /// `tid`: the first `<name>=0x…` word in the lines after the dump's
    /// header, up to the next header (`report_user_kill`'s register dump,
    /// printed for a thread the kernel kills on a declined fault). It is sure
    /// when no line from the header to the word lies in a closed stall span.
    fn dumped_register(&self, tid: u64, name: &str) -> Said
    {
        let token = format!(" {name}=0x");
        let headers = self
            .lines
            .iter()
            .enumerate()
            .filter(|(_, (line, _))| number_after(line, DUMP_TAG) == Some(tid));
        self.best(headers.map(|(at, (_, stalled))| {
            let mut sure = stalled.is_none();
            let after = self.lines.iter().skip(at.saturating_add(1));
            for (line, stalled) in after.take_while(|(line, _)| !line.contains(DUMP_TAG))
            {
                sure &= stalled.is_none();
                if let Some((_, after)) = line.split_once(token.as_str())
                {
                    let hex: String = after.chars().take_while(char::is_ascii_hexdigit).collect();
                    let value = u64::from_str_radix(&hex, 16).ok();
                    return Said { value, sure };
                }
            }
            Said { value: None, sure }
        }))
    }
}

/// How far the field `key` of `block` is `wanted`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Match
{
    /// It is.
    Is,
    /// It may be: it was in a torn line, which left none, or one that is no
    /// value of the field's.
    MayBe,
    /// It is not.
    Not,
}

/// How far the field `key` of `block` is one `is` accepts, where `known` tells
/// the field's values from what a torn line can leave of one.
fn matches(
    block: &Block,
    key: &str,
    is: impl Fn(&str) -> bool,
    known: impl Fn(&str) -> bool,
) -> Match
{
    match block.get(key)
    {
        Some(value) if is(value) => Match::Is,
        Some(value) if block.is_doubtful(key) && !known(value) => Match::MayBe,
        None if block.may_lack() > 0 => Match::MayBe,
        _ => Match::Not,
    }
}

/// How far `block` is the report of a `thread` thread.
fn matches_thread(block: &Block, thread: &str) -> Match
{
    matches(
        block,
        "thread",
        |own| own == thread,
        |own| matches!(own, "main" | "spawned" | "unidentified"),
    )
}

/// How far `block` is `crashme`'s report of a `kind` fault of a `thread`
/// thread, `names` being the log's names by badge. For a kind that was in a torn
/// line the fault address tells, which only a `vm` block has.
fn matches_fixture(
    block: &Block,
    (kind, thread): (&str, &str),
    names: &HashMap<u64, String>,
) -> Match
{
    let name_of = |badge: &str| badge.parse().ok().and_then(|badge: u64| names.get(&badge));
    let wants_addr = kind == "vm";
    let mut kind = matches(
        block,
        "kind",
        |own| own == kind,
        |own| matches!(own, "vm" | "exception"),
    );
    let has_addr = block.get("addr").is_some();
    if kind == Match::MayBe && has_addr != wants_addr && (has_addr || block.torn() == 0)
    {
        kind = Match::Not;
    }
    let badge = matches(
        block,
        "badge",
        |badge| name_of(badge).is_some_and(|name| name == FIXTURE),
        |badge| name_of(badge).is_some(),
    );
    kind.max(badge).max(matches_thread(block, thread))
}

/// Check one fixture block beyond its format: complete, of the thread
/// `thread`, its walk starting at its instruction pointer, declined with its
/// id, and its stack pointer the one the kernel's dump of the declined thread
/// prints, so the block read the thread that faulted. A `vm` block's `addr`,
/// the fault message's address, must also be the faulting address that dump
/// prints (`cr2` on x86-64, `stval` on RISC-V), so the dump names the access
/// that faulted. A value that is in no whole line, for a tear, of the block's or
/// of the kernel's, is not compared.
fn check_fixture_block(block: &Block, thread: &str, kernel: &KernelLines<'_>) -> Result<()>
{
    let id = block.id;
    // A value the kernel's bytes may have changed says nothing.
    let sure = |key: &str| block.hex(key).filter(|_| !block.is_doubtful(key));
    // What two values say of each other: nothing, when the block may lack one.
    let differ = |ours: Option<u64>, other: Option<u64>| {
        (ours.is_some() || block.may_lack() == 0) && (ours.is_none() || ours != other)
    };
    // Whether the kernel's value says that the block's is wrong.
    let refutes =
        |said: Said, ours: Option<u64>| differ(ours, said.value) && (said.sure || ours.is_none());
    let status = matches(
        block,
        "status",
        |status| status == "complete",
        |status| matches!(status, "unattached" | "timeout"),
    );
    if status.max(matches_thread(block, thread)) == Match::Not
    {
        bail!("{FIXTURE}'s block {id:016x} is not a complete report of a `{thread}` thread");
    }
    let (walk, ip) = (sure("frame.0"), sure("ip"));
    if differ(walk, ip) && differ(ip, walk)
    {
        bail!("{FIXTURE}'s block {id:016x}: the walk does not start at the instruction pointer");
    }
    let declined = kernel.declined_tid(id);
    let Some(tid) = declined.value
    else
    {
        if declined.sure
        {
            bail!("no kernel decline line carries {FIXTURE}'s block id {id:016x}");
        }
        // A torn line may have held it, and nothing else names the dump.
        return Ok(());
    };
    let dumped_register = |name: &str| {
        let said = kernel.dumped_register(tid, name);
        Said {
            sure: said.sure && declined.sure,
            ..said
        }
    };
    // The kernel's dump tells the architecture when no sure value does.
    let riscv = match block.get("arch").filter(|_| !block.is_doubtful("arch"))
    {
        Some(arch) => arch == "riscv64",
        None => dumped_register("stval").value.is_some(),
    };
    let (sp, fault_addr) = if riscv
    {
        ("sp", "stval")
    }
    else
    {
        ("rsp", "cr2")
    };
    let reported = sure(&format!("reg.{sp}"));
    let dumped = dumped_register(sp);
    if refutes(dumped, reported)
    {
        let dumped = dumped.value;
        bail!(
            "{FIXTURE}'s block {id:016x}: its {sp} {reported:x?} is not the {dumped:x?} the \
             kernel dumped for the declined thread {tid}"
        );
    }
    if block.get("kind") == Some("vm")
    {
        let reported = sure("addr");
        let dumped = dumped_register(fault_addr);
        if refutes(dumped, reported)
        {
            let dumped = dumped.value;
            bail!(
                "{FIXTURE}'s block {id:016x}: its addr {reported:x?} is not the \
                 {fault_addr} {dumped:x?} the kernel dumped for the declined thread {tid}"
            );
        }
    }
    Ok(())
}

/// What a passing log held, for the run's report.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Summary
{
    /// The report blocks, every one checked but for those of `unchecked`.
    pub(crate) blocks: usize,
    /// The reports svctest says it did not check ([`unchecked_reports`]), whether
    /// the log holds lines of them or none.
    unchecked: BTreeMap<&'static str, Option<u64>>,
    /// The blocks with field lines taken as torn, by id, and how many each.
    torn: Vec<(u64, usize)>,
}

impl Summary
{
    /// The note a run's report carries for the lines taken as torn and the
    /// reports not checked, or `None`.
    pub(crate) fn note(&self) -> Option<String>
    {
        let unchecked: Vec<String> = self
            .unchecked
            .iter()
            .map(|(phase, id)| {
                let id = id.map_or_else(|| "unknown".to_string(), |id| format!("{id:016x}"));
                format!("{id} ({phase})")
            })
            .collect();
        let unchecked = (!unchecked.is_empty()).then(|| {
            format!(
                "report(s) svctest did not check, logd's restart having outlasted crashd's \
                 bounds: {}",
                unchecked.join(", ")
            )
        });
        let notes: Vec<String> = self.torn_note().into_iter().chain(unchecked).collect();
        (!notes.is_empty()).then(|| notes.join("; "))
    }

    /// [`Summary::note`]'s part for the lines taken as torn.
    fn torn_note(&self) -> Option<String>
    {
        let lines: usize = self.torn.iter().map(|&(_, lines)| lines).sum();
        let blocks: Vec<String> = self
            .torn
            .iter()
            .map(|(id, lines)| format!("{id:016x} ({lines})"))
            .collect();
        (lines > 0).then(|| {
            format!(
                "{lines} report line(s) torn by the kernel's direct writes after a stall of its \
                 log reader, not read, in block(s) {}",
                blocks.join(", ")
            )
        })
    }
}

/// The marker or field a log line ends in, whole as far as its form shows.
struct Ending<'a>
{
    /// The block's id, its sixteen digits.
    id: &'a str,
    /// The marker's tag, or the field's key.
    what: &'a str,
}

/// The level tag of a report's lines (`report_line` in
/// `services/crashd/src/main.rs`).
const REPORT_LEVEL: &str = "NOTICE";

/// The other lines crashd writes about a report (`services/crashd/src/main.rs`),
/// by their starts.
const OTHER_LINES: [&str; 2] = ["core id=", "report id="];

/// The marker or field `line` ends in, its value in the form the format gives
/// it; `None` when it ends in none, or shows the end's bytes torn.
///
/// The form does not prove the value whole: the kernel's bytes add to a line's
/// and its line end cuts one short, and what is left can have the form.
fn ending(line: &str) -> Option<Ending<'_>>
{
    let after = |tag: &str| {
        let (_, rest) = line.trim_end_matches('\r').split_once(tag)?;
        let (id, rest) = rest.strip_prefix(" id=")?.split_once(' ')?;
        let whole = id.len() == 16 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        whole.then_some((id, rest))
    };
    // The markers' tags begin with the field's, so they are tried first.
    if let Some((id, rest)) = after(BEGIN_TAG)
    {
        let whole = rest.strip_prefix("version=") == Some(VERSION.to_string().as_str());
        return whole.then_some(Ending {
            id,
            what: BEGIN_TAG,
        });
    }
    if let Some((id, rest)) = after(END_TAG)
    {
        let count = rest.strip_prefix("lines=")?;
        let whole = !count.is_empty() && count.bytes().all(|b| b.is_ascii_digit());
        return whole.then_some(Ending { id, what: END_TAG });
    }
    let (id, field) = after(FIELD_TAG)?;
    let (key, value) = field.split_once('=')?;
    crash_report::is_field(key, value).then_some(Ending { id, what: key })
}

/// A line of the log, as the check reads it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Line<'a>
{
    /// A line outside every closed stall span.
    Whole(&'a str),
    /// A line of a closed stall span that ends in a marker or field, its bytes
    /// maybe damaged.
    Doubtful(&'a str),
    /// A line of a closed stall span that may hold part of a crash line, and
    /// cannot be read.
    Torn,
    /// Another line of a closed stall span, which holds nothing of a report's.
    Other,
}

/// Whether `name` is `own` and `other`, or starts of them, mixed with each in its
/// order.
fn mixes(name: &[u8], own: &[u8], other: &[u8]) -> bool
{
    let Some((byte, name)) = name.split_first()
    else
    {
        return true;
    };
    own.split_first()
        .is_some_and(|(first, own)| first == byte && mixes(name, own, other))
        || other
            .split_first()
            .is_some_and(|(first, other)| first == byte && mixes(name, own, other))
}

/// Whether the name `name` of a line of the console's shape can be made of bytes
/// of the kernel's and of a line of one of `reporters`, when that line's bracket
/// that ends its sender's name is in the same log line.
///
/// A log line holds one run of each writer's bytes, and a name no space and no
/// opening bracket. When both brackets around it are those of the reporter's
/// name, that name is in it whole, with any word of the kernel's. Otherwise one
/// of them is the kernel's, so what the kernel gives is next to a bracket of its
/// own, a piece of its name or of its stamp; and what the crash line gives, up to
/// its bracket, is a piece of its name, its stamp or its level tag.
fn may_name_a_reporter(name: &str, reporters: &BTreeSet<&str>) -> bool
{
    let no_stamp = |name: &str| name.replace(|c: char| c.is_ascii_digit() || c == '.', "");
    let runs = |name: &str| -> Vec<Vec<u8>> {
        (0..=name.len())
            .filter_map(|from| name.as_bytes().get(from..).map(<[u8]>::to_vec))
            .collect()
    };
    let rest = no_stamp(name);
    let kernel = runs(KERNEL_NAME);
    let makes = |own: &str| {
        runs(own)
            .iter()
            .any(|own| kernel.iter().any(|end| mixes(rest.as_bytes(), own, end)))
    };
    makes(REPORT_LEVEL)
        || reporters
            .iter()
            .any(|own| is_subsequence(name.bytes(), own) || makes(&no_stamp(own)))
}

/// The lines of `log`, as the check reads them.
///
/// A log line of a closed stall span holds bytes of one userspace line at most,
/// since each line ends its own. Every crash line has the bracket that ends its
/// sender's name, so the log line that bracket is in is the one it is counted by:
/// it is read, or [`Line::Torn`]. The others that hold nothing of the kind are
/// left out, as far as they show it: one of the kernel's shape whose text has no
/// closing bracket; one of another sender's, whose name no bytes of the kernel's
/// and of a crash line's make; and crashd's other lines.
fn read_lines(log: &str) -> Vec<Line<'_>>
{
    let stalls = stall_lines(log);
    let reporters: BTreeSet<&str> = log
        .lines()
        .filter(|line| ending(line).is_some())
        .filter_map(|line| console_line(line).map(|(name, _)| name))
        .collect();
    (1usize..)
        .zip(log.lines())
        .map(|(number, line)| {
            let line = line.trim_end_matches('\r');
            let (name, text) = console_line(line).unwrap_or_default();
            match (stalls.get(&number), ending(line))
            {
                (None, _) => Line::Whole(line),
                (Some(_), Some(_)) => Line::Doubtful(line),
                (Some(StallLine::Kernel), None) if !text.contains(']') => Line::Other,
                (Some(StallLine::Whole), None)
                    if !may_name_a_reporter(name, &reporters)
                        || OTHER_LINES.iter().any(|start| text.starts_with(start)) =>
                {
                    Line::Other
                }
                (Some(_), None) => Line::Torn,
            }
        })
        .collect()
}

/// Take, in each of `blocks` that lacks field lines its end marker counts, that
/// many as torn, if there are as many torn ones of `lines` between its first
/// begin marker and its last end marker; what was taken, by block.
///
/// A block with no end marker does not say what it lacks. All the torn lines
/// between its first begin marker and its last line are taken in it, as lines it
/// may lack there ([`Block::check_cut`]); it stays incomplete, and they are not
/// counted as taken.
///
/// A torn crash line that is not read leaves one of them, the log line that
/// holds the bracket that ends its sender's name ([`read_lines`]), and shares it
/// with no other crash line.
fn take_torn_lines(blocks: &mut [Block], lines: &[Line<'_>]) -> Vec<(u64, usize)>
{
    let mut free: Vec<bool> = lines.iter().map(|line| *line == Line::Torn).collect();
    let mut taken = Vec::new();
    for block in blocks
    {
        let id = format!("{:016x}", block.id);
        let marks = |line: &Line<'_>, is: &dyn Fn(&str) -> bool| match *line
        {
            Line::Whole(line) | Line::Doubtful(line) =>
            {
                ending(line).is_some_and(|end| is(end.what) && end.id == id)
            }
            Line::Torn | Line::Other => false,
        };
        let cut = !block.has_end();
        let begin = lines
            .iter()
            .position(|line| marks(line, &|what| what == BEGIN_TAG));
        let end = lines
            .iter()
            .rposition(|line| marks(line, &|what| cut || what == END_TAG));
        if cut && let (Some(begin), Some(last)) = (begin, end)
        {
            let torn = free.get(begin..last).unwrap_or_default();
            block.take_torn(torn.iter().filter(|free| **free).count());
        }
        let (Some(begin), Some(end), Some(lacks)) = (begin, end, block.unread())
        else
        {
            continue;
        };
        let within: Vec<usize> = (begin..end)
            .filter(|&at| free.get(at) == Some(&true))
            .take(lacks)
            .collect();
        if lacks == 0 || within.len() < lacks
        {
            continue;
        }
        for at in within
        {
            if let Some(free) = free.get_mut(at)
            {
                *free = false;
            }
        }
        block.take_torn(lacks);
        taken.push((block.id, lacks));
    }
    taken
}

/// The blocks of `log`, those lines torn inside a stall span taken as the
/// module documentation says, and how many were taken in which block.
///
/// The parser reads the whole lines, and with them each begin marker, since it
/// holds nothing that can differ and the field lines after it are read by it.
/// What the other doubtful lines say is then read where a block lacks it, the
/// end markers first, which say what a block lacks. A field line that says other
/// than what its block read is torn too: a damaged copy, or a line whose key is
/// damaged.
fn read_blocks(log: &str) -> (Vec<Block>, Vec<(u64, usize)>)
{
    let mut lines = read_lines(log);
    let is = |line: &str, tag: &str| ending(line).is_some_and(|end| end.what == tag);
    let mut readable = String::new();
    for line in &lines
    {
        if let Line::Whole(text) | Line::Doubtful(text) = *line
            && (matches!(line, Line::Whole(_)) || is(text, BEGIN_TAG))
        {
            readable.push_str(text);
            readable.push('\n');
        }
    }
    let mut blocks = crash_report::parse(&readable);
    for ends in [true, false]
    {
        for line in &mut lines
        {
            if let Line::Doubtful(text) = *line
                && is(text, END_TAG) == ends
                && !is(text, BEGIN_TAG)
                && !blocks.iter_mut().any(|block| block.read_absent(text))
                && !ends
            {
                *line = Line::Torn;
            }
        }
    }
    let taken = take_torn_lines(&mut blocks, &lines);
    (blocks, taken)
}

/// Check one boot's serial log against `expect`; what it holds, every block
/// checked.
pub(crate) fn check_log(log: &str, expect: CrashReportExpect) -> Result<Summary>
{
    let (blocks, torn) = read_blocks(log);
    let unchecked = unchecked_reports(log)?;
    let mut whole: Vec<&Block> = Vec::new();
    for block in &blocks
    {
        let checked = match block.check()
        {
            Err(Defect::Incomplete) if unchecked.values().any(|&id| id == Some(block.id)) =>
            {
                block.check_cut()
            }
            checked => checked.map(|()| whole.push(block)),
        };
        if let Err(defect) = checked
        {
            bail!("block {:016x}: {defect:?}", block.id);
        }
    }
    match expect
    {
        CrashReportExpect::None =>
        {
            if let Some(block) = blocks.first()
            {
                bail!(
                    "the log holds {} report block(s) (the first {:016x}), but the image stages \
                     no crash service",
                    blocks.len(),
                    block.id
                );
            }
        }
        CrashReportExpect::Reports =>
        {
            let names = &reclaimed_names(log);
            let kernel = &KernelLines::of(log);
            let mut found: Vec<u64> = Vec::new();
            for (kind, thread) in FIXTURE_BLOCKS
            {
                // A block whose kind, thread or badge was in a torn line may be
                // the fixture's, when none says that it is.
                let matching = |wanted: Match| {
                    whole
                        .iter()
                        .copied()
                        .filter(move |b| matches_fixture(b, (kind, thread), names) == wanted)
                };
                if let Some(block) = matching(Match::Is).next()
                {
                    check_fixture_block(block, thread, kernel)?;
                    found.push(block.id);
                    continue;
                }
                let block = matching(Match::MayBe)
                    .filter(|b| !found.contains(&b.id))
                    .find(|b| check_fixture_block(b, thread, kernel).is_ok())
                    .with_context(|| {
                        format!("no `{kind}` report block of a `{thread}` thread of {FIXTURE}")
                    })?;
                found.push(block.id);
            }
        }
    }
    Ok(Summary {
        blocks: blocks.len(),
        unchecked,
        torn,
    })
}

#[cfg(test)]
mod tests
{
    use std::fmt::Write as _;

    use crash_report::{Access, Arch, Fault, Image, Report, Status, Thread};

    use super::*;

    const IMAGE: Image = Image {
        load_bias: 0x1000_0000,
        text_start: 0x1000_1000,
        text_end: 0x1000_9000,
    };

    /// Index of `rsp` in the x86-64 register file the reports carry.
    const RSP: usize = 17;

    /// The faulting address of the fixture's `vm` report.
    const VM_ADDR: u64 = 0x7fff_eff8;

    /// The serial lines `report` and its death leave: the block as logd
    /// prints crashd's lines, the kernel's decline line and register dump of
    /// the declined thread (tid the report's id), its stack pointer the
    /// report's and its `cr2` a `vm` report's address, and logd's reclaim line
    /// naming `name`.
    fn death(report: &Report<'_>, name: &str) -> String
    {
        let mut log = String::new();
        report.emit(|line| write!(log, "[2.5] [crashd] {line}\r\n").unwrap());
        let tid = report.id;
        // The kernel's lines are records at warn, as logd renders them.
        writeln!(
            log,
            "[    2.400000] WARN   [kernel] fault unhandled: tid={tid} handler declined, \
             reason={:#x}",
            report.id
        )
        .unwrap();
        let addr = match report.fault
        {
            Fault::Vm { addr, .. } => addr,
            Fault::Exception { .. } => 0,
        };
        let sp_name = if report.arch == Arch::Riscv64
        {
            "sp"
        }
        else
        {
            "rsp"
        };
        let sp = report
            .arch
            .register_names()
            .iter()
            .position(|name| *name == sp_name)
            .and_then(|at| report.regs.get(at))
            .copied()
            .unwrap_or(0);
        let dump = if report.arch == Arch::Riscv64
        {
            format!(
                "cause=illegal\n[    2.400000] WARN   [kernel]   sepc=0x1  stval={addr:#018x}\n\
                 [    2.400000] WARN   [kernel]   ra=0x0000000000000000  sp={sp:#018x}\n"
            )
        }
        else
        {
            format!(
                "cause=#UD (vec=6 err=0x0)\n\
                 [    2.400000] WARN   [kernel]   rip=0x1  cr2={addr:#018x}  fs_base=0x0\n\
                 [    2.400000] WARN   [kernel]   rsi=0x0000000000000000  rbp=0x0  rsp={sp:#018x}\n"
            )
        };
        write!(
            log,
            "[    2.400000] WARN   [kernel] USERSPACE FAULT: tid={tid} cpu=0 {dump}"
        )
        .unwrap();
        write!(
            log,
            "[2.6] [logd] reclaim: badge={} exit_reason=0x100e name={name}\r\n",
            report.badge
        )
        .unwrap();
        log
    }

    fn fixture_report(id: u64, fault: Fault, regs: &[u64]) -> Report<'_>
    {
        Report {
            id,
            badge: 42,
            arch: Arch::X86_64,
            thread: Thread::Main,
            status: Status::Complete,
            fault,
            ip: IMAGE.text_start + 0x10,
            image: Some(IMAGE),
            regs,
            code: &[0x0f, 0x0b],
            frames: &[IMAGE.text_start + 0x10, IMAGE.text_start + 0x40],
        }
    }

    fn fixture_reports(regs: &[u64]) -> String
    {
        fixture_reports_of(Arch::X86_64, regs)
    }

    fn fixture_reports_of(arch: Arch, regs: &[u64]) -> String
    {
        let mut vm = fixture_report(
            0xaa,
            Fault::Vm {
                access: Access::Write,
                addr: VM_ADDR,
                pager_reason: Some(3),
            },
            regs,
        );
        let mut exception = fixture_report(
            0xbb,
            Fault::Exception {
                code: syscall_abi::FAULT_EXC_ILLEGAL_INSTRUCTION,
                aux: 0,
            },
            regs,
        );
        exception.badge = 43;
        let mut worker = fixture_report(
            0xee,
            Fault::Exception {
                code: syscall_abi::FAULT_EXC_ILLEGAL_INSTRUCTION,
                aux: 0,
            },
            regs,
        );
        worker.badge = 44;
        worker.thread = Thread::Spawned;
        for report in [&mut vm, &mut exception, &mut worker]
        {
            report.arch = arch;
        }
        let mut log = death(&vm, FIXTURE);
        log.push_str(&death(&exception, FIXTURE));
        log.push_str(&death(&worker, FIXTURE));
        log
    }

    #[test]
    fn the_fixtures_three_reports_pass()
    {
        let mut regs = [0u64; 21];
        regs[RSP] = 0x7fff_f000;
        assert_eq!(
            check_log(&fixture_reports(&regs), CrashReportExpect::Reports).unwrap(),
            Summary {
                blocks: 3,
                unchecked: BTreeMap::new(),
                torn: Vec::new()
            }
        );
    }

    /// The fixture's log with the first `lines` lines of a block `0xdd` more,
    /// what a report leaves that crashd gave up partway, and then `said`.
    fn log_cut_after(lines: usize, said: &str) -> String
    {
        let mut regs = [0u64; 21];
        regs[RSP] = 0x7fff_f000;
        let mut log = fixture_reports(&regs);
        let fault = Fault::Exception { code: 1, aux: 0 };
        let mut sent = 0usize;
        fixture_report(0xdd, fault, &regs).emit(|line| {
            if sent < lines
            {
                write!(log, "[    2.500000] NOTICE [crashd] {line}\r\n").unwrap();
            }
            sent += 1;
        });
        log.push_str(said);
        log
    }

    /// The line of `phase` that it did not check the block `id`, under the
    /// sender's name `name`.
    fn unchecked_line_of(name: &str, phase: &str, id: &str) -> String
    {
        format!(
            "[   13.500000] INFO   [{name}] {phase}: the report of logd's fault is \
             {UNCHECKED_TAG}{id}: logd's next instance first answered 9000 ms after the \
             fault, and crashd gave the report up at 11000 ms, its bound past\r\n"
        )
    }

    fn unchecked_line(name: &str, id: u64) -> String
    {
        unchecked_line_of(name, "logd_restart", &format!("{id:016x}"))
    }

    // One report a phase at the most is not checked, so a crashd that cuts every
    // report cannot pass by as many lines.
    #[test]
    fn a_phase_names_one_unchecked_report_and_no_other_phase_does()
    {
        let of = |phase, id| unchecked_line_of("svctest", phase, id);
        let (dd, de) = ("00000000000000dd", "00000000000000de");
        let one_each = of("logd_restart", dd) + &of("logd_crash_block", de);
        let summary = check_log(&log_cut_after(12, &one_each), CrashReportExpect::Reports);
        let note = summary.unwrap().note().unwrap();
        assert!(note.contains("00000000000000dd (logd_restart)"), "{note}");
        for said in [
            one_each.clone() + &of("logd_restart", de),
            of("logd_restart", dd) + &of("logd_restart", dd),
            of("crashd_faults", dd),
        ]
        {
            let log = log_cut_after(12, &said);
            check_log(&log, CrashReportExpect::Reports).unwrap_err();
        }
    }

    // A line that gives no id excuses no block, and is noted.
    #[test]
    fn an_unchecked_report_of_unknown_id_excuses_no_block()
    {
        let said = unchecked_line_of("svctest", "logd_restart", "unknown");
        check_log(&log_cut_after(12, &said), CrashReportExpect::Reports).unwrap_err();
        let summary = check_log(&log_cut_after(0, &said), CrashReportExpect::Reports).unwrap();
        assert!(summary.note().unwrap().contains("unknown (logd_restart)"));
    }

    // Only what is absent is excused: a block that is wrong fails, named or not.
    #[test]
    fn an_unchecked_block_that_differs_or_is_malformed_fails()
    {
        let said = unchecked_line("svctest", 0xdd);
        let differs = log_cut_after(
            12,
            &format!(
                "[    2.600000] NOTICE [crashd] {FIELD_TAG} id=00000000000000dd badge=43\r\n{said}"
            ),
        );
        let malformed = |lines| {
            log_cut_after(lines, &said)
                .replace("id=00000000000000dd ip=0x", "id=00000000000000dd ip=0y")
        };
        // A line lost before one crashd sent after it, the last the end marker.
        let lost = |lines| without(&log_cut_after(lines, &said), "dd ip=");
        for (log, defect) in [
            (differs, "Differs"),
            (malformed(12), "Malformed"),
            (malformed(usize::MAX), "Malformed"),
            (lost(12), "Missing"),
            (lost(usize::MAX), "Incomplete"),
        ]
        {
            let err = check_log(&log, CrashReportExpect::Reports).unwrap_err();
            assert!(format!("{err:#}").contains(defect), "{err:#}");
        }
    }

    // Defect caught: a report crashd gave up partway within a slow restart of
    // logd, which the svctest phase accepts, failing the boot as incomplete: each
    // phase that ends logd with a report under way may leave one.
    #[test]
    fn an_incomplete_block_svctest_did_not_check_passes_and_is_noted()
    {
        for phase in ["logd_reserve", "logd_restart", "logd_crash_block"]
        {
            let said = unchecked_line_of("svctest", phase, "00000000000000dd");
            let summary = check_log(&log_cut_after(12, &said), CrashReportExpect::Reports).unwrap();
            assert_eq!(summary.blocks, 4);
            let note = summary.note().unwrap();
            assert!(
                note.contains(&format!("00000000000000dd ({phase})")),
                "{note}"
            );
        }
    }

    // Defect caught: a line the kernel's direct write tore within a report crashd
    // gave up partway, taken for one the log lost.
    #[test]
    fn a_torn_line_of_a_block_svctest_did_not_check_is_not_lost()
    {
        let log = log_cut_after(12, &unchecked_line("svctest", 0xdd));
        let line = log
            .split_inclusive('\n')
            .find(|line| line.contains("dd ip="))
            .unwrap();
        let torn = spanned("OTICE [crashd] CRASH id=[00ms]\r\n");
        let torn = log.replacen(line, &torn, 1);
        let summary = check_log(&torn, CrashReportExpect::Reports).unwrap();
        assert_eq!(summary.torn, []);
        // As many as are torn, and none after the block's last line.
        check_log(&without(&torn, "dd aux="), CrashReportExpect::Reports).unwrap_err();
        let after = without(&log, "dd ip=") + &spanned("a torn line\r\n");
        check_log(&after, CrashReportExpect::Reports).unwrap_err();
    }

    #[test]
    fn an_incomplete_block_no_line_of_svctest_names_fails()
    {
        let cut = "[   13.400000] WARN   [crashd] report id=00000000000000dd cut: 30 lines not \
                   logged, 12 not known to be written\r\n";
        for said in [
            String::new(),
            cut.to_string(),
            unchecked_line("svctest", 0xde),
            unchecked_line("crashme", 0xdd),
        ]
        {
            let log = log_cut_after(12, &said);
            let err = check_log(&log, CrashReportExpect::Reports).unwrap_err();
            assert!(format!("{err:#}").contains("Incomplete"), "{said}: {err:#}");
        }
    }

    // A fixture's own report is required whole whatever a line says of it.
    #[test]
    fn a_fixture_block_svctest_did_not_check_does_not_stand_for_the_fixtures()
    {
        let regs = [0u64; 21];
        let log = fixture_reports(&regs);
        let end = format!("{END_TAG} id=00000000000000aa");
        let cut: String = log
            .lines()
            .filter(|line| !line.contains(&end))
            .flat_map(|line| [line, "\n"])
            .chain([unchecked_line("svctest", 0xaa).as_str()])
            .collect();
        check_log(&cut, CrashReportExpect::Reports).unwrap_err();
    }

    #[test]
    fn a_fixture_report_whose_stack_pointer_is_not_the_declined_threads_fails()
    {
        // The worker block read another thread than the one the kernel
        // killed: its stack pointer differs from the dump's.
        let mut regs = [0u64; 21];
        regs[RSP] = 0x7fff_f000;
        let log = fixture_reports(&regs);
        let mut lines: Vec<String> = log.lines().map(String::from).collect();
        let last_dump = lines
            .iter()
            .rposition(|l| l.contains("  rsp=0x000000007ffff000"))
            .unwrap();
        lines[last_dump] = lines[last_dump].replace("7ffff000", "7fffe000");
        let error = check_log(&lines.join("\n"), CrashReportExpect::Reports).unwrap_err();
        assert!(format!("{error:#}").contains("kernel dumped"));
    }

    #[test]
    fn a_vm_report_whose_address_is_not_the_dumped_cr2_fails()
    {
        // The kernel's dump of the declined vm fault prints a stale CR2 (another
        // fault's address) rather than the fault message's address.
        let regs = [0u64; 21];
        let log = fixture_reports(&regs).replacen(
            &format!("cr2={VM_ADDR:#018x}"),
            "cr2=0x0000402505e83ff0",
            1,
        );
        let error = check_log(&log, CrashReportExpect::Reports).unwrap_err();
        assert!(format!("{error:#}").contains("its addr"));
    }

    #[test]
    fn a_missing_fixture_report_fails()
    {
        let regs = [0u64; 21];
        let log: String = fixture_reports(&regs)
            .lines()
            .filter(|l| !l.contains("name=crashme") || l.contains("badge=42"))
            .flat_map(|l| [l, "\n"])
            .collect();
        check_log(&log, CrashReportExpect::Reports).unwrap_err();
    }

    #[test]
    fn a_fixture_report_without_its_decline_line_fails()
    {
        let regs = [0u64; 21];
        let log = fixture_reports(&regs).replace("reason=0xaa", "reason=0xcc");
        check_log(&log, CrashReportExpect::Reports).unwrap_err();
    }

    #[test]
    fn a_malformed_block_fails_whatever_the_expectation()
    {
        let regs = [0u64; 21];
        // A `text` that is not two hexadecimal words is malformed; a value of
        // a set-valued field the reader does not know would not be.
        let log = fixture_reports(&regs).replace(" text=0x", " text=0y");
        check_log(&log, CrashReportExpect::Reports).unwrap_err();
        let one = death(
            &fixture_report(0xdd, Fault::Exception { code: 1, aux: 0 }, &regs),
            "other",
        )
        .replace(" text=0x", " text=0y");
        check_log(&one, CrashReportExpect::None).unwrap_err();
    }

    #[test]
    fn a_fixture_report_of_another_thread_fails()
    {
        // A well-formed block of an unidentified thread, so the block checks
        // as a block but not as the fixture's main-thread report.
        let mut vm = fixture_report(
            0xaa,
            Fault::Vm {
                access: Access::Write,
                addr: 0,
                pager_reason: Some(3),
            },
            &[],
        );
        vm.thread = Thread::Unidentified;
        vm.frames = &[];
        let regs = [0u64; 21];
        let mut exception = fixture_report(
            0xbb,
            Fault::Exception {
                code: syscall_abi::FAULT_EXC_ILLEGAL_INSTRUCTION,
                aux: 0,
            },
            &regs,
        );
        exception.badge = 43;
        let mut log = death(&vm, FIXTURE);
        log.push_str(&death(&exception, FIXTURE));
        let error = check_log(&log, CrashReportExpect::Reports).unwrap_err();
        assert!(format!("{error:#}").contains("`main` thread"));
    }

    #[test]
    fn a_fixture_walk_not_starting_at_the_instruction_pointer_fails()
    {
        let regs = [0u64; 21];
        let log = fixture_reports(&regs).replacen(
            "frame.0=0x0000000010001010",
            "frame.0=0x0000000010001020",
            1,
        );
        let error = check_log(&log, CrashReportExpect::Reports).unwrap_err();
        assert!(format!("{error:#}").contains("walk does not start"));
    }

    #[test]
    fn expecting_none_passes_a_log_without_blocks_and_fails_one_with_a_block()
    {
        let quiet = "[    1.000000] WARN   [kernel] USERSPACE FAULT: tid=27 cpu=1 cause=#PF\n";
        assert_eq!(check_log(quiet, CrashReportExpect::None).unwrap().blocks, 0);
        let regs = [0u64; 21];
        check_log(&fixture_reports(&regs), CrashReportExpect::None).unwrap_err();
    }

    /// The id of the block in [`stalled_log`].
    const TORN_ID: u64 = 0xd18d_d52b_8d44_bef1;

    /// A log of one block, of a process that is not the fixture, with two of
    /// its lines written while the kernel reports a stalled log reader:
    /// `reg.rcx` after a report that broke its prefix, and `reg.rsp` with the
    /// second report's bytes among its own, both as a boot's console showed
    /// them (Issue #2809).
    fn stalled_log() -> String
    {
        let mut regs = [0u64; 21];
        regs[2] = 0x4018_a2b4_fd8d;
        regs[RSP] = 0x4018_a2b4_ff90;
        let whole = death(
            &fixture_report(TORN_ID, Fault::Exception { code: 1, aux: 0 }, &regs),
            "other",
        );
        let mut log = String::new();
        for line in whole.lines().map(|l| l.trim_end_matches('\r'))
        {
            let line = line.replace("[2.5] [crashd]", "[  366.185738] NOTICE [crash-report]");
            if line.contains(" reg.rcx=")
            {
                log.push_str(
                    "[  366.185738] N[  367.188344] WARN   [kernel] klog: reader stalled, \
                     record=347 stalled_for=1001 ms\r\nOTICE [crash-report] \
                     CRASH id=d18dd52b8d44bef1 reg.rcx=0x00004018a2b4fd8d\r\n",
                );
            }
            else if line.contains(" reg.rsp=")
            {
                log.push_str(
                    "[  367.126626] I[  368NFO   [oomd] me.m685ory normal after 15790 ms\r\n\
                     402] WARN   [kernel] klog: reader sta[l  367.312395] NOTICE \
                     [crash-report] CRASH id=led, drecor1d=348 stalle8ddd52_bf8odr4=41bef1 \
                     reg.rsp=0x00004018a2b4ff90\r\n000 ms[\r\n",
                );
            }
            else
            {
                writeln!(log, "{line}\r").unwrap();
            }
        }
        log.push_str(
            "[  367.684469] INFO   [kernel] klog: reader attached again, record=347\r\n\
             [  368.843940] INFO   [kernel] klog: reader attached again, record=348\r\n",
        );
        log
    }

    /// `log` without its one line that holds `text`.
    fn without(log: &str, text: &str) -> String
    {
        assert_eq!(log.matches(text).count(), 1, "{text}");
        log.lines()
            .filter(|l| !l.contains(text))
            .flat_map(|l| [l, "\n"])
            .collect()
    }

    /// `lines` inside a stall span of their own, closed.
    fn spanned(lines: &str) -> String
    {
        format!(
            "[  369.100000] WARN   [kernel] klog: reader stalled, record=400 stalled_for=1001 \
             ms\r\n{lines}[  369.900000] INFO   [kernel] klog: reader attached again, \
             record=400\r\n"
        )
    }

    // Defect caught: a block refused because the kernel's direct write tore a
    // line of it that the console shows.
    #[test]
    fn a_line_torn_inside_a_stall_span_is_a_line_of_its_block()
    {
        let (blocks, _) = read_blocks(&stalled_log());
        // The first tear left the field whole, so its value is read.
        assert_eq!(blocks[0].hex("reg.rcx"), Some(0x4018_a2b4_fd8d));
        assert_eq!(blocks[0].get("reg.rsp"), None);
        assert_eq!(blocks[0].check(), Ok(()));
        let (blocks, taken) = read_blocks(&stalled_log());
        assert_eq!(blocks.len(), 1);
        assert_eq!(taken, [(TORN_ID, 1)]);
    }

    // Defect caught: more lines absent than the log shows torn, or torn lines
    // outside a block's markers, taken for lines of the block.
    #[test]
    fn a_block_lacks_no_more_lines_than_are_torn_in_it()
    {
        // Four of its lines are torn, one of them `reg.rsp`'s.
        let mut log = stalled_log();
        for (absent, checks) in [
            ("bef1 reg.rdx=", Ok(())),
            ("bef1 reg.rbx=", Ok(())),
            ("bef1 reg.rsi=", Ok(())),
            ("bef1 frame.1=", Err(crash_report::Defect::Incomplete)),
        ]
        {
            log = without(&log, absent);
            let (blocks, _) = read_blocks(&log);
            assert_eq!(blocks[0].check(), checks, "{absent}");
        }
        let whole = death(
            &fixture_report(TORN_ID, Fault::Exception { code: 1, aux: 0 }, &[0; 21]),
            "other",
        );
        let outside = spanned("a torn line\r\n") + &without(&whole, "bef1 frame.1=");
        let (blocks, taken) = read_blocks(&(outside + &spanned("another\r\n")));
        assert_eq!(taken, []);
        assert_eq!(blocks[0].check(), Err(crash_report::Defect::Incomplete));
    }

    // Defect caught: a line taken as torn although a later copy gives it whole.
    #[test]
    fn a_torn_line_with_a_whole_copy_is_read()
    {
        let copy = "[  369.000000] NOTICE [crashd] CRASH id=d18dd52b8d44bef1 \
                    reg.rsp=0x00004018a2b4ff90\r\n";
        let (blocks, taken) = read_blocks(&(stalled_log() + copy));
        assert_eq!(taken, []);
        assert_eq!(blocks[0].check(), Ok(()));
        assert_eq!(blocks[0].hex("reg.rsp"), Some(0x4018_a2b4_ff90));
    }

    /// [`stalled_log`] with the line that holds `text` as a report of the stall
    /// breaks it: `head` bytes of it, a kernel line, the rest, and the record of
    /// the reader's next attach.
    fn stalled_log_torn_at(text: &str, head: impl Fn(&str) -> usize) -> String
    {
        let log = stalled_log();
        assert_eq!(log.matches(text).count(), 1);
        let mut out = String::new();
        for line in log.lines()
        {
            if line.contains(text)
            {
                let (before, after) = line.split_at(head(line));
                write!(
                    out,
                    "{before}[  367.700000] WARN   [kernel] klog: reader stalled, record=348 \
                     stalled_for=1500 ms\r\n{after}\n[  367.710000] INFO   [kernel] klog: reader \
                     attached again, record=348\r\n"
                )
                .unwrap();
            }
            else
            {
                writeln!(out, "{line}").unwrap();
            }
        }
        out
    }

    // Defect caught: a marker or a value the console shows whole, dropped
    // because the kernel's line broke the prefix before it: the block without
    // its end or begin marker, or a fixture's block no one finds.
    #[test]
    fn a_marker_or_value_behind_a_broken_prefix_is_read()
    {
        for text in [
            "CRASH-BEGIN",
            "CRASH-END",
            "bef1 kind=",
            "bef1 thread=",
            "bef1 badge=",
        ]
        {
            let log = stalled_log_torn_at(text, |line| line.find("OTICE").unwrap());
            let (blocks, taken) = read_blocks(&log);
            assert_eq!(blocks.len(), 1, "{text}");
            assert_eq!(blocks[0].check(), Ok(()), "{text}");
            assert_eq!(taken, [(TORN_ID, 1)], "{text}");
            assert_eq!(blocks[0].get("kind"), Some("exception"), "{text}");
            assert_eq!(blocks[0].get("thread"), Some("main"), "{text}");
            assert_eq!(blocks[0].get("badge"), Some("42"), "{text}");
        }
    }

    // Defect caught: a damaged value of a key that has one form, read as whole, so
    // the check refuses the complete block as malformed.
    #[test]
    fn a_damaged_value_counts_as_a_torn_line()
    {
        let rsp = stalled_log().replace("reg.rsp=0x", "reg.rsp=l0x");
        let rdx = stalled_log_torn_at("bef1 reg.rdx=", |line| {
            line.find("reg.rdx=0").unwrap() + "reg.rdx=0".len()
        });
        // The stall's report stands before the line, which it no longer ends in.
        let rdx = rdx.replacen(
            "[  366.185738] NOTICE [crash-report] CRASH id=d18dd52b8d44bef1 reg.rdx=",
            "[  367.700000] WARN   [kernel] klog: reader stalled, record=348 \
             stalled_for=1500 ms\r\n\
             [  366.185738] NOTICE [crash-report] CRASH id=d18dd52b8d44bef1 reg.rdx=",
            1,
        );
        for (log, key) in [(rsp, "reg.rsp"), (rdx, "reg.rdx")]
        {
            // The kernel's line end alone cuts the value after its first digit.
            let log = log.replace(
                "reg.rdx=0[  367.700000] WARN   [kernel] klog: reader stalled, record=348 \
                 stalled_for=1500 ms\r\n",
                "reg.rdx=0\r\n",
            );
            let (blocks, _) = read_blocks(&log);
            assert_eq!(blocks[0].check(), Ok(()), "{key}");
            assert_eq!(blocks[0].get(key), None);
        }
    }

    // Defect caught: a crash line whose bytes the kernel's writes spread over
    // several log lines, or that landed in a line of the kernel's shape, or whose
    // value holds the end of a kernel line, lost from its block.
    #[test]
    fn a_line_broken_by_several_kernel_lines_is_a_line_of_its_block()
    {
        let whole = death(
            &fixture_report(TORN_ID, Fault::Exception { code: 1, aux: 0 }, &[0; 21]),
            "other",
        )
        .replace("[2.5] [crashd]", "[  366.185738] NOTICE [crashd]");
        let prefix = "[  366.185738] NOTICE [crashd]";
        let dump = "[  367.700000] WARN   [kernel]   rip=0x0000000000000001\r\n";
        let rdx = format!("{prefix} CRASH id=d18dd52b8d44bef1 reg.rdx=0x0000000000000000\r\n");
        // Over three log lines, over four, and with the end of the kernel's
        // decline line, begun on the line before, in the value.
        let mut torn = vec![
            format!(
                "{prefix} CRA{dump}SH id=d18dd52b{dump}8d44bef1 reg.rdx=0x0000{dump}\
                 000000000000\r\n"
            ),
            format!(
                "{prefix} CRA{dump}SH id=d18dd52b{dump}8d44bef1 reg.r{dump}dx=0x0000{dump}\
                 000000000000\r\n"
            ),
            format!(
                "[  367.700000] WARN   [kernel] fault unhand\r\n{prefix} \
                 CRASH id=d18dd52b8d44bef1 reg.rdx=0x00000000led: tid=3 handler declined, \
                 reason=0x1\r\n00000000\r\n"
            ),
        ]
        .into_iter()
        .map(|line| whole.replace(&rdx, &line))
        .collect::<Vec<_>>();
        // The rest of a line, behind the kernel's stamp and in its line.
        for start in [
            rdx.clone(),
            format!("{prefix} CRASH-BEGIN id="),
            format!("{prefix} CRASH-END id="),
        ]
        {
            let inside = start.replace(
                prefix,
                &format!(
                    "[  366.185738] N{dump}[  367.700100] WARN   [kernel]   rip=0x00OTICE [crashd]"
                ),
            );
            torn.push(whole.replace(&start, &inside));
        }
        for log in torn
        {
            assert_ne!(log, whole);
            let (blocks, _) = read_blocks(&spanned(&log));
            assert_eq!(blocks.len(), 1, "{log}");
            assert_eq!(blocks[0].check(), Ok(()), "{log}");
        }
    }

    /// The bytes of `ours` and `kernels`, each in its own order, in one drawn
    /// with `draw`, which returns a number below its argument; and those of
    /// `kernels` left when `ours` has ended.
    fn merged(ours: &str, kernels: &str, draw: &mut impl FnMut(usize) -> usize)
    -> (String, String)
    {
        let longest = 1 + draw(60);
        let (mut ours, mut kernels) = (ours, kernels);
        let mut merged = String::new();
        while !ours.is_empty()
        {
            let from = if draw(2) == 0
            {
                &mut ours
            }
            else
            {
                &mut kernels
            };
            let (now, later) = from.split_at((1 + draw(longest)).min(from.len()));
            merged.push_str(now);
            *from = later;
        }
        (merged, kernels.to_owned())
    }

    /// Numbers below the argument, drawn from a fixed seed.
    fn drawing() -> impl FnMut(usize) -> usize
    {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        move |below| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            usize::try_from(state >> 33).unwrap() % below
        }
    }

    // Defect caught: a torn line of a block not counted, where no other torn line
    // makes up for it: the block has two lines.
    #[test]
    fn no_order_of_the_writers_bytes_leaves_a_line_uncounted()
    {
        let mut draw = drawing();
        let kernels = [
            "[  367.700000] WARN   [kernel]   rip=0x0000000000000001  cs=0x33\r\n",
            "[  367.691000] WARN   [kernel] fault unhandled: tid=88, reason=0x01\r\n",
        ];
        for round in 0..20_000
        {
            let own = ["crashd", "crash-report", "seat1:crash-report"][draw(3)];
            let line = |text: &str| format!("[  366.185738] NOTICE [{own}] {text}\r\n");
            let id = "id=d18dd52b8d44bef1";
            let fields = line(&format!("CRASH {id} frame.0=0x0000000010001010"))
                + &line(&format!("CRASH {id} frame.1=0x0000000010001040"));
            let kernel: String = (0..=draw(3)).map(|_| kernels[draw(2)]).collect();
            let (torn, left) = merged(&fields, &kernel, &mut draw);
            let log = spanned(&format!(
                "{}{torn}{}{left}\r\n",
                line(&format!("CRASH-BEGIN {id} version=1")),
                line(&format!("CRASH-END {id} lines=2")),
            ));
            let (blocks, _) = read_blocks(&log);
            assert_eq!(blocks.len(), 1, "round {round}: {log}");
            assert_ne!(
                blocks[0].check(),
                Err(crash_report::Defect::Incomplete),
                "round {round}: {log}"
            );
        }
    }

    // Defect caught: a block the console shows whole refused for how the kernel's
    // bytes fell among its lines: alone, as the second copy of a whole one, and as
    // the fixture's. The orders are drawn from a fixed seed; only the markers stay
    // whole.
    #[test]
    fn no_order_of_the_writers_bytes_fails_a_whole_block()
    {
        let direct = "[  367.691000] WARN   [kernel] fault unhandled: tid=88 address=0x40, \
                      handler declined, reason=0x01\r\n\
                      [  367.700000] WARN   [kernel] USERSPACE FAULT: tid=88 cpu=0 cause=#UD\r\n\
                      [  367.700000] WARN   [kernel]   rip=0x0000000000000001 cs=0x33 ss=0x2b\r\n\
                      [  367.700000] WARN   [kernel]   rax=0x0000000000000012 rsp=0x14\r\n"
            .repeat(3);
        let mut draw = drawing();
        for arch in [Arch::X86_64, Arch::Riscv64]
        {
            let regs = vec![7; arch.register_names().len()];
            let log = fixture_reports_of(arch, &regs).replace("[2.5]", "[  366.185738] NOTICE");
            let (begin, rest) = log.split_once("\r\n").unwrap();
            let (fields, rest) = rest.split_at(
                rest.find("[  366.185738] NOTICE [crashd] CRASH-END")
                    .unwrap(),
            );
            let (end, rest) = rest.split_once("\r\n").unwrap();
            let first =
                format!("{begin}\r\n{fields}{end}\r\n").replace("[crashd]", "[crash-report]");
            for round in 0..1000
            {
                let (torn, left) = merged(fields, &direct, &mut draw);
                let torn = spanned(&format!("{begin}\r\n{torn}{end}\r\n{left}\r\n"));
                for log in [
                    format!("[    1.000000] INFO   [crashd] reporting crashes\r\n{torn}{rest}"),
                    format!("{first}{torn}{rest}"),
                ]
                {
                    check_log(&log, CrashReportExpect::Reports)
                        .unwrap_or_else(|e| panic!("{arch:?} round {round}: {e}\n{log}"));
                }
            }
        }
    }

    // Defect caught: a fixture's whole block refused for how userspace's bytes
    // fell among the kernel's decline line and register dump of its thread. The
    // orders are drawn from a fixed seed; only the block's markers stay whole.
    #[test]
    fn no_order_of_the_writers_bytes_in_the_kernels_lines_fails_a_whole_block()
    {
        let mut draw = drawing();
        for arch in [Arch::X86_64, Arch::Riscv64]
        {
            let regs = vec![7; arch.register_names().len()];
            let log = fixture_reports_of(arch, &regs).replace("[2.5]", "[  366.185738] NOTICE");
            let (begin, rest) = log.split_once("\r\n").unwrap();
            let (fields, rest) = rest.split_at(
                rest.find("[  366.185738] NOTICE [crashd] CRASH-END")
                    .unwrap(),
            );
            let (end, rest) = rest.split_once("\r\n").unwrap();
            let (kernels, rest) = rest.split_at(rest.find("[2.6] [logd] reclaim").unwrap());
            for round in 0..2000
            {
                let (torn, left) = merged(fields, kernels, &mut draw);
                let log = format!(
                    "{}{rest}",
                    spanned(&format!("{begin}\r\n{torn}{end}\r\n{left}\r\n"))
                );
                check_log(&log, CrashReportExpect::Reports)
                    .unwrap_or_else(|e| panic!("{arch:?} round {round}: {e}\n{log}"));
            }
        }
    }

    // Defect caught: the exemption of the kernel's lines taken outside a stall
    // span, or where no tear touched a line.
    #[test]
    fn the_kernels_lines_outside_a_stall_span_are_held_against_the_block()
    {
        let mut regs = [0u64; 21];
        regs[RSP] = 0x7fff_f000;
        let log = fixture_reports(&regs);
        let wrong = log.replace("  rsp=0x000000007fff", "  rsp=0x000000006fff");
        let undeclined = log.replace("handler declined", "no handler");
        assert_ne!(wrong, log);
        assert_ne!(undeclined, log);
        let whole = spanned("[  369.200000] INFO   [svctest] a line\r\n");
        for (log, why) in [
            (wrong, "is not the"),
            (undeclined, "no kernel decline line"),
        ]
        {
            for log in [log.clone(), format!("{log}{whole}")]
            {
                let err = check_log(&log, CrashReportExpect::Reports).unwrap_err();
                assert!(format!("{err}").contains(why), "{err}");
            }
        }
    }

    // Defect caught: a cut name of a reporter that has a digit not known as one.
    #[test]
    fn a_name_is_a_reporters_when_the_two_writers_bytes_make_it()
    {
        let reporters = BTreeSet::from(["crash-report", "crashd", "seat1:crash-report"]);
        for name in [
            "crashd",
            "cr367.700000",
            "00000",
            "ke366.185738",
            "ke36rnel",
            "crnel",
            "kershd",
            "seat1:cr367.700000",
            "seat1:cr",
            "seat1:cr0000ash-report",
            "cracs=0x33shd",
            "craWARNshd",
            "crastid=88hd",
            "kerNOTICEnel",
            "keNOT",
        ]
        {
            assert!(may_name_a_reporter(name, &reporters), "{name}");
        }
        for name in [
            "oomd",
            "fatfs#3",
            "terminal",
            "virtio-blk",
            "server:viewd#8",
            "svctest#129",
            "logd",
        ]
        {
            assert!(!may_name_a_reporter(name, &reporters), "{name}");
        }
    }

    // Defect caught: the kernel's register chosen by an `arch` a tear changed.
    #[test]
    fn a_torn_arch_does_not_choose_the_register()
    {
        for arch in [Arch::X86_64, Arch::Riscv64]
        {
            let log = fixture_reports_of(arch, &vec![7; arch.register_names().len()]);
            let line = log.lines().find(|l| l.contains(" arch=")).unwrap();
            let line = format!("{line}\r\n").replace("\r\r", "\r");
            let (cut, last) = line.trim_end().split_at(line.trim_end().len() - 1);
            for torn in [
                format!("{cut}\r\n{last}\r\n"),
                format!("{}00\r\n\r\n", line.trim_end()),
            ]
            {
                let torn = torn.replace("[2.5]", "[  366.185738] NOTICE");
                let log = log.replacen(&line, &spanned(&torn), 1);
                assert!(log.contains(&torn));
                check_log(&log, CrashReportExpect::Reports)
                    .unwrap_or_else(|e| panic!("{torn}: {e}"));
            }
        }
    }

    // Defect caught: a fixture's block with a torn line refused for the value the
    // line held, or not found by it; or one with no torn line passed without it.
    #[test]
    fn a_fixture_report_with_a_torn_line_passes()
    {
        let log = fixture_reports(&[7; 21]);
        check_log(&log, CrashReportExpect::Reports).unwrap();
        let first = log.split_once("CRASH-END").unwrap().0;
        for key in [
            "kind", "thread", "badge", "status", "ip", "addr", "reg.rsp", "frame.0",
        ]
        {
            let line = first
                .split_inclusive('\n')
                .find(|l| l.contains(&format!(" {key}=")))
                .unwrap();
            let torn = spanned("OTICE [crashd] CRASH id=[00ms]\r\n");
            check_log(&log.replacen(line, &torn, 1), CrashReportExpect::Reports)
                .unwrap_or_else(|e| panic!("{key}: {e}"));
            check_log(&log.replacen(line, "", 1), CrashReportExpect::Reports).unwrap_err();
        }
    }

    // Defect caught: a line of the second copy dropped for one of a first copy
    // that no begin marker opens, so the parser reads neither.
    #[test]
    fn a_copy_without_its_begin_marker_takes_no_line_from_the_next()
    {
        let headless = stalled_log().replace("CRASH-BEGIN", "CRASH-BE IN");
        let (blocks, _) = read_blocks(&(headless + &stalled_log()));
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].hex("reg.rcx"), Some(0x4018_a2b4_fd8d));
        assert_eq!(blocks[0].check(), Ok(()));
    }

    // Defect caught: a value the kernel's bytes changed, cut or lengthened, held
    // against a whole copy's; or two whole copies that differ passed.
    #[test]
    fn a_value_of_a_stall_span_disputes_no_whole_copy()
    {
        let head = "[  369.300000] NOTICE [crashd] CRASH id=d18dd52b8d44bef1";
        let dump = "[  369.200000] WARN   [kernel]   rip=0x0000000000000001";
        for lines in [
            format!("{head} thread=main0x2b\r\n\r\n"),
            format!("{head} status=complet\r\n{dump}e  cs=0x33\r\n\r\n"),
            format!("{head} badge=421\r\n\r\n"),
            format!("{head} badge=4\r\n2\r\n"),
            format!("{head} reg.rdx=0x000000\r\n0000000000\r\n"),
            // Cut, with a kernel line's last digits behind it.
            format!("{head} reg.rdx=0x0000000000000001\r\n0000000\r\n"),
        ]
        {
            let (blocks, _) = read_blocks(&(stalled_log() + &spanned(&lines)));
            assert_eq!(blocks[0].check(), Ok(()), "{lines}");
        }
        let other = format!("{head} aux=0x0000000000000001\r\n");
        let (blocks, _) = read_blocks(&(stalled_log() + &other));
        assert_eq!(
            blocks[0].check(),
            Err(crash_report::Defect::Differs("aux".to_string()))
        );
    }

    // Defect caught: a whole line that holds nothing of a report's taken for a
    // torn one, so a block that lost a line passes with nothing torn.
    #[test]
    fn a_whole_line_of_another_kind_is_no_torn_line()
    {
        let whole = death(
            &fixture_report(TORN_ID, Fault::Exception { code: 1, aux: 0 }, &[0; 21]),
            "other",
        )
        .replace("[2.5] [crashd]", "[  366.185738] NOTICE [crashd]");
        let lost = "[  366.185738] NOTICE [crashd] CRASH id=d18dd52b8d44bef1 frame.1=0x0000000010001040\r\n";
        for (line, checks) in [
            (
                "INFO   [oomd] memory normal after 15790 ms",
                Err(crash_report::Defect::Incomplete),
            ),
            (
                "WARN   [crashd] core id=d18dd52b8d44bef1 not written: timed out",
                Err(crash_report::Defect::Incomplete),
            ),
            (
                "INFO   [fatfs#3] a line of its own",
                Err(crash_report::Defect::Incomplete),
            ),
            (
                "INFO   [terminal] a line of its own",
                Err(crash_report::Defect::Incomplete),
            ),
            ("NOTICE [crnel] a word", Ok(())),
            // Its own stamp ends the bracket of the kernel's name, or is in it.
            ("WARN   [ke366.185738] NOTICE [crashd] CRASH id=", Ok(())),
            ("WARN   [ke36rnel]   rip=0x1", Ok(())),
            ("WARN   [kerNOTICEnel]   rip=0x1 [crashd] CRASH id=", Ok(())),
            ("NOTICE [cracs=0x33shd] CRASH id=", Ok(())),
            ("NOTICE [craWARNshd] CRASH id=", Ok(())),
            // The rest of a line whose start completed one of the kernel's.
            ("WARN   [kernel]   rip=0x1crashd] CRASH id=", Ok(())),
            ("WARN   [kershd] CRASH id=", Ok(())),
            ("NOTICE [00] a word", Ok(())),
            ("NOTICE [crashd] CRA", Ok(())),
            ("NOTICE [crashd] 0x0000000000000001  cs=0x33", Ok(())),
            ("NOTICE [cr0000001ashd] CRASH id=", Ok(())),
            ("NOTICE [cr367.700000] WARN   [kernel]   rip=0x1", Ok(())),
        ]
        {
            let log = whole.replace(lost, &spanned(&format!("[  369.200000] {line}\r\n")));
            assert_ne!(log, whole);
            let (blocks, _) = read_blocks(&log);
            assert_eq!(blocks[0].check(), checks, "{line}");
        }
    }

    // Defect caught: a copy whose number the kernel's line end cut short, its
    // prefix whole, disputing the whole copy.
    #[test]
    fn a_number_cut_short_does_not_dispute_a_whole_copy()
    {
        let cut = "[  367.690000] NOTICE [crashd] CRASH id=d18dd52b8d44bef1 badge=4\r\n\
                   [  367.691000] INFO   [kernel] a direct line\r\n2\r\n";
        let attached = "[  368.843940] INFO   [kernel]";
        let log = stalled_log().replace(attached, &format!("{cut}{attached}"));
        assert!(log.contains(cut));
        let (blocks, _) = read_blocks(&log);
        assert_eq!(blocks[0].get("badge"), Some("42"));
        assert_eq!(blocks[0].check(), Ok(()));
    }

    // Defect caught: two damages that leave a word its length, a byte of the
    // kernel's among its digits and its last digit cut, against a whole copy.
    #[test]
    fn a_word_a_tear_changed_at_its_length_does_not_dispute_a_whole_copy()
    {
        let log = stalled_log().replace(
            "reg.rcx=0x00004018a2b4fd8d",
            "reg.rcx=0x000040138a2b4fd8\r\nd",
        );
        assert_ne!(log, stalled_log());
        let copy = "[  369.000000] NOTICE [crashd] CRASH id=d18dd52b8d44bef1 \
                    reg.rcx=0x00004018a2b4fd8d\r\n";
        let (blocks, _) = read_blocks(&(log + copy));
        assert_eq!(blocks[0].hex("reg.rcx"), Some(0x4018_a2b4_fd8d));
        assert_eq!(blocks[0].check(), Ok(()));
    }

    // Defect caught: a value a tear cut short read against a whole copy's, or
    // a marker torn within its own bytes read as one.
    #[test]
    fn a_value_a_tear_changed_does_not_dispute_a_whole_copy()
    {
        // The second copy of the line, its last digit on the next log line.
        let log = stalled_log_torn_at(" reg.rdx=", |line| line.find("OTICE").unwrap()).replacen(
            "OTICE [crash-report] CRASH id=d18dd52b8d44bef1 reg.rdx=",
            "OTICE [crash-report] CRASH id=d18dd52b8d44bef1 badge=4\r\n2\r\n\
             OTICE [crash-report] CRASH id=d18dd52b8d44bef1 reg.rdx=",
            1,
        );
        let (blocks, _) = read_blocks(&log);
        assert_eq!(blocks[0].get("badge"), Some("42"));
        assert_eq!(blocks[0].check(), Ok(()));
        // A marker torn within its own bytes.
        let torn_end = stalled_log_torn_at("CRASH-END", |line| line.find("lines=").unwrap());
        let (blocks, _) = read_blocks(&torn_end);
        assert_eq!(blocks[0].check(), Err(crash_report::Defect::Incomplete));
    }

    // Defect caught: a tear accepted with no stall to explain it, or after a
    // report no record of the next attach closes.
    #[test]
    fn a_line_torn_outside_a_closed_stall_span_fails()
    {
        let open: String = stalled_log()
            .lines()
            .filter(|l| !l.contains("attached again"))
            .flat_map(|l| [l, "\n"])
            .collect();
        let error = check_log(&open, CrashReportExpect::None).unwrap_err();
        assert!(format!("{error:#}").contains("Incomplete"), "{error:#}");
    }
}
