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
//! `whole_lines::torn_in_stalls`). A
//! marker or a field that such a line still ends in whole is read ([`ending`]);
//! any other field line torn there counts as a line of its block whose value is
//! not read ([`take_torn_lines`]). Only a line the console shows counts so, one
//! for each line it is: a line that is absent, or torn anywhere else, still
//! leaves its block incomplete, and so does a marker torn within its own bytes.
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
use crash_report::{BEGIN_TAG, Block, END_TAG, FIELD_TAG, VERSION};

use crate::cli::CrashReportExpect;
use crate::crash_log::reclaimed_names;
use crate::whole_lines::{STALL_REPORT_LINES, torn_in_stalls};

/// The log name of the fixture whose three reports the svctest boot leaves.
const FIXTURE: &str = "crashme";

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

/// The tid of each of the kernel's `fault unhandled` decline lines, by the
/// decline reason it prints.
fn declined_tids(log: &str) -> HashMap<u64, u64>
{
    log.lines()
        .filter_map(|line| {
            let (_, after) = line.split_once(DECLINE_TAG)?;
            let hex: String = after.chars().take_while(char::is_ascii_hexdigit).collect();
            let reason = u64::from_str_radix(&hex, 16).ok()?;
            Some((reason, number_after(line, "tid=")?))
        })
        .collect()
}

/// The decimal number directly after `tag` in `line`.
fn number_after(line: &str, tag: &str) -> Option<u64>
{
    let (_, after) = line.split_once(tag)?;
    let digits: String = after.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

/// The register `name` of the kernel's `USERSPACE FAULT` dump of thread
/// `tid`: the first `<name>=0x…` word in the lines after the dump's header,
/// up to the next header (`report_user_kill`'s register dump, printed for a
/// thread the kernel kills on a declined fault).
fn dumped_register(log: &str, tid: u64, name: &str) -> Option<u64>
{
    let token = format!(" {name}=0x");
    let mut lines = log.lines();
    lines.find(|line| number_after(line, DUMP_TAG) == Some(tid))?;
    for line in lines.take_while(|line| !line.contains(DUMP_TAG))
    {
        if let Some((_, after)) = line.split_once(token.as_str())
        {
            let hex: String = after.chars().take_while(char::is_ascii_hexdigit).collect();
            return u64::from_str_radix(&hex, 16).ok();
        }
    }
    None
}

/// Check one fixture block beyond its format: complete, of the thread
/// `thread`, its walk starting at its instruction pointer, declined with its
/// id, and its stack pointer the one the kernel's dump of the declined thread
/// prints, so the block read the thread that faulted. A `vm` block's `addr`,
/// the fault message's address, must also be the faulting address that dump
/// prints (`cr2` on x86-64, `stval` on RISC-V), so the dump names the access
/// that faulted.
fn check_fixture_block(block: &Block, thread: &str, log: &str) -> Result<()>
{
    let id = block.id;
    if block.get("status") != Some("complete") || block.get("thread") != Some(thread)
    {
        bail!("{FIXTURE}'s block {id:016x} is not a complete report of a `{thread}` thread");
    }
    if block.frames().first().copied() != block.hex("ip")
    {
        bail!("{FIXTURE}'s block {id:016x}: the walk does not start at the instruction pointer");
    }
    let Some(&tid) = declined_tids(log).get(&id)
    else
    {
        bail!("no kernel decline line carries {FIXTURE}'s block id {id:016x}");
    };
    let (sp, fault_addr) = if block.get("arch") == Some("riscv64")
    {
        ("sp", "stval")
    }
    else
    {
        ("rsp", "cr2")
    };
    let reported = block.hex(&format!("reg.{sp}"));
    let dumped = dumped_register(log, tid, sp);
    if reported.is_none() || reported != dumped
    {
        bail!(
            "{FIXTURE}'s block {id:016x}: its {sp} {reported:x?} is not the {dumped:x?} the \
             kernel dumped for the declined thread {tid}"
        );
    }
    if block.get("kind") == Some("vm")
    {
        let reported = block.hex("addr");
        let dumped = dumped_register(log, tid, fault_addr);
        if reported.is_none() || reported != dumped
        {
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
    /// The report blocks, every one checked.
    pub(crate) blocks: usize,
    /// The field lines taken as torn, as `<id> <key>`.
    torn: Vec<String>,
}

impl Summary
{
    /// The note a run's report carries for the lines taken as torn, or `None`.
    pub(crate) fn note(&self) -> Option<String>
    {
        (!self.torn.is_empty()).then(|| {
            format!(
                "{} report line(s) torn by the kernel's direct writes after a stall of its log \
                 reader, their values not read: {}",
                self.torn.len(),
                self.torn.join(", ")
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

/// The marker or field `line` ends in, its value in the form the format gives
/// it; `None` when it ends in none, or shows the end's bytes torn.
///
/// The form does not prove the value whole: the kernel's bytes add to a line's
/// and its line end cuts one short, and a name or a number so changed can still
/// be one.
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
    let whole = crash_report::field_keys(None).iter().any(|k| k == key)
        && crash_report::has_value_form(key, value);
    whole.then_some(Ending { id, what: key })
}

/// Whether `needle`'s bytes occur in `hay` in order, not necessarily
/// together.
fn holds_in_order(hay: &str, needle: &str) -> bool
{
    let mut hay = hay.bytes();
    needle.bytes().all(|want| hay.any(|b| b == want))
}

/// The field of `block` whose line ends in `last`, a torn line, if it is one
/// the block lacks. `before` is the torn lines `last` directly follows, and
/// `copies` the ids of the blocks the log holds a line of more than once.
///
/// The kernel's bytes stand between a torn line's own, which keep their order,
/// so the line of a key is there when `CRASH id=<id> <key>=` can be read in
/// order in the torn lines, and not before the last of them. The bytes show
/// which key in one of three degrees: the key whole behind the block's id, which
/// is then the line's, and no other; the key whole; or the key's bytes in order,
/// which the bytes of a longer key hold too. In the last two the line may be
/// another field's: in a block sent once, not of one already read, so it is one
/// the block lacks; in a block sent again it may be a second copy of any, so it
/// counts only when the block lacks every field it may be.
fn torn_key(block: &Block, copies: &BTreeSet<String>, before: &str, last: &str) -> Option<String>
{
    let run = format!("{before}{last}");
    let absent = block.absent_keys();
    let mut keys = block.keys();
    keys.retain(|key| {
        let needle = format!("{FIELD_TAG} id={:016x} {key}=", block.id);
        holds_in_order(&run, &needle) && !holds_in_order(before, &needle)
    });
    if let Some(key) = keys
        .iter()
        .find(|key| last.contains(&format!("{:016x} {key}=", block.id)))
    {
        return absent.contains(key).then(|| key.clone());
    }
    let (whole, in_order): (Vec<String>, Vec<String>) = keys
        .into_iter()
        .partition(|key| last.contains(&format!(" {key}=")));
    if copies.contains(&format!("{:016x}", block.id))
    {
        let may_be = if whole.is_empty() { in_order } else { whole };
        return may_be
            .iter()
            .all(|key| absent.contains(key))
            .then(|| may_be.first().cloned())?;
    }
    whole
        .into_iter()
        .chain(in_order)
        .find(|key| absent.contains(key))
}

/// Take, in each of `blocks` that lacks field lines its end marker counts,
/// the lines that `torn`, the log's torn lines by number, show; what was
/// taken, as `<id> <key>`. `copies` holds the ids of the blocks the log holds a
/// line of more than once.
///
/// A line may be torn over [`STALL_REPORT_LINES`] log lines that follow each
/// other. A log line ends at the first line end of either writer, so each holds
/// the end of one userspace line at most and is taken for one field at most
/// ([`torn_key`]); one that ends in a whole marker or field ([`ending`]) is
/// read, or repeats one that is, and is taken for none.
fn take_torn_lines(
    blocks: &mut [Block],
    torn: &BTreeMap<usize, &str>,
    copies: &BTreeSet<String>,
) -> Vec<String>
{
    let mut taken = Vec::new();
    for (&number, &last) in torn.iter().filter(|(_, line)| ending(line).is_none())
    {
        let mut before = String::new();
        for back in (1..STALL_REPORT_LINES).rev()
        {
            match number.checked_sub(back).and_then(|n| torn.get(&n))
            {
                Some(line) if ending(line).is_none() => before.push_str(line),
                // The lines further back do not adjoin the last, or belong to
                // a line that has ended.
                _ => before.clear(),
            }
        }
        let found = blocks
            .iter_mut()
            .filter(|block| block.unread().is_some_and(|n| n > 0))
            .find_map(|block| {
                let key = torn_key(block, copies, &before, last)?;
                block.take_torn(&key);
                Some(format!("{:016x} {key}", block.id))
            });
        taken.extend(found);
    }
    taken
}

/// The blocks of `log`, those lines torn inside a stall span taken as the
/// module documentation says, and what was taken.
///
/// What a torn line ends in is read only when no other line gives that marker or
/// field, so a value the tear changed never disputes a whole copy's. A begin
/// marker is read in any case, since it holds nothing that can differ and the
/// field lines after it are read by it.
fn read_blocks(log: &str) -> (Vec<Block>, Vec<String>)
{
    let numbers = torn_in_stalls(log);
    let torn: BTreeMap<usize, &str> = (1usize..)
        .zip(log.lines())
        .filter(|(number, _)| numbers.binary_search(number).is_ok())
        .collect();
    let mut read = BTreeSet::new();
    let mut copies = BTreeSet::new();
    let mut take = |end: &Ending<'_>| {
        let new = read.insert((end.id.to_string(), end.what.to_string()));
        if !new
        {
            copies.insert(end.id.to_string());
        }
        new
    };
    for (number, line) in (1usize..).zip(log.lines())
    {
        if !torn.contains_key(&number)
            && let Some(end) = ending(line)
        {
            take(&end);
        }
    }
    let mut readable = String::new();
    for (number, line) in (1usize..).zip(log.lines())
    {
        let reads = !torn.contains_key(&number)
            || ending(line).is_some_and(|end| take(&end) || end.what == BEGIN_TAG);
        if reads
        {
            readable.push_str(line);
            readable.push('\n');
        }
    }
    let mut blocks = crash_report::parse(&readable);
    let taken = take_torn_lines(&mut blocks, &torn, &copies);
    (blocks, taken)
}

/// Check one boot's serial log against `expect`; what it holds, every block
/// checked.
pub(crate) fn check_log(log: &str, expect: CrashReportExpect) -> Result<Summary>
{
    let (blocks, torn) = read_blocks(log);
    for block in &blocks
    {
        block
            .check()
            .map_err(|defect| crate::error::err!("block {:016x}: {defect:?}", block.id))?;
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
            let names = reclaimed_names(log);
            for (kind, thread) in FIXTURE_BLOCKS
            {
                let block = blocks
                    .iter()
                    .find(|b| {
                        b.get("kind") == Some(kind)
                            && b.get("thread") == Some(thread)
                            && b.get("badge")
                                .and_then(|badge| badge.parse::<u64>().ok())
                                .and_then(|badge| names.get(&badge))
                                .is_some_and(|name| name == FIXTURE)
                    })
                    .with_context(|| {
                        format!("no `{kind}` report block of a `{thread}` thread of {FIXTURE}")
                    })?;
                check_fixture_block(block, thread, log)?;
            }
        }
    }
    Ok(Summary {
        blocks: blocks.len(),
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
        let cr2 = match report.fault
        {
            Fault::Vm { addr, .. } => addr,
            Fault::Exception { .. } => 0,
        };
        write!(
            log,
            "[    2.400000] WARN   [kernel] USERSPACE FAULT: tid={tid} cpu=0 cause=#UD (vec=6 \
             err=0x0)\n[    2.400000] WARN   [kernel]   rip=0x1  cr2={cr2:#018x}  fs_base=0x0\n\
             [    2.400000] WARN   [kernel]   rsi=0x0000000000000000  rbp=0x0  rsp={:#018x}\n",
            report.regs.get(RSP).copied().unwrap_or(0)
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
        let vm = fixture_report(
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
                torn: Vec::new()
            }
        );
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

    /// [`stalled_log`] without the line that holds `text`.
    fn stalled_log_without(text: &str) -> String
    {
        let log = stalled_log();
        assert_eq!(log.matches(text).count(), 1);
        log.lines()
            .filter(|l| !l.contains(text))
            .flat_map(|l| [l, "\n"])
            .collect()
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
        assert_eq!(taken, ["d18dd52b8d44bef1 reg.rsp"]);
    }

    // Defect caught: a torn line that stands in for one that is absent, the
    // block's own or, with the torn line another sender's, a line of no copy.
    #[test]
    fn a_torn_line_covers_no_absent_line()
    {
        for absent in [" reg.rdx=", " reg.rcx=", " frame.1="]
        {
            let (blocks, _) = read_blocks(&stalled_log_without(absent));
            assert_eq!(
                blocks[0].check(),
                Err(crash_report::Defect::Incomplete),
                "{absent}"
            );
        }
        let (blocks, taken) = read_blocks(&stalled_log_without(" reg.rsp="));
        assert_eq!(taken, [""; 0]);
        assert_eq!(blocks[0].check(), Err(crash_report::Defect::Incomplete));
    }

    // Defect caught: a torn copy of a line the block holds whole, counted for
    // another line that is absent.
    #[test]
    fn a_torn_copy_of_a_line_read_whole_covers_no_absent_line()
    {
        let copy = "[  369.000000] NOTICE [crashd] CRASH id=d18dd52b8d44bef1 \
                    reg.rsp=0x00004018a2b4ff90\r\n";
        let whole = stalled_log() + copy;
        let (blocks, taken) = read_blocks(&whole);
        assert_eq!(taken, [""; 0]);
        assert_eq!(blocks[0].check(), Ok(()));
        let (blocks, _) = read_blocks(&(stalled_log_without(" reg.rdx=") + copy));
        assert_eq!(blocks[0].check(), Err(crash_report::Defect::Incomplete));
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
            assert_eq!(taken, ["d18dd52b8d44bef1 reg.rsp"], "{text}");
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
            let (blocks, taken) = read_blocks(&log);
            assert_eq!(blocks[0].check(), Ok(()), "{key}");
            assert_eq!(blocks[0].get(key), None);
            assert!(
                taken.contains(&format!("d18dd52b8d44bef1 {key}")),
                "{taken:?}"
            );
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

    // Defect caught: a torn copy of one field counted for another field that is
    // absent, whose key its bytes hold too: `frame.10` for `frame.1`.
    #[test]
    fn a_torn_copy_of_a_longer_key_covers_no_absent_line()
    {
        let regs = [0u64; 21];
        let frames: Vec<u64> = (0..12).map(|n| IMAGE.text_start + n).collect();
        let mut report = fixture_report(TORN_ID, Fault::Exception { code: 1, aux: 0 }, &regs);
        report.frames = &frames;
        let log = death(&report, "other");
        let copy = log.lines().find(|l| l.contains(" frame.10=")).unwrap();
        let stall = "[  366.100000] WARN   [kernel] klog: reader stalled, record=1 \
                     stalled_for=1001 ms\r\n";
        let attached = "[  367.900000] INFO   [kernel] klog: reader attached again, record=1\r\n";
        let without: String = log
            .lines()
            .filter(|l| !l.contains(" frame.1="))
            .flat_map(|l| [l, "\n"])
            .collect();
        // Torn behind the key, and within it: the second copy of a line, among
        // others of its copy.
        for tail in ["frame.10=0x00", "frame.1"]
        {
            let head = copy.split_once("frame.10=").unwrap().0;
            let begin = log.lines().find(|l| l.contains("CRASH-BEGIN")).unwrap();
            let torn = format!("{begin}\n{head}{tail}{stall}0=0x0000\r\n{attached}");
            let (blocks, taken) = read_blocks(&format!("{without}{torn}"));
            assert_eq!(taken, [""; 0], "{tail}");
            assert_eq!(
                blocks[0].check(),
                Err(crash_report::Defect::Incomplete),
                "{tail}"
            );
            let (blocks, _) = read_blocks(&format!("{log}{torn}"));
            assert_eq!(blocks[0].check(), Ok(()), "{tail}");
        }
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
