// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/crash-report/src/tests.rs

//! Host tests of the emitter, the parser, and the walk.

extern crate std;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;
use std::format;

use super::*;

const IMAGE: Image = Image {
    load_bias: 0x7f00_0000_0000,
    text_start: 0x7f00_0000_1000,
    text_end: 0x7f00_0000_9000,
};

/// The block `report` emits, each line prefixed as logd prints it.
fn logged(report: &Report<'_>) -> String
{
    let mut log = String::new();
    report.emit(|line| writeln!(log, "[crashd] {line}").unwrap());
    log
}

fn main_vm_report<'a>(regs: &'a [u64], code: &'a [u8], frames: &'a [u64]) -> Report<'a>
{
    Report {
        id: 0x0123_4567_89ab_cdef,
        badge: 4_242_424_242,
        arch: Arch::X86_64,
        thread: Thread::Main,
        status: Status::Complete,
        fault: Fault::Vm {
            access: Access::Write,
            addr: 0,
            pager_reason: Some(3),
        },
        ip: 0x7f00_0000_1234,
        image: Some(IMAGE),
        regs,
        code,
        frames,
    }
}

// Defect caught: a block longer than `MAX_LINES`, whose head logd would drop
// from the slot it is in, so the slot's history no longer holds the block;
// a field or a register added to the block without `MAX_LINES` growing.
#[test]
fn the_longest_block_is_max_lines_long_and_no_block_is_longer()
{
    let frames: Vec<u64> = (0..u64::try_from(MAX_FRAMES).unwrap() + 4).collect();
    let code = [0u8; MAX_CODE_BYTES + 4];
    let mut longest = 0;
    for arch in [Arch::X86_64, Arch::Riscv64]
    {
        let regs: Vec<u64> = (0..u64::try_from(arch.register_names().len()).unwrap()).collect();
        let faults = [
            Fault::Vm {
                access: Access::Write,
                addr: 0,
                pager_reason: Some(3),
            },
            Fault::Exception { code: 0, aux: 0 },
        ];
        for fault in faults
        {
            let report = Report {
                arch,
                fault,
                ..main_vm_report(&regs, &code, &frames)
            };
            let lines = report.emit(|_| {});
            assert!(lines <= MAX_LINES, "{arch:?} {fault:?}: {lines} lines");
            longest = longest.max(lines);
        }
    }
    assert_eq!(longest, MAX_LINES, "no block reaches MAX_LINES");
}

#[test]
fn a_complete_main_thread_report_round_trips_and_passes_the_check()
{
    let regs: Vec<u64> = (0..21).collect();
    let code = [0xc7, 0x04, 0x25, 0, 0, 0, 0];
    let frames = [0x7f00_0000_1234, 0x7f00_0000_2000];
    let report = main_vm_report(&regs, &code, &frames);
    let mut emitted = 0;
    let mut log = String::new();
    emitted += report.emit(|line| writeln!(log, "[crashd] {line}").unwrap());

    let blocks = parse(&log);
    assert_eq!(blocks.len(), 1);
    let block = &blocks[0];
    assert_eq!(block.check(), Ok(()));
    assert_eq!(emitted, block.fields().len() + 2);
    assert_eq!(block.id, 0x0123_4567_89ab_cdef);
    assert_eq!(block.version, VERSION);
    assert_eq!(block.get("badge"), Some("4242424242"));
    assert_eq!(block.get("access"), Some("write"));
    assert_eq!(block.hex("addr"), Some(0));
    assert_eq!(block.hex("pager_reason"), Some(3));
    assert_eq!(block.hex("load_bias"), Some(IMAGE.load_bias));
    assert_eq!(
        block.get("text"),
        Some("0x00007f0000001000-0x00007f0000009000")
    );
    assert_eq!(block.hex("reg.rax"), Some(0));
    assert_eq!(block.hex("reg.fs_base"), Some(20));
    assert_eq!(block.get("code"), Some("c7042500000000"));
    assert_eq!(block.frames(), frames);
}

// Defect caught: a block missed once its lines carry the console's full prefix,
// the stamp and a level's tag ahead of `[crashd] `, at a level other than info
// (crashd logs the block at notice; services/crashd/docs/block-format.md
// § Lines).
#[test]
fn a_block_under_the_console_prefix_at_any_level_is_read()
{
    let regs: Vec<u64> = (0..21).collect();
    let report = main_vm_report(&regs, &[0x90], &[0x7f00_0000_1234]);
    let plain = parse(&logged(&report));
    for tag in ["NOTICE", "WARN  ", "INFO  "]
    {
        let mut log = String::new();
        report.emit(|line| writeln!(log, "[    6.308457] {tag} [crashd] {line}").unwrap());
        let blocks = parse(&log);
        assert_eq!(blocks, plain, "{tag}");
        assert_eq!(blocks[0].check(), Ok(()), "{tag}");
    }
}

#[test]
fn an_exception_report_names_its_class_and_aux_word()
{
    let regs: Vec<u64> = (0..35).collect();
    let report = Report {
        id: 7,
        badge: 9,
        arch: Arch::Riscv64,
        thread: Thread::Main,
        status: Status::Complete,
        fault: Fault::Exception {
            code: syscall_abi::FAULT_EXC_ILLEGAL_INSTRUCTION,
            aux: 0xdead,
        },
        ip: IMAGE.text_start,
        image: Some(IMAGE),
        regs: &regs,
        code: &[0, 0, 0, 0],
        frames: &[IMAGE.text_start],
    };
    let blocks = parse(&logged(&report));
    assert_eq!(blocks[0].check(), Ok(()));
    assert_eq!(blocks[0].get("kind"), Some("exception"));
    assert_eq!(blocks[0].get("exception"), Some("illegal-instruction"));
    assert_eq!(blocks[0].hex("aux"), Some(0xdead));
    assert_eq!(blocks[0].hex("reg.sstatus"), Some(34));
    assert_eq!(blocks[0].get("pager_reason"), None);
}

#[test]
fn an_unidentified_thread_report_passes_without_registers_or_frames()
{
    let mut report = main_vm_report(&[], &[0x90], &[]);
    report.thread = Thread::Unidentified;
    let blocks = parse(&logged(&report));
    assert_eq!(blocks[0].check(), Ok(()));
    assert_eq!(blocks[0].get("reg.rax"), None);
    assert_eq!(blocks[0].get("walk"), None);
}

#[test]
fn a_spawned_thread_report_carries_registers_and_fails_without_them()
{
    let regs = [5u64; 21];
    let mut report = main_vm_report(&regs, &[0x90], &[0x1000]);
    report.thread = Thread::Spawned;
    let blocks = parse(&logged(&report));
    assert_eq!(blocks[0].check(), Ok(()));
    assert_eq!(blocks[0].get("thread"), Some("spawned"));
    assert_eq!(blocks[0].hex("reg.rax"), Some(5));

    let mut bare = main_vm_report(&[], &[0x90], &[]);
    bare.thread = Thread::Spawned;
    assert_eq!(
        parse(&logged(&bare))[0].check(),
        Err(Defect::Missing("reg.rax".into()))
    );
}

#[test]
fn a_thread_value_the_reader_does_not_know_requires_no_registers()
{
    let mut report = main_vm_report(&[], &[0x90], &[]);
    report.thread = Thread::Unidentified;
    let log = logged(&report).replace("thread=unidentified", "thread=later-kind");
    let blocks = parse(&log);
    assert_eq!(blocks[0].get("thread"), Some("later-kind"));
    assert_eq!(blocks[0].check(), Ok(()));
}

/// `log` without the field lines whose key `drop` selects, its end marker
/// counting the field lines left.
fn without(log: &str, drop: impl Fn(&str) -> bool) -> String
{
    let kept: Vec<&str> = log
        .lines()
        .filter(|line| {
            line.split_once("CRASH id=")
                .and_then(|(_, rest)| rest.split_once(' '))
                .and_then(|(_, field)| field.split_once('='))
                .is_none_or(|(key, _)| !drop(key))
        })
        .collect();
    let fields = kept
        .iter()
        .filter(|line| line.contains("CRASH id="))
        .count();
    kept.iter()
        .map(|line| match line.find("lines=")
        {
            Some(at) if line.contains("CRASH-END") =>
            {
                format!("{}lines={fields}\n", &line[..at])
            }
            _ => format!("{line}\n"),
        })
        .collect()
}

/// The complete main-thread block of a `fault`, with a register file and a
/// walk, as logged; it passes the check.
fn complete_main_log(fault: Fault) -> String
{
    let regs: Vec<u64> = (0..21).collect();
    let frames = [0x7f00_0000_1234];
    let mut report = main_vm_report(&regs, &[0x90], &frames);
    report.fault = fault;
    let log = logged(&report);
    assert_eq!(parse(&log)[0].check(), Ok(()));
    log
}

#[test]
fn a_status_value_the_reader_does_not_know_requires_only_the_fault_message_fields()
{
    let mut report = main_vm_report(&[], &[], &[]);
    report.status = Status::Unattached;
    report.image = None;
    let log = logged(&report).replace("status=unattached", "status=later-status");
    let blocks = parse(&log);
    assert_eq!(blocks[0].get("status"), Some("later-status"));
    assert_eq!(blocks[0].check(), Ok(()));

    // The fault message's fields are still required.
    let log = without(&log, |key| key == "ip");
    assert_eq!(parse(&log)[0].check(), Err(Defect::Missing("ip".into())));
}

#[test]
fn a_kind_value_the_reader_does_not_know_requires_neither_kinds_fields()
{
    let log = complete_main_log(main_vm_report(&[], &[], &[]).fault);
    let log = without(&log, |key| {
        matches!(key, "access" | "addr" | "pager_reason")
    })
    .replace("kind=vm", "kind=later-kind");
    let blocks = parse(&log);
    assert_eq!(blocks[0].get("kind"), Some("later-kind"));
    assert_eq!(blocks[0].check(), Ok(()));
}

#[test]
fn an_access_exception_or_walk_value_the_reader_does_not_know_is_only_required_present()
{
    let vm = complete_main_log(main_vm_report(&[], &[], &[]).fault);
    let exception = complete_main_log(Fault::Exception {
        code: syscall_abi::FAULT_EXC_ILLEGAL_INSTRUCTION,
        aux: 0,
    });
    let cases = [
        (vm.replace("access=write", "access=later-access"), "access"),
        (
            exception.replace("exception=illegal-instruction", "exception=later-class"),
            "exception",
        ),
        (vm.replace("walk=scan", "walk=later-walk"), "walk"),
    ];
    for (log, key) in cases
    {
        let blocks = parse(&log);
        assert!(
            blocks[0].get(key).is_some_and(|v| v.starts_with("later-")),
            "{log}"
        );
        assert_eq!(blocks[0].check(), Ok(()), "{key}");
        assert_eq!(
            parse(&without(&log, |k| k == key))[0].check(),
            Err(Defect::Missing(key.into()))
        );
    }
}

#[test]
fn an_arch_value_the_reader_does_not_know_requires_no_registers()
{
    let log = complete_main_log(main_vm_report(&[], &[], &[]).fault);
    let log =
        without(&log, |key| key.starts_with("reg.")).replace("arch=x86_64", "arch=later-arch");
    let blocks = parse(&log);
    assert_eq!(blocks[0].get("arch"), Some("later-arch"));
    assert_eq!(blocks[0].check(), Ok(()));
    // The walk is still required of a main thread's complete block.
    assert_eq!(
        parse(&without(&log, |key| key == "frame.0"))[0].check(),
        Err(Defect::Missing("frame.0".into()))
    );
}

#[test]
fn an_unattached_report_needs_only_the_fault_message_fields()
{
    let mut report = main_vm_report(&[], &[], &[]);
    report.status = Status::Unattached;
    report.image = None;
    let blocks = parse(&logged(&report));
    assert_eq!(blocks[0].check(), Ok(()));
    assert_eq!(blocks[0].get("load_bias"), None);
}

#[test]
fn a_register_file_of_the_wrong_length_is_not_emitted_and_fails_the_check()
{
    let regs = [1u64; 20];
    let report = main_vm_report(&regs, &[0x90], &[1]);
    let blocks = parse(&logged(&report));
    assert_eq!(blocks[0].get("reg.rax"), None);
    assert_eq!(blocks[0].check(), Err(Defect::Missing("reg.rax".into())));
}

#[test]
fn code_bytes_and_frames_are_capped()
{
    let regs = [0u64; 21];
    let code = [0xaa; 40];
    let frames: Vec<u64> = (0..100).collect();
    let report = main_vm_report(&regs, &code, &frames);
    let blocks = parse(&logged(&report));
    assert_eq!(
        blocks[0].get("code").map(str::len),
        Some(MAX_CODE_BYTES * 2)
    );
    assert_eq!(blocks[0].frames().len(), MAX_FRAMES);
}

#[test]
fn a_block_without_its_end_marker_or_with_a_wrong_count_is_incomplete()
{
    let report = main_vm_report(&[], &[], &[]);
    let log = logged(&report);
    let truncated: String =
        log.lines()
            .filter(|l| !l.contains(END_TAG))
            .fold(String::new(), |mut acc, l| {
                writeln!(acc, "{l}").unwrap();
                acc
            });
    assert_eq!(parse(&truncated)[0].check(), Err(Defect::Incomplete));

    let dropped_field: String =
        log.lines()
            .filter(|l| !l.contains(" ip="))
            .fold(String::new(), |mut acc, l| {
                writeln!(acc, "{l}").unwrap();
                acc
            });
    assert_eq!(parse(&dropped_field)[0].check(), Err(Defect::Incomplete));
}

#[test]
fn interleaved_blocks_and_other_lines_are_separated_by_id()
{
    let mut first = main_vm_report(&[], &[], &[]);
    first.thread = Thread::Unidentified;
    let mut second = main_vm_report(&[], &[], &[]);
    second.thread = Thread::Unidentified;
    second.id = 0xfeed;
    second.badge = 1;
    let a: Vec<String> = logged(&first).lines().map(String::from).collect();
    let b: Vec<String> = logged(&second).lines().map(String::from).collect();
    let mut log = String::from("[logd] reclaim: badge=1 exit_reason=0x100e name=x\n");
    for (x, y) in a.iter().zip(b.iter())
    {
        writeln!(log, "{x}\nUSERSPACE FAULT: noise CRASH\n{y}").unwrap();
    }
    for rest in a.iter().skip(b.len()).chain(b.iter().skip(a.len()))
    {
        writeln!(log, "{rest}").unwrap();
    }
    let blocks = parse(&log);
    assert_eq!(blocks.len(), 2);
    assert_eq!(blocks[0].check(), Ok(()));
    assert_eq!(blocks[1].check(), Ok(()));
    assert_eq!(blocks[1].get("badge"), Some("1"));
}

#[test]
fn a_field_line_written_twice_counts_once()
{
    let report = main_vm_report(&[], &[], &[]);
    let mut log = String::new();
    for line in logged(&report).lines()
    {
        log.push_str(line);
        log.push('\n');
        if line.contains(" status=")
        {
            log.push_str(line);
            log.push('\n');
        }
    }
    let mut block = parse(&log).remove(0);
    assert!(block.is_complete());
    assert_eq!(
        block.fields().iter().filter(|(k, _)| k == "status").count(),
        1
    );
    // A repeated key with another value is a difference, not the same line.
    log = log.replacen("status=complete", "status=timeout", 1);
    block = parse(&log).remove(0);
    assert!(!block.is_complete());
    assert_eq!(block.check(), Err(Defect::Differs("status".into())));
}

/// The lines of `log` that `keep` selects, its end marker as it is.
fn only(log: &str, keep: impl Fn(&str) -> bool) -> String
{
    log.lines()
        .filter(|line| keep(line))
        .flat_map(|line| [line, "\n"])
        .collect()
}

/// The log of a block sent twice: the lines of its first copy that `first`
/// keeps, then those of its second that `second` keeps.
fn sent_twice(first: impl Fn(&str) -> bool, second: impl Fn(&str) -> bool) -> String
{
    let log = complete_main_log(Fault::Exception { code: 1, aux: 0 });
    only(&log, first) + &only(&log, second)
}

// Defect caught: a block sent again after the log that took its first lines
// died, read as two blocks of which neither is complete.
#[test]
fn the_copies_of_a_block_sent_twice_read_as_one_block()
{
    let head = |l: &str| !l.contains(" frame.") && !l.contains(END_TAG);
    for log in [
        sent_twice(head, |_| true),
        sent_twice(|_| true, |_| true),
        // The second copy's begin marker is lost, and each copy lacks lines
        // the other holds.
        sent_twice(head, |l| !l.contains(BEGIN_TAG) && !l.contains(" reg.")),
    ]
    {
        let blocks = parse(&log);
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].check(), Ok(()));
    }
}

// Defect caught: two copies that both lack a line, or that disagree, passing as
// one whole block.
#[test]
fn copies_that_lack_the_same_line_or_disagree_fail_the_check()
{
    let but_rsp = |l: &str| !l.contains(" reg.rsp=");
    let block = parse(&sent_twice(but_rsp, but_rsp)).remove(0);
    assert_eq!(block.unread(), Some(1));
    assert_eq!(block.check(), Err(Defect::Incomplete));

    let log = sent_twice(|_| true, |_| true);
    let differing = |from: &str, to: &str| {
        let at = log.rfind(from).unwrap();
        let mut log = log.clone();
        log.replace_range(at..at + from.len(), to);
        parse(&log).remove(0).check()
    };
    assert_eq!(
        differing("version=1", "version=77"),
        Err(Defect::Differs("version".into()))
    );
    assert_eq!(
        differing("lines=", "lines=9"),
        Err(Defect::Differs("lines".into()))
    );
    assert_eq!(
        differing("reg.rsp=0x", "reg.rsp=0x9"),
        Err(Defect::Differs("reg.rsp".into()))
    );
}

// Defect caught: a block whose torn lines a reader saw refused for the values it
// cannot read; and more lines absent, or more required fields, than were torn.
#[test]
fn as_many_lines_may_be_absent_as_were_taken_as_torn()
{
    let log = complete_main_log(Fault::Exception { code: 1, aux: 0 });
    for key in [
        "badge", "status", "kind", "ip", "text", "reg.rsp", "frame.0",
    ]
    {
        let line = format!(" {key}=");
        let mut block = parse(&only(&log, |l| !l.contains(&line))).remove(0);
        assert_eq!(block.check(), Err(Defect::Incomplete), "{key}");
        block.take_torn(1);
        assert_eq!(block.check(), Ok(()), "{key}");
        assert_eq!((block.get(key), block.may_lack()), (None, 1));

        let two = only(&log, |l| !l.contains(&line) && !l.contains(" code="));
        let mut block = parse(&two).remove(0);
        block.take_torn(1);
        assert_eq!(block.check(), Err(Defect::Incomplete), "{key}");
    }
    // A field the emitter left out is not one the torn line held.
    let short = only(&log, |l| {
        !l.contains(" reg.rsp=") && !l.contains(" reg.rdx=")
    });
    let lines = short.matches("CRASH id=").count();
    let count = log.split_once("lines=").unwrap().1.trim();
    let short = short.replace(&format!("lines={count}"), &format!("lines={}", lines + 1));
    let mut block = parse(&short).remove(0);
    block.take_torn(1);
    assert_eq!(block.check(), Err(Defect::Missing("reg.rsp".into())));
}

// Defect caught: a block given up partway refused for the lines never sent; or
// one that lost a line before its last, or holds a malformed value, passed for
// such a block, wherever it ends.
#[test]
fn a_block_given_up_partway_holds_its_first_lines_each_well_formed()
{
    const FRAMES: [u64; 3] = [0x1000, 0x1008, 0x1010];
    for arch in [Arch::X86_64, Arch::Riscv64]
    {
        let regs = [7u64; MAX_REGISTERS];
        let regs = &regs[..arch.register_names().len()];
        let mut vm = main_vm_report(regs, &[0x90], &FRAMES);
        vm.arch = arch;
        vm.fault = Fault::Vm {
            access: Access::Write,
            addr: 0x40,
            pager_reason: Some(3),
        };
        let mut exception = main_vm_report(regs, &[0x90], &FRAMES);
        exception.arch = arch;
        exception.fault = Fault::Exception { code: 1, aux: 0 };
        for log in [logged(&vm), logged(&exception)]
        {
            assert_eq!(parse(&log)[0].check(), Ok(()));
            let lines: Vec<&str> = log.lines().collect();
            let ends = lines.len() - 1;
            for to in 1..=ends
            {
                let held = &lines[..to];
                let block = parse(&held.join("\n")).remove(0);
                assert_eq!(block.check(), Err(Defect::Incomplete), "{to}");
                assert_eq!(block.check_cut(), Ok(()), "{to}");
                for (at, (key, value)) in (1..).zip(block.fields())
                {
                    let mut bad = held.to_vec();
                    let line = held[at].replace(&format!("={value}"), &format!("=y {value}"));
                    bad[at] = &line;
                    assert_eq!(
                        parse(&bad.join("\n"))[0].check_cut(),
                        Err(Defect::Malformed(key.clone())),
                        "{to}"
                    );

                    let mut without_it = held.to_vec();
                    without_it.remove(at);
                    let mut block = parse(&without_it.join("\n")).remove(0);
                    let is_last = at + 1 == to;
                    let checks = if is_last || matches!(key.as_str(), "pager_reason" | "code")
                    {
                        Ok(())
                    }
                    else
                    {
                        Err(Defect::Missing(key.clone()))
                    };
                    assert_eq!(block.check_cut(), checks, "{key} {to}");
                    block.take_torn(1);
                    assert_eq!(block.check_cut(), Ok(()), "{key} {to}");
                }
            }
            // With its end marker it was sent to the end, whole or not.
            let block = parse(&only(&log, |l| !l.contains(" ip="))).remove(0);
            assert_eq!(block.check_cut(), Err(Defect::Incomplete));
            let differs = lines[..ends].join("\n") + "\n" + &lines[1].replace("badge=", "badge=9");
            assert_eq!(
                parse(&differs)[0].check_cut(),
                Err(Defect::Differs("badge".into()))
            );
        }
    }
}

// Defect caught: a line that may be damaged read against a whole one, or past
// the lines the block lacks.
#[test]
fn a_doubtful_line_is_read_only_where_the_block_lacks_one()
{
    let log = complete_main_log(Fault::Exception { code: 1, aux: 0 });
    let id = "CRASH id=0123456789abcdef";
    let mut whole = parse(&log).remove(0);
    let ip = String::from(whole.get("ip").unwrap());
    assert!(whole.read_absent(&format!("{id} ip={ip}")));
    assert!(!whole.read_absent(&format!("{id} ip=0x0000000000000001")));
    assert!(!whole.read_absent(&format!("{id} frame.31=0x0000000000000001")));
    assert!(!whole.read_absent("CRASH id=0000000000000001 frame.31=0x0000000000000001"));
    assert_eq!(whole, parse(&log).remove(0));

    let mut lacking = parse(&only(&log, |l| !l.contains(" frame.0="))).remove(0);
    // Its key damaged: the count holds, and the field it was is not required.
    assert!(lacking.read_absent(&format!("{id} frame.30={ip}")));
    assert_eq!(lacking.check(), Ok(()));

    let mut open = parse(&only(&log, |l| !l.contains("CRASH-END"))).remove(0);
    let end = log.lines().find(|l| l.contains("CRASH-END")).unwrap();
    assert!(open.read_absent(end));
    assert_eq!(open.check(), Ok(()));
}

// Defect caught: a key whose value the emitter writes in another form than the
// one `is_field` gives it, so a reader takes a whole line as torn, or a
// damaged value of a key, which the check then refuses, as whole.
#[test]
fn every_value_a_report_emits_has_the_form_of_its_key_and_a_damaged_one_has_not()
{
    let frames: Vec<u64> = (0..u64::try_from(MAX_FRAMES).unwrap()).collect();
    for arch in [Arch::X86_64, Arch::Riscv64]
    {
        let regs: Vec<u64> = (0..u64::try_from(arch.register_names().len()).unwrap()).collect();
        for fault in [
            Fault::Vm {
                access: Access::Write,
                addr: 0,
                pager_reason: Some(3),
            },
            Fault::Exception { code: 0, aux: 0 },
        ]
        {
            let report = Report {
                arch,
                fault,
                ..main_vm_report(&regs, &[0x90, 0xc3], &frames)
            };
            let block = parse(&logged(&report)).remove(0);
            for (key, value) in block.fields()
            {
                assert!(is_field(key, value), "{key}={value}");
                if value.starts_with("0x")
                {
                    for damaged in [&format!("l{value}"), &value[..value.len() - 1], "0", ""]
                    {
                        assert!(!is_field(key, damaged), "{key}={damaged}");
                    }
                }
            }
        }
    }
    for damaged in ["", "4l2", "+42", "18446744073709551616"]
    {
        assert!(!is_field("badge", damaged), "{damaged}");
    }
    for key in ["", "reg.", "reg.r1", "frame.32", "frame.01", "ipp"]
    {
        assert!(!is_field(key, "0x0000000000000000"), "{key}");
    }
    assert!(!is_field("kind", "v[  12.5"));
    assert!(!is_field("code", "90c"));
}

#[test]
fn a_malformed_value_is_refused_by_name()
{
    let report = main_vm_report(&[], &[], &[]);
    let log = logged(&report).replace("addr=0x", "addr=zz");
    assert_eq!(
        parse(&log)[0].check(),
        Err(Defect::Malformed("addr".into()))
    );
}

#[test]
fn the_access_word_names_a_fetch_before_a_write_before_a_read()
{
    use syscall_abi::{
        FAULT_ACCESS_EXEC, FAULT_ACCESS_PRESENT, FAULT_ACCESS_READ, FAULT_ACCESS_WRITE,
    };
    assert_eq!(
        Access::from_flags(FAULT_ACCESS_READ | FAULT_ACCESS_EXEC),
        Access::Fetch
    );
    assert_eq!(
        Access::from_flags(FAULT_ACCESS_WRITE | FAULT_ACCESS_PRESENT),
        Access::Write
    );
    assert_eq!(Access::from_flags(FAULT_ACCESS_READ), Access::Read);
    assert_eq!(Access::from_flags(0), Access::Read);
}

#[test]
fn an_unrecognized_exception_code_is_the_unknown_class()
{
    assert_eq!(
        exception_name(syscall_abi::FAULT_EXC_PROTECTION),
        "protection"
    );
    assert_eq!(
        exception_name(syscall_abi::FAULT_EXC_RUN_LIMIT),
        "run-limit"
    );
    assert_eq!(
        exception_name(syscall_abi::FAULT_EXC_RUN_LIMIT + 1),
        "unknown"
    );
}

#[test]
fn the_scan_keeps_aligned_words_inside_text_in_stack_order_up_to_its_limit()
{
    let words: [u64; 6] = [
        IMAGE.text_start - 1,
        IMAGE.text_start,
        0,
        IMAGE.text_end - 1,
        IMAGE.text_end,
        IMAGE.text_start + 8,
    ];
    let mut stack: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    stack.extend_from_slice(&[0x10, 0x10, 0, 0]);
    let all: Vec<u64> = walk::scan(&stack, IMAGE.text_start, IMAGE.text_end, 10).collect();
    assert_eq!(
        all,
        [IMAGE.text_start, IMAGE.text_end - 1, IMAGE.text_start + 8]
    );
    let two: Vec<u64> = walk::scan(&stack, IMAGE.text_start, IMAGE.text_end, 2).collect();
    assert_eq!(two, [IMAGE.text_start, IMAGE.text_end - 1]);
}

/// A sender's path to the serial console through logd's hold window and the
/// log library's resend, as the sender meets them
/// (services/logd/docs/ipc-interface.md § Hold window; shared/log/README.md):
/// logd retains a line while fewer than `HOLD_WINDOW` of the sender's lines
/// are unwritten, and otherwise refuses it with a retry hint, the lines past
/// the window times the writer's time per line; the library sleeps the hint
/// and sends the line again when the sleep ends within the call's own bound
/// and before the thread's call deadline, and otherwise gives the line up.
/// The serial writer writes one line every `per_line_ms` while it has one,
/// in the order logd retained them, which `console` holds.
struct HoldWindow
{
    now_ms: u64,
    per_line_ms: u64,
    /// The sender's retained lines the writer has not written.
    unwritten: u64,
    /// When the writer finishes the oldest unwritten line.
    written_at_ms: u64,
    /// The refusals logd answered, a resend's included.
    refusals: u32,
    console: String,
}

impl HoldWindow
{
    /// logd's `HOLD_WINDOW`.
    const WINDOW: u64 = 16;
    /// The clamp on a retry hint, logd's `SINK_STALL_MS`.
    const HINT_MAX_MS: u64 = 1000;
    /// A log call's own bound, the library's `LOG_CALL_TIMEOUT_MS`.
    const CALL_BOUND_MS: u64 = 5000;

    fn new(now_ms: u64, per_line_ms: u64) -> Self
    {
        Self {
            now_ms,
            per_line_ms,
            unwritten: 0,
            written_at_ms: 0,
            refusals: 0,
            console: String::new(),
        }
    }

    /// Send `line` under the call deadline `deadline_ms`, if any: whether
    /// logd took it.
    fn send(&mut self, line: &str, deadline_ms: Option<u64>) -> bool
    {
        let first_ms = self.now_ms;
        loop
        {
            if deadline_ms.is_some_and(|d| self.now_ms >= d)
            {
                return false;
            }
            while self.unwritten > 0 && self.written_at_ms <= self.now_ms
            {
                self.unwritten -= 1;
                self.written_at_ms += self.per_line_ms;
            }
            if self.unwritten < Self::WINDOW
            {
                if self.unwritten == 0
                {
                    self.written_at_ms = self.now_ms + self.per_line_ms;
                }
                self.unwritten += 1;
                writeln!(self.console, "NOTICE [crashd] {line}").unwrap();
                return true;
            }
            self.refusals += 1;
            let hint = ((self.unwritten + 1 - Self::WINDOW) * self.per_line_ms)
                .clamp(1, Self::HINT_MAX_MS);
            let ends_ms = self.now_ms + hint;
            if ends_ms - first_ms > Self::CALL_BOUND_MS || deadline_ms.is_some_and(|d| ends_ms >= d)
            {
                return false;
            }
            self.now_ms = ends_ms;
        }
    }
}

// Defect caught: a block line the log refused past crashd's window, whose wait
// the report's deadline cut short while time was still left on it, neither
// sent again after the decline nor followed by the rest of the block, so the
// console shows the block without its end marker or with a field missing; or
// a later line, the end marker among them, sent ahead of the refused one, so a
// reader closes the block before the field arrives.
#[test]
fn a_block_line_refused_within_the_report_bound_is_sent_after_it_and_the_block_reads_whole()
{
    let regs: Vec<u64> = (0..21).collect();
    let code = [0xc7, 0x04, 0x25, 0, 0, 0, 0];
    let frames = [
        0x7f00_0000_1234,
        0x7f00_0000_2000,
        0x7f00_0000_3000,
        0x7f00_0000_4000,
    ];
    let report = main_vm_report(&regs, &code, &frames);
    let mut lines = BlockLines::of(&report);
    let count = lines.owed().len();

    // The report's bound ends 2000 ms after the fault arrived; the gather
    // took 1500 ms, and the serial writer takes 40 ms a line, so the window
    // admits a line every 40 ms once it is full.
    let deadline_ms = 2000;
    let mut log = HoldWindow::new(1500, 40);
    assert!(!lines.send_until_refused(|line| log.send(line, Some(deadline_ms))));
    // The log refused a line with time left on the deadline: the deadline had
    // not passed when the report stopped.
    assert!(log.now_ms < deadline_ms);
    let owed = lines.owed().len();
    assert!(owed > 0 && owed < count);
    assert!(!parse(&log.console)[0].is_complete());

    // After the decline, under no deadline, the owed lines follow in order.
    // The window is still full, so the first of them is refused too, and the
    // library sends it again after the hint within the call's own bound.
    log.now_ms = deadline_ms + 10;
    let refused_before = log.refusals;
    assert!(lines.send_until_refused(|line| log.send(line, None)));
    assert!(log.refusals > refused_before);

    let blocks = parse(&log.console);
    assert_eq!(blocks.len(), 1);
    assert_eq!(blocks[0].check(), Ok(()));
    assert_eq!(blocks[0].fields().len() + 2, count);
}
