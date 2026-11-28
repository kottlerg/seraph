// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/log/tester/src/main.rs

//! Per-program tester for `/programs/log`. Takes the two seeds usertest's
//! recipe declares for it, `logd.query` and `logd.control`, logs two lines of
//! its own, and drives `log` with copies of them as its bootstrap caps: it
//! shows and filters the tester's lines in logd's console format, lists the
//! sinks and sets serial's level, is refused a sink setting without
//! `logd.control` and any run without an authority, and follows a line the
//! tester logs after it started. See programs/log/README.md § Tester and
//! [docs/testing.md](../../../docs/testing.md) for the protocol.

#![expect(
    clippy::expect_used,
    reason = "a per-program tester is test code, where unwrap and expect are permitted \
              (docs/coding-standards.md § Error Handling): a failed spawn, read, or wait must \
              abort the tester, and the panic's non-zero exit is its FAIL verdict"
)]

use std::io::{BufRead, BufReader, Read};
use std::os::seraph::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use ipc::IpcMessage;
use ipc::log_control::{SetRequest, decode_list_reply, list_request};
use ipc::log_query::{QUERY_OK, reply_status};

const LOG: &str = "/programs/log";

/// The display name the tester's lines carry, which `--sender` names.
const NAME: &str = "log-tester";

/// The warning line `log` shows, alone through `--level warn`.
const WARN_LINE: &str = "a warning line for log to show";

/// The informational line `log` shows without a level.
const INFO_LINE: &str = "an informational line for log to show";

/// The line logged once `log -f` has shown the history, which it shows next.
const FOLLOW_LINE: &str = "a line for log to follow";

/// How long a follower is given to show a line.
const FOLLOW_WAIT: Duration = Duration::from_secs(2);

fn main()
{
    // The seeds are taken before the first write to stdout or stderr
    // (docs/testing.md § Per-program tester protocol).
    let (query, control) = seeds();
    std::os::seraph::log::register_name(NAME.as_bytes());
    std::os::seraph::log!(warn: "{WARN_LINE}");
    std::os::seraph::log!(info: "{INFO_LINE}");

    check_show(query);
    check_sinks(query, control);
    check_no_authority();
    check_follow(query);

    println!("[log-tester] PASS");
}

/// Print a FAIL line and exit `code`.
fn fail(code: i32, what: &str) -> !
{
    println!("[log-tester] FAIL {what}");
    std::process::exit(code);
}

/// The two declared seeds, `logd.query` and `logd.control`.
fn seeds() -> (u64, u64)
{
    let info = std::os::seraph::startup_info();
    if info.creator_endpoint == 0
    {
        fail(3, "no creator endpoint for the declared seeds");
    }
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
    match unsafe { ipc::bootstrap::request_slots::<2>(info.creator_endpoint, ipc_buf) }
    {
        Ok([query, control]) if query != 0 && control != 0 => (query, control),
        other => fail(4, &format!("declared seeds not delivered: {other:?}")),
    }
}

/// A copy of `cap` for one spawn of `log`, which takes ownership of it; 0
/// for an absent slot.
fn copy(cap: u64) -> u64
{
    if cap == 0
    {
        return 0;
    }
    syscall::cap_derive(cap, syscall::RIGHTS_ALL).expect("derive a seed copy")
}

/// `log` with `args`, given copies of `caps` as its bootstrap slots, or
/// no creator endpoint for `None`; whether it exited 0, and its stdout.
fn run(caps: Option<[u64; 2]>, args: &[&str]) -> (bool, String)
{
    let mut command = Command::new(LOG);
    command.args(args).stdout(Stdio::piped());
    if let Some(caps) = caps
    {
        command.bootstrap_caps(&caps.map(copy));
    }
    let mut child = command.spawn().expect("spawn /programs/log");
    let mut bytes = Vec::new();
    child
        .stdout
        .take()
        .expect("piped stdout")
        .read_to_end(&mut bytes)
        .expect("read /programs/log stdout");
    let status = child.wait().expect("wait /programs/log");
    (
        status.success(),
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

/// The console line of the tester's `message` at `tag` in `out`: a stamp
/// `[sssss.uuuuuu]`, the tag padded to six columns, the tester's label and
/// the message.
fn find_line<'a>(out: &'a str, tag: &str, message: &str) -> Option<&'a str>
{
    let infix = format!("] {tag:<6} [{NAME}");
    out.lines().find(|line| {
        line.ends_with(message)
            && line.starts_with('[')
            && line.get(13..14) == Some("]")
            && line.get(13..).is_some_and(|rest| rest.starts_with(&infix))
    })
}

/// `log` shows the tester's last lines in the console format, and
/// `--level warn` only the warning. Defect guarded: history that does not
/// reach `log`, lines not in logd's console format, `-n` not bounding the
/// lines, or a filter that passes what it should not.
fn check_show(query: u64)
{
    let (ok, out) = run(Some([query, 0]), &["--sender", NAME, "-n", "5"]);
    if !ok || out.lines().count() > 5
    {
        fail(
            10,
            &format!("log --sender {NAME} -n 5 exited {ok} with {out:?}"),
        );
    }
    if find_line(&out, "WARN", WARN_LINE).is_none() || find_line(&out, "INFO", INFO_LINE).is_none()
    {
        fail(11, &format!("the tester's lines missing from {out:?}"));
    }
    let (ok, out) = run(
        Some([query, 0]),
        &["--level", "warn", "--sender", NAME, "-n", "5"],
    );
    if !ok || find_line(&out, "WARN", WARN_LINE).is_none() || out.contains(INFO_LINE)
    {
        fail(12, &format!("log --level warn exited {ok} with {out:?}"));
    }
}

/// The IPC call of `msg` on `cap`.
fn call(cap: u64, msg: &IpcMessage) -> IpcMessage
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
    unsafe { ipc::ipc_call(cap, msg, ipc_buf) }.expect("call logd")
}

/// serial's `level` setting, read with `SINK_LIST` on `control`.
fn serial_level(control: u64) -> String
{
    let mut index = 0;
    loop
    {
        let reply = call(control, &list_request(index));
        let Ok(Some((sink, more))) = decode_list_reply(&reply)
        else
        {
            fail(20, "SINK_LIST names no serial sink");
        };
        if sink.name == b"serial"
        {
            let settings = String::from_utf8_lossy(sink.settings);
            return settings
                .split(',')
                .find_map(|item| item.strip_prefix("level="))
                .unwrap_or_else(|| {
                    fail(
                        21,
                        &format!("serial's settings {settings:?} carry no level"),
                    )
                })
                .to_owned();
        }
        if !more
        {
            fail(20, "SINK_LIST names no serial sink");
        }
        index = index.saturating_add(1);
    }
}

/// Set serial's level to `level` with `SINK_SET` on `control`.
fn set_serial_level(control: u64, level: &str)
{
    let item = format!("level={level}");
    let request = SetRequest {
        name: b"serial",
        settings: item.as_bytes(),
    }
    .message()
    .expect("a SINK_SET request");
    if reply_status(call(control, &request).label) != QUERY_OK
    {
        fail(22, &format!("SINK_SET {item} refused"));
    }
}

/// `log sinks` lists serial; `log sink serial level warn` is refused
/// without `logd.control` and sets serial's level with it. serial's level
/// is set back to what it was before either run is judged, since serial does
/// not show the info lines usertest forwards while it is at warn. Defect
/// guarded: a listing that misses a sink, a setting that does not reach logd,
/// or one made without the control authority.
fn check_sinks(query: u64, control: u64)
{
    let (ok, out) = run(Some([0, control]), &["sinks"]);
    if !ok
        || !out
            .lines()
            .any(|l| l.starts_with("serial ") && l.contains("level="))
    {
        fail(23, &format!("log sinks exited {ok} with {out:?}"));
    }
    let before = serial_level(control);
    let target = if before == "warn" { "error" } else { "warn" };
    let (refused_ok, _) = run(Some([query, 0]), &["sink", "serial", "level", target]);
    let refused_level = serial_level(control);
    let (set_ok, _) = run(Some([0, control]), &["sink", "serial", "level", target]);
    let set_level = serial_level(control);
    set_serial_level(control, &before);
    if refused_ok || refused_level != before
    {
        fail(
            24,
            &format!("log sink without logd.control exited {refused_ok}, level {refused_level}"),
        );
    }
    if !set_ok || set_level != target
    {
        fail(
            25,
            &format!("log sink serial level {target} exited {set_ok}, level {set_level}"),
        );
    }
}

/// `log` spawned with no authority exits non-zero. Defect guarded: a `log`
/// that succeeds, showing nothing, when it cannot read the log.
fn check_no_authority()
{
    let (ok, out) = run(None, &["-n", "1"]);
    if ok
    {
        fail(30, &format!("log with no authority exited 0 with {out:?}"));
    }
}

/// `log -f -n 1` shows the tester's last line, then a line the tester logs
/// after it. Defect guarded: a follower that ends after the history, or that
/// misses the entries logd retains after it subscribed.
fn check_follow(query: u64)
{
    let mut child = Command::new(LOG)
        .args(["-f", "-n", "1", "--sender", NAME])
        .stdout(Stdio::piped())
        .bootstrap_caps(&[copy(query), 0])
        .spawn()
        .expect("spawn /programs/log -f");
    let stdout = child.stdout.take().expect("piped stdout");
    let (tx, rx) = mpsc::channel();
    let reader = std::thread::spawn(move || {
        for line in BufReader::new(stdout).lines()
        {
            let Ok(line) = line
            else
            {
                break;
            };
            if tx.send(line).is_err()
            {
                break;
            }
        }
    });
    let shown = rx.recv_timeout(FOLLOW_WAIT).ok();
    let followed = shown.is_some().then(|| {
        std::os::seraph::log!(info: "{FOLLOW_LINE}");
        let end = Instant::now()
            .checked_add(FOLLOW_WAIT)
            .expect("an instant past the follow wait");
        loop
        {
            let left = end.saturating_duration_since(Instant::now());
            match rx.recv_timeout(left)
            {
                Ok(line) if line.ends_with(FOLLOW_LINE) => break Some(line),
                Ok(_) => (),
                Err(_) => break None,
            }
        }
    });
    child.kill().expect("kill /programs/log -f");
    child.wait().expect("wait /programs/log -f");
    reader.join().expect("join the reader");
    match (shown, followed.flatten())
    {
        (None, _) => fail(40, "log -f showed no history line"),
        (Some(first), None) => fail(
            41,
            &format!("log -f showed {first:?}, then no followed line"),
        ),
        (Some(_), Some(_)) => (),
    }
}
