// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// apps/log/tester/src/main.rs

//! Per-program tester for `/commands/log`. Finds the two named capabilities
//! its entry asks for, `logd.read` and `logd.control`, logs three lines of
//! its own, and launches `log` in its job, whose grants give `log` both: it
//! shows and filters the tester's lines in logd's console format, labelled
//! with the session's profile and with control characters escaped, lists the
//! sinks and sets serial's level, follows a line the tester logs after it
//! started, and lists the senders with the tester's app identity. The tester
//! reads serial's level itself on `logd.control`, and reads on `logd.read`
//! the origin of the session it runs in, usertest's. See
//! apps/log/README.md § Tester and
//! [docs/testing.md](../../../docs/testing.md) for the protocol.

#![expect(
    clippy::expect_used,
    reason = "a per-program tester is test code, where unwrap and expect are permitted \
              (docs/coding-standards.md § Error Handling): a failed spawn, read, or wait must \
              abort the tester, and the panic's non-zero exit is its FAIL verdict"
)]

use std::io::{BufRead, BufReader, Read};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use ipc::IpcMessage;
use ipc::log_control::{SetRequest, decode_list_reply, list_request};
use ipc::log_labels::Class;
use ipc::log_query::{
    QUERY_OK, SLOT_LIVE, SlotEntry, origin_entry, origin_request, reply_more, reply_status,
    slot_entry, slots_request,
};

const LOG: &str = "/commands/log";

/// The display name the tester's lines carry, which `--sender` names.
const NAME: &str = "log-tester";

/// The warning line `log` shows, alone through `--level warn`.
const WARN_LINE: &str = "a warning line for log to show";

/// The informational line `log` shows without a level.
const INFO_LINE: &str = "an informational line for log to show";

/// The line logged once `log -f` has shown the history, which it shows next.
const FOLLOW_LINE: &str = "a line for log to follow";

/// A line of control characters logd's console format escapes: ESC, DEL,
/// BEL and U+009B, the C1 control sequence introducer.
const ESCAPE_LINE: &str = "escape \x1b[2J \x7f \u{9b} \x07 end";

/// [`ESCAPE_LINE`] as `log` shows it: each control as `\xNN`, a C1
/// control's two UTF-8 bytes each.
const ESCAPED_LINE: &str = r"escape \x1b[2J \x7f \xc2\x9b \x07 end";

/// The app usertest launches the tester from, and the tester's entry, which
/// `log senders` shows the tester's slot was created from.
const OWN_APP: &str = "test.seraph.usertest";
const OWN_ENTRY: &str = "log";

/// How long a follower is given to show a line.
const FOLLOW_WAIT: Duration = Duration::from_secs(2);

/// The name the leader of the tester's session registers, usertest, and the
/// test profile's name, which that session's origin carries.
const LEADER: &[u8] = b"usertest";

fn main()
{
    let (query, control) = authorities();
    std::os::seraph::log::register_name(NAME.as_bytes());
    std::os::seraph::log!(warn: "{WARN_LINE}");
    std::os::seraph::log!(info: "{INFO_LINE}");
    std::os::seraph::log!(info: "{ESCAPE_LINE}");

    check_show();
    check_escape();
    check_sinks(control);
    check_follow();
    check_origin(query);
    check_scope(query);
    check_senders();

    println!("[log-tester] PASS");
}

/// Print a FAIL line and exit `code`.
fn fail(code: i32, what: &str) -> !
{
    println!("[log-tester] FAIL {what}");
    std::process::exit(code);
}

/// `logd.read` and `logd.control`, the two named capabilities the tester's
/// entry asks for; `log`, launched in the tester's job, gets both by the
/// same grant. Defect guarded: an ask of a tester's entry that its grant line
/// grants not reaching the tester.
fn authorities() -> (u64, u64)
{
    let named = std::os::seraph::bootstrap_cap;
    match (named("logd.read"), named("logd.control"))
    {
        (Some(query), Some(control)) => (query, control),
        other => fail(
            4,
            &format!("logd.read and logd.control not received: {other:?}"),
        ),
    }
}

/// `log` with `args`, launched in the tester's job; whether it exited 0,
/// and its stdout.
fn run(args: &[&str]) -> (bool, String)
{
    let mut child = Command::new(LOG)
        .args(args)
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn /commands/log");
    let mut bytes = Vec::new();
    child
        .stdout
        .take()
        .expect("piped stdout")
        .read_to_end(&mut bytes)
        .expect("read /commands/log stdout");
    let status = child.wait().expect("wait /commands/log");
    (
        status.success(),
        String::from_utf8_lossy(&bytes).into_owned(),
    )
}

/// The console line of the tester's `message` at `tag` in `out`: a stamp
/// `[sssss.uuuuuu]`, the tag padded to six columns, the tester's label under
/// its session's profile, usertest's, and the message.
fn find_line<'a>(out: &'a str, tag: &str, message: &str) -> Option<&'a str>
{
    let infix = format!("] {tag:<6} [{}:{NAME}]", String::from_utf8_lossy(LEADER));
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
fn check_show()
{
    let (ok, out) = run(&["--sender", NAME, "-n", "5"]);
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
    let (ok, out) = run(&["--level", "warn", "--sender", NAME, "-n", "5"]);
    if !ok || find_line(&out, "WARN", WARN_LINE).is_none() || out.contains(INFO_LINE)
    {
        fail(12, &format!("log --level warn exited {ok} with {out:?}"));
    }
}

/// `log` shows the tester's line of control characters with each escaped,
/// and its other characters as they are. Defect guarded: a log line that
/// carries a terminal's control sequence to the reader's terminal
/// (services/logd/docs/sinks.md § The console format).
fn check_escape()
{
    let (ok, out) = run(&["--sender", NAME, "-n", "5"]);
    if !ok || find_line(&out, "INFO", ESCAPED_LINE).is_none() || out.contains('\x1b')
    {
        fail(13, &format!("log showed the control line as {out:?}"));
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

/// `log sinks` lists serial; `log sink serial level warn` sets serial's
/// level. serial's level is set back to what it was before the run is
/// judged, since serial does not show the info lines usertest forwards while
/// it is at warn. Defect guarded: a listing that misses a sink, or a setting
/// that does not reach logd. The refusal of a setting without
/// `logd.control` is the host test of `log_cli::authority`.
fn check_sinks(control: u64)
{
    let (ok, out) = run(&["sinks"]);
    if !ok
        || !out
            .lines()
            .any(|l| l.starts_with("serial ") && l.contains("level="))
    {
        fail(23, &format!("log sinks exited {ok} with {out:?}"));
    }
    let before = serial_level(control);
    let target = if before == "warn" { "error" } else { "warn" };
    let (set_ok, _) = run(&["sink", "serial", "level", target]);
    let set_level = serial_level(control);
    set_serial_level(control, &before);
    if !set_ok || set_level != target
    {
        fail(
            25,
            &format!("log sink serial level {target} exited {set_ok}, level {set_level}"),
        );
    }
}

/// `log -f -n 1` shows the tester's last line, then a line the tester logs
/// after it. Defect guarded: a follower that ends after the history, or that
/// misses the entries logd retains after it subscribed.
fn check_follow()
{
    let mut child = Command::new(LOG)
        .args(["-f", "-n", "1", "--sender", NAME])
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn /commands/log -f");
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
    child.kill().expect("kill /commands/log -f");
    child.wait().expect("wait /commands/log -f");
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

/// Every slot `query`'s scope shows, live and retired, read with `QUERY_SLOTS` on
/// `query` across every page.
fn slots(query: u64) -> Vec<SlotEntry>
{
    let mut entries = Vec::new();
    let mut after = None;
    loop
    {
        let reply = call(query, &slots_request(after));
        if reply_status(reply.label) != QUERY_OK
        {
            fail(50, &format!("QUERY_SLOTS replied {:#x}", reply.label));
        }
        let mut index = 0usize;
        while let Some(entry) = slot_entry(&reply, index)
        {
            after = Some(entry.cursor());
            entries.push(entry);
            index = index.saturating_add(1);
        }
        if !reply_more(reply.label) || index == 0
        {
            return entries;
        }
    }
}

/// The lines of the tester's session, usertest's, carry the session's
/// origin (services/logd/docs/sinks.md § Session origin): `QUERY_SLOTS` on
/// `query` lists the live slot of usertest, the session's leader, with a
/// session reference and not as a service, a slot of the same session marked
/// a service, the view service's, and the tester's own, named `log-tester`,
/// of the same session and not a service; `QUERY_ORIGIN` of the reference
/// reads the server class of a session sessiond starts at boot, the test
/// profile's name, `usertest`, and not ended. Defect guarded: a session
/// process that logs as the system, a session whose processes' lines are not
/// told apart from its view service's, or an origin that does not name the
/// session.
fn check_origin(query: u64)
{
    let entries = slots(query);
    let leader = entries
        .iter()
        .find(|entry| entry.name() == LEADER && entry.state == SLOT_LIVE)
        .copied()
        .unwrap_or_else(|| fail(51, "QUERY_SLOTS lists no live slot named usertest"));
    if leader.session == 0 || leader.service
    {
        fail(
            52,
            &format!(
                "usertest's slot names session {:#x}, service {}",
                leader.session, leader.service
            ),
        );
    }
    let of_session = |entry: &&SlotEntry| entry.session == leader.session;
    if !entries.iter().filter(of_session).any(|entry| entry.service)
    {
        fail(53, "no slot of usertest's session is its view service's");
    }
    if !entries
        .iter()
        .filter(of_session)
        .any(|entry| entry.name() == NAME.as_bytes() && entry.state == SLOT_LIVE && !entry.service)
    {
        fail(
            54,
            "the tester's slot is not a live client slot of usertest's session",
        );
    }
    let reply = call(query, &origin_request(leader.session));
    if reply_status(reply.label) != QUERY_OK
    {
        fail(55, &format!("QUERY_ORIGIN replied {:#x}", reply.label));
    }
    let origin = origin_entry(&reply).unwrap_or_else(|| fail(55, "QUERY_ORIGIN replied no origin"));
    if origin.class != Class::Server || origin.profile() != LEADER || origin.ended
    {
        fail(
            56,
            &format!(
                "the session's origin reads class {:?}, profile {:?}, ended {}",
                origin.class,
                String::from_utf8_lossy(origin.profile()),
                origin.ended
            ),
        );
    }
}

/// `logd.read` reads through the read scope of the tester's session, the test
/// profile's `log_scope`, `own` by default (services/logd/docs/ipc-interface.md
/// § Session readers): `QUERY_SLOTS` on `read` lists slots of usertest's
/// owner alone, every one with a session reference, and none of the
/// system's origin, of which logd, svcmgr and every other service log.
/// Defect guarded: a session's read capability that shows the system's or
/// another owner's senders, as the master endpoint's query authority does.
fn check_scope(read: u64)
{
    let entries = slots(read);
    if let Some(system) = entries.iter().find(|entry| entry.session == 0)
    {
        fail(
            57,
            &format!(
                "QUERY_SLOTS on logd.read lists {:?}, a slot of the system's origin",
                String::from_utf8_lossy(system.name())
            ),
        );
    }
    if !entries.iter().any(|entry| entry.name() == NAME.as_bytes())
    {
        fail(58, "QUERY_SLOTS on logd.read lists no slot of the tester's");
    }
}

/// How long `log senders` is given to show the tester's identity while logd
/// asks procmgr for it.
const IDENTITY_WAIT: Duration = Duration::from_secs(2);

/// `log senders` lists the tester's slot under the session's profile, live,
/// with the app identity procmgr recorded when usertest launched it: the
/// app's identifier, the entry, and the system scope its root has in the
/// tester's tree (services/logd/docs/sinks.md § Sender identity). While logd
/// still asks, the line reads `pending`, and the listing is read again.
/// Defect guarded: a sender listed without its identity, under another
/// app's, or under a label other than the one its lines carry.
fn check_senders()
{
    let label = format!("[{}:{NAME}]", String::from_utf8_lossy(LEADER));
    let end = Instant::now()
        .checked_add(IDENTITY_WAIT)
        .expect("an instant past the identity wait");
    loop
    {
        let (ok, out) = run(&["senders"]);
        let line = out
            .lines()
            .find(|line| line.starts_with(&format!("{label} ")) && line.contains(" live "));
        let fields: Vec<&str> = line.map_or_else(Vec::new, |l| l.split(' ').collect());
        match fields.as_slice()
        {
            [_, _, "live", OWN_APP, OWN_ENTRY, "system", ..] if ok => return,
            [_, _, "live", "pending"] if ok && Instant::now() < end => (),
            _ => fail(
                60,
                &format!("log senders exited {ok}; the tester's line reads {line:?}"),
            ),
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}
