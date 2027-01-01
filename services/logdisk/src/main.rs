// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/logdisk/src/main.rs

//! logdisk: logd's disk sink (services/logdisk/README.md). It follows logd's
//! journal through the query interface, as an external sink does
//! (services/logd/docs/sinks.md § External sinks), and appends each entry to
//! numbered files in its namespace's root, rotated by size. Its bootstrap
//! slots are slot 0 `logd.follow` and slot 1 `timed`, which may be absent.

use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use ipc::IpcMessage;
use ipc::log_query::{HistoryRequest, Walk};
use log_follow::{Error, Follower, Slots, read_up};
use logd_codec::settings::{HOSTNAME_ENV, HostName};
use logd_codec::wall::WallClock;
use logdisk::{
    FILE_BYTES_ENV, FILES_ENV, Journal, Render, Rotation, SETTINGS_ENV, Sink, default_settings,
    layout_line, settings,
};
use syscall_abi::SystemInfoType;

/// The directory the files are in: the root of the namespace the recipe
/// grants, so the recipe alone chooses where the log is kept.
const DIR: &str = "/";

/// Exit code of a sink that cannot run.
const FAILED: u8 = 1;

/// The pause before subscribing again after an answer that ends the logd
/// instance reached. Before logd's handover, init-logd answers a subscription
/// that way; a pause keeps the sink from spinning against init-logd's one
/// thread while it serves the boot, and is short beside the handover's tens
/// of milliseconds, which the sink then follows from the oldest entry.
const RESUBSCRIBE_PAUSE: Duration = Duration::from_millis(10);

/// How long logdisk waits for timed's answer to a read of the wall clock, one
/// at its start and one after each sleep of the machine, in milliseconds.
/// timed answers nothing before devmgr has served the RTC's driver or timed's
/// own wait for that, a minute from each start of timed's, has passed, and no
/// line reaches the disk meanwhile. A healthy boot under full emulation has the
/// answer within about 11 s of its start, a third of the bound.
const WALL_CLOCK_TIMEOUT_MS: u32 = 30_000;

fn main() -> ExitCode
{
    let [follow, timed] = bootstrap();
    if follow == 0
    {
        std::os::seraph::log!(error: "no logd.follow authority");
        return ExitCode::from(FAILED);
    }
    let mut wall = Wall { timed, asked: None };
    let mut clock = WallClock::new();
    wall.refresh(&mut clock);
    let render = Render {
        settings: read_settings(),
        wall: clock,
        host: read_host(),
    };
    let first = layout_line(&render.settings);
    let journal = match Journal::open(Path::new(DIR), read_rotation(), first)
    {
        Ok(journal) => journal,
        Err(e) =>
        {
            std::os::seraph::log!(error: "log directory not usable, {e}");
            return ExitCode::from(FAILED);
        }
    };
    let mut sink = Sink::new(render, woke_at_us, journal);
    let Some(mut follower) = Follower::new()
    else
    {
        std::os::seraph::log!(error: "no memory for the follower's objects");
        return ExitCode::from(FAILED);
    };
    let mut call = |msg: &IpcMessage| call_on(follow, msg);
    let mut reading = None;
    loop
    {
        match follow_one(&mut follower, &mut reading, &mut sink, &mut wall, &mut call)
        {
            Ok(()) => (),
            Err(e) if e.ends_instance() => std::thread::sleep(RESUBSCRIBE_PAUSE),
            Err(e) =>
            {
                std::os::seraph::log!(error: "following logd failed, {e:?}");
                return ExitCode::from(FAILED);
            }
        }
    }
}

/// The two bootstrap slots, slot 0 `logd.follow` and slot 1 `timed`, `0`
/// for an absent one; both `0` for a process spawned with no creator
/// endpoint, or whose bootstrap fails.
fn bootstrap() -> [u64; 2]
{
    let creator = std::os::seraph::startup_info().creator_endpoint;
    if creator == 0
    {
        return [0, 0];
    }
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
    unsafe { ipc::bootstrap::request_slots::<2>(creator, ipc_buf) }.unwrap_or([0, 0])
}

/// The IPC call of `msg` on `cap`.
fn call_on(cap: u64, msg: &IpcMessage) -> Result<IpcMessage, i64>
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
    unsafe { ipc::ipc_call(cap, msg, ipc_buf) }
}

/// Microseconds since boot.
fn uptime_us() -> u64
{
    syscall::system_info(SystemInfoType::ElapsedUs as u64).unwrap_or(0)
}

/// The uptime at which the machine last woke, microseconds, 0 for never.
fn woke_at_us() -> u64
{
    syscall::system_info(SystemInfoType::WokeAtUs as u64).unwrap_or(0)
}

/// The `timed` SEND, `0` when absent, and the last wake it was asked after.
struct Wall
{
    timed: u64,
    /// The uptime of that wake, 0 for none; `None` before the first question.
    asked: Option<u64>,
}

impl Wall
{
    /// Read the wall clock into `clock`, once at the start and once after each
    /// sleep, as logd reads it (services/logd/docs/sinks.md § Wall time). No
    /// time is known of the stretch since the last wake while timed has none, or
    /// when the call fails or is not answered within [`WALL_CLOCK_TIMEOUT_MS`].
    fn refresh(&mut self, clock: &mut WallClock)
    {
        while self.timed != 0 && self.asked != Some(woke_at_us())
        {
            self.ask(clock);
        }
    }

    /// Ask timed once. An answer a sleep came before is not taken, and
    /// [`Self::refresh`] then finds a wake not asked after.
    fn ask(&mut self, clock: &mut WallClock)
    {
        self.asked = Some(woke_at_us());
        let asked = uptime_us();
        let request = IpcMessage::new(ipc::timed_labels::GET_WALL_TIME);
        let ipc_buf = std::os::seraph::current_ipc_buf();
        // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
        let reply =
            unsafe { ipc::ipc_call_timeout(self.timed, &request, ipc_buf, WALL_CLOCK_TIMEOUT_MS) };
        let uptime = uptime_us();
        match reply
        {
            Ok(reply) if reply.label == ipc::timed_errors::SUCCESS =>
            {
                clock.learn(asked, reply.word(0), uptime, woke_at_us());
            }
            Ok(reply) if reply.label == ipc::timed_errors::WALL_CLOCK_UNAVAILABLE =>
            {}
            Ok(reply) =>
            {
                std::os::seraph::log!(warn: "wall clock query failed err={:#x}", reply.label);
            }
            Err(e) => std::os::seraph::log!(warn: "wall clock query failed err={e:#x}"),
        }
    }
}

/// The recipe's settings entry, or the defaults when it does not parse.
fn read_settings() -> logd_codec::settings::SinkSettings
{
    let text = std::env::var(SETTINGS_ENV).ok();
    match settings(text.as_deref())
    {
        Ok(settings) => settings,
        Err(e) =>
        {
            std::os::seraph::log!(warn: "{SETTINGS_ENV} refused: {e}");
            default_settings()
        }
    }
}

/// The recipe's rotation, each refused entry at its default.
fn read_rotation() -> Rotation
{
    let files = std::env::var(FILES_ENV).ok();
    let file_bytes = std::env::var(FILE_BYTES_ENV).ok();
    let (rotation, refused) = Rotation::parse(files.as_deref(), file_bytes.as_deref());
    for key in refused
    {
        std::os::seraph::log!(warn: "{key} refused: out of its bounds");
    }
    rotation
}

/// The host name the recipe sets, as logd reads its own.
fn read_host() -> Option<HostName>
{
    let text = std::env::var(HOSTNAME_ENV).ok()?;
    let host = HostName::parse(&text);
    if host.is_none()
    {
        std::os::seraph::log!(warn: "{HOSTNAME_ENV} refused: not a host name");
    }
    host
}

/// The logd instance the sink reads: its epoch, its slot table, and the
/// `seq` to read from.
struct Reading
{
    epoch: u64,
    slots: Option<Slots>,
    cursor: u64,
}

/// The request of an unfiltered page of the walk `walk`, so every missing
/// `seq` is an evicted entry.
fn unfiltered(walk: Walk) -> IpcMessage
{
    HistoryRequest {
        badge: None,
        walk,
        least: None,
    }
    .message()
}

/// One subscription: subscribe, write what the instance holds past the
/// cursor, then read on each signal; `Ok` once the subscription's token
/// falls. The first subscription writes the sink's start line; one to a new
/// logd instance writes that the old one's unread entries are lost,
/// uncounted, and reads the new one from its oldest entry with its own
/// slots. Each read starts from `seq` 0, so the entries evicted before it
/// are counted as dropped.
fn follow_one(
    follower: &mut Follower,
    reading: &mut Option<Reading>,
    sink: &mut Sink<Journal>,
    wall: &mut Wall,
    call: &mut dyn FnMut(&IpcMessage) -> Result<IpcMessage, i64>,
) -> Result<(), Error>
{
    let sub = follower.subscribe(call)?;
    let r = match reading.take()
    {
        Some(r) if r.epoch == sub.epoch => reading.insert(r),
        earlier =>
        {
            let text: &[u8] = match earlier
            {
                Some(_) => b"disk: logd restarted; the lines it held unread are lost, uncounted",
                None => b"disk: started",
            };
            sink.note(uptime_us(), text);
            report(sink);
            reading.insert(Reading {
                epoch: sub.epoch,
                slots: None,
                cursor: 0,
            })
        }
    };
    let slots = match &mut r.slots
    {
        Some(slots) => slots,
        None => r.slots.insert(Slots::read(call)?),
    };
    loop
    {
        wall.refresh(&mut sink.render.wall);
        let walked = read_up(&mut r.cursor, r.epoch, &unfiltered, slots, call, sink);
        report(sink);
        walked?;
        if !follower.wait()?
        {
            return Ok(());
        }
    }
}

/// Log a write failure where it starts.
fn report(sink: &mut Sink<Journal>)
{
    if let Some(e) = sink.take_error()
    {
        std::os::seraph::log!(
            warn: "writing log file {}.log failed, {e}",
            sink.output().number()
        );
    }
}
