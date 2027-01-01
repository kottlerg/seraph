// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/timed.rs

//! `timed` service surface: `std::time::SystemTime::now()` end-to-end
//! through the per-process `service_registry_cap` → svcmgr
//! `QUERY_ENDPOINT` → timed `GET_WALL_TIME` → kernel monotonic + offset.
//!
//! The gate phase checks that timed's request gate refuses a request of the
//! wrong shape, before the restart phases.
//!
//! The RTC answer phase starts instances of timed of its own, as svcmgr
//! starts the system's, and serves them as devmgr and as the RTC driver. One
//! driver answers with a capability its protocol does not carry, which timed
//! must take as no answer; one answers as the protocol says, and timed must
//! serve its time; one holds the read for some seconds before it answers, as
//! a kept driver does through the device phase of a system sleep or of one
//! that is aborted (docs/power-management.md § What a client sees), and timed must read
//! the clock again and serve its time.
//!
//! The two RTC silent phases do the same with a driver that never receives the
//! read: timed must serve all the same, without a wall clock, once its own wait
//! for the clock (60 s) has passed. The first starts that timed and the second
//! asks it for the time. `vfsd_held_disk`, which holds the disks for longer than
//! that wait, runs between them, so the wait adds nothing to the boot.
//!
//! The RTC restart phase kills the RTC driver through the debug authority,
//! with a fault at an unmapped address, and waits for devmgr's restart of
//! it, which devmgr serves at the `rtc` class's next ordinal
//! (services/devmgr/docs/responsibilities.md § Driver Restart). It then kills
//! timed in the same way, and svcmgr restarts it under its recipe's
//! `restart = on_failure`. The new timed resolves the RTC after the
//! driver's restart, so it must find the new instance past the withdrawn
//! ordinal: `SystemTime::now()` must give a time again before its wait ends
//! (`super::progress`), where
//! a timed that resolved the withdrawn ordinal answers
//! `WALL_CLOCK_UNAVAILABLE` for the boot and `now()` gives `UNIX_EPOCH`.
//!
//! The RTC create-retry phase before it, which runs when the `memhog` fixture
//! is staged, and `stopsrc` too when oomd stops, has devmgr's restart of the
//! RTC driver made while memory is critical, so procmgr refuses its create, and
//! requires devmgr to retry the create until the driver starts
//! (services/devmgr/docs/responsibilities.md § Create retry). It attaches to
//! devmgr and stops its main thread, which runs every restart, kills the RTC
//! driver and waits for logd to evict the driver's log slot, or that of its
//! crash report, for the death: procmgr stops listing a process as its teardown
//! begins, and tells logd of the death last, once memmgr has reclaimed the
//! process, so the driver's frames are free before the fill. Through
//! `oom::critical_window`, the fixture then fills the pool down to the growth
//! floor, and once the level reads `CRITICAL` the phase starts devmgr's main
//! thread again: devmgr withdraws the dead driver, admits its restart, reads
//! the driver's entry, and makes its create while the fixture holds every page
//! a driver outside the system reserve could take, so procmgr refuses it.
//! Nothing bounds how long the reads before the create take, so the window
//! lasts until the restart has settled (`oom::critical_window`): the phase
//! waits in it for the `rtc` class to answer `WITHDRAWN` at the dead driver's
//! ordinal, devmgr counting the withdrawal from then on, then queries the next
//! ordinal, which waits for that and the restart's settle and answers
//! `NO_DEVICE` once the create was refused and its retry queued. It queries the
//! dead ordinal back to back, which makes it likely, not certain, that a query naming the
//! dead driver is in flight when devmgr withdraws it and revokes its endpoint;
//! devmgr sends that reply before the revoke, and a reply that arrives as
//! `IPC_REPLY_TRANSFER_FAILED` fails the phase. The count of answers that named
//! the dead driver, logged at the end, shows whether such a query was made; the
//! phase alone does not reliably catch a reply sent outside devmgr's registry
//! hold. oomd's stop of the fixture cannot end the window first: `stopsrc`'s
//! gate holds oomd off it until the phase withdraws the gate. A driver served
//! at that ordinal inside the window was created while memory was critical, and
//! fails the phase. The phase requires devmgr's line for the refusal and its
//! first retry, stamped after the kill, then, once the fixture is stopped and
//! the level falls, devmgr serving the retried driver at the `rtc` class's next
//! ordinal, so the next phase's kill of it is a served driver's death, which
//! devmgr restarts, and devmgr's line for the retry that started it. Without
//! the retry devmgr logs the restart as failed and leaves the record with no
//! driver, and the phase fails. Its restart leaves timed holding the withdrawn
//! ordinal, which the RTC restart phase's kill of timed resolves again.

use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ipc::gate::BadgeLayout;
use ipc::{
    IpcMessage, devmgr_errors, devmgr_labels, procmgr_errors, procmgr_labels, rtc_errors,
    rtc_labels, timed_errors, timed_labels,
};

use crate::arch::current::RTC_DRIVER_NAME;
use crate::bootstrap::Caps;
use crate::ipc_util::gate::GateCheck;
use crate::ipc_util::time::epoch_to_ymdhms;
use crate::phases::progress::Progress;
use crate::phases::session_servers::ServersUp;
use crate::runner::Phase;
use crate::suspend::Suspended;

// 2024-01-01 00:00:00 UTC = 1 704 067 200 s.
const SYSTEM_TIME_AFTER_2024_SECS: u64 = 1_704_067_200;
// 2100-01-01 00:00:00 UTC = 4 102 444 800 s. Sanity ceiling: QEMU's century
// register reads zero, and the cmos driver's fallback century of 20 keeps the
// year below 2100.
const SYSTEM_TIME_BEFORE_2100_SECS: u64 = 4_102_444_800;

pub fn phases() -> &'static [Phase]
{
    &[
        Phase {
            name: "system_time",
            run: system_time_phase,
        },
        Phase {
            name: "timed_gate",
            run: timed_gate_phase,
        },
        Phase {
            name: "timed_rtc_answer",
            run: timed_rtc_answer_phase,
        },
        Phase {
            name: "rtc_create_retry",
            run: rtc_create_retry_phase,
        },
        Phase {
            name: "timed_rtc_restart",
            run: timed_rtc_restart_phase,
        },
    ]
}

/// The start of the timed whose driver is silent, to run before a phase that
/// takes longer than timed waits for the clock.
pub fn silent_start() -> &'static [Phase]
{
    &[Phase {
        name: "timed_rtc_silent_start",
        run: timed_rtc_silent_start_phase,
    }]
}

/// The question to that timed, to run after it.
pub fn silent_answer() -> &'static [Phase]
{
    &[Phase {
        name: "timed_rtc_silent",
        run: timed_rtc_silent_phase,
    }]
}

/// timed's process name: the first word of its recipe's `argv`.
const TIMED_NAME: &[u8] = b"timed";

/// How far the time timed serves in the RTC answer phase may be from the one
/// the phase's driver gave, by the time the answers took.
const ANSWER_SLACK: Duration = Duration::from_secs(30);

/// How long the RTC restart phase waits between looks.
const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// timed's gate. Through `timed.test`, a `SEND|GRANT` with a client badge, it
/// refuses an unknown label, and `GET_WALL_TIME` with a word or a cap too
/// many. The public name `timed` is an unbadged SEND, which its holder can
/// badge: through one badged of the stop kind, the gate refuses the label for
/// its kind. The table's one row takes no word and asks for no right, so
/// neither other refusal can be reached.
fn timed_gate_phase(caps: &Caps)
{
    assert_ne!(
        caps.timed_test, 0,
        "timed_gate: no timed.test seed in slot 31"
    );
    let through = |send| GateCheck::<'_, timed_labels::Op, BadgeLayout> {
        table: &timed_labels::TABLE,
        send,
        server: "timed",
        phase: "timed_gate",
    };
    let check = through(caps.timed_test);
    check.refuses_unknown_label();
    for label in timed_labels::LABELS
    {
        check.refuses_extra_words(label);
        check.refuses_extra_caps(label);
    }

    let public =
        std::os::seraph::registry::lookup(TIMED_NAME).expect("timed_gate: timed must resolve");
    let stop = syscall::cap_derive_badge(
        public,
        syscall::RIGHTS_EP_SEND,
        ipc::stop_labels::STOP_BADGE,
    )
    .expect("timed_gate: badging the unbadged SEND of timed failed");
    through(stop).refuses_wrong_kind(timed_labels::GET_WALL_TIME);
    let _ = syscall::cap_delete(stop);
    let _ = syscall::cap_delete(public);
}

/// timed's binary, which the RTC answer phase starts.
const TIMED_BINARY: &str = "/system/services/timed";

/// The bound on each step of the RTC answer and silent phases: timed's requests, and its
/// answer, which comes at the latest once its own wait for the clock (60 s) has
/// passed. A test wait bound.
const STEP_BOUND_MS: u32 = 90_000;

/// How long the RTC answer phase's driver holds a read: well past the one second
/// over which timed makes a read again.
const HOLD: Duration = Duration::from_secs(6);

/// How long the RTC answer phase waits for another read of its timed before it
/// looks whether timed has answered.
const READ_LOOK_MS: u64 = 100;

/// What the messages of the RTC answer phase, and of the silent ones, begin with.
const RTC_ANSWER: &str = "timed_rtc_answer";

/// The badge of every SEND the phases give a timed of their own.
const OWN_BADGE: u64 = 1;

/// How the driver of the RTC answer phase takes timed's read of the clock.
#[derive(Clone, Copy, Debug)]
enum RtcAnswer
{
    /// The time, with a capability beside it.
    ExtraCap,
    /// The time.
    Time,
    /// The time, once it has held the read for [`HOLD`], and the time at once
    /// for each read after that.
    Held,
}

/// The time the RTC answer phase's driver gives, in microseconds since the
/// Unix epoch.
const OWN_RTC_US: u64 = SYSTEM_TIME_AFTER_2024_SECS * 1_000_000;

/// The timed whose driver is silent, from its start to its answer.
static SILENT: Mutex<Option<OwnTimed>> = Mutex::new(None);

/// Start a timed whose driver never receives its read.
fn start_silent_timed() -> OwnTimed
{
    let own = start_own_timed();
    serve_own_class(&own);
    own
}

/// Start the timed that [`timed_rtc_silent_phase`] asks.
fn timed_rtc_silent_start_phase(_: &Caps)
{
    let own = start_silent_timed();
    *SILENT.lock().expect("no phase panics with it held") = Some(own);
}

/// A timed whose driver never answers serves, without a wall clock. In a run
/// that did not select the start, the phase makes it and waits timed's wait out.
fn timed_rtc_silent_phase(_: &Caps)
{
    let started = SILENT.lock().expect("no phase panics with it held").take();
    let own = started.unwrap_or_else(start_silent_timed);
    let began = Instant::now();
    let reply = ask_own_timed(own.service, "Silent");
    destroy_own_timed(&own);
    assert_no_clock(&reply, "Silent");
    std::os::seraph::log!(
        "{RTC_ANSWER}: Silent answered {:#x} after {} ms",
        reply.label,
        began.elapsed().as_millis()
    );
}

/// Assert that `reply`, to a `GET_WALL_TIME` in the case `case`, gives no time.
fn assert_no_clock(reply: &IpcMessage, case: &str)
{
    assert_eq!(
        reply.label,
        timed_errors::WALL_CLOCK_UNAVAILABLE,
        "{RTC_ANSWER}: {case}: timed took no answer of its driver for one"
    );
}

/// timed serves whatever the RTC driver answers, and serves a wall clock only
/// from an answer the protocol allows (see the module documentation).
fn timed_rtc_answer_phase(_: &Caps)
{
    for (answer, serves) in [
        (RtcAnswer::ExtraCap, false),
        (RtcAnswer::Time, true),
        (RtcAnswer::Held, true),
    ]
    {
        let began = Instant::now();
        let own = start_own_timed();
        serve_own_class(&own);
        let reply = own_timed_reply(&own, answer);
        if serves
        {
            assert_eq!(
                (reply.label, reply.word_count()),
                (timed_errors::SUCCESS, 1),
                "{RTC_ANSWER}: {answer:?}: timed serves no wall clock"
            );
            // timed's offset is from the midpoint of its read, so its time is
            // up to half the read's round trip under the driver's, and past
            // it by the time since.
            let us = reply.word(0);
            assert!(
                Duration::from_micros(us.abs_diff(OWN_RTC_US)) <= ANSWER_SLACK,
                "{RTC_ANSWER}: {answer:?}: timed gives {us} us for the driver's {OWN_RTC_US} us"
            );
        }
        else
        {
            assert_no_clock(&reply, &format!("{answer:?}"));
        }
        std::os::seraph::log!(
            "{RTC_ANSWER}: {answer:?} answered {:#x} after {} ms",
            reply.label,
            began.elapsed().as_millis()
        );
    }
}

/// A timed a phase here started, and the endpoints it is served on:
/// the phase is its creator, its devmgr and its RTC driver, and receives on
/// each as the holder of the endpoint.
struct OwnTimed
{
    /// Its process handle.
    process: u64,
    /// Its main thread.
    thread: u64,
    /// Its creator endpoint.
    creator: u64,
    /// Its service endpoint, on which timed receives.
    service: u64,
    /// The `rtc` class's endpoint.
    class: u64,
    /// The RTC driver's endpoint.
    driver: u64,
}

/// A SEND on `endpoint` carrying `rights`, badged [`OWN_BADGE`].
fn own_send(endpoint: u64, rights: u64) -> u64
{
    syscall::cap_derive_badge(endpoint, rights, OWN_BADGE)
        .unwrap_or_else(|e| panic!("{RTC_ANSWER}: deriving a SEND failed ({e})"))
}

/// Start a timed of the phase's own and serve its bootstrap round.
fn start_own_timed() -> OwnTimed
{
    let endpoint = || {
        std::os::seraph::create_endpoint()
            .unwrap_or_else(|| panic!("{RTC_ANSWER}: endpoint creation failed"))
    };
    let (creator, service, class, driver) = (endpoint(), endpoint(), endpoint(), endpoint());
    let (process, thread) = start_timed(own_send(creator, syscall::RIGHTS_EP_SEND), RTC_ANSWER);
    let receive = syscall::cap_derive(service, syscall::RIGHTS_ALL)
        .unwrap_or_else(|e| panic!("{RTC_ANSWER}: deriving the service endpoint failed ({e})"));
    // SAFETY: the buffer is this thread's registered IPC buffer page.
    unsafe {
        ipc::bootstrap::serve_round_watched(
            creator,
            OWN_BADGE,
            std::os::seraph::current_ipc_buf(),
            true,
            &[receive, own_send(class, syscall::RIGHTS_EP_SEND_GRANT)],
            &[0b11],
            ipc::bootstrap::WATCH_POLL_MS,
            || ipc::bootstrap::thread_cap_death(thread),
        )
    }
    .unwrap_or_else(|failure| panic!("{RTC_ANSWER}: timed's bootstrap ({failure:?})"));
    OwnTimed {
        process,
        thread,
        creator,
        service,
        class,
        driver,
    }
}

/// Take timed's next request on `endpoint`, which must be `label`, and answer
/// it with `reply`.
fn answer_own_timed(endpoint: u64, label: u64, reply: &IpcMessage)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is this thread's registered IPC buffer page.
    let request = unsafe { ipc::ipc_recv_timeout(endpoint, ipc_buf, STEP_BOUND_MS.into()) }
        .unwrap_or_else(|e| panic!("{RTC_ANSWER}: no request {label:#x} from timed ({e})"));
    assert_eq!(request.label, label, "{RTC_ANSWER}: timed's request");
    // SAFETY: as above.
    unsafe { ipc::ipc_reply(reply, ipc_buf) }
        .unwrap_or_else(|e| panic!("{RTC_ANSWER}: the reply to {label:#x} failed ({e})"));
}

/// Serve `own`, as devmgr, a driver of the `rtc` class.
fn serve_own_class(own: &OwnTimed)
{
    let served = IpcMessage::builder(devmgr_errors::SUCCESS)
        .cap(own_send(own.driver, syscall::RIGHTS_EP_SEND_GRANT))
        .build();
    answer_own_timed(own.class, devmgr_labels::QUERY_DEVICE, &served);
}

/// Take the next read of `own`'s timed, as its driver, for at most
/// [`READ_LOOK_MS`], and answer it with the time: whether there was one.
fn serve_own_read(own: &OwnTimed, time: &IpcMessage) -> bool
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is this thread's registered IPC buffer page.
    match unsafe { ipc::ipc_recv_timeout(own.driver, ipc_buf, READ_LOOK_MS) }
    {
        Ok(request) => assert_eq!(
            request.label,
            rtc_labels::RTC_GET_EPOCH_TIME,
            "{RTC_ANSWER}: timed's request"
        ),
        Err(e) if e == syscall_abi::SyscallError::WouldBlock as i64 => return false,
        Err(e) => panic!("{RTC_ANSWER}: receiving timed's read failed ({e})"),
    }
    // SAFETY: as above.
    unsafe { ipc::ipc_reply(time, ipc_buf) }
        .unwrap_or_else(|e| panic!("{RTC_ANSWER}: the reply to a read failed ({e})"));
    true
}

/// Ask the timed that receives on `service` for the time, in the case `case`.
fn ask_own_timed(service: u64, case: &str) -> IpcMessage
{
    let client = own_send(service, syscall::RIGHTS_EP_SEND);
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let request = IpcMessage::new(timed_labels::GET_WALL_TIME);
    // SAFETY: ipc_buf is this thread's registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call_timeout(client, &request, ipc_buf, STEP_BOUND_MS) }
        .unwrap_or_else(|e| panic!("{RTC_ANSWER}: {case}: timed does not serve, err={e}"));
    let _ = syscall::cap_delete(client);
    reply
}

/// Hold the read of `own`'s timed for [`HOLD`], answer it with `time`, and serve
/// the reads after it until timed has answered a `GET_WALL_TIME`: that answer.
fn hold_own_read(own: &OwnTimed, time: &IpcMessage) -> IpcMessage
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is this thread's registered IPC buffer page.
    let held = unsafe { ipc::ipc_recv_timeout(own.driver, ipc_buf, STEP_BOUND_MS.into()) }
        .unwrap_or_else(|e| panic!("{RTC_ANSWER}: no read from timed ({e})"));
    assert_eq!(
        held.label,
        rtc_labels::RTC_GET_EPOCH_TIME,
        "{RTC_ANSWER}: timed's request"
    );
    std::thread::sleep(HOLD);
    // SAFETY: as above.
    unsafe { ipc::ipc_reply(time, ipc_buf) }
        .unwrap_or_else(|e| panic!("{RTC_ANSWER}: the reply to the held read failed ({e})"));
    let service = own.service;
    let client = std::thread::spawn(move || ask_own_timed(service, "Held"));
    let mut again = false;
    while !client.is_finished()
    {
        again |= serve_own_read(own, time);
    }
    assert!(
        again,
        "{RTC_ANSWER}: timed took the time of a held read for the time of its answer"
    );
    client
        .join()
        .unwrap_or_else(|_| panic!("{RTC_ANSWER}: the client of a held timed panicked"))
}

/// Serve the clock to `own`'s timed as `answer` says, give its reply to a
/// `GET_WALL_TIME`, and destroy it.
fn own_timed_reply(own: &OwnTimed, answer: RtcAnswer) -> IpcMessage
{
    let time = IpcMessage::builder(rtc_errors::SUCCESS).word(0, OWN_RTC_US);
    let read = |reply: &IpcMessage| {
        answer_own_timed(own.driver, rtc_labels::RTC_GET_EPOCH_TIME, reply);
        ask_own_timed(own.service, &format!("{answer:?}"))
    };
    let reply = match answer
    {
        RtcAnswer::ExtraCap => read(
            &time
                .cap(own_send(own.driver, syscall::RIGHTS_EP_SEND))
                .build(),
        ),
        RtcAnswer::Time => read(&time.build()),
        RtcAnswer::Held => hold_own_read(own, &time.build()),
    };
    destroy_own_timed(own);
    reply
}

/// Destroy `own` and delete its capabilities.
fn destroy_own_timed(own: &OwnTimed)
{
    // SAFETY: the buffer is this thread's registered IPC buffer page.
    let destroyed = unsafe {
        ipc::ipc_call(
            own.process,
            &IpcMessage::new(procmgr_labels::DESTROY_PROCESS),
            std::os::seraph::current_ipc_buf(),
        )
    };
    assert!(
        matches!(destroyed, Ok(ref r) if r.label == procmgr_errors::SUCCESS),
        "{RTC_ANSWER}: DESTROY_PROCESS of timed failed"
    );
    for cap in [
        own.thread,
        own.process,
        own.creator,
        own.service,
        own.class,
        own.driver,
    ]
    {
        let _ = syscall::cap_delete(cap);
    }
}

/// Create a timed whose creator endpoint is `creator`, a SEND, and start it:
/// its process handle and its main thread's.
fn start_timed(creator: u64, phase: &str) -> (u64, u64)
{
    let (file, size) =
        std::os::seraph::namespace_lookup_file(std::os::seraph::root_dir_cap(), TIMED_BINARY)
            .unwrap_or_else(|e| panic!("{phase}: lookup of {TIMED_BINARY} failed ({e})"));
    let reply = super::procmgr::create_call(
        std::os::seraph::startup_info().procmgr_endpoint,
        procmgr_labels::CREATE_FROM_FILE,
        &[size],
        TIMED_BINARY,
        &[file, creator],
    )
    .unwrap_or_else(|e| panic!("{phase}: CREATE_FROM_FILE failed, err={e}"));
    assert_eq!(
        reply.label,
        procmgr_errors::SUCCESS,
        "{phase}: CREATE_FROM_FILE of timed"
    );
    let &[process, thread] = reply.caps()
    else
    {
        panic!(
            "{phase}: CREATE_FROM_FILE replied {} caps",
            reply.caps().len()
        );
    };
    // SAFETY: the buffer is this thread's registered IPC buffer page.
    let started = unsafe {
        ipc::ipc_call(
            process,
            &IpcMessage::new(procmgr_labels::START_PROCESS),
            std::os::seraph::current_ipc_buf(),
        )
    };
    assert!(
        matches!(started, Ok(ref r) if r.label == procmgr_errors::SUCCESS),
        "{phase}: START_PROCESS of timed failed"
    );
    (process, thread)
}

pub fn system_time_phase(_: &Caps)
{
    fn sample() -> (Instant, SystemTime, Instant)
    {
        let i_pre = Instant::now();
        let t = SystemTime::now();
        let i_post = Instant::now();
        (i_pre, t, i_post)
    }

    let (i_pre0, t0, i_post0) = sample();
    let since_epoch = t0
        .duration_since(UNIX_EPOCH)
        .expect("SystemTime::now must be at or after UNIX_EPOCH");
    // Every machine the harness boots has an RTC that a platform device
    // record describes (the CMOS RTC on x86-64, the goldfish RTC on riscv64),
    // and devmgr settles that driver's bind pass before it receives timed's
    // query: a UNIX_EPOCH reply means that record or its bind is missing.
    assert!(
        since_epoch != Duration::ZERO,
        "SystemTime returned UNIX_EPOCH: timed has no wall clock, so no RTC \
         driver is bound to the machine's RTC record",
    );

    let secs = since_epoch.as_secs();
    assert!(
        secs >= SYSTEM_TIME_AFTER_2024_SECS,
        "SystemTime returned {secs}s, before 2024-01-01 — \
         timed offset miswired or RTC clock not running",
    );
    assert!(
        secs < SYSTEM_TIME_BEFORE_2100_SECS,
        "SystemTime returned {secs}s, after 2100-01-01 — overflow or junk read",
    );

    let target = Duration::from_millis(50);
    while i_post0.elapsed() < target
    {
        core::hint::spin_loop();
    }

    let (i_pre1, t1, i_post1) = sample();
    let sys_delta = t1
        .duration_since(t0)
        .expect("SystemTime monotonicity (wall clock did not run backwards)");

    let mono_min = i_pre1.duration_since(i_post0);
    let mono_max = i_post1.duration_since(i_pre0);

    // Wall (SystemTime, served by `timed`) and monotonic (Instant) both derive
    // from the kernel `ElapsedUs` counter, but `timed` reads it across an IPC
    // round-trip; under SMP oversubscription host descheduling lands that read
    // at a different point than the local `Instant` reads, so the wall delta
    // skews from the tight bracket (~2 ms on a 50 ms window observed under
    // contention). Compare with a coarse slack of half the monotonic interval
    // (10 ms floor for short windows): it admits a wall delta within ~±50% of
    // the elapsed interval — enough to absorb the skew, while still failing a
    // stalled clock or one misrated by more than ~50%. Offset wiring is covered
    // by the 2024/2100 bounds above; the lower bound is additive
    // (`sys_delta + slack >= mono_min`) so it cannot underflow Duration
    // subtraction.
    let slack = mono_max
        .checked_div(2)
        .expect("monotonic interval halved")
        .max(Duration::from_millis(10));
    assert!(
        sys_delta
            .checked_add(slack)
            .expect("SystemTime delta plus slack overflowed")
            >= mono_min
            && sys_delta
                <= mono_max
                    .checked_add(slack)
                    .expect("monotonic interval plus slack overflowed"),
        "SystemTime delta {sys_delta:?} outside Instant bracket \
         [{mono_min:?}, {mono_max:?}] ±{slack:?} — clocks not tracking",
    );

    let (y, mo, dd, hh, mm, ss) = epoch_to_ymdhms(secs);
    std::os::seraph::log!(
        "system_time: wall clock {y:04}-{mo:02}-{dd:02}T{hh:02}:{mm:02}:{ss:02}Z, \
         sys_delta={sys_delta:?} mono_bounds=[{mono_min:?}, {mono_max:?}] slack={slack:?}"
    );
}

/// devmgr's process name in `LIST_PROCESSES`: init creates it from its boot
/// module.
pub(super) const DEVMGR_NAME: &[u8] = b"devmgr";

/// How long the RTC create-retry phase waits for each of devmgr's lines and
/// for the retried driver with nothing logged: past the longest pause between
/// devmgr's retries (32 s, `retry_delay_ms` in
/// services/devmgr/firmware/src/restart.rs), its whole schedule (63 s) and a
/// settle bound. A test wait bound.
const RETRY_STALL: Duration = Duration::from_secs(90);

/// Have devmgr's restart of the RTC driver refused while memory is critical,
/// and require devmgr to retry its create until the driver starts (see the
/// module documentation).
pub fn rtc_create_retry_phase(caps: &Caps)
{
    let phase = "rtc_create_retry";
    if !super::fixtures::staged(svctest_fixtures::Fixture::Memhog)
    {
        super::fixtures::skip(phase, svctest_fixtures::Fixture::Memhog);
        return;
    }
    if !super::oom::gate_staged(phase)
    {
        return;
    }
    let authority = caps.debug_authority;
    assert_ne!(authority, 0, "{phase}: no debug authority");
    assert_ne!(caps.logd_query, 0, "{phase}: no logd.query seed");
    // Awaited before devmgr's main thread is stopped.
    let up = ServersUp::await_all(caps, phase);
    // devmgr's lines name the driver by its declared name, the last part of
    // its install path.
    let driver = RTC_DRIVER_NAME
        .rsplit(|&b| b == b'/')
        .next()
        .unwrap_or(RTC_DRIVER_NAME);

    assert_ne!(caps.rtc_class, 0, "{phase}: no devmgr.class.rtc seed");
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is this thread's registered IPC buffer page.
    let (ordinal, served) = unsafe { ipc::first_device_from(caps.rtc_class, 0, ipc_buf) }
        .unwrap_or_else(|e| panic!("{phase}: devmgr serves no RTC driver ({e:?})"));
    let _ = syscall::cap_delete(served);
    let devmgr = super::crash::badge_named(authority, DEVMGR_NAME)
        .unwrap_or_else(|| panic!("{phase}: LIST_PROCESSES lists no devmgr"));
    let rtc = super::crash::badge_named(authority, RTC_DRIVER_NAME)
        .unwrap_or_else(|| panic!("{phase}: LIST_PROCESSES lists no RTC driver"));
    let threads = attach(authority, devmgr, phase);
    let control = *threads
        .first()
        .unwrap_or_else(|| panic!("{phase}: the devmgr attach returned no main thread"));
    let mut suspended = Some(Suspended::new(&[control], phase));
    let killed_us = super::oom::elapsed_us();
    super::logd_sinks::kill(authority, rtc, "RTC");
    await_reclaimed(caps.logd_query, rtc, phase);
    let mut settled = (Settle::TimedOut, 0);
    super::oom::critical_window(caps, up, phase, || {
        // The driver's death post waits on devmgr's queue: the restart it
        // admits makes its create now, with the pool at the growth floor.
        drop(suspended.take());
        settled = await_settle(caps.rtc_class, ordinal);
    });
    detach(authority, devmgr, threads, phase);
    let next = ordinal.saturating_add(1);
    let (settled, live) = settled;
    match settled
    {
        Settle::NoDriver =>
        {}
        Settle::Served => panic!(
            "{phase}: devmgr served the restarted RTC driver at ordinal {next} while memory was \
             critical: procmgr refused none of its creates"
        ),
        Settle::TransferFailed => panic!(
            "{phase}: a query of the RTC driver at ordinal {ordinal} arrived as \
             IPC_REPLY_TRANSFER_FAILED after {live} answers that named it: devmgr's reply lost its \
             cap to the driver's withdrawal"
        ),
        Settle::Failed(e) => panic!("{phase}: querying the RTC class in the window ({e:?})"),
        Settle::TimedOut => panic!(
            "{phase}: devmgr did not withdraw the RTC driver at ordinal {ordinal} \
             before the wait's bound"
        ),
    }

    let refused_us = await_line(
        caps.logd_query,
        &[driver, b": create refused, ", b" retry=1 limit="],
        killed_us,
        phase,
    );
    await_served(caps.rtc_class, next, phase);
    assert!(
        super::crash::badge_named(authority, RTC_DRIVER_NAME).is_some_and(|b| b != rtc),
        "{phase}: devmgr serves an RTC driver LIST_PROCESSES does not list as a new process"
    );
    let retried_us = await_line(
        caps.logd_query,
        &[driver, b": create retried, retry="],
        refused_us,
        phase,
    );
    let took = retried_us.saturating_sub(refused_us) / 1000;
    std::os::seraph::log!(
        "rtc_create_retry: first create retry {took} ms after the refused restart, {live} \
         answers named the dead driver before WITHDRAWN"
    );
}

/// Wait until procmgr has torn down the killed process `badge` and memmgr has
/// reclaimed it: until logd, asked through `query`, lists the process's slot
/// or its crash report's as evicted by a death. procmgr posts the death to logd
/// as the teardown's last step (`services/procmgr/src/endings.rs`
/// `TeardownTail::finish`). A resync of logd's can evict the slot before that,
/// under another state (`ipc::log_query::SLOT_EVICTED_RESYNC`), which the death
/// then replaces. The kill makes a crash report, so there is a slot whether or
/// not the driver logged a line to this logd.
fn await_reclaimed(query: u64, badge: u64, phase: &str)
{
    let report = ipc::log_labels::crash_report_badge(badge);
    Progress::new(query)
        .until(Duration::from_millis(10), |_| {
            super::procmgr::logd_slots(query)
                .iter()
                .any(|&(slot, state, ..)| {
                    (slot == badge || slot == report) && state == ipc::log_query::SLOT_EVICTED_DEATH
                })
                .then_some(())
        })
        .unwrap_or_else(|why| {
            panic!(
                "{phase}: logd has not evicted the killed RTC driver's slot, so its memory may \
                 not be back: {why}"
            )
        });
}

/// What the `rtc` class answered at the end of devmgr's restart of the RTC
/// driver ([`await_settle`]).
#[derive(Clone, Copy)]
enum Settle
{
    /// The restart settled with no driver at the next ordinal: its create
    /// was refused and its retry queued, or the restart failed.
    NoDriver,
    /// A driver is served at the next ordinal: the restart's create was made.
    Served,
    /// A query of the dead ordinal arrived as `IPC_REPLY_TRANSFER_FAILED`:
    /// devmgr's reply named the driver and lost its cap.
    TransferFailed,
    /// A query failed or was refused otherwise.
    Failed(ipc::ClassCallError),
    /// The dead driver's ordinal did not read `WITHDRAWN` before
    /// [`Progress`] ended the wait.
    TimedOut,
}

/// Wait, through `class`, the `rtc` class's SEND, for devmgr's restart of
/// the driver it served at `dead` to settle: until `dead` answers
/// `WITHDRAWN`, read back to back, yielding between the reads, then once at
/// the next ordinal. Back to back, a read
/// that names the dead driver is likely, not certain, to be in flight when
/// devmgr's withdrawal revokes the driver's endpoint; such a reply that
/// arrives without its cap is [`Settle::TransferFailed`]. The count beside
/// the outcome is the reads that named the dead driver, which shows whether
/// one was made. devmgr counts the withdrawal in the hold of its registry lock
/// that takes the dead driver out, and posts the restart in the hold that ends
/// that count. A query at an ordinal with no driver waits for the withdrawal,
/// at most `WITHDRAWAL_WAIT` in all, and then for the posted job
/// (services/devmgr/docs/responsibilities.md § When a driver restarts), so
/// that query answers once the restart has settled: `NO_DEVICE` when its
/// create was refused, the driver when it was made. It also answers
/// `NO_DEVICE` when the withdrawal outlasts that bound. Runs inside the critical
/// window: allocates nothing and logs nothing.
fn await_settle(class: u64, dead: u64) -> (Settle, u32)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let mut progress = Progress::start().stalled_after(RETRY_STALL);
    let mut live = 0u32;
    loop
    {
        // SAFETY: ipc_buf is this thread's registered IPC buffer page.
        match unsafe { ipc::query_device(class, dead, ipc_buf) }
        {
            Ok(served) =>
            {
                let _ = syscall::cap_delete(served);
                live = live.saturating_add(1);
            }
            Err(ipc::ClassCallError::Refused(ipc::devmgr_errors::WITHDRAWN)) => break,
            Err(ipc::ClassCallError::Refused(syscall::IPC_REPLY_TRANSFER_FAILED)) =>
            {
                return (Settle::TransferFailed, live);
            }
            Err(e) => return (Settle::Failed(e), live),
        }
        progress.look();
        if progress.over()
        {
            return (Settle::TimedOut, live);
        }
        let _ = syscall::thread_yield();
    }
    // SAFETY: ipc_buf is this thread's registered IPC buffer page.
    let settled = match unsafe { ipc::query_device(class, dead.saturating_add(1), ipc_buf) }
    {
        Ok(served) =>
        {
            let _ = syscall::cap_delete(served);
            Settle::Served
        }
        Err(ipc::ClassCallError::Refused(ipc::devmgr_errors::NO_DEVICE)) => Settle::NoDriver,
        Err(e) => Settle::Failed(e),
    };
    (settled, live)
}

/// Wait until devmgr serves a driver at the `rtc` class's ordinal `next`,
/// through `class`, the class's SEND: the retried driver, which the next
/// phase kills at once, and whose death devmgr restarts only once its batch
/// has settled and served it (services/devmgr/docs/responsibilities.md § When
/// a driver restarts). A listed driver can still be in its batch. The query
/// waits while a retry's settle runs and answers `NO_DEVICE` between the
/// retries.
fn await_served(class: u64, next: u64, phase: &str)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let served = Progress::start()
        .stalled_after(RETRY_STALL)
        .until(POLL_INTERVAL, |_| {
            // SAFETY: ipc_buf is this thread's registered IPC buffer page.
            match unsafe { ipc::query_device(class, next, ipc_buf) }
            {
                Ok(served) =>
                {
                    let _ = syscall::cap_delete(served);
                    Some(())
                }
                Err(ipc::ClassCallError::Refused(ipc::devmgr_errors::NO_DEVICE)) => None,
                Err(e) => panic!("{phase}: querying the RTC class at ordinal {next} ({e:?})"),
            }
        });
    if let Err(why) = served
    {
        panic!("{phase}: devmgr's retries did not serve the RTC driver at ordinal {next}: {why}");
    }
}

/// Attach to devmgr, `process`: the caps of its threads, main thread first, as many
/// as one reply carries.
pub(super) fn attach(authority: u64, process: u64, phase: &str) -> Vec<u64>
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let msg = IpcMessage::builder(procmgr_labels::ATTACH_PROCESS)
        .word(0, process)
        .word(1, 0)
        .build();
    // SAFETY: ipc_buf is this thread's registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(authority, &msg, ipc_buf) }
        .unwrap_or_else(|e| panic!("{phase}: ATTACH_PROCESS of devmgr failed ({e})"));
    assert_eq!(
        reply.label,
        procmgr_errors::SUCCESS,
        "{phase}: ATTACH_PROCESS of devmgr refused ({:#x})",
        reply.label
    );
    reply.caps().to_vec()
}

/// Let go of devmgr, `process` (`DETACH_PROCESS`), and delete its thread
/// caps.
pub(super) fn detach(authority: u64, process: u64, threads: Vec<u64>, phase: &str)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let msg = IpcMessage::builder(procmgr_labels::DETACH_PROCESS)
        .word(0, process)
        .build();
    // SAFETY: ipc_buf is this thread's registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(authority, &msg, ipc_buf) }
        .unwrap_or_else(|e| panic!("{phase}: DETACH_PROCESS of devmgr failed ({e})"));
    assert_eq!(
        reply.label,
        procmgr_errors::SUCCESS,
        "{phase}: DETACH_PROCESS of devmgr refused ({:#x})",
        reply.label
    );
    for cap in threads
    {
        let _ = syscall::cap_delete(cap);
    }
}

/// The stamp of the oldest entry of logd's history, through `query`, that is
/// stamped at or after `after_us` and holds every one of `parts`, read every
/// [`POLL_INTERVAL`] until one is there. A failed read is read again.
fn await_line(query: u64, parts: &[&[u8]], after_us: u64, phase: &str) -> u64
{
    let holds = |bytes: &[u8]| {
        parts
            .iter()
            .all(|part| bytes.windows(part.len()).any(|w| w == *part))
    };
    Progress::new(query)
        .stalled_after(RETRY_STALL)
        .until(POLL_INTERVAL, |progress| {
            // The history is in receipt order, not stamp order (a queued line
            // is stamped when it was emitted), so the least stamp is taken.
            let mut oldest: Option<u64> = None;
            let read = progress.read(|entry| {
                if entry.us >= after_us && holds(entry.bytes)
                {
                    oldest = Some(oldest.map_or(entry.us, |us| us.min(entry.us)));
                }
            });
            oldest.filter(|_| read)
        })
        .unwrap_or_else(|why| {
            let shown: Vec<_> = parts.iter().map(|p| String::from_utf8_lossy(p)).collect();
            panic!(
                "{phase}: logd's history holds no line with {shown:?} stamped after {after_us} \
                 us: {why}"
            )
        })
}

/// Kill the RTC driver, then timed, and require the restarted timed to serve
/// the wall clock (see the module documentation).
pub fn timed_rtc_restart_phase(caps: &Caps)
{
    let authority = caps.debug_authority;
    assert_ne!(authority, 0, "timed_rtc_restart: no debug authority");
    assert_ne!(caps.logd_query, 0, "timed_rtc_restart: no logd.query seed");

    let rtc = super::crash::badge_named(authority, RTC_DRIVER_NAME)
        .expect("timed_rtc_restart: LIST_PROCESSES lists no RTC driver");
    super::logd_sinks::kill(authority, rtc, "RTC");
    super::logd_sinks::await_gone(authority, rtc, RTC_DRIVER_NAME, "RTC");
    let mut progress = Progress::new(caps.logd_query);
    while super::crash::badge_named(authority, RTC_DRIVER_NAME).is_none_or(|b| b == rtc)
    {
        progress.look();
        if let Some(why) = progress.ended()
        {
            panic!("timed_rtc_restart: devmgr did not restart the RTC driver: {why}");
        }
        std::thread::sleep(POLL_INTERVAL);
    }

    let timed = super::crash::badge_named(authority, TIMED_NAME)
        .expect("timed_rtc_restart: LIST_PROCESSES lists no timed");
    super::logd_sinks::kill(authority, timed, "timed");
    super::logd_sinks::await_gone(authority, timed, TIMED_NAME, "timed");

    // A call queues on timed's endpoint, which svcmgr keeps across the
    // restart, until the new instance receives on it, which it may do only
    // once it has waited for its clock, logging nothing. A timed that stays
    // down answers none, so each call ends with the wait.
    let mut progress = Progress::new(caps.logd_query);
    let secs = loop
    {
        let secs = std::os::seraph::with_call_deadline(progress.deadline(), SystemTime::now)
            .duration_since(UNIX_EPOCH)
            .expect("SystemTime::now must be at or after UNIX_EPOCH")
            .as_secs();
        if secs != 0
        {
            break secs;
        }
        progress.look();
        if let Some(why) = progress.ended()
        {
            panic!(
                "timed_rtc_restart: SystemTime::now gave no time after the RTC driver and timed were \
                 killed; timed did not answer, or has no wall clock: {why}"
            );
        }
        std::thread::sleep(POLL_INTERVAL);
    };
    assert!(
        (SYSTEM_TIME_AFTER_2024_SECS..SYSTEM_TIME_BEFORE_2100_SECS).contains(&secs),
        "timed_rtc_restart: the restarted timed gives {secs}s, outside 2024 to 2100"
    );
    std::os::seraph::log!("timed_rtc_restart: wall clock {secs} s after the restarts");
}
