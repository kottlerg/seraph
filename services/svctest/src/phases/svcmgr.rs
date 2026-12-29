// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/svcmgr.rs

//! svcmgr service surface: the request gate of its service endpoint, as reached
//! through svctest's per-process `service_registry_cap`, the SEND svcmgr
//! publishes under `svcmgr` and the `svcmgr.grant` seed; the request gate of
//! its stop endpoint, as reached through the stop-authority SEND; and the gate
//! of the `stopsrc` fixture, a stop source svcmgr lists.

use std::os::seraph::startup_info;
use std::os::seraph::thread::BuilderExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use ipc::gate::{BadgeLayout, REQUEST_REFUSED, Refusal, refusal_of};
use ipc::{stop_labels, stopsrc_labels, svcmgr_labels};
use svctest_fixtures::Fixture;

use super::fixtures;
use crate::bootstrap::Caps;
use crate::ipc_util::gate::GateCheck;
use crate::runner::Phase;

/// The svcmgr phases, in run order.
pub fn phases() -> &'static [Phase]
{
    &[
        Phase {
            name: "svcmgr_gate",
            run: svcmgr_gate_phase,
        },
        Phase {
            name: "stopsrc_gate",
            run: stopsrc_gate_phase,
        },
        Phase {
            name: "svcmgr_published_send_badged",
            run: svcmgr_published_send_badged_phase,
        },
        Phase {
            name: "svcmgr_stray_caps",
            run: svcmgr_stray_caps_phase,
        },
        Phase {
            name: "svcmgr_seed_only_names_refused",
            run: svcmgr_seed_only_names_refused_phase,
        },
        Phase {
            name: "svcmgr_second_seed_round",
            run: svcmgr_second_seed_round_phase,
        },
        Phase {
            name: "svcmgr_worker_fault_restart",
            run: svcmgr_worker_fault_restart_phase,
        },
        Phase {
            name: "svcmgr_boot_death",
            run: svcmgr_boot_death_phase,
        },
        Phase {
            name: "svcmgr_one_shot_death",
            run: svcmgr_one_shot_death_phase,
        },
        Phase {
            name: "svcmgr_stop_service",
            run: svcmgr_stop_service_phase,
        },
    ]
}

/// How long a phase waits for a fixture's provided name to be published, in
/// milliseconds: svcmgr may launch the fixture after svctest.
const FIXTURE_PUBLISH_WAIT_MS: u64 = 10_000;

/// End to end: a terminal fault of a thread other than the main thread of a
/// supervised service reaches svcmgr, which restarts the service under its
/// `restart = on-failure` policy. The `crasher` fixture's `worker-fault`
/// role (`rootfs/system/config/svcmgr/tests/crasher-worker.svc`) serves
/// `ipc::restart_probe_labels` on the name it provides: the phase reads the
/// instance's nonce, has a worker thread fault, and reads the nonce again
/// through the same SEND. procmgr's stop of the old instance ends its main
/// thread with no death post, so only svcmgr's address-space observer sees the
/// death; the second read is queued on the provided endpoint until the
/// restarted instance answers it with a new nonce, within
/// [`RESTART_WAIT_MS`]. Were the death not routed, no instance would receive
/// again and that call would expire.
///
/// Before the fault the phase leaves svcmgr a wake whose request is gone
/// ([`lapse_request`]), so the restart also shows that svcmgr went back to its
/// wait set, which reports the death, rather than wait on its endpoint for the
/// next request (docs/ipc-design.md § Waiting on Multiple Sources). The
/// fixture's recipe has `state = yes` (the image ships no
/// directory for it), so svcmgr makes its state directory before the launch
/// and the restart, and each serving instance writes its nonce there: the
/// phase reads [`WORKER_INSTANCE`] after each nonce and requires the nonce
/// that instance answered.
///
/// The phase runs when the staged fixture set declares the fixture
/// ([`super::fixtures`]) and is skipped otherwise; once staged, the name must
/// be published within [`FIXTURE_PUBLISH_WAIT_MS`].
fn svcmgr_worker_fault_restart_phase(caps: &Caps)
{
    use ipc::restart_probe_labels as probe;

    let phase = "svcmgr_worker_fault_restart";
    if !fixtures::staged(Fixture::CrasherWorker)
    {
        fixtures::skip(phase, Fixture::CrasherWorker);
        return;
    }
    assert_ne!(caps.svcmgr_grant, 0, "{phase}: no svcmgr.grant seed");
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let fixture = worker_fixture(phase);
    let nonce = |what: &str| probe_nonce(fixture, phase, what);

    let before = nonce("first PROBE_INSTANCE");
    assert_instance_recorded(WORKER_INSTANCE, before, phase);
    lapse_request(caps.svcmgr_grant, phase);
    fault_worker(fixture, phase);
    let read = ipc::IpcMessage::new(probe::PROBE_INSTANCE);
    // SAFETY: as above.
    let reply = unsafe { ipc::ipc_call_timeout(fixture, &read, ipc_buf, RESTART_WAIT_MS) }
        .unwrap_or_else(|e| panic!("{phase}: no instance answered after the worker fault: {e}"));
    assert_eq!(
        reply.label,
        probe::SUCCESS,
        "{phase}: PROBE_INSTANCE after the worker fault, reply {:#x}",
        reply.label
    );
    let after = reply.word(0);
    assert_ne!(
        before, after,
        "svcmgr_worker_fault_restart: the same instance answered after its worker faulted"
    );
    assert_instance_recorded(WORKER_INSTANCE, after, phase);
    let _ = syscall::cap_delete(fixture);
}

/// How long the worker-fault fixture's restarted instance may take to answer.
/// A test wait bound.
const RESTART_WAIT_MS: u32 = 30_000;

/// svcmgr's scheduling level, the lowest strict-priority one, and the top of
/// svctest's band (`svctest.svc`'s `sched_max`).
const SVCMGR_LEVEL: u8 = ipc::sched_policy::SVCMGR_PRIORITY;

/// The threads [`lapse_request`] spins on each CPU: two, so that one is
/// always queued ahead of a woken svcmgr with its whole time slice to run.
const LAPSE_SPINNERS: u32 = 2;

/// Calls [`lapse_request`] makes at most before one lapses.
const LAPSE_CALLS: u32 = 100;

/// How long [`lapse_request`]'s threads hold the CPUs at most, should its
/// caller never finish.
const LAPSE_HOLD: Duration = Duration::from_secs(10);

/// A label svcmgr does not serve, so its gate refuses the request and deletes
/// the cap it carried, should svcmgr receive it.
const LAPSE_LABEL: u64 = 0x7FFF;

/// Wake svcmgr with a request that is gone before svcmgr receives it.
///
/// [`LAPSE_SPINNERS`] threads spin on every CPU at svcmgr's level, so svcmgr,
/// once woken, is queued behind them on whichever CPU it is placed: it waits
/// out what is left of the running thread's time slice and then the whole
/// slice of the other, 10 ms. The call that wakes it, made from a further thread
/// at that level, expires after 1 ms. One thread a CPU would not do: svcmgr
/// would wait for the rest of one slice alone, and an answered call starts the
/// caller's next wait and that CPU's next slice together, so each later call
/// would again find the slice at its end and be answered.
///
/// The kernel reports an expiry the same way when svcmgr had received the
/// request, so each call carries a cap: a receive moves it out of svctest's
/// `CSpace`, and one still there after the expiry shows that svcmgr never
/// received the request. A host that stalls the caller's CPU can let svcmgr
/// in first, so the call is made again until one lapses. svcmgr then takes the
/// wake once the threads end, and finds nothing queued.
///
/// `grant` is the `svcmgr.grant` seed, whose `GRANT` lets a call carry a cap.
fn lapse_request(grant: u64, phase: &'static str)
{
    let cpus = syscall::system_info(syscall_abi::SystemInfoType::CpuCount as u64)
        .unwrap_or_else(|e| panic!("{phase}: CPU count query failed: {e}"));
    let cpus = u32::try_from(cpus).expect("CPU count above u32");
    let threads = cpus.saturating_mul(LAPSE_SPINNERS);
    let probe = std::os::seraph::create_endpoint()
        .unwrap_or_else(|| panic!("{phase}: no endpoint for the call's cap"));
    let spinning = Arc::new(AtomicU32::new(0));
    let go = Arc::new(AtomicBool::new(false));
    let done = Arc::new(AtomicBool::new(false));

    let spinners: Vec<_> = (0..cpus)
        .flat_map(|cpu| (0..LAPSE_SPINNERS).map(move |_| cpu))
        .map(|cpu| {
            let (spinning, go, done) = (spinning.clone(), go.clone(), done.clone());
            thread::Builder::new()
                .spawn_at_priority(SVCMGR_LEVEL, move || {
                    super::threading::pin_self(cpu);
                    // Asleep until every thread is made, which the phase's own
                    // thread, below this level, could not do beside spinning ones.
                    while !go.load(Ordering::Acquire)
                    {
                        let _ = syscall::thread_sleep(1);
                    }
                    spinning.fetch_add(1, Ordering::AcqRel);
                    let began = Instant::now();
                    while !done.load(Ordering::Acquire) && began.elapsed() < LAPSE_HOLD
                    {
                        core::hint::spin_loop();
                    }
                })
                .unwrap_or_else(|e| panic!("{phase}: spawning a spinning thread: {e}"))
        })
        .collect();
    let caller = {
        let (spinning, done) = (spinning, done);
        let go = go.clone();
        thread::Builder::new()
            .spawn_at_priority(SVCMGR_LEVEL, move || {
                super::threading::pin_self(0);
                while !go.load(Ordering::Acquire) || spinning.load(Ordering::Acquire) < threads
                {
                    let _ = syscall::thread_sleep(1);
                }
                let lapsed = (1..=LAPSE_CALLS).find(|_| request_lapses(grant, probe, phase));
                done.store(true, Ordering::Release);
                lapsed
            })
            .unwrap_or_else(|e| panic!("{phase}: spawning the calling thread: {e}"))
    };
    go.store(true, Ordering::Release);
    let lapsed = caller.join().expect("the calling thread panicked");
    for spinner in spinners
    {
        spinner.join().expect("a spinning thread panicked");
    }
    let _ = syscall::cap_delete(probe);
    let calls = lapsed.unwrap_or_else(|| {
        panic!("{phase}: svcmgr received {LAPSE_CALLS} calls of 1 ms behind spinning threads")
    });
    std::os::seraph::log!("{phase}: a request to svcmgr lapsed, calls={calls}");
}

/// Send svcmgr one call of 1 ms through `grant`, carrying a SEND on `probe`,
/// and return whether it expired with svcmgr never having received it.
fn request_lapses(grant: u64, probe: u64, phase: &str) -> bool
{
    let carried = syscall::cap_derive(probe, syscall::RIGHTS_EP_SEND)
        .unwrap_or_else(|e| panic!("{phase}: deriving the call's cap: {e}"));
    let msg = ipc::IpcMessage::builder(LAPSE_LABEL).cap(carried).build();
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is this thread's registered IPC buffer.
    let sent = unsafe { ipc::ipc_call_timeout(grant, &msg, ipc_buf, 1) };
    let kept = syscall::cap_info(carried, syscall::CAP_INFO_TAG_RIGHTS).is_ok();
    let _ = syscall::cap_delete(carried);
    match sent
    {
        Ok(_) => false,
        Err(e) if e == syscall_abi::SyscallError::WouldBlock as i64 => kept,
        Err(e) => panic!("{phase}: a call to svcmgr failed: {e}"),
    }
}

/// The worker-fault fixture's instance file, in the state directory its
/// recipe's `state = yes` names (`services/fixtures/service-modes/src/crasher.rs`
/// `INSTANCE_FILE`, there named in the fixture's own namespace).
const WORKER_INSTANCE: &str = "/data/machine/state/crasher-worker/instance";

/// The boot-fault fixture's instance file, as [`WORKER_INSTANCE`] is the
/// worker-fault fixture's.
const BOOT_FAULT_INSTANCE: &str = "/data/machine/state/crasher-boot/instance";

/// Require the instance file `path` of a `state = yes` fixture to hold
/// `nonce`, little-endian: the serving instance writes it before it answers,
/// so it is there once that instance's nonce was read.
fn assert_instance_recorded(path: &str, nonce: u64, phase: &str)
{
    let read = std::fs::read(path).unwrap_or_else(|e| panic!("{phase}: reading {path}: {e}"));
    assert_eq!(
        read,
        nonce.to_le_bytes(),
        "{phase}: {path} does not hold the nonce of the instance that answered"
    );
}

/// The boot-fault fixture's token, which an instance that finds it removes
/// before it dies (`services/fixtures/service-modes/src/crasher.rs` `BOOT_FAULT_TOKEN`, there
/// named in the fixture's own namespace), in the state directory its recipe's
/// `state = yes` names.
pub(super) const BOOT_FAULT_TOKEN: &str = "/data/machine/state/crasher-boot/die-early";

/// The name the boot-fault fixture provides.
pub(super) const BOOT_FAULT_NAME: &[u8] = b"crasher.boot";

/// End to end: svcmgr routes the death of a service that dies before its
/// bootstrap request, on its first launch and on a restart, by its restart
/// policy (`services/svcmgr/docs/restart-protocol.md` § Death detection). The
/// `crasher` fixture's `boot-fault` role
/// (`rootfs/system/config/svcmgr/tests/crasher-boot.svc`, `restart = on_failure`)
/// removes the token [`BOOT_FAULT_TOKEN`] and faults before its request when
/// it finds it, and otherwise writes its nonce to [`BOOT_FAULT_INSTANCE`] and
/// serves `ipc::restart_probe_labels` on the name it provides; the phase
/// requires each nonce it reads in that file. The root partition ships the
/// token in the fixture's state directory, so the first launch dies
/// before its request: the phase reads an instance's nonce, which only an
/// instance svcmgr started after routing that death can answer, and requires
/// the token gone. It then writes the token, has a worker thread of the
/// answering instance fault, and reads the nonce again: the restart svcmgr
/// makes takes the token and dies before its request, and only the restart
/// after that one answers, with a new nonce. The deaths take three restarts,
/// inside svcmgr's restart budget. The phase writes the token again at its
/// end, so a later boot of the same image takes the first-launch case again.
///
/// A death svcmgr did not see would not show in the nonces: the round it left
/// open ends at its bound (`ipc::bootstrap::ROUNDS_BOUND_MS`), and svcmgr
/// destroys and restarts the instance as one that hung. So once svcmgr has
/// logged the restart, logd's history must hold its line for the death in
/// bootstrap, stamped after the fault, and no line of this boot for an instance
/// of the fixture that hung in bootstrap. That line of the first launch may
/// have left the history by then, but both launches watch the child through
/// one function (`services/svcmgr/src/definitions/launch.rs`
/// `serve_boot_slots`).
///
/// The phase runs when the staged fixture set declares the fixture
/// ([`super::fixtures`]) and is skipped otherwise.
fn svcmgr_boot_death_phase(caps: &Caps)
{
    let phase = "svcmgr_boot_death";
    if !fixtures::staged(Fixture::CrasherBoot)
    {
        fixtures::skip(phase, Fixture::CrasherBoot);
        return;
    }
    assert_ne!(caps.logd_query, 0, "{phase}: no logd.query seed");
    let fixture = provided_endpoint(BOOT_FAULT_NAME, phase);
    let nonce = |what: &str| probe_nonce(fixture, phase, what);
    let write_token = || {
        std::fs::write(BOOT_FAULT_TOKEN, b"")
            .unwrap_or_else(|e| panic!("{phase}: writing {BOOT_FAULT_TOKEN}: {e}"));
    };

    let before = nonce("PROBE_INSTANCE after the first launch");
    assert_instance_recorded(BOOT_FAULT_INSTANCE, before, phase);
    assert!(
        !recipe_staged(BOOT_FAULT_TOKEN, phase),
        "{phase}: the token is still there: no instance died before its bootstrap request"
    );

    write_token();
    let faulted_us = super::oom::elapsed_us();
    fault_worker(fixture, phase);
    let after = nonce("PROBE_INSTANCE after the restart that died before its request");
    assert_ne!(
        before, after,
        "{phase}: the same instance answered after its worker faulted"
    );
    assert_instance_recorded(BOOT_FAULT_INSTANCE, after, phase);
    assert!(
        !recipe_staged(BOOT_FAULT_TOKEN, phase),
        "{phase}: the token is still there: the restart did not die before its request"
    );
    assert_boot_death_seen(caps.logd_query, faulted_us, phase);

    write_token();
    let _ = syscall::cap_delete(fixture);
}

/// svcmgr's line once a restart of the boot-fault fixture serves
/// (`services/svcmgr/src/restart.rs`), after the lines of the deaths before it.
const BOOT_FAULT_RESTARTED: &[u8] = b"service restarted: crasher-boot";
/// The start of svcmgr's line for an instance of it that died before its
/// bootstrap request.
const BOOT_FAULT_DIED: &[u8] = b"crasher-boot died in bootstrap";
/// The start of svcmgr's line for one whose bootstrap round reached its bound
/// (`svcmgr_defs::boot_round::HungInBootstrap`).
const BOOT_FAULT_HUNG: &[u8] = b"crasher-boot hung in bootstrap";

/// Require logd's history, read through `query`, to show that svcmgr saw the
/// death in bootstrap that followed the fault at `faulted_us` after boot, and
/// that no instance of the fixture was taken for hung in this boot.
fn assert_boot_death_seen(query: u64, faulted_us: u64, phase: &str)
{
    let _ = super::logd_restart::await_line_after(query, BOOT_FAULT_RESTARTED, faulted_us, phase);
    let (mut died, mut hung) = (false, false);
    let holds = |bytes: &[u8], line: &[u8]| super::logd_restart::contains(bytes, line);
    super::procmgr::logd_history_each(query, None, |entry| {
        if entry.origin != ipc::log_query::ORIGIN_PREVIOUS
        {
            died |= entry.us >= faulted_us && holds(entry.bytes, BOOT_FAULT_DIED);
            hung |= holds(entry.bytes, BOOT_FAULT_HUNG);
        }
        true
    });
    assert!(
        !hung,
        "{phase}: svcmgr took an instance that died before its request for one that hung: it \
         missed the death and waited for the round's bound"
    );
    assert!(
        died,
        "{phase}: svcmgr logged no death in bootstrap after the worker's fault"
    );
}

/// The name the one-shot fixture provides.
const ONE_SHOT_NAME: &[u8] = b"crasher.once";

/// svcmgr's lines about the one-shot fixture's death, in the order
/// `services/svcmgr/src/restart.rs` `handle_death` writes them: the death,
/// and the restart policy's decision.
const ONE_SHOT_LINES: [&[u8]; 2] = [
    b"service died: crasher-once",
    b"not restarted by policy: crasher-once",
];

/// End to end: svcmgr observes and logs the death of a service it launched
/// under `restart = never`, and does not restart it
/// (`services/svcmgr/docs/restart-protocol.md` § Supervision hierarchy). The
/// `crasher` fixture's `worker-fault` role
/// (`rootfs/system/config/svcmgr/tests/crasher-once.svc`, `restart = never`)
/// serves `ipc::restart_probe_labels` on the name it provides: the phase reads
/// the instance's nonce, checks that the fixture's gate refuses a label it does
/// not serve and a word too many, has a worker thread fault, and requires, in
/// logd's history, svcmgr's `service died:` line for the fixture and its
/// no-restart line, each stamped after the fault. svcmgr's log sender sends
/// both, and a queued line's stamp can be a little late, so the phase requires
/// no order between the two. Were the death not observed, neither line would be
/// written and the phase would fail at its wait bound.
///
/// The phase runs when the staged fixture set declares the fixture
/// ([`super::fixtures`]) and is skipped otherwise.
fn svcmgr_one_shot_death_phase(caps: &Caps)
{
    use ipc::restart_probe_labels as probe;

    let phase = "svcmgr_one_shot_death";
    if !fixtures::staged(Fixture::CrasherOnce)
    {
        fixtures::skip(phase, Fixture::CrasherOnce);
        return;
    }
    assert_ne!(caps.logd_query, 0, "{phase}: no logd.query seed");
    let fixture = provided_endpoint(ONE_SHOT_NAME, phase);
    let _ = probe_nonce(fixture, phase, "PROBE_INSTANCE before the fault");
    // A name's SEND carries no `GRANT`, and no row of the table asks a word or
    // a right, so these are the refusals it can draw.
    let gate = GateCheck {
        table: &probe::TABLE,
        send: fixture,
        server: "crasher-once",
        phase,
    };
    gate.refuses_unknown_label();
    gate.refuses_extra_words(probe::PROBE_INSTANCE);

    let faulted_us = super::oom::elapsed_us();
    fault_worker(fixture, phase);
    let _ = syscall::cap_delete(fixture);
    for line in ONE_SHOT_LINES
    {
        let _ = super::logd_restart::await_line_after(caps.logd_query, line, faulted_us, phase);
    }
}

/// Whether the file at `path` is there; a stat error other
/// than "not found" fails `phase`.
pub(super) fn recipe_staged(path: &str, phase: &str) -> bool
{
    match std::fs::metadata(path)
    {
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => panic!("{phase}: stat {path}: {e:?}"),
    }
}

/// A SEND on the endpoint the worker-fault fixture provides
/// (`ipc::restart_probe_labels::NAME`), as [`provided_endpoint`] resolves it.
pub(super) fn worker_fixture(phase: &str) -> u64
{
    provided_endpoint(ipc::restart_probe_labels::NAME, phase)
}

/// A SEND on the endpoint a fixture provides under `name`, resolved through
/// `QUERY_ENDPOINT` once it is published, within
/// [`FIXTURE_PUBLISH_WAIT_MS`]. The endpoint outlives each instance, so
/// the SEND reaches every restart.
pub(super) fn provided_endpoint(name: &[u8], phase: &str) -> u64
{
    let (registry_cap, ipc_buf) = registry_cap_and_buf(phase);
    let label = ipc::svcmgr_labels::QUERY_ENDPOINT | ((name.len() as u64) << 16);
    let mut waited_ms = 0;
    let fixture = loop
    {
        let msg = ipc::IpcMessage::builder(label).bytes(0, name).build();
        // SAFETY: ipc_buf is the registered IPC buffer.
        let reply = unsafe { ipc::ipc_call(registry_cap, &msg, ipc_buf) }
            .expect("svcmgr QUERY_ENDPOINT ipc_call must return a reply");
        if reply.label == ipc::svcmgr_errors::SUCCESS
        {
            break reply.caps().first().copied().unwrap_or(0);
        }
        assert!(
            waited_ms < FIXTURE_PUBLISH_WAIT_MS,
            "{phase}: {} not published within {FIXTURE_PUBLISH_WAIT_MS} ms, last reply {:#x}",
            String::from_utf8_lossy(name),
            reply.label
        );
        let _ = syscall::thread_sleep(50);
        waited_ms = waited_ms.saturating_add(50);
    };
    assert_ne!(fixture, 0, "{phase}: QUERY_ENDPOINT returned no cap");
    fixture
}

/// The nonce of the worker-fault fixture's running instance, read through
/// `fixture` with `PROBE_INSTANCE`; `what` names the read in a failure.
pub(super) fn probe_nonce(fixture: u64, phase: &str, what: &str) -> u64
{
    use ipc::restart_probe_labels as probe;
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let msg = ipc::IpcMessage::new(probe::PROBE_INSTANCE);
    // SAFETY: ipc_buf is the registered IPC buffer.
    let reply = unsafe { ipc::ipc_call(fixture, &msg, ipc_buf) }
        .unwrap_or_else(|e| panic!("{phase}: {what} call failed: {e:?}"));
    assert_eq!(
        reply.label,
        probe::SUCCESS,
        "{phase}: {what} reply {:#x}",
        reply.label
    );
    reply.word(0)
}

/// [`probe_nonce`], for the instance that follows a stopped one, within
/// [`RESTART_WAIT_MS`]. A stop is answered before procmgr tears the process
/// down, and until then a call can be taken by a receive the stopped instance
/// was parked in; the teardown ends such a call with `Interrupted`, and it is
/// made again.
fn probe_restarted(fixture: u64, phase: &str, what: &str) -> u64
{
    use ipc::restart_probe_labels as probe;
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let msg = ipc::IpcMessage::new(probe::PROBE_INSTANCE);
    let begun = std::time::Instant::now();
    loop
    {
        let spent = u32::try_from(begun.elapsed().as_millis()).unwrap_or(u32::MAX);
        let left = RESTART_WAIT_MS.saturating_sub(spent);
        assert!(
            left > 0,
            "{phase}: {what}: no instance answered within {RESTART_WAIT_MS} ms"
        );
        // SAFETY: ipc_buf is the registered IPC buffer.
        match unsafe { ipc::ipc_call_timeout(fixture, &msg, ipc_buf, left) }
        {
            Ok(reply) =>
            {
                assert_eq!(
                    reply.label,
                    probe::SUCCESS,
                    "{phase}: {what} reply {:#x}",
                    reply.label
                );
                return reply.word(0);
            }
            Err(e) if e == syscall_abi::SyscallError::Interrupted as i64 =>
            {}
            Err(e) => panic!("{phase}: {what} call failed: {e}"),
        }
    }
}

/// Have a worker thread of the crasher instance behind `fixture`, one of the
/// roles that serve `ipc::restart_probe_labels`, fault.
pub(super) fn fault_worker(fixture: u64, phase: &str)
{
    use ipc::restart_probe_labels as probe;
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let msg = ipc::IpcMessage::new(probe::PROBE_FAULT_WORKER);
    // SAFETY: ipc_buf is the registered IPC buffer.
    let reply = unsafe { ipc::ipc_call(fixture, &msg, ipc_buf) }
        .unwrap_or_else(|e| panic!("{phase}: PROBE_FAULT_WORKER call failed: {e:?}"));
    assert_eq!(
        reply.label,
        probe::SUCCESS,
        "{phase}: PROBE_FAULT_WORKER reply {:#x}",
        reply.label
    );
}

/// One entry of a `LIST_CANDIDATES` walk: the candidate's name, its key,
/// its rank and the pages its subtree holds.
#[derive(Debug)]
pub(super) struct Listed
{
    pub(super) name: String,
    pub(super) key: u64,
    pub(super) rank: u64,
    pub(super) pages: u64,
}

/// sessiond's recipe, a stop source (`stop_source = program`) of the default
/// service set, which svctest requires staged ([`super::fixtures`]).
pub(super) const SESSIOND_RECIPE: &str = "/system/config/svcmgr/services/sessiond.svc";

/// The name procmgr lists `stopsrc`'s job under: the first word of its argv,
/// the path of the shared service fixture the job is created from. The
/// fixture's own instances, which svcmgr creates with their recipes' argv, are
/// listed as `service-modes`, and no other process is created from that path.
const STOPSRC_PATH: &[u8] = b"/system/tests/fixtures/service-modes";

/// The pages of the job [`check_source_contained`] has `stopsrc` start: one,
/// since only its process is looked for.
const CONTAIN_JOB_PAGES: u64 = 1;

/// How long [`check_source_contained`] waits, once `stopsrc`'s next instance
/// answers, for procmgr to stop listing the job of the instance that exited.
/// A test wait bound.
const CONTAIN_WAIT_MS: u64 = 2000;

/// Call `label` with `data[0] = word` through `cap`, delete any cap the reply
/// carries, and return the reply label; `what` names the call in a failure.
fn call_label(cap: u64, label: u64, word: u64, what: &str) -> u64
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let msg = ipc::IpcMessage::builder(label).word(0, word).build();
    // SAFETY: ipc_buf is the registered IPC buffer.
    let reply = unsafe { ipc::ipc_call(cap, &msg, ipc_buf) }
        .unwrap_or_else(|e| panic!("{what}: ipc_call failed: {e:?}"));
    for &held in reply.caps()
    {
        let _ = syscall::cap_delete(held);
    }
    reply.label
}

/// Whether svcmgr's service endpoint answers a query, one the gate refuses,
/// within `bound_ms` (not 0). Allocates nothing.
pub(super) fn answers_query(bound_ms: u32) -> bool
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let msg = ipc::IpcMessage::new(svcmgr_labels::QUERY_ENDPOINT);
    let registry_cap = startup_info().service_registry_cap;
    // SAFETY: ipc_buf is the registered IPC buffer.
    unsafe { ipc::ipc_call_timeout(registry_cap, &msg, ipc_buf, bound_ms) }.is_ok()
}

/// [`stop_candidate`], its reply waited for for `bound_ms` (not 0); `None`
/// when none came in time.
pub(super) fn stop_candidate_within(cap: u64, key: u64, bound_ms: u32) -> Option<u64>
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let msg = ipc::IpcMessage::builder(ipc::stop_labels::STOP_CANDIDATE)
        .word(0, key)
        .build();
    // SAFETY: ipc_buf is the registered IPC buffer.
    unsafe { ipc::ipc_call_timeout(cap, &msg, ipc_buf, bound_ms) }
        .ok()
        .map(|reply| reply.label)
}

/// `STOP_CANDIDATE` of `key` through `cap`: the reply label. Allocates
/// nothing.
pub(super) fn stop_candidate(cap: u64, key: u64) -> u64
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let msg = ipc::IpcMessage::builder(ipc::stop_labels::STOP_CANDIDATE)
        .word(0, key)
        .build();
    // SAFETY: ipc_buf is the registered IPC buffer.
    unsafe { ipc::ipc_call(cap, &msg, ipc_buf) }
        .expect("STOP_CANDIDATE ipc_call must return a reply")
        .label
}

/// The whole `LIST_CANDIDATES` walk of the source `cap` reaches, page by
/// page until a short page. Fails `phase` on a reply other than `SUCCESS`, a
/// page that does not decode, or a cursor that does not advance.
pub(super) fn list_candidates(cap: u64, phase: &str) -> Vec<Listed>
{
    use ipc::stop_labels::{LIST_CANDIDATES, LIST_CANDIDATES_PAGE, SUCCESS, unpack_candidate};
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let mut listed = Vec::new();
    let mut cursor = 0;
    loop
    {
        let msg = ipc::IpcMessage::builder(LIST_CANDIDATES)
            .word(0, cursor)
            .build();
        // SAFETY: ipc_buf is the registered IPC buffer.
        let reply = unsafe { ipc::ipc_call(cap, &msg, ipc_buf) }
            .expect("LIST_CANDIDATES ipc_call must return a reply");
        assert_eq!(
            reply.label, SUCCESS,
            "{phase}: LIST_CANDIDATES reply {:#x}",
            reply.label
        );
        let count = usize::try_from(reply.word(0)).unwrap_or(usize::MAX);
        assert!(
            count <= LIST_CANDIDATES_PAGE,
            "{phase}: LIST_CANDIDATES page of {count} entries"
        );
        for index in 0..count
        {
            let entry = unpack_candidate(reply.words(), index).unwrap_or_else(|| {
                panic!("{phase}: LIST_CANDIDATES entry {index} does not decode")
            });
            let name = entry.name.get(..entry.len).unwrap_or_default();
            listed.push(Listed {
                name: String::from_utf8_lossy(name).into_owned(),
                key: entry.key,
                rank: entry.rank,
                pages: entry.pages,
            });
        }
        if count < LIST_CANDIDATES_PAGE
        {
            return listed;
        }
        assert!(
            reply.word(1) > cursor,
            "{phase}: LIST_CANDIDATES cursor did not advance"
        );
        cursor = reply.word(1);
    }
}

/// The whole `LIST_STOP_SOURCES` walk through svcmgr's stop authority
/// `cap`: each source's name, its class, and the stop-badged SEND the reply
/// carried for it, which the caller deletes. Fails `phase` on a reply other
/// than `SUCCESS`, an entry that does not decode or has no cap, or a cursor
/// that does not advance.
pub(super) fn list_stop_sources(cap: u64, phase: &str) -> Vec<(String, u64, u64)>
{
    use ipc::svcmgr_labels::{LIST_STOP_SOURCES, LIST_STOP_SOURCES_PAGE, unpack_stop_source};
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let mut listed = Vec::new();
    let mut cursor = 0;
    loop
    {
        let msg = ipc::IpcMessage::builder(LIST_STOP_SOURCES)
            .word(0, cursor)
            .build();
        // SAFETY: ipc_buf is the registered IPC buffer.
        let reply = unsafe { ipc::ipc_call(cap, &msg, ipc_buf) }
            .expect("LIST_STOP_SOURCES ipc_call must return a reply");
        assert_eq!(
            reply.label,
            ipc::svcmgr_errors::SUCCESS,
            "{phase}: LIST_STOP_SOURCES reply {:#x}",
            reply.label
        );
        let count = usize::try_from(reply.word(0)).unwrap_or(usize::MAX);
        assert!(
            count <= LIST_STOP_SOURCES_PAGE && reply.caps().len() == count,
            "{phase}: LIST_STOP_SOURCES page of {count} entries and {} caps",
            reply.caps().len()
        );
        for (index, &send) in reply.caps().iter().enumerate()
        {
            let (class, name, len) =
                unpack_stop_source(reply.words(), index).unwrap_or_else(|| {
                    panic!("{phase}: LIST_STOP_SOURCES entry {index} does not decode")
                });
            assert_ne!(
                send, 0,
                "{phase}: LIST_STOP_SOURCES entry {index} has no cap"
            );
            let name = name.get(..len).unwrap_or_default();
            listed.push((String::from_utf8_lossy(name).into_owned(), class, send));
        }
        if count < LIST_STOP_SOURCES_PAGE
        {
            return listed;
        }
        assert!(
            reply.word(1) > cursor,
            "{phase}: LIST_STOP_SOURCES cursor did not advance"
        );
        cursor = reply.word(1);
    }
}

/// The slots below which [`svcmgr_stop_service_phase`] tries the keys of
/// services svcmgr does not list; svcmgr's table holds fewer at this boot.
const UNLISTED_SLOTS: u64 = 32;

/// The key svcmgr gives the service in table `slot` at `instance`
/// (`svcmgr_defs::DeathTag`'s correlator): opaque to a stop-authority
/// holder, and built here only to name keys svcmgr must refuse.
pub(super) fn service_key(slot: u64, instance: u64) -> u64
{
    (instance << 32) | slot
}

/// The stop sources of [`svcmgr_stop_service_phase`]: `LIST_STOP_SOURCES`
/// through svcmgr's stop authority `stop_cap` lists `sessiond`, and `stopsrc`
/// when the staged set declares it, each with the program class, and nothing
/// else; the SEND each carries reaches the source's stop labels, and the
/// fixture's gate refuses its own labels on that SEND's badge.
fn check_stop_sources(stop_cap: u64, phase: &str)
{
    use ipc::stop_labels::{CLASS_PROGRAM, LIST_CANDIDATES, NO_CANDIDATE, SUCCESS};
    let sources = list_stop_sources(stop_cap, phase);
    let stopsrc = fixtures::staged(Fixture::Stopsrc);
    let mut shown: Vec<(&str, u64)> = sources.iter().map(|(n, c, _)| (n.as_str(), *c)).collect();
    shown.sort_unstable();
    let mut want: Vec<(&str, u64)> = Vec::with_capacity(2);
    want.push(("sessiond", CLASS_PROGRAM));
    if stopsrc
    {
        want.push(("stopsrc", CLASS_PROGRAM));
    }
    assert_eq!(
        shown, want,
        "{phase}: LIST_STOP_SOURCES must list sessiond and the staged stop_source fixtures alone"
    );
    for (name, _, send) in &sources
    {
        let send = *send;
        let label = call_label(send, LIST_CANDIDATES, 0, phase);
        assert_eq!(
            label, SUCCESS,
            "{phase}: LIST_CANDIDATES through {name}'s stop SEND replied {label:#x}"
        );
        let label = stop_candidate(send, u64::MAX);
        assert_eq!(
            label, NO_CANDIDATE,
            "{phase}: STOP_CANDIDATE of a key {name} never gave replied {label:#x}"
        );
        if name == "stopsrc"
        {
            let fixture = stopsrc_check(send, phase);
            for label in STOPSRC_CLIENT_LABELS
            {
                fixture.refuses_wrong_kind(label);
            }
        }
        let _ = syscall::cap_delete(send);
    }
}

/// The containment of a stop source (services/svcmgr/docs/service-definitions.md
/// § `stop_source`): svcmgr creates `stopsrc` contained, so the job an
/// instance started ends with that instance. Through the debug authority
/// `authority`, `LIST_PROCESSES` lists one new process named
/// [`STOPSRC_PATH`], the job, once `START_JOB` has the instance start one;
/// once the instance has exited (`EXIT`, which leaves the job running) and
/// its restarted successor answers, the job's badge leaves the list within
/// [`CONTAIN_WAIT_MS`]. Created uncontained, the job would be re-parented
/// and listed on.
fn check_source_contained(authority: u64, phase: &str)
{
    use super::crash::badges_named;
    use super::oom::src_call;
    use ipc::stopsrc_labels as src;
    assert_ne!(
        authority, 0,
        "{phase}: no debug-authority cap in slot 35 (debug_authority = yes)"
    );
    let fixture = provided_endpoint(src::NAME, phase);
    let before = badges_named(authority, STOPSRC_PATH);
    let (first, _, _) = src_call(fixture, src::PROBE, &[], phase, "stopsrc PROBE");
    let _ = src_call(
        fixture,
        src::START_JOB,
        &[CONTAIN_JOB_PAGES],
        phase,
        "stopsrc START_JOB",
    );
    let jobs: Vec<u64> = badges_named(authority, STOPSRC_PATH)
        .into_iter()
        .filter(|badge| !before.contains(badge))
        .collect();
    let [job] = jobs[..]
    else
    {
        panic!("{phase}: LIST_PROCESSES lists {jobs:#x?} as stopsrc's new job");
    };
    let _ = src_call(fixture, src::EXIT, &[], phase, "stopsrc EXIT");
    let (next, _, _) = src_call(fixture, src::PROBE, &[], phase, "stopsrc PROBE after EXIT");
    assert_ne!(next, first, "{phase}: stopsrc did not restart");
    let start = std::time::Instant::now();
    while badges_named(authority, STOPSRC_PATH).contains(&job)
    {
        assert!(
            start.elapsed() < std::time::Duration::from_millis(CONTAIN_WAIT_MS),
            "{phase}: stopsrc's job {job:#x} outlived the instance that started it"
        );
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let _ = syscall::cap_delete(fixture);
}

/// End to end: the stop authority (services/svcmgr/docs/ipc-interface.md § Stop
/// authority). The labels the gate of each of svcmgr's endpoints refuses are
/// [`svcmgr_gate_phase`]'s.
///
/// Through the SEND of the stop kind svctest's recipe (`stop_authority =
/// yes`) delivers after the debug-authority slot, the whole
/// `LIST_CANDIDATES` walk lists the staged fixtures whose recipes set
/// `oom_stop = yes` (`crasher-worker`, and `memhog`, which the `oom` phase
/// drives), each with a non-zero usage and the service rank, and no other
/// service, since no other recipe of the boot sets the key. svcmgr refuses
/// with `NO_CANDIDATE` the first instance's key of every slot below
/// [`UNLISTED_SLOTS`] it does not list: those slots hold the services the
/// eligibility rule refuses (svctest itself, `restart = never`; the ones init
/// started; logd, critical; pwrmgr, entropyd and `stopsrc`, core roles;
/// timed, no `oom_stop`), and past the table, none. The rule's every row is host-tested
/// in `svcmgr-defs` (`svcmgr_defs::stop`).
///
/// `LIST_STOP_SOURCES` lists `sessiond`, and the `stopsrc` fixture when the
/// staged set declares it, each with the program class, and nothing else
/// ([`check_stop_sources`]). The SEND each entry carries reaches that
/// source's stop labels: its list replies `SUCCESS`, and a stop of a key it
/// never gave replies `NO_CANDIDATE`. The fixture's gate refuses its own
/// labels on that SEND for the badge's kind, and the job an instance of the
/// fixture started ends with that instance ([`check_source_contained`]).
///
/// With `crasher-worker` staged, `STOP_CANDIDATE` of its listed key replies
/// `SUCCESS`, and the restart probe then answers with a new instance's nonce:
/// svcmgr destroyed the instance and its `restart = on_failure` policy
/// restarted it after the `EXIT_KILLED` death. The same key then replies
/// `NO_CANDIDATE`: it named the instance that is gone.
fn svcmgr_stop_service_phase(caps: &Caps)
{
    use ipc::stop_labels::{NO_CANDIDATE, RANK_SERVICE, SUCCESS};
    let phase = "svcmgr_stop_service";
    let stop_cap = caps.stop_authority;
    assert_ne!(
        stop_cap, 0,
        "{phase}: no stop-authority cap in slot 36 (stop_authority = yes)"
    );

    let staged = fixtures::staged(Fixture::CrasherWorker);
    let mut expected: Vec<&str> = Vec::new();
    if staged
    {
        expected.push("crasher-worker");
    }
    if fixtures::staged(Fixture::Memhog)
    {
        expected.push("memhog");
    }
    expected.sort_unstable();
    let listed = list_candidates(stop_cap, phase);
    let mut names: Vec<&str> = listed.iter().map(|c| c.name.as_str()).collect();
    names.sort_unstable();
    assert!(
        names == expected && listed.iter().all(|c| c.pages > 0 && c.rank == RANK_SERVICE),
        "{phase}: LIST_CANDIDATES must list the staged oom_stop fixtures {expected:?} alone, \
         each with its usage and the service rank: {listed:?}"
    );
    let listed_slots: Vec<u64> = listed.iter().map(|c| c.key & 0xFFFF_FFFF).collect();
    for slot in (0..UNLISTED_SLOTS).filter(|slot| !listed_slots.contains(slot))
    {
        let label = stop_candidate(stop_cap, service_key(slot, 0));
        assert_eq!(
            label, NO_CANDIDATE,
            "{phase}: STOP_CANDIDATE of unlisted slot {slot} replied {label:#x}"
        );
    }

    check_stop_sources(stop_cap, phase);
    if fixtures::staged(Fixture::Stopsrc)
    {
        check_source_contained(caps.debug_authority, phase);
    }
    if !staged
    {
        std::os::seraph::log!("svcmgr_stop_service: gates and refusals passed");
        fixtures::skip(phase, Fixture::CrasherWorker);
        return;
    }

    let key = listed
        .iter()
        .find(|c| c.name == "crasher-worker")
        .map_or(0, |c| c.key);
    let fixture = worker_fixture(phase);
    let before = probe_nonce(fixture, phase, "PROBE_INSTANCE before the stop");
    let label = stop_candidate(stop_cap, key);
    assert_eq!(
        label, SUCCESS,
        "{phase}: STOP_CANDIDATE(crasher-worker) replied {label:#x}"
    );
    let after = probe_restarted(fixture, phase, "PROBE_INSTANCE after the stop");
    assert_ne!(
        before, after,
        "{phase}: the stopped instance still answered"
    );
    let label = stop_candidate(stop_cap, key);
    assert_eq!(
        label, NO_CANDIDATE,
        "{phase}: STOP_CANDIDATE of the stopped instance's key replied {label:#x}"
    );
    let _ = syscall::cap_delete(fixture);
}

/// The recipe's fifth and sixth seeds (`vfsd.mount`, `vfsd.deny`) fill
/// slots 4 and 5, which svcmgr serves in a second bootstrap round, since one
/// round carries at most `MSG_CAP_SLOTS_MAX` caps. An empty slot there means
/// the seed list lost its second round (or the name did not resolve).
fn svcmgr_second_seed_round_phase(caps: &Caps)
{
    for (slot, cap, shown) in [
        (4, caps.vfsd_mount, "vfsd.mount"),
        (5, caps.vfsd_deny, "vfsd.deny"),
    ]
    {
        assert_ne!(
            cap, 0,
            "svcmgr_second_seed_round: slot {slot} ({shown}) empty: second seed round lost or \
             name unresolved"
        );
    }
}

/// The registry SEND procmgr installed in svctest's `ProcessInfo`, and the
/// IPC buffer to call it with.
fn registry_cap_and_buf(phase: &str) -> (u64, *mut u64)
{
    let info = startup_info();
    let registry_cap = info.service_registry_cap;
    assert_ne!(
        registry_cap, 0,
        "{phase}: no service_registry_cap in ProcessInfo"
    );
    let ipc_buf = std::os::seraph::current_ipc_buf();
    (registry_cap, ipc_buf)
}

/// The refusals of svcmgr's gate through `send`, a SEND on its service
/// endpoint.
fn svcmgr_check(
    send: u64,
    phase: &'static str,
) -> GateCheck<'static, svcmgr_labels::Op, BadgeLayout>
{
    GateCheck {
        table: &svcmgr_labels::TABLE,
        send,
        server: "svcmgr's service endpoint",
        phase,
    }
}

/// svcmgr's gates, on each SEND svctest holds on its endpoints. On the service
/// endpoint, through the per-process SEND, a client badge with no right, the
/// gate refuses the handover and the publish for their missing right and each
/// stop label as one it does not serve; and through `svcmgr.grant`, a client
/// badge with no right too, an unknown label, and a query with a word too few or
/// too many or with a cap. On the stop endpoint, through the stop-authority
/// SEND, it refuses each client label as one it does not serve, and each stop
/// label with a word too few or too many. So a stop is asked of the stop thread
/// alone, and nothing else is.
///
/// Were the handover admitted here, svcmgr would still refuse it, since init
/// has handed over before svctest runs. The gate decides first, so the refusal
/// for the missing right is the gate's alone.
fn svcmgr_gate_phase(caps: &Caps)
{
    let phase = "svcmgr_gate";
    let (registry_cap, _) = registry_cap_and_buf(phase);
    let client = svcmgr_check(registry_cap, phase);
    client.refuses_unknown_label();
    client.refuses_missing_right(svcmgr_labels::HANDOVER_COMPLETE);
    client.refuses_missing_right(svcmgr_labels::PUBLISH_ENDPOINT);

    assert_ne!(
        caps.stop_authority, 0,
        "{phase}: no stop-authority cap in slot 36 (stop_authority = yes)"
    );
    let stop = GateCheck {
        table: &svcmgr_labels::STOP_TABLE,
        send: caps.stop_authority,
        server: "svcmgr's stop endpoint",
        phase,
    };
    stop.refuses_unknown_label();
    for label in svcmgr_labels::LABELS
    {
        stop.refuses_other_label(label);
    }
    for label in svcmgr_labels::STOP_LABELS
    {
        client.refuses_other_label(label);
        stop.refuses_too_few_words(label);
        stop.refuses_extra_words(label);
    }

    assert_ne!(caps.svcmgr_grant, 0, "{phase}: no svcmgr.grant seed");
    let grant = svcmgr_check(caps.svcmgr_grant, phase);
    grant.refuses_unknown_label();
    grant.refuses_too_few_words(svcmgr_labels::QUERY_ENDPOINT);
    grant.refuses_extra_words(svcmgr_labels::QUERY_ENDPOINT);
    grant.refuses_extra_caps(svcmgr_labels::QUERY_ENDPOINT);
}

/// The labels the `stopsrc` fixture serves on a client badge.
const STOPSRC_CLIENT_LABELS: [u64; 4] = [
    stopsrc_labels::PROBE,
    stopsrc_labels::START_JOB,
    stopsrc_labels::EXIT,
    stopsrc_labels::GATE,
];

/// The refusals of the `stopsrc` fixture's gate through `send`, a SEND on its
/// service endpoint.
fn stopsrc_check(send: u64, phase: &str) -> GateCheck<'_, stopsrc_labels::Op, BadgeLayout>
{
    GateCheck {
        table: &stopsrc_labels::TABLE,
        send,
        server: "stopsrc",
        phase,
    }
}

/// The `stopsrc` fixture's gate, through its `GRANT` twin of the client badge
/// (`stopsrc.ctl.test`): it refuses an unknown label, each of its own labels
/// with a word or a cap too many or a word too few, and the stop labels for
/// the badge's kind, so no holder of the published name can stop the job. No
/// row of the fixture's table asks for a right.
fn stopsrc_gate_phase(caps: &Caps)
{
    let phase = "stopsrc_gate";
    if !fixtures::staged(Fixture::Stopsrc)
    {
        fixtures::skip(phase, Fixture::Stopsrc);
        return;
    }
    assert_ne!(
        caps.stopsrc_ctl_test, 0,
        "{phase}: no stopsrc.ctl.test seed in slot 32"
    );
    let client = stopsrc_check(caps.stopsrc_ctl_test, phase);
    client.refuses_unknown_label();
    for label in STOPSRC_CLIENT_LABELS
    {
        client.refuses_extra_words(label);
        client.refuses_extra_caps(label);
    }
    client.refuses_too_few_words(stopsrc_labels::START_JOB);
    client.refuses_too_few_words(stopsrc_labels::GATE);
    client.refuses_wrong_kind(stop_labels::STOP_CANDIDATE);
    client.refuses_wrong_kind(stop_labels::LIST_CANDIDATES);
}

/// The SEND svcmgr publishes under `svcmgr` must be badged and lack
/// `PUBLISH_AUTHORITY`. Already badged, it cannot be re-badged, so a
/// consumer cannot mint `HANDOVER_AUTHORITY` from it: the kernel refuses a
/// re-badge of a badged source with `InvalidArgument`. svcmgr's gate
/// refuses `PUBLISH_ENDPOINT` and `HANDOVER_COMPLETE` through it for the right
/// each needs.
fn svcmgr_published_send_badged_phase(_caps: &Caps)
{
    let (registry_cap, ipc_buf) = registry_cap_and_buf("svcmgr_published_send_badged");
    let name = ipc::published_names::SVCMGR;
    let label = ipc::svcmgr_labels::QUERY_ENDPOINT | ((name.len() as u64) << 16);
    let msg = ipc::IpcMessage::builder(label).bytes(0, name).build();
    // SAFETY: ipc_buf is the registered IPC buffer.
    let reply = unsafe { ipc::ipc_call(registry_cap, &msg, ipc_buf) }
        .expect("svcmgr QUERY_ENDPOINT ipc_call must return a reply");
    assert_eq!(
        reply.label,
        ipc::svcmgr_errors::SUCCESS,
        "svcmgr QUERY_ENDPOINT(svcmgr) must resolve (got {:#x})",
        reply.label
    );
    let published = reply.caps().first().copied().unwrap_or(0);
    assert_ne!(
        published, 0,
        "svcmgr QUERY_ENDPOINT(svcmgr) returned no cap"
    );

    let rebadged = syscall::cap_derive_badge(
        published,
        syscall::RIGHTS_EP_SEND,
        ipc::svcmgr_labels::HANDOVER_BADGE,
    );
    if let Ok(forged) = rebadged
    {
        let _ = syscall::cap_delete(forged);
    }

    let check = svcmgr_check(published, "svcmgr_published_send_badged");
    check.refuses_missing_right(svcmgr_labels::PUBLISH_ENDPOINT);
    check.refuses_missing_right(svcmgr_labels::HANDOVER_COMPLETE);
    let _ = syscall::cap_delete(published);

    assert_eq!(
        rebadged,
        Err(syscall_abi::SyscallError::InvalidArgument as i64),
        "re-badging the published svcmgr SEND must fail as already badged"
    );
}

/// Calls of one stray-cap case, each checked before the next.
const STRAY_CAP_CALLS: usize = 8;

/// A request on `svcmgr.grant`, sent with `MSG_CAP_SLOTS_MAX` caps, and the
/// refusal it must get.
struct StrayCapCase
{
    label: u64,
    name: &'static [u8],
    refusal: Refusal,
    what: &'static str,
}

/// One case per label svcmgr's service endpoint serves, through a client badge
/// that carries no right, and one of a label it does not serve: together, each
/// reason its gate refuses a client's request carrying caps for but the word
/// count.
/// `PUBLISH_ENDPOINT`, the one label that takes a cap, is refused for the
/// right, so the cap it would have stored is deleted with the rest.
const STRAY_CAP_CASES: [StrayCapCase; 4] = [
    StrayCapCase {
        label: 0x7FFF,
        name: b"",
        refusal: Refusal::UnknownLabel,
        what: "unknown label",
    },
    StrayCapCase {
        label: svcmgr_labels::HANDOVER_COMPLETE,
        name: b"",
        refusal: Refusal::MissingRight,
        what: "HANDOVER_COMPLETE",
    },
    StrayCapCase {
        label: svcmgr_labels::PUBLISH_ENDPOINT,
        name: b"svctest.stray",
        refusal: Refusal::MissingRight,
        what: "PUBLISH_ENDPOINT",
    },
    StrayCapCase {
        label: svcmgr_labels::QUERY_ENDPOINT,
        name: b"svctest.stray",
        refusal: Refusal::CapCount,
        what: "QUERY_ENDPOINT",
    },
];

/// svcmgr deletes every cap a request carries but the one
/// `PUBLISH_ENDPOINT` stores: each [`STRAY_CAP_CASES`] case is sent
/// [`STRAY_CAP_CALLS`] times on the `svcmgr.grant` seed (`caps[20]`), the
/// one `SEND|GRANT` svctest holds on svcmgr's endpoint, each call carrying
/// `MSG_CAP_SLOTS_MAX` stray SENDs on an endpoint of svctest's, and must get
/// the case's reply, carry no cap back, move every cap out of svctest's
/// `CSpace`, and leave svctest's own cap the endpoint's only reference: a cap
/// svcmgr kept would be another. svcmgr grows its `CSpace` as it fills
/// (`services/svcmgr/README.md` § `CSpace` headroom), so kept caps would cost it
/// memory for the boot and no call would fail.
fn svcmgr_stray_caps_phase(caps: &Caps)
{
    let grant = caps.svcmgr_grant;
    assert_ne!(grant, 0, "svcmgr stray caps: no svcmgr.grant seed");
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let probe = std::os::seraph::create_endpoint().expect("svcmgr stray caps: probe endpoint");
    for case in &STRAY_CAP_CASES
    {
        let what = case.what;
        let label = case.label | ((case.name.len() as u64) << 16);
        for call in 0..STRAY_CAP_CALLS
        {
            let mut sent = [0u64; syscall_abi::MSG_CAP_SLOTS_MAX];
            for stray in &mut sent
            {
                *stray = syscall::cap_derive(probe, syscall::RIGHTS_EP_SEND)
                    .expect("cap_derive of a stray cap");
            }
            let mut builder = ipc::IpcMessage::builder(label).bytes(0, case.name);
            for &cap in &sent
            {
                builder = builder.cap(cap);
            }
            // SAFETY: ipc_buf is the registered IPC buffer.
            let reply = unsafe { ipc::ipc_call(grant, &builder.build(), ipc_buf) }
                .unwrap_or_else(|_| panic!("svcmgr {what} call {call}: ipc_call failed"));
            assert_eq!(
                (reply.label, refusal_of(&reply)),
                (REQUEST_REFUSED, Some(case.refusal)),
                "svcmgr {what} call {call}: reply {:#x}",
                reply.label
            );
            assert!(
                reply.caps().is_empty(),
                "svcmgr {what} call {call}: reply carried a cap"
            );
            // No cap is created between the call and this check, so an empty
            // slot is the moved cap, not a reused slot.
            for &cap in &sent
            {
                assert!(
                    syscall::cap_info(cap, syscall::CAP_INFO_TAG_RIGHTS).is_err(),
                    "svcmgr {what} call {call}: a cap it carried stayed with svctest"
                );
            }
            assert_eq!(
                syscall::cap_info(probe, syscall::CAP_INFO_SOLE_REFERENCE),
                Ok(1),
                "svcmgr {what} call {call}: svcmgr kept a cap the request carried"
            );
        }
    }
    let _ = syscall::cap_delete(probe);
}

/// The names `svcmgr_seed_only_names_refused_phase` checks `QUERY_ENDPOINT`
/// refuses: every seed-only name.
const SEED_ONLY_NAMES: &[&[u8]] = &[
    ipc::published_names::ROOTFS_ROOT,
    ipc::published_names::PWRMGR_SHUTDOWN,
    ipc::published_names::ACPID_POWER,
    ipc::published_names::DEVMGR_REGISTRY,
    ipc::published_names::DEVMGR_SHUTDOWN,
    ipc::published_names::DEVMGR_BIND,
    ipc::published_names::DEVMGR_ACPI,
    ipc::published_names::DEVMGR_SLEEP,
    ipc::published_names::VFSD_MOUNT,
    ipc::published_names::VFSD_DENY,
    ipc::published_names::SVCMGR_GRANT,
    ipc::published_names::VFSD_SWAP,
    ipc::published_names::MEMMGR_SWAP,
    ipc::published_names::MEMMGR_HOLD,
    ipc::published_names::LOGD_QUERY,
    ipc::published_names::LOGD_FOLLOW,
    ipc::published_names::LOGD_CONTROL,
    ipc::published_names::LOGD_FLUSH,
    ipc::published_names::VFSD_SESSIONS,
    ipc::published_names::VFSD_SESSIONS_TEST,
    ipc::published_names::LOGD_SESSIONS,
    ipc::published_names::LOGD_SESSIONS_TEST,
    ipc::published_names::ACPID_POWER_TEST,
    ipc::published_names::SWAPD_RESTORE,
    ipc::published_names::PWRMGR_SHUTDOWN_TEST,
    ipc::published_names::TIMED_TEST,
    ipc::published_names::SESSIOND_OPERATOR,
    ipc::published_names::SESSIOND_CONSOLE,
    ipc::published_names::SESSIOND_SHUTDOWN,
    ipc::published_names::CRASHD_CORE,
    ipc::stopsrc_labels::GRANT_NAME,
    b"devmgr.class.block",
    b"devmgr.class.serial",
    b"devmgr.class.framebuffer",
    b"devmgr.class.rtc",
    b"devmgr.class.input",
    b"devmgr.class.debug-port",
    b"devmgr.class.test-dma",
    b"devmgr.class.test-fault",
    b"devmgr.class.serial-deny",
    b"devmgr.class.input-deny",
    b"devmgr.class.framebuffer-deny",
    b"devmgr.class.hwrng",
    b"devmgr.class.hwrng-deny",
];

/// The public names `svcmgr_seed_only_names_refused_phase` checks
/// `QUERY_ENDPOINT` resolves.
const PUBLIC_NAMES: &[&[u8]] = &[
    ipc::published_names::SVCMGR,
    ipc::published_names::PWRMGR_DENY,
    ipc::published_names::ACPID_DENY,
    ipc::published_names::SESSIOND_DENY,
    ipc::published_names::CRASHD_DENY,
];

/// The names the staged recipes provide seed-only, each recipe's body, its
/// signature trailer aside, read with svcmgr's parser from the directory svcmgr
/// launches from.
fn provided_seed_only() -> Vec<String>
{
    let phase = "svcmgr_seed_only_names_refused";
    let dir = svcmgr_defs::SERVICES_DIR;
    let mut names = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap_or_else(|e| panic!("{phase}: read_dir {dir}: {e:?}"))
    {
        let file = entry
            .unwrap_or_else(|e| panic!("{phase}: an entry of {dir}: {e:?}"))
            .file_name();
        let file = file.to_string_lossy();
        let Some(stem) = file.strip_suffix(".svc")
        else
        {
            continue;
        };
        let path = format!("{dir}/{file}");
        let signed =
            std::fs::read(&path).unwrap_or_else(|e| panic!("{phase}: reading {path}: {e:?}"));
        let body = objsig::split(&signed)
            .unwrap_or_else(|e| panic!("{phase}: {path} has no signature trailer: {e:?}"))
            .body();
        let body = std::str::from_utf8(body)
            .unwrap_or_else(|e| panic!("{phase}: {path} is not UTF-8: {e}"));
        let recipe = svcmgr_defs::parse::parse(stem, body)
            .unwrap_or_else(|e| panic!("{phase}: svcmgr's parser refuses {path}: {e}"));
        names.extend(
            recipe
                .provides
                .into_iter()
                .filter(svcmgr_defs::ProvidedName::seed_only)
                .map(|p| p.name),
        );
    }
    assert!(
        !names.is_empty(),
        "{phase}: no recipe of {dir} provides a seed-only name"
    );
    names
}

/// `QUERY_ENDPOINT` through the per-process SEND refuses every seed-only
/// name with `UNKNOWN_NAME` and no cap, and resolves the public ones with a
/// cap. The names it refuses hold each seed-only name a staged recipe provides
/// ([`provided_seed_only`]). svctest's own non-zero seeds show the names they
/// resolve from are published; `devmgr.shutdown`, which only pwrmgr seeds, and `devmgr.acpi`,
/// which only acpid seeds, are published by the same loop as
/// `devmgr.registry` and `devmgr.bind`, `memmgr.hold`, which only crashd
/// seeds, by the loop that publishes `memmgr.swap`, `acpid.power`,
/// which only pwrmgr seeds, by the same `provides` loop as `acpid.deny`,
/// which resolves, `sessiond.console`, which only the terminal seeds, by that
/// of `sessiond.operator`, and the other
/// `devmgr.class.*` names by the same class loop as `devmgr.class.serial` and
/// `devmgr.class.input`, among them `devmgr.class.debug-port`, which only the
/// `debug-echo` fixture and `gdbstub` seed. A queryable seed-only name would
/// hand its authority to every process, and `devmgr.bind`, whose seeds keep
/// `GRANT`, its `GRANT` too.
fn svcmgr_seed_only_names_refused_phase(caps: &Caps)
{
    for (cap, shown) in [
        (caps.root_fs, "rootfs.root"),
        (caps.pwrmgr_auth, "pwrmgr.shutdown"),
        (caps.devmgr_registry, "devmgr.registry"),
        (caps.devmgr_bind, "devmgr.bind"),
        (caps.vfsd_mount, "vfsd.mount"),
        (caps.vfsd_deny, "vfsd.deny"),
        (caps.logd_query, "logd.query"),
        (caps.serial_class, "devmgr.class.serial"),
        (caps.input_class, "devmgr.class.input"),
        (caps.test_dma_class, "devmgr.class.test-dma"),
        (caps.test_fault_class, "devmgr.class.test-fault"),
        (caps.serial_deny_class, "devmgr.class.serial-deny"),
        (caps.input_deny_class, "devmgr.class.input-deny"),
        (caps.framebuffer_deny_class, "devmgr.class.framebuffer-deny"),
        (caps.vfsd_swap, "vfsd.swap"),
        (caps.hwrng_class, "devmgr.class.hwrng"),
        (caps.hwrng_deny_class, "devmgr.class.hwrng-deny"),
        (caps.memmgr_swap, "memmgr.swap"),
        (caps.rtc_class, "devmgr.class.rtc"),
        (caps.block_class, "devmgr.class.block"),
        (caps.svcmgr_grant, "svcmgr.grant"),
        (caps.logd_follow, "logd.follow"),
        (caps.logd_control, "logd.control"),
        (caps.logd_flush, "logd.flush"),
        (caps.vfsd_sessions_test, "vfsd.sessions.test"),
        (caps.logd_sessions_test, "logd.sessions.test"),
        (caps.acpid_power_test, "acpid.power.test"),
        (caps.swapd_restore, "swapd.restore"),
        (caps.pwrmgr_shutdown_test, "pwrmgr.shutdown.test"),
        (caps.timed_test, "timed.test"),
        (caps.devmgr_sleep, "devmgr.sleep"),
        (caps.sessiond_operator, "sessiond.operator"),
        (caps.sessiond_shutdown, "sessiond.shutdown"),
        (caps.crashd_core, "crashd.core"),
    ]
    {
        assert_ne!(cap, 0, "svcmgr_seed_only_names_refused: no {shown} seed");
    }
    for name in provided_seed_only()
    {
        assert!(
            SEED_ONLY_NAMES.contains(&name.as_bytes()),
            "svcmgr_seed_only_names_refused: a staged recipe provides {name} seed-only, and \
             SEED_ONLY_NAMES omits it"
        );
    }
    let (registry_cap, ipc_buf) = registry_cap_and_buf("svcmgr_seed_only_names_refused");
    let query = |name: &[u8]| {
        let label = ipc::svcmgr_labels::QUERY_ENDPOINT | ((name.len() as u64) << 16);
        let msg = ipc::IpcMessage::builder(label).bytes(0, name).build();
        // SAFETY: ipc_buf is the registered IPC buffer.
        unsafe { ipc::ipc_call(registry_cap, &msg, ipc_buf) }
            .expect("svcmgr QUERY_ENDPOINT ipc_call must return a reply")
    };
    for &name in SEED_ONLY_NAMES
    {
        let reply = query(name);
        let shown = core::str::from_utf8(name).unwrap_or("?");
        assert_eq!(
            reply.label,
            ipc::svcmgr_errors::UNKNOWN_NAME,
            "svcmgr QUERY_ENDPOINT({shown}) must reply UNKNOWN_NAME (got {:#x})",
            reply.label
        );
        assert!(
            reply.caps().is_empty(),
            "svcmgr QUERY_ENDPOINT({shown}) refusal must carry no cap"
        );
    }
    for &name in PUBLIC_NAMES
    {
        let reply = query(name);
        let shown = core::str::from_utf8(name).unwrap_or("?");
        assert_eq!(
            reply.label,
            ipc::svcmgr_errors::SUCCESS,
            "svcmgr QUERY_ENDPOINT({shown}) must resolve (got {:#x})",
            reply.label
        );
        assert_eq!(
            reply.caps().len(),
            1,
            "svcmgr QUERY_ENDPOINT({shown}) must carry one cap"
        );
        for &cap in reply.caps()
        {
            let _ = syscall::cap_delete(cap);
        }
    }
}
