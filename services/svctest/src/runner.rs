// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/runner.rs

//! Phase registry and driver.
//!
//! Phases are ordered `fn(&Caps)` entries collected from each
//! `phases::<surface>::phases()`. The runner runs them one after another,
//! except the concurrent group's (`crate::phases::CONCURRENT`), which it runs
//! at once. It logs a uniform envelope around each invocation so phase
//! boundaries are visible in the boot log even when individual phases
//! self-skip on missing caps. It also
//! owns the run's terminal marker: `ALL TESTS PASSED` from `main` after
//! the last phase, or `SOME TESTS FAILED` from a failure hook.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use crate::bootstrap::Caps;

/// One test phase: a name (for logging) and a function with uniform
/// signature.
#[derive(Clone, Copy)]
pub struct Phase
{
    pub name: &'static str,
    pub run: fn(&Caps),
}

/// The authority-badged pwrmgr cap the failure hooks send `SHUTDOWN` on;
/// zero until the bootstrap rounds deliver it.
static SHUTDOWN_CAP: AtomicU64 = AtomicU64::new(0);

/// Set by the first path that claims the run's terminal marker, so a run
/// logs exactly one (docs/testing.md § Reporting marker) even when a
/// second thread fails, or a failure follows `ALL TESTS PASSED`. A failing
/// thread that finds it already set never returns to std's abort, which
/// would end the process before the claimant logs its marker and sends
/// `SHUTDOWN`; see [`fail_run`].
static MARKER_CLAIMED: AtomicBool = AtomicBool::new(false);

/// Install the hooks that end a failed run. svctest's targets abort on
/// panic, so a failing phase cannot be caught and unwound to the runner,
/// and an allocation failure aborts through `handle_alloc_error` without
/// running the panic hook. Each hook is therefore the last code its
/// failing thread runs: the panic hook after std's default hook prints the
/// panic, the allocation-error hook after it logs the failed size. Both first
/// let every thread a phase holds suspended run on
/// ([`crate::suspend::release_all`]), since logd can be among them. The panic
/// hook puts back the files the phase changed on the disk
/// ([`crate::put_back`]), which allocates, so the other does not. Both then
/// log `SOME TESTS FAILED` and request pwrmgr shutdown, so the run ends
/// with the fail marker and a power-off (docs/testing.md § Cross-harness
/// conventions) instead of an idle system. Install them in the parent run
/// only: a child mode's failure is its spawner's observation, not the
/// run's verdict.
pub fn install_failure_hooks()
{
    let default_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        crate::suspend::release_all();
        default_hook(info);
        fail_run(crate::put_back::on_failure);
    }));
    std::alloc::set_alloc_error_hook(alloc_error_hook);
}

/// Allocation-error hook. It must not allocate:
/// [`crate::suspend::release_all`] does not, `log!` formats into a stack
/// buffer, and [`fail_run`] builds its IPC messages on the stack.
fn alloc_error_hook(layout: std::alloc::Layout)
{
    crate::suspend::release_all();
    std::os::seraph::log!(
        "memory allocation of {} failed",
        byte_size::ByteSize(layout.size() as u64)
    );
    fail_run(|| ());
}

/// Run `put_back`, log `SOME TESTS FAILED` and request pwrmgr shutdown, unless
/// another path already claimed the marker. `put_back` runs before the marker
/// is logged, since `cargo xtask run` may end the guest a grace period after
/// the marker. When another path claimed it, the calling thread yields forever
/// instead of returning: its caller aborts next, and the abort's fault would
/// tear the process down while the claimant is still logging or sending
/// `SHUTDOWN`. Exiting the thread is no substitute, since a main-thread exit
/// also ends the process. The loop neither allocates nor panics, and the end
/// of the process ends it: the claimant's power-off, its abort, or, when
/// `report_pass` claimed and pwrmgr answers or fails the `SHUTDOWN`, the main
/// thread's exit.
fn fail_run(put_back: fn())
{
    if !MARKER_CLAIMED.swap(true, Ordering::AcqRel)
    {
        put_back();
        std::os::seraph::log!("SOME TESTS FAILED");
        crate::phases::pwrmgr::request_shutdown(SHUTDOWN_CAP.load(Ordering::Acquire));
        return;
    }
    #[expect(
        clippy::infinite_loop,
        reason = "the marker's claimant returns, so `fail_run` cannot be `-> !`; every other caller \
                  yields here until the process ends"
    )]
    loop
    {
        std::thread::yield_now();
    }
}

/// Give the failure hooks the pwrmgr authority cap from the bootstrap
/// round.
pub fn arm_failure_shutdown(caps: &Caps)
{
    SHUTDOWN_CAP.store(caps.pwrmgr_auth, Ordering::Release);
}

/// Log `ALL TESTS PASSED` unless a failing thread already claimed the
/// marker.
pub fn report_pass()
{
    if !MARKER_CLAIMED.swap(true, Ordering::AcqRel)
    {
        std::os::seraph::log!("ALL TESTS PASSED");
    }
}

/// Invoke every phase in order, but the members of the concurrent group
/// (`crate::phases::CONCURRENT`) next to each other at once, each on a
/// thread of its own, all joined before the next phase starts. A failing
/// phase panics, on whichever thread runs it, and the panic hook that
/// [`install_failure_hooks`] installs turns that into the fail marker and a
/// shutdown request.
pub fn run_all(phases: &[Phase], caps: &Caps)
{
    let mut rest = phases;
    while !rest.is_empty()
    {
        let together = rest
            .iter()
            .take_while(|p| crate::phases::concurrent(p.name))
            .count()
            .max(1);
        let (step, after) = rest.split_at(together);
        if let [phase] = step
        {
            run_one(phase, caps);
        }
        else
        {
            run_together(step, caps);
        }
        rest = after;
    }
}

/// Run `phase` inside its envelope.
fn run_one(phase: &Phase, caps: &Caps)
{
    std::os::seraph::log!("phase={} starting", phase.name);
    (phase.run)(caps);
    std::os::seraph::log!("phase={} passed", phase.name);
}

/// Run each of `group` inside its envelope on a thread of its own, named
/// for the phase, and return once every one has passed.
fn run_together(group: &[Phase], caps: &Caps)
{
    std::thread::scope(|scope| {
        for phase in group
        {
            std::thread::Builder::new()
                .name(phase.name.into())
                .spawn_scoped(scope, || run_one(phase, caps))
                .unwrap_or_else(|e| panic!("phase={}: its thread's spawn failed: {e}", phase.name));
        }
    });
}
