// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/pwrmgr.rs

//! pwrmgr service surface: its request gate, terminal shutdown, and the
//! `reboot` re-entry role the `shutdown` case's reboot boot stages.

use ipc::gate::BadgeLayout;
use ipc::pwrmgr_labels;

use crate::bootstrap::Caps;
use crate::ipc_util::gate::GateCheck;
use crate::runner::Phase;

/// Only the gate phase is registry-resident. The shutdown phase is
/// terminal and invoked from `main` explicitly after the runner
/// completes and `ALL TESTS PASSED` has been logged.
pub fn gate_only() -> &'static [Phase]
{
    &[Phase {
        name: "pwrmgr_gate",
        run: pwrmgr_gate_phase,
    }]
}

/// The refusals of pwrmgr's gate through `send`, a SEND on its service
/// endpoint.
fn pwrmgr_check(send: u64) -> GateCheck<'static, pwrmgr_labels::Op, BadgeLayout>
{
    GateCheck {
        table: &pwrmgr_labels::TABLE,
        send,
        server: "pwrmgr",
        phase: "pwrmgr_gate",
    }
}

/// pwrmgr's gate: each label through the public `pwrmgr.deny` is refused for
/// its missing right; and through `pwrmgr.shutdown.test` pwrmgr refuses an
/// unknown label, each label its right admits with a word or a cap too many,
/// `SHUTDOWN` without its word, and `SUSPEND`, whose right is another.
/// Through `pwrmgr.suspend` it refuses `SUSPEND` with a word too many and
/// without its word, and every other label. No request here is one pwrmgr acts
/// on.
fn pwrmgr_gate_phase(caps: &Caps)
{
    assert_ne!(
        caps.pwrmgr_noauth, 0,
        "pwrmgr_gate: pwrmgr.deny must resolve"
    );
    let denied = pwrmgr_check(caps.pwrmgr_noauth);
    denied.refuses_unknown_label();
    for label in pwrmgr_labels::LABELS
    {
        denied.refuses_missing_right(label);
    }

    assert_ne!(
        caps.pwrmgr_shutdown_test, 0,
        "pwrmgr_gate: no pwrmgr.shutdown.test seed in slot 30"
    );
    let holder = pwrmgr_check(caps.pwrmgr_shutdown_test);
    holder.refuses_unknown_label();
    for label in [pwrmgr_labels::SHUTDOWN, pwrmgr_labels::REBOOT]
    {
        holder.refuses_extra_words(label);
        holder.refuses_extra_caps(label);
    }
    holder.refuses_too_few_words(pwrmgr_labels::SHUTDOWN);
    holder.refuses_missing_right(pwrmgr_labels::SUSPEND);

    assert_ne!(
        caps.pwrmgr_suspend, 0,
        "pwrmgr_gate: no pwrmgr.suspend seed in slot 36"
    );
    let sleeper = pwrmgr_check(caps.pwrmgr_suspend);
    sleeper.refuses_unknown_label();
    for label in pwrmgr_labels::LABELS
    {
        if label != pwrmgr_labels::SUSPEND
        {
            sleeper.refuses_missing_right(label);
        }
    }
    sleeper.refuses_extra_words(pwrmgr_labels::SUSPEND);
    sleeper.refuses_too_few_words(pwrmgr_labels::SUSPEND);
}

/// The `reboot` role, run by the `reboot` test recipe
/// (`rootfs/system/config/svcmgr/tests/reboot.svc`, which the
/// `shutdown` case's reboot boot stages): drain the one-seed bootstrap round
/// (`pwrmgr.shutdown`) and send `REBOOT` through it. On the success path
/// the machine resets, which ends QEMU under `-no-reboot`; a reply, or no
/// cap, is logged and the role exits 1. Returns on any other role.
pub fn reentry_main(role: &str)
{
    if role != "reboot"
    {
        return;
    }
    let info = std::os::seraph::startup_info();
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let cap = if info.creator_endpoint == 0
    {
        0
    }
    else
    {
        // SAFETY: `ipc_buf` is this thread's registered IPC buffer.
        unsafe { ipc::bootstrap::request_slots::<1>(info.creator_endpoint, ipc_buf) }
            .map_or(0, |[cap]| cap)
    };
    if cap == 0
    {
        std::os::seraph::log!("reboot fixture: no pwrmgr.shutdown seed");
        std::process::exit(1);
    }
    std::os::seraph::log!("reboot fixture: requesting REBOOT");
    let msg = ipc::IpcMessage::new(ipc::pwrmgr_labels::REBOOT);
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer.
    match unsafe { ipc::ipc_call(cap, &msg, ipc_buf) }
    {
        Ok(r) => std::os::seraph::log!(
            "reboot fixture: pwrmgr REBOOT answered, label={:#x}",
            r.label
        ),
        Err(e) => std::os::seraph::log!("reboot fixture: pwrmgr REBOOT failed, err={e}"),
    }
    std::process::exit(1);
}

/// Terminal-only. On the success path the platform powers off and
/// QEMU exits; no return. A reply arrives only on failure (pwrmgr
/// could not power off the platform, or the cap is missing the
/// authority badge); in that case svctest logs and falls through to
/// its normal `thread_exit`, leaving the system idle.
pub fn pwrmgr_shutdown_phase(caps: &Caps)
{
    request_shutdown(caps.pwrmgr_auth);
}

/// Send `SHUTDOWN` on `pwrmgr_auth_cap`, the authority-badged pwrmgr cap.
/// When the cap is zero, pwrmgr replies, or the call fails, it logs the
/// outcome and returns. It never panics or allocates, because the failure
/// hooks call it too.
pub fn request_shutdown(pwrmgr_auth_cap: u64)
{
    if pwrmgr_auth_cap == 0
    {
        std::os::seraph::log!("shutdown not requested: no pwrmgr authority cap");
        return;
    }

    let ipc_buf = std::os::seraph::current_ipc_buf();

    let msg = ipc::IpcMessage::builder(ipc::pwrmgr_labels::SHUTDOWN)
        .word(0, 0)
        .build();
    // SAFETY: ipc_buf is the registered IPC buffer.
    let reply = unsafe { ipc::ipc_call(pwrmgr_auth_cap, &msg, ipc_buf) };
    match reply
    {
        Ok(r) => std::os::seraph::log!("pwrmgr SHUTDOWN answered, label={:#x}", r.label),
        Err(e) => std::os::seraph::log!("pwrmgr SHUTDOWN failed, err={e}"),
    }
}
