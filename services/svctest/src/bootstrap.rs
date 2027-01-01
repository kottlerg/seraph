// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/bootstrap.rs

//! Decode the creator-endpoint bootstrap rounds into a typed [`Caps`].
//!
//! The seed each slot carries, and what svctest uses it for, are specified in
//! `services/svctest/README.md` § Capabilities; each seed's cap shape in
//! `services/svcmgr/docs/service-definitions.md` § `seed`; and which phases
//! skip or fail on a zero slot in the README's § Run Sequence. The rounds are
//! drained with `ipc::bootstrap::request_slots`, which leaves an absent slot
//! `0`. The public `pwrmgr.deny` is resolved here too, through
//! `QUERY_ENDPOINT`, after the rounds.

use std::os::seraph::startup_info;

/// Bootstrap caps delivered to svctest by its launcher.
#[derive(Default)]
pub struct Caps
{
    /// Badged SEND on the unified root-filesystem namespace at its
    /// root directory (vfsd's synthetic root). The fs driver behind
    /// vfsd's delegation is opaque.
    pub root_fs: u64,
    pub pwrmgr_auth: u64,
    /// `pwrmgr.deny`, resolved through `QUERY_ENDPOINT`.
    pub pwrmgr_noauth: u64,
    /// SEND on devmgr's registry endpoint whose client badge carries
    /// `REGISTRY_QUERY_AUTHORITY` (`devmgr.registry`).
    pub devmgr_registry: u64,
    /// `SEND|GRANT` on devmgr's registry endpoint whose client badge carries
    /// `REGISTRY_QUERY_AUTHORITY` and `BIND_AUTHORITY` (`devmgr.bind`), for
    /// `BIND_DRIVERS`.
    pub devmgr_bind: u64,
    /// `MOUNT_AUTHORITY`-badged SEND on vfsd's service endpoint
    /// (`vfsd.mount`), in slot 4.
    pub vfsd_mount: u64,
    /// `DENY_BADGE`-badged SEND on vfsd's service endpoint (`vfsd.deny`),
    /// in slot 5.
    pub vfsd_deny: u64,
    /// `LOG_QUERY_AUTHORITY`-badged `SEND|GRANT` on the master log endpoint
    /// (`logd.query`), in slot 6.
    pub logd_query: u64,
    /// The `serial` class SEND on devmgr's registry endpoint
    /// (`devmgr.class.serial`), in slot 7.
    pub serial_class: u64,
    /// The `input` class SEND on devmgr's registry endpoint
    /// (`devmgr.class.input`), in slot 8.
    pub input_class: u64,
    /// The `test-dma` class SEND (`devmgr.class.test-dma`), in slot 9, from
    /// a test class file the svctest recipe stages.
    pub test_dma_class: u64,
    /// The `test-fault` class SEND (`devmgr.class.test-fault`), in slot 10,
    /// from a test class file the svctest recipe stages.
    pub test_fault_class: u64,
    /// SENDs on the `serial`, `input`, and `framebuffer` classes granting
    /// the drivers' client kind with no right
    /// (`devmgr.class.serial-deny`, `input-deny`, `framebuffer-deny`), in
    /// slots 11 to 13, from test class files the svctest recipe stages.
    pub serial_deny_class: u64,
    pub input_deny_class: u64,
    pub framebuffer_deny_class: u64,
    /// `SWAP_AUTHORITY`-badged SEND on vfsd's service endpoint
    /// (`vfsd.swap`), in slot 14.
    pub vfsd_swap: u64,
    /// `OPERATOR_AUTHORITY`-badged `SEND|GRANT` on sessiond's service endpoint
    /// (`sessiond.operator`), in slot 15; `0` in a boot that stages no
    /// sessiond.
    pub sessiond_operator: u64,
    /// The `hwrng` class SEND on devmgr's registry endpoint
    /// (`devmgr.class.hwrng`), in slot 16.
    pub hwrng_class: u64,
    /// A SEND on the `hwrng` class granting the drivers' client kind with no
    /// right (`devmgr.class.hwrng-deny`), in slot 17, from
    /// a test class file the svctest recipe stages.
    pub hwrng_deny_class: u64,
    /// `SWAP_AUTHORITY`-badged `SEND|GRANT` on memmgr's endpoint
    /// (`memmgr.swap`), in slot 18.
    pub memmgr_swap: u64,
    /// The `rtc` class SEND on devmgr's registry endpoint
    /// (`devmgr.class.rtc`), in slot 19.
    pub rtc_class: u64,
    /// `SEND|GRANT` on svcmgr's service endpoint, a client badge with no
    /// right (`svcmgr.grant`), in slot 20.
    pub svcmgr_grant: u64,
    /// `LIVE_CORE_AUTHORITY`-badged `SEND|GRANT` on crashd's live-core
    /// endpoint (`crashd.core`), in slot 21; `0` in a boot that stages no
    /// crashd (the `crash-endpoint` set).
    pub crashd_core: u64,
    /// `LOG_FLUSH_AUTHORITY`-badged SEND on the master log endpoint
    /// (`logd.flush`), in slot 22.
    pub logd_flush: u64,
    /// `LOG_FOLLOW_AUTHORITY`-badged `SEND|GRANT` on the master log endpoint
    /// (`logd.follow`), in slot 23.
    pub logd_follow: u64,
    /// `LOG_CONTROL_AUTHORITY`-badged SEND on the master log endpoint
    /// (`logd.control`), in slot 24.
    pub logd_control: u64,
    /// The `block` class SEND on devmgr's registry endpoint
    /// (`devmgr.class.block`), in slot 25, whose `QUERY_DEVICE` answers with a
    /// `MOUNT_AUTHORITY`-badged whole-disk cap.
    pub block_class: u64,
    /// `SEND|GRANT` of vfsd's session-minter kind on its service endpoint
    /// (`vfsd.sessions.test`), in slot 26; its `OPEN_SESSION` moves caps.
    pub vfsd_sessions_test: u64,
    /// `SEND|GRANT` of logd's session-minter kind over identity 1 on the master
    /// log endpoint (`logd.sessions.test`), in slot 27; its `OPEN_SESSION`
    /// moves caps.
    pub logd_sessions_test: u64,
    /// `SEND|GRANT` on acpid's service endpoint whose client badge carries
    /// `POWER_AUTHORITY` (`acpid.power.test`), in slot 28.
    pub acpid_power_test: u64,
    /// `SEND|GRANT` of the client kind on swapd's endpoint (`swapd.restore`), in
    /// slot 29, on which swapd serves nothing.
    pub swapd_restore: u64,
    /// `SEND|GRANT` on pwrmgr's service endpoint whose client badge carries
    /// `SHUTDOWN_AUTHORITY` (`pwrmgr.shutdown.test`), in slot 30.
    pub pwrmgr_shutdown_test: u64,
    /// `SEND|GRANT` on timed's service endpoint with a client badge of no right
    /// (`timed.test`), in slot 31.
    pub timed_test: u64,
    /// `SEND|GRANT` on the `stopsrc` fixture's service endpoint with a client
    /// badge of no right (`stopsrc.ctl.test`), in slot 32; 0 in a boot that
    /// stages no `stopsrc`.
    pub stopsrc_ctl_test: u64,
    /// SEND on sessiond's shutdown endpoint whose client badge carries
    /// `SHUTDOWN_AUTHORITY` (`sessiond.shutdown`), in slot 33; `0` in a boot
    /// that stages no sessiond.
    pub sessiond_shutdown: u64,
    /// SEND on devmgr's registry endpoint whose client badge carries
    /// `SLEEP_AUTHORITY` alone (`devmgr.sleep`), in slot 34.
    pub devmgr_sleep: u64,
    /// SEND on devmgr's registry endpoint whose client badge carries
    /// `PHASE_QUERY` alone (`devmgr.phase`), in slot 35.
    pub devmgr_phase: u64,
    /// SEND on pwrmgr's service endpoint whose client badge carries
    /// `SUSPEND_AUTHORITY` alone (`pwrmgr.suspend`), in slot 36.
    pub pwrmgr_suspend: u64,
    /// `DEBUG_AUTHORITY`-badged `SEND|GRANT` on procmgr, which the recipe's
    /// `debug_authority = yes` delivers in slot 37, after the seeds.
    pub debug_authority: u64,
    /// SEND of the stop kind on svcmgr's stop endpoint (`STOP_BADGE`),
    /// which the recipe's `stop_authority = yes` delivers in slot 38, after
    /// the debug-authority slot.
    pub stop_authority: u64,
    /// A `PmuControl` copy carrying `Configure`, which the recipe's
    /// `pmu_authority = yes` delivers in slot 39, after the stop-authority
    /// slot.
    pub pmu_authority: u64,
}

/// Drain the bootstrap rounds from `creator_endpoint` and pull caps out,
/// then resolve `pwrmgr.deny`. The lookup follows the rounds: svcmgr serves
/// no `QUERY_ENDPOINT` until it has served them.
pub fn request() -> Caps
{
    let mut caps = request_round();
    caps.pwrmgr_noauth =
        std::os::seraph::registry::lookup(ipc::published_names::PWRMGR_DENY).unwrap_or(0);
    caps
}

/// The seeded slots of the bootstrap rounds from `creator_endpoint`.
fn request_round() -> Caps
{
    let mut caps = Caps::default();

    let info = startup_info();
    if info.creator_endpoint == 0
    {
        return caps;
    }

    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: IPC buffer is registered by `_start` and page-aligned by
    // the boot protocol.
    // Thirty-seven seeds and the debug-, stop- and PMU-authority slots take ten rounds; an
    // absent slot decodes as `0`, and a round that does not decode leaves every slot `0`.
    let Ok(
        [
            root_fs,
            pwrmgr_auth,
            devmgr_registry,
            devmgr_bind,
            vfsd_mount,
            vfsd_deny,
            logd_query,
            serial_class,
            input_class,
            test_dma_class,
            test_fault_class,
            serial_deny_class,
            input_deny_class,
            framebuffer_deny_class,
            vfsd_swap,
            sessiond_operator,
            hwrng_class,
            hwrng_deny_class,
            memmgr_swap,
            rtc_class,
            svcmgr_grant,
            crashd_core,
            logd_flush,
            logd_follow,
            logd_control,
            block_class,
            vfsd_sessions_test,
            logd_sessions_test,
            acpid_power_test,
            swapd_restore,
            pwrmgr_shutdown_test,
            timed_test,
            stopsrc_ctl_test,
            sessiond_shutdown,
            devmgr_sleep,
            devmgr_phase,
            pwrmgr_suspend,
            debug_authority,
            stop_authority,
            pmu_authority,
        ],
    ) = (unsafe { ipc::bootstrap::request_slots::<40>(info.creator_endpoint, ipc_buf) })
    else
    {
        return caps;
    };
    caps.root_fs = root_fs;
    caps.pwrmgr_auth = pwrmgr_auth;
    caps.devmgr_registry = devmgr_registry;
    caps.devmgr_bind = devmgr_bind;
    caps.vfsd_mount = vfsd_mount;
    caps.vfsd_deny = vfsd_deny;
    caps.logd_query = logd_query;
    caps.serial_class = serial_class;
    caps.input_class = input_class;
    caps.test_dma_class = test_dma_class;
    caps.test_fault_class = test_fault_class;
    caps.serial_deny_class = serial_deny_class;
    caps.input_deny_class = input_deny_class;
    caps.framebuffer_deny_class = framebuffer_deny_class;
    caps.vfsd_swap = vfsd_swap;
    caps.sessiond_operator = sessiond_operator;
    caps.hwrng_class = hwrng_class;
    caps.hwrng_deny_class = hwrng_deny_class;
    caps.memmgr_swap = memmgr_swap;
    caps.rtc_class = rtc_class;
    caps.svcmgr_grant = svcmgr_grant;
    caps.crashd_core = crashd_core;
    caps.logd_flush = logd_flush;
    caps.logd_follow = logd_follow;
    caps.logd_control = logd_control;
    caps.block_class = block_class;
    caps.vfsd_sessions_test = vfsd_sessions_test;
    caps.logd_sessions_test = logd_sessions_test;
    caps.acpid_power_test = acpid_power_test;
    caps.swapd_restore = swapd_restore;
    caps.pwrmgr_shutdown_test = pwrmgr_shutdown_test;
    caps.timed_test = timed_test;
    caps.stopsrc_ctl_test = stopsrc_ctl_test;
    caps.sessiond_shutdown = sessiond_shutdown;
    caps.devmgr_sleep = devmgr_sleep;
    caps.devmgr_phase = devmgr_phase;
    caps.pwrmgr_suspend = pwrmgr_suspend;
    caps.debug_authority = debug_authority;
    caps.stop_authority = stop_authority;
    caps.pmu_authority = pmu_authority;

    caps
}
