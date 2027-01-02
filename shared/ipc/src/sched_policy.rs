// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/sched_policy.rs

//! System-wide scheduling-policy constants: the per-service priority level
//! map. Pure userspace policy — the kernel defines the level space
//! (`[PRIORITY_MIN, PRIORITY_MAX]`, level 31 reserved), the `SchedControl`
//! band mechanism, and how each level is scheduled (strict priority above its
//! RT/fair boundary, weighted fair below it; `core/kernel/docs/scheduler.md`
//! § Scheduling Classes); every number here is a placement choice and can
//! change without touching the kernel.
//!
//! Level map (30 = init, kernel-assigned; 31 reserved):
//!
//! | Level | Occupant |
//! |---|---|
//! | 30 | init (kernel-assigned `INIT_PRIORITY`) |
//! | 28 | memmgr's receive threads, one per CPU, alone |
//! | 27 | procmgr |
//! | 26 | init-logd, virtio-blk, the IOMMU driver, devmgr's DMA thread |
//! | 25 | serial, framebuffer, rtc, virtio-input, virtio-console, virtio-rng |
//! | 24 | devmgr, every thread but its DMA thread |
//! | 23 | vfsd, fs drivers (fatfs) |
//! | 21 | svcmgr |
//! | 20 | memmgr's compression worker; a thread of a service above the fair class while it makes the calls whose number its clients chose ([`RELEASE_PRIORITY`]) |
//! | ≤21 | svcmgr-launched services, per `.svc` recipe (crashd 20, logd 18, timed/pwrmgr 16, sessiond/terminal/svctest 10, crasher 5) |
//! | 5 | every session leader (the shell and usertest among them), which sessiond creates with a band ceiling of 5 |
//!
//! Levels for svcmgr-launched services live in their `.svc` recipes
//! (`priority = ...` / `sched_max = ...`), and the session leaders' in
//! sessiond (`LEADER_PRIORITY`), not here — this module carries only the
//! levels assigned by init, procmgr, devmgr, and vfsd directly.

/// Upper bound of the baseline `SchedControl` band init delegates to
/// the spawn chain: init derives it, `[1, 28]`, from its root `[1, 30]` cap,
/// which it keeps (released when init's reap frees its `CSpace`, per
/// `docs/process-lifecycle.md` § Init reap), and hands it to memmgr and
/// procmgr.
/// Every band procmgr mints for a child is a narrowed descendant of this
/// baseline, `[1, PROCMGR_PRIORITY]` at most, so no spawned process can
/// ever reach `[29, 30]`, nor [`MEMMGR_PRIORITY`].
pub const BASELINE_PRIORITY_MAX: u8 = 28;

/// The levels of the band `[PRIORITY_MIN, max]`: the length to give
/// `syscall::cap_derive_range` with offset 0 on a `SchedControl` cap whose band
/// starts at `PRIORITY_MIN`, as the root's and every band derived from it so do.
#[must_use]
pub const fn levels_up_to(max: u8) -> u64
{
    (max as u64 + 1).saturating_sub(syscall_abi::PRIORITY_MIN as u64)
}

/// Priority procmgr assigns when a `CREATE_PROCESS` /
/// `CREATE_FROM_FILE` label carries no `CREATE_PRIORITY` field,
/// clamped to the child's band.
pub const DEFAULT_SPAWN_PRIORITY: u8 = 10;

/// memmgr — the system pager and frame-pool owner: each of its receive
/// threads, one per CPU. Everything below it can fault into it, so it
/// outranks all of them; no other thread runs at it after init's reap,
/// since procmgr mints no band above [`PROCMGR_PRIORITY`].
pub const MEMMGR_PRIORITY: u8 = 28;

/// memmgr's compression worker: the top of the fair class, below every
/// level init and procmgr assign, so it compresses with the CPU time the
/// services above leave and the fair class shares, and is never starved by
/// a fair thread (services/memmgr/docs/memory-pool.md § Eviction).
pub const MEMMGR_WORKER_PRIORITY: u8 = 20;

/// procmgr — process lifecycle authority.
pub const PROCMGR_PRIORITY: u8 = 27;

/// A thread of a service above the fair class while it releases what a client
/// made, whose number the client chose: the capabilities derived from one the
/// service gave it, for a server that uses `shared/cap-reaper`, and the kernel
/// objects and capabilities of an ended process, or of a crash service that is
/// gone, for procmgr. It is the top of the fair class, the level of memmgr's
/// compression worker ([`MEMMGR_WORKER_PRIORITY`]), so between two of its
/// syscalls the release gives way to every service above, is never starved by a
/// fair thread, and shares the CPU with both. A service woken during one of them
/// waits for its end (shared/cap-reaper/README.md § The level).
pub const RELEASE_PRIORITY: u8 = 20;

/// init's log-mediator thread (init-logd). Above every log producer
/// it serves during bootstrap; matches the boot-critical drivers.
pub const INIT_LOGD_PRIORITY: u8 = 26;

/// Boot-critical device drivers, the boot tier of a boot module's
/// declaration: virtio-blk (root-disk path) and the IOMMU driver; also
/// devmgr's DMA thread, which a client of virtio-blk waits on for each region
/// it registers.
pub const BOOT_DRIVER_PRIORITY: u8 = 26;

/// Non-boot-critical device drivers, every driver started from the root
/// filesystem: serial, framebuffer, RTC, virtio-input, virtio-rng, and the
/// debug port's virtio-console.
pub const AUX_DRIVER_PRIORITY: u8 = 25;

/// devmgr — device enumeration and driver supervision.
pub const DEVMGR_PRIORITY: u8 = 24;

/// devmgr's band ceiling. Deliberately above its own level so it can
/// place the drivers it spawns at [`BOOT_DRIVER_PRIORITY`] /
/// [`AUX_DRIVER_PRIORITY`], and its own DMA thread, which virtio-blk
/// blocks on, at [`BOOT_DRIVER_PRIORITY`].
pub const DEVMGR_BAND_MAX: u8 = 26;

/// vfsd — the namespace/VFS authority.
pub const VFSD_PRIORITY: u8 = 23;

/// Filesystem drivers (fatfs) and the block layer (blockd), spawned by vfsd
/// at its own level: an fs driver is the blocking dependency of every vfsd
/// read, and blockd of every mount.
pub const FS_DRIVER_PRIORITY: u8 = 23;

/// svcmgr — service supervisor and discovery registry. Above every
/// service it launches (recipes are validated against its band).
pub const SVCMGR_PRIORITY: u8 = 21;
