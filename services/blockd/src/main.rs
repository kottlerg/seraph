// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/blockd/src/main.rs

//! The block layer, started and supervised by vfsd, its one client
//! (`services/blockd/README.md`).
//!
//! blockd holds the whole-disk capability of every disk: it finds each block
//! driver through devmgr's `block` class, reads each disk's partition table, and
//! asks a disk's server for a grant of a partition when vfsd wants one. No transfer
//! passes through it, and it keeps no capability of a grant, so its death costs no
//! mount.
//!
//! The main thread runs the discoveries ([`discover`]), a thread for each block
//! server reads that server's disks ([`read::read_server`]), and
//! [`SERVICE_THREADS`] threads answer vfsd ([`serve::service_loop`]). A server or a
//! devmgr that does not answer holds up its own thread alone, and every request but
//! a grant is answered in a time of blockd's own.

mod read;
mod serve;

use std::os::seraph::startup_info;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use blockd::{AddError, Registry, SETTLE_BOUND, Settle};
use ipc::devmgr_labels::PciLocation;
use ipc::{ClassCallError, devmgr_errors};

/// Threads that answer vfsd: two for its grants ([`serve::GRANTS_AT_ONCE`]), each of
/// which can wait for a block server, and two for its other requests, of which vfsd
/// sends one at a time. More would serve nothing.
const SERVICE_THREADS: usize = 4;

/// A capability this process owns, deleted with its last holder.
pub struct OwnedCap(pub u64);

impl Drop for OwnedCap
{
    fn drop(&mut self)
    {
        // A delete that fails leaves nothing to act on: a revoked cap's slot is
        // empty already.
        let _ = syscall::cap_delete(self.0);
    }
}

/// What the threads share, behind [`Blockd::lock`].
pub struct State
{
    /// The disks found, each with its whole-disk cap.
    pub disks: Registry<Arc<OwnedCap>>,
    /// The discoveries settles asked for, and how many of them are done: a settle
    /// waits until `done` reaches the value it raised `asked` to, so the discovery
    /// it waits for began after it asked.
    asked: u64,
    done: u64,
}

/// blockd's one instance, leaked at startup so each thread can hold it.
pub struct Blockd
{
    /// The time the registry's durations count from.
    start: Instant,
    /// Held for a read or an update alone: no call of another process, and no log
    /// line, which can wait on logd, is made under it.
    state: Mutex<State>,
    /// Signalled on each change of `state`.
    pub changed: Condvar,
    /// The grants waiting for a block server ([`serve::GRANTS_AT_ONCE`]).
    pub granting: AtomicUsize,
    /// blockd's service endpoint, its one RECEIVE.
    pub service_ep: u64,
    pub memmgr_ep: u64,
    /// blockd's address space, which a scratch page is mapped into.
    pub self_aspace: u64,
}

impl Blockd
{
    /// The state, as it was left should a thread have panicked with it.
    pub fn lock(&self) -> MutexGuard<'_, State>
    {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The registry's time.
    pub fn now(&self) -> Duration
    {
        self.start.elapsed()
    }

    /// Have the main thread run a discovery, wait for its end and then for the
    /// disks `which` names, all within [`SETTLE_BOUND`]; the count of disk records.
    pub fn settle(&self, which: Settle) -> usize
    {
        let start = self.now();
        let end = start.saturating_add(SETTLE_BOUND);
        let mut state = self.lock();
        // One per settle, so no count wraps.
        state.asked = state.asked.saturating_add(1);
        let asked = state.asked;
        self.changed.notify_all();
        loop
        {
            let now = self.now();
            let until = if state.done < asked
            {
                Some(end).filter(|&end| end > now)
            }
            else
            {
                state.disks.waits_until(which, start, now)
            };
            let Some(until) = until
            else
            {
                return state.disks.len();
            };
            let waited = self.changed.wait_timeout(state, until.saturating_sub(now));
            state = waited.unwrap_or_else(PoisonError::into_inner).0;
        }
    }

    /// Record the block server `source`, whose first disk's whole-disk cap is `cap`,
    /// and start the thread that reads its disks. The lock is held over both, so
    /// no settle counts a disk no thread reads.
    ///
    /// # Errors
    /// [`AddError`], with `cap` deleted and nothing recorded; a thread that cannot
    /// be started is `OutOfMemory`.
    pub fn add_server(
        &'static self,
        source: u64,
        location: Option<PciLocation>,
        cap: OwnedCap,
    ) -> Result<(), AddError>
    {
        let cap = Arc::new(cap);
        let now = self.now();
        let mut state = self.lock();
        state.disks.add(source, location, Arc::clone(&cap), now)?;
        let reader = std::thread::Builder::new()
            .name("blockd-read".into())
            .spawn(move || read::read_server(self, source, &cap));
        if reader.is_err()
        {
            state.disks.undo_add(source);
        }
        drop(state);
        match reader
        {
            Ok(_) => Ok(()),
            Err(_) => Err(AddError::OutOfMemory),
        }
    }
}

/// What init's round for blockd, which vfsd passes on, holds.
struct BootCaps
{
    service_ep: u64,
    block_class: u64,
}

fn bootstrap_caps(creator_endpoint: u64, ipc_buf: *mut u64) -> Option<BootCaps>
{
    if creator_endpoint == 0
    {
        return None;
    }
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let round = unsafe { ipc::bootstrap::request_round(creator_endpoint, ipc_buf) }.ok()?;
    if round.cap_count != 2 || !round.done
    {
        return None;
    }
    let [service_ep, block_class, ..] = round.caps;
    Some(BootCaps {
        service_ep,
        block_class,
    })
}

/// Drop the drivers devmgr withdrew and find those it serves from the ordinal
/// `next` on, which is left at the first ordinal not seen.
///
/// Sends `QUERY_DEVICE` at the ordinals from `next` and stops at the first reply that
/// is neither a device nor `WITHDRAWN` (devmgr's reply past the last driver) or the
/// first failed call; the next discovery starts at that ordinal, so a disk devmgr
/// serves later, a disk inserted again among them, is found then. A `WITHDRAWN`
/// ordinal, a driver devmgr served and withdrew, is skipped: devmgr keeps the
/// ordinals after it, so no live disk is missed. A driver there is no memory for ends
/// the discovery too, and the next finds it again.
fn discover(rt: &'static Blockd, block_class: u64, next: &mut u64, ipc_buf: *mut u64)
{
    drop_withdrawn(rt, block_class, ipc_buf);
    loop
    {
        let ordinal = *next;
        // SAFETY: ipc_buf is the registered IPC buffer page.
        match unsafe { ipc::query_device(block_class, ordinal, ipc_buf) }
        {
            Ok(cap) =>
            {
                let cap = OwnedCap(cap);
                let location = locate(block_class, ordinal, ipc_buf);
                if rt.add_server(ordinal, location, cap).is_err()
                {
                    std::os::seraph::log!(warn: "disk {ordinal}: no memory to hold it");
                    return;
                }
            }
            Err(ClassCallError::Refused(devmgr_errors::WITHDRAWN)) =>
            {
                std::os::seraph::log!(warn: "disk {ordinal}: driver withdrawn");
            }
            Err(e @ ClassCallError::NoCap) =>
            {
                std::os::seraph::log!(warn: "disk {ordinal}: QUERY_DEVICE failed, {e}");
            }
            Err(e @ ClassCallError::Refused(_)) =>
            {
                std::os::seraph::log!(debug: "disk {ordinal}: QUERY_DEVICE failed, {e}");
                return;
            }
            Err(e @ ClassCallError::Call(_)) =>
            {
                std::os::seraph::log!(warn: "disk {ordinal}: QUERY_DEVICE failed, {e}");
                return;
            }
        }
        let Some(after) = ordinal.checked_add(1)
        else
        {
            return;
        };
        *next = after;
    }
}

/// Ask devmgr about each driver with a disk, and mark the disks of one it withdrew
/// removed. A driver it does not answer for keeps its disks.
fn drop_withdrawn(rt: &Blockd, block_class: u64, ipc_buf: *mut u64)
{
    let mut from = 0;
    loop
    {
        let driver = rt.lock().disks.driver_from(from);
        let Some(ordinal) = driver
        else
        {
            return;
        };
        // SAFETY: ipc_buf is the registered IPC buffer page.
        let answer = unsafe { ipc::query_device_location(block_class, ordinal, ipc_buf) };
        if matches!(
            answer,
            Err(ClassCallError::Refused(devmgr_errors::WITHDRAWN))
        )
        {
            rt.lock().disks.remove(ordinal);
            std::os::seraph::log!("disk {ordinal}: its driver is withdrawn");
        }
        let Some(after) = ordinal.checked_add(1)
        else
        {
            return;
        };
        from = after;
    }
}

/// Where devmgr says the device of the driver it serves at `ordinal` sits
/// (`QUERY_DEVICE_LOCATION` on `block_class`), logged; `None` when it is no PCI
/// function or the query fails.
fn locate(block_class: u64, ordinal: u64, ipc_buf: *mut u64) -> Option<PciLocation>
{
    // SAFETY: ipc_buf is the registered IPC buffer page.
    match unsafe { ipc::query_device_location(block_class, ordinal, ipc_buf) }
    {
        Ok(at) =>
        {
            std::os::seraph::log!(
                "disk {ordinal}: at PCI {:04x}:{:02x}:{:02x}.{}",
                at.segment,
                at.bus,
                at.device,
                at.function
            );
            Some(at)
        }
        Err(ClassCallError::Refused(devmgr_errors::NO_LOCATION)) =>
        {
            std::os::seraph::log!("disk {ordinal}: on no PCI function");
            None
        }
        Err(e) =>
        {
            std::os::seraph::log!(warn: "disk {ordinal}: QUERY_DEVICE_LOCATION failed, {e}");
            None
        }
    }
}

/// Run a discovery for each settle that asks for one; one discovery serves every
/// settle that asked before it began.
fn discovery_loop(rt: &'static Blockd, block_class: u64, ipc_buf: *mut u64) -> !
{
    let mut next = 0;
    loop
    {
        let target = {
            let mut state = rt.lock();
            while state.asked == state.done
            {
                state = rt
                    .changed
                    .wait(state)
                    .unwrap_or_else(PoisonError::into_inner);
            }
            state.asked
        };
        discover(rt, block_class, &mut next, ipc_buf);
        rt.lock().done = target;
        rt.changed.notify_all();
    }
}

/// Declare blockd on the core path before it serves
/// (`procmgr_labels::DECLARE_NO_CORE`): a mount, a restarted one of the root
/// filesystem's driver included, waits for blockd's grant of the partition, so a
/// core written while blockd is held can wait on it. A refusal leaves its core to
/// the crash service's dump bound.
fn declare_no_core(procmgr: u64, ipc_buf: *mut u64)
{
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let _ = unsafe {
        ipc::ipc_call(
            procmgr,
            &ipc::IpcMessage::new(ipc::procmgr_labels::DECLARE_NO_CORE),
            ipc_buf,
        )
    };
}

fn main() -> !
{
    std::os::seraph::log::register_name(b"blockd");
    let info = startup_info();

    #[expect(
        clippy::cast_ptr_alignment,
        reason = "the IPC buffer page is 4 KiB-aligned, stricter than u64"
    )]
    let ipc_buf = info.ipc_buffer.cast::<u64>();

    declare_no_core(info.procmgr_endpoint, ipc_buf);

    let Some(caps) = bootstrap_caps(info.creator_endpoint, ipc_buf)
    else
    {
        std::os::seraph::log!(error: "bootstrap caps missing");
        syscall::process_exit(1);
    };

    let rt: &'static Blockd = Box::leak(Box::new(Blockd {
        start: Instant::now(),
        state: Mutex::new(State {
            disks: Registry::new(),
            asked: 0,
            done: 0,
        }),
        changed: Condvar::new(),
        granting: AtomicUsize::new(0),
        service_ep: caps.service_ep,
        memmgr_ep: info.memmgr_endpoint,
        self_aspace: info.self_aspace,
    }));

    for i in 0..SERVICE_THREADS
    {
        let started = std::thread::Builder::new()
            .name(std::format!("blockd-service-{i}"))
            .spawn(move || serve::service_loop(rt));
        if started.is_err()
        {
            // vfsd starts another instance within its restart budget.
            std::os::seraph::log!(error: "service thread not started");
            syscall::process_exit(1);
        }
    }
    std::os::seraph::log!("ready");
    discovery_loop(rt, caps.block_class, ipc_buf)
}
