// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/vfsd/src/blockd.rs

//! The block layer, blockd, as vfsd runs and asks it
//! (`services/blockd/README.md`).
//!
//! vfsd starts blockd from the boot module before it looks for the boot disk, and
//! from its installed file whenever it dies later, within a restart budget, a start
//! that fails made again within a bound of its own
//! ([`supervise`]). No transfer passes through blockd and vfsd keeps the grant cap
//! of every partition, so a mount outlives its death: what waits for a blockd is a
//! lookup of new disks and a grant of a partition.
//!
//! blockd parses partition tables, so vfsd trusts no answer of it: every call has a
//! bound, and an instance that does not answer in time, or answers what the
//! protocol does not allow, is ended and replaced as one that died
//! ([`BlockLayer::fail`]).
//!
//! vfsd keeps a SEND on an instance's endpoint alone, and the instance holds its one
//! RECEIVE, so the kernel ends every call that waits at it when it dies.

use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use disks::{Ask, Fault, Found, Table};
use grant::Registration;
use ipc::blockd_labels::{self, ANSWER_TIMEOUT_MS, DiskId, GRANT_TIMEOUT_MS};
use ipc::devmgr_labels::PciLocation;
use ipc::{IpcMessage, blk_labels, blockd_errors, reply};
use restart_budget::{RestartBudget, START_RETRY_LIMIT, start_retry_delay_ms};

use crate::child::{self, BootModule, Child, Image, Membership, Program};
use crate::lock::Locked;
use crate::worker_pool::{BootstrapCaps, WorkerPool};
use crate::{VfsdCaps, VfsdRuntime};

/// The block layer's program.
const BLOCKD: Program = Program::new("blockd", "/system/services/blockd");

/// How long a grant that waits for blockd waits for it in all: a filesystem
/// driver's restart and a mount of vfsd's own start, which nothing repeats, so a
/// blockd that dies at the same time costs no mount ([`Wait::Restart`]). Above what
/// a start and its first settle take on a machine whose disks answer. It bounds no
/// capacity.
const RESTART_WAIT: Duration = Duration::from_secs(60);

/// The pause before a grant that waits is asked for again.
const RETRY_PAUSE: Duration = Duration::from_millis(100);

/// How long blockd has to answer a request that is no grant.
fn answer_bound() -> Duration
{
    Duration::from_millis(u64::from(ANSWER_TIMEOUT_MS))
}

/// A cap vfsd owns, deleted with its holder.
struct Owned(u64);

impl Owned
{
    /// Give the cap up to the caller.
    fn into_inner(self) -> u64
    {
        core::mem::ManuallyDrop::new(self).0
    }
}

impl Drop for Owned
{
    fn drop(&mut self)
    {
        crate::log_cap_delete("block layer cap", self.0);
    }
}

/// One started blockd. Its caps go with its last user, so a call never finds its
/// slot reused.
struct Instance
{
    /// vfsd's badged SEND on its endpoint.
    send: Owned,
    /// procmgr's process handle for it.
    process: Owned,
    /// `RECV` on its death queue ([`child::new_death_queue`]).
    death_queue: Owned,
}

/// Whether the newest instance takes requests.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase
{
    Serving,
    /// It died or was ended, or its disks are not read yet.
    Down,
    /// It died and the restart budget, or the retries of a start, are spent: none
    /// follows it.
    Ended,
}

struct State
{
    /// The newest instance.
    instance: Arc<Instance>,
    phase: Phase,
}

/// Why blockd gave no grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused
{
    /// No blockd serves.
    NotServing,
    /// blockd refused it with this code (`ipc::blockd_errors`).
    By(u64),
}

/// No blockd serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotServing;

/// Whether a grant waits for a blockd that does not serve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wait
{
    /// It fails at once: a client waits for the answer, and can ask again.
    No,
    /// It waits [`RESTART_WAIT`].
    Restart,
}

/// The block layer: the newest blockd, and whether it serves.
pub struct BlockLayer
{
    /// Held for a read or an update alone, with no other lock taken and no call or
    /// log line made under it.
    state: Mutex<State>,
    /// Signalled when a blockd serves, and when none will again.
    changed: Condvar,
}

impl BlockLayer
{
    /// Start blockd from the boot module `module`, whose cap stays the caller's.
    /// `None`, after a warning, when it does not start.
    pub fn start(
        caps: &VfsdCaps,
        pool: &WorkerPool,
        module: BootModule,
        ipc_buf: *mut u64,
    ) -> Option<Self>
    {
        let instance = launch(caps, pool, &Image::Module(module), ipc_buf)?;
        Some(Self {
            state: Mutex::new(State {
                instance: Arc::new(instance),
                phase: Phase::Serving,
            }),
            changed: Condvar::new(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State>
    {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The blockd that serves, if one does.
    fn serving(&self) -> Option<Arc<Instance>>
    {
        self.serving_by(Instant::now())
    }

    /// The blockd that serves, waiting for one until `until`.
    fn serving_by(&self, until: Instant) -> Option<Arc<Instance>>
    {
        let mut state = self.lock();
        loop
        {
            match state.phase
            {
                Phase::Serving => return Some(Arc::clone(&state.instance)),
                Phase::Ended => return None,
                Phase::Down =>
                {}
            }
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero()
            {
                return None;
            }
            let waited = self.changed.wait_timeout(state, left);
            state = waited.unwrap_or_else(PoisonError::into_inner).0;
        }
    }

    /// End `instance`, which did not answer, or answered `why`: no request goes to it
    /// from here on, and its death has the supervisor start another.
    fn fail(&self, instance: &Arc<Instance>, why: core::fmt::Arguments<'_>, ipc_buf: *mut u64)
    {
        {
            let mut state = self.lock();
            if Arc::ptr_eq(&state.instance, instance) && state.phase == Phase::Serving
            {
                state.phase = Phase::Down;
            }
        }
        std::os::seraph::log!(warn: "block layer failed: {why}");
        child::destroy(instance.process.0, ipc_buf);
    }

    /// Send `request` to `instance` and return its reply within `bound`. `None` when
    /// none came, and the instance is then ended ([`BlockLayer::fail`]).
    fn call(
        &self,
        instance: &Arc<Instance>,
        request: &IpcMessage,
        bound: Duration,
        ipc_buf: *mut u64,
    ) -> Option<IpcMessage>
    {
        // SAFETY: ipc_buf is the calling thread's registered IPC buffer page.
        match unsafe { ipc::ipc_call_within(instance.send.0, request, ipc_buf, Some(bound)) }
        {
            Ok(reply) => Some(reply),
            Err(code) =>
            {
                self.fail(
                    instance,
                    format_args!("request {} not answered, code={code}", request.label),
                    ipc_buf,
                );
                None
            }
        }
    }

    /// Have blockd look for new disks, waiting as `which` says
    /// (`blockd_labels::SETTLE`), and read those `table` does not know
    /// ([`disks::discover`]). The caller holds the discovery lock.
    ///
    /// # Errors
    /// [`NotServing`], with nothing found.
    pub fn discover(
        &self,
        which: u64,
        table: &Locked<Table>,
        awaits: impl Fn(Option<&PciLocation>) -> bool,
        ipc_buf: *mut u64,
    ) -> Result<Found, NotServing>
    {
        let instance = self.serving().ok_or(NotServing)?;
        let mut asking = Asking {
            layer: self,
            instance: &instance,
            start: Instant::now(),
            ipc_buf,
        };
        let room = table.lock().room();
        let knows = |id| table.lock().knows(id);
        disks::discover(&mut asking, which, room, knows, awaits).map_err(|fault| {
            if fault == Fault::Broken
            {
                let why = format_args!("a discovery's answer is out of protocol");
                self.fail(&instance, why, ipc_buf);
            }
            NotServing
        })
    }

    /// Have the `length` blocks from `first` of the disk `id`, a partition of its
    /// table, granted read-write by the disk's block server.
    ///
    /// # Errors
    /// [`Refused`], with nothing granted. With [`Wait::Restart`], once
    /// [`RESTART_WAIT`] is over or for a refusal no wait changes.
    pub fn grant(
        &self,
        id: DiskId,
        first: u64,
        length: u64,
        wait: Wait,
        ipc_buf: *mut u64,
    ) -> Result<Registration, Refused>
    {
        let start = Instant::now();
        let until = match wait
        {
            Wait::No => start,
            Wait::Restart => start.checked_add(RESTART_WAIT).unwrap_or(start),
        };
        let request = IpcMessage::builder(blockd_labels::GRANT_PARTITION)
            .words(
                0,
                &[
                    id.source,
                    id.number,
                    first,
                    length,
                    blk_labels::PARTITION_READ_WRITE,
                ],
            )
            .build();
        let bound = Duration::from_millis(u64::from(GRANT_TIMEOUT_MS));
        loop
        {
            let instance = self.serving_by(until).ok_or(Refused::NotServing)?;
            let answer = self.call(&instance, &request, bound, ipc_buf);
            let refused = match answer.map(|reply| reply::take(&reply, &blockd_labels::REFUSALS))
            {
                Some(Ok(([], [partition, grant]))) => return Ok(Registration { partition, grant }),
                Some(Err(reply::Fault::Refused(code))) => Refused::By(code),
                Some(Err(fault @ reply::Fault::Malformed)) =>
                {
                    self.fail(&instance, format_args!("grant: {fault}"), ipc_buf);
                    Refused::NotServing
                }
                None => Refused::NotServing,
            };
            // A blockd busy with other grants, and one whose disk waits for its
            // server, can grant it later.
            let passing = matches!(
                refused,
                Refused::NotServing | Refused::By(blockd_errors::BUSY | blockd_errors::NOT_HELD)
            );
            if !passing || Instant::now() >= until
            {
                return Err(refused);
            }
            drop(instance);
            std::thread::sleep(RETRY_PAUSE);
        }
    }

    /// Make `instance` the newest, and have it read every disk before it serves, so
    /// a request finds the disks the last one had. `false`, the instance ended, when
    /// it does not answer.
    fn succeed(&self, instance: Instance, ipc_buf: *mut u64) -> bool
    {
        let instance = Arc::new(instance);
        self.lock().instance = Arc::clone(&instance);
        let settle = IpcMessage::builder(blockd_labels::SETTLE)
            .word(0, blockd_labels::SETTLE_ALL)
            .build();
        let settled = self.call(&instance, &settle, answer_bound(), ipc_buf);
        match settled.map(|reply| reply::take::<1, 0>(&reply, &blockd_labels::REFUSALS))
        {
            Some(Ok(_)) =>
            {}
            Some(Err(fault)) =>
            {
                self.fail(&instance, format_args!("settle: {fault}"), ipc_buf);
                return false;
            }
            None => return false,
        }
        self.turn(Phase::Serving);
        true
    }

    /// Put the newest instance in `phase` and wake who waits for a change.
    fn turn(&self, phase: Phase)
    {
        self.lock().phase = phase;
        self.changed.notify_all();
    }
}

/// The requests of one discovery, together within twice [`answer_bound`]: a settle,
/// and as long again for the records, each of which blockd answers at once.
struct Asking<'a>
{
    layer: &'a BlockLayer,
    instance: &'a Arc<Instance>,
    start: Instant,
    ipc_buf: *mut u64,
}

impl Ask for Asking<'_>
{
    fn ask(&mut self, request: &IpcMessage) -> Option<IpcMessage>
    {
        let all = answer_bound().saturating_mul(2);
        let bound = all.saturating_sub(self.start.elapsed()).min(answer_bound());
        self.layer.call(self.instance, request, bound, self.ipc_buf)
    }
}

/// Start a blockd from `image`: an endpoint of its own, whose one RECEIVE it gets in
/// its bootstrap round with a SEND on devmgr's `block` class. `None`, after a
/// warning, with no cap left, when it does not start.
fn launch(
    caps: &VfsdCaps,
    pool: &WorkerPool,
    image: &Image<'_>,
    ipc_buf: *mut u64,
) -> Option<Instance>
{
    let made = || {
        let death_queue = Owned(child::new_death_queue()?);
        let endpoint = Owned(std::os::seraph::create_endpoint()?);
        let derive = |rights| syscall::cap_derive(endpoint.0, rights).ok().map(Owned);
        let receive = derive(syscall::RIGHTS_EP_RECEIVE)?;
        let badge = blockd_labels::client_badge();
        let send = syscall::cap_derive_badge(endpoint.0, syscall::RIGHTS_EP_SEND, badge).ok()?;
        let send = Owned(send);
        let block_class = syscall::cap_derive(caps.block_class, syscall::RIGHTS_EP_SEND).ok()?;
        Some((death_queue, receive, send, Owned(block_class)))
    };
    let Some((death_queue, receive, send, block_class)) = made()
    else
    {
        std::os::seraph::log!(warn: "block layer: no endpoint or death queue for it");
        return None;
    };
    let process = child::spawn(
        caps,
        pool,
        image,
        &Child {
            program: BLOCKD,
            argv: b"blockd\0",
            // swapd, which ends a pressure episode, has vfsd ask blockd for its
            // partition at each start (services/memmgr/docs/memory-pool.md
            // § Distribution policy, System reserve).
            membership: Membership::Reserve,
            death_queue: death_queue.0,
        },
        BootstrapCaps::new([receive.into_inner(), block_class.into_inner()]),
        ipc_buf,
    )?;
    Some(Instance {
        send,
        process: Owned(process),
        death_queue,
    })
}

/// Start the thread that waits for blockd's death and starts another
/// ([`restarts`]), once the root filesystem is mounted, which a restart reads
/// blockd's file from. A death before it stays in the death queue until then. The
/// file is walked to first ([`child::warm`]), so a restart takes no memory outside
/// the system reserve.
pub fn supervise(rt: &'static VfsdRuntime)
{
    child::warm(rt, BLOCKD);
    let started = std::thread::Builder::new()
        .name("vfsd-blockd".into())
        .spawn(move || restarts(rt));
    if started.is_err()
    {
        std::os::seraph::log!(critical: "block layer not supervised: thread not started");
    }
}

/// Wait for each blockd's death and start the next from its installed file, until
/// the restart budget or a start's retries are spent. Existing mounts then serve on,
/// and every request that needs a block layer fails.
fn restarts(rt: &VfsdRuntime)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let mut guard = ipc::recv_guard::RecvGuard::new(recv_pool::log_recv_failure);
    let mut budget = RestartBudget::new();
    loop
    {
        let instance = Arc::clone(&rt.blockd.lock().instance);
        let reason = loop
        {
            match syscall::event_recv(instance.death_queue.0)
            {
                Ok(reason) => break reason,
                Err(e) => guard.on_failure(e),
            }
        };
        guard.on_success();
        drop(instance);
        rt.blockd.turn(Phase::Down);
        std::os::seraph::log!(warn: "block layer died, exit_reason={reason:#x}");
        if let Err(why) = restart(rt, &mut budget, ipc_buf)
        {
            rt.blockd.turn(Phase::Ended);
            std::os::seraph::log!(critical: "block layer not restarted: {why}, no new mount");
            return;
        }
        std::os::seraph::log!(notice: "block layer restarted");
    }
}

/// Start a blockd that serves, each instance charged to `budget`: one that started
/// and was ended before it served counts as one that died.
///
/// # Errors
/// Why none follows.
fn restart(
    rt: &VfsdRuntime,
    budget: &mut RestartBudget,
    ipc_buf: *mut u64,
) -> Result<(), &'static str>
{
    loop
    {
        if !budget.try_charge(crate::restart::now_ns())
        {
            return Err("restart budget spent");
        }
        let next = launch_installed(rt, ipc_buf).ok_or("no start succeeded")?;
        if rt.blockd.succeed(next, ipc_buf)
        {
            return Ok(());
        }
    }
}

/// Start a blockd from its installed file, and make a start that fails again on the
/// delays of [`start_retry_delay_ms`]: the root filesystem's driver or procmgr can
/// refuse one for want of memory or slots a later one finds. `None` once the retries
/// are spent.
fn launch_installed(rt: &VfsdRuntime, ipc_buf: *mut u64) -> Option<Instance>
{
    let mut retry = 0u32;
    loop
    {
        let started = launch(&rt.caps, &rt.pool, &Image::Installed(rt), ipc_buf);
        if started.is_some()
        {
            return started;
        }
        retry = retry.saturating_add(1);
        let delay = start_retry_delay_ms(retry)?;
        std::os::seraph::log!(
            warn: "block layer not started, retry={retry} limit={START_RETRY_LIMIT} delay={delay} ms"
        );
        std::thread::sleep(Duration::from_millis(delay));
    }
}
