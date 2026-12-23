// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/logd/src/main.rs

//! Seraph system log daemon — post-mount owner of the master log
//! endpoint, launched and supervised by svcmgr.
//!
//! The bootstrap caps are specified in `services/logd/README.md`
//! § Bootstrap caps; the startup order (death-EQ registration before the
//! first `HANDOVER_PULL`) and the handover itself in
//! `services/logd/docs/handover-protocol.md` § Startup ordering and § Call
//! shape; and why logd cannot use `seraph::log!`, and so routes its own
//! diagnostics and panic output to the serial driver, in the README's
//! § Role and `docs/console-model.md`. `main` follows that order: the
//! bootstrap caps, the core-path declaration
//! (`procmgr_labels::DECLARE_NO_CORE`), the panic sink, the SEND logd's
//! threads call its owner thread on ([`internal`]) and the dropped
//! `log_send_cap`, the output drivers' class watches and resolution (the
//! serial sink a halt writes to), the output sinks' writer threads
//! ([`Sink`]), the death EQ and its
//! registration, the wait set, the owner thread (spawned behind its gate,
//! `services/logd/docs/ipc-interface.md` § Owner thread), the session
//! thread and the identity asker ([`spawn_asker`]), the handover pull,
//! the opening of the sinks once init-logd stops writing the UART
//! ([`open_output`]), the kernel log reader's thread ([`read_kernel_log`]),
//! then the gate's opening, which hands logd's state to the owner
//! ([`Owner::open`]), and the control loop. logd's journal, its history, is
//! retained from the first line logd logs about itself: the machine's RAM,
//! read from memmgr before it, sizes it ([`history_bounds`]).

mod handover;
mod internal;
mod pstore;
mod sessions;

use core::cell::RefCell;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use death_set::OverflowWatch;
use ipc::log_badges::LOG_BADGE_LOGD;
use ipc::log_control::{SINK_SERVED, SINK_STALLED, SINK_UNSERVED, SetRequest, SinkView};
use ipc::log_flush::{FLUSH_DENIED, Flush, FlushAnswer};
use ipc::log_labels::{
    CRASH_ORIGIN, LOG_FLUSH, LOG_SUBSCRIBE, PROFILE_NAME_MAX, QUERY_HISTORY, QUERY_ORIGIN,
    QUERY_SLOT_IDENTITY, QUERY_SLOTS, SINK_LIST, SINK_SET, follows, is_minter_label, served_on,
};
use ipc::log_query::{
    CrashOrigin, HistoryRequest, QUERY_DENIED, QUERY_FULL, QUERY_INVALID, QUERY_NO_SINK, QUERY_OK,
    QUERY_STALE, SlotIdentity, Subscribed, Walk as HistoryWalk, crash_origin_reply,
    decode_crash_origin_request, decode_origin_request, decode_slot_identity_request,
    decode_slots_request, decode_subscribe_request, origin_reply, refusal,
};
use ipc::log_record::{RECORD_MAX_BYTES, Record};
use ipc::recv_guard::RecvGuard;
use ipc::serve::{Reply, next_request};
use ipc::stream_labels::{
    LEVEL_EMERGENCY, LEVEL_INFO, LEVEL_NOTICE, LEVEL_WARN, NAME_REFUSED, NAME_UNKNOWN,
    RECORD_ACCEPTED, RECORD_REJECTED, STREAM_BYTES, STREAM_RECORD, STREAM_REGISTER_NAME,
    WINDOW_FULL, age_of, length_of, level_of, level_or_info, sender_named,
};
use ipc::{IpcMessage, memmgr_labels, procmgr_errors, procmgr_labels};
use logd_codec::history::ENTRY_MAX_BYTES;
use logd_codec::kernel::{Accept, KERNEL_NAME, KernelLine};
use logd_codec::origin::OwnerKey;
use logd_codec::reclaim::{Cause, ReclaimLine};
use logd_codec::record::RENDERED_MAX_BYTES;
use logd_codec::settings::{
    BACKLOG_MAX, Colour, Format, HOSTNAME_ENV, HostName, Pace, RENDERED_SETTINGS_MAX, Relayed,
    SinkKind, SinkSettings,
};
use logd_codec::sink::SINK_STALL_MS;
use std::os::seraph::startup_info;
use std::sync::{Condvar, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};
use syscall::RIGHTS_EQ_POST;

use logd_slot_table::subscriptions::{
    Chunk, FIXED, Pool, READER_CHUNKS, Reader, Refused, Subscription, Subscriptions, chunk_of,
};
use logd_slot_table::{
    Admit, Bounds, Eviction, History, HistoryEntry, LINE_BUF_SIZE, MARKS, MAX_NAME_LEN, Mark,
    Origin, SenderIdentity, Slot, SlotOrigin, SlotTable, StoredIdentity, admit, dropped_answer,
    lines_completed,
};

/// `WaitSet` badge for the death-notification event queue.
const WS_BADGE_DEATH: u64 = 1;
/// `WaitSet` badge for logd's resync notification ([`RESYNC_WALK_DONE`],
/// [`RESYNC_REQUESTED`]).
const WS_BADGE_RESYNC: u64 = 2;
/// `WaitSet` badges for the serial and framebuffer class watches
/// ([`OutputDriver`]), in [`resolve_output_drivers`]'s order.
const WS_BADGE_WATCHES: [u64; 2] = [3, 4];
/// `WaitSet` badge for the event queue of subscription chunk 0, the
/// `logd.query` and `logd.follow` pools', which each token's sole-reference
/// observer posts to ([`end_subscriptions`]); chunk `n` of the session
/// readers' pool posts to its own queue, under badge
/// `WS_BADGE_SUBSCRIPTIONS + n` ([`grow_reader_pool`]).
const WS_BADGE_SUBSCRIPTIONS: u64 = 5;
/// `WaitSet` badge for the event queue of the session readers' last chunk.
const WS_BADGE_READER_CHUNK_LAST: u64 = WS_BADGE_SUBSCRIPTIONS + READER_CHUNKS as u64;

/// The main thread's wait set, which a session reader's chunk's event queue
/// joins when the session thread makes the chunk ([`grow_reader_pool`]); 0
/// until logd makes the set.
static MAIN_WAIT_SET: AtomicU64 = AtomicU64::new(0);
/// The bit logd signals a subscriber's Notification with.
const SUBSCRIPTION_BIT: u64 = 1;

/// Resync-notification bit the resync helper thread signals when its walk of
/// procmgr's live badges ends.
const RESYNC_WALK_DONE: u64 = 1;
/// Resync-notification bit a death drain signals when it may have followed a
/// dropped post: the main thread then starts a [`Resync`].
const RESYNC_REQUESTED: u64 = 2;

/// The identity asks the owner's queue holds for the asker thread
/// ([`Asks`]): a burst of new senders larger than this between two of the
/// asker's takes leaves the rest unqueued, reported unknown until a
/// `QUERY_SLOT_IDENTITY` of the slot queues it. The boot's services start
/// well within it.
const IDENTITY_ASKS: usize = 64;

/// Bit the owner signals the asker thread's notification with: an ask is
/// queued.
const ASK_QUEUED: u64 = 1;

/// Caps real-logd receives from svcmgr's bootstrap round; an absent slot is `0`.
struct BootCaps
{
    /// RECV cap on the master log endpoint. Real-logd is now the
    /// RECV-holder; init-logd has already terminated by the time
    /// this cap is in use.
    log_ep_recv: u64,
    /// SEND cap on the master log endpoint, used only for the
    /// `HANDOVER_PULL` drain and `HANDOVER_RELEASE` rounds with
    /// init-logd. Deleted after handover.
    log_ep_handover_send: u64,
    /// `SEND|GRANT` cap on procmgr carrying `DEATH_EQ_AUTHORITY`, used to
    /// call `REGISTER_DEATH_EQ` at startup and, from the resync helper
    /// thread, `QUERY_LIVE_PROCESSES`. Kept across the lifetime of real-logd.
    procmgr_death_auth_send: u64,
    /// The `serial` class SEND (svcmgr's `devmgr.class.serial`
    /// publication). logd resolves the serial driver's write endpoint
    /// through it via `QUERY_DEVICE`. Zero disables serial output (logd
    /// then buffers received log lines in memory only).
    serial_class: u64,
    /// The `framebuffer` class SEND (svcmgr's `devmgr.class.framebuffer`
    /// publication), through which logd resolves the framebuffer driver
    /// the same way. Zero disables the framebuffer sink.
    fb_class: u64,
    /// A `KernelLog` cap carrying `Read`, through which logd reads the
    /// kernel's console lines ([`read_kernel_log`]). Zero leaves the kernel
    /// writing its lines itself.
    kernel_log: u64,
    /// The SEND of the `timed` publication, through which logd reads the
    /// wall clock once ([`read_wall_clock`]). Zero leaves the boot wall
    /// offset unknown.
    timed: u64,
    /// A signal-only Notification svcmgr waits on, which logd signals at each
    /// step of its start ([`signal_step`]): svcmgr launches the services that
    /// write the console through the serial driver only once the sinks are
    /// open, and reads the step a start reached from the others. Zero signals
    /// nothing.
    sink_open: u64,
    /// A `Memory` cap carrying Map and Write over the persistent-store
    /// region, which logd keeps its ring in ([`pstore::start`]). Zero runs
    /// no persistent-store sink.
    pstore: u64,
}

fn bootstrap_caps(creator_endpoint: u64, ipc_buf: *mut u64) -> Option<BootCaps>
{
    if creator_endpoint == 0
    {
        return None;
    }
    // SAFETY: ipc_buf is the registered IPC buffer page.
    // The rounds carry only the present caps and a presence word naming the
    // slot each fills; an absent slot decodes as `0`. Only the RECV is
    // required.
    let [
        log_ep_recv,
        log_ep_handover_send,
        procmgr_death_auth_send,
        serial_class,
        fb_class,
        kernel_log,
        timed,
        sink_open,
        pstore,
    ] = unsafe { ipc::bootstrap::request_slots::<9>(creator_endpoint, ipc_buf) }.ok()?;
    if log_ep_recv == 0
    {
        return None;
    }
    Some(BootCaps {
        log_ep_recv,
        log_ep_handover_send,
        procmgr_death_auth_send,
        serial_class,
        fb_class,
        kernel_log,
        timed,
        sink_open,
        pstore,
    })
}

/// Start the session thread on `end_queue`, and give logd's state its table.
/// The thread is started outside the state's borrow, since a failed start
/// logs its line.
fn start_sessions(end_queue: u64)
{
    let table = sessions::start(end_queue);
    let _ = owned(|st| st.sessions = table);
}

fn main() -> !
{
    let startup = startup_info();

    #[expect(
        clippy::cast_ptr_alignment,
        reason = "IPC buffer is registered by `_start`; reinterpret as `*mut u64`"
    )]
    let ipc_buf = startup.ipc_buffer.cast::<u64>();

    // The bootstrap request comes before any call to another service, so
    // svcmgr's round, which holds svcmgr's only thread until it ends at the
    // kill deadline, waits on logd's runtime start alone
    // (`services/svcmgr/docs/restart-protocol.md` § Hung log sink).
    let Some(caps) = bootstrap_caps(startup.creator_endpoint, ipc_buf)
    else
    {
        syscall::thread_exit();
    };

    declare_no_core(startup.procmgr_endpoint, ipc_buf);
    // logd's end queue, registered on itself before any thread starts, as
    // the declaration above; sessiond takes a copy with its reset.
    let end_queue = sessions::register_end_queue(startup.procmgr_endpoint, ipc_buf);

    // The journal's bounds, before the first line logd retains. The main
    // thread owns the state until the owner thread takes it at the gate.
    let bounds = history_bounds(startup.memmgr_endpoint, ipc_buf);
    take_ownership(LogdState::new(bounds));
    // Each sink's settings and the host name, from logd's recipe, before a
    // sink writes.
    load_settings();

    // logd serves the log endpoint, so it must never emit through it. Route
    // panic / alloc-error / precondition output to the serial driver (the
    // path `self_log` already uses) via the std panic sink, and drop the
    // procmgr-seeded badged SEND so no path — panic, alloc-error, or a stray
    // `log!` — can self-IPC into the endpoint logd receives on. logd's own
    // threads call the owner thread on a copy of it first, which only
    // [`internal::call`] uses.
    std::os::seraph::set_panic_sink(panic_to_serial);
    let internal_send = internal::derive(startup.log_send_cap, caps.log_ep_recv);
    let _ = syscall::cap_delete(startup.log_send_cap);
    if let Some((_, badge)) = internal_send
    {
        let _ = owned(|st| st.internal = badge);
    }

    // Register the serial and framebuffer class watches and resolve both
    // drivers through devmgr first: a halt on any later step writes its
    // `FATAL` line and the lines logd retained before it, and the panic sink
    // its output, only to a resolved serial driver. This runs while init-logd
    // still drains the log endpoint: after the release the endpoint has no
    // reader until the owner thread's gate opens, and devmgr may then be
    // logging (`services/devmgr/docs/responsibilities.md`, the on-disk
    // settle). Until a driver is resolved the journal keeps the lines for its
    // sink's cursor, within the history's bounds; the main thread resolves it
    // again when devmgr signals its class's watch. The calls take at most
    // [`DRIVER_RESOLVE_MS`] together, so the gate waits on no devmgr answer
    // longer: what they leave unregistered or unresolved is finished after the
    // gate ([`OutputDriver::finish`]).
    let starts = resolve_output_drivers(caps.serial_class, caps.fb_class, ipc_buf);
    // Without the copy no thread of logd's reaches the owner: no line would be
    // written and no death or subscription drained, so logd halts for svcmgr
    // to restart it.
    let Some((internal_send, _)) = internal_send
    else
    {
        fatal("FATAL: internal SEND derive failed");
        syscall::thread_exit();
    };

    let mut table = SlotTable::with_bounds(bounds);

    // Set up the death-notification queue + wait set and register with procmgr
    // BEFORE pulling the handover. The pull causes init-logd to exit, which
    // triggers procmgr's init-reap; that reap logs, and until logd's owner
    // thread receives there is no other reader on the log endpoint.
    // Registering here — while init's main has already exited but init-logd
    // is still serving, so procmgr is not yet reaping init — keeps logd from
    // blocking on procmgr in that window, which would deadlock against
    // procmgr blocking on the unmanned log endpoint. After the pull, logd
    // opens the owner thread's gate with no further procmgr dependency, so the
    // owner drains the reap's log line.
    let Some(death_eq) = create_death_eq()
    else
    {
        fatal("FATAL: death-EQ create failed; halting");
        syscall::thread_exit();
    };
    register_with_procmgr(caps.procmgr_death_auth_send, death_eq, ipc_buf);
    let Some(resync_note) = create_resync_note()
    else
    {
        fatal("FATAL: resync notification create failed; halting");
        syscall::thread_exit();
    };
    let subscriptions_eq = create_subscriptions_eq();
    let logd: &'static Logd = Box::leak(Box::new(Logd {
        death_eq,
        resync_note,
        subscriptions_eq,
    }));
    let fixed = Chunk::new(subscriptions_eq, &create_subscription_tokens());
    let _ = owned(|st| st.subs.install(0, fixed));
    let ws_cap = create_wait_set(logd, starts.map(|start| start.watch)).unwrap_or_else(|| {
        fatal("FATAL: wait_set create failed; halting");
        syscall::thread_exit()
    });
    MAIN_WAIT_SET.store(ws_cap, Ordering::Release);

    // Spawn the owner thread now, while init-logd still serves the log
    // endpoint: its start in the runtime waits on procmgr, which may be
    // waiting on the log endpoint once the pull below ends
    // (`services/logd/docs/ipc-interface.md` § Owner thread). It receives
    // once the gate opens, after the pull.
    let Some(owner) = Owner::spawn(caps.log_ep_recv, logd)
    else
    {
        fatal("FATAL: owner thread start failed");
        syscall::thread_exit();
    };
    signal_step(caps.sink_open, logd_codec::sink_open::OWNER_STARTED);
    // The sinks' writers, spawned now for the same reason as the owner; they
    // ask it for entries once the gate opens. Each spawned sink's cursor is
    // its mark from here, on a restart too, where no handover install sets
    // them.
    spawn_writers();
    let _ = owned(LogdState::sync_marks);
    // The session thread, spawned now for the same reason.
    start_sessions(end_queue);
    // The identity asker, spawned now for the same reason; it asks procmgr
    // only once the owner queues an ask.
    let asker = spawn_asker(caps.procmgr_death_auth_send);
    let _ = owned(|st| st.asks.note = asker);

    if caps.log_ep_handover_send != 0
    {
        // First launch, or a restart before procmgr reported init reaped:
        // pull init-logd's accrued boot history, release init-logd, then drop
        // the single-use SEND so logd carries no SEND cap to its own log
        // endpoint but the owner's. Until the release, init-logd writes the
        // UART beside this logd. Every handover call is bounded, so an
        // init-logd that exited after svcmgr minted the SEND ends the transfer
        // with nothing pulled.
        self_log("started; pulling init-logd handover state");
        // Drain, then the terminal release: init-logd exits on an acknowledged
        // release, not on the drain's DONE, so a dropped data chunk cannot
        // wedge it (and thus cannot block procmgr's reap of init's memory
        // caps).
        // SAFETY: ipc_buf is the registered IPC buffer page.
        unsafe { handover::transfer(caps.log_ep_handover_send, ipc_buf, &mut table) };
        let _ = syscall::cap_delete(caps.log_ep_handover_send);
        let (slots, entries) = (table.slots.len(), table.history().len());
        // The handover's entries go before logd's own lines, which are newer,
        // and the previous boot's after both, so serial, which passes the
        // handover's, writes them.
        let relayed_end = install_table(table);
        // Init-logd has acknowledged the release and writes no more (or no
        // release reached it, and holding longer would only lose the lines):
        // the sinks write the journal from here on.
        open_sinks(caps.pstore, relayed_end, caps.sink_open);

        let mut buf = SerialFmt::new();
        let _ = write!(
            buf,
            "handover complete: {slots} slots, {entries} history entries"
        );
        self_log(buf.as_str());
    }
    else
    {
        // A restart after procmgr reported init reaped: init-logd has exited,
        // so there is no handover source (svcmgr serves `cap[1]` to every
        // restart before that). Serve a fresh table; in-flight history from
        // the prior instance is not recoverable. No init-logd writes the UART,
        // so the sinks write at once.
        open_sinks(caps.pstore, 0, caps.sink_open);
        self_log("started (restart); no handover source, serving fresh");
    }

    let klog = start_kernel_reader(caps.kernel_log);
    owner.open(internal_send, klog);
    signal_step(caps.sink_open, logd_codec::sink_open::GATE_OPEN);
    // The gate's bit is the last one: the cap has no other use.
    if caps.sink_open != 0
    {
        let _ = syscall::cap_delete(caps.sink_open);
    }
    let watches = finish_output_drivers(starts, ws_cap, ipc_buf);
    start_wall_clock_reader(caps.timed);
    let mut resync = Resync::new(caps.procmgr_death_auth_send, resync_note);
    control_loop(ws_cap, logd, &mut resync, watches, ipc_buf);
}

/// Declare logd on the core path (`procmgr_labels::DECLARE_NO_CORE`) through
/// `procmgr_ep`, before logd spawns a thread. A core dump stops every thread
/// of its process but the faulting one, and every process's log output, the
/// crash service's line of the dump's outcome included, waits on logd's owner
/// thread: so the crash service reports a fault of logd and writes no core of
/// it. A refusal leaves a dump of logd to the policy, and the log calls the
/// dump holds to their bound.
fn declare_no_core(procmgr_ep: u64, ipc_buf: *mut u64)
{
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let _ = unsafe {
        ipc::ipc_call(
            procmgr_ep,
            &ipc::IpcMessage::new(ipc::procmgr_labels::DECLARE_NO_CORE),
            ipc_buf,
        )
    };
}

/// After the gate, make the driver calls [`resolve_output_drivers`] left past
/// its bound ([`OutputDriver::finish`]), now that the owner serves and
/// devmgr's log lines no longer wait on logd. Returns the class watches'
/// Notifications, in [`WS_BADGE_WATCHES`]' order, 0 for one not registered.
fn finish_output_drivers(starts: [DriverStart; 2], ws_cap: u64, ipc_buf: *mut u64) -> [u64; 2]
{
    let mut watches = [0; 2];
    for (((output, start), watch), &badge) in [&SERIAL.driver, &FB.driver]
        .into_iter()
        .zip(starts)
        .zip(&mut watches)
        .zip(&WS_BADGE_WATCHES)
    {
        *watch = output.finish(start, ws_cap, badge, ipc_buf);
    }
    watches
}

/// The caps logd's owner thread and its main thread share; the state is the
/// owner's ([`owned`]).
struct Logd
{
    /// RECV on the death-notification `EventQueue`.
    death_eq: u64,
    /// The resync notification ([`RESYNC_WALK_DONE`], [`RESYNC_REQUESTED`]).
    resync_note: u64,
    /// The event queue of subscription chunk 0 ([`answer_subscribe`],
    /// [`end_subscriptions`]); 0 when it could not be made, and every
    /// `LOG_SUBSCRIBE` on `logd.query` or `logd.follow` is refused
    /// `QUERY_FULL`.
    subscriptions_eq: u64,
}

thread_local! {
    /// logd's state, on the thread that owns it: the main thread from its
    /// start until the gate hands it to the owner thread ([`Owner::open`]),
    /// and the owner from then on. No other thread reaches it but by a call to
    /// the owner ([`internal`]), so it takes no lock
    /// (`services/logd/docs/ipc-interface.md` § Owner thread).
    static OWNED: RefCell<Option<LogdState>> = const { RefCell::new(None) };
}

/// Make the calling thread the owner of `state`.
fn take_ownership(state: LogdState)
{
    OWNED.set(Some(state));
}

/// Run `f` on logd's state when the calling thread owns it; `None` when it
/// does not. Not called inside another `f`: the state is borrowed once.
fn owned<R>(f: impl FnOnce(&mut LogdState) -> R) -> Option<R>
{
    OWNED.with_borrow_mut(|state| state.as_mut().map(f))
}

/// Whether the calling thread owns logd's state, or is using it now.
fn owns_state() -> bool
{
    OWNED.with(|state| state.try_borrow().map_or(true, |state| state.is_some()))
}

/// logd's state, which its owner holds ([`owned`]).
struct LogdState
{
    table: SlotTable,
    /// The death events taken since a take last found the queue empty, as
    /// one drain from a ready queue to an empty one would take them
    /// ([`drain_deaths`]).
    deaths: OverflowWatch,
    /// Each device sink's place in the journal, in [`SINKS`]' order.
    cursors: [Cursor; MARKS],
    /// Each device sink's settings, in [`SINKS`]' order: the one place they
    /// live, which the owner copies to the sink's writer with each entry
    /// (`services/logd/docs/sinks.md` § Settings).
    settings: [SinkSettings; MARKS],
    /// Whether the sinks write the journal: set once init-logd writes the
    /// UART no more ([`open_output`]).
    open: bool,
    /// The instance epoch (`services/logd/docs/ipc-interface.md`
    /// § Subscriptions): the monotonic time this logd started, in
    /// microseconds since boot, never 0, which no other instance shares.
    epoch: u64,
    /// The subscriptions ([`answer_subscribe`]).
    subs: Subscriptions,
    /// The `seq` the subscribers were last signalled up to
    /// ([`signal_subscribers`]).
    signalled: u64,
    /// Each sink whose writer was last told there is nothing to write, in
    /// [`SINKS`]' order: the next retention wakes it ([`Self::retained`]).
    idle: [bool; MARKS],
    /// The kernel log the owner reads for the kernel log reader
    /// ([`pull_kernel`]); `None` when there is none to read.
    klog: Option<KernelLog>,
    /// Whether the kernel log reader waits for a sink's progress
    /// ([`hold_passed`]): a cursor's move wakes it ([`Self::progressed`]).
    klog_waits: bool,
    /// The child slots a resync's walk began with ([`internal::RESYNC_SNAPSHOT`]).
    resync_snapshot: Vec<u64>,
    /// The badge of the calls logd's own threads make to the owner
    /// ([`internal`]); 0 when there are none.
    internal: u64,
    /// The persistent-store sink; `None` when the boot has no region, or
    /// logd could not map it ([`pstore::start`]).
    pstore: Option<pstore::Sink>,
    /// The persistent-store sink's settings (`LOGD_SINK_PSTORE`), kept
    /// whether or not the sink runs, as `SINK_LIST` reports them.
    pstore_settings: SinkSettings,
    /// The sessions' log endpoints ([`sessions`]).
    sessions: sessions::Sessions,
    /// The identity asks queued for the asker thread ([`ask_identity`]).
    asks: Asks,
}

impl LogdState
{
    /// The state at start: an empty table whose history keeps `bounds`,
    /// with logd's own slot named.
    fn new(bounds: Bounds) -> Self
    {
        let mut table = SlotTable::with_bounds(bounds);
        table.register_name(LOG_BADGE_LOGD, b"logd");
        let mut state = Self {
            table,
            deaths: OverflowWatch::new(DEATH_EQ_CAPACITY),
            cursors: [Cursor::default(); MARKS],
            settings: SINKS.map(|sink| sink.kind.defaults()),
            open: false,
            epoch: elapsed_us().max(1),
            subs: Subscriptions::new(),
            signalled: 0,
            idle: [false; MARKS],
            klog: None,
            klog_waits: false,
            resync_snapshot: Vec::new(),
            internal: 0,
            pstore: None,
            pstore_settings: SinkKind::Pstore.defaults(),
            sessions: sessions::Sessions::new(0, 0),
            asks: Asks {
                queue: std::collections::VecDeque::with_capacity(IDENTITY_ASKS),
                note: 0,
            },
        };
        state.sync_marks();
        state
    }

    /// Tell the history where each sink's cursor is and what it shows
    /// ([`Mark`]), so its eviction spares what a `hold` sink owes, a
    /// sender's window counts it, and each sink's drops are counted.
    fn sync_marks(&mut self)
    {
        for sink in SINKS
        {
            let mark = self.mark_of(sink);
            self.table.history_mut().set_mark(sink.index, mark);
        }
    }

    /// Start sink `index`'s cursor after the newest entry, as for a sink
    /// turned on (`services/logd/docs/sinks.md` § Pace): it passes nothing of
    /// the time it was `off`, whether or not its writer stepped meanwhile, and
    /// owes no drop or notice from before. An entry its writer is still
    /// writing stays taken until the writer settles it ([`Cursor::start_at`]).
    fn start_at_newest(&mut self, index: usize)
    {
        let next = self.table.history().next_seq();
        if let Some(cursor) = self.cursors.get_mut(index)
        {
            cursor.start_at(next);
        }
    }

    /// `sink`'s mark: none for a sink whose class the bootstrap carried
    /// not, whose writer does not run, or whose level is `off`.
    fn mark_of(&self, sink: &Sink) -> Option<Mark>
    {
        let settings = self.settings.get(sink.index)?;
        let cursor = self.cursors.get(sink.index)?;
        let least = settings.level?;
        (sink.driver.class() != 0 && sink.writer.load(Ordering::Acquire)).then_some(Mark {
            from: cursor.next,
            taken: cursor.taken,
            least,
            relayed: settings.relayed,
            previous: settings.previous,
            pace: settings.pace,
        })
    }

    /// Which sinks hold senders, a flush and the kernel reader now
    /// ([`Sink::holding`]), by index.
    fn holding(&self) -> [bool; MARKS]
    {
        SINKS.map(|sink| {
            self.settings
                .get(sink.index)
                .is_some_and(|settings| sink.holding(settings))
        })
    }

    /// Retain the text line `text` at `level` in logd's own slot, then wake
    /// the writers and the subscribers ([`Self::retained`]). Never refused:
    /// logd's own lines are not held to a window.
    fn retain_own(&mut self, level: u64, text: &[u8])
    {
        push_own(&mut self.table, level, text);
        self.retained();
    }

    /// After an entry is retained: write it to the persistent store, wake
    /// each writer told there was nothing to write, and signal the
    /// subscribers.
    fn retained(&mut self)
    {
        pstore::write(self);
        self.wake_idle_writers();
        signal_subscribers(self);
    }

    /// Wake each writer told there was nothing to write, which then asks
    /// again ([`Sink::run_writer`]).
    fn wake_idle_writers(&mut self)
    {
        for (sink, idle) in SINKS.iter().zip(&mut self.idle)
        {
            if core::mem::take(idle)
            {
                let _ = syscall::notification_send(sink.note.load(Ordering::Acquire), WRITER_WAKE);
            }
        }
    }

    /// A sink's cursor moved, or what holds changed: wake the kernel log
    /// reader when it waits for that ([`hold_passed`]).
    fn progressed(&mut self)
    {
        if core::mem::take(&mut self.klog_waits)
            && let Some(klog) = &self.klog
        {
            let _ = syscall::notification_send(klog.ntf, KERNEL_PROGRESS_BIT);
        }
    }
}

/// Retain the text line `text` at `level` in logd's own slot of `table`,
/// waking no one: the caller does once its retentions are done.
fn push_own(table: &mut SlotTable, level: u64, text: &[u8])
{
    if let Some((slot, history)) = table.sender_slot(LOG_BADGE_LOGD)
    {
        let _ = history.push_text(slot, LOG_BADGE_LOGD, elapsed_us(), level, text);
    }
}

/// Read each sink's settings and the host name from logd's recipe
/// (`services/logd/docs/sinks.md` § Settings) into the state: a sink's
/// `LOGD_SINK_<NAME>` entry over its defaults, an entry that does not parse
/// leaving them whole and logged at warning, as is a host name that is not
/// one.
fn load_settings()
{
    let kinds = SINKS
        .iter()
        .map(|sink| (sink.kind, Some(sink.index)))
        .chain([(SinkKind::Pstore, None)]);
    for (kind, index) in kinds
    {
        let key = kind.env_key();
        let Ok(text) = std::env::var(key)
        else
        {
            continue;
        };
        match kind.defaults().parse_over(kind, &text)
        {
            Ok(settings) =>
            {
                let _ = owned(|st| {
                    let slot = match index
                    {
                        Some(index) => st.settings.get_mut(index),
                        None => Some(&mut st.pstore_settings),
                    };
                    if let Some(slot) = slot
                    {
                        *slot = settings;
                    }
                });
            }
            Err(e) =>
            {
                let mut buf = SerialFmt::new();
                let _ = write!(buf, "{key} refused: {e}");
                retain_own(LEVEL_WARN, buf.as_str().as_bytes());
            }
        }
    }
    if let Ok(text) = std::env::var(HOSTNAME_ENV)
    {
        if let Some(host) = HostName::parse(&text)
        {
            let _ = HOST.set(host);
        }
        else
        {
            let mut buf = SerialFmt::new();
            let _ = write!(buf, "{HOSTNAME_ENV} refused: not a host name");
            retain_own(LEVEL_WARN, buf.as_str().as_bytes());
        }
    }
}

/// The host name the `host` field and the rfc5424 HOSTNAME show, from
/// `LOGD_HOSTNAME`; unset while the recipe sets none.
static HOST: OnceLock<HostName> = OnceLock::new();

/// Install `table`, the handover's, as logd's: the entries logd retained
/// before it, which no sink has read since the sinks are not open, are
/// retained after its own ([`SlotTable::absorb`]). A sink that passes
/// `relayed` entries starts after the handover's, every one of which
/// init-logd wrote to its device: the `seq` gaps among them are lines
/// init-logd evicted after writing them, not the sink's drops. Returns the
/// `seq` after the handover's entries.
fn install_table(table: SlotTable) -> u64
{
    owned(|st| {
        let relayed_end = table.history().next_seq();
        let earlier = core::mem::replace(&mut st.table, table);
        st.table.absorb(earlier);
        let LogdState {
            cursors, settings, ..
        } = &mut *st;
        for (cursor, settings) in cursors.iter_mut().zip(settings.iter())
        {
            if settings.relayed == Relayed::Pass
            {
                cursor.next = cursor.next.max(relayed_end);
            }
        }
        st.sync_marks();
        relayed_end
    })
    .unwrap_or(0)
}

/// The history's bounds for the machine's RAM, as memmgr reports it
/// (`QUERY_POOL_STATUS` `data[0]`, `system_ram_bytes`), asked once with a
/// call bounded by [`SINK_STALL_MS`], so logd never waits on memmgr; the
/// floor's bounds when the call is not answered in time or is refused
/// (`services/logd/docs/sinks.md` § The journal).
fn history_bounds(memmgr: u64, ipc_buf: *mut u64) -> Bounds
{
    if memmgr == 0
    {
        return Bounds::FLOOR;
    }
    let msg = IpcMessage::new(memmgr_labels::QUERY_POOL_STATUS);
    // SAFETY: ipc_buf is the registered IPC buffer page.
    match unsafe { ipc::ipc_call_timeout(memmgr, &msg, ipc_buf, SINK_STALL_MS) }
    {
        Ok(reply) if reply.label == ipc::memmgr_errors::SUCCESS => Bounds::for_ram(reply.word(0)),
        _ => Bounds::FLOOR,
    }
}

/// Capacity of logd's death-notification `EventQueue`: a tuning value, not
/// a process ceiling. procmgr's post of a death is refused, and dropped,
/// when the queue is full, so a drain that takes this many events or more
/// starts a resync ([`Resync`]), which evicts the slots of senders procmgr no
/// longer lists as live; no process count sizes the queue.
const DEATH_EQ_CAPACITY: u32 = 128;

/// Allocate the slab and create the death-notification `EventQueue` of
/// [`DEATH_EQ_CAPACITY`] entries. It has no death-observer nodes: nothing
/// binds it, since procmgr posts each death to it itself
/// (`services/procmgr/docs/ipc-interface.md` § `REGISTER_DEATH_EQ`).
fn create_death_eq() -> Option<u64>
{
    // The kernel's raw EventQueue debit for that capacity and no nodes.
    let slab_bytes = std::os::seraph::event_queue_retype_bytes(u64::from(DEATH_EQ_CAPACITY), 0);
    std::os::seraph::object_slab_retype(slab_bytes, |slab| {
        syscall::event_queue_create(slab, DEATH_EQ_CAPACITY).ok()
    })
}

/// Create the notification the resync helper thread signals when its walk
/// ends.
fn create_resync_note() -> Option<u64>
{
    std::os::seraph::object_slab_retype(std::os::seraph::NOTIFICATION_RETYPE_BYTES, |slab| {
        syscall::cap_create_notification(slab).ok()
    })
}

/// Build the main thread's wait set: the death event queue
/// (`WS_BADGE_DEATH`), the resync notification (`WS_BADGE_RESYNC`), each
/// class watch registered (`WS_BADGE_WATCHES`; 0 for one that is not), and
/// subscription chunk 0's event queue (`WS_BADGE_SUBSCRIPTIONS`; 0 when there
/// is none), with room for each session reader's chunk's queue, which joins
/// when the chunk is made ([`grow_reader_pool`]). The log endpoint is the
/// owner thread's, outside the set.
fn create_wait_set(logd: &Logd, watches: [u64; 2]) -> Option<u64>
{
    // The set's member capacity: the members above and the reader chunks'
    // queues.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "`READER_CHUNKS` is 8, which a `u32` holds"
    )]
    const WS_MEMBERS: u32 = 5 + READER_CHUNKS as u32;
    let Logd {
        death_eq,
        resync_note,
        subscriptions_eq,
    } = *logd;
    let Some(ws) = std::os::seraph::object_slab_retype(
        std::os::seraph::wait_set_retype_bytes(u64::from(WS_MEMBERS)),
        |slab| syscall::wait_set_create(slab, WS_MEMBERS).ok(),
    )
    else
    {
        let mut buf = SerialFmt::new();
        let _ = write!(buf, "wait_set_create failed");
        self_log(buf.as_str());
        return None;
    };
    if let Err(e) = syscall::wait_set_add(ws, death_eq, WS_BADGE_DEATH)
    {
        let mut buf = SerialFmt::new();
        let _ = write!(buf, "wait_set_add(death) err={e}");
        self_log(buf.as_str());
        return None;
    }
    if let Err(e) = syscall::wait_set_add(ws, resync_note, WS_BADGE_RESYNC)
    {
        let mut buf = SerialFmt::new();
        let _ = write!(buf, "wait_set_add(resync) err={e}");
        self_log(buf.as_str());
        return None;
    }
    for (&watch, &badge) in watches.iter().zip(&WS_BADGE_WATCHES)
    {
        // A watch the set cannot hold is never waited on: its driver stays
        // as resolved at start.
        if watch != 0
            && let Err(e) = syscall::wait_set_add(ws, watch, badge)
        {
            let mut buf = SerialFmt::new();
            let _ = write!(buf, "wait_set_add(watch {badge}) err={e}");
            self_log(buf.as_str());
        }
    }
    // A queue the set cannot hold is never drained: its subscriptions end only
    // with logd.
    if subscriptions_eq != 0
        && let Err(e) = syscall::wait_set_add(ws, subscriptions_eq, WS_BADGE_SUBSCRIPTIONS)
    {
        let mut buf = SerialFmt::new();
        let _ = write!(buf, "subscriptions: wait set add failed err={e:#x}");
        self_log(buf.as_str());
    }
    Some(ws)
}

/// Create the token of each index of subscription chunk 0, the `logd.query`
/// and `logd.follow` pools', at start, so the owner makes no object and calls
/// no service to answer `LOG_SUBSCRIBE`. An index whose token cannot be made
/// is logged and takes no subscription.
fn create_subscription_tokens() -> [u64; FIXED]
{
    let tokens = [(); FIXED].map(|()| {
        std::os::seraph::object_slab_retype(std::os::seraph::NOTIFICATION_RETYPE_BYTES, |slab| {
            syscall::cap_create_notification(slab).ok()
        })
        .unwrap_or(0)
    });
    let missing = tokens.iter().filter(|&&token| token == 0).count();
    if missing > 0
    {
        let mut line = SerialFmt::new();
        let _ = write!(line, "subscriptions: token create failed count={missing}");
        retain_own(LEVEL_WARN, line.as_str().as_bytes());
    }
    tokens
}

/// Allocate the slab and create subscription chunk 0's event queue: one
/// observer node, and room for one post, per index of the `logd.query` and
/// `logd.follow` pools, since each subscription holds one sole-reference
/// binding on its token until the binding posts and the subscription ends
/// ([`answer_subscribe`]). 0, logged, when it cannot be made: logd serves
/// on, and refuses every subscription of those pools.
fn create_subscriptions_eq() -> u64
{
    #[expect(
        clippy::cast_possible_truncation,
        reason = "`FIXED` is 12, which a `u32` holds"
    )]
    const NODES: u32 = FIXED as u32;
    create_chunk_queue(NODES).unwrap_or_else(|| {
        retain_own(LEVEL_WARN, b"subscriptions: event queue create failed");
        0
    })
}

/// Allocate the slab and create a subscription chunk's event queue of
/// `nodes` observer nodes and as many entries; `None` when it cannot be
/// made.
fn create_chunk_queue(nodes: u32) -> Option<u64>
{
    let slab_bytes = std::os::seraph::event_queue_retype_bytes(u64::from(nodes), u64::from(nodes));
    std::os::seraph::object_slab_retype(slab_bytes, |slab| {
        syscall::event_queue_create_observed(slab, nodes, nodes).ok()
    })
}

/// [`create_chunk_queue`] for a queue that may be deleted mid-life, a
/// session readers' chunk's ([`grow_reader_pool`]): also the grant of its
/// run, which [`delete_chunk`] returns to memmgr's pool once the queue is
/// deleted.
fn create_reclaimable_queue(nodes: u32) -> Option<(u64, Option<std::os::seraph::ObjectGrant>)>
{
    let slab_bytes = std::os::seraph::event_queue_retype_bytes(u64::from(nodes), u64::from(nodes));
    std::os::seraph::object_slab_retype_reclaimable(slab_bytes, |slab| {
        syscall::event_queue_create_observed(slab, nodes, nodes).ok()
    })
}

/// Send `REGISTER_DEATH_EQ` to procmgr.
///
/// `ipc_call` on a message carrying a cap MOVES the cap into the
/// receiver's `CSpace` and clears the sender's slot. logd needs to
/// retain `RECV` on the original event queue so `wait_set_add` and
/// `event_try_recv` keep working, so it first derives a POST-only
/// copy and transfers that. The POST right is what procmgr's
/// `SYS_EVENT_POST` of each death to the queue needs.
fn register_with_procmgr(procmgr_send: u64, death_eq: u64, ipc_buf: *mut u64)
{
    if procmgr_send == 0
    {
        self_log("REGISTER_DEATH_EQ skipped: no procmgr cap");
        return;
    }
    let Ok(post_cap) = syscall::cap_derive(death_eq, RIGHTS_EQ_POST)
    else
    {
        self_log("REGISTER_DEATH_EQ: cap_derive POST failed");
        return;
    };
    let msg = IpcMessage::builder(procmgr_labels::REGISTER_DEATH_EQ)
        .cap(post_cap)
        .build();
    // SAFETY: ipc_buf is the registered IPC buffer page; the cap
    // transfer moves `post_cap` into procmgr's CSpace.
    let reply = unsafe { ipc::ipc_call(procmgr_send, &msg, ipc_buf) };
    // The copy is gone whatever the outcome: one the call moved has a stale
    // handle, whose delete fails, and one a failed call or a refused
    // transfer left here is freed (docs/ipc-design.md § Message Format).
    let _ = syscall::cap_delete(post_cap);
    let Ok(reply) = reply
    else
    {
        self_log("REGISTER_DEATH_EQ: IPC call failed");
        return;
    };
    if reply.label == procmgr_errors::SUCCESS
    {
        self_log("REGISTER_DEATH_EQ: registered with procmgr");
    }
    else
    {
        let mut buf = SerialFmt::new();
        let _ = write!(buf, "REGISTER_DEATH_EQ: error code {}", reply.label);
        self_log(buf.as_str());
    }
}

/// The main thread's loop: have the owner drain deaths when the death queue
/// is ready, so a queue no request wakes the owner for still empties, and end
/// subscriptions when theirs is ([`internal`]), run the [`Resync`] on its
/// notification's bits, and resolve an output driver again when devmgr
/// signals its class watch ([`OutputDriver::refresh`]; `watches` in
/// [`resolve_output_drivers`]'s order), on `ipc_buf`, the main thread's IPC
/// buffer page.
fn control_loop(
    ws_cap: u64,
    logd: &Logd,
    resync: &mut Resync,
    watches: [u64; 2],
    ipc_buf: *mut u64,
) -> !
{
    let mut guard = ipc::recv_guard::RecvGuard::new(recv_diag);
    loop
    {
        let badge = match syscall::wait_set_wait(ws_cap)
        {
            Ok(badge) => badge,
            Err(e) =>
            {
                guard.on_failure(e);
                continue;
            }
        };
        guard.on_success();
        match badge
        {
            WS_BADGE_DEATH =>
            {
                let _ = internal::call(&IpcMessage::new(internal::DRAIN_DEATHS));
            }
            WS_BADGE_SUBSCRIPTIONS..=WS_BADGE_READER_CHUNK_LAST =>
            {
                let chunk = badge.saturating_sub(WS_BADGE_SUBSCRIPTIONS);
                let _ = internal::call_words(internal::END_SUBSCRIPTIONS, &[chunk]);
            }
            WS_BADGE_RESYNC =>
            {
                // Take and clear the signalled bits: the wait set reports the
                // notification ready while any are set. The wake means they
                // are, so this returns at once.
                let bits = syscall::notification_wait_timeout(logd.resync_note, 1).unwrap_or(0);
                if bits & RESYNC_WALK_DONE != 0
                {
                    resync.finish();
                }
                if bits & RESYNC_REQUESTED != 0
                {
                    resync.start();
                }
            }
            badge =>
            {
                for ((output, &watch), &watch_badge) in [&SERIAL.driver, &FB.driver]
                    .into_iter()
                    .zip(&watches)
                    .zip(&WS_BADGE_WATCHES)
                {
                    if badge == watch_badge
                    {
                        // Take and clear the bits, as for the resync
                        // notification above.
                        let _ = syscall::notification_wait_timeout(watch, 1);
                        output.refresh(ipc_buf);
                    }
                }
            }
        }
    }
}

/// logd's death-queue resync (`services/logd/docs/ipc-interface.md`
/// § Death-queue resync): after a drain that may have followed a full queue,
/// evict the slots of children procmgr no longer lists as live.
///
/// The main thread runs it. The walk of procmgr's live badges
/// (`QUERY_LIVE_PROCESSES`) runs on a helper thread, which sends its result
/// over a channel and signals [`RESYNC_WALK_DONE`]; the main thread then has
/// the owner evict from the snapshot it took before the walk began
/// ([`internal::RESYNC_SNAPSHOT`], [`internal::RESYNC_EVICT`]). Why neither
/// the main thread nor the owner calls procmgr is
/// `services/logd/docs/ipc-interface.md` § Death-queue resync.
struct Resync
{
    /// `DEATH_EQ_AUTHORITY` SEND on procmgr the helper walks through; zero
    /// disables resync.
    procmgr_send: u64,
    /// Notification in the wait set the helper signals when it is done.
    note: u64,
    /// The channel the walk in flight sends its live list on (`None` when
    /// the walk failed); the owner holds the walk's snapshot.
    in_flight: Option<LiveReceiver>,
    /// Whether a walk runs now or is due after the current one.
    gate: logd_codec::resync::WalkGate,
}

/// The channel the resync helper sends its walk's live badges on; `None`
/// when the walk failed.
type LiveReceiver = std::sync::mpsc::Receiver<Option<Vec<u64>>>;

impl Resync
{
    fn new(procmgr_send: u64, note: u64) -> Self
    {
        Self {
            procmgr_send,
            note,
            in_flight: None,
            gate: logd_codec::resync::WalkGate::new(),
        }
    }

    /// Ask for a resync: start the helper's walk now, or, with one already
    /// in flight, mark another due, which [`Self::finish`] starts once the
    /// current walk ends.
    fn start(&mut self)
    {
        if self.procmgr_send != 0 && self.gate.request()
        {
            self.begin();
        }
    }

    /// Have the owner snapshot the child slots, and spawn the helper's walk;
    /// the gate has already counted it in flight, and is told when it cannot
    /// begin.
    fn begin(&mut self)
    {
        let snapshot = internal::call(&IpcMessage::new(internal::RESYNC_SNAPSHOT));
        if snapshot.is_none_or(|reply| reply.label != 0)
        {
            self_log("resync skipped: no memory for the slot snapshot");
            self.gate.abandon();
            return;
        }
        let (tx, rx) = std::sync::mpsc::channel();
        let (procmgr_send, note) = (self.procmgr_send, self.note);
        let spawned = std::thread::Builder::new().spawn(move || {
            let _ = tx.send(walk_live_processes(procmgr_send));
            let _ = syscall::notification_send(note, RESYNC_WALK_DONE);
        });
        if spawned.is_ok()
        {
            self.in_flight = Some(rx);
        }
        else
        {
            self_log("resync skipped: helper thread spawn failed");
            self.gate.abandon();
        }
    }

    /// On the helper's signal, once its result is in, have the owner evict
    /// every snapshot slot the walk did not list, then start the walk a drain
    /// marked due meanwhile.
    fn finish(&mut self)
    {
        let Some(rx) = self.in_flight.take()
        else
        {
            return;
        };
        let live = match rx.try_recv()
        {
            Ok(live) => live,
            Err(std::sync::mpsc::TryRecvError::Empty) =>
            {
                // Signalled before the result landed; wait for the next one.
                self.in_flight = Some(rx);
                return;
            }
            Err(std::sync::mpsc::TryRecvError::Disconnected) => None,
        };
        match live
        {
            Some(live) =>
            {
                *internal::LIVE.lender() = live;
                let _ = internal::call(&IpcMessage::new(internal::RESYNC_EVICT));
                // The list's memory is freed here, not by the owner.
                drop(core::mem::take(&mut *internal::LIVE.lender()));
            }
            None => self_log("resync: live-process walk failed"),
        }
        if self.gate.finished()
        {
            self.begin();
        }
    }
}

/// The identity asks the owner keeps for the asker thread
/// (`services/logd/docs/sinks.md` § Sender identity): the owner queues one as
/// it makes a sender's slot, and the asker takes them, asks procmgr each, and
/// hands each answer back to the owner ([`internal::IDENTITY_TAKE`],
/// [`internal::IDENTITY_ANSWER`]). The owner only queues and signals, so it
/// never waits on procmgr.
struct Asks
{
    /// The asks the asker has not taken, oldest first, at most
    /// [`IDENTITY_ASKS`]; its room is reserved at start.
    queue: std::collections::VecDeque<internal::Ask>,
    /// The asker thread's notification; 0 when no asker runs
    /// ([`spawn_asker`]).
    note: u64,
}

impl Asks
{
    /// Queue `ask` and wake the asker; `false` when the queue is full or no
    /// asker runs.
    fn push(&mut self, ask: internal::Ask) -> bool
    {
        if self.note == 0 || self.queue.len() >= IDENTITY_ASKS
        {
            return false;
        }
        self.queue.push_back(ask);
        let _ = syscall::notification_send(self.note, ASK_QUEUED);
        true
    }
}

/// Ask procmgr the app identity of the sender `badge` when its slot has not
/// been asked (`SenderIdentity::Unasked`): a slot this message made, or one
/// the handover installed whose sender now sends to this logd.
///
/// The moment asked for is taken here, while the owner serves the sender's
/// message and the sender is blocked in its call to logd, its reply sent
/// only with the owner's next receive: so the process that holds the badge
/// at that moment is the sender itself, alive. procmgr answers
/// `QUERY_SENDER_IDENTITY` for the process whose life spans the moment, so a
/// later process that draws the badge again is never taken for the sender,
/// and a sender that ends before the asker asks is still answered while
/// procmgr's ring keeps it (`procmgr_labels::RECENT_IDENTITIES`). A badge
/// that is no process's (`logd_codec::resync::is_resync_candidate`, the
/// kernel's and logd's own among them) has no app from its slot's making and
/// is never asked; with no asker, or with
/// the queue full, the slot is unknown, the latter until a
/// `QUERY_SLOT_IDENTITY` of it queues the ask ([`answer_slot_identity`]).
fn ask_identity(st: &mut LogdState, badge: u64)
{
    let LogdState { table, asks, .. } = st;
    let Some(slot) = table.slots.get_mut(&badge)
    else
    {
        return;
    };
    // A badge that names no process has a NoApp slot from its making
    // (`new_slot` in the slot table), so only a process badge is asked.
    if slot.identity != SenderIdentity::Unasked
    {
        return;
    }
    if asks.note == 0
    {
        slot.identity = SenderIdentity::Unknown;
        return;
    }
    let at_us = elapsed_us();
    let ask = internal::Ask {
        badge,
        serial: slot.serial(),
        at_us,
    };
    slot.identity = if asks.push(ask)
    {
        SenderIdentity::Asking { at_us }
    }
    else
    {
        SenderIdentity::Unqueued { at_us }
    };
}

/// Store procmgr's answer `reply` to `ask` on the slot it was asked for,
/// live or retired, when that slot still waits on this ask: none when
/// procmgr answered that the sender was not created from an app, the record
/// when it answered one, unknown when the call failed, procmgr knew no
/// process that held the badge at the moment (`INVALID_BADGE`), the reply
/// does not decode, or there is no memory for the record.
fn store_identity(table: &mut SlotTable, ask: internal::Ask, reply: Option<&IpcMessage>)
{
    let Some(identity) = table.identity_of(ask.badge, ask.serial)
    else
    {
        return;
    };
    if *identity != (SenderIdentity::Asking { at_us: ask.at_us })
    {
        return;
    }
    *identity = match reply.and_then(procmgr_labels::IdentityAnswer::decode)
    {
        Some(procmgr_labels::IdentityAnswer::Unrecorded) => SenderIdentity::NoApp,
        Some(procmgr_labels::IdentityAnswer::Recorded(record)) =>
        {
            StoredIdentity::new(&SlotIdentity::Recorded {
                flags: record.flags,
                root: record.root,
                identifier: record.identifier,
                entry: record.entry,
            })
            .map_or(SenderIdentity::Unknown, SenderIdentity::Recorded)
        }
        None => SenderIdentity::Unknown,
    };
}

/// Answer a `QUERY_SLOT_IDENTITY` request (`services/logd/docs/ipc-interface.md`
/// § Queries) from the slot table in the state `st`: the identity of the live
/// or retired slot the request names by its serial. A slot whose ask found
/// the queue full is queued now, and answered pending when it fits. Served
/// on the badges `QUERY_SLOTS` is, which lists every such slot to its
/// caller: `QUERY_DENIED` for a badge that is not a client badge carrying
/// `LOG_QUERY_AUTHORITY` or `LOG_FOLLOW_AUTHORITY`, `QUERY_STALE` for a
/// serial no live or retired slot holds.
fn answer_slot_identity(st: &mut LogdState, msg: &IpcMessage) -> IpcMessage
{
    if !served_on(QUERY_SLOT_IDENTITY, msg.badge)
    {
        return refusal(QUERY_DENIED);
    }
    slot_identity_answer(st, msg, &|_| true)
}

/// Answer the `QUERY_SLOT_IDENTITY` request `msg` of a caller shown the
/// slots whose owner `shows` takes, as [`answer_slot_identity`] does once
/// the badge is served: a slot it does not show is answered `QUERY_STALE`,
/// as one no live or retired slot holds.
fn slot_identity_answer(
    st: &mut LogdState,
    msg: &IpcMessage,
    shows: &dyn Fn(&OwnerKey) -> bool,
) -> IpcMessage
{
    let serial = match decode_slot_identity_request(msg)
    {
        Ok(serial) => serial,
        Err(status) => return refusal(status),
    };
    if !st
        .table
        .owner_by_serial(serial)
        .is_some_and(|owner| shows(&owner))
    {
        return refusal(QUERY_STALE);
    }
    let LogdState { table, asks, .. } = st;
    let Some((badge, identity)) = table.identity_by_serial(serial)
    else
    {
        return refusal(QUERY_STALE);
    };
    if let SenderIdentity::Unqueued { at_us } = *identity
        && asks.push(internal::Ask {
            badge,
            serial,
            at_us,
        })
    {
        *identity = SenderIdentity::Asking { at_us };
    }
    identity
        .view()
        .reply()
        .unwrap_or_else(|| refusal(QUERY_INVALID))
}

/// Spawn the asker thread (`services/logd/docs/sinks.md` § Sender identity),
/// which asks procmgr each queued slot's app identity on `procmgr_send`,
/// logd's SEND on procmgr carrying `DEATH_EQ_AUTHORITY`, and return its
/// notification. 0 when there is no such SEND, no SEND to the owner, or the
/// notification or the thread cannot be made: no slot is then asked about,
/// and each is unknown.
fn spawn_asker(procmgr_send: u64) -> u64
{
    if procmgr_send == 0 || !owned(|st| st.internal != 0).unwrap_or(false)
    {
        return 0;
    }
    let Some(note) =
        std::os::seraph::object_slab_retype(std::os::seraph::NOTIFICATION_RETYPE_BYTES, |slab| {
            syscall::cap_create_notification(slab).ok()
        })
    else
    {
        retain_own(LEVEL_WARN, b"identity asker start failed: no notification");
        return 0;
    };
    let spawned = std::thread::Builder::new()
        .name("logd-asker".into())
        .spawn(move || run_asker(procmgr_send, note));
    if spawned.is_err()
    {
        let _ = syscall::cap_delete(note);
        retain_own(LEVEL_WARN, b"identity asker start failed");
        return 0;
    }
    note
}

/// The asker thread's loop: on each signal of `note`, take the queued asks
/// from the owner, ask procmgr each on `procmgr_send`
/// (`QUERY_SENDER_IDENTITY`), and hand each answer back to the owner. It
/// ends when its wait fails; the slots asked after that stay pending.
fn run_asker(procmgr_send: u64, note: u64)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    if ipc_buf.is_null()
    {
        return;
    }
    let mut asks: Vec<internal::Ask> = Vec::new();
    let _ = asks.try_reserve(IDENTITY_ASKS);
    while syscall::notification_wait(note).is_ok()
    {
        *internal::ASKS.lender() = core::mem::take(&mut asks);
        let _ = internal::call_words(internal::IDENTITY_TAKE, &[]);
        asks = core::mem::take(&mut *internal::ASKS.lender());
        for &ask in &asks
        {
            let reply = ask_procmgr(procmgr_send, ask, ipc_buf);
            *internal::ANSWER.lender() = (ask, reply);
            let _ = internal::call_words(internal::IDENTITY_ANSWER, &[]);
        }
        asks.clear();
    }
}

/// Ask procmgr on `procmgr_send` which app the process that held
/// `ask.badge` at `ask.at_us` was created from, on the calling thread's IPC
/// buffer `ipc_buf`; runs on the asker thread only. procmgr's reply when it
/// answered `SUCCESS`, `None` otherwise.
fn ask_procmgr(procmgr_send: u64, ask: internal::Ask, ipc_buf: *mut u64) -> Option<IpcMessage>
{
    let request = procmgr_labels::SenderIdentityRequest {
        badge: ask.badge,
        at_us: ask.at_us,
    };
    let msg = IpcMessage::builder(procmgr_labels::QUERY_SENDER_IDENTITY)
        .words(0, &request.words())
        .build();
    // SAFETY: ipc_buf is this thread's registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(procmgr_send, &msg, ipc_buf) }.ok()?;
    (reply.label == procmgr_errors::SUCCESS).then_some(reply)
}

/// Snapshot the child slots for a resync's walk ([`internal::RESYNC_SNAPSHOT`]);
/// `false` when there is no memory for it.
fn take_snapshot(st: &mut LogdState) -> bool
{
    let LogdState {
        table,
        resync_snapshot: snapshot,
        ..
    } = st;
    snapshot.clear();
    if snapshot.try_reserve(table.slots.len()).is_err()
    {
        return false;
    }
    snapshot.extend(
        table
            .slots
            .keys()
            .copied()
            .filter(|&b| logd_codec::resync::resync_key(b).is_some()),
    );
    snapshot.sort_unstable_by_key(|&b| logd_codec::resync::snapshot_order(b));
    true
}

/// Evict every slot of the resync's snapshot whose process's badge
/// (`logd_codec::resync::resync_key`) `live`, the walk's ascending list,
/// lacks, logging each reclaim line.
fn evict_missing(st: &mut LogdState, live: &[u64])
{
    let snapshot = core::mem::take(&mut st.resync_snapshot);
    for badge in logd_codec::resync::evictable(&snapshot, live)
    {
        evict(st, badge, Eviction::Resync, Cause::Resync);
    }
    st.resync_snapshot = snapshot;
}

/// Log the reclaim line for the evicted slot of `badge`, named `name`, as a
/// record of logd's (`logd_codec::reclaim`), so the name cannot read as a
/// further field.
fn log_reclaim(st: &mut LogdState, badge: u64, cause: Cause, name: &[u8])
{
    let w = ReclaimLine { badge, cause, name }.record();
    // A record `RecordWriter` built decodes.
    if let Ok(record) = Record::decode(w.as_bytes())
    {
        if let Some((slot, history)) = st.table.sender_slot(LOG_BADGE_LOGD)
        {
            let _ = history.push_record(slot, LOG_BADGE_LOGD, elapsed_us(), LEVEL_INFO, &record);
        }
        st.retained();
    }
}

/// Walk procmgr's live badges (`QUERY_LIVE_PROCESSES`) page by page on the
/// calling thread's IPC buffer; runs on the resync helper thread only.
/// `None` when a call fails or a reply does not decode.
fn walk_live_processes(procmgr_send: u64) -> Option<Vec<u64>>
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    if ipc_buf.is_null()
    {
        return None;
    }
    let mut live: Vec<u64> = Vec::new();
    let mut after: Option<u64> = None;
    loop
    {
        let msg = IpcMessage::builder(procmgr_labels::QUERY_LIVE_PROCESSES)
            .word(0, u64::from(after.is_some()))
            .word(1, after.unwrap_or(0))
            .build();
        // SAFETY: ipc_buf is this thread's registered IPC buffer.
        let reply = unsafe { ipc::ipc_call(procmgr_send, &msg, ipc_buf) }.ok()?;
        let (page, more) = logd_codec::resync::decode_live_page(&reply, after)?;
        live.try_reserve(page.len()).ok()?;
        live.extend_from_slice(page);
        if !more
        {
            return Some(live);
        }
        after = live.last().copied();
    }
}

/// `RecvGuard` diagnostic hook. logd cannot log through its own IPC
/// endpoint, so this writes via the serial self-log path.
fn recv_diag(stage: ipc::recv_guard::RecvFailureStage, err: i64)
{
    let mut buf = SerialFmt::new();
    let _ = match stage
    {
        ipc::recv_guard::RecvFailureStage::First =>
        {
            write!(buf, "recv loop failing, err={err}")
        }
        ipc::recv_guard::RecvFailureStage::Fatal =>
        {
            write!(buf, "recv loop wedged, err={err}")
        }
    };
    self_log(buf.as_str());
}

/// Retire the slot of `badge` as `eviction` says, and log its reclaim line
/// of `cause` when it had one.
fn evict(st: &mut LogdState, badge: u64, eviction: Eviction, cause: Cause)
{
    let evicted = st
        .table
        .retire(badge, eviction)
        .map(|slot| slot.name().to_vec());
    if let Some(name) = evicted
    {
        log_reclaim(st, badge, cause, &name);
    }
}

/// The badge of the live slot of the crash report of the process whose badge
/// is `badge` (`ipc::log_labels::crash_report_badge`), which goes with the
/// process's; `None` when it has none. Only a live slot is retired, so a
/// death leaves the recent evictions (`EVICTED_BADGES`) to the badges that
/// wrote: a crash report written after its process's death makes a slot the
/// next resync evicts (`logd_codec::resync::resync_key`).
fn crash_report_of(st: &LogdState, badge: u64) -> Option<u64>
{
    let report = ipc::log_labels::crash_report_badge(badge);
    (logd_codec::resync::resync_key(report).is_some() && st.table.slots.contains_key(&report))
        .then_some(report)
}

/// Non-blocking drain of the death event queue, run by the owner before each
/// client's request and when the main thread finds the queue ready
/// ([`internal::DRAIN_DEATHS`]). Each death event procmgr posts carries the
/// exit reason and the dead process's full badge as the correlator
/// (`syscall::DeathEvent`); the drain evicts the slot of exactly that badge,
/// and the live slot of its crash report ([`crash_report_of`]), and logs
/// each reclaim line.
///
/// [`LogdState::deaths`] counts the takes since one last found the queue
/// empty (`death_set::OverflowWatch`). When it reaches a full queue's worth,
/// the queue may have filled, and a post to a full queue is dropped, so the
/// drain asks the main thread for a [`Resync`] ([`RESYNC_REQUESTED`]) and
/// counts again from zero.
fn drain_deaths(st: &mut LogdState, logd: &Logd)
{
    loop
    {
        let Ok(death) = syscall::event_try_recv_death(logd.death_eq)
        else
        {
            st.deaths.found_empty();
            return;
        };
        let full = st.deaths.took();
        let exit_reason = death.exit_reason;
        evict(
            st,
            death.correlator,
            Eviction::Death { exit_reason },
            Cause::Death { exit_reason },
        );
        if let Some(report) = crash_report_of(st, death.correlator)
        {
            evict(
                st,
                report,
                Eviction::Death { exit_reason },
                Cause::Death { exit_reason },
            );
        }
        if full
        {
            let mut buf = SerialFmt::new();
            let _ = write!(buf, "death queue overflowed, capacity={DEATH_EQ_CAPACITY}");
            st.retain_own(LEVEL_INFO, buf.as_str().as_bytes());
            let _ = syscall::notification_send(logd.resync_note, RESYNC_REQUESTED);
        }
    }
}

/// The owner thread (`services/logd/docs/ipc-interface.md` § Owner thread):
/// spawned behind its gate, through which the main thread hands it logd's
/// state.
struct Owner
{
    /// The gate: the state, sent once.
    gate: std::sync::mpsc::Sender<LogdState>,
}

impl Owner
{
    /// Spawn the owner thread, to receive on `endpoint`, the log endpoint's
    /// RECV, and return once it runs: its start in the runtime can wait on
    /// procmgr (`runtime/ruststd/README.md` § Thread registration). `None`
    /// when it cannot be spawned or has no IPC buffer page.
    fn spawn(endpoint: u64, logd: &'static Logd) -> Option<Self>
    {
        let (started_tx, started_rx) = std::sync::mpsc::channel::<bool>();
        let (gate, state_rx) = std::sync::mpsc::channel::<LogdState>();
        std::thread::Builder::new()
            .name("logd-owner".into())
            .spawn(move || {
                let ipc_buf = emit_ipc_buf();
                let _ = started_tx.send(!ipc_buf.is_null());
                let Ok(state) = state_rx.recv()
                else
                {
                    syscall::thread_exit();
                };
                if ipc_buf.is_null()
                {
                    syscall::thread_exit();
                }
                take_ownership(state);
                serve_owner(endpoint, logd, ipc_buf)
            })
            .ok()?;
        started_rx.recv().ok().filter(|&served| served)?;
        Some(Self { gate })
    }

    /// Open the gate: let logd's threads call the owner on `send`, hand it
    /// logd's state, from which it serves the log endpoint, and start the
    /// writers and the kernel log reader (`klog`, its notification; 0 for
    /// none), which wait for that. `send` is published first, so a thread the
    /// owner wakes with its first answer finds it.
    fn open(self, send: u64, klog: u64)
    {
        internal::publish(send);
        if let Some(state) = OWNED.with_borrow_mut(Option::take)
        {
            let _ = self.gate.send(state);
        }
        for sink in SINKS
        {
            if sink.writer.load(Ordering::Acquire)
            {
                let _ = syscall::notification_send(sink.note.load(Ordering::Acquire), WRITER_WAKE);
            }
        }
        if klog != 0
        {
            let _ = syscall::notification_send(klog, KERNEL_START_BIT);
        }
    }
}

/// The owner thread's loop: receive each request on `endpoint`, serve it
/// from the state the thread owns, and send its reply with the next receive.
/// It waits on no Notification and calls no thread of logd's; the one lock it
/// takes is the runtime heap's, as it allocates a retained line and frees an
/// evicted one (`services/logd/docs/ipc-interface.md` § Owner thread).
fn serve_owner(endpoint: u64, logd: &Logd, ipc_buf: *mut u64) -> !
{
    let mut guard = RecvGuard::new(recv_diag);
    let mut reply = Reply::new();
    loop
    {
        // SAFETY: ipc_buf is this thread's registered IPC buffer page.
        let msg = match unsafe { next_request(endpoint, &mut reply, ipc_buf) }
        {
            Ok(msg) => msg,
            Err(e) =>
            {
                guard.on_failure(e);
                continue;
            }
        };
        guard.on_success();
        let _ = owned(|st| serve_request(st, logd, &msg, &mut reply));
    }
}

/// The owner's handler: serve a call of logd's own threads
/// ([`serve_internal`]), or drain the death queue and serve a client's
/// `msg`, leaving its reply in `reply`.
fn serve_request(st: &mut LogdState, logd: &Logd, msg: &IpcMessage, reply: &mut Reply)
{
    if st.internal != 0 && msg.badge == st.internal
    {
        serve_internal(st, logd, msg, reply);
        return;
    }
    st.sessions.reap();
    drain_deaths(st, logd);
    let label_id = msg.label & 0xFFFF;
    if is_minter_label(label_id)
    {
        // The minter keeps the caps an opened session moved, and deletes
        // those of a refused request itself.
        sessions::serve_minter(&mut st.sessions, &mut st.table, msg, reply);
        revoke_ended_readers(st);
        return;
    }
    let stream =
        label_id == STREAM_BYTES || label_id == STREAM_RECORD || label_id == STREAM_REGISTER_NAME;
    if stream && !served_on(label_id, msg.badge)
    {
        // A badge of another kind than the client kind (a session minter's)
        // is no log sender: its message makes no slot and is dropped,
        // answered as an evicted sender's is.
        reply.set_status(
            if label_id == STREAM_RECORD
            {
                RECORD_REJECTED
            }
            else
            {
                0
            },
        );
    }
    else if stream
    {
        serve_stream(st, msg.badge, SlotOrigin::SYSTEM, msg, reply);
    }
    else if label_id == QUERY_SLOTS || label_id == QUERY_HISTORY || label_id == QUERY_ORIGIN
    {
        reply.set(answer_query(st, msg));
    }
    else if label_id == QUERY_SLOT_IDENTITY
    {
        reply.set(answer_slot_identity(st, msg));
    }
    else if label_id == LOG_SUBSCRIBE
    {
        if answer_subscribe(st, msg, reply)
        {
            return;
        }
    }
    else if label_id == SINK_LIST
    {
        reply.set(answer_sink_list(st, msg));
    }
    else if label_id == SINK_SET
    {
        reply.set(answer_sink_set(st, msg));
    }
    else if label_id == LOG_FLUSH
    {
        reply.set(answer_flush(st, msg));
    }
    else if label_id == CRASH_ORIGIN
    {
        // On the master log endpoint a crash report's lines land under the
        // system's origin.
        reply.set(
            if served_on(CRASH_ORIGIN, msg.badge)
            {
                decode_crash_origin_request(msg)
                    .map_or_else(refusal, |()| crash_origin_reply(&CrashOrigin::System))
            }
            else
            {
                refusal(QUERY_DENIED)
            },
        );
    }
    else
    {
        // Unknown / legacy label (e.g. GET_LOG_CAP from a hypothetical
        // pre-pivot caller). Reply empty so the sender unblocks.
        reply.set_status(0);
    }
    // A SEND with GRANT lets any holder move logd capabilities with any label:
    // only an accepted `LOG_SUBSCRIBE` keeps them, so no sender fills logd's
    // capability space.
    for &cap in msg.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
}

/// Serve the stream message `msg` (`STREAM_BYTES`, `STREAM_RECORD` or
/// `STREAM_REGISTER_NAME`) of the sender `badge` of `origin`, leaving its
/// reply in `reply`: on the master log endpoint, a sender of the system's
/// origin under its badge; on a session's, one of the session's origin under
/// its badge's identity ([`sessions::sender`]).
fn serve_stream(
    st: &mut LogdState,
    badge: u64,
    origin: SlotOrigin,
    msg: &IpcMessage,
    reply: &mut Reply,
)
{
    let label_id = msg.label & 0xFFFF;
    let byte_len = length_of(msg.label);
    if label_id == STREAM_BYTES
    {
        consume_bytes(st, badge, origin, msg, byte_len).reply(reply);
    }
    else if label_id == STREAM_RECORD
    {
        consume_record(st, badge, origin, msg, byte_len).reply(reply);
    }
    else
    {
        let taken = register_name(st, badge, origin, msg, byte_len);
        reply.set_status(if taken { 0 } else { NAME_REFUSED });
    }
    // The sender's call is still blocked on the reply, which is sent with the
    // owner's next receive.
    ask_identity(st, badge);
}

/// Serve the session thread's [`internal::SESSION_LINE`] call: the stream
/// message it lent, with the slot of the session endpoint it arrived on, as
/// a sender of that session's origin, leaving the answer in `reply`. A
/// message of a session that ended meanwhile is dropped, answered as an
/// evicted sender's is ([`dropped_answer`]).
fn serve_session_line(st: &mut LogdState, logd: &Logd, reply: &mut Reply)
{
    st.sessions.reap_in_call();
    let Some((slot, msg)) = internal::SESSION_MESSAGE.owner().map(|lent| *lent)
    else
    {
        reply.set_status(0);
        return;
    };
    let Some((badge, origin)) = sessions::sender(&st.sessions, slot, msg.badge)
    else
    {
        reply.set_status(
            if msg.label & 0xFFFF == STREAM_REGISTER_NAME
            {
                0
            }
            else
            {
                dropped_answer(msg.badge)
            },
        );
        return;
    };
    drain_deaths(st, logd);
    serve_stream(st, badge, origin, &msg, reply);
}

/// Serve the session thread's [`internal::SESSION_READ`] call: the session
/// reader's request it lent, with the slot of the session endpoint it arrived
/// on, answered through that session's scope (`ipc::log_labels::Scope`), the
/// answer left in the lent buffer and [`internal::READ_ANSWERED`] in `reply`.
/// A request of a session logd holds no scope for, one that ended meanwhile,
/// is refused `QUERY_DENIED`, never answered through another scope. Only an
/// accepted `LOG_SUBSCRIBE` keeps the caps the request moved. A
/// `LOG_SUBSCRIBE` that finds the readers' pool with no free index leaves
/// the request in the buffer and answers [`internal::READ_GROW`] with the
/// chunk to make; the session thread lends the chunk in
/// [`internal::GROWN`], which this call installs before it serves the
/// request again. Answers 0 when the buffer is held, which it is only outside
/// the call.
fn serve_session_read(st: &mut LogdState, logd: &Logd, reply: &mut Reply)
{
    st.sessions.reap_in_call();
    if let Some(mut grown) = internal::GROWN.owner()
        && let Some((number, chunk)) = grown.take()
    {
        // A chunk the table does not take stays lent, for the session thread
        // to delete.
        if let Err(chunk) = st.subs.install(number, chunk)
        {
            *grown = Some((number, chunk));
        }
    }
    let Some(mut lent) = internal::SESSION_MESSAGE.owner()
    else
    {
        reply.set_status(0);
        return;
    };
    let (slot, msg) = *lent;
    drain_deaths(st, logd);
    let mut kept = false;
    let answer = match st
        .sessions
        .reader(slot)
        .map(|(generation, scope)| (generation, *scope))
    {
        // The session table admits it on a crash report's badge alone, which
        // no reader scope governs.
        _ if msg.label == CRASH_ORIGIN => crash_origin_answer(st, slot, &msg),
        None => refusal(QUERY_DENIED),
        Some((generation, scope)) =>
        {
            let shows = |owner: &OwnerKey| owner.shown_by(&scope);
            match msg.label
            {
                QUERY_SLOTS | QUERY_HISTORY | QUERY_ORIGIN => query_answer(st, &msg, &shows),
                QUERY_SLOT_IDENTITY => slot_identity_answer(st, &msg, &shows),
                LOG_SUBSCRIBE =>
                {
                    let reader = Reader { slot, generation };
                    match subscribe(st, &msg, Pool::Reader, Some(reader))
                    {
                        Ok(answer) =>
                        {
                            kept = true;
                            answer
                        }
                        Err(NotSubscribed::Refused(code)) => refusal(code),
                        Err(NotSubscribed::Grow { chunk, len }) =>
                        {
                            reply.set(
                                IpcMessage::builder(internal::READ_GROW)
                                    .word(0, chunk as u64)
                                    .word(1, len as u64)
                                    .build(),
                            );
                            return;
                        }
                    }
                }
                _ => refusal(QUERY_DENIED),
            }
        }
    };
    if !kept
    {
        for &cap in msg.caps()
        {
            let _ = syscall::cap_delete(cap);
        }
    }
    lent.1 = answer;
    reply.set_status(internal::READ_ANSWERED);
}

/// Answer a crash report's `CRASH_ORIGIN` `msg` on session slot `slot`'s
/// endpoint: the session's origin, its class and its owner, under which the
/// crash report's lines land; `QUERY_DENIED` when the slot has no open
/// session or the table keeps no record of its origin.
fn crash_origin_answer(st: &LogdState, slot: u16, msg: &IpcMessage) -> IpcMessage
{
    if let Err(code) = decode_crash_origin_request(msg)
    {
        return refusal(code);
    }
    st.sessions
        .origin_of(slot)
        .and_then(|session| st.table.origin(session))
        .map_or_else(
            || refusal(QUERY_DENIED),
            |origin| {
                crash_origin_reply(&CrashOrigin::Session {
                    class: origin.class,
                    owner: origin.owner,
                })
            },
        )
}

/// Serve a call of one of logd's own threads ([`internal`]), leaving its
/// answer in `reply`. A call names a sink by its index; one that names none,
/// or finds its lender's buffer held, is answered as having nothing to do.
fn serve_internal(st: &mut LogdState, logd: &Logd, msg: &IpcMessage, reply: &mut Reply)
{
    let sink = usize::try_from(msg.word(0))
        .ok()
        .and_then(|index| SINKS.get(index));
    let status = match (msg.label, sink)
    {
        (internal::OWN_LINE, _) =>
        {
            let (level, text) = internal::decode_own_line(msg);
            st.retain_own(level, text);
            0
        }
        (internal::DRAIN_DEATHS, _) =>
        {
            drain_deaths(st, logd);
            0
        }
        (internal::END_SUBSCRIPTIONS, _) =>
        {
            end_subscriptions(st, msg.word(0));
            0
        }
        (internal::RESYNC_SNAPSHOT, _) => u64::from(!take_snapshot(st)),
        (internal::IDENTITY_TAKE, _) =>
        {
            if let Some(mut lent) = internal::ASKS.owner()
            {
                lent.extend(st.asks.queue.drain(..));
            }
            0
        }
        (internal::IDENTITY_ANSWER, _) =>
        {
            if let Some(lent) = internal::ANSWER.owner()
            {
                store_identity(&mut st.table, lent.0, lent.1.as_ref());
            }
            0
        }
        (internal::RESYNC_EVICT, _) =>
        {
            if let Some(live) = internal::LIVE.owner()
            {
                evict_missing(st, &live);
            }
            0
        }
        (internal::KERNEL_PULL, _) =>
        {
            reply.set(pull_kernel(st));
            return;
        }
        (internal::KERNEL_PASSED, _) => u64::from(hold_passed(st, msg.word(0))),
        (internal::SESSION_LINE, _) =>
        {
            serve_session_line(st, logd, reply);
            return;
        }
        (internal::SESSION_READ, _) =>
        {
            serve_session_read(st, logd, reply);
            return;
        }
        (internal::SESSION_END, _) =>
        {
            st.sessions.reap_in_call();
            st.sessions.end(&mut st.table, msg.word(0));
            revoke_ended_readers(st);
            0
        }
        (internal::WRITER_NEXT, Some(sink)) =>
        {
            reply.set(sink.serve_next(st));
            return;
        }
        (internal::WRITER_ATTACH, Some(sink)) =>
        {
            if msg.word(1) != 0
            {
                sink.advance(st, msg.word(2), settled(msg.word(3)));
            }
            sink.attach(st);
            0
        }
        (internal::WRITER_ENTRY, Some(sink)) => u64::from(sink.copy_entry(st, msg.word(1))),
        (internal::WRITER_DONE, Some(sink)) =>
        {
            sink.advance(st, msg.word(1), settled(msg.word(2)));
            reply.set(sink.serve_next(st));
            return;
        }
        (internal::WRITER_RELEASE, Some(sink)) =>
        {
            sink.release_taken(st);
            0
        }
        _ => 0,
    };
    reply.set_status(status);
}

/// The write a writer settled, from its call's word that is 1 when the driver
/// did not take the entry whole.
fn settled(lost: u64) -> Wrote
{
    if lost == 0 { Wrote::All } else { Wrote::Lost }
}

/// What logd did with a sender's `STREAM_BYTES` or `STREAM_RECORD`
/// message.
enum Consumed
{
    /// Answered with this status label.
    Status(u64),
    /// Refused `WINDOW_FULL`, nothing consumed, with this retry hint in
    /// milliseconds (`services/logd/docs/ipc-interface.md` § Hold window).
    WindowFull(u32),
}

impl Consumed
{
    /// Leave the answer in `reply`.
    fn reply(self, reply: &mut Reply)
    {
        match self
        {
            Self::Status(status) => reply.set_status(status),
            Self::WindowFull(hint) => reply.set(
                IpcMessage::builder(WINDOW_FULL)
                    .word(0, u64::from(hint))
                    .build(),
            ),
        }
    }
}

/// The refusal of a message from `badge` at `level` that completes `lines`
/// lines, read from the state `st`: `WINDOW_FULL` with its retry hint
/// when a `hold` sink holds senders and the message would take the sender's
/// entries one of them shows and has not written past its window
/// ([`admit`]); `None` when the message is taken. Allocates nothing and
/// calls nothing, so a refusal costs logd no more than its reply.
fn window_refusal(st: &LogdState, badge: u64, lines: usize, level: u64) -> Option<Consumed>
{
    let holding = st.holding();
    if lines == 0 || !holding.contains(&true)
    {
        return None;
    }
    match admit(st.table.unwritten_of(badge, &holding), lines, level)
    {
        Admit::Accept => None,
        Admit::Refuse { excess } => Some(Consumed::WindowFull(logd_codec::sink::hint_ms(
            excess as u64,
            slowest_entry_us(holding),
        ))),
    }
}

/// The longest time per entry ([`Sink::entry_us`]) of the sinks
/// `holding` names: the pace a retry hint is reckoned at.
fn slowest_entry_us(holding: [bool; MARKS]) -> u64
{
    SINKS
        .iter()
        .zip(holding)
        .filter(|&(_, holds)| holds)
        .map(|(sink, _)| sink.entry_us.load(Ordering::Relaxed))
        .max()
        .unwrap_or(0)
}

/// Answer a `QUERY_SLOTS`, `QUERY_HISTORY` or `QUERY_ORIGIN` request from the slot table
/// and history logd owns (`services/logd/docs/ipc-interface.md` § Queries),
/// from the owner's state `st`. It reads only that state and calls
/// no other service, so a query never waits on one. `QUERY_DENIED` for a badge
/// that is not a client badge carrying `LOG_QUERY_AUTHORITY` or
/// `LOG_FOLLOW_AUTHORITY` (`log_labels::served_on`);
/// `QUERY_STALE` for an ascending walk that names another instance's epoch.
fn answer_query(st: &LogdState, msg: &IpcMessage) -> IpcMessage
{
    if !served_on(msg.label & 0xFFFF, msg.badge)
    {
        return refusal(QUERY_DENIED);
    }
    query_answer(st, msg, &|_| true)
}

/// Answer the `QUERY_SLOTS`, `QUERY_HISTORY` or `QUERY_ORIGIN` request `msg`
/// of a caller shown the slots, the entries and the origins whose owner
/// `shows` takes, as [`answer_query`] does once the badge is served: a page
/// carries only those, and an origin it does not show is answered
/// `QUERY_STALE`, as one the table keeps no record of.
fn query_answer(st: &LogdState, msg: &IpcMessage, shows: &dyn Fn(&OwnerKey) -> bool) -> IpcMessage
{
    let table = &st.table;
    if msg.label & 0xFFFF == QUERY_ORIGIN
    {
        return match decode_origin_request(msg)
        {
            Ok(session) => table
                .origin(session)
                .filter(|origin| shows(&OwnerKey::of_session(origin.class, origin.owner)))
                .map_or_else(|| refusal(QUERY_STALE), origin_reply),
            Err(status) => refusal(status),
        };
    }
    if msg.label & 0xFFFF == QUERY_SLOTS
    {
        match decode_slots_request(msg)
        {
            Ok(after) =>
            {
                let rows = || {
                    table
                        .owned_slot_rows()
                        .filter(|(owner, _)| shows(owner))
                        .map(|(_, row)| row)
                };
                let (page, more) = logd_codec::query::slot_page(rows, after);
                page.reply(more)
            }
            Err(status) => refusal(status),
        }
    }
    else
    {
        let req = match HistoryRequest::decode(msg)
        {
            Ok(req) => req,
            Err(status) => return refusal(status),
        };
        let (page, more) = match req.walk
        {
            HistoryWalk::Down { before } =>
            {
                let walk = table.history_down(before).filter(|r| shows(&r.owner));
                logd_codec::query::history_page(walk, &req)
            }
            HistoryWalk::Up { epoch, .. } if epoch != 0 && epoch != st.epoch =>
            {
                return refusal(QUERY_STALE);
            }
            HistoryWalk::Up { from, .. } =>
            {
                let walk = table.history_up(from).filter(|r| shows(&r.owner));
                logd_codec::query::history_page(walk, &req)
            }
        };
        page.reply(more)
    }
}

/// The pool a `LOG_SUBSCRIBE` on `badge` draws from; `None` for a badge
/// logd does not serve the label on (`log_labels::served_on`). A session
/// reader's arrives through the session thread, and draws from the readers'
/// pool ([`serve_session_read`]).
fn subscription_pool(badge: u64) -> Option<Pool>
{
    if !served_on(LOG_SUBSCRIBE, badge)
    {
        None
    }
    else if follows(badge)
    {
        Some(Pool::Follow)
    }
    else
    {
        Some(Pool::Query)
    }
}

/// Whether `cap` names a Notification and carries `rights`.
fn is_notification(cap: u64, rights: u64) -> bool
{
    syscall::cap_info(cap, syscall::CAP_INFO_TAG_RIGHTS).is_ok_and(|info| {
        info >> 32 == u64::from(syscall::CAP_TAG_NOTIFICATION) && info & rights == rights
    })
}

/// Answer a `LOG_SUBSCRIBE` request (`services/logd/docs/ipc-interface.md`
/// § Subscriptions) on `logd.query` or `logd.follow`: take the request's
/// signal into a free index of the pool its badge draws from
/// ([`take_subscription`]), and answer a copy of the index's token, the
/// index, the epoch, and the oldest and next `seq`. The signal must be a
/// Notification with the notify right. Leaves the answer in `reply`, and
/// returns whether the request's signal is kept; a refusal keeps none. A
/// reply that does not reach the subscriber deletes the token's copy, which
/// ends the subscription.
fn answer_subscribe(st: &mut LogdState, msg: &IpcMessage, reply: &mut Reply) -> bool
{
    let Some(pool) = subscription_pool(msg.badge)
    else
    {
        reply.set(refusal(QUERY_DENIED));
        return false;
    };
    match subscribe(st, msg, pool, None)
    {
        Ok(answer) =>
        {
            reply.set_or_delete_caps(answer);
            true
        }
        // These pools are made at start and never grow.
        Err(NotSubscribed::Refused(code)) =>
        {
            reply.set(refusal(code));
            false
        }
        Err(NotSubscribed::Grow { .. }) =>
        {
            reply.set(refusal(QUERY_FULL));
            false
        }
    }
}

/// Why a `LOG_SUBSCRIBE` took no subscription.
enum NotSubscribed
{
    /// Refused with this code.
    Refused(u64),
    /// The session readers' pool has no free index: the session thread makes
    /// chunk `chunk` of `len` indices and asks again
    /// ([`grow_reader_pool`]).
    Grow
    {
        chunk: usize, len: usize
    },
}

/// Answer the `LOG_SUBSCRIBE` request `msg` from `pool`, as
/// [`answer_subscribe`] does once the pool is chosen, for the session reader
/// `reader` when there is one: such a session holding
/// `SESSION_SUBSCRIBERS_QUOTA` subscriptions is refused `QUERY_FULL`, and
/// a readers' pool with no free index asks to grow. The answer, which carries
/// the token's copy and keeps the request's signal, or why there is none,
/// which keeps neither.
fn subscribe(
    st: &mut LogdState,
    msg: &IpcMessage,
    pool: Pool,
    reader: Option<Reader>,
) -> Result<IpcMessage, NotSubscribed>
{
    let signal = decode_subscribe_request(msg).map_err(NotSubscribed::Refused)?;
    if !is_notification(signal, syscall::RIGHTS_NTF_NOTIFY)
    {
        return Err(NotSubscribed::Refused(QUERY_INVALID));
    }
    let (index, token) = match st.subs.vacancy(pool, reader)
    {
        Ok(free) => free,
        Err(Refused::Grow { chunk, len }) => return Err(NotSubscribed::Grow { chunk, len }),
        Err(Refused::Quota | Refused::Full) => return Err(NotSubscribed::Refused(QUERY_FULL)),
    };
    let held = Subscription::new(signal, reader);
    let token =
        take_subscription(&mut st.subs, index, token, held).map_err(NotSubscribed::Refused)?;
    let next = st.table.history().next_seq();
    let answer = Subscribed {
        token,
        index: index as u64,
        epoch: st.epoch,
        oldest: st.table.history_up(0).next().map_or(next, |r| r.entry.seq),
        next,
    };
    Ok(answer.reply())
}

/// Hold the free index `index` of `subs`, whose token is `token`, for
/// `held`: derive the subscriber's copy of the token, with no rights, and
/// bind a sole-reference observer on logd's to its chunk's event queue, so
/// the subscription ends when no copy is left. Returns the copy;
/// `QUERY_FULL` when the index is held, or the copy or the bind fails,
/// which leaves the index free.
fn take_subscription(
    subs: &mut Subscriptions,
    index: usize,
    token: u64,
    held: Subscription,
) -> Result<u64, u64>
{
    let queue = chunk_of(index).map_or(0, |(chunk, _)| subs.queue(chunk));
    if queue == 0
    {
        return Err(QUERY_FULL);
    }
    let Some(correlator) = subs.next_generation(index)
    else
    {
        return Err(QUERY_FULL);
    };
    if !subs.hold(index, held)
    {
        return Err(QUERY_FULL);
    }
    // The copy is made before the bind, so the bind finds the token at two
    // references: a free index's token is at logd's one, since its last
    // subscription ended only when no copy was left. A post of the binding is
    // drained by the owner too ([`end_subscriptions`]), so it finds the
    // subscription. Each chunk's observer nodes match its indices, and each
    // returns with its binding's post, before the index is free again.
    let bound = syscall::cap_derive(token, 0).ok().and_then(|copy| {
        if syscall::cap_bind_sole_reference(token, queue, correlator).is_ok()
        {
            Some(copy)
        }
        else
        {
            let _ = syscall::cap_delete(copy);
            None
        }
    });
    bound.ok_or_else(|| {
        let _ = subs.end(correlator);
        QUERY_FULL
    })
}

/// Make the session readers' chunk `number` of `len` indices, on the
/// session thread, which every session reader's `LOG_SUBSCRIBE` arrives on,
/// so the owner makes no object (`services/logd/docs/sinks.md`
/// § Subscriptions): a token Notification per index and an event queue of
/// `len` observer nodes, which joins the main thread's wait set under
/// `WS_BADGE_SUBSCRIPTIONS + number`. Returns the chunk and the grant of its
/// queue, which [`delete_chunk`] returns to memmgr's pool should the owner
/// not install the chunk. `None`, logged, with whatever was made deleted
/// and the queue's grant returned, when an object cannot be made or the set
/// refuses the queue.
pub fn grow_reader_pool(
    number: usize,
    len: usize,
) -> Option<(Chunk, Option<std::os::seraph::ObjectGrant>)>
{
    let set = MAIN_WAIT_SET.load(Ordering::Acquire);
    let badge = WS_BADGE_SUBSCRIPTIONS.checked_add(u64::try_from(number).ok()?)?;
    // The tokens come first: each is a sub-page object, whose pooled page
    // its deletion leaves to the runtime, so a failure among them costs
    // nothing kept. The queue, a page-granular object, is made reclaimable,
    // so a queue deleted below returns its run to memmgr.
    let mut tokens = Vec::new();
    if tokens.try_reserve_exact(len).is_ok()
    {
        tokens.extend((0..len).map_while(|_| {
            std::os::seraph::object_slab_retype(
                std::os::seraph::NOTIFICATION_RETYPE_BYTES,
                |slab| syscall::cap_create_notification(slab).ok(),
            )
        }));
    }
    let queue = if tokens.len() == len
    {
        u32::try_from(len).ok().and_then(create_reclaimable_queue)
    }
    else
    {
        None
    };
    if let Some((queue, grant)) = queue
    {
        if set != 0 && syscall::wait_set_add(set, queue, badge).is_ok()
        {
            return Some((Chunk::new(queue, &tokens), grant));
        }
        let _ = syscall::cap_delete(queue);
        if let Some(grant) = grant
        {
            std::os::seraph::object_slab_release(grant);
        }
    }
    for token in tokens
    {
        let _ = syscall::cap_delete(token);
    }
    let mut line = SerialFmt::new();
    let _ = write!(
        line,
        "subscriptions: reader chunk {number} of {len} not made"
    );
    internal::own_line(LEVEL_WARN, line.as_str().as_bytes());
    None
}

/// Delete the objects of a session readers' chunk the table did not install,
/// its tokens and its event queue, which leaves the main thread's wait set
/// with its deletion, and return the queue's `grant` to memmgr's pool.
pub fn delete_chunk(chunk: &Chunk, grant: Option<std::os::seraph::ObjectGrant>)
{
    for cap in chunk
        .tokens()
        .chain(core::iter::once(chunk.queue()))
        .filter(|&cap| cap != 0)
    {
        let _ = syscall::cap_delete(cap);
    }
    if let Some(grant) = grant
    {
        std::os::seraph::object_slab_release(grant);
    }
}

/// Signal the subscribers in the state `st`: entries were retained since
/// they were last signalled. A session reader's subscriber is signalled only
/// when its session's scope shows one of those entries, and not once its
/// session has ended; every other subscriber is signalled.
fn signal_subscribers(st: &mut LogdState)
{
    let LogdState {
        subs,
        table,
        sessions,
        signalled,
        ..
    } = st;
    let from = core::mem::replace(signalled, table.history().next_seq());
    for sub in subs.held()
    {
        let shown = sub.reader.is_none_or(|reader| {
            sessions
                .scope_of(reader.slot, reader.generation)
                .is_some_and(|scope| table.shows_since(from, scope))
        });
        if shown
        {
            // A signal the subscriber revoked fails; its subscription ends
            // with its token.
            let _ = syscall::notification_send(sub.signal, SUBSCRIPTION_BIT);
        }
    }
}

/// End each subscription whose token's binding posted to subscription chunk
/// `chunk`'s event queue: the subscriber deleted its copy of the token, or
/// died, or its session ended ([`revoke_ended_readers`]), and the token fell
/// to logd's one reference. Deletes its signal; the token stays its index's,
/// for the next subscription there. A post for an index since reused, by its
/// generation, is dropped. The owner's, when the main thread finds the queue
/// ready ([`internal::END_SUBSCRIPTIONS`]).
fn end_subscriptions(st: &mut LogdState, chunk: u64)
{
    let queue = usize::try_from(chunk).map_or(0, |chunk| st.subs.queue(chunk));
    if queue == 0
    {
        return;
    }
    while let Ok(post) = syscall::event_recv_entry(queue, u64::MAX)
    {
        if let Some(sub) = st.subs.end(post.tag)
        {
            let _ = syscall::cap_delete(sub.signal);
        }
    }
}

/// End the subscriptions of each session reader whose session has ended:
/// revoke the subscriber's copies of its token, so the token falls to logd's
/// one reference and its binding's post ends the subscription
/// ([`end_subscriptions`]). So an ended session holds no index of the
/// readers' pool, whose bound holds every open session's quota. The owner's,
/// after each `END_SESSION` and `RESET_SESSIONS`.
fn revoke_ended_readers(st: &mut LogdState)
{
    let LogdState { subs, sessions, .. } = st;
    let _ = subs.revoke_ended(
        |reader| sessions.scope_of(reader.slot, reader.generation).is_some(),
        |token| {
            let _ = syscall::cap_revoke_all(token);
        },
    );
}

/// Answer a `SINK_LIST` request (`services/logd/docs/ipc-interface.md`
/// § Sink control) from the sink's settings and cursor in the state `st`.
/// `QUERY_DENIED` for a badge that is not a client badge carrying
/// `LOG_CONTROL_AUTHORITY`.
fn answer_sink_list(st: &LogdState, msg: &IpcMessage) -> IpcMessage
{
    if !served_on(SINK_LIST, msg.badge)
    {
        return refusal(QUERY_DENIED);
    }
    let index = match ipc::log_control::decode_list_request(msg)
    {
        Ok(index) => index,
        Err(status) => return refusal(status),
    };
    let Ok(index) = usize::try_from(index)
    else
    {
        return ipc::log_control::list_end();
    };
    // The device sinks with writers, then the persistent store.
    let row = if let Some(sink) = SINKS.get(index)
    {
        let (Some(&settings), Some(&cursor)) =
            (st.settings.get(sink.index), st.cursors.get(sink.index))
        else
        {
            return ipc::log_control::list_end();
        };
        (sink.state(), cursor.next, cursor.drops, sink.what, settings)
    }
    else if index == SINKS.len()
    {
        let (state, next, drops) = st.pstore.as_ref().map_or((SINK_UNSERVED, 0, 0), |sink| {
            (SINK_SERVED, sink.next, sink.drops)
        });
        (state, next, drops, PSTORE_NAME, st.pstore_settings)
    }
    else
    {
        return ipc::log_control::list_end();
    };
    let (state, cursor, drops, what, settings) = row;
    let mut text = logd_codec::BoundedStr::<RENDERED_SETTINGS_MAX>::new();
    let _ = write!(text, "{settings}");
    let view = SinkView {
        state,
        cursor,
        drops,
        name: what.as_bytes(),
        settings: text.as_str().as_bytes(),
    };
    view.reply(index < SINKS.len())
        .unwrap_or_else(|| refusal(QUERY_INVALID))
}

/// The persistent-store sink's name in `SINK_LIST`, `SINK_SET` and logd's
/// lines about it.
const PSTORE_NAME: &str = "pstore";

/// Answer a `SINK_SET` request (`services/logd/docs/ipc-interface.md`
/// § Sink control): parse its settings string over the named sink's settings
/// and, when it parses, make them the sink's, and wake the writers and the
/// kernel reader, whose sinks may hold differently now.
/// `QUERY_DENIED` for a badge that is not a client badge carrying
/// `LOG_CONTROL_AUTHORITY`, `QUERY_NO_SINK` for a name no sink has,
/// `QUERY_INVALID` for a string that does not parse, which changes nothing.
fn answer_sink_set(st: &mut LogdState, msg: &IpcMessage) -> IpcMessage
{
    if !served_on(SINK_SET, msg.badge)
    {
        return refusal(QUERY_DENIED);
    }
    let req = match SetRequest::decode(msg)
    {
        Ok(req) => req,
        Err(status) => return refusal(status),
    };
    let Ok(text) = core::str::from_utf8(req.settings)
    else
    {
        return refusal(QUERY_INVALID);
    };
    let what = if req.name == PSTORE_NAME.as_bytes()
    {
        let Ok(settings) = st.pstore_settings.parse_over(SinkKind::Pstore, text)
        else
        {
            return refusal(QUERY_INVALID);
        };
        // A sink turned on starts after the newest entry, as a device
        // sink does ([`LogdState::start_at_newest`]); an `off` one already
        // follows it ([`pstore::write`]).
        st.pstore_settings = settings;
        PSTORE_NAME
    }
    else
    {
        let Some(sink) = SINKS.iter().find(|s| s.what.as_bytes() == req.name)
        else
        {
            return refusal(QUERY_NO_SINK);
        };
        let Some(current) = st.settings.get_mut(sink.index)
        else
        {
            return refusal(QUERY_NO_SINK);
        };
        let Ok(settings) = current.parse_over(sink.kind, text)
        else
        {
            return refusal(QUERY_INVALID);
        };
        let turned_on = current.level.is_none() && settings.level.is_some();
        *current = settings;
        if turned_on
        {
            st.start_at_newest(sink.index);
        }
        st.sync_marks();
        st.wake_idle_writers();
        st.progressed();
        sink.what
    };
    let mut line = SerialFmt::new();
    let _ = write!(line, "{what}: settings set to {text}");
    st.retain_own(LEVEL_NOTICE, line.as_str().as_bytes());
    IpcMessage::new(ipc::log_query::reply_label(QUERY_OK, 0, false))
}

/// Answer a `LOG_FLUSH` request (`services/logd/docs/ipc-interface.md`
/// § Flush barrier) from the `hold` sink's cursor in the state `st`, at
/// once, so a flush waits on nothing; one that marks an orderly end first
/// clears the persistent store ([`pstore::end`]), and one that marks the
/// end's failure reopens it ([`pstore::resume`]). `FLUSH_DENIED` for a badge
/// that is not a client badge carrying `LOG_FLUSH_AUTHORITY`.
fn answer_flush(st: &mut LogdState, msg: &IpcMessage) -> IpcMessage
{
    if !served_on(LOG_FLUSH, msg.badge)
    {
        return ipc::log_flush::refusal(FLUSH_DENIED);
    }
    match ipc::log_flush::decode_request(msg)
    {
        Ok(request) =>
        {
            match request.kind
            {
                Flush::OrderlyEnd => pstore::end(st),
                Flush::Resume => pstore::resume(st),
                Flush::Barrier =>
                {}
            }
            flush_answer(st, request.token).reply()
        }
        Err(status) => ipc::log_flush::refusal(status),
    }
}

/// The answer to a flush for `token`, or for a new one (`None`): the `seq`
/// the next retained entry takes. Flushed once every `hold` sink's cursor is
/// at or past the token, a sink that holds nobody (stalled, unserved,
/// absent, or `off`, [`Sink::holding`]) not waited for, and at once for a
/// token past every entry retained, one of an earlier logd instance's;
/// pending otherwise, with the entries' expected time as the retry hint.
fn flush_answer(st: &LogdState, token: Option<u64>) -> FlushAnswer
{
    let next = st.table.history().next_seq();
    let holding = st.holding();
    let behind = SINKS
        .iter()
        .zip(&holding)
        .filter(|&(_, &holds)| holds)
        .filter_map(|(sink, _)| st.cursors.get(sink.index).map(|c| c.next))
        .min();
    let token = token.unwrap_or(next);
    match behind
    {
        Some(cursor) if cursor < token && token <= next => FlushAnswer::Pending {
            token,
            retry_ms: logd_codec::sink::hint_ms(
                token.saturating_sub(cursor),
                slowest_entry_us(holding),
            ),
        },
        _ => FlushAnswer::Flushed { token },
    }
}

/// Append `byte_len` bytes from the IPC payload onto the slot for
/// `badge`, retaining each line it completes (`\n`-terminated) in logd's
/// journal, from which the sinks write it. A line takes the level of the
/// message carrying its first byte ([`Slot::begin_byte`]).
///
/// Accepts up to `STREAM_CHUNK_SIZE = MSG_DATA_WORDS_MAX * 8` bytes
/// per call (the maximum a single `STREAM_BYTES` IPC can carry); the
/// per-line buffer is `LINE_BUF_SIZE` and force-flushes when full,
/// so a chunk longer than `LINE_BUF_SIZE` produces multiple
/// lines rather than truncated output (matches init-logd's behaviour).
///
/// The message is consumed whole, then the writers are woken; no sink's write
/// is waited for (`services/logd/docs/ipc-interface.md` § Owner thread).
///
/// Answers 0; `NAME_UNKNOWN` for a message that carries `SENDER_NAMED` from a
/// sender whose name logd does not hold ([`SlotTable::name_lost`]), so its
/// sender registers the name and sends the message again
/// (`services/logd/docs/ipc-interface.md` § `stream_labels::STREAM_REGISTER_NAME`);
/// `WINDOW_FULL` for a message past the sender's window
/// ([`window_refusal`]); or `CRASH_REPORT_ENDED` for one of a crash report
/// whose process has ended ([`dropped_answer`]). Nothing is consumed of a
/// refused message.
fn consume_bytes(
    st: &mut LogdState,
    badge: u64,
    origin: SlotOrigin,
    msg: &IpcMessage,
    byte_len: usize,
) -> Consumed
{
    const STREAM_CHUNK_SIZE: usize = syscall_abi::MSG_DATA_WORDS_MAX * 8;

    let bytes = msg.data_bytes();
    let n = byte_len.min(bytes.len()).min(STREAM_CHUNK_SIZE);
    let level = level_of(msg.label);
    let emitted_us = emitted_at(msg.label);
    let text = bytes.get(..n).unwrap_or_default();
    let before = st.table.history().next_seq();
    {
        if sender_named(msg.label) && st.table.name_lost(badge)
        {
            return Consumed::Status(NAME_UNKNOWN);
        }
        let lines = lines_completed(st.table.partial_len(badge), text);
        if let Some(refused) = window_refusal(st, badge, lines, level)
        {
            return refused;
        }
        let Some((slot, history)) = st.table.origin_slot(badge, origin)
        else
        {
            // An evicted sender's message (`SlotTable::sender_slot`), or one
            // of another origin than its badge's live slot
            // (`SlotTable::origin_slot`): dropped, and answered as consumed,
            // or refused to a crash report's sender, which outlives its slot.
            return Consumed::Status(dropped_answer(badge));
        };
        for &b in text
        {
            slot.begin_byte(level);
            if b == b'\n'
            {
                flush_partial(slot, history, badge, emitted_us);
            }
            else if slot.partial.len() < LINE_BUF_SIZE
            {
                slot.partial.push(b);
                if slot.partial.len() == LINE_BUF_SIZE
                {
                    flush_partial(slot, history, badge, emitted_us);
                }
            }
        }
    }
    // A message that completes no line retains no entry: no writer or
    // subscriber has anything new to read.
    if st.table.history().next_seq() != before
    {
        st.retained();
    }
    Consumed::Status(0)
}

/// Retain one `STREAM_RECORD` message's record in the slot's history, with
/// its field table, then wake the writers. The record
/// does not touch the slot's partial text line. Answers `RECORD_ACCEPTED`;
/// `RECORD_REJECTED` for a payload longer than a record or than the message,
/// or one `ipc::log_record` refuses, which is not retained; or
/// `NAME_UNKNOWN`, `WINDOW_FULL` or `CRASH_REPORT_ENDED`, of a record not
/// retained either, as [`consume_bytes`] answers.
fn consume_record(
    st: &mut LogdState,
    badge: u64,
    origin: SlotOrigin,
    msg: &IpcMessage,
    byte_len: usize,
) -> Consumed
{
    let bytes = msg.data_bytes();
    if byte_len > RECORD_MAX_BYTES || byte_len > bytes.len()
    {
        return Consumed::Status(RECORD_REJECTED);
    }
    let Some(Ok(record)) = bytes.get(..byte_len).map(Record::decode)
    else
    {
        return Consumed::Status(RECORD_REJECTED);
    };
    let level = level_of(msg.label);
    {
        if sender_named(msg.label) && st.table.name_lost(badge)
        {
            return Consumed::Status(NAME_UNKNOWN);
        }
        if let Some(refused) = window_refusal(st, badge, 1, level)
        {
            return refused;
        }
        let Some((slot, history)) = st.table.origin_slot(badge, origin)
        else
        {
            // An evicted sender's record (`SlotTable::sender_slot`), or one of
            // another origin (`SlotTable::origin_slot`): dropped, and answered
            // as a text message dropped so is.
            return Consumed::Status(dropped_answer(badge));
        };
        let _ = history.push_record(slot, badge, emitted_at(msg.label), level, &record);
    }
    st.retained();
    Consumed::Status(RECORD_ACCEPTED)
}

/// Retain the in-progress line of `slot`, the slot of sender `badge`, in
/// `history`, stamped `us`, and clear the partial buffer.
fn flush_partial(slot: &mut Slot, history: &mut History, badge: u64, us: u64)
{
    let line = std::mem::take(&mut slot.partial);
    let level = slot.partial_level;
    let _ = history.push_text(slot, badge, us, level, &line);
}

/// When the message labelled `label` was emitted, in microseconds since
/// boot, the time its line or record is stamped with: now, less the age its
/// sender gave it (`ipc::stream_labels::age_of`), which a message sent from a
/// queue carries (shared/log's `MessageQueue`) and any other carries as 0.
fn emitted_at(label: u64) -> u64
{
    elapsed_us().saturating_sub(age_of(label))
}

/// Bytes of one kernel log read: several records of the longest line, within
/// `KLOG_READ_MAX`.
const KERNEL_READ_BYTES: usize = 4096;

/// The bit the kernel signals the kernel log reader's notification with.
const KERNEL_LOG_BIT: u64 = 1;
/// The bit the owner signals the kernel log reader's notification with when a
/// sink's cursor moves while the reader waits for it ([`LogdState::progressed`]).
const KERNEL_PROGRESS_BIT: u64 = 2;
/// The bit the main thread signals the kernel log reader's notification with
/// once the owner serves ([`Owner::open`]): the reader's start.
const KERNEL_START_BIT: u64 = 4;

/// The kernel log, which the owner reads for the kernel log reader
/// ([`pull_kernel`]).
struct KernelLog
{
    /// A `KernelLog` cap carrying `Read`.
    cap: u64,
    /// The reader's notification, bound as the kernel log's.
    ntf: u64,
    /// The last record retained, which the next read acknowledges.
    cursor: logd_codec::kernel::Cursor,
    /// One read's records.
    buf: Vec<u8>,
}

/// Name the kernel's slot `kernel`: it holds the kernel's lines init-logd
/// kept and those read from here on. Then, when logd's threads can call the
/// owner (`internal`), bind a notification as the kernel log's, keep `cap`,
/// a `KernelLog` cap carrying `Read`, in the state for the owner to read
/// through, and spawn the kernel log reader's thread ([`read_kernel_log`]),
/// which waits for its start. Returns the notification, which
/// [`Owner::open`] signals; 0, said, with no cap, or when the notification,
/// the binding or the thread cannot be had, and the kernel then writes its
/// lines itself once the records init-logd left unread stall
/// (`KLOG_STALL_MS`). Run by the main thread while it owns the state.
fn start_kernel_reader(cap: u64) -> u64
{
    let internal = owned(|st| st.internal != 0).unwrap_or(false);
    let _ = owned(|st| {
        st.table
            .register_name(ipc::log_badges::LOG_BADGE_KERNEL, KERNEL_NAME);
    });
    if cap == 0
    {
        self_log("klog: no KernelLog capability");
        return 0;
    }
    if !internal
    {
        return 0;
    }
    let Some(ntf) =
        std::os::seraph::object_slab_retype(std::os::seraph::NOTIFICATION_RETYPE_BYTES, |slab| {
            syscall::cap_create_notification(slab).ok()
        })
    else
    {
        self_log("klog: notification create failed");
        return 0;
    };
    if let Err(e) = syscall::kernel_log_bind(cap, ntf, KERNEL_LOG_BIT)
    {
        let _ = syscall::cap_delete(ntf);
        self_log(logd_codec::kernel::failed_text("bind", e).as_str());
        return 0;
    }
    let spawned = std::thread::Builder::new().spawn(move || read_kernel_log(ntf));
    if spawned.is_err()
    {
        // The notification's deletion clears the binding.
        let _ = syscall::cap_delete(ntf);
        self_log("klog: reader spawn failed");
        return 0;
    }
    let _ = owned(|st| {
        st.klog = Some(KernelLog {
            cap,
            ntf,
            cursor: logd_codec::kernel::Cursor::new(),
            buf: std::vec![0u8; KERNEL_READ_BYTES],
        });
    });
    ntf
}

/// The boot wall offset (`services/logd/docs/sinks.md` § Wall time): the
/// wall time, microseconds since 1970-01-01T00:00:00Z, less the uptime of
/// the same instant; `u64::MAX` while it is not known. Set once, by
/// [`read_wall_clock`].
static WALL_OFFSET: AtomicU64 = AtomicU64::new(u64::MAX);

/// The wall time of uptime `us`, `None` while the boot wall offset is not
/// known.
fn wall_of(us: u64) -> Option<u64>
{
    let offset = WALL_OFFSET.load(Ordering::Acquire);
    (offset != u64::MAX).then(|| offset.saturating_add(us))
}

/// Start the thread that reads the wall clock ([`read_wall_clock`])
/// through `timed`, the SEND of the `timed` publication. With no cap, or
/// when the thread cannot be had, the offset stays unknown and the sinks
/// show uptime.
fn start_wall_clock_reader(timed: u64)
{
    if timed == 0
    {
        return;
    }
    let spawned = std::thread::Builder::new().spawn(move || read_wall_clock(timed));
    if spawned.is_err()
    {
        let _ = syscall::cap_delete(timed);
        retain_own(LEVEL_WARN, b"wall clock reader spawn failed");
    }
}

/// Read the wall clock once through `timed` (`timed_labels::GET_WALL_TIME`,
/// with no bound), store the boot wall offset, and retain the notice that
/// names the wall time and its uptime; `WALL_CLOCK_UNAVAILABLE` leaves the
/// offset unknown and is retained at notice too. Its own thread: timed's log
/// calls are served by the owner thread, which waits on no call of logd's,
/// so the call cannot deadlock (`services/logd/docs/sinks.md` § Wall time).
fn read_wall_clock(timed: u64)
{
    let ipc_buf = emit_ipc_buf();
    let msg = IpcMessage::new(ipc::timed_labels::GET_WALL_TIME);
    // SAFETY: ipc_buf is this thread's registered IPC buffer.
    let reply = unsafe { ipc::ipc_call(timed, &msg, ipc_buf) };
    let uptime = elapsed_us();
    let _ = syscall::cap_delete(timed);
    let mut buf = SerialFmt::new();
    match reply
    {
        Ok(reply) if reply.label == ipc::timed_errors::SUCCESS =>
        {
            let wall = reply.word(0);
            WALL_OFFSET.store(wall.saturating_sub(uptime), Ordering::Release);
            let text = logd_codec::wall::wall_clock_text(wall, uptime);
            retain_own(LEVEL_NOTICE, text.as_str().as_bytes());
        }
        Ok(reply) if reply.label == ipc::timed_errors::WALL_CLOCK_UNAVAILABLE =>
        {
            retain_own(LEVEL_NOTICE, b"wall clock unavailable");
        }
        Ok(reply) =>
        {
            let _ = write!(buf, "wall clock query failed err={:#x}", reply.label);
            retain_own(LEVEL_WARN, buf.as_str().as_bytes());
        }
        Err(e) =>
        {
            let _ = write!(buf, "wall clock query failed err={e:#x}");
            retain_own(LEVEL_WARN, buf.as_str().as_bytes());
        }
    }
}

/// The kernel log reader (`docs/console-model.md` item 4), on notification
/// `ntf`: once the owner serves, have it read the records the kernel
/// appended and retain each as the kernel's lines in the kernel's slot
/// (`LOG_BADGE_KERNEL`), which the sinks write as a sender's
/// ([`internal::KERNEL_PULL`]); then wait for the kernel's signal. Each read
/// acknowledges the records read before it, so the reader has the owner read
/// again only once the `hold` sink has written their lines or holds nobody
/// ([`internal::KERNEL_PASSED`]): a record is acknowledged once its line is
/// on the wire or its sink stalled. A kernel line is never refused. A failed
/// read ends the thread, and the kernel writes its lines itself once the
/// records stall.
fn read_kernel_log(ntf: u64)
{
    // The start: a wait a stop of the thread interrupts is waited again.
    loop
    {
        match syscall::notification_wait(ntf)
        {
            Ok(bits) if bits & KERNEL_START_BIT != 0 => break,
            Err(e) if e != syscall_abi::SyscallError::Interrupted as i64 =>
            {
                let _ = syscall::cap_delete(ntf);
                return;
            }
            Ok(_) | Err(_) =>
            {}
        }
    }
    loop
    {
        let Some(pulled) = internal::call_words(internal::KERNEL_PULL, &[])
        else
        {
            let _ = syscall::cap_delete(ntf);
            return;
        };
        match pulled.label
        {
            internal::PULLED_EMPTY =>
            {
                // An append after this read signals the notification at the
                // next tick, so a wait begun after it still wakes.
                let _ = syscall::notification_wait(ntf);
            }
            internal::PULLED_STALE =>
            {}
            internal::PULLED_KEPT =>
            {
                let kept = pulled.word(0);
                // A sink's progress wakes the wait; the bound lets a write
                // that has run past the stall bound since be seen.
                while internal::call_words(internal::KERNEL_PASSED, &[kept])
                    .is_some_and(|reply| reply.label == 0)
                {
                    let _ = syscall::notification_wait_timeout(ntf, u64::from(SINK_STALL_MS));
                }
            }
            _ =>
            {
                let _ = syscall::cap_delete(ntf);
                return;
            }
        }
    }
}

/// Read the kernel log for the kernel log reader ([`internal::KERNEL_PULL`]),
/// acknowledging the records of the last read, and retain each record read;
/// the answer's label, with the last record's entry `seq` in word 0 for
/// [`internal::PULLED_KEPT`]. A failed read is logged, and the kernel log
/// forgotten.
fn pull_kernel(st: &mut LogdState) -> IpcMessage
{
    let LogdState { klog, table, .. } = st;
    let Some(reader) = klog.as_mut()
    else
    {
        return IpcMessage::new(internal::PULLED_FAILED);
    };
    match syscall::kernel_log_read(reader.cap, 0, reader.cursor.ack(), &mut reader.buf)
    {
        Ok(0) => IpcMessage::new(internal::PULLED_EMPTY),
        Ok(n) =>
        {
            let mut last = None;
            for record in syscall_abi::kernel_log_records(reader.buf.get(..n).unwrap_or_default())
            {
                last = keep_kernel_record(table, &record, &mut reader.cursor).or(last);
            }
            st.retained();
            last.map_or_else(
                || IpcMessage::new(internal::PULLED_STALE),
                |seq| {
                    IpcMessage::builder(internal::PULLED_KEPT)
                        .word(0, seq)
                        .build()
                },
            )
        }
        Err(e) =>
        {
            st.klog = None;
            st.retain_own(
                LEVEL_INFO,
                logd_codec::kernel::failed_text("read", e)
                    .as_str()
                    .as_bytes(),
            );
            IpcMessage::new(internal::PULLED_FAILED)
        }
    }
}

/// Whether every holding `hold` sink's cursor has passed entry `seq`, or the
/// sink stops holding (stalled, unserved, absent, `off`): the kernel log
/// reader's wait before it acknowledges the records it retained
/// (`services/logd/docs/sinks.md` § The kernel's lines). When not, the next
/// move of a cursor wakes the reader ([`LogdState::progressed`]).
fn hold_passed(st: &mut LogdState, seq: u64) -> bool
{
    let holding = st.holding();
    let waiting = SINKS.iter().zip(holding).any(|(sink, holds)| {
        holds
            && st
                .cursors
                .get(sink.index)
                .is_some_and(|cursor| cursor.next <= seq)
    });
    st.klog_waits = waiting;
    !waiting
}

/// Retain `record` in `table` as the kernel's line, stamped with its own
/// time, in parts of at most `LINE_BUF_SIZE` bytes, each kept in the kernel's
/// slot; a gap before it is named in a warning line of logd's. The `seq` of
/// its last part; `None` for a stale record.
fn keep_kernel_record(
    table: &mut SlotTable,
    record: &syscall_abi::KernelLogRecord<'_>,
    cursor: &mut logd_codec::kernel::Cursor,
) -> Option<u64>
{
    match cursor.accept(record.seq)
    {
        Accept::Stale => return None,
        Accept::InOrder =>
        {}
        Accept::AfterGap { first, last } =>
        {
            let text = logd_codec::kernel::gap_text(first, last);
            push_own(table, LEVEL_WARN, text.as_str().as_bytes());
        }
    }
    let level = logd_codec::kernel::level(record.level);
    let line = KernelLine::new(record);
    let badge = ipc::log_badges::LOG_BADGE_KERNEL;
    let mut last = None;
    for part in line.parts()
    {
        // The kernel's badge is no process's, so no eviction takes it and the
        // slot is always there (`SlotTable::sender_slot`).
        if let Some((slot, history)) = table.sender_slot(badge)
        {
            last = Some(history.push_text(slot, badge, record.us, level, part));
        }
    }
    last
}

/// Record / update the display name for `badge`, in its stored form
/// (`logd_codec::instance::stored_name`), numbered as the name's next
/// instance (`SlotTable::register_name`), so no two instances of a name
/// show under one label. History entries carry no name, only their slot's
/// serial and name generation (`QUERY_HISTORY`), so a rename changes the
/// slot's one current name and number (`QUERY_SLOTS`), which every line of
/// the sender then renders under, earlier ones included. `false` when the
/// name is refused: a crash report's sender, whose slot logd names, asked
/// for one, or a sender of a session's `origin` claimed a name a sender of
/// the system's origin registered (`SlotTable::register_origin_name`).
fn register_name(
    st: &mut LogdState,
    badge: u64,
    origin: SlotOrigin,
    msg: &IpcMessage,
    byte_len: usize,
) -> bool
{
    let bytes = msg.data_bytes();
    let n = byte_len.min(bytes.len()).min(MAX_NAME_LEN);
    let mut name = [0u8; MAX_NAME_LEN];
    let len = logd_codec::instance::stored_name(bytes.get(..n).unwrap_or_default(), &mut name);
    // An evicted sender's name is dropped (`SlotTable::register_name`).
    st.table
        .register_origin_name(badge, origin, name.get(..len).unwrap_or_default())
}

// ── Serial output (driver-mediated) ────────────────────────────────────────

/// An output driver logd writes through, resolved through devmgr: its class
/// SEND and the driver's SEND. Only the main thread resolves
/// ([`Self::start`] before the handover pull, then [`Self::refresh`] from
/// [`control_loop`] when devmgr signals the class's `WATCH_CLASS` watch);
/// the owner and the writers only read [`Self::cap`], so the owner never
/// waits on devmgr. An owner blocked on devmgr's reply while devmgr's control
/// thread waits on a log call the owner would serve would deadlock the two: a
/// query devmgr receives during a bind pass, whose answer would name no
/// driver, waits for the pass's settle.
struct OutputDriver
{
    /// The class SEND on devmgr's registry endpoint; 0 when the bootstrap
    /// carried none.
    class: AtomicU64,
    /// The SEND on the driver's service endpoint; 0 while none is resolved,
    /// and the journal then keeps the sink's entries for the driver resolved
    /// next ([`Sink::run_writer`]).
    cap: AtomicU64,
    /// The driver's instance ordinal in its class, while `cap` is nonzero.
    /// Only the main thread reads it.
    ordinal: AtomicU64,
    /// Taken around the writer's look at `cap` and its wait, and by
    /// [`Self::resolve`] before it signals [`Self::served`], so a driver
    /// resolved between the look and the wait is not missed.
    serving: Mutex<()>,
    /// Signalled when [`Self::resolve`] has stored a driver, or none.
    served: Condvar,
}

impl OutputDriver
{
    const fn new() -> Self
    {
        Self {
            class: AtomicU64::new(0),
            cap: AtomicU64::new(0),
            ordinal: AtomicU64::new(0),
            serving: Mutex::new(()),
            served: Condvar::new(),
        }
    }

    /// The driver's SEND, or 0 while none is resolved.
    fn cap(&self) -> u64
    {
        self.cap.load(Ordering::Acquire)
    }

    /// The class SEND the bootstrap carried; 0 when it carried none, and no
    /// driver of the class is ever resolved.
    fn class(&self) -> u64
    {
        self.class.load(Ordering::Acquire)
    }

    /// The driver's SEND, waiting while none is resolved: the writer's wait
    /// for a driver to write its next line to.
    fn await_cap(&self) -> u64
    {
        let mut serving = self.serving.lock().unwrap_or_else(PoisonError::into_inner);
        loop
        {
            let cap = self.cap();
            if cap != 0
            {
                return cap;
            }
            serving = self
                .served
                .wait(serving)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Wait until the resolved SEND is no longer `gone`, whose call failed:
    /// the main thread resolves again when devmgr signals the withdrawal.
    fn await_other(&self, gone: u64)
    {
        let mut serving = self.serving.lock().unwrap_or_else(PoisonError::into_inner);
        loop
        {
            if self.cap() != gone
            {
                return;
            }
            serving = self
                .served
                .wait(serving)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// Record `class`, register the class watch, then resolve the driver,
    /// so a change after the resolution signals the watch, each call bounded
    /// by the time left to `deadline`. Returns the watch's Notification for
    /// the main thread's wait set, 0 when none is registered (devmgr refused
    /// it, logged), and whether a call ran past the deadline, which
    /// [`Self::finish`] makes again after the gate.
    fn start(
        &self,
        class: u64,
        what: &'static str,
        ipc_buf: *mut u64,
        deadline: Instant,
    ) -> DriverStart
    {
        self.class.store(class, Ordering::Release);
        let mut start = DriverStart {
            what,
            watch: 0,
            late: false,
        };
        if class == 0
        {
            return start;
        }
        let left =
            || match ipc::call_timeout(Some(deadline.saturating_duration_since(Instant::now())))
            {
                ipc::CallTimeout::Ms(ms) => Some(ms),
                ipc::CallTimeout::Unbounded | ipc::CallTimeout::Expired => None,
            };
        let watch = match left()
        {
            Some(ms) =>
            {
                // SAFETY: ipc_buf is the calling thread's registered IPC buffer page.
                unsafe { ipc::watch_class_timeout(class, ipc_buf, ms) }
            }
            None => Err(ipc::ClassCallError::Call(
                syscall_abi::SyscallError::WouldBlock as i64,
            )),
        };
        match watch
        {
            Ok(watch) => start.watch = watch.note,
            Err(ipc::ClassCallError::Call(e))
                if e == syscall_abi::SyscallError::WouldBlock as i64 =>
            {
                start.late = true;
            }
            Err(e) =>
            {
                let mut buf = SerialFmt::new();
                let _ = write!(buf, "{what} class watch refused, {e:?}");
                self_log(buf.as_str());
            }
        }
        // SAFETY: ipc_buf is the calling thread's registered IPC buffer page.
        let found = unsafe { ipc::first_device_from_within(class, 0, ipc_buf, left) };
        if matches!(found, Err(ipc::ClassCallError::Call(e)) if e == syscall_abi::SyscallError::WouldBlock as i64)
        {
            start.late = true;
        }
        self.install(found.unwrap_or((0, 0)));
        start
    }

    /// After the gate, make again the calls [`Self::start`] left past its
    /// bound, without one: register the class watch, adding its Notification
    /// to `ws_cap` under `badge`, when the start registered none for want of
    /// time, then resolve the driver from ordinal 0. Returns the watch's
    /// Notification, the start's when it made none.
    fn finish(&self, start: DriverStart, ws_cap: u64, badge: u64, ipc_buf: *mut u64) -> u64
    {
        if !start.late
        {
            return start.watch;
        }
        let class = self.class();
        let mut watch = start.watch;
        if watch == 0
        {
            // SAFETY: ipc_buf is the calling thread's registered IPC buffer page.
            match unsafe { ipc::watch_class(class, ipc_buf) }
            {
                Ok(registered) =>
                {
                    watch = registered.note;
                    if let Err(e) = syscall::wait_set_add(ws_cap, watch, badge)
                    {
                        let mut buf = SerialFmt::new();
                        let _ = write!(buf, "wait_set_add(watch {badge}) err={e}");
                        self_log(buf.as_str());
                    }
                }
                Err(e) =>
                {
                    let mut buf = SerialFmt::new();
                    let _ = write!(buf, "{} class watch refused, {e:?}", start.what);
                    self_log(buf.as_str());
                }
            }
        }
        self.resolve(0, ipc_buf);
        let mut buf = SerialFmt::new();
        let _ = write!(
            buf,
            "{} driver resolved after the gate, start bound {DRIVER_RESOLVE_MS} ms",
            start.what
        );
        self_log(buf.as_str());
        watch
    }

    /// The class watch signalled: ask devmgr whether the held driver's
    /// ordinal is still served, and resolve again from the next ordinal when
    /// devmgr answers `WITHDRAWN`, or from ordinal 0 when none is held.
    /// devmgr's answer decides, not the held SEND: devmgr signals a
    /// withdrawal in the hold that leaves the tombstone, before it revokes
    /// the driver's endpoint, so the SEND can still be valid here.
    fn refresh(&self, ipc_buf: *mut u64)
    {
        let class = self.class.load(Ordering::Acquire);
        if self.cap() == 0
        {
            self.resolve(0, ipc_buf);
            return;
        }
        let ordinal = self.ordinal.load(Ordering::Relaxed);
        // SAFETY: ipc_buf is the calling thread's registered IPC buffer page.
        match unsafe { ipc::query_device(class, ordinal, ipc_buf) }
        {
            Ok(copy) =>
            {
                // Still served: keep the held SEND.
                let _ = syscall::cap_delete(copy);
            }
            Err(ipc::ClassCallError::Refused(ipc::devmgr_errors::WITHDRAWN)) =>
            {
                self.resolve(ordinal.saturating_add(1), ipc_buf);
            }
            // devmgr refused or did not answer: keep what is held until the
            // next signal.
            Err(_) =>
            {}
        }
    }

    /// Resolve the class's first live driver from ordinal `start`
    /// (`ipc::first_device_from`), or none, and delete the SEND it replaces.
    /// A replaced SEND that devmgr has revoked is already gone; one an emit
    /// thread still holds fails that thread's call on the slot's generation.
    fn resolve(&self, start: u64, ipc_buf: *mut u64)
    {
        let class = self.class.load(Ordering::Acquire);
        // SAFETY: ipc_buf is the calling thread's registered IPC buffer page.
        self.install(unsafe { ipc::first_device_from(class, start, ipc_buf) }.unwrap_or((0, 0)));
    }

    /// Hold the driver at `ordinal` whose SEND is `cap`, none when `cap` is
    /// 0, delete the SEND it replaces, and wake the writer waiting for one.
    fn install(&self, (ordinal, cap): (u64, u64))
    {
        self.ordinal.store(ordinal, Ordering::Relaxed);
        let old = self.cap.swap(cap, Ordering::AcqRel);
        if old != 0
        {
            let _ = syscall::cap_delete(old);
        }
        // A writer that looked at `cap` before the store waits under the
        // lock, so taking it here orders this signal after its wait began.
        drop(self.serving.lock().unwrap_or_else(PoisonError::into_inner));
        self.served.notify_all();
    }
}

/// A device sink: an output driver and the cursor through which its writer
/// thread reads logd's journal ([`Sink::run_writer`]), the only thread that
/// calls the driver once the owner serves, so a driver that is slow, stopped
/// by a debugger, or dead holds that thread alone
/// (`services/logd/docs/ipc-interface.md` § Output sinks). Its cursor and
/// settings are in the owner's state ([`LogdState::cursors`],
/// [`LogdState::settings`]), which the writer reaches by calls to the owner.
struct Sink
{
    /// The driver, as resolved through devmgr.
    driver: OutputDriver,
    /// The driver's write label without its length: the opcode
    /// (`SERIAL_WRITE_BYTES`, `FB_WRITE_BYTES`).
    op: u64,
    /// The flag of the zero-length barrier write that ends each entry, which
    /// the driver answers once the entry has left the device
    /// (`SERIAL_WRITE_SENT`); 0 for a driver that takes none ([`write_line`]).
    sent: u64,
    /// The driver's colour label (`FB_SET_ATTRS`), which a coloured level tag
    /// is written between two calls of ([`write_coloured`]); 0 for a driver
    /// that takes none.
    attrs: u64,
    /// The sink's name in logd's lines about it.
    what: &'static str,
    /// Which sink it is: its settings' defaults and recipe key.
    kind: SinkKind,
    /// The sink's cursor in [`LogdState::cursors`] and its settings in
    /// [`LogdState::settings`].
    index: usize,
    /// Whether the writer thread runs; a sink whose writer could not be
    /// spawned is absent, and writes nothing.
    writer: AtomicBool,
    /// The writer's Notification, which the owner signals when an entry is
    /// retained after it was told there was nothing to write, and the main
    /// thread once the owner serves ([`WRITER_WAKE`]); 0 while none.
    note: AtomicU64,
    /// The entry the owner copies for the writer, lent for each of its calls.
    lent: internal::Lent<WriterLent>,
    /// When the writer started the entry it is writing, or the wait for the
    /// driver that replaces one whose call failed, on [`elapsed_us`]'s clock;
    /// [`NOT_WRITING`] otherwise ([`Self::holding`]).
    write_started_us: AtomicU64,
    /// How long the writer's last written entry took, in microseconds: the
    /// time per entry of a retry hint.
    entry_us: AtomicU64,
}

/// The bit a writer's Notification is signalled with ([`Sink::note`]).
const WRITER_WAKE: u64 = 1;

/// What a writer lends the owner: the entry it takes, the walk back before an
/// emergency entry, and the entry of the walk it writes. The writer renders
/// from it in place, so no copy of an entry is on its stack.
struct WriterLent
{
    /// The entry the writer takes.
    taken: Taken,
    /// The walk back before an emergency entry.
    walk: Walk,
    /// One entry of the walk, in the settings of [`Self::taken`].
    context: Taken,
}

/// [`Sink::write_started_us`] while the writer writes nothing.
const NOT_WRITING: u64 = u64::MAX;

/// A sink's place in the journal, in the owner thread's state.
#[derive(Clone, Copy, Default)]
struct Cursor
{
    /// The `seq` of the next entry the sink writes or passes: every entry
    /// before it is written, passed, or dropped.
    next: u64,
    /// The entry the sink's writer has copied and is writing, whose eviction
    /// is no drop of the sink's ([`Mark::taken`]).
    taken: Option<u64>,
    /// The `seq` after the last emergency entry the sink moved past: its next
    /// emergency walk looks back no further, so no entry is walked twice.
    walked: u64,
    /// The [`Self::walked`] the emergency entry being written sets once the
    /// sink moves past it ([`Sink::advance`]); an entry a driver lost with
    /// its endpoint is taken, and walked, again for the next driver.
    walk_end: Option<u64>,
    /// Entries the sink has dropped and not yet reported.
    dropped: u64,
    /// Entries the sink has dropped since logd started, which `SINK_LIST`
    /// reports ([`Self::drop_entries`]).
    drops: u64,
    /// A `skip` sink's drop notice the journal holds and the sink has not
    /// reached: its `seq` and the count it names, which later drops are added
    /// to, so the notices do not multiply.
    notice: Option<(u64, u64)>,
}

impl Cursor
{
    /// Start at `next`, owing nothing before it: no drop to report, and no
    /// notice to add to. An entry the writer has taken, and its walk, stay
    /// the writer's to settle ([`Sink::advance`], [`Sink::release_taken`]),
    /// so a walk written meanwhile still moves `walked`.
    const fn start_at(&mut self, next: u64)
    {
        self.next = next;
        self.dropped = 0;
        self.notice = None;
    }

    /// Count `count` more entries the sink dropped, to report and in its
    /// total.
    const fn drop_entries(&mut self, count: u64)
    {
        self.dropped = self.dropped.saturating_add(count);
        self.drops = self.drops.saturating_add(count);
    }
}

/// What a sink's writer does next ([`Sink::next`]).
enum Step
{
    /// Nothing is left above the cursor.
    Idle,
    /// Write the line naming this many dropped entries to the sink's own
    /// output, in these settings, under logd's own slot's instance number:
    /// a `hold` sink's drops, before the next entry it writes.
    Drops(u64, SinkSettings, u32),
    /// Write the entries of the writer's [`Walk`], then the entry of this
    /// `seq`, copied into the writer's [`Taken`].
    Entry(u64),
}

/// An entry the owner copied out of the journal for a writer, to render
/// outside it, with the settings of its sink at the copy.
#[derive(Clone, Copy)]
struct Taken
{
    us: u64,
    level: u64,
    badge: u64,
    record: bool,
    bytes: [u8; ENTRY_MAX_BYTES],
    len: usize,
    /// The sender's name.
    name: [u8; MAX_NAME_LEN],
    name_len: usize,
    /// The profile name of the sender's session, empty for a sender of the
    /// system's origin (`services/logd/docs/sinks.md` § Session origin).
    profile: [u8; PROFILE_NAME_MAX],
    profile_len: usize,
    instance: u32,
    settings: SinkSettings,
    /// Whether the entry is the previous boot's, whose `us` is that boot's
    /// clock: it shows its uptime, never this boot's wall time.
    previous: bool,
    /// The owner the entry was retained under.
    owner: OwnerKey,
}

impl Taken
{
    const fn new() -> Self
    {
        Self {
            us: 0,
            level: 0,
            badge: 0,
            record: false,
            previous: false,
            bytes: [0; ENTRY_MAX_BYTES],
            len: 0,
            name: [0; MAX_NAME_LEN],
            name_len: 0,
            profile: [0; PROFILE_NAME_MAX],
            profile_len: 0,
            owner: OwnerKey::SYSTEM,
            instance: 0,
            settings: SinkKind::Serial.defaults(),
        }
    }

    /// Copy `entry`, to be rendered in `settings` under its sender's label in
    /// `table`: the instance of its name, after its session's profile name
    /// for a sender of a session's origin.
    fn copy(&mut self, entry: &HistoryEntry, table: &SlotTable, settings: SinkSettings)
    {
        let (name, instance) = table.name_of_entry(entry);
        self.profile_len = copy_into(&mut self.profile, table.profile(entry.session));
        self.us = entry.us;
        self.level = entry.level;
        self.badge = entry.badge;
        self.record = matches!(entry.kind, logd_slot_table::EntryKind::Record { .. });
        self.previous = entry.origin == Origin::Previous;
        self.owner = entry.owner;
        self.len = copy_into(&mut self.bytes, &entry.bytes);
        self.name_len = copy_into(&mut self.name, name);
        self.instance = instance;
        self.settings = settings;
    }

    /// Render the entry as its sink's line into `out`, in place of what it
    /// held ([`render_line`]).
    fn render(&self, out: &mut LineBuf) -> Option<Tag>
    {
        out.clear();
        let entry = logd_codec::console::Entry {
            us: self.us,
            wall: if self.previous
            {
                None
            }
            else
            {
                wall_of(self.us)
            },
            level: self.level,
            badge: Some(self.badge),
            name: self.name.get(..self.name_len).unwrap_or_default(),
            instance: self.instance,
            host: HOST.get().map(HostName::as_bytes),
            profile: self
                .profile
                .get(..self.profile_len)
                .filter(|profile| !profile.is_empty()),
            origin: Some(self.owner),
        };
        let bytes = self.bytes.get(..self.len).unwrap_or_default();
        let body = if self.record
        {
            Body::Record(bytes)
        }
        else
        {
            Body::Text(bytes)
        };
        render_line(&self.settings, &entry, body, out)
    }
}

/// The `seq`s of the entries an emergency walk writes before the emergency
/// entry, oldest first (`services/logd/docs/sinks.md` § Device sinks).
#[derive(Clone, Copy)]
struct Walk
{
    seqs: [u64; BACKLOG_MAX as usize],
    len: usize,
}

impl Walk
{
    const fn new() -> Self
    {
        Self {
            seqs: [0; BACKLOG_MAX as usize],
            len: 0,
        }
    }

    /// The walk back from the emergency entry `seq` in `history`: the last
    /// `settings.backlog` entries before it, at or after `walked`, that the
    /// sink in `settings` has not written and writes before it
    /// ([`SinkSettings::walks`]).
    fn collect(&mut self, history: &History, seq: u64, walked: u64, settings: &SinkSettings)
    {
        let backlog = usize::from(settings.backlog).min(self.seqs.len());
        self.len = self.seqs.get_mut(..backlog).map_or(0, |out| {
            history.walk_back(
                seq,
                walked,
                |entry| settings.walks(entry.level, entry.origin),
                out,
            )
        });
    }

    /// The walk's `seq`s, oldest first.
    fn seqs(&self) -> &[u64]
    {
        self.seqs.get(..self.len).unwrap_or_default()
    }
}

/// What a line shows as its message: a text line's bytes or a record's
/// payload.
#[derive(Clone, Copy)]
enum Body<'a>
{
    Text(&'a [u8]),
    Record(&'a [u8]),
}

impl Body<'_>
{
    /// Write the message: a text line's bytes, which hold no `\n` (each ends
    /// a line, [`consume_stream`]), or a record's rendering
    /// (`logd_codec::record::render`).
    fn write(self, out: &mut dyn FnMut(u8))
    {
        match self
        {
            Self::Text(bytes) => bytes.iter().for_each(|&b| out(b)),
            Self::Record(bytes) =>
            {
                // A record is retained only once it decodes.
                if let Ok(record) = Record::decode(bytes)
                {
                    logd_codec::record::render(&record, out);
                }
            }
        }
    }
}

/// Where a line's level tag is and the colours it is drawn in
/// ([`write_coloured`]).
#[derive(Clone, Copy)]
struct Tag
{
    start: usize,
    end: usize,
    colour: logd_codec::level::TagColour,
}

// The default colours a line is drawn in and a tag's colour is reset to are
// the terminal's, so a log line leaves the terminal's colours as it found them.
const _: () = assert!(
    logd_codec::level::DEFAULT_COLOUR.fg == ansi::DEFAULT_FG
        && logd_codec::level::DEFAULT_COLOUR.bg == ansi::DEFAULT_BG
);

/// Render `entry` with message `body` as one line in `settings`' format
/// (`logd_codec::console`, `logd_codec::rfc5424`) into `out`, ending it with
/// `\r\n`. The level tag to colour, when the settings colour it and its
/// colours are not the default ones.
fn render_line(
    settings: &SinkSettings,
    entry: &logd_codec::console::Entry<'_>,
    body: Body<'_>,
    out: &mut LineBuf,
) -> Option<Tag>
{
    let span = match settings.format
    {
        Format::Console => logd_codec::console::write(
            &settings.fields,
            settings.time,
            entry,
            &mut |b| out.push(b),
            |w| {
                body.write(w);
            },
        ),
        Format::Rfc5424 =>
        {
            logd_codec::rfc5424::write(entry, settings.facility, &mut |b| out.push(b), |w| {
                body.write(w);
            });
            None
        }
    };
    out.push(b'\r');
    out.push(b'\n');
    let colour = logd_codec::level::colour(entry.level);
    span.filter(|_| settings.colour == Colour::On && colour != logd_codec::level::DEFAULT_COLOUR)
        .map(|(start, end)| Tag { start, end, colour })
}

/// Copy as much of `src` as fits into `dst`; the bytes copied.
fn copy_into(dst: &mut [u8], src: &[u8]) -> usize
{
    for (d, s) in dst.iter_mut().zip(src)
    {
        *d = *s;
    }
    src.len().min(dst.len())
}

/// [`SINK_STALL_MS`] from now: the end of the halt write.
fn stall_deadline() -> Instant
{
    let now = Instant::now();
    now.checked_add(Duration::from_millis(u64::from(SINK_STALL_MS)))
        .unwrap_or(now)
}

impl Sink
{
    #[expect(
        clippy::large_stack_frames,
        reason = "evaluated at compile time only, to build the SINKS static; no thread runs it"
    )]
    const fn new(
        op: u64,
        sent: u64,
        attrs: u64,
        what: &'static str,
        kind: SinkKind,
        index: usize,
    ) -> Self
    {
        Self {
            driver: OutputDriver::new(),
            op,
            sent,
            attrs,
            what,
            kind,
            index,
            writer: AtomicBool::new(false),
            note: AtomicU64::new(0),
            lent: internal::Lent::new(WriterLent {
                taken: Taken::new(),
                walk: Walk::new(),
                context: Taken::new(),
            }),
            write_started_us: AtomicU64::new(NOT_WRITING),
            entry_us: AtomicU64::new(0),
        }
    }

    /// Whether the sink holds senders, a flush and the kernel reader now, in
    /// `settings`: a `hold` sink not `off` whose class the bootstrap carried,
    /// whose writer runs and is served, and whose current write is not older
    /// than [`SINK_STALL_MS`]. A sink that is stalled, unserved, absent, or
    /// `off` holds nobody.
    fn holding(&self, settings: &SinkSettings) -> bool
    {
        if settings.pace != Pace::Hold
            || settings.level.is_none()
            || self.driver.class() == 0
            || !self.writer.load(Ordering::Acquire)
            || self.driver.cap() == 0
        {
            return false;
        }
        let started = self.write_started_us.load(Ordering::Relaxed);
        !logd_codec::sink::write_overdue((started != NOT_WRITING).then_some(started), elapsed_us())
    }

    /// The sink's state as `SINK_LIST` reports it: unserved while no driver
    /// of its class is resolved, or its class is absent, or its writer does
    /// not run; stalled while its current write is older than
    /// [`SINK_STALL_MS`]; served otherwise.
    fn state(&self) -> u8
    {
        if self.driver.class() == 0
            || !self.writer.load(Ordering::Acquire)
            || self.driver.cap() == 0
        {
            return SINK_UNSERVED;
        }
        let started = self.write_started_us.load(Ordering::Relaxed);
        if logd_codec::sink::write_overdue(
            (started != NOT_WRITING).then_some(started),
            elapsed_us(),
        )
        {
            SINK_STALLED
        }
        else
        {
            SINK_SERVED
        }
    }

    /// The writer's next step from its cursor in the owner's state `st`
    /// ([`Self::step`]), then the sink's mark moved with the cursor, and the
    /// kernel reader woken when the cursor passed entries.
    fn next(&self, st: &mut LogdState, taken: &mut Taken, walk: &mut Walk) -> Step
    {
        let before = st.cursors.get(self.index).map(|c| c.next);
        let step = self.step(st, taken, walk);
        st.sync_marks();
        if st.cursors.get(self.index).map(|c| c.next) != before
        {
            st.progressed();
        }
        step
    }

    /// The writer's next step from its cursor: take the drops the history
    /// counted for the sink, pass the entries it does not show (below its
    /// level, or `relayed` ones it passes), report drops (a `hold` sink's
    /// before the next entry it writes, a `skip` sink's as its notice in the
    /// journal, [`retain_notice`]), and copy the next entry it shows into
    /// `taken`, and for an emergency entry the walk back before it into
    /// `walk`. An `off` sink's cursor follows the newest entry, and it counts
    /// no drops.
    fn step(&self, st: &mut LogdState, taken: &mut Taken, walk: &mut Walk) -> Step
    {
        let LogdState {
            table,
            cursors,
            settings,
            ..
        } = st;
        let (Some(cursor), Some(&settings)) =
            (cursors.get_mut(self.index), settings.get(self.index))
        else
        {
            return Step::Idle;
        };
        if settings.level.is_none()
        {
            cursor.start_at(table.history().next_seq());
            cursor.taken = None;
            cursor.walk_end = None;
            return Step::Idle;
        }
        cursor.drop_entries(table.history_mut().take_evicted(self.index));
        let mut found = None;
        while let Some((seq, entry)) = table.history().entry_from(cursor.next)
        {
            cursor.next = seq;
            if cursor.dropped > 0 && settings.pace == Pace::Hold
            {
                return Step::Drops(
                    core::mem::take(&mut cursor.dropped),
                    settings,
                    table.name_of(LOG_BADGE_LOGD).1,
                );
            }
            if !settings.shows(entry.level, entry.origin)
            {
                cursor.next = seq.saturating_add(1);
                continue;
            }
            taken.copy(entry, table, settings);
            found = Some(seq);
            break;
        }
        let Some(seq) = found
        else
        {
            if cursor.dropped > 0 && settings.pace == Pace::Skip
            {
                retain_notice(self.what, cursor, table);
            }
            return Step::Idle;
        };
        cursor.taken = Some(seq);
        walk.len = 0;
        if level_or_info(taken.level) == LEVEL_EMERGENCY
        {
            walk.collect(table.history(), seq, cursor.walked, &settings);
            cursor.walk_end = Some(seq.saturating_add(1));
        }
        if cursor.dropped > 0
        {
            retain_notice(self.what, cursor, table);
        }
        Step::Entry(seq)
    }

    /// The owner's answer to the writer's [`internal::WRITER_NEXT`]: its next
    /// step, the entry and the walk copied into its lent buffer. A notice the
    /// step retained wakes the other writers and the subscribers; a writer
    /// told there is nothing to write is woken by the next retention.
    fn serve_next(&self, st: &mut LogdState) -> IpcMessage
    {
        let Some(mut lent) = self.lent.owner()
        else
        {
            return IpcMessage::new(internal::NEXT_IDLE);
        };
        let before = st.table.history().next_seq();
        let WriterLent { taken, walk, .. } = &mut *lent;
        let step = if st.open
        {
            self.next(st, taken, walk)
        }
        else
        {
            Step::Idle
        };
        if st.table.history().next_seq() != before
        {
            st.retained();
        }
        match step
        {
            Step::Idle =>
            {
                if let Some(idle) = st.idle.get_mut(self.index)
                {
                    *idle = true;
                }
                IpcMessage::new(internal::NEXT_IDLE)
            }
            Step::Drops(dropped, settings, instance) =>
            {
                taken.settings = settings;
                IpcMessage::builder(internal::NEXT_DROPS)
                    .word(0, dropped)
                    .word(1, u64::from(instance))
                    .build()
            }
            Step::Entry(seq) => IpcMessage::builder(internal::NEXT_ENTRY)
                .word(0, seq)
                .build(),
        }
    }

    /// The owner's answer to the writer's [`internal::WRITER_ENTRY`]: copy
    /// the entry `seq` of a walk into the writer's lent buffer, in the
    /// settings of the entry it took; `false` when the journal no longer
    /// holds it.
    fn copy_entry(&self, st: &LogdState, seq: u64) -> bool
    {
        let Some(mut lent) = self.lent.owner()
        else
        {
            return false;
        };
        let WriterLent { taken, context, .. } = &mut *lent;
        copy_held(st, seq, taken.settings, context)
    }

    /// Move the cursor past entry `seq`, counting it as dropped when the
    /// driver did not take it whole (`wrote`), and move the sink's mark with
    /// it.
    fn advance(&self, st: &mut LogdState, seq: u64, wrote: Wrote)
    {
        if let Some(cursor) = st.cursors.get_mut(self.index)
        {
            cursor.next = cursor.next.max(seq.saturating_add(1));
            cursor.taken = None;
            if let Some(end) = cursor.walk_end.take()
            {
                cursor.walked = cursor.walked.max(end);
            }
            cursor.drop_entries(u64::from(wrote != Wrote::All));
        }
        st.sync_marks();
        st.progressed();
    }

    /// Give up the entry the writer copied, which a driver lost with its
    /// endpoint: the writer takes it again from the journal for the next
    /// driver, and its eviction meanwhile is the sink's drop.
    fn release_taken(&self, st: &mut LogdState)
    {
        if let Some(cursor) = st.cursors.get_mut(self.index)
        {
            cursor.taken = None;
            cursor.walk_end = None;
        }
        st.sync_marks();
    }

    /// The writer thread: wait until the owner serves, then until a driver is
    /// served, have the owner copy each entry above the cursor that the sink
    /// shows, in `seq` order ([`internal::WRITER_NEXT`]), render it outside
    /// the owner, and write it with calls that have no bound
    /// ([`write_line`]), so an entry is written once, when the driver
    /// answers, however long it is stopped. Before an emergency entry it
    /// writes the entries of its walk back ([`Walk`]). A `skip` sink's cursor
    /// starts at most its `backlog` behind the newest entry each time a
    /// driver comes up ([`Self::attach`]). An entry the driver lost with its
    /// endpoint is written again, whole, to the driver resolved next; until
    /// one is, the sink counts as writing it, so it stalls past
    /// [`SINK_STALL_MS`]. It settles each entry it wrote with the call that
    /// asks for its next step ([`internal::WRITER_DONE`]), so an entry costs
    /// it one call to the owner. Told there is nothing to write, it waits on
    /// its Notification, which the next retention signals.
    fn run_writer(&self) -> !
    {
        let ipc_buf = emit_ipc_buf();
        let note = self.note.load(Ordering::Acquire);
        // The start: the main thread's signal once the owner serves.
        let _ = syscall::notification_wait(note);
        let index = self.index as u64;
        let mut out = LineBuf::new();
        let mut held = 0u64;
        // The entry written last, with whether the driver took it whole,
        // which the call that asks for the next step settles.
        let mut settle: Option<(u64, u64)> = None;
        loop
        {
            let cap = self.driver.await_cap();
            if cap != held
            {
                held = cap;
                // The attach settles the entry written last first, so the
                // attach counts no written entry as dropped.
                let (seq, lost) = settle.unwrap_or((0, 0));
                let words = [index, u64::from(settle.is_some()), seq, lost];
                if internal::call_words(internal::WRITER_ATTACH, &words).is_some()
                {
                    settle = None;
                }
            }
            let asked = match settle
            {
                Some((seq, lost)) =>
                {
                    internal::call_words(internal::WRITER_DONE, &[index, seq, lost])
                }
                None => internal::call_words(internal::WRITER_NEXT, &[index]),
            };
            let Some(reply) = asked
            else
            {
                let _ = syscall::notification_wait_timeout(note, u64::from(SINK_STALL_MS));
                continue;
            };
            settle = None;
            match reply.label
            {
                internal::NEXT_DROPS =>
                {
                    let settings = self.lent.lender().taken.settings;
                    let instance = u32::try_from(reply.word(1)).unwrap_or(0);
                    let tag = drop_line(self.what, reply.word(0), &settings, instance, &mut out);
                    let _ = self.write_driver(cap, &out, tag, ipc_buf);
                }
                internal::NEXT_ENTRY =>
                {
                    let seq = reply.word(0);
                    match self.write_taken(cap, &mut out, ipc_buf)
                    {
                        wrote @ (Wrote::All | Wrote::Lost) =>
                        {
                            settle = Some((seq, u64::from(wrote != Wrote::All)));
                        }
                        Wrote::Gone =>
                        {
                            let _ = internal::call_words(internal::WRITER_RELEASE, &[index]);
                            self.write_started_us.store(elapsed_us(), Ordering::Relaxed);
                            self.driver.await_other(cap);
                            self.write_started_us.store(NOT_WRITING, Ordering::Relaxed);
                        }
                    }
                }
                _ =>
                {
                    let _ = syscall::notification_wait(note);
                }
            }
        }
    }

    /// Write the walk back the owner lent with the entry the writer took,
    /// each entry of it the journal still holds ([`Self::ask_entry`]), and
    /// then that entry, rendering each in place in the lent buffer;
    /// `Wrote::Gone` once a write finds the driver gone, which ends the walk.
    fn write_taken(&self, cap: u64, out: &mut LineBuf, ipc_buf: *mut u64) -> Wrote
    {
        let walked = self.lent.lender().walk.seqs().len();
        for at in 0..walked
        {
            let Some(seq) = self.lent.lender().walk.seqs().get(at).copied()
            else
            {
                break;
            };
            if !self.ask_entry(seq)
            {
                continue;
            }
            let tag = self.lent.lender().context.render(out);
            if self.write_driver(cap, out, tag, ipc_buf) == Wrote::Gone
            {
                return Wrote::Gone;
            }
        }
        let tag = self.lent.lender().taken.render(out);
        self.write_driver(cap, out, tag, ipc_buf)
    }

    /// Have the owner copy the entry `seq` of the writer's walk into the lent
    /// buffer ([`internal::WRITER_ENTRY`]); `false` when the journal no longer
    /// holds it.
    fn ask_entry(&self, seq: u64) -> bool
    {
        internal::call_words(internal::WRITER_ENTRY, &[self.index as u64, seq])
            .is_some_and(|reply| reply.label == 1)
    }

    /// A driver came up: a `skip` sink's cursor starts at most its `backlog`
    /// entries before the newest ([`logd_codec::sink::attach_cursor`]), the
    /// entries passed that it shows counted as dropped.
    fn attach(&self, st: &mut LogdState)
    {
        {
            let LogdState {
                table,
                cursors,
                settings,
                ..
            } = &mut *st;
            let (Some(cursor), Some(settings)) =
                (cursors.get_mut(self.index), settings.get(self.index))
            else
            {
                return;
            };
            if settings.pace != Pace::Skip || settings.level.is_none()
            {
                return;
            }
            let next = table.history().next_seq();
            let start =
                logd_codec::sink::attach_cursor(cursor.next, next, u64::from(settings.backlog));
            let passed = table
                .history()
                .between(cursor.next, start)
                .filter(|(_, entry)| settings.shows(entry.level, entry.origin))
                .count();
            cursor.drop_entries(passed as u64);
            cursor.next = cursor.next.max(start);
        }
        st.sync_marks();
    }

    /// The writer's write of `line` to the driver behind `cap`, its level tag
    /// coloured when `tag` says so ([`write_coloured`]), unbounded, timed for
    /// [`Self::holding`] and the retry hint.
    fn write_driver(&self, cap: u64, line: &LineBuf, tag: Option<Tag>, ipc_buf: *mut u64) -> Wrote
    {
        if ipc_buf.is_null()
        {
            return Wrote::Lost;
        }
        let started = elapsed_us();
        self.write_started_us.store(started, Ordering::Relaxed);
        let wrote = self.write_coloured(cap, line.bytes(), tag, ipc_buf, Bound::Unbounded);
        self.write_started_us.store(NOT_WRITING, Ordering::Relaxed);
        if wrote == Wrote::All
        {
            self.entry_us
                .store(elapsed_us().saturating_sub(started), Ordering::Relaxed);
        }
        wrote
    }

    /// Write `bytes`, one line, to the driver behind `cap` ([`write_line`]),
    /// with the level tag `tag` names drawn in its colours on a driver that
    /// takes colour: the bytes before the tag, the colours
    /// ([`Sink::attrs`]), the tag, the default colour, then the rest, so a
    /// terminal's colour is reset by the line
    /// (`services/logd/docs/sinks.md` § Colour). Every call is bounded by
    /// `bound`; the first that does not succeed ends the write.
    fn write_coloured(
        &self,
        cap: u64,
        bytes: &[u8],
        tag: Option<Tag>,
        ipc_buf: *mut u64,
        bound: Bound,
    ) -> Wrote
    {
        let parts = tag.filter(|_| self.attrs != 0).and_then(|tag| {
            Some((
                bytes.get(..tag.start)?,
                bytes.get(tag.start..tag.end)?,
                bytes.get(tag.end..)?,
                tag.colour,
            ))
        });
        let Some((head, text, tail, colour)) = parts
        else
        {
            return write_line(cap, self.op, self.sent, bytes, ipc_buf, bound);
        };
        let attrs = |colour: logd_codec::level::TagColour| {
            let [r, g, b] = ansi::ansi_rgb(colour.fg);
            let [br, bg, bb] = ansi::ansi_rgb(colour.bg);
            [r, g, b, br, bg, bb]
        };
        let steps = [
            write_line(cap, self.op, 0, head, ipc_buf, bound),
            call_step(
                cap,
                self.attrs,
                &attrs(colour),
                ipc_buf,
                bound,
                Step2::Chunk,
            ),
        ];
        if let Some(&failed) = steps.iter().find(|&&w| w != Wrote::All)
        {
            return failed;
        }
        let wrote = write_line(cap, self.op, 0, text, ipc_buf, bound);
        // The default colour is set back whatever became of the tag.
        let reset = call_step(
            cap,
            self.attrs,
            &attrs(logd_codec::level::DEFAULT_COLOUR),
            ipc_buf,
            bound,
            Step2::Chunk,
        );
        if wrote != Wrote::All
        {
            return wrote;
        }
        if reset != Wrote::All
        {
            return reset;
        }
        write_line(cap, self.op, self.sent, tail, ipc_buf, bound)
    }

    /// Write the entries above the cursor from the main thread on its way to
    /// a halt, while it owns the state `st` and no writer has started: every
    /// call ends [`SINK_STALL_MS`] from now, so the halt waits on the sink
    /// for that long at most. An entry the driver did not take whole is passed
    /// and counted as dropped. Nothing is written before the sinks open, or
    /// while no driver is resolved.
    #[expect(
        clippy::significant_drop_tightening,
        reason = "the guard's fields are borrowed for the whole write, which the lint does not see through the destructuring"
    )]
    fn write_halt(&self, st: &mut LogdState)
    {
        let ipc_buf = emit_ipc_buf();
        if ipc_buf.is_null() || self.driver.class() == 0
        {
            return;
        }
        let bound = Bound::By(stall_deadline());
        // No writer reads its buffer before the owner serves, so the halt
        // copies into it.
        let mut lent = self.lent.lender();
        let WriterLent {
            taken,
            walk,
            context,
        } = &mut *lent;
        let mut out = LineBuf::new();
        while bound.next_ms().is_some() && st.open
        {
            let cap = self.driver.cap();
            if cap == 0
            {
                break;
            }
            match self.next(st, taken, walk)
            {
                Step::Idle => break,
                Step::Drops(dropped, settings, instance) =>
                {
                    let tag = drop_line(self.what, dropped, &settings, instance, &mut out);
                    let _ = self.write_coloured(cap, out.bytes(), tag, ipc_buf, bound);
                }
                Step::Entry(seq) =>
                {
                    for &at in walk.seqs()
                    {
                        if copy_held(st, at, taken.settings, context)
                        {
                            let tag = context.render(&mut out);
                            let _ = self.write_coloured(cap, out.bytes(), tag, ipc_buf, bound);
                        }
                    }
                    let tag = taken.render(&mut out);
                    let wrote = self.write_coloured(cap, out.bytes(), tag, ipc_buf, bound);
                    self.advance(st, seq, wrote);
                }
            }
        }
    }
}

/// Copy the entry `seq` the journal of `st` still holds into `context`, in
/// `settings`; `false` when it holds it no more.
fn copy_held(st: &LogdState, seq: u64, settings: SinkSettings, context: &mut Taken) -> bool
{
    match st.table.history().entry_from(seq)
    {
        Some((at, entry)) if at == seq =>
        {
            context.copy(entry, &st.table, settings);
            true
        }
        _ => false,
    }
}

/// Retain a `skip` sink's drops as a notice line of logd's in the journal,
/// so every sink and the history carry the count: add `cursor`'s count to the
/// sink's notice while the journal still holds it ahead of the cursor, and
/// otherwise retain a new one, carrying the count of a notice evicted before
/// the sink reached it (`services/logd/docs/sinks.md` § Drops). The caller
/// wakes the writers and the subscribers.
fn retain_notice(what: &str, cursor: &mut Cursor, table: &mut SlotTable)
{
    let dropped = core::mem::take(&mut cursor.dropped);
    let (pending, total) = match cursor.notice
    {
        Some((seq, count)) if seq >= cursor.next =>
        {
            let held = table
                .history()
                .entry_from(seq)
                .is_some_and(|(at, _)| at == seq);
            (held.then_some(seq), count.saturating_add(dropped))
        }
        _ => (None, dropped),
    };
    let text = logd_codec::sink::drop_text(what, total);
    let seq = if let Some(seq) = pending
    {
        table
            .history_mut()
            .replace_text(seq, text.as_str().as_bytes());
        seq
    }
    else
    {
        let Some((slot, history)) = table.sender_slot(LOG_BADGE_LOGD)
        else
        {
            return;
        };
        history.push_text(
            slot,
            LOG_BADGE_LOGD,
            elapsed_us(),
            LEVEL_NOTICE,
            text.as_str().as_bytes(),
        )
    };
    cursor.notice = Some((seq, total));
}

/// Build in `line` the line naming `dropped` entries sink `what` did not
/// write, as logd's notice under `instance`, its own slot's instance number,
/// stamped now, in the sink's `settings`; its tag to colour
/// (`services/logd/docs/sinks.md` § Drops).
fn drop_line(
    what: &str,
    dropped: u64,
    settings: &SinkSettings,
    instance: u32,
    line: &mut LineBuf,
) -> Option<Tag>
{
    let text = logd_codec::sink::drop_text(what, dropped);
    line.clear();
    let us = elapsed_us();
    let entry = logd_codec::console::Entry {
        us,
        wall: wall_of(us),
        level: LEVEL_NOTICE,
        badge: Some(LOG_BADGE_LOGD),
        name: b"logd",
        instance,
        host: HOST.get().map(HostName::as_bytes),
        profile: None,
        origin: Some(OwnerKey::SYSTEM),
    };
    render_line(settings, &entry, Body::Text(text.as_str().as_bytes()), line)
}

/// The serial driver. Each entry's write ends with a barrier the driver
/// answers once its bytes have left the UART (`SERIAL_WRITE_SENT`,
/// [`write_line`]), so its cursor passes an entry only once the entry is on
/// the wire (`services/logd/docs/sinks.md` § Device sinks). By default a
/// `hold` sink at informational that passes the `relayed` entries
/// init-logd wrote to the UART itself.
static SERIAL: Sink = Sink::new(
    ipc::serial_labels::SERIAL_WRITE_BYTES,
    ipc::serial_labels::SERIAL_WRITE_SENT,
    0,
    "serial",
    SinkKind::Serial,
    0,
);
/// The framebuffer driver, which takes colour (`FB_SET_ATTRS`). By default a
/// `skip` sink at critical that shows `relayed` entries in its backlog. A
/// headless boot runs none, so the sink stays unserved and writes nothing.
static FB: Sink = Sink::new(
    ipc::fb_labels::FB_WRITE_BYTES,
    0,
    ipc::fb_labels::FB_SET_ATTRS,
    "framebuffer",
    SinkKind::Framebuffer,
    1,
);

/// Every device sink, in [`LogdState::cursors`]' order.
static SINKS: [&Sink; MARKS] = [&SERIAL, &FB];

/// Maximum payload bytes per `SERIAL_WRITE_BYTES` or `FB_WRITE_BYTES` (one
/// full IPC data area).
const SERIAL_CHUNK: usize = syscall_abi::MSG_DATA_WORDS_MAX * 8;

/// The calling thread's registered IPC buffer, for the sink calls: the main
/// thread, the owner, the resync helper, the kernel log reader, the wall
/// clock reader and each writer own one, so a call from any thread (the
/// panic sink included) uses its own page (`docs/ipc-design.md`
/// § Multi-threaded servers). Null before the thread has one; the caller then
/// drops the bytes.
fn emit_ipc_buf() -> *mut u64
{
    std::os::seraph::current_ipc_buf()
}

/// The bound, in milliseconds, on logd's driver resolution before its gate
/// opens: every devmgr call of [`resolve_output_drivers`] together. What
/// is left past it is made after the gate ([`OutputDriver::finish`]), so a
/// slow driver pass delays no start of logd's and makes no console driver
/// mandatory. A tuning bound (docs/limits.md).
const DRIVER_RESOLVE_MS: u64 = 1_000;

/// What [`OutputDriver::start`] did: the sink's name, the class watch's
/// Notification (0 for none), and whether a call ran past the start's bound.
#[derive(Clone, Copy)]
struct DriverStart
{
    what: &'static str,
    watch: u64,
    late: bool,
}

/// Register the serial and framebuffer class watches and resolve both
/// drivers ([`OutputDriver::start`]) on the main thread, within
/// [`DRIVER_RESOLVE_MS`] together.
fn resolve_output_drivers(serial_class: u64, fb_class: u64, ipc_buf: *mut u64) -> [DriverStart; 2]
{
    let now = Instant::now();
    let deadline = now
        .checked_add(Duration::from_millis(DRIVER_RESOLVE_MS))
        .unwrap_or(now);
    [
        SERIAL
            .driver
            .start(serial_class, "serial", ipc_buf, deadline),
        FB.driver.start(fb_class, "framebuffer", ipc_buf, deadline),
    ]
}

/// Spawn each sink's writer thread ([`Sink::run_writer`]), with the
/// Notification it waits on, for a sink whose class the bootstrap carried,
/// when logd's threads can call the owner (`internal`). A sink whose writer
/// cannot be spawned is absent.
fn spawn_writers()
{
    let internal = owned(|st| st.internal != 0).unwrap_or(false);
    for sink in SINKS
    {
        if sink.driver.class() == 0 || !internal
        {
            continue;
        }
        let note = std::os::seraph::object_slab_retype(
            std::os::seraph::NOTIFICATION_RETYPE_BYTES,
            |slab| syscall::cap_create_notification(slab).ok(),
        )
        .unwrap_or(0);
        sink.note.store(note, Ordering::Release);
        let spawned = (note != 0)
            .then(|| {
                std::thread::Builder::new().spawn(move || {
                    sink.run_writer();
                })
            })
            .is_some_and(|spawned| spawned.is_ok());
        if spawned
        {
            sink.writer.store(true, Ordering::Release);
        }
        else
        {
            let mut buf = SerialFmt::new();
            let _ = write!(buf, "{} writer start failed", sink.what);
            retain_own(LEVEL_WARN, buf.as_str().as_bytes());
        }
    }
}

/// Open the sinks in the state `st`: from now on their writers write the
/// journal. Called once init-logd has acknowledged the handover release and
/// writes the UART no more, at once on a restart, and on a halt, while the
/// main thread owns the state.
fn open_output(st: &mut LogdState)
{
    st.open = true;
}

/// Start the persistent-store sink on the region of `region` (bootstrap slot
/// 8), past the journal's first `relayed_end` entries ([`pstore::start`]),
/// open the sinks ([`open_output`]), and tell svcmgr through `sink_open` that
/// the console writers are open. Run by the main thread while it owns the
/// state, once no init-logd writes the UART.
fn open_sinks(region: u64, relayed_end: u64, sink_open: u64)
{
    pstore::start(region, relayed_end);
    let _ = owned(open_output);
    signal_step(sink_open, logd_codec::sink_open::CONSOLE_WRITERS_OPEN);
}

/// Tell svcmgr, through its Notification `sink_open` (bootstrap slot 7), that
/// this instance's start reached the step `bit` names
/// (`logd_codec::sink_open`): its owner thread started, its console writers
/// opened, so that no init-logd writes the UART any more and svcmgr may launch
/// the services that write the console through the serial driver
/// (`services/svcmgr/docs/service-definitions.md` § Serial clients), or its
/// gate opened. `0` signals nothing.
fn signal_step(sink_open: u64, bit: u64)
{
    if sink_open == 0
    {
        return;
    }
    let _ = syscall::notification_send(sink_open, bit);
}

/// How long each call of a [`write_line`] may wait for its answer.
#[derive(Clone, Copy)]
enum Bound
{
    /// No bound: the writer's calls. A `STALLED` answer is asked again.
    Unbounded,
    /// Each call for this many milliseconds: the panic sink's calls. A
    /// `STALLED` answer ends the write.
    Each(u32),
    /// Every call ending by this instant: the halt write's calls. A
    /// `STALLED` answer is asked again until then.
    By(Instant),
}

impl Bound
{
    /// The next call's bound in milliseconds (0: none), or `None` once a
    /// [`Bound::By`] instant has passed.
    fn next_ms(self) -> Option<u32>
    {
        match self
        {
            Self::Unbounded => Some(0),
            Self::Each(ms) => Some(ms),
            Self::By(deadline) =>
            {
                let left = deadline.saturating_duration_since(Instant::now());
                // Round up, so a call is never given the unbounded 0.
                let ms = left.as_micros().div_ceil(1000);
                (ms > 0).then(|| u32::try_from(ms).unwrap_or(u32::MAX))
            }
        }
    }

    /// Whether a step the driver answered `STALLED` is asked again.
    const fn repeats(self) -> bool
    {
        !matches!(self, Self::Each(_))
    }
}

/// What a driver did with an entry [`write_line`] wrote to it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Wrote
{
    /// The driver took every byte and, with a barrier, saw them leave the
    /// device: the entry is written.
    All,
    /// The write was given up: a call was refused with anything but
    /// `STALLED`, interrupted after the driver may have taken its bytes, not
    /// answered within its bound, or answered `STALLED` under a bound that
    /// does not ask again. The entry is not written whole, and is counted.
    Lost,
    /// A call failed: the driver's endpoint is gone, and the bytes it took
    /// with it. The entry is written again to the next driver resolved.
    Gone,
}

/// Write `bytes` to the driver behind `cap` with one plain `op` call per
/// [`SERIAL_CHUNK`] bytes, on the calling thread's page `ipc_buf`, each call
/// bounded by `bound`; then, when `sent` is not 0, with one zero-length
/// `op | sent` call, a barrier the driver answers once every byte written
/// before it has left the device. Two steps, so each of the serial driver's
/// `STALLED` answers means one thing: a chunk answered `STALLED` was taken
/// up to the count the answer carries, and the rest is written again; a
/// barrier answered `STALLED` was taken, and is asked again
/// (`services/drivers/serial/README.md` § Label 1). Neither is asked again
/// under [`Bound::Each`].
fn write_line(cap: u64, op: u64, sent: u64, bytes: &[u8], ipc_buf: *mut u64, bound: Bound)
-> Wrote
{
    for chunk in bytes.chunks(SERIAL_CHUNK)
    {
        match call_step(cap, op, chunk, ipc_buf, bound, Step2::Chunk)
        {
            Wrote::All =>
            {}
            other @ (Wrote::Lost | Wrote::Gone) => return other,
        }
    }
    if sent == 0
    {
        return Wrote::All;
    }
    call_step(cap, op | sent, &[], ipc_buf, bound, Step2::Barrier)
}

/// Which step of a [`write_line`] a call is, which decides how an interrupted
/// call is read.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Step2
{
    /// A chunk of the entry's bytes: an interrupted one may have been taken,
    /// so it is not written again.
    Chunk,
    /// The zero-length barrier, which only waits: an interrupted one is asked
    /// again.
    Barrier,
}

/// One step of [`write_line`]: the call of `chunk` with `op`, made again
/// for the bytes the driver did not take while it answers `STALLED` and
/// `bound` repeats, and, for a barrier, while the call is interrupted. A
/// `STALLED` count past the bytes sent is a protocol error: the step is lost.
fn call_step(cap: u64, op: u64, chunk: &[u8], ipc_buf: *mut u64, bound: Bound, step: Step2)
-> Wrote
{
    let mut rest = chunk;
    loop
    {
        let Some(ms) = bound.next_ms()
        else
        {
            return Wrote::Lost;
        };
        match call_chunk(cap, op, rest, ipc_buf, ms)
        {
            Answer::Taken => return Wrote::All,
            Answer::Stalled(taken) =>
            {
                let Some(left) = logd_codec::sink::stalled_rest(rest, taken)
                else
                {
                    return Wrote::Lost;
                };
                if left.is_empty() && step == Step2::Chunk
                {
                    return Wrote::All;
                }
                if !bound.repeats()
                {
                    return Wrote::Lost;
                }
                rest = left;
            }
            Answer::Interrupted if step == Step2::Barrier =>
            {}
            Answer::Refused | Answer::Unanswered | Answer::Interrupted => return Wrote::Lost,
            Answer::Failed => return Wrote::Gone,
        }
    }
}

/// How the driver answered one [`call_chunk`].
#[derive(Clone, Copy, PartialEq, Eq)]
enum Answer
{
    /// Success: the driver took the call's bytes, and for a barrier saw them
    /// leave.
    Taken,
    /// The serial driver's `STALLED`: the transmitter made no progress for its
    /// stall bound, after the driver took the count of the call's bytes it
    /// carries (`data[0]`).
    Stalled(u64),
    /// Any other answer.
    Refused,
    /// No answer within the call's bound (`WouldBlock`): the driver may
    /// still be serving the call.
    Unanswered,
    /// The call was cancelled before its answer (`Interrupted`): the calling
    /// thread was stopped, or the driver received again before it replied,
    /// or its serving thread was freed. The driver may have taken the call's
    /// bytes, so a chunk interrupted is not written again, and its entry is
    /// counted rather than repeated.
    Interrupted,
    /// The call failed otherwise: the driver's endpoint is gone, which for a
    /// resolved driver means devmgr withdrew it.
    Failed,
}

/// One `op` call of `chunk` to the driver behind `cap`, bounded by
/// `timeout_ms` (0: no bound), and how the driver answered it
/// ([`write_line`] says what each answer means of the bytes).
fn call_chunk(cap: u64, op: u64, chunk: &[u8], ipc_buf: *mut u64, timeout_ms: u32) -> Answer
{
    let label = op | ((chunk.len() as u64) << 16);
    let msg = IpcMessage::builder(label).bytes(0, chunk).build();
    // SAFETY: ipc_buf is the calling thread's registered IPC buffer page, on
    // which the thread holds no request: a writer, the main thread's halt
    // write, or the panic sink, which writes after a request was copied out of
    // the page as it was received.
    match unsafe { ipc::ipc_call_timeout(cap, &msg, ipc_buf, timeout_ms) }
    {
        Ok(reply) if reply.label == WRITE_SUCCESS => Answer::Taken,
        Ok(reply) if reply.label == ipc::serial_errors::STALLED => Answer::Stalled(reply.word(0)),
        Ok(_) => Answer::Refused,
        Err(e) if e == syscall_abi::SyscallError::WouldBlock as i64 => Answer::Unanswered,
        Err(e) if e == syscall_abi::SyscallError::Interrupted as i64 => Answer::Interrupted,
        Err(_) => Answer::Failed,
    }
}

/// The answer to a write that the driver took: `SUCCESS` of the serial and
/// the framebuffer driver alike, which both sinks' writes compare against.
const WRITE_SUCCESS: u64 = ipc::serial_errors::SUCCESS;
const _: () = assert!(WRITE_SUCCESS == ipc::fb_errors::SUCCESS);

/// Longest frame of a line: the longer of what the console and the rfc5424
/// formats write around the message, and the line's `\r\n`.
const LINE_FRAME_MAX: usize = if logd_codec::console::FRAME_MAX > logd_codec::rfc5424::HEADER_MAX
{
    logd_codec::console::FRAME_MAX
}
else
{
    logd_codec::rfc5424::HEADER_MAX
} + 2;

/// Bytes of a [`LineBuf`]: the frame of any logd line with its longest
/// message, a rendered record ([`RENDERED_MAX_BYTES`]), which is no shorter
/// than any text line with each of its bytes escaped `\xNN` (four times
/// `LINE_BUF_SIZE`), so no line is cut. Each byte of a record's rendering
/// that either format escapes is a byte of its payload the renderer passed on
/// as it is, so the escaped rendering stays within four bytes per payload byte.
const LINE_OUT_BYTES: usize = LINE_FRAME_MAX + RENDERED_MAX_BYTES;

const _: () = assert!(RENDERED_MAX_BYTES >= 4 * LINE_BUF_SIZE);

/// Fixed-capacity line builder, sized to hold any logd line
/// ([`LINE_OUT_BYTES`]); the serial and framebuffer writes split it into
/// `SERIAL_CHUNK`-byte calls. A push past the capacity is dropped rather
/// than allocated for.
struct LineBuf
{
    buf: [u8; LINE_OUT_BYTES],
    len: usize,
}

impl LineBuf
{
    fn new() -> Self
    {
        Self {
            buf: [0u8; LINE_OUT_BYTES],
            len: 0,
        }
    }

    fn push(&mut self, b: u8)
    {
        if let Some(slot) = self.buf.get_mut(self.len)
        {
            *slot = b;
            // `len` indexed a slot, so it is below the buffer length.
            self.len = self.len.saturating_add(1);
        }
    }

    /// Empty the line, to build the next in its place.
    fn clear(&mut self)
    {
        self.len = 0;
    }

    /// The line as pushed so far.
    fn bytes(&self) -> &[u8]
    {
        self.buf.get(..self.len).unwrap_or_default()
    }
}

/// Panic-output sink registered with std via `set_panic_sink`. Routes
/// logd's own panic / alloc-error / precondition output to the serial
/// driver — never through the log endpoint logd serves. Forwards raw bytes
/// (std frames the panic message) straight to the driver, outside the
/// journal, each call bounded by [`SINK_STALL_MS`], so a stopped driver
/// delays a panicking thread's end by that bound per call rather than for
/// good; drops them while no driver is resolved. Must stay non-allocating
/// and panic-free: it runs from the panic path, and reaches neither the state
/// nor the owner, so a panic on any thread, the owner's included, still
/// reaches the driver. Its calls use the calling thread's own IPC buffer
/// ([`emit_ipc_buf`]), so a panic or allocation failure on any thread never
/// touches another's.
fn panic_to_serial(bytes: &[u8])
{
    let ipc_buf = emit_ipc_buf();
    if ipc_buf.is_null()
    {
        return;
    }
    let cap = SERIAL.driver.cap();
    if cap != 0
    {
        let _ = write_line(
            cap,
            SERIAL.op,
            SERIAL.sent,
            bytes,
            ipc_buf,
            Bound::Each(SINK_STALL_MS),
        );
    }
}

/// Retain `payload` as logd's own informational line, stamped when called,
/// in logd's slot (`LOG_BADGE_LOGD`), so it reaches every sink as a sender's
/// line does. logd's diagnostics take this path in place of `seraph::log!`,
/// which would self-IPC into the endpoint logd serves. A payload longer than
/// `LINE_BUF_SIZE` bytes was cut at a character boundary by its
/// [`SerialFmt`]. Not called inside [`owned`].
fn self_log(payload: &str)
{
    retain_own(LEVEL_INFO, payload.as_bytes());
}

/// Retain the text line `text` at `level` in logd's slot: at once on the
/// thread that owns the state ([`LogdState::retain_own`]), and by a call to
/// the owner on any other ([`internal::OWN_LINE`]), dropped while it cannot
/// be made. Never refused: logd's own lines are not held to a window. Not
/// called inside [`owned`].
fn retain_own(level: u64, text: &[u8])
{
    if owned(|st| st.retain_own(level, text)).is_none()
    {
        internal::own_line(level, text);
    }
}

/// Self-log `payload` on the main thread's way to a halt, before the owner
/// serves: open the sinks, since nothing would later, and write the line and
/// those before it to them ([`Sink::write_halt`]).
fn fatal(payload: &str)
{
    self_log(payload);
    let _ = owned(|st| {
        open_output(st);
        for sink in SINKS
        {
            sink.write_halt(st);
        }
    });
}

/// Stack-buffer `fmt::Write` target for one-shot formatted diagnostics,
/// emitted with `self_log(buf.as_str())`. The 256-byte cap matches
/// `LINE_BUF_SIZE`; over-long formatted output truncates on a character
/// boundary, so the text stays valid UTF-8.
type SerialFmt = logd_codec::BoundedStr<LINE_BUF_SIZE>;

fn elapsed_us() -> u64
{
    syscall::system_info(syscall_abi::SystemInfoType::ElapsedUs as u64).unwrap_or(0)
}
