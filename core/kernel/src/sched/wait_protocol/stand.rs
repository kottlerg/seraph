// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/sched/wait_protocol/stand.rs

//! The kernel's own wait code on the host machine (`crate::host`).
//!
//! A [`Scene`] names a few threads and what each does; [`run`] explores every
//! order of their CPUs' conflicting steps and checks the guarantees of the
//! protocol on the state each run ends in. An [`Act`] makes the calls its
//! system call makes, in the same order, without the capability lookup and the
//! copies from and to user memory.

use super::conform::{Conform, Kinds, ThreadView, View, Waiting};
use super::model::{self, Model, Queue, Run, Wait, short, small};
use crate::cap::cspace::NamedCap;
use crate::cap::slot::{CapTag, Rights};
use crate::cap::slot_header::{HeaderWord, SlotHeader};
use crate::host::{self, Actor, Runs, World};
use crate::ipc::endpoint::{self, CallRendezvous, EndpointState, RecvMiss};
use crate::ipc::event_queue::{self, EventEntry, EventQueueState};
use crate::ipc::notification::{self, NotificationState};
use crate::ipc::source::{Source, SourceHeader};
use crate::ipc::wait_set::{self, WaitSetMember, WaitSetState};
use crate::sched::thread::{
    self, IpcThreadState, PARK_DISPOSITION_NO_RECEIVER, PARK_DISPOSITION_REPLY,
    PARK_DISPOSITION_TIMED_OUT, ParkCancel, TCB_MAGIC, ThreadControlBlock, ThreadState,
};
use crate::sched::turn::Returned;
use crate::sched::{self, IDLE_PRIORITY, ParkCommit, PassedThread, Requeue, WakeHint, WakeLink};
use crate::sync::atomic::AtomicU32;
use crate::syscall::ipc::{CallFinish, finish_call, wake_replied, wake_replied_passing};
use core::mem::MaybeUninit;
use core::sync::atomic::Ordering;
use std::sync::{Mutex, MutexGuard, PoisonError};

type Tcb = *mut ThreadControlBlock;

/// The level of every thread: one of the fair class.
const LEVEL: u8 = 10;

/// The generation of the receive capability's slot, and a handle that names it.
const GENERATION: u32 = 1;
const HANDLE: u64 = syscall::cap_handle_encode(1, GENERATION);

/// The capability's share of an object's reference count.
const CAPABILITY: u32 = 1 << 16;

/// The first idle thread's identifier.
const IDLE: usize = 100;

/// The most threads of a scene.
const THREADS: usize = 4;
const ENTRIES: usize = 4;
const MEMBERS: usize = 3;
const HINTS: usize = 8;

/// An object a thread waits on.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum On
{
    Notification,
    EventQueue,
    WaitSet,
    Endpoint,
}

/// What a thread does in one system call. A `u64` named `for_ticks` bounds the
/// wait, 0 for no bound.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Act
{
    /// Wait for bits of the notification.
    Wait
    {
        for_ticks: u64,
    },
    /// Take the bits already there.
    TryWait,
    /// Send these bits.
    Send(u64),
    /// Take an entry of the event queue, waiting for one.
    Take
    {
        for_ticks: u64,
    },
    /// Post this entry.
    Post(u64),
    /// Wait for a member of the wait set.
    WaitAny
    {
        for_ticks: u64,
    },
    Sleep
    {
        for_ticks: u64,
    },
    /// Call the endpoint, with the caller and the call's number as the label.
    Call
    {
        for_ticks: u64,
    },
    /// Take a call of the endpoint, waiting for one.
    Receive
    {
        for_ticks: u64,
    },
    /// Take a call already there.
    TryReceive,
    /// Answer the call taken last.
    Reply,
    /// Answer the call taken last, and take the next, waiting for one.
    ReplyReceive
    {
        for_ticks: u64,
    },
    /// Post an upcall to this thread.
    Upcall(usize),
    /// Drop this thread's last reference: end it and free it.
    Kill(usize),
    /// Drop the capability to the object.
    Drop(On),
    Yield,
    /// What the model alone does.
    Only(Only),
}

/// The acts whose code the host tests do not run, for the model.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Only
{
    /// A fault, delivered as a call of the endpoint, and made again if its wait
    /// is cancelled.
    Fault,
    /// Change the fault handler of this thread.
    Rebind(usize),
    /// Run user code until held.
    Spin,
    /// The same, and keep every source's lock busy.
    Hog,
    /// Hold the address space of this thread, which has no other.
    Hold(usize),
    /// Release it.
    Release(usize),
    /// Change this thread's priority.
    Reprioritise(usize),
    /// Move this parked receiver from a CPU's slot to the endpoint's queue.
    Evict(usize),
    /// Take an entry already there.
    Poll,
}

impl Act
{
    /// The object whose reference the act takes.
    pub const fn uses(self) -> Option<On>
    {
        match self
        {
            Self::Wait { .. } | Self::TryWait | Self::Send(_) => Some(On::Notification),
            Self::Take { .. } | Self::Post(_) | Self::Only(Only::Poll) => Some(On::EventQueue),
            Self::WaitAny { .. } => Some(On::WaitSet),
            Self::Call { .. }
            | Self::Receive { .. }
            | Self::ReplyReceive { .. }
            | Self::TryReceive
            | Self::Only(Only::Fault) => Some(On::Endpoint),
            Self::Sleep { .. }
            | Self::Reply
            | Self::Upcall(_)
            | Self::Kill(_)
            | Self::Drop(_)
            | Self::Yield
            | Self::Only(_) => None,
        }
    }

    fn is_bounded(self) -> bool
    {
        match self
        {
            Self::Wait { for_ticks }
            | Self::Take { for_ticks }
            | Self::WaitAny { for_ticks }
            | Self::Call { for_ticks }
            | Self::Receive { for_ticks }
            | Self::ReplyReceive { for_ticks } => for_ticks != 0,
            Self::TryWait
            | Self::Send(_)
            | Self::Post(_)
            | Self::Sleep { .. }
            | Self::TryReceive
            | Self::Reply
            | Self::Upcall(_)
            | Self::Kill(_)
            | Self::Drop(_)
            | Self::Yield
            | Self::Only(_) => false,
        }
    }
}

/// How an act ended.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Told
{
    Done,
    Bits(u16),
    Entry(u16),
    Badge(u16),
    /// Received the call with this label.
    Call(u16),
    /// Got the reply with this label.
    Reply(u16),
    TimedOut,
    Interrupted,
    NoReceiver,
    /// Nothing was there to take.
    Empty,
    /// No room was there for the entry.
    Full,
    /// The object was gone.
    Gone,
    /// The handler of the fault let it go.
    Unhandled,
}

/// A thread of a scene.
#[derive(Clone, Copy)]
pub struct Does
{
    pub on: usize,
    pub acts: &'static [Act],
}

/// A few threads, what each does, and the CPUs they do it on.
#[derive(Clone, Copy)]
pub struct Scene
{
    pub cpus: usize,
    /// The timer ticks each CPU takes, each at some point of the run.
    pub ticks: &'static [usize],
    /// The objects in the wait set.
    pub members: &'static [On],
    pub threads: &'static [Does],
    pub runs: Runs,
}

/// An endpoint and the hints that follow it.
#[repr(C)]
struct EndpointSlot
{
    state: EndpointState,
    hints: [crate::sync::atomic::AtomicU8; HINTS],
}

/// What one run works on. It is written anew in place for each run, so that an
/// object keeps its address.
struct Objects
{
    idle: [ThreadControlBlock; 3],
    threads: [ThreadControlBlock; THREADS],
    notification: NotificationState,
    queue: EventQueueState,
    set: WaitSetState,
    endpoint: EndpointSlot,
    /// The capability the receives come through.
    receive: SlotHeader,
    /// The references to each object: its capability's, and one for each
    /// system call that uses it.
    refs: [AtomicU32; 4],
}

/// The arrays the queue and the wait set keep their entries in.
struct Pools
{
    ring: [EventEntry; ENTRIES + 1],
    members: [MaybeUninit<WaitSetMember>; MEMBERS],
    ready: [u16; MEMBERS + 1],
}

/// A scene and the memory its runs use.
pub struct Stand
{
    scene: Scene,
    world: &'static World,
    at: *mut Objects,
    pools: *mut Pools,
    told: Mutex<Vec<Vec<(Act, Told)>>>,
    conform: Mutex<Conform>,
}

// SAFETY: the host threads of a run take turns, and reach the objects through
// the kernel's own locks and atomics.
unsafe impl Sync for Stand {}
// SAFETY: as above.
unsafe impl Send for Stand {}

/// A thread control block as a thread's creation leaves it.
fn block(id: usize, on: usize, state: ThreadState) -> ThreadControlBlock
{
    let idle = id >= IDLE;
    // SAFETY: every field of a TCB is valid when zeroed.
    let mut tcb: ThreadControlBlock = unsafe { core::mem::zeroed() };
    let cpu = u32::try_from(on).expect("a few CPUs");
    tcb.magic = TCB_MAGIC;
    tcb.thread_id = u32::try_from(id).expect("a few threads");
    tcb.priority = core::sync::atomic::AtomicU8::new(if idle { IDLE_PRIORITY } else { LEVEL });
    tcb.slice_remaining = if idle { 0 } else { 8 };
    tcb.state = state;
    tcb.resident_cpu = cpu;
    tcb.cpu_affinity = if idle { cpu } else { sched::AFFINITY_ANY };
    tcb.queued_on.store(-1, Ordering::Relaxed);
    tcb.context_saved = AtomicU32::new(1);
    tcb.sleep_cpu = AtomicU32::new(thread::NO_SLEEP_CPU);
    tcb.fair = sched::run_queue::FairLink::OUT;
    tcb.dispatched.store(true, Ordering::Relaxed);
    // The upcall class needs a handler bound; no test delivers through it.
    tcb.fault_handlers[crate::ipc::fault::CLASS_UPCALL]
        .store(core::ptr::NonNull::dangling().as_ptr(), Ordering::Relaxed);
    tcb
}

impl Stand
{
    fn new(scene: Scene) -> &'static Self
    {
        let at = Box::leak(Box::<Objects>::new_uninit()).as_mut_ptr();
        let pools = Box::into_raw(Box::new(Pools {
            ring: [EventEntry { payload: 0, tag: 0 }; ENTRIES + 1],
            members: [const { MaybeUninit::uninit() }; MEMBERS],
            ready: [0; MEMBERS + 1],
        }));
        let stand: &'static Self = Box::leak(Box::new(Self {
            scene,
            world: World::enter(scene.cpus),
            at,
            pools,
            told: Mutex::default(),
            conform: Mutex::new(Conform::new(Model::of(scene))),
        }));
        stand.world.watch(|cpu| stand.follow(cpu));
        stand
    }

    fn conform(&self) -> MutexGuard<'_, Conform>
    {
        self.conform.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Have the model follow what `cpu` did up to the step it now takes.
    fn follow(&self, cpu: usize)
    {
        let mut conform = self.conform();
        conform.note_ran(cpu);
        if let Some(view) = self.view()
            && let Err(message) = conform.observe(&view)
        {
            drop(conform);
            panic!("{message}");
        }
    }

    /// What shows of the state, unless a CPU is changing it under a lock.
    fn view(&self) -> Option<View>
    {
        let cpus = 0..self.scene.cpus;
        let threads = 0..self.scene.threads.len();
        let live = |t: &usize| !self.world.is_freed(self.tcb(*t));
        let objects = [On::Notification, On::EventQueue, On::WaitSet, On::Endpoint];
        let there = |on: &On| !self.world.is_freed(self.header(*on));
        let quiet = cpus.clone().all(|cpu| {
            // SAFETY: the world's schedulers live as long as it does.
            unsafe { sched::scheduler_for(cpu) }.lock.is_free() && sched::sleep_list_is_free(cpu)
        }) && threads.clone().filter(live).all(|t| {
            // SAFETY: a live thread of the stand.
            unsafe { &(*self.tcb(t)).sched_lock }.is_free()
        }) && objects.iter().filter(|on| there(on)).all(|&on| {
            // SAFETY: a live object of the stand.
            unsafe { &(*self.header(on)).lock }.is_free()
        });
        if !quiet
        {
            return None;
        }
        let mut view = View {
            threads: [ThreadView::FREED; model::THREADS],
            cpus: [(None, 0); model::CPUS],
            objects: objects.map(|on| there(&on).then(|| self.level(on))),
        };
        for cpu in cpus
        {
            // SAFETY: as above.
            let current = unsafe { sched::scheduler_for(cpu) }.current();
            view.cpus[cpu] = (self.number_of(current), small(self.world.now(cpu)));
        }
        for t in threads.filter(live)
        {
            view.threads[t] = self.thread_view(t);
        }
        Some(view)
    }

    /// The scene's number of the thread at `tcb`, none for an idle thread.
    fn number_of(&self, tcb: *const ThreadControlBlock) -> Option<u8>
    {
        (0..self.scene.threads.len())
            .find(|&t| core::ptr::eq(self.tcb(t), tcb))
            .map(small)
    }

    /// The bits, or the entries, there to take.
    fn level(&self, on: On) -> u8
    {
        match on
        {
            // SAFETY: a live object of the stand, whose lock is free.
            On::Notification => small(unsafe { &(*self.notification()).bits }.peek()),
            On::EventQueue =>
            {
                // SAFETY: as above.
                let queue = unsafe { &*self.queue() };
                // SAFETY: the pools are the stand's.
                let ring = unsafe { &(*self.pools).ring };
                (0..queue.count.peek() as usize)
                    .map(|n| ring[(queue.read_idx as usize + n) % ring.len()].payload)
                    .fold(0, |entries, payload| entries | (1 << payload))
            }
            On::WaitSet | On::Endpoint => 0,
        }
    }

    fn thread_view(&self, t: usize) -> ThreadView
    {
        // SAFETY: a live thread of the stand, whose lock is free.
        let tcb = unsafe { &*self.tcb(t) };
        let run = match tcb.state
        {
            ThreadState::Created | ThreadState::Ready => Run::Ready,
            ThreadState::Running => Run::Running,
            ThreadState::Blocked => Run::Blocked,
            ThreadState::Stopped => Run::Stopped,
            ThreadState::Exited => Run::Exited,
        };
        let on = match tcb.ipc_state
        {
            IpcThreadState::None => Wait::None,
            IpcThreadState::BlockedOnNotification => Wait::At(Queue::Notification),
            IpcThreadState::BlockedOnEventQueue => Wait::At(Queue::Events),
            IpcThreadState::BlockedOnWaitSet => Wait::At(Queue::WaitSet),
            IpcThreadState::BlockedOnSend | IpcThreadState::BlockedOnFault => Wait::At(Queue::Send),
            IpcThreadState::BlockedOnRecv => Wait::At(Queue::Receive),
            IpcThreadState::BlockedOnReply =>
            {
                Wait::Reply(self.number_of(tcb.blocked_on_object.cast()))
            }
        };
        // SAFETY: the slot is null or one of the world's, which are never freed.
        let slot = unsafe { tcb.recv_park_slot.as_ref() };
        let linked = !tcb.ipc_wait_queue.load(Ordering::Relaxed).is_null()
            || slot.is_some_and(|slot| slot.holds(tcb));
        let told = self.told.lock().unwrap_or_else(PoisonError::into_inner);
        ThreadView {
            run,
            queued: (tcb.queued_on.load(Ordering::Relaxed) >= 0).then(|| small(tcb.resident_cpu)),
            waits: (run == Run::Blocked).then(|| Waiting {
                on,
                linked,
                deadline: small(tcb.sleep_deadline.peek()),
            }),
            number: small(tcb.park_seq.peek()),
            owes: self.number_of(tcb.reply_tcb.peek()),
            pending: tcb.wake_pending,
            upcall: tcb.upcall_pending.load(Ordering::Relaxed),
            pinned: run != Run::Running && tcb.wake_in_flight.peek() != 0,
            told: (small(told[t].len()), told[t].last().map(|&(_, told)| told)),
        }
    }

    fn tcb(&self, t: usize) -> Tcb
    {
        // SAFETY: the memory holds an `Objects`, and `t` is one of its threads.
        unsafe { &raw mut (*self.at).threads[t] }
    }

    fn idle(&self, cpu: usize) -> Tcb
    {
        // SAFETY: as in tcb.
        unsafe { &raw mut (*self.at).idle[cpu] }
    }

    fn notification(&self) -> *mut NotificationState
    {
        // SAFETY: as in tcb.
        unsafe { &raw mut (*self.at).notification }
    }

    fn queue(&self) -> *mut EventQueueState
    {
        // SAFETY: as in tcb.
        unsafe { &raw mut (*self.at).queue }
    }

    fn set(&self) -> *mut WaitSetState
    {
        // SAFETY: as in tcb.
        unsafe { &raw mut (*self.at).set }
    }

    fn endpoint(&self) -> *mut EndpointState
    {
        // SAFETY: as in tcb. The pointer is the slot's, whose hints follow the
        // state.
        unsafe { (&raw mut (*self.at).endpoint).cast() }
    }

    fn receive_cap(&self) -> &'static SlotHeader
    {
        // SAFETY: the memory is never freed, and the header is an atomic.
        unsafe { &(*self.at).receive }
    }

    fn refs(&self, on: On) -> &'static AtomicU32
    {
        // SAFETY: as above.
        unsafe { &(*self.at).refs[on as usize] }
    }

    /// The object as a member of the wait set.
    fn source(&self, on: On) -> Source
    {
        match on
        {
            On::Notification => Source::of(self.notification()),
            On::EventQueue => Source::of(self.queue()),
            On::Endpoint => Source::of(self.endpoint()),
            On::WaitSet => panic!("a wait set is no member"),
        }
    }

    /// The header of the object `on` names.
    fn header(&self, on: On) -> *mut SourceHeader
    {
        match on
        {
            On::Notification => self.notification().cast(),
            On::EventQueue => self.queue().cast(),
            On::WaitSet => self.set().cast(),
            On::Endpoint => self.endpoint().cast(),
        }
    }

    /// Write the scene's start: the threads that run first on their CPUs, the
    /// others queued, and the objects empty.
    fn set_up(&'static self) -> Vec<Actor>
    {
        let scene = &self.scene;
        self.world.begin(scene.ticks);
        let mut first = [None; 3];
        for (t, does) in scene.threads.iter().enumerate()
        {
            first[does.on].get_or_insert(t);
        }
        self.write_objects(first);
        self.name_objects();
        *self.told.lock().unwrap_or_else(PoisonError::into_inner) =
            vec![Vec::new(); scene.threads.len()];
        self.conform().begin();
        self.actors(first)
    }

    /// Write every object as it is before the run; `first` names the thread
    /// each CPU runs first.
    fn write_objects(&self, first: [Option<usize>; 3])
    {
        // SAFETY: the pools are the stand's, and no run uses them now.
        let pools = unsafe { &mut *self.pools };
        pools.ring = [EventEntry { payload: 0, tag: 0 }; ENTRIES + 1];
        let entries = u32::try_from(ENTRIES).expect("a few entries");
        // SAFETY: the ring has the entries, and the pools outlive the queue.
        let queue = unsafe { EventQueueState::new(entries, pools.ring.as_mut_ptr()) };
        let members = u16::try_from(MEMBERS).expect("a few members");
        // SAFETY: as above, of the members and the ready ring.
        let set = unsafe {
            WaitSetState::new(
                members,
                pools.members.as_mut_ptr().cast(),
                pools.ready.as_mut_ptr(),
            )
        };
        let objects = Objects {
            idle: core::array::from_fn(|cpu| {
                let state = if first[cpu].is_some()
                {
                    ThreadState::Ready
                }
                else
                {
                    ThreadState::Running
                };
                block(IDLE + cpu, cpu, state)
            }),
            threads: core::array::from_fn(|t| match self.scene.threads.get(t)
            {
                Some(does) if first[does.on] == Some(t) => block(t, does.on, ThreadState::Running),
                Some(does) => block(t, does.on, ThreadState::Blocked),
                None => block(t, 0, ThreadState::Created),
            }),
            notification: NotificationState::new(),
            queue,
            set,
            endpoint: EndpointSlot {
                state: EndpointState::new(),
                hints: [const { crate::sync::atomic::AtomicU8::new(0) }; HINTS],
            },
            receive: SlotHeader::new(HeaderWord::occupied(
                CapTag::Endpoint,
                Rights(0xFFFF),
                GENERATION,
            )),
            refs: [const { AtomicU32::new(CAPABILITY) }; 4],
        };
        // SAFETY: the memory is the stand's, and no run uses it now.
        unsafe { self.at.write(objects) };
        // SAFETY: the endpoint was just made.
        unsafe { (*self.endpoint()).note_receiver_filled() };
        self.receive_cap().mark_used();
        for (badge, &on) in (0..).zip(self.scene.members)
        {
            // SAFETY: both objects were just made, and no lock is held.
            unsafe { wait_set::waitset_add(self.set(), self.source(on), badge) }.expect("room");
        }
    }

    /// The CPUs as `first` has them, and the host threads of the run.
    fn actors(&'static self, first: [Option<usize>; 3]) -> Vec<Actor>
    {
        let mut actors = Vec::new();
        for (cpu, first) in first.into_iter().enumerate().take(self.scene.cpus)
        {
            let current = first.map_or(self.idle(cpu), |t| self.tcb(t));
            // SAFETY: the world's schedulers live as long as it does.
            let sched = unsafe { sched::scheduler_for(cpu) };
            sched.set_idle(self.idle(cpu));
            sched.set_current(current);
            sched.set_current_level(first.map_or(IDLE_PRIORITY, |_| LEVEL));
            // SAFETY: the CPU is the world's, and runs nothing yet.
            unsafe { crate::percpu::init_current_thread(cpu, current) };
            actors.push(Actor {
                tcb: self.idle(cpu),
                on: first.is_none().then_some(cpu),
                program: Box::new(move || self.idle_program(cpu)),
            });
        }
        for (t, does) in self.scene.threads.iter().enumerate()
        {
            let runs = first[does.on] == Some(t);
            if !runs
            {
                // SAFETY: the thread is on no queue, and no CPU runs yet.
                unsafe { sched::enqueue_and_wake(self.tcb(t), does.on) };
            }
            actors.push(Actor {
                tcb: self.tcb(t),
                on: runs.then_some(does.on),
                program: Box::new(move || self.program(t)),
            });
        }
        actors
    }

    fn name_objects(&self)
    {
        for cpu in 0..self.scene.cpus
        {
            // SAFETY: the world's schedulers live as long as it does.
            let sched = unsafe { sched::scheduler_for(cpu) };
            self.world
                .name(&raw const sched.lock, format!("cpu{cpu}.lock"));
            self.world
                .name(core::ptr::from_ref(sched), format!("cpu{cpu}.sched"));
            self.world.name(self.idle(cpu), format!("idle{cpu}"));
        }
        for t in 0..self.scene.threads.len()
        {
            let tcb = self.tcb(t);
            macro_rules! field {
                ($name:ident) => {
                    // SAFETY: the TCB is the stand's.
                    let at = unsafe { &raw const (*tcb).$name };
                    self.world.name(at, format!("t{t}.{}", stringify!($name)));
                };
            }
            field!(sched_lock);
            field!(context_saved);
            field!(wake_in_flight);
            field!(expiry_pins);
            field!(reply_tcb);
            field!(sleep_deadline);
            field!(sleep_cpu);
            field!(park_seq);
            field!(park_disposition);
            self.world.name(tcb, format!("t{t}"));
        }
        self.world.name(self.notification(), "notification");
        self.world.name(self.queue(), "queue");
        self.world.name(self.set(), "set");
        self.world
            .name(self.endpoint().cast::<EndpointSlot>(), "endpoint");
        for on in [On::Notification, On::EventQueue, On::WaitSet, On::Endpoint]
        {
            self.world.name(self.refs(on), format!("refs of {on:?}"));
        }
    }

    // ── What the threads do ──────────────────────────────────────────────────

    /// A timer interrupt on this CPU, in user mode or in the idle thread.
    fn tick(&self)
    {
        let cpu = crate::arch::current::cpu::current_cpu() as usize;
        self.world.take_tick(cpu);
        sched::sleep_check_wakeups(cpu);
    }

    fn idle_program(&self, cpu: usize) -> !
    {
        // SAFETY: the world's schedulers live as long as it does.
        let sched = unsafe { sched::scheduler_for(cpu) };
        loop
        {
            host::idle(cpu, &sched.lock);
            let work = sched.has_queued_thread();
            if self.world.ticks_left(cpu) > 0 && (!work || host::choose(2) == 0)
            {
                self.tick();
            }
            else if work
            {
                // SAFETY: the idle thread, holding no lock.
                unsafe { sched::schedule(Requeue::Always) };
            }
        }
    }

    fn program(&self, t: usize)
    {
        let mut answers = None;
        for (n, &act) in self.scene.threads[t].acts.iter().enumerate()
        {
            self.in_user_mode(t);
            let label = ((t as u64 + 1) << 8) | n as u64;
            let told = self.act(t, act, label, &mut answers);
            self.told.lock().unwrap_or_else(PoisonError::into_inner)[t].push((act, told));
        }
        self.in_user_mode(t);
        // SAFETY: the running thread, outside any park, holding no lock.
        let _ = unsafe { sched::exit_current(self.tcb(t), 0) };
        Self::leave();
    }

    /// Give the CPU up for good: the thread has exited.
    fn leave() -> !
    {
        // SAFETY: the running thread, holding no lock.
        unsafe { sched::schedule(Requeue::IfRunnable) };
        panic!("an exited thread ran again");
    }

    /// The thread's time between two system calls: the timer interrupts that
    /// come there, and what a return to user mode looks at.
    fn in_user_mode(&self, t: usize)
    {
        let tcb = self.tcb(t);
        loop
        {
            let cpu = crate::arch::current::cpu::current_cpu() as usize;
            if self.world.ticks_left(cpu) == 0 || host::choose(2) == 0
            {
                break;
            }
            self.tick();
        }
        // SAFETY: the running thread's TCB.
        let lock = unsafe { &(*tcb).sched_lock };
        // SAFETY: paired with the unlock below.
        let saved = unsafe { lock.lock_raw() };
        // SAFETY: the state is read under its lock.
        let state = unsafe { (*tcb).state };
        // SAFETY: paired with the lock above.
        unsafe { lock.unlock_raw(saved) };
        if state == ThreadState::Exited
        {
            Self::leave();
        }
        // SAFETY: the running thread's TCB; no lock is held.
        let _ = unsafe { crate::ipc::upcall::take(tcb, syscall::UPCALL_POINT_SYSCALL) };
    }

    /// Whether the scene drops the object's capability: without that, the
    /// counts change nothing, and are no steps.
    fn drops(&self, on: On) -> bool
    {
        self.scene
            .threads
            .iter()
            .any(|does| does.acts.contains(&Act::Drop(on)))
    }

    /// Take a reference on the object, if its capability is there.
    fn pin(&self, on: On) -> bool
    {
        if !self.drops(on)
        {
            return true;
        }
        let refs = self.refs(on);
        let mut seen = refs.load(Ordering::Acquire);
        while seen & CAPABILITY != 0
        {
            match refs.compare_exchange(seen, seen + 1, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => return true,
                Err(now) => seen = now,
            }
        }
        false
    }

    /// Drop `count` references. True when none is left.
    fn unpin(&self, on: On, count: u32) -> bool
    {
        if !self.drops(on)
        {
            return false;
        }
        self.refs(on).fetch_sub(count, Ordering::AcqRel) == count
    }

    /// Drop `count` references, and end the object with its last.
    fn release(&self, on: On, count: u32)
    {
        if self.unpin(on, count)
        {
            self.end(on);
        }
    }

    /// End and free the object, whose last reference is gone.
    fn end(&self, on: On)
    {
        match on
        {
            On::Notification =>
            {
                // SAFETY: the object's last reference is gone, and no lock is held.
                while unsafe { notification::notification_drop(self.notification()) }
                {
                    crate::cap::object::interrupt_window();
                }
            }
            On::EventQueue =>
            {
                // SAFETY: as above.
                while unsafe { event_queue::event_queue_drop(self.queue()) }
                {
                    crate::cap::object::interrupt_window();
                }
            }
            On::WaitSet =>
            {
                let mut from = 0;
                // SAFETY: as above.
                while unsafe { wait_set::wait_set_drop(self.set(), &mut from) }
                {
                    crate::cap::object::interrupt_window();
                }
            }
            On::Endpoint =>
            {
                // SAFETY: as above.
                unsafe { endpoint::endpoint_drop(self.endpoint()) };
            }
        }
        // SAFETY: the object is not freed yet.
        let lock = unsafe { &(*self.header(on)).lock };
        // SAFETY: the object is drained; no lock is held.
        unsafe { crate::ipc::wait_out_bound_tickets(lock) };
        assert!(
            lock.no_ticket_outstanding(),
            "a ticket is out on the lock of the freed {on:?}"
        );
        match on
        {
            On::Notification => self.world.free(self.notification()),
            On::EventQueue => self.world.free(self.queue()),
            On::WaitSet => self.world.free(self.set()),
            On::Endpoint => self.world.free(self.endpoint().cast::<EndpointSlot>()),
        }
    }

    /// The deadline of a wait of `for_ticks` ticks from now.
    fn deadline(for_ticks: u64) -> u64
    {
        if for_ticks == 0
        {
            0
        }
        else
        {
            crate::arch::current::timer::current_tick() + for_ticks
        }
    }

    /// Wake the thread a post claimed, as each waking system call does.
    fn wake(tcb: Tcb)
    {
        // SAFETY: the claim pins the thread until its wake.
        let cpu = unsafe { sched::select_target_cpu(tcb) };
        // SAFETY: as above; no lock is held.
        unsafe { sched::enqueue_and_wake(tcb, cpu) };
    }

    /// The end of a wait on `on` that found nothing: drop the reference, give
    /// the CPU up, and take what ended the park.
    fn parked(&self, tcb: Tcb, on: On) -> Result<(), Told>
    {
        self.release(on, 1);
        Self::resumed(tcb, None)
    }

    /// Give the CPU up, to the thread `passed` reserved if there is one, and
    /// take what ended the park.
    fn resumed(tcb: Tcb, passed: Option<PassedThread>) -> Result<(), Told>
    {
        if let Some(passed) = passed
        {
            // SAFETY: the reservation of this act's wake, after its park.
            unsafe { sched::schedule_passing(passed) };
        }
        else
        {
            // SAFETY: the running thread, holding no lock.
            unsafe { sched::schedule(Requeue::IfRunnable) };
        }
        // SAFETY: the running thread, after its park.
        match unsafe { thread::consume_park_cancel(tcb) }
        {
            ParkCancel::None => Ok(()),
            ParkCancel::Interrupted => Err(Told::Interrupted),
            ParkCancel::TimedOut => Err(Told::TimedOut),
            ParkCancel::NoReceiver => Err(Told::NoReceiver),
        }
    }

    /// Take the word a waker left the running thread.
    fn word(tcb: Tcb) -> u64
    {
        // SAFETY: the running thread owns its deposit after its park.
        unsafe { core::mem::take(&mut (*tcb).wakeup_value) }
    }

    fn act(&self, t: usize, act: Act, label: u64, answers: &mut Option<u64>) -> Told
    {
        let tcb = self.tcb(t);
        if let Some(on) = act.uses()
            && !self.pin(on)
        {
            return Told::Gone;
        }
        match act
        {
            Act::Wait { for_ticks } => self.wait(tcb, for_ticks),
            Act::TryWait =>
            {
                // SAFETY: the reference taken above keeps the object.
                let bits = unsafe { notification::notification_try_wait(self.notification()) };
                self.release(On::Notification, 1);
                if bits == 0
                {
                    Told::Empty
                }
                else
                {
                    Told::Bits(short(bits))
                }
            }
            Act::Send(bits) =>
            {
                // SAFETY: as above.
                let woken = unsafe { notification::notification_send(self.notification(), bits) };
                woken.into_iter().for_each(Self::wake);
                self.release(On::Notification, 1);
                Told::Done
            }
            Act::Take { for_ticks } => self.take(tcb, for_ticks),
            Act::Post(payload) =>
            {
                // SAFETY: as above.
                let woken = unsafe {
                    event_queue::event_queue_post(self.queue(), EventEntry { payload, tag: 0 })
                };
                let told = if woken.is_ok()
                {
                    Told::Done
                }
                else
                {
                    Told::Full
                };
                woken.into_iter().flatten().for_each(Self::wake);
                self.release(On::EventQueue, 1);
                told
            }
            Act::WaitAny { for_ticks } => self.wait_any(tcb, for_ticks),
            Act::Sleep { for_ticks } => Self::sleep(tcb, for_ticks),
            Act::Call { for_ticks } => self.call(tcb, label, for_ticks),
            Act::Receive { for_ticks } => self.receive(tcb, for_ticks, answers),
            Act::TryReceive =>
            {
                let cap = NamedCap::new(self.receive_cap(), HANDLE);
                // SAFETY: as above; the running thread, holding no lock.
                let got = unsafe { endpoint::endpoint_try_recv(self.endpoint(), cap, tcb) };
                self.release(On::Endpoint, 1);
                Self::received(tcb, got.as_ref().map(|_| ()), answers)
            }
            Act::Reply => Self::reply(tcb, answers),
            Act::ReplyReceive { for_ticks } => self.reply_receive(tcb, for_ticks, answers),
            Act::Upcall(to) =>
            {
                // SAFETY: a scene posts to no thread it kills.
                let posted = unsafe { crate::ipc::upcall::post(self.tcb(to), 1, false) };
                if posted.is_ok()
                {
                    Told::Done
                }
                else
                {
                    Told::Empty
                }
            }
            Act::Kill(to) => self.kill(self.tcb(to)),
            Act::Drop(on) => self.drop_capability(on),
            Act::Yield =>
            {
                // SAFETY: the running thread, holding no lock.
                unsafe { sched::schedule(Requeue::Always) };
                Told::Done
            }
            Act::Only(_) => unreachable!("an act of the model alone"),
        }
    }

    /// `stop_thread` and `free_thread`: end the thread's waits, and free it.
    fn kill(&self, tcb: Tcb) -> Told
    {
        // SAFETY: a scene kills a thread once, and names it nowhere after; no
        // lock is held.
        let ended = unsafe { crate::cap::object::end_dying_waits(tcb) };
        assert!(ended, "a scene kills no thread that kills another");
        // SAFETY: as above.
        unsafe { sched::expiry_pins_wait(tcb) };
        // SAFETY: nothing names the thread any more.
        unsafe { (*tcb).magic = 0 };
        self.world.free(tcb);
        Told::Done
    }

    fn drop_capability(&self, on: On) -> Told
    {
        if on == On::Endpoint
        {
            self.receive_cap().close();
            // SAFETY: the capability's own reference keeps the endpoint.
            let last = unsafe { (*self.endpoint()).note_receiver_released() };
            assert!(last, "the scene has one receive capability");
            // SAFETY: as above; no lock is held.
            unsafe { endpoint::release_waiters(self.endpoint()) };
        }
        self.release(on, CAPABILITY);
        Told::Done
    }

    /// `sys_notification_wait`.
    fn wait(&self, tcb: Tcb, for_ticks: u64) -> Told
    {
        // SAFETY: the running thread, before its park.
        unsafe { thread::open_park_episode(tcb) };
        let deadline = Self::deadline(for_ticks);
        // SAFETY: the reference the act took keeps the object.
        let got = unsafe { notification::notification_wait(self.notification(), tcb, deadline) };
        if let Ok(bits) = got
        {
            self.release(On::Notification, 1);
            return Told::Bits(short(bits));
        }
        match self.parked(tcb, On::Notification)
        {
            Ok(()) => Told::Bits(short(Self::word(tcb))),
            Err(told) =>
            {
                Self::word(tcb);
                told
            }
        }
    }

    /// `sys_event_recv`.
    fn take(&self, tcb: Tcb, for_ticks: u64) -> Told
    {
        // SAFETY: the running thread, before its park.
        unsafe { thread::open_park_episode(tcb) };
        let deadline = Self::deadline(for_ticks);
        // SAFETY: the reference the act took keeps the object.
        let got = unsafe { event_queue::event_queue_recv(self.queue(), tcb, deadline) };
        if let Ok(entry) = got
        {
            self.release(On::EventQueue, 1);
            return Told::Entry(short(entry.payload));
        }
        match self.parked(tcb, On::EventQueue)
        {
            Ok(()) => Told::Entry(short(Self::word(tcb))),
            Err(told) =>
            {
                Self::word(tcb);
                told
            }
        }
    }

    /// `sys_wait_set_wait`.
    fn wait_any(&self, tcb: Tcb, for_ticks: u64) -> Told
    {
        // SAFETY: the running thread, before its park.
        unsafe { thread::open_park_episode(tcb) };
        let deadline = Self::deadline(for_ticks);
        // SAFETY: the reference the act took keeps the object.
        let got = unsafe { wait_set::waitset_wait(self.set(), tcb, deadline) };
        if let Some(badge) = got
        {
            self.release(On::WaitSet, 1);
            return Told::Badge(short(badge));
        }
        match self.parked(tcb, On::WaitSet)
        {
            Ok(()) => Told::Badge(short(Self::word(tcb))),
            Err(told) =>
            {
                Self::word(tcb);
                told
            }
        }
    }

    /// `sys_thread_sleep`.
    fn sleep(tcb: Tcb, for_ticks: u64) -> Told
    {
        // SAFETY: the running thread, before its park.
        unsafe { thread::open_park_episode(tcb) };
        // SAFETY: as above.
        unsafe { sched::arm_sleep_deadline(tcb, Self::deadline(for_ticks)) };
        // SAFETY: as above; no lock is held.
        let commit = unsafe {
            sched::commit_blocked_under_local_lock(tcb, IpcThreadState::None, core::ptr::null_mut())
        };
        if commit != ParkCommit::Committed
        {
            // SAFETY: the thread did not park, so the deadline is its own.
            unsafe { (*tcb).sleep_deadline.store(0, Ordering::Relaxed) };
            if commit == ParkCommit::RefusedWake
            {
                return Told::Done;
            }
            // SAFETY: the running thread, holding no lock.
            unsafe { sched::schedule(Requeue::IfRunnable) };
            return Told::Interrupted;
        }
        // SAFETY: the running thread, whose park committed.
        let _ = unsafe { sched::sleep_list_add(tcb) };
        // SAFETY: the running thread, holding no lock.
        unsafe { sched::schedule(Requeue::IfRunnable) };
        // SAFETY: the running thread, after its park.
        if unsafe { thread::consume_park_interrupted(tcb) }
        {
            Told::Interrupted
        }
        else
        {
            Told::Done
        }
    }

    /// `sys_ipc_call`.
    fn call(&self, tcb: Tcb, label: u64, for_ticks: u64) -> Told
    {
        // SAFETY: the running thread owns its message before the call is
        // published.
        let msg = unsafe { &mut (*tcb).ipc_msg };
        msg.begin(label, 0);
        // SAFETY: the running thread, before its park.
        unsafe { thread::open_park_episode(tcb) };
        #[cfg(debug_assertions)]
        // SAFETY: as above.
        unsafe { &(*tcb).park_episode }.fetch_add(1, Ordering::Relaxed);
        let deadline = Self::deadline(for_ticks);
        // SAFETY: the reference the act took keeps the endpoint; the running
        // thread, holding no lock.
        let got = unsafe {
            endpoint::endpoint_call(
                self.endpoint(),
                tcb,
                IpcThreadState::BlockedOnReply,
                deadline,
            )
        };
        let mut passed = None;
        match got
        {
            CallRendezvous::Bound { server, hint } =>
            {
                // SAFETY: the bind pins the server until this wake.
                let target = unsafe { sched::select_wake_target(server, None, hint) };
                if hint == WakeHint::Sync && target.link == WakeLink::Front
                {
                    // SAFETY: as above; the caller's park committed, and the
                    // reservation goes to finish_call below.
                    passed = unsafe { sched::wake_passing(server, target) };
                }
                else
                {
                    // SAFETY: as above; no lock is held.
                    unsafe { sched::enqueue_and_wake_at(server, target) };
                }
            }
            CallRendezvous::Queued =>
            {}
            CallRendezvous::NoReceiver =>
            {
                self.release(On::Endpoint, 1);
                return Told::NoReceiver;
            }
        }
        // SAFETY: the running thread, holding no lock; the reservation is this
        // call's.
        unsafe { finish_call(&mut Pin(self), passed) };
        // SAFETY: the running thread, after its park.
        let disposition = unsafe { (*tcb).park_disposition.load(Ordering::Acquire) };
        #[cfg(debug_assertions)]
        {
            // SAFETY: as above.
            let parked = unsafe { &(*tcb).park_episode }.load(Ordering::Relaxed);
            // SAFETY: as above.
            let told = unsafe { &(*tcb).deposit_episode }.load(Ordering::Relaxed);
            assert_eq!(parked, told, "a caller resumed with no result");
        }
        match disposition
        {
            // SAFETY: as above; the result was stamped after the message.
            PARK_DISPOSITION_REPLY => Told::Reply(short(unsafe { (*tcb).ipc_msg.label })),
            PARK_DISPOSITION_TIMED_OUT => Told::TimedOut,
            PARK_DISPOSITION_NO_RECEIVER => Told::NoReceiver,
            _ => Told::Interrupted,
        }
    }

    /// `sys_ipc_recv`.
    fn receive(&self, tcb: Tcb, for_ticks: u64, answers: &mut Option<u64>) -> Told
    {
        // SAFETY: the running thread, before its park.
        unsafe { thread::open_park_episode(tcb) };
        let cap = NamedCap::new(self.receive_cap(), HANDLE);
        let deadline = Self::deadline(for_ticks);
        // SAFETY: the reference the act took keeps the endpoint; the running
        // thread, holding no lock.
        let got = unsafe { endpoint::endpoint_recv(self.endpoint(), cap, tcb, deadline) };
        if matches!(got, Err(RecvMiss::NoSender | RecvMiss::ParkRefused))
        {
            *answers = None;
            return match self.parked(tcb, On::Endpoint)
            {
                Ok(()) => Self::received(tcb, Ok(()), answers),
                Err(told) => told,
            };
        }
        self.release(On::Endpoint, 1);
        Self::received(tcb, got.as_ref().map(|_| ()), answers)
    }

    /// What a receive ended with, and the call it owes an answer.
    fn received(tcb: Tcb, got: Result<(), &RecvMiss>, answers: &mut Option<u64>) -> Told
    {
        match got
        {
            Ok(()) =>
            {
                // SAFETY: the running thread's own message.
                let label = unsafe { (*tcb).ipc_msg.label };
                *answers = Some(label);
                Told::Call(short(label))
            }
            Err(RecvMiss::NoReceiver) => Told::NoReceiver,
            Err(RecvMiss::Interrupted) => Told::Interrupted,
            Err(RecvMiss::NoSender | RecvMiss::ParkRefused) => Told::Empty,
        }
    }

    /// The reply of `sys_ipc_reply` to a `SYS_IPC_CALL` caller, up to its wake.
    fn deposit(tcb: Tcb, answers: &mut Option<u64>) -> Option<(Tcb, Returned)>
    {
        // SAFETY: the running thread, holding no lock.
        let caller = unsafe { endpoint::endpoint_reply(tcb) }?;
        let label = answers.take().expect("a bound caller was received");
        // SAFETY: the claim pins the caller, and makes its message this
        // reply's, until the wake.
        let msg = unsafe { &mut (*caller).ipc_msg };
        msg.begin(label, 0);
        // SAFETY: as above, of its result.
        unsafe { thread::stamp_park_deposit(caller, PARK_DISPOSITION_REPLY) };
        // SAFETY: as above; the server is the running thread.
        let returned = unsafe { sched::turn::return_turn(tcb, caller) };
        Some((caller, returned))
    }

    /// Wake the caller of a reply whose server runs on.
    fn wake_caller(tcb: Tcb, caller: Tcb, returned: Returned)
    {
        let hint = sched::fair::reply_hint(returned, || false);
        // SAFETY: the claim pins the caller until this, its only wake.
        if unsafe { wake_replied(caller, tcb, hint) }
        {
            // SAFETY: the running thread, holding no lock.
            unsafe { sched::schedule(Requeue::Always) };
        }
    }

    /// `sys_ipc_reply`.
    fn reply(tcb: Tcb, answers: &mut Option<u64>) -> Told
    {
        let Some((caller, returned)) = Self::deposit(tcb, answers)
        else
        {
            return Told::Empty;
        };
        Self::wake_caller(tcb, caller, returned);
        Told::Done
    }

    /// `sys_ipc_reply_recv`: the caller is woken once the receive has
    /// decided.
    fn reply_receive(&self, tcb: Tcb, for_ticks: u64, answers: &mut Option<u64>) -> Told
    {
        let Some((caller, returned)) = Self::deposit(tcb, answers)
        else
        {
            self.release(On::Endpoint, 1);
            return Told::Empty;
        };
        // SAFETY: the running thread, before its park.
        unsafe { thread::open_park_episode(tcb) };
        let cap = NamedCap::new(self.receive_cap(), HANDLE);
        let deadline = Self::deadline(for_ticks);
        // SAFETY: the reference the act took keeps the endpoint; the running
        // thread, holding no lock.
        let got = unsafe { endpoint::endpoint_recv(self.endpoint(), cap, tcb, deadline) };
        self.release(On::Endpoint, 1);
        let parked = matches!(got, Err(RecvMiss::NoSender));
        let hint = sched::fair::reply_hint(returned, || parked);
        if parked || matches!(got, Err(RecvMiss::ParkRefused))
        {
            let passed = if hint == WakeHint::Sync
            {
                // SAFETY: the claim pins the caller until this, its only wake;
                // the server's park committed.
                unsafe { wake_replied_passing(caller) }
            }
            else
            {
                // SAFETY: as above.
                unsafe { wake_replied(caller, tcb, hint) };
                None
            };
            return match Self::resumed(tcb, passed)
            {
                Ok(()) => Self::received(tcb, Ok(()), answers),
                Err(told) => told,
            };
        }
        Self::wake_caller(tcb, caller, returned);
        Self::received(tcb, got.as_ref().map(|_| ()), answers)
    }
}

/// The endpoint reference a call holds.
struct Pin<'a>(&'a Stand);

impl CallFinish for Pin<'_>
{
    type Passed = PassedThread;
    type LastRef = ();

    unsafe fn release_pin(&mut self) -> Option<()>
    {
        self.0.unpin(On::Endpoint, 1).then_some(())
    }

    unsafe fn link_passed(&mut self, passed: PassedThread)
    {
        // SAFETY: finish_call's contract is link_passed_now's.
        unsafe { sched::link_passed_now(passed) };
    }

    unsafe fn teardown(&mut self, (): ())
    {
        self.0.end(On::Endpoint);
    }

    unsafe fn switch_to(&mut self, passed: PassedThread)
    {
        // SAFETY: finish_call's contract is schedule_passing's.
        unsafe { sched::schedule_passing(passed) };
    }

    unsafe fn schedule(&mut self)
    {
        // SAFETY: finish_call's contract.
        unsafe { sched::schedule(Requeue::IfRunnable) };
    }
}

/// What a run left, and what is wrong with it.
struct End<'a>
{
    stand: &'a Stand,
    told: &'a [Vec<(Act, Told)>],
}

impl End<'_>
{
    fn gone(&self, on: On) -> bool
    {
        self.stand.world.is_freed(self.stand.header(on))
    }

    fn threads(&self) -> impl Iterator<Item = (usize, &'static ThreadControlBlock)> + '_
    {
        (0..self.stand.scene.threads.len())
            .map(|t| (t, self.stand.tcb(t)))
            .filter(|&(_, tcb)| !self.stand.world.is_freed(tcb))
            // SAFETY: the run is over, and the stand's memory is never freed.
            .map(|(t, tcb)| (t, unsafe { &*tcb }))
    }

    /// The threads linked at the object, all of which wait there.
    fn waiters(&self, on: On) -> Vec<Tcb>
    {
        if self.gone(on)
        {
            return Vec::new();
        }
        // SAFETY: the run is over, and the object is live.
        let header = unsafe { &*self.stand.header(on) };
        // SAFETY: as above.
        let head = unsafe { header.waiters.head() };
        let mut linked = Vec::new();
        let mut at = head;
        while !at.is_null() && (linked.is_empty() || !core::ptr::eq(at, head))
        {
            assert!(linked.len() < THREADS, "the queue of {on:?} is broken");
            linked.push(at);
            // SAFETY: a linked thread is one of the stand's.
            let waiter = unsafe { &*at };
            assert_eq!(
                waiter.state,
                ThreadState::Blocked,
                "the queue of {on:?} holds a thread that does not wait"
            );
            assert!(
                core::ptr::eq(waiter.blocked_on_object.cast(), self.stand.header(on)),
                "the queue of {on:?} holds a thread that waits elsewhere"
            );
            at = waiter.ipc_wait_next.unwrap_or_default();
        }
        linked
    }

    /// Every CPU is idle, and every thread has ended, or waits for something
    /// that has not come.
    fn check_threads(&self)
    {
        for cpu in 0..self.stand.scene.cpus
        {
            // SAFETY: the world's schedulers live as long as it does.
            let sched = unsafe { sched::scheduler_for(cpu) };
            let current = sched.current();
            assert!(
                core::ptr::eq(current, self.stand.idle(cpu)),
                "cpu{cpu} is stuck in the kernel"
            );
        }
        for (t, tcb) in self.threads()
        {
            // A caller is pinned for its reply's wake from the binding on.
            let bound = tcb.state == ThreadState::Blocked
                && tcb.ipc_state == IpcThreadState::BlockedOnReply;
            assert_eq!(
                tcb.wake_in_flight.peek(),
                u32::from(bound),
                "t{t}'s wake pin"
            );
            assert_eq!(tcb.expiry_pins.peek(), 0, "t{t} keeps an expiry pin");
            match tcb.state
            {
                ThreadState::Exited => assert_eq!(tcb.ipc_state, IpcThreadState::None),
                ThreadState::Blocked => self.check_wait(t, tcb),
                state @ (ThreadState::Created
                | ThreadState::Ready
                | ThreadState::Running
                | ThreadState::Stopped) =>
                {
                    panic!("t{t} is {state:?}, and no CPU has it")
                }
            }
            let caller = tcb.reply_tcb.peek();
            assert!(
                caller.is_null()
                    || self.threads().any(|(_, c)| {
                        core::ptr::eq(c, caller)
                            && c.state == ThreadState::Blocked
                            && c.ipc_state == IpcThreadState::BlockedOnReply
                    }),
                "t{t} owes a reply to a thread that does not wait for one"
            );
        }
    }

    /// Thread `t` waits at the end of the run: what it waits for has not
    /// come, and finds it when it does.
    fn check_wait(&self, t: usize, tcb: &'static ThreadControlBlock)
    {
        let deadline = tcb.sleep_deadline.peek();
        if deadline != 0
        {
            let cpu = tcb.sleep_cpu.peek() as usize;
            assert!(cpu < self.stand.scene.cpus, "t{t}'s deadline is on no list");
            assert!(
                deadline > self.stand.world.now(cpu),
                "t{t}'s deadline has passed"
            );
        }
        let me = core::ptr::from_ref(tcb).cast_mut();
        let linked_at = |on: On| {
            assert!(!self.gone(on), "t{t} waits on the freed {on:?}");
            assert!(
                self.waiters(on).contains(&me),
                "t{t} is not in the queue of {on:?}"
            );
        };
        let ready = |on: On| {
            // SAFETY: a live source of the stand.
            !self.gone(on) && unsafe { self.stand.source(on).is_ready() }
        };
        match tcb.ipc_state
        {
            IpcThreadState::None => assert_ne!(deadline, 0, "t{t} waits for nothing"),
            IpcThreadState::BlockedOnNotification =>
            {
                linked_at(On::Notification);
                assert!(!ready(On::Notification), "t{t} missed a send");
            }
            IpcThreadState::BlockedOnEventQueue =>
            {
                linked_at(On::EventQueue);
                assert!(!ready(On::EventQueue), "t{t} missed a post");
            }
            IpcThreadState::BlockedOnWaitSet =>
            {
                linked_at(On::WaitSet);
                for &member in self.stand.scene.members
                {
                    assert!(!ready(member), "t{t} missed that {member:?} is ready");
                }
            }
            IpcThreadState::BlockedOnSend | IpcThreadState::BlockedOnFault =>
            {
                linked_at(On::Endpoint);
                assert!(
                    self.threads()
                        .all(|(_, r)| r.ipc_state != IpcThreadState::BlockedOnRecv),
                    "t{t} and a receiver wait for each other"
                );
            }
            IpcThreadState::BlockedOnRecv =>
            {
                assert!(!self.gone(On::Endpoint), "t{t} waits on the freed endpoint");
                assert!(
                    !tcb.recv_park_slot.is_null()
                        || !tcb.ipc_wait_queue.load(Ordering::Relaxed).is_null(),
                    "t{t} is in no receive queue"
                );
                assert!(!ready(On::Endpoint), "t{t} missed a call");
            }
            IpcThreadState::BlockedOnReply => assert!(
                self.threads()
                    .any(|(_, s)| core::ptr::eq(s.reply_tcb.peek(), me)),
                "t{t} waits for a reply that no thread owes"
            ),
        }
    }

    /// Whether some act of the scene satisfies `test`.
    fn scene_has(&self, test: impl Fn(Act) -> bool) -> bool
    {
        self.stand
            .scene
            .threads
            .iter()
            .any(|does| does.acts.iter().any(|&act| test(act)))
    }

    /// Every thread was told what its act can end in, and what was sent went to
    /// one thread, or is still there.
    fn check_told(&self)
    {
        let mut calls = Vec::new();
        let mut bits = 0;
        let mut entries = Vec::new();
        for (t, told) in self.told.iter().enumerate()
        {
            for (n, &(act, told)) in told.iter().enumerate()
            {
                let own = ((short(t) + 1) << 8) | short(n);
                match told
                {
                    Told::Reply(label) => assert_eq!(label, own, "t{t} got another call's reply"),
                    Told::Call(label) =>
                    {
                        assert!(!calls.contains(&label), "call {label:#x} was taken twice");
                        calls.push(label);
                    }
                    Told::Bits(got) =>
                    {
                        assert_ne!(got, 0, "t{t} was woken with no bit");
                        assert_eq!(bits & got, 0, "t{t} got a bit another took");
                        bits |= got;
                    }
                    Told::Entry(got) =>
                    {
                        assert!(!entries.contains(&got), "entry {got} was taken twice");
                        entries.push(got);
                    }
                    Told::TimedOut => assert!(act.is_bounded(), "{act:?} of t{t} timed out"),
                    Told::Interrupted => assert!(
                        // A server an upcall reaches between its receive and
                        // its reply lets its caller go.
                        // An upcall to the caller waits for the call's end.
                        self.scene_has(|a| matches!(a, Act::Upcall(to) if (to == t) != matches!(act, Act::Call { .. }))
                            || matches!(a, Act::Drop(_) | Act::Kill(_))),
                        "{act:?} of t{t} was interrupted by nothing"
                    ),
                    Told::NoReceiver => assert!(
                        self.scene_has(|a| a == Act::Drop(On::Endpoint)),
                        "{act:?} of t{t} found no receiver"
                    ),
                    Told::Gone => assert!(self.scene_has(|a| matches!(a, Act::Drop(_)))),
                    Told::Unhandled => unreachable!("a fault is an act of the model alone"),
                    Told::Badge(_) | Told::Done | Told::Empty | Told::Full =>
                    {}
                }
            }
        }
        if self.scene_has(|a| matches!(a, Act::Kill(_) | Act::Drop(_)))
        {
            return;
        }
        // SAFETY: the run is over, and nothing was freed.
        let left = short(unsafe { &(*self.stand.notification()).bits }.peek());
        assert_eq!(bits & left, 0, "a bit was taken and is still there");
        // SAFETY: as above.
        let queued = unsafe { &(*self.stand.queue()).count }.peek() as usize;
        let mut sent = 0;
        let mut posted = 0;
        for &(act, told) in self.told.iter().flatten()
        {
            if let (Act::Send(bits), Told::Done) = (act, told)
            {
                sent |= short(bits);
            }
            posted += usize::from(matches!((act, told), (Act::Post(_), Told::Done)));
        }
        assert_eq!(sent, bits | left, "a sent bit is lost");
        assert_eq!(posted, entries.len() + queued, "a posted entry is lost");
    }
}

/// Explore `scene`, and return the kinds of step the model took with the
/// kernel, and every distinct set of what the threads were told.
pub fn run(scene: Scene) -> (Kinds, Vec<Vec<Vec<Told>>>)
{
    let stand = Stand::new(scene);
    let mut ends: Vec<Vec<Vec<Told>>> = Vec::new();
    host::explore(stand.world, scene.runs, || {
        let actors = stand.set_up();
        stand.world.run(actors, || {
            let view = stand.view().expect("no lock is held at the end of a run");
            let ended = stand.conform().end(&view);
            if let Err(message) = ended
            {
                panic!("{message}");
            }
            let told =
                core::mem::take(&mut *stand.told.lock().unwrap_or_else(PoisonError::into_inner));
            let end = End { stand, told: &told };
            end.check_threads();
            end.check_told();
            let told: Vec<Vec<Told>> = told
                .iter()
                .map(|t| t.iter().map(|&(_, told)| told).collect())
                .collect();
            if !ends.contains(&told)
            {
                ends.push(told);
            }
        });
    });
    (stand.conform().taken().clone(), ends)
}
