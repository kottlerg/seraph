// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/host/world.rs

//! A world: a few CPUs, their per-CPU data, and the host threads that stand for
//! the kernel threads.

use super::explore::{CPUS, Explorer, Next, Op};
use crate::sched::thread::ThreadControlBlock;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU64, AtomicUsize, Ordering};
use std::any::Any;
use std::cell::Cell;
use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread::Thread;

thread_local! {
    /// The world this host thread belongs to: the test's own thread names it
    /// too, for the per-CPU statics, but takes no step.
    static WORLD: Cell<Option<&'static World>> = const { Cell::new(None) };
    static ACTOR: Cell<Option<&'static Stage>> = const { Cell::new(None) };
    /// The watcher looks at the state: what it reads is no step.
    static WATCHING: Cell<bool> = const { Cell::new(false) };
}

/// The payload that unwinds a host thread at the end of a run.
struct Over;

/// A kernel thread and what it does.
pub struct Actor
{
    pub tcb: *mut ThreadControlBlock,
    /// The CPU the thread runs on at the start, if it runs.
    pub on: Option<usize>,
    pub program: Box<dyn FnOnce() + Send>,
}

/// What the world keeps of a kernel thread's host thread.
struct Stage
{
    tcb: AtomicPtr<ThreadControlBlock>,
    /// The CPU it runs on, or ran on last.
    cpu: AtomicUsize,
    /// Set for the host thread to go on.
    go: AtomicBool,
    host: Mutex<Option<Thread>>,
}

impl Stage
{
    fn resume(&self)
    {
        self.go.store(true, Ordering::Release);
        if let Some(host) = &*lock(&self.host)
        {
            host.unpark();
        }
    }

    /// Wait for the turn; unwind when the run is over.
    fn await_turn(&self, world: &World)
    {
        while !self.go.swap(false, Ordering::Acquire)
        {
            std::thread::park();
        }
        if world.over.load(Ordering::Acquire)
        {
            resume_unwind(Box::new(Over));
        }
    }
}

/// What a host thread does in one run.
type Part = (&'static Stage, Box<dyn FnOnce() + Send>);

/// A host thread, kept from one run to the next: to start one for each run
/// costs more than the run.
struct Host
{
    thread: Thread,
    parts: Sender<Part>,
    /// It has done its part, and no longer uses the stage.
    done: Receiver<()>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T>
{
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The message of the panic that left `cause`.
fn message_of(cause: &(dyn Any + Send)) -> String
{
    cause
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| cause.downcast_ref::<&str>().map(|s| (*s).to_owned()))
        .unwrap_or_else(|| "a panic with no message".to_owned())
}

/// How a run ended.
#[derive(PartialEq, Eq, Debug)]
pub enum End
{
    /// No CPU has a step left to take.
    Quiet,
    /// The rest of the run repeats another.
    Redundant,
}

/// The state shared by the host threads of one test.
pub struct World
{
    pub cpus: usize,
    explorer: Mutex<Explorer>,
    /// The world's own value of each per-CPU static, by the static's address.
    own: Mutex<HashMap<usize, usize>>,
    /// Which host thread runs on each CPU.
    running: [AtomicPtr<Stage>; CPUS],
    stages: Mutex<Vec<&'static Stage>>,
    hosts: Mutex<Vec<Host>>,
    over: AtomicBool,
    end: Mutex<Option<Result<End, String>>>,
    test: Thread,
    /// The timer ticks each CPU has still to take.
    ticks: [AtomicUsize; CPUS],
    /// The timer ticks each CPU has taken: its clock.
    now: [AtomicU64; CPUS],
    /// The objects of the run, for the report: address, length, name.
    names: Mutex<Vec<(usize, usize, String)>>,
    freed: Mutex<Vec<(usize, usize)>>,
    /// Called before each step of a CPU, with the CPU.
    watch: OnceLock<Box<dyn Fn(usize) + Send + Sync>>,
}

impl World
{
    /// A world of `cpus` CPUs, which this thread enters. It is never freed:
    /// a test makes one, and runs it again and again.
    pub fn enter(cpus: usize) -> &'static Self
    {
        assert!(cpus <= CPUS);
        let world: &'static Self = Box::leak(Box::new(Self {
            cpus,
            explorer: Mutex::default(),
            own: Mutex::default(),
            running: Default::default(),
            stages: Mutex::default(),
            hosts: Mutex::default(),
            over: AtomicBool::new(false),
            end: Mutex::default(),
            test: std::thread::current(),
            ticks: Default::default(),
            now: Default::default(),
            names: Mutex::default(),
            freed: Mutex::default(),
            watch: OnceLock::new(),
        }));
        WORLD.set(Some(world));
        world.begin(&[]);
        world
    }

    /// Start a run: the per-CPU data as the boot leaves it, no object named or
    /// freed, every clock at 0, and `ticks` timer ticks for each CPU to take.
    pub fn begin(&self, ticks: &[usize])
    {
        crate::sched::init_host(u32::try_from(self.cpus).expect("a few CPUs"));
        lock(&self.names).clear();
        lock(&self.freed).clear();
        for cpu in 0..CPUS
        {
            self.now[cpu].store(0, Ordering::Relaxed);
            let left = ticks.get(cpu).copied().unwrap_or(0);
            self.ticks[cpu].store(left, Ordering::Relaxed);
        }
    }

    /// Advance the clock of `cpu`, the caller's, by one of its ticks.
    pub fn take_tick(&self, cpu: usize)
    {
        let _ =
            self.ticks[cpu].try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1));
        self.now[cpu].fetch_add(1, Ordering::Relaxed);
    }

    /// The timer ticks `cpu` has still to take: at least one while its timer
    /// owes an expiry it could not finish.
    pub fn ticks_left(&self, cpu: usize) -> usize
    {
        self.ticks[cpu]
            .load(Ordering::Relaxed)
            .max(usize::from(crate::sched::owes_expiry(cpu)))
    }

    /// The tick `cpu`'s clock shows.
    pub fn now(&self, cpu: usize) -> u64
    {
        self.now[cpu].load(Ordering::Relaxed)
    }

    /// Have `watch` called before each step of a CPU, with the CPU, once every
    /// step before it has had its effect.
    pub fn watch(&self, watch: impl Fn(usize) + Send + Sync + 'static)
    {
        let set = self.watch.set(Box::new(watch));
        assert!(set.is_ok(), "a world has one watcher");
    }

    pub fn explorer(&self) -> MutexGuard<'_, Explorer>
    {
        lock(&self.explorer)
    }

    /// Name the `len` bytes at `object` in a report.
    pub fn name<T>(&self, object: *const T, name: impl Into<String>)
    {
        lock(&self.names).push((object as usize, core::mem::size_of::<T>(), name.into()));
    }

    /// The kernel freed `object`: any later step on it fails the run.
    pub fn free<T>(&self, object: *const T)
    {
        lock(&self.freed).push((object as usize, core::mem::size_of::<T>()));
    }

    pub fn is_freed<T>(&self, object: *const T) -> bool
    {
        let at = object as usize;
        lock(&self.freed)
            .iter()
            .any(|&(base, len)| at >= base && at < base + len)
    }

    fn name_of(&self, address: usize) -> String
    {
        lock(&self.names)
            .iter()
            .find(|&&(base, len, _)| address >= base && address < base + len)
            .map_or_else(
                || format!("{address:#x}"),
                |(base, _, name)| format!("{name}+{:#x}", address - base),
            )
    }

    pub fn idle_has_work(&self, cpu: usize) -> bool
    {
        // SAFETY: the world's schedulers live as long as it does.
        self.ticks_left(cpu) > 0 || unsafe { crate::sched::scheduler_for(cpu) }.has_queued_thread()
    }

    /// Run `actors` to the end of the run, call `check` on the state they
    /// leave, unless the run repeats another, and end their parts.
    pub fn run(&'static self, actors: Vec<Actor>, check: impl FnOnce())
    {
        self.over.store(false, Ordering::Relaxed);
        *lock(&self.end) = None;
        lock(&self.stages).clear();
        let mut hosts = lock(&self.hosts);
        while hosts.len() < actors.len()
        {
            hosts.push(self.start_host());
        }
        for (actor, host) in actors.into_iter().zip(&*hosts)
        {
            let stage: &'static Stage = Box::leak(Box::new(Stage {
                tcb: AtomicPtr::new(actor.tcb),
                cpu: AtomicUsize::new(actor.on.unwrap_or(0)),
                go: AtomicBool::new(false),
                host: Mutex::new(Some(host.thread.clone())),
            }));
            if let Some(cpu) = actor.on
            {
                self.running[cpu].store(core::ptr::from_ref(stage).cast_mut(), Ordering::Relaxed);
            }
            lock(&self.stages).push(stage);
            host.parts
                .send((stage, actor.program))
                .expect("a host thread takes its part");
        }
        // The CPUs start with the same step each, taken by the exploration as
        // any other.
        {
            let mut explorer = self.explorer();
            for cpu in 0..self.cpus
            {
                explorer.set_start(cpu);
            }
            let next = explorer.next(self, 0);
            drop(explorer);
            self.hand_over(next);
        }
        let end = loop
        {
            let ended = lock(&self.end).take();
            if let Some(end) = ended
            {
                break end;
            }
            std::thread::park();
        };
        let end = match end
        {
            Ok(End::Quiet) => catch_unwind(AssertUnwindSafe(check)).map_err(|e| message_of(&*e)),
            Ok(End::Redundant) => Ok(()),
            Err(message) => Err(message),
        };
        self.stop(&hosts);
        drop(hosts);
        if let Err(message) = end
        {
            panic!("{message}\n{}", self.report());
        }
    }

    fn start_host(&'static self) -> Host
    {
        let (parts, taken) = channel::<Part>();
        let (says, done) = channel();
        let host = std::thread::Builder::new()
            .stack_size(512 * 1024)
            .spawn(move || {
                for (stage, program) in taken
                {
                    self.host(stage, program);
                    if says.send(()).is_err()
                    {
                        break;
                    }
                }
            })
            .expect("a host thread starts");
        Host {
            thread: host.thread().clone(),
            parts,
            done,
        }
    }

    fn stop(&self, hosts: &[Host])
    {
        self.over.store(true, Ordering::Release);
        for stage in &*lock(&self.stages)
        {
            stage.resume();
        }
        let stages = std::mem::take(&mut *lock(&self.stages));
        for host in &hosts[..stages.len()]
        {
            host.done.recv().expect("a host thread ends its part");
        }
        for stage in stages
        {
            // SAFETY: the stage was leaked by `run`, and its host thread, the
            // last to use it, has ended its part.
            drop(unsafe { Box::from_raw(core::ptr::from_ref(stage).cast_mut()) });
        }
    }

    fn report(&self) -> String
    {
        self.explorer().trace(|at| self.name_of(at))
    }

    /// The body of a host thread.
    fn host(&'static self, stage: &'static Stage, program: Box<dyn FnOnce() + Send>)
    {
        WORLD.set(Some(self));
        ACTOR.set(Some(stage));
        let result = catch_unwind(AssertUnwindSafe(|| {
            stage.await_turn(self);
            program();
            panic!("a kernel thread returned");
        }));
        if let Err(cause) = result
            && !cause.is::<Over>()
        {
            self.finish(Err(message_of(&*cause)));
        }
    }

    fn finish(&self, end: Result<End, String>)
    {
        *lock(&self.end) = Some(end);
        self.test.unpark();
    }

    /// Let the CPU `next` names go on, or end the run.
    fn hand_over(&self, next: Next)
    {
        match next
        {
            Next::Cpu(cpu) =>
            {
                let stage = self.running[cpu].load(Ordering::Relaxed);
                // SAFETY: a CPU's stage lives until the run is stopped.
                unsafe { (*stage).resume() };
            }
            Next::Quiet => self.finish(Ok(End::Quiet)),
            Next::Redundant => self.finish(Ok(End::Redundant)),
        }
    }
}

/// Give this thread, a test's own, the per-CPU data of a one-CPU world, for a
/// test that explores nothing but runs code that reads it.
pub fn one_cpu()
{
    if WORLD.get().is_none()
    {
        World::enter(1);
    }
}

/// Ask for the step `op` makes, and take it when its turn comes. No step for a
/// thread that is no CPU of a world.
pub fn step(op: impl FnOnce(&mut Explorer, usize) -> Op)
{
    let (Some(world), Some(stage)) = (WORLD.get(), ACTOR.get())
    else
    {
        return;
    };
    let cpu = stage.cpu.load(Ordering::Relaxed);
    if WATCHING.get()
    {
        return;
    }
    if !world.over.load(Ordering::Acquire)
        && let Some(watch) = world.watch.get()
    {
        WATCHING.set(true);
        watch(cpu);
        WATCHING.set(false);
    }
    let next = {
        let mut explorer = world.explorer();
        let op = op(&mut explorer, cpu);
        for object in op.objects()
        {
            assert!(
                !world.is_freed(object as *const u8),
                "cpu{cpu} reached {} after its free",
                world.name_of(object)
            );
        }
        explorer.ask(cpu, op);
        explorer.next(world, cpu)
    };
    if !matches!(next, Next::Cpu(c) if c == cpu)
    {
        world.hand_over(next);
        stage.await_turn(world);
    }
}

pub fn with_explorer<R>(f: impl FnOnce(&mut Explorer) -> R) -> Option<R>
{
    ACTOR.get()?;
    WORLD.get().map(|world| f(&mut world.explorer()))
}

/// The world's own value of `shared`, a static the boot writes once; the
/// static itself in a test with no world.
pub fn own<A>(shared: &A) -> &A
{
    let Some(world) = WORLD.get()
    else
    {
        return shared;
    };
    let at = *lock(&world.own)
        .entry(core::ptr::from_ref(shared) as usize)
        .or_insert_with(|| {
            // SAFETY: the statics so kept are atomics of plain words, whose
            // bytes are a value of their own.
            let value = unsafe { core::ptr::read(shared) };
            Box::into_raw(Box::new(value)) as usize
        });
    // SAFETY: the box above, of this type since the address is the static's, is
    // never freed.
    unsafe { &*(at as *const A) }
}

/// The CPU the calling host thread runs on: 0 with no world.
pub fn current_cpu() -> usize
{
    ACTOR
        .get()
        .map_or(0, |stage| stage.cpu.load(Ordering::Relaxed))
}

/// The tick the calling thread's CPU's clock shows: 0 with no world.
pub fn now() -> u64
{
    WORLD.get().map_or(0, |world| world.now(current_cpu()))
}

/// Give this CPU to the host thread of the kernel thread whose saved state is
/// at `next`, and wait until a CPU switches back to this one.
pub fn switch_to(next: *const crate::arch::current::context::SavedState)
{
    let (Some(world), Some(stage)) = (WORLD.get(), ACTOR.get())
    else
    {
        panic!("a context switch outside a world");
    };
    let cpu = stage.cpu.load(Ordering::Relaxed);
    let to = lock(&world.stages)
        .iter()
        .copied()
        .find(|s| {
            // SAFETY: the TCBs of a run live until it is stopped.
            core::ptr::eq(next, unsafe {
                &raw const (*s.tcb.load(Ordering::Relaxed)).saved_state
            })
        })
        .expect("a switch to a thread of the world");
    to.cpu.store(cpu, Ordering::Relaxed);
    world.running[cpu].store(core::ptr::from_ref(to).cast_mut(), Ordering::Relaxed);
    to.resume();
    stage.await_turn(world);
}
