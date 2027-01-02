# Scheduler Internals

The Seraph kernel scheduler is preemptive, priority-based, and SMP-aware, with two scheduling
classes (§ Scheduling Classes): the top levels are scheduled by strict fixed priority (RT), the
lower ones fairly, by weight. Whenever a CPU schedules (block, yield, slice expiry, or idle
wake), it selects the highest-level runnable RT thread, else the next thread of its fair queue. A
wake preempts the running thread of its CPU when the woken thread outranks it (an RT level outranks
a fair one, and a higher RT level a lower one), at that CPU's next return to user mode
(§ Wake Preemption). Otherwise a newly runnable thread waits until the running thread blocks or
yields or its slice expires. Among CPUs of equal load,
placement prefers one whose SMT siblings are idle, so threads spread across physical cores
before they share one (§ SMT Awareness).

The scheduler interacts with two subsystems:

- **IPC** — IPC parks and wakes threads through the scheduler's park, un-commit, wake and
  park-episode primitives and switches only through the scheduler's `schedule()` and
  `schedule_passing`; the scheduler's timer path and
  death notification in turn call into IPC objects (see
  [ipc-internals.md § IPC Scheduling Interaction](ipc-internals.md#ipc-scheduling-interaction))
- **Architecture layer** — context save/restore and the preemption timer are implemented
  by the arch-dispatch surface defined in [arch-interface.md](arch-interface.md)

---

## Scheduling Algorithm

### Priority Levels

There are `NUM_PRIORITY_LEVELS` = 32 priority levels, numbered 0 (lowest) through
31 (highest):

- **Priority 0** — reserved for idle threads (one per CPU; never preempted).
- **Priorities 1–30** — available to userspace. `PRIORITY_MAX` = 30. Levels 1–20 are the fair
  class and levels 21–30 the strict-priority (RT) class (§ Scheduling Classes).
- **Priority 31** — reserved; cannot be requested by userspace.

Threads are created at an explicit priority stated at `SYS_CAP_CREATE_THREAD` time through its
`SchedControl`-cap and priority arguments: with no `SchedControl` (both arguments zero) the thread
is created at the floor (`PRIORITY_MIN` = 1); with a `SchedControl` cap, priority 0 selects the
cap's band floor and a nonzero priority must lie within the cap's `[min, max]` band.
`SYS_THREAD_SET_PRIORITY` changes it afterwards (§ Changing a Thread's Priority); the kernel does
not implement dynamic priority adjustment or aging. Both syscalls' argument and error contracts are
in [syscalls.md](syscalls.md).

The one kernel-assigned exception is init's boot thread, created at
`INIT_PRIORITY` (= 30, the top settable level): init is the root of all
userspace authority and nothing may preempt it.

### Priority Authority

Assigning a priority is capability-gated. A `SchedControl` cap carries a `[min, max]` priority band,
and a call that assigns a priority succeeds only if the requested level lies within it.
`SYS_CAP_CREATE_THREAD` needs such a cap to place a new thread above the floor.
`SYS_THREAD_SET_PRIORITY` always needs one, a lowering and a change of the caller's own level
included, beside a Thread cap with the Control right: the Thread cap selects *which* thread, the
`SchedControl` cap governs *which level*. There is no ambient authority: a process holding no
`SchedControl` (or one whose band excludes the level) cannot set that priority. See
[syscalls.md](syscalls.md) § `SYS_CAP_CREATE_THREAD` and § `SYS_THREAD_SET_PRIORITY` for the band
check and its errors.

The kernel does **not** define a normal/elevated boundary. For authority the numeric
level space is uniform (how a level is scheduled is a separate matter, § Scheduling
Classes); any partition into tiers of authority is userspace policy, expressed by how
`SchedControl` bands are distributed:

- The root `SchedControl` spans `[1, PRIORITY_MAX]`, is created at boot, and is held by init.
- Init derives from it, with `SYS_CAP_DERIVE` over part of the band, the baseline band `[1, 28]`
  (`sched_policy::BASELINE_PRIORITY_MAX` in `shared/ipc`). The root itself never leaves init, so no
  other capability covers `[29, PRIORITY_MAX]`, and init's own boot thread (kernel-placed at
  `INIT_PRIORITY` = 30) is the only occupant above the baseline. The root lives until init's reap,
  whose teardown of init's CSpace releases it, so from then on no process holds authority over `[29,
  PRIORITY_MAX]` (see [process-lifecycle.md § Init
  reap](../../../docs/process-lifecycle.md#init-reap)).
- Every spawned process receives a band through `ProcessInfo.sched_control_cap`. Init hands memmgr
  and procmgr each a copy of the baseline, and procmgr mints every other process's band from its
  copy at create time, `SYS_CAP_DERIVE`-narrowed to the `[1, band_max]` the spawner requested,
  `band_max` being at most `PROCMGR_PRIORITY`, below the baseline's top, and creates the child's
  initial thread at the requested level under its own baseline authority. The per-service level map
  is pure userspace policy — `shared/ipc`'s `sched_policy` module for the
  init/procmgr/devmgr/vfsd-assigned levels, svcmgr `.svc` recipes (`priority = ...` / `sched_max =
  ...`) for supervised services. The mint is specified in [procmgr
  ipc-interface.md](../../../services/procmgr/docs/ipc-interface.md) § Label 1: `CREATE_PROCESS`.

`SchedControl` is the sole authority; see [capability-model.md §
SchedControl](../../../docs/capability-model.md) for the cap shape and delegation. `SYS_CAP_DERIVE`
over part of a band yields a narrower one and leaves the source its own ([syscalls.md](syscalls.md)
§ `SYS_CAP_DERIVE`).

### Scheduling Classes

A level has two meanings. On the authority axis it is what a `SchedControl` band must cover
for a thread to be placed there (§ Priority Authority). On the discipline axis it also says how
the thread is scheduled once it is there, and here the kernel splits the settable levels at
`sched::RT_PRIORITY_MIN` (21) into two classes. That constant is a discipline boundary only: it
grants nothing, and which threads reach the RT levels is decided wholly by how `SchedControl`
bands are distributed. Userspace's level map places core services in the RT class and
applications in the fair one (`shared/ipc`'s `sched_policy`).

- **RT class, levels 21–30.** Strict fixed priority. A ready thread at a higher level always runs
  before one at a lower level, and threads at one level share the CPU round-robin, each with a
  slice of `TIME_SLICE_TICKS`. A thread that never blocks keeps every lower level on its CPU
  from running.
- **Fair class, levels 1–20.** Weighted round-robin. Every fair thread on a CPU is queued on one
  shared FIFO, whatever its level, and the level is its weight: its slice is its level in timer
  ticks (`sched::quantum_ticks`; 1 to 20 ticks). A turn of the queue gives each CPU-bound fair
  thread its level's worth of ticks, so CPU-bound fair threads on one CPU share it in proportion to
  their levels, and, while no RT thread is ready on its CPU, a fair thread linked at the tail of the
  queue waits at most one turn of the queue as it stood at the link before it is due, and then for
  the threads linked at the tail ahead of it, however many threads sit at higher fair levels (§ Run
  Queue Structure, "The due point"). The default spawn level, 10, has the same slice as an RT
  thread. A fair thread's level grants no precedence over another fair thread's. A fair thread that
  a call, a reply or a fault delivery wakes can run ahead of the queue, on the turn of the thread
  that called (§ Service Call Latency), until a thread at the tail is due; a turn moves between the
  threads of a call and is never copied. A thread woken so waits at most one turn of the queue as it
  stood at the wake: whatever turns a fair thread runs on, it leaves for one that a call or a reply
  woke once it has run its own level's worth of ticks (§ Timer-Driven Preemption).

Between the classes, RT always wins. Every scheduling decision takes a ready RT thread before
any fair one, and a running fair thread is preempted for an RT thread queued on its CPU at the
CPU's next return to user mode, as a running RT thread is for a higher RT level
(§ Wake Preemption). The preempted thread goes back to the head of its queue with the rest of
its slice, keeping its turn.

The fair accounting is per CPU: each thread's remaining slice in its TCB, and its place in its
CPU's fair queue. There is no global virtual time to keep in step across CPUs, and a migrated
thread carries its remaining slice with it. The load balancer and wake placement count queued
threads without weighing them (§ Load Balancing), so the proportional share holds between the
threads of one CPU. Across CPUs it holds only as far as the balancer evens out the counts.

Two refinements are not implemented: run-to-block scheduling within an RT level (`SCHED_FIFO`
semantics, a possible flag on the RT class) and CPU-time budgets on `SchedControl`.

### Run Queue Structure

Each CPU has 13 run queues (`NUM_RUN_QUEUES`): one per RT level (21 to the reserved 31), one
that every fair level shares, and one for the idle level. The excerpt below is abridged to the
fields this document discusses; `core/kernel/src/sched/run_queue.rs` holds the full definition:

```rust
pub struct PerCpuScheduler
{
    /// The run queues, indexed by `queue_index` of a level: the idle queue, the fair
    /// queue, then one per RT level. Each is an intrusive FIFO of ready TCBs; owned by `lock`.
    queues: UnsafeCell<[RunQueue; NUM_RUN_QUEUES]>,

    /// Bitmask with one bit set per non-empty run queue.
    /// Allows O(1) selection of the highest non-empty queue.
    non_empty: AtomicU32,

    /// Currently running TCB on this CPU.
    current: AtomicPtr<ThreadControlBlock>,

    /// The idle TCB for this CPU.
    idle: AtomicPtr<ThreadControlBlock>,

    /// Level of `current` as of its dispatch, recorded first under `lock` by the
    /// dispatch that takes it, which `timer_tick` reads for the slice bound and
    /// refill, and a tail link for the running thread's share of a due point.
    current_level: AtomicU8,

    /// The fair ticks `current` has run since the threads queued here last went ahead of
    /// it, owned by `lock` (§ Run Queue Structure, "The count of ticks run").
    current_ran: AtomicU8,

    /// The `non_empty` bits of the queues above `current_level`'s, stored with it
    /// by every record but the dispatch's first under `lock`, which `outranked`
    /// ANDs with `non_empty` for the wake preemption.
    outranking: AtomicU32,

    /// Lock protecting the run queues. Held briefly during enqueue/dequeue.
    pub lock: Spinlock,

    /// Run-queue load counter (the linked threads, the idle thread included while linked);
    /// read via current_load() by the load balancer and select_target_cpu.
    load: AtomicU32,

    /// This CPU's backlog episode under `lock`: advanced by the `link` that refills
    /// queues holding no thread but the idle thread, unless a removal emptied them,
    /// which makes it odd for that link to restore (§ Load Balancing, "Idle push").
    backlog_episode: AtomicU32,

    /// The episode this CPU's previous tick found, if any.
    tick_backlog: AtomicU32,

    /// Whether this CPU is in the idle-CPU set, so it writes the shared set only when
    /// that changes.
    in_idle_set: AtomicBool,

    /// Whether this CPU's tick is stopped (§ The Stopped Tick).
    tick_stopped: AtomicBool,

    /// Where the idle push starts its scan of the idle-CPU set (§ Load Balancing,
    /// "Scan windows").
    idle_push_cursor: AtomicUsize,

    /// The thread a home pass, a pull that keeps a pass, or a tick that finds a tail
    /// thread due, or a passed one waiting past the running thread's quantum, asks
    /// this CPU to displace, or null: `current` as the link or the tick found it
    /// under `lock`, cleared under `lock` when `schedule()` selects another thread,
    /// or the same one from a link that paid the request (§ Wake Preemption).
    displace: AtomicPtr<ThreadControlBlock>,

    /// The fair clock: the ticks that found a fair thread running on this CPU, by
    /// which the due points of its queued fair threads are counted; owned by `lock`.
    fair_clock: AtomicU64,

    /// The thread the last dispatch took from the fair queue's tail, or null: written
    /// by every dispatch under `lock`, and cleared where a thread becomes `current` with
    /// no dequeue, so it names `current` exactly when `current` was taken from the tail,
    /// whatever its level since. A hand-back returns the thread there.
    tail_pick: AtomicPtr<ThreadControlBlock>,

    /// Whether the thread `tail_pick` names was raised since its dispatch: set under
    /// `lock` by the raise, on any CPU (`end_tail_exemption`), and cleared by the next
    /// dispatch from the tail. A due tail thread displaces a raised one.
    pick_raised: AtomicBool,
}

struct RunQueue
{
    head: Option<*mut ThreadControlBlock>,
    tail: Option<*mut ThreadControlBlock>,
    /// The last TCB of the passes, `None` when there is none.
    passes_end: Option<*mut ThreadControlBlock>,
    /// The last TCB of the front segment, `None` when the segment is empty.
    front: Option<*mut ThreadControlBlock>,
    /// The sum of the quanta of the fair queue's threads: one turn of the queue.
    queued_quanta: u32,
    /// The due points of the threads that gave way, and those of the tail.
    gave_way: DueChain,
    at_tail: DueChain,
}

/// The least due point of a part of the queue: its first and its last thread, the
/// first holding the least.
struct DueChain
{
    first: ChainLink,
    last: ChainLink,
}
```

The queue index of a level (`queue_index`) is monotone in the level, so the highest non-empty queue
is the highest RT level with a ready thread, else the fair queue. The `non_empty` bitmask enables
O(1) selection of it: `31 - non_empty.leading_zeros()` (`PerCpuScheduler::dequeue_highest`), the
same expression on both architectures. Enqueue sets the queue's bit; dequeue clears it if the queue
becomes empty. Bit 31 (`STOP_QUEUE`), above every queue's, is a stop request
([cpu-stop.md](cpu-stop.md) § The stop): while it is set, the dispatch takes the idle thread
whatever is queued, the running thread is outranked whatever its level (§ Wake Preemption), the
CPU's idle loop finds work and does not wait, and no push or pull moves a thread there. The load
balancer's scan (`find_runnable`) reports the level a thread is linked at, for a fair thread the
level the fair queue counted it at, so the balancer's unlink resolves to that queue and its link on
the destination counts the thread at the same quantum.

The fair queue has three parts, one behind the other, each a FIFO:

- *the passes*: the threads that calls, replies and fault deliveries passed (§ Thread Assignment),
  and those that left the CPU while they ran on a caller's turn;
- *the threads that gave way*: those that left the CPU, for a passed or a due thread or for RT work,
  on a turn of their own;
- *the tail*: every other thread, from an expiry, a yield, a wake that is no pass, or a move from
  another level or another CPU.

The first two are the front segment, which `front` ends. A pass links last of the passes
(`PerCpuScheduler::enqueue_woken` with `WakeLink::Front`), ahead of the threads that gave way and of
the tail, so that a call goes ahead of work its caller's service interrupted. A thread an outranking
one preempts returns to the head (`enqueue_at_head`): on a caller's turn as the first of the passes,
on its own as the first of those that gave way, or, when a pass waits there already, as the first of
the passes, since the queue is a FIFO and the thread had begun its turn before them. A dequeue takes
the head, but for a due thread at the tail (below). While the CPU runs a fair thread or its idle
thread and queues no RT thread, the segment's threads run there when the running thread blocks,
yields or its slice ends, so a scan for a thread to move away (`find_runnable`, for the load
balancer's pulls and the RT push) skips the segment for a puller with work of its own, behind which
a moved thread would wait, and reads it after every other queued thread for a puller with none
(`has_no_work` under its lock), where a moved thread runs at once. While RT work runs or waits on
the CPU (its effective rank is above the fair level's), a thread in the segment waits behind it, and
a pull may take it, which keeps its pass on the puller (§ Load Balancing).

A home pass (§ Thread Assignment) links among the passes as a pass does. The fair thread that leaves
for a passed or a due thread (§ Wake Preemption) links into the segment
(`PerCpuScheduler::enqueue_displaced`), last of the passes when it ran on a caller's turn, and last
of the threads that gave way when it ran on its own. Either way it keeps the turn it began ahead of
the tail, as a preempted thread does.

**The due point.** A pass goes ahead of every thread linked at the tail, and passes can follow each
other without end: a server whose callers call it in a loop is passed again at each reply, and its
callers at each call, so the passes can refill before they empty. A thread that passes go ahead of,
one linked at the tail or one that gave way, is therefore given a due point, after which they no
longer do. A passed thread has none, since no later link goes ahead of it. Each CPU counts a fair
clock (`fair_clock`): the ticks of its timer that found a fair thread other than its idle thread
running there (`PerCpuScheduler::fair_tick`), whose ticks between two of its own calls a thread
reads for its CPU with `SYS_SYSTEM_INFO(FairTicks)` ([syscalls.md](syscalls.md)). A thread linked at
the tail or among those that gave way is due once the clock has passed its link by one turn of the
queue as it stood then: the quanta of every thread queued there (`queued_quanta`, each counted at
its level's quantum) and that of the fair thread running there, when that is another thread, at the
level the CPU records for it (`current_level`, § Time Slice Policy). The dispatch that takes a
thread records its level under the CPU's lock, before `schedule()` names it current and releases
that lock: the level the queue counted it at, its RT queue's, or a pass's level where the dispatch
switches to the passed thread without a dequeue. A link another CPU makes before the dispatch's flip
therefore counts the thread the dispatch took, and the flip records its level again.

A thread that gave way and is due counts as one of the passes from the next pass on, which links
behind it (`RunQueue::enqueue_pass`): it began its turn before the threads at the tail were linked
there or came ahead of them, so it needs no more than its place back. While a thread at the tail is
due:

- a dispatch takes the first thread behind the segment instead of the head (`dequeue_highest`);
- no pass is switched to directly (`pass_runs_next`, § Thread Assignment): it links into the
  segment;
- each tick displaces the running fair thread into the segment, keeping its turn and the rest of its
  slice (§ Timer-Driven Preemption), unless a dispatch took it from the tail (`tail_pick`) and it
  ran the tick on a turn or slice of its own, which its slice bounds at the level the threads behind
  it counted; a thread passed ahead of the tail, one whose tick was charged to a caller's turn
  (`TickCharge::Callers`), which no slice of its own bounds, and one raised since the dispatch
  (`pick_raised`), which the threads behind it counted at its lower level (§ Changing a Thread's
  Priority), are displaced. The last tick of a caller's turn displaces as the others do: a server
  whose callers each lend it one tick runs one of their turns out at every tick.

**The count of ticks run.** A thread that serves callers runs on their turns, which its slice does
not bound, so a server that finds a request queued at each reply could run on past any quantum. Each
thread therefore counts the fair ticks it has run, on whatever turns (`fair_tick`), and at the tick
that finds the count at its level's quantum with a passed thread waiting, or one that gave way and
is due, it leaves for that thread as it leaves for a due tail thread. The count starts again when
the thread links at the tail, as a pass, or by a displacement, and at a direct switch: from there on
the threads queued before it go ahead of it. It is kept where the thread goes back to the head,
preempted by RT work, handed back before it ran, or woken home before its CPU left it, since it then
runs on ahead of the threads that already waited for it: a server that RT work preempts at every
tick leaves after its quantum all the same. Only the fair class counts: a dispatch from an RT queue
starts the count again too.

The count has one owner at a time. While the thread runs, it is its CPU's (`current_ran`), and the
tick counts there; while the thread is queued, it is in its `FairLink` (`ran`), which the lock of
the CPU that queues it owns. A link that keeps the count saves it from the first to the second, and
a dispatch loads it back. A thread can be queued on one CPU while another still names it current
([scheduling-internals.md](scheduling-internals.md) § ThreadState Transitions, "Hard-affinity wake
in the voluntary-block window"): a tick on the second counts for that CPU alone, and the thread's
place on the first starts at 0. A tick that finds its current thread woken and queued at the head of
its own CPU's fair queue, where it runs on, adds to the count saved there as well.

Due points do not rise along the tail: a thread linked behind another is due first when the queue
held less at its link, as when it emptied between the two links. The tail is due when the least due
point of its threads has passed, and its threads then run in their order, the earlier ones first, so
the one that holds the least due point waits for the threads ahead of it, which were queued at its
link and so are counted in its turn. The CPU keeps the least due point of each part exactly, at a
constant cost per operation amortized, in that part's due chain (`DueChain`, linked through each
thread's `FairLink`): the threads of the part that no thread behind them there is due as early as,
in their order, so that their due points rise from the first to the last, and the first holds the
least. A link last in the part drops from the end of the chain every thread due no earlier than the
one it links, which leaves the queue before it, and appends that one. A dispatch from the part takes
its thread out of the chain when it leads it. A thread taken from the tail that a deferred dispatch
hands back before it runs (§ Wake Preemption) returns to where it stood, first at the tail, with its
due point (`PerCpuScheduler::enqueue_handed_back`): first in the chain when it is due before the
chain's first, and outside it otherwise, the first then holding it due as early. One whose level
changed in between links at the tail of its new level's queue instead, as the change moves a queued
thread. A thread that gave way is never handed back: its own CPU linked it as it left, and saved its
registers before the next dispatch. A removal out of order (a pull, a hold, a change of level or of
affinity) of a chain thread passes its due point and its place in the chain to the thread of its
part right ahead of it when that thread is outside the chain, a thread the removed one had dropped:
the threads it held due stay due as early, and the chain's first stays the least due point of the
part.

**The bound.** Three waits are bounded, each in fair ticks of the CPU, to which the RT work there
adds its own time. The bounds are reasoned from the rules above, and the model of § The Fair Class
as One Model checks them after every tick of its runs; no tool proves them. Let F be the turn of the
queue as it stands at the link: the quanta of the threads queued there and of the fair thread
running there.

*A thread Y at the tail.* Its due point is C + F, C being the clock at its link. Until the clock
passes C + F, Y waits at most F + 1 ticks. From that tick on the tail is due: the tick displaces a
running thread that was passed or runs on a caller's turn, and every dispatch takes the tail's first
thread until Y has run. The threads at the tail ahead of Y were queued at its link, since a tail
link puts a thread behind every thread at the tail and a hand-back returns a thread taken from ahead
of Y to where it stood, so each is counted in F, and each runs ahead of Y at most once: for the rest
of its slice, or, on a caller's turn, until the next tick displaces it into the segment. So Y runs
within 2F + 1 ticks, however the passes come. When no thread is passed there meanwhile and none
ahead of Y takes a caller's turn, the threads that run ahead of Y are those counted in F, each once,
so Y runs within F, the bound of round-robin.

*A passed thread P.* It runs within F ticks, one turn of the queue as it stood at its link. The
threads that run before it are the one running at the link, the passes there, the threads that gave
way and were due at the link, and, once one of them is due, threads queued at the tail at the link.
Each is counted in F at its quantum, and runs ahead of P for no longer than that, whatever turns it
runs on, since it leaves for P at the tick that ends its quantum, or before it when its slice ends
or a due tail thread displaces it; and once only, since it then links behind P, or at the tail,
where no thread linked after P is due before P has run: its turn of the queue counts P and every
thread queued ahead of P. A change of level adds to each of these bounds what § Changing a Thread's
Priority states.

*A thread G that gave way.* It waits until the clock passes its due point, one turn of the queue as
it stood when G left, and from then on at most one turn of the queue as it stands then: no pass goes
ahead of it any more, and it waits as a passed thread does.

### Time Slice Policy

Each thread receives a time slice in ticks of the preemption timer; each timer interrupt
decrements a per-thread slice counter, and when the counter reaches zero the thread is
preempted and its counter refilled. The slice of an RT thread is `TIME_SLICE_TICKS` (10); that of
a fair thread is its level (§ Scheduling Classes), so the longest slice is 20 ticks, at fair level
20. With the 1 ms tick, an RT slice is 10 ms. The slice lengths and the timer period are
implementation constants, not part of the ABI.

`timer_tick` measures the slice by the level the CPU records for the running thread
(`PerCpuScheduler::current_level`), at each dispatch and where a return to user mode applies a
change of the thread's priority, so it reads nothing of the thread's own priority. Each tick takes
one from the slice, and an expired slice is refilled with that level's quantum
(`PerCpuScheduler::tick_outcome`). A new thread's first slice is its creation level's.

**Lent turns.** A fair thread's call lends its turn to the fair thread that serves it
(`sched::turn`). The call moves what is left of the caller's slice into the caller's turn word
(`ThreadControlBlock::lent_turn`) as it queues for a receive, or as it binds a parked fair server (a
call that binds a server outside the fair class lends nothing), leaving the slice one tick, a marker
the word stands in for; the receive that binds the call moves the word to the server, tagged with
the caller's thread id, whether the server was parked or the call queued; a nested call moves it on.
While a thread's word holds ticks, `timer_tick` charges them before its slice, which is left as it
is. Every reply moves what is left back to the caller, as does every path that ends a call
unanswered (the next receive, a cancel, a timed call's expiry, a dealloc, a fault redelivery), each
by a compare-and-swap on the tag or, where a receive that never parks binds a call that lends its
turn over one still unanswered, by the swap that takes the word whole, so a turn is moved back once.
A path on the caller's side moves it before it claims the reply binding, since after that claim
nothing keeps the server live
([scheduling-internals.md](scheduling-internals.md#cross-cpu-tcb-ownership) § Cross-CPU TCB
Ownership), and leaves a turn that ran out marked spent under the caller's tag, which a reply that
still wins the binding reads as run out. The mark stays until the server next binds a call: a call
the server makes and a tail wake keep it, as they keep a caller's turn that ran out. A turn that
runs out while the server works on the request leaves the server on its own slice, and the reply
then sends the caller to the tail of its queue. A wake that links a fair thread at the tail of its
queue starts a fresh turn there, a full quantum in its word, as a slice expiry does
(`turn::start_turn`); a word that holds a caller's turn, which a server woken mid-request runs on,
is kept. A call, a reply and a pass start no turn, so between two tail links a fair thread runs one
turn of its own, plus the marker tick, however calls and passes carry it, and a thread that blocks
outside IPC, as one that sleeps or waits for a notification does, makes its next calls on a whole
turn. A call between threads that are not both fair moves no turn. A receive moves what is left of
the thread's own turn, a fresh one or one a reply gave back, from its word back into its slice
(`turn::keep_own_turn`), so the turn a call brings never stands beside a whole slice: once it is
out, the server runs on what its own turn had left. A claimant that ends a call whose turn its
server has lent on to a call of its own leaves the server's word spent, so the nested reply's rest
of that turn is dropped rather than credited to the server: a thread never gains a turn by lending.

Slice expiry never hands the CPU to a lower RT level, nor from an RT thread to a fair one: the
expiring thread is requeued at its run queue's tail and the highest non-empty queue runs next.
Within an RT level, and within the fair queue, threads share the CPU in round-robin order (FIFO
queue drained cyclically), the fair queue's passes going ahead of its tail until a tail thread is
due (§ Run Queue Structure). A thread preempted by an outranking one is requeued at its queue's head
instead, so the preemption costs it no turn, and a fair thread displaced for a passed or a due one
in the front segment, so the displacement costs it none either (§ Wake Preemption).

### Changing a Thread's Priority

`SYS_THREAD_SET_PRIORITY` writes `ThreadControlBlock::priority`, an atomic byte, under the thread's
`sched_lock` and, for a thread that has a resident CPU, that CPU's run-queue lock
(`sched::set_priority`, `sched::fair::change_level`). Its caller is told nothing of which case below
held: the call succeeds whatever the thread's state. A change to the level the thread has changes
nothing.

**A thread on no CPU.** A thread queued on its CPU moves to the tail of its new level's queue in one
step, as a fresh link at that level, posting `PREEMPT` when it now outranks the running thread, and
its CPU is woken as after a link. A blocked, stopped or not yet started thread takes the level at
its next link, which reads it under the `sched_lock`; so does a `Ready` thread that a dispatch has
just taken off its queue, at that dispatch's flip, or, when the dispatch hands it back instead, at a
link at the tail of its new level's queue. A thread that no CPU has as `current` and whose registers
are saved has its slice and its own turn cut to the new level's quantum with the change. A turn it
has lent to a server is out of the change's reach, and is cut as it comes back, by the reply or by a
claim that ends the call (`sched::turn::give_ticks`): to the quantum of the level its owner has
then, and to nothing outside the fair class. The level's write and the turn's return are each
followed by a read of the other, all sequentially consistent, so a change that meets the return
leaves no turn uncut.

**A thread a CPU runs, or is switching out.** Its CPU cuts the slice and the turn and records the
level it runs at (`current_level`), at its next return to user mode: the call posts
`percpu::return_work::LEVEL` there and prods the CPU. The call does neither itself, since the tick
writes a slice under its CPU's lock alone, also between the commit of a park and the thread's
`schedule()`, and `current_level` is written by its own CPU only. The return applies the level
before it decides a preemption (`sched::fair::apply_level`), so a thread lowered below a queued one
gives way to it at that same return, and every later wake there compares with the new level. For the
caller's own priority that is the return of the call. Until then the CPU treats the thread as at its
old level: the window is the prod's interrupt, or the rest of the syscall the thread is in, which a
caller-sized call ends at its next batch (§ Kernel-Mode Preemption Points).

**A thread that leaves first.** A thread that blocks, yields, is held or is moved between the write
and that return is not cut, and the bit stays for the thread that runs there next. That thread's
recorded level is its own and it holds no more than its quantum, so the bit changes nothing for it,
unless its own level changed too, when the cut is owed to it. The thread that left keeps at most
what its old level gave it: one quantum of that level, 20 ticks at most, in its slice or in the turn
it lends to a server, which its next ticks use up. Every later slice and turn is of its new level.

**What it adds to the bounds.** A thread that waits on a CPU, as § Run Queue Structure, "The bound",
counts it, waits longer by at most one quantum of the old level for each thread there that left its
CPU uncut, and by at most one quantum of the new level for a running thread that is raised within
the class or lowered into it. A raise also ends the exemption of a thread its CPU took from the tail
(`end_tail_exemption`), so a due tail thread displaces it at its next tick.

### Selection

```
pick_next(cpu):
    // non_empty is a bitmask over the run queues; find highest set bit
    if non_empty == 0: return idle_tcb
    q = highest_set_bit(non_empty)       // highest RT level, else the fair queue
    if q == fair && fair_clock > queues[q].at_tail.least():   // a tail thread is due
        tcb = queues[q].dequeue_tail_head()               // the first thread behind the segment
    else:
        tcb = queues[q].dequeue()
    if queues[q].is_empty():
        non_empty &= ~(1 << q)
    return tcb
```

---

## Thread Control Block

The TCB is the kernel's per-thread state. A thread's TCB lives in its Thread slab, which
`SYS_CAP_CREATE_THREAD` retypes from the caller's Memory capability (boot code carves init's
thread from the SEED reserve): a guard page, the kernel stack, then the page holding the
`ThreadObject` and TCB, then the extended-state area and, when the kernel runs on shadow stacks,
the shadow-stack page (see
[memory-internals.md § Kernel Stack Allocation](memory-internals.md#kernel-stack-allocation)).
Idle threads' TCBs live in a per-CPU array allocated at boot. The excerpt below is abridged to
the fields this document discusses; `core/kernel/src/sched/thread.rs` holds the full definition.

```rust
pub struct ThreadControlBlock
{
    // === Scheduling state ===

    /// Current state of this thread.
    state: ThreadState,

    /// Scheduling priority (0–31).
    priority: u8,

    /// Remaining time slice ticks before preemption.
    slice_remaining: u32,

    /// Which CPU this thread is assigned to (or AFFINITY_ANY).
    cpu_affinity: u32,

    /// Residence: the CPU whose queue links the thread or where it runs, the one
    /// CPU a lifecycle commit locks (scheduling-internals.md § ThreadState
    /// Transitions, "Residence").
    resident_cpu: u32,

    /// How wakes and the load balancer placed this thread (§ Placement Counters).
    placement: PlacementCounts,

    /// Intrusive run-queue link (next TCB in the same run queue).
    run_queue_next: Option<*mut ThreadControlBlock>,

    /// The quantum it counts in its CPU's fair queue, the ticks it ran before its link, its
    /// due point and its due-chain links (§ Run Queue Structure); owned by that CPU's lock.
    fair: FairLink,

    // === Run limit (§ Run Limit) ===

    /// Run limit in timer ticks; 0 for none.
    run_limit: AtomicU32,

    /// Ticks counted toward the limit since the last reset point.
    run_count: AtomicU32,

    /// A run-limit fault is pending for the next return to user mode.
    run_limit_pending: AtomicBool,

    // === IPC state ===

    /// Inline message buffer for in-flight IPC data (the staged message).
    ipc_msg: Message,

    /// Caller bound at the call/recv rendezvous (consumed by the reply, released
    /// at the next receive, or cleared by a cancel, dealloc, or rollback claim).
    reply_tcb: AtomicPtr<ThreadControlBlock>,

    /// Wakeup value (notification bits, event payload, or wait-set member badge).
    wakeup_value: u64,

    /// Intrusive IPC wait queue links (endpoints link `ipc_wait_next` only;
    /// notifications, event queues and wait sets link both ways through
    /// `ipc::WaitQueue` and tag the queue in `ipc_wait_queue`).
    ipc_wait_next: Option<*mut ThreadControlBlock>,
    ipc_wait_prev: *mut ThreadControlBlock,
    ipc_wait_queue: AtomicPtr<WaitQueue>,

    // === Context ===

    /// Architecture-specific saved register state.
    saved_state: arch::current::context::SavedState,

    /// Kernel stack top (used to restore RSP0/kernel SP on context switch).
    kernel_stack_top: u64,

    /// Address space this thread runs in.
    address_space: *mut AddressSpace,

    // === Capability reference ===

    /// CSpace bound to this thread (set at SYS_CAP_CREATE_THREAD).
    cspace: *mut CSpace,

    // === Identity ===

    /// Unique thread identifier.
    thread_id: u32,
}
```

### Thread States

```
Created ──(SYS_THREAD_START)──► Ready ──(scheduled)──► Running
                                  ▲                       │
                                  │    (preempted or      │
                                  │     yield)            │
                                  │◄──────────────────────┘
                                  │
                          (IPC block, notification wait, etc.)
                                  │
                                Blocked
                                  │
                          (wakeup / IPC reply)
                                  │
                                  ▼
                                Ready

Running / Ready / Blocked ──(SYS_ASPACE_HOLD)──► Stopped
Created ──(SYS_THREAD_START in a held space)──► Stopped
Stopped ──(SYS_ASPACE_RELEASE)──► Ready
Running ──(SYS_THREAD_EXIT / SYS_ASPACE_EXIT)──► Exited (TCB freed at its last cap delete)
any state ──(object teardown / terminal fault)──► Exited
```

Every `Exited` transition, and the rule for each, is listed in
[thread-lifecycle-and-sleep.md](thread-lifecycle-and-sleep.md#lifecycle-state-machine) § Lifecycle
State Machine; the hold and release are specified in its [§ Address-Space
Hold](thread-lifecycle-and-sleep.md#address-space-hold).

State transitions are governed by the per-field-group ownership rules in
[scheduling-internals.md](scheduling-internals.md). Cross-CPU writes to TCB
fields are subject to the lock hierarchy specified in that document.

---

## Context Switch Mechanism

### What Gets Saved and Restored

On each context switch, the arch `context::switch` function (see
[arch-interface.md](arch-interface.md) § `context`) saves and restores the minimal register
set needed for correct execution:

**x86-64 (callee-saved registers):**
- `rbx`, `rbp`, `r12`, `r13`, `r14`, `r15`
- `rip` (return address, via the call to `context::switch`)
- `rsp` (stack pointer)
- The `fs_base` MSR (TLS base pointer)
- `rflags`
- With shadow stacks on, `ssp` (the restore-token address the switch restores the thread's
  shadow stack from) and `ssp_token` (the thread's supervisor shadow-stack token, loaded into
  `IA32_PL0_SSP`)
- The kernel stack pointer is stored separately in the TSS `RSP0` field

Caller-saved registers (`rax`, `rcx`, `rdx`, `rsi`, `rdi`, `r8`–`r11`) are not saved
— by calling convention the caller has already saved them if needed.

**RISC-V (callee-saved registers):**
- `s0`–`s11` (saved registers)
- `ra` (return address — `context::switch` returns here)
- `sp` (stack pointer)
- `a0` (argument delivered on a new kernel thread's first entry; meaningful only at
  thread creation)
- With shadow stacks on, `ssp` (the thread's shadow-stack pointer, whose top word is the
  copy of `ra` the switch checks)

`tp` is not in `SavedState`: it is a per-hart kernel register that is never
thread-switched, and the user-mode TLS pointer lives in the trap frame's `tp`.

The full user register file (all 31 general-purpose registers on RISC-V, plus `sepc`
and `sstatus`) is saved in the thread's trap frame, not in `SavedState`. `SavedState`
holds only the kernel-mode callee-saved state. Floating-point, SIMD, and vector state
is in neither: it lives in the TCB's extended-state area, and it is live in the registers
whenever a user thread runs in user mode. The kernel is soft-float, so no kernel path, idle and
kernel threads included, touches those registers; a build whose target enables them fails
(`core/kernel/src/main.rs`).

- On switch-out of a user thread, the arch `fpu::switch_out_save` saves the live registers
  into its area: on x86-64 with `XSAVE` when this CPU's `fpu_owner` names the thread, on
  RISC-V the F/D and V files whose `sstatus.FS`/`VS` is Dirty. `fpu_owner` keeps naming the
  thread, so the save leaves the registers as it found them.
- On switch-in, after the Acquire of the thread's `context_saved`, the arch
  `fpu::switch_in_restore` loads the thread's area unless this CPU's `fpu_owner` names the
  thread and the thread's `fpu_cpu` names this CPU: the two then still name each other, and the
  registers hold the thread's state. A load records both. A thread that ran on another CPU since
  has a `fpu_cpu` naming that CPU, so its return loads the area its last switch-out saved, and a
  TCB built at a freed one's address starts with `fpu_cpu` naming no CPU. `fpu_owner` is
  compared, never dereferenced. `sched::fpu_switch` holds the decision and its host test.
- On x86-64 `CR0.TS` is never set. A user `#NM` is the thread's fault, delivered as an
  unknown exception.
- On RISC-V a user thread runs with `FS`/`VS` Off until its first F, D or V instruction, whose
  trap marks the thread as using its extended state, makes that state live as a switch-in
  would, and sets `FS`/`VS` Clean in its frame. Every later switch-in sets them Clean. The
  switch-in of a thread that has not used them clears the registers when they hold a thread's
  state, so no thread's values are present while it runs
  ([transient-execution.md](transient-execution.md) § Excluded classes).
- On RISC-V the whole-register vector stores and loads start at the byte `vstart` names, which
  user code can write and which stays in the hart across a switch. The save and the load each
  clear it before their first transfer, and leave it at the thread's own value.

Kernel threads and idle have no area: their switches save and load nothing and leave
`fpu_owner` as it is.

### Switch Sequence

```
context_switch(current_tcb, next_tcb):
    // 1. Update the kernel trap stack pointer so the next privilege-level
    //    transition (syscall, interrupt, or exception) lands on next_tcb's stack.
    //    x86-64: writes TSS.RSP0 and PerCpuData::kernel_rsp (the SYSCALL entry stack).
    //    RISC-V: writes PerCpuData::kernel_rsp (read by trap_entry to switch from the
    //    user stack). A kernel/idle thread passes 0.
    arch::current::cpu::set_kernel_trap_stack(next_tcb.kernel_stack_top)

    // 1b. Flush this CPU's whole TLB when next_tcb's kernel-stack guard was
    //     holed after this CPU's last guard flush, so no stale translation of
    //     the guard page outlives the switch, nor a stale not-present entry
    //     of a page filled before the hole, such as next_tcb's own kernel
    //     stack (memory-internals.md § Kernel Stack Guards).
    mm::stack_guard::flush_before_run(next_tcb.guard_epoch)

    // 2. Switch address space if different. A CPU's bit in a space's
    //    active_cpus (TLB shootdown targets, and the teardown's wait before it
    //    frees the root) is set whenever the space's root can be in its
    //    CR3/satp: entering a space sets the bit before activating it, and
    //    leaving one clears the bit once the next root is loaded.
    if current_tcb.address_space != next_tcb.address_space:
        entered = false
        if next_tcb.address_space != null:
            next_tcb.address_space.mark_active_on_cpu(cpu)
            # false when it must claim a tag, which can wait: the CPU leaves the
            # outgoing space first (memory-internals.md § Context Switch TLB Handling)
            entered = next_tcb.address_space.activate_if_tagged()
        if current_tcb.address_space != null:
            if not entered:
                arch::current::paging::write_satp_no_fence(kernel_root)
            current_tcb.address_space.mark_inactive_on_cpu(cpu)
        if next_tcb.address_space != null and not entered:
            next_tcb.address_space.activate()

    // 2b. Extended state (§ What Gets Saved and Restored): save current_tcb's
    //     live registers, then, after the Acquire of next_tcb's context_saved,
    //     load next_tcb's unless this CPU still holds them.
    arch::current::fpu::switch_out_save(current_tcb)
    arch::current::fpu::switch_in_restore(next_tcb)

    // 3. Perform the register-level switch.
    //    Saves current callee-saved registers, publishes context_saved = 1 once the
    //    save is committed, restores next's, returns into next_tcb.
    arch::current::context::switch(
        &mut current_tcb.saved_state,
        &next_tcb.saved_state,
        &current_tcb.context_saved,
    )
    // Execution continues in next_tcb from here.
```

### Stage Breakdown

A kernel built with its `sched-stages` Cargo feature (`cargo xtask build --sched-stages`) times
the stages of `schedule()` on one CPU, for a benchmark pinned to that CPU to read
(`core/kernel/src/sched/stages.rs`). `schedule()` reads the cycle counter at its entry and at the
end of each stage: `rdtsc` on x86-64 and the `cycle` CSR on riscv64, the counter the benchmarks
read through [shared/bench](../../../shared/bench/README.md#counters). When the switch commits to
another thread, each stage's cycles are added to that stage's sum, which
`SYS_SYSTEM_INFO(SchedStages)` returns by its word
([syscalls.md](syscalls.md#sys_system_info-43) § `SYS_SYSTEM_INFO` (43)):

| Stage | Word | From the previous stamp until |
|---|---|---|
| lock | `SCHED_STAGE_LOCK` (0) | `schedule()` holds the outgoing thread's `sched_lock` and its CPU's run-queue lock |
| pick | `SCHED_STAGE_PICK` (1) | the outgoing thread is requeued and the next chosen |
| release | `SCHED_STAGE_RELEASE` (2) | the next thread is claimed as current and both locks are released |
| flip | `SCHED_STAGE_FLIP` (3) | the next thread's `sched_lock` is held and the thread is marked `Running` |
| iopb | `SCHED_STAGE_IOPB` (4) | the next thread's I/O permission bitmap is loaded (x86-64; riscv64 loads none) |
| guard | `SCHED_STAGE_GUARD` (5) | the next thread's `sched_lock` is released, its trap stack set and its stack-guard flush made (steps 1 and 1b of § Switch Sequence) |
| aspace | `SCHED_STAGE_ASPACE` (6) | the address-space switch (step 2) |
| fpu | `SCHED_STAGE_FPU` (7) | the extended-state save, the wait for the next thread's saved registers, the run-limit check and the extended-state restore (step 2b) |
| switch | `SCHED_STAGE_SWITCH` (8) | the incoming thread resumes in `schedule()` after the register switch (step 3) |

A stage a switch's path skips (the flip and the bitmap of a switch to the idle thread) adds
nothing, and its time falls in the next stage stamped. A pass of `schedule()` that keeps its
outgoing thread commits nothing. The register switch ends only where the incoming thread resumes
inside `schedule()`, and a thread's first run starts elsewhere, so `SCHED_STAGES_RESUMES` counts
the switches the switch stage's sum covers and `SCHED_STAGES_SWITCHES` those the other stages'
sums cover; a stage's mean is its sum over its count.

The word `SCHED_STAGES_ARM` zeroes every sum and count and makes the calling CPU the collecting
CPU, and `schedule()` on any other CPU adds nothing. One CPU's sums serve because a benchmark
measures on the CPU it is pinned to; a structure per CPU would be sized by the CPU count for sums
no reader takes. Only the collecting CPU writes the sums, from `schedule()` with interrupts
disabled, so each update is a `Relaxed` load and store: a reader on another CPU may see one
switch's sums partly added, and an arm made while another CPU collects may let that CPU's switch
in progress add to the zeroed sums. ktest's `context_switch_pair` arms on CPU 0 before its
measured loop and reports each stage's mean as an extra
([core/ktest/README.md](../../ktest/README.md) § Tier 3).

The stamps add their own cycles to every switch they time, so a line of a `sched-stages` image
says where a switch's cycles go, not how many a plain image's switch takes. Without the feature
each stamp is an empty inline function and no sums exist: the kernel's image holds nothing of
them.

---

## SMP Scheduling

### Per-CPU Run Queues

Each CPU maintains its own `PerCpuScheduler`. Threads are assigned to CPUs. A thread
on CPU N's run queue runs only on CPU N unless migrated (see Load Balancing). This
design eliminates the need for a global run queue lock on the common path and is
cache-friendly — a thread's TCB is typically hot in CPU N's caches.

### Thread Assignment

`SYS_CAP_CREATE_THREAD` takes no affinity argument: every thread is created with `cpu_affinity =
AFFINITY_ANY` and `resident_cpu = 0`. `SYS_THREAD_START` places it via `select_target_cpu`. A hard
affinity set by `SYS_THREAD_SET_AFFINITY` before the start wins unconditionally. Otherwise a fair
thread is placed where it runs at once when a CPU of its window idles, and by load when none does:
it stays on `resident_cpu` when that CPU idles (its load, `current_load()`, is 0: it runs its idle
thread and links no thread), and goes to the least-loaded CPU, an idle one, when another CPU of the
window idles; when none idles, it stays on `resident_cpu` if that CPU's load is within
`LOAD_BALANCE_IMBALANCE_THRESHOLD` of the least-loaded CPU's, and goes to the least-loaded CPU if
not. A tie goes to the CPU with the fewest busy SMT siblings (§ SMT Awareness), then to a CPU of the
NUMA node of `resident_cpu` (§ NUMA Awareness), then to the first read; an RT thread is placed by
level first (below). A thread that has never been dispatched reads no node, by whatever path it
starts: its `resident_cpu` is the 0 it was created with (`ThreadControlBlock::dispatched`). The
least-loaded CPU is that of the window the waker CPU's placement scan reads: every CPU in a boot of
up to `CPU_SCAN_WINDOW` (128) CPUs, in index order, so a tie goes to the lowest index there, and 128
of them in a larger boot (§ Load Balancing, "Scan windows"). The placement is recorded in
`tcb.resident_cpu` and used for subsequent wakeups, which place the thread by the same rule when
they do not pass it (below).

The fair rule is work-conserving, as the RT rule below is: a fair thread whose wake does not pass (a
notification's, an event queue's, an interrupt's or a timer's, through a wait set too, or its start)
is not left queued behind a running thread while a CPU of its window idles. A producer that wakes
its consumer and runs on so runs beside it, rather than holding it off until the producer blocks or
its CPU's idle push moves it a tick or two later (§ Load Balancing), and `ubench.pipeline` measures
such a pair ([services/ubench/README.md](../../../services/ubench/README.md)). The rule reads
nothing the least-load scan does not already read: the loads of the window, of which an idle CPU's
is 0. Its costs are three. The thread gives up the warmth of its preferred CPU's caches when that
CPU runs another thread at the wake. A handoff that finds its consumer parked wakes a thread parked
on an idle CPU: the wake IPI or the clear of the CPU's idle wake flag, and the CPU's exit from its
halt or wait. That wake is a loss wherever the work behind it is shorter than the wake itself, and
the rule pays it in three places. An unpinned notification ping-pong, whose signaller blocks in a
second syscall the wake cannot see, runs apart and pays it on each half of every round trip
(`ktest.notification_cross_cpu`'s cost); a synchronous pair stays on one CPU through IPC, whose call
and reply carry the hint a notification cannot (below). A pipeline whose work per handoff is below
the wake's cost pays it each time the consumer parks between handoffs: on the reference host under
KVM at 4 CPUs, a window of `ubench.pipeline work=0` takes about five times as long as with the pair
on one CPU (about four idle wakes per 64 items), `work=1024` takes about a quarter less time and
`work=8192` about 45% less, the two sides running in parallel, so the break-even work there lies
between 0 and 1024 iterations a side. And a short-lived thread started by a running one starts on an
idle CPU rather than behind its creator, so the start and its creator's wait for its exit each wake
an idle CPU: `ktest.thread_lifecycle`, which starts an empty child, takes nearly five times as long
there. A started thread has no cache warmth to keep, and one that runs longer than the wake gains
the CPU. The wake measured there includes a vCPU's kick through the host, which a halted core's wake
on hardware does not pay, so the break-even work on hardware can be lower than those rows show; but
on hardware an idle CPU can also sit in a deeper idle state than the halt the benchmarks here are
measured under (KVM's and QEMU's), and the latency of its exit, which the woken thread waits out, is
not measured here.

An RT thread is placed where it runs at once. A CPU's rank is the higher of its running thread's
level and its highest queued thread's, as run queues order them: the idle level lowest, every fair
level alike above it, the RT levels above those in level order (`run_queue::CpuRanks`). An RT thread
stays on `resident_cpu` when its level ranks above that CPU's, so that it preempts or runs ahead of
everything there (§ Wake Preemption), and otherwise goes to the CPU of the lowest rank in the
placement scan's window, a tie going to the lower load, then to the fewest busy SMT siblings, then
to a CPU of `resident_cpu`'s NUMA node, then to the first read. So an RT wake waits behind a thread
of its own level or above only when every eligible CPU of that window runs or queues one, and then
on the CPU whose thread ranks lowest; in a boot of up to 128 CPUs the window holds every CPU. A
CPU's load does not tell these apart: it counts the threads linked on the CPU, not the level of the
one it runs, so a CPU running an RT thread reads as loaded as one running a fair thread, and the
load rule would keep an RT thread behind the first while the second could take it at once. A fair
thread is placed by load alone, every fair level sharing one queue. The ranks are sampled without
the CPUs' locks, so a dispatch or a link after the sample can leave the thread behind a thread it
does not outrank, whence the RT push of that CPU's tick moves it (§ Load Balancing, "RT push"; §
Wake Preemption, "Latency bound"), as it does a thread a narrowed window placed behind such a thread
while a CPU outside the window ran a lower level.

A wake from a running waker passes its thread when it is a fair thread that does not outrank the
waker: a call or a fault delivery that finds a thread waiting for it, parked in a receive on the
endpoint or at the wait set the endpoint is in (below), and a reply. The thread is linked on the
waker's CPU, into the front segment of its fair queue (§ Run Queue Structure), ahead of every fair
thread that CPU queues, whatever its load, its preferred CPU or the save-window pin; a hard affinity
that names another CPU, or a rule that leaves the waker's CPU out (below), sends it to the other
rules and the tail instead, but for the home pass of a reply (below). A waker that blocks in the
same syscall (`WakeHint::Sync`) leaves the thread to run at once; one that runs on
(`WakeHint::WakerRuns`) leaves it to run when the waker blocks, yields or its slice ends. The thread
runs on the turn its caller lent (§ Time Slice Policy), one woken at a wait set on its own until its
receive takes the call, and the pass is what bounds the wait of a fair thread's call to a fair
service (§ Service Call Latency) ([scheduling-internals.md](scheduling-internals.md) § Target CPU
selection, "The pass").

A pass whose waker blocks in the same syscall, as a call that finds a thread waiting for it and a
`SYS_IPC_REPLY_RECV` whose receive parks make it, is the direct switch: the waker's `schedule()`
switches straight to the passed thread, with no link into the front segment and no selection, when
the thread linked there would be the next one dispatched: no RT thread is queued on the CPU, no
earlier pass waits there nor a thread that gave way and is due, and no thread at the tail is due (§
Run Queue Structure, "The due point"). Otherwise the thread is linked as the pass links it, and the
selection runs as for any other wake. A priority or affinity change, a hold or an exit that reaches
the thread between the wake and its dispatch makes it be linked as a wake made at that moment would
link it, and the CPU runs its idle thread, which selects at once. The order in which the CPU runs
its threads is the one the link and the selection give
([scheduling-internals.md](scheduling-internals.md) § Wake Protocol Invariants, "The direct
switch").

A reply to a fair caller whose hard affinity names a CPU other than the server's passes the caller
home, while its turn lasts (a hint other than `WakeHint::None`): the caller is linked into the front
segment of the fair queue of the CPU its affinity names (`WakeLink::Home`,
`sched::select_reply_target`), ahead of every fair thread queued there, and that CPU displaces the
fair thread it runs at its next return to user mode (§ Wake Preemption). The reply to a fault is
such a reply. The caller runs on the turn the reply gave back, as a passed thread does. A call, a
fault delivery and every other wake of a thread pinned elsewhere link it at the tail there: a server
woken by a call runs on its caller's turn, at once or from its receive on, which began on the
caller's CPU, and a home pass of it would bring every caller's turn to the server's CPU, so callers
on several CPUs feeding a server pinned to one CPU would starve that CPU's own fair threads; a reply
returns the caller's turn to the CPU where that turn began, and brings none
([scheduling-internals.md](scheduling-internals.md) § Wake Protocol Invariants, "The home pass").

A synchronous wake that does not pass places its thread by its waker too. A call that finds a
receiver parked, and a fault delivery that finds a handler parked, wake it with `WakeHint::Sync`
when the caller's park committed: the caller blocks in the same syscall, so one CPU serves both
threads. A receiver the pass does not take, an RT one, then runs on the caller's CPU when that CPU
queues no thread but its idle thread and the receiver does not outrank the caller (its run queue is
not above the caller's), or outranks it but last received through `SYS_IPC_REPLY_RECV` and the
caller can leave that CPU (below), whatever CPU it last ran on; hard affinity and the save-window
pin still come first ([scheduling-internals.md](scheduling-internals.md) § Target CPU selection). A
pair that starts apart, or that a pull or an affinity change split, so comes together on its first
round trip, which then wakes no other CPU: the reply's wake finds the caller's preferred CPU on that
CPU, and the server's next receive blocks. A fair pair comes together by the pass; an RT pair stays
together so only when its server replies with `SYS_IPC_REPLY_RECV` (below). Besides a caller that
cannot move (below), two cases stay with the other rules: a call made while other work is queued on
the caller's CPU, whose threads the receiver would otherwise run ahead of while its own CPU idles,
and a receiver that outranks its caller and last received through `SYS_IPC_RECV`, such as an RT
server that answers its clients with `SYS_IPC_REPLY`: serving a backlog without parking, it runs on
past each reply, whose wake then leaves its CPU for an RT caller (below), so such a pair would meet
on the caller's CPU only to split at each reply. A server that replies with `SYS_IPC_REPLY_RECV`
places a reply wake of a caller that can move by whether its receive parks: onto its CPU, which it
leaves, when the receive parks, and otherwise as a plain reply's (below), so an RT server serving
unpinned fair clients that way runs on each caller's CPU that queues nothing else. A fair caller
waits behind an RT server that runs on wherever that server runs, so for a fair caller the
prediction decides only where the server runs. A caller that cannot leave its CPU is never made to
share it with a receiver that outranks it: one pinned there by hard affinity, which its reply wake
must return to that CPU whatever the server does. Its receivers go by the other rules with that CPU
left out, even when it is the receiver's preferred CPU, so such a pair stays apart, each call and
each reply waking another CPU. At the call the kernel cannot tell how the receiver will reply; it
takes the syscall of the receiver's latest receive as the prediction.

**A thread at a wait set.** A call that finds no receiver parked queues on the endpoint, and, when
the endpoint is in a wait set where a thread waits, ends that wait. It wakes the thread as it wakes
a parked receiver, after its own wait has committed and with `WakeHint::Sync`, so the pass, the
direct switch and the guard above hold for it, and a fault delivery does the same. The thread runs
on its own turn until its receive binds the call and takes the caller's. Every other arrival at a
wait set wakes its thread with `WakeHint::None`, since its waker runs on or is no thread. A server
that waits at a set replies before its wait there, in a syscall of its own, so each reply is that of
a server that runs on (below): an RT server that outranks an RT caller, and replies through a
`SYS_IPC_REPLY_RECV` that tries once, comes to the caller's CPU at a call and is left there by the
caller at the reply, and moves again at the next call when the caller runs on another CPU by then
([virtio-blk § Service order](../../../services/drivers/virtio/blk/README.md#service-order) states
the cost for such a pair).

A reply's wake is placed by what its server does next, and gives the caller back what is left of its
turn (§ Time Slice Policy). A `SYS_IPC_REPLY_RECV` wakes its caller after its receive, and a thread
its reply resumes from a fault the same way. When the receive parks, the server blocks in the same
syscall, and the caller is woken with `WakeHint::Sync`: a fair caller is passed onto the server's
CPU and runs at once, and an RT one is placed there under the guard above with the server as the
waker. Otherwise the server runs on, as it does after every `SYS_IPC_REPLY`, and the caller is woken
with `WakeHint::WakerRuns`. A fair caller is passed onto the server's CPU, whatever the server's
class: it runs when the server blocks or its slice ends, ahead of every fair thread linked at the
tail, while a fair server serves its backlog on the turns of the callers that queued it (§ Service
Call Latency), and while an RT server runs on, every pull reads the segment it waits in (§ Load
Balancing). When the server outranks an RT caller, every rule but hard affinity leaves the server's
CPU out. An RT caller goes to its preferred CPU when that is another where it runs at once, and
otherwise by rank; one still placed on the server's CPU, at the server's level or above, runs before
the server returns to user mode, the server yielding to the tail of its level
([scheduling-internals.md](scheduling-internals.md) § Target CPU selection). A reply whose caller's
turn ran out during the request wakes it with `WakeHint::None` instead, at the tail with a fresh
turn, as a slice expiry would. Every other wake passes `WakeHint::None`.

An RT caller's plain `SYS_IPC_REPLY` wake therefore leaves its server's CPU when the server runs at
the caller's level or above: the server runs on past the reply, so that CPU ranks at the server's
level, and the caller goes to the CPU of the lowest rank, often an idle one, and runs there at once.
A pair of one level that a call placed together so splits at each plain reply, and its next call
brings it together again. An RT pair whose server outranks its caller and replies with
`SYS_IPC_REPLY`, which the synchronous wake's guard never places on the caller's CPU, stays apart:
each call and each plain reply wakes another CPU. Kept on the server's CPU, the RT caller would wait
behind a server that serves a backlog until it parks or its slice ends, the wait the rule exists to
remove, and the kernel cannot tell at the reply whether the server blocks next. A fair caller holds
no such claim against RT work: passed onto the server's CPU, it waits there until the server parks
or a pull takes it, and so stays with a server that answers it on the CPU it runs on, where leaving
that CPU would wake another CPU at each call, and move a client of a server with a receive thread on
each CPU to another CPU at each call. A `SYS_IPC_REPLY_RECV` tells it: when its receive parks, the
server has blocked, its CPU ranks by its queued threads alone, and the synchronous wake places the
caller there, so an RT pair whose server replies with `SYS_IPC_REPLY_RECV` and finds no call queued
completes its round trip on one CPU.

### Load Balancing

A CPU that runs a thread balances the machine at its own `timer_tick`, in three steps: the RT push
(`sched::try_push_waiting_rt`) and the idle push (`sched::try_push_to_idle`) move threads that wait
behind its running one to other CPUs, and the busy pull (`sched::try_pull_balance`) takes a thread
from a busier CPU. A CPU that runs its idle thread does none of them, at its tick or in its idle
loop: a CPU with queued threads runs one, so its own tick finds them, and an idle CPU has nothing to
look for. The balancer consumes each CPU's run-queue load counter
(`PerCpuScheduler::current_load()`, maintained by `enqueue` / `dequeue_highest` /
`remove_from_queue`). The load is
the number of threads linked on the CPU's run queues. The running thread is not counted,
and the CPU's idle thread is counted while it is linked: the idle loop leaves the idle
thread through `schedule(Requeue::Always)`, which links it on the idle queue, where it stays
until the CPU next runs it. A CPU that left its idle thread for another so reads one more
than the threads queued behind its running one.

The balancer counts queued threads without weighing them by class or level (§ Scheduling
Classes): it evens out the number of queued threads per CPU, and `find_runnable` scans the
source's queues from the highest, so an RT thread is moved before a fair one. A move to a busy CPU
skips the fair queue's front segment, whose passed threads run on the source when its running
thread blocks, yields or its slice ends, and a move to an idle CPU reads it after every other queued
thread, since the thread moved runs at once: a caller passed behind a server that runs on is
pushed to an idle CPU as any queued fair thread is, within the bound below. While RT work runs or
waits on the source, every move reads the segment (§ Run Queue Structure), so a thread that loops
at an RT level cannot strand a passed thread.

A thread moved off a CPU that passed it keeps its pass: a thread taken from the source's front
segment, which holds the threads passed there and those that left the CPU for RT work or another
fair thread, each on a turn it began ahead of the tail, or a fair server running on its caller's
turn (`turn::holds_callers_turn`) wherever it is linked. It links last of the passes in the
destination's front segment, as a home pass links (`WakeLink::Home`), and, when the destination runs
a fair thread, asks to displace that thread (§ Wake Preemption), which its next return to user mode
decides; an idle destination runs the thread at once. The thread so waits behind no fair thread's
slice there, and runs on the turn it has: a server goes on charging its caller's turn. Every other
moved thread links at the destination's tail, with a due point there (§ Run Queue Structure), and
its removal from the source's tail keeps the source's due chain exact. The turn is read once,
without the lock of the caller that may take it back, so a claimant that ends the call meanwhile
leaves the thread one pass on its own slice.

**Scan windows.** Each scan of the CPUs on a wake or a tick path reads at most `CPU_SCAN_WINDOW`
(128) of them (`sched::ScanWindow`): consecutive CPUs in index order from a cursor of the scanning
CPU, wrapping. A wake's placement scans (§ Thread Assignment) read from the waker CPU's
`wake_cursor`, a busy CPU's empty-queue scan from its `balance_cursor`, and the RT push's scan from
its `rt_push_cursor` (below); the scans of the balancer and the push leave their own CPU out and do
not count it. In a boot whose window holds every CPU the scan may read, up to 128 CPUs for a wake
and 129 for the others, a scan reads them all in index order from its cursor, and no scan moves its
cursor: a wake's stays at CPU 0 and a wake does not load it, the busy pull's stays at CPU 0, and the
RT push's miss stores its cursor unchanged. In a larger boot every placement scan, and each balancer
or push scan that finds nothing to act on (as each says below), moves its cursor to the CPU after
its window, so successive scans of one CPU read successive windows and every CPU they may read
within ceil(m / 128) scans, m being those CPUs' count. Each CPU's cursors start there at the CPU
after its own, so the first windows of the CPUs read each CPU equally often. The idle push reads the
idle-CPU set rather than the CPUs: at most 128 CPUs of the set, in index order from its
`idle_push_cursor`, which starts at the CPU after its own in every boot, so that CPUs pushing at
once choose apart, and moves only past 128 CPUs of the set of which none was idle. After
`sched::init` sets the cursors at boot, only the CPU a cursor belongs to writes or reads it. The
window caps a scan's cost at 128 CPUs' reads whatever the CPU count, where a full scan at the 8192
CPUs of `MAX_CPUS` reads 8192 remote cache lines at every wake. What it costs a boot above 128 CPUs
is reach: a wake sees the least load or the lowest rank of its window rather than of every CPU, and
a move's bound gains one tick per window read before the one that holds its CPU (below). The BSP's
softlockup watchdog reads the CPUs in windows of the same size, a sweep across its ticks and scans
rather than a scan of every CPU at each ([scheduling-internals.md](scheduling-internals.md) §
Softlockup Watchdog).

**Busy pull.** Victim selection depends on the CPU's own load:

- **`my_load > 0`** — pick a pseudo-random victim (splitmix-style hash of the global
  `LOAD_BALANCE_TICK` counter and the local CPU id). Skip if the victim is not significantly busier
  than us (`their_load <= my_load + LOAD_BALANCE_IMBALANCE_THRESHOLD`).
- **`my_load == 0`** — scan the other CPUs of its window (from
  `PerCpuScheduler::balance_cursor`) and pull from a CPU whose load exceeds
  `LOAD_BALANCE_IMBALANCE_THRESHOLD` (`sched::empty_queue_victim`). In a boot of up to 129 CPUs the
  window holds every other CPU and the scan pulls from the heaviest, a tie past the threshold going
  to a CPU of its own NUMA node (§ NUMA Awareness), any other tie to the first read, at the first
  tick that sees it past the threshold; a heaviest CPU with nothing pullable on it is chosen again
  at each tick, so it hides a lighter one there. In a larger boot the scan pulls from the first CPU
  of its window past the threshold; a scan that finds none moves the cursor past its window, and a
  pull that finds nothing it can take on its victim (`PullOutcome::NothingPullable`) moves the
  cursor to the CPU after the victim (`sched::balance_cursor_after_pull`). The CPUs before the
  victim in the window are below the threshold, so the move skips no CPU past it, and a CPU whose
  pinned threads keep its load past the threshold does not hold the scan on its window. Scanning is
  cheap (one Relaxed atomic load per CPU of the window, in a larger boot up to the first past the
  threshold, and in a boot of up to 129 CPUs up to two node tests, § NUMA Awareness, for each tie on
  the heaviest load past the threshold). A pullable load past the threshold, which stays so and
  which no heavier CPU hides in a boot of up to 129 CPUs, is found within ceil((n - 1) / 128) ticks
  in a boot of n CPUs, plus a tick for each CPU ahead of it in the cursor's order whose load is past
  the threshold with nothing pullable on it, and one for each pull a contended try-lock defers or
  the re-check under the locks refuses, which reads the same window again. Pure random victim
  selection converges only probabilistically and on small topologies sometimes wastes many ticks
  before picking the busy CPU.

A stopped CPU ([cpu-stop.md](cpu-stop.md)) counts as one with no load, so neither choice takes it
(`sched::victim_load`); a load past the threshold costs one read of the online set.

A busy CPU pulls at most one thread a tick, and only past the threshold, so two busy CPUs never
trade threads: the steady state the threshold protects.

**Idle push.** The threshold does not see one queued thread as an imbalance (a load of 2 with the
linked idle thread), and a thread queued behind a running thread that never blocks or yields to its
level (an RT thread spinning on a lock the queued thread holds, under § Scheduling Classes' strict
priority) stays queued for as long as that thread runs. So a CPU's tick also moves threads that wait
behind its running one to CPUs with no work, whatever its load:

1. Under its own run-queue lock, the tick records the CPU's backlog, its queued threads other than
   the idle thread, and decides whether to push (`sched::idle_push_due`, `idle_cpus::pushes`): when
   its load is above `LOAD_BALANCE_IMBALANCE_THRESHOLD`, at once; otherwise when the backlog is the
   one its previous tick recorded (`PerCpuScheduler::confirm_backlog`), so that a backlog that
   drains within a tick stays with the CPU whose caches hold it. It goes on only when the idle-CPU
   set is not empty and `find_runnable` finds a thread a move may take (unpinned, `context_saved ==
   1`), so a CPU whose waiting threads are all pinned scans nothing.
2. With the lock released, it moves up to `PUSHES_PER_TICK` (4) threads, one after another, while
   threads wait and the rule of step 1 holds (`idle_cpus::push`). For each it reads the CPUs of the
   idle-CPU set and picks, of those with no work (`PerCpuScheduler::has_no_work`), the one with the
   fewest busy SMT siblings (§ SMT Awareness), then one of its own NUMA node (§ NUMA Awareness),
   then the first read. The scan ends at the first CPU of its node with no busy sibling, which
   nothing ranks above.
3. `pull_unpinned_ready(this CPU, target, PullRule::Idle)` moves the thread: the rule is decided
   again under both run-queue locks, where the target must still have no work, and the wake of a
   moved thread is the wake of any link on another CPU (§ Idle Thread). A target that was given work
   meanwhile, or whose lock another CPU holds, is passed over for the next CPU of the set within the
   same tick. A tick that empties the CPU's queues forgets the backlog, so a thread queued next has
   a tick of its own.

*The backlog episode.* The same backlog at two ticks means that the CPU's dispatch did not run its
queues dry between them. A CPU's backlog episode is a wrapping count, advanced under the CPU's
run-queue lock, that ends a backlog only when the CPU's own dispatch runs it dry: the link that
queues a thread other than the idle thread into queues holding none starts a new episode, unless a
removal from the queues (`remove_from_queue`) emptied them, which makes the count odd so that the
link restores the episode the removal broke off. The dispatch (`dequeue_highest`) leaves the count
alone. A priority change moves a queued thread between its CPU's run queues with
`PerCpuScheduler::relink`, which changes neither the load nor the episode. A thread unlinked and
linked again without running keeps its episode, which can cost one push of a backlog that did not
stand a tick, a push the bound below allows. Threads time-slicing behind one another on a CPU stay
one episode, since `schedule()` requeues the outgoing thread before it dequeues the next. Only this
CPU's dispatch ends an episode, and it is in its tick, so the push needs no second look at it.

*The idle-CPU set.* The set (`sched::idle_cpus::IdleCpus`) is one bit per CPU of the boot. A CPU
enters it in its idle loop, after the masked check that found no work and before the halt, and
leaves it at its next tick that finds a thread running, so a CPU that a wake dispatched a thread on
can stay in it for up to a tick. The set is a hint that names the CPUs worth reading: it decides no
move, since the push reads `has_no_work` before it picks a CPU and again under both locks, and it
carries no order, so every access to it is `Relaxed`. A push that reads the set before a CPU enters
it finds that CPU at its next tick, since the backlog stands. A push that links a thread on a CPU
about to halt cannot be missed there, whichever the push read: the link comes before the clear of
the CPU's idle wake flag or the wake IPI, and the idle loop masks interrupts and sets the flag
before it checks its queues, so either the check finds the thread or the wake ends the halt (§ Idle
Thread; [scheduling-internals.md](scheduling-internals.md) § Wake Protocol Invariants).

Each CPU records in its own scheduler whether it is in the set, so it writes the shared words only
when that changes: at most two writes per CPU and tick, from a CPU that goes idle within every tick
and runs a thread at every tick. 512 CPUs share a cache line of the set. A saturated machine finds
the set empty and only reads it, and an idle one does not touch it. The case that writes most, every
CPU both halting and ticking busy in each period, costs each CPU two transfers of that line per
tick; the set is not split by node, since a push has to find an idle CPU of any node, and reading
every node's words costs the reader what the split saves the writers.

*The bound.* While some CPU has no work, a thread that a move may take waits at most
2 + floor((q + f) / c) + w ticks of the CPU it waits on before that CPU's tick moves it or its own
CPU runs it:

- One tick records the backlog and one pushes, or one alone when the load is above the threshold.
- c is how many threads a tick can move: `PUSHES_PER_TICK` (4), or the number of CPUs with no work
  at that tick when fewer.
- q counts the threads the pick takes before it: those queued ahead of it that can move.
- f counts the pushes that the locks refuse: the target was given work since the scan read it, or a
  try-lock was contended. Each uses one of the tick's attempts.
- w counts the windows of 128 CPUs of the set read before one with an idle CPU in it, one tick each:
  none in a boot of up to 129 CPUs. A CPU of the set that is not idle leaves it within its next
  tick, so such a window holds CPUs dispatched on in the last tick.

No CPU's tick but the one the thread waits on takes part, so the bound is in that CPU's ticks. A CPU
whose tick is held off does not shed its queue for as long: a tick that falls in a masked stretch is
taken at the next unmasking (§ Late Ticks), so the bound grows by the longest such stretch of that
CPU, and a virtual CPU the host does not run takes no tick until it runs again. A wake does not add
threads to such a queue while it has a choice: placement reads the loads and the running threads
themselves, never the ticks, so it passes over a CPU that runs a thread, whether or not that CPU
ticks, while a CPU of its window idles. It places a thread behind a running one, with a CPU idle
elsewhere, only in these cases (§ Thread Assignment):

- a hard affinity;
- a pass or a home pass, whose thread is to run next where it is linked;
- the save-window pin, while the thread's registers are still being saved on that CPU;
- a synchronous wake that its guard admits onto the waker's CPU, where the waker is about to block;
- an RT thread whose preferred CPU it outranks, since it runs there at once and the thread it
  displaces waits;
- a boot of more than 128 CPUs whose window holds no idle CPU;
- a placement that read a CPU idle before another wake gave it work.

The threads such a wake leaves queued are the ones the push is for. A backlog of pinned threads,
which no push can move, draws no scan.

A backlog that drains within a tick is not the push's to spread: where its threads run is wake
placement's ([scheduling-internals.md](scheduling-internals.md) § Target CPU selection
(`select_target_cpu`)). The episode leaves such a backlog on its CPU even when its threads could run
in parallel, and wake placement keeps one from forming while a CPU idles: a fair thread whose wake
does not pass goes to an idle CPU of its window when its preferred CPU runs another thread
(§ Thread Assignment). An asynchronous pipeline, a producer that wakes its consumer through a
notification or a ring's doorbell and runs on, so runs its two sides on two CPUs whenever a CPU of
the window idles, and each handoff that finds the consumer parked wakes it on its own CPU, where it
last ran; one whose handoffs never find the consumer parked wakes nothing. A notification ping-pong
of two unpinned fair threads runs apart too: the signaller's next act, its wait, is a second syscall
the wake cannot see, so each half of a round trip wakes a thread parked on an idle CPU, the cost
`ktest.notification_cross_cpu` measures. A pair that hands work back and forth in turns stays on one
CPU through IPC, whose call and reply carry the hint a notification cannot: a call or a fault
delivery places its receiver by its waker, and the reply of a `SYS_IPC_REPLY_RECV` to a
`SYS_IPC_CALL` caller places the caller by its waker when the receive parks, and when the receive
binds a queued sender passes a fair caller on the waker's CPU and places an RT caller the server
outranks away from it (§ Thread Assignment); their round trips wake no halted CPU. Two unpinned
threads that each wait on a thread of another CPU, such as the clients of two servers, can come to
share one CPU while no CPU of their window idles, and stay there while each wake keeps them there
(the sticky preferred CPU of `select_target_cpu` stays within the threshold of the least-loaded
CPU). Two threads of one RT level do not stay so: an RT wake leaves a CPU that runs or queues a
thread of its level or above for one of a lower rank, an idle CPU among them (§ Thread Assignment),
unless the save-window pin or a synchronous wake's guard keeps it there. An RT thread that outranks
the thread it shares a CPU with does stay, since it runs there at once, save when its wake is the
reply of a server that runs on there (`WakeHint::WakerRuns`, § Thread Assignment), and the lower
thread waits behind it until it blocks, the idle push moves the lower one, or, for an unpinned RT
lower thread, the RT push moves it to a CPU running a lower level (below). What the episode leaves
is bounded by the threshold: a load above it is pushed at once, so a backlog the push leaves to
break and re-form is one at a load of at most `LOAD_BALANCE_IMBALANCE_THRESHOLD` (2), the running
thread and one queued behind it.

The loads that choose a move are read without the CPUs' locks, and a CPU's `schedule()`
raises its own load for a moment under its lock: it counts every requeue of the running
thread on its own queues (such as a slice expiry, a yield, a wake preemption, the idle loop
leaving its idle thread, or a park a wake overtook, which `Requeue::IfRunnable` requeues)
before the dequeue that follows (a requeue its affinity routes to another CPU raises that
CPU's load instead, as a wake there would). A reading taken while the load is raised can pass the
threshold at a load that, settled, fails it, and a load can also change between the reading
and the move. Every move therefore decides its rule again under the two run-queue locks, where
every load change has completed, and moves nothing when it no longer holds
(`sched::PullRule`): a busy CPU's pull re-checks that the victim's load exceeds the puller's by more
than `LOAD_BALANCE_IMBALANCE_THRESHOLD`, and an idle push that its target has no work and, for a
backlog not yet confirmed, that the load is still above the threshold.

**RT push.** The moves above count threads, so they do not move an RT thread that waits behind a
thread of its own level or above on its CPU while no CPU idles and another runs a lower level: the
wake that placed it may have read ranks gone stale, or the other CPU's dispatch may have lowered its
level since. The CPU the thread waits on moves it, at its own busy tick (`timer_tick`), to a CPU
where it runs at once:

1. Under its own run-queue lock, the tick reads its waiting RT queues,
   `PerCpuScheduler::waiting_rt`: the RT queues that link a thread and that the running thread is
   not outranked by, `non_empty & RT_QUEUES & !outranking`. That is one AND of words the CPU already
   reads, and it is exact, since only this CPU records its running level and its tick runs with
   interrupts masked. A hit walks those queues from the highest for the first thread a pull may take
   (unpinned, `context_saved == 1`; `find_runnable` over that mask), whose level is the push's. So a
   CPU whose waiting threads are all pinned scans no other CPU.
2. With the lock released, `try_push_waiting_rt` reads the ranks of the other CPUs of its window
   lock-free (`PerCpuScheduler::ranks`), at most `CPU_SCAN_WINDOW` (128) of them from the CPU's
   `rt_push_cursor` ("Scan windows" above), and picks as an RT wake's placement does (§ Thread
   Assignment): of the CPUs whose effective rank is below the level, the lowest rank, then the
   lower load, then the fewest busy SMT siblings, then a CPU of its own NUMA node (§ NUMA
   Awareness), then the first read. A scan that finds none moves the cursor past its window.
3. On a target, `pull_unpinned_ready(this CPU, target, PullRule::Waiting)` moves the thread: the
   same try-locks in the same order as every pull, and the rule decided again under both run-queue
   locks. The pick is the highest movable thread of the push window, `run_queue::push_window`: the
   source's waiting RT queues, read again under its lock, that are above the target's effective
   rank, read under the target's. An empty window fails the rule (`PullOutcome::RuleFailed`), so a
   push never moves a thread that outranks its source's running thread, which runs there at the
   next return to user mode, nor one to a CPU whose ranks, read under its lock, it does not
   outrank. The pull's wake then
   preempts at the target (§ Wake Preemption): the wake IPI to a target running a thread, or,
   for an idle one waiting on its idle wake word, the clear of its flag, on which its idle loop
   dispatches the thread (§ Idle Thread).

The scan is a window so that the cost a push adds to the tick of the running thread, which is the
higher RT thread the waiting one is queued behind, does not grow with the CPU count. A full scan
reads two words per CPU, 16382 Relaxed loads at the 8192 CPUs of `MAX_CPUS`, at every tick of
every CPU holding a movable waiting thread while every other CPU runs at or above its level. A
back-off after a miss, rather than a window, would break the bound below: a CPU whose level drops
during the back-off would not be read until it ended. The window keeps the bound and caps the cost.

The bound for a movable waiting thread is one tick of the CPU it waits on in a boot of up to
`CPU_SCAN_WINDOW + 1` (129) CPUs, since the window then reads every other CPU. In a boot of n CPUs
above that it is ceil((n - 1) / 128) ticks: successive misses read successive windows, so a CPU
whose level is below the thread's at all of those ticks is read by one of them; that is 64 ticks at
8192 CPUs. Each push that a contended try-lock defers (`PullOutcome::Deferred`), or that the
re-check under the locks refuses (`PullOutcome::RuleFailed`) because, between the scan's read of the
target's ranks and the re-check, a thread was linked on the target or the target recorded a higher
level (at a dispatch, or where it applied a raise of its running thread), adds a tick, since a push
that found a target leaves the cursor where it was. One that a link or a record on the target
overtakes adds the bound again, now on the target: a thread linked there after the move, at a level
above the moved thread's, is dispatched ahead of it, and a target whose running thread was raised
compares with its old level until its next return to user mode; the moved thread then waits again,
where that CPU's pushes move it on from its own cursor, within one tick up to 129 CPUs and ceil((n -
1) / 128) ticks above. A tick pushes one thread, so each movable waiting thread that the pushes take
first adds a tick too. A thread pinned by hard affinity is never pushed; it waits for the thread
above it, as before.

What a push adds to the worst-case tick of the thread it interrupts, beyond the balancer's work
below: the waiting test, two Relaxed loads; on a hit, the walk of the waiting queues under the CPU's
own lock, two loads per thread linked there up to the first movable one; the scan, one `ranks`
sample (two Relaxed loads) per CPU of the window at or above the level, and for a CPU below it a
second sample, its load, and on a tie the `has_no_work` reads of its SMT siblings and the node tests
of the tied CPUs (§ NUMA Awareness), at most one a CPU; and, on a target, the two CPU try-locks, the
re-decision under them (the source's waiting mask, the target's ranks, and the walk of the window),
the thread's `sched_lock` try-lock, the relocation (one `remove_from_queue` and one tail link), and
the wake IPI to the target. A miss stores the cursor, a field only this CPU writes. The push takes
no lock on a miss, and every lock it takes is try-acquired, so it waits on no other CPU.

Migration goes through `pull_unpinned_ready(src_cpu, dst_cpu, rule)`, which shares the
validate-then-move core `relocate_ready_thread` with `migrate_ready_thread`:

```
pull_unpinned_ready(src, dst, rule):
    if !try_lock(min(src, dst).scheduler.lock): return   // ascending-CPU order
    if !try_lock(max(src, dst).scheduler.lock):
        unlock(min); return
    if src or dst is asked to stop: unlock both; return Deferred  // cpu-stop.md
    puller = Idle if dst.has_no_work() else Busy         // whether it runs what it takes at once
    if !rule.passes(src.current_load(), dst.current_load(), puller):
        unlock both; return RuleFailed                   // the caller's reading no longer holds
    within = rule.queues(src.waiting_rt(), dst.ranks()) // every queue; the push window for Waiting
    if within == 0: unlock both; return RuleFailed
    (tcb, prio) = src.find_runnable(within, puller, |t| t.cpu_affinity == AFFINITY_ANY
                                        && t.context_saved.load(Acquire) == 1)
    if tcb is None: unlock both; return NothingPullable  // pinned or mid-handoff only
    if !try_lock(tcb.sched_lock): unlock both; return  // taken after run-queue locks
    passed = prio is fair && (src.in_front_segment(tcb, prio)
                              || holds_callers_turn(tcb.lent_turn))
    link = Home if passed else Tail
    // relocate_ready_thread: revalidate under sched_lock, then move.
    moved = false
    if tcb.state == Ready && tcb.context_saved == 1
       && (tcb.cpu_affinity == AFFINITY_ANY || tcb.cpu_affinity == dst):
        src.remove_from_queue(tcb, prio)       // decrements src's load counter
        dst.enqueue_woken(tcb, prio, link)     // increments dst's load counter
        tcb.resident_cpu = dst
        if link == Home: dst.request_displacement()
        moved = true
    unlock tcb.sched_lock; unlock both
    if moved: wake_idle_cpu(dst)               // IPI unless the idle wake flag was set
```

The `context_saved == 1` predicate is the load-balancer liveness gate of
[scheduling-internals.md](scheduling-internals.md) § Cross-CPU TCB Ownership step 11: a
`Ready` thread with `context_saved == 0` is mid-handoff, still `current` on `src`, and
relocating it would dispatch it on two CPUs at once (#314/#293). The candidate's
`sched_lock` is try-acquired because it is taken after the run-queue locks, the reverse of
the canonical order; a failed try defers the pull. `relocate_ready_thread` re-checks
`Ready`, `context_saved == 1`, and affinity under that `sched_lock`. This closes the race
with `sys_thread_set_affinity` between the `find_runnable` predicate and the move: that
syscall writes `cpu_affinity` under the same `sched_lock`, so a pin committed before the
re-check refuses the move, and one committed after it finds the thread already on `dst`
and migrates it (or, once dispatched there, moves it at its next `schedule()`
cross-affinity requeue).

Lock order follows [scheduling-internals.md](scheduling-internals.md) § Lock Hierarchy rule 4
(ascending CPU id), and both acquisitions are **try-locks**: a move runs
from a CPU's timer tick with interrupts disabled, and several CPUs' ticks can
choose the same CPU at once. Queuing there forms a FIFO ticket convoy of
interrupts-off spinners that silences ticks, IPIs, and serial output
system-wide and livelocks the guest under host vCPU oversubscription (#375). A
contended pull is simply deferred to a later tick, and a contended idle push
goes on to another CPU of the set. Pinned threads (`cpu_affinity != AFFINITY_ANY`)
are invisible to the `find_runnable` predicate and are never migrated.

Hot-path cost per CPU per tick:
- Idle CPU: nothing. It reads no other CPU, at its tick or before its halt; a CPU that halts with
  its bit clear sets it.
- Idle push, on a busy CPU, under the run-queue lock the tick already holds: one Relaxed load of its
  own `in_idle_set`, of the run-queue mask, of the backlog episode and of the episode it recorded,
  and one Relaxed store of the latter. A CPU with queued threads and a push due also loads the words
  of the idle-CPU set up to the first non-zero one (at 128 CPUs, two), and, when the set is not
  empty, walks its queues to the first thread a move may take. Each of up to four attempts then
  reads the set's words, `has_no_work` of each CPU of the set read (at most 128, and up to the first
  of its node with no busy sibling) and of that CPU's SMT siblings, and takes the two run-queue
  try-locks and the thread's; a moved thread adds one wake.
- Busy pull: one Relaxed load of the CPU's own load, plus, with an empty queue, one Relaxed load of
  its `balance_cursor` and one per CPU of its window (at most `CPU_SCAN_WINDOW`), with, in a boot of
  up to 129 CPUs, up to two node tests (§ NUMA Awareness) for each tie on the heaviest load past the
  threshold, and in a boot above 129 CPUs a Relaxed store of the cursor when the scan finds no load
  past the threshold or its pull finds nothing pullable, or, with queued threads, one Relaxed
  increment + one Relaxed load for the victim. Scheduler locks are try-acquired only when an
  imbalance above `LOAD_BALANCE_IMBALANCE_THRESHOLD` is observed.
- The RT push's waiting test makes two Relaxed loads of the CPU's own run-queue mask and
  `outranking` under the lock the tick already holds; only a hit costs more (above, "RT push").
- `link`, under the run-queue lock it already holds: one Relaxed load of the run-queue mask
  and, when the queues hold no thread but the idle thread, one Relaxed load and store of the
  episode. `remove_from_queue`, under the same lock: when its removal empties its queue, one
  Relaxed load of the run-queue mask, and when no thread but the idle thread is then queued,
  one Relaxed load and store of the episode. `dequeue_highest` does not touch the episode.

### Placement Counters

Each thread carries seven counters of how its wakes and the load balancer placed it
(`thread::PlacementCounts`, the TCB's `placement`), which `SYS_CAP_INFO`'s
`CAP_INFO_THREAD_PLACEMENT` reads with the thread's CPU
([syscalls.md](syscalls.md#sys_cap_info-36) § `SYS_CAP_INFO` (36)). They are diagnostics: no
kernel path reads them to decide. ktest's round-trip benchmarks report them for the two threads of
each round trip, so a result line names whether the round trips stayed on one CPU or paid a wake
of another ([core/ktest/README.md](../../ktest/README.md)). ubench's `pipeline` reports them for
a producer and a consumer thread, neither pinned
([services/ubench/README.md](../../../services/ubench/README.md)).

| Counter | Counts |
|---|---|
| `remote_wakes` | Wakes (`enqueue_and_wake`) that linked the thread on a CPU other than the waker's, each of which cleared that CPU's idle wake flag or sent it a wake IPI ([scheduling-internals.md](scheduling-internals.md#wake-protocol-invariants) § Wake Protocol Invariants) |
| `idle_wakes` | Of those, the wakes whose CPU ran its idle thread at the link, which halts or waits while it has no work, so that the thread waited for the CPU to leave its halt or wait |
| `wake_moves` | Wakes that linked the thread on a CPU other than its `resident_cpu` |
| `pulls` | Load-balancer pulls, idle pushes and RT pushes that moved the thread (`pull_unpinned_ready`, § Load Balancing) |
| `sync_wakes` | Synchronous-hint wakes that reached the synchronous wake rule (§ Thread Assignment) |
| `sync_local` | Of those, the wakes the rule placed on the waker's CPU |
| `front_steals` | Of the pulls, those that took the thread out of its source CPU's front segment while the scan for that destination skips the segment, by the rule as that scan read it (§ Load Balancing): none, unless the scan breaks that rule. ktest's `load_balance_handoff_steal` asserts it stays zero |

The first four count a wake only when it links the thread: a wake that finds it running, already
linked, stopped or exited counts nothing. A thread's start, an affinity migration and a requeue of
the running thread are not wakes. Each of their increments holds the thread's `sched_lock`, as
`front_steals`'s does at the pull it counts, so each counter has one writer at a time and a load and
a store make the increment. The synchronous wake rule's two count its decisions where it takes them
(`place_wake`), from its own result, before the link and without the thread's lock, so each
increment is a `Relaxed` atomic add. A reader takes no lock and reads each counter `Relaxed`, a
snapshot. Each counter is a free-running 32-bit count that wraps, so a reader takes the wrapping
difference of two reads. The CPU the selector reports is `resident_cpu`, read under the thread's
`sched_lock`: the CPU the thread was last linked on or dispatched on.

---

## SMT Awareness

On systems with Simultaneous Multi-Threading (Hyper-Threading on Intel, SMT on AMD),
multiple logical CPUs share physical execution resources on the same core. The kernel records
which CPUs share a core and, among CPUs of equal load, places work on a CPU whose siblings are
idle, so threads spread across cores before they share one.

SMT siblings are not an isolation boundary. The scheduler places threads of different processes
on the siblings of one core at once, and contention for the resources the siblings share is a
channel between them; the scheduler does no core scheduling by trust, and core scheduling keyed
on a security domain is not implemented ([#1086](https://github.com/kottlerg/seraph/issues/1086)).
The system's posture is [docs/capability-model.md](../../../docs/capability-model.md)
§ Microarchitectural Isolation.

### Topology Detection

Each CPU records its core key, a value equal for exactly the logical CPUs that share one core
(`arch::current::cpu::core_key`, [arch-interface.md](arch-interface.md) § cpu), in its
slot of the per-CPU `CORE_SLOTS` slab (`topology::record_this_cpu`): the boot CPU in
Phase 8 before it starts the APs, each AP in `kernel_entry_ap` before it reports itself
online.

- **x86-64**: the x2APIC ID with the SMT level's bits shifted out. The topology leaf is
  `CPUID` 1FH where the CPU enumerates it, else 0BH; the shift is the `EAX[4:0]` of its SMT
  level (level type 1). A CPU with no SMT level shifts by 0, each logical CPU a core of its own,
  and a CPU whose leaf enumerates no level keys by its CPU index, with the same result.
- **riscv64**: each hart is a core of its own, keyed by its CPU index. The ISA defines no
  register that names a hart's core; the platform describes the grouping in the device tree
  (`cpu-map`) or ACPI (PPTT), which the bootloader does not parse. That parsing waits until a
  platform Seraph supports has multithreaded harts.

Once every AP is online, the boot CPU links each core's CPUs into a ring
(`topology::build_sibling_rings`): the per-CPU `SIBLING_RING` slab holds, for each CPU, the
next CPU of its core in ascending index order, wrapping, and a CPU alone on its core links to
itself. The boot CPU halts by name when a CPU recorded no key, and logs
`topology: N core(s), at most M thread(s) per core`. It publishes the ring with a Release
store; it is read-only from then on, and a reader before the publication sees no siblings. A
ring holds one entry per CPU, where a CPU set per core would cost a CPU-count-wide mask per core
([docs/coding-standards.md](../../../docs/coding-standards.md) § CPU-Count Width), and a reader
walks only the CPUs of one core. `SYS_SYSTEM_INFO(SmtSibling)` reports it
([syscalls.md](syscalls.md) § SYS_SYSTEM_INFO).

### Scheduling Preference

A sibling is busy when `PerCpuScheduler::has_no_work` fails for it: it runs a thread other
than its idle thread, or queues one. The read is lockless and Relaxed, and a sibling that
changes state under it costs one placement its tie-break, never correctness.

- **Placement** (`select_target_cpu`, § Thread Assignment): a tie on the least load goes to the CPU
  with the fewest busy siblings, then to a CPU of the thread's NUMA node (§ NUMA Awareness), then to
  the first read, the lowest index in a boot of up to 128 CPUs. An RT thread's key is its rank first
  and the load second, and its ties go the same way. The rings are walked only for the CPUs that tie
  on the least key seen so far, and no more once a CPU of an idle core holds it on the thread's
  node, which on a machine of one node is every CPU's. A fair thread's sticky preferred CPU is still
  taken first when it idles, or, while no CPU of the window idles, when its load is within the
  threshold, since the caches it holds outweigh the spread. An RT thread keeps its preferred CPU
  only when it runs there at once. The save-window pin and a synchronous wake's waker CPU, when its
  guard holds, come before both, and a hard affinity still wins.
- **Idle push** (`idle_cpus::choose`, § Load Balancing): of the idle CPUs it reads, the push takes
  the one with the fewest busy siblings, so a CPU of an idle core before one whose sibling runs a
  thread. The preference costs no tick.
- A busy CPU's pull (`try_pull_balance`) takes no account of siblings: its own core is busy already.

The preference is soft: when every core has a busy CPU, threads go to siblings as the loads
direct, and affinity is unchanged. On a machine without SMT every CPU is alone on its core, no
CPU has a busy sibling, and placement and the idle push behave as they would without the
preference.

---

## NUMA Awareness

On a machine of more than one NUMA node, each range of memory lies on one node, and a CPU reaches
another node's memory at the greater relative distance the firmware reports
([syscalls.md](syscalls.md) § `SYS_SYSTEM_INFO` (43), `NodeDistance`). memmgr backs a thread's page
faults from the node of the CPU whose receive thread takes the fault, the faulting CPU's node
whenever it can ([services/memmgr/docs/memory-pool.md](../../../services/memmgr/docs/memory-pool.md)
§ Per-CPU caches), so a thread's pages lie mostly on the nodes it ran on when it touched them. The
kernel migrates no page, so a thread that moves to another node leaves those pages behind for good.

### Scheduling Preference

The node is the last term of every scan that chooses among CPUs, and never a cost: a CPU of the
thread's node wins only over CPUs that every other term ranks alike, so no scan chooses a CPU that a
node-blind scan would rank below another, and no thread waits, and no CPU idles, for a node. The
node is read only on such a tie, by the node test (`sched::on_other_node`): an Acquire load of the
node count and, on a machine of more than one node, the `numa::cpu_node` reads of the two CPUs it
compares. On a machine of one node no node is read and every scan chooses as it would without the
term.

- **Placement** (`select_target_cpu`, § Thread Assignment): the thread's node is the node of its
  `resident_cpu`. A fair thread's key is the load, then the busy SMT siblings, then the node; an RT
  thread's is the rank, then the load, then the busy siblings, then the node. A thread that has
  never been dispatched reads no node, by whatever path it starts (a `SYS_THREAD_START`, or the
  release of a start an address-space hold deferred), since its `resident_cpu` is the 0 it was
  created with, which would draw every new thread to CPU 0's node. Its first dispatch sets
  `ThreadControlBlock::dispatched`, which placement reads as a hint. A sticky preferred CPU, the
  pass, the save-window pin and a synchronous wake come before the scan and are unchanged; they keep
  a thread on the CPU it last ran on, or put it on its waker's, whose node may differ.
- **RT push** (§ Load Balancing): among the CPUs the push ranks alike, one of the pushing CPU's
  node, where the thread waits.
- **Idle push** (§ Load Balancing): among the idle CPUs with the fewest busy siblings, one of the
  pushing CPU's node, where the thread waits.
- **A busy CPU's empty-queue pull** (§ Load Balancing): in a boot whose window holds every other
  CPU, a tie on the heaviest load past the threshold goes to a CPU of the busy CPU's node. In a
  larger boot the scan takes the first CPU past the threshold in its window's order, which the
  node does not change, so that the cursor skips no CPU.

The node ranks after the busy SMT siblings: an idle core of another node takes a thread before a
CPU of its own node whose sibling runs a thread. Each order gives up something the other keeps,
the shared core's throughput against the remote misses, and neither cost can be measured on the
emulated machines the project tests on, which report node distances but model no remote latency;
with the node last, no placement is worse than a node-blind one on any machine. Waiting for a CPU
of the thread's node, a larger imbalance threshold across nodes, placing an IPC pair by node rather
than on the waker's CPU, and moving pages with their thread each trade run delay or IPC locality for
memory locality, and stay unbuilt until two-node hardware measures them
([#2277](https://github.com/kottlerg/seraph/issues/2277)).

---

## Preemption

### Timer-Driven Preemption

The preemption timer (started on the BSP in [Phase
5](initialization.md#phase-5-architecture-hardware-initialisation) and on each AP during its [Phase
8](initialization.md#phase-8-scheduler-and-smp-bringup) startup) fires at the configured periodic
interval on each CPU that runs a thread. An idle CPU stops this tick, and its timer then fires when
it has work there (§ The Stopped Tick). The tick handler, `timer_tick`, runs:

```
timer_tick():
    heartbeat                                 // scheduling-internals.md § Softlockup Watchdog
    if current != idle:                       // on an idle CPU, its loop does these (§ Idle Thread)
        leave the idle-CPU set, if in it      // § Load Balancing, "Idle push"
        if shadow_stack::enabled():
            stack_guard::flush_if_behind()    // memory-internals.md § Shadow-Stack Pages
        if sole_reference::work_pending():    // the table has work, left on any CPU
            post_return_work(SOLE_REF)        // this CPU's next return makes a pass
        jitter::sample(Tick)                  // entropy.md
        if a watchdog dump is owed here: watchdog_dump_resume()
        klog::signal_pending()                // kernel-log.md § Reader notification
    if cpu != 0: bsp_stall_check()            // after the dump's step: one batch a tick
    vmgenid::poll_log(); klog::check_stall()  // whichever CPU ticks first; one read each
    sleep_check_wakeups(cpu)                  // this CPU's own sleep list
    if cpu == 0:                              // BSP only
        watchdog_tick_and_check()
    run_limit::tick(current)                  // count toward the run limit (§ Run Limit)
    match fair::tick(current):                // the turn, then the slice; the fair clock
        Idle:                                 // zero slice: the idle thread
            idle_tick::settle(); return       // stop the tick, or let it go on (§ The Stopped Tick)
        RunsOn:                               // a due or a passed thread may have requested its
            reschedule = false                // displacement, for the return (§ Wake Preemption)
        Expired:                              // slice_remaining = quantum_ticks(current_level)
            reschedule = true
    if a movable RT thread waits on this CPU:  // waiting_rt + find_runnable, under its lock
        try_push_waiting_rt(cpu, its level)   // § Load Balancing, "RT push"
    if a backlog is due (idle_push_due):      // confirmed, or past the threshold; under its lock
        try_push_to_idle(cpu)                 // § Load Balancing, "Idle push"
    try_pull_balance(cpu)
    leaves = !reschedule && marked_to_leave(current)   // under current.sched_lock, below
    if !reschedule && !leaves: return
    if preemption_disabled():                 // see § Kernel-Mode Preemption Points
        if reschedule: owe_expired_slice()    // a thread queued in its queue or higher
        return
    schedule(reschedule ? Requeue::Always     // requeue at its queue's tail, then dequeue_highest
                        : Requeue::Preempted) // keep its turn and slice where it is linked
```

Each CPU's tick services its own sleep list (`sleep_check_wakeups`), waking the timed-out sleepers
that parked on that CPU (see [thread-lifecycle-and-sleep.md § Sleep List
Invariants](thread-lifecycle-and-sleep.md#sleep-list-invariants)). Only CPU 0's tick runs the
softlockup watchdog (`watchdog_tick_and_check`).

On slice expiry the current thread goes back to the tail of its run queue (its RT level's, or
the fair queue), and `dequeue_highest` picks the next thread; an expiry inside a
preemption-disabled window defers that requeue to the thread's next return to user mode
(§ Kernel-Mode Preemption Points). If no other thread is queued in
its run queue or a higher one, the current thread is reselected and keeps running with no
context switch, even though its slice expired.

This ensures that a thread alone at the highest non-empty queue is never preempted needlessly
— only when a peer or superior competitor exists.

The tick does not decide a preemption by a queued thread that outranks the running one: that is
decided at the interrupt's return to user mode, as at every other (§ Wake Preemption).

**A due or a passed thread.** A tick that finds a fair thread other than the idle thread running
advances the CPU's fair clock and the thread's count of ticks run (`PerCpuScheduler::fair_tick`,
under the CPU's run-queue lock). When the slice has not expired, the tick asks to displace the
thread (`request_displacement`), as a home pass does, in two cases:

- the thread has run its level's quantum, on whatever turns, and a passed thread waits, or one that
  gave way and is due (§ Run Queue Structure, "The count of ticks run");
- a thread at the tail of the fair queue is due (§ Run Queue Structure, "The due point"), unless a
  dispatch took the running thread from the tail, the tick was charged to a turn or slice of its own
  rather than to a caller's turn, and the thread has not been raised since that dispatch.

The decision at the interrupt's return to user mode links the thread into the front segment, keeping
its turn and the rest of its slice, and the waiting thread runs. An expired slice requeues the
thread at the tail at this tick anyway.

**A thread marked to leave.** A tick whose slice accounting asks for no reschedule still deschedules
the running thread when it is to leave its CPU: it is `Stopped` or `Exited` (an address-space hold,
an object teardown), an address-space hold marked it (`HoldMark::Pending`), or its hard affinity
names another CPU (`SYS_THREAD_SET_AFFINITY`). The tick reads the three fields under the thread's
`sched_lock`, which it takes holding no other lock, and calls `schedule(Requeue::Preempted)`, whose
requeue then drops the stopped or exited thread, stops the held one and links the moved one on its
new CPU, as at any `schedule()`. The check does not depend on the slice or on a turn the thread runs
on (§ Time Slice Policy): a fair server serving a backlog on its callers' lent turns charges no
slice at a tick, and leaves at the tick all the same. The thread therefore leaves its CPU at the
first tick with preemption enabled after the mark, or earlier at its own park or yield or at its
preemption by a thread that outranks it, so within one tick, inside the one-slice bound
`SYS_THREAD_SET_AFFINITY` and `SYS_ASPACE_HOLD` state ([syscalls.md](syscalls.md)). A tick inside a
preemption-disabled window leaves it there, as it leaves a thread whose slice expired there (§
Kernel-Mode Preemption Points).

While the sole-reference table has work, each tick of a CPU that runs a thread posts its CPU's
`SOLE_REF` return-work bit, so that CPU's next return to user mode makes a drain pass, whichever CPU
made the mark or left the fired nodes; an idle CPU's loop drains without the tick (§ Idle Thread)
([capability-internals.md](capability-internals.md#sole-reference-observers) § Sole-Reference
Observers; [scheduling-internals.md](scheduling-internals.md#return-work) § Return Work).

### The Stopped Tick

An idle CPU stops its periodic tick (`sched::idle_tick`). Its next timer interrupt then comes when
its timer has work, not a period later.

**The stop.** The idle CPU's own tick stops the tick, so an idle shorter than a tick writes no timer
register. The interrupt arms the next tick on entry, as on any CPU. Where `timer_tick` would return
for the idle thread, `idle_tick::settle` arms the timer again for the first of these times:

| Due time | Set by |
|---|---|
| The longest idle interval from this tick, `LONGEST_IDLE_MS` (500 ms) | What the watchdog allows between two timer interrupts of a CPU: the cadence of its scans, `DETECTOR_SCAN_INTERVAL_MS` ([scheduling-internals.md](scheduling-internals.md) § Softlockup Watchdog, **Time without a tick**) |
| The first clock value of the tick the earliest deadline of the CPU's sleep list falls in | `SleepList::earliest`. A thread lists itself only on the CPU it runs on, so no other CPU adds an earlier one |
| The next stuck-entry check, on an x86-64 CPU that owns a level-triggered line | `ioapic::check_due`, `CHECK_PERIOD_MS` (100 ms) after the last check |
| The time the kernel log's reader stalls, while a record is unread | `klog::stall_due_us` ([kernel-log.md](kernel-log.md) § Readers) |

The tick goes on when the first of them comes no later than the next tick, which holds for sleepers
a full batch left due. It also goes on while a thread is queued on the CPU, while a stop is asked of
it, and, on the BSP, while the watchdog is part way through an owed-wake pass or an all-idle sweep,
which move on one step per tick. A thread queued after that check is followed by its waker's store
or IPI, which ends the idle (§ Idle Thread).

**The restart.** The dispatch that takes the CPU off its idle thread starts the tick again, a period
from then, before the thread runs (`idle_tick::restart`, from `schedule_dispatch`), so every thread
but the idle thread has its tick: its slice, its run limit and the duties of § Timer-Driven
Preemption. A switch from any other thread does not read the mark. A switch from the idle thread
reads it, and only when the tick is stopped reads the clock and writes the timer.

The mark is `PerCpuScheduler::tick_stopped`, which only its own CPU reads or writes. Each write of
the timer is made with a write of the deadline the next tick is measured against (§ Late Ticks),
with interrupts masked. A CPU that stops ([cpu-stop.md](cpu-stop.md)) turns its timer off and clears
both.

**The local APIC timer without the TSC deadline.** A CPU without TSC-deadline mode has its tick from
the local APIC timer's periodic mode, which re-arms in hardware. It stops its tick as every other
CPU does: the stop puts the timer in one-shot mode with the count to the due time, and the restart
puts it back in periodic mode, so a CPU that runs a thread writes no timer register at a tick. The
restart stops the one-shot's count before it changes the mode and writes the period's count last
(`timer_rate::periodic_start`): a timer put in periodic mode over that count, as little as 1 when
the stop found its due time passed, interrupts without pause until the period's count is written,
and an emulator that raises each of those interrupts can hold that write off for minutes. The
fallback does not keep its tick on an idle CPU: such an x86-64 machine would idle as no other
machine does, and QEMU's emulator, which has no TSC-deadline mode and on which most x86-64 boots of
continuous integration run, would never run a stopped tick. A one-shot count that has run out raises
nothing more, so a tick that finds the tick stopped and does not stop it again restarts it. The
count is 32 bits at divide-by-16, which holds the longest idle interval of a timer clocked at up to
137 GHz; a longer one is cut to what it holds, and the interrupt comes early.

**What an idle machine shows.** A CPU with no level-triggered line and no sleeper takes two timer
interrupts a second. A check that any CPU's tick makes is then made up to `LONGEST_IDLE_MS` later on
a machine whose every CPU idles: the log line of a VM generation change ([entropy.md](entropy.md)),
and the first stuck-entry check of a line routed to a CPU whose tick is already stopped. The
all-idle detector's threshold is that much longer than the least time work waits before it is
reported ([scheduling-internals.md](scheduling-internals.md) § Softlockup Watchdog).

### Late Ticks

Each CPU's timer interrupt, on entry and before `timer_tick`, reads the monotonic clock once,
compares it with the deadline the previous tick armed, and arms the next
(`sched::late_tick::on_tick`). The deadline is the previous tick's entry plus a period, or the time
an idle CPU stopped or restarted its tick for since (§ The Stopped Tick). It is a value of that
clock and not of the counter: the TSC deadline or `stimecmp` holds the counter value it converts
to, and x86-64's local APIC timer, which counts down on its own, holds none
([arch-interface.md](arch-interface.md) § `timer`). A tick that entered a whole tick period or more
past its deadline is recorded in a ring of 32 records in the CPU's `CpuDiag` (`LATE_TICK_RING`):
the deadline in microseconds on the `ElapsedUs` clock, the tick's lateness, and the host part of
it, the part the kernel can prove the guest did not cause. The rest of the lateness is the guest's.
The lateness and the host part are in microseconds, each saturating at `i32::MAX`
(`late_tick::SPAN_MAX`, about 35.8 minutes), so that `LATE_TICKS_SPAN`'s word, which the syscall's
primary register returns, never reads as a negative error code. On an idle CPU another interrupt
can come first, with the stopped tick's deadline past already, and bring a thread whose dispatch
restarts the tick: the restart then writes the record in the tick's place (`late_tick::restart`),
all of its lateness the guest's. What the tick interrupted decides the host part
(`sched::late_tick::classify`):

- **User mode, at a PC other than the one this CPU's last return to user mode resumed at:** all
  of it. Every return to user mode stores the low 32 bits of the PC it resumes at in the CPU's
  `PerCpuData::user_resume_pc` (`user_resume_store_asm!` on each architecture,
  [arch-interface.md](arch-interface.md) § `timer`). Interrupts are enabled by the return itself,
  and neither `sysretq`, `iretq` nor `sret` opens an interrupt shadow, so a tick pending at the
  return is taken before the first user instruction, at the stored PC. A tick taken at another
  PC fell due after user code ran with interrupts on, and nothing in the guest kept it from being
  taken. The slot is the 32-bit word beside `return_work`, so the per-CPU block keeps its size; a
  PC that differs from the resume PC only above its low 32 bits reads as the resume PC, which
  counts the tick as the guest's.
- **User mode at the resume PC:** none. The tick may have fallen due while the kernel ran with
  interrupts masked before the return.
- **The idle halt:** the time from the later of the deadline and the halt's stamp. The idle loop
  stamps the clock right before it halts (`note_halt`). Once the halt returns, the stamp is cleared
  (`end_halt`), or suspended until the next wait when no interrupt and no wake ended it
  (`suspend_halt`), and a tick from there on is classified as kernel mode; every other interrupt
  taken in kernel mode clears it on entry, so a tick such an interrupt delays is too.
- **Kernel mode anywhere else:** none.

So the host part holds no time the kernel ran with interrupts masked, apart from the handler of an
NMI (x86-64) or SSE event (riscv64) taken in the idle halt, which leaves the halt's stamp in
place: microseconds, apart from a watchdog report, which fails the run in any case. An NMI or SSE
event taken in user mode returns through a store, so a tick it delays is the guest's; a
spurious interrupt (x86-64 vector 255) stores nothing, and a tick pending at its `iretq` is the
host's, for the nanoseconds of that delivery. Unit tests of `sched::late_tick` read the kernel's
sources: one counts the returns to user mode in every file of each architecture against the store's
uses, so an exit added without the store fails `cargo xtask test`, and another checks at each store
that the register stored is the one last loaded from its frame's resume-PC slot, with nothing
between that could write it, and on riscv64 that the syscall return loads `sepc` after the
dispatcher's step past the `ecall`. The value stored is so checked textually, not at run time: no
test observes a tick taken at a return's resume PC, since no kernel path holds interrupts masked for
a tick period.

The record attributes tick lateness; it does not detect masked spans, which the hardlockup
detector and the softlockup watchdog do. One limit follows. Under TCG without icount, QEMU's
main-loop thread raises the timer's interrupt: when the host holds that thread while the vCPU
runs, the tick cannot be taken before the hold ends, whatever the guest does, and the record
rightly counts the lateness from the deadline as the host's; a guest masked span that ended
inside that hold is hidden behind it. Under KVM the timer is delivered on the vCPU's own thread at
the next instruction boundary with interrupts on, and under icount the vCPU thread runs expired
timers at their exact deadlines, so no such hold arises. A masked span that recurs shows as guest
lateness at every instance no hold coincides with.

A thread reads its own CPU's ring through `SYS_SYSTEM_INFO(LateTicks)` and a cursor in its TCB
(`LateTickCursor`), which the thread's first call on a CPU, and a call after its cursor was set on
another CPU, set at that CPU's next record ([syscalls.md](syscalls.md) § `SYS_SYSTEM_INFO`). The
tick and the restart are the ring's only writers and the call its only reader, all on the CPU with
interrupts masked. The fast path, a tick on time, is one clock read shared with the timer's re-arm
(x86-64 periodic mode, which re-arms in hardware, reads the TSC for the record alone), two loads
and two stores; the classification and the write are out of line
([hot-path-account.md](hot-path-account.md)).

### Wake Preemption

A thread queued on a CPU outranks the CPU's running thread when the highest non-empty run queue
other than the idle queue is above the queue of the running thread's level
(`PerCpuScheduler::outranked`): any RT level outranks a fair level and the idle level, and a higher
RT level a lower one. No level outranks its own, so one fair level never outranks another, all of
them sharing the fair queue, and threads of one RT level share it round-robin; a home pass's
displacement (below) is no outranking. The running level is the one the CPU recorded at the thread's
dispatch, or where it applied a change of the thread's priority (`current_level`, § Changing a
Thread's Priority).

The test each return makes is one AND: `PerCpuScheduler::set_current_level` stores, beside the
level, the `non_empty` bits of every queue above the level's queue (`outranking`), so a queued
thread outranks the running one exactly when `non_empty & outranking` is not zero. A return
reaches its CPU's scheduler through `PerCpuData::scheduler`, a pointer to the CPU's own entry of
the scheduler slab that `percpu::init_storage` sets once: on x86-64 at `gs:[88]`
(`PERCPU_SCHEDULER_OFFSET`), on riscv64 at `88(tp)`. The test is inlined at each return as one
load of that pointer, the loads of `non_empty` and `outranking`, an AND and a branch
(`sched::preempt_if_outranked`); only a hit calls the rest of the decision
(`sched::preempt_outranked`). Counted under icount at one CPU, the test adds 6 instructions to
a syscall on x86-64 and 5 on riscv64 in the release profile, 10 and 8 in the debug profile, whose
checks of the pointer's alignment and nullness the release profile drops. Both words are read
Relaxed: a link the CPU made itself precedes the test in program order, and a link from another
CPU is followed by its wake IPI, whose own return tests again, or, when it cleared the CPU's idle
wake flag, precedes the idle loop's dispatch
([scheduling-internals.md](scheduling-internals.md#wake-protocol-invariants) § Wake Protocol
Invariants).

A CPU decides at every return to user mode that can follow a link with no wake IPI pending
(`sched::preempt_if_outranked`), and when a queued thread outranks the running one it calls
`schedule(Requeue::Preempted)`, or `schedule(Requeue::Always)` when the running thread owes an
expired slice (§ Kernel-Mode Preemption Points). The decision runs when the CPU's `PREEMPT`
return-work bit is set, which a link, or a priority change's move of a queued thread (`relink`),
leaving a queued thread outranking the running one posts, as does the wake IPI's handler, so a
return with nothing to decide makes one test
([scheduling-internals.md](scheduling-internals.md#return-work) § Return Work):

- the end of every syscall (`syscall::finish_syscall`), after the syscall delivery point of
  upcalls ([fault-handling.md](../../../docs/fault-handling.md#asynchronous-upcalls) § Asynchronous
  Upcalls): a self-wake the syscall made, or a wake IPI a preemption-disabled window absorbed;
- the end of every interrupt taken from user mode (x86-64 `irq_dispatch`, riscv64
  `trap_dispatch`), after the handler's acknowledgement, the sole-reference drain pass
  ([capability-internals.md](capability-internals.md#sole-reference-observers) § Sole-Reference
  Observers) and the interrupt delivery point of upcalls: the wake IPI of a cross-CPU wake, the
  timer, device and TLB-shootdown interrupts, whose handlers can wake a thread on the CPU
  themselves, and the drain's posts, which can too;
- the end of every exception taken from user mode that resumes the thread (x86-64
  `exception_handler` and `page_fault_handler`, riscv64 `trap_dispatch`): fault delivery can
  link a thread on the CPU and absorb a wake IPI in a preemption-disabled window;
- a user thread's first entry to user mode (`sched::user_thread_trampoline`), after the same
  delivery point as an interrupt's return: a thread can have been linked on the CPU since the
  dispatch, or by the delivery.

Where the return is an upcall delivery point, the delivery comes first and the decision after it,
and a thread the decision preempted passes the delivery point again, then the decision, when it is
dispatched again (`sched::interrupt_return_work`). An upcall posted while it waited on the run
queue, for which no CPU is prodded since the thread runs nowhere, is so delivered at this return,
and a thread a delivery linked on the CPU, or whose wake IPI a delivery absorbed, is decided before
the thread returns. An exception's return is no delivery point, but a thread preempted there
passes the interrupt delivery point when it is dispatched again, as a thread an interrupt preempted
does (`sched::exception_return_work`;
[fault-handling.md](../../../docs/fault-handling.md#delivery-points) § Delivery points).

The decision is skipped during the BSP boot transient, while preemption is disabled, and for the
idle thread, whose loop takes queued work itself (§ Idle Thread). Syscall context stays
non-preemptible (§ Kernel-Mode Preemption Points): a wake made or absorbed inside a syscall takes
effect at its exit.

`Requeue::Preempted` links the preempted thread at the head of its own queue, keeping its
remaining slice, in both classes: it has not finished its turn, and at the tail every peer of its
level would overtake it, costing it a turn per outranking wake and, for a fair thread, breaking
the one-turn bound of § Scheduling Classes. Slice expiry and a yield requeue at the tail
(`Requeue::Always`). A preempted thread whose hard affinity now names another CPU is linked at
that CPU's tail, as any requeue its affinity routes there (§ Active migration on affinity change).

**A displacement.** One fair thread displaces another in four cases: a home pass (§ Thread
Assignment) that links a fair caller into the front segment of a CPU running a fair thread other
than its idle thread; a pull that keeps a passed thread's pass (§ Load Balancing), which links it
into the puller's front segment the same way; a tick that finds a thread at the tail of the fair
queue due; and a tick that finds a passed thread waiting for a running one that has run its quantum
(§ Timer-Driven Preemption, § Run Queue Structure). Each names the thread the CPU runs, under the
CPU's run-queue lock, in the CPU's displacement request (`PerCpuScheduler::request_displacement`)
and posts `PREEMPT`. When the decision at the CPU's next return to user mode finds no queued thread
outranking the running one, it takes the request (`sched::requeue_if_requested`) and, when the
request names the running thread and that thread's recorded level is fair, calls
`schedule(Requeue::Displaced)`, which links the thread in the front segment behind the passes there
(§ Run Queue Structure), keeping its turn and the rest of its slice. When a queued thread outranks
the running one and the request names it, the preemption requeues it the same way, so the caller
does not wait behind it once the RT work is done. In both branches a slice the running thread owes
comes first: the decision takes the debt with the request and calls `schedule(Requeue::Always)`,
which links the thread at its queue's tail, as the expiry the tick deferred would have (§
Kernel-Mode Preemption Points). The request is never applied to an RT thread or to a thread other
than the one it names: `schedule()` clears it under the same lock where it selects another thread,
so a request names the running thread or none. A selection of the same thread
(`sched::fair::settle_reselected`) clears it when the link the thread was taken from put it behind
the threads it owed the CPU to (a requeue at the tail or a displacement, or the tail link of a wake
inside its block window), which pays the request, and keeps it for the next return to user mode when
the thread was linked at the head (a preemption's requeue, or a home pass inside the block window),
which pays nothing. The debt of an expired slice is cleared or kept with it, and what is kept posts
`PREEMPT` again, since the return whose work made the selection may have taken the bit. A thread
that `schedule()` made current and hands back before it runs (a deferred dispatch, whose registers
another CPU has not yet saved) returns to where it stood, keeping its turn: to the head, or, taken
from the tail of the fair queue, to the first place there with its due point, unless its level
changed since the claim (§ Run Queue Structure). The claim is undone, and a request made since that
names the thread is dropped with it: the thread has run nothing, so a caller passed home meanwhile
waits behind it when it was itself passed or is due, and goes ahead of it otherwise, as if no claim
had been made. A home pass that finds the caller still the thread its CPU runs, the reply having
come inside the caller's block window, links it at the head and makes no request: the CPU's
`schedule()` re-selects it, as it would have run on had it not blocked, a request made before it
still standing, and the thread a displacement would name is the caller itself. A decision that the
boot transient or a preemption-disabled window declines keeps the request and posts `PREEMPT` again.
A caller-sized syscall ends its call between batches for a request as it does for an outranking
thread (`syscall::long_call::stops_after_batch`).

**Latency bound.** A cross-CPU wake of an RT thread onto a CPU whose running thread it outranks runs
within the waker's release of the thread's `sched_lock` and of the target's run-queue lock, the wake
IPI's delivery, the target's longest interval with interrupts masked or preemption disabled (bounded
by [scheduling-internals.md § Lock Hierarchy](scheduling-internals.md#lock-hierarchy) and by the
length of the syscall the target is in), and `schedule()` with its switch; there is no tick term. A
self-wake runs at the waker's syscall or interrupt exit. A timed wake adds the delay from its
deadline to the timer's wake, which [thread-lifecycle-and-sleep.md § Timed-Wake
Delay](thread-lifecycle-and-sleep.md#timed-wake-delay) states term by term, among them a carried
park's retries, bounded by the parks carried ahead of it on its CPU. The bound holds for the CPU the
wake's placement chose, which for an RT thread is one it outranks whenever an eligible CPU of the
placement's window runs and queues only lower levels (§ Thread Assignment), the window holding every
CPU in a boot of up to 128 CPUs (§ Load Balancing, "Scan windows"). An RT wake is placed behind a
running thread of its own or a higher level when every eligible CPU of that window runs or queues
such a thread, when hard affinity, the save-window pin or a synchronous wake's guard places it, and
when the levels its placement sampled went stale before its link (two wakes placed on one CPU at
once). An unpinned thread so waiting, or one left waiting when another CPU's dispatch lowers that
CPU's level, is moved by the RT push of the CPU it waits on (§ Load Balancing, "RT push") to a CPU
whose running and queued threads it outranks, where the pull's wake preempts as above: within one
tick of the CPU it waits on in a boot of up to 129 CPUs, and within ceil((n - 1) / 128) such ticks
in a boot of n CPUs above that (64 at the 8192 of `MAX_CPUS`). Each push that a contended try-lock
defers, or that the re-check under the locks refuses (a thread linked on the target, or a higher
level recorded there, since the push read its ranks), adds one tick; each push that such a dispatch
or record on the target overtakes adds that bound again, on the target; each movable waiting thread
that the CPU's pushes take ahead of it adds one tick, since a tick pushes one thread. A thread waits
for the higher one to block, yield or expire only while no CPU it may run on runs and queues only
lower levels: when every such CPU runs or queues its level or above, or when hard affinity pins it.

**Timed wakes** stay on the tick (§ Timer-Driven Preemption): every ABI timeout is in
milliseconds and the tick is 1 ms, so a timer armed for a deadline itself buys no resolution the ABI
can ask for. A CPU whose tick is stopped arms its timer for the tick its earliest deadline falls in
(§ The Stopped Tick), so its sleepers wake no later than under a running tick. Each
CPU's tick expires the sleepers that parked on that CPU, from its own sleep list, in a bounded
batch ([thread-lifecycle-and-sleep.md](thread-lifecycle-and-sleep.md#sleep-list-invariants) § Sleep
List Invariants). The wake a tick makes preempts wherever it is placed, as any other wake.

### Service Call Latency

A fair thread's call to a fair service is not delayed by the fair threads queued on its CPU, by
the rule of § Thread Assignment and the turn of § Time Slice Policy:

- **The rule.** The call, the reply and a fault delivery pass the woken thread: it is linked on its
  waker's CPU ahead of every fair thread queued there, or, when the waker blocks and nothing queued
  there runs first, switched to directly (§ Thread Assignment). A server that the call bound runs on
  its caller's turn, which the call moved to it, one woken at a wait set on its own until its
  receive binds the call, and the reply moves what is left back. A reply to a caller pinned to
  another CPU passes it home there instead, displacing the fair thread that CPU runs (§ Wake
  Preemption).
- **The bound.** For a fair thread T that calls a fair server S, while T's turn lasts, the call
  completes within the time S's request path takes, two switches, the RT work on the CPUs that run S
  and T meanwhile, and two waits. A call with a receive thread of S parked and no backlog, as a
  probe of a service that answers one caller at a time makes, has neither.
  - *For S to take the request*, when no receive thread is parked at the call: for one that waits at
    the endpoint's wait set, its way to the receive, on its own turn, a tail's wait more when that
    turn runs out on the way, and the sources its loop serves first; else the requests queued on S
    ahead of T's, and the time S is off its CPU meanwhile. S leaves it for the passed threads there,
    the callers it answered among them, at most once for each quantum of S's level that it runs, and
    for the due threads at the tail at most once for each due turn. Each time it is back within one
    turn of its CPU's queue as it stood when S left, or two when it left on a turn of its own (§ Run
    Queue Structure, "The bound").
  - *For the CPU after the reply*, when S finds a backlog and runs on while T waits in the front
    segment of S's CPU. With w the work of one request:

    ```text
    wait <= min((Q + E) x w, q) + P + D <= F      in fair ticks of S's CPU
    ```

    Q is the number of requests queued on S when it replies to T; E the requests S serves meanwhile
    from threads that call it again or for the first time; q the quantum of S's level, less what S
    has run of it; P the rest of the turns of the threads passed there ahead of T, each for at most
    its quantum; D the turns of the threads at the tail of the fair queue there that fall due
    meanwhile, at most one turn of each thread queued at that tail when T was passed, and none while
    the passes have held no thread there for a turn of the queue; F one turn of that queue as it
    stood when T was passed. A backlog that callers on other CPUs keep up lengthens E and nothing
    else: S leaves for T once it has run its quantum, whatever turns it runs on. No term but D
    depends on the threads at the tail, and D is the share the passes owe those threads: each of
    them runs once per turn of the queue it waited behind.

  T's turn begins when a wake links it at the tail of its queue (§ Time Slice Policy), so every call
  that a caller makes within one turn of running since such a wake is within the bound: a probe that
  sleeps between its calls makes each on a whole turn. A server that a pull moves off its CPU while
  RT work holds that CPU keeps its pass on the puller and displaces the fair thread running there
  (§ Load Balancing), so it waits behind no fair slice there either, only behind the RT work on the
  CPU it runs on.
- **How often D meets a call.** Between two due turns of one thread on a CPU, that CPU's fair clock
  advances past the least turn of the queue given to any thread linked at that CPU's tail between
  them, since a thread linked with a smaller turn pulls forward the due points ahead of it. With n
  threads at the tail of S's CPU, and F the least turn given to a thread linked there meanwhile,
  they take at most n x (1 + L / (F + 1)) due turns while the clock advances L ticks. A due turn
  falls in at most one outstanding call of T, so at most that many of the calls T makes in those L
  ticks have a D other than zero, and the others wait for no thread at the tail. More than half of
  T's calls meet no due turn when T makes more than twice that many, that is, when the clock
  advances fewer than (F + 1) / 2n ticks a call over a long run.
- **The precondition.** The bound holds for a service whose request path blocks only in IPC. A
  server thread that waits mid-request on a lock or a condition variable of its own process is
  woken by a notification wake, which links at the tail of its CPU's queue behind the fair threads
  there, and the lock's holder runs on no caller's turn. Such a service is outside the bound. logd
  keeps the precondition by holding its state in one owner thread that receives every request and
  waits on no other thread of logd's, but for the runtime heap's lock, which logd's other threads
  take only to start, in a death-queue resync, and as the session thread makes a chunk of its
  readers' subscriptions or its wait set again, and the lock of its token reaper's queue, which it
  takes only as a session's reader subscribes and as such a subscription ends
  ([logd IPC interface](../../../services/logd/docs/ipc-interface.md) § Owner thread).
- **A turn that runs out.** A caller whose turn runs out during the request is sent to the tail
  by the reply, where it starts a fresh turn (§ Time Slice Policy), so a thread that calls in a
  loop runs ahead of its CPU's queue for at most one turn between two tail links.
- **A caller pinned off the server's CPU.** For T pinned to a CPU other than S's, while T's turn
  lasts, T runs after the reply within the wake IPI's delivery, the longest interval with interrupts
  masked or preemption disabled on T's CPU, one `schedule()` with its switch, the RT work on T's
  CPU, the threads in that CPU's front segment ahead of T, each for at most its quantum (those
  passed there before T, and those that gave way there and are due), and the turns of the threads at
  that CPU's tail that fall due meanwhile, as D above, in all at most one turn of that CPU's queue
  as it stood at the reply; no other term depends on the number of fair threads queued at that CPU's
  tail, nor on their slices. Each reply that passes T home asks T's CPU for one displacement, which
  that CPU takes at most once, so it forces at most two switches there per call: one to T, and one
  back to the displaced thread when T blocks again, that thread having kept its turn and the rest of
  its slice. T runs on its own turn, which the call lent and the reply gave back, so between two
  tail links of T a fair thread on T's CPU loses at most one turn of T to these switches and keeps
  its share (`integration::pinned_reply_passes` in ktest checks that T's turn runs out and sends T
  to the tail).
- **A server pinned off its caller's CPU.** The call links such a server at the tail of its CPU's
  fair queue (§ Thread Assignment says why), so the call waits for the fair threads queued there:
  such a service is outside the bound, as one outside the precondition is.

The reverse direction is bounded by the due point (§ Run Queue Structure). A pass is made only on
the waker's CPU, which the waker holds while it makes it, so a pair converges on one CPU and does
not hop; a home pass sends a caller only to the CPU its hard affinity names. A pull moves a passed
server off its caller's CPU only while RT work there outlasts a balance tick, and its reply places
the caller as any reply does, so the pair is back on one CPU by the next call. The passes of a busy
service and its callers go ahead of the fair threads at the tail of the service's CPU only until one
of those threads has waited one turn of the queue as it stood at its link, the service's and its
callers' quanta among it; that thread is then due, and the tail's threads run ahead of the passes
until it has run. So a fair thread linked at the tail of the service's CPU runs within two turns of
the queue it was linked behind, however many callers the service has and however often they call
(`integration::fair_wake_behind_callers` in ktest). Every tick of a fair service is charged to a
turn of a caller it serves or to its own slice, and a turn moves and is never copied, so the passes
take no more than those turns. A call-and-reply pair handing off on one CPU leaves the CPU's other
fair threads their turns (`integration::handoff_pair_progress` in ktest). An RT service is not
charged to any turn: it preempts fair threads as the RT class does (§ Scheduling Classes).

### Kernel-Mode Preemption Points

Syscall context is not preemptible. Syscall entry masks interrupts, and they stay masked for the
whole syscall except in bounded preempt-disabled, interrupt-enabled windows. When `timer_tick`
reaches a slice expiry while `percpu::preemption_disabled()` holds, it resets the slice and skips
the switch. When a thread other than the idle thread is then queued in the running thread's run
queue or a higher one (for a fair thread, any fair thread, whatever its level), which the expiry
would have run, the tick records that the running thread owes the CPU
(`PerCpuScheduler::owe_expired_slice`): it names the thread in the CPU's owed slice and posts
`PREEMPT`. With no such thread queued the expiry would have selected the running thread again, and
nothing is owed. The thread's next return to user mode takes the debt and requeues it at its queue's
tail (`Requeue::Always`), as the tick would have, which comes before the head requeue of a
preemption and the requeue of a displacement (`sched::preempt_if_outranked`); a caller-sized syscall
reads the debt at its next test between two batches and ends its entry there as a continuation
(`syscall::long_call`): `SYS_MEMORY_ZERO`, `SYS_MEMORY_WRITE` and `SYS_MEMORY_COPY`, and
`SYS_MEM_MAP`, `SYS_MEM_UNMAP`, `SYS_MEM_PROTECT` and `SYS_MMIO_MAP`, whose batches are 2 MiB
pieces, and `SYS_CAP_DELETE`, whose batches are the steps of the teardown and the wakes it owes; the
thread makes the rest of the call when it runs again ([syscalls.md](syscalls.md) § Continued
Syscalls). A thread of the running thread's queue queued at the expiry therefore runs when the
running thread next returns to user mode, inside a caller-sized syscall at most one batch after the
expiry; one linked just after an expiry waits for the next expiry. A selection of another thread
clears the debt, as one of the same thread does from a link that paid it (§ Wake Preemption), and
taking it clears it too, so it names the running thread or none. A queued thread that outranks the
running one is decided at its next return to user mode (§ Wake Preemption), and only there. A tick
that finds the thread marked to leave likewise deschedules nothing there, and deschedules it at the
first later tick with preemption enabled, or at the return of a caller-sized syscall that reads the
mark between two batches. Kernel-mode preemption therefore happens only at a slice-expiry or
marked-thread tick with preemption enabled, and in the reaper, a kernel thread that has no return to
user mode and makes that return's decision at each interrupt window of a teardown
([scheduling-internals.md](scheduling-internals.md) § Reaper Thread). So a thread
that outranks the running one waits for one batch of a caller-sized syscall at most. For the release
of a `CSpace` that is one step of its teardown, whose length does not grow with the capabilities the
`CSpace` held ([capability-internals.md](capability-internals.md#teardown) § Teardown lists the
steps, and the two whose length is not a constant). The model, the spinlock
hold-time bound, and lock ordering are specified in [scheduling-internals.md § Lock
Hierarchy](scheduling-internals.md#lock-hierarchy) (its numbered ordering rules and the "Lock
primitive" and "Bare spin locks" paragraphs).

---

## The Fair Class as One Model

The fair class is a weighted round-robin queue per CPU, with passes, lent turns, the due point and
the count of ticks run beside it. This section states it as one machine: what its state is, which
events change it, and what holds after every event. The sections named in it say why each part is as
it is.

**State.** Of each CPU: the passes, the threads that gave way and the tail, each in order, and the
due point of each thread of the last two; the fair clock; the running thread, its recorded level,
whether a dispatch took it from the tail and its slice still bounds it as the queue counted it
(`tail_pick`, `pick_raised`), and whether a level change is posted there; and two debts of the
running thread, a displacement requested and an expired slice owed. Of each thread: its level, its
hard affinity, the ticks of its slice, the fair ticks it has run since the threads queued on its CPU
last went ahead of it, its turn (its ticks, the caller it belongs to when it is a caller's, and
whether that caller took it back spent), and its place: linked on a CPU, running on one, waiting in
a receive, queued on a server's endpoint, waiting for a reply, blocked outside IPC, or gone. RT
threads take part in the model only as what runs ahead of the class. The kernel holds this state in
`PerCpuScheduler` and the `ThreadControlBlock`.

**Events.** Each is one step of the kernel under the locks its section names.

| Event | What it does to the class | Stated in |
|---|---|---|
| A wake with no hint, a yield, a slice expiry | Links the thread at the tail, due one turn of the queue on; a wake and an expiry start a fresh turn | § Run Queue Structure, § Time Slice Policy |
| A call | Moves the caller's turn to the server, or into the caller's own word while it queues; passes a parked server, or the thread at the wait set of the endpoint it queues on | § Time Slice Policy, § Thread Assignment |
| A receive | Ends a call still unanswered, a try-once receive only as it binds another, handing its turn back and waking its caller; moves the rest of the thread's own turn back into its slice; binds the first queued caller, whose turn moves to the server | § Time Slice Policy |
| A reply | Moves the turn back and passes the caller, home when its hard affinity names another CPU; a caller whose turn ran out goes to the tail | § Time Slice Policy, § Thread Assignment |
| A call ended from the caller's side | Hands the turn back, then claims the reply binding | § Time Slice Policy |
| A tick | Charges the running thread's turn, else its slice; advances the clock and the thread's count of ticks run; requests a displacement when the tail is due, or when the thread has run its quantum and a passed one waits | § Timer-Driven Preemption |
| A return to user mode | Pays an owed expiry at the tail or a displacement in the segment, or sends an outranked thread to the head | § Wake Preemption |
| A dispatch | Takes the first tail thread when the tail is due, else the head; a deferred one hands it back where it stood, or, its level changed, to the tail | § Selection, § Wake Preemption |
| A level change | Moves a queued thread to its new level's tail and cuts what a thread on no CPU holds, a turn it has lent as that comes back; a running one is cut, and its level recorded, at its CPU's next return to user mode | § Changing a Thread's Priority |
| A pull | Moves a queued thread to another CPU, a passed one into the segment there, where it displaces | § Load Balancing |
| An exit | Takes the thread out, and hands back the turn it holds | § Time Slice Policy |

**Guarantees.** After every event:

1. *A turn moves.* The ticks that the threads hold in turns and slices grow only by a fresh turn or
   slice at a tail link or an expiry, and by the marker tick a call leaves. A caller's turn is held
   by the one server that owes that caller a reply.
2. *Every wait ends.* A fair thread queued on a CPU runs within the bound § Run Queue Structure,
   "The bound", gives its part of the queue, F being the turn of the queue at its link: F fair ticks
   for a thread at the tail, or 2F + 1 when passes or callers' turns ran ahead of it; F for a passed
   thread; and, for one that gave way, a turn of the queue from when it is due. A level change made
   on that CPU lengthens each bound by at most what § Changing a Thread's Priority states.
3. *A pass goes ahead.* While no tail thread is due, no thread at the tail runs before a passed one,
   and no thread that gave way is linked or stays ahead of a pass before it is due.
4. *Due turns are spaced.* Between two due turns of a thread on one CPU the clock advances past the
   least turn of the queue given to any thread linked at that CPU's tail between them (§ Service
   Call Latency, "How often D meets a call").
5. *A server outlives its hand-back.* A path on the caller's side touches the server only before
   it claims the reply binding.

**The host tests.** `sched::fair_model` holds the machine as plain values, applies each event by the
rule as this document states it, and checks the guarantees after each. Beside it, its twin applies
the same event to real `PerCpuScheduler`s and thread control blocks through the functions the
kernel's paths call (`sched::fair`, `sched::turn`, `sched::place_wake`), and the tests compare
the two states whole after every event. They run every sequence of a small machine's events to a
fixed length, and long seeded random sequences on several machines, so a change to the rule on one
side alone, or a sequence that breaks a guarantee, fails a host test with the sequence that led to
it. The model can also turn off one mechanism (the pass a pull keeps, the due point, the leave of a
thread that has run its quantum, the count a preemption keeps, the pass ahead of the threads that
gave way, the hand-back before the claim); each such rule breaks the guarantee that mechanism is
for. A change to the class
changes the model, this section and the kernel together.

The tests do not cover what lies around those functions: the order in which `ipc::endpoint` calls
the turn's steps, which the twin repeats; the locks and the interleavings within one event, other
than those of a claim; a wake that arrives while its thread is still blocking; the load that chooses
a CPU, which the model takes from the kernel's side; and a CPU that takes a second tick before the
return to user mode at which it pays the debts of the first.

---

## Run Limit

A thread's run limit bounds one stretch of running between two reset points and ends it with a
fault. It detects a thread that runs without end and never blocks, and so holds its CPU at its level
from every thread at or below it. It neither throttles nor replenishes: it is not a CPU-time budget,
which § Scheduling Classes lists as not implemented. The code is `sched::run_limit`.

- **Limit.** `SYS_THREAD_SET_RUN_LIMIT` sets a thread's limit in timer ticks, with Control on the
  thread and a `SchedControl` capability ([syscalls.md](syscalls.md) § `SYS_THREAD_SET_RUN_LIMIT`).
  A limit of 0, which a thread has from its creation, is none. Setting a limit sets the thread's
  count to zero and drops a run-limit fault pending on it.
- **Count.** Each timer tick on a CPU adds one to the count of its current thread when that thread
  has a limit: `run_limit::tick`, called by `timer_tick` on the current TCB under the CPU's
  scheduler lock, after the null-current check, beside the slice accounting and before any
  reschedule decision. The clock is the tick of the CPU the thread runs on, counted only while the
  thread is current, so no count is compared across CPUs. A tick that skips a switch because
  preemption is disabled still counts.
- **Reset points.** Entry to every syscall that can block, whether or not it then blocks, and to
  `SYS_THREAD_YIELD`, sets the count to zero. One predicate in the syscall dispatcher names them
  (`syscall::resets_run_count`; [syscalls.md](syscalls.md) § Atomicity and Preemption Guarantees).
  Nothing else resets: neither a non-blocking syscall nor a preemption, so a preempted thread keeps
  its count and goes on counting when it runs again.
- **Fault.** The tick that brings the count to the limit sets the count to zero, makes a run-limit
  fault pending on the thread, and posts its CPU's `RUN_LIMIT` return-work bit
  ([scheduling-internals.md](scheduling-internals.md#return-work) § Return Work). The thread's next
  return to user mode on that CPU delivers it: at once when the tick interrupted user mode, and at
  the syscall's end when the tick landed in an interrupt-enabled window of a syscall. The tick's
  slice decision is unchanged, so a switch at the slice's expiry, a park in the syscall, or a hold
  can take the thread off the CPU first; the bit's return is then another thread's, which finds no
  fault of its own. The fault follows the thread as a pending upcall does: the next switch to it
  posts `RUN_LIMIT` on the CPU it runs on, so its first return to user mode there delivers it. The
  switch reads the flag after the thread's saved context is published, so it also sees a fault that
  a tick of its previous CPU marked between its park and that CPU's switch. While the fault is
  pending the tick counts nothing. The fault is `FAULT_EXC_RUN_LIMIT`, delivered through the
  thread's exception binding ([fault-handling.md](../../../docs/fault-handling.md#run-limit-faults)
  § Run-Limit Faults). A handler that resumes the thread gives it a fresh limit; with no handler
  bound, or a handler that declines it, the thread ends with `EXIT_RUN_LIMIT`.
- **Time inside a syscall.** Syscall entry masks interrupts, and they stay masked for the whole
  syscall except in bounded windows (§ Kernel-Mode Preemption Points). A tick that falls in a masked
  stretch stays pending and is taken at the next unmasking, so a syscall longer than one period adds
  one tick: the count under-reports time spent in long non-blocking syscalls and never
  over-reports it. A loop of non-blocking syscalls still accrues.
- **Stalled vCPUs.** Each timer handler re-arms from the current time and replays no missed
  period, so a CPU the host stalls takes one tick on resume, whatever the stall's length.

### Interface for Scheduler Changes

A scheduler change keeps these, or changes the run limit's mechanism with them:

1. A CPU whose current thread has a nonzero limit takes a timer interrupt at least once per tick
   period while that thread runs. A tickless or one-shot design keeps a deadline no later than the
   next period while such a thread is current.
2. One timer interrupt adds at most one to the count, so a stall of any length adds one.
3. Preemption, wake preemption and requeueing, at the head or the tail of a level, neither reset
   the count nor add to it; only time as the current thread counts.
4. The reset points are entry to every syscall that can block and `SYS_THREAD_YIELD`. A new
   blocking syscall joins the dispatcher's predicate.
5. The count is added for every tick that finds a non-idle current thread with a limit, including
   one that skips a switch because preemption is disabled.

---

## Idle Thread

Each CPU has one idle thread (priority 0) that runs when no other thread is ready.

Each iteration of `idle_thread_entry` first runs a sole-reference pass
(`cap::sole_reference::drain`) with interrupts enabled. While its run queues are empty and the
sole-reference table still has work, it runs further passes, each bounded by `POST_BUDGET`
([capability-internals.md](capability-internals.md#sole-reference-observers) § Sole-Reference
Observers). Next it finishes the signals this CPU's interrupts left it
([wait-protocol.md](wait-protocol.md) § An Event in an Interrupt). It then masks interrupts and,
unless a thread is queued, which a CPU woken for one runs at once, does the duties below; a CPU
asked to stop does them whatever is queued. It then checks `has_runnable` again, which sees a thread
that a duty queued. If the run queues hold work, it re-enables interrupts and
calls `schedule(Requeue::Always)`, then loops; a stop request reads as work too, and the CPU stops
here instead ([cpu-stop.md](cpu-stop.md) § The stop). If the
sole-reference table has work again, this CPU has a watchdog dump to carry on or an interrupt's
signal to finish, the kernel log's reader is owed a signal, or the pass left the duties for a thread
that another CPU has taken since, it re-enables interrupts and loops, so a halt
follows only a pass that did them. Otherwise it enters the idle-CPU set (§ Load Balancing, "Idle
push") and waits, with interrupts enabled atomically at the wait, until an interrupt or a waker ends
the wait, and loops. Masking before the checks means a wake IPI that lands between them and the wait
stays pending and ends the wait.

A duty of the timer tick that a CPU without a running thread owes is done by the loop before each
wait (`sched::idle_duties`), or needs nothing of an idle CPU. So the timer interrupt of an idle CPU,
whose tick is stopped (§ The Stopped Tick), does only the watchdog's heartbeat, checks and dump
requests, the expiry of its sleep list, and the checks that any CPU's tick makes:

| Duty | On a CPU that runs a thread | On an idle CPU | Bound |
|---|---|---|---|
| Sole-reference work ([capability-internals.md](capability-internals.md#sole-reference-observers)) | The tick posts a pass for the next return to user mode | Passes before the wait, until the table has none | The marking CPU's next return to user mode or idle pass |
| Guard-epoch TLB flush ([memory-internals.md](memory-internals.md) § Shadow-Stack Pages) | The tick | Before the wait | One tick of the CPU's running time; a CPU in the wait stores nothing |
| Jitter sample ([entropy.md](entropy.md)) | The tick | One before each wait | None owed: a contribution, not a deadline |
| Interrupts' signals left to finish ([wait-protocol.md](wait-protocol.md) § An Event in an Interrupt) | At the next return to user mode, or an interrupt window of a long call | Before the wait, with no wait while one is left | The marking CPU's next return to user mode or idle pass |
| Kernel-log reader signal ([kernel-log.md](kernel-log.md) § Reader notification) | The tick | Before the wait | One tick, or the appending CPU's next wait when that comes first |
| Watchdog dump this CPU carries on ([scheduling-internals.md](scheduling-internals.md) § Softlockup Watchdog) | One registry batch a tick | One batch a pass, with no wait in between | The registry's batches |
| VMGENID log line, kernel-log stall check | Every CPU's tick | Every timer interrupt, which the CPU also arms for the stall's time when a record is unread as its tick stops | The first timer interrupt any CPU takes after the change or the due time, so at most `LONGEST_IDLE_MS` |
| Stuck I/O APIC entries (x86-64, `ioapic` § Stuck entries) | The timer interrupt of the CPU that owns the line, by a due time on the clock | The same, which the CPU arms its timer for | `CHECK_PERIOD_MS` and a tick; `LONGEST_IDLE_MS` for the first check of a line routed while the CPU's tick is stopped |
| Run limit, fair clock, slice, RT push, idle push, busy pull | The tick | Nothing: each acts on a running or a queued thread | — |

The wait is a monitored wait on the CPU's idle wake word where every CPU has one: x86-64
`MONITOR`/`MWAIT` (CPUID.01H:ECX.MONITOR), riscv64 Zawrs `WRS.NTO` (the bootloader's
`HART_CAP_ZAWRS`, [docs/platform-requirements.md](../../../docs/platform-requirements.md)).
The boot CPU chooses it once, before any other CPU starts
(`arch::current::cpu::init_idle_wait`, which logs `idle: wait mwait`, `hlt`, `wrs.nto` or
`wfi`). The word (an `IdleWake`, alone in its cache line in a per-CPU slab beside the scheduler)
holds a polling flag:

- With interrupts masked, the idle thread sets the flag before its run-queue check. Finding work,
  it clears the flag before it runs anything else. Finding none, it arms the wait on the word
  (x86-64 `MONITOR`, riscv64 an `lr.w` reservation), re-reads the flag, and unless a waker has
  cleared it waits (`sti; mwait` with the C1 hint, the state `hlt` enters; riscv64 `wrs.nto`
  then `csrsi sstatus, SIE`). It clears the flag when the wait ends.
- `wake_idle_cpu` clears the target's flag with one read-modify-write and sends no IPI when the
  flag was set: its store ends the wait, or the re-read after the arm sees it. When the flag was
  clear it sends the wakeup IPI. An interrupt ends the wait as it ends a halt.

Without the monitored wait the idle loop halts through the atomic enable-and-halt
`arch::current::cpu::halt_until_interrupt` (`sti; hlt`, `wfi`), and every remote wake sends the
IPI. Neither wait enters a state deeper than `hlt`'s. The protocol and its ordering are specified
in [scheduling-internals.md](scheduling-internals.md#wake-protocol-invariants) § Wake Protocol
Invariants. Under QEMU the monitored wait is offered only to a boot with `cargo xtask run
--idle-wait on` ([xtask/README.md](../../../xtask/README.md#cargo-xtask-run)).

The idle thread makes no wake-preemption decision of its own (§ Wake Preemption): for the idle
level every queued thread outranks the running one, so the loop's `has_runnable` check is that
decision.

The timer never preempts the idle thread. Its `slice_remaining` is fixed at 0, and
`timer_tick` returns before the decrement for a zero slice; the check keys on the zero
slice, not on priority 0. Because its time slice is permanently zero, the timer never
deschedules it inside a teardown wait. The idle thread yields voluntarily via
`schedule(Requeue::Always)` when its run queue has work.

---

## Priority Inversion Mitigation

The kernel does not implement priority inheritance. The rationale: priority inheritance
adds significant complexity for a benefit that only applies to mutex-based shared
state, which Seraph avoids by design (message passing preferred over shared memory).

The primary locking primitive in the kernel is a spinlock, not a blocking mutex.
Spinlocks do not cause priority inversion: no context that holds one can be descheduled, so
a waiter spins only for the holder's bounded hold time, never behind a preempted holder.
Spinlock-hold intervals are bounded by policy
([scheduling-internals.md § Lock Hierarchy](scheduling-internals.md#lock-hierarchy),
"Lock primitive").

If priority inversion is observed in practice at the userspace IPC level (a
high-priority thread blocked waiting for a low-priority server), the correct fix is
to place the server in the RT class, at a level above its clients (within the fair class a higher
level grants no precedence), not to add kernel priority inheritance.

---

## Affinity

### Hard Affinity

`tcb.cpu_affinity != AFFINITY_ANY` specifies a single CPU the thread must run on.
Wakeups always enqueue the thread on the specified CPU's run queue. If the
specified CPU id is not below `CPU_COUNT`, `SYS_THREAD_SET_AFFINITY` fails with
`InvalidArgument`. `SYS_CAP_CREATE_THREAD` takes no affinity and creates every thread with
`cpu_affinity = AFFINITY_ANY`.

A stopped CPU ([cpu-stop.md](cpu-stop.md)) is still named by an affinity. A thread pinned to one
waits in its run queue until it starts again, and so does every thread queued there at the stop.
That wait is bounded only by the time the CPU stays stopped, which is for whoever stops it to bound;
the kernel's one such caller is a test entry. Placement for a thread with no hard affinity passes
over a stopped CPU, as do the RT push and the idle push (`takes_threads`), and the busy pull takes
no thread from one (`victim_load`, `pull_under_cpu_locks`). A thread that parked there with a
deadline waits for the restart too, once its deadline has passed.

Hard affinity is intended for:
- Interrupt-handling threads that must run on specific CPUs (NUMA, IRQ affinity)
- Real-time threads that must not suffer migration latency

### Active migration on affinity change

`SYS_THREAD_SET_AFFINITY` starts the migration during the call rather than leaving it to the
next enqueue ([syscalls.md](syscalls.md) § `SYS_THREAD_SET_AFFINITY`). Clearing to
`AFFINITY_ANY`, or naming the CPU in the thread's `resident_cpu`, does no migration work.
Otherwise, by target state:

- **Ready** thread queued on the old CPU: the syscall, holding the target's `sched_lock`,
  calls `migrate_ready_thread`. It takes both scheduler locks (lower-numbered CPU first; see
  [scheduling-internals.md](scheduling-internals.md) § Lock Hierarchy rule 4) and revalidates
  `Ready`, `context_saved == 1`, and the affinity under them (`relocate_ready_thread`). It
  then moves the TCB from the source CPU's run queue to the destination's; on a committed
  move the syscall wakes the destination (`prod_remote_cpu`: the wakeup IPI, or the clear of
  its idle wake flag when it waits idle) once it has released `sched_lock`. A lost race leaves the
  thread where it is.
- **Running** thread on a different CPU: the syscall sends a wakeup IPI to
  the **source** CPU (where the thread is currently running). The IPI itself
  does not call `schedule()`; the running thread observes the new
  affinity at its next entry to `schedule()` — the next timer tick of its CPU
  (§ Timer-Driven Preemption), a preemption by an outranking thread (§ Wake Preemption),
  voluntary yield, or IPC block. The re-enqueue site in `schedule()`
  checks `cpu_affinity != current_cpu` and routes the requeue cross-CPU —
  linking the thread directly on the destination's run queue and waking it (`wake_idle_cpu`: the
  wake IPI, or the clear of its idle wake flag) — instead of doing a local enqueue
  (see [scheduling-internals.md](scheduling-internals.md) § ThreadState Transitions).
  The thread leaves at the latest at its CPU's next tick (§ Timer-Driven Preemption), so
  within one time slice of the thread (its slice length × tick period: `TIME_SLICE_TICKS` for a
  thread dispatched at an RT level, its level, at most 20, for one dispatched at a fair level;
  see § Time Slice Policy).
- **Blocked / Stopped / Created**: the new affinity takes effect on the next enqueue (a wake,
  `SYS_THREAD_START`, or an address-space release), whose link re-reads it under the thread's
  `sched_lock`; no migration work is needed.

The syscall writes `cpu_affinity`, reads `resident_cpu` and `state`, and performs the
migration under the target's `sched_lock`, and prods the acting CPU after releasing it.
`lookup_cap` pins the target Thread for the call (see
[capability-internals.md](capability-internals.md) § Storage: Hybrid Radix Directory), so a
concurrent delete of its last capability frees it only after the call returns.

### Soft Affinity

`tcb.resident_cpu` records the CPU the thread was last assigned to. The wake-side placement
(`select_target_cpu`) honours it as a sticky cache-warmth hint where the thread runs there at once,
and, while no CPU it could run on idles, where it waits within the threshold. An RT thread keeps it
where it runs there at once (§ Thread Assignment). For a fair thread the placement scans the CPUs
of its window for `min_load` (all CPUs in a boot of up to 128; § Load Balancing, "Scan windows").
The thread is re-placed on its preferred CPU when that CPU idles (its load is 0), and when no CPU of
the window idles (`min_load` is not 0) and `resident_cpu`'s load is within
`LOAD_BALANCE_IMBALANCE_THRESHOLD` of `min_load`. Otherwise it is migrated to the least-loaded CPU
of the window, an idle one when its preferred CPU runs another thread while a CPU idles: the
warmth of a busy CPU's caches does not outweigh a CPU on which the thread runs at once. Among CPUs
of the window that the load and the busy SMT siblings rank alike, one of `resident_cpu`'s NUMA node
takes the thread (§ NUMA Awareness), which keeps it near the memory it touched there. The
threshold is the same hysteresis a busy CPU's pull uses to decide an imbalance is real, so soft
affinity, wake placement, and the busy-CPU pull share one knob while every CPU is busy; a busy CPU
pushes to an idle one below it (§ Load Balancing, "Idle push").

Hard affinity (`cpu_affinity != AFFINITY_ANY`), save-window pinning (`context_saved == 0`) and a
synchronous wake whose guard holds (§ Thread Assignment) short-circuit ahead of the soft-affinity
check, and an RT thread's rank comes before it; see `select_target_cpu` in
`core/kernel/src/sched/mod.rs` for the full policy.

The scheduler does not expose soft affinity as a syscall parameter — it is an internal
optimisation.

---

## Summarized By

[core/kernel/README.md](../README.md), [Architecture Abstraction Layer](arch-interface.md),
[Stopping and Restarting a CPU](cpu-stop.md), [Kernel Initialization Sequence](initialization.md),
[IPC Subsystem Internals](ipc-internals.md),
[SMP Scheduling and Locking Invariants](scheduling-internals.md),
[Syscall Interface Specification](syscalls.md),
[Thread Lifecycle and Sleep List Invariants](thread-lifecycle-and-sleep.md),
[Transient Execution](transient-execution.md),
[Architecture Overview](../../../docs/architecture.md),
[Build System](../../../docs/build-system.md),
[runtime/ruststd/README.md](../../../runtime/ruststd/README.md)

