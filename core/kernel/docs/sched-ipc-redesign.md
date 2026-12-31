# SMP Scheduler/IPC Hotpath Redesign — per-TCB `sched_lock` (authoritative serializer)

Design rationale and migration record for the per-TCB `sched_lock` redesign (#292) that
closed the cross-CPU TCB-lifecycle race class.

---

## Status

IMPLEMENTED in #292, the structural fix to the recurring cross-CPU TCB-lifecycle race class
behind #116 #117 #128 #144 #160 #207 #225 #244 #282 #289 #284. The authoritative, binding
invariants live in [scheduling-internals.md](scheduling-internals.md); this document records
WHY the per-TCB `sched_lock` design was chosen and HOW it was migrated, and is retained for
the code comments that cite its rationale sections (`§1`, `§2`, `§3`).

The thread's wait word ([wait-protocol.md](wait-protocol.md), #2762) has since replaced the part of
this design that decided how a wait ends: `wake_pending`, the refused commits (`ParkCommit`),
`wake_in_flight`, `park_seq`, the cancels (`cancel_ipc_block`, `cancel_for_timeout`) and the locks
they took are gone, a thread's commit and its waker meet in the word, and the word keeps the thread
allocated for the wake it is owed. The sections below name them as they stood. What they say of
`sched_lock` as the one owner of a thread's `state`, of its order against the other locks, and of
`schedule()` still holds.

## 0. History — why this is the SECOND design in this doc

The first attempt in this file was a per-TCB `running_on` liveness atomic with
**owner-routed** wakes (link a woken thread directly onto the CPU it is live on).
It was implemented, committed (`1db7092`), and CI-validated — and **regressed**:
it fixed the one #284 cell (x86_64/debug/usertest) but broke four previously-clean
cells with dense run-queue double-enqueues (`mod.rs` enqueue tripwire) from
multiple sites/states, plus release-mode chain corruption (#PF `cr2=0`,
`ipi never acked`). Apples-to-apples 12-cell: baseline 3 fails → owner-route 7
fails. That attempt was reverted to `e0db329` before this design was built.

Root cause of the failure: **owner-route links a thread while it is still
`current`/live on the target CPU**, which races `schedule()`'s own
requeue-from-state path and the cross-CPU `queued_on` Relaxed read → double-link.
`running_on` was a *third* positional signal layered onto machinery that already
routes by `resident_cpu`/`queued_on`/`sched.current`; under load they disagree
and the disagreements race. (Note: the audit's *actual* `running_on` design,
`running_on`+defer, used **defer-and-replay**, not owner-route — it never links a live
thread. The deviation was the defect, not `running_on` itself.)

Lesson, and the reason for this design: a minimal layered signal cannot kill the
class because it does not establish a **single authority**. The audit's per-TCB
`sched_lock` design does exactly that.

### 0.1 Decision: per-TCB `sched_lock` over `running_on`-with-defer (final-state merits)

After the owner-route failure we evaluated the two remaining `running_on`-family
options against per-TCB `sched_lock`, on end-state architecture only (ignoring
migration effort). Decision: **per-TCB `sched_lock`** (this document's design).

Evidence (audit adversarial per-design panel; panel totals out of 21):
- per-TCB `sched_lock`: **19** (correctness 7, simplicity 6, completeness 6).
- `running_on`+**defer**: **13** (correctness **4**, simplicity 3.5, completeness 5.5)
  — the lowest of all four designs.
- (home_cpu+inbox 19.5, park_claim epoch 19.5 — slightly
  higher panel scores but more bespoke/lock-free schemes that perpetuate the
  "subtle invariant easy to miss on a new transition" pattern that caused the
  plague; `sched_lock` is the standard, obviously-correct per-object authority and
  scores highest on simplicity, which is what a year-plagued foundational
  subsystem needs most.)

Why `running_on`-with-defer (B) loses on the merits, not just the score:
1. **Its release/replay half is unsound (audit-confirmed).** The claim half excludes
   double-dispatch, but the deferred wake "has no driver for the case it exists to
   serve" — a *parked* thread's deferred wake is never replayed (replay only drains
   `current.wake_pending` at schedule() entry) → a **reintroduced lost-wake**. It
   does NOT make the class impossible by construction.
2. **It adds to the multi-signal web instead of collapsing it.** Scheduling state
   would span SIX sync fields (`running_on`, `wake_pending`, `context_saved`,
   `queued_on`, `wake_in_flight`, `resident_cpu`) and THREE hand-off protocols,
   plus a hand-tuned cs-before-`running_on` Release law and an RVWMO fence in the
   hottest path. That is the *opposite* of the mandate (one authority).

Why `sched_lock` (A) wins:
1. **Correctness by construction, not by timing.** "Enqueue-requires-not-live" holds
   because the enqueuer holds the SAME lock the dispatcher must hold to mark a
   thread Running — mutual exclusion ([scheduling-internals.md](scheduling-internals.md)
   § Wake Protocol Invariants). The wake-before-park lost-wake is closed by a
   *lock-serialized* `wake_pending` refuse-to-park, not a schedule()-timing replay.
2. **It collapses the documented root** (the pre-redesign positional ownership; §1)
   into one per-TCB authority — the standard, conventional answer ("what guards
   this object's state? its lock"), the most reason-about-able for future
   contributors.
3. **Steady-state cost is competitive** — one mostly-uncontended ticket-lock acquire
   per dispatch/wake (contention only on the exact rare race we serialize), vs B's
   CAS + two fenced Release stores + `wake_pending` checks + a defer-path IPI. Perf
   does not favor B.

Caveat carried forward: the audit *synthesis* recommended the owner-route hybrid
(which we built and which failed); do NOT re-trust it. The per-design panel above
is the authority. Decision is final unless burn-in of `sched_lock` itself forces
the documented owner-token-CAS fallback (§5).

## 1. The class, and the model defect

Before this redesign, [scheduling-internals.md](scheduling-internals.md) § Cross-CPU TCB
Ownership made the owning lock of a TCB's Scheduling field group "the `scheduler.lock` of whichever
CPU's run queue currently links the TCB" — a lock **selected by reading the very
fields it guards**. Two CPUs could therefore pick two different locks for one TCB
at the same instant. No single lock serialized `{state, ipc_state, queued_on,
run_queue_next, resident_cpu, blocked_on_object}` across CPUs. Every prior fix
patched one interleaving of this.

Three structural roots (CI-proven for #284):
- (a) `context_saved` means "saved at least once," not "parked" (stays 1 for a
  thread's whole run), so it cannot gate exclusivity for a Running thread.
- (b) `queued_on == -1` while running (cleared at own dispatch), so the
  single-link guard is blind to a foreign enqueue of a live thread.
- (c) cross-CPU enqueues of one thread take *different* per-CPU locks →
  unserialized.

## 2. Chosen design — one `sched_lock` per TCB

Add one IRQ-disabling ticket `Spinlock` per TCB, `sched_lock`, as the **single
authoritative serializer** for that TCB's entire Scheduling field group, keyed on
the TCB pointer (not positionally on a CPU). Strict lock order (bound by
[scheduling-internals.md](scheduling-internals.md) § Lock Hierarchy):

    source IPC lock (outer) → (*tcb).sched_lock → per-CPU run-queue lock (inner)

The per-CPU run-queue lock is **demoted** to protecting only the intrusive list
structure (head/tail/non_empty/load) of one CPU; it no longer "owns" any TCB's
`state` (see [scheduling-internals.md](scheduling-internals.md) § Cross-CPU TCB Ownership).

**The invariant that kills the class — "enqueue requires not-live."**
`enqueue_and_wake` acquires `(*tcb).sched_lock` FIRST (before any run-queue lock;
`target_cpu` is the caller's placement hint), reads `state` under it, and links ONLY a not-live
thread (`Blocked`, or `Created`; a start or resume links through
`enqueue_ready_thread`). If `state` is
`Running`/`Ready` the wake is **coalesced** (no-op against the live/queued
incarnation) — now SAFE, not a #289 lost-wake, because the read is serialized
against the parking commit (below). A `Running` thread can no longer be linked on
a foreign CPU: the enqueuer holds the SAME lock the dispatcher must hold to mark
it Running → mutually exclusive. Root (c) gone by construction; (b) irrelevant
(decision keys off `state` under the owning lock, not `queued_on`); (a)
irrelevant (exclusivity no longer depends on `context_saved`). The binding gate is
[scheduling-internals.md](scheduling-internals.md) § Wake Protocol Invariants.

**Wake-before-park preserved without the #289 lost-wake.** Park-commit and
wake-decision now contend for the SAME per-TCB lock. Add `wake_pending: bool` to
the Scheduling group. A waker that finds `state==Running` sets `wake_pending=true`
under `sched_lock` and aborts the link. `commit_blocked_under_local_lock`, before
writing `Blocked`, re-reads `wake_pending` under `sched_lock`; if set, it
**refuses to park** (returns `ParkCommit::RefusedWake`; the thread stays runnable) — the
wake-before-park refuse-to-park semantic, now lock-serialized instead of
schedule()-timing-dependent. No wake is lost. The binding rules are
[scheduling-internals.md](scheduling-internals.md) § Lock Hierarchy (the park commit) and
§ Wake Protocol Invariants (the `Running` arm).

### 2.1 Resume-model constraint on refuse-to-park (verified, load-bearing)

The blocking-syscall resume model is uniformly **DEPOSIT, not re-check**: every
blocking syscall (`sys_notification_wait`/`sys_event_recv`/`sys_wait_set_wait`/
`sys_ipc_call`/`sys_ipc_recv`), on resume after `schedule()`, reads a TCB field
the waker wrote (`wakeup_value`/`ipc_msg`, or the park disposition) and returns it WITHOUT
re-reading the source object (traced: e.g. `sys_notification_wait` reads
`(*tcb).wakeup_value`; `sys_ipc_call` reads `(*tcb).ipc_msg`). There is NO
re-check loop anywhere.

The refuse-to-park is therefore lost-wake-safe ONLY via this invariant chain,
which the `enqueue_and_wake` gate and its callers preserve:
1. Every `enqueue_and_wake` caller deposits its payload BEFORE calling
   `enqueue_and_wake`. So `wake_pending` set ⇒ payload already deposited — no
   spurious-zero/garbage wake. (`wake_pending` is set inside `enqueue_and_wake`,
   strictly after the upstream deposit — made under the source lock, or, for the reply
   wake, after the `reply_tcb` CAS win.)
2. In each IPC primitive both refusals dequeue the waiter and restore `context_saved`, and the
   thread then passes through `schedule()`, which REQUEUES a runnable thread
   (`ParkCommit::RefusedWake`: still `Running`) and DRAINS a Stopped/Exited one
   (`ParkCommit::RefusedCancel`; a `RefusedCancel` for a pending upcall leaves
   it `Running`, and requeues it); either way it resumes at the line after `schedule()` and reads
   its park disposition. The variant decides that disposition: a `RefusedCancel` rollback owns the
   episode when no waker saw the registration (the source lock held from publish to rollback) or,
   for a receive's slot record published without a lock, once its withdrawal of the record wins,
   and stamps it `INTERRUPTED`, so the resumed thread reports the cancellation; a lost
   withdrawal leaves the episode with the claimant, which deposits, and nothing is stamped. A
   `RefusedWake` rollback leaves the coalesced deposit for the resume to deliver. `endpoint_call`
   stamps the episode cancelled on either refusal (a coalesced wake there is a stray that cancels
   the call), and `sys_thread_sleep`, which registers on no source, returns
   at once on `RefusedWake` (the zero-length sleep is done) and deschedules in place before
   returning `Interrupted` on `RefusedCancel`.
3. A `RefusedWake` rollback MUST NOT clobber the deposited field (it may clear
   only the waiter-queue entry and restore `context_saved`). This holds for
   `notification_wait`, `event_queue_recv`, `waitset_wait`, and `endpoint_recv`
   (binding rule: [scheduling-internals.md](scheduling-internals.md) § Lock
   Hierarchy).

`wake_pending` is set only by a waker that finds its target `Running`, which a waker
serialized with the parker by the source lock never does: the source-lock-serialized
parkers (notification/event/waitset, and the endpoint send/recv queues) commit `Blocked`
under the source lock before any waker can claim them. The reply wake takes no source lock
(its claimants win the `reply_tcb` CAS; [scheduling-internals.md](scheduling-internals.md)
§ Lock Hierarchy rule 5). `endpoint_reply` reaches the binding only after the caller's
`Blocked` commit under `ep.lock`, and so does the dying-server reply-bound wake in
`dealloc_object(Thread)`, which takes no `ep.lock`: its claim follows the dying thread's
park-cancelling `Exited` commit and its gates, which order it after the caller's commit
([thread-lifecycle-and-sleep.md](thread-lifecycle-and-sleep.md) § `dealloc_object(Thread)`
Drain Protocol, step 11). No current waker reaches the `Running` arm; a waker that did would
set `wake_pending`, the caller's commit would return `RefusedWake`, and `endpoint_call`
would roll the call back.

**Why a `Ready` coalesce can always be dropped (the linchpin for
`enqueue_and_wake`'s `Ready` arm).** The register-waiter → `commit_blocked` sequence runs entirely
under the source IPC lock, which is IRQ-disabling (`lock_raw`). So (1) the
parking CPU cannot be preempted into `Ready` mid-registration — a thread goes
`Running → Blocked` atomically w.r.t. preemption, never transiting `Ready` while
it is a pending-but-unparked waiter; and (2) a remote waker needs that same
source lock, so it can only run after the parker has committed `Blocked`.
Therefore a thread a waker observes as `Ready` is ALWAYS an already-woken thread
(its waiter-queue entry was removed by the wake that made it `Ready`), i.e. a stale
duplicate — never a wake-before-park case ([scheduling-internals.md](scheduling-internals.md)
§ Lock Hierarchy). Dropping it loses nothing, and there
is no "preempted-mid-registration" window that would require `wake_pending` on
the `Ready` arm. (`Running` keeps `wake_pending` as the net for a waker that is not
source-lock-serialized; none reaches it today, as above.)

## 3. What the implementation does (the migration, ordered as it landed)

The redesign was migrated as an ordered sequence of incremental, individually
buildable-and-bootable changes. The description below records the final shape of
each change; the binding statement of the resulting invariants is
[scheduling-internals.md](scheduling-internals.md).

- **`Spinlock::try_lock_raw`** (`core/kernel/src/sync.rs`) — a CAS try-acquire returning
  `None` on contention. It was added for the `pull_unpinned_ready` back-off (the one site
  that needs `sched_lock` after a run-queue lock, the inverse of the canonical order) and
  landed together with that consumer plus a host unit test, not ahead of it (an unused
  `pub fn` would have stood as a `dead_code` warning). It has since gained other
  non-blocking callers: the pull's own run-queue locks, the registry list locks, the
  entropy `POOL_LOCK`, the watchdog's `SLEEP_LIST_LOCK` read, and the source lock the sleep-list
  timer's expiry takes under a parked thread's `sched_lock` (`ipc::lock_bound_source_bounded`,
  the second inverse-order site, where a syscall-context canceller, and each tick's first retry of
  its carried parks, instead take a ticket, `Spinlock::take_ticket`, and wait for it with the
  `sched_lock` released, `ipc::lock_bound_source`;
  [scheduling-internals.md](scheduling-internals.md) § Lock Hierarchy, rule 7).

- **`sched_lock: Spinlock` and `wake_pending: bool`** are TCB fields in the
  `=== Scheduling state ===` group (followed by the diagnostic `park_started_clock` and the
  later `park_seq` and `start_seq`), initialised (`Spinlock::new()`, `wake_pending = false`)
  at every ctor site (idle in `core/kernel/src/sched/mod.rs` `init`, init in
  `core/kernel/src/main.rs`, create-thread in `core/kernel/src/syscall/cap.rs`, host
  `make_tcb` in `core/kernel/src/sched/run_queue.rs`; a zeroed ticket lock is already
  unlocked). These are additive — adding them alone is no behavior change.

- **`commit_blocked_under_local_lock` / `commit_reply_rebind_under_local_lock`** acquire
  `(*tcb).sched_lock` (not the CPU lock). The park commit consults `wake_pending` and refuses to
  park when it is set; the rebind commits only a thread still `Blocked` and refuses every other
  state. IPC primitives keep the source IPC lock outer; only the commit-helper internals changed,
  not the call sites.

- **`enqueue_and_wake`** is the exclusivity gate. Its signature is unchanged
  (`target_cpu` is the caller-computed placement *hint* from `select_target_cpu` or
  `select_wake_target`;
  exclusivity is decided by `state` under `sched_lock`, not by the CPU choice).
  It acquires `(*tcb).sched_lock` first and classifies `state`:
  - `Stopped` → clear the park binding (`ipc_state`/`blocked_on_object`),
    clear `wake_in_flight`, release `sched_lock`, return (a stop won; the
    binding of a claimed park whose cancel lost the claim is this wake's to
    clear).
  - `Exited` → clear the park binding, release `sched_lock`, then clear
    `wake_in_flight`, return (a dealloc won; the pin alone holds `retype_free`
    here, so its release is the waker's last touch of the TCB, and an `Exited`
    thread is never claimed again).
  - `Running` → set `wake_pending`, clear `wake_in_flight`, release
    `sched_lock`, return. The
    wake-before-park net: the thread is mid-park; its `commit_blocked` sees the
    flag and refuses. Safe per §2.1 (the payload was deposited upstream).
  - `Ready` → clear the park binding, clear `wake_in_flight`, release
    `sched_lock`, return (coalesce; do NOT set `wake_pending`). On this arm and
    the `Running` and `Stopped` arms the pin is cleared under the lock: once it
    drops, the thread can park again and a later claim re-pin it, which a
    delayed clear would erase. The thread
    is already linked, will be dispatched, and will
    consume the deposited payload; a `Ready` coalesce is only ever a same-event
    duplicate (a claim removes the thread from its source's wait queue ⇒ a
    distinct event cannot target an already-woken thread). Setting
    `wake_pending` here would risk a spurious refuse-to-park on the thread's
    NEXT block.
  - `Blocked|Created` → link: acquire the target run-queue lock (`sched_lock`
    outer → CPU lock inner), set `Ready`/`ipc_state = None`/`blocked_on_object = null`,
    clear `wake_pending` (defensive), `sched.enqueue` (the `queued_on` guard intact), set
    `resident_cpu` only when the enqueue created the link (#359),
    clear `wake_in_flight`, release the CPU lock, release
    `sched_lock`, then `wake_idle_cpu` (never IPI under `sched_lock`).

  Because the gate coalesces `Ready`, a caller that *deliberately* sets
  `state=Ready` before linking (a placement it owns, not a wake) cannot go
  through `enqueue_and_wake` — it would silently fail to link. The deliberate
  `→Ready` placer is `enqueue_ready_thread(tcb, target_cpu, start_seq)`:
  `enqueue_and_wake`'s link tail without the coalescing gate — it links a thread
  already `Ready`, but only one still `Ready` at the commit's `start_seq` (else
  `Superseded`/`Exited`, nothing written), under `sched_lock` → run-queue lock,
  clearing `wake_pending`, then IPIs. Its sole live caller is `sys_thread_start`
  (first-start / resume), whose settle loop waits out any owed wake and whose
  commit re-checks it under its locks, so the link debug-asserts that
  `wake_in_flight` is 0 rather than clearing it. The IPC
  primitives instead pass a `Blocked` thread and defer the `Blocked→Ready` flip
  to `enqueue_and_wake` (`sleep_check_wakeups` likewise — its stale "transitioned to Ready" comments
  were corrected). `schedule()`'s cross-affinity requeue and the
  `dealloc_object(Thread)` reply-bound wake are NOT deliberate-placer callers (see
  the `schedule()` and teardown notes below).

- **`schedule()` dispatch** moved its `state` writes under `sched_lock`. The
  forcing reason is a data race, not tidiness: every `state` write `schedule()`
  does (`current` Running→Ready requeue; `next` Ready→Running dispatch) is read by
  `enqueue_and_wake`/`set_state`/`commit_*` under `sched_lock`. With those writes
  still under the per-CPU lock once the readers moved to `sched_lock`, a
  `schedule()` CPU-lock write and a `sched_lock` reader are a data race (UB) —
  reachable in the #284 stale-wake scenario (a waker targets a live
  `current`/`next`). This change and the `set_state`/dealloc change below close
  the race only together (both the writer and `set_state` must be on
  `sched_lock`).

  Lock order across the function: `current.sched_lock` (outer) → CPU lock (inner)
  for the outgoing half; release the CPU lock then `current.sched_lock`; then
  `next.sched_lock` for the incoming flip, with the CPU lock nested inside it
  only for the deferred-dispatch re-link. It NEVER holds two TCB `sched_lock`s
  at once.
  - Top: read `current` (CPU-local). Acquire `current.sched_lock` (if `current`
    non-null), then the CPU lock.
  - **Outgoing requeue** under both: flip `current` Running→Ready + enqueue,
    unless another CPU's dispatch has claimed it ([scheduling-internals.md](scheduling-internals.md)
    § ThreadState Transitions, "Hard-affinity wake in the voluntary-block window"). The
    local arm calls `sched.enqueue` under the CPU lock. The cross-affinity arm
    flips under `current.sched_lock`, drops the LOCAL CPU lock (keeping
    `preempt_disable`), enqueues **directly** on the target under
    `current.sched_lock` + the target run-queue lock (mirroring
    `migrate_ready_thread`), then relocks — it does NOT call
    `enqueue_and_wake`/`enqueue_ready_thread` (they would re-acquire
    `current.sched_lock` → re-entrant deadlock).
  - `next = dequeue_highest()` + skip Stopped/Exited (CPU lock).
  - `next == current`: re-mark Running (under `current.sched_lock`, held), release
    the CPU lock, release `current.sched_lock`, return (NO switch; `context_saved`
    untouched).
  - `next != current`: clear `current.context_saved = 0` (under the CPU lock,
    BEFORE the release — a remote puller of the just-requeued `current` must see
    `cs=0` and spin); `set_current(next)` (claim; `next.state` stays Ready);
    capture `current_state`/`save_flag`; release the CPU lock, release
    `current.sched_lock`.
  - **Incoming flip:** if `next != idle`, acquire `next.sched_lock`; if
    `state == Ready` → flip Running + set `resident_cpu` + load its IOPB (its
    own, or the out-of-limit offset when it has none); else idle-fallback —
    `next` was `set_state`'d Stopped/Exited in the dequeue→flip window (reachable:
    `dealloc_object(Thread)` marks Exited under its `sched_lock` and its resident CPU's lock BEFORE
    its not-current spin blocks). `next` is now off-queue and drained, so re-claim
    `idle` (`set_current(idle)` under a re-taken CPU lock) and dispatch idle this
    cycle; the next tick re-schedules. A `Ready` `next` whose `context_saved` is
    still `0` while `current` is not idle is deferred instead: re-linked `Ready`
    at the head of its run queue under a re-taken CPU lock (nested in
    `next.sched_lock`) and `idle` claimed, so idle's masked `has_runnable`
    check finds it and idle dispatches it, and only an idle outgoing thread
    waits in the `context_saved` spin (scheduling-internals.md § Cross-CPU TCB Ownership,
    step 3.5). Release `next.sched_lock`.
  - THEN trap-stack / AS-switch / FPU for the final `next` (all CPU-local,
    safe with the CPU lock released, IRQs still off), the `next_state` pointer,
    the `context_saved` spin, `switch()`, `restore_interrupts_from`. The
    AS-switch/FPU is AFTER the flip/idle-fallback — never load a Stopped/Exited
    `next`'s (being-torn-down) address space.

  **`resident_cpu` must stay authoritative on the two same-CPU `current` arms.**
  The local-requeue else-arm and the `next == current` re-mark both set
  `(*current).resident_cpu = cpu`. Leaving it stale lets a `resident_cpu`-keyed
  path (wake routing via `select_target_cpu`, or `migrate_ready_thread`) target a
  CPU other than the one `current` is actually linked on / running on, which is
  the residual cross-CPU double-dispatch the burn-in chased: a second waker links
  the thread on the stale-`resident_cpu` CPU while it is already linked here.

- **`commit_state` and the `dealloc_object(Thread)` arm (through
  `commit_cancelling_park`)** acquire `(*tcb).sched_lock` first (outermost), then the scheduler lock
  of the thread's `resident_cpu` alone. Lifecycle
  Stopped/Exited now serializes with wake/commit/dispatch on the same per-TCB
  lock — the other half of the `schedule()` data-race fix. dealloc's lifetime
  gates (the not-current scan, the `context_saved` spin, the `wake_in_flight`
  spin) are unchanged.

- **The remaining stragglers route through `sched_lock`:** `sys_thread_sleep`
  (which previously wrote `Blocked` with no lock — the old documented divergence)
  now commits via `commit_blocked_under_local_lock`; `migrate_ready_thread` and
  `pull_unpinned_ready` acquire `sched_lock` (the migrate as the outer lock; the
  pull via `try_lock_raw` after the run-queue locks) and read `state == Ready`
  authoritatively, dropping the old `resident_cpu == src` heuristic
  (`remove_from_queue(src)` is the sole on-src arbiter); `cancel_ipc_block`
  snapshots `(state, ipc_state, blocked_on_object, park_seq)` under `sched_lock`
  and clears the binding only after winning the park's claim, re-verifying
  `ipc_state` and `park_seq` (the reply and fault arms clear it inside the
  `sched_lock` hold of their `reply_tcb` CAS win); on a lost claim the party
  that won clears it, as
  [scheduling-internals.md § Lock Hierarchy](scheduling-internals.md#lock-hierarchy)
  rule 7 lists (closing the stale-binding race).
  `sys_thread_set_priority` — missed by the first lifecycle pass — was likewise
  wrapped `sched_lock`-first (it reads `state` and writes `priority` under `sched_lock`,
  and moves the queue entry under the run-queue lock of the thread's `resident_cpu`; an
  unserialized Scheduling-group writer otherwise).

- **Scaffolding retained, not removed.** `queued_on` (#244), `wake_in_flight`
  (#160), `reply_tcb` (#289), and `context_saved` (#117/#207/#144) are all kept —
  each closes a distinct race the per-TCB lock does not subsume. `select_target_cpu`'s
  save-window pin is retained as a cross-CPU-spin-avoidance cache hint (it is a
  placement hint only, never an exclusivity mechanism).

## 4. Teardown co-fixes

These race fixes are independent of the lock and landed in the same migration
(each a verified-reachable race):
- **Dealloc double-wakes:** the IPC teardowns claim each waiter (set
  `wake_in_flight`) under the source lock before `enqueue_and_wake` — the
  discipline `notification_send`/`event_queue_post` already use. With multi-waiter
  queues, `notification_drop`, `event_queue_drop`, and `wait_set_drop` drain every waiter through
  `interrupt_waiters_batch`, a batch at a time, which claims each, stamps its park `Interrupted`,
  and wakes it while still holding the source lock (`sig`/`eq`/`ws`). (`event_queue_drop`'s old
  "under eq.lock" comment was a lie — no lock was held; it now takes `eq.lock`.) The endpoint
  dealloc drain likewise holds `ep.lock` across its per-waiter `enqueue_and_wake` walk.
  Both are sound because `source lock → sched_lock → run-queue` is the canonical order;
  [scheduling-internals.md](scheduling-internals.md) § Lock Hierarchy rule 5.
- **Sleep-list UAF/lost-wake:** `dealloc_object(Thread)` calls
  `sleep_list_remove(tcb)` before free (no such call existed before — a killed
  plain sleeper left a dangling pointer the next timer tick dereferenced), placed
  OUTSIDE the commit's lock hold (no `sched.lock`→`SLEEP_LIST_LOCK` order edge). And
  `sleep_check_wakeups` SNAPSHOTS `(ipc_state, park_seq)` under
  `SLEEP_LIST_LOCK` at pop (into the BSP tick's batch), claiming a plain sleeper
  with `wake_in_flight = 1` there so dealloc's existing gate covers an
  already-popped timer wake; the IPC arms claim through the park cancel
  (`cancel_for_timeout`) at the win, and the per-entry claim never dereferences a
  possibly-freed TCB to choose its arm (correct by construction, not by timing;
  [thread-lifecycle-and-sleep.md](thread-lifecycle-and-sleep.md) § Sleep List Invariants).
  The IPC arms' pop-time TCB pointer also needs a lifetime gate: the TCB's expiry
  pin (`expiry_pins_wait`), which the teardown of a `Thread` waits out before freeing
  (Sleep List Invariant 9).
- **Stop vs shootdown:** the thread-stop syscall's cross-CPU drain spin ran at IF=0 and could
  deadlock against an in-flight TLB shootdown; the wait of the address-space hold
  (`core/kernel/src/sched/hold.rs`), which stops threads now, runs under `preempt_disable` +
  IF-enabled (the #207 pattern dealloc's UAF gate uses;
  [thread-lifecycle-and-sleep.md](thread-lifecycle-and-sleep.md) § Address-Space Hold).
- **Reply-bound double-dispatch (the prime remaining #284 suspect):**
  `dealloc(server)` previously pre-set the client `bound`'s `state = Ready` under
  the SERVER's locks (not `bound`'s `sched_lock`) and linked it via the
  unconditional `enqueue_ready_thread`; a concurrent `dealloc(bound)` reaping the
  client marked it `Exited` under `bound.sched_lock`, and the two raced into a
  freed-but-linked run-queue corruption (#284). The fix stops pre-setting `Ready`:
  it deposits only the resume disposition (Interrupted/Kill) + refreshes
  `bound.wake_in_flight = 1`, leaves `bound` Blocked, and routes the deferred wake
  through the GATED `enqueue_and_wake` — which writes `bound`'s Scheduling-group
  fields under `bound`'s OWN `sched_lock` and, if `dealloc(bound)` already won the
  reap, observes `Exited` and ABORTS the link (no resurrection). This is why the
  `dealloc_object(Thread)` reply-bound wake is no longer a deliberate-`Ready`
  placer (§3). The binding protocol is the `dealloc_object(Thread)` Drain Protocol in
  [thread-lifecycle-and-sleep.md](thread-lifecycle-and-sleep.md).

## 5. Risks & fallback

- **PERF / #116 timing (primary risk):** the added `sched_lock` acquire in the
  dispatch hot path is the perturbation that historically widened the #116 idle
  stall. Burn-in `stress::concurrent_ipc` + the idle-stall reproducer both arches.
  If it regresses: fall back to a lock-free owner-token CAS on the dispatch fast
  path while keeping the full `Spinlock` on the wake/stop/dealloc slow paths.
- **Lock-order discipline (permanent):** source IPC → `sched_lock` → CPU lock,
  everywhere ([scheduling-internals.md](scheduling-internals.md) § Lock Hierarchy).
  `schedule()`'s release-then-acquire of `current.sched_lock` before
  `next.sched_lock` is the one place the order would invert if done naively.
- **Largest diff of the four designs** — landed incrementally with per-change
  burn-in.

## 6. Validation gate

The migration was gated on:

1. The full `burnin.yml` 12-cell matrix (x86_64+riscv64 × debug+release ×
   ktest/svctest/usertest, ×20) — all green, AND no regression vs the e0db329
   baseline (the baseline itself fails 3 cells: x86_64/release/usertest,
   riscv64/release/usertest, and #284 in x86_64/debug/usertest).
2. A targeted x86_64/debug/usertest ×200 (throwaway matrix branch) — zero double-
   enqueue / torn-SavedState / `ipi never acked` / stuck-`context_saved`.

Plus host `cargo xtask test`. The additive changes gated on the pass marker; the
`schedule()`/lifecycle and teardown co-fixes gated on the full matrix + the ×200
cell.

## 7. Residuals closed after this redesign

The redesign left one race open: `cancel_ipc_block(bound)` CAS-dereferenced the server's
`reply_tcb` after snapshotting `blocked_on = server`, so a `dealloc(server)` that freed the
server while `cancel` stalled was a latent use-after-free (#317). #317 is closed by the
CLOSURE LEMMA ([scheduling-internals.md](scheduling-internals.md) § Cross-CPU TCB
Ownership): the CAS now runs under the client's `sched_lock`, gated by a
`blocked_on_object == server` re-read, and `dealloc_object(Thread)` on the server nulls a
claimed client's `blocked_on_object` under that same lock before the free
([scheduling-internals.md](scheduling-internals.md) § Lock Hierarchy rule 7). The
lower-frequency cross-CPU lost-wake / torn-context tail that survived this redesign's
burn-in (#314, with #316) is also closed.

---

## Summarized By

[core/kernel/README.md](../README.md), [SMP Scheduling and Locking
Invariants](scheduling-internals.md)
