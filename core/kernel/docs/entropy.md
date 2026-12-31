# Kernel Entropy Subsystem

Kernel randomness for kernel consumers and `SYS_GETRANDOM`: a multi-source
entropy pool feeding per-CPU forward-secure CSPRNGs, with a small draw API,
hardware-source health gating, a boot-time power-on self-test, and a
capability-gated path, `SYS_ENTROPY_CONTRIBUTE`, through which userspace adds
bytes to the pool.

---

## Scope and threat model

This subsystem is the kernel's sole source of randomness, for both
kernel-internal consumers and the userspace `SYS_GETRANDOM` syscall (see
[core/kernel/docs/syscalls.md](syscalls.md)). Kernel consumers call `fill_bytes` or
`next_u32` directly (§ Draw API and consumers); userspace draws through the
syscall, which fills the caller's buffer from the
same per-CPU generators. Userspace holds **no** generator state of its own — every
draw advances the kernel generator — so the two surfaces share the per-CPU
generators but no userspace-resident secret.

This shared sourcing is safe by construction. The sponge's fast key erasure
(below) makes returned bytes unrecoverable from the later state and makes
successive outputs independent, so a userspace observer of `getrandom` output
learns nothing about prior or subsequent kernel draws (ASLR offsets,
identifiers, the bytes buffered for them): forward secrecy holds across the
kernel/userspace boundary, not only within the kernel. The draw path adds no
authority-bearing surface —
`SYS_GETRANDOM` is ambient and draw-only; it injects no entropy — and per-call
length is capped (`MAX_GETRANDOM_LEN`) so a draw never holds interrupts off for
an unbounded window
([syscalls.md § `SYS_GETRANDOM`](syscalls.md#sys_getrandom-55)).
The one userspace path into the pool, `SYS_ENTROPY_CONTRIBUTE`, is
authority-bearing, because it changes the pool: it requires an `EntropyControl`
capability carrying `Contribute`
([docs/capability-model.md § `EntropyControl`](../../../docs/capability-model.md#entropycontrol)),
caps each call at `MAX_ENTROPY_CONTRIBUTE_LEN` bytes, and can only add to the
pool (the contributed source class below;
[syscalls.md § `SYS_ENTROPY_CONTRIBUTE`](syscalls.md#sys_entropy_contribute-65)).
Because userspace keeps no RNG state, two processes (or a
forked/cloned address space) cannot share or duplicate a seed: each diverges
from its first draw by independently advancing the generator. Whole-VM-snapshot
reuse — a resumed snapshot replaying pool and per-CPU generator state, so two
clones would emit identical streams — is a pool-level concern that applies
equally to kernel consumers; it is handled by VMGENID generation-change
detection on x86-64 and bounded by the reseed time budget on riscv64 (see
"Whole-VM-snapshot detection").

The subsystem must yield values an attacker cannot predict or reconstruct even
after a later full-state compromise (forward secrecy), and must remain
functional — degraded, not absent — on platforms with no hardware RNG. It is
not a general-purpose KDF; kernel consumers are hardening primitives
(address-space layout randomization, handle/identifier randomization, key/nonce
generation), and userspace consumers draw raw CSPRNG bytes through
`SYS_GETRANDOM`.

Forward secrecy is kept per byte. The kernel's small draws (`next_u32`) take
their bytes from one rate block (136 bytes) squeezed ahead into the CPU's
generator and erase each byte as it is drawn; every other draw takes fresh
output, its own squeeze and ratchet (§ Draw API and consumers). A compromise of
a CPU's generator state at time T therefore recovers no byte drawn on that CPU
before T, through either path, and exposes:

- that CPU's undrawn buffered bytes, at most 136 (34 draws of a `u32`), which a
  disclosure of the buffer alone, without the sponge state, also exposes;
- as without the buffer, every output of that CPU until its next reseed.

The buffered bytes serve only `next_u32`, whose consumers are identifiers (thread
ids and `CSpace` epochs). Keys, seeds and layouts (`SYS_GETRANDOM`, the ASLR
draws) take fresh output, which no buffer holds.

The hardware RNG is treated as untrusted until it passes startup health tests
and is **never the sole input** regardless of those tests: its output is always
mixed with timing jitter before any byte is drawn.

## Sources and graceful degradation

Four source classes are mixed into the pool:

- **Firmware boot seed** — a conditioned draw the bootloader passes to the
  kernel in [`BootInfo`](../../../abi/boot-protocol/src/lib.rs)
  (`boot_entropy_seed` / `boot_entropy_len`, boot protocol v9): UEFI
  `EFI_RNG_PROTOCOL` output (a DRBG output) or, for firmware that delivers a
  DTB, the firmware-supplied bytes of `/chosen/rng-seed`;
  [boot-flow.md](../../boot/docs/boot-flow.md) step 5c owns the draw.
  Pre-conditioned by its source, so it is absorbed directly rather than
  health-gated. The protocol is present wherever the firmware implements it or a
  firmware RNG driver binds a device that exposes it — x86-64 OVMF natively
  (RDRAND-backed), riscv64 EDK2 through `VirtioRngDxe` with the default boot
  set's `virtio-rng`; without a seed from either origin, `boot_entropy_len == 0`
  and the pool seeds from the remaining sources below (jitter only where no
  hardware RNG is present; see "Boot-time entropy").
- **Hardware RNG** — drawn through the `arch::current::entropy` contract
  (`hw_rng_available`, `hw_rng_u64`; [arch-interface.md §
  entropy](arch-interface.md#entropy--archcurrententropy)). On x86-64 this is
  RDSEED (a conditioned, seed-grade source, preferred) with an RDRAND fallback,
  CPUID-gated, each with bounded retry on the transient not-ready condition the
  ISA permits. On riscv64 it is the `Zkr` entropy source, read through its
  `seed` CSR, which S-mode may read only where M-mode firmware grants it
  (`mseccfg.SSEED`; OpenSBI sets it on a hart that implements `Zkr`). S-mode
  cannot read `mseccfg`, and an ISA string naming `zkr` does not say whether
  the grant was made, so `hw_rng_available` probes by one read of the CSR:
  without `Zkr` or the grant the read raises an illegal-instruction exception,
  which the trap handler recovers through the access's fixup, and the source
  is absent; a `DEAD` status is absent too. A word is four 16-bit `ES16`
  samples, the source's not-ready states (`BIST`, `WAIT`) retried within a time
  budget per word, and a `DEAD` read during a draw latches the source absent.
  The samples are raw, unconditioned entropy. Hardware output is health-gated
  (below) before it is trusted.
- **Timing jitter** — cycle-counter samples (`read_cycle_counter`: TSC on
  x86-64; the `time` CSR on riscv64) taken at three classes of event: a timer
  tick that finds a thread running, a device interrupt, and each pass of a CPU's
  idle loop before it waits (`jitter::Source`). This is the always-available
  source. A CPU that runs threads contributes a sample a tick. An idle CPU
  contributes one per wait instead: one for each interrupt or wake that ends a
  wait, whose time the interrupt or the waker sets, and none while it stays
  halted. A CPU that takes no interrupt so adds nothing until its next one,
  which its first reseed after it folds.
- **Contributed bytes** — bytes a userspace holder of the `EntropyControl`
  capability passes through `SYS_ENTROPY_CONTRIBUTE`, at most
  `MAX_ENTROPY_CONTRIBUTE_LEN` (256) per call: for example the output of a
  hardware RNG only a userspace driver can reach. The handler copies them to
  its kernel stack, absorbs them with `pool::absorb`, and wipes its copy. They
  are given no entropy credit: a contribution never sets `SEEDED`, and is
  refused with `WouldBlock` before the pool is seeded, so it never stands in
  for the Phase 5 boot seed. The source is runtime-only and additive. An
  absorb XORs its bytes into the rate and permutes, which maps the pool state
  one-to-one, so bytes chosen without knowledge of that state, however weak or
  hostile, cannot reduce what it hides. Which process holds the capability is
  userspace policy
  ([docs/capability-model.md § `EntropyControl`](../../../docs/capability-model.md#entropycontrol)).

Where a VMGENID device is present (x86-64 under QEMU), the initial 16-byte
generation GUID is additionally absorbed at Phase 5 — with `guid=auto` a free
128-bit host-random boot contribution — and each generation *change* is
absorbed before any post-resume output (below). The GUID is a detection
channel first and a source second; it is never counted on as secret.

With neither a firmware seed nor a hardware RNG the subsystem degrades
gracefully to **jitter only**. The pool and per-CPU generators are otherwise
identical; only the seed material differs.

## Keccak duplex construction

The cryptographic core is the Keccak-f[1600] permutation (FIPS 202), which the kernel takes
from [`shared/crypto`](../../../shared/crypto/README.md) (`crypto::keccak`), the one copy the
kernel and the crate's SHAKE share. `entropy::sponge::Prng` runs it as a sponge in duplex mode:

- **Rate** `RATE` = 136 bytes (1088-bit), matching SHAKE256.
- **Capacity** = 512 bits, never output — the perpetual secret carried forward,
  giving 256-bit security.
- `Prng::absorb` XORs entropy into the rate and permutes (seeding/reseeding).
- `Prng::fill` permutes, squeezes output, then provides **forward secrecy by
  fast key erasure**: it zeroes the just-exposed rate region and permutes once
  more. Because the permutation is invertible, the extra permute alone would not
  hide the output; zeroing the rate first is what makes returned bytes
  unrecoverable from the post-fill state.
- `BufferedPrng` adds an output buffer of one rate block for small draws. A
  refill (`Prng::squeeze_block`) permutes, squeezes the rate into the buffer,
  permutes again, zeroes the rate and permutes. The buffer keeps the block's
  undrawn bytes, so the ratchet cannot zero the rate the block was read from:
  with those bytes and the post-ratchet state, the inverse permutation would
  recover the state the block was squeezed from by a search over the drawn bytes
  alone. The permutation before the zeroing makes the zeroed rate one never
  output. A draw (`BufferedPrng::draw`) copies its bytes out and zeroes them in
  the buffer (`entropy::wipe`) before it returns; `BufferedPrng::fill` squeezes
  fresh output and leaves the buffer alone.

The absorb/squeeze plumbing is anchored against the NIST `SHAKE256("")` known
answer, and the permutation against the FIPS-202 zero-state vector in `shared/crypto` (see
Testing).

## Central pool and multi-source mixing

`entropy::pool` is a single `Prng` that accumulates every source and hands
**seed material** to the per-CPU generators. It is guarded by a leaf
`Spinlock`:

- The lock is **never taken at interrupt time** — interrupt-time jitter lands in
  a per-CPU buffer and is folded in off the interrupt path — and is never held
  across a blocking operation.
- The raw pool is never exposed. Callers either `absorb` into it, or mix a
  contribution into it and draw a seed in one hold (`mix_and_draw_seed`, a
  reseed's whole use of the pool); consumer-facing output comes only from the
  per-CPU generators.
- A `SEEDED` flag (`mark_seeded` / `is_seeded`) records that the pool holds its initial
  seed. A seed draw does not consult it; `fill_bytes` debug-asserts it, and the
  `SYS_GETRANDOM` handler and the Phase 9 init-layout and image-bias draws check
  `is_seeded` before drawing.
- The seed draw exists in a blocking and a non-spinning form
  (`try_mix_and_draw_seed`, built on `Spinlock::try_lock_raw`). Only the
  mandatory reseed of a fresh fill (`fill_bytes`) uses the blocking form (a
  short, bounded critical section). The frequent interval/budget reseeds use the
  try-form and defer one draw on contention, so a tight-loop `getrandom` caller
  cannot amplify cross-CPU interrupts-off tail latency on the pool leaf lock.
  `next_u32`, which every thread create and every `CSpace` delete calls, uses
  only the try-form, so those paths never wait for the pool (§ Per-CPU CSPRNG
  and reseed policy).
- `SYS_ENTROPY_CONTRIBUTE` takes the lock through the blocking `absorb`, once
  per call, for at most `MAX_ENTROPY_CONTRIBUTE_LEN` (256) bytes, two
  permutations at the 136-byte rate. Only an `EntropyControl` holder can make
  the call, so no process without that capability can hold the lock.

Pool storage is a buddy-allocated slab published through an `AtomicPtr`
(`install`); `absorb` is a no-op before installation, so early callers are safe.

## Per-CPU CSPRNG and reseed policy

`entropy::cpurng::CpuRng` is one forward-secure generator per CPU, stored in a
per-CPU slab: a `BufferedPrng`, whose block serves `next_u32` and whose sponge
serves `fill_bytes`, and its reseed bookkeeping. Each instance is touched only
by its owning CPU under interrupt-disabled exclusivity, so it carries **no
lock**.

The reseed policy is a pure, host-tested decision function
(`entropy::reseed_policy::decide`), evaluated on every draw, buffered or fresh,
before any byte is served:

| Trigger | Action |
|---|---|
| Never seeded (first use, or marked stale) | **Mandatory** — a reseed before any output, by the path rule below |
| VMGENID GUID differs from the one last reseeded under | **Mandatory** |
| Time budget ≥ 2× overdue (`RESEED_TIME_BUDGET_US` × `RESEED_OVERDUE_FACTOR`) | **Mandatory** |
| `RESEED_DRAW_INTERVAL` (256) draws since last reseed | **Opportunistic** — try-lock reseed; defer one draw on contention |
| Time budget (`RESEED_TIME_BUDGET_US`, 1 s) elapsed | **Opportunistic** |
| Otherwise | Draw from current state |

- A mandatory reseed depends on the draw path. A fresh fill (`CpuRng::fill`:
  `fill_bytes`, `SYS_GETRANDOM`), the path of keys, seeds and layouts, waits
  for the pool. A small draw (`CpuRng::draw`: `next_u32`), the path of
  identifiers, tries the pool once. When another CPU holds it, the draw erases
  the buffered block and absorbs the CPU's jitter contribution, and the live
  GUID where VMGENID is armed, into its own generator, and serves from that. The
  bookkeeping stays as it was, so the reseed is due again at the CPU's next draw
  of either path, and a fresh fill never serves from a generator whose mandatory
  reseed was replaced so.
- The fold only adds to a state the pool has already seeded. `CpuRng::draw`
  asserts that: the boot self-test's fill seeds every CPU's generator before a
  consumer draws from it (§ Boot-time entropy), and marking a generator stale
  does not undo it.
- Each reseed folds that CPU's accumulated jitter into the pool
  (`jitter::collect` — the staging words, the sample count, and the
  instantaneous cycle counter, so every contribution carries fresh timing),
  draws `RESEED_BYTES` (32 — a 256-bit reseed) of fresh seed material, and
  absorbs it; the seed buffer on the kernel stack is then cleared with volatile
  stores the compiler cannot drop (`entropy::wipe`). Before the absorb, the reseed
  erases the generator's undrawn buffered bytes (`BufferedPrng::reseed`), so no
  byte squeezed before a reseed is served after it. A reseed deferred on
  contention changes nothing, the buffer included. Whenever VMGENID detection is
  armed, every mandatory reseed additionally absorbs the live GUID into the pool
  after the jitter fold and before the seed draw.
- The draw interval, which counts draws of both paths, bounds how much output
  depends on any single seed without making the reseed cost (a pool lock plus
  permutations) a per-draw expense;
  the time budget bounds it in wall-clock terms and is the riscv64
  snapshot-resume bound (below). For fresh fills the 2× escalation keeps the
  budget a hard bound even under sustained pool-lock contention. How long an
  identifier can go without the pool's share has no hard bound: each small draw
  past the escalation tries the pool again, and one that finds it held carries
  only its CPU's own jitter.
- The uncalibrated-timer case (`elapsed_us` not yet available) disables only
  the time-budget triggers; first-use and draw-interval policy still apply.

Forward secrecy *across* draws is provided by the sponge's fast key erasure and,
for buffered bytes, by the erasure of each byte as it is drawn; reseeding
additionally bounds the blast radius of any single seed.

## Whole-VM-snapshot detection (VMGENID)

A resumed VM snapshot replays the entire kernel state — pool and per-CPU
generators included — so two clones resumed from one snapshot would emit
identical streams until something distinguishes them. The VM Generation ID is
the hypervisor's detection channel: a 16-byte GUID in guest RAM, rewritten
(with the vCPUs paused, before any of them runs again) whenever the VM's
execution history forks.

- **Discovery** is bootloader-side and QEMU-specific: the VMGENID SSDT's
  `VGIA` named DWORD holds the linker-patched `etc/vmgenid_guid` blob base;
  the GUID sits 40 bytes in. The kernel needs the address before acpid, the
  userspace service that evaluates AML, runs (see
  [`services/acpid/README.md`](../../../services/acpid/README.md)), so the bootloader does not
  take the generic (AML `ADDR`-evaluating) discovery path. The
  address reaches the kernel as
  [`BootInfo.vmgenid_paddr`](../../../abi/boot-protocol/src/lib.rs) (boot
  protocol v13; zero = absent).
- **Detection** is per-draw and per-CPU (`entropy::vmgenid`): each generator
  records the GUID it last reseeded under, and every draw, buffered or fresh,
  volatile-reads the live GUID through the direct map and compares. Because the
  hypervisor rewrites the GUID before any vCPU resumes, every post-resume draw
  on every CPU sees the change *before producing output* and performs a
  mandatory reseed that absorbs the new GUID and erases the replayed buffered
  block first — so clone streams diverge, even under identical post-resume
  jitter. A small draw that finds the pool held absorbs the GUID into its own
  generator instead, after the same erasure, with the same effect, and the
  change stays pending until the CPU's next draw that reaches the pool. The one
  exception is a draw snapshotted mid-draw, after its GUID compare: that single
  in-flight draw completes from replayed state and can repeat across clones; the
  next draw on that CPU re-reads the GUID and reseeds. There is no cross-CPU
  detection state: the GUID in guest RAM is the shared authority.
- **Observability**: every CPU's timer tick polls the same GUID, a read and a
  compare with no write while it stands, and the CPU that first sees a change
  claims it and prints `entropy: VM generation change detected`, once per
  change (`vmgenid::poll_log`). On a machine whose every CPU idles that is up to
  500 ms after the resume, the longest interval between two timer interrupts of
  an idle CPU ([scheduler.md](scheduler.md) § The Stopped Tick). The reseed
  guarantee never depends on this poll.
- **riscv64 residual**: QEMU's riscv64 `virt` machine has no VMGENID, so
  detection stays disarmed there and the reseed **time budget** is the bound: a
  resumed clone can emit from replayed generator state for at most
  `RESEED_TIME_BUDGET_US` (opportunistic) to 2× that (hard) of guest time per
  CPU (`next_u32` past that, while it finds the pool held, from that state and
  the CPU's jitter since), and post-window divergence relies on accrued timing
  jitter differing across clones — two clones resumed simultaneously may collide
  within that window. No firmware detection channel exists on riscv64 QEMU/EDK2
  today; this residual is accepted and bounded, not hidden.

## Boot-time entropy

At boot, runtime jitter has not yet accumulated. `seed_pool_from_sources` mixes:

1. The firmware boot seed where the bootloader supplied one, absorbed directly
   (it is already conditioned).
2. The hardware RNG where present, drawn word by word under a fresh health
   monitor until the 1024-byte startup run passes (128 words), a health test
   fails, or the source returns no word (each `hw_rng_u64` call retries
   internally), absorbed only while the source has not failed.
3. A boot jitter scrape: cycle-counter samples taken across intervening pool
   work, whose microarchitectural timing perturbs successive reads.

The **boot-entropy hole** is the residual weakness when the only source is
jitter: the initial seed is then weaker than at steady state. The firmware boot
seed closes it wherever UEFI `EFI_RNG_PROTOCOL` is available. On x86-64 OVMF
implements it (RDRAND-backed). On riscv64 the EDK2 firmware exposes no RNG on its
own — and it hands the bootloader ACPI, not a DTB, so the QEMU-authored DTB
`/chosen/rng-seed` never reaches the bootloader either — but the firmware's
`VirtioRngDxe` driver binds a `virtio-rng` device and exposes `EFI_RNG_PROTOCOL`
through it. The default QEMU boot set therefore includes `virtio-rng-pci` on both
arches (added for KASLR, [#252](https://github.com/kottlerg/seraph/issues/252))
([xtask/README.md § Attached devices](../../../xtask/README.md#attached-devices)),
which closes the riscv64 boot-entropy hole: the boot log shows
`entropy: seeded from boot seed, <size>` on riscv64. The default riscv64 CPU
also implements `Zkr` (`--riscv-zkr`,
[xtask/README.md § run](../../../xtask/README.md#cargo-xtask-run)), so the
`seed` CSR adds a raw hardware source beside the firmware seed and the log also
shows `entropy: seeded from hardware RNG, N words`. Where no such device is
present, riscv64 seeds from the `seed` CSR where the hart implements `Zkr` and
the firmware grants it, and otherwise falls back to jitter only — narrowed
continuously at runtime by the jitter hooks, which feed a fresh sample into
each CPU's accumulator on every tick of a running thread, every pass of its
idle loop and every device IRQ. The
bootloader also keeps a DTB
`/chosen/rng-seed` reader as a secondary fallback for firmware that delivers a
DTB, scrubbed from the userspace-visible blob and split between the KASLR word
and the pool seed as [boot-flow.md](../../boot/docs/boot-flow.md) step 5c
describes; it is inactive under QEMU+EDK2.

The KASLR draw is kept **separate** from the pool seed: the bootloader draws an
independent 16-byte `EFI_RNG_PROTOCOL` word for the image slide / direct-map base,
so the pool seed never reveals the KASLR layout and vice versa (a DTB fallback
splits its single seed non-overlapping for the same reason); see
[boot-flow.md § Step 5c](../../boot/docs/boot-flow.md#step-5c-boot-entropy-seed).

The first *consumer* draw is decoupled from the boot scrape: the Phase 5/8
self-test capture is each generator's first draw and necessarily seeds from the
boot-time pool (scrape-dominated on a jitter-only boot, such as riscv64 with
neither `virtio-rng` nor a readable `seed` CSR), so the capture is followed by
marking the generator stale (`CpuRng::mark_stale`, which also erases any
buffered block). On the BSP the first real consumer draw is Phase 8 idle-thread
creation (`sched::alloc_thread_id` via `next_u32`), milliseconds after Phase 5.
Only the boot CPU draws then, so it finds the pool free. Its mandatory reseed
folds an accumulator that holds no tick samples yet (`timer_tick` returns before
sampling while the BSP boot transient is active, from Phase 4 until
`sched::enter`), so it adds only the instantaneous cycle counter
`jitter::collect` reads; the Phase 9 ASLR draws then come from that state. An
AP's first consumer draw follows `sched::enter`, so its mandatory reseed, or the
fold that stands in for it when the pool is held, carries the tick/IRQ jitter
accrued since its capture.

The riscv64 *runtime* hardware-RNG path is a virtio-rng/hwrng device owned by a
userspace driver, the mechanism the RISC-V design intends for lower privilege
levels to obtain entropy. Its kernel side is the contributed source class
(§ Sources); the driver is `virtio-rng` (`services/drivers/virtio/rng`), which devmgr binds to the
device as the `hwrng` class. On x86-64 a TPM 2.0 the firmware reports is a member of the same
class, through the TPM driver (`services/drivers/tpm`;
[services/drivers/docs/tpm.md](../../../services/drivers/docs/tpm.md)), a hardware source
independent of RDSEED and RDRAND. entropyd (`services/entropyd`), the one service holding an
`EntropyControl` capability, reads each driver of the class and contributes its bytes at its start
and then on a fixed pace ([services/entropyd/README.md](../../../services/entropyd/README.md)).

TODO: persist a saved seed across boots (read at `init_storage`, rewritten at
shutdown) as a second mitigation for jitter-only platforms; deferred — it
requires a storage-stack dependency the kernel does not have at Phase 4.

## Health tests (hardware RNG gating)

`entropy::health::Health` implements the NIST SP 800-90B §4.4 continuous tests,
byte-wise:

- **Repetition Count Test** (§4.4.1): cutoff `RCT_CUTOFF` = `1 + ceil(30 / H)` =
  31 for the conservative assessed min-entropy `ASSESSED_H` = 1 bit/byte
  (α = 2⁻³⁰).
- **Adaptive Proportion Test** (§4.4.2): `APT_WINDOW` = 512 samples; reject when
  the window's first value recurs past `APT_CUTOFF` = 384 (¾ of the window).
- **Startup** (§4.3): `STARTUP_BYTES` = 1024 bytes must pass both tests before
  the source is `trusted`.

On any failure the source is permanently distrusted (`failed`) and the
subsystem proceeds without it (on the firmware boot seed, where present, and
jitter). The hardware RNG is drawn only during this Phase 5 startup run
(`seed_pool_from_sources` stops at the word that completes startup), so the
continuous tests see no post-startup output; because it is never the sole
input, its output cannot by itself determine pool output.

These tests gate the *raw* hardware RNG only. The boot seed is a pre-conditioned
DRBG output (`EFI_RNG_PROTOCOL`) or the firmware-supplied bytes of the DTB
fallback, so it is absorbed directly and is not subject to the raw-source tests.

## Draw API and consumers

The kernel-internal draw API has two paths, both from the **calling CPU's**
generator. `entropy::fill_bytes(out: &mut [u8])` fills `out` with fresh output,
its own squeeze and ratchet: the path for keys, seeds and layouts.
`entropy::next_u32` returns a random `u32` from the buffered block: the path for
identifiers, which runs the block's three Keccak-f[1600] permutations once per 34
draws where a fresh draw runs two every time.

Interrupts are disabled for the whole draw, from before the CPU index is read to
after the generator's last access (a reseed's pool lock restores the disabled
state it saved), which pins the CPU and keeps every maskable interrupt out of the
draw, and with it any other draw on that CPU. The x86-64 NMI and the riscv64 SBI
SSE PMU-overflow event can interrupt a draw and return: they run the hardlockup
and backtrace handlers, which draw nothing and touch no generator or jitter state.
`#DF` and `#MC`, and an NMI with no known source, take the fatal path, and an
exception raised inside a draw is a kernel-mode one, fatal too. So, since no
handler that resumes a draw draws itself, two draws on one CPU never overlap, and
no byte is served twice. A draw MUST NOT
be made from interrupt context (it takes non-reentrant per-CPU state) or before
the pool is seeded.

Kernel-internal production consumers are the structural-unguessability hardening
(#248) — the CSpace recycling epoch (`cap::free_cspace_id`) and thread-id
correlators (`sched::alloc_thread_id`) draw via `next_u32`, identifiers whose
exposure to a state compromise is the buffer bound of § Scope and threat model —
and ASLR (#39): `mm::address_space::choose_init_layout` draws init's `InitInfo`
VA and stack placement via `fill_bytes` on its first call, and Phase 9's PIE
rebase draws init's image load bias the same way, fresh output because each
keys the layout for the whole boot (both Phase 9, boot thread; see
[initialization.md § Phase 9](initialization.md#phase-9-init-creation-and-scheduler-entry)).
All run after
Phase 5 seeding and never in interrupt context. Userspace ASLR (the
per-process bootstrap-layout, image-bias, heap-base, and reservation-arena
draws in procmgr/init/`std::sys::seraph`) consumes the same generators through
`SYS_GETRANDOM` (see [docs/userspace-memory-model.md](../../../docs/userspace-memory-model.md)).
Without a firmware boot seed or a hardware RNG (a riscv64 boot with neither
`virtio-rng` nor a readable `seed` CSR) the pool seeds from timing jitter alone
and those draws carry the boot-entropy-hole caveat above. The power-on self-test (§ Testing)
validates the API once per boot.

## Boot wiring and lifecycle

- **Phase 4** (`init_storage`): allocate the per-CPU generators, the pool, the
  per-CPU jitter accumulators, and the self-test sample slab from the buddy
  allocator — alongside the scheduler slabs and for the same reason: before the
  user-capability drain, while the buddy still holds large contiguous blocks.
- **Phase 5** (`init`, BSP): seed the pool from all sources, arm VMGENID
  detection (`vmgenid::init`, absorbing the initial GUID) before the pool is
  marked seeded — so no draw ever precedes snapshot detection — capture the
  BSP's self-test sample, and mark its generator stale.
- **Phase 7** (`cap::populate_cspace`): mint the root `EntropyControl`
  capability, carrying `Contribute`, into init's `CSpace` on both architectures
  ([docs/capability-model.md](../../../docs/capability-model.md#initial-capability-distribution)
  § Initial Capability Distribution).
- **Phase 8** (`init_ap`, each AP): capture that AP's self-test sample (the
  AP's generator seeds lazily from the already-seeded pool on that first
  draw), then mark it stale.
- **Post-SMP** (`selftest::run`, BSP): run the power-on self-test across all
  CPUs.
- **Runtime**: the scheduler timer tick, the idle loop and device-IRQ dispatch
  feed jitter samples into the per-CPU accumulators; every CPU's tick
  additionally runs the VMGENID observability poll; and `SYS_ENTROPY_CONTRIBUTE` absorbs contributed
  bytes into the pool.

## Testing

- **Host known-answer and property tests** (`cargo xtask test`): the NIST
  `SHAKE256("")` FIPS-202 vector and a multi-block squeeze; sponge
  determinism, seed-sensitivity, fill advancement, and forward-secrecy erasure;
  the buffered block: every byte served once and in order at every draw size up
  to 8 and across block ends, each zeroed before its draw returns, the whole
  block erased on reseed, the refill's ratchet from a rate never output, and
  fresh fills leaving the block alone;
  health-test cutoffs and stuck/biased-source trips; the full reseed-policy
  decision matrix (boundaries included); the per-CPU generator against a pool the
  test holds: a small draw never waits for it, differs with the jitter and with
  the GUID while it is held, serves no byte of the erased block, and leaves the
  reseed due, a fresh fill waits, and a generator the pool never seeded serves
  no small draw; the `SYS_ENTROPY_CONTRIBUTE` argument
  checks in their order (`WouldBlock` included, which no process can reach)
  and the wipe of its stack copy; the Phase 7 mint of the `EntropyControl`
  capability and its descriptor; and the bootloader's VGIA scanner. The sponge,
  health tests, reseed policy and per-CPU generators are pure and
  host-testable; the pool, jitter, VMGENID consumer, self-test, and draw API are
  hardware-coupled and built only for the kernel target.
- **Permutation known answers**: the Keccak-f[1600] zero-state vector and the
  SHAKE known answers are `shared/crypto`'s, run on the host and on target on
  both architectures by ktest's `crypto::shake_kats`
  ([shared/crypto/README.md](../../../shared/crypto/README.md) § Validation).
- **In-kernel power-on self-test**: each CPU captures a sample from its own
  generator as it comes online; after SMP bringup the BSP asserts every sample
  is non-trivial, samples are pairwise distinct (per-CPU independence), and the
  aggregate bit balance is sane. The result prints as `entropy: SELFTEST PASS`
  or `entropy: SELFTEST FAIL`; the FAIL marker is matched by the `run --runs`
  fail-regex
  ([xtask/README.md § Classified boots](../../../xtask/README.md#classified-boots---runs)),
  turning a QEMU run red on either architecture. Validated on
  x86_64 (firmware-seeded — `entropy: seeded from boot seed` — since OVMF
  implements `EFI_RNG_PROTOCOL`) and riscv64 (firmware-seeded through
  `VirtioRngDxe` with the default boot set's `virtio-rng`, and from the `seed`
  CSR beside it; with neither, jitter-only).
- **Guest reseed coverage**: ktest's
  `entropy::getrandom_reseed_interval_stream` streams 300 draws across the
  256-draw interval on both architectures; svctest's `random-contention`
  phase drives four concurrent draw threads through repeated interval
  reseeds, exercising the non-spinning defer path under SMP.
- **Guest contribution coverage**: ktest's `entropy::entropy_contribute_*`
  tests, on both architectures, check that the boot-minted `EntropyControl`
  capability carries `Contribute`, contribute through it and then draw, and
  check each refusal path: a null or wrong-type handle, a derivation without
  `Contribute`, a length past the cap, and a null, kernel-half or unmapped
  buffer.
- **Snapshot-resume test** (`cargo xtask test vmgenid`, x86_64): boots with a
  fixed generation GUID, saves the guest via QMP migrate-to-file, restores it
  under a different GUID with `-incoming`, and asserts the kernel's
  `entropy: VM generation change detected` line plus a post-resume
  interactive liveness round. See
  [xtask/README.md § The `vmgenid` case](../../../xtask/README.md#the-vmgenid-case)
  and [docs/testing.md](../../../docs/testing.md).

---

## Summarized By

[Boot Flow](../../boot/docs/boot-flow.md), [core/kernel/README.md](../README.md),
[Architecture Abstraction Layer](arch-interface.md),
[Kernel Initialization Sequence](initialization.md), [Syscall Interface Specification](syscalls.md),
[Platform Requirements](../../../docs/platform-requirements.md),
[Testing](../../../docs/testing.md), [Threat Model](../../../docs/threat-model.md),
[Userspace Memory Model](../../../docs/userspace-memory-model.md),
[xtask/README.md](../../../xtask/README.md)
