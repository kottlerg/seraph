// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/pager.rs

//! Demand-paging pager surface: memmgr backs reserved anonymous regions on
//! fault, and declines (kills) faults outside any registered region.
//!
//! Drives `program-modes demandpaged`. Demand paging is the system-wide default, so
//! the first two phases spawn it with no opt-in; the third opts out via
//! `std::os::seraph::CommandExt::pinned`:
//!
//!   * **positive** — the child reserves, registers, touches, and reads back a
//!     multi-page region; memmgr backs each first touch on fault. A clean exit
//!     proves the round-trip (touch → fault → map → resume) and that repeat
//!     access does not re-fault (the read-back pass sees the written pattern) —
//!     all with no opt-in flag, proving the default binds a pager.
//!   * **negative** — the child touches an *unregistered* reserved page; memmgr
//!     declines and the kernel kills it, proving preserved segfault semantics
//!     under a bound pager.
//!   * **pinned** — the child is spawned `pinned(true)`, so procmgr binds no
//!     pager and delegates no address space. Touching its *registered* region
//!     (which exits cleanly in **positive**) now faults with no handler and the
//!     kernel kills it, proving the opt-out leaves the process eager-mapped with
//!     no pager on the fault path.
//!
//! After each spawn/die cycle the all-RAM-accounted identity must still hold,
//! directly guarding against fault-path accounting drift (a stray
//! `pool_total` credit on demand allocation would break it).
//!
//! A fourth phase, **forged badge**, shows a process cannot make the kernel
//! stamp its faults with a badge other than its own memmgr cap's: binding its
//! own thread to its pager cap with a binder-supplied badge (another
//! process's, as a forger would pass) is refused with `InvalidArgument`, and
//! the same bind with the reserved word 0 succeeds, so the badge word alone
//! is the refusal's cause (docs/fault-handling.md § Security). The fault badge
//! is therefore always the derivation badge of a cap the binder holds, and a
//! process holding only its own memmgr cap cannot back another's region.
//!
//! A fifth phase, **refused access**, shows memmgr declines a fault whose
//! access the region's protection refuses, whether or not the page is backed:
//! no backing satisfies such an access, so a resume would fault again forever.
//! Each decline is checked for memmgr's reason code: a refused access, then,
//! once the region is unregistered, no region.
//!
//! A sixth phase, **page-table drain**, shows a demand fault is backed when
//! the faulting address space's page-table pool is empty: the child registers
//! a region, empties its own pool with mappings of its own, then touches a
//! block of the region that needs a fresh page table. memmgr funds the pool
//! itself and resumes rather than declining the fault.
//!
//! A seventh phase, **teardown**, shows `unregister_demand_paged` releases a
//! demand region whole: the child registers and fills a region, tears it
//! down, and registers one of the same size again, which the reservation
//! allocator places on the same VA. memmgr accepts that registration only if
//! the teardown removed the first one.
//!
//! Four phases after it, the **demand window** phases, show memmgr's window
//! follows the access pattern (services/memmgr/docs/memory-pool.md § Demand
//! faults), the child counting the faults memmgr serves from its own charge:
//! a stretch stored into in ascending, then in descending, order takes no
//! more faults than a flat chunk window and backs less than a window past it;
//! scattered stores back at most their pages and the chunks of the isolated
//! faults before the region turns sparse; and four threads filling one
//! region's quarters together take no more faults than a flat chunk window.
//!
//! An eighth phase, **fragmented**, leaves the pool free pages in runs of one
//! page fewer than a demand chunk and no run of a chunk's size, and touches a
//! demand region: memmgr must back each fault from a smaller run.
//!
//! A ninth phase, **fragmented `CSpace` top-up**, fragments the pool the same
//! way and funds svctest's own `CSpace` for more slot pages than any free run
//! holds: a slot-page pool takes pages, not a run, so the top-up must be funded
//! from the short runs.
//!
//! A tenth phase, **sparse region**, registers a region of 2^14 chunks, whose
//! chunk table in memmgr has six directory levels, and touches a spread of
//! its chunks and its last one: each fault must find its chunk's entry, back
//! it, and leave every other chunk's data in place.
//!
//! A phase of its own, **concurrent faults**, which runs after the swap
//! phases ([`concurrent_faults`]), starts one `program-modes
//! faultstorm` per CPU, at least two and at most eight, each with two threads
//! on CPUs of their own, and has all of them fault fresh chunks at once for
//! several rounds, every page checked to read zero when backed and to keep its
//! tag; all then die together holding their last regions. Once they are gone
//! the identity holds, no page of the pool is in no account beyond the
//! phase's baseline, and nothing stays charged below svctest's node.

use std::os::seraph::process::CommandExt;
use std::os::seraph::startup_info;

use crate::bootstrap::Caps;
use crate::runner::Phase;

/// The concurrent-faults phase, which runs among the swap phases
/// (`phases::all`): its baseline and its settle need memmgr's store and
/// swapped total empty, which they are only once those phases have run.
pub fn concurrent_faults() -> &'static [Phase]
{
    &[Phase {
        name: CONCURRENT_PHASE,
        run: demand_fault_concurrent_phase,
    }]
}

pub fn phases() -> &'static [Phase]
{
    &[
        Phase {
            name: "demand_paging",
            run: demand_paging_phase,
        },
        Phase {
            name: "demand_paging_segfault",
            run: demand_paging_segfault_phase,
        },
        Phase {
            name: "demand_paging_pinned",
            run: demand_paging_pinned_phase,
        },
        Phase {
            name: "pager_forged_badge_refused",
            run: pager_forged_badge_phase,
        },
        Phase {
            name: "pager_refused_access_declined",
            run: pager_refused_access_phase,
        },
        Phase {
            name: "demand_paging_pt_drain",
            run: demand_paging_pt_drain_phase,
        },
        Phase {
            name: "demand_paging_teardown",
            run: demand_paging_teardown_phase,
        },
        Phase {
            name: "demand_window_ascending",
            run: demand_window_ascending_phase,
        },
        Phase {
            name: "demand_window_descending",
            run: demand_window_descending_phase,
        },
        Phase {
            name: "demand_window_sparse",
            run: demand_window_sparse_phase,
        },
        Phase {
            name: "demand_window_streams",
            run: demand_window_streams_phase,
        },
        Phase {
            name: "demand_fault_fragmented",
            run: demand_fault_fragmented_phase,
        },
        Phase {
            name: "cspace_topup_fragmented",
            run: cspace_topup_fragmented_phase,
        },
        Phase {
            name: "demand_paging_sparse_region",
            run: demand_paging_sparse_region_phase,
        },
    ]
}

/// Send memmgr, on this process's own memmgr cap, the fault message the
/// kernel would for an access to `va` (memmgr attributes a fault by the
/// cap's badge, docs/fault-handling.md § Security), and return its reply
/// label, `FAULT_REPLY_RESUME` or `FAULT_REPLY_FORWARD`, with the decline
/// code a `FAULT_REPLY_FORWARD` carries in the low half of data word 0 (zero
/// on a resume): services/memmgr/docs/ipc-interface.md § Kernel-origin fault
/// message tables the codes.
pub(crate) fn forged_vm_fault(va: u64, access: u64) -> (u64, u64)
{
    let info = startup_info();
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let msg = ipc::IpcMessage::builder(syscall_abi::FAULT_LABEL)
        .word(0, syscall_abi::FAULT_KIND_VM)
        .word(1, va)
        .word(2, access)
        .word(3, 0)
        .build();
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(info.memmgr_endpoint, &msg, ipc_buf) }
        .expect("refused_access: forged fault ipc_call failed");
    let code = if reply.label == syscall_abi::FAULT_REPLY_FORWARD
    {
        reply.word(0) & 0xFFFF_FFFF
    }
    else
    {
        0
    };
    (reply.label, code)
}

/// memmgr's decline code for a fault whose access the region refuses.
const DECLINE_ACCESS_REFUSED: u64 = 4;
/// memmgr's decline code for a fault outside every registered region.
const DECLINE_NO_REGION: u64 = 3;

/// An instruction fetch from a read-write demand region is declined before
/// the page is backed and after: a read of the same page is backed and
/// resumed between the two. memmgr once resumed a fault on a backed page
/// whatever its access, so a write to a backed read-only page looped. Each
/// decline carries the reason the kernel's kill diagnostic prints: a refused
/// access, then, once the region is unregistered, no region.
fn pager_refused_access_phase(_: &Caps)
{
    use syscall_abi::{
        FAULT_ACCESS_EXEC, FAULT_ACCESS_READ, FAULT_REPLY_FORWARD, FAULT_REPLY_RESUME,
    };

    let range = std::os::seraph::register_demand_paged(1).expect("refused_access: register");
    let va = range.va_start();
    assert_eq!(
        forged_vm_fault(va, FAULT_ACCESS_EXEC),
        (FAULT_REPLY_FORWARD, DECLINE_ACCESS_REFUSED),
        "refused_access: a fetch from an unbacked read-write page was not declined as refused"
    );
    assert_eq!(
        forged_vm_fault(va, FAULT_ACCESS_READ).0,
        FAULT_REPLY_RESUME,
        "refused_access: a read of a read-write page was not backed"
    );
    assert_eq!(
        forged_vm_fault(va, FAULT_ACCESS_EXEC),
        (FAULT_REPLY_FORWARD, DECLINE_ACCESS_REFUSED),
        "refused_access: a fetch from a backed read-write page was not declined as refused"
    );

    // UNREGISTER_REGION unmaps the backed page and returns its frames.
    let info = startup_info();
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let msg = ipc::IpcMessage::builder(ipc::memmgr_labels::UNREGISTER_REGION)
        .word(0, va)
        .word(1, syscall_abi::PAGE_SIZE)
        .build();
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(info.memmgr_endpoint, &msg, ipc_buf) }
        .expect("refused_access: UNREGISTER_REGION ipc_call failed");
    assert_eq!(
        reply.label,
        ipc::memmgr_errors::SUCCESS,
        "refused_access: UNREGISTER_REGION status"
    );
    assert_eq!(
        forged_vm_fault(va, FAULT_ACCESS_READ),
        (FAULT_REPLY_FORWARD, DECLINE_NO_REGION),
        "refused_access: a read of an unregistered page was not declined as outside every region"
    );
    std::os::seraph::unreserve_pages(range);
    assert_ram_identity();
}

/// Bind this thread to its pager cap with a forged badge word, then with the
/// reserved 0, through the raw syscall the typed wrapper cannot express.
fn pager_forged_badge_phase(_: &Caps)
{
    use syscall_abi::{FAULT_CLASS_VM, SYS_THREAD_SET_FAULT_HANDLER, SyscallError};

    let info = startup_info();
    assert_ne!(
        info.pager_endpoint_cap, 0,
        "svctest is demand-paged: its pager cap must be advertised"
    );
    // Any other process's badge would do; a value that is not this process's
    // stands in for one.
    let forged = info.pager_badge ^ 0x5A5A;
    let bind = |badge: u64| {
        // SAFETY: raw_syscall4's four conditions hold. SYS_THREAD_SET_FAULT_HANDLER
        // takes no pointer and uses no IPC buffer; it changes no mapping; the
        // only thread it can change is the calling one, whose virtual-memory
        // class alone it would set to the pager cap that binding already names
        // (procmgr bound that class of the main thread to `pager_endpoint_cap`),
        // leaving its other classes and its registers alone; and it changes no
        // CSpace slot.
        unsafe {
            syscall::raw_syscall4(
                SYS_THREAD_SET_FAULT_HANDLER,
                info.self_thread,
                info.pager_endpoint_cap,
                badge,
                FAULT_CLASS_VM,
            )
        }
    };
    let refused = bind(forged);
    assert_eq!(
        refused,
        SyscallError::InvalidArgument as i64,
        "a fault-handler bind carrying a binder-supplied badge must be refused"
    );
    let plain = bind(0);
    assert_eq!(
        plain, 0,
        "the same bind with the reserved badge word 0 must succeed"
    );
    std::os::seraph::log!("pager_forged_badge_refused: forged bind refused, err={refused}");
}

fn demand_paging_phase(_: &Caps)
{
    use std::process::Command;

    let mut child = Command::new(super::PROGRAM_MODES_PATH)
        .arg("demandpaged")
        .spawn()
        .expect("spawn program-modes demandpaged failed");
    let status = child.wait().expect("demandpaged wait failed");
    std::os::seraph::log!("demandpaged exited: {status}");
    assert!(
        status.success(),
        "demand-paged child must exit cleanly: {status}"
    );

    // The child has exited; procmgr's PROCESS_DIED reclaims its demand frames.
    // memmgr's accounting identity must remain closed across the cycle.
    assert_ram_identity();
}

/// The child empties its address space's page-table pool after registering a
/// region, then touches a block of the region whose leaf table does not exist
/// yet. A clean exit proves memmgr funded the pool and backed the fault; a
/// fault exit is memmgr declining it with code 9 (`mem_map` failed,
/// `OutOfMemory`). The exit codes are the fixture's
/// (services/fixtures/program-modes/README.md#demandpaged).
fn demand_paging_pt_drain_phase(_: &Caps)
{
    use std::process::Command;

    let mut child = Command::new(super::PROGRAM_MODES_PATH)
        .arg("demandpaged")
        .arg("ptdrain")
        .spawn()
        .expect("spawn program-modes demandpaged ptdrain failed");
    let status = child.wait().expect("demandpaged ptdrain wait failed");
    std::os::seraph::log!("demandpaged ptdrain exited: {status}");
    assert!(
        status.success(),
        "a demand fault with the page-table pool empty must be backed: {status}"
    );

    // The pages memmgr donated to the child's page-table pool are accounted to
    // its record and reclaimed with it; the identity must hold.
    assert_ram_identity();
}

/// The child registers, fills and tears down a demand region twice, the second
/// region on the first one's VA. A clean exit proves the teardown removed
/// memmgr's registration and released the reservation; exit `2` is memmgr
/// refusing the second registration as an overlap, `4` an unanswered
/// teardown, `5` a second reservation at another VA. The exit codes are the
/// fixture's (services/fixtures/program-modes/README.md#demandpaged).
fn demand_paging_teardown_phase(_: &Caps)
{
    use std::process::Command;

    let mut child = Command::new(super::PROGRAM_MODES_PATH)
        .arg("demandpaged")
        .arg("teardown")
        .spawn()
        .expect("spawn program-modes demandpaged teardown failed");
    let status = child.wait().expect("demandpaged teardown wait failed");
    std::os::seraph::log!("demandpaged teardown exited: {status}");
    assert!(
        status.success(),
        "a torn-down demand region must leave its VA free to register again: {status}"
    );

    // The frames memmgr reclaimed at the teardown went back to its pool; the
    // identity must hold.
    assert_ram_identity();
}

/// Spawn `program-modes demandpaged` with the arguments `args`, one of its
/// window modes, and require a clean exit, then the RAM identity
/// (services/fixtures/program-modes/README.md#demandpaged). `what` says what
/// a failing exit breaks.
fn demand_window_mode(args: &[&str], what: &str)
{
    use std::process::Command;

    let mode = args.join(" ");
    let mut child = Command::new(super::PROGRAM_MODES_PATH)
        .arg("demandpaged")
        .args(args)
        .spawn()
        .unwrap_or_else(|e| panic!("spawn program-modes demandpaged {mode} failed: {e:?}"));
    let status = child
        .wait()
        .unwrap_or_else(|e| panic!("demandpaged {mode} wait failed: {e:?}"));
    std::os::seraph::log!("demandpaged {mode} exited: {status}");
    assert!(status.success(), "{what}: {status}");
    assert_ram_identity();
}

/// A stretch of a region stored into page by page in ascending order takes
/// no more faults than a flat chunk window would, and backs less than a
/// window past it (services/memmgr/docs/memory-pool.md § Demand faults). Exit
/// `5` is a fault count over the bound, `6` too many pages backed.
fn demand_window_ascending_phase(_: &Caps)
{
    demand_window_mode(
        &["seqfill", "up"],
        "an ascending fill must fault no more than a flat chunk window and back less than a \
         window past its stretch",
    );
}

/// [`demand_window_ascending_phase`] in descending order, from the region's
/// last page.
fn demand_window_descending_phase(_: &Caps)
{
    demand_window_mode(
        &["seqfill", "down"],
        "a descending fill must fault no more than a flat chunk window and back less than a \
         window past its stretch",
    );
}

/// Scattered stores, none beside a backed page, back at most their own pages
/// and the chunks of the isolated faults before the region turns sparse. Exit
/// `5` is more pages backed.
fn demand_window_sparse_phase(_: &Caps)
{
    demand_window_mode(
        &["sparse"],
        "scattered stores must back at most their pages and the chunks before the region turns \
         sparse",
    );
}

/// Four threads filling one region's quarters together, page by page, take
/// no more faults than a flat chunk window would. Exit `5` is a fault count
/// over the bound.
fn demand_window_streams_phase(_: &Caps)
{
    demand_window_mode(
        &["streams"],
        "four streams filling one region must fault no more than a flat chunk window",
    );
}

#[expect(
    clippy::cast_sign_loss,
    reason = "ExitStatus::code() is i32 but exit reasons are non-negative (fault 0x1000+vec, \
              killed 0x2000); the u64 cast is safe"
)]
fn demand_paging_segfault_phase(_: &Caps)
{
    use std::process::Command;
    use syscall::EXIT_FAULT_BASE;

    let mut child = Command::new(super::PROGRAM_MODES_PATH)
        .arg("demandpaged")
        .arg("oor")
        .spawn()
        .expect("spawn program-modes demandpaged oor failed");
    let status = child.wait().expect("demandpaged oor wait failed");
    std::os::seraph::log!("demandpaged oor exited: {status}");
    assert!(
        !status.success(),
        "out-of-region touch must be killed, not exit cleanly: {status}"
    );
    let raw = status.code().expect("oor ExitStatus must carry a code") as u64;
    assert!(
        raw >= EXIT_FAULT_BASE,
        "expected a fault/kill exit_reason >= {EXIT_FAULT_BASE:#x}, got {raw:#x}"
    );
}

#[expect(
    clippy::cast_sign_loss,
    reason = "ExitStatus::code() is i32 but exit reasons are non-negative (fault 0x1000+vec, \
              killed 0x2000); the u64 cast is safe"
)]
fn demand_paging_pinned_phase(_: &Caps)
{
    use std::process::Command;
    use syscall::EXIT_FAULT_BASE;

    // Pinned: procmgr binds no fault handler and delegates no address space.
    // The child still registers its region (memmgr records it against the badge
    // minted at REGISTER_PROCESS), but the first touch faults with no handler
    // bound, so the kernel kills the process. The same registered-region touch
    // exits cleanly in `demand_paging` — the kill here is the proof that
    // `pinned(true)` suppressed the default pager.
    let mut child = Command::new(super::PROGRAM_MODES_PATH)
        .arg("demandpaged")
        .pinned(true)
        .spawn()
        .expect("spawn program-modes demandpaged pinned failed");
    let status = child.wait().expect("demandpaged pinned wait failed");
    std::os::seraph::log!("demandpaged pinned exited: {status}");
    assert!(
        !status.success(),
        "a pinned child has no pager: touching its registered region must be \
         killed, not backed: {status}"
    );
    let raw = status.code().expect("pinned ExitStatus must carry a code") as u64;
    assert!(
        raw >= EXIT_FAULT_BASE,
        "expected a no-handler fault exit_reason >= {EXIT_FAULT_BASE:#x}, got {raw:#x}"
    );

    // The child died with no demand frames mapped (no handler ever backed a
    // page); memmgr reclaims its record on PROCESS_DIED. The identity must hold.
    assert_ram_identity();
}

/// Assert `system_ram == kernel_reserved + pool_total` via memmgr
/// `QUERY_POOL_STATUS`.
fn assert_ram_identity()
{
    let info = startup_info();
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let req = ipc::IpcMessage::builder(ipc::memmgr_labels::QUERY_POOL_STATUS).build();
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(info.memmgr_endpoint, &req, ipc_buf) }
        .expect("QUERY_POOL_STATUS ipc_call failed");
    assert_eq!(
        reply.label,
        ipc::memmgr_errors::SUCCESS,
        "QUERY_POOL_STATUS status"
    );
    let (system_ram, kernel_reserved, pool_total) = (reply.word(0), reply.word(1), reply.word(2));
    assert_eq!(
        system_ram,
        kernel_reserved.saturating_add(pool_total),
        "RAM identity broken after demand paging: \
         system_ram={system_ram} kernel_reserved={kernel_reserved} pool_total={pool_total}"
    );
}

/// The phase name [`demand_fault_concurrent_phase`] reports under.
const CONCURRENT_PHASE: &str = "demand_fault_concurrent";

/// Threads of each `faultstorm` process of [`demand_fault_concurrent_phase`].
const CONCURRENT_THREADS: u32 = 2;

/// Chunks each of those threads faults per round.
const CONCURRENT_CHUNKS: u64 = 16;

/// Rounds of [`demand_fault_concurrent_phase`]; each after the first faults a
/// region registered for it.
const CONCURRENT_ROUNDS: u32 = 4;

/// One `faultstorm` process of [`demand_fault_concurrent_phase`].
struct Storming
{
    child: std::process::Child,
    stdin: std::process::ChildStdin,
    stdout: std::process::ChildStdout,
}

impl Storming
{
    /// Spawn one process whose main thread is pinned to `cpu` modulo the CPUs
    /// online, in `verify`.
    fn spawn(cpu: u32) -> Self
    {
        use std::process::{Command, Stdio};

        let mut child = Command::new(super::PROGRAM_MODES_PATH)
            .args([
                "faultstorm",
                &cpu.to_string(),
                &CONCURRENT_CHUNKS.to_string(),
                &CONCURRENT_THREADS.to_string(),
                "verify",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("{CONCURRENT_PHASE}: spawn faultstorm for CPU {cpu}: {e}"));
        let stdin = child.stdin.take().expect("faultstorm stdin pipe");
        let stdout = child.stdout.take().expect("faultstorm stdout pipe");
        Self {
            child,
            stdin,
            stdout,
        }
    }

    /// Send `byte`.
    fn send(&mut self, byte: u8)
    {
        use std::io::Write;

        self.stdin
            .write_all(&[byte])
            .and_then(|()| self.stdin.flush())
            .unwrap_or_else(|e| panic!("{CONCURRENT_PHASE}: send {:?}: {e}", char::from(byte)));
    }

    /// Read one byte, which must be `byte`; a process that ended instead is
    /// reported with its exit status, whose code names its failure
    /// (services/fixtures/program-modes/README.md § faultstorm).
    fn expect(&mut self, byte: u8)
    {
        use std::io::Read;

        let mut got = [0u8; 1];
        if self.stdout.read_exact(&mut got).is_err()
        {
            let status = self.child.wait();
            panic!(
                "{CONCURRENT_PHASE}: faultstorm ended before {:?}: {status:?}",
                char::from(byte)
            );
        }
        let [answer] = got;
        assert_eq!(
            answer,
            byte,
            "{CONCURRENT_PHASE}: faultstorm answered {:?}, not {:?}",
            char::from(answer),
            char::from(byte)
        );
    }
}

/// Several processes, each with several threads, fault fresh chunks at once
/// and die together holding what they backed; memmgr's accounts must return
/// to the phase's baseline. Each round starts only once every process answered
/// its region ready, so the rounds of all of them overlap.
fn demand_fault_concurrent_phase(_: &Caps)
{
    let cpus = syscall::system_info(syscall_abi::SystemInfoType::CpuCount as u64)
        .ok()
        .and_then(|n| u32::try_from(n).ok())
        .expect("demand_fault_concurrent: CPU count");
    let procs = cpus.clamp(2, 8);
    let baseline = super::swap::phase_baseline(CONCURRENT_PHASE);
    let mut cached_seen: u64 = 0;
    let mut storm: Vec<Storming> = (0..procs).map(Storming::spawn).collect();
    for p in &mut storm
    {
        p.expect(b'r');
    }
    for round in 0..CONCURRENT_ROUNDS
    {
        if round > 0
        {
            for p in &mut storm
            {
                p.send(b'n');
            }
            for p in &mut storm
            {
                p.expect(b'r');
            }
        }
        for p in &mut storm
        {
            p.send(b'g');
        }
        for p in &mut storm
        {
            p.expect(b'd');
        }
        cached_seen = cached_seen.max(check_cached(cpus));
    }
    // A pool at NORMAL with room for a chunk in every CPU's cache refills a
    // cache after the faults of a round (services/memmgr/docs/memory-pool.md
    // § Per-CPU caches).
    let status = super::swap::pool();
    if status.level == ipc::memmgr_labels::PRESSURE_NORMAL && cache_room(status.total, cpus)
    {
        assert!(
            cached_seen > 0,
            "{CONCURRENT_PHASE}: no cached run after {CONCURRENT_ROUNDS} rounds of faults"
        );
    }
    for p in &mut storm
    {
        p.send(b'x');
    }
    for (i, mut p) in storm.into_iter().enumerate()
    {
        drop(p.stdin);
        let status = p
            .child
            .wait()
            .unwrap_or_else(|e| panic!("{CONCURRENT_PHASE}: wait for process {i}: {e}"));
        assert!(
            status.success(),
            "{CONCURRENT_PHASE}: process {i} exited: {status}"
        );
    }
    super::swap::settle(CONCURRENT_PHASE, Some(&baseline));
    check_cached(cpus);
    std::os::seraph::log!(
        "demand_fault_concurrent: procs={procs} threads={CONCURRENT_THREADS} \
         rounds={CONCURRENT_ROUNDS} chunks={CONCURRENT_CHUNKS} cached={cached_seen}"
    );
}

/// The share of memmgr's pool its receive threads' caches hold at most, as a
/// divisor (`CACHE_POOL_SHARE`, services/memmgr/free-pool/src/pool/cache.rs).
const CACHE_POOL_SHARE: u64 = 128;

/// Whether a pool of `total` bytes has room for a chunk in the cache of each
/// of `cpus` receive threads (`free_pool::cache_bound`).
fn cache_room(total: u64, cpus: u32) -> bool
{
    let chunk_bytes = DEMAND_CHUNK_PAGES * syscall_abi::PAGE_SIZE;
    let share = CACHE_POOL_SHARE
        .saturating_mul(u64::from(cpus))
        .saturating_mul(chunk_bytes);
    total >= share
}

/// Check memmgr's cached free pages (`QUERY_POOL_STATUS` `data[23]`): whole
/// chunks, which the free pages count, so no more than they are. Returns the
/// cached bytes.
fn check_cached(cpus: u32) -> u64
{
    let status = super::swap::pool();
    let chunk_bytes = DEMAND_CHUNK_PAGES * syscall_abi::PAGE_SIZE;
    assert!(
        status.cached <= status.free && status.cached.is_multiple_of(chunk_bytes),
        "{CONCURRENT_PHASE}: {} bytes cached against {} free on {cpus} CPUs",
        status.cached,
        status.free
    );
    status.cached
}

/// Pages of one demand chunk, the unit of a region's chunk table
/// (`DEMAND_CHUNK_PAGES`, services/memmgr/free-pool/src/lib.rs); a demand
/// fault backs the window its region's access pattern gives
/// (services/memmgr/docs/memory-pool.md § Demand faults).
const DEMAND_CHUNK_PAGES: u64 = 16;

/// Chunks of the region [`demand_paging_sparse_region_phase`] registers: 2^14
/// (1 GiB of VA), so memmgr's chunk table for it has six directory levels of
/// six children each (services/memmgr/docs/memory-pool.md § Chunk table).
const SPARSE_CHUNKS: u64 = 1 << 14;

/// Chunks [`demand_paging_sparse_region_phase`] touches before its last one,
/// one in each equal stretch of the region.
const SPARSE_TOUCHES: u64 = 64;

/// A demand fault on a large region is served from the faulting chunk's
/// entry in memmgr's chunk table, whatever the region's size. svctest
/// registers a region of [`SPARSE_CHUNKS`] chunks, writes one word to a page
/// of one chunk in each of [`SPARSE_TOUCHES`] stretches of it, each at
/// another position in its stretch and page in its chunk, and to the last
/// page of the region, so the chunks' paths through the table differ at
/// every level. Each write must read back after all of them, and a page next
/// to a written one in its chunk, backed by the same fault or, once the
/// region is sparse, by the read's own, must read zero. A declined fault
/// would kill svctest.
fn demand_paging_sparse_region_phase(_: &Caps)
{
    let page = syscall_abi::PAGE_SIZE;
    let chunk_bytes = DEMAND_CHUNK_PAGES.saturating_mul(page);
    let stretch = SPARSE_CHUNKS.checked_div(SPARSE_TOUCHES).unwrap_or(1);
    let region =
        std::os::seraph::register_demand_paged(SPARSE_CHUNKS.saturating_mul(DEMAND_CHUNK_PAGES))
            .expect("demand_paging_sparse_region: registering the region failed");
    let base = region.va_start();
    let region_end = base.saturating_add(SPARSE_CHUNKS.saturating_mul(chunk_bytes));
    // The word for touch `i`: a spread chunk and page for each, and the
    // region's last page for the one past them.
    let word_va = |i: u64| {
        if i == SPARSE_TOUCHES
        {
            return region_end.saturating_sub(page);
        }
        let chunk = i
            .saturating_mul(stretch)
            .saturating_add(i.saturating_mul(37).checked_rem(stretch).unwrap_or(0));
        // Pages 0 to 14 of the chunk, so the page after the word's is in it.
        let page_in_chunk = i
            .checked_rem(DEMAND_CHUNK_PAGES.saturating_sub(1))
            .unwrap_or(0);
        base.saturating_add(chunk.saturating_mul(chunk_bytes))
            .saturating_add(page_in_chunk.saturating_mul(page))
    };
    let tag = |i: u64| 0x5EED_0000_0000_0000 | i;
    for i in 0..=SPARSE_TOUCHES
    {
        // SAFETY: the word lies in a read-write demand region of this
        // process, whose first write to it backs its chunk; no Rust reference
        // points into the region.
        unsafe { core::ptr::write_volatile(word_va(i) as *mut u64, tag(i)) };
    }
    let mut wrong = 0u64;
    let mut dirty = 0u64;
    for i in 0..=SPARSE_TOUCHES
    {
        let va = word_va(i);
        // SAFETY: as above; the page is backed by the write.
        if unsafe { core::ptr::read_volatile(va as *const u64) } != tag(i)
        {
            wrong = wrong.saturating_add(1);
        }
        // The page before the region's last one, and the page after each
        // other word's, lie in the chunk of the word's page.
        let next = if i == SPARSE_TOUCHES
        {
            va.saturating_sub(page)
        }
        else
        {
            va.saturating_add(page)
        };
        // SAFETY: as above; `next` lies in the same chunk of the region.
        if unsafe { core::ptr::read_volatile(next as *const u64) } != 0
        {
            dirty = dirty.saturating_add(1);
        }
    }
    // SAFETY: no Rust reference and no IPC buffer lies in the region.
    unsafe { std::os::seraph::unregister_demand_paged(region) }
        .expect("demand_paging_sparse_region: unregistering the region failed");
    assert_eq!(
        wrong, 0,
        "demand_paging_sparse_region: {wrong} written words did not read back"
    );
    assert_eq!(
        dirty, 0,
        "demand_paging_sparse_region: {dirty} pages beside a written word read nonzero"
    );
    assert_ram_identity();
    std::os::seraph::log!(
        "demand_paging_sparse_region: {} of {SPARSE_CHUNKS} chunks touched",
        SPARSE_TOUCHES.saturating_add(1)
    );
}

/// Pages of the demand region [`demand_fault_fragmented_phase`] touches.
const FRAGMENTED_REGION_PAGES: u64 = 64;

/// Grant requests each draw of [`fragment_pool`] may make: a test bound far
/// above the free runs a boot holds.
const FRAGMENT_MAX_DRAWS: usize = 4096;

/// Pages above the growth floor the fragmented pool keeps free for
/// [`demand_fault_fragmented_phase`]: its region, the chunk span a fault admits
/// beyond what one run backs, and the page tables that map the region.
const FRAGMENT_HEADROOM_PAGES: u64 = FRAGMENTED_REGION_PAGES + 2 * DEMAND_CHUNK_PAGES;

/// Pages of slack in the free target of [`fragment_pool`]'s cut: room for the
/// holes its last draw takes back (a hole beside a remainder of its run too
/// short to cut merges into a run of a chunk or more) and for other processes'
/// grants meanwhile.
const FRAGMENT_SLACK_PAGES: u64 = 1024;

/// A demand fault on a pool that holds free pages but no free run of a
/// chunk's size is backed from a smaller run, not declined
/// (services/memmgr/docs/memory-pool.md § Demand faults). svctest is outside the
/// system reserve, so it can take no free page of the growth floor, the reserve
/// and, while chunks are swapped, the restore headroom (§ Distribution policy),
/// and the floor's free pages too must lie in runs smaller than a chunk.
/// svctest registers a demand region and fragments the pool ([`fragment_pool`])
/// until no free run covers a chunk and the free pages exceed the floor by
/// [`FRAGMENT_HEADROOM_PAGES`]. The floor rises as memmgr evicts chunks, so it
/// is read again at each step that compares against it. With the pool so
/// fragmented, it reads and writes every page of the region: a declined fault
/// would kill svctest. Every page must read zero before the write (§ Frame
/// contents) and hold the write after. The grants are released after, and
/// nothing between the first draw and the release allocates or logs.
fn demand_fault_fragmented_phase(_: &Caps)
{
    use super::memmgr::{SCRUB_MARKER, nonzero_words, pool_growth_floor, release_grant, words_mut};

    let page = syscall_abi::PAGE_SIZE;
    let chunk_bytes = DEMAND_CHUNK_PAGES.saturating_mul(page);
    let (target, hole_cap) = fragment_bounds(pool_growth_floor() / page);
    let region = std::os::seraph::register_demand_paged(FRAGMENTED_REGION_PAGES)
        .expect("demand_fault_fragmented: registering the region failed");
    let (mut held, mut holes) = grant_lists(hole_cap, "demand_fault_fragmented");
    // The pool as the cut's last query read it: memmgr's eviction, which runs
    // while the level reads `LOW`, can free a chunk's runs at any moment
    // after, and a fault of the region may then be backed from such a run; the
    // region's pages read and write the same either way.
    let Fragmented {
        drawn_pages,
        hole_count,
        free,
        uncommitted,
        largest,
        floor,
    } = fragment_pool(&mut held, &mut holes, target, "demand_fault_fragmented");
    assert!(
        largest < chunk_bytes,
        "demand_fault_fragmented: the pool kept a run of {largest} bytes, a chunk or more"
    );
    assert!(
        uncommitted
            >= floor
                .saturating_add(FRAGMENT_HEADROOM_PAGES)
                .saturating_mul(page),
        "demand_fault_fragmented: {hole_count} holes left {uncommitted} free bytes outside \
         promised, too few above the {floor}-page growth floor for the region"
    );

    // SAFETY: the span is a read-write demand region of this process, whose
    // first access of each page backs it, and nothing else refers to it.
    let words = unsafe { words_mut(region.va_start(), FRAGMENTED_REGION_PAGES) };
    let (nonzero, _) = nonzero_words(words);
    words.fill(SCRUB_MARKER);
    let (_, written) = nonzero_words(words);
    let len = words.len();

    let grants = held.len();
    for (cap, id) in held
    {
        release_grant(cap, id);
    }
    // SAFETY: no Rust reference and no IPC buffer lies in the region; `words`
    // is not used past this point.
    unsafe { std::os::seraph::unregister_demand_paged(region) }
        .expect("demand_fault_fragmented: unregistering the region failed");
    assert_eq!(
        nonzero, 0,
        "demand_fault_fragmented: the region read {nonzero} nonzero words before the write"
    );
    assert_eq!(
        written, len,
        "demand_fault_fragmented: the region kept {written} of its {len} written words"
    );
    assert_ram_identity();
    std::os::seraph::log!(
        "demand_fault_fragmented: fragmented pool, grants={grants} drawn={drawn_pages} pages \
         holes={hole_count} free={} uncommitted={uncommitted} largest_run={largest} \
         floor={floor} pages demand_pages={FRAGMENTED_REGION_PAGES}",
        byte_size::ByteSize(free)
    );
}

/// Slots [`cspace_topup_fragmented_phase`] asks a top-up for beyond the
/// headroom svctest's `CSpace` holds: two chunks' pages of slot pages, more
/// than any free run of the fragmented pool holds, and fewer than the
/// [`FRAGMENT_HEADROOM_PAGES`] the pool keeps free above the floor.
const FRAGMENTED_TOPUP_SLOTS: u64 = 2 * DEMAND_CHUNK_PAGES * syscall_abi::CSPACE_SLOTS_PER_PAGE;

/// A `CSpace` top-up on a pool that holds free pages but no run of a chunk's
/// size is funded from smaller runs, not refused
/// (runtime/ruststd/README.md § `CSpace` slot headroom): a slot-page pool takes
/// pages, not a run. svctest fragments the pool as
/// [`demand_fault_fragmented_phase`] does, then funds its own `CSpace` for
/// [`FRAGMENTED_TOPUP_SLOTS`] slots beyond the headroom it then holds, about
/// two chunks' pages. The top-up must succeed and the headroom must then cover
/// those slots. The grants are released after, and nothing between the first
/// draw and the release allocates or logs.
fn cspace_topup_fragmented_phase(_: &Caps)
{
    use super::memmgr::{pool_growth_floor, release_grant};
    use std::os::seraph::{cspace_slot_headroom, fund_cspace_slot_budget};

    let page = syscall_abi::PAGE_SIZE;
    let chunk_bytes = DEMAND_CHUNK_PAGES.saturating_mul(page);
    let cspace = startup_info().self_cspace;
    let (target, hole_cap) = fragment_bounds(pool_growth_floor() / page);
    let (mut held, mut holes) = grant_lists(hole_cap, "cspace_topup_fragmented");
    let Fragmented {
        drawn_pages,
        hole_count,
        free,
        uncommitted,
        largest,
        floor,
    } = fragment_pool(&mut held, &mut holes, target, "cspace_topup_fragmented");
    // Read after the draws, whose grants' caps take slots of the same `CSpace`.
    let before = cspace_slot_headroom(cspace);
    let want = before.saturating_add(FRAGMENTED_TOPUP_SLOTS);
    let funded = fund_cspace_slot_budget(cspace, want);
    let after = cspace_slot_headroom(cspace);

    let grants = held.len();
    for (cap, id) in held
    {
        release_grant(cap, id);
    }
    assert!(
        largest < chunk_bytes,
        "cspace_topup_fragmented: the pool kept a run of {largest} bytes, a chunk or more"
    );
    assert!(
        uncommitted
            >= floor
                .saturating_add(FRAGMENT_HEADROOM_PAGES)
                .saturating_mul(page),
        "cspace_topup_fragmented: {hole_count} holes left {uncommitted} free bytes outside \
         promised, too few above the {floor}-page growth floor for the top-up"
    );
    assert!(
        funded,
        "cspace_topup_fragmented: a top-up for {want} slots from a headroom of {before} was \
         refused with {free} bytes free, {uncommitted} outside promised, in runs of at most \
         {largest} over a {floor}-page growth floor"
    );
    assert!(
        after >= want,
        "cspace_topup_fragmented: the headroom read {after} after a top-up for {want} slots, from \
         {before}"
    );
    assert_ram_identity();
    std::os::seraph::log!(
        "cspace_topup_fragmented: fragmented pool, grants={grants} drawn={drawn_pages} pages \
         holes={hole_count} free={} uncommitted={uncommitted} largest_run={largest} \
         floor={floor} pages headroom={before}->{after} slots",
        byte_size::ByteSize(free)
    );
}

/// The free target [`fragment_pool`] draws the pool to and the bound on the
/// holes its cut makes, for a growth floor of `floor` pages.
///
/// The floor rises while memmgr evicts at `LOW`, which the cut reaches, up to
/// twice the reserve: at most twice what it is now, since it is never below
/// the reserve. Every count here is of the free pages outside `promised`,
/// which memmgr admits svctest's grants and its uncommitted demand faults
/// against (`QUERY_POOL_STATUS` `data[17]`), so the pages `promised` holds
/// free lie outside them. The cut starts from the target and ends at the
/// floor, at most `ceiling`, so it takes `target - ceiling` pages or more,
/// half of them holes. Once the holes are released, the draw of what the cut
/// left uncut (about the floor) must still leave the floor and
/// [`FRAGMENT_HEADROOM_PAGES`] free.
fn fragment_bounds(floor: u64) -> (u64, usize)
{
    let ceiling = floor.saturating_mul(2);
    let target = ceiling
        .saturating_mul(3)
        .saturating_add(FRAGMENT_HEADROOM_PAGES.saturating_mul(2))
        .saturating_add(FRAGMENT_SLACK_PAGES);
    let hole_cap = usize::try_from(
        target
            .saturating_sub(floor)
            .div_ceil(DEMAND_CHUNK_PAGES.saturating_sub(1).saturating_mul(2))
            .saturating_add(1),
    )
    .expect("fragment_bounds: hole count beyond usize");
    (target, hole_cap)
}

/// Fragment the pool for [`demand_fault_fragmented_phase`] and
/// [`cspace_topup_fragmented_phase`] so that no free run
/// covers a chunk while the free pages outside `promised` exceed memmgr's
/// growth floor ([`pool_admissible`](super::memmgr::pool_admissible)). memmgr
/// refuses a grant to svctest that would leave fewer free pages outside
/// `promised` than the floor, so the holes svctest makes must hold the
/// floor's pages too:
///
/// 1. Draw from the largest runs until `target` pages outside `promised` are
///    free, each draw at most [`ipc::memmgr_labels::GRANT_REPLY_PAGES`], past
///    which memmgr refuses any contiguous request.
/// 2. Cut what is free into hole-sized grants (`DEMAND_CHUNK_PAGES - 1`
///    pages), the smallest run that fits first and each run
///    front first,
///    keeping every other one as a hole, until a grant is refused at the
///    floor. A hole lies between two grants svctest holds, or at the end of
///    its run beside a remainder too short to cut.
/// 3. Release the holes.
/// 4. Draw every free run of a chunk or more, a run past
///    `GRANT_REPLY_PAGES` in draws of that many: what the cut left uncut, and
///    a hole merged with its run's remainder.
///
/// Every grant kept goes onto `held` and every hole onto `holes`, which have
/// room for every draw and the cut, and svctest's `CSpace` a slot for each
/// grant's cap ([`grant_lists`]), so nothing here allocates. Only the pool
/// refuses a draw here (`OUT_OF_MEMORY_CONTIGUOUS`): any other refusal fails
/// `phase` ([`pool_refused`]). Returns what step 4 read last: the pool once
/// no run of a chunk or more was left free, or with one memmgr would refuse at
/// the floor, or at the draws' bound.
fn fragment_pool(held: &mut Grants, holes: &mut Grants, target: u64, phase: &str) -> Fragmented
{
    use super::memmgr::{pool_admissible, release_grant, try_request_contiguous};

    let page = syscall_abi::PAGE_SIZE;
    let hole_pages = DEMAND_CHUNK_PAGES - 1;
    let hole = u32::try_from(hole_pages).expect("fragment_pool: hole beyond u32 pages");
    let mut drawn_pages = 0u64;

    let mut reached = false;
    for _ in 0..FRAGMENT_MAX_DRAWS
    {
        let pool = pool_admissible();
        let take = (pool.uncommitted / page)
            .saturating_sub(target)
            .min(pool.largest / page)
            .min(u64::from(ipc::memmgr_labels::GRANT_REPLY_PAGES));
        if take < hole_pages
        {
            reached = true;
            break;
        }
        let take = u32::try_from(take).expect("fragment_pool: run beyond u32 pages");
        // A request another process's draw beat to the run is refused; the
        // next query sees the pool as it is.
        match try_request_contiguous(take)
        {
            Ok(grant) =>
            {
                held.push(grant);
                drawn_pages = drawn_pages.saturating_add(u64::from(take));
            }
            Err(label) => pool_refused(label, phase, "a draw to the target"),
        }
    }
    assert!(
        reached,
        "{phase}: the draw to {target} free pages did not end within its bound"
    );

    while holes.len() < holes.capacity()
    {
        let piece = match try_request_contiguous(hole)
        {
            Ok(piece) => piece,
            Err(label) =>
            {
                pool_refused(label, phase, "a piece of the cut");
                break;
            }
        };
        held.push(piece);
        drawn_pages = drawn_pages.saturating_add(hole_pages);
        let gap = match try_request_contiguous(hole)
        {
            Ok(gap) => gap,
            Err(label) =>
            {
                pool_refused(label, phase, "a hole of the cut");
                break;
            }
        };
        holes.push(gap);
    }
    let hole_count = holes.len();
    for (cap, id) in holes.drain(..)
    {
        release_grant(cap, id);
    }

    let mut seen = Fragmented::default();
    for _ in 0..FRAGMENT_MAX_DRAWS
    {
        let pool = pool_admissible();
        let floor = pool.floor / page;
        seen = Fragmented {
            drawn_pages,
            hole_count,
            free: pool.free,
            uncommitted: pool.uncommitted,
            largest: pool.largest,
            floor,
        };
        let run = pool.largest / page;
        // A run memmgr would refuse at the floor stays; the phase's check
        // reports it.
        if run < DEMAND_CHUNK_PAGES || (pool.uncommitted / page).saturating_sub(run) < floor
        {
            break;
        }
        let take = u32::try_from(run)
            .expect("fragment_pool: run beyond u32 pages")
            .min(ipc::memmgr_labels::GRANT_REPLY_PAGES);
        match try_request_contiguous(take)
        {
            Ok(grant) =>
            {
                held.push(grant);
                drawn_pages = drawn_pages.saturating_add(u64::from(take));
                seen.drawn_pages = drawn_pages;
            }
            Err(label) => pool_refused(label, phase, "a draw of a run of a chunk or more"),
        }
    }
    seen
}

/// Grants [`fragment_pool`] holds, each as `(grant cap, region id)`
/// ([`super::memmgr::try_request_contiguous`]).
type Grants = Vec<(u64, u64)>;

/// The grant lists [`fragment_pool`] fills, for a cut of at most `hole_cap`
/// holes: `held`, with room for both draws' bound and the cut's pieces, and
/// `holes`. svctest's `CSpace` is first funded with a slot for every grant
/// they can hold. Each grant's cap arrives in a slot of that `CSpace`, and
/// memmgr rolls back a grant whose reply finds no slot for its cap, so an
/// unfunded `CSpace` would end the cut at its headroom, short of the floor,
/// once the cut needs more caps than that holds: about
/// `(target - floor) / (DEMAND_CHUNK_PAGES - 1)` caps, which grows with RAM.
/// `phase` names the phase in a panic.
fn grant_lists(hole_cap: usize, phase: &str) -> (Grants, Grants)
{
    let held_cap = FRAGMENT_MAX_DRAWS
        .saturating_mul(2)
        .saturating_add(hole_cap)
        .saturating_add(1);
    let slots = u64::try_from(held_cap.saturating_add(hole_cap))
        .expect("grant_lists: slot count beyond u64");
    assert!(
        std::os::seraph::fund_cspace_slot_budget(startup_info().self_cspace, slots),
        "{phase}: funding svctest's CSpace for {slots} grant caps failed"
    );
    (Vec::with_capacity(held_cap), Vec::with_capacity(hole_cap))
}

/// Check that `label`, the refusal of `what`, a grant request of
/// [`fragment_pool`], is the pool's: `OUT_OF_MEMORY_CONTIGUOUS`, no free run
/// fits or the grant would take the growth floor. Any other refusal fails
/// `phase`: a refusal that is not the pool's says nothing of the runs left.
fn pool_refused(label: u64, phase: &str, what: &str)
{
    assert_eq!(
        label,
        ipc::memmgr_errors::OUT_OF_MEMORY_CONTIGUOUS,
        "{phase}: {what} was refused with {label:#x}, not by the pool"
    );
}

/// What [`fragment_pool`] drew, and the pool as its last query read it.
#[derive(Clone, Copy, Default)]
struct Fragmented
{
    /// Pages the draws and the cut hold.
    drawn_pages: u64,
    /// Holes the cut released.
    hole_count: usize,
    /// Free bytes.
    free: u64,
    /// Free bytes outside `promised`, which memmgr admits a grant to svctest
    /// and an uncommitted demand fault against.
    uncommitted: u64,
    /// Bytes of the largest free run.
    largest: u64,
    /// The growth floor, in pages.
    floor: u64,
}
