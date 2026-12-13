// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/numa_refill.rs

//! memmgr backs a demand fault from the faulting CPU's NUMA node.
//!
//! The phase runs on a machine of more than one node and logs a skip on any
//! other. A `numa-fixture` child of `/system/tests/svctest` is given the first CPU of
//! each node. For each CPU in turn it pins its main thread there, registers
//! and touches a small warm-up region, which lets that CPU's memmgr receive
//! thread fill its cache from the node, then registers a demand region of
//! [`REGION_CHUNKS`] chunks and writes one byte to every page in address
//! order, so every fault is taken on that CPU. Then it registers a region of
//! [`WINDOW_REGION_CHUNKS`] chunks and fills it the same way, pinned to each of
//! those CPUs in turn for [`STREAM_CHUNKS`] chunks, the span one fault of its
//! sequential stream backs, so the faults on each superpage window of it come
//! from the nodes in turn. Last it runs an unpinned round: it starts one spinner
//! thread per node that has a second CPU, pinned to that CPU and spinning until
//! told to stop, pins its main thread to the first CPU of node 0 and clears the
//! pin, registers [`UNPINNED_REGIONS`] regions of [`UNPINNED_CHUNKS`] chunks
//! one after another and writes one byte to every page of each in address
//! order, and reads the node of the CPU it runs on after each chunk. It keeps
//! every region alive.
//!
//! The phase asks procmgr's `QUERY_RESIDENCY`, over the debug authority, for
//! each region with the CPU's node as the node word, and requires every page
//! resident and at least seven in eight of them on frames that node holds.
//! Seven in eight is a margin, not a bound the design derives: it fails a head
//! that loses node-local backing, and it leaves room for two superpage windows
//! of a region opened on the other node, each 32 chunks. The kernel gives a
//! fault to a parked memmgr receive thread of the faulting CPU's node first, and that thread backs it in
//! its node order, but a call takes a queued receive thread (one whose CPU's
//! parked-receiver table had no slot left for memmgr's endpoint) before any
//! parked one, and a node whose threads are all busy has none parked: such a
//! fault goes to a thread of any node and is backed in that thread's order
//! (memmgr's `docs/memory-pool.md` § Per-CPU caches), and a faulter pinned
//! to its CPU, as the fixture is in these rounds, resumes there, so no share of
//! the pages is guaranteed. For the first whole superpage window of the region
//! filled from every node, it requires every page resident and all of them on
//! one node's frames: a fault on a reserved chunk takes its part of its
//! window whatever node receives it, so the window lies whole on the node it
//! was opened from (the same section). A node word past the node count is
//! refused `INVALID_ARGUMENT`.
//!
//! The unpinned round checks that resume. The spinners keep the second CPU of
//! each node busy, so a resume placed with no regard to the handler's CPU, its
//! own CPU being busy with the handler, would go to the idle first CPU of the
//! other node, and the pages would alternate between the nodes. Each region of
//! the round is smaller than a superpage window, so none opens a window, whose
//! later chunks would lie on the node that opened it wherever the fixture has
//! moved since, and each chunk is backed from its own fault's node. The phase
//! counts each chunk of the unpinned regions against the node the fixture
//! recorded for it, and requires every page resident and at least seven
//! in eight on the recorded nodes; as above, seven in eight is a margin, not a
//! derived bound.
//!
//! The fixture's argv is `numa-fixture <first CPUs>... - <second CPUs>...`: the
//! first CPU of each node, a `-` token, then the second CPU of each node that
//! has one.

use std::io::{BufRead, BufReader, Write};
use std::os::seraph::register_demand_paged;
use std::process::{Child, ChildStdin, Command, Stdio, exit};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use ipc::{IpcMessage, memmgr_labels, procmgr_errors, procmgr_labels};
use syscall_abi::{PAGE_SIZE, SystemInfoType, THREAD_PLACEMENT_CPU};

use crate::bootstrap::Caps;
use crate::phases::swap::{CHUNK_LEN, CHUNK_PAGES, listed_badges, spawned_badge};
use crate::runner::Phase;

pub fn phases() -> &'static [Phase]
{
    &[Phase {
        name: PHASE,
        run: numa_refill_phase,
    }]
}

/// Child-mode dispatch for the argv tokens this module owns. A match
/// diverges; on a miss control returns to the caller.
pub fn reentry_main(role: &str)
{
    if role == FIXTURE_ROLE
    {
        fixture_main();
    }
}

/// The phase's name.
const PHASE: &str = "memmgr_numa_refill";
/// argv[1] of the fixture child.
const FIXTURE_ROLE: &str = "numa-fixture";

/// Chunks of each CPU's warm-up region.
const WARM_CHUNKS: u64 = 2;
/// Chunks of each CPU's measured region: 512 chunks, 32 MiB, so seven in
/// eight of its pages on the CPU's node leave room for two superpage windows of
/// it opened on the other node by faults a thread of that node received
/// (services/memmgr/docs/memory-pool.md § Per-CPU caches).
const REGION_CHUNKS: u64 = 512;
/// Chunks of the region the fixture fills moving between the nodes' CPUs
/// ([`STREAM_CHUNKS`]): 4 MiB, which holds a whole 2 MiB-aligned window wherever
/// its chunk-aligned base lies.
const WINDOW_REGION_CHUNKS: u64 = 64;
/// Regions of the unpinned round, filled one after another.
const UNPINNED_REGIONS: u64 = 4;
/// Chunks of each region of the unpinned round: 31, fewer than the 32 of a
/// superpage window, so no window lies whole in the region and none opens
/// (services/memmgr/docs/memory-pool.md § Superpage windows, Reservation),
/// and each chunk is backed from the node of the thread that received its
/// fault.
const UNPINNED_CHUNKS: u64 = 31;
const _: () = assert!(UNPINNED_CHUNKS < WINDOW_LEN / CHUNK_LEN);
/// Bytes of a superpage window.
const WINDOW_LEN: u64 = 2 * 1024 * 1024;
/// Chunks the fixture touches on one CPU before it moves to the next when it
/// fills the window region: two, the 32 pages (`WINDOW_MAX`) a fault of a
/// sequential stream backs once the stream has run two chunks, so each such
/// fault comes from the next CPU, alternating between the nodes
/// (services/memmgr/docs/memory-pool.md § Demand faults).
const STREAM_CHUNKS: usize = 2;

/// Exit code of the fixture: a region's registration failed.
const FIXTURE_REGION_FAILED: i32 = 10;
/// Exit code of the fixture: an argument is not a CPU index.
const FIXTURE_BAD_ARGUMENT: i32 = 14;
/// Exit code of the fixture: pinning its main thread failed.
const FIXTURE_PIN_FAILED: i32 = 15;
/// Exit code of the fixture: starting a spinner thread failed.
const FIXTURE_SPAWN_FAILED: i32 = 16;
/// Exit code of the fixture: reading its CPU or the CPU's node failed.
const FIXTURE_PLACEMENT_FAILED: i32 = 17;
/// Exit code of the fixture: clearing its main thread's pin failed.
const FIXTURE_UNPIN_FAILED: i32 = 19;
/// The argv token between the first CPUs and the second CPUs.
const CPU_SEPARATOR: &str = "-";

/// How long the phase waits for a line of the fixture. A test wait bound.
const LINE_BOUND: Duration = Duration::from_secs(120);
/// How long the phase waits for the fixture to exit. A test wait bound.
const EXIT_BOUND: Duration = Duration::from_secs(30);
/// How often the waits look again.
const TICK: Duration = Duration::from_millis(10);

/// The fixture child and the means to talk to it.
struct Fixture
{
    child: Child,
    stdin: ChildStdin,
    lines: mpsc::Receiver<String>,
    reader: JoinHandle<()>,
}

impl Fixture
{
    /// Spawn the fixture with the first CPU indices `cpus`, [`CPU_SEPARATOR`]
    /// and the second CPU indices `seconds`, piped stdin and stdout, and a
    /// thread that passes each line it prints on.
    fn spawn(cpus: &[u64], seconds: &[u64]) -> Self
    {
        let mut child = Command::new("/system/tests/svctest")
            .arg(FIXTURE_ROLE)
            .args(cpus.iter().map(u64::to_string))
            .arg(CPU_SEPARATOR)
            .args(seconds.iter().map(u64::to_string))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("{PHASE}: spawning the fixture failed: {e}"));
        let stdin = child.stdin.take().expect("the fixture's stdin is piped");
        let mut stdout =
            BufReader::new(child.stdout.take().expect("the fixture's stdout is piped"));
        let (send, lines) = mpsc::channel();
        let reader = std::thread::Builder::new()
            .name("numa-reader".into())
            .spawn(move || {
                loop
                {
                    let mut line = String::new();
                    match stdout.read_line(&mut line)
                    {
                        Ok(0) | Err(_) => return,
                        Ok(_) =>
                        {
                            if send.send(line).is_err()
                            {
                                return;
                            }
                        }
                    }
                }
            })
            .unwrap_or_else(|e| panic!("{PHASE}: spawning the fixture's reader failed: {e}"));
        Self {
            child,
            stdin,
            lines,
            reader,
        }
    }

    /// The fixture's next line, within [`LINE_BOUND`].
    fn line(&mut self, what: &str) -> String
    {
        let start = Instant::now();
        loop
        {
            match self.lines.recv_timeout(TICK)
            {
                Ok(line) => return line,
                Err(mpsc::RecvTimeoutError::Timeout) =>
                {
                    assert!(
                        start.elapsed() < LINE_BOUND,
                        "{PHASE}: no {what} line from the fixture in {LINE_BOUND:?}"
                    );
                }
                Err(mpsc::RecvTimeoutError::Disconnected) =>
                {
                    panic!("{PHASE}: the fixture closed its stdout before its {what} line")
                }
            }
        }
    }

    /// Close the fixture's stdin, wait for its exit and its reader's end, and
    /// return its status.
    fn exit_status(mut self) -> std::process::ExitStatus
    {
        let _ = self.stdin.flush();
        drop(self.stdin);
        let start = Instant::now();
        let status = loop
        {
            if let Some(status) = self.child.try_wait().expect("try_wait of the fixture")
            {
                break status;
            }
            assert!(
                start.elapsed() < EXIT_BOUND,
                "{PHASE}: the fixture did not exit in {EXIT_BOUND:?}"
            );
            std::thread::sleep(TICK);
        };
        let _ = self.reader.join();
        status
    }
}

/// One CPU's region as the fixture reported it.
struct Region
{
    cpu: u64,
    base: u64,
    len: u64,
}

/// Parse a `numa-region <cpu> <base hex> <len hex>` line.
fn parse_region(line: &str) -> Region
{
    let mut words = line.split_whitespace();
    let parsed = (|| {
        if words.next()? != "numa-region"
        {
            return None;
        }
        let cpu = words.next()?.parse::<u64>().ok()?;
        let base = u64::from_str_radix(words.next()?, 16).ok()?;
        let len = u64::from_str_radix(words.next()?, 16).ok()?;
        Some(Region { cpu, base, len })
    })();
    parsed.unwrap_or_else(|| panic!("{PHASE}: unparsable region line {line:?}"))
}

/// Parse a `numa-window <base hex> <len hex>` line into the first whole
/// superpage window of the region it names, as a [`Region`] of no CPU.
fn parse_window(line: &str) -> Region
{
    let mut words = line.split_whitespace();
    let parsed = (|| {
        if words.next()? != "numa-window"
        {
            return None;
        }
        let base = u64::from_str_radix(words.next()?, 16).ok()?;
        let len = u64::from_str_radix(words.next()?, 16).ok()?;
        let window = base.checked_next_multiple_of(WINDOW_LEN)?;
        (window.checked_add(WINDOW_LEN)? <= base.checked_add(len)?).then_some(Region {
            cpu: u64::MAX,
            base: window,
            len: WINDOW_LEN,
        })
    })();
    parsed.unwrap_or_else(|| panic!("{PHASE}: unparsable window line {line:?}"))
}

/// Parse a `numa-unpinned <base hex> <len hex> <nodes>` line, `<nodes>` the
/// comma-separated decimal node of each chunk, into the base, the length and
/// the nodes.
fn parse_unpinned(line: &str) -> (u64, u64, Vec<u64>)
{
    let mut words = line.split_whitespace();
    let parsed = (|| {
        if words.next()? != "numa-unpinned"
        {
            return None;
        }
        let base = u64::from_str_radix(words.next()?, 16).ok()?;
        let len = u64::from_str_radix(words.next()?, 16).ok()?;
        let nodes: Vec<u64> = words
            .next()?
            .split(',')
            .map(|node| node.parse().ok())
            .collect::<Option<_>>()?;
        let chunks = u64::try_from(nodes.len()).ok()?;
        (chunks.checked_mul(CHUNK_LEN)? == len).then_some((base, len, nodes))
    })();
    parsed.unwrap_or_else(|| panic!("{PHASE}: unparsable unpinned line {line:?}"))
}

/// Require every page of `window`, which the fixture filled moving between
/// the nodes' CPUs ([`STREAM_CHUNKS`]), resident and on one node's frames: a
/// fault on a reserved chunk of a superpage window takes its part of the
/// window whatever node receives it, so the window lies whole on the node it
/// was opened from (services/memmgr/docs/memory-pool.md § Per-CPU caches).
fn require_window_whole(authority: u64, process: u64, window: &Region, nodes: u64)
{
    let pages = window.len / PAGE_SIZE;
    let counts: Vec<(u64, u64)> = (0..nodes)
        .map(|node| count_region(authority, process, window, node))
        .collect();
    let on_nodes: Vec<u64> = counts.iter().map(|&(_, on_node)| on_node).collect();
    std::os::seraph::log!(
        "numa refill window={:#x} pages={pages} on_nodes={on_nodes:?}",
        window.base
    );
    assert!(
        counts.iter().all(|&(resident, _)| resident == pages),
        "{PHASE}: the window at {:#x} filled from every node is not resident whole: {counts:?} \
         (resident, on node) of {pages} pages",
        window.base
    );
    assert!(
        on_nodes.contains(&pages),
        "{PHASE}: the window at {:#x} filled from every node lies on more than one node: \
         {on_nodes:?} of {pages} pages on each node",
        window.base
    );
}

/// One procmgr `QUERY_RESIDENCY` over `authority` for `[va, va + len)` of
/// `process`, with node word `node_word`.
fn query(authority: u64, process: u64, va: u64, len: u64, node_word: u64) -> IpcMessage
{
    let req = IpcMessage::builder(procmgr_labels::QUERY_RESIDENCY)
        .word(0, process)
        .word(1, va)
        .word(2, len)
        .word(3, node_word)
        .build();
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    unsafe { ipc::ipc_call(authority, &req, std::os::seraph::current_ipc_buf()) }
        .unwrap_or_else(|e| panic!("{PHASE}: QUERY_RESIDENCY: ipc_call failed ({e})"))
}

/// The resident pages of `region` and those on `node`'s frames, asked again
/// from each reply's stop until the stop is the region's end.
fn count_region(authority: u64, process: u64, region: &Region, node: u64) -> (u64, u64)
{
    let end = region.base.saturating_add(region.len);
    let mut at = region.base;
    let mut resident = 0u64;
    let mut on_node = 0u64;
    while at < end
    {
        let reply = query(
            authority,
            process,
            at,
            end.saturating_sub(at),
            node.saturating_add(1),
        );
        assert_eq!(
            reply.label,
            procmgr_errors::SUCCESS,
            "{PHASE}: QUERY_RESIDENCY of cpu {}'s region from {at:#x} replied {:#x}",
            region.cpu,
            reply.label
        );
        let stop = reply.word(memmgr_labels::RESIDENCY_STOP);
        assert!(
            stop > at && stop <= end,
            "{PHASE}: QUERY_RESIDENCY from {at:#x} to {end:#x} stopped at {stop:#x}"
        );
        resident = resident.saturating_add(reply.word(memmgr_labels::RESIDENCY_RESIDENT));
        on_node = on_node.saturating_add(reply.word(memmgr_labels::RESIDENCY_ON_NODE));
        at = stop;
    }
    (resident, on_node)
}

/// The first CPU of each of `nodes` nodes.
fn first_cpus(nodes: u64) -> Vec<u64>
{
    let cpus = syscall::system_info(SystemInfoType::CpuCount as u64)
        .unwrap_or_else(|e| panic!("{PHASE}: the CPU count failed: {e}"));
    (0..nodes)
        .map(|node| {
            (0..cpus)
                .find(|&cpu| syscall::cpu_node(cpu) == Ok(node))
                .unwrap_or_else(|| panic!("{PHASE}: no CPU on node {node}"))
        })
        .collect()
}

/// The second CPU of each node that has one.
fn second_cpus(nodes: u64) -> Vec<u64>
{
    let cpus = syscall::system_info(SystemInfoType::CpuCount as u64)
        .unwrap_or_else(|e| panic!("{PHASE}: the CPU count failed: {e}"));
    (0..nodes)
        .filter_map(|node| {
            (0..cpus)
                .filter(|&cpu| syscall::cpu_node(cpu) == Ok(node))
                .nth(1)
        })
        .collect()
}

/// Check that every page of the unpinned regions `unpinned` of the process
/// `process` is resident, and at least 7/8 of them on the node the fixture
/// reported for each chunk.
fn check_unpinned(authority: u64, process: u64, unpinned: &[(u64, u64, Vec<u64>)])
{
    let mut unpinned_resident = 0u64;
    let mut unpinned_on_node = 0u64;
    let mut unpinned_chunks = 0usize;
    let mut unpinned_pages = 0u64;
    for (unpinned_base, unpinned_len, unpinned_nodes) in unpinned
    {
        for (index, &node) in (0u64..).zip(unpinned_nodes)
        {
            let chunk = Region {
                cpu: u64::MAX,
                base: unpinned_base.saturating_add(index.saturating_mul(CHUNK_LEN)),
                len: CHUNK_LEN,
            };
            let (resident, on_node) = count_region(authority, process, &chunk, node);
            unpinned_resident = unpinned_resident.saturating_add(resident);
            unpinned_on_node = unpinned_on_node.saturating_add(on_node);
        }
        unpinned_chunks = unpinned_chunks.saturating_add(unpinned_nodes.len());
        unpinned_pages = unpinned_pages.saturating_add(unpinned_len / PAGE_SIZE);
    }
    std::os::seraph::log!(
        "numa refill unpinned chunks={unpinned_chunks} resident={unpinned_resident} \
         on_node={unpinned_on_node}"
    );
    assert_eq!(
        unpinned_resident, unpinned_pages,
        "{PHASE}: unpinned: resident {unpinned_resident} of {unpinned_pages} pages (on_node \
         {unpinned_on_node})"
    );
    assert!(
        unpinned_on_node.saturating_mul(8) >= unpinned_resident.saturating_mul(7),
        "{PHASE}: unpinned: on_node {unpinned_on_node} of resident {unpinned_resident} pages, \
         under 7/8"
    );
}

fn numa_refill_phase(caps: &Caps)
{
    let nodes = syscall::node_count().unwrap_or_else(|e| panic!("{PHASE}: node_count: {e}"));
    if nodes < 2
    {
        std::os::seraph::log!("phase={PHASE} skipped: {nodes} NUMA node");
        return;
    }
    let authority = caps.debug_authority;
    assert_ne!(authority, 0, "{PHASE}: no debug authority");
    let cpus = first_cpus(nodes);

    let before = listed_badges(authority);
    let seconds = second_cpus(nodes);
    let mut fixture = Fixture::spawn(&cpus, &seconds);
    let regions: Vec<Region> = cpus
        .iter()
        .map(|_| parse_region(&fixture.line("numa-region")))
        .collect();
    let window = parse_window(&fixture.line("numa-window"));
    let unpinned: Vec<(u64, u64, Vec<u64>)> = (0..UNPINNED_REGIONS)
        .map(|_| parse_unpinned(&fixture.line("numa-unpinned")))
        .collect();
    let ready = fixture.line("numa-ready");
    assert_eq!(
        ready.trim(),
        "numa-ready",
        "{PHASE}: expected numa-ready, got {ready:?}"
    );
    let process = spawned_badge(authority, &before, PHASE);
    require_window_whole(authority, process, &window, nodes);

    for ((node, &cpu), region) in (0..nodes).zip(&cpus).zip(&regions)
    {
        assert_eq!(
            region.cpu, cpu,
            "{PHASE}: region of cpu {} for cpu {cpu}",
            region.cpu
        );
        let pages = region.len / PAGE_SIZE;
        let (resident, on_node) = count_region(authority, process, region, node);
        std::os::seraph::log!(
            "numa refill node={node} cpu={cpu} resident={resident} on_node={on_node}"
        );
        assert_eq!(
            resident, pages,
            "{PHASE}: node {node} cpu {cpu}: resident {resident} of {pages} pages (on_node \
             {on_node})"
        );
        assert!(
            on_node.saturating_mul(8) >= resident.saturating_mul(7),
            "{PHASE}: node {node} cpu {cpu}: on_node {on_node} of resident {resident} pages, \
             under 7/8"
        );
    }

    check_unpinned(authority, process, &unpinned);

    let first = regions
        .first()
        .unwrap_or_else(|| panic!("{PHASE}: no region"));
    let refused = query(
        authority,
        process,
        first.base,
        PAGE_SIZE,
        nodes.saturating_add(1),
    );
    assert_eq!(
        refused.label,
        procmgr_errors::INVALID_ARGUMENT,
        "{PHASE}: a node word past the node count replied {:#x}",
        refused.label
    );

    let status = fixture.exit_status();
    assert!(status.success(), "{PHASE}: the fixture exited {status:?}");
    std::os::seraph::log!("numa refill nodes={nodes} local");
}

// ── The fixture child ────────────────────────────────────────────────────────

/// The "any CPU" affinity value, which clears a thread's hard affinity.
const AFFINITY_ANY: u32 = u32::MAX;

/// Pin the main thread to `cpu` and yield, so it runs there from now on.
/// Exits [`FIXTURE_PIN_FAILED`] when the pin fails.
fn pin(cpu: u32)
{
    let thread = std::os::seraph::thread::current_thread_cap();
    if syscall::thread_set_affinity(thread, cpu).is_err()
    {
        exit(FIXTURE_PIN_FAILED);
    }
    std::thread::yield_now();
}

/// Register a demand region of `chunks` chunks and write one byte to each of
/// its pages in address order, the main thread pinned to each CPU of `cpus`
/// in turn for [`STREAM_CHUNKS`] chunks; its base. Exits [`FIXTURE_REGION_FAILED`] when the
/// registration fails.
fn touch_moving(cpus: &[u32], chunks: u64) -> u64
{
    let pages = chunks.saturating_mul(CHUNK_PAGES);
    let Ok(region) = register_demand_paged(pages)
    else
    {
        exit(FIXTURE_REGION_FAILED);
    };
    let base = region.va_start();
    let turns = cpus.iter().flat_map(|&cpu| [cpu; STREAM_CHUNKS]).cycle();
    for (chunk, cpu) in (0..chunks).zip(turns)
    {
        pin(cpu);
        for page in 0..CHUNK_PAGES
        {
            let at = base
                .saturating_add(chunk.saturating_mul(CHUNK_LEN))
                .saturating_add(page.saturating_mul(PAGE_SIZE));
            // SAFETY: as in [`touch_region`].
            unsafe { std::ptr::write_volatile(at as *mut u8, 1) };
        }
    }
    base
}

/// Start one spinner thread pinned to each of `seconds`, spinning until
/// `stop` is set. Exits [`FIXTURE_SPAWN_FAILED`] when a thread does not start.
fn start_spinners(seconds: &[u32], stop: &Arc<AtomicBool>) -> Vec<JoinHandle<()>>
{
    seconds
        .iter()
        .map(|&cpu| {
            let stop = Arc::clone(stop);
            std::thread::Builder::new()
                .name("numa-spinner".into())
                .spawn(move || {
                    pin(cpu);
                    while !stop.load(Ordering::Relaxed)
                    {
                        std::hint::spin_loop();
                    }
                })
                .unwrap_or_else(|_| exit(FIXTURE_SPAWN_FAILED))
        })
        .collect()
}

/// Run the unpinned round: start the spinners on `seconds`, pin the main
/// thread to `first` and clear the pin, fill [`UNPINNED_REGIONS`] regions of
/// [`UNPINNED_CHUNKS`] chunks each in address order, read the node of the CPU
/// the thread runs on after each chunk, stop and join the spinners, and print
/// a `numa-unpinned` line for each region. The CPU is read with
/// `cap_info_thread_placement` of the thread's own cap, view
/// `THREAD_PLACEMENT_CPU`. Exits [`FIXTURE_REGION_FAILED`],
/// [`FIXTURE_UNPIN_FAILED`] or [`FIXTURE_PLACEMENT_FAILED`] on the matching
/// failure.
fn unpinned_round(first: u32, seconds: &[u32])
{
    let stop = Arc::new(AtomicBool::new(false));
    let spinners = start_spinners(seconds, &stop);
    pin(first);
    let thread = std::os::seraph::thread::current_thread_cap();
    if syscall::thread_set_affinity(thread, AFFINITY_ANY).is_err()
    {
        exit(FIXTURE_UNPIN_FAILED);
    }
    std::thread::yield_now();
    let mut lines = Vec::new();
    for _ in 0..UNPINNED_REGIONS
    {
        let Ok(region) = register_demand_paged(UNPINNED_CHUNKS.saturating_mul(CHUNK_PAGES))
        else
        {
            exit(FIXTURE_REGION_FAILED);
        };
        let base = region.va_start();
        let mut nodes = Vec::new();
        for chunk in 0..UNPINNED_CHUNKS
        {
            for page in 0..CHUNK_PAGES
            {
                let at = base
                    .saturating_add(chunk.saturating_mul(CHUNK_LEN))
                    .saturating_add(page.saturating_mul(PAGE_SIZE));
                // SAFETY: as in [`touch_region`].
                unsafe { std::ptr::write_volatile(at as *mut u8, 1) };
            }
            let node = syscall::cap_info_thread_placement(thread, THREAD_PLACEMENT_CPU)
                .and_then(syscall::cpu_node)
                .unwrap_or_else(|_| exit(FIXTURE_PLACEMENT_FAILED));
            nodes.push(node.to_string());
        }
        lines.push(format!(
            "numa-unpinned {base:x} {:x} {}",
            UNPINNED_CHUNKS.saturating_mul(CHUNK_LEN),
            nodes.join(",")
        ));
    }
    stop.store(true, Ordering::Relaxed);
    for spinner in spinners
    {
        let _ = spinner.join();
    }
    for line in lines
    {
        println!("{line}");
    }
    let _ = std::io::stdout().flush();
}

/// Register a demand region of `chunks` chunks and write one byte to each of
/// its pages in address order; its base. Exits [`FIXTURE_REGION_FAILED`] when
/// the registration fails.
fn touch_region(chunks: u64) -> u64
{
    let pages = chunks.saturating_mul(CHUNK_PAGES);
    let Ok(region) = register_demand_paged(pages)
    else
    {
        exit(FIXTURE_REGION_FAILED);
    };
    let base = region.va_start();
    for page in 0..pages
    {
        let at = base.saturating_add(page.saturating_mul(PAGE_SIZE));
        // SAFETY: the page is in a region this process registered writable,
        // in a reservation of its own that no Rust object occupies; the write
        // is volatile so that it is made, and faults, here.
        unsafe { std::ptr::write_volatile(at as *mut u8, 1) };
    }
    base
}

/// Child role: for each CPU of argv[2..], pin the main thread there, touch a
/// warm-up region, touch a measured region and print its `numa-region` line;
/// then fill a region moving between those CPUs ([`touch_moving`]) and print its
/// `numa-window` line; then run the unpinned round ([`unpinned_round`]) with the
/// spinner CPUs after [`CPU_SEPARATOR`]; then print
/// `numa-ready`, wait for the end of stdin, and exit 0.
fn fixture_main() -> !
{
    let args: Vec<String> = std::env::args().skip(2).collect();
    let split = args
        .iter()
        .position(|arg| arg == CPU_SEPARATOR)
        .unwrap_or(args.len());
    let parse = |list: &[String]| -> Vec<u32> {
        list.iter()
            .map(|arg| {
                arg.parse::<u32>()
                    .unwrap_or_else(|_| exit(FIXTURE_BAD_ARGUMENT))
            })
            .collect()
    };
    let cpus = parse(args.get(..split).unwrap_or_default());
    let seconds = parse(args.get(split.saturating_add(1)..).unwrap_or_default());
    for &cpu in &cpus
    {
        pin(cpu);
        let _ = touch_region(WARM_CHUNKS);
        let base = touch_region(REGION_CHUNKS);
        println!(
            "numa-region {cpu} {base:x} {:x}",
            REGION_CHUNKS.saturating_mul(CHUNK_LEN)
        );
        let _ = std::io::stdout().flush();
    }
    let base = touch_moving(&cpus, WINDOW_REGION_CHUNKS);
    println!(
        "numa-window {base:x} {:x}",
        WINDOW_REGION_CHUNKS.saturating_mul(CHUNK_LEN)
    );
    let _ = std::io::stdout().flush();
    if let Some(&first) = cpus.first()
    {
        unpinned_round(first, &seconds);
    }
    println!("numa-ready");
    let _ = std::io::stdout().flush();
    for line in std::io::stdin().lock().lines()
    {
        if line.is_err()
        {
            break;
        }
    }
    exit(0);
}
