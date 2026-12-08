// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/numa_refill.rs

//! memmgr backs a demand fault from the faulting CPU's NUMA node.
//!
//! The phase runs on a machine of more than one node and logs a skip on any
//! other. A `numa-fixture` child of `/tests/svctest` is given the first CPU of
//! each node. For each CPU in turn it pins its main thread there, registers
//! and touches a small warm-up region, which lets that CPU's memmgr receive
//! thread fill its cache from the node, then registers a demand region of
//! [`REGION_CHUNKS`] chunks and writes one byte to every page in address
//! order, so every fault is taken on that CPU. Then it registers a region of
//! [`WINDOW_REGION_CHUNKS`] chunks and fills it the same way, pinned to each of
//! those CPUs in turn for [`STREAM_CHUNKS`] chunks, the span one fault of its
//! sequential stream backs, so the faults on each superpage window of it come
//! from the nodes in turn. It keeps every region alive.
//!
//! The phase asks procmgr's `QUERY_RESIDENCY`, over the debug authority, for
//! each region with the CPU's node as the node word, and requires every page
//! resident and at least seven in eight of them on frames that node holds.
//! Seven in eight is a margin, not a bound the design derives: it fails a head
//! that loses node-local backing, and it leaves room for two superpage windows
//! of a region opened on the other node, each 32 chunks. The kernel gives a fault to a parked memmgr
//! receive thread of the faulting CPU's node first, and that thread backs it in
//! its node order, but a call takes a queued receive thread (one whose CPU's
//! parked-receiver table had no slot left for memmgr's endpoint) before any
//! parked one, and a node whose threads are all busy has none parked: such a
//! fault goes to a thread of any node and is backed in that thread's order, a
//! known limit (memmgr's `docs/memory-pool.md` § Per-CPU caches), so no share
//! of the pages is guaranteed. For the first whole superpage window of the
//! region filled from every node, it requires every page resident and all of
//! them on one node's frames: a fault on a reserved chunk takes its part of its
//! window whatever node receives it, so the window lies whole on the node it
//! was opened from (the same section). A node word past the node count is
//! refused `INVALID_ARGUMENT`.

use std::io::{BufRead, BufReader, Write};
use std::os::seraph::register_demand_paged;
use std::process::{Child, ChildStdin, Command, Stdio, exit};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use ipc::{IpcMessage, memmgr_labels, procmgr_errors, procmgr_labels};
use syscall_abi::{PAGE_SIZE, SystemInfoType};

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
    /// Spawn the fixture with the CPU indices `cpus`, piped stdin and stdout,
    /// and a thread that passes each line it prints on.
    fn spawn(cpus: &[u64]) -> Self
    {
        let mut child = Command::new("/tests/svctest")
            .arg(FIXTURE_ROLE)
            .args(cpus.iter().map(u64::to_string))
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
    let mut fixture = Fixture::spawn(&cpus);
    let regions: Vec<Region> = cpus
        .iter()
        .map(|_| parse_region(&fixture.line("numa-region")))
        .collect();
    let window = parse_window(&fixture.line("numa-window"));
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
/// then fill a region moving between those CPUs ([`touch_moving`]) and print its `numa-window` line; then print
/// `numa-ready`, wait for the end of stdin, and exit 0.
fn fixture_main() -> !
{
    let cpus: Vec<u32> = std::env::args()
        .skip(2)
        .map(|arg| {
            arg.parse::<u32>()
                .unwrap_or_else(|_| exit(FIXTURE_BAD_ARGUMENT))
        })
        .collect();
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
