// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/numa_topology.rs

//! Integration: the kernel reports the machine's NUMA topology
//! (core/kernel/docs/syscalls.md § `SYS_SYSTEM_INFO`, `CAP_INFO_MEMORY_NODE`).
//!
//! The case requires `NodeCount` to be at least 1, every CPU's `CpuNode` to
//! be below it, `NodeDistance` to be 10 from each node to itself and more
//! between two, and every RAM Memory cap ktest holds to report a node below
//! the count, the kernel having cut its RAM at every node boundary. A page of
//! the frame pool, which a split of the first RAM cap made, must report that
//! cap's node, so a split's child keeps its parent's node. It logs the node
//! count, the nodes CPUs and RAM caps lie on, and the distance from node 0 to
//! node 1 (0 on one node): a multi-node boot requires that line, so the
//! firmware's tables are seen to have reached the kernel. The work grows with
//! the CPU count, the node count squared and the RAM cap count, one query each.

use init_protocol::InitInfo;
use syscall::{cap_info, cpu_node, node_count, node_distance, system_info};
use syscall_abi::{CAP_INFO_MEMORY_NODE, SystemInfoType};

use crate::{TestContext, TestResult, frame_pool};

/// The distance from a node to itself (`boot_protocol::NUMA_LOCAL_DISTANCE`).
const LOCAL: u64 = 10;

/// The nodes a bitmap of [`seen`] tracks: every node a CPU or a RAM cap
/// names, up to the boot protocol's ceiling.
const NODE_WORDS: usize = boot_protocol::MAX_NUMA_NODES.div_ceil(64);

pub fn run(ctx: &TestContext) -> TestResult
{
    let nodes = node_count().map_err(|_| "integration::numa_topology: NodeCount failed")?;
    if nodes == 0 || nodes > boot_protocol::MAX_NUMA_NODES as u64
    {
        return Err("integration::numa_topology: NodeCount out of 1..=MAX_NUMA_NODES");
    }
    check_distances(nodes)?;

    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "integration::numa_topology: CpuCount failed")?;
    let mut cpu_nodes = [0u64; NODE_WORDS];
    for cpu in 0..cpus
    {
        let node = cpu_node(cpu).map_err(|_| "integration::numa_topology: CpuNode failed")?;
        if node >= nodes
        {
            return Err("integration::numa_topology: a CPU's node is past NodeCount");
        }
        seen(&mut cpu_nodes, node);
    }
    if cpu_node(cpus).is_ok()
    {
        return Err("integration::numa_topology: CpuNode answered past CpuCount");
    }

    // SAFETY: the kernel maps the read-only InitInfo page at init_info_va for
    // ktest's lifetime.
    let info = unsafe { &*(ctx.init_info_va as *const InitInfo) };
    let mut ram_nodes = [0u64; NODE_WORDS];
    for slot in info.memory_base..info.memory_base.saturating_add(info.memory_count)
    {
        let node = memory_node(slot)?;
        if node >= nodes
        {
            crate::log_args(format_args!(
                "ktest: numa ram cap slot={slot} node={node:#x}"
            ));
            return Err("integration::numa_topology: a RAM cap lies on no node");
        }
        seen(&mut ram_nodes, node);
    }
    check_split_child(info)?;

    let remote = if nodes > 1
    {
        node_distance(0, 1).map_err(|_| "integration::numa_topology: NodeDistance failed")?
    }
    else
    {
        0
    };
    crate::log_args(format_args!(
        "ktest: numa nodes={nodes} cpu_nodes={} ram_nodes={} remote={remote}",
        count(&cpu_nodes),
        count(&ram_nodes)
    ));
    Ok(())
}

/// Require 10 from each node to itself and more between two, and refusal for
/// a node at `nodes`.
fn check_distances(nodes: u64) -> TestResult
{
    for from in 0..nodes
    {
        for to in 0..nodes
        {
            let d = node_distance(from, to)
                .map_err(|_| "integration::numa_topology: NodeDistance failed")?;
            if (from == to) != (d == LOCAL) || d < LOCAL
            {
                crate::log_args(format_args!(
                    "ktest: numa distance from={from} to={to} distance={d}"
                ));
                return Err("integration::numa_topology: a distance is not 10 local, above remote");
            }
        }
    }
    if node_distance(0, nodes).is_ok() || node_distance(nodes, 0).is_ok()
    {
        return Err("integration::numa_topology: NodeDistance answered past NodeCount");
    }
    Ok(())
}

/// Require a frame-pool page, split from the first RAM cap's tail, to report
/// the first RAM cap's node.
fn check_split_child(info: &InitInfo) -> TestResult
{
    if info.memory_count == 0
    {
        return Ok(());
    }
    let parent = memory_node(info.memory_base)?;
    let frame = frame_pool::alloc().ok_or("integration::numa_topology: frame pool exhausted")?;
    let child = memory_node(frame);
    // SAFETY: `frame` came from frame_pool::alloc above and is not used again.
    unsafe { frame_pool::free(frame) };
    if child? != parent
    {
        return Err("integration::numa_topology: a split child left its parent's node");
    }
    Ok(())
}

/// The node `CAP_INFO_MEMORY_NODE` reports for the Memory cap at `slot`.
fn memory_node(slot: u64) -> Result<u64, &'static str>
{
    cap_info(slot, CAP_INFO_MEMORY_NODE)
        .map_err(|_| "integration::numa_topology: CAP_INFO_MEMORY_NODE failed")
}

/// Mark `node` in `bits`; `node` is below `MAX_NUMA_NODES`.
fn seen(bits: &mut [u64; NODE_WORDS], node: u64)
{
    if let Some(word) = usize::try_from(node / 64)
        .ok()
        .and_then(|w| bits.get_mut(w))
    {
        *word |= 1 << (node % 64);
    }
}

/// The nodes marked in `bits`.
fn count(bits: &[u64; NODE_WORDS]) -> u32
{
    bits.iter().map(|w| w.count_ones()).sum()
}
