// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/syscall/sysinfo.rs

//! System info and address-space query syscall handlers.
//!
//! # Adding new `SystemInfoType` variants
//! 1. Add the variant to `SystemInfoType` in `abi/syscall/src/lib.rs`.
//! 2. Add a match arm in `sys_system_info` below, and raise
//!    `SYSTEM_INFO_BOUND` when the new discriminant is at or above it.
//! 3. Add a userspace wrapper in `shared/syscall/src/lib.rs` if needed.

#[cfg(not(test))]
use super::UserFrame;
use syscall::SyscallError;

/// One past the highest `SystemInfoType` discriminant `sys_system_info`
/// answers. A discriminant at or past it is refused before the match;
/// `SchedStages`, below it, is answered only by a kernel built with the
/// `sched-stages` feature.
const SYSTEM_INFO_BOUND: u64 = syscall::SystemInfoType::LateTicks as u64 + 1;

/// `SYS_SYSTEM_INFO` (43): query kernel/system information.
///
/// arg0 = `SystemInfoType` discriminant (u64).
/// arg1 = the stack class for `StackHighWater` (`syscall::STACK_CLASS_*`), the
/// view for `SpeculationControls` (`syscall::SPECULATION_VIEW_*`), the CPU
/// index for `SmtSibling` and `CpuNode`, the word for `SchedStages`
/// (`syscall::SCHED_STAGE_*`, `SCHED_STAGES_*`) and for `LateTicks`
/// (`syscall::LATE_TICKS_*`), or the from-node for `NodeDistance`; arg2 = the to-node for `NodeDistance`; ignored by every
/// other discriminant.
///
/// Returns the queried value as a scalar `u64`. No buffer is required.
/// Returns `InvalidArgument` for an unknown discriminant, an unknown
/// `StackHighWater` class, an unknown `SpeculationControls` view or an
/// `SmtSibling` or `CpuNode` CPU index at or past the CPU count, a
/// `NodeDistance` node at or past the node count, an unknown `SchedStages`
/// or `LateTicks` word, `SchedStages` from a kernel built without the
/// `sched-stages` feature, and
/// `NotSupported` for the handoff class when the kernel could not locate the
/// handoff stack and for `SpeculationControls` on riscv64, and `InvalidState`
/// for `IdleHalts`, `FairTicks` and `LateTicks` when the caller has no mark or
/// cursor of the query on its CPU, and for `LateTicks`' `LATE_TICKS_SPAN` with
/// no current record.
///
/// A discriminant at or past [`SYSTEM_INFO_BOUND`] is refused before the
/// match, and the match reads it clamped as data (`nospec::mask_index_u64`),
/// so a mispredicted refusal selects arm 0, never a jump-table entry past the
/// table (core/kernel/docs/capability-internals.md § Speculative-Execution
/// Hardening).
#[cfg(not(test))]
pub fn sys_system_info(tf: UserFrame) -> Result<u64, SyscallError>
{
    let kind = tf.arg(0);
    if kind >= SYSTEM_INFO_BOUND
    {
        return Err(SyscallError::InvalidArgument);
    }
    // Match on the raw discriminant rather than converting to the enum —
    // keeps the handler independent of any TryFrom impl.
    match crate::arch::nospec::mask_index_u64(kind, SYSTEM_INFO_BOUND)
    {
        0 =>
        // KernelVersion — packed (major << 32) | (minor << 16) | patch
        {
            Ok(syscall::KERNEL_VERSION)
        }
        1 =>
        // CpuCount
        {
            let n = crate::sched::CPU_COUNT.load(core::sync::atomic::Ordering::Relaxed);
            Ok(u64::from(n))
        }
        // Discriminants 2 and 3 are reserved (see `SystemInfoType`) and fall
        // through to the unknown-discriminant arm below.
        4 =>
        // PageSize
        {
            Ok(crate::mm::PAGE_SIZE as u64)
        }
        5 =>
        // BootProtocolVersion
        {
            Ok(u64::from(boot_protocol::BOOT_PROTOCOL_VERSION))
        }
        6 =>
        // ElapsedUs
        {
            Ok(crate::arch::current::timer::elapsed_us().unwrap_or(0))
        }
        7 =>
        // CurrentCpu — CPU index this syscall is running on.
        //
        // Safe to read without locking: `current_cpu()` reads a per-CPU
        // register (gs/tp-based) that is fixed for the duration of a
        // kernel entry, and userspace can be migrated by the scheduler
        // only on a kernel/userspace boundary anyway.
        {
            let cpu = crate::arch::current::cpu::current_cpu();
            Ok(u64::from(cpu))
        }
        8 =>
        // UserVaTop — exclusive top of the user half; fixed per architecture
        // and boot paging mode, a value the ABI already fixes (see
        // `SystemInfoType::UserVaTop`), not a kernel address.
        {
            Ok(crate::mm::user_va_top())
        }
        9 =>
        // StackHighWater — deepest use of the stack class in arg1
        // (`crate::stack_depth::high_water`).
        {
            crate::stack_depth::high_water(tf.arg(1))
        }
        10 =>
        // ThreadRetypeBytes — the debit of one Thread retype, sized at boot
        // from the boot CPU's extended-state area.
        {
            Ok(crate::sched::thread_slot::thread_slot_bytes())
        }
        11 =>
        // LiveCSpaceCount — CSpace registry ids in use, system-wide; a count
        // the ABI fixes as a diagnostic (`SystemInfoType::LiveCSpaceCount`).
        {
            Ok(u64::from(crate::cap::live_cspace_count()))
        }
        12 =>
        // InstructionCacheSyncs — instruction-fetch synchronisations since
        // boot; a count the ABI fixes as a diagnostic
        // (`SystemInfoType::InstructionCacheSyncs`).
        {
            Ok(crate::mm::icache::sync_count())
        }
        13 =>
        // SpeculationControls — the view in arg1 of the transient-execution
        // selection: its inputs and controls, facts of the CPU model and its
        // microcode, the same for every caller and carrying no kernel secret
        // (docs/cross-boundary-disclosure.md).
        {
            crate::arch::current::speculation::mitigation_info(tf.arg(1))
        }
        14 =>
        // SmtSibling — the next CPU of arg1's core, a fact of the machine's
        // topology, the same for every caller
        // (core/kernel/docs/cross-boundary-disclosure.md).
        // The index is read clamped as data past the bound check, so a
        // mispredicted refusal reads CPU 0's ring entry, never past the slab.
        {
            let count =
                u64::from(crate::sched::CPU_COUNT.load(core::sync::atomic::Ordering::Relaxed));
            let cpu = tf.arg(1);
            if cpu >= count
            {
                return Err(SyscallError::InvalidArgument);
            }
            let cpu = usize::try_from(crate::arch::nospec::mask_index_u64(cpu, count))
                .map_err(|_| SyscallError::InvalidArgument)?;
            Ok(crate::topology::sibling_after(cpu) as u64)
        }
        15 =>
        // IdleHalts — the halts of the idle thread of the CPU this syscall
        // runs on since the caller's previous IdleHalts call on it
        // (`sched::idle_halts_since_mark`); `InvalidState` when the caller
        // has made none, or made it on another CPU, which marks this CPU for
        // the next. Takes no argument and indexes nothing the caller chooses
        // (core/kernel/docs/cross-boundary-disclosure.md).
        {
            crate::sched::idle_halts_since_mark().ok_or(SyscallError::InvalidState)
        }
        16 =>
        // EndpointRetypeBytes — the debit of one Endpoint retype, sized at
        // boot from the CPU count.
        {
            Ok(crate::ipc::endpoint::retype_bytes())
        }
        #[cfg(feature = "sched-stages")]
        17 =>
        // SchedStages — a word of the stage breakdown of `schedule()` on the
        // collecting CPU, or the arm that zeroes it and collects on this CPU
        // (`sched::stages::query`); a measurement aid only the `sched-stages`
        // build answers (core/kernel/docs/cross-boundary-disclosure.md).
        {
            crate::sched::stages::query(tf.arg(1)).ok_or(SyscallError::InvalidArgument)
        }
        18..=20 =>
        // NodeCount, CpuNode, NodeDistance — facts of the machine's topology,
        // the same for every caller
        // (core/kernel/docs/cross-boundary-disclosure.md).
        {
            numa_info(kind, tf.arg(1), tf.arg(2))
        }
        21 =>
        // FairTicks — the ticks of this CPU's timer that found a fair thread
        // running here since the caller's previous FairTicks call on it
        // (`sched::fair_ticks_since_mark`); `InvalidState` when the caller
        // has made none, or made it on another CPU, which marks this CPU for
        // the next. Takes no argument and indexes nothing the caller chooses
        // (core/kernel/docs/cross-boundary-disclosure.md).
        {
            crate::sched::fair_ticks_since_mark().ok_or(SyscallError::InvalidState)
        }
        22 =>
        // LateTicks — the word arg1 names of the late-tick record of the CPU
        // this syscall runs on, through the caller's cursor there
        // (`sched::late_tick::query`); `InvalidState` on the caller's first
        // call on this CPU, which sets the cursor at its next record. The word
        // is matched by value, and the ring slot comes from the kernel-held
        // cursor masked to the ring, never from the caller
        // (core/kernel/docs/cross-boundary-disclosure.md).
        {
            crate::sched::late_tick::query(tf.arg(1))
        }
        _ => Err(SyscallError::InvalidArgument),
    }
}

/// The NUMA arms of [`sys_system_info`]: `NodeCount` (18), `CpuNode` (19)
/// of the CPU `a1`, and `NodeDistance` (20) from node `a1` to node `a2`;
/// `InvalidArgument` for a CPU or a node past its count. Each index is read
/// clamped as data inside `numa`, past its bound check.
#[cfg(not(test))]
fn numa_info(kind: u64, a1: u64, a2: u64) -> Result<u64, SyscallError>
{
    let node = |arg: u64| u32::try_from(arg).map_err(|_| SyscallError::InvalidArgument);
    let answer = match kind
    {
        18 => Some(crate::numa::node_count()),
        19 =>
        {
            let cpu = usize::try_from(a1).map_err(|_| SyscallError::InvalidArgument)?;
            crate::numa::cpu_node(cpu)
        }
        _ => crate::numa::distance(node(a1)?, node(a2)?).map(u32::from),
    };
    answer.map(u64::from).ok_or(SyscallError::InvalidArgument)
}

/// `SYS_ASPACE_QUERY` (41): translate a user virtual address in an address space.
///
/// arg0 = `AddressSpace` cap slot index (must have READ right).
/// arg1 = virtual address to translate (must be 4 KiB-aligned, user range).
///
/// Returns the mapped physical address on success.
/// Returns `InvalidAddress` if the virtual address is not mapped or
/// fails the alignment/range checks.
#[cfg(not(test))]
pub fn sys_aspace_query(tf: UserFrame) -> Result<u64, SyscallError>
{
    use crate::cap::object::AddressSpaceObject;
    use crate::cap::slot::AsRights;

    let aspace_idx = tf.arg(0);
    let virt = tf.arg(1);

    // Virtual address must be page-aligned.
    if virt & 0xFFF != 0
    {
        return Err(SyscallError::InvalidAddress);
    }

    // Virtual address must be in the user half. The walk below reads `virt`
    // clamped as data, so a path past a mispredicted refusal walks VA 0, never
    // the kernel half of the root (core/kernel/docs/capability-internals.md
    // § Speculative-Execution Hardening).
    let user_va_top = crate::mm::user_va_top();
    if virt >= user_va_top
    {
        return Err(SyscallError::InvalidAddress);
    }
    let virt = crate::arch::nospec::mask_index_u64(virt, user_va_top);

    // Resolve AddressSpace cap. READ right is required to inspect mappings.
    // SAFETY: current_tcb() returns current thread; syscall context ensures it is set.
    let tcb = unsafe { super::current_tcb() };
    if tcb.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }
    // SAFETY: tcb validated non-null above; cspace field set at thread creation.
    let caller_cspace = unsafe { (*tcb).cspace };

    // SAFETY: caller_cspace is a valid CSpace pointer; lookup_cap validates slot bounds and rights.
    let aspace_slot = unsafe { super::lookup_cap(caller_cspace, aspace_idx, AsRights::READ) }?;
    let as_ptr = {
        let obj = aspace_slot.object.ok_or(SyscallError::InvalidCapability)?;
        // SAFETY: tag confirmed AddressSpace; pointer is valid.
        let as_obj = unsafe { &*(obj.as_ptr().cast::<AddressSpaceObject>()) };
        as_obj.address_space
    };
    if as_ptr.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }

    // SAFETY: as_ptr is a valid AddressSpace, in place in its wrapper page.
    let aspace = unsafe { &*as_ptr };
    match aspace.query_page(virt)
    {
        Some((phys, _raw_pte)) => Ok(phys),
        None => Err(SyscallError::InvalidAddress),
    }
}

#[cfg(test)]
mod tests
{
    use super::SYSTEM_INFO_BOUND;
    use syscall::SystemInfoType;

    // Defect guarded: a discriminant added at or past the dispatch bound
    // without raising it would be refused, and a bound left above the
    // discriminants would let a mispredicted refusal index past the match's
    // jump table.
    #[test]
    fn system_info_bound_is_one_past_the_highest_discriminant()
    {
        let mut kinds = vec![
            SystemInfoType::KernelVersion,
            SystemInfoType::CpuCount,
            SystemInfoType::PageSize,
            SystemInfoType::BootProtocolVersion,
            SystemInfoType::ElapsedUs,
            SystemInfoType::CurrentCpu,
            SystemInfoType::UserVaTop,
            SystemInfoType::StackHighWater,
            SystemInfoType::ThreadRetypeBytes,
            SystemInfoType::LiveCSpaceCount,
            SystemInfoType::InstructionCacheSyncs,
            SystemInfoType::SpeculationControls,
            SystemInfoType::SmtSibling,
            SystemInfoType::IdleHalts,
            SystemInfoType::EndpointRetypeBytes,
            SystemInfoType::NodeCount,
            SystemInfoType::CpuNode,
            SystemInfoType::NodeDistance,
            SystemInfoType::FairTicks,
            SystemInfoType::LateTicks,
        ];
        if cfg!(feature = "sched-stages")
        {
            kinds.push(SystemInfoType::SchedStages);
        }
        let max = kinds.iter().map(|&k| k as u64).max();
        assert!(kinds.iter().all(|&k| (k as u64) < SYSTEM_INFO_BOUND));
        assert_eq!(max.map(|m| m + 1), Some(SYSTEM_INFO_BOUND));
    }
}
