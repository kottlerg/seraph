// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/init/src/service.rs

//! Service creation helpers for init.
//!
//! Creates suspended child processes via procmgr IPC (`CREATE_PROCESS` /
//! `CREATE_FROM_FILE`), installs init's seed namespace cap on each child
//! via `CONFIGURE_NAMESPACE`, starts them, then serves their bootstrap
//! requests on init's bootstrap endpoint to deliver their per-service
//! capability set.

use crate::BootChild;
use crate::log_levels::{ArgvEnv, SpawnEnv};
use crate::logging::{log, log_parts};
use crate::{module_name, walk};
use init_log_levels::Service;
use init_protocol::{CapType, InitInfo};
use ipc::stream_labels::{LEVEL_EMERGENCY, LEVEL_ERROR, LEVEL_INFO, LEVEL_WARN};
use ipc::{IpcMessage, procmgr_errors, procmgr_labels, svcmgr_labels};
use svcmgr_endowment::{SubstrateObserver, encode_substrate};

/// The cap through which svcmgr observes a substrate service's address space,
/// as init holds it.
#[derive(Default, Clone, Copy)]
pub enum Observer
{
    /// None: svcmgr observes the main thread only.
    #[default]
    None,
    /// init's cap on the address space of a service it created by raw
    /// syscalls (memmgr, procmgr); svcmgr is endowed a `Control`-only
    /// derivation of it.
    AddressSpace(u64),
    /// The procmgr process handle of a service init had procmgr create
    /// (devmgr, vfsd), moved to svcmgr, which binds its observer through
    /// procmgr (`procmgr_labels::BIND_DEATH_OBSERVER`).
    ProcessHandle(u64),
}

/// The caps init hands svcmgr for one substrate service in its `SUBSTRATE`
/// round: its main thread cap and its address-space [`Observer`].
#[derive(Default, Clone, Copy)]
pub struct SubstrateCaps
{
    /// The service's main thread cap; zero when init could not capture it,
    /// and the service's round is then skipped.
    pub thread: u64,
    pub observer: Observer,
}

/// The substrate caps init collects across Phases 1-3 to hand svcmgr in the
/// handover endowment (one `SUBSTRATE` round each).
///
/// Field order matches reconciliation order in the boot log, not
/// spawn order. memmgr / procmgr come from
/// [`crate::bootstrap::MemmgrBootstrap`] /
/// [`crate::bootstrap::ProcmgrBootstrap`]; the rest come
/// from the matching spawn-helper return values.
#[derive(Default, Clone, Copy)]
pub struct ServiceThreadCaps
{
    pub memmgr: SubstrateCaps,
    pub procmgr: SubstrateCaps,
    pub devmgr: SubstrateCaps,
    pub vfsd: SubstrateCaps,
}

// ── Helpers ─────────────────────────────────────────────────────────────────

/// Create the boot module `module` (its Memory cap, its length in bytes and
/// its bundle entry name, the name it is signed under) with `CREATE_PROCESS`,
/// with creator endpoint `creator`, the label carrying `flags`, and
/// `argv_env` when present (`CREATE_ARGV_ENV`: the header in data words
/// `1..5`, the cap after the creator), which is released once procmgr has
/// copied it. Returns the child's process handle and thread cap; `None`,
/// logged under the module's name, when the request cannot be built, the
/// call fails, or procmgr refuses it.
#[expect(
    clippy::large_stack_frames,
    reason = "the builder, the built `IpcMessage` and the reply (568 B each); on init's 16 KiB \
              stack"
)]
fn create_from_module(
    procmgr_ep: u64,
    flags: u64,
    module: (u64, u64, &[u8]),
    creator: u64,
    argv_env: Option<ArgvEnv>,
    ipc_buf: *mut u64,
) -> Option<(u64, u64)>
{
    let (module, len, name) = module;
    let failed =
        |what: &str| log_parts(LEVEL_ERROR, &[name, b": CREATE_PROCESS ", what.as_bytes()]);
    let label = procmgr_labels::CREATE_PROCESS
        | flags
        | argv_env
            .as_ref()
            .map_or(0, |_| procmgr_labels::CREATE_ARGV_ENV);
    let mut builder = IpcMessage::builder(label)
        .word(0, len)
        .cap(module)
        .cap(creator);
    if let Some(env) = &argv_env
    {
        builder = builder
            .words(procmgr_labels::CREATE_FIRST_WORD, &env.header)
            .cap(env.cap);
    }
    let msg =
        procmgr_labels::with_create_name(builder, label, name).map(ipc::IpcMessageBuilder::build);
    // SAFETY: ipc_buf is the registered IPC buffer.
    let call = msg.map(|msg| unsafe { ipc::ipc_call(procmgr_ep, &msg, ipc_buf) });
    if let Some(env) = argv_env
    {
        env.release();
    }
    let reply = match call
    {
        None =>
        {
            failed("request not built");
            return None;
        }
        Some(Err(_)) =>
        {
            failed("ipc_call failed");
            return None;
        }
        Some(Ok(reply)) => reply,
    };
    match (reply.label, reply.caps())
    {
        (procmgr_errors::SUCCESS, &[process_handle, thread_cap, ..]) =>
        {
            Some((process_handle, thread_cap))
        }
        (procmgr_errors::SUCCESS, _) =>
        {
            failed("reply missing caps");
            None
        }
        (procmgr_errors::SIGNATURE_REFUSED, _) =>
        {
            failed("refused, signature not verified");
            None
        }
        _ =>
        {
            failed("failed");
            None
        }
    }
}

/// The size in bytes of the boot module `module_memory_cap` (its
/// descriptor's `aux1`): the signed object's length, which the cap,
/// covering whole pages, does not give.
fn module_len(info: &InitInfo, module_memory_cap: u64) -> Option<u64>
{
    crate::bootstrap::descriptor_for(info, module_memory_cap).map(|d| d.aux1)
}

fn derive_badged_creator(bootstrap_ep: u64) -> Option<(u64, u64)>
{
    let badge = crate::bootstrap::mint_bootstrap_badge()?;
    let badged = syscall::cap_derive_badge(bootstrap_ep, syscall::RIGHTS_EP_SEND, badge).ok()?;
    Some((badged, badge))
}

/// Issue `procmgr_labels::CONFIGURE_NAMESPACE` on a freshly-created
/// (suspended) child, handing it a universal `cap_copy` of
/// `system_root_cap` at full rights plus the optional `cwd`.
///
/// `cwd`, when `Some`, walks `(path, rights)` from `system_root_cap`
/// and delivers the resulting directory cap as `caps[1]` so the
/// child's `current_dir_cap` is non-zero from the first instruction.
///
/// Per-service subtree attenuation lives in svcmgr (parsed from each
/// `/system/config/svcmgr/services/<name>.svc`'s `namespace =` line); init
/// hands its sole namespace consumer — svcmgr — the universal root.
///
/// On any failure the partial child is destroyed (`DESTROY_PROCESS`
/// on `process_handle`, then `cap_delete`) so a false return tells
/// callers the handle is no longer usable. Callers holding additional
/// caps from the same CREATE reply (e.g. a separate thread cap)
/// remain responsible for releasing those.
#[expect(
    clippy::large_stack_frames,
    reason = "the builder, `ns_msg` and `reply` `IpcMessage`s (568 B each); on init's 16 KiB stack"
)]
fn configure_child_namespace(
    process_handle: u64,
    system_root_cap: u64,
    init_self_cspace: u64,
    cwd: Option<(&[u8], u64)>,
    ipc_buf: *mut u64,
) -> bool
{
    let Ok(ns_cap) = syscall::cap_copy(system_root_cap, init_self_cspace, syscall::RIGHTS_EP_SEND)
    else
    {
        log(
            LEVEL_ERROR,
            "phase 3: cap_copy of system root for child failed",
        );
        destroy_partial_child(process_handle, ipc_buf);
        return false;
    };

    let cwd_cap = if let Some((path, rights)) = cwd
    {
        // SAFETY: `ipc_buf` is init's main-thread IPC buffer (`INIT_IPC_BUFFER_VA`,
        // registered in `run`), passed down unchanged.
        let Ok(c) = (unsafe { walk::walk_to_dir(system_root_cap, path, rights, 0, ipc_buf) })
        else
        {
            log(LEVEL_ERROR, "phase 3: cwd walk for child failed");
            let _ = syscall::cap_delete(ns_cap);
            destroy_partial_child(process_handle, ipc_buf);
            return false;
        };
        c
    }
    else
    {
        0
    };

    let mut builder = IpcMessage::builder(procmgr_labels::CONFIGURE_NAMESPACE).cap(ns_cap);
    if cwd_cap != 0
    {
        builder = builder.cap(cwd_cap);
    }
    let ns_msg = builder.build();
    // SAFETY: ipc_buf is the registered IPC buffer.
    let reply = unsafe { ipc::ipc_call(process_handle, &ns_msg, ipc_buf) };
    // The kernel transferred the caps on the IPC; release init's
    // source slots unconditionally.
    let _ = syscall::cap_delete(ns_cap);
    if cwd_cap != 0
    {
        let _ = syscall::cap_delete(cwd_cap);
    }
    match reply
    {
        Ok(r) if r.label == 0 => true,
        _ =>
        {
            log(LEVEL_ERROR, "phase 3: CONFIGURE_NAMESPACE failed");
            destroy_partial_child(process_handle, ipc_buf);
            false
        }
    }
}

/// Tear down a partially-created child: send `DESTROY_PROCESS` over its
/// badged handle and release init's procmgr-side slot. Used by every
/// helper that reaches a failure between procmgr's CREATE and START.
fn destroy_partial_child(process_handle: u64, ipc_buf: *mut u64)
{
    let destroy_msg = IpcMessage::new(procmgr_labels::DESTROY_PROCESS);
    // SAFETY: ipc_buf is the registered IPC buffer.
    let _ = unsafe { ipc::ipc_call(process_handle, &destroy_msg, ipc_buf) };
    let _ = syscall::cap_delete(process_handle);
}

/// Delete each non-zero cap of `caps`: copies derived for a child's
/// bootstrap round that the round did not deliver.
fn delete_undelivered(caps: &[u64])
{
    for &cap in caps.iter().filter(|&&cap| cap != 0)
    {
        let _ = syscall::cap_delete(cap);
    }
}

/// Start a process by calling `START_PROCESS` on its badged process handle.
fn start_process(process_handle: u64, ipc_buf: *mut u64, ok_msg: &str, fail_msg: &str) -> bool
{
    let msg = IpcMessage::new(procmgr_labels::START_PROCESS);
    // SAFETY: ipc_buf is caller's registered IPC buffer.
    match unsafe { ipc::ipc_call(process_handle, &msg, ipc_buf) }
    {
        Ok(reply) if reply.label == 0 =>
        {
            log(LEVEL_INFO, ok_msg);
            true
        }
        _ =>
        {
            log(LEVEL_ERROR, fail_msg);
            false
        }
    }
}

/// Serve `child` one bootstrap round ([`crate::serve_child`], which halts
/// init on the child's death). Logs `context` and returns `false` when the
/// round fails with the child alive; [`serve_checked`] keeps the error code.
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "`done` is the round's done flag, which the reply encodes for the child"
)]
fn serve(
    bootstrap_ep: u64,
    child: &BootChild,
    ipc_buf: *mut u64,
    done: bool,
    caps: &[u64],
    data: &[u64],
    context: &str,
) -> bool
{
    serve_checked(bootstrap_ep, child, ipc_buf, done, caps, data, context).is_ok()
}

/// [`serve`], returning the round's error code
/// (`bootstrap_errors::NO_CHILD` when another child's request was received
/// and refused, so the named child's request is still pending;
/// `bootstrap_errors::INVALID` otherwise, including a failed reply that has
/// already woken the child with an error).
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "`done` is the round's done flag, which the reply encodes for the child"
)]
fn serve_checked(
    bootstrap_ep: u64,
    child: &BootChild,
    ipc_buf: *mut u64,
    done: bool,
    caps: &[u64],
    data: &[u64],
    context: &str,
) -> Result<(), u64>
{
    // SAFETY: ipc_buf is caller's registered IPC buffer.
    unsafe { crate::serve_child(bootstrap_ep, child, ipc_buf, done, caps, data) }
        .inspect_err(|_| log(LEVEL_ERROR, context))
}

// ── Hardware cap partitioning for devmgr ────────────────────────────────────

/// Collected hardware caps: init forwards raw firmware + MMIO surfaces
/// to devmgr. Parsing (MCFG / DTB → ECAM, FADT → `PM1a`) lives in devmgr.
/// The MMIO aperture caps and the ACPI reclaimable-region caps are not
/// collected here: they are streamed to devmgr straight from the `InitInfo`
/// descriptors ([`aperture_caps`], [`acpi_region_caps`]), however many the
/// kernel minted.
struct HwCaps
{
    /// Root `Interrupt` range cap. Zero if the kernel did not mint one.
    irq_range_slot: u64,
    /// RO Memory cap covering the ACPI RSDP page. Zero if none.
    rsdp_slot: u64,
    rsdp_page_base: u64,
    /// RO Memory cap covering the DTB blob. Zero if none.
    dtb_slot: u64,
    dtb_page_base: u64,
    dtb_size: u64,
}

impl HwCaps
{
    const fn new() -> Self
    {
        Self {
            irq_range_slot: 0,
            rsdp_slot: 0,
            rsdp_page_base: 0,
            dtb_slot: 0,
            dtb_page_base: 0,
            dtb_size: 0,
        }
    }
}

fn collect_hw_caps(info: &InitInfo) -> HwCaps
{
    let mut hw = HwCaps::new();

    // Named slots from InitInfo (protocol v5).
    hw.irq_range_slot = info.irq_range_cap;
    hw.rsdp_slot = info.acpi_rsdp_memory_cap;
    hw.dtb_slot = info.dtb_memory_cap;

    // Walk the descriptor array once: RSDP / DTB base + size come from their
    // descriptors.
    for d in crate::descriptors(info)
    {
        match d.cap_type
        {
            CapType::Memory if d.slot == hw.rsdp_slot && hw.rsdp_slot != 0 =>
            {
                hw.rsdp_page_base = d.aux0;
            }
            CapType::Memory if d.slot == hw.dtb_slot && hw.dtb_slot != 0 =>
            {
                hw.dtb_page_base = d.aux0;
                hw.dtb_size = d.aux1;
            }
            CapType::Memory
            | CapType::Interrupt
            | CapType::Mmio
            | CapType::IoPort
            | CapType::SchedControl
            | CapType::SbiControl
            | CapType::EntropyControl
            | CapType::KernelLog
            | CapType::PmuControl =>
            {}
        }
    }

    hw
}

/// The MMIO aperture caps the kernel minted, as `(slot, base, size)`: one per
/// `Mmio` descriptor, whose aux0/aux1 carry the aperture, with no bound of
/// init's own.
fn aperture_caps(info: &InitInfo) -> impl Iterator<Item = (u64, u64, u64)> + '_
{
    crate::descriptors(info)
        .iter()
        .filter(|d| d.cap_type == CapType::Mmio)
        .map(|d| (d.slot, d.aux0, d.aux1))
}

/// The ACPI reclaimable-region Memory caps the kernel minted, as
/// `(slot, base, size)`: they occupy the contiguous slot range
/// `[acpi_region_memory_base, + acpi_region_memory_count)`, and their
/// descriptors' aux0/aux1 carry the region. One per region the boot memory
/// map reports, with no bound of init's own.
fn acpi_region_caps(info: &InitInfo) -> impl Iterator<Item = (u64, u64, u64)> + '_
{
    let start = info.acpi_region_memory_base;
    let end = start.saturating_add(info.acpi_region_memory_count);
    crate::descriptors(info)
        .iter()
        .filter(move |d| d.cap_type == CapType::Memory && d.slot >= start && d.slot < end)
        .map(|d| (d.slot, d.aux0, d.aux1))
}

/// The `(base, size)` of every extent of RAM memmgr pools, now or once init's
/// reap donates it: every Memory cap init holds but the firmware-table ones
/// (the RSDP page, the DTB, the ACPI reclaimable regions) and the
/// persistent-store region, which no one pools.
/// The descriptors give the usable-RAM caps (the bootstrap arenas and every
/// run init splits are carved from them), the boot modules, and the
/// bootloader and bundle reclaim ranges; init's segment, stack, and `InitInfo`
/// caps have no descriptor, so their extents are read from the kernel. An
/// extent init cannot read is given as the whole address space, so devmgr
/// refuses every device with a firmware-reserved range rather than miss
/// pooled memory (docs/device-management.md § IOMMU Discovery and
/// Programming).
fn pooled_extents(info: &InitInfo) -> impl Iterator<Item = (u64, u64)> + '_
{
    let acpi_lo = info.acpi_region_memory_base;
    let acpi_hi = acpi_lo.saturating_add(info.acpi_region_memory_count);
    let described = crate::descriptors(info)
        .iter()
        .filter(move |d| {
            d.cap_type == CapType::Memory
                && !(info.acpi_rsdp_memory_cap != 0 && d.slot == info.acpi_rsdp_memory_cap)
                && !(info.dtb_memory_cap != 0 && d.slot == info.dtb_memory_cap)
                && !(info.pstore_memory_cap != 0 && d.slot == info.pstore_memory_cap)
                && !(d.slot >= acpi_lo && d.slot < acpi_hi)
        })
        .map(|d| (d.aux0, d.aux1));
    let own = [
        (info.segment_memory_base, info.segment_memory_count),
        (info.init_stack_memory_base, info.init_stack_memory_count),
        (info.init_info_memory_base, info.init_info_memory_count),
    ]
    .into_iter()
    .flat_map(|(base, count)| base..base.saturating_add(count))
    .map(|slot| {
        if let (Ok(base), Ok(size)) = (
            syscall::cap_info(slot, syscall::CAP_INFO_MEMORY_PHYS_BASE),
            syscall::cap_info(slot, syscall::CAP_INFO_MEMORY_SIZE),
        )
        {
            (base, size)
        }
        else
        {
            log(
                LEVEL_WARN,
                "devmgr: an extent of init's own memory unread, sent as all memory",
            );
            (0, u64::MAX)
        }
    });
    described.chain(own)
}

/// Pairs one `kind::RAM_EXTENT` round carries: every data word after the kind
/// and the count.
const EXTENTS_PER_ROUND: usize = (syscall_abi::MSG_DATA_WORDS_MAX - 2) / 2;

/// Serve devmgr the cap-less `kind::RAM_EXTENT` rounds for `extents`,
/// [`EXTENTS_PER_ROUND`] `(base, size)` pairs per round. Returns `false`,
/// after logging, when a round fails.
fn serve_extent_rounds(
    bootstrap_ep: u64,
    child: &BootChild,
    ipc_buf: *mut u64,
    extents: impl IntoIterator<Item = (u64, u64)>,
) -> bool
{
    let mut extents = extents.into_iter().peekable();
    while extents.peek().is_some()
    {
        let mut data = [0u64; 2 + EXTENTS_PER_ROUND * 2];
        let [kind_word, count_word, pairs @ ..] = &mut data;
        let mut n = 0usize;
        for ((base, size), pair) in extents
            .by_ref()
            .take(EXTENTS_PER_ROUND)
            .zip(pairs.as_chunks_mut::<2>().0.iter_mut())
        {
            let [base_word, size_word] = pair;
            *base_word = base;
            *size_word = size;
            // At most `EXTENTS_PER_ROUND` pairs are taken.
            n = n.saturating_add(1);
        }
        *kind_word = kind::RAM_EXTENT;
        *count_word = n as u64;
        if !serve(
            bootstrap_ep,
            child,
            ipc_buf,
            false,
            &[],
            // `n` is at most `EXTENTS_PER_ROUND`, so the range is within `data`.
            data.get(..n.saturating_mul(2).saturating_add(2))
                .unwrap_or_default(),
            "devmgr: bootstrap RAM extent round failed",
        )
        {
            return false;
        }
    }
    true
}

/// The boot modules init uses itself or hands to the service it starts them
/// through, never forwarded to devmgr: the bootstrap services, the root
/// filesystem driver, init's log-level configuration, and the trust store,
/// which procmgr alone receives.
const BOOTSTRAP_MODULES: [&[u8]; 7] = [
    module_name::PROCMGR,
    module_name::MEMMGR,
    module_name::DEVMGR,
    module_name::VFSD,
    module_name::FATFS,
    crate::log_levels::MODULE_NAME,
    boot_protocol::TRUST_STORE_MODULE,
];

/// Data words one module's name takes in a `kind::MODULE` round: its
/// `INIT_MODULE_NAME_LEN` bytes, NUL-padded, packed little-endian. devmgr's
/// `caps.rs` reads the same layout.
const MODULE_NAME_WORDS: usize = init_protocol::INIT_MODULE_NAME_LEN / 8;

/// Module caps one `kind::MODULE` round carries: as many as the round's data
/// words hold a size and a name for, after the kind and the count, at most
/// `MSG_CAP_SLOTS_MAX`. One, since a name takes 32 words.
const MODULES_PER_ROUND: usize = {
    let fit = (syscall_abi::MSG_DATA_WORDS_MAX - 2) / (1 + MODULE_NAME_WORDS);
    if fit < syscall_abi::MSG_CAP_SLOTS_MAX
    {
        fit
    }
    else
    {
        syscall_abi::MSG_CAP_SLOTS_MAX
    }
};

// A round carries at least one module, or the modules are never served.
const _: () = assert!(MODULES_PER_ROUND >= 1);

/// Serve devmgr a copy of every boot module outside [`BOOTSTRAP_MODULES`],
/// untagged, in `kind::MODULE` rounds of up to [`MODULES_PER_ROUND`] caps:
/// the driver modules and the platform description tables, which devmgr
/// tells apart by their content. Each round's data words carry each module's
/// size in bytes, from its `CapDescriptor`: the cap covers whole pages, and
/// the bytes past the module's end are not the module's; then each module's
/// name, its install path, [`MODULE_NAME_WORDS`] words, under which devmgr
/// has procmgr verify the drivers it creates from it. A module whose
/// copy cannot be derived, or whose descriptor is missing, is skipped,
/// logged, as `serve_region_rounds` skips a region: returning would leave
/// devmgr blocked in `request_round` without the terminal round. Returns
/// `false`, after logging, when a round fails.
fn serve_module_rounds(
    info: &InitInfo,
    bootstrap_ep: u64,
    child: &BootChild,
    ipc_buf: *mut u64,
) -> bool
{
    let mut forwarded = crate::module_names(info).iter().filter(|entry| {
        let name = init_protocol::module_name_str(&entry.name);
        !BOOTSTRAP_MODULES.contains(&name)
    });
    loop
    {
        let mut caps = [0u64; MODULES_PER_ROUND];
        let mut data = [0u64; 2 + MODULES_PER_ROUND];
        let mut names = [0u64; MODULE_NAME_WORDS * MODULES_PER_ROUND];
        let [kind_word, count_word, sizes @ ..] = &mut data;
        let mut n = 0usize;
        for entry in forwarded.by_ref()
        {
            let Some(bytes) = crate::descriptors(info)
                .iter()
                .find(|d| d.slot == entry.slot)
                .map(|d| d.aux1)
            else
            {
                log(
                    LEVEL_WARN,
                    "devmgr: boot module without a descriptor skipped",
                );
                continue;
            };
            let Ok(copy) = syscall::cap_derive(entry.slot, MODULE_COPY_RIGHTS)
            else
            {
                log(LEVEL_WARN, "devmgr: boot module cap derive failed");
                continue;
            };
            // The loop breaks once `n` reaches `MODULES_PER_ROUND`, so both slots exist.
            let (Some(cap_slot), Some(size_word)) = (caps.get_mut(n), sizes.get_mut(n))
            else
            {
                let _ = syscall::cap_delete(copy);
                break;
            };
            *cap_slot = copy;
            *size_word = bytes;
            let name_words = names
                .as_chunks_mut::<MODULE_NAME_WORDS>()
                .0
                .get_mut(n)
                .map_or(&mut [][..], |words| &mut words[..]);
            for (word, chunk) in name_words.iter_mut().zip(entry.name.as_chunks::<8>().0)
            {
                *word = u64::from_le_bytes(*chunk);
            }
            // `n` indexed a slot of `caps`, so it is below `MODULES_PER_ROUND`.
            n = n.saturating_add(1);
            if n == MODULES_PER_ROUND
            {
                break;
            }
        }
        if n == 0
        {
            return true;
        }
        *kind_word = kind::MODULE;
        *count_word = n as u64;
        // The round: the kind, the count and the `n` sizes, then the `n`
        // names.
        let mut round = [0u64; 2 + MODULES_PER_ROUND * (1 + MODULE_NAME_WORDS)];
        let sizes_end = n.saturating_add(2);
        let name_words = n.saturating_mul(MODULE_NAME_WORDS);
        let words = data
            .iter()
            .take(sizes_end)
            .chain(names.iter().take(name_words));
        for (dst, &src) in round.iter_mut().zip(words)
        {
            *dst = src;
        }
        if !serve(
            bootstrap_ep,
            child,
            ipc_buf,
            false,
            // `n` is at most `MODULES_PER_ROUND`, so both ranges are in bounds.
            caps.get(..n).unwrap_or_default(),
            // `n` is at most `MODULES_PER_ROUND`, so the range is in bounds.
            round
                .get(..sizes_end.saturating_add(name_words))
                .unwrap_or_default(),
            "devmgr: bootstrap module round failed",
        )
        {
            return false;
        }
    }
}

// ── devmgr creation ──────────────────────────────────────────────────────────

/// Round-kind discriminator for post-R1 bootstrap rounds (devmgr side).
/// Matches `devmgr/src/caps.rs::BootstrapKind`.
mod kind
{
    pub const MODULE: u64 = 1;
    pub const APERTURE: u64 = 2;
    pub const ACPI_REGION: u64 = 3;
    pub const SVCMGR_BUNDLE: u64 = 4;
    pub const FRAMEBUFFER_INFO: u64 = 5;
    pub const RAM_EXTENT: u64 = 6;
}

/// Presence-bitmap bits on R1's `data[0]`. Tells devmgr which optional
/// caps (in order after `registry_ep`) are present in the cap list.
mod present
{
    pub const IRQ_RANGE: u64 = 1 << 0;
    pub const RSDP: u64 = 1 << 1;
    pub const DTB: u64 = 1 << 2;
}

/// Serve devmgr the `round_kind` rounds (`kind::APERTURE` or `kind::ACPI_REGION`) for
/// `regions`, four `(slot, base, size)` entries per round. A region whose cap
/// derive fails is left out of its round (cap and `(base, size)` pair alike):
/// the kernel refuses a reply carrying a Null cap slot, so a zero handle would
/// fail the whole round. Returns `false`, after logging `context`, when a
/// round fails.
fn serve_region_rounds(
    bootstrap_ep: u64,
    child: &BootChild,
    ipc_buf: *mut u64,
    round_kind: u64,
    regions: impl IntoIterator<Item = (u64, u64, u64)>,
    context: &str,
) -> bool
{
    let mut regions = regions.into_iter().peekable();
    while regions.peek().is_some()
    {
        let mut caps = [0u64; 4];
        let mut data = [0u64; 2 + 4 * 2];
        let [kind_word, count_word, pairs @ ..] = &mut data;
        let mut cap_slots = caps.iter_mut();
        let mut pair_slots = pairs.as_chunks_mut::<2>().0.iter_mut();
        let mut n = 0usize;
        for (slot, base, size) in regions.by_ref().take(4)
        {
            let Ok(c) = syscall::cap_derive(slot, syscall::RIGHTS_ALL)
            else
            {
                log(LEVEL_WARN, "devmgr: region cap derive failed");
                continue;
            };
            // At most four regions are taken, matching the four cap and pair slots.
            if let (Some(cap_slot), Some([base_word, size_word])) =
                (cap_slots.next(), pair_slots.next())
            {
                *cap_slot = c;
                *base_word = base;
                *size_word = size;
                n = n.saturating_add(1);
            }
            else
            {
                let _ = syscall::cap_delete(c);
            }
        }
        *kind_word = round_kind;
        *count_word = n as u64;
        if !serve(
            bootstrap_ep,
            child,
            ipc_buf,
            false,
            // `n` is at most four, so both ranges are in bounds.
            caps.get(..n).unwrap_or_default(),
            data.get(..n.saturating_mul(2).saturating_add(2))
                .unwrap_or_default(),
            context,
        )
        {
            return false;
        }
    }
    true
}

/// Create devmgr via procmgr and serve its bootstrap (raw firmware caps).
///
/// The bootstrap protocol is:
///
/// * Round 1 (variable, 1 to 4 caps, 4 data words)
///   - caps: `registry_ep`, then those of `irq_range`, `rsdp_memory` and
///     `dtb_memory` that are present, in that order (an absent one is left
///     off, not sent as a zero slot)
///   - data: `[presence bitmap (bit 0 IRQ, 1 RSDP, 2 DTB), rsdp_page_base,
///     dtb_page_base, dtb_size]`
/// * Round 2+ (variable, ≤4 caps, up to `MSG_DATA_WORDS_MAX` data words)
///   - `data[0]` = round kind (`APERTURE` / `ACPI_REGION` / `RAM_EXTENT` /
///     `MODULE`)
///   - `data[1]` = count of caps in this round (of `(base, size)` pairs in a
///     cap-less `RAM_EXTENT` round)
///   - `data[2..]` = kind-specific payload:
///       - aperture / ACPI: `(base, size)` pairs per cap
///       - RAM extent: `(base, size)` pairs, one per extent memmgr pools
///       - module: each module's size in bytes, one word per cap, then
///         each module's install-path name in `MODULE_NAME_WORDS` words
///         (little-endian, NUL-padded), in the caps' order; at most
///         `MODULES_PER_ROUND` caps a round, each one boot module, untagged
///   - terminal round has `done = true`.
///
/// The bootstrap layout mirrors `devmgr/src/caps.rs::bootstrap_caps`.
#[expect(
    clippy::too_many_lines,
    reason = "devmgr's spawn and bootstrap round are one ordered sequence whose cap derivations \
              each later step consumes; splitting it would only thread those slots through helpers"
)]
pub fn create_devmgr_with_caps(
    info: &InitInfo,
    procmgr_ep: u64,
    bootstrap_ep: u64,
    registry_ep: u64,
    svcmgr_service_ep: u64,
    spawn_env: &SpawnEnv,
    ipc_buf: *mut u64,
) -> Option<SubstrateCaps>
{
    let devmgr_memory_cap = crate::find_module_by_name(info, module_name::DEVMGR)?;
    let devmgr_len = module_len(info, devmgr_memory_cap)?;
    let devmgr_module_copy = module_spawn_copy(devmgr_memory_cap)?;

    let (badged_creator, child_badge) = derive_badged_creator(bootstrap_ep)?;
    // SAFETY: `info.aspace_cap` is init's own address space, whose scratch
    // span at TEMP_MAP_BASE is unmapped once the memmgr bootstrap is done.
    let argv_env = unsafe { spawn_env.argv_env(Service::Devmgr, info.aspace_cap) };

    // caps: [module, creator, argv_env?]. No stdio pipes — devmgr reaches the
    // system log via the discovery cap procmgr installs in ProcessInfo.
    // Band ceiling deliberately above devmgr's own level so it can place
    // the drivers it spawns at the boot/aux driver levels. Phys-class
    // (`CREATE_PHYS_ACCESS`): devmgr reads the physical bases of the frames
    // it maps for unconfined devices, and spawns the IOMMU driver phys-class
    // (docs/device-management.md § DMA Authorisation). A fatal service
    // (`CREATE_FATAL`): procmgr keeps it a place among the requests that wait
    // on servers their senders chose.
    let (process_handle, thread_cap) = create_from_module(
        procmgr_ep,
        procmgr_labels::CREATE_PHYS_ACCESS
            | procmgr_labels::CREATE_FATAL
            | procmgr_labels::create_sched_bits(
                ipc::sched_policy::DEVMGR_PRIORITY,
                ipc::sched_policy::DEVMGR_BAND_MAX,
            ),
        (devmgr_module_copy, devmgr_len, module_name::DEVMGR),
        badged_creator,
        argv_env,
        ipc_buf,
    )?;
    let child = BootChild {
        name: b"devmgr",
        badge: child_badge,
        thread: thread_cap,
    };

    let hw = collect_hw_caps(info);

    // log + procmgr are auto-delivered via ProcessInfo; only the devmgr-
    // specific caps traverse this bootstrap protocol.
    let _ = procmgr_ep;
    let Ok(registry_copy) = syscall::cap_derive(registry_ep, syscall::RIGHTS_ALL)
    else
    {
        log(LEVEL_ERROR, "devmgr: registry cap derive failed");
        destroy_partial_child(process_handle, ipc_buf);
        return None;
    };

    // Derive sendable copies of the firmware-authority caps. Zero slots
    // stay zero (devmgr handles the absence).
    let irq_copy = if hw.irq_range_slot != 0
    {
        syscall::cap_derive(hw.irq_range_slot, syscall::RIGHTS_ALL).unwrap_or(0)
    }
    else
    {
        0
    };
    let rsdp_copy = if hw.rsdp_slot != 0
    {
        syscall::cap_derive(hw.rsdp_slot, syscall::RIGHTS_ALL).unwrap_or(0)
    }
    else
    {
        0
    };
    let dtb_copy = if hw.dtb_slot != 0
    {
        syscall::cap_derive(hw.dtb_slot, syscall::RIGHTS_ALL).unwrap_or(0)
    }
    else
    {
        0
    };

    // No stdio caps wired: devmgr reaches the system log via the
    // discovery cap procmgr installs in `ProcessInfo`.

    // Until round 1 delivers them the copies are init's, and a failure before
    // then deletes them: the registry copy carries the Receive right, which
    // would keep a call on devmgr's registry waiting instead of failing with
    // `NoReceiver` (`crate::keep_send_rights`).
    let round1_copies = [registry_copy, irq_copy, rsdp_copy, dtb_copy];

    // START_PROCESS.
    if !start_process(
        process_handle,
        ipc_buf,
        "devmgr started",
        "devmgr: START_PROCESS failed",
    )
    {
        delete_undelivered(&round1_copies);
        destroy_partial_child(process_handle, ipc_buf);
        return None;
    }

    // Round 1: [registry, ...present(irq,rsdp,dtb)].
    // data[0] = presence bitmap; data[1]=rsdp_base, data[2]=dtb_base,
    // data[3]=dtb_size (always written; bitmap indicates validity).
    let mut r1_caps = [registry_copy, 0, 0, 0];
    let mut r1_cap_count: usize = 1;
    let mut presence: u64 = 0;
    if irq_copy != 0
    {
        presence |= present::IRQ_RANGE;
        if let Some(slot) = r1_caps.get_mut(r1_cap_count)
        {
            *slot = irq_copy;
            // `r1_cap_count` indexed a slot, so it is below the array length.
            r1_cap_count = r1_cap_count.saturating_add(1);
        }
    }
    if rsdp_copy != 0
    {
        presence |= present::RSDP;
        if let Some(slot) = r1_caps.get_mut(r1_cap_count)
        {
            *slot = rsdp_copy;
            // `r1_cap_count` indexed a slot, so it is below the array length.
            r1_cap_count = r1_cap_count.saturating_add(1);
        }
    }
    if dtb_copy != 0
    {
        presence |= present::DTB;
        if let Some(slot) = r1_caps.get_mut(r1_cap_count)
        {
            *slot = dtb_copy;
            // `r1_cap_count` indexed a slot, so it is below the array length.
            r1_cap_count = r1_cap_count.saturating_add(1);
        }
    }
    if !serve(
        bootstrap_ep,
        &child,
        ipc_buf,
        false,
        // At most three optional caps follow the registry cap, so the count is at most four.
        r1_caps.get(..r1_cap_count).unwrap_or_default(),
        &[presence, hw.rsdp_page_base, hw.dtb_page_base, hw.dtb_size],
        "devmgr: bootstrap round 1 failed",
    )
    {
        // A failed round moves none of its caps.
        delete_undelivered(&round1_copies);
        return None;
    }

    // SVCMGR_BUNDLE is unconditionally the terminal round; every prior
    // round therefore sets `done=false` regardless of what follows.

    // ── Aperture and ACPI region rounds ─────────────────────────────────
    if !serve_region_rounds(
        bootstrap_ep,
        &child,
        ipc_buf,
        kind::APERTURE,
        aperture_caps(info),
        "devmgr: bootstrap aperture round failed",
    ) || !serve_region_rounds(
        bootstrap_ep,
        &child,
        ipc_buf,
        kind::ACPI_REGION,
        acpi_region_caps(info),
        "devmgr: bootstrap ACPI region round failed",
    ) || !serve_extent_rounds(bootstrap_ep, &child, ipc_buf, pooled_extents(info))
    {
        return None;
    }

    // ── Module rounds (every boot module outside the bootstrap set) ─────
    if !serve_module_rounds(info, bootstrap_ep, &child, ipc_buf)
    {
        return None;
    }

    // ── Framebuffer-info round ──────────────────────────────────────────
    //
    // Always emitted; `physical_base == 0` tells devmgr to skip the
    // framebuffer driver spawn (headless boot, e.g. QEMU with
    // `-display none`). The geometry's authoritative source is GOP,
    // which dies at `ExitBootServices`; the bootloader captured it into
    // `BootInfo.framebuffer` and the kernel forwarded it through
    // `InitInfo.framebuffer`.
    {
        let fb = info.framebuffer;
        let wh = u64::from(fb.width) | (u64::from(fb.height) << 32);
        let pf_disc = fb.pixel_format as u32;
        let sf = u64::from(fb.stride) | (u64::from(pf_disc) << 32);
        if !serve(
            bootstrap_ep,
            &child,
            ipc_buf,
            false,
            &[],
            &[kind::FRAMEBUFFER_INFO, fb.physical_base, wh, sf],
            "devmgr: bootstrap framebuffer-info round failed",
        )
        {
            return None;
        }
    }

    // ── Terminal SVCMGR_BUNDLE round ────────────────────────────────────
    //
    // caps: [svcmgr_publish_cap, arch_shutdown_cap]. The SEND-rights cap
    // on svcmgr's service endpoint is badged `PUBLISH_BADGE`, a client badge
    // carrying `PUBLISH_AUTHORITY`, so devmgr can register service caps in
    // svcmgr's registry (reserved for future devmgr publications; svcmgr
    // publishes the active well-known names itself, per
    // `services/init/docs/bootstrap.md` § Per-stage authority transfers).
    // The arch shutdown-authority cap is a full-rights derivation of the
    // root `IoPort` on x86-64 (devmgr derives narrow per-driver IoPort caps
    // from it for ISA peripherals like the CMOS RTC and the FADT register
    // blocks acpid drives) and an `SbiControl` derivation narrowed to
    // Reset on RISC-V (devmgr serves a Reset-only derivation of it to pwrmgr
    // for SBI SRST). devmgr is the hardware authority; pwrmgr
    // acquires its shutdown caps from devmgr, not from init.
    // SVCMGR_BUNDLE is unconditionally the terminal round. On any
    // preparation failure init MUST still emit a `done=true` round so
    // devmgr's bootstrap_rounds loop in `services/devmgr/src/caps.rs`
    // unblocks; otherwise devmgr spins in `request_round` forever.
    // Empty-caps terminal round signals "no bundle delivered"; devmgr's
    // SVCMGR_BUNDLE absorber rejects a zero-cap message and returns
    // None, which propagates to a clean failure rather than a hang.
    let prep_failed = svcmgr_service_ep == 0;
    let svcmgr_publish = if prep_failed
    {
        0
    }
    else
    {
        // RIGHTS_EP_SEND_GRANT (not bare SEND): PUBLISH_ENDPOINT carries the
        // service's SEND cap in the message, and the IPC kernel requires the
        // GRANT bit on the caller's send-cap to transfer caps.
        syscall::cap_derive_badge(
            svcmgr_service_ep,
            syscall::RIGHTS_EP_SEND_GRANT,
            ipc::svcmgr_labels::PUBLISH_BADGE,
        )
        .unwrap_or(0)
    };
    if prep_failed
    {
        log(
            LEVEL_ERROR,
            "devmgr: no svcmgr service endpoint for SVCMGR_BUNDLE",
        );
    }
    else if svcmgr_publish == 0
    {
        log(LEVEL_ERROR, "devmgr: PUBLISH_AUTHORITY cap derive failed");
    }
    if svcmgr_publish == 0
    {
        // Emit a terminal SVCMGR_BUNDLE with zero caps; devmgr will
        // notice cap_count == 0 in its absorber and refuse to bootstrap,
        // but it WILL exit the round-receive loop.
        let _ = serve(
            bootstrap_ep,
            &child,
            ipc_buf,
            true,
            &[],
            &[kind::SVCMGR_BUNDLE, 0],
            "devmgr: empty SVCMGR_BUNDLE failsafe round failed",
        );
        return None;
    }

    let arch_shutdown_cap = if cfg!(target_arch = "x86_64")
    {
        crate::find_cap_by_type(info, init_protocol::CapType::IoPort)
            .and_then(|root| syscall::cap_derive(root, syscall::RIGHTS_ALL).ok())
            .unwrap_or(0)
    }
    else if info.sbi_control_cap != 0
    {
        // RISC-V: devmgr is the steady-state holder of the platform firmware
        // authority (init is reaped, so its root cap becomes unreachable).
        // Transfer only system reset, which devmgr serves to pwrmgr on
        // QUERY_SHUTDOWN_DEVICE. The other sanctioned SBI rights are carried
        // into no surviving cap: the root cap stays in init's CSpace and is
        // released when the reap frees it (`docs/process-lifecycle.md`
        // § Init reap).
        syscall::cap_derive(info.sbi_control_cap, syscall::RIGHTS_SBI_RESET).unwrap_or(0)
    }
    else
    {
        0
    };

    let bundle_caps: [u64; 2] = [svcmgr_publish, arch_shutdown_cap];
    let bundle_cap_count = if arch_shutdown_cap != 0 { 2 } else { 1 };

    let _ = serve(
        bootstrap_ep,
        &child,
        ipc_buf,
        true,
        // `bundle_cap_count` is one or two, within the two-element array.
        bundle_caps.get(..bundle_cap_count).unwrap_or_default(),
        &[kind::SVCMGR_BUNDLE, bundle_cap_count as u64],
        "devmgr: bootstrap SVCMGR_BUNDLE round failed",
    );
    Some(SubstrateCaps {
        thread: thread_cap,
        observer: Observer::ProcessHandle(process_handle),
    })
}

// ── vfsd creation ────────────────────────────────────────────────────────────

/// Endpoint set passed to vfsd via its bootstrap round.
pub struct VfsdSpawnCaps
{
    pub registry_ep: u64,
    pub vfsd_service_ep: u64,
}

/// vfsd's `block` class SEND, whose `QUERY_DEVICE` replies are whole-disk
/// (`MOUNT_AUTHORITY`) caps on the block drivers. init asks devmgr for it
/// with a `CLASS_AUTHORITY` SEND it derives from `registry_ep`, its own
/// badge-0 registry source, and deletes that SEND, so vfsd holds the class
/// SEND alone and no registry right.
fn request_block_class(registry_ep: u64, ipc_buf: *mut u64) -> Option<u64>
{
    let minter = syscall::cap_derive_badge(
        registry_ep,
        syscall::RIGHTS_EP_SEND,
        ipc::devmgr_labels::authority_badge(ipc::devmgr_labels::CLASS_AUTHORITY),
    )
    .ok()?;
    // SAFETY: ipc_buf is the registered IPC buffer.
    let block_class = unsafe {
        ipc::mint_class_send(minter, b"block", ipc::blk_labels::MOUNT_AUTHORITY, ipc_buf)
    };
    let _ = syscall::cap_delete(minter);
    if block_class.is_err()
    {
        log(LEVEL_WARN, "vfsd: devmgr refused the block class SEND");
    }
    block_class.ok().map(|send| send.cap)
}

/// The boot device record the kernel copied into `InitInfo`, in the form
/// vfsd's round 1 carries it. The kernel checked the record, so each flagged
/// part is passed on as it stands.
fn vfsd_boot_device(record: &init_protocol::InitBootDevice) -> ipc::vfsd_bootstrap::BootDevice
{
    use init_protocol::{INIT_BOOT_DEVICE_ESP, INIT_BOOT_DEVICE_PCI};
    use ipc::vfsd_bootstrap::{BootDevice, EspDescriptor, PciLocation};

    BootDevice {
        esp: (record.flags & INIT_BOOT_DEVICE_ESP != 0).then_some(EspDescriptor {
            partition_number: record.esp_partition_number,
            start_lba: record.esp_start_lba,
            size_lba: record.esp_size_lba,
            partition_guid: record.esp_partition_guid,
        }),
        location: (record.flags & INIT_BOOT_DEVICE_PCI != 0).then_some(PciLocation {
            segment: record.pci_segment,
            bus: record.pci_bus,
            device: record.pci_device,
            function: record.pci_function,
        }),
    }
}

/// Create vfsd via procmgr and serve its bootstrap.
pub fn create_vfsd_with_caps(
    info: &InitInfo,
    procmgr_ep: u64,
    bootstrap_ep: u64,
    spawn: &VfsdSpawnCaps,
    spawn_env: &SpawnEnv,
    ipc_buf: *mut u64,
) -> Option<SubstrateCaps>
{
    let vfsd_memory_cap = crate::find_module_by_name(info, module_name::VFSD)?;
    let vfsd_len = module_len(info, vfsd_memory_cap)?;
    let vfsd_module_copy = module_spawn_copy(vfsd_memory_cap)?;

    let (badged_creator, child_badge) = derive_badged_creator(bootstrap_ep)?;
    // SAFETY: `info.aspace_cap` is init's own address space, whose scratch
    // span at TEMP_MAP_BASE is unmapped once the memmgr bootstrap is done.
    let argv_env = unsafe { spawn_env.argv_env(Service::Vfsd, info.aspace_cap) };

    // A fatal service (`CREATE_FATAL`): procmgr keeps it a place among the
    // requests that wait on servers their senders chose.
    let (process_handle, thread_cap) = create_from_module(
        procmgr_ep,
        procmgr_labels::CREATE_FATAL
            | procmgr_labels::create_sched_bits(
                ipc::sched_policy::VFSD_PRIORITY,
                ipc::sched_policy::VFSD_PRIORITY,
            ),
        (vfsd_module_copy, vfsd_len, module_name::VFSD),
        badged_creator,
        argv_env,
        ipc_buf,
    )?;
    let child = BootChild {
        name: b"vfsd",
        badge: child_badge,
        thread: thread_cap,
    };

    let Some(block_class) = request_block_class(spawn.registry_ep, ipc_buf)
    else
    {
        destroy_partial_child(process_handle, ipc_buf);
        return None;
    };
    // Derived last, and deleted on every failure before round 1 delivers it:
    // it carries the Receive right, which would keep a call on vfsd's service
    // endpoint waiting instead of failing with `NoReceiver`
    // (`crate::keep_send_rights`).
    let Ok(service_copy) = syscall::cap_derive(spawn.vfsd_service_ep, syscall::RIGHTS_ALL)
    else
    {
        let _ = syscall::cap_delete(block_class);
        destroy_partial_child(process_handle, ipc_buf);
        return None;
    };
    let round1_caps = [service_copy, block_class];

    if !start_process(
        process_handle,
        ipc_buf,
        "vfsd started",
        "vfsd: START_PROCESS failed",
    )
    {
        delete_undelivered(&round1_caps);
        destroy_partial_child(process_handle, ipc_buf);
        return None;
    }

    // Round 1: [service, block class] and the boot device record
    // (`ipc::vfsd_bootstrap`); log + procmgr auto-delivered via ProcessInfo.
    let boot_device = vfsd_boot_device(&info.boot_device).to_words();
    if !serve(
        bootstrap_ep,
        &child,
        ipc_buf,
        false,
        &round1_caps,
        &boot_device,
        "vfsd: bootstrap round 1 failed",
    )
    {
        // A failed round moves none of its caps.
        delete_undelivered(&round1_caps);
        return None;
    }

    // Round 2: fatfs module and its size in bytes, which procmgr verifies the
    // signed object over. An absent or underived module rides as an empty
    // cap list, not a zero handle, which the kernel would refuse along with
    // the whole round; vfsd then rejects the round (it needs the module to
    // mount root) instead of failing on a reply error.
    let fatfs = crate::find_module_by_name(info, module_name::FATFS);
    let fatfs_len = fatfs.and_then(|slot| module_len(info, slot)).unwrap_or(0);
    let fatfs_cap = match fatfs
    {
        Some(slot) if fatfs_len != 0 => syscall::cap_derive(slot, MODULE_COPY_RIGHTS).unwrap_or(0),
        _ => 0,
    };
    let fatfs_slot = [fatfs_cap];
    let fatfs_caps = if fatfs_cap == 0
    {
        &fatfs_slot[..0]
    }
    else
    {
        &fatfs_slot[..]
    };

    let _ = serve(
        bootstrap_ep,
        &child,
        ipc_buf,
        true,
        fatfs_caps,
        &[fatfs_len],
        "vfsd: bootstrap round 2 failed",
    );

    Some(SubstrateCaps {
        thread: thread_cap,
        observer: Observer::ProcessHandle(process_handle),
    })
}

// ── svcmgr / procmgr coordination ───────────────────────────────────────────

/// Where svcmgr is installed: the path init walks to start it, and the name
/// its signed object is verified under.
const SVCMGR_PATH: &[u8] = b"/system/services/svcmgr";

/// Create svcmgr from `/system/services/svcmgr` via `CREATE_FROM_FILE` and install
/// init's seed system-root cap on the child via `CONFIGURE_NAMESPACE`.
///
/// Returns svcmgr's process handle and the [`BootChild`] its endowment is
/// served to, whose thread cap, from the create reply, init deletes once the
/// endowment ends.
#[expect(
    clippy::large_stack_frames,
    reason = "the `msg` and `reply` `IpcMessage`s (568 B each) and the builder's copy; on init's \
              16 KiB stack"
)]
pub fn create_svcmgr_from_file(
    info: &InitInfo,
    procmgr_ep: u64,
    bootstrap_ep: u64,
    system_root_cap: u64,
    spawn_env: &SpawnEnv,
    ipc_buf: *mut u64,
) -> Option<(u64, BootChild)>
{
    // SAFETY: `ipc_buf` is init's main-thread IPC buffer (`INIT_IPC_BUFFER_VA`,
    // registered in `run`), passed down unchanged.
    let walked =
        unsafe { walk::walk_to_file(system_root_cap, SVCMGR_PATH, 0xFFFF, 0, ipc_buf) }.ok()?;

    let (badged_creator, child_badge) = derive_badged_creator(bootstrap_ep)?;
    // SAFETY: `info.aspace_cap` is init's own address space, whose scratch
    // span at TEMP_MAP_BASE is unmapped once the memmgr bootstrap is done.
    let argv_env = unsafe { spawn_env.argv_env(Service::Svcmgr, info.aspace_cap) };

    // Caps: [file, creator, argv_env?]; the argv/env header rides in data
    // words 1..5, after the file size, and the path, the name the file is
    // verified under, in the name block after them. A fatal service
    // (`CREATE_FATAL`): procmgr keeps it a place among the requests that wait
    // on servers their senders chose.
    let label = procmgr_labels::CREATE_FROM_FILE
        | procmgr_labels::CREATE_FATAL
        | procmgr_labels::create_sched_bits(
            ipc::sched_policy::SVCMGR_PRIORITY,
            ipc::sched_policy::SVCMGR_PRIORITY,
        )
        | argv_env
            .as_ref()
            .map_or(0, |_| procmgr_labels::CREATE_ARGV_ENV);
    let mut builder = IpcMessage::builder(label)
        .word(0, walked.size)
        .cap(walked.file_cap)
        .cap(badged_creator);
    if let Some(env) = &argv_env
    {
        builder = builder
            .words(procmgr_labels::CREATE_FIRST_WORD, &env.header)
            .cap(env.cap);
    }
    let Some(builder) = procmgr_labels::with_create_name(builder, label, SVCMGR_PATH)
    else
    {
        if let Some(env) = argv_env
        {
            env.release();
        }
        let _ = syscall::cap_delete(walked.file_cap);
        let _ = syscall::cap_delete(badged_creator);
        log(
            LEVEL_ERROR,
            "phase 3: svcmgr CREATE_FROM_FILE request not built",
        );
        return None;
    };
    let mut msg = builder.build();

    // procmgr may refuse the request BUSY while requests of other senders
    // wait on their own servers; init asks again after a pause until it is
    // admitted, in no arrival order (ipc::procmgr_busy).
    // SAFETY: ipc_buf is the registered IPC buffer.
    let call = unsafe { ipc::procmgr_busy::call(procmgr_ep, &mut msg, ipc_buf, || None) };
    // The caps the last attempt sent, or a failed call left here: each one
    // procmgr received has a stale handle, whose delete the kernel refuses,
    // and the argv/env derivation is among them.
    for &cap in msg.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
    let Ok(reply) = call
    else
    {
        log(
            LEVEL_ERROR,
            "phase 3: svcmgr CREATE_FROM_FILE ipc_call failed",
        );
        return None;
    };
    if reply.label != 0
    {
        log(LEVEL_ERROR, "phase 3: svcmgr CREATE_FROM_FILE failed");
        return None;
    }

    // CREATE_FROM_FILE returns (process_handle, thread_cap). The thread cap
    // is the endowment's liveness read of svcmgr ([`crate::serve_child`]).
    let (process_handle, thread_cap) = match *reply.caps()
    {
        [process_handle, thread_cap, ..] => (process_handle, thread_cap),
        [process_handle] =>
        {
            log(LEVEL_ERROR, "phase 3: svcmgr reply missing its thread cap");
            destroy_partial_child(process_handle, ipc_buf);
            return None;
        }
        [] =>
        {
            log(LEVEL_ERROR, "phase 3: svcmgr reply missing caps");
            return None;
        }
    };

    // svcmgr is the supervisor and holds the universal root: it
    // reads `/system/config/svcmgr/services/*.svc` at handover,
    // walks the recipe's `binary` path (typically
    // `/system/services/<name>` or `/programs/<name>`) for first-launch of
    // defined-but-unregistered services, and applies per-service
    // namespace attenuation from each `.svc` recipe when configuring
    // the child. svcmgr therefore holds the universal root.
    if !configure_child_namespace(
        process_handle,
        system_root_cap,
        info.cspace_cap,
        None,
        ipc_buf,
    )
    {
        let _ = syscall::cap_delete(thread_cap);
        return None;
    }

    Some((
        process_handle,
        BootChild {
            name: b"svcmgr",
            badge: child_badge,
            thread: thread_cap,
        },
    ))
}

/// Source + endpoint caps init endows svcmgr with at handover. svcmgr
/// derives the shapes it publishes / sends / launches with from these
/// reserved sources; it keeps the log-sink sources for the system's life
/// so it can (re)launch real-logd any number of times.
pub struct SvcmgrEndowment
{
    pub svcmgr_service_ep: u64,
    pub svcmgr_bootstrap_ep: u64,
    /// Seed system-root cap (`GET_SYSTEM_ROOT_CAP` from vfsd). init derives
    /// the endowed `rootfs.root` SEND from it in `endow_svcmgr`, and
    /// svcmgr publishes that SEND as received.
    pub rootfs_root_cap: u64,
    pub devmgr_registry_ep: u64,
    /// init's un-badged `SEND|GRANT` on vfsd's service endpoint (vfsd holds the
    /// endpoint's only Receive right). init mints the endowed client SENDs
    /// carrying `MOUNT_AUTHORITY` (published as `vfsd.mount`), no right
    /// (`DENY_BADGE`, published as `vfsd.deny`), and `SWAP_AUTHORITY`
    /// (published as `vfsd.swap`), and the session minters
    /// (`SESSION_MINTER_BADGE`, published as `vfsd.sessions`, and
    /// `SESSION_MINTER_TEST_BADGE`, published as `vfsd.sessions.test`) from it.
    pub vfsd_service_ep: u64,
    /// memmgr's un-badged service endpoint. init mints the endowed
    /// `SWAP_AUTHORITY` `SEND|GRANT` (published as `memmgr.swap`) from it.
    pub memmgr_service_ep: u64,
    /// Reserved master-log endpoint source (`cap_derive(log_ep, RIGHTS_ALL)`).
    /// svcmgr mints real-logd's master-log RECV from it on every (re)launch,
    /// plus the one-shot `HANDOVER_PULL` SEND on the first launch and on a
    /// restart until procmgr reports init reaped. Holding it
    /// keeps the endpoint object alive across a logd crash so log senders are
    /// agnostic to which process holds the RECV.
    pub master_log_source: u64,
    /// Reserved badge-0 `SEND|GRANT` source on procmgr's service endpoint.
    /// svcmgr mints real-logd's `DEATH_EQ_AUTHORITY` `SEND|GRANT` cap from it per launch
    /// (used by logd to register sender death-notifications for slot reclaim),
    /// and a `debug_authority = yes` service's `DEBUG_AUTHORITY` `SEND|GRANT`
    /// cap per launch.
    pub procmgr_death_auth_source: u64,
    /// The root `EntropyControl` capability the kernel minted into init, or
    /// `0` when none is described. init derives the endowed `Contribute` copy
    /// from it in `endow_svcmgr`; svcmgr derives the one
    /// `entropy_authority = yes` service's copy from that on every launch.
    pub entropy_root: u64,
    /// The root `PmuControl` capability the kernel minted into init, or `0`
    /// when none is described. init derives the endowed `Configure` copy from
    /// it in `endow_svcmgr`; svcmgr derives the one `pmu_authority = yes`
    /// service's copy from that on every launch.
    pub pmu_root: u64,
    /// A `Read` copy of the root `KernelLog` capability the kernel minted
    /// into init, or `0` when none is described or the derive failed. svcmgr
    /// derives real-logd's copy from it on every launch.
    pub kernel_log_source: u64,
    /// The persistent-store region's `Memory` capability, Map and Write
    /// (`InitInfo::pstore_memory_cap`), or `0` when the boot has none. The
    /// terminal round moves it to svcmgr, which derives real-logd's copy from
    /// it on every launch; it is not reclaimable RAM, so init pools and
    /// donates none of it.
    pub pstore_memory_source: u64,
}

impl SvcmgrEndowment
{
    /// The terminal round's log-sink sources.
    fn logd_sources(&self) -> svcmgr_endowment::LogdSources
    {
        svcmgr_endowment::LogdSources {
            master_log_source: self.master_log_source,
            procmgr_death_auth_source: self.procmgr_death_auth_source,
            kernel_log_source: self.kernel_log_source,
            pstore_memory_source: self.pstore_memory_source,
        }
    }
}

/// `cap_derive(source, rights)`, or `0` when `source` is `0` or the derive
/// fails: an absent endowment source is left off its `CAPS` round.
fn derive_or_absent(source: u64, rights: u64) -> u64
{
    if source == 0
    {
        return 0;
    }
    syscall::cap_derive(source, rights).unwrap_or(0)
}

/// memmgr's swap authority's badge: a client badge carrying
/// [`ipc::memmgr_labels::SWAP_AUTHORITY`] over identity 0, which names no
/// process record. Badged, so neither svcmgr nor a recipe seeding the cap can
/// re-badge it into a process or node-handle badge.
const MEMMGR_SWAP_BADGE: u64 = ipc::badge::Badge::with_identity_bits(
    ipc::badge::Kind::CLIENT,
    ipc::memmgr_labels::SWAP_AUTHORITY,
    0,
)
.raw();

/// The SENDs on vfsd's service endpoint init endows svcmgr with, in the order
/// mount, deny, swap, sessions, sessions-test: client badges carrying `MOUNT_AUTHORITY` alone
/// (no `SEED_AUTHORITY`, which would hand over the system root), no right
/// (`DENY_BADGE`) and `SWAP_AUTHORITY` alone, and one of vfsd's
/// session-minter kind (identity 0 and identity 1), derived with `GRANT` since
/// `OPEN_SESSION` and `WATCH_OWNERS` move caps to vfsd; the other three carry
/// `SEND` alone. Each is badged, so
/// svcmgr and the recipes seeding them cannot re-badge one into another
/// authority. A slot is 0 when vfsd's endpoint is absent or its derive fails.
fn vfsd_sends(vfsd_service_ep: u64) -> [u64; 5]
{
    use ipc::vfsd_labels::{
        DENY_BADGE, MOUNT_AUTHORITY, SESSION_MINTER_BADGE, SESSION_MINTER_TEST_BADGE,
        SWAP_AUTHORITY, authority_badge,
    };
    [
        (authority_badge(MOUNT_AUTHORITY), syscall::RIGHTS_EP_SEND),
        (DENY_BADGE, syscall::RIGHTS_EP_SEND),
        (authority_badge(SWAP_AUTHORITY), syscall::RIGHTS_EP_SEND),
        (SESSION_MINTER_BADGE, syscall::RIGHTS_EP_SEND_GRANT),
        (SESSION_MINTER_TEST_BADGE, syscall::RIGHTS_EP_SEND_GRANT),
    ]
    .map(|(badge, rights)| {
        if vfsd_service_ep == 0
        {
            return 0;
        }
        syscall::cap_derive_badge(vfsd_service_ep, rights, badge).unwrap_or(0)
    })
}

/// Start svcmgr, then serve the handover endowment over the bootstrap
/// protocol.
///
/// The `CAPS` rounds (`svcmgr_endowment::CAPS_ROUNDS` of them, for the
/// `CAPS_SLOTS` slots) deliver
/// svcmgr's service + bootstrap endpoints (full
/// rights) and the publish-role source caps: a `SEND` on vfsd's synthetic
/// root derived from the system-root cap (svcmgr publishes it as
/// `rootfs.root`) and a badge-0 `SEND|GRANT` source on devmgr's registry
/// endpoint (svcmgr mints the `devmgr.registry` / `devmgr.shutdown` /
/// `devmgr.bind` publish caps, the
/// `devmgr.class.*` class SENDs, and the `DRIVERS_DIR_AUTHORITY`
/// `SET_DRIVERS_DIR` cap from it), plus five SENDs on vfsd's service
/// endpoint svcmgr publishes seed-only: client badges carrying
/// `MOUNT_AUTHORITY` (`vfsd.mount`), no right (`DENY_BADGE`, `vfsd.deny`)
/// and `SWAP_AUTHORITY` (`vfsd.swap`), and the session minters, which carry `GRANT`
/// (`SESSION_MINTER_BADGE`, `vfsd.sessions`; `SESSION_MINTER_TEST_BADGE`,
/// `vfsd.sessions.test`), and an `EntropyControl` copy
/// carrying `Contribute`, which svcmgr keeps as a source and never
/// publishes, and a `SEND|GRANT` on memmgr's endpoint badged
/// [`MEMMGR_SWAP_BADGE`], which svcmgr publishes seed-only as `memmgr.swap`, and a
/// `PmuControl` copy carrying `Configure`, which svcmgr keeps as a source
/// while a recipe holds `pmu_authority` and never publishes. An absent source
/// cap is left off its round and its presence bit clear (the
/// `svcmgr_endowment` encoding), since the kernel refuses a null cap slot.
///
/// Each `SUBSTRATE` round then delivers one init-bootstrapped service's
/// thread cap plus its name (memmgr/procmgr/devmgr/vfsd); svcmgr parks the
/// pairs for death-supervision binding at reconciliation.
///
/// The terminal `LOGD_SOURCES` round delivers the reserved caps svcmgr
/// keeps to launch + supervise + restart real-logd: the master-log endpoint
/// source, a badge-0 procmgr `SEND|GRANT` source, the `KernelLog` source and
/// the persistent-store region (see [`SvcmgrEndowment`]).
///
/// Best-effort. The endpoint copies are derived before svcmgr starts; a
/// failed derive or `START_PROCESS` destroys the unstarted svcmgr. A round
/// that fails with svcmgr's request still pending (`NO_CHILD`: another
/// child's request was refused) ends the rounds before it: after a failed
/// `CAPS` round an empty terminal round ([`end_endowment`]) lets svcmgr
/// leave its round loop and exit; after a failed `SUBSTRATE` round the real
/// terminal `LOGD_SOURCES` round follows, and svcmgr runs without the
/// remaining substrates. A `NO_CHILD` failure of the terminal round itself
/// leaves svcmgr blocked in its round loop with nothing more from init, and
/// init skips the handover. Any other failure has already woken svcmgr with
/// an error (it exits) or left its state unknown, so init receives nothing
/// further. A svcmgr that dies before a round reaches it halts init
/// ([`crate::serve_child`]).
///
/// Returns whether svcmgr holds its endowment through a delivered terminal
/// round, so it is serving its service endpoint: only then can it receive
/// `HANDOVER_COMPLETE`, and phase 3 sends that only on `true`.
fn endow_svcmgr(
    bootstrap_ep: u64,
    process_handle: u64,
    child: &BootChild,
    endow: &SvcmgrEndowment,
    thread_caps: ServiceThreadCaps,
    ipc_buf: *mut u64,
) -> bool
{
    let Ok(service_copy) = syscall::cap_derive(endow.svcmgr_service_ep, syscall::RIGHTS_ALL)
    else
    {
        log(LEVEL_ERROR, "phase 3: svcmgr service-ep derive failed");
        destroy_partial_child(process_handle, ipc_buf);
        return false;
    };
    let Ok(boot_copy) = syscall::cap_derive(endow.svcmgr_bootstrap_ep, syscall::RIGHTS_ALL)
    else
    {
        log(LEVEL_ERROR, "phase 3: svcmgr bootstrap-ep derive failed");
        destroy_partial_child(process_handle, ipc_buf);
        return false;
    };

    if !start_process(
        process_handle,
        ipc_buf,
        "phase 3: svcmgr started",
        "phase 3: svcmgr START_PROCESS failed",
    )
    {
        destroy_partial_child(process_handle, ipc_buf);
        return false;
    }
    // rootfs.root SEND — badge inherited from the system-root cap (vfsd's
    // synthetic root at full namespace rights).
    let rootfs_send = derive_or_absent(endow.rootfs_root_cap, syscall::RIGHTS_EP_SEND);
    // devmgr-registry source: badge-0 SEND|GRANT so svcmgr can mint the
    // badged query + drivers-dir caps. SEND|GRANT (not RIGHTS_ALL) is the
    // minimum — it withholds the RECV right on devmgr's registry endpoint.
    let devmgr_registry_src =
        derive_or_absent(endow.devmgr_registry_ep, syscall::RIGHTS_EP_SEND_GRANT);

    let [
        vfsd_mount,
        vfsd_deny,
        vfsd_swap,
        vfsd_sessions,
        vfsd_sessions_test,
    ] = vfsd_sends(endow.vfsd_service_ep);
    // memmgr's swap authority (`MEMMGR_SWAP_BADGE`), with GRANT, since each
    // swap label but SWAP_DONE moves a cap to memmgr.
    let memmgr_swap = if endow.memmgr_service_ep == 0
    {
        0
    }
    else
    {
        syscall::cap_derive_badge(
            endow.memmgr_service_ep,
            syscall::RIGHTS_EP_SEND_GRANT,
            MEMMGR_SWAP_BADGE,
        )
        .unwrap_or(0)
    };
    // EntropyControl source: `Contribute`, the type's one right, so svcmgr
    // can derive the holder's copy and nothing more.
    let entropy_source = derive_or_absent(endow.entropy_root, syscall::RIGHTS_ENTROPY_CONTRIBUTE);
    // PmuControl source: `Configure`, the type's one right, likewise.
    let pmu_source = derive_or_absent(endow.pmu_root, syscall::RIGHTS_PMU_CONFIGURE);

    // The CAPS rounds: the positional slot list [service, bootstrap, rootfs,
    // devmgr_reg, vfsd_mount, vfsd_deny, vfsd_swap, entropy, memmgr_swap, pmu,
    // vfsd_sessions, vfsd_sessions_test], split over as many rounds as it needs, each carrying
    // the present caps of its window, named by its presence word, and the count of CAPS rounds after it. The
    // LOGD_SOURCES round is always terminal, so no earlier round is.
    let caps_rounds = svcmgr_endowment::encode_caps(&svcmgr_endowment::CapsRound {
        service_ep: service_copy,
        bootstrap_ep: boot_copy,
        rootfs_root: rootfs_send,
        devmgr_registry: devmgr_registry_src,
        vfsd_mount,
        vfsd_deny,
        vfsd_swap,
        entropy_source,
        memmgr_swap,
        pmu_source,
        vfsd_sessions,
        vfsd_sessions_test,
    });
    for caps_round in &caps_rounds
    {
        if let Err(code) = serve_checked(
            bootstrap_ep,
            child,
            ipc_buf,
            false,
            caps_round.caps(),
            caps_round.data(),
            "phase 3: svcmgr endowment CAPS round failed",
        )
        {
            if code == ipc::bootstrap_errors::NO_CHILD
            {
                end_endowment(bootstrap_ep, child, ipc_buf);
            }
            return false;
        }
    }

    // A substrate round that fails on NO_CHILD leaves svcmgr's request
    // pending: skip the remaining substrates and serve the real terminal
    // round below, so svcmgr keeps its log-sink sources.
    if let Err(code) = serve_substrate_rounds(bootstrap_ep, child, thread_caps, ipc_buf)
        && code != ipc::bootstrap_errors::NO_CHILD
    {
        return false;
    }

    // Terminal round (LOGD_SOURCES): the reserved master-log endpoint source,
    // the badge-0 procmgr `SEND|GRANT` source, the `KernelLog` `Read`
    // source and the persistent-store region's `Memory` cap, from which
    // svcmgr mints real-logd's bootstrap caps on every (re)launch. An absent source (its derive failed) has its presence bit
    // clear; logd then runs without that cap, or, without the master-log
    // source, exits at startup.
    let logd_round = svcmgr_endowment::encode_logd_sources(&endow.logd_sources());
    serve(
        bootstrap_ep,
        child,
        ipc_buf,
        true,
        logd_round.caps(),
        logd_round.data(),
        "phase 3: svcmgr endowment LOGD_SOURCES round failed",
    )
}

/// Serve svcmgr one `SUBSTRATE` round per init-bootstrapped service whose
/// thread cap init captured, stopping at the first failure with its
/// round's error code. Each round carries the service's thread cap and
/// its address-space observer cap ([`Observer`]): for memmgr and procmgr a
/// `Control`-only derivation of the address space, for devmgr and vfsd the
/// process handle. An address-space cap that cannot be derived leaves the
/// round without an observer, logged; svcmgr then observes that service's main
/// thread only.
///
/// init skips a service whose thread cap it could not capture, so a missing
/// recipe match is bind-only-absent rather than a `registered without
/// definition` orphan in svcmgr. logd is absent: it is a svcmgr-launched
/// service (the `LOGD_SOURCES` round), not a parked substrate.
fn serve_substrate_rounds(
    bootstrap_ep: u64,
    child: &BootChild,
    thread_caps: ServiceThreadCaps,
    ipc_buf: *mut u64,
) -> Result<(), u64>
{
    let registrations: &[(&[u8], SubstrateCaps)] = &[
        (b"memmgr", thread_caps.memmgr),
        (b"procmgr", thread_caps.procmgr),
        (b"devmgr", thread_caps.devmgr),
        (b"vfsd", thread_caps.vfsd),
    ];
    for &(name, caps) in registrations
    {
        if caps.thread == 0
        {
            continue;
        }
        let observer = match caps.observer
        {
            Observer::None => SubstrateObserver::None,
            Observer::AddressSpace(aspace) =>
            {
                if let Ok(control) = syscall::cap_derive(aspace, syscall::RIGHTS_AS_CONTROL)
                {
                    SubstrateObserver::AddressSpace(control)
                }
                else
                {
                    log(
                        LEVEL_WARN,
                        "phase 3: substrate address-space observer cap not derived",
                    );
                    SubstrateObserver::None
                }
            }
            Observer::ProcessHandle(handle) => SubstrateObserver::ProcessHandle(handle),
        };
        let Some(round) = encode_substrate(name, caps.thread, observer)
        else
        {
            log(
                LEVEL_WARN,
                "phase 3: substrate name past svcmgr's NAME_MAX not endowed",
            );
            if let SubstrateObserver::AddressSpace(control) = observer
            {
                let _ = syscall::cap_delete(control);
            }
            continue;
        };
        serve_checked(
            bootstrap_ep,
            child,
            ipc_buf,
            false,
            round.caps(),
            round.data(),
            "phase 3: svcmgr endowment SUBSTRATE round failed",
        )?;
    }
    Ok(())
}

/// End a failed endowment with an empty terminal `LOGD_SOURCES` round, so
/// svcmgr leaves its round loop (`request_round`) rather than block in it.
/// Called only after a `NO_CHILD` failure, which leaves svcmgr's request
/// pending, so the receive is answered. A further failure is logged.
fn end_endowment(bootstrap_ep: u64, child: &BootChild, ipc_buf: *mut u64)
{
    let empty = svcmgr_endowment::encode_logd_sources(&svcmgr_endowment::LogdSources {
        master_log_source: 0,
        procmgr_death_auth_source: 0,
        kernel_log_source: 0,
        pstore_memory_source: 0,
    });
    let _ = serve(
        bootstrap_ep,
        child,
        ipc_buf,
        true,
        empty.caps(),
        empty.data(),
        "phase 3: svcmgr endowment terminal round after a failure failed",
    );
}

// ── Phase 3 orchestration ───────────────────────────────────────────────────

/// Phase 3: load svcmgr, serve it the handover endowment (its own
/// endpoints + publish-role source caps + one `(name, thread_cap, observer)`
/// round per init-bootstrapped substrate service + the reserved log-sink
/// sources), then notification `HANDOVER_COMPLETE` so svcmgr reads
/// `/system/config/svcmgr/services/` through its signed index. svcmgr owns all post-handover work
/// from the endowment: it publishes the well-known names, installs devmgr's drivers
/// dir, and launches + supervises the non-bootstrap services. On a normal
/// boot the defined services are the bind-only substrate plus the
/// svcmgr-launched services (`logd`, `timed`, `pwrmgr`, `entropyd`, ...); svcmgr's
/// pure-consumer launch path fires only for staged test recipes (svctest /
/// usertest, and crasher co-staged with svctest).
#[expect(
    clippy::too_many_arguments,
    reason = "the function carries both svcmgr's endowment and procmgr's reap-handoff inputs, each \
              from a different bootstrap stage"
)]
pub fn phase3_svcmgr_handover(
    info: &InitInfo,
    procmgr_ep: u64,
    bootstrap_ep: u64,
    svcmgr_service_ep: u64,
    devmgr_registry_ep: u64,
    vfsd_service_ep: u64,
    memmgr_service_ep: u64,
    system_root_cap: u64,
    log_ep: u64,
    thread_caps: ServiceThreadCaps,
    ipc_buf: *mut u64,
    init_logd_thread_cap: u64,
    mem_reap_floor: u64,
    orphan_memory_caps: &[u64],
    spawn_env: &SpawnEnv,
) -> !
{
    // svcmgr's service endpoint is created in early init
    // (before bootstrap_procmgr) so procmgr can receive an un-badged
    // SEND on it in its bootstrap round and distribute query caps via
    // `ProcessInfo.service_registry_cap`. svcmgr's bootstrap endpoint
    // is local to this phase and stays created here.
    let Ok(svcmgr_bootstrap_ep) = syscall::cap_create_endpoint(crate::endpoint_slab())
    else
    {
        log(
            LEVEL_EMERGENCY,
            "phase 3: cannot create svcmgr bootstrap endpoint",
        );
        syscall::thread_exit();
    };

    let Some((svcmgr_handle, svcmgr_child)) = create_svcmgr_from_file(
        info,
        procmgr_ep,
        bootstrap_ep,
        system_root_cap,
        spawn_env,
        ipc_buf,
    )
    else
    {
        log(LEVEL_EMERGENCY, "phase 3: svcmgr create failed");
        syscall::thread_exit();
    };

    // Serve svcmgr its handover endowment: the CAPS rounds carry svcmgr's own
    // endpoints plus the source caps (rootfs root, devmgr registry, the five
    // vfsd SENDs, the EntropyControl source, the PmuControl source, memmgr's
    // swap authority), then one round per
    // init-bootstrapped substrate service carries that service's (name,
    // thread_cap, observer) for death-supervision binding, and the terminal
    // round carries the reserved log-sink sources. svcmgr drains it all in `bootstrap_caps`, publishes
    // the well-known names it owns (`rootfs.root` / `svcmgr` / the `devmgr.*`
    // and `vfsd.*` names), installs devmgr's drivers dir, and reconciles
    // `/system/config/svcmgr/services/` on HANDOVER_COMPLETE — launching
    // logd/timed/pwrmgr and acquiring their caps for them.
    //
    // The publish source for `rootfs.root` is the seed system-root cap
    // (vfsd's synthetic root): vfsd self-mounts root, so there is no
    // per-mount fatfs cap to publish.
    let master_log_source = syscall::cap_derive(log_ep, syscall::RIGHTS_ALL).unwrap_or(0);
    // Badge-0 `SEND|GRANT` source on procmgr's service endpoint; svcmgr mints
    // logd's `DEATH_EQ_AUTHORITY` `SEND|GRANT` cap from it, and a
    // `debug_authority = yes` service's `DEBUG_AUTHORITY` cap. `GRANT` because
    // logd's death-EQ registration and the crash service's registration
    // transfer a cap, which the IPC kernel gates on it.
    let procmgr_death_auth_source =
        syscall::cap_derive(procmgr_ep, syscall::RIGHTS_EP_SEND_GRANT).unwrap_or(0);
    // `Read`, the right real-logd's copy carries; svcmgr derives that copy
    // from this one on every launch.
    let kernel_log_source = derive_or_absent(
        crate::find_cap_by_type(info, CapType::KernelLog).unwrap_or(0),
        syscall::RIGHTS_KLOG_READ,
    );
    let endowment = SvcmgrEndowment {
        svcmgr_service_ep,
        svcmgr_bootstrap_ep,
        rootfs_root_cap: system_root_cap,
        devmgr_registry_ep,
        vfsd_service_ep,
        memmgr_service_ep,
        master_log_source,
        procmgr_death_auth_source,
        entropy_root: crate::find_cap_by_type(info, CapType::EntropyControl).unwrap_or(0),
        pmu_root: crate::find_cap_by_type(info, CapType::PmuControl).unwrap_or(0),
        kernel_log_source,
        pstore_memory_source: info.pstore_memory_cap,
    };
    let svcmgr_endowed = endow_svcmgr(
        bootstrap_ep,
        svcmgr_handle,
        &svcmgr_child,
        &endowment,
        thread_caps,
        ipc_buf,
    );
    // svcmgr's thread cap served only the endowment's liveness read;
    // deleting it keeps the slot from accumulating in init's CSpace.
    let _ = syscall::cap_delete(svcmgr_child.thread);

    // Bind procmgr's init-reap death observers on both init threads BEFORE the
    // svcmgr handover. svcmgr launches real-logd in response to
    // HANDOVER_COMPLETE, and real-logd's acknowledged HANDOVER_RELEASE (after
    // its HANDOVER_PULL drain) releases init-logd; binding first keeps the
    // reap's death countdown from depending on a bind that races init-logd's
    // exit, so both deaths are observed and init is reaped. Transferring init's
    // kernel-object caps here is safe: svcmgr is already created and endowed
    // (the only consumer of init's own CSpace cap), and the cap handles move
    // while the underlying objects keep backing init's still-running threads.
    let reap_bound = register_init_reap_objects(procmgr_ep, info, init_logd_thread_cap, ipc_buf);

    // A svcmgr that never received its service endpoint cannot receive
    // HANDOVER_COMPLETE; the call would block init here forever and leave the
    // reap unarmed, so it is skipped then.
    if svcmgr_endowed
    {
        send_handover_complete(svcmgr_service_ep, ipc_buf);
    }
    else
    {
        log(
            LEVEL_ERROR,
            "phase 3: svcmgr endowment failed, handover skipped",
        );
    }

    // Reap-handoff (donation + arm): stream init's reclaimable Memory caps to
    // procmgr and notify INIT_TEARDOWN_DONE. The death observers were bound
    // above; procmgr reaps once both init threads have exited — init-logd on
    // real-logd's acknowledged HANDOVER_RELEASE, main on the thread_exit
    // below. The Memory caps land in memmgr's pool at reap. Skipped if the
    // object round failed: the reap cannot run without it.
    if reap_bound
    {
        finish_init_reap_handoff(
            info,
            procmgr_ep,
            ipc_buf,
            mem_reap_floor,
            orphan_memory_caps,
            spawn_env.page(),
        );
    }

    log(LEVEL_INFO, "main thread exiting");
    syscall::thread_exit();
}

/// Send svcmgr `HANDOVER_COMPLETE` on its service endpoint through a SEND
/// badged `HANDOVER_BADGE` (a client badge carrying `HANDOVER_AUTHORITY`),
/// derived for the call and
/// deleted after it. Logs the outcome; a failure is not fatal to init.
fn send_handover_complete(svcmgr_service_ep: u64, ipc_buf: *mut u64)
{
    let handover_msg = IpcMessage::new(svcmgr_labels::HANDOVER_COMPLETE);
    match syscall::cap_derive_badge(
        svcmgr_service_ep,
        syscall::RIGHTS_EP_SEND,
        svcmgr_labels::HANDOVER_BADGE,
    )
    {
        Ok(handover_send) =>
        {
            // SAFETY: ipc_buf is caller's registered IPC buffer.
            let result = unsafe { ipc::ipc_call(handover_send, &handover_msg, ipc_buf) };
            let _ = syscall::cap_delete(handover_send);
            match result
            {
                Ok(reply) if reply.label == 0 => log(LEVEL_INFO, "phase 3: handover complete"),
                _ => log(LEVEL_ERROR, "phase 3: handover failed"),
            }
        }
        Err(_) => log(LEVEL_ERROR, "phase 3: handover cap derive failed"),
    }
}

/// Send one `REGISTER_INIT_TEARDOWN` donate-only round (word 0 = 0)
/// carrying `slots` as caps. Non-fatal on failure: init exits regardless,
/// and any un-sent cap stays in init's `CSpace` until the reap frees it, when
/// its pages free into the sealed post-handoff buddy instead of reaching
/// memmgr's pool: an accounting violation, which trips the kernel's post-seal
/// `debug_assert` in a debug build (`docs/process-lifecycle.md` § Init reap;
/// `docs/userspace-memory-model.md` § Ownership Boundaries).
///
/// # Safety
/// `ipc_buf` must be init's registered IPC buffer; `procmgr_ep` must carry
/// SEND|GRANT.
#[expect(
    clippy::large_stack_frames,
    reason = "the `builder`, the built `msg` and the reply `IpcMessage`s (568 B each); on init's \
              16 KiB stack"
)]
unsafe fn send_teardown_round(procmgr_ep: u64, slots: &[u64], ipc_buf: *mut u64)
{
    if slots.is_empty()
    {
        return;
    }
    let mut builder = IpcMessage::builder(procmgr_labels::REGISTER_INIT_TEARDOWN).word(0, 0);
    for &slot in slots
    {
        builder = builder.cap(slot);
    }
    let msg = builder.build();
    // SAFETY: forwarded from the caller's contract above.
    match unsafe { ipc::ipc_call(procmgr_ep, &msg, ipc_buf) }
    {
        Ok(reply) if reply.label == ipc::procmgr_errors::SUCCESS =>
        {}
        Ok(_) => log(LEVEL_ERROR, "reap-handoff: donation round refused"),
        Err(_) => log(LEVEL_ERROR, "reap-handoff: donation round IPC failed"),
    }
}

/// Derive a transient copy of a boot-module Memory cap for a `CREATE_PROCESS`
/// spawn, with [`MODULE_COPY_RIGHTS`]. Init retains the original — it is the
/// sole owner of the module-source `MemoryObject` and donates it to memmgr at
/// reap. The loader borrows this copy (deriving a read-only child for the
/// load-time mapping) and deletes it once the ELF is loaded.
fn module_spawn_copy(module_memory_cap: u64) -> Option<u64>
{
    syscall::cap_derive(module_memory_cap, MODULE_COPY_RIGHTS).ok()
}

/// Rights of every boot-module copy init hands another process (procmgr for a
/// spawn, devmgr and vfsd for the drivers they spawn): every right of the
/// boot-minted cap but `RIGHTS_MEM_PHYS`. No loader reads a module's physical
/// base, and a `Phys` cap is the credential that reads the base of any Memory
/// cap its holder holds (core/kernel/docs/cross-boundary-disclosure.md
/// § Physical-address surfaces), so a module copy carries none.
const MODULE_COPY_RIGHTS: u64 = syscall::RIGHTS_ALL & !syscall::RIGHTS_MEM_PHYS;

/// Round 1 of the reap handoff: transfer init's four kernel-object caps
/// (aspace, cspace, main thread, init-logd thread) to procmgr, which binds a
/// death-EQ observer on both threads (`data[0] = 1` distinguishes this from the
/// later donate-only rounds). IPC cap-transfer MOVES the caps; after this init's
/// `CSpace` no longer holds those four slots, but its threads keep running in
/// the underlying objects.
///
/// MUST run before the svcmgr handover — see the call site. Returns whether the
/// round succeeded; on failure the caller skips the donation rounds and arming,
/// since the reap cannot run without the bound observers.
///
/// # Safety
/// `ipc_buf` must be init's registered IPC buffer; `procmgr_ep` must carry
/// `SEND|GRANT`.
#[expect(
    clippy::large_stack_frames,
    reason = "the `round1` `IpcMessage` (568 B), the reply and the builder copies of its donation \
              rounds (568 B each); on init's 16 KiB stack"
)]
fn register_init_reap_objects(
    procmgr_ep: u64,
    info: &InitInfo,
    init_logd_thread_cap: u64,
    ipc_buf: *mut u64,
) -> bool
{
    let round1 = IpcMessage::builder(procmgr_labels::REGISTER_INIT_TEARDOWN)
        .word(0, 1)
        .cap(info.aspace_cap)
        .cap(info.cspace_cap)
        .cap(info.thread_cap)
        .cap(init_logd_thread_cap)
        .build();
    // SAFETY: ipc_buf is init's registered IPC buffer; procmgr_ep carries SEND|GRANT.
    match unsafe { ipc::ipc_call(procmgr_ep, &round1, ipc_buf) }
    {
        Ok(reply) if reply.label == ipc::procmgr_errors::SUCCESS => true,
        Ok(_) =>
        {
            log(
                LEVEL_ERROR,
                "reap-handoff: procmgr refused the kernel-object round",
            );
            false
        }
        Err(_) =>
        {
            log(LEVEL_ERROR, "reap-handoff: kernel-object round IPC failed");
            false
        }
    }
}

/// Donation + arm phase of the reap handoff: stream every reclaimable Memory
/// cap init solely holds to procmgr, then notify `INIT_TEARDOWN_DONE`. Run after
/// the svcmgr handover and only when [`register_init_reap_objects`] bound the
/// death observers. IPC cap-transfer MOVES the donated caps out of init's
/// `CSpace`.
///
/// Failures here are logged but otherwise non-fatal — init still calls
/// `sys_thread_exit` afterward, leaving the un-transferred caps in init's
/// `CSpace` until the reap frees it, when their pages free into the sealed
/// post-handoff buddy instead of reaching memmgr's pool: an accounting
/// violation, which trips the kernel's post-seal `debug_assert` in a debug
/// build (`docs/process-lifecycle.md` § Init reap).
fn finish_init_reap_handoff(
    info: &InitInfo,
    procmgr_ep: u64,
    ipc_buf: *mut u64,
    mem_reap_floor: u64,
    orphan_memory_caps: &[u64],
    env_page: Option<u64>,
)
{
    // Donate every `owns_memory` Memory cap init solely holds, streamed in
    // MSG_CAP_SLOTS_MAX-sized rounds. Four disjoint sources:
    //  - explicit InitInfo ranges (not in the descriptor array): init's ELF
    //    segments, user stack, and the InitInfo region. (init's IPC buffer is
    //    not here: it lives in init's bootstrap arena, forwarded to memmgr at
    //    `finalize_memmgr` as an in-use run, not donated at reap.)
    //  - a descriptor walk for the unnamed reclaimable Memory caps — the
    //    bootloader and bundle reclaim ranges plus the AP-trampoline late
    //    cap — which carry no named InitInfo slot.
    //  - MemoryAlloc's orphans: free remainders abandoned while carving the
    //    bootstrap arenas, below the floor with no descriptor.
    //  - the log-level env page (`log_levels::SpawnEnv`), when init allocated
    //    one: consumed from `MemoryAlloc` but never forwarded.
    // The walk skips caps init does not solely own or that are not RAM: the
    // consumed/forwarded usable-RAM prefix (below `mem_reap_floor` —
    // `MemoryAlloc` arenas and the memory caps `finalize_memmgr` already forwarded;
    // memmgr keeps them alive), the firmware read-only caps (RSDP/ACPI/DTB;
    // owns_memory=false), and the persistent-store cap's slot (owns_memory=false):
    // the terminal `LOGD_SOURCES` round moved the cap to svcmgr, and only a
    // failed endowment leaves it here, for init's reap to delete with its
    // CSpace. The usable-RAM *tail* at or above the floor — free
    // memory caps that did not fit the single bootstrap round — IS donated here, so
    // every page of RAM reaches memmgr's pool. Boot-module Memory caps are also
    // included: init is their sole owner once every loader has copied the ELF
    // and dropped its borrowed read-only derivation.
    // The `InitInfo` slot ranges lie within the root `CSpace`, far below `u64::MAX`.
    let seg = info.segment_memory_base
        ..info
            .segment_memory_base
            .saturating_add(info.segment_memory_count);
    let stack = info.init_stack_memory_base
        ..info
            .init_stack_memory_base
            .saturating_add(info.init_stack_memory_count);
    let inf = info.init_info_memory_base
        ..info
            .init_info_memory_base
            .saturating_add(info.init_info_memory_count);

    let mem_lo = info.memory_base;
    let acpi_lo = info.acpi_region_memory_base;
    let acpi_hi = info
        .acpi_region_memory_base
        .saturating_add(info.acpi_region_memory_count);

    let mut chunk = [0u64; syscall_abi::MSG_CAP_SLOTS_MAX];
    let mut cn = 0usize;
    {
        let mut push = |slot: u64| {
            if let Some(entry) = chunk.get_mut(cn)
            {
                *entry = slot;
                // `cn` indexed an entry, so it is below the chunk length.
                cn = cn.saturating_add(1);
            }
            if cn == chunk.len()
            {
                // SAFETY: ipc_buf is registered; procmgr_ep carries SEND|GRANT.
                unsafe { send_teardown_round(procmgr_ep, &chunk, ipc_buf) };
                cn = 0;
            }
        };

        for slot in seg.chain(stack).chain(inf)
        {
            push(slot);
        }
        for desc in crate::descriptors(info)
        {
            if desc.cap_type != CapType::Memory
            {
                continue;
            }
            let s = desc.slot;
            if s >= mem_lo && s < mem_reap_floor
            {
                continue;
            }
            if (info.acpi_rsdp_memory_cap != 0 && s == info.acpi_rsdp_memory_cap)
                || (info.dtb_memory_cap != 0 && s == info.dtb_memory_cap)
                || (info.pstore_memory_cap != 0 && s == info.pstore_memory_cap)
                || (info.acpi_region_memory_count != 0 && s >= acpi_lo && s < acpi_hi)
            {
                continue;
            }
            push(s);
        }
        // The free Memory caps MemoryAlloc abandoned while carving bootstrap
        // arenas: memory_split remainders below the floor with no descriptor.
        // Without this the reap's teardown of init's CSpace would free them
        // into the sealed post-handoff buddy, tripping the kernel's post-seal
        // `debug_assert` in a debug build, and their pages would never reach
        // memmgr (`docs/process-lifecycle.md` § Init reap). They carry
        // RETYPE + owns_memory like any RAM memory
        // cap, so memmgr ingests them into its pool.
        for &slot in orphan_memory_caps
        {
            push(slot);
        }
        // The page that carried the spawned services' `SERAPH_LOG` entries
        // (`log_levels::SpawnEnv`): a `MemoryAlloc` page below the floor,
        // or a split product with no descriptor, so the walk above skips it.
        // Every create that lent it has returned, and procmgr deleted its
        // copy before replying. A create refused with `ARGV_ENV_STILL_MAPPED`
        // may have left it mapped read-only in procmgr's copy window, which
        // procmgr never reads again. init withholds the page for its own
        // lifetime, as that reply asks, and it returns to memmgr's pool at
        // init's end, as a std sender's withheld run does at its death; held
        // back past the reap it would free into the sealed buddy.
        if let Some(page) = env_page
        {
            push(page);
        }
    }
    if cn > 0
    {
        // SAFETY: ipc_buf is registered; procmgr_ep carries SEND|GRANT.
        unsafe { send_teardown_round(procmgr_ep, chunk.get(..cn).unwrap_or_default(), ipc_buf) };
    }

    // Notification the cap stream is closed. Procmgr arms the death-EQ
    // observer; the next event with INIT_REAP_CORRELATOR triggers the
    // reap. (Done by this point — REGISTER_INIT_TEARDOWN's first round
    // already bound the EQ.)
    let done = IpcMessage::new(procmgr_labels::INIT_TEARDOWN_DONE);
    // SAFETY: ipc_buf is registered.
    match unsafe { ipc::ipc_call(procmgr_ep, &done, ipc_buf) }
    {
        Ok(reply) if reply.label == ipc::procmgr_errors::SUCCESS =>
        {}
        _ => log(LEVEL_ERROR, "reap-handoff: INIT_TEARDOWN_DONE IPC failed"),
    }
}
