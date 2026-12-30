// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/devmgr/src/caps.rs

//! Bootstrap cap acquisition for devmgr.
//!
//! Receives raw firmware-access caps and an MMIO aperture list from init,
//! plus a full-rights derivation of the root Interrupt range cap. Parsing
//! (MCFG / DTB → ECAM, FADT → `PM1a`) happens later in the `firmware-tables` and
//! `devmgr-firmware` crates; this module owns only the IPC handshake.

use firmware::resource::SpanTable;
use std::os::seraph::StartupInfo;

/// An ACPI reclaimable-region Memory cap with its physical range.
#[derive(Clone, Copy)]
pub struct AcpiRegion
{
    pub slot: u64,
    pub base: u64,
    pub size: u64,
}

/// Framebuffer geometry forwarded by init (originally from the
/// bootloader's GOP query). Stored unboxed; `physical_base == 0` is the
/// "no framebuffer" sentinel.
#[derive(Clone, Copy)]
pub struct FbInfoRaw
{
    pub physical_base: u64,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub pixel_format: u8,
}

/// One boot module init forwards: its cap, its exact size in bytes, and its
/// bundle entry name, the name procmgr verifies its signature under when a
/// process is created from the module.
pub struct BootModule
{
    pub cap: u64,
    pub size: u64,
    pub name: Box<[u8]>,
}

/// Data words one module's name takes in a MODULE round: its
/// `BOOT_MODULE_NAME_LEN` bytes (the install path its signature names),
/// packed little-endian, NUL-padded. Matches init's MODULE round
/// (`services/init/src/service.rs`), which carries one module a round, as the
/// name fills half the round's data words.
const MODULE_NAME_WORDS: usize = boot_protocol::BOOT_MODULE_NAME_LEN / 8;

/// Round kind discriminator on post-R1 bootstrap rounds. Mirrors
/// `init/src/service.rs::kind`.
pub mod kind
{
    pub const MODULE: u64 = 1;
    pub const APERTURE: u64 = 2;
    pub const ACPI_REGION: u64 = 3;
    /// Round carrying the svcmgr publish-authority cap and the arch
    /// shutdown-authority cap (a full-rights `IoPort` derivation on
    /// x86-64, a Reset-only `SbiControl` derivation on RISC-V).
    /// One-shot, always terminal.
    pub const SVCMGR_BUNDLE: u64 = 4;
    /// Round carrying bootloader-discovered framebuffer geometry
    /// (`physical_base`, `width`, `height`, `stride`, `pixel_format`).
    /// Zero caps; data words `[kind, physical_base, w|h<<32,
    /// stride|format<<32]`. Skipped (and devmgr's `fb_info` stays
    /// `None`) when no framebuffer is present.
    pub const FRAMEBUFFER_INFO: u64 = 5;
    /// Cap-less round carrying `(base, size)` pairs, one per extent of RAM
    /// memmgr pools (now or at init's reap): data words `[kind, count,
    /// base, size, ...]`. Read into [`DevmgrCaps::pooled`].
    pub const RAM_EXTENT: u64 = 6;
}

/// Presence-bitmap bits on R1's `data[0]`. Mirrors
/// `init/src/service.rs::present`.
mod present
{
    pub const IRQ_RANGE: u64 = 1 << 0;
    pub const RSDP: u64 = 1 << 1;
    pub const DTB: u64 = 1 << 2;
}

/// The firmware-table authority devmgr reads after bootstrap and never changes:
/// the RSDP and DTB Memory caps and their locations, the ACPI reclaimable
/// regions, devmgr's own address space cap the tables are mapped into, and the
/// arch authority caps. Shared by `Arc` with the registry's worker threads,
/// which serve `QUERY_ACPI_TABLE` and `QUERY_SHUTDOWN_DEVICE` from it.
pub struct Firmware
{
    pub rsdp_memory_cap: u64,
    pub rsdp_page_base: u64,
    pub dtb_memory_cap: u64,
    pub dtb_page_base: u64,
    pub dtb_size: u64,

    // ACPI reclaimable-region Memory caps.
    pub acpi_regions: Vec<AcpiRegion>,

    /// Arch authority caps from the `SVCMGR_BUNDLE` round: the full-rights
    /// `IoPort` on x86-64, the Reset-only `SbiControl` on RISC-V (see
    /// `arch::current::ArchCaps`).
    pub arch: crate::arch::current::ArchCaps,

    /// devmgr's own address space cap, a copy of [`DevmgrCaps::self_aspace`].
    pub self_aspace: u64,
}

impl Firmware
{
    fn new(self_aspace: u64) -> Self
    {
        Self {
            rsdp_memory_cap: 0,
            rsdp_page_base: 0,
            dtb_memory_cap: 0,
            dtb_page_base: 0,
            dtb_size: 0,
            acpi_regions: Vec::new(),
            arch: crate::arch::current::ArchCaps::empty(),
            self_aspace,
        }
    }
}

pub struct DevmgrCaps
{
    // Authority caps from init.
    pub irq_range_cap: u64,

    /// The firmware-table state, set once bootstrap ends.
    pub firmware: std::sync::Arc<Firmware>,

    // MMIO aperture caps — devmgr owns these and carves per-device caps
    // out of them, keeping every remainder.
    pub apertures: SpanTable<u64>,

    /// The held BAR pages: pages of PCI functions' BARs that no bind holds,
    /// moved out of [`Self::apertures`] or given back to them. A hot-added
    /// function's are moved here when its BARs are placed, a boot-scanned
    /// one's behind a managed hotplug slot when its slot is managed, and the
    /// BAR caps of a withdrawn driver's device, or of a bind that failed, are
    /// given back here (`bind::PciDeviceCaps::release`). A bind carves a function's BAR caps
    /// from here first ([`crate::carve_bar`]); a region grant, which carves
    /// from the apertures alone, never reaches them, and no placement in a
    /// slot's windows, which takes only what the apertures hold, lands on
    /// them. A hotplug removal returns those of the removed functions to the
    /// apertures (`firmware::hotplug::remove`).
    pub slot_bars: SpanTable<u64>,

    /// The `Mmio` cap of every scanned ECAM window, kept apart from the
    /// apertures so no BAR carve can reach configuration space: devmgr
    /// carves from it the configuration page of each function it binds,
    /// through which it clears the function's Bus Master Enable when it
    /// withdraws the driver, and of each function acpid accesses
    /// ([`Self::config_pages`]).
    pub config_space: SpanTable<u64>,

    /// The configuration page of each function devmgr has carved one for,
    /// by its address (segment, bus, device, function), kept for the boot:
    /// a bind and acpid's accesses are each given a derivation
    /// (`crate::bind::carve_function_config`).
    pub config_pages: Vec<((u16, u8, u8, u8), u64)>,

    /// The ECAM windows `config_space` holds, to locate a function's
    /// configuration page (`firmware::pci::function_config_phys`).
    pub ecam_windows: Vec<firmware_tables::EcamLocation>,

    /// A derivation of the cap of each of `ecam_windows`, whole, by its
    /// index, through which a system sleep reaches every function's
    /// configuration (`crate::sleep`); 0 for one that could not be derived,
    /// which refuses every sleep.
    pub ecam_caps: Vec<u64>,

    /// The `(base, size)` of every extent of RAM memmgr pools, from init's
    /// [`kind::RAM_EXTENT`] rounds, against which a device's firmware-reserved
    /// ranges are checked; `None` once an extent could not be recorded, so the
    /// set is not known in full.
    pub pooled: Option<Vec<(u64, u64)>>,

    // From StartupInfo / endpoints.
    pub procmgr_ep: u64,
    pub registry_ep: u64,
    pub self_bootstrap_ep: u64,
    pub self_aspace: u64,

    /// The boot modules init forwards, untagged, in delivery order: every
    /// module of the boot bundle outside init's bootstrap set, the driver
    /// modules and the platform description tables.
    /// [`crate::decls::classify_modules`] takes them and tells each by its
    /// content. Each is the module cap, the module's size in bytes (which the
    /// cap, covering whole pages, does not give) and its bundle entry name.
    pub modules: Vec<BootModule>,

    // SEND cap on svcmgr's service endpoint with `PUBLISH_AUTHORITY`
    // badged on. Reserved for devmgr-initiated publications (who
    // publishes the active names: `docs/process-lifecycle.md`
    // § Init → remaining services).
    pub svcmgr_publish_cap: u64,

    /// Bootloader-discovered framebuffer geometry, or `None` when no
    /// framebuffer is present. Populated from init's
    /// [`kind::FRAMEBUFFER_INFO`] bootstrap round.
    pub fb_info: Option<FbInfoRaw>,

    /// devmgr's DMA endpoint and the thread serving it, from which each
    /// DMA-capable device's driver is given its DMA capability; `None` until
    /// `main` starts it, before the first driver spawn.
    pub dma: Option<crate::dma::DmaService>,

    /// The remapping units the IOMMU driver programs and the client devmgr
    /// calls it through; `None` when DMA runs unconfined (no unit, no driver
    /// module, or a driver that did not report ready).
    pub iommu: Option<std::sync::Arc<crate::iommu::Iommu>>,

    /// The boot-time policy's `dma-confinement` setting, which
    /// [`crate::decls::classify_modules`] reads from the policy module before
    /// the first driver starts; required until then, and when no policy
    /// module is handed over or it does not parse.
    pub dma_confinement: boot_policy::DmaConfinement,
}

impl DevmgrCaps
{
    pub fn new(info: &StartupInfo) -> Self
    {
        Self {
            irq_range_cap: 0,
            firmware: std::sync::Arc::new(Firmware::new(info.self_aspace)),
            apertures: SpanTable::new(),
            slot_bars: SpanTable::new(),
            config_space: SpanTable::new(),
            config_pages: Vec::new(),
            ecam_windows: Vec::new(),
            ecam_caps: Vec::new(),
            pooled: Some(Vec::new()),
            procmgr_ep: info.procmgr_endpoint,
            registry_ep: 0,
            self_bootstrap_ep: 0,
            self_aspace: info.self_aspace,
            modules: Vec::new(),
            svcmgr_publish_cap: 0,
            fb_info: None,
            dma: None,
            iommu: None,
            dma_confinement: boot_policy::Policy::FAIL_CLOSED.dma_confinement,
        }
    }
}

// ── Bootstrap plan layout (init → devmgr) ──────────────────────────────────
//
// Round 1 (variable, 1..=4 caps, 4 data words)
//   caps[0] = registry_ep
//   caps[1..] = optional authority caps in this order, per presence bitmap:
//               IRQ_RANGE, RSDP, DTB (only present ones included)
//   data[0] = presence bitmap (bit 0=IRQ, 1=RSDP, 2=DTB)
//   data[1] = rsdp_page_base (valid if RSDP bit set)
//   data[2] = dtb_page_base  (valid if DTB bit set)
//   data[3] = dtb_size       (valid if DTB bit set)
//
// Round 2+ (variable, ≤4 caps, up to MSG_DATA_WORDS_MAX data words)
//   data[0] = round kind (APERTURE / ACPI_REGION / RAM_EXTENT / MODULE /
//             FRAMEBUFFER_INFO / SVCMGR_BUNDLE)
//   APERTURE / ACPI_REGION / MODULE / SVCMGR_BUNDLE:
//     data[1] = count of caps in this round
//     data[2..] = kind-specific payload:
//       APERTURE / ACPI_REGION → (base, size) pairs per cap
//       MODULE → n = data[1] size words (the module's size in bytes), then
//         MODULE_NAME_WORDS words per module, the module's name, its install
//         path (little-endian, NUL-padded); each cap is one boot module,
//         untagged
//       SVCMGR_BUNDLE → no payload; one or two caps (publish, optional
//         arch shutdown); the terminal round
//   RAM_EXTENT: zero caps; data[1] = count of (base, size) pairs,
//     data[2..] = the pairs, one per extent of RAM memmgr pools
//   FRAMEBUFFER_INFO: zero caps; data[1] = physical_base,
//     data[2] = width | height << 32, data[3] = stride | format << 32
//   Terminal round has `done = true`.
//
// log_ep + procmgr_ep arrive via ProcessInfo / StartupInfo, not this protocol.

/// Round 1: the authority-cap handshake. Caps after `registry_ep` appear
/// in the order `IRQ_RANGE`, `RSDP`, `DTB`, restricted to those present
/// in the bitmap at `data[0]`.
fn bootstrap_round1(
    creator: u64,
    ipc_buf: *mut u64,
    caps: &mut DevmgrCaps,
    firmware: &mut Firmware,
) -> Option<()>
{
    // SAFETY: `ipc_buf` is the caller-supplied kernel-registered per-thread IPC buffer page.
    let round1 = unsafe { ipc::bootstrap::request_round(creator, ipc_buf) }
        .inspect_err(|e| std::os::seraph::log!(error: "bootstrap round refused, label={e:#x}"))
        .ok()?;
    if round1.cap_count < 1
    {
        std::os::seraph::log!(error: "no registry endpoint delivered");
        return None;
    }
    caps.registry_ep = round1.caps[0];

    let presence = round1.data[0];
    firmware.rsdp_page_base = round1.data[1];
    firmware.dtb_page_base = round1.data[2];
    firmware.dtb_size = round1.data[3];

    // Caps after the registry endpoint arrive in presence-bit order.
    let mut rest = round1.caps.iter().take(round1.cap_count).skip(1);
    if presence & present::IRQ_RANGE != 0
        && let Some(&cap) = rest.next()
    {
        caps.irq_range_cap = cap;
    }
    if presence & present::RSDP != 0
        && let Some(&cap) = rest.next()
    {
        firmware.rsdp_memory_cap = cap;
    }
    if presence & present::DTB != 0
        && let Some(&cap) = rest.next()
    {
        firmware.dtb_memory_cap = cap;
    }
    Some(())
}

/// Unpack one aperture-batch round into the aperture table. The `.min(4)` is
/// `MSG_CAP_SLOTS_MAX`, the caps one round carries; init sends more rounds
/// for more apertures. An aperture the table cannot record (an empty range,
/// or the table cannot grow) is logged and its cap released.
fn absorb_aperture_round(
    round_caps: &[u64],
    round_cap_count: usize,
    round_data: &[u64; syscall_abi::MSG_DATA_WORDS_MAX],
    caps: &mut DevmgrCaps,
)
{
    let batch_count = usize::try_from(round_data[1]).unwrap_or(usize::MAX);
    let n = batch_count.min(round_cap_count).min(4);
    // Pair `i` of the round (words `2 + 2i` and `3 + 2i`) describes cap `i`.
    let pairs = round_data.as_chunks::<2>().0.iter().skip(1);
    for (&slot, pair) in round_caps.iter().take(n).zip(pairs)
    {
        if slot == 0
        {
            continue;
        }
        let &[base, size] = pair;
        if caps.apertures.insert(slot, base, size) != Ok(true)
        {
            std::os::seraph::log!(
                warn: "aperture {:#x}..{:#x} not recorded, empty or no memory",
                base,
                base.saturating_add(size)
            );
            let _ = syscall::cap_delete(slot);
        }
    }
}

/// Unpack one ACPI-region-batch round. The `.min(4)` is `MSG_CAP_SLOTS_MAX`,
/// the caps one round carries. A region the list cannot grow to hold is
/// logged and its cap released.
fn absorb_acpi_region_round(
    round_caps: &[u64],
    round_cap_count: usize,
    round_data: &[u64; syscall_abi::MSG_DATA_WORDS_MAX],
    firmware: &mut Firmware,
)
{
    let batch_count = usize::try_from(round_data[1]).unwrap_or(usize::MAX);
    let n = batch_count.min(round_cap_count).min(4);
    // Pair `i` of the round (words `2 + 2i` and `3 + 2i`) describes cap `i`.
    let pairs = round_data.as_chunks::<2>().0.iter().skip(1);
    for (&slot, pair) in round_caps.iter().take(n).zip(pairs)
    {
        if slot == 0
        {
            continue;
        }
        let &[base, size] = pair;
        if firmware.acpi_regions.try_reserve(1).is_err()
        {
            std::os::seraph::log!(
                warn: "ACPI region {:#x}..{:#x} not recorded, no memory",
                base,
                base.saturating_add(size)
            );
            let _ = syscall::cap_delete(slot);
            continue;
        }
        firmware.acpi_regions.push(AcpiRegion { slot, base, size });
    }
}

/// Unpack one RAM-extent round into [`DevmgrCaps::pooled`]: `data[1]` pairs
/// follow, bounded by the words the round carries. An extent the list cannot
/// grow to hold is logged and leaves the set unknown (`None`), so every device
/// with a firmware-reserved range is refused rather than checked against part
/// of it.
fn absorb_ram_extent_round(
    round_data: &[u64; syscall_abi::MSG_DATA_WORDS_MAX],
    data_words: usize,
    caps: &mut DevmgrCaps,
)
{
    let count = usize::try_from(round_data[1]).unwrap_or(usize::MAX);
    let n = count.min(data_words.min(round_data.len()).saturating_sub(2) / 2);
    let Some(pooled) = caps.pooled.as_mut()
    else
    {
        return;
    };
    if pooled.try_reserve(n).is_err()
    {
        std::os::seraph::log!(warn: "pooled RAM extents not recorded, no memory");
        caps.pooled = None;
        return;
    }
    for &[base, size] in round_data.as_chunks::<2>().0.iter().skip(1).take(n)
    {
        pooled.push((base, size));
    }
}

/// Unpack one module-cap round: each cap is one boot module, untagged, and
/// `data[2 + i]` is the size in bytes of the module of cap `i`, and with
/// `n = data[1]` modules, words `2 + n + MODULE_NAME_WORDS * i` onward are its
/// name, the bytes up to the first NUL or all of them. The `.min(4)` is
/// `MSG_CAP_SLOTS_MAX`, the caps one round carries. A module whose size or name
/// the round does not carry, whose name is empty, or that the list cannot grow
/// to hold, is logged and its cap released: a retained module cap pins init's
/// donated pool run.
fn absorb_module_round(
    round_caps: &[u64],
    round_cap_count: usize,
    round_data: &[u64; syscall_abi::MSG_DATA_WORDS_MAX],
    round_data_words: usize,
    caps: &mut DevmgrCaps,
)
{
    let n = round_cap_count.min(4);
    let sizes = round_data.get(..round_data_words).unwrap_or(round_data);
    let declared = usize::try_from(round_data[1]).unwrap_or(usize::MAX).min(4);
    for (i, &slot) in round_caps.iter().take(n).enumerate()
    {
        if slot == 0
        {
            continue;
        }
        let Some(&bytes) = sizes.get(i.saturating_add(2))
        else
        {
            std::os::seraph::log!(warn: "boot module released: no size");
            let _ = syscall::cap_delete(slot);
            continue;
        };
        let first = declared
            .saturating_add(2)
            .saturating_add(MODULE_NAME_WORDS.saturating_mul(i));
        let words = first
            .checked_add(MODULE_NAME_WORDS)
            .and_then(|end| sizes.get(first..end));
        let Some(words) = words
        else
        {
            std::os::seraph::log!(warn: "boot module released: no name");
            let _ = syscall::cap_delete(slot);
            continue;
        };
        let mut raw = [0u8; MODULE_NAME_WORDS * 8];
        for (chunk, word) in raw.as_chunks_mut::<8>().0.iter_mut().zip(words)
        {
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        let len = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        if len == 0
        {
            std::os::seraph::log!(warn: "boot module released: empty name");
            let _ = syscall::cap_delete(slot);
            continue;
        }
        let mut name = Vec::new();
        if name.try_reserve_exact(len).is_err() || caps.modules.try_reserve(1).is_err()
        {
            std::os::seraph::log!(warn: "boot module released: no memory to record it");
            let _ = syscall::cap_delete(slot);
            continue;
        }
        name.extend_from_slice(raw.get(..len).unwrap_or(&[]));
        caps.modules.push(BootModule {
            cap: slot,
            size: bytes,
            name: name.into_boxed_slice(),
        });
    }
}

/// Unpack one framebuffer-info round. Zero caps; data words carry the
/// geometry. A `physical_base == 0` leaves `caps.fb_info = None`.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the round packs two fields per data word (`w | h << 32`, `stride | format << 32`); \
              the truncating casts extract each field"
)]
fn absorb_framebuffer_info_round(
    round_data: &[u64; syscall_abi::MSG_DATA_WORDS_MAX],
    caps: &mut DevmgrCaps,
)
{
    let physical_base = round_data[1];
    if physical_base == 0
    {
        caps.fb_info = None;
        return;
    }
    let wh = round_data[2];
    let sf = round_data[3];
    caps.fb_info = Some(FbInfoRaw {
        physical_base,
        width: wh as u32,
        height: (wh >> 32) as u32,
        stride: sf as u32,
        pixel_format: (sf >> 32) as u8,
    });
}

/// Drive the post-R1 bootstrap rounds until init marks the stream done.
fn bootstrap_rounds(
    creator: u64,
    ipc_buf: *mut u64,
    caps: &mut DevmgrCaps,
    firmware: &mut Firmware,
) -> Option<()>
{
    loop
    {
        // SAFETY: `ipc_buf` is the caller-supplied kernel-registered per-thread IPC buffer page.
        let round = unsafe { ipc::bootstrap::request_round(creator, ipc_buf) }
            .inspect_err(|e| std::os::seraph::log!(error: "bootstrap round refused, label={e:#x}"))
            .ok()?;
        let round_kind = round.data[0];
        match round_kind
        {
            kind::APERTURE =>
            {
                absorb_aperture_round(&round.caps, round.cap_count, &round.data, caps);
            }
            kind::ACPI_REGION =>
            {
                absorb_acpi_region_round(&round.caps, round.cap_count, &round.data, firmware);
            }
            kind::RAM_EXTENT =>
            {
                absorb_ram_extent_round(&round.data, round.data_words, caps);
            }
            kind::MODULE =>
            {
                absorb_module_round(
                    &round.caps,
                    round.cap_count,
                    &round.data,
                    round.data_words,
                    caps,
                );
            }
            kind::FRAMEBUFFER_INFO =>
            {
                absorb_framebuffer_info_round(&round.data, caps);
            }
            kind::SVCMGR_BUNDLE =>
            {
                // caps[0] = svcmgr publish-authority cap (always present;
                //           a zero slot indicates init's derive failed and
                //           is treated as a bootstrap fatal).
                // caps[1] = arch shutdown-authority cap: full-rights
                //           IoPort derivation on x86-64, Reset-only
                //           SbiControl derivation on RISC-V. Same slot
                //           either way; `arch::current::ArchCaps`
                //           stores it.
                if round.cap_count < 1 || round.caps[0] == 0
                {
                    std::os::seraph::log!(error: "no svcmgr publish capability delivered");
                    return None;
                }
                caps.svcmgr_publish_cap = round.caps[0];
                if round.cap_count >= 2 && round.caps[1] != 0
                {
                    firmware.arch.absorb_shutdown_authority(round.caps[1]);
                }
            }
            _ =>
            {}
        }
        if round.done
        {
            return Some(());
        }
    }
}

/// Pull devmgr's initial cap set from init via multi-round bootstrap.
///
/// Every failure is logged at error before `None` is returned, so the caller
/// ends the process through `setup_failed` with nothing more to log.
pub fn bootstrap_caps(info: &StartupInfo, ipc_buf: *mut u64) -> Option<DevmgrCaps>
{
    let mut caps = DevmgrCaps::new(info);
    let mut firmware = Firmware::new(info.self_aspace);
    let creator = info.creator_endpoint;
    if creator == 0
    {
        std::os::seraph::log!(error: "no creator endpoint");
        return None;
    }

    bootstrap_round1(creator, ipc_buf, &mut caps, &mut firmware)?;
    bootstrap_rounds(creator, ipc_buf, &mut caps, &mut firmware)?;

    let Some(bootstrap_ep) = std::os::seraph::create_endpoint()
    else
    {
        std::os::seraph::log!(error: "bootstrap endpoint not created");
        return None;
    };
    caps.self_bootstrap_ep = bootstrap_ep;

    caps.firmware = std::sync::Arc::new(firmware);

    Some(caps)
}
