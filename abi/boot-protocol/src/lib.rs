// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// abi/boot-protocol/src/lib.rs

//! Boot protocol types shared between the bootloader and kernel.
//!
//! Defines the [`BootInfo`] structure and associated types that form the
//! contract between the bootloader and the kernel entry point. The crate
//! source is the authoritative layout specification; this module-level
//! comment is an index, not the contract.
//!
//! Structs are `#[repr(C)]` and enums carry a fixed-width integer repr
//! (`#[repr(u32)]` for every enum `BootInfo` carries), all with stable
//! layout. The [`BOOT_PROTOCOL_VERSION`]
//! constant must match between the bootloader and kernel; the kernel halts at
//! entry if the versions differ.
//!
//! See [`README.md`](../README.md) for the compliant-bootloader policy and
//! `core/boot/docs/kernel-handoff.md` for the CPU-state contract at kernel entry.

#![no_std]

pub mod bundle;
pub mod layout;
#[cfg(any(test, kani, fuzzing))]
pub mod property;
pub mod riscv_paging;
pub mod role_guids;
pub mod x86_paging;

pub use layout::{direct_map_ceiling, max_ram_address, mmio_direct_map_regions};

/// Current boot protocol version. Increment on every breaking change to the
/// protocol: the `BootInfo` layout, what a field holds, a requirement on a
/// compliant bootloader, or the CPU entry contract
/// (docs/conventions.md § ABI / wire-protocol versions).
///
/// The kernel enforces **strict equality** against this constant at entry:
/// any mismatch — including a bootloader that is layout-compatible but
/// announces a higher version — is rejected. The rationale is TCB
/// minimization: the kernel refuses to interpret a `BootInfo` whose exact
/// layout it was not compiled against. A protocol bump therefore requires
/// the bootloader and kernel to be updated together in the same commit.
///
/// v4: Added `cpu_count`, `bsp_id`, `cpu_ids`, and `ap_trampoline_page` for
///     SMP bringup.
/// v5: Raised `cpu_ids` to `[u32; 512]`; removed `IommuUnit` from
///     `ResourceType` (IOMMU discovery is userspace-only, done by `devmgr`).
/// v6: Replaced per-device `PlatformResource` array with two narrower
///     descriptors: `kernel_mmio` (arch-specific struct carrying the small
///     MMIO bases the kernel itself consumes) and `mmio_apertures` (coarse
///     non-RAM physical ranges from which the kernel mints MMIO caps).
/// v7: Added `reclaim_ranges: ReclaimSlice` so the bootloader can hand the
///     kernel a list of scratch pages (`BootInfo` page, module descriptor
///     array, memory-map entry array, MMIO aperture array, the
///     reclaim-array page itself, and the bootloader's own transient
///     page-table frames) that are safe to reclaim once
///     the kernel's Phase-7 capability system has consumed them. The
///     slice is backed by a dedicated 4 KiB scratch page; that page is
///     itself the final entry in the array so the kernel reclaims it
///     last. The kernel mints reclaimable Memory caps over each range
///     inside `populate_cspace` so the pages reach userspace through
///     the same `CapDescriptor` path as boot modules.
///     Renamed `ReclaimRange.reserved` to `ReclaimRange.flags` (no
///     on-wire layout change); bit 0 (`RECLAIM_FLAG_LATE`, removed in v33)
///     marks an entry as deferred to the kernel's post-SMP-bringup
///     late-reclaim pass (the AP SIPI trampoline page is the only such
///     entry). All other bits remain reserved (producers MUST write zero).
/// v8: Removed `command_line` / `command_line_len` from `BootInfo` —
///     boot-time configuration moves to GPT type-GUID partition discovery
///     (vfsd-side) and compile-time defaults (ktest options). Added a
///     `name: [u8; 32]` field to [`BootModule`] (NUL-padded) so init can
///     match boot modules by identity instead of ordinal. Introduced the
///     [`bundle`] module: bootloader-loaded modules and init are now
///     packed into a single `\EFI\seraph\bootstrap.bundle` file on the
///     ESP, identified inside the bundle by the same name string carried
///     in `BootModule.name`. The entry named `"init"` is special-cased by
///     the bootloader and pre-parsed as an ELF into [`BootInfo::init_image`];
///     every other entry is exposed verbatim through `BootInfo::modules`.
/// v9: Added `boot_entropy_seed: [u8; 32]` and `boot_entropy_len: u32` so the
///     bootloader can hand the kernel a conditioned early-boot entropy seed
///     obtained from UEFI `EFI_RNG_PROTOCOL` while boot services are live. The
///     kernel absorbs it into the entropy pool at Phase 5, narrowing the
///     boot-time entropy hole before any early kernel consumer draws
///     randomness (the KASLR word is a separate bootloader-side draw).
///     `boot_entropy_len` is `0` when no source was available, in which
///     case the kernel seeds from its remaining sources.
/// v10: [`InitImage`] gained `flags: u32` (bit 0 = [`INIT_IMAGE_FLAG_PIE`]:
///     init is `ET_DYN`; the kernel chooses a load bias and applies the
///     image's `RELATIVE` relocations before mapping), plus `rela_phys: u64`
///     and `rela_size: u64` — the physical address and byte size of the
///     pre-located `.rela.dyn` table — and `relro_vaddr: u64` /
///     `relro_size: u64` — the `PT_GNU_RELRO` span (unbiased link VAs) the
///     kernel maps read-only once relocations are applied. All four are
///     zero when absent. `ET_EXEC` init images carry `flags = 0` and zeroed
///     relocation/RELRO fields and load exactly as before.
/// v11: The riscv64 [`KernelMmio`] variant gained `timebase_freq: u64` (the
///     `time` CSR frequency in Hz, from ACPI RHCT or the DTB `/cpus`
///     `timebase-frequency` property; zero when undiscovered) and
///     `hart_caps: u64` (ISA-capability bits the bootloader positively
///     confirmed on every enabled hart; bit 0 = [`HART_CAP_SSTC`]). The
///     kernel timer refuses to boot without Sstc and a discovered
///     timebase; there is no compiled-in frequency fallback.
/// v12: `hart_caps` gained bits 1–3 ([`HART_CAP_SVPBMT`],
///     [`HART_CAP_SVINVAL`], [`HART_CAP_SVNAPOT`] — the RVA23 supervisor
///     paging extensions). No layout change. The kernel's riscv64 paging
///     initialization refuses to boot unless all three are confirmed.
/// v13: Added `vmgenid_paddr: u64` — physical address of the 16-byte ACPI
///     VMGENID (VM Generation ID) GUID buffer, discovered by the bootloader
///     from the QEMU VMGENID SSDT (`VGIA` named DWORD, patched with the
///     `etc/vmgenid_guid` blob base; the GUID lives at offset 40 into that
///     blob and `vmgenid_paddr` already includes the offset). Zero when
///     absent. The kernel's entropy subsystem polls the GUID and forces a
///     pre-output reseed of every per-CPU generator on a generation change
///     (whole-VM-snapshot resume).
/// v14: Added `direct_map_base: u64` and `kaslr_flags: u32` (KASLR, #252).
///     The bootloader chooses the direct-map virtual base (the paging
///     mode's kernel-half base, randomized when KASLR entropy is available
///     and the `nokaslr` override knob is absent) and records which layout
///     dimensions were randomized and from which entropy source in
///     `kaslr_flags`. `kernel_virtual_base` / `init_image.entry_point` may
///     carry a KASLR-biased kernel image base; a `kernel_virtual_base`
///     above [`layout::KERNEL_LINK_BASE`] MUST carry
///     [`KASLR_IMAGE_RANDOMIZED`], and the kernel halts at Phase 0
///     otherwise. The shared layout helpers
///     ([`max_ram_address`], [`direct_map_ceiling`],
///     [`mmio_direct_map_regions`]) keep the bootloader's window
///     selection and the kernel's Phase-3 guard on identical arithmetic.
/// v15: riscv64 `KernelMmio` gained `plic_ndev: u64`, the number of PLIC
///     interrupt sources the firmware reports (DTB `riscv,ndev`, or the ACPI
///     MADT PLIC structure's total external interrupt sources). Zero when
///     undiscovered. The kernel sizes its PLIC programming and the IRQ
///     routing table from it.
/// v16: On x86-64 the bootloader enables 5-level paging (`CR4.LA57`) when
///     CPUID reports LA57, so the kernel may be entered on a PML5 root; the
///     kernel takes its paging depth from `CR4.LA57` at entry
///     ([`x86_paging`]), and `direct_map_base` lies at or above that
///     depth's kernel-half floor. No layout change.
/// v17: `MAX_APERTURES` rose from 16 to 256, the capacity of the
///     aperture array's page, so `mmio_apertures.count` may reach 256. No
///     layout change.
/// v18: `cpu_ids` moved out of the `BootInfo` page: it is now the physical
///     address of `cpu_count` hardware IDs in pages of their own, sized from
///     the firmware's CPU count, where it was an inline `[u32; MAX_CPUS]`.
///     `MAX_IOAPICS` rose from 8 to 128, growing `KernelMmio`, and
///     [`MAX_BOOT_MODULES`] (85) bounds `modules.count`. `MAX_APERTURES` is
///     gone: the aperture array is sized from the firmware's memory map, so
///     `mmio_apertures.count` has no protocol bound.
/// v19: [`MAX_CPUS`] rose from 512 to 8192, a sanity ceiling no structure is
///     sized from, so `cpu_count` may reach 8192. No layout change.
/// v20: The riscv64 [`KernelMmio`] gained `aplic` ([`AplicDomain`], the
///     supervisor-level APLIC domain) and `imsic` ([`ImsicLayout`], the
///     supervisor-level IMSIC interrupt files), from the ACPI MADT (RINTC,
///     IMSIC and APLIC structures) or the DTB (`riscv,aplic`, `riscv,imsics`);
///     zero when the platform reports none. `hart_caps` gained bit 4
///     ([`HART_CAP_SSAIA`]).
/// v21: The riscv64 [`KernelMmio`] lost `plic_base`, `plic_size` and
///     `plic_ndev`: the kernel drives AIA only, so `aplic` and `imsic` are
///     its interrupt controllers, and `uart_base` is now its first field.
/// v22: The last entry of `modules` is the trust store the bootloader
///     verified the kernel and the bundle against, named
///     [`TRUST_STORE_MODULE`] in pages of its own, so `modules` is never
///     empty and the bundle supplies at most `MAX_BOOT_MODULES - 1` modules.
///     A bundle module's `size` is its whole signed object, signature
///     trailer included; the trust store's is the store's own length. No
///     layout change.
/// v23: [`BOOT_MODULE_NAME_LEN`] rose from 32 to 256 (`objsig::NAME_MAX`),
///     so [`BootModule`] grew from 48 to 272 bytes and the module array
///     spans the pages its entries need. A bundle module's name is the
///     install path its signature names. [`MAX_BOOT_MODULES`] stays 85.
/// v24: Added `boot_device` ([`BootDevice`]), appended to `BootInfo`: the
///     boot ESP's GPT `HardDrive` descriptor (partition number, start LBA, size
///     and unique partition GUID) and the PCI location (segment, bus, device,
///     function) of the controller beneath it, which the bootloader reads from
///     the loaded image's device path while boot services run. Each part is
///     flagged present or all zero; the kernel checks the record and carries
///     it to init.
/// v25: `hart_caps` gained bit 5 ([`HART_CAP_ZAWRS`]). No layout change. The
///     kernel's idle loop waits with `WRS.NTO` on its idle wake word when it is
///     confirmed, and with `WFI` otherwise.
/// v26: Added `pstore` ([`PstoreRegion`]), appended to `BootInfo`: the
///     persistent-store region the bootloader reserves as `Loaded` memory at
///     the base an earlier boot recorded, its size [`PSTORE_REGION_BYTES`], and
///     [`PSTORE_FRESH`] when no earlier boot's bytes can be in it; all zero when
///     the bootloader reserved none.
/// v27: Added `numa` ([`NumaInfo`]), appended to `BootInfo`: the NUMA node
///     of each CPU and of each RAM range, and the distances between the nodes,
///     which the bootloader decodes from the ACPI SRAT and SLIT, or from the
///     device tree's `numa-node-id` and `distance-map`; all zero when the
///     firmware names no topology.
/// v28: The riscv64 [`KernelMmio`]'s `aplic` (one [`AplicDomain`]) became
///     `aplics` ([`AplicDomains`]): every supervisor-level APLIC domain the
///     firmware names, up to [`MAX_APLICS`], with the count of those past the
///     bound. [`AplicDomain`] gained `gsi_base`, the interrupt id its source 0
///     stands at, and its `sources` narrowed to a `u32`; its size is unchanged.
/// v29: The image's tree moved under `/system`, and the install path that
///     names each bundle entry and each [`BootModule`] moved with it: the
///     configuration names under [`bundle::CONFIG_PREFIX`] (`/system/config/`,
///     formerly `/config/`), the platform tables under
///     [`bundle::PLATFORM_TABLE_PREFIX`] (`/system/config/devmgr/platform/`),
///     [`bundle::POLICY_ENTRY_NAME`] and [`bundle::INDEX_ENTRY_NAME`] (under
///     `/system/config/boot/`), and the boot modules (`/system/services/`,
///     ktest's `/system/tests/ktest`). No layout change.
/// v30: The [`TRUST_STORE_MODULE`] module is a trust store of version 3: a
///     21-byte header that carries the built-in lock, and anchors that may
///     carry the `MACHINE_LOCAL` flag (docs/signing.md § Trust Store). It holds
///     only the anchors whose keys the bootloader holds this boot: the
///     built-in anchors and the enrolled roots whose key files matched their
///     pins. No `BootInfo` layout change.
/// v31: `hart_caps` gained bit 6 ([`HART_CAP_ZICFISS`]). No layout change. The
///     kernel runs on supervisor shadow stacks when it is confirmed and the
///     firmware lets it, and without them otherwise.
/// v32: On riscv64 [`direct_map_ceiling`], which `direct_map_base` must leave
///     room for, covers the UART, the APLIC domains and the IMSIC files that lie
///     above RAM ([`layout::riscv_mmio_windows`]), as it covers the x86-64
///     interrupt controllers. No layout change.
/// v33: `reclaim_ranges` no longer records the `ap_trampoline_page`, which the
///     kernel keeps for restarting an application processor. Removed
///     `RECLAIM_FLAG_LATE`; every bit of [`ReclaimRange::flags`] is reserved. No
///     layout change.
/// v34: Added `sleep` ([`SleepRegisters`]), appended to `BootInfo`: the
///     registers a system sleep is entered through and the address of the
///     Firmware ACPI Control Structure, which the bootloader decodes from the
///     FADT; all zero when the firmware names no way to sleep.
pub const BOOT_PROTOCOL_VERSION: u32 = 34;

// ── Memory map ───────────────────────────────────────────────────────────────

/// Classification of a physical memory region.
///
/// This enum intentionally collapses the ~15 UEFI `EFI_MEMORY_TYPE` values
/// into a small, consumer-facing set. Distinctions within each variant below
/// are not preserved; downstream code MUST NOT assume any sub-kind.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum MemoryType
{
    /// Available for use by the kernel.
    ///
    /// Subsumes `EfiConventionalMemory`, and — after `ExitBootServices` —
    /// `EfiBootServicesCode` and `EfiBootServicesData`.
    Usable = 0,
    /// In use by the kernel image or boot modules.
    ///
    /// Subsumes `EfiLoaderCode` and `EfiLoaderData` for the regions the
    /// bootloader deliberately staged for kernel consumption.
    Loaded = 1,
    /// Reserved by firmware or hardware; must not be used, but for what the
    /// kernel writes there itself ([`MemoryMapSlice`]).
    ///
    /// Subsumes every UEFI variant that is not safely writable by the
    /// kernel after exit: `EfiRuntimeServicesCode`, `EfiRuntimeServicesData`,
    /// `EfiACPIMemoryNVS`, `EfiMemoryMappedIO`, `EfiMemoryMappedIOPortSpace`,
    /// `EfiPalCode`, `EfiUnusableMemory`, and anything unknown to the
    /// translator. The kernel cannot distinguish genuine device MMIO from
    /// firmware-exclusive regions via this enum; MMIO intended for driver
    /// use is delivered separately via [`MmioApertureSlice`].
    Reserved = 2,
    /// Firmware (ACPI) tables; exposed to userspace read-only and never returned to the allocator.
    ///
    /// Subsumes `EfiACPIReclaimMemory`.
    AcpiReclaimable = 3,
    /// Persistent memory (NVDIMM or similar).
    ///
    /// Subsumes `EfiPersistentMemory`.
    Persistent = 4,
}

/// A single entry in the physical memory map.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct MemoryMapEntry
{
    /// Physical base address of the region.
    pub physical_base: u64,
    /// Size of the region in bytes.
    pub size: u64,
    /// Classification of the region.
    pub memory_type: MemoryType,
}

/// A slice of [`MemoryMapEntry`] values, passed by physical address.
///
/// Entries are sorted by `physical_base` in ascending order and do not
/// overlap — the kernel may rely on both invariants without
/// re-validating. `Loaded` regions containing boot modules may be
/// reclaimed once the kernel has consumed them.
///
/// The kernel must not write to `Reserved` regions, with two exceptions: the
/// waking vectors of the FACS that `BootInfo.sleep` names
/// ([`SleepRegisters`]), and the device registers the handover names for the
/// kernel's own use. So the kernel's direct map keeps `Reserved` ranges below
/// the highest RAM address mapped, and writable.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct MemoryMapSlice
{
    /// Physical address of the first entry. Null if `count` is zero.
    pub entries: *const MemoryMapEntry,
    /// Number of entries.
    pub count: u64,
}

// SAFETY: MemoryMapSlice contains raw pointers to boot-time physical memory.
// The bootloader guarantees these pointers are valid until the kernel explicitly
// reclaims the regions. Sharing across threads is safe because the boot sequence
// is single-threaded; the kernel reads the map before SMP is active.
unsafe impl Send for MemoryMapSlice {}
// SAFETY: Same rationale as Send; the map is read-only after population.
unsafe impl Sync for MemoryMapSlice {}

// ── Boot modules ─────────────────────────────────────────────────────────────

/// Length of a [`BootModule::name`], NUL-padded: a name of the full length
/// has no NUL. `objsig::NAME_MAX`, the longest name an object is signed
/// under, so every install path fits whole.
///
/// Matches [`bundle::ENTRY_NAME_LEN`] so the bootloader can copy the bundle
/// entry's name verbatim into `BootModule.name`.
pub const BOOT_MODULE_NAME_LEN: usize = 256;

/// Maximum number of boot modules a `BootInfo` lists (`modules.count`), a
/// static-footprint budget: the bootloader sizes the module array to the
/// boot's own count, at most this many [`BootModule`] entries (six pages).
/// The bundle's modules number one fewer, since the [`TRUST_STORE_MODULE`]
/// takes a slot. A bundle with more is refused by name, by the bootloader and
/// the kernel alike.
pub const MAX_BOOT_MODULES: usize = 85;

/// Name of the boot module that holds the trust store the bootloader verified
/// the kernel and the bundle against (docs/signing.md § Trust Store). The
/// bootloader copies the store into a page allocation of its own and lists it
/// after the bundle's modules; a bundle entry of this name is refused.
pub const TRUST_STORE_MODULE: &[u8] = b"trust-store";

/// A boot module loaded by the bootloader.
///
/// Every module but one is a `\EFI\seraph\bootstrap.bundle` entry (see
/// [`bundle`]): an ELF executable for an early userspace service (procmgr,
/// devmgr, drivers, etc.) or a data entry (a platform description table, the
/// log-level configuration), each a signed object the bootloader verified
/// (docs/signing.md). The one other is the [`TRUST_STORE_MODULE`]. `name`
/// carries the module's name, the install path its signature names, so init
/// can match modules by identity instead of position in the array.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct BootModule
{
    /// Name copied verbatim from the bundle entry header, NUL-padded to
    /// [`BOOT_MODULE_NAME_LEN`] bytes, or [`TRUST_STORE_MODULE`]. The
    /// bundle's entry named `"init"` is consumed by the bootloader as the
    /// userspace init image, and the bundle's signed index
    /// ([`bundle::INDEX_ENTRY_NAME`]) by its verification; neither appears
    /// here, and every other entry is exposed as a `BootModule`.
    pub name: [u8; BOOT_MODULE_NAME_LEN],
    /// Physical base address of the module data.
    pub physical_base: u64,
    /// Size of the module data in bytes (file size, not page-rounded size):
    /// for a bundle entry the whole signed object, its signature trailer
    /// included.
    pub size: u64,
}

/// A slice of [`BootModule`] values, passed by physical address.
///
/// The module set is the entries of `\EFI\seraph\bootstrap.bundle` minus
/// the `"init"` entry the bootloader consumes for [`BootInfo::init_image`]
/// and the bundle's signed index ([`bundle::INDEX_ENTRY_NAME`]), then the
/// [`TRUST_STORE_MODULE`].
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ModuleSlice
{
    /// Physical address of the first entry. Null if `count` is zero.
    pub entries: *const BootModule,
    /// Number of entries.
    pub count: u64,
}

// SAFETY: Same rationale as MemoryMapSlice.
unsafe impl Send for ModuleSlice {}
// SAFETY: Same rationale as MemoryMapSlice.
unsafe impl Sync for ModuleSlice {}

// ── Init pre-parsed segments ──────────────────────────────────────────────────

/// Permission flags for a loaded ELF segment.
///
/// Read permission is implied for every loaded segment — there is no
/// execute-only or write-only variant. A producer encountering an ELF
/// segment whose ELF `p_flags` bits express `PF_X` without `PF_R` MUST
/// map it as [`ReadExecute`](Self::ReadExecute) (read is necessary for
/// instruction fetch to be observable alongside other accesses and for
/// the kernel's page-table builder to encode a coherent PTE). Similarly,
/// `PF_W` without `PF_R` is mapped as [`ReadWrite`](Self::ReadWrite).
/// `W^X` (simultaneous `PF_W` and `PF_X`) MUST be rejected by the
/// producer, not silently collapsed.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SegmentFlags
{
    /// Readable, not writable, not executable (e.g. rodata).
    Read = 0,
    /// Readable and writable (e.g. data/bss).
    ReadWrite = 1,
    /// Readable and executable (e.g. text).
    ReadExecute = 2,
}

/// One pre-parsed ELF LOAD segment for init.
///
/// The bootloader pre-parses init's ELF and produces this array so the kernel
/// does not need an ELF parser to load init. The kernel maps each segment
/// directly from the provided physical addresses.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct InitSegment
{
    /// Physical base address where this segment was loaded by the bootloader.
    pub phys_addr: u64,
    /// ELF virtual address this segment is mapped at.
    pub virt_addr: u64,
    /// Size of the segment in memory (`p_memsz`; may exceed file data).
    pub size: u64,
    /// Page permissions for this segment.
    pub flags: SegmentFlags,
}

/// Maximum number of ELF LOAD segments in init.
///
/// Must match the bootloader's segment array capacity.
///
/// Eight is provably sufficient: the in-tree init links to four LOAD segments
/// on `x86_64`, and the bootloader fails the load with an error on a ninth
/// rather than truncating.
pub const INIT_MAX_SEGMENTS: usize = 8;

/// Maximum number of logical CPUs a `BootInfo` lists: a sanity ceiling, above
/// any shipping part (a two-socket SMT system has 768 logical CPUs, an
/// eight-socket 192-core SMT one 3072) with headroom. No structure is sized
/// from it: the kernel sizes every per-CPU structure and CPU set from the boot's
/// `cpu_count`.
///
/// Producers MUST cap `cpu_count` at this value and diagnose truncation;
/// consumers may assume `cpu_count <= MAX_CPUS`.
pub const MAX_CPUS: usize = 8192;

/// Maximum number of NUMA nodes a `BootInfo` names ([`NumaInfo`]): a sanity
/// ceiling, above any shipping machine (an eight-socket part split four ways
/// per socket has 32 nodes, and memory-only nodes add a few more) with
/// headroom. It bounds the node distance matrix, `node_count` squared bytes.
/// A producer whose firmware names more nodes hands the kernel none.
pub const MAX_NUMA_NODES: usize = 256;

/// Maximum number of RAM ranges a [`NumaInfo`] lists: a sanity ceiling, four
/// for each of [`MAX_NUMA_NODES`] (firmware lists a node's RAM as one range,
/// or a few split by holes). A producer whose firmware lists more hands the
/// kernel no topology.
pub const MAX_NUMA_RANGES: usize = 1024;

/// [`InitImage::flags`] bit 0: init is a position-independent executable
/// (`ET_DYN`). The kernel chooses a load bias, applies the image's
/// `RELATIVE` relocations (located by [`InitImage::rela_phys`] /
/// [`InitImage::rela_size`]), and biases every segment VA and the entry
/// point before mapping.
pub const INIT_IMAGE_FLAG_PIE: u32 = 1 << 0;

/// Pre-parsed init ELF information provided by the bootloader.
///
/// The bootloader fully parses init's ELF and populates this structure so the
/// kernel can load init without containing an ELF parser. The kernel creates
/// init's address space by mapping each [`InitSegment`] directly.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct InitImage
{
    /// Virtual entry point of init (`e_entry` from the ELF header). For a
    /// PIE image this is the unbiased link-VA entry; the kernel adds its
    /// chosen load bias.
    pub entry_point: u64,
    /// Pre-parsed LOAD segments. Valid entries occupy `[0..segment_count]`.
    /// For a PIE image the `virt_addr` fields are unbiased link VAs.
    pub segments: [InitSegment; INIT_MAX_SEGMENTS],
    /// Number of valid entries in `segments`.
    pub segment_count: u32,
    /// Image flags; see [`INIT_IMAGE_FLAG_PIE`]. All other bits are
    /// reserved (producers MUST write zero).
    pub flags: u32,
    /// Physical address of the image's `.rela.dyn` table within the loaded
    /// segment bytes; zero when the image carries no relocations.
    pub rela_phys: u64,
    /// Byte size of the `.rela.dyn` table; zero when absent.
    pub rela_size: u64,
    /// Link VA of the `PT_GNU_RELRO` region (unbiased); zero when absent.
    /// The kernel maps the covered pages read-only after applying
    /// relocations.
    pub relro_vaddr: u64,
    /// Byte size of the `PT_GNU_RELRO` region; zero when absent.
    pub relro_size: u64,
}

// ── Framebuffer ──────────────────────────────────────────────────────────────

/// Pixel format of the framebuffer.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PixelFormat
{
    /// Red–Green–Blue–Padding, 8 bits per channel.
    Rgbx8 = 0,
    /// Blue–Green–Red–Padding, 8 bits per channel.
    Bgrx8 = 1,
}

/// Framebuffer description provided by the bootloader.
///
/// When `physical_base` is zero, no framebuffer is available. The kernel and
/// early drivers must handle this case gracefully.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct FramebufferInfo
{
    /// Physical base address of the framebuffer. Zero if no framebuffer.
    pub physical_base: u64,
    /// Width in pixels.
    pub width: u32,
    /// Height in pixels.
    pub height: u32,
    /// Bytes per row (may exceed `width × bytes_per_pixel`).
    pub stride: u32,
    /// Pixel format.
    pub pixel_format: PixelFormat,
}

impl FramebufferInfo
{
    /// Return a zeroed `FramebufferInfo` indicating no framebuffer is present.
    #[must_use]
    pub const fn empty() -> Self
    {
        Self {
            physical_base: 0,
            width: 0,
            height: 0,
            stride: 0,
            pixel_format: PixelFormat::Rgbx8,
        }
    }

    /// Size of the serialised form in bytes.
    pub const SIZE: usize = core::mem::size_of::<Self>();

    /// Serialise into `buf`. Returns `None` if the buffer is shorter than
    /// [`Self::SIZE`].
    #[must_use]
    pub fn to_bytes(&self, buf: &mut [u8]) -> Option<()>
    {
        if buf.len() < Self::SIZE
        {
            return None;
        }
        // SAFETY: buf has sufficient length; Self is repr(C) POD.
        unsafe {
            core::ptr::copy_nonoverlapping(
                core::ptr::from_ref(self).cast::<u8>(),
                buf.as_mut_ptr(),
                Self::SIZE,
            );
        }
        Some(())
    }

    /// Deserialise from a byte slice. Returns `None` if `bytes` is shorter
    /// than [`Self::SIZE`] or carries a `pixel_format` discriminant outside
    /// the known set.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self>
    {
        if bytes.len() < Self::SIZE
        {
            return None;
        }
        // Parse field-by-field. Constructing a `PixelFormat` whose
        // discriminant is outside its declared variants is UB; validate
        // before materialising the enum.
        let physical_base = u64::from_le_bytes(bytes.get(0..8)?.try_into().ok()?);
        let width = u32::from_le_bytes(bytes.get(8..12)?.try_into().ok()?);
        let height = u32::from_le_bytes(bytes.get(12..16)?.try_into().ok()?);
        let stride = u32::from_le_bytes(bytes.get(16..20)?.try_into().ok()?);
        let pf_raw = u32::from_le_bytes(bytes.get(20..24)?.try_into().ok()?);
        let pixel_format = match pf_raw
        {
            0 => PixelFormat::Rgbx8,
            1 => PixelFormat::Bgrx8,
            _ => return None,
        };
        Some(Self {
            physical_base,
            width,
            height,
            stride,
            pixel_format,
        })
    }
}

/// Schema version of the [`FramebufferInfo`] payload exchanged via
/// devmgr's `QUERY_DEVICE_INFO`. Bump whenever the struct layout
/// changes; callers verify this value before deserialising.
pub const FRAMEBUFFER_INFO_VERSION: u32 = 1;

// ── Kernel MMIO (arch-specific) ──────────────────────────────────────────────
//
// `KernelMmio` carries the small set of platform facts the kernel itself
// reads during its own operation (interrupts, timer). It is not a general
// capability surface — the kernel consumes it directly; the one exception
// is RISC-V, where the kernel mints a single `Mmio` cap over the console
// UART range (`uart_base`/`uart_size`), which may also lie inside an
// aperture (docs/device-management.md). The `mmio_apertures` slice below is
// the capability-minting surface.
//
// Shape is arch-specific: each arch's fields are the values that arch's
// kernel actually uses.

/// One I/O APIC instance description (x86-64).
///
/// ACPI MADT type 1 (`IOAPIC`) supplies `id`, `phys_base`, and `gsi_base`
/// for each I/O APIC. Real systems typically have one; the array in
/// [`KernelMmio`] admits up to [`MAX_IOAPICS`].
#[cfg(target_arch = "x86_64")]
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct IoApicEntry
{
    /// APIC ID reported by the MADT record.
    pub id: u32,
    /// Physical base address of the I/O APIC register window.
    pub phys_base: u64,
    /// Global system interrupt number of the first pin on this IOAPIC.
    pub gsi_base: u32,
}

/// Maximum number of I/O APICs the bootloader records.
///
/// A multi-socket server exposes one or more I/O APICs per PCI Express root complex,
/// a few dozen on the largest; 128 covers them inline, at 24 B each, in the
/// `BootInfo` page. Oversize MADTs are truncated at this bound with a
/// diagnostic.
#[cfg(target_arch = "x86_64")]
pub const MAX_IOAPICS: usize = 128;

/// Kernel-facing MMIO bases on x86-64.
///
/// Fields are what `core/kernel/src/arch/x86_64/` needs to reach the interrupt
/// controllers today. The COM1 UART is I/O-port-mapped (not MMIO) and is
/// not included.
#[cfg(target_arch = "x86_64")]
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct KernelMmio
{
    /// Physical base of the local APIC register window. On Q35 / every
    /// currently targeted host this is `0xFEE0_0000`, but MADT
    /// `LocalApicAddress` or the later `LocalApicAddressOverride` entry
    /// may relocate it.
    pub lapic_base: u64,
    /// Number of valid entries in [`Self::ioapics`].
    pub ioapic_count: u32,
    /// I/O APIC instances discovered in the MADT. `[ioapic_count..]` is zeroed.
    pub ioapics: [IoApicEntry; MAX_IOAPICS],
}

#[cfg(target_arch = "x86_64")]
impl KernelMmio
{
    /// Zeroed `KernelMmio` for bootloaders that cannot populate it (e.g.
    /// ACPI tables absent). The kernel falls back to its hardcoded
    /// constants when the corresponding field is zero.
    #[must_use]
    #[expect(
        clippy::large_stack_frames,
        reason = "the returned `KernelMmio` (about 3 KiB: 128 `IoApicEntry`s of 24 B) and its \
                  temporaries; on the bootloader's own 128 KiB stack (the kernel evaluates it \
                  only in a constant)"
    )]
    pub const fn zero() -> Self
    {
        Self {
            lapic_base: 0,
            ioapic_count: 0,
            ioapics: [IoApicEntry {
                id: 0,
                phys_base: 0,
                gsi_base: 0,
            }; MAX_IOAPICS],
        }
    }
}

/// Kernel-facing platform description on RISC-V 64: the MMIO bases plus the
/// two non-MMIO hart facts (`timebase_freq`, `hart_caps`) the kernel's own
/// initialization consumes before any userspace exists.
///
/// Fields are what `core/kernel/src/arch/riscv64/` needs today. CLINT is not
/// included because S-mode arms the timer through the Sstc `stimecmp` CSR,
/// not CLINT MMIO.
#[cfg(target_arch = "riscv64")]
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct KernelMmio
{
    /// Physical base of the kernel console UART (ns16550-compatible).
    pub uart_base: u64,
    /// Size of the UART register window in bytes.
    pub uart_size: u64,
    /// Frequency of the `time` CSR in Hz, from the ACPI RHCT
    /// `TimeBaseFrequency` field or the DTB `/cpus` `timebase-frequency`
    /// property. Zero when neither source provided it; the kernel timer
    /// treats an undiscovered timebase as fatal (no compiled-in default).
    pub timebase_freq: u64,
    /// ISA-capability bits the bootloader positively confirmed on every
    /// enabled hart (bit 0 = [`HART_CAP_SSTC`], bit 1 = [`HART_CAP_SVPBMT`],
    /// bit 2 = [`HART_CAP_SVINVAL`], bit 3 = [`HART_CAP_SVNAPOT`], bit 4 =
    /// [`HART_CAP_SSAIA`], bit 5 = [`HART_CAP_ZAWRS`], bit 6 =
    /// [`HART_CAP_ZICFISS`]). Each firmware source
    /// ORs in the bits it can confirm; zero means undiscovered or absent.
    pub hart_caps: u64,
    /// The supervisor-level APLIC domains: each ACPI MADT APLIC structure, or
    /// each DTB `riscv,aplic` node whose `msi-parent` is the supervisor-level
    /// IMSIC. Empty when neither source reported one. The kernel has no
    /// default: without a usable domain it halts at Phase 5.
    pub aplics: AplicDomains,
    /// The supervisor-level IMSIC interrupt files, from the ACPI MADT IMSIC
    /// and RINTC structures or the DTB `riscv,imsics` node wired to the
    /// harts' supervisor external interrupt. All zero when neither source
    /// reported one, or when a hart's file does not lie at
    /// [`ImsicLayout::s_file_address`] of its hart ID. The kernel has no
    /// default: without a layout it halts at Phase 4.
    pub imsic: ImsicLayout,
}

// The `HART_CAP_*` constants are deliberately not gated on
// `target_arch = "riscv64"`: the DTB/ACPI hart-capability parsers that
// produce them live in arch-neutral bootloader modules that are compiled
// (though never called) on x86-64 builds. Only the riscv64 `KernelMmio`
// struct that carries the bits stays arch-gated.

/// riscv64 `hart_caps` bit 0: every enabled hart implements Sstc
/// (the `stimecmp` supervisor timer CSR).
pub const HART_CAP_SSTC: u64 = 1 << 0;

/// riscv64 `hart_caps` bit 1: every enabled hart implements Svpbmt
/// (page-based memory types, PTE bits \[62:61\]).
pub const HART_CAP_SVPBMT: u64 = 1 << 1;

/// riscv64 `hart_caps` bit 2: every enabled hart implements Svinval
/// (fine-grained address-translation cache invalidation: `sinval.vma`
/// bracketed by `sfence.w.inval` / `sfence.inval.ir`).
pub const HART_CAP_SVINVAL: u64 = 1 << 2;

/// riscv64 `hart_caps` bit 3: every enabled hart implements Svnapot
/// (naturally-aligned power-of-two contiguous translations, PTE bit 63).
pub const HART_CAP_SVNAPOT: u64 = 1 << 3;

/// riscv64 `hart_caps` bit 4: every enabled hart implements Ssaia (the
/// supervisor-level Advanced Interrupt Architecture CSRs: `siselect`,
/// `sireg`, `stopei`, `stopi`).
pub const HART_CAP_SSAIA: u64 = 1 << 4;

/// riscv64 `hart_caps` bit 5: every enabled hart implements Zawrs (the
/// wait-on-reservation-set instructions `WRS.NTO` and `WRS.STO`).
pub const HART_CAP_ZAWRS: u64 = 1 << 5;

/// riscv64 `hart_caps` bit 6: every enabled hart implements Zicfiss (shadow
/// stacks: `sspush`, `sspopchk` and the `ssp` CSR).
pub const HART_CAP_ZICFISS: u64 = 1 << 6;

// `AplicDomain` and `ImsicLayout` are not gated on `target_arch = "riscv64"`
// for the reason the `HART_CAP_*` constants are not: the arch-neutral firmware
// parsers that produce them are compiled, and host-tested, on every arch.

/// One APLIC interrupt domain (RISC-V Advanced Interrupt Architecture): its
/// register window, the number of wired sources it implements (sources
/// `1..=sources`), and where its sources lie in the riscv64 interrupt id
/// space: source `s` is interrupt id `gsi_base + s`
/// (`abi/boot-protocol/README.md` § riscv64 Interrupt Ids). All fields zero
/// when no domain was reported.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AplicDomain
{
    /// Physical base of the domain's register window.
    pub base: u64,
    /// Size of the register window in bytes.
    pub size: u64,
    /// Number of interrupt sources the domain implements.
    pub sources: u32,
    /// The interrupt id below the domain's source 1: the ACPI MADT APLIC
    /// structure's Global System Interrupt Base, or on a devicetree machine
    /// the sum of the sources of the domains below it
    /// (`abi/boot-protocol/README.md` § riscv64 Interrupt Ids).
    pub gsi_base: u32,
}

impl AplicDomain
{
    /// The all-zero domain: none reported.
    #[must_use]
    pub const fn zero() -> Self
    {
        Self {
            base: 0,
            size: 0,
            sources: 0,
            gsi_base: 0,
        }
    }
}

/// Maximum number of APLIC domains the bootloader hands over.
///
/// A machine has one supervisor-level APLIC domain per socket or I/O die; 32
/// covers the largest multi-socket designs inline, at 24 B each, in the
/// `BootInfo` page. A domain past the bound is counted in
/// [`AplicDomains::dropped`], which the bootloader and the kernel log.
pub const MAX_APLICS: usize = 32;

/// The supervisor-level APLIC domains the firmware names, in the order the
/// bootloader found them, at most [`MAX_APLICS`] of them.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AplicDomains
{
    /// Number of valid entries in [`Self::domains`].
    pub count: u32,
    /// Number of domains the firmware named past [`MAX_APLICS`], which are
    /// not handed over.
    pub dropped: u32,
    /// The domains; `[count..]` is zeroed.
    pub domains: [AplicDomain; MAX_APLICS],
}

impl AplicDomains
{
    /// No domain.
    #[must_use]
    pub const fn zero() -> Self
    {
        Self {
            count: 0,
            dropped: 0,
            domains: [AplicDomain::zero(); MAX_APLICS],
        }
    }

    /// Append `domain`, or count it in [`Self::dropped`] once
    /// [`MAX_APLICS`] are held.
    pub fn push(&mut self, domain: AplicDomain)
    {
        if let Some(slot) = self.domains.get_mut(self.count as usize)
        {
            *slot = domain;
            self.count = self.count.saturating_add(1);
        }
        else
        {
            self.dropped = self.dropped.saturating_add(1);
        }
    }

    /// The valid entries: the first [`Self::count`], at most
    /// [`MAX_APLICS`].
    #[must_use]
    pub fn as_slice(&self) -> &[AplicDomain]
    {
        let count = (self.count as usize).min(MAX_APLICS);
        self.domains.get(..count).unwrap_or_default()
    }

    /// Whether no domain is held.
    #[must_use]
    pub const fn is_empty(&self) -> bool
    {
        self.count == 0
    }
}

/// The supervisor-level interrupt files of an IMSIC (RISC-V Advanced
/// Interrupt Architecture), as the address layout that locates each hart's
/// file. All fields zero when no IMSIC was reported.
///
/// A hart's files occupy `2^guest_index_bits` consecutive 4 KiB pages, its
/// supervisor-level file the first of them; the hart's region lies at its hart
/// index times that size, within its group, and group `g` lies at
/// `g << group_index_shift` from [`Self::base`] (the AIA specification's
/// IMSIC memory region layout). The bootloader reports a layout only when
/// every enabled hart's file lies where [`Self::s_file_address`] puts it for
/// that hart's ID.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ImsicLayout
{
    /// Physical address of the supervisor-level file of group 0, hart index
    /// 0; zero when no IMSIC was reported.
    pub base: u64,
    /// Number of interrupt identities each supervisor-level file implements
    /// (identities `1..=ids`).
    pub ids: u32,
    /// Width of the guest-file index: each hart has `2^guest_index_bits`
    /// pages of files.
    pub guest_index_bits: u8,
    /// Width of the hart index within a group.
    pub hart_index_bits: u8,
    /// Width of the group index.
    pub group_index_bits: u8,
    /// Bit position of the group index in a file address.
    pub group_index_shift: u8,
}

impl ImsicLayout
{
    /// The all-zero layout: none reported.
    #[must_use]
    pub const fn zero() -> Self
    {
        Self {
            base: 0,
            ids: 0,
            guest_index_bits: 0,
            hart_index_bits: 0,
            group_index_bits: 0,
            group_index_shift: 0,
        }
    }

    /// Physical address of the supervisor-level file of the hart whose hart
    /// ID is `hart_id`: [`Self::base`] plus [`Self::s_file_offset`].
    ///
    /// `None` when [`Self::base`] is zero, when [`Self::s_file_offset`] is
    /// `None`, or when the address overflows.
    #[must_use]
    pub fn s_file_address(&self, hart_id: u64) -> Option<u64>
    {
        if self.base == 0
        {
            return None;
        }
        self.base.checked_add(self.s_file_offset(hart_id)?)
    }

    /// Offset from [`Self::base`] of the supervisor-level file of the hart
    /// whose hart ID is `hart_id`, taking the ID's low `hart_index_bits` bits
    /// as its hart index and the bits above them as its group index:
    /// `(group << group_index_shift) + (index << (12 + guest_index_bits))`.
    ///
    /// `None` when the group index is past `2^group_index_bits`, or a width
    /// lies outside the AIA specification's ranges (guest index bits at most
    /// 6, hart index bits at most 15, group index bits at most 7, and, with
    /// any group bits, a group shift in `24..=55` above the hart-index field).
    /// [`Self::base`] is not read.
    #[must_use]
    pub fn s_file_offset(&self, hart_id: u64) -> Option<u64>
    {
        let guest = u32::from(self.guest_index_bits);
        let hart = u32::from(self.hart_index_bits);
        let group = u32::from(self.group_index_bits);
        let shift = u32::from(self.group_index_shift);
        if guest > 6 || hart > 15 || group > 7
        {
            return None;
        }
        let index_shift = 12u32.checked_add(guest)?;
        if group > 0 && (!(24..=55).contains(&shift) || shift < index_shift.checked_add(hart)?)
        {
            return None;
        }
        let index = hart_id & (1u64 << hart).checked_sub(1)?;
        let group_index = hart_id >> hart;
        if group_index >> group != 0
        {
            return None;
        }
        // At most 7 group bits at a shift of at most 55, and at most 15 index
        // bits at 18 or below: neither term nor their sum overflows.
        let group_offset = if group == 0 { 0 } else { group_index << shift };
        group_offset.checked_add(index << index_shift)
    }
}

#[cfg(target_arch = "riscv64")]
impl KernelMmio
{
    /// Zeroed `KernelMmio` for bootloaders that cannot populate it. The
    /// kernel falls back to its hardcoded constant when `uart_base` is zero;
    /// a zero `aplic`, `imsic`, `timebase_freq` or `hart_caps` is fatal at
    /// its initialization instead.
    #[must_use]
    pub const fn zero() -> Self
    {
        Self {
            uart_base: 0,
            uart_size: 0,
            timebase_freq: 0,
            hart_caps: 0,
            aplics: AplicDomains::zero(),
            imsic: ImsicLayout::zero(),
        }
    }
}

// ── MMIO apertures ───────────────────────────────────────────────────────────

/// A coarse-grained MMIO physical range covering some subset of the
/// platform's non-RAM address space.
///
/// Each entry the kernel's Phase 6 validates is a region from which the kernel
/// mints one `Mmio` capability (MAP | WRITE) and hands it to init; Phase 6
/// rejects an entry that intersects RAM (`core/kernel/docs/initialization.md`
/// § Phase 6). Userspace narrows these to per-device ranges with
/// `SYS_CAP_DERIVE` and distributes them to drivers. Apertures are
/// intentionally coarse; device-level enumeration is `devmgr`'s job from
/// ACPI/DTB passthrough.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct MmioAperture
{
    /// Physical base address of the aperture (page-aligned).
    pub phys_base: u64,
    /// Size of the aperture in bytes (page-aligned, non-zero).
    pub size: u64,
}

/// A slice of [`MmioAperture`] values, passed by physical address.
///
/// Entries are sorted by `phys_base` ascending and do not overlap.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct MmioApertureSlice
{
    /// Physical address of the first entry. Null if `count` is zero.
    pub entries: *const MmioAperture,
    /// Number of entries.
    pub count: u64,
}

// SAFETY: Same rationale as MemoryMapSlice — boot-time physical memory,
// produced pre-ExitBootServices and read-only after handoff.
unsafe impl Send for MmioApertureSlice {}
// SAFETY: Same rationale as MemoryMapSlice.
unsafe impl Sync for MmioApertureSlice {}

// ── Reclaimable bootloader scratch ───────────────────────────────────────────

/// A contiguous range of physical pages the bootloader allocated for its own
/// scratch use and which becomes reclaim-safe once the kernel's Phase-7
/// capability system has consumed it.
///
/// The kernel walks the [`ReclaimSlice`] in [`BootInfo`] in
/// `cap::mint_reclaim_memory_caps`, which `init_capability_system` calls after
/// `populate_cspace` (Phase 7), mints one reclaimable `MemoryObject` cap per
/// range, and inserts each into the root `CSpace` so the cap reaches
/// userspace through the standard `CapDescriptor` path. The kernel MUST NOT
/// dereference a recorded range once the cap minted over it can reach
/// userspace (Phase 9).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ReclaimRange
{
    /// Page-aligned physical base address.
    pub phys_base: u64,
    /// Number of 4 KiB pages covered. Non-zero.
    ///
    /// The `u32` width keeps the entry at 16 bytes and still spans 16 TiB,
    /// far beyond any bootloader scratch range.
    pub page_count: u32,
    /// Reserved; producers MUST write zero.
    pub flags: u32,
}

/// Maximum number of [`ReclaimRange`] entries one 4 KiB reclaim-array page
/// can hold. The bootloader allocates a dedicated 4 KiB page for the array
/// and indexes into it; 256 × 16 B = 4 KiB exactly.
///
/// The reference bootloader records one entry per fixed scratch allocation,
/// one for its whole page-table frame pool, and one per bundle gap around the
/// boot modules, a count it bounds below this capacity at compile time
/// (core/boot/src/main.rs `MAX_RECLAIM_ENTRIES`); it halts on overflow rather
/// than truncating.
pub const MAX_RECLAIM_RANGES: usize = 256;

/// A slice of [`ReclaimRange`] values, passed by physical address.
///
/// Stored in `BootInfo` as a `(*const ReclaimRange, u64)` slice so the
/// underlying array lives in its own dedicated 4 KiB scratch page,
/// avoiding inline pressure on the `BootInfo` page-fit budget. The
/// array's backing page is itself one of the recorded entries — the
/// kernel reclaims it via `cap::mint_reclaim_memory_caps` once the
/// scan completes.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ReclaimSlice
{
    /// Physical address of the first entry. Null if `count` is zero.
    pub entries: *const ReclaimRange,
    /// Number of entries.
    pub count: u64,
}

// SAFETY: Same rationale as MemoryMapSlice — boot-time physical memory,
// produced pre-ExitBootServices and read-only after handoff.
unsafe impl Send for ReclaimSlice {}
// SAFETY: Same rationale as MemoryMapSlice.
unsafe impl Sync for ReclaimSlice {}

// ── Boot device ──────────────────────────────────────────────────────────────

/// [`BootDevice::flags`] bit 0: the `esp_*` fields hold the boot ESP's GPT
/// `HardDrive` descriptor.
pub const BOOT_DEVICE_ESP: u32 = 1 << 0;

/// [`BootDevice::flags`] bit 1: the `pci_*` fields hold the PCI location of
/// the controller beneath the boot ESP.
pub const BOOT_DEVICE_PCI: u32 = 1 << 1;

/// The device the firmware booted from, as the bootloader read it from the
/// device path of its own loaded image while boot services ran
/// (`core/boot/docs/boot-flow.md` § Step 1): the boot ESP's GPT `HardDrive`
/// descriptor, and the PCI location of the controller that serves the disk
/// holding it, from `EFI_PCI_IO_PROTOCOL.GetLocation`.
///
/// The two parts are independent: each is reported when the firmware
/// reports it, with its bit of [`Self::flags`] set, and is otherwise all
/// zero, its bit clear. Every byte is a field's, [`Self::reserved`] included,
/// so the record has no implicit padding. A compliant bootloader writes a
/// record [`Self::check`] accepts; the kernel halts on any other.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BootDevice
{
    /// Which parts are present: [`BOOT_DEVICE_ESP`], [`BOOT_DEVICE_PCI`].
    /// Every other bit is zero.
    pub flags: u32,
    /// The boot ESP's partition number, its 1-based index in the disk's GPT
    /// partition entry array.
    pub esp_partition_number: u32,
    /// The boot ESP's first logical block on its disk.
    pub esp_start_lba: u64,
    /// The boot ESP's size in logical blocks.
    pub esp_size_lba: u64,
    /// The boot ESP's unique partition GUID, in the byte order of its GPT
    /// partition entry, which the `HardDrive` node carries unchanged.
    pub esp_partition_guid: [u8; 16],
    /// PCI segment group of the controller.
    pub pci_segment: u16,
    /// PCI bus number of the controller, as the firmware numbered the buses.
    pub pci_bus: u8,
    /// PCI device number of the controller, at most 31.
    pub pci_device: u8,
    /// PCI function number of the controller, at most 7.
    pub pci_function: u8,
    /// Zero.
    pub reserved: [u8; 3],
}

/// Why [`BootDevice::check`] refuses a record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootDeviceDefect
{
    /// A bit of [`BootDevice::flags`] other than [`BOOT_DEVICE_ESP`] and
    /// [`BOOT_DEVICE_PCI`] is set.
    UnknownFlags,
    /// A byte of [`BootDevice::reserved`] is not zero.
    ReservedNonzero,
    /// [`BOOT_DEVICE_ESP`] is clear and an `esp_*` field is not zero.
    AbsentEspNonzero,
    /// [`BOOT_DEVICE_PCI`] is clear and a `pci_*` field is not zero.
    AbsentPciNonzero,
    /// The ESP's partition number is zero; GPT partition numbers start at 1.
    EspPartitionZero,
    /// The ESP's size is zero.
    EspEmpty,
    /// The ESP's last block lies past the 64-bit block range.
    EspWraps,
    /// The PCI device number is above 31 or the function number above 7.
    PciOutOfRange,
}

impl BootDeviceDefect
{
    /// The defect as a fixed phrase, for the kernel's fatal message.
    #[must_use]
    pub const fn as_str(self) -> &'static str
    {
        match self
        {
            Self::UnknownFlags => "unknown flag bits",
            Self::ReservedNonzero => "nonzero reserved bytes",
            Self::AbsentEspNonzero => "ESP fields set without the ESP flag",
            Self::AbsentPciNonzero => "PCI fields set without the PCI flag",
            Self::EspPartitionZero => "ESP partition number zero",
            Self::EspEmpty => "ESP size zero",
            Self::EspWraps => "ESP extent wraps",
            Self::PciOutOfRange => "PCI device or function out of range",
        }
    }
}

impl BootDevice
{
    /// The record of a boot whose firmware reported neither part.
    #[must_use]
    pub const fn none() -> Self
    {
        Self {
            flags: 0,
            esp_partition_number: 0,
            esp_start_lba: 0,
            esp_size_lba: 0,
            esp_partition_guid: [0; 16],
            pci_segment: 0,
            pci_bus: 0,
            pci_device: 0,
            pci_function: 0,
            reserved: [0; 3],
        }
    }

    /// Whether the record is one a compliant bootloader writes: only the two
    /// known flag bits, zero reserved bytes, an absent part all zero, a
    /// present ESP of a nonzero partition number and size whose extent fits
    /// the 64-bit block range, and a present PCI location whose device and
    /// function numbers lie within the PCI ranges.
    ///
    /// # Errors
    /// The first [`BootDeviceDefect`] the record carries, in the order the
    /// variants are declared.
    pub fn check(&self) -> Result<(), BootDeviceDefect>
    {
        if self.flags & !(BOOT_DEVICE_ESP | BOOT_DEVICE_PCI) != 0
        {
            return Err(BootDeviceDefect::UnknownFlags);
        }
        if self.reserved != [0; 3]
        {
            return Err(BootDeviceDefect::ReservedNonzero);
        }
        let esp_zero = self.esp_partition_number == 0
            && self.esp_start_lba == 0
            && self.esp_size_lba == 0
            && self.esp_partition_guid == [0; 16];
        if self.flags & BOOT_DEVICE_ESP == 0 && !esp_zero
        {
            return Err(BootDeviceDefect::AbsentEspNonzero);
        }
        let pci_zero = self.pci_segment == 0
            && self.pci_bus == 0
            && self.pci_device == 0
            && self.pci_function == 0;
        if self.flags & BOOT_DEVICE_PCI == 0 && !pci_zero
        {
            return Err(BootDeviceDefect::AbsentPciNonzero);
        }
        if self.flags & BOOT_DEVICE_ESP != 0
        {
            if self.esp_partition_number == 0
            {
                return Err(BootDeviceDefect::EspPartitionZero);
            }
            if self.esp_size_lba == 0
            {
                return Err(BootDeviceDefect::EspEmpty);
            }
            // The last block, start + size - 1, must be a 64-bit LBA.
            let last = self
                .esp_size_lba
                .checked_sub(1)
                .and_then(|blocks| self.esp_start_lba.checked_add(blocks));
            if last.is_none()
            {
                return Err(BootDeviceDefect::EspWraps);
            }
        }
        if self.flags & BOOT_DEVICE_PCI != 0 && (self.pci_device > 31 || self.pci_function > 7)
        {
            return Err(BootDeviceDefect::PciOutOfRange);
        }
        Ok(())
    }
}

// ── Persistent store (protocol version 26) ──────────────────────────────────

/// Size in bytes of the persistent-store region ([`PstoreRegion`]): 16 pages.
/// The kernel owns the first page (its header, `PstoreHeader` in
/// abi/syscall); the rest holds logd's ring of retained log entries.
pub const PSTORE_REGION_BYTES: u64 = 64 * 1024;

/// [`PstoreRegion::flags`] bit 0: the bootloader reserved the region at a base
/// no earlier boot recorded, so its bytes are not an earlier boot's and the
/// kernel zeroes them.
pub const PSTORE_FRESH: u32 = 1 << 0;

/// The persistent-store region: RAM the bootloader reserves at the same
/// physical base on every boot, so that what one boot writes there can be
/// read on the next boot after a warm reset (core/boot/docs/boot-flow.md
/// § Persistent store). The memory map reports it as [`MemoryType::Loaded`];
/// the kernel keeps it out of the RAM it hands out and gives it to init as
/// one Memory capability whose mappings write through to memory.
///
/// All zero when the bootloader reserved none: the `nopstore` knob, or a
/// reservation the firmware refused.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PstoreRegion
{
    /// Physical base address; page-aligned.
    pub physical_base: u64,
    /// Size in bytes: [`PSTORE_REGION_BYTES`], or zero when absent.
    pub size: u64,
    /// [`PSTORE_FRESH`]; no other bit is defined.
    pub flags: u32,
    /// Zero.
    pub reserved: u32,
}

/// Why the kernel refuses a [`PstoreRegion`] (`PstoreRegion::check`).
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PstoreDefect
{
    /// A flag other than [`PSTORE_FRESH`], or a nonzero `reserved`.
    UnknownFlags = 0,
    /// The base is not page-aligned.
    Unaligned = 1,
    /// The size is not [`PSTORE_REGION_BYTES`].
    WrongSize = 2,
    /// No single `Loaded` memory-map entry holds the whole region.
    NotLoaded = 3,
    /// The region overlaps another range the `BootInfo` names.
    Overlaps = 4,
}

impl PstoreRegion
{
    /// The record of a boot with no region.
    pub const NONE: Self = Self {
        physical_base: 0,
        size: 0,
        flags: 0,
        reserved: 0,
    };

    /// Whether the bootloader reserved a region (a nonzero size).
    #[must_use]
    pub const fn is_present(&self) -> bool
    {
        self.size != 0
    }

    /// Check a present region against the memory map `map` and the other
    /// physical ranges `(base, size)` the `BootInfo` names, `others`.
    ///
    /// # Errors
    /// The first [`PstoreDefect`] the region carries, in the order the
    /// variants are declared.
    pub fn check(
        &self,
        map: &[MemoryMapEntry],
        mut others: impl Iterator<Item = (u64, u64)>,
    ) -> Result<(), PstoreDefect>
    {
        const PAGE: u64 = 4096;
        if self.flags & !PSTORE_FRESH != 0 || self.reserved != 0
        {
            return Err(PstoreDefect::UnknownFlags);
        }
        if !self.physical_base.is_multiple_of(PAGE)
        {
            return Err(PstoreDefect::Unaligned);
        }
        if self.size != PSTORE_REGION_BYTES
        {
            return Err(PstoreDefect::WrongSize);
        }
        let base = self.physical_base;
        let end = base.checked_add(self.size).ok_or(PstoreDefect::NotLoaded)?;
        let held = map.iter().any(|e| {
            e.memory_type == MemoryType::Loaded
                && e.physical_base <= base
                && e.physical_base
                    .checked_add(e.size)
                    .is_some_and(|e_end| end <= e_end)
        });
        if !held
        {
            return Err(PstoreDefect::NotLoaded);
        }
        if others.any(|(o_base, o_size)| {
            o_size != 0 && o_base < end && base < o_base.saturating_add(o_size)
        })
        {
            return Err(PstoreDefect::Overlaps);
        }
        Ok(())
    }
}

// ── System sleep (protocol version 34) ───────────────────────────────────────

/// [`SleepRegisters::kind`] of a platform with no way to sleep; every other
/// field is then zero.
pub const SLEEP_KIND_NONE: u32 = 0;

/// [`SleepRegisters::kind`] of ACPI fixed hardware: `control` is
/// `PM1a_CNT_BLK`, `control_b` is `PM1b_CNT_BLK` or none, each a 16-bit
/// register in the I/O space, and `status` is none.
pub const SLEEP_KIND_FIXED: u32 = 1;

/// [`SleepRegisters::kind`] of hardware-reduced ACPI: `control` is
/// `SLEEP_CONTROL_REG` and `status` is `SLEEP_STATUS_REG`, each an 8-bit
/// register in either space, and `control_b` is none.
pub const SLEEP_KIND_REDUCED: u32 = 2;

/// [`SleepRegister::space`] of a field that names no register.
pub const SLEEP_SPACE_NONE: u32 = 0;

/// [`SleepRegister::space`] of a register in the I/O space.
pub const SLEEP_SPACE_IO: u32 = 1;

/// [`SleepRegister::space`] of a register in memory.
pub const SLEEP_SPACE_MEMORY: u32 = 2;

/// Bytes of the Firmware ACPI Control Structure (FACS) that hold its fields:
/// the least length, and the alignment, ACPI 6.5 § 5.2.10 gives it.
pub const FACS_BYTES: u64 = 64;

/// Where one sleep register lies.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SleepRegister
{
    /// The port, or the physical address; zero for none.
    pub address: u64,
    /// `SLEEP_SPACE_*`.
    pub space: u32,
    /// Zero.
    pub reserved: u32,
}

impl SleepRegister
{
    /// No register.
    pub const NONE: Self = Self {
        address: 0,
        space: SLEEP_SPACE_NONE,
        reserved: 0,
    };

    /// The register at port `port`.
    #[must_use]
    pub const fn io(port: u64) -> Self
    {
        Self {
            address: port,
            space: SLEEP_SPACE_IO,
            reserved: 0,
        }
    }

    /// The register at physical address `address`.
    #[must_use]
    pub const fn memory(address: u64) -> Self
    {
        Self {
            address,
            space: SLEEP_SPACE_MEMORY,
            reserved: 0,
        }
    }

    /// Whether this is a register of `width` bytes at a non-zero multiple of
    /// `width`: in the I/O space, all of it at or below port 0xFFFF; in
    /// memory, outside every RAM entry of `map`.
    fn is_register(&self, width: u64, map: &[MemoryMapEntry]) -> bool
    {
        const PORT_END: u64 = 0x1_0000;
        let Some(end) = self.address.checked_add(width)
        else
        {
            return false;
        };
        self.reserved == 0
            && self.address != 0
            && self.address.is_multiple_of(width)
            && match self.space
            {
                SLEEP_SPACE_IO => end <= PORT_END,
                SLEEP_SPACE_MEMORY => !meets_ram(map, self.address, end),
                _ => false,
            }
    }
}

/// Whether `[base, end)` shares an address with an entry of `map` that is not
/// [`MemoryType::Reserved`]: the RAM and the ACPI tables, over which the kernel
/// mints capabilities by the map.
fn meets_ram(map: &[MemoryMapEntry], base: u64, end: u64) -> bool
{
    map.iter().any(|e| {
        e.memory_type != MemoryType::Reserved
            && e.physical_base < end
            && base < e.physical_base.saturating_add(e.size)
    })
}

/// How the machine enters a system sleep on x86-64: the registers and the
/// FACS the FADT names (docs/power-management.md § The Sleep Entry). The
/// kernel takes them from here alone, so no caller names one and the kernel
/// reads no ACPI table. The riscv64 kernel sleeps through the SBI and reads
/// none of it.
///
/// All zero when the FADT, a register the kind needs, or the FACS is absent
/// or malformed.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SleepRegisters
{
    /// `SLEEP_KIND_*`.
    pub kind: u32,
    /// Zero.
    pub reserved: u32,
    /// The sleep control register: the one a caller's capability covers.
    pub control: SleepRegister,
    /// The second control register, written with the first, or
    /// [`SleepRegister::NONE`].
    pub control_b: SleepRegister,
    /// The sleep status register, or [`SleepRegister::NONE`].
    pub status: SleepRegister,
    /// Physical address of the FACS, which holds the address the firmware
    /// resumes at.
    pub facs: u64,
}

/// Why the kernel refuses a [`SleepRegisters`] (`SleepRegisters::check`).
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SleepDefect
{
    /// An unknown kind, or a nonzero `reserved`.
    UnknownKind = 0,
    /// A register the kind needs is absent, misaligned, past its space or in
    /// RAM, or one the kind does not have is present.
    BadRegister = 1,
    /// The FACS is absent, not aligned to [`FACS_BYTES`], or not below the
    /// highest RAM address, past which the direct map does not reach.
    BadFacs = 2,
    /// The FACS shares an address with memory or an aperture that a boot
    /// capability is minted over.
    FacsExposed = 3,
}

impl SleepRegisters
{
    /// The record of a platform with no way to sleep.
    pub const NONE: Self = Self {
        kind: SLEEP_KIND_NONE,
        reserved: 0,
        control: SleepRegister::NONE,
        control_b: SleepRegister::NONE,
        status: SleepRegister::NONE,
        facs: 0,
    };

    /// Whether the bootloader found a way to sleep.
    #[must_use]
    pub const fn is_present(&self) -> bool
    {
        self.kind != SLEEP_KIND_NONE
    }

    /// The bytes, or ports, the control register spans.
    #[must_use]
    pub const fn control_width(&self) -> u64
    {
        if self.kind == SLEEP_KIND_FIXED { 2 } else { 1 }
    }

    /// The registers that lie in memory, as `(base, size)`: those of a present
    /// record that passes [`check`](Self::check) against the memory map `map`,
    /// the minted ranges apart. None for any other record.
    pub fn memory_registers(
        &self,
        map: &[MemoryMapEntry],
    ) -> impl Iterator<Item = (u64, u64)> + Clone + use<>
    {
        let usable = self.is_present() && self.check(map, core::iter::empty()).is_ok();
        let width = self.control_width();
        [self.control, self.control_b, self.status]
            .into_iter()
            .filter(move |register| usable && register.space == SLEEP_SPACE_MEMORY)
            .map(move |register| (register.address, width))
    }

    /// Check a present record against the memory map `map` and `minted`, the
    /// physical ranges `(base, size)` the kernel mints boot capabilities over
    /// apart from the map: the MMIO apertures, the RSDP's page and the device
    /// tree, which can lie in [`MemoryType::Reserved`] memory.
    ///
    /// # Errors
    /// The first [`SleepDefect`] the record carries, in the order the
    /// variants are declared.
    pub fn check(
        &self,
        map: &[MemoryMapEntry],
        mut minted: impl Iterator<Item = (u64, u64)>,
    ) -> Result<(), SleepDefect>
    {
        if self.reserved != 0
        {
            return Err(SleepDefect::UnknownKind);
        }
        let width = self.control_width();
        let registers = match self.kind
        {
            SLEEP_KIND_FIXED =>
            {
                self.control.space == SLEEP_SPACE_IO
                    && self.control.is_register(width, map)
                    && (self.control_b == SleepRegister::NONE
                        || (self.control_b.space == SLEEP_SPACE_IO
                            && self.control_b.is_register(width, map)))
                    && self.status == SleepRegister::NONE
            }
            SLEEP_KIND_REDUCED =>
            {
                self.control.is_register(width, map)
                    && self.control_b == SleepRegister::NONE
                    && self.status.is_register(width, map)
            }
            _ => return Err(SleepDefect::UnknownKind),
        };
        if !registers
        {
            return Err(SleepDefect::BadRegister);
        }
        let facs = self.facs;
        let facs_end = facs
            .checked_add(FACS_BYTES)
            .filter(|&end| end <= max_ram_address(map))
            .ok_or(SleepDefect::BadFacs)?;
        if facs == 0 || !facs.is_multiple_of(FACS_BYTES)
        {
            return Err(SleepDefect::BadFacs);
        }
        if meets_ram(map, facs, facs_end)
            || minted.any(|(base, size)| {
                base < facs_end && facs < base.saturating_add(size) && size != 0
            })
        {
            return Err(SleepDefect::FacsExposed);
        }
        Ok(())
    }
}

// ── BootInfo ─────────────────────────────────────────────────────────────────

/// Boot information structure populated by the bootloader and passed to the
/// kernel entry point.
///
/// All pointer and resource-address fields hold **physical addresses**; the
/// exceptions are `kernel_virtual_base` and `direct_map_base` (kernel virtual
/// addresses) and the link VAs in `init_image`. The kernel converts the
/// physical ones via its direct physical map once paging is fully
/// established.
///
/// The `version` field must equal [`BOOT_PROTOCOL_VERSION`]; the kernel halts
/// if it does not.
#[repr(C)]
#[derive(Debug)]
pub struct BootInfo
{
    /// Protocol version. Must equal [`BOOT_PROTOCOL_VERSION`].
    pub version: u32,

    /// Physical memory map describing all address ranges.
    pub memory_map: MemoryMapSlice,

    /// Physical base address of the loaded kernel image.
    ///
    /// On x86-64 the whole image, `[kernel_physical_base,
    /// kernel_physical_base + kernel_size)`, MUST lie below 4 GiB: the kernel's
    /// root page table sits in the image, and the AP trampoline loads it into
    /// CR3 with a 32-bit move from protected mode. RISC-V places no bound.
    pub kernel_physical_base: u64,
    /// ELF virtual base address of the kernel image: [`layout::KERNEL_LINK_BASE`]
    /// plus a slide that is a multiple of [`layout::IMAGE_SLIDE_ALIGN`].
    ///
    /// A nonzero slide MUST be a KASLR draw reported with
    /// [`KASLR_IMAGE_RANDOMIZED`]; the kernel validates both at Phase 0 and
    /// halts otherwise (`core/kernel/docs/initialization.md` § Phase 0).
    pub kernel_virtual_base: u64,
    /// Total span of the kernel ELF LOAD segments in bytes.
    pub kernel_size: u64,

    /// Pre-parsed init ELF information.
    ///
    /// The bootloader fully parses init's ELF and provides the entry point and
    /// segment array so the kernel can map init without an ELF parser.
    pub init_image: InitImage,

    /// Additional boot modules: the bundle's entries other than `init` and
    /// the signed index (ELF images for early services, and data entries),
    /// then the [`TRUST_STORE_MODULE`]; see the [`bundle`] module for the wire
    /// format and the `init` entry name special-cased by the bootloader.
    pub modules: ModuleSlice,

    /// Framebuffer, if available. `physical_base == 0` means no framebuffer.
    pub framebuffer: FramebufferInfo,

    /// Physical address of the ACPI RSDP (x86-64). Zero on RISC-V or if absent.
    ///
    /// Passed through for userspace consumption (`devmgr`). The kernel does
    /// not parse ACPI tables.
    pub acpi_rsdp: u64,

    /// Physical address of the Device Tree blob (RISC-V). Zero on x86-64 or if absent.
    ///
    /// Passed through for userspace consumption (`devmgr`). The kernel reads
    /// only the FDT header, to size the blob (core/kernel/docs/initialization.md
    /// § Phase 3: Kernel Page Tables); it does not parse the tree.
    pub device_tree: u64,

    /// Arch-specific platform facts the kernel itself consumes.
    ///
    /// Not a general capability surface (on RISC-V the kernel mints one
    /// `Mmio` cap over the console UART range; see the `KernelMmio` section
    /// comment). The kernel reads these values directly during its own
    /// initialisation (interrupt controller, timer). Fields
    /// not populated by the bootloader are zero; per-field docs on
    /// [`KernelMmio`] state whether the kernel falls back to a compiled-in
    /// default or refuses to boot.
    pub kernel_mmio: KernelMmio,

    /// Coarse-grained MMIO apertures from which the kernel mints
    /// `Mmio` capabilities.
    ///
    /// One cap minted per entry the kernel's Phase 6 validates, handed to
    /// init, narrowed and distributed by userspace. Replaces the per-device
    /// `PlatformResource` array from protocol versions 4 and 5.
    pub mmio_apertures: MmioApertureSlice,

    // ── SMP fields (added in protocol version 4) ──────────────────────────────
    /// Number of logical CPUs present and usable: the BSP at `cpu_ids[0]`
    /// plus the APs at `cpu_ids[1..cpu_count]`, at most [`MAX_CPUS`].
    ///
    /// The bootloader derives it from the ACPI MADT (enabled or
    /// online-capable Local APIC / Local x2APIC entries on x86-64, enabled
    /// RINTC entries on RISC-V) or, on RISC-V without ACPI, the DTB `/cpus`
    /// harts, as `core/boot/docs/boot-flow.md` § Step 9 specifies.
    /// Always at least 1 (the BSP).
    pub cpu_count: u32,

    /// Hardware identifier of the bootstrap processor (BSP).
    ///
    /// On x86-64: APIC ID of the BSP (the x2APIC ID from CPUID leaf 0x0B
    /// when available, else CPUID.01H:EBX[31:24]).
    /// On RISC-V: hart ID of the booting hart (from `EFI_RISCV_BOOT_PROTOCOL`).
    pub bsp_id: u32,

    /// Physical address of the hardware identifiers of all CPUs, `cpu_count`
    /// `u32`s indexed by logical CPU index, in pages of their own outside this
    /// one (a bootloader reclaim range).
    ///
    /// `cpu_ids[0]` is always the BSP (`bsp_id`). `cpu_ids[1..cpu_count]` are
    /// the APs in discovery order.
    ///
    /// On x86-64: LAPIC / x2APIC IDs from the ACPI MADT.
    /// On RISC-V: hart IDs.
    ///
    /// The kernel reads the array through its direct map, so it lies in RAM
    /// the memory map describes; it is never null.
    pub cpu_ids: *const u32,

    /// Physical address of a 4 KiB page reserved for the AP startup
    /// trampoline. The kernel writes AP startup code into this page before
    /// bringing secondary processors online.
    ///
    /// Arch-specific constraints on the physical address:
    /// - **x86-64**: MUST be below 1 MiB. The SIPI vector encodes the
    ///   real-mode start address in bits `[19:12]` of the IPI ICR, so the
    ///   trampoline must live in the first megabyte.
    /// - **RISC-V**: any 4 KiB frame. SBI HSM (`HART_START`) accepts any
    ///   physical address for the entry point, so no placement constraint
    ///   applies beyond page alignment.
    ///
    /// The kernel keeps the page, to start a stopped CPU again, so
    /// `reclaim_ranges` does not record it.
    ///
    /// Zero if the bootloader could not reserve a trampoline page; the
    /// kernel's response is in `core/kernel/docs/initialization.md` § Phase 8.
    pub ap_trampoline_page: u64,

    // ── Reclaimable scratch (added in protocol version 7) ─────────────────────
    /// Bootloader scratch ranges the kernel reclaims into the cap surface
    /// (see [`ReclaimRange`] for when they are minted). The slice's backing
    /// array lives in its own dedicated 4 KiB scratch page; that page is
    /// itself one of the recorded entries, so the kernel reclaims it last.
    /// The kernel MUST NOT read or write a recorded range once the cap
    /// minted over it can reach userspace (Phase 9).
    pub reclaim_ranges: ReclaimSlice,

    // ── Boot entropy seed (added in protocol version 9) ───────────────────────
    /// Conditioned early-boot entropy seed obtained by the bootloader from the
    /// firmware (see `core/boot/docs/boot-flow.md`). Valid only for the first
    /// `boot_entropy_len` bytes; the remainder is zero. The kernel absorbs it into
    /// the entropy pool at Phase 5, then **scrubs it from this page**
    /// (`boot_entropy_seed`/`_len` zeroed) before Phase 7 — this page is a reclaim
    /// range donated to userspace, so the secret seed must not outlive boot.
    ///
    /// Absorbed directly without raw-source health gating: a conditioned
    /// `EFI_RNG_PROTOCOL` output, or the firmware-supplied bytes of the DTB
    /// fallback (see `core/kernel/docs/entropy.md` § Health tests).
    ///
    /// Thirty-two bytes is a 256-bit seed, the security strength of the
    /// kernel's SHAKE256 pool, so a longer seed would add nothing.
    pub boot_entropy_seed: [u8; 32],

    /// Number of valid leading bytes in `boot_entropy_seed`. `0` means the
    /// bootloader found no entropy source; the kernel then seeds from its remaining
    /// sources (hardware RNG where present, timing jitter; see
    /// `core/kernel/docs/entropy.md`).
    pub boot_entropy_len: u32,

    // ── VM Generation ID (added in protocol version 13) ───────────────────────
    /// Physical address of the 16-byte VM Generation ID (VMGENID) GUID
    /// buffer, or zero when absent (no ACPI, no vmgenid device, or an
    /// unrecognized SSDT layout).
    ///
    /// Discovered by the bootloader from the QEMU VMGENID SSDT without AML
    /// evaluation, which acpid, a userspace service, makes only after boot
    /// (services/acpid/README.md): the `VGIA` named DWORD holds the guest-allocated
    /// `etc/vmgenid_guid` blob base, and the GUID sits 40 bytes into the
    /// blob; this field already includes that offset. The hypervisor
    /// rewrites the GUID in place on snapshot resume / migration, so the
    /// kernel's entropy subsystem treats a changed GUID as a mandatory
    /// reseed trigger for every per-CPU generator.
    pub vmgenid_paddr: u64,

    // ── KASLR layout (added in protocol version 14) ───────────────────────────
    /// Virtual base of the physical direct map, chosen by the bootloader.
    ///
    /// Always populated: the active paging mode's kernel-half base by
    /// default, or a 1 GiB-aligned randomized base within
    /// `[mode kernel-half base, kernel_virtual_base - guard -
    /// direct-map ceiling]` when KASLR entropy is available and the
    /// `nokaslr` knob is absent ([`KASLR_DM_RANDOMIZED`]; the kernel-half
    /// base with [`KASLR_DM_WINDOW_LIMITED`] when that window holds fewer
    /// than two slots). A drawn base also leaves room for the registers of
    /// `sleep` that lie in memory, where the window allows it
    /// ([`layout::draw_direct_map_base`]). The kernel validates the value against
    /// the active mode and [`direct_map_ceiling`] before publishing it;
    /// like `kernel_virtual_base` it is a KASLR secret, scrubbed from this
    /// donated page once the kernel has consumed it (Phase 5).
    pub direct_map_base: u64,

    /// KASLR status flags (`KASLR_*` bits): which layout dimensions were
    /// randomized, which entropy source fed the draw, and why
    /// randomization was skipped when it was. When KASLR entropy was available,
    /// an `ET_EXEC` image is pinned at the link base with its source bits set
    /// and [`KASLR_IMAGE_RANDOMIZED`] clear; the direct-map bits still apply. Zero
    /// means an entirely un-randomized layout (no KASLR entropy and no override
    /// knob); a pool seed may still be present in `boot_entropy_seed`.
    pub kaslr_flags: u32,

    // ── Boot device (added in protocol version 24) ────────────────────────────
    /// The device the firmware booted from ([`BootDevice`]): the boot ESP's
    /// GPT `HardDrive` descriptor and its controller's PCI location, each
    /// flagged present or all zero. The kernel checks it at Phase 9
    /// ([`BootDevice::check`]), halting on a record no compliant bootloader
    /// writes, and carries it to init unchanged; the kernel itself acts on
    /// none of it.
    pub boot_device: BootDevice,

    // ── Persistent store (added in protocol version 26) ───────────────────────
    /// The persistent-store region ([`PstoreRegion`]), or
    /// [`PstoreRegion::NONE`]. The kernel checks it at Phase 2
    /// ([`PstoreRegion::check`]); a region that fails is left unused, as
    /// `Loaded` memory, and the boot goes on without one.
    pub pstore: PstoreRegion,

    // ── NUMA topology (added in protocol version 27) ──────────────────────────
    /// The machine's NUMA topology ([`NumaInfo`]): each CPU's node, each RAM
    /// range's node, and the distances between the nodes, in pages of their
    /// own (a bootloader reclaim range); all zero when the firmware names no
    /// topology. The kernel checks its shape at Phase 4 and takes a block that
    /// fails the check as no topology.
    pub numa: NumaInfo,

    // ── System sleep (added in protocol version 34) ───────────────────────────
    /// How the machine enters a system sleep ([`SleepRegisters`]), or
    /// [`SleepRegisters::NONE`]. The x86-64 kernel checks it at Phase 6
    /// ([`SleepRegisters::check`]); a record that fails is dropped whole, and
    /// the machine then has no way to sleep.
    pub sleep: SleepRegisters,
}

// Hard size budget: the bootloader writes `BootInfo` into one page, and the
// kernel validates and reads it there.
const _: () = assert!(core::mem::size_of::<BootInfo>() <= 4096);

// ── NUMA topology (protocol version 27) ────────────────────────────────────────

/// The relative distance of a NUMA node to itself, on the scale of the ACPI
/// SLIT (ACPI 6.5 § 5.2.17), which the device tree's `distance-map` shares.
pub const NUMA_LOCAL_DISTANCE: u8 = 10;

/// The relative distance between two distinct NUMA nodes when the firmware
/// gives no distances: twice the local one, the SLIT's scale for one hop.
pub const NUMA_REMOTE_DISTANCE: u8 = 20;

/// One RAM range of a NUMA node ([`NumaInfo::ranges`]).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NumaRange
{
    /// Physical base address, page-aligned (4 KiB).
    pub base: u64,
    /// Size in bytes, a whole number of 4 KiB pages; never zero.
    pub size: u64,
    /// The node, below [`NumaInfo::node_count`].
    pub node: u32,
    /// Zero.
    pub reserved: u32,
}

/// The machine's NUMA topology as the firmware names it: each CPU's node,
/// each RAM range's node, and the relative distances between the nodes.
///
/// Node ids are dense, `0..node_count`, in ascending order of the firmware's
/// own numbering (the SRAT's proximity domains, the device tree's
/// `numa-node-id`s), and each node holds a CPU or a range. A CPU the
/// firmware gives no node is on node 0. RAM outside every range is on no
/// node. The three arrays lie in pages of their own outside the `BootInfo`
/// page, one bootloader reclaim range, in RAM the memory map describes.
///
/// All zero when the firmware names no topology: the kernel then takes the
/// machine as one node 0 holding every CPU and all RAM. The kernel checks the
/// block's shape (core/kernel/docs/initialization.md § Phase 4) and takes a
/// block that fails it the same way.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NumaInfo
{
    /// Nodes, at most [`MAX_NUMA_NODES`]; 0 when the firmware names no
    /// topology.
    pub node_count: u32,
    /// Entries of [`Self::ranges`], at most [`MAX_NUMA_RANGES`].
    pub range_count: u32,
    /// Physical address of `cpu_count` `u32`s, the node of each logical CPU,
    /// indexed as `BootInfo.cpu_ids` is; zero when `node_count` is.
    pub cpu_nodes: u64,
    /// Physical address of `range_count` page-aligned [`NumaRange`]s in
    /// ascending order of base, none overlapping another and none adjacent to
    /// another of its node; zero when `range_count` is.
    pub ranges: u64,
    /// Physical address of `node_count` squared bytes, the distance from
    /// node `i` to node `j` at `i * node_count + j`: [`NUMA_LOCAL_DISTANCE`]
    /// on the diagonal, above it elsewhere. Zero when the firmware gives no
    /// distances, when the kernel takes [`NUMA_REMOTE_DISTANCE`] between two
    /// distinct nodes.
    pub distances: u64,
}

impl NumaInfo
{
    /// The block of a firmware that names no topology.
    pub const NONE: Self = Self {
        node_count: 0,
        range_count: 0,
        cpu_nodes: 0,
        ranges: 0,
        distances: 0,
    };
}

// ── KASLR flags (protocol version 14) ────────────────────────────────────────

/// `kaslr_flags` bit 0: the kernel image slide was drawn from the KASLR
/// entropy (a PIE with KASLR entropy; the draw may select slide 0 by chance).
/// Clear for an `ET_EXEC` image, the override knob, and no KASLR entropy.
/// A compliant bootloader MUST set this bit whenever `kernel_virtual_base`
/// differs from [`layout::KERNEL_LINK_BASE`] (a nonzero slide is taken only
/// from a KASLR draw); the kernel halts at Phase 0 otherwise.
pub const KASLR_IMAGE_RANDOMIZED: u32 = 1 << 0;

/// `kaslr_flags` bit 1: the direct-map base was randomly drawn from a window
/// of two or more 1 GiB slots; the draw may select the mode floor by chance.
/// Never set together with [`KASLR_DM_WINDOW_LIMITED`], which marks the
/// one-slot fallback.
pub const KASLR_DM_RANDOMIZED: u32 = 1 << 1;

/// `kaslr_flags` bit 2: the KASLR draws came from UEFI `EFI_RNG_PROTOCOL`.
pub const KASLR_ENTROPY_FW_RNG: u32 = 1 << 2;

/// `kaslr_flags` bit 3: the KASLR draws came from the DTB
/// `/chosen/rng-seed` property.
pub const KASLR_ENTROPY_DTB_SEED: u32 = 1 << 3;

/// `kaslr_flags` bit 4: randomization disabled by the `\EFI\seraph\nokaslr`
/// override knob (debug aid); the layout is the deterministic default.
pub const KASLR_DISABLED_BY_KNOB: u32 = 1 << 4;

/// `kaslr_flags` bit 5: the direct-map window had fewer than two 1 GiB
/// slots (huge RAM under a narrow paging mode); the base fell back to the
/// mode floor.
pub const KASLR_DM_WINDOW_LIMITED: u32 = 1 << 5;

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests
{
    extern crate std;

    use super::*;

    // FramebufferInfo::empty() is the "no framebuffer" sentinel: the kernel treats
    // physical_base == 0 as absent and disregards the remaining fields.
    #[test]
    fn empty_signals_no_framebuffer()
    {
        let fb = FramebufferInfo::empty();
        assert_eq!(fb.physical_base, 0);
        assert_eq!(fb.width, 0);
        assert_eq!(fb.height, 0);
        assert_eq!(fb.stride, 0);
        assert_eq!(fb.pixel_format, PixelFormat::Rgbx8);
    }

    // Defect caught: a domain past MAX_APLICS written past the array or lost
    // without a count, or entries past `count` read as domains.
    #[test]
    fn aplic_domains_hold_max_aplics_and_count_the_rest()
    {
        let mut domains = AplicDomains::zero();
        assert!(domains.is_empty() && domains.as_slice().is_empty());
        let domain = |i: u32| AplicDomain {
            base: 0x1000 * u64::from(i + 1),
            size: 0x4000,
            sources: 1,
            gsi_base: i,
        };
        for i in 0..=u32::try_from(MAX_APLICS).unwrap()
        {
            domains.push(domain(i));
        }
        assert_eq!(domains.as_slice().len(), MAX_APLICS);
        assert_eq!(
            domains.as_slice().last(),
            Some(&domain(u32::try_from(MAX_APLICS).unwrap() - 1))
        );
        assert_eq!(domains.dropped, 1);
        // A count past the array, as a corrupt handover could carry, is clamped.
        domains.count = u32::MAX;
        assert_eq!(domains.as_slice().len(), MAX_APLICS);
    }

    // ABI contract: the bootloader writes these structures into the BootInfo page and
    // the kernel reads them back by offset, so their sizes are part of
    // BOOT_PROTOCOL_VERSION. A size change is a boot-protocol break, not a refactor.
    #[test]
    fn boot_protocol_struct_sizes_are_stable()
    {
        assert_eq!(core::mem::size_of::<ReclaimRange>(), 16);
        assert_eq!(core::mem::size_of::<MmioApertureSlice>(), 16);
        assert_eq!(core::mem::size_of::<MmioAperture>(), 16);
        assert_eq!(FramebufferInfo::SIZE, 24);
        assert_eq!(core::mem::size_of::<AplicDomain>(), 24);
        assert_eq!(core::mem::size_of::<AplicDomains>(), 776);
        assert_eq!(core::mem::size_of::<ImsicLayout>(), 16);
        assert_eq!(core::mem::size_of::<BootModule>(), 272);
        assert_eq!(core::mem::size_of::<BootDevice>(), 48);
        assert_eq!(core::mem::size_of::<NumaInfo>(), 32);
        assert_eq!(core::mem::size_of::<NumaRange>(), 24);
        assert_eq!(core::mem::size_of::<PstoreRegion>(), 24);
        assert_eq!(core::mem::size_of::<SleepRegister>(), 16);
        assert_eq!(core::mem::size_of::<SleepRegisters>(), 64);
    }

    /// RAM to 2 GiB with a reserved page at `0x7FEB_1000` that holds the FACS.
    fn sleep_map() -> [MemoryMapEntry; 3]
    {
        let entry = |physical_base, size, memory_type| MemoryMapEntry {
            physical_base,
            size,
            memory_type,
        };
        [
            entry(0, 0x7FEB_1000, MemoryType::Usable),
            entry(0x7FEB_1000, 0x1000, MemoryType::Reserved),
            entry(0x7FEB_2000, 0x14_E000, MemoryType::AcpiReclaimable),
        ]
    }

    /// Fixed hardware with both control registers, its FACS in `sleep_map`.
    const FIXED: SleepRegisters = SleepRegisters {
        kind: SLEEP_KIND_FIXED,
        control: SleepRegister::io(0x604),
        control_b: SleepRegister::io(0x704),
        facs: 0x7FEB_1000,
        ..SleepRegisters::NONE
    };

    /// Hardware-reduced, a register in each space.
    const REDUCED: SleepRegisters = SleepRegisters {
        kind: SLEEP_KIND_REDUCED,
        control: SleepRegister::memory(0xFEA0_0201),
        status: SleepRegister::io(0x405),
        facs: 0x7FEB_1000,
        ..SleepRegisters::NONE
    };

    #[test]
    fn sleep_registers_of_either_kind_pass_the_check()
    {
        let map = sleep_map();
        // Apertures that end at the FACS or start at its end do not hold it.
        let apertures = [(0x7FEB_0000, 0x1000), (0x7FEB_1040, 0x1000)];
        assert_eq!(FIXED.check(&map, apertures.into_iter()), Ok(()));
        assert_eq!(REDUCED.check(&map, apertures.into_iter()), Ok(()));
        let single = SleepRegisters {
            control_b: SleepRegister::NONE,
            ..FIXED
        };
        assert_eq!(single.check(&map, core::iter::empty()), Ok(()));
        assert_eq!((FIXED.control_width(), REDUCED.control_width()), (2, 1));
        assert!(FIXED.is_present() && !SleepRegisters::NONE.is_present());
    }

    // Defect caught: a register in memory that the bootloader leaves no room for
    // or the kernel does not map, or one of a record the kernel refuses.
    #[test]
    fn the_registers_in_memory_are_those_of_an_accepted_record()
    {
        let map = sleep_map();
        let of = |record: SleepRegisters| -> std::vec::Vec<(u64, u64)> {
            record.memory_registers(&map).collect()
        };
        assert_eq!(of(REDUCED), [(0xFEA0_0201, 1)]);
        let both = SleepRegisters {
            status: SleepRegister::memory(0xFEA0_0202),
            ..REDUCED
        };
        assert_eq!(of(both), [(0xFEA0_0201, 1), (0xFEA0_0202, 1)]);
        assert_eq!(of(FIXED), []);
        assert_eq!(of(SleepRegisters::NONE), []);
        assert_eq!(of(SleepRegisters { facs: 0, ..both }), []);
    }

    // Defect caught: a register the kernel would write in RAM, past the I/O
    // space or in the wrong space, taken from a malformed handover.
    #[test]
    fn a_sleep_register_no_kind_gives_is_refused()
    {
        let map = sleep_map();
        let check = |record: SleepRegisters| record.check(&map, core::iter::empty());
        let unknown = SleepRegisters { kind: 3, ..FIXED };
        assert_eq!(check(unknown), Err(SleepDefect::UnknownKind));
        let reserved = SleepRegisters {
            reserved: 1,
            ..FIXED
        };
        assert_eq!(check(reserved), Err(SleepDefect::UnknownKind));
        let tagged = SleepRegister {
            reserved: 1,
            ..SleepRegister::io(0x604)
        };
        for control in [
            SleepRegister::NONE,
            SleepRegister::io(0),
            SleepRegister::io(0x605),
            SleepRegister::io(0x1_0000),
            SleepRegister::memory(0xFEA0_0200),
            tagged,
        ]
        {
            let record = SleepRegisters { control, ..FIXED };
            assert_eq!(check(record), Err(SleepDefect::BadRegister), "{control:?}");
            if control != SleepRegister::NONE
            {
                let record = SleepRegisters {
                    control_b: control,
                    ..FIXED
                };
                assert_eq!(check(record), Err(SleepDefect::BadRegister), "{control:?}");
            }
        }
        for register in [
            SleepRegister::NONE,
            SleepRegister::io(0x1_0000),
            SleepRegister::memory(0x1000),
            SleepRegister::memory(u64::MAX),
        ]
        {
            let control = SleepRegisters {
                control: register,
                ..REDUCED
            };
            assert_eq!(
                check(control),
                Err(SleepDefect::BadRegister),
                "{register:?}"
            );
            let status = SleepRegisters {
                status: register,
                ..REDUCED
            };
            assert_eq!(check(status), Err(SleepDefect::BadRegister), "{register:?}");
        }
        // A register the kind does not have.
        let status = SleepRegisters {
            status: SleepRegister::io(0x405),
            ..FIXED
        };
        assert_eq!(check(status), Err(SleepDefect::BadRegister));
        let second = SleepRegisters {
            control_b: SleepRegister::io(0x406),
            ..REDUCED
        };
        assert_eq!(check(second), Err(SleepDefect::BadRegister));
    }

    // Defect caught: a FACS, which holds the address the firmware resumes at,
    // in memory a capability is minted over, or out of the direct map.
    #[test]
    fn a_facs_out_of_reach_or_in_a_minted_range_is_refused()
    {
        let map = sleep_map();
        let at = |facs| SleepRegisters { facs, ..FIXED }.check(&map, core::iter::empty());
        for facs in [0, 0x7FEB_1020, 0x8000_0000, 0xFFFF_FFFF_FFFF_FFC0]
        {
            assert_eq!(at(facs), Err(SleepDefect::BadFacs), "{facs:#x}");
        }
        for facs in [0x1000, 0x7FEB_0FC0, 0x7FEB_2000]
        {
            assert_eq!(at(facs), Err(SleepDefect::FacsExposed), "{facs:#x}");
        }
        for aperture in [
            (0x7FEB_1000, 0x1000),
            (0x7FEB_103F, 1),
            (0x7FEB_0000, 0x1001),
        ]
        {
            assert_eq!(
                FIXED.check(&map, core::iter::once(aperture)),
                Err(SleepDefect::FacsExposed),
                "{aperture:x?}"
            );
        }
        // An empty aperture holds nothing.
        assert_eq!(
            FIXED.check(&map, core::iter::once((0x7FEB_1010, 0))),
            Ok(())
        );
    }

    /// A present region at 1 MiB with the one `Loaded` entry that holds it.
    fn region_in_map() -> (PstoreRegion, [MemoryMapEntry; 2])
    {
        let region = PstoreRegion {
            physical_base: 0x10_0000,
            size: PSTORE_REGION_BYTES,
            flags: PSTORE_FRESH,
            reserved: 0,
        };
        let map = [
            MemoryMapEntry {
                physical_base: 0,
                size: 0x10_0000,
                memory_type: MemoryType::Usable,
            },
            MemoryMapEntry {
                physical_base: 0x10_0000,
                size: 0x2_0000,
                memory_type: MemoryType::Loaded,
            },
        ];
        (region, map)
    }

    #[test]
    fn a_pstore_region_inside_a_loaded_entry_touching_its_neighbours_passes()
    {
        let (region, map) = region_in_map();
        // Ranges that end at the region's base or start at its end do not overlap.
        let others = [(0xF_0000, 0x1_0000), (0x11_0000, 0x1000), (0x10_4000, 0)];
        assert_eq!(region.check(&map, others.into_iter()), Ok(()));
    }

    #[test]
    fn a_pstore_region_with_a_defect_is_refused_naming_it()
    {
        let (good, map) = region_in_map();
        let none = core::iter::empty();
        let flags = PstoreRegion {
            flags: 1 << 1,
            ..good
        };
        assert_eq!(flags.check(&map, none), Err(PstoreDefect::UnknownFlags));
        let reserved = PstoreRegion {
            reserved: 1,
            ..good
        };
        assert_eq!(
            reserved.check(&map, core::iter::empty()),
            Err(PstoreDefect::UnknownFlags)
        );
        let unaligned = PstoreRegion {
            physical_base: 0x10_0800,
            ..good
        };
        assert_eq!(
            unaligned.check(&map, core::iter::empty()),
            Err(PstoreDefect::Unaligned)
        );
        let small = PstoreRegion {
            size: 0x1000,
            ..good
        };
        assert_eq!(
            small.check(&map, core::iter::empty()),
            Err(PstoreDefect::WrongSize)
        );
        // Half in the Usable entry below, half in the Loaded one.
        let straddles = PstoreRegion {
            physical_base: 0xF_8000,
            ..good
        };
        assert_eq!(
            straddles.check(&map, core::iter::empty()),
            Err(PstoreDefect::NotLoaded)
        );
        // Past the Loaded entry's end.
        let past = PstoreRegion {
            physical_base: 0x11_8000,
            ..good
        };
        assert_eq!(
            past.check(&map, core::iter::empty()),
            Err(PstoreDefect::NotLoaded)
        );
        // An end past the address space.
        let wraps = PstoreRegion {
            physical_base: u64::MAX - 0xFFF,
            ..good
        };
        assert_eq!(
            wraps.check(&map, core::iter::empty()),
            Err(PstoreDefect::NotLoaded)
        );
        let overlapped = [(0x10_F000, 0x2000)];
        assert_eq!(
            good.check(&map, overlapped.into_iter()),
            Err(PstoreDefect::Overlaps)
        );
    }

    /// A record with both parts present, as QEMU's virtio-blk boot reports it.
    fn both_parts() -> BootDevice
    {
        BootDevice {
            flags: BOOT_DEVICE_ESP | BOOT_DEVICE_PCI,
            esp_partition_number: 1,
            esp_start_lba: 2048,
            esp_size_lba: 131_072,
            esp_partition_guid: [0xA5; 16],
            pci_segment: 0,
            pci_bus: 0,
            pci_device: 3,
            pci_function: 0,
            reserved: [0; 3],
        }
    }

    // Defect caught: a well-formed record, or the record of a boot that
    // reported nothing, refused, which halts every such boot.
    #[test]
    fn check_accepts_present_and_absent_parts()
    {
        assert_eq!(both_parts().check(), Ok(()));
        assert_eq!(BootDevice::none().check(), Ok(()));
        let esp_only = BootDevice {
            flags: BOOT_DEVICE_ESP,
            pci_device: 0,
            ..both_parts()
        };
        assert_eq!(esp_only.check(), Ok(()));
        // The last block at the top of the 64-bit range still fits.
        let at_top = BootDevice {
            esp_start_lba: u64::MAX,
            esp_size_lba: 1,
            ..both_parts()
        };
        assert_eq!(at_top.check(), Ok(()));
    }

    // Defect caught: a bit no version defines, or a reserved byte, passed to
    // init as if it meant nothing.
    #[test]
    fn check_refuses_unknown_flags_and_reserved_bytes()
    {
        let flags = BootDevice {
            flags: BOOT_DEVICE_ESP | BOOT_DEVICE_PCI | (1 << 2),
            ..both_parts()
        };
        assert_eq!(flags.check(), Err(BootDeviceDefect::UnknownFlags));
        let reserved = BootDevice {
            reserved: [0, 0, 1],
            ..both_parts()
        };
        assert_eq!(reserved.check(), Err(BootDeviceDefect::ReservedNonzero));
    }

    // Defect caught: a part whose flag is clear but whose fields carry a
    // value, which a consumer reading the fields would take for a report.
    #[test]
    fn check_refuses_fields_of_an_absent_part()
    {
        let esp = BootDevice {
            flags: BOOT_DEVICE_PCI,
            ..both_parts()
        };
        assert_eq!(esp.check(), Err(BootDeviceDefect::AbsentEspNonzero));
        let guid_only = BootDevice {
            esp_partition_guid: [1; 16],
            ..BootDevice::none()
        };
        assert_eq!(guid_only.check(), Err(BootDeviceDefect::AbsentEspNonzero));
        let pci = BootDevice {
            flags: BOOT_DEVICE_ESP,
            ..both_parts()
        };
        assert_eq!(pci.check(), Err(BootDeviceDefect::AbsentPciNonzero));
    }

    // Defect caught: a present ESP no GPT partition can be, or a PCI location
    // no PCI function can have, passed on as the boot device.
    #[test]
    fn check_refuses_impossible_present_parts()
    {
        let partition = BootDevice {
            esp_partition_number: 0,
            ..both_parts()
        };
        assert_eq!(partition.check(), Err(BootDeviceDefect::EspPartitionZero));
        let empty = BootDevice {
            esp_size_lba: 0,
            ..both_parts()
        };
        assert_eq!(empty.check(), Err(BootDeviceDefect::EspEmpty));
        let wraps = BootDevice {
            esp_start_lba: u64::MAX,
            esp_size_lba: 2,
            ..both_parts()
        };
        assert_eq!(wraps.check(), Err(BootDeviceDefect::EspWraps));
        let device = BootDevice {
            pci_device: 32,
            ..both_parts()
        };
        assert_eq!(device.check(), Err(BootDeviceDefect::PciOutOfRange));
        let function = BootDevice {
            pci_function: 8,
            ..both_parts()
        };
        assert_eq!(function.check(), Err(BootDeviceDefect::PciOutOfRange));
    }

    /// QEMU `virt`'s supervisor-level IMSIC layout with `aia=aplic-imsic`
    /// and 4 harts in one socket.
    fn qemu_virt_imsic() -> ImsicLayout
    {
        ImsicLayout {
            base: 0x2800_0000,
            ids: 255,
            guest_index_bits: 0,
            hart_index_bits: 2,
            group_index_bits: 0,
            group_index_shift: 24,
        }
    }

    // Defect caught: a file address that ignores the hart index, or places
    // consecutive harts other than one 4 KiB page apart without guest files.
    #[test]
    fn s_file_address_places_each_hart_one_page_apart()
    {
        let l = qemu_virt_imsic();
        assert_eq!(l.s_file_address(0), Some(0x2800_0000));
        assert_eq!(l.s_file_address(3), Some(0x2800_3000));
    }

    // Defect caught: a hart ID past the hart-index field silently wrapping
    // onto another hart's file when the layout has no group field.
    #[test]
    fn s_file_address_refuses_a_hart_past_the_index_field_without_groups()
    {
        assert_eq!(qemu_virt_imsic().s_file_address(4), None);
    }

    // Defect caught: guest files not scaling the per-hart stride, or the
    // group index not placed at its shift.
    #[test]
    fn s_file_address_scales_by_guest_files_and_places_groups_at_their_shift()
    {
        let l = ImsicLayout {
            guest_index_bits: 1,
            group_index_bits: 1,
            ..qemu_virt_imsic()
        };
        // Hart 1 of group 0: one hart of two pages in.
        assert_eq!(l.s_file_address(1), Some(0x2800_2000));
        // Hart 5 = group 1, index 1.
        assert_eq!(l.s_file_address(5), Some(0x2900_2000));
        // Hart 8 = group 2, past the one-bit group field.
        assert_eq!(l.s_file_address(8), None);
    }

    // Defect caught: a layout outside the specification's widths producing an
    // address (or a shift overflow panic) instead of being refused.
    #[test]
    fn s_file_address_refuses_absent_or_out_of_range_layouts()
    {
        assert_eq!(ImsicLayout::zero().s_file_address(0), None);
        let wide_guest = ImsicLayout {
            guest_index_bits: 7,
            ..qemu_virt_imsic()
        };
        assert_eq!(wide_guest.s_file_address(0), None);
        let bad_shift = ImsicLayout {
            group_index_bits: 1,
            group_index_shift: 200,
            ..qemu_virt_imsic()
        };
        assert_eq!(bad_shift.s_file_address(0), None);
        let overlapping = ImsicLayout {
            hart_index_bits: 13,
            group_index_bits: 1,
            group_index_shift: 24,
            ..qemu_virt_imsic()
        };
        assert_eq!(overlapping.s_file_address(0), None);
        // Without a group field the shift is never applied, so any value is
        // accepted there.
        let unused_shift = ImsicLayout {
            group_index_shift: 200,
            ..qemu_virt_imsic()
        };
        assert_eq!(unused_shift.s_file_address(1), Some(0x2800_1000));
    }

    // Defect caught: an offset that depends on the base, which the ACPI
    // parser derives the base from (a hart's file address minus its offset)
    // before any base is known.
    #[test]
    fn s_file_offset_needs_no_base()
    {
        let l = ImsicLayout {
            base: 0,
            ..qemu_virt_imsic()
        };
        assert_eq!(l.s_file_offset(3), Some(0x3000));
        assert_eq!(l.s_file_address(3), None);
        assert_eq!(l.s_file_offset(4), None);
    }

    /// Round-trip: a populated `FramebufferInfo` survives `to_bytes` then
    /// `from_bytes` with every field intact.
    #[test]
    fn framebuffer_info_round_trip()
    {
        let fb = FramebufferInfo {
            physical_base: 0xFD00_0000,
            width: 1024,
            height: 768,
            stride: 4096,
            pixel_format: PixelFormat::Bgrx8,
        };
        let mut buf = [0u8; FramebufferInfo::SIZE];
        fb.to_bytes(&mut buf).expect("to_bytes");
        let parsed = FramebufferInfo::from_bytes(&buf).expect("from_bytes");
        assert_eq!(parsed.physical_base, fb.physical_base);
        assert_eq!(parsed.width, fb.width);
        assert_eq!(parsed.height, fb.height);
        assert_eq!(parsed.stride, fb.stride);
        assert_eq!(parsed.pixel_format, fb.pixel_format);
    }

    /// `from_bytes` rejects an invalid `PixelFormat` discriminant rather
    /// than materialising an enum value outside its declared variants
    /// (which is undefined behaviour in Rust).
    #[test]
    fn framebuffer_info_from_bytes_rejects_invalid_pixel_format()
    {
        let mut buf = [0u8; FramebufferInfo::SIZE];
        // Discriminant 2 is outside {0, 1}.
        buf[20..24].copy_from_slice(&2u32.to_le_bytes());
        assert!(FramebufferInfo::from_bytes(&buf).is_none());
        // 0xFFFFFFFF should also reject.
        buf[20..24].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(FramebufferInfo::from_bytes(&buf).is_none());
    }

    /// `from_bytes` rejects a buffer shorter than `SIZE`.
    #[test]
    fn framebuffer_info_from_bytes_rejects_short_buffer()
    {
        let short = [0u8; FramebufferInfo::SIZE - 1];
        assert!(FramebufferInfo::from_bytes(&short).is_none());
    }

    /// `to_bytes` rejects a buffer shorter than `SIZE`.
    #[test]
    fn framebuffer_info_to_bytes_rejects_short_buffer()
    {
        let fb = FramebufferInfo::empty();
        let mut short = [0u8; FramebufferInfo::SIZE - 1];
        assert!(fb.to_bytes(&mut short).is_none());
    }

    /// The checked-in inputs of the fuzz target `boot-protocol`, seeds and
    /// regressions, each with its path.
    fn fuzz_inputs() -> std::vec::Vec<(std::path::PathBuf, std::vec::Vec<u8>)>
    {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/boot-protocol");
        let mut inputs = std::vec::Vec::new();
        for kind in ["seeds", "regressions"]
        {
            let Ok(entries) = std::fs::read_dir(dir.join(kind))
            else
            {
                continue;
            };
            for entry in entries
            {
                let path = entry.unwrap().path();
                let bytes = std::fs::read(&path).unwrap();
                inputs.push((path, bytes));
            }
        }
        inputs
    }

    // Defect caught: a parser change that breaks its contract on an input
    // the fuzz target once found or started from; `cargo xtask test` replays
    // every checked-in input of fuzz/boot-protocol/ on each change.
    #[test]
    fn every_checked_in_fuzz_input_holds_the_parser_contract()
    {
        let inputs = fuzz_inputs();
        assert!(
            !inputs.is_empty(),
            "no checked-in input under fuzz/boot-protocol"
        );
        for (_, bytes) in &inputs
        {
            property::boot_protocol_holds(bytes);
        }
    }

    // Defect caught: seeds that no longer reach the paths they were written
    // for (an edited magic or a misplaced body, say), so the fuzz target
    // starts from the refusals alone.
    #[test]
    fn the_seeds_reach_an_accepted_bundle_and_a_decoded_record()
    {
        let inputs = fuzz_inputs();
        let accepted = inputs
            .iter()
            .filter(|(_, bytes)| bundle::parse_header(bytes).is_ok_and(|h| h.entry_count > 1))
            .count();
        assert!(accepted > 0, "no seed is a bundle of two or more entries");
        let decoded = inputs
            .iter()
            .filter(|(_, bytes)| FramebufferInfo::from_bytes(bytes).is_some())
            .count();
        assert!(decoded > 0, "no seed is a framebuffer record");
    }
}

/// Bounded proofs of the framebuffer record's contract (docs/testing.md
/// § Bounded verification, Parser proofs). The bundle's are in `bundle.rs`.
#[cfg(kani)]
mod proofs
{
    use super::property;

    /// The framebuffer record contract holds on the first `len` bytes of any
    /// 32-byte input, for every `len` up to 32: the decoder reads only the
    /// first `FramebufferInfo::SIZE` (24) bytes and refuses a shorter slice,
    /// so these are every input it reads, short ones included. The longest
    /// loop is the compare of the 24 bytes a record re-encodes to, so an
    /// unwind bound of 33 covers every loop.
    #[kani::proof]
    #[kani::unwind(33)]
    fn every_record_holds_the_framebuffer_contract()
    {
        let bytes: [u8; 32] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        property::framebuffer_info_holds(&bytes[..len]);
    }
}
