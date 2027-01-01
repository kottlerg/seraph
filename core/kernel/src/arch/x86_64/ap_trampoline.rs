// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/arch/x86_64/ap_trampoline.rs

//! AP (Application Processor) SIPI startup trampoline for x86-64.
//!
//! On x86-64, the SIPI instruction starts an AP in 16-bit real mode at the
//! physical address `vector << 12` (the SIPI vector in bits[7:0] of the ICR).
//! The trampoline transitions the AP through:
//!   real mode (16-bit) → protected mode (32-bit) → long mode (64-bit)
//! …then jumps to [`kernel_entry_ap`] in the kernel's direct-map virtual
//! address space.
//!
//! ## Trampoline page layout (4 KiB page at physical `AP_PAGE`)
//!
//! ```text
//! 0x000  Real-mode code  (24 bytes): cli, load GDTR, enable PE, far-jmp to PM32
//! 0x018  Padding
//! 0x020  RM far-jmp target (6 B): [u32: AP_PAGE+0x90, u16: 0x08]  — BSP-patched
//! 0x026  Padding
//! 0x028  CR4 paging bits (u32): PAE, plus LA57 at 5-level — BSP-patched
//! 0x02C  Padding
//! 0x040  GDTR descriptor (6 B): [u16: limit=0x1F, u32: base=AP_PAGE+0x48] — BSP-patched
//! 0x046  Padding
//! 0x048  GDT (32 bytes, 4 entries): null, code32, code64, data
//! 0x068  AP params (40 bytes): root_phys, cpu_id, stack_top, entry_fn, ist1_top, ist2_top
//! 0x090  PM32 code (95 bytes): set segs, load CR3, enable PAE (+LA57)/LME/NXE/PG/WP,
//!        far-jmp to LM64 (0xA3–0xB4 are NOP padding)
//! 0x0EF  Padding
//! 0x0F8  LM64 far-jmp target (6 B): [u32: AP_PAGE+0x100, u16: 0x10] — BSP-patched
//! 0x0FE  Padding
//! 0x100  LM64 relay stub (43 bytes): load RSP/args from params, go to entry_fn by the
//!        retpoline sequence
//! ```
//!
//! ## BSP patching
//! Before sending SIPI, the BSP calls [`setup_trampoline`] (once) and then
//! [`setup_ap_params`] (per AP). Both write through the kernel's direct physical
//! map at `paging::direct_map_base() + AP_PAGE`.
//!
//! ## Adding / modifying
//! - To pass more per-AP arguments: extend the params area (0x68–0x8F) and
//!   update the LM64 relay stub encoding and `setup_ap_params`.
//! - If the trampoline binary changes, recompute byte offsets carefully and
//!   update `TRAMP_PATCH_*` constants. The host-side test checks that the
//!   operands the template's code fetches through agree with the `TRAMP_PATCH_*`
//!   and `PARAM_*` offsets and with the GDT layout.

// ── Trampoline byte offsets ───────────────────────────────────────────────────

/// Offset of the 6-byte far-jmp target used by real-mode code to jump to PM32.
/// Layout: [u32 little-endian: `AP_PAGE+0x90`, u16 little-endian: 0x0008].
pub const TRAMP_PATCH_RM_FAR_JMP: usize = 0x20;

/// Offset of the `u32` the PM32 code loads into CR4 before it enables paging:
/// `CR4.PAE`, plus `CR4.LA57` when the BSP runs 5-level paging, so the AP walks
/// the kernel root at the BSP's depth. `CR4.LA57` can change only outside IA-32e
/// mode, so the AP sets it here, with paging off. The rest of CR4 starts at zero,
/// as an INIT leaves it: at a wake from a sleep the firmware left its own bits
/// there, its paging depth among them.
pub const TRAMP_PATCH_CR4: usize = 0x28;

/// Offset of the GDTR descriptor within the trampoline page.
/// Layout: [u16: GDT limit = 0x001F, u32: GDT linear base = `AP_PAGE+0x48`].
pub const TRAMP_PATCH_GDTR: usize = 0x40;

/// Byte offset of AP startup parameters within the trampoline page.
///
/// Layout (40 bytes):
/// ```text
/// +0  root_phys: u32   — physical address of kernel root page table
/// +4  cpu_id:    u32   — logical CPU index for this AP
/// +8  stack_top: u64   — kernel stack top (loaded into RSP before jumping)
/// +16 entry_fn:  u64   — virtual address of kernel_entry_ap
/// +24 ist1_top:  u64   — IST1 stack top (double-fault and machine-check handlers)
/// +32 ist2_top:  u64   — IST2 stack top (NMI handler)
/// ```
pub const TRAMP_PARAMS: usize = 0x68;

/// Offset of the `imm32` in `MOV ESP, imm32` (PM32 code), patched with
/// `AP_PAGE + 0x200` (temporary stack for PM32 code).
pub const TRAMP_PATCH_PM32_STACK: usize = 0x9F;

/// Offset of the 6-byte far-jmp target used by PM32 code to enter LM64.
/// Layout: [u32 little-endian: `AP_PAGE+0x100`, u16 little-endian: 0x0010].
pub const TRAMP_PATCH_LM64_FAR_JMP: usize = 0xF8;

// ── Param sub-offsets (relative to TRAMP_PARAMS) ─────────────────────────────

const PARAM_ROOT: usize = 0; // u32
const PARAM_CPU_ID: usize = 4; // u32
const PARAM_STACK: usize = 8; // u64
const PARAM_ENTRY_FN: usize = 16; // u64
const PARAM_IST1: usize = 24; // u64
const PARAM_IST2: usize = 32; // u64

// ── GDT descriptor constants ──────────────────────────────────────────────────

/// Null GDT descriptor (8 bytes, all zero).
const GDT_NULL: u64 = 0x0000_0000_0000_0000;

/// 32-bit flat code segment (ring 0, DPL=0, selector 0x08 in trampoline GDT).
/// Base=0, limit=4GiB, G=1, D=1, not L, exec/readable, present.
const GDT_CODE32: u64 = 0x00CF_9A00_0000_FFFF;

/// 64-bit code segment (ring 0, DPL=0, selector 0x10 in trampoline GDT).
/// Base=0, limit irrelevant in 64-bit, L=1, exec, present.
const GDT_CODE64: u64 = 0x0020_9A00_0000_0000;

/// Flat data segment (ring 0, DPL=0, selector 0x18 in trampoline GDT).
/// Base=0, limit=4GiB, G=1, D=1, data/writable, present.
const GDT_DATA: u64 = 0x00CF_9200_0000_FFFF;

/// `CR4.PAE` (bit 5), required to enter IA-32e mode.
const CR4_PAE: u32 = 1 << 5;

/// `CR4.LA57` (bit 12), 5-level paging.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the bit is 1 << 12, well inside u32"
)]
const CR4_LA57: u32 = boot_protocol::x86_paging::CR4_LA57 as u32;

/// IST stack pair size: IST1 and IST2, each [`super::interrupts::IST_STACK_SIZE`], per AP.
const AP_IST_PAIR_SIZE: usize = 2 * super::interrupts::IST_STACK_SIZE;

/// Per-AP IST stacks. Slot `cpu_idx` holds the pair (IST1 + IST2) for
/// the AP with that id; slot 0 is unused (the boot CPU keeps its
/// own stacks, `interrupts::boot_ist_tops`).
///
/// Allocated at boot from the buddy by [`init_ap_ist_storage`], sized to
/// `boot_cpu_count` rather than `MAX_CPUS` so small hosts pay only for the
/// CPUs they have.
#[cfg(not(test))]
static AP_IST_STACKS_PTR: core::sync::atomic::AtomicPtr<[u8; AP_IST_PAIR_SIZE]> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

/// The per-AP IST-stack slab: one IST1 + IST2 pair per CPU.
const AP_IST_STACKS_SLAB: crate::sched::PerCpuSlab =
    crate::sched::PerCpuSlab::of::<[u8; AP_IST_PAIR_SIZE]>("AP_IST_STACKS");
const _: () = assert!(
    AP_IST_STACKS_SLAB.sized_at_every_width(),
    "AP_IST_STACKS slab overflows"
);

/// Allocate the per-CPU IST-stack slab sized to `cpu_count`. Called from
/// `sched::init`, before any AP startup.
#[cfg(not(test))]
pub fn init_ap_ist_storage(cpu_count: usize, allocator: &mut crate::mm::BuddyAllocator)
{
    let ptr = crate::sched::alloc_per_cpu_slab::<[u8; AP_IST_PAIR_SIZE]>(
        AP_IST_STACKS_SLAB,
        cpu_count,
        allocator,
    );
    AP_IST_STACKS_PTR.store(ptr, core::sync::atomic::Ordering::Release);
}

// ── Trampoline machine-code template ─────────────────────────────────────────

/// Fixed-content trampoline bytes copied to the AP trampoline page.
///
/// Variable addresses (`AP_PAGE`, `root_phys`, etc.) and the CR4 paging bits
/// are zeroed here and written
/// by [`setup_trampoline`] / [`setup_ap_params`] at runtime.
///
/// See module-level layout table for byte-offset annotations.
const TRAMPOLINE_TEMPLATE: [u8; 0x12B] = {
    let mut t = [0u8; 0x12B];

    // ── Real-mode code (0x00–0x17) ────────────────────────────────────────────
    // FA                 cli
    // 8C C8              mov ax, cs
    // 8E D8              mov ds, ax
    // 66 0F 01 16 40 00  data32 lgdt [0x0040]   ; load 6-byte GDTR from DS:0x40
    // 0F 20 C0           mov eax, cr0
    // 0C 01              or al, 1               ; set PE bit
    // 0F 22 C0           mov cr0, eax
    // 66 FF 2E 20 00     data32 jmp far [0x0020] ; jmp to [DS:0x0020] (PM32 target)
    let rm: [u8; 24] = [
        0xFA, // cli
        0x8C, 0xC8, // mov ax, cs
        0x8E, 0xD8, // mov ds, ax
        0x66, 0x0F, 0x01, 0x16, 0x40, 0x00, // data32 lgdt [0x0040]
        0x0F, 0x20, 0xC0, // mov eax, cr0
        0x0C, 0x01, // or al, 1
        0x0F, 0x22, 0xC0, // mov cr0, eax
        0x66, 0xFF, 0x2E, 0x20, 0x00, // data32 jmp far [0x0020]
    ];
    place(&mut t, 0x00, &rm);
    // 0x18..0x1F: zero padding. 0x20..0x25: real-mode far-jmp target, written by
    // setup_trampoline. 0x26..0x27: zero padding. 0x28..0x2B: CR4 paging bits,
    // written by setup_trampoline. 0x2C..0x3F: zero padding.

    // ── GDTR limit (0x40–0x41): constant 0x001F ───────────────────────────────
    // GDT has 4 entries × 8 bytes = 32 bytes; limit = 32 − 1 = 31 = 0x1F.
    t[0x40] = 0x1F;
    t[0x41] = 0x00;
    // 0x42..0x45: GDTR base (AP_PAGE+0x48) written by setup_trampoline.

    // ── GDT entries (0x48–0x67) ───────────────────────────────────────────────
    place(&mut t, 0x48, &GDT_NULL.to_le_bytes());
    place(&mut t, 0x50, &GDT_CODE32.to_le_bytes());
    place(&mut t, 0x58, &GDT_CODE64.to_le_bytes());
    place(&mut t, 0x60, &GDT_DATA.to_le_bytes());

    // ── AP params (0x68–0x8F): zeroed, filled by setup_ap_params ─────────────

    // ── PM32 code (0x90–0xEE) ─────────────────────────────────────────────────
    //
    // After the real-mode far jmp, CS=0x08 (32-bit flat code), EIP=AP_PAGE+0x90.
    //
    // 66 B8 18 00          mov ax, 0x18        ; data seg selector
    // 8E D8                mov ds, ax
    // 8E C0                mov es, ax
    // 8E E0                mov fs, ax
    // 8E E8                mov gs, ax
    // 8E D0                mov ss, ax
    // BC 00 00 00 00        mov esp, <AP_PAGE+0x200>  ; imm32 at +0x9F, BSP-patched
    //                                                 ; Must leave ESP-4..ESP-1 clear of
    //                                                 ; the trampoline bytes (0x00–0x12A):
    //                                                 ; the `call +0` push writes there.
    // [0xA3–0xB4: 18 NOPs — padding that keeps the following PM32 bytes at fixed offsets]
    // E8 00 00 00 00        call +0                   ; push EIP of next instr
    // 5B                   pop ebx                   ; EBX = AP_PAGE + offset
    // 81 E3 00 F0 FF FF     and ebx, 0xFFFFF000       ; EBX = AP_PAGE
    // 8B 43 68              mov eax, [ebx+0x68]       ; root_phys
    // 0F 22 D8              mov cr3, eax
    // 8B 43 28              mov eax, [ebx+0x28]       ; PAE (+ LA57), BSP-patched
    // 90 90 90              nop ×3                    ; keeps the next bytes at their offsets
    // 0F 22 E0              mov cr4, eax
    // B9 80 00 00 C0        mov ecx, 0xC0000080       ; IA32_EFER MSR
    // 0F 32                 rdmsr
    // 0D 00 09 00 00        or eax, 0x900             ; LME (bit 8) + NXE (bit 11)
    // 0F 30                 wrmsr                     ; NXE required: kernel PTEs use
    //                                                 ; NO_EXECUTE (bit 63); without NXE
    //                                                 ; those bits are reserved and cause
    //                                                 ; a page fault (RSVD) → triple fault
    // 0F 20 C0              mov eax, cr0
    // 0D 00 00 01 80        or eax, 0x80010000        ; PG | WP
    // 0F 22 C0              mov cr0, eax
    // FF AB F8 00 00 00     jmp far [ebx + 0xF8]      ; → LM64 far-jmp target
    let pm32: [u8; 95] = [
        0x66, 0xB8, 0x18, 0x00, // mov ax, 0x18
        0x8E, 0xD8, // mov ds, ax
        0x8E, 0xC0, // mov es, ax
        0x8E, 0xE0, // mov fs, ax
        0x8E, 0xE8, // mov gs, ax
        0x8E, 0xD0, // mov ss, ax
        0xBC, 0x00, 0x00, 0x00, 0x00, // mov esp, imm32  (0x9E; imm32 at 0x9F)
        // ── 18 NOPs (0xA3–0xB4): padding; keeps the following PM32 bytes at fixed offsets ──
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 9 NOPs
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // 9 NOPs
        // ─────────────────────────────────────────────────────────────────────
        0xE8, 0x00, 0x00, 0x00, 0x00, // call +0
        0x5B, // pop ebx
        0x81, 0xE3, 0x00, 0xF0, 0xFF, 0xFF, // and ebx, 0xFFFFF000
        0x8B, 0x43, 0x68, // mov eax, [ebx+0x68]
        0x0F, 0x22, 0xD8, // mov cr3, eax
        0x8B, 0x43, 0x28, // mov eax, [ebx+0x28]
        0x90, 0x90, 0x90, // 3 NOPs
        0x0F, 0x22, 0xE0, // mov cr4, eax
        0xB9, 0x80, 0x00, 0x00, 0xC0, // mov ecx, 0xC0000080
        0x0F, 0x32, // rdmsr
        0x0D, 0x00, 0x09, 0x00, 0x00, // or eax, 0x900  ; LME (bit 8) + NXE (bit 11)
        0x0F, 0x30, // wrmsr
        0x0F, 0x20, 0xC0, // mov eax, cr0
        0x0D, 0x00, 0x00, 0x01, 0x80, // or eax, 0x80010000
        0x0F, 0x22, 0xC0, // mov cr0, eax
        0xFF, 0xAB, 0xF8, 0x00, 0x00, 0x00, // jmp far [ebx+0x000000F8]
    ];
    place(&mut t, 0x90, &pm32);
    // 0xEF..0xF7: zero padding

    // ── LM64 far-jmp target (0xF8–0xFD) ──────────────────────────────────────
    // [0xF8..0xFB]: u32 = AP_PAGE+0x100  (BSP-patched)
    // [0xFC..0xFD]: u16 = 0x0010        (64-bit code segment)
    t[0xFC] = 0x10;
    t[0xFD] = 0x00;

    // ── LM64 relay stub (0x100–0x12A) ────────────────────────────────────────
    //
    // Entered at VA=AP_PAGE+0x100 (identity-mapped). Loads stack and args from
    // the params area (RIP-relative), then goes to entry_fn in high VA space by
    // the retpoline sequence, whatever the selection: a CPU that starts again
    // after a stop has none of its controls set yet, and user mode ran on it
    // (core/kernel/docs/transient-execution.md § Branch target injection). Its
    // push lands in the 8 bytes below stack_top, and its ret takes them back.
    //
    // 48 8D 1D 61 FF FF FF  lea rbx, [rip-0x9F]   ; rbx = AP_PAGE+0x68 (params)
    //                                              ; RIP_next = AP_PAGE+0x107
    //                                              ; disp = 0x68-0x107 = -0x9F
    // 48 8B 63 08           mov rsp, [rbx+8]       ; stack_top (PARAM_STACK=8)
    // 8B 7B 04              mov edi, [rbx+4]       ; cpu_id   (PARAM_CPU_ID=4)
    // 48 8B 73 18           mov rsi, [rbx+24]      ; ist1_top (PARAM_IST1=24)
    // 48 8B 53 20           mov rdx, [rbx+32]      ; ist2_top (PARAM_IST2=32)
    // 48 8B 43 10           mov rax, [rbx+16]      ; entry_fn (PARAM_ENTRY_FN=16)
    // E8 07 00 00 00        call 2f
    // F3 90                 1: pause               ; where the ret is predicted to go
    // 0F AE E8              lfence
    // EB F9                 jmp 1b
    // 48 89 04 24           2: mov [rsp], rax
    // C3                    ret
    let lm64: [u8; 43] = [
        0x48, 0x8D, 0x1D, 0x61, 0xFF, 0xFF, 0xFF, // lea rbx, [rip-0x9F]
        0x48, 0x8B, 0x63, 0x08, // mov rsp, [rbx+8]
        0x8B, 0x7B, 0x04, // mov edi, [rbx+4]
        0x48, 0x8B, 0x73, 0x18, // mov rsi, [rbx+24]
        0x48, 0x8B, 0x53, 0x20, // mov rdx, [rbx+32]
        0x48, 0x8B, 0x43, 0x10, // mov rax, [rbx+16]
        0xE8, 0x07, 0x00, 0x00, 0x00, // call 2f
        0xF3, 0x90, // 1: pause
        0x0F, 0xAE, 0xE8, // lfence
        0xEB, 0xF9, // jmp 1b
        0x48, 0x89, 0x04, 0x24, // 2: mov [rsp], rax
        0xC3, // ret
    ];
    place(&mut t, 0x100, &lm64);

    t
};

/// Copy `bytes` into `template` from byte `at`. Only the
/// [`TRAMPOLINE_TEMPLATE`] initializer calls it, at compile time, so a part
/// that does not fit the template fails the build.
const fn place(template: &mut [u8], at: usize, bytes: &[u8])
{
    assert!(
        at <= template.len() && bytes.len() <= template.len().saturating_sub(at),
        "trampoline template part does not fit the template"
    );
    let (_, from_at) = template.split_at_mut(at);
    let (dst, _) = from_at.split_at_mut(bytes.len());
    dst.copy_from_slice(bytes);
}

// `setup_trampoline` copies the whole template into the one trampoline page.
const _: () = assert!(TRAMPOLINE_TEMPLATE.len() <= 4096);

// ── Helper: write a u32 at a byte offset within the direct-mapped trampoline ──

/// Write a little-endian `u32` at byte `offset` from `tramp_virt`, a direct-map
/// address inside the trampoline page (`paging::direct_map_base() + ap_trampoline_phys`,
/// or the parameter block within it).
///
/// Always writes byte-by-byte to handle unaligned offsets (e.g. the GDTR base
/// at page offset 0x42). This is boot-time code; byte writes are fine.
///
/// # Safety
/// `tramp_virt` must be a valid writable virtual address within the direct map.
#[cfg(not(test))]
unsafe fn write_u32(tramp_virt: u64, offset: usize, val: u32)
{
    let p = tramp_virt.wrapping_add(offset as u64) as *mut u8;
    let b = val.to_le_bytes();
    #[expect(
        clippy::multiple_unsafe_ops_per_block,
        reason = "every write is to a byte of one field at `p`, at a constant offset from it"
    )]
    // SAFETY: `tramp_virt` is a valid writable virtual address within the direct map
    // (enforced by the caller), and `offset` is within the trampoline page bounds.
    unsafe {
        core::ptr::write_volatile(p.add(0), b[0]);
        core::ptr::write_volatile(p.add(1), b[1]);
        core::ptr::write_volatile(p.add(2), b[2]);
        core::ptr::write_volatile(p.add(3), b[3]);
    }
}

/// Write a little-endian `u16` at byte `offset`.
///
/// # Safety
/// `tramp_virt` must be a valid writable virtual address within the direct map.
#[cfg(not(test))]
unsafe fn write_u16(tramp_virt: u64, offset: usize, val: u16)
{
    let p = tramp_virt.wrapping_add(offset as u64) as *mut u8;
    let b = val.to_le_bytes();
    #[expect(
        clippy::multiple_unsafe_ops_per_block,
        reason = "every write is to a byte of one field at `p`, at a constant offset from it"
    )]
    // SAFETY: `tramp_virt` is a valid writable virtual address within the direct map
    // (enforced by the caller), and `offset` is within the trampoline page bounds.
    unsafe {
        core::ptr::write_volatile(p.add(0), b[0]);
        core::ptr::write_volatile(p.add(1), b[1]);
    }
}

/// Write a little-endian `u64` at byte `offset`.
///
/// # Safety
/// `tramp_virt` must be a valid writable virtual address within the direct map.
#[cfg(not(test))]
unsafe fn write_u64(tramp_virt: u64, offset: usize, val: u64)
{
    let p = tramp_virt.wrapping_add(offset as u64) as *mut u8;
    let b = val.to_le_bytes();
    #[expect(
        clippy::multiple_unsafe_ops_per_block,
        reason = "every write is to a byte of one field at `p`, at a constant offset from it"
    )]
    // SAFETY: tramp_virt is valid direct-map address; offset within page; writes within bounds.
    unsafe {
        core::ptr::write_volatile(p.add(0), b[0]);
        core::ptr::write_volatile(p.add(1), b[1]);
        core::ptr::write_volatile(p.add(2), b[2]);
        core::ptr::write_volatile(p.add(3), b[3]);
        core::ptr::write_volatile(p.add(4), b[4]);
        core::ptr::write_volatile(p.add(5), b[5]);
        core::ptr::write_volatile(p.add(6), b[6]);
        core::ptr::write_volatile(p.add(7), b[7]);
    }
}

// ── Public interface ──────────────────────────────────────────────────────────

/// Copy the trampoline template to the AP trampoline page and patch all
/// address-dependent fields that are constant across all APs.
///
/// Must be called once before the first [`setup_ap_params`] / SIPI sequence.
///
/// # Safety
/// - Phase 3 must be active (direct physical map live).
/// - `ap_trampoline_phys` must be the physical address passed in [`BootInfo`].
#[cfg(not(test))]
pub unsafe fn setup_trampoline(ap_trampoline_phys: u64)
{
    let ap_page = ap_trampoline_phys;
    let virt = super::paging::direct_map_base().wrapping_add(ap_page);

    // Copy the fixed template.
    // SAFETY: virt is within the direct map (Phase 3 active);
    // TRAMPOLINE_TEMPLATE.len() (0x12B) < 4096 bytes.
    unsafe {
        core::ptr::copy_nonoverlapping(
            TRAMPOLINE_TEMPLATE.as_ptr(),
            virt as *mut u8,
            TRAMPOLINE_TEMPLATE.len(),
        );
    }

    // Patch: real-mode far-jmp target at 0x20 → [u32: AP_PAGE+0x90, u16: 0x0008]
    #[expect(
        clippy::cast_possible_truncation,
        reason = "ap_page is a SIPI vector << 12, always < 1 MiB; fits u32"
    )]
    // SAFETY: virt is direct-map address; write_u32 writes within page bounds.
    unsafe {
        write_u32(
            virt,
            TRAMP_PATCH_RM_FAR_JMP,
            ap_page.wrapping_add(0x90) as u32,
        );
    }
    // SAFETY: virt is direct-map address; write_u16 writes within page bounds.
    unsafe {
        write_u16(virt, TRAMP_PATCH_RM_FAR_JMP + 4, 0x0008);
    }

    // Patch: CR4 paging bits at 0x28 → PAE, plus LA57 when this CPU (the BSP)
    // runs 5-level paging; the AP loads the same kernel root, so it must walk
    // it at the same depth.
    let cr4_bits = CR4_PAE
        | if super::paging::paging_depth().la57()
        {
            CR4_LA57
        }
        else
        {
            0
        };
    // SAFETY: virt is direct-map address; write within page bounds.
    unsafe {
        write_u32(virt, TRAMP_PATCH_CR4, cr4_bits);
    }

    // Patch: GDTR base at 0x42 → AP_PAGE+0x48
    #[expect(
        clippy::cast_possible_truncation,
        reason = "ap_page is always < 1 MiB; fits u32"
    )]
    // SAFETY: virt is direct-map address; write within page bounds.
    unsafe {
        write_u32(
            virt,
            TRAMP_PATCH_GDTR + 2,
            ap_page.wrapping_add(0x48) as u32,
        );
    }

    // Patch: PM32 temporary stack address at 0x9F → AP_PAGE+0x200.
    // Must be above all trampoline code (which ends at 0x12A) to avoid the
    // `call +0` push clobbering code bytes. 0x200 is well within the 4 KiB page.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "ap_page is always < 1 MiB; fits u32"
    )]
    // SAFETY: virt is direct-map address; write within page bounds.
    unsafe {
        write_u32(
            virt,
            TRAMP_PATCH_PM32_STACK,
            ap_page.wrapping_add(0x200) as u32,
        );
    }

    // Patch: LM64 far-jmp target at 0xF8 → [u32: AP_PAGE+0x100, u16: 0x0010]
    #[expect(
        clippy::cast_possible_truncation,
        reason = "ap_page is always < 1 MiB; fits u32"
    )]
    // SAFETY: virt is direct-map address; write_u32 writes within page bounds.
    unsafe {
        write_u32(
            virt,
            TRAMP_PATCH_LM64_FAR_JMP,
            ap_page.wrapping_add(0x100) as u32,
        );
    }
    // SAFETY: virt is direct-map address; write_u16 writes within page bounds.
    unsafe {
        write_u16(virt, TRAMP_PATCH_LM64_FAR_JMP + 4, 0x0010);
    }
}

/// Write per-AP startup parameters into the trampoline page.
///
/// Must be called immediately before sending the SIPI for `cpu_id`.
/// Only one AP may use the trampoline at a time (the BSP serialises startup).
///
/// # Parameters
/// - `ap_trampoline_phys`: physical address of the trampoline page.
/// - `cpu_id`: logical CPU index (0-based) for this AP.
/// - `root_phys`: physical address of the kernel root page table.
/// - `stack_top`: kernel stack top for this AP's idle thread.
/// - `entry_fn`: virtual address of `kernel_entry_ap` to jump to.
/// - `ist1_top`: IST1 stack top (double fault and machine check).
/// - `ist2_top`: IST2 stack top (NMI).
///
/// # Safety
/// Phase 3 must be active. `setup_trampoline` must have been called first.
#[cfg(not(test))]
pub unsafe fn setup_ap_params(
    ap_trampoline_phys: u64,
    cpu_id: u32,
    root_phys: u32,
    stack_top: u64,
    entry_fn: u64,
    ist1_top: u64,
    ist2_top: u64,
)
{
    let virt = super::paging::direct_map_base().wrapping_add(ap_trampoline_phys);
    let base = virt.wrapping_add(TRAMP_PARAMS as u64);

    #[expect(
        clippy::multiple_unsafe_ops_per_block,
        reason = "every call writes a field of the trampoline page's parameter block, at a \
                  constant offset from its base, through the direct map"
    )]
    // SAFETY: base is direct-map address; writes within parameter block bounds.
    unsafe {
        write_u32(base, PARAM_ROOT, root_phys);
        write_u32(base, PARAM_CPU_ID, cpu_id);
        write_u64(base, PARAM_STACK, stack_top);
        write_u64(base, PARAM_ENTRY_FN, entry_fn);
        write_u64(base, PARAM_IST1, ist1_top);
        write_u64(base, PARAM_IST2, ist2_top);
    }
}

/// Write CPU `cpu_idx`'s start parameters, its IST stacks among them: an AP's
/// from the per-CPU slab, the boot CPU's from the kernel image, as at boot.
/// Halts through `fatal` when the kernel root page table lies above 4 GiB
/// (`kernel_root_table_pa()` does not fit the PM32 stub's 32-bit
/// `mov cr3, eax`), which a bootloader honouring `BootInfo.kernel_physical_base`
/// never produces.
///
/// # Parameters
/// - `trampoline_pa`: physical address of the trampoline page (from `BootInfo`).
/// - `cpu_idx`: logical CPU index: an AP's, or 0 for the boot CPU's wake from a
///   sleep.
/// - `entry_fn`: virtual address of `kernel_entry_ap`.
/// - `stack_top`: kernel idle-thread stack top for this CPU.
///
/// # Safety
/// - [`setup_trampoline`] must have been called.
/// - Phase 3–8 must be active (direct map, IDT, scheduler state).
/// - `cpu_idx` must be `< CPU_COUNT` (the IST slab's size; asserted in debug).
/// - The previously started AP must have come online, since it read its parameters
///   from the same block.
#[cfg(not(test))]
pub unsafe fn prepare_start(trampoline_pa: u64, cpu_idx: u32, entry_fn: u64, stack_top: u64)
{
    let cpu_count = crate::sched::CPU_COUNT.load(core::sync::atomic::Ordering::Relaxed);
    debug_assert!(cpu_idx < cpu_count);

    let (ist1_top, ist2_top) = if cpu_idx == 0
    {
        super::interrupts::boot_ist_tops()
    }
    else
    {
        // An AP's slot of the dynamic per-CPU slab, which it alone owns for the
        // kernel's lifetime.
        let ist_slab_base = AP_IST_STACKS_PTR.load(core::sync::atomic::Ordering::Acquire);
        debug_assert!(
            !ist_slab_base.is_null(),
            "prepare_start: AP_IST_STACKS_PTR not initialised"
        );
        // SAFETY: cpu_idx < CPU_COUNT (caller's contract; debug-asserted above); the IST
        // slab covers cpu_count entries.
        let ist_base = unsafe { ist_slab_base.add(cpu_idx as usize) } as u64;
        (
            ist_base.wrapping_add(super::interrupts::IST_STACK_SIZE as u64),
            ist_base.wrapping_add(AP_IST_PAIR_SIZE as u64),
        )
    };

    // The PM32 stub loads CR3 with a 32-bit `mov cr3, eax`, so the kernel root
    // table must lie below 4 GiB; the boot protocol requires the bootloader to
    // place the x86_64 kernel image below 4 GiB (`BootInfo.kernel_physical_base`);
    // this check is the backstop for a bootloader that does not. Halt with a
    // reason rather than start the AP on a truncated root.
    let Ok(root_pa) = u32::try_from(crate::mm::paging::kernel_root_table_pa())
    else
    {
        crate::fatal("smp: kernel root page table above 4 GiB");
    };

    // SAFETY: setup_trampoline called; direct map active.
    unsafe {
        setup_ap_params(
            trampoline_pa,
            cpu_idx,
            root_pa,
            stack_top,
            entry_fn,
            ist1_top,
            ist2_top,
        );
    }
}

/// Start the AP with local APIC ID `apic_id` by INIT and SIPI, with the parameters
/// [`prepare_start`] wrote. Returns `true` whenever it returns — SIPI delivery
/// success is detected via `cpu_online::is_online` after this call.
///
/// # Safety
/// Ring 0 on any other online CPU, with its IDT loaded and its local APIC enabled,
/// after `timer::init`. No other start is under way, and [`prepare_start`] wrote this
/// AP's parameters into the page at `trampoline_pa`, which is mapped at its physical
/// address.
#[cfg(not(test))]
pub unsafe fn start_ap(trampoline_pa: u64, apic_id: u32) -> bool
{
    // SAFETY: this function's contract covers interrupts::start_ap's.
    unsafe {
        super::interrupts::start_ap(apic_id, trampoline_pa);
    }
    true
}

/// The state [`firmware_start_status`] gives a stopped CPU, which it never does
/// on x86-64; the value is the riscv64 counterpart's.
#[cfg(not(test))]
pub const FIRMWARE_STOPPED: u64 = 1;

/// Halt this CPU until its next start, whose INIT resets it: it stays halted,
/// with interrupts disabled. The riscv64 counterpart returns when the firmware
/// refuses, so this has its signature.
///
/// # Safety
/// Ring 0 with interrupts disabled, on a CPU that nothing waits for
/// (`cpu_stop`).
#[cfg(not(test))]
pub unsafe fn halt_until_start()
{
    // The halt hands this thread's buffers to the SMT sibling, as an idle one does.
    super::mitigation::verw_before_idle();
    super::cpu::halt_loop();
}

/// The firmware's state of an AP the boot CPU started, for its report of an AP
/// that did not come online: always `None` on x86-64, where nothing records a
/// start (SIPI delivery is unacknowledged), so the report names the AP's last
/// bring-up step alone. The riscv64 counterpart reads the SBI HSM status.
pub fn firmware_start_status(_apic_id: u32) -> Option<Result<u64, i64>>
{
    None
}

/// No-op test stub.
#[cfg(test)]
pub unsafe fn prepare_start(_trampoline_pa: u64, _cpu_idx: u32, _entry_fn: u64, _stack_top: u64) {}

/// No-op test stub.
#[cfg(test)]
pub unsafe fn start_ap(_trampoline_pa: u64, _apic_id: u32) -> bool
{
    false
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests
{
    use super::*;

    /// Read the little-endian `u16` at template offset `off`.
    fn u16_at(off: usize) -> u16
    {
        u16::from_le_bytes([TRAMPOLINE_TEMPLATE[off], TRAMPOLINE_TEMPLATE[off + 1]])
    }

    /// Read the little-endian `u32` at template offset `off`.
    fn u32_at(off: usize) -> u32
    {
        u32::from_le_bytes(TRAMPOLINE_TEMPLATE[off..off + 4].try_into().unwrap())
    }

    /// Selector of the GDT entry whose descriptor equals `desc`.
    fn selector_of(desc: u64) -> u16
    {
        let off = (GDT..TRAMP_PARAMS)
            .step_by(8)
            .find(|&o| {
                u64::from_le_bytes(TRAMPOLINE_TEMPLATE[o..o + 8].try_into().unwrap()) == desc
            })
            .expect("descriptor present in the trampoline GDT");
        u16::try_from(off - GDT).unwrap()
    }

    /// Template offset of the trampoline GDT (the GDTR base `setup_trampoline`
    /// patches is `AP_PAGE` plus this).
    const GDT: usize = 0x48;

    // The BSP patches the template at the `TRAMP_PATCH_*` and `PARAM_*` offsets,
    // and the AP's code fetches its operands from fixed displacements and
    // selectors; the two sides must agree, or the AP faults during bringup.
    #[test]
    fn template_fetch_operands_agree_with_patch_offsets_and_gdt()
    {
        // Real mode: `lgdt [0x0040]` and `jmp far [0x0020]` read the patch sites.
        assert_eq!(usize::from(u16_at(9)), TRAMP_PATCH_GDTR);
        assert_eq!(usize::from(u16_at(22)), TRAMP_PATCH_RM_FAR_JMP);
        // GDTR limit covers exactly the GDT, which ends where the params begin.
        assert_eq!(
            usize::from(u16_at(TRAMP_PATCH_GDTR)),
            TRAMP_PARAMS - GDT - 1
        );

        // PM32: the data selector names GDT_DATA; `mov esp, imm32` puts its
        // immediate at the stack patch site; CR3 comes from the root param; the
        // CR4 load reads the CR4 patch site; the far jmp reads the LM64 target
        // patch site.
        assert_eq!(u16_at(0x92), selector_of(GDT_DATA));
        assert_eq!(TRAMPOLINE_TEMPLATE[TRAMP_PATCH_PM32_STACK - 1], 0xBC);
        assert_eq!(
            usize::from(TRAMPOLINE_TEMPLATE[0xC3]),
            TRAMP_PARAMS + PARAM_ROOT
        );
        // `mov eax, [ebx+disp8]` (8B /r, ModRM 0x43), EBX = AP_PAGE.
        assert_eq!(TRAMPOLINE_TEMPLATE[0xC7..0xC9], [0x8B, 0x43]);
        assert_eq!(usize::from(TRAMPOLINE_TEMPLATE[0xC9]), TRAMP_PATCH_CR4);
        // The CR4 patch site lies in padding: clear of the RM far-jmp target
        // before it and the GDTR after it.
        const { assert!(TRAMP_PATCH_RM_FAR_JMP + 6 <= TRAMP_PATCH_CR4) };
        const { assert!(TRAMP_PATCH_CR4 + 4 <= TRAMP_PATCH_GDTR) };
        assert_eq!(
            usize::try_from(u32_at(0xEB)).unwrap(),
            TRAMP_PATCH_LM64_FAR_JMP
        );

        // LM64 far-jmp selector names the 64-bit code descriptor, which has L=1.
        assert_eq!(
            u16_at(TRAMP_PATCH_LM64_FAR_JMP + 4),
            selector_of(GDT_CODE64)
        );
        const {
            assert!(
                GDT_CODE64 & (1 << 53) != 0,
                "64-bit code segment must have L set"
            );
        };

        // LM64 relay: `lea rbx, [rip+disp]` lands on the params block (RIP after
        // the lea is 0x107), and each load reads its PARAM_* slot.
        let disp = i32::from_le_bytes(TRAMPOLINE_TEMPLATE[0x103..0x107].try_into().unwrap());
        assert_eq!(
            0x107 + i64::from(disp),
            i64::try_from(TRAMP_PARAMS).unwrap()
        );
        assert_eq!(usize::from(TRAMPOLINE_TEMPLATE[0x10A]), PARAM_STACK);
        assert_eq!(usize::from(TRAMPOLINE_TEMPLATE[0x10D]), PARAM_CPU_ID);
        assert_eq!(usize::from(TRAMPOLINE_TEMPLATE[0x111]), PARAM_IST1);
        assert_eq!(usize::from(TRAMPOLINE_TEMPLATE[0x115]), PARAM_IST2);
        assert_eq!(usize::from(TRAMPOLINE_TEMPLATE[0x119]), PARAM_ENTRY_FN);

        // The params block ends before the PM32 entry the RM far jmp targets.
        const { assert!(TRAMP_PARAMS + PARAM_IST2 + 8 <= 0x90) };
    }

    // Defect guarded: a relay whose branch to the entry is a plain indirect jump,
    // which user mode's predictions steer on a CPU that starts again; or a
    // displacement of the sequence off by a byte.
    #[test]
    fn relay_leaves_by_the_retpoline_sequence()
    {
        // The call's return address is the trap; the call's target stores RAX over
        // it and returns.
        let call = 0x11A;
        assert_eq!(TRAMPOLINE_TEMPLATE[call], 0xE8);
        let trap = call + 5;
        let target = trap + usize::try_from(u32_at(call + 1)).unwrap();
        assert_eq!(
            TRAMPOLINE_TEMPLATE[trap..trap + 5],
            [0xF3, 0x90, 0x0F, 0xAE, 0xE8]
        );
        // The short jump back to the trap ends where the call's target begins.
        assert_eq!(TRAMPOLINE_TEMPLATE[target - 2], 0xEB);
        let back = i8::from_le_bytes([TRAMPOLINE_TEMPLATE[target - 1]]);
        assert_eq!(target.wrapping_add_signed(isize::from(back)), trap);
        assert_eq!(
            TRAMPOLINE_TEMPLATE[target..],
            [0x48, 0x89, 0x04, 0x24, 0xC3]
        );
    }
}
