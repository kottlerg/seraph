// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/elf/src/lib.rs

//! Shared ELF64 parsing crate for the bootloader, kernel, and userspace loaders.
//!
//! Provides validation, header parsing, `PT_LOAD` segment enumeration, and
//! `.rela.dyn` relocation-table extraction for ELF64 executables — both
//! fixed-address `ET_EXEC` images and position-independent `ET_DYN` images
//! (loaded at a caller-chosen bias with `RELATIVE` relocations applied).
//! Consumers are listed in `shared/elf/README.md`.
//!
//! This crate is `no_std` and performs no allocation or I/O. Functions operate
//! on a byte slice holding the raw ELF image; `find_note_streaming` fetches
//! further bytes through a caller-supplied reader.

#![cfg_attr(not(test), no_std)]
#![expect(
    clippy::cast_possible_truncation,
    reason = "this crate targets 64-bit only (x86-64, riscv64), so ELF64 u64 fields fit in usize"
)]

use core::mem::size_of;

use process_abi::Release;

#[cfg(any(test, kani, fuzzing))]
pub mod property;

// ── ELF identification constants ─────────────────────────────────────────────

const ELFMAG0: u8 = 0x7F;
const ELFMAG1: u8 = b'E';
const ELFMAG2: u8 = b'L';
const ELFMAG3: u8 = b'F';

/// ELF class: 64-bit object.
const ELFCLASS64: u8 = 2;
/// ELF data encoding: 2's complement, little-endian.
const ELFDATA2LSB: u8 = 1;
/// ELF version: current (1).
const EV_CURRENT: u8 = 1;

/// ELF type: static executable.
const ET_EXEC: u16 = 2;
/// ELF type: shared object / position-independent executable.
const ET_DYN: u16 = 3;

/// Machine type: x86-64.
pub const EM_X86_64: u16 = 0x3E;
/// Machine type: RISC-V.
pub const EM_RISCV: u16 = 0xF3;

// ── Program header constants ─────────────────────────────────────────────────

/// Program header type: loadable segment.
const PT_LOAD: u32 = 1;

/// Program header type: dynamic linking information.
const PT_DYNAMIC: u32 = 2;

/// Program header type: thread-local storage template.
const PT_TLS: u32 = 7;

/// Program header type: read-only-after-relocation region (`PT_GNU_RELRO`).
const PT_GNU_RELRO: u32 = 0x6474_E552;

/// Segment flag: execute permission.
const PF_X: u32 = 1;
/// Segment flag: write permission.
const PF_W: u32 = 2;

// ── Dynamic section constants ────────────────────────────────────────────────

/// Dynamic tag: end of the dynamic array.
const DT_NULL: i64 = 0;
/// Dynamic tag: total byte size of the PLT relocation entries.
const DT_PLTRELSZ: i64 = 2;
/// Dynamic tag: link VA of the `Elf64_Rela` relocation table.
const DT_RELA: i64 = 7;
/// Dynamic tag: total byte size of the `Elf64_Rela` table.
const DT_RELASZ: i64 = 8;
/// Dynamic tag: byte size of one `Elf64_Rela` entry.
const DT_RELAENT: i64 = 9;
/// Dynamic tag: link VA of an `Elf64_Rel` (implicit-addend) table.
const DT_REL: i64 = 17;
/// Dynamic tag: link VA of the PLT relocation entries.
const DT_JMPREL: i64 = 23;
/// Dynamic tag: total byte size of a packed `Relr` table.
const DT_RELRSZ: i64 = 35;
/// Dynamic tag: link VA of a packed `Relr` table.
const DT_RELR: i64 = 36;

/// Relocation type `R_X86_64_RELATIVE`: word64 at `offset` := bias + addend.
pub const R_X86_64_RELATIVE: u32 = 8;
/// Relocation type `R_RISCV_RELATIVE`: word64 at `offset` := bias + addend.
pub const R_RISCV_RELATIVE: u32 = 3;

/// Size in bytes of one `Elf64_Rela` record.
pub const RELA_ENTRY_SIZE: usize = 24;

/// Size in bytes of one `Elf64_Dyn` entry.
const DYN_ENTRY_SIZE: usize = 16;

/// Upper bound the kernel applies to init's `.rela.dyn` table
/// (≈175k relocations; `core/kernel/src/mm/init_reloc.rs`), whose size
/// arrives from the bootloader rather than from an image the kernel holds.
/// Unreachable by a valid init: init is an in-tree binary whose table holds
/// a few thousand relocations, so the bound refuses only a corrupt size.
/// The table locator here ([`rela_table`]) applies no such cap: a table must
/// lie inside one `PT_LOAD` segment's file data and the file, so the file's
/// size bounds it.
pub const MAX_RELA_TABLE_SIZE: u64 = 4 * 1024 * 1024;

// ── e_ident index constants ──────────────────────────────────────────────────

const EI_CLASS: usize = 4;
const EI_DATA: usize = 5;
const EI_VERSION: usize = 6;

// ── Error type ───────────────────────────────────────────────────────────────

/// Errors returned by ELF validation and parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfError
{
    /// Data too small to contain the ELF header.
    TooSmall,
    /// ELF magic bytes do not match.
    BadMagic,
    /// Not a 64-bit ELF (`ELFCLASS64`).
    Not64Bit,
    /// Not little-endian (`ELFDATA2LSB`).
    NotLittleEndian,
    /// ELF version (`e_ident[EI_VERSION]`) is not `EV_CURRENT`.
    BadVersion,
    /// `e_type` is not an accepted executable type: `ET_EXEC` for [`validate`];
    /// `ET_EXEC` or `ET_DYN` for [`validate_executable`].
    NotExecutable,
    /// Machine type does not match the expected architecture.
    WrongMachine,
    /// Program header entry size does not match `Elf64Phdr`.
    BadPhentsize,
    /// No program headers present.
    NoSegments,
    /// Program header table extends beyond the file data.
    PhdrTableOverflow,
    /// A `PT_LOAD` or `PT_TLS` segment references data beyond the file, or
    /// its file data is larger than its memory image (`p_filesz` past
    /// `p_memsz`); or, for [`plan`], the `PT_TLS` template or the
    /// `PT_GNU_RELRO` span reaches outside the load span.
    SegmentOverflow,
    /// The `PT_DYNAMIC` segment or the relocation table it describes is
    /// malformed: bad bounds or entry size, size cap exceeded, table not
    /// backed by a `PT_LOAD` segment's file data.
    MalformedDynamic,
    /// The image carries a relocation table format or relocation type other
    /// than the architecture's `RELATIVE` type.
    UnsupportedRelocation,
    /// A relocation target falls outside the loaded image's segments.
    RelocOutOfBounds,
}

// ── Raw ELF types ────────────────────────────────────────────────────────────

/// 64-bit ELF file header (`Elf64_Ehdr`).
///
/// Decoded byte-wise from the image by [`validate`] and
/// [`validate_executable`], which return it by value, so no reference into
/// the image's bytes needs their alignment.
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct Elf64Ehdr
{
    /// Magic number and ELF identification fields.
    pub e_ident: [u8; 16],
    /// Object file type (e.g. `ET_EXEC`).
    pub e_type: u16,
    /// Target machine architecture.
    pub e_machine: u16,
    /// ELF format version (not checked; `e_ident[EI_VERSION]` is).
    pub e_version: u32,
    /// Virtual address of the program entry point.
    pub e_entry: u64,
    /// File offset of the program header table.
    pub e_phoff: u64,
    /// File offset of the section header table (read only by the note
    /// locators, [`find_note`] and [`find_note_streaming`], for the stack
    /// note and a driver's declaration note).
    pub e_shoff: u64,
    /// Processor-specific flags.
    pub e_flags: u32,
    /// Size of this header in bytes.
    pub e_ehsize: u16,
    /// Size of one program header entry in bytes.
    pub e_phentsize: u16,
    /// Number of program header entries.
    pub e_phnum: u16,
    /// Size of one section header entry in bytes (read only by the note
    /// locators).
    pub e_shentsize: u16,
    /// Number of section header entries (read only by the note locators).
    pub e_shnum: u16,
    /// Index of the section name string table entry (read only by the note
    /// locators).
    pub e_shstrndx: u16,
}

/// 64-bit ELF program header (`Elf64_Phdr`), decoded byte-wise.
#[derive(Debug, Clone, Copy)]
#[repr(C)]
pub struct Elf64Phdr
{
    /// Segment type (e.g. `PT_LOAD`).
    pub p_type: u32,
    /// Segment-dependent permission flags (`PF_R`, `PF_W`, `PF_X`).
    pub p_flags: u32,
    /// Byte offset of the segment data within the file.
    pub p_offset: u64,
    /// Virtual address at which the segment is to be loaded.
    pub p_vaddr: u64,
    /// Physical address of the segment.
    ///
    /// Userspace loaders ignore this field (they place segments at any
    /// available physical address). For the kernel image it defines the
    /// segment's offset within the image; the bootloader places the image at
    /// a dynamically chosen base and preserves those relative offsets.
    pub p_paddr: u64,
    /// Number of bytes in the file image of the segment.
    pub p_filesz: u64,
    /// Number of bytes in the memory image (may exceed `p_filesz` for BSS).
    pub p_memsz: u64,
    /// Required alignment; must be a power of two, or zero.
    pub p_align: u64,
}

// ── Output types ─────────────────────────────────────────────────────────────

/// A `PT_LOAD` segment extracted from an ELF image.
///
/// Describes where to find the segment data in the raw ELF byte slice and
/// where to place it in the target address space.
#[derive(Debug, Clone, Copy)]
pub struct LoadSegment
{
    /// Virtual address at which this segment must be mapped.
    pub vaddr: u64,
    /// Physical address declared by the ELF (`p_paddr`).
    ///
    /// Userspace loaders ignore this and pick any available physical
    /// address. For the kernel image it defines each segment's relative
    /// offset; the bootloader places the image at a dynamically chosen base
    /// and preserves those offsets. No consumer requires fixed placement.
    pub paddr: u64,
    /// Byte offset within the ELF file where segment data starts.
    pub offset: u64,
    /// Number of bytes of file data to copy (`p_filesz`).
    pub filesz: u64,
    /// Total size in memory (`p_memsz`). Bytes beyond `filesz` are zero (BSS).
    pub memsz: u64,
    /// Segment is writable.
    pub writable: bool,
    /// Segment is executable.
    pub executable: bool,
}

/// A `PT_TLS` segment extracted from an ELF image.
///
/// Describes the thread-local-storage template: the initialized part
/// (`.tdata`, `filesz` bytes) followed by the zero-initialized part
/// (`.tbss`, `memsz - filesz` bytes). Each thread gets its own copy of
/// this template at runtime; the loader is responsible for allocating
/// per-thread TLS blocks and copying the template into them.
#[derive(Debug, Clone, Copy)]
pub struct TlsSegment
{
    /// Virtual address of the TLS template in the loaded image (the `.tdata`
    /// section, which a `PT_LOAD` segment also maps at the same VA).
    pub vaddr: u64,
    /// Byte offset within the ELF file where the template's `.tdata` starts.
    pub offset: u64,
    /// Number of `.tdata` bytes (initialized portion).
    pub filesz: u64,
    /// Total template size (`.tdata` + `.tbss`).
    pub memsz: u64,
    /// Required alignment of the per-thread TLS block.
    pub align: u64,
}

// ── Validation ───────────────────────────────────────────────────────────────

/// The object-file type of a validated executable image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfKind
{
    /// Fixed-address static executable (`ET_EXEC`): loaded at its link VAs
    /// with bias 0, no relocations.
    Exec,
    /// Position-independent executable (`ET_DYN`): the loader chooses a load
    /// bias and applies the image's `RELATIVE` relocations.
    Dyn,
}

/// Validate an ELF64 header and return it, decoded.
///
/// Checks: minimum size, magic, class (64-bit), data encoding (little-endian),
/// version, type (`ET_EXEC`), machine, program header entry size, program
/// header count, and program header table bounds. Accepts only `ET_EXEC`; no
/// in-tree loader uses it (they use [`validate_executable`], which also
/// accepts `ET_DYN`).
///
/// # Errors
///
/// Returns, for the first failed check: [`ElfError::TooSmall`],
/// [`ElfError::BadMagic`], [`ElfError::Not64Bit`],
/// [`ElfError::NotLittleEndian`], [`ElfError::BadVersion`],
/// [`ElfError::NotExecutable`], [`ElfError::WrongMachine`],
/// [`ElfError::BadPhentsize`], [`ElfError::NoSegments`], or
/// [`ElfError::PhdrTableOverflow`].
pub fn validate(data: &[u8], expected_machine: u16) -> Result<Elf64Ehdr, ElfError>
{
    let ehdr = validate_ident(data)?;
    if ehdr.e_type != ET_EXEC
    {
        return Err(ElfError::NotExecutable);
    }
    validate_tail(&ehdr, data, expected_machine)?;
    Ok(ehdr)
}

/// Validate an ELF64 executable header, accepting both `ET_EXEC` and
/// `ET_DYN`, and return it, decoded, plus the detected [`ElfKind`].
///
/// Same checks as [`validate`] apart from the type check. Loader callers
/// branch on the kind: `Exec` images load at their link VAs with bias 0;
/// `Dyn` images load at a caller-chosen bias with relocations applied.
///
/// # Errors
///
/// The same variants as [`validate`], for the first failed check.
pub fn validate_executable(
    data: &[u8],
    expected_machine: u16,
) -> Result<(Elf64Ehdr, ElfKind), ElfError>
{
    let ehdr = validate_ident(data)?;
    let kind = match ehdr.e_type
    {
        ET_EXEC => ElfKind::Exec,
        ET_DYN => ElfKind::Dyn,
        _ => return Err(ElfError::NotExecutable),
    };
    validate_tail(&ehdr, data, expected_machine)?;
    Ok((ehdr, kind))
}

/// Size, magic, class, data-encoding, and version checks shared by
/// [`validate`] and [`validate_executable`]; the caller checks `e_type`
/// next, then [`validate_tail`].
fn validate_ident(data: &[u8]) -> Result<Elf64Ehdr, ElfError>
{
    let ehdr = decode_ehdr(data).ok_or(ElfError::TooSmall)?;

    if ehdr.e_ident[0] != ELFMAG0
        || ehdr.e_ident[1] != ELFMAG1
        || ehdr.e_ident[2] != ELFMAG2
        || ehdr.e_ident[3] != ELFMAG3
    {
        return Err(ElfError::BadMagic);
    }
    if ehdr.e_ident[EI_CLASS] != ELFCLASS64
    {
        return Err(ElfError::Not64Bit);
    }
    if ehdr.e_ident[EI_DATA] != ELFDATA2LSB
    {
        return Err(ElfError::NotLittleEndian);
    }
    if ehdr.e_ident[EI_VERSION] != EV_CURRENT
    {
        return Err(ElfError::BadVersion);
    }
    Ok(ehdr)
}

/// Machine, program-header entry size/count, and program-header table
/// bounds checks shared by [`validate`] and [`validate_executable`].
fn validate_tail(ehdr: &Elf64Ehdr, data: &[u8], expected_machine: u16) -> Result<(), ElfError>
{
    if ehdr.e_machine != expected_machine
    {
        return Err(ElfError::WrongMachine);
    }
    if ehdr.e_phentsize as usize != size_of::<Elf64Phdr>()
    {
        return Err(ElfError::BadPhentsize);
    }
    if ehdr.e_phnum == 0
    {
        return Err(ElfError::NoSegments);
    }

    // Verify the program header table fits within the file data.
    let phdr_end = usize::try_from(ehdr.e_phoff)
        .ok()
        .and_then(|base| {
            base.checked_add(usize::from(ehdr.e_phnum).checked_mul(size_of::<Elf64Phdr>())?)
        })
        .ok_or(ElfError::PhdrTableOverflow)?;
    if phdr_end > data.len()
    {
        return Err(ElfError::PhdrTableOverflow);
    }

    Ok(())
}

/// Decode the ELF header from the first `size_of::<Elf64Ehdr>()` bytes of
/// `data`, or `None` when `data` is shorter. Byte decoding needs no
/// alignment of `data`.
fn decode_ehdr(data: &[u8]) -> Option<Elf64Ehdr>
{
    let mut b = Fields(data.get(..size_of::<Elf64Ehdr>())?);
    // Struct fields are evaluated in the order written, the header's order.
    Some(Elf64Ehdr {
        e_ident: b.bytes()?,
        e_type: b.u16()?,
        e_machine: b.u16()?,
        e_version: b.u32()?,
        e_entry: b.u64()?,
        e_phoff: b.u64()?,
        e_shoff: b.u64()?,
        e_flags: b.u32()?,
        e_ehsize: b.u16()?,
        e_phentsize: b.u16()?,
        e_phnum: b.u16()?,
        e_shentsize: b.u16()?,
        e_shnum: b.u16()?,
        e_shstrndx: b.u16()?,
    })
}

/// Return the entry point virtual address from a validated ELF header.
#[must_use]
pub fn entry_point(ehdr: &Elf64Ehdr) -> u64
{
    ehdr.e_entry
}

// ── Segment iteration ────────────────────────────────────────────────────────

/// Iterator over `PT_LOAD` segments in a validated ELF image.
///
/// Created by [`load_segments`]. Yields [`LoadSegment`] values for each
/// `PT_LOAD` program header, skipping all other segment types.
pub struct LoadSegmentIter<'a>
{
    data: &'a [u8],
    phdr_base: usize,
    phdr_count: usize,
    index: usize,
}

impl Iterator for LoadSegmentIter<'_>
{
    type Item = Result<LoadSegment, ElfError>;

    fn next(&mut self) -> Option<Self::Item>
    {
        while self.index < self.phdr_count
        {
            let index = self.index;
            // `index` is below `phdr_count`, so it cannot wrap.
            self.index = self.index.saturating_add(1);
            let phdr = match read_phdr_at(self.data, self.phdr_base, index)
            {
                Ok(phdr) => phdr,
                Err(e) =>
                {
                    self.index = self.phdr_count;
                    return Some(Err(e));
                }
            };

            if let Some(item) = load_segment_of(&phdr, self.data.len())
            {
                return Some(item);
            }
        }
        None
    }
}

/// The step of [`load_segments`] at one program header: `None` for a header
/// of another type than `PT_LOAD`; for a `PT_LOAD` header,
/// `Err(`[`ElfError::SegmentOverflow`]`)` when its file data passes the end
/// of an image of `data_len` bytes or its `p_filesz` passes its `p_memsz`,
/// else the segment it describes.
fn load_segment_of(phdr: &Elf64Phdr, data_len: usize) -> Option<Result<LoadSegment, ElfError>>
{
    if phdr.p_type != PT_LOAD
    {
        return None;
    }

    // The file data lies in the image, and in the mapping a loader sizes from
    // `p_memsz` and copies it to.
    let seg_end = (phdr.p_offset as usize).checked_add(phdr.p_filesz as usize);
    match seg_end
    {
        Some(end) if end <= data_len && phdr.p_filesz <= phdr.p_memsz =>
        {}
        _ => return Some(Err(ElfError::SegmentOverflow)),
    }

    Some(Ok(LoadSegment {
        vaddr: phdr.p_vaddr,
        paddr: phdr.p_paddr,
        offset: phdr.p_offset,
        filesz: phdr.p_filesz,
        memsz: phdr.p_memsz,
        writable: phdr.p_flags & PF_W != 0,
        executable: phdr.p_flags & PF_X != 0,
    }))
}

/// Return an iterator over `PT_LOAD` segments in a validated ELF image.
///
/// `ehdr` must have been returned by a successful [`validate`] or
/// [`validate_executable`] call on `data`. The iterator yields one
/// [`LoadSegment`] per `PT_LOAD` program header, skipping all other segment
/// types.
///
/// # Errors
///
/// Individual segments may yield `Err(`[`ElfError::SegmentOverflow`]`)` if
/// their file data extends beyond the ELF image or past their `p_memsz`, so
/// it would not fit the mapping sized to it. The iterator yields
/// `Err(`[`ElfError::PhdrTableOverflow`]`)` and ends if a program header lies
/// outside `data` (`ehdr` paired with data it was not validated against).
#[must_use]
pub fn load_segments<'a>(ehdr: &Elf64Ehdr, data: &'a [u8]) -> LoadSegmentIter<'a>
{
    LoadSegmentIter {
        data,
        phdr_base: usize::try_from(ehdr.e_phoff).unwrap_or(usize::MAX),
        phdr_count: ehdr.e_phnum as usize,
        index: 0,
    }
}

// ── PT_TLS lookup ────────────────────────────────────────────────────────────

/// Return the `PT_TLS` segment from a validated ELF image, or `None` if the
/// binary has no thread-local storage template.
///
/// `ehdr` must have been returned by a successful [`validate`] call on `data`.
///
/// The ELF spec guarantees at most one `PT_TLS` program header per object.
/// The returned [`TlsSegment`] describes where the `.tdata` template lives in
/// the file and in the loaded image; the loader is responsible for
/// allocating a per-thread block and copying the template into it.
///
/// # Errors
///
/// Returns [`ElfError::SegmentOverflow`] if the `PT_TLS` segment's file data
/// extends beyond the ELF image or past its `p_memsz`, so the template would
/// not fit the block sized to it, or [`ElfError::PhdrTableOverflow`] if a
/// program header lies outside `data`.
pub fn tls_segment(ehdr: &Elf64Ehdr, data: &[u8]) -> Result<Option<TlsSegment>, ElfError>
{
    let phdr_base = usize::try_from(ehdr.e_phoff).unwrap_or(usize::MAX);
    let phdr_count = ehdr.e_phnum as usize;

    for i in 0..phdr_count
    {
        let phdr = read_phdr_at(data, phdr_base, i)?;
        if let Some(template) = tls_segment_of(&phdr, data.len())
        {
            return template.map(Some);
        }
    }

    Ok(None)
}

/// The step of [`tls_segment`] at one program header: `None` for a header of
/// another type than `PT_TLS`; for a `PT_TLS` header,
/// `Err(`[`ElfError::SegmentOverflow`]`)` when its file data passes the end
/// of an image of `data_len` bytes or its `p_filesz` passes its `p_memsz`,
/// else the template it describes.
fn tls_segment_of(phdr: &Elf64Phdr, data_len: usize) -> Option<Result<TlsSegment, ElfError>>
{
    if phdr.p_type != PT_TLS
    {
        return None;
    }

    let seg_end = (phdr.p_offset as usize).checked_add(phdr.p_filesz as usize);
    match seg_end
    {
        Some(end) if end <= data_len && phdr.p_filesz <= phdr.p_memsz =>
        {}
        _ => return Some(Err(ElfError::SegmentOverflow)),
    }

    Some(Ok(TlsSegment {
        vaddr: phdr.p_vaddr,
        offset: phdr.p_offset,
        filesz: phdr.p_filesz,
        memsz: phdr.p_memsz,
        align: phdr.p_align,
    }))
}

// ── ELF note locator ────────────────────────────────────────────────────────
//
// A Seraph binary carries what its loader and devmgr read before running it
// as ELF notes in named sections: the main-thread stack size
// (`.note.seraph.stack`, whose format and macro live in `process-abi`) and a
// driver's declaration (`.note.seraph.driver`, whose format and macro live in
// `shared/driver-binding`). The locator walks the section header table for
// the named `SHT_NOTE` section, then the note records in it for the one whose
// owner and type match, and returns that note's descriptor. Section headers
// serve only this lookup; loaders never depend on them for segment data,
// which lives in `PT_LOAD`.

/// Section type: notes (`SHT_NOTE`).
const SHT_NOTE: u32 = 7;

/// Bytes of a note record's header: `namesz`, `descsz`, and `ntype`, each a
/// `u32`.
const NOTE_HEADER_BYTES: usize = 12;

/// 64-bit ELF section header (`Elf64_Shdr`).
#[repr(C)]
#[expect(
    clippy::struct_field_names,
    reason = "ELF field names follow the ELF spec (sh_name, sh_type, ...)"
)]
struct Elf64Shdr
{
    sh_name: u32,
    sh_type: u32,
    sh_flags: u64,
    sh_addr: u64,
    sh_offset: u64,
    sh_size: u64,
    sh_link: u32,
    sh_info: u32,
    sh_addralign: u64,
    sh_entsize: u64,
}

/// Locate, in a fully-mapped ELF image, the note of type `ntype` whose owner
/// is `owner` (the name without its NUL, such as `b"seraph"`) in the
/// `SHT_NOTE` section named `section`, and return its descriptor bytes.
///
/// Returns `None` when the image has no such section, the section holds no
/// such note, or a header, the section, or a note record lies outside `data`
/// or overflows. `ehdr` must come from a successful [`validate`] or
/// [`validate_executable`] on `data`. Reads byte-wise and does not allocate.
#[must_use]
pub fn find_note<'a>(
    ehdr: &Elf64Ehdr,
    data: &'a [u8],
    section: &str,
    owner: &[u8],
    ntype: u32,
) -> Option<&'a [u8]>
{
    let shoff = usize::try_from(ehdr.e_shoff).ok()?;
    let shnum = ehdr.e_shnum as usize;
    let shentsize = ehdr.e_shentsize as usize;
    if shoff == 0 || shnum == 0 || shentsize < size_of::<Elf64Shdr>()
    {
        return None;
    }
    let table_end = shoff.checked_add(shnum.checked_mul(shentsize)?)?;
    if table_end > data.len()
    {
        return None;
    }
    let strtab_idx = ehdr.e_shstrndx as usize;
    if strtab_idx >= shnum
    {
        return None;
    }
    let strtab = read_shdr(data, shoff, shentsize, strtab_idx)?;
    let strtab_bytes = slice_at(data, strtab.sh_offset, strtab.sh_size)?;

    for i in 0..shnum
    {
        let Some(shdr) = read_shdr(data, shoff, shentsize, i)
        else
        {
            continue;
        };
        if !is_note_section(&shdr, strtab_bytes, section)
        {
            continue;
        }
        let notes = slice_at(data, shdr.sh_offset, shdr.sh_size)?;
        return notes.get(note_desc(notes, owner, ntype)?);
    }
    None
}

/// Locate the note [`find_note`] locates when only the ELF header is in
/// memory: `read_at(offset, dst)` fetches `dst.len()` bytes from file offset
/// `offset` and returns the bytes copied, or `None` on an I/O error.
///
/// Reads the section header table one header at a time, the section name
/// string table (at most [`MAX_STREAMING_STRTAB`] bytes), and the one note
/// section, into `buf`; a note section larger than `buf` is refused. Returns
/// the descriptor's byte range within `buf`, or `None` as [`find_note`] does,
/// and also when a read fails, comes back short, or reaches past `file_size`;
/// no read follows the first that fails or comes back short.
#[expect(
    clippy::large_stack_frames,
    reason = "the section-name table buffer `strtab_buf` (`MAX_STREAMING_STRTAB`, 4 KiB); on its \
              caller's stack, 32 KiB at the smallest (a std service's main thread)"
)]
pub fn find_note_streaming<F>(
    ehdr: &Elf64Ehdr,
    file_size: u64,
    section: &str,
    owner: &[u8],
    ntype: u32,
    buf: &mut [u8],
    read_at: F,
) -> Option<core::ops::Range<usize>>
where
    F: FnMut(u64, &mut [u8]) -> Option<usize>,
{
    let mut strtab_buf = [0u8; MAX_STREAMING_STRTAB];
    note_streaming(
        ehdr,
        file_size,
        section,
        owner,
        ntype,
        buf,
        &mut strtab_buf,
        read_at,
    )
}

/// [`find_note_streaming`] reading the section-name table into `strtab_buf`,
/// a larger table refused. The buffer is a parameter so a proof runs the
/// locator with a table small enough to verify; every caller outside the
/// proofs goes through [`find_note_streaming`], which owns the buffer.
#[expect(
    clippy::too_many_arguments,
    reason = "find_note_streaming's seven and the section-name table buffer it owns"
)]
pub(crate) fn note_streaming<F>(
    ehdr: &Elf64Ehdr,
    file_size: u64,
    section: &str,
    owner: &[u8],
    ntype: u32,
    buf: &mut [u8],
    strtab_buf: &mut [u8],
    mut read_at: F,
) -> Option<core::ops::Range<usize>>
where
    F: FnMut(u64, &mut [u8]) -> Option<usize>,
{
    let shoff = ehdr.e_shoff;
    let shnum = ehdr.e_shnum as usize;
    let shentsize = ehdr.e_shentsize as usize;
    if shoff == 0 || shnum == 0 || shentsize < size_of::<Elf64Shdr>()
    {
        return None;
    }
    let table_size = (shnum as u64).checked_mul(shentsize as u64)?;
    let table_end = shoff.checked_add(table_size)?;
    if table_end > file_size
    {
        return None;
    }
    let strtab_idx = ehdr.e_shstrndx as usize;
    if strtab_idx >= shnum
    {
        return None;
    }

    let strtab_shdr = read_shdr_streaming(shoff, shentsize, strtab_idx, &mut read_at)?;
    let strtab_size = usize::try_from(strtab_shdr.sh_size).ok()?;
    if strtab_size == 0
    {
        return None;
    }
    let strtab_bytes = strtab_buf.get_mut(..strtab_size)?;
    read_exact_at(strtab_shdr.sh_offset, strtab_bytes, file_size, &mut read_at)?;

    for i in 0..shnum
    {
        // A failed header read ends the search: each read can cost the
        // caller a bounded wait on its file server, so none follows it.
        let shdr = read_shdr_streaming(shoff, shentsize, i, &mut read_at)?;
        if !is_note_section(&shdr, strtab_bytes, section)
        {
            continue;
        }
        let size = usize::try_from(shdr.sh_size).ok()?;
        if size == 0
        {
            return None;
        }
        // `None` for a note section larger than `buf`.
        let notes = buf.get_mut(..size)?;
        read_exact_at(shdr.sh_offset, notes, file_size, &mut read_at)?;
        return note_desc(notes, owner, ntype);
    }
    None
}

/// Locate the `.note.seraph.stack` note in a fully-mapped ELF image and
/// return the declared page count ([`find_note`]).
///
/// Returns `None` when the binary has no note, or when the note is
/// malformed (a descriptor other than the eight bytes of
/// `process_abi::StackNoteDesc`). Loaders treat `None` as "use default."
///
/// `ehdr` must come from a successful [`validate`] or [`validate_executable`]
/// on `data`.
#[must_use]
pub fn parse_stack_note(ehdr: &Elf64Ehdr, data: &[u8]) -> Option<u32>
{
    let desc = find_note(
        ehdr,
        data,
        process_abi::SERAPH_STACK_NOTE_SECTION,
        process_abi::SERAPH_NOTE_OWNER,
        process_abi::NT_SERAPH_STACK,
    )?;
    stack_pages_of(desc)
}

/// The page count of a stack note's descriptor, `process_abi::StackNoteDesc`:
/// eight bytes, the count in the first four.
fn stack_pages_of(desc: &[u8]) -> Option<u32>
{
    if desc.len() != size_of::<process_abi::StackNoteDesc>()
    {
        return None;
    }
    Fields(desc).u32()
}

/// Why a binary's release note does not admit it to a create
/// ([`check_release`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseRefusal
{
    /// The binary has no note of type `process_abi::NT_SERAPH_RELEASE` and
    /// owner `seraph` in a `.note.seraph.release` section.
    NoNote,
    /// The note's descriptor does not decode ([`release_of`]).
    Malformed,
    /// The note declares this release, newer than the newest served.
    Newer(Release),
    /// The note declares this release, older than the oldest served.
    Older(Release),
}

impl core::fmt::Display for ReleaseRefusal
{
    /// The cause, with the declared release when the note has one.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result
    {
        match self
        {
            Self::NoNote => f.write_str("no release note"),
            Self::Malformed => f.write_str("a release note that does not decode"),
            Self::Newer(release) => write!(f, "release {release}, newer than served"),
            Self::Older(release) => write!(f, "release {release}, older than served"),
        }
    }
}

/// The release the `.note.seraph.release` note of a fully-mapped ELF image
/// declares, when the image serves it: from `process_abi::MIN_SERVED_RELEASE`
/// to `process_abi::RELEASE`, the release of the build that runs this check
/// (docs/conventions.md § ABI / wire-protocol versions).
///
/// Locates the note's first record with [`find_note`], decodes its
/// descriptor with [`release_of`], and judges the release with [`served`].
/// `ehdr` must come from a successful [`validate`] or
/// [`validate_executable`] on `data`. Reads byte-wise and does not
/// allocate.
///
/// # Errors
/// [`ReleaseRefusal::NoNote`] when the image has no such note (no section
/// headers, no such section, no such record, or one that lies outside
/// `data`), [`ReleaseRefusal::Malformed`] when its descriptor does not
/// decode, and [`ReleaseRefusal::Newer`] or [`ReleaseRefusal::Older`] when
/// the release lies outside the served ones.
pub fn check_release(ehdr: &Elf64Ehdr, data: &[u8]) -> Result<Release, ReleaseRefusal>
{
    let desc = find_note(
        ehdr,
        data,
        process_abi::SERAPH_RELEASE_NOTE_SECTION,
        process_abi::SERAPH_NOTE_OWNER,
        process_abi::NT_SERAPH_RELEASE,
    )
    .ok_or(ReleaseRefusal::NoNote)?;
    let release = release_of(desc).ok_or(ReleaseRefusal::Malformed)?;
    served(
        release,
        process_abi::MIN_SERVED_RELEASE,
        process_abi::RELEASE,
    )
}

/// The release a release note's descriptor declares: `major`, `minor` and
/// `patch`, each a little-endian `u32`, in exactly
/// `process_abi::RELEASE_NOTE_DESC_BYTES` bytes. `None` for a descriptor of
/// any other length.
#[must_use]
pub fn release_of(desc: &[u8]) -> Option<Release>
{
    let desc: &[u8; process_abi::RELEASE_NOTE_DESC_BYTES] = desc.try_into().ok()?;
    let mut fields = Fields(desc);
    Some(Release {
        major: fields.u32()?,
        minor: fields.u32()?,
        patch: fields.u32()?,
    })
}

/// `release` when it lies from `oldest` to `newest` in release order
/// (`process_abi::Release::precedes`), both included.
///
/// # Errors
/// [`ReleaseRefusal::Newer`] when `release` comes after `newest`, and
/// [`ReleaseRefusal::Older`] when it comes before `oldest`.
pub const fn served(
    release: Release,
    oldest: Release,
    newest: Release,
) -> Result<Release, ReleaseRefusal>
{
    if newest.precedes(release)
    {
        Err(ReleaseRefusal::Newer(release))
    }
    else if release.precedes(oldest)
    {
        Err(ReleaseRefusal::Older(release))
    }
    else
    {
        Ok(release)
    }
}

/// Upper bound on the section name string table size accepted by the
/// streaming locator. In-tree binaries land well under 4 KiB; the cap
/// keeps the on-stack buffer fixed without heap allocation. The table holds
/// only section names, a fixed set the linker emits, so program size does
/// not grow it.
pub const MAX_STREAMING_STRTAB: usize = 4096;

/// The byte range of the descriptor of the note of type `ntype` owned by
/// `owner` among the note records of `notes`, each a header, its name padded
/// to four bytes, and its descriptor padded to four bytes. `None` when no
/// record matches, or a record's name or descriptor runs past `notes` (the
/// walk stops there, as nothing after it can be located).
fn note_desc(notes: &[u8], owner: &[u8], ntype: u32) -> Option<core::ops::Range<usize>>
{
    let mut at = 0usize;
    loop
    {
        match note_step(notes, at, owner, ntype)?
        {
            NoteStep::Found(desc) => return Some(desc),
            NoteStep::Next(next) => at = next,
        }
    }
}

/// What [`note_desc`] makes of the record at one offset.
#[cfg_attr(any(test, kani, fuzzing), derive(Debug, PartialEq, Eq))]
enum NoteStep
{
    /// The record is the note: its descriptor's byte range.
    Found(core::ops::Range<usize>),
    /// The record is another: the offset of the next.
    Next(usize),
}

/// The step of [`note_desc`] at offset `at` of `notes`: the record there,
/// judged as `note_desc` documents; `None` when no whole header starts there,
/// or its name or descriptor runs past `notes` or overflows, which ends the
/// walk.
fn note_step(notes: &[u8], at: usize, owner: &[u8], ntype: u32) -> Option<NoteStep>
{
    let record = notes.get(at..).filter(|r| r.len() >= NOTE_HEADER_BYTES)?;
    let mut header = Fields(record);
    let namesz = header.u32()? as usize;
    let descsz = header.u32()? as usize;
    let ty = header.u32()?;
    let name_start = at.checked_add(NOTE_HEADER_BYTES)?;
    let name_end = name_start.checked_add(namesz)?;
    let desc_start = name_start.checked_add(align4(namesz)?)?;
    let desc_end = desc_start.checked_add(descsz)?;
    if desc_end > notes.len()
    {
        return None;
    }
    // The name is the owner and its NUL.
    let named = notes.get(name_start..name_end).and_then(<[u8]>::split_last) == Some((&0, owner));
    if named && ty == ntype
    {
        return Some(NoteStep::Found(desc_start..desc_end));
    }
    Some(NoteStep::Next(align4(desc_end)?))
}

/// `n` rounded up to the 4-byte alignment of a note's fields; `None` on
/// overflow.
fn align4(n: usize) -> Option<usize>
{
    Some(n.checked_add(3)? & !3)
}

/// The `size` bytes of `data` from `offset`, or `None` when they overflow or
/// run past its end.
fn slice_at(data: &[u8], offset: u64, size: u64) -> Option<&[u8]>
{
    let start = usize::try_from(offset).ok()?;
    let end = start.checked_add(usize::try_from(size).ok()?)?;
    data.get(start..end)
}

/// Fill `dst` from file offset `offset` through `read_at`; `None` when the
/// span reaches past `file_size`, or the read fails or comes back short.
fn read_exact_at<F>(offset: u64, dst: &mut [u8], file_size: u64, read_at: &mut F) -> Option<()>
where
    F: FnMut(u64, &mut [u8]) -> Option<usize>,
{
    if offset.checked_add(dst.len() as u64)? > file_size
    {
        return None;
    }
    let got = read_at(offset, dst)?;
    (got >= dst.len()).then_some(())
}

fn read_shdr(data: &[u8], shoff: usize, shentsize: usize, idx: usize) -> Option<Elf64Shdr>
{
    let offset = shoff.checked_add(idx.checked_mul(shentsize)?)?;
    let end = offset.checked_add(size_of::<Elf64Shdr>())?;
    // `decode_shdr` reads fields byte-wise, so `data` needs no alignment.
    decode_shdr(data.get(offset..end)?)
}

fn read_shdr_streaming<F>(
    shoff: u64,
    shentsize: usize,
    idx: usize,
    read_at: &mut F,
) -> Option<Elf64Shdr>
where
    F: FnMut(u64, &mut [u8]) -> Option<usize>,
{
    let offset = shoff.checked_add((idx as u64).checked_mul(shentsize as u64)?)?;
    let mut buf = [0u8; size_of::<Elf64Shdr>()];
    let got = read_at(offset, &mut buf)?;
    if got < buf.len()
    {
        return None;
    }
    decode_shdr(&buf)
}

/// Decode a section header from the front of `bytes`; `None` when `bytes`
/// is shorter than one.
fn decode_shdr(bytes: &[u8]) -> Option<Elf64Shdr>
{
    let mut b = Fields(bytes);
    // Struct fields are evaluated in the order written, the header's order.
    Some(Elf64Shdr {
        sh_name: b.u32()?,
        sh_type: b.u32()?,
        sh_flags: b.u64()?,
        sh_addr: b.u64()?,
        sh_offset: b.u64()?,
        sh_size: b.u64()?,
        sh_link: b.u32()?,
        sh_info: b.u32()?,
        sh_addralign: b.u64()?,
        sh_entsize: b.u64()?,
    })
}

/// Little-endian fields read in order from the front of a byte slice, each
/// `None` once the slice is shorter than the field.
struct Fields<'a>(&'a [u8]);

impl Fields<'_>
{
    /// The next `N` bytes.
    fn bytes<const N: usize>(&mut self) -> Option<[u8; N]>
    {
        let (field, rest) = self.0.split_first_chunk::<N>()?;
        self.0 = rest;
        Some(*field)
    }

    fn u16(&mut self) -> Option<u16>
    {
        self.bytes().map(u16::from_le_bytes)
    }

    fn u32(&mut self) -> Option<u32>
    {
        self.bytes().map(u32::from_le_bytes)
    }

    fn u64(&mut self) -> Option<u64>
    {
        self.bytes().map(u64::from_le_bytes)
    }

    fn i64(&mut self) -> Option<i64>
    {
        self.bytes().map(i64::from_le_bytes)
    }
}

/// The step of the note locators' section walk at one section header: whether
/// it is `SHT_NOTE` and named `section` in the section name table `strtab`.
fn is_note_section(shdr: &Elf64Shdr, strtab: &[u8], section: &str) -> bool
{
    shdr.sh_type == SHT_NOTE && section_name_eq(strtab, shdr.sh_name as usize, section)
}

/// Whether the NUL-terminated name at `offset` in `strtab` is `expected`.
fn section_name_eq(strtab: &[u8], offset: usize, expected: &str) -> bool
{
    strtab
        .get(offset..)
        .and_then(|name| name.strip_prefix(expected.as_bytes()))
        .and_then(<[u8]>::first)
        == Some(&0)
}

// ── Load span ────────────────────────────────────────────────────────────────

/// Compute the link-VA span of all `PT_LOAD` segments: the pair
/// `(min_vaddr, max_vaddr_end)` where `max_vaddr_end` is the largest
/// `p_vaddr + p_memsz`.
///
/// Needs only the program header table, which [`validate`] /
/// [`validate_executable`] confirmed lies within `data` — so the ELF header
/// page suffices; full file data is not required. Zero-`memsz` segments are
/// ignored. For `ET_DYN` images the span is bias-relative: callers add the
/// load bias and validate placement (e.g. via
/// `process_layout::validate_image_placement`).
///
/// # Errors
///
/// - [`ElfError::NoSegments`] if the image has no `PT_LOAD` segment.
/// - [`ElfError::PhdrTableOverflow`] if a program header lies outside `data`.
/// - [`ElfError::SegmentOverflow`] if a segment's `p_vaddr + p_memsz`
///   overflows.
pub fn load_span(ehdr: &Elf64Ehdr, data: &[u8]) -> Result<(u64, u64), ElfError>
{
    let mut span = None;
    for i in 0..ehdr.e_phnum as usize
    {
        span = span_step(span, &read_phdr(data, ehdr, i)?)?;
    }
    span.ok_or(ElfError::NoSegments)
}

/// The step of [`load_span`] at one program header: the span `(min_vaddr,
/// max_vaddr_end)` of the headers before it (`None` before the first
/// counted one) widened to a `PT_LOAD` header of nonzero `p_memsz`, and left
/// as it is for any other header.
///
/// # Errors
///
/// [`ElfError::SegmentOverflow`] if a counted header's `p_vaddr + p_memsz`
/// overflows.
fn span_step(span: Option<(u64, u64)>, phdr: &Elf64Phdr) -> Result<Option<(u64, u64)>, ElfError>
{
    if phdr.p_type != PT_LOAD || phdr.p_memsz == 0
    {
        return Ok(span);
    }
    let end = phdr
        .p_vaddr
        .checked_add(phdr.p_memsz)
        .ok_or(ElfError::SegmentOverflow)?;
    Ok(Some(match span
    {
        Some((min_vaddr, max_end)) => (min_vaddr.min(phdr.p_vaddr), max_end.max(end)),
        None => (phdr.p_vaddr, end),
    }))
}

/// Return the `PT_GNU_RELRO` span `(vaddr, memsz)`, or `Ok(None)` when the
/// image has no RELRO region.
///
/// The span marks data that must become read-only once relocations are
/// applied (GOT, `.data.rel.ro`, the in-image TLS template). Loaders map the
/// fully-covered pages of a writable segment read-only; link VAs — `ET_DYN`
/// callers add the load bias. Needs only the program header table, so the
/// ELF header page suffices (like [`load_span`]).
///
/// # Errors
///
/// [`ElfError::PhdrTableOverflow`] if a program header lies outside `data`
/// (`ehdr` paired with data it was not validated against).
pub fn relro_span(ehdr: &Elf64Ehdr, data: &[u8]) -> Result<Option<(u64, u64)>, ElfError>
{
    for i in 0..ehdr.e_phnum as usize
    {
        if let Some(span) = relro_of(&read_phdr(data, ehdr, i)?)
        {
            return Ok(Some(span));
        }
    }
    Ok(None)
}

/// The step of [`relro_span`] at one program header: its `(p_vaddr,
/// p_memsz)` when it is `PT_GNU_RELRO` of nonzero `p_memsz`, else `None`.
fn relro_of(phdr: &Elf64Phdr) -> Option<(u64, u64)>
{
    (phdr.p_type == PT_GNU_RELRO && phdr.p_memsz > 0).then_some((phdr.p_vaddr, phdr.p_memsz))
}

// ── PT_DYNAMIC / RELATIVE relocations ────────────────────────────────────────

/// Location of an image's `.rela.dyn` relocation table.
///
/// Returned by [`rela_table`]. The caller reads
/// `size` bytes at `file_offset` (whole or in chunks that are multiples of
/// [`RELA_ENTRY_SIZE`]) and feeds them to [`relative_relocs`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelaTable
{
    /// Link VA of the first `Elf64_Rela` record (`DT_RELA`).
    pub vaddr: u64,
    /// File offset of the table bytes within the ELF image, resolved through
    /// the `PT_LOAD` segment whose file data contains the table.
    pub file_offset: u64,
    /// Table size in bytes (`DT_RELASZ`); a multiple of [`RELA_ENTRY_SIZE`],
    /// inside the file.
    pub size: u64,
}

/// One decoded `Elf64_Rela` record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rela
{
    /// Link VA of the 8-byte relocation target (`r_offset`); for `ET_DYN`
    /// images the loader adds the load bias to locate the target.
    pub offset: u64,
    /// Relocation type (low 32 bits of `r_info`).
    pub rtype: u32,
    /// Constant addend (`r_addend`); a `RELATIVE` relocation writes
    /// `bias + addend`.
    pub addend: i64,
}

/// Map an ELF machine to its `RELATIVE` relocation type, or `None` for
/// machines this crate does not support.
#[must_use]
pub const fn relative_reloc_type(machine: u16) -> Option<u32>
{
    match machine
    {
        EM_X86_64 => Some(R_X86_64_RELATIVE),
        EM_RISCV => Some(R_RISCV_RELATIVE),
        _ => None,
    }
}

/// Decode one `Elf64_Rela` record from its 24 raw bytes.
#[must_use]
pub fn decode_rela(bytes: &[u8; RELA_ENTRY_SIZE]) -> Rela
{
    decode_rela_record(bytes).0
}

/// Decode one `Elf64_Rela` record and the symbol index of its `r_info` (the
/// high half). The ranges are constant and within the record, so each
/// conversion succeeds.
fn decode_rela_record(bytes: &[u8; RELA_ENTRY_SIZE]) -> (Rela, u32)
{
    let rela = Rela {
        offset: u64::from_le_bytes(bytes[0..8].try_into().unwrap_or([0; 8])),
        rtype: u32::from_le_bytes(bytes[8..12].try_into().unwrap_or([0; 4])),
        addend: i64::from_le_bytes(bytes[16..24].try_into().unwrap_or([0; 8])),
    };
    let sym = u32::from_le_bytes(bytes[12..16].try_into().unwrap_or([0; 4]));
    (rela, sym)
}

/// Tags gathered from one walk of a `PT_DYNAMIC` segment.
#[derive(Default)]
struct DynamicSummary
{
    rela: Option<u64>,
    relasz: Option<u64>,
    relaent: Option<u64>,
    pltrelsz: u64,
    jmprel: bool,
    rel: bool,
    relr: bool,
}

/// Walk `Elf64_Dyn` entries until `DT_NULL` or the end of the segment.
fn parse_dynamic(dyn_bytes: &[u8]) -> DynamicSummary
{
    let mut summary = DynamicSummary::default();
    for entry in dyn_bytes.as_chunks::<DYN_ENTRY_SIZE>().0
    {
        if !dynamic_step(&mut summary, entry)
        {
            break;
        }
    }
    summary
}

/// The step of [`parse_dynamic`] at one `Elf64_Dyn` entry: records its value
/// under the tag it names in `summary`, a later tag replacing an earlier one;
/// `false` at `DT_NULL`, which ends the walk.
fn dynamic_step(summary: &mut DynamicSummary, entry: &[u8; DYN_ENTRY_SIZE]) -> bool
{
    let mut b = Fields(entry.as_slice());
    let (Some(tag), Some(val)) = (b.i64(), b.u64())
    else
    {
        return false;
    };
    match tag
    {
        DT_NULL => return false,
        DT_RELA => summary.rela = Some(val),
        DT_RELASZ => summary.relasz = Some(val),
        DT_RELAENT => summary.relaent = Some(val),
        DT_PLTRELSZ => summary.pltrelsz = val,
        DT_JMPREL => summary.jmprel = true,
        DT_REL => summary.rel = true,
        DT_RELR | DT_RELRSZ => summary.relr = true,
        _ =>
        {}
    }
    true
}

/// Validate the gathered dynamic tags and resolve the table's file offset
/// through the containing `PT_LOAD` segment.
fn resolve_rela_table(
    summary: &DynamicSummary,
    ehdr: &Elf64Ehdr,
    phdr_data: &[u8],
    file_size: u64,
) -> Result<Option<RelaTable>, ElfError>
{
    let Some(request) = rela_request(summary)?
    else
    {
        return Ok(None);
    };
    for i in 0..ehdr.e_phnum as usize
    {
        if let Some(table) = rela_in_load(&read_phdr(phdr_data, ehdr, i)?, &request, file_size)
        {
            return table.map(Some);
        }
    }
    Err(ElfError::MalformedDynamic)
}

/// The table the gathered dynamic tags ask for, before it is resolved: its
/// link VA, its size and the end of its link-VA range; `None` for no table
/// or an empty one.
///
/// # Errors
///
/// - [`ElfError::UnsupportedRelocation`] for a format the loaders do not
///   apply (`DT_REL`, `DT_RELR`, active `DT_JMPREL`).
/// - [`ElfError::MalformedDynamic`] for a missing counterpart tag, a
///   `DT_RELAENT` other than [`RELA_ENTRY_SIZE`], a size not a multiple of
///   it, or a range that overflows.
fn rela_request(summary: &DynamicSummary) -> Result<Option<RelaRequest>, ElfError>
{
    // A table format the loaders cannot apply must reject the image, not be
    // silently skipped: an unrelocated PIE is corrupt, not degraded.
    if summary.rel || summary.relr || (summary.jmprel && summary.pltrelsz != 0)
    {
        return Err(ElfError::UnsupportedRelocation);
    }
    let (vaddr, size) = match (summary.rela, summary.relasz)
    {
        (None, None | Some(0)) | (Some(_), Some(0)) => return Ok(None),
        (Some(vaddr), Some(size)) => (vaddr, size),
        (None, Some(_)) | (Some(_), None) => return Err(ElfError::MalformedDynamic),
    };
    if summary.relaent != Some(RELA_ENTRY_SIZE as u64)
        || !size.is_multiple_of(RELA_ENTRY_SIZE as u64)
    {
        return Err(ElfError::MalformedDynamic);
    }
    let table_end = vaddr.checked_add(size).ok_or(ElfError::MalformedDynamic)?;
    Ok(Some(RelaRequest {
        vaddr,
        size,
        table_end,
    }))
}

/// A relocation table the dynamic tags ask for: its link VA, its size, and
/// `vaddr + size`.
struct RelaRequest
{
    vaddr: u64,
    size: u64,
    table_end: u64,
}

/// The step of [`resolve_rela_table`] at one program header: `None` when it
/// is not a `PT_LOAD` header whose file data backs the whole of `request`;
/// for one that does, the table at its file offset.
///
/// # Errors
///
/// [`ElfError::MalformedDynamic`] if a `PT_LOAD` header's `p_vaddr +
/// p_filesz` overflows, or the table's file range overflows or passes
/// `file_size`.
fn rela_in_load(
    phdr: &Elf64Phdr,
    request: &RelaRequest,
    file_size: u64,
) -> Option<Result<RelaTable, ElfError>>
{
    if phdr.p_type != PT_LOAD
    {
        return None;
    }
    let Some(seg_file_end) = phdr.p_vaddr.checked_add(phdr.p_filesz)
    else
    {
        return Some(Err(ElfError::MalformedDynamic));
    };
    if request.vaddr < phdr.p_vaddr || request.table_end > seg_file_end
    {
        return None;
    }
    let file_offset = request
        .vaddr
        .checked_sub(phdr.p_vaddr)
        .and_then(|into| phdr.p_offset.checked_add(into));
    let file_end = file_offset.and_then(|start| start.checked_add(request.size));
    Some(match (file_offset, file_end)
    {
        (Some(file_offset), Some(file_end)) if file_end <= file_size => Ok(RelaTable {
            vaddr: request.vaddr,
            file_offset,
            size: request.size,
        }),
        _ => Err(ElfError::MalformedDynamic),
    })
}

/// Locate the `PT_DYNAMIC` program header; returns `(p_offset, p_filesz)`,
/// or `None` when the image has none.
///
/// # Errors
///
/// [`ElfError::PhdrTableOverflow`] if a program header lies outside
/// `phdr_data`.
fn find_dynamic_phdr(ehdr: &Elf64Ehdr, phdr_data: &[u8]) -> Result<Option<(u64, u64)>, ElfError>
{
    for i in 0..ehdr.e_phnum as usize
    {
        if let Some(segment) = dynamic_of(&read_phdr(phdr_data, ehdr, i)?)
        {
            return Ok(Some(segment));
        }
    }
    Ok(None)
}

/// The step of [`find_dynamic_phdr`] at one program header: its `(p_offset,
/// p_filesz)` when it is `PT_DYNAMIC`, else `None`.
fn dynamic_of(phdr: &Elf64Phdr) -> Option<(u64, u64)>
{
    (phdr.p_type == PT_DYNAMIC).then_some((phdr.p_offset, phdr.p_filesz))
}

/// Locate the `.rela.dyn` table of a fully-mapped, validated ELF image.
///
/// Walks the `PT_DYNAMIC` segment for `DT_RELA`/`DT_RELASZ`/`DT_RELAENT`
/// and resolves the table's file offset through the `PT_LOAD` segment
/// containing it. Returns `Ok(None)` when the image has no `PT_DYNAMIC`
/// segment or an empty relocation table (an `ET_EXEC` image, or a PIE with
/// no relocations).
///
/// # Errors
///
/// - [`ElfError::UnsupportedRelocation`] if the dynamic section describes
///   `DT_REL`, `DT_RELR`, or active `DT_JMPREL` relocations — formats the
///   loaders do not apply.
/// - [`ElfError::PhdrTableOverflow`] if a program header lies outside `data`.
/// - [`ElfError::MalformedDynamic`] for structural failures: `PT_DYNAMIC`
///   out of file bounds, a missing counterpart tag, `DT_RELAENT` ≠
///   [`RELA_ENTRY_SIZE`], `DT_RELASZ` not a multiple of it, or a table not
///   fully backed by one `PT_LOAD` segment's file data.
pub fn rela_table(ehdr: &Elf64Ehdr, data: &[u8]) -> Result<Option<RelaTable>, ElfError>
{
    let Some((offset, filesz)) = find_dynamic_phdr(ehdr, data)?
    else
    {
        return Ok(None);
    };
    let end = offset
        .checked_add(filesz)
        .ok_or(ElfError::MalformedDynamic)?;
    let dyn_bytes = data
        .get(offset as usize..end as usize)
        .ok_or(ElfError::MalformedDynamic)?;
    let summary = parse_dynamic(dyn_bytes);
    resolve_rela_table(&summary, ehdr, data, data.len() as u64)
}

/// Iterator over the `RELATIVE` relocations of a raw `.rela.dyn` table.
///
/// Created by [`relative_relocs`]. Yields one [`Rela`] per record; a record
/// of any other relocation type (or with a nonzero symbol index) yields
/// `Err(`[`ElfError::UnsupportedRelocation`]`)`.
pub struct RelativeRelocIter<'a>
{
    /// The records not yet yielded.
    table: &'a [u8],
    expected_rtype: u32,
}

impl Iterator for RelativeRelocIter<'_>
{
    type Item = Result<Rela, ElfError>;

    fn next(&mut self) -> Option<Self::Item>
    {
        let (bytes, rest) = self.table.split_first_chunk::<RELA_ENTRY_SIZE>()?;
        self.table = rest;
        Some(relative_of(bytes, self.expected_rtype))
    }
}

/// The step of [`RelativeRelocIter`] at one record: its decode when it is of
/// type `expected_rtype` and names no symbol, else
/// `Err(`[`ElfError::UnsupportedRelocation`]`)`.
fn relative_of(bytes: &[u8; RELA_ENTRY_SIZE], expected_rtype: u32) -> Result<Rela, ElfError>
{
    let (rela, sym) = decode_rela_record(bytes);
    // r_info's high half is the symbol index; RELATIVE records must not
    // reference a symbol.
    if rela.rtype != expected_rtype || sym != 0
    {
        return Err(ElfError::UnsupportedRelocation);
    }
    Ok(rela)
}

/// Iterate the `RELATIVE` relocations in a raw relocation table.
///
/// `table` holds `.rela.dyn` bytes located by [`rela_table`] — the whole
/// table, or one chunk at a time as long as chunk boundaries are multiples of
/// [`RELA_ENTRY_SIZE`].
///
/// # Errors
///
/// - [`ElfError::UnsupportedRelocation`] if `machine` has no `RELATIVE`
///   mapping ([`relative_reloc_type`]).
/// - [`ElfError::MalformedDynamic`] if `table` is not a whole number of
///   records.
pub fn relative_relocs(table: &[u8], machine: u16) -> Result<RelativeRelocIter<'_>, ElfError>
{
    let expected_rtype = relative_reloc_type(machine).ok_or(ElfError::UnsupportedRelocation)?;
    if !table.len().is_multiple_of(RELA_ENTRY_SIZE)
    {
        return Err(ElfError::MalformedDynamic);
    }
    Ok(RelativeRelocIter {
        table,
        expected_rtype,
    })
}

/// Whether a relocation's whole 8-byte target lies inside the link-VA span
/// `[span_min, span_end)`.
#[must_use]
pub fn reloc_target_in_span(rela: &Rela, span_min: u64, span_end: u64) -> bool
{
    rela.offset >= span_min
        && rela
            .offset
            .checked_add(8)
            .is_some_and(|end| end <= span_end)
}

/// Validate a whole in-memory `.rela.dyn` table: every record must decode as
/// the machine's `RELATIVE` type and target 8 bytes inside the image's
/// link-VA load span. Returns the record count for the caller's
/// applied-count invariant.
///
/// # Errors
///
/// - [`ElfError::UnsupportedRelocation`] / [`ElfError::MalformedDynamic`]
///   as [`relative_relocs`].
/// - [`ElfError::RelocOutOfBounds`] if a target lies outside
///   `[span_min, span_end)`.
pub fn validate_relative_relocs(
    table: &[u8],
    machine: u16,
    span_min: u64,
    span_end: u64,
) -> Result<u64, ElfError>
{
    let mut count = 0u64;
    for record in relative_relocs(table, machine)?
    {
        let rela = record?;
        if !reloc_target_in_span(&rela, span_min, span_end)
        {
            return Err(ElfError::RelocOutOfBounds);
        }
        // At most one per record of `table`, so the count cannot wrap.
        count = count.saturating_add(1);
    }
    Ok(count)
}

/// Apply every `RELATIVE` relocation in an in-memory table whose 8-byte
/// target lies within `[span_vaddr, span_vaddr + span.len())`; records
/// outside the span are skipped. Returns the number applied.
///
/// Records should have been pre-validated by [`validate_relative_relocs`];
/// a record that is not the machine's `RELATIVE` type, or names a symbol, is
/// skipped and not counted, and the caller's applied-count check (sum over
/// all spans == validated count) then rejects the image.
pub fn apply_relative_relocs(
    table: &[u8],
    machine: u16,
    bias: u64,
    span_vaddr: u64,
    span: &mut [u8],
) -> u64
{
    let Ok(iter) = relative_relocs(table, machine)
    else
    {
        return 0;
    };
    let Some(span_end) = span_vaddr.checked_add(span.len() as u64)
    else
    {
        return 0;
    };
    let mut applied = 0u64;
    for rela in iter.flatten()
    {
        if apply_one(&rela, bias, span_vaddr, span_end, span)
        {
            // At most one per record of `table`, so the count cannot wrap.
            applied = applied.saturating_add(1);
        }
    }
    applied
}

/// The step of [`apply_relative_relocs`] at one record: writes `bias +
/// r_addend`, little-endian, at its 8-byte target when the target lies in
/// `span`, the bytes of link VAs `[span_vaddr, span_end)`, and whether it
/// wrote.
fn apply_one(rela: &Rela, bias: u64, span_vaddr: u64, span_end: u64, span: &mut [u8]) -> bool
{
    let Some(target_end) = rela.offset.checked_add(8)
    else
    {
        return false;
    };
    if rela.offset < span_vaddr || target_end > span_end
    {
        return false;
    }
    // `rela.offset >= span_vaddr` here, so the difference is exact, and the
    // whole target lies in `span`, so the lookup succeeds.
    let pos = rela.offset.saturating_sub(span_vaddr) as usize;
    let Some(target) = span.get_mut(pos..).and_then(<[u8]>::first_chunk_mut::<8>)
    else
    {
        return false;
    };
    let value = bias.wrapping_add(rela.addend.cast_unsigned());
    *target = value.to_le_bytes();
    true
}

// ── Load plan ────────────────────────────────────────────────────────────────

/// What a loader reads of an executable image before it places it: every
/// parse a load runs on the image, at link addresses (an `ET_DYN` image's
/// before its bias), each of which accepted the image ([`plan`]).
#[derive(Debug, Clone, Copy)]
pub struct Plan<'a>
{
    /// The header, decoded ([`validate_executable`]).
    pub ehdr: Elf64Ehdr,
    /// Its object-file type.
    pub kind: ElfKind,
    /// The entry point ([`entry_point`]).
    pub entry: u64,
    /// The `[min_vaddr, max_vaddr_end)` of its `PT_LOAD` segments
    /// ([`load_span`]).
    pub span: (u64, u64),
    /// The bytes of an `ET_DYN` image's relocation table
    /// ([`rela_table`]), each record the machine's `RELATIVE` type whose
    /// target lies inside [`Self::span`] ([`validate_relative_relocs`]);
    /// `None` for an image with no table and for an `ET_EXEC` image, which is
    /// fully linked, so a vestigial table is not read.
    pub relocs: Option<&'a [u8]>,
    /// The number of records of [`Self::relocs`]; 0 without a table.
    pub reloc_count: u64,
    /// The `PT_GNU_RELRO` span `(vaddr, memsz)` ([`relro_span`]), inside
    /// [`Self::span`].
    pub relro: Option<(u64, u64)>,
    /// The stack note's page count, unchecked against any bound
    /// ([`parse_stack_note`]).
    pub stack_note: Option<u32>,
    /// The `PT_TLS` template ([`tls_segment`]), its `filesz` initialised
    /// bytes from `vaddr` inside [`Self::span`]; the zero-filled rest
    /// (`.tbss`, to `memsz`) is no part of the image and may reach past it.
    pub tls: Option<TlsSegment>,
}

/// Plan the load of the executable `data` holds for `expected_machine`:
/// validate its header, then read its load span, its relocation table and
/// each of its records, its RELRO span, its TLS template and its stack note,
/// check that every `PT_LOAD` segment lies in the file and that its file data
/// fits its memory image ([`load_segments`]), in that order, and that the TLS
/// template's initialised bytes and the RELRO span lie inside the load span
/// (`ranges_in_span`). A loader that loads only an image its plan accepted
/// reads no field of it that a parser here has not checked, so procmgr loads
/// every image through this one function, a verified image and an agent's alike
/// (services/procmgr/README.md).
///
/// # Errors
///
/// The first refusal among [`validate_executable`], [`load_span`],
/// [`rela_table`] (an `ET_DYN` image's), [`validate_relative_relocs`],
/// [`relro_span`], [`tls_segment`] and the segments of [`load_segments`];
/// [`ElfError::MalformedDynamic`] for a table outside the file, which
/// [`rela_table`] does not locate; [`ElfError::SegmentOverflow`] for a TLS
/// template or a RELRO span outside the load span ([`ranges_in_span`]).
pub fn plan(data: &[u8], expected_machine: u16) -> Result<Plan<'_>, ElfError>
{
    let (ehdr, kind) = validate_executable(data, expected_machine)?;
    let span = load_span(&ehdr, data)?;
    let table = match kind
    {
        ElfKind::Exec => None,
        ElfKind::Dyn => rela_table(&ehdr, data)?,
    };
    let relocs = table
        .map(|table| slice_at(data, table.file_offset, table.size))
        .map(|bytes| bytes.ok_or(ElfError::MalformedDynamic))
        .transpose()?;
    let reloc_count = match relocs
    {
        Some(bytes) => validate_relative_relocs(bytes, expected_machine, span.0, span.1)?,
        None => 0,
    };
    let relro = relro_span(&ehdr, data)?;
    let tls = tls_segment(&ehdr, data)?;
    if let Some(refused) = load_segments(&ehdr, data).find_map(Result::err)
    {
        return Err(refused);
    }
    ranges_in_span(span, relro, tls.as_ref())?;
    Ok(Plan {
        entry: entry_point(&ehdr),
        stack_note: parse_stack_note(&ehdr, data),
        ehdr,
        kind,
        span,
        relocs,
        reloc_count,
        relro,
        tls,
    })
}

/// The check [`plan`] makes of its parsers' results beyond theirs: the
/// RELRO span `relro` and the initialised bytes of the TLS template `tls`
/// (its `filesz` bytes from `vaddr`, all a loader reads of it from the
/// image) each lie inside the load span `(span_min, span_end)`, so a loader
/// that maps the span holds every address of them; the zero-filled rest of
/// the template is allocated per thread and is no part of the image. The
/// relocation records are held to the span by [`validate_relative_relocs`].
///
/// # Errors
///
/// [`ElfError::SegmentOverflow`] when either reaches outside the span, or
/// its end overflows.
fn ranges_in_span(
    (span_min, span_end): (u64, u64),
    relro: Option<(u64, u64)>,
    tls: Option<&TlsSegment>,
) -> Result<(), ElfError>
{
    let inside = |vaddr: u64, size: u64| {
        vaddr >= span_min && vaddr.checked_add(size).is_some_and(|end| end <= span_end)
    };
    let relro_inside = relro.is_none_or(|(vaddr, size)| inside(vaddr, size));
    let tls_inside = tls.is_none_or(|tls| inside(tls.vaddr, tls.filesz));
    if relro_inside && tls_inside
    {
        Ok(())
    }
    else
    {
        Err(ElfError::SegmentOverflow)
    }
}

/// Decode program header `idx` of `ehdr`'s table from `data`.
///
/// Byte decoding avoids any alignment requirement on `data`. The bounds are
/// checked here rather than trusted from validation, so a header paired with
/// data it was not validated against yields
/// [`ElfError::PhdrTableOverflow`] instead of an out-of-bounds read.
fn read_phdr(data: &[u8], ehdr: &Elf64Ehdr, idx: usize) -> Result<Elf64Phdr, ElfError>
{
    let base = usize::try_from(ehdr.e_phoff).map_err(|_| ElfError::PhdrTableOverflow)?;
    read_phdr_at(data, base, idx)
}

/// Decode the program header at index `idx` of a table at byte offset `base`
/// in `data`, bounds-checked; see [`read_phdr`].
fn read_phdr_at(data: &[u8], base: usize, idx: usize) -> Result<Elf64Phdr, ElfError>
{
    let offset = idx
        .checked_mul(size_of::<Elf64Phdr>())
        .and_then(|off| off.checked_add(base))
        .ok_or(ElfError::PhdrTableOverflow)?;
    let end = offset
        .checked_add(size_of::<Elf64Phdr>())
        .ok_or(ElfError::PhdrTableOverflow)?;
    data.get(offset..end)
        .and_then(decode_phdr)
        .ok_or(ElfError::PhdrTableOverflow)
}

/// Decode a program header from the front of `bytes`; `None` when `bytes`
/// is shorter than one.
fn decode_phdr(bytes: &[u8]) -> Option<Elf64Phdr>
{
    let mut b = Fields(bytes);
    // Struct fields are evaluated in the order written, the header's order.
    Some(Elf64Phdr {
        p_type: b.u32()?,
        p_flags: b.u32()?,
        p_offset: b.u64()?,
        p_vaddr: b.u64()?,
        p_paddr: b.u64()?,
        p_filesz: b.u64()?,
        p_memsz: b.u64()?,
        p_align: b.u64()?,
    })
}

#[cfg(test)]
mod tests
{
    use super::*;

    const MACHINE: u16 = EM_X86_64;
    /// Segment flag: read permission (tests only; the parser ignores it).
    const PF_R: u32 = 4;

    // Canonical hand-assembled image (all file offsets equal link VAs):
    //   0x000  ELF header (phoff = 64, phnum = 3)
    //   0x040  program headers (3 × 56 bytes)
    //   0x200  .rela.dyn (2 × 24 bytes)
    //   0x300  PT_DYNAMIC content
    //   0x400  end of file
    // LOAD0 R·X covers [0x000, 0x200); LOAD1 RW covers [0x200, 0x400) in the
    // file and extends to memsz 0x300 (0x100 of BSS).
    const RELA_OFF: u64 = 0x200;
    const DYN_OFF: u64 = 0x300;
    const FILE_SIZE: usize = 0x400;

    fn put(img: &mut [u8], off: usize, bytes: &[u8])
    {
        img[off..off + bytes.len()].copy_from_slice(bytes);
    }

    fn ehdr_bytes(e_type: u16, phnum: u16) -> [u8; 64]
    {
        let mut b = [0u8; 64];
        b[0] = ELFMAG0;
        b[1] = ELFMAG1;
        b[2] = ELFMAG2;
        b[3] = ELFMAG3;
        b[EI_CLASS] = ELFCLASS64;
        b[EI_DATA] = ELFDATA2LSB;
        b[EI_VERSION] = EV_CURRENT;
        put(&mut b, 16, &e_type.to_le_bytes());
        put(&mut b, 18, &MACHINE.to_le_bytes());
        put(&mut b, 20, &1u32.to_le_bytes()); // e_version
        put(&mut b, 24, &0x1000u64.to_le_bytes()); // e_entry
        put(&mut b, 32, &64u64.to_le_bytes()); // e_phoff
        put(&mut b, 52, &64u16.to_le_bytes()); // e_ehsize
        put(&mut b, 54, &56u16.to_le_bytes()); // e_phentsize
        put(&mut b, 56, &phnum.to_le_bytes()); // e_phnum
        b
    }

    fn phdr_bytes(
        p_type: u32,
        flags: u32,
        offset: u64,
        vaddr: u64,
        filesz: u64,
        memsz: u64,
    ) -> [u8; 56]
    {
        let mut b = [0u8; 56];
        put(&mut b, 0, &p_type.to_le_bytes());
        put(&mut b, 4, &flags.to_le_bytes());
        put(&mut b, 8, &offset.to_le_bytes());
        put(&mut b, 16, &vaddr.to_le_bytes());
        put(&mut b, 24, &vaddr.to_le_bytes()); // p_paddr mirrors p_vaddr
        put(&mut b, 32, &filesz.to_le_bytes());
        put(&mut b, 40, &memsz.to_le_bytes());
        put(&mut b, 48, &0x1000u64.to_le_bytes()); // p_align
        b
    }

    fn dyn_entry(tag: i64, val: u64) -> [u8; 16]
    {
        let mut b = [0u8; 16];
        put(&mut b, 0, &tag.to_le_bytes());
        put(&mut b, 8, &val.to_le_bytes());
        b
    }

    fn rela_record(offset: u64, rtype: u32, sym: u32, addend: i64) -> [u8; 24]
    {
        let mut b = [0u8; 24];
        put(&mut b, 0, &offset.to_le_bytes());
        put(&mut b, 8, &rtype.to_le_bytes());
        put(&mut b, 12, &sym.to_le_bytes());
        put(&mut b, 16, &addend.to_le_bytes());
        b
    }

    /// Assemble the canonical image with the given type and dynamic entries.
    fn build_image(e_type: u16, dyn_entries: &[[u8; 16]]) -> Vec<u8>
    {
        let mut img = vec![0u8; FILE_SIZE];
        put(&mut img, 0, &ehdr_bytes(e_type, 3));
        put(
            &mut img,
            64,
            &phdr_bytes(PT_LOAD, PF_R | PF_X, 0, 0, 0x200, 0x200),
        );
        put(
            &mut img,
            64 + 56,
            &phdr_bytes(PT_LOAD, PF_R | PF_W, 0x200, 0x200, 0x200, 0x300),
        );
        let dyn_size = (dyn_entries.len() * DYN_ENTRY_SIZE) as u64;
        put(
            &mut img,
            64 + 112,
            &phdr_bytes(
                PT_DYNAMIC,
                PF_R | PF_W,
                DYN_OFF,
                DYN_OFF,
                dyn_size,
                dyn_size,
            ),
        );
        put(
            &mut img,
            RELA_OFF as usize,
            &rela_record(0x250, R_X86_64_RELATIVE, 0, 0x180),
        );
        put(
            &mut img,
            RELA_OFF as usize + RELA_ENTRY_SIZE,
            &rela_record(0x260, R_X86_64_RELATIVE, 0, 0x1000),
        );
        for (i, entry) in dyn_entries.iter().enumerate()
        {
            put(&mut img, DYN_OFF as usize + i * DYN_ENTRY_SIZE, entry);
        }
        img
    }

    fn std_dynamic() -> Vec<[u8; 16]>
    {
        vec![
            dyn_entry(DT_RELA, RELA_OFF),
            dyn_entry(DT_RELASZ, 48),
            dyn_entry(DT_RELAENT, 24),
            dyn_entry(DT_NULL, 0),
        ]
    }

    fn valid_executable(img: &[u8]) -> (Elf64Ehdr, ElfKind)
    {
        match validate_executable(img, MACHINE)
        {
            Ok(v) => v,
            Err(e) => panic!("validate_executable failed: {e:?}"),
        }
    }

    fn rela_of(img: &[u8]) -> Result<Option<RelaTable>, ElfError>
    {
        let (ehdr, _) = valid_executable(img);
        rela_table(&ehdr, img)
    }

    #[test]
    fn detects_exec_kind()
    {
        let img = build_image(ET_EXEC, &std_dynamic());
        let (_, kind) = valid_executable(&img);
        assert_eq!(kind, ElfKind::Exec);
        assert!(
            validate(&img, MACHINE).is_ok(),
            "ET_EXEC must pass validate"
        );
    }

    #[test]
    fn detects_dyn_kind()
    {
        let img = build_image(ET_DYN, &std_dynamic());
        let (_, kind) = valid_executable(&img);
        assert_eq!(kind, ElfKind::Dyn);
        // `validate` accepts only ET_EXEC.
        assert_eq!(
            validate(&img, MACHINE).map(|_| ()),
            Err(ElfError::NotExecutable)
        );
    }

    #[test]
    fn rejects_other_types()
    {
        let img = build_image(1, &std_dynamic()); // ET_REL
        assert_eq!(
            validate_executable(&img, MACHINE).map(|(_, kind)| kind),
            Err(ElfError::NotExecutable)
        );
    }

    #[test]
    fn header_checks_apply()
    {
        let mut img = build_image(ET_DYN, &std_dynamic());
        img[1] = b'X';
        assert_eq!(
            validate_executable(&img, MACHINE).map(|(_, kind)| kind),
            Err(ElfError::BadMagic)
        );
    }

    #[test]
    fn finds_rela_table()
    {
        let img = build_image(ET_DYN, &std_dynamic());
        assert_eq!(
            rela_of(&img),
            Ok(Some(RelaTable {
                vaddr: RELA_OFF,
                file_offset: RELA_OFF,
                size: 48,
            }))
        );
    }

    #[test]
    fn no_dynamic_is_none()
    {
        let mut img = build_image(ET_DYN, &std_dynamic());
        // Truncate the phdr table to the two PT_LOADs.
        put(&mut img, 0, &ehdr_bytes(ET_DYN, 2));
        assert_eq!(rela_of(&img), Ok(None));
    }

    #[test]
    fn dynamic_without_rela_is_none()
    {
        let img = build_image(ET_DYN, &[dyn_entry(DT_NULL, 0)]);
        assert_eq!(rela_of(&img), Ok(None));
    }

    #[test]
    fn zero_relasz_is_none()
    {
        let img = build_image(
            ET_DYN,
            &[
                dyn_entry(DT_RELA, RELA_OFF),
                dyn_entry(DT_RELASZ, 0),
                dyn_entry(DT_NULL, 0),
            ],
        );
        assert_eq!(rela_of(&img), Ok(None));
    }

    #[test]
    fn rejects_bad_relaent()
    {
        let img = build_image(
            ET_DYN,
            &[
                dyn_entry(DT_RELA, RELA_OFF),
                dyn_entry(DT_RELASZ, 48),
                dyn_entry(DT_RELAENT, 16),
                dyn_entry(DT_NULL, 0),
            ],
        );
        assert_eq!(rela_of(&img), Err(ElfError::MalformedDynamic));
    }

    #[test]
    fn rejects_ragged_relasz()
    {
        let img = build_image(
            ET_DYN,
            &[
                dyn_entry(DT_RELA, RELA_OFF),
                dyn_entry(DT_RELASZ, 47),
                dyn_entry(DT_RELAENT, 24),
                dyn_entry(DT_NULL, 0),
            ],
        );
        assert_eq!(rela_of(&img), Err(ElfError::MalformedDynamic));
    }

    #[test]
    fn rejects_a_table_larger_than_its_file_data()
    {
        // A well-formed size that no `PT_LOAD` file data of the image backs.
        let img = build_image(
            ET_DYN,
            &[
                dyn_entry(DT_RELA, RELA_OFF),
                dyn_entry(DT_RELASZ, 24 * 200_000),
                dyn_entry(DT_RELAENT, 24),
                dyn_entry(DT_NULL, 0),
            ],
        );
        assert_eq!(rela_of(&img), Err(ElfError::MalformedDynamic));
    }

    #[test]
    fn accepts_a_table_of_any_size_its_file_data_backs()
    {
        // Above the 4 MiB the locators once capped tables at: a large PIE's
        // table is accepted once a `PT_LOAD` segment and the file hold it.
        let size = (4 * 1024 * 1024 / RELA_ENTRY_SIZE as u64 + 1) * RELA_ENTRY_SIZE as u64;
        let mut img = build_image(
            ET_DYN,
            &[
                dyn_entry(DT_RELA, RELA_OFF),
                dyn_entry(DT_RELASZ, size),
                dyn_entry(DT_RELAENT, 24),
                dyn_entry(DT_NULL, 0),
            ],
        );
        let filesz = size + 0x200;
        img.resize((0x200 + filesz) as usize, 0);
        put(
            &mut img,
            64 + 56,
            &phdr_bytes(PT_LOAD, PF_R | PF_W, 0x200, 0x200, filesz, filesz),
        );
        assert_eq!(
            rela_of(&img).map(|t| t.map(|t| (t.file_offset, t.size))),
            Ok(Some((RELA_OFF, size)))
        );
    }

    #[test]
    fn rejects_rela_missing_relasz()
    {
        let img = build_image(
            ET_DYN,
            &[dyn_entry(DT_RELA, RELA_OFF), dyn_entry(DT_NULL, 0)],
        );
        assert_eq!(rela_of(&img), Err(ElfError::MalformedDynamic));
    }

    #[test]
    fn rejects_table_outside_load_file_data()
    {
        // 0x480 lies within LOAD1's memsz (BSS) but beyond its filesz.
        let img = build_image(
            ET_DYN,
            &[
                dyn_entry(DT_RELA, 0x480),
                dyn_entry(DT_RELASZ, 48),
                dyn_entry(DT_RELAENT, 24),
                dyn_entry(DT_NULL, 0),
            ],
        );
        assert_eq!(rela_of(&img), Err(ElfError::MalformedDynamic));
    }

    #[test]
    fn rejects_a_table_whose_file_offset_overflows()
    {
        // The table lies 0x10 into LOAD1, whose file offset is at the top of
        // the `u64` range, so the table's file offset does not fit a `u64`.
        let mut img = build_image(
            ET_DYN,
            &[
                dyn_entry(DT_RELA, 0x210),
                dyn_entry(DT_RELASZ, 24),
                dyn_entry(DT_RELAENT, 24),
                dyn_entry(DT_NULL, 0),
            ],
        );
        put(&mut img, 64 + 56 + 8, &u64::MAX.to_le_bytes());
        assert_eq!(rela_of(&img), Err(ElfError::MalformedDynamic));
    }

    #[test]
    fn rejects_rel_table()
    {
        let mut entries = std_dynamic();
        entries.insert(0, dyn_entry(DT_REL, RELA_OFF));
        let img = build_image(ET_DYN, &entries);
        assert_eq!(rela_of(&img), Err(ElfError::UnsupportedRelocation));
    }

    #[test]
    fn rejects_relr_table()
    {
        let mut entries = std_dynamic();
        entries.insert(0, dyn_entry(DT_RELR, RELA_OFF));
        let img = build_image(ET_DYN, &entries);
        assert_eq!(rela_of(&img), Err(ElfError::UnsupportedRelocation));
    }

    #[test]
    fn rejects_active_jmprel()
    {
        let mut entries = std_dynamic();
        entries.insert(0, dyn_entry(DT_JMPREL, RELA_OFF));
        entries.insert(1, dyn_entry(DT_PLTRELSZ, 24));
        let img = build_image(ET_DYN, &entries);
        assert_eq!(rela_of(&img), Err(ElfError::UnsupportedRelocation));
    }

    #[test]
    fn accepts_inactive_jmprel()
    {
        let mut entries = std_dynamic();
        entries.insert(0, dyn_entry(DT_JMPREL, RELA_OFF));
        let img = build_image(ET_DYN, &entries);
        assert!(matches!(rela_of(&img), Ok(Some(_))));
    }

    #[test]
    fn decodes_relative_relocs()
    {
        let img = build_image(ET_DYN, &std_dynamic());
        let table = &img[RELA_OFF as usize..RELA_OFF as usize + 48];
        let relocs: Vec<Rela> = match relative_relocs(table, MACHINE)
        {
            Ok(iter) => match iter.collect()
            {
                Ok(v) => v,
                Err(e) => panic!("record decode failed: {e:?}"),
            },
            Err(e) => panic!("relative_relocs failed: {e:?}"),
        };
        assert_eq!(
            relocs,
            vec![
                Rela {
                    offset: 0x250,
                    rtype: R_X86_64_RELATIVE,
                    addend: 0x180,
                },
                Rela {
                    offset: 0x260,
                    rtype: R_X86_64_RELATIVE,
                    addend: 0x1000,
                },
            ]
        );
    }

    #[test]
    fn rejects_foreign_reloc_type()
    {
        // R_X86_64_64 (type 1) is not RELATIVE.
        let record = rela_record(0x250, 1, 0, 0);
        let items: Vec<Result<Rela, ElfError>> = match relative_relocs(&record, MACHINE)
        {
            Ok(iter) => iter.collect(),
            Err(e) => panic!("relative_relocs failed: {e:?}"),
        };
        assert_eq!(items, vec![Err(ElfError::UnsupportedRelocation)]);

        // An x86-64 RELATIVE record read with RISC-V expectations must also
        // reject (the numeric types differ: 8 vs 3).
        let record = rela_record(0x250, R_X86_64_RELATIVE, 0, 0);
        let items: Vec<Result<Rela, ElfError>> = match relative_relocs(&record, EM_RISCV)
        {
            Ok(iter) => iter.collect(),
            Err(e) => panic!("relative_relocs failed: {e:?}"),
        };
        assert_eq!(items, vec![Err(ElfError::UnsupportedRelocation)]);
    }

    #[test]
    fn rejects_nonzero_symbol()
    {
        let record = rela_record(0x250, R_X86_64_RELATIVE, 5, 0);
        let items: Vec<Result<Rela, ElfError>> = match relative_relocs(&record, MACHINE)
        {
            Ok(iter) => iter.collect(),
            Err(e) => panic!("relative_relocs failed: {e:?}"),
        };
        assert_eq!(items, vec![Err(ElfError::UnsupportedRelocation)]);
    }

    #[test]
    fn rejects_ragged_table_slice()
    {
        let record = rela_record(0x250, R_X86_64_RELATIVE, 0, 0);
        assert!(matches!(
            relative_relocs(&record[..20], MACHINE),
            Err(ElfError::MalformedDynamic)
        ));
    }

    #[test]
    fn rejects_unknown_machine()
    {
        let record = rela_record(0x250, R_X86_64_RELATIVE, 0, 0);
        assert!(matches!(
            relative_relocs(&record, 0x1234),
            Err(ElfError::UnsupportedRelocation)
        ));
        assert_eq!(relative_reloc_type(EM_RISCV), Some(R_RISCV_RELATIVE));
        assert_eq!(relative_reloc_type(EM_X86_64), Some(R_X86_64_RELATIVE));
    }

    #[test]
    fn computes_load_span()
    {
        let img = build_image(ET_DYN, &std_dynamic());
        let (ehdr, _) = valid_executable(&img);
        assert_eq!(load_span(&ehdr, &img), Ok((0, 0x500)));
    }

    #[test]
    fn finds_relro_span()
    {
        let mut img = build_image(ET_DYN, &std_dynamic());
        let (ehdr, _) = valid_executable(&img);
        assert_eq!(relro_span(&ehdr, &img), Ok(None));
        // Rewrite the PT_DYNAMIC header as PT_GNU_RELRO covering [0x200, 0x300).
        put(
            &mut img,
            64 + 112,
            &phdr_bytes(PT_GNU_RELRO, PF_R, 0x200, 0x200, 0x100, 0x100),
        );
        let (ehdr, _) = valid_executable(&img);
        assert_eq!(relro_span(&ehdr, &img), Ok(Some((0x200, 0x100))));
    }

    #[test]
    fn load_span_requires_load_segment()
    {
        let mut img = build_image(ET_DYN, &std_dynamic());
        // Rewrite both PT_LOADs as PT_NULL, keeping PT_DYNAMIC.
        put(&mut img, 64, &phdr_bytes(0, 0, 0, 0, 0, 0));
        put(&mut img, 64 + 56, &phdr_bytes(0, 0, 0, 0, 0, 0));
        let (ehdr, _) = valid_executable(&img);
        assert_eq!(load_span(&ehdr, &img), Err(ElfError::NoSegments));
    }

    #[test]
    fn validates_and_applies_relocs()
    {
        let img = build_image(ET_DYN, &std_dynamic());
        let table = &img[RELA_OFF as usize..RELA_OFF as usize + 48];

        // Both records (targets 0x250, 0x260) lie inside the load span.
        assert_eq!(validate_relative_relocs(table, MACHINE, 0, 0x500), Ok(2));
        // A span that excludes the second target rejects the table.
        assert_eq!(
            validate_relative_relocs(table, MACHINE, 0, 0x260),
            Err(ElfError::RelocOutOfBounds)
        );

        // Apply to a span covering [0x200, 0x500) at bias 0x1000_0000.
        let mut span = vec![0u8; 0x300];
        let applied = apply_relative_relocs(table, MACHINE, 0x1000_0000, 0x200, &mut span);
        assert_eq!(applied, 2);
        let word = |off: usize| u64::from_le_bytes(span[off..off + 8].try_into().unwrap());
        assert_eq!(word(0x50), 0x1000_0000 + 0x180); // target 0x250, addend 0x180
        assert_eq!(word(0x60), 0x1000_0000 + 0x1000); // target 0x260, addend 0x1000

        // A span not covering the targets applies nothing and stays zero.
        let mut other = vec![0u8; 0x40];
        assert_eq!(
            apply_relative_relocs(table, MACHINE, 0x1000_0000, 0x600, &mut other),
            0
        );
        assert!(other.iter().all(|&b| b == 0));
    }

    #[test]
    fn program_headers_at_an_unaligned_offset_decode()
    {
        // e_phoff = 65 places the table at an odd offset, where a typed
        // reference into the image would be misaligned.
        let mut img = vec![0u8; 0x400];
        let mut eh = ehdr_bytes(ET_EXEC, 1);
        put(&mut eh, 32, &65u64.to_le_bytes());
        put(&mut img, 0, &eh);
        put(
            &mut img,
            65,
            &phdr_bytes(PT_LOAD, PF_R | PF_X, 0, 0, 0x200, 0x200),
        );
        let (ehdr, _) = valid_executable(&img);
        let segs: Vec<_> = load_segments(&ehdr, &img).collect();
        assert!(matches!(
            segs.as_slice(),
            [Ok(LoadSegment {
                filesz: 0x200,
                executable: true,
                ..
            })]
        ));
    }

    /// Defect caught: a `PT_LOAD` segment whose file data is larger than its
    /// memory image was yielded, and planned, so a loader that sizes the
    /// mapping from `p_memsz` and copies `p_filesz` bytes writes past it.
    #[test]
    fn a_load_segment_past_its_memory_size_is_refused()
    {
        let mut img = vec![0u8; 0x400];
        put(&mut img, 0, &ehdr_bytes(ET_EXEC, 1));
        for (memsz, fits) in [(0x3ff, false), (0x400, true)]
        {
            put(
                &mut img,
                64,
                &phdr_bytes(PT_LOAD, PF_R | PF_X, 0, 0, 0x400, memsz),
            );
            let (ehdr, _) = valid_executable(&img);
            let first = load_segments(&ehdr, &img).next();
            assert_eq!(matches!(first, Some(Ok(_))), fits, "memsz {memsz:#x}");
            assert_eq!(
                matches!(first, Some(Err(ElfError::SegmentOverflow))),
                !fits,
                "memsz {memsz:#x}"
            );
            assert_eq!(plan(&img, MACHINE).is_ok(), fits, "memsz {memsz:#x}");
        }
    }

    /// Defect caught: a `PT_TLS` template larger than its `p_memsz` was
    /// accepted, and init, sizing the block to `p_memsz`, skipped copying it
    /// and still started procmgr.
    #[test]
    fn a_tls_template_past_its_memory_size_is_refused()
    {
        let mut img = vec![0u8; 0x400];
        put(&mut img, 0, &ehdr_bytes(ET_EXEC, 2));
        put(
            &mut img,
            64,
            &phdr_bytes(PT_LOAD, PF_R | PF_X, 0, 0, 0x400, 0x400),
        );
        put(
            &mut img,
            64 + 56,
            &phdr_bytes(PT_TLS, PF_R, 0x200, 0x200, 0x20, 0x10),
        );
        let (ehdr, _) = valid_executable(&img);
        assert!(matches!(
            tls_segment(&ehdr, &img),
            Err(ElfError::SegmentOverflow)
        ));
        // A template that fills its block exactly is taken.
        put(
            &mut img,
            64 + 56,
            &phdr_bytes(PT_TLS, PF_R, 0x200, 0x200, 0x20, 0x20),
        );
        assert!(matches!(
            tls_segment(&ehdr, &img),
            Ok(Some(TlsSegment {
                filesz: 0x20,
                memsz: 0x20,
                ..
            }))
        ));
    }

    #[test]
    fn header_paired_with_shorter_data_errs_instead_of_reading_past_it()
    {
        // The table spans [64, 232); a header validated against the full
        // image and handed a 100-byte prefix must not read past the prefix.
        let img = build_image(ET_DYN, &std_dynamic());
        let (ehdr, _) = valid_executable(&img);
        let short = &img[..100];
        let mut segments = load_segments(&ehdr, short);
        assert!(matches!(
            segments.next(),
            Some(Err(ElfError::PhdrTableOverflow))
        ));
        assert!(
            segments.next().is_none(),
            "the iterator went on past a table that overflows the data"
        );
        assert!(matches!(
            tls_segment(&ehdr, short),
            Err(ElfError::PhdrTableOverflow)
        ));
        assert_eq!(load_span(&ehdr, short), Err(ElfError::PhdrTableOverflow));
        assert_eq!(relro_span(&ehdr, short), Err(ElfError::PhdrTableOverflow));
        assert_eq!(rela_table(&ehdr, short), Err(ElfError::PhdrTableOverflow));
    }

    #[test]
    fn a_table_resolved_past_the_header_table_is_refused()
    {
        // A table of two headers whose first, `PT_DYNAMIC`, is the image's
        // last 56 bytes: the dynamic walk finds it at index 0, and the search
        // for the `PT_LOAD` holding the relocation table reaches index 1,
        // past the data. That must be refused, not ended as if no header
        // held the table.
        let mut img = build_image(ET_DYN, &std_dynamic());
        let (mut ehdr, _) = valid_executable(&img);
        let dynamic: [u8; 56] = img[64 + 112..64 + 168].try_into().unwrap();
        put(&mut img, FILE_SIZE - 56, &dynamic);
        ehdr.e_phoff = (FILE_SIZE - 56) as u64;
        ehdr.e_phnum = 2;
        assert_eq!(rela_table(&ehdr, &img), Err(ElfError::PhdrTableOverflow));
    }

    // ── Note locator ────────────────────────────────────────────────────────

    /// Section name string table of a note-carrying image: the null name,
    /// then the three Seraph note sections.
    const NOTE_STRTAB: &[u8] = b"\0.note.seraph.stack\0.note.seraph.driver\0.note.seraph.release\0";
    /// Offsets of the three names in [`NOTE_STRTAB`].
    const STACK_NAME: u32 = 1;
    const DRIVER_NAME: u32 = 20;
    const RELEASE_NAME: u32 = 40;
    /// File layout past the canonical image: the string table, then the note
    /// section, then the section header table (null, strtab, notes).
    const STRTAB_OFF: usize = FILE_SIZE;
    const NOTES_OFF: usize = FILE_SIZE + 0x40;
    const NOTE_SHDRS: u16 = 3;

    /// One note record: header, owner and NUL padded to four bytes, and the
    /// descriptor padded to four bytes.
    fn note_record(owner: &[u8], ntype: u32, desc: &[u8]) -> Vec<u8>
    {
        let mut rec = Vec::new();
        rec.extend_from_slice(&(owner.len() as u32 + 1).to_le_bytes());
        rec.extend_from_slice(&(desc.len() as u32).to_le_bytes());
        rec.extend_from_slice(&ntype.to_le_bytes());
        rec.extend_from_slice(owner);
        rec.push(0);
        while rec.len() % 4 != 0
        {
            rec.push(0);
        }
        rec.extend_from_slice(desc);
        while rec.len() % 4 != 0
        {
            rec.push(0);
        }
        rec
    }

    fn shdr_bytes(name: u32, sh_type: u32, offset: u64, size: u64) -> [u8; 64]
    {
        let mut b = [0u8; 64];
        put(&mut b, 0, &name.to_le_bytes());
        put(&mut b, 4, &sh_type.to_le_bytes());
        put(&mut b, 24, &offset.to_le_bytes());
        put(&mut b, 32, &size.to_le_bytes());
        b
    }

    /// The canonical image with a string table and one `SHT_NOTE` section
    /// named at `name` holding `notes`.
    fn image_with_notes(name: u32, notes: &[u8]) -> Vec<u8>
    {
        let mut img = build_image(ET_EXEC, &std_dynamic());
        img.resize(NOTES_OFF, 0);
        put(&mut img, STRTAB_OFF, NOTE_STRTAB);
        img.extend_from_slice(notes);
        while img.len() % 8 != 0
        {
            img.push(0);
        }
        let shoff = img.len();
        img.extend_from_slice(&[0u8; 64]);
        img.extend_from_slice(&shdr_bytes(
            0,
            3, // SHT_STRTAB
            STRTAB_OFF as u64,
            NOTE_STRTAB.len() as u64,
        ));
        img.extend_from_slice(&shdr_bytes(
            name,
            SHT_NOTE,
            NOTES_OFF as u64,
            notes.len() as u64,
        ));
        put(&mut img, 40, &(shoff as u64).to_le_bytes()); // e_shoff
        put(&mut img, 58, &64u16.to_le_bytes()); // e_shentsize
        put(&mut img, 60, &NOTE_SHDRS.to_le_bytes()); // e_shnum
        put(&mut img, 62, &1u16.to_le_bytes()); // e_shstrndx
        img
    }

    const DRIVER_SECTION: &str = ".note.seraph.driver";
    const NT_DRIVER: u32 = process_abi::NT_SERAPH_DRIVER;

    fn streamed(img: &[u8]) -> impl FnMut(u64, &mut [u8]) -> Option<usize> + '_
    {
        move |off, dst| {
            let start = usize::try_from(off).ok()?;
            let src = img.get(start..start + dst.len())?;
            dst.copy_from_slice(src);
            Some(dst.len())
        }
    }

    fn located(img: &[u8], owner: &[u8], ntype: u32) -> (Option<Vec<u8>>, Option<Vec<u8>>)
    {
        let (ehdr, _) = valid_executable(img);
        let in_memory = find_note(&ehdr, img, DRIVER_SECTION, owner, ntype).map(<[u8]>::to_vec);
        let mut buf = [0u8; 256];
        let streaming = find_note_streaming(
            &ehdr,
            img.len() as u64,
            DRIVER_SECTION,
            owner,
            ntype,
            &mut buf,
            streamed(img),
        )
        .map(|r| buf[r].to_vec());
        (in_memory, streaming)
    }

    #[test]
    fn a_named_note_is_located_in_memory_and_streaming()
    {
        let img = image_with_notes(DRIVER_NAME, &note_record(b"seraph", NT_DRIVER, b"declared"));
        let (in_memory, streaming) = located(&img, b"seraph", NT_DRIVER);
        assert_eq!(in_memory.as_deref(), Some(&b"declared"[..]));
        assert_eq!(streaming.as_deref(), Some(&b"declared"[..]));
    }

    #[test]
    fn the_matching_record_is_found_past_others_in_its_section()
    {
        let mut notes = note_record(b"GNU", NT_DRIVER, b"other owner");
        notes.extend(note_record(b"seraph", NT_DRIVER + 1, b"other type"));
        notes.extend(note_record(b"seraph", NT_DRIVER, b"wanted"));
        let img = image_with_notes(DRIVER_NAME, &notes);
        let (in_memory, streaming) = located(&img, b"seraph", NT_DRIVER);
        assert_eq!(in_memory.as_deref(), Some(&b"wanted"[..]));
        assert_eq!(streaming.as_deref(), Some(&b"wanted"[..]));
    }

    #[test]
    fn a_note_of_another_owner_type_or_section_is_not_located()
    {
        let img = image_with_notes(DRIVER_NAME, &note_record(b"seraph", NT_DRIVER, b"d"));
        assert_eq!(located(&img, b"seraph", NT_DRIVER + 1), (None, None));
        assert_eq!(located(&img, b"serap", NT_DRIVER), (None, None));
        // The same record in the stack-note section is not the driver note.
        let img = image_with_notes(STACK_NAME, &note_record(b"seraph", NT_DRIVER, b"d"));
        assert_eq!(located(&img, b"seraph", NT_DRIVER), (None, None));
    }

    #[test]
    fn a_record_reaching_past_its_section_is_refused()
    {
        let mut notes = note_record(b"seraph", NT_DRIVER, b"declared");
        // descsz claims more bytes than the section holds.
        notes[4..8].copy_from_slice(&64u32.to_le_bytes());
        let img = image_with_notes(DRIVER_NAME, &notes);
        assert_eq!(located(&img, b"seraph", NT_DRIVER), (None, None));
        // A namesz that overflows the walk.
        let mut notes = note_record(b"seraph", NT_DRIVER, b"declared");
        notes[0..4].copy_from_slice(&u32::MAX.to_le_bytes());
        let img = image_with_notes(DRIVER_NAME, &notes);
        assert_eq!(located(&img, b"seraph", NT_DRIVER), (None, None));
    }

    #[test]
    fn a_section_reaching_past_the_image_is_refused()
    {
        let mut img = image_with_notes(DRIVER_NAME, &note_record(b"seraph", NT_DRIVER, b"d"));
        let note_shdr = img.len() - 64;
        let past_end = img.len() as u64;
        put(&mut img, note_shdr + 32, &past_end.to_le_bytes()); // sh_size
        assert_eq!(located(&img, b"seraph", NT_DRIVER), (None, None));
    }

    #[test]
    fn a_streamed_note_section_larger_than_the_buffer_is_refused()
    {
        let desc = [7u8; 300];
        let img = image_with_notes(DRIVER_NAME, &note_record(b"seraph", NT_DRIVER, &desc));
        let (in_memory, streaming) = located(&img, b"seraph", NT_DRIVER);
        assert_eq!(in_memory.as_deref(), Some(&desc[..]));
        assert_eq!(
            streaming, None,
            "the 256-byte buffer cannot hold the section"
        );
    }

    #[test]
    fn a_short_or_failed_read_locates_nothing()
    {
        let img = image_with_notes(DRIVER_NAME, &note_record(b"seraph", NT_DRIVER, b"d"));
        let (ehdr, _) = valid_executable(&img);
        let mut buf = [0u8; 256];
        let short = find_note_streaming(
            &ehdr,
            img.len() as u64,
            DRIVER_SECTION,
            b"seraph",
            NT_DRIVER,
            &mut buf,
            |_, dst| Some(dst.len() - 1),
        );
        assert_eq!(short, None);
        let failed = find_note_streaming(
            &ehdr,
            img.len() as u64,
            DRIVER_SECTION,
            b"seraph",
            NT_DRIVER,
            &mut buf,
            |_, _| None,
        );
        assert_eq!(failed, None);
        // A declared file size that ends before the section header table.
        let truncated = find_note_streaming(
            &ehdr,
            NOTES_OFF as u64,
            DRIVER_SECTION,
            b"seraph",
            NT_DRIVER,
            &mut buf,
            streamed(&img),
        );
        assert_eq!(truncated, None);
    }

    #[test]
    fn a_failed_section_header_read_ends_the_streamed_search()
    {
        // The string table arrives, then the read of section header 0
        // fails: the search stops there, with no further read, rather than
        // going on to the note section in header 2.
        let img = image_with_notes(DRIVER_NAME, &note_record(b"seraph", NT_DRIVER, b"d"));
        let (ehdr, _) = valid_executable(&img);
        let first_shdr = ehdr.e_shoff;
        let mut buf = [0u8; 256];
        let mut serve = streamed(&img);
        let mut failed = false;
        let mut reads_after_failure = 0usize;
        let found = find_note_streaming(
            &ehdr,
            img.len() as u64,
            DRIVER_SECTION,
            b"seraph",
            NT_DRIVER,
            &mut buf,
            |off, dst| {
                if failed
                {
                    reads_after_failure += 1;
                }
                if off == first_shdr
                {
                    failed = true;
                    return None;
                }
                serve(off, dst)
            },
        );
        assert_eq!(found, None);
        assert_eq!(reads_after_failure, 0);
    }

    #[test]
    fn an_image_without_section_headers_has_no_note()
    {
        let img = build_image(ET_EXEC, &std_dynamic());
        assert_eq!(located(&img, b"seraph", NT_DRIVER), (None, None));
        let (ehdr, _) = valid_executable(&img);
        assert_eq!(parse_stack_note(&ehdr, &img), None);
    }

    #[test]
    fn the_stack_note_is_read_through_the_locator()
    {
        let mut desc = [0u8; 8];
        desc[..4].copy_from_slice(&24u32.to_le_bytes());
        let img = image_with_notes(
            STACK_NAME,
            &note_record(b"seraph", process_abi::NT_SERAPH_STACK, &desc),
        );
        let (ehdr, _) = valid_executable(&img);
        assert_eq!(parse_stack_note(&ehdr, &img), Some(24));
    }

    #[test]
    fn a_stack_note_of_another_descriptor_size_reads_as_none()
    {
        let img = image_with_notes(
            STACK_NAME,
            &note_record(b"seraph", process_abi::NT_SERAPH_STACK, &[1, 0, 0, 0]),
        );
        let (ehdr, _) = valid_executable(&img);
        assert_eq!(parse_stack_note(&ehdr, &img), None);
    }

    /// A release note's descriptor declaring `release`.
    fn release_desc(release: Release) -> Vec<u8>
    {
        [release.major, release.minor, release.patch]
            .iter()
            .flat_map(|c| c.to_le_bytes())
            .collect()
    }

    /// The canonical image with one release-note record of type `ntype`
    /// whose descriptor is `desc`.
    fn image_with_release(ntype: u32, desc: &[u8]) -> Vec<u8>
    {
        image_with_notes(RELEASE_NAME, &note_record(b"seraph", ntype, desc))
    }

    fn release_check(img: &[u8]) -> Result<Release, ReleaseRefusal>
    {
        let (ehdr, _) = valid_executable(img);
        check_release(&ehdr, img)
    }

    /// The release after `release` by one patch.
    fn next_patch(release: Release) -> Release
    {
        Release {
            patch: release.patch + 1,
            ..release
        }
    }

    // Defect caught: a binary of the image's own release refused, so no
    // process can be created.
    #[test]
    fn the_image_release_is_served()
    {
        let desc = release_desc(process_abi::RELEASE);
        let img = image_with_release(process_abi::NT_SERAPH_RELEASE, &desc);
        assert_eq!(release_check(&img), Ok(process_abi::RELEASE));
    }

    // Defect caught: a binary that declares no release created, as one of
    // the image's.
    #[test]
    fn a_binary_without_a_release_note_is_refused()
    {
        let img = build_image(ET_EXEC, &std_dynamic());
        assert_eq!(release_check(&img), Err(ReleaseRefusal::NoNote));
        // A stack note alone, and a record of another type in the release
        // note's section, declare no release.
        let desc = release_desc(process_abi::RELEASE);
        let stack = image_with_notes(
            STACK_NAME,
            &note_record(b"seraph", process_abi::NT_SERAPH_RELEASE, &desc),
        );
        assert_eq!(release_check(&stack), Err(ReleaseRefusal::NoNote));
        let other = image_with_release(process_abi::NT_SERAPH_STACK, &desc);
        assert_eq!(release_check(&other), Err(ReleaseRefusal::NoNote));
        let owner = image_with_notes(
            RELEASE_NAME,
            &note_record(b"other", process_abi::NT_SERAPH_RELEASE, &desc),
        );
        assert_eq!(release_check(&owner), Err(ReleaseRefusal::NoNote));
    }

    // Defect caught: a descriptor of another size read as a release, its
    // first twelve bytes or its zero-padded prefix.
    #[test]
    fn a_release_note_of_another_descriptor_size_is_malformed()
    {
        let mut desc = release_desc(process_abi::RELEASE);
        for len in [0, 4, 8, 11]
        {
            let img = image_with_release(process_abi::NT_SERAPH_RELEASE, &desc[..len]);
            assert_eq!(release_check(&img), Err(ReleaseRefusal::Malformed), "{len}");
        }
        desc.extend_from_slice(&[0; 4]);
        let img = image_with_release(process_abi::NT_SERAPH_RELEASE, &desc);
        assert_eq!(release_check(&img), Err(ReleaseRefusal::Malformed));
    }

    // Defect caught: a binary of a release newer than the image's, or older
    // than the oldest it serves, created.
    #[test]
    fn a_release_outside_the_served_ones_is_refused()
    {
        let newer = next_patch(process_abi::RELEASE);
        let img = image_with_release(process_abi::NT_SERAPH_RELEASE, &release_desc(newer));
        assert_eq!(release_check(&img), Err(ReleaseRefusal::Newer(newer)));
        let older = Release {
            major: 0,
            minor: 0,
            patch: 0,
        };
        let img = image_with_release(process_abi::NT_SERAPH_RELEASE, &release_desc(older));
        assert_eq!(release_check(&img), Err(ReleaseRefusal::Older(older)));
    }

    // Defect caught: a range judged by one component alone, or with an end
    // excluded, so a release the image serves is refused or one it does not
    // is served.
    #[test]
    fn a_release_is_served_from_the_oldest_to_the_newest_inclusive()
    {
        let r = |major, minor, patch| Release {
            major,
            minor,
            patch,
        };
        let (oldest, newest) = (r(1, 2, 3), r(1, 4, 0));
        for ok in [oldest, newest, r(1, 2, 4), r(1, 3, 0), r(1, 3, u32::MAX)]
        {
            assert_eq!(served(ok, oldest, newest), Ok(ok), "{ok:?}");
        }
        for newer in [r(1, 4, 1), r(1, 5, 0), r(2, 0, 0), r(u32::MAX, 0, 0)]
        {
            assert_eq!(
                served(newer, oldest, newest),
                Err(ReleaseRefusal::Newer(newer))
            );
        }
        for older in [r(1, 2, 2), r(1, 1, u32::MAX), r(0, u32::MAX, u32::MAX)]
        {
            assert_eq!(
                served(older, oldest, newest),
                Err(ReleaseRefusal::Older(older))
            );
        }
    }

    // Defect caught: a descriptor read in another order or byte order than
    // the note's.
    #[test]
    fn a_release_descriptor_reads_major_minor_patch_little_endian()
    {
        let desc = [1, 0, 0, 0, 2, 1, 0, 0, 3, 0, 1, 0];
        assert_eq!(
            release_of(&desc),
            Some(Release {
                major: 1,
                minor: 0x102,
                patch: 0x1_0003,
            })
        );
    }

    /// The checked-in inputs of the fuzz target `elf` of the `kinds` given
    /// (`seeds`, `regressions`).
    fn fuzz_inputs(kinds: &[&str]) -> Vec<Vec<u8>>
    {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/elf");
        let mut inputs = Vec::new();
        for kind in kinds
        {
            let Ok(entries) = std::fs::read_dir(dir.join(kind))
            else
            {
                continue;
            };
            for entry in entries
            {
                inputs.push(std::fs::read(entry.unwrap().path()).unwrap());
            }
        }
        inputs
    }

    // Defect caught: a parser change that breaks its contract on an input
    // the fuzz target once found or started from; `cargo xtask test` replays
    // every checked-in input of fuzz/elf/ on each change.
    #[test]
    fn every_checked_in_fuzz_input_holds_the_parser_contract()
    {
        let inputs = fuzz_inputs(&["seeds", "regressions"]);
        assert!(!inputs.is_empty(), "no checked-in input under fuzz/elf");
        for bytes in &inputs
        {
            property::elf_holds(bytes);
        }
    }

    // Defect caught: seeds that no longer reach the end of the parsers'
    // paths (a table that no longer validates, a stack note no longer read,
    // after an edit), so the fuzz target starts from the refusals alone.
    #[test]
    fn the_seeds_reach_a_validated_table_and_a_stack_note_on_each_machine()
    {
        for machine in [EM_X86_64, EM_RISCV]
        {
            let reached = fuzz_inputs(&["seeds"]).iter().any(|img| {
                let Ok((ehdr, ElfKind::Dyn)) = validate_executable(img, machine)
                else
                {
                    return false;
                };
                let Ok(Some(table)) = rela_table(&ehdr, img)
                else
                {
                    return false;
                };
                let (min, end) = load_span(&ehdr, img).unwrap();
                let start = table.file_offset as usize;
                let records = &img[start..start + table.size as usize];
                validate_relative_relocs(records, machine, min, end).is_ok_and(|n| n > 1)
                    && parse_stack_note(&ehdr, img).is_some()
                    && tls_segment(&ehdr, img).is_ok_and(|t| t.is_some())
                    && relro_span(&ehdr, img).is_ok_and(|r| r.is_some())
            });
            assert!(
                reached,
                "no seed reaches the parsers' ends for machine {machine:#x}"
            );
        }
    }

    // Defect caught: no seed whose every parser but the segments' passes and
    // whose `PT_LOAD` file data passes its memory image, so the fuzz target
    // never starts from the refusal the plan takes from `load_segments`.
    #[test]
    fn a_seed_reaches_the_refusal_of_a_segment_past_its_memory_size()
    {
        assert!(fuzz_inputs(&["seeds"]).iter().any(|img| {
            validate_executable(img, EM_X86_64).is_ok_and(|(ehdr, _)| {
                load_span(&ehdr, img).is_ok()
                    && load_segments(&ehdr, img)
                        .any(|segment| matches!(segment, Err(ElfError::SegmentOverflow)))
                    && matches!(plan(img, EM_X86_64), Err(ElfError::SegmentOverflow))
            })
        }));
    }

    // Defect caught: a plan that refuses a valid image whose zero-filled TLS
    // (`.tbss`, the template past its `filesz`) reaches past the load span,
    // which no loader reads from the image.
    #[test]
    fn a_plan_admits_zero_filled_tls_past_the_span()
    {
        let mut img = fuzz_inputs(&["seeds"])
            .into_iter()
            .find(|img| plan(img, EM_X86_64).is_ok_and(|planned| planned.tls.is_some()))
            .expect("a seed plans with a TLS template");
        let planned = plan(&img, EM_X86_64).unwrap();
        let tls = planned.tls.unwrap();
        let (ehdr, _) = valid_executable(&img);
        // The template's `p_memsz`, field 40 of its program header.
        let header = (0..ehdr.e_phnum)
            .map(|i| ehdr.e_phoff as usize + usize::from(i) * usize::from(ehdr.e_phentsize))
            .find(|&at| img[at..at + 4] == PT_TLS.to_le_bytes())
            .unwrap();
        let memsz = planned.span.1 - tls.vaddr + 0x10_0000;
        img[header + 40..header + 48].copy_from_slice(&memsz.to_le_bytes());
        let past = plan(&img, EM_X86_64).expect("zero-filled TLS past the span plans");
        assert_eq!(past.tls.map(|t| t.memsz), Some(memsz));
    }

    // Defect caught: seeds that no longer reach the plan's own refusal, of a
    // TLS template and of a RELRO span outside the load span, so the fuzz
    // target starts from images every parser passes and the plan accepts.
    #[test]
    fn the_seeds_reach_each_range_the_plan_refuses()
    {
        let seeds = fuzz_inputs(&["seeds"]);
        // Whether some seed every parser passes is refused by the plan, its
        // TLS template inside its span or not, its RELRO span inside or not.
        let refused_past_span = |tls_in: bool, relro_in: bool| {
            seeds.iter().any(|img| {
                let Ok((ehdr, ElfKind::Dyn)) = validate_executable(img, EM_X86_64)
                else
                {
                    return false;
                };
                let (Ok((min, end)), Ok(Some(tls)), Ok(Some((relro, size)))) = (
                    load_span(&ehdr, img),
                    tls_segment(&ehdr, img),
                    relro_span(&ehdr, img),
                )
                else
                {
                    return false;
                };
                let inside = |vaddr: u64, size: u64| vaddr >= min && vaddr + size <= end;
                inside(tls.vaddr, tls.filesz) == tls_in
                    && inside(relro, size) == relro_in
                    && matches!(plan(img, EM_X86_64), Err(ElfError::SegmentOverflow))
            })
        };
        assert!(
            refused_past_span(false, true),
            "no seed holds a TLS template past its span"
        );
        assert!(
            refused_past_span(true, false),
            "no seed holds a RELRO span past its span"
        );
    }

    // Defect caught: a plan that loads an image one of its parsers refuses,
    // reads an `ET_EXEC` image's vestigial table, or counts other records
    // than the table holds.
    #[test]
    fn a_plan_holds_each_parse_and_refuses_with_the_first_refusal()
    {
        let img = build_image(ET_DYN, &std_dynamic());
        let planned = plan(&img, EM_X86_64).unwrap();
        let (ehdr, kind) = valid_executable(&img);
        assert_eq!(planned.kind, kind);
        assert_eq!(planned.entry, entry_point(&ehdr));
        assert_eq!(planned.span, load_span(&ehdr, &img).unwrap());
        let table = rela_of(&img).unwrap().unwrap();
        let start = table.file_offset as usize;
        let records = &img[start..start + table.size as usize];
        assert_eq!(planned.relocs, Some(records));
        assert_eq!(
            planned.reloc_count,
            (records.len() / RELA_ENTRY_SIZE) as u64
        );
        assert_eq!(
            plan(&img, EM_RISCV).map(|_| ()),
            Err(ElfError::WrongMachine)
        );
        let exec = build_image(ET_EXEC, &std_dynamic());
        let planned = plan(&exec, EM_X86_64).unwrap();
        assert_eq!((planned.relocs, planned.reloc_count), (None, 0));
        // A record that names a symbol refuses the image, as its walk does.
        let mut bad = img.clone();
        bad[start + 12] = 1;
        assert_eq!(
            plan(&bad, EM_X86_64).map(|_| ()),
            Err(ElfError::UnsupportedRelocation)
        );
    }

    // Defect caught: a property that refuses the images the unit tests above
    // hold the parsers to, which would make it judge them wrongly.
    #[test]
    fn the_unit_tests_images_hold_the_property()
    {
        property::elf_holds(&build_image(ET_DYN, &std_dynamic()));
        property::elf_holds(&build_image(ET_EXEC, &[]));
        property::elf_holds(&image_with_notes(
            STACK_NAME,
            &note_record(
                b"seraph",
                process_abi::NT_SERAPH_STACK,
                &[4, 0, 0, 0, 0, 0, 0, 0],
            ),
        ));
        property::elf_holds(&image_with_notes(
            DRIVER_NAME,
            &note_record(b"seraph", NT_DRIVER, b"declared"),
        ));
    }
}

/// The proofs of the property of `property.rs` (docs/testing.md § Bounded
/// verification, Parser proofs), each on every input up to the bounds its
/// comment states.
///
/// How they compose into the property. Every walk of the parsers is a loop
/// that reads one element and hands it to a step function holding all the
/// walk does with it, and the walks are proven by induction. The step proofs
/// run each step on any element and any state: the program-header steps of
/// `load_segments`, `tls_segment`, `load_span`, `relro_span` and the
/// table resolution (`load_segment_of`, `tls_segment_of`, `span_step`,
/// `relro_of`, `dynamic_of`, `rela_in_load`); the dynamic walk's
/// `dynamic_step` on any summary, and the request `rela_request` on any;
/// the record steps `relative_of` and `apply_one`; the note walk's
/// `note_step` at any offset; and the section walk's `is_note_section`. The
/// base proofs run each walk whole on a short table: the folds on at most two
/// headers fixed at offset 64, the table on two headers and two dynamic
/// entries fixed after them, the records on at most two, the note walk on 48
/// bytes, and the locators on two section headers at offset 64 for a note of
/// a two-byte section name and a one-byte owner, which the name-compare and
/// note-step proofs stand behind for the stack note's names. Each base holds
/// two elements, not one, because a base of one and the step proofs leave out
/// the loop carrying its state from one element to the next: an iterator's
/// index past an element it skipped or yielded, the span carried, the dynamic
/// walk's summary, and each stop a second element can follow (`load_span`'s
/// at a `SegmentOverflow`, the first match of `tls_segment`, `relro_span`
/// and `rela_table`'s dynamic header, the dynamic walk's at `DT_NULL`, and
/// `validate_relative_relocs`'s at its first refused record). The base
/// proves that carrying once, and the driving loops below repeat it. A base
/// of one header costs nearly what two do, since a proof's cost lies in a
/// header's symbolic fields. The reads that
/// feed the walks are proven at any place: `read_phdr_at`, `read_shdr`,
/// `read_shdr_streaming`, `slice_at` and `read_exact_at`. The header proof
/// covers the header checks whole, a proof the record decode, and one
/// `stack_pages_of`, which with `find_note` is `parse_stack_note`.
///
/// What lies outside the proofs is the loops that drive the steps: the index
/// loops of the program-header folds, of `resolve_rela_table` and of the
/// note locators' section walks; the chunk loop of `parse_dynamic`; the
/// record iteration of `RelativeRelocIter` (`split_first_chunk`) and the
/// counts of `validate_relative_relocs` and `apply_relative_relocs`; and the
/// offset loop of `note_desc`. The fuzz target `elf` and the replay of the
/// checked-in inputs check them on images of every length. Neither driver
/// reaches a program-header walk's exit at a `PhdrTableOverflow`, which needs
/// a header paired with data that does not hold the table it was validated
/// against, while both hand each walk the data its header was accepted from.
/// Unit tests check those exits: the end of `LoadSegmentIter` and the exits
/// of `tls_segment`, `load_span`, `relro_span` and `find_dynamic_phdr` in
/// `header_paired_with_shorter_data_errs_instead_of_reading_past_it`, and
/// that of `resolve_rela_table` in
/// `a_table_resolved_past_the_header_table_is_refused`.
#[cfg(kani)]
mod proofs
{
    use super::{
        EM_RISCV, EM_X86_64, PT_DYNAMIC, RELA_ENTRY_SIZE, decode_ehdr, property,
        validate_executable,
    };

    /// An ELF header and two program headers.
    const IMAGE: usize = 64 + 2 * 56;

    /// Two relocation records: a first and a later one, after either of which
    /// a walk may stop.
    const RECORDS: usize = 2 * RELA_ENTRY_SIZE;

    /// Either supported machine.
    fn machine() -> u16
    {
        if kani::any() { EM_X86_64 } else { EM_RISCV }
    }

    /// Any `N` bytes, the program-header table placed at offset 64.
    fn image<const N: usize>() -> [u8; N]
    {
        let mut data: [u8; N] = kani::any();
        data[32..40].copy_from_slice(&64u64.to_le_bytes());
        data
    }

    /// The header checks hold on the first `len` of any `IMAGE` bytes, for
    /// either machine: every check, and a table of up to two headers at any
    /// place. The longest loop is the check of the 16 identification bytes,
    /// so an unwind bound of 17 covers it.
    #[kani::proof]
    #[kani::unwind(17)]
    fn every_header_is_judged_by_its_checks()
    {
        let data: [u8; IMAGE] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= IMAGE);
        property::header_holds(&data[..len], machine());
    }

    /// A program header at any place and index is read from its 56 bytes
    /// when they lie inside the data, of up to two headers' bytes and 8 more,
    /// and refused otherwise. No loop.
    #[kani::proof]
    fn every_program_header_is_read_at_its_place()
    {
        let data: [u8; 2 * 56 + 8] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= data.len());
        property::phdr_read_holds(&data[..len], kani::any(), kani::any());
    }

    /// The first `len` of any `IMAGE` bytes with the table at offset 64,
    /// when the header is accepted: a table of at most two headers.
    fn accepted(data: &[u8; IMAGE]) -> Option<(super::Elf64Ehdr, &[u8])>
    {
        let len: usize = kani::any();
        kani::assume(len <= IMAGE);
        let data = &data[..len];
        validate_executable(data, machine())
            .ok()
            .map(|(ehdr, _)| (ehdr, data))
    }

    /// `load_segments` yields one item for each `PT_LOAD` header of a table of
    /// at most two, in order, and nothing past the table. `property::segments_holds`
    /// is split over this proof and the two after it, to keep each well within
    /// the per-harness time limit of `cargo xtask kani`
    /// (docs/testing.md § Bounded verification): this one fixes which item belongs to which header, the
    /// next whether each item is a segment or a refusal, and the third each
    /// segment's fields. Together they are the property whole, and none drops
    /// a case. The longest loop is the walk of the two, so an unwind bound of
    /// 3 covers it.
    #[kani::proof]
    #[kani::unwind(3)]
    fn every_load_segment_is_its_header()
    {
        let data = image::<IMAGE>();
        if let Some((ehdr, data)) = accepted(&data)
        {
            property::segments_count_holds(&ehdr, data);
        }
    }

    /// The item `load_segments` yields for each `PT_LOAD` header of a table of
    /// at most two is a segment exactly when the header's file bytes fit the
    /// image and its memory bytes, and otherwise `SegmentOverflow`: the second
    /// part of `property::segments_holds`, beside
    /// `every_load_segment_is_its_header`. Unwind bound 3, as there.
    #[kani::proof]
    #[kani::unwind(3)]
    fn every_load_segment_fits_or_is_refused()
    {
        let data = image::<IMAGE>();
        if let Some((ehdr, data)) = accepted(&data)
        {
            property::segments_fit_holds(&ehdr, data);
        }
    }

    /// The segment `load_segments` yields for each `PT_LOAD` header of a table
    /// of at most two has that header's fields: the third part of
    /// `property::segments_holds`, beside
    /// `every_load_segment_is_its_header`. Unwind bound 3, as there.
    #[kani::proof]
    #[kani::unwind(3)]
    fn every_load_segment_has_its_headers_fields()
    {
        let data = image::<IMAGE>();
        if let Some((ehdr, data)) = accepted(&data)
        {
            property::segment_fields_hold(&ehdr, data);
        }
    }

    /// `tls_segment` is the first `PT_TLS` header of a table of at most two.
    /// Unwind bound 3, as above.
    #[kani::proof]
    #[kani::unwind(3)]
    fn the_tls_template_is_the_first_tls_header()
    {
        let data = image::<IMAGE>();
        if let Some((ehdr, data)) = accepted(&data)
        {
            property::tls_holds(&ehdr, data);
        }
    }

    /// `load_span` is the bounds of the `PT_LOAD` headers of a table of at most
    /// two. Unwind bound 3, as above.
    #[kani::proof]
    #[kani::unwind(3)]
    fn the_load_span_is_its_segments_bounds()
    {
        let data = image::<IMAGE>();
        if let Some((ehdr, data)) = accepted(&data)
        {
            property::span_holds(&ehdr, data);
        }
    }

    /// The plan's own check of its parsers' results (`ranges_in_span`), on
    /// any load span `load_span` can return (its start at most its end), any
    /// RELRO span and any TLS template: it never overflows or panics, and
    /// accepts exactly when each range (the TLS template's by its `filesz`)
    /// lies inside the span, every bound
    /// computed in `u128`. With the parsers' proofs and `slice_at`'s, which
    /// reads the relocation table, this is what `plan` adds to the parsers
    /// it composes. No loop.
    #[kani::proof]
    fn every_planned_range_lies_in_the_planned_span()
    {
        let span: (u64, u64) = kani::any();
        kani::assume(span.0 <= span.1);
        let relro: Option<(u64, u64)> = kani::any();
        let tls = if kani::any()
        {
            Some(super::TlsSegment {
                vaddr: kani::any(),
                offset: kani::any(),
                filesz: kani::any(),
                memsz: kani::any(),
                align: kani::any(),
            })
        }
        else
        {
            None
        };
        let inside = |vaddr: u64, size: u64| {
            u128::from(vaddr) >= u128::from(span.0)
                && u128::from(vaddr) + u128::from(size) <= u128::from(span.1)
        };
        let expected = relro.is_none_or(|(vaddr, size)| inside(vaddr, size))
            && tls.is_none_or(|t| inside(t.vaddr, t.filesz));
        let checked = super::ranges_in_span(span, relro, tls.as_ref());
        assert_eq!(checked.is_ok(), expected);
        assert!(checked.is_ok() || checked == Err(super::ElfError::SegmentOverflow));
    }

    /// `relro_span` is the first `PT_GNU_RELRO` header of a table of at most
    /// two. Unwind bound 3, as above.
    #[kani::proof]
    #[kani::unwind(3)]
    fn the_relro_span_is_the_first_relro_header()
    {
        let data = image::<IMAGE>();
        if let Some((ehdr, data)) = accepted(&data)
        {
            property::relro_holds(&ehdr, data);
        }
    }

    /// The base of the table's walks: `rela_table` on a table of at most two
    /// headers whose `PT_DYNAMIC` segment starts right after it and holds at
    /// most two 16-byte entries (a tag, and a later one that replaces it or
    /// ends the walk). Two entries cannot name the three tags a table needs,
    /// so this proof reaches the refusals and the empty table; the request a
    /// summary of any tags makes, and its resolution through any `PT_LOAD`
    /// header, are the step proofs'. Every other field is any value. The
    /// longest loops are the walks of the two headers and the two entries, so
    /// an unwind bound of 3 covers them.
    #[kani::proof]
    #[kani::unwind(3)]
    fn the_relocation_table_is_located_as_its_tags_say()
    {
        let data = image::<{ IMAGE + 32 }>();
        for at in [64, 64 + 56]
        {
            let ty = u32::from_le_bytes(data[at..at + 4].try_into().unwrap());
            let offset = u64::from_le_bytes(data[at + 8..at + 16].try_into().unwrap());
            kani::assume(ty != PT_DYNAMIC || offset == IMAGE as u64);
        }
        let len: usize = kani::any();
        kani::assume(len <= data.len());
        let data = &data[..len];
        if let Ok((ehdr, _)) = validate_executable(data, machine())
        {
            property::dynamic_holds(&ehdr, data);
        }
    }

    /// Any record decodes to the fields at its offsets. No loop.
    #[kani::proof]
    fn every_record_decodes_to_its_fields()
    {
        property::decode_holds(&kani::any());
    }

    /// The record walk and its validation hold on the first `len` of any
    /// `RECORDS` bytes, for any machine and span. The longest loop is the
    /// walk of the two records, so an unwind bound of 3 covers it.
    #[kani::proof]
    #[kani::unwind(3)]
    fn every_bounded_table_is_validated_by_its_records()
    {
        let table: [u8; RECORDS] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= RECORDS);
        property::relocs_holds(&table[..len], kani::any(), kani::any(), kani::any());
    }

    /// The application holds on the first `len` of any `RECORDS` bytes, for
    /// any machine and bias, into a span of any link VA and up to `SPAN` (16)
    /// bytes: room for a target inside, one across its end, one past it, and
    /// two that overlap. The longest loops are the walk of the two records
    /// and the compare of the span's two words, so an unwind bound of 3
    /// covers them.
    #[kani::proof]
    #[kani::unwind(3)]
    fn every_bounded_table_is_applied_as_its_records_say()
    {
        const SPAN: usize = 16;
        let table: [u8; RECORDS] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= RECORDS);
        property::apply_holds::<SPAN>(
            &table[..len],
            kani::any(),
            kani::any(),
            kani::any(),
            kani::any(),
        );
    }

    /// The base of the note walk: it finds the stack note in the first `len`
    /// of any 48 bytes, up to four records of a bare 12-byte header, or the
    /// stack note's 28 bytes and a bare header before or after it; a walk of
    /// any length is the note-step proof's. The longest loops are the walk of
    /// four records and the compare of the owner's 6 bytes, so an unwind bound
    /// of 7 covers them.
    #[kani::proof]
    #[kani::unwind(7)]
    fn every_bounded_note_walk_finds_its_note()
    {
        let notes: [u8; 48] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= notes.len());
        property::note_walk_holds(&notes[..len], &property::STACK);
    }

    /// The section name at any offset of the first `len` of any 24 bytes,
    /// room for the 18-byte name and its NUL at offsets 0 to 5, is compared
    /// with the stack note's section name byte for byte. The longest loop is
    /// the compare of its 19 bytes, so an unwind bound of 20 covers it.
    #[kani::proof]
    #[kani::unwind(20)]
    fn every_section_name_is_compared_at_its_place()
    {
        let strtab: [u8; 24] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= strtab.len());
        property::section_name_holds(&strtab[..len], kani::any(), &property::STACK);
    }

    /// An image of a header, at most two section headers at offset 64, an
    /// 8-byte region for the name table and a 24-byte one for the note section
    /// after them, each section header placing its section within its region;
    /// every other field any value. A section's walk is then one record of
    /// `SHORT` or two bare headers long; a longer walk, at any place, is
    /// `every_bounded_note_walk_finds_its_note`'s.
    const NOTE_IMAGE: usize = 64 + 2 * 64 + 8 + 24;

    /// The first `len` of any `NOTE_IMAGE` bytes so placed, and the header
    /// they decode to, accepted or not, since the locators read any header.
    fn note_image(data: &mut [u8; NOTE_IMAGE]) -> Option<(super::Elf64Ehdr, &[u8])>
    {
        data[40..48].copy_from_slice(&64u64.to_le_bytes());
        data[58..60].copy_from_slice(&64u16.to_le_bytes());
        kani::assume(u16::from_le_bytes([data[60], data[61]]) <= 2);
        let strndx = u16::from_le_bytes([data[62], data[63]]);
        for (index, at) in [(0u16, 64usize), (1, 128)]
        {
            let offset = u64::from_le_bytes(data[at + 24..at + 32].try_into().unwrap());
            let size = u64::from_le_bytes(data[at + 32..at + 40].try_into().unwrap());
            let (region, room): (u64, u64) = if index == strndx { (192, 8) } else { (200, 24) };
            kani::assume(offset == region && size <= room);
        }
        let len: usize = kani::any();
        kani::assume(len <= NOTE_IMAGE);
        let data = &data[..len];
        decode_ehdr(data).map(|ehdr| (ehdr, data))
    }

    /// The descriptor check of `parse_stack_note` reads the page count of an
    /// eight-byte descriptor and nothing of a descriptor of any other length
    /// up to 12 bytes, past the eight. No loop.
    #[kani::proof]
    fn every_stack_descriptor_is_read_by_its_length()
    {
        let desc: [u8; 12] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= desc.len());
        property::stack_pages_holds(&desc[..len]);
    }

    /// The descriptor check of `check_release`, `release_of`, reads the
    /// release of a descriptor of `process_abi::RELEASE_NOTE_DESC_BYTES` and
    /// nothing of a descriptor of any other length up to four bytes past it.
    /// No loop.
    #[kani::proof]
    fn every_release_descriptor_is_read_by_its_length()
    {
        let desc: [u8; process_abi::RELEASE_NOTE_DESC_BYTES + 4] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= desc.len());
        property::release_of_holds(&desc[..len]);
    }

    /// Any release.
    fn release() -> process_abi::Release
    {
        process_abi::Release {
            major: kani::any(),
            minor: kani::any(),
            patch: kani::any(),
        }
    }

    /// `served` judges every release against every range of served releases
    /// by release order. No loop.
    #[kani::proof]
    fn every_release_is_served_by_its_order()
    {
        property::served_holds(release(), release(), release());
    }

    /// The note the locator proofs look for: the stack note's type under a
    /// two-byte section name and a one-byte owner.
    const SHORT: property::Note = property::Note {
        section: ".n",
        owner: b"o",
        ntype: property::STACK.ntype,
    };

    /// `find_note` finds the note the walk finds. The longest loops are the
    /// walk of two records and the two section headers, so an unwind bound of
    /// 3 covers every loop.
    #[kani::proof]
    #[kani::unwind(3)]
    #[kani::solver(cadical)]
    fn the_note_is_located_as_the_walk_finds_it()
    {
        let mut data: [u8; NOTE_IMAGE] = kani::any();
        if let Some((ehdr, data)) = note_image(&mut data)
        {
            property::notes_holds(&ehdr, data, &SHORT);
        }
    }

    /// The note-section buffer of the streaming proofs: smaller than the
    /// note region, so a section that fills it and one that does not are both
    /// within the bounds.
    const PROOF_BUF: usize = 16;

    /// The section-name table buffer of the streaming proofs: room for the
    /// 8-byte name table region, so a table that fits and one that does not
    /// are both within the bounds.
    const PROOF_STRTAB: usize = 4;

    /// `find_note_streaming` finds the note the walk finds. Unwind bound 3, as
    /// above.
    #[kani::proof]
    #[kani::unwind(3)]
    #[kani::solver(cadical)]
    fn the_streamed_note_is_located_as_the_walk_finds_it()
    {
        let mut data: [u8; NOTE_IMAGE] = kani::any();
        if let Some((ehdr, data)) = note_image(&mut data)
        {
            property::streaming_holds::<PROOF_BUF, PROOF_STRTAB>(&ehdr, data, &SHORT);
        }
    }

    /// `find_note_streaming` finds nothing through a failed or a short read.
    /// Unwind bound 3, as above.
    #[kani::proof]
    #[kani::unwind(3)]
    #[kani::solver(cadical)]
    fn no_note_is_streamed_through_a_failed_read()
    {
        let mut data: [u8; NOTE_IMAGE] = kani::any();
        if let Some((ehdr, data)) = note_image(&mut data)
        {
            property::failed_reads_hold::<PROOF_BUF, PROOF_STRTAB>(&ehdr, data, &SHORT);
        }
    }

    /// Each program-header step on any header and any state: a segment and a
    /// template read in an image of any length, the span widened from any
    /// span, the first RELRO and dynamic headers taken, and any table resolved
    /// in a file of any size. No loop.
    #[kani::proof]
    fn every_program_header_steps_as_its_folds_say()
    {
        property::phdr_steps_hold(
            &kani::any(),
            kani::any(),
            kani::any(),
            kani::any(),
            kani::any(),
        );
    }

    /// The dynamic walk's step on any entry from a summary of any tags. No
    /// loop.
    #[kani::proof]
    fn every_dynamic_entry_steps_as_the_walk_says()
    {
        let before = property::Tags {
            rela: kani::any(),
            relasz: kani::any(),
            relaent: kani::any(),
            pltrelsz: kani::any(),
            jmprel: kani::any(),
            rel: kani::any(),
            relr: kani::any(),
        };
        property::dynamic_step_holds(&kani::any(), &before);
        property::request_holds(&before);
    }

    /// The record walks' steps on any record: taken by any type, and applied
    /// into a span of up to 16 bytes from any link VA. The longest loop is the
    /// compare of the span's two words, so an unwind bound of 3 covers it.
    #[kani::proof]
    #[kani::unwind(3)]
    fn every_record_steps_as_its_walks_say()
    {
        let bytes = kani::any();
        property::record_step_holds(&bytes, kani::any());
        property::apply_step_holds::<16>(&bytes, kani::any(), kani::any(), kani::any());
    }

    /// The note walk's step at any offset of the first `len` of any 48 bytes,
    /// room for the stack note's 28 bytes at offsets 0 to 20 and a header to
    /// 36: the record there judged for the stack note. The longest loop is the
    /// compare of the owner's 6 bytes and its NUL, so an unwind bound of 8
    /// covers it.
    #[kani::proof]
    #[kani::unwind(8)]
    fn every_note_record_steps_as_the_walk_says()
    {
        let notes: [u8; 48] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= notes.len());
        property::note_step_holds(&notes[..len], kani::any(), &property::STACK);
    }

    /// The section walk's step on any section header against the first `len`
    /// of any 24 bytes as the name table, as in
    /// `every_section_name_is_compared_at_its_place`. Unwind bound 20, as
    /// there.
    #[kani::proof]
    #[kani::unwind(20)]
    fn every_section_header_steps_as_the_walk_says()
    {
        let strtab: [u8; 24] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= strtab.len());
        property::section_step_holds(&kani::any(), &strtab[..len], &property::STACK);
    }

    /// A section header at any place, index and entry size is read from its 64
    /// bytes, in memory and streamed, when they lie inside the data, of up to
    /// one header's bytes and 8 more, and refused otherwise. No loop: the place
    /// is `shoff + index * shentsize`, all three any value, so a read inside
    /// the data, one across its end and one whose place overflows are each
    /// reached within one header's room.
    #[kani::proof]
    fn every_section_header_is_read_at_its_place()
    {
        let data: [u8; 64 + 8] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= data.len());
        property::shdr_read_holds(&data[..len], kani::any(), kani::any(), kani::any());
    }

    /// A file range at any offset, of any size, is sliced from the first `len`
    /// of any 32 bytes when it lies inside them, and one of up to 16 bytes is
    /// read through a reader of them when it lies inside them and the file
    /// size. No loop.
    #[kani::proof]
    fn every_file_range_is_read_at_its_place()
    {
        let data: [u8; 32] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= data.len());
        property::range_read_holds::<16>(
            &data[..len],
            kani::any(),
            kani::any(),
            kani::any(),
            kani::any(),
        );
    }
}
