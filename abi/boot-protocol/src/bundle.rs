// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// abi/boot-protocol/src/bundle.rs

//! Wire format for the bootloader bundle (`\EFI\seraph\bootstrap.bundle`).
//!
//! The bundle is a single ESP file that packs the userspace init binary and
//! every boot module into one contiguous container. The bootloader reads the
//! file, parses this header layout, verifies the bundle's signed index
//! ([`INDEX_ENTRY_NAME`]) and every entry it names as a signed object
//! (docs/signing.md), ELF-loads the body of the entry named
//! [`INIT_ENTRY_NAME`] into [`crate::BootInfo::init_image`], and exposes the
//! remaining entries but the index verbatim, trailers included, through
//! [`crate::BootInfo::modules`] using the same name strings.
//!
//! Layout (little-endian, packed by [`BundleHeader`] field order):
//!
//! 1. Header at offset 0: [`MAGIC`], [`VERSION`], `entry_count`.
//! 2. Entry headers starting at [`HEADER_SIZE`]: `entry_count` ×
//!    [`BundleEntryHeader`] back-to-back (no padding between).
//! 3. Bodies follow the entry headers. Each entry's body starts at the
//!    file offset its header records and runs for `size` bytes. Body
//!    placement MUST be 4096-byte aligned ([`BODY_ALIGNMENT`]) so the
//!    bootloader can map a body slice as a page-aligned region without
//!    copying. Bodies MUST be in entry-header order at strictly ascending
//!    offsets, each starting at or past the page boundary after the end of
//!    the body before it, so no two bodies share a page; the bootloader
//!    refuses any other layout.
//!
//! Producers (xtask) and consumers (bootloader) both depend on this module
//! so the format constants do not drift.

/// 8-byte little-endian magic identifying a Seraph bootstrap bundle.
pub const MAGIC: [u8; 8] = *b"SRPHBNDL";

/// Bundle format version. Incremented on any non-backwards-compatible
/// layout change.
///
/// v2: [`ENTRY_NAME_LEN`] rose from 32 to 256, so [`ENTRY_HEADER_SIZE`]
///     rose from 48 to 272.
pub const VERSION: u32 = 2;

/// Length of [`BundleEntryHeader::name`], and of
/// [`crate::BootModule::name`], so the bootloader copies the name straight
/// through: `objsig::NAME_MAX`, the longest name an object is signed under,
/// so the field holds every install path whole. This crate depends on
/// nothing, so the bootloader and xtask, which see both, assert the two are
/// equal.
///
/// The value is an ABI width of the bundle wire format (it fixes
/// [`ENTRY_HEADER_SIZE`]).
pub const ENTRY_NAME_LEN: usize = 256;

/// Bundle body alignment in bytes. The bootloader allocates the whole
/// bundle as one UEFI page region, then exposes each entry as a slice at
/// `bundle_base + offset`; the alignment lets that slice be page-mapped
/// without an intermediate copy.
pub const BODY_ALIGNMENT: u64 = 4096;

/// Reserved bundle entry name identifying the userspace init binary.
///
/// The bootloader ELF-parses the entry whose name matches this constant
/// (after NUL trimming) and places the result in
/// [`crate::BootInfo::init_image`]. Exactly one entry MUST carry this
/// name; absence is a hard boot failure. Every other entry MUST be named by
/// an install path (`objsig::name_is_install_path`), so none carries the
/// name [`crate::TRUST_STORE_MODULE`], which the bootloader reserves for the
/// module it adds.
pub const INIT_ENTRY_NAME: &[u8] = b"init";

/// The prefix of the name of every bundle entry that is configuration: the
/// bootloader verifies an entry whose install path lies under `/system/config/`,
/// outside [`PLATFORM_TABLE_PREFIX`], in the configuration role, the
/// boot policy and the index ([`POLICY_ENTRY_NAME`], [`INDEX_ENTRY_NAME`])
/// in configuration or boot-configuration, and every other entry but
/// [`INIT_ENTRY_NAME`] in the boot-module role
/// (docs/signing.md § Which Stage Verifies What).
pub const CONFIG_PREFIX: &[u8] = b"/system/config/";

/// The prefix of the name of every platform description table a bundle
/// carries: a data object devmgr applies, which keeps the boot-module role a
/// bundle entry has, so a key trusted for configuration alone supplies none.
/// devmgr takes a boot module as a table only under this prefix.
pub const PLATFORM_TABLE_PREFIX: &[u8] = b"/system/config/devmgr/platform/";

/// Name of the bundle entry that holds the boot-time policy
/// (docs/signing.md § Configuration), a configuration entry
/// ([`CONFIG_PREFIX`]) the bootloader verifies in configuration or
/// boot-configuration (`objsig::RoleSet::BOOT_POLICY`). Exactly one entry
/// MUST carry this name: a requirement the policy sets would be turned off by
/// a bundle without the entry, so the bootloader refuses a bundle without
/// it, as it refuses any name twice.
pub const POLICY_ENTRY_NAME: &[u8] = b"/system/config/boot/policy.conf";

/// Name of the bundle entry that holds the bundle's signed index
/// (docs/signing.md § Which Stage Verifies What), a configuration entry
/// ([`CONFIG_PREFIX`]) the bootloader verifies in configuration or
/// boot-configuration (`objsig::RoleSet::BOOT_POLICY`): `objsig::index`'s
/// format under its bundle names, naming every other entry with the SHA-512
/// of its body. The header is the
/// one unsigned part of the bundle, so the bootloader acts on no entry the
/// index does not name with its body, refuses a bundle that lacks an entry it
/// names, and refuses a bundle without the index or with two.
pub const INDEX_ENTRY_NAME: &[u8] = b"/system/config/boot/bundle.index";

/// Whether the bundle entry `name` (NUL-trimmed) is configuration, verified
/// in the configuration role, or for [`POLICY_ENTRY_NAME`] and
/// [`INDEX_ENTRY_NAME`] in configuration or boot-configuration: an install
/// path under [`CONFIG_PREFIX`] that is not a platform description table
/// ([`is_platform_table`]).
#[must_use]
pub fn is_configuration(name: &[u8]) -> bool
{
    name.starts_with(CONFIG_PREFIX) && !is_platform_table(name)
}

/// Whether the bundle entry `name` (NUL-trimmed) is a platform description
/// table: an install path under [`PLATFORM_TABLE_PREFIX`].
#[must_use]
pub fn is_platform_table(name: &[u8]) -> bool
{
    name.starts_with(PLATFORM_TABLE_PREFIX)
}

/// On-disk size of [`BundleHeader`] in bytes.
///
/// `magic (8) + version (4) + entry_count (4)` with no padding.
pub const HEADER_SIZE: usize = 16;

/// On-disk size of [`BundleEntryHeader`] in bytes.
///
/// `name (256) + offset (8) + size (8)` with no padding.
pub const ENTRY_HEADER_SIZE: usize = ENTRY_NAME_LEN + 8 + 8;

/// Bundle file header.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct BundleHeader
{
    /// Must equal [`MAGIC`].
    pub magic: [u8; 8],
    /// Must equal [`VERSION`].
    pub version: u32,
    /// Number of [`BundleEntryHeader`] records that follow.
    ///
    /// The `u32` is an ABI width of the wire format; the binding bound on the
    /// module count is [`crate::MAX_BOOT_MODULES`].
    pub entry_count: u32,
}

/// Per-entry header. `entry_count` of these follow [`BundleHeader`] back to
/// back; each one records where its body lives inside the file.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct BundleEntryHeader
{
    /// Entry name: [`INIT_ENTRY_NAME`], or the install path of the file the
    /// entry copies, NUL-padded. Producers MUST write the name's bytes from
    /// index 0 and fill the remainder with zeros; consumers MUST trim at the
    /// first NUL before comparison. A name of [`ENTRY_NAME_LEN`] bytes has no
    /// NUL.
    pub name: [u8; ENTRY_NAME_LEN],
    /// Byte offset within the bundle file at which the body starts. MUST
    /// be a multiple of [`BODY_ALIGNMENT`].
    pub offset: u64,
    /// Body length in bytes (no padding included).
    pub size: u64,
}

/// Reasons [`parse_header`] may reject a bundle slice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BundleError
{
    /// The slice is too short to hold the file header or to contain all
    /// declared entry headers.
    TooSmall,
    /// The first eight bytes do not match [`MAGIC`].
    BadMagic,
    /// The version field does not match [`VERSION`].
    BadVersion,
    /// An entry's `[offset, offset + size)` range extends past the end of
    /// the slice.
    EntryOutOfBounds,
    /// An entry's `offset` is not aligned to [`BODY_ALIGNMENT`].
    EntryMisaligned,
}

/// Parse the header and entry-header array from a bundle byte slice.
///
/// Validates the header and every entry header and returns the parsed
/// `BundleHeader`; read entries with [`entry_at`]. Bodies are not validated
/// beyond bounds and alignment. Fields are decoded byte-wise little-endian,
/// so the slice need not be aligned.
///
/// # Errors
///
/// Returns [`BundleError`] if the magic, version, length, alignment, or
/// any entry's bounds fail validation.
pub fn parse_header(bytes: &[u8]) -> Result<BundleHeader, BundleError>
{
    let (header, entry_count) = parse_file_header(bytes)?;

    let entries_off = HEADER_SIZE;
    let entries_byte_len = (entry_count as usize)
        .checked_mul(ENTRY_HEADER_SIZE)
        .ok_or(BundleError::TooSmall)?;
    let entries_end = entries_off
        .checked_add(entries_byte_len)
        .ok_or(BundleError::TooSmall)?;

    let entries = bytes
        .get(entries_off..entries_end)
        .ok_or(BundleError::TooSmall)?;
    let (headers, _) = entries.as_chunks::<ENTRY_HEADER_SIZE>();
    for raw in headers
    {
        check_entry(&read_entry_header(raw), bytes.len())?;
    }

    Ok(header)
}

/// One step of [`parse_header`]'s walk of the entry headers: refuse `entry`
/// when its `offset` is not a multiple of [`BODY_ALIGNMENT`]
/// (`EntryMisaligned`) or its body `[offset, offset + size)` does not lie
/// inside a bundle of `len` bytes (`EntryOutOfBounds`). The step reads
/// one entry and the bundle's length alone and carries nothing to the next,
/// so the bounded proofs prove it on any entry (docs/testing.md § Bounded
/// verification, Parser proofs).
pub(crate) fn check_entry(entry: &BundleEntryHeader, len: usize) -> Result<(), BundleError>
{
    if !entry.offset.is_multiple_of(BODY_ALIGNMENT)
    {
        return Err(BundleError::EntryMisaligned);
    }
    let body_end = entry
        .offset
        .checked_add(entry.size)
        .ok_or(BundleError::EntryOutOfBounds)?;
    if body_end > len as u64
    {
        return Err(BundleError::EntryOutOfBounds);
    }
    Ok(())
}

/// Read the file header (magic + version + `entry_count`) without validating
/// any per-entry bounds. Returns the header and the validated entry count.
fn parse_file_header(bytes: &[u8]) -> Result<(BundleHeader, u32), BundleError>
{
    let Some((head, _)) = bytes.split_first_chunk::<HEADER_SIZE>()
    else
    {
        return Err(BundleError::TooSmall);
    };
    // Bound byte by byte: Kani cannot model a sub-array binding
    // (`magic @ ..`), which the bounded proofs below reach.
    let [
        m0,
        m1,
        m2,
        m3,
        m4,
        m5,
        m6,
        m7,
        v0,
        v1,
        v2,
        v3,
        c0,
        c1,
        c2,
        c3,
    ] = *head;
    let magic = [m0, m1, m2, m3, m4, m5, m6, m7];
    if magic != MAGIC
    {
        return Err(BundleError::BadMagic);
    }
    let version = u32::from_le_bytes([v0, v1, v2, v3]);
    if version != VERSION
    {
        return Err(BundleError::BadVersion);
    }
    let entry_count = u32::from_le_bytes([c0, c1, c2, c3]);
    Ok((
        BundleHeader {
            magic,
            version,
            entry_count,
        },
        entry_count,
    ))
}

/// Decode one entry header from its [`ENTRY_HEADER_SIZE`] on-disk bytes.
#[must_use]
pub fn read_entry_header(bytes: &[u8; ENTRY_HEADER_SIZE]) -> BundleEntryHeader
{
    let [
        ..,
        o0,
        o1,
        o2,
        o3,
        o4,
        o5,
        o6,
        o7,
        s0,
        s1,
        s2,
        s3,
        s4,
        s5,
        s6,
        s7,
    ] = *bytes;
    // The name is the header's first ENTRY_NAME_LEN bytes, which an
    // ENTRY_HEADER_SIZE array always holds, so the fallback is never taken.
    // It is read as a chunk because Kani cannot model a sub-array binding
    // (`name @ ..`), which the bounded proofs below reach.
    let name = bytes
        .first_chunk::<ENTRY_NAME_LEN>()
        .copied()
        .unwrap_or([0; ENTRY_NAME_LEN]);
    BundleEntryHeader {
        name,
        offset: u64::from_le_bytes([o0, o1, o2, o3, o4, o5, o6, o7]),
        size: u64::from_le_bytes([s0, s1, s2, s3, s4, s5, s6, s7]),
    }
}

/// Read one entry header by index from a bundle slice [`parse_header`]
/// accepted.
///
/// Returns `None` when the slice holds no valid file header, when `index` is
/// not below its `entry_count`, or when the slice is too short to hold that
/// entry header.
#[must_use]
pub fn entry_at(bytes: &[u8], index: u32) -> Option<BundleEntryHeader>
{
    let (_, entry_count) = parse_file_header(bytes).ok()?;
    if index >= entry_count
    {
        return None;
    }
    let off = (index as usize)
        .checked_mul(ENTRY_HEADER_SIZE)?
        .checked_add(HEADER_SIZE)?;
    let raw = bytes.get(off..)?.first_chunk::<ENTRY_HEADER_SIZE>()?;
    Some(read_entry_header(raw))
}

/// Trim a NUL-padded name to its non-NUL prefix.
#[must_use]
pub fn name_str(name: &[u8; ENTRY_NAME_LEN]) -> &[u8]
{
    // `split` always yields a first item: the bytes before the first NUL, or
    // the whole name when it holds none.
    name.split(|&b| b == 0).next().unwrap_or(name)
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect caught: an entry outside `/system/config/` whose first component only
    // begins with `config` verified as configuration, or a configuration
    // entry verified as a boot module.
    #[test]
    fn configuration_is_an_install_path_under_config()
    {
        assert!(is_configuration(POLICY_ENTRY_NAME));
        assert!(is_configuration(b"/system/config/init/log-levels.conf"));
        for name in [
            &b"/configs/x"[..],
            b"/system/config",
            b"/system/services/devmgr",
            b"init",
            b"config/x",
        ]
        {
            assert!(!is_configuration(name), "{name:?}");
        }
    }

    // Defect caught: a platform description table verified in the
    // configuration role, so a key trusted for configuration alone supplies
    // a table devmgr applies, or a configuration file taken as a table.
    #[test]
    fn a_platform_table_is_a_boot_module_and_nothing_else_is_a_table()
    {
        let table = b"/system/config/devmgr/platform/qemu-virt.platform";
        assert!(is_platform_table(table));
        assert!(!is_configuration(table));
        for name in [
            POLICY_ENTRY_NAME,
            b"/system/config/init/log-levels.conf",
            b"/system/config/svcmgr/services/x.svc",
            b"/system/config/devmgr/platform",
            b"/system/config/devmgr/platformx/t",
            b"/system/services/drivers/virtio-blk",
        ]
        {
            assert!(!is_platform_table(name), "{name:?}");
        }
    }

    /// The fixture's body offset: the header and one entry header, padded to
    /// [`BODY_ALIGNMENT`].
    const BODY_OFFSET: usize = 4096;
    const _: () = assert!(BODY_OFFSET as u64 == BODY_ALIGNMENT);

    /// Total fixture size: the body offset plus a five-byte body.
    const FIXTURE_LEN: usize = BODY_OFFSET + 5;

    /// Build a minimal valid bundle in place: one entry named `"init"` whose
    /// body is the byte string `b"hello"` placed at offset 4096. The
    /// fixture lives on the stack so the tests stay `no_std`-clean.
    fn fixture() -> [u8; FIXTURE_LEN]
    {
        let mut buf = [0u8; FIXTURE_LEN];
        buf[0..8].copy_from_slice(&MAGIC);
        buf[8..12].copy_from_slice(&VERSION.to_le_bytes());
        buf[12..16].copy_from_slice(&1u32.to_le_bytes());
        buf[HEADER_SIZE..HEADER_SIZE + 4].copy_from_slice(b"init");
        let off_field = HEADER_SIZE + ENTRY_NAME_LEN;
        buf[off_field..off_field + 8].copy_from_slice(&BODY_ALIGNMENT.to_le_bytes());
        let size_field = off_field + 8;
        buf[size_field..size_field + 8].copy_from_slice(&5u64.to_le_bytes());
        buf[BODY_OFFSET..FIXTURE_LEN].copy_from_slice(b"hello");
        buf
    }

    #[test]
    fn parse_header_accepts_valid_bundle()
    {
        let buf = fixture();
        let hdr = parse_header(&buf).expect("valid bundle");
        assert_eq!(hdr.magic, MAGIC);
        assert_eq!(hdr.version, VERSION);
        assert_eq!(hdr.entry_count, 1);
    }

    #[test]
    fn parse_header_rejects_short_input()
    {
        let err = parse_header(&[0u8; 4]).unwrap_err();
        assert_eq!(err, BundleError::TooSmall);
    }

    #[test]
    fn parse_header_rejects_bad_magic()
    {
        let mut buf = fixture();
        buf[0] = b'X';
        assert_eq!(parse_header(&buf).unwrap_err(), BundleError::BadMagic);
    }

    #[test]
    fn parse_header_rejects_bad_version()
    {
        let mut buf = fixture();
        buf[8..12].copy_from_slice(&999u32.to_le_bytes());
        assert_eq!(parse_header(&buf).unwrap_err(), BundleError::BadVersion);
    }

    #[test]
    fn parse_header_rejects_misaligned_body()
    {
        let mut buf = fixture();
        let off_bytes = 100u64.to_le_bytes();
        buf[HEADER_SIZE + ENTRY_NAME_LEN..HEADER_SIZE + ENTRY_NAME_LEN + 8]
            .copy_from_slice(&off_bytes);
        assert_eq!(
            parse_header(&buf).unwrap_err(),
            BundleError::EntryMisaligned
        );
    }

    #[test]
    fn parse_header_rejects_body_out_of_bounds()
    {
        let mut buf = fixture();
        let big = (buf.len() as u64) * 2;
        let size_off = HEADER_SIZE + ENTRY_NAME_LEN + 8;
        buf[size_off..size_off + 8].copy_from_slice(&big.to_le_bytes());
        assert_eq!(
            parse_header(&buf).unwrap_err(),
            BundleError::EntryOutOfBounds
        );
    }

    #[test]
    fn entry_at_decodes_name_offset_size()
    {
        let buf = fixture();
        let entry = entry_at(&buf, 0).expect("entry 0");
        assert_eq!(&entry.name[..4], b"init");
        assert_eq!(entry.offset, BODY_ALIGNMENT);
        assert_eq!(entry.size, 5);
    }

    #[test]
    fn entry_at_refuses_index_past_entry_count()
    {
        let buf = fixture();
        assert!(entry_at(&buf, 1).is_none());
        assert!(entry_at(&buf, u32::MAX).is_none());
    }

    #[test]
    fn entry_at_refuses_truncated_slice()
    {
        let buf = fixture();
        assert!(entry_at(&buf[..HEADER_SIZE + ENTRY_HEADER_SIZE - 1], 0).is_none());
        assert!(entry_at(&buf[..HEADER_SIZE - 1], 0).is_none());
    }

    #[test]
    fn parse_header_rejects_truncated_entry_table()
    {
        let mut buf = fixture();
        buf[12..16].copy_from_slice(&2u32.to_le_bytes());
        let short = &buf[..HEADER_SIZE + ENTRY_HEADER_SIZE + 10];
        assert_eq!(parse_header(short).unwrap_err(), BundleError::TooSmall);
    }

    // ABI contract: the entry header's size is part of [`VERSION`].
    #[test]
    fn entry_header_size_is_stable()
    {
        assert_eq!(ENTRY_HEADER_SIZE, 272);
        assert_eq!(ENTRY_HEADER_SIZE, core::mem::size_of::<BundleEntryHeader>());
    }

    #[test]
    fn name_str_without_nul_is_whole_name()
    {
        let name = [b'a'; ENTRY_NAME_LEN];
        assert_eq!(name_str(&name), &name[..]);
    }

    #[test]
    fn name_str_trims_at_first_nul()
    {
        let mut name = [0u8; ENTRY_NAME_LEN];
        name[..4].copy_from_slice(b"init");
        assert_eq!(name_str(&name), b"init");
    }
}

/// Bounded proofs of the bundle parsers' contract (docs/testing.md § Bounded
/// verification, Parser proofs).
///
/// Each proof runs one of the property's checks on every input up to its
/// bound. [`parse_header`]'s walk of the entry headers is the one loop over
/// input of any length, and each of its steps, [`check_entry`], reads one
/// entry and the bundle's length alone and carries nothing to the next: the
/// walk's state is only that no entry was refused yet, which it starts in.
/// The step proof proves the step on any entry in a bundle of any length, so
/// by induction the walk refuses at the first entry the step refuses, over a
/// table of any length. The header proof runs the whole parse, file header,
/// count bound and walk, on inputs of up to two entries, which reach the
/// walk's start, a step after one that passed, and every refusal. What lies
/// outside the proofs is the code that drives the steps and feeds them: the
/// loop of `parse_header` over the `as_chunks` of the entry array, the loop
/// that drives [`entry_at`] over every index, and the one that hands the
/// property each index and each entry's name. The fuzz target
/// `boot-protocol` and the replay of the checked-in inputs check them.
#[cfg(kani)]
mod proofs
{
    use super::{BundleEntryHeader, ENTRY_HEADER_SIZE, ENTRY_NAME_LEN, HEADER_SIZE};
    use crate::property;

    /// The longest input the proofs read: the file header and two entry
    /// headers.
    const MAX_LEN: usize = HEADER_SIZE + 2 * ENTRY_HEADER_SIZE;

    /// The header contract holds on the first `len` bytes of any
    /// `MAX_LEN`-byte input, for every `len` up to it and so every
    /// `entry_count` the slice can hold, with every offset and size: a body
    /// aligned to `BODY_ALIGNMENT` lies inside such a slice only at offset 0,
    /// and every other one is refused, so both outcomes of each entry's
    /// checks are reached. The longest loops are the compare of the 8-byte
    /// magic and the walk of at most two entries, so an unwind bound of 9
    /// covers them.
    #[kani::proof]
    #[kani::unwind(9)]
    fn every_bundle_holds_the_header_contract()
    {
        let bytes: [u8; MAX_LEN] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= MAX_LEN);
        property::header_holds(&bytes[..len]);
    }

    /// Step of the entry walk: [`super::check_entry`] keeps its contract on
    /// any entry, of any offset and size, in a bundle of any length up to
    /// `usize::MAX`. No loop.
    #[kani::proof]
    fn each_entry_the_walk_checks_holds_the_step_contract()
    {
        let entry = BundleEntryHeader {
            name: kani::any(),
            offset: kani::any(),
            size: kani::any(),
        };
        property::entry_check_holds(&entry, kani::any());
    }

    /// The entry's place holds for entry `index` on the first `len` bytes of
    /// any `MAX_LEN`-byte input, `len` up to it, with every count:
    /// [`super::entry_at`] answers exactly when the index is listed and its
    /// header lies whole in the slice, and reads the offset and size at that
    /// header's place. The index is a constant of each harness below, so the
    /// entry is read at a fixed offset, and each harness checks one index, so
    /// no harness carries another index's state. The decode of the header's
    /// bytes, its name among them, is the header-decode proof's, on any bytes;
    /// `entry_at` hands that decode the one chunk whose offset and size words
    /// this proof places. The longest loops are the compares of the 8-byte
    /// magic, so an unwind bound of 9 covers every loop.
    fn entry_place_holds_at(index: u32)
    {
        let bytes: [u8; MAX_LEN] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= MAX_LEN);
        let _ = property::entry_place_holds(&bytes[..len], index);
    }

    /// An entry header decodes from any [`ENTRY_HEADER_SIZE`] bytes as its
    /// layout says: the name its first `ENTRY_NAME_LEN` bytes, then the offset
    /// and the size, little-endian. The longest loop is the check of the
    /// 256-byte name at fixed indices, so an unwind bound of 257 covers it.
    #[kani::proof]
    #[kani::unwind(257)]
    fn every_entry_header_decodes_as_its_layout()
    {
        let raw: [u8; ENTRY_HEADER_SIZE] = kani::any();
        property::entry_header_holds(&raw);
    }

    /// The entry's place holds for the first entry, at byte `HEADER_SIZE`.
    #[kani::proof]
    #[kani::unwind(9)]
    fn the_first_entry_holds_the_entry_contract()
    {
        entry_place_holds_at(0);
    }

    /// The entry's place holds for the second entry, after one the input
    /// can hold whole.
    #[kani::proof]
    #[kani::unwind(9)]
    fn the_second_entry_holds_the_entry_contract()
    {
        entry_place_holds_at(1);
    }

    /// The entry's place holds for index 2, the first whose entry header
    /// starts at or past byte `MAX_LEN`, the input's end. Every index from 2
    /// up lies past the input, so this harness and the one of `u32::MAX`, the
    /// last, stand for them.
    #[kani::proof]
    #[kani::unwind(9)]
    fn the_first_entry_past_the_input_holds_the_entry_contract()
    {
        entry_place_holds_at(2);
    }

    /// The entry's place holds for `u32::MAX`, the last index, whose offset
    /// no `usize` arithmetic of the parser may wrap into the input.
    #[kani::proof]
    #[kani::unwind(9)]
    fn the_last_index_holds_the_entry_contract()
    {
        entry_place_holds_at(u32::MAX);
    }

    /// The name contract holds on every name: the trim stops at the first
    /// NUL and keeps the whole name without one. The check is made at any
    /// one index of the name, so it holds at each; the longest loop is the
    /// trim's scan of the 256-byte name, so an unwind bound of 257 covers it.
    #[kani::proof]
    #[kani::unwind(257)]
    fn every_name_holds_the_name_contract()
    {
        let name: [u8; ENTRY_NAME_LEN] = kani::any();
        property::name_holds_at(&name, kani::any());
    }
}
