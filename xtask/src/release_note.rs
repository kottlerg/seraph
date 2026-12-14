// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/release_note.rs

//! The release note every binary on an image declares (abi/process-abi/README.md
//! § Release note), read with the decoder procmgr refuses a create with
//! (`elf::check_release`): the rule the image check holds each binary on the
//! root and data partitions to ([`expected`], [`judge`]), and the release
//! fixtures the build derives from `svctest_fixtures::RELEASE_FIXTURE_SOURCE`
//! ([`derive`]), each refused as its `svctest_fixtures::ReleaseDefect` says.
//!
//! A fixture differs from its source in the fields of its release-note records
//! alone, so the image check's rule for every other binary stays whole: each
//! fixture is named once, in `svctest_fixtures::RELEASE_FIXTURES`, and must be
//! refused exactly as listed there.

use elf::ReleaseRefusal;
use process_abi::{MIN_SERVED_RELEASE, NT_SERAPH_RELEASE, RELEASE, Release};
use svctest_fixtures::ReleaseDefect;

use crate::arch::Arch;
use crate::error::{Context, Result, ensure};

/// The note type an absent fixture's records are retyped to, which no Seraph
/// note has.
const NO_NOTE_TYPE: u32 = 0;

/// Bytes from a release-note record's type field to its descriptor: the
/// type, then the owner `seraph` and its NUL padded to eight bytes.
const TYPE_BEFORE_DESC: usize = 12;

/// Bytes from a release-note record's descriptor-size field to its
/// descriptor.
const SIZE_BEFORE_DESC: usize = 16;

/// The release after this build's, by one patch: a newer fixture's.
pub const NEWER: Release = Release {
    patch: RELEASE.patch + 1,
    ..RELEASE
};

/// The release just before the oldest this build serves: an older fixture's.
pub const OLDER: Release = if MIN_SERVED_RELEASE.patch > 0
{
    Release {
        patch: MIN_SERVED_RELEASE.patch - 1,
        ..MIN_SERVED_RELEASE
    }
}
else if MIN_SERVED_RELEASE.minor > 0
{
    Release {
        minor: MIN_SERVED_RELEASE.minor - 1,
        patch: u32::MAX,
        ..MIN_SERVED_RELEASE
    }
}
else
{
    Release {
        major: MIN_SERVED_RELEASE.major - 1,
        minor: u32::MAX,
        patch: u32::MAX,
    }
};

/// What the release check of a binary yields: the release it declares, or
/// why procmgr refuses it; `None` when it is no executable for the machine.
pub type Judgement = Option<Result<Release, ReleaseRefusal>>;

/// The ELF machine of `arch`.
#[must_use]
pub const fn machine(arch: Arch) -> u16
{
    match arch
    {
        Arch::X86_64 => elf::EM_X86_64,
        Arch::Riscv64 => elf::EM_RISCV,
    }
}

/// The judgement of the binary `bytes` for `arch`: `elf::check_release` on it
/// once it validates as an executable, as procmgr makes it at create.
#[must_use]
pub fn judge(bytes: &[u8], arch: Arch) -> Judgement
{
    let (ehdr, _) = elf::validate_executable(bytes, machine(arch)).ok()?;
    Some(elf::check_release(&ehdr, bytes))
}

/// The judgement the image check requires of the binary installed at
/// `install`: the refusal of its defect for a release fixture
/// (`svctest_fixtures::release_fixture`), this build's release for any other.
///
/// # Errors
/// The refusal of the fixture's defect ([`refusal`]) for a release fixture.
pub fn expected(install: &str) -> Result<Release, ReleaseRefusal>
{
    svctest_fixtures::release_fixture(install)
        .map_or(Ok(RELEASE), |fixture| Err(refusal(fixture.defect)))
}

/// The refusal procmgr's decoder makes of a fixture of `defect`.
#[must_use]
pub const fn refusal(defect: ReleaseDefect) -> ReleaseRefusal
{
    match defect
    {
        ReleaseDefect::Absent => ReleaseRefusal::NoNote,
        ReleaseDefect::Malformed => ReleaseRefusal::Malformed,
        ReleaseDefect::Newer => ReleaseRefusal::Newer(NEWER),
        ReleaseDefect::Older => ReleaseRefusal::Older(OLDER),
    }
}

/// A judgement as the image check reports it.
#[must_use]
pub fn describe(judgement: Judgement) -> String
{
    match judgement
    {
        None => "no executable for its architecture".to_owned(),
        Some(Ok(release)) => format!("release {release}"),
        Some(Err(refusal)) => format!("refused, {refusal}"),
    }
}

/// The release fixture of `defect` derived from the binary `source`, built
/// for `arch`: `source` with every record of its release note changed as
/// `defect` says and no other byte (the absent fixture's records retyped, the
/// malformed one's descriptors shortened to eight bytes, the newer and older
/// ones' releases set to [`NEWER`] and [`OLDER`]).
///
/// # Errors
/// When `source` is no executable for `arch`, declares no release, or the
/// result is not refused as `defect` says.
pub fn derive(source: &[u8], arch: Arch, defect: ReleaseDefect) -> Result<Vec<u8>>
{
    let mut out = source.to_vec();
    let descs = release_records(&mut out, arch)?;
    ensure!(!descs.is_empty(), "it declares no release");
    for desc in descs
    {
        match defect
        {
            ReleaseDefect::Absent =>
            {
                put_u32(&mut out, desc.checked_sub(TYPE_BEFORE_DESC), NO_NOTE_TYPE)?;
            }
            ReleaseDefect::Malformed =>
            {
                put_u32(&mut out, desc.checked_sub(SIZE_BEFORE_DESC), 8)?;
            }
            ReleaseDefect::Newer => put_release(&mut out, desc, NEWER)?,
            ReleaseDefect::Older => put_release(&mut out, desc, OLDER)?,
        }
    }
    let judged = judge(&out, arch);
    let wanted = Some(Err(refusal(defect)));
    ensure!(
        judged == wanted,
        "its {defect:?} copy is judged {}, not {}",
        describe(judged),
        describe(wanted)
    );
    Ok(out)
}

/// The offsets of the descriptors of every release-note record of the binary
/// `bytes`, in the order the locator finds them; `bytes` is unchanged on
/// return. Each record found is retyped so the next search finds the one
/// after it, and every one is retyped back at the end. A record the locator
/// finds is the owner's, `seraph` and its NUL padded to eight bytes, so its
/// type lies 12 bytes before its descriptor and its descriptor size 16.
fn release_records(bytes: &mut [u8], arch: Arch) -> Result<Vec<usize>>
{
    let mut descs = Vec::new();
    loop
    {
        let (ehdr, _) = elf::validate_executable(bytes, machine(arch))
            .map_err(|e| crate::error::err!("it is no executable for {arch} ({e:?})"))?;
        let Some(desc) = elf::find_note(
            &ehdr,
            bytes,
            process_abi::SERAPH_RELEASE_NOTE_SECTION,
            process_abi::SERAPH_NOTE_OWNER,
            NT_SERAPH_RELEASE,
        )
        else
        {
            break;
        };
        let at = desc
            .as_ptr()
            .addr()
            .checked_sub(bytes.as_ptr().addr())
            .context("a descriptor outside the binary")?;
        put_u32(bytes, at.checked_sub(TYPE_BEFORE_DESC), NO_NOTE_TYPE)?;
        descs.push(at);
    }
    for &desc in &descs
    {
        put_u32(bytes, desc.checked_sub(TYPE_BEFORE_DESC), NT_SERAPH_RELEASE)?;
    }
    Ok(descs)
}

/// Write `release` as a release note's descriptor at `at` of `bytes`.
///
/// # Errors
/// When the descriptor lies outside `bytes`.
fn put_release(bytes: &mut [u8], at: usize, release: Release) -> Result<()>
{
    for (offset, component) in
        [0, 4, 8]
            .into_iter()
            .zip([release.major, release.minor, release.patch])
    {
        put_u32(bytes, at.checked_add(offset), component)?;
    }
    Ok(())
}

/// Write `value` little-endian at `at` of `bytes`; `None` is an offset that
/// overflowed.
///
/// # Errors
/// When the field lies outside `bytes`.
fn put_u32(bytes: &mut [u8], at: Option<usize>, value: u32) -> Result<()>
{
    let field = at
        .and_then(|at| bytes.get_mut(at..at.checked_add(4)?))
        .context("a release-note field lies outside the binary")?;
    field.copy_from_slice(&value.to_le_bytes());
    Ok(())
}

/// A minimal executable for `arch` whose release-note section holds
/// `records`, each `(ntype, descriptor)` of owner `seraph`, followed by
/// `tail`, which no header reaches: one `PT_LOAD`, a section-name table, the
/// note section and the section headers.
#[cfg(test)]
pub fn test_binary(arch: Arch, records: &[(u32, &[u8])], tail: &[u8]) -> Vec<u8>
{
    fn put(out: &mut [u8], at: usize, bytes: &[u8])
    {
        out[at..at + bytes.len()].copy_from_slice(bytes);
    }
    const STRTAB: &[u8] = b"\0.shstrtab\0.note.seraph.release\0";
    let mut out = vec![0u8; 64 + 56];
    out[..4].copy_from_slice(b"\x7fELF");
    out[4] = 2; // ELFCLASS64
    out[5] = 1; // ELFDATA2LSB
    out[6] = 1; // EV_CURRENT
    put(&mut out, 16, &2u16.to_le_bytes()); // ET_EXEC
    put(&mut out, 18, &machine(arch).to_le_bytes());
    put(&mut out, 20, &1u32.to_le_bytes());
    put(&mut out, 32, &64u64.to_le_bytes()); // e_phoff
    put(&mut out, 52, &64u16.to_le_bytes()); // e_ehsize
    put(&mut out, 54, &56u16.to_le_bytes()); // e_phentsize
    put(&mut out, 56, &1u16.to_le_bytes()); // e_phnum
    put(&mut out, 64, &1u32.to_le_bytes()); // PT_LOAD
    put(&mut out, 64 + 4, &5u32.to_le_bytes()); // PF_R | PF_X
    let strtab = out.len();
    out.extend_from_slice(STRTAB);
    out.resize(out.len().next_multiple_of(4), 0);
    let notes = out.len();
    for (ntype, desc) in records
    {
        out.extend_from_slice(&7u32.to_le_bytes());
        out.extend_from_slice(&u32::try_from(desc.len()).unwrap().to_le_bytes());
        out.extend_from_slice(&ntype.to_le_bytes());
        out.extend_from_slice(&process_abi::SERAPH_NOTE_NAME);
        out.extend_from_slice(desc);
        out.resize(out.len().next_multiple_of(4), 0);
    }
    let notes_len = out.len() - notes;
    out.resize(out.len().next_multiple_of(8), 0);
    let shoff = out.len();
    let section = |name: u32, kind: u32, offset: usize, size: usize| {
        let mut header = [0u8; 64];
        header[..4].copy_from_slice(&name.to_le_bytes());
        header[4..8].copy_from_slice(&kind.to_le_bytes());
        header[24..32].copy_from_slice(&(offset as u64).to_le_bytes());
        header[32..40].copy_from_slice(&(size as u64).to_le_bytes());
        header
    };
    out.extend_from_slice(&[0u8; 64]);
    out.extend_from_slice(&section(1, 3, strtab, STRTAB.len())); // SHT_STRTAB
    out.extend_from_slice(&section(11, 7, notes, notes_len)); // SHT_NOTE
    let len = out.len() as u64;
    put(&mut out, 64 + 8, &0u64.to_le_bytes()); // p_offset
    put(&mut out, 64 + 16, &0x1_0000u64.to_le_bytes()); // p_vaddr
    put(&mut out, 64 + 24, &0x1_0000u64.to_le_bytes()); // p_paddr
    put(&mut out, 64 + 32, &len.to_le_bytes()); // p_filesz
    put(&mut out, 64 + 40, &len.to_le_bytes()); // p_memsz
    put(&mut out, 40, &(shoff as u64).to_le_bytes()); // e_shoff
    put(&mut out, 58, &64u16.to_le_bytes()); // e_shentsize
    put(&mut out, 60, &3u16.to_le_bytes()); // e_shnum
    put(&mut out, 62, &1u16.to_le_bytes()); // e_shstrndx
    out.extend_from_slice(tail);
    out
}

/// The descriptor of a release note declaring `release`.
#[cfg(test)]
pub fn release_desc(release: Release) -> [u8; process_abi::RELEASE_NOTE_DESC_BYTES]
{
    let mut desc = [0u8; process_abi::RELEASE_NOTE_DESC_BYTES];
    for (i, component) in [release.major, release.minor, release.patch]
        .into_iter()
        .enumerate()
    {
        desc[4 * i..4 * i + 4].copy_from_slice(&component.to_le_bytes());
    }
    desc
}

/// A minimal executable for `arch` declaring this build's release, twice, as
/// a std binary that also links process-abi itself does, followed by `tail`.
#[cfg(test)]
pub fn binary(arch: Arch, tail: &[u8]) -> Vec<u8>
{
    let desc = release_desc(RELEASE);
    test_binary(
        arch,
        &[(NT_SERAPH_RELEASE, &desc), (NT_SERAPH_RELEASE, &desc)],
        tail,
    )
}

#[cfg(test)]
mod tests
{
    use svctest_fixtures::RELEASE_FIXTURES;

    use super::*;

    const ARCHES: [Arch; 2] = [Arch::X86_64, Arch::Riscv64];

    // Defect caught: a fixture derived with a defect other than its own, a
    // byte outside its release records changed (so the image check's rule
    // for a fixture would admit a binary broken elsewhere), or a later
    // record left declaring the image's release.
    #[test]
    fn each_fixture_differs_from_its_source_in_its_release_records_alone()
    {
        for arch in ARCHES
        {
            let source = binary(arch, b"body");
            assert_eq!(judge(&source, arch), Some(Ok(RELEASE)));
            // The two records, each a 20-byte header and name and a 12-byte
            // descriptor, start at the first record's header.
            let header = [7u32, 12, NT_SERAPH_RELEASE].map(u32::to_le_bytes).concat();
            let start = source.windows(12).position(|w| w == header).unwrap();
            let records = start..start + 64;
            for fixture in RELEASE_FIXTURES
            {
                let derived = derive(&source, arch, fixture.defect).unwrap();
                assert_eq!(derived.len(), source.len());
                assert_eq!(
                    judge(&derived, arch),
                    Some(expected(fixture.path)),
                    "{fixture:?}"
                );
                let changed: Vec<usize> = (0..source.len())
                    .filter(|&i| source[i] != derived[i])
                    .collect();
                assert!(!changed.is_empty(), "{fixture:?} is its source");
                assert!(
                    changed.iter().all(|i| records.contains(i)),
                    "{fixture:?} changes bytes {changed:?} outside {records:?}"
                );
                // Every record is broken, not the first alone.
                assert!(
                    changed.iter().any(|&i| i >= records.start + 32),
                    "{fixture:?} leaves its second record whole"
                );
            }
        }
    }

    // Defect caught: a fixture derived from a binary that declares no
    // release, or from one for another machine, written as if broken as
    // listed.
    #[test]
    fn a_source_without_a_release_derives_nothing()
    {
        let bare = test_binary(Arch::Riscv64, &[], b"");
        assert_eq!(
            judge(&bare, Arch::Riscv64),
            Some(Err(ReleaseRefusal::NoNote))
        );
        derive(&bare, Arch::Riscv64, ReleaseDefect::Newer).unwrap_err();
        let source = binary(Arch::Riscv64, b"");
        derive(&source, Arch::X86_64, ReleaseDefect::Newer).unwrap_err();
    }

    // Defect caught: the releases of the newer and older fixtures inside the
    // served ones, so their fixtures would be created.
    #[test]
    fn the_fixture_releases_lie_outside_the_served_ones()
    {
        assert_eq!(
            elf::served(NEWER, MIN_SERVED_RELEASE, RELEASE),
            Err(ReleaseRefusal::Newer(NEWER))
        );
        assert_eq!(
            elf::served(OLDER, MIN_SERVED_RELEASE, RELEASE),
            Err(ReleaseRefusal::Older(OLDER))
        );
    }

    // Defect caught: the image check judging a binary other than a fixture by
    // a fixture's rule, or a fixture by the common one.
    #[test]
    fn every_binary_but_a_fixture_must_declare_the_image_release()
    {
        for install in [
            "system/services/procmgr",
            "/programs/cat",
            "system/tests/fixtures/programs/spawn-target",
        ]
        {
            assert_eq!(expected(install), Ok(RELEASE), "{install}");
        }
        for fixture in RELEASE_FIXTURES
        {
            assert_eq!(expected(fixture.path), Err(refusal(fixture.defect)));
        }
    }
}
