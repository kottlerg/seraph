// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/devmgr/src/decls.rs

//! Driver declarations read from the binaries devmgr may start
//! ([docs/driver-binding.md](../../../docs/driver-binding.md) § Driver
//! Declarations): the `.note.seraph.driver` note of a boot module devmgr
//! holds, and of each entry of the `/system/services/drivers/` directory svcmgr
//! hands it at `SET_DRIVERS_DIR`. devmgr parses no byte of a
//! drivers-directory entry that a key did not sign
//! ([docs/signing.md](../../../docs/signing.md) § Verifier Discipline):
//! [`verified_decl`] has procmgr read the file once and verify it as a driver
//! image under its install path, and reads the note from that verified run,
//! which the driver is then created from ([`VerifiedImage`]). devmgr reads
//! only the entries the directory's signed index names ([`DirIndex`]), and
//! accepts a verified body only when its SHA-512 is the one the index holds
//! for the entry (docs/signing.md § Configuration, Directory index).
//!
//! init forwards its boot modules untagged; [`classify_modules`] tells each
//! by its content: an ELF executable is a driver module, and text named
//! under `boot_protocol::bundle::PLATFORM_TABLE_PREFIX` a platform
//! description table (`firmware::platform`), the name binding it to the
//! boot-module role the bootloader verified it in (docs/signing.md
//! § Configuration); anything else is released. The one exception is the
//! boot-time policy (`boot_protocol::bundle::POLICY_ENTRY_NAME`), which
//! it tells by its name and reads into `caps::DevmgrCaps::dma_confinement`
//! (docs/device-management.md § DMA Safety Model).
//!
//! The reads are bounded, as § Declaration Bounds requires: the ELF header
//! page, the section header table, the section name table, and the one note
//! section, which is read only up to [`NOTE_SECTION_BYTES`], each within the
//! module's bytes or the verified body. A binary that is not an executable of
//! this machine, or carries no declaration note, has no declaration and is
//! passed over unlogged; a note whose descriptor does not decode is logged
//! and the binary passed over.

use std::io::ErrorKind;
use std::os::seraph::{VerifiedData, VerifiedRole, reserve_pages};
use std::time::{Duration, Instant};

use objsig::INDEX_NAME;
use objsig::index::{Digest, Entry, Index};

use driver_binding::DRIVER_NOTE_SECTION;
use driver_binding::decl::DriverDecl;
use firmware::platform::{ModuleError, PlatformTable};
use ipc::IpcMessage;
use namespace_protocol::NsError;
use namespace_protocol::client::readdir_reply;
use process_abi::{NT_SERAPH_DRIVER, SERAPH_NOTE_OWNER};
use syscall_abi::PAGE_SIZE;

use crate::{arch, caps, spawn};

/// The largest declaration note section devmgr reads: one note's 20-byte
/// header and owner plus the largest descriptor the format admits, with
/// room to spare. A larger section is not read and its binary has no
/// declaration.
const NOTE_SECTION_BYTES: usize = 1024;

/// Bytes of the ELF header read: the header page, which holds the ELF
/// header and the program header table a valid executable starts with.
const HEADER_BYTES: usize = 4096;

/// The most drivers-directory entries devmgr lists: a directory server that
/// never answers `END_OF_DIR` ends the listing here.
const MAX_DIR_ENTRIES: u32 = 4096;

/// How long devmgr waits for a directory server's answer to one call.
const ANSWER_TIMEOUT: Duration = Duration::from_millis(ipc::fs_labels::FS_ANSWER_TIMEOUT_MS as u64);

/// How long one listing of a directory runs ([`list_dir`]): three answers at
/// their bound, so one slow answer does not end it.
const LIST_TIMEOUT: Duration = ANSWER_TIMEOUT.saturating_mul(3);

/// The first bytes of an ELF file, by which a boot module is told to be a
/// driver module rather than a platform description table.
const ELF_MAGIC: &[u8] = b"\x7fELF";

/// A drivers-directory entry devmgr has not had verified: its cap on the
/// entry's file, the file's size by the walk's size hint, its install path,
/// which procmgr verifies the driver's signature under, and the SHA-512 the
/// directory's index holds for its body. devmgr parses no byte of it:
/// [`verified_decl`] has procmgr read and verify it. A retry of a start
/// holds one until it is due (`crate::bind::Retry`), with the digest of the
/// index its pass read.
pub struct DriverFile
{
    cap: u64,
    size: u64,
    name: Box<[u8]>,
    digest: Digest,
}

impl DriverFile
{
    /// The entry whose file `cap` names, `size` bytes long, installed at
    /// `name`, whose body the directory's index gives the SHA-512 `digest`.
    pub const fn new(cap: u64, size: u64, name: Box<[u8]>, digest: Digest) -> Self
    {
        Self {
            cap,
            size,
            name,
            digest,
        }
    }

    /// The install path, as the log names the entry.
    pub fn label(&self) -> &str
    {
        core::str::from_utf8(&self.name).unwrap_or("drivers-directory entry")
    }

    /// Delete devmgr's cap on the file, when it is not read.
    pub fn release(&self)
    {
        if self.cap != 0
        {
            let _ = syscall::cap_delete(self.cap);
        }
    }
}

/// A drivers-directory entry procmgr read once and verified as a driver
/// image under its install path (`procmgr_labels::READ_VERIFIED` in the
/// driver role): the run that holds the file, which no process but memmgr can
/// write, and the entry, on devmgr's copy of its file cap. devmgr reads the
/// declaration from the run's verified body and creates the driver from the
/// same run, which procmgr copies and verifies again, so the bytes the
/// binding chose on are the bytes that run. The cap copy is kept for a retry
/// of a refused create, which has procmgr read and verify the entry again
/// (`crate::bind::Retry`). Dropping it unmaps the run, returns it to devmgr's
/// account, and deletes the cap copy.
pub struct VerifiedImage
{
    run: VerifiedData,
    file: DriverFile,
}

impl Drop for VerifiedImage
{
    fn drop(&mut self)
    {
        self.file.release();
    }
}

/// Where devmgr starts a driver from, with the exact size and the name
/// procmgr verifies its signature under.
pub enum Binary
{
    /// A boot module, or devmgr's own copy of one: devmgr's Memory cap on it,
    /// its size in bytes, and its bundle entry name.
    Module
    {
        cap: u64,
        size: u64,
        name: Box<[u8]>,
    },
    /// A drivers-directory entry, verified; released when it is dropped.
    Verified(Box<VerifiedImage>),
}

impl Binary
{
    /// A copy of the binary for one driver's create call, which consumes
    /// the cap copy; the name is borrowed. `None` when the copy cannot be
    /// derived.
    pub fn source_copy(&self) -> Option<spawn::CreateSource<'_>>
    {
        let (cap, size, name) = match self
        {
            Self::Module { cap, size, name } => (*cap, *size, &**name),
            Self::Verified(image) => (image.run.cap(), image.file.size, &*image.file.name),
        };
        syscall::cap_derive(cap, syscall::RIGHTS_ALL)
            .ok()
            .map(|cap| spawn::CreateSource { cap, size, name })
    }

    /// Delete devmgr's cap on a boot module. A retained module cap pins the
    /// donated pool run it was derived from, so every module cap is released
    /// once the boot pass ends. A verified image is released when it is
    /// dropped, so this does nothing for one.
    pub fn release(&self)
    {
        let cap = self.module_cap();
        if cap != 0
        {
            let _ = syscall::cap_delete(cap);
        }
    }

    /// The binary's name: a boot module's bundle entry name, a file's
    /// install path. A boot module is named by its install path too
    /// (docs/boot-media.md), so either is where the driver is installed.
    pub fn name(&self) -> &[u8]
    {
        match self
        {
            Self::Module { name, .. } => name,
            Self::Verified(image) => &image.file.name,
        }
    }

    /// devmgr's own copy of the entry a verified image was read from, for a
    /// retry of its refused create, which has procmgr read and verify the
    /// entry again (`crate::bind::Retry`). `None` for a boot module, whose
    /// create is not retried, and when the copy cannot be had.
    pub fn retry_file(&self) -> Option<DriverFile>
    {
        let Self::Verified(image) = self
        else
        {
            return None;
        };
        let file = &image.file;
        if file.cap == 0
        {
            return None;
        }
        let mut name = Vec::new();
        name.try_reserve_exact(file.name.len()).ok()?;
        name.extend_from_slice(&file.name);
        let cap = syscall::cap_derive(file.cap, syscall::RIGHTS_ALL).ok()?;
        Some(DriverFile {
            cap,
            size: file.size,
            name: name.into_boxed_slice(),
            digest: file.digest,
        })
    }

    /// devmgr's cap on a boot module, which [`Self::release`] deletes; `0`
    /// for a verified image, which holds no cap a caller deletes.
    pub const fn module_cap(&self) -> u64
    {
        match self
        {
            Self::Module { cap, .. } => *cap,
            Self::Verified(_) => 0,
        }
    }
}

/// The declaration of the binary `bytes`, a boot module's bytes or a
/// verified image's body, read within § Declaration Bounds. `name` labels
/// the log line of a rejected declaration, and of one the heap has no room to
/// read.
///
/// The header page and the note section are read into heap buffers, freed on
/// return: on the stack, their 5 KiB would sit in the frame of every caller
/// the function is inlined into, beside that caller's own spawn and listing
/// locals, on devmgr's 32 KiB main-thread stack.
fn read_decl(name: &str, bytes: &[u8]) -> Option<DriverDecl>
{
    let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    let read_at = |offset: u64, dst: &mut [u8]| {
        let start = usize::try_from(offset).ok()?;
        let src = bytes.get(start..start.checked_add(dst.len())?)?;
        dst.copy_from_slice(src);
        Some(dst.len())
    };
    let mut header = zeroed(name, HEADER_BYTES)?;
    let header_len = usize::try_from(size).map_or(HEADER_BYTES, |s| s.min(HEADER_BYTES));
    let read = read_at(0, header.get_mut(..header_len)?)?;
    let (ehdr, _) = elf::validate_executable(
        header.get(..read.min(header_len))?,
        arch::current::ELF_MACHINE,
    )
    .ok()?;
    let mut section = zeroed(name, NOTE_SECTION_BYTES)?;
    let desc = elf::find_note_streaming(
        &ehdr,
        size,
        DRIVER_NOTE_SECTION,
        SERAPH_NOTE_OWNER,
        NT_SERAPH_DRIVER,
        &mut section,
        read_at,
    )?;
    match driver_binding::decl::decode(section.get(desc)?)
    {
        Ok(decl) => Some(decl),
        Err(e) =>
        {
            std::os::seraph::log!(warn: "{}: driver declaration rejected, err={:?}", name, e);
            None
        }
    }
}

/// A heap buffer of `len` zero bytes for [`read_decl`]; `None`, logged with
/// `name`, when the heap cannot hold it.
fn zeroed(name: &str, len: usize) -> Option<Vec<u8>>
{
    let mut buf = Vec::new();
    if buf.try_reserve_exact(len).is_err()
    {
        std::os::seraph::log!(warn: "{}: no memory to read the driver declaration", name);
        return None;
    }
    buf.resize(len, 0);
    Some(buf)
}

/// The boot modules init forwarded, told apart by their content
/// ([`classify_modules`]).
pub struct BootModules
{
    /// Each driver module with its declaration, as a [`Binary::Module`] of
    /// its size and bundle entry name; devmgr keeps the module cap until a
    /// bind pass consumes or releases it.
    pub drivers: Vec<(DriverDecl, Binary)>,
    /// Each platform description table, parsed; its module cap is released.
    pub tables: Vec<PlatformTable>,
}

/// Take every boot module of `caps` and tell each by its content and
/// name: an ELF executable is a driver module, kept with its declaration; a
/// module named under `boot_protocol::bundle::PLATFORM_TABLE_PREFIX` is a
/// platform description table, parsed from its body
/// ([`firmware::platform::parse_module`]) and released. The name binds a
/// table to the boot-module role the bootloader verified it in, so a key
/// trusted for configuration alone supplies none. A driver module with
/// no declaration, and a module that is neither, are logged and released, as
/// is every module when the lists cannot grow. The boot-time policy module,
/// told by its name, sets `caps.dma_confinement` and is released; with none,
/// or one that does not parse, the setting stays required
/// (`boot_policy::Policy::FAIL_CLOSED`). The setting is logged.
pub fn classify_modules(caps: &mut caps::DevmgrCaps) -> BootModules
{
    let mut out = BootModules {
        drivers: Vec::new(),
        tables: Vec::new(),
    };
    let mut policy = None;
    let mut policy_seen = false;
    for module in core::mem::take(&mut caps.modules)
    {
        let module_cap = module.cap;
        if *module.name == *boot_protocol::bundle::POLICY_ENTRY_NAME
        {
            policy_seen = true;
            policy = with_module(caps, module_cap, module.size, read_policy).flatten();
            let _ = syscall::cap_delete(module_cap);
            continue;
        }
        match with_module(caps, module_cap, module.size, |bytes| {
            classify(&module.name, bytes)
        })
        {
            Some(Classified::Driver(decl)) if out.drivers.try_reserve(1).is_ok() =>
            {
                out.drivers.push((
                    decl,
                    Binary::Module {
                        cap: module_cap,
                        size: module.size,
                        name: module.name,
                    },
                ));
                continue;
            }
            Some(Classified::Table(table)) if out.tables.try_reserve(1).is_ok() =>
            {
                out.tables.push(table);
            }
            Some(Classified::Driver(_) | Classified::Table(_)) =>
            {
                std::os::seraph::log!(warn: "boot module released: no memory to record it");
            }
            Some(Classified::Neither) | None =>
            {}
        }
        let _ = syscall::cap_delete(module_cap);
    }
    if !policy_seen
    {
        std::os::seraph::log!(error: "boot policy: every requirement on, no policy module");
    }
    let policy = policy.unwrap_or(boot_policy::Policy::FAIL_CLOSED);
    caps.dma_confinement = policy.dma_confinement;
    std::os::seraph::log!(
        "boot policy: {} = {}",
        boot_policy::DmaConfinement::KEY,
        policy.dma_confinement.value()
    );
    out
}

/// The boot-time policy the policy module `bytes` holds; `None`, logged,
/// when it is refused, so every requirement holds.
fn read_policy(bytes: &[u8]) -> Option<boot_policy::Policy>
{
    match boot_policy::parse_module(bytes)
    {
        Ok(policy) => Some(policy),
        Err(boot_policy::ModuleError::Trailer(e)) =>
        {
            std::os::seraph::log!(
                error: "boot policy: every requirement on, not a signed object, err={:?}",
                e
            );
            None
        }
        Err(boot_policy::ModuleError::Policy(e)) =>
        {
            std::os::seraph::log!(error: "boot policy: every requirement on, refused, err={}", e);
            None
        }
    }
}

/// What a boot module's content is.
#[expect(
    clippy::large_enum_variant,
    reason = "one value lives at a time, on the stack, for one module; boxing the declaration \
              would add an allocation that cannot fail softly"
)]
enum Classified
{
    Driver(DriverDecl),
    Table(PlatformTable),
    /// Logged by [`classify`].
    Neither,
}

/// Tell the boot module `name` by its bytes: an ELF executable by its
/// magic, its declaration read within § Declaration Bounds; a module named
/// as a platform description table (`bundle::is_platform_table`) as one,
/// the body of a signed object; anything else as neither.
fn classify(name: &[u8], bytes: &[u8]) -> Classified
{
    if bytes.starts_with(ELF_MAGIC)
    {
        if let Some(decl) = read_decl("boot module", bytes)
        {
            return Classified::Driver(decl);
        }
        std::os::seraph::log!(warn: "boot module released: an executable with no declaration");
        return Classified::Neither;
    }
    if !boot_protocol::bundle::is_platform_table(name)
    {
        std::os::seraph::log!(
            warn: "boot module released: neither an executable nor named as a platform table"
        );
        return Classified::Neither;
    }
    match firmware::platform::parse_module(bytes)
    {
        Ok(table) => Classified::Table(table),
        Err(ModuleError::Trailer(e)) =>
        {
            std::os::seraph::log!(
                warn: "boot module released: neither an executable nor a signed table, err={:?}",
                e
            );
            Classified::Neither
        }
        Err(ModuleError::NotText) =>
        {
            std::os::seraph::log!(
                warn: "boot module released: neither an executable nor a text table"
            );
            Classified::Neither
        }
        Err(ModuleError::Table(e)) =>
        {
            std::os::seraph::log!(
                warn: "boot module released: platform table rejected, err={:?}",
                e
            );
            Classified::Neither
        }
    }
}

/// Call `read` on a private copy of the `module_bytes` bytes of the boot
/// module `module_cap` ([`crate::tables::copy_mapped`]), so what is checked is
/// what is used whatever init, which can still write the module, does
/// meanwhile. The module is mapped read-only, whole, for the copy; `None`,
/// logged, when it cannot be mapped or there is no memory for the copy. The
/// cap covers whole pages: the bytes past `module_bytes` are not the
/// module's, and `read` never sees them.
pub fn with_module<R>(
    caps: &caps::DevmgrCaps,
    module_cap: u64,
    module_bytes: u64,
    read: impl FnOnce(&[u8]) -> R,
) -> Option<R>
{
    let size = syscall::cap_info(module_cap, syscall::CAP_INFO_MEMORY_SIZE).ok()?;
    let pages = size.div_ceil(PAGE_SIZE);
    let span = usize::try_from(module_bytes.min(size)).ok()?;
    if pages == 0
    {
        return None;
    }
    let Ok(range) = reserve_pages(pages)
    else
    {
        std::os::seraph::log!(warn: "boot module not read: no VA");
        return None;
    };
    let va = range.va_start();
    // SAFETY: `range` is a fresh reservation of `pages` pages from the
    // per-process arena, owned here: VA no Rust object or IPC page occupies.
    let mapped = unsafe {
        std::os::seraph::mem_map_funded(
            module_cap,
            caps.self_aspace,
            va,
            0,
            pages,
            syscall_abi::MAP_READ,
        )
    };
    if mapped.is_err()
    {
        std::os::seraph::log!(warn: "boot module not read: not mapped");
        // SAFETY: the span is this call's own reservation, which no
        // reference reaches.
        unsafe { crate::unmap_window(caps.self_aspace, range) };
        return None;
    }
    // SAFETY: `span` bytes, at most `pages` pages, are mapped read-only from
    // `va` above, and devmgr reaches them only here.
    let copy = unsafe { crate::tables::copy_mapped(va, span) };
    // SAFETY: the span is this call's own reservation, and no reference into
    // it is live.
    unsafe { crate::unmap_window(caps.self_aspace, range) };
    let Some(copy) = copy
    else
    {
        std::os::seraph::log!(warn: "boot module not read: no memory for its copy");
        return None;
    };
    Some(read(&copy))
}

/// Why a drivers-directory entry gave no declaration ([`verified_decl`]).
pub enum Unread
{
    /// The file does not verify, its body is not the one the directory's
    /// index was signed with, it is past a driver image's bound, declares no
    /// driver, or was not read for a reason any later read meets again;
    /// logged, apart from a refused signature, which procmgr logs.
    Final,
    /// procmgr's read of the file, or devmgr's mapping of the run, was
    /// refused for a reason a later read can outlive ([`read_retryable`]),
    /// logged: the entry, on devmgr's copy of its cap, for a retry.
    Transient(DriverFile),
}

/// Have procmgr read the drivers-directory entry `file` and verify it as a
/// driver image under its install path (`std::os::seraph::read_verified` in
/// [`VerifiedRole::Driver`]), accept the verified body only when its SHA-512,
/// which procmgr's verification checked, is the digest the directory's index
/// holds for the entry, and then read its declaration from that body alone. A
/// validly signed body other than the one the index was signed with (an older
/// signed copy) is refused, and logged. The entry's cap moves to procmgr on
/// every path; devmgr keeps a copy of it, with the image or in
/// [`Unread::Transient`]. The install path names the entry in the log.
///
/// Returns the declaration and the image as a [`Binary::Verified`] the
/// driver is created from, or why the entry gave none ([`Unread`]).
pub fn verified_decl(file: DriverFile) -> Result<(DriverDecl, Binary), Unread>
{
    let DriverFile {
        cap,
        size,
        name,
        digest,
    } = file;
    let Ok(path) = core::str::from_utf8(&name)
    else
    {
        std::os::seraph::log!(warn: "drivers-directory entry skipped: install path not UTF-8");
        let _ = syscall::cap_delete(cap);
        return Err(Unread::Final);
    };
    if size == 0 || size > ipc::procmgr_labels::READ_VERIFIED_IMAGE_MAX
    {
        std::os::seraph::log!(
            warn: "{}: driver image skipped, {} past its bound",
            path,
            byte_size::ByteSize(size)
        );
        let _ = syscall::cap_delete(cap);
        return Err(Unread::Final);
    }
    // The read moves `cap` to procmgr: this copy is what a retry reads from.
    let kept = syscall::cap_derive(cap, syscall::RIGHTS_ALL).unwrap_or(0);
    let run = match std::os::seraph::read_verified(cap, size, path, VerifiedRole::Driver)
    {
        Ok(run) => run,
        Err(e) =>
        {
            let kind = e.kind();
            if kind != ErrorKind::InvalidData
            {
                std::os::seraph::log!(warn: "{}: driver image not read, err={:?}", path, kind);
            }
            if kept != 0 && read_retryable(kind)
            {
                return Err(Unread::Transient(DriverFile {
                    cap: kept,
                    size,
                    name,
                    digest,
                }));
            }
            if kept != 0
            {
                let _ = syscall::cap_delete(kept);
            }
            return Err(Unread::Final);
        }
    };
    if *run.body_digest() != digest
    {
        std::os::seraph::log!(
            warn: "{}: body does not match the signed index",
            path
        );
        if kept != 0
        {
            let _ = syscall::cap_delete(kept);
        }
        return Err(Unread::Final);
    }
    let Some(decl) = read_decl(path, run.bytes())
    else
    {
        if kept != 0
        {
            let _ = syscall::cap_delete(kept);
        }
        return Err(Unread::Final);
    };
    let image = VerifiedImage {
        run,
        file: DriverFile {
            cap: kept,
            size,
            name,
            digest,
        },
    };
    Ok((decl, Binary::Verified(Box::new(image))))
}

/// Whether a refusal of a driver image's verified read, of kind `kind`
/// (`std::os::seraph::read_verified`), is one a later read can outlive, so
/// devmgr retries the start (services/devmgr/docs/responsibilities.md
/// § Create retry): the file not read, procmgr's `IO_ERROR` among it
/// (`Other`), a call not answered in time (`TimedOut`), and memory short
/// for the run or its mapping (`OutOfMemory`, `QuotaExceeded`). A signature
/// refused (`InvalidData`), a request procmgr rejects (`InvalidInput`) or
/// does not admit (`PermissionDenied`) holds for any later read of the same
/// file, and is final. A read creates nothing, so a call that failed is
/// retried as a refusal is.
pub fn read_retryable(kind: ErrorKind) -> bool
{
    matches!(
        kind,
        ErrorKind::Other | ErrorKind::TimedOut | ErrorKind::OutOfMemory | ErrorKind::QuotaExceeded
    )
}

/// A drivers directory's signed index (docs/signing.md § Configuration,
/// Directory index), read through procmgr's verified read in the
/// configuration role under `<directory>/index`: the name of each driver the
/// deployer installed in the directory and the SHA-512 of its body. A pass, a
/// restart and a retry read only the entries it names, and accept only the
/// bodies it holds ([`verified_decl`]).
pub struct DirIndex
{
    /// The index's verified body, which [`Index::parse`] accepted.
    data: VerifiedData,
}

/// Why a drivers directory's index was not read ([`DirIndex::read`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndexUnread
{
    /// procmgr refused the read with an error a later read can outlive
    /// ([`read_retryable`]); the caller retries what needed the index
    /// (services/devmgr/docs/responsibilities.md § Create retry).
    Transient,
    /// The directory holds no index, procmgr refused it finally, or it does
    /// not parse; the caller reads no entry of the directory.
    Final,
}

/// Why a file of the directory was not read, when the walk to it failed with
/// `error`: an error a later walk can outlive (the server did not answer in
/// time, failed or was short of a resource) is transient, any other final.
pub fn walk_unread(error: NsError) -> IndexUnread
{
    if matches!(
        error,
        NsError::IoError | NsError::OutOfResources | NsError::Busy | NsError::Held
    )
    {
        IndexUnread::Transient
    }
    else
    {
        IndexUnread::Final
    }
}

impl DirIndex
{
    /// Read the index of the drivers directory at `dir_path`, whose cap is
    /// `dir_cap`.
    ///
    /// # Errors
    /// Logged: [`IndexUnread::Transient`] when procmgr refused the read with
    /// an error a later read can outlive, [`IndexUnread::Final`] when the
    /// directory holds no index, procmgr refuses it otherwise, or it does not
    /// parse.
    pub fn read(dir_cap: u64, dir_path: &[u8], ipc_buf: *mut u64) -> Result<Self, IndexUnread>
    {
        let Some(path) = install_path(dir_path, INDEX_NAME)
        else
        {
            std::os::seraph::log!(
                warn: "{}/index: install path too long or not allocated",
                dir_path.escape_ascii()
            );
            return Err(IndexUnread::Final);
        };
        let label = core::str::from_utf8(&path).unwrap_or("drivers-directory index");
        let not_read = |kind: ErrorKind| {
            if read_retryable(kind)
            {
                std::os::seraph::log!(warn: "{} not read yet, err={:?}", label, kind);
                return IndexUnread::Transient;
            }
            std::os::seraph::log!(
                warn: "{} not read, err={:?}",
                label,
                kind
            );
            IndexUnread::Final
        };
        let rights = u64::from(namespace_protocol::rights::READ);
        // SAFETY: `ipc_buf` is devmgr's registered IPC buffer.
        let walked = unsafe {
            ns_client::walk_to_file(
                dir_cap,
                INDEX_NAME,
                rights,
                ipc::fs_labels::FS_ANSWER_TIMEOUT_MS,
                ipc_buf,
            )
        };
        let walked = walked.map_err(|e| {
            std::os::seraph::log!(warn: "{label} not opened, err={e:?}");
            walk_unread(e)
        })?;
        let data = match std::os::seraph::read_verified(
            walked.file_cap,
            walked.size,
            label,
            VerifiedRole::Configuration,
        )
        {
            Ok(data) => data,
            Err(e) => return Err(not_read(e.kind())),
        };
        if Index::parse(data.bytes()).is_err()
        {
            return Err(not_read(ErrorKind::InvalidData));
        }
        Ok(Self { data })
    }

    /// The entries the index names, in its order (byte order of the names).
    pub fn entries(&self) -> impl Iterator<Item = Entry<'_>>
    {
        // Parsed in `read`, so this parse succeeds.
        Index::parse(self.data.bytes())
            .into_iter()
            .flat_map(Index::entries)
    }

    /// The SHA-512 the index holds for the entry `name`; `None` when it
    /// does not name it.
    pub fn digest(&self, name: &[u8]) -> Option<Digest>
    {
        Index::parse(self.data.bytes())
            .ok()
            .and_then(|index| index.find(name))
            .map(|entry| entry.digest)
    }

    /// Log each entry of the directory `dir_cap` names, at `dir_path`, that
    /// is neither the index nor named by it: it is not read. The listing is
    /// the directory server's (`NS_READDIR`, [`list_dir`]).
    pub fn report_unnamed(&self, dir_cap: u64, dir_path: &[u8], ipc_buf: *mut u64)
    {
        let listed = list_dir(dir_cap, ipc_buf, |name| {
            if name == INDEX_NAME || name == b"." || name == b".." || self.digest(name).is_some()
            {
                return;
            }
            std::os::seraph::log!(
                warn: "{}/{}: not named by the index",
                dir_path.escape_ascii(),
                name.escape_ascii()
            );
        });
        if let Err(e) = listed
        {
            std::os::seraph::log!(warn: "{}: listing ended, err={e:?}", dir_path.escape_ascii());
        }
    }
}

/// The install path of the drivers-directory entry `entry`: `dir_path`, `/`
/// and `entry`. `None` when it is longer than
/// [`ipc::procmgr_labels::CREATE_NAME_MAX`] or cannot be allocated.
pub fn install_path(dir_path: &[u8], entry: &[u8]) -> Option<Box<[u8]>>
{
    let len = dir_path.len().checked_add(1)?.checked_add(entry.len())?;
    if len > ipc::procmgr_labels::CREATE_NAME_MAX
    {
        return None;
    }
    let mut path = Vec::new();
    path.try_reserve_exact(len).ok()?;
    path.extend_from_slice(dir_path);
    path.push(b'/');
    path.extend_from_slice(entry);
    Some(path.into_boxed_slice())
}

/// Call `visit` with the name of each entry of the directory `dir_cap`
/// names, in the server's order (`NS_READDIR`), until `END_OF_DIR` or
/// [`MAX_DIR_ENTRIES`]. No call is made once [`LIST_TIMEOUT`] has passed
/// since the listing began, the visits included.
///
/// # Errors
/// The server's error; [`NsError::IoError`] when it does not answer in time
/// or its reply is not one the protocol allows. The entries before it were
/// visited.
pub fn list_dir(
    dir_cap: u64,
    ipc_buf: *mut u64,
    mut visit: impl FnMut(&[u8]),
) -> Result<(), NsError>
{
    let began = Instant::now();
    for index in 0..MAX_DIR_ENTRIES
    {
        let msg = IpcMessage::builder(ipc::ns_labels::NS_READDIR)
            .word(0, u64::from(index))
            .build();
        let left = LIST_TIMEOUT
            .saturating_sub(began.elapsed())
            .min(ANSWER_TIMEOUT);
        // SAFETY: `ipc_buf` is devmgr's registered IPC buffer.
        let reply = unsafe { ipc::ipc_call_within(dir_cap, &msg, ipc_buf, Some(left)) }
            .map_err(|_| NsError::IoError)?;
        match readdir_reply(reply.label, reply.data_bytes(), reply.caps())
        {
            Ok(Some(entry)) => visit(entry.name),
            Ok(None) => return Ok(()),
            Err(e) =>
            {
                for &cap in reply.caps()
                {
                    let _ = syscall::cap_delete(cap);
                }
                return Err(e);
            }
        }
    }
    Ok(())
}
