// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// runtime/ruststd/src/sys/fs/seraph.rs

//! `std::fs::File`, `OpenOptions`, `read_dir`, `metadata`, and the
//! mutating free functions (`write`, `create_dir`, `remove_file`,
//! `remove_dir`, `remove_dir_all`, `rename`) backed by vfsd /
//! fs-driver IPC. `/dev/stdin`, `/dev/stdout`, `/dev/stderr` and
//! `/dev/fd/<n>` are answered from the runtime instead
//! (runtime/ruststd/README.md § Descriptors).
//!
//! The choice between the inline `FS_READ` / `FS_WRITE` labels and the
//! memory-cap `FS_READ_MEMORY` / `FS_WRITE_MEMORY` labels is the client
//! policy `services/fs/docs/fs-driver-protocol.md` § Inline-vs-memory-cap
//! crossover specifies, with § Label 12: `FS_WRITE_MEMORY` for the write
//! threshold; this file implements it.
//!
//! ## Read path
//! - Inline reads carry the payload in the IPC buffer.
//! - Memory-cap reads: the driver lends a page holding a copy of the file's
//!   bytes, charged to this process's node; we reserve VA, `mem_map` it
//!   read-only, copy out, tear the mapping down locally, then give the page
//!   back via `FS_RELEASE_MEMORY`.
//!
//! ## Write path
//! - Inline writes carry the payload in the IPC buffer.
//! - Memory-cap writes: each `File` keeps one write frame, a memmgr page
//!   mapped MAP_WRITABLE in the caller's address space, taken at its first
//!   memory-cap write and kept across writes. Each chunk is copied into it and
//!   lent to the driver as a DMA source through a fresh `MAP`-only derivation,
//!   which is revoked once the reply settles the chunk. The page's run goes
//!   back to memmgr when the `File` drops (see `release_write_frame`). A
//!   chunk the driver may still be copying from when its call ends
//!   ([`FrameState::Copying`]) leaves the frame mapped and charged to the
//!   process until it exits, and the next write takes a fresh frame. One whose
//!   capabilities the driver kept too many of ([`FrameState::Held`]) leaves it so
//!   too, and the `File` takes no other.
//!
//! ## Directory mutation
//! `FS_CREATE`, `FS_REMOVE`, `FS_MKDIR`, `FS_RENAME` operate against
//! a parent-directory cap that the PAL obtains by splitting the path
//! into (parent, leaf) and walking to the parent via `NS_LOOKUP`.
//! `remove_dir_all` recursively drains a subtree by enumerating with
//! `NS_READDIR` and issuing per-entry `FS_REMOVE`; after each removal
//! the cursor restarts at index 0 because FAT compacts slot indices.
//!
//! ## Append
//! Every write of a `File` opened with `append` carries
//! [`fs_labels::WRITE_APPEND`]: the driver writes at the file's end as it finds
//! it within the one request, whatever this `File`'s position, and its reply
//! gives the new position.
//!
//! ## Length
//! The file's length is the driver's. `metadata`, `SeekFrom::End` and
//! `stream_len` ask for it with `NS_STAT` on the open cap each time, and a read
//! at or past the length last seen asks the driver for bytes before it reports
//! end of file. The length a `File` keeps only chooses how a read is sent.
//!
//! ## Truncate
//! `OpenOptions::truncate(true)` on an existing file and `File::set_len(0)`
//! send `FS_TRUNCATE`. v1 supports `new_len == 0` only; the corresponding
//! extend-with-zero-fill case is tracked in the `ruststd::fs` completeness-gaps
//! issue.
//!
//! ## Metadata
//! `std::fs::metadata` / `symlink_metadata` / `exists` walk the path
//! (Any-kind leaf) and issue `NS_STAT`. mtime is zero until the FAT
//! timestamp work in issue #85 lands a clock source;
//! `FileAttr::modified()` surfaces `Unsupported` in that case.
//!
//! ## Per-`File` open and session
//! An open of an existing file ends with [`fs_labels::FS_OPEN`] on the file
//! node cap the walk returned, and the node cap is deleted. A create
//! (`create` or `create_new`) is one [`fs_labels::FS_CREATE`] with
//! [`fs_labels::CREATE_OPEN`] on the parent directory's cap, which the
//! driver answers with the open alone, and records the open before it
//! writes the entry, so an open this process's node refuses creates
//! nothing. Either way the driver mints an open cap for this `File` alone.
//! Every file-scoped request goes to the open
//! cap, so the driver keeps this `File`'s outstanding pages apart from
//! every other opener's, and the `FS_CLOSE` in `Drop` releases only them.
//! The request carries, in `caps[0]`, a SEND-only copy of this process's
//! session cap with the node's driver ([`session`]; runtime/ruststd/README.md
//! § Filesystem sessions): the driver records the open in the session's
//! pages, charged to this process's node, and refuses an open without one.
//! A create therefore needs a parent cap that carries `RIGHTS_EP_GRANT`,
//! through which alone the kernel moves the cap. The session's liveness cap,
//! which the session table keeps for the process's life, keeps every open made
//! in it: a process that dies without closing a `File` loses its sessions, and
//! their opens, with its `CSpace`.
//!
//! ## Path anchoring
//! Absolute paths walk from `root_dir_cap()`; relative paths walk
//! from `current_dir_cap()`. If the relevant anchor cap is unset
//! (e.g. caller has no cwd installed), the PAL returns `Unsupported`.

#![forbid(unsafe_op_in_unsafe_fn)]

use crate::ffi::{OsStr, OsString};
use crate::fmt;
use crate::fs::TryLockError;
use crate::hash::{Hash, Hasher};
use crate::io::{self, BorrowedCursor, IoSlice, IoSliceMut, SeekFrom};
use crate::path::{Path, PathBuf};
pub use crate::sys::fs::common::{Dir, ExtraHomeDirs, ExtraMediaDirs};
use crate::boxed::Box;
use crate::cell::Cell;
use crate::sync::atomic::{AtomicU64, Ordering};
use crate::sync::{Mutex, PoisonError};
use crate::vec::Vec;
use crate::sys::time::SystemTime;
use crate::sys::{unsupported, unsupported_err};

use crate::os::seraph::{BusyWait, deadline_call};
use crate::string::String;
use crate::sys::stdio::seraph::{Stderr, Stdin, Stdout};
use argv_env::dev::{DESCRIPTOR_PREFIX, DevPath, Stream, dev_path};
use ipc::fs_labels::MemoryRead;
use ipc::{IpcMessage, fs_errors, fs_labels, ns_labels};
use namespace_protocol::client::{self, PathWalk};
use namespace_protocol::driver::WriteAt;
use namespace_protocol::{NodeKind, NsError, validate_name};
use syscall_abi::{MSG_DATA_WORDS_MAX, PAGE_SIZE};

// `session` lives in a sibling file (not a subdirectory), because the upstream
// `library/std/src/sys/fs/` directory mixes per-target single-file modules
// (`unsupported.rs`, `motor.rs`, …) with per-target subdirectory modules
// (`unix/`, `windows/`). The explicit `#[path]` keeps our extra file alongside
// `seraph.rs` rather than forcing a `seraph/` directory just to host it.
#[path = "session.rs"]
mod session;

pub(crate) use session::{rebind_fs_sessions, session_copy};
use session::keep_unclosed;

const PAGE_SIZE_USIZE: usize = PAGE_SIZE as usize;

/// Per-call crossover threshold between the inline FS_READ path and the
/// lent-page FS_READ_MEMORY path. A `read()` of at most this many bytes
/// that also fits within the current page goes inline; anything larger
/// or page-straddling takes the frame path.
///
/// 504 is the FS_READ IPC reply ceiling: 64 data words
/// (`abi/syscall/MSG_DATA_WORDS_MAX`) × 8 bytes minus the 8-byte length
/// prefix in word 0.
/// At or below this size, a single FS_READ carries the bytes. The
/// `fsbench` numbers in `services/fs/docs/fs-driver-protocol.md` show
/// inline is roughly 2× cheaper per call on both x86_64 and riscv64,
/// so 504 also happens to be the smallest size at which any larger
/// would force ≥ 2 inline calls and lose to one frame call.
const READ_INLINE_THRESHOLD: usize = 504;

/// Per-call crossover threshold between the inline FS_WRITE path and
/// the zero-copy FS_WRITE_MEMORY path. A `write()` of at most this many
/// bytes goes inline; anything larger takes the frame path. Mirrors
/// `READ_INLINE_THRESHOLD` for symmetry: 504 bytes = 64 data words
/// (`MSG_DATA_WORDS_MAX`) × 8 bytes − the 8-byte file offset in word 0 (the
/// payload length rides in label bits 16-31).
const WRITE_INLINE_THRESHOLD: usize = 504;

// ── Public type stubs ─────────────────────────────────────────────────────

#[derive(Copy, Clone, Debug, Default)]
pub struct FileTimes {}

impl FileTimes
{
    pub fn set_accessed(&mut self, _: SystemTime) {}
    pub fn set_modified(&mut self, _: SystemTime) {}
}

#[derive(Clone, Debug)]
pub struct OpenOptions
{
    read: bool,
    write: bool,
    append: bool,
    truncate: bool,
    create: bool,
    create_new: bool,
}

impl OpenOptions
{
    pub fn new() -> OpenOptions
    {
        OpenOptions {
            read: false,
            write: false,
            append: false,
            truncate: false,
            create: false,
            create_new: false,
        }
    }

    pub fn read(&mut self, b: bool) { self.read = b; }
    pub fn write(&mut self, b: bool) { self.write = b; }
    pub fn append(&mut self, b: bool) { self.append = b; }
    pub fn truncate(&mut self, b: bool) { self.truncate = b; }
    pub fn create(&mut self, b: bool) { self.create = b; }
    pub fn create_new(&mut self, b: bool) { self.create_new = b; }
}

#[derive(Debug)]
pub struct DirBuilder {}

impl DirBuilder
{
    pub fn new() -> DirBuilder { DirBuilder {} }
    pub fn mkdir(&self, path: &Path) -> io::Result<()> { mkdir(path) }
}

// ── FileAttr / FilePermissions / FileType ─────────────────────────────────

pub struct FileAttr
{
    size: u64,
    kind: NodeKind,
    /// Best-effort mtime in microseconds since the UNIX epoch. Zero
    /// when the backend does not track timestamps (current FAT
    /// backend until #85 lands a clock source); `modified()`
    /// surfaces `Unsupported` in that case.
    mtime_us: u64,
}

impl FileAttr
{
    pub fn size(&self) -> u64 { self.size }
    pub fn perm(&self) -> FilePermissions { FilePermissions { readonly: false } }
    pub fn file_type(&self) -> FileType
    {
        // A socket or a FIFO is neither a file nor a directory.
        let is_dir = matches!(self.kind, NodeKind::Dir);
        let is_file = matches!(self.kind, NodeKind::File);
        FileType { is_dir, is_file, is_symlink: false }
    }
    pub fn modified(&self) -> io::Result<SystemTime>
    {
        // FAT does not surface tracked timestamps yet; the field is
        // carried for forward compatibility with the timestamp work
        // tracked by #85.
        let _ = self.mtime_us;
        unsupported()
    }
    pub fn accessed(&self) -> io::Result<SystemTime> { unsupported() }
    pub fn created(&self) -> io::Result<SystemTime> { unsupported() }
}

impl Clone for FileAttr
{
    fn clone(&self) -> FileAttr
    {
        FileAttr {
            size: self.size,
            kind: self.kind,
            mtime_us: self.mtime_us,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct FilePermissions
{
    readonly: bool,
}

impl FilePermissions
{
    pub fn readonly(&self) -> bool { self.readonly }
    pub fn set_readonly(&mut self, r: bool) { self.readonly = r; }
}

impl fmt::Debug for FilePermissions
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        f.debug_struct("FilePermissions")
            .field("readonly", &self.readonly)
            .finish()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct FileType
{
    is_dir: bool,
    is_file: bool,
    is_symlink: bool,
}

impl FileType
{
    pub fn is_dir(&self) -> bool { self.is_dir }
    pub fn is_file(&self) -> bool { self.is_file }
    pub fn is_symlink(&self) -> bool { self.is_symlink }
}

impl Hash for FileType
{
    fn hash<H: Hasher>(&self, h: &mut H)
    {
        self.is_dir.hash(h);
        self.is_file.hash(h);
        self.is_symlink.hash(h);
    }
}

impl fmt::Debug for FileType
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        f.debug_struct("FileType")
            .field("is_dir", &self.is_dir)
            .field("is_file", &self.is_file)
            .field("is_symlink", &self.is_symlink)
            .finish()
    }
}

/// Directory iterator backed by `NS_READDIR` against an owned
/// directory cap. Each `next()` issues one `NS_READDIR`; the FAT
/// backend's `.` and `..` entries are filtered client-side. The
/// owned `dir_cap` is `cap_delete`d on drop.
pub struct ReadDir
{
    dir_cap: u64,
    next_idx: u64,
    parent_path: PathBuf,
    /// Set at `END_OF_DIR` or after an error that would otherwise repeat on
    /// every later call (no registered IPC buffer, an `NS_READDIR`
    /// failure). A rejected entry name is an error for that entry alone;
    /// the iteration continues past it.
    done: bool,
    /// The directory cap, which a quiesce point refuses.
    _held: crate::os::seraph::checkpoint::Held<{ crate::os::seraph::checkpoint::CAP }>,
}

impl ReadDir
{
    /// A directory handle for the listing (`std::fs::ReadDir::dir`):
    /// unsupported, since the `Dir` it returns (upstream's path-based
    /// `common::Dir`) opens through `canonicalize`, which seraph does not
    /// support until a client-side lexical resolver exists (#54).
    pub fn dir(&self) -> io::Result<Dir> { unsupported() }
}

impl Iterator for ReadDir
{
    type Item = io::Result<DirEntry>;

    fn next(&mut self) -> Option<Self::Item>
    {
        if self.done
        {
            return None;
        }
        let ipc_buf = crate::os::seraph::current_ipc_buf();
        if ipc_buf.is_null()
        {
            self.done = true;
            return Some(Err(io::Error::other("seraph fs: IPC buffer not registered")));
        }
        loop
        {
            let entry = match ns_readdir_one(self.dir_cap, self.next_idx, ipc_buf)
            {
                Ok(Some(e)) => e,
                Ok(None) =>
                {
                    self.done = true;
                    return None;
                }
                Err(e) =>
                {
                    self.done = true;
                    return Some(Err(e));
                }
            };
            self.next_idx = self.next_idx.saturating_add(1);

            // Filter the FAT-surfaced `.` / `..` entries. Std iterates
            // children, not the dir-self / dir-parent pseudo-entries.
            if entry.name == b"." || entry.name == b".."
            {
                continue;
            }

            // The name is wire input. `DirEntry::path` joins it onto the
            // parent, so only a single valid component names this entry; an
            // empty name or one with a slash would name another node.
            if validate_name(&entry.name).is_err()
            {
                return Some(Err(io::const_error!(
                    io::ErrorKind::InvalidData,
                    "seraph fs: NS_READDIR returned an invalid entry name",
                )));
            }
            // `validate_name` accepts only UTF-8.
            let name = OsString::from(core::str::from_utf8(&entry.name).unwrap_or_default());
            return Some(Ok(DirEntry {
                name,
                kind: entry.kind,
                parent_path: self.parent_path.clone(),
            }));
        }
    }
}

impl fmt::Debug for ReadDir
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        f.debug_struct("ReadDir")
            .field("dir_cap", &self.dir_cap)
            .field("next_idx", &self.next_idx)
            .field("parent_path", &self.parent_path)
            .field("done", &self.done)
            .finish()
    }
}

impl Drop for ReadDir
{
    fn drop(&mut self)
    {
        if self.dir_cap != 0
        {
            let _ = syscall::cap_delete(self.dir_cap);
        }
    }
}

pub struct DirEntry
{
    name: OsString,
    kind: NodeKind,
    parent_path: PathBuf,
}

impl DirEntry
{
    pub fn path(&self) -> PathBuf { self.parent_path.join(&self.name) }
    pub fn file_name(&self) -> OsString { self.name.clone() }
    /// The entry's name, borrowed: no allocation (backs
    /// `std::os::seraph::fs::DirEntryExt::file_name_ref`).
    pub fn file_name_ref(&self) -> &OsStr { &self.name }
    pub fn metadata(&self) -> io::Result<FileAttr>
    {
        // Refetch live attrs via stat — directory contents may have
        // changed since the enumeration produced this entry.
        stat(&self.path())
    }
    pub fn file_type(&self) -> io::Result<FileType>
    {
        // A socket or a FIFO is neither a file nor a directory.
        let is_dir = matches!(self.kind, NodeKind::Dir);
        let is_file = matches!(self.kind, NodeKind::File);
        Ok(FileType { is_dir, is_file, is_symlink: false })
    }
}

// ── Path walk ─────────────────────────────────────────────────────────────

/// Result of [`walk_path_to_file`].
pub(crate) struct WalkedFile
{
    /// Badged SEND addressing the resolved file node. Caller owns and
    /// must `cap_delete` when no longer needed.
    pub file_cap: u64,
    /// Size of the file as reported by the final `NS_LOOKUP`'s size hint.
    pub size: u64,
}

/// Result of [`walk_path_to_dir`].
pub(crate) struct WalkedDir
{
    /// Badged SEND addressing the resolved directory node. Caller owns
    /// and must `cap_delete` when no longer needed.
    pub dir_cap: u64,
}

/// Walk `path_str` from `root_cap` via `NS_LOOKUP`, sending as many whole components per request
/// as fit `MAX_LOOKUP_PATH_LEN`.
///
/// Splits on `/`, drops empty segments, validates component names per
/// the namespace-protocol rules. Every hop (including the final) must
/// resolve to a directory. Returns a freshly derived badged SEND on
/// the directory. On any error the helper deletes any partial cap it
/// owns before returning.
///
/// Used by `Command::spawn` (path-based cwd resolution) and by
/// `std::env::set_current_dir`.
pub(crate) fn walk_path_to_dir(
    root_cap: u64,
    path_str: &str,
    ipc_buf: *mut u64,
) -> io::Result<WalkedDir>
{
    walk_path_to_dir_with_rights(root_cap, path_str, 0xFFFF, ipc_buf)
}

/// Variant of [`walk_path_to_dir`] that requests `requested_rights`
/// per hop instead of the `0xFFFF` "everything I'm allowed"
/// sentinel. Used by spawners that walk-and-attenuate a subtree cap
/// before installing it on a child via `CONFIGURE_NAMESPACE`.
pub(crate) fn walk_path_to_dir_with_rights(
    root_cap: u64,
    path_str: &str,
    requested_rights: u64,
    ipc_buf: *mut u64,
) -> io::Result<WalkedDir>
{
    let walked = walk_components(
        root_cap,
        path_str,
        requested_rights,
        ipc_buf,
        ExpectKind::Dir,
    )?;
    Ok(WalkedDir { dir_cap: walked.cap })
}

/// Walk `path_str` from `root_cap` via `NS_LOOKUP`, sending as many whole components per request
/// as fit `MAX_LOOKUP_PATH_LEN`.
///
/// Splits on `/`, drops empty segments, validates component names per
/// the namespace-protocol rules. Each non-final hop must resolve to a
/// directory; the final hop must resolve to a file. Returns a freshly
/// derived badged SEND on the file plus its size hint. On any error
/// the helper deletes any partial cap it owns before returning.
///
/// Used by `File::open` and by `Command::spawn` (binary lookup); both
/// callers wrap the result with their own per-handle bookkeeping.
pub(crate) fn walk_path_to_file(
    root_cap: u64,
    path_str: &str,
    ipc_buf: *mut u64,
) -> io::Result<WalkedFile>
{
    let walked = walk_components(root_cap, path_str, 0xFFFF, ipc_buf, ExpectKind::File)?;
    Ok(WalkedFile {
        file_cap: walked.cap,
        size: walked.size,
    })
}

/// Expected kind of the final path component for [`walk_components`].
enum ExpectKind
{
    Dir,
    File,
    /// Accept either kind at the leaf. Used by callers that do not
    /// know upfront whether the target is a file or a directory
    /// (`unlink`, `stat`, `exists`).
    Any,
}

/// Internal: result of a generic component walk.
struct WalkedNode
{
    cap: u64,
    size: u64,
    kind: NodeKind,
}

/// Every namespace right `namespace_protocol::rights` defines. A walk that
/// requests all of them asks for whatever the anchor holds.
const NS_DEFINED_RIGHTS: u64 = {
    use namespace_protocol::rights::{
        ADMIN, EXEC, LOOKUP, MUTATE_DIR, READ, READDIR, STAT, WRITE,
    };
    (LOOKUP | READDIR | STAT | READ | WRITE | EXEC | MUTATE_DIR | ADMIN) as u64
};

/// Internal kind-parameterised walk shared by [`walk_path_to_file`] and
/// [`walk_path_to_dir`]. `requested_rights` is the mask sent on every
/// hop; the namespace server intersects it against parent rights and
/// per-entry `max_rights`. Callers wanting "everything I'm allowed"
/// pass `0xFFFF`; callers walking-and-attenuating a subtree pass the
/// target rights mask directly.
///
/// A path with no components (e.g. `"/"`) denotes the anchor directory
/// itself: directory walks (`Dir`/`Any`) return an owned copy of
/// `root_cap`, with the endpoint rights it carries, when `requested_rights` includes every right in
/// [`NS_DEFINED_RIGHTS`], and `InvalidInput` otherwise, since no hop
/// narrows the anchor; file walks reject it with `InvalidInput`.
///
/// A request answered `Busy`, which the view service did not admit, is sent
/// again after a pause ([`BusyWait`], one wait for the whole walk); one still
/// not admitted at the wait's end fails `ResourceBusy`.
fn walk_components(
    root_cap: u64,
    path_str: &str,
    requested_rights: u64,
    ipc_buf: *mut u64,
    expect_kind: ExpectKind,
) -> io::Result<WalkedNode>
{
    let mut walk = PathWalk::new(path_str.as_bytes());
    if walk.is_finished()
    {
        // A path with no components (e.g. "/") denotes the anchor
        // directory itself. Directory walks resolve it to the anchor;
        // file walks have no such target. Return an owned derived copy
        // so the caller's `cap_delete` bookkeeping is uniform with the
        // walked-child case — handing back the borrowed `root_cap`
        // would let a later release delete the anchor cap.
        //
        // The copy keeps the anchor's badge, and with it the anchor's
        // namespace rights, which only the server narrows
        // (docs/namespace-model.md § Namespace Rights). It is returned
        // only to a caller that requests every defined right; a narrower
        // request cannot be honoured without a hop. `cap_derive` takes the
        // kernel's endpoint rights, not namespace rights.
        return match expect_kind
        {
            ExpectKind::File => Err(io::const_error!(
                io::ErrorKind::InvalidInput,
                "seraph fs: path resolves to no components",
            )),
            ExpectKind::Dir | ExpectKind::Any
                if requested_rights & NS_DEFINED_RIGHTS != NS_DEFINED_RIGHTS =>
            {
                Err(io::const_error!(
                    io::ErrorKind::InvalidInput,
                    "seraph fs: the anchor directory cannot be attenuated",
                ))
            }
            ExpectKind::Dir | ExpectKind::Any =>
            {
                let dup = syscall::cap_derive(root_cap, syscall_abi::RIGHTS_EP_SEND_GRANT)
                    .map_err(|_| {
                        call_failed(root_cap, "seraph fs: cap_derive of anchor dir failed")
                    })?;
                Ok(WalkedNode {
                    cap: dup,
                    size: 0,
                    kind: NodeKind::Dir,
                })
            }
        };
    }
    for c in walk.components()
    {
        if validate_name(c).is_err()
        {
            return Err(io::const_error!(
                io::ErrorKind::InvalidInput,
                "seraph fs: invalid path component",
            ));
        }
    }

    // Walk: hold one cap at a time. `current_cap` starts as the
    // shared root cap (do not delete on advance). After the first
    // request it points at a freshly-derived child cap that we own and
    // must `cap_delete` when we move past it. Each request carries as
    // many of the remaining components as fit one message; the server
    // walks as many of them as it owns and its reply says how many it
    // consumed (shared/namespace-protocol/README.md § `NS_LOOKUP`).
    let mut current_cap = root_cap;
    let mut current_owns = false;
    let mut size_hint: u64 = 0;
    let mut leaf_kind = NodeKind::Dir;
    let mut busy: Option<BusyWait> = None;

    while let Some(request) = walk.request()
    {
        // Cap-native rights model: server intersects
        // `parent_rights & entry.max_rights & caller_requested` at every
        // component it walks. `requested_rights` is the mask the caller
        // wants on every component; `0xFFFF` is the "everything I'm
        // allowed" sentinel used by `File::open` and friends, and an
        // explicit narrow mask is used by walk-and-attenuate spawners.
        let msg = IpcMessage::builder(request.label())
            .word(0, requested_rights)
            .bytes(1, request.path())
            .build();

        count_ns_lookup_call();
        // SAFETY: ipc_buf is the registered IPC buffer for this thread.
        let reply = match unsafe { deadline_call(current_cap, &msg, ipc_buf) }
        {
            Ok(r) => r,
            Err(e) =>
            {
                let err = call_error(current_cap, e, "seraph fs: NS_LOOKUP ipc_call failed");
                if current_owns
                {
                    let _ = syscall::cap_delete(current_cap);
                }
                return Err(err);
            }
        };
        if reply.label == NsError::Busy.as_label() && busy.get_or_insert_with(BusyWait::new).pause()
        {
            delete_reply_caps(&reply);
            continue;
        }
        // The server is not trusted, so its reply is taken whole or not at
        // all, and the node behind a taken one is let go.
        let taken = walk.take_reply(&request, reply.label, reply.words(), reply.caps());
        if current_owns
        {
            let _ = syscall::cap_delete(current_cap);
        }
        let reached = match taken
        {
            Ok(reached) => reached,
            Err(error) =>
            {
                delete_reply_caps(&reply);
                return Err(lookup_error(&walk, &reply, error));
            }
        };
        current_cap = reached.cap;
        current_owns = true;
        if walk.is_finished()
        {
            match expect_kind
            {
                ExpectKind::File if reached.kind == NodeKind::Dir =>
                {
                    let _ = syscall::cap_delete(current_cap);
                    return Err(io::const_error!(
                        io::ErrorKind::IsADirectory,
                        "seraph fs: target path is a directory",
                    ));
                }
                ExpectKind::Dir if reached.kind != NodeKind::Dir =>
                {
                    let _ = syscall::cap_delete(current_cap);
                    return Err(io::const_error!(
                        io::ErrorKind::NotADirectory,
                        "seraph fs: target path is not a directory",
                    ));
                }
                _ => {}
            }
            leaf_kind = reached.kind;
        }
        size_hint = reached.size;
    }

    // Every component passed `validate_name`, so each fits a request and
    // the loop ends only with the walk finished.
    Ok(WalkedNode {
        cap: current_cap,
        size: size_hint,
        kind: leaf_kind,
    })
}

/// Delete every capability of `reply`, a reply no capability is taken from.
fn delete_reply_caps(reply: &IpcMessage)
{
    for &cap in reply.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
}

/// The `WORDS` data words and `CAPS` capabilities of `reply`, a filesystem
/// server's reply to a request whose success carries just those, taken whole or
/// not at all (`ipc::reply::take`): every capability of a reply not taken is
/// deleted. `malformed` is the error of a success reply of other counts.
fn take_reply<const WORDS: usize, const CAPS: usize>(
    reply: &IpcMessage,
    malformed: &'static str,
) -> io::Result<([u64; WORDS], [u64; CAPS])>
{
    // A refusal's label is read for its error once its caps are gone.
    ipc::reply::take(reply, &[]).map_err(|_| refused_or_malformed(reply, malformed))
}

/// The error of `reply`, a filesystem server's reply its reader did not take:
/// what its label reports, or `InvalidData` for a success reply of another
/// shape than its request's, named by `malformed`.
fn refused_or_malformed(reply: &IpcMessage, malformed: &'static str) -> io::Error
{
    if reply.label == fs_errors::SUCCESS
    {
        io::Error::new(io::ErrorKind::InvalidData, malformed)
    }
    else
    {
        map_fs_error(reply)
    }
}

/// The error of the walk `walk` that `reply` ended, `error` being what
/// [`PathWalk::take_reply`] read in it: the gate's refusal by its reason, a
/// server's refusal naming the component it failed at, or a reply the walk
/// cannot use.
fn lookup_error(walk: &PathWalk<'_>, reply: &IpcMessage, error: NsError) -> io::Error
{
    // A request the gate refused was walked at no component; its reply's word
    // is the refusal's reason.
    if let Some(refused) = gate_refusal(reply)
    {
        return refused;
    }
    if reply.label == 0
    {
        return if error == NsError::NotADirectory
        {
            io::const_error!(
                io::ErrorKind::NotADirectory,
                "seraph fs: non-final path component is not a directory",
            )
        }
        else
        {
            io::const_error!(io::ErrorKind::Other, "seraph fs: malformed NS_LOOKUP reply")
        };
    }
    // An error reply names the failing component by its index in the
    // request's path.
    let name = walk.component(reply.word(0)).unwrap_or(b"<unknown>");
    let name_str = core::str::from_utf8(name).unwrap_or("<non-utf8>");
    io::Error::new(
        ns_error_to_io(error).kind(),
        crate::format!("seraph fs: NS_LOOKUP failed at component {name_str:?}"),
    )
}

/// Split a path into `(parent_dir_cap, leaf_name)`. The parent walk
/// uses [`walk_path_to_dir`] anchored at `root_dir_cap` for absolute
/// paths and `current_dir_cap` for relative paths. If the parent is
/// the anchor itself (no intermediate components), the anchor cap is
/// returned with `parent_owned == false`; otherwise an owned badged
/// SEND is returned and the caller is responsible for `cap_delete`.
///
/// Used by `unlink`, `rmdir`, `rename`, `DirBuilder::mkdir`, and the
/// `File::open` write/create paths.
pub(crate) struct SplitParent
{
    pub parent_cap: u64,
    pub parent_owned: bool,
    pub leaf: Vec<u8>,
    /// Whether the walk to the parent starts at the root directory, not at the
    /// current one.
    absolute: bool,
    /// The path walked from there to the parent.
    parent: String,
}

impl SplitParent
{
    /// Whether this parent and `other` are one walk of the same components from
    /// the same directory. Two parents that differ here can still be one
    /// directory, reached by two ways.
    fn same_walk(&self, other: &Self) -> bool
    {
        // Empty components are skipped, as `PathWalk` skips them.
        let components = |path: &str| -> Vec<String> {
            path.split('/').filter(|c| !c.is_empty()).map(String::from).collect()
        };
        self.absolute == other.absolute && components(&self.parent) == components(&other.parent)
    }
}

pub(crate) fn split_parent_and_leaf(
    path: &Path,
    ipc_buf: *mut u64,
) -> io::Result<SplitParent>
{
    let path_str = path.to_str().ok_or_else(|| {
        io::const_error!(io::ErrorKind::InvalidInput, "seraph fs: non-UTF-8 path")
    })?;

    // Strip a single trailing `/` so `/foo/` and `/foo` are equivalent
    // at the leaf-name level (matches POSIX `rmdir("/foo/")`).
    let trimmed = if path_str.len() > 1 && path_str.ends_with('/')
    {
        &path_str[..path_str.len() - 1]
    }
    else
    {
        path_str
    };
    if trimmed.is_empty() || trimmed == "/"
    {
        return Err(io::const_error!(
            io::ErrorKind::InvalidInput,
            "seraph fs: path has no leaf",
        ));
    }

    let (parent_str, leaf_str) = match trimmed.rfind('/')
    {
        Some(idx) => (&trimmed[..idx], &trimmed[idx + 1..]),
        None => ("", trimmed),
    };
    if leaf_str.is_empty()
    {
        return Err(io::const_error!(
            io::ErrorKind::InvalidInput,
            "seraph fs: path has empty leaf",
        ));
    }

    let leaf_bytes = leaf_str.as_bytes();
    if validate_name(leaf_bytes).is_err()
    {
        return Err(io::const_error!(
            io::ErrorKind::InvalidInput,
            "seraph fs: invalid leaf name",
        ));
    }

    let anchor_cap = if path_str.starts_with('/')
    {
        crate::os::seraph::root_dir_cap()
    }
    else
    {
        crate::os::seraph::current_dir_cap()
    };
    if anchor_cap == 0
    {
        return Err(io::const_error!(
            io::ErrorKind::Unsupported,
            "seraph fs: no anchor dir cap for this path \
             (root_dir_cap zero for absolute paths; current_dir_cap \
              zero for relative paths)",
        ));
    }

    let absolute = path_str.starts_with('/');
    let parent = String::from(parent_str);
    // `parent_str` is empty when the parent is the anchor (e.g.
    // path = "/foo" → parent_str = "", anchor = root; path = "foo" →
    // parent_str = "", anchor = cwd). Return the anchor cap without
    // claiming ownership so the caller does not cap_delete a borrowed
    // shared cap.
    if parent_str.is_empty() || parent_str == "/"
    {
        return Ok(SplitParent {
            parent_cap: anchor_cap,
            parent_owned: false,
            leaf: leaf_bytes.to_vec(),
            absolute,
            parent,
        });
    }

    let walked = walk_path_to_dir(anchor_cap, parent_str, ipc_buf)?;
    Ok(SplitParent {
        parent_cap: walked.dir_cap,
        parent_owned: true,
        leaf: leaf_bytes.to_vec(),
        absolute,
        parent,
    })
}

/// Release the parent cap returned by [`split_parent_and_leaf`] iff
/// it was owned. Helper to keep callers tidy.
fn release_split_parent(split: &SplitParent)
{
    if split.parent_owned
    {
        let _ = syscall::cap_delete(split.parent_cap);
    }
}

// ── Write helpers ─────────────────────────────────────────────────────────

/// The bytes a server's `SUCCESS` reply says it wrote of the `sent` ones sent
/// to go at `at`, and the position after them: the offset plus the count, or
/// the end of the file an append's reply gives (fs-driver-protocol.md § Label
/// 4). `InvalidData` for a reply of other words, of other than `caps`
/// capabilities, or one that counts more bytes than were sent or than lie below
/// the end it gives. The capabilities themselves are the caller's to delete.
fn take_written(
    reply: &IpcMessage,
    at: WriteAt,
    sent: usize,
    caps: usize,
) -> io::Result<(usize, u64)>
{
    let whole = reply.caps().len() == caps;
    let (count, end) = match (at, reply.words())
    {
        (WriteAt::Offset(offset), &[count]) if whole => (count, offset.saturating_add(count)),
        (WriteAt::End, &[count, end]) if whole && count <= end => (count, end),
        _ =>
        {
            return Err(io::const_error!(
                io::ErrorKind::InvalidData,
                "seraph fs: malformed reply to a write",
            ));
        }
    };
    match usize::try_from(count)
    {
        Ok(count) if count <= sent => Ok((count, end)),
        _ => Err(io::const_error!(
            io::ErrorKind::InvalidData,
            "seraph fs: a write reported more bytes than were sent",
        )),
    }
}

/// The label bit and the first word that tell the server a write goes at `at`:
/// an append names no offset.
fn write_place(at: WriteAt) -> (u64, u64)
{
    match at
    {
        WriteAt::Offset(offset) => (0, offset),
        WriteAt::End => (fs_labels::WRITE_APPEND, 0),
    }
}

/// Take `reply`, a server's `EXTENDED` answer to a write at `at` past the
/// file's end: it wrote no byte of the payload and made the file longer, and
/// the write is sent again (fs-driver-protocol.md § Label 4). `size`, the
/// `File`'s live size, takes the length the reply gives, so it stays right when
/// the write is abandoned there. A length that reaches the offset, or an append
/// so answered, is `InvalidData`, the server having no gap to fill, and so is a
/// reply of other words than the length or of other than `caps` capabilities,
/// which are the caller's to delete.
fn take_extended(
    reply: &IpcMessage,
    at: WriteAt,
    size: &AtomicU64,
    caps: usize,
) -> io::Result<()>
{
    let (WriteAt::Offset(offset), &[len], true) = (at, reply.words(), reply.caps().len() == caps)
    else
    {
        return Err(io::const_error!(
            io::ErrorKind::InvalidData,
            "seraph fs: malformed answer to a write past the end",
        ));
    };
    if len >= offset
    {
        return Err(io::const_error!(
            io::ErrorKind::InvalidData,
            "seraph fs: a write past the end extended the file past its offset",
        ));
    }
    let _ = size.fetch_max(len, Ordering::Relaxed);
    Ok(())
}

/// Inline `FS_WRITE` of at most `WRITE_INLINE_THRESHOLD` bytes at `at` against
/// `file_cap`, sent again while the server answers that it extended the file
/// toward the offset ([`take_extended`]). Returns the bytes written the server
/// reports (may be short; callers iterate) and the position after them
/// ([`take_written`]).
fn write_inline(
    file_cap: u64,
    size: &AtomicU64,
    at: WriteAt,
    payload: &[u8],
    ipc_buf: *mut u64,
) -> io::Result<(usize, u64)>
{
    debug_assert!(payload.len() <= WRITE_INLINE_THRESHOLD);
    let (append, offset) = write_place(at);
    let label = fs_labels::FS_WRITE | append | ((payload.len() as u64) << 16);
    let msg = IpcMessage::builder(label)
        .word(0, offset)
        .bytes(1, payload)
        .build();
    let reply = loop
    {
        // SAFETY: ipc_buf is the registered IPC buffer.
        let reply = unsafe { deadline_call(file_cap, &msg, ipc_buf) }
            .map_err(|e| call_error(file_cap, e, "seraph fs: FS_WRITE ipc_call failed"))?;
        // No reply of § Label 4 carries one, so none is taken that does; a
        // server may answer this loop many times.
        delete_reply_caps(&reply);
        if reply.label != fs_errors::EXTENDED
        {
            break reply;
        }
        take_extended(&reply, at, size, 0)?;
    };
    if reply.label != fs_errors::SUCCESS
    {
        return Err(map_fs_error(&reply));
    }
    take_written(&reply, at, payload.len(), 0)
}

/// A `File`'s write source frame: a page from memmgr, mapped writable at a
/// reserved VA from the `File`'s first memory-cap write until it drops.
/// One write at a time holds it ([`FrameSlot`]).
struct WriteFrame
{
    cap: u64,
    region_id: u64,
    range: crate::sys::reserve::ReservedRange,
}

impl WriteFrame
{
    fn va(&self) -> u64
    {
        self.range.va_start()
    }
}

/// The write frame a `File` keeps between its memory-cap writes.
enum FrameSlot
{
    /// None: before the first such write, while one holds the frame, and after
    /// one left its frame to a driver that may still copy from it
    /// ([`FrameState::Copying`]).
    Empty,
    /// The frame, idle: nothing is derived from its cap.
    Kept(Box<WriteFrame>),
    /// The driver kept more of a frame than one revoke ends
    /// ([`FrameState::Held`]), so this `File` takes no other: a driver that
    /// does so costs one page for each `File`, not one for each chunk.
    Refused,
}

// The memmgr calls the calling thread has made for write frames
// ([`write_frame_memmgr_calls`]).
#[thread_local]
// restore: none
static WRITE_FRAME_MEMMGR_CALLS: Cell<u64> = Cell::new(0);

/// The memmgr calls the calling thread has made for `File` write frames: one
/// `REQUEST_MEMORY_CAPS` for each frame it took and one `RELEASE_MEMORY_CAPS`
/// for each it returned (`std::os::seraph::fs::write_frame_memmgr_calls`).
pub(crate) fn write_frame_memmgr_calls() -> u64
{
    WRITE_FRAME_MEMMGR_CALLS.get()
}

/// Count one memmgr call made for a write frame.
fn count_write_frame_call()
{
    WRITE_FRAME_MEMMGR_CALLS.set(WRITE_FRAME_MEMMGR_CALLS.get().wrapping_add(1));
}

// The `NS_LOOKUP` calls the calling thread's path walks have made
// ([`ns_lookup_calls`]).
#[thread_local]
// restore: none
static NS_LOOKUP_CALLS: Cell<u64> = Cell::new(0);

/// The `NS_LOOKUP` calls the calling thread's path walks have made
/// (`std::os::seraph::fs::ns_lookup_calls`).
pub(crate) fn ns_lookup_calls() -> u64
{
    NS_LOOKUP_CALLS.get()
}

/// Count one `NS_LOOKUP` call a path walk makes.
fn count_ns_lookup_call()
{
    NS_LOOKUP_CALLS.set(NS_LOOKUP_CALLS.get().wrapping_add(1));
}

/// Return a write frame's run to memmgr by its region id, counted.
fn release_frame_run(region_id: u64)
{
    count_write_frame_call();
    crate::sys::alloc::seraph::slab_release_fresh(region_id);
}

/// Request a source frame from memmgr and map it into this process's own
/// address space `aspace`, funding the page tables the map needs
/// (`mem_map_funded`). A frame that fails to map was never shown to a driver,
/// so its cap is deleted and its run returned.
fn acquire_write_frame(aspace: u64, memmgr_ep: u64) -> io::Result<WriteFrame>
{
    use crate::sys::alloc::seraph::{mem_map_funded, slab_request_pages};

    count_write_frame_call();
    let (cap, _, region_id) = slab_request_pages(memmgr_ep, 1)
        .ok_or_else(|| io::Error::other("seraph fs: memmgr REQUEST_MEMORY_CAPS failed"))?;
    let range = crate::sys::reserve::reserve_pages(1).map_err(|_| {
        let _ = syscall::cap_delete(cap);
        release_frame_run(region_id);
        io::Error::other("seraph fs: reserve_pages failed for write frame")
    })?;
    // SAFETY: `range` is a fresh reservation from the per-process arena,
    // owned here: VA no Rust object or IPC page occupies.
    let mapped =
        unsafe { mem_map_funded(cap, aspace, range.va_start(), 0, 1, syscall::MAP_WRITABLE) };
    if mapped.is_err()
    {
        // A one-page map that fails maps nothing, so the reservation is free.
        crate::sys::reserve::unreserve_pages(range);
        let _ = syscall::cap_delete(cap);
        release_frame_run(region_id);
        return Err(io::Error::other("seraph fs: mem_map MAP_WRITABLE failed"));
    }
    Ok(WriteFrame { cap, region_id, range })
}

/// Tear an idle write frame down and return its run to memmgr: unmap it, delete
/// the cap, from which nothing is derived, and release the run by its region
/// id. The release relies on the driver holding no mapping of the frame past
/// the copy, which services/fs/docs/fs-driver-protocol.md § Label 12 requires
/// of it: the revoke that ended a chunk withdrew a derivation the driver kept
/// but not a mapping it made. A frame whose unmap fails stays mapped, reserved,
/// and accounted to this process until it exits. Called when the `File` that
/// holds the frame drops, and for a frame whose write found the slot refilled
/// by a concurrent write of the same `File`, or refused after one.
fn release_write_frame(frame: WriteFrame, aspace: u64)
{
    // SAFETY: the frame owns its reserved page, which holds no Rust object;
    // the write path reaches it only through raw pointers, and consuming the
    // frame here ends every use of it.
    if unsafe { syscall::mem_unmap(aspace, frame.va(), 1) }.is_err()
    {
        return;
    }
    crate::sys::reserve::unreserve_pages(frame.range);
    let _ = syscall::cap_delete(frame.cap);
    release_frame_run(frame.region_id);
}

/// The capabilities a driver's reply to a taken or extended `FS_WRITE_MEMORY`
/// carries: the source page, moved back.
const LENT_BACK: usize = 1;

/// The error of a memory-cap write of a `File` whose driver kept a write frame
/// ([`FrameSlot::Refused`]).
const FRAME_HELD: io::Error =
    io::const_error!(io::ErrorKind::Other, "seraph fs: the driver kept a write frame");

/// What one `FS_WRITE_MEMORY` chunk leaves of its frame.
#[derive(Clone, Copy, PartialEq, Eq)]
enum FrameState
{
    /// Nothing is derived from its cap: the driver never received the frame,
    /// or it replied and the revoke ended what it kept.
    Idle,
    /// The call was interrupted, or its deadline ended it, after the driver
    /// received it, so the driver may still copy from the frame.
    Copying,
    /// The driver replied, and has more derived from the frame's cap than one
    /// `SYS_CAP_REVOKE` ends, which § Label 12 does not allow it.
    Held,
}

/// Bulk write via `FS_WRITE_MEMORY`: loop chunks of at most `PAGE_SIZE`
/// bytes through the `File`'s [`WriteFrame`] and into the file. The write
/// takes the frame out of `slot`, or acquires one from memmgr when the slot is
/// empty (the `File`'s first memory-cap write, or one beside another of the
/// same `File`), and puts it back once the write ends with the frame idle;
/// a frame that finds the slot refilled by a concurrent write, or refused, is
/// released with [`release_write_frame`]. After a call interrupted, or ended by
/// the thread's call deadline, once the driver received it
/// ([`FrameState::Copying`]) the driver may still be copying from the frame,
/// so it is left mapped and accounted to this process until it exits instead,
/// and the next write takes a fresh one. A call that ended before the driver
/// received it, or was not sent under a deadline already passed, or that the
/// driver answered, leaves the frame idle, unless the driver has derived more
/// from it than one revoke ends ([`FrameState::Held`]). How long the end of
/// those takes is the driver's choice, so the write ends there, short, the frame
/// is left as one that may still be copied from is, and the slot refuses every
/// later memory-cap write of the `File`, with an error. A write already under
/// way beside it can lose its own frame so too, and no write after it. A chunk
/// the driver answers by extending the file toward it is sent again.
///
/// Returns the bytes written and the position after them. An error after some
/// chunks reached the file returns those instead, as a short write, so the
/// caller's position stays in step with the file; the error recurs on the next
/// call. Each chunk of an append goes to the end of the file as its own request
/// finds it, so a concurrent appender's bytes can lie between two of them.
fn write_memory_chunks(
    file_cap: u64,
    size: &AtomicU64,
    slot: &Mutex<FrameSlot>,
    aspace: u64,
    memmgr_ep: u64,
    base: WriteAt,
    payload: &[u8],
    ipc_buf: *mut u64,
) -> io::Result<(usize, u64)>
{
    let kept = {
        let mut held = slot.lock().unwrap_or_else(PoisonError::into_inner);
        match crate::mem::replace(&mut *held, FrameSlot::Empty)
        {
            FrameSlot::Kept(frame) => Some(frame),
            FrameSlot::Empty => None,
            FrameSlot::Refused =>
            {
                *held = FrameSlot::Refused;
                return Err(FRAME_HELD);
            }
        }
    };
    let frame = match kept
    {
        Some(frame) => frame,
        None => Box::new(acquire_write_frame(aspace, memmgr_ep)?),
    };
    let mut total: usize = 0;
    let mut end = 0;
    let mut error = None;
    let mut state = FrameState::Idle;
    while total < payload.len() && state == FrameState::Idle
    {
        let chunk = &payload[total..(payload.len().min(total + PAGE_SIZE_USIZE))];
        let chunk_at = match base
        {
            WriteAt::Offset(offset) => WriteAt::Offset(offset.saturating_add(total as u64)),
            WriteAt::End => WriteAt::End,
        };
        let sent;
        (state, sent) = write_frame_chunk(file_cap, size, &frame, chunk_at, chunk, ipc_buf);
        match sent
        {
            Ok(None) =>
            {}
            Ok(Some((n, after))) =>
            {
                total += n;
                end = after;
                if n < chunk.len()
                {
                    // Short write — let the caller (`write_all`) iterate.
                    break;
                }
            }
            Err(e) =>
            {
                error = Some(e);
                break;
            }
        }
    }
    let spare = {
        let mut held = slot.lock().unwrap_or_else(PoisonError::into_inner);
        match (state, &*held)
        {
            (FrameState::Idle, FrameSlot::Empty) =>
            {
                *held = FrameSlot::Kept(frame);
                None
            }
            (FrameState::Idle, _) => Some(frame),
            // The frame stays mapped and accounted to this process.
            (FrameState::Copying, _) => None,
            (FrameState::Held, _) => match crate::mem::replace(&mut *held, FrameSlot::Refused)
            {
                // A concurrent write's, idle.
                FrameSlot::Kept(other) => Some(other),
                FrameSlot::Empty | FrameSlot::Refused => None,
            },
        }
    };
    if let Some(spare) = spare
    {
        release_write_frame(*spare, aspace);
    }
    match error
    {
        Some(e) if total == 0 => Err(e),
        // The chunk that took no byte had the file extended toward it.
        None if total == 0 && state == FrameState::Held => Err(FRAME_HELD),
        _ => Ok((total, end)),
    }
}

/// Copy `chunk` into `frame`, zero the rest of the page, and send one
/// `FS_WRITE_MEMORY` for it.
///
/// The driver receives a `MAP`-only derivation of the frame cap, never the
/// frame cap itself, and returns it as services/fs/docs/fs-driver-protocol.md
/// § Label 12 requires. Every cap the reply carries is deleted, and so is
/// the derivation's handle: a delete of a handle the request moved away finds
/// its slot empty and succeeds doing nothing, while one the kernel left here
/// is freed.
///
/// Returns what is left of the frame, and the bytes written and the position
/// after them ([`take_written`]), or `None` when the driver extended the file
/// toward the offset instead ([`take_extended`]) and the chunk is to be sent
/// again. One `SYS_CAP_REVOKE` ends what the driver kept of the derivation, so
/// the driver does not choose how long a chunk takes after its reply.
fn write_frame_chunk(
    file_cap: u64,
    size: &AtomicU64,
    frame: &WriteFrame,
    at: WriteAt,
    chunk: &[u8],
    ipc_buf: *mut u64,
) -> (FrameState, io::Result<Option<(usize, u64)>>)
{
    // SAFETY: the frame is mapped writable for one page at `frame.va()` and
    // used by this write alone; `chunk.len() <= PAGE_SIZE`.
    unsafe {
        let va = frame.va() as *mut u8;
        core::ptr::copy_nonoverlapping(chunk.as_ptr(), va, chunk.len());
        core::ptr::write_bytes(va.add(chunk.len()), 0, PAGE_SIZE_USIZE - chunk.len());
    }
    // A call under a deadline already passed is not sent: report it before
    // the derivation is made. A deadline that passes after this check is
    // settled by the delete of the derivation below.
    if crate::os::seraph::call_time_left().is_some_and(|left| left.is_zero()) {
        let late = io::const_error!(
            io::ErrorKind::TimedOut,
            "seraph fs: FS_WRITE_MEMORY past the call deadline",
        );
        return (FrameState::Idle, Err(late));
    }
    let Ok(lent) = syscall::cap_derive(frame.cap, syscall_abi::RIGHTS_MEM_MAP)
    else
    {
        let failed = io::Error::other("seraph fs: cap_derive of write frame failed");
        return (FrameState::Idle, Err(failed));
    };
    let (append, offset) = write_place(at);
    let msg = IpcMessage::builder(fs_labels::FS_WRITE_MEMORY | append)
        .word(0, offset)
        .word(1, chunk.len() as u64)
        .word(2, 0)
        .cap(lent)
        .build();
    // SAFETY: ipc_buf is the registered IPC buffer.
    let reply = unsafe { deadline_call(file_cap, &msg, ipc_buf) };
    if let Ok(reply) = &reply
    {
        delete_reply_caps(reply);
    }
    // The kernel moves the derivation only when the driver receives the
    // message, so a handle that still resolves finds it here: the driver never
    // had the frame. The delete cannot tell the two apart, since a delete of
    // the slot the move emptied succeeds as well.
    let lent_kept = syscall::cap_info(lent, syscall_abi::CAP_INFO_TAG_RIGHTS).is_ok();
    let _ = syscall::cap_delete(lent);
    let reply = match reply
    {
        Ok(reply) => reply,
        // `Interrupted` and `WouldBlock` (the thread's call deadline passed) are
        // the errors a call can return after the driver received the message;
        // every other one ends the call before the driver received it: a refusal
        // before the call blocked, or `NoReceiver`, which also releases a queued
        // call (`ipc::ipc_call` and `ipc::ipc_call_timeout` # Errors). Either of
        // the two leaves the frame idle when the derivation never left (a call
        // ended while queued, or not sent under a deadline already passed).
        // Otherwise the driver may still copy from the frame, and the derivation
        // is left with it.
        Err(e) =>
        {
            let received = !lent_kept
                && (e == syscall_abi::SyscallError::Interrupted as i64
                    || e == syscall_abi::SyscallError::WouldBlock as i64);
            let state = if received { FrameState::Copying } else { FrameState::Idle };
            let err = call_error(file_cap, e, "seraph fs: FS_WRITE_MEMORY ipc_call failed");
            return (state, Err(err));
        }
    };
    // The frame outlives this chunk, so a derivation the driver received and
    // kept in breach of § Label 12 is withdrawn once the reply settles the
    // chunk: the next chunk lends a fresh one.
    let held = !lent_kept
        && syscall::cap_revoke(frame.cap) == Err(syscall_abi::SyscallError::Interrupted as i64);
    let state = if held { FrameState::Held } else { FrameState::Idle };
    (state, take_chunk_reply(&reply, at, size, chunk.len()))
}

/// Read `reply`, the driver's answer to one `FS_WRITE_MEMORY` of `sent` bytes
/// at `at`, as [`write_frame_chunk`] returns it.
fn take_chunk_reply(
    reply: &IpcMessage,
    at: WriteAt,
    size: &AtomicU64,
    sent: usize,
) -> io::Result<Option<(usize, u64)>>
{
    if reply.label == fs_errors::EXTENDED
    {
        take_extended(reply, at, size, LENT_BACK)?;
        return Ok(None);
    }
    if reply.label != fs_errors::SUCCESS
    {
        return Err(map_fs_error(reply));
    }
    take_written(reply, at, sent, LENT_BACK).map(Some)
}

/// Send `FS_CLOSE` on the open cap of every `File` not yet dropped, and of
/// every open the session table keeps unclosed (`session::close_unclosed`):
/// the process-exit hook, run by `std::os::seraph::_start` once `main` returns
/// and by `std::process::exit`, before the exit syscall. A `File` the process
/// never drops would otherwise leave its open in the fs driver past the
/// process's death (fs-driver-protocol.md § Label 18) until the driver next
/// finds its session's liveness cap gone with the process. The caps are left
/// for the exit to free. A crash or a kill runs no exit hook and sends no
/// `FS_CLOSE`; the driver releases such an open with its session once it finds
/// the session's liveness cap gone. An open whose close does not fit in the
/// time the exit gives them (`session::close_noted`) is left to that too.
pub(crate) fn close_open_files()
{
    let ipc_buf = crate::os::seraph::current_ipc_buf();
    if ipc_buf.is_null()
    {
        return;
    }
    session::close_unclosed(ipc_buf);
    session::close_noted(ipc_buf);
}

/// Send `FS_CLOSE` on `open_cap`, an open cap this process no longer uses,
/// and delete the cap. A close the calling thread cannot send, past its call
/// deadline or with no IPC buffer (`ipc_buf` null), leaves the cap to the
/// session table, which sends the close at the process's next `File::open`
/// or at its exit (`session::keep_unclosed`).
fn close_open(open_cap: u64, ipc_buf: *mut u64)
{
    if !ipc_buf.is_null()
    {
        let close = IpcMessage::new(fs_labels::FS_CLOSE);
        // SAFETY: ipc_buf is the registered IPC buffer.
        let sent = unsafe { deadline_call(open_cap, &close, ipc_buf) };
        if let Ok(reply) = &sent
        {
            // A close is answered by its label alone.
            delete_reply_caps(reply);
        }
        if sent.err() != Some(syscall_abi::SyscallError::WouldBlock as i64)
        {
            let _ = syscall::cap_delete(open_cap);
            return;
        }
    }
    keep_unclosed(open_cap);
}

/// Send `FS_OPEN` on the file node cap `node_cap`, moving `session` (a
/// SEND-only copy of this process's session cap with the node's driver) to the
/// driver in `caps[0]`, and return the open cap, all the reply carries
/// (fs-driver-protocol.md § Label 18).
fn file_open(node_cap: u64, session: u64, ipc_buf: *mut u64) -> io::Result<u64>
{
    let msg = IpcMessage::builder(fs_labels::FS_OPEN).cap(session).build();
    // SAFETY: ipc_buf is the registered IPC buffer.
    let reply = unsafe { deadline_call(node_cap, &msg, ipc_buf) }
        .map_err(|e| call_error(node_cap, e, "seraph fs: FS_OPEN ipc_call failed"))?;
    let ([], [open]) = take_reply(&reply, "seraph fs: malformed FS_OPEN reply")?;
    Ok(open)
}

/// Send `FS_TRUNCATE(0)` against `file_cap`. v1 only supports the
/// truncate-to-zero shrink; the server replies `IO_ERROR` for any
/// non-zero `new_len` and the client pre-rejects with `Unsupported`.
fn file_truncate_zero(file_cap: u64, ipc_buf: *mut u64) -> io::Result<()>
{
    let msg = IpcMessage::builder(fs_labels::FS_TRUNCATE).word(0, 0).build();
    // SAFETY: ipc_buf is the registered IPC buffer.
    let reply = unsafe { deadline_call(file_cap, &msg, ipc_buf) }
        .map_err(|e| call_error(file_cap, e, "seraph fs: FS_TRUNCATE ipc_call failed"))?;
    let ([], []) = take_reply(&reply, "seraph fs: malformed FS_TRUNCATE reply")?;
    Ok(())
}

/// Create the file at `path` and open it, in one `FS_CREATE` with
/// `CREATE_OPEN` on the parent directory's cap
/// (services/fs/docs/fs-driver-protocol.md § Label 13), and return the open
/// cap and the file's size. The request carries a copy of this process's
/// session with the parent's driver, taken first. The driver records the open
/// before it writes the entry, so a session start or an open this process's
/// node refuses (`QuotaExceeded`, `OutOfMemory`) fails the call with no file
/// created. The session is the new file's: the session table finds a node's
/// session by the driver endpoint the node cap names
/// (`SYS_ENDPOINT_IDENTIFY`), and the parent and the file are nodes of one
/// driver.
///
/// The kernel moves a capability only through a cap that carries
/// `RIGHTS_EP_GRANT`, and the request moves the session cap, so a parent cap
/// without it (an anchor its creator installed `SEND`-only, or vfsd's synthetic
/// root) is refused `PermissionDenied` before any request.
///
/// When `allow_existing` is false an existing entry of that name is
/// `AlreadyExists` (the `OpenOptions::create_new` path). When true the
/// request carries `CREATE_OPEN_EXISTING`, and the driver opens an existing
/// file of that name in the same request (the `OpenOptions::create` path).
fn create_and_open_at(
    path: &Path,
    ipc_buf: *mut u64,
    allow_existing: bool,
) -> io::Result<(u64, u64)>
{
    let split = split_parent_and_leaf(path, ipc_buf)?;
    let result = create_and_open_in(&split, ipc_buf, allow_existing);
    release_split_parent(&split);
    result
}

/// [`create_and_open_at`] in the parent directory `split` names.
fn create_and_open_in(
    split: &SplitParent,
    ipc_buf: *mut u64,
    allow_existing: bool,
) -> io::Result<(u64, u64)>
{
    // A parent an unmount revoked reads as dead, as the call on it would
    // (`call_failed`).
    let Ok(parent) = syscall::cap_info(split.parent_cap, syscall::CAP_INFO_TAG_RIGHTS)
    else
    {
        return Err(call_failed(split.parent_cap, "seraph fs: the parent directory's cap is gone"));
    };
    if parent & syscall::RIGHTS_EP_GRANT == 0
    {
        return Err(io::const_error!(
            io::ErrorKind::PermissionDenied,
            "seraph fs: the parent directory's cap carries no grant right, \
             so a create cannot carry its session",
        ));
    }
    let session = session_copy(split.parent_cap, ipc_buf)?;
    let mut label = fs_labels::FS_CREATE
        | fs_labels::CREATE_OPEN
        | ((split.leaf.len() as u64) << 16);
    if allow_existing
    {
        label |= fs_labels::CREATE_OPEN_EXISTING;
    }
    let msg = IpcMessage::builder(label)
        .bytes(0, &split.leaf)
        .cap(session)
        .build();
    // SAFETY: ipc_buf is the registered IPC buffer.
    let reply = unsafe { deadline_call(split.parent_cap, &msg, ipc_buf) };
    // A cap the kernel did not move (a refused call) is still ours and is
    // deleted here; a moved one left its slot empty, and the delete of an
    // empty slot succeeds without effect. The result is ignored.
    let _ = syscall::cap_delete(session);
    let reply = reply
        .map_err(|e| call_error(split.parent_cap, e, "seraph fs: FS_CREATE ipc_call failed"))?;
    let ([_, size], [open]) = take_reply(&reply, "seraph fs: malformed FS_CREATE reply")?;
    Ok((open, size))
}

/// Open the existing file at `path` (`File::open` without `create` or
/// `create_new`): walk to its node, then `FS_OPEN` it in this process's session
/// with its driver, and return the open cap and the size the walk reported. The
/// node cap goes once the open exists: every later file-scoped request goes to
/// the open cap.
fn open_existing(path: &Path, ipc_buf: *mut u64) -> io::Result<(u64, u64)>
{
    let path_str = path.to_str().ok_or_else(|| {
        io::const_error!(io::ErrorKind::InvalidInput, "seraph fs: non-UTF-8 path")
    })?;
    let anchor_cap = if path_str.starts_with('/')
    {
        crate::os::seraph::root_dir_cap()
    }
    else
    {
        crate::os::seraph::current_dir_cap()
    };
    if anchor_cap == 0
    {
        return Err(io::const_error!(
            io::ErrorKind::Unsupported,
            "seraph fs: no anchor dir cap for this path \
             (root_dir_cap zero for absolute paths; current_dir_cap \
              zero for relative paths)",
        ));
    }
    let walked = walk_path_to_file(anchor_cap, path_str, ipc_buf)?;
    let opened = session_copy(walked.file_cap, ipc_buf).and_then(|session| {
        let opened = file_open(walked.file_cap, session, ipc_buf);
        // As in `create_and_open_in`: an unmoved cap is still ours.
        let _ = syscall::cap_delete(session);
        opened
    });
    let _ = syscall::cap_delete(walked.file_cap);
    Ok((opened?, walked.size))
}

/// Open the file the node cap `node_cap` names, a descriptor this process
/// holds, as [`open_existing`] opens a walked node: `NS_STAT` for its size
/// and kind, then `FS_OPEN` in this process's session with its driver. The
/// node cap stays this process's. `create_new` is `AlreadyExists`, since
/// the file exists, and a directory is `IsADirectory`.
fn open_descriptor(
    node_cap: u64,
    opts: &OpenOptions,
    ipc_buf: *mut u64,
) -> io::Result<(u64, u64)>
{
    if opts.create_new
    {
        return Err(io::const_error!(
            io::ErrorKind::AlreadyExists,
            "seraph fs: a descriptor names an existing file",
        ));
    }
    let attr = node_stat(node_cap, ipc_buf)?;
    if matches!(attr.kind, NodeKind::Dir)
    {
        return Err(io::const_error!(
            io::ErrorKind::IsADirectory,
            "seraph fs: the descriptor names a directory",
        ));
    }
    let session = session_copy(node_cap, ipc_buf)?;
    let opened = file_open(node_cap, session, ipc_buf);
    // As in `create_and_open_in`: an unmoved cap is still ours.
    let _ = syscall::cap_delete(session);
    Ok((opened?, attr.size))
}

// ── File ──────────────────────────────────────────────────────────────────

/// A `std::fs::File`: an open of a file node, or one of this process's
/// stdio streams opened by its name under `/dev`, which the runtime
/// answers from its own tables, never the namespace
/// (runtime/ruststd/README.md § Descriptors).
pub struct File(FileKind);

enum FileKind
{
    /// An open of a file node, walked to or passed as a descriptor.
    Node(NodeFile),
    /// A stdio stream; it reads or writes as `std::io::stdin`,
    /// `stdout` or `stderr` does, and holds nothing of its own.
    Stream(Stream),
}

/// The node cap of this process's descriptor `name`, its named cap
/// [`DESCRIPTOR_PREFIX`] then `name`, or `NotFound` when its spawner passed
/// none. The cap stays in the table: each open takes its own open of the node.
fn descriptor_cap(name: &str) -> io::Result<u64>
{
    let mut key = String::from(DESCRIPTOR_PREFIX);
    key.push_str(name);
    crate::os::seraph::bootstrap_cap(&key).ok_or_else(|| {
        io::const_error!(io::ErrorKind::NotFound, "seraph fs: no such descriptor")
    })
}

/// Refuse an `OpenOptions` no open admits: no access mode, append with
/// truncate, or a truncate or create without write.
fn check_open_options(opts: &OpenOptions) -> io::Result<()>
{
    if !opts.read && !opts.write && !opts.append
    {
        return Err(io::const_error!(
            io::ErrorKind::InvalidInput,
            "seraph fs: open with no access mode",
        ));
    }
    if opts.append && opts.truncate
    {
        return Err(io::const_error!(
            io::ErrorKind::InvalidInput,
            "seraph fs: append and truncate are mutually exclusive",
        ));
    }
    if opts.truncate && !(opts.write || opts.append)
    {
        return Err(io::const_error!(
            io::ErrorKind::InvalidInput,
            "seraph fs: truncate requires write",
        ));
    }
    if opts.create && !(opts.write || opts.append)
    {
        return Err(io::const_error!(
            io::ErrorKind::InvalidInput,
            "seraph fs: create requires write",
        ));
    }
    if opts.create_new && !(opts.write || opts.append)
    {
        return Err(io::const_error!(
            io::ErrorKind::InvalidInput,
            "seraph fs: create_new requires write",
        ));
    }
    Ok(())
}

/// The stream `stream` opened with `opts`, which the caller has checked: in
/// its own direction only (read for standard input, write or append for the
/// others), and never `create_new`, since the name exists. `create` and
/// `truncate` change nothing on a stream.
fn open_stream(stream: Stream, opts: &OpenOptions) -> io::Result<Stream>
{
    if opts.create_new
    {
        return Err(io::const_error!(
            io::ErrorKind::AlreadyExists,
            "seraph fs: a stdio stream exists",
        ));
    }
    let reads = stream == Stream::Stdin;
    if (reads && (opts.write || opts.append)) || (!reads && opts.read)
    {
        return Err(io::const_error!(
            io::ErrorKind::PermissionDenied,
            "seraph fs: a stdio stream opens in its own direction only",
        ));
    }
    Ok(stream)
}

fn stream_wrong_direction() -> io::Error
{
    io::const_error!(
        io::ErrorKind::PermissionDenied,
        "seraph fs: a stdio stream opens in its own direction only",
    )
}

fn stream_not_seekable() -> io::Error
{
    io::const_error!(io::ErrorKind::NotSeekable, "seraph fs: a stdio stream is not seekable")
}

/// A stream's attributes: a FIFO of no size.
const STREAM_ATTR: FileAttr = FileAttr { size: 0, kind: NodeKind::Fifo, mtime_us: 0 };

impl File
{
    pub fn open(path: &Path, opts: &OpenOptions) -> io::Result<File>
    {
        check_open_options(opts)?;
        let kind = match path.to_str().and_then(dev_path)
        {
            Some(DevPath::Stream(stream)) => FileKind::Stream(open_stream(stream, opts)?),
            Some(DevPath::Descriptor(name)) =>
            {
                FileKind::Node(NodeFile::open(path, opts, Some(descriptor_cap(name)?))?)
            }
            None => FileKind::Node(NodeFile::open(path, opts, None)?),
        };
        Ok(File(kind))
    }

    pub fn file_attr(&self) -> io::Result<FileAttr>
    {
        match &self.0
        {
            FileKind::Node(f) => f.file_attr(),
            FileKind::Stream(_) => Ok(STREAM_ATTR),
        }
    }
    pub fn fsync(&self) -> io::Result<()> { Ok(()) }
    pub fn datasync(&self) -> io::Result<()> { Ok(()) }
    pub fn lock(&self) -> io::Result<()> { unsupported() }
    pub fn lock_shared(&self) -> io::Result<()> { unsupported() }
    pub fn try_lock(&self) -> Result<(), TryLockError>
    {
        Err(TryLockError::Error(unsupported_err()))
    }
    pub fn try_lock_shared(&self) -> Result<(), TryLockError>
    {
        Err(TryLockError::Error(unsupported_err()))
    }
    pub fn unlock(&self) -> io::Result<()> { unsupported() }

    pub fn truncate(&self, new_len: u64) -> io::Result<()>
    {
        match &self.0
        {
            FileKind::Node(f) => f.truncate(new_len),
            FileKind::Stream(_) => Err(io::const_error!(
                io::ErrorKind::InvalidInput,
                "seraph fs: a stdio stream has no length to set",
            )),
        }
    }

    pub fn read(&self, buf: &mut [u8]) -> io::Result<usize>
    {
        match &self.0
        {
            FileKind::Node(f) => f.read(buf),
            FileKind::Stream(Stream::Stdin) => io::Read::read(&mut Stdin::new(), buf),
            FileKind::Stream(_) => Err(stream_wrong_direction()),
        }
    }
    pub fn read_vectored(&self, bufs: &mut [IoSliceMut<'_>]) -> io::Result<usize>
    {
        match &self.0
        {
            FileKind::Node(f) => f.read_vectored(bufs),
            FileKind::Stream(Stream::Stdin) => io::Read::read_vectored(&mut Stdin::new(), bufs),
            FileKind::Stream(_) => Err(stream_wrong_direction()),
        }
    }
    pub fn is_read_vectored(&self) -> bool { false }
    pub fn read_buf(&self, cursor: BorrowedCursor<'_, u8>) -> io::Result<()>
    {
        match &self.0
        {
            FileKind::Node(f) => f.read_buf(cursor),
            FileKind::Stream(Stream::Stdin) => io::Read::read_buf(&mut Stdin::new(), cursor),
            FileKind::Stream(_) => Err(stream_wrong_direction()),
        }
    }

    pub fn write(&self, buf: &[u8]) -> io::Result<usize>
    {
        match &self.0
        {
            FileKind::Node(f) => f.write(buf),
            FileKind::Stream(Stream::Stdout) => io::Write::write(&mut Stdout::new(), buf),
            FileKind::Stream(Stream::Stderr) => io::Write::write(&mut Stderr::new(), buf),
            FileKind::Stream(Stream::Stdin) => Err(stream_wrong_direction()),
        }
    }
    pub fn write_vectored(&self, bufs: &[IoSlice<'_>]) -> io::Result<usize>
    {
        match &self.0
        {
            FileKind::Node(f) => f.write_vectored(bufs),
            FileKind::Stream(Stream::Stdout) => io::Write::write_vectored(&mut Stdout::new(), bufs),
            FileKind::Stream(Stream::Stderr) => io::Write::write_vectored(&mut Stderr::new(), bufs),
            FileKind::Stream(Stream::Stdin) => Err(stream_wrong_direction()),
        }
    }
    pub fn is_write_vectored(&self) -> bool { matches!(self.0, FileKind::Stream(_)) }
    pub fn flush(&self) -> io::Result<()> { Ok(()) }

    pub fn seek(&self, pos: SeekFrom) -> io::Result<u64>
    {
        match &self.0
        {
            FileKind::Node(f) => f.seek(pos),
            FileKind::Stream(_) => Err(stream_not_seekable()),
        }
    }
    pub fn size(&self) -> Option<io::Result<u64>>
    {
        match &self.0
        {
            FileKind::Node(f) => f.size(),
            FileKind::Stream(_) => None,
        }
    }
    pub fn tell(&self) -> io::Result<u64>
    {
        match &self.0
        {
            FileKind::Node(f) => f.tell(),
            FileKind::Stream(_) => Err(stream_not_seekable()),
        }
    }
    pub fn duplicate(&self) -> io::Result<File> { unsupported() }
    pub fn set_permissions(&self, _: FilePermissions) -> io::Result<()> { unsupported() }
    pub fn set_times(&self, _: FileTimes) -> io::Result<()> { unsupported() }
}

impl fmt::Debug for File
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        match &self.0
        {
            FileKind::Node(node) => node.fmt(f),
            FileKind::Stream(stream) => f.debug_tuple("File").field(stream).finish(),
        }
    }
}

/// An open of a file node.
struct NodeFile
{
    /// The open cap [`fs_labels::FS_OPEN`] minted for this `File`. Receives
    /// every file-scoped op (NS_STAT, FS_READ, FS_READ_MEMORY, FS_WRITE,
    /// FS_WRITE_MEMORY, FS_TRUNCATE, FS_CLOSE, synchronous client-initiated
    /// FS_RELEASE_MEMORY).
    file_cap: u64,
    /// Process aspace cap, captured at open for `mem_map` / `mem_unmap`.
    aspace: u64,
    /// memmgr endpoint cap captured at open; used by the write-frame
    /// path to acquire single-page DMA source frames.
    memmgr_ep: u64,
    /// The write source frame this `File` keeps between memory-cap writes
    /// ([`write_memory_chunks`]). Returned to memmgr in `Drop`. The lock is held
    /// only to take or put the frame, never across a call.
    write_frame: Mutex<FrameSlot>,
    /// Current read/write offset; advanced by every successful op.
    pos: AtomicU64,
    /// The file's length as this `File` last saw it: at the open, and in each
    /// reply since that told more. Others change the file too, so it only
    /// chooses how a read is sent ([`Self::read`]); what the length is, the
    /// driver answers ([`Self::length`]).
    size: AtomicU64,
    /// `OpenOptions::write || OpenOptions::append`. Drives the write
    /// path's permission check; the server enforces `WRITE` rights
    /// anyway, but the local check returns `Unsupported` faster.
    writable: bool,
    /// `OpenOptions::append`. When set, every write goes to the end of the
    /// file, which the driver finds within the write's own request
    /// ([`WriteAt::End`]), wherever the position is.
    append: bool,
    /// The file among the open ones (`os::seraph::checkpoint::FILE`).
    _held: crate::os::seraph::checkpoint::Held<{ crate::os::seraph::checkpoint::FILE }>,
}

impl NodeFile
{
    /// Open the file at `path`, or, when `descriptor` is a node cap, the
    /// file that cap names (a descriptor's, [`open_descriptor`]). The caller
    /// has checked `opts` ([`check_open_options`]).
    fn open(path: &Path, opts: &OpenOptions, descriptor: Option<u64>) -> io::Result<NodeFile>
    {

        let writable = opts.write || opts.append;

        // ── Process-info / IPC buffer plumbing ───────────────────────
        let info = crate::os::seraph::try_startup_info().ok_or_else(|| {
            io::Error::other("seraph fs: startup info not installed")
        })?;
        let ipc_buf = crate::os::seraph::current_ipc_buf();
        if ipc_buf.is_null()
        {
            return Err(io::Error::other("seraph fs: IPC buffer not registered"));
        }
        // Close the opens of `File`s dropped past their thread's call
        // deadline, before this open adds one.
        session::close_unclosed(ipc_buf);

        // ── Create or open ───────────────────────────────────────
        //
        // A create opens the file in the same request, so an open this
        // process's node refuses creates nothing (`create_and_open_at`), and
        // the size its reply gives is the file's at the open. The other two
        // learn the size before they open, and it can have changed since.
        let mut size_at_open = false;
        let opened = if let Some(node_cap) = descriptor
        {
            open_descriptor(node_cap, opts, ipc_buf)
        }
        else if opts.create_new || opts.create
        {
            // `create_new` fails if the leaf already exists; `create` opens
            // it then.
            size_at_open = true;
            create_and_open_at(path, ipc_buf, !opts.create_new)
        }
        else
        {
            open_existing(path, ipc_buf)
        };
        let (file_cap, mut size) = opened?;

        // ── Optional truncate-to-zero on an existing file ────────────
        //
        // On the open cap, once the open exists: an open the driver or this
        // process's node refuses leaves the file as it was.
        if opts.truncate && !(size_at_open && size == 0)
        {
            if let Err(e) = file_truncate_zero(file_cap, ipc_buf)
            {
                close_open(file_cap, ipc_buf);
                return Err(e);
            }
            size = 0;
        }

        // Noted once the open exists, so the exit hook (`close_open_files`)
        // closes it.
        session::note_open(file_cap);

        // ── Initial position: EOF for append, 0 otherwise ────────────
        let initial_pos = if opts.append { size } else { 0 };

        Ok(NodeFile {
            file_cap,
            aspace: info.self_aspace,
            memmgr_ep: info.memmgr_endpoint,
            write_frame: Mutex::new(FrameSlot::Empty),
            pos: AtomicU64::new(initial_pos),
            size: AtomicU64::new(size),
            writable,
            append: opts.append,
            _held: crate::os::seraph::checkpoint::Held::new(),
        })
    }

    pub fn file_attr(&self) -> io::Result<FileAttr>
    {
        let ipc_buf = crate::os::seraph::current_ipc_buf();
        if ipc_buf.is_null()
        {
            return Err(io::Error::other("seraph fs: IPC buffer not registered"));
        }
        // On the open cap, which the driver resolves to the open's node; an
        // open made without `STAT` is refused.
        let attr = node_stat(self.file_cap, ipc_buf)?;
        self.size.store(attr.size, Ordering::Relaxed);
        Ok(attr)
    }

    /// The file's length now, which the driver alone knows
    /// ([`Self::file_attr`]).
    fn length(&self) -> io::Result<u64>
    {
        Ok(self.file_attr()?.size)
    }

    pub fn truncate(&self, new_len: u64) -> io::Result<()>
    {
        if new_len != 0
        {
            // v1: only shrink-to-zero is implemented. Extend-with-
            // zero-fill is tracked in the `ruststd::fs` completeness-gaps issue.
            return Err(io::const_error!(
                io::ErrorKind::Unsupported,
                "seraph fs: File::set_len(non-zero) not supported in v1",
            ));
        }
        if !self.writable
        {
            return Err(io::const_error!(
                io::ErrorKind::PermissionDenied,
                "seraph fs: truncate on a read-only File",
            ));
        }
        let ipc_buf = crate::os::seraph::current_ipc_buf();
        if ipc_buf.is_null()
        {
            return Err(io::Error::other("seraph fs: IPC buffer not registered"));
        }
        file_truncate_zero(self.file_cap, ipc_buf)?;
        // The position stays where it is, past the new end.
        self.size.store(0, Ordering::Relaxed);
        Ok(())
    }

    /// Read at the position: inline what one reply carries within a page, and
    /// by a lent page more. How much there is to read is what `buf` holds,
    /// bounded below the length last seen by the bytes up to it. At or past
    /// that length nothing else bounds it, since another writer may have made
    /// the file longer: only the driver's answer of no bytes is its end.
    pub fn read(&self, buf: &mut [u8]) -> io::Result<usize>
    {
        if buf.is_empty()
        {
            return Ok(0);
        }
        let pos = self.pos.load(Ordering::Relaxed);
        let page_off = (pos % PAGE_SIZE) as usize;
        let inline_max = READ_INLINE_THRESHOLD.min(PAGE_SIZE_USIZE - page_off);
        let want = match self.size.load(Ordering::Relaxed).saturating_sub(pos)
        {
            0 => buf.len(),
            remaining => (buf.len() as u64).min(remaining) as usize,
        };

        // Inline path: small reads or page-tail reads that don't cross a
        // page boundary. Threshold equals the FS_READ IPC payload
        // ceiling: 64 data words (`MSG_DATA_WORDS_MAX`) × 8 bytes = 512,
        // minus the 8-byte length prefix in word 0 = 504. Above this a
        // single inline reply cannot carry the bytes; below this the
        // per-call cost is strictly cheaper than the frame path on both
        // x86_64 and riscv64 (≈ 2× factor; see fsbench numbers recorded
        // in `services/fs/docs/fs-driver-protocol.md`).
        if want <= inline_max
        {
            return self.read_inline(buf, pos, want);
        }
        match self.read_frame(buf, pos)?
        {
            Some(n) => Ok(n),
            // The driver lends no page now: the read goes on inline.
            None => self.read_inline(buf, pos, want.min(inline_max)),
        }
    }

    /// Advance the position past the `count` bytes read at `pos`, which the
    /// file is therefore at least as long as.
    fn read_past(&self, pos: u64, count: usize)
    {
        self.pos.fetch_add(count as u64, Ordering::Relaxed);
        self.size.fetch_max(pos.saturating_add(count as u64), Ordering::Relaxed);
    }

    /// `FS_READ` of `want` bytes at `pos`, at most `buf` and one reply hold:
    /// how many the driver gave, 0 at or past the file's end.
    fn read_inline(&self, buf: &mut [u8], pos: u64, want: usize) -> io::Result<usize>
    {
        let ipc_buf = crate::os::seraph::current_ipc_buf();
        let msg = IpcMessage::builder(fs_labels::FS_READ)
            .word(0, pos)
            .word(1, want as u64)
            .build();
        // SAFETY: ipc_buf is the registered IPC buffer.
        let reply = unsafe { deadline_call(self.file_cap, &msg, ipc_buf) }
            .map_err(|e| call_error(self.file_cap, e, "seraph fs: FS_READ ipc_call failed"))?;
        let Some(bytes) = fs_labels::read_reply(&reply, want)
        else
        {
            delete_reply_caps(&reply);
            return Err(refused_or_malformed(&reply, "seraph fs: malformed FS_READ reply"));
        };
        // At most `want` bytes, which `buf` holds.
        buf[..bytes.len()].copy_from_slice(bytes);
        self.read_past(pos, bytes.len());
        Ok(bytes.len())
    }

    /// Read through the page `FS_READ_MEMORY` lends: how many bytes, 0 at or
    /// past the file's end, where the driver lends none. A reply of another
    /// shape than § Label 7 gives one is `InvalidData`, its caps deleted and
    /// the cookie released, before anything is mapped or read. `None` when the
    /// driver refuses to lend one for want of memory (`OUT_OF_MEMORY`) or at a
    /// bound (`LIMIT` of the session's node, `TOO_MANY_OPEN`): the page is this
    /// process's to pay for, and an inline read needs none.
    fn read_frame(&self, buf: &mut [u8], pos: u64) -> io::Result<Option<usize>>
    {
        let ipc_buf = crate::os::seraph::current_ipc_buf();
        let Some(cookie) = next_cookie()
        else
        {
            return Err(io::Error::other("seraph fs: read cookie entropy draw failed"));
        };
        let msg = IpcMessage::builder(fs_labels::FS_READ_MEMORY)
            .word(0, pos)
            .word(1, cookie)
            .build();
        // SAFETY: ipc_buf is the registered IPC buffer.
        let reply = unsafe { deadline_call(self.file_cap, &msg, ipc_buf) }
            .map_err(|e| {
                call_error(self.file_cap, e, "seraph fs: FS_READ_MEMORY ipc_call failed")
            })?;
        let (memory_cap, memory_data_offset, bytes_valid) =
            match fs_labels::read_memory_reply(&reply, cookie)
            {
                Some(MemoryRead::Page { cap, at, len }) => (cap, at, len),
                Some(MemoryRead::End) => return Ok(Some(0)),
                None =>
                {
                    delete_reply_caps(&reply);
                    return match reply.label
                    {
                        fs_errors::OUT_OF_MEMORY
                        | fs_errors::LIMIT
                        | fs_errors::TOO_MANY_OPEN => Ok(None),
                        label =>
                        {
                            if label == fs_errors::SUCCESS
                            {
                                self.release_frame(cookie);
                            }
                            Err(refused_or_malformed(
                                &reply,
                                "seraph fs: malformed FS_READ_MEMORY reply",
                            ))
                        }
                    };
                }
            };

        let range = self.map_frame(memory_cap, cookie)?;
        let va = range.va_start();

        let copy_len = bytes_valid.min(buf.len());
        let src = (va + memory_data_offset as u64) as *const u8;
        for (i, byte) in buf[..copy_len].iter_mut().enumerate()
        {
            // SAFETY: VA is mapped read-only for one page and
            // `read_memory_reply` gives only a page whose `memory_data_offset +
            // bytes_valid <= PAGE_SIZE`, so `src + i` lies in the mapped page
            // for every `i < copy_len <= bytes_valid`. The driver holds the
            // page too and can write it, though the protocol has it fill a page
            // again only once no mapping but its own remains
            // (services/fs/docs/fs-driver-protocol.md § Label 7): volatile
            // reads keep a write that breaks that rule a defined read rather
            // than a data race.
            *byte = unsafe { core::ptr::read_volatile(src.add(i)) };
        }

        // Unmap first, then the FS_RELEASE_MEMORY on the file cap, which gives
        // the page back. In this order the driver finds the page mapped by
        // itself alone and can fill it for the session's next read, with no
        // call to memmgr.
        self.unmap_frame(memory_cap, range);
        self.release_frame(cookie);
        self.read_past(pos, copy_len);
        Ok(Some(copy_len))
    }

    /// Reserve a page and map the read frame `memory_cap` read-only there,
    /// funding the page tables the map needs (`mem_map_funded`). On failure
    /// the frame cap is deleted and `cookie` released.
    fn map_frame(
        &self,
        memory_cap: u64,
        cookie: u64,
    ) -> io::Result<crate::sys::reserve::ReservedRange>
    {
        let range = match crate::sys::reserve::reserve_pages(1)
        {
            Ok(r) => r,
            Err(_) =>
            {
                let _ = syscall::cap_delete(memory_cap);
                self.release_frame(cookie);
                return Err(io::Error::other("seraph fs: reserve_pages failed"));
            }
        };
        let va = range.va_start();
        // SAFETY: `range` is a fresh reservation from the per-process arena,
        // owned here: VA no Rust object or IPC page occupies. `self.aspace` is
        // this process's own address space.
        let mapped = unsafe {
            crate::sys::alloc::seraph::mem_map_funded(
                memory_cap,
                self.aspace,
                va,
                0,
                1,
                syscall::MAP_READ,
            )
        };
        if mapped.is_err()
        {
            // A one-page map that fails maps nothing, so the reservation is
            // free.
            crate::sys::reserve::unreserve_pages(range);
            let _ = syscall::cap_delete(memory_cap);
            self.release_frame(cookie);
            return Err(io::Error::other("seraph fs: mem_map failed"));
        }
        Ok(range)
    }

    /// Unmap the read frame `memory_cap` from `range`, where
    /// [`Self::map_frame`] mapped it, and delete the cap. The VA returns to the
    /// reservation arena only once the unmap succeeds; a range still mapped
    /// stays reserved until this process exits, so no later reservation can
    /// land on the driver's page.
    fn unmap_frame(&self, memory_cap: u64, range: crate::sys::reserve::ReservedRange)
    {
        // SAFETY: `range` is the reservation `map_frame` made, arena VA that
        // holds no Rust object; `read_frame` reads the page only through raw
        // volatile reads, which end before it calls this, so no Rust reference
        // into it is live.
        let unmapped =
            unsafe { syscall::mem_unmap(self.aspace, range.va_start(), range.page_count()) }.is_ok();
        let _ = syscall::cap_delete(memory_cap);
        if unmapped
        {
            crate::sys::reserve::unreserve_pages(range);
        }
    }

    /// Give back the page lent as `cookie`, which this client has unmapped.
    fn release_frame(&self, cookie: u64)
    {
        let ipc_buf = crate::os::seraph::current_ipc_buf();
        let msg = IpcMessage::builder(fs_labels::FS_RELEASE_MEMORY)
            .word(0, cookie)
            .build();
        // SAFETY: ipc_buf is the registered IPC buffer. Failure is
        // non-fatal — the fs reclaims the page at this open's FS_CLOSE.
        if let Ok(reply) = unsafe { deadline_call(self.file_cap, &msg, ipc_buf) }
        {
            // A release is answered by its label alone.
            delete_reply_caps(&reply);
        }
    }

    pub fn read_vectored(&self, bufs: &mut [IoSliceMut<'_>]) -> io::Result<usize>
    {
        for b in bufs.iter_mut()
        {
            if !b.is_empty()
            {
                return self.read(b);
            }
        }
        Ok(0)
    }
    pub fn read_buf(&self, mut cursor: BorrowedCursor<'_, u8>) -> io::Result<()>
    {
        let mut tmp = [0u8; PAGE_SIZE_USIZE];
        let cap = cursor.capacity().min(tmp.len());
        let n = self.read(&mut tmp[..cap])?;
        cursor.append(&tmp[..n]);
        Ok(())
    }

    pub fn write(&self, buf: &[u8]) -> io::Result<usize>
    {
        if !self.writable
        {
            return Err(io::const_error!(
                io::ErrorKind::PermissionDenied,
                "seraph fs: write on a non-writable File",
            ));
        }
        if buf.is_empty()
        {
            return Ok(0);
        }
        let ipc_buf = crate::os::seraph::current_ipc_buf();
        if ipc_buf.is_null()
        {
            return Err(io::Error::other("seraph fs: IPC buffer not registered"));
        }

        // An append goes to the end of the file, which the driver finds.
        let at = if self.append
        {
            WriteAt::End
        }
        else
        {
            WriteAt::Offset(self.pos.load(Ordering::Relaxed))
        };

        // Hybrid: inline ≤ 504 bytes, frame path larger. Threshold is
        // the FS_WRITE IPC payload ceiling — see `WRITE_INLINE_THRESHOLD`.
        let (n, end) = if buf.len() <= WRITE_INLINE_THRESHOLD
        {
            write_inline(self.file_cap, &self.size, at, buf, ipc_buf)?
        }
        else
        {
            write_memory_chunks(
                self.file_cap,
                &self.size,
                &self.write_frame,
                self.aspace,
                self.memmgr_ep,
                at,
                buf,
                ipc_buf,
            )?
        };

        self.pos.store(end, Ordering::Relaxed);
        let _ = self.size.fetch_max(end, Ordering::Relaxed);
        Ok(n)
    }
    pub fn write_vectored(&self, bufs: &[IoSlice<'_>]) -> io::Result<usize>
    {
        for b in bufs
        {
            if !b.is_empty()
            {
                return self.write(b);
            }
        }
        Ok(0)
    }

    /// Move the position. One before byte 0 or past `u64::MAX` is
    /// `InvalidInput`, and an end the driver does not tell is its error: both
    /// leave the position as it was.
    pub fn seek(&self, pos: SeekFrom) -> io::Result<u64>
    {
        let new = match pos
        {
            SeekFrom::Start(offset) => Some(offset),
            SeekFrom::End(by) => self.length()?.checked_add_signed(by),
            SeekFrom::Current(by) => self.pos.load(Ordering::Relaxed).checked_add_signed(by),
        };
        let new = new.ok_or_else(|| {
            io::const_error!(
                io::ErrorKind::InvalidInput,
                "seraph fs: seek to a negative or overflowing position",
            )
        })?;
        self.pos.store(new, Ordering::Relaxed);
        Ok(new)
    }
    pub fn size(&self) -> Option<io::Result<u64>> { Some(self.length()) }
    pub fn tell(&self) -> io::Result<u64> { Ok(self.pos.load(Ordering::Relaxed)) }
}

impl fmt::Debug for NodeFile
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        f.debug_struct("File")
            .field("file_cap", &self.file_cap)
            .field("size", &self.size.load(Ordering::Relaxed))
            .finish()
    }
}

impl Drop for NodeFile
{
    fn drop(&mut self)
    {
        // Forgotten before the close frees the cap's slot, so the exit hook
        // never sends an `FS_CLOSE` on what the slot holds next.
        session::forget_open(self.file_cap);
        // Every read unmapped and gave back its page before it returned, so the
        // open holds none of this process's.
        close_open(self.file_cap, crate::os::seraph::current_ipc_buf());

        // The kept write frame, idle: every write that held it has ended.
        let slot = self.write_frame.get_mut().unwrap_or_else(PoisonError::into_inner);
        if let FrameSlot::Kept(frame) = crate::mem::replace(slot, FrameSlot::Empty)
        {
            release_write_frame(*frame, self.aspace);
        }
    }
}

/// Per-request correlation cookie for `FS_READ_MEMORY`: a random `u64` from the
/// kernel entropy pool, redrawn off the reserved `0` value (the driver rejects
/// cookie 0, which names no page). Random rather than
/// monotonic so the read-memory request count it would otherwise leak to the fs
/// driver stays unguessable; the cookie is opaque and matched by value, never an
/// index. Returns `None` if the entropy draw fails (a kernel-contract violation).
fn next_cookie() -> Option<u64>
{
    loop
    {
        let c = syscall::random_u64().ok()?;
        if c != 0
        {
            return Some(c);
        }
    }
}

/// The error of the `NS_READDIR` or `NS_STAT` that `reply` ended, `error`
/// being what its decoder read in it: the gate's refusal by its reason
/// ([`gate_refusal`]), or [`ns_error_to_io`].
fn ns_reply_error(reply: &IpcMessage, error: NsError) -> io::Error
{
    gate_refusal(reply).unwrap_or_else(|| ns_error_to_io(error))
}

/// Map an [`NsError`] to an `io::Error` per the error table in
/// `shared/namespace-protocol/README.md`. Each protocol error maps to a
/// distinct `io::ErrorKind`; the reply decoders give `IoError` for a label
/// that is none of them and for a reply the protocol does not allow.
fn ns_error_to_io(error: NsError) -> io::Error
{
    match error
    {
        NsError::NotFound =>
            io::const_error!(io::ErrorKind::NotFound, "ns: name not found"),
        NsError::PermissionDenied =>
            io::const_error!(io::ErrorKind::PermissionDenied, "ns: permission denied"),
        NsError::NotADirectory =>
            io::const_error!(io::ErrorKind::NotADirectory, "ns: not a directory"),
        NsError::IsADirectory =>
            io::const_error!(io::ErrorKind::IsADirectory, "ns: is a directory"),
        NsError::InvalidName =>
            io::const_error!(io::ErrorKind::InvalidInput, "ns: invalid name"),
        NsError::InvalidOffset =>
            io::const_error!(io::ErrorKind::InvalidInput, "ns: invalid offset"),
        NsError::InvalidMemoryCap =>
            io::const_error!(io::ErrorKind::InvalidInput, "ns: invalid memory cap"),
        NsError::InvalidCookie =>
            io::const_error!(io::ErrorKind::InvalidInput, "ns: invalid cookie"),
        NsError::Evicted =>
            io::const_error!(io::ErrorKind::UnexpectedEof, "ns: page evicted"),
        NsError::IoError =>
            io::const_error!(io::ErrorKind::Other, "ns: backend io error"),
        NsError::NotSupported =>
            io::const_error!(io::ErrorKind::Unsupported, "ns: not supported"),
        NsError::OutOfResources =>
            io::const_error!(io::ErrorKind::OutOfMemory, "ns: server out of resources"),
        NsError::Busy =>
            io::const_error!(io::ErrorKind::ResourceBusy, "ns: request not admitted"),
    }
}

/// The error for a failed `ipc_call` on `cap`, `what` naming the call.
///
/// A cap whose server is gone is dead: an unmount revokes the driver's
/// endpoint, and the revoke frees every cap derived from it, in every
/// `CSpace` (docs/capability-model.md § Revocation), so the slot no longer
/// holds a cap and `cap_info` on it answers `InvalidCapability`. Such a
/// failure is `StaleNetworkFileHandle`: the node is gone, and the caller
/// resolves its path again. A call that fails while its cap is still live
/// (interrupted, or refused for one of the message's own caps) is `Other`.
///
/// Call it before the caller deletes `cap`, since a deleted slot reads as
/// dead too.
fn call_failed(cap: u64, what: &'static str) -> io::Error
{
    if syscall::cap_info(cap, syscall::CAP_INFO_TAG_RIGHTS)
        == Err(syscall_abi::SyscallError::InvalidCapability as i64)
    {
        io::Error::new(io::ErrorKind::StaleNetworkFileHandle, what)
    }
    else
    {
        io::Error::other(what)
    }
}

/// The error for an `ipc_call` on `cap` that failed with `code`, `what`
/// naming the call: `TimedOut` when the thread's call deadline passed first
/// (`WouldBlock`, `std::os::seraph::with_call_deadline`),
/// `StaleNetworkFileHandle` when no thread can receive on the server's
/// endpoint again (`NoReceiver`: the server is gone, though the cap is still
/// live), else as [`call_failed`] reads the cap. Called before the caller
/// deletes `cap`.
fn call_error(cap: u64, code: i64, what: &'static str) -> io::Error
{
    if code == syscall_abi::SyscallError::WouldBlock as i64
    {
        return io::Error::new(io::ErrorKind::TimedOut, what);
    }
    if code == syscall_abi::SyscallError::NoReceiver as i64
    {
        return io::Error::new(io::ErrorKind::StaleNetworkFileHandle, what);
    }
    call_failed(cap, what)
}

/// The error of a request the server's gate refused before any handler saw
/// it (`ipc::gate::refusal_of`), by the reason the refusal carries; `None`
/// for any other reply. A badge without the right the operation needs is
/// `PermissionDenied`, as a server's own refusal for rights is.
fn gate_refusal(reply: &ipc::IpcMessage) -> Option<io::Error>
{
    use ipc::gate::Refusal;
    Some(match ipc::gate::refusal_of(reply)?
    {
        Refusal::MissingRight =>
            io::const_error!(io::ErrorKind::PermissionDenied, "fs: permission denied"),
        Refusal::UnknownLabel =>
            io::const_error!(io::ErrorKind::Unsupported, "fs: the server has no such operation"),
        Refusal::WrongKind =>
            io::const_error!(io::ErrorKind::Unsupported, "fs: not an operation of this node"),
        Refusal::WordCount | Refusal::CapCount =>
            io::const_error!(io::ErrorKind::InvalidInput, "fs: malformed request"),
    })
}

/// The error a filesystem server's reply reports, by its `fs_errors` label
/// or, for a request its gate refused, by the reason ([`gate_refusal`]).
fn map_fs_error(reply: &ipc::IpcMessage) -> io::Error
{
    if let Some(refused) = gate_refusal(reply)
    {
        return refused;
    }
    match reply.label
    {
        fs_errors::NOT_FOUND =>
            io::const_error!(io::ErrorKind::NotFound, "fs: not found"),
        fs_errors::IO_ERROR =>
            io::const_error!(io::ErrorKind::Other, "fs: io error"),
        fs_errors::TOO_MANY_OPEN =>
            io::const_error!(io::ErrorKind::ResourceBusy, "fs: too many open files"),
        fs_errors::INVALID_BADGE =>
            io::const_error!(io::ErrorKind::Other, "fs: file badge invalid"),
        fs_errors::BAD_MEMORY_OFFSET =>
            io::const_error!(io::ErrorKind::InvalidInput, "fs: bad frame offset"),
        fs_errors::PERMISSION_DENIED =>
            io::const_error!(io::ErrorKind::PermissionDenied, "fs: permission denied"),
        fs_errors::EXISTS =>
            io::const_error!(io::ErrorKind::AlreadyExists, "fs: already exists"),
        fs_errors::NO_SPACE =>
            io::const_error!(io::ErrorKind::StorageFull, "fs: no space"),
        fs_errors::NOT_EMPTY =>
            io::const_error!(io::ErrorKind::DirectoryNotEmpty, "fs: directory not empty"),
        fs_errors::IS_A_DIRECTORY =>
            io::const_error!(io::ErrorKind::IsADirectory, "fs: is a directory"),
        fs_errors::UNKNOWN_OPCODE =>
            io::const_error!(io::ErrorKind::Unsupported, "fs: unknown opcode"),
        fs_errors::LIMIT =>
            io::const_error!(io::ErrorKind::QuotaExceeded, "fs: the memory max refuses"),
        fs_errors::INVALID_ARGUMENT =>
            io::const_error!(io::ErrorKind::InvalidInput, "fs: invalid argument"),
        fs_errors::OUT_OF_MEMORY =>
            io::const_error!(io::ErrorKind::OutOfMemory, "fs: memory is short"),
        _ => io::Error::other("fs: unknown error"),
    }
}

// ── Free functions ────────────────────────────────────────────────────────

/// `std::fs::read_dir` backend. Walks to the target directory, then
/// returns a `ReadDir` iterator that issues `NS_READDIR` per `next()`
/// and `cap_delete`s the dir cap on drop.
pub fn readdir(path: &Path) -> io::Result<ReadDir>
{
    let path_str = path.to_str().ok_or_else(|| {
        io::const_error!(io::ErrorKind::InvalidInput, "seraph fs: non-UTF-8 path")
    })?;
    let ipc_buf = crate::os::seraph::current_ipc_buf();
    if ipc_buf.is_null()
    {
        return Err(io::Error::other("seraph fs: IPC buffer not registered"));
    }
    let anchor_cap = if path_str.starts_with('/')
    {
        crate::os::seraph::root_dir_cap()
    }
    else
    {
        crate::os::seraph::current_dir_cap()
    };
    if anchor_cap == 0
    {
        return Err(io::const_error!(
            io::ErrorKind::Unsupported,
            "seraph fs: no anchor dir cap for this path",
        ));
    }
    let walked = walk_path_to_dir(anchor_cap, path_str, ipc_buf)?;
    Ok(ReadDir {
        dir_cap: walked.dir_cap,
        next_idx: 0,
        parent_path: PathBuf::from(path_str),
        done: false,
        _held: crate::os::seraph::checkpoint::Held::new(),
    })
}

/// Unlink a regular file, a socket or a FIFO. Returns `IsADirectory` if
/// the leaf resolves to a directory (use `rmdir` / `remove_dir_all` for
/// those).
pub fn unlink(path: &Path) -> io::Result<()>
{
    remove_leaf(path, NodeKind::File)
}

/// Remove an empty directory. Returns `NotADirectory` if the leaf
/// resolves to a regular file; returns `DirectoryNotEmpty` if the
/// directory is non-empty.
pub fn rmdir(path: &Path) -> io::Result<()>
{
    remove_leaf(path, NodeKind::Dir)
}

/// Remove the leaf of `path` after confirming it is an `expected` node.
/// `unlink` and `rmdir` differ only in that expectation and in the std
/// `ErrorKind` a mismatch maps to.
fn remove_leaf(path: &Path, expected: NodeKind) -> io::Result<()>
{
    let ipc_buf = crate::os::seraph::current_ipc_buf();
    if ipc_buf.is_null()
    {
        return Err(io::Error::other("seraph fs: IPC buffer not registered"));
    }
    let split = split_parent_and_leaf(path, ipc_buf)?;

    // Verify the kind before issuing FS_REMOVE so we surface the std
    // ErrorKind for "wrong kind" rather than relying on the server to
    // distinguish (it returns NOT_EMPTY for non-empty dirs but doesn't
    // distinguish file-vs-dir at the wire). One-hop NS_LOOKUP.
    let walked = match walk_components(
        split.parent_cap,
        core::str::from_utf8(&split.leaf).unwrap_or(""),
        0xFFFF,
        ipc_buf,
        ExpectKind::Any,
    )
    {
        Ok(w) => w,
        Err(e) =>
        {
            release_split_parent(&split);
            return Err(e);
        }
    };
    let _ = syscall::cap_delete(walked.cap);
    // `unlink` removes every kind but a directory.
    let matches = match expected
    {
        NodeKind::Dir => walked.kind == NodeKind::Dir,
        NodeKind::File | NodeKind::Socket | NodeKind::Fifo => walked.kind != NodeKind::Dir,
    };
    if !matches
    {
        release_split_parent(&split);
        return Err(match expected
        {
            NodeKind::Dir => io::const_error!(
                io::ErrorKind::NotADirectory,
                "seraph fs: target is not a directory",
            ),
            NodeKind::File | NodeKind::Socket | NodeKind::Fifo => io::const_error!(
                io::ErrorKind::IsADirectory,
                "seraph fs: target is a directory",
            ),
        });
    }

    let label = fs_labels::FS_REMOVE | ((split.leaf.len() as u64) << 16);
    let msg = IpcMessage::builder(label).bytes(0, &split.leaf).build();
    // SAFETY: ipc_buf is the registered IPC buffer.
    let reply = unsafe { deadline_call(split.parent_cap, &msg, ipc_buf) }
        .map_err(|e| call_error(split.parent_cap, e, "seraph fs: FS_REMOVE ipc_call failed"));
    release_split_parent(&split);
    let ([], []) = take_reply(&reply?, "seraph fs: malformed FS_REMOVE reply")?;
    Ok(())
}

/// Create a new (empty) directory at `path`. Drops the returned dir
/// cap — the std contract does not surface it to the caller.
pub fn mkdir(path: &Path) -> io::Result<()>
{
    let ipc_buf = crate::os::seraph::current_ipc_buf();
    if ipc_buf.is_null()
    {
        return Err(io::Error::other("seraph fs: IPC buffer not registered"));
    }
    let split = split_parent_and_leaf(path, ipc_buf)?;
    let label = fs_labels::FS_MKDIR | ((split.leaf.len() as u64) << 16);
    let msg = IpcMessage::builder(label).bytes(0, &split.leaf).build();
    // SAFETY: ipc_buf is the registered IPC buffer.
    let reply = unsafe { deadline_call(split.parent_cap, &msg, ipc_buf) }
        .map_err(|e| call_error(split.parent_cap, e, "seraph fs: FS_MKDIR ipc_call failed"));
    release_split_parent(&split);
    let reply = reply?;
    let ([_kind], [cap]) = take_reply(&reply, "seraph fs: malformed FS_MKDIR reply")?;
    let _ = syscall::cap_delete(cap);
    Ok(())
}

/// Rename an entry within a single directory. Cross-directory rename
/// is not supported on the wire (see `shared/ipc/src/fs_labels.rs`
/// `FS_RENAME` rustdoc) and is tracked separately; the PAL surfaces
/// it as `InvalidInput`. The two names share the request's data area
/// after the two length words, so a pair whose combined length does not
/// fit there is refused as `InvalidFilename` even though each name alone
/// passes `validate_name`.
pub fn rename(from: &Path, to: &Path) -> io::Result<()>
{
    let ipc_buf = crate::os::seraph::current_ipc_buf();
    if ipc_buf.is_null()
    {
        return Err(io::Error::other("seraph fs: IPC buffer not registered"));
    }
    let src = split_parent_and_leaf(from, ipc_buf)?;
    let dst = match split_parent_and_leaf(to, ipc_buf)
    {
        Ok(s) => s,
        Err(e) =>
        {
            release_split_parent(&src);
            return Err(e);
        }
    };

    // Same-parent enforcement: the request goes to the source's parent alone,
    // so the destination's must be the same directory. Each walk derives a cap
    // of its own, so the walks are compared, not the caps: one directory
    // reached by two ways is refused too.
    if !src.same_walk(&dst)
    {
        release_split_parent(&src);
        release_split_parent(&dst);
        return Err(io::const_error!(
            io::ErrorKind::InvalidInput,
            "seraph fs: cross-directory rename not supported",
        ));
    }

    // The names pack contiguously from word 2, so their sum, not each
    // name's own `validate_name` bound, decides whether the request fits
    // the data area; refuse here rather than let the builder assert on
    // caller-supplied lengths.
    if src.leaf.len() + dst.leaf.len() > (MSG_DATA_WORDS_MAX - 2) * 8
    {
        release_split_parent(&src);
        release_split_parent(&dst);
        return Err(io::const_error!(
            io::ErrorKind::InvalidFilename,
            "seraph fs: rename source and target names together exceed the request size",
        ));
    }

    // Build the FS_RENAME request: word(0)=src_len, word(1)=dst_len,
    // names contiguous from word 2.
    let mut combined = Vec::with_capacity(src.leaf.len() + dst.leaf.len());
    combined.extend_from_slice(&src.leaf);
    combined.extend_from_slice(&dst.leaf);
    let msg = IpcMessage::builder(fs_labels::FS_RENAME)
        .word(0, src.leaf.len() as u64)
        .word(1, dst.leaf.len() as u64)
        .bytes(2, &combined)
        .build();
    // SAFETY: ipc_buf is the registered IPC buffer.
    let reply = unsafe { deadline_call(src.parent_cap, &msg, ipc_buf) }
        .map_err(|e| call_error(src.parent_cap, e, "seraph fs: FS_RENAME ipc_call failed"));
    release_split_parent(&src);
    release_split_parent(&dst);
    let ([], []) = take_reply(&reply?, "seraph fs: malformed FS_RENAME reply")?;
    Ok(())
}

/// [`rename`]: `FS_RENAME` refuses an occupied destination with `EXISTS`
/// (services/fs/docs/fs-driver-protocol.md § Label 16), so every seraph
/// rename already leaves an existing destination in place.
pub fn rename_noreplace(from: &Path, to: &Path) -> io::Result<()>
{
    rename(from, to)
}

pub fn set_perm(_: &Path, _: FilePermissions) -> io::Result<()> { unsupported() }
pub fn set_perm_nofollow(_: &Path, _: FilePermissions) -> io::Result<()> { unsupported() }
pub fn set_times(_: &Path, _: FileTimes) -> io::Result<()> { unsupported() }
pub fn set_times_nofollow(_: &Path, _: FileTimes) -> io::Result<()> { unsupported() }

/// Recursive removal of a directory tree. Client-side: enumerate via
/// `NS_READDIR`, recurse into subdirs, `FS_REMOVE` leaves, then
/// `FS_REMOVE` the now-empty target. FAT slot indices shift after
/// every removal, so the iterator restarts at idx=0 after each
/// removal.
pub fn remove_dir_all(path: &Path) -> io::Result<()>
{
    let ipc_buf = crate::os::seraph::current_ipc_buf();
    if ipc_buf.is_null()
    {
        return Err(io::Error::other("seraph fs: IPC buffer not registered"));
    }

    // Resolve the top-level target's parent + leaf. The leaf is the
    // dir to drain; the parent receives the final FS_REMOVE.
    let split = split_parent_and_leaf(path, ipc_buf)?;

    // Look up the target dir cap (must be a Dir).
    let leaf_str = core::str::from_utf8(&split.leaf).unwrap_or("");
    let walked = match walk_components(
        split.parent_cap,
        leaf_str,
        0xFFFF,
        ipc_buf,
        ExpectKind::Any,
    )
    {
        Ok(w) => w,
        Err(e) =>
        {
            release_split_parent(&split);
            return Err(e);
        }
    };
    if !matches!(walked.kind, NodeKind::Dir)
    {
        let _ = syscall::cap_delete(walked.cap);
        release_split_parent(&split);
        return Err(io::const_error!(
            io::ErrorKind::NotADirectory,
            "seraph fs: target is not a directory",
        ));
    }

    let result = drain_dir_recursive(walked.cap, ipc_buf);
    let _ = syscall::cap_delete(walked.cap);
    if let Err(e) = result
    {
        // Release the (possibly-owned) parent cap before propagating;
        // bare `?` would otherwise skip the release_split_parent leg.
        release_split_parent(&split);
        return Err(e);
    }

    // Final FS_REMOVE for the now-empty target.
    let label = fs_labels::FS_REMOVE | ((split.leaf.len() as u64) << 16);
    let msg = IpcMessage::builder(label).bytes(0, &split.leaf).build();
    // SAFETY: ipc_buf is the registered IPC buffer.
    let reply = unsafe { deadline_call(split.parent_cap, &msg, ipc_buf) }
        .map_err(|e| call_error(split.parent_cap, e, "seraph fs: FS_REMOVE ipc_call failed"));
    release_split_parent(&split);
    let ([], []) = take_reply(&reply?, "seraph fs: malformed FS_REMOVE reply")?;
    Ok(())
}

/// Drain every entry under `dir_cap`. Iterates `NS_READDIR` forward
/// across `.` / `..`; for every other entry it recurses into the
/// subtree if it is a directory, then `FS_REMOVE`s the entry by name
/// on `dir_cap`. After each removal the cursor restarts at zero
/// because FAT compacts indices when an entry is freed.
fn drain_dir_recursive(dir_cap: u64, ipc_buf: *mut u64) -> io::Result<()>
{
    let mut idx = 0u64;
    loop
    {
        let entry = match ns_readdir_one(dir_cap, idx, ipc_buf)?
        {
            Some(e) => e,
            None => return Ok(()),
        };
        if entry.name == b"." || entry.name == b".."
        {
            idx = idx.saturating_add(1);
            continue;
        }
        // The name is wire input. Walked as a path, an empty or slash-only
        // name would name `dir_cap` itself and recurse without end, and a
        // name with a slash would drain another directory; only a single
        // valid component names this entry.
        if validate_name(&entry.name).is_err()
        {
            return Err(io::const_error!(
                io::ErrorKind::InvalidData,
                "seraph fs: NS_READDIR returned an invalid entry name",
            ));
        }

        if matches!(entry.kind, NodeKind::Dir)
        {
            // `validate_name` accepts only UTF-8.
            let leaf_str = core::str::from_utf8(&entry.name).unwrap_or_default();
            let walked = walk_components(
                dir_cap,
                leaf_str,
                0xFFFF,
                ipc_buf,
                ExpectKind::Dir,
            )?;
            let drain_res = drain_dir_recursive(walked.cap, ipc_buf);
            let _ = syscall::cap_delete(walked.cap);
            drain_res?;
        }

        let label = fs_labels::FS_REMOVE | ((entry.name.len() as u64) << 16);
        let msg = IpcMessage::builder(label).bytes(0, &entry.name).build();
        // SAFETY: ipc_buf is the registered IPC buffer.
        let reply = unsafe { deadline_call(dir_cap, &msg, ipc_buf) }
            .map_err(|e| call_error(dir_cap, e, "seraph fs: FS_REMOVE ipc_call failed"))?;
        let ([], []) = take_reply(&reply, "seraph fs: malformed FS_REMOVE reply")?;
        idx = 0;
    }
}

struct ReaddirEntry
{
    name: Vec<u8>,
    kind: NodeKind,
}

/// Issue a single `NS_READDIR(idx)` against `dir_cap`. Returns
/// `Ok(None)` on `END_OF_DIR`.
fn ns_readdir_one(
    dir_cap: u64,
    idx: u64,
    ipc_buf: *mut u64,
) -> io::Result<Option<ReaddirEntry>>
{
    let msg = IpcMessage::builder(ns_labels::NS_READDIR)
        .word(0, idx)
        .build();
    // SAFETY: ipc_buf is the registered IPC buffer.
    let reply = unsafe { deadline_call(dir_cap, &msg, ipc_buf) }
        .map_err(|e| call_error(dir_cap, e, "seraph fs: NS_READDIR ipc_call failed"))?;
    let entry = client::readdir_reply(reply.label, reply.data_bytes(), reply.caps())
        .map_err(|error| {
            delete_reply_caps(&reply);
            ns_reply_error(&reply, error)
        })?;
    Ok(entry.map(|entry| ReaddirEntry {
        name: entry.name.to_vec(),
        kind: entry.kind,
    }))
}

/// `std::fs::exists`. Returns `Ok(false)` for `NotFound`; surfaces
/// every other walk error (e.g. `PermissionDenied`).
pub fn exists(path: &Path) -> io::Result<bool>
{
    match stat(path)
    {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

pub fn readlink(_: &Path) -> io::Result<PathBuf>
{
    Err(io::const_error!(
        io::ErrorKind::Unsupported,
        "seraph fs: symlinks are not supported on FAT",
    ))
}
pub fn symlink(_: &Path, _: &Path) -> io::Result<()>
{
    Err(io::const_error!(
        io::ErrorKind::Unsupported,
        "seraph fs: symlinks are not supported on FAT",
    ))
}
pub fn link(_: &Path, _: &Path) -> io::Result<()>
{
    Err(io::const_error!(
        io::ErrorKind::Unsupported,
        "seraph fs: hardlinks are not supported on FAT",
    ))
}

/// `std::fs::metadata` backend. Walks the path (Any kind), issues
/// `NS_STAT` against the resulting node cap, and returns a `FileAttr`
/// carrying size + kind. mtime stays zero until #85 lands a clock
/// source; `FileAttr::modified()` surfaces `Unsupported` in that case.
pub fn stat(path: &Path) -> io::Result<FileAttr>
{
    let path_str = path.to_str().ok_or_else(|| {
        io::const_error!(io::ErrorKind::InvalidInput, "seraph fs: non-UTF-8 path")
    })?;
    let ipc_buf = crate::os::seraph::current_ipc_buf();
    if ipc_buf.is_null()
    {
        return Err(io::Error::other("seraph fs: IPC buffer not registered"));
    }
    match dev_path(path_str)
    {
        Some(DevPath::Stream(_)) => return Ok(STREAM_ATTR),
        Some(DevPath::Descriptor(name)) => return node_stat(descriptor_cap(name)?, ipc_buf),
        None => {}
    }
    let anchor_cap = if path_str.starts_with('/')
    {
        crate::os::seraph::root_dir_cap()
    }
    else
    {
        crate::os::seraph::current_dir_cap()
    };
    if anchor_cap == 0
    {
        return Err(io::const_error!(
            io::ErrorKind::Unsupported,
            "seraph fs: no anchor dir cap for this path",
        ));
    }
    let walked = walk_components(anchor_cap, path_str, 0xFFFF, ipc_buf, ExpectKind::Any)?;
    let attr = node_stat(walked.cap, ipc_buf);
    let _ = syscall::cap_delete(walked.cap);
    attr
}

/// `NS_STAT` against `node_cap`, a node cap or an open cap: the node's size,
/// kind and mtime.
fn node_stat(node_cap: u64, ipc_buf: *mut u64) -> io::Result<FileAttr>
{
    let msg = IpcMessage::new(ns_labels::NS_STAT);
    // SAFETY: ipc_buf is the registered IPC buffer.
    let reply = unsafe { deadline_call(node_cap, &msg, ipc_buf) }
        .map_err(|e| call_error(node_cap, e, "seraph fs: NS_STAT ipc_call failed"))?;
    let stat = client::stat_reply(reply.label, reply.words(), reply.caps()).map_err(|error| {
        delete_reply_caps(&reply);
        ns_reply_error(&reply, error)
    })?;
    Ok(FileAttr {
        size: stat.size,
        kind: stat.kind,
        mtime_us: stat.mtime_us,
    })
}

/// FAT has no symlinks, so `lstat` and `stat` are equivalent.
pub fn lstat(path: &Path) -> io::Result<FileAttr> { stat(path) }

pub fn canonicalize(_: &Path) -> io::Result<PathBuf> { unsupported() }
pub fn copy(_: &Path, _: &Path) -> io::Result<u64> { unsupported() }
