// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// abi/process-abi/src/lib.rs

//! Userspace process startup ABI: the binary contract between a process creator
//! and the created process.
//!
//! Defines [`ProcessInfo`] (the `#[repr(C)]` handover struct the creator maps
//! read-only before the new process runs, at a creator-chosen virtual address
//! delivered in the entry register) and [`StartupInfo`] (a Rust-native view of
//! it that only memmgr's bespoke `_start` constructs, passing `&StartupInfo` to
//! memmgr's `main`). std's `_start` builds its own same-purpose type,
//! `std::os::seraph::StartupInfo`, a superset adding `sched_control_cap`,
//! `initial_priority`, and `log_send_cap`, read through
//! `std::os::seraph::startup_info()`.
//!
//! `ProcessInfo` delivers exactly the cap slots its fields name: the
//! kernel-object self caps and a baseline `SchedControl` cap; the creator,
//! procmgr, memmgr (the heap bootstraps from it), and service-registry
//! endpoints; the stdio ring memory and notification caps that back
//! `std::io`; the namespace root and current-directory caps; the log
//! endpoint; the pager endpoint; an app's bundle directory; and the named
//! capabilities of the granted table. It also carries the IPC buffer, the TLS
//! template, argv/env, and the main-thread layout. A capability of one service
//! or device reaches a process in one of two ways: a process whose view an
//! installer committed, as an app's is, finds it by name in
//! [`ProcessInfo::granted`]; every other process requests it at startup over
//! IPC on the creator endpoint (`ipc::bootstrap`).

// Under `rustc-dep-of-std` (build-std), use the core facade and no_core
// so this crate can sit inside std's dep graph. Mirrors abi/syscall and
// shared/ipc. Normal userspace builds (no feature) retain `#![no_std]`.
#![cfg_attr(feature = "rustc-dep-of-std", feature(no_core))]
#![cfg_attr(
    feature = "rustc-dep-of-std",
    expect(
        internal_features,
        reason = "`no_core` is an internal feature, needed to build as a dependency of std"
    )
)]
#![cfg_attr(not(feature = "rustc-dep-of-std"), no_std)]
#![cfg_attr(feature = "rustc-dep-of-std", no_core)]

#[cfg(feature = "rustc-dep-of-std")]
extern crate rustc_std_workspace_core as core;

// Cargo records no source file of a `-Z build-std` unit, only the environment variables it
// reads: reading xtask's digest of the sources of every crate std depends on makes a change to
// any of them rebuild this unit (docs/build-system.md § Build Output: the Sysroot).
#[cfg(feature = "rustc-dep-of-std")]
const _: &str = core::env!("SERAPH_STD_DEPS_DIGEST");

#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

// ── Protocol version ─────────────────────────────────────────────────────────

/// Process ABI version. Incremented on any breaking change to the
/// [`ProcessInfo`] layout or field semantics.
///
/// v17: Added [`ProcessInfo::sched_control_cap`] (#185) — a baseline
///      `SchedControl` cap so a process can set its own threads' priorities
///      within its delegated band. Zero when none is delegated.
/// v18: Added [`ProcessInfo::pager_endpoint_cap`] / [`ProcessInfo::pager_badge`]
///      (#34) — the demand-paging fault handler advertised to the runtime so it
///      can inherit the pager onto spawned threads. Both zero when the process
///      is not demand-paged.
/// v19: Demand paging is now the system-wide default (#225). Layout unchanged
///      from v18, but the field semantics flip: [`ProcessInfo::pager_endpoint_cap`]
///      / [`ProcessInfo::pager_badge`] are nonzero for default-spawned processes
///      and zero only for pinned ones (`procmgr_labels::CREATE_PINNED`, e.g. DMA
///      drivers) and the pre-pager bootstrap (init/memmgr/procmgr).
/// v20: Capability handles are generation-tagged (#349). Each `ProcessInfo` cap
///      field is now a `(generation << CAP_INDEX_BITS) | index` handle, not a
///      bare slot index. Layout is unchanged and every handover cap is a
///      never-recycled generation-0 slot, so the delivered values are
///      byte-identical; the semantic change is that the handle's high bits are
///      now meaningful and the kernel validates them on every use.
/// v21: Layout-defining handover VAs are creator-chosen runtime values, not ABI
///      constants (#250). The `PROCESS_INFO_VADDR` / `PROCESS_STACK_TOP` /
///      `PROCESS_MAIN_TLS_VADDR` constants are removed; the creator picks them
///      per-process via `shared/process-layout`. The `ProcessInfo` page address
///      is delivered in the entry register (`rdi`/`a0`) — `_start` takes it as
///      its argument rather than reading a fixed address. Added
///      [`ProcessInfo::main_tls_vaddr`], the chosen main-thread TLS block base
///      (the stack top and IPC buffer already had runtime fields). The IPC
///      buffer VA is also creator-chosen (it was already a runtime field).
/// v22: Added [`ProcessInfo::initial_priority`] — the priority level the
///      creator placed the process's initial thread at, so the runtime can
///      spawn further threads at the same level via
///      `SYS_CAP_CREATE_THREAD`'s scheduling arguments. Occupies former
///      padding after [`ProcessInfo::sched_control_cap`]; all other field
///      offsets are unchanged.
/// v23: Capability handles are 64-bit (#637). Every `ProcessInfo` cap field
///      widens from `u32` to `u64`, so every field after
///      [`ProcessInfo::version`] moves.
/// v24: argv and env live in their own pages after the `ProcessInfo` page
///      (#672), up to [`ARGV_ENV_MAX_PAGES`], instead of in the page's
///      remainder. [`ProcessInfo::args_offset`], `args_bytes`, `args_count`,
///      `env_offset`, `env_bytes` and `env_count` widen from `u32` to `u64`,
///      so every field after them moves.
/// v25: [`ProcessInfo::restore_sp`], the restore word, is appended
///      (docs/checkpoint-restore.md § Restore entry and handle rebinding);
///      every other field offset is unchanged.
/// v26: The stdio ring header gains the `reader_waiting` and `writer_waiting`
///      waiter words after `closed`, and a ring end rings its peer's data or
///      space notification only when the peer announced a wait in its word
///      (`shared/shmem/README.md` § Doorbell protocol). `ProcessInfo`'s layout
///      is unchanged; an end that never announces would wait forever on a
///      peer of this version.
/// v27: [`ProcessInfo::creator_rounds`] fills the padding after
///      [`ProcessInfo::version`]: the protocol the creator serves on
///      [`ProcessInfo::creator_endpoint_cap`] ([`CREATOR_ROUNDS_OWN`] or
///      [`CREATOR_ROUNDS_NAMED`]). Every other field offset is unchanged.
/// v28: [`ProcessInfo::bundle_cap`], [`ProcessInfo::granted_count`] and
///      [`ProcessInfo::granted`], the view a view installer committed for a
///      process an app's entry made (`procmgr_labels::INSTALL_VIEW`), are
///      appended after [`ProcessInfo::restore_sp`]; every other field offset
///      is unchanged.
/// v29: [`ProcessInfo::exec_identifier_len`], [`ProcessInfo::exec_path_len`],
///      [`ProcessInfo::exec_identifier`] and [`ProcessInfo::exec_path`], the
///      executable procmgr loaded for a process an app's entry made, are
///      appended after [`ProcessInfo::granted`]; every other field offset is
///      unchanged.
/// v30: [`ProcessInfo::number`] and [`ProcessInfo::parent_number`], the
///      numbers the spawner gave the process and itself
///      (`procmgr_labels::START_PROCESS`), are appended after
///      [`ProcessInfo::exec_path`]; every other field offset is unchanged.
/// v31: [`ProcessInfo::exec_path`] with [`ProcessInfo::exec_identifier_len`]
///      zero names the path an agent's creator walked to its executable
///      (`procmgr_labels::CREATE_UNSEALED`), which [`ProcessInfo::agent_exec`]
///      reads; the layout is unchanged.
/// v32: The creator gives the initial thread its IPC buffer: it names the page
///      at [`ProcessInfo::ipc_buffer_vaddr`] to `SYS_CAP_CREATE_THREAD`, and
///      the process registers nothing, since the kernel has no call to
///      register one. The layout is unchanged. A process built against v31
///      would register the page with that call, and one built against v32
///      under a v31 creator would have no IPC buffer.
pub const PROCESS_ABI_VERSION: u32 = 32;

/// The longest [`ProcessInfo::exec_identifier`], in bytes: the bound of an
/// app's identifier (`objsig::app::ident::IDENTIFIER_MAX`), which procmgr
/// asserts equal.
pub const EXEC_IDENTIFIER_MAX: usize = 255;

/// The longest [`ProcessInfo::exec_path`], in bytes: the bound of a seal
/// path (`objsig::app::ident::PATH_MAX`), which procmgr asserts equal.
pub const EXEC_PATH_MAX: usize = 255;

/// The entries of [`ProcessInfo::granted`]: the named capabilities a view
/// installer grants one process at most.
pub const GRANTED_MAX: usize = 16;

/// The name under which a process of a session finds `timed`'s service
/// endpoint, a SEND for `ipc::timed_labels`, the floor's wall clock
/// ([`FLOOR_NAMES`]).
pub const TIMED_NAME: &str = "timed";

/// The floor's named capabilities: those a session's leader and every process
/// its view service installs hold by name, whatever its entry asks, in
/// [`ProcessInfo::granted`]. A child a program
/// spawns from a file (`CREATE_FROM_FILE`) is given none. Each is of no named
/// capability's form, so no manifest asks one and a granted table holds each
/// at most once. A process whose session's supervisor does not hold one runs
/// without it (README § `ProcessInfo`).
pub const FLOOR_NAMES: [&str; 1] = [TIMED_NAME];

/// The longest name of a [`GrantedCap`], in bytes: the bound of every name a
/// named capability carries (`ipc::bootstrap::NAME_MAX`), which procmgr
/// asserts equal.
pub const GRANTED_NAME_MAX: usize = 64;

/// One entry of [`ProcessInfo::granted`]: a capability the view installer
/// granted the process, and the name it granted it under.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GrantedCap
{
    /// `CSpace` slot of the capability.
    pub cap: u64,
    /// The name's length in bytes, 1 to [`GRANTED_NAME_MAX`].
    pub len: u8,
    /// The name, visible ASCII, in its first [`Self::len`] bytes; zero past
    /// them.
    pub name: [u8; GRANTED_NAME_MAX],
}

impl GrantedCap
{
    /// The entry with no capability and no name.
    pub const EMPTY: Self = Self {
        cap: 0,
        len: 0,
        name: [0; GRANTED_NAME_MAX],
    };

    /// The entry's name, its first [`Self::len`] bytes; empty for a length
    /// past [`GRANTED_NAME_MAX`].
    #[must_use]
    pub fn name(&self) -> &[u8]
    {
        self.name.get(..usize::from(self.len)).unwrap_or_default()
    }
}

/// [`ProcessInfo::creator_rounds`]: the creator's rounds are the program's
/// own to take, positional or of a payload of its own
/// (`ipc::bootstrap::request_slots`), or there are none; the runtime sends
/// nothing on the creator endpoint.
pub const CREATOR_ROUNDS_OWN: u32 = 0;

/// [`ProcessInfo::creator_rounds`]: the creator serves named rounds
/// (`ipc::bootstrap`, named rounds), which the runtime takes before `main`
/// into its table of capabilities found by name. procmgr writes it when the
/// creator installs its endpoint with `procmgr_labels::CONFIGURE_CREATOR`
/// naming it, or when a create sets `procmgr_labels::CREATE_CREATOR_NAMED`
/// beside its cap[1]; otherwise a create's cap[1] serves
/// [`CREATOR_ROUNDS_OWN`].
pub const CREATOR_ROUNDS_NAMED: u32 = 1;

// ── Address space constants ──────────────────────────────────────────────────

/// Default main-thread stack size in 4 KiB pages (32 KiB total): the pages
/// the loader maps, the stack's committed part. In a demand-paged process
/// std's runtime grows an `ET_DYN` image's stack on demand below them (see
/// `docs/userspace-memory-model.md` § Bootstrap Cross-Boundary VAs).
///
/// Loaders use this when the binary does not declare a custom size via
/// the `.note.seraph.stack` ELF note. Binaries with deeper stack
/// pressure (memmgr's bootstrap parser, future fs-cache workers)
/// declare a larger value through the `process_abi::stack_pages!` macro
/// (`std::os::seraph::stack_pages!` in std-built binaries).
pub const DEFAULT_PROCESS_STACK_PAGES: u32 = 8;

/// Unmapped guard pages below a userspace stack, in 4 KiB pages: the least
/// the creator's layout (`process-layout`) leaves below a main-thread stack,
/// the guard std reserves below each thread stack it spawns, and the guard
/// below each stack the `lowuser` binaries use (init's main stack, which the
/// kernel places, init's log-thread stack, and ktest's child stacks).
///
/// Four pages, because a store can land that far below the stack's lowest
/// written byte. On riscv64 a `call` writes nothing to the stack, and a split
/// prologue leaves up to 6120 bytes below its return-address save unwritten
/// (the rest of its first, 2032-byte adjustment and its second adjustment of
/// up to a page, which no probe touches), so two consecutive stores of the
/// std target (`riscv64a23-seraph`, whose vector probe lies a page below a
/// page of fixed locals) can lie up to 14312 bytes apart: 6120 below the
/// caller's return-address save, and 8192 below the callee's entry
/// (docs/build-system.md § Custom Targets). x86-64 needs one page; the one
/// value keeps one layout on both architectures. A guard the layout leaves
/// unmapped costs VA only; ktest's child stacks are static, so their guard
/// frames stay allocated once unmapped.
pub const STACK_GUARD_PAGES: u32 = 4;

/// Hard cap on the declared main-thread stack size, in 4 KiB pages.
///
/// Loaders reject a binary whose note declares more than this; the pool's
/// available RAM is the remaining gate on the resulting `REQUEST_MEMORY_CAPS`
/// calls, with the memory max of the process's budget node where its creator
/// set one; no default per-process ceiling exists (see
/// `services/memmgr/docs/memory-pool.md` § Distribution policy). The value is the
/// largest stack whose reservation (this and the [`STACK_GUARD_PAGES`] guard
/// below it) fills the region tail `process-layout` leaves after each draw
/// window (`MAX_WINDOW_REGION_PAGES`, 1 GiB), which it pins with a const
/// assert. The ceiling costs VA only: a loader maps the pages a binary
/// declares.
pub const MAX_PROCESS_STACK_PAGES: u32 = (1 << 18) - STACK_GUARD_PAGES;

/// Resolve a binary's main-thread stack size from its optional
/// `.note.seraph.stack` value: [`DEFAULT_PROCESS_STACK_PAGES`] without a note,
/// the declared value when it is in `1..=MAX_PROCESS_STACK_PAGES`, and `None`
/// (the loader rejects the binary) for a note outside that range, which a
/// loader would otherwise have to clamp silently.
#[must_use]
pub const fn resolve_stack_pages(note: Option<u32>) -> Option<u32>
{
    match note
    {
        None => Some(DEFAULT_PROCESS_STACK_PAGES),
        Some(pages @ 1..=MAX_PROCESS_STACK_PAGES) => Some(pages),
        Some(_) => None,
    }
}

// ── Stack-size ELF note (`.note.seraph.stack`) ──────────────────────────────
//
// Binary-side declaration: every binary may emit one custom ELF note
// declaring its desired main-thread stack size. Loaders (init, procmgr)
// read the note when loading the binary and substitute the declared
// value for [`DEFAULT_PROCESS_STACK_PAGES`].
//
// The format lives in `process-abi` rather than `shared/elf` because
// it is a contract between binary producers and the spawner, in the
// same shape as `ProcessInfo` — binaries opt in via the
// [`stack_pages!`] macro which expands to a `#[link_section]` static of
// type [`StackNote`]. `shared/elf` consumes these constants on the
// loader side via `parse_stack_note`.
//
// Standard ELF note layout: a header (`namesz`, `descsz`, `ntype`)
// followed by `name` (padded to 4-byte alignment) and `desc` (likewise).
// For this note: `namesz = 7`, `descsz = 8`, `ntype = NT_SERAPH_STACK`,
// `name = b"seraph\0\0"` (6 bytes + NUL + 1 align padding), `desc =
// StackNoteDesc { pages, reserved: 0 }`.

/// Vendor name for Seraph-specific ELF notes. Six bytes plus the
/// terminating NUL (`namesz` = 7), then one padding byte to the 4-byte note
/// alignment.
pub const SERAPH_NOTE_NAME: [u8; 8] = *b"seraph\0\0";

/// The owner of every Seraph-specific ELF note: [`SERAPH_NOTE_NAME`] without
/// its NUL and padding, as a note locator (`shared/elf`'s `find_note`) takes
/// it.
pub const SERAPH_NOTE_OWNER: &[u8] = b"seraph";

/// Note type for the main-thread stack-size declaration.
pub const NT_SERAPH_STACK: u32 = 1;

/// Note type for a driver's declaration, in `.note.seraph.driver`. Its
/// descriptor format and the macro that emits it are `shared/driver-binding`'s
/// (docs/driver-binding.md § Driver Declarations); the type is allocated here,
/// beside [`NT_SERAPH_STACK`], so the `seraph` owner's note types stay
/// distinct.
pub const NT_SERAPH_DRIVER: u32 = 2;

/// Section name carrying the stack-size note.
pub const SERAPH_STACK_NOTE_SECTION: &str = ".note.seraph.stack";

/// Descriptor bytes for the stack-size note. Eight bytes, naturally
/// 4-byte aligned so no trailing pad is required.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct StackNoteDesc
{
    /// Declared main-thread stack size in 4 KiB pages.
    pub pages: u32,
    /// Reserved for future flags. Must be zero on emit; ignored on parse.
    pub reserved: u32,
}

/// Full on-disk repr of the Seraph stack-size note. Place into
/// `.note.seraph.stack` via the [`stack_pages!`] macro; loaders
/// recognise it by section name and the embedded `name`/`ntype` fields.
#[repr(C)]
pub struct StackNote
{
    /// Length of `name` (must be 7 for `b"seraph\0"`).
    pub namesz: u32,
    /// Length of `desc` (must be 8 for `StackNoteDesc`).
    pub descsz: u32,
    /// Note type (`NT_SERAPH_STACK`).
    pub ntype: u32,
    /// Vendor name, NUL-terminated and padded to 4-byte alignment.
    pub name: [u8; 8],
    /// Stack size descriptor.
    pub desc: StackNoteDesc,
}

impl StackNote
{
    /// Build a stack-size note declaring the given page count.
    #[must_use]
    pub const fn new(pages: u32) -> Self
    {
        Self {
            namesz: 7,
            descsz: 8,
            ntype: NT_SERAPH_STACK,
            name: SERAPH_NOTE_NAME,
            desc: StackNoteDesc { pages, reserved: 0 },
        }
    }
}

/// Declare the main-thread stack size for this binary as `$pages` 4 KiB
/// pages. Expands to a `#[used]` static placed in
/// `.note.seraph.stack`; loaders (init, procmgr) read it before mapping
/// the child's stack. Binaries that omit the macro inherit
/// [`DEFAULT_PROCESS_STACK_PAGES`].
///
/// Usable from any crate that depends on `process-abi` (every Seraph
/// userspace component already does, directly or indirectly through
/// std). std-built binaries use `std::os::seraph::stack_pages!`, which
/// emits the same bytes through std's own copy of [`StackNote`]'s layout,
/// since this crate's items are `rustc_private`-unstable to std's users.
#[macro_export]
macro_rules! stack_pages {
    ($pages:expr) => {
        #[used]
        #[unsafe(link_section = ".note.seraph.stack")]
        static __SERAPH_STACK_NOTE: $crate::StackNote = $crate::StackNote::new($pages);
    };
}

// ── Release note (`.note.seraph.release`) ──────────────────────────────────
//
// Every binary declares the release it was built for, the project version of
// this crate, in one ELF note this crate itself emits ([`RELEASE_NOTE`]).
// Every userspace binary links this crate (std-built ones through std, which
// depends on it), so every one carries the note and none names it. procmgr
// refuses to create a process from a binary whose note is missing, does not
// decode, or declares a release outside [`MIN_SERVED_RELEASE`] to
// [`RELEASE`] (`elf::check_release`; docs/conventions.md § ABI /
// wire-protocol versions).
//
// The record's layout is the stack note's: `namesz = 7`, `descsz =`
// [`RELEASE_NOTE_DESC_BYTES`], `ntype =` [`NT_SERAPH_RELEASE`],
// `name = b"seraph\0\0"`, and the descriptor a [`Release`].

/// Note type for the release a binary declares, in `.note.seraph.release`.
pub const NT_SERAPH_RELEASE: u32 = 3;

/// Section name carrying the release note.
pub const SERAPH_RELEASE_NOTE_SECTION: &str = ".note.seraph.release";

/// A project version, `major.minor.patch`, and the release note's
/// descriptor: three `u32`s in the target's byte order, little-endian on
/// both architectures.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Release
{
    /// The major version.
    pub major: u32,
    /// The minor version.
    pub minor: u32,
    /// The patch version.
    pub patch: u32,
}

impl Release
{
    /// Whether `self` comes before `other` in release order: by major,
    /// then minor, then patch.
    #[must_use]
    pub const fn precedes(self, other: Self) -> bool
    {
        if self.major != other.major
        {
            return self.major < other.major;
        }
        if self.minor != other.minor
        {
            return self.minor < other.minor;
        }
        self.patch < other.patch
    }
}

impl core::fmt::Display for Release
{
    /// `major.minor.patch`, as the project version is written.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result
    {
        write!(f, "{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// Bytes of the release note's descriptor, a [`Release`]: the one size its
/// decoder (`elf::release_of`) accepts.
pub const RELEASE_NOTE_DESC_BYTES: usize = core::mem::size_of::<Release>();

/// The release of this build: the project version of this crate, which
/// inherits the workspace's (docs/conventions.md § Project version). A
/// component that is not a decimal `u32` fails the build.
pub const RELEASE: Release = Release {
    major: version_component(core::env!("CARGO_PKG_VERSION_MAJOR")),
    minor: version_component(core::env!("CARGO_PKG_VERSION_MINOR")),
    patch: version_component(core::env!("CARGO_PKG_VERSION_PATCH")),
};

/// The oldest release an image of this build serves: procmgr refuses a binary
/// that declares an earlier one. Before v1.0.0 it is the image's own
/// release; from v1.0.0 it rises only at a release whose notes announce it
/// (docs/conventions.md § ABI / wire-protocol versions).
pub const MIN_SERVED_RELEASE: Release = RELEASE;

// The served releases are never empty, and before v1.0.0 they are the image's
// own alone.
const _: () = assert!(!RELEASE.precedes(MIN_SERVED_RELEASE));
const _: () = assert!(
    RELEASE.major != 0
        || (!MIN_SERVED_RELEASE.precedes(RELEASE) && !RELEASE.precedes(MIN_SERVED_RELEASE))
);

/// The decimal `digits` of one version component as a `u32`; evaluated at
/// compile time, where a failed assertion fails the build.
#[expect(
    clippy::panic,
    reason = "evaluated only in a constant: the panic fails the build"
)]
const fn version_component(digits: &str) -> u32
{
    let mut rest = digits.as_bytes();
    assert!(!rest.is_empty(), "a version component is empty");
    let mut value: u32 = 0;
    while let [digit, tail @ ..] = rest
    {
        assert!(digit.is_ascii_digit(), "a version component is not decimal");
        let next = match value.checked_mul(10)
        {
            Some(tens) => tens.checked_add(digit.wrapping_sub(b'0') as u32),
            None => None,
        };
        let Some(next) = next
        else
        {
            panic!("a version component does not fit a u32");
        };
        value = next;
        rest = tail;
    }
    value
}

/// Full on-disk repr of the release note, which [`RELEASE_NOTE`] places in
/// `.note.seraph.release`.
#[repr(C)]
pub struct ReleaseNote
{
    /// Length of `name` (7 for `b"seraph\0"`).
    pub namesz: u32,
    /// Length of `desc`, [`RELEASE_NOTE_DESC_BYTES`].
    pub descsz: u32,
    /// Note type ([`NT_SERAPH_RELEASE`]).
    pub ntype: u32,
    /// Vendor name, NUL-terminated and padded to 4-byte alignment.
    pub name: [u8; 8],
    /// The declared release.
    pub desc: Release,
}

impl ReleaseNote
{
    /// The note declaring `release`.
    #[must_use]
    #[expect(
        clippy::cast_possible_truncation,
        reason = "RELEASE_NOTE_DESC_BYTES is the size of three u32s"
    )]
    pub const fn new(release: Release) -> Self
    {
        Self {
            namesz: 7,
            descsz: RELEASE_NOTE_DESC_BYTES as u32,
            ntype: NT_SERAPH_RELEASE,
            name: SERAPH_NOTE_NAME,
            desc: release,
        }
    }
}

/// This binary's release note, declaring [`RELEASE`]. Emitted in every binary
/// built for a Seraph target that links this crate; the linker keeps it, as an
/// `SHT_NOTE` section outside any group, and places it by its name, as it
/// places the stack note. A host build carries none.
#[cfg(any(target_os = "seraph", target_os = "none"))]
#[used]
#[unsafe(link_section = ".note.seraph.release")]
pub static RELEASE_NOTE: ReleaseNote = ReleaseNote::new(RELEASE);

/// Maximum number of 4 KiB pages in the main thread's TLS block.
///
/// Loaders (init, procmgr) map the block the binary's `PT_TLS` memsz needs
/// ([`tls_block_layout`]) and reject a block larger than this. The value is
/// the region tail `process-layout` leaves after the TLS draw window
/// (`MAX_WINDOW_REGION_PAGES`, 1 GiB), which it pins with a const assert, so
/// it costs VA only. Spawned threads allocate their own blocks from the heap
/// and are unconstrained by this limit.
pub const PROCESS_MAIN_TLS_MAX_PAGES: u64 = 1 << 18;

/// Byte offset, from the `ProcessInfo` page base, of the argv/env region: the
/// pages a creator maps directly after the `ProcessInfo` page, holding the
/// argv blob and then the env blob (see [`ProcessInfo::args_offset`]).
pub const ARGV_ENV_REGION_OFFSET: u64 = 4096;

/// Maximum number of 4 KiB pages in the argv/env region, argv and env
/// combined.
///
/// The value is the region tail `process-layout` leaves after the
/// `ProcessInfo` draw window (`MAX_WINDOW_REGION_PAGES`, 1 GiB) less the
/// `ProcessInfo` page itself, which that crate pins with a const assert, so
/// the ceiling itself costs VA only: a creator maps the pages the spawner's
/// blobs fill, and the child's page tables for them, funded by the
/// spawner's request and the child's account. A spawner
/// whose blobs exceed it is refused (`ArgumentListTooLong` from
/// `std::process::Command::spawn`, `INVALID_ARGUMENT` from procmgr).
pub const ARGV_ENV_MAX_PAGES: u64 = (1 << 18) - 1;

/// [`ARGV_ENV_MAX_PAGES`] in bytes: the largest argv blob plus env blob a
/// process can be created with.
pub const ARGV_ENV_MAX_BYTES: u64 = ARGV_ENV_MAX_PAGES * 4096;

// ── ProcessInfo ──────────────────────────────────────────────────────────────

/// Creator-to-process handover structure.
///
/// One 4 KiB page, read-only, mapped before the new process begins execution.
/// The creator chooses the page's virtual address per-process (via
/// `process-layout`) and delivers it in the entry register (`rdi`/`a0`); the
/// process receives it as the argument to `_start` rather than reading a fixed
/// address.
///
/// All slot indices refer to the process's own `CSpace`, and each cap field is
/// a `u64`, the width of a capability handle. Only the cap slots named by
/// this struct's fields are delivered through this page. A capability of one
/// service or device is among them, by name in [`Self::granted`], in a process
/// whose view an installer committed; in every other process it comes from the
/// creator over IPC at startup (see `ipc::bootstrap`).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ProcessInfo
{
    /// Protocol version. Must equal [`PROCESS_ABI_VERSION`].
    pub version: u32,

    /// The protocol the creator serves on [`Self::creator_endpoint_cap`]:
    /// [`CREATOR_ROUNDS_OWN`] or [`CREATOR_ROUNDS_NAMED`]. Any other value
    /// reads as [`CREATOR_ROUNDS_OWN`].
    pub creator_rounds: u32,

    /// `CSpace` slot of the process's own Thread capability (`RIGHTS_THREAD`:
    /// Control, Observe, and Upcall).
    pub self_thread_cap: u64,

    /// `CSpace` slot of the process's own `AddressSpace` capability.
    pub self_aspace_cap: u64,

    /// `CSpace` slot of the process's own `CSpace` capability.
    pub self_cspace_cap: u64,

    /// `CSpace` slot of a baseline `SchedControl` capability, or zero.
    ///
    /// Authorises `SYS_THREAD_SET_PRIORITY` and creation-time thread
    /// placement (`SYS_CAP_CREATE_THREAD`) for the priority band the cap
    /// spans — `[1, band_max]`, where `band_max` is chosen by the creator
    /// (the `CREATE_BAND_MAX` label field; defaults to a copy of the
    /// creator's own band). Pass this slot as the `SchedControl` argument
    /// when creating a thread or setting one's priority. Zero when no scheduling
    /// authority is delegated (the process's threads then start at the floor,
    /// and it cannot set any priority). See
    /// [capability-model.md](../../../docs/capability-model.md).
    pub sched_control_cap: u64,

    /// Priority level the creator placed this process's initial thread at.
    ///
    /// Always within the band of [`Self::sched_control_cap`] when that cap
    /// is present. By default the runtime passes `(sched_control_cap,
    /// initial_priority)` to `SYS_CAP_CREATE_THREAD` so spawned threads
    /// land at the same level as the main thread; std's
    /// `BuilderExt::spawn_at_priority` passes another level within the band
    /// in its place for the thread it spawns. Zero only for pre-policy
    /// bootstrap processes; consumers must then fall back to floor
    /// creation (`(0, 0)` when no `SchedControl` is delegated). A `u8`
    /// holds every level up to the syscall ABI's `PRIORITY_MAX` (30).
    pub initial_priority: u8,

    /// Virtual address of the pre-mapped IPC buffer page.
    ///
    /// Every thread requires an IPC buffer for extended message payloads. The
    /// creator maps this page, names it to `SYS_CAP_CREATE_THREAD` for the
    /// initial thread, and records it here.
    pub ipc_buffer_vaddr: u64,

    /// `CSpace` slot of a badged IPC endpoint back to the creating service's
    /// bootstrap handler.
    ///
    /// The child calls `ipc::bootstrap::REQUEST` on this endpoint in a loop to
    /// receive its service-specific capability set. Zero if no creator
    /// endpoint is provided (child operates without bootstrap caps).
    pub creator_endpoint_cap: u64,

    /// `CSpace` slot of a badged SEND cap on procmgr's service endpoint.
    ///
    /// Used for process-lifecycle queries (`QUERY_PROCESS`,
    /// `DESTROY_PROCESS`, future supervision RPCs) and for any future
    /// procmgr-served operation that is not heap-bootstrap.
    ///
    /// Zero when no procmgr is reachable (procmgr itself, anything
    /// before procmgr exists). Consumers must tolerate zero.
    pub procmgr_endpoint_cap: u64,

    /// `CSpace` slot of a badged SEND cap on memmgr's service endpoint.
    ///
    /// Every std-built process needs this to bootstrap its heap via
    /// `memmgr_labels::REQUEST_MEMORY_CAPS`. `std::os::seraph::_start` reads
    /// this slot and initialises the allocator before `lang_start` runs,
    /// so idiomatic `fn main()` code can allocate from the very first
    /// statement. The badged cap identifies the holder to memmgr's
    /// per-process tracking, so allocations are accounted to the correct
    /// process.
    ///
    /// Zero when no memmgr is reachable (memmgr itself, anything
    /// before memmgr exists). Consumers must tolerate zero.
    pub memmgr_endpoint_cap: u64,

    /// `CSpace` slot of a SEND cap on svcmgr's service endpoint, used
    /// as the system-wide service-discovery handle. The cap's badge is the
    /// child's per-process badge, a client badge with no rights — without
    /// `svcmgr_labels::PUBLISH_AUTHORITY` — so svcmgr accepts
    /// `QUERY_ENDPOINT` from it but its request gate refuses it
    /// `PUBLISH_ENDPOINT`. See `docs/capability-model.md`
    /// § Kind and rights pattern.
    ///
    /// A process outside every session's tree reads this slot and uses it
    /// (via the `registry-client` crate) to resolve a service name to a
    /// SEND cap on that service's endpoint. A process in a session's tree
    /// holds no registry and finds each capability its session gives it by
    /// name instead (`std::os::seraph::bootstrap_cap`). The
    /// publish-authority caps are held by init, devmgr, and svcmgr itself —
    /// not by callers of this cap.
    ///
    /// This is the **only** service-discovery slot in `ProcessInfo`.
    /// New services do not get their own dedicated slot; a process outside
    /// every session's tree resolves them by name through this single
    /// handle. `log_send_cap` below is the one exception: the endpoint it
    /// names differs by the process's session, and is the origin of the
    /// process's lines, which a name the registry resolves alike for every
    /// caller cannot give.
    ///
    /// init creates svcmgr's endpoint before it bootstraps procmgr, so
    /// procmgr mints a nonzero cap for every child it spawns outside a
    /// session's tree, svcmgr included. Zero for the processes init
    /// populates directly (memmgr, procmgr) and for a process in a
    /// session's tree (`ProcessTable::creates_in_session`), which finds
    /// the wall clock by the named capability `timed` instead. Consumers
    /// must tolerate zero.
    pub service_registry_cap: u64,

    /// `CSpace` slot of the shmem memory cap backing `std::io::stdin`.
    ///
    /// One 4 KiB page laid out as `shmem::SpscHeader` (the `head`, `tail`,
    /// `capacity` and `closed` words, then the `reader_waiting` and
    /// `writer_waiting` waiter words) followed by a power-of-two byte ring.
    /// The page is shared with the spawner; the spawner is the writer
    /// (parent → child), the child is the reader. Wakeup notifications live
    /// in `stdin_data_notification_cap` (the writer rings the reader) and
    /// `stdin_space_notification_cap` (the reader rings the writer), each rung
    /// only when the peer announced a wait in its waiter word
    /// (`shared/shmem/README.md` § Doorbell protocol); EOF rides on the
    /// header's `closed` flag plus a final notification, rung whether or not
    /// the peer waits.
    ///
    /// Zero means "no stdin attached"; reads return `Ok(0)` (EOF)
    /// immediately. The standard case for services spawned by init.
    pub stdin_memory_cap: u64,

    /// `CSpace` slot of the shmem memory cap backing `std::io::stdout`.
    ///
    /// Same layout as `stdin_memory_cap` but with the child as the writer
    /// (child → parent) and the spawner as the reader. Wakeup pair is
    /// `stdout_data_notification_cap` / `stdout_space_notification_cap`.
    ///
    /// Zero when no sink is attached; writes are silently dropped.
    pub stdout_memory_cap: u64,

    /// `CSpace` slot of the shmem memory cap backing `std::io::stderr`.
    ///
    /// Same shape as `stdout_memory_cap`; an independent ring so stdout and
    /// stderr stream separately. Wakeup pair is `stderr_data_notification_cap` /
    /// `stderr_space_notification_cap`. Zero means writes are silently dropped.
    pub stderr_memory_cap: u64,

    // ── Thread-local storage template ──────────────────────────────────
    //
    // Set by the creator from the `PT_TLS` program header in the child's
    // ELF image. Every thread (main and spawned) has its own TLS block
    // that is populated by copying `tls_template_filesz` bytes from
    // `tls_template_vaddr`, zero-padding up to `tls_template_memsz`, and
    // aligning the block to `tls_template_align`.
    //
    // For the main thread, the creator allocates and populates the block
    // and writes the TLS base into the thread's first registers, so
    // startup does not need to re-do this. The template fields are
    // retained here for subsequent `std::thread::spawn` invocations.
    //
    // `tls_template_memsz == 0` means the binary has no `PT_TLS` segment
    // and the process does not use thread-local storage.
    /// Virtual address of the `PT_TLS` template in the loaded image.
    pub tls_template_vaddr: u64,

    /// Size of the initialized portion of the template (`.tdata`).
    pub tls_template_filesz: u64,

    /// Total size of the template (`.tdata` + `.tbss`).
    pub tls_template_memsz: u64,

    /// Required alignment of the per-thread TLS block.
    pub tls_template_align: u64,

    // ── Program arguments (argv) ─────────────────────────────────────
    //
    // Procmgr writes the argv blob into the argv/env region, the read-only
    // pages it maps directly after this `ProcessInfo` page (at
    // [`ARGV_ENV_REGION_OFFSET`] from the page base, at most
    // [`ARGV_ENV_MAX_PAGES`] pages), between `args_offset` and
    // `args_offset + args_bytes`. The blob is a concatenation of
    // `args_count` NUL-terminated UTF-8 strings. `args_offset == 0` OR
    // `args_count == 0` means "no argv delivered".
    /// Byte offset from the `ProcessInfo` page base where the argv blob
    /// begins ([`ARGV_ENV_REGION_OFFSET`]). 0 when no argv was provided.
    pub args_offset: u64,

    /// Total byte length of the argv blob.
    pub args_bytes: u64,

    /// Number of argv entries (NUL-terminated strings) in the blob.
    pub args_count: u64,

    // ── Environment variables (env) ──────────────────────────────────
    //
    // Procmgr writes the env blob into the argv/env region directly after
    // the argv blob, between `env_offset` and `env_offset + env_bytes`. The
    // blob is a concatenation of `env_count` NUL-terminated UTF-8 strings,
    // each of shape `KEY=VALUE`. `env_offset == 0` OR `env_count == 0`
    // means "no env delivered".
    /// Byte offset from the `ProcessInfo` page base where the env blob
    /// begins (`ARGV_ENV_REGION_OFFSET + args_bytes`). 0 when no env was
    /// provided.
    pub env_offset: u64,

    /// Total byte length of the env blob.
    pub env_bytes: u64,

    /// Number of env entries (NUL-terminated `KEY=VALUE` strings) in the blob.
    pub env_count: u64,

    /// `CSpace` slot of a badged SEND cap on a namespace endpoint
    /// addressing the directory the process should treat as its
    /// system root. Anchors absolute-path resolution.
    ///
    /// Source: the spawner's `procmgr_labels::CONFIGURE_NAMESPACE`
    /// call. Procmgr `cap_copy`s the supplied cap into the child's
    /// `CSpace` at `START_PROCESS` time, keeping its `SEND` and `GRANT`
    /// rights: a create in the directory moves the process's filesystem
    /// session cap through it. Zero when no spawner-
    /// supplied cap was delivered — the child has no namespace
    /// authority and consumers (`std::fs`, namespace-walking code)
    /// must tolerate zero by returning `Unsupported`.
    pub system_root_cap: u64,

    /// `CSpace` slot of a badged SEND cap on a namespace endpoint
    /// addressing the directory the process should treat as its initial
    /// current working directory. Anchors relative-path resolution.
    ///
    /// Independent of [`Self::system_root_cap`] — typically a derivative
    /// of it (e.g. `NS_LOOKUP("/data/owners")` against the root cap), but the
    /// kernel imposes no relationship. Delivered as
    /// [`Self::system_root_cap`] is, with the same rights. Zero means "no
    /// cwd attached";
    /// std treats relative paths as `Unsupported` until a non-zero cap
    /// is installed (e.g. via `std::env::set_current_dir`).
    pub current_dir_cap: u64,

    /// `CSpace` slot of a badged SEND cap on the log endpoint of the
    /// process's tree, suitable for direct `STREAM_BYTES` /
    /// `STREAM_RECORD` / `STREAM_REGISTER_NAME` use: logd's master log
    /// endpoint for a process outside every session, its session's log
    /// endpoint for a process of a session (docs/process-lifecycle.md
    /// § Tree Attributes). The endpoint is the origin logd gives the
    /// process's lines (services/logd/docs/sinks.md § Session origin), so the
    /// slot is not resolved through [`Self::service_registry_cap`], which
    /// names one endpoint for every caller.
    ///
    /// Procmgr derives this cap per spawn via `cap_derive_badge` on
    /// the log source of the child's tree, using the child's
    /// procmgr-assigned badge as the cap's badge, or for a session's
    /// service a badge of logd's session-service kind over its
    /// identity. Logd sees the same badge on every IPC the child makes,
    /// keys its per-sender slot map by the badge's identity, the process
    /// badge, and matches that against the death-notification correlator
    /// procmgr posts on child exit.
    ///
    /// Zero for memmgr (init populates its `ProcessInfo` without a log cap)
    /// and for children procmgr spawns when it holds no log-endpoint source.
    /// `seraph::log!` silently drops in that case.
    ///
    /// The log receiver itself (logd) deletes its seeded copy at startup:
    /// it must hold no SEND on the endpoint it serves, so its own panic /
    /// alloc-error output cannot self-IPC into it.
    pub log_send_cap: u64,

    // ── Stdio pipe wakeup notifications ──────────────────────────────────────
    //
    // Each piped direction gets two notification caps:
    //   * `data_notification`  — reader awaits this when the ring is empty;
    //                      the writer rings it after producing bytes when
    //                      the reader announced the wait.
    //   * `space_notification` — writer awaits this when the ring is full;
    //                      the reader rings it after consuming bytes when
    //                      the writer announced the wait.
    //
    // A wait is announced in the ring header's waiter word
    // (`shared/shmem/README.md` § Doorbell protocol). A close rings the
    // peer's notification and the spawner's death bridge rings both, whether
    // or not a wait was announced.
    //
    // Both processes hold caps to both notifications, with Notify and Wait
    // rights. At most one side blocks on each notification at any given
    // moment.
    //
    // Zero in any slot means that notification is not attached: a reader
    // with no data notification reports EOF instead of blocking, and a writer
    // with no space notification drops bytes, so neither side spins.
    /// Data-available notification for the stdin pipe. Rung by the writer.
    pub stdin_data_notification_cap: u64,
    /// Space-available notification for the stdin pipe. Rung by the reader.
    pub stdin_space_notification_cap: u64,
    /// Data-available notification for the stdout pipe. Rung by the writer.
    pub stdout_data_notification_cap: u64,
    /// Space-available notification for the stdout pipe. Rung by the reader.
    pub stdout_space_notification_cap: u64,
    /// Data-available notification for the stderr pipe. Rung by the writer.
    pub stderr_data_notification_cap: u64,
    /// Space-available notification for the stderr pipe. Rung by the reader.
    pub stderr_space_notification_cap: u64,

    // ── Main-thread stack envelope ─────────────────────────────────────
    //
    // Loaders pick the stack size per-binary (see `.note.seraph.stack`)
    // and write the resulting envelope here. Children that want to
    // introspect their own stack range (overflow diagnostics, future
    // crash dumpers) read these fields. `stack_top_vaddr` is the value
    // of the SP register at thread entry; the live mapping covers
    // `[stack_top_vaddr - stack_pages * PAGE_SIZE, stack_top_vaddr)`.
    /// Virtual address of the top of the main-thread stack.
    pub stack_top_vaddr: u64,

    /// Number of 4 KiB pages mapped for the main-thread stack.
    pub stack_pages: u32,

    /// `CSpace` slot of an `Endpoint` cap on the process's demand-paging
    /// pager (memmgr's service endpoint). Nonzero for ordinary processes —
    /// demand paging is the system-wide default — and zero for pinned
    /// processes (`procmgr_labels::CREATE_PINNED`, e.g. DMA drivers), the
    /// pre-pager bootstrap (memmgr/procmgr), and a process whose pager
    /// binding failed at creation, so a nonzero value always names a pager
    /// that backs this process's demand faults.
    ///
    /// procmgr binds the main thread's fault handler to this endpoint at
    /// creation; a thread the process spawns starts with its creator's
    /// bindings (`SYS_CAP_CREATE_THREAD`), so demand paging
    /// covers the whole process and not just the main thread, and reads this
    /// slot to tell that the process is demand-paged. The kernel stamps each
    /// fault with this cap's derivation badge. Consumers must tolerate zero.
    pub pager_endpoint_cap: u64,

    /// The derivation badge of [`Self::pager_endpoint_cap`], identifying this
    /// process to the pager: the badge the kernel stamps on this process's
    /// fault messages. Informational: `SYS_THREAD_SET_FAULT_HANDLER` takes no
    /// badge, so no binder passes it to the kernel. Zero whenever
    /// [`Self::pager_endpoint_cap`] is.
    pub pager_badge: u64,

    /// Mapped base virtual address of the main thread's TLS block — the value
    /// the creator placed the block at and from which the thread pointer is
    /// derived. Zero when the process has no `PT_TLS` segment (mirrors
    /// `tls_template_memsz == 0`). The creator chooses this per-process via
    /// `process-layout`; the kernel installs the thread pointer, so `_start`
    /// reads this only for introspection.
    pub main_tls_vaddr: u64,

    /// The restore word: zero in a process created fresh; in a process
    /// restored from a checkpoint (`procmgr_labels::CREATE_RESTORE`), the
    /// checkpoint's restore stack pointer, the address of the resume record
    /// the process saved at its quiesce point, where the main thread starts.
    /// The runtime's entry rebinds every handle from this page and resumes
    /// the record when it is set (docs/checkpoint-restore.md § Restore entry
    /// and handle rebinding).
    pub restore_sp: u64,

    /// `CSpace` slot of a SEND on the namespace endpoint of the directory of
    /// the app whose entry made the process, its bundle, or of its creator's
    /// app in an agent (`procmgr_labels::CREATE_UNSEALED`): what the view
    /// installer staged with `procmgr_labels::VIEW_BUNDLE`. Delivered as
    /// [`Self::system_root_cap`] is, with the same rights. Zero when the view
    /// carries none, and in a process no app's entry made that is not an
    /// agent.
    pub bundle_cap: u64,

    /// The number of entries of [`Self::granted`] in use, at most
    /// [`GRANTED_MAX`]; the entries past it are [`GrantedCap::EMPTY`].
    pub granted_count: u32,

    /// The named capabilities the view installer granted the process
    /// (`procmgr_labels::INSTALL_GRANTS`), in the order it staged them, each
    /// name distinct: the process's granted table, which it reads by name
    /// ([`Self::granted_cap`]) and which its parent never held. Empty in a
    /// process no app's entry made that is not an agent.
    pub granted: [GrantedCap; GRANTED_MAX],

    /// The length of [`Self::exec_identifier`]'s name in bytes, at most
    /// [`EXEC_IDENTIFIER_MAX`]; zero in a process no app's entry made.
    pub exec_identifier_len: u32,

    /// The length of [`Self::exec_path`]'s path in bytes, at most
    /// [`EXEC_PATH_MAX`]; zero in a process neither an app's entry nor an
    /// agent's creator made.
    pub exec_path_len: u32,

    /// The identifier of the app whose seal lists the executable procmgr
    /// loaded for the process (`procmgr_labels::CREATE_FROM_APP`), in its
    /// first [`Self::exec_identifier_len`] bytes: the app's own, its
    /// interpreter's for an interpreted entry, the creator's for a program
    /// of the creator's own app. Zero past the length, and in a process no
    /// app's entry made.
    pub exec_identifier: [u8; EXEC_IDENTIFIER_MAX],

    /// The seal path of that executable in that app, in its first
    /// [`Self::exec_path_len`] bytes, zero past them: the file the process
    /// runs, which the seal lists as a program line. Read together,
    /// [`Self::exec_name`]. In an agent (`procmgr_labels::CREATE_UNSEALED`),
    /// whose [`Self::exec_identifier_len`] is zero, the path its creator
    /// walked to the executable, as the creator named it
    /// ([`Self::agent_exec`]).
    pub exec_path: [u8; EXEC_PATH_MAX],

    /// The number the process's spawner gave it, which `START_PROCESS`
    /// carried (`procmgr_labels::START_PROCESS`): the spawner's word about
    /// its child, unique among the spawner's children for the spawner's
    /// life, which names the process to its spawner and grants nothing. Zero
    /// when the creator numbered none.
    pub number: u32,

    /// The number the spawner gave itself in the same start: what its own
    /// `ProcessInfo::number` reads. Zero when the creator numbered none,
    /// and in a child of an unnumbered spawner.
    pub parent_number: u32,
}

impl ProcessInfo
{
    /// The executable procmgr loaded for the process, the identifier of the
    /// app whose seal lists it and its seal path there
    /// ([`Self::exec_identifier`], [`Self::exec_path`]); `None` in a process
    /// no app's entry made, or when a length is past its bound.
    #[must_use]
    pub fn exec_name(&self) -> Option<(&[u8], &[u8])>
    {
        let identifier = self
            .exec_identifier
            .get(..usize::try_from(self.exec_identifier_len).ok()?)?;
        let path = self
            .exec_path
            .get(..usize::try_from(self.exec_path_len).ok()?)?;
        (!identifier.is_empty() && !path.is_empty()).then_some((identifier, path))
    }

    /// Record the executable `identifier` and `path` name as the process's
    /// ([`Self::exec_name`]), each zero-padded to its bound. Returns
    /// `false`, and writes nothing, when either is empty or past its bound.
    pub fn set_exec_name(&mut self, identifier: &[u8], path: &[u8]) -> bool
    {
        let (Ok(identifier_len), Ok(path_len)) =
            (u32::try_from(identifier.len()), u32::try_from(path.len()))
        else
        {
            return false;
        };
        if identifier.is_empty()
            || path.is_empty()
            || identifier.len() > EXEC_IDENTIFIER_MAX
            || path.len() > EXEC_PATH_MAX
        {
            return false;
        }
        self.exec_identifier = [0; EXEC_IDENTIFIER_MAX];
        self.exec_path = [0; EXEC_PATH_MAX];
        for (out, byte) in self.exec_identifier.iter_mut().zip(identifier)
        {
            *out = *byte;
        }
        for (out, byte) in self.exec_path.iter_mut().zip(path)
        {
            *out = *byte;
        }
        self.exec_identifier_len = identifier_len;
        self.exec_path_len = path_len;
        true
    }

    /// The path an agent's creator walked to the executable it runs
    /// ([`Self::exec_path`] with [`Self::exec_identifier_len`] zero);
    /// `None` in a process that is no agent, and when the length is past its
    /// bound.
    #[must_use]
    pub fn agent_exec(&self) -> Option<&[u8]>
    {
        if self.exec_identifier_len != 0
        {
            return None;
        }
        let path = self
            .exec_path
            .get(..usize::try_from(self.exec_path_len).ok()?)?;
        (!path.is_empty()).then_some(path)
    }

    /// Record `path` as the path an agent's creator walked to its executable
    /// ([`Self::agent_exec`]), zero-padded to its bound, and clear the
    /// identifier. Returns `false`, and writes nothing, when `path` is empty
    /// or past its bound.
    pub fn set_agent_exec(&mut self, path: &[u8]) -> bool
    {
        let Ok(path_len) = u32::try_from(path.len())
        else
        {
            return false;
        };
        if path.is_empty() || path.len() > EXEC_PATH_MAX
        {
            return false;
        }
        self.exec_identifier = [0; EXEC_IDENTIFIER_MAX];
        self.exec_path = [0; EXEC_PATH_MAX];
        for (out, byte) in self.exec_path.iter_mut().zip(path)
        {
            *out = *byte;
        }
        self.exec_identifier_len = 0;
        self.exec_path_len = path_len;
        true
    }

    /// The capability [`Self::granted`] names `name`, among its first
    /// [`Self::granted_count`] entries; `None` when no entry has that name.
    #[must_use]
    pub fn granted_cap(&self, name: &[u8]) -> Option<u64>
    {
        let count = usize::try_from(self.granted_count).unwrap_or(GRANTED_MAX);
        self.granted
            .iter()
            .take(count)
            .find(|entry| entry.name() == name)
            .map(|entry| entry.cap)
    }
}

// Hard size budget: creators write `ProcessInfo` into the one page below
// `ARGV_ENV_REGION_OFFSET`, and the process reads it there.
const _: () = assert!(core::mem::size_of::<ProcessInfo>() as u64 <= ARGV_ENV_REGION_OFFSET);

// ── StartupInfo ──────────────────────────────────────────────────────────────

/// Rust-native view of the startup handover data.
///
/// Only memmgr's bespoke `_start` constructs it, from [`ProcessInfo`], and
/// passes `&StartupInfo` to memmgr's `main`. std's `_start` builds its own
/// same-purpose type, `std::os::seraph::StartupInfo` — a superset adding
/// `sched_control_cap`, `initial_priority`, and `log_send_cap` — which
/// std-built binaries read through `std::os::seraph::startup_info()`.
pub struct StartupInfo
{
    /// Virtual address of the IPC buffer page.
    pub ipc_buffer: *mut u8,

    /// `CSpace` slot of the creator endpoint. Zero if none.
    pub creator_endpoint: u64,

    /// `CSpace` slot of own Thread capability.
    pub self_thread: u64,

    /// `CSpace` slot of own `AddressSpace` capability.
    pub self_aspace: u64,

    /// `CSpace` slot of own `CSpace` capability.
    pub self_cspace: u64,

    /// `CSpace` slot of a badged SEND cap on procmgr's service endpoint,
    /// copied from [`ProcessInfo::procmgr_endpoint_cap`]. Zero for memmgr,
    /// this type's only constructor: init writes none into its `ProcessInfo`.
    pub procmgr_endpoint: u64,

    /// `CSpace` slot of a badged SEND cap on memmgr's service endpoint,
    /// copied from [`ProcessInfo::memmgr_endpoint_cap`]. Zero for memmgr,
    /// this type's only constructor: init delivers memmgr no badged client SEND
    /// in `ProcessInfo` (memmgr serves its endpoint through the full-rights cap
    /// its bootstrap round delivers).
    pub memmgr_endpoint: u64,

    /// `CSpace` slot of a SEND cap on svcmgr's service endpoint, the
    /// system-wide service-discovery handle. The cap's badge lacks the
    /// `svcmgr_labels::PUBLISH_AUTHORITY` right, so it answers
    /// `QUERY_ENDPOINT` only. `registry-client::lookup(name)` issues
    /// the QUERY against this cap. Zero when svcmgr is not reachable and
    /// in a process in a session's tree.
    /// See `ProcessInfo::service_registry_cap` for the long form.
    pub service_registry_cap: u64,

    /// `CSpace` slot of the stdin shmem memory cap. Zero when no input
    /// pipe is attached.
    pub stdin_memory_cap: u64,

    /// `CSpace` slot of the stdout shmem memory cap. Zero when no sink
    /// is attached.
    pub stdout_memory_cap: u64,

    /// `CSpace` slot of the stderr shmem memory cap. Zero when no sink
    /// is attached.
    pub stderr_memory_cap: u64,

    /// Badged SEND cap on vfsd's namespace endpoint addressing the
    /// synthetic system root. Zero when vfsd is not reachable. See
    /// `ProcessInfo::system_root_cap`.
    pub system_root_cap: u64,

    /// Badged SEND cap on a namespace endpoint addressing the initial
    /// current working directory. Zero means relative-path resolution
    /// is unsupported until the process sets one. See
    /// `ProcessInfo::current_dir_cap`.
    pub current_dir_cap: u64,

    /// Wakeup notification caps for the three stdio pipes. Zero when the
    /// corresponding direction is not piped. See `ProcessInfo` for the
    /// full data-vs-space and writer-vs-reader semantics.
    pub stdin_data_notification_cap: u64,
    /// Space-available notification for the stdin pipe.
    pub stdin_space_notification_cap: u64,
    /// Data-available notification for the stdout pipe.
    pub stdout_data_notification_cap: u64,
    /// Space-available notification for the stdout pipe.
    pub stdout_space_notification_cap: u64,
    /// Data-available notification for the stderr pipe.
    pub stderr_data_notification_cap: u64,
    /// Space-available notification for the stderr pipe.
    pub stderr_space_notification_cap: u64,

    /// Virtual address of the `PT_TLS` template in the loaded image.
    /// `tls_template_memsz == 0` signals that the process has no TLS.
    pub tls_template_vaddr: u64,

    /// Size of the initialized portion of the template (`.tdata`).
    pub tls_template_filesz: u64,

    /// Total size of the template (`.tdata` + `.tbss`).
    pub tls_template_memsz: u64,

    /// Required alignment of the per-thread TLS block.
    pub tls_template_align: u64,

    /// Raw argv blob — a concatenation of `args_count` NUL-terminated
    /// UTF-8 strings, total length `args_bytes`. Empty slice when no
    /// argv was provided.
    pub args_blob: &'static [u8],

    /// Number of argv entries in [`Self::args_blob`].
    pub args_count: usize,

    /// Raw env blob — a concatenation of `env_count` NUL-terminated
    /// UTF-8 strings of shape `KEY=VALUE`. Empty slice when no env was
    /// provided.
    pub env_blob: &'static [u8],

    /// Number of env entries in [`Self::env_blob`].
    pub env_count: usize,

    /// Virtual address of the top of the main-thread stack — the value
    /// of SP at thread entry. Live mapping covers
    /// `[stack_top_vaddr - stack_pages * PAGE_SIZE, stack_top_vaddr)`.
    pub stack_top_vaddr: u64,

    /// Number of 4 KiB pages mapped for the main-thread stack.
    pub stack_pages: u32,

    /// `CSpace` slot of the demand-paging pager endpoint, or zero when the
    /// process is not demand-paged. The runtime reads it to tell that the
    /// process is demand-paged; the binding itself reaches every thread it
    /// spawns by copy. See `ProcessInfo::pager_endpoint_cap`.
    pub pager_endpoint_cap: u64,

    /// The derivation badge of [`Self::pager_endpoint_cap`], which the kernel
    /// stamps on this process's fault messages. Zero when not demand-paged.
    /// See `ProcessInfo::pager_badge`.
    pub pager_badge: u64,

    /// Mapped base virtual address of the main thread's TLS block, or zero when
    /// the process has no TLS. See `ProcessInfo::main_tls_vaddr`.
    pub main_tls_vaddr: u64,
}

// ── Helpers ──────────────────────────────────────────────────────────────────

/// Cast a page-aligned virtual address to a `ProcessInfo` reference.
///
/// Encapsulates the `u64 → *const ProcessInfo` cast with alignment validation.
///
/// # Safety
///
/// `va` must point to a valid, mapped [`ProcessInfo`] page. The page must
/// remain mapped for the lifetime of the returned reference.
#[must_use]
pub unsafe fn process_info_ref(va: u64) -> &'static ProcessInfo
{
    debug_assert!(va.is_multiple_of(4096), "ProcessInfo VA not page-aligned");
    // SAFETY: caller guarantees va points to a valid, mapped ProcessInfo page.
    unsafe { &*(va as *const ProcessInfo) }
}

/// Cast a page-aligned virtual address to a mutable `ProcessInfo` reference.
///
/// # Safety
///
/// `va` must point to a writable, page-aligned mapping of a [`ProcessInfo`]
/// page. The page must remain mapped for the lifetime of the returned
/// reference.
#[must_use]
pub unsafe fn process_info_mut(va: u64) -> &'static mut ProcessInfo
{
    debug_assert!(va.is_multiple_of(4096), "ProcessInfo VA not page-aligned");
    // SAFETY: caller guarantees va points to a writable, mapped ProcessInfo
    // page.
    unsafe { &mut *(va as *mut ProcessInfo) }
}

// ── TLS block layout ────────────────────────────────────────────────────────
//
// Shared by the loaders (init, procmgr; main thread) and the std thread-spawn
// path (children of the main thread). Encapsulates the two TLS-layout variants Seraph supports:
//
//   * x86-64 Variant II — [tdata|tbss|TCB]; thread pointer points at TCB;
//     a self-pointer lives at `*tp`; variables live at negative offsets
//     from `tp`.
//   * RISC-V Variant I — [tdata|tbss]; thread pointer points at the start
//     of the block; no TCB header.
//
// The helper returns the total block size, required alignment of the
// allocation, and the byte offset from the block start at which the thread
// pointer (`IA32_FS_BASE` on x86-64, `tp` on RISC-V) should point.

/// Describe the TLS block layout for the running target architecture.
///
/// `memsz` is the `PT_TLS` `p_memsz` field (sum of `.tdata` + `.tbss`);
/// `align` is `p_align` (minimum 1). Returns `(block_size, block_align,
/// tls_base_offset)` — the caller allocates `block_size` bytes aligned to
/// `block_align`, copies `p_filesz` bytes of template data starting at
/// `block + 0`, zeros the remaining bytes up to `block + memsz`, and treats
/// `tls_base = block_ptr + tls_base_offset` as the TLS base of the thread's
/// first registers (`syscall::thread_configure_with_tls`).
#[must_use]
pub fn tls_block_layout(memsz: u64, align: u64) -> (u64, u64, u64)
{
    let align = if align == 0 { 1 } else { align };

    #[cfg(target_arch = "x86_64")]
    {
        // Variant II: [tdata|tbss|TCB]; thread pointer (fs_base) points at
        // the TCB; variables at negative TPOFF offsets. LLD computes each
        // TLS symbol's TPOFF as `sym_offset - align_up(memsz, p_align)`, so
        // `tls_base_offset` here MUST equal `align_up(memsz, p_align)` for
        // `%fs:TPOFF` accesses to resolve to the right byte. Forcing a
        // larger alignment (e.g. 16) shifts the TCB relative to the block
        // but leaves the linker's TPOFFs unchanged, producing an off-by-
        // alignment skew that corrupts TLS reads whenever memsz is not a
        // multiple of the larger alignment. The block allocation itself is
        // u64-aligned (8 bytes) so the TCB self-pointer is a valid aligned
        // 8-byte slot.
        let tdata_aligned = align_up_or_max(memsz, align);
        let tcb_size: u64 = 16;
        let block_align = align.max(8);
        (
            tdata_aligned.saturating_add(tcb_size),
            block_align,
            tdata_aligned,
        )
    }
    #[cfg(target_arch = "riscv64")]
    {
        // Variant I: tp = block start. No TCB header.
        let tls_align = if align < 8 { 8 } else { align };
        (align_up_or_max(memsz, tls_align), tls_align, 0)
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "riscv64")))]
    {
        let _ = (memsz, align);
        (0, 1, 0)
    }
}

/// Round `value` up to a multiple of the power of two `align` (at least 1), or
/// `u64::MAX` when that multiple is `2^64` or past it: an oversized `PT_TLS`
/// then gives a block the loaders' [`PROCESS_MAIN_TLS_MAX_PAGES`] bound
/// refuses and no heap allocation satisfies.
fn align_up_or_max(value: u64, align: u64) -> u64
{
    let mask = align.saturating_sub(1);
    match value.checked_add(mask)
    {
        Some(bumped) => bumped & !mask,
        None => u64::MAX,
    }
}

/// Install the architecture-specific TCB metadata in a freshly populated
/// TLS block. On x86-64, writes the self-pointer at `block_ptr +
/// tls_base_offset`. No-op on RISC-V.
///
/// # Safety
/// `block_ptr` must point to a writable block of at least `tls_base_offset +
/// 8` bytes.
pub unsafe fn tls_install_tcb(block_ptr: *mut u8, tls_base_offset: u64, tls_base_va: u64)
{
    #[cfg(target_arch = "x86_64")]
    {
        // `tcb` is produced by offsetting a caller-allocated block.
        // `tls_block_layout` guarantees the block is at least 8-byte aligned and
        // `tls_base_offset = align_up(memsz, p_align)` preserves that alignment
        // (p_align is at least 1; practical Rust TLS templates use p_align >= 8).
        #[expect(
            clippy::cast_ptr_alignment,
            clippy::cast_possible_truncation,
            reason = "the TLS block layout keeps `tcb` aligned and `write_unaligned` is used \
                      regardless; Seraph is 64-bit only, so u64 to usize is lossless"
        )]
        // SAFETY: the caller guarantees the block holds at least
        // `tls_base_offset + 8` bytes, so the offset stays inside it.
        let tcb = unsafe { block_ptr.add(tls_base_offset as usize) }.cast::<u64>();
        // SAFETY: the caller guarantees the block is writable and has room for
        // a u64 at `tcb`. write_unaligned tolerates any address alignment.
        unsafe { tcb.write_unaligned(tls_base_va) };
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (block_ptr, tls_base_offset, tls_base_va);
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect guarded: a loader that clamps a hostile or corrupt stack note to
    // the cap (or to one page) instead of refusing the binary, or that refuses
    // a note at the cap itself.
    #[test]
    fn stack_note_outside_its_range_is_refused_not_clamped()
    {
        assert_eq!(resolve_stack_pages(None), Some(DEFAULT_PROCESS_STACK_PAGES));
        assert_eq!(resolve_stack_pages(Some(1)), Some(1));
        assert_eq!(
            resolve_stack_pages(Some(MAX_PROCESS_STACK_PAGES)),
            Some(MAX_PROCESS_STACK_PAGES)
        );
        assert_eq!(resolve_stack_pages(Some(MAX_PROCESS_STACK_PAGES + 1)), None);
        assert_eq!(resolve_stack_pages(Some(0)), None);
    }

    // Defect guarded: a granted table read past its count, or an entry found
    // by a prefix of its name or a name it does not carry; or a v28 field
    // placed over an earlier one, which moves a field a process of v27 reads.
    #[test]
    fn a_granted_cap_is_found_by_its_whole_name_within_the_count()
    {
        assert_eq!(
            core::mem::offset_of!(ProcessInfo, bundle_cap),
            core::mem::offset_of!(ProcessInfo, restore_sp) + 8
        );
        let mut granted = [GrantedCap::EMPTY; GRANTED_MAX];
        for (i, (entry, name)) in granted
            .iter_mut()
            .zip([&b"views"[..], b"views2", b"logs"])
            .enumerate()
        {
            entry.cap = u64::try_from(i).unwrap() + 10;
            entry.len = u8::try_from(name.len()).unwrap();
            entry.name[..name.len()].copy_from_slice(name);
        }
        // SAFETY: every field of `ProcessInfo` is an integer or an array of
        // them, for which all-zero bytes are a valid value.
        let mut info: ProcessInfo = unsafe { core::mem::zeroed() };
        info.granted = granted;
        info.granted_count = 2;
        assert_eq!(info.granted_cap(b"views"), Some(10));
        assert_eq!(info.granted_cap(b"views2"), Some(11));
        assert_eq!(info.granted_cap(b"view"), None);
        assert_eq!(info.granted_cap(b"logs"), None);
        assert_eq!(info.granted_cap(b""), None);
        info.granted_count = u32::MAX;
        assert_eq!(info.granted_cap(b"logs"), Some(12));
    }

    // Defect guarded: a v30 field placed over an earlier one, which moves a
    // field a process of v29 reads, or the two numbers over each other.
    #[test]
    fn the_numbers_follow_the_exec_name()
    {
        assert!(
            core::mem::offset_of!(ProcessInfo, number)
                >= core::mem::offset_of!(ProcessInfo, exec_path) + EXEC_PATH_MAX
        );
        assert_eq!(
            core::mem::offset_of!(ProcessInfo, parent_number),
            core::mem::offset_of!(ProcessInfo, number) + 4
        );
    }

    // Defect guarded: an executable name read past its lengths or with one of
    // its halves missing; a longer name over a shorter one that keeps the
    // shorter's tail; a name past a bound that is truncated instead of
    // refused; or a v29 field placed over an earlier one, which moves a field
    // a process of v28 reads.
    #[test]
    fn an_exec_name_is_whole_within_its_bounds_or_absent()
    {
        assert!(
            core::mem::offset_of!(ProcessInfo, exec_identifier_len)
                >= core::mem::offset_of!(ProcessInfo, granted)
                    + core::mem::size_of::<[GrantedCap; GRANTED_MAX]>()
        );
        // SAFETY: every field of `ProcessInfo` is an integer or an array of
        // them, for which all-zero bytes are a valid value.
        let mut info: ProcessInfo = unsafe { core::mem::zeroed() };
        assert_eq!(info.exec_name(), None);
        assert!(info.set_exec_name(b"org.example.long", b"bin/long-name"));
        assert!(info.set_exec_name(b"org.example.app", b"bin/app"));
        assert_eq!(
            info.exec_name(),
            Some((&b"org.example.app"[..], &b"bin/app"[..]))
        );
        assert_eq!(info.exec_identifier[15..], [0; EXEC_IDENTIFIER_MAX - 15]);
        assert_eq!(info.exec_path[7..], [0; EXEC_PATH_MAX - 7]);
        let longest = [b'a'; EXEC_PATH_MAX];
        assert!(info.set_exec_name(&longest, &longest));
        assert_eq!(info.exec_name(), Some((&longest[..], &longest[..])));
        let past = [b'a'; EXEC_PATH_MAX + 1];
        for (identifier, path) in [
            (&past[..], &b"bin/app"[..]),
            (&b"org.example.app"[..], &past[..]),
            (&b""[..], &b"bin/app"[..]),
            (&b"org.example.app"[..], &b""[..]),
        ]
        {
            assert!(!info.set_exec_name(identifier, path));
            assert_eq!(info.exec_name(), Some((&longest[..], &longest[..])));
        }
        info.exec_path_len = 0;
        assert_eq!(info.exec_name(), None);
        info.exec_path_len = u32::try_from(EXEC_PATH_MAX + 1).unwrap();
        assert_eq!(info.exec_name(), None);
    }

    // Defect guarded: an agent's path read as an app's executable, or an
    // app's as an agent's; a path past its bound truncated instead of
    // refused; an agent's path that keeps an earlier identifier, which a
    // reader would join to it.
    #[test]
    fn an_agent_path_is_read_alone_and_never_as_an_exec_name()
    {
        // SAFETY: every field of `ProcessInfo` is an integer or an array of
        // them, for which all-zero bytes are a valid value.
        let mut info: ProcessInfo = unsafe { core::mem::zeroed() };
        assert_eq!(info.agent_exec(), None);
        assert!(info.set_exec_name(b"org.example.app", b"bin/app"));
        assert_eq!(info.agent_exec(), None);
        assert!(info.set_agent_exec(b"/files/a.out"));
        assert_eq!(info.agent_exec(), Some(&b"/files/a.out"[..]));
        assert_eq!(info.exec_name(), None);
        assert_eq!(info.exec_identifier, [0; EXEC_IDENTIFIER_MAX]);
        assert_eq!(info.exec_path[12..], [0; EXEC_PATH_MAX - 12]);
        let longest = [b'a'; EXEC_PATH_MAX];
        assert!(info.set_agent_exec(&longest));
        assert_eq!(info.agent_exec(), Some(&longest[..]));
        assert!(!info.set_agent_exec(&[b'a'; EXEC_PATH_MAX + 1]));
        assert!(!info.set_agent_exec(b""));
        assert_eq!(info.agent_exec(), Some(&longest[..]));
        info.exec_path_len = u32::try_from(EXEC_PATH_MAX + 1).unwrap();
        assert_eq!(info.agent_exec(), None);
    }

    // Defect guarded: a `PT_TLS` memsz near `u64::MAX` whose rounding wraps to
    // a small block the loader would accept and overrun.
    #[test]
    fn oversized_tls_memsz_saturates_the_block()
    {
        assert_eq!(align_up_or_max(0, 8), 0);
        assert_eq!(align_up_or_max(9, 8), 16);
        assert_eq!(align_up_or_max(5, 0), 5);
        assert_eq!(align_up_or_max(u64::MAX - 3, 8), u64::MAX);
        let (block, _, _) = tls_block_layout(u64::MAX - 3, 8);
        assert_eq!(block, u64::MAX);
    }
}
