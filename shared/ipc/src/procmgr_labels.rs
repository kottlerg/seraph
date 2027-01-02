// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/procmgr_labels.rs

//! IPC labels for the process manager (`procmgr`).
//!
//! procmgr's request gate admits a request by [`TABLE`], which holds each
//! label's badge kinds, right, data words and capabilities, and refuses any
//! other with [`crate::gate::REQUEST_REFUSED`], deleting its capabilities. The
//! refusals a label's own documentation names are procmgr's, of a request the
//! gate admitted. [`CRASH_TABLE`] is the crash endpoint's.

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines a type and functions, imports the prelude the crate root
// imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::badge::{Kind, Rights};

/// Create a new process from a signed object in a Memory cap, a boot
/// module's. Caps: `[module, creator_endpoint?, charge_node?, argv_env? |
/// object?, death_relay?]`, `charge_node` present iff
/// [`CREATE_CHARGE_NODE`] is set, `argv_env` iff [`CREATE_ARGV_ENV`] is
/// set, the checkpoint's `object` handle iff [`CREATE_RESTORE`] is set,
/// and `death_relay` iff [`CREATE_DEATH_RELAY`] is set, placed as for
/// [`CREATE_FROM_FILE`]. Data word
/// 0 is the object's exact length in bytes, 1 to
/// [`READ_VERIFIED_IMAGE_MAX`], which the cap, a whole number
/// of pages, must hold; the words after it are laid out as for
/// [`CREATE_FROM_FILE`], the name block ([`create_name_word`]) last.
/// procmgr copies the object, verifies it under the name the block
/// carries, and loads only its verified body. Label layout and reply as
/// for [`CREATE_FROM_FILE`].
/// Stdio pipes (stdin/stdout/stderr) are
/// configured through one or more [`CONFIGURE_PIPE`] calls against
/// the returned badged `process_handle` — procmgr's CREATE path
/// carries no stdio caps so stdout and stderr can be piped
/// independently and so the core process-creation primitive stays
/// stdio-agnostic.
pub const CREATE_PROCESS: u64 = 1;
/// Start a previously created (suspended) process, sent on its
/// `process_handle` or a launcher carrying [`LAUNCHER_RIGHT_START`]. Data
/// words: none, or two, the number the spawner gives the child and the
/// number the spawner gave itself, each a `u32` in a word, which procmgr
/// writes into the child's `process_abi::ProcessInfo::number` and
/// `parent_number` before its thread starts ([`start_numbers`]). The
/// numbers are the spawner's word: procmgr checks their form alone, keeps no
/// copy, and grants nothing on them; a start without them leaves both zero.
/// Replies `SUCCESS`; `INVALID_ARGUMENT` for one data word or a number past
/// `u32::MAX`; `LOG_SOURCE_UNSET` for a process created on a session
/// creator or a tree creator whose [`CONFIGURE_TREE`] has not committed a
/// log source ([`TREE_LOG_SOURCE`]); `SPACE_HELD` for a member of a stopped
/// job whose space the kernel refuses to hold; and the codes of
/// `services/procmgr/docs/ipc-interface.md` § Label 2: `START_PROCESS`.
pub const START_PROCESS: u64 = 2;

/// The numbers a [`START_PROCESS`] request's `data` carries: `None` for no
/// word, `Some((number, parent_number))` for two words that each fit a
/// `u32`.
///
/// # Errors
/// `procmgr_errors::INVALID_ARGUMENT` for another word count or a word past
/// `u32::MAX`.
pub fn start_numbers(data: &[u64]) -> Result<Option<(u32, u32)>, u64>
{
    match *data
    {
        [] => Ok(None),
        [number, parent] => match (u32::try_from(number), u32::try_from(parent))
        {
            (Ok(number), Ok(parent)) => Ok(Some((number, parent))),
            _ => Err(crate::procmgr_errors::INVALID_ARGUMENT),
        },
        _ => Err(crate::procmgr_errors::INVALID_ARGUMENT),
    }
}
/// Create a new process from a caller-supplied file cap (a signed ELF
/// binary).
///
/// The caller already walked its own namespace cap to the binary node
/// and attaches the resulting badged file cap. Procmgr opens it
/// (`FS_OPEN`), copies the file's `file_size` bytes into memory of its
/// own with `FS_READ_MEMORY` against its open, closes it, verifies the
/// copy under the name the request's name block carries
/// (docs/signing.md § Signature Policy in procmgr), and loads only its
/// verified body. It never holds a namespace cap of its own.
///
/// Label layout:
/// * bits `[0..16]` — opcode (`CREATE_FROM_FILE`)
/// * bits `[16..18]` — flags ([`CREATE_PINNED`], [`CREATE_DEATH_RELAY`])
/// * bits `[18..23]` — `CREATE_PRIORITY` (see [`CREATE_PRIORITY_SHIFT`])
/// * bits `[23..28]` — `CREATE_BAND_MAX` (see [`CREATE_BAND_MAX_SHIFT`])
/// * bit `28` — [`CREATE_DMA_HOLD`]
/// * bit `29` — [`CREATE_ARGV_ENV`]
/// * bit `30` — [`CREATE_PHYS_ACCESS`]
/// * bit `31` — [`CREATE_MEMORY_MAX`]
/// * bit `32` — [`CREATE_RESERVE`]
/// * bit `33` — [`CREATE_NODE_HANDLE`]
/// * bit `34` — [`CREATE_CHARGE_NODE`]
/// * bit `35` — [`CREATE_CONTAIN`]
/// * bit `36` — [`CREATE_PRIVATE_IMAGE`]
/// * bit `37` — [`CREATE_RESTORE`]
/// * bits `38`, `39` — reserved (zero; [`CREATE_FROM_APP`]'s own flags there)
/// * bit `40` — [`CREATE_FATAL`]
/// * bit `41` — [`CREATE_SESSION_CREATOR`]
/// * bit `42` — [`CREATE_CREATOR_NAMED`]
/// * bits `[43..64]` — reserved (zero; see [`CREATE_RESERVED_MASK`])
///
/// IPC data words:
/// * `word 0` — `file_size` (u64), as reported by the caller's `NS_LOOKUP` size
///   hint, 1 to [`READ_VERIFIED_IMAGE_MAX`]
/// * `words 1..5` — the [`ArgvEnvHeader`] (only when [`CREATE_ARGV_ENV`] is set)
/// * the next word — the child's memory max in pages (only when
///   [`CREATE_MEMORY_MAX`] is set): word 1, or word 5 after the header
/// * the name block, always, at [`create_name_word`]: the name's length in
///   bytes, from 1 to [`CREATE_NAME_MAX`], then its bytes packed
///   little-endian from the next word ([`create_name`])
///
/// The name is the install path the creator expects the file to have been
/// signed under; a create whose object does not verify under it, or
/// whose roles meet none the creator's signature policy allows, is refused
/// with `procmgr_errors::SIGNATURE_REFUSED`.
///
/// Reply: `data[0]` is the max the child's memmgr budget node took after
/// memmgr's clamp, `u64::MAX` for none.
///
/// Caps: `[file_cap, creator_endpoint?, charge_node?, argv_env? | object?,
/// death_relay?]`. The `charge_node` handle is present iff
/// [`CREATE_CHARGE_NODE`] is set, and sits directly before the
/// `argv_env` cap or the `object` handle, or before the relay without
/// either, or last without any of them. The `argv_env` Memory cap is
/// present iff [`CREATE_ARGV_ENV`] is set, and the checkpoint's `object`
/// handle iff [`CREATE_RESTORE`] is set; the two flags exclude each other,
/// and the one present sits directly before the relay, or last without
/// one. `file_cap`
/// ownership transfers to procmgr: procmgr opens it (`FS_OPEN`) and
/// `cap_delete`s it, then `FS_CLOSE`s and deletes its open after the load
/// (success or failure); a request refused before the open deletes
/// `file_cap` unopened. The
/// optional `death_relay` POST-only `EventQueue` cap is present iff
/// [`CREATE_DEATH_RELAY`] is set in the label; when present it is the
/// LAST cap in the message (procmgr peels it off the tail, so the
/// `creator_endpoint` slot stays positionally fixed regardless of
/// relay presence), and it is a cap of its own: a relay request whose
/// only cap is `file_cap`, or whose relay arrives null, is refused with
/// `INVALID_ARGUMENT`. Stdio
/// pipes are installed via separate [`CONFIGURE_PIPE`] calls between
/// create and start. A create past procmgr's bound on the requests that wait
/// on a server their sender chose is refused `procmgr_errors::BUSY` as
/// [`READ_VERIFIED`] is, the reply carrying back every cap it delivered.
pub const CREATE_FROM_FILE: u64 = 13;
/// Label flag (bit 16) for [`CREATE_PROCESS`] / [`CREATE_FROM_FILE`]:
/// create the new process *pinned* — eager-mapped, with no system pager.
/// Demand paging is the default: when this flag is clear, procmgr binds the
/// child's main thread fault handler to memmgr (the system pager),
/// delegates the child `AddressSpace` cap to memmgr via
/// `memmgr_labels::DELEGATE_ASPACE`, and advertises the pager in
/// `ProcessInfo` (`pager_endpoint_cap` / `pager_badge`), which tells the
/// runtime the process is demand-paged; each thread the runtime spawns starts
/// with its spawner's bindings, the pager among them
/// (`SYS_CAP_CREATE_THREAD`). Set this flag only for a process
/// that cannot depend on the fault path — a driver doing DMA, whose memory
/// a device may write before a demand fault could back it. Occupies bit 16
/// of the `[16..31]` label window. init, memmgr, and procmgr are pre-pager
/// and never routed through this binding path, so they are pinned by
/// construction regardless.
pub const CREATE_PINNED: u64 = 1 << 16;
/// Label flag (bit 17) for [`CREATE_PROCESS`] / [`CREATE_FROM_FILE`]:
/// the message carries a trailing death-relay POST-only `EventQueue` cap
/// (the LAST cap in the message, which then carries at least two caps).
/// procmgr keeps the relay for the child's life and posts the child's end
/// to it once, as the entry `(reason, 0)`: the fault class at the reap of
/// a terminal fault in any of the child's threads, the exit reason at the
/// reap of its main thread's exit or of a process exit (`SYS_ASPACE_EXIT`)
/// of any of its threads, or the reason a destroy tore it down
/// with (`EXIT_KILLED` for a running child), so `Child::wait()` returns
/// whoever ended the child. procmgr deletes its copy once it has posted,
/// and when the child is re-parented, its creator having ended
/// ([`CREATE_CONTAIN`]). Occupies bit 17 of the `[16..31]` label window.
pub const CREATE_DEATH_RELAY: u64 = 1 << 17;
/// Bit offset of the `CREATE_PRIORITY` field (bits `[18..23]`) in a
/// [`CREATE_PROCESS`] / [`CREATE_FROM_FILE`] label: the priority level
/// the child's initial thread is created at. `0` = unspecified —
/// procmgr places the child at
/// [`crate::sched_policy::DEFAULT_SPAWN_PRIORITY`] clamped to the
/// child's band. A nonzero value must satisfy
/// `1 <= priority <= band_max <= creator's band ceiling`; violations
/// reply `INVALID_ARGUMENT`. Occupies bits 18–22 of the
/// `[16..31]` label window.
pub const CREATE_PRIORITY_SHIFT: u32 = 18;
/// Bit offset of the `CREATE_BAND_MAX` field (bits `[23..28]`): the
/// upper bound of the baseline `SchedControl` band procmgr mints into
/// the child (`[1, band_max]`, delivered via
/// `ProcessInfo.sched_control_cap`). `0` = unspecified — the child
/// receives a copy of its creator's band. A nonzero value must not
/// exceed the creator's band ceiling. Occupies bits 23–27 of the
/// `[16..31]` label window.
pub const CREATE_BAND_MAX_SHIFT: u32 = 23;
/// Width mask of each 5-bit scheduling field in the create label. Five
/// bits hold every level of the kernel's 32-level priority space
/// (`syscall_abi::PRIORITY_MAX` is 30), so the width bounds nothing.
pub const CREATE_SCHED_FIELD_MASK: u64 = 0x1F;
/// Label flag (bit 28) for [`CREATE_PROCESS`] / [`CREATE_FROM_FILE`]:
/// once the child has been started, hold back its memory reclaim at its
/// teardown. procmgr tears the child down as any other, but sends memmgr
/// its `memmgr_labels::PROCESS_DIED` only when the creator sends
/// [`RELEASE_HOLD`] on the release token, a third cap of the create reply
/// of kind [`RELEASE_TOKEN`]; until then memmgr keeps the
/// child's frames on its record, out of the free pool. Set it for a driver
/// whose device may DMA into its frames: the creator releases the hold
/// once it has confirmed the device's DMA stopped, and never when it
/// cannot. Honoured only from a fatal service or the un-badged creator, whose
/// end is the system's, so no other creator strands memory past its own end;
/// procmgr refuses it from any other (`INVALID_ARGUMENT`). A child destroyed
/// before [`START_PROCESS`] never ran and is reclaimed at once. Specified in
/// `services/procmgr/docs/ipc-interface.md` § Label 1: `CREATE_PROCESS` (**DMA
/// hold flag**). Occupies bit 28 of the `[16..31]` label window.
pub const CREATE_DMA_HOLD: u64 = 1 << 28;
/// Label flag (bit 29) for [`CREATE_PROCESS`] / [`CREATE_FROM_FILE`]: the
/// request carries the child's argv and env in a Memory cap the caller
/// sizes, the argv blob at byte 0 and the env blob directly after it, and
/// their [`ArgvEnvHeader`] in four data words from word 1, after the
/// object's length (`CREATE_PROCESS`) or `file_size`
/// (`CREATE_FROM_FILE`). The cap is the last cap before the death relay,
/// or the last cap without one. procmgr copies the blobs into the child's
/// argv/env region through fixed windows and deletes its copy of the cap
/// before it replies; the caller then returns the cap's run to memmgr,
/// unless the reply is `procmgr_errors::ARGV_ENV_STILL_MAPPED`. procmgr
/// replies that when it cannot unmap a copy window, which may then still
/// map the caller's pages read-only and the child's writable: it keeps
/// the window's VA reserved and withholds the child's memmgr record, and
/// the caller withholds its run, so memmgr re-grants no frame procmgr may
/// still map. A spawner that cannot unmap its own write window withholds
/// its run the same way.
/// Specified in `services/procmgr/docs/ipc-interface.md` § Label 1:
/// `CREATE_PROCESS` (**argv and env**).
pub const CREATE_ARGV_ENV: u64 = 1 << 29;
/// Label flag (bit 30) for [`CREATE_PROCESS`] / [`CREATE_FROM_FILE`]:
/// create the child phys-class, so memmgr's grants to it keep
/// `RIGHTS_MEM_PHYS` and it can read physical addresses
/// (`CAP_INFO_MEMORY_PHYS_BASE`). Honoured only from
/// an un-badged creator (init, svcmgr) or a phys-class one; procmgr
/// refuses it from any other creator (`INVALID_ARGUMENT`). init sets it
/// for devmgr and devmgr for the IOMMU driver. Specified in
/// `services/procmgr/docs/ipc-interface.md` § Label 1: `CREATE_PROCESS`
/// (**physical-address flag**).
pub const CREATE_PHYS_ACCESS: u64 = 1 << 30;
/// Label flag (bit 31) for [`CREATE_PROCESS`] / [`CREATE_FROM_FILE`]: the
/// request carries a memory max for the child, in pages, in one data word
/// after the others: after the [`ArgvEnvHeader`] when [`CREATE_ARGV_ENV`]
/// is set, so at word 1 or 5 of either label. procmgr registers the child's memmgr budget node
/// with that max (`memmgr_labels::REGISTER_MAX`), which memmgr clamps to
/// what the creator's node and every ancestor have left; the create reply
/// carries the max the node took in `data[0]`. A request that sets the
/// flag without delivering the word is refused (`INVALID_ARGUMENT`).
/// Specified in `services/procmgr/docs/ipc-interface.md` § Label 1:
/// `CREATE_PROCESS` (**Memory max and reserve**).
pub const CREATE_MEMORY_MAX: u64 = 1 << 31;
/// Label flag (bit 32) for [`CREATE_PROCESS`] / [`CREATE_FROM_FILE`]:
/// make the child's memmgr budget node a system-reserve node
/// (`memmgr_labels::REGISTER_RESERVE`). Honoured only from a creator
/// whose own node is a reserve node, and never with [`CREATE_CHARGE_NODE`];
/// procmgr refuses it from any other creator, and with that flag
/// (`INVALID_ARGUMENT`). A child of an un-badged creator (init) not
/// charged to a node handle is a reserve node with or without it.
/// Specified in `services/procmgr/docs/ipc-interface.md` § Label 1:
/// `CREATE_PROCESS` (**Memory max and reserve**).
pub const CREATE_RESERVE: u64 = 1 << 32;
/// Label flag (bit 33) for [`CREATE_PROCESS`] / [`CREATE_FROM_FILE`]: the
/// create reply carries the child's node handle as its last cap but a
/// session creator ([`CREATE_SESSION_CREATOR`]), a SEND on
/// memmgr's endpoint naming the child's budget node
/// (`memmgr_labels::NODE_HANDLE`), through which the creator sets the
/// node's max, reads its usage, makes sub-nodes and registers its limit
/// event while the child runs. procmgr registers the child with
/// `memmgr_labels::REGISTER_NODE_HANDLE` and passes the handle on. The
/// handle names the child's node only, and is refused once the child is
/// gone. Specified in `services/procmgr/docs/ipc-interface.md` § Label 1:
/// `CREATE_PROCESS` (**Memory max and reserve**).
pub const CREATE_NODE_HANDLE: u64 = 1 << 33;
/// Label flag (bit 34) for [`CREATE_PROCESS`] / [`CREATE_FROM_FILE`]: the
/// request carries a node handle (`memmgr_labels::NODE_HANDLE`) as a
/// tail cap, directly before the argv/env cap or the [`CREATE_RESTORE`]
/// object handle and before the death-relay cap, and the child's
/// budget node is made under the node it names instead of under the
/// creator's, so every process created on one handle shares that node's
/// max. procmgr passes the handle to memmgr with
/// `memmgr_labels::REGISTER_CHARGE_NODE`, which refuses a cap that is no
/// live node handle. The child's node is outside the system reserve:
/// procmgr refuses [`CREATE_RESERVE`] with this flag (`INVALID_ARGUMENT`).
/// Specified in `services/procmgr/docs/ipc-interface.md`
/// § Label 1: `CREATE_PROCESS` (**Memory max and reserve**).
pub const CREATE_CHARGE_NODE: u64 = 1 << 34;
/// Label flag (bit 35) for [`CREATE_PROCESS`] / [`CREATE_FROM_FILE`]:
/// create the child contained. When a contained process ends, by an
/// exit, a fault or a destroy, procmgr destroys what is left of its
/// subtree instead of re-parenting its children to its parent, so no
/// process it started outlives it. Without the flag, the children of a
/// process that ends take its nearest live ancestor as their parent.
/// Specified in `services/procmgr/docs/ipc-interface.md` § Process Tree.
pub const CREATE_CONTAIN: u64 = 1 << 35;
/// Label flag (bit 36) for [`CREATE_PROCESS`] / [`CREATE_FROM_FILE`]:
/// load the child's image private. Without it, a demand-paged child
/// attaches the pages of its image that no relocation touches (its text and
/// read-only data) shared with the binary's other instances, from one
/// memmgr memory object, and only its writable segments are its own; with
/// it, every segment is loaded into frames of the child's own, as for a
/// pinned child, which shares nothing. On a [`SESSION_CREATOR`] it also
/// marks the child private-image, a tree attribute every process created
/// below it inherits: each create from a marked process is loaded private
/// whatever its label says. A key-holding service asks for it:
/// text it shares lets the other processes that map it observe, by cache
/// timing, which of its code runs. Specified
/// in `services/procmgr/docs/ipc-interface.md` § Label 1: `CREATE_PROCESS`
/// (**Private image**).
pub const CREATE_PRIVATE_IMAGE: u64 = 1 << 36;
/// Label flag (bit 37) for [`CREATE_PROCESS`] / [`CREATE_FROM_FILE`]:
/// restore the checkpoint whose memmgr object handle the request carries
/// as a tail cap, before the death relay, in the place an argv/env cap
/// takes (docs/checkpoint-restore.md § Restore creation). The object must
/// carry memmgr's checkpoint mark and be a checkpoint of the verified body;
/// otherwise the create is refused `NOT_RESTORABLE`. Refused
/// `INVALID_ARGUMENT` with [`CREATE_ARGV_ENV`], [`CREATE_PINNED`],
/// [`CREATE_PHYS_ACCESS`] or [`CREATE_DMA_HOLD`]. Specified in
/// `services/procmgr/docs/ipc-interface.md` § Label 1: `CREATE_PROCESS`
/// (**Restore**).
pub const CREATE_RESTORE: u64 = 1 << 37;
/// Label flag (bit 40) for [`CREATE_PROCESS`] / [`CREATE_FROM_FILE`]: the
/// child is a fatal service (docs/supervision.md § Fatal Services), which
/// procmgr records on its entry. The bound on the requests that wait on
/// servers their senders chose then keeps it a place that no other sender
/// takes, and gives its file creates and verified reads a longer deadline in
/// all than another sender's, 40 ms more for each page of the file and at most
/// 194 s, past which the request fails with `IO_ERROR` as another's does
/// (`process_table::client_waits::file_deadline`); each child it creates roots
/// a process tree of its own; and it may set [`CREATE_SESSION_CREATOR`]. Honoured only
/// from the un-badged creator; procmgr refuses it from any other
/// (`INVALID_ARGUMENT`). The standing is the child's alone: the child's own
/// children do not take it. init sets it on the fatal services it creates. Bits 38 and 39
/// stay reserved here, since [`CREATE_FROM_APP`] gives them its own flags,
/// and [`CREATE_FROM_APP`] refuses this bit ([`CREATE_APP_RESERVED_MASK`]),
/// so no bit means two things across the create labels. Specified in
/// `services/procmgr/docs/ipc-interface.md` § Label 1: `CREATE_PROCESS`
/// (**Fatal flag**).
pub const CREATE_FATAL: u64 = 1 << 40;
/// Label flag (bit 41) for [`CREATE_PROCESS`] / [`CREATE_FROM_FILE`]: the
/// create's reply carries, as its last cap, a [`SESSION_CREATOR`] SEND|GRANT
/// over the child with every right of [`SESSION_CREATOR_RIGHTS`]. Honoured
/// only from a fatal service or the un-badged creator; procmgr refuses it from
/// any other, and
/// with [`CREATE_DMA_HOLD`], whose reply would then carry more caps than a
/// message holds (`INVALID_ARGUMENT`). svcmgr sets it on the create of a
/// service whose recipe sets `session_creator = yes`. [`CREATE_FROM_APP`]
/// refuses this bit ([`CREATE_APP_RESERVED_MASK`]). Specified in
/// `services/procmgr/docs/ipc-interface.md` § Label 1: `CREATE_PROCESS`
/// (**Session-creator flag**).
pub const CREATE_SESSION_CREATOR: u64 = 1 << 41;
/// Label flag (bit 42) for [`CREATE_PROCESS`], [`CREATE_FROM_FILE`] and
/// [`CREATE_FROM_APP`]: the creator endpoint the create carries serves named
/// rounds (`ipc::bootstrap::pack_named`), and procmgr writes
/// `process_abi::CREATOR_ROUNDS_NAMED` into the child's
/// `ProcessInfo.creator_rounds` instead of `CREATOR_ROUNDS_OWN`. procmgr
/// refuses it (`INVALID_ARGUMENT`) on a create that carries no creator
/// endpoint, and with [`CREATE_RESTORE`], whose child resumes past the
/// startup that reads its rounds. Specified in
/// `services/procmgr/docs/ipc-interface.md` § Label 1: `CREATE_PROCESS`
/// (**Named-rounds flag**).
pub const CREATE_CREATOR_NAMED: u64 = 1 << 42;
/// Still-reserved bits of a create label: `38`, `39` and `[43..64]`. A
/// label with any of these set is refused, by procmgr's request gate for bits
/// 48 to 63 (`REQUEST_REFUSED`, an unknown label) and by procmgr for the
/// others (`INVALID_ARGUMENT`), so a future field addition is provably
/// additive: existing senders are known to send zeros.
pub const CREATE_RESERVED_MASK: u64 =
    !((1 << 38) - 1) & !CREATE_FATAL & !CREATE_SESSION_CREATOR & !CREATE_CREATOR_NAMED;

// One bit means one thing across the create labels: `CREATE_PROCESS` and
// `CREATE_FROM_FILE` refuse `CREATE_FROM_APP`'s own flags, and
// `CREATE_FROM_APP` refuses `CREATE_FATAL` and `CREATE_SESSION_CREATOR`.
const _: () = assert!(
    CREATE_RESERVED_MASK & (CREATE_APP_INTERPRETER | CREATE_APP_OWN_PROGRAM)
        == CREATE_APP_INTERPRETER | CREATE_APP_OWN_PROGRAM
);
const _: () = assert!(CREATE_APP_RESERVED_MASK & CREATE_FATAL == CREATE_FATAL);
const _: () = assert!(CREATE_RESERVED_MASK & CREATE_FATAL == 0);
const _: () = assert!(CREATE_APP_RESERVED_MASK & CREATE_SESSION_CREATOR == CREATE_SESSION_CREATOR);
const _: () = assert!(CREATE_RESERVED_MASK & CREATE_SESSION_CREATOR == 0);
const _: () = assert!(CREATE_RESERVED_MASK & CREATE_CREATOR_NAMED == 0);
const _: () = assert!(CREATE_APP_RESERVED_MASK & CREATE_CREATOR_NAMED == 0);
/// Data words an [`ArgvEnvHeader`] takes in a create request.
pub const ARGV_ENV_HEADER_WORDS: usize = 4;
/// The first data word of a create request after its fixed word 0, the
/// object's length (`CREATE_PROCESS`) or `file_size`
/// (`CREATE_FROM_FILE`): where the [`ArgvEnvHeader`], the memory max and
/// the name block start, in that order, each present or not.
pub const CREATE_FIRST_WORD: usize = 1;
/// Longest name, in bytes, a create request's name block carries: an
/// install path, the longest name in the canonical form an object is
/// signed under (`objsig::NAME_MAX`, which procmgr's
/// host tests pin this to; docs/signing.md § Signed Attributes). 32 data
/// words; with the length word and the words before it a request stays
/// under `MSG_DATA_WORDS_MAX`.
pub const CREATE_NAME_MAX: usize = 256;

/// The data word that holds the name block's length in a create request
/// labelled `label` ([`CREATE_PROCESS`] or [`CREATE_FROM_FILE`]): after
/// word 0 (the object's length or `file_size`), the [`ArgvEnvHeader`]
/// when [`CREATE_ARGV_ENV`] is set, and the memory max when
/// [`CREATE_MEMORY_MAX`] is set. The name's bytes follow from the next
/// word.
#[must_use]
pub const fn create_name_word(label: u64) -> usize
{
    let mut word = CREATE_FIRST_WORD;
    if label & CREATE_ARGV_ENV != 0
    {
        word = word.saturating_add(ARGV_ENV_HEADER_WORDS);
    }
    if label & CREATE_MEMORY_MAX != 0
    {
        word = word.saturating_add(1);
    }
    word
}

/// Append the name block for `name` to a create request labelled
/// `label` whose earlier words are already set
/// ([`create_name_word`]). `None` when `name` is empty or longer than
/// [`CREATE_NAME_MAX`], which procmgr would refuse.
#[must_use]
pub fn with_create_name(
    builder: crate::IpcMessageBuilder,
    label: u64,
    name: &[u8],
) -> Option<crate::IpcMessageBuilder>
{
    crate::with_name_block(builder, create_name_word(label), name, CREATE_NAME_MAX)
}

/// The name a create request `req` carries in its name block
/// ([`create_name_word`]): `None` when the request delivers no length
/// word, the length is zero or above [`CREATE_NAME_MAX`], or the words
/// delivered do not cover the name's bytes.
#[must_use]
pub fn create_name(req: &crate::IpcMessage) -> Option<&[u8]>
{
    crate::name_block(req, create_name_word(req.label), CREATE_NAME_MAX)
}

/// The byte lengths and string counts of a create request's argv and env
/// blobs, carried in [`ARGV_ENV_HEADER_WORDS`] data words when the label
/// sets [`CREATE_ARGV_ENV`]. Each field is a full `u64`: a count cannot
/// exceed its blob's byte length (every string ends in its NUL), and the
/// lengths are bounded by the cap that carries them, so no blob outgrows
/// the fields.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ArgvEnvHeader
{
    /// Byte length of the argv blob, at byte 0 of the cap.
    pub args_bytes: u64,
    /// NUL-terminated strings in the argv blob.
    pub args_count: u64,
    /// Byte length of the env blob, at byte `args_bytes` of the cap.
    pub env_bytes: u64,
    /// NUL-terminated `KEY=VALUE` strings in the env blob.
    pub env_count: u64,
}

impl ArgvEnvHeader
{
    /// The header's data words, in wire order.
    #[must_use]
    pub const fn to_words(self) -> [u64; ARGV_ENV_HEADER_WORDS]
    {
        [
            self.args_bytes,
            self.args_count,
            self.env_bytes,
            self.env_count,
        ]
    }

    /// The header the data words `words` carry, in wire order.
    #[must_use]
    pub const fn from_words(words: [u64; ARGV_ENV_HEADER_WORDS]) -> Self
    {
        Self {
            args_bytes: words[0],
            args_count: words[1],
            env_bytes: words[2],
            env_count: words[3],
        }
    }

    /// Both blobs' combined byte length, or `None` when the sum
    /// overflows a `u64`.
    #[must_use]
    pub const fn total_bytes(self) -> Option<u64>
    {
        self.args_bytes.checked_add(self.env_bytes)
    }
}

/// Pack the scheduling fields of a [`CREATE_PROCESS`] /
/// [`CREATE_FROM_FILE`] label. `0` in either field means
/// "unspecified" (procmgr applies its defaults; see
/// [`CREATE_PRIORITY_SHIFT`] / [`CREATE_BAND_MAX_SHIFT`]).
#[must_use]
pub const fn create_sched_bits(priority: u8, band_max: u8) -> u64
{
    (((priority as u64) & CREATE_SCHED_FIELD_MASK) << CREATE_PRIORITY_SHIFT)
        | (((band_max as u64) & CREATE_SCHED_FIELD_MASK) << CREATE_BAND_MAX_SHIFT)
}

/// Release the held memory reclaim of a child created with
/// [`CREATE_DMA_HOLD`], sent on the child's release token (the create
/// reply's third cap, a badge of kind [`RELEASE_TOKEN`]) once the
/// child is stopped for good, which the reply to its destroy says. procmgr
/// sends memmgr `PROCESS_DIED` for it once the child is torn down, which the
/// reply does not wait for.
/// Served on no badge of another kind (the process handle, or the child's own
/// procmgr cap). Replies `SUCCESS`, or `INVALID_BADGE` when procmgr holds no
/// reclaim for the token (the child is not stopped, was never held, or was
/// released already). Specified in `services/procmgr/docs/ipc-interface.md` § Label 3:
/// `RELEASE_HOLD`.
pub const RELEASE_HOLD: u64 = 3;

/// Kind of a release token on procmgr's main endpoint, kind 2 with no
/// rights: the SEND the create reply of a [`CREATE_DMA_HOLD`] child carries
/// as its third cap, whose identity is the child's process badge. procmgr
/// serves [`RELEASE_HOLD`] only on a badge of this kind, so only the
/// creator can release the hold, and no other label on it. Specified in
/// `services/procmgr/docs/ipc-interface.md` § Label 3: `RELEASE_HOLD`.
pub const RELEASE_TOKEN: Kind = Kind::new::<2>();

/// Destroy a process together with every process below it, sent on its
/// badged `process_handle`: once the destroy begins, procmgr refuses a
/// create from any process of that subtree. Replies `SUCCESS` once no thread
/// of the named process runs, also when the process was gone already. The
/// processes below it are marked by then and stopped soon after. procmgr
/// tears each process of the subtree down later, after those below it: it
/// deletes the process's kernel objects, sends memmgr `PROCESS_DIED` for it
/// unless [`CREATE_DMA_HOLD`] holds the reclaim back, and posts its end to
/// its death relay, its end queue and its observers. A caller that needs the
/// subtree's memory or capabilities back binds an observer ([`OBSERVE`])
/// before the destroy and waits for its post. A process that has already
/// ended and that procmgr has not reaped yet is marked as its reap marks it
/// instead, its children re-parented as at its reap. A child whose create
/// procmgr has not answered yet is left to that create, which is refused and
/// tears the child down.
/// On a handle that names a job (its identity the badge of a live job's first
/// process), it destroys every process of the job, as [`DESTROY_JOB`] does.
/// Specified in `services/procmgr/docs/ipc-interface.md` § Label 8:
/// `DESTROY_PROCESS` and § Jobs.
pub const DESTROY_PROCESS: u64 = 8;
/// Query a process's state. Caller identifies the target via the badged
/// `process_handle` (delivered by `ipc_recv` on procmgr's side). Reply
/// carries one data word encoding the state (see
/// [`procmgr_process_state`]) and a second word carrying the exit reason
/// if known (zero for still-alive processes). Intended for monitoring
/// tools and `std::process::Child::try_wait`-style probes that want to
/// peek without blocking on a death event.
pub const QUERY_PROCESS: u64 = 9;
/// Bind the caller's event queue as a terminal-end death observer on
/// a child's address space, sent on the child's badged
/// `process_handle` only: `caps[0]` a `POST` cap on the queue,
/// `data[0]` the correlator the post carries. The first terminal end (a
/// fault or an exit) of any of the child's threads then posts
/// `(exit reason, correlator)` to the queue, once; a child that has already
/// ended posts its retained reason at once. procmgr keeps the address space's `Control` right
/// and deletes its copy of the cap whatever the outcome. Replies `SUCCESS`;
/// `INVALID_BADGE` when the handle names no live process; `INVALID_ARGUMENT`
/// for a cap that is no queue cap with `POST`; `OUT_OF_MEMORY` when the queue
/// has no free observer node. Specified in
/// `services/procmgr/docs/ipc-interface.md` § Label 25:
/// `BIND_DEATH_OBSERVER`.
pub const BIND_DEATH_OBSERVER: u64 = 25;
/// List the children of a process, sent on its badged `process_handle`, or on
/// a launcher handle carrying [`LAUNCHER_RIGHT_LIST_CHILDREN`], one page per
/// call: the processes whose parent it is, by creation or by re-parenting,
/// without those a destroy has begun on. `data[0]` is 0 to start the walk or
/// 1 to resume after the badge in `data[1]`, as for [`LIST_PROCESSES`]. The
/// reply carries the page's count in `data[0]`, then per child, in ascending
/// badge order, [`LIST_CHILDREN_WORDS_PER_ENTRY`] words: its badge, its name
/// as [`LIST_PROCESSES`] lists it, and the pages charged to its memmgr budget
/// node and every node below it ([`pack_child_entry`]), `0` for a child
/// memmgr no longer knows; at most [`LIST_CHILDREN_PAGE`] entries, and a page
/// shorter than that ends the walk. `INVALID_BADGE` when the handle names no
/// live process; `INVALID_ARGUMENT` for a `data[0]` other than 0 or 1.
/// Specified in `services/procmgr/docs/ipc-interface.md` § Label 27:
/// `LIST_CHILDREN`.
pub const LIST_CHILDREN: u64 = 27;
/// Data words one [`LIST_CHILDREN`] entry takes: a [`LIST_PROCESSES`]
/// entry, then the subtree's pages.
pub const LIST_CHILDREN_WORDS_PER_ENTRY: usize = LIST_PROCESSES_WORDS_PER_ENTRY + 1;
/// Entries one [`LIST_CHILDREN`] reply carries at most: as many as fit the
/// data words after the count.
pub const LIST_CHILDREN_PAGE: usize =
    (super::MSG_DATA_WORDS_MAX - 1) / LIST_CHILDREN_WORDS_PER_ENTRY;
/// Destroy one child of a process, named by its badge in `data[0]`,
/// together with every process below it, as [`DESTROY_PROCESS`] destroys
/// a process; sent on the parent's badged `process_handle`, or on its
/// launcher handle carrying [`LAUNCHER_RIGHT_DESTROY_CHILD`]. The handle is
/// the authority: its holder may destroy the parent with everything below it,
/// and the badge only names one of its children. Replies `SUCCESS` once no
/// thread of the child runs, as [`DESTROY_PROCESS`] does; `INVALID_BADGE` when
/// `data[0]` names no live child of the process, or one a destroy has marked,
/// which is stopped too by then.
/// Specified in `services/procmgr/docs/ipc-interface.md` § Label 28:
/// `DESTROY_CHILD`.
pub const DESTROY_CHILD: u64 = 28;
/// Register an end queue on the sender itself, sent on its own procmgr cap
/// alone (its process badge names it): `caps[0]` a `POST` cap on an
/// `EventQueue` (not checked: a post to any other cap fails), `data[0]` the
/// correlator. procmgr posts the process's end to the queue once, as the
/// entry `(reason, correlator)` a death observer receives: the fault class,
/// the exit reason, or the reason a destroy tore it down with, whoever ended
/// it. Replies `SUCCESS`; `INVALID_ARGUMENT` for a null `caps[0]`;
/// `INVALID_BADGE` when the badge names no live process; `END_QUEUE_PRESENT`
/// when the process registered one before, so no process replaces the queue
/// another holder watches its end through. The queue of a refused request is
/// deleted. Specified in
/// `services/procmgr/docs/ipc-interface.md` § Label 29: `REGISTER_END_QUEUE`.
pub const REGISTER_END_QUEUE: u64 = 29;
/// Install one direction's shmem-backed stdio pipe on a child
/// created via [`CREATE_PROCESS`] / [`CREATE_FROM_FILE`] but not yet
/// started.
///
/// Called on the badged `process_handle`, with the direction in
/// `data[0]` ([`PIPE_DIR_STDIN`] / [`PIPE_DIR_STDOUT`] /
/// [`PIPE_DIR_STDERR`]). Specified, with its caps, ordering, and replies,
/// in `services/procmgr/docs/ipc-interface.md` § Label 11:
/// `CONFIGURE_PIPE`.
///
/// Spawners call this 0–3 times depending on which directions are
/// piped. The 3 caps × 3 directions = 9 caps total exceeds
/// `MSG_CAP_SLOTS_MAX = 4`, so per-direction is the minimal-call
/// shape — non-piped directions cost zero IPC round trips.
pub const CONFIGURE_PIPE: u64 = 11;

/// Direction selector for [`CONFIGURE_PIPE`] — child stdin (parent
/// is the writer, child is the reader).
pub const PIPE_DIR_STDIN: u64 = 0;
/// Direction selector for [`CONFIGURE_PIPE`] — child stdout (child
/// is the writer, parent is the reader).
pub const PIPE_DIR_STDOUT: u64 = 1;
/// Direction selector for [`CONFIGURE_PIPE`] — child stderr (child
/// is the writer, parent is the reader).
pub const PIPE_DIR_STDERR: u64 = 2;

/// Install the namespace caps delivered to a suspended child via
/// `ProcessInfo.system_root_cap` and `ProcessInfo.current_dir_cap`.
///
/// Procmgr holds no namespace cap of its own. Without this call,
/// both child slots stay zero — `std::os::seraph::root_dir_cap()`
/// reads zero, `std::fs` absolute paths return `Unsupported`,
/// `current_dir_cap()` reads zero, and relative paths return
/// `Unsupported`. The spawner is the cap-distribution authority;
/// this IPC is the only path that installs namespace caps on the
/// child.
///
/// Request: caller invokes on the badged `process_handle` returned
/// by [`CREATE_PROCESS`] or [`CREATE_FROM_FILE`]; procmgr uses
/// `recv.badge` to find the entry. Wire format:
/// * `caps[0]` — root cap to deliver to the child (mandatory).
/// * `caps[1]` — cwd cap to deliver to the child (optional). When
///   absent the child's `current_dir_cap` slot stays zero.
///
/// The call moves the caps out of the caller's `CSpace`, and procmgr
/// consumes them on success and on failure, so a caller that keeps its
/// own `root_dir_cap()` or `current_dir_cap()` derives a copy and sends
/// that (the parent-inherit default); one that gives its child less walks
/// to a sub-tree and sends the cap the walk returned. procmgr does not
/// validate cap shape: any badged SEND on a namespace endpoint is
/// accepted.
///
/// procmgr keeps the caps in per-process state and copies each into the
/// child's `CSpace` at `START_PROCESS`.
///
/// Ordering: valid only between create and `START_PROCESS`.
/// Replies `ALREADY_STARTED` if the target is running.
/// `INVALID_BADGE` if the `process_handle` is unknown.
/// `INVALID_ARGUMENT` for a null `caps[0]`.
/// Idempotent before start; later calls overwrite the previous
/// caps (the prior caps are `cap_delete`'d procmgr-side).
pub const CONFIGURE_NAMESPACE: u64 = 12;

/// Install a creator endpoint on a created, not yet started child, sent on
/// its `process_handle`: `caps[0]` an endpoint capability with the `SEND`
/// right, and `data[0]` the rounds protocol the creator serves on it,
/// `process_abi::CREATOR_ROUNDS_OWN` or `CREATOR_ROUNDS_NAMED`. procmgr
/// copies the cap into the child's `CSpace` with the rights it carries and
/// writes `ProcessInfo.creator_endpoint_cap` and `creator_rounds`. The
/// create's cap[1] and this request are the two ways to give a child a
/// creator endpoint, and they exclude each other: a creator whose create has
/// no room for cap[1] sends this request instead. Replies `SUCCESS`;
/// `INVALID_BADGE` when the handle names no live process; `ALREADY_STARTED`
/// once the child runs; `INVALID_ARGUMENT` for a `caps[0]` that is
/// not an endpoint SEND, an unknown protocol, `CREATOR_ROUNDS_NAMED` on a
/// restored child ([`CREATE_RESTORE`]), which resumes past the startup that
/// reads its rounds, or a child that holds a creator endpoint; `OUT_OF_MEMORY`
/// when the copy fails. procmgr deletes every cap the request carried.
/// Specified in `services/procmgr/docs/ipc-interface.md` § Label 37:
/// `CONFIGURE_CREATOR`.
pub const CONFIGURE_CREATOR: u64 = 37;

/// Register a death-notification `EventQueue` cap (`caps[0]`, POST
/// right) with procmgr, which posts to it the death entry
/// `(exit_reason, process badge)` of every process it tears down, so the
/// queue needs no death-observer nodes. Real-logd uses it to evict the
/// slot of a dead sender. Specified, with its replies, in
/// `services/procmgr/docs/ipc-interface.md` § `REGISTER_DEATH_EQ` —
/// install logd's death queue.
pub const REGISTER_DEATH_EQ: u64 = 14;

/// Right of a client badge on procmgr's main endpoint, right 0 of kind 0,
/// that authorises `REGISTER_DEATH_EQ`, [`QUERY_LIVE_PROCESSES`] and
/// [`QUERY_SENDER_IDENTITY`]; a badge without it is refused. svcmgr mints it
/// over identity 0 for logd. Who holds it is in
/// `services/procmgr/docs/ipc-interface.md` § `REGISTER_DEATH_EQ` — install
/// logd's death queue.
pub const DEATH_EQ_AUTHORITY: Rights = Rights::bit::<0>();

/// List the badges of the live processes procmgr tracks, one page per
/// call, for real-logd's death-queue resync; callers whose badge is no
/// client badge carrying [`DEATH_EQ_AUTHORITY`] are refused. `data[0]` is 0 to start the walk
/// or 1 to resume after the badge in `data[1]`. The reply carries the
/// page's count in `data[0]` and the badges, in ascending order, in
/// `data[1..=count]`, at most [`LIVE_PROCESSES_PAGE`]; a page shorter
/// than that ends the walk. Specified in
/// `services/procmgr/docs/ipc-interface.md` § `QUERY_LIVE_PROCESSES`.
pub const QUERY_LIVE_PROCESSES: u64 = 18;

/// Badges one [`QUERY_LIVE_PROCESSES`] reply carries at most: every data
/// word after the count.
pub const LIVE_PROCESSES_PAGE: usize = super::MSG_DATA_WORDS_MAX - 1;

/// Register the caller as the crash service: the receiver of procmgr's
/// crash endpoint, which procmgr binds the exception class of every
/// process it creates to, badged with its process badge, until the
/// process sends [`DECLARE_NO_DEBUG`]. Served only on a badge carrying
/// [`DEBUG_AUTHORITY`]. Caps: `[service]`, a copy of the service's own cap on
/// procmgr's endpoint, whose badge names its process; procmgr takes the
/// receive side back when that process ends. Replies `SUCCESS` with one cap,
/// `RECV` on the crash endpoint; `INVALID_ARGUMENT` for a cap that is not on
/// procmgr's endpoint, or with no crash endpoint; `INVALID_BADGE` when it
/// names no live process; `CRASH_SERVICE_PRESENT` while a registered service
/// lives, another registration is being made, or the last service's
/// capabilities are not released yet; `OUT_OF_MEMORY` when a cap cannot be
/// derived. Specified in `services/procmgr/docs/ipc-interface.md`
/// § `REGISTER_CRASH_SERVICE`.
pub const REGISTER_CRASH_SERVICE: u64 = 19;

/// Attach to a process: the Thread caps procmgr holds for it, each with
/// `OBSERVE`, `CONTROL`, and `UPCALL`, and where its image lies. Served only
/// on a badge carrying [`DEBUG_AUTHORITY`]. `data[0]` names the target: its
/// process badge, or the badge a fault message on the crash endpoint carries
/// for one of its threads; `data[1]` is the index of the first thread to
/// return. `caps[0]`, when sent, is a Thread cap of the caller's own main
/// thread, of any rights (procmgr only reads the thread's state): procmgr
/// keeps it as the target's debugger, and once that thread has exited it
/// restores the target's crash bindings as [`DETACH_PROCESS`] does, so a
/// debugger that dies attached leaves no thread bound to its dead endpoint.
/// Replies `SUCCESS` with `data[0]` the number of live threads procmgr holds
/// for the target (its main thread, then each registered one,
/// [`REGISTER_THREAD`]), `data[1]` its load bias, `data[2]`/`data[3]` the
/// start and end of its biased text, `data[4]` the address of its
/// `ProcessInfo` page, `data[`[`ATTACH_WORD_PROCESS_BADGE`]`]` the target's
/// process badge, `data[`[`ATTACH_WORD_NAMED_THREAD`]`]` the index of the
/// thread the request's badge names, and `data[`[`ATTACH_WORD_FLAGS`]`]` the
/// target's declarations and placement ([`ATTACH_FLAG_NO_CORE`],
/// [`ATTACH_FLAG_RESERVE`]), and with the caps of threads `data[1]..` of the
/// request, at most [`ATTACH_THREADS_PAGE`]; `INVALID_BADGE` when no live
/// process carries the badge (memmgr and procmgr, which procmgr did not
/// create, among them), or its create is not answered yet; `NOT_ATTACHABLE` when the target sent
/// [`DECLARE_NO_DEBUG`]; `SPACE_HELD` for a request with a watch while a dump
/// holds the target ([`HOLD_FAULTED`]). Specified in
/// `services/procmgr/docs/ipc-interface.md` § `ATTACH_PROCESS`.
pub const ATTACH_PROCESS: u64 = 20;

/// [`ATTACH_PROCESS`] reply word: the target's process badge, the
/// request's `data[0]` when that named the process itself.
pub const ATTACH_WORD_PROCESS_BADGE: usize = 5;

/// [`ATTACH_PROCESS`] reply word: the index, in the reply's thread list,
/// of the thread the request's `data[0]` names: `0`, the main thread, for
/// a process badge; the registered thread a crash badge was bound to; or
/// [`ATTACH_NO_THREAD`] when that thread is no longer listed.
pub const ATTACH_WORD_NAMED_THREAD: usize = 6;

/// [`ATTACH_WORD_NAMED_THREAD`] value: the named thread is not listed.
pub const ATTACH_NO_THREAD: u64 = u64::MAX;

/// [`ATTACH_PROCESS`] reply word: the target's declarations and
/// placement, a set of `ATTACH_FLAG_*` bits.
pub const ATTACH_WORD_FLAGS: usize = 7;

/// [`ATTACH_WORD_FLAGS`] bit: the target sent [`DECLARE_NO_CORE`].
pub const ATTACH_FLAG_NO_CORE: u64 = 1;

/// [`ATTACH_WORD_FLAGS`] bit: the target's memmgr budget node is a
/// system-reserve node ([`CREATE_RESERVE`]), so its charges may take the
/// free pages memmgr keeps in reserve.
pub const ATTACH_FLAG_RESERVE: u64 = 1 << 1;

/// Mint a process's crash reporter: a SEND on the process's log source, the
/// master log endpoint or its session's log endpoint (`TREE_LOG_SOURCE`),
/// badged `crate::log_labels::CRASH_REPORT` over the process's badge's
/// identity (`crate::log_labels::crash_report_badge`), on which a holder of
/// the debug authority writes the process's crash report under the process's
/// own origin, in a slot logd keeps apart from the process's. Sent on a
/// client badge carrying [`DEBUG_AUTHORITY`], `data[0]` naming the target as
/// [`ATTACH_PROCESS`]'s does: its process badge, or the badge a fault message
/// on the crash endpoint carries for one of its threads; no cap. A process
/// that sent [`DECLARE_NO_DEBUG`] is served too: the SEND writes only into
/// the process's own origin and reads nothing of the process. Replies
/// `SUCCESS` with `caps[0]` the SEND; `INVALID_BADGE` when no live process
/// carries the badge (memmgr and procmgr among them); `OUT_OF_MEMORY` when
/// the SEND cannot be derived, as when the session's end revoked the
/// process's source. Specified in `services/procmgr/docs/ipc-interface.md` §
/// Label 63: `CRASH_REPORTER`.
pub const CRASH_REPORTER: u64 = 63;

/// Hold the address space of a process one of whose threads is held at a
/// fault, for its core dump: from the reply on no thread of it executes a
/// user instruction, and each reads (`SYS_THREAD_READ_REGS`), whatever the
/// fault's handler then replies (docs/process-lifecycle.md § Stop, Capture and
/// Dump Holds). Sent on a client badge carrying [`DEBUG_AUTHORITY`], `data[0]`
/// naming the faulted thread as [`ATTACH_PROCESS`]'s target does: a process
/// badge for the process's main thread, or a thread's crash badge. `caps[0]`
/// is the dumper's own Thread cap with `OBSERVE`, its **watch**. There is no
/// release request: the hold stands until the process is torn down, except in
/// two cases, in which procmgr ends it and the process runs again. In one the
/// watched thread is destroyed while the named thread's fault still stands;
/// the named thread then runs on once that fault is answered. In the other the
/// named thread is gone while the held space has not ended: a registered
/// thread that runs in another process's space, whose declined fault ended
/// that process.
///
/// Replies `SUCCESS` once the space is held. `INVALID_BADGE` and
/// `NOT_ATTACHABLE` as for [`ATTACH_PROCESS`]; `INVALID_ARGUMENT` when the
/// named thread is held at no fault, a debugger is attached to the process, or
/// `caps[0]` is no Thread cap; `SPACE_HELD` when a dump holds the process
/// already, a hold procmgr did not take does, or the hold was interrupted;
/// `OUT_OF_MEMORY` when procmgr's `CSpace` refused the copy of the space's cap
/// the hold names. The watch of a refused request is deleted.
/// Specified in `services/procmgr/docs/ipc-interface.md` § Label 64:
/// `HOLD_FAULTED`.
pub const HOLD_FAULTED: u64 = 64;

/// The caller declares itself on the core path, the processes a core dump
/// waits on, on its own procmgr cap (its process badge names it): procmgr
/// marks it, and every [`ATTACH_PROCESS`] reply for it from then on
/// carries [`ATTACH_FLAG_NO_CORE`], so the crash service writes no core of
/// it, a dump that would wait on the process it describes. Sent at startup
/// by vfsd, each filesystem driver, each block driver, blockd, devmgr and
/// each IOMMU driver, through which a core is written, and by the log sink,
/// which the dump's outcome line and every process's log output wait on
/// while the dump holds its threads. No data, no caps. Replies `SUCCESS`,
/// `UNAUTHORIZED` from a process of a tree marked no-opt-out
/// ([`TREE_NO_OPT_OUT`]), or `INVALID_BADGE` when the badge names no live
/// process. Specified in `services/procmgr/docs/ipc-interface.md` §
/// `DECLARE_NO_CORE`.
pub const DECLARE_NO_CORE: u64 = 26;

/// Kind of a debugger's binding on procmgr's crash endpoint, kind 2 with no
/// rights, its identity the debugger's own: a debugger that binds a thread
/// [`ATTACH_PROCESS`] listed, on its exception or upcall class, binds it
/// under a badge of this kind. procmgr tells a debugger's binding by its
/// kind alone: it binds such a thread back to the crash endpoint when it
/// registers ([`REGISTER_THREAD`]) while no debugger is watched, when its
/// registration is refused at [`REGISTERED_THREADS_MAX`], for procmgr's
/// heap, or for a page of its process's account (under the process badge), and
/// on [`DETACH_PROCESS`];
/// it unbinds it on [`DECLARE_NO_DEBUG`], and when its registration is
/// refused because its process sent that declaration. Specified
/// in `services/procmgr/docs/ipc-interface.md` § `ATTACH_PROCESS`.
pub const DEBUGGER_BINDING: Kind = Kind::new::<2>();

/// Kind of a thread's crash binding on procmgr's crash endpoint, kind 1 with
/// no rights: procmgr binds a registered thread ([`REGISTER_THREAD`]) under
/// a badge of this kind over a count, so the badge of a fault message names
/// the faulting thread. A process's own binding, its main thread's, is its
/// process badge, of kind 0. Specified in
/// `services/procmgr/docs/ipc-interface.md` § `REGISTER_THREAD`.
pub const THREAD_CRASH_BINDING: Kind = Kind::new::<1>();

/// Register the calling thread with procmgr, so [`ATTACH_PROCESS`]
/// returns it. Sent on the sender's own procmgr cap (its process badge
/// names the process) by each thread the runtime spawns, before it runs
/// its code. Caps: `[thread]`, a Thread cap of the sending thread with
/// `OBSERVE`, `CONTROL`, and `UPCALL`, which procmgr keeps until the
/// thread exits, its cap is revoked, or the process is torn down, and, when an
/// attach listed the thread, until the copies made of its cap have ended. procmgr
/// binds the thread's exception class to the crash endpoint under a
/// badge of the thread's own when the thread's binding is the process's,
/// or a debugger's ([`DEBUGGER_BINDING`]) while the process has no
/// debugger watched ([`ATTACH_PROCESS`] `caps[0]`). Replies `SUCCESS`;
/// `INVALID_BADGE` when the badge names no live process; `NOT_ATTACHABLE`
/// when the process sent [`DECLARE_NO_DEBUG`], after unbinding the thread as
/// the declaration does when the cap carries the rights above;
/// `INVALID_ARGUMENT` for a `caps[0]` that is no Thread cap carrying those
/// rights;
/// `THREAD_LIMIT` at [`REGISTERED_THREADS_MAX`]; `OUT_OF_MEMORY` when the
/// heap cannot hold the entry; `LIMIT` when the entry needs a page of the
/// process's account ([`REGISTERED_THREADS_FREE`],
/// [`REGISTERED_THREADS_PER_PAGE`]) that the max of its budget node or of an
/// ancestor refuses, and `OUT_OF_MEMORY` when memmgr refuses it otherwise. At
/// those refusals a debugger's binding on the thread is bound back to the crash
/// endpoint under the process badge, whether or not a debugger is watched. A
/// refused request's cap is deleted.
/// Specified in `services/procmgr/docs/ipc-interface.md` § `REGISTER_THREAD`.
pub const REGISTER_THREAD: u64 = 22;

/// Registered threads procmgr holds for one process at most
/// ([`REGISTER_THREAD`]): above one thread per default stack the Sv39
/// arena zone holds (about 16 000). Past it a thread runs unregistered,
/// so no spawn fails for it; it bounds the `CSpace` slots and heap one
/// process can make procmgr hold.
pub const REGISTERED_THREADS_MAX: usize = 16384;

/// Registered threads procmgr holds for a process at no charge
/// ([`REGISTER_THREAD`]), about 1.5 KiB of procmgr's own memory: more than any
/// program of the system runs but one that sizes its threads to its load. It
/// bounds no thread: past it the process pays.
pub const REGISTERED_THREADS_FREE: usize = 16;

/// Registered threads past [`REGISTERED_THREADS_FREE`] that each page procmgr
/// takes on the process's account covers ([`REGISTER_THREAD`]): 128 bytes a
/// thread, no less than what procmgr holds for one, its `CSpace` slot
/// (72 bytes), its entry with the vector's growth (at most 48), and its share
/// of the page capability's own slot and entry (3).
pub const REGISTERED_THREADS_PER_PAGE: usize = 32;

/// The caller declares itself undebuggable, on its own procmgr cap (its
/// process badge names it): procmgr first has memmgr mark it no-lend
/// (`crate::memmgr_labels::MARK_NO_LEND`), so none of its chunks is lent to
/// a committed draw, then revokes the copies [`ATTACH_PROCESS`] gave a
/// debugger of the caps of the threads it registered ([`REGISTER_THREAD`]),
/// and unbinds the exception class of its main thread and of each of those
/// wherever procmgr or a debugger ([`DEBUGGER_BINDING`]) bound it, and
/// the upcall class wherever a debugger bound it, releases the registered
/// threads, drops the debugger it watched for the process, and refuses
/// [`ATTACH_PROCESS`] and [`REGISTER_THREAD`] on it from then on, so no
/// [`DEBUG_AUTHORITY`] holder stops it. Sent, before
/// it spawns a thread, by each process a stop of which would deadlock a
/// debug-authority holder: the debug port's driver and every
/// debug-authority holder. No
/// data, no caps. Replies `SUCCESS`; `UNAUTHORIZED` from a process of a tree
/// marked no-opt-out ([`TREE_NO_OPT_OUT`]); `INVALID_BADGE` when the badge
/// names no live process, or one memmgr holds no record of; or
/// `OUT_OF_MEMORY` when the call to memmgr failed. Either failure declares
/// nothing: the caller stays debuggable. [`DECLARE_MORE`] is no failure: the
/// process is declared, and the caller asks again (`crate::declare_no_debug`
/// does). Specified in
/// `services/procmgr/docs/ipc-interface.md` § `DECLARE_NO_DEBUG`.
pub const DECLARE_NO_DEBUG: u64 = 21;

/// [`DECLARE_NO_DEBUG`]'s reply while a debugger may still hold the cap of a
/// thread the process registered: procmgr refuses an attach from then on, and
/// the next request goes on with the revokes. Past every code of
/// `crate::procmgr_errors`, since it refuses nothing.
pub const DECLARE_MORE: u64 = 1 << 32;

/// Kind of a process handle on procmgr's main endpoint, kind 1 with no
/// rights: the SEND a create reply carries as its first cap, whose identity
/// is the child's process badge. procmgr serves a label on it under that
/// identity, so the handle names the child as the child's own cap does, and
/// serves on it no label that names its sender ([`DECLARE_NO_DEBUG`],
/// [`DECLARE_NO_CORE`], [`REGISTER_THREAD`] among them): only the child's own
/// procmgr cap, its process badge of kind 0, sends those. Specified in
/// `services/procmgr/docs/ipc-interface.md` § Messages.
pub const PROCESS_HANDLE: Kind = Kind::new::<1>();

/// Kind of a launcher handle on procmgr's main endpoint, kind 3: the SEND a
/// [`CREATE_FROM_APP`] reply carries as its first cap, with every right of
/// [`LAUNCHER_RIGHTS`], whose identity is the child's process badge, and the
/// SEND a [`NARROW`] reply carries, with the rights asked for. Each label it
/// is served ([`TABLE`]) needs the right of its row, and it is served no
/// label that reaches the process's namespace, its memory or its debugging
/// ([`CONFIGURE_NAMESPACE`], [`CHECKPOINT`], the [`DEBUG_AUTHORITY`] labels).
/// Specified in `services/procmgr/docs/ipc-interface.md` § Launcher handle.
pub const LAUNCHER_HANDLE: Kind = Kind::new::<3>();

/// Right of a launcher handle, right 0: [`START_PROCESS`].
pub const LAUNCHER_RIGHT_START: Rights = Rights::bit::<0>();
/// Right of a launcher handle, right 1: [`DESTROY_PROCESS`].
pub const LAUNCHER_RIGHT_DESTROY: Rights = Rights::bit::<1>();
/// Right of a launcher handle, right 2: [`QUERY_PROCESS`] and
/// [`QUERY_IDENTITY`].
pub const LAUNCHER_RIGHT_QUERY: Rights = Rights::bit::<2>();
/// Right of a launcher handle, right 3: [`CONFIGURE_PIPE`], before the start.
pub const LAUNCHER_RIGHT_CONFIGURE_PIPE: Rights = Rights::bit::<3>();
/// Right of a launcher handle, right 4: [`OBSERVE`].
pub const LAUNCHER_RIGHT_OBSERVE: Rights = Rights::bit::<4>();
/// Right of a launcher handle, right 5: [`LIST_CHILDREN`].
pub const LAUNCHER_RIGHT_LIST_CHILDREN: Rights = Rights::bit::<5>();
/// Right of a launcher handle, right 6: [`DESTROY_CHILD`].
pub const LAUNCHER_RIGHT_DESTROY_CHILD: Rights = Rights::bit::<6>();
/// Right of a launcher handle, right 7: [`STOP`].
pub const LAUNCHER_RIGHT_STOP: Rights = Rights::bit::<7>();
/// Right of a launcher handle, right 8: [`CONTINUE`].
pub const LAUNCHER_RIGHT_CONTINUE: Rights = Rights::bit::<8>();
/// Right of a launcher handle, right 9: [`INTERRUPT`].
pub const LAUNCHER_RIGHT_INTERRUPT: Rights = Rights::bit::<9>();
/// Right of a launcher handle, right 10: [`NARROW`].
pub const LAUNCHER_RIGHT_NARROW: Rights = Rights::bit::<10>();

/// Every right a launcher handle may carry, the rights of the handle a
/// [`CREATE_FROM_APP`] reply carries (docs/capability-model.md § Kind and
/// rights pattern).
pub const LAUNCHER_RIGHTS: Rights = LAUNCHER_RIGHT_START
    .union(LAUNCHER_RIGHT_DESTROY)
    .union(LAUNCHER_RIGHT_QUERY)
    .union(LAUNCHER_RIGHT_CONFIGURE_PIPE)
    .union(LAUNCHER_RIGHT_OBSERVE)
    .union(LAUNCHER_RIGHT_LIST_CHILDREN)
    .union(LAUNCHER_RIGHT_DESTROY_CHILD)
    .union(LAUNCHER_RIGHT_STOP)
    .union(LAUNCHER_RIGHT_CONTINUE)
    .union(LAUNCHER_RIGHT_INTERRUPT)
    .union(LAUNCHER_RIGHT_NARROW);

/// Kind of a job-control handle on procmgr's main endpoint, kind 4: the SEND
/// a [`NARROW`] reply carries when asked for this kind, with rights of
/// [`JOB_CONTROL_RIGHTS`], whose identity is the process badge of the
/// launcher it was narrowed from. procmgr's request gate checks every request
/// on a badge of this kind against [`TABLE`]: it is served [`STOP`],
/// [`CONTINUE`], [`INTERRUPT`] and [`OBSERVE`], each needing the right of
/// its name, and no other label. Specified in `services/procmgr/docs/ipc-interface.md`
/// § Job-control handle.
pub const JOB_CONTROL_HANDLE: Kind = Kind::new::<4>();

/// Right of a job-control handle, right 0: [`STOP`].
pub const JOB_RIGHT_STOP: Rights = Rights::bit::<0>();
/// Right of a job-control handle, right 1: [`CONTINUE`].
pub const JOB_RIGHT_CONTINUE: Rights = Rights::bit::<1>();
/// Right of a job-control handle, right 2: [`INTERRUPT`].
pub const JOB_RIGHT_INTERRUPT: Rights = Rights::bit::<2>();
/// Right of a job-control handle, right 3: [`OBSERVE`].
pub const JOB_RIGHT_OBSERVE: Rights = Rights::bit::<3>();

/// Every right a job-control handle may carry
/// (docs/capability-model.md § Kind and rights pattern).
pub const JOB_CONTROL_RIGHTS: Rights = JOB_RIGHT_STOP
    .union(JOB_RIGHT_CONTINUE)
    .union(JOB_RIGHT_INTERRUPT)
    .union(JOB_RIGHT_OBSERVE);

/// Kind of a view installer on procmgr's main endpoint, kind 5, with no rights:
/// the SEND|GRANT, with the Identify right, a [`MINT_VIEW_INSTALLER`] reply
/// carries, whose identity is the process badge of the root it was minted over.
/// procmgr's request gate checks every request on a badge of this kind against
/// [`TABLE`]: it is served [`INSTALL_VIEW`] for every process
/// [`CREATE_FROM_APP`] or [`CREATE_UNSEALED`] made whose parent chain reaches
/// the root, the root included, and no other label. Specified in
/// `services/procmgr/docs/ipc-interface.md` § Label 49: `MINT_VIEW_INSTALLER`.
pub const VIEW_INSTALLER: Kind = Kind::new::<5>();

/// Kind of a session creator on procmgr's main endpoint, kind 6: the
/// SEND|GRANT a create reply carries as its last cap when its label sets
/// [`CREATE_SESSION_CREATOR`], with every right of
/// [`SESSION_CREATOR_RIGHTS`], whose identity is the child's process badge.
/// procmgr serves a create on it under that identity, as the holder's own
/// create: its request gate serves [`CREATE_PROCESS`] and
/// [`CREATE_FROM_FILE`] on it against [`TABLE`] and
/// [`CREATE_FROM_APP`] against [`TABLE`], each with no right, and
/// [`MINT_VIEW_INSTALLER`] with [`SESSION_RIGHT_VIEW_INSTALLER`],
/// [`CONFIGURE_TREE`] with [`SESSION_RIGHT_CONFIGURE_TREE`] and
/// [`TRUST_EXTEND`] with [`SESSION_RIGHT_TRUST_EXTEND`], and refuses every
/// other label on it. A [`CREATE_FROM_APP`] on a session creator carrying
/// [`SESSION_RIGHT_HIDDEN_ENTRY`] may start an app's hidden entry, whatever
/// the holder's own identity. svcmgr delivers it to the service whose recipe
/// sets `session_creator = yes`, sessiond. Specified in
/// `services/procmgr/docs/ipc-interface.md` § Session creator.
pub const SESSION_CREATOR: Kind = Kind::new::<6>();

/// Right of a session creator, right 0: minting a view installer with
/// [`MINT_VIEW_INSTALLER`].
pub const SESSION_RIGHT_VIEW_INSTALLER: Rights = Rights::bit::<0>();
/// Right of a session creator, right 1: starting an app's hidden entry with
/// [`CREATE_FROM_APP`] on the session creator.
pub const SESSION_RIGHT_HIDDEN_ENTRY: Rights = Rights::bit::<1>();
/// Right of a session creator, right 2: configuring the tree attributes of a
/// process it created, with [`CONFIGURE_TREE`].
pub const SESSION_RIGHT_CONFIGURE_TREE: Rights = Rights::bit::<2>();
/// Right of a session creator, right 3: building the anchor set of the
/// process trees it creates and minting their tree creator with
/// [`TRUST_EXTEND`].
pub const SESSION_RIGHT_TRUST_EXTEND: Rights = Rights::bit::<3>();

/// Every right a session creator may carry, the rights of the one a create
/// reply carries (docs/capability-model.md § Kind and rights pattern).
pub const SESSION_CREATOR_RIGHTS: Rights = SESSION_RIGHT_VIEW_INSTALLER
    .union(SESSION_RIGHT_HIDDEN_ENTRY)
    .union(SESSION_RIGHT_CONFIGURE_TREE)
    .union(SESSION_RIGHT_TRUST_EXTEND);

/// Kind of a job root on procmgr's main endpoint, kind 7: the SEND a
/// [`CONFIGURE_TREE`] commit replies when the configuration marks its
/// process a job root, with every right of [`JOB_ROOT_RIGHTS`], whose
/// identity is the marked process's badge. procmgr's request gate checks
/// every request on a badge of this kind against [`TABLE`]: it is
/// served [`LIST_JOBS`] and [`DESTROY_JOB`], each needing the right of its
/// name, and no other label. Specified in
/// `services/procmgr/docs/ipc-interface.md` § Job root.
pub const JOB_ROOT: Kind = Kind::new::<7>();

/// Right of a job root, right 0: [`LIST_JOBS`].
pub const JOB_ROOT_RIGHT_LIST: Rights = Rights::bit::<0>();
/// Right of a job root, right 1: [`DESTROY_JOB`].
pub const JOB_ROOT_RIGHT_DESTROY: Rights = Rights::bit::<1>();

/// Every right a job root may carry, the rights of the one a
/// [`CONFIGURE_TREE`] commit replies (docs/capability-model.md § Kind and
/// rights pattern).
pub const JOB_ROOT_RIGHTS: Rights = JOB_ROOT_RIGHT_LIST.union(JOB_ROOT_RIGHT_DESTROY);

/// Kind of a verified-index handle on procmgr's main endpoint, kind 8, with
/// no rights: the SEND an [`OPEN_INDEX`] reply carries, whose identity names
/// the handle's record in procmgr, never a process. A process reads a member
/// through it by sending a copy of it as `caps[0]` of [`READ_MEMBER`] on its
/// own cap, and the index by [`READ_INDEX`] the same way, and a session creator's holder builds a set through it with
/// [`TRUST_EXTEND`]; procmgr's request gate serves [`CLOSE_INDEX`] on it
/// against [`TABLE`] and refuses every other label on it. Specified
/// in `services/procmgr/docs/ipc-interface.md` § Verified-index handle.
pub const VERIFIED_INDEX: Kind = Kind::new::<8>();

/// Kind of a tree creator on procmgr's main endpoint, kind 9: the SEND|GRANT
/// a [`TRUST_EXTEND`] reply carries, with the rights of the session creator
/// it was minted on less [`SESSION_RIGHT_TRUST_EXTEND`] ([`TREE_CREATOR_RIGHTS`]
/// at most), whose identity names its record in procmgr: the set it binds
/// and the process that holds the session creator. procmgr serves a create
/// on it as that session creator's, its child recorded with the set: its
/// request gate serves [`CREATE_PROCESS`] and [`CREATE_FROM_FILE`] on it
/// against [`TABLE`] and [`CREATE_FROM_APP`] against [`TABLE`],
/// each with no right, and [`RELEASE_TREE_CREATOR`], and refuses every
/// other label on it, [`TRUST_EXTEND`] among them, so it never mints or
/// widens a set. Specified in `services/procmgr/docs/ipc-interface.md`
/// § Tree creator.
pub const TREE_CREATOR: Kind = Kind::new::<9>();

/// Every right a tree creator may carry: a session creator's but
/// [`SESSION_RIGHT_TRUST_EXTEND`]. Of them a create reads
/// [`SESSION_RIGHT_HIDDEN_ENTRY`] alone.
pub const TREE_CREATOR_RIGHTS: Rights = SESSION_RIGHT_VIEW_INSTALLER
    .union(SESSION_RIGHT_HIDDEN_ENTRY)
    .union(SESSION_RIGHT_CONFIGURE_TREE);

/// The job-control rights and the launcher right of the same name each
/// stands for, which [`launcher_rights_for`] maps by.
const JOB_RIGHT_NAMES: [(Rights, Rights); 4] = [
    (JOB_RIGHT_STOP, LAUNCHER_RIGHT_STOP),
    (JOB_RIGHT_CONTINUE, LAUNCHER_RIGHT_CONTINUE),
    (JOB_RIGHT_INTERRUPT, LAUNCHER_RIGHT_INTERRUPT),
    (JOB_RIGHT_OBSERVE, LAUNCHER_RIGHT_OBSERVE),
];

/// Thread caps one [`ATTACH_PROCESS`] reply carries at most.
pub const ATTACH_THREADS_PAGE: usize = super::MSG_CAP_SLOTS_MAX;

/// List the live processes procmgr tracks with their names, one page
/// per call, so a debugger finds the process a host names. Served only
/// on a badge carrying [`DEBUG_AUTHORITY`]. `data[0]` is 0 to start the walk
/// or 1 to resume after the badge in `data[1]`, as for
/// [`QUERY_LIVE_PROCESSES`]. The reply carries the page's count in `data[0]`,
/// then per entry, in ascending badge order,
/// [`LIST_PROCESSES_WORDS_PER_ENTRY`] words: the process badge, its name's
/// length, and the name's bytes ([`pack_list_entry`]); at most
/// [`LIST_PROCESSES_PAGE`] entries, and a page shorter than that ends the
/// walk. A name is the first string of the argv the process's creator passed,
/// truncated to [`super::svcmgr_labels::NAME_MAX`] bytes, or empty: a label
/// the creator chose, not an identity. A process that declared itself
/// undebuggable is listed and refuses the attach. `INVALID_ARGUMENT` for a
/// `data[0]` other than 0 or 1. Specified in
/// `services/procmgr/docs/ipc-interface.md` § `LIST_PROCESSES`.
pub const LIST_PROCESSES: u64 = 23;

/// Data words one [`LIST_PROCESSES`] entry takes: the badge, the name's
/// length, and the name in [`super::svcmgr_labels::NAME_MAX`] bytes.
pub const LIST_PROCESSES_WORDS_PER_ENTRY: usize = 2 + super::svcmgr_labels::NAME_MAX / 8;

/// Entries one [`LIST_PROCESSES`] reply carries at most: as many as fit
/// the data words after the count.
pub const LIST_PROCESSES_PAGE: usize =
    (super::MSG_DATA_WORDS_MAX - 1) / LIST_PROCESSES_WORDS_PER_ENTRY;

/// Write entry `index` of a [`LIST_PROCESSES`] reply into `words` (the
/// reply's data words, the count in word 0, which the caller sets): the
/// badge, the name's length, and the name's bytes little-endian,
/// zero-padded. A name past [`super::svcmgr_labels::NAME_MAX`] bytes is
/// truncated. Returns `false`, writing nothing, when the entry does not
/// fit `words`.
pub fn pack_list_entry(words: &mut [u64], index: usize, badge: u64, name: &[u8]) -> bool
{
    entry_words_mut(words, index, LIST_PROCESSES_WORDS_PER_ENTRY)
        .is_some_and(|entry| pack_named(entry, badge, name))
}

/// Read entry `index` of a [`LIST_PROCESSES`] reply's data words
/// `words`: its badge, and its name, written to the front of `name`,
/// whose length it returns. `None` when `index` is past the reply's
/// count or its words, or the entry's length is past
/// [`super::svcmgr_labels::NAME_MAX`].
#[must_use]
pub fn unpack_list_entry(
    words: &[u64],
    index: usize,
    name: &mut [u8; super::svcmgr_labels::NAME_MAX],
) -> Option<(u64, usize)>
{
    unpack_named(
        entry_words(words, index, LIST_PROCESSES_WORDS_PER_ENTRY)?,
        name,
    )
}

/// Write entry `index` of a [`LIST_CHILDREN`] reply into `words` (the
/// reply's data words, the count in word 0, which the caller sets): the
/// child's badge, its name as [`pack_list_entry`] writes it, and the pages
/// of its subtree. Returns `false`, writing nothing, when the entry does
/// not fit `words`.
pub fn pack_child_entry(
    words: &mut [u64],
    index: usize,
    badge: u64,
    name: &[u8],
    subtree_pages: u64,
) -> bool
{
    let Some((pages_word, named)) = entry_words_mut(words, index, LIST_CHILDREN_WORDS_PER_ENTRY)
        .and_then(|entry| entry.split_last_mut())
    else
    {
        return false;
    };
    *pages_word = subtree_pages;
    pack_named(named, badge, name)
}

/// Read entry `index` of a [`LIST_CHILDREN`] reply's data words
/// `words`: the child's badge, its name, written to the front of `name`,
/// the name's length, and the pages of its subtree. `None` as for
/// [`unpack_list_entry`].
#[must_use]
pub fn unpack_child_entry(
    words: &[u64],
    index: usize,
    name: &mut [u8; super::svcmgr_labels::NAME_MAX],
) -> Option<(u64, usize, u64)>
{
    let (pages, named) = entry_words(words, index, LIST_CHILDREN_WORDS_PER_ENTRY)?.split_last()?;
    let (badge, len) = unpack_named(named, name)?;
    Some((badge, len, *pages))
}

/// Write a badge and a name into `entry`, the
/// [`LIST_PROCESSES_WORDS_PER_ENTRY`] words of one list entry: the badge,
/// the name's length, and the name's bytes little-endian, zero-padded, a
/// name past [`super::svcmgr_labels::NAME_MAX`] bytes truncated. Returns
/// `false`, writing nothing, when `entry` is shorter.
fn pack_named(entry: &mut [u64], badge: u64, name: &[u8]) -> bool
{
    let Some([badge_word, len_word, name_words @ ..]) =
        entry.get_mut(..LIST_PROCESSES_WORDS_PER_ENTRY)
    else
    {
        return false;
    };
    let name = name.get(..super::svcmgr_labels::NAME_MAX).unwrap_or(name);
    *badge_word = badge;
    *len_word = name.len() as u64;
    name_words.fill(0);
    for (word, chunk) in name_words.iter_mut().zip(name.chunks(8))
    {
        *word = u64::from_le_bytes(crate::padded_word(chunk));
    }
    true
}

/// Read the badge and the name [`pack_named`] wrote into `entry`, the name
/// to the front of `name`; returns the badge and the name's length.
fn unpack_named(
    entry: &[u64],
    name: &mut [u8; super::svcmgr_labels::NAME_MAX],
) -> Option<(u64, usize)>
{
    let [badge, len_word, name_words @ ..] = entry.get(..LIST_PROCESSES_WORDS_PER_ENTRY)?
    else
    {
        return None;
    };
    let len = usize::try_from(*len_word)
        .ok()
        .filter(|&l| l <= super::svcmgr_labels::NAME_MAX)?;
    for (chunk, word) in name.get_mut(..len)?.chunks_mut(8).zip(name_words)
    {
        for (byte, src) in chunk.iter_mut().zip(word.to_le_bytes())
        {
            *byte = src;
        }
    }
    Some((*badge, len))
}

/// The `stride` words of entry `index` of a list reply's data words
/// `words`, past the count in word 0; `None` when `index` is past the
/// count or the words.
fn entry_words(words: &[u64], index: usize, stride: usize) -> Option<&[u64]>
{
    let count = usize::try_from(*words.first()?).ok()?;
    if index >= count
    {
        return None;
    }
    words.get(entry_base(index, stride)?..)?.get(..stride)
}

/// The `stride` words of entry `index` of a list reply's data words
/// `words`, for writing; `None` when they do not fit.
fn entry_words_mut(words: &mut [u64], index: usize, stride: usize) -> Option<&mut [u64]>
{
    words
        .get_mut(entry_base(index, stride)?..)?
        .get_mut(..stride)
}

/// The first data word of entry `index` of a list reply whose entries take
/// `stride` words each, past the count in word 0; `None` when it does not
/// fit a `usize`.
fn entry_base(index: usize, stride: usize) -> Option<usize>
{
    index.checked_mul(stride)?.checked_add(1)
}

/// Hand a process's crash bindings back after a debugger's attach:
/// procmgr binds the exception class of its main thread, and of each
/// registered thread ([`REGISTER_THREAD`]), that a debugger bound
/// ([`DEBUGGER_BINDING`]) or that is unbound, back to the crash endpoint
/// under the process badge or the thread's crash badge, minting one for a
/// thread that has none, unbinds each upcall class a debugger bound, and
/// forgets the debugger it watched for the process ([`ATTACH_PROCESS`]
/// `caps[0]`). A debugger holds no SEND on the
/// crash endpoint, so it cannot restore those bindings itself. Served
/// only on a badge carrying [`DEBUG_AUTHORITY`]. `data[0]` is the
/// target's process badge. Replies `SUCCESS`; `INVALID_BADGE` when no live
/// process carries the badge; `NOT_ATTACHABLE` when it declared itself
/// undebuggable. Specified in `services/procmgr/docs/ipc-interface.md` §
/// `DETACH_PROCESS`.
pub const DETACH_PROCESS: u64 = 24;

/// Make a range of a process's memory resident for a debugger: memmgr
/// restores each chunk of the range it evicted into its compressed store
/// and maps an attachment's page with no copy of its own to its origin,
/// read-only, so a `SYS_THREAD_READ_MEM` that failed with `InvalidAddress`
/// on such a page succeeds when the reader retries; a page of an ordinary
/// region no fault has backed stays not present. Served only on a badge carrying [`DEBUG_AUTHORITY`].
/// `data[0]` is the target's process badge, `data[1]` the address and
/// `data[2]` the length in bytes, nonzero. Replies `SUCCESS` with `data[0]`
/// where memmgr stopped, which does a bounded part of the range per
/// request: the range's end when it is all done, else the address to ask
/// again from (`ipc::make_resident` asks until it is done), and `data[1]`
/// memmgr's: `memmgr_labels::RESIDENT_PENDING` when that address is a chunk
/// on disk the swap service was asked to restore, which the sender asks for
/// again after a pause, else `0`; and `data[2]` memmgr's: where its walk
/// stopped, past the chunks on disk it posted, from which a sender whose
/// pauses are spent asks again, passing those chunks over; `INVALID_BADGE`
/// when no live process carries the badge; `INVALID_ARGUMENT` for a zero
/// length or a range past the address space; `OUT_OF_MEMORY` when a chunk
/// could not be restored. A process that declared itself undebuggable is
/// served too, since the request reads and writes nothing of it. Specified in
/// `services/procmgr/docs/ipc-interface.md` § `MAKE_RESIDENT`.
pub const MAKE_RESIDENT: u64 = 30;

/// Read a signed data file for the sender and give it the body read-only,
/// once it verifies (docs/signing.md § Verifier Discipline). Served on the
/// sender's own procmgr cap alone, whose badge no live process carries being
/// refused `INVALID_BADGE`.
///
/// `data[0]` is the file's length in bytes, 1 to [`READ_VERIFIED_MAX`], or to
/// [`READ_VERIFIED_IMAGE_MAX`] for a driver image; `data[1]` the role the
/// file must be signed in, by its number: [`READ_VERIFIED_DATA`],
/// [`READ_VERIFIED_CONFIGURATION`], [`READ_VERIFIED_MACHINE_CONFIGURATION`],
/// [`READ_VERIFIED_OWNER_TRUST`], [`READ_VERIFIED_BOOT_CONFIGURATION`] or
/// [`READ_VERIFIED_DRIVER`], the last only from a sender whose signature
/// policy loads drivers, and never app, whose seal is verified when the app
/// is created; from word [`READ_VERIFIED_NAME_WORD`]
/// the name block (`crate::with_name_block`, at most [`CREATE_NAME_MAX`]
/// bytes): the install path the file must be signed under. `caps[0]` is the
/// file cap, which procmgr opens, reads once (`FS_READ_MEMORY`) into one run
/// of frames it requests on the sender's memmgr account and maps in its own
/// address space alone, and deletes. procmgr verifies the copy in that role
/// under the name, for this architecture.
///
/// Replies `SUCCESS` with [`ReadVerifiedReply`] in its data words: `data[0]`
/// the body's length, `data[1]` the run's region id on the sender's account,
/// `data[2]` its pages, from word [`READ_VERIFIED_DIGEST_WORD`] the SHA-512
/// of the body the verification checked, and from word
/// [`READ_VERIFIED_PIN_WORD`] the pin of the trust anchor the record's chain
/// ended at (`objsig::enrol::pin`, the SHA-512 of its public key), each in
/// [`READ_VERIFIED_DIGEST_WORDS`] words; and `caps[0]` a Memory cap on the run carrying `RIGHTS_MEM_MAP` alone, whose
/// first `data[0]` bytes are the verified body; procmgr keeps no cap on the
/// run, so no process but memmgr can write it. The sender unmaps it,
/// deletes the cap and releases the region (`memmgr_labels::RELEASE_MEMORY_CAPS`
/// on its own memmgr cap) when done; its death releases it with its
/// record. Refusals: `INVALID_ARGUMENT` for a null cap, a length of zero or
/// past the role's bound, a role word other than the six, or a missing or
/// non-canonical name, and `UNAUTHORIZED` for the driver role from a sender
/// whose policy does not load drivers, each before any read;
/// `SIGNATURE_REFUSED` when the copy does not verify; `LIMIT` when the max of
/// the sender's budget node or of an ancestor refuses the run; `IO_ERROR`,
/// `OUT_OF_MEMORY` and `MAP_FAILED` as for [`CREATE_FROM_FILE`]'s read;
/// `procmgr_errors::BUSY`, after the checks above and before any read, for
/// the causes that code lists, the reply carrying back the request's caps
/// (`crate::procmgr_busy`). Specified in
/// `services/procmgr/docs/ipc-interface.md` § `READ_VERIFIED`.
pub const READ_VERIFIED: u64 = 31;

/// Give each page of a range of a process's memory-object attachments that
/// maps its object's frame a copy of its own, for a debugger about to
/// patch it: a `SYS_THREAD_WRITE_MEM` text write to such a page fails with
/// `InvalidState` while the page maps a frame the object's other attachers
/// map too, and succeeds once the page holds the copy. Served only on a
/// badge carrying [`DEBUG_AUTHORITY`]. `data[0]` is the target's process
/// badge, `data[1]` the address and `data[2]` the length in bytes, nonzero.
/// Pages outside every attachment, and pages that hold a copy already, are
/// passed over. Replies `SUCCESS` with `data[0]` where memmgr stopped,
/// which makes a bounded number of copies per request: the range's end when
/// it is all done, else the address to ask again from (`ipc::make_private`
/// asks until it is done); `INVALID_BADGE` when no live process carries the
/// badge; `NOT_ATTACHABLE` for a process that declared itself undebuggable
/// ([`DECLARE_NO_DEBUG`]), whose memory no debugger may write;
/// `INVALID_ARGUMENT` for a zero length or a range past the address space;
/// `OUT_OF_MEMORY` when a copy could not be made. Specified in
/// `services/procmgr/docs/ipc-interface.md` § `MAKE_PRIVATE`.
pub const MAKE_PRIVATE: u64 = 32;

/// Capture a live process's pages into a memory object for a debugger or a
/// core writer: procmgr holds the target's address space
/// (`SYS_ASPACE_HOLD`), so no thread of it runs, whether it registered or
/// not, records every page of its user half that a read could reach, each as
/// bytes copied into frames granted on the memmgr account the sender
/// presents, as zero, as the page of the target's image object the layout
/// names, as a page with no copy (device memory) or as absent, releases the
/// space, and seals the copy into an immutable memory object on that account
/// (`memmgr_labels::SEAL_OBJECT`), charged in full to it. Served only on a
/// badge carrying [`DEBUG_AUTHORITY`]. `data[0]` is the target's process
/// badge; `caps[0]` a memmgr SEND the sender presents, its own or one handed
/// to it (crashd forwards its live-core requester's), the account procmgr
/// requests the frames on and seals through, each call on it bounded. The
/// object starts with a layout of the space's regions and runs, the state of
/// each thread procmgr holds a cap to (the main thread and each registered
/// one) as the hold left it, and the image's load bias, laid out as
/// `crate::procmgr_snapshot` states. Replies `SUCCESS` with `caps[0]` the
/// object's handle, `data[0]` the object's pages and `data[1]`
/// `crate::procmgr_snapshot::SNAPSHOT_COMPLETE` when no run is absent, else
/// `0`; `INVALID_ARGUMENT` for a null `caps[0]`; `INVALID_BADGE` when no live
/// process carries the badge, or it ended during the capture;
/// `NOT_ATTACHABLE` when it declared itself undebuggable; `SPACE_HELD` when
/// another capture of it holds its space, a hold procmgr did not take does,
/// or the hold was interrupted (a stop refuses no capture: the capture of a
/// stopped process shares the stop's hold and leaves it stopped); `LIMIT`
/// when the max of the account's budget node or of an ancestor refused its
/// frames, or its layout would have more than
/// `crate::procmgr_snapshot::ENTRIES_MAX` regions and runs, which no node's
/// max moves; `OUT_OF_MEMORY` when the account refused otherwise or failed a
/// call, granted a run procmgr refuses, or the object would take more grants
/// than one seal names; `procmgr_errors::BUSY`, after the checks before the
/// capture and before any call on the account, for the causes that code
/// lists, the reply carrying back the request's caps (`crate::procmgr_busy`).
/// Specified in `services/procmgr/docs/ipc-interface.md` § Label 33:
/// `SNAPSHOT`.
pub const SNAPSHOT: u64 = 33;

/// Enter or end the sender's quiesce point, where it consents to a
/// checkpoint it can be restored from (docs/checkpoint-restore.md § Quiesce
/// point). Served on the process's own procmgr cap alone. With `data[0]`
/// nonzero, the restore stack pointer, and `caps[0]` a Notify-only
/// Notification, procmgr records the point with both, and signals the
/// Notification once a complete checkpoint of the point has been delivered
/// to its controller ([`CHECKPOINT`]). With `data[0]` zero and no cap, it
/// ends the point, if any, and deletes its Notification. Replies `SUCCESS`;
/// `NOT_RESTORABLE` when the sender was created pinned, phys-class or with a
/// DMA hold; `INVALID_ARGUMENT` for a stack pointer without a cap, a cap
/// without a stack pointer, or a point entered while one is recorded;
/// `INVALID_BADGE` when the badge names no live process. Specified in
/// `services/procmgr/docs/ipc-interface.md` § Label 34: `QUIESCE`.
pub const QUIESCE: u64 = 34;

/// Capture a process at its quiesce point ([`QUIESCE`]) for its
/// controller, as [`SNAPSHOT`] captures, with the process's consent in
/// place of [`DEBUG_AUTHORITY`]. Served on a process handle alone, the
/// handle naming the target. `caps[0]` is the account, a memmgr SEND the
/// sender presents. Under the hold procmgr checks that the point it found is
/// still recorded. The layout carries `crate::procmgr_snapshot::SNAPSHOT_CHECKPOINT`
/// and a `crate::procmgr_snapshot::Checkpoint` section, and memmgr marks a
/// complete capture's object a checkpoint
/// (`crate::memmgr_labels::MARK_CHECKPOINT`) before the reply. Replies as
/// [`SNAPSHOT`] does, and then signals the process's Notification when the
/// capture is complete and the reply was delivered; `INVALID_ARGUMENT` for a
/// null `caps[0]`; `INVALID_BADGE` when the process ended before or during
/// the capture; `NOT_QUIESCED` when it is at no quiesce point, or left it
/// before the hold; `SPACE_HELD`, `LIMIT`, `OUT_OF_MEMORY` and
/// `procmgr_errors::BUSY` as for [`SNAPSHOT`], the request counted under the
/// process the handle names; `NOT_RESTORABLE` when memmgr refused the mark,
/// the object released. Specified in `services/procmgr/docs/ipc-interface.md`
/// § Label 35: `CHECKPOINT`.
pub const CHECKPOINT: u64 = 35;

/// Count the pages of a range of a process's address space by residency
/// state, for a debugger (`crate::memmgr_labels::QUERY_RESIDENCY`): memmgr
/// reads its ledger and changes nothing, so no chunk changes state, no age is
/// touched and no charge moves. Served only on a badge carrying
/// [`DEBUG_AUTHORITY`]. `data[0]` is the target's process badge, `data[1]`
/// the address and `data[2]` the length in bytes, both page-aligned, the
/// length nonzero, and `data[3]` a NUMA node `n` as `n + 1`, or 0 (or
/// absent) for none, which procmgr passes on as memmgr's `data[3]`. Replies
/// `SUCCESS` with memmgr's reply words: `data[0]`
/// where memmgr stopped, which counts a bounded part of the range per
/// request: the range's end when it is all counted, else the address to ask
/// again from; and the words `crate::memmgr_labels::RESIDENCY_RESIDENT` to
/// `crate::memmgr_labels::RESIDENCY_UNREGISTERED` the pages from `data[1]`
/// to there in each state, and `crate::memmgr_labels::RESIDENCY_ON_NODE` the
/// resident ones on the node. Each request counts its part at one instant, so a
/// range counted over several requests is not counted at one instant.
/// `INVALID_BADGE` when no live process carries the badge; `NOT_ATTACHABLE`
/// for a process that declared itself undebuggable ([`DECLARE_NO_DEBUG`]),
/// whose state no debugger may read; `INVALID_ARGUMENT` for an address or a
/// length off a page, a zero length, a range past the address space, or a
/// node at or past the kernel's node count; `OUT_OF_MEMORY` when the call to
/// memmgr failed. Specified in `services/procmgr/docs/ipc-interface.md` §
/// Label 36: `QUERY_RESIDENCY`.
pub const QUERY_RESIDENCY: u64 = 36;

/// The most bytes a [`READ_VERIFIED`] file may hold, its trailer included:
/// 64 KiB, room for a platform description table
/// (`MAX_TABLE_BYTES`, 8 KiB), the other policy-bearing configuration
/// files, and a machine's or an owner's statement that names roots by their
/// pins. procmgr refuses a longer request before it reads anything. A
/// driver image has a bound of its own, [`READ_VERIFIED_IMAGE_MAX`].
pub const READ_VERIFIED_MAX: u64 = 64 * 1024;

/// The most bytes an image procmgr reads may hold, its trailer included: the
/// object of a [`CREATE_PROCESS`] or a [`CREATE_FROM_FILE`], an app's
/// program, an agent's, and a [`READ_VERIFIED`] driver image
/// ([`READ_VERIFIED_DRIVER`]). 16 MiB, room for an image several times the
/// largest the tree builds (svctest's, about 3.7 MiB in a debug build).
/// procmgr reserves and maps the copy in its own address space while it reads
/// and verifies it, so the bound caps what one request holds of it; procmgr
/// refuses a longer request before it reads anything.
pub const READ_VERIFIED_IMAGE_MAX: u64 = 16 * 1024 * 1024;

/// The data word of a [`READ_VERIFIED`] request holding the role the file
/// must be signed in.
pub const READ_VERIFIED_ROLE_WORD: usize = 1;

/// The role word of a [`READ_VERIFIED`] request for a data file: role 7,
/// data, in the numbering of docs/signing.md § Signed Attributes.
pub const READ_VERIFIED_DATA: u64 = 7;

/// The role word of a [`READ_VERIFIED`] request for a policy-bearing
/// configuration file or a directory's index: role 8, configuration, in the
/// numbering of docs/signing.md § Signed Attributes.
pub const READ_VERIFIED_CONFIGURATION: u64 = 8;

/// The role word of a [`READ_VERIFIED`] request for a driver image whose
/// declaration its reader parses before it creates the driver from the same
/// run (docs/driver-binding.md § Driver Declarations): role 5, driver, in the
/// numbering of docs/signing.md § Signed Attributes.
pub const READ_VERIFIED_DRIVER: u64 = 5;

/// The role word of a [`READ_VERIFIED`] request for a file of a machine's
/// provisioning statement or its index: role 11, machine-configuration, in
/// the numbering of docs/signing.md § Signed Attributes.
pub const READ_VERIFIED_MACHINE_CONFIGURATION: u64 = 11;

/// The role word of a [`READ_VERIFIED`] request for an owner's trust file,
/// the index of its trust directory or its set: role 12, owner-trust, in the
/// numbering of docs/signing.md § Signed Attributes.
pub const READ_VERIFIED_OWNER_TRUST: u64 = 12;

/// The role word of a [`READ_VERIFIED`] request for a file signed in
/// boot-configuration, the per-machine storage statement among them: role
/// 13, in the numbering of docs/signing.md § Signed Attributes.
pub const READ_VERIFIED_BOOT_CONFIGURATION: u64 = 13;

/// The first data word of a [`READ_VERIFIED`] reply holding the SHA-512 of
/// the verified body, the signed attribute the verification compared with
/// the body's own hash (docs/signing.md § Signed Attributes): the 64 bytes
/// in order, eight to a word, each word's first byte its least significant.
pub const READ_VERIFIED_DIGEST_WORD: usize = 3;

/// How many data words of a [`READ_VERIFIED`] reply hold the body's
/// SHA-512, from [`READ_VERIFIED_DIGEST_WORD`], and the root's pin, from
/// [`READ_VERIFIED_PIN_WORD`].
pub const READ_VERIFIED_DIGEST_WORDS: usize = 8;

/// The first data word of a [`READ_VERIFIED`] reply holding the pin of the
/// trust anchor that verified the file (`objsig::enrol::pin`), laid out as
/// the digest is.
pub const READ_VERIFIED_PIN_WORD: usize = READ_VERIFIED_DIGEST_WORD + READ_VERIFIED_DIGEST_WORDS;

/// How many data words a [`READ_VERIFIED`] reply carries.
pub const READ_VERIFIED_REPLY_WORDS: usize = READ_VERIFIED_PIN_WORD + READ_VERIFIED_DIGEST_WORDS;

/// A [`READ_VERIFIED`] request's data words, as procmgr reads them before it
/// judges the role and the length against its policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadVerifiedRequest<'a>
{
    /// The file's length in bytes, `data[0]`; never zero.
    pub len: u64,
    /// The role word, [`READ_VERIFIED_ROLE_WORD`]: a role's number.
    pub role: u64,
    /// The install path the file must be signed under, from its name block
    /// ([`read_verified_name`]).
    pub name: &'a [u8],
}

impl<'a> ReadVerifiedRequest<'a>
{
    /// The request `req` carries: `None` when its length is zero or its
    /// name block is missing or malformed ([`read_verified_name`]); a name
    /// block, which follows the role word, means the role word was
    /// delivered.
    #[must_use]
    pub fn decode(req: &'a crate::IpcMessage) -> Option<Self>
    {
        let len = req.word(0);
        if len == 0
        {
            return None;
        }
        let name = read_verified_name(req)?;
        Some(Self {
            len,
            role: req.word(READ_VERIFIED_ROLE_WORD),
            name,
        })
    }
}

/// A successful [`READ_VERIFIED`] reply's data words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadVerifiedReply
{
    /// The verified body's length in bytes, `data[0]`.
    pub body_len: u64,
    /// The run's region id on the sender's account, `data[1]`.
    pub region: u64,
    /// The run's pages, `data[2]`.
    pub pages: u64,
    /// The body's SHA-512, from [`READ_VERIFIED_DIGEST_WORD`].
    pub digest: [u8; 64],
    /// The pin of the trust anchor that verified the file, from
    /// [`READ_VERIFIED_PIN_WORD`].
    pub pin: [u8; 64],
}

impl ReadVerifiedReply
{
    /// The reply's [`READ_VERIFIED_REPLY_WORDS`] data words.
    #[must_use]
    pub fn words(&self) -> [u64; READ_VERIFIED_REPLY_WORDS]
    {
        let mut words = [0u64; READ_VERIFIED_REPLY_WORDS];
        let (head, rest) = words.split_at_mut(READ_VERIFIED_DIGEST_WORD);
        let (digest, pin) = rest.split_at_mut(READ_VERIFIED_DIGEST_WORDS);
        for (word, value) in head
            .iter_mut()
            .zip([self.body_len, self.region, self.pages])
        {
            *word = value;
        }
        for (words, bytes) in [(digest, &self.digest), (pin, &self.pin)]
        {
            for (word, chunk) in words.iter_mut().zip(bytes.as_chunks::<8>().0)
            {
                *word = u64::from_le_bytes(*chunk);
            }
        }
        words
    }

    /// The reply `words`, its data words, carry; `None` when it has fewer
    /// than [`READ_VERIFIED_REPLY_WORDS`].
    #[must_use]
    pub fn decode(words: &[u64]) -> Option<Self>
    {
        let words = words.get(..READ_VERIFIED_REPLY_WORDS)?;
        let (head, rest) = words.split_at(READ_VERIFIED_DIGEST_WORD);
        let (digest_words, pin_words) = rest.split_at(READ_VERIFIED_DIGEST_WORDS);
        let bytes = |held: &[u64]| {
            let mut out = [0u8; 64];
            for (chunk, word) in out.as_chunks_mut::<8>().0.iter_mut().zip(held)
            {
                *chunk = word.to_le_bytes();
            }
            out
        };
        let [body_len, region, pages] = *head
        else
        {
            return None;
        };
        Some(Self {
            body_len,
            region,
            pages,
            digest: bytes(digest_words),
            pin: bytes(pin_words),
        })
    }
}

/// The data word of a [`READ_VERIFIED`] request holding the name block's
/// length, whose bytes follow.
pub const READ_VERIFIED_NAME_WORD: usize = 2;

/// The fewest data words of a [`READ_VERIFIED`] request: the length, the
/// role and a name block of one word of bytes.
pub const READ_VERIFIED_MIN_WORDS: usize = READ_VERIFIED_NAME_WORD + 2;

/// The most data words of a [`READ_VERIFIED`] request: its name at
/// [`CREATE_NAME_MAX`] bytes.
pub const READ_VERIFIED_MAX_WORDS: usize =
    READ_VERIFIED_NAME_WORD + 1 + CREATE_NAME_MAX.div_ceil(8);

/// The name a [`READ_VERIFIED`] request carries in its name block: `None`
/// when the request delivers no length word, the length is zero or above
/// [`CREATE_NAME_MAX`], or the words delivered do not cover the name's
/// bytes.
#[must_use]
pub fn read_verified_name(req: &crate::IpcMessage) -> Option<&[u8]>
{
    crate::name_block(req, READ_VERIFIED_NAME_WORD, CREATE_NAME_MAX)
}

/// Read a file an app's seal names, for the sender, and give it the file
/// read-only once it matches the seal's line (docs/signing.md § Seals and
/// Sets): the read of an app's data a launcher or a shell makes, with no
/// process created. Sent on the sender's own procmgr cap, a client badge of
/// kind 0; procmgr's request gate ([`TABLE`]) refuses any other kind, a
/// word count outside 18 to [`READ_APP_FILE_MAX_WORDS`] and a cap count
/// other than one with `gate::REQUEST_REFUSED`.
///
/// Data words, [`ReadAppFileRequest`]: from word [`READ_APP_FILE_PIN_WORD`]
/// the pin of the root the app's seal must chain to, from word
/// [`READ_APP_FILE_HASH_WORD`] the seal hash (the SHA-512 of the seal's body,
/// a set row's), each in [`APP_DIGEST_WORDS`] words, little-endian; from word
/// [`READ_APP_FILE_PATH_WORD`] a name block (`crate::with_name_block`) holding
/// the file's seal path, 1 to [`READ_APP_FILE_PATH_MAX`] bytes. `caps[0]` is
/// the app's directory in its store, which procmgr walks and deletes.
///
/// procmgr verifies the directory's `seal` in the app role under the pin,
/// against the boot store and the sender's set, under the identifier the
/// seal's signed records name, and checks that its body's SHA-512 is the seal
/// hash, or finds the seal in its seal cache under the pair and the usage the
/// sender's anchors give the pin's root; finds the path's line, in the seal's root or in the sub-listing
/// that holds it (read and checked against its reference); and reads the
/// file once into one run of frames on the sender's memmgr account, checked
/// against the line's length and SHA-512.
///
/// Replies `SUCCESS` with [`ReadVerifiedReply`] in its data words, as
/// [`READ_VERIFIED`] does: `data[0]` the file's length, `data[1]` and
/// `data[2]` the run's region id and pages, the digest words the line's
/// SHA-512 and the pin words the root's pin; `caps[0]` a Memory cap on the
/// run carrying `RIGHTS_MEM_MAP` alone, whose first `data[0]` bytes are the
/// file, released by the sender as a `READ_VERIFIED` run is. Refusals:
/// `INVALID_ARGUMENT` for a request that does not decode, a path that is not
/// a seal path, or a line of zero bytes or longer than
/// [`READ_VERIFIED_IMAGE_MAX`];
/// `UNAUTHORIZED` from a sender whose signature policy does not hold the app
/// role; `procmgr_errors::BUSY` as for [`READ_VERIFIED`]; `LIMIT` when a
/// max of the sender's account refuses the run; `SIGNATURE_REFUSED`
/// when no record verifies, or the signed root does not parse;
/// `procmgr_errors::SEAL_MISMATCH`, `procmgr_errors::FILE_MISMATCH` and
/// `procmgr_errors::NOT_IN_SEAL`; `IO_ERROR`, `OUT_OF_MEMORY` and
/// `MAP_FAILED` as for [`READ_VERIFIED`]'s read, `IO_ERROR` also when the
/// request's deadline passes. Specified in
/// `services/procmgr/docs/ipc-interface.md` § `READ_APP_FILE`.
pub const READ_APP_FILE: u64 = 38;

/// The data words of a SHA-512 digest or a root pin in an app request: 64
/// bytes, little-endian in each word.
pub const APP_DIGEST_WORDS: usize = 8;

/// The first data word of a [`READ_APP_FILE`] request holding the root's
/// pin.
pub const READ_APP_FILE_PIN_WORD: usize = 0;

/// The first data word of a [`READ_APP_FILE`] request holding the seal
/// hash.
pub const READ_APP_FILE_HASH_WORD: usize = READ_APP_FILE_PIN_WORD + APP_DIGEST_WORDS;

/// The data word of a [`READ_APP_FILE`] request holding the path's name
/// block.
pub const READ_APP_FILE_PATH_WORD: usize = READ_APP_FILE_HASH_WORD + APP_DIGEST_WORDS;

/// The longest seal path a [`READ_APP_FILE`] request carries: the seal
/// format's (`objsig::app::ident::PATH_MAX`), which procmgr's process table
/// checks this against.
pub const READ_APP_FILE_PATH_MAX: usize = 255;

/// The most data words a [`READ_APP_FILE`] request carries: the pin, the
/// hash, the path's length word and its longest path.
pub const READ_APP_FILE_MAX_WORDS: usize =
    READ_APP_FILE_PATH_WORD + 1 + READ_APP_FILE_PATH_MAX.div_ceil(8);

/// The fewest data words a [`READ_APP_FILE`] request carries: the pin, the
/// hash, the path's length word and one word of path.
pub const READ_APP_FILE_MIN_WORDS: usize = READ_APP_FILE_PATH_WORD + 2;

const _: () = core::assert!(READ_APP_FILE_MAX_WORDS <= crate::MSG_DATA_WORDS_MAX);

/// A [`READ_APP_FILE`] request's data words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadAppFileRequest<'a>
{
    /// The pin of the root the seal must chain to.
    pub pin: [u8; 64],
    /// The seal hash: the SHA-512 of the seal's body.
    pub seal_hash: [u8; 64],
    /// The file's seal path, 1 to [`READ_APP_FILE_PATH_MAX`] bytes; procmgr
    /// judges its form.
    pub path: &'a [u8],
}

impl<'a> ReadAppFileRequest<'a>
{
    /// The request `req` carries: `None` when its name block at
    /// [`READ_APP_FILE_PATH_WORD`] is missing, empty, longer than
    /// [`READ_APP_FILE_PATH_MAX`] or not covered by the words delivered
    /// (`crate::name_block`); a name block, which follows the pin and the
    /// hash, means their words were delivered.
    #[must_use]
    pub fn decode(req: &'a crate::IpcMessage) -> Option<Self>
    {
        let path = crate::name_block(req, READ_APP_FILE_PATH_WORD, READ_APP_FILE_PATH_MAX)?;
        Some(Self {
            pin: digest_at(req, READ_APP_FILE_PIN_WORD),
            seal_hash: digest_at(req, READ_APP_FILE_HASH_WORD),
            path,
        })
    }

    /// Write the request's data words to `out` and return how many there
    /// are: the request is label [`READ_APP_FILE`] with these words and the
    /// app's directory in `caps[0]`. `None` when the path is empty or longer
    /// than [`READ_APP_FILE_PATH_MAX`], which procmgr would refuse. The words
    /// are written in place, as `crate::with_name_block` packs the path, so
    /// the sender moves its message builder once.
    #[must_use]
    pub fn encode(&self, out: &mut [u64; READ_APP_FILE_MAX_WORDS]) -> Option<usize>
    {
        if self.path.is_empty() || self.path.len() > READ_APP_FILE_PATH_MAX
        {
            return None;
        }
        let digests = self.pin.as_chunks::<8>().0.iter();
        let digests = digests.chain(self.seal_hash.as_chunks::<8>().0);
        let (head, block) = out.split_at_mut(READ_APP_FILE_PATH_WORD);
        for (word, chunk) in head.iter_mut().zip(digests)
        {
            *word = u64::from_le_bytes(*chunk);
        }
        let (len, path) = block.split_first_mut()?;
        *len = self.path.len() as u64;
        for (word, bytes) in path.iter_mut().zip(self.path.chunks(8))
        {
            let mut chunk = [0u8; 8];
            chunk.get_mut(..bytes.len())?.copy_from_slice(bytes);
            *word = u64::from_le_bytes(chunk);
        }
        Some(
            READ_APP_FILE_PATH_WORD
                .saturating_add(1)
                .saturating_add(self.path.len().div_ceil(8)),
        )
    }
}

/// Create a new process from an entry of an app, or from a program of the
/// creator's own app (docs/process-lifecycle.md § Creation from an App).
/// Sent on the creator's own procmgr cap, a client badge of kind 0, on a
/// [`SESSION_CREATOR`] or on a [`TREE_CREATOR`], each with no right needed;
/// procmgr's request gate ([`TABLE`]) refuses any other kind, a word
/// count outside [`CREATE_FROM_APP_MIN_WORDS`] to
/// [`CREATE_FROM_APP_MAX_WORDS`], a cap count outside 1 to 4 and a label with
/// any of bits 48 to 63 set with `gate::REQUEST_REFUSED`.
///
/// Label layout: bits `[16..38]` as for [`CREATE_FROM_FILE`], save that
/// [`CREATE_APP_REFUSED`]'s flags are refused with `INVALID_ARGUMENT`; bit
/// 38 [`CREATE_APP_INTERPRETER`], bit 39 [`CREATE_APP_OWN_PROGRAM`], bit 42
/// [`CREATE_CREATOR_NAMED`], and bits 40, 41 and `[43..64]` reserved
/// ([`CREATE_APP_RESERVED_MASK`]).
///
/// Data words: from word 0 the [`ArgvEnvHeader`] when [`CREATE_ARGV_ENV`] is
/// set, then the memory max when [`CREATE_MEMORY_MAX`] is set, then the app
/// block at [`create_app_word`] ([`AppTarget`]): for an entry, the pin of the
/// root the app's seal must chain to and the seal hash, each in
/// [`APP_DIGEST_WORDS`] words, little-endian, then a name block
/// (`crate::with_name_block`) holding the app's identifier, 1 to
/// [`CREATE_APP_IDENTIFIER_MAX`] bytes, then one holding the entry's name, 1 to
/// [`CREATE_APP_ENTRY_MAX`] bytes; with [`CREATE_APP_OWN_PROGRAM`], a name block
/// holding a seal path, 1 to [`CREATE_APP_PATH_MAX`] bytes, alone.
///
/// Caps: `[directory, interpreter?, creator_endpoint?, charge_node?,
/// argv_env?, death_relay?]`: the app's directory in its store, then the
/// interpreter's app directory iff [`CREATE_APP_INTERPRETER`] is set, then the
/// caps after the source cap of [`CREATE_FROM_FILE`], placed alike. procmgr
/// deletes every cap the create does not keep.
///
/// procmgr verifies the directory's seal in the app role under the pin and
/// the identifier, checks that its body's SHA-512 is the seal hash, and finds
/// the entry, whose executable it reads once and checks against its line, or
/// takes from the verified bodies it retains by that line, unless the child
/// is private;
/// for an interpreted entry it verifies the interpreter's seal under the
/// root pin and identifier the entry names, requires the entry it names to be
/// marked `interpreter`, and runs that entry's executable. A hidden entry is
/// created only for a creator whose recorded identity is the app's, or on a
/// [`SESSION_CREATOR`] or [`TREE_CREATOR`] carrying
/// [`SESSION_RIGHT_HIDDEN_ENTRY`], and [`CREATE_APP_OWN_PROGRAM`] only for a
/// creator with a recorded identity, whose app it names. procmgr records the
/// identity on the child ([`QUERY_IDENTITY`]).
///
/// Reply: `data[0]` as for [`CREATE_FROM_FILE`], and the caps
/// `[launcher_handle, node_handle?]`: a [`LAUNCHER_HANDLE`] badge with every
/// right of [`LAUNCHER_RIGHTS`] over the child's process badge, and the node
/// handle only for a [`CREATE_NODE_HANDLE`] child. No capability of the
/// child's threads reaches the creator, and no process handle.
///
/// Refusals: `INVALID_ARGUMENT` for a request that does not decode
/// or sets a refused or reserved flag, or an executable's line of zero bytes
/// or longer than [`READ_VERIFIED_IMAGE_MAX`]; `UNAUTHORIZED` from a creator
/// whose signature policy does not hold the app role, for a hidden entry
/// from another identity on no [`SESSION_CREATOR`] or [`TREE_CREATOR`]
/// carrying [`SESSION_RIGHT_HIDDEN_ENTRY`], and for a program path from another
/// identity; `procmgr_errors::BUSY` as for [`READ_VERIFIED`];
/// `SIGNATURE_REFUSED`, `procmgr_errors::SEAL_MISMATCH`,
/// `procmgr_errors::FILE_MISMATCH`, `procmgr_errors::NOT_IN_SEAL` and
/// `procmgr_errors::INTERPRETER_REFUSED`; and the create's codes. Specified in
/// `services/procmgr/docs/ipc-interface.md` § Label 39: `CREATE_FROM_APP`.
pub const CREATE_FROM_APP: u64 = 39;

/// Label flag (bit 38) for [`CREATE_FROM_APP`]: the entry is interpreted, and
/// `caps[1]` is its interpreter's app directory. procmgr refuses a request
/// whose flag disagrees with the entry with
/// `procmgr_errors::INTERPRETER_REFUSED`.
pub const CREATE_APP_INTERPRETER: u64 = 1 << 38;

/// Label flag (bit 39) for [`CREATE_FROM_APP`]: the app block names a seal
/// path of a program of the creator's own app, whose root pin, identifier
/// and seal hash procmgr takes from the creator's recorded identity.
pub const CREATE_APP_OWN_PROGRAM: u64 = 1 << 39;

/// Still-reserved bits 40, 41 and `[43..64]` of a [`CREATE_FROM_APP`]
/// label, which procmgr refuses (`INVALID_ARGUMENT`), its request gate first
/// for bits 48 to 63.
pub const CREATE_APP_RESERVED_MASK: u64 = !((1 << 40) - 1) & !CREATE_CREATOR_NAMED;

/// The create flags a [`CREATE_FROM_APP`] label may not set, which procmgr
/// refuses with `INVALID_ARGUMENT`: an app is demand-paged, holds no device
/// memory, sits outside the system reserve and is not restored from a
/// checkpoint.
pub const CREATE_APP_REFUSED: u64 =
    CREATE_PINNED | CREATE_DMA_HOLD | CREATE_PHYS_ACCESS | CREATE_RESERVE | CREATE_RESTORE;

/// The label bits that name a create ([`CREATE_PROCESS`],
/// [`CREATE_FROM_FILE`], [`CREATE_FROM_APP`] and [`CREATE_UNSEALED`]) to the
/// request gate: the opcode and the bits a gate row must cover
/// (`gate::SHARED_LABELS`); the create's flags lie between them.
pub const CREATE_OPCODE_MASK: u64 = 0xFFFF | crate::gate::SHARED_LABELS;

/// The longest identifier a [`CREATE_FROM_APP`] request carries: the seal
/// format's (`objsig::app::ident::IDENTIFIER_MAX`), which procmgr's process
/// table checks this against.
pub const CREATE_APP_IDENTIFIER_MAX: usize = 255;

/// The longest entry name a [`CREATE_FROM_APP`] request carries: the seal
/// format's (`objsig::app::ident::ENTRY_NAME_MAX`).
pub const CREATE_APP_ENTRY_MAX: usize = 64;

/// The longest seal path a [`CREATE_APP_OWN_PROGRAM`] request carries: the
/// seal format's (`objsig::app::ident::PATH_MAX`).
pub const CREATE_APP_PATH_MAX: usize = 255;

/// The most data words an app block ([`AppTarget`]) takes: the pin, the hash,
/// and the identifier's and the entry's name blocks at their longest.
pub const APP_TARGET_MAX_WORDS: usize = 2 * APP_DIGEST_WORDS
    + 1
    + CREATE_APP_IDENTIFIER_MAX.div_ceil(8)
    + 1
    + CREATE_APP_ENTRY_MAX.div_ceil(8);

/// The most data words a [`CREATE_FROM_APP`] request carries: the argv/env
/// header, the memory max and the longest app block.
pub const CREATE_FROM_APP_MAX_WORDS: usize = ARGV_ENV_HEADER_WORDS + 1 + APP_TARGET_MAX_WORDS;

/// The fewest data words a [`CREATE_FROM_APP`] request carries: a program
/// path's length word and one word of path.
pub const CREATE_FROM_APP_MIN_WORDS: usize = 2;

const _: () = core::assert!(
    CREATE_FROM_APP_MAX_WORDS <= crate::MSG_DATA_WORDS_MAX
        && APP_TARGET_MAX_WORDS == 58
        && CREATE_FROM_APP_MAX_WORDS == 63
        && CREATE_APP_PATH_MAX.div_ceil(8) < APP_TARGET_MAX_WORDS
);

/// The first data word of the app block of a [`CREATE_FROM_APP`] request
/// labelled `label`: after the [`ArgvEnvHeader`] when [`CREATE_ARGV_ENV`] is
/// set and the memory max when [`CREATE_MEMORY_MAX`] is set. The request has
/// no length word before them: the seal's line gives the executable's length.
#[must_use]
pub const fn create_app_word(label: u64) -> usize
{
    create_name_word(label).saturating_sub(CREATE_FIRST_WORD)
}

/// The app a [`CREATE_FROM_APP`] request names: its app block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppTarget<'a>
{
    /// An entry of the app the root pin, the seal hash and the identifier
    /// name.
    Entry
    {
        /// The pin of the root the seal must chain to.
        pin: [u8; 64],
        /// The seal hash: the SHA-512 of the seal's body.
        seal_hash: [u8; 64],
        /// The app's identifier, 1 to [`CREATE_APP_IDENTIFIER_MAX`] bytes;
        /// procmgr judges its form.
        identifier: &'a [u8],
        /// The entry's name, 1 to [`CREATE_APP_ENTRY_MAX`] bytes.
        entry: &'a [u8],
    },
    /// A program of the creator's own app ([`CREATE_APP_OWN_PROGRAM`]).
    OwnProgram
    {
        /// The program's seal path, 1 to [`CREATE_APP_PATH_MAX`] bytes.
        path: &'a [u8],
    },
}

impl<'a> AppTarget<'a>
{
    /// The app block of the [`CREATE_FROM_APP`] request `req`, at
    /// [`create_app_word`] of its label: with [`CREATE_APP_OWN_PROGRAM`] the
    /// name block there, a path; otherwise the pin and the hash there, the
    /// identifier's name block after them and the entry's directly after the
    /// identifier's. `None` when a name block is missing, empty, too long or
    /// not covered by the words delivered (`crate::name_block`); a name block
    /// after the pin and the hash means their words were delivered.
    #[must_use]
    pub fn decode(req: &'a crate::IpcMessage) -> Option<Self>
    {
        let at = create_app_word(req.label);
        if req.label & CREATE_APP_OWN_PROGRAM != 0
        {
            let path = crate::name_block(req, at, CREATE_APP_PATH_MAX)?;
            return Some(Self::OwnProgram { path });
        }
        let (identifier, entry) = entry_names(req, at.saturating_add(2 * APP_DIGEST_WORDS))?;
        Some(Self::Entry {
            pin: digest_at(req, at),
            seal_hash: digest_at(req, at.saturating_add(APP_DIGEST_WORDS)),
            identifier,
            entry,
        })
    }

    /// Write the app block to `out` and return how many words it takes; the
    /// sender places them at [`create_app_word`] of its label, which sets
    /// [`CREATE_APP_OWN_PROGRAM`] exactly for [`Self::OwnProgram`]. `None`
    /// when a name is empty or past its longest, which procmgr would refuse.
    #[must_use]
    pub fn encode(&self, out: &mut [u64; APP_TARGET_MAX_WORDS]) -> Option<usize>
    {
        match *self
        {
            Self::OwnProgram { path } => put_name_block(out, 0, path, CREATE_APP_PATH_MAX),
            Self::Entry {
                pin,
                seal_hash,
                identifier,
                entry,
            } =>
            {
                if entry.is_empty() || entry.len() > CREATE_APP_ENTRY_MAX
                {
                    return None;
                }
                put_digest(out, 0, &pin)?;
                put_digest(out, APP_DIGEST_WORDS, &seal_hash)?;
                let next = put_name_block(
                    out,
                    2 * APP_DIGEST_WORDS,
                    identifier,
                    CREATE_APP_IDENTIFIER_MAX,
                )?;
                put_name_block(out, next, entry, CREATE_APP_ENTRY_MAX)
            }
        }
    }
}

/// Append `target`'s block to a [`CREATE_FROM_APP`] request labelled
/// `label` whose earlier words are already set ([`create_app_word`]).
/// `None` when `target` does not encode ([`AppTarget::encode`]) or its
/// form is not the one `label` selects ([`CREATE_APP_OWN_PROGRAM`]), which
/// procmgr would refuse.
#[must_use]
pub fn with_app_target(
    builder: crate::IpcMessageBuilder,
    label: u64,
    target: &AppTarget<'_>,
) -> Option<crate::IpcMessageBuilder>
{
    let own = matches!(target, AppTarget::OwnProgram { .. });
    if own != (label & CREATE_APP_OWN_PROGRAM != 0)
    {
        return None;
    }
    let mut block = [0u64; APP_TARGET_MAX_WORDS];
    let count = target.encode(&mut block)?;
    Some(builder.words(create_app_word(label), block.get(..count)?))
}

/// The identifier's name block at word `at` of `msg` and the entry's name
/// block directly after it, as an [`AppTarget::Entry`] and an
/// [`IdentityRecord`] lay them out: `None` when either does not decode
/// (`crate::name_block`).
pub(crate) fn entry_names(msg: &crate::IpcMessage, at: usize) -> Option<(&[u8], &[u8])>
{
    let identifier = crate::name_block(msg, at, CREATE_APP_IDENTIFIER_MAX)?;
    let entry_at = at
        .saturating_add(1)
        .saturating_add(identifier.len().div_ceil(8));
    let entry = crate::name_block(msg, entry_at, CREATE_APP_ENTRY_MAX)?;
    Some((identifier, entry))
}

/// Create a new process from an executable procmgr does not verify: an agent
/// of its creator (docs/application-model.md § Unsealed agents,
/// docs/signing.md § Code with no signer). Sent on the creator's own
/// procmgr cap, a client badge of kind 0; procmgr's request gate
/// ([`TABLE`]) refuses any other kind, a word count outside
/// [`CREATE_UNSEALED_MIN_WORDS`] to [`CREATE_UNSEALED_MAX_WORDS`], a cap count
/// outside 1 to 4 and a label with any of bits 48 to 63 set with
/// `gate::REQUEST_REFUSED`.
///
/// Label layout: bits `[16..38]` as for [`CREATE_FROM_FILE`], save that
/// [`CREATE_APP_REFUSED`]'s flags are refused with `INVALID_ARGUMENT`; bit 42
/// [`CREATE_CREATOR_NAMED`]; bits `[38..42]` and `[43..64]` reserved
/// ([`CREATE_UNSEALED_RESERVED_MASK`]). The child is loaded private, whatever
/// [`CREATE_PRIVATE_IMAGE`] says: an image no signature names shares no
/// frame with another process.
///
/// Data words as [`CREATE_FROM_FILE`]'s: word 0 the file's size, then the
/// [`ArgvEnvHeader`] when [`CREATE_ARGV_ENV`] is set, then the memory max
/// when [`CREATE_MEMORY_MAX`] is set, then at [`create_name_word`] a name
/// block (`crate::with_name_block`) holding the path the creator walked to
/// the file, 1 to [`CREATE_UNSEALED_PATH_MAX`] bytes ([`unsealed_path`]),
/// which the child's `ProcessInfo` names as its executable.
///
/// Caps as [`CREATE_FROM_FILE`]'s: `[file_cap, creator_endpoint?,
/// charge_node?, argv_env?, death_relay?]`, the file a node cap on the
/// creator's fs driver, which procmgr opens, reads once and closes, and
/// deletes on every outcome but a `procmgr_errors::BUSY` refusal, which
/// carries every cap back; procmgr deletes every cap the create does not
/// keep.
///
/// procmgr admits the create when the creator's tree carries the unsealed
/// mark ([`TREE_UNSEALED`]), the creator is no job root, and its recorded
/// identity came from an entry whose seal carries `runs-unsealed` or is an
/// agent's ([`IDENTITY_AGENT`]). It reads the file once into frames on the
/// child's account, at most [`READ_VERIFIED_IMAGE_MAX`] bytes, checks no
/// signature, and loads it as every create loads a body: a valid executable
/// for this machine whose release note this image serves. procmgr records
/// the creator's app record on the child, flagged [`IDENTITY_AGENT`]
/// ([`QUERY_IDENTITY`]), and gives it the app role alone as its signature
/// policy.
///
/// Reply as [`CREATE_FROM_APP`]'s: `data[0]` as for [`CREATE_FROM_FILE`],
/// and the caps `[launcher_handle, node_handle?]`; no capability of the
/// child's threads reaches the creator, and no process handle.
///
/// Refusals: `INVALID_ARGUMENT` for a request that does not decode or sets a
/// refused or reserved flag, or a file of no bytes or past
/// [`READ_VERIFIED_IMAGE_MAX`]; `UNAUTHORIZED` from a creator whose
/// signature policy does not hold the app role, or that the rule above does
/// not admit; `procmgr_errors::BUSY` as for [`READ_VERIFIED`];
/// `INVALID_ELF` and `RELEASE_NOT_SERVED` for a body its check refuses; and
/// the create's codes. Specified in `services/procmgr/docs/ipc-interface.md`
/// § Label 62: `CREATE_UNSEALED`.
pub const CREATE_UNSEALED: u64 = 62;

/// Still-reserved bits 38 to 41 and `[43..64]` of a [`CREATE_UNSEALED`]
/// label, which procmgr refuses (`INVALID_ARGUMENT`), its request gate first
/// for bits 48 to 63.
pub const CREATE_UNSEALED_RESERVED_MASK: u64 = !((1 << 38) - 1) & !CREATE_CREATOR_NAMED;

/// The longest path a [`CREATE_UNSEALED`] request carries: the bound of the
/// executable's path in a `ProcessInfo` (`process_abi::EXEC_PATH_MAX`),
/// which procmgr asserts equal.
pub const CREATE_UNSEALED_PATH_MAX: usize = 255;

/// The most data words a [`CREATE_UNSEALED`] request carries: the file's
/// size, the argv/env header, the memory max, and the path's length word and
/// its longest path.
pub const CREATE_UNSEALED_MAX_WORDS: usize =
    CREATE_FIRST_WORD + ARGV_ENV_HEADER_WORDS + 1 + 1 + CREATE_UNSEALED_PATH_MAX.div_ceil(8);

/// The fewest data words a [`CREATE_UNSEALED`] request carries: the file's
/// size, the path's length word and one word of path.
pub const CREATE_UNSEALED_MIN_WORDS: usize = CREATE_FIRST_WORD + 2;

const _: () = core::assert!(
    CREATE_UNSEALED_MAX_WORDS <= crate::MSG_DATA_WORDS_MAX
        && CREATE_UNSEALED_MIN_WORDS == 3
        && CREATE_UNSEALED_MAX_WORDS == 39
);

/// The path a [`CREATE_UNSEALED`] request `req` carries in its name block
/// ([`create_name_word`]): `None` when the request delivers no length word,
/// the length is zero or above [`CREATE_UNSEALED_PATH_MAX`], or the words
/// delivered do not cover the path's bytes.
#[must_use]
pub fn unsealed_path(req: &crate::IpcMessage) -> Option<&[u8]>
{
    crate::name_block(req, create_name_word(req.label), CREATE_UNSEALED_PATH_MAX)
}

/// Append the name block for `path` to a [`CREATE_UNSEALED`] request
/// labelled `label` whose earlier words are already set
/// ([`create_name_word`]). `None` when `path` is empty or longer than
/// [`CREATE_UNSEALED_PATH_MAX`], which procmgr would refuse.
#[must_use]
pub fn with_unsealed_path(
    builder: crate::IpcMessageBuilder,
    label: u64,
    path: &[u8],
) -> Option<crate::IpcMessageBuilder>
{
    crate::with_name_block(
        builder,
        create_name_word(label),
        path,
        CREATE_UNSEALED_PATH_MAX,
    )
}

/// Ask procmgr which app a process was created from: the sender's own when
/// sent on its own procmgr cap, a client badge of kind 0, or its child's when
/// sent on the child's process handle, of kind [`PROCESS_HANDLE`], or on its
/// launcher handle carrying [`LAUNCHER_RIGHT_QUERY`]. procmgr's request gate
/// ([`TABLE`]) refuses any other badge, and a request of other than one
/// data word or with a cap, with `gate::REQUEST_REFUSED`.
///
/// `data[0]` selects the record: [`IDENTITY_OF_APP`] the app's identity,
/// [`IDENTITY_OF_INTERPRETER`] the interpreter's of an interpreted entry; any
/// other value is refused `INVALID_ARGUMENT`. Replies `SUCCESS` with the
/// [`IdentityAnswer`] in its data words: one word, zero, when the process has
/// no such record (a process not created from an app, or the interpreter of
/// an entry that is not interpreted); otherwise the record
/// ([`IdentityRecord`]), with the scope the process's tree gives the record's
/// root and the root's label ([`RootScope`]), which procmgr reads from the
/// boot store and the tree's anchor set as it answers. A record at its longest
/// fills every data word of the reply ([`IDENTITY_REPLY_MAX_WORDS`]).
/// `INVALID_BADGE` when no live process has the badge, `SIGNATURE_REFUSED`
/// when the tree's set no longer reads as one set.
/// Specified in `services/procmgr/docs/ipc-interface.md` § Label 40:
/// `QUERY_IDENTITY`.
pub const QUERY_IDENTITY: u64 = 40;

/// [`QUERY_IDENTITY`] selector: the app the process was created from.
pub const IDENTITY_OF_APP: u64 = 0;

/// [`QUERY_IDENTITY`] selector: the interpreter that runs the process's
/// interpreted entry.
pub const IDENTITY_OF_INTERPRETER: u64 = 1;

/// [`QUERY_IDENTITY`] reply flag (bit 0): a record follows the flags word.
pub const IDENTITY_RECORDED: u64 = 1;

/// [`QUERY_IDENTITY`] reply flag (bit 1): the process's entry is
/// interpreted, so [`IDENTITY_OF_INTERPRETER`] answers a record.
pub const IDENTITY_INTERPRETED: u64 = 1 << 1;

/// [`QUERY_IDENTITY`] reply flag (bit 2): the process runs a program of its
/// creator's app ([`CREATE_APP_OWN_PROGRAM`]), and the record is its
/// creator's, under whose view it runs.
pub const IDENTITY_OWN_PROGRAM: u64 = 1 << 2;

/// [`QUERY_IDENTITY`] reply flag (bit 3): the process is an agent of the
/// record's app ([`CREATE_UNSEALED`]): it runs an executable procmgr did not
/// verify, and the record is its creator's, under whose view it runs.
pub const IDENTITY_AGENT: u64 = 1 << 3;

/// Every [`QUERY_IDENTITY`] reply flag.
pub const IDENTITY_FLAGS: u64 =
    IDENTITY_RECORDED | IDENTITY_INTERPRETED | IDENTITY_OWN_PROGRAM | IDENTITY_AGENT;

/// A root's trust scope (bit 0): the boot store holds it, so it verifies
/// every process of every tree (docs/signing.md § Scopes).
pub const TRUST_SCOPE_SYSTEM: u64 = 1;

/// A root's trust scope (bit 1): the anchor set of the process's tree holds
/// it, from a trust file of the machine's statement ([`TRUST_EXTEND`]).
pub const TRUST_SCOPE_MACHINE: u64 = 1 << 1;

/// A root's trust scope (bit 2): an owner's. No tree's anchor set holds an
/// owner's root, so no reply names this scope.
pub const TRUST_SCOPE_OWNER: u64 = 1 << 2;

/// Every trust scope.
pub const TRUST_SCOPES: u64 = TRUST_SCOPE_SYSTEM | TRUST_SCOPE_MACHINE | TRUST_SCOPE_OWNER;

/// The longest root label a [`RootScope`] carries: an anchor's label at its
/// longest (`objsig::LABEL_LEN`).
pub const ROOT_LABEL_MAX: usize = 32;

/// The data words of a [`RootScope`]: the scope, then the label's
/// [`ROOT_LABEL_MAX`] bytes.
pub const ROOT_SCOPE_WORDS: usize = 1 + ROOT_LABEL_MAX / 8;

/// The scope a process's tree gives a root and the root's label, as
/// [`QUERY_IDENTITY`] and [`QUERY_ROOT`] answer them: the boot store's
/// anchor makes the root a system root, whatever else lists it, and the tree's
/// anchor set a machine root; a root neither holds, or that the boot store
/// revokes, has no scope.
///
/// On the wire: one word, the scope, then the label in [`ROOT_LABEL_MAX`]
/// bytes, NUL-padded, in little-endian words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RootScope<'a>
{
    /// One bit of [`TRUST_SCOPES`], or 0 when the tree holds no such root or
    /// the boot store revokes it.
    pub scope: u64,
    /// The root's label: the boot store anchor's for a system root, the
    /// trust file's for a machine root; 1 to [`ROOT_LABEL_MAX`] bytes with
    /// no NUL for a scope, empty for none. procmgr gives it as the anchor
    /// holds it, whose parsers took UTF-8 only; a reader that shows it reads
    /// it as text.
    pub label: &'a [u8],
}

impl<'a> RootScope<'a>
{
    /// No scope: the tree holds no such root, or the boot store revokes it.
    pub const NONE: RootScope<'static> = RootScope {
        scope: 0,
        label: &[],
    };

    /// Whether `scope` and `label` make a scope the wire carries: no scope
    /// with no label, or one bit of [`TRUST_SCOPES`] with a label of 1 to
    /// [`ROOT_LABEL_MAX`] bytes and no NUL.
    #[must_use]
    pub fn is_valid(&self) -> bool
    {
        Self::shape_is_valid(self.scope, self.label.len()) && !self.label.contains(&0)
    }

    /// Whether `scope` with a label of `len` bytes, none of them NUL, makes
    /// a valid scope ([`Self::is_valid`]).
    fn shape_is_valid(scope: u64, len: usize) -> bool
    {
        if scope == 0
        {
            return len == 0;
        }
        scope & !TRUST_SCOPES == 0 && scope.is_power_of_two() && len != 0 && len <= ROOT_LABEL_MAX
    }

    /// The scope at data words `at` to `at + ROOT_SCOPE_WORDS - 1` of
    /// `msg`, the label its bytes up to the first NUL: `None` when `msg`
    /// does not deliver those words, a byte after the label's first NUL is
    /// not NUL, or what is read is no valid scope ([`Self::is_valid`]).
    #[must_use]
    pub fn decode(msg: &'a crate::IpcMessage, at: usize) -> Option<Self>
    {
        if at.checked_add(ROOT_SCOPE_WORDS)? > msg.word_count()
        {
            return None;
        }
        // The label's bytes are judged in a copy read word by word, and the
        // message's bytes are only borrowed for the label once its length is
        // known: a search over the message's byte view costs a bounded
        // verification far more than one over a local array.
        let mut bytes = [0u8; ROOT_LABEL_MAX];
        for (chunk, word) in bytes
            .as_chunks_mut::<8>()
            .0
            .iter_mut()
            .zip(at.checked_add(1)?..)
        {
            *chunk = msg.word(word).to_le_bytes();
        }
        let len = bytes
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(ROOT_LABEL_MAX);
        let padded = bytes
            .iter()
            .enumerate()
            .all(|(index, &byte)| index < len || byte == 0);
        let scope = msg.word(at);
        if !padded || !Self::shape_is_valid(scope, len)
        {
            return None;
        }
        let first = at.checked_add(1)?.checked_mul(8)?;
        let label = msg.data_bytes().get(first..first.checked_add(len)?)?;
        Some(Self { scope, label })
    }

    /// Write the scope to `out` from word `at` and return the word after
    /// it. `None` when it is no valid scope ([`Self::is_valid`]) or `out`
    /// cannot hold it.
    #[must_use]
    pub fn encode(&self, out: &mut [u64], at: usize) -> Option<usize>
    {
        if !self.is_valid()
        {
            return None;
        }
        let end = at.checked_add(ROOT_SCOPE_WORDS)?;
        let (scope, label) = out.get_mut(at..end)?.split_first_mut()?;
        *scope = self.scope;
        let mut bytes = [0u8; ROOT_LABEL_MAX];
        bytes
            .get_mut(..self.label.len())?
            .copy_from_slice(self.label);
        for (word, chunk) in label.iter_mut().zip(bytes.as_chunks::<8>().0)
        {
            *word = u64::from_le_bytes(*chunk);
        }
        Some(end)
    }
}

/// The data word of a [`QUERY_IDENTITY`] record that starts its app block:
/// past the flags and the root's scope.
pub const IDENTITY_TARGET_WORD: usize = 1 + ROOT_SCOPE_WORDS;

/// The most data words a [`QUERY_IDENTITY`] reply carries: the flags, the
/// root's scope and label, the pin, the hash, and the identifier's and the
/// entry's name blocks at their longest. That is every data word a message
/// carries: a field added to the reply needs another layout.
pub const IDENTITY_REPLY_MAX_WORDS: usize = IDENTITY_TARGET_WORD + APP_TARGET_MAX_WORDS;

const _: () = core::assert!(
    IDENTITY_REPLY_MAX_WORDS == crate::MSG_DATA_WORDS_MAX
        && ROOT_SCOPE_WORDS == 5
        && ROOT_LABEL_MAX % 8 == 0
);

/// A record procmgr keeps of an app a process was created from; for the
/// interpreter's, `entry` is the interpreter's entry and `flags` hold
/// [`IDENTITY_RECORDED`] alone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdentityRecord<'a>
{
    /// The reply's flags, [`IDENTITY_RECORDED`] among them.
    pub flags: u64,
    /// The scope the process's tree gives the root `pin` pins, and its label.
    pub root: RootScope<'a>,
    /// The pin of the root the app's seal chains to.
    pub pin: [u8; 64],
    /// The seal hash procmgr verified.
    pub seal_hash: [u8; 64],
    /// The app's identifier.
    pub identifier: &'a [u8],
    /// The entry's name.
    pub entry: &'a [u8],
}

/// A [`QUERY_IDENTITY`] reply's data words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentityAnswer<'a>
{
    /// The process has no such record: one word, zero.
    Unrecorded,
    /// The record: the flags word, the root's scope ([`RootScope`]), then
    /// from [`IDENTITY_TARGET_WORD`] the pin, the hash and the two name
    /// blocks laid out as an [`AppTarget::Entry`] block.
    Recorded(IdentityRecord<'a>),
}

impl<'a> IdentityAnswer<'a>
{
    /// The answer the reply `reply` carries: `None` when it delivers no
    /// flags word, its flags hold a bit outside [`IDENTITY_FLAGS`] or are
    /// not zero without [`IDENTITY_RECORDED`], or a record's root scope does
    /// not decode ([`RootScope::decode`]) or its name blocks do not decode as
    /// [`AppTarget::decode`] reads them.
    #[must_use]
    pub fn decode(reply: &'a crate::IpcMessage) -> Option<Self>
    {
        if reply.word_count() == 0
        {
            return None;
        }
        let flags = reply.word(0);
        if flags & !IDENTITY_FLAGS != 0
        {
            return None;
        }
        if flags & IDENTITY_RECORDED == 0
        {
            return (flags == 0).then_some(Self::Unrecorded);
        }
        let root = RootScope::decode(reply, 1)?;
        let (identifier, entry) = entry_names(reply, IDENTITY_TARGET_WORD + 2 * APP_DIGEST_WORDS)?;
        Some(Self::Recorded(IdentityRecord {
            flags,
            root,
            pin: digest_at(reply, IDENTITY_TARGET_WORD),
            seal_hash: digest_at(reply, IDENTITY_TARGET_WORD + APP_DIGEST_WORDS),
            identifier,
            entry,
        }))
    }

    /// Write the answer's data words to `out` and return how many there are.
    /// `None` for a record whose flags lack [`IDENTITY_RECORDED`] or hold a
    /// bit outside [`IDENTITY_FLAGS`], whose root scope is not valid
    /// ([`RootScope::is_valid`]), or whose names are empty or past their
    /// longest.
    #[must_use]
    pub fn encode(&self, out: &mut [u64; IDENTITY_REPLY_MAX_WORDS]) -> Option<usize>
    {
        let record = match *self
        {
            Self::Unrecorded =>
            {
                *out.first_mut()? = 0;
                return Some(1);
            }
            Self::Recorded(record) => record,
        };
        if record.flags & IDENTITY_RECORDED == 0 || record.flags & !IDENTITY_FLAGS != 0
        {
            return None;
        }
        *out.first_mut()? = record.flags;
        record.root.encode(out, 1)?;
        let block: &mut [u64; APP_TARGET_MAX_WORDS] =
            out.get_mut(IDENTITY_TARGET_WORD..)?.try_into().ok()?;
        let target = AppTarget::Entry {
            pin: record.pin,
            seal_hash: record.seal_hash,
            identifier: record.identifier,
            entry: record.entry,
        };
        target
            .encode(block)
            .map(|count| count.saturating_add(IDENTITY_TARGET_WORD))
    }
}

/// Write the name block of `name` at word `at` of `out`, as
/// `crate::with_name_block` lays it out, and return the word after it.
/// `None` when `name` is empty or longer than `max`, or `out` cannot hold the
/// block.
pub(crate) fn put_name_block(out: &mut [u64], at: usize, name: &[u8], max: usize) -> Option<usize>
{
    if name.is_empty() || name.len() > max
    {
        return None;
    }
    let words = name.len().div_ceil(8);
    let (len, rest) = out.get_mut(at..)?.split_first_mut()?;
    *len = name.len() as u64;
    for (word, bytes) in rest.get_mut(..words)?.iter_mut().zip(name.chunks(8))
    {
        let mut chunk = [0u8; 8];
        chunk.get_mut(..bytes.len())?.copy_from_slice(bytes);
        *word = u64::from_le_bytes(chunk);
    }
    Some(at.saturating_add(1).saturating_add(words))
}

/// Write `digest` to the [`APP_DIGEST_WORDS`] words of `out` from word `at`,
/// each word's bytes little-endian. `None` when `out` cannot hold them.
pub(crate) fn put_digest(out: &mut [u64], at: usize, digest: &[u8; 64]) -> Option<()>
{
    let words = out.get_mut(at..at.checked_add(APP_DIGEST_WORDS)?)?;
    for (word, chunk) in words.iter_mut().zip(digest.as_chunks::<8>().0)
    {
        *word = u64::from_le_bytes(*chunk);
    }
    Some(())
}

/// The 64 bytes of [`APP_DIGEST_WORDS`] data words of `req` from word
/// `first`, each word's bytes little-endian; a word the request does not
/// deliver reads as zero (`crate::IpcMessage::word`).
pub(crate) fn digest_at(req: &crate::IpcMessage, first: usize) -> [u8; 64]
{
    let mut out = [0u8; 64];
    for (i, chunk) in out.as_chunks_mut::<8>().0.iter_mut().enumerate()
    {
        *chunk = req.word(first.saturating_add(i)).to_le_bytes();
    }
    out
}

/// Make a narrower handle of the process a launcher handle names, sent on a
/// [`LAUNCHER_HANDLE`] badge carrying [`LAUNCHER_RIGHT_NARROW`]; procmgr's
/// request gate ([`TABLE`]) refuses any other badge, and a request
/// that is not 2 data words and no capability, with `gate::REQUEST_REFUSED`.
/// `data[0]` is the kind of the handle asked for and `data[1]` its rights in
/// that kind's bits ([`NarrowRequest`]): a launcher handle
/// ([`LAUNCHER_HANDLE`]) with rights of [`LAUNCHER_RIGHTS`], or a
/// job-control handle ([`JOB_CONTROL_HANDLE`]) with rights of
/// [`JOB_CONTROL_RIGHTS`], each standing for the launcher right of its name
/// ([`launcher_rights_for`]).
///
/// Reply `SUCCESS` with `cap[0]` a SEND badged with the kind and the rights
/// asked for over the sender's identity, the same process; procmgr keeps
/// nothing for it. Refusals: `INVALID_ARGUMENT` for a kind procmgr does not
/// narrow to, or a rights bit that kind does not define; `UNAUTHORIZED` for
/// a right the sender's handle lacks, so no handle is wider than the one it
/// was narrowed from; `INVALID_BADGE` when the handle names neither a live
/// process nor a live job, so a success is no proof that the process lives:
/// the job a process was the first of is still named by its handle once the
/// process has ended; `OUT_OF_MEMORY` when the handle cannot be derived.
/// Specified in
/// `services/procmgr/docs/ipc-interface.md` § Label 45: `NARROW`.
pub const NARROW: u64 = 45;

/// The data words of a [`NARROW`] request: the kind, then the rights.
pub const NARROW_WORDS: usize = 2;

/// A [`NARROW`] request: the kind and the rights of the handle asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NarrowRequest
{
    /// The kind of the handle asked for: [`LAUNCHER_HANDLE`] or
    /// [`JOB_CONTROL_HANDLE`].
    pub kind: Kind,
    /// Its rights, within the rights [`narrowed_rights`] gives the kind.
    pub rights: Rights,
}

impl NarrowRequest
{
    /// The request `req` carries: exactly [`NARROW_WORDS`] data words,
    /// `data[0]` a kind procmgr narrows to and `data[1]` rights within that
    /// kind's ([`narrowed_rights`]). `None` for any other request, which
    /// procmgr refuses with `INVALID_ARGUMENT`.
    #[must_use]
    pub fn decode(req: &crate::IpcMessage) -> Option<Self>
    {
        if req.word_count() != NARROW_WORDS
        {
            return None;
        }
        let kind = u8::try_from(req.word(0)).ok().and_then(Kind::from_code)?;
        let rights = u16::try_from(req.word(1)).ok().and_then(Rights::from_raw)?;
        narrowed_rights(kind)
            .filter(|defined| defined.contains(rights))
            .map(|_| Self { kind, rights })
    }

    /// The request's data words, as [`Self::decode`] reads them.
    #[must_use]
    pub fn words(&self) -> [u64; NARROW_WORDS]
    {
        [u64::from(self.kind.code()), u64::from(self.rights.raw())]
    }
}

/// The rights a handle of `kind` that [`NARROW`] makes may carry:
/// [`LAUNCHER_RIGHTS`] for a launcher handle, [`JOB_CONTROL_RIGHTS`] for a
/// job-control handle; `None` for a kind procmgr does not narrow to.
#[must_use]
pub fn narrowed_rights(kind: Kind) -> Option<Rights>
{
    if kind == LAUNCHER_HANDLE
    {
        Some(LAUNCHER_RIGHTS)
    }
    else if kind == JOB_CONTROL_HANDLE
    {
        Some(JOB_CONTROL_RIGHTS)
    }
    else
    {
        None
    }
}

/// The launcher rights a handle of `kind` carrying `rights` stands for,
/// which the launcher a [`NARROW`] is sent on must carry: `rights` for a
/// launcher handle, the launcher right of each job-control right's name for a
/// job-control handle, so `NARROW` never makes a handle wider than its
/// sender's; `None` for a kind procmgr does not narrow to.
#[must_use]
pub fn launcher_rights_for(kind: Kind, rights: Rights) -> Option<Rights>
{
    if kind == LAUNCHER_HANDLE
    {
        Some(rights)
    }
    else if kind == JOB_CONTROL_HANDLE
    {
        Some(
            JOB_RIGHT_NAMES
                .iter()
                .filter(|(job, _)| rights.contains(*job))
                .fold(Rights::NONE, |sum, (_, launcher)| sum.union(*launcher)),
        )
    }
    else
    {
        None
    }
}

/// Stop the process a handle names: procmgr holds its address space, so
/// none of its threads executes a user instruction until a [`CONTINUE`], and
/// a call one of them has in flight completes and returns after it
/// (docs/process-lifecycle.md § Stop, Capture and Dump Holds). Sent on a launcher
/// handle carrying [`LAUNCHER_RIGHT_STOP`], a job-control handle carrying
/// [`JOB_RIGHT_STOP`], or a process handle, with no data word and no
/// capability; procmgr's request gate ([`TABLE`]) refuses any other
/// request with `gate::REQUEST_REFUSED`.
///
/// Replies `SUCCESS` once the space is held, and posts a stop
/// ([`OBSERVE_CAUSE_REQUESTED`]) to the process's observers that asked for
/// stops and continues ([`OBSERVE`], [`OBSERVE_TRANSITIONS`]); a process
/// already stopped is answered `SUCCESS` with nothing posted.
/// Refusals: `INVALID_BADGE` when the handle names no live process, or the
/// process ended during the stop; `SPACE_HELD` when a hold procmgr did not
/// take holds the space; `OUT_OF_MEMORY` when procmgr's `CSpace` refused
/// the copy of the space's cap the hold names.
///
/// On a handle that names a job (its identity the badge of a live job's first
/// process), it stops the job: every member, as one process is stopped, and
/// each member started while the job is stopped. The job's own observers that
/// asked for stops and continues are posted one stop of it too. Specified in
/// `services/procmgr/docs/ipc-interface.md` § Label 41: `STOP` and § Jobs.
pub const STOP: u64 = 41;

/// Continue a stopped process: procmgr ends the stop and releases its hold of
/// the space, unless a capture or a dump holds it, whose end releases it then
/// (docs/process-lifecycle.md § Stop, Capture and Dump Holds). Sent as [`STOP`]
/// is, on a handle carrying [`LAUNCHER_RIGHT_CONTINUE`] or
/// [`JOB_RIGHT_CONTINUE`], or on a process handle.
///
/// Replies `SUCCESS`, and posts a continue ([`OBSERVE_CAUSE_REQUESTED`]) to
/// the process's observers that asked for stops and continues
/// ([`OBSERVE_TRANSITIONS`]); a process not stopped is answered `SUCCESS`
/// with nothing posted; a release the kernel refuses, of a space whose teardown
/// began, commits as made. `INVALID_BADGE` when the handle names no live
/// process; `OUT_OF_MEMORY` when procmgr's `CSpace` refused the copy of the
/// space's cap the release names, the process staying stopped. On a handle
/// that names a job it continues every member, as [`STOP`] stops them.
/// Specified in `services/procmgr/docs/ipc-interface.md` § Label 42:
/// `CONTINUE` and § Jobs.
pub const CONTINUE: u64 = 42;

/// Bind an observer of the process a handle names: `data[0]` is the
/// observer's correlator, `data[1]`, when sent, its flags
/// ([`ObserveRequest`]), and `cap[0]` the POST cap of an event queue.
/// procmgr posts to the queue the end of the process, and each stop and
/// continue of it too when the flags carry [`OBSERVE_TRANSITIONS`], one
/// [`ObserverEvent`] each with the correlator as its tag, and drops the
/// observer once the end is posted: an observer bound without the flag is
/// posted one entry in its life. On a handle that names a job (its identity
/// the badge of a live job's first process) the observer is the job's, not the
/// first process's: the end posted is the job's, after its last process ended,
/// with cause [`OBSERVE_CAUSE_JOB_ENDED`] and code 0, and the stops and
/// continues are the job's (§ Jobs of the document below). Sent on a launcher
/// handle carrying [`LAUNCHER_RIGHT_OBSERVE`], a job-control handle carrying
/// [`JOB_RIGHT_OBSERVE`], or a process handle, with one or two data words and
/// one capability; procmgr's request gate ([`TABLE`]) refuses any other
/// request.
///
/// Replies `SUCCESS`. Refusals: `INVALID_ARGUMENT` when `cap[0]` is no event
/// queue cap carrying POST, or the flags set a bit other than
/// [`OBSERVE_TRANSITIONS`]; `LIMIT` when the process, or the job, has
/// `process_table::observers::OBSERVERS_MAX` observers already;
/// `INVALID_BADGE` when the handle names no live process; `OUT_OF_MEMORY`
/// when procmgr's heap or its `CSpace` refuses the observer. The cap of a
/// refused request is deleted. Specified in
/// `services/procmgr/docs/ipc-interface.md` § Label 44: `OBSERVE`.
pub const OBSERVE: u64 = 44;

/// Stop the sender itself: sent on the sender's own procmgr cap, a client
/// badge (kind 0), with no data word and no capability. procmgr holds the
/// sender's space while the sender waits in this call, then replies; the
/// reply reaches the sender after a [`CONTINUE`] (docs/process-lifecycle.md
/// § Stop, Capture and Dump Holds).
///
/// Replies `SUCCESS`, and posts a stop ([`OBSERVE_CAUSE_SELF`]) to the
/// sender's observers that asked for stops and continues
/// ([`OBSERVE_TRANSITIONS`]); a sender already stopped is answered `SUCCESS`
/// with nothing posted. `INVALID_BADGE` when the badge names no live process;
/// `SPACE_HELD` and `OUT_OF_MEMORY` as for [`STOP`]. Specified in
/// `services/procmgr/docs/ipc-interface.md` § Label 46: `STOP_SELF`.
pub const STOP_SELF: u64 = 46;

/// Interrupt the process a handle names: procmgr queues `data[0]`, an opaque
/// code below 2^32, on the process's event queue ([`TAKE_EVENTS`]) and posts
/// the code to its main thread as an any-instruction upcall
/// (`SYS_THREAD_POST_UPCALL`); `data[1]` is the default procmgr applies when
/// the thread cannot take the upcall ([`InterruptDefault`]). Sent on a
/// launcher handle carrying [`LAUNCHER_RIGHT_INTERRUPT`], a job-control
/// handle carrying [`JOB_RIGHT_INTERRUPT`], or a process handle, with
/// [`INTERRUPT_WORDS`] data words and no capability; procmgr's request gate
/// ([`TABLE`]) refuses any other request with
/// `gate::REQUEST_REFUSED`. The upcall of a stopped process is delivered
/// after its [`CONTINUE`] (docs/process-lifecycle.md § Stop, Capture and
/// Dump Holds). On a handle that names a job (its identity the badge of a live
/// job's first process) the interrupt is made on every member, and the reply
/// says that a default applied when one member's did
/// (`services/procmgr/docs/ipc-interface.md` § Jobs).
///
/// Replies `SUCCESS` with `data[0]` [`INTERRUPT_POSTED`] when the upcall is
/// posted or one is already pending, or [`INTERRUPT_DEFAULT_APPLIED`] when the
/// main thread has no upcall class bound, has not started, or has exited, and
/// the default was applied: nothing more for [`InterruptDefault::None`], a stop
/// as [`STOP`] makes, posted with [`OBSERVE_CAUSE_INTERRUPTED`] and the
/// code, for [`InterruptDefault::Stop`], or a destroy as `DESTROY_PROCESS`
/// makes, its end posted with [`OBSERVE_CAUSE_INTERRUPTED`] and the code,
/// for [`InterruptDefault::Destroy`]. Refusals: `INVALID_ARGUMENT` for a
/// code of 2^32 or more or an unknown default; `INVALID_BADGE` when the
/// handle names no live process; `SPACE_HELD` and `OUT_OF_MEMORY` as for
/// [`STOP`], from the stop default. Specified in
/// `services/procmgr/docs/ipc-interface.md` § Label 43: `INTERRUPT`.
pub const INTERRUPT: u64 = 43;

/// The data words of an [`INTERRUPT`] request: the code, then the default.
pub const INTERRUPT_WORDS: usize = 2;

/// [`INTERRUPT`]'s reply word: the upcall was posted, or one was already
/// pending; the code is queued either way.
pub const INTERRUPT_POSTED: u64 = 0;

/// [`INTERRUPT`]'s reply word: the main thread could not take the upcall,
/// and the request's default was applied; the code is queued.
pub const INTERRUPT_DEFAULT_APPLIED: u64 = 1;

/// What procmgr does for an [`INTERRUPT`] whose upcall the process cannot
/// take: no upcall class is bound to its main thread, or the thread exited.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InterruptDefault
{
    /// Nothing: the code stays queued for a later [`TAKE_EVENTS`].
    None,
    /// Stop the process as [`STOP`] does, the stop's cause
    /// [`OBSERVE_CAUSE_INTERRUPTED`].
    Stop,
    /// Destroy the process as `DESTROY_PROCESS` does, the end's cause
    /// [`OBSERVE_CAUSE_INTERRUPTED`].
    Destroy,
}

impl InterruptDefault
{
    /// The default's code in `data[1]`.
    #[must_use]
    pub const fn code(self) -> u64
    {
        match self
        {
            Self::None => 0,
            Self::Stop => 1,
            Self::Destroy => 2,
        }
    }

    /// The default `code` names; `None` for any other code.
    #[must_use]
    pub const fn from_code(code: u64) -> Option<Self>
    {
        match code
        {
            0 => Some(Self::None),
            1 => Some(Self::Stop),
            2 => Some(Self::Destroy),
            _ => None,
        }
    }
}

/// An [`INTERRUPT`] request: the code and the default.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InterruptRequest
{
    /// The code queued and posted with the upcall.
    pub code: u32,
    /// What procmgr does when the upcall cannot be taken.
    pub default: InterruptDefault,
}

impl InterruptRequest
{
    /// The request `req` carries: exactly [`INTERRUPT_WORDS`] data words,
    /// `data[0]` below 2^32 and `data[1]` a default's code. `None` for any
    /// other request, which procmgr refuses with `INVALID_ARGUMENT`.
    #[must_use]
    pub fn decode(req: &crate::IpcMessage) -> Option<Self>
    {
        if req.word_count() != INTERRUPT_WORDS
        {
            return None;
        }
        Some(Self {
            code: u32::try_from(req.word(0)).ok()?,
            default: InterruptDefault::from_code(req.word(1))?,
        })
    }

    /// The request's data words, as [`Self::decode`] reads them.
    #[must_use]
    pub fn words(&self) -> [u64; INTERRUPT_WORDS]
    {
        [u64::from(self.code), self.default.code()]
    }
}

/// Take the sender's queued events: sent on the sender's own procmgr cap, a
/// client badge (kind 0), with no data word and no capability. procmgr
/// queues each [`INTERRUPT`]'s code on the process's queue, at most
/// [`EVENTS_MAX`] of them, dropping the oldest past that and counting the
/// drops.
///
/// Replies `SUCCESS` with the queue's state ([`TakenEvents`]): `data[0]`
/// the count of codes dropped since the last take, saturating, then the
/// queued codes, oldest first; the queue and the count are empty after it.
/// `INVALID_BADGE` when the badge names no live process. Specified in
/// `services/procmgr/docs/ipc-interface.md` § Label 47: `TAKE_EVENTS`.
pub const TAKE_EVENTS: u64 = 47;

/// The codes a process's event queue holds at most
/// (`process_table::events`); a [`TAKE_EVENTS`] reply carries at most
/// this many after its count word.
pub const EVENTS_MAX: usize = 16;

const _: () = core::assert!(EVENTS_MAX < crate::MSG_DATA_WORDS_MAX);

/// A [`TAKE_EVENTS`] reply: the count of dropped codes and the queued codes,
/// oldest first; the default is no drop and no code.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TakenEvents
{
    /// The codes dropped since the last take, saturating.
    pub dropped: u64,
    codes: [u32; EVENTS_MAX],
    len: usize,
}

impl TakenEvents
{
    /// The reply of `dropped` drops and the `codes`, oldest first; `None`
    /// for more than [`EVENTS_MAX`] codes.
    #[must_use]
    pub fn new(dropped: u64, codes: &[u32]) -> Option<Self>
    {
        let mut taken = Self {
            dropped,
            codes: [0; EVENTS_MAX],
            len: codes.len(),
        };
        taken.codes.get_mut(..codes.len())?.copy_from_slice(codes);
        Some(taken)
    }

    /// The queued codes, oldest first.
    #[must_use]
    pub fn codes(&self) -> &[u32]
    {
        self.codes.get(..self.len).unwrap_or(&[])
    }

    /// The reply's data words: the count, then the codes.
    #[must_use]
    pub fn words(&self) -> ([u64; EVENTS_MAX + 1], usize)
    {
        let mut words = [0u64; EVENTS_MAX + 1];
        if let Some((count, rest)) = words.split_first_mut()
        {
            *count = self.dropped;
            for (word, &code) in rest.iter_mut().zip(self.codes())
            {
                *word = u64::from(code);
            }
        }
        (words, self.len.saturating_add(1))
    }

    /// The reply `reply` carries: at least the count word and at most
    /// [`EVENTS_MAX`] codes after it, each below 2^32; `None` otherwise.
    #[must_use]
    pub fn decode(reply: &crate::IpcMessage) -> Option<Self>
    {
        let len = reply.word_count().checked_sub(1)?;
        if len > EVENTS_MAX
        {
            return None;
        }
        let mut codes = [0u32; EVENTS_MAX];
        for (code, i) in codes.iter_mut().zip(1..=len)
        {
            *code = u32::try_from(reply.word(i)).ok()?;
        }
        Some(Self {
            dropped: reply.word(0),
            codes,
            len,
        })
    }
}

/// End the sender as the cause and code it states: sent on the sender's own
/// procmgr cap, a client badge (kind 0), with [`EXIT_AS_WORDS`] data words
/// and no capability: `data[0]` the cause, [`OBSERVE_CAUSE_EXITED`],
/// [`OBSERVE_CAUSE_DESTROYED`] or [`OBSERVE_CAUSE_INTERRUPTED`], and
/// `data[1]` the code, below 2^32. A runtime that stands in for another
/// process states that process's end. procmgr ends the sender as its exit
/// ends it: its children take its parent, or are destroyed when it was
/// created contained (docs/process-lifecycle.md § Process Death).
///
/// Its observers ([`OBSERVE`]) are posted an end with the stated cause and
/// code, marked stated ([`ObserverEvent::stated`]). Its death relay, its end
/// queue, logd and `QUERY_PROCESS` carry the exit reason
/// [`ExitAsRequest::exit_reason`] gives, so no process states a fault or a
/// kill there. The reply finds the sender ended. `INVALID_ARGUMENT` for an
/// unknown cause or a code of 2^32 or more; `INVALID_BADGE` when the badge
/// names no live process. Specified in
/// `services/procmgr/docs/ipc-interface.md` § Label 48: `EXIT_AS`.
pub const EXIT_AS: u64 = 48;

/// The data words of an [`EXIT_AS`] request: the cause, then the code.
pub const EXIT_AS_WORDS: usize = 2;

/// An [`EXIT_AS`] request: the cause and the code the sender's end states.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExitAsRequest
{
    /// [`OBSERVE_CAUSE_EXITED`], [`OBSERVE_CAUSE_DESTROYED`] or
    /// [`OBSERVE_CAUSE_INTERRUPTED`].
    pub cause: u8,
    /// The code the cause gives.
    pub code: u32,
}

impl ExitAsRequest
{
    /// The request `req` carries: exactly [`EXIT_AS_WORDS`] data words,
    /// `data[0]` an end's cause and `data[1]` below 2^32. `None` for any
    /// other request, which procmgr refuses with `INVALID_ARGUMENT`.
    #[must_use]
    pub fn decode(req: &crate::IpcMessage) -> Option<Self>
    {
        if req.word_count() != EXIT_AS_WORDS
        {
            return None;
        }
        let cause = u8::try_from(req.word(0)).ok().filter(|cause| {
            matches!(
                *cause,
                OBSERVE_CAUSE_EXITED | OBSERVE_CAUSE_DESTROYED | OBSERVE_CAUSE_INTERRUPTED
            )
        })?;
        Some(Self {
            cause,
            code: u32::try_from(req.word(1)).ok()?,
        })
    }

    /// The request's data words, as [`Self::decode`] reads them.
    #[must_use]
    pub fn words(&self) -> [u64; EXIT_AS_WORDS]
    {
        [u64::from(self.cause), u64::from(self.code)]
    }

    /// The exit reason the sender's end is given where the kernel's encoding
    /// is read (the death relay, the end queue, logd, `QUERY_PROCESS`): the
    /// code when the cause is [`OBSERVE_CAUSE_EXITED`] and the code a
    /// voluntary exit's (below `EXIT_FAULT_BASE`), else `EXIT_KILLED`
    /// (docs/process-lifecycle.md § Exit reason).
    #[must_use]
    pub fn exit_reason(&self) -> u64
    {
        let code = u64::from(self.code);
        if self.cause == OBSERVE_CAUSE_EXITED && code < syscall_abi::EXIT_FAULT_BASE
        {
            code
        }
        else
        {
            syscall_abi::EXIT_KILLED
        }
    }

    /// The event the sender's observers are posted: an end with the stated
    /// cause and code, marked stated.
    #[must_use]
    pub fn observed(&self) -> ObserverEvent
    {
        ObserverEvent {
            event: OBSERVE_EVENT_END,
            cause: self.cause,
            code: self.code,
            stated: true,
        }
    }
}

/// Mint a view installer over a root process: sent on a session creator
/// ([`SESSION_CREATOR`]) carrying [`SESSION_RIGHT_VIEW_INSTALLER`], with no
/// data word and one capability, a handle naming the root that carries the
/// authority to destroy it: a process handle ([`PROCESS_HANDLE`]), or a
/// launcher handle ([`LAUNCHER_HANDLE`]) carrying [`LAUNCHER_RIGHT_DESTROY`].
/// procmgr deletes the handle. The reply carries the installer: a SEND|GRANT of
/// kind [`VIEW_INSTALLER`], with the Identify right on the endpoint and no
/// right of its kind, whose identity is the root's process badge.
/// `UNAUTHORIZED` for a launcher handle without the right, a job-control
/// handle, or a handle of any other kind; `INVALID_ARGUMENT` for a cap that is
/// no handle on procmgr's endpoint; `INVALID_BADGE` when the root names no live
/// process. Specified in `services/procmgr/docs/ipc-interface.md` § Label 49:
/// `MINT_VIEW_INSTALLER`.
pub const MINT_VIEW_INSTALLER: u64 = 49;

/// Install the view of a child that [`CREATE_FROM_APP`] or
/// [`CREATE_UNSEALED`] made and that has not started, in rounds: sent on a view installer ([`VIEW_INSTALLER`]), cap[0]
/// a handle naming the child (a process, launcher or job-control handle,
/// whatever its rights), `data[0]` the round ([`InstallRound`]):
/// [`INSTALL_OPEN`] with the root, cwd and bundle caps `data[1]` flags,
/// [`INSTALL_GRANTS`] with up to [`INSTALL_GRANTS_MAX`] named caps,
/// [`INSTALL_COMMIT`] and [`INSTALL_ABORT`]. The child's parent chain must
/// reach the installer's root. procmgr holds the staged caps on the child's
/// entry and moves them into the child's `CSpace` and `ProcessInfo` at its
/// `START_PROCESS`, which it refuses `VIEW_PENDING` until the commit. A
/// refused round changes nothing and its caps are deleted. Refusals, in the
/// order procmgr checks them, and the bounds (`process_abi::GRANTED_MAX`)
/// granted entries per child, [`INSTALLS_OPEN_MAX`] open installs per root)
/// are specified in `services/procmgr/docs/ipc-interface.md` § Label 50:
/// `INSTALL_VIEW`.
pub const INSTALL_VIEW: u64 = 50;

/// [`INSTALL_VIEW`] round: open the child's install, staging the caps
/// `data[1]` flags ([`VIEW_ROOT`], [`VIEW_CWD`], [`VIEW_BUNDLE`]), in that
/// order after cap[0].
pub const INSTALL_OPEN: u64 = 1;
/// [`INSTALL_VIEW`] round: stage named caps in the child's granted table,
/// `data[1..]` a named round as `crate::bootstrap::pack_named` packs it,
/// naming the caps after cap[0].
pub const INSTALL_GRANTS: u64 = 2;
/// [`INSTALL_VIEW`] round: seal the install; the child's view is the staged
/// one, and `START_PROCESS` may start it.
pub const INSTALL_COMMIT: u64 = 3;
/// [`INSTALL_VIEW`] round: drop the open install and delete its staged caps.
pub const INSTALL_ABORT: u64 = 4;

/// [`INSTALL_OPEN`] flag: a root directory cap, the child's
/// `ProcessInfo::system_root_cap`.
pub const VIEW_ROOT: u64 = 1 << 0;
/// [`INSTALL_OPEN`] flag: a current-directory cap, the child's
/// `ProcessInfo::current_dir_cap`.
pub const VIEW_CWD: u64 = 1 << 1;
/// [`INSTALL_OPEN`] flag: the app's bundle directory, the child's
/// `ProcessInfo::bundle_cap`.
pub const VIEW_BUNDLE: u64 = 1 << 2;
/// Every [`INSTALL_OPEN`] flag.
pub const VIEW_FLAGS: u64 = VIEW_ROOT | VIEW_CWD | VIEW_BUNDLE;

/// The named caps one [`INSTALL_GRANTS`] round carries at most: every
/// capability slot but cap[0], the child.
pub const INSTALL_GRANTS_MAX: usize = crate::MSG_CAP_SLOTS_MAX - 1;

/// The data words of an [`INSTALL_VIEW`] request at most: the round word, then
/// an [`INSTALL_GRANTS`] round's length word and the bytes of
/// [`INSTALL_GRANTS_MAX`] names of `crate::bootstrap::NAME_MAX` bytes.
pub const INSTALL_VIEW_MAX_WORDS: usize =
    2 + (INSTALL_GRANTS_MAX * crate::bootstrap::NAME_MAX).div_ceil(8);

/// Open installs one root's installers hold at most, opened and not yet
/// committed or aborted; an [`INSTALL_OPEN`] past it is refused `LIMIT`.
pub const INSTALLS_OPEN_MAX: u8 = 4;

/// One [`INSTALL_VIEW`] round, as [`InstallRound::decode`] reads it.
#[expect(
    clippy::large_enum_variant,
    reason = "the crate is no_std with no allocator to box the window in, and a round lives for \
              one handler, on a stack that already holds the message it was read from"
)]
pub enum InstallRound
{
    /// [`INSTALL_OPEN`]: which of the root, cwd and bundle caps follow cap[0],
    /// in that order.
    Open
    {
        /// [`VIEW_ROOT`] is set.
        root: bool,
        /// [`VIEW_CWD`] is set.
        cwd: bool,
        /// [`VIEW_BUNDLE`] is set.
        bundle: bool,
    },
    /// [`INSTALL_GRANTS`]: the named caps after cap[0].
    Grants(crate::bootstrap::NamedWindow),
    /// [`INSTALL_COMMIT`].
    Commit,
    /// [`INSTALL_ABORT`].
    Abort,
}

impl InstallRound
{
    /// The round `req` carries, or `None`, which procmgr refuses
    /// `INVALID_ARGUMENT`: cap[0] is present in every round, and no cap is
    /// `0`, which names no capability, and which neither a builder writes nor
    /// the kernel delivers (a transfer moves every cap of a message or none);
    /// [`INSTALL_OPEN`] carries 2 data words, `data[1]` within
    /// [`VIEW_FLAGS`], and a cap after cap[0] for each flag set;
    /// [`INSTALL_GRANTS`] carries 1 to [`INSTALL_GRANTS_MAX`] caps after
    /// cap[0], named by `data[1..]` as `crate::bootstrap::unpack_named`
    /// reads a round; [`INSTALL_COMMIT`] and [`INSTALL_ABORT`] carry 1 data
    /// word and cap[0] alone.
    #[must_use]
    pub fn decode(req: &crate::IpcMessage) -> Option<Self>
    {
        let caps = req.caps();
        let (&child, after) = caps.split_first()?;
        // A fixed walk of every slot a message holds, which a proof unrolls
        // whatever the count.
        if child == 0 || (0..crate::MSG_CAP_SLOTS_MAX).any(|i| after.get(i) == Some(&0))
        {
            return None;
        }
        let words = req.words();
        let (&round, rest) = words.split_first()?;
        match round
        {
            INSTALL_OPEN =>
            {
                let &[flags] = rest
                else
                {
                    return None;
                };
                let set = usize::try_from(flags.count_ones()).ok()?;
                (flags & !VIEW_FLAGS == 0 && after.len() == set).then_some(Self::Open {
                    root: flags & VIEW_ROOT != 0,
                    cwd: flags & VIEW_CWD != 0,
                    bundle: flags & VIEW_BUNDLE != 0,
                })
            }
            INSTALL_GRANTS => install_grants_window(after, rest).map(Self::Grants),
            INSTALL_COMMIT if rest.is_empty() && after.is_empty() => Some(Self::Commit),
            INSTALL_ABORT if rest.is_empty() && after.is_empty() => Some(Self::Abort),
            _ => None,
        }
    }
}

/// The named caps of an [`INSTALL_GRANTS`] round: `after`, the caps after
/// cap[0], 1 to [`INSTALL_GRANTS_MAX`] of them, named by `rest`, the data
/// words after the round word, as `crate::bootstrap::unpack_named` reads a
/// round; `None` otherwise.
fn install_grants_window(after: &[u64], rest: &[u64]) -> Option<crate::bootstrap::NamedWindow>
{
    if after.is_empty() || after.len() > INSTALL_GRANTS_MAX
    {
        return None;
    }
    let mut round = crate::bootstrap::BootstrapRound {
        caps: [0; crate::MSG_CAP_SLOTS_MAX],
        cap_count: after.len(),
        data: [0; crate::MSG_DATA_WORDS_MAX],
        data_words: rest.len(),
        done: true,
    };
    round.caps.get_mut(..after.len())?.copy_from_slice(after);
    round.data.get_mut(..rest.len())?.copy_from_slice(rest);
    crate::bootstrap::unpack_named(&round).ok()
}

/// The [`INSTALL_OPEN`] request of the child `child`'s install, staging
/// each of `root`, `cwd` and `bundle` that is given.
#[must_use]
pub fn install_open(
    child: u64,
    root: Option<u64>,
    cwd: Option<u64>,
    bundle: Option<u64>,
) -> crate::IpcMessage
{
    let mut flags = 0;
    let mut caps = [child, 0, 0, 0];
    let mut count = 1;
    for (cap, flag) in [(root, VIEW_ROOT), (cwd, VIEW_CWD), (bundle, VIEW_BUNDLE)]
    {
        if let (Some(cap), Some(slot)) = (cap, caps.get_mut(count))
        {
            flags |= flag;
            *slot = cap;
            count = count.saturating_add(1);
        }
    }
    let mut msg = crate::IpcMessage::builder(INSTALL_VIEW)
        .word(0, INSTALL_OPEN)
        .word(1, flags)
        .build();
    msg.replace_caps(caps.get(..count).unwrap_or_default());
    msg
}

/// The [`INSTALL_GRANTS`] request of the child `child`'s install, `names[i]`
/// naming `caps[i]`; `None` when `caps` holds none or more than
/// [`INSTALL_GRANTS_MAX`], or `crate::bootstrap::pack_named` packs no round
/// of them.
#[must_use]
#[expect(
    clippy::large_stack_frames,
    reason = "the packed round (568 B) and the request (576 B) with its caps' copy; on its \
              caller's stack, 32 KiB at the smallest (a std process's main thread)"
)]
pub fn install_grants(child: u64, names: &[&[u8]], caps: &[u64]) -> Option<crate::IpcMessage>
{
    if caps.is_empty() || caps.len() > INSTALL_GRANTS_MAX
    {
        return None;
    }
    let round = crate::bootstrap::pack_named(names, caps)?;
    let mut all = [child; 1 + INSTALL_GRANTS_MAX];
    all.get_mut(1..=round.caps().len())?
        .copy_from_slice(round.caps());
    let mut msg = crate::IpcMessage::builder(INSTALL_VIEW)
        .word(0, INSTALL_GRANTS)
        .words(1, round.data())
        .build();
    msg.replace_caps(all.get(..=round.caps().len())?);
    Some(msg)
}

/// The [`INSTALL_COMMIT`] or [`INSTALL_ABORT`] request `round` of the child
/// `child`'s install.
#[must_use]
pub fn install_step(child: u64, round: u64) -> crate::IpcMessage
{
    crate::IpcMessage::builder(INSTALL_VIEW)
        .cap(child)
        .word(0, round)
        .build()
}

/// Configure the tree attributes of a process the session creator created and
/// that has not started, in rounds: sent on a session creator
/// ([`SESSION_CREATOR`]) carrying [`SESSION_RIGHT_CONFIGURE_TREE`], cap[0] a
/// handle naming the process (any kind whose identity is a process badge,
/// whatever its rights), `data[0]` the round ([`TreeRound`]):
/// [`TREE_JOB_ROOT`] stages the job-root mark, [`TREE_NO_OPT_OUT`] the
/// no-opt-out mark, [`TREE_LOG_SOURCE`] the process's log source,
/// [`TREE_COMMIT`] applies what the rounds staged. procmgr deletes the
/// handle, and a log source's endpoint on a refusal. A process created on a
/// session creator or a tree creator gets no `log_send_cap` at its create:
/// procmgr installs it at [`START_PROCESS`] from the log source the
/// committed configuration states, and refuses the start
/// (`LOG_SOURCE_UNSET`) before a commit that states one. A commit that applies the
/// mark replies cap[0], the process's job root: a SEND of kind [`JOB_ROOT`]
/// with every right of [`JOB_ROOT_RIGHTS`], whose identity is the process's
/// badge; from then on each create of the process starts a job of its own.
/// A commit that applies the no-opt-out mark marks the process, and every
/// process created below it inherits the mark: procmgr refuses
/// [`DECLARE_NO_DEBUG`] and [`DECLARE_NO_CORE`] from a marked process, and a
/// restore whose checkpoint carries either declaration on a marked creator.
/// A commit that applies the unsealed mark marks the process likewise, and
/// every process created below it inherits the mark: procmgr admits
/// [`CREATE_UNSEALED`] only from a marked process, as that label says.
/// Refusals, in the order procmgr checks them: `INVALID_ARGUMENT` for a
/// round the decoder refuses or a cap that is no handle naming a process;
/// `INVALID_BADGE` when the handle names no live process; `UNAUTHORIZED`
/// for a process the holder did not create on its session creator;
/// `ALREADY_STARTED` after its start; `COMMITTED` after its commit;
/// `INVALID_ARGUMENT` for an attribute staged twice; `OUT_OF_MEMORY` when
/// the commit's mint of the job root fails. Specified in
/// `services/procmgr/docs/ipc-interface.md` § Label 51: `CONFIGURE_TREE`.
pub const CONFIGURE_TREE: u64 = 51;

/// [`CONFIGURE_TREE`] round: stage the job-root mark.
pub const TREE_JOB_ROOT: u64 = 1;
/// [`CONFIGURE_TREE`] round: apply the staged attributes; no round follows.
pub const TREE_COMMIT: u64 = 2;
/// [`CONFIGURE_TREE`] round: stage the no-opt-out mark, which the tree
/// inherits: no process of it may declare itself undebuggable or core-less.
pub const TREE_NO_OPT_OUT: u64 = 3;
/// [`CONFIGURE_TREE`] round: stage the unsealed mark, which the tree
/// inherits: a process of it may create agents ([`CREATE_UNSEALED`]) when its
/// entry's seal carries `runs-unsealed`, or when it is an agent.
pub const TREE_UNSEALED: u64 = 5;
/// [`CONFIGURE_TREE`] round: stage the process's log source, `data[1]`
/// [`LOG_SOURCE_SYSTEM`] with no further cap, or [`LOG_SOURCE_SESSION`] or
/// [`LOG_SOURCE_SERVICE`] with `caps[1]` an un-badged SEND on the session's
/// log endpoint, which procmgr keeps. At [`START_PROCESS`] procmgr mints the
/// process's `log_send_cap` from it, over the process's badge, and each
/// child the process creates gets its own from it (docs/process-lifecycle.md
/// § Tree Attributes).
pub const TREE_LOG_SOURCE: u64 = 4;

/// [`TREE_LOG_SOURCE`] source: the system's master log endpoint, as every
/// process outside a session logs to.
pub const LOG_SOURCE_SYSTEM: u64 = 0;
/// [`TREE_LOG_SOURCE`] source: the session's log endpoint, the process's
/// `log_send_cap` a client badge over its process badge.
pub const LOG_SOURCE_SESSION: u64 = 1;
/// [`TREE_LOG_SOURCE`] source: the session's log endpoint, the process's
/// `log_send_cap` a badge of logd's session-service kind
/// (`crate::log_labels::SESSION_SERVICE`) over its process badge, so logd
/// shows the process as a service of the session; its children's are client
/// badges.
pub const LOG_SOURCE_SERVICE: u64 = 2;

/// A log source a [`TREE_LOG_SOURCE`] round states.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogSource
{
    /// [`LOG_SOURCE_SYSTEM`].
    System,
    /// [`LOG_SOURCE_SESSION`] or, when `service` is set,
    /// [`LOG_SOURCE_SERVICE`], on the un-badged SEND `endpoint`.
    Session
    {
        endpoint: u64, service: bool
    },
}

/// One [`CONFIGURE_TREE`] round, as [`TreeRound::decode`] reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TreeRound
{
    /// [`TREE_JOB_ROOT`].
    JobRoot,
    /// [`TREE_COMMIT`].
    Commit,
    /// [`TREE_NO_OPT_OUT`].
    NoOptOut,
    /// [`TREE_LOG_SOURCE`].
    LogSource(LogSource),
    /// [`TREE_UNSEALED`].
    Unsealed,
}

impl TreeRound
{
    /// The round `req` carries, or `None`, which procmgr refuses
    /// `INVALID_ARGUMENT`: one data word, [`TREE_JOB_ROOT`],
    /// [`TREE_COMMIT`], [`TREE_NO_OPT_OUT`] or [`TREE_UNSEALED`], and one
    /// cap, the handle
    /// naming the process; or two data words, [`TREE_LOG_SOURCE`] and
    /// [`LOG_SOURCE_SYSTEM`] with that one cap, or [`LOG_SOURCE_SESSION`] or
    /// [`LOG_SOURCE_SERVICE`] with the handle and the endpoint. No cap is
    /// `0`, which names no capability, and which neither a builder writes nor
    /// the kernel delivers (a transfer moves every cap of a message or none),
    /// so no round gives a process a log source that names nothing.
    #[must_use]
    pub fn decode(req: &crate::IpcMessage) -> Option<Self>
    {
        let caps = req.caps();
        // A fixed walk of every slot a message holds, which a proof unrolls
        // whatever the count.
        if (0..crate::MSG_CAP_SLOTS_MAX).any(|i| caps.get(i) == Some(&0))
        {
            return None;
        }
        match (req.words(), caps)
        {
            (&[TREE_JOB_ROOT], &[_]) => Some(Self::JobRoot),
            (&[TREE_COMMIT], &[_]) => Some(Self::Commit),
            (&[TREE_NO_OPT_OUT], &[_]) => Some(Self::NoOptOut),
            (&[TREE_UNSEALED], &[_]) => Some(Self::Unsealed),
            (&[TREE_LOG_SOURCE, LOG_SOURCE_SYSTEM], &[_]) =>
            {
                Some(Self::LogSource(LogSource::System))
            }
            (
                &[
                    TREE_LOG_SOURCE,
                    source @ (LOG_SOURCE_SESSION | LOG_SOURCE_SERVICE),
                ],
                &[_, endpoint],
            ) => Some(Self::LogSource(LogSource::Session {
                endpoint,
                service: source == LOG_SOURCE_SERVICE,
            })),
            _ => None,
        }
    }

    /// The round's word, `data[0]`.
    #[must_use]
    pub const fn word(self) -> u64
    {
        match self
        {
            Self::JobRoot => TREE_JOB_ROOT,
            Self::Commit => TREE_COMMIT,
            Self::NoOptOut => TREE_NO_OPT_OUT,
            Self::LogSource(_) => TREE_LOG_SOURCE,
            Self::Unsealed => TREE_UNSEALED,
        }
    }
}

/// The [`CONFIGURE_TREE`] request of `round` for the process the handle
/// `process` names: a [`TREE_LOG_SOURCE`] round carries its source in
/// `data[1]` and a session's endpoint as `caps[1]`.
#[must_use]
pub fn tree_round(process: u64, round: TreeRound) -> crate::IpcMessage
{
    let (words, caps): (&[u64], &[u64]) = match round
    {
        TreeRound::LogSource(LogSource::System) =>
        {
            (&[TREE_LOG_SOURCE, LOG_SOURCE_SYSTEM], &[process])
        }
        TreeRound::LogSource(LogSource::Session {
            endpoint,
            service: false,
        }) => (&[TREE_LOG_SOURCE, LOG_SOURCE_SESSION], &[process, endpoint]),
        TreeRound::LogSource(LogSource::Session {
            endpoint,
            service: true,
        }) => (&[TREE_LOG_SOURCE, LOG_SOURCE_SERVICE], &[process, endpoint]),
        TreeRound::JobRoot | TreeRound::Commit | TreeRound::NoOptOut | TreeRound::Unsealed =>
        {
            (&[round.word()], &[process])
        }
    };
    let mut msg = crate::IpcMessage::builder(CONFIGURE_TREE)
        .words(0, words)
        .build();
    msg.replace_caps(caps);
    msg
}

/// List the jobs of a job root, one page per call: sent on a job root
/// ([`JOB_ROOT`]) carrying [`JOB_ROOT_RIGHT_LIST`], `data[0]` 0 to start
/// the listing or 1 to resume after the key in `data[1]`
/// ([`list_jobs_after`]). The jobs are those whose first process the root
/// created and of which a process lives. The first page draws a fresh key for
/// each of the root's jobs, so a key of an earlier listing names no job; a
/// key names no job id and no badge. The reply carries the page's count in
/// `data[0]`, then per job, in ascending key order,
/// [`LIST_JOBS_WORDS_PER_ENTRY`] words ([`pack_job_entry`]): its key, the
/// name of its first process, and the pages charged to the budget nodes of
/// its processes and every node below them; at most [`LIST_JOBS_PAGE`]
/// entries, and a page shorter than that ends the listing.
/// `INVALID_BADGE` when the root no longer lives; `INVALID_ARGUMENT` for
/// a `data[0]` other than 0 or 1. Specified in
/// `services/procmgr/docs/ipc-interface.md` § Label 52: `LIST_JOBS`.
pub const LIST_JOBS: u64 = 52;

/// Destroy a job of a job root: sent on a job root ([`JOB_ROOT`]) carrying
/// [`JOB_ROOT_RIGHT_DESTROY`], `data[0]` a key the root's latest
/// [`LIST_JOBS`] listing gave. Every process of the job is destroyed, with
/// every process below it. Replies `SUCCESS` once each is marked, none
/// starting or creating another from then on; procmgr stops them after the
/// reply, and tears them down as [`DESTROY_PROCESS`] does. `INVALID_ARGUMENT`
/// for a key that names no live job of the root, a key of an earlier listing
/// or of an ended job among them, with nothing changed; `INVALID_BADGE` when
/// the root no longer lives. Specified in `services/procmgr/docs/ipc-interface.md`
/// § Label 53: `DESTROY_JOB`.
pub const DESTROY_JOB: u64 = 53;

/// Open a verified-index handle on a machine's provisioning statement: sent
/// on the sender's own procmgr cap, a client badge of kind 0, with any
/// rights, `caps[0]` the statement's directory (deleted on every outcome but a
/// `BUSY` refusal, which carries it back) and the data words an
/// [`OpenIndexRequest`] lays out: the `machine-config.trust` and
/// `owner-trust.trust` counts, whether the machine's local root is admitted
/// ([`INDEX_ADMIT_LOCAL`]), and the pins of the roots the statement may be
/// signed under, 0 to [`INDEX_ADMIT_MAX`] with the local root and 1 to
/// [`INDEX_ADMIT_MAX`] without it. procmgr admits the local root as the pin of
/// the boot trust store's one anchor marked `MACHINE_LOCAL`, and nothing when
/// the store holds none. It reads the directory's `index` once into frames on
/// the sender's account, verifies it in the machine-configuration role under
/// `/data/machine/config/index`, refuses it unless the root that verified it
/// is one it admits, and parses it as a statement index (`objsig::Statement`).
/// Reply (`SUCCESS`): `caps[0]` the handle, a SEND of kind [`VERIFIED_INDEX`],
/// and the words an [`OpenIndexReply`] lays out: the index's `sequence` and
/// the pin of the root that verified it. A process holds at most
/// [`INDEX_HANDLES_PER_PROCESS`] handles at once; each is closed by
/// [`CLOSE_INDEX`] or at its opener's end.
///
/// Refusals: `INVALID_ARGUMENT` for words an [`OpenIndexRequest`] does not
/// hold or an index past [`STATEMENT_INDEX_MAX`]; `LIMIT` when the sender
/// holds [`INDEX_HANDLES_PER_PROCESS`] handles; `FILE_MISMATCH` when the
/// directory holds no `index` file; `SIGNATURE_REFUSED` when the index does
/// not verify or does not parse; `NOT_ADMITTED` when the root that verified
/// it is none of the roots it admits; `procmgr_errors::BUSY` as for
/// [`READ_VERIFIED`]; a read's codes. Specified in
/// `services/procmgr/docs/ipc-interface.md` § Label 54: `OPEN_INDEX`.
pub const OPEN_INDEX: u64 = 54;

/// Read a member file of a statement through a verified-index handle: sent on
/// the sender's own procmgr cap, a client badge of kind 0, with any rights,
/// `caps[0]` the handle (a copy the sender derived; deleted on every outcome
/// but a `BUSY` refusal, which carries it back) and a [`ReadMemberRequest`]:
/// the member's relative name in a name block at word 0. procmgr finds the
/// name's line in the index, reads the file once into one run of frames on the
/// sender's account, verifies it in the machine-configuration role under
/// `/data/machine/config/<name>` and a root among the handle's pins, checks
/// the body's SHA-512 against the line's, and replies as [`READ_VERIFIED`]
/// does ([`ReadVerifiedReply`]). Refusals: `INVALID_ARGUMENT` for a name block
/// that is missing or past [`READ_MEMBER_NAME_MAX`], or a `caps[0]` that is no
/// handle on procmgr's endpoint; `INVALID_BADGE` for a handle of another kind
/// or one closed; `NOT_IN_INDEX` for a name the index does not hold;
/// `SIGNATURE_REFUSED` when the file does not verify; `NOT_ADMITTED` when its
/// root is none of the pins; `FILE_MISMATCH` when its body is not the line's;
/// `procmgr_errors::BUSY` as for [`READ_VERIFIED`]; a read's codes. Specified
/// in `services/procmgr/docs/ipc-interface.md` § Label 55: `READ_MEMBER`.
pub const READ_MEMBER: u64 = 55;

/// Close a verified-index handle: sent on the handle ([`VERIFIED_INDEX`]),
/// no word, no cap. Its index's frames go back to its opener's account.
/// `INVALID_BADGE` for a handle already closed. Specified in
/// `services/procmgr/docs/ipc-interface.md` § Label 56: `CLOSE_INDEX`.
pub const CLOSE_INDEX: u64 = 56;

/// Build the anchor set of a process tree and mint its tree creator: sent on
/// a session creator ([`SESSION_CREATOR`]) carrying
/// [`SESSION_RIGHT_TRUST_EXTEND`], `caps[0]` a verified-index handle (a
/// copy; deleted on every outcome but a `BUSY` refusal), `caps[1]` a
/// charge-only handle to the budget node the set is charged to
/// (`memmgr_labels::NODE_CHARGE_ONLY`; it goes to memmgr with the set's grant,
/// or is deleted, but for a `BUSY` refusal, which carries both caps back), and
/// `data[0]` the statement's trust directories, a mask of
/// [`TRUST_DIR_MACHINE`] ([`trust_dirs`]). procmgr reads each trust file of
/// each directory through the handle as [`READ_MEMBER`] does, takes the root
/// each holds (`objsig::parse_trust_file`), refuses a directory of more trust
/// files than the handle's count for it, builds the set (`objsig::AnchorSet`),
/// keeps it in frames charged to the node, and replies (`SUCCESS`) `caps[0]`,
/// a SEND of kind [`TREE_CREATOR`], and `data[0]`, the roots in the set. A
/// tree creator is served the session creator's creates, each child recorded
/// with the set, and [`RELEASE_TREE_CREATOR`]; it is never served
/// `TRUST_EXTEND`, so it never mints or widens a set.
///
/// Refusals: `INVALID_ARGUMENT` for a `data[0]` [`trust_dirs`] does not
/// take, or a cap that is no handle on procmgr's endpoint;
/// `INVALID_BADGE` for a closed handle or one of another kind; `LIMIT` for
/// a directory past its count or a set past `objsig::SET_MAX` roots, when the
/// session creator's holder holds [`TREE_CREATORS_PER_PROCESS`] tree creators,
/// or when memmgr refuses the grant at a max; `TRUST_REFUSED` for a trust file
/// that is no root of the app role, or whose root shares a boot-store root's
/// key id under another key; `procmgr_errors::BUSY` as for [`READ_VERIFIED`];
/// a member read's codes. Specified in
/// `services/procmgr/docs/ipc-interface.md` § Label 57: `TRUST_EXTEND`.
pub const TRUST_EXTEND: u64 = 57;

/// End a tree creator: sent on it ([`TREE_CREATOR`]), no word, no cap. The
/// set lives on while a process created on it does. `INVALID_BADGE` for a
/// tree creator already ended. Specified in
/// `services/procmgr/docs/ipc-interface.md` § Label 58:
/// `RELEASE_TREE_CREATOR`.
pub const RELEASE_TREE_CREATOR: u64 = 58;

/// Ask procmgr which scope the sender's own tree gives a root, and the root's
/// label: sent on the sender's own procmgr cap, a client badge of kind 0,
/// `data[0..8]` the root's pin ([`QueryRootRequest`]), no cap. procmgr's
/// request gate ([`TABLE`]) refuses any other badge, and a request of
/// other than [`QUERY_ROOT_WORDS`] data words or with a cap, with
/// `gate::REQUEST_REFUSED`. A view service asks it of each root its sets'
/// rows name, and composes no row of a root its tree does not trust.
///
/// Replies `SUCCESS` with the [`RootScope`] in its [`ROOT_SCOPE_WORDS`]
/// data words: the boot store's root a system root, a root of the sender's
/// tree's anchor set a machine root, and no scope when neither holds it or the
/// boot store revokes it. procmgr reads the sender's own tree only, so the
/// answer does not differ by whether another tree holds the root; it allocates
/// nothing, and its work is bounded by `objsig::SET_MAX` roots: the set read
/// once, then a lookup in the store and one in the set. `UNAUTHORIZED` when
/// the sender's signature policy does not hold the app role, as for
/// [`READ_APP_FILE`]; `INVALID_BADGE` when no live process has the badge;
/// `SIGNATURE_REFUSED` when the tree's set no longer reads as one set.
/// Specified in `services/procmgr/docs/ipc-interface.md` § Label 59:
/// `QUERY_ROOT`.
pub const QUERY_ROOT: u64 = 59;

/// Read a statement's index through a verified-index handle: sent on the
/// sender's own procmgr cap, a client badge of kind 0, with any rights,
/// `caps[0]` the handle (a copy the sender derived; deleted whatever the
/// outcome), no data word. procmgr copies the body of the index the handle
/// holds, verified when it opened, into one run of frames on the sender's
/// account, at most [`STATEMENT_INDEX_MAX`] bytes, and replies as
/// [`READ_VERIFIED`] does ([`ReadVerifiedReply`]): the body's length,
/// its SHA-512 and the pin of the root that verified the index. The index
/// names the statement's members and their digests, which no holder of a
/// handle is denied, so any holder may read it. Refusals:
/// `INVALID_ARGUMENT` for a `caps[0]` that is no handle on procmgr's
/// endpoint; `INVALID_BADGE` for a handle of another kind or one closed;
/// `LIMIT` and `OUT_OF_MEMORY` when the copy cannot be had. Specified in
/// `services/procmgr/docs/ipc-interface.md` § Label 60: `READ_INDEX`.
pub const READ_INDEX: u64 = 60;

/// Ask procmgr which app the process that held a badge at a given moment was
/// created from: sent on a client badge, kind 0, carrying
/// [`DEATH_EQ_AUTHORITY`], which logd alone holds, `data[0]` the process
/// badge and `data[1]` the moment, in microseconds since boot
/// ([`SenderIdentityRequest`]), no cap. procmgr's request gate
/// ([`TABLE`]) refuses any other badge, and a request of other than
/// [`SENDER_IDENTITY_WORDS`] data words or with a cap, with
/// `gate::REQUEST_REFUSED`. logd asks it of each sender slot it creates, the
/// moment being the slot's creation, while the sender's first call is still
/// blocked on logd's reply.
///
/// procmgr answers from the live process of the badge, or from the last
/// [`RECENT_IDENTITIES`] ended processes created from an app, the one whose
/// life spans the moment: created at or before it and not ended by it. A
/// process badge is drawn at random and may be drawn again once its process
/// has ended, so the window, not the badge alone, names the process. Replies
/// `SUCCESS` with the [`IdentityAnswer`] of [`IDENTITY_OF_APP`] for that
/// process, its root's scope and label the ones its tree gave the root when
/// the process was created, which hold for its whole life, so a live and an
/// ended process are answered alike and no set is read. `INVALID_BADGE` when
/// no process procmgr knows of held the badge at that moment: one created
/// after it, one ended before it, or one the ring no longer keeps. Specified in
/// `services/procmgr/docs/ipc-interface.md` § Label 61:
/// `QUERY_SENDER_IDENTITY`.
pub const QUERY_SENDER_IDENTITY: u64 = 61;

/// The ended processes created from an app whose identity procmgr keeps for
/// [`QUERY_SENDER_IDENTITY`], newest first: a sender that ends right after
/// its first line is still answered while 63 later ends have not displaced
/// it.
pub const RECENT_IDENTITIES: usize = 64;

/// The data words of a [`QUERY_ROOT`] request: the pin.
pub const QUERY_ROOT_WORDS: usize = APP_DIGEST_WORDS;

/// A [`QUERY_ROOT`] request's data words: the pin of the root asked about,
/// in [`APP_DIGEST_WORDS`] words, little-endian.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QueryRootRequest
{
    /// The root's pin.
    pub pin: [u8; 64],
}

impl QueryRootRequest
{
    /// The request `req` carries: `None` unless it delivers exactly
    /// [`QUERY_ROOT_WORDS`] data words.
    #[must_use]
    pub fn decode(req: &crate::IpcMessage) -> Option<Self>
    {
        (req.word_count() == QUERY_ROOT_WORDS).then(|| Self {
            pin: digest_at(req, 0),
        })
    }

    /// The request's data words.
    #[must_use]
    pub fn words(&self) -> [u64; QUERY_ROOT_WORDS]
    {
        let mut words = [0u64; QUERY_ROOT_WORDS];
        // The array holds the digest's words, so the write always fits.
        let _ = put_digest(&mut words, 0, &self.pin);
        words
    }
}

/// The data words of a [`QUERY_SENDER_IDENTITY`] request: the badge and the
/// moment.
pub const SENDER_IDENTITY_WORDS: usize = 2;

/// A [`QUERY_SENDER_IDENTITY`] request's data words.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SenderIdentityRequest
{
    /// The process badge asked about.
    pub badge: u64,
    /// The moment the badge's holder is asked for, in microseconds since
    /// boot.
    pub at_us: u64,
}

impl SenderIdentityRequest
{
    /// The request `req` carries: `None` unless it delivers exactly
    /// [`SENDER_IDENTITY_WORDS`] data words.
    #[must_use]
    pub fn decode(req: &crate::IpcMessage) -> Option<Self>
    {
        (req.word_count() == SENDER_IDENTITY_WORDS).then(|| Self {
            badge: req.word(0),
            at_us: req.word(1),
        })
    }

    /// The request's data words.
    #[must_use]
    pub const fn words(&self) -> [u64; SENDER_IDENTITY_WORDS]
    {
        [self.badge, self.at_us]
    }
}

/// The most pins an [`OPEN_INDEX`] request names: image policy's
/// `machine-config = admit` roots.
pub const INDEX_ADMIT_MAX: usize = 4;

/// The most trust files one directory's count admits, and the most roots one
/// set holds: `objsig::SET_MAX`, which procmgr's process table holds this to.
pub const TRUST_COUNT_MAX: u64 = 16;

/// The most verified-index handles one process holds at once.
pub const INDEX_HANDLES_PER_PROCESS: usize = 2;

/// The most tree creators one process holds at once, each with its anchor
/// set: as many as vfsd holds sessions, since the holder of a session creator
/// mints one for each session it starts.
pub const TREE_CREATORS_PER_PROCESS: usize = crate::vfsd_labels::MAX_SESSIONS;

/// The longest statement index procmgr reads, in bytes: its signed object,
/// trailer included.
pub const STATEMENT_INDEX_MAX: u64 = 64 * 1024;

/// The data word of an [`OPEN_INDEX`] request holding the number of pins, in
/// its bits below [`INDEX_ADMIT_LOCAL`], and that flag.
pub const OPEN_INDEX_PIN_COUNT_WORD: usize = 2;

/// The bit of an [`OPEN_INDEX`] request's [`OPEN_INDEX_PIN_COUNT_WORD`] that
/// admits the machine's local root: image policy's `admit local`.
pub const INDEX_ADMIT_LOCAL: u64 = 1 << 8;

/// The bits of [`OPEN_INDEX_PIN_COUNT_WORD`] holding the number of pins.
const OPEN_INDEX_PIN_COUNT_BITS: u64 = INDEX_ADMIT_LOCAL - 1;

const _: () = core::assert!(INDEX_ADMIT_MAX as u64 <= OPEN_INDEX_PIN_COUNT_BITS);

/// The first data word of an [`OPEN_INDEX`] request holding a pin.
pub const OPEN_INDEX_PINS_WORD: usize = OPEN_INDEX_PIN_COUNT_WORD + 1;

/// The fewest data words an [`OPEN_INDEX`] request carries: the counts and
/// the word of the number of pins, for one that admits the local root alone.
pub const OPEN_INDEX_MIN_WORDS: usize = OPEN_INDEX_PINS_WORD;

/// The most data words an [`OPEN_INDEX`] request carries: the counts, the
/// word of the number of pins and [`INDEX_ADMIT_MAX`] pins.
pub const OPEN_INDEX_MAX_WORDS: usize = OPEN_INDEX_PINS_WORD + INDEX_ADMIT_MAX * APP_DIGEST_WORDS;

const _: () = core::assert!(OPEN_INDEX_MAX_WORDS <= crate::MSG_DATA_WORDS_MAX);

/// Whether an [`OPEN_INDEX`] request admits the machine's local root, the
/// boot store's anchor marked `MACHINE_LOCAL`, beside its pins
/// ([`INDEX_ADMIT_LOCAL`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalRoot
{
    /// Only the pins are admitted.
    Excluded,
    /// The local root is admitted too.
    Admitted,
}

impl LocalRoot
{
    /// Whether the local root is admitted.
    #[must_use]
    pub const fn is_admitted(self) -> bool
    {
        matches!(self, Self::Admitted)
    }
}

/// An [`OPEN_INDEX`] request's data words: `data[0]` the
/// `machine-config.trust` count, `data[1]` the `owner-trust.trust` count,
/// each 0 to [`TRUST_COUNT_MAX`], `data[2]` the number of pins in its bits
/// below [`INDEX_ADMIT_LOCAL`], 0 to [`INDEX_ADMIT_MAX`], and that flag, at
/// least one pin without it and no other bit set, and that many pins after it,
/// eight words each, each word's bytes in little-endian order; no word after
/// them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenIndexRequest
{
    /// The most trust files the machine's `trust/` directory may hold.
    pub machine_count: u64,
    /// The most trust files an owner's trust directory may hold.
    pub owner_count: u64,
    /// Whether the machine's local root is admitted ([`INDEX_ADMIT_LOCAL`]).
    pub local: LocalRoot,
    pins: [[u8; 64]; INDEX_ADMIT_MAX],
    pin_count: usize,
}

impl OpenIndexRequest
{
    /// The request of `machine_count`, `owner_count`, `local` and `pins`;
    /// `None` for a count past [`TRUST_COUNT_MAX`], more pins than
    /// [`INDEX_ADMIT_MAX`], or no pin without `local`, which procmgr would
    /// refuse.
    #[must_use]
    pub fn new(
        machine_count: u64,
        owner_count: u64,
        local: LocalRoot,
        pins: &[[u8; 64]],
    ) -> Option<Self>
    {
        if machine_count > TRUST_COUNT_MAX
            || owner_count > TRUST_COUNT_MAX
            || (pins.is_empty() && !local.is_admitted())
            || pins.len() > INDEX_ADMIT_MAX
        {
            return None;
        }
        let mut held = [[0u8; 64]; INDEX_ADMIT_MAX];
        for (slot, pin) in held.iter_mut().zip(pins)
        {
            *slot = *pin;
        }
        Some(Self {
            machine_count,
            owner_count,
            local,
            pins: held,
            pin_count: pins.len(),
        })
    }

    /// The pins, in the order the request names them.
    #[must_use]
    pub fn pins(&self) -> &[[u8; 64]]
    {
        self.pins.get(..self.pin_count).unwrap_or(&[])
    }

    /// The request `req` carries: `None` unless its word count is exactly
    /// the counts', the number's and that number of pins', the number's word
    /// sets no bit above [`INDEX_ADMIT_LOCAL`], the number is at most
    /// [`INDEX_ADMIT_MAX`] and at least 1 without that flag, and each count
    /// is at most [`TRUST_COUNT_MAX`].
    #[must_use]
    pub fn decode(req: &crate::IpcMessage) -> Option<Self>
    {
        if req.word_count() <= OPEN_INDEX_PIN_COUNT_WORD
        {
            return None;
        }
        let word = req.word(OPEN_INDEX_PIN_COUNT_WORD);
        if word & !(INDEX_ADMIT_LOCAL | OPEN_INDEX_PIN_COUNT_BITS) != 0
        {
            return None;
        }
        let local = if word & INDEX_ADMIT_LOCAL == 0
        {
            LocalRoot::Excluded
        }
        else
        {
            LocalRoot::Admitted
        };
        let count = usize::try_from(word & OPEN_INDEX_PIN_COUNT_BITS).ok()?;
        if (count == 0 && !local.is_admitted()) || count > INDEX_ADMIT_MAX
        {
            return None;
        }
        let words = OPEN_INDEX_PINS_WORD.checked_add(count.checked_mul(APP_DIGEST_WORDS)?)?;
        if req.word_count() != words
        {
            return None;
        }
        let mut pins = [[0u8; 64]; INDEX_ADMIT_MAX];
        for (i, pin) in pins.iter_mut().enumerate().take(count)
        {
            *pin = digest_at(
                req,
                OPEN_INDEX_PINS_WORD.saturating_add(i.saturating_mul(APP_DIGEST_WORDS)),
            );
        }
        let machine_count = req.word(0);
        let owner_count = req.word(1);
        if machine_count > TRUST_COUNT_MAX || owner_count > TRUST_COUNT_MAX
        {
            return None;
        }
        Some(Self {
            machine_count,
            owner_count,
            local,
            pins,
            pin_count: count,
        })
    }

    /// Write the request's data words to `out` and return how many there
    /// are: the request is label [`OPEN_INDEX`] with these words and the
    /// statement's directory in `caps[0]`.
    #[must_use]
    pub fn encode(&self, out: &mut [u64; OPEN_INDEX_MAX_WORDS]) -> usize
    {
        let (head, pins) = out.split_at_mut(OPEN_INDEX_PINS_WORD);
        let flag = if self.local.is_admitted()
        {
            INDEX_ADMIT_LOCAL
        }
        else
        {
            0
        };
        for (word, value) in head.iter_mut().zip([
            self.machine_count,
            self.owner_count,
            self.pin_count as u64 | flag,
        ])
        {
            *word = value;
        }
        let chunks = self.pins().iter().flat_map(|pin| pin.as_chunks::<8>().0);
        for (word, chunk) in pins.iter_mut().zip(chunks)
        {
            *word = u64::from_le_bytes(*chunk);
        }
        OPEN_INDEX_PINS_WORD.saturating_add(self.pin_count.saturating_mul(APP_DIGEST_WORDS))
    }
}

/// The data words of an [`OPEN_INDEX`] reply: the index's `sequence` and
/// the pin of the root that verified it.
pub const OPEN_INDEX_REPLY_WORDS: usize = 1 + APP_DIGEST_WORDS;

/// An [`OPEN_INDEX`] reply's data words: `data[0]` the statement index's
/// `sequence`, `data[1..=8]` the pin of the root that verified it, each
/// word's bytes in little-endian order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenIndexReply
{
    /// The statement index's `sequence`.
    pub sequence: u64,
    /// The pin of the root that verified the index.
    pub pin: [u8; 64],
}

impl OpenIndexReply
{
    /// The reply's data words.
    #[must_use]
    pub fn words(&self) -> [u64; OPEN_INDEX_REPLY_WORDS]
    {
        let mut words = [0u64; OPEN_INDEX_REPLY_WORDS];
        let (first, pin) = words.split_at_mut(1);
        if let Some(word) = first.first_mut()
        {
            *word = self.sequence;
        }
        for (word, chunk) in pin.iter_mut().zip(self.pin.as_chunks::<8>().0)
        {
            *word = u64::from_le_bytes(*chunk);
        }
        words
    }

    /// The reply `reply` carries: `None` unless it carries at least
    /// [`OPEN_INDEX_REPLY_WORDS`] words.
    #[must_use]
    pub fn decode(reply: &crate::IpcMessage) -> Option<Self>
    {
        if reply.word_count() < OPEN_INDEX_REPLY_WORDS
        {
            return None;
        }
        Some(Self {
            sequence: reply.word(0),
            pin: digest_at(reply, 1),
        })
    }
}

/// The longest member name a [`READ_MEMBER`] request carries: a statement
/// index's name (`objsig::NAME_MAX`), which procmgr's process table holds
/// this to.
pub const READ_MEMBER_NAME_MAX: usize = 256;

/// The most data words a [`READ_MEMBER`] request carries: the name's length
/// word and its longest name.
pub const READ_MEMBER_MAX_WORDS: usize = 1 + READ_MEMBER_NAME_MAX.div_ceil(8);

const _: () = core::assert!(READ_MEMBER_MAX_WORDS <= crate::MSG_DATA_WORDS_MAX);

/// A [`READ_MEMBER`] request's data words: the member's name in a name block
/// at word 0 (`crate::name_block`), 1 to [`READ_MEMBER_NAME_MAX`] bytes;
/// procmgr judges its form (`objsig::name_is_relative_path`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadMemberRequest<'a>
{
    /// The member's name, relative to the statement's directory.
    pub name: &'a [u8],
}

impl<'a> ReadMemberRequest<'a>
{
    /// The request `req` carries: `None` when its name block is missing,
    /// empty, longer than [`READ_MEMBER_NAME_MAX`] or not covered by the words
    /// delivered.
    #[must_use]
    pub fn decode(req: &'a crate::IpcMessage) -> Option<Self>
    {
        crate::name_block(req, 0, READ_MEMBER_NAME_MAX).map(|name| Self { name })
    }

    /// The request's message, label [`READ_MEMBER`], its handle to go in
    /// `caps[0]`; `None` for a name empty or past [`READ_MEMBER_NAME_MAX`].
    #[must_use]
    pub fn builder(&self) -> Option<crate::IpcMessageBuilder>
    {
        crate::with_name_block(
            crate::IpcMessage::builder(READ_MEMBER),
            0,
            self.name,
            READ_MEMBER_NAME_MAX,
        )
    }
}

/// [`TRUST_EXTEND`] directory bit 0: the machine's `trust/` directory, read
/// under the `machine-config.trust` count. The owners' directories take the
/// bits after it when owner scope comes.
pub const TRUST_DIR_MACHINE: u64 = 1 << 0;

/// Every [`TRUST_EXTEND`] directory bit procmgr serves.
pub const TRUST_DIRS: u64 = TRUST_DIR_MACHINE;

/// The directories a [`TRUST_EXTEND`] request `req` names: its one data
/// word, when it names at least one directory and no bit outside
/// [`TRUST_DIRS`]; `None` otherwise, which procmgr refuses
/// `INVALID_ARGUMENT`.
#[must_use]
pub fn trust_dirs(req: &crate::IpcMessage) -> Option<u64>
{
    let dirs = req.word(0);
    (req.word_count() == 1 && dirs != 0 && dirs & !TRUST_DIRS == 0).then_some(dirs)
}

/// Data words one [`LIST_JOBS`] entry takes: a [`LIST_CHILDREN`] entry,
/// the job's key in place of the badge.
pub const LIST_JOBS_WORDS_PER_ENTRY: usize = LIST_CHILDREN_WORDS_PER_ENTRY;

/// Entries one [`LIST_JOBS`] reply carries at most.
pub const LIST_JOBS_PAGE: usize = LIST_CHILDREN_PAGE;

/// Where a [`LIST_JOBS`] request `req` starts: `Some(None)` for the
/// listing's first page (`data[0]` 0, one data word), `Some(Some(key))`
/// to resume after `key` (`data[0]` 1, `data[1]` the key); `None` for
/// any other layout, which procmgr refuses `INVALID_ARGUMENT`.
#[must_use]
pub fn list_jobs_after(req: &crate::IpcMessage) -> Option<Option<u64>>
{
    match req.words()
    {
        [0] => Some(None),
        [1, key] => Some(Some(*key)),
        _ => None,
    }
}

/// Where a [`LIST_PROCESSES`], [`LIST_CHILDREN`] or
/// [`QUERY_LIVE_PROCESSES`] request `req` starts: `Some(None)` for the
/// listing's first page (`data[0]` 0, whatever `data[1]` holds),
/// `Some(Some(badge))` to resume after `badge` (`data[0]` 1, `data[1]` the
/// badge, 0 when it was not sent); `None` for any other `data[0]`, which
/// procmgr refuses `INVALID_ARGUMENT`.
#[must_use]
pub fn list_after(req: &crate::IpcMessage) -> Option<Option<u64>>
{
    match req.word(0)
    {
        0 => Some(None),
        1 => Some(Some(req.word(1))),
        _ => None,
    }
}

/// The direction a [`CONFIGURE_PIPE`] request `req` names, `data[0]`:
/// [`PIPE_DIR_STDIN`], [`PIPE_DIR_STDOUT`] or [`PIPE_DIR_STDERR`]; `None`
/// for any other word, which procmgr refuses `INVALID_ARGUMENT`.
#[must_use]
pub fn pipe_direction(req: &crate::IpcMessage) -> Option<u64>
{
    match req.word(0)
    {
        direction @ (PIPE_DIR_STDIN | PIPE_DIR_STDOUT | PIPE_DIR_STDERR) => Some(direction),
        _ => None,
    }
}

/// An [`ATTACH_PROCESS`] request's data words: the process it names, and the
/// first thread its reply lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttachRequest
{
    /// `data[0]`: the target's process badge, or the crash badge of one of
    /// its threads, which procmgr looks up.
    pub target: u64,
    /// `data[1]`: the index of the first thread to list, 0 when it was not
    /// sent. An index past the process's threads lists none.
    pub first: usize,
}

impl AttachRequest
{
    /// The request `req` carries. Every pair of words is one: the target is
    /// a name the lookup judges, and the index only bounds the page.
    #[must_use]
    pub fn decode(req: &crate::IpcMessage) -> Self
    {
        Self {
            target: req.word(0),
            // An index no `usize` holds is past every process's threads.
            first: usize::try_from(req.word(1)).unwrap_or(usize::MAX),
        }
    }
}

/// What a [`QUIESCE`] request asks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuiesceRequest
{
    /// Record a quiesce point: the restore stack pointer `data[0]` and the
    /// Notification `caps[0]`, each nonzero.
    Enter
    {
        /// The stack pointer a restore resumes the main thread on.
        restore_sp: u64,
        /// The cap signalled once a complete checkpoint has been delivered,
        /// whose kind and rights the handler checks.
        notify: u64,
    },
    /// End the point, if any: `data[0]` zero and no cap, or a null one.
    End,
}

impl QuiesceRequest
{
    /// What `req` asks, or `None`, which procmgr refuses
    /// `INVALID_ARGUMENT`: a stack pointer without a cap, or a cap without a
    /// stack pointer.
    #[must_use]
    pub fn decode(req: &crate::IpcMessage) -> Option<Self>
    {
        match (req.word(0), req.caps().first().copied().unwrap_or(0))
        {
            (0, 0) => Some(Self::End),
            (0, _) | (_, 0) => None,
            (restore_sp, notify) => Some(Self::Enter { restore_sp, notify }),
        }
    }
}

/// Write entry `index` of a [`LIST_JOBS`] reply into `words`, as
/// [`pack_child_entry`] writes a child's: the job's key, its first
/// process's name and its pages. Returns `false`, writing nothing, when the
/// entry does not fit `words`.
pub fn pack_job_entry(words: &mut [u64], index: usize, key: u64, name: &[u8], pages: u64) -> bool
{
    pack_child_entry(words, index, key, name, pages)
}

/// Read entry `index` of a [`LIST_JOBS`] reply's data words `words`:
/// the job's key, its name, written to the front of `name`, the name's
/// length, and its pages. `None` as for [`unpack_child_entry`].
#[must_use]
pub fn unpack_job_entry(
    words: &[u64],
    index: usize,
    name: &mut [u8; super::svcmgr_labels::NAME_MAX],
) -> Option<(u64, usize, u64)>
{
    unpack_child_entry(words, index, name)
}

/// [`ObserverEvent`] event: the process ended.
pub const OBSERVE_EVENT_END: u8 = 1;
/// [`ObserverEvent`] event: the process stopped.
pub const OBSERVE_EVENT_STOP: u8 = 2;
/// [`ObserverEvent`] event: the process continued.
pub const OBSERVE_EVENT_CONTINUE: u8 = 3;

/// [`ObserverEvent`] cause of an end: a terminal end procmgr reaped, an
/// exit or a fault; the code is the exit reason
/// (docs/process-lifecycle.md § Exit reason).
pub const OBSERVE_CAUSE_EXITED: u8 = 1;
/// [`ObserverEvent`] cause of an end: a destroy (`DESTROY_PROCESS`,
/// `DESTROY_CHILD`, an ancestor's destroy, or the end of the parent of a
/// contained process); the code is `EXIT_KILLED`.
pub const OBSERVE_CAUSE_DESTROYED: u8 = 2;
/// [`ObserverEvent`] cause of an end or a stop: an [`INTERRUPT`] whose
/// default ended or stopped the process; the code is the interrupt's code.
pub const OBSERVE_CAUSE_INTERRUPTED: u8 = 3;
/// [`ObserverEvent`] cause of a stop or a continue: a [`STOP`] or a
/// [`CONTINUE`]; the code is 0.
pub const OBSERVE_CAUSE_REQUESTED: u8 = 4;
/// [`ObserverEvent`] cause of a stop: the process's own [`STOP_SELF`]; the
/// code is 0.
pub const OBSERVE_CAUSE_SELF: u8 = 5;
/// [`ObserverEvent`] cause of an end: the last process of a job ended, posted
/// to the job's observers (an [`OBSERVE`] on a handle naming a job); the
/// code is 0.
pub const OBSERVE_CAUSE_JOB_ENDED: u8 = 6;

/// [`ObserverEvent`] flag, bit 48 of the payload: the end was stated by the
/// process itself ([`EXIT_AS`]), not seen by procmgr.
pub const OBSERVE_STATED: u64 = 1 << 48;

/// [`OBSERVE`] flag, bit 0 of `data[1]`: post the observer each stop and
/// continue too. An observer bound without it is posted the end alone, one
/// entry in its life, so a queue with an entry free for each such observer
/// bound to it never refuses one.
pub const OBSERVE_TRANSITIONS: u64 = 1;

/// An [`OBSERVE`] request's data words: the observer's correlator, and
/// whether it asks for the stops and continues ([`OBSERVE_TRANSITIONS`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObserveRequest
{
    /// The tag word of every event posted to the observer.
    pub correlator: u64,
    /// Whether each stop and continue is posted beside the end.
    pub transitions: bool,
}

impl ObserveRequest
{
    /// The request `req` carries: the correlator in `data[0]` and the flags
    /// in `data[1]`, which a request of one word leaves 0, asking for the
    /// end alone. `None` when the flags set a bit other than
    /// [`OBSERVE_TRANSITIONS`], which procmgr refuses with
    /// `INVALID_ARGUMENT`. The request gate admits one or two words
    /// ([`TABLE`]).
    #[must_use]
    pub fn decode(req: &crate::IpcMessage) -> Option<Self>
    {
        let flags = req.word(1);
        (flags & !OBSERVE_TRANSITIONS == 0).then_some(Self {
            correlator: req.word(0),
            transitions: flags == OBSERVE_TRANSITIONS,
        })
    }

    /// The request's data words, as [`Self::decode`] reads them.
    #[must_use]
    pub fn words(&self) -> [u64; 2]
    {
        let flags = if self.transitions
        {
            OBSERVE_TRANSITIONS
        }
        else
        {
            0
        };
        [self.correlator, flags]
    }
}

/// One event procmgr posts to an observer ([`OBSERVE`]): the payload word of
/// the event-queue entry, whose tag is the observer's correlator. Bits 0..32
/// hold the code, 32..40 the event, 40..48 the cause, bit 48 the
/// [`OBSERVE_STATED`] flag, and 49..64 are zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObserverEvent
{
    /// [`OBSERVE_EVENT_END`], [`OBSERVE_EVENT_STOP`] or
    /// [`OBSERVE_EVENT_CONTINUE`].
    pub event: u8,
    /// The cause, an `OBSERVE_CAUSE_*` the event admits.
    pub cause: u8,
    /// The code the cause gives.
    pub code: u32,
    /// Whether the process stated the end ([`EXIT_AS`]); only an end is
    /// stated.
    pub stated: bool,
}

impl ObserverEvent
{
    /// The payload word of the event.
    #[must_use]
    pub fn payload(self) -> u64
    {
        let stated = if self.stated { OBSERVE_STATED } else { 0 };
        u64::from(self.code)
            | (u64::from(self.event) << 32)
            | (u64::from(self.cause) << 40)
            | stated
    }

    /// The event `payload` carries: an event and a cause it admits (an end
    /// [`OBSERVE_CAUSE_EXITED`], [`OBSERVE_CAUSE_DESTROYED`],
    /// [`OBSERVE_CAUSE_INTERRUPTED`] or, unstated with code 0,
    /// [`OBSERVE_CAUSE_JOB_ENDED`], a stop [`OBSERVE_CAUSE_REQUESTED`],
    /// [`OBSERVE_CAUSE_SELF`] or [`OBSERVE_CAUSE_INTERRUPTED`], a continue
    /// [`OBSERVE_CAUSE_REQUESTED`]), the [`OBSERVE_STATED`] flag only on an
    /// end, and bits 49..64 zero; `None` otherwise.
    #[must_use]
    pub fn decode(payload: u64) -> Option<Self>
    {
        if payload >> 49 != 0
        {
            return None;
        }
        let event = Self {
            event: u8::try_from((payload >> 32) & 0xFF).ok()?,
            cause: u8::try_from((payload >> 40) & 0xFF).ok()?,
            code: u32::try_from(payload & 0xFFFF_FFFF).ok()?,
            stated: payload & OBSERVE_STATED != 0,
        };
        let admitted = (matches!(
            (event.event, event.cause),
            (
                OBSERVE_EVENT_END,
                OBSERVE_CAUSE_EXITED | OBSERVE_CAUSE_DESTROYED | OBSERVE_CAUSE_INTERRUPTED
            ) | (
                OBSERVE_EVENT_STOP,
                OBSERVE_CAUSE_REQUESTED | OBSERVE_CAUSE_SELF | OBSERVE_CAUSE_INTERRUPTED
            ) | (OBSERVE_EVENT_CONTINUE, OBSERVE_CAUSE_REQUESTED)
        ) && (!event.stated || event.event == OBSERVE_EVENT_END))
            || (event.event, event.cause, event.code, event.stated)
                == (OBSERVE_EVENT_END, OBSERVE_CAUSE_JOB_ENDED, 0, false);
        admitted.then_some(event)
    }
}

/// The operations of procmgr's endpoint, one per label, as its request gate
/// admits them ([`TABLE`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcmgrOp
{
    /// [`CREATE_PROCESS`].
    CreateProcess,
    /// [`CREATE_FROM_FILE`].
    CreateFromFile,
    /// [`CREATE_FROM_APP`].
    CreateFromApp,
    /// [`CREATE_UNSEALED`].
    CreateUnsealed,
    /// [`START_PROCESS`].
    StartProcess,
    /// [`RELEASE_HOLD`].
    ReleaseHold,
    /// [`DESTROY_PROCESS`].
    DestroyProcess,
    /// [`QUERY_PROCESS`].
    QueryProcess,
    /// [`CONFIGURE_PIPE`].
    ConfigurePipe,
    /// [`CONFIGURE_NAMESPACE`].
    ConfigureNamespace,
    /// [`CONFIGURE_CREATOR`].
    ConfigureCreator,
    /// [`BIND_DEATH_OBSERVER`].
    BindDeathObserver,
    /// [`LIST_CHILDREN`].
    ListChildren,
    /// [`DESTROY_CHILD`].
    DestroyChild,
    /// [`CHECKPOINT`].
    Checkpoint,
    /// [`NARROW`].
    Narrow,
    /// [`STOP`].
    Stop,
    /// [`CONTINUE`].
    Continue,
    /// [`INTERRUPT`].
    Interrupt,
    /// [`OBSERVE`].
    Observe,
    /// [`STOP_SELF`].
    StopSelf,
    /// [`TAKE_EVENTS`].
    TakeEvents,
    /// [`EXIT_AS`].
    ExitAs,
    /// [`QUIESCE`].
    Quiesce,
    /// [`REGISTER_END_QUEUE`].
    RegisterEndQueue,
    /// [`REGISTER_THREAD`].
    RegisterThread,
    /// [`DECLARE_NO_DEBUG`].
    DeclareNoDebug,
    /// [`DECLARE_NO_CORE`].
    DeclareNoCore,
    /// [`READ_VERIFIED`].
    ReadVerified,
    /// [`READ_APP_FILE`].
    ReadAppFile,
    /// [`QUERY_IDENTITY`].
    QueryIdentity,
    /// [`QUERY_ROOT`].
    QueryRoot,
    /// [`OPEN_INDEX`].
    OpenIndex,
    /// [`READ_MEMBER`].
    ReadMember,
    /// [`READ_INDEX`].
    ReadIndex,
    /// [`CLOSE_INDEX`].
    CloseIndex,
    /// [`TRUST_EXTEND`].
    TrustExtend,
    /// [`RELEASE_TREE_CREATOR`].
    ReleaseTreeCreator,
    /// [`MINT_VIEW_INSTALLER`].
    MintViewInstaller,
    /// [`INSTALL_VIEW`].
    InstallView,
    /// [`CONFIGURE_TREE`].
    ConfigureTree,
    /// [`LIST_JOBS`].
    ListJobs,
    /// [`DESTROY_JOB`].
    DestroyJob,
    /// [`REGISTER_DEATH_EQ`].
    RegisterDeathEq,
    /// [`QUERY_LIVE_PROCESSES`].
    QueryLiveProcesses,
    /// [`QUERY_SENDER_IDENTITY`].
    QuerySenderIdentity,
    /// [`REGISTER_CRASH_SERVICE`].
    RegisterCrashService,
    /// [`ATTACH_PROCESS`].
    AttachProcess,
    /// [`DETACH_PROCESS`].
    DetachProcess,
    /// [`LIST_PROCESSES`].
    ListProcesses,
    /// [`CRASH_REPORTER`].
    CrashReporter,
    /// [`HOLD_FAULTED`].
    HoldFaulted,
    /// [`MAKE_RESIDENT`].
    MakeResident,
    /// [`MAKE_PRIVATE`].
    MakePrivate,
    /// [`QUERY_RESIDENCY`].
    QueryResidency,
    /// [`SNAPSHOT`].
    Snapshot,
    /// [`REGISTER_INIT_TEARDOWN`].
    RegisterInitTeardown,
    /// [`INIT_TEARDOWN_DONE`].
    InitTeardownDone,
    /// [`QUERY_INIT_REAP`].
    QueryInitReap,
}

/// The row of the label `opcode`, whose every bit is the opcode's, for `op`
/// on a badge of `kind`, which needs `rights` and carries `words` data words
/// and `caps` capabilities.
const fn row(
    op: ProcmgrOp,
    opcode: u64,
    kind: Kind,
    rights: crate::gate::Need,
    words: crate::gate::Count,
    caps: crate::gate::Count,
) -> crate::gate::Row<ProcmgrOp>
{
    crate::gate::Row {
        op,
        opcode,
        mask: crate::gate::WHOLE_LABEL,
        kind,
        rights,
        words,
        caps,
    }
}

/// The row of the create label `opcode` for `op` on a badge of `kind`, with
/// no right: the label's flags are packed fields, outside the row's mask, and
/// it carries `words` data words and its object's source with up to every
/// capability a message carries.
const fn create_row(
    op: ProcmgrOp,
    opcode: u64,
    kind: Kind,
    words: crate::gate::Count,
) -> crate::gate::Row<ProcmgrOp>
{
    crate::gate::Row {
        op,
        opcode,
        mask: CREATE_OPCODE_MASK,
        kind,
        rights: crate::gate::Need::Nothing,
        words,
        caps: crate::gate::Count::between(1, 4),
    }
}

/// The gate rows of every label of procmgr's endpoint.
///
/// - A client badge (kind 0) is a process's own procmgr cap or an authority
///   svcmgr minted. It is served the creates, the labels that name their
///   sender, the init-reap labels and, with [`DEATH_EQ_AUTHORITY`] or
///   [`DEBUG_AUTHORITY`], the labels of that authority. The labels that need
///   no right take any rights, since a process's own cap may carry an
///   authority.
/// - A process handle is served the labels that name its child, with no
///   right, and the creates of a signed object, made as its child's.
/// - A launcher handle and a job-control handle are served the labels of the
///   rights they carry, each its own.
/// - A release token, a view installer, a job root and a verified-index handle
///   are each served the labels of their kind alone.
/// - A session creator is served the creates of a signed object and of an app,
///   and with its rights [`MINT_VIEW_INSTALLER`], [`CONFIGURE_TREE`] and
///   [`TRUST_EXTEND`]; a tree creator the creates and
///   [`RELEASE_TREE_CREATOR`].
///
/// What a row cannot say its handler checks: a create's flags and fields, the
/// un-badged sender of [`REGISTER_INIT_TEARDOWN`] and [`INIT_TEARDOWN_DONE`],
/// which the badge layout does not tell from a badge of kind 0 with no
/// rights, and the sender's record where a label reads it. The counts are
/// each label's wire layout. Those of a constant are written as numbers, since
/// a count is a `u8`, and the assert after [`LABELS`] holds them to it.
const ROWS: [crate::gate::Row<ProcmgrOp>; 83] = {
    use crate::gate::{Count, Need};
    [
        create_row(
            ProcmgrOp::CreateProcess,
            CREATE_PROCESS,
            Kind::CLIENT,
            Count::between(1, 64),
        ),
        create_row(
            ProcmgrOp::CreateProcess,
            CREATE_PROCESS,
            PROCESS_HANDLE,
            Count::between(1, 64),
        ),
        create_row(
            ProcmgrOp::CreateProcess,
            CREATE_PROCESS,
            SESSION_CREATOR,
            Count::between(1, 64),
        ),
        create_row(
            ProcmgrOp::CreateProcess,
            CREATE_PROCESS,
            TREE_CREATOR,
            Count::between(1, 64),
        ),
        create_row(
            ProcmgrOp::CreateFromFile,
            CREATE_FROM_FILE,
            Kind::CLIENT,
            Count::between(1, 64),
        ),
        create_row(
            ProcmgrOp::CreateFromFile,
            CREATE_FROM_FILE,
            PROCESS_HANDLE,
            Count::between(1, 64),
        ),
        create_row(
            ProcmgrOp::CreateFromFile,
            CREATE_FROM_FILE,
            SESSION_CREATOR,
            Count::between(1, 64),
        ),
        create_row(
            ProcmgrOp::CreateFromFile,
            CREATE_FROM_FILE,
            TREE_CREATOR,
            Count::between(1, 64),
        ),
        create_row(
            ProcmgrOp::CreateFromApp,
            CREATE_FROM_APP,
            Kind::CLIENT,
            Count::between(2, 63),
        ),
        create_row(
            ProcmgrOp::CreateFromApp,
            CREATE_FROM_APP,
            SESSION_CREATOR,
            Count::between(2, 63),
        ),
        create_row(
            ProcmgrOp::CreateFromApp,
            CREATE_FROM_APP,
            TREE_CREATOR,
            Count::between(2, 63),
        ),
        create_row(
            ProcmgrOp::CreateUnsealed,
            CREATE_UNSEALED,
            Kind::CLIENT,
            Count::between(3, 39),
        ),
        row(
            ProcmgrOp::StartProcess,
            START_PROCESS,
            PROCESS_HANDLE,
            Need::Nothing,
            Count::between(0, 2),
            Count::exactly(0),
        ),
        row(
            ProcmgrOp::StartProcess,
            START_PROCESS,
            LAUNCHER_HANDLE,
            Need::Every(LAUNCHER_RIGHT_START),
            Count::between(0, 2),
            Count::exactly(0),
        ),
        row(
            ProcmgrOp::ReleaseHold,
            RELEASE_HOLD,
            RELEASE_TOKEN,
            Need::Nothing,
            Count::exactly(0),
            Count::exactly(0),
        ),
        row(
            ProcmgrOp::DestroyProcess,
            DESTROY_PROCESS,
            PROCESS_HANDLE,
            Need::Nothing,
            Count::exactly(0),
            Count::exactly(0),
        ),
        row(
            ProcmgrOp::DestroyProcess,
            DESTROY_PROCESS,
            LAUNCHER_HANDLE,
            Need::Every(LAUNCHER_RIGHT_DESTROY),
            Count::exactly(0),
            Count::exactly(0),
        ),
        row(
            ProcmgrOp::QueryProcess,
            QUERY_PROCESS,
            PROCESS_HANDLE,
            Need::Nothing,
            Count::exactly(0),
            Count::exactly(0),
        ),
        row(
            ProcmgrOp::QueryProcess,
            QUERY_PROCESS,
            LAUNCHER_HANDLE,
            Need::Every(LAUNCHER_RIGHT_QUERY),
            Count::exactly(0),
            Count::exactly(0),
        ),
        row(
            ProcmgrOp::ConfigurePipe,
            CONFIGURE_PIPE,
            PROCESS_HANDLE,
            Need::Nothing,
            Count::exactly(2),
            Count::exactly(3),
        ),
        row(
            ProcmgrOp::ConfigurePipe,
            CONFIGURE_PIPE,
            LAUNCHER_HANDLE,
            Need::Every(LAUNCHER_RIGHT_CONFIGURE_PIPE),
            Count::exactly(2),
            Count::exactly(3),
        ),
        row(
            ProcmgrOp::ConfigureNamespace,
            CONFIGURE_NAMESPACE,
            PROCESS_HANDLE,
            Need::Nothing,
            Count::exactly(0),
            Count::between(1, 2),
        ),
        row(
            ProcmgrOp::ConfigureCreator,
            CONFIGURE_CREATOR,
            PROCESS_HANDLE,
            Need::Nothing,
            Count::exactly(1),
            Count::exactly(1),
        ),
        row(
            ProcmgrOp::BindDeathObserver,
            BIND_DEATH_OBSERVER,
            PROCESS_HANDLE,
            Need::Nothing,
            Count::exactly(1),
            Count::exactly(1),
        ),
        row(
            ProcmgrOp::ListChildren,
            LIST_CHILDREN,
            PROCESS_HANDLE,
            Need::Nothing,
            Count::between(1, 2),
            Count::exactly(0),
        ),
        row(
            ProcmgrOp::ListChildren,
            LIST_CHILDREN,
            LAUNCHER_HANDLE,
            Need::Every(LAUNCHER_RIGHT_LIST_CHILDREN),
            Count::between(1, 2),
            Count::exactly(0),
        ),
        row(
            ProcmgrOp::DestroyChild,
            DESTROY_CHILD,
            PROCESS_HANDLE,
            Need::Nothing,
            Count::exactly(1),
            Count::exactly(0),
        ),
        row(
            ProcmgrOp::DestroyChild,
            DESTROY_CHILD,
            LAUNCHER_HANDLE,
            Need::Every(LAUNCHER_RIGHT_DESTROY_CHILD),
            Count::exactly(1),
            Count::exactly(0),
        ),
        row(
            ProcmgrOp::Checkpoint,
            CHECKPOINT,
            PROCESS_HANDLE,
            Need::Nothing,
            Count::exactly(0),
            Count::exactly(1),
        ),
        row(
            ProcmgrOp::Narrow,
            NARROW,
            LAUNCHER_HANDLE,
            Need::Every(LAUNCHER_RIGHT_NARROW),
            Count::exactly(2),
            Count::exactly(0),
        ),
        row(
            ProcmgrOp::Stop,
            STOP,
            PROCESS_HANDLE,
            Need::Nothing,
            Count::exactly(0),
            Count::exactly(0),
        ),
        row(
            ProcmgrOp::Stop,
            STOP,
            LAUNCHER_HANDLE,
            Need::Every(LAUNCHER_RIGHT_STOP),
            Count::exactly(0),
            Count::exactly(0),
        ),
        row(
            ProcmgrOp::Stop,
            STOP,
            JOB_CONTROL_HANDLE,
            Need::Every(JOB_RIGHT_STOP),
            Count::exactly(0),
            Count::exactly(0),
        ),
        row(
            ProcmgrOp::Continue,
            CONTINUE,
            PROCESS_HANDLE,
            Need::Nothing,
            Count::exactly(0),
            Count::exactly(0),
        ),
        row(
            ProcmgrOp::Continue,
            CONTINUE,
            LAUNCHER_HANDLE,
            Need::Every(LAUNCHER_RIGHT_CONTINUE),
            Count::exactly(0),
            Count::exactly(0),
        ),
        row(
            ProcmgrOp::Continue,
            CONTINUE,
            JOB_CONTROL_HANDLE,
            Need::Every(JOB_RIGHT_CONTINUE),
            Count::exactly(0),
            Count::exactly(0),
        ),
        row(
            ProcmgrOp::Interrupt,
            INTERRUPT,
            PROCESS_HANDLE,
            Need::Nothing,
            Count::exactly(2),
            Count::exactly(0),
        ),
        row(
            ProcmgrOp::Interrupt,
            INTERRUPT,
            LAUNCHER_HANDLE,
            Need::Every(LAUNCHER_RIGHT_INTERRUPT),
            Count::exactly(2),
            Count::exactly(0),
        ),
        row(
            ProcmgrOp::Interrupt,
            INTERRUPT,
            JOB_CONTROL_HANDLE,
            Need::Every(JOB_RIGHT_INTERRUPT),
            Count::exactly(2),
            Count::exactly(0),
        ),
        row(
            ProcmgrOp::Observe,
            OBSERVE,
            PROCESS_HANDLE,
            Need::Nothing,
            Count::between(1, 2),
            Count::exactly(1),
        ),
        row(
            ProcmgrOp::Observe,
            OBSERVE,
            LAUNCHER_HANDLE,
            Need::Every(LAUNCHER_RIGHT_OBSERVE),
            Count::between(1, 2),
            Count::exactly(1),
        ),
        row(
            ProcmgrOp::Observe,
            OBSERVE,
            JOB_CONTROL_HANDLE,
            Need::Every(JOB_RIGHT_OBSERVE),
            Count::between(1, 2),
            Count::exactly(1),
        ),
        row(
            ProcmgrOp::StopSelf,
            STOP_SELF,
            Kind::CLIENT,
            Need::Nothing,
            Count::exactly(0),
            Count::exactly(0),
        ),
        row(
            ProcmgrOp::TakeEvents,
            TAKE_EVENTS,
            Kind::CLIENT,
            Need::Nothing,
            Count::exactly(0),
            Count::exactly(0),
        ),
        row(
            ProcmgrOp::ExitAs,
            EXIT_AS,
            Kind::CLIENT,
            Need::Nothing,
            Count::exactly(2),
            Count::exactly(0),
        ),
        row(
            ProcmgrOp::Quiesce,
            QUIESCE,
            Kind::CLIENT,
            Need::Nothing,
            Count::between(0, 1),
            Count::between(0, 1),
        ),
        row(
            ProcmgrOp::RegisterEndQueue,
            REGISTER_END_QUEUE,
            Kind::CLIENT,
            Need::Nothing,
            Count::exactly(1),
            Count::exactly(1),
        ),
        row(
            ProcmgrOp::RegisterThread,
            REGISTER_THREAD,
            Kind::CLIENT,
            Need::Nothing,
            Count::exactly(0),
            Count::exactly(1),
        ),
        row(
            ProcmgrOp::DeclareNoDebug,
            DECLARE_NO_DEBUG,
            Kind::CLIENT,
            Need::Nothing,
            Count::exactly(0),
            Count::exactly(0),
        ),
        row(
            ProcmgrOp::DeclareNoCore,
            DECLARE_NO_CORE,
            Kind::CLIENT,
            Need::Nothing,
            Count::exactly(0),
            Count::exactly(0),
        ),
        row(
            ProcmgrOp::ReadVerified,
            READ_VERIFIED,
            Kind::CLIENT,
            Need::Nothing,
            Count::between(4, 35),
            Count::exactly(1),
        ),
        row(
            ProcmgrOp::ReadAppFile,
            READ_APP_FILE,
            Kind::CLIENT,
            Need::Nothing,
            Count::between(18, 49),
            Count::exactly(1),
        ),
        row(
            ProcmgrOp::QueryIdentity,
            QUERY_IDENTITY,
            Kind::CLIENT,
            Need::Nothing,
            Count::exactly(1),
            Count::exactly(0),
        ),
        row(
            ProcmgrOp::QueryIdentity,
            QUERY_IDENTITY,
            PROCESS_HANDLE,
            Need::Nothing,
            Count::exactly(1),
            Count::exactly(0),
        ),
        row(
            ProcmgrOp::QueryIdentity,
            QUERY_IDENTITY,
            LAUNCHER_HANDLE,
            Need::Every(LAUNCHER_RIGHT_QUERY),
            Count::exactly(1),
            Count::exactly(0),
        ),
        row(
            ProcmgrOp::QueryRoot,
            QUERY_ROOT,
            Kind::CLIENT,
            Need::Nothing,
            Count::exactly(8),
            Count::exactly(0),
        ),
        row(
            ProcmgrOp::OpenIndex,
            OPEN_INDEX,
            Kind::CLIENT,
            Need::Nothing,
            Count::between(3, 35),
            Count::exactly(1),
        ),
        row(
            ProcmgrOp::ReadMember,
            READ_MEMBER,
            Kind::CLIENT,
            Need::Nothing,
            Count::between(2, 33),
            Count::exactly(1),
        ),
        row(
            ProcmgrOp::ReadIndex,
            READ_INDEX,
            Kind::CLIENT,
            Need::Nothing,
            Count::exactly(0),
            Count::exactly(1),
        ),
        row(
            ProcmgrOp::CloseIndex,
            CLOSE_INDEX,
            VERIFIED_INDEX,
            Need::Nothing,
            Count::exactly(0),
            Count::exactly(0),
        ),
        row(
            ProcmgrOp::TrustExtend,
            TRUST_EXTEND,
            SESSION_CREATOR,
            Need::Every(SESSION_RIGHT_TRUST_EXTEND),
            Count::exactly(1),
            Count::exactly(2),
        ),
        row(
            ProcmgrOp::ReleaseTreeCreator,
            RELEASE_TREE_CREATOR,
            TREE_CREATOR,
            Need::Nothing,
            Count::exactly(0),
            Count::exactly(0),
        ),
        row(
            ProcmgrOp::MintViewInstaller,
            MINT_VIEW_INSTALLER,
            SESSION_CREATOR,
            Need::Every(SESSION_RIGHT_VIEW_INSTALLER),
            Count::exactly(0),
            Count::exactly(1),
        ),
        row(
            ProcmgrOp::InstallView,
            INSTALL_VIEW,
            VIEW_INSTALLER,
            Need::Nothing,
            Count::between(1, 26),
            Count::between(1, 4),
        ),
        row(
            ProcmgrOp::ConfigureTree,
            CONFIGURE_TREE,
            SESSION_CREATOR,
            Need::Every(SESSION_RIGHT_CONFIGURE_TREE),
            Count::between(1, 2),
            Count::between(1, 2),
        ),
        row(
            ProcmgrOp::ListJobs,
            LIST_JOBS,
            JOB_ROOT,
            Need::Every(JOB_ROOT_RIGHT_LIST),
            Count::between(1, 2),
            Count::exactly(0),
        ),
        row(
            ProcmgrOp::DestroyJob,
            DESTROY_JOB,
            JOB_ROOT,
            Need::Every(JOB_ROOT_RIGHT_DESTROY),
            Count::exactly(1),
            Count::exactly(0),
        ),
        row(
            ProcmgrOp::RegisterDeathEq,
            REGISTER_DEATH_EQ,
            Kind::CLIENT,
            Need::Every(DEATH_EQ_AUTHORITY),
            Count::exactly(0),
            Count::exactly(1),
        ),
        row(
            ProcmgrOp::QueryLiveProcesses,
            QUERY_LIVE_PROCESSES,
            Kind::CLIENT,
            Need::Every(DEATH_EQ_AUTHORITY),
            Count::between(1, 2),
            Count::exactly(0),
        ),
        row(
            ProcmgrOp::QuerySenderIdentity,
            QUERY_SENDER_IDENTITY,
            Kind::CLIENT,
            Need::Every(DEATH_EQ_AUTHORITY),
            Count::exactly(2),
            Count::exactly(0),
        ),
        row(
            ProcmgrOp::RegisterCrashService,
            REGISTER_CRASH_SERVICE,
            Kind::CLIENT,
            Need::Every(DEBUG_AUTHORITY),
            Count::exactly(0),
            Count::exactly(1),
        ),
        row(
            ProcmgrOp::AttachProcess,
            ATTACH_PROCESS,
            Kind::CLIENT,
            Need::Every(DEBUG_AUTHORITY),
            Count::exactly(2),
            Count::between(0, 1),
        ),
        row(
            ProcmgrOp::DetachProcess,
            DETACH_PROCESS,
            Kind::CLIENT,
            Need::Every(DEBUG_AUTHORITY),
            Count::exactly(1),
            Count::exactly(0),
        ),
        row(
            ProcmgrOp::ListProcesses,
            LIST_PROCESSES,
            Kind::CLIENT,
            Need::Every(DEBUG_AUTHORITY),
            Count::between(1, 2),
            Count::exactly(0),
        ),
        row(
            ProcmgrOp::CrashReporter,
            CRASH_REPORTER,
            Kind::CLIENT,
            Need::Every(DEBUG_AUTHORITY),
            Count::exactly(1),
            Count::exactly(0),
        ),
        row(
            ProcmgrOp::HoldFaulted,
            HOLD_FAULTED,
            Kind::CLIENT,
            Need::Every(DEBUG_AUTHORITY),
            Count::exactly(1),
            Count::exactly(1),
        ),
        row(
            ProcmgrOp::MakeResident,
            MAKE_RESIDENT,
            Kind::CLIENT,
            Need::Every(DEBUG_AUTHORITY),
            Count::exactly(3),
            Count::exactly(0),
        ),
        row(
            ProcmgrOp::MakePrivate,
            MAKE_PRIVATE,
            Kind::CLIENT,
            Need::Every(DEBUG_AUTHORITY),
            Count::exactly(3),
            Count::exactly(0),
        ),
        row(
            ProcmgrOp::QueryResidency,
            QUERY_RESIDENCY,
            Kind::CLIENT,
            Need::Every(DEBUG_AUTHORITY),
            Count::between(3, 4),
            Count::exactly(0),
        ),
        row(
            ProcmgrOp::Snapshot,
            SNAPSHOT,
            Kind::CLIENT,
            Need::Every(DEBUG_AUTHORITY),
            Count::exactly(1),
            Count::exactly(1),
        ),
        row(
            ProcmgrOp::RegisterInitTeardown,
            REGISTER_INIT_TEARDOWN,
            Kind::CLIENT,
            Need::Nothing,
            Count::exactly(1),
            Count::between(1, 4),
        ),
        row(
            ProcmgrOp::InitTeardownDone,
            INIT_TEARDOWN_DONE,
            Kind::CLIENT,
            Need::Nothing,
            Count::exactly(0),
            Count::exactly(0),
        ),
        row(
            ProcmgrOp::QueryInitReap,
            QUERY_INIT_REAP,
            Kind::CLIENT,
            Need::Nothing,
            Count::exactly(0),
            Count::exactly(0),
        ),
    ]
};

/// The table procmgr checks every request on its endpoint against before a
/// handler runs (docs/ipc-design.md § Request Contract).
pub const TABLE: crate::gate::Table<ProcmgrOp, crate::gate::BadgeLayout> =
    crate::gate::Table::new(&ROWS);

/// Every label of procmgr's endpoint, which [`TABLE`] serves.
pub const LABELS: [u64; 59] = [
    CREATE_PROCESS,
    CREATE_FROM_FILE,
    CREATE_FROM_APP,
    CREATE_UNSEALED,
    START_PROCESS,
    RELEASE_HOLD,
    DESTROY_PROCESS,
    QUERY_PROCESS,
    CONFIGURE_PIPE,
    CONFIGURE_NAMESPACE,
    CONFIGURE_CREATOR,
    BIND_DEATH_OBSERVER,
    LIST_CHILDREN,
    DESTROY_CHILD,
    CHECKPOINT,
    NARROW,
    STOP,
    CONTINUE,
    INTERRUPT,
    OBSERVE,
    STOP_SELF,
    TAKE_EVENTS,
    EXIT_AS,
    QUIESCE,
    REGISTER_END_QUEUE,
    REGISTER_THREAD,
    DECLARE_NO_DEBUG,
    DECLARE_NO_CORE,
    READ_VERIFIED,
    READ_APP_FILE,
    QUERY_IDENTITY,
    QUERY_ROOT,
    OPEN_INDEX,
    READ_MEMBER,
    READ_INDEX,
    CLOSE_INDEX,
    TRUST_EXTEND,
    RELEASE_TREE_CREATOR,
    MINT_VIEW_INSTALLER,
    INSTALL_VIEW,
    CONFIGURE_TREE,
    LIST_JOBS,
    DESTROY_JOB,
    REGISTER_DEATH_EQ,
    QUERY_LIVE_PROCESSES,
    QUERY_SENDER_IDENTITY,
    REGISTER_CRASH_SERVICE,
    ATTACH_PROCESS,
    DETACH_PROCESS,
    LIST_PROCESSES,
    CRASH_REPORTER,
    HOLD_FAULTED,
    MAKE_RESIDENT,
    MAKE_PRIVATE,
    QUERY_RESIDENCY,
    SNAPSHOT,
    REGISTER_INIT_TEARDOWN,
    INIT_TEARDOWN_DONE,
    QUERY_INIT_REAP,
];

const _: () = core::assert!(
    TABLE.serves_labels(&LABELS)
        && READ_VERIFIED_MIN_WORDS == 4
        && READ_VERIFIED_MAX_WORDS == 35
        && READ_APP_FILE_MIN_WORDS == 18
        && READ_APP_FILE_MAX_WORDS == 49
        && CREATE_FROM_APP_MIN_WORDS == 2
        && CREATE_FROM_APP_MAX_WORDS == 63
        && CREATE_UNSEALED_MIN_WORDS == 3
        && CREATE_UNSEALED_MAX_WORDS == 39
        && QUERY_ROOT_WORDS == 8
        && SENDER_IDENTITY_WORDS == 2
        && OPEN_INDEX_MIN_WORDS == 3
        && OPEN_INDEX_MAX_WORDS == 35
        && READ_MEMBER_MAX_WORDS == 33
        && INSTALL_VIEW_MAX_WORDS == 26
        && NARROW_WORDS == 2
        && INTERRUPT_WORDS == 2
        && EXIT_AS_WORDS == 2
        && crate::MSG_DATA_WORDS_MAX == 64
        && crate::MSG_CAP_SLOTS_MAX == 4
);

/// The operations of the crash endpoint while procmgr's decliner receives on
/// it, as its request gate admits them ([`CRASH_TABLE`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CrashOp
{
    /// A fault the kernel or a pager's forward delivers.
    Fault,
}

/// The gate rows of the crash endpoint: a fault on each kind of badge procmgr
/// binds an exception class under, the process badge (kind 0) and a
/// registered thread's crash badge ([`THREAD_CRASH_BINDING`]).
const CRASH_ROWS: [crate::gate::Row<CrashOp>; 2] = [
    crate::gate::fault_row(CrashOp::Fault, Kind::CLIENT, crate::gate::Need::Nothing),
    crate::gate::fault_row(
        CrashOp::Fault,
        THREAD_CRASH_BINDING,
        crate::gate::Need::Nothing,
    ),
];

/// The table procmgr's decliner checks every message on the crash endpoint
/// against (docs/ipc-design.md § Fault endpoints).
pub const CRASH_TABLE: crate::gate::Table<CrashOp, crate::gate::BadgeLayout> =
    crate::gate::Table::new(&CRASH_ROWS);

/// The operations of the endpoint a debugger binds the threads of its target
/// to, as its request gate admits them ([`DEBUGGER_TABLE`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DebuggerOp
{
    /// A fault or an upcall of a bound thread, which the kernel delivers.
    Stop,
}

/// The gate row of a debugger's endpoint: a fault on a debugger's binding
/// ([`DEBUGGER_BINDING`]).
const DEBUGGER_ROWS: [crate::gate::Row<DebuggerOp>; 1] = [crate::gate::fault_row(
    DebuggerOp::Stop,
    DEBUGGER_BINDING,
    crate::gate::Need::Nothing,
)];

/// The table a debugger checks every message on the endpoint it binds its
/// target's threads to against (docs/ipc-design.md § Fault endpoints).
pub const DEBUGGER_TABLE: crate::gate::Table<DebuggerOp, crate::gate::BadgeLayout> =
    crate::gate::Table::new(&DEBUGGER_ROWS);

const _: () = core::assert!(DEBUGGER_TABLE.serves_labels(&[]));

/// Right of a client badge on procmgr's main endpoint, right 1 of kind 0,
/// that authorises [`REGISTER_CRASH_SERVICE`], [`ATTACH_PROCESS`], [`LIST_PROCESSES`],
/// [`DETACH_PROCESS`], [`MAKE_RESIDENT`], [`MAKE_PRIVATE`], [`SNAPSHOT`],
/// [`QUERY_RESIDENCY`], [`CRASH_REPORTER`] and [`HOLD_FAULTED`]. svcmgr mints
/// it for a service whose definition sets `debug_authority = yes`, over
/// identity 0; no other path mints it. Who holds it is in `services/procmgr/docs/ipc-interface.md`
/// § `ATTACH_PROCESS`.
pub const DEBUG_AUTHORITY: Rights = Rights::bit::<1>();

/// Every right a client badge on procmgr's main endpoint may carry:
/// [`DEATH_EQ_AUTHORITY`] and [`DEBUG_AUTHORITY`]
/// (docs/capability-model.md § Kind and rights pattern).
pub const CLIENT_RIGHTS: Rights = DEATH_EQ_AUTHORITY.union(DEBUG_AUTHORITY);

/// Hand init's kernel-object caps and reclaimable Memory caps to
/// procmgr for the reap after init exits; init calls it on its exit
/// path, then `sys_thread_exit`s. The rounds, the death-EQ binding on
/// both init threads (correlator [`INIT_REAP_CORRELATOR`]), and the
/// replies are specified in `services/procmgr/docs/ipc-interface.md`
/// § `REGISTER_INIT_TEARDOWN` — init reap handoff.
pub const REGISTER_INIT_TEARDOWN: u64 = 15;

/// Notification end of init's reap-handoff cap stream. After this call
/// init has no caps left to transfer; procmgr's state machine
/// transitions to "armed". Init calls `sys_thread_exit` immediately
/// after this IPC replies. Replies `UNAUTHORIZED` from a sender badged as a
/// process, and `INVALID_ARGUMENT` when no handoff is open or the state
/// machine is already armed.
pub const INIT_TEARDOWN_DONE: u64 = 16;

/// Report the outcome of init's reap. Any caller; no caps, no state
/// change. Reply `SUCCESS` with `data[0]` = 1 once the reap has run (0
/// before) and `data[1]` = the release probe's outcome, one of
/// [`INIT_REAP_PROBE_UNCHECKED`], [`INIT_REAP_PROBE_RELEASED`], or
/// [`INIT_REAP_PROBE_HELD`]. Specified in
/// `services/procmgr/docs/ipc-interface.md` § `QUERY_INIT_REAP`.
pub const QUERY_INIT_REAP: u64 = 17;

/// [`QUERY_INIT_REAP`] probe outcome: no probe result (the reap has not
/// run, or procmgr could not place the probe).
pub const INIT_REAP_PROBE_UNCHECKED: u64 = 0;
/// [`QUERY_INIT_REAP`] probe outcome: init's `CSpace` is freed, which
/// released the probe endpoint it held. Final.
pub const INIT_REAP_PROBE_RELEASED: u64 = 1;
/// [`QUERY_INIT_REAP`] probe outcome: the probe endpoint is not released yet,
/// so init's `CSpace` is not freed. The kernel frees it some time after procmgr
/// deleted its last capability, so a later query can answer
/// [`INIT_REAP_PROBE_RELEASED`]; the caller bounds its own wait.
pub const INIT_REAP_PROBE_HELD: u64 = 2;

/// Reserved death-notification correlator used by `REGISTER_INIT_TEARDOWN`.
/// Per-child correlators are the full process badge, a kind 0 badge with no
/// rights over 48 random bits, which procmgr redraws below
/// `log_badges::LOG_BADGE_FIRST_CHILD`; this value sets every bit above the
/// identity field, so the two never collide.
pub const INIT_REAP_CORRELATOR: u64 = u64::MAX;

#[cfg(kani)]
mod proofs
{
    //! The contract of procmgr's create and `READ_VERIFIED` names, its list
    //! entries, and its app requests and replies (`crate::property`) on every
    //! input up to the bounds below.

    use super::{
        AppTarget, CREATE_APP_OWN_PROGRAM, CREATE_ARGV_ENV, CREATE_FROM_APP, CREATE_MEMORY_MAX,
        IDENTITY_FLAGS, IDENTITY_RECORDED, IdentityAnswer, IdentityRecord,
        LIST_CHILDREN_WORDS_PER_ENTRY, ROOT_LABEL_MAX, RootScope, create_app_word,
    };
    use crate::property;
    use crate::svcmgr_labels::NAME_WORDS;

    /// A `CREATE_FROM_APP` label of the own-program form that flags the
    /// argv/env header and the memory max, so its block starts at word 5.
    const OWN_PROGRAM_PAST_FIELDS: u64 =
        CREATE_FROM_APP | CREATE_APP_OWN_PROGRAM | CREATE_ARGV_ENV | CREATE_MEMORY_MAX;

    /// The longest list reply the harness reads: the count, one child entry and
    /// a word of a second.
    const LIST_BASE: usize = 1 + LIST_CHILDREN_WORDS_PER_ENTRY + 1;

    /// Every request of up to 8 data words has its create name and its
    /// `READ_VERIFIED` name read at their places, and its argv/env header
    /// read exactly; 8 words reach a name block past both optional fields.
    /// The longest loop is the builder's walk of the capabilities, so an unwind
    /// bound of `MSG_CAP_SLOTS_MAX + 2` covers it.
    #[kani::proof]
    #[kani::unwind(6)]
    fn every_request_name_is_read_in_place()
    {
        property::procmgr::procmgr_names_hold(&property::any_message::<8>());
    }

    /// An entry of any index of any list reply up to `LIST_BASE` words is read
    /// exactly as a process entry: entry 0 is whole, entry 1
    /// is cut, later ones are past it, and a shorter reply cuts them at every
    /// word. The decoder reads an entry by its index, the count `words[0]` and
    /// the reply's word count only, so a longer reply moves the same bounds.
    /// The longest loop is the walk of a name's words or of a word's 8 bytes,
    /// so an unwind bound of `NAME_WORDS + 2` covers it.
    #[kani::proof]
    #[kani::unwind(10)]
    fn every_process_entry_is_read_exactly()
    {
        const _: () = assert!(NAME_WORDS + 2 == 10);
        let words: [u64; LIST_BASE] = kani::any();
        let count: usize = kani::any();
        kani::assume(count <= words.len());
        property::procmgr::list_entry_holds(&words[..count], kani::any());
    }

    /// A process entry read from any list reply up to `LIST_BASE` words
    /// round-trips. Bounds as for the read.
    #[kani::proof]
    #[kani::unwind(10)]
    fn every_process_entry_round_trips()
    {
        let words: [u64; LIST_BASE] = kani::any();
        let count: usize = kani::any();
        kani::assume(count <= words.len());
        property::procmgr::list_entry_round_trip_holds(&words[..count], kani::any());
    }

    /// An entry of any index of any list reply up to `LIST_BASE` words is read
    /// exactly as a child entry. Bounds as for a process entry.
    #[kani::proof]
    #[kani::unwind(10)]
    fn every_child_entry_is_read_exactly()
    {
        let words: [u64; LIST_BASE] = kani::any();
        let count: usize = kani::any();
        kani::assume(count <= words.len());
        property::procmgr::child_entry_holds(&words[..count], kani::any());
    }

    /// A child entry read from any list reply up to `LIST_BASE` words
    /// round-trips. Bounds as for a process entry.
    #[kani::proof]
    #[kani::unwind(10)]
    fn every_child_entry_round_trips()
    {
        let words: [u64; LIST_BASE] = kani::any();
        let count: usize = kani::any();
        kani::assume(count <= words.len());
        property::procmgr::child_entry_round_trip_holds(&words[..count], kani::any());
    }

    /// Every request of up to 8 data words is decoded as a `READ_VERIFIED`
    /// request exactly: its length, its role word and its name block in
    /// place; 8 words reach a name block of up to 40 bytes and every refusal.
    /// Bounds as for [`every_request_name_is_read_in_place`].
    #[kani::proof]
    #[kani::unwind(6)]
    fn every_read_verified_request_is_decoded_in_place()
    {
        property::procmgr::read_verified_request_holds(&property::any_message::<8>());
    }

    /// Every reply of up to 20 data words, one past a whole reply, is
    /// decoded as a `READ_VERIFIED` reply exactly and round-trips: each
    /// length short of a whole reply is refused, and a whole one or longer
    /// read from its first 19 words. The longest loop is the round trip's
    /// walk of those 19 words, so an unwind bound of 20 covers it.
    #[kani::proof]
    #[kani::unwind(20)]
    fn every_read_verified_reply_is_decoded_exactly()
    {
        let words: [u64; 20] = kani::any();
        let count: usize = kani::any();
        kani::assume(count <= words.len());
        property::procmgr::read_verified_reply_holds(&words[..count]);
    }

    /// Every request of up to 18 data words is decoded as a `READ_APP_FILE`
    /// request exactly and read back as it was built: 18 words reach the pin,
    /// the hash and a path of up to 8 bytes, and every refusal of the path's
    /// name block. The decoder reads the pin and the hash by their places
    /// alone, and the block as `name_block` does, whose own proof covers
    /// longer blocks. The longest loop is the harness's fill of the 18 words,
    /// so an unwind bound of 19 covers it.
    #[kani::proof]
    #[kani::unwind(19)]
    fn every_read_app_file_request_is_decoded_in_place()
    {
        property::procmgr::read_app_file_request_holds(&property::any_message::<18>());
    }
    /// Every request of up to 20 data words labelled `CREATE_FROM_APP` alone
    /// has its entry form's app block decoded exactly at word 0: 20 words
    /// reach the pin, the hash and one-word identifier and entry names, and
    /// every refusal of either block. The decoder reads the pin and the hash
    /// by their places alone, and the blocks as `name_block` does, whose own
    /// proof covers longer blocks. The label is fixed so the block's word is
    /// a constant, as each label's is; [`every_app_program_path_is_decoded_after_its_fields`]
    /// proves the block found past the fields a label flags. The round trip
    /// of what it reads is [`every_app_entry_is_read_back_as_it_was_built`]'s.
    /// The longest loop is the harness's fill of the 20 words, so an unwind
    /// bound of 21 covers it.
    #[kani::proof]
    #[kani::unwind(21)]
    fn every_create_from_app_entry_is_decoded_in_place()
    {
        let mut msg = property::any_message::<20>();
        msg.label = CREATE_FROM_APP;
        let _ = property::procmgr::create_from_app_request_decoded(&msg);
    }

    /// Every request of up to 13 data words labelled `CREATE_FROM_APP` with
    /// `CREATE_APP_OWN_PROGRAM`, the argv/env header and the memory max has
    /// its program path decoded exactly at word 5, past the fields' 5 words:
    /// 13 words reach a path of up to 56 bytes and every refusal of its
    /// block. The round trip of what it reads is
    /// [`every_app_program_path_is_read_back_as_it_was_built`]'s. The longest
    /// loop is the harness's fill of the 13 words, so an unwind bound of 14
    /// covers it.
    #[kani::proof]
    #[kani::unwind(14)]
    fn every_app_program_path_is_decoded_after_its_fields()
    {
        let mut msg = property::any_message::<13>();
        msg.label = OWN_PROGRAM_PAST_FIELDS;
        let _ = property::procmgr::create_from_app_request_decoded(&msg);
    }

    /// Every entry-form app block of names of up to 9 bytes, one past a word
    /// so either name takes one word or two, encoded and placed at word 0 of
    /// a request labelled `CREATE_FROM_APP`, is read back as it was built.
    /// The encoder writes each name as `with_name_block` does, a word per 8
    /// bytes, so a longer name repeats the two-word case. The longest loop is
    /// the comparison of a name's up to 9 bytes, so an unwind bound of 10
    /// covers it.
    #[kani::proof]
    #[kani::unwind(10)]
    fn every_app_entry_is_read_back_as_it_was_built()
    {
        let first: [u8; 9] = kani::any();
        let second: [u8; 9] = kani::any();
        let read = AppTarget::Entry {
            pin: kani::any(),
            seal_hash: kani::any(),
            identifier: property::any_name(&first),
            entry: property::any_name(&second),
        };
        property::procmgr::app_target_round_trip_holds(CREATE_FROM_APP, 0, read);
    }

    /// Every program path of up to 9 bytes, encoded and placed at word 5 of a
    /// request labelled as for [`every_app_program_path_is_decoded_after_its_fields`],
    /// is read back as it was built. Bounds as for
    /// [`every_app_entry_is_read_back_as_it_was_built`].
    #[kani::proof]
    #[kani::unwind(10)]
    fn every_app_program_path_is_read_back_as_it_was_built()
    {
        let path: [u8; 9] = kani::any();
        let read = AppTarget::OwnProgram {
            path: property::any_name(&path),
        };
        property::procmgr::app_target_round_trip_holds(
            OWN_PROGRAM_PAST_FIELDS,
            create_app_word(OWN_PROGRAM_PAST_FIELDS),
            read,
        );
    }

    /// Every reply of up to 26 data words is decoded as a `QUERY_IDENTITY`
    /// answer exactly: 26 words reach the flags, the root's scope and label,
    /// the pin, the hash and one-word names, every refusal of the flags, of
    /// the scope and of either name block. The decoder reads no label, which
    /// the harness fixes. The round trip of what it reads is
    /// [`every_identity_answer_is_read_back_as_it_was_built`]'s. The longest
    /// loops are the label's 32 bytes and the harness's fill of the 26 words,
    /// so an unwind bound of 33 covers them.
    #[kani::proof]
    #[kani::unwind(33)]
    fn every_identity_answer_is_decoded_exactly()
    {
        let mut reply = property::any_message::<26>();
        reply.label = 0;
        let _ = property::procmgr::identity_answer_decoded(&reply);
    }

    /// Every `QUERY_IDENTITY` answer, unrecorded or a record of any flags
    /// `IDENTITY_RECORDED` is among, any valid root scope with a label of up
    /// to 9 bytes, and names of up to 9 bytes, encoded in a reply of any
    /// label, is read back as it was built. The label's 32 bytes are the
    /// longest loop, so an unwind bound of 33 covers it; the names' bounds
    /// are as for [`every_app_entry_is_read_back_as_it_was_built`].
    #[kani::proof]
    #[kani::unwind(33)]
    fn every_identity_answer_is_read_back_as_it_was_built()
    {
        let first: [u8; 9] = kani::any();
        let second: [u8; 9] = kani::any();
        let label: [u8; 9] = kani::any();
        let flags: u64 = kani::any();
        kani::assume(flags & IDENTITY_RECORDED != 0 && flags & !IDENTITY_FLAGS == 0);
        let len: usize = kani::any();
        kani::assume(len <= 9);
        let root = RootScope {
            scope: kani::any(),
            label: &label[..len],
        };
        kani::assume(root.is_valid());
        let read = if kani::any()
        {
            IdentityAnswer::Unrecorded
        }
        else
        {
            IdentityAnswer::Recorded(IdentityRecord {
                flags,
                root,
                pin: kani::any(),
                seal_hash: kani::any(),
                identifier: property::any_name(&first),
                entry: property::any_name(&second),
            })
        };
        property::procmgr::identity_round_trip_holds(kani::any(), read);
    }

    /// Every reply of up to 6 data words is decoded as a `QUERY_ROOT`
    /// answer exactly: 5 words reach the scope and every byte of the label,
    /// and a sixth a word past it. What it reads is a valid scope, whose
    /// round trip [`every_root_scope_is_encoded_exactly`] proves for every
    /// valid scope, so the two make [`property::procmgr::root_scope_holds`]. The
    /// label's 32 bytes are the longest loop, so an unwind bound of 33
    /// covers it.
    #[kani::proof]
    #[kani::unwind(33)]
    fn every_root_scope_is_decoded_exactly()
    {
        let _ = property::procmgr::root_scope_decoded(&property::any_message::<6>());
    }

    /// Every root scope of any scope word and a label of up to 32 bytes of
    /// any value is encoded exactly when it is valid, and read back as it was
    /// built. Unwind bound as for [`every_root_scope_is_decoded_exactly`].
    #[kani::proof]
    #[kani::unwind(33)]
    fn every_root_scope_is_encoded_exactly()
    {
        let label: [u8; ROOT_LABEL_MAX] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= ROOT_LABEL_MAX);
        property::procmgr::root_scope_round_trip_holds(
            kani::any(),
            RootScope {
                scope: kani::any(),
                label: &label[..len],
            },
        );
    }

    /// Every request of up to 9 data words is decoded as a `QUERY_ROOT`
    /// exactly when it carries 8, and read back as it was built
    /// (`property::procmgr::query_root_request_holds`). The harness's fill of the 9
    /// words is the longest loop, so an unwind bound of 10 covers it.
    #[kani::proof]
    #[kani::unwind(10)]
    fn every_query_root_request_is_decoded_exactly()
    {
        property::procmgr::query_root_request_holds(&property::any_message::<9>());
    }

    /// Every request of up to 3 data words is decoded as a
    /// `QUERY_SENDER_IDENTITY` exactly when it carries 2, and read back as it
    /// was built (`property::procmgr::sender_identity_request_holds`). The harness's
    /// fill of the 3 words is the longest loop, so an unwind bound of 4 covers
    /// it.
    #[kani::proof]
    #[kani::unwind(4)]
    fn every_sender_identity_request_is_decoded_exactly()
    {
        property::procmgr::sender_identity_request_holds(&property::any_message::<3>());
    }

    /// Every request of up to 3 data words is decoded as a `NARROW` exactly
    /// when its 2 words name a kind procmgr narrows to and rights within
    /// that kind's, and read back as it was built
    /// (`property::procmgr::narrow_request_holds`); 3 words reach a request one word
    /// too long. The longest loop is the builder's walk of the 2 words, so an
    /// unwind bound of 4 covers it.
    #[kani::proof]
    #[kani::unwind(4)]
    fn every_narrow_request_is_decoded_exactly()
    {
        property::procmgr::narrow_request_holds(&property::any_message::<3>());
    }

    /// Every request of up to 3 data words is decoded as an `OBSERVE` exactly
    /// when its flags word sets no bit but `OBSERVE_TRANSITIONS`, and read
    /// back as it was built (`property::procmgr::observe_request_holds`). Unwind bound
    /// as for `every_narrow_request_is_decoded_exactly`.
    #[kani::proof]
    #[kani::unwind(4)]
    fn every_observe_request_is_decoded_exactly()
    {
        property::procmgr::observe_request_holds(&property::any_message::<3>());
    }

    /// The numbers of every `START_PROCESS` request of up to 3 data words are
    /// read exactly (`property::procmgr::start_numbers_holds`); 3 words reach a request
    /// one word too long. No loop runs, so no unwind bound is needed.
    #[kani::proof]
    fn every_start_request_has_its_numbers_read_exactly()
    {
        let words: [u64; 3] = kani::any();
        let count: usize = kani::any();
        kani::assume(count <= words.len());
        property::procmgr::start_numbers_holds(&words[..count]);
    }

    /// Every payload word: an observer's event is read exactly
    /// (`property::procmgr::observer_event_holds`). No loop runs, so no unwind bound
    /// is needed.
    #[kani::proof]
    fn every_observer_event_is_read_exactly()
    {
        property::procmgr::observer_event_holds(kani::any());
    }

    /// Every request of up to 3 data words is decoded as an `INTERRUPT`
    /// exactly when its 2 words are a code below 2^32 and a default's code,
    /// and read back as it was built (`property::procmgr::interrupt_request_holds`).
    /// The longest loop is the builder's walk of the 2 words, so an unwind
    /// bound of 4 covers it.
    #[kani::proof]
    #[kani::unwind(4)]
    fn every_interrupt_request_is_decoded_exactly()
    {
        property::procmgr::interrupt_request_holds(&property::any_message::<3>());
    }

    /// Every request of up to 3 data words is decoded as an `EXIT_AS`
    /// exactly when its 2 words are an end's cause and a code below 2^32, read
    /// back as it was built, and given a voluntary reason or `EXIT_KILLED`
    /// (`property::procmgr::exit_as_request_holds`). Unwind bound as for
    /// `every_interrupt_request_is_decoded_exactly`.
    #[kani::proof]
    #[kani::unwind(4)]
    fn every_exit_as_request_is_decoded_exactly()
    {
        property::procmgr::exit_as_request_holds(&property::any_message::<3>());
    }

    /// Every request of up to 3 data words is read as an `INSTALL_VIEW` round
    /// exactly when its layout holds one (`property::procmgr::install_round_read_holds`).
    /// 3 words hold every OPEN, COMMIT and ABORT, and a GRANTS round of names
    /// of up to 8 bytes, whose longer names, and the write back of each round
    /// read, the fuzz target and the host tests reach. The longest loops are
    /// the walks of the 8 length bytes and the 8 name bytes, which an unwind
    /// bound of 10 covers, as for `bootstrap`'s named-round read.
    #[kani::proof]
    #[kani::unwind(10)]
    fn every_install_round_is_decoded_exactly()
    {
        property::procmgr::install_round_read_holds(&property::any_message::<3>());
    }

    /// Every request of up to 3 data words is read as a `CONFIGURE_TREE`
    /// round exactly when it carries a mark or commit word and one cap, or a
    /// log source's two words and its caps, and read back as it was built
    /// (`property::procmgr::tree_round_holds`); 3 words reach a request one word too
    /// long. The longest loop is the builder's walk of the message's caps, up
    /// to `MSG_CAP_SLOTS_MAX` (4), so an unwind bound of 5 covers it.
    #[kani::proof]
    #[kani::unwind(5)]
    fn every_tree_round_is_decoded_exactly()
    {
        property::procmgr::tree_round_holds(&property::any_message::<3>());
    }

    /// Every request of up to 3 data words is read as a `LIST_JOBS` request
    /// exactly when its words are a first page's or a resumed page's
    /// (`property::procmgr::list_jobs_request_holds`); 3 words reach a request one
    /// word too long. No loop runs past the words, so an unwind bound of 4
    /// covers it.
    #[kani::proof]
    #[kani::unwind(4)]
    fn every_list_jobs_request_is_read_exactly()
    {
        property::procmgr::list_jobs_request_holds(&property::any_message::<3>());
    }

    /// Every request of up to 3 data words has its cursor read as a
    /// `LIST_PROCESSES`, `LIST_CHILDREN` or `QUERY_LIVE_PROCESSES` request's
    /// (`property::procmgr::list_request_holds`), its pipe direction as a
    /// `CONFIGURE_PIPE` request's (`property::procmgr::pipe_direction_holds`),
    /// and is read as an `ATTACH_PROCESS` request
    /// (`property::procmgr::attach_request_holds`) and as a `QUIESCE` request
    /// (`property::procmgr::quiesce_request_holds`); 3 words reach a request
    /// one word too long. The longest loop is the builder's walk of the
    /// message's caps, up to `MSG_CAP_SLOTS_MAX` (4), so an unwind bound of 5
    /// covers it.
    #[kani::proof]
    #[kani::unwind(5)]
    fn every_cursor_pipe_attach_and_quiesce_request_is_read_exactly()
    {
        let req = property::any_message::<3>();
        property::procmgr::list_request_holds(&req);
        property::procmgr::pipe_direction_holds(&req);
        property::procmgr::attach_request_holds(&req);
        property::procmgr::quiesce_request_holds(&req);
    }

    /// Every reply of up to `EVENTS_MAX` + 2 data words is read as a
    /// `TAKE_EVENTS` reply exactly when it holds the count and at most
    /// `EVENTS_MAX` codes below 2^32, and written back as it was read
    /// (`property::procmgr::taken_events_holds`). The longest loop walks the
    /// `EVENTS_MAX` + 2 words, so an unwind bound of `EVENTS_MAX` + 3, 19,
    /// covers it.
    #[kani::proof]
    #[kani::unwind(19)]
    fn every_take_events_reply_is_read_exactly()
    {
        property::procmgr::taken_events_holds(&property::any_message::<{ super::EVENTS_MAX + 2 }>());
    }

    /// Every request of 11 data words is decoded as an `OPEN_INDEX` request
    /// exactly when its words are the counts, the number's word, one pin and
    /// no more, and read from their places
    /// (`property::procmgr::open_index_request_read_holds`); 11 words are the layout
    /// of one pin, and reach every refusal of the number's word and of each
    /// count. With
    /// [`every_open_index_request_shorter_than_one_pin_is_decoded_exactly`]
    /// it covers every request of up to 11 words, split at the layout of one
    /// pin so that neither harness carries the time of the whole bound. Layouts of
    /// two to four pins, whose words the decoder reads by the same walk, and
    /// the write back of a request read (`property::procmgr::open_index_request_holds`),
    /// the fuzz target and the host tests reach. The longest loop is the
    /// builder's fill of the 11 words, so an unwind bound of 12 covers it.
    #[kani::proof]
    #[kani::unwind(12)]
    fn every_open_index_request_of_one_pin_is_decoded_exactly()
    {
        let data: [u64; 11] = kani::any();
        let caps: [u64; crate::MSG_CAP_SLOTS_MAX] = kani::any();
        let count: usize = kani::any();
        kani::assume(count <= crate::MSG_CAP_SLOTS_MAX);
        let req = property::message(kani::any(), &caps[..count], &data);
        let _ = property::procmgr::open_index_request_read_holds(&req);
    }

    /// Every request of up to 10 data words, fewer than the layout of one pin,
    /// is decoded as an `OPEN_INDEX` request exactly when it is the 3 words
    /// of a request that admits the local root alone, and read from their
    /// places (`property::procmgr::open_index_request_read_holds`). The longest loop is
    /// the harness's fill of the 10 words, so an unwind bound of 11 covers it.
    #[kani::proof]
    #[kani::unwind(11)]
    fn every_open_index_request_shorter_than_one_pin_is_decoded_exactly()
    {
        let _ = property::procmgr::open_index_request_read_holds(&property::any_message::<10>());
    }

    /// Every reply of up to 10 data words is decoded as an `OPEN_INDEX` reply
    /// exactly when it holds the sequence and the pin, and written back as it
    /// was read (`property::procmgr::open_index_reply_holds`); 10 words reach a reply
    /// one word longer than its words. The longest loop is the harness's fill
    /// of the 10 words, so an unwind bound of 11 covers it.
    #[kani::proof]
    #[kani::unwind(11)]
    fn every_open_index_reply_is_decoded_exactly()
    {
        property::procmgr::open_index_reply_holds(&property::any_message::<10>());
    }

    /// Every request of up to 2 data words is decoded as a `READ_MEMBER`
    /// request exactly when its name block is read, and read back as it was
    /// built (`property::procmgr::read_member_request_holds`): 2 words reach the
    /// length and a name of up to 8 bytes, and every refusal of the block. The
    /// decoder reads the block as `name_block` does, whose own proof covers
    /// longer blocks. The longest loop is the copy of the name's 8 bytes, so
    /// an unwind bound of 10 covers it.
    #[kani::proof]
    #[kani::unwind(10)]
    fn every_read_member_request_is_decoded_in_place()
    {
        property::procmgr::read_member_request_holds(&property::any_message::<2>());
    }

    /// Every request of up to 2 data words is read as a `TRUST_EXTEND`
    /// request's directories exactly when it carries the machine's directory
    /// alone (`property::procmgr::trust_dirs_holds`); 2 words reach a request one word
    /// too long. The longest loop is the builder's walk of the capabilities, up
    /// to `MSG_CAP_SLOTS_MAX` (4), so an unwind bound of 5 covers it.
    #[kani::proof]
    #[kani::unwind(5)]
    fn every_trust_extend_request_names_its_directories_exactly()
    {
        property::procmgr::trust_dirs_holds(&property::any_message::<2>());
    }

    /// Every label, badge, capability set and request of up to 6 data words is
    /// decided by the first check of procmgr's table that fails
    /// (`property::request_gate_holds`). The longest loop is the search of the
    /// table's 82 rows, so an unwind bound of 84 covers it, the byte compare of
    /// the admitted request's 6 data words with the message's and the walks of
    /// the 4 capabilities.
    #[kani::proof]
    #[kani::unwind(84)]
    fn every_request_is_decided_by_the_first_failing_check()
    {
        property::request_gate_holds(
            &super::TABLE,
            &property::any_message::<6>(),
            kani::any(),
            kani::any(),
        );
    }

    /// Every message on the crash endpoint of up to 6 data words is decided by
    /// the first check of its table that fails
    /// (`property::request_gate_holds`). The longest loop is the byte compare
    /// of the admitted message's 6 data words with the received one's, 48
    /// bytes, so an unwind bound of 50 covers it.
    #[kani::proof]
    #[kani::unwind(50)]
    fn every_crash_message_is_decided_by_the_first_failing_check()
    {
        property::request_gate_holds(
            &super::CRASH_TABLE,
            &property::any_message::<6>(),
            kani::any(),
            kani::any(),
        );
    }

    /// As [`every_crash_message_is_decided_by_the_first_failing_check`], over
    /// the table of a debugger's endpoint.
    #[kani::proof]
    #[kani::unwind(50)]
    fn every_debugger_message_is_decided_by_the_first_failing_check()
    {
        property::request_gate_holds(
            &super::DEBUGGER_TABLE,
            &property::any_message::<6>(),
            kani::any(),
            kani::any(),
        );
    }
}

#[cfg(test)]
mod tests
{
    use crate::{IpcMessage, MSG_DATA_WORDS_MAX, procmgr_labels, svcmgr_labels};

    use super::LocalRoot;

    // Defect guarded: a listing resumed from its first page or started past
    // it, a pipe installed for a direction the child has no stream for, an
    // attach that lists the threads of a page the request did not ask for, or
    // a quiesce point recorded with no stack pointer or no Notification.
    #[test]
    fn a_cursor_a_pipe_direction_an_attach_and_a_quiesce_are_read_from_their_words()
    {
        use super::{
            ATTACH_PROCESS, AttachRequest, CONFIGURE_PIPE, LIST_PROCESSES, PIPE_DIR_STDERR,
            QUIESCE, QuiesceRequest, list_after, pipe_direction,
        };
        let msg = |label: u64, words: &[u64], caps: &[u64]| {
            let mut msg = IpcMessage::builder(label);
            for (i, &word) in words.iter().enumerate()
            {
                msg = msg.word(i, word);
            }
            for &cap in caps
            {
                msg = msg.cap(cap);
            }
            msg.build()
        };
        let list = |words: &[u64]| list_after(&msg(LIST_PROCESSES, words, &[]));
        assert_eq!(list(&[0]), Some(None));
        assert_eq!(list(&[0, 9]), Some(None));
        assert_eq!(list(&[1, 9]), Some(Some(9)));
        assert_eq!(list(&[2, 9]), None);
        let pipe = |word: u64| pipe_direction(&msg(CONFIGURE_PIPE, &[word, 4096], &[5, 6, 7]));
        assert_eq!(pipe(PIPE_DIR_STDERR), Some(PIPE_DIR_STDERR));
        assert_eq!(pipe(3), None);
        assert_eq!(pipe(1 << 32), None);
        let attach = |words: &[u64]| AttachRequest::decode(&msg(ATTACH_PROCESS, words, &[]));
        assert_eq!(
            attach(&[9]),
            AttachRequest {
                target: 9,
                first: 0
            }
        );
        assert_eq!(
            attach(&[9, 4]),
            AttachRequest {
                target: 9,
                first: 4
            }
        );
        assert_eq!(attach(&[9, u64::MAX]).first, usize::MAX);
        let quiesce =
            |words: &[u64], caps: &[u64]| QuiesceRequest::decode(&msg(QUIESCE, words, caps));
        assert_eq!(quiesce(&[], &[]), Some(QuiesceRequest::End));
        assert_eq!(
            quiesce(&[0x7000], &[5]),
            Some(QuiesceRequest::Enter {
                restore_sp: 0x7000,
                notify: 5
            })
        );
        assert_eq!(quiesce(&[0x7000], &[]), None);
        assert_eq!(quiesce(&[0], &[5]), None);
    }

    /// A request of label `label` with `words` data words and `caps` caps,
    /// on the badge `badge`.
    fn request(label: u64, badge: u64, words: usize, caps: usize) -> IpcMessage
    {
        let mut msg = IpcMessage::builder(label);
        for i in 0..words
        {
            msg = msg.word(i, 1);
        }
        for i in 0..caps
        {
            msg = msg.cap(u64::try_from(i).unwrap() + 1);
        }
        IpcMessage {
            badge,
            ..msg.build()
        }
    }

    // Defect caught: a start's numbers taken from one word, or truncated from
    // a word past `u32::MAX` into another process's number.
    #[test]
    fn a_start_carries_no_numbers_or_two_that_fit_a_u32()
    {
        use crate::procmgr_errors::INVALID_ARGUMENT;
        use procmgr_labels::start_numbers;
        assert_eq!(start_numbers(&[]), Ok(None));
        assert_eq!(start_numbers(&[7, 1]), Ok(Some((7, 1))));
        assert_eq!(
            start_numbers(&[u64::from(u32::MAX), 0]),
            Ok(Some((u32::MAX, 0)))
        );
        for bad in [&[7][..], &[1 << 32, 1], &[1, 1 << 32], &[1, 2, 3]]
        {
            assert_eq!(start_numbers(bad), Err(INVALID_ARGUMENT), "{bad:?}");
        }
    }

    // Defect caught: a launcher served a label it holds no right for, a label
    // of another kind (CONFIGURE_NAMESPACE, CHECKPOINT, the debug labels), or a
    // request of another layout than its label's; or a NARROW served on a
    // badge of another kind than a launcher.
    #[test]
    fn the_gate_serves_a_launcher_each_label_with_its_right_alone()
    {
        use crate::badge::{Badge, Kind, Rights};
        use crate::gate::{Refusal, gate_with};
        use procmgr_labels::{
            ATTACH_PROCESS, CHECKPOINT, CONFIGURE_NAMESPACE, CONFIGURE_PIPE, DESTROY_CHILD,
            DESTROY_PROCESS, LAUNCHER_HANDLE, LAUNCHER_RIGHT_CONFIGURE_PIPE,
            LAUNCHER_RIGHT_DESTROY, LAUNCHER_RIGHT_DESTROY_CHILD, LAUNCHER_RIGHT_LIST_CHILDREN,
            LAUNCHER_RIGHT_NARROW, LAUNCHER_RIGHT_QUERY, LAUNCHER_RIGHT_START, LAUNCHER_RIGHTS,
            LIST_CHILDREN, NARROW, PROCESS_HANDLE, ProcmgrOp as Op, QUERY_PROCESS, SNAPSHOT,
            START_PROCESS, TABLE,
        };
        let launcher = |rights: Rights| Badge::new(LAUNCHER_HANDLE, rights, 0x50).unwrap().raw();
        let decide = |msg: &IpcMessage| {
            gate_with(&TABLE, msg, |_| {})
                .map(|admitted| admitted.op())
                .map_err(|refused| refused.refusal())
        };
        for (label, op, right, words, caps) in [
            (START_PROCESS, Op::StartProcess, LAUNCHER_RIGHT_START, 2, 0),
            (
                DESTROY_PROCESS,
                Op::DestroyProcess,
                LAUNCHER_RIGHT_DESTROY,
                0,
                0,
            ),
            (QUERY_PROCESS, Op::QueryProcess, LAUNCHER_RIGHT_QUERY, 0, 0),
            (
                CONFIGURE_PIPE,
                Op::ConfigurePipe,
                LAUNCHER_RIGHT_CONFIGURE_PIPE,
                2,
                3,
            ),
            (
                LIST_CHILDREN,
                Op::ListChildren,
                LAUNCHER_RIGHT_LIST_CHILDREN,
                2,
                0,
            ),
            (
                DESTROY_CHILD,
                Op::DestroyChild,
                LAUNCHER_RIGHT_DESTROY_CHILD,
                1,
                0,
            ),
            (NARROW, Op::Narrow, LAUNCHER_RIGHT_NARROW, 2, 0),
        ]
        {
            assert_eq!(
                decide(&request(label, launcher(right), words, caps)),
                Ok(op)
            );
            assert_eq!(
                decide(&request(label, launcher(LAUNCHER_RIGHTS), words, caps)),
                Ok(op)
            );
            let others = Rights::from_raw(LAUNCHER_RIGHTS.raw() & !right.raw()).unwrap();
            assert_eq!(
                decide(&request(label, launcher(others), words, caps)),
                Err(Refusal::MissingRight)
            );
            assert_eq!(
                decide(&request(label, launcher(right), words + 1, caps)),
                Err(Refusal::WordCount)
            );
            assert_eq!(
                decide(&request(label, launcher(right), words, caps + 1)),
                Err(Refusal::CapCount)
            );
        }
        for label in [CONFIGURE_NAMESPACE, CHECKPOINT, ATTACH_PROCESS, SNAPSHOT]
        {
            assert_eq!(
                decide(&request(label, launcher(LAUNCHER_RIGHTS), 0, 0)),
                Err(Refusal::WrongKind)
            );
        }
        let handle = Badge::new(PROCESS_HANDLE, Rights::NONE, 0x50)
            .unwrap()
            .raw();
        for badge in [
            handle,
            0x50,
            Badge::new(Kind::new::<4>(), Rights::NONE, 0x50)
                .unwrap()
                .raw(),
        ]
        {
            assert_eq!(
                decide(&request(NARROW, badge, 2, 0)),
                Err(Refusal::WrongKind)
            );
        }
    }

    // Defect caught: a launcher's start without numbers refused by the row
    // that admits one with them; procmgr refuses the one word the row admits
    // between them (`start_numbers`).
    #[test]
    fn the_gate_admits_a_launcher_start_of_none_to_two_words()
    {
        use crate::badge::Badge;
        use crate::gate::gate_with;
        use procmgr_labels::{
            LAUNCHER_HANDLE, LAUNCHER_RIGHT_START, ProcmgrOp, START_PROCESS, TABLE,
        };
        let badge = Badge::new(LAUNCHER_HANDLE, LAUNCHER_RIGHT_START, 0x50)
            .unwrap()
            .raw();
        for words in 0..=2
        {
            assert_eq!(
                gate_with(&TABLE, &request(START_PROCESS, badge, words, 0), |_| {})
                    .map(|admitted| admitted.op())
                    .ok(),
                Some(ProcmgrOp::StartProcess),
                "{words} words"
            );
        }
    }

    // Defect caught: a label of the debug or the death-queue authority served
    // without its right, with the other's alone, or on a process handle whose
    // badge sets the right's bit; or with a word or a capability past its
    // layout.
    #[test]
    fn an_authority_label_is_served_on_a_client_badge_with_its_right_alone()
    {
        use crate::badge::{Badge, Kind, Rights};
        use crate::gate::{Refusal, gate_with};
        use procmgr_labels::{
            ATTACH_PROCESS, CLIENT_RIGHTS, CRASH_REPORTER, DEATH_EQ_AUTHORITY, DEBUG_AUTHORITY,
            DETACH_PROCESS, HOLD_FAULTED, LIST_PROCESSES, MAKE_PRIVATE, MAKE_RESIDENT,
            PROCESS_HANDLE, ProcmgrOp as Op, QUERY_LIVE_PROCESSES, QUERY_RESIDENCY,
            QUERY_SENDER_IDENTITY, REGISTER_CRASH_SERVICE, REGISTER_DEATH_EQ, SNAPSHOT, TABLE,
        };
        let badge = |kind: Kind, rights: Rights| Badge::new(kind, rights, 0x50).unwrap().raw();
        let decide = |msg: &IpcMessage| {
            gate_with(&TABLE, msg, |_| {})
                .map(|admitted| admitted.op())
                .map_err(|refused| refused.refusal())
        };
        let (eq, debug) = (DEATH_EQ_AUTHORITY, DEBUG_AUTHORITY);
        // Each label's right, and its fewest and most words and caps.
        for (label, op, right, (words, most), (caps, most_caps)) in [
            (REGISTER_DEATH_EQ, Op::RegisterDeathEq, eq, (0, 0), (1, 1)),
            (
                QUERY_LIVE_PROCESSES,
                Op::QueryLiveProcesses,
                eq,
                (1, 2),
                (0, 0),
            ),
            (
                QUERY_SENDER_IDENTITY,
                Op::QuerySenderIdentity,
                eq,
                (2, 2),
                (0, 0),
            ),
            (
                REGISTER_CRASH_SERVICE,
                Op::RegisterCrashService,
                debug,
                (0, 0),
                (1, 1),
            ),
            (ATTACH_PROCESS, Op::AttachProcess, debug, (2, 2), (0, 1)),
            (DETACH_PROCESS, Op::DetachProcess, debug, (1, 1), (0, 0)),
            (LIST_PROCESSES, Op::ListProcesses, debug, (1, 2), (0, 0)),
            (CRASH_REPORTER, Op::CrashReporter, debug, (1, 1), (0, 0)),
            (HOLD_FAULTED, Op::HoldFaulted, debug, (1, 1), (1, 1)),
            (MAKE_RESIDENT, Op::MakeResident, debug, (3, 3), (0, 0)),
            (MAKE_PRIVATE, Op::MakePrivate, debug, (3, 3), (0, 0)),
            (QUERY_RESIDENCY, Op::QueryResidency, debug, (3, 4), (0, 0)),
            (SNAPSHOT, Op::Snapshot, debug, (1, 1), (1, 1)),
        ]
        {
            for rights in [right, CLIENT_RIGHTS]
            {
                let holder = badge(Kind::CLIENT, rights);
                assert_eq!(decide(&request(label, holder, words, caps)), Ok(op));
                assert_eq!(decide(&request(label, holder, most, most_caps)), Ok(op));
                assert_eq!(
                    decide(&request(label, holder, most + 1, caps)),
                    Err(Refusal::WordCount)
                );
                assert_eq!(
                    decide(&request(label, holder, words, most_caps + 1)),
                    Err(Refusal::CapCount)
                );
            }
            let other = if right == eq { debug } else { eq };
            for rights in [Rights::NONE, other]
            {
                assert_eq!(
                    decide(&request(label, badge(Kind::CLIENT, rights), words, caps)),
                    Err(Refusal::MissingRight)
                );
            }
            assert_eq!(
                decide(&request(label, badge(PROCESS_HANDLE, right), words, caps)),
                Err(Refusal::WrongKind)
            );
        }
    }

    // Defect caught: a label that acts on the process its badge names served
    // on a client badge, which would act on the sender instead; a release
    // token or a handle served more than its own labels; or a label of the
    // sender itself served on a handle, which would act on the handle's child.
    #[test]
    fn the_handle_labels_and_the_own_labels_are_served_on_their_kinds_alone()
    {
        use crate::badge::{Badge, Kind, Rights};
        use crate::gate::{Refusal, gate_with};
        use procmgr_labels::{
            BIND_DEATH_OBSERVER, CHECKPOINT, CONFIGURE_CREATOR, CONFIGURE_NAMESPACE,
            CONFIGURE_PIPE, DECLARE_NO_CORE, DECLARE_NO_DEBUG, DESTROY_CHILD, DESTROY_PROCESS,
            INIT_TEARDOWN_DONE, LIST_CHILDREN, PROCESS_HANDLE, QUERY_INIT_REAP, QUERY_PROCESS,
            QUIESCE, READ_VERIFIED, REGISTER_END_QUEUE, REGISTER_INIT_TEARDOWN, REGISTER_THREAD,
            RELEASE_HOLD, RELEASE_TOKEN, START_PROCESS, TABLE,
        };
        let decide = |label: u64, kind: Kind, words: usize, caps: usize| {
            let badge = Badge::new(kind, Rights::NONE, 0x50).unwrap().raw();
            gate_with(&TABLE, &request(label, badge, words, caps), |_| {})
                .map(|_| ())
                .map_err(|refused| refused.refusal())
        };
        let serves = |kind: Kind, others: [Kind; 2], labels: &[(u64, usize, usize)]| {
            for &(label, words, caps) in labels
            {
                assert_eq!(decide(label, kind, words, caps), Ok(()), "{label}");
                for other in others
                {
                    assert_eq!(
                        decide(label, other, words, caps),
                        Err(Refusal::WrongKind),
                        "{label}"
                    );
                }
            }
        };
        serves(
            PROCESS_HANDLE,
            [Kind::CLIENT, RELEASE_TOKEN],
            &[
                (START_PROCESS, 0, 0),
                (START_PROCESS, 2, 0),
                (DESTROY_PROCESS, 0, 0),
                (QUERY_PROCESS, 0, 0),
                (CONFIGURE_PIPE, 2, 3),
                (CONFIGURE_NAMESPACE, 0, 1),
                (CONFIGURE_NAMESPACE, 0, 2),
                (CONFIGURE_CREATOR, 1, 1),
                (BIND_DEATH_OBSERVER, 1, 1),
                (LIST_CHILDREN, 1, 0),
                (DESTROY_CHILD, 1, 0),
                (CHECKPOINT, 0, 1),
            ],
        );
        serves(
            RELEASE_TOKEN,
            [Kind::CLIENT, PROCESS_HANDLE],
            &[(RELEASE_HOLD, 0, 0)],
        );
        serves(
            Kind::CLIENT,
            [PROCESS_HANDLE, RELEASE_TOKEN],
            &[
                (QUIESCE, 0, 0),
                (QUIESCE, 1, 1),
                (REGISTER_END_QUEUE, 1, 1),
                (REGISTER_THREAD, 0, 1),
                (DECLARE_NO_DEBUG, 0, 0),
                (DECLARE_NO_CORE, 0, 0),
                (READ_VERIFIED, 4, 1),
                (READ_VERIFIED, 35, 1),
                (REGISTER_INIT_TEARDOWN, 1, 4),
                (INIT_TEARDOWN_DONE, 0, 0),
                (QUERY_INIT_REAP, 0, 0),
            ],
        );
    }

    // Defect caught: a label whose upper bits are set served as the label its
    // low bits name, which a dispatcher that reads the low 16 bits alone
    // does; or a create refused for the flags its label packs.
    #[test]
    fn only_a_create_packs_fields_into_its_label()
    {
        use crate::gate::{Refusal, gate_with};
        use procmgr_labels::{CREATE_OPCODE_MASK, LABELS, TABLE};
        let refusal = |label: u64| {
            gate_with(&TABLE, &request(label, 0x50, 0, 0), |_| {})
                .err()
                .map(|refused| refused.refusal())
        };
        let mut packed = 0;
        for label in LABELS
        {
            let flagged = refusal(label | (1 << 29));
            if TABLE
                .rows()
                .iter()
                .any(|row| row.opcode == label && row.mask == CREATE_OPCODE_MASK)
            {
                packed += 1;
                assert_ne!(flagged, Some(Refusal::UnknownLabel), "{label}");
            }
            else
            {
                assert_eq!(flagged, Some(Refusal::UnknownLabel), "{label}");
            }
        }
        assert_eq!(packed, 4);
    }

    // Defect caught: a fault on one of the badges procmgr binds refused as no
    // fault; a fault of a badge it never binds admitted; or a message that is
    // no fault admitted.
    #[test]
    fn the_crash_table_admits_a_fault_of_each_binding_alone()
    {
        use crate::badge::{Badge, Kind, Rights};
        use crate::gate::{Refusal, gate_with};
        use procmgr_labels::{CRASH_TABLE, CrashOp, DEBUGGER_BINDING, THREAD_CRASH_BINDING};
        use syscall_abi::{FAULT_LABEL, FAULT_REPLY_KILL};
        let badge = |kind: Kind| Badge::new(kind, Rights::NONE, 0x50).unwrap().raw();
        let decide = |msg: &IpcMessage| {
            gate_with(&CRASH_TABLE, msg, |_| {})
                .map(|admitted| admitted.op())
                .map_err(|refused| (refused.refusal(), refused.reply().label))
        };
        for kind in [Kind::CLIENT, THREAD_CRASH_BINDING]
        {
            for words in [4, 5]
            {
                assert_eq!(
                    decide(&request(FAULT_LABEL, badge(kind), words, 0)),
                    Ok(CrashOp::Fault)
                );
            }
            assert_eq!(
                decide(&request(FAULT_LABEL, badge(kind), 3, 0)),
                Err((Refusal::WordCount, FAULT_REPLY_KILL))
            );
        }
        assert_eq!(
            decide(&request(FAULT_LABEL, badge(DEBUGGER_BINDING), 4, 0)),
            Err((Refusal::WrongKind, FAULT_REPLY_KILL))
        );
        assert_eq!(
            decide(&request(0, 0, 0, 0)),
            Err((Refusal::UnknownLabel, crate::gate::REQUEST_REFUSED))
        );
    }

    // Defect caught: a stop of a thread the debugger bound refused, which
    // would kill the thread under the debugger; or a message that is no
    // fault, or a fault of another binding's, taken as a stop.
    #[test]
    fn the_debugger_table_admits_a_stop_of_its_binding_alone()
    {
        use crate::badge::{Badge, Kind, Rights};
        use crate::gate::Refusal;
        use procmgr_labels::{DEBUGGER_BINDING, DEBUGGER_TABLE, THREAD_CRASH_BINDING};
        use syscall_abi::FAULT_LABEL;
        let decide = |label, kind: Kind, words| {
            let badge = Badge::new(kind, Rights::NONE, 1).unwrap().raw();
            DEBUGGER_TABLE.admit(label, badge, words, 0).map(|_| ())
        };
        for words in [4, 5]
        {
            assert_eq!(decide(FAULT_LABEL, DEBUGGER_BINDING, words), Ok(()));
        }
        assert_eq!(
            decide(FAULT_LABEL, DEBUGGER_BINDING, 3),
            Err(Refusal::WordCount)
        );
        for kind in [Kind::CLIENT, THREAD_CRASH_BINDING]
        {
            assert_eq!(decide(FAULT_LABEL, kind, 4), Err(Refusal::WrongKind));
        }
        assert_eq!(decide(1, DEBUGGER_BINDING, 4), Err(Refusal::UnknownLabel));
    }

    // Defect caught: a stop, continue or observe served on a job-control
    // handle without the right of its name, on a kind no row names, or with
    // counts other than the label's.
    #[test]
    fn the_gate_serves_job_control_on_its_handles_with_their_rights()
    {
        use crate::badge::{Badge, Kind, Rights};
        use crate::gate::{Refusal, gate_with};
        use procmgr_labels::{
            CONTINUE, JOB_CONTROL_HANDLE, JOB_CONTROL_RIGHTS, JOB_RIGHT_CONTINUE,
            JOB_RIGHT_OBSERVE, JOB_RIGHT_STOP, LAUNCHER_HANDLE, LAUNCHER_RIGHT_CONTINUE,
            LAUNCHER_RIGHT_OBSERVE, LAUNCHER_RIGHT_STOP, LAUNCHER_RIGHTS, OBSERVE, PROCESS_HANDLE,
            ProcmgrOp, STOP, TABLE,
        };
        let badge = |kind: Kind, rights: Rights| Badge::new(kind, rights, 0x50).unwrap().raw();
        let decide = |msg: &IpcMessage| {
            gate_with(&TABLE, msg, |_| {})
                .map(|admitted| admitted.op())
                .map_err(|refused| refused.refusal())
        };
        // Each label's words, from the fewest to the most, and its caps.
        for (label, op, job, launcher, (words, most), caps) in [
            (
                STOP,
                ProcmgrOp::Stop,
                JOB_RIGHT_STOP,
                LAUNCHER_RIGHT_STOP,
                (0, 0),
                0,
            ),
            (
                CONTINUE,
                ProcmgrOp::Continue,
                JOB_RIGHT_CONTINUE,
                LAUNCHER_RIGHT_CONTINUE,
                (0, 0),
                0,
            ),
            (
                OBSERVE,
                ProcmgrOp::Observe,
                JOB_RIGHT_OBSERVE,
                LAUNCHER_RIGHT_OBSERVE,
                (1, 2),
                1,
            ),
        ]
        {
            for sender in [
                badge(JOB_CONTROL_HANDLE, job),
                badge(LAUNCHER_HANDLE, launcher),
                badge(PROCESS_HANDLE, Rights::NONE),
            ]
            {
                assert_eq!(decide(&request(label, sender, words, caps)), Ok(op));
                assert_eq!(decide(&request(label, sender, most, caps)), Ok(op));
                assert_eq!(
                    decide(&request(label, sender, most + 1, caps)),
                    Err(Refusal::WordCount)
                );
                assert_eq!(
                    decide(&request(label, sender, words, caps + 1)),
                    Err(Refusal::CapCount)
                );
            }
            let others = Rights::from_raw(JOB_CONTROL_RIGHTS.raw() & !job.raw()).unwrap();
            assert_eq!(
                decide(&request(
                    label,
                    badge(JOB_CONTROL_HANDLE, others),
                    words,
                    caps
                )),
                Err(Refusal::MissingRight)
            );
            let others = Rights::from_raw(LAUNCHER_RIGHTS.raw() & !launcher.raw()).unwrap();
            assert_eq!(
                decide(&request(label, badge(LAUNCHER_HANDLE, others), words, caps)),
                Err(Refusal::MissingRight)
            );
            assert_eq!(
                decide(&request(
                    label,
                    badge(Kind::CLIENT, Rights::NONE),
                    words,
                    caps
                )),
                Err(Refusal::WrongKind)
            );
        }
    }

    // Defect caught: STOP_SELF served on a handle, which would stop the
    // process the handle names rather than the sender; or a job-control
    // handle served a label of a launcher's other rights.
    #[test]
    fn stop_self_is_served_on_the_sender_alone_and_a_job_control_handle_nothing_else()
    {
        use crate::badge::{Badge, Kind, Rights};
        use crate::gate::{Refusal, gate_with};
        use procmgr_labels::{
            JOB_CONTROL_HANDLE, JOB_CONTROL_RIGHTS, LAUNCHER_HANDLE, LAUNCHER_RIGHTS, NARROW,
            PROCESS_HANDLE, ProcmgrOp, QUERY_PROCESS, START_PROCESS, STOP_SELF, TABLE,
        };
        let badge = |kind: Kind, rights: Rights| Badge::new(kind, rights, 0x50).unwrap().raw();
        let decide = |msg: &IpcMessage| {
            gate_with(&TABLE, msg, |_| {})
                .map(|admitted| admitted.op())
                .map_err(|refused| refused.refusal())
        };
        assert_eq!(
            decide(&request(STOP_SELF, 0x50, 0, 0)),
            Ok(ProcmgrOp::StopSelf)
        );
        for sender in [
            badge(JOB_CONTROL_HANDLE, JOB_CONTROL_RIGHTS),
            badge(LAUNCHER_HANDLE, LAUNCHER_RIGHTS),
            badge(PROCESS_HANDLE, Rights::NONE),
        ]
        {
            assert_eq!(
                decide(&request(STOP_SELF, sender, 0, 0)),
                Err(Refusal::WrongKind)
            );
        }
        for label in [START_PROCESS, QUERY_PROCESS, NARROW]
        {
            assert_eq!(
                decide(&request(
                    label,
                    badge(JOB_CONTROL_HANDLE, JOB_CONTROL_RIGHTS),
                    0,
                    0
                )),
                Err(Refusal::WrongKind)
            );
        }
    }

    // Defect caught: a session creator served a label other than the creates,
    // which would let its holder act on the process it names through a kind
    // that grants no such right; or refused a create, which is its use.
    #[test]
    fn a_session_creator_is_served_the_creates_alone()
    {
        use crate::badge::{Badge, Kind, Rights};
        use crate::gate::{Refusal, gate_with};
        use procmgr_labels::{
            CREATE_CREATOR_NAMED, CREATE_FROM_APP, CREATE_FROM_FILE, CREATE_PROCESS,
            CREATE_SESSION_CREATOR, LAUNCHER_HANDLE, LAUNCHER_RIGHTS, NARROW, ProcmgrOp,
            QUERY_PROCESS, SESSION_CREATOR, SESSION_CREATOR_RIGHTS, START_PROCESS, STOP, TABLE,
        };
        let badge = |kind: Kind, rights: Rights| Badge::new(kind, rights, 0x50).unwrap().raw();
        let decide = |msg: &IpcMessage| {
            gate_with(&TABLE, msg, |_| {})
                .map(|admitted| admitted.op())
                .map_err(|refused| refused.refusal())
        };
        for rights in [SESSION_CREATOR_RIGHTS, Rights::NONE]
        {
            let session = badge(SESSION_CREATOR, rights);
            for (label, op) in [
                (CREATE_PROCESS, ProcmgrOp::CreateProcess),
                (CREATE_FROM_FILE, ProcmgrOp::CreateFromFile),
            ]
            {
                // The flags are packed fields the row's mask leaves out.
                let flagged = label | CREATE_SESSION_CREATOR | CREATE_CREATOR_NAMED | (1 << 29);
                assert_eq!(decide(&request(flagged, session, 1, 1)), Ok(op));
                assert_eq!(decide(&request(label, session, 64, 4)), Ok(op));
                assert_eq!(
                    decide(&request(label, session, 0, 1)),
                    Err(Refusal::WordCount)
                );
                assert_eq!(
                    decide(&request(label, session, 1, 0)),
                    Err(Refusal::CapCount)
                );
            }
            for label in [START_PROCESS, QUERY_PROCESS, NARROW, STOP]
            {
                assert_eq!(
                    decide(&request(label, session, 0, 0)),
                    Err(Refusal::WrongKind)
                );
            }
            for label in [CREATE_FROM_APP, CREATE_FROM_APP | CREATE_CREATOR_NAMED]
            {
                assert_eq!(
                    gate_with(&TABLE, &request(label, session, 2, 1), |_| {})
                        .map(|admitted| admitted.op())
                        .map_err(|refused| refused.refusal()),
                    Ok(ProcmgrOp::CreateFromApp)
                );
            }
        }
        // The creates are not handle labels of any other kind.
        assert_eq!(
            decide(&request(
                CREATE_FROM_FILE,
                badge(LAUNCHER_HANDLE, LAUNCHER_RIGHTS),
                1,
                1
            )),
            Err(Refusal::WrongKind)
        );
    }

    // Defect caught: a trust label served on a kind other than its own, or
    // without its right or its counts; or a verified-index handle served a
    // label but its close.
    #[test]
    fn the_index_labels_and_trust_extend_are_served_on_their_kinds_alone()
    {
        use crate::badge::{Badge, Kind, Rights};
        use crate::gate::{Refusal, gate_with};
        use procmgr_labels::{
            CLOSE_INDEX, OPEN_INDEX, ProcmgrOp, READ_INDEX, READ_MEMBER, RELEASE_TREE_CREATOR,
            SESSION_CREATOR, SESSION_CREATOR_RIGHTS, SESSION_RIGHT_TRUST_EXTEND, TABLE,
            TRUST_EXTEND, VERIFIED_INDEX,
        };
        let badge = |kind: Kind, rights: Rights| Badge::new(kind, rights, 0x50).unwrap().raw();
        let decide = |msg: &IpcMessage| {
            gate_with(&TABLE, msg, |_| {})
                .map(|admitted| admitted.op())
                .map_err(|refused| refused.refusal())
        };
        let client = badge(Kind::CLIENT, Rights::NONE);
        let index = badge(VERIFIED_INDEX, Rights::NONE);
        let session = badge(SESSION_CREATOR, SESSION_CREATOR_RIGHTS);

        // OPEN_INDEX: the counts, the number and none to four pins, one cap.
        for pins in 0..=4
        {
            assert_eq!(
                decide(&request(OPEN_INDEX, client, 3 + 8 * pins, 1)),
                Ok(ProcmgrOp::OpenIndex)
            );
        }
        assert_eq!(
            decide(&request(OPEN_INDEX, client, 2, 1)),
            Err(Refusal::WordCount)
        );
        assert_eq!(
            decide(&request(OPEN_INDEX, client, 36, 1)),
            Err(Refusal::WordCount)
        );
        assert_eq!(
            decide(&request(OPEN_INDEX, client, 11, 0)),
            Err(Refusal::CapCount)
        );
        // READ_MEMBER: a name block, the handle's copy.
        assert_eq!(
            decide(&request(READ_MEMBER, client, 2, 1)),
            Ok(ProcmgrOp::ReadMember)
        );
        assert_eq!(
            decide(&request(READ_MEMBER, client, 2, 2)),
            Err(Refusal::CapCount)
        );
        // CLOSE_INDEX on the handle alone, nothing in it.
        assert_eq!(
            decide(&request(CLOSE_INDEX, index, 0, 0)),
            Ok(ProcmgrOp::CloseIndex)
        );
        assert_eq!(
            decide(&request(CLOSE_INDEX, index, 1, 0)),
            Err(Refusal::WordCount)
        );
        // TRUST_EXTEND on a session creator with its right: the directories,
        // the handle's copy and the charge-only node handle.
        assert_eq!(
            decide(&request(TRUST_EXTEND, session, 1, 2)),
            Ok(ProcmgrOp::TrustExtend)
        );
        assert_eq!(
            decide(&request(
                TRUST_EXTEND,
                badge(
                    SESSION_CREATOR,
                    Rights::from_raw(
                        SESSION_CREATOR_RIGHTS.raw() & !SESSION_RIGHT_TRUST_EXTEND.raw()
                    )
                    .unwrap()
                ),
                1,
                2
            )),
            Err(Refusal::MissingRight)
        );
        assert_eq!(
            decide(&request(TRUST_EXTEND, session, 1, 1)),
            Err(Refusal::CapCount)
        );
        assert_eq!(
            decide(&request(CLOSE_INDEX, client, 0, 0)),
            Err(Refusal::WrongKind)
        );
        for label in [OPEN_INDEX, READ_MEMBER, READ_INDEX]
        {
            assert_eq!(
                decide(&request(label, index, 11, 1)),
                Err(Refusal::WrongKind)
            );
        }
        assert_eq!(
            decide(&request(RELEASE_TREE_CREATOR, session, 0, 0)),
            Err(Refusal::WrongKind)
        );
    }

    // Defect caught: READ_INDEX served with a data word, with no handle's copy
    // or more than one cap, or on a badge but a client's.
    #[test]
    fn read_index_is_served_on_a_client_badge_with_the_handle_alone()
    {
        use crate::badge::{Badge, Kind, Rights};
        use crate::gate::{Refusal, gate_with};
        use procmgr_labels::{ProcmgrOp, READ_INDEX, TABLE, VERIFIED_INDEX};
        let badge = |kind: Kind| Badge::new(kind, Rights::NONE, 0x50).unwrap().raw();
        let decide = |msg: &IpcMessage| {
            gate_with(&TABLE, msg, |_| {})
                .map(|admitted| admitted.op())
                .map_err(|refused| refused.refusal())
        };
        let client = badge(Kind::CLIENT);
        assert_eq!(
            decide(&request(READ_INDEX, client, 0, 1)),
            Ok(ProcmgrOp::ReadIndex)
        );
        assert_eq!(
            decide(&request(READ_INDEX, client, 1, 1)),
            Err(Refusal::WordCount)
        );
        assert_eq!(
            decide(&request(READ_INDEX, client, 0, 0)),
            Err(Refusal::CapCount)
        );
        assert_eq!(
            decide(&request(READ_INDEX, client, 0, 2)),
            Err(Refusal::CapCount)
        );
        assert_eq!(
            decide(&request(READ_INDEX, badge(VERIFIED_INDEX), 0, 1)),
            Err(Refusal::WrongKind)
        );
    }

    // Defect caught: a tree creator served TRUST_EXTEND, which would let a
    // tree's holder mint or widen a set, or any label but the creates and
    // its release.
    #[test]
    fn a_tree_creator_is_served_its_creates_and_release_alone()
    {
        use crate::badge::{Badge, Kind, Rights};
        use crate::gate::{Refusal, gate_with};
        use procmgr_labels::{
            CLOSE_INDEX, CONFIGURE_TREE, CREATE_FROM_APP, CREATE_FROM_FILE, CREATE_PROCESS,
            MINT_VIEW_INSTALLER, NARROW, ProcmgrOp, QUERY_PROCESS, RELEASE_TREE_CREATOR,
            SESSION_CREATOR_RIGHTS, SESSION_RIGHT_TRUST_EXTEND, START_PROCESS, TABLE, TREE_CREATOR,
            TREE_CREATOR_RIGHTS, TRUST_EXTEND,
        };
        let badge = |kind: Kind, rights: Rights| Badge::new(kind, rights, 0x50).unwrap().raw();
        let decide = |msg: &IpcMessage| {
            gate_with(&TABLE, msg, |_| {})
                .map(|admitted| admitted.op())
                .map_err(|refused| refused.refusal())
        };
        let tree = badge(TREE_CREATOR, TREE_CREATOR_RIGHTS);

        // A tree creator: its creates, its release, and nothing else; never
        // TRUST_EXTEND, whatever rights its badge carries.
        assert!(!TREE_CREATOR_RIGHTS.intersects(SESSION_RIGHT_TRUST_EXTEND));
        for rights in [TREE_CREATOR_RIGHTS, SESSION_CREATOR_RIGHTS, Rights::NONE]
        {
            let held = badge(TREE_CREATOR, rights);
            for (label, op) in [
                (CREATE_PROCESS, ProcmgrOp::CreateProcess),
                (CREATE_FROM_FILE, ProcmgrOp::CreateFromFile),
            ]
            {
                assert_eq!(decide(&request(label, held, 1, 1)), Ok(op));
            }
            assert_eq!(
                gate_with(&TABLE, &request(CREATE_FROM_APP, held, 2, 1), |_| {})
                    .map(|admitted| admitted.op())
                    .map_err(|refused| refused.refusal()),
                Ok(ProcmgrOp::CreateFromApp)
            );
            assert_eq!(
                decide(&request(RELEASE_TREE_CREATOR, held, 0, 0)),
                Ok(ProcmgrOp::ReleaseTreeCreator)
            );
            assert_eq!(
                decide(&request(TRUST_EXTEND, held, 1, 2)),
                Err(Refusal::WrongKind)
            );
            for label in [
                START_PROCESS,
                QUERY_PROCESS,
                NARROW,
                MINT_VIEW_INSTALLER,
                CONFIGURE_TREE,
                CLOSE_INDEX,
            ]
            {
                assert_eq!(decide(&request(label, held, 0, 0)), Err(Refusal::WrongKind));
            }
        }
        assert_eq!(
            decide(&request(RELEASE_TREE_CREATOR, tree, 1, 0)),
            Err(Refusal::WordCount)
        );
    }

    // Defect caught: an OPEN_INDEX request whose pins, counts or local flag
    // procmgr reads at other words than its sender wrote, or one decoded with
    // no pin and no local root, too many pins, a count past the bound, a bit
    // of the number's word above the flag, or a word after its pins.
    #[test]
    fn an_open_index_request_round_trips_and_refuses_what_its_layout_does_not_hold()
    {
        use procmgr_labels::{
            INDEX_ADMIT_MAX, OPEN_INDEX, OPEN_INDEX_MAX_WORDS, OpenIndexReply, OpenIndexRequest,
            TRUST_COUNT_MAX,
        };
        let pins: [[u8; 64]; INDEX_ADMIT_MAX + 1] = core::array::from_fn(|i| {
            core::array::from_fn(|j| u8::try_from(i * 64 + j).unwrap_or(7))
        });
        let message = |words: &[u64]| {
            let mut msg = IpcMessage::builder(OPEN_INDEX).cap(1);
            for (i, word) in words.iter().enumerate()
            {
                msg = msg.word(i, *word);
            }
            msg.build()
        };
        for local in [LocalRoot::Excluded, LocalRoot::Admitted]
        {
            for count in usize::from(!local.is_admitted())..=INDEX_ADMIT_MAX
            {
                let sent =
                    OpenIndexRequest::new(3, TRUST_COUNT_MAX, local, &pins[..count]).unwrap();
                let mut out = [0u64; OPEN_INDEX_MAX_WORDS];
                let len = sent.encode(&mut out);
                assert_eq!(len, 3 + 8 * count);
                assert_eq!(out[2], count as u64 | (u64::from(local.is_admitted()) << 8));
                let decoded = OpenIndexRequest::decode(&message(&out[..len])).unwrap();
                assert_eq!(decoded, sent);
                assert_eq!(decoded.local, local);
                assert_eq!(decoded.pins(), &pins[..count]);
                // A word short or a word over.
                assert_eq!(OpenIndexRequest::decode(&message(&out[..len - 1])), None);
                let mut over = out.to_vec();
                over.truncate(len);
                over.push(0);
                assert_eq!(OpenIndexRequest::decode(&message(&over)), None);
            }
        }
        assert_eq!(OpenIndexRequest::new(1, 1, LocalRoot::Excluded, &[]), None);
        assert!(OpenIndexRequest::new(1, 1, LocalRoot::Admitted, &[]).is_some());
        for local in [LocalRoot::Excluded, LocalRoot::Admitted]
        {
            assert_eq!(OpenIndexRequest::new(1, 1, local, &pins), None);
            assert_eq!(
                OpenIndexRequest::new(TRUST_COUNT_MAX + 1, 1, local, &pins[..1]),
                None
            );
            assert_eq!(
                OpenIndexRequest::new(1, TRUST_COUNT_MAX + 1, local, &pins[..1]),
                None
            );
        }
        let mut out = [0u64; OPEN_INDEX_MAX_WORDS];
        let len = OpenIndexRequest::new(1, 1, LocalRoot::Excluded, &pins[..1])
            .unwrap()
            .encode(&mut out);
        for (word, value) in [
            (0, TRUST_COUNT_MAX + 1),
            (1, TRUST_COUNT_MAX + 1),
            (2, 0),
            (2, 2),
            (2, u64::MAX),
            // A bit above the flag, with and without it.
            (2, 1 | (1 << 9)),
            (2, 1 | (1 << 8) | (1 << 63)),
            // A number past INDEX_ADMIT_MAX in the number's high bits.
            (2, 1 | (1 << 7)),
        ]
        {
            let mut bad = out;
            bad[word] = value;
            assert_eq!(OpenIndexRequest::decode(&message(&bad[..len])), None);
        }
        // The local root alone: the counts and the flag's word.
        assert_eq!(
            OpenIndexRequest::decode(&message(&[1, 1, 1 << 8])),
            OpenIndexRequest::new(1, 1, LocalRoot::Admitted, &[])
        );
        assert_eq!(OpenIndexRequest::decode(&message(&[1, 1, 0])), None);
        assert_eq!(OpenIndexRequest::decode(&message(&[1, 1, 1 << 9])), None);
        assert_eq!(OpenIndexRequest::decode(&message(&[1, 1])), None);

        let reply = OpenIndexReply {
            sequence: u64::MAX - 1,
            pin: pins[2],
        };
        let words = reply.words();
        let mut msg = IpcMessage::builder(0);
        for (i, word) in words.iter().enumerate()
        {
            msg = msg.word(i, *word);
        }
        assert_eq!(OpenIndexReply::decode(&msg.build()), Some(reply));
        assert_eq!(
            OpenIndexReply::decode(&message(&words[..words.len() - 1])),
            None
        );
    }

    // Defect caught: a READ_MEMBER name procmgr reads at another length than
    // its sender wrote, or an empty or overlong one sent; or a TRUST_EXTEND
    // directory word read with no directory, an unknown one, or another word.
    #[test]
    fn a_read_member_name_and_the_trust_directories_round_trip_and_refuse_their_bounds()
    {
        use procmgr_labels::{
            READ_MEMBER_NAME_MAX, ReadMemberRequest, TRUST_DIR_MACHINE, TRUST_EXTEND, trust_dirs,
        };
        let long = [b'a'; READ_MEMBER_NAME_MAX + 1];
        for len in [1, 7, 8, 9, READ_MEMBER_NAME_MAX]
        {
            let name = &long[..len];
            let msg = ReadMemberRequest { name }.builder().unwrap().cap(1).build();
            assert_eq!(
                ReadMemberRequest::decode(&msg),
                Some(ReadMemberRequest { name })
            );
        }
        assert!(ReadMemberRequest { name: b"" }.builder().is_none());
        assert!(ReadMemberRequest { name: &long }.builder().is_none());
        assert_eq!(
            ReadMemberRequest::decode(&IpcMessage::builder(0).build()),
            None
        );

        let dirs = |words: &[u64]| {
            let mut msg = IpcMessage::builder(TRUST_EXTEND);
            for (i, word) in words.iter().enumerate()
            {
                msg = msg.word(i, *word);
            }
            trust_dirs(&msg.build())
        };
        assert_eq!(dirs(&[TRUST_DIR_MACHINE]), Some(TRUST_DIR_MACHINE));
        assert_eq!(dirs(&[0]), None);
        assert_eq!(dirs(&[TRUST_DIR_MACHINE << 1]), None);
        assert_eq!(dirs(&[TRUST_DIR_MACHINE, 0]), None);
        assert_eq!(dirs(&[]), None);
    }

    // Defect caught: a view installer minted from a session creator without
    // its right, INSTALL_VIEW served on a kind other than the installer, or
    // the installer served another label, which would let its holder act on
    // the processes below its root through a kind that grants no such right.
    #[test]
    fn the_view_labels_are_served_on_their_kinds_alone()
    {
        use crate::badge::{Badge, Kind, Rights};
        use crate::gate::{Refusal, gate_with};
        use procmgr_labels::{
            INSTALL_VIEW, LAUNCHER_HANDLE, LAUNCHER_RIGHTS, MINT_VIEW_INSTALLER, PROCESS_HANDLE,
            ProcmgrOp, SESSION_CREATOR, SESSION_CREATOR_RIGHTS, SESSION_RIGHT_HIDDEN_ENTRY,
            SESSION_RIGHT_VIEW_INSTALLER, START_PROCESS, TABLE, VIEW_INSTALLER,
        };
        let badge = |kind: Kind, rights: Rights| Badge::new(kind, rights, 0x50).unwrap().raw();
        let decide = |label: u64, badge: u64, words: usize, caps: usize| {
            gate_with(&TABLE, &request(label, badge, words, caps), |_| {})
                .map(|admitted| admitted.op())
                .map_err(|refused| refused.refusal())
        };
        for rights in [SESSION_CREATOR_RIGHTS, SESSION_RIGHT_VIEW_INSTALLER]
        {
            let session = badge(SESSION_CREATOR, rights);
            assert_eq!(
                decide(MINT_VIEW_INSTALLER, session, 0, 1),
                Ok(ProcmgrOp::MintViewInstaller)
            );
            assert_eq!(
                decide(MINT_VIEW_INSTALLER, session, 1, 1),
                Err(Refusal::WordCount)
            );
            assert_eq!(
                decide(MINT_VIEW_INSTALLER, session, 0, 2),
                Err(Refusal::CapCount)
            );
        }
        assert_eq!(
            decide(
                MINT_VIEW_INSTALLER,
                badge(SESSION_CREATOR, SESSION_RIGHT_HIDDEN_ENTRY),
                0,
                1
            ),
            Err(Refusal::MissingRight)
        );
        let installer = badge(VIEW_INSTALLER, Rights::NONE);
        assert_eq!(
            decide(INSTALL_VIEW, installer, 1, 1),
            Ok(ProcmgrOp::InstallView)
        );
        assert_eq!(
            decide(INSTALL_VIEW, installer, 26, 4),
            Ok(ProcmgrOp::InstallView)
        );
        assert_eq!(
            decide(INSTALL_VIEW, installer, 27, 1),
            Err(Refusal::WordCount)
        );
        assert_eq!(
            decide(INSTALL_VIEW, installer, 0, 1),
            Err(Refusal::WordCount)
        );
        assert_eq!(
            decide(INSTALL_VIEW, installer, 1, 0),
            Err(Refusal::CapCount)
        );
        for label in [START_PROCESS, MINT_VIEW_INSTALLER]
        {
            assert_eq!(decide(label, installer, 0, 1), Err(Refusal::WrongKind));
        }
        for other in [
            badge(SESSION_CREATOR, SESSION_CREATOR_RIGHTS),
            badge(LAUNCHER_HANDLE, LAUNCHER_RIGHTS),
            badge(PROCESS_HANDLE, Rights::NONE),
            badge(Kind::CLIENT, Rights::NONE),
        ]
        {
            assert_eq!(decide(INSTALL_VIEW, other, 1, 1), Err(Refusal::WrongKind));
        }
        for other in [
            badge(VIEW_INSTALLER, Rights::NONE),
            badge(LAUNCHER_HANDLE, LAUNCHER_RIGHTS),
            badge(Kind::CLIENT, Rights::NONE),
        ]
        {
            assert_eq!(
                decide(MINT_VIEW_INSTALLER, other, 0, 1),
                Err(Refusal::WrongKind)
            );
        }
    }

    // Defect caught: an install round read with its caps or names shifted by
    // the child's cap[0], a flag outside the three read as a cap, a GRANTS
    // round past three caps or with a bad name accepted, or a round's
    // builder writing what its decoder refuses.
    #[test]
    fn an_install_round_round_trips_and_refuses_what_its_layout_does_not_hold()
    {
        use procmgr_labels::{
            INSTALL_ABORT, INSTALL_COMMIT, INSTALL_GRANTS, INSTALL_OPEN, INSTALL_VIEW,
            InstallRound, VIEW_BUNDLE, VIEW_ROOT, install_grants, install_open, install_step,
        };
        let open = install_open(9, Some(10), None, Some(11));
        assert_eq!(open.caps(), &[9, 10, 11]);
        assert!(matches!(
            InstallRound::decode(&open),
            Some(InstallRound::Open {
                root: true,
                cwd: false,
                bundle: true
            })
        ));
        assert!(matches!(
            InstallRound::decode(&install_open(9, None, None, None)),
            Some(InstallRound::Open {
                root: false,
                cwd: false,
                bundle: false
            })
        ));
        let names: [&[u8]; 3] = [b"view-installs", b"a", &[b'x'; 64]];
        let grants = install_grants(9, &names, &[20, 21, 22]).unwrap();
        let Some(InstallRound::Grants(window)) = InstallRound::decode(&grants)
        else
        {
            panic!("a GRANTS round was not read");
        };
        assert!(
            window
                .entries()
                .eq([(names[0], 20), (names[1], 21), (names[2], 22)])
        );
        assert!(install_grants(9, &[b"a".as_slice(); 4], &[1, 2, 3, 4]).is_none());
        assert!(install_grants(9, &[], &[]).is_none());
        assert!(install_grants(9, &[b"bad name".as_slice()], &[1]).is_none());
        for round in [INSTALL_COMMIT, INSTALL_ABORT]
        {
            let step = install_step(9, round);
            assert_eq!(step.caps(), &[9]);
            assert!(InstallRound::decode(&step).is_some());
            let extra = IpcMessage::builder(INSTALL_VIEW)
                .cap(9)
                .cap(10)
                .word(0, round)
                .build();
            assert!(InstallRound::decode(&extra).is_none());
        }
        let refused = [
            // No child.
            IpcMessage::builder(INSTALL_VIEW)
                .word(0, INSTALL_COMMIT)
                .build(),
            // An unknown round.
            install_step(9, 5),
            install_step(9, 0),
            // A flag outside the three, and a cap count the flags do not give.
            IpcMessage::builder(INSTALL_VIEW)
                .cap(9)
                .word(0, INSTALL_OPEN)
                .word(1, 8)
                .build(),
            IpcMessage::builder(INSTALL_VIEW)
                .cap(9)
                .word(0, INSTALL_OPEN)
                .word(1, VIEW_ROOT | VIEW_BUNDLE)
                .cap(10)
                .build(),
            // OPEN without its flags word.
            IpcMessage::builder(INSTALL_VIEW)
                .cap(9)
                .word(0, INSTALL_OPEN)
                .build(),
            // GRANTS naming no cap, and naming fewer caps than it carries.
            IpcMessage::builder(INSTALL_VIEW)
                .cap(9)
                .word(0, INSTALL_GRANTS)
                .word(1, 0)
                .build(),
            IpcMessage::builder(INSTALL_VIEW)
                .cap(9)
                .cap(10)
                .cap(11)
                .word(0, INSTALL_GRANTS)
                .word(1, 1)
                .word(2, u64::from(b'a'))
                .build(),
        ];
        for msg in refused
        {
            assert!(InstallRound::decode(&msg).is_none(), "{:?}", msg.words());
        }
    }

    // Defect caught: a round with a cap of 0, which names no capability, read
    // as any other, so procmgr would stage a directory the view then lacks, or
    // a named grant of cap 0 the child receives at its start, and reply
    // SUCCESS. The kernel delivers no such cap, so the decoder alone is held to
    // it. The fuzz target's regression input
    // `fuzz/ipc/regressions/install-grants-null-cap` is such a GRANTS round.
    #[test]
    fn an_install_round_refuses_a_cap_of_zero()
    {
        use procmgr_labels::{
            INSTALL_COMMIT, InstallRound, install_grants, install_open, install_step,
        };
        let mut null_grant = install_grants(9, &[b"view-installs".as_slice()], &[20]).unwrap();
        null_grant.replace_caps(&[9, 0]);
        let mut null_child = install_grants(9, &[b"view-installs".as_slice()], &[20]).unwrap();
        null_child.replace_caps(&[0, 20]);
        for msg in [
            install_step(0, INSTALL_COMMIT),
            install_open(9, Some(0), None, None),
            install_open(9, None, Some(10), Some(0)),
            null_grant,
            null_child,
        ]
        {
            assert!(InstallRound::decode(&msg).is_none(), "{:?}", msg.caps());
        }
    }

    // Defect caught: a log source whose session endpoint is 0, which names no
    // capability, read as a round, so procmgr would stage a source that names
    // nothing, reply SUCCESS, start the session's leader with no log
    // capability and give its children one on the system's log. The kernel
    // delivers no such cap, so the decoder alone is held to it. The fuzz
    // target's regression input
    // `fuzz/ipc/regressions/configure-tree-null-endpoint` is such a round.
    #[test]
    fn a_tree_round_refuses_a_cap_of_zero()
    {
        use procmgr_labels::{LogSource, TreeRound, tree_round};
        for service in [false, true]
        {
            let source = |endpoint| TreeRound::LogSource(LogSource::Session { endpoint, service });
            assert_eq!(
                TreeRound::decode(&tree_round(9, source(20))),
                Some(source(20))
            );
            assert_eq!(TreeRound::decode(&tree_round(9, source(0))), None);
            assert_eq!(TreeRound::decode(&tree_round(0, source(20))), None);
        }
        for round in [
            TreeRound::JobRoot,
            TreeRound::Commit,
            TreeRound::NoOptOut,
            TreeRound::Unsealed,
            TreeRound::LogSource(LogSource::System),
        ]
        {
            assert_eq!(TreeRound::decode(&tree_round(9, round)), Some(round));
            assert_eq!(TreeRound::decode(&tree_round(0, round)), None);
        }
    }

    // Defect caught: a NARROW decoded with its words swapped or truncated, so
    // a handle is narrowed to rights its holder did not ask for; or a kind
    // procmgr does not narrow to, or a right its kind does not define, read as
    // a request.
    #[test]
    fn a_narrow_request_round_trips_and_refuses_what_its_kind_does_not_define()
    {
        use crate::badge::Rights;
        use procmgr_labels::{
            JOB_CONTROL_HANDLE, JOB_CONTROL_RIGHTS, JOB_RIGHT_OBSERVE, LAUNCHER_HANDLE,
            LAUNCHER_RIGHT_QUERY, LAUNCHER_RIGHTS, NARROW, NarrowRequest, PROCESS_HANDLE,
            narrowed_rights,
        };
        for rights in [Rights::NONE, LAUNCHER_RIGHT_QUERY, LAUNCHER_RIGHTS]
        {
            let asked = NarrowRequest {
                kind: LAUNCHER_HANDLE,
                rights,
            };
            let words = asked.words();
            let msg = IpcMessage::builder(NARROW)
                .word(0, words[0])
                .word(1, words[1])
                .build();
            assert_eq!(NarrowRequest::decode(&msg), Some(asked));
        }
        assert_eq!(narrowed_rights(LAUNCHER_HANDLE), Some(LAUNCHER_RIGHTS));
        assert_eq!(
            narrowed_rights(JOB_CONTROL_HANDLE),
            Some(JOB_CONTROL_RIGHTS)
        );
        assert_eq!(narrowed_rights(PROCESS_HANDLE), None);
        for rights in [Rights::NONE, JOB_RIGHT_OBSERVE, JOB_CONTROL_RIGHTS]
        {
            let asked = NarrowRequest {
                kind: JOB_CONTROL_HANDLE,
                rights,
            };
            let words = asked.words();
            let msg = IpcMessage::builder(NARROW)
                .word(0, words[0])
                .word(1, words[1])
                .build();
            assert_eq!(NarrowRequest::decode(&msg), Some(asked));
        }
        for words in [
            &[3, 1 << 11][..],
            &[3, 1 << 12],
            &[3, u64::MAX],
            &[1, 0],
            &[4, 1 << 4],
            &[5, 0],
            &[0, 0],
            &[256 + 3, 0],
            &[3],
            &[3, 0, 0],
            &[],
        ]
        {
            let mut msg = IpcMessage::builder(NARROW);
            for (i, &word) in words.iter().enumerate()
            {
                msg = msg.word(i, word);
            }
            assert_eq!(NarrowRequest::decode(&msg.build()), None, "{words:?}");
        }
    }

    // Defect caught: a job-control right mapped onto a launcher right of
    // another name, so NARROW makes a job-control handle its launcher could not
    // send; or a kind procmgr does not narrow to mapped at all.
    #[test]
    fn job_control_rights_stand_for_the_launcher_rights_of_their_names()
    {
        use crate::badge::Rights;
        use procmgr_labels::{
            JOB_CONTROL_HANDLE, JOB_CONTROL_RIGHTS, JOB_RIGHT_CONTINUE, JOB_RIGHT_INTERRUPT,
            JOB_RIGHT_OBSERVE, JOB_RIGHT_STOP, LAUNCHER_HANDLE, LAUNCHER_RIGHT_CONTINUE,
            LAUNCHER_RIGHT_INTERRUPT, LAUNCHER_RIGHT_OBSERVE, LAUNCHER_RIGHT_QUERY,
            LAUNCHER_RIGHT_STOP, PROCESS_HANDLE, launcher_rights_for,
        };
        for (job, launcher) in [
            (JOB_RIGHT_STOP, LAUNCHER_RIGHT_STOP),
            (JOB_RIGHT_CONTINUE, LAUNCHER_RIGHT_CONTINUE),
            (JOB_RIGHT_INTERRUPT, LAUNCHER_RIGHT_INTERRUPT),
            (JOB_RIGHT_OBSERVE, LAUNCHER_RIGHT_OBSERVE),
        ]
        {
            assert_eq!(launcher_rights_for(JOB_CONTROL_HANDLE, job), Some(launcher));
        }
        assert_eq!(
            launcher_rights_for(JOB_CONTROL_HANDLE, JOB_CONTROL_RIGHTS),
            Some(
                LAUNCHER_RIGHT_STOP
                    .union(LAUNCHER_RIGHT_CONTINUE)
                    .union(LAUNCHER_RIGHT_INTERRUPT)
                    .union(LAUNCHER_RIGHT_OBSERVE)
            )
        );
        assert_eq!(
            launcher_rights_for(JOB_CONTROL_HANDLE, Rights::NONE),
            Some(Rights::NONE)
        );
        assert_eq!(
            launcher_rights_for(LAUNCHER_HANDLE, LAUNCHER_RIGHT_QUERY),
            Some(LAUNCHER_RIGHT_QUERY)
        );
        assert_eq!(launcher_rights_for(PROCESS_HANDLE, Rights::NONE), None);
    }

    // Defect caught: an `OBSERVE` of one word read as asking for the stops and
    // continues, so a queue sized for its observers' ends has an end dropped
    // behind them; or a flags word with an undefined bit admitted.
    #[test]
    fn an_observe_request_asks_for_the_end_alone_unless_it_sets_transitions()
    {
        use procmgr_labels::{OBSERVE, OBSERVE_TRANSITIONS, ObserveRequest};
        let one_word = IpcMessage::builder(OBSERVE).word(0, 0x77).build();
        assert_eq!(
            ObserveRequest::decode(&one_word),
            Some(ObserveRequest {
                correlator: 0x77,
                transitions: false
            })
        );
        for transitions in [false, true]
        {
            let asked = ObserveRequest {
                correlator: u64::MAX,
                transitions,
            };
            let msg = IpcMessage::builder(OBSERVE)
                .words(0, &asked.words())
                .build();
            assert_eq!(ObserveRequest::decode(&msg), Some(asked));
        }
        for flags in [2, OBSERVE_TRANSITIONS | 2, 1 << 63]
        {
            let msg = IpcMessage::builder(OBSERVE).words(0, &[1, flags]).build();
            assert_eq!(ObserveRequest::decode(&msg), None, "flags {flags:#x}");
        }
    }

    // Defect caught: an observer event's fields packed at other bits than a
    // client decodes, or a payload with an event, a cause or a high bit no
    // procmgr posts read as an event; or a stated flag read off a stop or a
    // continue, which only an end carries; or a job's end read stated, with a
    // code, or as a stop.
    #[test]
    fn an_observer_event_round_trips_and_refuses_what_procmgr_does_not_post()
    {
        use procmgr_labels::{
            OBSERVE_CAUSE_DESTROYED, OBSERVE_CAUSE_EXITED, OBSERVE_CAUSE_INTERRUPTED,
            OBSERVE_CAUSE_JOB_ENDED, OBSERVE_CAUSE_REQUESTED, OBSERVE_CAUSE_SELF,
            OBSERVE_EVENT_CONTINUE, OBSERVE_EVENT_END, OBSERVE_EVENT_STOP, OBSERVE_STATED,
            ObserverEvent,
        };
        let job_ended = ObserverEvent {
            event: OBSERVE_EVENT_END,
            cause: OBSERVE_CAUSE_JOB_ENDED,
            code: 0,
            stated: false,
        };
        let payload = job_ended.payload();
        assert_eq!(payload, (1 << 32) | (6 << 40));
        assert_eq!(ObserverEvent::decode(payload), Some(job_ended));
        assert_eq!(ObserverEvent::decode(payload | OBSERVE_STATED), None);
        assert_eq!(ObserverEvent::decode(payload | 1), None);
        for (event, cause, code) in [
            (OBSERVE_EVENT_END, OBSERVE_CAUSE_EXITED, 0x0FFF),
            (OBSERVE_EVENT_END, OBSERVE_CAUSE_DESTROYED, u32::MAX),
            (OBSERVE_EVENT_END, OBSERVE_CAUSE_INTERRUPTED, 7),
            (OBSERVE_EVENT_STOP, OBSERVE_CAUSE_REQUESTED, 0),
            (OBSERVE_EVENT_STOP, OBSERVE_CAUSE_SELF, 0),
            (OBSERVE_EVENT_STOP, OBSERVE_CAUSE_INTERRUPTED, 9),
            (OBSERVE_EVENT_CONTINUE, OBSERVE_CAUSE_REQUESTED, 0),
        ]
        {
            let posted = ObserverEvent {
                event,
                cause,
                code,
                stated: false,
            };
            let payload = posted.payload();
            assert_eq!(payload & 0xFFFF_FFFF, u64::from(code));
            assert_eq!((payload >> 32) & 0xFF, u64::from(event));
            assert_eq!((payload >> 40) & 0xFF, u64::from(cause));
            assert_eq!(payload >> 48, 0);
            assert_eq!(ObserverEvent::decode(payload), Some(posted));
            let stated = ObserverEvent::decode(payload | OBSERVE_STATED);
            if event == OBSERVE_EVENT_END
            {
                let posted = ObserverEvent {
                    stated: true,
                    ..posted
                };
                assert_eq!(posted.payload(), payload | OBSERVE_STATED);
                assert_eq!(stated, Some(posted));
            }
            else
            {
                assert_eq!(stated, None, "{event} {cause}");
            }
            assert_eq!(ObserverEvent::decode(payload | (1 << 49)), None);
            assert_eq!(ObserverEvent::decode(payload | (1 << 63)), None);
        }
        for (event, cause) in [
            (0, OBSERVE_CAUSE_EXITED),
            (4, OBSERVE_CAUSE_EXITED),
            (OBSERVE_EVENT_END, OBSERVE_CAUSE_REQUESTED),
            (OBSERVE_EVENT_END, OBSERVE_CAUSE_SELF),
            (OBSERVE_EVENT_END, 7),
            (OBSERVE_EVENT_STOP, OBSERVE_CAUSE_JOB_ENDED),
            (OBSERVE_EVENT_CONTINUE, OBSERVE_CAUSE_JOB_ENDED),
            (OBSERVE_EVENT_STOP, OBSERVE_CAUSE_EXITED),
            (OBSERVE_EVENT_CONTINUE, OBSERVE_CAUSE_SELF),
            (OBSERVE_EVENT_CONTINUE, OBSERVE_CAUSE_INTERRUPTED),
            (OBSERVE_EVENT_CONTINUE, 0),
        ]
        {
            let payload = ObserverEvent {
                event,
                cause,
                code: 0,
                stated: false,
            }
            .payload();
            assert_eq!(ObserverEvent::decode(payload), None, "{event} {cause}");
        }
    }

    // Defect caught: an INTERRUPT decoded with its words swapped, a wide code
    // cut to 32 bits so another code is posted, or an unknown default read as
    // one procmgr applies.
    #[test]
    fn an_interrupt_request_round_trips_and_refuses_a_wide_code_or_an_unknown_default()
    {
        use procmgr_labels::{INTERRUPT, InterruptDefault, InterruptRequest};
        for (code, default) in [
            (0, InterruptDefault::None),
            (7, InterruptDefault::Stop),
            (u32::MAX, InterruptDefault::Destroy),
        ]
        {
            let asked = InterruptRequest { code, default };
            let words = asked.words();
            let msg = IpcMessage::builder(INTERRUPT)
                .word(0, words[0])
                .word(1, words[1])
                .build();
            assert_eq!(InterruptRequest::decode(&msg), Some(asked));
            assert_eq!(InterruptDefault::from_code(default.code()), Some(default));
        }
        for words in [
            &[1u64 << 32, 0][..],
            &[u64::MAX, 2],
            &[1, 3],
            &[1, u64::MAX],
            &[1],
            &[1, 0, 0],
            &[],
        ]
        {
            let mut msg = IpcMessage::builder(INTERRUPT);
            for (i, &word) in words.iter().enumerate()
            {
                msg = msg.word(i, word);
            }
            assert_eq!(InterruptRequest::decode(&msg.build()), None, "{words:?}");
        }
    }

    // Defect caught: a TAKE_EVENTS reply whose count and codes a client reads
    // at other places than procmgr writes them, a reply longer than the queue
    // read as one, or a code of 2^32 or more read cut.
    #[test]
    fn a_take_events_reply_round_trips_and_refuses_what_procmgr_does_not_send()
    {
        use procmgr_labels::{EVENTS_MAX, TakenEvents};
        let full: [u32; EVENTS_MAX] = core::array::from_fn(|i| u32::try_from(i).unwrap() + 1);
        for (dropped, codes) in [(0, &[][..]), (3, &[7, 9][..]), (u64::MAX, &full[..])]
        {
            let taken = TakenEvents::new(dropped, codes).unwrap();
            assert_eq!(taken.codes(), codes);
            let (words, count) = taken.words();
            assert_eq!(count, 1 + codes.len());
            let reply = IpcMessage::builder(0).words(0, &words[..count]).build();
            assert_eq!(TakenEvents::decode(&reply), Some(taken));
            assert_eq!(TakenEvents::decode(&reply).unwrap().dropped, dropped);
        }
        let mut long = [0u32; EVENTS_MAX + 1];
        long.fill(1);
        assert_eq!(TakenEvents::new(0, &long), None);
        let words = [1u64; EVENTS_MAX + 2];
        assert_eq!(
            TakenEvents::decode(&IpcMessage::builder(0).words(0, &words).build()),
            None
        );
        assert_eq!(TakenEvents::decode(&IpcMessage::builder(0).build()), None);
        assert_eq!(
            TakenEvents::decode(&IpcMessage::builder(0).words(0, &[0, 1 << 32]).build()),
            None
        );
    }

    // Defect caught: an EXIT_AS whose cause no end carries read as one, a
    // wide code cut; or a stated end given a fault's or a kill's reason where
    // the kernel's encoding is read, or a voluntary code lost.
    #[test]
    fn an_exit_as_request_round_trips_and_states_only_a_voluntary_reason()
    {
        use procmgr_labels::{
            EXIT_AS, ExitAsRequest, OBSERVE_CAUSE_DESTROYED, OBSERVE_CAUSE_EXITED,
            OBSERVE_CAUSE_INTERRUPTED, OBSERVE_CAUSE_REQUESTED, OBSERVE_CAUSE_SELF,
            OBSERVE_EVENT_END, ObserverEvent,
        };
        use syscall_abi::{EXIT_FAULT_BASE, EXIT_KILLED};
        for (cause, code, reason) in [
            (OBSERVE_CAUSE_EXITED, 0, 0),
            (OBSERVE_CAUSE_EXITED, 0x0FFF, 0x0FFF),
            (OBSERVE_CAUSE_EXITED, 0x1000, EXIT_KILLED),
            (OBSERVE_CAUSE_EXITED, u32::MAX, EXIT_KILLED),
            (OBSERVE_CAUSE_DESTROYED, 3, EXIT_KILLED),
            (OBSERVE_CAUSE_INTERRUPTED, 2, EXIT_KILLED),
        ]
        {
            let asked = ExitAsRequest { cause, code };
            let words = asked.words();
            let msg = IpcMessage::builder(EXIT_AS)
                .word(0, words[0])
                .word(1, words[1])
                .build();
            assert_eq!(ExitAsRequest::decode(&msg), Some(asked));
            assert_eq!(asked.exit_reason(), reason, "{cause} {code}");
            assert!(asked.exit_reason() < EXIT_FAULT_BASE || asked.exit_reason() == EXIT_KILLED);
            assert_eq!(
                asked.observed(),
                ObserverEvent {
                    event: OBSERVE_EVENT_END,
                    cause,
                    code,
                    stated: true,
                }
            );
            assert_eq!(
                ObserverEvent::decode(asked.observed().payload()),
                Some(asked.observed())
            );
        }
        for words in [
            &[u64::from(OBSERVE_CAUSE_REQUESTED), 0][..],
            &[u64::from(OBSERVE_CAUSE_SELF), 0],
            &[0, 0],
            &[256 + u64::from(OBSERVE_CAUSE_EXITED), 0],
            &[u64::from(OBSERVE_CAUSE_EXITED), 1 << 32],
            &[u64::from(OBSERVE_CAUSE_EXITED)],
            &[u64::from(OBSERVE_CAUSE_EXITED), 0, 0],
        ]
        {
            let mut msg = IpcMessage::builder(EXIT_AS);
            for (i, &word) in words.iter().enumerate()
            {
                msg = msg.word(i, word);
            }
            assert_eq!(ExitAsRequest::decode(&msg.build()), None, "{words:?}");
        }
    }

    // Defect caught: INTERRUPT served on a handle without the right of its
    // name, on a handle another layout, or not at all on a process handle;
    // TAKE_EVENTS or EXIT_AS served on another process's handle, which would
    // let a holder take another process's events or state its end.
    #[test]
    fn interrupt_is_served_with_its_right_and_the_own_requests_on_the_sender_alone()
    {
        use crate::badge::{Badge, Kind, Rights};
        use crate::gate::{Refusal, gate_with};
        use procmgr_labels::{
            EXIT_AS, INTERRUPT, JOB_CONTROL_HANDLE, JOB_CONTROL_RIGHTS, JOB_RIGHT_INTERRUPT,
            LAUNCHER_HANDLE, LAUNCHER_RIGHT_INTERRUPT, LAUNCHER_RIGHTS, PROCESS_HANDLE, ProcmgrOp,
            TABLE, TAKE_EVENTS,
        };
        let badge = |kind: Kind, rights: Rights| Badge::new(kind, rights, 0x50).unwrap().raw();
        let decide = |msg: &IpcMessage| {
            gate_with(&TABLE, msg, |_| {})
                .map(|admitted| admitted.op())
                .map_err(|refused| refused.refusal())
        };
        for holder in [
            badge(LAUNCHER_HANDLE, LAUNCHER_RIGHT_INTERRUPT),
            badge(JOB_CONTROL_HANDLE, JOB_RIGHT_INTERRUPT),
            badge(PROCESS_HANDLE, Rights::NONE),
        ]
        {
            assert_eq!(
                decide(&request(INTERRUPT, holder, 2, 0)),
                Ok(ProcmgrOp::Interrupt)
            );
            assert_eq!(
                decide(&request(INTERRUPT, holder, 1, 0)),
                Err(Refusal::WordCount)
            );
            assert_eq!(
                decide(&request(INTERRUPT, holder, 3, 0)),
                Err(Refusal::WordCount)
            );
            assert_eq!(
                decide(&request(INTERRUPT, holder, 2, 1)),
                Err(Refusal::CapCount)
            );
        }
        for holder in [
            badge(
                LAUNCHER_HANDLE,
                Rights::from_raw(LAUNCHER_RIGHTS.raw() & !LAUNCHER_RIGHT_INTERRUPT.raw()).unwrap(),
            ),
            badge(
                JOB_CONTROL_HANDLE,
                Rights::from_raw(JOB_CONTROL_RIGHTS.raw() & !JOB_RIGHT_INTERRUPT.raw()).unwrap(),
            ),
        ]
        {
            assert_eq!(
                decide(&request(INTERRUPT, holder, 2, 0)),
                Err(Refusal::MissingRight)
            );
        }
        assert_eq!(
            decide(&request(INTERRUPT, 0x50, 2, 0)),
            Err(Refusal::WrongKind)
        );
        assert_eq!(
            decide(&request(TAKE_EVENTS, 0x50, 0, 0)),
            Ok(ProcmgrOp::TakeEvents)
        );
        assert_eq!(decide(&request(EXIT_AS, 0x50, 2, 0)), Ok(ProcmgrOp::ExitAs));
        assert_eq!(
            decide(&request(TAKE_EVENTS, 0x50, 1, 0)),
            Err(Refusal::WordCount)
        );
        assert_eq!(
            decide(&request(EXIT_AS, 0x50, 1, 0)),
            Err(Refusal::WordCount)
        );
        for sender in [
            badge(JOB_CONTROL_HANDLE, JOB_CONTROL_RIGHTS),
            badge(LAUNCHER_HANDLE, LAUNCHER_RIGHTS),
            badge(PROCESS_HANDLE, Rights::NONE),
        ]
        {
            assert_eq!(
                decide(&request(TAKE_EVENTS, sender, 0, 0)),
                Err(Refusal::WrongKind)
            );
            assert_eq!(
                decide(&request(EXIT_AS, sender, 2, 0)),
                Err(Refusal::WrongKind)
            );
        }
    }

    // Defect caught: procmgr and its reader disagreeing on a word's place or
    // byte order, so every indexed file is refused as a body the index was
    // not signed with, or a reader compares another root's pin; or a reply
    // too short read as a whole one.
    #[test]
    fn a_read_verified_reply_round_trips_through_its_words()
    {
        use procmgr_labels::{READ_VERIFIED_REPLY_WORDS, ReadVerifiedReply};
        let reply = ReadVerifiedReply {
            body_len: 1,
            region: 2,
            pages: 3,
            digest: core::array::from_fn(|i| u8::try_from(i).unwrap()),
            pin: core::array::from_fn(|i| u8::try_from(200 - i).unwrap()),
        };
        let words = reply.words();
        assert_eq!(words.len(), 19);
        assert_eq!(words[3], u64::from_le_bytes([0, 1, 2, 3, 4, 5, 6, 7]));
        assert_eq!(
            words[11],
            u64::from_le_bytes([200, 199, 198, 197, 196, 195, 194, 193])
        );
        let message = IpcMessage::builder(0).words(0, &words).build();
        assert_eq!(ReadVerifiedReply::decode(message.words()), Some(reply));
        let short = &words[..READ_VERIFIED_REPLY_WORDS - 1];
        assert_eq!(ReadVerifiedReply::decode(short), None);
    }

    // Defect caught: procmgr and its sender disagreeing on the place or the
    // byte order of the pin, the hash or the path, so every app read is
    // refused as another app's; or a request with no path, or a path past the
    // seal format's longest, decoded as one procmgr could read.
    #[test]
    fn a_read_app_file_request_round_trips_and_refuses_a_bad_path()
    {
        use procmgr_labels::{
            READ_APP_FILE, READ_APP_FILE_MAX_WORDS, READ_APP_FILE_PATH_MAX,
            READ_APP_FILE_PATH_WORD, ReadAppFileRequest,
        };
        let long = [b'p'; READ_APP_FILE_PATH_MAX + 1];
        let request = ReadAppFileRequest {
            pin: core::array::from_fn(|i| u8::try_from(i).unwrap()),
            seal_hash: core::array::from_fn(|i| u8::try_from(255 - i).unwrap()),
            path: &long[..READ_APP_FILE_PATH_MAX],
        };
        let mut words = [0u64; READ_APP_FILE_MAX_WORDS];
        let count = request.encode(&mut words).unwrap();
        let msg = IpcMessage::builder(READ_APP_FILE)
            .cap(7)
            .words(0, &words[..count])
            .build();
        assert_eq!((msg.label, msg.caps()), (READ_APP_FILE, &[7][..]));
        assert_eq!(msg.word_count(), READ_APP_FILE_MAX_WORDS);
        assert_eq!(msg.word(0), u64::from_le_bytes([0, 1, 2, 3, 4, 5, 6, 7]));
        assert_eq!(
            msg.word(8),
            u64::from_le_bytes([255, 254, 253, 252, 251, 250, 249, 248])
        );
        assert_eq!(ReadAppFileRequest::decode(&msg), Some(request));
        let empty = ReadAppFileRequest {
            path: b"",
            ..request
        };
        assert!(empty.encode(&mut words).is_none());
        let longer = ReadAppFileRequest {
            path: &long,
            ..request
        };
        assert!(longer.encode(&mut words).is_none());
        let bare = IpcMessage::builder(READ_APP_FILE)
            .word(READ_APP_FILE_PATH_WORD - 1, 1)
            .build();
        assert_eq!(ReadAppFileRequest::decode(&bare), None);
        let over = IpcMessage::builder(READ_APP_FILE)
            .word(READ_APP_FILE_PATH_WORD, READ_APP_FILE_PATH_MAX as u64 + 1)
            .bytes(READ_APP_FILE_PATH_WORD + 1, &long)
            .build();
        assert_eq!(ReadAppFileRequest::decode(&over), None);
    }

    // Defect caught: procmgr and a launcher disagreeing on where the app block
    // starts after the argv/env header and the memory max, on the place or
    // byte order of the pin, the hash or either name, or on which form a label
    // selects; or a name past the seal format's longest decoded as one
    // procmgr could check.
    #[test]
    fn a_create_from_app_block_round_trips_after_every_optional_field()
    {
        use procmgr_labels::{
            APP_TARGET_MAX_WORDS, AppTarget, CREATE_APP_ENTRY_MAX, CREATE_APP_IDENTIFIER_MAX,
            CREATE_APP_OWN_PROGRAM, CREATE_APP_PATH_MAX, CREATE_ARGV_ENV, CREATE_FROM_APP,
            CREATE_FROM_APP_MAX_WORDS, CREATE_MEMORY_MAX, create_app_word,
        };
        let identifier = [b'i'; CREATE_APP_IDENTIFIER_MAX];
        let entry = [b'e'; CREATE_APP_ENTRY_MAX + 1];
        let target = AppTarget::Entry {
            pin: core::array::from_fn(|i| u8::try_from(i).unwrap()),
            seal_hash: core::array::from_fn(|i| u8::try_from(255 - i).unwrap()),
            identifier: &identifier,
            entry: &entry[..CREATE_APP_ENTRY_MAX],
        };
        let path = [b'p'; CREATE_APP_PATH_MAX + 1];
        let own = AppTarget::OwnProgram {
            path: &path[..CREATE_APP_PATH_MAX],
        };
        for flags in [
            0,
            CREATE_ARGV_ENV,
            CREATE_MEMORY_MAX,
            CREATE_ARGV_ENV | CREATE_MEMORY_MAX,
        ]
        {
            for (target, form) in [(target, 0), (own, CREATE_APP_OWN_PROGRAM)]
            {
                let label = CREATE_FROM_APP | flags | form;
                let at = create_app_word(label);
                let builder = IpcMessage::builder(label).word(0, 9);
                let msg = procmgr_labels::with_app_target(builder, label, &target)
                    .unwrap()
                    .build();
                let other = label ^ CREATE_APP_OWN_PROGRAM;
                assert!(
                    procmgr_labels::with_app_target(IpcMessage::builder(other), other, &target)
                        .is_none()
                );
                assert!(msg.word_count() <= CREATE_FROM_APP_MAX_WORDS);
                assert_eq!(AppTarget::decode(&msg), Some(target), "flags {flags:#x}");
                if form == 0
                {
                    assert_eq!(msg.word(at), u64::from_le_bytes([0, 1, 2, 3, 4, 5, 6, 7]));
                }
            }
        }
        assert_eq!(create_app_word(CREATE_FROM_APP), 0);
        assert_eq!(
            create_app_word(CREATE_FROM_APP | CREATE_ARGV_ENV | CREATE_MEMORY_MAX),
            5
        );
        let mut block = [0u64; APP_TARGET_MAX_WORDS];
        let long_entry = AppTarget::Entry {
            pin: [0; 64],
            seal_hash: [0; 64],
            identifier: &identifier,
            entry: &entry,
        };
        assert!(long_entry.encode(&mut block).is_none());
        assert!(
            AppTarget::OwnProgram { path: &path }
                .encode(&mut block)
                .is_none()
        );
        assert!(
            AppTarget::OwnProgram { path: b"" }
                .encode(&mut block)
                .is_none()
        );
        // An entry block cut short of its entry's name is refused.
        let count = target.encode(&mut block).unwrap();
        let cut = IpcMessage::builder(CREATE_FROM_APP)
            .words(0, &block[..count - 1])
            .build();
        assert_eq!(AppTarget::decode(&cut), None);
    }

    // Defect caught: a launcher and procmgr disagreeing on the identity
    // reply's layout, so a view is composed under another app's identity; or a
    // reply with an unknown flag, or flags without a record, read as one.
    #[test]
    fn an_identity_answer_round_trips_and_refuses_unknown_flags()
    {
        use procmgr_labels::{
            IDENTITY_INTERPRETED, IDENTITY_RECORDED, IDENTITY_REPLY_MAX_WORDS, IdentityAnswer,
            IdentityRecord, RootScope, TRUST_SCOPE_MACHINE, TRUST_SCOPE_SYSTEM,
        };
        let record = IdentityRecord {
            flags: IDENTITY_RECORDED | IDENTITY_INTERPRETED,
            root: RootScope {
                scope: TRUST_SCOPE_MACHINE,
                label: b"machine root",
            },
            pin: [3; 64],
            seal_hash: [4; 64],
            identifier: b"test.seraph.script",
            entry: b"run",
        };
        let mut words = [0u64; IDENTITY_REPLY_MAX_WORDS];
        for answer in [IdentityAnswer::Unrecorded, IdentityAnswer::Recorded(record)]
        {
            let count = answer.encode(&mut words).unwrap();
            let msg = IpcMessage::builder(0).words(0, &words[..count]).build();
            assert_eq!(IdentityAnswer::decode(&msg), Some(answer));
        }
        let refused = |flags: u64| IpcMessage::builder(0).word(0, flags).build();
        assert_eq!(IdentityAnswer::decode(&refused(1 << 3)), None);
        assert_eq!(IdentityAnswer::decode(&refused(IDENTITY_INTERPRETED)), None);
        assert_eq!(IdentityAnswer::decode(&refused(IDENTITY_RECORDED)), None);
        assert_eq!(
            IdentityAnswer::decode(&IpcMessage::builder(0).build()),
            None
        );
        let unflagged = IdentityAnswer::Recorded(IdentityRecord {
            flags: IDENTITY_INTERPRETED,
            ..record
        });
        assert!(unflagged.encode(&mut words).is_none());
        let unscoped = IdentityAnswer::Recorded(IdentityRecord {
            root: RootScope::NONE,
            ..record
        });
        let count = unscoped.encode(&mut words).unwrap();
        let msg = IpcMessage::builder(0).words(0, &words[..count]).build();
        assert_eq!(IdentityAnswer::decode(&msg), Some(unscoped));
        // A record at its longest fills every data word of a message.
        let identifier = [b'a'; procmgr_labels::CREATE_APP_IDENTIFIER_MAX];
        let entry = [b'b'; procmgr_labels::CREATE_APP_ENTRY_MAX];
        let longest = IdentityAnswer::Recorded(IdentityRecord {
            root: RootScope {
                scope: TRUST_SCOPE_SYSTEM,
                label: &[b'l'; procmgr_labels::ROOT_LABEL_MAX],
            },
            identifier: &identifier,
            entry: &entry,
            ..record
        });
        assert_eq!(longest.encode(&mut words), Some(crate::MSG_DATA_WORDS_MAX));
        // A scope the record's words do not hold refuses the record.
        let count = IdentityAnswer::Recorded(record).encode(&mut words).unwrap();
        words[1] = TRUST_SCOPE_SYSTEM | TRUST_SCOPE_MACHINE;
        let msg = IpcMessage::builder(0).words(0, &words[..count]).build();
        assert_eq!(IdentityAnswer::decode(&msg), None);
    }

    // Defect caught: a view service and procmgr disagreeing on the root
    // scope's layout, so a row of a root its tree does not trust is taken; a
    // scope of two bits, an unnamed bit, a label with bytes after its NUL, or
    // a scope without a label (or a label without one) read as one.
    #[test]
    fn a_root_scope_round_trips_and_refuses_what_it_cannot_be()
    {
        use procmgr_labels::{
            QueryRootRequest, ROOT_LABEL_MAX, ROOT_SCOPE_WORDS, RootScope, TRUST_SCOPE_MACHINE,
            TRUST_SCOPE_OWNER, TRUST_SCOPE_SYSTEM,
        };
        let mut words = [0u64; ROOT_SCOPE_WORDS];
        let longest = [b'x'; ROOT_LABEL_MAX];
        for root in [
            RootScope::NONE,
            RootScope {
                scope: TRUST_SCOPE_SYSTEM,
                label: b"local build root",
            },
            RootScope {
                scope: TRUST_SCOPE_MACHINE,
                label: &longest,
            },
            RootScope {
                scope: TRUST_SCOPE_OWNER,
                label: b"o",
            },
        ]
        {
            assert_eq!(root.encode(&mut words, 0), Some(ROOT_SCOPE_WORDS));
            let msg = IpcMessage::builder(0).words(0, &words).build();
            assert_eq!(RootScope::decode(&msg, 0), Some(root));
            let short = IpcMessage::builder(0).words(0, &words[..4]).build();
            assert_eq!(RootScope::decode(&short, 0), None);
        }
        let too_long = [b'x'; ROOT_LABEL_MAX + 1];
        for invalid in [
            RootScope {
                scope: 0,
                label: b"x",
            },
            RootScope {
                scope: TRUST_SCOPE_SYSTEM,
                label: b"",
            },
            RootScope {
                scope: TRUST_SCOPE_SYSTEM | TRUST_SCOPE_OWNER,
                label: b"x",
            },
            RootScope {
                scope: 1 << 3,
                label: b"x",
            },
            RootScope {
                scope: TRUST_SCOPE_MACHINE,
                label: b"a\0b",
            },
            RootScope {
                scope: TRUST_SCOPE_MACHINE,
                label: &too_long,
            },
        ]
        {
            assert_eq!(invalid.encode(&mut words, 0), None, "{invalid:?}");
        }
        let read = |scope: u64, label: [u8; 8], want: Option<(u64, &[u8])>| {
            let msg = IpcMessage::builder(0)
                .word(0, scope)
                .word(1, u64::from_le_bytes(label))
                .words(2, &[0, 0, 0])
                .build();
            let got = RootScope::decode(&msg, 0).map(|root| (root.scope, root.label));
            assert_eq!(got, want, "{scope} {label:?}");
        };
        read(TRUST_SCOPE_SYSTEM, *b"ab\0\0\0\0\0\0", Some((1, b"ab")));
        read(TRUST_SCOPE_SYSTEM, *b"ab\0c\0\0\0\0", None);
        read(0, *b"\0\0\0\0\0\0\0\0", Some((0, b"")));
        read(TRUST_SCOPE_MACHINE, *b"\0\0\0\0\0\0\0\0", None);
        // The request is the pin alone.
        let request = QueryRootRequest { pin: [7; 64] };
        let msg = IpcMessage::builder(procmgr_labels::QUERY_ROOT)
            .words(0, &request.words())
            .build();
        assert_eq!(QueryRootRequest::decode(&msg), Some(request));
        let long = IpcMessage::builder(procmgr_labels::QUERY_ROOT)
            .words(0, &[0; 9])
            .build();
        assert_eq!(QueryRootRequest::decode(&long), None);
    }

    // Defect caught: a sender's identity answered to a badge other than
    // logd's death-queue authority, so any process could learn which app
    // another process runs; or a request whose moment is dropped, so the
    // answer names whichever process holds a redrawn badge now.
    #[test]
    fn only_the_death_queue_authority_asks_a_senders_identity()
    {
        use crate::badge::{Badge, Kind, Rights};
        use crate::procmgr_labels::{
            DEATH_EQ_AUTHORITY, DEBUG_AUTHORITY, PROCESS_HANDLE, ProcmgrOp, QUERY_SENDER_IDENTITY,
            SenderIdentityRequest, TABLE,
        };
        let request = SenderIdentityRequest {
            badge: 0x0000_1234_5678_9abc,
            at_us: 77,
        };
        let on = |badge: u64, words: &[u64], caps: &[u64]| {
            let mut msg = crate::property::message(QUERY_SENDER_IDENTITY, caps, words);
            msg.badge = badge;
            crate::gate::gate_with(&TABLE, &msg, |_| {}).map(|admitted| admitted.op())
        };
        let authority = Badge::new(Kind::CLIENT, DEATH_EQ_AUTHORITY, 0)
            .unwrap()
            .raw();
        let msg = IpcMessage::builder(QUERY_SENDER_IDENTITY)
            .words(0, &request.words())
            .build();
        assert_eq!(SenderIdentityRequest::decode(&msg), Some(request));
        assert_eq!(
            on(authority, &request.words(), &[]),
            Ok(ProcmgrOp::QuerySenderIdentity)
        );
        let both = Badge::new(Kind::CLIENT, DEATH_EQ_AUTHORITY.union(DEBUG_AUTHORITY), 9)
            .unwrap()
            .raw();
        assert_eq!(
            on(both, &request.words(), &[]),
            Ok(ProcmgrOp::QuerySenderIdentity)
        );
        for badge in [
            Badge::new(Kind::CLIENT, Rights::NONE, 0x20).unwrap().raw(),
            Badge::new(Kind::CLIENT, DEBUG_AUTHORITY, 0).unwrap().raw(),
            Badge::new(PROCESS_HANDLE, Rights::NONE, 0x20)
                .unwrap()
                .raw(),
        ]
        {
            assert_ne!(
                on(badge, &request.words(), &[]),
                Ok(ProcmgrOp::QuerySenderIdentity),
                "{badge:#x}"
            );
        }
        assert_ne!(
            on(authority, &[request.badge], &[]),
            Ok(ProcmgrOp::QuerySenderIdentity)
        );
        assert_ne!(
            on(authority, &[request.badge, 1, 2], &[]),
            Ok(ProcmgrOp::QuerySenderIdentity)
        );
        assert_ne!(
            on(authority, &request.words(), &[5]),
            Ok(ProcmgrOp::QuerySenderIdentity)
        );
    }

    // Defect caught: a crash reporter minted for a badge without the debug
    // authority (a process writing lines that read as another's crash
    // report), on a process handle, or for a request of another layout.
    #[test]
    fn only_the_debug_authority_asks_a_crash_reporter()
    {
        use crate::badge::{Badge, Kind, Rights};
        use crate::procmgr_labels::{
            CRASH_REPORTER, DEATH_EQ_AUTHORITY, DEBUG_AUTHORITY, PROCESS_HANDLE, ProcmgrOp, TABLE,
        };
        let on = |badge: u64, words: &[u64], caps: &[u64]| {
            let mut msg = crate::property::message(CRASH_REPORTER, caps, words);
            msg.badge = badge;
            crate::gate::gate_with(&TABLE, &msg, |_| {}).map(|admitted| admitted.op())
        };
        let target = 0x0000_1234_5678_9abc;
        let authority = Badge::new(Kind::CLIENT, DEBUG_AUTHORITY, 0).unwrap().raw();
        assert_eq!(on(authority, &[target], &[]), Ok(ProcmgrOp::CrashReporter));
        let both = Badge::new(Kind::CLIENT, DEATH_EQ_AUTHORITY.union(DEBUG_AUTHORITY), 9)
            .unwrap()
            .raw();
        assert_eq!(on(both, &[target], &[]), Ok(ProcmgrOp::CrashReporter));
        for badge in [
            Badge::new(Kind::CLIENT, Rights::NONE, 0x20).unwrap().raw(),
            Badge::new(Kind::CLIENT, DEATH_EQ_AUTHORITY, 0)
                .unwrap()
                .raw(),
            Badge::new(PROCESS_HANDLE, Rights::NONE, 0x20)
                .unwrap()
                .raw(),
            Badge::new(PROCESS_HANDLE, DEBUG_AUTHORITY, 0x20)
                .unwrap()
                .raw(),
        ]
        {
            assert_ne!(
                on(badge, &[target], &[]),
                Ok(ProcmgrOp::CrashReporter),
                "{badge:#x}"
            );
        }
        assert_ne!(on(authority, &[], &[]), Ok(ProcmgrOp::CrashReporter));
        assert_ne!(
            on(authority, &[target, 1], &[]),
            Ok(ProcmgrOp::CrashReporter)
        );
        assert_ne!(on(authority, &[target], &[5]), Ok(ProcmgrOp::CrashReporter));
    }

    // Defect caught: a request of no bytes, or with no name, decoded as one
    // procmgr could read; or the role word read from another place.
    #[test]
    fn a_read_verified_request_decodes_its_words_in_place()
    {
        use procmgr_labels::{
            CREATE_NAME_MAX, READ_VERIFIED, READ_VERIFIED_NAME_WORD, READ_VERIFIED_OWNER_TRUST,
            ReadVerifiedRequest,
        };
        let request = |len: u64, name: &[u8]| {
            let builder = IpcMessage::builder(READ_VERIFIED)
                .word(0, len)
                .word(1, READ_VERIFIED_OWNER_TRUST);
            crate::with_name_block(builder, READ_VERIFIED_NAME_WORD, name, CREATE_NAME_MAX)
                .unwrap()
                .build()
        };
        let msg = request(4096, b"/data/owners/a/trust/index");
        assert_eq!(
            ReadVerifiedRequest::decode(&msg),
            Some(ReadVerifiedRequest {
                len: 4096,
                role: 12,
                name: b"/data/owners/a/trust/index",
            })
        );
        assert_eq!(ReadVerifiedRequest::decode(&request(0, b"/data/x")), None);
        let bare = IpcMessage::builder(READ_VERIFIED)
            .word(0, 64)
            .word(1, 7)
            .build();
        assert_eq!(ReadVerifiedRequest::decode(&bare), None);
    }

    #[test]
    fn a_create_name_block_follows_every_other_create_word()
    {
        use procmgr_labels::{
            CREATE_ARGV_ENV, CREATE_FROM_FILE, CREATE_MEMORY_MAX, CREATE_PROCESS, create_name_word,
        };
        assert_eq!(create_name_word(CREATE_PROCESS), 1);
        assert_eq!(create_name_word(CREATE_FROM_FILE | CREATE_MEMORY_MAX), 2);
        assert_eq!(create_name_word(CREATE_PROCESS | CREATE_ARGV_ENV), 5);
        assert_eq!(
            create_name_word(CREATE_FROM_FILE | CREATE_ARGV_ENV | CREATE_MEMORY_MAX),
            6
        );
    }

    #[test]
    fn a_create_name_round_trips_at_every_length()
    {
        use procmgr_labels::{
            CREATE_ARGV_ENV, CREATE_FROM_FILE, CREATE_MEMORY_MAX, CREATE_NAME_MAX, create_name,
            with_create_name,
        };
        let label = CREATE_FROM_FILE | CREATE_ARGV_ENV | CREATE_MEMORY_MAX;
        let mut name = [0u8; CREATE_NAME_MAX];
        for (i, byte) in name.iter_mut().enumerate()
        {
            *byte = b'a' + (i % 26) as u8;
        }
        for len in [1, 7, 8, 9, 16, 17, CREATE_NAME_MAX]
        {
            let builder = IpcMessage::builder(label).word(0, 4096).word(5, 9);
            let msg = with_create_name(builder, label, &name[..len])
                .unwrap()
                .build();
            assert_eq!(create_name(&msg), Some(&name[..len]), "length {len}");
            // The words before the block are untouched.
            assert_eq!((msg.word(0), msg.word(5)), (4096, 9));
        }
    }

    #[test]
    fn a_create_name_block_that_is_missing_empty_long_or_short_is_refused()
    {
        use procmgr_labels::{
            CREATE_FROM_FILE, CREATE_NAME_MAX, CREATE_PROCESS, create_name, with_create_name,
        };
        let long = [b'x'; CREATE_NAME_MAX + 1];
        let builder = || IpcMessage::builder(CREATE_PROCESS).word(0, 4096);
        assert!(with_create_name(builder(), CREATE_PROCESS, b"").is_none());
        assert!(with_create_name(builder(), CREATE_PROCESS, &long).is_none());
        // No length word delivered.
        assert_eq!(create_name(&builder().build()), None);
        // A zero or over-long length word.
        assert_eq!(create_name(&builder().word(1, 0).build()), None);
        let over = builder()
            .word(1, CREATE_NAME_MAX as u64 + 1)
            .bytes(2, &long);
        assert_eq!(create_name(&over.build()), None);
        // A length the delivered words do not cover.
        let short = IpcMessage::builder(CREATE_FROM_FILE)
            .word(0, 1)
            .word(1, 9)
            .bytes(2, b"/abcdefg");
        assert_eq!(create_name(&short.build()), None);
    }

    #[test]
    fn a_process_list_page_round_trips_names_of_every_length()
    {
        use procmgr_labels::{LIST_PROCESSES_PAGE, pack_list_entry, unpack_list_entry};
        let long = [b'x'; svcmgr_labels::NAME_MAX];
        let names: [&[u8]; 4] = [b"svctest", &long, b"", b"seven77"];
        let mut words = [0u64; MSG_DATA_WORDS_MAX];
        for (i, name) in names.iter().enumerate()
        {
            assert!(pack_list_entry(&mut words, i, 0x100 + i as u64, name));
        }
        words[0] = names.len() as u64;
        for (i, name) in names.iter().enumerate()
        {
            let mut out = [0u8; svcmgr_labels::NAME_MAX];
            let (badge, len) = unpack_list_entry(&words, i, &mut out).unwrap();
            assert_eq!((badge, &out[..len]), (0x100 + i as u64, *name));
        }
        assert!(
            unpack_list_entry(&words, names.len(), &mut [0; svcmgr_labels::NAME_MAX]).is_none()
        );
        // A full page fits the message, and the entry past it does not.
        assert!(pack_list_entry(
            &mut words,
            LIST_PROCESSES_PAGE - 1,
            1,
            b"a"
        ));
        assert!(!pack_list_entry(&mut words, LIST_PROCESSES_PAGE, 1, b"a"));
    }

    #[test]
    fn a_process_list_entry_truncates_a_long_name_and_refuses_a_long_length()
    {
        use procmgr_labels::{pack_list_entry, unpack_list_entry};
        let mut words = [0u64; MSG_DATA_WORDS_MAX];
        let long = [b'n'; svcmgr_labels::NAME_MAX + 9];
        assert!(pack_list_entry(&mut words, 0, 7, &long));
        words[0] = 1;
        let mut out = [0u8; svcmgr_labels::NAME_MAX];
        assert_eq!(
            unpack_list_entry(&words, 0, &mut out),
            Some((7, svcmgr_labels::NAME_MAX))
        );
        words[2] = svcmgr_labels::NAME_MAX as u64 + 1;
        assert!(unpack_list_entry(&words, 0, &mut out).is_none());
    }

    // The defect caught: an entry index whose word offset overflows `usize`,
    // which wrapped to a small offset and wrote or read another entry.
    #[test]
    fn a_process_list_index_whose_offset_overflows_is_refused()
    {
        use procmgr_labels::{LIST_PROCESSES_WORDS_PER_ENTRY, pack_list_entry, unpack_list_entry};
        let index = usize::MAX / LIST_PROCESSES_WORDS_PER_ENTRY + 1;
        let mut words = [0u64; MSG_DATA_WORDS_MAX];
        assert!(!pack_list_entry(&mut words, index, 7, b"a"));
        assert_eq!(words, [0; MSG_DATA_WORDS_MAX]);
        words[0] = u64::MAX;
        let mut out = [0u8; svcmgr_labels::NAME_MAX];
        assert!(unpack_list_entry(&words, index, &mut out).is_none());
    }
}
