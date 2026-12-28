// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/procmgr_errors.rs

//! Error replies from procmgr to a request its request gate admitted
//! (`crate::procmgr_labels::TABLE`); the gate refuses any other with
//! `crate::gate::REQUEST_REFUSED`.

/// Request handled.
pub const SUCCESS: u64 = 0;
/// ELF image validation failed, or the image holds more loadable segments or
/// pages than a create loads (`LOAD_SEGMENTS_MAX` and `IMAGE_PAGES_MAX` of
/// `services/procmgr/process-table/src/image_load.rs`), or two of its
/// segments touch one page, or one is both writable and executable.
pub const INVALID_ELF: u64 = 1;
/// Out of memory during process creation.
pub const OUT_OF_MEMORY: u64 = 2;
/// `START_PROCESS`: configuring the child's main thread
/// (`thread_configure_with_tls`) failed.
pub const THREAD_CONFIGURE_FAILED: u64 = 3;
/// Process handle badge not found in process table.
pub const INVALID_BADGE: u64 = 4;
/// Attempt to start a process that was already started.
pub const ALREADY_STARTED: u64 = 5;
/// `START_PROCESS`: starting the child's main thread (`thread_start`)
/// failed with an error other than `Interrupted`, which procmgr retries.
pub const THREAD_START_FAILED: u64 = 6;
/// Invalid argument to an IPC request.
pub const INVALID_ARGUMENT: u64 = 7;
/// File not found while walking a namespace cap on the spawner side.
/// Reserved for callers that want a structured error before issuing
/// `CREATE_FROM_FILE`.
pub const FILE_NOT_FOUND: u64 = 9;
/// I/O error during `CREATE_FROM_FILE`: the `FS_OPEN` of the supplied
/// file cap failed, or a read through procmgr's open of it did
/// (services/procmgr/docs/ipc-interface.md § Label 13).
pub const IO_ERROR: u64 = 10;
/// `mem_map` or scratch mapping failed during ELF page load.
pub const MAP_FAILED: u64 = 11;
/// Cap rights derivation failed (e.g. `derive_memory_for_prot`)
/// during ELF page load.
pub const INSUFFICIENT_RIGHTS: u64 = 12;
/// The sender may not make the request its badge admits: what procmgr
/// records of it (its signature policy, its recorded identity, its place in
/// the process tree, its tree's marks), or the rights of a handle the
/// request carries, do not reach what it asks for. Each label's section of
/// `services/procmgr/docs/ipc-interface.md` says when.
pub const UNAUTHORIZED: u64 = 13;
/// A create with `procmgr_labels::CREATE_ARGV_ENV` failed because procmgr
/// could not unmap a window it copied the argv and env through, so it may
/// still map pages of the caller's argv/env run. The caller MUST NOT
/// return that run to memmgr (`RELEASE_MEMORY_CAPS`); it stays charged to
/// the caller until it exits. Specified in
/// `services/procmgr/docs/ipc-interface.md` § Label 1: `CREATE_PROCESS`
/// (**argv and env**).
pub const ARGV_ENV_STILL_MAPPED: u64 = 14;
/// `procmgr_labels::ATTACH_PROCESS` or `procmgr_labels::REGISTER_THREAD`
/// refused: the target, or the sender, declared itself undebuggable
/// (`procmgr_labels::DECLARE_NO_DEBUG`).
pub const NOT_ATTACHABLE: u64 = 15;
/// `procmgr_labels::REGISTER_CRASH_SERVICE` refused: a registered crash
/// service still lives, another registration is being made, or procmgr has not
/// yet released what the last service held.
pub const CRASH_SERVICE_PRESENT: u64 = 16;
/// `procmgr_labels::REGISTER_THREAD` refused: the sender's process
/// already holds `procmgr_labels::REGISTERED_THREADS_MAX` registered
/// threads that procmgr could not prune.
pub const THREAD_LIMIT: u64 = 17;
/// A create refused because its object did not verify: it does not parse
/// as a signed object, no record chains to the trust store, or the record
/// that does fails a check, its name, roles (against the creator's
/// signature policy), architecture or body hash among them
/// (docs/signing.md § Signature Policy in procmgr). Nothing was created.
pub const SIGNATURE_REFUSED: u64 = 18;
/// `procmgr_labels::REGISTER_END_QUEUE` refused: the sender registered
/// an end queue before.
pub const END_QUEUE_PRESENT: u64 = 19;
/// `procmgr_labels::SNAPSHOT` or `procmgr_labels::CHECKPOINT` refused: the
/// target's address space is held already, by another capture of it, or the
/// hold was interrupted; nothing was captured, and the sender may ask again.
/// `procmgr_labels::STOP` or `STOP_SELF` refused: a hold procmgr did not take
/// holds the space. `procmgr_labels::START_PROCESS` refused: the process is a
/// member of a stopped job, and the kernel refused the hold it would start
/// under; it is not started. `procmgr_labels::HOLD_FAULTED` refused: another
/// dump, or a hold procmgr did not take, holds the space, or the hold was
/// interrupted. `procmgr_labels::ATTACH_PROCESS` with a debugger's watch
/// refused: a dump holds the process.
pub const SPACE_HELD: u64 = 20;
/// A charge procmgr made for the request on a process's memmgr account (the
/// child's for a create, the sender's for a request on its own account) was
/// refused by the max of that account's budget node or of an ancestor, or a
/// child's `REGISTER_PROCESS` by the depth bound of the budget chain
/// (`memmgr_errors::LIMIT`): the request asks for more than the node the
/// creator chose allows, where `OUT_OF_MEMORY` is the system's own
/// shortage. Also the refusal of a request past one of procmgr's own bounds,
/// which no node's max moves: the observers of a process or a job
/// (`process_table::observers::OBSERVERS_MAX`), the open installs of an
/// installer root and the granted entries of a view
/// (`process_table::view::INSTALLS_OPEN_MAX`, `GRANTED_MAX`), the
/// verified-index handles of a process
/// (`procmgr_labels::INDEX_HANDLES_PER_PROCESS`), its tree creators
/// (`procmgr_labels::TREE_CREATORS_PER_PROCESS`), the trust files of a
/// directory and the roots of an anchor set (the handle's count,
/// `objsig::SET_MAX`), and the regions and runs of a snapshot's layout
/// (`procmgr_snapshot::ENTRIES_MAX`). Nothing the request took is kept.
pub const LIMIT: u64 = 21;
/// `procmgr_labels::CHECKPOINT` refused: the process is at no quiesce point
/// (`procmgr_labels::QUIESCE`), or left it before the capture's hold;
/// nothing was captured.
pub const NOT_QUIESCED: u64 = 22;
/// No restore can be made of the process or object the request names
/// (docs/checkpoint-restore.md § Refusals): `procmgr_labels::QUIESCE` from a
/// process created pinned, phys-class or with a DMA hold; a
/// `procmgr_labels::CHECKPOINT` whose account memmgr does not recognise as
/// its own, so it refused the checkpoint mark; and a
/// `procmgr_labels::CREATE_RESTORE` create whose object carries no
/// checkpoint mark or is not a checkpoint of the verified body. Nothing is
/// created or kept.
pub const NOT_RESTORABLE: u64 = 23;
/// A create refused because the verified binary declares no release this
/// image serves: it carries no release note, one that does not decode, or
/// one declaring a release outside `process_abi::MIN_SERVED_RELEASE` to
/// `process_abi::RELEASE` (docs/ipc-design.md § Interface Versions).
/// Nothing was created.
pub const RELEASE_NOT_SERVED: u64 = 24;
/// `procmgr_labels::READ_APP_FILE` or `procmgr_labels::CREATE_FROM_APP`
/// refused: the seal under the app's directory is not the one the seal hash
/// the request gives names, so the directory holds another version of the
/// app than the one the caller named. Nothing was read or created.
pub const SEAL_MISMATCH: u64 = 25;
/// `procmgr_labels::READ_APP_FILE` or `procmgr_labels::CREATE_FROM_APP`
/// refused: a file the verified seal names is missing from the app's directory, or
/// differs from its line in length or SHA-512, or a sub-listing the seal's
/// root references differs from its reference (docs/signing.md § Seals and
/// Sets). Nothing was read or created.
pub const FILE_MISMATCH: u64 = 26;
/// `procmgr_labels::READ_APP_FILE` or `procmgr_labels::CREATE_FROM_APP`
/// refused: the verified seal lists no line of the path the request names,
/// or no entry of the entry name it names, or the program path of a
/// `procmgr_labels::CREATE_APP_OWN_PROGRAM` request is no program line of
/// the seal.
pub const NOT_IN_SEAL: u64 = 27;
/// `procmgr_labels::CREATE_FROM_APP` refused: the request's
/// `procmgr_labels::CREATE_APP_INTERPRETER` flag disagrees with the entry;
/// or the interpreter's seal does not verify in the app role under the root
/// pin and identifier the interpreted entry names, or its entry of the name
/// the entry gives is missing or not marked `interpreter` (docs/signing.md
/// § Seals and Sets). Nothing was created.
pub const INTERPRETER_REFUSED: u64 = 28;
/// `procmgr_labels::CREATE_FROM_FILE`, `procmgr_labels::READ_VERIFIED`,
/// `procmgr_labels::CREATE_UNSEALED`,
/// `procmgr_labels::READ_APP_FILE`, `procmgr_labels::CREATE_FROM_APP`,
/// `procmgr_labels::SNAPSHOT`, `procmgr_labels::CHECKPOINT`,
/// `procmgr_labels::OPEN_INDEX`, `procmgr_labels::READ_MEMBER` or
/// `procmgr_labels::TRUST_EXTEND` refused by procmgr's bound on the requests
/// that wait on servers their senders chose: the sender has such a request in
/// flight already, the bound's total is in flight, or, for a sender other than
/// the fatal services, another process of its tree has one in flight, the
/// places such senders share are taken, or the free ones are no more than the
/// trees queued before its own. Nothing was done; the reply carries back every
/// capability the request delivered, in the order it carried them, and no data
/// word, and the sender may send the request again with them
/// (`crate::procmgr_busy`).
pub const BUSY: u64 = 29;
/// `procmgr_labels::START_PROCESS`, or a launcher's start, of a process
/// `procmgr_labels::CREATE_FROM_APP` or `procmgr_labels::CREATE_UNSEALED`
/// made whose view no view installer has
/// committed (`procmgr_labels::INSTALL_VIEW`). Nothing was started; the
/// start may be sent again once the view is committed.
pub const VIEW_PENDING: u64 = 30;
/// `procmgr_labels::INSTALL_VIEW`: a round of an install already committed;
/// or `procmgr_labels::CONFIGURE_TREE`: a round of a tree configuration
/// already committed. A child's view is installed once and a tree configured
/// once; nothing changed.
pub const COMMITTED: u64 = 31;
/// `procmgr_labels::OPEN_INDEX` or `procmgr_labels::READ_MEMBER` refused:
/// the root that verified the statement index, or the member file, is none
/// of the roots the handle admits (image policy's `machine-config = admit`).
/// Nothing was read or opened.
pub const NOT_ADMITTED: u64 = 32;
/// `procmgr_labels::READ_MEMBER` refused: the verified statement index
/// holds no line of the name the request gives. Nothing was read.
pub const NOT_IN_INDEX: u64 = 33;
/// `procmgr_labels::TRUST_EXTEND` refused: a trust file of a directory it
/// names is no root of the app role (its usage holds another role, or its
/// flags or label break their rules), or its root has a boot-store root's key
/// id under another key (docs/signing.md § Anchor Sets). No set was built.
pub const TRUST_REFUSED: u64 = 34;
/// `procmgr_labels::START_PROCESS`, or a launcher's start, of a process
/// created on a session creator or a tree creator before its
/// `procmgr_labels::CONFIGURE_TREE` committed a log source
/// (`procmgr_labels::TREE_LOG_SOURCE`): procmgr gives no such process a
/// `log_send_cap` by default, so none of its lines takes an origin its
/// creator did not state. Nothing was started.
pub const LOG_SOURCE_UNSET: u64 = 35;
