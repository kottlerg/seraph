// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/src/trust.rs

//! A machine statement's verified-index handles, the anchor sets of process
//! trees and their tree creators (services/procmgr/docs/ipc-interface.md
//! § Label 54: `OPEN_INDEX` to § Label 58: `RELEASE_TREE_CREATOR` and
//! § Label 60: `READ_INDEX`;
//! docs/signing.md § Scopes). The records are the process table's
//! (`process_table::trust_sets`); this module reads, verifies, maps and
//! returns the frames behind them.
//!
//! A handle's index stays mapped in procmgr, in frames on its opener's
//! account, until the handle closes. Every read of it is made under the table
//! lock, which copies out what the read needs (a line's digest, the pins, a
//! cap on the directory), so a close, which takes the record under that lock
//! and unmaps the run after it, never unmaps a run a reader is on.
//!
//! A set's roots stay mapped in procmgr, in frames charged to the budget node
//! of the handle its `TRUST_EXTEND` gave, until the last process recorded
//! with it and its tree creator have ended. A reader takes a hold of the set
//! for its read ([`SetHold`]), so the run outlives every reader.
//!
//! Every read of a statement's file is one of a server the sender chose: each
//! call is bounded by the request's deadline, and the request is admitted
//! under procmgr's bound on such requests (`crate::client_wait`).

use crate::app_read::AppRead;
use crate::client_wait::ClientWait;
use crate::process::CapGuard;
use crate::{ProcmgrCtx, image, release_caps};
use ipc::badge::{Badge, Kind, Rights};
use ipc::serve::Reply;
use ipc::{IpcMessage, memmgr_errors, memmgr_labels, procmgr_errors, procmgr_labels};
use objsig::store::ANCHOR_LEN;
use objsig::{AnchorSet, Role, RoleSet};
use process_table::app_read::{APP_REQUEST_DEADLINE_MS, Deadline};
use process_table::trust_sets::{
    HeldRun, INDEX_ROOTS_MAX, IndexHold, IndexRecord, STATEMENT_PATH_MAX, TrustRefusal,
    admitted_roots, install_path, takes_trust_file, trust_refusal,
};
use std::os::seraph::{ReservedRange, reserve_pages, unreserve_pages};
use std::sync::{Mutex, PoisonError};

/// Bytes per page.
const PAGE_SIZE: u64 = 4096;

/// The roles a statement's files verify in.
const STATEMENT_ROLES: RoleSet = RoleSet::of(&[Role::MachineConfiguration]);

/// The reservations of the runs procmgr keeps mapped for the records, by
/// their start: a reservation cannot be rebuilt from its address, so each is
/// kept here from its mapping to its release ([`unmap`]).
static KEPT: Mutex<Vec<ReservedRange>> = Mutex::new(Vec::new());

/// Keep `run`'s reservation until its release, and describe the run.
///
/// # Errors
/// The run, still the caller's, when the heap cannot hold its reservation.
fn keep(run: image::KeptRun) -> Result<HeldRun, image::KeptRun>
{
    let mut kept = KEPT.lock().unwrap_or_else(PoisonError::into_inner);
    if kept.try_reserve(1).is_err()
    {
        return Err(run);
    }
    let held = HeldRun {
        va: run.range.va_start(),
        pages: run.pages,
        len: run.len,
        cap: run.cap,
        region: run.region,
    };
    kept.push(run.range);
    drop(kept);
    Ok(held)
}

/// Unmap the kept run that starts at `va`, `pages` pages, and free its
/// reservation. A run that will not unmap leaves its span reserved, so no
/// later reservation lands on a mapped page.
fn unmap(va: u64, pages: u64)
{
    let range = {
        let mut kept = KEPT.lock().unwrap_or_else(PoisonError::into_inner);
        kept.iter()
            .position(|range| range.va_start() == va)
            .map(|at| kept.swap_remove(at))
    };
    let Some(range) = range
    else
    {
        return;
    };
    let aspace = std::os::seraph::startup_info().self_aspace;
    // SAFETY: the span is a kept run's own reservation, whose record has
    // been taken out of the table: no reader is on it (module doc).
    if unsafe { syscall::mem_unmap(aspace, va, pages) }.is_ok()
    {
        unreserve_pages(range);
    }
}

/// Unmap a kept run, delete procmgr's cap on it and return it to the account
/// `account` names (`RELEASE_MEMORY_CAPS`).
fn release_run(run: &HeldRun, account: u64, ipc_buf: *mut u64)
{
    unmap(run.va, run.pages);
    let _ = syscall::cap_delete(run.cap);
    if account == 0
    {
        return;
    }
    let msg = IpcMessage::builder(memmgr_labels::RELEASE_MEMORY_CAPS)
        .word(0, 1)
        .word(1, run.region)
        .build();
    // SAFETY: ipc_buf is the calling worker's registered IPC buffer.
    let _ = unsafe { ipc::ipc_call(account, &msg, ipc_buf) };
}

/// Release a kept run that never reached a record: as [`release_run`].
fn release_kept(run: image::KeptRun, account: u64, ipc_buf: *mut u64)
{
    let aspace = std::os::seraph::startup_info().self_aspace;
    let va = run.range.va_start();
    // SAFETY: the span is the run's own reservation, which no slice borrows.
    if unsafe { syscall::mem_unmap(aspace, va, run.pages) }.is_ok()
    {
        unreserve_pages(run.range);
    }
    let held = HeldRun {
        va: 0,
        pages: 0,
        len: 0,
        cap: run.cap,
        region: run.region,
    };
    release_run(&held, account, ipc_buf);
}

/// Release what a closed handle held: its index's run, back to its opener's
/// account, procmgr's copy of that account's SEND, and its directory.
pub fn release_index(held: &IndexHold, ipc_buf: *mut u64)
{
    release_run(&held.run, held.account, ipc_buf);
    let _ = syscall::cap_delete(held.account);
    let _ = syscall::cap_delete(held.directory);
}

/// Close the handle `id` and release what it held; nothing when its opener's
/// end closed it already. Called with no lock held. Whether it was open.
fn close_index(ctx: &ProcmgrCtx, id: u64, ipc_buf: *mut u64) -> bool
{
    let closed = ctx.tables.lock().table.trust_mut().close_index(id);
    if let Some(record) = &closed
    {
        release_index(&record.hold(), ipc_buf);
    }
    closed.is_some()
}

/// Return the runs of the sets whose last holder ended to memmgr, on
/// procmgr's own account (`memmgr_ep`), which released their charge to the
/// node they were charged to.
pub fn release_sets(runs: &[HeldRun], memmgr_ep: u64, ipc_buf: *mut u64)
{
    for run in runs
    {
        release_run(run, memmgr_ep, ipc_buf);
    }
}

/// Take the runs of the sets the table freed and return them. Called with no
/// lock held.
fn release_freed(ctx: &ProcmgrCtx, ipc_buf: *mut u64)
{
    let freed = ctx.tables.lock().table.trust_mut().take_freed();
    release_sets(&freed, ctx.memmgr_ep, ipc_buf);
}

/// A SEND on procmgr's endpoint of `kind`, `rights` and the record id
/// `id`, with `cap_rights`.
fn mint(ctx: &ProcmgrCtx, kind: Kind, rights: Rights, id: u64, cap_rights: u64)
-> Result<u64, u64>
{
    let badge = Badge::new(kind, rights, id).ok_or(procmgr_errors::OUT_OF_MEMORY)?;
    syscall::cap_derive_badge(ctx.self_endpoint, cap_rights, badge.raw())
        .map_err(|_| procmgr_errors::OUT_OF_MEMORY)
}

/// The record id of the open verified-index handle `cap` names, checked
/// before the request that carries it is admitted
/// (services/procmgr/docs/ipc-interface.md § Requests that wait on a sender's
/// server, **Admission**), so a request on a bad or closed handle gets its
/// own refusal and never `BUSY`. A handle closed after the check is refused
/// `INVALID_BADGE` when the request reads its record.
///
/// # Errors
/// `INVALID_ARGUMENT` for a cap that is no handle on procmgr's endpoint;
/// then the table's checks (`TrustSets::open_handle`): `INVALID_BADGE` for
/// a handle of another kind or a closed one.
fn open_index_id(ctx: &ProcmgrCtx, cap: u64) -> Result<u64, u64>
{
    let badge =
        crate::view_install::handle_badge(ctx, cap).ok_or(procmgr_errors::INVALID_ARGUMENT)?;
    ctx.tables.lock().table.trust().open_handle(badge)
}

/// The parsed statement index a handle's run holds: its object's body.
fn statement_of(record: &IndexRecord) -> Option<objsig::Statement<'_>>
{
    // SAFETY: a live record's run is mapped, `len` bytes of it hold the
    // index object, and the record is borrowed from the table under its lock,
    // so no close unmaps the run before the borrow ends (module doc).
    let object = unsafe { core::slice::from_raw_parts(record.run.va as *const u8, record.run.len) };
    let body = objsig::split(object).ok()?.body();
    objsig::Statement::parse(body).ok()
}

/// One line of a statement's index, copied out of its handle's run under
/// the table lock.
#[derive(Clone, Copy)]
struct Line
{
    name: [u8; procmgr_labels::READ_MEMBER_NAME_MAX],
    len: usize,
    digest: [u8; 64],
}

impl Line
{
    /// The copy of `entry`; `None` for a name past
    /// `procmgr_labels::READ_MEMBER_NAME_MAX`, which no member read names.
    fn of(entry: &objsig::index::Entry<'_>) -> Option<Self>
    {
        let mut name = [0u8; procmgr_labels::READ_MEMBER_NAME_MAX];
        name.get_mut(..entry.name.len())?
            .copy_from_slice(entry.name);
        Some(Self {
            name,
            len: entry.name.len(),
            digest: entry.digest,
        })
    }

    fn name(&self) -> &[u8]
    {
        self.name.get(..self.len).unwrap_or_default()
    }
}

/// One member of a statement a read names, copied out of its handle's
/// record under the table lock.
struct Member
{
    /// A cap on the statement's directory, which the guard deletes.
    directory: CapGuard,
    /// The SHA-512 of the member's body, from its index line.
    digest: [u8; 64],
    /// The roots the handle admits.
    pins: [[u8; 64]; INDEX_ROOTS_MAX],
    pin_count: usize,
}

impl Member
{
    fn admits(&self, pin: &[u8; 64]) -> bool
    {
        self.pins
            .get(..self.pin_count)
            .is_some_and(|pins| pins.contains(pin))
    }
}

/// The lines of the handle `id`'s index `select` picks, each with a cap
/// on the statement's directory, copied out under the table lock, and the
/// handle's count of machine trust files.
///
/// # Errors
/// `INVALID_BADGE` for a closed handle; `SIGNATURE_REFUSED` for an index
/// that no longer parses, which a verified one always does;
/// `OUT_OF_MEMORY` when a cap cannot be derived or the heap cannot hold the
/// list; `select`'s code.
fn members(
    ctx: &ProcmgrCtx,
    id: u64,
    mut select: impl FnMut(&objsig::Statement<'_>, &IndexRecord) -> Result<Vec<Line>, u64>,
) -> Result<(Vec<(Line, Member)>, u64), u64>
{
    let tables = ctx.tables.lock();
    let record = tables
        .table
        .trust()
        .index(id)
        .ok_or(procmgr_errors::INVALID_BADGE)?;
    let statement = statement_of(record).ok_or(procmgr_errors::SIGNATURE_REFUSED)?;
    let picked = select(&statement, record)?;
    let mut out = Vec::new();
    out.try_reserve_exact(picked.len())
        .map_err(|_| procmgr_errors::OUT_OF_MEMORY)?;
    for line in picked
    {
        let directory = syscall::cap_derive(record.directory, syscall::RIGHTS_ALL)
            .map_err(|_| procmgr_errors::OUT_OF_MEMORY)?;
        out.push((
            line,
            Member {
                directory: CapGuard::new(directory),
                digest: line.digest,
                pins: record.pins,
                pin_count: record.pin_count,
            },
        ));
    }
    let machine_count = record.machine_count;
    drop(tables);
    Ok((out, machine_count))
}

/// Read the member `name` of the statement `member` names once into one
/// run of frames on `account`, and verify it: in the machine-configuration
/// role under its install path, a root among the handle's pins, its body's
/// SHA-512 the index line's.
///
/// # Errors
/// `INVALID_ARGUMENT` for a name past the bound or a file of no bytes or
/// past `procmgr_labels::READ_VERIFIED_IMAGE_MAX`; `SIGNATURE_REFUSED` when
/// it does not verify; `NOT_ADMITTED` when its root is none of the pins;
/// `FILE_MISMATCH` when its body is not the line's; the read's codes.
fn read_member(
    ctx: &ProcmgrCtx,
    member: &Member,
    name: &[u8],
    account: image::Account,
    ipc_buf: *mut u64,
    deadline: Deadline,
) -> Result<(image::ImageBuffer, u64, [u8; 64]), u64>
{
    let mut path = [0u8; STATEMENT_PATH_MAX];
    let path = install_path(name, &mut path).ok_or(procmgr_errors::INVALID_ARGUMENT)?;
    let read = AppRead {
        ctx,
        directory: member.directory.cap(),
        account,
        ipc_buf,
        deadline,
        scope: None,
    };
    let buffer = read.read_sized(
        name,
        procmgr_labels::READ_VERIFIED_IMAGE_MAX,
        image::Shape::Contiguous,
    )?;
    let (body_len, pin) = {
        let verified = image::verify(ctx, buffer.bytes(), path, STATEMENT_ROLES)
            .map_err(|_| procmgr_errors::SIGNATURE_REFUSED)?;
        let pin = objsig::enrol::pin(verified.anchor.key);
        if !member.admits(&pin)
        {
            return Err(procmgr_errors::NOT_ADMITTED);
        }
        if verified.attrs.body_hash != member.digest
        {
            return Err(procmgr_errors::FILE_MISMATCH);
        }
        (verified.body.len() as u64, pin)
    };
    Ok((buffer, body_len, pin))
}

/// Handle `OPEN_INDEX` (wire layout: [`procmgr_labels::OPEN_INDEX`]), once
/// procmgr's request gate admitted it on the sender's own cap: one cap, the
/// statement's directory, which the handle keeps on success and which is
/// deleted on every other path but a `BUSY` refusal, which carries every cap
/// back ([`ClientWait::admit`]).
fn handle_open_index(req: &IpcMessage, ipc_buf: *mut u64, ctx: &ProcmgrCtx, reply: &mut Reply)
{
    let caps = req.caps();
    let Some(request) = procmgr_labels::OpenIndexRequest::decode(req)
    else
    {
        release_caps(caps);
        reply.set_status(procmgr_errors::INVALID_ARGUMENT);
        return;
    };
    let opener = req.badge;
    let held = ctx.tables.lock().table.trust().handles_of(opener);
    if held >= procmgr_labels::INDEX_HANDLES_PER_PROCESS
    {
        release_caps(caps);
        reply.set_status(procmgr_errors::LIMIT);
        return;
    }
    let (memmgr, reserve) = match crate::sender_account(opener, ctx, |_| true)
    {
        Ok(account) => account,
        Err(code) =>
        {
            release_caps(caps);
            reply.set_status(code);
            return;
        }
    };
    let Some(wait) = ClientWait::admit(req, ctx, ipc_buf, reply)
    else
    {
        return;
    };
    let directory = CapGuard::new(caps.first().copied().unwrap_or(0));
    release_caps(caps.get(1..).unwrap_or(&[]));
    let read = AppRead {
        ctx,
        directory: directory.cap(),
        account: image::Account {
            memmgr: memmgr.cap(),
            reserve,
        },
        ipc_buf,
        deadline: Deadline::after(crate::now_ns(), APP_REQUEST_DEADLINE_MS),
        scope: None,
    };
    let (pins, pin_count) = admitted_roots(&request, &ctx.trust_store);
    let verified = verify_index(ctx, &read, pins.get(..pin_count).unwrap_or_default());
    drop(wait);
    let (run, answer, digest) = match verified
    {
        Ok(verified) => verified,
        Err(code) =>
        {
            reply.set_status(code);
            return;
        }
    };
    let record = IndexRecord {
        opener,
        run,
        directory: directory.disarm(),
        account: memmgr.disarm(),
        pins,
        pin_count,
        machine_count: request.machine_count,
        owner_count: request.owner_count,
        sequence: answer.sequence,
        verifier: answer.pin,
        digest,
    };
    record_index(ctx, &record, &answer, ipc_buf, reply);
}

/// Record the verified index `record` as a handle of its opener's, and
/// answer `answer` with the handle minted on it. A refusal releases the
/// record's run and caps; so does a reply that cannot deliver the handle,
/// whose record no one could then close before its opener's end.
fn record_index(
    ctx: &ProcmgrCtx,
    record: &IndexRecord,
    answer: &procmgr_labels::OpenIndexReply,
    ipc_buf: *mut u64,
    reply: &mut Reply,
)
{
    let opener = record.opener;
    let inserted = {
        let mut tables = ctx.tables.lock();
        if tables.table.find_by_badge(opener).is_none()
        {
            // The opener ended meanwhile: its end settled its handles, and
            // no later one would close this one.
            Err(procmgr_errors::INVALID_BADGE)
        }
        else
        {
            tables
                .table
                .trust_mut()
                .open_index(*record)
                .map_err(|refusal| match refusal
                {
                    TrustRefusal::HandleLimit => procmgr_errors::LIMIT,
                    TrustRefusal::NotFound | TrustRefusal::OutOfMemory =>
                    {
                        procmgr_errors::OUT_OF_MEMORY
                    }
                })
        }
    };
    let id = match inserted
    {
        Ok(id) => id,
        Err(code) =>
        {
            release_index(&record.hold(), ipc_buf);
            reply.set_status(code);
            return;
        }
    };
    match mint(
        ctx,
        procmgr_labels::VERIFIED_INDEX,
        Rights::NONE,
        id,
        syscall::RIGHTS_EP_SEND,
    )
    {
        Ok(handle) =>
        {
            let answer = IpcMessage::builder(procmgr_errors::SUCCESS)
                .words(0, &answer.words())
                .cap(handle)
                .build();
            if !crate::reply_now(reply, &answer, ctx.self_endpoint, ipc_buf)
            {
                let _ = syscall::cap_delete(handle);
                close_index(ctx, id, ipc_buf);
            }
        }
        Err(code) =>
        {
            close_index(ctx, id, ipc_buf);
            reply.set_status(code);
        }
    }
}

/// Read the directory's `index` once on the opener's account, verify it in
/// the machine-configuration role under its install path, a root among
/// `admitted`, the request's admitted roots by pin ([`admitted_roots`]), and
/// parse it as a statement index; keep its run mapped.
///
/// # Errors
/// `INVALID_ARGUMENT` for an index of no bytes or past
/// `procmgr_labels::STATEMENT_INDEX_MAX`; `SIGNATURE_REFUSED` when it does
/// not verify or parse; `NOT_ADMITTED` when its root is none of `admitted`;
/// `OUT_OF_MEMORY` when the run cannot be kept; the read's codes.
fn verify_index(
    ctx: &ProcmgrCtx,
    read: &AppRead<'_>,
    admitted: &[[u8; 64]],
) -> Result<(HeldRun, procmgr_labels::OpenIndexReply, [u8; 64]), u64>
{
    let mut path = [0u8; STATEMENT_PATH_MAX];
    let path =
        install_path(objsig::INDEX_NAME, &mut path).ok_or(procmgr_errors::INVALID_ARGUMENT)?;
    let buffer = read.read_sized(
        objsig::INDEX_NAME,
        procmgr_labels::STATEMENT_INDEX_MAX,
        image::Shape::Contiguous,
    )?;
    let (answer, digest) = {
        let verified = image::verify(ctx, buffer.bytes(), path, STATEMENT_ROLES)
            .map_err(|_| procmgr_errors::SIGNATURE_REFUSED)?;
        let pin = objsig::enrol::pin(verified.anchor.key);
        if !admitted.contains(&pin)
        {
            return Err(procmgr_errors::NOT_ADMITTED);
        }
        let statement = objsig::Statement::parse(verified.body)
            .map_err(|_| procmgr_errors::SIGNATURE_REFUSED)?;
        let answer = procmgr_labels::OpenIndexReply {
            sequence: statement.sequence,
            pin,
        };
        (answer, verified.attrs.body_hash)
    };
    let kept = buffer.keep()?;
    match keep(kept)
    {
        Ok(run) => Ok((run, answer, digest)),
        Err(kept) =>
        {
            release_kept(kept, read.account.memmgr, read.ipc_buf);
            Err(procmgr_errors::OUT_OF_MEMORY)
        }
    }
}

/// Handle `READ_MEMBER` (wire layout: [`procmgr_labels::READ_MEMBER`]),
/// once procmgr's request gate admitted it on the sender's own cap: one cap,
/// the handle, deleted on every path but a `BUSY` refusal.
fn handle_read_member(req: &IpcMessage, ipc_buf: *mut u64, ctx: &ProcmgrCtx, reply: &mut Reply)
{
    let caps = req.caps();
    let request = procmgr_labels::ReadMemberRequest::decode(req)
        .filter(|request| objsig::name_is_relative_path(request.name));
    let Some(request) = request
    else
    {
        release_caps(caps);
        reply.set_status(procmgr_errors::INVALID_ARGUMENT);
        return;
    };
    let id = match open_index_id(ctx, caps.first().copied().unwrap_or(0))
    {
        Ok(id) => id,
        Err(code) =>
        {
            release_caps(caps);
            reply.set_status(code);
            return;
        }
    };
    let (memmgr, reserve) = match crate::sender_account(req.badge, ctx, |_| true)
    {
        Ok(account) => account,
        Err(code) =>
        {
            release_caps(caps);
            reply.set_status(code);
            return;
        }
    };
    let Some(wait) = ClientWait::admit(req, ctx, ipc_buf, reply)
    else
    {
        return;
    };
    let handle = CapGuard::new(caps.first().copied().unwrap_or(0));
    release_caps(caps.get(1..).unwrap_or(&[]));
    let account = image::Account {
        memmgr: memmgr.cap(),
        reserve,
    };
    let deadline = Deadline::after(crate::now_ns(), APP_REQUEST_DEADLINE_MS);
    let result = members(ctx, id, |statement, _| {
        let line = statement
            .index
            .find(request.name)
            .and_then(|entry| Line::of(&entry))
            .ok_or(procmgr_errors::NOT_IN_INDEX)?;
        let mut one = Vec::new();
        one.try_reserve_exact(1)
            .map_err(|_| procmgr_errors::OUT_OF_MEMORY)?;
        one.push(line);
        Ok(one)
    })
    .and_then(|(mut found, _)| {
        let (line, member) = found.pop().ok_or(procmgr_errors::NOT_IN_INDEX)?;
        let (buffer, body_len, pin) =
            read_member(ctx, &member, request.name, account, ipc_buf, deadline)?;
        let run = buffer.into_read_only()?;
        Ok((body_len, line.digest, pin, run))
    });
    drop(wait);
    drop(handle);
    match result
    {
        Ok((body_len, digest, pin, run)) =>
        {
            let answer = procmgr_labels::ReadVerifiedReply {
                body_len,
                region: run.region,
                pages: run.pages,
                digest,
                pin,
            };
            crate::reply_verified_run(&answer, &run, memmgr.cap(), ctx, ipc_buf, reply);
        }
        Err(code) => reply.set_status(code),
    }
}

/// The body of the index the handle `id` holds, copied into `out` when
/// `out` is its length, under the table lock; the body's length, its
/// SHA-512 and the pin of the root that verified it.
///
/// # Errors
/// `INVALID_BADGE` for a closed handle; `SIGNATURE_REFUSED` for an index
/// that no longer splits, which a verified one always does.
fn index_body(
    ctx: &ProcmgrCtx,
    id: u64,
    out: Option<&mut [u8]>,
) -> Result<(usize, [u8; 64], [u8; 64]), u64>
{
    let tables = ctx.tables.lock();
    let record = tables
        .table
        .trust()
        .index(id)
        .ok_or(procmgr_errors::INVALID_BADGE)?;
    // SAFETY: as in [`statement_of`]: the record's run is mapped and holds the
    // object, and the borrow of the table under its lock keeps any close from
    // unmapping it before the copy ends.
    let object = unsafe { core::slice::from_raw_parts(record.run.va as *const u8, record.run.len) };
    let body = objsig::split(object)
        .map_err(|_| procmgr_errors::SIGNATURE_REFUSED)?
        .body();
    if let Some(out) = out
        && out.len() == body.len()
    {
        out.copy_from_slice(body);
    }
    let read = (body.len(), record.digest, record.verifier);
    drop(tables);
    Ok(read)
}

/// Handle `READ_INDEX` (wire layout: [`procmgr_labels::READ_INDEX`]), once
/// procmgr's request gate admitted it on the sender's own cap: one cap, the
/// handle, deleted on every path. The body of the handle's index, verified at
/// its open and kept mapped since, is copied into one run on the sender's
/// account and handed over read-only as `READ_MEMBER`'s file is; the index
/// is at most `procmgr_labels::STATEMENT_INDEX_MAX` bytes, as its open
/// read it.
fn handle_read_index(req: &IpcMessage, ipc_buf: *mut u64, ctx: &ProcmgrCtx, reply: &mut Reply)
{
    let caps = req.caps();
    let id = open_index_id(ctx, caps.first().copied().unwrap_or(0));
    release_caps(caps);
    let id = match id
    {
        Ok(id) => id,
        Err(code) =>
        {
            reply.set_status(code);
            return;
        }
    };
    let (memmgr, _) = match crate::sender_account(req.badge, ctx, |_| true)
    {
        Ok(account) => account,
        Err(code) =>
        {
            reply.set_status(code);
            return;
        }
    };
    let result = index_body(ctx, id, None).and_then(|(len, _, _)| {
        // The frames are asked for with no lock held; the copy is made under
        // it, from the same record, whose body a close may have taken
        // meanwhile.
        let bytes = u64::try_from(len).map_err(|_| procmgr_errors::OUT_OF_MEMORY)?;
        let mut buffer =
            image::ImageBuffer::for_copy(ctx.self_aspace, memmgr.cap(), bytes, ipc_buf)?;
        let (copied, digest, pin) = index_body(ctx, id, Some(buffer.bytes_mut()))?;
        if copied != len
        {
            return Err(procmgr_errors::INVALID_BADGE);
        }
        let run = buffer.into_read_only()?;
        Ok((bytes, digest, pin, run))
    });
    match result
    {
        Ok((body_len, digest, pin, run)) =>
        {
            let answer = procmgr_labels::ReadVerifiedReply {
                body_len,
                region: run.region,
                pages: run.pages,
                digest,
                pin,
            };
            crate::reply_verified_run(&answer, &run, memmgr.cap(), ctx, ipc_buf, reply);
        }
        Err(code) => reply.set_status(code),
    }
}

/// Handle `CLOSE_INDEX` (wire layout: [`procmgr_labels::CLOSE_INDEX`]) on
/// the handle `id`, the record id its badge names
/// (`process_table::request_badge`).
fn handle_close_index(id: u64, ipc_buf: *mut u64, ctx: &ProcmgrCtx, reply: &mut Reply)
{
    let code = if close_index(ctx, id, ipc_buf)
    {
        procmgr_errors::SUCCESS
    }
    else
    {
        procmgr_errors::INVALID_BADGE
    };
    reply.set_status(code);
}

/// Handle `TRUST_EXTEND` (wire layout: [`procmgr_labels::TRUST_EXTEND`]),
/// once procmgr's request gate admitted it on a session creator carrying
/// `SESSION_RIGHT_TRUST_EXTEND`, `sender` the badge as received and
/// `req.badge` its holder: two caps, the handle, deleted on every path but
/// a `BUSY` refusal, and the charge-only node handle, which goes to memmgr
/// with the set's grant or is deleted.
fn handle_trust_extend(
    req: &IpcMessage,
    sender: u64,
    ipc_buf: *mut u64,
    ctx: &ProcmgrCtx,
    reply: &mut Reply,
)
{
    let caps = req.caps();
    if procmgr_labels::trust_dirs(req).is_none()
    {
        release_caps(caps);
        reply.set_status(procmgr_errors::INVALID_ARGUMENT);
        return;
    }
    let id = match open_index_id(ctx, caps.first().copied().unwrap_or(0))
    {
        Ok(id) => id,
        Err(code) =>
        {
            release_caps(caps);
            reply.set_status(code);
            return;
        }
    };
    let minter = req.badge;
    let (memmgr, reserve) = match crate::sender_account(minter, ctx, |_| true)
    {
        Ok(account) => account,
        Err(code) =>
        {
            release_caps(caps);
            reply.set_status(code);
            return;
        }
    };
    let Some(wait) = ClientWait::admit(req, ctx, ipc_buf, reply)
    else
    {
        return;
    };
    let handle = CapGuard::new(caps.first().copied().unwrap_or(0));
    let node = CapGuard::new(caps.get(1).copied().unwrap_or(0));
    release_caps(caps.get(2..).unwrap_or(&[]));
    let account = image::Account {
        memmgr: memmgr.cap(),
        reserve,
    };
    let roots = set_roots(ctx, id, account, ipc_buf);
    drop(wait);
    drop(handle);
    let roots = match roots
    {
        Ok(roots) => roots,
        Err(code) =>
        {
            reply.set_status(code);
            return;
        }
    };
    let roots = roots.as_chunks::<ANCHOR_LEN>().0;
    let run = if roots.is_empty()
    {
        drop(node);
        None
    }
    else
    {
        match grant_set(ctx, node.disarm(), roots, ipc_buf)
        {
            Ok(run) => Some(run),
            Err(code) =>
            {
                reply.set_status(code);
                return;
            }
        }
    };
    // The tree creator's rights: the session creator's less TRUST_EXTEND,
    // so it never mints or widens a set.
    let rights = Rights::from_raw(
        Badge::from_raw(sender).rights().raw() & procmgr_labels::TREE_CREATOR_RIGHTS.raw(),
    )
    .unwrap_or(Rights::NONE);
    record_set(ctx, run, roots.len(), (minter, rights), ipc_buf, reply);
}

/// Record the set of `roots` roots kept in `run` for `minter`, and answer
/// with a tree creator of `rights` minted on it. A refusal returns the run; so
/// does a reply that cannot deliver the tree creator, which no one could then
/// release before the minter's end.
fn record_set(
    ctx: &ProcmgrCtx,
    run: Option<HeldRun>,
    roots: usize,
    (minter, rights): (u64, Rights),
    ipc_buf: *mut u64,
    reply: &mut Reply,
)
{
    let added = {
        let mut tables = ctx.tables.lock();
        if tables.table.find_by_badge(minter).is_none()
        {
            Err(procmgr_errors::INVALID_BADGE)
        }
        else
        {
            tables
                .table
                .trust_mut()
                .add_set(run, roots, minter, rights)
                .map_err(|_| procmgr_errors::OUT_OF_MEMORY)
        }
    };
    let id = match added
    {
        Ok(id) => id,
        Err(code) =>
        {
            if let Some(run) = run
            {
                release_run(&run, ctx.memmgr_ep, ipc_buf);
            }
            reply.set_status(code);
            return;
        }
    };
    match mint(
        ctx,
        procmgr_labels::TREE_CREATOR,
        rights,
        id,
        syscall::RIGHTS_EP_SEND_GRANT,
    )
    {
        Ok(creator) =>
        {
            let answer = IpcMessage::builder(procmgr_errors::SUCCESS)
                .word(0, roots as u64)
                .cap(creator)
                .build();
            if !crate::reply_now(reply, &answer, ctx.self_endpoint, ipc_buf)
            {
                let _ = syscall::cap_delete(creator);
                end_creator(ctx, id, ipc_buf);
            }
        }
        Err(code) =>
        {
            end_creator(ctx, id, ipc_buf);
            reply.set_status(code);
        }
    }
}

/// End the tree creator `id` and return the run of a set it was the last
/// holder of; nothing when its minter's end ended it already. Called with no
/// lock held.
fn end_creator(ctx: &ProcmgrCtx, id: u64, ipc_buf: *mut u64)
{
    let _ = ctx.tables.lock().table.trust_mut().release_creator(id);
    release_freed(ctx, ipc_buf);
}

/// The roots of the set the handle `id`'s machine trust directory gives:
/// each trust file `trust/<name>` its index names
/// (`process_table::trust_sets::takes_trust_file`), read on `account` and
/// verified as [`read_member`] does, its root taken
/// (`objsig::parse_trust_file`), sorted by key id and checked as one set
/// (`objsig::AnchorSet::parse`) against the handle's count, objsig's
/// refusals answered as `process_table::trust_sets::trust_refusal` maps them.
///
/// # Errors
/// `LIMIT` for more trust files than the handle's count or
/// `objsig::SET_MAX`; `TRUST_REFUSED` for a file under a subdirectory of
/// `trust/`, a trust file that is no root of the app role, or a root whose
/// key id is a boot-store root's under another key, or two of one key id;
/// [`members`]' and [`read_member`]'s codes.
fn set_roots(
    ctx: &ProcmgrCtx,
    id: u64,
    account: image::Account,
    ipc_buf: *mut u64,
) -> Result<Vec<u8>, u64>
{
    let deadline = Deadline::after(crate::now_ns(), APP_REQUEST_DEADLINE_MS);
    let (found, count) = members(ctx, id, |statement, record| {
        let mut picked = Vec::new();
        for entry in statement.index.entries()
        {
            if takes_trust_file(entry.name, picked.len(), record.machine_count)?
            {
                let line = Line::of(&entry).ok_or(procmgr_errors::TRUST_REFUSED)?;
                picked
                    .try_reserve(1)
                    .map_err(|_| procmgr_errors::OUT_OF_MEMORY)?;
                picked.push(line);
            }
        }
        Ok(picked)
    })?;
    // The roots lie end to end, one `ANCHOR_LEN` run each, so no root is
    // ever copied through the stack.
    let mut roots: Vec<u8> = Vec::new();
    roots
        .try_reserve_exact(found.len().saturating_mul(ANCHOR_LEN))
        .map_err(|_| procmgr_errors::OUT_OF_MEMORY)?;
    for (line, member) in found
    {
        let (buffer, body_len, _) =
            read_member(ctx, &member, line.name(), account, ipc_buf, deadline)?;
        let body = buffer
            .bytes()
            .get(..usize::try_from(body_len).unwrap_or(usize::MAX))
            .ok_or(procmgr_errors::TRUST_REFUSED)?;
        // A trust file's body is one root, `ANCHOR_LEN` bytes.
        objsig::parse_trust_file(body).map_err(trust_refusal)?;
        roots.extend_from_slice(body);
    }
    objsig::trust::sort_roots(roots.as_chunks_mut::<ANCHOR_LEN>().0);
    let count = usize::try_from(count).unwrap_or(usize::MAX);
    AnchorSet::parse(roots.as_chunks::<ANCHOR_LEN>().0, &ctx.trust_store, count)
        .map_err(trust_refusal)?;
    Ok(roots)
}

/// Keep `roots` in one run of frames charged to the node of the charge-only
/// handle `node` (`REQUEST_MEMORY_CAPS` with `REQUIRE_CONTIGUOUS` and
/// `REQUEST_CHARGE_NODE` on procmgr's own account), mapped in procmgr. The
/// handle goes to memmgr with the request, or is deleted.
///
/// # Errors
/// `LIMIT` when memmgr refuses the pages at the max of the node or an
/// ancestor; `INVALID_ARGUMENT` for a handle memmgr refuses;
/// `OUT_OF_MEMORY` for any other failure; `MAP_FAILED` when the run cannot
/// be mapped. A grant taken is returned.
fn grant_set(
    ctx: &ProcmgrCtx,
    node: u64,
    roots: &[[u8; ANCHOR_LEN]],
    ipc_buf: *mut u64,
) -> Result<HeldRun, u64>
{
    let node = CapGuard::new(node);
    let len = roots
        .len()
        .checked_mul(ANCHOR_LEN)
        .ok_or(procmgr_errors::OUT_OF_MEMORY)?;
    let pages = (len as u64).div_ceil(PAGE_SIZE);
    let flags = memmgr_labels::REQUIRE_CONTIGUOUS | memmgr_labels::REQUEST_CHARGE_NODE;
    let msg = IpcMessage::builder(memmgr_labels::REQUEST_MEMORY_CAPS)
        .word(0, pages | (u64::from(flags) << 32))
        .cap(node.cap())
        .build();
    // SAFETY: ipc_buf is the calling worker's registered IPC buffer.
    let reply = unsafe { ipc::ipc_call(ctx.memmgr_ep, &msg, ipc_buf) }
        .map_err(|_| procmgr_errors::OUT_OF_MEMORY)?;
    // A moved handle's slot names nothing; the guard's delete of it fails.
    drop(node);
    match reply.label
    {
        memmgr_errors::SUCCESS =>
        {}
        memmgr_errors::INVALID_ARGUMENT =>
        {
            release_caps(reply.caps());
            return Err(procmgr_errors::INVALID_ARGUMENT);
        }
        code =>
        {
            release_caps(reply.caps());
            return Err(process_table::memmgr_refusal(code));
        }
    }
    let (cap, region) = match (reply.caps(), ipc::memmgr_grant_layout(&reply))
    {
        (&[cap], Some((&[count], &[region])))
            if count == pages
                && syscall::cap_info(cap, syscall_abi::CAP_INFO_MEMORY_SIZE)
                    .is_ok_and(|size| pages.checked_mul(PAGE_SIZE) == Some(size)) =>
        {
            (cap, region)
        }
        _ =>
        {
            crate::release_grant(ctx.memmgr_ep, &reply, ipc_buf);
            return Err(procmgr_errors::OUT_OF_MEMORY);
        }
    };
    let returned = |code: u64| {
        let held = HeldRun {
            va: 0,
            pages: 0,
            len: 0,
            cap,
            region,
        };
        release_run(&held, ctx.memmgr_ep, ipc_buf);
        code
    };
    let range = reserve_pages(pages).map_err(|_| returned(procmgr_errors::OUT_OF_MEMORY))?;
    let va = range.va_start();
    // SAFETY: the `pages` pages from `va` are the fresh reservation's, which
    // no Rust object or IPC page occupies.
    let mapped = unsafe {
        std::os::seraph::mem_map_funded(cap, ctx.self_aspace, va, 0, pages, syscall::MAP_WRITABLE)
    };
    if mapped.is_err()
    {
        // SAFETY: the span is the fresh reservation, which no slice borrows.
        if unsafe { syscall::mem_unmap(ctx.self_aspace, va, pages) }.is_ok()
        {
            unreserve_pages(range);
        }
        return Err(returned(procmgr_errors::MAP_FAILED));
    }
    // SAFETY: the run is mapped writable at `va` for `pages` pages, at
    // least `len` bytes, granted to procmgr alone; no other reference to it
    // exists yet.
    let bytes = unsafe { core::slice::from_raw_parts_mut(va as *mut u8, len) };
    for (chunk, root) in bytes.as_chunks_mut::<ANCHOR_LEN>().0.iter_mut().zip(roots)
    {
        chunk.copy_from_slice(root);
    }
    let kept = image::KeptRun {
        range,
        cap,
        region,
        pages,
        len,
    };
    keep(kept).map_err(|kept| {
        release_kept(kept, ctx.memmgr_ep, ipc_buf);
        procmgr_errors::OUT_OF_MEMORY
    })
}

/// Handle `RELEASE_TREE_CREATOR` (wire layout:
/// [`procmgr_labels::RELEASE_TREE_CREATOR`]) on the tree creator `id`, the
/// record id its badge names.
fn handle_release_tree_creator(id: u64, ipc_buf: *mut u64, ctx: &ProcmgrCtx, reply: &mut Reply)
{
    let released = ctx.tables.lock().table.trust_mut().end_tree_creator(id);
    match released
    {
        Ok(()) =>
        {
            release_freed(ctx, ipc_buf);
            reply.set_status(procmgr_errors::SUCCESS);
        }
        Err(code) => reply.set_status(code),
    }
}

/// A create on a tree creator, resolved: the badge it is served under, the
/// session creator the tree creator was minted on, the process that holds
/// it, and the set each child it creates is recorded with.
struct TreeCreate
{
    /// `Badge(SESSION_CREATOR, rights, minter)`, the badge a create on the
    /// session creator carries.
    pub sender: u64,
    /// The process that holds the session creator.
    pub minter: u64,
    /// The set.
    pub set: u64,
}

/// Serve one of procmgr's trust labels, `label`, once procmgr's request
/// gate admitted it (`procmgr_labels::HANDLE_TABLE`), `req.badge` the
/// badge it is served under and `sender` the badge as received.
pub fn dispatch(
    label: u64,
    req: &IpcMessage,
    sender: u64,
    ipc_buf: *mut u64,
    ctx: &ProcmgrCtx,
    reply: &mut Reply,
)
{
    match label
    {
        procmgr_labels::OPEN_INDEX => handle_open_index(req, ipc_buf, ctx, reply),
        procmgr_labels::READ_MEMBER => handle_read_member(req, ipc_buf, ctx, reply),
        procmgr_labels::READ_INDEX => handle_read_index(req, ipc_buf, ctx, reply),
        // No word and no cap: the badge names the handle's record.
        procmgr_labels::CLOSE_INDEX => handle_close_index(req.badge, ipc_buf, ctx, reply),
        procmgr_labels::TRUST_EXTEND => handle_trust_extend(req, sender, ipc_buf, ctx, reply),
        // No word and no cap: the badge names the tree creator's record.
        procmgr_labels::RELEASE_TREE_CREATOR =>
        {
            handle_release_tree_creator(req.badge, ipc_buf, ctx, reply);
        }
        _ =>
        {
            release_caps(req.caps());
            reply.set_status(procmgr_errors::UNKNOWN_OPCODE);
        }
    }
}

/// Serve a request `label` sent on a tree creator as one sent on the
/// session creator it was minted on, by that creator's holder: set
/// `sender` and `req.badge` to theirs, and return the tree creator's set,
/// which the child is recorded with. `None`, and nothing changed, for a
/// request on any other badge or a `RELEASE_TREE_CREATOR`, which is the
/// tree creator's own. The request gate served a tree creator its creates
/// and `RELEASE_TREE_CREATOR` alone.
///
/// # Errors
/// `INVALID_BADGE` for a tree creator that has ended.
pub fn serve_tree_creator(
    label: u64,
    sender: &mut u64,
    req: &mut IpcMessage,
    ctx: &ProcmgrCtx,
) -> Result<Option<u64>, u64>
{
    if label == procmgr_labels::RELEASE_TREE_CREATOR
    {
        return Ok(None);
    }
    Ok(tree_create(*sender, ctx)?.map(|tree| {
        *sender = tree.sender;
        req.badge = tree.minter;
        tree.set
    }))
}

/// Resolve a create sent on `sender`, a badge as received: `None` for a
/// badge that is no tree creator.
///
/// # Errors
/// `INVALID_BADGE` for a tree creator that has ended.
fn tree_create(sender: u64, ctx: &ProcmgrCtx) -> Result<Option<TreeCreate>, u64>
{
    let badge = Badge::from_raw(sender);
    if badge.kind() != procmgr_labels::TREE_CREATOR
    {
        return Ok(None);
    }
    let tables = ctx.tables.lock();
    let creator = tables.table.trust().tree_creator(badge.identity())?;
    let served = Badge::new(
        procmgr_labels::SESSION_CREATOR,
        creator.rights,
        creator.minter,
    )
    .ok_or(procmgr_errors::INVALID_BADGE)?;
    let tree = TreeCreate {
        sender: served.raw(),
        minter: creator.minter,
        set: creator.set,
    };
    drop(tables);
    Ok(Some(tree))
}

/// A hold of an anchor set for one read, so its run stays mapped until the
/// hold drops; its drop releases the hold, and the set's run when it was the
/// last. It takes the table lock, so it never drops while its thread holds
/// that lock.
pub struct SetHold<'c>
{
    ctx: &'c ProcmgrCtx,
    id: u64,
    /// The start of the set's run in procmgr; `0` for a set of no roots,
    /// which has none.
    va: u64,
    roots: usize,
    ipc_buf: *mut u64,
}

impl<'c> SetHold<'c>
{
    /// Hold the set `id`.
    ///
    /// # Errors
    /// `INVALID_BADGE` for a set that has ended.
    pub fn take(ctx: &'c ProcmgrCtx, id: u64, ipc_buf: *mut u64) -> Result<Self, u64>
    {
        let mut tables = ctx.tables.lock();
        let trust = tables.table.trust_mut();
        if !trust.hold_set(id)
        {
            return Err(procmgr_errors::INVALID_BADGE);
        }
        let set = trust.set(id).ok_or(procmgr_errors::INVALID_BADGE)?;
        let hold = Self {
            ctx,
            id,
            va: set.run.map_or(0, |run| run.va),
            roots: set.roots,
            ipc_buf,
        };
        drop(tables);
        Ok(hold)
    }

    /// Hold the set the process `badge` is recorded with; `None` for a
    /// process recorded with none, or none live.
    pub fn of_process(ctx: &'c ProcmgrCtx, badge: u64, ipc_buf: *mut u64) -> Option<Self>
    {
        let set = ctx
            .tables
            .lock()
            .table
            .find_by_badge(badge)
            .and_then(|entry| entry.tree.trust_set)?;
        Self::take(ctx, set, ipc_buf).ok()
    }

    /// The set's roots, as an anchor set beside procmgr's trust store.
    ///
    /// # Errors
    /// `SIGNATURE_REFUSED` when the roots no longer parse as one set, which
    /// those `TRUST_EXTEND` checked always do.
    pub fn set(&self) -> Result<AnchorSet<'_>, u64>
    {
        if self.va == 0
        {
            return Ok(AnchorSet::EMPTY);
        }
        // SAFETY: the run is mapped while the set is held, which this hold
        // keeps it, and holds `roots` anchors from `va`, written before the
        // set was recorded and never written after; the slice borrows the
        // hold, so it ends before the drop that may unmap the run.
        let roots =
            unsafe { core::slice::from_raw_parts(self.va as *const [u8; ANCHOR_LEN], self.roots) };
        AnchorSet::parse(roots, &self.ctx.trust_store, objsig::SET_MAX)
            .map_err(|_| procmgr_errors::SIGNATURE_REFUSED)
    }
}

impl Drop for SetHold<'_>
{
    fn drop(&mut self)
    {
        let mut tables = self.ctx.tables.lock();
        tables.table.trust_mut().release_set(self.id);
        let freed = tables.table.trust_mut().take_freed();
        drop(tables);
        release_sets(&freed, self.ctx.memmgr_ep, self.ipc_buf);
    }
}
