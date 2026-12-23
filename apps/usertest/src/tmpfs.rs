// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// apps/usertest/src/tmpfs.rs

//! The session's in-memory trees as its leader sees them
//! (services/viewd/docs/tmpfs.md): `/temp` and `/scratch` each keep the
//! files made in them apart from the other, `/runtime` is no part of
//! `/temp`, and `/runtime` binds and connects a socket and carries bytes
//! through a FIFO. Every check removes what it made.

use std::os::seraph::{
    ReservedRange, current_ipc_buf, namespace_lookup_dir, namespace_lookup_file, reserve_pages,
    root_dir_cap, startup_info, unreserve_pages,
};

use ipc::{IpcMessage, fs_errors, fs_labels};
use shmem::{SpscHeader, SpscReader, SpscWriter};

const BYTES: &[u8] = b"session tmpfs";

/// The checks, each with the name its verdict is reported under.
pub(crate) fn checks() -> [(&'static str, Result<(), String>); 4]
{
    [
        ("tmpfs /temp and /scratch", apart()),
        ("tmpfs /runtime", runtime_apart()),
        ("tmpfs socket", socket()),
        ("tmpfs fifo", fifo()),
    ]
}

/// `Err` when `path` names a node.
fn absent(path: &str, after: &str) -> Result<(), String>
{
    if std::fs::metadata(path).is_ok()
    {
        Err(format!("{path} present after {after}"))
    }
    else
    {
        Ok(())
    }
}

/// Write `path`, read it back, check that `elsewhere` names nothing, and
/// remove it.
fn round_trip(path: &str, elsewhere: &str) -> Result<(), String>
{
    std::fs::write(path, BYTES).map_err(|e| format!("create {path}: {e}"))?;
    let read = std::fs::read(path).map_err(|e| format!("read {path}: {e}"))?;
    if read != BYTES
    {
        return Err(format!("{path} holds {read:?}, not what was written"));
    }
    absent(elsewhere, &format!("the write of {path}"))?;
    std::fs::remove_file(path).map_err(|e| format!("remove {path}: {e}"))?;
    absent(path, "the remove")
}

/// A file in `/temp` is absent from `/scratch`, and one in `/scratch`
/// from `/temp`.
fn apart() -> Result<(), String>
{
    round_trip("/temp/usertest", "/scratch/usertest")?;
    round_trip("/scratch/usertest", "/temp/usertest")
}

/// `/temp` holds no `runtime`, and a file in `/runtime` is absent from
/// `/temp`.
fn runtime_apart() -> Result<(), String>
{
    absent("/temp/runtime", "the session started")?;
    round_trip("/runtime/usertest", "/temp/usertest")
}

/// `Err` unless std reads the node `name` in `/runtime` as neither a
/// file nor a directory, by its path and in `/runtime`'s listing.
fn neither_file_nor_dir(name: &str) -> Result<(), String>
{
    let path = format!("/runtime/{name}");
    let by_path = std::fs::metadata(&path)
        .map_err(|e| format!("stat {path}: {e}"))?
        .file_type();
    let listed = std::fs::read_dir("/runtime")
        .map_err(|e| format!("list /runtime: {e}"))?
        .filter_map(Result::ok)
        .find(|entry| entry.file_name() == name)
        .ok_or_else(|| format!("{name} not listed in /runtime"))?
        .file_type()
        .map_err(|e| format!("{name}'s listed type: {e}"))?;
    for (how, kind) in [("by its path", by_path), ("in its listing", listed)]
    {
        if kind.is_file() || kind.is_dir()
        {
            return Err(format!("{path} reads as a file or a directory {how}"));
        }
    }
    Ok(())
}

/// The caps a check holds, deleted when it ends.
struct Caps(Vec<u64>);

impl Caps
{
    fn hold(&mut self, cap: u64) -> u64
    {
        self.0.push(cap);
        cap
    }
}

impl Drop for Caps
{
    fn drop(&mut self)
    {
        for &cap in &self.0
        {
            let _ = syscall::cap_delete(cap);
        }
    }
}

/// What a successful reply carried: its first word and its caps, which
/// `caps` of [`call`] holds.
struct Answer
{
    word: u64,
    caps: Vec<u64>,
}

impl Answer
{
    /// The reply's cap `at`.
    fn cap(&self, at: usize, what: &str) -> Result<u64, String>
    {
        self.caps
            .get(at)
            .copied()
            .ok_or_else(|| format!("{what}: no cap {at} in the reply"))
    }
}

/// Call `cap` with `label`, naming `name` in a directory when it is not
/// empty, else with `words`: what the reply carried, its caps held in
/// `caps`, or why the call or the reply failed.
fn call(
    cap: u64,
    label: u64,
    (name, words): (&[u8], &[u64]),
    what: &str,
    caps: &mut Caps,
) -> Result<Answer, String>
{
    let msg = if name.is_empty()
    {
        let mut msg = IpcMessage::builder(label);
        for (i, &word) in words.iter().enumerate()
        {
            msg = msg.word(i, word);
        }
        msg.build()
    }
    else
    {
        IpcMessage::builder(label | ((name.len() as u64) << 16))
            .bytes(0, name)
            .build()
    };
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer.
    let reply = unsafe { ipc::ipc_call(cap, &msg, current_ipc_buf()) }
        .map_err(|e| format!("{what}: call failed, {e}"))?;
    let got = reply.caps().to_vec();
    for &cap in &got
    {
        caps.hold(cap);
    }
    if reply.label != fs_errors::SUCCESS
    {
        return Err(format!(
            "{what}: refused, code {:#x}, word 0 {:#x}",
            reply.label,
            reply.word(0)
        ));
    }
    Ok(Answer {
        word: reply.word(0),
        caps: got,
    })
}

/// A node cap on `/runtime`, held in `caps`.
fn runtime_dir(caps: &mut Caps) -> Result<u64, String>
{
    namespace_lookup_dir(root_dir_cap(), "runtime", 0xFFFF)
        .map(|cap| caps.hold(cap))
        .map_err(|e| format!("/runtime not walked: {e}"))
}

/// Receive one call on `receive` and answer it with its word 0 plus one:
/// the badge the call came with.
fn answer_one(receive: u64) -> Result<u64, String>
{
    let buf = current_ipc_buf();
    // SAFETY: `buf` is this thread's registered IPC buffer.
    let msg = unsafe { ipc::ipc_recv(receive, buf) }.map_err(|e| format!("recv: {e}"))?;
    let answer = IpcMessage::builder(fs_errors::SUCCESS)
        .word(0, msg.word(0).wrapping_add(1))
        .build();
    // SAFETY: as above; the receive left a reply pending.
    unsafe { ipc::ipc_reply(&answer, buf) }.map_err(|e| format!("reply: {e}"))?;
    Ok(msg.badge)
}

/// Whether `cap`'s slot holds nothing, as a revoke leaves it: a rights query
/// answers `InvalidCapability`.
fn is_gone(cap: u64) -> bool
{
    syscall::cap_info(cap, syscall::CAP_INFO_TAG_RIGHTS)
        == Err(syscall_abi::SyscallError::InvalidCapability as i64)
}

/// Bind a socket in `/runtime`, connect to it by its path, call it and
/// answer the call on the binder's receive cap, then remove it: the remove
/// revokes the connection's cap and the binder's. Both slots are probed, not
/// called on, since a call on a live cap no thread receives for would only
/// time out.
fn socket() -> Result<(), String>
{
    const PATH: &str = "/runtime/usertest.sock";
    let mut caps = Caps(Vec::new());
    let dir = runtime_dir(&mut caps)?;
    let bound = call(
        dir,
        fs_labels::FS_BIND,
        (b"usertest.sock", &[]),
        "FS_BIND",
        &mut caps,
    )?;
    let receive = bound.cap(1, "FS_BIND")?;
    let server = std::thread::spawn(move || answer_one(receive));
    let (node, _) = namespace_lookup_file(root_dir_cap(), "runtime/usertest.sock")
        .map_err(|e| format!("{PATH} not walked: {e}"))?;
    caps.hold(node);
    neither_file_nor_dir("usertest.sock")?;
    let connected = call(
        node,
        fs_labels::FS_CONNECT,
        (b"", &[]),
        "FS_CONNECT",
        &mut caps,
    )?;
    let send = connected.cap(0, "FS_CONNECT")?;
    let answered = call(send, 0, (b"", &[41]), "a call", &mut Caps(Vec::new()))?;
    let badge = server
        .join()
        .map_err(|_| String::from("the receiving thread panicked"))??;
    if answered.word != 42 || badge == 0
    {
        return Err(format!("answered {}, badge {badge}", answered.word));
    }
    std::fs::remove_file(PATH).map_err(|e| format!("remove {PATH}: {e}"))?;
    absent(PATH, "the remove")?;
    for (cap, whose) in [(send, "the connection's"), (receive, "the binder's")]
    {
        if !is_gone(cap)
        {
            return Err(format!("{whose} cap outlived the socket's remove"));
        }
    }
    Ok(())
}

/// One end of a FIFO, opened and its ring page mapped.
struct End
{
    range: Option<ReservedRange>,
    va: u64,
    /// The notification the end waits on, then the one it rings.
    wait: u64,
    notify: u64,
}

impl End
{
    /// Open an end of the FIFO `node` with `label` and map its ring.
    fn open(node: u64, label: u64, caps: &mut Caps) -> Result<Self, String>
    {
        let what = if label == fs_labels::FS_OPEN_FIFO_READ
        {
            "FS_OPEN_FIFO_READ"
        }
        else
        {
            "FS_OPEN_FIFO_WRITE"
        };
        let opened = call(node, label, (b"", &[]), what, caps)?;
        if opened.word != u64::from(RING)
        {
            return Err(format!("{what}: capacity {}", opened.word));
        }
        let ring = opened.cap(0, what)?;
        let range = reserve_pages(1).map_err(|_| format!("{what}: no VA for the ring"))?;
        let va = range.va_start();
        // SAFETY: `va` is a page this check reserved and maps nothing else;
        // no Rust object or IPC buffer lies in it.
        let mapped = unsafe {
            syscall::mem_map(
                ring,
                startup_info().self_aspace,
                va,
                0,
                1,
                syscall_abi::MAP_WRITABLE,
            )
        };
        if let Err(e) = mapped
        {
            unreserve_pages(range);
            return Err(format!("{what}: ring not mapped, {e}"));
        }
        Ok(Self {
            range: Some(range),
            va,
            wait: opened.cap(1, what)?,
            notify: opened.cap(2, what)?,
        })
    }

    /// The ring's header.
    fn header(&self) -> &SpscHeader
    {
        // SAFETY: `va` maps the ring page while `self` lives, aligned for
        // the header, whose fields are atomics.
        unsafe { &*(self.va as *const SpscHeader) }
    }
}

impl Drop for End
{
    fn drop(&mut self)
    {
        // SAFETY: `va` is the ring this end mapped; no reference into it
        // outlives the borrow of `self` that made it.
        let _ = unsafe { syscall::mem_unmap(startup_info().self_aspace, self.va, 1) };
        if let Some(range) = self.range.take()
        {
            unreserve_pages(range);
        }
    }
}

/// The ring capacity viewd's FIFOs carry.
const RING: u32 = 2048;

/// Make a FIFO in `/runtime`, open both ends, carry bytes and a doorbell
/// from the writer to the reader, close the pipe, and find a new pipe at
/// the next open; then remove it.
fn fifo() -> Result<(), String>
{
    const PATH: &str = "/runtime/usertest.fifo";
    let mut caps = Caps(Vec::new());
    let dir = runtime_dir(&mut caps)?;
    let made = call(
        dir,
        fs_labels::FS_MKFIFO,
        (b"usertest.fifo", &[]),
        "FS_MKFIFO",
        &mut caps,
    )?;
    let node = made.cap(0, "FS_MKFIFO")?;
    neither_file_nor_dir("usertest.fifo")?;
    let reader = End::open(node, fs_labels::FS_OPEN_FIFO_READ, &mut caps)?;
    let writer = End::open(node, fs_labels::FS_OPEN_FIFO_WRITE, &mut caps)?;
    // SAFETY: each end's ring is mapped, readable and writable, for as long
    // as the end lives, which outlives the writer and the reader below.
    let mut w = unsafe { SpscWriter::from_raw(writer.va, RING) };
    // SAFETY: as for the writer.
    let mut r = unsafe { SpscReader::from_raw(reader.va, RING) };
    let (Some(w), Some(r)) = (w.as_mut(), r.as_mut())
    else
    {
        return Err(String::from("a ring's header does not hold its capacity"));
    };
    if w.write(BYTES) != BYTES.len()
    {
        return Err(String::from("the writer's bytes did not fit the ring"));
    }
    syscall::notification_send(writer.notify, 1).map_err(|e| format!("ring the reader: {e}"))?;
    syscall::notification_wait(reader.wait).map_err(|e| format!("reader's wait: {e}"))?;
    let mut got = [0u8; BYTES.len()];
    if r.read(&mut got) != BYTES.len() || got != BYTES
    {
        return Err(format!("the reader read {got:?}"));
    }
    writer.header().mark_closed();
    let renewed = End::open(node, fs_labels::FS_OPEN_FIFO_READ, &mut caps)?;
    if renewed.header().is_closed() || !reader.header().is_closed()
    {
        return Err(String::from("an open after the close found the spent pipe"));
    }
    drop((renewed, writer, reader));
    std::fs::remove_file(PATH).map_err(|e| format!("remove {PATH}: {e}"))?;
    absent(PATH, "the remove")
}
