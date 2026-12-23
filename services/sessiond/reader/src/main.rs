// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/reader/src/main.rs

//! sessiond's configuration reader (docs/session-supervision.md § The
//! configuration reader). sessiond creates it, one at a time, in a budget node
//! with a fixed max and under a deadline, and gives it two caps by its named
//! rounds: a copy of the verified-index handle of the provisioning statement
//! at `/data/machine/config` ([`sl::READER_INDEX_NAME`]) and the buffer it
//! writes its records into ([`sl::READER_RECORDS_NAME`]).
//!
//! The reader reads the statement's index through the handle, then each file
//! the index names under `profiles/` with the suffix `.profile`, in the index's
//! order, up to `record::PROFILES_MAX`, each through the same handle, which
//! compares the file with its index line. It decodes each file by every rule an
//! image profile's file is decoded by, and writes the profile as a fixed-form
//! record (`sessiond_config::record`); a file that does not decode, or that no
//! record holds, is logged and skipped. When the index names the spaces file
//! (`sessiond_config::STATEMENT_SPACES_NAME`), it reads that file the same way,
//! decodes it by every rule the image's spaces file is decoded by
//! (`sessiond_config::spaces`), and writes each space as a space record; a file
//! that does not decode is logged and gives no space. A read procmgr refuses
//! otherwise is logged and its file skipped the same way, but one refused for
//! want of memory ends the reader, so sessiond never takes a statement short of
//! a file the reader could not hold. The header goes last, so a reader that
//! dies before it leaves a buffer sessiond refuses. It exits 0 once the header
//! is written, and with one of the codes below otherwise; sessiond reads the
//! buffer only after an exit of 0.

use ipc::sessiond_labels as sl;
use objsig::index::Statement;
use sessiond_config::record::{self, BUFFER_SIZE, Counts, PROFILES_MAX, RECORD_SIZE, SPACES_AT};

/// The directory of a statement's machine profiles.
const PROFILES_DIR: &[u8] = b"profiles/";

/// The suffix of a machine profile's file.
const PROFILE_SUFFIX: &[u8] = b".profile";

/// Exit code: a named round gave no index handle or no buffer.
const UNNAMED: i32 = 1;
/// Exit code: the buffer is not `BUFFER_SIZE` bytes, or did not map.
const UNMAPPED: i32 = 2;
/// Exit code: procmgr refused the index read.
const NO_INDEX: i32 = 3;
/// Exit code: the index is no statement's.
const NO_STATEMENT: i32 = 4;
/// Exit code: a member's read was refused for want of memory.
const NO_MEMORY: i32 = 5;

fn main()
{
    std::os::seraph::log::register_name(b"sessiond-reader");
    let code = match read()
    {
        Ok(()) => 0,
        Err(code) => code,
    };
    std::process::exit(code);
}

/// Read the statement and write its records: `Err` with the exit code when
/// it writes no header.
fn read() -> Result<(), i32>
{
    let (Some(handle), Some(buffer)) = (
        std::os::seraph::bootstrap_cap(sl::READER_INDEX_NAME),
        std::os::seraph::bootstrap_cap(sl::READER_RECORDS_NAME),
    )
    else
    {
        std::os::seraph::log!(error: "no index handle or no buffer from the named rounds");
        return Err(UNNAMED);
    };
    let out = map(buffer)?;
    let index = std::os::seraph::read_index(handle).map_err(|error| {
        std::os::seraph::log!(error: "index read refused: {error}");
        NO_INDEX
    })?;
    let statement = Statement::parse(index.bytes()).map_err(|error| {
        std::os::seraph::log!(error: "index is no statement's: {error:?}");
        NO_STATEMENT
    })?;
    let (header, records) = out.split_at_mut(RECORD_SIZE);
    let (records, spaces) = records.split_at_mut(SPACES_AT.saturating_sub(RECORD_SIZE));
    let mut count = 0usize;
    for name in statement.index.names()
    {
        let Some(stem) = profile_stem(name)
        else
        {
            continue;
        };
        let Some(slot) = records.as_chunks_mut::<RECORD_SIZE>().0.get_mut(count)
        else
        {
            std::os::seraph::log!(
                warn: "more than {PROFILES_MAX} machine profiles: the rest are skipped"
            );
            break;
        };
        if write_profile(handle, name, stem, slot)?
        {
            count = count.saturating_add(1);
        }
    }
    let Ok(header) = <&mut [u8; RECORD_SIZE]>::try_from(header)
    else
    {
        return Err(UNMAPPED);
    };
    let spaces = if statement
        .index
        .contains(sessiond_config::STATEMENT_SPACES_NAME.as_bytes())
    {
        write_spaces(handle, spaces)?
    }
    else
    {
        0
    };
    record::encode_header(
        Counts {
            profiles: count,
            spaces,
        },
        header,
    );
    std::os::seraph::log!(
        "{count} profile records and {spaces} space records written, {} pages charged",
        charged_pages()
    );
    Ok(())
}

/// Read the statement's spaces file through `handle` and write each of its
/// spaces as a record into the slots `slots`: the count written, 0, logged,
/// when the file is not read or does not decode; `Err` as [`unread`]'s.
fn write_spaces(handle: u64, slots: &mut [u8]) -> Result<usize, i32>
{
    let name = sessiond_config::STATEMENT_SPACES_NAME;
    let file = match std::os::seraph::read_member(handle, name)
    {
        Ok(file) => file,
        Err(error) =>
        {
            std::os::seraph::log!(warn: "{name}: read refused ({error}), no space written");
            return unread(&error).map(|()| 0);
        }
    };
    let spaces = match sessiond_config::spaces::decode(file.bytes())
    {
        Ok(spaces) => spaces,
        Err(error) =>
        {
            std::os::seraph::log!(
                warn: "{name} refused at line {}: {:?}, no space written",
                error.line,
                error.kind
            );
            return Ok(0);
        }
    };
    let mut count = 0usize;
    // The decoder holds the file within SPACES_MAX lines, the slots' count.
    for (space, slot) in spaces.spaces().zip(slots.as_chunks_mut::<RECORD_SIZE>().0)
    {
        if let Err(unfit) = record::encode_space(&space, slot)
        {
            slot.fill(0);
            std::os::seraph::log!(warn: "{name}: space {} unfit ({unfit:?}), skipped", space.name);
            continue;
        }
        count = count.saturating_add(1);
    }
    Ok(count)
}

/// Whether the reader goes on past a member whose read was refused with
/// `error`: `Err`, the exit code [`NO_MEMORY`], for a refusal for want of
/// memory, the reader's node full or the pool spent, which says nothing about
/// the file. A reader that skipped the file would hand sessiond a statement
/// short of it, applied for the rest of the boot.
fn unread(error: &std::io::Error) -> Result<(), i32>
{
    if matches!(
        error.kind(),
        std::io::ErrorKind::QuotaExceeded | std::io::ErrorKind::OutOfMemory
    )
    {
        Err(NO_MEMORY)
    }
    else
    {
        Ok(())
    }
}

/// The pages charged to this process's budget node, the buffer's included,
/// for the log line that sizes `READER_PAGES_MAX` (docs/limits.md); 0 when
/// memmgr does not reply.
fn charged_pages() -> u64
{
    let request = ipc::IpcMessage::new(ipc::memmgr_labels::QUERY_MEMORY_USAGE);
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer.
    match unsafe {
        ipc::ipc_call(
            std::os::seraph::startup_info().memmgr_endpoint,
            &request,
            std::os::seraph::current_ipc_buf(),
        )
    }
    {
        Ok(reply) if reply.label == ipc::memmgr_errors::SUCCESS => reply.word(0),
        _ => 0,
    }
}

/// The stem of `name` when it names a machine profile: a file directly under
/// [`PROFILES_DIR`] with [`PROFILE_SUFFIX`].
fn profile_stem(name: &[u8]) -> Option<&[u8]>
{
    let stem = name
        .strip_prefix(PROFILES_DIR)?
        .strip_suffix(PROFILE_SUFFIX)?;
    (!stem.contains(&b'/')).then_some(stem)
}

/// Read the file `name` of the statement and write it as a record into
/// `slot`: `false`, logged, when it is not read or not written; `Err` as
/// [`unread`]'s.
fn write_profile(
    handle: u64,
    name: &[u8],
    stem: &[u8],
    slot: &mut [u8; RECORD_SIZE],
) -> Result<bool, i32>
{
    let shown = String::from_utf8_lossy(name);
    let Ok(path) = core::str::from_utf8(name)
    else
    {
        std::os::seraph::log!(warn: "{shown}: name not UTF-8, skipped");
        return Ok(false);
    };
    let file = match std::os::seraph::read_member(handle, path)
    {
        Ok(file) => file,
        Err(error) =>
        {
            std::os::seraph::log!(warn: "{shown}: read refused ({error}), skipped");
            return unread(&error).map(|()| false);
        }
    };
    match record::encode_file(stem, file.bytes(), slot)
    {
        Ok(()) => Ok(true),
        Err(refusal) =>
        {
            // A refused file leaves the slot for the next one; zero what the
            // encoder wrote so no byte of it reaches a later record's slot.
            slot.fill(0);
            std::os::seraph::log!(warn: "{shown}: refused ({refusal:?}), skipped");
            Ok(false)
        }
    }
}

/// Map the buffer `cap` read-write: `BUFFER_SIZE` bytes this program alone
/// writes while it runs.
fn map(cap: u64) -> Result<&'static mut [u8], i32>
{
    let bytes = syscall::cap_info(cap, syscall::CAP_INFO_MEMORY_SIZE).unwrap_or(0);
    let pages = (BUFFER_SIZE as u64).div_ceil(syscall_abi::PAGE_SIZE);
    if bytes != pages.saturating_mul(syscall_abi::PAGE_SIZE)
    {
        std::os::seraph::log!(error: "buffer of {bytes} bytes, not {BUFFER_SIZE}");
        return Err(UNMAPPED);
    }
    let range = std::os::seraph::reserve_pages(pages).map_err(|_| UNMAPPED)?;
    let va = range.va_start();
    let aspace = std::os::seraph::startup_info().self_aspace;
    // SAFETY: `range` is a fresh reservation of `pages` pages from the
    // per-process arena: VA no Rust object or IPC page occupies. It is never
    // returned, so nothing else is placed there.
    unsafe { std::os::seraph::mem_map_funded(cap, aspace, va, 0, pages, syscall::MAP_WRITABLE) }
        .map_err(|code| {
            std::os::seraph::log!(error: "buffer not mapped: {code}");
            UNMAPPED
        })?;
    // SAFETY: the mapping above covers `[va, va + BUFFER_SIZE)`, read-write,
    // and stays for the process's life, since nothing unmaps it. No other
    // reference reaches it, and no other process writes it: sessiond, which
    // holds the buffer's cap, maps it only after this process has exited
    // (docs/session-supervision.md § The configuration reader).
    Ok(unsafe { core::slice::from_raw_parts_mut(va as *mut u8, BUFFER_SIZE) })
}
