// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/fs_std.rs

//! `std::fs` surface (PAL layer over the FS-IPC contract).

use crate::bootstrap::Caps;
use crate::runner::Phase;

const STD_BULK_LEN: usize = 16 * 1024;

pub fn phases() -> &'static [Phase]
{
    &[
        Phase {
            name: "std_write",
            run: std_write_phase,
        },
        Phase {
            name: "std_create",
            run: std_create_phase,
        },
        Phase {
            name: "std_truncate",
            run: std_truncate_phase,
        },
        Phase {
            name: "std_append",
            run: std_append_phase,
        },
        Phase {
            name: "std_files_of_one_file",
            run: std_files_of_one_file_phase,
        },
        Phase {
            name: "std_write_past_end",
            run: std_write_past_end_phase,
        },
        Phase {
            name: "std_mkdir_remove",
            run: std_mkdir_remove_phase,
        },
        Phase {
            name: "std_rename",
            run: std_rename_phase,
        },
        Phase {
            name: "std_rename_names_too_long",
            run: std_rename_names_too_long_phase,
        },
        Phase {
            name: "std_remove_dir_all",
            run: std_remove_dir_all_phase,
        },
        Phase {
            name: "std_bulk_write",
            run: std_bulk_write_phase,
        },
        Phase {
            name: "std_frame_write_pool",
            run: std_frame_write_pool_phase,
        },
        Phase {
            name: "std_frame_write_past_deadline",
            run: std_frame_write_past_deadline_phase,
        },
        Phase {
            name: "std_frame_write_interrupted",
            run: std_frame_write_interrupted_phase,
        },
        Phase {
            name: "std_frame_write_held",
            run: std_frame_write_held_phase,
        },
        Phase {
            name: "std_read_dir",
            run: std_read_dir_phase,
        },
        Phase {
            name: "std_metadata",
            run: std_metadata_phase,
        },
        Phase {
            name: "std_open_options_invalid",
            run: std_open_options_invalid_phase,
        },
        Phase {
            name: "std_files_in_one_session",
            run: std_files_in_one_session_phase,
        },
        Phase {
            name: "std_exit_past_silent_driver",
            run: std_exit_past_silent_driver_phase,
        },
    ]
}

/// Role token for [`session_files_child_main`].
const SESSION_FILES_CHILD_ROLE: &str = "session-files-child";

/// Role token for [`silent_close_child_main`].
const SILENT_CLOSE_CHILD_ROLE: &str = "silent-close-child";

/// Role token of the child [`files_of_one_file_in`] spawns, which runs
/// [`files_of_one_file`] on its namespace root.
const ONE_FILE_CHILD_ROLE: &str = "one-file-child";

/// Role token for [`write_child_main`].
const WRITE_CHILD_ROLE: &str = "write-child";

/// Role token for [`held_write_child_main`].
const HELD_WRITE_CHILD_ROLE: &str = "held-write-child";

/// Child-mode dispatch for argv tokens this module owns. The matching arm
/// exits through `std::process::exit`; on a miss control returns to the
/// caller.
pub fn reentry_main(role: &str)
{
    if role == SESSION_FILES_CHILD_ROLE
    {
        session_files_child_main();
    }
    if role == WRITE_CHILD_ROLE
    {
        write_child_main();
    }
    if role == HELD_WRITE_CHILD_ROLE
    {
        held_write_child_main();
    }
    if role == SILENT_CLOSE_CHILD_ROLE
    {
        silent_close_child_main();
    }
    if role == ONE_FILE_CHILD_ROLE
    {
        files_of_one_file("");
        std::process::exit(0);
    }
}

pub fn std_write_phase(_: &Caps)
{
    let path = "/data/owners/svctest/std_w.bin";
    let _ = std::fs::remove_file(path);
    std::fs::write(path, b"hello std::fs").expect("std::fs::write");
    let got = std::fs::read(path).expect("std::fs::read");
    assert_eq!(&got[..], b"hello std::fs");
    std::fs::remove_file(path).expect("cleanup");
}

pub fn std_create_phase(_: &Caps)
{
    use std::io::Write;
    let path = "/data/owners/svctest/std_c.bin";
    let _ = std::fs::remove_file(path);
    {
        let mut f = std::fs::File::create(path).expect("File::create");
        f.write_all(b"create-data").expect("write_all");
        f.sync_all().expect("sync_all");
    }
    let got = std::fs::read(path).expect("readback");
    assert_eq!(&got[..], b"create-data");
    std::fs::remove_file(path).expect("cleanup");
}

pub fn std_truncate_phase(_: &Caps)
{
    use std::io::Write;
    let path = "/data/owners/svctest/std_t.bin";
    let _ = std::fs::remove_file(path);
    std::fs::write(path, vec![0xAAu8; 1024]).expect("seed 1 KiB");
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open(path)
            .expect("reopen with truncate");
        f.write_all(b"short").expect("write short");
    }
    let got = std::fs::read(path).expect("readback");
    assert_eq!(got.len(), 5, "size must reflect post-truncate length");
    assert_eq!(&got[..], b"short");
    std::fs::remove_file(path).expect("cleanup");
}

pub fn std_append_phase(_: &Caps)
{
    use std::io::Write;
    let path = "/data/owners/svctest/std_a.bin";
    let _ = std::fs::remove_file(path);
    std::fs::write(path, b"head ").expect("seed");
    {
        let mut f = std::fs::OpenOptions::new()
            .append(true)
            .open(path)
            .expect("open append");
        f.write_all(b"tail").expect("append");
    }
    let got = std::fs::read(path).expect("readback");
    assert_eq!(&got[..], b"head tail");
    std::fs::remove_file(path).expect("cleanup");
}

/// [`files_of_one_file`] on fatfs. The `sessiond_operator` phase runs it on a
/// session's in-memory tree ([`files_of_one_file_in`]).
pub fn std_files_of_one_file_phase(_: &Caps)
{
    files_of_one_file("/data/owners/svctest");
}

/// Run [`files_of_one_file`] in a child whose namespace root is a copy of
/// `tree`, the root of a writable tree.
pub(super) fn files_of_one_file_in(tree: u64, phase: &str)
{
    use std::os::seraph::process::CommandExt;

    let root = syscall::cap_copy(
        tree,
        std::os::seraph::startup_info().self_cspace,
        syscall::RIGHTS_EP_SEND_GRANT,
    )
    .unwrap_or_else(|e| panic!("{phase}: copying the tree's root failed: {e}"));
    let status = std::process::Command::new("/system/tests/svctest")
        .arg(ONE_FILE_CHILD_ROLE)
        .namespace_cap(root)
        .status()
        .unwrap_or_else(|e| panic!("{phase}: spawning one-file-child failed: {e}"));
    assert!(
        status.success(),
        "{phase}: one-file-child on the tree exited {status}; its panic is logged above"
    );
}

/// Two `File`s of one file in the directory `dir`, each of which changes it
/// under the other (runtime/ruststd/README.md § Files).
fn files_of_one_file(dir: &str)
{
    appends_in_turn(&format!("{dir}/std_two.bin"));
    length_is_the_drivers(&format!("{dir}/std_len.bin"));
}

/// Two `File`s that append to one file in turn, inline and by lent pages, leave
/// every byte in the order it was written and stand after their own; an append
/// goes to the end wherever its `File` stood.
fn appends_in_turn(path: &str)
{
    use std::io::{Seek, SeekFrom, Write};

    let _ = std::fs::remove_file(path);
    std::fs::write(path, b"head").expect("seed the file appended to");
    let mut want = b"head".to_vec();
    let open = || {
        std::fs::OpenOptions::new()
            .append(true)
            .open(path)
            .expect("open for appending")
    };
    let mut files = [(open(), b'a'), (open(), b'b')];
    for len in [5, 3000, 1, 9000, 40]
    {
        for (file, fill) in &mut files
        {
            let bytes = vec![*fill; len];
            file.write_all(&bytes).expect("append");
            want.extend_from_slice(&bytes);
            assert_eq!(
                file.stream_position()
                    .expect("the position after an append"),
                want.len() as u64,
                "a File stands at the end of the {len} bytes it appended"
            );
        }
    }
    for ((file, _), from) in files.iter_mut().zip([0, 1 << 20])
    {
        file.seek(SeekFrom::Start(from)).expect("seek an appender");
        file.write_all(b"at the end").expect("append after a seek");
        want.extend_from_slice(b"at the end");
    }
    let got = std::fs::read(path).expect("read the appended file");
    assert_eq!(got.len(), want.len(), "the length after the appends");
    assert_eq!(
        got.iter().zip(&want).position(|(g, w)| g != w),
        None,
        "the first byte an append lost or moved"
    );
    std::fs::remove_file(path).expect("cleanup");
}

/// A `File`'s length is the driver's: what another `File` appended is in its
/// metadata, before its `SeekFrom::End` and read past the length it opened at.
/// `set_len(0)` leaves the position, and a seek before byte 0 fails and leaves
/// it too.
fn length_is_the_drivers(path: &str)
{
    use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};

    let _ = std::fs::remove_file(path);
    std::fs::write(path, b"1234").expect("seed the file two Files share");
    let mut reader = std::fs::File::open(path).expect("open the reader");
    let mut writer = std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .expect("open the writer");
    let len = |file: &std::fs::File| file.metadata().expect("a File's metadata").len();
    assert_eq!(len(&reader), 4, "the length at the open");

    writer.seek(SeekFrom::End(0)).expect("seek to the end");
    writer.write_all(b"56789").expect("extend the file");
    assert_eq!(len(&reader), 9, "the length after another File's write");
    assert_eq!(
        reader.seek(SeekFrom::End(-2)).expect("seek from the end"),
        7,
        "the end another File's write moved"
    );
    let mut got = Vec::new();
    reader
        .seek(SeekFrom::Start(4))
        .expect("seek to the old end");
    reader
        .read_to_end(&mut got)
        .expect("read past the length at the open");
    assert_eq!(got, b"56789", "the bytes past the length at the open");

    let more = vec![0x5Au8; 9000];
    writer.write_all(&more).expect("extend the file again");
    got.clear();
    reader
        .read_to_end(&mut got)
        .expect("read on from the old end");
    assert!(
        got == more,
        "the bytes written after the reader met the end"
    );

    writer.set_len(0).expect("set_len(0)");
    assert_eq!(
        writer.stream_position().expect("the writer's position"),
        9009,
        "set_len(0) moved the position"
    );
    assert_eq!(
        len(&reader),
        0,
        "the length after another File's set_len(0)"
    );
    reader.rewind().expect("rewind the reader");
    assert_eq!(
        reader.read(&mut [0u8; 4096]).expect("read the empty file"),
        0,
        "a read of a file another File emptied"
    );

    writer.seek(SeekFrom::Start(3)).expect("seek past the end");
    writer.write_all(b"x").expect("write past the end");
    for before in [SeekFrom::Current(-5), SeekFrom::End(-5)]
    {
        assert_eq!(
            writer.seek(before).map_err(|e| e.kind()),
            Err(ErrorKind::InvalidInput),
            "{before:?} from byte 4 of 4"
        );
        assert_eq!(
            writer.stream_position().expect("the writer's position"),
            4,
            "the refused {before:?} moved the position"
        );
    }
    assert_eq!(std::fs::read(path).expect("readback"), b"\0\0\0x");
    std::fs::remove_file(path).expect("cleanup");
}

/// `write` past a file's end, farther than the fs driver fills in one request,
/// writes the payload: std sends the request again while the driver answers
/// `EXTENDED` (services/fs/docs/fs-driver-protocol.md § Label 4:
/// `FS_WRITE`). The gap reads zeros, and `SeekFrom::End` is the file's end
/// after each write. One write goes inline and one through the write frame.
pub fn std_write_past_end_phase(_: &Caps)
{
    use std::io::{Seek, SeekFrom, Write};
    /// Bytes from the file's end to each write, past two requests' worth.
    const GAP: usize = 150 * 1024;
    let path = "/data/owners/svctest/std_far.bin";
    let _ = std::fs::remove_file(path);
    std::fs::write(path, b"head").expect("seed");
    let mut want = b"head".to_vec();
    {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .expect("open for writing");
        for payload in [vec![0x5Au8; 100], vec![0xA5u8; 6000]]
        {
            let start = want
                .len()
                .checked_add(GAP)
                .expect("std_write_past_end: offset overflowed");
            want.resize(start, 0);
            want.extend_from_slice(&payload);
            f.seek(SeekFrom::Start(start as u64))
                .expect("seek past the end");
            f.write_all(&payload).expect("write past the end");
            assert_eq!(
                f.seek(SeekFrom::End(0)).expect("seek to the end"),
                want.len() as u64,
                "the file's end after a write past it"
            );
        }
    }
    let got = std::fs::read(path).expect("readback");
    assert_eq!(got.len(), want.len(), "the file's length");
    assert_eq!(
        got.iter().zip(&want).position(|(g, w)| g != w),
        None,
        "the first wrong byte of the file"
    );
    std::fs::remove_file(path).expect("cleanup");
}

pub fn std_mkdir_remove_phase(_: &Caps)
{
    let d = "/data/owners/svctest/std_d";
    let f = "/data/owners/svctest/std_d/inner.bin";
    let _ = std::fs::remove_file(f);
    let _ = std::fs::remove_dir(d);

    std::fs::create_dir(d).expect("create_dir");
    std::fs::write(f, b"x").expect("write inside dir");
    let err = std::fs::remove_dir(d).expect_err("remove_dir non-empty must fail");
    assert_eq!(err.kind(), std::io::ErrorKind::DirectoryNotEmpty);
    std::fs::remove_file(f).expect("remove inner");
    std::fs::remove_dir(d).expect("remove now-empty dir");
}

pub fn std_rename_phase(_: &Caps)
{
    let a = "/data/owners/svctest/std_r_a.bin";
    let b = "/data/owners/svctest/std_r_b.bin";
    let _ = std::fs::remove_file(a);
    let _ = std::fs::remove_file(b);
    std::fs::write(a, b"renameme").expect("seed");
    std::fs::rename(a, b).expect("rename");
    assert!(
        std::fs::read(a).is_err(),
        "old name must be gone after rename"
    );
    let got = std::fs::read(b).expect("read new name");
    assert_eq!(&got[..], b"renameme");
    std::fs::remove_file(b).expect("cleanup");
}

/// Leaf length that passes `validate_name` on its own while two such names
/// overflow the `FS_RENAME` data area left after its two length words.
const RENAME_LONG_NAME_LEN: usize = (syscall_abi::MSG_DATA_WORDS_MAX - 2) * 8 / 2 + 2;
const _: () = assert!(RENAME_LONG_NAME_LEN <= namespace_protocol::MAX_NAME_LEN);

/// Two root-anchored names of [`RENAME_LONG_NAME_LEN`] bytes: the combined
/// leaf-length check in `std::fs::rename` fires before any `FS_RENAME` is
/// sent, so neither name needs to exist for the refusal to be observable.
pub fn std_rename_names_too_long_phase(_: &Caps)
{
    let from = format!("/{}", "a".repeat(RENAME_LONG_NAME_LEN));
    let to = format!("/{}", "b".repeat(RENAME_LONG_NAME_LEN));
    let err = std::fs::rename(&from, &to).expect_err("oversize rename pair must be refused");
    assert_eq!(
        err.kind(),
        std::io::ErrorKind::InvalidFilename,
        "oversize rename pair must surface as InvalidFilename, got {err:?}"
    );
}

pub fn std_remove_dir_all_phase(_: &Caps)
{
    let top = "/data/owners/svctest/std_tree";
    let sub = "/data/owners/svctest/std_tree/sub";
    let f1 = "/data/owners/svctest/std_tree/file.bin";
    let f2 = "/data/owners/svctest/std_tree/sub/leaf.bin";
    let _ = std::fs::remove_dir_all(top);

    std::fs::create_dir(top).expect("create top");
    std::fs::create_dir(sub).expect("create sub");
    std::fs::write(f1, b"a").expect("seed file.bin");
    std::fs::write(f2, b"b").expect("seed leaf.bin");

    std::fs::remove_dir_all(top).expect("remove_dir_all");

    assert!(
        std::fs::read(f1).is_err(),
        "file.bin must be gone after remove_dir_all"
    );
    assert!(
        std::fs::read(f2).is_err(),
        "leaf.bin must be gone after remove_dir_all"
    );
}

pub fn std_bulk_write_phase(_: &Caps)
{
    use std::io::{Read, Write};
    let path = "/data/owners/svctest/std_bulk.bin";
    let _ = std::fs::remove_file(path);
    let mut buf = vec![0u8; STD_BULK_LEN];
    for (i, b) in buf.iter_mut().enumerate()
    {
        *b = u8::try_from(i & 0xFF).unwrap_or(0);
    }
    {
        let mut f = std::fs::File::create(path).expect("create bulk");
        f.write_all(&buf).expect("write_all 16 KiB");
    }
    let mut got = Vec::with_capacity(STD_BULK_LEN);
    {
        let mut f = std::fs::File::open(path).expect("reopen bulk");
        f.read_to_end(&mut got).expect("read_to_end");
    }
    assert_eq!(got.len(), STD_BULK_LEN, "bulk round-trip length");
    for (i, &b) in got.iter().enumerate()
    {
        assert_eq!(b, u8::try_from(i & 0xFF).unwrap_or(0), "byte {i} mismatch");
    }
    std::fs::remove_file(path).expect("cleanup");
}

/// Frame-path writes (over 504 bytes) [`std_frame_write_pool_phase`] and
/// [`std_frame_write_past_deadline_phase`] make.
const FRAME_WRITES: u64 = 64;

/// Recheck rounds [`measure_frame_writes`] gives the charge to return to
/// its baseline, or below it, after the `File` dropped.
const FRAME_POOL_RECHECKS: u32 = 16;

/// Bytes of one frame-path write: past the inline `FS_WRITE` threshold, within
/// one page.
const FRAME_CHUNK_LEN: usize = 2048;

/// What a file [`measure_frame_writes`] wrote must hold once its `File`
/// dropped.
#[derive(Clone, Copy)]
enum ReadBack
{
    /// The last measured write's bytes: every write reached the file.
    LastWrite,
    /// The warm-up's bytes: no measured write was sent.
    WarmUp,
}

/// svctest's charge, in pages, and its write-frame memmgr calls
/// (`std::os::seraph::fs::write_frame_memmgr_calls`) around
/// [`FRAME_WRITES`] frame-path writes on one `File`.
struct FrameCharge
{
    /// The charge before the `File` opened.
    base: u64,
    /// The charge right after the writes, with the `File` still open.
    written: u64,
    /// The charge after the `File` dropped and the rechecks.
    now: u64,
    /// The recheck rounds taken.
    rechecks: u32,
    /// The memmgr calls made for write frames by the writes.
    calls_written: u64,
    /// The memmgr calls made for write frames by the writes and the drop.
    calls_dropped: u64,
}

/// Make [`FRAME_WRITES`] frame-path writes of one [`FRAME_CHUNK_LEN`] chunk
/// to the start of a file at `path` with `write`, through one `File` opened
/// after a warm-up `File` wrote the file once and dropped, and measure
/// svctest's charge and write-frame memmgr calls around them as
/// [`std_frame_write_pool_phase`] describes; the file is removed again.
/// After the drop the file must hold the last measured write's bytes when
/// `read_back` is [`ReadBack::LastWrite`], else the warm-up's.
fn measure_frame_writes(
    path: &str,
    read_back: ReadBack,
    mut write: impl FnMut(&mut std::fs::File, &[u8]),
) -> FrameCharge
{
    use std::io::{Seek, SeekFrom, Write};

    let calls = std::os::seraph::fs::write_frame_memmgr_calls;
    let _ = std::fs::remove_file(path);
    let chunk = vec![0x5Au8; FRAME_CHUNK_LEN];
    {
        let mut warm = std::fs::File::create(path).expect("create frame-pool file");
        warm.write_all(&chunk).expect("warm-up frame write");
    }
    let recheck = || {
        let (grant, region_id) = super::memmgr::try_request_contiguous(1)
            .unwrap_or_else(|label| panic!("REQUEST_MEMORY_CAPS status {label:#x}"));
        super::memmgr::release_grant(grant, region_id);
    };
    recheck();
    let (base, _, _) = super::memmgr::memory_usage();
    let start = calls();
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .expect("reopen frame-pool file");
    // Each write's bytes differ from the one before, so a reused frame that
    // still lent an earlier write's bytes leaves the file other than the last.
    let mut last = chunk.clone();
    for i in 0..FRAME_WRITES
    {
        last.fill(0x60u8.wrapping_add(u8::try_from(i & 0xF).unwrap_or(0)));
        f.seek(SeekFrom::Start(0)).expect("seek to start");
        write(&mut f, &last);
    }
    let (written, _, _) = super::memmgr::memory_usage();
    let calls_written = calls().wrapping_sub(start);
    drop(f);
    let calls_dropped = calls().wrapping_sub(start);
    let (mut now, _, _) = super::memmgr::memory_usage();
    let mut rechecks = 0;
    for round in 1..=FRAME_POOL_RECHECKS
    {
        if now <= base
        {
            break;
        }
        recheck();
        rechecks = round;
        (now, _, _) = super::memmgr::memory_usage();
    }
    assert_eq!(
        std::fs::read(path).expect("read back frame-pool file"),
        match read_back
        {
            ReadBack::LastWrite => last,
            ReadBack::WarmUp => chunk,
        },
        "the file must hold the last frame-path write's bytes, or the warm-up's when no write \
         was sent"
    );
    std::fs::remove_file(path).expect("cleanup");
    FrameCharge {
        base,
        written,
        now,
        rechecks,
        calls_written,
        calls_dropped,
    }
}

/// A `File` takes one write frame from memmgr at its first frame-path write,
/// keeps it across the later ones, and returns it when it drops: the
/// [`FRAME_WRITES`] writes make one write-frame memmgr call
/// (`REQUEST_MEMORY_CAPS`), the drop one more (`RELEASE_MEMORY_CAPS`), and
/// the drop leaves svctest's own charge where it was before the `File` opened.
///
/// The measure is svctest's own budget charge (`QUERY_MEMORY_USAGE`
/// `data[0]`), which no other process's allocation raises: memmgr charges the
/// source page to svctest when it grants it and uncharges the run only when
/// the run rejoins the free pool (services/memmgr/docs/ipc-interface.md
/// § Label 10).
/// The writes go to one offset, so the fs driver's cache does not grow, and a
/// warm-up `File` that writes once and drops, and a first recheck (below),
/// before the baseline settle this process's heap, stack and `CSpace` slots,
/// the page tables the frame's mapping funds, and the driver's cache page. A
/// frame the drop failed to return leaves the charge a page up.
///
/// A released run that some mapping or capability still reaches waits on
/// memmgr's deferred list, charged, until a recheck pools it, and memmgr
/// rechecks before each `RELEASE_MEMORY_CAPS`
/// (services/memmgr/docs/memory-pool.md § Reclamation). After the drop the
/// phase takes and releases a one-page grant of its own, which pools at once,
/// up to [`FRAME_POOL_RECHECKS`] times, until the charge is back at its
/// baseline. The check fails only a charge above the baseline: an earlier
/// released run of svctest's that a recheck pools during the measure (the
/// warm-up's frame among them) lowers the charge below the baseline, which no
/// leak does.
pub fn std_frame_write_pool_phase(_: &Caps)
{
    use std::io::Write;

    let FrameCharge {
        base,
        written,
        now,
        rechecks,
        calls_written,
        calls_dropped,
    } = measure_frame_writes(
        "/data/owners/svctest/std_frame_pool.bin",
        ReadBack::LastWrite,
        |f, chunk| {
            f.write_all(chunk).expect("frame write");
        },
    );
    assert_eq!(
        (calls_written, calls_dropped),
        (1, 2),
        "std_frame_write_pool: {FRAME_WRITES} frame writes on one File made {calls_written} \
         write-frame memmgr calls and its drop {} more; one frame must serve them all",
        calls_dropped.wrapping_sub(calls_written)
    );
    assert!(
        now <= base,
        "std_frame_write_pool: charge {now} pages after {FRAME_WRITES} frame writes, the \
         File's drop and {rechecks} rechecks, above the baseline {base} (right after the \
         writes: {written} pages)"
    );
    std::os::seraph::log!(
        "std_frame_write_pool: charge base={base} written={written} pages, rechecks={rechecks} \
         frame_calls_written={calls_written} frame_calls_dropped={calls_dropped}"
    );
}

/// A frame-path write under a call deadline that has passed
/// (`std::os::seraph::with_call_deadline`) fails `TimedOut` without sending
/// `FS_WRITE_MEMORY`, and leaves its frame idle and the `File`'s: the
/// [`FRAME_WRITES`] refused writes make one write-frame memmgr call, the drop
/// returns the frame, and the charge returns to its baseline as in
/// [`std_frame_write_pool_phase`]. A frame kept as though the driver might
/// still copy from it would leave the File without one, and each later write
/// would take another.
pub fn std_frame_write_past_deadline_phase(_: &Caps)
{
    use std::io::Write;

    let FrameCharge {
        base,
        written,
        now,
        rechecks,
        calls_written,
        calls_dropped,
    } = measure_frame_writes(
        "/data/owners/svctest/std_frame_deadline.bin",
        ReadBack::WarmUp,
        |f, chunk| {
            let wrote =
                std::os::seraph::with_call_deadline(std::time::Instant::now(), || f.write(chunk));
            let err = wrote.expect_err("a frame write under a passed call deadline was sent");
            assert_eq!(
                err.kind(),
                std::io::ErrorKind::TimedOut,
                "std_frame_write_past_deadline: the write failed {err}"
            );
        },
    );
    assert_eq!(
        (calls_written, calls_dropped),
        (1, 2),
        "std_frame_write_past_deadline: {FRAME_WRITES} writes past the deadline made \
         {calls_written} write-frame memmgr calls, and with the drop {calls_dropped}"
    );
    assert!(
        now <= base,
        "std_frame_write_past_deadline: charge {now} pages after {FRAME_WRITES} writes past the \
         deadline, the File's drop and {rechecks} rechecks, above the baseline {base} (right \
         after the writes: {written} pages)"
    );
    std::os::seraph::log!(
        "std_frame_write_past_deadline: charge base={base} written={written} pages, \
         rechecks={rechecks}"
    );
}

pub fn std_read_dir_phase(_: &Caps)
{
    let d = "/data/owners/svctest/STD_RD";
    let _ = std::fs::remove_dir_all(d);
    std::fs::create_dir(d).expect("create_dir");
    std::fs::write("/data/owners/svctest/STD_RD/A.BIN", b"a").expect("A.BIN");
    std::fs::write("/data/owners/svctest/STD_RD/B.BIN", b"bb").expect("B.BIN");
    std::fs::create_dir("/data/owners/svctest/STD_RD/SUB").expect("create SUB");

    let mut saw_a = false;
    let mut saw_b = false;
    let mut saw_sub = false;
    for entry in std::fs::read_dir(d).expect("read_dir")
    {
        let entry = entry.expect("dir entry");
        let name = entry.file_name();
        let name_str = name.to_str().expect("utf-8 name");
        assert_ne!(name_str, ".", "`.` must be filtered");
        assert_ne!(name_str, "..", "`..` must be filtered");
        let ft = entry.file_type().expect("file_type");
        match name_str
        {
            "A.BIN" =>
            {
                assert!(ft.is_file());
                let md = entry.metadata().expect("metadata A.BIN");
                assert_eq!(md.len(), 1);
                saw_a = true;
            }
            "B.BIN" =>
            {
                assert!(ft.is_file());
                let md = entry.metadata().expect("metadata B.BIN");
                assert_eq!(md.len(), 2);
                saw_b = true;
            }
            "SUB" =>
            {
                assert!(ft.is_dir());
                saw_sub = true;
            }
            other => panic!("unexpected entry {other:?}"),
        }
    }
    assert!(saw_a && saw_b && saw_sub, "missing entries");

    std::fs::remove_dir_all(d).expect("cleanup");
}

pub fn std_metadata_phase(_: &Caps)
{
    let f = "/data/owners/svctest/std_md.bin";
    let _ = std::fs::remove_file(f);
    std::fs::write(f, b"meta").expect("seed");
    let md = std::fs::metadata(f).expect("metadata file");
    assert!(md.is_file());
    assert!(!md.is_dir());
    assert_eq!(md.len(), 4);

    let d = "/data/owners/svctest";
    let md_d = std::fs::metadata(d).expect("metadata dir");
    assert!(md_d.is_dir());
    assert!(!md_d.is_file());

    assert!(std::fs::exists(f).expect("exists present"));
    assert!(
        !std::fs::exists("/data/owners/svctest/__definitely_not_here__").expect("exists missing")
    );

    std::fs::remove_file(f).expect("cleanup");
}

#[expect(
    clippy::suspicious_open_options,
    clippy::nonsensical_open_options,
    clippy::ineffective_open_options,
    reason = "the phase builds the invalid `OpenOptions` combinations these lints catch, to assert \
              std rejects each with `InvalidInput`"
)]
pub fn std_open_options_invalid_phase(_: &Caps)
{
    let path = "/data/owners/svctest/__ooopt.bin";

    let no_mode = std::fs::OpenOptions::new().open(path);
    assert!(no_mode.is_err(), "open with no access mode must reject");
    assert_eq!(
        no_mode.unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );

    let append_truncate = std::fs::OpenOptions::new()
        .write(true)
        .append(true)
        .truncate(true)
        .open(path);
    assert!(append_truncate.is_err());
    assert_eq!(
        append_truncate.unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );

    let truncate_no_write = std::fs::OpenOptions::new()
        .read(true)
        .truncate(true)
        .open(path);
    assert!(truncate_no_write.is_err());
    assert_eq!(
        truncate_no_write.unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );

    let create_no_write = std::fs::OpenOptions::new()
        .read(true)
        .create(true)
        .open(path);
    assert!(create_no_write.is_err());
    assert_eq!(
        create_no_write.unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );

    let create_new_no_write = std::fs::OpenOptions::new()
        .read(true)
        .create_new(true)
        .open(path);
    assert!(create_new_no_write.is_err());
    assert_eq!(
        create_new_no_write.unwrap_err().kind(),
        std::io::ErrorKind::InvalidInput
    );
}

/// Badge of the spawner's stop SEND on the fake fs endpoint.
const FAKE_FS_STOP_BADGE: u64 = 0x5709;

/// What the fake fs answers `/a`'s `FS_READ_MEMORY`s with, in turn: the
/// refusals to lend a page that an inline read does not meet.
const FAKE_FS_REFUSALS: [u64; 3] = [
    ipc::fs_errors::OUT_OF_MEMORY,
    ipc::fs_errors::LIMIT,
    ipc::fs_errors::TOO_MANY_OPEN,
];

/// Bytes one `FS_READ` reply carries at most (fs-driver-protocol.md
/// § Label 2).
const INLINE_READ_MAX: u64 = 504;

/// The offset of each of the child's reads of `/a`, one a refusal.
const FAKE_FS_INLINE_READS: [u64; 3] = [0, INLINE_READ_MAX, 2 * INLINE_READ_MAX];

/// The byte the fake fs serves at offset `at` of `/a`.
fn fake_fs_byte(at: u64) -> u8
{
    // The remainder is below 251.
    (at % 251) as u8
}

/// Size the fake fs reports for `/a` and `/b`: two pages, so a one-page
/// read at offset 0 takes the frame path.
const FAKE_FS_FILE_SIZE: u64 = 8192;

/// Badge offset of the fake fs's open caps: node `n`'s open is badged
/// `FAKE_FS_OPEN_BASE + n`.
const FAKE_FS_OPEN_BASE: u64 = 0x100;

/// Badge of the session cap the fake fs mints for the `session-files-child`'s
/// `FS_SESSION`.
const FAKE_FS_SESSION_BADGE: u64 = 0x200;

/// Badge of the node cap the fake fs mints for `/bad`, whose `FS_SESSION` it
/// answers with a data word more than the label's reply carries.
const FAKE_FS_BAD_NODE: u64 = 3;

/// What the fake fs saw of the `session-files-child`'s requests.
#[derive(Default)]
struct FakeFsReport
{
    /// `FS_SESSION`s on `/a` and `/b` the fake fs answered.
    sessions: usize,
    /// `FS_SESSION`s on `/bad` the fake fs answered.
    bad_sessions: usize,
    /// Caps each node's `FS_OPEN` carried, by node (1 = `/a`, 2 = `/b`).
    open_caps: [Option<usize>; 2],
    /// Whether each node's `FS_OPEN` carried in `caps[0]` a copy of the
    /// session cap with `SEND` alone, by node.
    open_sessions: [Option<bool>; 2],
    /// Caps `/b`'s `FS_READ_MEMORY` carried.
    read_caps: Option<usize>,
    /// `/a`'s `FS_READ_MEMORY`s refused, each with the next of
    /// [`FAKE_FS_REFUSALS`].
    refused: usize,
    /// The offset and length of each `FS_READ` on `/a`.
    inline_reads: Vec<(u64, u64)>,
    /// The cookie of `/b`'s `FS_READ_MEMORY`.
    lent: Option<u64>,
    /// The cookie of each `FS_RELEASE_MEMORY` on `/b`'s open.
    given_back: Vec<u64>,
    /// `FS_CLOSE`s each open received, by node: the child's exit hook sends one
    /// for each `File` it never drops, while its time for them lasts.
    closes: [usize; 2],
    /// Whether the child was gone when the first `FS_CLOSE`, held unanswered,
    /// was let go; `None` when none was held.
    exited_unanswered: Option<bool>,
}

/// The std client starts one session with a driver and opens each `File` in it,
/// handing the driver a `SEND`-only copy of the session cap on its `FS_OPEN`,
/// that cap alone, and none on `FS_READ_MEMORY`. The phase serves a fake fs
/// root to a `session-files-child`, whose open of `/bad` fails `InvalidData`,
/// since the fake's `FS_SESSION` reply carries a data word too many, and which
/// then opens `/a` and `/b` in a new session and reads both.
/// The fake refuses each `FS_READ_MEMORY` of `/a`, for want of memory or at a
/// bound; std then reads the bytes with `FS_READ`. It lends the page `/b`'s
/// asks for, which std gives back once, by its cookie. The child exits through
/// `std::process::exit` holding both `File`s, so its exit hook sends one
/// `FS_CLOSE` on each open, in the time std gives all its exit's closes
/// together (runtime/ruststd/README.md § Process Entry and `StartupInfo`). A
/// close that finds no time left is left to the session's end, so a child whose
/// host ran it late may send fewer: the phase runs the child again, up to
/// [`CLOSE_ROUNDS`] times, until one sends both, and none may send an open's
/// close twice.
pub fn std_files_in_one_session_phase(_: &Caps)
{
    let closed = (0..CLOSE_ROUNDS).any(|_| {
        let (status, report) =
            run_on_fake_fs("std_files_in_one_session", SESSION_FILES_CHILD_ROLE, None);
        check_session_files(status, &report);
        report.closes == [1, 1]
    });
    assert!(
        closed,
        "the exit hook must send one FS_CLOSE on each open File: none of {CLOSE_ROUNDS} children \
         sent both"
    );
}

/// How many children a phase runs for one whose exit hook had the time for the
/// closes the phase looks for.
const CLOSE_ROUNDS: usize = 8;

/// Serve a fake fs root ([`fake_fs_serve`]) to a child of this binary in the
/// role `role` until the child has exited: its status and what the fake saw.
/// With `until_gone`, a channel whose receiver is `fake_fs_serve`'s `hold`, the
/// fake holds the child's first `FS_CLOSE` until the child is gone. `phase`
/// names the phase in a failure.
fn run_on_fake_fs(
    phase: &str,
    role: &str,
    until_gone: Option<(std::sync::mpsc::Sender<()>, std::sync::mpsc::Receiver<()>)>,
) -> (std::process::ExitStatus, FakeFsReport)
{
    use std::os::seraph::process::CommandExt;

    let (gone, hold) = until_gone.unzip();
    let ep = std::os::seraph::create_endpoint()
        .unwrap_or_else(|| panic!("{phase}: endpoint creation failed"));
    let root = syscall::cap_derive(ep, syscall::RIGHTS_EP_SEND)
        .unwrap_or_else(|e| panic!("{phase}: root SEND derive failed ({e})"));
    let stop = syscall::cap_derive_badge(ep, syscall::RIGHTS_EP_SEND, FAKE_FS_STOP_BADGE)
        .unwrap_or_else(|e| panic!("{phase}: stop SEND derive failed ({e})"));

    let server = std::thread::Builder::new()
        .name("fake_fs".into())
        .spawn(move || fake_fs_serve(ep, hold))
        .unwrap_or_else(|e| panic!("{phase}: fake fs thread spawn failed: {e}"));
    let status = std::process::Command::new("/system/tests/svctest")
        .arg(role)
        .namespace_cap(root)
        .status()
        .unwrap_or_else(|e| panic!("{phase}: spawning {role} failed: {e}"));
    if let Some(gone) = gone
    {
        let _ = gone.send(());
    }

    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
    unsafe { ipc::ipc_call(stop, &ipc::IpcMessage::new(0), ipc_buf) }
        .unwrap_or_else(|e| panic!("{phase}: stopping the fake fs failed ({e})"));
    let report = server
        .join()
        .unwrap_or_else(|_| panic!("{phase}: fake fs thread panicked"));
    let _ = syscall::cap_delete(stop);
    let _ = syscall::cap_delete(ep);
    (status, report)
}

/// Check what one `session-files-child` that exited with `status` asked the
/// fake fs, `report`: everything but that each close was sent.
fn check_session_files(status: std::process::ExitStatus, report: &FakeFsReport)
{
    assert!(
        status.success(),
        "std_files_in_one_session: session-files-child exited {status}; 2 = an open failed, \
         3 = /b's read did not return the lent page's bytes, \
         5 = a read of /a the fake lent no page for did not return its bytes, \
         6 = the open of /bad did not fail InvalidData"
    );
    assert_eq!(
        report.bad_sessions, 1,
        "the open of /bad must start one session, which its malformed reply refuses"
    );
    assert_eq!(
        report.refused,
        FAKE_FS_REFUSALS.len(),
        "each read of /a must ask for a page once"
    );
    assert_eq!(
        report.inline_reads,
        FAKE_FS_INLINE_READS.map(|at| (at, INLINE_READ_MAX)),
        "each read of /a refused a page must go on as one FS_READ"
    );
    assert_eq!(
        report.sessions, 1,
        "std must start one session with the fake fs and open both Files in it"
    );
    assert_eq!(
        report.open_caps,
        [Some(1), Some(1)],
        "each File's FS_OPEN must carry its session cap alone"
    );
    assert_eq!(
        report.open_sessions,
        [Some(true), Some(true)],
        "each File's FS_OPEN must carry a SEND-only copy of the session cap"
    );
    assert_eq!(
        report.read_caps,
        Some(0),
        "FS_READ_MEMORY must carry no cap (None: the fake saw no read of /b)"
    );
    assert_eq!(
        report.given_back,
        report.lent.into_iter().collect::<Vec<u64>>(),
        "std must give /b's page back once, by the cookie it asked for it with"
    );
    assert!(
        report.closes.iter().all(|&closes| closes <= 1),
        "the exit hook must send no open File's FS_CLOSE twice (counts for /a, /b: {:?})",
        report.closes
    );
}

/// How long the fake fs of [`std_exit_past_silent_driver_phase`] leaves the
/// child's first `FS_CLOSE` unanswered when the child does not exit: far above
/// what std gives its exit's closes.
const SILENT_CLOSE_HOLD: std::time::Duration = std::time::Duration::from_secs(60);

/// A process exits past a driver that does not answer its closes: the exit hook
/// gives the opens it closes a time of their own, whatever their number. A
/// `silent-close-child` opens `/a` and `/b` of a fake fs and exits; the fake
/// takes its first `FS_CLOSE` and neither answers it nor receives again until
/// the child is gone. The fake may receive no close within that time, on a host
/// that ran the two late: the phase runs the child again, up to
/// [`CLOSE_ROUNDS`] times, until the fake holds one.
pub fn std_exit_past_silent_driver_phase(_: &Caps)
{
    let held = (0..CLOSE_ROUNDS).any(|_| {
        let (status, report) = run_on_fake_fs(
            "std_exit_past_silent_driver",
            SILENT_CLOSE_CHILD_ROLE,
            Some(std::sync::mpsc::channel()),
        );
        assert!(
            status.success(),
            "std_exit_past_silent_driver: silent-close-child exited {status}; 2 = an open failed"
        );
        assert_ne!(
            report.exited_unanswered,
            Some(false),
            "the child must exit while its first FS_CLOSE stands unanswered"
        );
        report.exited_unanswered.is_some()
    });
    assert!(
        held,
        "the exit hook must send an FS_CLOSE: none of {CLOSE_ROUNDS} children's reached the fake fs"
    );
}

/// `silent-close-child`: open `/a` and `/b` from the fake fs root its spawner
/// delivered and exit through `std::process::exit` before they drop. Exit
/// codes: 0 as expected, 2 an open failed.
fn silent_close_child_main() -> !
{
    let open = |path| std::fs::File::open(path).unwrap_or_else(|_| std::process::exit(2));
    let _files = [open("/a"), open("/b")];
    std::process::exit(0);
}

/// `session-files-child`: open `/bad`, whose session's reply is malformed, then
/// `/a` and `/b` from the fake fs root its spawner delivered, read `/a` in
/// pieces the fake lends no page for, and read the page of `/b` it lends. Exits
/// through `std::process::exit` before the `File`s drop, so the exit hook closes
/// them. Exit codes: 0 as expected, 2 an open failed, 3 `/b`'s read did not
/// return the lent page's bytes, 5 a read of `/a` did not return its bytes, 6
/// the open of `/bad` did not fail `InvalidData`.
fn session_files_child_main() -> !
{
    use std::io::Read;

    let open = |path| std::fs::File::open(path).unwrap_or_else(|_| std::process::exit(2));
    if std::fs::File::open("/bad").map_err(|e| e.kind()).err()
        != Some(std::io::ErrorKind::InvalidData)
    {
        std::process::exit(6);
    }
    let mut a = open("/a");
    let mut b = open("/b");
    let mut buf = vec![0u8; 4096];
    for at in FAKE_FS_INLINE_READS
    {
        let n = a.read(&mut buf).unwrap_or(0);
        let want: Vec<u8> = (at..).take(n).map(fake_fs_byte).collect();
        if n as u64 != INLINE_READ_MAX || buf.get(..n) != Some(want.as_slice())
        {
            std::process::exit(5);
        }
    }
    // The lent page is a new one from memmgr, which reads as zeros.
    buf.fill(0xFF);
    let n = b.read(&mut buf).unwrap_or(0);
    if n as u64 != FAKE_FS_FRAME_BYTES || !buf.iter().take(n).all(|&byte| byte == 0)
    {
        std::process::exit(3);
    }
    std::process::exit(0);
}

/// The fake fs's `FS_SESSION` on a node: count it, delete the carried
/// handle, and reply with a session cap badged [`FAKE_FS_SESSION_BADGE`]
/// with `IDENTIFY` and a zero-rights liveness cap, and on `/bad` with a data
/// word besides.
fn fake_fs_session(ep: u64, msg: &ipc::IpcMessage, report: &mut FakeFsReport) -> ipc::IpcMessage
{
    let bad = msg.badge == FAKE_FS_BAD_NODE;
    let count = if bad
    {
        &mut report.bad_sessions
    }
    else
    {
        &mut report.sessions
    };
    *count = count
        .checked_add(1)
        .expect("fake fs: session counter overflow");
    for &cap in msg.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
    let session = syscall::cap_derive_badge(
        ep,
        syscall::RIGHTS_EP_SEND | syscall::RIGHTS_EP_IDENTIFY,
        FAKE_FS_SESSION_BADGE,
    )
    .expect("fake fs: session cap derive failed");
    let liveness = syscall::cap_derive(ep, 0).expect("fake fs: liveness cap derive failed");
    let reply = ipc::IpcMessage::builder(ipc::fs_errors::SUCCESS)
        .cap(session)
        .cap(liveness);
    if bad
    {
        reply.word(0, 0).build()
    }
    else
    {
        reply.build()
    }
}

/// The fake fs's `NS_LOOKUP`: a file node badged [`FAKE_FS_BAD_NODE`] for
/// `/bad`, and for any other path `next_badge`, which goes up by one.
fn fake_fs_lookup(ep: u64, msg: &ipc::IpcMessage, next_badge: &mut u64) -> ipc::IpcMessage
{
    // The path's bytes follow the rights word, their count in the label's
    // bits 16..32.
    let len = ((msg.label >> 16) & 0xFFFF) as usize;
    let badge = if msg.data_bytes().get(8..).and_then(|bytes| bytes.get(..len)) == Some(b"bad")
    {
        FAKE_FS_BAD_NODE
    }
    else
    {
        let badge = *next_badge;
        *next_badge = badge.checked_add(1).expect("fake fs: node badge");
        badge
    };
    // GRANT: the client's FS_SESSION on a node carries its charge handle, and
    // its FS_OPEN its session cap.
    let node = syscall::cap_derive_badge(ep, syscall::RIGHTS_EP_SEND_GRANT, badge)
        .expect("fake fs: node SEND derive failed");
    ipc::IpcMessage::builder(0)
        .word(0, namespace_protocol::NodeKind::File as u64)
        .word(1, FAKE_FS_FILE_SIZE)
        // Every path opened here (`/a`, `/b`, `/bad`) has one component.
        .word(2, 1)
        .cap(node)
        .build()
}

/// The fake fs's `FS_READ` on `/a`: record it and serve its bytes.
fn fake_fs_inline_read(msg: &ipc::IpcMessage, report: &mut FakeFsReport) -> ipc::IpcMessage
{
    let (offset, len) = (msg.word(0), msg.word(1));
    report.inline_reads.push((offset, len));
    let bytes: Vec<u8> = (offset..)
        .map(fake_fs_byte)
        .take(len.min(INLINE_READ_MAX) as usize)
        .collect();
    ipc::IpcMessage::builder(ipc::fs_errors::SUCCESS)
        .word(0, bytes.len() as u64)
        .bytes(1, &bytes)
        .build()
}

/// The fake fs's `FS_OPEN` on node 1 or 2 (the badge): record what it carried,
/// delete it, and reply with the node's open cap.
fn fake_fs_open(ep: u64, msg: &ipc::IpcMessage, report: &mut FakeFsReport) -> ipc::IpcMessage
{
    // The badge is 1 or 2, so the node's index is 0 or 1.
    let idx = usize::from(msg.badge == 2);
    let carried = msg.caps();
    *report.open_caps.get_mut(idx).expect("fake fs: node index") = Some(carried.len());
    let in_session = carried.first().is_some_and(|&cap| {
        syscall::endpoint_badge(ep, cap) == Ok(FAKE_FS_SESSION_BADGE)
            && syscall::cap_info(cap, syscall::CAP_INFO_TAG_RIGHTS)
                .is_ok_and(|tag| tag & 0xFFFF_FFFF == syscall::RIGHTS_EP_SEND)
    });
    *report
        .open_sessions
        .get_mut(idx)
        .expect("fake fs: node index") = Some(in_session);
    for &cap in carried
    {
        let _ = syscall::cap_delete(cap);
    }
    // The badge (1 or 2) lies below the base's bit, so the OR adds it.
    let open_badge = FAKE_FS_OPEN_BASE | msg.badge;
    // SEND_GRANT, as fs-driver-protocol.md § Label 18 mints it: a request on
    // the open that carries a cap (`FS_WRITE_MEMORY`) needs GRANT.
    let open = syscall::cap_derive_badge(ep, syscall::RIGHTS_EP_SEND_GRANT, open_badge)
        .expect("fake fs: open SEND derive failed");
    ipc::IpcMessage::builder(ipc::fs_errors::SUCCESS)
        .cap(open)
        .build()
}

/// Serve the fake fs on `ep` until the spawner's stop message: each
/// `NS_LOOKUP` gets a file node SEND badged 1, 2, ... in order, or
/// [`FAKE_FS_BAD_NODE`] for `/bad`, each node's
/// `FS_SESSION` a session cap badged [`FAKE_FS_SESSION_BADGE`] with
/// `IDENTIFY` and a liveness cap (a zero-rights copy of the endpoint, which
/// nothing sweeps), and each node's `FS_OPEN` an open `SEND_GRANT` badged
/// [`FAKE_FS_OPEN_BASE`] plus the node. `/b`'s `FS_READ_MEMORY` is answered
/// with a one-page frame (a read-only derivation of a page from memmgr), and
/// each `FS_RELEASE_MEMORY` on its open is recorded and answered. Each open's
/// `FS_CLOSE` is counted and answered; with `hold`, the first is first held
/// until `hold` is sent to, or for [`SILENT_CLOSE_HOLD`]. Anything else is
/// refused.
fn fake_fs_serve(ep: u64, mut hold: Option<std::sync::mpsc::Receiver<()>>) -> FakeFsReport
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let mut next_badge: u64 = 1;
    let mut frame_page = 0;
    let mut report = FakeFsReport::default();
    loop
    {
        // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
        let msg = unsafe { ipc::ipc_recv(ep, ipc_buf) }.expect("fake fs: ipc_recv failed");
        let opcode = msg.label & 0xFFFF;
        let reply = if msg.badge == FAKE_FS_STOP_BADGE
        {
            ipc::IpcMessage::new(0)
        }
        else if opcode == ipc::ns_labels::NS_LOOKUP
        {
            fake_fs_lookup(ep, &msg, &mut next_badge)
        }
        else if opcode == ipc::fs_labels::FS_SESSION
            && matches!(msg.badge, 1 | 2 | FAKE_FS_BAD_NODE)
        {
            fake_fs_session(ep, &msg, &mut report)
        }
        else if opcode == ipc::fs_labels::FS_OPEN && matches!(msg.badge, 1 | 2)
        {
            fake_fs_open(ep, &msg, &mut report)
        }
        else if opcode == ipc::fs_labels::FS_CLOSE
            && (msg.badge == FAKE_FS_OPEN_BASE + 1 || msg.badge == FAKE_FS_OPEN_BASE + 2)
        {
            // The badge is one of the two open badges, so its index is 0 or 1.
            let idx = usize::from(msg.badge == FAKE_FS_OPEN_BASE + 2);
            let closes = report.closes.get_mut(idx).expect("fake fs: open index");
            *closes = closes
                .checked_add(1)
                .expect("fake fs: close counter overflow");
            if let Some(hold) = hold.take()
            {
                report.exited_unanswered = Some(hold.recv_timeout(SILENT_CLOSE_HOLD).is_ok());
            }
            ipc::IpcMessage::new(ipc::fs_errors::SUCCESS)
        }
        else if opcode == ipc::fs_labels::FS_READ_MEMORY && msg.badge == FAKE_FS_OPEN_BASE + 1
        {
            let refusal = FAKE_FS_REFUSALS.get(report.refused).copied();
            report.refused = report.refused.checked_add(1).expect("fake fs: refusals");
            ipc::IpcMessage::new(refusal.unwrap_or(ipc::fs_errors::IO_ERROR))
        }
        else if opcode == ipc::fs_labels::FS_READ && msg.badge == FAKE_FS_OPEN_BASE + 1
        {
            fake_fs_inline_read(&msg, &mut report)
        }
        else if opcode == ipc::fs_labels::FS_READ_MEMORY && msg.badge == FAKE_FS_OPEN_BASE + 2
        {
            report.read_caps = Some(msg.caps().len());
            for &cap in msg.caps()
            {
                let _ = syscall::cap_delete(cap);
            }
            let cookie = msg.word(1);
            report.lent = Some(cookie);
            frame_page = fake_fs_page();
            let frame = syscall::cap_derive(frame_page, syscall::RIGHTS_MEM_MAP)
                .expect("fake fs: frame derive failed");
            ipc::IpcMessage::builder(ipc::fs_errors::SUCCESS)
                .word(0, FAKE_FS_FRAME_BYTES)
                .word(1, cookie)
                .word(2, 0)
                .cap(frame)
                .build()
        }
        else if opcode == ipc::fs_labels::FS_RELEASE_MEMORY && msg.badge == FAKE_FS_OPEN_BASE + 2
        {
            report.given_back.push(msg.word(0));
            ipc::IpcMessage::new(ipc::fs_errors::SUCCESS)
        }
        else
        {
            for &cap in msg.caps()
            {
                let _ = syscall::cap_delete(cap);
            }
            ipc::IpcMessage::new(ipc::fs_errors::IO_ERROR)
        };
        // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
        let _ = unsafe { ipc::ipc_reply(&reply, ipc_buf) };
        if msg.badge == FAKE_FS_STOP_BADGE
        {
            let _ = syscall::cap_delete(frame_page);
            return report;
        }
    }
}

/// Bytes of the fake fs's frame for `/b`.
const FAKE_FS_FRAME_BYTES: u64 = 64;

/// One page from memmgr for the fake fs's frame.
fn fake_fs_page() -> u64
{
    let req = ipc::IpcMessage::builder(ipc::memmgr_labels::REQUEST_MEMORY_CAPS)
        .word(0, 1)
        .build();
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
    let grant = unsafe {
        ipc::ipc_call(
            std::os::seraph::startup_info().memmgr_endpoint,
            &req,
            ipc_buf,
        )
    }
    .expect("fake fs: memmgr REQUEST_MEMORY_CAPS failed");
    *grant
        .caps()
        .first()
        .expect("fake fs: REQUEST_MEMORY_CAPS returned no cap")
}

/// The index, from 0, of the `write-child`'s `FS_WRITE_MEMORY` the fake fs
/// leaves unanswered.
const STALLED_WRITE: usize = 2;

/// The index of the one it answers `SUCCESS` without the page, which no reply
/// of § Label 12 may do.
const PAGELESS_WRITE: usize = 4;

/// Offset of the `write-child`'s inline writes, past every length the fake fs
/// answers it.
const FAR_WRITE_AT: u64 = 1 << 20;

/// Their payload, below the frame path's threshold.
const FAR_WRITE: &[u8] = b"far away";

/// The `FS_WRITE`s of the first of them the fake fs answers `EXTENDED` before
/// it takes the payload.
const EXTENDED_REPLIES: usize = 3;

/// The inline writes after it, each of which the fake answers once, with a
/// capability no `FS_WRITE` reply may carry.
const CAPPED_WRITES: usize = 2;

/// The capabilities the fake fs of [`std_frame_write_held_phase`] derives below
/// the page the first chunk lent: more than four `SYS_CAP_REVOKE`s end (256
/// each).
const HELD_DERIVES: u64 = 1200;

/// The writes of two chunks the `held-write-child` makes: more chunks than the
/// revokes that end [`HELD_DERIVES`] capabilities.
const HELD_WRITES: usize = 4;

/// What the fake fs of [`fake_write_fs_serve`] saw of its child's writes.
#[derive(Default)]
struct FakeWriteReport
{
    /// Caps each `FS_WRITE_MEMORY` carried, in order.
    write_caps: Vec<usize>,
    /// Whether the derivation the first write lent, which the fake kept, was
    /// gone by the second write.
    first_revoked: Option<bool>,
    /// `FS_CLOSE`s the open received.
    closes: usize,
    /// Whether each `FS_WRITE_MEMORY`'s page held that write's bytes
    /// ([`write_fill`]) and zeros after them, in order.
    contents: Vec<bool>,
    /// The offset and payload length of each `FS_WRITE`.
    inline_writes: Vec<(u64, u64)>,
    /// `NS_LOOKUP`s answered.
    walks: usize,
    /// `FS_TRUNCATE`s the opens received.
    truncates: usize,
    /// How many of the capabilities [`hold_lent_page`] kept still resolved as
    /// each later `FS_WRITE_MEMORY` came, in order.
    held_left: Vec<usize>,
}

/// The byte the `write-child`'s `index`-th write (from 0) fills its chunk
/// with: a different one per write, so a page that still held an earlier
/// write's bytes is told apart.
fn write_fill(index: usize) -> u8
{
    0xA0u8.wrapping_add(u8::try_from(index & 0xF).unwrap_or(0))
}

/// Map the page `cap` names read-only into svctest's own address space and
/// report whether it holds [`FRAME_CHUNK_LEN`] bytes of `fill` and zeros
/// after them, as the fs driver would read a write's chunk from it.
fn lent_page_holds(cap: u64, fill: u8) -> bool
{
    let aspace = std::os::seraph::startup_info().self_aspace;
    let range = std::os::seraph::reserve_pages(1).expect("fake fs: reserve_pages failed");
    let va = range.va_start();
    // SAFETY: `range` is a fresh page reservation from the per-process arena,
    // owned here: VA no Rust object or IPC page occupies.
    let mapped =
        unsafe { std::os::seraph::mem_map_funded(cap, aspace, va, 0, 1, syscall::MAP_READ) }
            .is_ok();
    let holds = mapped && {
        // SAFETY: `va` was just mapped readable for one page, which nothing
        // writes while this shared view of it lives: its owner is blocked in
        // the call this fake has not answered.
        let page = unsafe {
            core::slice::from_raw_parts(
                va as *const u8,
                usize::try_from(syscall_abi::PAGE_SIZE).unwrap_or(0),
            )
        };
        let (chunk, tail) = page.split_at(FRAME_CHUNK_LEN);
        chunk.iter().all(|&b| b == fill) && tail.iter().all(|&b| b == 0)
    };
    if mapped
    {
        // SAFETY: `va` is the page mapped above; the slice into it is dead.
        let _ = unsafe { syscall::mem_unmap(aspace, va, 1) };
    }
    std::os::seraph::unreserve_pages(range);
    holds
}

/// A `File` keeps its write frame across writes, lends each write a fresh
/// derivation revoked once the reply settles it, and abandons the frame when
/// a call ends after the driver received it, since the driver may still copy
/// from it. The phase serves a fake fs root to a `write-child`, which writes
/// `/a` four times through the frame path. The fake keeps the first write's
/// derivation and finds it revoked at the second; it leaves the third
/// unanswered and receives again, which releases the caller with
/// `Interrupted` (core/kernel/docs/ipc-internals.md,
/// `release_unreplied_caller`), after the driver received it; the
/// child checks its write-frame memmgr calls after each step
/// ([`write_child_main`]). The fake also maps each write's page and checks
/// that it holds that write's bytes, the reused frame's and the fresh one's. A
/// fifth the fake answers `SUCCESS` without the page std lent, which std does
/// not take (services/fs/docs/fs-driver-protocol.md § Label 12). The child then
/// makes three inline writes. The fake answers the first `EXTENDED`
/// [`EXTENDED_REPLIES`] times and then takes it: std sends the same request
/// each time. It answers the second `SUCCESS` and the third `EXTENDED`, each
/// with a capability no `FS_WRITE` reply may carry (§ Label 4): std takes
/// neither and deletes both capabilities. Last, the child opens `/e` twice to
/// truncate it: std sends `FS_TRUNCATE` although the walk read a size of 0,
/// since the file can have grown after it, and takes no `FS_TRUNCATE` reply
/// that carries a capability, which it deletes, as it does the one of each
/// `FS_CLOSE` reply.
pub fn std_frame_write_interrupted_phase(_: &Caps)
{
    let (status, report) = run_write_child(WRITE_CHILD_ROLE, |ep| {
        let mut kept = 0;
        let report = fake_write_fs_serve(ep, |msg, report| {
            fake_write_memory(ep, msg, report, &mut kept)
        });
        let _ = syscall::cap_delete(kept);
        report
    });

    assert!(
        status.success(),
        "std_frame_write_interrupted: write-child exited {status}; 2 = the open failed, \
         3/5/9 = a write the fake answered failed, 7 = the unanswered write succeeded, \
         4/6/8/10/11 = its write-frame memmgr calls after the 1st, 2nd, 3rd and 4th write and \
         the drop were not 1, 1, 1, 2, 3, 12 = the inline write failed, 13 = the inline writes \
         left the child more capabilities, 14 = the truncating open failed, 15 = a malformed \
         FS_TRUNCATE reply was taken or its capability kept, 16 = a reply without the lent page \
         was taken, 17 = an FS_WRITE reply with a capability was taken"
    );
    assert_eq!(
        report.write_caps,
        [1, 1, 1, 1, 1],
        "each FS_WRITE_MEMORY must carry one derivation of the frame"
    );
    assert_eq!(
        report.first_revoked,
        Some(true),
        "the derivation a write lent must be revoked once its reply settles it"
    );
    assert_eq!(
        report.contents,
        [true, true, true, true, true],
        "each FS_WRITE_MEMORY's page must hold that write's bytes and zeros after them"
    );
    assert_eq!(
        report.inline_writes,
        [(FAR_WRITE_AT, FAR_WRITE.len() as u64); EXTENDED_REPLIES + 1 + CAPPED_WRITES],
        "each EXTENDED answer to FS_WRITE must be met with the same request, and one with a \
         capability with none"
    );
    assert_eq!(
        report.truncates, 2,
        "each truncating open must send FS_TRUNCATE, whatever size its walk read"
    );
    assert_eq!(report.closes, 3, "each open must be closed by one FS_CLOSE");
}

/// Spawn svctest as `role` on a fake fs root that `serve` answers, on a thread of
/// its own, until the child has exited and a stop message is sent. Returns the
/// child's exit status and what `serve` saw.
fn run_write_child(
    role: &str,
    serve: impl FnOnce(u64) -> FakeWriteReport + Send + 'static,
) -> (std::process::ExitStatus, FakeWriteReport)
{
    use std::os::seraph::process::CommandExt;

    let ep = std::os::seraph::create_endpoint().expect("write child: endpoint creation failed");
    let root = syscall::cap_derive(ep, syscall::RIGHTS_EP_SEND)
        .expect("write child: root SEND derive failed");
    let stop = syscall::cap_derive_badge(ep, syscall::RIGHTS_EP_SEND, FAKE_FS_STOP_BADGE)
        .expect("write child: stop SEND derive failed");

    let server = std::thread::Builder::new()
        .name("fake_write_fs".into())
        .spawn(move || serve(ep))
        .expect("write child: fake fs thread spawn failed");
    let status = std::process::Command::new("/system/tests/svctest")
        .arg(role)
        .namespace_cap(root)
        .status()
        .expect("write child: spawn failed");

    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
    unsafe { ipc::ipc_call(stop, &ipc::IpcMessage::new(0), ipc_buf) }
        .expect("write child: stopping the fake fs failed");
    let report = server.join().expect("write child: fake fs thread panicked");
    let _ = syscall::cap_delete(stop);
    let _ = syscall::cap_delete(ep);
    (status, report)
}

/// A driver that keeps more below a `File`'s write frame than one
/// `SYS_CAP_REVOKE` ends does not choose how long a write takes, and the `File`
/// goes on. The fake fs derives [`HELD_DERIVES`] capabilities below the page the
/// first chunk of the `held-write-child` lends, then answers as if it had given
/// the page back (services/fs/docs/fs-driver-protocol.md § Label 12 forbids
/// both). When the second chunk comes, most of them must still be there: the
/// first ended with one call. When the last comes, none must be: each chunk's
/// call goes on where the one before stopped. The child checks that its writes
/// all succeed on one frame ([`held_write_child_main`]).
pub fn std_frame_write_held_phase(_: &Caps)
{
    assert!(
        std::os::seraph::fund_cspace_slot_budget(
            std::os::seraph::startup_info().self_cspace,
            HELD_DERIVES
        ),
        "std_frame_write_held: no slots for {HELD_DERIVES} derivations"
    );
    let (status, report) = run_write_child(HELD_WRITE_CHILD_ROLE, |ep| {
        let mut held = Vec::new();
        let report = fake_write_fs_serve(ep, |msg, report| {
            Some(hold_lent_page(ep, msg, report, &mut held))
        });
        for cap in held
        {
            let _ = syscall::cap_delete(cap);
        }
        report
    });
    assert!(
        status.success(),
        "std_frame_write_held: held-write-child exited {status}; 2 = the open failed, 3 = a write \
         was not taken whole, 4 = the writes did not make one write-frame memmgr call, 5 = the \
         drop did not make one more"
    );
    assert_eq!(
        report.write_caps,
        [1; HELD_WRITES * 2],
        "each chunk must lend its page"
    );
    let half = usize::try_from(HELD_DERIVES / 2).unwrap_or(usize::MAX);
    assert!(
        report.held_left.first().is_some_and(|&left| left > half),
        "a chunk must end what its driver kept with one revoke call, not to the last: {:?} left \
         of {HELD_DERIVES}",
        report.held_left
    );
    assert_eq!(
        report.held_left.last(),
        Some(&0),
        "the later chunks' revokes must end what the first left: {:?}",
        report.held_left
    );
}

/// The fake fs's `FS_WRITE_MEMORY` in [`std_frame_write_held_phase`]. The first
/// time, keep the page's capability and derive [`HELD_DERIVES`] from it, all
/// into `held`, and answer that the chunk is written, with a zero-rights copy of
/// `ep` in the place of the page. Later, count what is left of `held` and answer
/// with the page, as a driver that keeps to the protocol does.
fn hold_lent_page(
    ep: u64,
    msg: &ipc::IpcMessage,
    report: &mut FakeWriteReport,
    held: &mut Vec<u64>,
) -> ipc::IpcMessage
{
    let first = report.write_caps.is_empty();
    report.write_caps.push(msg.caps().len());
    let taken = ipc::IpcMessage::builder(ipc::fs_errors::SUCCESS).word(0, msg.word(1));
    let Some(&page) = msg.caps().first()
    else
    {
        return taken.build();
    };
    if !first
    {
        let left = held
            .iter()
            .filter(|&&cap| syscall::cap_info(cap, syscall::CAP_INFO_TAG_RIGHTS).is_ok())
            .count();
        report.held_left.push(left);
        return taken.cap(page).build();
    }
    held.push(page);
    for _ in 0..HELD_DERIVES
    {
        held.push(
            syscall::cap_derive(page, syscall_abi::RIGHTS_MEM_MAP)
                .expect("fake fs: derive below the lent page failed"),
        );
    }
    let back = syscall::cap_derive(ep, 0).expect("fake fs: reply cap derive failed");
    taken.cap(back).build()
}

/// `held-write-child`: open `/a` for writing from the fake fs root its spawner
/// delivered, and make [`HELD_WRITES`] writes of two chunks through the frame
/// path, the first of which the fake holds. Exit codes: 0 as expected, 2 the
/// open failed, 3 a write did not return both chunks' bytes, 4 the writes did
/// not make one write-frame memmgr call, 5 the drop did not make one more.
fn held_write_child_main() -> !
{
    use std::io::Write;

    let calls = std::os::seraph::fs::write_frame_memmgr_calls;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .open("/a")
        .unwrap_or_else(|_| std::process::exit(2));
    let start = calls();
    let page = usize::try_from(syscall_abi::PAGE_SIZE).unwrap_or(0);
    let chunks = vec![0x5Au8; page.saturating_mul(2)];
    for _ in 0..HELD_WRITES
    {
        if !matches!(f.write(&chunks), Ok(n) if n == chunks.len())
        {
            std::process::exit(3);
        }
    }
    if calls().wrapping_sub(start) != 1
    {
        std::process::exit(4);
    }
    drop(f);
    if calls().wrapping_sub(start) != 2
    {
        std::process::exit(5);
    }
    std::process::exit(0);
}

/// `write-child`: open `/a` for writing from the fake fs root its spawner
/// delivered and make four frame-path writes, checking its write-frame
/// memmgr calls (`std::os::seraph::fs::write_frame_memmgr_calls`) after each:
/// the first takes a frame (1), the second reuses it (1), the third, which the
/// fake leaves unanswered, fails and abandons it (1), the fourth takes a fresh
/// one (2), and the drop returns only that one (3). Before the drop it makes a
/// fifth, whose answer lacks the page, and writes [`FAR_WRITE`] inline at
/// [`FAR_WRITE_AT`] three times, the last two answered with a capability, and
/// counts its capabilities around those three. After the drop it opens `/e`
/// twice to truncate it. Exit codes: 0 as expected, 2 the open failed, 3, 5 and
/// 9 an answered write failed, 7 the unanswered write succeeded, 4, 6, 8, 10
/// and 11 a count after the 1st, 2nd, 3rd and 4th write and the drop was wrong,
/// 12 the first inline write failed, 13 the three left more capabilities than
/// before them, or their count could not be read, 14 the first truncating open
/// of `/e` failed, 15 the second, whose truncation the fake answers with a
/// capability, did not fail with `InvalidData` or left the child more
/// capabilities, 16 the fifth write did not fail with `InvalidData`, 17 the
/// second or third inline write did not.
fn write_child_main() -> !
{
    use std::io::{Seek, SeekFrom, Write};

    let calls = std::os::seraph::fs::write_frame_memmgr_calls;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .open("/a")
        .unwrap_or_else(|_| std::process::exit(2));
    let start = calls();
    let made = || calls().wrapping_sub(start);
    let wrote = |f: &mut std::fs::File, index: usize| {
        let chunk = vec![write_fill(index); FRAME_CHUNK_LEN];
        matches!(f.write(&chunk), Ok(n) if n == FRAME_CHUNK_LEN)
    };
    // Per write: whether the fake answers it, the exit code of a write that
    // went otherwise, the calls wanted after it, and the exit code of a count
    // that differs.
    let steps: [(bool, i32, u64, i32); 4] = [
        (true, 3, 1, 4),
        (true, 5, 1, 6),
        (false, 7, 1, 8),
        (true, 9, 2, 10),
    ];
    for (index, (answered, write_code, want, count_code)) in steps.into_iter().enumerate()
    {
        if wrote(&mut f, index) != answered
        {
            std::process::exit(write_code);
        }
        if made() != want
        {
            std::process::exit(count_code);
        }
    }
    let pageless = f.write(&vec![write_fill(PAGELESS_WRITE); FRAME_CHUNK_LEN]);
    if !matches!(pageless, Err(e) if e.kind() == std::io::ErrorKind::InvalidData)
    {
        std::process::exit(16);
    }
    let slots = || {
        let cspace = std::os::seraph::startup_info().self_cspace;
        syscall::cap_info(cspace, syscall_abi::CAP_INFO_CSPACE_USED)
            .unwrap_or_else(|_| std::process::exit(13))
    };
    let held = slots();
    if f.seek(SeekFrom::Start(FAR_WRITE_AT)).is_err()
        || !matches!(f.write(FAR_WRITE), Ok(n) if n == FAR_WRITE.len())
    {
        std::process::exit(12);
    }
    for _ in 0..CAPPED_WRITES
    {
        let capped = f
            .seek(SeekFrom::Start(FAR_WRITE_AT))
            .and_then(|_| f.write(FAR_WRITE));
        if !matches!(capped, Err(e) if e.kind() == std::io::ErrorKind::InvalidData)
        {
            std::process::exit(17);
        }
    }
    if slots() > held
    {
        std::process::exit(13);
    }
    drop(f);
    if made() != 3
    {
        std::process::exit(11);
    }
    let truncated = || {
        std::fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .open("/e")
            .map(drop)
            .map_err(|e| e.kind())
    };
    if truncated().is_err()
    {
        std::process::exit(14);
    }
    let held = slots();
    if truncated() != Err(std::io::ErrorKind::InvalidData) || slots() > held
    {
        std::process::exit(15);
    }
    std::process::exit(0);
}

/// The fake fs's `FS_WRITE_MEMORY` on `/a`'s open, the `index`-th from 0:
/// record the caps it carried, keep the first write's derivation in `kept` and,
/// at the second, record whether it is gone. Returns the reply, whose one cap
/// is a zero-rights copy of `ep` in the place of the page, or none for the
/// write at [`PAGELESS_WRITE`]; `None` for the write at [`STALLED_WRITE`],
/// which is left unanswered.
fn fake_write_memory(
    ep: u64,
    msg: &ipc::IpcMessage,
    report: &mut FakeWriteReport,
    kept: &mut u64,
) -> Option<ipc::IpcMessage>
{
    let index = report.write_caps.len();
    report.write_caps.push(msg.caps().len());
    report.contents.push(
        msg.caps()
            .first()
            .is_some_and(|&cap| lent_page_holds(cap, write_fill(index))),
    );
    for (i, &cap) in msg.caps().iter().enumerate()
    {
        if index == 0 && i == 0
        {
            *kept = cap;
        }
        else
        {
            let _ = syscall::cap_delete(cap);
        }
    }
    if index == 1
    {
        report.first_revoked =
            Some(syscall::cap_info(*kept, syscall::CAP_INFO_TAG_RIGHTS).is_err());
        let _ = syscall::cap_delete(*kept);
        *kept = 0;
    }
    (index != STALLED_WRITE).then(|| {
        let taken = ipc::IpcMessage::builder(ipc::fs_errors::SUCCESS).word(0, msg.word(1));
        if index == PAGELESS_WRITE
        {
            taken.build()
        }
        else
        {
            let back = syscall::cap_derive(ep, 0).expect("fake fs: reply cap derive failed");
            taken.cap(back).build()
        }
    })
}

/// The fake fs's `FS_WRITE` on `/a`'s open: record it and answer the first
/// [`EXTENDED_REPLIES`] `EXTENDED`, each with a longer length, the next as
/// taken whole, one more so and the last `EXTENDED`, these two with a
/// capability, a zero-rights copy of `ep`, that the protocol does not allow.
fn fake_inline_write(
    ep: u64,
    msg: &ipc::IpcMessage,
    report: &mut FakeWriteReport,
) -> ipc::IpcMessage
{
    let earlier = report.inline_writes.len();
    let len = msg.label >> 16;
    report.inline_writes.push((msg.word(0), len));
    let capped = earlier.checked_sub(EXTENDED_REPLIES + 1);
    let (label, word) = if earlier < EXTENDED_REPLIES
    {
        // Fewer than three earlier ones, so the OR adds 512 bytes for each.
        (
            ipc::fs_errors::EXTENDED,
            FAKE_FS_FILE_SIZE | ((earlier as u64) << 9),
        )
    }
    else if capped == Some(1)
    {
        (ipc::fs_errors::EXTENDED, FAKE_FS_FILE_SIZE)
    }
    else
    {
        (ipc::fs_errors::SUCCESS, len)
    };
    let reply = ipc::IpcMessage::builder(label).word(0, word);
    if capped.is_some()
    {
        let extra = syscall::cap_derive(ep, 0).expect("fake fs: extra cap derive failed");
        reply.cap(extra).build()
    }
    else
    {
        reply.build()
    }
}

/// A `SUCCESS` reply that carries a zero-rights copy of `ep`, for a request
/// whose success carries no capability.
fn success_with_a_cap(ep: u64) -> ipc::IpcMessage
{
    let extra = syscall::cap_derive(ep, 0).expect("fake fs: extra cap derive failed");
    ipc::IpcMessage::builder(ipc::fs_errors::SUCCESS)
        .cap(extra)
        .build()
}

/// Serve the fake fs of [`run_write_child`]'s phases on `ep` until the
/// spawner's stop message: `/a`'s lookup, session and open as
/// [`fake_fs_serve`] answers them, each `FS_WRITE_MEMORY` on its open with what
/// `write_memory` returns, or not at all for `None`, each `FS_WRITE` as
/// [`fake_inline_write`] says, its first `FS_TRUNCATE` by its label alone, and a later one and its
/// `FS_CLOSE` with a capability neither may carry, both counted. `/e` is served
/// as `/a` is, but its walk gives it no bytes. An unanswered write's caller is
/// released by the next receive. Anything else is refused.
fn fake_write_fs_serve(
    ep: u64,
    mut write_memory: impl FnMut(&ipc::IpcMessage, &mut FakeWriteReport) -> Option<ipc::IpcMessage>,
) -> FakeWriteReport
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let mut opens = FakeFsReport::default();
    let mut report = FakeWriteReport::default();
    loop
    {
        // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
        let msg = unsafe { ipc::ipc_recv(ep, ipc_buf) }.expect("fake fs: ipc_recv failed");
        let opcode = msg.label & 0xFFFF;
        let reply = if msg.badge == FAKE_FS_STOP_BADGE
        {
            ipc::IpcMessage::new(0)
        }
        else if opcode == ipc::ns_labels::NS_LOOKUP
        {
            let node = syscall::cap_derive_badge(ep, syscall::RIGHTS_EP_SEND_GRANT, 1)
                .expect("fake fs: node SEND derive failed");
            // The first walk is `/a`'s, the later ones `/e`'s, whose size a
            // walk reads as 0.
            let size = if report.walks == 0
            {
                FAKE_FS_FILE_SIZE
            }
            else
            {
                0
            };
            report.walks = report.walks.checked_add(1).expect("fake fs: walks");
            ipc::IpcMessage::builder(0)
                .word(0, namespace_protocol::NodeKind::File as u64)
                .word(1, size)
                // Both paths opened here, `/a` and `/e`, have one component.
                .word(2, 1)
                .cap(node)
                .build()
        }
        else if opcode == ipc::fs_labels::FS_SESSION && msg.badge == 1
        {
            fake_fs_session(ep, &msg, &mut opens)
        }
        else if opcode == ipc::fs_labels::FS_OPEN && msg.badge == 1
        {
            fake_fs_open(ep, &msg, &mut opens)
        }
        else if opcode == ipc::fs_labels::FS_CLOSE && msg.badge == FAKE_FS_OPEN_BASE + 1
        {
            report.closes = report
                .closes
                .checked_add(1)
                .expect("fake fs: close counter overflow");
            success_with_a_cap(ep)
        }
        else if opcode == ipc::fs_labels::FS_TRUNCATE && msg.badge == FAKE_FS_OPEN_BASE + 1
        {
            report.truncates = report
                .truncates
                .checked_add(1)
                .expect("fake fs: truncate counter overflow");
            if report.truncates == 1
            {
                ipc::IpcMessage::new(ipc::fs_errors::SUCCESS)
            }
            else
            {
                success_with_a_cap(ep)
            }
        }
        else if opcode == ipc::fs_labels::FS_WRITE_MEMORY && msg.badge == FAKE_FS_OPEN_BASE + 1
        {
            match write_memory(&msg, &mut report)
            {
                Some(reply) => reply,
                None => continue,
            }
        }
        else if opcode == ipc::fs_labels::FS_WRITE && msg.badge == FAKE_FS_OPEN_BASE + 1
        {
            fake_inline_write(ep, &msg, &mut report)
        }
        else
        {
            for &cap in msg.caps()
            {
                let _ = syscall::cap_delete(cap);
            }
            ipc::IpcMessage::new(ipc::fs_errors::IO_ERROR)
        };
        // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
        let _ = unsafe { ipc::ipc_reply(&reply, ipc_buf) };
        if msg.badge == FAKE_FS_STOP_BADGE
        {
            return report;
        }
    }
}
