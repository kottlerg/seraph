// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/logd/src/pstore.rs

//! The persistent-store sink (`services/logd/docs/sinks.md` § Persistent
//! store): the region logd maps from its bootstrap slot 8, the ring of
//! records it keeps there (`logd_codec::pstore`), the previous boot's
//! records it shows at its start, and the orderly clear.
//!
//! The thread that owns logd's state alone touches the ring: the main thread
//! at the start ([`start`]), then the owner thread, which writes every entry
//! the sink shows as the step that retained it ends ([`write`], from
//! `LogdState::retained`), before the step's reply leaves. So a line whose
//! send returned is in RAM a warm reset keeps, whatever then becomes of the
//! boot. The sink has no writer thread, no mark in the journal, and holds
//! no sender, flush or kernel read.

use core::fmt::Write;
use core::sync::atomic::{Ordering, fence};

use ipc::log_query::{ENTRY_RECORD, ENTRY_TEXT};
use ipc::log_record::Record;
use ipc::stream_labels::{LEVEL_NOTICE, LEVEL_WARN};
use logd_codec::pstore::{
    END_TEXT, Entry, Found, HEADER_INVALID_TEXT, Header, RING_OFFSET, Step, Walk, Words, Writer,
    follow_text, found, unreadable_text,
};
use logd_slot_table::{EntryKind, HistoryEntry, PreviousSender, SlotTable};
use shmem::{Load, PeerMemory};

use crate::{LogdState, SerialFmt, push_own, retain_own};

/// The region, mapped in logd's address space for logd's life: the ring's
/// 64-bit words from [`RING_OFFSET`]. Only the thread that owns logd's state
/// holds it.
pub struct Region
{
    /// The ring's address: the mapping's, past the kernel's header page.
    ring: u64,
    /// The ring's length in words.
    words: usize,
}

/// Why logd keeps no ring: the line it retains at warning.
enum MapFault
{
    /// The capability names fewer bytes than the kernel's page and a ring.
    Short(u64),
    /// No VA is left for the region.
    NoRoom,
    /// The kernel refused the map, with this error.
    Refused(i64),
    /// The kernel's header is not `syscall_abi::PstoreHeader`'s layout.
    Header,
}

/// The capability's region mapped whole, and the kernel's count of this
/// boot from its header (`syscall_abi::PstoreHeader::boot_count`). Every
/// mapping of the region writes through to memory
/// (`core/kernel/src/mm/pstore.rs`), so logd asks for no cache attribute.
fn map(cap: u64) -> Result<(Region, u64), MapFault>
{
    let page = syscall_abi::PAGE_SIZE;
    let bytes = syscall::cap_info(cap, syscall::CAP_INFO_MEMORY_SIZE).unwrap_or(0);
    let ring_bytes = bytes.saturating_sub(RING_OFFSET as u64);
    let Ok(words) = usize::try_from(ring_bytes / 8)
    else
    {
        return Err(MapFault::Short(bytes));
    };
    if !bytes.is_multiple_of(page) || ring_bytes < logd_codec::pstore::RING_BYTES_MIN as u64
    {
        return Err(MapFault::Short(bytes));
    }
    let pages = bytes / page;
    let range = std::os::seraph::reserve_pages(pages).map_err(|_| MapFault::NoRoom)?;
    let va = range.va_start();
    let aspace = std::os::seraph::startup_info().self_aspace;
    // SAFETY: `range` is a fresh reservation of `pages` pages from the
    // per-process arena: VA no Rust object or IPC page occupies. It is never
    // returned, refused map or not, so nothing else is placed there.
    unsafe { std::os::seraph::mem_map_funded(cap, aspace, va, 0, pages, syscall::MAP_WRITABLE) }
        .map_err(MapFault::Refused)?;
    // SAFETY: the mapping covers `[va, va + bytes)`, `bytes` past the kernel's
    // page, for logd's life, and logd stores nothing below `RING_OFFSET`.
    let page = unsafe { PeerMemory::new(va as *const u8, RING_OFFSET) };
    // The header's first three words, each loaded once.
    let word = |index: usize| {
        page.load_u64(index.saturating_mul(8), Load::Relaxed)
            .map_err(|_| MapFault::Header)
    };
    let (magic, version, boot_count) = (word(0)?, word(1)?, word(2)?);
    if magic != syscall_abi::PSTORE_MAGIC
        || version != u64::from(syscall_abi::PSTORE_HEADER_VERSION)
    {
        return Err(MapFault::Header);
    }
    let region = Region {
        ring: va.saturating_add(RING_OFFSET as u64),
        words,
    };
    Ok((region, boot_count))
}

impl Region
{
    /// The ring to read. Another holder of the region (svcmgr keeps a
    /// writable capability to it) may write it meanwhile.
    fn memory(&self) -> PeerMemory<'_>
    {
        // SAFETY: the mapping `map` made covers the ring's `words` words and
        // is logd's for its life. logd stores to it only in `store`, which
        // borrows the region exclusively, so not while the value lives, and
        // forms no reference over it.
        unsafe { PeerMemory::new(self.ring as *const u8, self.words.saturating_mul(8)) }
    }

    /// A copy of the ring's bytes, each read once; `None` when logd has no
    /// memory for it.
    fn copy(&self) -> Option<Vec<u8>>
    {
        let memory = self.memory();
        let mut out = Vec::new();
        out.try_reserve_exact(memory.len()).ok()?;
        out.resize(memory.len(), 0);
        memory.read(0, &mut out).ok()?;
        Some(out)
    }
}

impl Words for Region
{
    fn len(&self) -> usize
    {
        self.words
    }

    fn load(&self, index: usize) -> u64
    {
        // One atomic load; the ring is 8-aligned from a page-aligned base, so
        // only an index past it is refused.
        self.memory()
            .load_u64(index.saturating_mul(8), Load::Relaxed)
            .unwrap_or(0)
    }

    fn store(&mut self, index: usize, word: u64)
    {
        if index >= self.words
        {
            return;
        }
        let at = (self.ring as *mut u64).wrapping_add(index);
        // SAFETY: `index` is below the ring's words, all of which the mapping
        // `map` made covers, 8-aligned from a page-aligned base; the mapping
        // is logd's for its life and holds no Rust object, and the thread that
        // owns logd's state is the only one that holds the region, so no
        // access of logd races this one. Volatile: the store must reach the
        // memory the next boot reads, and in the order `Writer` makes it.
        unsafe { core::ptr::write_volatile(at, word) };
    }

    fn fence(&mut self)
    {
        // x86-64 `mfence`, RISC-V `fence rw,rw`: every store before it
        // reaches the write-through mapping before any after it.
        fence(Ordering::SeqCst);
    }
}

/// The sink, in the owner's state ([`LogdState::pstore`]).
pub struct Sink
{
    region: Region,
    writer: Writer,
    /// The `seq` of the next entry the sink writes or passes.
    pub next: u64,
    /// Entries the sink has dropped since logd started, which `SINK_LIST`
    /// reports: those the journal evicted before a step wrote them, and
    /// those no record holds.
    pub drops: u64,
    /// Whether an orderly end cleared the ring ([`end`]): the sink writes
    /// nothing more of the boot, so the next boot shows none of it, until
    /// a resume reopens it ([`resume`]).
    pub ended: bool,
    /// The kernel's count of this boot, under which the ring is opened.
    boot: u64,
}

/// Map the region of `cap` (bootstrap slot 8; 0 for none), read what the
/// ring holds against this boot's count ([`found`]), and give the state its
/// sink: a ring this boot opened is appended to, from `relayed_end`, past
/// the handover's entries its earlier logd instance wrote, and any other is
/// opened afresh, after its records, an earlier boot's, are installed
/// ([`install_previous`]). Run by the main thread while it owns the state,
/// before the sinks open, so serial writes the previous boot's entries
/// first; the sink then writes every entry retained so far.
pub fn start(cap: u64, relayed_end: u64)
{
    if cap == 0
    {
        return;
    }
    let (mut region, boot_count) = match map(cap)
    {
        Ok(mapped) => mapped,
        Err(fault) =>
        {
            let mut line = SerialFmt::new();
            let _ = match fault
            {
                MapFault::Short(bytes) => write!(line, "pstore: region too short bytes={bytes}"),
                MapFault::NoRoom => write!(line, "pstore: no address space for the region"),
                MapFault::Refused(e) => write!(line, "pstore: region map failed err={e:#x}"),
                MapFault::Header => write!(line, "pstore: kernel header invalid"),
            };
            retain_own(LEVEL_WARN, line.as_str().as_bytes());
            return;
        }
    };
    let Some(ring) = region.copy()
    else
    {
        retain_own(LEVEL_WARN, b"pstore: no memory for the ring's copy");
        return;
    };
    let _ = crate::owned(|st| {
        let (writer, next) = match found(&ring, boot_count)
        {
            Found::ThisBoot(header) if reads_whole(&ring, &header) =>
            {
                (Writer::resume(region.words, header), relayed_end)
            }
            Found::Absent | Found::ThisBoot(_) => (Writer::open(&mut region, boot_count), 0),
            Found::Invalid =>
            {
                push_own(&mut st.table, LEVEL_NOTICE, HEADER_INVALID_TEXT.as_bytes());
                (Writer::open(&mut region, boot_count), 0)
            }
            Found::Earlier { header, boots_ago } =>
            {
                install_previous(&mut st.table, &ring, &header, boots_ago);
                (Writer::open(&mut region, boot_count), 0)
            }
        };
        if let Some(writer) = writer
        {
            st.pstore = Some(Sink {
                region,
                writer,
                next,
                drops: 0,
                ended: false,
                boot: boot_count,
            });
        }
        st.retained();
    });
}

/// Whether every byte of the ring between `tail` and `head` is a readable
/// record, so a restarted logd can append after them; one that is not is
/// opened afresh.
fn reads_whole(ring: &[u8], header: &Header) -> bool
{
    let mut walk = Walk::new(ring, header);
    while walk.next_entry().is_some()
    {}
    walk.skipped() == 0
}

/// Whether a record read from the ring can be installed: a text line, or a
/// record `ipc::log_record` decodes.
fn installable(entry: &Entry<'_>) -> bool
{
    entry.kind != ENTRY_RECORD || Record::decode(entry.bytes).is_ok()
}

/// Install the records of `ring`, an earlier boot's, `boots_ago` boots
/// before this one, in `table` as `previous` entries, each in its sender's
/// previous slot (`SlotTable::install_previous_line`), between logd's two
/// notices ([`follow_text`], [`END_TEXT`]), after the count of the bytes
/// that held no readable record, when there are any ([`unreadable_text`]).
/// A ring with no record shows nothing: an orderly end left it so.
fn install_previous(table: &mut SlotTable, ring: &[u8], header: &Header, boots_ago: Option<u64>)
{
    let mut walk = Walk::new(ring, header);
    let (mut lines, mut unreadable) = (0u64, 0u64);
    loop
    {
        match walk.step()
        {
            Step::End => break,
            Step::Skip =>
            {}
            Step::Record(taken) =>
            {
                if walk.entry().is_some_and(|entry| installable(&entry))
                {
                    lines = lines.saturating_add(1);
                }
                else
                {
                    unreadable = unreadable.saturating_add(taken);
                }
            }
        }
    }
    unreadable = unreadable.saturating_add(walk.skipped());
    if unreadable > 0
    {
        push_own(
            table,
            LEVEL_NOTICE,
            unreadable_text(unreadable).as_str().as_bytes(),
        );
    }
    if lines == 0
    {
        return;
    }
    push_own(
        table,
        LEVEL_NOTICE,
        follow_text(lines, boots_ago).as_str().as_bytes(),
    );
    let mut walk = Walk::new(ring, header);
    while let Some(entry) = walk.next_entry()
    {
        let sender = PreviousSender {
            badge: entry.badge,
            name: entry.name,
            instance: entry.instance,
            owner: entry.owner,
        };
        let level = u64::from(entry.level);
        if entry.kind == ENTRY_TEXT
        {
            let _ = table.install_previous_line(sender, entry.us, level, entry.bytes);
        }
        else if let Ok(record) = Record::decode(entry.bytes)
        {
            let _ = table.install_previous_record(sender, entry.us, level, &record);
        }
    }
    push_own(table, LEVEL_NOTICE, END_TEXT.as_bytes());
}

/// Write to the ring every entry from the sink's cursor that it shows (its
/// `level` and `relayed`; never a `previous` one), in `seq` order: the end
/// of each owner step that retained an entry. An `off` sink, or one an
/// orderly end ended, follows the newest entry and writes nothing.
pub fn write(st: &mut LogdState)
{
    let LogdState {
        table,
        pstore,
        pstore_settings: settings,
        ..
    } = st;
    let Some(sink) = pstore
    else
    {
        return;
    };
    if settings.level.is_none() || sink.ended
    {
        sink.next = table.history().next_seq();
        return;
    }
    while let Some((seq, entry)) = table.history().entry_from(sink.next)
    {
        sink.drops = sink.drops.saturating_add(seq.saturating_sub(sink.next));
        sink.next = seq.saturating_add(1);
        if !settings.shows(entry.level, entry.origin)
        {
            continue;
        }
        let (name, instance) = table.name_of(entry.badge);
        let written = record_of(seq, entry, name, instance)
            .is_some_and(|record| sink.writer.append(&mut sink.region, &record));
        if !written
        {
            sink.drops = sink.drops.saturating_add(1);
        }
    }
}

/// The record of the journal's entry `seq`, `entry`, whose sender is named
/// `name`, instance `instance`; `None` for a level no record holds.
fn record_of<'a>(
    seq: u64,
    entry: &'a HistoryEntry,
    name: &'a [u8],
    instance: u32,
) -> Option<Entry<'a>>
{
    Some(Entry {
        seq,
        us: entry.us,
        badge: entry.badge,
        instance,
        level: u8::try_from(entry.level).ok()?,
        kind: if matches!(entry.kind, EntryKind::Record { .. })
        {
            ENTRY_RECORD
        }
        else
        {
            ENTRY_TEXT
        },
        origin: entry.origin,
        owner: entry.owner,
        name,
        bytes: &entry.bytes,
    })
}

/// An orderly end of the boot (`LOG_FLUSH` with `ORDERLY`,
/// `services/logd/docs/ipc-interface.md` § Flush barrier): clear the ring,
/// so the next boot shows no line of this one, and write nothing more of
/// it until a resume ([`resume`]). A second request finds the ring
/// cleared.
pub fn end(st: &mut LogdState)
{
    if let Some(sink) = st.pstore.as_mut()
        && !sink.ended
    {
        sink.writer.clear(&mut sink.region);
        sink.ended = true;
        sink.next = st.table.history().next_seq();
    }
}

/// The orderly end asked for did not happen (`LOG_FLUSH` with `RESUME`):
/// the power-off or reset returned and the boot runs on. Reopen the ring
/// under this boot's count and write to it again every entry the history
/// still holds, from the oldest, so a failure that follows is kept for the
/// next boot. A sink no end cleared is left as it is.
pub fn resume(st: &mut LogdState)
{
    if let Some(sink) = st.pstore.as_mut()
        && sink.ended
        && let Some(writer) = Writer::open(&mut sink.region, sink.boot)
    {
        let history = st.table.history();
        sink.writer = writer;
        sink.ended = false;
        sink.next = history
            .entry_from(0)
            .map_or_else(|| history.next_seq(), |(seq, _)| seq);
    }
    write(st);
}
