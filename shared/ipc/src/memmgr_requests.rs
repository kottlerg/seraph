// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/memmgr_requests.rs

//! The decoders of memmgr's requests: one for each label whose words hold more
//! than one field or a field memmgr takes only some values of. Those of a
//! variable length are the region ids a `RELEASE_MEMORY_CAPS` or a
//! `SEAL_OBJECT` names ([`region_ids`]), and the words of a `CAPTURE_CHUNKS`
//! ([`decode_capture`]), an `OBJECT_READ` ([`decode_object_read`]) and a
//! `FILL_REGION` ([`decode_fill`]). Each takes the words of a request the gate
//! admitted ([`memmgr_labels::TABLE`](crate::memmgr_labels::TABLE)), and the
//! count of its capabilities where the words describe them, and refuses words
//! that are more or fewer than the request's own fields call for. A request
//! whose one word memmgr takes any value of (a process's badge, a max, a slot
//! word) has none. Whether a named process, region, object or swap slot exists
//! is memmgr's to check. Specified in `services/memmgr/docs/ipc-interface.md`.

// Under `rustc-dep-of-std` the crate root is `no_core`, and a submodule needs
// its own prelude import (see `recv_guard.rs`).
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use core::num::NonZeroU64;

use syscall_abi::{FAULT_KIND_VM, MAP_EXECUTABLE, MAP_READ, MAP_WRITABLE, PAGE_SIZE};

use crate::badge::Rights;
use crate::memmgr_capture::REQUEST_WORDS;
use crate::memmgr_labels;

/// The most chunks a `FILL_REGION` names
/// ([`memmgr_labels::FILL_CHUNKS`]).
pub const FILL_CHUNKS: usize = memmgr_labels::FILL_CHUNKS as usize;

/// The region ids `words` name: `words[0]` their count, and exactly as many
/// words after it. `None` when the count is not the words after it.
#[must_use]
pub fn region_ids(words: &[u64]) -> Option<&[u64]>
{
    let (&count, ids) = words.split_first()?;
    (count == ids.len() as u64).then_some(ids)
}

/// A `CAPTURE_CHUNKS` request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CaptureRequest<'a>
{
    /// The memmgr badge of the process to describe.
    pub process: u64,
    /// Where the walk starts, page-aligned.
    pub cursor: u64,
    /// Where it ends, past the cursor, page-aligned.
    pub end: u64,
    /// Whether to count the pages alone (`CAPTURE_COUNT`).
    pub count: bool,
    /// Whether the last capability is the image's object handle
    /// (`CAPTURE_IMAGE`).
    pub image: bool,
    /// The page offset into the first destination capability.
    pub offset: u64,
    /// The destination pages of each destination capability: every one but the
    /// image's handle.
    pub pages: &'a [u64],
}

/// Read a `CAPTURE_CHUNKS` request of the data words `words` and `caps`
/// capabilities. `None` for a flag bit not defined, a cursor or an end off a
/// page or an end not past the cursor, no capability with `CAPTURE_IMAGE`,
/// and, past the four words, anything but nothing and no destination with
/// `CAPTURE_COUNT`, or without it the offset and one page count for each
/// destination capability.
#[must_use]
pub fn decode_capture(words: &[u64], caps: usize) -> Option<CaptureRequest<'_>>
{
    let (&[process, cursor, end, flags], rest) = words.split_first_chunk()?;
    let known = memmgr_labels::CAPTURE_COUNT | memmgr_labels::CAPTURE_IMAGE;
    if flags & !known != 0
        || end <= cursor
        || !cursor.is_multiple_of(PAGE_SIZE)
        || !end.is_multiple_of(PAGE_SIZE)
    {
        return None;
    }
    let count = flags & memmgr_labels::CAPTURE_COUNT != 0;
    let image = flags & memmgr_labels::CAPTURE_IMAGE != 0;
    let dest = caps.checked_sub(usize::from(image))?;
    let (offset, pages) = if count
    {
        (0, rest)
    }
    else
    {
        let (&offset, pages) = rest.split_first()?;
        (offset, pages)
    };
    if pages.len() != dest || (count && dest != 0)
    {
        return None;
    }
    Some(CaptureRequest {
        process,
        cursor,
        end,
        count,
        image,
        offset,
        pages,
    })
}

const _: () = core::assert!(REQUEST_WORDS == 5);

/// An `OBJECT_READ` request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjectRead<'a>
{
    /// The first object page to copy.
    pub first: u64,
    /// The page offset into the first destination capability.
    pub offset: u64,
    /// The destination pages of each destination capability: every one but the
    /// first, the object handle.
    pub pages: &'a [u64],
}

/// Read an `OBJECT_READ` request of the data words `words` and `caps`
/// capabilities: the first page, the offset, then one page count for each
/// capability after the object handle. `None` for fewer or more words, or no
/// capability.
#[must_use]
pub fn decode_object_read(words: &[u64], caps: usize) -> Option<ObjectRead<'_>>
{
    let (&[first, offset], pages) = words.split_first_chunk()?;
    (pages.len() == caps.checked_sub(1)?).then_some(ObjectRead {
        first,
        offset,
        pages,
    })
}

/// One chunk of a `FILL_REGION` request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FillChunk
{
    /// The chunk's base.
    pub va: u64,
    /// Its pages to back, bit `j` for page `j`.
    pub mask: u16,
    /// The object page its first named page takes.
    pub first: u64,
}

impl FillChunk
{
    /// The runs of consecutive pages `mask` names, each as its first page,
    /// its end and the object page its first page takes, in page order.
    pub fn runs(&self) -> impl Iterator<Item = (u32, u32, u64)> + '_
    {
        let mut at = 0u32;
        let mut taken = 0u64;
        core::iter::from_fn(move || {
            let rest = u32::from(self.mask).checked_shr(at).unwrap_or(0);
            if rest == 0
            {
                return None;
            }
            let first = at.saturating_add(rest.trailing_zeros());
            let len = rest
                .checked_shr(rest.trailing_zeros())
                .unwrap_or(0)
                .trailing_ones();
            let end = first.saturating_add(len);
            let object = self.first.saturating_add(taken);
            taken = taken.saturating_add(u64::from(len));
            at = end;
            Some((first, end, object))
        })
    }
}

/// A `FILL_REGION` request: each page a chunk's mask names takes the next
/// object page, in chunk and page order, as a snapshot's chunk descriptors lay
/// out the pages they wrote.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FillRequest
{
    chunks: [FillChunk; FILL_CHUNKS],
    len: usize,
    end: u64,
}

impl FillRequest
{
    /// The chunks, in ascending order.
    #[must_use]
    pub fn chunks(&self) -> &[FillChunk]
    {
        self.chunks.get(..self.len).unwrap_or(&[])
    }

    /// The object page past the last one a named page takes.
    #[must_use]
    pub const fn object_end(&self) -> u64
    {
        self.end
    }
}

/// Read a `FILL_REGION` request of the data words `words`: the first object
/// page, the count of chunks, then two words a chunk, its base and its mask,
/// and no more. `None` for a count of 0 or past [`FILL_CHUNKS`], a base off a
/// page or not above the one before, a mask past 16 bits, or object pages that
/// overflow; that a base is a chunk's and its mask inside the chunk is
/// memmgr's to check against the region.
#[must_use]
pub fn decode_fill(words: &[u64]) -> Option<FillRequest>
{
    let (&[first, count], rest) = words.split_first_chunk()?;
    let (pairs, odd) = rest.as_chunks::<2>();
    if !odd.is_empty()
        || pairs.is_empty()
        || pairs.len() > FILL_CHUNKS
        || count != pairs.len() as u64
    {
        return None;
    }
    let mut chunks = [FillChunk::default(); FILL_CHUNKS];
    let mut next = first;
    let mut floor: Option<u64> = None;
    for (chunk, &[va, mask]) in chunks.iter_mut().zip(pairs)
    {
        let mask = u16::try_from(mask).ok()?;
        if !va.is_multiple_of(PAGE_SIZE) || floor.is_some_and(|f| va <= f)
        {
            return None;
        }
        floor = Some(va);
        *chunk = FillChunk {
            va,
            mask,
            first: next,
        };
        next = next.checked_add(u64::from(mask.count_ones()))?;
    }
    Some(FillRequest {
        chunks,
        len: pairs.len(),
        end: next,
    })
}

/// A `REQUEST_MEMORY_CAPS` request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GrantRequest
{
    /// The pages asked for, nonzero.
    pub pages: u32,
    /// `REQUIRE_CONTIGUOUS` and `REQUEST_CHARGE_NODE`, and no other bit.
    pub flags: u32,
}

/// Read a `REQUEST_MEMORY_CAPS` request: the pages in the low half of its one
/// word and the flags in the high half, so one request asks for at most
/// `u32::MAX` pages. `None` for no page or a flag bit not defined.
#[must_use]
pub fn decode_grant(words: &[u64]) -> Option<GrantRequest>
{
    let &[word] = words
    else
    {
        return None;
    };
    let known = memmgr_labels::REQUIRE_CONTIGUOUS | memmgr_labels::REQUEST_CHARGE_NODE;
    let (pages, flags) = (word as u32, (word >> 32) as u32);
    (pages != 0 && flags & !known == 0).then_some(GrantRequest { pages, flags })
}

/// A `REGISTER_PROCESS` request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcessRequest
{
    /// The flags, within `REGISTER_FLAGS`.
    pub flags: u64,
    /// The rights the flags put into the new badge
    /// ([`memmgr_labels::register_rights`]).
    pub rights: Rights,
    /// The badge of the process whose node the new one is under, 0 for a
    /// top-level node; without meaning with `REGISTER_CHARGE_NODE`.
    pub parent: u64,
    /// The max of the new node, with `REGISTER_MAX`.
    pub max: Option<u64>,
}

/// Read a `REGISTER_PROCESS` request: the flags, the parent's badge and the
/// max. `None` for a flag bit not defined.
#[must_use]
pub fn decode_register_process(words: &[u64]) -> Option<ProcessRequest>
{
    let &[flags, parent, max] = words
    else
    {
        return None;
    };
    Some(ProcessRequest {
        flags,
        rights: memmgr_labels::register_rights(flags)?,
        parent,
        max: (flags & memmgr_labels::REGISTER_MAX != 0).then_some(max),
    })
}

/// A range of whole pages in the caller's address space: at least one, and
/// its end within the address space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageRange
{
    /// The first page's address.
    pub base: u64,
    /// The bytes of the range.
    pub len: u64,
}

impl PageRange
{
    /// The range of `len` bytes at `base`. `None` for a base or a length off
    /// a page, no page, or an end past the address space.
    fn new(base: u64, len: u64) -> Option<Self>
    {
        let whole = base.is_multiple_of(PAGE_SIZE) && len.is_multiple_of(PAGE_SIZE) && len != 0;
        (whole && base.checked_add(len).is_some()).then_some(Self { base, len })
    }
}

/// Read the range an `EXTEND_REGION`, an `UNREGISTER_REGION` or a
/// `DISCARD_RANGE` names: a base and a length, for an extension the region's
/// new one. `None` for a range that is none of whole pages ([`PageRange`]).
#[must_use]
pub fn decode_range(words: &[u64]) -> Option<PageRange>
{
    let &[base, len] = words
    else
    {
        return None;
    };
    PageRange::new(base, len)
}

/// Read a `SHRINK_REGION` request: the region's base and its new length.
/// `None` for a range [`decode_range`] refuses, or a length that is no
/// multiple of [`memmgr_labels::DEMAND_CHUNK_BYTES`].
#[must_use]
pub fn decode_shrink(words: &[u64]) -> Option<PageRange>
{
    decode_range(words).filter(|r| r.len.is_multiple_of(memmgr_labels::DEMAND_CHUNK_BYTES))
}

/// Whether `prot` is a protection a region may have: `MAP_*` bits alone, and
/// not writable and executable both.
const fn prot_allowed(prot: u64) -> bool
{
    let both = MAP_WRITABLE | MAP_EXECUTABLE;
    prot & !(MAP_READ | both) == 0 && prot & both != both
}

/// A `REGISTER_REGION` request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegionRequest
{
    /// The region's pages.
    pub range: PageRange,
    /// Its protection, `MAP_*` bits, never writable and executable both.
    pub prot: u64,
    /// Whether it is committed (`REGION_COMMIT`).
    pub commit: bool,
    /// Whether its chunks stay resident (`REGION_NO_EVICT`).
    pub no_evict: bool,
}

/// Read a `REGISTER_REGION` request: the base, the length, the protection and
/// the flags. `None` for a range that is none of whole pages
/// ([`PageRange`]), a protection bit not defined or one both writable and
/// executable, or a flag bit not defined.
#[must_use]
pub fn decode_region(words: &[u64]) -> Option<RegionRequest>
{
    let &[base, len, prot, flags] = words
    else
    {
        return None;
    };
    let known = memmgr_labels::REGION_COMMIT | memmgr_labels::REGION_NO_EVICT;
    if !prot_allowed(prot) || flags & !known != 0
    {
        return None;
    }
    Some(RegionRequest {
        range: PageRange::new(base, len)?,
        prot,
        commit: flags & memmgr_labels::REGION_COMMIT != 0,
        no_evict: flags & memmgr_labels::REGION_NO_EVICT != 0,
    })
}

/// An `ATTACH_OBJECT` request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttachRequest
{
    /// The attachment's pages.
    pub range: PageRange,
    /// Its protection, `MAP_*` bits, never writable and executable both.
    pub prot: u64,
    /// The object page its first page takes.
    pub first_page: u64,
    /// Whether a write gives the process a page of its own
    /// (`ATTACH_PRIVATE`); a shared attachment is not writable.
    pub private: bool,
}

/// Read an `ATTACH_OBJECT` request of the data words `words` and `caps`
/// capabilities, none for the zero object: the base, the length, the
/// protection, the first object page and the flags. `None` for a range that is
/// none of whole pages ([`PageRange`]), a protection bit not defined or one
/// both writable and executable, a flag bit not defined, a writable shared
/// attachment, or an executable one of the zero object.
#[must_use]
pub fn decode_attach(words: &[u64], caps: usize) -> Option<AttachRequest>
{
    let &[base, len, prot, first_page, flags] = words
    else
    {
        return None;
    };
    let private = flags & memmgr_labels::ATTACH_PRIVATE != 0;
    if !prot_allowed(prot)
        || flags & !memmgr_labels::ATTACH_PRIVATE != 0
        || (!private && prot & MAP_WRITABLE != 0)
        || (caps == 0 && prot & MAP_EXECUTABLE != 0)
    {
        return None;
    }
    Some(AttachRequest {
        range: PageRange::new(base, len)?,
        prot,
        first_page,
        private,
    })
}

/// A `MAKE_RESIDENT` or `MAKE_PRIVATE` request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcessRange
{
    /// The memmgr badge of the process.
    pub process: u64,
    /// The first address of the range, on any byte of its page.
    pub va: u64,
    /// The address past the range, above `va`.
    pub end: u64,
}

/// Read a `MAKE_RESIDENT` or `MAKE_PRIVATE` request: the process, an address
/// and a length. `None` for a length of 0 or an end past the address space.
#[must_use]
pub fn decode_process_range(words: &[u64]) -> Option<ProcessRange>
{
    let &[process, va, len] = words
    else
    {
        return None;
    };
    let end = va.checked_add(len).filter(|&end| end != va)?;
    Some(ProcessRange { process, va, end })
}

/// A `QUERY_RESIDENCY` request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResidencyRequest
{
    /// The memmgr badge of the process.
    pub process: u64,
    /// The pages to count.
    pub range: PageRange,
    /// The NUMA node to count resident pages of; that the machine has it is
    /// memmgr's to check.
    pub node: Option<u64>,
}

/// Read a `QUERY_RESIDENCY` request: the process, a base, a length and a NUMA
/// node as its number and one, 0 for none. `None` for a range that is none of
/// whole pages ([`PageRange`]).
#[must_use]
pub fn decode_residency(words: &[u64]) -> Option<ResidencyRequest>
{
    let &[process, base, len, node] = words
    else
    {
        return None;
    };
    Some(ResidencyRequest {
        process,
        range: PageRange::new(base, len)?,
        node: node.checked_sub(1),
    })
}

/// A `MARK_NO_LEND` request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoLendRequest
{
    /// The memmgr badge of the process.
    pub process: u64,
    /// The address the walk goes on from.
    pub from: u64,
}

/// Read a `MARK_NO_LEND` request: the process and any address.
#[must_use]
pub fn decode_no_lend(words: &[u64]) -> Option<NoLendRequest>
{
    let &[process, from] = words
    else
    {
        return None;
    };
    Some(NoLendRequest { process, from })
}

/// A `REGISTER_PRESSURE` request: the bits to send on each event, in the low
/// 32 bits of the Notification word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PressureRequest
{
    /// The bits of a change of the level, nonzero.
    pub level: u32,
    /// The bits of an opening of the draw room, 0 for none.
    pub draw_room: u32,
}

/// Read a `REGISTER_PRESSURE` request: the level's bits and the draw room's.
/// `None` for no level bit, or a bit of either above the low 32.
#[must_use]
pub fn decode_register_pressure(words: &[u64]) -> Option<PressureRequest>
{
    let &[level, draw_room] = words
    else
    {
        return None;
    };
    Some(PressureRequest {
        level: u32::try_from(level).ok().filter(|&bits| bits != 0)?,
        draw_room: u32::try_from(draw_room).ok()?,
    })
}

/// Read the bits a `NODE_REGISTER_LIMIT` or a `REGISTER_DONATION_END` asks
/// memmgr to send. `None` for no bit.
#[must_use]
pub fn decode_event_bits(words: &[u64]) -> Option<NonZeroU64>
{
    let &[bits] = words
    else
    {
        return None;
    };
    NonZeroU64::new(bits)
}

/// A `NODE_CREATE` or `CREATE_SUB_NODE` request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubNodeRequest
{
    /// The max asked for.
    pub max: u64,
    /// Whether the sub-node is in the system reserve (`SUB_NODE_RESERVE`).
    pub reserve: bool,
}

/// Read a `NODE_CREATE` or `CREATE_SUB_NODE` request: the max and the flags.
/// `None` for a flag bit not defined.
#[must_use]
pub fn decode_sub_node(words: &[u64]) -> Option<SubNodeRequest>
{
    let &[max, flags] = words
    else
    {
        return None;
    };
    (flags & !memmgr_labels::SUB_NODE_RESERVE == 0).then_some(SubNodeRequest {
        max,
        reserve: flags & memmgr_labels::SUB_NODE_RESERVE != 0,
    })
}

/// A `NODE_SET_RECLAIM` request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReclaimRequest
{
    /// The floor, in pages.
    pub floor: u64,
    /// The weight, within `NODE_WEIGHT_MIN..=NODE_WEIGHT_MAX`.
    pub weight: u32,
}

/// Read a `NODE_SET_RECLAIM` request: the floor and the weight. `None` for a
/// weight outside its range.
#[must_use]
pub fn decode_reclaim(words: &[u64]) -> Option<ReclaimRequest>
{
    let &[floor, weight] = words
    else
    {
        return None;
    };
    let allowed = memmgr_labels::NODE_WEIGHT_MIN..=memmgr_labels::NODE_WEIGHT_MAX;
    let weight = u32::try_from(weight).ok().filter(|w| allowed.contains(w))?;
    Some(ReclaimRequest { floor, weight })
}

/// A `SWAP_REGISTER` request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwapRegisterRequest
{
    /// The slots of the swap service's partition, nonzero.
    pub slots: u64,
    /// The bits to send on the request's Notification, when it carries one.
    pub want_bits: Option<NonZeroU64>,
}

/// Read a `SWAP_REGISTER` request of the data words `words` and `caps`
/// capabilities, the second the Notification memmgr sends on: the slots and
/// the bits, ignored without a Notification. `None` for no slot, or a
/// Notification with no bit.
#[must_use]
pub fn decode_swap_register(words: &[u64], caps: usize) -> Option<SwapRegisterRequest>
{
    let &[slots, bits] = words
    else
    {
        return None;
    };
    let want_bits = if caps > 1
    {
        Some(NonZeroU64::new(bits)?)
    }
    else
    {
        None
    };
    (slots != 0).then_some(SwapRegisterRequest { slots, want_bits })
}

/// A `SWAP_DONE` request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwapDoneRequest
{
    /// The swap slot.
    pub slot: u32,
    /// Whether the slot is written.
    pub written: bool,
}

/// Read a `SWAP_DONE` request: the slot and a status, 0 for a slot that is
/// written. `None` for a slot past 32 bits.
#[must_use]
pub fn decode_swap_done(words: &[u64]) -> Option<SwapDoneRequest>
{
    let &[slot, status] = words
    else
    {
        return None;
    };
    Some(SwapDoneRequest {
        slot: u32::try_from(slot).ok()?,
        written: status == 0,
    })
}

/// A `SWAP_RESTORE` request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwapRestoreRequest
{
    /// The slot word, whose slot and generation memmgr checks.
    pub slot_word: u64,
    /// Whether a fault the swap service holds waits on the restore.
    pub held_fault: bool,
}

/// Read a `SWAP_RESTORE` request: the slot word, and a word that is 0 for a
/// restore made ahead of any fault.
#[must_use]
pub fn decode_swap_restore(words: &[u64]) -> Option<SwapRestoreRequest>
{
    let &[slot_word, held] = words
    else
    {
        return None;
    };
    Some(SwapRestoreRequest {
        slot_word,
        held_fault: held != 0,
    })
}

/// A fault message of the kind `FAULT_KIND_VM`: the kernel's, for an access of
/// a process memmgr serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageFault
{
    /// The address accessed.
    pub va: u64,
    /// The `FAULT_ACCESS_*` bits.
    pub access: u64,
}

/// Read a fault message as a page fault: the kind, the address, the access
/// and, unread, the instruction pointer and the word a redirect adds. `None`
/// for a fault of another kind.
#[must_use]
#[inline]
pub fn decode_page_fault(words: &[u64]) -> Option<PageFault>
{
    match *words
    {
        [FAULT_KIND_VM, va, access, ..] => Some(PageFault { va, access }),
        _ => None,
    }
}

#[cfg(kani)]
mod proofs
{
    //! The contract of the decoders (`crate::property`), on every request of
    //! up to the most words each takes and one more.

    use crate::property;

    /// Any words, up to `N` of them, handed to `check`.
    fn any_words<const N: usize>(check: impl FnOnce(&[u64]))
    {
        let words: [u64; N] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= N);
        check(&words[..len]);
    }

    /// The ids of every request of up to 4 words are read exactly. The longest
    /// loop is the compare of 3 ids, byte by byte (`memcmp`), so an unwind
    /// bound of 26 covers it.
    #[kani::proof]
    #[kani::unwind(26)]
    fn every_id_list_is_read_exactly()
    {
        any_words::<4>(property::memmgr::region_ids_hold);
    }

    /// Every `CAPTURE_CHUNKS` request of up to 10 words and any capability
    /// count is read exactly. The longest loop is the compare of 5 page counts,
    /// byte by byte (`memcmp`), so an unwind bound of 42 covers it.
    #[kani::proof]
    #[kani::unwind(42)]
    fn every_capture_request_is_read_exactly()
    {
        any_words::<10>(|words| property::memmgr::capture_request_holds(words, kani::any()));
    }

    /// Every `OBJECT_READ` request of up to 6 words and any capability count
    /// is read exactly. The longest loop is the compare of 4 page counts, byte
    /// by byte (`memcmp`), so an unwind bound of 34 covers it.
    #[kani::proof]
    #[kani::unwind(34)]
    fn every_object_read_is_read_exactly()
    {
        any_words::<6>(|words| property::memmgr::object_read_holds(words, kani::any()));
    }

    /// Every `FILL_REGION` request of up to 11 words is read exactly. The
    /// longest loop is the walk of the 4 chunks, so an unwind bound of 6 covers
    /// it.
    #[kani::proof]
    #[kani::unwind(6)]
    fn every_fill_request_is_read_exactly()
    {
        any_words::<11>(property::memmgr::fill_request_holds);
    }

    /// Every request of a fixed length, of up to 6 words and any capability
    /// count, is read exactly by each decoder.
    #[kani::proof]
    #[kani::unwind(8)]
    fn every_fixed_request_is_read_exactly()
    {
        any_words::<6>(|words| property::memmgr::fixed_requests_hold(words, kani::any()));
    }

    /// The runs of every mask name its pages in order, each taking the next
    /// object page. The longest loop is the walk of the mask's 16 pages, so an
    /// unwind bound of 18 covers it.
    #[kani::proof]
    #[kani::unwind(18)]
    fn every_mask_is_split_into_its_runs()
    {
        property::memmgr::fill_runs_hold(kani::any(), kani::any());
    }
}

#[cfg(test)]
mod tests
{
    extern crate std;

    use std::vec::Vec;

    use super::*;

    // Defect caught: a count read past the words that arrived, or words past
    // the count ignored.
    #[test]
    fn an_id_list_is_its_count_and_as_many_ids()
    {
        assert_eq!(region_ids(&[2, 7, 8]), Some(&[7, 8][..]));
        assert_eq!(region_ids(&[0]), Some(&[][..]));
        assert_eq!(region_ids(&[]), None);
        assert_eq!(region_ids(&[3, 7, 8]), None);
        assert_eq!(region_ids(&[1, 7, 8]), None);
        assert_eq!(region_ids(&[u64::MAX, 7]), None);
    }

    // Defect caught: a grant of no page, or a flag memmgr does not know taken.
    #[test]
    fn a_grant_request_packs_its_pages_and_flags()
    {
        let both = memmgr_labels::REQUIRE_CONTIGUOUS | memmgr_labels::REQUEST_CHARGE_NODE;
        let word = (u64::from(both) << 32) | 7;
        let read = decode_grant(&[word]).unwrap();
        assert_eq!((read.pages, read.flags), (7, both));
        assert_eq!(decode_grant(&[u64::from(both) << 32]), None);
        assert_eq!(decode_grant(&[(1 << 34) | 7]), None);
        assert_eq!(decode_grant(&[]), None);
        assert_eq!(decode_grant(&[7, 0]), None);
    }

    #[test]
    fn a_process_request_names_a_max_only_with_its_flag()
    {
        let read = |flags| decode_register_process(&[flags, 9, 50]);
        assert_eq!(read(0).map(|r| (r.parent, r.max)), Some((9, None)));
        let max = memmgr_labels::REGISTER_MAX;
        assert_eq!(read(max).map(|r| (r.flags, r.max)), Some((max, Some(50))));
        assert_eq!(read(memmgr_labels::REGISTER_FLAGS + 1), None);
        assert_eq!(decode_register_process(&[0, 9]), None);
    }

    // Defect caught: a range off a page, empty or past the address space, or a
    // writable and executable region.
    #[test]
    fn a_region_request_out_of_form_is_refused()
    {
        let commit = memmgr_labels::REGION_COMMIT;
        let read = decode_region(&[0x1000, 0x3000, MAP_WRITABLE, commit]).unwrap();
        assert_eq!((read.range.base, read.range.len), (0x1000, 0x3000));
        assert_eq!(
            (read.prot, read.commit, read.no_evict),
            (MAP_WRITABLE, true, false)
        );
        let top = 0u64.wrapping_sub(PAGE_SIZE);
        for words in [
            [0x1001, 0x3000, 0, 0],
            [0x1000, 0x3001, 0, 0],
            [0x1000, 0, 0, 0],
            [top, PAGE_SIZE, 0, 0],
            [0x1000, 0x3000, MAP_WRITABLE | MAP_EXECUTABLE, 0],
            [0x1000, 0x3000, 8, 0],
            [0x1000, 0x3000, 0, 4],
        ]
        {
            assert_eq!(decode_region(&words), None, "{words:x?}");
        }
        assert!(decode_range(&[top - PAGE_SIZE, PAGE_SIZE]).is_some());
        assert_eq!(decode_range(&[top, PAGE_SIZE]), None);
        assert!(decode_shrink(&[0x1000, memmgr_labels::DEMAND_CHUNK_BYTES]).is_some());
        assert_eq!(decode_shrink(&[0x1000, PAGE_SIZE]), None);
    }

    // Defect caught: a shared attachment a write reaches, or an executable
    // mapping of the zero object.
    #[test]
    fn an_attachment_is_writable_when_private_and_executable_with_an_object()
    {
        let private = memmgr_labels::ATTACH_PRIVATE;
        let read = |prot, flags, caps| decode_attach(&[0x1000, 0x1000, prot, 3, flags], caps);
        assert_eq!(
            read(MAP_WRITABLE, private, 1).map(|a| (a.first_page, a.private)),
            Some((3, true))
        );
        assert_eq!(read(MAP_WRITABLE, 0, 1), None);
        assert!(read(MAP_EXECUTABLE, 0, 1).is_some());
        assert_eq!(read(MAP_EXECUTABLE, 0, 0), None);
        assert_eq!(read(MAP_WRITABLE | MAP_EXECUTABLE, private, 1), None);
        assert_eq!(read(MAP_READ, 2, 1), None);
    }

    #[test]
    fn a_process_range_ends_past_its_start()
    {
        let read = decode_process_range(&[9, 0x1008, 0x10]).unwrap();
        assert_eq!((read.process, read.va, read.end), (9, 0x1008, 0x1018));
        assert_eq!(decode_process_range(&[9, 0x1000, 0]), None);
        assert_eq!(decode_process_range(&[9, u64::MAX, 2]), None);
        let node = |n| decode_residency(&[9, 0x1000, 0x1000, n]).map(|r| r.node);
        assert_eq!((node(0), node(3)), (Some(None), Some(Some(2))));
        assert_eq!(decode_residency(&[9, 0x1008, 0x1000, 0]), None);
        let from = decode_no_lend(&[9, 0x1008]).unwrap();
        assert_eq!((from.process, from.from), (9, 0x1008));
    }

    #[test]
    fn a_pressure_registration_takes_nonzero_level_bits_and_two_32_bit_masks()
    {
        let read =
            |level, draw| decode_register_pressure(&[level, draw]).map(|r| (r.level, r.draw_room));
        assert_eq!(read(1, 2), Some((1, 2)));
        // No draw-room bits: openings are not signalled.
        assert_eq!(read(1 << 31, 0), Some((1 << 31, 0)));
        assert_eq!(read(0, 2), None);
        assert_eq!(read(1 << 32, 0), None);
        assert_eq!(read(1, 1 << 32), None);
        assert_eq!(decode_event_bits(&[0]), None);
        assert_eq!(
            decode_event_bits(&[1 << 63]).map(NonZeroU64::get),
            Some(1 << 63)
        );
    }

    #[test]
    fn a_node_request_takes_its_flags_and_a_weight_in_range()
    {
        let reserve = |flags| decode_sub_node(&[5, flags]).map(|r| (r.max, r.reserve));
        assert_eq!(reserve(0), Some((5, false)));
        assert_eq!(reserve(memmgr_labels::SUB_NODE_RESERVE), Some((5, true)));
        assert_eq!(reserve(2), None);
        let weight = |w| decode_reclaim(&[5, w]).map(|r| (r.floor, r.weight));
        let most = memmgr_labels::NODE_WEIGHT_MAX;
        assert_eq!(weight(u64::from(most)), Some((5, most)));
        assert_eq!(weight(u64::from(most) + 1), None);
        assert_eq!(weight(0), None);
        assert_eq!(weight((1 << 32) | 1), None);
    }

    // Defect caught: a Notification registered with no bit to send on it, or a
    // slot number cut to 32 bits.
    #[test]
    fn a_swap_request_names_slots_and_bits_for_its_notification()
    {
        let read = |slots, bits, caps| {
            decode_swap_register(&[slots, bits], caps).map(|r| (r.slots, r.want_bits))
        };
        assert_eq!(read(8, 0, 1), Some((8, None)));
        assert_eq!(read(8, 4, 1), Some((8, None)));
        assert_eq!(read(8, 4, 2), Some((8, NonZeroU64::new(4))));
        assert_eq!(read(8, 0, 2), None);
        assert_eq!(read(0, 4, 2), None);
        let done = |slot, status| decode_swap_done(&[slot, status]).map(|d| (d.slot, d.written));
        assert_eq!(done(3, 0), Some((3, true)));
        assert_eq!(done(3, 7), Some((3, false)));
        assert_eq!(done((1 << 32) | 3, 0), None);
    }

    // Defect caught: a restore a held fault waits on read as one made ahead,
    // or a request without its second word taken as either.
    #[test]
    fn a_restore_request_says_whether_a_held_fault_waits()
    {
        let read = |words: &[u64]| decode_swap_restore(words).map(|r| (r.slot_word, r.held_fault));
        assert_eq!(read(&[u64::MAX, 0]), Some((u64::MAX, false)));
        assert_eq!(read(&[7, 1]), Some((7, true)));
        assert_eq!(read(&[7, 1 << 63]), Some((7, true)));
        assert_eq!(read(&[7]), None);
        assert_eq!(read(&[7, 1, 0]), None);
    }

    #[test]
    fn a_fault_of_another_kind_is_no_page_fault()
    {
        let read = |kind| decode_page_fault(&[kind, 0x1008, 2, 0x40]);
        assert_eq!(
            read(FAULT_KIND_VM).map(|f| (f.va, f.access)),
            Some((0x1008, 2))
        );
        assert_eq!(read(syscall_abi::FAULT_KIND_EXCEPTION), None);
        assert_eq!(decode_page_fault(&[]), None);
    }

    // Defect caught: a destination capability with no page count, or a page
    // count with no capability, taken as a destination.
    #[test]
    fn a_capture_request_has_a_page_count_for_each_destination()
    {
        let copy = decode_capture(&[9, 0x1000, 0x3000, 0, 2, 5, 6], 2).unwrap();
        assert_eq!((copy.process, copy.cursor, copy.end), (9, 0x1000, 0x3000));
        assert_eq!((copy.count, copy.image, copy.offset), (false, false, 2));
        assert_eq!(copy.pages, [5, 6]);
        let image = memmgr_labels::CAPTURE_IMAGE;
        let words = [9, 0, 0x1000, image, 0, 5];
        let with_image = decode_capture(&words, 2).unwrap();
        assert!(with_image.image && with_image.pages == [5]);
        assert!(decode_capture(&[9, 0, 0x1000, image, 0], 0).is_none());
        assert!(decode_capture(&[9, 0, 0x1000, 0, 0, 5], 2).is_none());
        assert!(decode_capture(&[9, 0, 0x1000, 0, 0, 5], 0).is_none());
        assert!(decode_capture(&[9, 0, 0x1000, 0], 0).is_none());
    }

    #[test]
    fn a_capture_count_names_no_destination()
    {
        let count = memmgr_labels::CAPTURE_COUNT;
        let both = count | memmgr_labels::CAPTURE_IMAGE;
        assert!(decode_capture(&[9, 0, 0x1000, count], 0).unwrap().count);
        assert!(decode_capture(&[9, 0, 0x1000, both], 1).unwrap().image);
        assert!(decode_capture(&[9, 0, 0x1000, count], 1).is_none());
        assert!(decode_capture(&[9, 0, 0x1000, count, 0], 0).is_none());
        assert!(decode_capture(&[9, 0, 0x1000, count, 5], 1).is_none());
    }

    #[test]
    fn a_capture_range_or_flag_out_of_form_is_refused()
    {
        assert!(decode_capture(&[9, 0x1000, 0x1000, 0, 0], 0).is_none());
        assert!(decode_capture(&[9, 0x1001, 0x2000, 0, 0], 0).is_none());
        assert!(decode_capture(&[9, 0, 0x1fff, 0, 0], 0).is_none());
        assert!(decode_capture(&[9, 0, 0x1000, 4, 0], 0).is_none());
    }

    #[test]
    fn an_object_read_has_a_page_count_for_each_destination()
    {
        let read = decode_object_read(&[3, 1, 8, 9], 3).unwrap();
        assert_eq!((read.first, read.offset), (3, 1));
        assert_eq!(read.pages, [8, 9]);
        assert_eq!(decode_object_read(&[0, 0], 1).unwrap().pages, [0u64; 0]);
        assert!(decode_object_read(&[0, 0], 0).is_none());
        assert!(decode_object_read(&[0, 0], 2).is_none());
        assert!(decode_object_read(&[0, 0, 8], 1).is_none());
        assert!(decode_object_read(&[0], 1).is_none());
    }

    #[test]
    fn each_named_page_takes_the_next_object_page_in_chunk_and_page_order()
    {
        let fill = decode_fill(&[7, 3, 0x10000, 0b1001, 0x30000, 0xFFFF, 0x50000, 0]).unwrap();
        assert_eq!(fill.object_end(), 25);
        let named: Vec<_> = fill
            .chunks()
            .iter()
            .map(|c| (c.va, c.mask, c.first))
            .collect();
        assert_eq!(
            named,
            [(0x10000, 0b1001, 7), (0x30000, 0xFFFF, 9), (0x50000, 0, 25)]
        );
        let runs = |i: usize| fill.chunks()[i].runs().collect::<Vec<_>>();
        assert_eq!(runs(0), [(0, 1, 7), (3, 4, 8)]);
        assert_eq!(runs(1), [(0, 16, 9)]);
        assert_eq!(runs(2), []);
        let mixed = FillChunk {
            va: 0,
            mask: 0b0111_0000_1100_0010,
            first: 100,
        };
        let runs: Vec<_> = mixed.runs().collect();
        assert_eq!(runs, [(1, 2, 100), (6, 8, 101), (12, 15, 103)]);
    }

    #[test]
    fn a_fill_out_of_order_off_a_page_or_past_its_bounds_is_refused()
    {
        assert!(decode_fill(&[0, 0]).is_none());
        assert!(decode_fill(&[0, 5, 0, 1, 0x1000, 1, 0x2000, 1, 0x3000, 1, 0x4000, 1]).is_none());
        assert!(decode_fill(&[0, 2, 0x10000, 1]).is_none());
        assert!(decode_fill(&[0, 1, 0x10000, 1, 0x20000, 1]).is_none());
        assert!(decode_fill(&[0, 1, 0x10000, 1, 0]).is_none());
        assert!(decode_fill(&[0, 2, 0x20000, 1, 0x10000, 1]).is_none());
        assert!(decode_fill(&[0, 2, 0x10000, 1, 0x10000, 1]).is_none());
        assert!(decode_fill(&[0, 1, 0x10001, 1]).is_none());
        assert!(decode_fill(&[0, 1, 0x10000, 0x1_0000]).is_none());
        assert!(decode_fill(&[u64::MAX, 1, 0x10000, 1]).is_none());
        assert!(decode_fill(&[u64::MAX, 1, 0x10000, 0]).is_some());
    }
}
