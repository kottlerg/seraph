// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/thread_memory.rs

//! Integration: a debugger reads and writes another address space's memory
//! through a Thread capability (`SYS_THREAD_READ_MEM`, `SYS_THREAD_WRITE_MEM`;
//! docs/fault-handling.md § Debugging), and every path that exposes code
//! written through a data path synchronises instruction fetch
//! (docs/memory-model.md § Instruction-Fetch Coherence).
//!
//! A thread is created, never started, in a fresh address space B. Pages of
//! B are shared with ktest's own scratch VAs, so each copy is checked from
//! the other side:
//! - a read straddling a page boundary returns what ktest stored, and a
//!   write lands where ktest reads it;
//! - a read and a write at each of the 8 alignments of B's address, at
//!   lengths on both sides of a word and of a 64-byte block, move exactly
//!   their bytes, whichever units the kernel's copy takes;
//! - an unmapped page, a kernel-half address, a length of 0 or past
//!   `MAX_THREAD_MEM_COPY`, an undefined flag, and a cap without `CONTROL`
//!   are refused, the write all or nothing;
//! - a text page (mapped executable through an Execute-bearing, Write-less
//!   derived cap, as a process loader maps text, frame mapped once) refuses a
//!   write without `THREAD_MEM_TEXT` and takes one with it, and a text page
//!   whose frame ktest also maps refuses it;
//! - a text page whose frame a map marked as shared text (`MAP_SHARED_TEXT`)
//!   refuses a text write while mapped once; the mark stays while a mapping
//!   made without the flag holds the frame after the marking one is gone, and
//!   is gone with the frame's last mapping, so the frame mapped again without
//!   the flag takes the write;
//! - a page lent read-only (mapped writable through its frame's full-rights
//!   cap, then mapped again over that writable leaf through a Map-only derived
//!   cap, so the remap rewrites the leaf's grant) refuses a `mem_protect` to
//!   writable or executable through the full-rights cap of its own frame, and
//!   a text write, each `InsufficientRights`: a page goes no further than the
//!   rights of the cap that last mapped it, while the protect page, mapped
//!   read-only through a full-rights cap, turns executable;
//! - `SYS_SYSTEM_INFO(InstructionCacheSyncs)` rises across an executable
//!   `mem_map`, a `mem_protect` to executable (of a read-only page, and of a
//!   page already executable, the route for code written through a writable
//!   alias), the text write, and a data write, whose frame could be mapped
//!   executable elsewhere (the path-taken check: under QEMU a missing
//!   synchronisation does not fail);
//! - a device page (an `Mmio` page ktest maps into B through a Map-only copy)
//!   is refused (`InvalidAddress`), and still refused after a `mem_protect` of
//!   it to read-only; a `mem_protect` of it to writable or executable is
//!   refused (`InsufficientRights`), when the boot hands ktest an `Mmio`;
//! - once B is deleted, its thread is `Exited` and both calls refuse it.
//!
//! A thread in ktest's own address space reads and writes a ktest static the
//! same way, the case where the caller's space is the target's.

use syscall::{
    MAP_EXECUTABLE, MAP_READ, MAP_SHARED_TEXT, MAP_WRITABLE, cap_create_aspace, cap_create_cspace,
    cap_create_thread, cap_delete, cap_derive, mem_map, mem_protect, mem_unmap, mmio_map,
    mmio_split, system_info, thread_read_mem, thread_write_mem,
};
use syscall_abi::{
    MAX_THREAD_MEM_COPY, RIGHTS_MEM_MAP, RIGHTS_MEM_MAP_RX, RIGHTS_MMIO_MAP, RIGHTS_THREAD_OBSERVE,
    SyscallError, SystemInfoType, THREAD_MEM_TEXT,
};

use crate::{TestContext, TestResult, spawn};

const PAGE: u64 = 4096;

/// ktest scratch VA of the two shared data pages (crate docs § Scratch VAs).
const KT_DATA: u64 = 0x1_6A00_0000;
/// ktest's addresses of the bytes the straddling write covers, from 2048 bytes
/// into the data pages for `MAX_THREAD_MEM_COPY` bytes.
const STRADDLE: u64 = KT_DATA + 2048;
const STRADDLE_END: u64 = STRADDLE + MAX_THREAD_MEM_COPY as u64;
/// ktest scratch VA where the text page is written before B maps it.
const KT_TEXT: u64 = 0x1_6B00_0000;
/// ktest scratch VA of the shared text page's second mapping.
const KT_SHARED: u64 = 0x1_6C00_0000;

/// B's VA of the two data pages.
const B_DATA: u64 = 0x4000_0000;
/// B's VA of the text page (frame mapped once).
const B_TEXT: u64 = 0x4010_0000;
/// B's VA of the shared text page (frame also mapped at [`KT_SHARED`]).
const B_SHARED: u64 = 0x4020_0000;
/// B's VA of the page `mem_protect` turns executable.
const B_PROTECT: u64 = 0x4030_0000;
/// An unmapped VA of B.
const B_UNMAPPED: u64 = 0x4040_0000;
/// B's VA of the device page.
const B_DEVICE: u64 = 0x4050_0000;
/// B's VA of the page lent read-only (mapped through a Map-only cap).
const B_LENT: u64 = 0x4060_0000;
/// B's VA of the text frame's second mapping, made without the shared-text
/// flag.
const B_TEXT_ALIAS: u64 = 0x4070_0000;

/// The bytes ktest stores in the text page, then the bytes the text write
/// puts in their place; never executed.
const TEXT_OLD: [u8; 8] = [0x11; 8];
const TEXT_NEW: [u8; 8] = [0xCC; 8];

/// The static the own-space case reads, then writes.
static mut OWN: [u8; 16] = *b"thread_memory!!!";

pub fn run(ctx: &TestContext) -> TestResult
{
    own_space(ctx)?;
    let mut frames = Frames::alloc()?;
    let result = other_space(ctx, &mut frames);
    // A failure above may have left any of these spans unmapped, which the
    // unmaps tolerate.
    // SAFETY: KT_DATA is a scratch VA (crate docs § Scratch VAs), so its two
    // pages hold no Rust object or IPC page of ktest.
    unsafe { mem_unmap(ctx.aspace_cap, KT_DATA, 2) }.ok();
    // SAFETY: KT_TEXT is a scratch VA (crate docs § Scratch VAs), so the page
    // holds no Rust object or IPC page of ktest.
    unsafe { mem_unmap(ctx.aspace_cap, KT_TEXT, 1) }.ok();
    // SAFETY: KT_SHARED is a scratch VA (crate docs § Scratch VAs), so the
    // page holds no Rust object or IPC page of ktest.
    unsafe { mem_unmap(ctx.aspace_cap, KT_SHARED, 1) }.ok();
    // B was deleted by other_space, or is unreachable on its failure paths
    // only through a leaked cap; either way its mappings are gone or kept
    // with the frames, which `release` returns only on success.
    if result.is_ok()
    {
        // SAFETY: every frame was mapped only in ktest (unmapped above) and in
        // B, which other_space deleted on its success path.
        unsafe { frames.release() };
    }
    result
}

/// The frame-pool pages of the cross-space case: two data pages, the text
/// page, the shared text page, the page `mem_protect` turns executable, and
/// the page lent read-only. Each cap carries full rights.
struct Frames([u64; 6]);

impl Frames
{
    fn alloc() -> Result<Self, &'static str>
    {
        let mut caps = [0u64; 6];
        for (i, c) in caps.iter_mut().enumerate()
        {
            let Some(f) = crate::frame_pool::alloc()
            else
            {
                for f in caps.iter().take(i)
                {
                    // SAFETY: allocated above, never mapped.
                    unsafe { crate::frame_pool::free(*f) };
                }
                return Err("integration::thread_memory: frame pool exhausted");
            };
            *c = f;
        }
        Ok(Self(caps))
    }

    /// Return the frames to the pool.
    ///
    /// # Safety
    /// No address space maps any of them.
    unsafe fn release(&self)
    {
        for f in self.0
        {
            // SAFETY: the caller's contract.
            unsafe { crate::frame_pool::free(f) };
        }
    }
}

/// `Err(code)` as a syscall wrapper returns it.
fn err(e: SyscallError) -> i64
{
    e as i64
}

/// The current `SYS_SYSTEM_INFO(InstructionCacheSyncs)` count.
fn syncs() -> Result<u64, &'static str>
{
    system_info(SystemInfoType::InstructionCacheSyncs as u64)
        .map_err(|_| "integration::thread_memory: system_info(InstructionCacheSyncs) failed")
}

/// A thread in ktest's own space reads and writes a ktest static.
fn own_space(ctx: &TestContext) -> TestResult
{
    let mut child = spawn::new_child(ctx)?;
    let va = core::ptr::addr_of!(OWN) as u64;
    let mut got = [0u8; 16];
    let read = thread_read_mem(child.th, va, &mut got);
    let new = *b"written by cap!!";
    // SAFETY: the range is OWN, a data static that holds no code and that no
    // reference names while the call runs; any bytes are a valid [u8; 16].
    // Only this thread accesses OWN, and the child is never started.
    let write = unsafe { thread_write_mem(child.th, va, &new, 0) };
    let own = core::ptr::addr_of!(OWN).cast::<u8>();
    let after: [u8; 16] = core::array::from_fn(|i| {
        // SAFETY: OWN is read through a raw pointer, no reference outlives it;
        // `i` indexes one of its 16 bytes.
        unsafe { own.wrapping_add(i).read_volatile() }
    });
    let ok = child.delete_thread().is_ok() & child.delete_cspace().is_ok();
    if read != Ok(16) || got != *b"thread_memory!!!"
    {
        return Err("integration::thread_memory: own-space read did not return the static");
    }
    if write.is_err() || after != new
    {
        return Err("integration::thread_memory: own-space write did not reach the static");
    }
    if !ok
    {
        return Err("integration::thread_memory: own-space child cleanup failed");
    }
    Ok(())
}

/// The cross-space checks against a thread of a fresh address space B.
fn other_space(ctx: &TestContext, frames: &mut Frames) -> TestResult
{
    let [d0, d1, text, shared, protect, lent] = frames.0;
    let b = cap_create_aspace(ctx.memory_base, 0, 8)
        .map_err(|_| "integration::thread_memory: cap_create_aspace failed")?;
    let Ok(cs) = cap_create_cspace(ctx.memory_base, 0, 4)
    else
    {
        cap_delete(b).ok();
        return Err("integration::thread_memory: cap_create_cspace failed");
    };
    let Ok(th) = cap_create_thread(ctx.memory_base, b, cs, 0, 0)
    else
    {
        cap_delete(cs).ok();
        cap_delete(b).ok();
        return Err("integration::thread_memory: cap_create_thread failed");
    };
    let result = map_all(ctx, b, [d0, d1, text, shared, protect, lent])
        .and_then(|()| data_copies(th))
        .and_then(|()| copies_at_each_alignment(th))
        .and_then(|()| refusals(th))
        .and_then(|()| text_write(th))
        .and_then(|()| shared_text_mark(b, th, text))
        .and_then(|()| lent_page_refused(b, th, lent))
        .and_then(|()| device_refused(ctx, b, th, lent));
    let deleted = cap_delete(b).is_ok();
    // B is gone: its thread is Exited and both calls refuse it.
    let mut buf = [0u8; 8];
    let read_gone = thread_read_mem(th, B_DATA, &mut buf);
    // SAFETY: the thread's space is gone, so the call changes no memory.
    let write_gone = unsafe { thread_write_mem(th, B_DATA, &buf, 0) };
    let ok = cap_delete(th).is_ok() & cap_delete(cs).is_ok();
    result?;
    if !deleted
    {
        return Err("integration::thread_memory: cap_delete(aspace) failed");
    }
    if read_gone != Err(err(SyscallError::InvalidState))
        || write_gone != Err(err(SyscallError::InvalidState))
    {
        return Err("integration::thread_memory: a thread of a deleted space was not refused");
    }
    if !ok
    {
        return Err("integration::thread_memory: thread or CSpace cleanup failed");
    }
    Ok(())
}

/// Map one page of `cap`, attenuated to `rights`, at `va` of `b` with `prot`,
/// then delete the attenuated copy, as a process loader does: the mapping
/// outlives it.
fn map_attenuated(cap: u64, rights: u64, b: u64, va: u64, prot: u64) -> TestResult
{
    let narrow = cap_derive(cap, rights)
        .map_err(|_| "integration::thread_memory: cap_derive of a frame failed")?;
    // SAFETY: `b` is an address space this test created, not ktest's own.
    let mapped = unsafe { mem_map(narrow, b, va, 0, 1, prot) };
    cap_delete(narrow).ok();
    mapped.map_err(|_| "integration::thread_memory: a mem_map through a derived cap failed")
}

/// Map the pages both sides see, and count the synchronisations of the
/// executable `mem_map` and the `mem_protect` to executable.
fn map_all(ctx: &TestContext, b: u64, [d0, d1, text, shared, protect, lent]: [u64; 6])
-> TestResult
{
    // SAFETY: KT_DATA is a scratch VA (crate docs § Scratch VAs), so the span
    // holds no Rust object or IPC page of ktest.
    unsafe { mem_map(d0, ctx.aspace_cap, KT_DATA, 0, 1, MAP_WRITABLE) }
        .and_then(|()| {
            // SAFETY: KT_DATA + PAGE is a scratch VA (crate docs § Scratch
            // VAs), so the span holds no Rust object or IPC page of ktest.
            unsafe { mem_map(d1, ctx.aspace_cap, KT_DATA + PAGE, 0, 1, MAP_WRITABLE) }
        })
        .map_err(|_| "integration::thread_memory: ktest data mem_map failed")?;
    // SAFETY: `b` is an address space this test created, not ktest's own.
    unsafe { mem_map(d0, b, B_DATA, 0, 1, MAP_WRITABLE) }
        .and_then(|()| {
            // SAFETY: `b` is an address space this test created, not ktest's
            // own.
            unsafe { mem_map(d1, b, B_DATA + PAGE, 0, 1, MAP_WRITABLE) }
        })
        .map_err(|_| "integration::thread_memory: B data mem_map failed")?;
    for (i, addr) in (KT_DATA..KT_DATA + 2 * PAGE).enumerate()
    {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "the pattern keeps the low byte on purpose"
        )]
        // SAFETY: KT_DATA..+2 pages is mapped writable just above.
        unsafe {
            (addr as *mut u8).write_volatile(i as u8 ^ 0x5A);
        };
    }

    // The text page: written through ktest's mapping, then mapped executable
    // in B only.
    // SAFETY: KT_TEXT is a scratch VA (crate docs § Scratch VAs).
    unsafe { mem_map(text, ctx.aspace_cap, KT_TEXT, 0, 1, MAP_WRITABLE) }
        .map_err(|_| "integration::thread_memory: ktest text mem_map failed")?;
    for (i, byte) in TEXT_OLD.iter().enumerate()
    {
        // SAFETY: i < 8, so the byte lies inside KT_TEXT's page.
        let dst = unsafe { (KT_TEXT as *mut u8).add(i) };
        // SAFETY: KT_TEXT's page is mapped writable just above, and `dst` is
        // a byte of it.
        unsafe { dst.write_volatile(*byte) };
    }
    // SAFETY: KT_TEXT is a scratch VA (crate docs § Scratch VAs).
    unsafe { mem_unmap(ctx.aspace_cap, KT_TEXT, 1) }
        .map_err(|_| "integration::thread_memory: ktest text mem_unmap failed")?;
    let before = syncs()?;
    map_attenuated(text, RIGHTS_MEM_MAP_RX, b, B_TEXT, MAP_EXECUTABLE)?;
    if syncs()? <= before
    {
        return Err("integration::thread_memory: an executable mem_map did not synchronise");
    }

    // The shared text page: executable in B, read-only in ktest too.
    // SAFETY: `b` is an address space this test created, not ktest's own.
    unsafe { mem_map(shared, b, B_SHARED, 0, 1, MAP_EXECUTABLE) }
        .map_err(|_| "integration::thread_memory: B shared mem_map failed")?;
    // SAFETY: KT_SHARED is a scratch VA (crate docs § Scratch VAs).
    unsafe { mem_map(shared, ctx.aspace_cap, KT_SHARED, 0, 1, MAP_READ) }
        .map_err(|_| "integration::thread_memory: ktest shared mem_map failed")?;

    // The lent page: writable through its full-rights cap, then read-only
    // through a Map-only cap mapped over that writable leaf, which rewrites
    // the leaf's grant to the Map-only cap's.
    // SAFETY: `b` is an address space this test created, not ktest's own.
    unsafe { mem_map(lent, b, B_LENT, 0, 1, MAP_WRITABLE) }
        .map_err(|_| "integration::thread_memory: B lent mem_map failed")?;
    map_attenuated(lent, RIGHTS_MEM_MAP, b, B_LENT, MAP_READ)?;

    // The protect page: read-only through a full-rights cap, then executable,
    // which that cap's Execute grants.
    // SAFETY: `b` is an address space this test created, not ktest's own.
    unsafe { mem_map(protect, b, B_PROTECT, 0, 1, MAP_READ) }
        .map_err(|_| "integration::thread_memory: B protect mem_map failed")?;
    let before = syncs()?;
    // SAFETY: `b` is an address space this test created, not ktest's own.
    unsafe { mem_protect(protect, b, B_PROTECT, 1, MAP_EXECUTABLE) }
        .map_err(|_| "integration::thread_memory: mem_protect to executable failed")?;
    if syncs()? <= before
    {
        return Err("integration::thread_memory: a mem_protect to executable did not synchronise");
    }
    // A protect to executable of a page already executable: the route for
    // code written through a writable alias of an executable frame.
    let before = syncs()?;
    // SAFETY: `b` is an address space this test created, not ktest's own.
    unsafe { mem_protect(text, b, B_TEXT, 1, MAP_EXECUTABLE) }
        .map_err(|_| "integration::thread_memory: mem_protect of an executable page failed")?;
    if syncs()? <= before
    {
        return Err(
            "integration::thread_memory: a mem_protect of an executable page did not synchronise",
        );
    }
    Ok(())
}

/// A read straddling B's two data pages, then a write of a whole
/// `MAX_THREAD_MEM_COPY` across them, each checked from ktest's side.
#[expect(
    clippy::large_stack_frames,
    reason = "the `got` buffer (200 B) and the `new` buffer (`MAX_THREAD_MEM_COPY`, 4 KiB); on \
              init's 16 KiB stack"
)]
fn data_copies(th: u64) -> TestResult
{
    let start = B_DATA + PAGE - 100;
    let mut got = [0u8; 200];
    if thread_read_mem(th, start, &mut got) != Ok(200)
    {
        return Err("integration::thread_memory: straddling read failed");
    }
    for (i, byte) in got.iter().enumerate()
    {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "the pattern keeps the low byte on purpose"
        )]
        let want = (PAGE - 100)
            .checked_add(i as u64)
            .ok_or("integration::thread_memory: pattern offset overflows")?
            as u8
            ^ 0x5A;
        if *byte != want
        {
            return Err("integration::thread_memory: straddling read returned other bytes");
        }
    }

    let before = syncs()?;
    let new = [0xA7u8; MAX_THREAD_MEM_COPY];
    let start = B_DATA + 2048;
    // SAFETY: the thread's space is B, not ktest's.
    unsafe { thread_write_mem(th, start, &new, 0) }
        .map_err(|_| "integration::thread_memory: straddling write failed")?;
    for addr in STRADDLE..STRADDLE_END
    {
        // SAFETY: KT_DATA..+2 pages is mapped; the range ends within 2 pages.
        if unsafe { (addr as *const u8).read_volatile() } != 0xA7
        {
            return Err("integration::thread_memory: straddling write did not land");
        }
    }
    if syncs()? <= before
    {
        return Err("integration::thread_memory: a data-page write did not synchronise");
    }
    Ok(())
}

/// Bytes of B's first data page [`copies_at_each_alignment`] uses, from
/// `ALIGN_AT`: the longest range at the last alignment, and 8 bytes of margin on
/// either side.
const ALIGN_SPAN: usize = 8 + 7 + 137 + 8;
/// Offset in the data page of those bytes, a multiple of 8.
const ALIGN_AT: u64 = 512;

/// A read and then a write at every alignment of B's address and at lengths
/// around the copy's units, each checked byte by byte from ktest's side, the
/// bytes around the written range included.
fn copies_at_each_alignment(th: u64) -> TestResult
{
    // Below, at and above one word, one block, and a block and a word; two
    // blocks with a word and a byte.
    const LENGTHS: [usize; 13] = [1, 7, 8, 9, 15, 16, 63, 64, 65, 71, 72, 73, 137];
    let page = (KT_DATA + ALIGN_AT) as *mut u8;
    let mut round = 0u8;
    for lead in 0..8usize
    {
        for len in LENGTHS
        {
            round = round.wrapping_add(1);
            // Neighbouring bytes differ, and so does each byte from round to
            // round, so a byte dropped, repeated or left stale shows.
            let old = |i: usize| i.to_le_bytes()[0].wrapping_mul(3).wrapping_add(round);
            for i in 0..ALIGN_SPAN
            {
                // SAFETY: KT_DATA's first page is mapped writable and holds the
                // span; no reference names it.
                unsafe { page.wrapping_add(i).write_volatile(old(i)) };
            }
            let first = 8usize.wrapping_add(lead);
            let target = B_DATA.wrapping_add(ALIGN_AT).wrapping_add(first as u64);
            let mut buf = [0u8; 137];
            let part = buf
                .get_mut(..len)
                .ok_or("integration::thread_memory: a length past the buffer")?;
            if thread_read_mem(th, target, part) != Ok(len as u64)
            {
                return Err("integration::thread_memory: an unaligned read failed");
            }
            if part
                .iter()
                .enumerate()
                .any(|(i, &byte)| byte != old(first.wrapping_add(i)))
            {
                crate::log_u64("integration::thread_memory: lead=", lead as u64);
                crate::log_u64("integration::thread_memory: len=", len as u64);
                return Err("integration::thread_memory: a read moved other bytes");
            }
            for byte in part.iter_mut()
            {
                *byte = !*byte;
            }
            // SAFETY: the thread's space is B, not ktest's.
            unsafe { thread_write_mem(th, target, part, 0) }
                .map_err(|_| "integration::thread_memory: an unaligned write failed")?;
            let written = first..first.wrapping_add(len);
            for i in 0..ALIGN_SPAN
            {
                let want = if written.contains(&i)
                {
                    !old(i)
                }
                else
                {
                    old(i)
                };
                // SAFETY: as for the store above.
                if unsafe { page.wrapping_add(i).read_volatile() } != want
                {
                    crate::log_u64("integration::thread_memory: lead=", lead as u64);
                    crate::log_u64("integration::thread_memory: len=", len as u64);
                    return Err("integration::thread_memory: a write moved other bytes");
                }
            }
        }
    }
    Ok(())
}

/// The refusals, each leaving B's memory untouched.
#[expect(
    clippy::large_stack_frames,
    reason = "the `big` buffer (`MAX_THREAD_MEM_COPY` + 1, 4097 B) and the `buf` buffer (16 B); on \
              init's 16 KiB stack"
)]
fn refusals(th: u64) -> TestResult
{
    let mut buf = [0u8; 16];
    // A range whose second page is unmapped: the write is all or nothing.
    let last = B_DATA + 2 * PAGE - 8;
    // SAFETY: the thread's space is B, not ktest's.
    let partial = unsafe { thread_write_mem(th, last, &[0x3Cu8; 16], 0) };
    if partial != Err(err(SyscallError::InvalidAddress))
    {
        return Err("integration::thread_memory: a write into an unmapped page was not refused");
    }
    for addr in (KT_DATA + 2 * PAGE - 8)..(KT_DATA + 2 * PAGE)
    {
        // SAFETY: KT_DATA's second page is mapped; the range is its last 8 bytes.
        if unsafe { (addr as *const u8).read_volatile() } == 0x3C
        {
            return Err("integration::thread_memory: a refused write changed memory");
        }
    }
    if thread_read_mem(th, B_UNMAPPED, &mut buf) != Err(err(SyscallError::InvalidAddress))
    {
        return Err("integration::thread_memory: a read of an unmapped page was not refused");
    }
    let kernel_half = 1u64 << 63;
    if thread_read_mem(th, kernel_half, &mut buf) != Err(err(SyscallError::InvalidAddress))
    {
        return Err("integration::thread_memory: a kernel-half read was not refused");
    }
    if thread_read_mem(th, B_DATA, &mut buf[..0]) != Err(err(SyscallError::InvalidArgument))
    {
        return Err("integration::thread_memory: a zero-length read was not refused");
    }
    let mut big = [0u8; MAX_THREAD_MEM_COPY + 1];
    if thread_read_mem(th, B_DATA, &mut big) != Err(err(SyscallError::InvalidArgument))
    {
        return Err("integration::thread_memory: an oversized read was not refused");
    }
    // SAFETY: the thread's space is B, not ktest's.
    if unsafe { thread_write_mem(th, B_DATA, &buf, 1 << 5) }
        != Err(err(SyscallError::InvalidArgument))
    {
        return Err("integration::thread_memory: an undefined flag was not refused");
    }
    let observe = cap_derive(th, RIGHTS_THREAD_OBSERVE)
        .map_err(|_| "integration::thread_memory: cap_derive(OBSERVE) failed")?;
    let refused = thread_read_mem(observe, B_DATA, &mut buf);
    cap_delete(observe).ok();
    if refused != Err(err(SyscallError::InsufficientRights))
    {
        return Err("integration::thread_memory: a read without CONTROL was not refused");
    }
    Ok(())
}

/// The text writes: refused without the flag, taken with it (and
/// synchronised) on a page mapped through a Write-less, Execute-bearing cap,
/// refused on a frame mapped twice.
fn text_write(th: u64) -> TestResult
{
    let mut got = [0u8; 8];
    if thread_read_mem(th, B_TEXT, &mut got) != Ok(8) || got != TEXT_OLD
    {
        return Err("integration::thread_memory: the text page did not read back");
    }
    // SAFETY: the thread's space is B, not ktest's.
    if unsafe { thread_write_mem(th, B_TEXT, &TEXT_NEW, 0) }
        != Err(err(SyscallError::InsufficientRights))
    {
        return Err("integration::thread_memory: a text write without THREAD_MEM_TEXT was taken");
    }
    let before = syncs()?;
    // SAFETY: the thread's space is B, not ktest's.
    unsafe { thread_write_mem(th, B_TEXT, &TEXT_NEW, THREAD_MEM_TEXT) }
        .map_err(|_| "integration::thread_memory: a text write with THREAD_MEM_TEXT failed")?;
    if syncs()? <= before
    {
        return Err("integration::thread_memory: a text write did not synchronise");
    }
    if thread_read_mem(th, B_TEXT, &mut got) != Ok(8) || got != TEXT_NEW
    {
        return Err("integration::thread_memory: the text write did not land");
    }
    // SAFETY: the thread's space is B, not ktest's.
    if unsafe { thread_write_mem(th, B_SHARED, &TEXT_NEW, THREAD_MEM_TEXT) }
        != Err(err(SyscallError::InvalidState))
    {
        return Err("integration::thread_memory: a text write to a shared frame was taken");
    }
    Ok(())
}

/// Map `text` executable at `va` of `b` through an Execute-bearing,
/// Write-less copy, with `flags` beside the permissions.
fn map_text(text: u64, b: u64, va: u64, flags: u64) -> TestResult
{
    map_attenuated(text, RIGHTS_MEM_MAP_RX, b, va, flags)
}

/// Unmap one page of `b`.
fn unmap_b(b: u64, va: u64) -> TestResult
{
    // SAFETY: `b` is an address space this test created, not ktest's own.
    unsafe { mem_unmap(b, va, 1) }.map_err(|_| "integration::thread_memory: B mem_unmap failed")
}

/// The shared-text mark on the text page's frame, which only B maps, once,
/// at `B_TEXT` (`text_write` patched it there): remapped with
/// `MAP_SHARED_TEXT` alone, whose permissions derive from the cap, a text
/// write is refused though the frame is mapped once; mapped again without the
/// flag at `B_TEXT_ALIAS` and unmapped at `B_TEXT`, the write through the
/// alias is still refused; unmapped there too, the frame is mapped by nothing,
/// and mapped again without the flag it takes the write.
fn shared_text_mark(b: u64, th: u64, text: u64) -> TestResult
{
    let mut got = [0u8; 8];
    let shared = Err(err(SyscallError::InvalidState));
    unmap_b(b, B_TEXT)?;
    map_text(text, b, B_TEXT, MAP_SHARED_TEXT)?;
    // SAFETY: the thread's space is B, not ktest's.
    if unsafe { thread_write_mem(th, B_TEXT, &TEXT_OLD, THREAD_MEM_TEXT) } != shared
    {
        return Err("integration::thread_memory: a text write to a marked frame was taken");
    }
    map_text(text, b, B_TEXT_ALIAS, MAP_EXECUTABLE)?;
    unmap_b(b, B_TEXT)?;
    // SAFETY: the thread's space is B, not ktest's.
    if unsafe { thread_write_mem(th, B_TEXT_ALIAS, &TEXT_OLD, THREAD_MEM_TEXT) } != shared
    {
        return Err("integration::thread_memory: a frame's mark went before its last mapping did");
    }
    if thread_read_mem(th, B_TEXT_ALIAS, &mut got) != Ok(8) || got != TEXT_NEW
    {
        return Err("integration::thread_memory: a refused text write changed the frame");
    }
    unmap_b(b, B_TEXT_ALIAS)?;
    map_text(text, b, B_TEXT, MAP_EXECUTABLE)?;
    // SAFETY: the thread's space is B, not ktest's.
    unsafe { thread_write_mem(th, B_TEXT, &TEXT_OLD, THREAD_MEM_TEXT) }
        .map_err(|_| "integration::thread_memory: a frame's mark outlived its last mapping")?;
    if thread_read_mem(th, B_TEXT, &mut got) != Ok(8) || got != TEXT_OLD
    {
        return Err("integration::thread_memory: the text write after the mark did not land");
    }
    Ok(())
}

/// The page lent read-only goes no further than the Map-only cap mapped over
/// its writable leaf: a `mem_protect` to writable or to executable through
/// `lent`, the full-rights cap of the same frame, is refused, and so is a
/// text write, each leaving the page as it was.
fn lent_page_refused(b: u64, th: u64, lent: u64) -> TestResult
{
    let refused = Err(err(SyscallError::InsufficientRights));
    let mut before = [0u8; 8];
    if thread_read_mem(th, B_LENT, &mut before) != Ok(8)
    {
        return Err("integration::thread_memory: the lent page did not read");
    }
    // SAFETY: `b` is an address space this test created, not ktest's own.
    if unsafe { mem_protect(lent, b, B_LENT, 1, MAP_WRITABLE) } != refused
    {
        return Err("integration::thread_memory: a Map-only page was made writable");
    }
    // SAFETY: as above.
    if unsafe { mem_protect(lent, b, B_LENT, 1, MAP_EXECUTABLE) } != refused
    {
        return Err("integration::thread_memory: a Map-only page was made executable");
    }
    let new = before.map(|byte| !byte);
    // SAFETY: the thread's space is B, not ktest's.
    if unsafe { thread_write_mem(th, B_LENT, &new, THREAD_MEM_TEXT) } != refused
    {
        return Err("integration::thread_memory: a text write to a Map-only page was taken");
    }
    let mut after = [0u8; 8];
    if thread_read_mem(th, B_LENT, &mut after) != Ok(8) || after != before
    {
        return Err("integration::thread_memory: a refused change altered the lent page");
    }
    // The same cap still narrows the page, which its grant allows.
    // SAFETY: as above.
    unsafe { mem_protect(lent, b, B_LENT, 1, MAP_READ) }
        .map_err(|_| "integration::thread_memory: a read-only protect of the lent page failed")
}

/// A device page of B is refused. ktest takes a Map-only copy of the first
/// boot `Mmio` cap, its handle the `InitInfo` descriptor's
/// ([`crate::unit::hw::boot_caps`]; a copy, so no mapping of the original is
/// withdrawn),
/// carves one page off it, or uses it whole when it is one page, and maps the
/// page into B; with no `Mmio`, the case is skipped. `memory` is a
/// full-rights Memory cap for the protects.
fn device_refused(ctx: &TestContext, b: u64, th: u64, memory: u64) -> TestResult
{
    for boot in crate::unit::hw::boot_caps(ctx, init_protocol::CapType::Mmio)
    {
        let Ok(copy) = cap_derive(boot.slot, RIGHTS_MMIO_MAP)
        else
        {
            continue;
        };
        // A one-page region cannot be split at its first page
        // (`InvalidArgument`); any other refusal moves on to the next.
        let lo = match mmio_split(copy, 0x1000)
        {
            Ok((lo, hi)) =>
            {
                cap_delete(hi).ok();
                lo
            }
            Err(e) if e == err(SyscallError::InvalidArgument) => copy,
            Err(_) =>
            {
                cap_delete(copy).ok();
                continue;
            }
        };
        // SAFETY: `b` is an address space this test created, not ktest's own.
        let mapped = unsafe { mmio_map(b, lo, B_DEVICE, 0) };
        let result = device_reads_refused(b, th, memory, mapped);
        // Deleting the page's cap withdraws its mapping from B.
        cap_delete(lo).ok();
        return result;
    }
    crate::log("integration::thread_memory device case SKIP (no Mmio)");
    Ok(())
}

/// The reads of B's device page: refused as mapped, and refused again after a
/// `mem_protect` to read-only, which keeps the page device memory; a
/// `mem_protect` to writable or executable through `memory`, a full-rights
/// Memory cap, is refused, since the page's Map-only `Mmio` cap grants
/// neither. `mapped` is the outcome of the page's `mmio_map`.
fn device_reads_refused(b: u64, th: u64, memory: u64, mapped: Result<(), i64>) -> TestResult
{
    mapped.map_err(|_| "integration::thread_memory: mmio_map of the device page failed")?;
    let refused = Err(err(SyscallError::InvalidAddress));
    let mut buf = [0u8; 8];
    if thread_read_mem(th, B_DEVICE, &mut buf) != refused
    {
        return Err("integration::thread_memory: a device page was not refused");
    }
    let not_granted = Err(err(SyscallError::InsufficientRights));
    // SAFETY: `b` is an address space this test created, not ktest's own.
    if unsafe { mem_protect(memory, b, B_DEVICE, 1, MAP_WRITABLE) } != not_granted
    {
        return Err("integration::thread_memory: a read-only device page was made writable");
    }
    // SAFETY: as above.
    if unsafe { mem_protect(memory, b, B_DEVICE, 1, MAP_EXECUTABLE) } != not_granted
    {
        return Err("integration::thread_memory: a device page was made executable");
    }
    // SAFETY: as above.
    unsafe { mem_protect(memory, b, B_DEVICE, 1, MAP_READ) }
        .map_err(|_| "integration::thread_memory: mem_protect of the device page failed")?;
    if thread_read_mem(th, B_DEVICE, &mut buf) != refused
    {
        return Err("integration::thread_memory: a protected device page was not refused");
    }
    Ok(())
}
