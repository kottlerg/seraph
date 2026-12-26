// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/program_space.rs

//! A fresh address space whose threads run syscall programs, for the cells
//! that hold an address space (`SYS_ASPACE_HOLD`) and so need threads outside
//! ktest's own.
//!
//! Each thread enters a stub of [`crate::arch::code_stub`]
//! (`syscall_program` or `syscall_repeat`) with the address of its record
//! array, which lies in a data frame that ktest maps in its own space as well:
//! the stub makes each record's syscall in turn, stores the call's outcome in
//! the record's result word, and then counts up in the terminator record. A
//! running thread is told from a stopped one by that counter, since
//! `CAP_INFO_THREAD_STATE` reads a stopped thread as alive.

use syscall::{
    aspace_hold, aspace_release, cap_copy, cap_create_aspace, cap_create_cspace, cap_create_thread,
    cap_delete, mem_map, mem_unmap, thread_configure, thread_sleep, thread_start,
};
use syscall_abi::{MAP_WRITABLE, RIGHTS_ALL};

use crate::{TestContext, TestResult};

/// VA of the stub page in each space. Canonical in every paging mode (below
/// the 2^38 Sv39 user half) and distinct from other tests' VAs.
pub const STUB_VA: u64 = 0x3E_2A00_0000;
/// VA of the data frame (the record arrays) in the child's space.
const DATA_VA: u64 = 0x3E_2A10_0000;
/// Stack pointer of every thread; the programs touch no stack.
const STACK: u64 = STUB_VA + 0x800;

/// Bytes of one record: eight words, the syscall's number, its six arguments
/// and its result.
const RECORD_BYTES: u64 = 64;
/// Bytes of one thread's record array, half the data frame.
const SLOT_BYTES: u64 = 0x800;
/// Most calls a program holds besides its terminator.
pub const MAX_CALLS: usize = 31;
/// Most threads of one space.
const MAX_THREADS: usize = 2;
/// Most frames of one space: stubs, the data frame and other shared frames.
const MAX_FRAMES: usize = 4;

/// Result word of a record whose call has not returned.
pub const SENTINEL: u64 = 0x5EED_5EED_5EED_5EED;
/// Number of the terminator record.
const TERMINATOR: u64 = u64::MAX;

/// Poll bound for an "advances" check: about 2 s at 1 ms per poll, applied
/// through [`crate::scaled_polls`].
pub const MAX_POLLS: u32 = 2000;

/// One call of a program: the syscall number and its first four arguments.
pub type Call = [u64; 5];

/// A frame-pool page the space maps, and the scratch VA ktest maps it at (0:
/// not mapped in ktest's space).
#[derive(Clone, Copy, Default)]
struct Frame
{
    cap: u64,
    host_va: u64,
}

/// One fresh space with its stub page and its data frame, and the threads made
/// in it; every cap and frame is released on drop. A zero cap holds none.
#[derive(Default)]
pub struct ProgramSpace
{
    /// ktest's own space, whose scratch mappings of the frames drop removes.
    host_aspace: u64,
    /// The scratch VA of the data frame in ktest's space.
    host_data: u64,
    threads: [u64; MAX_THREADS],
    cspace: u64,
    aspace: u64,
    frames: [Frame; MAX_FRAMES],
}

impl ProgramSpace
{
    /// Create the space, map `code` at [`STUB_VA`], and map its data frame in
    /// the space and, at the scratch VA `host_data` (crate docs § Scratch VAs),
    /// in ktest's own.
    ///
    /// # Errors
    ///
    /// A fixed message naming the step that failed.
    pub fn new(ctx: &TestContext, host_data: u64, code: &[u8]) -> Result<Self, &'static str>
    {
        let mut sp = Self {
            host_aspace: ctx.aspace_cap,
            host_data,
            ..Self::default()
        };
        sp.aspace = cap_create_aspace(ctx.memory_base, 8)
            .map_err(|_| "program_space: cap_create_aspace failed")?;
        sp.cspace = cap_create_cspace(ctx.memory_base, 4)
            .map_err(|_| "program_space: cap_create_cspace failed")?;
        sp.add_stub(ctx, STUB_VA, code)?;
        sp.share_frame(host_data, DATA_VA)?;
        Ok(sp)
    }

    /// Map the machine-code stub `code` executable at `va` of the space.
    ///
    /// # Errors
    ///
    /// A fixed message naming the step that failed.
    pub fn add_stub(&mut self, ctx: &TestContext, va: u64, code: &[u8]) -> TestResult
    {
        let aspace = self.aspace;
        let slot = self.free_frame_slot()?;
        slot.cap = crate::spawn::install_stub(ctx, aspace, va, code)?;
        Ok(())
    }

    /// Map a pool frame writable at the scratch VA `host_va` in ktest's space
    /// and at `child_va` in this one.
    ///
    /// # Errors
    ///
    /// A fixed message naming the step that failed.
    pub fn share_frame(&mut self, host_va: u64, child_va: u64) -> TestResult
    {
        let (host_aspace, aspace) = (self.host_aspace, self.aspace);
        let slot = self.free_frame_slot()?;
        let frame =
            crate::frame_pool::alloc().ok_or("program_space: frame_pool::alloc returned None")?;
        // SAFETY: `host_va` is a scratch VA (crate docs § Scratch VAs), so the
        // span holds no Rust object or IPC page of ktest.
        if unsafe { mem_map(frame, host_aspace, host_va, 0, 1, MAP_WRITABLE) }.is_err()
        {
            // SAFETY: `frame` came from `alloc` and the failed map left it
            // mapped nowhere.
            unsafe { crate::frame_pool::free(frame) };
            return Err("program_space: host mem_map failed");
        }
        // Recorded with its host mapping made, so drop releases both.
        *slot = Frame {
            cap: frame,
            host_va,
        };
        // SAFETY: `aspace` is a space this fixture created, not ktest's own, so
        // the call changes nothing ktest runs on.
        unsafe { mem_map(frame, aspace, child_va, 0, 1, MAP_WRITABLE) }
            .map_err(|_| "program_space: child mem_map failed")
    }

    /// The first unused frame record.
    fn free_frame_slot(&mut self) -> Result<&mut Frame, &'static str>
    {
        self.frames
            .iter_mut()
            .find(|f| f.cap == 0)
            .ok_or("program_space: too many frames")
    }

    /// Copy `cap` with every right into the space's `CSpace`; the handle there.
    ///
    /// # Errors
    ///
    /// A fixed message when the copy fails.
    pub fn give(&self, cap: u64) -> Result<u64, &'static str>
    {
        cap_copy(cap, self.cspace, RIGHTS_ALL).map_err(|_| "program_space: cap_copy failed")
    }

    /// Make thread `t` with its IPC buffer at `ipc_buffer` of the space (0:
    /// none), configured to enter at `entry` with its record array's VA as its
    /// argument; not started.
    ///
    /// # Errors
    ///
    /// A fixed message naming the step that failed.
    pub fn add_thread(
        &mut self,
        ctx: &TestContext,
        t: usize,
        entry: u64,
        ipc_buffer: u64,
    ) -> TestResult
    {
        let thread = cap_create_thread(ctx.memory_base, self.aspace, self.cspace, 0, 0, ipc_buffer)
            .map_err(|_| "program_space: cap_create_thread failed")?;
        *self
            .threads
            .get_mut(t)
            .ok_or("program_space: thread index out of range")? = thread;
        // SAFETY: the thread is bound to the dedicated address space created
        // above, not ktest's own, so its entry state touches nothing ktest
        // runs on.
        unsafe {
            thread_configure(
                thread,
                entry,
                STACK,
                DATA_VA.wrapping_add((t as u64).wrapping_mul(SLOT_BYTES)),
            )
        }
        .map_err(|_| "program_space: thread_configure failed")
    }

    /// Thread `t`'s cap.
    pub fn thread(&self, t: usize) -> u64
    {
        self.threads.get(t).copied().unwrap_or_default()
    }

    /// The space's cap.
    pub fn aspace(&self) -> u64
    {
        self.aspace
    }

    /// Start thread `t`.
    ///
    /// # Errors
    ///
    /// A fixed message when the start is refused.
    pub fn start(&self, t: usize) -> TestResult
    {
        thread_start(self.thread(t)).map_err(|_| "program_space: thread_start failed")
    }

    /// Hold the space.
    ///
    /// # Errors
    ///
    /// A fixed message when the hold is refused.
    pub fn hold(&self) -> TestResult
    {
        aspace_hold(self.aspace).map_err(|_| "program_space: aspace_hold failed")
    }

    /// Release the space.
    ///
    /// # Errors
    ///
    /// A fixed message when the release is refused.
    pub fn release(&self) -> TestResult
    {
        aspace_release(self.aspace).map_err(|_| "program_space: aspace_release failed")
    }

    /// Delete the space's last cap.
    ///
    /// # Errors
    ///
    /// A fixed message when the delete fails.
    pub fn delete_aspace(&mut self) -> TestResult
    {
        cap_delete(core::mem::take(&mut self.aspace))
            .map_err(|_| "program_space: cap_delete of the space failed")
    }

    /// Write thread `t`'s record array for `syscall_program`: `calls` in order,
    /// each result word [`SENTINEL`], then the terminator with its counter at 0.
    ///
    /// # Errors
    ///
    /// A fixed message when `calls` holds more than [`MAX_CALLS`].
    pub fn set_program(&self, t: usize, calls: &[Call]) -> TestResult
    {
        self.write_records(t, calls, SENTINEL)
    }

    /// Write thread `t`'s record array for `syscall_repeat`: `call`, to be made
    /// `count` times, then the terminator with its counter at 0.
    ///
    /// # Errors
    ///
    /// None in practice: one call fits every array.
    pub fn set_repeat(&self, t: usize, call: Call, count: u64) -> TestResult
    {
        self.write_records(t, &[call], count)
    }

    /// Write `calls` with `word_7` in each record's last word, then the
    /// terminator.
    fn write_records(&self, t: usize, calls: &[Call], word_7: u64) -> TestResult
    {
        if calls.len() > MAX_CALLS
        {
            return Err("program_space: a program has too many calls");
        }
        for (k, &[number, a0, a1, a2, a3]) in calls.iter().enumerate()
        {
            self.write_record(t, k, [number, a0, a1, a2, a3, 0, 0, word_7]);
        }
        self.write_record(t, calls.len(), [TERMINATOR, 0, 0, 0, 0, 0, 0, 0]);
        Ok(())
    }

    /// Write the eight words of thread `t`'s record `k`.
    fn write_record(&self, t: usize, k: usize, words: [u64; 8])
    {
        for (w, word) in words.iter().enumerate()
        {
            write_word(self.rec_va(t, k, w), *word);
        }
    }

    /// Word 1 of thread `t`'s record `k`, the counter when `k` is the
    /// terminator.
    pub fn counter(&self, t: usize, k: usize) -> u64
    {
        read_word(self.rec_va(t, k, 1))
    }

    /// Word 7 of thread `t`'s record `k`, the call's result.
    pub fn result(&self, t: usize, k: usize) -> u64
    {
        read_word(self.rec_va(t, k, 7))
    }

    /// ktest's VA of word `w` of thread `t`'s record `k`.
    fn rec_va(&self, t: usize, k: usize, w: usize) -> u64
    {
        // Every index is below 32, so no step wraps.
        self.host_data
            .wrapping_add((t as u64).wrapping_mul(SLOT_BYTES))
            .wrapping_add((k as u64).wrapping_mul(RECORD_BYTES))
            .wrapping_add((w as u64).wrapping_mul(8))
    }

    /// Poll until thread `t`'s counter, in record `k`, exceeds `past`.
    ///
    /// # Errors
    ///
    /// `why` when it does not within [`MAX_POLLS`].
    pub fn wait_past(&self, t: usize, k: usize, past: u64, why: &'static str) -> TestResult
    {
        for _ in 0..crate::scaled_polls(MAX_POLLS)
        {
            if self.counter(t, k) > past
            {
                return Ok(());
            }
            thread_sleep(1).ok();
        }
        Err(why)
    }
}

impl Drop for ProgramSpace
{
    fn drop(&mut self)
    {
        // Best-effort: a guard has no caller to report to.
        for thread in self.threads
        {
            if thread != 0
            {
                cap_delete(thread).ok();
            }
        }
        if self.cspace != 0
        {
            cap_delete(self.cspace).ok();
        }
        let unmapped = self.aspace == 0 || cap_delete(self.aspace).is_ok();
        for Frame { cap, host_va } in self.frames
        {
            // SAFETY: `host_va` is a scratch VA (crate docs § Scratch VAs), so
            // the span holds no Rust object or IPC page of ktest.
            let host_free =
                host_va == 0 || unsafe { mem_unmap(self.host_aspace, host_va, 1) }.is_ok();
            // A frame still mapped somewhere stays out of the pool, which
            // takes only unmapped frames.
            if cap != 0 && unmapped && host_free
            {
                // SAFETY: the frame came from the pool and every mapping of it
                // is gone.
                unsafe { crate::frame_pool::free(cap) };
            }
        }
    }
}

/// The word at `va` of a frame a live [`ProgramSpace`] maps in ktest's space.
pub fn read_word(va: u64) -> u64
{
    // SAFETY: `va` lies in a frame the live space maps in ktest's own at a
    // scratch VA, 8-aligned; a child writes it concurrently, so the read is
    // volatile.
    unsafe { (va as *const u64).read_volatile() }
}

/// Write `value` to the word at `va` of such a frame.
pub fn write_word(va: u64, value: u64)
{
    // SAFETY: as [`read_word`]; the write is volatile for the same reason.
    unsafe { (va as *mut u64).write_volatile(value) };
}
