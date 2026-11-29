// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/uaccess.rs

//! Fault-recoverable user-memory copies.
//!
//! All kernel access to user-supplied pointers goes through these helpers. They
//! forward to the arch `copy_user` primitive, which owns the SMAP (x86-64) / SUM
//! (RISC-V) access window and is covered by the page-fault handlers' user-copy
//! fixup: a fault on an unmapped or read-only user span returns
//! [`SyscallError::InvalidAddress`] instead of panicking the kernel.
//!
//! Callers SHOULD still range-validate the user pointer (user half, alignment,
//! length) before copying — that rejects the common bad-pointer case cheaply
//! without taking a fault, and (critically) keeps the copy from touching a
//! kernel-half VA, which SMAP/SUM do not protect. Fault recovery is the backstop
//! for an in-range span that is unmapped or read-only, including a TOCTOU unmap
//! after validation.
//!
//! The restartable copies ([`copy_to_user_restartable`],
//! [`copy_from_user_restartable`]) report the faulting address instead, so the
//! syscall dispatcher can deliver the fault to the thread's fault handler and
//! re-execute the syscall on its resume (docs/fault-handling.md § Kernel
//! Copies). Only a syscall with no visible effect before its copy uses them.
//!
//! These copies go through the caller's page tables, so they move whatever
//! memory the leaf names, device memory included, one uncached access at a
//! time with interrupts masked. Each moves a few hundred bytes at most: IPC
//! data words and the harvest bitmap (512 bytes), entropy (256), capability
//! handles (40), and a register frame. A syscall that copies up to a page or
//! more between a kernel buffer and the caller's memory uses
//! [`copy_to_caller`] and [`copy_from_caller`] instead, which go through the
//! direct map and refuse device memory, so no caller mapping makes one call
//! touch a page of device registers.

#[cfg(not(test))]
use syscall::SyscallError;

/// A recovered fault of a restartable user copy.
#[cfg(not(test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UserCopyFault
{
    /// User VA of the first byte the copy did not move: the faulting address.
    pub va: u64,
    /// Whether the copy wrote user memory (`copy_to_user_restartable`) rather
    /// than read it.
    pub write: bool,
}

/// How a syscall handler whose user copy is restartable fails.
#[cfg(not(test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestartableError
{
    /// The syscall fails with this error.
    Failed(SyscallError),
    /// The user copy faulted, or `SYS_MEMORY_WRITE`'s walk of its source
    /// found a page no leaf maps readable, which a read would fault on; the
    /// dispatcher decides between delivering the fault and failing with
    /// `InvalidAddress`.
    Faulted(UserCopyFault),
}

#[cfg(not(test))]
impl From<SyscallError> for RestartableError
{
    fn from(e: SyscallError) -> Self
    {
        Self::Failed(e)
    }
}

/// The faulting VA of a copy of `len` bytes at user address `user` that the
/// arch primitive left with `left` bytes (at least 1, at most `len`) not copied.
///
/// The caller range-validated the span `user..user + len` into the user half,
/// so the sum cannot wrap.
fn fault_va(user: u64, len: usize, left: usize) -> u64
{
    user.wrapping_add(len.saturating_sub(left) as u64)
}

/// Copy `len` bytes from kernel `src` into user `dst`. Returns
/// [`SyscallError::InvalidAddress`] if the user span faults during the copy.
///
/// # Safety
/// `src` must be valid for `len` bytes of reads. `dst` is a user VA in the
/// caller's address space; it need not be mapped (a fault is recovered), but the
/// caller must have range-validated it lies in the user half.
#[cfg(not(test))]
pub unsafe fn copy_to_user(dst: u64, src: *const u8, len: usize) -> Result<(), SyscallError>
{
    // SAFETY: forwarded to the arch primitive; a fault on the user destination is
    // recovered and reported as a non-zero return.
    let faulted = unsafe { crate::arch::current::cpu::copy_user(dst as *mut u8, src, len) };
    if faulted == 0
    {
        Ok(())
    }
    else
    {
        Err(SyscallError::InvalidAddress)
    }
}

/// Copy `len` bytes from user `src` into kernel `dst`. Returns
/// [`SyscallError::InvalidAddress`] if the user span faults during the copy.
///
/// On success the entire `len` bytes were copied; on `Err` an unspecified prefix
/// may have been written before the fault.
///
/// # Safety
/// `dst` must be valid for `len` bytes of writes. `src` is a user VA in the
/// caller's address space; it need not be mapped (a fault is recovered), but the
/// caller must have range-validated it lies in the user half.
#[cfg(not(test))]
pub unsafe fn copy_from_user(dst: *mut u8, src: u64, len: usize) -> Result<(), SyscallError>
{
    // SAFETY: forwarded to the arch primitive; a fault on the user source is
    // recovered and reported as a non-zero return.
    let faulted = unsafe { crate::arch::current::cpu::copy_user(dst, src as *const u8, len) };
    if faulted == 0
    {
        Ok(())
    }
    else
    {
        Err(SyscallError::InvalidAddress)
    }
}

/// [`copy_to_user`], reporting a fault on the user destination as
/// [`RestartableError::Faulted`] with its address.
///
/// The caller's syscall MUST have made no change visible outside the call
/// before the copy, since the dispatcher re-executes it from the start when
/// the fault handler resumes the thread.
///
/// # Safety
/// As [`copy_to_user`].
#[cfg(not(test))]
pub unsafe fn copy_to_user_restartable(
    dst: u64,
    src: *const u8,
    len: usize,
) -> Result<(), RestartableError>
{
    // SAFETY: forwarded to the arch primitive, which returns the bytes it did
    // not copy (0 when the copy completed).
    let left = unsafe { crate::arch::current::cpu::copy_user(dst as *mut u8, src, len) };
    if left == 0
    {
        return Ok(());
    }
    Err(RestartableError::Faulted(UserCopyFault {
        va: fault_va(dst, len, left),
        write: true,
    }))
}

/// [`copy_from_user`], reporting a fault on the user source as
/// [`RestartableError::Faulted`] with its address. The caller's syscall is
/// bound as for [`copy_to_user_restartable`].
///
/// # Safety
/// As [`copy_from_user`].
#[cfg(not(test))]
pub unsafe fn copy_from_user_restartable(
    dst: *mut u8,
    src: u64,
    len: usize,
) -> Result<(), RestartableError>
{
    // SAFETY: forwarded to the arch primitive, which returns the bytes it did
    // not copy (0 when the copy completed).
    let left = unsafe { crate::arch::current::cpu::copy_user(dst, src as *const u8, len) };
    if left == 0
    {
        return Ok(());
    }
    Err(RestartableError::Faulted(UserCopyFault {
        va: fault_va(src, len, left),
        write: false,
    }))
}

/// The calling thread's address space and the span `[va, va + len)` clamped
/// to the user half as data, for a copy through
/// [`crate::mm::address_space::AddressSpace::copy_caller_memory`], which
/// walks the caller's page tables in software: on a path past a mispredicted
/// range check the walk covers nothing, never the kernel half of the root
/// (core/kernel/docs/capability-internals.md § Speculative-Execution
/// Hardening). Architecturally the span is unchanged.
///
/// # Errors
/// `InvalidAddress`: no current thread, or one with no address space.
#[cfg(not(test))]
fn caller_span(
    va: u64,
    len: usize,
) -> Result<(&'static crate::mm::address_space::AddressSpace, u64, usize), SyscallError>
{
    // SAFETY: syscall context, where the per-CPU current thread is installed.
    let tcb = unsafe { crate::syscall::current_tcb() };
    if tcb.is_null()
    {
        return Err(SyscallError::InvalidAddress);
    }
    // SAFETY: tcb validated non-null; address_space is set at creation and
    // read-only after it.
    let aspace = unsafe { (*tcb).address_space };
    if aspace.is_null()
    {
        return Err(SyscallError::InvalidAddress);
    }
    let (va, span) = crate::arch::nospec::mask_span_u64(va, len as u64, crate::mm::user_va_top());
    // SAFETY: aspace is the caller's own address space, non-null, which stays
    // allocated while its thread runs in it, for the whole call.
    Ok((unsafe { &*aspace }, va, usize::try_from(span).unwrap_or(0)))
}

/// Copy `src` into the calling thread's memory at user `dst` through the
/// direct map ([`crate::mm::address_space::AddressSpace::copy_caller_memory`]),
/// for a copy of up to a page or more: the kernel writes no device memory
/// whatever the caller maps at `dst`. A page the caller cannot write is
/// reported as [`RestartableError::Faulted`] with its address, and the
/// caller's syscall is bound as for [`copy_to_user_restartable`]; device
/// memory or a frame past the top of RAM fails with `InvalidAddress`.
/// Nothing is written on an error.
///
/// # Safety
/// Syscall context. The caller range-validated `[dst, dst + src.len())` into
/// the user half, and holds no `pt_lock` and no lock a shootdown IPI's
/// handler takes.
#[cfg(not(test))]
pub unsafe fn copy_to_caller(dst: u64, src: &[u8]) -> Result<(), RestartableError>
{
    use crate::mm::address_space::CallerCopy;

    let (aspace, dst, span) = caller_span(dst, src.len())?;
    let src = src.get(..span).unwrap_or_default();
    // SAFETY: aspace is the caller's, and [dst, dst + span) lies in its user
    // half (validated by the caller, clamped above); no pt_lock or shootdown
    // lock is held (contract).
    unsafe { aspace.copy_caller_memory(dst, CallerCopy::To(src)) }
}

/// Copy the calling thread's memory at user `src` into `dst` through the
/// direct map, as [`copy_to_caller`] writes it: a page the caller cannot
/// read is [`RestartableError::Faulted`], device memory or a frame past the
/// top of RAM `InvalidAddress`, and nothing is read on an error.
///
/// # Safety
/// As [`copy_to_caller`], for `[src, src + dst.len())`.
#[cfg(not(test))]
pub unsafe fn copy_from_caller(dst: &mut [u8], src: u64) -> Result<(), RestartableError>
{
    use crate::mm::address_space::CallerCopy;

    let (aspace, src, span) = caller_span(src, dst.len())?;
    let dst = dst.get_mut(..span).unwrap_or_default();
    // SAFETY: as in copy_to_caller.
    unsafe { aspace.copy_caller_memory(src, CallerCopy::From(dst)) }
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect guarded: a faulting address taken from the wrong end of the
    // remaining span names a page the copy never reached, so the handler
    // backs the wrong page and the restarted syscall faults again forever.
    #[test]
    fn fault_va_names_the_first_byte_not_copied()
    {
        assert_eq!(fault_va(0x4000, 0x20, 0x20), 0x4000);
        assert_eq!(fault_va(0x4ff0, 0x20, 0x10), 0x5000);
        assert_eq!(fault_va(0x4000, 0x20, 1), 0x401f);
    }
}
