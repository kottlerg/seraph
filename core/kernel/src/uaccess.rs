// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/uaccess.rs

//! Fault-recoverable user-memory copies.
//!
//! All kernel access to user-supplied pointers goes through these helpers. They
//! forward to the arch `copy_user` primitive, which owns the SMAP (x86-64) / SUM
//! (RISC-V) access window and is covered by the page-fault handlers' user-copy
//! fixup: a fault on an unmapped or read-only user span returns
//! [`SyscallError::InvalidAddress`] instead of panicking the kernel. So does an
//! access to the caller's own device mapping that the bus refuses with an
//! exception, which riscv64 raises and x86-64 does not (`COPY_REFUSED`).
//!
//! Every helper takes the user side as a [`UserSpan`], which only a check that
//! the range lies in the user range makes (`crate::mm::user_span`), so no copy
//! touches a kernel-half VA, which SMAP/SUM do not protect. Fault recovery is
//! for a checked span that is unmapped or read-only, including one unmapped
//! after the check.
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

use crate::mm::UserSpan;
use crate::mm::paging::UserAccess;
use crate::mm::user_span::Caller;
use syscall::SyscallError;

/// What the arch `copy_user` returns, in place of the bytes not copied, for a
/// copy whose user access the bus refused with an exception: an access to a
/// device page the caller maps, at an address the device does not answer. The
/// span is mapped and the access permitted, so no fault handler can resolve it
/// and the syscall fails with `InvalidAddress`. No span is this long
/// (`UserSpan`). riscv64 alone returns it: on x86-64 such an access completes,
/// a read as all ones and a write without effect.
pub const COPY_REFUSED: usize = usize::MAX;

/// A recovered fault of a restartable user copy.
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

/// The faulting VA of a copy of the whole of `span` that the arch primitive
/// left with `left` bytes (at least 1, at most the span's size) not copied.
fn fault_va(span: UserSpan<Caller>, left: usize) -> u64
{
    // Inside the span, which does not wrap.
    span.base()
        .wrapping_add(span.size().saturating_sub(left) as u64)
}

/// The outcome of a restartable copy of the whole of `span`, an `access` of
/// user memory, for which the arch primitive returned `left`.
///
/// # Errors
/// [`RestartableError::Faulted`] at the first byte not copied, or `Failed` with
/// `InvalidAddress` for an access the bus refused ([`COPY_REFUSED`]).
fn restartable_outcome(
    span: UserSpan<Caller>,
    left: usize,
    access: UserAccess,
) -> Result<(), RestartableError>
{
    match left
    {
        0 => Ok(()),
        COPY_REFUSED => Err(RestartableError::Failed(SyscallError::InvalidAddress)),
        left => Err(RestartableError::Faulted(UserCopyFault {
            va: fault_va(span, left),
            write: access == UserAccess::Store,
        })),
    }
}

/// The bytes of `words`, for a copy to user memory.
#[cfg(not(test))]
pub fn words_as_bytes(words: &[u64]) -> &[u8]
{
    // SAFETY: the bytes of initialised words, which `u8` reads with no
    // alignment or value constraint, for the slice's own lifetime.
    unsafe {
        core::slice::from_raw_parts(words.as_ptr().cast::<u8>(), core::mem::size_of_val(words))
    }
}

/// The bytes of `words`, for a copy from user memory.
#[cfg(not(test))]
pub fn words_as_bytes_mut(words: &mut [u64]) -> &mut [u8]
{
    // SAFETY: as in words_as_bytes, through the one borrow of the words, any
    // bytes of which are a word.
    unsafe {
        core::slice::from_raw_parts_mut(
            words.as_mut_ptr().cast::<u8>(),
            core::mem::size_of_val(words),
        )
    }
}

/// The arch primitive's copy of `src` to `dst`: the bytes a fault left not
/// copied, 0 when the copy completed, [`COPY_REFUSED`] when the bus refused it.
#[cfg(not(test))]
fn copy_out(dst: UserSpan<Caller>, src: &[u8]) -> usize
{
    let size = dst.copy_size(src.len());
    // SAFETY: ring 0, with SMAP on since boot; src is valid for size bytes of
    // reads, and dst, in the user half (UserSpan), is the one operand that can
    // fault.
    unsafe { crate::arch::current::cpu::copy_user(dst.base() as *mut u8, src.as_ptr(), size) }
}

/// The arch primitive's copy of `src` to `dst`, as [`copy_out`] in the other
/// direction. After a fault an unspecified prefix of `dst` is written.
#[cfg(not(test))]
fn copy_in(dst: &mut [u8], src: UserSpan<Caller>) -> usize
{
    let size = src.copy_size(dst.len());
    // SAFETY: as in copy_out, dst being valid for size bytes of writes.
    unsafe { crate::arch::current::cpu::copy_user(dst.as_mut_ptr(), src.base() as *const u8, size) }
}

/// Copy `src` into the calling thread's memory at `dst`, of `src`'s size.
///
/// # Errors
/// `InvalidAddress`: the user span faulted during the copy, or the bus refused
/// an access to it.
#[cfg(not(test))]
pub fn copy_to_user(dst: UserSpan<Caller>, src: &[u8]) -> Result<(), SyscallError>
{
    match copy_out(dst, src)
    {
        0 => Ok(()),
        _ => Err(SyscallError::InvalidAddress),
    }
}

/// Copy the calling thread's memory at `src` into `dst`, of `src`'s size.
///
/// # Errors
/// `InvalidAddress`: the user span faulted during the copy, or the bus refused
/// an access to it, after which an unspecified prefix of `dst` is written.
#[cfg(not(test))]
pub fn copy_from_user(dst: &mut [u8], src: UserSpan<Caller>) -> Result<(), SyscallError>
{
    match copy_in(dst, src)
    {
        0 => Ok(()),
        _ => Err(SyscallError::InvalidAddress),
    }
}

/// [`copy_to_user`], reporting a fault on the user destination as
/// [`RestartableError::Faulted`] with its address, and a refused access as
/// [`RestartableError::Failed`].
///
/// The caller's syscall MUST have made no change visible outside the call
/// before the copy, since the dispatcher re-executes it from the start when
/// the fault handler resumes the thread.
#[cfg(not(test))]
pub fn copy_to_user_restartable(dst: UserSpan<Caller>, src: &[u8]) -> Result<(), RestartableError>
{
    restartable_outcome(dst, copy_out(dst, src), UserAccess::Store)
}

/// [`copy_from_user`], reporting a fault on the user source as
/// [`RestartableError::Faulted`] with its address, and a refused access as
/// [`RestartableError::Failed`]. The caller's syscall is bound as for
/// [`copy_to_user_restartable`].
#[cfg(not(test))]
pub fn copy_from_user_restartable(
    dst: &mut [u8],
    src: UserSpan<Caller>,
) -> Result<(), RestartableError>
{
    restartable_outcome(src, copy_in(dst, src), UserAccess::Load)
}

/// The calling thread's address space, for a copy through
/// [`crate::mm::address_space::AddressSpace::copy_caller_memory`].
///
/// # Errors
/// `InvalidAddress`: no current thread, or one with no address space.
#[cfg(not(test))]
fn caller_aspace() -> Result<&'static crate::mm::address_space::AddressSpace, SyscallError>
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
    // SAFETY: aspace is the caller's own address space, non-null, which stays
    // allocated while its thread runs in it, for the whole call.
    Ok(unsafe { &*aspace })
}

/// Copy `src` into the calling thread's memory at `dst`, of `src`'s size,
/// through the direct map
/// ([`crate::mm::address_space::AddressSpace::copy_caller_memory`]),
/// for a copy of up to a page or more: the kernel writes no device memory
/// whatever the caller maps at `dst`. A page the caller cannot write is
/// reported as [`RestartableError::Faulted`] with its address, and the
/// caller's syscall is bound as for [`copy_to_user_restartable`]; device
/// memory or a frame past the top of RAM fails with `InvalidAddress`.
/// Nothing is written on an error.
///
/// # Safety
/// Syscall context. The caller holds no lock: a wait for the space's `pt_lock` takes
/// this CPU's pending interrupts, whatever locks their handlers take.
#[cfg(not(test))]
pub unsafe fn copy_to_caller(dst: UserSpan<Caller>, src: &[u8]) -> Result<(), RestartableError>
{
    use crate::mm::address_space::CallerCopy;

    // SAFETY: the space is the caller's; no lock is held (contract).
    unsafe { caller_aspace()?.copy_caller_memory(dst, CallerCopy::To(src)) }
}

/// Copy the calling thread's memory at `src` into `dst`, of `src`'s size,
/// through the direct map, as [`copy_to_caller`] writes it: a page the caller
/// cannot read is [`RestartableError::Faulted`], device memory or a frame past
/// the top of RAM `InvalidAddress`, and nothing is read on an error.
///
/// # Safety
/// As [`copy_to_caller`].
#[cfg(not(test))]
pub unsafe fn copy_from_caller(
    dst: &mut [u8],
    src: UserSpan<Caller>,
) -> Result<(), RestartableError>
{
    use crate::mm::address_space::CallerCopy;

    // SAFETY: as in copy_to_caller.
    unsafe { caller_aspace()?.copy_caller_memory(src, CallerCopy::From(dst)) }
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
        let at = |base, left| fault_va(UserSpan::new(base, 0x20).unwrap(), left);
        assert_eq!(at(0x1_4000, 0x20), 0x1_4000);
        assert_eq!(at(0x1_4ff0, 0x10), 0x1_5000);
        assert_eq!(at(0x1_4000, 1), 0x1_401f);
    }

    // Defect guarded: a refused device access reported as a fault is delivered
    // to the thread's pager, which finds the page mapped and resumes the
    // syscall to be refused again, without end.
    #[test]
    fn a_refused_access_fails_the_call_and_a_fault_names_its_address()
    {
        let span = UserSpan::new(0x1_4000, 0x20).unwrap();
        for access in [UserAccess::Load, UserAccess::Store]
        {
            assert_eq!(restartable_outcome(span, 0, access), Ok(()));
            assert_eq!(
                restartable_outcome(span, COPY_REFUSED, access),
                Err(RestartableError::Failed(SyscallError::InvalidAddress))
            );
            assert_eq!(
                restartable_outcome(span, 0x20, access),
                Err(RestartableError::Faulted(UserCopyFault {
                    va: 0x1_4000,
                    write: access == UserAccess::Store,
                }))
            );
        }
    }
}
