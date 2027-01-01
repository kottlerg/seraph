// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/blk_region.rs

//! A client's wait for its region: until the block driver has mapped it for the
//! device or refused it ([`mapped`]), and until the device's access to it has
//! ended ([`withdrawn`]).
//!
//! The driver answers `BLK_REGISTER_REGION` and `BLK_UNREGISTER_REGION` before
//! devmgr has made or withdrawn the mapping, and signals the region's liveness
//! Notification when devmgr has (`blk_labels::REGION_READY` and the bits beside
//! it). A thread parked on a Notification is not woken when the driver dies, so
//! both waits look for a signal in rounds of [`ROUND_MS`] and ask the driver
//! between them (`BLK_REGION_STATE` on the region cap): that call fails once the
//! driver has died or the cap is revoked, which ends the wait.
//!
//! A system sleep can hold the device of a region that is mapped. The driver then
//! answers a transfer and the question `REGION_PENDING`, and signals nothing when
//! the device serves again, so [`mapped`] finds that at the end of a round.
//!
//! The two waits take the look and the call as closures, so a client bounds each
//! as it trusts its driver, and a host test drives them.

// Under `rustc-dep-of-std` the crate is `no_core`, so this module imports the
// prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::blk_errors;
use crate::blk_labels::{
    REGION_NOT_WITHDRAWN, REGION_READY, REGION_REFUSED_FAULT, REGION_REFUSED_LIMIT,
    REGION_WITHDRAWN,
};

/// How long, in milliseconds, a wait looks for a signal before it asks the
/// driver. A signal ends the look at once, so the round decides only how late a
/// client finds what no signal tells: that its driver died, or that a device a
/// system sleep held serves again. Against that stands one call a round while
/// devmgr does not answer or a sleep holds the device. A tuning value that bounds
/// no capacity.
pub const ROUND_MS: u64 = 1000;

/// What one look at a region's liveness Notification found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seen
{
    /// The driver signalled these bits, which the look took.
    Signal(u64),
    /// No signal within the look.
    Nothing,
    /// The caller's own time for the wait is over.
    TimeUp,
    /// The capability names no Notification the caller can wait on.
    NoCap,
}

/// Look for a signal on the liveness cap `liveness` for `ms` milliseconds, or
/// take what is pending now when `ms` is 0.
#[must_use]
pub fn look(liveness: u64, ms: u64) -> Seen
{
    // 0 is the syscall's wait without a bound.
    let ms = if ms == 0
    {
        syscall_abi::WAIT_TRY_ONCE
    }
    else
    {
        ms
    };
    seen(syscall::notification_wait_timeout(liveness, ms))
}

/// Read a wait's result as [`look`] returns it: a wait that ended without a bit,
/// at its bound, with none pending or interrupted, found nothing.
fn seen(result: Result<u64, i64>) -> Seen
{
    const WOULD_BLOCK: i64 = syscall_abi::SyscallError::WouldBlock as i64;
    const INTERRUPTED: i64 = syscall_abi::SyscallError::Interrupted as i64;
    match result
    {
        Ok(0) | Err(WOULD_BLOCK | INTERRUPTED) => Seen::Nothing,
        Ok(bits) => Seen::Signal(bits),
        Err(_) => Seen::NoCap,
    }
}

/// The `blk_errors` label of `reply`, a reply to `BLK_REGION_STATE`, for the
/// `ask` of the two waits; `None`, as for a call that failed, for a reply the
/// driver's protocol does not allow, whose capabilities are deleted.
#[must_use]
pub fn state(reply: &crate::IpcMessage) -> Option<u64>
{
    match crate::reply::take::<0, 0>(reply, &crate::blk_labels::REFUSALS)
    {
        Ok(_) => Some(blk_errors::SUCCESS),
        Err(crate::reply::Fault::Refused(code)) => Some(code),
        Err(crate::reply::Fault::Malformed) => None,
    }
}

/// How a registration stands ([`mapped`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mapped
{
    /// The device reaches the region: it serves transfers.
    Ready,
    /// The driver refused the region with this `blk_errors` code, and serves
    /// nothing on it. The client drops its caps.
    Refused(u64),
    /// The region ended before it was mapped, or the client's caps with it.
    Ended,
    /// The driver died, or the region cap was revoked: the call on it failed.
    Gone,
    /// The caller's time is over, and the driver still waits for devmgr or for
    /// the end of a system sleep.
    Waiting,
}

/// Wait until a region serves transfers, or is refused or ended: one just
/// registered, or one whose transfer was answered `REGION_PENDING`.
///
/// `look` looks for a signal on the region's liveness cap for the milliseconds
/// it is given, 0 for what is pending now ([`look`](fn@look)). `ask` sends
/// `BLK_REGION_STATE` on the region cap and returns the reply's label
/// ([`state`]), `None` when the call failed.
pub fn mapped(mut look: impl FnMut(u64) -> Seen, mut ask: impl FnMut() -> Option<u64>) -> Mapped
{
    loop
    {
        match look(ROUND_MS)
        {
            Seen::Signal(bits) =>
            {
                if let Some(state) = registration(bits)
                {
                    return state;
                }
            }
            Seen::Nothing =>
            {}
            Seen::TimeUp => return Mapped::Waiting,
            Seen::NoCap => return Mapped::Gone,
        }
        match ask()
        {
            Some(blk_errors::REGION_PENDING) =>
            {}
            Some(blk_errors::SUCCESS) => return Mapped::Ready,
            Some(blk_errors::OUT_OF_BOUNDS) => return Mapped::Ended,
            Some(code) => return Mapped::Refused(code),
            // The driver signals before anything is revoked, so what it had to
            // say is pending by now.
            None =>
            {
                let last = match look(0)
                {
                    Seen::Signal(bits) => registration(bits),
                    Seen::Nothing | Seen::TimeUp | Seen::NoCap => None,
                };
                return last.unwrap_or(Mapped::Gone);
            }
        }
    }
}

/// What the bits `bits` say of a registration, `None` for none it defines. An
/// ended region is ended whatever it was before.
const fn registration(bits: u64) -> Option<Mapped>
{
    if bits & (REGION_WITHDRAWN | REGION_NOT_WITHDRAWN) != 0
    {
        Some(Mapped::Ended)
    }
    else if bits & REGION_REFUSED_LIMIT != 0
    {
        Some(Mapped::Refused(blk_errors::REGION_LIMIT))
    }
    else if bits & REGION_REFUSED_FAULT != 0
    {
        Some(Mapped::Refused(blk_errors::DEVICE_FAULT))
    }
    else if bits & REGION_READY != 0
    {
        Some(Mapped::Ready)
    }
    else
    {
        None
    }
}

/// How the device's access to an ended region stands ([`withdrawn`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Withdrawal
{
    /// The device reaches no frame of the region: the client may put other
    /// data in them.
    Done,
    /// devmgr did not withdraw the mapping: the device may still reach the
    /// frames.
    Failed,
    /// The driver is gone and left no outcome: the device may still reach the
    /// frames until devmgr has confirmed it stopped.
    Unknown,
    /// The caller's time is over and the driver still waits for devmgr.
    Waiting,
}

/// Wait until the device's access to the region just unregistered, or whose grant
/// was retired, has ended or has failed to end. `look` and `ask` are those of
/// [`mapped`].
///
/// Only a client that reuses the region's frames itself needs this wait. One
/// that gives them back to memmgr does not: devmgr's hold keeps them out of the
/// pool until the device reaches none of them.
pub fn withdrawn(
    mut look: impl FnMut(u64) -> Seen,
    mut ask: impl FnMut() -> Option<u64>,
) -> Withdrawal
{
    loop
    {
        match look(ROUND_MS)
        {
            Seen::Signal(bits) =>
            {
                if let Some(state) = outcome(bits)
                {
                    return state;
                }
            }
            Seen::Nothing =>
            {}
            Seen::TimeUp => return Withdrawal::Waiting,
            Seen::NoCap => return Withdrawal::Unknown,
        }
        // Any answer comes from a driver that lives and still owes the signal.
        if ask().is_none()
        {
            let last = match look(0)
            {
                Seen::Signal(bits) => outcome(bits),
                Seen::Nothing | Seen::TimeUp | Seen::NoCap => None,
            };
            return last.unwrap_or(Withdrawal::Unknown);
        }
    }
}

/// What the bits `bits` say of an ended region's mapping, `None` when neither
/// outcome is among them. The worse of the two holds.
const fn outcome(bits: u64) -> Option<Withdrawal>
{
    if bits & REGION_NOT_WITHDRAWN != 0
    {
        Some(Withdrawal::Failed)
    }
    else if bits & REGION_WITHDRAWN != 0
    {
        Some(Withdrawal::Done)
    }
    else
    {
        None
    }
}

#[cfg(test)]
mod tests
{
    extern crate std;

    use super::*;
    use core::cell::RefCell;
    use std::vec::Vec;

    /// Run `wait` over the looks and the answers given, which it must use up in
    /// order, and return its result with the milliseconds of each look.
    fn run<T>(
        looks: &[Seen],
        answers: &[Option<u64>],
        wait: impl FnOnce(&mut dyn FnMut(u64) -> Seen, &mut dyn FnMut() -> Option<u64>) -> T,
    ) -> (T, Vec<u64>)
    {
        let asked = RefCell::new(answers.iter());
        let mut looks = looks.iter();
        let mut waited = Vec::new();
        let got = wait(
            &mut |ms| {
                waited.push(ms);
                *looks.next().expect("a look past the script")
            },
            &mut || *asked.borrow_mut().next().expect("a call past the script"),
        );
        assert_eq!(looks.next(), None, "a look the wait did not make");
        assert_eq!(
            asked.borrow_mut().next(),
            None,
            "a call the wait did not make"
        );
        (got, waited)
    }

    fn run_mapped(looks: &[Seen], answers: &[Option<u64>]) -> (Mapped, Vec<u64>)
    {
        run(looks, answers, |look, ask| mapped(look, ask))
    }

    fn run_withdrawn(looks: &[Seen], answers: &[Option<u64>]) -> (Withdrawal, Vec<u64>)
    {
        run(looks, answers, |look, ask| withdrawn(look, ask))
    }

    // Defect caught: a registration's signal read as another state, or a call
    // made to a driver that has already signalled.
    #[test]
    fn a_signal_ends_the_wait_for_a_registration()
    {
        for (bits, state) in [
            (REGION_READY, Mapped::Ready),
            (
                REGION_REFUSED_LIMIT,
                Mapped::Refused(blk_errors::REGION_LIMIT),
            ),
            (
                REGION_REFUSED_FAULT,
                Mapped::Refused(blk_errors::DEVICE_FAULT),
            ),
            (REGION_WITHDRAWN, Mapped::Ended),
            (REGION_READY | REGION_NOT_WITHDRAWN, Mapped::Ended),
            (REGION_REFUSED_LIMIT | REGION_WITHDRAWN, Mapped::Ended),
        ]
        {
            assert_eq!(
                run_mapped(&[Seen::Signal(bits)], &[]),
                (state, [ROUND_MS].to_vec()),
                "bits {bits:#x}"
            );
        }
    }

    // Defect caught: a client that takes a driver waiting for devmgr as failed,
    // or one whose signal was lost and that never learns the state.
    #[test]
    fn a_waiting_driver_is_asked_each_round_until_it_says_otherwise()
    {
        let pending = Some(blk_errors::REGION_PENDING);
        for (answer, state) in [
            (blk_errors::SUCCESS, Mapped::Ready),
            (blk_errors::OUT_OF_BOUNDS, Mapped::Ended),
            (
                blk_errors::REGION_LIMIT,
                Mapped::Refused(blk_errors::REGION_LIMIT),
            ),
        ]
        {
            assert_eq!(
                run_mapped(&[Seen::Nothing; 3], &[pending, pending, Some(answer)]),
                (state, [ROUND_MS; 3].to_vec())
            );
        }
        assert_eq!(
            run_mapped(&[Seen::Nothing, Seen::TimeUp], &[pending]).0,
            Mapped::Waiting
        );
        // A bit the protocol does not define decides nothing.
        assert_eq!(
            run_mapped(&[Seen::Signal(1 << 40), Seen::TimeUp], &[pending]).0,
            Mapped::Waiting
        );
    }

    // Defect caught: a wait that never ends once the driver died with the
    // registration pending, or one that loses the signal the driver gave
    // before the cap went.
    #[test]
    fn a_failed_call_ends_a_wait_after_one_last_look()
    {
        assert_eq!(
            run_mapped(&[Seen::Nothing, Seen::Nothing], &[None]),
            (Mapped::Gone, [ROUND_MS, 0].to_vec())
        );
        assert_eq!(
            run_mapped(&[Seen::Nothing, Seen::Signal(REGION_READY)], &[None]).0,
            Mapped::Ready
        );
        assert_eq!(run_mapped(&[Seen::NoCap], &[]).0, Mapped::Gone);
        assert_eq!(
            run_withdrawn(&[Seen::Nothing, Seen::Nothing], &[None]),
            (Withdrawal::Unknown, [ROUND_MS, 0].to_vec())
        );
        assert_eq!(
            run_withdrawn(&[Seen::Nothing, Seen::Signal(REGION_WITHDRAWN)], &[None]).0,
            Withdrawal::Done
        );
        assert_eq!(run_withdrawn(&[Seen::NoCap], &[]).0, Withdrawal::Unknown);
    }

    // Defect caught: frames reused on a signal or an answer that says nothing of
    // the device: the registration's own bit still pending, or the driver
    // saying that the region has ended.
    #[test]
    fn only_the_outcome_says_that_the_device_reaches_nothing()
    {
        assert_eq!(
            run_withdrawn(
                &[
                    Seen::Signal(REGION_READY),
                    Seen::Nothing,
                    Seen::Signal(REGION_READY | REGION_WITHDRAWN),
                ],
                &[
                    Some(blk_errors::OUT_OF_BOUNDS),
                    Some(blk_errors::OUT_OF_BOUNDS)
                ]
            )
            .0,
            Withdrawal::Done
        );
        assert_eq!(
            run_withdrawn(
                &[Seen::Signal(REGION_WITHDRAWN | REGION_NOT_WITHDRAWN)],
                &[]
            )
            .0,
            Withdrawal::Failed
        );
        assert_eq!(run_withdrawn(&[Seen::TimeUp], &[]).0, Withdrawal::Waiting);
    }

    // Defect caught: an empty or interrupted wait taken as a lost cap, which
    // ends a registration that only waits, or a lost cap taken as an empty
    // wait, which turns the rounds into a loop of calls.
    #[test]
    fn a_look_tells_an_empty_wait_from_a_lost_cap()
    {
        use syscall_abi::SyscallError;
        assert_eq!(seen(Ok(0)), Seen::Nothing);
        assert_eq!(seen(Ok(5)), Seen::Signal(5));
        assert_eq!(seen(Err(SyscallError::WouldBlock as i64)), Seen::Nothing);
        assert_eq!(seen(Err(SyscallError::Interrupted as i64)), Seen::Nothing);
        assert_eq!(
            seen(Err(SyscallError::InvalidCapability as i64)),
            Seen::NoCap
        );
    }
}
