// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/process-table/src/ends.rs

//! The end of a process as procmgr states it: the exit reason its death
//! relay, its end queue, logd and `QUERY_PROCESS` read, and the event its
//! observers are posted (`procmgr_labels::OBSERVE`;
//! docs/process-lifecycle.md § Exit reason).

use ipc::procmgr_labels::{
    OBSERVE_CAUSE_DESTROYED, OBSERVE_CAUSE_EXITED, OBSERVE_CAUSE_INTERRUPTED, OBSERVE_EVENT_END,
    ObserverEvent,
};

/// One process's end: its exit reason and its observers' event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct End
{
    /// The exit reason, in the kernel's encoding.
    pub reason: u64,
    /// The end event its observers are posted.
    pub observed: ObserverEvent,
}

impl End
{
    /// A terminal end procmgr reaps, an exit or a fault, with the kernel's
    /// `reason`: [`OBSERVE_CAUSE_EXITED`], the code the reason.
    #[must_use]
    pub fn exited(reason: u64) -> Self
    {
        Self {
            reason,
            observed: ObserverEvent {
                event: OBSERVE_EVENT_END,
                cause: OBSERVE_CAUSE_EXITED,
                code: u32::try_from(reason).unwrap_or(u32::MAX),
                stated: false,
            },
        }
    }

    /// A destroy of a running process: `EXIT_KILLED`, the reason the kernel
    /// records for a thread a teardown stops, with
    /// [`OBSERVE_CAUSE_DESTROYED`].
    #[must_use]
    pub fn destroyed() -> Self
    {
        Self {
            reason: syscall_abi::EXIT_KILLED,
            observed: ObserverEvent {
                event: OBSERVE_EVENT_END,
                cause: OBSERVE_CAUSE_DESTROYED,
                code: u32::try_from(syscall_abi::EXIT_KILLED).unwrap_or(u32::MAX),
                stated: false,
            },
        }
    }

    /// The destroy an `INTERRUPT`'s default makes: `EXIT_KILLED`, as any
    /// destroy, its observers told [`OBSERVE_CAUSE_INTERRUPTED`] with the
    /// interrupt's `code`.
    #[must_use]
    pub fn interrupted(code: u32) -> Self
    {
        Self {
            reason: syscall_abi::EXIT_KILLED,
            observed: ObserverEvent {
                event: OBSERVE_EVENT_END,
                cause: OBSERVE_CAUSE_INTERRUPTED,
                code,
                stated: false,
            },
        }
    }

    /// The end a teardown that ends a process gives it: `ended`, the reason
    /// it ended with when it ended before the teardown, as a reaped end
    /// ([`Self::exited`]), since the first terminal end is the process's;
    /// else `noted`, the end the request that began the teardown gives it
    /// (an `INTERRUPT`'s destroy, noted on the entry, or an `EXIT_AS`);
    /// else a destroy's ([`Self::destroyed`]).
    #[must_use]
    pub fn of(ended: Option<u64>, noted: Option<Self>) -> Self
    {
        ended
            .map(Self::exited)
            .or(noted)
            .unwrap_or_else(Self::destroyed)
    }
}

#[cfg(test)]
mod tests
{
    use super::End;
    use ipc::procmgr_labels::{
        ExitAsRequest, OBSERVE_CAUSE_DESTROYED, OBSERVE_CAUSE_EXITED, OBSERVE_CAUSE_INTERRUPTED,
        OBSERVE_EVENT_END, ObserverEvent,
    };
    use syscall_abi::{EXIT_FAULT_BASE, EXIT_KILLED};

    /// The end an `EXIT_AS` of `cause` and `code` notes.
    fn stated(cause: u8, code: u32) -> End
    {
        let request = ExitAsRequest { cause, code };
        End {
            reason: request.exit_reason(),
            observed: request.observed(),
        }
    }

    // Defect caught: a noted end (an interrupt's destroy, an EXIT_AS) posted
    // over an end the process reached first, so its observers and its relay
    // read another end than the kernel recorded; a noted end lost, so an
    // interrupted process is posted as a plain destroy; or a destroy's end
    // posted with a reason other than EXIT_KILLED.
    #[test]
    fn the_first_end_stands_then_the_noted_one_then_a_destroy()
    {
        let fault = EXIT_FAULT_BASE + 14;
        assert_eq!(
            End::of(Some(fault), Some(End::interrupted(7))),
            End::exited(fault)
        );
        assert_eq!(End::of(Some(3), None).observed.cause, OBSERVE_CAUSE_EXITED);
        assert_eq!(End::of(Some(3), None).observed.code, 3);
        assert_eq!(
            End::of(None, Some(End::interrupted(7))),
            End::interrupted(7)
        );
        let interrupted = End::interrupted(7);
        assert_eq!(interrupted.reason, EXIT_KILLED);
        assert_eq!(
            interrupted.observed,
            ObserverEvent {
                event: OBSERVE_EVENT_END,
                cause: OBSERVE_CAUSE_INTERRUPTED,
                code: 7,
                stated: false,
            }
        );
        let destroyed = End::of(None, None);
        assert_eq!(destroyed.reason, EXIT_KILLED);
        assert_eq!(destroyed.observed.cause, OBSERVE_CAUSE_DESTROYED);
        assert!(!destroyed.observed.stated);
        let exit_as = stated(OBSERVE_CAUSE_EXITED, 5);
        assert_eq!(End::of(None, Some(exit_as)), exit_as);
        assert_eq!(exit_as.reason, 5);
        assert!(exit_as.observed.stated);
        assert_eq!(stated(OBSERVE_CAUSE_DESTROYED, 5).reason, EXIT_KILLED);
        for end in [destroyed, interrupted, exit_as, End::exited(fault)]
        {
            assert_eq!(
                ObserverEvent::decode(end.observed.payload()),
                Some(end.observed)
            );
        }
    }
}
