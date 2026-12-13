// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svcmgr/svc-defs/src/serial_clients.rs

//! When svcmgr launches the serial clients: the recipes that seed the
//! `serial` class publication, `devmgr.class.serial`, and so write the
//! console through the serial driver (`docs/console-model.md` § Ownership
//! across the boot lifecycle).
//!
//! init-logd writes the UART by direct port writes until it acknowledges the
//! log sink's `HANDOVER_RELEASE`, and a serial client's bytes written in that
//! window land inside its lines. So svcmgr launches the serial clients after
//! every other recipe ([`defer_serial_clients`]), once the log sink has opened
//! its console writers, which happens only after the release is acknowledged
//! or its handover attempts have ended. The log sink signals a Notification
//! svcmgr gives it in its bootstrap round when it opens them, and svcmgr's main
//! loop leaves the wait ([`SinkOpenWait::poll`]) by one of three exits
//! ([`Release`]): that signal; no log-sink instance running or to be launched or restarted
//! ([`log_sink_present`]), since none will signal; or [`SINK_OPEN_BOUND_MS`] passing, an anomaly svcmgr logs at warn.

use logd_codec::handover::{HANDOVER_CALL_TIMEOUT_MS, RELEASE_RETRY_BUDGET_US};
use logd_codec::sink_open::CONSOLE_WRITERS_OPEN;

use crate::Definition;

/// The longest, in milliseconds, the log sink's handover attempts take when
/// init-logd answers none of them: one `HANDOVER_PULL` call
/// ([`HANDOVER_CALL_TIMEOUT_MS`]), the `HANDOVER_RELEASE` retry budget
/// ([`RELEASE_RETRY_BUDGET_US`]) and the call of its last attempt, which may
/// start just before the budget ends, and the pull that follows an unanswered
/// release (`logd_codec::handover::run_rounds`).
pub(crate) const HANDOVER_ATTEMPTS_MS: u64 =
    3 * HANDOVER_CALL_TIMEOUT_MS as u64 + RELEASE_RETRY_BUDGET_US / 1000;

/// The bound, in milliseconds, on svcmgr's wait for the log sink's signal that
/// its console writers are open. Twice [`HANDOVER_ATTEMPTS_MS`]: the first is
/// the handover attempts' own bound; the second covers the log sink's steps
/// before them (its bootstrap round, the journal bounds memmgr answers, and
/// the serial and framebuffer drivers it resolves through devmgr, taking the
/// driver devmgr serves at once and waiting for none to appear, which
/// `DRIVER_RESOLVE_MS` bounds together), which take a fraction of a second on
/// a healthy boot. A tuning bound: it bounds no capacity, and running out of
/// the serial clients' wait costs only the order it keeps.
///
/// The same bound times svcmgr's report of a restarted log-sink instance with
/// no handover source whose gate is still closed (`crate::sink_watch`), where
/// the handover the derivation above counts is not made, and, when svcmgr
/// holds no open Notification, of any instance that may have no receiver
/// before its gate, whose handover the bound covers as it does the serial
/// clients' wait (`SinkStart::without_steps`): past it svcmgr prints
/// a `log sink not open` line and the death's held lines on the serial driver.
/// svcmgr holds those lines until it reads the instance's gate bit
/// (`crate::held_lines::SinkHeld`), so a gate that opens before the report
/// logs them with its open line, and one that opens after it logs its open
/// line alone. A healthy restarted instance opens its gate well within it
/// (under 150 ms from its creation in CI's svctest cells, as svcmgr's open line
/// reports).
pub const SINK_OPEN_BOUND_MS: u64 = 2 * HANDOVER_ATTEMPTS_MS;

/// Nanoseconds per millisecond.
const NS_PER_MS: u64 = 1_000_000;

/// [`SINK_OPEN_BOUND_MS`] in nanoseconds.
const SINK_OPEN_BOUND_NS: u64 = SINK_OPEN_BOUND_MS * NS_PER_MS;

/// The registry name of the class publication logd's serial sink resolves
/// the serial driver through, after `ipc::published_names::DEVMGR_CLASS_PREFIX`.
const SERIAL_STEM: &[u8] = b"serial";

/// Whether `def` is a serial client: it seeds `devmgr.class.serial`. The log
/// sink, which writes the console itself, is none: its recipe takes no
/// `seed`.
#[must_use]
pub fn is_serial_client(def: &Definition) -> bool
{
    !def.log_sink
        && def.seed.iter().any(|name| {
            name.as_bytes()
                .strip_prefix(ipc::published_names::DEVMGR_CLASS_PREFIX)
                == Some(SERIAL_STEM)
        })
}

/// Move the recipes svcmgr defers to the end of `defs`, which is in launch
/// order (`crate::launch_order`), keeping that order within each part, and
/// return the index of the first deferred one (`defs.len()` when none is).
/// A recipe is deferred when it is a serial client ([`is_serial_client`]) or
/// seeds a name a deferred recipe earlier in launch order provides, so a
/// provider still launches ahead of the services that seed its names. Moves
/// the recipes in place, allocating nothing.
pub fn defer_serial_clients(defs: &mut [Definition]) -> usize
{
    // `defs[..kept]` launches now, `defs[kept..next]` is deferred, both in
    // launch order; `defs[next..]` is not yet looked at.
    let mut kept = 0;
    for next in 0..defs.len()
    {
        let deferred = defs.get(next).is_some_and(|def| {
            is_serial_client(def)
                || defs
                    .get(kept..next)
                    .unwrap_or_default()
                    .iter()
                    .any(|provider| crate::seeds_from(def, provider))
        });
        if deferred
        {
            continue;
        }
        if let Some(moved) = defs.get_mut(kept..=next)
        {
            moved.rotate_right(1);
        }
        kept = kept.saturating_add(1);
    }
    kept
}

/// Why svcmgr ended its wait for the log sink's signal and launched the
/// serial clients.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Release
{
    /// The log sink signalled that its console writers are open.
    Signal,
    /// No log-sink instance runs, so none will signal.
    NoSink,
    /// [`SINK_OPEN_BOUND_MS`] passed with no signal.
    Bound,
}

/// Where svcmgr's wait for the log sink's signal stands ([`SinkOpenWait::poll`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Step
{
    /// The main loop waits at most `ms` milliseconds, at least 1.
    Wait
    {
        ms: u64
    },
    /// Launch the serial clients now, for this reason.
    Release(Release),
}

/// svcmgr's wait for the log sink's signal: the deadline
/// [`SINK_OPEN_BOUND_MS`] after the wait began.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SinkOpenWait
{
    /// The deadline on svcmgr's monotonic clock, in nanoseconds.
    deadline_ns: u64,
}

/// Whether a log-sink entry counts as an instance that runs or will be
/// launched or restarted, for [`SinkOpenWait::poll`]'s `sink_present`:
/// `active` (running, or dead with its death not yet routed), with its restart
/// waiting for memory (`waits_for_memory`, `crate::memory_wait`), which ends
/// in a running instance or in the entry marked down, or with its first launch
/// waiting, to be retried because its binary was not read or held behind such
/// a launch (`waits_to_launch`, `crate::launch_retry`), which ends in a
/// running instance or in the launch given up. An entry marked down, or whose
/// launch failed or was given up, is none of these.
#[must_use]
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "the three flags are the entry's three states that each lead to a running log sink"
)]
pub const fn log_sink_present(active: bool, waits_for_memory: bool, waits_to_launch: bool) -> bool
{
    active || waits_for_memory || waits_to_launch
}

/// Whether the bits taken from svcmgr's log-sink open Notification carry the
/// log sink's signal that its console writers are open
/// ([`CONSOLE_WRITERS_OPEN`]); a bit the log sink signals for another event is
/// no such signal.
#[must_use]
pub const fn writers_open(bits: u64) -> bool
{
    bits & CONSOLE_WRITERS_OPEN != 0
}

impl SinkOpenWait
{
    /// A wait begun at `now_ns` (svcmgr's monotonic clock).
    #[must_use]
    pub const fn new(now_ns: u64) -> Self
    {
        Self {
            deadline_ns: now_ns.saturating_add(SINK_OPEN_BOUND_NS),
        }
    }

    /// Where the wait stands at `now_ns`: `signalled` is whether the log
    /// sink's Notification carries a signal, `sink_present` whether a
    /// log-sink instance runs or will be launched or restarted ([`log_sink_present`]). The
    /// signal releases first, whatever else holds: a log sink opened its
    /// writers, so init-logd writes the UART no more. Then an absent log
    /// sink, then the passed deadline. Otherwise [`Step::Wait`] gives the
    /// time left, at least 1 ms.
    #[must_use]
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "`signalled` and `sink_present` are the two events the wait reads"
    )]
    pub const fn poll(self, signalled: bool, sink_present: bool, now_ns: u64) -> Step
    {
        if signalled
        {
            return Step::Release(Release::Signal);
        }
        if !sink_present
        {
            return Step::Release(Release::NoSink);
        }
        if now_ns >= self.deadline_ns
        {
            return Step::Release(Release::Bound);
        }
        let left = self.deadline_ns.saturating_sub(now_ns).div_ceil(NS_PER_MS);
        Step::Wait {
            ms: if left == 0 { 1 } else { left },
        }
    }
}

/// Whether svcmgr holds a graceful shutdown until the serial clients have
/// launched: when no shutdown actuator is recorded yet and serial clients are
/// still to launch, since the actuator may be one of them, or seed a name one
/// of them provides. With the actuator recorded, or none deferred, the
/// shutdown starts at once.
#[must_use]
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "the decision reads two facts of svcmgr's state, each a yes or no"
)]
pub const fn shutdown_waits_for_release(actuator_recorded: bool, clients_deferred: bool) -> bool
{
    !actuator_recorded && clients_deferred
}

/// The main loop's wait timeout in milliseconds from two timers' (0: none):
/// the shorter of them, or the one that is set.
#[must_use]
pub const fn shorter_timeout(a_ms: u64, b_ms: u64) -> u64
{
    match (a_ms, b_ms)
    {
        (0, ms) | (ms, 0) => ms,
        (a, b) =>
        {
            if a < b
            {
                a
            }
            else
            {
                b
            }
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::parse;

    /// A recipe named `name` providing `provides` and seeding `seed`.
    fn recipe(name: &str, provides: &str, seed: &str) -> Definition
    {
        let line = |key: &str, value: &str| {
            if value.is_empty()
            {
                String::new()
            }
            else
            {
                format!("{key} = {value}\n")
            }
        };
        let contents = format!(
            "binary = /system/services/x\nrestart = on_failure\ncritical = no\nnamespace = none\n{}{}",
            line("provides", provides),
            line("seed", seed)
        );
        parse::parse(name, &contents).expect("valid recipe")
    }

    fn deferred(mut defs: Vec<Definition>) -> (Vec<String>, Vec<String>)
    {
        let split = defer_serial_clients(&mut defs);
        let names: Vec<String> = defs.into_iter().map(|d| d.name).collect();
        let (now, later) = names.split_at(split);
        (now.to_vec(), later.to_vec())
    }

    #[test]
    fn serial_clients_launch_last_in_launch_order()
    {
        let (now, later) = deferred(vec![
            recipe("a", "a.x", ""),
            recipe("logd", "", ""),
            recipe("svctest", "", "devmgr.class.serial devmgr.class.input"),
            recipe("terminal", "", "devmgr.class.input devmgr.class.serial"),
            recipe("usertest", "", "devmgr.class.input"),
        ]);
        assert_eq!(now, ["a", "logd", "usertest"]);
        assert_eq!(later, ["svctest", "terminal"]);
    }

    #[test]
    fn another_serial_publication_is_no_serial_client()
    {
        // `serial-deny` is a class file of its own, which logd never resolves.
        assert!(!is_serial_client(&recipe(
            "t",
            "",
            "devmgr.class.serial-deny"
        )));
        assert!(!is_serial_client(&recipe("t", "", "serial")));
        assert!(is_serial_client(&recipe("t", "", "devmgr.class.serial")));
    }

    // A deferred provider takes the services that seed its names with it, so
    // each still launches after it, while a provider it seeds from stays.
    #[test]
    fn a_deferred_provider_takes_its_consumers_and_keeps_their_order()
    {
        let (now, later) = deferred(vec![
            recipe("base", "base.x", ""),
            recipe("console", "console.x", "base.x devmgr.class.serial"),
            recipe("other", "other.x", "base.x"),
            recipe("shell", "", "console.x"),
            recipe("user", "", "other.x"),
            recipe("view", "", "shell.y console.x"),
        ]);
        assert_eq!(now, ["base", "other", "user"]);
        assert_eq!(later, ["console", "shell", "view"]);
    }

    #[test]
    fn nothing_is_deferred_without_a_serial_client()
    {
        let (now, later) = deferred(vec![recipe("a", "a.x", ""), recipe("b", "", "a.x")]);
        assert_eq!(now, ["a", "b"]);
        assert_eq!(later, Vec::<String>::new());
        assert_eq!(defer_serial_clients(&mut []), 0);
    }

    #[test]
    fn the_bound_is_derived_from_the_handover_attempts()
    {
        // 3 calls of 1 s and the 1 s release budget, doubled.
        assert_eq!(HANDOVER_ATTEMPTS_MS, 4_000);
        assert_eq!(SINK_OPEN_BOUND_MS, 8_000);
    }

    const MS: u64 = NS_PER_MS;

    // The three exits: the signal, no log sink, the bound.
    #[test]
    fn the_signal_releases_the_serial_clients()
    {
        let wait = SinkOpenWait::new(5 * MS);
        assert_eq!(
            wait.poll(true, true, 6 * MS),
            Step::Release(Release::Signal)
        );
        // A signal sent before the sink died still releases by it.
        assert_eq!(
            wait.poll(true, false, 6 * MS),
            Step::Release(Release::Signal)
        );
        // And one read past the deadline: the sink did open.
        let late = 5 * MS + SINK_OPEN_BOUND_NS;
        assert_eq!(wait.poll(true, true, late), Step::Release(Release::Signal));
    }

    #[test]
    fn only_the_writers_open_bit_is_the_signal()
    {
        assert!(writers_open(CONSOLE_WRITERS_OPEN));
        assert!(writers_open(CONSOLE_WRITERS_OPEN | (1 << 1)));
        assert!(!writers_open(0));
        assert!(!writers_open(1 << 1));
        assert!(!writers_open(!CONSOLE_WRITERS_OPEN));
    }

    #[test]
    fn a_log_sink_waiting_for_memory_holds_the_serial_clients()
    {
        assert!(log_sink_present(true, false, false));
        assert!(log_sink_present(false, true, false));
        assert!(!log_sink_present(false, false, false));
        // A log sink whose restart waits for memory keeps the wait open until
        // its bound, so init-logd's window stays closed to the serial clients.
        let wait = SinkOpenWait::new(0);
        let present = log_sink_present(false, true, false);
        assert_eq!(
            wait.poll(false, present, MS),
            Step::Wait {
                ms: SINK_OPEN_BOUND_MS - 1
            }
        );
        assert_eq!(
            wait.poll(false, present, SINK_OPEN_BOUND_NS),
            Step::Release(Release::Bound)
        );
    }

    #[test]
    fn a_log_sink_whose_first_launch_waits_holds_the_serial_clients()
    {
        // A log sink whose first launch waits to be retried, or is held, has
        // no active entry and no memory wait, yet launches later: the wait
        // stays open until its bound rather than releasing as for no log sink.
        let wait = SinkOpenWait::new(0);
        let present = log_sink_present(false, false, true);
        assert!(present);
        assert_eq!(
            wait.poll(false, present, MS),
            Step::Wait {
                ms: SINK_OPEN_BOUND_MS - 1
            }
        );
    }

    #[test]
    fn no_log_sink_releases_the_serial_clients_at_once()
    {
        let wait = SinkOpenWait::new(0);
        assert_eq!(wait.poll(false, false, 0), Step::Release(Release::NoSink));
        assert_eq!(wait.poll(false, false, MS), Step::Release(Release::NoSink));
    }

    #[test]
    fn the_bound_releases_the_serial_clients_once_it_passes()
    {
        let start = 7 * MS;
        let wait = SinkOpenWait::new(start);
        assert_eq!(
            wait.poll(false, true, start),
            Step::Wait {
                ms: SINK_OPEN_BOUND_MS
            }
        );
        // The time left rounds up, and is never 0 before the deadline.
        let near = start + SINK_OPEN_BOUND_NS - 1;
        assert_eq!(wait.poll(false, true, near), Step::Wait { ms: 1 });
        let at = start + SINK_OPEN_BOUND_NS;
        assert_eq!(wait.poll(false, true, at), Step::Release(Release::Bound));
        assert_eq!(
            wait.poll(false, true, at + MS),
            Step::Release(Release::Bound)
        );
    }

    #[test]
    fn a_shutdown_waits_only_for_a_deferred_actuator()
    {
        assert!(shutdown_waits_for_release(false, true));
        assert!(!shutdown_waits_for_release(true, true));
        assert!(!shutdown_waits_for_release(false, false));
        assert!(!shutdown_waits_for_release(true, false));
    }

    #[test]
    fn the_wait_takes_the_shorter_timeout_of_two()
    {
        assert_eq!(shorter_timeout(0, 0), 0);
        assert_eq!(shorter_timeout(0, 5), 5);
        assert_eq!(shorter_timeout(7, 0), 7);
        assert_eq!(shorter_timeout(7, 5), 5);
        assert_eq!(shorter_timeout(3, 5), 3);
    }
}
