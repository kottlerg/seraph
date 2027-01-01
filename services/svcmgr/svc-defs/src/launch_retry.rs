// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svcmgr/svc-defs/src/launch_retry.rs

//! The launch retry: the bound and the delays on which svcmgr makes again the
//! create of a launch, a first launch or a restart, that failed because the
//! service's binary was not read ([`CreateFailure::NotRead`]) or, for a
//! restart, because procmgr had not torn the last instance down
//! ([`CreateFailure::NotReleased`]), and the hold of a first launch behind a
//! provider whose launch waits to be retried
//! (`services/svcmgr/docs/restart-protocol.md` § Launch retry).
//!
//! A restart's create follows the end procmgr posts of the last instance once
//! it has reclaimed what that instance and every process below it held: until
//! then its memory is not back, and a receive it was parked in can still take
//! a request of the service's endpoint. svcmgr waits for the post up to
//! [`RELEASE_BOUND_MS`], and otherwise makes the create after the delays
//! below: a teardown is as long as what the instance held, and waits for those
//! procmgr runs before it.
//!
//! A file server that stalls or fails a read (slow hardware, error recovery,
//! a loaded host) fails a create that a later one can outlive: the walk to
//! the binary answers an I/O error once vfsd's bound on a call that falls
//! through to the root filesystem ends it, and procmgr answers `IO_ERROR`
//! when its read of the file fails. svcmgr makes the create again after the
//! delays of [`retry_delay_ms`], up to [`LAUNCH_RETRY_LIMIT`] retries, from
//! its main loop, which serves every other death and request meanwhile. The
//! same answers come from a failure no retry outlives (a corrupt directory
//! entry, a device gone): such a launch is retried within the bound all the
//! same, and given up at its end.
//!
//! A provider whose first launch waits to be retried has published none of its
//! names, beyond those a seed cycle reserved for its seeds on the endpoint
//! created for it ahead of its launch ([`crate::seed_cycle`]), which stay while
//! it waits and go with the endpoint when it is given up; a consumer launched
//! meanwhile would resolve its seed of any other name of that provider to
//! nothing for the life of its instance. A first launch whose seed names a name
//! a waiting launch before it provides is held ([`held_by`]), and is made once
//! no launch before it holds it ([`first_released`]): its provider has
//! launched, or its retries are given up and the seed is unresolved, as for any
//! provider whose launch failed.

use crate::Definition;
use crate::memory_wait::Timer;

/// The retries svcmgr makes of one launch whose create failed for a cause it
/// retries later ([`CreateFailure::retried_later`]), before it gives the
/// launch up. With the delays of
/// [`retry_delay_ms`] they span 63 s, as devmgr's retries of a driver's
/// start do (`services/devmgr/docs/responsibilities.md` § Create retry), past
/// a stall of the root filesystem of tens of seconds. A tuning value.
pub const LAUNCH_RETRY_LIMIT: u32 = 6;

/// The delay before a launch's first retry, in milliseconds; each later
/// retry waits twice the delay before it ([`retry_delay_ms`]).
pub const LAUNCH_RETRY_FIRST_MS: u64 = 1000;

/// The longest svcmgr waits for the end of a service's last instance before
/// one attempt at the next one's create, in milliseconds. svcmgr's main
/// thread serves nothing else meanwhile, and the log sink's restart budget
/// takes one such wait for each kill of a hung instance (`crate::sink_watch`), which bounds it. A
/// tuning value.
pub const RELEASE_BOUND_MS: u64 = 500;

/// Nanoseconds per millisecond.
const NS_PER_MS: u64 = 1_000_000;

/// The delay before retry `retry` of a launch, counted from 1, in
/// milliseconds: [`LAUNCH_RETRY_FIRST_MS`], doubled for each retry before
/// it. `None` for 0 and past [`LAUNCH_RETRY_LIMIT`]: the launch is given up.
#[must_use]
pub const fn retry_delay_ms(retry: u32) -> Option<u64>
{
    let Some(doublings) = retry.checked_sub(1)
    else
    {
        return None;
    };
    if retry > LAUNCH_RETRY_LIMIT
    {
        return None;
    }
    LAUNCH_RETRY_FIRST_MS.checked_shl(doublings)
}

/// One launch that waits to be retried: the number of its next retry,
/// counted from 1, and the monotonic time, in nanoseconds, it falls due at.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LaunchRetry
{
    retry: u32,
    due_ns: u64,
}

impl LaunchRetry
{
    /// The retry that follows attempt `made` of a launch, failed at
    /// `now_ns` for a cause retried later: `made` is 0 for the launch
    /// itself and `n` for its retry `n`. Retry `made + 1`, due its delay
    /// ([`retry_delay_ms`]) after `now_ns`; `None` once `made` is
    /// [`LAUNCH_RETRY_LIMIT`]: the launch is given up.
    #[must_use]
    pub fn after(made: u32, now_ns: u64) -> Option<Self>
    {
        let retry = made.checked_add(1)?;
        let delay_ns = retry_delay_ms(retry)?.checked_mul(NS_PER_MS)?;
        Some(Self {
            retry,
            due_ns: now_ns.saturating_add(delay_ns),
        })
    }

    /// The number of this retry, counted from 1.
    #[must_use]
    pub const fn retry(&self) -> u32
    {
        self.retry
    }

    /// The delay this retry was scheduled after, in milliseconds.
    #[must_use]
    pub const fn delay_ms(&self) -> u64
    {
        match retry_delay_ms(self.retry)
        {
            Some(ms) => ms,
            None => 0,
        }
    }

    /// Whether this retry is due at `now_ns`.
    #[must_use]
    pub const fn due(&self, now_ns: u64) -> bool
    {
        now_ns >= self.due_ns
    }
}

/// Where the launch retries `retries` stand at `now_ns`, for svcmgr's main
/// loop: [`Timer::Due`] when one of them is due, [`Timer::Wait`] with the
/// time left to the earliest, at least 1 ms, otherwise, and [`Timer::Off`]
/// when there are none. Each retry keeps its due time whatever wakes the
/// loop, so no stream of requests holds one off.
#[must_use]
pub fn poll<'a>(retries: impl IntoIterator<Item = &'a LaunchRetry>, now_ns: u64) -> Timer
{
    let Some(earliest) = retries.into_iter().map(|r| r.due_ns).min()
    else
    {
        return Timer::Off;
    };
    if now_ns >= earliest
    {
        return Timer::Due;
    }
    Timer::Wait {
        ms: earliest.saturating_sub(now_ns).div_ceil(NS_PER_MS).max(1),
    }
}

/// The first of `waiting` that holds the first launch of `def`: a launch
/// waiting to be retried, or held itself, that provides a name a seed of
/// `def` names, or for the log sink a name its round resolves
/// ([`crate::LOG_SINK_RESOLVES`]); `None` when none does. `waiting` holds the launches before
/// `def` in launch order (`crate::launch_order`).
#[must_use]
pub fn held_by<'a>(
    def: &Definition,
    waiting: impl IntoIterator<Item = &'a Definition>,
) -> Option<&'a Definition>
{
    waiting
        .into_iter()
        .find(|provider| crate::resolves_from(def, provider))
}

/// The index of the first held launch of `pending`, launches in launch order
/// that wait (`held` false: waiting to be retried) or are held (`held`
/// true), that no launch before it holds any longer ([`held_by`]); `None`
/// when every held launch is still held. svcmgr makes it, and asks again,
/// after each launch that leaves the list.
#[must_use]
pub fn first_released<T>(
    pending: &[T],
    def: impl Fn(&T) -> &Definition,
    held: impl Fn(&T) -> bool,
) -> Option<usize>
{
    (0..pending.len()).find(|&i| {
        let (Some(before), Some(this)) = (pending.get(..i), pending.get(i))
        else
        {
            return false;
        };
        held(this) && held_by(def(this), before.iter().map(&def)).is_none()
    })
}

#[cfg(test)]
mod tests
{
    use super::*;

    /// A recipe named `name` that provides `provides` and seeds `seeds`.
    fn definition(name: &str, provides: &[&str], seeds: &[&str]) -> Definition
    {
        let mut contents = String::from(
            "binary = /system/services/x\nrestart = always\ncritical = no\nnamespace = none\n",
        );
        if !provides.is_empty()
        {
            contents.push_str("provides = ");
            contents.push_str(&provides.join(" "));
            contents.push('\n');
        }
        if !seeds.is_empty()
        {
            contents.push_str("seed = ");
            contents.push_str(&seeds.join(" "));
            contents.push('\n');
        }
        crate::parse::parse(name, &contents).expect("valid recipe")
    }

    #[test]
    fn delays_double_from_one_second_for_six_retries()
    {
        let delays: Vec<Option<u64>> = (0..=7).map(retry_delay_ms).collect();
        assert_eq!(
            delays,
            [
                None,
                Some(1000),
                Some(2000),
                Some(4000),
                Some(8000),
                Some(16000),
                Some(32000),
                None
            ]
        );
    }

    #[test]
    fn retries_chain_to_the_limit_then_give_up()
    {
        let mut now = 5_000_000_000u64;
        let mut retry = LaunchRetry::after(0, now);
        let mut made = Vec::new();
        while let Some(r) = retry
        {
            assert!(!r.due(now));
            now = now.saturating_add(r.delay_ms() * NS_PER_MS);
            assert!(r.due(now));
            made.push((r.retry(), r.delay_ms()));
            retry = LaunchRetry::after(r.retry(), now);
        }
        assert_eq!(
            made,
            [
                (1, 1000),
                (2, 2000),
                (3, 4000),
                (4, 8000),
                (5, 16000),
                (6, 32000)
            ]
        );
    }

    #[test]
    fn poll_waits_for_the_earliest_retry()
    {
        let now = 1_000_000_000u64;
        assert_eq!(poll(&[], now), Timer::Off);
        let a = LaunchRetry::after(1, now).unwrap();
        let b = LaunchRetry::after(0, now).unwrap();
        assert_eq!(poll(&[a, b], now), Timer::Wait { ms: 1000 });
        assert_eq!(poll(&[a, b], now + 999_999_500), Timer::Wait { ms: 1 });
        assert_eq!(poll(&[a, b], now + 1_000_000_000), Timer::Due);
    }

    #[test]
    fn a_consumer_is_held_by_a_waiting_provider_of_its_seed()
    {
        let provider = definition("netd", &["net"], &[]);
        let other = definition("logd2", &["log2"], &[]);
        let consumer = definition("shell", &[], &["net"]);
        let free = definition("hello", &[], &["log2"]);
        assert_eq!(
            held_by(&consumer, [&other, &provider]).map(|d| d.name.as_str()),
            Some("netd")
        );
        assert!(held_by(&free, [&provider]).is_none());
    }

    // Defect caught: the log sink declares no seed, so its first launch was
    // never held, and launched with no `timed` while timed's launch waited to
    // be retried; its round resolves `timed` only at its start.
    #[test]
    fn the_log_sink_is_held_by_a_waiting_provider_of_what_its_round_resolves()
    {
        let timed = definition("timed", &["timed"], &[]);
        let other = definition("netd", &["net"], &[]);
        let mut logd = definition("logd", &[], &[]);
        logd.log_sink = true;
        assert_eq!(
            held_by(&logd, [&other, &timed]).map(|d| d.name.as_str()),
            Some("timed")
        );
        assert!(held_by(&logd, [&other]).is_none());
        let plain = definition("hello", &[], &[]);
        assert!(held_by(&plain, [&timed]).is_none());
    }

    #[test]
    fn a_held_launch_is_released_once_no_launch_before_it_holds_it()
    {
        let provider = definition("netd", &["net"], &[]);
        let middle = definition("dhcpd", &["dhcp"], &["net"]);
        let last = definition("shell", &[], &["dhcp"]);
        // The provider waits; the others are held, the last behind the held
        // middle one.
        let pending = [(false, &provider), (true, &middle), (true, &last)];
        assert_eq!(first_released(&pending, |p| p.1, |p| p.0), None);
        // The provider launched and left the list: the middle one is
        // released, the last still held behind it.
        let pending = [(true, &middle), (true, &last)];
        assert_eq!(first_released(&pending, |p| p.1, |p| p.0), Some(0));
        // A waiting launch holds nothing it does not provide.
        let pending = [(false, &last), (true, &middle)];
        assert_eq!(first_released(&pending, |p| p.1, |p| p.0), Some(1));
    }
}
