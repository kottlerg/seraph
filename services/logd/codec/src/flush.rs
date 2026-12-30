// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/logd/codec/src/flush.rs

//! The tokens of the flush barrier: what a logd instance gives for a new
//! flush and how it reads a token it is asked again for
//! ([ipc-interface.md](../../docs/ipc-interface.md) § Flush barrier).
//!
//! A token is the instance's base plus the `seq` the next retained entry took
//! as the flush began. The base is the machine's uptime in microseconds as the
//! instance started, on the clock that never goes back and stops with the
//! machine (`SystemInfoType::ElapsedUs`), and an instance gives no token that
//! its uptime has not passed ([`judge`]). So a token is below the uptime at
//! which it was given, and every later instance, which starts after its
//! predecessor ended, has a base above every token given before it. A token
//! below the base is thus an earlier instance's.

/// What a `LOG_FLUSH` request is answered ([`judge`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict
{
    /// Every sink that holds the log has written the lines before `token`.
    Flushed
    {
        token: u64
    },
    /// `entries` of the journal's entries before `token` are still to be
    /// written by the sink furthest behind.
    Pending
    {
        token: u64, entries: u64
    },
    /// The instance has retained entries faster than one a microsecond, so its
    /// next token is not below its uptime: the client asks again for a new
    /// flush in `wait_us` microseconds, once the uptime has passed it.
    Early
    {
        wait_us: u64
    },
    /// The token is an earlier instance's.
    Gone,
    /// The token is one no instance has given.
    NeverGiven,
}

/// The answer of an instance of base `base_us`, at the uptime `now_us`, to a
/// flush for `asked`, or to a new one (`None`). `next` is the `seq` the next
/// retained entry takes, and `behind` the lowest cursor of the sinks that hold
/// the log, `None` when none does.
#[must_use]
pub fn judge(
    asked: Option<u64>,
    base_us: u64,
    now_us: u64,
    next: u64,
    behind: Option<u64>,
) -> Verdict
{
    let newest = base_us.saturating_add(next);
    let token = asked.unwrap_or(newest);
    if asked.is_none() && newest >= now_us
    {
        return Verdict::Early {
            wait_us: newest.saturating_sub(now_us).saturating_add(1),
        };
    }
    if token > newest
    {
        return Verdict::NeverGiven;
    }
    let Some(seq) = token.checked_sub(base_us)
    else
    {
        return Verdict::Gone;
    };
    match behind
    {
        Some(cursor) if cursor < seq => Verdict::Pending {
            token,
            entries: seq.saturating_sub(cursor),
        },
        _ => Verdict::Flushed { token },
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    /// The token a flush is given, whatever its answer.
    fn token_of(verdict: Verdict) -> u64
    {
        match verdict
        {
            Verdict::Flushed { token } | Verdict::Pending { token, .. } => token,
            other @ (Verdict::Early { .. } | Verdict::Gone | Verdict::NeverGiven) =>
            {
                panic!("no token in {other:?}")
            }
        }
    }

    #[test]
    fn a_flush_is_pending_until_every_holding_sink_is_at_its_token()
    {
        let (base, now) = (5_000, 9_000_000);
        let token = token_of(judge(None, base, now, 40, Some(30)));
        assert_eq!(
            judge(None, base, now, 40, Some(30)),
            Verdict::Pending { token, entries: 10 }
        );
        // Later entries do not keep it pending.
        assert_eq!(
            judge(Some(token), base, now, 90, Some(39)),
            Verdict::Pending { token, entries: 1 }
        );
        assert_eq!(
            judge(Some(token), base, now, 90, Some(40)),
            Verdict::Flushed { token }
        );
        assert_eq!(
            judge(Some(token), base, now, 90, None),
            Verdict::Flushed { token }
        );
    }

    // Defect caught: an earlier instance's token answered as the new one's
    // own, flushed or pending, so the lines lost with that instance pass as
    // written.
    #[test]
    fn an_earlier_instances_token_is_gone_whatever_either_has_retained()
    {
        for (first_next, second_next) in [(0, 0), (0, 700), (999_999, 0), (40, 40), (3, 9_000)]
        {
            let token = token_of(judge(None, 2_000_000, 3_000_000, first_next, Some(0)));
            // The next instance starts no earlier than the token was given.
            for base in [3_000_000, 8_000_000]
            {
                for behind in [None, Some(0), Some(second_next)]
                {
                    assert_eq!(
                        judge(Some(token), base, base + 10_000, second_next, behind),
                        Verdict::Gone
                    );
                }
            }
        }
        // init-logd's token 0.
        assert_eq!(judge(Some(0), 1, 10, 2, None), Verdict::Gone);
    }

    // Defect caught: an instance that retains entries faster than one a
    // microsecond giving a token the next instance's base does not pass.
    #[test]
    fn no_token_is_given_that_the_uptime_has_not_passed()
    {
        let base = 1_000_000;
        assert_eq!(
            judge(None, base, base + 500, 512, None),
            Verdict::Early { wait_us: 13 }
        );
        assert_eq!(
            judge(None, base, base + 512, 512, None),
            Verdict::Early { wait_us: 1 }
        );
        let now = base + 513;
        let token = token_of(judge(None, base, now, 512, None));
        assert!(token < now);
        assert_eq!(judge(Some(token), now, now + 1, 9, None), Verdict::Gone);
    }

    #[test]
    fn a_token_above_the_newest_is_one_never_given()
    {
        assert_eq!(
            judge(Some(1_041), 1_000, 9_000, 40, None),
            Verdict::NeverGiven
        );
        assert_eq!(
            judge(Some(u64::MAX), 1_000, 9_000, 40, None),
            Verdict::NeverGiven
        );
        assert_eq!(
            judge(Some(1_040), 1_000, 9_000, 40, None),
            Verdict::Flushed { token: 1_040 }
        );
    }
}
