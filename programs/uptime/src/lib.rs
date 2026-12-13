// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/uptime/src/lib.rs

//! The line `uptime` writes: the time since the kernel timer started.

/// Microseconds in a second.
const MICROS_PER_SEC: u64 = 1_000_000;

/// Seconds in a day.
const SECS_PER_DAY: u64 = 86_400;

/// `up HH:MM:SS` for `micros` microseconds, with a leading `1 day, ` or
/// `N days, ` once a day has passed. A part of a second is dropped.
#[must_use]
pub fn format_uptime(micros: u64) -> String
{
    let secs = micros / MICROS_PER_SEC;
    let days = secs / SECS_PER_DAY;
    let rest = secs % SECS_PER_DAY;
    let (hours, minutes, seconds) = (rest / 3600, rest % 3600 / 60, rest % 60);
    match days
    {
        0 => format!("up {hours:02}:{minutes:02}:{seconds:02}"),
        1 => format!("up 1 day, {hours:02}:{minutes:02}:{seconds:02}"),
        _ => format!("up {days} days, {hours:02}:{minutes:02}:{seconds:02}"),
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect guarded: a zero uptime written with a missing field.
    #[test]
    fn zero_is_all_zero_fields()
    {
        assert_eq!(format_uptime(0), "up 00:00:00");
    }

    // Defect guarded: hours, minutes and seconds split wrongly.
    #[test]
    fn the_fields_split_hours_minutes_seconds()
    {
        assert_eq!(format_uptime(3_723_000_000), "up 01:02:03");
    }

    // Defect guarded: a part of a second rounded up into the next second.
    #[test]
    fn a_part_of_a_second_is_truncated()
    {
        assert_eq!(format_uptime(1_999_999), "up 00:00:01");
    }

    // Defect guarded: the day count missing, or "1 days" written.
    #[test]
    fn days_lead_the_clock_and_one_day_is_singular()
    {
        assert_eq!(format_uptime(86_405_000_000), "up 1 day, 00:00:05");
        assert_eq!(format_uptime(172_800_000_000), "up 2 days, 00:00:00");
    }
}
