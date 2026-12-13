// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/date/src/lib.rs

//! The line `date` writes: a Unix time as a UTC date in the POSIX default
//! format.

/// Weekday names, Sunday first.
const WEEKDAYS: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

/// Month names, January first.
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Seconds in a day.
const SECS_PER_DAY: u64 = 86_400;

/// Days from 0000-03-01 to 1970-01-01.
const DAYS_TO_EPOCH: u64 = 719_468;

/// `%a %b %e %H:%M:%S UTC %Y` for `unix_secs` seconds after the Unix epoch,
/// the day of the month space-padded to two columns. The civil date comes
/// from days since 0000-03-01 in 400-year eras; every step is unsigned, since
/// the count is never before the epoch, and a count near `u64::MAX` saturates
/// rather than wraps.
#[must_use]
pub fn format_utc(unix_secs: u64) -> String
{
    let days = unix_secs / SECS_PER_DAY;
    let rest = unix_secs % SECS_PER_DAY;
    let (hour, minute, second) = (rest / 3600, rest % 3600 / 60, rest % 60);
    // 1970-01-01 was a Thursday, day 4 of a week that starts on Sunday.
    let weekday = WEEKDAYS
        .get(usize::try_from((days % 7).saturating_add(4)).map_or(0, |d| d % 7))
        .copied()
        .unwrap_or("???");

    let shifted = days.saturating_add(DAYS_TO_EPOCH);
    let era = shifted / 146_097;
    let day_of_era = shifted % 146_097;
    let year_of_era = day_of_era
        .saturating_sub(day_of_era / 1460)
        .saturating_add(day_of_era / 36_524)
        .saturating_sub(day_of_era / 146_096)
        / 365;
    let day_of_year = day_of_era.saturating_sub(
        year_of_era
            .saturating_mul(365)
            .saturating_add(year_of_era / 4)
            .saturating_sub(year_of_era / 100),
    );
    // Months counted from March, so the leap day ends the year.
    let month_from_march = day_of_year.saturating_mul(5).saturating_add(2) / 153;
    let day = day_of_year
        .saturating_add(1)
        .saturating_sub(month_from_march.saturating_mul(153).saturating_add(2) / 5);
    let month = if month_from_march < 10
    {
        month_from_march.saturating_add(3)
    }
    else
    {
        month_from_march.saturating_sub(9)
    };
    let year = year_of_era
        .saturating_add(era.saturating_mul(400))
        .saturating_add(u64::from(month <= 2));
    let month_name = usize::try_from(month.saturating_sub(1))
        .ok()
        .and_then(|m| MONTHS.get(m))
        .copied()
        .unwrap_or("???");
    format!("{weekday} {month_name} {day:2} {hour:02}:{minute:02}:{second:02} UTC {year}")
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect guarded: the epoch written with a wrong weekday or a zero day.
    #[test]
    fn the_epoch_is_a_thursday()
    {
        assert_eq!(format_utc(0), "Thu Jan  1 00:00:00 UTC 1970");
    }

    // Defect guarded: a century year that is divisible by 400 not leaping.
    #[test]
    fn a_leap_century_has_a_leap_day()
    {
        assert_eq!(format_utc(951_782_400), "Tue Feb 29 00:00:00 UTC 2000");
    }

    // Defect guarded: the time of day split wrongly, or the leap day of an
    // ordinary leap year lost.
    #[test]
    fn the_time_of_day_and_an_ordinary_leap_day()
    {
        assert_eq!(format_utc(1_709_210_096), "Thu Feb 29 12:34:56 UTC 2024");
    }

    // Defect guarded: a two-digit day padded with a space or a zero wrongly.
    #[test]
    fn a_two_digit_day_has_no_padding()
    {
        assert_eq!(format_utc(1_797_120_000), "Sun Dec 13 00:00:00 UTC 2026");
    }

    // Defect guarded: a panic or wrap at the largest count.
    #[test]
    fn the_largest_count_does_not_panic()
    {
        assert!(format_utc(u64::MAX).ends_with(" UTC 584554051223"));
    }
}
