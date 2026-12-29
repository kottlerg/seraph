// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/drivers/cmos/src/lib.rs

//! Host-testable CMOS register snapshot and decode of the cmos-rtc driver.
//!
//! [`snapshot`] takes one consistent reading of the MC146818 time
//! registers through a [`CmosRegs`] accessor, waiting out the
//! update-in-progress window with bounded polls, [`full_year`] joins
//! the two-digit year to the century register the firmware names, and
//! [`decode`] and [`epoch_us`] turn the snapshot into an epoch time.
//! [`quiet`] and [`arm`] drive the alarm that wakes the machine from a sleep.
//! The driver binary (`main.rs`) implements the accessor over the bound CMOS
//! I/O ports.

/// Seconds register.
pub const REG_SECONDS: u8 = 0x00;
/// Seconds register of the alarm.
pub const REG_ALARM_SECONDS: u8 = 0x01;
/// Minutes register of the alarm.
pub const REG_ALARM_MINUTES: u8 = 0x03;
/// Hours register of the alarm.
pub const REG_ALARM_HOURS: u8 = 0x05;
/// Minutes register.
pub const REG_MINUTES: u8 = 0x02;
/// Hours register.
pub const REG_HOURS: u8 = 0x04;
/// Day-of-month register.
pub const REG_DAY: u8 = 0x07;
/// Month register.
pub const REG_MONTH: u8 = 0x08;
/// Two-digit year register.
pub const REG_YEAR: u8 = 0x09;
/// Status A register; bit 7 is update-in-progress.
pub const REG_STATUS_A: u8 = 0x0A;
/// Status B register: BCD/binary and 12/24-hour mode bits, and the interrupt
/// enables.
pub const REG_STATUS_B: u8 = 0x0B;
/// Status C register: the interrupts the clock holds. A read clears them all,
/// and with them the interrupt line.
pub const REG_STATUS_C: u8 = 0x0C;

/// The registers of the clock that the platform names, by CMOS RAM index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Named
{
    /// The century register, when there is one.
    pub century: Option<u8>,
    /// The alarm's date registers.
    pub alarm_date: AlarmDate,
}

/// The registers that make a clock's alarm match a date beside a time of day.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AlarmDate
{
    /// None: the alarm matches every day.
    None,
    /// One for the day of the month, and one for the month when there is one.
    Of
    {
        day: u8, month: Option<u8>
    },
    /// The clock may have one that the driver cannot write, so no alarm is
    /// known to match.
    Unreachable,
}

impl Named
{
    /// The registers of a clock of which the platform names none.
    pub const NONE: Self = Self {
        century: None,
        alarm_date: AlarmDate::None,
    };

    /// The registers of a clock the platform's answer does not describe.
    pub const UNKNOWN: Self = Self {
        century: None,
        alarm_date: AlarmDate::Unreachable,
    };

    /// The registers an `ipc::device_info_kind::RTC_REGISTERS` payload names,
    /// from the reply's payload length `byte_len` and its first payload word
    /// `first_word`: the FADT's `DAY_ALRM`, `MON_ALRM` and `CENTURY`
    /// bytes. [`Named::UNKNOWN`] for a payload of any other length.
    #[must_use]
    pub fn from_payload(byte_len: u64, first_word: u64) -> Self
    {
        if byte_len != 3
        {
            return Self::UNKNOWN;
        }
        let [day, month, century, ..] = first_word.to_le_bytes();
        Self {
            century: century_register(u64::from(century)),
            alarm_date: alarm_date(day, month, century),
        }
    }
}

/// The date registers of the alarm from the FADT's bytes: `DAY_ALRM`, 0 for
/// none; `MON_ALRM`, which means something only beside it; and `CENTURY`. A
/// register is written only when no other name is its index and it lies past
/// the clock's own in the standard bank ([`century_register`]): from 0x0D,
/// Status D, whose low six bits hold the alarm's day on PC chipsets, to 0x7F.
fn alarm_date(day: u8, month: u8, century: u8) -> AlarmDate
{
    let written = |index: u8| (0x0D..=0x7F).contains(&index) && index != century;
    match (day, month)
    {
        (0, _) => AlarmDate::None,
        (_, 0) if written(day) => AlarmDate::Of { day, month: None },
        (_, 1..) if written(day) && written(month) && day != month => AlarmDate::Of {
            day,
            month: Some(month),
        },
        _ => AlarmDate::Unreachable,
    }
}

/// The CMOS RAM index of a century register the platform names in `index`
/// (the FADT `CENTURY` field), when the
/// driver can read it: 0x0E to 0x7F. 0 names no register. 0x00 to 0x0D are
/// the clock and status registers, which hold no century. 0x80 and up lie
/// past the standard bank the driver's ports reach: written to the index
/// port, bit 7 would disable NMIs on PC chipsets and select another
/// register.
#[must_use]
pub fn century_register(index: u64) -> Option<u8>
{
    u8::try_from(index)
        .ok()
        .filter(|i| (0x0E..=0x7F).contains(i))
}

/// Century the two-digit year is read in when the platform names no century
/// register (the FADT `CENTURY` field is 0) or the register reads as no
/// plausible century: 2000 to 2099. A two-digit year cannot say more.
pub const FALLBACK_CENTURY: u32 = 20;

/// Status A update-in-progress bit.
pub const STATUS_A_UIP: u8 = 0x80;

/// Snapshot attempts before [`snapshot`] gives up. An attempt fails when
/// the update-in-progress bit does not clear within [`UIP_POLL_LIMIT`]
/// polls, rises during the first read, or the two reads disagree. The
/// MC146818 updates once a second and an attempt lasts a few milliseconds, so a
/// working clock fails at most one or two attempts in a row.
pub const MAX_ATTEMPTS: u32 = 16;

/// Status A polls one attempt allows for update-in-progress to clear. The
/// MC146818 holds the bit for at most about 2 ms per update (244 us of
/// warning plus the update itself), and one poll is a port-I/O round trip
/// of at least a microsecond, so a working clock clears well inside the
/// bound; a stuck bit fails the attempt instead of spinning forever.
pub const UIP_POLL_LIMIT: u32 = 10_000;

/// Register read access to the CMOS RTC.
pub trait CmosRegs
{
    /// Read CMOS register `reg`.
    fn read(&mut self, reg: u8) -> u8;
}

/// Register write access to the CMOS RTC.
pub trait CmosWrite: CmosRegs
{
    /// Write `value` to CMOS register `reg`.
    fn write(&mut self, reg: u8, value: u8);
}

/// Raw time-register values from one pass over the CMOS, in the clock's
/// own encoding (BCD or binary, per Status B).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CmosFields
{
    /// [`REG_SECONDS`].
    pub sec: u8,
    /// [`REG_MINUTES`].
    pub min: u8,
    /// [`REG_HOURS`], PM bit included in 12-hour mode.
    pub hour: u8,
    /// [`REG_DAY`].
    pub day: u8,
    /// [`REG_MONTH`].
    pub month: u8,
    /// [`REG_YEAR`].
    pub year: u8,
    /// The century register the snapshot was asked to read, when it was
    /// asked for one.
    pub century: Option<u8>,
}

fn read_fields(regs: &mut impl CmosRegs, century_reg: Option<u8>) -> CmosFields
{
    CmosFields {
        sec: regs.read(REG_SECONDS),
        min: regs.read(REG_MINUTES),
        hour: regs.read(REG_HOURS),
        day: regs.read(REG_DAY),
        month: regs.read(REG_MONTH),
        year: regs.read(REG_YEAR),
        century: century_reg.map(|reg| regs.read(reg)),
    }
}

fn update_in_progress(regs: &mut impl CmosRegs) -> bool
{
    regs.read(REG_STATUS_A) & STATUS_A_UIP != 0
}

/// Poll Status A until update-in-progress clears; `false` if it is still
/// set after [`UIP_POLL_LIMIT`] polls.
fn wait_update_clear(regs: &mut impl CmosRegs) -> bool
{
    for _ in 0..UIP_POLL_LIMIT
    {
        if !update_in_progress(regs)
        {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

/// Take a consistent snapshot of the CMOS time registers, and of the
/// century register `century_reg` when the platform names one (the FADT
/// `CENTURY` index; `None` reads no century register).
///
/// Each attempt waits (bounded) for update-in-progress to clear, reads the
/// time registers, and re-reads them; it succeeds when update-in-progress
/// stayed clear after the first read and both reads agree. Returns the
/// fields with the Status B value that says how to decode them, or `None`
/// when no attempt in [`MAX_ATTEMPTS`] succeeds (the driver then replies
/// `READ_FAILED`). Every loop is bounded, so a stuck or flapping clock costs
/// a bounded number of register reads.
pub fn snapshot(regs: &mut impl CmosRegs, century_reg: Option<u8>) -> Option<(CmosFields, u8)>
{
    for _ in 0..MAX_ATTEMPTS
    {
        if !wait_update_clear(regs)
        {
            continue;
        }
        let first = read_fields(regs, century_reg);
        if update_in_progress(regs)
        {
            continue;
        }
        let second = read_fields(regs, century_reg);
        if first == second
        {
            return Some((first, regs.read(REG_STATUS_B)));
        }
    }
    None
}

/// The four-digit year of two-digit year `year` (already decoded to
/// binary) and the century register's decoded value `century`, when the
/// platform has one. A century register reading 19 to 99 gives the year's
/// century, so wall time does not wrap at 2100; with no register, or one
/// reading no plausible century, the year falls in [`FALLBACK_CENTURY`].
#[must_use]
pub fn full_year(year: u8, century: Option<u8>) -> u32
{
    let century = century
        .filter(|c| (19..=99).contains(c))
        .map_or(FALLBACK_CENTURY, u32::from);
    // At most 99 * 100 + 255: neither operation saturates.
    century.saturating_mul(100).saturating_add(u32::from(year))
}

// ── Raw → calendar fields ───────────────────────────────────────────────────

/// Status B bit: the time registers hold binary values, not BCD.
pub const STATUS_B_BINARY: u8 = 0x04;
/// Status B bit: the hours register counts 0-23, not 1-12 with a PM bit.
pub const STATUS_B_24H: u8 = 0x02;
/// The PM bit of the hours register in 12-hour mode.
pub const HOUR_PM_BIT: u8 = 0x80;

/// The binary value of BCD byte `v`.
#[must_use]
pub fn bcd_to_bin(v: u8) -> u8
{
    // At most 15 + 15 * 10 = 165: no saturation.
    (v & 0x0F).saturating_add((v >> 4).saturating_mul(10))
}

/// A decoded CMOS reading, each field as the clock gave it after BCD and
/// 12-hour conversion; [`epoch_us`] range-checks it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Calendar
{
    pub year: u32,
    pub month: u32,
    pub day: u32,
    pub hour: u32,
    pub min: u32,
    pub sec: u32,
}

/// Decode a snapshot's `raw` fields under its Status B value `status_b`.
/// The fields are device-supplied and not range-checked here: a PM hour
/// past 11 in 12-hour mode decodes to an hour [`epoch_us`] refuses.
#[must_use]
pub fn decode(raw: CmosFields, status_b: u8) -> Calendar
{
    let binary = status_b & STATUS_B_BINARY != 0;
    let h24 = status_b & STATUS_B_24H != 0;

    let conv = |v: u8| -> u8 { if binary { v } else { bcd_to_bin(v) } };

    let sec = conv(raw.sec);
    let min = conv(raw.min);

    // Hour needs PM-bit handling for 12-hour mode; the PM bit lives in
    // the raw byte and must be masked off before BCD conversion.
    let mut hour_raw = raw.hour;
    let pm = !h24 && (hour_raw & HOUR_PM_BIT != 0);
    hour_raw &= !HOUR_PM_BIT;
    let mut hour = u32::from(conv(hour_raw));
    if !h24
    {
        if hour == 12
        {
            hour = 0;
        }
        if pm
        {
            // The PM bit is masked off, so at most 127 + 12: no saturation.
            hour = hour.saturating_add(12);
        }
    }

    let day = conv(raw.day);
    let month = conv(raw.month);
    let year = full_year(conv(raw.year), raw.century.map(conv));

    Calendar {
        year,
        month: u32::from(month),
        day: u32::from(day),
        hour,
        min: u32::from(min),
        sec: u32::from(sec),
    }
}

// ── Civil-date arithmetic ─────────────────────────────────────────────────

/// Days from 1970-01-01 to `(y, m, d)`, by Howard Hinnant's algorithm, for
/// a year of 1970 or later, a month of 1 to 12 and a day of 1 to 31
/// ([`epoch_us`] checks them). `None` when an intermediate value leaves
/// `u64`, which no date in that range reaches.
fn days_from_civil(y: u32, m: u32, d: u32) -> Option<u64>
{
    // The algorithm's year starts in March.
    let y = u64::from(y).checked_sub(u64::from(m <= 2))?;
    let era = y / 400;
    let yoe = y % 400;
    let m_adj = if m > 2
    {
        m.checked_sub(3)?
    }
    else
    {
        m.checked_add(9)?
    };
    let doy = u64::from(m_adj).checked_mul(153)?.checked_add(2)? / 5;
    let doy = doy.checked_add(u64::from(d))?.checked_sub(1)?;
    let doe = yoe
        .checked_mul(365)?
        .checked_add(yoe / 4)?
        .checked_sub(yoe / 100)?
        .checked_add(doy)?;
    era.checked_mul(146_097)?
        .checked_add(doe)?
        .checked_sub(719_468)
}

/// Per-month max day count. Index 0 is unused; index 2 (February) is
/// the non-leap value.
const DAYS_IN_MONTH: [u8; 13] = [0, 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];

fn is_leap(year: u32) -> bool
{
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

/// The last day of month `month` of `year`; `None` for a month of 0 or past
/// 12.
fn last_day(year: u32, month: u32) -> Option<u32>
{
    if month == 2 && is_leap(year)
    {
        return Some(29);
    }
    let last = u32::from(*DAYS_IN_MONTH.get(usize::try_from(month).ok()?)?);
    (last != 0).then_some(last)
}

/// Microseconds from the Unix epoch to calendar time `c`. `None` when a
/// field is out of its range (a month of 0 or past 12, a day of 0 or past
/// its month's last, an hour past 23, a minute or second past 59) or the
/// year is before 1970: the driver then replies `READ_FAILED`.
#[must_use]
pub fn epoch_us(c: Calendar) -> Option<u64>
{
    if c.day == 0 || c.year < 1970
    {
        return None;
    }
    let max_day = last_day(c.year, c.month)?;
    if c.day > max_day || c.hour >= 24 || c.min >= 60 || c.sec >= 60
    {
        return None;
    }
    let days = days_from_civil(c.year, c.month, c.day)?;
    let secs = days
        .checked_mul(86_400)?
        .checked_add(u64::from(c.hour).checked_mul(3600)?)?
        .checked_add(u64::from(c.min).checked_mul(60)?)?
        .checked_add(u64::from(c.sec))?;
    secs.checked_mul(1_000_000)
}

// ── Alarm ──────────────────────────────────────────────────────────────────

/// Status B bit: the alarm raises the interrupt.
pub const STATUS_B_ALARM: u8 = 0x20;
/// Status B bits of every interrupt: the periodic one, the alarm's, and the
/// one at each update.
pub const STATUS_B_INTERRUPTS: u8 = 0x70;
/// Status C bit: the time matched the alarm.
pub const STATUS_C_ALARM: u8 = 0x20;

/// Seconds of a day.
const DAY_SECS: u32 = 86_400;

/// The BCD byte of `v`, at most 99.
const fn bin_to_bcd(v: u8) -> u8
{
    // At most 9 << 4 | 9: no saturation.
    ((v / 10) << 4) | (v % 10)
}

/// The register value of `v`, at most 99, in the encoding Status B value
/// `status_b` names.
const fn field(v: u8, status_b: u8) -> u8
{
    if status_b & STATUS_B_BINARY != 0
    {
        v
    }
    else
    {
        bin_to_bcd(v)
    }
}

/// The alarm registers' hour, minute and second for second `second` of a day,
/// below [`DAY_SECS`], in the encoding Status B value `status_b` names;
/// `None` past the day.
fn encode(second: u32, status_b: u8) -> Option<[u8; 3]>
{
    let byte = |v: u32| u8::try_from(v).ok();
    let (hour, min, sec) = (
        byte(second / 3600).filter(|&hour| hour < 24)?,
        byte(second / 60 % 60)?,
        byte(second % 60)?,
    );
    let conv = |v: u8| field(v, status_b);
    let hour = if status_b & STATUS_B_24H != 0
    {
        conv(hour)
    }
    else
    {
        let pm = if hour >= 12 { HOUR_PM_BIT } else { 0 };
        conv(match hour % 12
        {
            0 => 12,
            hour => hour,
        }) | pm
    };
    Some([hour, conv(min), conv(sec)])
}

/// The clock's time and its Status B value; `None` when it cannot be read. Its
/// year is of [`FALLBACK_CENTURY`], whose leap years are the clock's own.
fn now(regs: &mut impl CmosRegs) -> Option<(Calendar, u8)>
{
    let (fields, status_b) = snapshot(regs, None)?;
    Some((decode(fields, status_b), status_b))
}

/// The second of the day of `time`; `None` when it reads no time of day.
fn second_of_day(time: &Calendar) -> Option<u32>
{
    if time.hour >= 24 || time.min >= 60 || time.sec >= 60
    {
        return None;
    }
    time.hour
        .checked_mul(3600)?
        .checked_add(time.min.checked_mul(60)?)?
        .checked_add(time.sec)
}

/// The day and month `days` days, at most a year, after `time`; `None` when
/// it reads no date.
fn date_after(time: &Calendar, days: u32) -> Option<(u8, u8)>
{
    let (mut year, mut month, mut day) = (time.year, time.month, time.day);
    if day == 0 || day > last_day(year, month)?
    {
        return None;
    }
    for _ in 0..days
    {
        day = day.checked_add(1)?;
        if day > last_day(year, month)?
        {
            day = 1;
            month = month.checked_add(1)?;
        }
        if month > 12
        {
            month = 1;
            year = year.checked_add(1)?;
        }
    }
    Some((u8::try_from(day).ok()?, u8::try_from(month).ok()?))
}

/// Seconds from `start` to `then`, two readings of the clock: by their dates
/// for an alarm that has one, else within a day.
fn elapsed(alarm_date: AlarmDate, start: &Calendar, then: &Calendar) -> Option<u32>
{
    if let AlarmDate::Of { .. } = alarm_date
    {
        let us = epoch_us(*then)?.checked_sub(epoch_us(*start)?)?;
        return u32::try_from(us / 1_000_000).ok();
    }
    let ahead = second_of_day(then)?.checked_add(DAY_SECS)?;
    Some(ahead.checked_sub(second_of_day(start)?)? % DAY_SECS)
}

/// Turn off every interrupt of the clock and clear those it holds. Returns
/// whether it held the alarm's.
pub fn quiet(regs: &mut impl CmosWrite) -> bool
{
    let status_b = regs.read(REG_STATUS_B);
    regs.write(REG_STATUS_B, status_b & !STATUS_B_INTERRUPTS);
    regs.read(REG_STATUS_C) & STATUS_C_ALARM != 0
}

/// Seconds within which each match of the alarm is the only one: a day, or with
/// a day of the month the shortest month, or with a month too the shortest
/// year. `None` for an alarm that is not known to match.
const fn reach(alarm_date: AlarmDate) -> Option<u32>
{
    match alarm_date
    {
        AlarmDate::None => Some(DAY_SECS),
        AlarmDate::Of { month: None, .. } => Some(28 * DAY_SECS),
        AlarmDate::Of { month: Some(_), .. } => Some(365 * DAY_SECS),
        AlarmDate::Unreachable => None,
    }
}

/// Set the alarm of a [`quiet`] clock `delay_ms` milliseconds from now, or up
/// to 2 s later, and let it raise the interrupt. The clock counts whole
/// seconds, so the alarm is the delay rounded up and the rest of the second
/// under way. Each register `alarm_date` names gets the date the delay ends on,
/// so a date something else left there does not hold the alarm back.
///
/// Returns whether the alarm is set. It is not when the clock cannot be read,
/// or reads no date for an alarm that has one; when the alarm may have a date
/// the driver cannot write; when the delay is not at least 2 s short of the
/// [`reach`]; or when the time passed before it was set. The interrupt may then
/// be on: [`quiet`] turns it off.
pub fn arm(regs: &mut impl CmosWrite, alarm_date: AlarmDate, delay_ms: u64) -> bool
{
    try_arm(regs, alarm_date, delay_ms).is_some()
}

/// [`arm`]; `None` when the alarm is not set.
fn try_arm(regs: &mut impl CmosWrite, alarm_date: AlarmDate, delay_ms: u64) -> Option<()>
{
    let reach = reach(alarm_date)?;
    let (start, status_b) = now(regs)?;
    let ahead = u32::try_from(delay_ms.div_ceil(1000))
        .ok()?
        .checked_add(1)
        .filter(|&ahead| ahead < reach)?;
    let end = second_of_day(&start)?.checked_add(ahead)?;
    let [hour, min, sec] = encode(end % DAY_SECS, status_b)?;
    if let AlarmDate::Of { day, month } = alarm_date
    {
        let (on_day, in_month) = date_after(&start, end / DAY_SECS)?;
        // Of Status D only the date's bits are written; the others are fixed.
        regs.write(day, field(on_day, status_b));
        if let Some(month) = month
        {
            regs.write(month, field(in_month, status_b));
        }
    }
    regs.write(REG_ALARM_HOURS, hour);
    regs.write(REG_ALARM_MINUTES, min);
    regs.write(REG_ALARM_SECONDS, sec);
    // A match with a half-written alarm.
    regs.read(REG_STATUS_C);
    regs.write(
        REG_STATUS_B,
        (status_b & !STATUS_B_INTERRUPTS) | STATUS_B_ALARM,
    );
    // A thread held up here can find its alarm passed.
    let passed = elapsed(alarm_date, &start, &now(regs)?.0)?;
    (passed < ahead).then_some(())
}

#[cfg(test)]
mod tests
{
    use super::*;

    /// A clock that keeps its registers, whose time moves by `step` seconds
    /// after each write of Status B, and that matches the alarm as it moves.
    struct AlarmCmos
    {
        regs: [u8; 0x80],
        step: u32,
    }

    impl AlarmCmos
    {
        fn new(second: u32, status_b: u8, step: u32) -> Self
        {
            let mut cmos = Self {
                regs: [0; 0x80],
                step,
            };
            cmos.regs[usize::from(REG_STATUS_B)] = status_b;
            cmos.set(second);
            cmos
        }

        fn set(&mut self, second: u32)
        {
            let status_b = self.regs[usize::from(REG_STATUS_B)];
            let [hour, min, sec] = encode(second, status_b).unwrap();
            for (reg, v) in [(REG_HOURS, hour), (REG_MINUTES, min), (REG_SECONDS, sec)]
            {
                self.regs[usize::from(reg)] = v;
            }
        }

        fn second(&mut self) -> u32
        {
            second_of_day(&now(self).unwrap().0).unwrap()
        }

        /// Move the clock on second by second; the seconds after which the
        /// line is first raised, within `secs`.
        fn run(&mut self, secs: u32) -> Option<u32>
        {
            for passed in 1..=secs
            {
                let next = (self.second() + 1) % DAY_SECS;
                self.set(next);
                let at = |reg: u8| self.regs[usize::from(reg)];
                if at(REG_ALARM_HOURS) == at(REG_HOURS)
                    && at(REG_ALARM_MINUTES) == at(REG_MINUTES)
                    && at(REG_ALARM_SECONDS) == at(REG_SECONDS)
                {
                    self.regs[usize::from(REG_STATUS_C)] |= STATUS_C_ALARM;
                    if self.regs[usize::from(REG_STATUS_B)] & STATUS_B_ALARM != 0
                    {
                        return Some(passed);
                    }
                }
            }
            None
        }
    }

    impl CmosRegs for AlarmCmos
    {
        fn read(&mut self, reg: u8) -> u8
        {
            let value = self.regs[usize::from(reg)];
            if reg == REG_STATUS_C
            {
                self.regs[usize::from(reg)] = 0;
            }
            value
        }
    }

    impl CmosWrite for AlarmCmos
    {
        fn write(&mut self, reg: u8, value: u8)
        {
            self.regs[usize::from(reg)] = value;
            if reg == REG_STATUS_B
            {
                self.run(self.step);
            }
        }
    }

    const MODES: [u8; 4] = [
        0,
        STATUS_B_BINARY,
        STATUS_B_24H,
        STATUS_B_BINARY | STATUS_B_24H,
    ];

    // Defect caught: an alarm encoded in another mode than the clock's (noon
    // and midnight of the 12-hour one among them), or one that rings early.
    #[test]
    fn an_alarm_rings_after_its_delay_in_every_mode()
    {
        let day = |hour: u32, min: u32, sec: u32| hour * 3600 + min * 60 + sec;
        for status_b in MODES
        {
            for now in [
                day(0, 0, 0),
                day(9, 59, 58),
                day(11, 59, 58),
                day(12, 0, 0),
                day(12, 59, 59),
                day(23, 59, 58),
            ]
            {
                for (delay_ms, rings) in [(1, 2), (1000, 2), (1001, 3), (3_600_000, 3601)]
                {
                    let mut cmos = AlarmCmos::new(now, status_b, 0);
                    assert!(arm(&mut cmos, AlarmDate::None, delay_ms));
                    assert_eq!(
                        cmos.run(4000),
                        Some(rings),
                        "status_b={status_b:#x} now={now} delay_ms={delay_ms}"
                    );
                }
            }
        }
    }

    const DAY_MONTH: AlarmDate = AlarmDate::Of {
        day: 0x0D,
        month: Some(0x7E),
    };

    /// A clock at `second` of the date `(year, month, day)`, whose alarm
    /// holds the 39th of month 39.
    fn dated(date: (u8, u8, u8), second: u32, status_b: u8, step: u32) -> AlarmCmos
    {
        let mut cmos = AlarmCmos::new(second, status_b, step);
        for (reg, v) in [
            (REG_YEAR, date.0),
            (REG_MONTH, date.1),
            (REG_DAY, date.2),
            (0x0D, 39),
            (0x7E, 39),
        ]
        {
            cmos.regs[usize::from(reg)] = field(v, status_b);
        }
        cmos
    }

    // Defect caught: a date the firmware left in the alarm, which then rings on
    // another day than the one the delay ends on.
    #[test]
    fn an_alarm_s_date_is_the_one_its_delay_ends_on()
    {
        const LAST: u32 = DAY_SECS - 1;
        const DAY_MS: u64 = 86_400_000;
        for status_b in MODES
        {
            for (from, second, delay_ms, want) in [
                ((26, 6, 14), 0, 1000, (14, 6)),
                ((26, 6, 14), LAST, 1000, (15, 6)),
                ((26, 6, 30), LAST, 1000, (1, 7)),
                ((26, 12, 31), LAST, 1000, (1, 1)),
                ((27, 2, 28), LAST, 1000, (1, 3)),
                ((28, 2, 28), LAST, 1000, (29, 2)),
                ((26, 12, 1), 0, 40 * DAY_MS, (10, 1)),
                ((26, 6, 14), 0, 364 * DAY_MS, (13, 6)),
            ]
            {
                let mut cmos = dated(from, second, status_b, 0);
                assert!(arm(&mut cmos, DAY_MONTH, delay_ms));
                assert_eq!(
                    (cmos.read(0x0D), cmos.read(0x7E)),
                    (field(want.0, status_b), field(want.1, status_b)),
                    "status_b={status_b:#x} {from:?} {second} {delay_ms}"
                );
            }
        }
    }

    // Defect caught: a delay whose end the named registers cannot tell from an
    // earlier match.
    #[test]
    fn a_delay_past_the_alarm_s_reach_is_refused()
    {
        let day = AlarmDate::Of {
            day: 0x0D,
            month: None,
        };
        for (alarm_date, days) in [(AlarmDate::None, 1), (day, 28), (DAY_MONTH, 365)]
        {
            let last = (days * u64::from(DAY_SECS) - 2) * 1000;
            for (delay_ms, set) in [(last, true), (last + 1, false), (u64::MAX, false)]
            {
                let mut cmos = dated((26, 6, 14), 5, STATUS_B_24H, 0);
                assert_eq!(
                    arm(&mut cmos, alarm_date, delay_ms),
                    set,
                    "{days} {delay_ms}"
                );
            }
        }
    }

    // Defect caught: an alarm reported as set whose date is not known to come.
    #[test]
    fn an_alarm_whose_date_cannot_be_set_is_refused()
    {
        let mut cmos = AlarmCmos::new(0, STATUS_B_24H, 0);
        assert!(!arm(&mut cmos, AlarmDate::Unreachable, 1000));
        // The clock reads day 0 of month 0, which only a date needs.
        assert!(!arm(&mut cmos, DAY_MONTH, 1000));
        assert!(arm(&mut cmos, AlarmDate::None, 1000));
        // The time passes while the alarm is set.
        assert!(!arm(
            &mut dated((26, 6, 14), 0, STATUS_B_24H, 5),
            DAY_MONTH,
            1000
        ));
    }

    #[test]
    fn an_alarm_s_hour_is_encoded_as_the_clock_s()
    {
        assert_eq!(encode(0, 0), Some([0x12, 0, 0]));
        assert_eq!(encode(12 * 3600, 0), Some([HOUR_PM_BIT | 0x12, 0, 0]));
        assert_eq!(
            encode(DAY_SECS - 1, 0),
            Some([HOUR_PM_BIT | 0x11, 0x59, 0x59])
        );
        assert_eq!(
            encode(DAY_SECS - 1, STATUS_B_BINARY | STATUS_B_24H),
            Some([23, 59, 59])
        );
        assert_eq!(encode(DAY_SECS, STATUS_B_24H), None);
    }

    // Defect caught: a delay of a day or more set as one of its remainder.
    #[test]
    fn a_delay_the_alarm_cannot_tell_from_a_shorter_one_is_refused()
    {
        let longest = u64::from(DAY_SECS - 2) * 1000;
        for (delay_ms, set) in [
            (longest, true),
            (longest + 1, false),
            (u64::from(DAY_SECS) * 1000, false),
            (u64::MAX, false),
        ]
        {
            let mut cmos = AlarmCmos::new(100, STATUS_B_24H, 0);
            assert_eq!(arm(&mut cmos, AlarmDate::None, delay_ms), set, "{delay_ms}");
        }
    }

    // Defect caught: an alarm whose time passed while it was being set, which
    // would ring a day late.
    #[test]
    fn an_alarm_already_passed_is_not_set()
    {
        for (step, set) in [(0, true), (1, true), (2, false), (60, false)]
        {
            let mut cmos = AlarmCmos::new(DAY_SECS - 1, STATUS_B_24H, step);
            assert_eq!(arm(&mut cmos, AlarmDate::None, 1000), set, "{step}");
        }
    }

    #[test]
    fn a_clock_that_reads_no_time_of_day_sets_no_alarm()
    {
        let mut cmos = AlarmCmos::new(0, STATUS_B_24H, 0);
        cmos.regs[usize::from(REG_MINUTES)] = 0x60;
        assert!(!arm(&mut cmos, AlarmDate::None, 1000));
        assert_eq!(cmos.regs[usize::from(REG_STATUS_B)], STATUS_B_24H);
    }

    // Defect caught: an interrupt the firmware left on, or one still held,
    // that keeps the line raised; or a mode bit lost.
    #[test]
    fn quiet_turns_every_interrupt_off_and_keeps_the_mode()
    {
        for status_b in MODES
        {
            let mut cmos = AlarmCmos::new(5, status_b | STATUS_B_INTERRUPTS, 0);
            cmos.regs[usize::from(REG_STATUS_C)] = 0xF0;
            assert!(quiet(&mut cmos));
            assert_eq!(cmos.regs[usize::from(REG_STATUS_B)], status_b);
            assert_eq!(cmos.regs[usize::from(REG_STATUS_C)], 0);
            assert!(!quiet(&mut cmos));
        }
    }

    fn calendar(year: u32, month: u32, day: u32, hour: u32, min: u32, sec: u32) -> Calendar
    {
        Calendar {
            year,
            month,
            day,
            hour,
            min,
            sec,
        }
    }

    #[test]
    fn epoch_us_counts_from_the_unix_epoch()
    {
        assert_eq!(epoch_us(calendar(1970, 1, 1, 0, 0, 0)), Some(0));
        // 2000-03-01 12:34:56: 11017 days, past a leap day of a year
        // divisible by 400.
        assert_eq!(
            epoch_us(calendar(2000, 3, 1, 12, 34, 56)),
            Some((11_017 * 86_400 + 12 * 3600 + 34 * 60 + 56) * 1_000_000)
        );
        assert_eq!(
            epoch_us(calendar(2024, 2, 29, 23, 59, 59)),
            Some(1_709_251_199 * 1_000_000)
        );
    }

    #[test]
    fn epoch_us_refuses_fields_out_of_range()
    {
        for c in [
            calendar(1969, 12, 31, 0, 0, 0),
            calendar(2026, 0, 1, 0, 0, 0),
            calendar(2026, 13, 1, 0, 0, 0),
            calendar(2026, 255, 1, 0, 0, 0),
            calendar(2026, 1, 0, 0, 0, 0),
            calendar(2026, 4, 31, 0, 0, 0),
            calendar(2026, 2, 29, 0, 0, 0),
            calendar(2026, 1, 1, 24, 0, 0),
            calendar(2026, 1, 1, 0, 60, 0),
            calendar(2026, 1, 1, 0, 0, 60),
        ]
        {
            assert_eq!(epoch_us(c), None, "{c:?}");
        }
    }

    #[test]
    fn decode_reads_bcd_and_12_hour_fields()
    {
        let raw = CmosFields {
            sec: 0x59,
            min: 0x30,
            hour: HOUR_PM_BIT | 0x12,
            day: 0x31,
            month: 0x12,
            year: 0x26,
            century: Some(0x20),
        };
        // BCD, 12-hour: 12 PM is noon.
        assert_eq!(decode(raw, 0), calendar(2026, 12, 31, 12, 30, 59));
        // 12 AM is midnight.
        let midnight = CmosFields { hour: 0x12, ..raw };
        assert_eq!(decode(midnight, 0).hour, 0);
        // Binary, 24-hour: the bytes are the values, the PM bit is no flag.
        let binary = CmosFields { hour: 23, ..raw };
        assert_eq!(decode(binary, STATUS_B_BINARY | STATUS_B_24H).hour, 23);
        // A non-BCD nibble and the largest masked hour decode out of range,
        // and the epoch refuses them.
        assert_eq!(bcd_to_bin(0xFF), 165);
        let garbage = CmosFields { hour: 0xFF, ..raw };
        let decoded = decode(garbage, STATUS_B_BINARY);
        assert_eq!(decoded.hour, 127 + 12);
        assert_eq!(epoch_us(decoded), None);
    }

    #[test]
    fn century_register_accepts_only_the_standard_bank_past_the_clock()
    {
        assert_eq!(century_register(0x32), Some(0x32));
        assert_eq!(century_register(0x0E), Some(0x0E));
        assert_eq!(century_register(0x7F), Some(0x7F));
        for refused in [0, 0x0A, 0x0D, 0x80, 0xFF, 0x132]
        {
            assert_eq!(century_register(refused), None, "index {refused:#x}");
        }
    }

    // Defect caught: an alarm's date written over the clock's registers or the
    // century, or one the driver cannot write taken for none.
    #[test]
    fn a_payload_names_registers_within_their_bounds()
    {
        let of = |day, month, century| Named {
            century,
            alarm_date: AlarmDate::Of { day, month },
        };
        // The bytes in the payload's order, from the low one.
        for (word, want) in [
            (0xFFFF_FFFF_FF32_7E0D, of(0x0D, Some(0x7E), Some(0x32))),
            (0x00_000D, of(0x0D, None, None)),
            // A century the driver cannot read is none.
            (0x80_007F, of(0x7F, None, None)),
            (0, Named::NONE),
            // A month without a day names nothing.
            (0x00_7E00, Named::NONE),
        ]
        {
            assert_eq!(Named::from_payload(3, word), want, "{word:#x}");
        }
        // The clock's registers, past the bank, and one index named twice.
        for word in [
            0x01, 0x0C, 0x80, 0xFF, 0x0C0D, 0x800D, 0x0D0D, 0x32_0032, 0x32_320D,
        ]
        {
            assert_eq!(
                Named::from_payload(3, word).alarm_date,
                AlarmDate::Unreachable,
                "{word:#x}"
            );
        }
        for byte_len in [0, 1, 2, 4]
        {
            assert_eq!(Named::from_payload(byte_len, 0x32_7E0D), Named::UNKNOWN);
        }
    }

    #[test]
    fn full_year_takes_the_century_register_past_2099()
    {
        // A clock in 2101 with a century register: no wrap to 2001.
        assert_eq!(full_year(1, Some(21)), 2101);
        assert_eq!(full_year(99, Some(19)), 1999);
    }

    #[test]
    fn full_year_falls_back_without_a_plausible_century_register()
    {
        assert_eq!(full_year(26, None), 2026);
        // A register reading zero (an emulated CMOS that never set it) or
        // garbage is no century.
        assert_eq!(full_year(26, Some(0)), 2026);
        assert_eq!(full_year(26, Some(0xFF)), 2026);
    }

    #[test]
    fn snapshot_reads_the_century_register_the_platform_names()
    {
        // Register 0x48 holds the century here; 0x32 would read 0x11.
        struct CenturyAt(u8);
        impl CmosRegs for CenturyAt
        {
            fn read(&mut self, reg: u8) -> u8
            {
                match reg
                {
                    REG_STATUS_A => 0,
                    r if r == self.0 => 0x21,
                    _ => 0x11,
                }
            }
        }
        let (fields, _) = snapshot(&mut CenturyAt(0x48), Some(0x48)).expect("settles");
        assert_eq!(fields.century, Some(0x21));
        let (fields, _) = snapshot(&mut CenturyAt(0x48), None).expect("settles");
        assert_eq!(fields.century, None);
    }

    /// A simulated clock: Status A reports update-in-progress for the first
    /// `uip_reads` reads of it, the seconds register returns successive
    /// `secs` values (repeating the last), and every read is counted.
    struct FakeCmos
    {
        uip_reads: u64,
        secs: Vec<u8>,
        reads: u64,
    }

    impl CmosRegs for FakeCmos
    {
        fn read(&mut self, reg: u8) -> u8
        {
            self.reads += 1;
            match reg
            {
                REG_STATUS_A if self.uip_reads > 0 =>
                {
                    self.uip_reads -= 1;
                    STATUS_A_UIP
                }
                REG_SECONDS if self.secs.len() > 1 => self.secs.remove(0),
                REG_SECONDS => self.secs[0],
                REG_STATUS_B => 0x02,
                _ => 0x11,
            }
        }
    }

    #[test]
    fn snapshot_gives_up_after_bounded_reads_when_update_in_progress_sticks()
    {
        let mut cmos = FakeCmos {
            uip_reads: u64::MAX,
            secs: vec![0x30],
            reads: 0,
        };
        assert_eq!(snapshot(&mut cmos, None), None);
        assert_eq!(cmos.reads, u64::from(MAX_ATTEMPTS * UIP_POLL_LIMIT));
    }

    #[test]
    fn snapshot_waits_out_an_update_and_returns_agreeing_reads()
    {
        let mut cmos = FakeCmos {
            uip_reads: 3,
            secs: vec![0x30],
            reads: 0,
        };
        let (fields, status_b) = snapshot(&mut cmos, None).expect("clock settles");
        assert_eq!(fields.sec, 0x30);
        assert_eq!(status_b, 0x02);
    }

    #[test]
    fn snapshot_retries_when_the_two_reads_disagree()
    {
        // The seconds register ticks between the first and second read of
        // the first attempt, then holds.
        let mut cmos = FakeCmos {
            uip_reads: 0,
            secs: vec![0x30, 0x31],
            reads: 0,
        };
        let (fields, _) = snapshot(&mut cmos, None).expect("clock settles");
        assert_eq!(fields.sec, 0x31);
    }
}
