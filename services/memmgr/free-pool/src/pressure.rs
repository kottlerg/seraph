// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/memmgr/free-pool/src/pressure.rs

//! Memory-pressure levels: how close the free pool's pages outside `promised`
//! (`services/memmgr/docs/memory-pool.md` § Commit) are to the floor growth
//! outside the system reserve must leave ([`growth_floor`]), with hysteresis so a pool that hovers at a threshold does not flip the
//! level on every turn of a memmgr receive thread. memmgr signals every
//! registered process when the level changes
//! (`services/memmgr/docs/memory-pool.md` § Memory pressure).

use crate::budget::growth_floor;

/// The level is `Low` while the free pool holds fewer than
/// `pool_total / PRESSURE_LOW_DIVISOR` pages. A tuning value proportional to
/// RAM (docs/limits.md § memmgr): an early warning well above the reserve.
pub const PRESSURE_LOW_DIVISOR: u64 = 16;

/// The hysteresis band is `pool_total / PRESSURE_BAND_DIVISOR` pages, and at
/// least one: a level is left for a better one only once the free pool clears
/// that level's threshold by the band. A tuning value proportional to RAM
/// (docs/limits.md § memmgr).
pub const PRESSURE_BAND_DIVISOR: u64 = 128;

/// The hysteresis band of a pool of `pool_total` pages:
/// `pool_total / PRESSURE_BAND_DIVISOR` pages, and at least one.
#[must_use]
pub const fn band(pool_total: u64) -> u64
{
    let band = pool_total / PRESSURE_BAND_DIVISOR;
    if band == 0 { 1 } else { band }
}

/// A memory-pressure level, ordered from the least pressure to the most.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PressureLevel
{
    /// The free pool is at or above the low threshold.
    Normal,
    /// The free pool is below `pool_total / PRESSURE_LOW_DIVISOR` pages.
    Low,
    /// The free pool is at or below the growth floor, the system reserve and
    /// the restore headroom ([`growth_floor`]): a charge to a node outside
    /// the reserve that would take a page is refused.
    Critical,
}

/// The bits a `REGISTER_PRESSURE` registrant asked memmgr to send
/// (`services/memmgr/docs/ipc-interface.md` § Label 11): `level` on a change
/// of the level, `draw_room` on an opening of the draw room, `0` for none.
/// Each mask lies in the low 32 bits of the Notification word, so the pair
/// fits the process's caps slot beside its other caps.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PressureBits
{
    pub level: u32,
    pub draw_room: u32,
}

/// What one turn of a memmgr receive thread signals to the registrants: a
/// change of the level, an opening of the draw room, or both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PressureSignal
{
    pub level: bool,
    pub draw_room: bool,
}

impl PressureSignal
{
    /// Whether the turn signals anything: a change of the level, an opening
    /// of the draw room, or both.
    #[must_use]
    pub const fn any(self) -> bool
    {
        self.level || self.draw_room
    }
}

/// What one turn of a memmgr receive thread reads and, at its end, records as
/// what it signalled: the pressure level, and whether the draw room is open,
/// room for any one committed draw (`Ledger::draw_open`;
/// `services/memmgr/docs/memory-pool.md` § Memory pressure).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PressureState
{
    pub level: PressureLevel,
    pub draw_open: bool,
}

impl PressureState
{
    /// memmgr's state before its first turn: `Normal`, the draw room open.
    pub const START: Self = Self {
        level: PressureLevel::Normal,
        draw_open: true,
    };

    /// What a turn that reads `now` after `self`, the state the last turn
    /// recorded, signals: a change of the level, and an opening of the draw
    /// room. A closing of the draw room is not signalled: a fault declined as
    /// a commit overrun waits for the opening, and the crash service reads the
    /// room again for each such fault (`services/crashd/docs/operation.md`
    /// § Hold).
    #[must_use]
    pub fn signal(self, now: Self) -> PressureSignal
    {
        PressureSignal {
            level: now.level != self.level,
            draw_room: now.draw_open && !self.draw_open,
        }
    }
}

impl PressureBits
{
    /// The registration `REGISTER_PRESSURE`'s `data[0]` and `data[1]` ask
    /// for, the level bits and the draw-room bits; `None`, refused, when the
    /// level bits are `0` or either mask has a bit above the low 32.
    #[must_use]
    pub fn from_words(level: u64, draw_room: u64) -> Option<Self>
    {
        let level = u32::try_from(level).ok().filter(|&bits| bits != 0)?;
        let draw_room = u32::try_from(draw_room).ok()?;
        Some(Self { level, draw_room })
    }

    /// The bits to send for `signal`: the level bits on a change of level and
    /// the draw-room bits on an opening of the draw room, so a registrant
    /// whose two masks differ tells from a wake which happened; `0` sends
    /// nothing.
    #[must_use]
    pub fn for_signal(self, signal: PressureSignal) -> u64
    {
        let level = if signal.level { self.level } else { 0 };
        let draw_room = if signal.draw_room { self.draw_room } else { 0 };
        u64::from(level) | u64::from(draw_room)
    }
}

/// The level `free` pages give against `pool_total`, `swapped` of whose
/// pages are swapped chunks of uncommitted regions, which the restore headroom
/// counts ([`growth_floor`]), with no hysteresis.
fn classify(free: u64, pool_total: u64, swapped: u64) -> PressureLevel
{
    if free <= growth_floor(pool_total, swapped)
    {
        PressureLevel::Critical
    }
    else if free < pool_total / PRESSURE_LOW_DIVISOR
    {
        PressureLevel::Low
    }
    else
    {
        PressureLevel::Normal
    }
}

/// The pages that can leave `free` pages of the free pool outside `promised`
/// (deferred pages excluded), out of `pool_total`, with `swapped` pages of
/// uncommitted regions swapped, and leave it at `Normal`: `free` less the
/// least a `Normal` pool holds, the low threshold or one page above the growth
/// floor, whichever is more; `0` for a pool below `Normal`. A worse level
/// applies at once, so this bounds what may leave a `Normal` pool with no
/// change of level, as a cache refill must (`services/memmgr/docs/memory-pool.md`
/// § Per-CPU caches).
#[must_use]
pub fn normal_room(free: u64, pool_total: u64, swapped: u64) -> u64
{
    let least = (pool_total / PRESSURE_LOW_DIVISOR)
        .max(growth_floor(pool_total, swapped).saturating_add(1));
    free.saturating_sub(least)
}

/// The level after `prev`, for `free` pages of the free pool outside
/// `promised` (deferred pages excluded) out of `pool_total`, with `swapped`
/// pages of uncommitted regions swapped (`Ledger::uncommitted_swapped`).
///
/// A worse level applies at once. A better one applies only once the free
/// pool clears its threshold by the hysteresis band: the result is the level
/// `free` less the band gives, held at `prev` at most. So `Critical` is left
/// once `free` exceeds the growth floor plus the band, and `Low` once `free`
/// reaches the low threshold plus the band, while a pool that moves inside a
/// band keeps its level.
#[must_use]
pub fn pressure_level(
    prev: PressureLevel,
    free: u64,
    pool_total: u64,
    swapped: u64,
) -> PressureLevel
{
    let raw = classify(free, pool_total, swapped);
    if raw >= prev
    {
        return raw;
    }
    classify(free.saturating_sub(band(pool_total)), pool_total, swapped).min(prev)
}

/// The records a pressure pass visits in one turn's tail at most
/// ([`PressurePass`]). A pass of n records takes about `n / PRESSURE_SLICE`
/// turns, each holding the ledger lock for that many visits and the sends
/// among them, whatever the number of processes (docs/limits.md § memmgr).
pub const PRESSURE_SLICE: u64 = 256;

/// Where one kind of signal's pass started: the badge the pass's cursor was
/// past when the kind was last signalled, `None` for the start of the
/// record order, and whether the cursor has since wrapped past the last
/// record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PassEnd
{
    at: Option<u64>,
    wrapped: bool,
}

/// The pass that tells every registrant of a change of level and of an
/// opening of the draw room, a few records a turn
/// (`services/memmgr/docs/memory-pool.md` § Memory pressure): one cursor
/// over the records in badge order, and for each kind of signal the point
/// its pass ends at. A kind signalled while its pass runs starts it again
/// from the cursor, so every registrant is sent each kind at least once
/// after its last signal, and two kinds that overlap share the visits, one
/// send carrying both. The cursor and the ends are badges, so a record that
/// goes between two steps leaves nothing dangling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PressurePass
{
    /// The badge of the record the pass visited last, `None` before the
    /// first.
    cursor: Option<u64>,
    level: Option<PassEnd>,
    draw_room: Option<PassEnd>,
}

/// What one step of a [`PressurePass`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PassStep<T>
{
    /// No pass runs: nothing was visited.
    Idle,
    /// The cursor wrapped from past the last record to the start.
    Wrapped,
    /// The record `T` is to be sent what the signal names.
    Visit(T, PressureSignal),
}

impl PressurePass
{
    /// No pass running, the cursor at the start.
    pub const NEW: Self = Self {
        cursor: None,
        level: None,
        draw_room: None,
    };

    /// Start the pass of each kind `signal` names from the cursor, or start
    /// it again there when it runs.
    pub const fn note(&mut self, signal: PressureSignal)
    {
        let end = PassEnd {
            at: self.cursor,
            wrapped: false,
        };
        if signal.level
        {
            self.level = Some(end);
        }
        if signal.draw_room
        {
            self.draw_room = Some(end);
        }
    }

    /// Whether a pass runs.
    #[must_use]
    pub const fn due(&self) -> bool
    {
        self.level.is_some() || self.draw_room.is_some()
    }

    /// One step of the pass: `next` gives the record of the least badge above
    /// the one it is given, or of the least badge for `None`, with that
    /// badge; `None` past the last. A kind whose pass has come round to
    /// where it started ends before the record it would visit again.
    pub fn step<T>(&mut self, next: impl FnOnce(Option<u64>) -> Option<(u64, T)>) -> PassStep<T>
    {
        if !self.due()
        {
            return PassStep::Idle;
        }
        let Some((badge, record)) = next(self.cursor)
        else
        {
            // Past the last record: a pass that started at the start has
            // visited every record; one that started further on goes on
            // from the start up to where it started.
            for end in [&mut self.level, &mut self.draw_room]
            {
                if let Some(e) = end
                {
                    if e.at.is_none() || e.wrapped
                    {
                        *end = None;
                    }
                    else
                    {
                        e.wrapped = true;
                    }
                }
            }
            self.cursor = None;
            return PassStep::Wrapped;
        };
        for end in [&mut self.level, &mut self.draw_room]
        {
            if end.is_some_and(|e| e.wrapped && e.at.is_none_or(|at| badge > at))
            {
                *end = None;
            }
        }
        let signal = PressureSignal {
            level: self.level.is_some(),
            draw_room: self.draw_room.is_some(),
        };
        if !signal.any()
        {
            return PassStep::Idle;
        }
        self.cursor = Some(badge);
        PassStep::Visit(record, signal)
    }
}

#[cfg(test)]
mod tests
{
    extern crate std;

    use super::PressureLevel::{Critical, Low, Normal};
    use super::*;
    use crate::budget::reserve_pages;

    /// A pool of 128 Ki pages (512 MiB): reserve 2048, low threshold 8192,
    /// band 1024.
    const TOTAL: u64 = 128 * 1024;
    const RESERVE: u64 = TOTAL / 64;
    const LOW: u64 = TOTAL / PRESSURE_LOW_DIVISOR;
    const BAND: u64 = TOTAL / PRESSURE_BAND_DIVISOR;

    #[test]
    fn thresholds_sit_where_the_constants_put_them()
    {
        assert_eq!(reserve_pages(TOTAL), RESERVE);
        assert_eq!(pressure_level(Normal, LOW, TOTAL, 0), Normal);
        assert_eq!(pressure_level(Normal, LOW - 1, TOTAL, 0), Low);
        assert_eq!(pressure_level(Normal, RESERVE + 1, TOTAL, 0), Low);
        assert_eq!(pressure_level(Normal, RESERVE, TOTAL, 0), Critical);
        assert_eq!(pressure_level(Normal, 0, TOTAL, 0), Critical);
    }

    #[test]
    fn normal_room_is_what_can_leave_with_the_level_still_normal()
    {
        assert_eq!(normal_room(LOW + 5, TOTAL, 0), 5);
        assert_eq!(pressure_level(Normal, LOW, TOTAL, 0), Normal);
        assert_eq!(normal_room(LOW - 1, TOTAL, 0), 0);
        // A restore headroom that lifts the growth floor past the low
        // threshold bounds the room instead.
        let swapped = TOTAL;
        let least = LOW.max(growth_floor(TOTAL, swapped) + 1);
        assert_eq!(normal_room(least + 7, TOTAL, swapped), 7);
        assert_eq!(pressure_level(Normal, least, TOTAL, swapped), Normal);
        assert_ne!(pressure_level(Normal, least - 1, TOTAL, swapped), Normal);
    }

    #[test]
    fn worsening_applies_at_once()
    {
        assert_eq!(pressure_level(Normal, LOW - 1, TOTAL, 0), Low);
        assert_eq!(pressure_level(Low, RESERVE, TOTAL, 0), Critical);
        assert_eq!(pressure_level(Normal, RESERVE, TOTAL, 0), Critical);
    }

    #[test]
    fn critical_is_left_only_past_the_reserve_and_the_band()
    {
        assert_eq!(pressure_level(Critical, RESERVE + 1, TOTAL, 0), Critical);
        assert_eq!(pressure_level(Critical, RESERVE + BAND, TOTAL, 0), Critical);
        assert_eq!(pressure_level(Critical, RESERVE + BAND + 1, TOTAL, 0), Low);
    }

    #[test]
    fn low_is_left_only_at_the_threshold_plus_the_band()
    {
        assert_eq!(pressure_level(Low, LOW, TOTAL, 0), Low);
        assert_eq!(pressure_level(Low, LOW + BAND - 1, TOTAL, 0), Low);
        assert_eq!(pressure_level(Low, LOW + BAND, TOTAL, 0), Normal);
    }

    #[test]
    fn critical_goes_straight_to_normal_on_a_large_release()
    {
        assert_eq!(pressure_level(Critical, LOW + BAND, TOTAL, 0), Normal);
        assert_eq!(pressure_level(Critical, LOW + BAND - 1, TOTAL, 0), Low);
        assert_eq!(pressure_level(Critical, TOTAL, TOTAL, 0), Normal);
    }

    #[test]
    fn a_pool_moving_inside_a_band_keeps_its_level()
    {
        let mut level = pressure_level(Normal, LOW - 1, TOTAL, 0);
        for free in (LOW - 1..LOW + BAND).chain((LOW..LOW + BAND).rev())
        {
            level = pressure_level(level, free, TOTAL, 0);
            assert_eq!(level, Low, "free {free}");
        }
        let mut level = pressure_level(Low, RESERVE, TOTAL, 0);
        for free in (RESERVE..=RESERVE + BAND).chain((RESERVE..=RESERVE + BAND).rev())
        {
            level = pressure_level(level, free, TOTAL, 0);
            assert_eq!(level, Critical, "free {free}");
        }
    }

    #[test]
    fn a_tiny_pool_keeps_a_band_of_one_page()
    {
        // 64 pages: reserve 1, low threshold 4, band 1.
        assert_eq!(pressure_level(Normal, 1, 64, 0), Critical);
        assert_eq!(pressure_level(Critical, 2, 64, 0), Critical);
        assert_eq!(pressure_level(Critical, 3, 64, 0), Low);
        assert_eq!(pressure_level(Low, 4, 64, 0), Low);
        assert_eq!(pressure_level(Low, 5, 64, 0), Normal);
        assert_eq!(pressure_level(Normal, 0, 0, 0), Critical);
    }

    #[test]
    fn critical_moves_with_the_restore_headroom()
    {
        // 300 pages swapped: CRITICAL up to the reserve and 300 pages, left
        // past that and the band; with nothing swapped, at the reserve.
        assert_eq!(pressure_level(Normal, RESERVE + 300, TOTAL, 300), Critical);
        assert_eq!(pressure_level(Normal, RESERVE + 301, TOTAL, 300), Low);
        assert_eq!(pressure_level(Normal, RESERVE, TOTAL, 0), Critical);
        assert_eq!(pressure_level(Normal, RESERVE + 1, TOTAL, 0), Low);
        assert_eq!(
            pressure_level(Critical, RESERVE + 300 + BAND, TOTAL, 300),
            Critical
        );
        assert_eq!(
            pressure_level(Critical, RESERVE + 300 + BAND + 1, TOTAL, 300),
            Low
        );
        // The headroom is at most the reserve, so LOW's threshold stays above
        // CRITICAL's.
        assert_eq!(pressure_level(Normal, 2 * RESERVE, TOTAL, TOTAL), Critical);
        assert_eq!(pressure_level(Normal, 2 * RESERVE + 1, TOTAL, TOTAL), Low);
        assert_eq!(pressure_level(Normal, LOW, TOTAL, TOTAL), Normal);
    }

    #[test]
    fn a_registration_takes_nonzero_level_bits_and_two_32_bit_masks()
    {
        assert_eq!(
            PressureBits::from_words(1, 2),
            Some(PressureBits {
                level: 1,
                draw_room: 2
            })
        );
        // No draw-room bits: openings are not signalled.
        assert_eq!(
            PressureBits::from_words(1 << 31, 0),
            Some(PressureBits {
                level: 1 << 31,
                draw_room: 0
            })
        );
        assert_eq!(PressureBits::from_words(0, 2), None);
        assert_eq!(PressureBits::from_words(1 << 32, 0), None);
        assert_eq!(PressureBits::from_words(1, 1 << 32), None);
    }

    #[test]
    fn a_level_wake_carries_the_level_bits_and_an_opening_the_draw_room_bits()
    {
        let bits = PressureBits {
            level: 0b01,
            draw_room: 0b10,
        };
        let signal = |level, draw_room| PressureSignal { level, draw_room };
        assert_eq!(bits.for_signal(signal(true, false)), 0b01);
        assert_eq!(bits.for_signal(signal(false, true)), 0b10);
        assert_eq!(bits.for_signal(signal(true, true)), 0b11);
        assert_eq!(bits.for_signal(signal(false, false)), 0);
        // A registrant with no draw-room bits is sent nothing on an opening.
        let level_only = PressureBits {
            level: 0b100,
            draw_room: 0,
        };
        assert_eq!(level_only.for_signal(signal(false, true)), 0);
        assert_eq!(level_only.for_signal(signal(true, true)), 0b100);
    }

    // The defect caught: memmgr signalling the draw room's closing, or each
    // turn it reads open rather than its opening, so the crash service resumes
    // a held commit overrun into another decline or is woken on every turn; or
    // a change of the level lost beside an opening.
    #[test]
    fn a_turn_signals_a_change_of_level_and_an_opening_of_the_draw_room_only()
    {
        let state = |level, draw_open| PressureState { level, draw_open };
        let signal = |level, draw_room| PressureSignal { level, draw_room };
        let start = PressureState::START;
        assert_eq!(start.signal(start), signal(false, false));
        assert!(!start.signal(start).any());
        // The room closing at CRITICAL: the level's change alone.
        let closed = state(Critical, false);
        assert_eq!(start.signal(closed), signal(true, false));
        assert_eq!(closed.signal(closed), signal(false, false));
        // Its opening, once; a turn that reads it open again sends nothing.
        let opened = state(Critical, true);
        assert_eq!(closed.signal(opened), signal(false, true));
        assert_eq!(opened.signal(opened), signal(false, false));
        assert_eq!(opened.signal(closed), signal(false, false));
        // An opening and a change of level in one turn send both.
        assert_eq!(closed.signal(state(Low, true)), signal(true, true));
        assert!(closed.signal(state(Low, false)).any());
    }

    /// A model of the records: the badges present, in order.
    fn next_of(set: &std::collections::BTreeSet<u64>, after: Option<u64>) -> Option<(u64, u64)>
    {
        let b = match after
        {
            Some(a) => set.range(a.saturating_add(1)..).next().copied(),
            None => set.iter().next().copied(),
        }?;
        Some((b, b))
    }

    /// Under random adds, removals and signals, every record present from a
    /// kind's signal to the end of its pass is visited with that kind after
    /// the signal, and a pass ends within the records present plus two steps
    /// of its last signal.
    #[test]
    fn a_pass_sends_every_record_each_kind_after_its_last_signal()
    {
        use std::collections::{BTreeMap, BTreeSet};
        let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut rand = move || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for _ in 0..200
        {
            let mut set: BTreeSet<u64> = (0..(rand() % 12)).map(|_| rand() % 32).collect();
            let mut pass = PressurePass::NEW;
            // For each kind: the badges owed a visit since the kind's last
            // signal, and the steps since it.
            let mut owed: [Option<(BTreeSet<u64>, u64)>; 2] = [None, None];
            let mut visits: BTreeMap<u64, u32> = BTreeMap::new();
            for _ in 0..400
            {
                match rand() % 10
                {
                    0 =>
                    {
                        let _ = set.insert(rand() % 32);
                    }
                    1 =>
                    {
                        let b = rand() % 32;
                        let _ = set.remove(&b);
                        for o in owed.iter_mut().flatten()
                        {
                            let _ = o.0.remove(&b);
                        }
                    }
                    2 | 3 =>
                    {
                        let signal = PressureSignal {
                            level: rand() % 2 == 0,
                            draw_room: rand() % 2 == 0,
                        };
                        pass.note(signal);
                        for (k, on) in [signal.level, signal.draw_room].into_iter().enumerate()
                        {
                            if on
                            {
                                owed[k] = Some((set.clone(), 0));
                            }
                        }
                    }
                    _ =>
                    {
                        let present = set.len() as u64;
                        match pass.step(|after| next_of(&set, after))
                        {
                            PassStep::Visit(b, signal) =>
                            {
                                *visits.entry(b).or_default() += 1;
                                for (k, on) in
                                    [signal.level, signal.draw_room].into_iter().enumerate()
                                {
                                    if on
                                    {
                                        let o = owed[k].as_mut().expect("a kind sent with no pass");
                                        let _ = o.0.remove(&b);
                                    }
                                }
                            }
                            PassStep::Wrapped | PassStep::Idle =>
                            {}
                        }
                        let ends = [pass.level.is_none(), pass.draw_room.is_none()];
                        for (k, ended) in ends.into_iter().enumerate()
                        {
                            if let Some(o) = owed[k].as_mut()
                            {
                                o.1 += 1;
                                if ended
                                {
                                    assert!(o.0.is_empty(), "a pass ended owing {:?}", o.0);
                                    owed[k] = None;
                                }
                                else
                                {
                                    assert!(o.1 <= 2 * (present + 2) + 32, "a pass ran on");
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    /// With no change, a pass over n records visits each once and ends
    /// within n + 2 steps; one signal of both kinds makes one send each.
    #[test]
    fn a_pass_visits_each_record_once_and_ends()
    {
        let set: std::collections::BTreeSet<u64> = [3, 5, 9].into_iter().collect();
        let mut pass = PressurePass::NEW;
        // The cursor mid-way: visited 3 and 5 for an earlier level change.
        pass.note(PressureSignal {
            level: true,
            draw_room: false,
        });
        assert_eq!(
            pass.step(|a| next_of(&set, a)),
            PassStep::Visit(
                3,
                PressureSignal {
                    level: true,
                    draw_room: false
                }
            )
        );
        pass.note(PressureSignal {
            level: true,
            draw_room: true,
        });
        let mut seen = std::vec::Vec::new();
        let mut steps = 0;
        while pass.due()
        {
            steps += 1;
            if let PassStep::Visit(b, s) = pass.step(|a| next_of(&set, a))
            {
                seen.push((b, s.level, s.draw_room));
            }
        }
        assert_eq!(seen, [(5, true, true), (9, true, true), (3, true, true)]);
        assert!(steps <= set.len() + 2);
        assert_eq!(pass.step(|a| next_of(&set, a)), PassStep::Idle);
    }
}
