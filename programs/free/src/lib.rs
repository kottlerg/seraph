// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/free/src/lib.rs

//! What `free` writes: memmgr's coarse pool status from its `QUERY_PRESSURE`
//! reply (`shared/ipc/src/memmgr_labels.rs`), which every process may read.

use ipc::memmgr_labels::{PRESSURE_LOW, PRESSURE_NORMAL, Pressure};

/// The start of the line that names the pressure level.
pub const PRESSURE: &str = "pressure: ";
/// The start of the line that says whether the draw room is open.
pub const DRAW_ROOM: &str = "draw room: ";
/// The start of the line that says whether memmgr evicts for a short
/// committed draw.
pub const EVICTING: &str = "evicting: ";

/// The name `free` writes for each level, `PRESSURE_NORMAL` first.
pub const LEVELS: [&str; 3] = ["normal", "low", "critical"];

/// The three lines `free` writes for `status`: the level ([`LEVELS`]),
/// the draw room `open` or `short`, and `yes` or `no` for whether memmgr
/// evicts for a committed draw it found short.
#[must_use]
pub fn render(status: Pressure) -> String
{
    let level = match status.level
    {
        PRESSURE_NORMAL => LEVELS[0],
        PRESSURE_LOW => LEVELS[1],
        // A level past it is read as critical (`memmgr_labels::pressure_reply`).
        _ => LEVELS[2],
    };
    let room = if status.draw_open { "open" } else { "short" };
    let evicting = if status.draw_short { "yes" } else { "no" };
    format!("{PRESSURE}{level}\n{DRAW_ROOM}{room}\n{EVICTING}{evicting}\n")
}

#[cfg(test)]
mod tests
{
    use ipc::memmgr_labels::PRESSURE_CRITICAL;

    use super::*;

    // Defect guarded: a level written under another level's name, or the
    // lines in another order than the tester and the README name them.
    #[test]
    fn each_level_is_written_by_its_name()
    {
        for (level, name) in [PRESSURE_NORMAL, PRESSURE_LOW, PRESSURE_CRITICAL]
            .into_iter()
            .zip(LEVELS)
        {
            let status = Pressure {
                level,
                draw_open: true,
                draw_short: false,
            };
            assert_eq!(
                render(status),
                format!("pressure: {name}\ndraw room: open\nevicting: no\n")
            );
        }
    }

    // Defect guarded: the two flags swapped, or one written for the other's
    // value.
    #[test]
    fn the_flags_are_written_each_on_its_line()
    {
        let status = Pressure {
            level: PRESSURE_CRITICAL,
            draw_open: false,
            draw_short: true,
        };
        assert_eq!(
            render(status),
            "pressure: critical\ndraw room: short\nevicting: yes\n"
        );
    }
}
