// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fs/session/src/share.rs

//! The rule that divides what a driver holds for its clients among its session
//! endpoints (README.md § Bounds on a client).

/// The pages of RAM a smaller machine's limits are made for: 256 MiB.
const RAM_FLOOR: u64 = 1 << 16;

/// The pages of RAM the limits of a machine of `ram_pages` are made from: its
/// own, or those of a machine of 256 MiB when it has fewer, or its RAM is not
/// known (zero).
#[must_use]
pub const fn limit_ram(ram_pages: u64) -> u64
{
    if ram_pages < RAM_FLOOR
    {
        RAM_FLOOR
    }
    else
    {
        ram_pages
    }
}

/// The clients whose first part a share's reserved half has room for. A first
/// part has to hold what a session of a few programs takes on a machine of 256
/// MiB: 8 sessions, 32 slots and 256 nodes. One made for each of the 1024
/// endpoints a driver serves would hold one session with one page lent there.
const RESERVED_PARTS: u64 = 128;

/// Whether a client that holds `held` of a share of `limit`, of which
/// `used` are held by every client together, may take `more`: while it then
/// holds no more than one part in 256, and past that while it then holds no
/// more than is left free above half of the share.
///
/// So a client alone holds at most a quarter. Clients past their first part
/// leave half of the share free whenever they take, and that half is the first
/// part of 128 clients: 64 clients that each take all they can, in any order,
/// leave at least a quarter, and a client is sure of its first part while no
/// more than 128 others hold any. Past that it is sure of nothing, and takes
/// what is free.
#[must_use]
pub const fn admits(limit: u64, used: u64, held: u64, more: u64) -> bool
{
    let reserved = limit / 2;
    match limit.saturating_sub(used).checked_sub(more)
    {
        Some(left) =>
        {
            let holds = held.saturating_add(more);
            holds <= reserved / RESERVED_PARTS || holds <= left.saturating_sub(reserved)
        }
        None => false,
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    /// What is used of `limit` once each of `clients` took all it could, at
    /// most `burst` at a time.
    fn taken(limit: u64, clients: usize, burst: u64) -> u64
    {
        let mut held = vec![0u64; clients];
        let mut used = 0;
        loop
        {
            let before = used;
            for h in &mut held
            {
                let most = h.saturating_add(burst);
                while *h < most && admits(limit, used, *h, 1)
                {
                    *h += 1;
                    used += 1;
                }
            }
            if used == before
            {
                return used;
            }
        }
    }

    #[test]
    fn a_client_alone_holds_a_quarter()
    {
        for burst in [1, u64::MAX]
        {
            assert_eq!(taken(2048, 1, burst), 512);
            assert_eq!(taken(101, 1, burst), 25);
        }
    }

    // Defect caught: a rule by which clients that come one after another, each
    // taking a part of what the last left, leave the next one nothing.
    #[test]
    fn greedy_clients_leave_the_next_its_part_in_any_order()
    {
        for limit in [2048, 8192, 65536]
        {
            let part = limit / 256;
            // Past the clients the guarantee covers, a newcomer may find
            // nothing.
            for burst in [1, u64::MAX]
            {
                let used = taken(limit, 300, burst);
                assert!(!admits(limit, used, 0, 1), "{used} used of {limit}");
            }
            for clients in 1..=128
            {
                for burst in [1, u64::MAX]
                {
                    let used = taken(limit, clients, burst);
                    if clients <= 64
                    {
                        assert!(limit - used >= limit / 4, "{clients}: {used} used");
                    }
                    assert!(admits(limit, used, 0, part), "{clients}: {used} used");
                }
            }
        }
    }

    #[test]
    fn nothing_passes_the_share()
    {
        assert!(!admits(1024, 1024, 0, 1));
        assert!(!admits(1024, 2000, 0, 1));
        assert!(!admits(1024, 0, 0, 1025));
        assert!(!admits(1024, 1022, 0, 3));
        assert!(admits(1024, 1022, 0, 2));
        assert!(!admits(u64::MAX, 0, u64::MAX, 1));
        assert!(!admits(1024, 256, 256, 1));
        assert!(admits(1024, 255, 255, 1));
    }
}
