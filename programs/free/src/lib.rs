// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/free/src/lib.rs

//! What `free` writes: the system's memory in KiB from memmgr's
//! `QUERY_POOL_STATUS` reply (`shared/ipc/src/memmgr_labels.rs`).

/// The `QUERY_POOL_STATUS` words `free` reads, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Pool
{
    /// `data[0]`, `system_ram_bytes`: the RAM the kernel found at boot.
    pub total: u64,
    /// `data[3]`, `free_bytes`: memmgr's free runs, grantable now.
    pub free: u64,
    /// `data[4]`, `deferred_bytes`: pages reclaimed but held out of the
    /// free runs while another process can still reach them.
    pub deferred: u64,
}

/// The header line `free` writes.
pub const HEADER: &str = "            total        used        free    deferred";

/// The two lines `free` writes for `pool`: [`HEADER`], then `Mem:` and the
/// total, used, free and deferred KiB, each right-aligned in 12 columns.
/// Used is the total less the free and the deferred: the kernel's fixed
/// reserve and every page lent to a process.
#[must_use]
pub fn render(pool: Pool) -> String
{
    let used = pool
        .total
        .saturating_sub(pool.free)
        .saturating_sub(pool.deferred);
    format!(
        "{HEADER}\nMem:{:>12}{:>12}{:>12}{:>12}\n",
        pool.total / 1024,
        used / 1024,
        pool.free / 1024,
        pool.deferred / 1024
    )
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect guarded: the columns written in another order than the header
    // names them, or bytes written as KiB.
    #[test]
    fn the_columns_follow_the_header_in_kib()
    {
        let pool = Pool {
            total: 1024 * 1000,
            free: 1024 * 300,
            deferred: 1024 * 100,
        };
        assert_eq!(
            render(pool),
            format!("{HEADER}\nMem:        1000         600         300         100\n")
        );
    }

    // Defect guarded: a reply whose free and deferred exceed the total
    // (memmgr's words are read at different moments of its accounting)
    // wrapping used to a huge value.
    #[test]
    fn used_does_not_wrap_below_zero()
    {
        let pool = Pool {
            total: 1024,
            free: 2048,
            deferred: 0,
        };
        assert!(render(pool).ends_with("           1           0           2           0\n"));
    }
}
