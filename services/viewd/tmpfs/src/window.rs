// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/tmpfs/src/window.rs

//! The windows of the view service's address space that map the sessions of
//! an endpoint it serves as a filesystem driver does: the pages of their
//! records and the pages lent to them ([`session_pages`]), and the pages of
//! their index ([`index_pages`]). Each client's node pays for its sessions'
//! pages, so the windows are sized for the nodes to bind first: a window that
//! filled would refuse every client's session for the pages of one
//! (services/viewd/docs/tmpfs.md § Charging).

/// The most pages a session window reserves (16 GiB): both endpoints' windows
/// and their indexes', with the trees', lie within the 60 GiB in which Sv39
/// places a process's reservations (docs/limits.md).
pub const SESSION_WINDOW_PAGES_MAX: u64 = 1 << 22;

/// The pages of an endpoint's session window in a session whose jobs node
/// has a max of `jobs_max` pages: that many, at most
/// [`SESSION_WINDOW_PAGES_MAX`]. The session's clients are charged beneath
/// the jobs node, their programs and heaps as well as their sessions, so that
/// node is full before the window is.
#[must_use]
pub const fn session_pages(jobs_max: u64) -> u64
{
    if jobs_max > SESSION_WINDOW_PAGES_MAX
    {
        SESSION_WINDOW_PAGES_MAX
    }
    else
    {
        jobs_max
    }
}

/// The pages of the index window beside a session window of `session_pages`,
/// more than the index of a full one takes: a page of records holds at most
/// 31, each of which costs the index at most two 4-byte heads, three while it
/// grows into a new table, and a directory page lists about a thousand pages of
/// them (`fs_session::pool`, `fs_session::paged`).
#[must_use]
pub const fn index_pages(session_pages: u64) -> u64
{
    (session_pages / 8).saturating_add(64)
}

#[cfg(test)]
mod tests
{
    use fs_session::paged::PageSource;
    use fs_session::paged::test_source::BoxSource;
    use fs_session::pool::{OPEN_STATE_WORDS, OpenFields, SessionPool};

    use super::*;

    /// An open's record, whose fields the index does not read.
    const OPEN: OpenFields = OpenFields {
        node: 1,
        release_cap: 0,
        state: [0; OPEN_STATE_WORDS],
    };

    /// A pool whose `pages` record pages are all taken, by sessions of
    /// `each` pages, each session with as many opens as its pages hold, at
    /// most `opens`; its index in at most [`index_pages`] of `pages`.
    fn full(pages: u32, each: u32, opens: usize) -> SessionPool<BoxSource, BoxSource>
    {
        let index = usize::try_from(index_pages(u64::from(pages))).unwrap();
        let mut pool = SessionPool::new(BoxSource::new(), BoxSource::with_limit(index));
        let mut taken = 0;
        while taken < pages
        {
            let first = pool.store_mut().take().unwrap();
            let session = pool.new_session(first, [0; 2], 0, 0).unwrap();
            for _ in 1..each
            {
                let page = pool.store_mut().take().unwrap();
                pool.add_page(session, page, [0; 2]).unwrap();
            }
            let _ = (0..opens).try_for_each(|_| pool.new_open(session, OPEN).map(|_| ()));
            taken += each;
        }
        pool
    }

    // Defect caught: an index window that fills before the session window
    // does, so a client whose node still has room has the index refuse every
    // client's next session.
    #[test]
    fn the_index_of_a_full_session_window_fits_its_own()
    {
        for (each, opens) in [(8, usize::MAX), (1, usize::MAX), (1, 0)]
        {
            for pages in [8, 256, 1024, 4096]
            {
                let pool = full(pages, each, opens);
                assert!(pool.live() >= usize::try_from(pages / each).unwrap());
                // A growth the source refused leaves the chains longer.
                assert!(pool.index_heads() * 2 >= pool.live(), "{pages} {each}");
                assert!(opens == 0 || pool.live() > 30 * usize::try_from(pages).unwrap());
            }
        }
    }

    // Defect caught: a window of a fixed size, which one client of a larger
    // node fills; and one past what the address space holds.
    #[test]
    fn a_session_window_holds_the_jobs_node()
    {
        assert_eq!(session_pages(3000), 3000);
        assert_eq!(session_pages(1 << 19), 1 << 19);
        assert_eq!(session_pages(u64::MAX), SESSION_WINDOW_PAGES_MAX);
        let four = 2 * (SESSION_WINDOW_PAGES_MAX + index_pages(SESSION_WINDOW_PAGES_MAX));
        assert!(four * 4096 <= 40 << 30);
    }
}
