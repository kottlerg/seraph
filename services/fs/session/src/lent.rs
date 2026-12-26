// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fs/session/src/lent.rs

//! The page an `FS_READ_MEMORY` lends (services/fs/docs/fs-driver-protocol.md
//! § Label 7): what every driver of the crate lends, and the reply that lends
//! it.
//!
//! A client is never lent a page the driver keeps a file in. The driver takes
//! a page charged to the node of the open's session, copies the bytes the
//! read answers into it, zeros everywhere else, and lends that
//! (`crate::request::lend_page`). So:
//!
//! - a client that maps the page sees the file's bytes as they stood at the
//!   read, and nothing of another file, of the filesystem's own structures, or
//!   of what a later write puts where the file was;
//! - a client that keeps the page, or never unmaps it, keeps a page its own
//!   node pays for, and takes nothing from the driver's cache;
//! - the driver never writes a page again that a client may still see: a
//!   released page is filled again only once every cap derived for the client
//!   is revoked and the kernel counts one mapping of it, the driver's own.
//!
//! An open holds at most [`PAGES_PER_OPEN`] lent pages, each under the
//! client's cookie, until its `FS_RELEASE_MEMORY`, its close, or the end of
//! its session.

use ipc::IpcMessage;

/// Pages one open holds lent at once: a reader's window of pages it maps
/// together. A read past it is answered `TOO_MANY_OPEN` until the client
/// releases one (docs/limits.md).
pub const PAGES_PER_OPEN: u64 = 16;

/// Where a lent page holds the bytes a read answers: the rest of the page is
/// zeros or, where the driver says so, more of the same file.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LentBytes
{
    /// The offset in the page of the byte the read asked for.
    pub at: u64,
    /// The bytes of the file the page holds from there, at least one.
    pub len: u64,
}

/// A page lent to a client, for the reply that hands it over.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Lent
{
    /// The bytes the read answers.
    pub bytes: LentBytes,
    /// The client's map-only cap on the page.
    pub cap: u64,
}

/// The success reply of an `FS_READ_MEMORY` under `cookie` that lends `lent`,
/// or that found no byte of the file at or past the offset: the byte count in
/// word 0, the cookie in word 1, and, with a page, the first byte's offset in
/// it in word 2 and the cap.
#[must_use]
pub fn reply(cookie: u64, lent: Option<Lent>) -> IpcMessage
{
    let success = IpcMessage::builder(ipc::fs_errors::SUCCESS);
    match lent
    {
        Some(lent) => success
            .word(0, lent.bytes.len)
            .word(1, cookie)
            .word(2, lent.bytes.at)
            .cap(lent.cap)
            .build(),
        None => success.word(0, 0).word(1, cookie).build(),
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect caught: a count, cookie or offset in another's word, or a reply
    // at the end of a file that carries a cap.
    #[test]
    fn the_reply_names_the_bytes_and_the_cookie_and_carries_the_cap()
    {
        let bytes = LentBytes { at: 512, len: 100 };
        let lent = reply(7, Some(Lent { bytes, cap: 33 }));
        assert_eq!(lent.label, ipc::fs_errors::SUCCESS);
        assert_eq!((lent.word(0), lent.word(1), lent.word(2)), (100, 7, 512));
        assert_eq!(lent.caps(), [33]);
        let end = reply(7, None);
        assert_eq!(end.label, ipc::fs_errors::SUCCESS);
        assert_eq!((end.word(0), end.word(1)), (0, 7));
        assert_eq!(end.caps(), []);
    }
}
