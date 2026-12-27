// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/vfsd/root-backend/src/fallthrough.rs

//! A request that falls through the tree, answered from the root filesystem.
//!
//! The directory is walked to for each request, so the tree holds nothing for
//! it, and a request is answered as the root filesystem is at that moment. Two
//! outcomes say that a name or a listing ends: the root filesystem's own answer
//! to the relayed request, and its answer to the walk that the directory is not
//! there. Every other failure is answered as one, never as an absence: the
//! driver's error, or `IoError` when it gave none. What performs the calls
//! implements [`RootFs`].

use alloc::vec::Vec;

use ipc::{IpcMessage, fs_labels, ns_labels};
use namespace_protocol::NsError;
use namespace_protocol::client::readdir_reply;

/// Where a name that falls through is looked up
/// ([`crate::VfsdRootBackend::falls_through`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fallthrough
{
    /// The root mount's cap ([`crate::Mount::cap`]), held for the life of the
    /// process: the root mount is never removed.
    pub root: u64,
    /// The path of the directory in the root filesystem, empty for its root,
    /// which needs no walk.
    pub path: Vec<u8>,
}

/// The calls a request that falls through makes, all by its one deadline and
/// with the tree unlocked.
pub trait RootFs
{
    /// A cap on the directory `through` names, walked from the root
    /// filesystem's root with vfsd's own rights: the caller's bound the relay
    /// from there. The caller gives it back with [`Self::leave`].
    ///
    /// # Errors
    ///
    /// `NotFound` or `NotADirectory` when the root filesystem answers that
    /// there is no such directory, and only then; the driver's error or what
    /// kept it from being asked otherwise.
    fn enter(&mut self, through: &Fallthrough) -> Result<u64, NsError>;

    /// The driver's reply to `msg` on `dir`.
    ///
    /// # Errors
    ///
    /// `IoError` when the call failed or was not answered in time.
    fn call(&mut self, dir: u64, msg: &IpcMessage) -> Result<IpcMessage, NsError>;

    /// End the use of `dir`, which [`Self::enter`] returned.
    fn leave(&mut self, dir: u64);

    /// Delete the caps of `reply`, which its request does not admit.
    fn discard(&mut self, reply: &IpcMessage);

    /// Whether a visible child of the node the request is on shadows the root
    /// filesystem's entry `name` ([`crate::VfsdRootBackend::shadows`]).
    fn shadows(&mut self, name: &[u8]) -> bool;
}

/// Answer a walk that falls through as `through`: `relay`, the caller's
/// request as an `NS_FORWARD` bounded by the caller's rights
/// (`NodeRequest::relay`), is sent to the directory, and its answer is the
/// request's.
///
/// # Errors
///
/// What [`failed_walk`] answers the request with: `NotFound` when there is no
/// such directory, else what kept the directory from being reached or asked.
pub fn lookup(
    fs: &mut impl RootFs,
    through: &Fallthrough,
    relay: &IpcMessage,
) -> Result<IpcMessage, NsError>
{
    let dir = fs
        .enter(through)
        .map_err(|e| if is_absent(e) { NsError::NotFound } else { e })?;
    let answer = fs.call(dir, relay);
    fs.leave(dir);
    answer
}

/// The reply to a walk that falls through and that `error` ended before the
/// root filesystem answered it. The directory is one the walk goes through, so
/// the component that failed is the path's first.
#[must_use]
pub fn failed_walk(error: NsError) -> IpcMessage
{
    IpcMessage::builder(error.as_label()).word(0, 0).build()
}

/// Answer an `NS_READDIR` that falls through as `through`: the entry at
/// `skip` among those of the directory that no visible child of the node
/// shadows, or the directory's end.
///
/// The directory is listed from its first entry for each request, so a whole
/// listing is quadratic in its entries.
///
/// # Errors
///
/// What kept the directory from being reached or an entry from being read,
/// never `InvalidOffset`: its code is `END_OF_DIR`'s, which would end the
/// listing as if it were complete.
pub fn readdir(
    fs: &mut impl RootFs,
    through: &Fallthrough,
    skip: u32,
) -> Result<IpcMessage, NsError>
{
    let dir = match fs.enter(through)
    {
        Ok(dir) => dir,
        Err(e) if is_absent(e) => return Ok(IpcMessage::new(fs_labels::END_OF_DIR)),
        // A driver can answer the walk with any code, `END_OF_DIR`'s included.
        // An entry's reply cannot bring it here: `readdir_reply` reads that
        // code as the directory's end.
        Err(NsError::InvalidOffset) => return Err(NsError::IoError),
        Err(e) => return Err(e),
    };
    let answer = nth_entry(fs, dir, skip);
    fs.leave(dir);
    answer
}

/// The answer of [`readdir`] on the entered directory `dir`.
fn nth_entry(fs: &mut impl RootFs, dir: u64, skip: u32) -> Result<IpcMessage, NsError>
{
    let mut left = skip;
    for index in 0u64..
    {
        let request = IpcMessage::builder(ns_labels::NS_READDIR)
            .word(0, index)
            .build();
        let answer = fs.call(dir, &request)?;
        let shadowed = match readdir_reply(answer.label, answer.data_bytes(), answer.caps())
        {
            Ok(Some(entry)) => fs.shadows(entry.name),
            Ok(None) => break,
            Err(e) =>
            {
                fs.discard(&answer);
                return Err(e);
            }
        };
        if shadowed
        {
            continue;
        }
        if left == 0
        {
            return Ok(answer);
        }
        left = left.saturating_sub(1);
    }
    Ok(IpcMessage::new(fs_labels::END_OF_DIR))
}

/// Whether `error`, of the walk to a directory, says that the root filesystem
/// has none there.
const fn is_absent(error: NsError) -> bool
{
    matches!(error, NsError::NotFound | NsError::NotADirectory)
}

#[cfg(test)]
mod tests
{
    use super::*;

    /// A root filesystem that answers each step as told, and counts the caps it
    /// gave out and took back.
    #[derive(Default)]
    struct Fake
    {
        enter: Option<NsError>,
        /// The replies to the calls, in order; none left is a failed call.
        replies: Vec<IpcMessage>,
        shadowed: &'static [&'static [u8]],
        open: u32,
        calls: u32,
        discarded: u32,
    }

    impl RootFs for Fake
    {
        fn enter(&mut self, through: &Fallthrough) -> Result<u64, NsError>
        {
            assert_eq!(through, &at_a());
            if let Some(error) = self.enter
            {
                return Err(error);
            }
            self.open += 1;
            Ok(9)
        }

        fn call(&mut self, dir: u64, _msg: &IpcMessage) -> Result<IpcMessage, NsError>
        {
            assert_eq!((dir, self.open), (9, 1), "a call without its directory");
            self.calls += 1;
            if self.replies.is_empty()
            {
                return Err(NsError::IoError);
            }
            Ok(self.replies.remove(0))
        }

        fn leave(&mut self, dir: u64)
        {
            assert_eq!(dir, 9);
            self.open -= 1;
        }

        fn discard(&mut self, _reply: &IpcMessage)
        {
            self.discarded += 1;
        }

        fn shadows(&mut self, name: &[u8]) -> bool
        {
            self.shadowed.contains(&name)
        }
    }

    fn at_a() -> Fallthrough
    {
        Fallthrough {
            root: 5,
            path: b"/a".to_vec(),
        }
    }

    /// The reply that names the directory entry `name`, of eight bytes at most.
    fn entry(name: &[u8]) -> IpcMessage
    {
        IpcMessage::builder(0)
            .word(0, namespace_protocol::NodeKind::File as u64)
            .word(1, name.len() as u64)
            .bytes(2, name)
            .build()
    }

    fn refusal(error: NsError) -> IpcMessage
    {
        IpcMessage::new(error.as_label())
    }

    const FAILURES: [NsError; 4] = [
        NsError::IoError,
        NsError::OutOfResources,
        NsError::PermissionDenied,
        NsError::Busy,
    ];

    // Defect caught: a failure to reach the root filesystem's directory, or to
    // be answered there, that the client reads as a name that is not there.
    #[test]
    fn a_lookup_is_not_found_only_when_the_root_filesystem_says_so()
    {
        let relay = IpcMessage::new(ns_labels::NS_FORWARD);
        for absent in [NsError::NotFound, NsError::NotADirectory]
        {
            let mut fs = Fake {
                enter: Some(absent),
                ..Fake::default()
            };
            let answer = lookup(&mut fs, &at_a(), &relay);
            assert_eq!(answer.err(), Some(NsError::NotFound));
            assert_eq!(fs.calls, 0);
        }
        for error in FAILURES
        {
            let mut fs = Fake {
                enter: Some(error),
                ..Fake::default()
            };
            assert_eq!(lookup(&mut fs, &at_a(), &relay).err(), Some(error));
            let answer = failed_walk(error);
            assert_eq!(
                (answer.label, answer.words()),
                (error.as_label(), &[0u64][..])
            );
        }
        // The relay was not answered.
        let mut fs = Fake::default();
        let answer = lookup(&mut fs, &at_a(), &relay);
        assert_eq!(answer.err(), Some(NsError::IoError));
        assert_eq!((fs.calls, fs.open), (1, 0));
        // It was: the answer is the driver's, a refusal's component with it.
        for label in [0, NsError::NotFound.as_label(), NsError::Busy.as_label()]
        {
            let mut fs = Fake {
                replies: vec![IpcMessage::builder(label).word(0, 3).build()],
                ..Fake::default()
            };
            let answer = lookup(&mut fs, &at_a(), &relay).unwrap();
            assert_eq!((answer.label, answer.words()), (label, &[3u64][..]));
            assert_eq!(fs.open, 0);
        }
    }

    // Defect caught: a listing that ends, as if complete, at a directory that
    // was not reached or an entry that was not read.
    #[test]
    fn a_listing_ends_only_at_an_absent_directory_or_the_directorys_end()
    {
        for absent in [NsError::NotFound, NsError::NotADirectory]
        {
            let mut fs = Fake {
                enter: Some(absent),
                ..Fake::default()
            };
            let answer = readdir(&mut fs, &at_a(), 0).unwrap();
            assert_eq!(answer.label, fs_labels::END_OF_DIR);
        }
        for error in FAILURES
        {
            let mut fs = Fake {
                enter: Some(error),
                ..Fake::default()
            };
            assert_eq!(readdir(&mut fs, &at_a(), 0).err(), Some(error));
            let mut fs = Fake {
                replies: vec![entry(b"x"), refusal(error)],
                ..Fake::default()
            };
            assert_eq!(readdir(&mut fs, &at_a(), 1).err(), Some(error));
            assert_eq!((fs.open, fs.discarded), (0, 1));
        }
        // The walk's error has the code of the directory's end.
        assert_eq!(NsError::InvalidOffset.as_label(), fs_labels::END_OF_DIR);
        let mut fs = Fake {
            enter: Some(NsError::InvalidOffset),
            ..Fake::default()
        };
        assert_eq!(readdir(&mut fs, &at_a(), 0).err(), Some(NsError::IoError));
        let mut fs = Fake {
            replies: vec![entry(b"x")],
            ..Fake::default()
        };
        assert_eq!(readdir(&mut fs, &at_a(), 1).err(), Some(NsError::IoError));
        assert_eq!(fs.open, 0);
    }

    // Defect caught: an entry a mount point shadows listed beside it, or one
    // skipped or listed twice on its account.
    #[test]
    fn a_listing_skips_the_shadowed_entries_and_no_other()
    {
        for (skip, expected) in [(0, Some(&b"x"[..])), (1, Some(b"y")), (2, None)]
        {
            let mut fs = Fake {
                replies: vec![
                    entry(b"ESP"),
                    entry(b"x"),
                    entry(b"DATA"),
                    entry(b"y"),
                    IpcMessage::new(fs_labels::END_OF_DIR),
                ],
                shadowed: &[b"ESP", b"DATA"],
                ..Fake::default()
            };
            let answer = readdir(&mut fs, &at_a(), skip).unwrap();
            let named = readdir_reply(answer.label, answer.data_bytes(), answer.caps());
            assert_eq!(named.map(|e| e.map(|e| e.name)), Ok(expected));
            assert_eq!(fs.open, 0);
        }
    }
}
