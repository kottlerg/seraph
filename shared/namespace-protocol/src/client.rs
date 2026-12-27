// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/namespace-protocol/src/client.rs

//! The client side of an `NS_LOOKUP` walk: the components each request
//! carries and where the walk continues after each reply.
//!
//! A client walks a path from a directory cap by sending the components it
//! has left, as many whole ones as one request carries
//! ([`crate::MAX_LOOKUP_PATH_LEN`]), and continuing from the cap the reply
//! returns with the components the reply did not consume
//! (`shared/namespace-protocol/README.md` § `NS_LOOKUP`). [`PathWalk`] holds
//! that state; the client makes the calls and owns the caps.

// Under `rustc-dep-of-std` the crate root is `no_core` and the usual
// prelude is not auto-imported into submodules. Mirrors the
// `shared/ipc/src/bootstrap.rs` shape; no-op on regular no_std builds.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use ipc::fs_labels::END_OF_DIR;

use crate::{MAX_LOOKUP_PATH_LEN, MAX_NAME_LEN, NodeKind, NodeStat, NsError};

/// A path being walked by `NS_LOOKUP` requests: the components not yet
/// consumed by a reply. Empty components (a leading, trailing or doubled
/// `/`) are skipped; the components themselves are not validated here, and a
/// server answers one that fails [`crate::validate_name`] with
/// `InvalidName`.
#[derive(Copy, Clone, Debug)]
pub struct PathWalk<'a>
{
    /// The unconsumed rest of the path, starting at a component.
    rest: &'a [u8],
}

/// One `NS_LOOKUP` request of a [`PathWalk`]: the leading components it has
/// left that fit one request, joined by single `/`.
#[derive(Clone, Debug)]
pub struct LookupRequest
{
    bytes: [u8; MAX_LOOKUP_PATH_LEN],
    len: usize,
    components: u64,
}

impl LookupRequest
{
    /// The request's path bytes, which its data words carry after the rights
    /// word.
    #[must_use]
    pub fn path(&self) -> &[u8]
    {
        // `len <= MAX_LOOKUP_PATH_LEN` by construction (`PathWalk::request`).
        self.bytes.get(..self.len).unwrap_or_default()
    }

    /// The request's label: `NS_LOOKUP` with the path length in bits 16..32.
    #[must_use]
    pub fn label(&self) -> u64
    {
        ipc::ns_labels::NS_LOOKUP | ((self.len as u64) << 16)
    }

    /// The number of components the request carries.
    #[must_use]
    pub fn components(&self) -> u64
    {
        self.components
    }
}

/// Why a reply cannot advance a [`PathWalk`].
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum StepError
{
    /// The reply's consumed count is zero or more than the request carried:
    /// a malformed reply.
    ConsumedOutOfRange,
    /// The reply reached an entry that is not a directory while components
    /// remain after it.
    NotADirectory,
}

/// The entry an `NS_LOOKUP` reply reached ([`PathWalk::take_reply`]).
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct Reached
{
    /// The reply's one cap, a badged SEND on the entry, which the client owns.
    pub cap: u64,
    /// The entry's kind.
    pub kind: NodeKind,
    /// The entry's size hint in bytes, the server's claim.
    pub size: u64,
}

/// What a success reply to an `NS_LOOKUP` carries, as [`decode_reply`] reads
/// it.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub(crate) struct LookupReply
{
    pub(crate) reached: Reached,
    /// The components consumed: 1 to the number the request carried.
    pub(crate) consumed: u64,
}

/// Decode the reply to an `NS_LOOKUP` of `carried` components: its label, its
/// data words and its caps (`shared/namespace-protocol/README.md`
/// § `NS_LOOKUP`).
///
/// # Errors
///
/// The server's error for a refusal ([`refusal`]); [`NsError::IoError`] for a
/// reply the protocol does not allow: a label no error has, a refusal that
/// carries a cap, or a success with other than its three words and one cap, an
/// unknown kind, or a consumed count outside 1 to `carried`.
pub(crate) fn decode_reply(
    label: u64,
    words: &[u64],
    caps: &[u64],
    carried: u64,
) -> Result<LookupReply, NsError>
{
    if label != 0
    {
        return Err(match caps
        {
            [] => refusal(label, only_word(words)),
            _ => NsError::IoError,
        });
    }
    let (&[kind, size, consumed], &[cap]) = (words, caps)
    else
    {
        return Err(NsError::IoError);
    };
    let kind = NodeKind::from_word(kind).ok_or(NsError::IoError)?;
    consumed_in_range(consumed, carried).map_err(|_| NsError::IoError)?;
    Ok(LookupReply {
        reached: Reached { cap, kind, size },
        consumed,
    })
}

/// The error of a reply of the nonzero `label` without a cap, whose one data
/// word is `word` (`None` for a reply of any other count): the server's own;
/// or, for a request its gate refused before any handler saw it
/// (docs/ipc-design.md § Refusal reply), [`NsError::PermissionDenied`] when the
/// badge lacks the right, as a server's own refusal for rights is, and
/// [`NsError::NotSupported`] for every other reason, since the gate refuses the
/// same request again each time; or [`NsError::IoError`] for a reply that is
/// neither.
fn refusal(label: u64, word: Option<u64>) -> NsError
{
    NsError::from_label(label)
        .or_else(|| gate_error(label, word?))
        .unwrap_or(NsError::IoError)
}

/// The data word of a reply that carries one, `None` for any other count.
const fn only_word(words: &[u64]) -> Option<u64>
{
    match words
    {
        &[word] => Some(word),
        _ => None,
    }
}

/// [`refusal`]'s error of the request gate's refusal `label` for the reason
/// `code`, `None` for another label or a code no reason has.
fn gate_error(label: u64, code: u64) -> Option<NsError>
{
    use ipc::gate::{REQUEST_REFUSED, Refusal};
    if label != REQUEST_REFUSED
    {
        return None;
    }
    Some(match Refusal::from_code(code)?
    {
        Refusal::MissingRight => NsError::PermissionDenied,
        Refusal::UnknownLabel | Refusal::WrongKind | Refusal::WordCount | Refusal::CapCount =>
        {
            NsError::NotSupported
        }
    })
}

/// Decode the server's whole reply to an `NS_FORWARD` with no path, which
/// asks for a cap of the addressed node at fewer rights: its label, its data
/// `words` and its `caps` (`shared/namespace-protocol/README.md`
/// § `NS_FORWARD`). The client owns the cap it gives.
///
/// # Errors
///
/// The error of a refusal, the request gate's as [`PathWalk::take_reply`]
/// states; [`NsError::IoError`] for a reply the protocol does not allow: a
/// success with other than three zero words and one cap, or an error with a cap
/// or a label no error has. The client then deletes every cap the reply
/// carries.
pub fn remint_reply(label: u64, words: &[u64], caps: &[u64]) -> Result<u64, NsError>
{
    match (label, words, caps)
    {
        (0, [0, 0, 0], &[cap]) => Ok(cap),
        (1.., _, []) => Err(refusal(label, only_word(words))),
        _ => Err(NsError::IoError),
    }
}

/// The entry an `NS_READDIR` reply names ([`readdir_reply`]).
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct DirEntry<'a>
{
    /// The entry's kind.
    pub kind: NodeKind,
    /// The entry's name, 1 to [`MAX_NAME_LEN`] bytes, the server's choice:
    /// a client that uses it as a path component checks it with
    /// [`validate_name`](crate::validate_name) first.
    pub name: &'a [u8],
}

/// Decode the server's whole reply to an `NS_READDIR`: its label, its data
/// words as the bytes `data` ([`ipc::IpcMessage::data_bytes`]) and its `caps`
/// (`shared/namespace-protocol/README.md` § `NS_READDIR`). `None` is the end
/// of the directory.
///
/// # Errors
///
/// The error of a refusal, the request gate's as [`PathWalk::take_reply`]
/// states with `READ` the right; [`NsError::IoError`] for a reply the protocol
/// does not allow: one with a cap, a label no error has, or an entry of unknown
/// kind, with a name of no byte or of more than [`MAX_NAME_LEN`], or with other
/// words than those its name's length asks. The client then
/// deletes every cap the reply carries.
pub fn readdir_reply<'a>(
    label: u64,
    data: &'a [u8],
    caps: &[u64],
) -> Result<Option<DirEntry<'a>>, NsError>
{
    if !caps.is_empty()
    {
        return Err(NsError::IoError);
    }
    if label == END_OF_DIR
    {
        return Ok(None);
    }
    if label != 0
    {
        let word = data.try_into().ok().map(u64::from_le_bytes);
        return Err(refusal(label, word));
    }
    let entry = data.split_first_chunk::<8>().and_then(|(kind, rest)| {
        let kind = NodeKind::from_word(u64::from_le_bytes(*kind))?;
        let (len, words) = rest.split_first_chunk::<8>()?;
        let len = usize::try_from(u64::from_le_bytes(*len)).ok()?;
        if len == 0 || len > MAX_NAME_LEN || words.len() != len.next_multiple_of(8)
        {
            return None;
        }
        let name = words.get(..len)?;
        Some(DirEntry { kind, name })
    });
    entry.map(Some).ok_or(NsError::IoError)
}

/// Decode the server's whole reply to an `NS_STAT`: its label, its data
/// `words` and its `caps` (`shared/namespace-protocol/README.md`
/// § `NS_STAT`).
///
/// # Errors
///
/// The error of a refusal, the request gate's as [`PathWalk::take_reply`]
/// states with `STAT` the right; [`NsError::IoError`] for a reply the protocol
/// does not allow: one with a cap, a label no error has, or a success with other
/// than its three words or of unknown kind. The client then deletes every cap
/// the reply carries.
pub fn stat_reply(label: u64, words: &[u64], caps: &[u64]) -> Result<NodeStat, NsError>
{
    if !caps.is_empty()
    {
        return Err(NsError::IoError);
    }
    if label != 0
    {
        return Err(refusal(label, only_word(words)));
    }
    let &[size, mtime_us, kind] = words
    else
    {
        return Err(NsError::IoError);
    };
    let kind = NodeKind::from_word(kind).ok_or(NsError::IoError)?;
    Ok(NodeStat {
        size,
        mtime_us,
        kind,
    })
}

impl<'a> PathWalk<'a>
{
    /// A walk of the `/`-separated components of `path`.
    #[must_use]
    pub fn new(path: &'a [u8]) -> Self
    {
        Self {
            rest: skip_separators(path),
        }
    }

    /// Whether every component has been consumed (or the path held none).
    #[must_use]
    pub fn is_finished(&self) -> bool
    {
        self.rest.is_empty()
    }

    /// The components not yet consumed, in order.
    pub fn components(&self) -> impl Iterator<Item = &'a [u8]> + use<'a>
    {
        self.rest.split(|&b| b == b'/').filter(|c| !c.is_empty())
    }

    /// The `index`-th unconsumed component, which an error reply to the next
    /// request names by that index; `None` past the last.
    #[must_use]
    pub fn component(&self, index: u64) -> Option<&'a [u8]>
    {
        self.components().nth(usize::try_from(index).ok()?)
    }

    /// The next request: as many whole unconsumed components as fit
    /// [`MAX_LOOKUP_PATH_LEN`] bytes joined by `/`. `None` when the walk is
    /// finished, or when its next component alone is longer than a request
    /// carries (longer than any valid name).
    #[must_use]
    pub fn request(&self) -> Option<LookupRequest>
    {
        let mut request = LookupRequest {
            bytes: [0u8; MAX_LOOKUP_PATH_LEN],
            len: 0,
            components: 0,
        };
        for name in self.components()
        {
            let start = if request.components == 0
            {
                0
            }
            else
            {
                // Within the buffer: `len < MAX_LOOKUP_PATH_LEN` was checked
                // when the previous component was added.
                let sep = request.bytes.get_mut(request.len)?;
                *sep = b'/';
                request.len.checked_add(1)?
            };
            let Some(dst) = start
                .checked_add(name.len())
                .and_then(|end| request.bytes.get_mut(start..end))
            else
            {
                break;
            };
            dst.copy_from_slice(name);
            request.len = start.saturating_add(name.len());
            // At most `MAX_LOOKUP_PATH_LEN` components fit.
            request.components = request.components.saturating_add(1);
            if request.len >= MAX_LOOKUP_PATH_LEN
            {
                break;
            }
        }
        (request.components != 0).then_some(request)
    }

    /// Advance past the `consumed` components of the reply to `request`,
    /// which reached an entry of `kind` (the reply's `data[0]`).
    ///
    /// # Errors
    ///
    /// [`StepError::ConsumedOutOfRange`], leaving the walk unchanged, when
    /// `consumed` is zero or more than `request` carried;
    /// [`StepError::NotADirectory`] when components remain and `kind` is not
    /// a directory.
    pub fn advance(
        &mut self,
        request: &LookupRequest,
        consumed: u64,
        kind: u64,
    ) -> Result<(), StepError>
    {
        consumed_in_range(consumed, request.components)?;
        for _ in 0..consumed
        {
            let after = self
                .rest
                .iter()
                .position(|&b| b == b'/')
                .and_then(|end| self.rest.get(end..))
                .unwrap_or_default();
            self.rest = skip_separators(after);
        }
        self.may_stop_at(kind)
    }

    /// Decode the server's whole reply to `request`, its label, its data
    /// `words` and its `caps`, and advance past the components it consumed.
    ///
    /// On success the client owns [`Reached::cap`], the reply's only cap. On
    /// an error the walk is over and the client deletes every cap the reply
    /// carries.
    ///
    /// # Errors
    ///
    /// The server's error for a refusal, or, when its request gate refused the
    /// request, [`NsError::PermissionDenied`] for a cap without `LOOKUP` and
    /// [`NsError::NotSupported`] for any other reason;
    /// [`NsError::NotADirectory`] when the reply reached an entry that is not a
    /// directory with components left; [`NsError::IoError`] for a reply the
    /// protocol does not allow.
    pub fn take_reply(
        &mut self,
        request: &LookupRequest,
        label: u64,
        words: &[u64],
        caps: &[u64],
    ) -> Result<Reached, NsError>
    {
        let LookupReply { reached, consumed } =
            decode_reply(label, words, caps, request.components)?;
        self.advance(request, consumed, reached.kind as u64)
            .map_err(|error| match error
            {
                StepError::ConsumedOutOfRange => NsError::IoError,
                StepError::NotADirectory => NsError::NotADirectory,
            })?;
        Ok(reached)
    }

    /// Whether the walk, as it stands after a reply, may have reached an entry
    /// of `kind` (the reply's `data[0]`): an entry that is not a directory
    /// only when no component remains.
    ///
    /// # Errors
    ///
    /// [`StepError::NotADirectory`] when components remain and `kind` is not
    /// a directory.
    pub(crate) fn may_stop_at(&self, kind: u64) -> Result<(), StepError>
    {
        if !self.is_finished() && kind != NodeKind::Dir as u64
        {
            return Err(StepError::NotADirectory);
        }
        Ok(())
    }
}

/// Whether a reply's `consumed` count is one a request of `carried`
/// components allows: 1 to `carried`.
///
/// # Errors
///
/// [`StepError::ConsumedOutOfRange`] for zero or a count past `carried`.
pub(crate) fn consumed_in_range(consumed: u64, carried: u64) -> Result<(), StepError>
{
    if consumed == 0 || consumed > carried
    {
        return Err(StepError::ConsumedOutOfRange);
    }
    Ok(())
}

/// `path` without its leading separators.
fn skip_separators(path: &[u8]) -> &[u8]
{
    let start = path.iter().position(|&b| b != b'/').unwrap_or(path.len());
    path.get(start..).unwrap_or_default()
}

#[cfg(test)]
mod tests
{
    use super::*;

    #[test]
    fn a_request_carries_every_component_that_fits_joined_by_one_separator()
    {
        let walk = PathWalk::new(b"//a//bc/d/");
        let request = walk.request().unwrap();
        assert_eq!(request.path(), b"a/bc/d");
        assert_eq!(request.components(), 3);
        assert_eq!(request.label(), ipc::ns_labels::NS_LOOKUP | (6 << 16));
    }

    #[test]
    fn a_path_longer_than_one_request_splits_at_a_component_boundary()
    {
        // Three 200-byte components: two (401 bytes) fit 504, the third
        // goes in the next request.
        let mut path = [b'x'; 3 * 201];
        path[200] = b'/';
        path[401] = b'/';
        path[602] = b'y';
        let mut walk = PathWalk::new(&path[..602]);
        let first = walk.request().unwrap();
        assert_eq!(first.components(), 2);
        assert_eq!(first.path().len(), 401);
        walk.advance(&first, 2, NodeKind::Dir as u64).unwrap();
        let second = walk.request().unwrap();
        assert_eq!(second.components(), 1);
        assert_eq!(second.path(), &[b'x'; 200][..]);
        walk.advance(&second, 1, NodeKind::File as u64).unwrap();
        assert!(walk.is_finished());
    }

    #[test]
    fn a_component_that_fills_a_request_exactly_is_sent_alone()
    {
        let mut path = [b'n'; MAX_LOOKUP_PATH_LEN + 2];
        path[MAX_LOOKUP_PATH_LEN] = b'/';
        let walk = PathWalk::new(&path);
        let request = walk.request().unwrap();
        assert_eq!(request.components(), 1);
        assert_eq!(request.path().len(), MAX_LOOKUP_PATH_LEN);
    }

    #[test]
    fn no_request_is_made_for_an_empty_path_or_an_oversized_component()
    {
        assert!(PathWalk::new(b"///").request().is_none());
        assert!(PathWalk::new(b"///").is_finished());
        let long = [b'n'; MAX_LOOKUP_PATH_LEN + 1];
        assert!(PathWalk::new(&long).request().is_none());
    }

    /// An `NS_READDIR` success's data bytes: `kind`, `len`, and `name` padded
    /// to whole words, in a buffer longer than any the tests use.
    fn listed(kind: u64, len: u64, name: &[u8]) -> ([u8; 280], usize)
    {
        let mut data = [0u8; 280];
        data[..8].copy_from_slice(&kind.to_le_bytes());
        data[8..16].copy_from_slice(&len.to_le_bytes());
        data[16..16 + name.len()].copy_from_slice(name);
        (data, 16 + name.len().next_multiple_of(8))
    }

    // Defect caught: a name read past the words the reply carries, or past the
    // longest a client's buffer holds, or a cap a refused reply carries unseen.
    #[test]
    fn a_listing_reply_is_taken_only_with_the_words_its_name_fills()
    {
        let (data, end) = listed(1, 8, b"programs");
        let entry = DirEntry {
            kind: NodeKind::Dir,
            name: b"programs",
        };
        assert_eq!(readdir_reply(0, &data[..end], &[]), Ok(Some(entry)));
        assert_eq!(readdir_reply(END_OF_DIR, &[], &[]), Ok(None));
        for (refused, end, caps) in [
            (data, end, &[7u64][..]),
            (data, end + 8, &[]),
            (data, end - 8, &[]),
            (data, 8, &[]),
            (listed(4, 8, b"programs").0, end, &[]),
            (listed(0, 0, b"").0, 16, &[]),
            (listed(0, 9, b"programs").0, end, &[]),
            (listed(0, u64::MAX, b"programs").0, end, &[]),
            (listed(0, 256, &[b'n'; 256]).0, 272, &[]),
        ]
        {
            assert_eq!(
                readdir_reply(0, &refused[..end], caps),
                Err(NsError::IoError)
            );
        }
        let (longest, end) = listed(0, 255, &[b'n'; 255]);
        let taken = readdir_reply(0, &longest[..end], &[]);
        assert_eq!(taken.map(|e| e.map(|e| e.name.len())), Ok(Some(255)));
        assert_eq!(readdir_reply(END_OF_DIR, &[], &[7]), Err(NsError::IoError));
        let refusal = NsError::PermissionDenied;
        assert_eq!(readdir_reply(refusal.as_label(), &[], &[]), Err(refusal));
    }

    // Defect caught: a lasting refusal of the server's gate read as a failure
    // the client may retry (`IoError`), or a reply in a shape no gate sends
    // read as its refusal.
    #[test]
    fn a_gate_refusal_ends_the_walk_with_a_lasting_error()
    {
        use ipc::IpcMessage;
        use ipc::gate::{REQUEST_REFUSED, Refusal, gate};

        use crate::badge::{NodeId, pack};
        use crate::rights::{NamespaceRights, READ};

        let take = |label, words: &[u64], caps: &[u64]| {
            let mut walk = PathWalk::new(b"a/b");
            let request = walk.request().unwrap();
            walk.take_reply(&request, label, words, caps)
        };
        let request = PathWalk::new(b"a/b").request().unwrap();
        let mut sent = IpcMessage::builder(request.label())
            .word(0, 0xFFFF)
            .bytes(1, request.path())
            .build();
        sent.badge = pack(
            NodeId::from_raw_truncated(1),
            NamespaceRights::from_raw(READ),
        );
        let reply = gate(&crate::driver::TABLE, &sent).unwrap_err().reply();
        assert_eq!(
            take(reply.label, reply.words(), reply.caps()),
            Err(NsError::PermissionDenied),
            "a cap without LOOKUP"
        );
        let (label, words, caps) = (reply.label, reply.words(), reply.caps());
        let denied = NsError::PermissionDenied;
        assert_eq!(readdir_reply(label, reply.data_bytes(), caps), Err(denied));
        assert_eq!(stat_reply(label, words, caps), Err(denied));
        assert_eq!(remint_reply(label, words, caps), Err(denied));
        for refusal in [
            Refusal::UnknownLabel,
            Refusal::WrongKind,
            Refusal::WordCount,
            Refusal::CapCount,
        ]
        {
            assert_eq!(
                take(REQUEST_REFUSED, &[refusal.code()], &[]),
                Err(NsError::NotSupported),
                "{refusal:?}"
            );
        }
        for (words, caps) in [
            (&[][..], &[][..]),
            (&[3, 0], &[]),
            (&[0], &[]),
            (&[6], &[]),
            (&[3], &[7]),
        ]
        {
            assert_eq!(take(REQUEST_REFUSED, words, caps), Err(NsError::IoError));
            assert_eq!(
                stat_reply(REQUEST_REFUSED, words, caps),
                Err(NsError::IoError)
            );
            assert_eq!(
                remint_reply(REQUEST_REFUSED, words, caps),
                Err(NsError::IoError)
            );
        }
    }

    // Defect caught: a kind no entry has read as a file, or a reply with a
    // word or a cap too many taken.
    #[test]
    fn a_stat_or_remint_reply_is_taken_only_whole()
    {
        let stat = NodeStat {
            size: 4096,
            mtime_us: 5,
            kind: NodeKind::File,
        };
        assert_eq!(stat_reply(0, &[4096, 5, 0], &[]), Ok(stat));
        assert_eq!(stat_reply(0, &[4096, 5, 4], &[]), Err(NsError::IoError));
        assert_eq!(stat_reply(0, &[4096, 5], &[]), Err(NsError::IoError));
        assert_eq!(stat_reply(0, &[4096, 5, 0], &[7]), Err(NsError::IoError));
        assert_eq!(remint_reply(0, &[0, 0, 0], &[7]), Ok(7));
        assert_eq!(remint_reply(0, &[0, 0, 0], &[7, 8]), Err(NsError::IoError));
        assert_eq!(remint_reply(0, &[0, 0, 0], &[]), Err(NsError::IoError));
        assert_eq!(remint_reply(0, &[1, 0, 0], &[7]), Err(NsError::IoError));
        let refusal = NsError::PermissionDenied;
        assert_eq!(remint_reply(refusal.as_label(), &[0], &[]), Err(refusal));
    }

    #[test]
    fn a_partial_reply_continues_with_the_unconsumed_components()
    {
        let mut walk = PathWalk::new(b"a/b/c");
        let request = walk.request().unwrap();
        walk.advance(&request, 1, NodeKind::Dir as u64).unwrap();
        assert_eq!(walk.request().unwrap().path(), b"b/c");
        assert_eq!(walk.component(1), Some(&b"c"[..]));
        assert_eq!(walk.component(2), None);
    }

    #[test]
    fn a_consumed_count_outside_the_request_is_refused_and_changes_nothing()
    {
        let mut walk = PathWalk::new(b"a/b");
        let request = walk.request().unwrap();
        for consumed in [0, 3]
        {
            assert_eq!(
                walk.advance(&request, consumed, NodeKind::Dir as u64),
                Err(StepError::ConsumedOutOfRange)
            );
        }
        assert_eq!(walk.request().unwrap().path(), b"a/b");
    }

    #[test]
    fn a_file_with_components_after_it_is_not_a_directory()
    {
        let mut walk = PathWalk::new(b"a/b");
        let request = walk.request().unwrap();
        assert_eq!(
            walk.advance(&request, 1, NodeKind::File as u64),
            Err(StepError::NotADirectory)
        );
        let mut walk = PathWalk::new(b"a/b");
        walk.advance(&request, 2, NodeKind::File as u64).unwrap();
        assert!(walk.is_finished());
    }

    // Defect caught: a reply taken with a cap the client neither uses nor
    // deletes, or acted on before its words and caps were judged.
    #[test]
    fn a_reply_is_taken_only_with_its_three_words_and_one_cap()
    {
        let path = PathWalk::new(b"a/b");
        let request = path.request().unwrap();
        let take = |label, words: &[u64], caps: &[u64]| {
            let mut walk = path;
            walk.take_reply(&request, label, words, caps)
        };
        let file = NodeKind::File as u64;
        assert_eq!(
            take(0, &[file, 9, 2], &[5]),
            Ok(Reached {
                cap: 5,
                kind: NodeKind::File,
                size: 9
            })
        );
        for (words, caps) in [
            (&[file, 9, 2][..], &[][..]),
            (&[file, 9, 2], &[5, 6]),
            (&[file, 9], &[5]),
            (&[file, 9, 2, 0], &[5]),
            (&[4, 9, 2], &[5]),
            (&[file, 9, 0], &[5]),
            (&[file, 9, 3], &[5]),
        ]
        {
            assert_eq!(take(0, words, caps), Err(NsError::IoError));
        }
        assert_eq!(
            take(0, &[file, 9, 1], &[5]),
            Err(NsError::NotADirectory),
            "a file with a component after it"
        );
    }

    // Defect caught: a refusal's cap left for no one, or a label no error has
    // passed on as one.
    #[test]
    fn a_refusal_is_the_server_s_error_and_carries_no_cap()
    {
        let path = PathWalk::new(b"a");
        let request = path.request().unwrap();
        let not_found = NsError::NotFound.as_label();
        for (label, caps, error) in [
            (not_found, &[][..], NsError::NotFound),
            (not_found, &[5], NsError::IoError),
            (u64::MAX, &[], NsError::IoError),
        ]
        {
            let mut walk = path;
            assert_eq!(walk.take_reply(&request, label, &[0], caps), Err(error));
        }
    }
}

/// Proofs of the client's checks of a server's `NS_LOOKUP`, `NS_READDIR` and
/// `NS_STAT` replies and of its reply to an `NS_FORWARD` with no path (docs/testing.md § Bounded verification, Parser proofs).
///
/// An `NS_READDIR` reply is proved whole for names of up to 16 bytes; the fuzz
/// target and the replay check the longer ones, which differ in the length of
/// one slice alone. The other two replies are proved whole.
///
/// An `NS_LOOKUP` reply's words, the consumed count and the kind, are a server's and
/// may be hostile; the path is the client's own. `decode_reply` judges the
/// whole reply, its label, words and caps, before [`PathWalk::take_reply`]
/// moves the walk; the reply proof covers it. [`PathWalk::advance`] checks
/// the count with `consumed_in_range` before it moves, skips that many
/// components of the client's path, and checks the kind with
/// `PathWalk::may_stop_at`. The count proof proves the count check on every
/// count and every request's component count, and the kind proof the kind
/// check on every kind, with components left and with none. What lies outside
/// the proofs is the skip, `PathWalk::request` and the walk's reading of the
/// path, which read the client's own path and no server's word; the fuzz
/// target `namespace-protocol` and the replay of the checked-in inputs check
/// them, and the whole walk against the replies, on paths of every length.
#[cfg(kani)]
mod proofs
{
    use crate::property;

    /// Every reply of up to 4 data words and 4 caps is decoded or refused as
    /// the protocol says, for every label and component count: a success
    /// carries 3 words, so 4 hold every one and one word past it, and 4 is the
    /// most caps a message carries. No loop.
    #[kani::proof]
    fn every_reply_is_judged_whole()
    {
        let (words, caps): ([u64; 4], [u64; 4]) = (kani::any(), kani::any());
        let (word_count, cap_count): (usize, usize) = (kani::any(), kani::any());
        kani::assume(word_count <= words.len() && cap_count <= caps.len());
        property::lookup_reply_holds(
            kani::any(),
            &words[..word_count],
            &caps[..cap_count],
            kani::any(),
        );
    }

    /// Every `NS_READDIR` reply of up to 40 data bytes, so of a name of up to
    /// 24 bytes, or a shorter one and the words past it, and up to 4 caps is
    /// decoded or refused as the protocol says, for every label. The longest
    /// loop compares the two readings of the name a byte at a time, so an
    /// unwind bound of 25 covers it.
    #[kani::proof]
    #[kani::unwind(25)]
    fn every_readdir_reply_is_judged_whole()
    {
        let (data, caps): ([u8; 40], [u64; 4]) = (kani::any(), kani::any());
        let (len, cap_count): (usize, usize) = (kani::any(), kani::any());
        kani::assume(len <= data.len() && cap_count <= caps.len());
        property::readdir_reply_holds(kani::any(), &data[..len], &caps[..cap_count]);
    }

    /// Every `NS_STAT` reply of up to 4 data words and 4 caps is decoded or
    /// refused as the protocol says, for every label: a success carries 3
    /// words, so 4 hold every one and one word past it. No loop.
    #[kani::proof]
    fn every_stat_reply_is_judged_whole()
    {
        let (words, caps): ([u64; 4], [u64; 4]) = (kani::any(), kani::any());
        let (word_count, cap_count): (usize, usize) = (kani::any(), kani::any());
        kani::assume(word_count <= words.len() && cap_count <= caps.len());
        property::stat_reply_holds(kani::any(), &words[..word_count], &caps[..cap_count]);
    }

    /// Every reply of up to 4 data words and 4 caps to an `NS_FORWARD` with no
    /// path is decoded or refused as the protocol says, for every label: a
    /// success carries 3 words, so 4 hold every one and one word past it. The
    /// one loop walks those words, so an unwind bound of 5 covers it.
    #[kani::proof]
    #[kani::unwind(5)]
    fn every_remint_reply_is_judged_whole()
    {
        let (words, caps): ([u64; 4], [u64; 4]) = (kani::any(), kani::any());
        let (word_count, cap_count): (usize, usize) = (kani::any(), kani::any());
        kani::assume(word_count <= words.len() && cap_count <= caps.len());
        property::remint_reply_holds(kani::any(), &words[..word_count], &caps[..cap_count]);
    }

    /// Every reply's count is taken exactly when it is 1 to the request's
    /// component count, for every count and component count. No loop.
    #[kani::proof]
    fn every_reply_count_is_checked_against_its_request()
    {
        property::consumed_holds(kani::any(), kani::any());
    }

    /// Every reply's kind is checked against whether components remain: the
    /// walks of the paths of up to two bytes, `a` and `/` among them, hold
    /// a component and none. The longest loops are the walks of the two
    /// bytes, so an unwind bound of 4 covers them.
    #[kani::proof]
    #[kani::unwind(4)]
    fn every_reply_kind_is_checked_against_the_rest_of_the_walk()
    {
        let path: [u8; 2] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= path.len());
        property::stop_holds(&crate::client::PathWalk::new(&path[..len]), kani::any());
    }
}
