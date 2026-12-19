// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/objsig/src/enrol.rs

//! The trust store enrolled in firmware storage, the change request that
//! alters it, the key files that hold its roots' keys, and the effective
//! store the two give with the store built into the bootloader
//! ([docs/signing.md](../../../docs/signing.md) § Trust Store).
//!
//! The bootloader keeps an [`EnrolledStore`] in a UEFI variable and changes it
//! only by applying a [`TrustRequest`] read from the ESP ([`apply`]), whose
//! changes [`authorize`] judges against the effective lock and what authorized
//! them. It verifies the boot with, and hands procmgr, the built-in store
//! merged with the enrolled one ([`merge`]): the anchors united, the revoked
//! key ids united, the built-in store's floor, and the effective lock. A
//! revoked key id beats an anchor from either store, since the verifier
//! refuses a record whose anchor or signing key is revoked.
//!
//! The enrolled store's version 2 holds the lock and root pins, the SHA-512
//! of each root's composite public key, and no keys: each key is a key file
//! on the ESP, used only when its SHA-512 is the pin ([`key_file_matches`]).
//! Its version 1, which held each root's key, is still read, so a machine
//! migrates ([`migrate`]), and is still written on a machine with no entropy
//! for a [`Lock::machine_id`]. A request's version 2 carries the requested
//! lock and keys for key files; its version 1, anchors and key ids alone, is
//! still read.
//!
//! Every format is a header, then the anchors or pinned anchors sorted
//! strictly ascending by key id, then the revoked key ids sorted the same
//! way, with no anchor's key id among the revoked ones; a request's version 2
//! ends in its keys, sorted by key id too.

use core::cmp::Ordering;

use crate::composite::PUBLIC_KEY_LEN;
use crate::store::{
    ANCHOR_LEN, Anchor, AnchorSpec, BuiltinLock, Enrolment, LABEL_LEN, TrustStore, anchor_checks,
    anchor_parts, anchors_are_valid, ascending, decoded, in_order, label_is_valid,
    one_machine_local, put_anchor, put_fields, raw_key_id,
};
use crate::wire::{Reader, Writer, concat};
use crate::{EncodeError, KEY_ID_LEN, KeyId, PublicKey, StoreError, Usage, key_id};

/// The magic an enrolled store begins with.
pub const STORE_MAGIC: [u8; 8] = *b"SRPHENRL";

/// The magic a change request begins with.
pub const REQUEST_MAGIC: [u8; 8] = *b"SRPHTREQ";

/// The version of both formats that the bootloader writes.
pub const VERSION: u16 = 2;

/// The version of both formats before the lock and key files: an enrolled
/// store of it holds each root's key, and a request of it no lock and no
/// carried keys.
pub const VERSION_1: u16 = 1;

/// The length of a version-1 header of either format: magic, version, anchor
/// count and revoked count.
pub const HEADER_LEN: usize = 14;

/// The length of a pin: the SHA-512 of a root's composite public key, whose
/// first [`KEY_ID_LEN`] bytes are its key id.
pub const PIN_LEN: usize = 64;

/// A root pin ([`PIN_LEN`] bytes).
pub type Pin = [u8; PIN_LEN];

/// The length of a machine id.
pub const MACHINE_ID_LEN: usize = 16;

/// A machine id, drawn from the firmware's entropy when the enrolled store's
/// version 2 is first written.
pub type MachineId = [u8; MACHINE_ID_LEN];

/// The length of the lock: the built-in lock's three fields, `lock_root`,
/// `machine_id` and `generation`.
pub const LOCK_LEN: usize = BuiltinLock::LEN + PIN_LEN + MACHINE_ID_LEN + 8;

/// The length of a pinned anchor: its pin, then an anchor's usage, flags and
/// label.
pub const PINNED_LEN: usize = PIN_LEN + 4 + 4 + LABEL_LEN;

/// The length of the enrolled store's version-2 header: the version-1
/// header and the lock.
pub const STORE_HEADER_LEN: usize = HEADER_LEN + LOCK_LEN;

/// The length of a request's version-2 header: magic, version, the anchor,
/// revoked and key counts, `lock_present` and the lock.
pub const REQUEST_HEADER_LEN: usize = 8 + 2 + 2 + 2 + 2 + 1 + LOCK_LEN;

/// The length of a key file: a root's composite public key, with no trailer.
pub const KEY_FILE_LEN: usize = PUBLIC_KEY_LEN;

/// The most anchors an enrolled store of version 2 holds, and a request of
/// version 2 adds.
pub const MAX_ANCHORS: usize = 16;

/// The most revoked key ids an enrolled store of version 2 holds, and a
/// request of version 2 revokes.
pub const MAX_REVOKED: usize = 396;

/// The most keys a request of version 2 carries: one for each pinned root
/// and one for `lock_root`.
pub const MAX_KEYS: usize = MAX_ANCHORS + 1;

/// The most anchors an enrolled store of version 1 holds.
pub const V1_MAX_ANCHORS: usize = 3;

/// The most revoked key ids an enrolled store of version 1 holds.
pub const V1_MAX_REVOKED: usize = 120;

/// The longest enrolled store of version 2, 8,105 bytes: under the 8,110
/// bytes of data that the smallest firmware variable limit met so far (8,132
/// bytes of name and data, the riscv64 EDK2's) leaves beside the variable's
/// 22-byte name (docs/signing.md § Trust Store, Bound).
pub const MAX_STORE_LEN: usize =
    STORE_HEADER_LEN + MAX_ANCHORS * PINNED_LEN + MAX_REVOKED * KEY_ID_LEN;

/// The longest enrolled store of version 1, 8,006 bytes.
pub const V1_MAX_STORE_LEN: usize =
    HEADER_LEN + V1_MAX_ANCHORS * ANCHOR_LEN + V1_MAX_REVOKED * KEY_ID_LEN;

/// The longest body of a well-formed request of version 2, at every bound:
/// 72,556 bytes.
pub const MAX_REQUEST_BODY_LEN: usize = REQUEST_HEADER_LEN
    + MAX_ANCHORS * ANCHOR_LEN
    + MAX_REVOKED * KEY_ID_LEN
    + MAX_KEYS * PUBLIC_KEY_LEN;

/// The name a change request is signed under, in the enrolment role: a
/// slot name, as the kernel's and init's are.
pub const REQUEST_NAME: &[u8] = b"trust-request";

/// The pin of `key`: its SHA-512.
#[must_use]
pub fn pin(key: &PublicKey) -> Pin
{
    crypto::sha512(key)
}

/// The key id a pin names: its first [`KEY_ID_LEN`] bytes.
#[must_use]
pub fn pin_key_id(pin: &Pin) -> KeyId
{
    concat(&[pin.as_slice()])
}

/// Whether `bytes`, a key file's contents, are the key `pin` pins: exactly
/// [`KEY_FILE_LEN`] bytes whose SHA-512 is `pin`.
#[must_use]
pub fn key_file_matches(pin: &Pin, bytes: &[u8]) -> bool
{
    bytes.len() == KEY_FILE_LEN && crypto::sha512(bytes) == *pin
}

/// The key a key file holds when it matches `pin` ([`key_file_matches`]).
#[must_use]
pub fn key_file_key<'a>(pin: &Pin, bytes: &'a [u8]) -> Option<&'a PublicKey>
{
    let key: &PublicKey = bytes.try_into().ok()?;
    key_file_matches(pin, key).then_some(key)
}

/// What [`machine_id`] hashes ahead of the draw, so that the id is no part
/// of a draw that also seeds anything else.
const MACHINE_ID_DOMAIN: &[u8] = b"seraph enrolled store machine_id";

/// The `machine_id` an entropy draw gives: the first [`MACHINE_ID_LEN`]
/// bytes of the SHA-512 of [`MACHINE_ID_DOMAIN`] followed by `draw`.
#[must_use]
pub fn machine_id(draw: &[u8]) -> MachineId
{
    let mut hash = crypto::Sha512::new();
    hash.update(MACHINE_ID_DOMAIN);
    hash.update(draw);
    concat(&[hash.finalize().as_slice()])
}

/// The enrolled store's lock (docs/signing.md § Trust Store, Version 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lock
{
    /// The three fields a built-in lock holds too.
    pub level: BuiltinLock,
    /// The pin of the root that may loosen the lock, when there is one.
    pub lock_root: Option<Pin>,
    /// The machine the variable is for.
    pub machine_id: MachineId,
    /// Raised by each loosening, so no loosening request replays.
    pub generation: u64,
}

impl Lock
{
    /// The lock of a store that has none, and of a request's absent lock
    /// field: every field zero.
    pub const NONE: Self = Self {
        level: BuiltinLock::NONE,
        lock_root: None,
        machine_id: [0; MACHINE_ID_LEN],
        generation: 0,
    };

    /// The lock [`LOCK_LEN`] bytes give: the built-in lock's fields in their
    /// ranges, `lock_root` of 64 zero bytes read as none.
    #[must_use]
    pub fn decode(bytes: &[u8; LOCK_LEN]) -> Option<Self>
    {
        let mut reader = Reader::new(bytes);
        let level = BuiltinLock::decode(reader.array::<3>()?)?;
        let root = reader.array::<PIN_LEN>()?;
        let machine_id = reader.array::<MACHINE_ID_LEN>()?;
        let generation = reader.u64()?;
        Some(Self {
            level,
            lock_root: (root != [0; PIN_LEN]).then_some(root),
            machine_id,
            generation,
        })
    }

    /// The [`LOCK_LEN`] bytes of the lock.
    #[must_use]
    pub fn encode(&self) -> [u8; LOCK_LEN]
    {
        let root = self.lock_root.unwrap_or([0; PIN_LEN]);
        concat(&[
            &self.level.encode(),
            &root,
            &self.machine_id,
            &self.generation.to_le_bytes(),
        ])
    }

    /// The effective lock of a boot: the stricter of the built-in lock and
    /// the variable's, the built-in lock alone where the variable holds none
    /// (docs/signing.md § Trust Store, The effective lock).
    #[must_use]
    pub fn effective(builtin: BuiltinLock, variable: Option<&Self>) -> BuiltinLock
    {
        variable.map_or(builtin, |lock| builtin.stricter(lock.level))
    }
}

/// Why an enrolled store or a change request does not parse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnrolError
{
    /// The blob is shorter than its header, or not exactly as long as its
    /// header and lists.
    Length,
    /// The magic is not the format's.
    Magic,
    /// The version is not 1 or 2.
    Version,
    /// The lock, or a request's `lock_present`, has a byte out of its
    /// range, or a request's absent lock field is not all zero.
    Lock,
    /// An anchor breaks a rule of the trust store's anchor
    /// (`AnchorUsage`, `AnchorFlags`, `MachineLocalUsage`, `Label`, or
    /// `MachineLocal` for a second anchor marked `MACHINE_LOCAL`).
    Anchor(StoreError),
    /// The anchors are not sorted strictly ascending by key id.
    AnchorOrder,
    /// The revoked key ids are not sorted strictly ascending.
    RevokedOrder,
    /// An anchor's key id is also a revoked key id.
    RevokedAnchor,
    /// A request's keys are not sorted strictly ascending by key id.
    KeyOrder,
    /// A blob holds more anchors, revoked key ids or keys than its version's
    /// bound.
    Bound,
}

/// The lists of a parsed blob: its anchors (each 2,024 bytes in version 1
/// and in a request), its pinned anchors (in an enrolled store of version 2),
/// its revoked key ids, and a request's keys.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Lists<'a>
{
    pub(crate) anchors: &'a [[u8; ANCHOR_LEN]],
    pub(crate) pinned: &'a [[u8; PINNED_LEN]],
    pub(crate) revoked: &'a [KeyId],
    pub(crate) keys: &'a [PublicKey],
}

impl Lists<'_>
{
    /// Lists holding nothing.
    const EMPTY: Lists<'static> = Lists {
        anchors: &[],
        pinned: &[],
        revoked: &[],
        keys: &[],
    };

    pub(crate) fn is_revoked(&self, id: &KeyId) -> bool
    {
        self.revoked.binary_search(id).is_ok()
    }
}

/// A blob's header, as read: its version, its lock (the enrolled store's, or
/// a request's present lock field), and its lists, cut where the counts give
/// them and not yet checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Layout<'a>
{
    pub(crate) version: u16,
    pub(crate) lock: Option<Lock>,
    pub(crate) lists: Lists<'a>,
}

/// The version of a blob begun by `magic`.
///
/// # Errors
///
/// `Length` when it is shorter than a magic and a version, then `Magic`.
pub(crate) fn version_of(bytes: &[u8], magic: [u8; 8]) -> Result<u16, EnrolError>
{
    let mut reader = Reader::new(bytes);
    let found = reader.array::<8>().ok_or(EnrolError::Length)?;
    let version = reader.u16().ok_or(EnrolError::Length)?;
    if found != magic
    {
        return Err(EnrolError::Magic);
    }
    Ok(version)
}

/// Cut `count` items of `N` bytes each from `reader`.
fn items<'a, const N: usize>(reader: &mut Reader<'a>, count: u16) -> Option<&'a [[u8; N]]>
{
    let len = usize::from(count).checked_mul(N)?;
    let (items, _) = reader.take(len)?.as_chunks::<N>();
    Some(items)
}

/// Read the header of a blob begun by `magic` and cut it into its lists:
/// version 1 of either format, version 2 of the enrolled store (`magic`
/// [`STORE_MAGIC`]) or of a request (any other `magic`).
///
/// # Errors
///
/// `Length`, `Magic` or `Version`; then `Length` for a header short of its
/// version's, `Lock`, and `Length` for lists other than the counts give.
pub(crate) fn layout(bytes: &[u8], magic: [u8; 8]) -> Result<Layout<'_>, EnrolError>
{
    let version = version_of(bytes, magic)?;
    let pinned_store = match version
    {
        VERSION_1 => false,
        VERSION => magic == STORE_MAGIC,
        _ => return Err(EnrolError::Version),
    };
    let mut reader = Reader::new(bytes);
    let _ = reader.take(10);
    let anchor_count = reader.u16().ok_or(EnrolError::Length)?;
    let revoked_count = reader.u16().ok_or(EnrolError::Length)?;
    let (key_count, lock) = if version == VERSION_1
    {
        (0, None)
    }
    else if pinned_store
    {
        let lock = reader.array_ref::<LOCK_LEN>().ok_or(EnrolError::Length)?;
        (0, Some(Lock::decode(lock).ok_or(EnrolError::Lock)?))
    }
    else
    {
        let keys = reader.u16().ok_or(EnrolError::Length)?;
        let present = reader.u8().ok_or(EnrolError::Length)?;
        let field = reader.array_ref::<LOCK_LEN>().ok_or(EnrolError::Length)?;
        let lock = match present
        {
            0 if *field == [0; LOCK_LEN] => None,
            1 => Some(Lock::decode(field).ok_or(EnrolError::Lock)?),
            _ => return Err(EnrolError::Lock),
        };
        (keys, lock)
    };
    let (anchors, pinned) = if pinned_store
    {
        let pinned = items::<PINNED_LEN>(&mut reader, anchor_count).ok_or(EnrolError::Length)?;
        (&[][..], pinned)
    }
    else
    {
        let anchors = items::<ANCHOR_LEN>(&mut reader, anchor_count).ok_or(EnrolError::Length)?;
        (anchors, &[][..])
    };
    let revoked = items::<KEY_ID_LEN>(&mut reader, revoked_count).ok_or(EnrolError::Length)?;
    let keys = items::<PUBLIC_KEY_LEN>(&mut reader, key_count).ok_or(EnrolError::Length)?;
    if !reader.rest().is_empty()
    {
        return Err(EnrolError::Length);
    }
    Ok(Layout {
        version,
        lock,
        lists: Lists {
            anchors,
            pinned,
            revoked,
            keys,
        },
    })
}

/// The error of a blob for the trust store's error of one of its anchors
/// ([`anchor_parts`], [`anchor_checks`], [`in_order`],
/// [`one_machine_local`]).
pub(crate) fn anchor_error(error: StoreError) -> EnrolError
{
    if error == StoreError::AnchorOrder
    {
        EnrolError::AnchorOrder
    }
    else
    {
        EnrolError::Anchor(error)
    }
}

/// The fields of a pinned anchor's encoding, cut where they lie.
pub(crate) type PinnedParts<'a> = (&'a Pin, u32, u32, &'a [u8; LABEL_LEN]);

/// Cut a pinned anchor's encoding into its fields: its pin, its usage and
/// flags words, and its label field. The reads cannot run short: their
/// lengths add up to [`PINNED_LEN`], so this is never `None`.
pub(crate) fn pinned_parts(raw: &[u8; PINNED_LEN]) -> Option<PinnedParts<'_>>
{
    let mut reader = Reader::new(raw);
    let pin = reader.array_ref::<PIN_LEN>()?;
    let usage = reader.u32()?;
    let flags = reader.u32()?;
    let label = reader.array_ref::<LABEL_LEN>()?;
    Some((pin, usage, flags, label))
}

/// The key id of a pinned anchor's encoding: the first bytes of its pin.
pub(crate) fn pinned_key_id(raw: &[u8; PINNED_LEN]) -> KeyId
{
    concat(&[raw.as_slice()])
}

/// Whether `keys` are sorted strictly ascending by key id.
pub(crate) fn keys_ascending(keys: &[PublicKey]) -> bool
{
    !keys
        .windows(2)
        .any(|pair| matches!(pair, [a, b] if crate::key_id(a) >= crate::key_id(b)))
}

/// Whether lists lie within the bound of their format, the blob begun by
/// `magic`: an enrolled store ([`STORE_MAGIC`]) of version 1 holds at most [`V1_MAX_ANCHORS`] anchors and
/// [`V1_MAX_REVOKED`] revoked key ids; version 2 of either format at most
/// [`MAX_ANCHORS`], [`MAX_REVOKED`] and [`MAX_KEYS`]; a request of version 1
/// has no bound.
pub(crate) const fn within_bound(version: u16, magic: [u8; 8], lists: &Lists<'_>) -> bool
{
    let anchors = lists.anchors.len().saturating_add(lists.pinned.len());
    match (version, matches!(magic, STORE_MAGIC))
    {
        (VERSION_1, true) => anchors <= V1_MAX_ANCHORS && lists.revoked.len() <= V1_MAX_REVOKED,
        (VERSION_1, false) => true,
        _ =>
        {
            anchors <= MAX_ANCHORS
                && lists.revoked.len() <= MAX_REVOKED
                && lists.keys.len() <= MAX_KEYS
        }
    }
}

/// One step of the walk of a blob's anchors: an anchor's fields checked,
/// its key id `id` after `previous`, and whether it is a second
/// `MACHINE_LOCAL` after `seen`; returns the key id and whether one has
/// now been seen.
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "`seen` is data: whether an earlier anchor of the walk carried MACHINE_LOCAL"
)]
pub(crate) fn anchor_step(
    (usage, flags, label): (u32, u32, &[u8]),
    id: KeyId,
    previous: Option<KeyId>,
    seen: bool,
) -> Result<(KeyId, bool), EnrolError>
{
    let (_, _, marked, _) = anchor_checks(usage, flags, label).map_err(anchor_error)?;
    let id = in_order(previous, id).map_err(anchor_error)?;
    let seen = one_machine_local(seen, marked).map_err(anchor_error)?;
    Ok((id, seen))
}

/// Parse and check a blob begun by `magic`: its layout, each anchor
/// ([`anchor_step`]), the revoked key ids' order, no anchor revoked, the
/// keys' order, then the bound.
fn parse_blob(bytes: &[u8], magic: [u8; 8]) -> Result<Layout<'_>, EnrolError>
{
    let layout = layout(bytes, magic)?;
    let lists = layout.lists;
    let mut previous: Option<KeyId> = None;
    let mut seen = false;
    for raw in lists.anchors
    {
        let (_, usage, flags, label) = anchor_parts(raw)
            .ok_or(StoreError::Length)
            .map_err(anchor_error)?;
        let (id, now) = anchor_step((usage, flags, label), raw_key_id(raw), previous, seen)?;
        (previous, seen) = (Some(id), now);
    }
    for raw in lists.pinned
    {
        let (_, usage, flags, label) = pinned_parts(raw)
            .ok_or(StoreError::Length)
            .map_err(anchor_error)?;
        let (id, now) = anchor_step((usage, flags, label), pinned_key_id(raw), previous, seen)?;
        (previous, seen) = (Some(id), now);
    }
    if !ascending(lists.revoked)
    {
        return Err(EnrolError::RevokedOrder);
    }
    if lists
        .anchors
        .iter()
        .any(|raw| lists.is_revoked(&raw_key_id(raw)))
        || lists
            .pinned
            .iter()
            .any(|raw| lists.is_revoked(&pinned_key_id(raw)))
    {
        return Err(EnrolError::RevokedAnchor);
    }
    if !keys_ascending(lists.keys)
    {
        return Err(EnrolError::KeyOrder);
    }
    if !within_bound(layout.version, magic, &lists)
    {
        return Err(EnrolError::Bound);
    }
    Ok(layout)
}

/// An anchor of the enrolled store: its pin and key id, its key where the
/// store holds it (version 1, and an anchor a request adds), and its usage,
/// flags and label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry<'a>
{
    /// The SHA-512 of the root's key.
    pub pin: Pin,
    /// The first bytes of [`Self::pin`].
    pub key_id: KeyId,
    /// The root's key, borrowed from an anchor that holds it; `None` for a
    /// pinned anchor, whose key is a key file.
    pub key: Option<&'a PublicKey>,
    /// The root's usage.
    pub usage: Usage,
    /// Whether the root was generated on the build machine (`LOCAL`).
    pub local: bool,
    /// Whether the root is the machine's local root (`MACHINE_LOCAL`).
    pub machine_local: bool,
    /// The root's name.
    pub label: &'a str,
}

impl<'a> Entry<'a>
{
    /// The entry of an anchor that holds its key.
    #[must_use]
    pub fn of_anchor(anchor: Anchor<'a>) -> Self
    {
        let pin = pin(anchor.key);
        Self {
            key_id: pin_key_id(&pin),
            pin,
            key: Some(anchor.key),
            usage: anchor.usage,
            local: anchor.local,
            machine_local: anchor.machine_local,
            label: anchor.label,
        }
    }

    /// The anchor of this entry under `key`, which the caller has matched to
    /// its pin.
    #[must_use]
    pub const fn with_key(&self, key: &'a PublicKey) -> AnchorSpec<'a>
    {
        AnchorSpec {
            key,
            usage: self.usage,
            local: self.local,
            machine_local: self.machine_local,
            label: self.label,
        }
    }

    /// The pinned anchor of this entry.
    #[must_use]
    pub const fn pinned(&self) -> PinnedSpec<'a>
    {
        PinnedSpec {
            pin: self.pin,
            usage: self.usage,
            local: self.local,
            machine_local: self.machine_local,
            label: self.label,
        }
    }
}

/// The pinned anchors of `raw` that decode, in order, as entries with no key.
pub(crate) fn decoded_pinned(raw: &[[u8; PINNED_LEN]]) -> impl Iterator<Item = Entry<'_>>
{
    raw.iter().filter_map(|raw| {
        let (pin, usage, flags, label) = pinned_parts(raw)?;
        let (usage, local, machine_local, label) = anchor_checks(usage, flags, label).ok()?;
        Some(Entry {
            pin: *pin,
            key_id: pin_key_id(pin),
            key: None,
            usage,
            local,
            machine_local,
            label,
        })
    })
}

/// A pinned anchor to encode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PinnedSpec<'a>
{
    /// The root's pin.
    pub pin: Pin,
    /// The root's usage.
    pub usage: Usage,
    /// Whether the root was generated on the build machine.
    pub local: bool,
    /// Whether the root is the machine's local root; never beside
    /// [`Self::local`].
    pub machine_local: bool,
    /// The root's name, as an anchor's.
    pub label: &'a str,
}

/// Write the 104-byte encoding of a pinned anchor.
fn put_pinned(writer: &mut Writer<'_>, pinned: &PinnedSpec<'_>) -> Result<(), EncodeError>
{
    writer.put(&pinned.pin)?;
    put_fields(
        writer,
        pinned.usage,
        (pinned.local, pinned.machine_local),
        pinned.label,
    )
}

/// Whether key ids, an anchor list's, are sorted strictly ascending, the
/// revoked key ids too, and no key id is revoked.
fn lists_are_valid(ids: impl Iterator<Item = KeyId> + Clone, revoked: &[KeyId]) -> bool
{
    let mut previous = None;
    for id in ids.clone()
    {
        match in_order(previous, id)
        {
            Ok(id) => previous = Some(id),
            Err(_) => return false,
        }
    }
    let mut ids = ids;
    ascending(revoked) && !ids.any(|id| revoked.binary_search(&id).is_ok())
}

/// Whether pinned anchors may be encoded, as [`anchors_are_valid`] judges
/// anchors.
fn pinned_are_valid(pinned: &[PinnedSpec<'_>]) -> bool
{
    pinned.iter().all(|p| {
        label_is_valid(p.label)
            && !(p.local && p.machine_local)
            && (!p.machine_local || p.usage.fits_machine_local())
    }) && pinned.iter().filter(|p| p.machine_local).count() <= 1
}

/// Write the counts every header begins with after its magic and version.
fn put_counts(
    writer: &mut Writer<'_>,
    (magic, version): ([u8; 8], u16),
    counts: &[usize],
) -> Result<(), EncodeError>
{
    writer.put(&magic)?;
    writer.put(&version.to_le_bytes())?;
    for &count in counts
    {
        let count = u16::try_from(count).map_err(|_| EncodeError::TooLong)?;
        writer.put(&count.to_le_bytes())?;
    }
    Ok(())
}

/// `header` plus `count` items of each length.
fn sum_len(header: usize, parts: &[(usize, usize)]) -> Result<usize, EncodeError>
{
    let mut len = header;
    for &(count, item) in parts
    {
        if u16::try_from(count).is_err()
        {
            return Err(EncodeError::TooLong);
        }
        len = count
            .checked_mul(item)
            .and_then(|part| len.checked_add(part))
            .ok_or(EncodeError::TooLong)?;
    }
    Ok(len)
}

/// A parsed enrolled store, borrowing the blob it was parsed from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnrolledStore<'a>
{
    version: u16,
    lock: Option<Lock>,
    lists: Lists<'a>,
}

impl<'a> EnrolledStore<'a>
{
    /// The store of a machine with no variable: no anchor, no revoked key
    /// id, no lock, and version 0.
    pub const EMPTY: EnrolledStore<'static> = EnrolledStore {
        version: 0,
        lock: None,
        lists: Lists::EMPTY,
    };

    /// Parse an enrolled store of version 1 or 2.
    ///
    /// # Errors
    ///
    /// The [`EnrolError`] of the first rule the blob breaks, in the order the
    /// variants are listed, `Bound` last.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, EnrolError>
    {
        let layout = parse_blob(bytes, STORE_MAGIC)?;
        Ok(Self {
            version: layout.version,
            lock: layout.lock,
            lists: layout.lists,
        })
    }

    /// The store's version: 1 or 2, or 0 for [`Self::EMPTY`].
    #[must_use]
    pub const fn version(&self) -> u16
    {
        self.version
    }

    /// The store's lock: `Some` in version 2 alone.
    #[must_use]
    pub const fn lock(&self) -> Option<Lock>
    {
        self.lock
    }

    /// The store's anchors, in key-id order: each with its key in version 1,
    /// each pinned in version 2.
    pub fn entries(&self) -> impl Iterator<Item = Entry<'a>> + use<'a>
    {
        decoded(self.lists.anchors)
            .map(Entry::of_anchor)
            .chain(decoded_pinned(self.lists.pinned))
    }

    /// The anchor with key id `id`.
    #[must_use]
    pub fn entry(&self, id: &KeyId) -> Option<Entry<'a>>
    {
        self.entries().find(|entry| entry.key_id == *id)
    }

    /// How many anchors the store holds.
    #[must_use]
    pub const fn len(&self) -> usize
    {
        self.lists
            .anchors
            .len()
            .saturating_add(self.lists.pinned.len())
    }

    /// Whether the store holds no anchor.
    #[must_use]
    pub const fn is_empty(&self) -> bool
    {
        self.len() == 0
    }

    /// Whether the store holds `pin`: an anchor's pin, or `lock_root`.
    #[must_use]
    pub fn holds_pin(&self, pin: &Pin) -> bool
    {
        self.lock.is_some_and(|lock| lock.lock_root == Some(*pin))
            || self.entries().any(|entry| entry.pin == *pin)
    }

    /// Whether `id` is revoked.
    #[must_use]
    pub fn is_revoked(&self, id: &KeyId) -> bool
    {
        self.lists.is_revoked(id)
    }

    /// The revoked key ids, sorted ascending.
    #[must_use]
    pub const fn revoked(&self) -> &'a [KeyId]
    {
        self.lists.revoked
    }

    /// The length of a store of `version` with these counts.
    ///
    /// # Errors
    ///
    /// `TooLong` when a count does not fit its `u16` field.
    pub fn encoded_len(version: u16, anchors: usize, revoked: usize) -> Result<usize, EncodeError>
    {
        let (header, item) = if version == VERSION_1
        {
            (HEADER_LEN, ANCHOR_LEN)
        }
        else
        {
            (STORE_HEADER_LEN, PINNED_LEN)
        };
        sum_len(header, &[(anchors, item), (revoked, KEY_ID_LEN)])
    }

    /// Encode a store of version 2 at the start of `out`; returns its length.
    ///
    /// # Errors
    ///
    /// `Store` when the lists break a rule [`Self::parse`] holds them to or
    /// pass the bound, or a pinned anchor's label or flags break an anchor's
    /// rule; `TooLong`; `BufferTooSmall` when `out` is shorter than the
    /// encoding.
    pub fn encode(
        lock: &Lock,
        pinned: &[PinnedSpec<'_>],
        revoked: &[KeyId],
        out: &mut [u8],
    ) -> Result<usize, EncodeError>
    {
        let len = Self::encoded_len(VERSION, pinned.len(), revoked.len())?;
        if pinned.len() > MAX_ANCHORS
            || revoked.len() > MAX_REVOKED
            || !pinned_are_valid(pinned)
            || !lists_are_valid(pinned.iter().map(|p| pin_key_id(&p.pin)), revoked)
        {
            return Err(EncodeError::Store);
        }
        let mut writer = Writer::new(out);
        put_counts(
            &mut writer,
            (STORE_MAGIC, VERSION),
            &[pinned.len(), revoked.len()],
        )?;
        writer.put(&lock.encode())?;
        for p in pinned
        {
            put_pinned(&mut writer, p)?;
        }
        for id in revoked
        {
            writer.put(id)?;
        }
        debug_assert_eq!(writer.len(), len, "the parts add up to encoded_len");
        Ok(len)
    }

    /// Encode a store of version 1 at the start of `out`; returns its length.
    ///
    /// # Errors
    ///
    /// As [`Self::encode`], against version 1's bound.
    pub fn encode_v1(
        anchors: &[AnchorSpec<'_>],
        revoked: &[KeyId],
        out: &mut [u8],
    ) -> Result<usize, EncodeError>
    {
        let len = Self::encoded_len(VERSION_1, anchors.len(), revoked.len())?;
        if anchors.len() > V1_MAX_ANCHORS
            || revoked.len() > V1_MAX_REVOKED
            || !anchors_are_valid(anchors)
            || !lists_are_valid(anchors.iter().map(|a| key_id(a.key)), revoked)
        {
            return Err(EncodeError::Store);
        }
        let mut writer = Writer::new(out);
        put_counts(
            &mut writer,
            (STORE_MAGIC, VERSION_1),
            &[anchors.len(), revoked.len()],
        )?;
        for anchor in anchors
        {
            put_anchor(&mut writer, anchor)?;
        }
        for id in revoked
        {
            writer.put(id)?;
        }
        debug_assert_eq!(writer.len(), len, "the parts add up to encoded_len");
        Ok(len)
    }
}

/// A parsed change request, borrowing the blob it was parsed from, its
/// trailer cut off.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrustRequest<'a>
{
    version: u16,
    lock: Option<Lock>,
    lists: Lists<'a>,
}

impl<'a> TrustRequest<'a>
{
    /// Parse a request's body of version 1 or 2.
    ///
    /// # Errors
    ///
    /// The [`EnrolError`] of the first rule the body breaks, in the order the
    /// variants are listed; `Bound` for a body of version 2 past the bounds.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, EnrolError>
    {
        let layout = parse_blob(bytes, REQUEST_MAGIC)?;
        Ok(Self {
            version: layout.version,
            lock: layout.lock,
            lists: layout.lists,
        })
    }

    /// The request's version: 1 or 2.
    #[must_use]
    pub const fn version(&self) -> u16
    {
        self.version
    }

    /// The requested lock, when the request carries one.
    #[must_use]
    pub const fn lock(&self) -> Option<Lock>
    {
        self.lock
    }

    /// The anchors the request adds.
    pub fn additions(&self) -> impl Iterator<Item = Anchor<'a>> + use<'a>
    {
        decoded(self.lists.anchors)
    }

    /// The key ids the request revokes, sorted ascending.
    #[must_use]
    pub const fn revocations(&self) -> &'a [KeyId]
    {
        self.lists.revoked
    }

    /// The keys the request carries for key files, sorted by key id.
    #[must_use]
    pub const fn keys(&self) -> &'a [PublicKey]
    {
        self.lists.keys
    }

    /// The length of a request of version 2 with these counts.
    ///
    /// # Errors
    ///
    /// `TooLong` when a count does not fit its `u16` field.
    pub fn encoded_len(anchors: usize, revoked: usize, keys: usize) -> Result<usize, EncodeError>
    {
        sum_len(
            REQUEST_HEADER_LEN,
            &[
                (anchors, ANCHOR_LEN),
                (revoked, KEY_ID_LEN),
                (keys, PUBLIC_KEY_LEN),
            ],
        )
    }

    /// Encode a request's body of version 2 at the start of `out`; returns
    /// its length.
    ///
    /// # Errors
    ///
    /// `Store` when the lists break a rule [`Self::parse`] holds them to or
    /// pass the bounds; `TooLong`; `BufferTooSmall`.
    pub fn encode(
        lock: Option<&Lock>,
        anchors: &[AnchorSpec<'_>],
        revoked: &[KeyId],
        keys: &[&PublicKey],
        out: &mut [u8],
    ) -> Result<usize, EncodeError>
    {
        let len = Self::encoded_len(anchors.len(), revoked.len(), keys.len())?;
        if anchors.len() > MAX_ANCHORS
            || revoked.len() > MAX_REVOKED
            || keys.len() > MAX_KEYS
            || !anchors_are_valid(anchors)
            || !lists_are_valid(anchors.iter().map(|a| key_id(a.key)), revoked)
            || keys
                .windows(2)
                .any(|pair| matches!(pair, [a, b] if key_id(a) >= key_id(b)))
        {
            return Err(EncodeError::Store);
        }
        let mut writer = Writer::new(out);
        put_counts(
            &mut writer,
            (REQUEST_MAGIC, VERSION),
            &[anchors.len(), revoked.len(), keys.len()],
        )?;
        writer.put(&[u8::from(lock.is_some())])?;
        writer.put(&lock.map_or([0; LOCK_LEN], Lock::encode))?;
        for anchor in anchors
        {
            put_anchor(&mut writer, anchor)?;
        }
        for id in revoked
        {
            writer.put(id)?;
        }
        for key in keys
        {
            writer.put(*key)?;
        }
        debug_assert_eq!(writer.len(), len, "the parts add up to encoded_len");
        Ok(len)
    }

    /// Encode a request's body of version 1, which a bootloader still reads.
    ///
    /// # Errors
    ///
    /// As [`Self::encode`]; version 1 has no bound.
    pub fn encode_v1(
        anchors: &[AnchorSpec<'_>],
        revoked: &[KeyId],
        out: &mut [u8],
    ) -> Result<usize, EncodeError>
    {
        let len = sum_len(
            HEADER_LEN,
            &[(anchors.len(), ANCHOR_LEN), (revoked.len(), KEY_ID_LEN)],
        )?;
        if !anchors_are_valid(anchors)
            || !lists_are_valid(anchors.iter().map(|a| key_id(a.key)), revoked)
        {
            return Err(EncodeError::Store);
        }
        let mut writer = Writer::new(out);
        put_counts(
            &mut writer,
            (REQUEST_MAGIC, VERSION_1),
            &[anchors.len(), revoked.len()],
        )?;
        for anchor in anchors
        {
            put_anchor(&mut writer, anchor)?;
        }
        for id in revoked
        {
            writer.put(id)?;
        }
        debug_assert_eq!(writer.len(), len, "the parts add up to the length");
        Ok(len)
    }
}

/// Merge two sequences sorted strictly ascending by key id into `sink`, the
/// first's item kept where both hold a key id; returns how many it took.
fn union<T>(
    first: impl Iterator<Item = (KeyId, T)>,
    second: impl Iterator<Item = (KeyId, T)>,
    mut sink: impl FnMut(T) -> Result<(), EncodeError>,
) -> Result<usize, EncodeError>
{
    let mut first = first.peekable();
    let mut second = second.peekable();
    let mut count = 0usize;
    loop
    {
        let order = match (first.peek(), second.peek())
        {
            (None, None) => break,
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (Some((a, _)), Some((b, _))) => a.cmp(b),
        };
        let next = match order
        {
            Ordering::Less => first.next(),
            Ordering::Greater => second.next(),
            Ordering::Equal =>
            {
                second.next();
                first.next()
            }
        };
        if let Some((_, item)) = next
        {
            sink(item)?;
            count = count.saturating_add(1);
        }
    }
    Ok(count)
}

/// Key ids keyed by themselves, for [`union`].
fn keyed_ids(ids: &[KeyId]) -> impl Iterator<Item = (KeyId, &KeyId)>
{
    ids.iter().map(|id| (*id, id))
}

/// A key this boot holds, with its pin: one read from a key file that
/// matched, one a request carries, or one an anchor holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeldKey<'a>
{
    /// The SHA-512 of [`Self::key`].
    pub pin: Pin,
    /// The key.
    pub key: &'a PublicKey,
}

impl<'a> HeldKey<'a>
{
    /// `key` with its pin.
    #[must_use]
    pub fn new(key: &'a PublicKey) -> Self
    {
        Self { pin: pin(key), key }
    }
}

/// The key of `held` that `pin` pins.
#[must_use]
pub fn find_key<'k>(held: &[HeldKey<'k>], pin: &Pin) -> Option<&'k PublicKey>
{
    held.iter().find(|h| h.pin == *pin).map(|h| h.key)
}

/// An anchor of the merged store: the built-in store's encoding, or an
/// enrolled anchor under its key.
#[derive(Clone, Copy)]
enum Merged<'x>
{
    Raw(&'x [u8; ANCHOR_LEN]),
    Spec(AnchorSpec<'x>),
}

/// The anchors of both stores, keyed for [`union`]: the built-in store's,
/// and each enrolled anchor whose key the store holds or `held` holds; a
/// pinned anchor whose key no file or request gave is left out.
fn merged_sources<'x>(
    builtin: &TrustStore<'x>,
    enrolled: &EnrolledStore<'x>,
    held: &'x [HeldKey<'x>],
) -> (
    impl Iterator<Item = (KeyId, Merged<'x>)> + use<'x>,
    impl Iterator<Item = (KeyId, Merged<'x>)> + use<'x>,
)
{
    let from_image = builtin
        .raw_anchors()
        .iter()
        .map(|raw| (raw_key_id(raw), Merged::Raw(raw)));
    let enrolled = enrolled.entries().filter_map(move |entry| {
        let key = entry.key.or_else(|| find_key(held, &entry.pin))?;
        Some((entry.key_id, Merged::Spec(entry.with_key(key))))
    });
    (from_image, enrolled)
}

/// The anchor and revoked counts of the merged store.
fn merged_counts<'x>(
    builtin: &TrustStore<'x>,
    enrolled: &EnrolledStore<'x>,
    held: &'x [HeldKey<'x>],
) -> (usize, usize)
{
    let (first, second) = merged_sources(builtin, enrolled, held);
    // A sink that only counts cannot fail.
    let anchors = union(first, second, |_| Ok(())).unwrap_or(0);
    let revoked = union(
        keyed_ids(builtin.revoked()),
        keyed_ids(enrolled.revoked()),
        |_| Ok(()),
    )
    .unwrap_or(0);
    (anchors, revoked)
}

/// The length of the merged store [`merge`] writes.
///
/// # Errors
///
/// `TooLong` when a count does not fit its field.
pub fn merged_len<'x>(
    builtin: &TrustStore<'x>,
    enrolled: &EnrolledStore<'x>,
    held: &'x [HeldKey<'x>],
) -> Result<usize, EncodeError>
{
    let (anchors, revoked) = merged_counts(builtin, enrolled, held);
    TrustStore::encoded_len(anchors, revoked)
}

/// Write the effective store at the start of `out` and return its length: a
/// trust store holding the anchors of both stores (the built-in anchor kept
/// where both hold a key id, a pinned anchor only under a key of `held` that
/// its pin pins), the revoked key ids of both, the built-in store's floor,
/// and `lock`, the effective lock ([`Lock::effective`]).
///
/// # Errors
///
/// `Store` when the result does not parse as a trust store, which two
/// anchors marked `MACHINE_LOCAL` across the stores cause; `TooLong`;
/// `BufferTooSmall`.
pub fn merge<'x>(
    builtin: &TrustStore<'x>,
    enrolled: &EnrolledStore<'x>,
    lock: BuiltinLock,
    held: &'x [HeldKey<'x>],
    out: &mut [u8],
) -> Result<usize, EncodeError>
{
    let (anchors, revoked) = merged_counts(builtin, enrolled, held);
    let len = TrustStore::encoded_len(anchors, revoked)?;
    let mut writer = Writer::new(out);
    put_counts(
        &mut writer,
        (crate::store::MAGIC, crate::store::VERSION),
        &[anchors, revoked],
    )?;
    // The trust store's header holds the floor and the lock after the counts.
    writer.put(&builtin.security_floor().to_le_bytes())?;
    writer.put(&lock.encode())?;
    let (first, second) = merged_sources(builtin, enrolled, held);
    union(first, second, |anchor| match anchor
    {
        Merged::Raw(raw) => writer.put(raw),
        Merged::Spec(spec) => put_anchor(&mut writer, &spec),
    })?;
    union(
        keyed_ids(builtin.revoked()),
        keyed_ids(enrolled.revoked()),
        |id| writer.put(id),
    )?;
    debug_assert_eq!(writer.len(), len, "the parts add up to merged_len");
    let written = out.get(..len).ok_or(EncodeError::BufferTooSmall)?;
    TrustStore::parse(written).map_err(|_| EncodeError::Store)?;
    Ok(len)
}

/// Write the version-2 store of a version-1 store `enrolled` at the start of
/// `out` (the migration, docs/signing.md § Trust Store, Migration): each
/// anchor pinned, the revoked key ids kept, the lock all zero but
/// `machine_id`. Returns its length.
///
/// # Errors
///
/// `Store` when `enrolled` is not of version 1; `BufferTooSmall`.
pub fn migrate(
    enrolled: &EnrolledStore<'_>,
    machine_id: MachineId,
    out: &mut [u8],
) -> Result<usize, EncodeError>
{
    if enrolled.version() != VERSION_1
    {
        return Err(EncodeError::Store);
    }
    let lock = Lock {
        machine_id,
        ..Lock::NONE
    };
    let len = EnrolledStore::encoded_len(VERSION, enrolled.len(), enrolled.revoked().len())?;
    let mut writer = Writer::new(out);
    put_counts(
        &mut writer,
        (STORE_MAGIC, VERSION),
        &[enrolled.len(), enrolled.revoked().len()],
    )?;
    writer.put(&lock.encode())?;
    for entry in enrolled.entries()
    {
        put_pinned(&mut writer, &entry.pinned())?;
    }
    for id in enrolled.revoked()
    {
        writer.put(id)?;
    }
    debug_assert_eq!(writer.len(), len, "the parts add up to encoded_len");
    Ok(len)
}

/// What a request does to the variable's lock.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LockChange
{
    /// A field made stricter, or `lock_root` set where none was, and none
    /// made less strict.
    pub tightened: bool,
    /// A field made less strict, or `lock_root` replaced or cleared.
    pub loosened: bool,
    /// `lock_root` set where none was, which a signature alone authorizes.
    pub root_set: bool,
}

/// What applying a request does: the store it writes, if any, and each
/// change, for [`authorize`] to judge and the log to name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Applied
{
    /// The length of the new enrolled store at the start of `out`, or `None`
    /// when the request changes nothing the variable holds.
    pub len: Option<usize>,
    /// The new store's version.
    pub version: u16,
    /// The anchors added.
    pub added: usize,
    /// The enrolled anchors dropped, each revoked.
    pub removed: usize,
    /// The key ids newly revoked.
    pub revoked: usize,
    /// The change to the lock.
    pub lock: LockChange,
    /// The keys carried for a pin the store holds whose key file this boot
    /// did not resolve: the key files the request restores.
    pub restored: usize,
}

impl Applied
{
    /// Whether the request changes nothing: no store to write and no key to
    /// restore, as on every replay of an applied request.
    #[must_use]
    pub const fn changes_nothing(&self) -> bool
    {
        self.len.is_none() && self.restored == 0
    }

    /// Whether the request changes an anchor or a revoked key id.
    #[must_use]
    pub const fn changes_lists(&self) -> bool
    {
        self.added != 0 || self.removed != 0 || self.revoked != 0
    }
}

/// Why a request's lock field cannot apply to the variable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockError
{
    /// The lock changes, and the store the request leaves stays at version
    /// 1, which holds no lock: no entropy gave a `machine_id`.
    Unwritable,
    /// The lock loosens, and the variable has no `lock_root`.
    NoLockRoot,
    /// The lock loosens, and the request does not name the variable's
    /// `machine_id` and `generation`.
    Stale,
    /// The lock only tightens, and the request names a `machine_id` or a
    /// `generation`, which a request that loosens nothing leaves zero.
    Named,
    /// The variable's `generation` cannot be raised.
    Generation,
    /// A new `lock_root` has no key file this boot resolved and no key the
    /// request carries, so its key file cannot be written.
    RootKey,
}

/// Why a request is not applied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplyError
{
    /// The resulting store would pass its version's bound; the counts it
    /// would hold.
    Bound
    {
        /// The anchors it would hold.
        anchors: usize,
        /// The revoked key ids it would hold.
        revoked: usize,
    },
    /// The lock field cannot apply.
    Lock(LockError),
    /// The result would hold an anchor marked `MACHINE_LOCAL` beside another,
    /// in the enrolled store or across it and the built-in one.
    MachineLocal,
    /// The store could not be encoded.
    Encode(EncodeError),
}

/// What applying a request knows of the boot beyond the two stores.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Boot<'a>
{
    /// The pins whose key file this boot read and matched.
    pub resolved: &'a [Pin],
    /// A `machine_id` drawn this boot, for a store that is not yet of
    /// version 2; `None` when no entropy was drawn, which leaves such a store
    /// at version 1.
    pub machine_id: Option<MachineId>,
}

/// The lock a request leaves, and what it changes, against the variable's
/// `current` lock; `None` when the lock does not change.
fn lock_change(
    current: &Lock,
    requested: Option<&Lock>,
) -> Result<(LockChange, Option<Lock>), LockError>
{
    let Some(requested) = requested
    else
    {
        return Ok((LockChange::default(), None));
    };
    let (root_set, root_dropped) = match (current.lock_root, requested.lock_root)
    {
        (None, Some(_)) => (true, false),
        (Some(old), Some(new)) => (false, old != new),
        (Some(_), None) => (false, true),
        (None, None) => (false, false),
    };
    let loosened = requested.level.loosens(current.level) || root_dropped;
    let tightened = !loosened && (requested.level.tightens(current.level) || root_set);
    let change = LockChange {
        tightened,
        loosened,
        root_set,
    };
    if !tightened && !loosened
    {
        return Ok((change, None));
    }
    let generation = if loosened
    {
        if current.lock_root.is_none()
        {
            return Err(LockError::NoLockRoot);
        }
        if requested.machine_id != current.machine_id || requested.generation != current.generation
        {
            return Err(LockError::Stale);
        }
        current
            .generation
            .checked_add(1)
            .ok_or(LockError::Generation)?
    }
    else
    {
        if requested.machine_id != [0; MACHINE_ID_LEN] || requested.generation != 0
        {
            return Err(LockError::Named);
        }
        current.generation
    };
    Ok((
        change,
        Some(Lock {
            level: requested.level,
            lock_root: requested.lock_root,
            machine_id: current.machine_id,
            generation,
        }),
    ))
}

/// Apply `request` to `enrolled` and write the new store at the start of
/// `out` (docs/signing.md § Trust Store, Trust requests and Requests under
/// the lock). The new store holds each enrolled anchor the request does not
/// revoke, each anchor of the request that neither store holds and neither
/// has revoked, the enrolled store's revoked key ids and the request's, and
/// the lock the request's lock field leaves. It is of version 2 when the
/// enrolled store is, or when `boot` gives a `machine_id` for a store that is
/// not; otherwise of version 1, which holds no lock and no pin.
///
/// The changes are returned for [`authorize`], which decides whether
/// anything authorizes them; nothing here is written to firmware.
///
/// # Errors
///
/// `Lock` when the lock field cannot apply; `Bound` when the result would
/// pass its version's bound; `MachineLocal`; `Encode`, `BufferTooSmall`
/// among them.
pub fn apply(
    builtin: &TrustStore<'_>,
    enrolled: &EnrolledStore<'_>,
    request: &TrustRequest<'_>,
    boot: Boot<'_>,
    out: &mut [u8],
) -> Result<Applied, ApplyError>
{
    let (version, current) = lock_before(enrolled, boot);
    let (change, new_lock) =
        lock_change(&current, request.lock().as_ref()).map_err(ApplyError::Lock)?;
    if new_lock.is_some() && version == VERSION_1
    {
        return Err(ApplyError::Lock(LockError::Unwritable));
    }
    if let Some(root) = new_lock.and_then(|lock| lock.lock_root)
        && current.lock_root != Some(root)
        && !boot.resolved.contains(&root)
        && !request.keys().iter().any(|key| pin(key) == root)
    {
        return Err(ApplyError::Lock(LockError::RootKey));
    }
    let sources = Sources {
        builtin,
        enrolled,
        request,
    };
    let restored = if enrolled.version() == VERSION
    {
        request
            .keys()
            .iter()
            .map(pin)
            .filter(|pin| !boot.resolved.contains(pin) && enrolled.holds_pin(pin))
            .count()
    }
    else
    {
        0
    };
    let kept = sources.kept().count();
    let added = sources.added().count();
    let mut applied = Applied {
        len: None,
        version,
        added,
        removed: enrolled.len().saturating_sub(kept),
        revoked: sources.newly_revoked().count(),
        lock: change,
        restored,
    };
    if !applied.changes_lists() && new_lock.is_none()
    {
        // The store stays as it is, at its own version.
        applied.version = enrolled.version();
        return Ok(applied);
    }
    let anchors = kept.saturating_add(added);
    let revoked = enrolled.revoked().len().saturating_add(applied.revoked);
    sources.check(version, anchors, revoked)?;
    let len = EnrolledStore::encoded_len(version, anchors, revoked).map_err(ApplyError::Encode)?;
    let mut writer = Writer::new(out);
    sources
        .write(
            &mut writer,
            version,
            &new_lock.unwrap_or(current),
            [anchors, revoked],
        )
        .map_err(ApplyError::Encode)?;
    debug_assert_eq!(writer.len(), len, "the parts add up to encoded_len");
    applied.len = Some(len);
    Ok(applied)
}

/// The version the enrolled store is written at and its lock before a
/// request: its own when it is of version 2; a new one naming the boot's
/// machine id when there is one to name; else version 1 with no lock.
fn lock_before(enrolled: &EnrolledStore<'_>, boot: Boot<'_>) -> (u16, Lock)
{
    match (enrolled.lock(), boot.machine_id)
    {
        (Some(lock), _) => (VERSION, lock),
        (None, Some(machine_id)) => (
            VERSION,
            Lock {
                machine_id,
                ..Lock::NONE
            },
        ),
        (None, None) => (VERSION_1, Lock::NONE),
    }
}

/// What [`apply`] builds the new enrolled store from.
#[derive(Clone, Copy)]
struct Sources<'s, 'x>
{
    builtin: &'s TrustStore<'x>,
    enrolled: &'s EnrolledStore<'x>,
    request: &'s TrustRequest<'x>,
}

impl<'s, 'x> Sources<'s, 'x>
{
    /// The enrolled anchors the request does not revoke, by key id.
    fn kept(self) -> impl Iterator<Item = (KeyId, Entry<'x>)> + use<'s, 'x>
    {
        self.enrolled
            .entries()
            .filter(move |entry| !self.request.lists.is_revoked(&entry.key_id))
            .map(|entry| (entry.key_id, entry))
    }

    /// The anchors the request adds that neither store holds or revokes, by
    /// key id.
    fn added(self) -> impl Iterator<Item = (KeyId, Entry<'x>)> + use<'s, 'x>
    {
        self.request
            .additions()
            .filter(move |anchor| {
                let id = &anchor.key_id;
                self.builtin.anchor(id).is_none()
                    && self.enrolled.entry(id).is_none()
                    && !self.builtin.is_revoked(id)
                    && !self.enrolled.is_revoked(id)
            })
            .map(|anchor| (anchor.key_id, Entry::of_anchor(anchor)))
    }

    /// The key ids the request revokes that the enrolled store does not yet.
    fn newly_revoked(self) -> impl Iterator<Item = (KeyId, &'s KeyId)> + use<'s, 'x>
    {
        keyed_ids(self.request.revocations()).filter(move |(id, _)| !self.enrolled.is_revoked(id))
    }

    /// Whether a store of `anchors` and `revoked` key ids, at `version`,
    /// may be written: within the version's bound, and at most one
    /// `MACHINE_LOCAL` anchor across it and the built-in store.
    fn check(self, version: u16, anchors: usize, revoked: usize) -> Result<(), ApplyError>
    {
        let (max_anchors, max_revoked) = if version == VERSION
        {
            (MAX_ANCHORS, MAX_REVOKED)
        }
        else
        {
            (V1_MAX_ANCHORS, V1_MAX_REVOKED)
        };
        if anchors > max_anchors || revoked > max_revoked
        {
            return Err(ApplyError::Bound { anchors, revoked });
        }
        let machine_local = self
            .kept()
            .chain(self.added())
            .filter(|(id, entry)| entry.machine_local && self.builtin.anchor(id).is_none())
            .count()
            .saturating_add(self.builtin.anchors().filter(|a| a.machine_local).count());
        if machine_local > 1
        {
            return Err(ApplyError::MachineLocal);
        }
        Ok(())
    }

    /// Write the new enrolled store of `counts` (anchors, revoked key ids)
    /// at `version` under `lock` (written at version 2 alone).
    fn write(
        self,
        writer: &mut Writer<'_>,
        version: u16,
        lock: &Lock,
        counts: [usize; 2],
    ) -> Result<(), EncodeError>
    {
        put_counts(writer, (STORE_MAGIC, version), &counts)?;
        if version == VERSION
        {
            writer.put(&lock.encode())?;
            union(self.kept(), self.added(), |entry| {
                put_pinned(writer, &entry.pinned())
            })?;
        }
        else
        {
            union(self.kept(), self.added(), |entry| {
                let key = entry.key.ok_or(EncodeError::Store)?;
                put_anchor(writer, &entry.with_key(key))
            })?;
        }
        union(
            keyed_ids(self.enrolled.revoked()),
            self.newly_revoked(),
            |id| writer.put(id),
        )?;
        Ok(())
    }
}

/// What authorizes a request: nothing, the console's confirmation, a
/// signature in the enrolment role that the current store verifies, or one
/// that `lock_root` alone verifies, trusted for that role and `CERTIFY`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Authority
{
    /// No signature verifies, and the console has not confirmed.
    None,
    /// The console confirmed.
    Console,
    /// A signature in the enrolment role verifies under the current store.
    Enrolment,
    /// A signature in the enrolment role verifies against `lock_root` alone.
    LockRoot,
}

/// Why no authority a request has may authorize its changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal
{
    /// It adds an anchor under `enrolment = closed`.
    Closed,
    /// It needs a signature in the enrolment role: it adds an anchor or
    /// revokes a key id under `enrolment` other than `console`, or sets
    /// `lock_root`, or nothing authorized it.
    Signature,
    /// It loosens the lock, which a signature under `lock_root` alone
    /// authorizes.
    LockRoot,
    /// It loosens the lock, or tightens it at the console, beside another
    /// change.
    NotAlone,
}

/// Judge whether `authority` authorizes every change of `applied` under the
/// effective `enrolment` (docs/signing.md § Trust Store, Requests under the
/// lock). A request that only restores key files needs nothing.
///
/// # Errors
///
/// The [`Refusal`] of the first change `authority` may not authorize.
pub fn authorize(
    applied: &Applied,
    enrolment: Enrolment,
    authority: Authority,
) -> Result<(), Refusal>
{
    if applied.lock.loosened
    {
        if authority != Authority::LockRoot
        {
            return Err(Refusal::LockRoot);
        }
        if applied.changes_lists()
        {
            return Err(Refusal::NotAlone);
        }
        return Ok(());
    }
    if applied.added != 0 && enrolment == Enrolment::Closed
    {
        return Err(Refusal::Closed);
    }
    if applied.len.is_none()
    {
        return Ok(());
    }
    match authority
    {
        Authority::Enrolment => Ok(()),
        Authority::Console =>
        {
            if applied.lock.root_set || (applied.changes_lists() && enrolment != Enrolment::Console)
            {
                Err(Refusal::Signature)
            }
            else if applied.lock.tightened && applied.changes_lists()
            {
                Err(Refusal::NotAlone)
            }
            else
            {
                Ok(())
            }
        }
        Authority::None | Authority::LockRoot => Err(Refusal::Signature),
    }
}

#[cfg(test)]
mod tests
{
    extern crate std;
    use std::vec;
    use std::vec::Vec;

    use super::*;
    use crate::testutil::{
        Key, MACHINE_ROOT, ROOT, SIGNING_ROOT, attrs, keys, object, record, store,
    };
    use crate::verify::{Expectation, RecordFailure, Refusal as VerifyRefusal, verify};
    use crate::{Arch, Role, RoleSet};

    /// Five keys that need not be valid, sorted by key id.
    fn fake_keys() -> &'static [PublicKey; 5]
    {
        static KEYS: std::sync::OnceLock<[PublicKey; 5]> = std::sync::OnceLock::new();
        KEYS.get_or_init(|| {
            let mut keys = [1u8, 2, 3, 4, 5].map(|byte| [byte; PUBLIC_KEY_LEN]);
            keys.sort_by_key(key_id);
            keys
        })
    }

    fn spec(key: &PublicKey) -> AnchorSpec<'_>
    {
        AnchorSpec {
            key,
            usage: ROOT,
            local: false,
            machine_local: false,
            label: "enrolled root",
        }
    }

    /// The enrolment of `key` as a root that signs records directly.
    fn signing(key: &PublicKey) -> AnchorSpec<'_>
    {
        AnchorSpec {
            usage: SIGNING_ROOT,
            ..spec(key)
        }
    }

    fn machine(key: &PublicKey) -> AnchorSpec<'_>
    {
        AnchorSpec {
            usage: MACHINE_ROOT,
            machine_local: true,
            ..spec(key)
        }
    }

    fn pinned(anchor: &AnchorSpec<'static>) -> PinnedSpec<'static>
    {
        PinnedSpec {
            pin: pin(anchor.key),
            usage: anchor.usage,
            local: anchor.local,
            machine_local: anchor.machine_local,
            label: anchor.label,
        }
    }

    fn sorted(mut ids: Vec<KeyId>) -> Vec<KeyId>
    {
        ids.sort_unstable();
        ids
    }

    fn v1_store(anchors: &[AnchorSpec<'_>], revoked: &[KeyId]) -> Vec<u8>
    {
        let len = EnrolledStore::encoded_len(VERSION_1, anchors.len(), revoked.len()).unwrap();
        let mut out = vec![0u8; len];
        assert_eq!(
            EnrolledStore::encode_v1(anchors, revoked, &mut out),
            Ok(len)
        );
        out
    }

    fn v2_store(lock: &Lock, anchors: &[AnchorSpec<'static>], revoked: &[KeyId]) -> Vec<u8>
    {
        let pins: Vec<_> = anchors.iter().map(pinned).collect();
        let len = EnrolledStore::encoded_len(VERSION, pins.len(), revoked.len()).unwrap();
        let mut out = vec![0u8; len];
        assert_eq!(
            EnrolledStore::encode(lock, &pins, revoked, &mut out),
            Ok(len)
        );
        out
    }

    fn request(
        lock: Option<&Lock>,
        anchors: &[AnchorSpec<'_>],
        revoked: &[KeyId],
        keys: &[&PublicKey],
    ) -> Vec<u8>
    {
        let len = TrustRequest::encoded_len(anchors.len(), revoked.len(), keys.len()).unwrap();
        let mut out = vec![0u8; len];
        assert_eq!(
            TrustRequest::encode(lock, anchors, revoked, keys, &mut out),
            Ok(len)
        );
        out
    }

    fn v1_request(anchors: &[AnchorSpec<'_>], revoked: &[KeyId]) -> Vec<u8>
    {
        let mut out = vec![0u8; HEADER_LEN + anchors.len() * ANCHOR_LEN + revoked.len() * 16];
        let len = TrustRequest::encode_v1(anchors, revoked, &mut out).unwrap();
        assert_eq!(len, out.len());
        out
    }

    fn ids(count: u16, fill: u8) -> Vec<KeyId>
    {
        (0..count)
            .map(|n| {
                let mut id = [fill; 16];
                id[..2].copy_from_slice(&n.to_be_bytes());
                id
            })
            .collect()
    }

    const MACHINE: MachineId = [0x6d; MACHINE_ID_LEN];

    fn locked(enrolment: Enrolment) -> Lock
    {
        Lock {
            level: BuiltinLock {
                secure_boot_required: true,
                enrolment,
                debug_knobs_refused: true,
            },
            lock_root: None,
            machine_id: MACHINE,
            generation: 5,
        }
    }

    #[test]
    fn layout_matches_the_specification()
    {
        assert_eq!(
            (LOCK_LEN, PINNED_LEN, STORE_HEADER_LEN, REQUEST_HEADER_LEN),
            (91, 104, 105, 108)
        );
        assert_eq!((MAX_STORE_LEN, V1_MAX_STORE_LEN), (8105, 8006));
        assert_eq!(MAX_REQUEST_BODY_LEN, 72_556);
        let [a, b, ..] = fake_keys();
        let revoked = sorted(vec![[9; 16], [7; 16]]);

        // Version 1 of both formats, as before.
        for (magic, bytes) in [
            (b"SRPHENRL", v1_store(&[spec(a)], &revoked)),
            (b"SRPHTREQ", v1_request(&[spec(a)], &revoked)),
        ]
        {
            assert_eq!(bytes.len(), 14 + 2024 + 2 * 16);
            assert_eq!(&bytes[0..8], magic);
            assert_eq!(&bytes[8..10], &1u16.to_le_bytes());
            assert_eq!(&bytes[10..12], &1u16.to_le_bytes());
            assert_eq!(&bytes[12..14], &2u16.to_le_bytes());
            assert_eq!(&bytes[14..1998], &a[..]);
            assert_eq!(&bytes[1998..2002], &(0x3ffeu32 | (1 << 31)).to_le_bytes());
            assert_eq!(&bytes[2002..2006], &0u32.to_le_bytes());
            assert_eq!(&bytes[2006..2019], b"enrolled root");
            assert_eq!(&bytes[2038..2054], &revoked[0]);
            assert_eq!(&bytes[2054..2070], &revoked[1]);
        }

        // The enrolled store's version 2: the lock, then pinned anchors.
        let lock = Lock {
            lock_root: Some(pin(b)),
            ..locked(Enrolment::Signed)
        };
        let bytes = v2_store(&lock, &[machine(a)], &revoked);
        assert_eq!(bytes.len(), 105 + 104 + 2 * 16);
        assert_eq!(&bytes[0..8], b"SRPHENRL");
        assert_eq!(&bytes[8..10], &2u16.to_le_bytes());
        assert_eq!(&bytes[10..12], &1u16.to_le_bytes());
        assert_eq!(&bytes[12..14], &2u16.to_le_bytes());
        assert_eq!(&bytes[14..17], &[1, 1, 1]);
        assert_eq!(&bytes[17..81], &pin(b));
        assert_eq!(&bytes[81..97], &MACHINE);
        assert_eq!(&bytes[97..105], &5u64.to_le_bytes());
        assert_eq!(&bytes[105..169], &pin(a));
        assert_eq!(&bytes[105..121], &key_id(a));
        assert_eq!(&bytes[169..173], &(0x3800u32 | (1 << 31)).to_le_bytes());
        assert_eq!(&bytes[173..177], &2u32.to_le_bytes());
        assert_eq!(&bytes[177..190], b"enrolled root");
        assert_eq!(&bytes[209..225], &revoked[0]);

        // A request's version 2: counts, lock_present, the lock, the lists,
        // then the keys.
        let bytes = request(Some(&lock), &[spec(a)], &revoked, &[b]);
        assert_eq!(bytes.len(), 108 + 2024 + 2 * 16 + 1984);
        assert_eq!(&bytes[0..8], b"SRPHTREQ");
        assert_eq!(&bytes[8..10], &2u16.to_le_bytes());
        assert_eq!(&bytes[10..16], &[1, 0, 2, 0, 1, 0]);
        assert_eq!(bytes[16], 1);
        assert_eq!(&bytes[17..108], &lock.encode());
        assert_eq!(&bytes[108..2092], &a[..]);
        assert_eq!(&bytes[2132..2148], &revoked[0]);
        assert_eq!(&bytes[2164..], &b[..]);
        let bare = request(None, &[], &[], &[]);
        assert_eq!(bare.len(), 108);
        assert!(bare[16..].iter().all(|&byte| byte == 0));
    }

    #[test]
    fn round_trips_each_version()
    {
        let [a, b, c, ..] = fake_keys();
        let revoked = sorted(vec![[9; 16], [7; 16]]);

        let bytes = v1_store(&[spec(a), spec(b)], &revoked);
        let store = EnrolledStore::parse(&bytes).unwrap();
        assert_eq!((store.version(), store.lock(), store.len()), (1, None, 2));
        let entries: Vec<_> = store.entries().collect();
        assert_eq!(entries[0].key, Some(a));
        assert_eq!(entries[1].pin, pin(b));
        assert_eq!(entries[1].key_id, key_id(b));
        assert_eq!(store.entry(&key_id(b)), Some(entries[1]));
        assert_eq!(store.entry(&[9; 16]), None);
        assert_eq!(store.revoked(), revoked.as_slice());
        assert!(store.is_revoked(&[7; 16]) && !store.is_revoked(&key_id(a)));
        assert!(store.holds_pin(&pin(a)) && !store.holds_pin(&pin(c)));

        let lock = Lock {
            lock_root: Some(pin(c)),
            ..locked(Enrolment::Closed)
        };
        let bytes = v2_store(&lock, &[spec(a), machine(b)], &revoked);
        let store = EnrolledStore::parse(&bytes).unwrap();
        assert_eq!((store.version(), store.lock()), (2, Some(lock)));
        let entries: Vec<_> = store.entries().collect();
        assert_eq!(entries.len(), 2);
        assert_eq!(
            (entries[0].pin, entries[0].key, entries[0].machine_local),
            (pin(a), None, false)
        );
        assert_eq!(
            (entries[1].key_id, entries[1].machine_local),
            (key_id(b), true)
        );
        assert_eq!(entries[1].label, "enrolled root");
        assert!(
            store.holds_pin(&pin(c)),
            "lock_root is a pin the store holds"
        );

        let empty = v1_store(&[], &[]);
        assert_eq!(empty.len(), HEADER_LEN);
        let parsed = EnrolledStore::parse(&empty).unwrap();
        assert!(parsed.is_empty() && parsed.version() == 1);
        assert_eq!(EnrolledStore::EMPTY.version(), 0);

        let bytes = request(Some(&lock), &[spec(b)], &revoked, &[a, c]);
        let parsed = TrustRequest::parse(&bytes).unwrap();
        assert_eq!((parsed.version(), parsed.lock()), (2, Some(lock)));
        assert_eq!(parsed.additions().map(|a| a.key).collect::<Vec<_>>(), [b]);
        assert_eq!(parsed.revocations(), revoked.as_slice());
        assert_eq!(parsed.keys(), &[*a, *c]);

        let bytes = v1_request(&[spec(b)], &revoked);
        let parsed = TrustRequest::parse(&bytes).unwrap();
        assert_eq!(
            (parsed.version(), parsed.lock(), parsed.keys().len()),
            (1, None, 0)
        );
        assert_eq!(parsed.revocations(), revoked.as_slice());
    }

    // Defect guarded: a parser that takes a field out of its range, an
    // anchor past the order, a second MACHINE_LOCAL, or a list other than
    // the header gives.
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one refusal per field of both formats, read as a table of the fields"
    )]
    fn refuses_each_malformed_field()
    {
        let [a, b, c, ..] = fake_keys();
        let revoked = sorted(vec![[9; 16], [7; 16]]);

        // Version 1, read by both formats.
        let good = v1_store(&[spec(a), spec(b)], &revoked);
        let refuse = |edit: &dyn Fn(&mut Vec<u8>), error| {
            let mut bytes = good.clone();
            edit(&mut bytes);
            assert_eq!(EnrolledStore::parse(&bytes), Err(error));
            bytes[..8].copy_from_slice(&REQUEST_MAGIC);
            assert_eq!(TrustRequest::parse(&bytes).map(|_| ()), Err(error));
        };
        let anchor = |index: usize, offset: usize| 14 + ANCHOR_LEN * index + offset;
        let usage = PUBLIC_KEY_LEN;
        refuse(&|b| b.truncate(9), EnrolError::Length);
        refuse(&|b| b.truncate(13), EnrolError::Length);
        refuse(
            &|b| {
                b.pop();
            },
            EnrolError::Length,
        );
        refuse(&|b| b.push(0), EnrolError::Length);
        refuse(&|b| b[10] = 3, EnrolError::Length);
        refuse(&|b| b[8] = 3, EnrolError::Version);
        refuse(&|b| b[8] = 0, EnrolError::Version);
        // Bit 10, which no role has.
        refuse(
            &|b| b[anchor(1, usage + 1)] |= 0x40,
            EnrolError::Anchor(StoreError::AnchorUsage),
        );
        refuse(
            &|b| b[anchor(0, usage + 4)] |= 4,
            EnrolError::Anchor(StoreError::AnchorFlags),
        );
        refuse(
            &|b| b[anchor(0, usage + 4)] |= 3,
            EnrolError::Anchor(StoreError::AnchorFlags),
        );
        let machine = MACHINE_ROOT.to_bits().to_le_bytes();
        refuse(
            &|b| b[anchor(0, usage + 4)] |= 2,
            EnrolError::Anchor(StoreError::MachineLocalUsage),
        );
        refuse(
            &|b| {
                for index in [0, 1]
                {
                    b[anchor(index, usage + 4)] |= 2;
                    b[anchor(index, usage)..anchor(index, usage + 4)].copy_from_slice(&machine);
                }
            },
            EnrolError::Anchor(StoreError::MachineLocal),
        );
        refuse(
            &|b| b[anchor(0, usage + 8)] = 0,
            EnrolError::Anchor(StoreError::Label),
        );
        refuse(
            &|b| {
                let first = b[anchor(0, 0)..anchor(1, 0)].to_vec();
                b[anchor(1, 0)..anchor(2, 0)].copy_from_slice(&first);
            },
            EnrolError::AnchorOrder,
        );
        let revoked_at = anchor(2, 0);
        refuse(
            &|b| b[revoked_at..].rotate_left(16),
            EnrolError::RevokedOrder,
        );
        // An anchor's own key id among the revoked ones.
        refuse(
            &|b| {
                let both = sorted(vec![key_id(a), revoked[1]]);
                b[revoked_at..revoked_at + 16].copy_from_slice(&both[0]);
                b[revoked_at + 16..].copy_from_slice(&both[1]);
            },
            EnrolError::RevokedAnchor,
        );

        // The enrolled store's version 2.
        let good = v2_store(&locked(Enrolment::Signed), &[spec(a), spec(b)], &revoked);
        let refuse = |edit: &dyn Fn(&mut Vec<u8>), error| {
            let mut bytes = good.clone();
            edit(&mut bytes);
            assert_eq!(EnrolledStore::parse(&bytes), Err(error));
        };
        let pinned_at = |index: usize, offset: usize| 105 + PINNED_LEN * index + offset;
        refuse(&|b| b.truncate(104), EnrolError::Length);
        refuse(&|b| b.push(0), EnrolError::Length);
        refuse(&|b| b[14] = 2, EnrolError::Lock);
        refuse(&|b| b[15] = 3, EnrolError::Lock);
        refuse(&|b| b[16] = 2, EnrolError::Lock);
        refuse(
            &|b| b[pinned_at(0, 68)] = 3,
            EnrolError::Anchor(StoreError::AnchorFlags),
        );
        refuse(
            &|b| b[pinned_at(1, 68)] = 2,
            EnrolError::Anchor(StoreError::MachineLocalUsage),
        );
        refuse(
            &|b| {
                for index in [0, 1]
                {
                    b[pinned_at(index, 68)] = 2;
                    b[pinned_at(index, 64)..pinned_at(index, 68)].copy_from_slice(&machine);
                }
            },
            EnrolError::Anchor(StoreError::MachineLocal),
        );
        refuse(
            &|b| b[pinned_at(1, 72)] = 0,
            EnrolError::Anchor(StoreError::Label),
        );
        refuse(
            &|b| b[pinned_at(0, 0)..pinned_at(2, 0)].rotate_left(104),
            EnrolError::AnchorOrder,
        );
        refuse(
            &|b| {
                let at = pinned_at(2, 0);
                let both = sorted(vec![key_id(b_key()), revoked[1]]);
                b[at..at + 16].copy_from_slice(&both[0]);
                b[at + 16..at + 32].copy_from_slice(&both[1]);
            },
            EnrolError::RevokedAnchor,
        );
        // A zero lock_root reads as none; any other is a pin.
        let none = EnrolledStore::parse(&good).unwrap().lock().unwrap();
        assert_eq!(none.lock_root, None);

        // A request's version 2.
        let good = request(Some(&locked(Enrolment::Signed)), &[spec(c)], &[], &[a, b]);
        let refuse = |edit: &dyn Fn(&mut Vec<u8>), error| {
            let mut bytes = good.clone();
            edit(&mut bytes);
            assert_eq!(TrustRequest::parse(&bytes).map(|_| ()), Err(error));
        };
        refuse(&|b| b.truncate(107), EnrolError::Length);
        refuse(
            &|b| {
                b.pop();
            },
            EnrolError::Length,
        );
        refuse(&|b| b[16] = 2, EnrolError::Lock);
        refuse(&|b| b[17] = 2, EnrolError::Lock);
        // An absent lock field holds nothing.
        refuse(&|b| b[16] = 0, EnrolError::Lock);
        let keys_at = 108 + ANCHOR_LEN;
        refuse(
            &|b| b[keys_at..].rotate_left(PUBLIC_KEY_LEN),
            EnrolError::KeyOrder,
        );
        refuse(
            &|b| {
                let first = b[keys_at..keys_at + PUBLIC_KEY_LEN].to_vec();
                b[keys_at + PUBLIC_KEY_LEN..].copy_from_slice(&first);
            },
            EnrolError::KeyOrder,
        );

        // Each magic is the other format's refusal, and the trust store's
        // is neither.
        let good = v1_store(&[spec(a)], &[]);
        let mut as_request = good.clone();
        as_request[..8].copy_from_slice(&REQUEST_MAGIC);
        assert_eq!(EnrolledStore::parse(&as_request), Err(EnrolError::Magic));
        assert_eq!(
            TrustRequest::parse(&good).map(|_| ()),
            Err(EnrolError::Magic)
        );
        let mut trust_store = good;
        trust_store[..8].copy_from_slice(b"SRPHTRST");
        assert_eq!(EnrolledStore::parse(&trust_store), Err(EnrolError::Magic));
    }

    fn b_key() -> &'static PublicKey
    {
        &fake_keys()[1]
    }

    // Defect guarded: a store past its version's bound taken, or a request
    // of version 1 refused for a length version 2 bounds.
    #[test]
    fn each_version_is_held_to_its_bound()
    {
        let specs: Vec<_> = (0u8..17)
            .map(|n| -> &PublicKey { crate::testutil::leak([n; PUBLIC_KEY_LEN]) })
            .map(spec)
            .collect();
        let mut specs = specs;
        specs.sort_by_key(|s| key_id(s.key));
        let many = ids(397, 0xee);

        // Version 1 of the store: 3 anchors and 120 key ids.
        let mut out = vec![0u8; 64 * 1024];
        assert_eq!(
            EnrolledStore::encode_v1(&specs[..4], &[], &mut out),
            Err(EncodeError::Store)
        );
        assert_eq!(
            EnrolledStore::encode_v1(&[], &many[..121], &mut out),
            Err(EncodeError::Store)
        );
        EnrolledStore::encode_v1(&specs[..3], &many[..120], &mut out).unwrap();
        let mut past = v1_request(&specs[..4], &[]);
        TrustRequest::parse(&past).unwrap();
        past[..8].copy_from_slice(&STORE_MAGIC);
        assert_eq!(EnrolledStore::parse(&past), Err(EnrolError::Bound));

        // Version 2 of the store: 16 and 396, 8,105 bytes at both.
        let lock = locked(Enrolment::Console);
        let full = v2_store(&lock, &specs[..16], &many[..396]);
        assert_eq!(full.len(), MAX_STORE_LEN);
        EnrolledStore::parse(&full).unwrap();
        let pins: Vec<_> = specs.iter().map(pinned).collect();
        assert_eq!(
            EnrolledStore::encode(&lock, &pins, &[], &mut out),
            Err(EncodeError::Store)
        );
        assert_eq!(
            EnrolledStore::encode(&lock, &[], &many, &mut out),
            Err(EncodeError::Store)
        );
        let mut past = full[..STORE_HEADER_LEN].to_vec();
        past[10..14].copy_from_slice(&[17, 0, 0, 0]);
        for p in &pins
        {
            let mut raw = [0u8; PINNED_LEN];
            put_pinned(&mut Writer::new(&mut raw), p).unwrap();
            past.extend_from_slice(&raw);
        }
        assert_eq!(EnrolledStore::parse(&past), Err(EnrolError::Bound));

        // Version 2 of the request: 16, 396 and 17; version 1 has none.
        let keys: Vec<_> = specs.iter().map(|s| s.key).collect();
        let full = request(None, &specs[..16], &many[..396], &keys);
        TrustRequest::parse(&full).unwrap();
        assert_eq!(full.len(), MAX_REQUEST_BODY_LEN);
        for (anchors, revoked, keys) in [
            (&specs[..], &many[..396], &keys[..]),
            (&specs[..16], &many[..], &keys[..]),
        ]
        {
            assert_eq!(
                TrustRequest::encode(None, anchors, revoked, keys, &mut vec![0; 128 * 1024]),
                Err(EncodeError::Store)
            );
        }
        // A request of version 2 past a bound, written by hand.
        let mut past = request(None, &[], &many[..396], &[]);
        past[12..14].copy_from_slice(&397u16.to_le_bytes());
        past.extend_from_slice(&[0xff; 16]);
        assert_eq!(
            TrustRequest::parse(&past).map(|_| ()),
            Err(EnrolError::Bound)
        );
        TrustRequest::parse(&v1_request(&specs, &many)).unwrap();
    }

    #[test]
    fn encoder_refuses_what_the_parser_refuses()
    {
        let [a, b, ..] = fake_keys();
        let lock = Lock::NONE;
        let refuse = |anchors: &[AnchorSpec<'static>], revoked: &[KeyId]| {
            let mut out = vec![0u8; 32 * 1024];
            let pins: Vec<_> = anchors.iter().map(pinned).collect();
            assert_eq!(
                EnrolledStore::encode(&lock, &pins, revoked, &mut out),
                Err(EncodeError::Store)
            );
            assert_eq!(
                EnrolledStore::encode_v1(anchors, revoked, &mut out),
                Err(EncodeError::Store)
            );
            assert_eq!(
                TrustRequest::encode(None, anchors, revoked, &[], &mut out),
                Err(EncodeError::Store)
            );
            assert_eq!(
                TrustRequest::encode_v1(anchors, revoked, &mut out),
                Err(EncodeError::Store)
            );
        };
        for label in ["", "abcdefghijklmnopqrstuvwxyz0123456", "a\0b"]
        {
            refuse(&[AnchorSpec { label, ..spec(a) }], &[]);
        }
        refuse(
            &[AnchorSpec {
                local: true,
                ..machine(a)
            }],
            &[],
        );
        refuse(&[machine(a), machine(b)], &[]);
        refuse(&[spec(b), spec(a)], &[]);
        refuse(&[spec(a), spec(a)], &[]);
        refuse(&[], &[[2; 16], [1; 16]]);
        refuse(&[], &[[1; 16], [1; 16]]);
        refuse(&[spec(a)], &[key_id(a)]);
        let mut out = vec![0u8; 32 * 1024];
        assert_eq!(
            TrustRequest::encode(None, &[], &[], &[b, a], &mut out),
            Err(EncodeError::Store)
        );
        let mut out = vec![0u8; REQUEST_HEADER_LEN + ANCHOR_LEN - 1];
        assert_eq!(
            TrustRequest::encode(None, &[spec(a)], &[], &[], &mut out),
            Err(EncodeError::BufferTooSmall)
        );
        assert_eq!(
            EnrolledStore::encoded_len(VERSION, 65_536, 0),
            Err(EncodeError::TooLong)
        );
        assert_eq!(
            TrustRequest::encoded_len(0, 0, 65_536),
            Err(EncodeError::TooLong)
        );
    }

    // Defect guarded: a key file taken whose SHA-512 is not the pin, or of
    // another length.
    #[test]
    fn a_key_file_is_used_only_when_its_sha512_is_the_pin()
    {
        let [a, b, ..] = fake_keys();
        assert!(key_file_matches(&pin(a), a));
        assert_eq!(key_file_key(&pin(a), a), Some(a));
        assert!(!key_file_matches(&pin(a), b));
        assert!(!key_file_matches(&pin(a), &a[..KEY_FILE_LEN - 1]));
        let mut longer = a.to_vec();
        longer.push(0);
        assert!(!key_file_matches(&pin(a), &longer));
        assert_eq!(key_file_key(&pin(a), &longer), None);
        let mut changed = *a;
        changed[KEY_FILE_LEN - 1] ^= 1;
        assert!(!key_file_matches(&pin(a), &changed));
        assert_eq!(pin_key_id(&pin(a)), key_id(a));
    }

    #[test]
    fn the_effective_lock_is_the_stricter_of_both()
    {
        let builtin = BuiltinLock {
            secure_boot_required: true,
            ..BuiltinLock::NONE
        };
        assert_eq!(Lock::effective(builtin, None), builtin);
        let variable = Lock {
            level: BuiltinLock {
                enrolment: Enrolment::Closed,
                ..BuiltinLock::NONE
            },
            ..Lock::NONE
        };
        assert_eq!(
            Lock::effective(builtin, Some(&variable)),
            BuiltinLock {
                secure_boot_required: true,
                enrolment: Enrolment::Closed,
                debug_knobs_refused: false,
            }
        );
        let lock = locked(Enrolment::Signed);
        assert_eq!(Lock::decode(&lock.encode()), Some(lock));
    }

    /// A kernel image signed by `key`.
    fn kernel(key: &Key) -> Vec<u8>
    {
        let body = b"kernel image";
        object(
            body,
            &[record(key, &[], attrs(body, &[Role::Kernel], b"kernel", 3))],
        )
    }

    const KERNEL: Expectation<'static> = Expectation {
        roles: RoleSet::of(&[Role::Kernel]),
        name: b"kernel",
        arch: Arch::X86_64,
    };

    fn merged(builtin: &TrustStore<'_>, enrolled: &[u8], held: &[&PublicKey]) -> Vec<u8>
    {
        let enrolled = EnrolledStore::parse(enrolled).unwrap();
        let held: Vec<_> = held.iter().map(|key| HeldKey::new(key)).collect();
        let mut out = vec![0u8; merged_len(builtin, &enrolled, &held).unwrap()];
        let lock = Lock::effective(builtin.lock(), enrolled.lock().as_ref());
        assert_eq!(
            merge(builtin, &enrolled, lock, &held, &mut out),
            Ok(out.len())
        );
        out
    }

    // Defect guarded: an enrolled anchor that does not verify the boot, a
    // pinned anchor used under a key whose SHA-512 is not its pin, a
    // revocation from the enrolled store that the built-in anchor survives,
    // a merged floor other than the built-in one, or a lock other than the
    // effective one.
    #[test]
    fn the_merged_store_unites_both_and_a_revocation_beats_an_anchor()
    {
        let k = keys();
        let builtin_bytes = store(3, &[(&k.root, SIGNING_ROOT)], &[[7; 16]]);
        let builtin = TrustStore::parse(&builtin_bytes).unwrap();
        let second = &k.second_root.public;

        for enrolled in [
            v1_store(&[signing(second)], &[[5; 16]]),
            v2_store(
                &locked(Enrolment::Signed),
                &[signing(leak_key(second))],
                &[[5; 16]],
            ),
        ]
        {
            let bytes = merged(&builtin, &enrolled, &[second]);
            let store = TrustStore::parse(&bytes).unwrap();
            assert_eq!(store.security_floor(), 3);
            assert_eq!(store.anchors().count(), 2);
            assert!(store.anchor(&k.root.id()).is_some());
            assert!(store.anchor(&k.second_root.id()).is_some());
            assert_eq!(store.revoked(), &[[5; 16], [7; 16]]);
            verify(&kernel(&k.root), &store, &KERNEL).unwrap();
            verify(&kernel(&k.second_root), &store, &KERNEL).unwrap();
            assert_eq!(
                verify(&kernel(&k.stranger), &store, &KERNEL).map(|_| ()),
                Err(VerifyRefusal::Untrusted)
            );
        }
        // The effective lock: the variable's stricter fields.
        let enrolled = v2_store(&locked(Enrolment::Signed), &[], &[]);
        let store_bytes = merged(&builtin, &enrolled, &[]);
        let store = TrustStore::parse(&store_bytes).unwrap();
        assert_eq!(store.lock(), locked(Enrolment::Signed).level);

        // A pinned anchor with no key, or with a key of another pin, is left
        // out; the revocations stay.
        let enrolled = v2_store(&Lock::NONE, &[signing(leak_key(second))], &[[5; 16]]);
        for held in [&[][..], &[&k.stranger.public][..]]
        {
            let bytes = merged(&builtin, &enrolled, held);
            let store = TrustStore::parse(&bytes).unwrap();
            assert_eq!(store.anchors().count(), 1);
            assert_eq!(store.revoked(), &[[5; 16], [7; 16]]);
            assert_eq!(
                verify(&kernel(&k.second_root), &store, &KERNEL).map(|_| ()),
                Err(VerifyRefusal::Untrusted)
            );
        }

        // The enrolled store revokes the built-in root.
        let bytes = merged(&builtin, &v1_store(&[signing(second)], &[k.root.id()]), &[]);
        let store = TrustStore::parse(&bytes).unwrap();
        assert_eq!(
            verify(&kernel(&k.root), &store, &KERNEL).map(|_| ()),
            Err(VerifyRefusal::Failed(RecordFailure::Revoked))
        );
        verify(&kernel(&k.second_root), &store, &KERNEL).unwrap();

        // A key id both hold: one anchor, the built-in one.
        let narrow = AnchorSpec {
            usage: Usage {
                roles: RoleSet::of(&[Role::Data]),
                certify: false,
            },
            ..spec(&k.root.public)
        };
        let bytes = merged(&builtin, &v1_store(&[narrow], &[[7; 16]]), &[]);
        let store = TrustStore::parse(&bytes).unwrap();
        assert_eq!(store.anchors().count(), 1);
        assert_eq!(
            store.anchor(&k.root.id()).map(|a| a.usage),
            Some(SIGNING_ROOT)
        );
        assert_eq!(store.revoked(), &[[7; 16]]);

        // Nothing enrolled: the built-in store, byte for byte.
        let mut out = merged(&builtin, &v1_store(&[], &[]), &[]);
        assert_eq!(out, builtin_bytes);
        assert_eq!(
            merge(
                &builtin,
                &EnrolledStore::EMPTY,
                BuiltinLock::NONE,
                &[],
                &mut out[..20]
            ),
            Err(EncodeError::BufferTooSmall)
        );

        // A MACHINE_LOCAL anchor in each store does not merge.
        let mut ml = vec![0u8; TrustStore::encoded_len(1, 0).unwrap()];
        TrustStore::encode(
            0,
            BuiltinLock::NONE,
            &[machine(&k.root.public)],
            &[],
            &mut ml,
        )
        .unwrap();
        let builtin = TrustStore::parse(&ml).unwrap();
        let enrolled = v1_store(&[machine(second)], &[]);
        let enrolled = EnrolledStore::parse(&enrolled).unwrap();
        let mut out = vec![0u8; merged_len(&builtin, &enrolled, &[]).unwrap()];
        assert_eq!(
            merge(&builtin, &enrolled, BuiltinLock::NONE, &[], &mut out),
            Err(EncodeError::Store)
        );
    }

    fn leak_key(key: &PublicKey) -> &'static PublicKey
    {
        crate::testutil::leak(*key)
    }

    /// Apply `request` to `enrolled` (none: no variable); the new store, if
    /// any, parsed back.
    fn applied(
        builtin: &TrustStore<'_>,
        enrolled: Option<&[u8]>,
        request: &[u8],
        boot: Boot<'_>,
    ) -> (Result<Applied, ApplyError>, Vec<u8>)
    {
        let enrolled = enrolled.map_or(EnrolledStore::EMPTY, |bytes| {
            EnrolledStore::parse(bytes).unwrap()
        });
        let request = TrustRequest::parse(request).unwrap();
        let mut out = vec![0u8; MAX_STORE_LEN];
        let result = apply(builtin, &enrolled, &request, boot, &mut out);
        match result
        {
            Ok(Applied { len: Some(len), .. }) =>
            {
                out.truncate(len);
                EnrolledStore::parse(&out).unwrap();
            }
            _ => out.clear(),
        }
        (result, out)
    }

    const NO_ENTROPY: Boot<'static> = Boot {
        resolved: &[],
        machine_id: None,
    };

    const ENTROPY: Boot<'static> = Boot {
        resolved: &[],
        machine_id: Some(MACHINE),
    };

    fn changed(
        len: usize,
        version: u16,
        (added, removed, revoked): (usize, usize, usize),
    ) -> Applied
    {
        Applied {
            len: Some(len),
            version,
            added,
            removed,
            revoked,
            lock: LockChange::default(),
            restored: 0,
        }
    }

    // Defect guarded: a replayed request that changes the store, a revoked
    // key id enrolled again, a revoked enrolled anchor left in the anchor
    // area, or a request past the bound applied in part; on a machine with
    // no entropy, the store left at version 1.
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one sequence of requests, each applied to the store the step before wrote"
    )]
    fn a_request_adds_revokes_and_never_enrols_a_revoked_id()
    {
        let [k1, k2, k3, k4, k5] = fake_keys();
        let root = keys().root.id();
        let builtin_bytes = store(0, &[(&keys().root, ROOT)], &[key_id(k5)]);
        let builtin = TrustStore::parse(&builtin_bytes).unwrap();

        for (boot, version) in [(NO_ENTROPY, VERSION_1), (ENTROPY, VERSION)]
        {
            let anchor_len = if version == VERSION
            {
                PINNED_LEN
            }
            else
            {
                ANCHOR_LEN
            };
            let header = if version == VERSION
            {
                STORE_HEADER_LEN
            }
            else
            {
                HEADER_LEN
            };
            let add_a = request(None, &[spec(k1)], &[], &[]);
            let (result, one) = applied(&builtin, None, &add_a, boot);
            assert_eq!(result, Ok(changed(header + anchor_len, version, (1, 0, 0))));
            let parsed = EnrolledStore::parse(&one).unwrap();
            assert_eq!(parsed.version(), version);
            if version == VERSION
            {
                assert_eq!(
                    parsed.lock(),
                    Some(Lock {
                        machine_id: MACHINE,
                        ..Lock::NONE
                    })
                );
            }
            // The same request again changes nothing, nor does adding the
            // built-in root, a key id the built-in store revokes, or nothing;
            // a version-1 request reads alike.
            for again in [
                add_a.clone(),
                v1_request(&[spec(k1)], &[]),
                request(None, &[spec(&keys().root.public)], &[], &[]),
                request(None, &[spec(k5)], &[], &[]),
                request(None, &[], &[], &[]),
            ]
            {
                let (result, _) = applied(&builtin, Some(&one), &again, boot);
                assert!(result.unwrap().changes_nothing());
            }

            // Revoking the enrolled root removes it and keeps its id revoked.
            let revoke_a = request(None, &[], &[key_id(k1)], &[]);
            let (result, none) = applied(&builtin, Some(&one), &revoke_a, boot);
            assert_eq!(result, Ok(changed(header + 16, version, (0, 1, 1))));
            assert!(
                applied(&builtin, Some(&none), &revoke_a, boot)
                    .0
                    .unwrap()
                    .changes_nothing()
            );
            // It is never enrolled again.
            assert!(
                applied(&builtin, Some(&none), &add_a, boot)
                    .0
                    .unwrap()
                    .changes_nothing()
            );

            // A rotation: a new root added and the built-in one revoked.
            let rotate = request(None, &[spec(k2)], &sorted(vec![root, key_id(k1)]), &[]);
            let (result, rotated) = applied(&builtin, Some(&none), &rotate, boot);
            assert_eq!(
                result,
                Ok(changed(header + anchor_len + 32, version, (1, 0, 1)))
            );
            let rotated = EnrolledStore::parse(&rotated).unwrap();
            assert!(rotated.is_revoked(&root) && rotated.is_revoked(&key_id(k1)));
            assert!(rotated.entry(&key_id(k2)).is_some());
        }

        // Version 1's bound: a fourth anchor is refused whole; revoking one
        // of the three makes room for it.
        let three = v1_store(&[spec(k1), spec(k2), spec(k3)], &[]);
        let fourth = request(None, &[spec(k4)], &[[1; 16]], &[]);
        assert_eq!(
            applied(&builtin, Some(&three), &fourth, NO_ENTROPY).0,
            Err(ApplyError::Bound {
                anchors: 4,
                revoked: 1
            })
        );
        let swap = request(None, &[spec(k4)], &[key_id(k3)], &[]);
        let (result, swapped) = applied(&builtin, Some(&three), &swap, NO_ENTROPY);
        assert!(matches!(
            result,
            Ok(Applied {
                added: 1,
                removed: 1,
                revoked: 1,
                ..
            })
        ));
        let swapped = EnrolledStore::parse(&swapped).unwrap();
        assert_eq!(swapped.len(), 3);
        assert!(swapped.entry(&key_id(k3)).is_none() && swapped.entry(&key_id(k4)).is_some());
        // With entropy the result is version 2, whose bound admits it.
        let (result, four) = applied(&builtin, Some(&three), &fourth, ENTROPY);
        assert_eq!(result.unwrap().version, VERSION);
        assert_eq!(EnrolledStore::parse(&four).unwrap().len(), 4);

        // 397 revoked key ids are refused whole by version 2; 121 by version 1.
        let many = ids(397, 0xee);
        assert_eq!(
            applied(&builtin, None, &v1_request(&[], &many), ENTROPY).0,
            Err(ApplyError::Bound {
                anchors: 0,
                revoked: 397
            })
        );
        assert_eq!(
            applied(
                &builtin,
                None,
                &request(None, &[], &many[..121], &[]),
                NO_ENTROPY
            )
            .0,
            Err(ApplyError::Bound {
                anchors: 0,
                revoked: 121
            })
        );
        assert!(matches!(
            applied(
                &builtin,
                None,
                &request(None, &[], &many[..396], &[]),
                ENTROPY
            )
            .0,
            Ok(Applied { revoked: 396, .. })
        ));

        // A second MACHINE_LOCAL is refused.
        let one_ml = v1_store(&[machine(k1)], &[]);
        assert_eq!(
            applied(
                &builtin,
                Some(&one_ml),
                &request(None, &[machine(k2)], &[], &[]),
                ENTROPY
            )
            .0,
            Err(ApplyError::MachineLocal)
        );

        // A buffer short of the new store.
        let add = request(None, &[spec(k1)], &[], &[]);
        let parsed = TrustRequest::parse(&add).unwrap();
        let mut short = [0u8; HEADER_LEN];
        assert_eq!(
            apply(
                &builtin,
                &EnrolledStore::EMPTY,
                &parsed,
                NO_ENTROPY,
                &mut short
            ),
            Err(ApplyError::Encode(EncodeError::BufferTooSmall))
        );
    }

    // Defect guarded: a lock loosened without lock_root, by a request of
    // another machine or generation, or replayed; a tightening that names a
    // variable; a lock written to a store that stays at version 1.
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one sequence of lock requests, each applied to the store the step before wrote"
    )]
    fn the_lock_changes_as_its_rules_allow()
    {
        let [k1, k2, root_key, other_root, _] = fake_keys();
        let builtin_bytes = store(0, &[(&keys().root, ROOT)], &[]);
        let builtin = TrustStore::parse(&builtin_bytes).unwrap();
        let current = Lock {
            lock_root: Some(pin(root_key)),
            ..locked(Enrolment::Signed)
        };
        let enrolled = v2_store(&current, &[spec(k1)], &[]);
        let level = |enrolment| BuiltinLock {
            secure_boot_required: true,
            enrolment,
            debug_knobs_refused: true,
        };
        let asked = |level, lock_root, machine_id, generation| Lock {
            level,
            lock_root,
            machine_id,
            generation,
        };

        // A tightening names no variable, and keeps machine_id and
        // generation.
        let tighten = request(
            Some(&asked(
                level(Enrolment::Closed),
                Some(pin(root_key)),
                [0; 16],
                0,
            )),
            &[],
            &[],
            &[],
        );
        let (result, out) = applied(&builtin, Some(&enrolled), &tighten, ENTROPY);
        let result = result.unwrap();
        assert_eq!(
            result.lock,
            LockChange {
                tightened: true,
                loosened: false,
                root_set: false
            }
        );
        assert_eq!(
            EnrolledStore::parse(&out).unwrap().lock(),
            Some(Lock {
                level: level(Enrolment::Closed),
                ..current
            })
        );
        let named = request(
            Some(&asked(
                level(Enrolment::Closed),
                Some(pin(root_key)),
                MACHINE,
                5,
            )),
            &[],
            &[],
            &[],
        );
        assert_eq!(
            applied(&builtin, Some(&enrolled), &named, ENTROPY).0,
            Err(ApplyError::Lock(LockError::Named))
        );

        // A loosening names this variable, and raises the generation; its
        // replay changes nothing.
        let loosen = request(
            Some(&asked(
                level(Enrolment::Console),
                Some(pin(root_key)),
                MACHINE,
                5,
            )),
            &[],
            &[],
            &[],
        );
        let (result, loosened) = applied(&builtin, Some(&enrolled), &loosen, ENTROPY);
        assert!(result.unwrap().lock.loosened);
        let lock = EnrolledStore::parse(&loosened).unwrap().lock().unwrap();
        assert_eq!(
            (lock.level.enrolment, lock.generation),
            (Enrolment::Console, 6)
        );
        assert!(
            applied(&builtin, Some(&loosened), &loosen, ENTROPY)
                .0
                .unwrap()
                .changes_nothing()
        );
        // Tightened again since, the old loosening is stale.
        let retight = v2_store(
            &Lock {
                generation: 6,
                ..current
            },
            &[spec(k1)],
            &[],
        );
        assert_eq!(
            applied(&builtin, Some(&retight), &loosen, ENTROPY).0,
            Err(ApplyError::Lock(LockError::Stale))
        );
        let elsewhere = request(
            Some(&asked(
                level(Enrolment::Console),
                Some(pin(root_key)),
                [1; 16],
                5,
            )),
            &[],
            &[],
            &[],
        );
        assert_eq!(
            applied(&builtin, Some(&enrolled), &elsewhere, ENTROPY).0,
            Err(ApplyError::Lock(LockError::Stale))
        );
        // Replacing or clearing lock_root loosens.
        for root in [Some(pin(other_root)), None]
        {
            let swap = request(
                Some(&asked(current.level, root, MACHINE, 5)),
                &[],
                &[],
                &[other_root],
            );
            let (result, _) = applied(&builtin, Some(&enrolled), &swap, ENTROPY);
            assert!(result.unwrap().lock.loosened);
        }
        // With no lock_root nothing loosens.
        let rootless = v2_store(&locked(Enrolment::Signed), &[], &[]);
        assert_eq!(
            applied(&builtin, Some(&rootless), &loosen, ENTROPY).0,
            Err(ApplyError::Lock(LockError::NoLockRoot))
        );
        // The generation cannot wrap.
        let last = v2_store(
            &Lock {
                generation: u64::MAX,
                ..current
            },
            &[],
            &[],
        );
        let at_last = request(
            Some(&asked(
                level(Enrolment::Console),
                Some(pin(root_key)),
                MACHINE,
                u64::MAX,
            )),
            &[],
            &[],
            &[],
        );
        assert_eq!(
            applied(&builtin, Some(&last), &at_last, ENTROPY).0,
            Err(ApplyError::Lock(LockError::Generation))
        );

        // Setting lock_root needs its key: carried, or resolved this boot.
        let set_root = request(
            Some(&asked(BuiltinLock::NONE, Some(pin(k2)), [0; 16], 0)),
            &[],
            &[],
            &[],
        );
        assert_eq!(
            applied(&builtin, None, &set_root, ENTROPY).0,
            Err(ApplyError::Lock(LockError::RootKey))
        );
        let resolved = [pin(k2)];
        let (result, out) = applied(
            &builtin,
            None,
            &set_root,
            Boot {
                resolved: &resolved,
                machine_id: Some(MACHINE),
            },
        );
        assert!(result.unwrap().lock.root_set);
        assert_eq!(
            EnrolledStore::parse(&out)
                .unwrap()
                .lock()
                .unwrap()
                .lock_root,
            Some(pin(k2))
        );
        let carried = request(
            Some(&asked(BuiltinLock::NONE, Some(pin(k2)), [0; 16], 0)),
            &[],
            &[],
            &[k2],
        );
        assert!(
            applied(&builtin, None, &carried, ENTROPY)
                .0
                .unwrap()
                .lock
                .root_set
        );
        // Without entropy the store stays at version 1, which holds no lock.
        assert_eq!(
            applied(&builtin, None, &carried, NO_ENTROPY).0,
            Err(ApplyError::Lock(LockError::Unwritable))
        );
        // A lock field that changes nothing is not a change.
        let same = request(
            Some(&asked(current.level, current.lock_root, [0; 16], 0)),
            &[],
            &[],
            &[],
        );
        assert!(
            applied(&builtin, Some(&enrolled), &same, ENTROPY)
                .0
                .unwrap()
                .changes_nothing()
        );
    }

    // Defect guarded: a restore counted for a pin the store does not hold or
    // whose key file resolved, which would make a replay change something.
    // Defect guarded: a machine_id that is the draw itself, so the variable
    // and the log would reveal entropy the boot also seeds the pool with; or
    // one that two draws share.
    #[test]
    fn a_machine_id_hashes_the_draw_under_its_domain()
    {
        let draw = [7u8; 32];
        let id = machine_id(&draw);
        let mut expected = crypto::Sha512::new();
        expected.update(b"seraph enrolled store machine_id");
        expected.update(&draw);
        assert_eq!(id.as_slice(), &expected.finalize()[..MACHINE_ID_LEN]);
        assert_ne!(id.as_slice(), &draw[..MACHINE_ID_LEN]);
        assert_ne!(id, machine_id(&[8u8; 32]));
    }

    #[test]
    fn a_key_for_a_held_pin_restores_its_key_file()
    {
        let [k1, k2, root_key, ..] = fake_keys();
        let builtin_bytes = store(0, &[(&keys().root, ROOT)], &[]);
        let builtin = TrustStore::parse(&builtin_bytes).unwrap();
        let lock = Lock {
            lock_root: Some(pin(root_key)),
            ..Lock::NONE
        };
        let enrolled = v2_store(&lock, &[spec(k1)], &[]);
        let restore = request(None, &[], &[], &[k1, k2, root_key]);
        let (result, out) = applied(&builtin, Some(&enrolled), &restore, ENTROPY);
        let result = result.unwrap();
        assert_eq!((result.len, result.restored), (None, 2));
        assert!(out.is_empty() && !result.changes_nothing());
        let resolved = [pin(k1), pin(root_key)];
        let boot = Boot {
            resolved: &resolved,
            machine_id: None,
        };
        assert!(
            applied(&builtin, Some(&enrolled), &restore, boot)
                .0
                .unwrap()
                .changes_nothing()
        );
        // A version-1 store holds its keys: nothing to restore.
        let v1 = v1_store(&[spec(k1)], &[]);
        assert!(
            applied(&builtin, Some(&v1), &restore, NO_ENTROPY)
                .0
                .unwrap()
                .changes_nothing()
        );
    }

    fn with(added: usize, revoked: usize, lock: LockChange) -> Applied
    {
        Applied {
            len: Some(1),
            version: VERSION,
            added,
            removed: 0,
            revoked,
            lock,
            restored: 0,
        }
    }

    const TIGHTEN: LockChange = LockChange {
        tightened: true,
        loosened: false,
        root_set: false,
    };

    const SET_ROOT: LockChange = LockChange {
        tightened: true,
        loosened: false,
        root_set: true,
    };

    const LOOSEN: LockChange = LockChange {
        tightened: false,
        loosened: true,
        root_set: false,
    };

    // Defect guarded: a change authorized by what docs/signing.md § Trust
    // Store, Requests under the lock, does not let authorize it.
    #[test]
    fn each_change_needs_its_own_authorization()
    {
        use Authority::{Console, Enrolment as Signed, LockRoot, None as Nothing};
        use Enrolment::{Closed, Console as AtConsole, Signed as OnlySigned};
        let none = LockChange::default();
        let cases = [
            // An anchor added.
            (with(1, 0, none), AtConsole, Console, Ok(())),
            (with(1, 0, none), AtConsole, Signed, Ok(())),
            (with(1, 0, none), OnlySigned, Signed, Ok(())),
            (
                with(1, 0, none),
                OnlySigned,
                Console,
                Err(Refusal::Signature),
            ),
            (with(1, 0, none), Closed, Signed, Err(Refusal::Closed)),
            (with(1, 0, none), Closed, Console, Err(Refusal::Closed)),
            (
                with(1, 0, none),
                AtConsole,
                Nothing,
                Err(Refusal::Signature),
            ),
            // A key id revoked.
            (with(0, 1, none), Closed, Signed, Ok(())),
            (with(0, 1, none), AtConsole, Console, Ok(())),
            (
                with(0, 1, none),
                OnlySigned,
                Console,
                Err(Refusal::Signature),
            ),
            // The lock tightened: at the console only alone.
            (with(0, 0, TIGHTEN), Closed, Console, Ok(())),
            (with(0, 0, TIGHTEN), Closed, Signed, Ok(())),
            (
                with(1, 0, TIGHTEN),
                AtConsole,
                Console,
                Err(Refusal::NotAlone),
            ),
            (with(1, 0, TIGHTEN), AtConsole, Signed, Ok(())),
            (
                with(0, 0, SET_ROOT),
                AtConsole,
                Console,
                Err(Refusal::Signature),
            ),
            (with(0, 0, SET_ROOT), Closed, Signed, Ok(())),
            // The lock loosened: lock_root alone, alone.
            (with(0, 0, LOOSEN), Closed, LockRoot, Ok(())),
            (
                with(0, 0, LOOSEN),
                AtConsole,
                Signed,
                Err(Refusal::LockRoot),
            ),
            (
                with(0, 0, LOOSEN),
                AtConsole,
                Console,
                Err(Refusal::LockRoot),
            ),
            (
                with(0, 1, LOOSEN),
                AtConsole,
                LockRoot,
                Err(Refusal::NotAlone),
            ),
            // A lock_root signature authorizes nothing else.
            (
                with(0, 1, none),
                AtConsole,
                LockRoot,
                Err(Refusal::Signature),
            ),
        ];
        for (applied, enrolment, authority, expected) in cases
        {
            assert_eq!(
                authorize(&applied, enrolment, authority),
                expected,
                "{applied:?} under {enrolment:?} by {authority:?}"
            );
        }
        // Restoring key files needs nothing.
        let restore = Applied {
            len: None,
            restored: 1,
            ..with(0, 0, none)
        };
        assert_eq!(authorize(&restore, Closed, Nothing), Ok(()));
    }

    // Defect guarded: a migration that drops an anchor, a revocation or a
    // flag, writes a lock other than zero with this machine_id, or migrates
    // a store already at version 2.
    #[test]
    fn a_version_1_store_migrates_to_its_pins()
    {
        let [k1, k2, ..] = fake_keys();
        let revoked = sorted(vec![[9; 16], [7; 16]]);
        let v1 = v1_store(&[machine(k1), signing(k2)], &revoked);
        let v1 = EnrolledStore::parse(&v1).unwrap();
        let mut out = vec![0u8; MAX_STORE_LEN];
        let len = migrate(&v1, MACHINE, &mut out).unwrap();
        let expected = v2_store(
            &Lock {
                machine_id: MACHINE,
                ..Lock::NONE
            },
            &[machine(k1), signing(k2)],
            &revoked,
        );
        assert_eq!(&out[..len], expected.as_slice());
        let v2 = EnrolledStore::parse(&expected).unwrap();
        assert_eq!(migrate(&v2, MACHINE, &mut out), Err(EncodeError::Store));
        assert_eq!(
            migrate(&EnrolledStore::EMPTY, MACHINE, &mut out),
            Err(EncodeError::Store)
        );
    }

    #[test]
    fn a_request_is_signed_in_the_enrolment_role_alone_under_a_slot_name()
    {
        assert!(RoleSet::of(&[Role::Enrolment]).is_signable());
        assert!(!RoleSet::of(&[Role::Enrolment, Role::Data]).is_signable());
        assert!(crate::name_is_canonical(REQUEST_NAME));
        assert!(!crate::name_is_install_path(REQUEST_NAME));
    }
}

/// Bounded proofs of the enrolled store's and the trust request's parse
/// (docs/testing.md § Bounded verification, Parser proofs), each on every
/// input up to the bounds its comment states.
///
/// How they compose into the property's checks of [`EnrolledStore::parse`]
/// and [`TrustRequest::parse`] (`property::enrolled_store_holds`,
/// `property::trust_request_holds`). Both parse with `parse_blob`, whose
/// walk of the anchors takes the trust store's step ([`anchor_parts`] or, for
/// a pinned anchor, [`pinned_parts`]; then [`anchor_checks`], [`in_order`],
/// [`one_machine_local`]), proven in `store.rs` with the order of the
/// revoked key ids; here the layout proof shows that the walk starts on the
/// lists and the lock the header gives, the lock proof that the lock is read
/// as its reading does, the cut proof that a pinned anchor is cut where its
/// fields lie, the error proof that a step's refusal becomes the blob's, and
/// the lookup and bound proofs check the revoked lookup and each version's
/// bound. What lies outside the proofs is `parse_blob` and the two `parse`
/// functions, which drive these checks in their order, the lookups' loops
/// over the anchors (`decoded` in `store.rs`, [`decoded_pinned`]), the order
/// of a request's keys, and the SHA-512 key id each anchor and key is walked
/// by, which no proof may stub (docs/coding-standards.md § Proof Harnesses);
/// the fuzz target `objsig`, the replay of the checked-in inputs and the unit
/// tests check them.
#[cfg(kani)]
mod proofs
{
    use super::{
        ANCHOR_LEN, LOCK_LEN, Lists, MAX_ANCHORS, MAX_KEYS, MAX_REVOKED, PINNED_LEN, REQUEST_MAGIC,
        STORE_MAGIC,
    };
    use crate::composite::PUBLIC_KEY_LEN;
    use crate::{KeyId, PublicKey, StoreError, property};

    /// Every key file of another length than 1,984 bytes, under every pin, is
    /// refused by its length before any hash, as the reading does: the empty
    /// file, one of 8 bytes, and one either side of 1,984. Each length is a
    /// constant, so the hash past the length check is never unrolled; a file
    /// of 1,984 bytes is judged by its SHA-512, which no proof unrolls: the
    /// unit tests and the fuzz target, from the `key-file` seed, reach it. No
    /// loop.
    #[kani::proof]
    fn every_key_file_of_another_length_is_refused()
    {
        refused_by_length::<0>();
        refused_by_length::<8>();
        refused_by_length::<{ PUBLIC_KEY_LEN - 1 }>();
        refused_by_length::<{ PUBLIC_KEY_LEN + 1 }>();
    }

    /// Every key file of `N` bytes, under every pin, is refused.
    fn refused_by_length<const N: usize>()
    {
        let bytes: [u8; N] = kani::any();
        assert!(!property::key_file_holds(&kani::any(), &bytes));
    }

    /// Every enrolled store of version 1 of at most 2,055 bytes holds the
    /// layout's contract: 2,055 bytes hold the header (14 bytes), an anchor
    /// (2,024), a revoked key id (16) and one byte more, so a length short of
    /// and past what the counts give and a store laid out are reached. The
    /// version is a constant, so version 2's lock, which the proofs below
    /// take over shorter blobs, is not unrolled over this one, and each magic
    /// is its own proof, which keeps each within the solver's memory. No loop
    /// of its own: the lists are cut by length.
    #[kani::proof]
    #[kani::unwind(9)]
    // The blob's symbolic bytes make some 5 million variables and 40 million
    // clauses. CaDiCaL, Kani's default, took 11.4 GiB of resident memory and
    // 111 s on them, at the edge of the run's 12 GiB; MiniSat 5.3 GiB and 55 s.
    #[kani::solver(minisat)]
    fn every_store_of_version_1_lays_out_as_its_header_says()
    {
        version_1_laid_out(STORE_MAGIC);
    }

    /// Every request of version 1 of at most 2,055 bytes holds the layout's
    /// contract, as the store of version 1 above does; the anchors of a
    /// request of version 2 are cut by the same arithmetic.
    #[kani::proof]
    #[kani::unwind(9)]
    // Some 3 million variables and 23 million clauses: CaDiCaL took 6.9 GiB of
    // resident memory and 55 s on them, MiniSat 3.2 GiB and 33 s.
    #[kani::solver(minisat)]
    fn every_request_of_version_1_lays_out_as_its_header_says()
    {
        version_1_laid_out(REQUEST_MAGIC);
    }

    /// The layout's contract on every blob of version 1 of at most 2,055
    /// bytes under `magic`.
    fn version_1_laid_out(magic: [u8; 8])
    {
        let mut bytes: [u8; 2055] = kani::any();
        bytes[8..10].copy_from_slice(&super::VERSION_1.to_le_bytes());
        laid_out(&bytes, magic);
    }

    /// Every enrolled store of version 2 of at most 226 bytes holds the
    /// layout's contract: 226 bytes hold the header (105 bytes), a pinned
    /// anchor (104), a revoked key id (16) and one byte more, so each refusal
    /// of the lock, a length short of and past what the counts give, and a
    /// store laid out are reached. The loops are the zero checks of
    /// `lock_root`, 64 bytes.
    #[kani::proof]
    #[kani::unwind(66)]
    fn every_store_of_version_2_lays_out_as_its_header_says()
    {
        let mut bytes: [u8; 226] = kani::any();
        bytes[8..10].copy_from_slice(&super::VERSION.to_le_bytes());
        laid_out(&bytes, STORE_MAGIC);
    }

    /// Every request of version 2 of at most 125 bytes holds the layout's
    /// contract: 125 bytes hold the header (108 bytes) with its lock field, a
    /// revoked key id (16) and one byte more, so each refusal of the lock and
    /// `lock_present`, a length short of and past what the counts give, and a
    /// request laid out are reached; its anchors (2,024 bytes each) and
    /// carried keys (1,984) are cut by the same length arithmetic, which the
    /// proof of version 1, the unit tests and the fuzz target reach. The loops
    /// are the zero checks of the lock field, 91 bytes, and of `lock_root`.
    #[kani::proof]
    #[kani::unwind(92)]
    fn every_request_of_version_2_lays_out_as_its_header_says()
    {
        let mut bytes: [u8; 125] = kani::any();
        bytes[8..10].copy_from_slice(&super::VERSION.to_le_bytes());
        laid_out(&bytes, REQUEST_MAGIC);
    }

    /// Every blob of at most 16 bytes, of any version, begun by either
    /// format's magic, holds the layout's contract: each refusal of the magic,
    /// of the version and of a blob shorter than its header is reached, and a
    /// header of version 1 alone laid out. The loops are version 2's lock's,
    /// past a header no such blob holds.
    #[kani::proof]
    #[kani::unwind(92)]
    fn every_short_blob_is_judged_by_its_header()
    {
        let bytes: [u8; 16] = kani::any();
        laid_out(&bytes, either_magic());
    }

    /// Either format's magic.
    fn either_magic() -> [u8; 8]
    {
        if kani::any()
        {
            STORE_MAGIC
        }
        else
        {
            REQUEST_MAGIC
        }
    }

    /// The layout's contract on every prefix of `bytes` under `magic`.
    fn laid_out(bytes: &[u8], magic: [u8; 8])
    {
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        let _ = property::layout_holds(&bytes[..len], magic);
    }

    /// Every lock of 91 bytes is read as its reading does: each flag 0 or 1,
    /// the enrolment 0 to 2, `lock_root` of zeros as none. The loop is the
    /// zero check of `lock_root`, 64 steps.
    #[kani::proof]
    #[kani::unwind(66)]
    fn every_lock_is_read_as_its_fields()
    {
        let bytes: [u8; LOCK_LEN] = kani::any();
        let _ = property::lock_holds(&bytes);
    }

    /// Every pinned anchor is cut into its fields where they lie. No loop.
    #[kani::proof]
    fn every_pinned_anchor_is_cut_into_its_fields()
    {
        let raw: [u8; PINNED_LEN] = kani::any();
        let _ = property::pinned_parts_holds(&raw);
    }

    /// Every error of an anchor's step maps to the error of a blob as the
    /// reading does: `AnchorOrder` to the blob's own, any other within
    /// `Anchor`.
    #[kani::proof]
    fn every_anchor_error_maps_to_the_blobs()
    {
        let errors = [
            StoreError::Length,
            StoreError::Magic,
            StoreError::Version,
            StoreError::Lock,
            StoreError::NoAnchor,
            StoreError::AnchorUsage,
            StoreError::AnchorFlags,
            StoreError::Label,
            StoreError::AnchorOrder,
            StoreError::RevokedOrder,
            StoreError::MachineLocal,
            StoreError::MachineLocalUsage,
        ];
        let index: usize = kani::any();
        kani::assume(index < errors.len());
        let _ = property::anchor_error_holds(errors[index]);
    }

    /// Every key id is found among up to 3 ascending revoked key ids exactly
    /// when it is one of them: 3 ids are two halvings of the binary search,
    /// and the ids before, between and after each are reached.
    #[kani::proof]
    #[kani::unwind(17)]
    fn every_key_id_is_found_revoked_exactly_when_listed()
    {
        let ids: [KeyId; 3] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= ids.len());
        let revoked = &ids[..len];
        kani::assume(revoked.windows(2).all(|pair| pair[0] < pair[1]));
        let lists = Lists {
            revoked,
            ..Lists::EMPTY
        };
        let _ = property::revoked_holds(&lists, &kani::any());
    }

    /// Lists of every count of anchors, pinned anchors, revoked key ids and
    /// keys up to one past version 2's bounds are judged within each format's
    /// and version's bound as the reading does. The counts alone are read,
    /// so lists of zero bytes stand for any.
    #[kani::proof]
    fn every_count_is_judged_against_the_bound()
    {
        static ANCHORS: [[u8; ANCHOR_LEN]; MAX_ANCHORS + 1] = [[0; ANCHOR_LEN]; MAX_ANCHORS + 1];
        static PINNED: [[u8; PINNED_LEN]; MAX_ANCHORS + 1] = [[0; PINNED_LEN]; MAX_ANCHORS + 1];
        static REVOKED: [KeyId; MAX_REVOKED + 1] = [[0; 16]; MAX_REVOKED + 1];
        static KEYS: [PublicKey; MAX_KEYS + 1] = [[0; PUBLIC_KEY_LEN]; MAX_KEYS + 1];
        let anchors: usize = kani::any();
        let pinned: usize = kani::any();
        let revoked: usize = kani::any();
        let keys: usize = kani::any();
        kani::assume(
            anchors <= ANCHORS.len()
                && pinned <= PINNED.len()
                && revoked <= REVOKED.len()
                && keys <= KEYS.len(),
        );
        let lists = Lists {
            anchors: &ANCHORS[..anchors],
            pinned: &PINNED[..pinned],
            revoked: &REVOKED[..revoked],
            keys: &KEYS[..keys],
        };
        let _ = property::bound_holds(kani::any(), kani::any(), &lists);
    }
}
