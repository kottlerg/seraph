// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/objsig/src/store.rs

//! The trust store: the roots a system trusts, the key ids it refuses, the
//! lowest security version it runs, and the lock a build sets
//! ([docs/signing.md](../../../docs/signing.md) § Trust Store).
//!
//! [`TrustStore::parse`] checks the whole blob once and keeps borrowed
//! slices of it; a lookup decodes only the anchor it finds.

use crate::composite::PUBLIC_KEY_LEN;
use crate::wire::{Reader, Writer, concat};
use crate::{EncodeError, KEY_ID_LEN, KeyId, PublicKey, StoreError, Usage, key_id};

/// The magic the store begins with.
pub const MAGIC: [u8; 8] = *b"SRPHTRST";

/// The store format's version: 3, which holds the built-in lock.
pub const VERSION: u16 = 3;

/// The length of the store's header: magic, version, the two counts, the
/// floor and the built-in lock.
pub const HEADER_LEN: usize = 21;

/// The offset of the built-in lock in the header.
pub const LOCK_AT: usize = 18;

/// The length of an anchor's label field.
pub const LABEL_LEN: usize = 32;

/// The length of an anchor: its key, usage, flags and label, 2,024 bytes.
pub const ANCHOR_LEN: usize = PUBLIC_KEY_LEN + 4 + 4 + LABEL_LEN;

/// The anchor flag that marks a root generated on the build machine.
pub const FLAG_LOCAL: u32 = 1;

/// The anchor flag that marks the root of the machine's local signer
/// (docs/signing.md § Trust Store, `MACHINE_LOCAL`): never beside
/// [`FLAG_LOCAL`], and on at most one anchor of a store.
pub const FLAG_MACHINE_LOCAL: u32 = 2;

/// Who may add a root to the enrolled store, in the order of strictness
/// (docs/signing.md § Trust Store, Requests under the lock).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Enrolment
{
    /// A signature in the enrolment role, or the console's confirmation.
    Console,
    /// A signature in the enrolment role alone.
    Signed,
    /// No request adds a root.
    Closed,
}

impl Enrolment
{
    /// The value a lock's byte names: 0, 1 or 2.
    #[must_use]
    pub const fn from_byte(byte: u8) -> Option<Self>
    {
        match byte
        {
            0 => Some(Self::Console),
            1 => Some(Self::Signed),
            2 => Some(Self::Closed),
            _ => None,
        }
    }

    /// The lock's byte for this value.
    #[must_use]
    pub const fn to_byte(self) -> u8
    {
        match self
        {
            Self::Console => 0,
            Self::Signed => 1,
            Self::Closed => 2,
        }
    }

    /// The value's name, as the bootloader logs it.
    #[must_use]
    pub const fn name(self) -> &'static str
    {
        match self
        {
            Self::Console => "console",
            Self::Signed => "signed",
            Self::Closed => "closed",
        }
    }
}

/// The three fields of the lock a build sets, one byte each in the store's
/// header (docs/signing.md § Trust Store, The built-in lock); the enrolled
/// store's lock holds them first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BuiltinLock
{
    /// Refuse a boot whose Secure Boot state is not `on`.
    pub secure_boot_required: bool,
    /// Who may add a root.
    pub enrolment: Enrolment,
    /// Ignore the bootloader's presence-only knobs.
    pub debug_knobs_refused: bool,
}

impl BuiltinLock
{
    /// The least lock: nothing required, enrolment at the console.
    pub const NONE: Self = Self {
        secure_boot_required: false,
        enrolment: Enrolment::Console,
        debug_knobs_refused: false,
    };

    /// The length of the encoding.
    pub const LEN: usize = 3;

    /// The lock three bytes give: each flag 0 or 1, the enrolment 0 to 2.
    #[must_use]
    pub const fn decode(bytes: [u8; 3]) -> Option<Self>
    {
        let [secure_boot, enrolment, knobs] = bytes;
        let (Some(secure_boot_required), Some(enrolment), Some(debug_knobs_refused)) = (
            flag(secure_boot),
            Enrolment::from_byte(enrolment),
            flag(knobs),
        )
        else
        {
            return None;
        };
        Some(Self {
            secure_boot_required,
            enrolment,
            debug_knobs_refused,
        })
    }

    /// The three bytes of the lock.
    #[must_use]
    pub const fn encode(self) -> [u8; 3]
    {
        [
            byte_of(self.secure_boot_required),
            self.enrolment.to_byte(),
            byte_of(self.debug_knobs_refused),
        ]
    }

    /// The stricter of two locks, field by field: a flag set when either
    /// sets it, the later enrolment (docs/signing.md § Trust Store, The
    /// effective lock).
    #[must_use]
    pub fn stricter(self, other: Self) -> Self
    {
        Self {
            secure_boot_required: self.secure_boot_required || other.secure_boot_required,
            enrolment: self.enrolment.max(other.enrolment),
            debug_knobs_refused: self.debug_knobs_refused || other.debug_knobs_refused,
        }
    }

    /// Whether `self` is `other` with at least one field made stricter and
    /// none made less strict.
    #[must_use]
    pub fn tightens(self, other: Self) -> bool
    {
        self != other && self.stricter(other) == self
    }

    /// Whether `self` makes at least one field of `other` less strict.
    #[must_use]
    pub fn loosens(self, other: Self) -> bool
    {
        self.stricter(other) != self
    }
}

/// The byte of a flag: 1 when set, else 0.
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "`flag` is data: a field of the lock, which the function encodes as its byte"
)]
const fn byte_of(flag: bool) -> u8
{
    if flag { 1 } else { 0 }
}

/// A flag byte: 0 or 1.
const fn flag(byte: u8) -> Option<bool>
{
    match byte
    {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

/// A trusted root.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Anchor<'a>
{
    /// The root's composite public key, borrowed from the store.
    pub key: &'a PublicKey,
    /// The key id of [`Self::key`], computed.
    pub key_id: KeyId,
    /// The root's roles and whether it may certify. A root without
    /// `CERTIFY` signs records in these roles directly; one with it signs no
    /// record, and its roles bound every chain it certifies (docs/signing.md
    /// § Certificate Format, Chains).
    pub usage: Usage,
    /// Whether the root was generated on the build machine (`LOCAL`).
    pub local: bool,
    /// Whether the root is the machine's local root (`MACHINE_LOCAL`).
    pub machine_local: bool,
    /// The root's name.
    pub label: &'a str,
}

/// An anchor to encode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnchorSpec<'a>
{
    /// The root's composite public key.
    pub key: &'a PublicKey,
    /// The root's usage.
    pub usage: Usage,
    /// Whether the root was generated on the build machine.
    pub local: bool,
    /// Whether the root is the machine's local root; never beside
    /// [`Self::local`].
    pub machine_local: bool,
    /// The root's name: 1 to [`LABEL_LEN`] bytes of UTF-8, no NUL.
    pub label: &'a str,
}

impl<'a> From<Anchor<'a>> for AnchorSpec<'a>
{
    fn from(anchor: Anchor<'a>) -> Self
    {
        Self {
            key: anchor.key,
            usage: anchor.usage,
            local: anchor.local,
            machine_local: anchor.machine_local,
            label: anchor.label,
        }
    }
}

/// A parsed trust store, borrowing the blob it was parsed from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TrustStore<'a>
{
    anchors: &'a [[u8; ANCHOR_LEN]],
    revoked: &'a [KeyId],
    security_floor: u32,
    lock: BuiltinLock,
}

impl<'a> TrustStore<'a>
{
    /// Parse and check a whole trust store.
    ///
    /// # Errors
    ///
    /// The [`StoreError`] of the first rule `bytes` breaks, in the order
    /// the header, the length, then for each anchor its fields, its order and
    /// a second `MACHINE_LOCAL`, then the revoked key ids' order.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, StoreError>
    {
        let store = store_layout(bytes)?;
        let mut previous: Option<KeyId> = None;
        let mut machine_local = false;
        for raw in store.anchors
        {
            let (_, usage, flags, label) = anchor_parts(raw).ok_or(StoreError::Length)?;
            let (_, _, marked, _) = anchor_checks(usage, flags, label)?;
            previous = Some(in_order(previous, raw_key_id(raw))?);
            machine_local = one_machine_local(machine_local, marked)?;
        }
        if !ascending(store.revoked)
        {
            return Err(StoreError::RevokedOrder);
        }
        Ok(store)
    }

    /// The anchors, in key-id order.
    pub fn anchors(&self) -> impl Iterator<Item = Anchor<'a>> + use<'a>
    {
        decoded(self.anchors)
    }

    /// The anchor whose key id is `id`.
    #[must_use]
    pub fn anchor(&self, id: &KeyId) -> Option<Anchor<'a>>
    {
        let index = self
            .anchors
            .binary_search_by(|raw| {
                anchor_key(raw).map_or(core::cmp::Ordering::Less, |key| key_id(key).cmp(id))
            })
            .ok()?;
        decoded(self.anchors.get(index..=index)?).next()
    }

    /// Whether `id` is revoked.
    #[must_use]
    pub fn is_revoked(&self, id: &KeyId) -> bool
    {
        self.revoked.binary_search(id).is_ok()
    }

    /// The anchors' encodings, in key-id order.
    pub(crate) const fn raw_anchors(&self) -> &'a [[u8; ANCHOR_LEN]]
    {
        self.anchors
    }

    /// The revoked key ids, ascending.
    #[must_use]
    pub const fn revoked(&self) -> &'a [KeyId]
    {
        self.revoked
    }

    /// The lowest security version the system runs.
    #[must_use]
    pub const fn security_floor(&self) -> u32
    {
        self.security_floor
    }

    /// The lock the store carries: a build's built-in lock, or, in the store
    /// the bootloader hands procmgr, the effective lock of the boot.
    #[must_use]
    pub const fn lock(&self) -> BuiltinLock
    {
        self.lock
    }

    /// The length of a store of `anchors` anchors and `revoked` revoked key
    /// ids.
    ///
    /// # Errors
    ///
    /// `TooLong` when a count does not fit its `u16` field.
    pub fn encoded_len(anchors: usize, revoked: usize) -> Result<usize, EncodeError>
    {
        if u16::try_from(anchors).is_err() || u16::try_from(revoked).is_err()
        {
            return Err(EncodeError::TooLong);
        }
        anchors
            .checked_mul(ANCHOR_LEN)
            .and_then(|len| len.checked_add(HEADER_LEN))
            .and_then(|len| len.checked_add(revoked.checked_mul(KEY_ID_LEN)?))
            .ok_or(EncodeError::TooLong)
    }

    /// Encode a store at the start of `out`; returns its length.
    ///
    /// # Errors
    ///
    /// `Store` when there is no anchor, a label breaks the rule of
    /// [`AnchorSpec::label`], an anchor is both `LOCAL` and
    /// `MACHINE_LOCAL`, a `MACHINE_LOCAL` one has a usage role outside
    /// `RoleSet::MACHINE_LOCAL`, two are `MACHINE_LOCAL`, or the anchors or the
    /// revoked key ids are not sorted strictly ascending by key id; the
    /// errors of [`Self::encoded_len`]; `BufferTooSmall` when `out` is
    /// shorter than the encoding.
    pub fn encode(
        security_floor: u32,
        lock: BuiltinLock,
        anchors: &[AnchorSpec<'_>],
        revoked: &[KeyId],
        out: &mut [u8],
    ) -> Result<usize, EncodeError>
    {
        let len = Self::encoded_len(anchors.len(), revoked.len())?;
        let anchor_count = u16::try_from(anchors.len()).map_err(|_| EncodeError::TooLong)?;
        let revoked_count = u16::try_from(revoked.len()).map_err(|_| EncodeError::TooLong)?;
        if anchor_count == 0
            || !anchors_are_valid(anchors)
            || anchors
                .windows(2)
                .any(|pair| matches!(pair, [a, b] if key_id(a.key) >= key_id(b.key)))
            || revoked
                .windows(2)
                .any(|pair| matches!(pair, [a, b] if a >= b))
        {
            return Err(EncodeError::Store);
        }
        let mut writer = Writer::new(out);
        writer.put(&MAGIC)?;
        writer.put(&VERSION.to_le_bytes())?;
        writer.put(&anchor_count.to_le_bytes())?;
        writer.put(&revoked_count.to_le_bytes())?;
        writer.put(&security_floor.to_le_bytes())?;
        writer.put(&lock.encode())?;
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

/// Read a trust store's header and cut the blob into its anchors and its
/// revoked key ids: the store as its header lays it out, the anchors and the
/// revoked key ids not yet checked.
///
/// # Errors
///
/// `Length`, `Magic`, `Version`, `Lock` or `NoAnchor`, as
/// [`TrustStore::parse`] orders them.
pub(crate) fn store_layout(bytes: &[u8]) -> Result<TrustStore<'_>, StoreError>
{
    let mut reader = Reader::new(bytes);
    let magic = reader.array::<8>().ok_or(StoreError::Length)?;
    let version = reader.u16().ok_or(StoreError::Length)?;
    let anchor_count = reader.u16().ok_or(StoreError::Length)?;
    let revoked_count = reader.u16().ok_or(StoreError::Length)?;
    let security_floor = reader.u32().ok_or(StoreError::Length)?;
    let lock = reader.array::<3>().ok_or(StoreError::Length)?;
    if magic != MAGIC
    {
        return Err(StoreError::Magic);
    }
    if version != VERSION
    {
        return Err(StoreError::Version);
    }
    let lock = BuiltinLock::decode(lock).ok_or(StoreError::Lock)?;
    if anchor_count == 0
    {
        return Err(StoreError::NoAnchor);
    }
    let anchors_len = usize::from(anchor_count)
        .checked_mul(ANCHOR_LEN)
        .ok_or(StoreError::Length)?;
    let anchors = reader.take(anchors_len).ok_or(StoreError::Length)?;
    let revoked = reader.rest();
    if Some(revoked.len()) != usize::from(revoked_count).checked_mul(KEY_ID_LEN)
    {
        return Err(StoreError::Length);
    }
    let (anchors, _) = anchors.as_chunks::<ANCHOR_LEN>();
    let (revoked, _) = revoked.as_chunks::<KEY_ID_LEN>();
    Ok(TrustStore {
        anchors,
        revoked,
        security_floor,
        lock,
    })
}

/// Whether an anchor marked `MACHINE_LOCAL` (`marked`) may follow anchors of
/// which one already was (`seen`); returns whether one now has been.
///
/// # Errors
///
/// `MachineLocal` for a second one.
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "`seen` and `marked` are data: whether an earlier anchor of the walk carried \
              MACHINE_LOCAL, and whether this one does"
)]
pub(crate) fn one_machine_local(seen: bool, marked: bool) -> Result<bool, StoreError>
{
    if seen && marked
    {
        return Err(StoreError::MachineLocal);
    }
    Ok(seen || marked)
}

/// Whether `anchors` may be encoded: each label 1 to [`LABEL_LEN`] bytes with
/// no NUL, no anchor both `LOCAL` and `MACHINE_LOCAL`, every `MACHINE_LOCAL`
/// one's usage within `RoleSet::MACHINE_LOCAL`, and at most one
/// `MACHINE_LOCAL`.
pub(crate) fn anchors_are_valid(anchors: &[AnchorSpec<'_>]) -> bool
{
    anchors.iter().all(|anchor| {
        label_is_valid(anchor.label)
            && !(anchor.local && anchor.machine_local)
            && (!anchor.machine_local || anchor.usage.fits_machine_local())
    }) && anchors.iter().filter(|anchor| anchor.machine_local).count() <= 1
}

/// `id`, when it follows `previous`, the key id of the anchor before it, in
/// strictly ascending order.
///
/// # Errors
///
/// `AnchorOrder`.
pub(crate) fn in_order(previous: Option<KeyId>, id: KeyId) -> Result<KeyId, StoreError>
{
    if previous.is_some_and(|before| before >= id)
    {
        return Err(StoreError::AnchorOrder);
    }
    Ok(id)
}

/// Whether `ids` are sorted strictly ascending.
pub(crate) fn ascending(ids: &[KeyId]) -> bool
{
    !ids.windows(2).any(|pair| matches!(pair, [a, b] if a >= b))
}

/// The key id of an anchor's encoding.
pub(crate) fn raw_key_id(raw: &[u8; ANCHOR_LEN]) -> KeyId
{
    anchor_key(raw).map_or([0; KEY_ID_LEN], key_id)
}

/// Write the 2,024-byte encoding of `anchor`.
pub(crate) fn put_anchor(
    writer: &mut Writer<'_>,
    anchor: &AnchorSpec<'_>,
) -> Result<(), EncodeError>
{
    writer.put(anchor.key)?;
    put_fields(
        writer,
        anchor.usage,
        (anchor.local, anchor.machine_local),
        anchor.label,
    )
}

/// Write the fields an anchor's encoding holds after its key, and a pinned
/// anchor's after its pin: its usage word, its flags word and its label
/// field.
pub(crate) fn put_fields(
    writer: &mut Writer<'_>,
    usage: Usage,
    (local, machine_local): (bool, bool),
    label: &str,
) -> Result<(), EncodeError>
{
    let mut flags = 0;
    if local
    {
        flags |= FLAG_LOCAL;
    }
    if machine_local
    {
        flags |= FLAG_MACHINE_LOCAL;
    }
    let label: [u8; LABEL_LEN] = concat(&[label.as_bytes()]);
    writer.put(&usage.to_bits().to_le_bytes())?;
    writer.put(&flags.to_le_bytes())?;
    writer.put(&label)
}

/// Whether `label` is 1 to [`LABEL_LEN`] bytes with no NUL.
pub(crate) fn label_is_valid(label: &str) -> bool
{
    !label.is_empty() && label.len() <= LABEL_LEN && !label.as_bytes().contains(&0)
}

/// The key of an anchor's encoding: its first [`PUBLIC_KEY_LEN`] bytes,
/// which [`ANCHOR_LEN`] always holds.
pub(crate) fn anchor_key(raw: &[u8; ANCHOR_LEN]) -> Option<&PublicKey>
{
    raw.first_chunk::<PUBLIC_KEY_LEN>()
}

/// The anchors of `raw` that decode, in order: each cut into its fields
/// ([`anchor_parts`]) and checked ([`anchor_checks`]), the steps of the
/// parse's walk, and keyed by the SHA-512 of its key. The lookups walk the
/// anchors a parse took this way.
pub(crate) fn decoded(raw: &[[u8; ANCHOR_LEN]]) -> impl Iterator<Item = Anchor<'_>>
{
    raw.iter().filter_map(|raw| {
        let (key, usage, flags, label) = anchor_parts(raw)?;
        let (usage, local, machine_local, label) = anchor_checks(usage, flags, label).ok()?;
        Some(Anchor {
            key,
            key_id: key_id(key),
            usage,
            local,
            machine_local,
            label,
        })
    })
}

/// The fields of an anchor's encoding, cut where they lie: its key, its
/// usage and flags words, and its label field.
pub(crate) type AnchorParts<'a> = (&'a PublicKey, u32, u32, &'a [u8; LABEL_LEN]);

/// Cut an anchor's encoding into its fields. The reads cannot run short:
/// their lengths add up to [`ANCHOR_LEN`], so this is never `None`.
pub(crate) fn anchor_parts(raw: &[u8; ANCHOR_LEN]) -> Option<AnchorParts<'_>>
{
    let mut reader = Reader::new(raw);
    let key = reader.array_ref::<PUBLIC_KEY_LEN>()?;
    let usage = reader.u32()?;
    let flags = reader.u32()?;
    let label = reader.array_ref::<LABEL_LEN>()?;
    Some((key, usage, flags, label))
}

/// The checked fields of an anchor: its usage, its `LOCAL` and
/// `MACHINE_LOCAL` flags, and its label.
pub(crate) type AnchorFields<'a> = (Usage, bool, bool, &'a str);

/// Check an anchor's usage and flags words and its label field
/// ([`LABEL_LEN`] bytes in an anchor; the check holds for a field of any
/// length); returns its usage, `LOCAL` and `MACHINE_LOCAL` flags and label:
/// the text before the field's NUL padding, of at least one byte, in UTF-8.
///
/// # Errors
///
/// `AnchorUsage`, `AnchorFlags` (a bit other than the two flags', or
/// both), `MachineLocalUsage` (`MACHINE_LOCAL` with a usage role outside
/// `RoleSet::MACHINE_LOCAL`), then `Label`.
pub(crate) fn anchor_checks(
    usage: u32,
    flags: u32,
    label: &[u8],
) -> Result<AnchorFields<'_>, StoreError>
{
    let usage = Usage::from_bits(usage).ok_or(StoreError::AnchorUsage)?;
    if flags & !(FLAG_LOCAL | FLAG_MACHINE_LOCAL) != 0 || flags == FLAG_LOCAL | FLAG_MACHINE_LOCAL
    {
        return Err(StoreError::AnchorFlags);
    }
    if flags & FLAG_MACHINE_LOCAL != 0 && !usage.fits_machine_local()
    {
        return Err(StoreError::MachineLocalUsage);
    }
    let end = label
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(label.len());
    let (text, padding) = label.split_at_checked(end).ok_or(StoreError::Label)?;
    if text.is_empty() || padding.iter().any(|&byte| byte != 0)
    {
        return Err(StoreError::Label);
    }
    let label = core::str::from_utf8(text).map_err(|_| StoreError::Label)?;
    Ok((
        usage,
        flags & FLAG_LOCAL != 0,
        flags & FLAG_MACHINE_LOCAL != 0,
        label,
    ))
}

#[cfg(test)]
mod tests
{
    extern crate std;
    use std::sync::OnceLock;
    use std::vec;
    use std::vec::Vec;

    use super::*;
    use crate::{Role, RoleSet};

    const ROOT: Usage = Usage {
        roles: RoleSet::ALL,
        certify: true,
    };

    /// The widest usage of an anchor marked `MACHINE_LOCAL`.
    const MACHINE_ROOT: Usage = Usage {
        roles: RoleSet::MACHINE_LOCAL,
        certify: true,
    };

    /// Three keys, sorted by key id.
    fn keys() -> &'static [PublicKey; 3]
    {
        static KEYS: OnceLock<[PublicKey; 3]> = OnceLock::new();
        KEYS.get_or_init(|| {
            let mut keys = [
                [1u8; PUBLIC_KEY_LEN],
                [2u8; PUBLIC_KEY_LEN],
                [3u8; PUBLIC_KEY_LEN],
            ];
            keys.sort_by_key(key_id);
            keys
        })
    }

    fn specs() -> Vec<AnchorSpec<'static>>
    {
        let [a, b, c] = keys();
        vec![
            AnchorSpec {
                key: a,
                usage: ROOT,
                local: true,
                machine_local: false,
                label: "local root",
            },
            AnchorSpec {
                key: b,
                usage: Usage {
                    roles: RoleSet::of(&[Role::Program]),
                    certify: false,
                },
                local: false,
                machine_local: false,
                label: "deployer programs ünï",
            },
            AnchorSpec {
                key: c,
                usage: ROOT,
                local: false,
                machine_local: false,
                label: "abcdefghijklmnopqrstuvwxyz012345",
            },
        ]
    }

    fn revoked() -> Vec<KeyId>
    {
        let mut ids = vec![[9u8; 16], [7u8; 16]];
        ids.sort_unstable();
        ids
    }

    const LOCKED: BuiltinLock = BuiltinLock {
        secure_boot_required: true,
        enrolment: Enrolment::Signed,
        debug_knobs_refused: false,
    };

    fn encode(floor: u32, anchors: &[AnchorSpec<'_>], revoked: &[KeyId]) -> Vec<u8>
    {
        let len = TrustStore::encoded_len(anchors.len(), revoked.len()).unwrap();
        let mut out = vec![0u8; len];
        assert_eq!(
            TrustStore::encode(floor, LOCKED, anchors, revoked, &mut out),
            Ok(len)
        );
        out
    }

    #[test]
    fn layout_matches_the_specification()
    {
        assert_eq!(ANCHOR_LEN, 2024);
        let specs = specs();
        let bytes = encode(0x0a0b_0c0d, &specs[..1], &revoked());
        assert_eq!(bytes.len(), 21 + 2024 + 2 * 16);
        assert_eq!(&bytes[0..8], b"SRPHTRST");
        assert_eq!(&bytes[8..10], &3u16.to_le_bytes());
        assert_eq!(&bytes[10..12], &1u16.to_le_bytes());
        assert_eq!(&bytes[12..14], &2u16.to_le_bytes());
        assert_eq!(&bytes[14..18], &0x0a0b_0c0du32.to_le_bytes());
        assert_eq!(&bytes[18..21], &[1, 1, 0]);
        assert_eq!(&bytes[21..2005], &specs[0].key[..]);
        assert_eq!(&bytes[2005..2009], &(0x3ffeu32 | (1 << 31)).to_le_bytes());
        assert_eq!(&bytes[2009..2013], &1u32.to_le_bytes());
        assert_eq!(&bytes[2013..2023], b"local root");
        assert_eq!(&bytes[2023..2045], &[0u8; 22]);
        assert_eq!(&bytes[2045..2061], &revoked()[0]);
        assert_eq!(&bytes[2061..2077], &revoked()[1]);
        let machine = AnchorSpec {
            usage: MACHINE_ROOT,
            local: false,
            machine_local: true,
            ..specs[0]
        };
        let bytes = encode(0, &[machine], &[]);
        assert_eq!(&bytes[2009..2013], &2u32.to_le_bytes());
        let store = TrustStore::parse(&bytes).unwrap();
        let anchor = store.anchors().next().unwrap();
        assert!(anchor.machine_local && !anchor.local);
        assert_eq!(AnchorSpec::from(anchor), machine);
    }

    // Defect caught: an effective lock looser than either store's, or a
    // lock change classed as a tightening although it loosens a field.
    #[test]
    fn the_stricter_lock_takes_each_field_from_the_stricter_store()
    {
        let closed = BuiltinLock {
            enrolment: Enrolment::Closed,
            ..BuiltinLock::NONE
        };
        let knobs = BuiltinLock {
            debug_knobs_refused: true,
            ..BuiltinLock::NONE
        };
        assert_eq!(
            closed.stricter(knobs),
            BuiltinLock {
                enrolment: Enrolment::Closed,
                debug_knobs_refused: true,
                ..BuiltinLock::NONE
            }
        );
        assert_eq!(LOCKED.stricter(BuiltinLock::NONE), LOCKED);
        assert!(LOCKED.tightens(BuiltinLock::NONE));
        assert!(!LOCKED.loosens(BuiltinLock::NONE));
        assert!(BuiltinLock::NONE.loosens(LOCKED));
        assert!(!LOCKED.tightens(LOCKED) && !LOCKED.loosens(LOCKED));
        // Closed with the knobs on, against signed with Secure Boot required:
        // one field tighter, two looser, so a loosening.
        let mixed = BuiltinLock {
            enrolment: Enrolment::Closed,
            ..BuiltinLock::NONE
        };
        assert!(mixed.loosens(LOCKED) && !mixed.tightens(LOCKED));
        for byte in 0..=u8::MAX
        {
            let lock = BuiltinLock::decode([byte, byte, byte]);
            assert_eq!(lock.is_some(), byte <= 1);
            if let Some(lock) = lock
            {
                assert_eq!(lock.encode(), [byte, byte, byte]);
            }
        }
        assert_eq!(
            BuiltinLock::decode([0, 2, 0]).map(|l| l.enrolment),
            Some(Enrolment::Closed)
        );
    }

    #[test]
    fn round_trips_and_finds_by_key_id()
    {
        let specs = specs();
        let bytes = encode(5, &specs, &revoked());
        let store = TrustStore::parse(&bytes).unwrap();
        assert_eq!(store.security_floor(), 5);
        assert_eq!(store.lock(), LOCKED);
        assert_eq!(store.revoked(), revoked().as_slice());
        let anchors: Vec<_> = store.anchors().collect();
        assert_eq!(anchors.len(), specs.len());
        for (anchor, spec) in anchors.iter().zip(&specs)
        {
            assert_eq!(anchor.key, spec.key);
            assert_eq!(anchor.key_id, key_id(spec.key));
            assert_eq!(anchor.usage, spec.usage);
            assert_eq!(anchor.local, spec.local);
            assert_eq!(anchor.machine_local, spec.machine_local);
            assert_eq!(anchor.label, spec.label);
            assert_eq!(store.anchor(&anchor.key_id), Some(*anchor));
        }
        assert_eq!(store.anchor(&[0u8; 16]), None);
        assert_eq!(store.anchor(&[0xffu8; 16]), None);
        for id in revoked()
        {
            assert!(store.is_revoked(&id));
        }
        assert!(!store.is_revoked(&anchors[0].key_id));

        let lone = encode(0, &specs[1..2], &[]);
        let store = TrustStore::parse(&lone).unwrap();
        assert_eq!(store.revoked(), &[] as &[KeyId]);
        assert_eq!(store.anchors().count(), 1);
    }

    // Defect caught: an anchor marked MACHINE_LOCAL taken with a usage role
    // outside the machine-local set, so a machine's local signer could sign
    // services or the image's configuration; or a second MACHINE_LOCAL anchor
    // taken.
    #[test]
    fn refuses_a_machine_local_anchor_beyond_its_roles_or_a_second()
    {
        let good = encode(5, &specs(), &revoked());
        let refuse = |edit: &dyn Fn(&mut Vec<u8>), error| {
            let mut bytes = good.clone();
            edit(&mut bytes);
            assert_eq!(TrustStore::parse(&bytes), Err(error));
        };
        let anchor = |index: usize, offset: usize| 21 + ANCHOR_LEN * index + offset;
        let usage = PUBLIC_KEY_LEN;
        let flags = usage + 4;
        // MACHINE_LOCAL on an anchor whose usage holds a role outside the
        // machine-local set (anchor 1 holds program alone; anchor 2 every
        // role), and on one whose usage holds them alone but beside another
        // role's bit.
        let machine = MACHINE_ROOT.to_bits().to_le_bytes();
        let mark = |b: &mut Vec<u8>, index: usize| {
            b[anchor(index, flags)] = 2;
            b[anchor(index, usage)..anchor(index, flags)].copy_from_slice(&machine);
        };
        refuse(&|b| b[anchor(1, flags)] = 2, StoreError::MachineLocalUsage);
        refuse(&|b| b[anchor(2, flags)] = 2, StoreError::MachineLocalUsage);
        refuse(
            &|b| {
                mark(b, 2);
                b[anchor(2, usage)] |= 1 << Role::Service as u8;
            },
            StoreError::MachineLocalUsage,
        );
        // Two anchors MACHINE_LOCAL; one alone is taken.
        refuse(
            &|b| {
                mark(b, 1);
                mark(b, 2);
            },
            StoreError::MachineLocal,
        );
        let mut one = good.clone();
        mark(&mut one, 2);
        assert!(
            TrustStore::parse(&one)
                .unwrap()
                .anchors()
                .any(|a| a.machine_local)
        );
    }

    #[test]
    fn refuses_each_malformed_field()
    {
        let good = encode(5, &specs(), &revoked());
        let refuse = |edit: &dyn Fn(&mut Vec<u8>), error| {
            let mut bytes = good.clone();
            edit(&mut bytes);
            assert_eq!(TrustStore::parse(&bytes), Err(error));
        };
        let anchor = |index: usize, offset: usize| 21 + ANCHOR_LEN * index + offset;
        let usage = PUBLIC_KEY_LEN;
        let flags = usage + 4;
        let label = flags + 4;
        refuse(&|b| b.truncate(20), StoreError::Length);
        refuse(&|b| b.truncate(21), StoreError::Length);
        refuse(
            &|b| {
                b.pop();
            },
            StoreError::Length,
        );
        refuse(&|b| b.push(0), StoreError::Length);
        refuse(&|b| b[12] = 3, StoreError::Length);
        refuse(&|b| b[10] = 4, StoreError::Length);
        refuse(&|b| b[0] = b's', StoreError::Magic);
        // Version 1, the retired Ed25519 format, version 2, which held no
        // lock, and a version not defined.
        refuse(&|b| b[8] = 1, StoreError::Version);
        refuse(&|b| b[8] = 2, StoreError::Version);
        refuse(&|b| b[8] = 4, StoreError::Version);
        refuse(&|b| b[18] = 2, StoreError::Lock);
        refuse(&|b| b[19] = 3, StoreError::Lock);
        refuse(&|b| b[20] = 0xff, StoreError::Lock);
        refuse(&|b| b[10] = 0, StoreError::NoAnchor);
        refuse(&|b| b[anchor(1, usage)] |= 1, StoreError::AnchorUsage);
        // Bit 14, which no role has yet.
        refuse(
            &|b| b[anchor(1, usage + 1)] |= 0x40,
            StoreError::AnchorUsage,
        );
        refuse(
            &|b| b[anchor(1, usage + 3)] |= 0x40,
            StoreError::AnchorUsage,
        );
        refuse(&|b| b[anchor(1, flags)] |= 4, StoreError::AnchorFlags);
        // LOCAL and MACHINE_LOCAL on one anchor.
        refuse(&|b| b[anchor(0, flags)] |= 2, StoreError::AnchorFlags);
        refuse(
            &|b| b[anchor(1, flags + 3)] |= 0x80,
            StoreError::AnchorFlags,
        );
        refuse(&|b| b[anchor(0, label)] = 0, StoreError::Label);
        refuse(&|b| b[anchor(0, ANCHOR_LEN - 1)] = b'x', StoreError::Label);
        refuse(&|b| b[anchor(0, label)] = 0xff, StoreError::Label);
        refuse(
            &|b| {
                let first = b[anchor(0, 0)..anchor(1, 0)].to_vec();
                b[anchor(1, 0)..anchor(2, 0)].copy_from_slice(&first);
            },
            StoreError::AnchorOrder,
        );
        refuse(
            &|b| {
                let first = b[anchor(0, 0)..anchor(1, 0)].to_vec();
                let second = b[anchor(1, 0)..anchor(2, 0)].to_vec();
                b[anchor(0, 0)..anchor(1, 0)].copy_from_slice(&second);
                b[anchor(1, 0)..anchor(2, 0)].copy_from_slice(&first);
            },
            StoreError::AnchorOrder,
        );
        let revoked_at = anchor(3, 0);
        refuse(
            &|b| {
                let first = b[revoked_at..revoked_at + 16].to_vec();
                b[revoked_at + 16..].copy_from_slice(&first);
            },
            StoreError::RevokedOrder,
        );
        refuse(
            &|b| {
                b[revoked_at..].rotate_left(16);
            },
            StoreError::RevokedOrder,
        );
    }

    #[test]
    fn encoder_refuses_what_the_parser_refuses()
    {
        let specs = specs();
        let refuse = |anchors: &[AnchorSpec<'_>], revoked: &[KeyId], error| {
            let mut out = vec![0u8; 21 + ANCHOR_LEN * 4 + 16 * 4];
            assert_eq!(
                TrustStore::encode(0, BuiltinLock::NONE, anchors, revoked, &mut out),
                Err(error)
            );
        };
        refuse(&[], &[], EncodeError::Store);
        for label in ["", "abcdefghijklmnopqrstuvwxyz0123456", "a\0b"]
        {
            refuse(&[AnchorSpec { label, ..specs[0] }], &[], EncodeError::Store);
        }
        refuse(
            &[AnchorSpec {
                machine_local: true,
                ..specs[0]
            }],
            &[],
            EncodeError::Store,
        );
        refuse(
            &[
                AnchorSpec {
                    usage: MACHINE_ROOT,
                    machine_local: true,
                    ..specs[1]
                },
                AnchorSpec {
                    usage: MACHINE_ROOT,
                    machine_local: true,
                    ..specs[2]
                },
            ],
            &[],
            EncodeError::Store,
        );
        // A MACHINE_LOCAL anchor whose usage holds a role outside the
        // machine-local set.
        for usage in [specs[1].usage, specs[2].usage]
        {
            refuse(
                &[AnchorSpec {
                    usage,
                    machine_local: true,
                    ..specs[1]
                }],
                &[],
                EncodeError::Store,
            );
        }
        refuse(&[specs[1], specs[0]], &[], EncodeError::Store);
        refuse(&[specs[0], specs[0]], &[], EncodeError::Store);
        let mut descending = revoked();
        descending.reverse();
        refuse(&specs, &descending, EncodeError::Store);
        refuse(&specs, &[[1; 16], [1; 16]], EncodeError::Store);
        let mut out = vec![0u8; 21 + ANCHOR_LEN * 3];
        assert_eq!(
            TrustStore::encode(
                0,
                BuiltinLock::NONE,
                &specs,
                &[],
                &mut out[..21 + ANCHOR_LEN * 3 - 1]
            ),
            Err(EncodeError::BufferTooSmall)
        );
        assert_eq!(
            TrustStore::encoded_len(65_536, 0),
            Err(EncodeError::TooLong)
        );
        assert_eq!(
            TrustStore::encoded_len(1, 65_536),
            Err(EncodeError::TooLong)
        );
        assert_eq!(
            TrustStore::encoded_len(65_535, 65_535),
            Ok(21 + 2024 * 65_535 + 16 * 65_535)
        );
    }
}

/// Bounded proofs of the trust store's parse (docs/testing.md § Bounded
/// verification, Parser proofs), each on every input up to the bounds its
/// comment states.
///
/// How they compose into the property's check of [`TrustStore::parse`]
/// (`property::trust_store_holds`). The walk of the anchors is a loop whose
/// step is four functions in turn, its state the key id of the anchor
/// before and whether one was `MACHINE_LOCAL`: [`anchor_parts`] cuts an
/// anchor into its fields, [`anchor_checks`] checks them, [`in_order`] takes
/// its key id after the one before, and [`one_machine_local`] refuses a
/// second `MACHINE_LOCAL`. It
/// is proven by induction: the layout proof shows that the walk starts on
/// the anchors and the revoked key ids the header gives, cut where they lie;
/// the cut, checks and order proofs run each part of the step on any input,
/// so whatever state a step hands the next, the next judges its anchor as
/// the reading does; and the ascending proof checks the revoked key ids the
/// walk ends on. The lookups walk the anchors a parse took by the cut and
/// the checks again ([`decoded`]). What lies outside the proofs is
/// `parse`, the loop that drives the step and the check after it, the
/// lookups' loop, and the key id each step is given and each anchor is
/// keyed by, the SHA-512 of the anchor's key ([`raw_key_id`]), which no
/// proof may stub (docs/coding-standards.md § Proof Harnesses); the fuzz
/// target `objsig`, the replay of the checked-in inputs and the unit tests
/// check them.
#[cfg(kani)]
mod proofs
{
    use super::ANCHOR_LEN;
    use crate::{KeyId, property};

    /// Every store of at most 2,062 bytes holds the layout's contract: 2,062
    /// bytes hold the header (21 bytes), an anchor (2,024), a revoked key id
    /// (16) and one byte more, so each refusal of the header, the lock's
    /// bytes among them, a length short of and past what the counts give,
    /// and a store laid out are reached. No loop: the lists are cut by
    /// length.
    #[kani::proof]
    #[kani::unwind(9)]
    fn every_store_lays_out_as_its_header_says()
    {
        let bytes: [u8; 2062] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        let _ = property::store_layout_holds(&bytes[..len]);
    }

    /// Every anchor is cut into its fields where they lie. No loop.
    #[kani::proof]
    fn every_anchor_is_cut_into_its_fields()
    {
        let raw: [u8; ANCHOR_LEN] = kani::any();
        let _ = property::anchor_parts_holds(&raw);
    }

    /// Every usage and flags word, and every label field of up to 4 bytes of
    /// any value, hold the checks' contract: each refusal, the empty label, a
    /// label filling its field and one before NUL padding, a NUL inside the
    /// text or the padding, and every UTF-8 sequence (at most 4 bytes) whole,
    /// cut by the field's end or broken, are reached. The checks read a
    /// field of any length alike, and an anchor's field of 32 bytes adds no
    /// case: each byte is judged alone or within its one sequence. The
    /// validation of UTF-8 over a longer field of any value is past the
    /// memory limit `cargo xtask kani` sets: 8 bytes ran out of it. The loops are the label's: its bytes are walked from the end,
    /// searched for a NUL and checked as UTF-8, each at most 4 steps.
    #[kani::proof]
    #[kani::unwind(6)]
    fn every_anchors_fields_are_checked_as_read()
    {
        let field: [u8; 4] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= field.len());
        let _ = property::anchor_checks_holds(kani::any(), kani::any(), &field[..len]);
    }

    /// Every key id after any key id, or none, is judged in order as the
    /// reading does. No loop.
    #[kani::proof]
    fn every_key_id_is_judged_in_order()
    {
        let previous: Option<KeyId> = kani::any();
        let _ = property::in_order_holds(previous, kani::any());
    }

    /// Every anchor marked `MACHINE_LOCAL` or not, after anchors of which one
    /// was or none, is judged as the reading does. No loop.
    #[kani::proof]
    fn every_second_machine_local_is_refused()
    {
        let _ = property::one_machine_local_holds(kani::any(), kani::any());
    }

    /// Every list of up to 3 key ids is judged ascending as the reading
    /// does: 3 ids hold two neighbouring pairs, so an order broken at either
    /// pair, and by an equal pair, is reached.
    #[kani::proof]
    #[kani::unwind(17)]
    fn every_list_of_key_ids_is_judged_ascending()
    {
        let ids: [KeyId; 3] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= ids.len());
        let _ = property::ascending_holds(&ids[..len]);
    }
}
