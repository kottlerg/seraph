// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/session_minter.rs

//! What the session minters of vfsd and logd share: the holder a
//! session-minter badge's identity names ([`Minter`]), the id an
//! `OPEN_SESSION` replies ([`SessionId`]), and an owner's identifier
//! ([`OwnerId`]) (docs/capability-model.md § Per-session endpoint pattern;
//! `crate::vfsd_labels` § Session minter, `crate::log_labels` § Session
//! minter).

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines functions, imports the prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

/// The holder of a session-minter badge, named by the badge's identity: the
/// set is closed, and each minter's decoder (`crate::vfsd_labels::decode_minter`,
/// `crate::log_labels::decode_minter`) refuses any other identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Minter
{
    /// sessiond, identity 0 (`crate::vfsd_labels::SESSION_MINTER_BADGE`,
    /// `crate::log_labels::SESSION_MINTER_BADGE`).
    Sessiond,
    /// svctest in a test image, identity 1
    /// (`crate::vfsd_labels::SESSION_MINTER_TEST_BADGE`,
    /// `crate::log_labels::SESSION_MINTER_TEST_BADGE`).
    Test,
}

impl Minter
{
    /// The minter a badge's identity names, or `None` for any identity but 0
    /// and 1.
    #[must_use]
    pub const fn from_identity(identity: u64) -> Option<Self>
    {
        match identity
        {
            0 => Some(Self::Sessiond),
            1 => Some(Self::Test),
            _ => None,
        }
    }
}

/// A session's id, as a minter's `OPEN_SESSION` replies it: its slot in bits 0 to 15
/// and the slot's generation, never zero, in bits 16 to 47. An id whose slot
/// was freed and taken again names no session, since the generation moved on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionId
{
    /// The slot in the minter's server's session table.
    pub slot: u16,
    /// The slot's generation when the session opened.
    pub generation: u32,
}

impl SessionId
{
    /// The id's word.
    #[must_use]
    pub fn word(self) -> u64
    {
        u64::from(self.slot) | (u64::from(self.generation) << 16)
    }

    /// The id a word holds, or `None` for a zero generation or a bit set
    /// above bit 47.
    #[must_use]
    pub fn from_word(word: u64) -> Option<Self>
    {
        if word >> 48 != 0
        {
            return None;
        }
        let slot = u16::try_from(word & 0xFFFF).ok()?;
        let generation = u32::try_from((word >> 16) & 0xFFFF_FFFF).ok()?;
        if generation == 0
        {
            return None;
        }
        Some(Self { slot, generation })
    }
}

/// An owner's 128-bit identifier (docs/filesystem-layout.md § Owners), as
/// opaque bytes, carried in two data words, bytes 0 to 7 in the first and 8
/// to 15 in the second, each word little-endian
/// (`crate::vfsd_labels::OWNER_ROOT`, `crate::log_labels::OPEN_SESSION`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnerId(pub [u8; 16]);

impl OwnerId
{
    /// The id the two words hold.
    #[must_use]
    pub fn from_words(low: u64, high: u64) -> Self
    {
        let mut bytes = [0u8; 16];
        let (a, b) = bytes.split_at_mut(8);
        a.copy_from_slice(&low.to_le_bytes());
        b.copy_from_slice(&high.to_le_bytes());
        Self(bytes)
    }

    /// The two words that carry the id.
    #[must_use]
    pub fn words(self) -> [u64; 2]
    {
        let mut low = [0u8; 8];
        let mut high = [0u8; 8];
        let (a, b) = self.0.split_at(8);
        low.copy_from_slice(a);
        high.copy_from_slice(b);
        [u64::from_le_bytes(low), u64::from_le_bytes(high)]
    }

    /// The id written as its directory's name: 32 lower-case hexadecimal
    /// digits, byte 0 first, the high digit of each byte first.
    #[must_use]
    pub fn hex(self) -> [u8; 32]
    {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut out = [0u8; 32];
        for ([high, low], byte) in out.as_chunks_mut::<2>().0.iter_mut().zip(self.0)
        {
            *high = DIGITS.get(usize::from(byte >> 4)).copied().unwrap_or(b'0');
            *low = DIGITS.get(usize::from(byte & 0xF)).copied().unwrap_or(b'0');
        }
        out
    }
}
