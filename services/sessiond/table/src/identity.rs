// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/table/src/identity.rs

//! The identities sessiond draws for the badges of client sessions
//! (docs/session-supervision.md § Per-session endpoints): each a word of
//! [`BITS`] bits, never 0, and never drawn twice by one instance of
//! sessiond.
//!
//! The draw numbered `n` is `P(n)`, `P` a Feistel permutation of the
//! words of [`BITS`] bits keyed by a key sessiond draws at its start, of
//! [`ROUNDS`] rounds whose round function is SHA-512 of the key, the round
//! and the half it mixes. A permutation of a counter repeats no word until
//! the counter passes the last word, which ends the draws; the one count the
//! permutation maps to 0 is skipped, since a badge of kind 0, no right and
//! identity 0 is the un-badged badge the kernel does not derive. Without the
//! key the words show neither the order of the draws nor which two went to
//! one client, so two servers holding one client's identities cannot match
//! them.

use core::sync::atomic::{AtomicU64, Ordering};

use crypto::Sha512;

/// The bits of an identity: the identity field of a badge
/// (`ipc::badge::IDENTITY_BITS`).
pub const BITS: u32 = 48;

/// The words of [`BITS`] bits.
pub const MASK: u64 = (1u64 << BITS) - 1;

/// The bytes of the key.
pub const KEY_LEN: usize = 32;

/// The rounds of the permutation: past the 4 that make a Feistel network
/// of a pseudorandom round function a strong pseudorandom permutation.
pub const ROUNDS: u8 = 8;

/// The bits of one half of a word.
const HALF_BITS: u32 = BITS / 2;

/// The words of one half.
const HALF_MASK: u64 = (1u64 << HALF_BITS) - 1;

const _: () = assert!(
    BITS % 2 == 0 && BITS < u64::BITS,
    "an identity does not split into halves"
);

/// The round function: the first bytes of SHA-512 of `key`, `round` and
/// `half`, as one half.
fn mix(key: &[u8; KEY_LEN], round: u8, half: u64) -> u64
{
    let mut hash = Sha512::new();
    hash.update(key);
    hash.update(&[round]);
    hash.update(&half.to_le_bytes());
    let [a, b, c, ..] = hash.finalize();
    (u64::from(a) | (u64::from(b) << 8) | (u64::from(c) << 16)) & HALF_MASK
}

/// The word `P(word)` under `key`, for a `word` of [`BITS`] bits; the bits
/// above them are ignored.
#[must_use]
pub fn permute(key: &[u8; KEY_LEN], word: u64) -> u64
{
    let mut left = (word >> HALF_BITS) & HALF_MASK;
    let mut right = word & HALF_MASK;
    for round in 0..ROUNDS
    {
        let next = left ^ mix(key, round, right);
        left = right;
        right = next;
    }
    (left << HALF_BITS) | right
}

/// The identities one instance of sessiond draws.
pub struct Identities
{
    /// The key of the permutation.
    key: [u8; KEY_LEN],
    /// The count of the next draw.
    next: AtomicU64,
}

impl Identities
{
    /// The identities of the key `key`, none drawn yet.
    #[must_use]
    pub const fn new(key: [u8; KEY_LEN]) -> Self
    {
        Self {
            key,
            next: AtomicU64::new(0),
        }
    }

    /// Draw the next identity: nonzero, of [`BITS`] bits, and none drawn
    /// before; `None` once every count is drawn.
    pub fn draw(&self) -> Option<u64>
    {
        loop
        {
            // Each count is taken once: the add is one atomic step, whatever
            // the ordering of other memory around it.
            let count = self.next.fetch_add(1, Ordering::Relaxed);
            if count > MASK
            {
                return None;
            }
            let identity = permute(&self.key, count);
            if identity != 0
            {
                return Some(identity);
            }
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    const KEY: [u8; KEY_LEN] = [7; KEY_LEN];

    /// The inverse of [`permute`]: the rounds run backwards.
    fn unpermute(key: &[u8; KEY_LEN], word: u64) -> u64
    {
        let mut left = (word >> HALF_BITS) & HALF_MASK;
        let mut right = word & HALF_MASK;
        for round in (0..ROUNDS).rev()
        {
            let previous = right ^ mix(key, round, left);
            right = left;
            left = previous;
        }
        (left << HALF_BITS) | right
    }

    // Defect caught: a permutation that is not one, so two clients share an
    // identity, or a word past the badge's identity field.
    #[test]
    fn the_permutation_is_invertible_and_within_the_identity_field()
    {
        for word in (0..4096u64).chain([MASK, MASK - 1, 1 << 47, 0x1234_5678_9abc])
        {
            let permuted = permute(&KEY, word);
            assert!(permuted <= MASK);
            assert_eq!(unpermute(&KEY, permuted), word);
        }
    }

    // Defect caught: an identity drawn twice, or the 0 identity drawn.
    #[test]
    fn draws_are_distinct_and_nonzero()
    {
        let identities = Identities::new(KEY);
        let mut drawn: Vec<u64> = (0..10_000).map(|_| identities.draw().unwrap()).collect();
        assert!(
            drawn
                .iter()
                .all(|&identity| identity != 0 && identity <= MASK)
        );
        drawn.sort_unstable();
        drawn.dedup();
        assert_eq!(drawn.len(), 10_000);
    }

    // Defect caught: the count that maps to 0 handed out, or the draws not
    // ended once every count is spent, so a count wraps and repeats.
    #[test]
    fn the_count_of_zero_is_skipped_and_the_last_count_ends_the_draws()
    {
        let zero = unpermute(&KEY, 0);
        assert!(zero < MASK, "the test key maps the last count to 0");
        let identities = Identities::new(KEY);
        identities.next.store(zero, Ordering::Relaxed);
        assert_eq!(identities.draw(), Some(permute(&KEY, zero + 1)));
        let identities = Identities::new(KEY);
        identities.next.store(MASK, Ordering::Relaxed);
        assert_eq!(identities.draw(), Some(permute(&KEY, MASK)));
        assert_eq!(identities.draw(), None);
    }

    // Defect caught: the key not used, so identities follow the draws'
    // order for anyone who knows the permutation.
    #[test]
    fn another_key_draws_other_identities()
    {
        let mut other = KEY;
        other[0] ^= 1;
        let a: Vec<u64> = (0..64).map(|n| permute(&KEY, n)).collect();
        let b: Vec<u64> = (0..64).map(|n| permute(&other, n)).collect();
        assert!(a.iter().zip(&b).filter(|(a, b)| a == b).count() < 2);
        assert!(a.windows(2).filter(|w| w[0] < w[1]).count() < 50);
    }
}
