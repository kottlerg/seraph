// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/crypto/src/sha512.rs

//! SHA-512 (FIPS 180-4).
//!
//! 1024-bit (128-byte) blocks, 64-bit words, 80 rounds, big-endian byte and
//! word convention throughout. Provides a one-shot [`sha512`] and an
//! incremental [`Sha512`] so large inputs hash without being buffered whole.
//!
//! Correctness is anchored by the known-answer tests in [`run_sha512_kats`]
//! (NIST SHA-512 example vectors, FIPS 180-2 Appendix C, plus incremental/padding-boundary
//! self-consistency checks).

/// Output length in bytes.
pub const DIGEST_LEN: usize = 64;

/// Block length in bytes (1024-bit).
const BLOCK_LEN: usize = 128;

/// Initial hash value (FIPS 180-4 §5.3.5): first 64 bits of the fractional
/// parts of the square roots of the first eight primes.
const IV: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

/// Round constants (FIPS 180-4 §4.2.3): first 64 bits of the fractional parts
/// of the cube roots of the first eighty primes.
const K: [u64; 80] = [
    0x428a_2f98_d728_ae22,
    0x7137_4491_23ef_65cd,
    0xb5c0_fbcf_ec4d_3b2f,
    0xe9b5_dba5_8189_dbbc,
    0x3956_c25b_f348_b538,
    0x59f1_11f1_b605_d019,
    0x923f_82a4_af19_4f9b,
    0xab1c_5ed5_da6d_8118,
    0xd807_aa98_a303_0242,
    0x1283_5b01_4570_6fbe,
    0x2431_85be_4ee4_b28c,
    0x550c_7dc3_d5ff_b4e2,
    0x72be_5d74_f27b_896f,
    0x80de_b1fe_3b16_96b1,
    0x9bdc_06a7_25c7_1235,
    0xc19b_f174_cf69_2694,
    0xe49b_69c1_9ef1_4ad2,
    0xefbe_4786_384f_25e3,
    0x0fc1_9dc6_8b8c_d5b5,
    0x240c_a1cc_77ac_9c65,
    0x2de9_2c6f_592b_0275,
    0x4a74_84aa_6ea6_e483,
    0x5cb0_a9dc_bd41_fbd4,
    0x76f9_88da_8311_53b5,
    0x983e_5152_ee66_dfab,
    0xa831_c66d_2db4_3210,
    0xb003_27c8_98fb_213f,
    0xbf59_7fc7_beef_0ee4,
    0xc6e0_0bf3_3da8_8fc2,
    0xd5a7_9147_930a_a725,
    0x06ca_6351_e003_826f,
    0x1429_2967_0a0e_6e70,
    0x27b7_0a85_46d2_2ffc,
    0x2e1b_2138_5c26_c926,
    0x4d2c_6dfc_5ac4_2aed,
    0x5338_0d13_9d95_b3df,
    0x650a_7354_8baf_63de,
    0x766a_0abb_3c77_b2a8,
    0x81c2_c92e_47ed_aee6,
    0x9272_2c85_1482_353b,
    0xa2bf_e8a1_4cf1_0364,
    0xa81a_664b_bc42_3001,
    0xc24b_8b70_d0f8_9791,
    0xc76c_51a3_0654_be30,
    0xd192_e819_d6ef_5218,
    0xd699_0624_5565_a910,
    0xf40e_3585_5771_202a,
    0x106a_a070_32bb_d1b8,
    0x19a4_c116_b8d2_d0c8,
    0x1e37_6c08_5141_ab53,
    0x2748_774c_df8e_eb99,
    0x34b0_bcb5_e19b_48a8,
    0x391c_0cb3_c5c9_5a63,
    0x4ed8_aa4a_e341_8acb,
    0x5b9c_ca4f_7763_e373,
    0x682e_6ff3_d6b2_b8a3,
    0x748f_82ee_5def_b2fc,
    0x78a5_636f_4317_2f60,
    0x84c8_7814_a1f0_ab72,
    0x8cc7_0208_1a64_39ec,
    0x90be_fffa_2363_1e28,
    0xa450_6ceb_de82_bde9,
    0xbef9_a3f7_b2c6_7915,
    0xc671_78f2_e372_532b,
    0xca27_3ece_ea26_619c,
    0xd186_b8c7_21c0_c207,
    0xeada_7dd6_cde0_eb1e,
    0xf57d_4f7f_ee6e_d178,
    0x06f0_67aa_7217_6fba,
    0x0a63_7dc5_a2c8_98a6,
    0x113f_9804_bef9_0dae,
    0x1b71_0b35_131c_471b,
    0x28db_77f5_2304_7d84,
    0x32ca_ab7b_40c7_2493,
    0x3c9e_be0a_15c9_bebc,
    0x431d_67c4_9c10_0d4c,
    0x4cc5_d4be_cb3e_42b6,
    0x597f_299c_fc65_7e2a,
    0x5fcb_6fab_3ad6_faec,
    0x6c44_198c_4a47_5817,
];

#[inline]
fn ch(x: u64, y: u64, z: u64) -> u64
{
    (x & y) ^ (!x & z)
}

#[inline]
fn maj(x: u64, y: u64, z: u64) -> u64
{
    (x & y) ^ (x & z) ^ (y & z)
}

#[inline]
fn big_sigma0(x: u64) -> u64
{
    x.rotate_right(28) ^ x.rotate_right(34) ^ x.rotate_right(39)
}

#[inline]
fn big_sigma1(x: u64) -> u64
{
    x.rotate_right(14) ^ x.rotate_right(18) ^ x.rotate_right(41)
}

#[inline]
fn small_sigma0(x: u64) -> u64
{
    x.rotate_right(1) ^ x.rotate_right(8) ^ (x >> 7)
}

#[inline]
fn small_sigma1(x: u64) -> u64
{
    x.rotate_right(19) ^ x.rotate_right(61) ^ (x >> 6)
}

/// One SHA-512 round (FIPS 180-4 §6.4.2 step 3) over the working variables
/// `[a, b, c, d, e, f, g, h]`, with round constant `k` and schedule word `w`. Returns the two
/// words the round computes, `d + T1` and `T1 + T2`, the next round's `e` and `a`. The other six
/// only move down one place, which the caller does by naming its variables in roles rotated by one
/// place per round (`compress`), so that no word moves between rounds.
#[expect(
    clippy::many_single_char_names,
    reason = "a to h are FIPS 180-4's names for the working variables, k and w its K and W"
)]
#[inline]
fn round(s: [u64; 8], k: u64, w: u64) -> (u64, u64)
{
    let [a, b, c, d, e, f, g, h] = s;
    let t1 = h
        .wrapping_add(big_sigma1(e))
        .wrapping_add(ch(e, f, g))
        .wrapping_add(k)
        .wrapping_add(w);
    let t2 = big_sigma0(a).wrapping_add(maj(a, b, c));
    (d.wrapping_add(t1), t1.wrapping_add(t2))
}

/// One step of the message schedule (FIPS 180-4 §6.4.2 step 1): `W[t]` from `W[t-16]`,
/// `W[t-15]`, `W[t-7]` and `W[t-2]`.
#[inline]
fn schedule(w16: u64, w15: u64, w7: u64, w2: u64) -> u64
{
    small_sigma1(w2)
        .wrapping_add(w7)
        .wrapping_add(small_sigma0(w15))
        .wrapping_add(w16)
}

/// Compress one 128-byte block into the chaining state `h` (FIPS 180-4 §6.4).
///
/// The 80 rounds run as five passes of 16, over the 16-word ring of the message schedule held in
/// the locals `w0` to `w15`, `W[t]` in `w{t mod 16}`: each pass after the first steps the schedule
/// once for each word, in order, overwriting `W[t-16]` with `W[t]`. The working variables are
/// locals too, named in rotated roles (`round`). The rounds are straight-line code over the words:
/// no branch or index depends on the message or the state.
#[expect(
    clippy::many_single_char_names,
    reason = "a to h are FIPS 180-4's names for the working variables"
)]
#[expect(
    clippy::large_stack_frames,
    reason = "the lint's estimate sums every temporary of the 16 rounds and 16 schedule steps a \
              pass spells out, with no overlap; compiled, at the opt-level 2 of both profiles, \
              they are registers, and the frame holds their spills, under 512 bytes on both \
              architectures"
)]
fn compress(h: &mut [u64; 8], block: &[u8; BLOCK_LEN])
{
    let mut words = [0u64; 16];
    for (word, chunk) in words.iter_mut().zip(block.as_chunks::<8>().0)
    {
        *word = u64::from_be_bytes(*chunk);
    }
    let [
        mut w0,
        mut w1,
        mut w2,
        mut w3,
        mut w4,
        mut w5,
        mut w6,
        mut w7,
        mut w8,
        mut w9,
        mut w10,
        mut w11,
        mut w12,
        mut w13,
        mut w14,
        mut w15,
    ] = words;
    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h_] = *h;

    for (pass, k) in K.as_chunks::<16>().0.iter().enumerate()
    {
        let [
            k0,
            k1,
            k2,
            k3,
            k4,
            k5,
            k6,
            k7,
            k8,
            k9,
            k10,
            k11,
            k12,
            k13,
            k14,
            k15,
        ] = *k;
        if pass > 0
        {
            w0 = schedule(w0, w1, w9, w14);
            w1 = schedule(w1, w2, w10, w15);
            w2 = schedule(w2, w3, w11, w0);
            w3 = schedule(w3, w4, w12, w1);
            w4 = schedule(w4, w5, w13, w2);
            w5 = schedule(w5, w6, w14, w3);
            w6 = schedule(w6, w7, w15, w4);
            w7 = schedule(w7, w8, w0, w5);
            w8 = schedule(w8, w9, w1, w6);
            w9 = schedule(w9, w10, w2, w7);
            w10 = schedule(w10, w11, w3, w8);
            w11 = schedule(w11, w12, w4, w9);
            w12 = schedule(w12, w13, w5, w10);
            w13 = schedule(w13, w14, w6, w11);
            w14 = schedule(w14, w15, w7, w12);
            w15 = schedule(w15, w0, w8, w13);
        }
        (d, h_) = round([a, b, c, d, e, f, g, h_], k0, w0);
        (c, g) = round([h_, a, b, c, d, e, f, g], k1, w1);
        (b, f) = round([g, h_, a, b, c, d, e, f], k2, w2);
        (a, e) = round([f, g, h_, a, b, c, d, e], k3, w3);
        (h_, d) = round([e, f, g, h_, a, b, c, d], k4, w4);
        (g, c) = round([d, e, f, g, h_, a, b, c], k5, w5);
        (f, b) = round([c, d, e, f, g, h_, a, b], k6, w6);
        (e, a) = round([b, c, d, e, f, g, h_, a], k7, w7);
        (d, h_) = round([a, b, c, d, e, f, g, h_], k8, w8);
        (c, g) = round([h_, a, b, c, d, e, f, g], k9, w9);
        (b, f) = round([g, h_, a, b, c, d, e, f], k10, w10);
        (a, e) = round([f, g, h_, a, b, c, d, e], k11, w11);
        (h_, d) = round([e, f, g, h_, a, b, c, d], k12, w12);
        (g, c) = round([d, e, f, g, h_, a, b, c], k13, w13);
        (f, b) = round([c, d, e, f, g, h_, a, b], k14, w14);
        (e, a) = round([b, c, d, e, f, g, h_, a], k15, w15);
    }

    for (hi, si) in h.iter_mut().zip([a, b, c, d, e, f, g, h_])
    {
        *hi = hi.wrapping_add(si);
    }
}

/// Incremental SHA-512 state.
#[derive(Clone)]
pub struct Sha512
{
    h: [u64; 8],
    buf: [u8; BLOCK_LEN],
    buf_len: usize,
    /// Bytes hashed so far; `u128` because FIPS 180-4 appends the message
    /// length as a 128-bit field.
    total_len: u128,
}

impl Sha512
{
    /// Start a fresh hash.
    #[must_use]
    pub fn new() -> Self
    {
        Self {
            h: IV,
            buf: [0u8; BLOCK_LEN],
            buf_len: 0,
            total_len: 0,
        }
    }

    /// Absorb `data`. May be called any number of times.
    pub fn update(&mut self, data: &[u8])
    {
        self.total_len = self.total_len.wrapping_add(data.len() as u128);
        let mut data = data;

        // Top up a partial buffer first.
        if self.buf_len > 0
        {
            let take = core::cmp::min(BLOCK_LEN.saturating_sub(self.buf_len), data.len());
            let (Some(head), Some(rest)) = (data.get(..take), data.get(take..))
            else
            {
                return;
            };
            for (dst, src) in self.buf.iter_mut().skip(self.buf_len).zip(head)
            {
                *dst = *src;
            }
            self.buf_len = self.buf_len.saturating_add(take);
            data = rest;
            if self.buf_len == BLOCK_LEN
            {
                let block = self.buf;
                compress(&mut self.h, &block);
                self.buf_len = 0;
            }
        }

        // Consume whole blocks straight from the input.
        let (blocks, rest) = data.as_chunks::<BLOCK_LEN>();
        for block in blocks
        {
            compress(&mut self.h, block);
        }
        data = rest;

        // Stash the remainder (shorter than one block).
        if !data.is_empty()
        {
            for (dst, src) in self.buf.iter_mut().zip(data)
            {
                *dst = *src;
            }
            self.buf_len = data.len();
        }
    }

    /// Pad and emit the 64-byte digest, consuming the state.
    #[must_use]
    pub fn finalize(mut self) -> [u8; DIGEST_LEN]
    {
        // FIPS 180-4 §5.1.2: append 0x80, zero-pad so the length lands in the
        // final 16 bytes of a block, then the 128-bit big-endian bit length.
        let bit_len: u128 = self.total_len << 3;

        // `buf_len < BLOCK_LEN` always holds, so the 0x80 byte has a slot.
        let mut pad = self.buf_len.saturating_add(1);
        if let Some(byte) = self.buf.get_mut(self.buf_len)
        {
            *byte = 0x80;
        }

        if pad > BLOCK_LEN - 16
        {
            // Length field spills into a second block: flush this one first.
            for byte in self.buf.iter_mut().skip(pad)
            {
                *byte = 0;
            }
            let block = self.buf;
            compress(&mut self.h, &block);
            pad = 0;
        }

        // Zero up to the end of the block; the length field then overwrites the last 16 bytes.
        for byte in self.buf.iter_mut().skip(pad)
        {
            *byte = 0;
        }
        if let Some(len_field) = self.buf.as_chunks_mut::<16>().0.last_mut()
        {
            *len_field = bit_len.to_be_bytes();
        }
        let block = self.buf;
        compress(&mut self.h, &block);

        let mut out = [0u8; DIGEST_LEN];
        for (chunk, word) in out.as_chunks_mut::<8>().0.iter_mut().zip(self.h.iter())
        {
            *chunk = word.to_be_bytes();
        }
        out
    }
}

impl Default for Sha512
{
    fn default() -> Self
    {
        Self::new()
    }
}

/// One-shot SHA-512 of `data`.
#[must_use]
pub fn sha512(data: &[u8]) -> [u8; DIGEST_LEN]
{
    let mut s = Sha512::new();
    s.update(data);
    s.finalize()
}

// ── Known-answer tests ───────────────────────────────────────────────────────

struct Sha512Kat
{
    msg: &'static [u8],
    digest: [u8; DIGEST_LEN],
}

/// NIST SHA-512 example vectors (FIPS 180-2 Appendix C) plus the
/// empty-string vector.
const SHA512_KATS: &[Sha512Kat] = &[
    // SHA-512("")
    Sha512Kat {
        msg: b"",
        digest: [
            0xcf, 0x83, 0xe1, 0x35, 0x7e, 0xef, 0xb8, 0xbd, 0xf1, 0x54, 0x28, 0x50, 0xd6, 0x6d,
            0x80, 0x07, 0xd6, 0x20, 0xe4, 0x05, 0x0b, 0x57, 0x15, 0xdc, 0x83, 0xf4, 0xa9, 0x21,
            0xd3, 0x6c, 0xe9, 0xce, 0x47, 0xd0, 0xd1, 0x3c, 0x5d, 0x85, 0xf2, 0xb0, 0xff, 0x83,
            0x18, 0xd2, 0x87, 0x7e, 0xec, 0x2f, 0x63, 0xb9, 0x31, 0xbd, 0x47, 0x41, 0x7a, 0x81,
            0xa5, 0x38, 0x32, 0x7a, 0xf9, 0x27, 0xda, 0x3e,
        ],
    },
    // FIPS 180-2 C.1: SHA-512("abc")
    Sha512Kat {
        msg: b"abc",
        digest: [
            0xdd, 0xaf, 0x35, 0xa1, 0x93, 0x61, 0x7a, 0xba, 0xcc, 0x41, 0x73, 0x49, 0xae, 0x20,
            0x41, 0x31, 0x12, 0xe6, 0xfa, 0x4e, 0x89, 0xa9, 0x7e, 0xa2, 0x0a, 0x9e, 0xee, 0xe6,
            0x4b, 0x55, 0xd3, 0x9a, 0x21, 0x92, 0x99, 0x2a, 0x27, 0x4f, 0xc1, 0xa8, 0x36, 0xba,
            0x3c, 0x23, 0xa3, 0xfe, 0xeb, 0xbd, 0x45, 0x4d, 0x44, 0x23, 0x64, 0x3c, 0xe8, 0x0e,
            0x2a, 0x9a, 0xc9, 0x4f, 0xa5, 0x4c, 0xa4, 0x9f,
        ],
    },
    // FIPS 180-2 C.2: the 112-byte two-block message.
    Sha512Kat {
        msg: b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
        digest: [
            0x8e, 0x95, 0x9b, 0x75, 0xda, 0xe3, 0x13, 0xda, 0x8c, 0xf4, 0xf7, 0x28, 0x14, 0xfc,
            0x14, 0x3f, 0x8f, 0x77, 0x79, 0xc6, 0xeb, 0x9f, 0x7f, 0xa1, 0x72, 0x99, 0xae, 0xad,
            0xb6, 0x88, 0x90, 0x18, 0x50, 0x1d, 0x28, 0x9e, 0x49, 0x00, 0xf7, 0xe4, 0x33, 0x1b,
            0x99, 0xde, 0xc4, 0xb5, 0x43, 0x3a, 0xc7, 0xd3, 0x29, 0xee, 0xb6, 0xdd, 0x26, 0x54,
            0x5e, 0x96, 0xe5, 0x5b, 0x87, 0x4b, 0xe9, 0x09,
        ],
    },
];

/// Run the SHA-512 known-answer tests. Returns the first failing case as an
/// error string, or `Ok(())` if all pass. Compiled in all builds so host and
/// on-target (ktest) runs share identical logic.
///
/// # Errors
///
/// Returns a descriptive `&'static str` on the first mismatch.
pub fn run_sha512_kats() -> Result<(), &'static str>
{
    for kat in SHA512_KATS
    {
        if sha512(kat.msg) != kat.digest
        {
            return Err("sha512: KAT digest mismatch");
        }
    }

    // Incremental must equal one-shot regardless of chunk boundaries.
    let mut s = Sha512::new();
    s.update(b"a");
    s.update(b"bc");
    if s.finalize() != sha512(b"abc")
    {
        return Err("sha512: incremental != one-shot");
    }

    // Padding-boundary self-consistency: one-shot must equal byte-at-a-time for
    // lengths around the 112/128 padding edges and across multiple blocks.
    let scratch = [0x61u8; 300];
    for &len in &[
        0usize, 1, 55, 56, 63, 64, 111, 112, 127, 128, 129, 200, 256, 300,
    ]
    {
        let Some(msg) = scratch.get(..len)
        else
        {
            return Err("sha512: bad scratch length");
        };
        let mut inc = Sha512::new();
        for b in msg
        {
            inc.update(core::slice::from_ref(b));
        }
        if inc.finalize() != sha512(msg)
        {
            return Err("sha512: padding-boundary inconsistency");
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests
{
    use super::*;

    use crypto_testkit::differential;
    use crypto_testkit::sha512::{self as reference, Input};

    #[test]
    fn kats_pass()
    {
        assert_eq!(run_sha512_kats(), Ok(()));
    }

    #[test]
    fn one_shot_and_incremental_digests_agree_with_the_reference()
    {
        let inputs = reference::load().unwrap();
        let one_shot = differential::compare(
            "sha512 one-shot",
            inputs.iter(),
            |i: &&Input| sha512(&i.data),
            |i| i.digest,
        );
        assert!(one_shot.agrees(), "{one_shot}");
        let incremental = differential::compare(
            "sha512 incremental",
            inputs.iter(),
            |i: &&Input| {
                let mut hasher = Sha512::new();
                for piece in i.pieces()
                {
                    hasher.update(piece);
                }
                hasher.finalize()
            },
            |i| i.digest,
        );
        assert!(incremental.agrees(), "{incremental}");
    }
}
