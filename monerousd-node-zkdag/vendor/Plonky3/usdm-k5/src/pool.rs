// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0

//! K5a — one key of a committee's pool, made by the committee and opened by the payee alone
//! (docs/LATE-UPDATE-FUNDS-DEEP-AUDIT-20261202.md §K5 v2 items 2 and 3).
//!
//! * **Made in advance, by nobody:** the note key's [`KEY_BITS`] bits are daBits (one uniform bit shared over Z_q AND KoalaBear),
//!   and the encryption's noise `(ρ, e1, e2)` is CBD(2) from shared bits over Z_q. No d members know any of it.
//! * **Delivered at pay time in one step a member:** given the payer's one-time key `b'`, member i encrypts its shares
//!   ([`member_piece`]); any d + 1 pieces combine ([`crate::mlwe::combine`]) into the ciphertext the payee's `s' = s + δ` opens.
//! * **The SAME key in both worlds:** the committee folds with the key's KoalaBear lanes ([`lanes_p`], linear in the bits, so no
//!   member computes anything), and the payee computes the same lanes from the bits it decrypted ([`lanes_from_bits`]). The pin
//!   `the_key_the_payee_opens_is_the_key_the_committee_holds` is that agreement.
//! * **Scale:** a pool key is 256 daBits + 7,168 noise bits, made offline; a member keeps its shares of them (a constant per key);
//!   a payment spends one key. After a year: a pool holds only keys not yet issued; issued keys leave the pool (K5d drops unused
//!   ones after D_use), so nothing accumulates.

use crate::mlwe::{share_ct, HALF};
use crate::mpc::{cbd_from_bits, dabit, Committee, Fp, Shared, Stream};
use crate::ring::{Mat, Poly, Vect, K, N};

/// The bits of a note key: 8 KoalaBear lanes of 30 uniform bits (240 bits) — exactly one digest, so `nf = P(k_N, leaf)` and
/// `com = P(k_N, COM_DOMAIN)` read it as a digest. DECIDED (lane o1, 2026-12-03): no separate opening randomness `r`: the key is itself
/// 240 secret uniform bits, so `P(k_N, domain)` already hides it, and ONE ciphertext (256-bit message) carries everything the payee
/// needs (with `r` the payload would need 480 bits: two ciphertexts, 2,688 B).
pub const KEY_BITS: usize = 240;
/// Bits a KoalaBear lane carries (2^30 < p = 2^31 − 2^24 + 1).
pub const LANE_BITS: usize = 30;
/// Lanes of a note key over KoalaBear.
pub const LANES: usize = KEY_BITS.div_ceil(LANE_BITS);

/// One pool key, as the committee holds it: every value a vector of the n members' shares.
pub struct PoolKey {
    pub bits_q: Vec<Shared>,
    pub bits_p: Vec<Shared>,
    pub rho: Vec<Shared>,
    pub e1: Vec<Shared>,
    pub e2: Vec<Shared>,
}

/// Make one pool key (offline). `Err(i)`: member i lied in an opening; the committee excludes it and makes the key again without it
/// (a liar costs a re-run, never the process: pillar 11).
pub fn make_pool_key(c: &Committee, fq: &Fp, fp: &Fp, rngs: &mut [Stream]) -> Result<PoolKey, usize> {
    let mut bits_q = Vec::with_capacity(KEY_BITS);
    let mut bits_p = Vec::with_capacity(KEY_BITS);
    for _ in 0..KEY_BITS {
        let (bq, bp) = dabit(c, fq, fp, rngs)?;
        bits_q.push(bq);
        bits_p.push(bp);
    }
    let mut noise = |count: usize| -> Result<Vec<Shared>, usize> {
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let mut bits = Vec::with_capacity(4);
            for _ in 0..4 {
                bits.push(c.random_bit(fq, rngs)?);
            }
            out.push(cbd_from_bits(c, fq, &bits));
        }
        Ok(out)
    };
    let rho = noise(K * N)?;
    let e1 = noise(K * N)?;
    let e2 = noise(N)?;
    Ok(PoolKey { bits_q, bits_p, rho, e1, e2 })
}

fn poly_of(shares: &[Shared], member: usize, scale: u64) -> Poly {
    let mut p = [0i32; N];
    for (c, s) in shares.iter().enumerate() {
        p[c] = ((s[member] * scale) % crate::mpc::Q_KEM) as i32;
    }
    Poly(p)
}

/// Member `i`'s piece of the ciphertext to the one-time key `bp`, from its shares alone.
pub fn member_piece(a: &Mat, bp: &Vect, key: &PoolKey, i: usize) -> (i32, (Vect, Poly)) {
    let rho: Vect = [poly_of(&key.rho[0..N], i, 1), poly_of(&key.rho[N..2 * N], i, 1), poly_of(&key.rho[2 * N..3 * N], i, 1)];
    let e1: Vect = [poly_of(&key.e1[0..N], i, 1), poly_of(&key.e1[N..2 * N], i, 1), poly_of(&key.e1[2 * N..3 * N], i, 1)];
    let e2 = poly_of(&key.e2, i, 1);
    let m = poly_of(&key.bits_q, i, HALF as u64);
    ((i + 1) as i32, share_ct(a, bp, &rho, &e1, &e2, &m))
}

/// The committee's shares of the key's KoalaBear lanes: lane j = Σ 2^k · bit_{30j + k} (linear: no member computes anything).
pub fn lanes_p(c: &Committee, fp: &Fp, key: &PoolKey) -> Vec<Shared> {
    (0..LANES)
        .map(|j| {
            let mut acc = vec![0u64; c.n];
            for k in 0..LANE_BITS {
                let b = j * LANE_BITS + k;
                if b < KEY_BITS {
                    acc = c.add(fp, &acc, &c.scale(fp, &key.bits_p[b], 1u64 << k));
                }
            }
            acc
        })
        .collect()
}

/// The payee's lanes from the bits it decrypted.
pub fn lanes_from_bits(m: &[u8; 32]) -> Vec<u64> {
    (0..LANES)
        .map(|j| {
            (0..LANE_BITS).fold(0u64, |acc, k| {
                let b = j * LANE_BITS + k;
                if b < KEY_BITS {
                    acc | ((((m[b / 8] >> (b % 8)) & 1) as u64) << k)
                } else {
                    acc
                }
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mlwe::{address_key, combine, common_matrix, decrypt, one_time_key, one_time_secret};
    use crate::mpc::{P_KOALA, Q_KEM};

    fn seed(tag: u8) -> [u8; 32] {
        let mut s = [0u8; 32];
        s[0] = tag;
        s[31] = 0x5a;
        s
    }

    #[test]
    fn the_key_the_payee_opens_is_the_key_the_committee_holds() {
        let c = Committee::new(9, 3);
        let (fq, fp) = (Fp { p: Q_KEM }, Fp { p: P_KOALA });
        let mut rngs: Vec<Stream> = (0..9u64).map(|i| Stream::new(b"pool", i)).collect();
        let key = make_pool_key(&c, &fq, &fp, &mut rngs).unwrap();
        let a = common_matrix();
        let addr = address_key(&a, &seed(1));
        let (bp, delta) = one_time_key(&a, &addr.b, &seed(2));
        // any d + 1 members answer the payer
        for pick in [[0usize, 1, 2, 3], [2, 4, 6, 8], [5, 6, 7, 8]] {
            let pieces: Vec<_> = pick.iter().map(|&i| member_piece(&a, &bp, &key, i)).collect();
            let ct = combine(&pieces);
            let m = decrypt(&one_time_secret(&addr.s, &delta), &ct);
            let held: Vec<u64> = lanes_p(&c, &fp, &key).iter().map(|l| c.open(&fp, l, c.d)).collect();
            assert_eq!(lanes_from_bits(&m), held, "members {pick:?}");
        }
    }

    #[test]
    fn d_members_pieces_do_not_give_the_payee_the_key() {
        let c = Committee::new(9, 3);
        let (fq, fp) = (Fp { p: Q_KEM }, Fp { p: P_KOALA });
        let mut rngs: Vec<Stream> = (0..9u64).map(|i| Stream::new(b"pool-few", i)).collect();
        let key = make_pool_key(&c, &fq, &fp, &mut rngs).unwrap();
        let a = common_matrix();
        let addr = address_key(&a, &seed(1));
        let (bp, delta) = one_time_key(&a, &addr.b, &seed(2));
        let pieces: Vec<_> = [0usize, 1, 2].iter().map(|&i| member_piece(&a, &bp, &key, i)).collect();
        let m = decrypt(&one_time_secret(&addr.s, &delta), &combine(&pieces));
        let held: Vec<u64> = lanes_p(&c, &fp, &key).iter().map(|l| c.open(&fp, l, c.d)).collect();
        assert_ne!(lanes_from_bits(&m), held);
    }
}
