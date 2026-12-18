// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0

//! K5b — the one-time Module-LWE key and the committee's LINEAR encryption of a note key (docs/LATE-UPDATE-FUNDS-DEEP-AUDIT-20261202.md
//! §K5 v2 item 3).
//!
//! * **Address key:** `b = A·s + e` over ONE system-wide matrix `A` ([`common_matrix`]), `s, e ← CBD(2)` (ML-KEM-768's η1).
//! * **One-time key:** the payer draws `δ, e' ← CBD(2)` and hands the committee `b' = b + A·δ + e'`. `b' − b = A·δ + e'` is an MLWE
//!   sample at ML-KEM-768's own dimension and noise, so telling `b'` from uniform, or testing it against an address, is
//!   decision-MLWE (the Spirit / Module-LWE SAP shape, ePrint 2023/1148, arXiv 2501.13733). The payee decrypts with `s' = s + δ`;
//!   the payer, holding `δ` and not `s`, cannot.
//! * **Encryption:** ML-KEM's CPA layer (FIPS 203 K-PKE without its NTT domain): `u = Aᵀρ + e1`, `v = b'ᵀρ + e2 + ⌈q/2⌉·m`,
//!   sent as `u` at 12 bits and `v` at 6 bits ([`DU`], [`DV`]): 1,344 bytes. MEASURED (scratchpad/k5/kem_failure.py, exact
//!   convolution, reproducing ML-KEM-768's published 2^-164 as its check): with the one-time key's CBD(4) noise ML-KEM-768's own
//!   compression (10, 4) fails at ≤ 2^-83.7, and (12, 6) at ≤ 2^-146.6 — the margin K5 keeps.
//! * **Linear in its secrets:** `u` and `v` are linear in `(ρ, e1, e2, m)`, so committee member i encrypts its Shamir shares
//!   locally ([`share_ct`]) and any t member pieces combine by Lagrange weights into the encryption of the dealt secrets
//!   ([`combine`]); compression comes after the combination (it is not linear). No member sees `m`, `ρ` or the noise.
//! * **What protects it (AI resistance):** (d) a conjecture — Module-LWE at ML-KEM-768's parameters — for both the key's secrecy and
//!   the one-time key's unlinkability; (a) the payee's check that the opened note key opens its commitment (the integrity this CPA
//!   layer does not give; K5c). A lying member's piece makes the combined ciphertext open to a key that fails that check, and the
//!   payee falls back to (A). No decryption oracle is exposed: the wallet never answers whether a ciphertext opened.
//! * **Scale:** one ciphertext a payment (1,344 B, a constant); a member's work is k² + 2k ring products a payment.
//! * After a year: nothing here holds state.

use crate::ring::{compress, dot, mat_t_vec, mat_vec, reduce, vadd, decompress, Mat, Poly, Vect, K, N, Q};
use crate::shamir::lagrange_at_zero;
use crate::xof::Shake;

/// Bits a coefficient of `u` (12 = sent whole; see the module doc for the measured failure bound).
pub const DU: u32 = 12;
/// Bits a coefficient of `v`.
pub const DV: u32 = 6;
/// ⌈q/2⌉, the encoding of a 1 bit.
pub const HALF: i32 = (Q + 1) / 2;
/// The bytes of one ciphertext: K·N·DU + N·DV bits.
pub const CT_BYTES: usize = (K * N * DU as usize + N * DV as usize) / 8;

fn shake128(parts: &[&[u8]]) -> Shake {
    let mut s = Shake::v128();
    for p in parts {
        s.update(p);
    }
    s
}

fn shake256(parts: &[&[u8]]) -> Shake {
    let mut s = Shake::v256();
    for p in parts {
        s.update(p);
    }
    s
}

/// The system-wide matrix: every entry sampled uniformly from SHAKE128 by rejection (FIPS 203 SampleNTT's parse, taken here in
/// the coefficient domain; uniform either way). One fixed seed: every address and every one-time key shares it, which is what
/// makes `b'` unlinkable (an address-local matrix seed would name its owner).
pub fn common_matrix() -> Mat {
    let mut m: Mat = [[Poly::zero(), Poly::zero(), Poly::zero()], [Poly::zero(), Poly::zero(), Poly::zero()], [Poly::zero(), Poly::zero(), Poly::zero()]];
    for i in 0..K {
        for j in 0..K {
            let mut x = shake128(&[b"MUSD/k5/common-matrix/v1", &[i as u8, j as u8]]);
            let mut c = 0usize;
            let mut buf = [0u8; 3];
            while c < N {
                x.squeeze(&mut buf);
                let d1 = (buf[0] as i32) | (((buf[1] as i32) & 0x0f) << 8);
                let d2 = ((buf[1] as i32) >> 4) | ((buf[2] as i32) << 4);
                if d1 < Q {
                    m[i][j].0[c] = d1;
                    c += 1;
                }
                if d2 < Q && c < N {
                    m[i][j].0[c] = d2;
                    c += 1;
                }
            }
        }
    }
    m
}

/// CBD(η) (FIPS 203 SamplePolyCBD) from SHAKE256(seed ‖ domain ‖ nonce).
pub fn cbd(eta: usize, seed: &[u8; 32], domain: &[u8], nonce: u8) -> Poly {
    let mut bytes = vec![0u8; 64 * eta];
    shake256(&[seed, domain, &[nonce]]).squeeze(&mut bytes);
    let bit = |k: usize| ((bytes[k / 8] >> (k % 8)) & 1) as i64;
    let mut p = [0i32; N];
    for (i, c) in p.iter_mut().enumerate() {
        let a: i64 = (0..eta).map(|j| bit(2 * i * eta + j)).sum();
        let b: i64 = (0..eta).map(|j| bit(2 * i * eta + eta + j)).sum();
        *c = reduce(a - b);
    }
    Poly(p)
}

fn cbd_vec(seed: &[u8; 32], domain: &[u8], first: u8) -> Vect {
    [cbd(2, seed, domain, first), cbd(2, seed, domain, first + 1), cbd(2, seed, domain, first + 2)]
}

/// An address key: the secret `s` the payee's seed derives, and the public `b = A·s + e`.
pub struct AddressKey {
    pub s: Vect,
    pub b: Vect,
}

/// The address key from a 32-byte seed (the wallet derives it from the person's seed; drawn from the OS CSPRNG in tests).
pub fn address_key(a: &Mat, seed: &[u8; 32]) -> AddressKey {
    let s = cbd_vec(seed, b"MUSD/k5/addr-s/v1", 0);
    let e = cbd_vec(seed, b"MUSD/k5/addr-e/v1", 0);
    AddressKey { b: vadd(&mat_vec(a, &s), &e), s }
}

/// The payer's one-time key for one payment: `(b', δ)`, `b' = b + A·δ + e'`, from a fresh 32-byte draw.
pub fn one_time_key(a: &Mat, b: &Vect, draw: &[u8; 32]) -> (Vect, Vect) {
    let delta = cbd_vec(draw, b"MUSD/k5/ot-delta/v1", 0);
    let e2 = cbd_vec(draw, b"MUSD/k5/ot-e/v1", 0);
    (vadd(&vadd(b, &mat_vec(a, &delta)), &e2), delta)
}

/// The payee's one-time secret `s' = s + δ` (δ reaches the payee inside the payload the payer encrypts to it).
pub fn one_time_secret(s: &Vect, delta: &Vect) -> Vect {
    vadd(s, delta)
}

/// A ciphertext, compressed: `u` at [`DU`] bits, `v` at [`DV`] bits.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Ct {
    pub u: [Vec<u16>; K],
    pub v: Vec<u16>,
}

impl Ct {
    /// Its wire size in bytes, packed: [`CT_BYTES`].
    pub fn wire_len(&self) -> usize {
        (self.u.iter().map(|p| p.len()).sum::<usize>() * DU as usize + self.v.len() * DV as usize) / 8
    }
}

/// The message encoding: bit i → ⌈q/2⌉ at coefficient i.
pub fn encode(m: &[u8; 32]) -> Poly {
    let mut p = [0i32; N];
    for (i, c) in p.iter_mut().enumerate() {
        *c = (((m[i / 8] >> (i % 8)) & 1) as i32) * HALF;
    }
    Poly(p)
}

/// The uncompressed pair `(u, v)` for secrets `(ρ, e1, e2)` and an ENCODED message (or a member's shares of all four): linear in
/// all of them, which is what lets members encrypt their shares.
pub fn share_ct(a: &Mat, bp: &Vect, rho: &Vect, e1: &Vect, e2: &Poly, m_enc: &Poly) -> (Vect, Poly) {
    let u = vadd(&mat_t_vec(a, rho), e1);
    let v = dot(bp, rho).add(e2).add(m_enc);
    (u, v)
}

/// Combine member pieces `(x_i, (u_i, v_i))` by Lagrange weights at 0, then compress. With t honest pieces of one dealing this is
/// the encryption of the dealt secrets.
pub fn combine(pieces: &[(i32, (Vect, Poly))]) -> Ct {
    let xs: Vec<i32> = pieces.iter().map(|p| p.0).collect();
    let l = lagrange_at_zero(&xs);
    let mut u = crate::ring::vzero();
    let mut v = Poly::zero();
    for ((_, (ui, vi)), &w) in pieces.iter().zip(&l) {
        u = vadd(&u, &crate::ring::vscale(ui, w));
        v = v.add(&vi.scale(w));
    }
    Ct { u: [compress(&u[0], DU), compress(&u[1], DU), compress(&u[2], DU)], v: compress(&v, DV) }
}

/// One-party encryption (the same map, no shares): the reference the combined ciphertext is checked against.
pub fn encrypt(a: &Mat, bp: &Vect, m: &[u8; 32], coins: &[u8; 32]) -> Ct {
    let rho = cbd_vec(coins, b"MUSD/k5/enc-rho/v1", 0);
    let e1 = cbd_vec(coins, b"MUSD/k5/enc-e1/v1", 0);
    let e2 = cbd(2, coins, b"MUSD/k5/enc-e2/v1", 0);
    let (u, v) = share_ct(a, bp, &rho, &e1, &e2, &encode(m));
    Ct { u: [compress(&u[0], DU), compress(&u[1], DU), compress(&u[2], DU)], v: compress(&v, DV) }
}

/// Decrypt with a secret (the payee's `s' = s + δ`): `round(2/q · (v − s'ᵀu)) mod 2` a coefficient.
pub fn decrypt(sk: &Vect, ct: &Ct) -> [u8; 32] {
    let u: Vect = [decompress(&ct.u[0], DU), decompress(&ct.u[1], DU), decompress(&ct.u[2], DU)];
    let w = decompress(&ct.v, DV).sub(&dot(sk, &u));
    let mut m = [0u8; 32];
    for i in 0..N {
        let bit = compress(&Poly({ let mut p = [0i32; N]; p[0] = w.0[i]; p }), 1)[0] & 1;
        m[i / 8] |= (bit as u8) << (i % 8);
    }
    m
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shamir::share;

    fn seed(tag: u8) -> [u8; 32] {
        let mut s = [0u8; 32];
        shake256(&[b"MUSD/k5/test-seed", &[tag]]).squeeze(&mut s);
        s
    }

    fn msg() -> [u8; 32] {
        seed(200)
    }

    #[test]
    fn the_one_time_key_decrypts_with_s_plus_delta() {
        let a = common_matrix();
        let k = address_key(&a, &seed(1));
        let (bp, delta) = one_time_key(&a, &k.b, &seed(2));
        let ct = encrypt(&a, &bp, &msg(), &seed(3));
        assert_eq!(ct.wire_len(), CT_BYTES);
        assert_eq!(CT_BYTES, 1344);
        assert_eq!(decrypt(&one_time_secret(&k.s, &delta), &ct), msg());
    }

    #[test]
    fn the_address_secret_alone_and_the_payers_delta_alone_do_not_decrypt() {
        let a = common_matrix();
        let k = address_key(&a, &seed(1));
        let (bp, delta) = one_time_key(&a, &k.b, &seed(2));
        let ct = encrypt(&a, &bp, &msg(), &seed(3));
        // the payee's old secret against the one-time key: the A·δ term is left in and garbles every bit
        assert_ne!(decrypt(&k.s, &ct), msg());
        // the payer, holding δ but not s
        assert_ne!(decrypt(&delta, &ct), msg());
    }

    #[test]
    fn two_one_time_keys_of_one_address_differ_from_it_and_from_each_other() {
        let a = common_matrix();
        let k = address_key(&a, &seed(1));
        let (b1, _) = one_time_key(&a, &k.b, &seed(2));
        let (b2, _) = one_time_key(&a, &k.b, &seed(4));
        assert_ne!(b1, k.b);
        assert_ne!(b2, k.b);
        assert_ne!(b1, b2);
    }

    /// A dealer's sharing of (ρ, e1, e2, m) among n members at threshold t; member i's pieces are computed from its shares alone.
    fn dealt_pieces(a: &Mat, bp: &Vect, t: usize, n: usize, coins: &[u8; 32]) -> Vec<(i32, (Vect, Poly))> {
        let rho = cbd_vec(coins, b"MUSD/k5/enc-rho/v1", 0);
        let e1 = cbd_vec(coins, b"MUSD/k5/enc-e1/v1", 0);
        let e2 = cbd(2, coins, b"MUSD/k5/enc-e2/v1", 0);
        let m = encode(&msg());
        let mut hi = shake256(&[b"MUSD/k5/test-dealer", coins]);
        let mut draw = || {
            let mut b = [0u8; 2];
            hi.squeeze(&mut b);
            reduce(u16::from_le_bytes(b) as i64)
        };
        // shares[member][…]: share every coefficient of every secret
        let mut sh_poly = |p: &Poly| -> Vec<Poly> {
            let mut out = vec![Poly::zero(); n];
            for c in 0..N {
                let coeffs: Vec<i32> = (0..t - 1).map(|_| draw()).collect();
                for (i, s) in share(p.0[c], &coeffs, n).into_iter().enumerate() {
                    out[i].0[c] = s;
                }
            }
            out
        };
        let rho_s: Vec<Vec<Poly>> = rho.iter().map(|p| sh_poly(p)).collect();
        let e1_s: Vec<Vec<Poly>> = e1.iter().map(|p| sh_poly(p)).collect();
        let e2_s = sh_poly(&e2);
        let m_s = sh_poly(&m);
        (0..n)
            .map(|i| {
                let r: Vect = [rho_s[0][i].clone(), rho_s[1][i].clone(), rho_s[2][i].clone()];
                let e: Vect = [e1_s[0][i].clone(), e1_s[1][i].clone(), e1_s[2][i].clone()];
                ((i + 1) as i32, share_ct(a, bp, &r, &e, &e2_s[i], &m_s[i]))
            })
            .collect()
    }

    #[test]
    fn any_t_members_pieces_combine_to_the_encryption_of_the_dealt_key() {
        let a = common_matrix();
        let k = address_key(&a, &seed(1));
        let (bp, delta) = one_time_key(&a, &k.b, &seed(2));
        let pieces = dealt_pieces(&a, &bp, 5, 7, &seed(3));
        let whole = encrypt(&a, &bp, &msg(), &seed(3));
        let sk = one_time_secret(&k.s, &delta);
        for pick in [[0usize, 1, 2, 3, 4], [2, 3, 4, 5, 6], [0, 2, 4, 5, 6]] {
            let chosen: Vec<_> = pick.iter().map(|&i| pieces[i].clone()).collect();
            let ct = combine(&chosen);
            assert_eq!(ct, whole, "t pieces are the one-party ciphertext of the same secrets, bit for bit");
            assert_eq!(decrypt(&sk, &ct), msg());
        }
    }

    #[test]
    fn fewer_than_t_members_pieces_open_nothing() {
        let a = common_matrix();
        let k = address_key(&a, &seed(1));
        let (bp, delta) = one_time_key(&a, &k.b, &seed(2));
        let pieces = dealt_pieces(&a, &bp, 5, 7, &seed(3));
        let ct = combine(&pieces[..4]);
        assert_ne!(decrypt(&one_time_secret(&k.s, &delta), &ct), msg());
    }
}
