// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0

//! The ring of ML-KEM (FIPS 203): R_q = Z_q[X]/(X^256 + 1), q = 3329, and rank-3 vectors and matrices over it.
//!
//! Multiplication is the schoolbook negacyclic product, chosen for being checkable by eye over speed (a member's one-time
//! encryption is k² + k products a payment, ≈ 0.8 M small multiplications); an NTT is a later, measured change.
//! What this holds: values only, no state. After a year of use: nothing accumulates here.

/// The modulus of ML-KEM.
pub const Q: i32 = 3329;
/// The ring degree.
pub const N: usize = 256;
/// The module rank of ML-KEM-768.
pub const K: usize = 3;

/// Reduce any integer to its representative in [0, q).
#[inline]
pub fn reduce(x: i64) -> i32 {
    x.rem_euclid(Q as i64) as i32
}

/// A ring element, coefficients in [0, q).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Poly(pub [i32; N]);

impl Poly {
    pub fn zero() -> Self {
        Poly([0; N])
    }
    pub fn add(&self, o: &Poly) -> Poly {
        let mut r = [0i32; N];
        for i in 0..N {
            r[i] = reduce(self.0[i] as i64 + o.0[i] as i64);
        }
        Poly(r)
    }
    pub fn sub(&self, o: &Poly) -> Poly {
        let mut r = [0i32; N];
        for i in 0..N {
            r[i] = reduce(self.0[i] as i64 - o.0[i] as i64);
        }
        Poly(r)
    }
    /// Multiply every coefficient by a constant of Z_q.
    pub fn scale(&self, c: i32) -> Poly {
        let mut r = [0i32; N];
        for i in 0..N {
            r[i] = reduce(self.0[i] as i64 * c as i64);
        }
        Poly(r)
    }
    /// The negacyclic product (X^256 = −1).
    pub fn mul(&self, o: &Poly) -> Poly {
        let mut acc = [0i64; N];
        for i in 0..N {
            let a = self.0[i] as i64;
            if a == 0 {
                continue;
            }
            for j in 0..N {
                let p = a * o.0[j] as i64;
                let k = i + j;
                if k < N {
                    acc[k] += p;
                } else {
                    acc[k - N] -= p;
                }
            }
        }
        let mut r = [0i32; N];
        for i in 0..N {
            r[i] = reduce(acc[i]);
        }
        Poly(r)
    }
}

/// A vector of K ring elements.
pub type Vect = [Poly; K];
/// A K×K matrix of ring elements, row-major.
pub type Mat = [[Poly; K]; K];

pub fn vzero() -> Vect {
    [Poly::zero(), Poly::zero(), Poly::zero()]
}

pub fn vadd(a: &Vect, b: &Vect) -> Vect {
    [a[0].add(&b[0]), a[1].add(&b[1]), a[2].add(&b[2])]
}

pub fn vscale(a: &Vect, c: i32) -> Vect {
    [a[0].scale(c), a[1].scale(c), a[2].scale(c)]
}

/// The inner product a^T b.
pub fn dot(a: &Vect, b: &Vect) -> Poly {
    let mut r = Poly::zero();
    for i in 0..K {
        r = r.add(&a[i].mul(&b[i]));
    }
    r
}

/// A · v.
pub fn mat_vec(a: &Mat, v: &Vect) -> Vect {
    let mut r = vzero();
    for i in 0..K {
        for j in 0..K {
            r[i] = r[i].add(&a[i][j].mul(&v[j]));
        }
    }
    r
}

/// A^T · v.
pub fn mat_t_vec(a: &Mat, v: &Vect) -> Vect {
    let mut r = vzero();
    for i in 0..K {
        for j in 0..K {
            r[i] = r[i].add(&a[j][i].mul(&v[j]));
        }
    }
    r
}

/// Compress_d (FIPS 203 §4.2.1): round(2^d / q · x) mod 2^d, coefficientwise.
pub fn compress(p: &Poly, d: u32) -> Vec<u16> {
    let two = 1i64 << d;
    p.0.iter().map(|&x| (((x as i64 * two + (Q as i64) / 2) / Q as i64) % two) as u16).collect()
}

/// Decompress_d: round(q / 2^d · y).
pub fn decompress(c: &[u16], d: u32) -> Poly {
    let two = 1i64 << d;
    let mut r = [0i32; N];
    for i in 0..N {
        r[i] = reduce((c[i] as i64 * Q as i64 + two / 2) / two);
    }
    Poly(r)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negacyclic_wraps_with_a_minus_sign() {
        // X^255 · X = X^256 = −1
        let mut a = Poly::zero();
        a.0[255] = 1;
        let mut b = Poly::zero();
        b.0[1] = 1;
        let c = a.mul(&b);
        assert_eq!(c.0[0], Q - 1);
        assert!(c.0[1..].iter().all(|&x| x == 0));
    }

    #[test]
    fn vscale_and_vadd_act_on_every_coefficient_of_every_entry() {
        let mut a = vzero();
        a[0].0[0] = 2;
        a[1].0[5] = Q - 1;
        a[2].0[255] = 1000;
        let s = vscale(&a, 3);
        assert_eq!((s[0].0[0], s[1].0[5], s[2].0[255]), (6, Q - 3, 3000));
        let t = vadd(&s, &a);
        assert_eq!((t[0].0[0], t[1].0[5], t[2].0[255]), (8, Q - 4, 4000 % Q));
    }

    #[test]
    fn compress_round_trip_error_is_within_the_fips_203_bound() {
        // FIPS 203 §4.2.1: |Decompress_d(Compress_d(x)) − x| mod± q ≤ round(q / 2^(d+1))
        for d in [4u32, 6, 10, 11] {
            let bound = ((Q as i64 + (1i64 << (d + 1)) / 2) / (1i64 << (d + 1))) as i32;
            let mut p = Poly::zero();
            for x in 0..Q {
                p.0[(x as usize) % N] = x;
                let y = decompress(&compress(&p, d), d).0[(x as usize) % N];
                let mut e = (y - x).rem_euclid(Q);
                if e > Q / 2 {
                    e -= Q;
                }
                assert!(e.abs() <= bound, "d={d} x={x} err={e}");
            }
        }
    }
}
