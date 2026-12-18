// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0

//! Shamir sharing over Z_q (q = 3329), the field a committee's shares of a note key's bits and of its encryption noise live in.
//!
//! A secret is the constant term of a random polynomial of degree t − 1; member i (x = i, 1 ≤ i ≤ n) holds its value at i. Any t
//! shares recover it by Lagrange interpolation at 0; t − 1 shares are independent of it (the polynomial's other coefficients are
//! uniform). n < q, so every x is a distinct nonzero point.
//! What this holds: values only. After a year of use: nothing accumulates here.

use crate::ring::{reduce, Q};

/// a^(q−2) mod q: the inverse of a nonzero a (q is prime).
pub fn inv(a: i32) -> i32 {
    let mut base = reduce(a as i64) as i64;
    assert!(base != 0, "no inverse of 0");
    let mut e = (Q - 2) as u32;
    let mut r = 1i64;
    while e > 0 {
        if e & 1 == 1 {
            r = r * base % Q as i64;
        }
        base = base * base % Q as i64;
        e >>= 1;
    }
    r as i32
}

/// The shares at x = 1..=n of `secret`, from the t − 1 higher coefficients `coeffs` (uniform in Z_q, drawn by the dealer).
pub fn share(secret: i32, coeffs: &[i32], n: usize) -> Vec<i32> {
    (1..=n as i64)
        .map(|x| {
            // Horner: secret + c1·x + … + c_{t−1}·x^{t−1}
            let mut acc = 0i64;
            for &c in coeffs.iter().rev() {
                acc = (acc + c as i64) * x % Q as i64;
            }
            reduce(acc + secret as i64)
        })
        .collect()
}

/// The Lagrange weights at 0 for the points `xs` (distinct, nonzero): secret = Σ λ_i · share_i.
pub fn lagrange_at_zero(xs: &[i32]) -> Vec<i32> {
    xs.iter()
        .enumerate()
        .map(|(i, &xi)| {
            let mut num = 1i64;
            let mut den = 1i64;
            for (j, &xj) in xs.iter().enumerate() {
                if i != j {
                    num = num * xj as i64 % Q as i64;
                    den = den * reduce(xj as i64 - xi as i64) as i64 % Q as i64;
                }
            }
            reduce(num * inv(den as i32) as i64)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn any_t_shares_recover_the_secret_and_t_minus_1_do_not_determine_it() {
        let coeffs = [17, 2024, 3000, 5]; // t = 5
        let s = share(1234, &coeffs, 7);
        for pick in [[1, 2, 3, 4, 5], [3, 4, 5, 6, 7], [1, 3, 5, 6, 7]] {
            let xs: Vec<i32> = pick.to_vec();
            let l = lagrange_at_zero(&xs);
            let got = xs.iter().zip(&l).fold(0i64, |a, (&x, &w)| a + s[(x - 1) as usize] as i64 * w as i64);
            assert_eq!(reduce(got), 1234);
        }
        // four shares fit a degree-4 polynomial through ANY constant term: they do not decide the secret
        let xs = [1, 2, 3, 4];
        let l = lagrange_at_zero(&xs);
        let got = xs.iter().zip(&l).fold(0i64, |a, (&x, &w)| a + s[(x - 1) as usize] as i64 * w as i64);
        assert_ne!(reduce(got), 1234);
    }
}
