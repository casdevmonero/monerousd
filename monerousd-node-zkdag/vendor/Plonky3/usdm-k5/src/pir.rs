// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0

//! K5f — the private fetch: a returning payee reads its entry's share from a committee member without the member learning WHICH
//! entry (docs/LATE-UPDATE-FUNDS-DEEP-AUDIT-20261202.md §K5 v2 item 5, by F2: a fetch in the clear names the payee's return time).
//!
//! BORROWED: single-server PIR from LWE in SimplePIR's shape (Henzinger, Hong, Corrigan-Gibbs, Meiklejohn, Vaikuntanathan, ePrint
//! 2022/949). The member's share table is a √N × √N matrix `D` over Z_p (bytes here, p = 256); a public matrix `A` (from a fixed
//! seed) and the member's hint `H = D·A` are published once per table; the client asks for column j with `qu = A·s + e + Δ·u_j`
//! (q = 2^32, Δ = q/p), the member answers `D·qu`, and the client computes `round((ans − H·s)/Δ)` = column j. The member sees one
//! LWE sample per query: which column is hidden by the LWE conjecture (d). A wrong answer from a lying member is caught one layer up:
//! the payee reconstructs its entry from t members' answers as a Reed–Solomon word (mpc::open_checked), so one liar is found.
//! * **Parameters:** LWE dimension [`LWE_N`] = 1024 and q = 2^32 are SimplePIR's; its exact error width and the bound on √N for
//!   correctness at p = 256 are NOT READ from the paper's tables (a review item before production). Here the error is CBD([`ETA`])
//!   and the pins check correctness at the sizes they use; [`max_side`] states the bound this code relies on.
//! * **Scale:** a query is √N words up, an answer √N words down; the member's work is one pass over its table (N byte-multiplies a
//!   word); the hint is √N × 1024 words, sent once a table version. Nothing is kept per query.

use crate::xof::Shake;

/// The LWE dimension (SimplePIR's).
pub const LWE_N: usize = 1024;
/// The plaintext modulus: one byte a cell.
pub const P: u64 = 256;
/// Δ = q / p with q = 2^32.
pub const DELTA: u32 = (1u64 << 32).wrapping_div(P) as u32;
/// The query error: CBD(η), |e| ≤ η.
pub const ETA: u32 = 8;

/// The largest table side for which `|D·e| < Δ/2` holds for every table and every error (worst case p−1 · η · side < Δ/2).
pub fn max_side() -> usize {
    ((DELTA as u64 / 2 - 1) / ((P - 1) * ETA as u64)) as usize
}

fn stream(label: &[u8], seed: &[u8; 32]) -> Shake {
    let mut s = Shake::v256();
    s.update(label);
    s.update(seed);
    s
}

/// The public matrix A (side × LWE_N), from a fixed public seed.
pub fn public_matrix(side: usize, seed: &[u8; 32]) -> Vec<Vec<u32>> {
    let mut x = stream(b"MUSD/k5/pir-A/v1", seed);
    let mut b = [0u8; 4];
    (0..side)
        .map(|_| {
            (0..LWE_N)
                .map(|_| {
                    x.squeeze(&mut b);
                    u32::from_le_bytes(b)
                })
                .collect()
        })
        .collect()
}

/// The member's hint H = D·A (side × LWE_N), published with the table.
pub fn hint(db: &[Vec<u8>], a: &[Vec<u32>]) -> Vec<Vec<u32>> {
    db.iter()
        .map(|row| {
            let mut out = vec![0u32; LWE_N];
            for (k, &cell) in row.iter().enumerate() {
                if cell == 0 {
                    continue;
                }
                for (o, &ak) in out.iter_mut().zip(&a[k]) {
                    *o = o.wrapping_add((cell as u32).wrapping_mul(ak));
                }
            }
            out
        })
        .collect()
}

/// The client's secret for one query.
pub struct Secret {
    s: Vec<u32>,
}

/// A query for column `col` of a side-`side` table: (the secret the client keeps, the words it sends).
pub fn query(a: &[Vec<u32>], col: usize, draw: &[u8; 32]) -> (Secret, Vec<u32>) {
    let mut x = stream(b"MUSD/k5/pir-query/v1", draw);
    let mut b4 = [0u8; 4];
    let s: Vec<u32> = (0..LWE_N)
        .map(|_| {
            x.squeeze(&mut b4);
            u32::from_le_bytes(b4)
        })
        .collect();
    let mut bits = [0u8; 2];
    let qu = a
        .iter()
        .enumerate()
        .map(|(k, ak)| {
            let mut v = 0u32;
            for (&aki, &si) in ak.iter().zip(&s) {
                v = v.wrapping_add(aki.wrapping_mul(si));
            }
            // e ← CBD(η): the difference of two η-bit popcounts
            x.squeeze(&mut bits);
            let mask = (1u32 << ETA) - 1;
            let e = ((bits[0] as u32) & mask).count_ones() as i64 - ((bits[1] as u32) & mask).count_ones() as i64;
            v = v.wrapping_add(e as i32 as u32);
            if k == col {
                v = v.wrapping_add(DELTA);
            }
            v
        })
        .collect();
    (Secret { s }, qu)
}

/// The member's answer: D·qu (it reads every cell; nothing it does depends on which column was asked).
pub fn answer(db: &[Vec<u8>], qu: &[u32]) -> Vec<u32> {
    db.iter()
        .map(|row| row.iter().zip(qu).fold(0u32, |acc, (&cell, &q)| acc.wrapping_add((cell as u32).wrapping_mul(q))))
        .collect()
}

/// The client's column from the answer: round((ans_i − (H·s)_i) / Δ) mod p for every row i.
pub fn recover(h: &[Vec<u32>], secret: &Secret, ans: &[u32]) -> Vec<u8> {
    h.iter()
        .zip(ans)
        .map(|(hi, &a)| {
            let hs = hi.iter().zip(&secret.s).fold(0u32, |acc, (&x, &y)| acc.wrapping_add(x.wrapping_mul(y)));
            let noisy = a.wrapping_sub(hs);
            (((noisy as u64 + DELTA as u64 / 2) / DELTA as u64) % P) as u8
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(side: usize, tag: u8) -> Vec<Vec<u8>> {
        let mut x = stream(b"MUSD/k5/pir-test-db", &[tag; 32]);
        (0..side)
            .map(|_| {
                let mut row = vec![0u8; side];
                x.squeeze(&mut row);
                row
            })
            .collect()
    }

    #[test]
    fn a_fetch_returns_exactly_the_column_asked() {
        let side = 64;
        assert!(side <= max_side());
        let db = table(side, 1);
        let a = public_matrix(side, &[9u8; 32]);
        let h = hint(&db, &a);
        for col in [0usize, 17, 63] {
            let (sec, qu) = query(&a, col, &[col as u8; 32]);
            let got = recover(&h, &sec, &answer(&db, &qu));
            let want: Vec<u8> = db.iter().map(|r| r[col]).collect();
            assert_eq!(got, want, "column {col}");
        }
    }

    #[test]
    fn without_the_clients_secret_the_answer_reads_as_noise() {
        let side = 32;
        let db = table(side, 2);
        let a = public_matrix(side, &[9u8; 32]);
        let h = hint(&db, &a);
        let (_sec, qu) = query(&a, 5, &[1u8; 32]);
        let (other, _) = query(&a, 5, &[2u8; 32]);
        let got = recover(&h, &other, &answer(&db, &qu));
        let want: Vec<u8> = db.iter().map(|r| r[5]).collect();
        let same = got.iter().zip(&want).filter(|(x, y)| x == y).count();
        assert!(same < side / 2, "{same} of {side} cells matched by chance");
    }

    #[test]
    fn the_correctness_bound_is_what_the_parameters_give() {
        // (p − 1) · η · side < Δ / 2 at max_side, and fails one past it
        let m = max_side() as u64;
        assert!((P - 1) * ETA as u64 * m < DELTA as u64 / 2);
        assert!((P - 1) * ETA as u64 * (m + 1) >= DELTA as u64 / 2 - (P - 1) * ETA as u64);
    }
}
