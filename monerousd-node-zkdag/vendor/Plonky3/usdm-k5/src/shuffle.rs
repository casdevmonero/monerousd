// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0

//! K5f — the committee's whole-table shuffle (docs/LATE-UPDATE-FUNDS-DEEP-AUDIT-20261202.md §K5 v2 item 5, by F2: a member that
//! knew which table row is which note would learn a payee's return from its stop; after a shuffle no member can tell).
//!
//! * **Shape:** a Beneš network of `2·log₂N − 1` stages of `N/2` swap gates; a gate swaps its two rows when its SHARED control bit is
//!   1: `(x', y') = (x + b·(y − x), y − b·(y − x))` — one multiplication a gate a column, nothing else. Member r programs ONE network
//!   with a permutation it draws uniformly ([`route`]: the looping algorithm, Waksman 1968 / Beneš 1964) and deals its control bits
//!   as shares; the committee runs the networks of `d + 1` members one after another. Each member's permutation is uniform and
//!   unknown to the others, so the composition is uniform and unknown to any `d` members (at least one programmer is honest).
//! * **Borrowed:** permutation networks programmed by the parties (BORROWED: the Beneš/Waksman shuffle used in MPC since Jakobsson–
//!   Juels mix networks and Laur–Willemson–Zhang's secure shuffles); a malicious programmer can only choose ITS permutation (any
//!   control bits route SOME permutation), so it biases nothing while one programmer is honest; a control that is not a bit (which
//!   would add one row's difference into another) is refused before use by checking b·(1 − b) = 0 in MPC ([`check_bits`]), and its
//!   dealer is excluded.
//! * **Scale:** a table of N rows of w columns costs (d + 1) · (2·log₂N − 1) · N/2 · w multiplications a shuffle (once a period),
//!   in 2·log₂N − 1 rounds a network. Nothing is kept between shuffles but the table itself.

use crate::mpc::{Committee, Fp, Shared, Stream};

/// The control bits of a Beneš network on n = 2^k rows routing `perm` (output position i takes input row perm[i]) — stage by stage,
/// gate by gate, as plain bits (the programming member deals them as shares).
pub fn route(perm: &[usize]) -> Vec<Vec<u64>> {
    let n = perm.len();
    if n <= 1 {
        return vec![];
    }
    if n == 2 {
        return vec![vec![if perm[0] == 0 { 0 } else { 1 }]];
    }
    let half = n / 2;
    // inverse: where does input row j go
    let mut inv = vec![0usize; n];
    for (out, &inp) in perm.iter().enumerate() {
        inv[inp] = out;
    }
    let mut in_bit = vec![u64::MAX; half];
    let mut out_bit = vec![u64::MAX; half];
    // looping algorithm: input pair g = (2g, 2g+1) splits to the upper (0) / lower (1) subnetwork; same for output pairs
    for start in 0..half {
        if in_bit[start] != u64::MAX {
            continue;
        }
        // input 2*start goes to the upper subnetwork
        let mut inp = 2 * start;
        let side = 0u64;
        loop {
            let g = inp / 2;
            in_bit[g] = if inp % 2 == 0 { side } else { 1 - side };
            // that input's output row must leave through the same subnetwork
            let out = inv[inp];
            let og = out / 2;
            out_bit[og] = if out % 2 == 0 { side } else { 1 - side };
            // the other row of that output pair uses the other subnetwork; follow its input
            let other_in = perm[out ^ 1];
            if in_bit[other_in / 2] != u64::MAX {
                break;
            }
            // other_in must go to subnetwork 1 − side, so its pair-mate goes to `side`: continue the loop from the mate, same side
            inp = other_in ^ 1;
        }
    }
    // the two half permutations
    let mut upper = vec![0usize; half];
    let mut lower = vec![0usize; half];
    for out in 0..n {
        let og = out / 2;
        let sub = if out % 2 == 0 { out_bit[og] } else { 1 - out_bit[og] };
        let inp = perm[out];
        let ig = inp / 2;
        if sub == 0 {
            upper[og] = ig;
        } else {
            lower[og] = ig;
        }
    }
    let mut stages = vec![in_bit.clone()];
    let up = route(&upper);
    let lo = route(&lower);
    for (a, b) in up.iter().zip(lo.iter()) {
        let mut s = a.clone();
        s.extend(b.iter());
        stages.push(s);
    }
    stages.push(out_bit);
    stages
}

/// Apply a network to plain rows (the reference the shared run is checked against).
pub fn apply_plain<T: Clone>(rows: &[T], stages: &[Vec<u64>]) -> Vec<T> {
    let n = rows.len();
    if n <= 1 {
        return rows.to_vec();
    }
    if n == 2 {
        return if stages[0][0] == 1 { vec![rows[1].clone(), rows[0].clone()] } else { rows.to_vec() };
    }
    let half = n / 2;
    // first stage: pair g sends (top, bottom) to (upper[g], lower[g]) or swapped
    let mut upper = Vec::with_capacity(half);
    let mut lower = Vec::with_capacity(half);
    for g in 0..half {
        let (a, b) = (rows[2 * g].clone(), rows[2 * g + 1].clone());
        if stages[0][g] == 0 {
            upper.push(a);
            lower.push(b);
        } else {
            upper.push(b);
            lower.push(a);
        }
    }
    let inner = &stages[1..stages.len() - 1];
    let up_stages: Vec<Vec<u64>> = inner.iter().map(|s| s[..s.len() / 2].to_vec()).collect();
    let lo_stages: Vec<Vec<u64>> = inner.iter().map(|s| s[s.len() / 2..].to_vec()).collect();
    let up = apply_plain(&upper, &up_stages);
    let lo = apply_plain(&lower, &lo_stages);
    let last = &stages[stages.len() - 1];
    let mut out = Vec::with_capacity(n);
    for g in 0..half {
        if last[g] == 0 {
            out.push(up[g].clone());
            out.push(lo[g].clone());
        } else {
            out.push(lo[g].clone());
            out.push(up[g].clone());
        }
    }
    out
}

/// One shared swap gate: (x + b(y − x), y − b(y − x)).
fn swap(c: &Committee, f: &Fp, x: &Shared, y: &Shared, b: &Shared, rngs: &mut [Stream]) -> Result<(Shared, Shared), usize> {
    let diff = c.sub(f, y, x);
    let bd = c.mul(f, b, &diff, rngs, None)?;
    Ok((c.add(f, x, &bd), c.sub(f, y, &bd)))
}

/// Run one network whose control bits are SHARED (`controls[stage][gate]`), on shared rows.
pub fn apply_shared(c: &Committee, f: &Fp, rows: &[Shared], controls: &[Vec<Shared>], rngs: &mut [Stream]) -> Result<Vec<Shared>, usize> {
    let n = rows.len();
    if n <= 1 {
        return Ok(rows.to_vec());
    }
    if n == 2 {
        let (a, b) = swap(c, f, &rows[0], &rows[1], &controls[0][0], rngs)?;
        return Ok(vec![a, b]);
    }
    let half = n / 2;
    let mut upper = Vec::with_capacity(half);
    let mut lower = Vec::with_capacity(half);
    for g in 0..half {
        let (a, b) = swap(c, f, &rows[2 * g], &rows[2 * g + 1], &controls[0][g], rngs)?;
        upper.push(a);
        lower.push(b);
    }
    let inner = &controls[1..controls.len() - 1];
    let up_c: Vec<Vec<Shared>> = inner.iter().map(|s| s[..s.len() / 2].to_vec()).collect();
    let lo_c: Vec<Vec<Shared>> = inner.iter().map(|s| s[s.len() / 2..].to_vec()).collect();
    let up = apply_shared(c, f, &upper, &up_c, rngs)?;
    let lo = apply_shared(c, f, &lower, &lo_c, rngs)?;
    let last = &controls[controls.len() - 1];
    let mut out = Vec::with_capacity(n);
    for g in 0..half {
        let (a, b) = swap(c, f, &up[g], &lo[g], &last[g], rngs)?;
        out.push(a);
        out.push(b);
    }
    Ok(out)
}

/// A uniform permutation of n rows drawn from a member's own randomness (Fisher–Yates).
pub fn draw_perm(n: usize, rng: &mut Stream) -> Vec<usize> {
    let mut p: Vec<usize> = (0..n).collect();
    for i in (1..n).rev() {
        let j = rng.below((i + 1) as u64) as usize;
        p.swap(i, j);
    }
    p
}

/// Every dealt control is a bit: b·(1 − b) opens to 0 (one multiplication each). A control that is not a bit would ADD a multiple of
/// one row's difference to another — a member could corrupt or duplicate notes' rows — so it is refused before any gate uses it.
pub fn check_bits(c: &Committee, f: &Fp, controls: &[Vec<Shared>], rngs: &mut [Stream]) -> Result<(), usize> {
    for stage in controls {
        for b in stage {
            let one_minus = c.sub(f, &vec![1u64; c.n], b);
            let prod = c.mul(f, b, &one_minus, rngs, None)?;
            if crate::mpc::open_checked(c, f, &prod, c.d)? != 0 {
                return Err(usize::MAX);
            }
        }
    }
    Ok(())
}

/// The committee's shuffle: members 0..=d each program one network with their own uniform permutation, dealt as shared bits.
/// `Err(r)`: member r dealt a control that is not a bit (or lied in an opening); it is excluded and the shuffle re-runs without it.
/// `bad_dealer` lets a pin make one member deal a 2 as a control.
pub fn shuffle(c: &Committee, f: &Fp, rows: &[Shared], rngs: &mut [Stream], bad_dealer: Option<usize>) -> Result<Vec<Shared>, usize> {
    let mut cur = rows.to_vec();
    // the d + 1 programmers are PRESENT members (K5-ELIM: an eliminated member programs nothing)
    for r in c.present().into_iter().take(c.d + 1) {
        let perm = draw_perm(rows.len(), &mut rngs[r]);
        let mut bits = route(&perm);
        if bad_dealer == Some(r) {
            if let Some(first) = bits.first_mut().and_then(|s| s.first_mut()) {
                *first = 2;
            }
        }
        let controls: Vec<Vec<Shared>> =
            bits.iter().map(|stage| stage.iter().map(|&b| c.deal(f, b, c.d, &mut rngs[r])).collect()).collect();
        check_bits(c, f, &controls, rngs).map_err(|e| if e == usize::MAX { r } else { e })?;
        cur = apply_shared(c, f, &cur, &controls, rngs)?;
    }
    Ok(cur)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mpc::P_KOALA;

    #[test]
    fn route_programs_every_permutation_of_eight_rows() {
        // all 40,320 permutations of 8 rows: the network routes each exactly
        let mut perm: Vec<usize> = (0..8).collect();
        let rows: Vec<usize> = (0..8).collect();
        let mut count = 0;
        loop {
            let got = apply_plain(&rows, &route(&perm));
            assert_eq!(got, perm, "perm {perm:?}");
            count += 1;
            // next lexicographic permutation
            let mut i = 7;
            while i > 0 && perm[i - 1] >= perm[i] {
                i -= 1;
            }
            if i == 0 {
                break;
            }
            let mut j = 7;
            while perm[j] <= perm[i - 1] {
                j -= 1;
            }
            perm.swap(i - 1, j);
            perm[i..].reverse();
        }
        assert_eq!(count, 40_320);
    }

    #[test]
    fn the_shared_shuffle_keeps_every_row_and_moves_them() {
        let c = Committee::new(9, 3);
        let f = Fp { p: P_KOALA };
        let mut rngs: Vec<Stream> = (0..9u64).map(|i| Stream::new(b"shuffle", i)).collect();
        let values: Vec<u64> = (0..16).map(|i| 1000 + i).collect();
        let rows: Vec<Shared> = values.iter().map(|&v| c.deal(&f, v, c.d, &mut rngs[8])).collect();
        let out = shuffle(&c, &f, &rows, &mut rngs, None).unwrap();
        let opened: Vec<u64> = out.iter().map(|s| c.open(&f, s, c.d)).collect();
        let mut sorted = opened.clone();
        sorted.sort();
        assert_eq!(sorted, values, "every row kept, none duplicated");
        assert_ne!(opened, values, "the order changed");
    }

    #[test]
    fn shuffle_refuses_a_control_that_is_not_a_bit() {
        let c = Committee::new(9, 3);
        let f = Fp { p: P_KOALA };
        for liar in 0..=c.d {
            let mut rngs: Vec<Stream> = (0..9u64).map(|i| Stream::new(b"shuffle-bad", i)).collect();
            let rows: Vec<Shared> = (0..8u64).map(|v| c.deal(&f, 50 + v, c.d, &mut rngs[8])).collect();
            assert_eq!(shuffle(&c, &f, &rows, &mut rngs, Some(liar)), Err(liar), "member {liar} dealt a 2");
        }
    }
}
