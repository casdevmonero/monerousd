// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0
//
// This file is an original work of the MoneroUSD Protocol, a post-quantum GHOSTDAG block-DAG
// zero-knowledge confidential-value protocol. It is NOT part of the Monero Project. Licensed under
// the Apache License, Version 2.0; see the LICENSE and NOTICE files at the repository root.

//! ⭐ ROOT-1 §10 STEP 1 — MANY WEIGHTED-SUM CLAIMS CARRIED TO ONE POINT (docs/ROOT1-ACCUMULATION-SPEC-20261128.md §10).
//!
//! A merge's children each state a WHIR claim of the form `Σ_x w_c(x)·f_c(x) = v_c` over the hypercube `{0,1}^n`, each with its OWN
//! weight `w_c` (its own points, folded at its own α). Before the children's polynomials can be combined into one accumulated claim,
//! every claim must speak about ONE point. This is the standard batched reduction (the multi-point → single-point sumcheck; BORROWED:
//! WHIR's and Arc/WARP's batching, the sumcheck protocol of Lund–Fortnow–Karloff–Nisan):
//!
//! 1. the verifier draws β after absorbing every `v_c`; the batched claim is `T = Σ_c βᶜ v_c` over `g(x) = Σ_c βᶜ w_c(x)·f_c(x)`;
//! 2. `n` sumcheck rounds over `g` (degree 2 in each variable: a product of two multilinears), each round's polynomial sent as its
//!    values at 0, 1, 2, its sum checked against the running claim, a fresh challenge drawn, the claim moved to its value there;
//! 3. at the end point ρ the prover states every `f_c(ρ)`; the verifier evaluates every `w_c(ρ)` ITSELF (a closed form in circuit,
//!    the table here) and checks `Σ_c βᶜ w_c(ρ)·f_c(ρ)` equals the running claim. The stated `f_c(ρ)` are then EVALUATION claims at one
//!    shared point — exactly what §10 step 2 combines.
//!
//! SOUNDNESS (stated, the spec's obligation (i)): a false batched claim survives one round with probability ≤ 2/|E| (a degree-2 round
//! polynomial), so the reduction errs with probability ≤ 2n/|E| + K/|E| (the β batching of K claims), over the degree-4 extension of
//! KoalaBear (|E| ≈ 2^124): ≈ 118 bits at n = 32, K = 16. A false `f_c(ρ)` makes the final check fail unless the round challenges were
//! hit (the same bound). This module proves nothing about `f_c` itself: that each stated `f_c(ρ)` is the committed polynomial's is the
//! accumulator's consistency queries and the root's decider (§10 steps 2-3).
//! PQ: field arithmetic and the Poseidon2 duplex challenger only. PRIVACY: it states nothing a child's opening did not already state.
//! SCALE: `n` rounds of 3 extension values for ANY number of claims K, plus K stated values; the prover's work is O(K · 2^n).
//! AI RESISTANT: (a) — a false statement passes only by hitting a random challenge.

use std::vec::Vec;

use p3_challenger::{CanObserve, FieldChallenger};
use p3_field::{BasedVectorSpace, PrimeCharacteristicRing};

use crate::air_zerocheck::{fold_one_var, lagrange_eval};
use crate::hiding_decider::{Chl, Ea4};

/// One child's weighted-sum claim: its polynomial `f` and weight `w` as tables over `{0,1}^n` (high bit first, `fold_one_var`'s
/// order), and its stated value `Σ_x w(x)·f(x)`.
pub struct WeightedClaim<'a> {
    pub f: &'a [Ea4],
    pub w: &'a [Ea4],
    pub value: Ea4,
}

/// The reduction's proof: each round's polynomial at 0, 1, 2, then every child's `f_c(ρ)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchProof {
    pub rounds: Vec<[Ea4; 3]>,
    pub at_point: Vec<Ea4>,
}

fn observe_ext(ch: &mut Chl, e: Ea4) {
    for c in <Ea4 as BasedVectorSpace<crate::hiding_decider::Fa4>>::as_basis_coefficients_slice(&e) {
        ch.observe(*c);
    }
}

fn beta_powers(beta: Ea4, k: usize) -> Vec<Ea4> {
    let mut out = Vec::with_capacity(k);
    let mut p = Ea4::ONE;
    for _ in 0..k {
        out.push(p);
        p *= beta;
    }
    out
}

/// PROVE the reduction. `None` when the claims are not over one hypercube (tables of one power-of-two length) or there are none.
#[must_use]
pub fn prove(claims: &[WeightedClaim<'_>], ch: &mut Chl) -> Option<(BatchProof, Vec<Ea4>)> {
    let len = claims.first()?.f.len();
    if !len.is_power_of_two() || claims.iter().any(|c| c.f.len() != len || c.w.len() != len) {
        return None;
    }
    let n = len.trailing_zeros() as usize;
    for c in claims {
        observe_ext(ch, c.value);
    }
    let beta: Ea4 = ch.sample_algebra_element();
    let bp = beta_powers(beta, claims.len());
    let mut fs: Vec<Vec<Ea4>> = claims.iter().map(|c| c.f.to_vec()).collect();
    let mut ws: Vec<Vec<Ea4>> = claims.iter().map(|c| c.w.to_vec()).collect();
    let two = Ea4::from_u64(2);
    let mut rounds = Vec::with_capacity(n);
    let mut rho = Vec::with_capacity(n);
    for _ in 0..n {
        let half = fs[0].len() / 2;
        let mut g = [Ea4::ZERO; 3];
        for (c, b) in bp.iter().enumerate() {
            let (f, w) = (&fs[c], &ws[c]);
            for i in 0..half {
                // the round's variable is the HIGH bit (`fold_one_var` folds v[i] with v[half + i])
                let (f0, f1, w0, w1) = (f[i], f[half + i], w[i], w[half + i]);
                let (f2, w2) = (two * f1 - f0, two * w1 - w0);
                g[0] += *b * w0 * f0;
                g[1] += *b * w1 * f1;
                g[2] += *b * w2 * f2;
            }
        }
        for e in g {
            observe_ext(ch, e);
        }
        let r: Ea4 = ch.sample_algebra_element();
        for t in fs.iter_mut().chain(ws.iter_mut()) {
            *t = fold_one_var(t, r);
        }
        rounds.push(g);
        rho.push(r);
    }
    let at_point: Vec<Ea4> = fs.iter().map(|f| f[0]).collect();
    for e in &at_point {
        observe_ext(ch, *e);
    }
    Some((BatchProof { rounds, at_point }, rho))
}

/// VERIFY the reduction of `values` (the children's stated values, in order) over `n` variables. `weight_at(c, ρ)` is the verifier's
/// OWN evaluation of child c's weight at the end point (never the prover's). Returns ρ and the children's stated `f_c(ρ)` — the
/// evaluation claims left for the accumulator — or `None` when any check fails.
#[must_use]
pub fn verify(
    values: &[Ea4],
    n: usize,
    weight_at: &dyn Fn(usize, &[Ea4]) -> Ea4,
    proof: &BatchProof,
    ch: &mut Chl,
) -> Option<(Vec<Ea4>, Vec<Ea4>)> {
    if values.is_empty() || proof.rounds.len() != n || proof.at_point.len() != values.len() {
        return None;
    }
    for v in values {
        observe_ext(ch, *v);
    }
    let beta: Ea4 = ch.sample_algebra_element();
    let bp = beta_powers(beta, values.len());
    let mut claim: Ea4 = bp.iter().zip(values).map(|(b, v)| *b * *v).sum();
    let mut rho = Vec::with_capacity(n);
    for g in &proof.rounds {
        if g[0] + g[1] != claim {
            return None;
        }
        for e in g {
            observe_ext(ch, *e);
        }
        let r: Ea4 = ch.sample_algebra_element();
        claim = lagrange_eval(g, r);
        rho.push(r);
    }
    let end: Ea4 = bp.iter().zip(&proof.at_point).enumerate().map(|(c, (b, f))| *b * weight_at(c, &rho) * *f).sum();
    if end != claim {
        return None;
    }
    for e in &proof.at_point {
        observe_ext(ch, *e);
    }
    Some((rho, proof.at_point.clone()))
}

/// The multilinear extension of an extension-field table at `point` (high bit first) — the verifier's weight evaluation in tests and
/// any caller that holds a weight as a table.
#[must_use]
pub fn table_at(table: &[Ea4], point: &[Ea4]) -> Ea4 {
    let mut cur = table.to_vec();
    for &r in point {
        cur = fold_one_var(&cur, r);
    }
    cur.first().copied().unwrap_or(Ea4::ZERO)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hiding_decider::Fa4;
    use p3_field::PrimeCharacteristicRing;

    fn chl() -> Chl {
        crate::confidential_solvency::challenger_from_seed(20261128)
    }

    fn table(seed: u64, len: usize) -> Vec<Ea4> {
        (0..len as u64).map(|i| Ea4::from(Fa4::from_u64((seed * 7919 + i * 104_729 + 13) % 0x7F00_0000))).collect()
    }

    fn claims_of(fs: &[Vec<Ea4>], ws: &[Vec<Ea4>]) -> Vec<Ea4> {
        fs.iter().zip(ws).map(|(f, w)| f.iter().zip(w).map(|(a, b)| *a * *b).sum()).collect()
    }

    /// ⭐ THE REDUCTION'S PIN — honest claims reduce to one point whose stated values ARE each polynomial's at that point; a LYING
    /// CLAIM VALUE (one child's v_c off by one) and a LYING POINT VALUE (one child's f_c(ρ) off by one) are each refused.
    #[test]
    fn b1_many_weighted_claims_reduce_to_one_point_and_every_lie_is_refused() {
        let n = 6;
        let len = 1 << n;
        let fs: Vec<Vec<Ea4>> = (0..5).map(|c| table(c + 1, len)).collect();
        let ws: Vec<Vec<Ea4>> = (0..5).map(|c| table(c + 100, len)).collect();
        let values = claims_of(&fs, &ws);
        let claims: Vec<WeightedClaim<'_>> =
            fs.iter().zip(&ws).zip(&values).map(|((f, w), v)| WeightedClaim { f, w, value: *v }).collect();
        let (proof, rho_p) = prove(&claims, &mut chl()).expect("the honest reduction proves");
        let weight_at = |c: usize, p: &[Ea4]| table_at(&ws[c], p);
        let (rho, at) = verify(&values, n, &weight_at, &proof, &mut chl()).expect("⛔ the honest reduction is refused");
        assert_eq!(rho, rho_p, "⛔ the two sides drew different points");
        for (c, f) in fs.iter().enumerate() {
            assert_eq!(at[c], table_at(f, &rho), "⛔ child {c}'s stated value is not its polynomial's at the point");
        }
        // a lying claim value: the prover's proof for the true values, checked against a value off by one
        let mut lie = values.clone();
        lie[3] += Ea4::ONE;
        assert!(verify(&lie, n, &weight_at, &proof, &mut chl()).is_none(), "⛔ a false claim value passed");
        // a lying prover that states a false value and proves over it: its first round's sum cannot match
        let lie_claims: Vec<WeightedClaim<'_>> =
            fs.iter().zip(&ws).zip(&lie).map(|((f, w), v)| WeightedClaim { f, w, value: *v }).collect();
        let (lp, _) = prove(&lie_claims, &mut chl()).expect("a well-formed proof");
        assert!(verify(&lie, n, &weight_at, &lp, &mut chl()).is_none(), "⛔ a lying prover's false claim passed");
        // a lying point value
        let mut bad = proof.clone();
        bad.at_point[1] += Ea4::ONE;
        assert!(verify(&values, n, &weight_at, &bad, &mut chl()).is_none(), "⛔ a false f_c(ρ) passed");
        // a lying round
        let mut badr = proof.clone();
        badr.rounds[2][2] += Ea4::ONE;
        assert!(verify(&values, n, &weight_at, &badr, &mut chl()).is_none(), "⛔ a false round polynomial passed");
    }
}
