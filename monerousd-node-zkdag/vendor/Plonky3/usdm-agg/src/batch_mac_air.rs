// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0
//
// This file is an original work of the MoneroUSD Protocol, a post-quantum GHOSTDAG block-DAG
// zero-knowledge confidential-value protocol. It is NOT part of the Monero Project. Licensed under
// the Apache License, Version 2.0; see the LICENSE and NOTICE files at the repository root.

//! ⭐ SOLSTICE V8-c, BLOCK 4 — Ea4 MULTIPLY-ADD CHAINS IN FIXED-WIRING LANES (design §9.6). The rest of WHIR's verifier arithmetic is
//! chains of one step, `acc' = acc·m + a` over the payments' challenge field Ea4: an `eq` weight is a product of
//! `x_i·y_i + (1 − x_i)(1 − y_i)` factors (`m` the factor, `a` = 0), a select weight likewise, the final polynomial's value is
//! Horner's rule (`m` = the point, `a` = the next coefficient), and the OOD weights are the same shapes (`verify_whir_ssa`
//! `select_weight`, `ood_weight`, the final-polynomial check). A ROW is one step of one chain for each of `LANES` chains; the
//! accumulator rides a NEXT-ROW TRANSITION.
//!
//! THE ROW, per lane: `start`, `acc` (4: the value entering this step; on a start row the chain's initial value), `m` (4), `a` (4),
//! `fin` (4: the chain's claimed result, constant along it). CONSTRAINTS: `start` boolean; ON A TRANSITION into a non-start row the
//! next `acc` is `acc·m + a`; when the next row starts a chain (or the trace ends) `acc·m + a` IS `fin`; `fin` constant along a chain.
//! The chain's initial value, its `m`s and `a`s and its `fin` are INTERFACE values (block 6 binds them to the transcript's challenges
//! and the proof's coefficients).
//! AI RESISTANT: (a) — a lying prover (a changed factor, a forged result) is refused (`v8c_w2_*`).
//! SCALE: one trace is ONE block's batch; its steps are fixed by the proof shape and the block's payment count.
//! O1-INFINITY-REVIEWED: the dimensions are f(the block's fixed payment count, the proof shape) only.
//! cons: none on disk or node state — an in-memory trace for one prove, nothing persisted.

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{BasedVectorSpace, PrimeCharacteristicRing};
use p3_koala_bear::KoalaBear;
use p3_matrix::dense::RowMajorMatrix;

type F = KoalaBear;
/// The payments' challenge field.
pub type Ea4 = p3_field::extension::BinomialExtensionField<F, 4>;
/// Independent chains a row.
pub const LANES: usize = 8;
const L_START: usize = 0;
const L_ACC: usize = 1;
const L_M: usize = 5;
const L_A: usize = 9;
const L_FIN: usize = 13;
/// Columns a lane.
pub const LANE_W: usize = 17;
const W4: u32 = 3;

fn ext_mul<E: PrimeCharacteristicRing + Clone>(a: &[E; 4], b: &[E; 4]) -> [E; 4] {
    let w = E::from_u32(W4);
    let p = |i: usize, j: usize| a[i].clone() * b[j].clone();
    [
        p(0, 0) + w.clone() * (p(1, 3) + p(2, 2) + p(3, 1)),
        p(0, 1) + p(1, 0) + w.clone() * (p(2, 3) + p(3, 2)),
        p(0, 2) + p(1, 1) + p(2, 0) + w * p(3, 3),
        p(0, 3) + p(1, 2) + p(2, 1) + p(3, 0),
    ]
}

/// The AIR.
#[derive(Default)]
pub struct MacLanesAir;

impl BaseAir<F> for MacLanesAir {
    fn width(&self) -> usize {
        LANES * LANE_W
    }
    fn main_next_row_columns(&self) -> Vec<usize> {
        (0..LANES).flat_map(|l| [l * LANE_W + L_START].into_iter().chain((0..4).flat_map(move |j| [l * LANE_W + L_ACC + j, l * LANE_W + L_FIN + j]))).collect()
    }
    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }
}

impl<AB: AirBuilder<F = F>> Air<AB> for MacLanesAir {
    fn eval(&self, b: &mut AB) {
        let main = b.main();
        let local = main.current_slice().to_vec();
        let next = main.next_slice().to_vec();
        let four = |row: &[AB::Var], at: usize| -> [AB::Expr; 4] { core::array::from_fn(|j| row[at + j].into()) };
        for lane in 0..LANES {
            let o = lane * LANE_W;
            let start = local[o + L_START];
            b.assert_bool(start);
            b.when_first_row().assert_one(start);
            let (acc, m, a, fin) = (four(&local, o + L_ACC), four(&local, o + L_M), four(&local, o + L_A), four(&local, o + L_FIN));
            let am = ext_mul(&acc, &m);
            let out: [AB::Expr; 4] = core::array::from_fn(|j| am[j].clone() + a[j].clone());
            let n_start: AB::Expr = next[o + L_START].into();
            let cont = AB::Expr::ONE - n_start.clone();
            let (n_acc, n_fin) = (four(&next, o + L_ACC), four(&next, o + L_FIN));
            for j in 0..4 {
                b.when_transition().assert_zero(cont.clone() * (n_acc[j].clone() - out[j].clone()));
                b.when_transition().assert_zero(cont.clone() * (n_fin[j].clone() - fin[j].clone()));
                b.when_transition().assert_zero(n_start.clone() * (out[j].clone() - fin[j].clone()));
                b.when_last_row().assert_zero(out[j].clone() - fin[j].clone());
            }
        }
    }
}

/// One chain: its initial value, its `(m, a)` steps, and the result it states.
#[derive(Clone, Debug)]
pub struct Chain {
    pub init: Ea4,
    pub steps: Vec<(Ea4, Ea4)>,
    pub fin: Ea4,
}

/// The result of `steps` from `init` (the native rule the AIR checks).
#[must_use]
pub fn run(init: Ea4, steps: &[(Ea4, Ea4)]) -> Ea4 {
    steps.iter().fold(init, |acc, &(m, a)| acc * m + a)
}

fn put(m: &mut [F], at: usize, e: Ea4) {
    m[at..at + 4].copy_from_slice(e.as_basis_coefficients_slice());
}

/// The trace of one batch's `chains` (lane `l` takes chains `l`, `l + LANES`, …), each lane padded to the common power-of-two
/// height with one honest filler chain of zero steps. `None` for no chains or an empty chain.
#[must_use]
pub fn trace(chains: &[Chain]) -> Option<RowMajorMatrix<F>> {
    if chains.iter().any(|c| c.steps.is_empty()) {
        return None;
    }
    let lanes: Vec<Vec<&Chain>> = (0..LANES).map(|l| chains.iter().skip(l).step_by(LANES).collect()).collect();
    let rows = lanes.iter().map(|cs| cs.iter().map(|c| c.steps.len()).sum::<usize>()).max()?.max(2).next_power_of_two();
    let mut mtx = vec![F::ZERO; rows * LANES * LANE_W];
    for (l, cs) in lanes.iter().enumerate() {
        let mut r = 0usize;
        let mut lay = |r: &mut usize, init: Ea4, steps: &[(Ea4, Ea4)], fin: Ea4| {
            let mut acc = init;
            for (k, &(m, a)) in steps.iter().enumerate() {
                let base = *r * LANES * LANE_W + l * LANE_W;
                mtx[base + L_START] = F::from_bool(k == 0);
                put(&mut mtx, base + L_ACC, acc);
                put(&mut mtx, base + L_M, m);
                put(&mut mtx, base + L_A, a);
                put(&mut mtx, base + L_FIN, fin);
                acc = acc * m + a;
                *r += 1;
            }
        };
        for c in cs {
            lay(&mut r, c.init, &c.steps, c.fin);
        }
        if r < rows {
            let steps = vec![(Ea4::ZERO, Ea4::ZERO); rows - r];
            let fin = run(Ea4::ZERO, &steps);
            lay(&mut r, Ea4::ZERO, &steps, fin);
        }
    }
    Some(RowMajorMatrix::new(mtx, LANES * LANE_W))
}

#[cfg(test)]
mod tests {
    use super::*;
    use p3_challenger::DuplexChallenger;
    use p3_commit::ExtensionMmcs;
    use p3_dft::Radix2DitParallel;
    use p3_field::extension::BinomialExtensionField;
    use p3_fri::{FriParameters, TwoAdicFriPcs};
    use p3_matrix::Matrix;
    use p3_merkle_tree::MerkleTreeMmcs;
    use p3_symmetric::{PaddingFreeSponge, TruncatedPermutation};
    use p3_uni_stark::{prove, verify, StarkConfig};
    use rand::{RngExt, SeedableRng};

    type Perm16 = p3_koala_bear::Poseidon2KoalaBear<16>;
    type EF = BinomialExtensionField<F, 8>;
    type Hash = PaddingFreeSponge<Perm16, 16, 8, 8>;
    type Compress = TruncatedPermutation<Perm16, 2, 8, 16>;
    type ValMmcs = MerkleTreeMmcs<<F as p3_field::Field>::Packing, <F as p3_field::Field>::Packing, Hash, Compress, 2, 8>;
    type ChallengeMmcs = ExtensionMmcs<F, EF, ValMmcs>;
    type Pcs = TwoAdicFriPcs<F, Radix2DitParallel<F>, ValMmcs, ChallengeMmcs>;
    type Challenger = DuplexChallenger<F, Perm16, 16, 8>;
    type Config = StarkConfig<Pcs, EF, Challenger>;

    fn perm16() -> Perm16 {
        let mut rng = rand::rngs::SmallRng::seed_from_u64(usdm_decider::committed_air::COMMITTED_AIR_SEED);
        Perm16::new_from_rng_128(&mut rng)
    }

    /// PRODUCTION FRI (design §9.6): blowup 2^2, 100 queries, 20 grinding bits — 119 PROVEN bits inside the 1.8 MB bound.
    fn config() -> Config {
        let p = perm16();
        let mmcs = ValMmcs::new(Hash::new(p.clone()), Compress::new(p.clone()), 0);
        let fri = FriParameters {
            log_blowup: 2,
            log_final_poly_len: 0,
            max_log_arity: 3,
            num_queries: 100,
            commit_proof_of_work_bits: 0,
            query_proof_of_work_bits: 20,
            mmcs: ChallengeMmcs::new(mmcs.clone()),
        };
        StarkConfig::new(Pcs::new(Radix2DitParallel::default(), mmcs, fri), Challenger::new(p))
    }

    fn rand_ext(rng: &mut rand::rngs::SmallRng) -> Ea4 {
        Ea4::from_basis_coefficients_fn(|_| F::from_u32(rng.random::<u32>() % 0x7f00_0001))
    }

    fn random_chains(n: usize, seed: u64) -> Vec<Chain> {
        let mut rng = rand::rngs::SmallRng::seed_from_u64(seed);
        (0..n)
            .map(|i| {
                let init = rand_ext(&mut rng);
                let steps: Vec<(Ea4, Ea4)> = (0..(3 + i % 21)).map(|_| (rand_ext(&mut rng), rand_ext(&mut rng))).collect();
                let fin = run(init, &steps);
                Chain { init, steps, fin }
            })
            .collect()
    }

    /// The chain IS the verifier's arithmetic: an `eq` weight (`Π x_i·y_i + (1 − x_i)(1 − y_i)`, `a` = 0) and a Horner evaluation
    /// (`Σ c_k z^k`) computed the long way equal `run` over their steps; then an honest batch proves and verifies.
    #[test]
    fn v8c_w1_honest_chains_prove_and_the_steps_are_the_verifiers_arithmetic() {
        let mut rng = rand::rngs::SmallRng::seed_from_u64(5);
        let (xs, ys): (Vec<Ea4>, Vec<Ea4>) = (0..12).map(|_| (rand_ext(&mut rng), rand_ext(&mut rng))).unzip();
        let eq_long = xs.iter().zip(&ys).fold(Ea4::ONE, |p, (x, y)| p * (*x * *y + (Ea4::ONE - *x) * (Ea4::ONE - *y)));
        let eq_steps: Vec<(Ea4, Ea4)> = xs.iter().zip(&ys).map(|(x, y)| (*x * *y + (Ea4::ONE - *x) * (Ea4::ONE - *y), Ea4::ZERO)).collect();
        assert_eq!(run(Ea4::ONE, &eq_steps), eq_long, "an eq weight is a product chain");
        let (z, coeffs): (Ea4, Vec<Ea4>) = (rand_ext(&mut rng), (0..9).map(|_| rand_ext(&mut rng)).collect());
        let horner_long = coeffs.iter().enumerate().fold(Ea4::ZERO, |s, (k, c)| s + *c * z.exp_u64(k as u64));
        // Horner from the top coefficient: acc = c_top, then acc·z + c_{k−1} …
        let top = *coeffs.last().expect("coefficients");
        let h_steps: Vec<(Ea4, Ea4)> = coeffs.iter().rev().skip(1).map(|c| (z, *c)).collect();
        assert_eq!(run(top, &h_steps), horner_long, "a polynomial's value is a Horner chain");
        let chains = random_chains(64, 6);
        let t = trace(&chains).expect("the lanes lay");
        let rows = t.height();
        let (air, cfg) = (MacLanesAir, config());
        let t0 = std::time::Instant::now();
        let proof = prove(&cfg, &air, t, &[]);
        let ms = t0.elapsed().as_millis();
        verify(&cfg, &air, &proof, &[]).expect("the honest chains verify");
        eprintln!("[v8c-mac] {} chains in {rows} rows x {} cols: prove {ms} ms", chains.len(), LANES * LANE_W);
    }

    /// A LYING PROVER is refused: a step's factor changed after the result was taken, and a forged result.
    #[test]
    fn v8c_w2_a_changed_factor_or_a_forged_result_is_refused() {
        let (air, cfg) = (MacLanesAir, config());
        let mut chains = random_chains(8, 7);
        chains[6].steps[1].0 += Ea4::ONE;
        let t = trace(&chains).expect("the lanes lay");
        let proved = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| prove(&cfg, &air, t, &[])));
        assert!(proved.map_or(true, |p| verify(&cfg, &air, &p, &[]).is_err()), "a changed factor was accepted");
        let mut chains = random_chains(8, 8);
        chains[0].fin += Ea4::ONE;
        let t = trace(&chains).expect("the lanes lay");
        let proved = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| prove(&cfg, &air, t, &[])));
        assert!(proved.map_or(true, |p| verify(&cfg, &air, &p, &[]).is_err()), "a forged result was accepted");
    }
}
