// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0
//
// This file is an original work of the MoneroUSD Protocol, a post-quantum GHOSTDAG block-DAG
// zero-knowledge confidential-value protocol. It is NOT part of the Monero Project. Licensed under
// the Apache License, Version 2.0; see the LICENSE and NOTICE files at the repository root.

//! ⭐ SOLSTICE V8-c, BLOCK 3 — SUMCHECK ROUNDS IN FIXED-WIRING LANES (design §9.6). WHIR's verifier folds a claim through
//! sumcheck rounds (`p3-sumcheck` `SumcheckData::verify_rounds_each`, the SSA port `verify_whir_ssa::sumcheck_round`): each round
//! carries `[c0, c_inf]` and a challenge `r`, and the claim becomes `c0 + r·(claim − 2·c0 − c_inf) + c_inf·r²`, all in the payments'
//! challenge field Ea4 = KoalaBear[x]/(x⁴ − 3). A ROW is one round of one chain for each of `LANES` chains; a chain is consecutive
//! rows; the claim rides a NEXT-ROW TRANSITION. An Ea4 value is four base columns; a product is the schoolbook product reduced by
//! `x⁴ = 3` (degree 2).
//!
//! THE ROW, per lane: `start` (a chain's first round), `claim` (4), `c0` (4), `ci` (4: c_inf), `r` (4), `r2` (4: r², a column so
//! the round stays degree 2), `fin` (4: the chain's claimed final claim, constant along it).
//! CONSTRAINTS, per lane: `start` boolean; `r2 = r·r`; ON A TRANSITION into a non-start row the next claim is this round's
//! output; when the next row starts a chain (or the trace ends) this round's output IS `fin`, and `fin` is constant along a chain.
//! The challenges `r` and the chain's first claim and `fin` are INTERFACE values: the transcript block squeezes `r`, and the
//! batch's lookups bind `claim`/`fin` to the payment's statement (block 6).
//! AI RESISTANT: (a) — a lying prover (a changed coefficient, a forged final claim) is refused (`v8c_r2_*`).
//! SCALE: one trace is ONE block's batch; its rounds are the batch's proofs' rounds, fixed by the proof shape and the block's
//! payment count. O1-INFINITY-REVIEWED: the dimensions are f(the block's fixed payment count, the proof shape) only.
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
const L_CLAIM: usize = 1;
const L_C0: usize = 5;
const L_CI: usize = 9;
const L_R: usize = 13;
const L_R2: usize = 17;
const L_FIN: usize = 21;
/// Columns a lane.
pub const LANE_W: usize = 25;
/// Ea4's binomial constant: x⁴ = 3 (`p3-koala-bear` `BinomialExtensionData<4>::W`).
const W4: u32 = 3;

/// The schoolbook product of two Ea4 values as base-field expressions, reduced by `x⁴ = W4`.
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
pub struct SumcheckLanesAir;

impl BaseAir<F> for SumcheckLanesAir {
    fn width(&self) -> usize {
        LANES * LANE_W
    }
    fn main_next_row_columns(&self) -> Vec<usize> {
        (0..LANES).flat_map(|l| [l * LANE_W + L_START].into_iter().chain((0..4).flat_map(move |j| [l * LANE_W + L_CLAIM + j, l * LANE_W + L_FIN + j]))).collect()
    }
    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }
}

impl<AB: AirBuilder<F = F>> Air<AB> for SumcheckLanesAir {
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
            let (claim, c0, ci, r, r2, fin) =
                (four(&local, o + L_CLAIM), four(&local, o + L_C0), four(&local, o + L_CI), four(&local, o + L_R), four(&local, o + L_R2), four(&local, o + L_FIN));
            // r2 = r·r
            let rr = ext_mul(&r, &r);
            for j in 0..4 {
                b.assert_zero(r2[j].clone() - rr[j].clone());
            }
            // out = c0 + r·(claim − 2·c0 − ci) + ci·r2
            let u: [AB::Expr; 4] = core::array::from_fn(|j| claim[j].clone() - c0[j].clone().double() - ci[j].clone());
            let ru = ext_mul(&r, &u);
            let cr = ext_mul(&ci, &r2);
            let out: [AB::Expr; 4] = core::array::from_fn(|j| c0[j].clone() + ru[j].clone() + cr[j].clone());
            let n_start: AB::Expr = next[o + L_START].into();
            let cont = AB::Expr::ONE - n_start.clone();
            let (n_claim, n_fin) = (four(&next, o + L_CLAIM), four(&next, o + L_FIN));
            for j in 0..4 {
                b.when_transition().assert_zero(cont.clone() * (n_claim[j].clone() - out[j].clone()));
                b.when_transition().assert_zero(cont.clone() * (n_fin[j].clone() - fin[j].clone()));
                b.when_transition().assert_zero(n_start.clone() * (out[j].clone() - fin[j].clone()));
                b.when_last_row().assert_zero(out[j].clone() - fin[j].clone());
            }
        }
    }
}

/// One round's `(c0, c_inf, r)`.
pub type Round = (Ea4, Ea4, Ea4);

/// One chain: its first claim, its rounds, and the final claim it states.
#[derive(Clone, Debug)]
pub struct Chain {
    pub claim: Ea4,
    pub rounds: Vec<Round>,
    pub fin: Ea4,
}

/// The claim one round makes of `claim` (the native rule the AIR checks; `p3-sumcheck`'s and the SSA port's).
#[must_use]
pub fn round(claim: Ea4, (c0, ci, r): Round) -> Ea4 {
    c0 + r * (claim - c0.double() - ci) + ci * r.square()
}

/// The final claim of `rounds` from `claim`.
#[must_use]
pub fn fold(claim: Ea4, rounds: &[Round]) -> Ea4 {
    rounds.iter().fold(claim, |c, &rd| round(c, rd))
}

fn put(m: &mut [F], at: usize, e: Ea4) {
    m[at..at + 4].copy_from_slice(e.as_basis_coefficients_slice());
}

/// The trace of one batch's `chains` (lane `l` takes chains `l`, `l + LANES`, …), each lane padded to the common power-of-two
/// height with one honest filler chain of zero rounds. `None` for no chains or an empty chain.
#[must_use]
pub fn trace(chains: &[Chain]) -> Option<RowMajorMatrix<F>> {
    if chains.iter().any(|c| c.rounds.is_empty()) {
        return None;
    }
    let lanes: Vec<Vec<&Chain>> = (0..LANES).map(|l| chains.iter().skip(l).step_by(LANES).collect()).collect();
    let rows = lanes.iter().map(|cs| cs.iter().map(|c| c.rounds.len()).sum::<usize>()).max()?.max(2).next_power_of_two();
    let mut m = vec![F::ZERO; rows * LANES * LANE_W];
    for (l, cs) in lanes.iter().enumerate() {
        let mut r = 0usize;
        let mut lay = |r: &mut usize, claim0: Ea4, rounds: &[Round], fin: Ea4| {
            let mut claim = claim0;
            for (k, &(c0, ci, ch)) in rounds.iter().enumerate() {
                let base = *r * LANES * LANE_W + l * LANE_W;
                m[base + L_START] = F::from_bool(k == 0);
                put(&mut m, base + L_CLAIM, claim);
                put(&mut m, base + L_C0, c0);
                put(&mut m, base + L_CI, ci);
                put(&mut m, base + L_R, ch);
                put(&mut m, base + L_R2, ch.square());
                put(&mut m, base + L_FIN, fin);
                claim = round(claim, (c0, ci, ch));
                *r += 1;
            }
        };
        for c in cs {
            lay(&mut r, c.claim, &c.rounds, c.fin);
        }
        if r < rows {
            let rounds = vec![(Ea4::ZERO, Ea4::ZERO, Ea4::ZERO); rows - r];
            let fin = fold(Ea4::ZERO, &rounds);
            lay(&mut r, Ea4::ZERO, &rounds, fin);
        }
    }
    Some(RowMajorMatrix::new(m, LANES * LANE_W))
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

    /// V8-c's FRI (design §9.6): KoalaBear^8, blowup 2^2, 100 queries, 20 query-grinding bits — 119 PROVEN bits, inside the 1.8 MB
    /// proof bound (blowup 2^1 / 200 queries MEASURED 1,920,697 B, past it).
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
                let claim = rand_ext(&mut rng);
                let rounds: Vec<Round> = (0..(4 + i % 18)).map(|_| (rand_ext(&mut rng), rand_ext(&mut rng), rand_ext(&mut rng))).collect();
                let fin = fold(claim, &rounds);
                Chain { claim, rounds, fin }
            })
            .collect()
    }

    /// The AIR's round IS the sumcheck's: the native rule against the field's own arithmetic written the long way
    /// (`c0 + r·claim − 2·r·c0 − r·c_inf + c_inf·r²`), and the base-column product `ext_mul` against Ea4's own multiplication;
    /// then an honest batch of chains proves and verifies.
    #[test]
    fn v8c_r1_honest_rounds_prove_and_the_round_is_the_sumchecks() {
        let mut rng = rand::rngs::SmallRng::seed_from_u64(1);
        for _ in 0..64 {
            let (claim, c0, ci, r) = (rand_ext(&mut rng), rand_ext(&mut rng), rand_ext(&mut rng), rand_ext(&mut rng));
            let long = c0 + r * claim - r * c0 * F::TWO - r * ci + ci * r * r;
            assert_eq!(round(claim, (c0, ci, r)), long, "the round rule");
            let (a, bb) = (rand_ext(&mut rng), rand_ext(&mut rng));
            let av: [F; 4] = core::array::from_fn(|j| a.as_basis_coefficients_slice()[j]);
            let bv: [F; 4] = core::array::from_fn(|j| bb.as_basis_coefficients_slice()[j]);
            assert_eq!(ext_mul(&av, &bv), core::array::from_fn::<F, 4, _>(|j| (a * bb).as_basis_coefficients_slice()[j]), "Ea4 product");
        }
        let chains = random_chains(64, 2);
        let t = trace(&chains).expect("the lanes lay");
        let rows = t.height();
        let (air, cfg) = (SumcheckLanesAir, config());
        let t0 = std::time::Instant::now();
        let proof = prove(&cfg, &air, t, &[]);
        let ms = t0.elapsed().as_millis();
        verify(&cfg, &air, &proof, &[]).expect("the honest rounds verify");
        eprintln!("[v8c-sumcheck] {} chains in {rows} rows x {} cols: prove {ms} ms", chains.len(), LANES * LANE_W);
    }

    /// A LYING PROVER is refused: a round whose coefficient is changed after the final claim was folded, and a forged final claim.
    #[test]
    fn v8c_r2_a_changed_coefficient_or_a_forged_final_claim_is_refused() {
        let (air, cfg) = (SumcheckLanesAir, config());
        let mut chains = random_chains(8, 3);
        chains[4].rounds[2].0 += Ea4::ONE;
        let t = trace(&chains).expect("the lanes lay");
        let proved = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| prove(&cfg, &air, t, &[])));
        assert!(proved.map_or(true, |p| verify(&cfg, &air, &p, &[]).is_err()), "a changed coefficient was accepted");
        let mut chains = random_chains(8, 4);
        chains[1].fin += Ea4::ONE;
        let t = trace(&chains).expect("the lanes lay");
        let proved = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| prove(&cfg, &air, t, &[])));
        assert!(proved.map_or(true, |p| verify(&cfg, &air, &p, &[]).is_err()), "a forged final claim was accepted");
    }
}
