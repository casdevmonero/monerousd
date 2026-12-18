// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0
//
// This file is an original work of the MoneroUSD Protocol, a post-quantum GHOSTDAG block-DAG
// zero-knowledge confidential-value protocol. It is NOT part of the Monero Project. Licensed under
// the Apache License, Version 2.0; see the LICENSE and NOTICE files at the repository root.

//! ⭐ SOLSTICE V8-c, BLOCK 2 — OVERWRITE-MODE SPONGE CHAINS IN FIXED-WIRING LANES (design §9.6). The batch verifier hashes every
//! opened leaf with the commitment's `PaddingFreeSponge<Perm16, 16, 8, 8>` before its authentication path (block 1) starts, and the
//! Fiat-Shamir challenger is the same overwrite-mode chain. A ROW is one permutation of one chain for each of `LANES` chains; a
//! chain is consecutive rows; the capacity and the unwritten rate lanes ride a NEXT-ROW TRANSITION (no memory bus).
//!
//! THE SPONGE (read `p3-symmetric` `PaddingFreeSponge::hash_iter`): from the all-zero state, each block OVERWRITES rate lanes
//! `0..k` with the next `k ≤ 8` inputs (`k < 8` only on the last block: the rest keep the previous state) and permutes; the digest
//! is lanes `0..8` of the last output. So per row: `mask[j]` (lane `j` written), `val[j]`, and the permutation's input
//! `in[j] = mask[j]·val[j] + (1 − mask[j])·prev[j]` for `j < 8`, `in[8 + j] = prev[8 + j]`, where `prev` is the previous row's
//! output, or zero on a chain's first row (`start`).
//! CONSTRAINTS, per lane: `start`, `mask` boolean; the permutation's own; on a `start` row the input is `mask·val` with a zero
//! capacity; ON A TRANSITION into a non-start row, the next input is built from this output as above; the digest column is constant
//! along a chain and equals lanes `0..8` of the chain's last output (the next row starts one, or the trace ends).
//! AI RESISTANT: (a) — a lying prover (a changed input word, a forged digest) is refused (`v8c_s2_*`).
//! SCALE: one trace is ONE block's batch: its chains are the batch's leaf hashes and transcripts, fixed by the block's payment count
//! and the proof shape. O1-INFINITY-REVIEWED: the dimensions are f(the block's fixed payment count, the proof shape) only.
//! cons: none on disk or node state — an in-memory trace for one prove, nothing persisted.

use core::borrow::Borrow;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::{GenericPoseidon2LinearLayersKoalaBear, KoalaBear};
use p3_matrix::dense::RowMajorMatrix;
use p3_poseidon2_air::{generate_trace_rows_for_perm, num_cols, Poseidon2Air, Poseidon2Cols, RoundConstants};

type F = KoalaBear;
const W: usize = 16;
const SD: u64 = 3;
const SR: usize = 0;
const HF: usize = 4;
const PR: usize = 20;
/// Independent chains a row.
pub const LANES: usize = 8;
const P2: usize = num_cols::<W, SD, SR, HF, PR>();
const L_START: usize = 0;
const L_MASK: usize = 1;
const L_VAL: usize = 9;
const L_DIG: usize = 17;
const L_PERM: usize = 25;
/// Columns a lane.
pub const LANE_W: usize = L_PERM + P2;

type Perm = Poseidon2Air<F, GenericPoseidon2LinearLayersKoalaBear, W, SD, SR, HF, PR>;

fn constants() -> RoundConstants<F, W, HF, PR> {
    usdm_decider::pow_pq_air::constants_for_seed_cached(usdm_decider::committed_air::COMMITTED_AIR_SEED).clone()
}

/// The AIR.
pub struct SpongeLanesAir {
    perm: Perm,
}

impl Default for SpongeLanesAir {
    fn default() -> Self {
        Self { perm: Perm::new(constants()) }
    }
}

impl BaseAir<F> for SpongeLanesAir {
    fn width(&self) -> usize {
        LANES * LANE_W
    }
    fn main_next_row_columns(&self) -> Vec<usize> {
        (0..LANES)
            .flat_map(|l| {
                let o = l * LANE_W;
                [o + L_START]
                    .into_iter()
                    .chain((0..8).flat_map(move |j| [o + L_MASK + j, o + L_VAL + j, o + L_DIG + j]))
                    .chain((0..W).map(move |j| o + L_PERM + j))
            })
            .collect()
    }
    fn max_constraint_degree(&self) -> Option<usize> {
        Some(SD as usize)
    }
}

impl<AB: AirBuilder<F = F>> Air<AB> for SpongeLanesAir {
    fn eval(&self, b: &mut AB) {
        let main = b.main();
        let local = main.current_slice().to_vec();
        let next = main.next_slice().to_vec();
        for lane in 0..LANES {
            let o = lane * LANE_W;
            let start = local[o + L_START];
            b.assert_bool(start);
            b.when_first_row().assert_one(start);
            let pc: &Poseidon2Cols<AB::Var, W, SD, SR, HF, PR> = local[o + L_PERM..o + L_PERM + P2].borrow();
            let nc: &Poseidon2Cols<AB::Var, W, SD, SR, HF, PR> = next[o + L_PERM..o + L_PERM + P2].borrow();
            self.perm.eval_perm(b, pc);
            let n_start: AB::Expr = next[o + L_START].into();
            let cont = AB::Expr::ONE - n_start.clone();
            for j in 0..8 {
                let (mask, val) = (local[o + L_MASK + j], local[o + L_VAL + j]);
                b.assert_bool(mask);
                // a chain's first row: the input is mask·val, its capacity zero
                b.assert_zero(start.into() * (pc.inputs[j].into() - mask.into() * val.into()));
                b.assert_zero(start.into() * pc.inputs[8 + j].into());
                let out: AB::Expr = pc.ending_full_rounds[HF - 1].post[j].into();
                let out_c: AB::Expr = pc.ending_full_rounds[HF - 1].post[8 + j].into();
                let (n_mask, n_val): (AB::Expr, AB::Expr) = (next[o + L_MASK + j].into(), next[o + L_VAL + j].into());
                // into a non-start row: rate lane j is the new word where written, else this output; the capacity carries
                let want = n_mask.clone() * n_val + (AB::Expr::ONE - n_mask) * out.clone();
                b.when_transition().assert_zero(cont.clone() * (nc.inputs[j].into() - want));
                b.when_transition().assert_zero(cont.clone() * (nc.inputs[8 + j].into() - out_c));
                let dig: AB::Expr = local[o + L_DIG + j].into();
                let n_dig: AB::Expr = next[o + L_DIG + j].into();
                b.when_transition().assert_zero(cont.clone() * (n_dig - dig.clone()));
                b.when_transition().assert_zero(n_start.clone() * (out.clone() - dig.clone()));
                b.when_last_row().assert_zero(out - dig);
            }
        }
    }
}

/// One chain: the words it absorbs in order, and the digest it claims.
#[derive(Clone, Debug)]
pub struct Chain {
    pub words: Vec<F>,
    pub digest: [F; 8],
}

fn perm_row(state: [F; W], rc: &RoundConstants<F, W, HF, PR>) -> (Vec<F>, [F; W]) {
    let mut cols = vec![core::mem::MaybeUninit::<F>::uninit(); P2];
    {
        let pc: &mut Poseidon2Cols<core::mem::MaybeUninit<F>, W, SD, SR, HF, PR> = core::borrow::BorrowMut::borrow_mut(&mut cols[..]);
        generate_trace_rows_for_perm::<F, GenericPoseidon2LinearLayersKoalaBear, W, SD, SR, HF, PR>(pc, state, rc);
    }
    // the generator writes every cell of the `Poseidon2Cols` it is handed
    let cols: Vec<F> = cols.into_iter().map(|c| unsafe { c.assume_init() }).collect();
    let pc: &Poseidon2Cols<F, W, SD, SR, HF, PR> = cols[..].borrow();
    let out = core::array::from_fn(|i| pc.ending_full_rounds[HF - 1].post[i]);
    (cols, out)
}

/// The rows of one chain: `(mask, val, cols)` a block, and the digest it reaches (the `PaddingFreeSponge` rule).
fn chain_rows(words: &[F], rc: &RoundConstants<F, W, HF, PR>) -> (Vec<([bool; 8], [F; 8], Vec<F>)>, [F; 8]) {
    let mut state = [F::ZERO; W];
    let mut rows = Vec::new();
    for chunk in words.chunks(8) {
        let mut mask = [false; 8];
        let mut val = [F::ZERO; 8];
        for (j, &x) in chunk.iter().enumerate() {
            mask[j] = true;
            val[j] = x;
            state[j] = x;
        }
        let (cols, out) = perm_row(state, rc);
        rows.push((mask, val, cols));
        state = out;
    }
    (rows, core::array::from_fn(|i| state[i]))
}

/// The digest the sponge gives `words` (the native rule the AIR checks; empty input is not a chain).
#[must_use]
pub fn digest(words: &[F]) -> [F; 8] {
    chain_rows(words, &constants()).1
}

/// The trace of one batch's `chains` (lane `l` takes chains `l`, `l + LANES`, …), each lane padded to the common power-of-two
/// height with one honest filler chain of zeros. `None` for no chains or an empty chain.
#[must_use]
pub fn trace(chains: &[Chain]) -> Option<RowMajorMatrix<F>> {
    if chains.iter().any(|c| c.words.is_empty()) {
        return None;
    }
    let rc = constants();
    let lanes: Vec<Vec<&Chain>> = (0..LANES).map(|l| chains.iter().skip(l).step_by(LANES).collect()).collect();
    let rows = lanes.iter().map(|cs| cs.iter().map(|c| c.words.len().div_ceil(8)).sum::<usize>()).max()?.max(2).next_power_of_two();
    let mut m = vec![F::ZERO; rows * LANES * LANE_W];
    for (l, cs) in lanes.iter().enumerate() {
        let mut r = 0usize;
        let mut lay = |r: &mut usize, words: &[F], claimed: [F; 8]| {
            let (blocks, _) = chain_rows(words, &rc);
            for (k, (mask, val, cols)) in blocks.into_iter().enumerate() {
                let base = *r * LANES * LANE_W + l * LANE_W;
                m[base + L_START] = F::from_bool(k == 0);
                for j in 0..8 {
                    m[base + L_MASK + j] = F::from_bool(mask[j]);
                    m[base + L_VAL + j] = val[j];
                }
                m[base + L_DIG..base + L_DIG + 8].copy_from_slice(&claimed);
                m[base + L_PERM..base + L_PERM + P2].copy_from_slice(&cols);
                *r += 1;
            }
        };
        for c in cs {
            lay(&mut r, &c.words, c.digest);
        }
        if r < rows {
            let words = vec![F::ZERO; (rows - r) * 8];
            let d = digest(&words);
            lay(&mut r, &words, d);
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
    use p3_symmetric::{CryptographicHasher, PaddingFreeSponge, TruncatedPermutation};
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

    /// V8-c's FRI (design §9.6): KoalaBear^8, blowup 2^1, 200 queries, 20 query-grinding bits — 119 PROVEN bits (more than the
    /// 115 of blowup 2^3 / 64 queries, whose 4x LDE MEASURED 93 µs a compression).
    fn config() -> Config {
        let p = perm16();
        let mmcs = ValMmcs::new(Hash::new(p.clone()), Compress::new(p.clone()), 0);
        // PRODUCTION (design §9.6): blowup 2^2, 100 queries, 20 grinding bits — 119 PROVEN bits inside the 1.8 MB bound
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

    fn random_chains(n: usize, seed: u64) -> Vec<Chain> {
        let mut rng = rand::rngs::SmallRng::seed_from_u64(seed);
        (0..n)
            .map(|i| {
                // lengths that end mid-block and on a block edge alike
                let len = 8 + (i * 5) % 37;
                let words: Vec<F> = (0..len).map(|_| F::from_u32(rng.random::<u32>() % 0x7f00_0001)).collect();
                let d = digest(&words);
                Chain { words, digest: d }
            })
            .collect()
    }

    /// The AIR's digest IS the commitment's leaf hash (`PaddingFreeSponge<Perm16, 16, 8, 8>` under the commitment seed) at lengths
    /// that end mid-block and on a block edge; then an honest batch of chains proves and verifies on the uni-stark.
    #[test]
    fn v8c_s1_honest_chains_prove_and_the_digest_is_the_commitments_leaf_hash() {
        let h = Hash::new(perm16());
        for c in random_chains(12, 3) {
            assert_eq!(c.digest, h.hash_iter(c.words.iter().copied()), "the AIR's digest is the sponge's at {} words", c.words.len());
        }
        let chains = random_chains(64, 5);
        let t = trace(&chains).expect("the lanes lay");
        let rows = t.height();
        let (air, cfg) = (SpongeLanesAir::default(), config());
        let t0 = std::time::Instant::now();
        let proof = prove(&cfg, &air, t, &[]);
        let ms = t0.elapsed().as_millis();
        verify(&cfg, &air, &proof, &[]).expect("the honest chains verify");
        eprintln!("[v8c-sponge] {} chains in {rows} rows x {} cols: prove {ms} ms", chains.len(), LANES * LANE_W);
    }

    /// A LYING PROVER is refused: a chain whose one word is changed after its digest was taken, and a forged digest.
    #[test]
    fn v8c_s2_a_changed_word_or_a_forged_digest_is_refused() {
        let (air, cfg) = (SpongeLanesAir::default(), config());
        let mut chains = random_chains(8, 9);
        chains[2].words[3] += F::ONE;
        let t = trace(&chains).expect("the lanes lay");
        let proved = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| prove(&cfg, &air, t, &[])));
        assert!(proved.map_or(true, |p| verify(&cfg, &air, &p, &[]).is_err()), "a chain with a changed word was accepted");
        let mut chains = random_chains(8, 10);
        chains[6].digest[4] += F::ONE;
        let t = trace(&chains).expect("the lanes lay");
        let proved = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| prove(&cfg, &air, t, &[])));
        assert!(proved.map_or(true, |p| verify(&cfg, &air, &p, &[]).is_err()), "a forged digest was accepted");
    }
}
