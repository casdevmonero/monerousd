// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0
//
// This file is an original work of the MoneroUSD Protocol, a post-quantum GHOSTDAG block-DAG
// zero-knowledge confidential-value protocol. It is NOT part of the Monero Project. Licensed under
// the Apache License, Version 2.0; see the LICENSE and NOTICE files at the repository root.

//! ⭐ SOLSTICE V8-c, BLOCK 6b — A SAMPLED VALUE'S CANONICAL BITS (design §9.6). The one verifier op no other block covers
//! (`ssa::Op::Bits`, `Builder::bits`): a challenge lane `v` decomposed into its 31 canonical bits, its low `zb` bits asserted zero
//! (a proof-of-work sample), and `low = v mod 2^k` written (a query index). ROW-LOCAL: one decomposition a lane a row, no transition.
//!
//! CANONICAL (read `ssa.rs` 871-883, the SSA's own rule): KoalaBear's modulus is 2^31 − 2^24 + 1, so 31 bits are canonical iff,
//! when bits 24..30 are all set, bits 0..24 are all zero. The products `p1 = b24·b25·b26`, `p2 = p1·b27·b28`, `p3 = p2·b29·b30`
//! keep the law at degree 3, and `p3 · Σ_{l<24} b_l = 0` (booleans: the sum is zero iff every low bit is).
//! THE ROW, per lane: `v`, `b[31]`, `p1`, `p2`, `p3`, `z[24]` (the zero-low-bits mask: a prefix, `z[l] = 1` for `l < zb`),
//! `kk[24]` (the low-value mask: a prefix, `kk[l] = 1` for `l < k`), `low`.
//! CONSTRAINTS: every bit and mask entry boolean; `Σ b_l·2^l = v`; the products; the canonical law; each mask a prefix
//! (`m[l+1]·(1 − m[l]) = 0`); `z[l]·b[l] = 0`; `low = Σ kk[l]·b[l]·2^l`. `(v, zb, k, low)` are interface values: the compiler binds
//! `v` to the transcript's output it samples and `low` to the path that uses it, and the masks to the program's `(zb, k)`.
//! AI RESISTANT: (a) — a lying prover (a non-canonical decomposition of a value ≥ p written as its 31 bits, a set low bit under a
//! zero mask, a wrong `low`) is refused (`v8c_b2_*`).
//! SCALE: one trace is ONE block's batch; its rows are the batch's samples, fixed by the proof shape and the block's payment count.
//! O1-INFINITY-REVIEWED: the dimensions are f(the block's fixed payment count, the proof shape) only.
//! cons: none on disk or node state — an in-memory trace for one prove, nothing persisted.

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::KoalaBear;
use p3_matrix::dense::RowMajorMatrix;

type F = KoalaBear;
/// Decompositions a row.
pub const LANES: usize = 8;
/// A canonical KoalaBear element's bits.
pub const NBITS: usize = 31;
/// The low lanes a mask covers (`ssa::NLOW`'s bound: k ≤ 24, zb ≤ 24).
pub const NLOW: usize = 24;
const L_V: usize = 0;
const L_B: usize = 1;
const L_P: usize = L_B + NBITS;
const L_Z: usize = L_P + 3;
const L_K: usize = L_Z + NLOW;
const L_LOW: usize = L_K + NLOW;
/// Columns a lane.
pub const LANE_W: usize = L_LOW + 1;

/// The AIR.
#[derive(Default)]
pub struct BitsLanesAir;

impl BaseAir<F> for BitsLanesAir {
    fn width(&self) -> usize {
        LANES * LANE_W
    }
    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }
}

impl<AB: AirBuilder<F = F>> Air<AB> for BitsLanesAir {
    fn eval(&self, b: &mut AB) {
        let main = b.main();
        let local = main.current_slice().to_vec();
        for lane in 0..LANES {
            let o = lane * LANE_W;
            let bit = |l: usize| -> AB::Expr { local[o + L_B + l].into() };
            let mut sum = AB::Expr::ZERO;
            for l in 0..NBITS {
                b.assert_bool(local[o + L_B + l]);
                sum += bit(l) * AB::Expr::from_u64(1u64 << l);
            }
            b.assert_eq(local[o + L_V], sum);
            let (p1, p2, p3): (AB::Expr, AB::Expr, AB::Expr) = (local[o + L_P].into(), local[o + L_P + 1].into(), local[o + L_P + 2].into());
            b.assert_eq(p1.clone(), bit(24) * bit(25) * bit(26));
            b.assert_eq(p2.clone(), p1 * bit(27) * bit(28));
            b.assert_eq(p3.clone(), p2 * bit(29) * bit(30));
            let low_bits = (0..24).fold(AB::Expr::ZERO, |acc, l| acc + bit(l));
            b.assert_zero(p3 * low_bits);
            let mut low = AB::Expr::ZERO;
            for l in 0..NLOW {
                let (z, k): (AB::Expr, AB::Expr) = (local[o + L_Z + l].into(), local[o + L_K + l].into());
                b.assert_bool(local[o + L_Z + l]);
                b.assert_bool(local[o + L_K + l]);
                if l + 1 < NLOW {
                    let (zn, kn): (AB::Expr, AB::Expr) = (local[o + L_Z + l + 1].into(), local[o + L_K + l + 1].into());
                    b.assert_zero(zn * (AB::Expr::ONE - z.clone()));
                    b.assert_zero(kn * (AB::Expr::ONE - k.clone()));
                }
                b.assert_zero(z * bit(l));
                low += k * bit(l) * AB::Expr::from_u64(1u64 << l);
            }
            b.assert_eq(local[o + L_LOW], low);
        }
    }
}

/// One sample: its value, the low bits that must be zero, and the low bits it yields.
#[derive(Clone, Copy, Debug)]
pub struct Sample {
    pub v: F,
    pub zb: u8,
    pub k: u8,
}

impl Sample {
    /// `v mod 2^k` (the native rule the AIR checks).
    #[must_use]
    pub fn low(&self) -> u64 {
        u64::from(self.v.as_canonical_u32()) & ((1u64 << self.k) - 1)
    }
    /// The native rule's verdict: the low `zb` bits are zero.
    #[must_use]
    pub fn passes(&self) -> bool {
        u64::from(self.v.as_canonical_u32()) & ((1u64 << self.zb) - 1) == 0
    }
}

/// The row cells of one decomposition, laid from the 31-bit word `x` (canonical for an honest prover; a test passes a
/// non-canonical word to lay a lying prover's row).
fn lane_cells(x: u64, zb: u8, k: u8) -> Vec<F> {
    let mut c = vec![F::ZERO; LANE_W];
    c[L_V] = F::from_u64(x);
    for l in 0..NBITS {
        c[L_B + l] = F::from_u64(x >> l & 1);
    }
    let bit = |l: usize| F::from_u64(x >> l & 1);
    let p1 = bit(24) * bit(25) * bit(26);
    let p2 = p1 * bit(27) * bit(28);
    c[L_P] = p1;
    c[L_P + 1] = p2;
    c[L_P + 2] = p2 * bit(29) * bit(30);
    for l in 0..NLOW {
        c[L_Z + l] = F::from_bool(l < zb as usize);
        c[L_K + l] = F::from_bool(l < k as usize);
    }
    c[L_LOW] = F::from_u64(x & ((1u64 << k) - 1));
    c
}

/// The trace of one batch's `samples` (lane `l` takes samples `l`, `l + LANES`, …), padded with honest zero samples to a power
/// of two rows. `None` for a sample whose masks pass `NLOW`.
#[must_use]
pub fn trace(samples: &[Sample]) -> Option<RowMajorMatrix<F>> {
    trace_words(&samples.iter().map(|s| (u64::from(s.v.as_canonical_u32()), s.zb, s.k)).collect::<Vec<_>>())
}

/// [`trace`] from raw words (a test lays a non-canonical word this way: the lying prover's decomposition).
fn trace_words(words: &[(u64, u8, u8)]) -> Option<RowMajorMatrix<F>> {
    if words.iter().any(|&(_, zb, k)| zb as usize > NLOW || k as usize > NLOW) {
        return None;
    }
    let rows = words.len().div_ceil(LANES).max(2).next_power_of_two();
    let mut m = vec![F::ZERO; rows * LANES * LANE_W];
    for r in 0..rows {
        for l in 0..LANES {
            let (x, zb, k) = words.get(r * LANES + l).copied().unwrap_or((0, 0, 0));
            let base = r * LANES * LANE_W + l * LANE_W;
            m[base..base + LANE_W].copy_from_slice(&lane_cells(x, zb, k));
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

    fn refused(cfg: &Config, t: RowMajorMatrix<F>) -> bool {
        let air = BitsLanesAir;
        let proved = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| prove(cfg, &air, t, &[])));
        proved.map_or(true, |p| verify(cfg, &air, &p, &[]).is_err())
    }

    /// Honest samples (values whose low `zb` bits are zero, including p − 1, the largest canonical value) prove and verify, and
    /// `low` is `v mod 2^k`.
    #[test]
    fn v8c_b1_honest_samples_prove() {
        let mut rng = rand::rngs::SmallRng::seed_from_u64(21);
        let mut samples: Vec<Sample> = (0..61)
            .map(|i| {
                let zb = (i % 9) as u8;
                let k = (i % 25) as u8;
                let raw = rng.random::<u32>() % 0x7f00_0001;
                Sample { v: F::from_u32(raw & !((1u32 << zb) - 1)), zb, k }
            })
            .collect();
        samples.push(Sample { v: F::from_u32(0x7f00_0000), zb: 0, k: 24 }); // p − 1
        assert!(samples.iter().all(Sample::passes));
        let t = trace(&samples).expect("the lanes lay");
        let cfg = config();
        let air = BitsLanesAir;
        let proof = prove(&cfg, &air, t, &[]);
        verify(&cfg, &air, &proof, &[]).expect("the honest samples verify");
    }

    /// A LYING PROVER is refused: a value ≥ p laid as its 31 bits (p's own word: the non-canonical spelling of 0), a set low bit
    /// under a zero mask, and a forged `low`.
    #[test]
    fn v8c_b2_a_non_canonical_word_a_set_masked_bit_or_a_wrong_low_is_refused() {
        let cfg = config();
        // p = 0x7f000001: bits 24..30 set and bit 0 set — sums to p ≡ 0 in the field, but is not canonical
        assert!(refused(&cfg, trace_words(&[(0x7f00_0001, 0, 4)]).expect("lays")), "a non-canonical decomposition was accepted");
        assert!(refused(&cfg, trace_words(&[(0b1000, 4, 8)]).expect("lays")), "a set bit under the zero mask was accepted");
        let mut t = trace_words(&[(0b1011_0110, 0, 8)]).expect("lays");
        t.values[L_LOW] += F::ONE;
        assert!(refused(&cfg, t), "a forged low was accepted");
    }
}
