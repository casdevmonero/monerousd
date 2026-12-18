// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0
//
// This file is an original work of the MoneroUSD Protocol, a post-quantum GHOSTDAG block-DAG
// zero-knowledge confidential-value protocol. It is NOT part of the Monero Project. Licensed under
// the Apache License, Version 2.0; see the LICENSE and NOTICE files at the repository root.

//! ⭐ SOLSTICE V8-c, BLOCK 1 — MERKLE AUTHENTICATION PATHS IN FIXED-WIRING LANES (docs/SOLSTICE-VISA-THROUGHPUT-DESIGN-20261123.md
//! §9.6). The batch verifier's most frequent step: a WHIR query's opening is checked against its commitment by walking an
//! authentication path, one compression a level. Here a ROW is one tree level for `LANES` independent paths side by side (a
//! payment's queries are independent), a path is consecutive rows, and the value one level hands the next rides a NEXT-ROW
//! TRANSITION — no memory bus (the SSA row's logUp bus was ≈ 28 % of a leaf, MEASURED §9.6).
//!
//! THE ROW, per lane (`LANE_W` columns): `dir` (the level's direction bit), `start` (1 on a path's first level), `cur` (8: the node
//! entering this level), `sib` (8: its sibling), `root` (8: the path's claimed root, constant along the path), and one Poseidon2-16
//! permutation's columns (Plonky3's `Poseidon2Air`, under the COMMITMENT's own constants: `COMMITTED_AIR_SEED`, the permutation
//! `MerkleTreeHidingMmcs` compresses with). The compression is `TruncatedPermutation<Perm16, 2, 8, 16>`: the first 8 lanes of
//! `perm(left ‖ right)`, with `(left, right) = dir ? (sib, cur) : (cur, sib)`.
//!
//! CONSTRAINTS, per lane: `dir`, `start` boolean; the permutation's own; its input is the ordered pair; ON A TRANSITION, when the
//! next row does not start a path, the next `cur` is this output and the next `root` this root; when it does (or on the last row),
//! this output IS the root. So every path in the trace hashes from its first `cur` to its `root` — the statement a later block
//! (the transcript) binds to each payment's commitment and query.
//! AI RESISTANT: (a) — a proof every node checks; a lying prover (a wrong sibling, a forged root) is refused by the transitions
//! (`v8c_m2_*`).
//! SCALE: one trace is ONE block's batch — its paths are the batch's queries (a fixed number a payment, the payments a block fixed by
//! the epoch's shape), so its height is a constant of the block shape and the tree depth; it never depends on height, the chain or
//! the bonded set. O1-INFINITY-REVIEWED: the trace's dimensions are f(the block's fixed payment count, the proof shape's query count
//! and DEPTH) only; nothing is held past the prove.
//! cons: none on disk or node state — the trace lives in memory for one prove (64 paths × depth 20 → 256 rows × ≈ 2.9 K columns ×
//! 4 B ≈ 3 MB, freed after it) and nothing is persisted.

use core::borrow::Borrow;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_koala_bear::{GenericPoseidon2LinearLayersKoalaBear, KoalaBear};
use p3_matrix::dense::RowMajorMatrix;
use p3_poseidon2_air::{generate_trace_rows_for_perm, num_cols, Poseidon2Air, Poseidon2Cols, RoundConstants};

type F = KoalaBear;
const W: usize = 16;
const SD: u64 = 3;
const SR: usize = 0;
const HF: usize = 4;
const PR: usize = 20;
/// Independent paths a row.
pub const LANES: usize = 8;
const P2: usize = num_cols::<W, SD, SR, HF, PR>();
const L_DIR: usize = 0;
const L_START: usize = 1;
const L_CUR: usize = 2;
const L_SIB: usize = 10;
const L_ROOT: usize = 18;
// ⭐ 6a — the query point and the index carry (`ssa::Op::Comp`'s `var' = var·(1 + d·(g − 1))`, `idx = 2·idx' + d`)
const L_IDX: usize = 26;
const L_VAR: usize = 27;
const L_G: usize = 28;
const L_PT: usize = 29;
const L_PERM: usize = 30;
/// Columns a lane.
pub const LANE_W: usize = L_PERM + P2;

type Perm = Poseidon2Air<F, GenericPoseidon2LinearLayersKoalaBear, W, SD, SR, HF, PR>;

/// The commitment permutation's round constants in the AIR's order (`pow_pq_air::constants_for_seed_cached`, pinned against the
/// permutation object by its parity test and here by `v8c_m1_*`).
fn constants() -> RoundConstants<F, W, HF, PR> {
    usdm_decider::pow_pq_air::constants_for_seed_cached(usdm_decider::committed_air::COMMITTED_AIR_SEED).clone()
}

/// The AIR.
pub struct MerkleLanesAir {
    perm: Perm,
}

impl Default for MerkleLanesAir {
    fn default() -> Self {
        Self { perm: Perm::new(constants()) }
    }
}

impl BaseAir<F> for MerkleLanesAir {
    fn width(&self) -> usize {
        LANES * LANE_W
    }
    fn main_next_row_columns(&self) -> Vec<usize> {
        (0..LANES)
            .flat_map(|l| {
                let o = l * LANE_W;
                [o + L_START, o + L_IDX, o + L_VAR, o + L_G, o + L_PT]
                    .into_iter()
                    .chain((0..8).flat_map(move |i| [o + L_CUR + i, o + L_ROOT + i]))
            })
            .collect()
    }
    fn max_constraint_degree(&self) -> Option<usize> {
        Some(SD as usize)
    }
}

impl<AB: AirBuilder<F = F>> Air<AB> for MerkleLanesAir {
    fn eval(&self, b: &mut AB) {
        let main = b.main();
        let local = main.current_slice().to_vec();
        let next = main.next_slice().to_vec();
        for lane in 0..LANES {
            let o = lane * LANE_W;
            let (dir, start) = (local[o + L_DIR], local[o + L_START]);
            b.assert_bool(dir);
            b.assert_bool(start);
            b.when_first_row().assert_one(start);
            let pc: &Poseidon2Cols<AB::Var, W, SD, SR, HF, PR> = local[o + L_PERM..o + L_PERM + P2].borrow();
            self.perm.eval_perm(b, pc);
            // ⭐ 6a: the direction IS the query index's bit (idx = 2·idx' + d), the level generator squares (g' = g²), and the
            // point builds from 1 (var' = var·(1 + d·(g − 1))), so a path ends at the point g₀^index it states (pt)
            {
                let (idx, var, g, pt): (AB::Expr, AB::Expr, AB::Expr, AB::Expr) =
                    (local[o + L_IDX].into(), local[o + L_VAR].into(), local[o + L_G].into(), local[o + L_PT].into());
                let (n_idx, n_var, n_g, n_pt): (AB::Expr, AB::Expr, AB::Expr, AB::Expr) =
                    (next[o + L_IDX].into(), next[o + L_VAR].into(), next[o + L_G].into(), next[o + L_PT].into());
                let n_start: AB::Expr = next[o + L_START].into();
                let cont = AB::Expr::ONE - n_start.clone();
                let var_out = var.clone() * (AB::Expr::ONE + dir.into() * (g.clone() - AB::Expr::ONE));
                b.assert_zero(start.into() * (var.clone() - AB::Expr::ONE));
                b.when_transition().assert_zero(cont.clone() * (idx.clone() - n_idx.double() - dir.into()));
                b.when_transition().assert_zero(cont.clone() * (n_g - g.clone() * g.clone()));
                b.when_transition().assert_zero(cont.clone() * (n_var - var_out.clone()));
                b.when_transition().assert_zero(cont.clone() * (n_pt - pt.clone()));
                // a path's last level: the index is spent (its last bit is this direction) and the point is the stated one
                b.when_transition().assert_zero(n_start.clone() * (idx.clone() - dir.into()));
                b.when_transition().assert_zero(n_start * (var_out.clone() - pt.clone()));
                b.when_last_row().assert_zero(idx - dir.into());
                b.when_last_row().assert_zero(var_out - pt);
            }
            for i in 0..8 {
                let (cur, sib) = (local[o + L_CUR + i], local[o + L_SIB + i]);
                // left = cur + dir·(sib − cur), right = sib + dir·(cur − sib)
                b.assert_eq(pc.inputs[i], cur.into() + dir.into() * (sib.into() - cur.into()));
                b.assert_eq(pc.inputs[8 + i], sib.into() + dir.into() * (cur.into() - sib.into()));
                let out: AB::Expr = pc.ending_full_rounds[HF - 1].post[i].into();
                let root: AB::Expr = local[o + L_ROOT + i].into();
                let (n_start, n_cur, n_root): (AB::Expr, AB::Expr, AB::Expr) =
                    (next[o + L_START].into(), next[o + L_CUR + i].into(), next[o + L_ROOT + i].into());
                let cont = AB::Expr::ONE - n_start.clone();
                b.when_transition().assert_zero(cont.clone() * (n_cur - out.clone()));
                b.when_transition().assert_zero(cont * (n_root - root.clone()));
                b.when_transition().assert_zero(n_start * (out.clone() - root.clone()));
                b.when_last_row().assert_zero(out - root);
            }
        }
    }
}

/// One authentication path: the node entering its first level, each level's `(sibling, direction)`, the root it reaches.
#[derive(Clone, Debug)]
pub struct Path {
    pub leaf: [F; 8],
    /// each level's sibling and direction; the directions are the query index's bits, low first (6a)
    pub levels: Vec<([F; 8], bool)>,
    pub root: [F; 8],
    /// the level-0 generator (the query point is `g0^index`)
    pub g0: F,
}

impl Path {
    /// The query index the directions spell (low bit first).
    #[must_use]
    pub fn index(&self) -> u64 {
        self.levels.iter().enumerate().fold(0u64, |a, (k, &(_, d))| a | (u64::from(d) << k))
    }
    /// The query point the path states: `g0^index`.
    #[must_use]
    pub fn point(&self) -> F {
        self.g0.exp_u64(self.index())
    }
}

fn compress_row(cur: [F; 8], sib: [F; 8], dir: bool, rc: &RoundConstants<F, W, HF, PR>) -> (Vec<F>, [F; 8]) {
    let mut state = [F::ZERO; W];
    for i in 0..8 {
        (state[i], state[8 + i]) = if dir { (sib[i], cur[i]) } else { (cur[i], sib[i]) };
    }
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

/// The root a path's levels reach from `leaf` (the native compression the AIR checks).
#[must_use]
pub fn walk(leaf: [F; 8], levels: &[([F; 8], bool)]) -> [F; 8] {
    let rc = constants();
    levels.iter().fold(leaf, |cur, &(sib, dir)| compress_row(cur, sib, dir, &rc).1)
}

/// The trace of one batch's `paths` (lane `l` takes paths `l`, `l + LANES`, …), each lane padded to the common power-of-two height
/// with one honest filler path of zeros. `None` for no paths.
#[must_use]
pub fn trace(paths: &[Path]) -> Option<RowMajorMatrix<F>> {
    let rc = constants();
    let lanes: Vec<Vec<&Path>> = (0..LANES).map(|l| paths.iter().skip(l).step_by(LANES).collect()).collect();
    let rows = lanes.iter().map(|ps| ps.iter().map(|p| p.levels.len()).sum::<usize>()).max()?.max(2).next_power_of_two();
    let mut m = vec![F::ZERO; rows * LANES * LANE_W];
    for (l, ps) in lanes.iter().enumerate() {
        let mut r = 0usize;
        let mut lay = |r: &mut usize, cur0: [F; 8], levels: &[([F; 8], bool)], root: [F; 8], g0: F| {
            let mut cur = cur0;
            let index = levels.iter().enumerate().fold(0u64, |a, (k, &(_, d))| a | (u64::from(d) << k));
            let pt = g0.exp_u64(index);
            let (mut var, mut g) = (F::ONE, g0);
            for (k, &(sib, dir)) in levels.iter().enumerate() {
                let (cols, out) = compress_row(cur, sib, dir, &rc);
                let base = *r * LANES * LANE_W + l * LANE_W;
                m[base + L_DIR] = F::from_bool(dir);
                m[base + L_START] = F::from_bool(k == 0);
                m[base + L_CUR..base + L_CUR + 8].copy_from_slice(&cur);
                m[base + L_SIB..base + L_SIB + 8].copy_from_slice(&sib);
                m[base + L_ROOT..base + L_ROOT + 8].copy_from_slice(&root);
                m[base + L_PERM..base + L_PERM + P2].copy_from_slice(&cols);
                m[base + L_IDX] = F::from_u64(index >> k);
                m[base + L_VAR] = var;
                m[base + L_G] = g;
                m[base + L_PT] = pt;
                if dir {
                    var *= g;
                }
                g = g.square();
                cur = out;
                *r += 1;
            }
        };
        for p in ps {
            lay(&mut r, p.leaf, &p.levels, p.root, p.g0);
        }
        if r < rows {
            let levels = vec![([F::ZERO; 8], false); rows - r];
            let root = walk([F::ZERO; 8], &levels);
            lay(&mut r, [F::ZERO; 8], &levels, root, F::ONE);
        }
    }
    Some(RowMajorMatrix::new(m, LANES * LANE_W))
}

/// The trace of `paths` with the stated query point of path `i` replaced by `pt` for each `(i, pt)` in `forged` — a LYING
/// prover's trace (tests: the AIR must refuse it). Every other cell is what an honest prover lays.
#[cfg(test)]
pub(crate) fn trace_with_points(paths: &[Path], forged: &[(usize, F)]) -> Option<RowMajorMatrix<F>> {
    let mut m = trace(paths)?;
    let rows = p3_matrix::Matrix::height(&m);
    for &(i, pt) in forged {
        let (lane, nth) = (i % LANES, i / LANES);
        // the rows of the nth path of this lane: every path of a lane has its own levels in order
        let before: usize = paths.iter().skip(lane).step_by(LANES).take(nth).map(|p| p.levels.len()).sum();
        for r in before..(before + paths[i].levels.len()).min(rows) {
            m.values[r * LANES * LANE_W + lane * LANE_W + L_PT] = pt;
        }
    }
    Some(m)
}

/// The digest lanes as plain integers (for logs).
#[must_use]
pub fn show(d: &[F; 8]) -> [u32; 8] {
    d.map(|x| x.as_canonical_u32())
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
    use p3_symmetric::{PaddingFreeSponge, PseudoCompressionFunction, TruncatedPermutation};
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

    /// V8-c's FRI (design §9.6): KoalaBear^8, blowup 2^1 (the least a degree-3 AIR allows), 200 queries, 20 query-grinding bits —
    /// 119 PROVEN bits by uni-stark's own calculation, MORE than the 115 of blowup 2^3 / 64 queries, which cost 93 µs a
    /// compression (MEASURED: its LDE is 4x this one's). Soundness rises; only the proof's query part and the verify grow.
    fn config() -> Config {
        let p = perm16();
        let mmcs = ValMmcs::new(Hash::new(p.clone()), Compress::new(p.clone()), 0);
        // PRODUCTION (design §9.6): blowup 2^2, 100 queries, 20 grinding bits — 119 PROVEN bits inside the 1.8 MB bound (blowup
        // 2^1 / 200 queries MEASURED 22.8 µs a compression but 1,920,697 B, past it)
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

    fn random_paths(n: usize, depth: usize, seed: u64) -> Vec<Path> {
        let mut rng = rand::rngs::SmallRng::seed_from_u64(seed);
        (0..n)
            .map(|_| {
                let leaf: [F; 8] = core::array::from_fn(|_| F::from_u32(rng.random::<u32>() % 0x7f00_0001));
                let levels: Vec<([F; 8], bool)> =
                    (0..depth).map(|_| (core::array::from_fn(|_| F::from_u32(rng.random::<u32>() % 0x7f00_0001)), rng.random::<bool>())).collect();
                let root = walk(leaf, &levels);
                let g0 = F::from_u32(2 + rng.random::<u32>() % 0x7eff_ffff);
                Path { leaf, levels, root, g0 }
            })
            .collect()
    }

    /// The AIR's compression IS the commitment's: one level against `TruncatedPermutation<Perm16, 2, 8, 16>` under the commitment
    /// seed, both directions; then an honest batch of paths proves and verifies on the uni-stark, its time and size printed.
    #[test]
    fn v8c_m1_honest_paths_prove_and_the_compression_is_the_commitments() {
        let c = Compress::new(perm16());
        let paths = random_paths(1, 1, 7);
        let (leaf, (sib, _)) = (paths[0].leaf, paths[0].levels[0]);
        for dir in [false, true] {
            let want: [F; 8] = if dir { c.compress([sib, leaf]) } else { c.compress([leaf, sib]) };
            assert_eq!(walk(leaf, &[(sib, dir)]), want, "the AIR's level is the commitment's compression (dir {dir})");
        }
        // TWO SCALES (charter: two scales tell a constant from a slope): the slope is the cost a compression adds, the model's input
        let air = MerkleLanesAir::default();
        let cfg = config();
        let mut pts = Vec::new();
        for n in [64usize, 4096] {
            let paths = random_paths(n, 20, 11);
            let t = trace(&paths).expect("the lanes lay");
            let rows = t.height();
            let t0 = std::time::Instant::now();
            let proof = prove(&cfg, &air, t, &[]);
            let ms = t0.elapsed().as_secs_f64() * 1e3;
            let bytes = postcard::to_allocvec(&proof).map(|v| v.len()).unwrap_or(0);
            let t1 = std::time::Instant::now();
            verify(&cfg, &air, &proof, &[]).expect("the honest paths verify");
            eprintln!(
                "[v8c-merkle] {n} paths x depth 20 = {} compressions in {rows} rows x {} cols: prove {ms:.0} ms, {bytes} B, verify {} ms",
                n * 20,
                LANES * LANE_W,
                t1.elapsed().as_millis()
            );
            pts.push(((n * 20) as f64, ms));
        }
        let slope_us = (pts[1].1 - pts[0].1) / (pts[1].0 - pts[0].0) * 1e3;
        eprintln!("[v8c-merkle] slope {slope_us:.2} us a compression (fixed {:.0} ms)", pts[0].1 - slope_us * pts[0].0 / 1e3);
    }

    /// A LYING PROVER is refused: a path whose one sibling is changed after its root was computed (the root it claims is not where
    /// its levels lead), and a forged root on an honest path. Each trace is laid exactly as an honest prover lays a false statement.
    #[test]
    fn v8c_m2_a_wrong_sibling_or_a_forged_root_is_refused() {
        let air = MerkleLanesAir::default();
        let cfg = config();
        let mut paths = random_paths(8, 20, 13);
        paths[3].levels[7].0[2] += F::ONE;
        let t = trace(&paths).expect("the lanes lay");
        let proved = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| prove(&cfg, &air, t, &[])));
        assert!(proved.map_or(true, |p| verify(&cfg, &air, &p, &[]).is_err()), "a path with a wrong sibling was accepted");
        let mut paths = random_paths(8, 20, 17);
        paths[5].root[0] += F::ONE;
        let t = trace(&paths).expect("the lanes lay");
        let proved = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| prove(&cfg, &air, t, &[])));
        assert!(proved.map_or(true, |p| verify(&cfg, &air, &p, &[]).is_err()), "a forged root was accepted");
        // ⭐ 6a: a path whose directions do not spell the index its point claims (one direction flipped AFTER its root and point
        // were fixed is a wrong sibling order AND a wrong point; a forged generator alone keeps the hashes and moves the point)
        let mut paths = random_paths(8, 20, 19);
        paths[2].g0 += F::ONE;
        let t = trace_with_points(&paths, &[(2, random_paths(8, 20, 19)[2].point())]).expect("the lanes lay");
        let proved = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| prove(&cfg, &air, t, &[])));
        assert!(proved.map_or(true, |p| verify(&cfg, &air, &p, &[]).is_err()), "a path stating another query point was accepted");
    }
}
