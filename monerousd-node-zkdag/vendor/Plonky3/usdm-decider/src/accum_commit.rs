// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0
//
// This file is an original work of the MoneroUSD Protocol, a post-quantum GHOSTDAG block-DAG
// zero-knowledge confidential-value protocol. It is NOT part of the Monero Project. Licensed under
// the Apache License, Version 2.0; see the LICENSE and NOTICE files at the repository root.

//! ⭐ ROOT-1 §10 STEP 2, NATIVE SIDE (touchpoint (1), docs/ROOT1-ACCUMULATION-SPEC-20261128.md §12, reshaped by §17) — THE CHILDREN'S
//! STACKED POLYNOMIALS COMBINED, COMMITTED THROUGH THE CHILDREN'S OWN PCS AS FOUR COORDINATE TABLES, AND THE RELATION THE CIRCUIT CHECKS
//! AT `t` POSITIONS.
//!
//! After §10 step 1 (`claim_batch`) carries every child's weighted-sum claim to one point ρ, the merging prover forms `f* = Σ_c βᶜ·f_c`
//! over the children's STACKED polynomials (β drawn after every child claim is absorbed). f* is extension-valued, but each of its four
//! base coordinates is a BASE combination of the children: `f*ᵢ = Σ_c coordᵢ(βᶜ)·f_c` ([`combine`]). Each `f*ᵢ` is committed as its own
//! one-column table under the SAME PCS the children were committed with (`committed_air::door_pcs`, [`commit`]): the same stacked arity,
//! the same domain, the same leaf width and the same hiding Mmcs16, so the decider later opens each `f*ᵢ` at ρ with the standard WHIR
//! opening every committed carrier already runs (§17: one interleaved extension commitment, the first shape, is one no proof of this PCS
//! starts from). The encoding is linear (`p3_sumcheck::commit::commit_base`: a coset DFT of the zero-padded coefficients), so the
//! codeword of `f*ᵢ` is the same combination of the children's codewords, row by row; the parent's circuit opens, at `t` positions drawn
//! after the four roots are absorbed, every child's initial tree and the four coordinate trees, and asserts [`row_consistent`].
//! BORROWED: Arc (Bünz–Mishra–Nguyen–Wang) and WARP — accumulation for Reed–Solomon / hash-based proofs by a random linear combination
//! checked at random positions, its soundness the RLC's correlated-agreement bound (BCSS25) at the chain's Johnson regime.
//!
//! WHAT THIS MODULE IS: the native combination ([`combine`]), its commitment ([`commit`]) and the per-row relation ([`row_consistent`]),
//! each the exact arithmetic the circuit (touchpoint (2), `usdm_agg::ssa_inner::emit_accum_consistency`) and the decider (touchpoint (4))
//! state; it decides nothing by itself.
//! PRIVACY (spec §13): only merge and tie traces are combined (a payer leaf's trace is its private witness and is never handed to a
//! merging prover); every coordinate tree's leaves are salted like every committed row (the hiding Mmcs16, a fresh prover salt).
//! PQ: field arithmetic and Poseidon2 Merkle hashing only. NO GROWTH: four one-column codewords a merge, each the size of one child's;
//! nothing kept past the merge. SCALE: O(K · 2^s) field operations to combine K children of stacked arity s, plus four commits of one
//! child's size; constant in nodes, height and width.
//! AI RESISTANT: (a) — a coordinate row that is not its share of Σ βᶜ row_c fails [`row_consistent`] at that position; a prover that lies
//! at a fraction δ of rows passes `t` independent positions with probability (1 − δ)^t, the bound obligation (ii) turns into bits.

use std::vec::Vec;

use p3_challenger::{CanObserve, FieldChallenger};
use p3_commit::Mmcs;
use p3_field::{BasedVectorSpace, PrimeCharacteristicRing};
use p3_multilinear_util::point::Point;
use p3_multilinear_util::poly::Poly;
use p3_sumcheck::commit::CodewordRows;
use p3_sumcheck::layout::{Layout, PrefixProver, Table, Verifier as LayoutVerifier};
use p3_whir::pcs::proof::WhirProof;
use p3_whir::pcs::verifier::WhirVerifier;

use crate::committed_air::{CarrierParams, Pcs};
use crate::hiding_decider::{Chl, Ea4, Fa4, Mmcs16};

/// The base coordinates an extension value has: f* is committed as this many base tables.
pub const COORDS: usize = 4;

/// ⭐ The four base coordinate polynomials of `f* = Σ_c βᶜ·f_c` over equal-length stacked base polynomials (coefficients, as the
/// PCS stacks them): `f*ᵢ = Σ_c coordᵢ(βᶜ)·f_c`. `None` for no child, children of different lengths, or a length that is not a power of two.
#[must_use]
pub fn combine(children: &[&[Fa4]], beta: Ea4) -> Option<[Vec<Fa4>; COORDS]> {
    let n = children.first()?.len();
    if n == 0 || !n.is_power_of_two() || children.iter().any(|c| c.len() != n) {
        return None;
    }
    let mut out: [Vec<Fa4>; COORDS] = core::array::from_fn(|_| vec![Fa4::ZERO; n]);
    let mut pow = Ea4::ONE;
    for c in children {
        let co: &[Fa4] = BasedVectorSpace::<Fa4>::as_basis_coefficients_slice(&pow);
        for (o, &a) in out.iter_mut().zip(co) {
            for (y, &x) in o.iter_mut().zip(c.iter()) {
                *y += a * x;
            }
        }
        pow *= beta;
    }
    Some(out)
}

/// The domain tag a coordinate's opening transcript starts with (`ACCUM_TAG + i` for coordinate i): the four openings, and every other
/// transcript of this PCS, never share a challenge sequence.
pub const ACCUM_TAG: u32 = 0x4143_4300;

/// One coordinate table's commitment: its root, the layout and Merkle data the decider's opening proves from, and the coordinate's OWN
/// opening transcript (fresh, tagged, the root already observed on it by `PrefixProver::commit`), so the block door re-derives every
/// challenge of the opening from public data alone and never replays the merge's transcript. The merge's transcript observes the root
/// separately (the circuit's `emit_accum_consistency`).
pub struct CoordCommit {
    pub root: <Mmcs16 as Mmcs<Fa4>>::Commitment,
    pub layout: PrefixProver<Fa4, Ea4>,
    pub data: <Mmcs16 as Mmcs<Fa4>>::ProverData<CodewordRows<Fa4>>,
    pub chl: Chl,
}

/// The coordinate opening transcript's start: the challenger every committed carrier uses, tagged with the coordinate.
fn coord_transcript(i: usize) -> Chl {
    let mut chl = crate::committed_air::door_challenger();
    chl.observe(Fa4::from_u32(ACCUM_TAG + i as u32));
    chl
}

/// ⭐ Commit the four coordinate polynomials, each as its OWN one-column table, through the children's PCS (`pcs` =
/// `committed_air::door_pcs(s, params)` at the children's stacked arity `s`), each on its own tagged opening transcript. `None` when the
/// coordinates are not one power-of-two length, or when a one-column table of that length would not stack to that arity (it then would
/// not share the children's domain and leaf layout, and the row relation would not hold).
#[must_use]
pub fn commit(coords: [Vec<Fa4>; COORDS], pcs: &Pcs, params: CarrierParams) -> Option<[CoordCommit; COORDS]> {
    let n = coords[0].len();
    if n == 0 || !n.is_power_of_two() || coords.iter().any(|c| c.len() != n) {
        return None;
    }
    let s = n.trailing_zeros() as usize;
    let mut out = Vec::with_capacity(COORDS);
    for (i, c) in coords.into_iter().enumerate() {
        let witness = PrefixProver::<Fa4, Ea4>::new_witness(vec![Table::new(vec![Poly::<Fa4>::new(c)])], params.first_fold);
        if witness.num_variables() != s {
            return None;
        }
        let mut chl = coord_transcript(i);
        let (layout, root, data) = PrefixProver::<Fa4, Ea4>::commit(&pcs.dft, &pcs.mmcs, &mut chl, witness, params.first_fold, params.start_rate);
        out.push(CoordCommit { root, layout, data, chl });
    }
    out.try_into().ok()
}

/// The coordinate values the accumulator states: `vᵢ = Σ_c coordᵢ(βᶜ)·f_c(ρ)` over the children's stated evaluations — `f*ᵢ(ρ)` when each
/// stated value is its child's, and `Σᵢ eᵢ·vᵢ = Σ_c βᶜ·f_c(ρ)`. The native twin of `emit_accum_consistency`'s values.
#[must_use]
pub fn coord_values(stated: &[Ea4], beta: Ea4) -> [Ea4; COORDS] {
    let mut out = [Ea4::ZERO; COORDS];
    let mut pow = Ea4::ONE;
    for f in stated {
        let co: &[Fa4] = BasedVectorSpace::<Fa4>::as_basis_coefficients_slice(&pow);
        for (o, &a) in out.iter_mut().zip(co) {
            *o += *f * a;
        }
        pow *= beta;
    }
    out
}

/// One coordinate's opening proof at ρ: the standard committed-carrier opening (`committed_air`'s prove path: the out-of-domain answers,
/// the evaluation claim at ρ bound on the transcript, then `Pcs::prove`). Returns `f*ᵢ(ρ)` and the proof.
#[must_use]
pub fn open(c: CoordCommit, rho: &[Ea4], pcs: &Pcs) -> Option<(Ea4, WhirProof<Fa4, Ea4, Mmcs16>)> {
    let CoordCommit { mut layout, data, mut chl, .. } = c;
    if rho.len() != layout.num_variables_table(0) {
        return None;
    }
    let mut proof = pcs.config.empty_proof();
    proof.initial_ood_answers = (0..pcs.config.commitment_ood_samples).map(|_| layout.add_virtual_eval(&mut chl)).collect();
    let v = layout.eval_at(0, &[0], &Point::new(rho.to_vec()), &mut chl);
    pcs.prove(&mut proof, &mut chl, layout, data);
    Some((v[0], proof))
}

/// ⭐ THE DECIDER (touchpoint (4), spec §17.3): the accumulator `(root*₀..₃, ρ, v₀..₃)` holds iff each coordinate's opening proves
/// `f*ᵢ(ρ) = vᵢ` against `root*ᵢ` under the PCS at stacked arity `s = |ρ|` — each check exactly the committed-carrier verifier's (a fresh
/// tagged transcript, the root, the out-of-domain answers, the claim at ρ, the WHIR verify). Fail-closed; never panics.
#[must_use]
pub fn decide(
    roots: &[<Mmcs16 as Mmcs<Fa4>>::Commitment; COORDS],
    rho: &[Ea4],
    values: &[Ea4; COORDS],
    proofs: &[WhirProof<Fa4, Ea4, Mmcs16>; COORDS],
    params: CarrierParams,
) -> bool {
    let s = rho.len();
    let Some((stacked, _)) = crate::committed_air::door_whir_config((s, 1), params) else { return false };
    if stacked != s {
        return false;
    }
    let pcs = crate::committed_air::door_pcs(s, params);
    let shapes = vec![p3_sumcheck::table::TableShape::new(s, 1)];
    (0..COORDS).all(|i| {
        let proof = &proofs[i];
        if proof.initial_ood_answers.len() != pcs.config.commitment_ood_samples || !proof.hvzk_mask_commits.is_empty() {
            return false;
        }
        let mut chl = coord_transcript(i);
        chl.observe(roots[i].clone());
        let mut lv = LayoutVerifier::<Fa4, Ea4>::new(&shapes, PrefixProver::<Fa4, Ea4>::strategy());
        for &e in &proof.initial_ood_answers {
            lv.add_virtual_eval(e, &mut chl);
        }
        lv.add_claim_at(0, &[0], &[values[i]], &Point::new(rho.to_vec()), &mut chl);
        let alpha: Ea4 = chl.sample_algebra_element();
        let constraint = lv.constraint(alpha);
        let mut claimed = Ea4::ZERO;
        constraint.combine_evals(&mut claimed);
        WhirVerifier::new(&pcs.config, &pcs.mmcs, PrefixProver::<Fa4, Ea4>::variable_order()).verify(proof, &mut chl, &roots[i], constraint, claimed).is_ok()
    })
}

/// ⭐ THE RELATION THE CIRCUIT CHECKS AT EACH OF ITS `t` POSITIONS: the four coordinate rows (openings of `root*₀..₃` at one position)
/// are, value by value, the four base coordinates of `Σ_c βᶜ·row_c` over the children's rows at the same position (openings of each
/// child's initial tree). A row of another width, or no child, is refused.
#[must_use]
pub fn row_consistent(child_rows: &[&[Fa4]], coord_rows: [&[Fa4]; COORDS], beta: Ea4) -> bool {
    let Some(w) = child_rows.first().map(|r| r.len()) else { return false };
    if child_rows.iter().any(|r| r.len() != w) || coord_rows.iter().any(|r| r.len() != w) {
        return false;
    }
    (0..w).all(|j| {
        let mut want = Ea4::ZERO;
        let mut pow = Ea4::ONE;
        for r in child_rows {
            want += pow * Ea4::from(r[j]);
            pow *= beta;
        }
        let got = Ea4::from_basis_coefficients_slice(&[coord_rows[0][j], coord_rows[1][j], coord_rows[2][j], coord_rows[3][j]]);
        got == Some(want)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use p3_commit::BatchOpeningRef;
    use p3_matrix::{Dimensions, Matrix};
    use rand::rngs::SmallRng;
    use rand::{RngExt, SeedableRng};

    fn poly(seed: u64, n: usize) -> Vec<Fa4> {
        let mut rng = SmallRng::seed_from_u64(seed);
        (0..n).map(|_| rng.random()).collect()
    }

    /// ⭐ ROOT-1 §17 PIN — THE FOUR COORDINATE COMMITMENTS OF f* ARE, ROW BY ROW, THE CHILDREN'S CODEWORDS COMBINED, AND A LYING ROW IS
    /// REFUSED: three children committed as the PCS commits a one-column table, f*'s four coordinates committed through the SAME dft and
    /// hiding Mmcs16; at every probed position each child's opened row and each coordinate's opened row verify against their own roots and
    /// satisfy [`row_consistent`] (the encoding's linearity, the reason §17's shape works); LYING — one value of one coordinate row moved,
    /// the rows combined with another β, two children swapped, coordinates 0 and 1 swapped, or a row of the wrong width — each fails the
    /// relation; a moved opened row fails its root; children of different lengths do not combine.
    /// TWO-PARTY-REVIEWED: the prover side (combine, commit, open) against the verifier's own relation and Mmcs16 verify, which is what the
    /// circuit (touchpoint (2)) and the decider state; the cross-node claim is the block door's, once touchpoints (2)-(4) are built.
    #[test]
    fn root1_the_four_coordinate_commitments_are_the_children_combined_decided_at_rho_and_a_lie_is_refused() {
        let params = CarrierParams::LIVE;
        let s = 10usize;
        let n = 1usize << s;
        let pcs = crate::committed_air::door_pcs(s, params);
        let mut chl = crate::committed_air::door_challenger();
        let kids: Vec<Vec<Fa4>> = (0..3).map(|i| poly(100 + i, n)).collect();
        // the children, committed exactly as the coordinates will be (a one-column table is its own stacked polynomial)
        let kid_commits: Vec<CoordCommit> = kids
            .iter()
            .map(|k| {
                let w = PrefixProver::<Fa4, Ea4>::new_witness(vec![Table::new(vec![Poly::<Fa4>::new(k.clone())])], params.first_fold);
                assert_eq!(w.num_variables(), s, "a one-column table stacks to its own arity");
                let (layout, root, data) = PrefixProver::<Fa4, Ea4>::commit(&pcs.dft, &pcs.mmcs, &mut chl, w, params.first_fold, params.start_rate);
                CoordCommit { root, layout, data, chl: chl.clone() }
            })
            .collect();
        let beta = Ea4::from(Fa4::from_u32(7)) + Ea4::from_basis_coefficients_slice(&[Fa4::ZERO, Fa4::ONE, Fa4::ZERO, Fa4::ZERO]).expect("four coords");
        let refs: Vec<&[Fa4]> = kids.iter().map(Vec::as_slice).collect();
        let coords = combine(&refs, beta).expect("equal lengths combine");
        let star = commit(coords, &pcs, params).expect("the coordinates commit at the children's arity");
        let mats = pcs.mmcs.get_matrices(&kid_commits[0].data);
        let (h, w) = (mats[0].height(), mats[0].width());
        assert_eq!(w, 1 << params.first_fold, "a leaf is one fold's values");
        for c in &star {
            let m = pcs.mmcs.get_matrices(&c.data);
            assert_eq!((m[0].height(), m[0].width()), (h, w), "a coordinate tree has the children's shape");
        }
        let dims = [Dimensions { width: w, height: h }];
        let open_row = |c: &CoordCommit, i: usize| {
            let o = pcs.mmcs.open_batch(i, &c.data);
            assert!(pcs.mmcs.verify_batch(&c.root, &dims, i, BatchOpeningRef::new(&o.opened_values, &o.opening_proof)).is_ok(), "an opening verifies against its root");
            o
        };
        for i in [0usize, 1, 37, h / 2 + 3, h - 1] {
            let kid_rows: Vec<Vec<Fa4>> = kid_commits.iter().map(|c| open_row(c, i).opened_values[0].clone()).collect();
            let star_open: Vec<_> = star.iter().map(|c| open_row(c, i)).collect();
            let sr: Vec<Vec<Fa4>> = star_open.iter().map(|o| o.opened_values[0].clone()).collect();
            let kr: Vec<&[Fa4]> = kid_rows.iter().map(Vec::as_slice).collect();
            fn at(r: &[Vec<Fa4>]) -> [&[Fa4]; COORDS] {
                [&r[0], &r[1], &r[2], &r[3]]
            }
            assert!(row_consistent(&kr, at(&sr), beta), "row {i}: the coordinate rows are not the children combined");
            // LYING rows
            let mut lie = sr.clone();
            lie[2][5] += Fa4::ONE;
            assert!(!row_consistent(&kr, at(&lie), beta), "⛔ a coordinate row moved in one value passed");
            assert!(!row_consistent(&kr, at(&sr), beta + Ea4::ONE), "⛔ rows combined with another β passed");
            let swapped: Vec<&[Fa4]> = vec![kr[1], kr[0], kr[2]];
            assert!(!row_consistent(&swapped, at(&sr), beta), "⛔ a row with two children swapped passed");
            let cs = vec![sr[1].clone(), sr[0].clone(), sr[2].clone(), sr[3].clone()];
            assert!(!row_consistent(&kr, at(&cs), beta), "⛔ two coordinates swapped passed");
            assert!(!row_consistent(&kr, [&sr[0][..w - 1], &sr[1], &sr[2], &sr[3]], beta), "⛔ a row of the wrong width passed");
            // a lying opening of a coordinate root is refused by the commitment itself
            let mut bad = star_open[1].opened_values.clone();
            bad[0][0] += Fa4::ONE;
            assert!(pcs.mmcs.verify_batch(&star[1].root, &dims, i, BatchOpeningRef::new(&bad, &star_open[1].opening_proof)).is_err(), "⛔ a moved row opened root*₁");
        }
        // THE DECIDER (§17.3): each coordinate opened at ρ; the opened values are the coordinate combination of the children's own
        // evaluations at ρ in claim_batch's variable order (high bit first, `fold_one_var`) — the convention the claim batch hands up
        let mut rng = SmallRng::seed_from_u64(77);
        let rho: Vec<Ea4> = (0..s).map(|_| rng.random()).collect();
        let at_rho = |f: &[Fa4]| -> Ea4 {
            let mut t: Vec<Ea4> = f.iter().map(|&x| Ea4::from(x)).collect();
            for &r in &rho {
                t = crate::air_zerocheck::fold_one_var(&t, r);
            }
            t[0]
        };
        let stated: Vec<Ea4> = kids.iter().map(|k| at_rho(k)).collect();
        let want = coord_values(&stated, beta);
        let roots: [_; COORDS] = core::array::from_fn(|i| star[i].root.clone());
        let mut values = [Ea4::ZERO; COORDS];
        let mut proofs = Vec::with_capacity(COORDS);
        for (i, c) in star.into_iter().enumerate() {
            let (v, p) = open(c, &rho, &pcs).expect("a coordinate opens at ρ");
            values[i] = v;
            proofs.push(p);
        }
        assert_eq!(values, want, "the opened coordinate values are Σ coordᵢ(βᶜ)·f_c(ρ) in claim_batch's variable order");
        let combined: Ea4 = stated.iter().zip(core::iter::successors(Some(Ea4::ONE), |p| Some(*p * beta))).map(|(f, p)| *f * p).sum();
        let basis: Ea4 = (0..COORDS)
            .map(|i| {
                let mut e = [Fa4::ZERO; COORDS];
                e[i] = Fa4::ONE;
                Ea4::from_basis_coefficients_slice(&e).expect("a basis vector") * values[i]
            })
            .sum();
        assert_eq!(basis, combined, "Σᵢ eᵢ·vᵢ is the combined claim Σ βᶜ·f_c(ρ)");
        let proofs: [_; COORDS] = proofs.try_into().ok().expect("four");
        assert!(decide(&roots, &rho, &values, &proofs, params), "the honest accumulator is decided");
        // LYING accumulators, each refused by the decider
        let mut v2 = values;
        v2[1] += Ea4::ONE;
        assert!(!decide(&roots, &rho, &v2, &proofs, params), "⛔ a coordinate value off by one was decided");
        let mut r2 = rho.clone();
        r2[3] += Ea4::ONE;
        assert!(!decide(&roots, &r2, &values, &proofs, params), "⛔ another point was decided");
        let mut roots2 = roots.clone();
        roots2.swap(0, 2);
        assert!(!decide(&roots2, &rho, &values, &proofs, params), "⛔ two coordinate roots swapped were decided");
        let mut p2 = proofs.clone();
        p2.swap(1, 3);
        assert!(!decide(&roots, &rho, &values, &p2, params), "⛔ two coordinate proofs swapped were decided");
        assert!(!decide(&roots, &rho[..s - 1], &values, &proofs, params), "⛔ a point of the wrong arity was decided");
        // children of different lengths do not combine
        let (a, b) = (poly(1, n), poly(2, n / 2));
        assert!(combine(&[&a, &b], beta).is_none(), "⛔ children of two lengths combined");
        assert!(combine(&[], beta).is_none());
    }
}
