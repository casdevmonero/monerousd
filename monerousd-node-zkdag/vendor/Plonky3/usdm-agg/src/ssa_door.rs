// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0
//
// This file is an original work of the MoneroUSD Protocol, a post-quantum GHOSTDAG block-DAG
// zero-knowledge confidential-value protocol. It is NOT part of the Monero Project. Licensed under
// the Apache License, Version 2.0; see the LICENSE and NOTICE files at the repository root.

//! THE SSA DOOR (docs/LEVEL-AGGREGATE-SPEC-20261115.md §13): a proof that a laid SSA program ran — the committed
//! door's own commitment, transcript and WHIR opening (`committed_air::door_pcs`, `door_challenger`), with the memory bus
//! proven by GKR on challenges drawn AFTER the commitment, and the gate's zerocheck over the committed columns beside the
//! PREPROCESSED ones, whose values at both points the verifier checks against the program it rebuilt.
//!
//! TRANSCRIPT (prover and verifier, in this order): the statement (every public value) · the commitment · its
//! out-of-domain answers · ρ, β · the GKR proof over the bus's `NSLOT·T` leaves (leaf `slot·T + row`) · the 64 slot
//! columns at the leaf point's row part `x` (WHIR claims) · the preprocessed address and multiplicity columns at `x` ·
//! γ, z, the zerocheck · the committed row at `r` (WHIR claims) · the preprocessed row at `r` · α · the WHIR opening.
//!
//! §9.6 — (1) PoW: the block's, unchanged. (2) the proof: this door — the zerocheck (the gate), GKR (the bus) and WHIR
//! (the openings at `x` and `r`), the preprocessed values checked natively against the verifier's own program. (3) value:
//! none created — a read must see what was written or the bus does not balance. (4) replay: the statement is absorbed
//! first. (5) work: `O(T · NFIXED)` for the program's MLE twice, `O(L²)` GKR rounds, one WHIR opening. (6) parity with the
//! committed door: the same PCS, challenger, out-of-domain step and opening; the next-row class cannot arise (the gate is
//! row-local). (7) scale: a function of the program alone. (8) (a) a proof every node checks; a LYING PROVER — a read of a
//! value never written, a multiplicity off by one, a moved opening — is refused by the bus root, the GKR leaf check or the
//! opening (pins s1).

use p3_challenger::{CanObserve, FieldChallenger};
use p3_field::PrimeCharacteristicRing;
use p3_commit::Mmcs;
use p3_multilinear_util::point::Point;
use p3_multilinear_util::poly::Poly;
use p3_sumcheck::layout::{Layout, PrefixProver, Table, Verifier as LayoutVerifier};
use p3_whir::pcs::proof::WhirProof;
use p3_whir::pcs::verifier::WhirVerifier;
use serde::{Deserialize, Serialize};
use usdm_decider::air_zerocheck::{prove_air_zerocheck, verify_air_zerocheck, AirConstraint, AirZerocheckProof};
use usdm_decider::committed_air::{door_challenger, door_pcs, door_whir_config, CarrierParams};
use usdm_decider::hiding_decider::{Ea4, Fa4, Mmcs16};

use crate::gkr::{self, GkrProof};
use crate::ssa::{bus_leaves, slot_col, Program, SsaGate, BUS_SLOTS, F_ADDR, F_MULT, NCOMMIT, NFIXED, NSLOT};

/// The slot bits of a bus leaf index.
pub const SLOT_BITS: usize = BUS_SLOTS.trailing_zeros() as usize;

/// An SSA proof.
#[derive(Clone, Serialize, Deserialize)]
pub struct SsaBundle {
    pub nvars: usize,
    pub commitment: <Mmcs16 as Mmcs<Fa4>>::Commitment,
    pub gkr: GkrProof,
    /// The `NSLOT` slot columns at `x` (slot order).
    pub slot_at_x: Vec<Ea4>,
    /// The preprocessed address then multiplicity columns at `x` (`2·NSLOT`).
    pub fixed_at_x: Vec<Ea4>,
    /// The zerocheck; its opened row is the committed columns then the preprocessed ones, at `r`.
    pub zc: AirZerocheckProof,
    pub open: WhirProof<Fa4, Ea4, Mmcs16>,
}

/// The door's parameters: the committed door's LIVE carrier parameters (rate 1/4, Johnson bound, 100 bits).
pub const PARAMS: CarrierParams = CarrierParams::LIVE;

fn slot_cols() -> Vec<usize> {
    (0..NSLOT).map(slot_col).collect()
}

fn bus_fixed(fixed: &[Ea4]) -> Vec<Ea4> {
    fixed[F_ADDR..F_MULT + NSLOT].to_vec()
}

/// The leaf claims the bus's last GKR layer must equal, from the slot columns and the preprocessed columns at `x`.
fn leaf_claims(xs: &[Ea4], slot_at_x: &[Ea4], fixed_at_x: &[Ea4], rho: Ea4, beta: Ea4) -> (Ea4, Ea4) {
    let eq = gkr::eq_table(xs);
    let (mut p, mut q) = (Ea4::ZERO, Ea4::ZERO);
    for s in 0..NSLOT {
        let (addr, mult) = (fixed_at_x[s], fixed_at_x[NSLOT + s]);
        p += eq[s] * mult;
        q += eq[s] * (rho - addr - beta * slot_at_x[s]);
    }
    // the pad slots' constant 0 / 1
    q += eq[NSLOT..BUS_SLOTS].iter().copied().sum::<Ea4>();
    (p, q)
}

/// PROVE a laid program from its committed columns. `None` on any shape no door admits.
#[must_use]
pub fn prove(prog: &Program, committed: Vec<Vec<Fa4>>) -> Option<Vec<u8>> {
    prove_at(prog, committed, PARAMS)
}

/// ⭐ SOLSTICE V8-c (a) — [`prove`] under `params` (a tree node's kind names its own, `tree_ssa::kind_params`; every verifier of
/// it — this door's [`verify_at`] and the parent's in-circuit child, `ssa_inner::ChildShape::at` — derives the same from the kind,
/// so the parameters are a function of consensus data, never of the prover's choice).
#[must_use]
pub fn prove_at(prog: &Program, committed: Vec<Vec<Fa4>>, params: CarrierParams) -> Option<Vec<u8>> {
    let nvars = prog.nvars;
    let t = 1usize << nvars;
    // ⭐ PHONE-RAM: the prover's dense columns (a freshly laid program holds them; a cached one lays them here)
    let fixed = prog.fixed();
    if committed.len() != NCOMMIT || committed.iter().any(|c| c.len() != t) || fixed.len() != NFIXED {
        return None;
    }
    if usdm_decider::sim_double::armed() {
        return ssa_double_prove(prog, &committed, &fixed[..], params);
    }
    let (stacked, _) = door_whir_config((nvars, NCOMMIT), params)?;
    let pcs = door_pcs(stacked, params);
    let progress = std::env::var("MONEROUSD_PROVE_PROGRESS").is_ok();
    let t0 = std::time::Instant::now();
    let mut chl = door_challenger();
    for &(_, v, _) in &prog.public {
        chl.observe(v);
    }
    let table = Table::new(committed.iter().cloned().map(Poly::<Fa4>::new).collect());
    let witness = PrefixProver::<Fa4, Ea4>::new_witness(vec![table], params.first_fold);
    let (mut layout, commitment, merkle_data) = PrefixProver::<Fa4, Ea4>::commit(&pcs.dft, &pcs.mmcs, &mut chl, witness, params.first_fold, params.start_rate);
    let mut open = pcs.config.empty_proof();
    open.initial_ood_answers = (0..pcs.config.commitment_ood_samples).map(|_| layout.add_virtual_eval(&mut chl)).collect();
    let commit_ms = t0.elapsed().as_millis();
    let t1 = std::time::Instant::now();
    // the bus
    let rho: Ea4 = chl.sample_algebra_element();
    let beta: Ea4 = chl.sample_algebra_element();
    let (lp, lq) = bus_leaves(prog, &committed, rho, beta);
    let (gproof, claims) = gkr::prove(lp, lq, &mut chl)?;
    let x: Vec<Ea4> = claims.point[SLOT_BITS..].to_vec();
    let slot_at_x = layout.eval_at(0, &slot_cols(), &Point::new(x.clone()), &mut chl);
    let fixed_at_x = bus_fixed(&prog.fixed_at(&x));
    chl.observe_algebra_slice(&fixed_at_x);
    let gkr_ms = t1.elapsed().as_millis();
    let t2 = std::time::Instant::now();
    // the gate
    let gamma: Ea4 = chl.sample_algebra_element();
    let z: Vec<Ea4> = (0..nvars).map(|_| chl.sample_algebra_element()).collect();
    let mut all = committed;
    all.extend(fixed.iter().cloned());
    let mut zc = prove_air_zerocheck(&all, &SsaGate { gamma }, &z, &mut chl);
    zc.shifted_opened = Vec::new();
    let committed_idx: Vec<usize> = (0..NCOMMIT).collect();
    let _ = layout.eval_at(0, &committed_idx, &Point::new(zc.r.clone()), &mut chl);
    chl.observe_algebra_slice(&zc.opened[NCOMMIT..]);
    let zc_ms = t2.elapsed().as_millis();
    let t3 = std::time::Instant::now();
    pcs.prove(&mut open, &mut chl, layout, merkle_data);
    if progress {
        // DIGITAL-CASH-PRIVACY-REVIEWED: a shape and durations; no value, witness or key.
        eprintln!("[ssa-phase] 2^{nvars} rows x {NCOMMIT} cols: commit {commit_ms} ms, bus GKR {gkr_ms} ms, zerocheck {zc_ms} ms, opening {} ms", t3.elapsed().as_millis());
    }
    postcard::to_allocvec(&SsaBundle { nvars, commitment, gkr: gproof, slot_at_x, fixed_at_x, zc, open }).ok()
}

/// ⭐⭐ SSA-DOUBLE (lane speed5-tests, 2026-12-11; user: "The point of the netsim is so we dont have to do real work on our device …
/// lets take it all the way and make it limitless"): every proof of the aggregation layer (spans, merges, wraps, carriers) is made
/// at THIS door, so its double here stands in for all of them on a simulator thread (`usdm_decider::sim_double::armed`).
/// The double decides exactly the two claims the real proof makes, natively, then marks the statement:
/// - THE GATE: `SsaGate` reads zero on EVERY row of the committed plus preprocessed columns (`air_rows_hold`, the AIR double's
///   check) under a γ drawn from every cell (the real γ is drawn after the commitment, so a row that holds only for one γ fails);
/// - THE BUS: `Σ leaves p/q + public_sum = 0` (with `q ≠ 0`), the fraction sum the GKR proves, at ρ, β drawn from every cell.
/// `None` if either fails — the real prover would make a proof every verifier refuses. The mark binds the door, the parameters,
/// the height, the public values and the program's preprocessed columns and public bus sum at a point drawn from those: the
/// verifier recomputes it from ITS OWN `ProgramView`, so a mark made for another program, other public values or other
/// parameters never verifies. Unarmed, a mark meets the real verifier and is refused. AI RESISTANT: (b) a test instrument; no
/// soundness is claimed from it. Cost: the native check is O(rows × columns) field work, no commitment, no WHIR.
const SSA_MARK_TAG: &[u8] = b"SIMDBL-SSA"; // never `MUSD…`: a chain object's magic

fn ssa_double_draw(seed: &[u8], n: usize) -> Vec<Ea4> {
    let mut xof = blake3::Hasher::new_derive_key("MUSD sim double v1: an SSA door's draws").update(seed).finalize_xof();
    let mut f = || {
        let mut b = [0u8; 8];
        xof.fill(&mut b);
        Fa4::from_u64(u64::from_le_bytes(b))
    };
    (0..n).map(|_| Ea4::from(f()) + Ea4::from(f()) * Ea4::from(f() + Fa4::ONE)).collect()
}

fn ssa_cells_seed(cols: &[Vec<Fa4>]) -> [u8; 32] {
    use p3_field::PrimeField64;
    let mut h = blake3::Hasher::new_derive_key("MUSD sim double v1: an SSA door's cells");
    for c in cols {
        for x in c {
            h.update(&x.as_canonical_u64().to_le_bytes());
        }
    }
    *h.finalize().as_bytes()
}

fn ssa_double_prove(prog: &Program, committed: &[Vec<Fa4>], fixed: &[Vec<Fa4>], params: CarrierParams) -> Option<Vec<u8>> {
    let mut all: Vec<Vec<Fa4>> = committed.to_vec();
    all.extend(fixed.iter().cloned());
    let seed = ssa_cells_seed(&all);
    let d = ssa_double_draw(&seed, 3);
    if !usdm_decider::committed_air::air_rows_hold(&all, &SsaGate { gamma: d[0] }) {
        return None;
    }
    let (rho, beta) = (d[1], d[2]);
    let (lp, lq) = bus_leaves(prog, committed, rho, beta);
    // Σ p/q as one fraction (a/b + c/d = (ad + cb)/bd): no inversion; a zero denominator is a refusal, as the real verifier's
    let (mut num, mut den) = (Ea4::ZERO, Ea4::ONE);
    for (p, q) in lp.into_iter().zip(lq) {
        if q == Ea4::ZERO {
            return None;
        }
        num = num * q + p * den;
        den *= q;
    }
    let public = prog.public_sum(rho, beta)?;
    if den == Ea4::ZERO || num + public * den != Ea4::ZERO {
        return None;
    }
    ssa_double_mark(prog, params)
}

fn ssa_double_mark(prog: &dyn ProgramView, params: CarrierParams) -> Option<Vec<u8>> {
    use p3_field::{BasedVectorSpace, PrimeField64};
    let nvars = prog.nvars();
    let mut h = blake3::Hasher::new_derive_key("MUSD sim double v1: the statement of one SSA proof");
    h.update(format!("{params:?}").as_bytes());
    h.update(&(nvars as u64).to_le_bytes());
    let public = prog.public_values();
    h.update(&(public.len() as u64).to_le_bytes());
    for v in &public {
        h.update(&v.as_canonical_u64().to_le_bytes());
    }
    let at = ssa_double_draw(h.clone().finalize().as_bytes(), nvars + 2);
    let mut put = |v: Ea4| {
        for l in <Ea4 as BasedVectorSpace<Fa4>>::as_basis_coefficients_slice(&v) {
            h.update(&l.as_canonical_u64().to_le_bytes());
        }
    };
    for v in prog.fixed_at(&at[..nvars]) {
        put(v);
    }
    put(prog.public_sum(at[nvars], at[nvars + 1])?);
    let mut m = SSA_MARK_TAG.to_vec();
    m.extend_from_slice(h.finalize().as_bytes());
    Some(m)
}

/// What a verifier holds of the program: the native evaluation of its preprocessed columns and its public part.
pub trait ProgramView {
    fn nvars(&self) -> usize;
    fn fixed_at(&self, x: &[Ea4]) -> Vec<Ea4>;
    fn public_sum(&self, rho: Ea4, beta: Ea4) -> Option<Ea4>;
    fn public_values(&self) -> Vec<Fa4>;
}

impl ProgramView for Program {
    fn nvars(&self) -> usize {
        self.nvars
    }
    fn fixed_at(&self, x: &[Ea4]) -> Vec<Ea4> {
        Program::fixed_at(self, x)
    }
    fn public_sum(&self, rho: Ea4, beta: Ea4) -> Option<Ea4> {
        Program::public_sum(self, rho, beta)
    }
    fn public_values(&self) -> Vec<Fa4> {
        self.public.iter().map(|p| p.1).collect()
    }
}

/// VERIFY an SSA proof against the program the verifier rebuilt. Fail-closed; never panics on remote bytes.
#[must_use]
pub fn verify(bytes: &[u8], prog: &dyn ProgramView) -> bool {
    verify_at(bytes, prog, PARAMS)
}

/// ⭐ SOLSTICE V8-c (a) — [`verify`] under `params` (see [`prove_at`]).
#[must_use]
pub fn verify_at(bytes: &[u8], prog: &dyn ProgramView, params: CarrierParams) -> bool {
    if usdm_decider::sim_double::armed() && bytes.starts_with(SSA_MARK_TAG) {
        // ⭐ SSA-DOUBLE: a mark verifies only for the statement this verifier computes from its own view of the program
        return ssa_double_mark(prog, params).is_some_and(|m| m.as_slice() == bytes);
    }
    let Ok(b) = postcard::from_bytes::<SsaBundle>(bytes) else { return false };
    let nvars = prog.nvars();
    let gate = SsaGate { gamma: Ea4::ZERO };
    let per = gate.degree(nvars) + 2;
    if b.nvars != nvars
        || b.slot_at_x.len() != NSLOT
        || b.fixed_at_x.len() != 2 * NSLOT
        || b.zc.opened.len() != NCOMMIT + NFIXED
        || b.zc.r.len() != nvars
        || b.zc.round_evals.len() != nvars
        || b.zc.round_evals.iter().any(|h| h.len() != per)
        || !b.zc.shifted_opened.is_empty()
        || b.gkr.layers.len() != SLOT_BITS + nvars
    {
        return false;
    }
    let Some((stacked, _)) = door_whir_config((nvars, NCOMMIT), params) else { return false };
    let pcs = door_pcs(stacked, params);
    let mut chl = door_challenger();
    for v in prog.public_values() {
        chl.observe(v);
    }
    chl.observe(b.commitment.clone());
    if !b.open.hvzk_mask_commits.is_empty() || b.open.initial_ood_answers.len() != pcs.config.commitment_ood_samples {
        return false;
    }
    let shapes = vec![p3_sumcheck::table::TableShape::new(nvars, NCOMMIT)];
    let mut lv = LayoutVerifier::<Fa4, Ea4>::new(&shapes, PrefixProver::<Fa4, Ea4>::strategy());
    for &e in &b.open.initial_ood_answers {
        lv.add_virtual_eval(e, &mut chl);
    }
    // the bus
    let rho: Ea4 = chl.sample_algebra_element();
    let beta: Ea4 = chl.sample_algebra_element();
    let Some(claims) = gkr::verify(&b.gkr, SLOT_BITS + nvars, &mut chl) else { return false };
    let Some(public) = prog.public_sum(rho, beta) else { return false };
    let [p0, q0] = claims.root;
    if q0 == Ea4::ZERO || p0 + public * q0 != Ea4::ZERO {
        return false; // the bus does not balance: a read saw a value nobody wrote
    }
    let (xs, x) = claims.point.split_at(SLOT_BITS);
    lv.add_claim_at(0, &slot_cols(), &b.slot_at_x, &Point::new(x.to_vec()), &mut chl);
    chl.observe_algebra_slice(&b.fixed_at_x);
    if b.fixed_at_x != bus_fixed(&prog.fixed_at(x)) {
        return false; // the addresses or multiplicities are not the program's
    }
    let (lp, lq) = leaf_claims(xs, &b.slot_at_x, &b.fixed_at_x, rho, beta);
    if lp != claims.p || lq != claims.q {
        return false;
    }
    // the gate
    let gamma: Ea4 = chl.sample_algebra_element();
    let z: Vec<Ea4> = (0..nvars).map(|_| chl.sample_algebra_element()).collect();
    if !verify_air_zerocheck(&b.zc, &SsaGate { gamma }, &z, &mut chl) {
        return false;
    }
    let committed_idx: Vec<usize> = (0..NCOMMIT).collect();
    lv.add_claim_at(0, &committed_idx, &b.zc.opened[..NCOMMIT], &Point::new(b.zc.r.clone()), &mut chl);
    chl.observe_algebra_slice(&b.zc.opened[NCOMMIT..]);
    if b.zc.opened[NCOMMIT..] != prog.fixed_at(&b.zc.r)[..] {
        return false; // the preprocessed row at r is not the program's
    }
    let alpha: Ea4 = chl.sample_algebra_element();
    let constraint = lv.constraint(alpha);
    let mut claimed = Ea4::ZERO;
    constraint.combine_evals(&mut claimed);
    WhirVerifier::new(&pcs.config, &pcs.mmcs, PrefixProver::<Fa4, Ea4>::variable_order()).verify(&b.open, &mut chl, &b.commitment, constraint, claimed).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssa::{execute, lay, Builder, Chal, Ext};
    use p3_field::PrimeCharacteristicRing;
    use p3_field::Field;

    /// A small program that uses every row kind: a transcript (observes, samples, an extension challenge, a grind
    /// check, a draw), extension arithmetic, a leaf sponge and a Merkle walk to a root it checks, loads.
    fn sample_program() -> Builder {
        let mut b = Builder::new();
        let stmt = b.public_vals(&[Fa4::from_u64(7), Fa4::from_u64(11)]);
        let mut ch = Chal::new();
        ch.observe_all(&mut b, &stmt);
        let vals: Vec<Fa4> = (0..12u64).map(|i| Fa4::from_u64(i * 31 + 5)).collect();
        let loaded = b.load(&vals);
        ch.observe_all(&mut b, &loaded);
        let c = ch.sample_ext(&mut b);
        let x = b.load_ext(Ea4::from(Fa4::from_u64(3)));
        let y = b.mul_add(c, x, Ext::ONE);
        let y2 = b.mul(y, y);
        ch.observe_ext(&mut b, y2);
        // a leaf of 8 lanes and a walk of 3 levels to a root the program computes, then checks
        let leaf = b.load(&(0..8u64).map(|i| Fa4::from_u64(100 + i)).collect::<Vec<_>>());
        let mut inp = [crate::ssa::ZERO; 16];
        inp[..8].copy_from_slice(&leaf);
        let d0 = b.perm(inp);
        let sibs: Vec<Vec<u32>> = (0..3u64).map(|k| b.load(&(0..8u64).map(|i| Fa4::from_u64(1000 * (k + 1) + i)).collect::<Vec<_>>())).collect();
        let idx = b.load(&[Fa4::from_u64(5)])[0];
        let mut cur: [u32; 8] = d0[..8].try_into().expect("8");
        let mut ix = idx;
        let mut var = crate::ssa::ONE;
        let mut digests = Vec::new();
        let g0 = Fa4::from_u64(7);
        let mut gk = g0;
        for s in &sibs {
            let sib: [u32; 8] = s[..].try_into().expect("8");
            let (n, i2, v2) = b.comp(cur, sib, ix, var, gk, None);
            digests.push(n);
            cur = n;
            ix = i2;
            var = v2;
            gk = gk * gk;
        }
        assert_eq!(b.val(var), g0.exp_u64(5), "the walk carries g^index");
        let _ = b.halve(ix, true);
        // the walk again, its last level CHECKED against the root the first walk reached
        let mut cur2: [u32; 8] = d0[..8].try_into().expect("8");
        let mut ix2 = idx;
        let mut gk = g0;
        for (k, s) in sibs.iter().enumerate() {
            let sib: [u32; 8] = s[..].try_into().expect("8");
            let root = (k == 2).then_some(digests[2]);
            let (n, i2, _) = b.comp(cur2, sib, ix2, crate::ssa::ONE, gk, root);
            cur2 = n;
            ix2 = i2;
            gk = gk * gk;
        }
        let w = b.load(&[Fa4::ZERO])[0];
        ch.check_witness(&mut b, w, 0);
        let sum = ch.draw_index_sum(&mut b, 6);
        let _ = b.bits(sum, 0, 3);
        b
    }

    /// ⭐ THE SSA DOOR'S PIN — a program using every row kind lays, runs, proves and verifies against the program the
    /// verifier rebuilt from the statement alone (no values); the lies, each refused: a value read that nobody wrote, a
    /// proof checked against another program (one multiplicity off), a moved opening, a moved GKR round, a moved
    /// statement value.
    /// ⭐ SOLSTICE V8-c (a) — a node's parameters are its kind's, never the prover's: a proof made under the door's `PARAMS`
    /// verifies there and is REFUSED when checked under another start rate (and a proof made at that rate verifies only there).
    /// ⭐ SSA-DOUBLE CONTRACT — the double decides exactly what the real door decides, and its mark binds the statement:
    /// (1) on the honest trace and on every tampered trace below, the double proves iff the real proof (made and checked on this
    /// unarmed thread) verifies; (2) a mark verifies only for its own program view, public values and parameters; (3) unarmed,
    /// the real verifier refuses a mark. Contract for `ssa_double_prove` / `ssa_double_mark`.
    /// TWO-PARTY-REVIEWED: both sides of each verdict are the real door's own `prove_at`/`verify_at`, unarmed.
    #[cfg(feature = "sim-double")]
    #[test]
    fn ssa_double_proves_iff_the_real_door_does_and_its_mark_binds_the_statement() {
        let b = sample_program();
        let (rows, prog) = lay(&b).expect("lays");
        let cols = execute(&b, &rows, &prog).expect("runs");
        let t = cols[0].len();
        let armed = |f: &dyn Fn() -> Option<Vec<u8>>| {
            usdm_decider::sim_double::arm(true);
            let r = f();
            usdm_decider::sim_double::arm(false);
            r
        };
        let mut cases = vec![cols.clone()];
        for (c, r) in [(0usize, 0usize), (1, t / 3), (slot_col(0), 1), (slot_col(1), t / 2), (NCOMMIT - 1, t - 1)] {
            let mut bad = cols.clone();
            bad[c][r] += Fa4::ONE;
            cases.push(bad);
        }
        for (i, case) in cases.iter().enumerate() {
            let real = prove_at(&prog, case.clone(), PARAMS).is_some_and(|p| verify(&p, &prog));
            let double = armed(&|| prove_at(&prog, case.clone(), PARAMS)).is_some();
            assert_eq!(double, real, "⛔⛔⛔ case {i}: the double proved {double}, the real door {real}");
        }
        let mark = armed(&|| prove_at(&prog, cols.clone(), PARAMS)).expect("CALIBRATION: the honest trace marks");
        usdm_decider::sim_double::arm(true);
        assert!(verify(&mark, &prog), "CALIBRATION: the mark verifies for its own statement");
        let other = CarrierParams { start_rate: PARAMS.start_rate + 1, ..PARAMS };
        assert!(!verify_at(&mark, &prog, other), "⛔⛔⛔ a mark verified under other parameters");
        let mut moved = prog.clone();
        moved.public[0].1 += Fa4::ONE;
        assert!(!verify(&mark, &moved), "⛔⛔⛔ a mark verified for other public values");
        let mut flipped = mark.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 1;
        assert!(!verify(&flipped, &prog), "⛔⛔⛔ a flipped mark verified");
        usdm_decider::sim_double::arm(false);
        assert!(!verify(&mark, &prog), "⛔⛔⛔ unarmed, the real verifier accepted a mark");
    }

    #[test]
    fn v8c_a_proof_checked_under_other_params_is_refused() {
        let b = sample_program();
        let (rows, prog) = lay(&b).expect("lays");
        let cols = execute(&b, &rows, &prog).expect("runs");
        let other = CarrierParams { start_rate: PARAMS.start_rate + 1, ..PARAMS };
        let at_live = prove(&prog, cols.clone()).expect("proves at PARAMS");
        assert!(verify(&at_live, &prog), "CALIBRATION: the proof verifies under the parameters it was made under");
        assert!(!verify_at(&at_live, &prog, other), "⛔⛔⛔ a proof made at PARAMS verified under another start rate");
        let at_other = prove_at(&prog, cols, other).expect("proves at the other rate");
        assert!(verify_at(&at_other, &prog, other), "CALIBRATION: the other rate's proof verifies under its own parameters");
        assert!(!verify(&at_other, &prog), "⛔⛔⛔ a proof made at another start rate verified under PARAMS");
    }

    /// ⭐ PHONE-RAM PIN — a program's laid ROWS are its preprocessed table: they lay its dense columns exactly, `fixed_at` from
    /// them is the dense columns' own evaluation at random points, they hold fewer bytes, and a cached (rows-only) program
    /// verifies the proof its laid twin made.
    /// TWO-PARTY-REVIEWED: two sides — the prover with the freshly laid (dense) program, and a verifier holding only the cached
    /// rows, which must accept its proof and agree on every evaluation.
    #[test]
    fn phone_ram_a_programs_rows_are_its_table_and_a_cached_program_verifies() {
        let b = sample_program();
        let (rows, prog) = lay(&b).expect("lays");
        let dense = prog.fixed().into_owned();
        assert_eq!(prog.table.dense(prog.nvars).expect("in memory"), dense, "⛔ the rows do not lay the dense columns");
        let dense_eval = |x: &[Ea4]| -> Vec<Ea4> {
            let eq = crate::gkr::eq_table(x);
            dense.iter().map(|col| col.iter().zip(&eq).map(|(v, e)| *e * *v).sum()).collect()
        };
        let mut s = 0x5EED_u64;
        for _ in 0..4 {
            let x: Vec<Ea4> = (0..prog.nvars)
                .map(|_| {
                    s = s.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                    Ea4::from(Fa4::from_u64(s % 2_000_000_000)) + Ea4::GENERATOR * Ea4::from(Fa4::from_u64((s >> 20) % 1_000_003))
                })
                .collect();
            assert_eq!(prog.fixed_at(&x), dense_eval(&x), "⛔ fixed_at from the rows differs from the dense evaluation");
        }
        let cached = prog.without_dense();
        assert!(cached.dense.is_none() && cached.held_bytes() < dense.iter().map(Vec::len).sum::<usize>() * 4, "⛔ the rows are not smaller than the dense table");
        let cols = execute(&b, &rows, &prog).expect("runs");
        let bytes = prove(&prog, cols).expect("proves");
        assert!(verify(&bytes, &cached), "⛔ a rows-only program refused its laid twin's honest proof");
        // ⭐ PHONE-RAM SPILL: the slots in a file give the same table, the same evaluations, the same verdict; a file whose
        // words moved is detected and checks nothing (it refuses, never admits).
        // LOCAL-STORAGE-REQUIRED: this pin exercises `FixedRows::spilled_to` (the program-table cache file, declared there) and
        // tampers with its file to prove a moved word refuses; the file is a temp-dir copy removed at the end.
        // bound: one sample program's slots x 12 B in the OS temp dir for the pin's duration, removed before it returns.
        // O1-INFINITY-REVIEWED: the file is a program table (a function of the program's shape, a protocol constant), never chain
        // state; nothing is reconstructed from it, and its size depends on no height, block or note count.
        let dir = std::env::temp_dir().join(format!("usdm-spill-pin-{}", std::process::id()));
        let spilled_table = prog.table.spilled_to(&dir).expect("the spill writes and reads back");
        assert!(spilled_table.slots.is_empty() && spilled_table.spill.is_some(), "⛔ the spill left its slots in memory");
        let mut spilled = prog.without_dense();
        spilled.table = std::sync::Arc::new(spilled_table);
        assert_eq!(spilled.table.dense(prog.nvars).expect("reads back"), dense, "⛔ the spilled rows do not lay the dense columns");
        let x: Vec<Ea4> = (0..prog.nvars).map(|i| Ea4::from(Fa4::from_u64(17 + i as u64)) + Ea4::GENERATOR).collect();
        assert_eq!(spilled.fixed_at(&x), dense_eval(&x), "⛔ fixed_at from a spilled table differs");
        assert!(!spilled.spill_broken() && verify(&bytes, &spilled), "⛔ a spilled program refused its laid twin's honest proof");
        let path = spilled.table.spill.as_ref().expect("spilled").path.clone();
        let mut raw = std::fs::read(&path).expect("the spill file");
        raw[4] ^= 1; // one address bit of the first slot
        std::fs::write(&path, &raw).expect("rewritten");
        assert!(spilled.spill_broken(), "⛔ a spill file whose words moved reads as intact");
        assert_ne!(spilled.fixed_at(&x), dense_eval(&x), "CALIBRATION: the moved word moves the evaluation");
        assert!(!verify(&bytes, &spilled), "⛔ a moved spill word still verified the proof (it must refuse, never admit)");
        std::fs::remove_file(&path).expect("removed");
        assert!(spilled.fixed_at(&x).is_empty(), "⛔ an unreadable spill evaluated to a table");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn s1_an_ssa_program_proves_and_every_lie_is_refused() {
        let b = sample_program();
        let (rows, prog) = lay(&b).expect("lays");
        let cols = execute(&b, &rows, &prog).expect("runs");
        // the gate holds on every row (native, before any proof)
        let g = SsaGate { gamma: Ea4::ZERO };
        let oob = usdm_decider::air_zerocheck::OobLatch::new();
        for r in 0..(1usize << prog.nvars) {
            let vals: Vec<Ea4> = cols.iter().map(|c| Ea4::from(c[r])).chain(prog.fixed().iter().map(|c| Ea4::from(c[r]))).collect();
            let row = usdm_decider::air_zerocheck::Row::new(&vals, &oob);
            let rs = g.residuals(&row, &|_, _| Ea4::ZERO, &[]);
            if let Some(k) = rs.iter().position(|v| *v != Ea4::ZERO) {
                panic!("⛔ row {r}: residual {k} is not zero");
            }
        }
        // the bus balances natively
        let (rho, beta) = (Ea4::from(Fa4::from_u64(123_457)), Ea4::from(Fa4::from_u64(98_765)));
        let (lp, lq) = bus_leaves(&prog, &cols, rho, beta);
        let s: Ea4 = lp.iter().zip(&lq).map(|(p, q)| *p * p3_field::Field::inverse(q)).sum::<Ea4>() + prog.public_sum(rho, beta).expect("nonzero");
        assert_eq!(s, Ea4::ZERO, "⛔ the honest program's bus does not balance");
        let t0 = std::time::Instant::now();
        let bytes = prove(&prog, cols.clone()).expect("proves");
        let prove_ms = t0.elapsed().as_millis();
        // the verifier's program, from the statement alone (no proof values)
        let vb = {
            let mut b2 = sample_program();
            for v in b2.vals.iter_mut().skip(2) {
                *v = Fa4::ZERO;
            }
            b2
        };
        let (_, vprog) = lay(&vb).expect("lays");
        assert_eq!(vprog.table, prog.table, "⛔ the program depends on the proof's values");
        let t1 = std::time::Instant::now();
        assert!(verify(&bytes, &prog), "⛔ the honest SSA proof is refused");
        println!("[agg-s1] {} rows (T = 2^{}), {} public, proof {} B, prove {prove_ms} ms, verify {} ms", prog.rows, prog.nvars, prog.public.len(), bytes.len(), t1.elapsed().as_millis());
        // LIE 1: a value read that nobody wrote — one load-written lane moved in the prover's columns (no law reads a
        // load row, so only the bus can refuse it)
        {
            // a loaded lane's own write slot (the packer lays a load only where no active law reads the column)
            let t = 1usize << prog.nvars;
            let loads: std::collections::HashSet<u32> = b.ops.iter().filter_map(|o| if let crate::ssa::Op::Load { lanes } = o { Some(lanes.clone()) } else { None }).flatten().collect();
            let (r, sl) = (0..t)
                .flat_map(|r| (0..NSLOT).map(move |sl| (r, sl)))
                .find(|&(r, sl)| {
                    let m = prog.fixed()[F_MULT + sl][r];
                    m != Fa4::ZERO && m != Fa4::NEG_ONE && loads.contains(&(p3_field::PrimeField32::as_canonical_u32(&prog.fixed()[F_ADDR + sl][r])))
                })
                .expect("CALIBRATION: the program has a load that is read");
            let mut lcols = cols.clone();
            lcols[slot_col(sl)][r] += Fa4::ONE;
            let lbytes = prove(&prog, lcols).expect("a lying prover still produces bytes");
            assert!(!verify(&lbytes, &prog), "⛔ LIE 1: a read of a value nobody wrote verified");
        }
        // LIE 2: another program (one multiplicity off) — the verifier's own program refuses the proof
        // (⭐ PHONE-RAM: the verifier reads the program's ROWS, so the lie is made in the rows — the one source of truth)
        let mut other = prog.without_dense();
        let mut table = (*other.table).clone();
        let k = table.slots.iter().position(|s| usize::from(s.tt) == 20 && s.mult != Fa4::ZERO && s.mult != Fa4::NEG_ONE).expect("CALIBRATION: slot 20 is read somewhere");
        table.slots[k].mult += Fa4::ONE;
        other.table = std::sync::Arc::new(table);
        assert_ne!(other.fixed_at(&vec![Ea4::from(Fa4::from_u64(7)); prog.nvars]), prog.fixed_at(&vec![Ea4::from(Fa4::from_u64(7)); prog.nvars]), "CALIBRATION: the moved multiplicity moves the program's evaluation");
        assert!(!verify(&bytes, &other), "⛔ LIE 2: a proof verified against a program with a multiplicity moved");
        // LIE 3: a moved opening
        let mut bb: SsaBundle = postcard::from_bytes(&bytes).expect("decodes");
        bb.zc.opened[3] += Ea4::ONE;
        assert!(!verify(&postcard::to_allocvec(&bb).expect("encodes"), &prog), "⛔ LIE 3: a moved opening verified");
        // LIE 4: a moved GKR round value
        let mut bb: SsaBundle = postcard::from_bytes(&bytes).expect("decodes");
        let k = bb.gkr.layers.len() - 1;
        bb.gkr.layers[k].rounds[0][0] += Ea4::ONE;
        assert!(!verify(&postcard::to_allocvec(&bb).expect("encodes"), &prog), "⛔ LIE 4: a moved GKR round verified");
        // LIE 5: a moved slot opening at x
        let mut bb: SsaBundle = postcard::from_bytes(&bytes).expect("decodes");
        bb.slot_at_x[40] += Ea4::ONE;
        assert!(!verify(&postcard::to_allocvec(&bb).expect("encodes"), &prog), "⛔ LIE 5: a moved slot opening verified");
        // LIE 6: another statement
        let mut st = prog.clone();
        st.public[2].1 += Fa4::ONE;
        assert!(!verify(&bytes, &st), "⛔ LIE 6: the proof verified for another statement");
    }
}
