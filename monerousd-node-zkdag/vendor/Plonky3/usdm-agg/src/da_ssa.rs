// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0
//
// This file is an original work of the MoneroUSD Protocol. It is NOT part of the Monero Project. Licensed under the Apache
// License, Version 2.0; see the LICENSE and NOTICE files at the repository root.
//! ⭐ PERFECT-CHAIN B6 (b) — A BLOCK'S DATA-AVAILABILITY BUNDLE VERIFIED ON THE SSA ROW (docs/PERFECT-CHAIN-B6-DA-WHIR-DEEP-
//! AUDIT-20261123.md, layer 4): the same light round `usdm_decider::da_whir::verify` checks natively (the committed door's
//! transcript under the DA domain word, one table of `(nvars, 1)`, one claim at the transcript's point, the WHIR opening),
//! laid by `ledger_ssa::LightRoundSsa` and `verify_whir_ssa::WhirOnSsa`, so a block's recursive root can carry it and no node
//! downloads the bundle.
//! §9.6: a verifier program for an existing door's object, not a new door: (1)-(6) are `da_whir::verify`'s; (7) scale: rows
//! ∝ the WHIR schedule of one 2^nvars column, a constant for the record's fixed width; (8) (a) — every check an assertion.

use crate::ssa::{Builder, Chal, Ext};
use p3_field::PrimeCharacteristicRing;
use usdm_decider::hiding_decider::Fa4;

/// Emit the bundle's verify: `bundle = None` builds the statement-only program every verifier lays.
/// Returns the commitment root's eight word addresses (⭐ SC8 R6b: the caller binds them to the root its statement names).
pub fn emit_da_bundle_door(b: &mut Builder, nvars: usize, bundle: Option<&usdm_decider::da_whir::DaBundle>) -> Result<[crate::ssa::Addr; crate::ssa::RATE], String> {
    if bundle.is_some_and(|x| x.nvars != nvars) {
        return Err("the bundle's width is not the record's".into());
    }
    let mut ch = Chal::new();
    let d = b.konst(Fa4::from_u32(usdm_decider::da_whir::DA_DOMAIN));
    ch.observe(b, d);
    let mut lr = crate::ledger_ssa::LightRoundSsa::begin(b, &mut ch, &[(nvars, 1)], bundle.map(|x| &x.round))?;
    // B6 piece 1 (layer 8): the fronts digest is observed before every point, as `da_whir::verified` observes it
    let dw = usdm_decider::da_whir::digest_words(&bundle.map_or([0u8; 32], |x| x.fronts_digest));
    let dw = b.load(&dw);
    ch.observe_all(b, &dw);
    let r: Vec<Ext> = (0..nvars).map(|_| ch.sample_ext(b)).collect();
    let v = b.load_ext(bundle.map_or(usdm_decider::hiding_decider::Ea4::ZERO, |x| x.value));
    lr.add_claim_at(b, &mut ch, 0, &[0], &[v], &r)?;
    if nvars < usdm_decider::da_whir::FRONTS_VARS {
        return Err("the record is narrower than its fronts prefix".into());
    }
    let mut rf: Vec<Ext> = (0..nvars - usdm_decider::da_whir::FRONTS_VARS).map(|_| b.konst_ext(usdm_decider::hiding_decider::Ea4::ZERO)).collect();
    rf.extend((0..usdm_decider::da_whir::FRONTS_VARS).map(|_| ch.sample_ext(b)));
    let fv = b.load_ext(bundle.map_or(usdm_decider::hiding_decider::Ea4::ZERO, |x| x.fronts_value));
    lr.add_claim_at(b, &mut ch, 0, &[0], &[fv], &rf)?;
    let root = lr.root_addrs();
    lr.finish(b, &mut ch, &mut crate::verify_whir_ssa::WhirOnSsa)?;
    Ok(root)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ⭐ B6 (b) MEASURE — a production record payload's bundle (256 × 1,153 B) verified on the SSA row: every assertion holds
    /// on the honest bundle, the statement-only program lays the same rows, a moved value is refused, and the cost (ops,
    /// rows, T) is printed — the number the decision between carrying the bundle and verifying it in the root waits on.
    #[test]
    fn b6_a_record_bundle_verifies_on_the_ssa_row() {
        let payload: Vec<u8> = (0..256 * 1153).map(|i: usize| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
        let t0 = std::time::Instant::now();
        let bytes = usdm_decider::da_whir::prove(&payload, &[]).expect("the bundle proves");
        let prove_ms = t0.elapsed().as_millis();
        let (nvars, _) = usdm_decider::da_whir::encode(&payload);
        assert!(usdm_decider::da_whir::verify(&bytes, nvars, &[]), "CALIBRATION: the native door accepts the bundle");
        let bundle: usdm_decider::da_whir::DaBundle = postcard::from_bytes(&bytes).expect("decodes");
        let t1 = std::time::Instant::now();
        let mut b = Builder::new();
        emit_da_bundle_door(&mut b, nvars, Some(&bundle)).expect("the program builds");
        if let Some(m) = &b.mismatch {
            panic!("⛔ an assertion of the SSA DA door fails on an honest bundle: {m}");
        }
        let mut vb = Builder::new();
        emit_da_bundle_door(&mut vb, nvars, None).expect("the statement-only program builds");
        let (_, prog) = crate::ssa::lay(&b).expect("lays");
        let (_, vprog) = crate::ssa::lay(&vb).expect("lays");
        println!(
            "[b6-ssa] THE DA BUNDLE on the SSA row: bundle {} B proved in {prove_ms} ms; door {} rows (T = 2^{}), built in {} ms",
            bytes.len(),
            prog.rows,
            prog.nvars,
            t1.elapsed().as_millis()
        );
        assert_eq!((prog.rows, prog.nvars), (vprog.rows, vprog.nvars), "⛔ the statement-only program lays other rows");
        let mut lie = bundle.clone();
        lie.value += usdm_decider::hiding_decider::Ea4::ONE;
        let mut lb = Builder::new();
        let refused = emit_da_bundle_door(&mut lb, nvars, Some(&lie)).is_err() || lb.mismatch.is_some();
        assert!(refused, "⛔ LIE passed the SSA DA door: a moved claimed value");
    }

    /// ⭐ SC8 R6b's design input `da_lane_door_prove_ms` / `da_lane_door_rows`: the SSA DA door at a PART'S PAIR LANE width
    /// (`cover::PAIR_LANE_BYTES` = 27,010 B), laid, executed and PROVEN (the cost a per-part DA node adds to a block's own proofs).
    #[test]
    fn r6b_the_da_door_at_a_pair_lane_is_measured() {
        let payload: Vec<u8> = (0..27_010usize).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
        let t0 = std::time::Instant::now();
        let bytes = usdm_decider::da_whir::prove(&payload, &[]).expect("the lane's bundle proves");
        let bundle_ms = t0.elapsed().as_millis();
        let (nvars, _) = usdm_decider::da_whir::encode(&payload);
        assert!(usdm_decider::da_whir::verify(&bytes, nvars, &[]), "CALIBRATION: the native door accepts the lane's bundle");
        let bundle: usdm_decider::da_whir::DaBundle = postcard::from_bytes(&bytes).expect("decodes");
        let mut b = Builder::new();
        emit_da_bundle_door(&mut b, nvars, Some(&bundle)).expect("the program builds");
        assert!(b.mismatch.is_none(), "⛔ the lane's honest bundle fails the SSA DA door: {:?}", b.mismatch);
        let (rows, prog) = crate::ssa::lay(&b).expect("lays");
        let cols = crate::ssa::execute(&b, &rows, &prog).expect("executes");
        let t1 = std::time::Instant::now();
        let proof = crate::ssa_door::prove(&prog, cols).expect("the door proves");
        let door_ms = t1.elapsed().as_millis();
        println!(
            "[r6b] lane bundle {} B in {bundle_ms} ms; da_lane_door_rows {} (T = 2^{}) da_lane_door_prove_ms {door_ms} proof {} B",
            bytes.len(),
            prog.rows,
            prog.nvars,
            proof.len()
        );
    }
}
