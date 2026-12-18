// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0
//! ⭐ SH5-CARRY (A-F169, lane o1 2026-11-30; docs/SOLSTICE-HANDOFF-RESUME-DEEP-AUDIT-20261130.md) — THE BRIDGE'S SPEND DOOR, FROZEN.
//!
//! The Solstice release starts a new canonical chain at its activation height H, so a note made before H is carried ONCE by
//! the bridge release's own spend wrapper at the bridge's final record end E (BORROWED: zcashd kept the Sprout verifier compiled
//! in after Sapling). This crate is that door exactly as the bridge release runs it (`canon_chain::canon_absence_refusal`'s
//! `verify_spend` call on main 1b59fb1b), over the bridge's prover crates frozen as `vendor/Plonky3-v76` (every crate renamed
//! `-v76`, made by `scratchpad/freeze_plonky3_v76.py`, pinned by `FROZEN-FROM`). Its interface is plain integers, so no frozen
//! type ever meets a type of the current release: the canonical limbs of the binder, leaf commitment and end, and the
//! nullifier's 32 bytes.
//!
//! What it decides: the note behind `leaf_commit` (bound to `binder`, the nullifier as the member tuple states it) was made in a
//! record of the BRIDGE chain and its nullifier is a tag of no record from its making to `end`. What it does not decide: that
//! `end` is the bridge's final end (the caller holds E and compares), and that the note was not carried already (the caller's
//! carried set). AI RESISTANT: (a) — a proof every node checks; a lying prover meets the same family claim and wrapper SSA
//! verify the bridge itself ran (pins below: a different end, nullifier, leaf commitment or one flipped byte is refused).
//! COST: one family build per process on first use (the bridge's fixed tables, absence_u's COST) and one SSA verify a carry.
use p3_field::PrimeCharacteristicRing;
use usdm_agg::absence_ssa::Lanes;
use usdm_decider::hiding_decider::Fa4;

/// The one shape the bridge's spend door admits (`canon_chain::SPEND_SHAPE` on the bridge release = `ADMITTED_SPEND_SHAPE`).
pub const BRIDGE_SPEND_SHAPE: usdm_agg::absence_u::Shape = usdm_agg::absence_u::ADMITTED_SPEND_SHAPE;

fn lanes_of(d: &[u64; 8]) -> Lanes {
    core::array::from_fn(|i| Fa4::from_u32(d[i] as u32))
}

/// The bridge's `canon_chain::tag_lanes`: the nullifier's 32 bytes compressed to its digest limbs (`nf_sparse_air::nf_to_limbs`).
#[must_use]
pub fn tag_lanes(nf: &[u8; 32]) -> Lanes {
    let d = usdm_decider::nf_sparse_air::nf_to_limbs(nf);
    core::array::from_fn(|i| Fa4::from_u32(d[i] as u32))
}

/// ⭐ THE FROZEN DOOR — the bridge release's `verify_spend` at its admitted shape: `true` when `wrapper` (a bridge
/// `CanonAbsence::proof`, postcard `USpend`) shows the note behind `leaf_commit` made in the bridge chain and its nullifier `nf`
/// (bound as `binder`, the bridge's `cm_bytes_to_root(nf)`) a tag of no record from its making to `end`.
#[must_use]
pub fn wrapper_holds(wrapper: &[u8], nf: &[u8; 32], binder: &[u64; 8], leaf_commit: &[u64; 8], end: &[u64; 8]) -> bool {
    usdm_agg::absence_u::verify_spend(wrapper, BRIDGE_SPEND_SHAPE, &tag_lanes(nf), &lanes_of(binder), &lanes_of(leaf_commit), &lanes_of(end))
}

#[cfg(test)]
mod tests {
    use super::*;
    use p3_field::PrimeField32;
    use usdm_agg::absence_ssa::{end_aux, out_aux, Record, CHUNK_TAGS};
    use usdm_agg::ssa::RATE;
    use usdm_agg::absence_u::{prove_span, prove_spend, step};

    fn lanes(seed: u64) -> Lanes {
        core::array::from_fn(|i| Fa4::from_u32(((seed.wrapping_mul(0x9E37_79B9).wrapping_add(i as u64 * 7919 + 1)) % 2_130_706_433) as u32))
    }
    fn limbs(l: &Lanes) -> [u64; 8] {
        core::array::from_fn(|i| u64::from(l[i].as_canonical_u32()))
    }

    /// ⭐ SH5-CARRY C1 — the frozen door accepts a bridge spend and refuses every lie about it: a note made in the first of 16
    /// bridge-shape records is spent (the frozen prover, as the bridge wallet proves a kit), the door accepts it at the end it
    /// was proven to, and refuses it at another end, under another nullifier, for another leaf commitment, and with one byte of
    /// the wrapper flipped. The nullifier is a real 32-byte value through `tag_lanes`, as the Solstice node will hand it.
    #[test]
    fn c1_the_frozen_door_accepts_a_bridge_spend_and_refuses_each_lie() {
        let nf = [7u8; 32];
        let canon = |i: u64| -> Record {
            let items = |s: u64| (0..CHUNK_TAGS as u64).map(|t| lanes(s * 100_000 + t + 1)).collect::<Vec<_>>();
            let tags = (0..8u64).map(|c| (items(i * 100 + c), [Fa4::ZERO; RATE])).collect();
            let outs = (0..8u64).map(|c| (items(i * 100 + 50 + c), if c == 7 { end_aux(i) } else { out_aux() })).collect();
            Record { tags, outs }
        };
        let rs: Vec<Record> = (1..=16u64).map(canon).collect();
        let e = vec![(tag_lanes(&nf), rs[0].outs[0].0[3])];
        let c0 = lanes(1);
        let mut c = c0;
        for r in &rs {
            c = step(&c, r).expect("a bridge record steps");
        }
        let leaf = prove_span(&e, c0, &[false], &rs).expect("the bridge span proves");
        let (binder_u, blind) = ([60u64, 1, 2, 3, 4, 5, 6, 7], lanes(61));
        let binder = lanes_of(&binder_u);
        let w = prove_spend(&e, 0, &leaf, binder, blind).expect("the bridge note spends");
        let lc = usdm_agg::absence_ssa::leaf_commit(&e[0].1, &binder, &blind);
        let (lc_u, end_u) = (limbs(&lc), limbs(&c));
        assert!(wrapper_holds(&w, &nf, &binder_u, &lc_u, &end_u), "the frozen door accepts the bridge spend at its end");
        let mut other_end = end_u;
        other_end[0] ^= 1;
        assert!(!wrapper_holds(&w, &nf, &binder_u, &lc_u, &other_end), "⛔ LIE PASSED: another end");
        assert!(!wrapper_holds(&w, &[8u8; 32], &binder_u, &lc_u, &end_u), "⛔ LIE PASSED: another nullifier");
        let mut other_lc = lc_u;
        other_lc[3] ^= 1;
        assert!(!wrapper_holds(&w, &nf, &binder_u, &other_lc, &end_u), "⛔ LIE PASSED: another leaf commitment");
        let mut flipped = w.clone();
        let mid = flipped.len() / 2;
        flipped[mid] ^= 0x01;
        assert!(!wrapper_holds(&flipped, &nf, &binder_u, &lc_u, &end_u), "⛔ LIE PASSED: one wrapper byte flipped");
    }
}
