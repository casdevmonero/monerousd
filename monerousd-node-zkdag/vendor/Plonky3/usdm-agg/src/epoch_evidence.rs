// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0
//
// This file is an original work of the MoneroUSD Protocol. It is NOT part of the Monero Project. Licensed under the Apache
// License, Version 2.0; see the LICENSE and NOTICE files at the repository root.
//! ⭐ PERFECT-CHAIN B4 — EVOLVING TAGS AND A COMMITTEE'S BATCHED EXCLUSION (docs/PERFECT-CHAIN-PLAN-20261122.md §16).
//!
//! BORROWED: Tachyon's evolving nullifiers and oblivious synchronization (Bowe & Miers, ePrint 2025/2031;
//! tachyon-zcash/tachyon PR #129). A note's tag at epoch `e` is the leaf at path `e` of a GGM tree over Poseidon2, rooted at
//! the note's tag seed ([`ggm_tag`]). Any range of epochs is handed out as at most `2 · GGM_DEPTH` = 48 prefix keys, a
//! constant fixed by the tree's depth whatever the range, so a committee holds a constant-size key set per carrier. The
//! committee proves a batch of delegated tags absent from one epoch's sorted root (B1's
//! [`crate::sorted_span::emit_absence`], one step a tag). The wallet proves a tag's derivation, a walk of [`GGM_DEPTH`]
//! levels ([`emit_ggm_walk`]), only for the epochs it lifts itself.
//! This module is the MEASUREMENT the plan owes before the format changes: what both cost in a real proof.
//! AI RESISTANT: (a) — both are statements a proof checks.

use p3_field::PrimeCharacteristicRing;
use usdm_decider::hiding_decider::Fa4;

use crate::absence_ssa::{base, Lanes};
use crate::ssa::{comp_native, Addr, Builder, Ext, RATE};

/// The GGM tree's depth: 2^24 epochs (at an hour an epoch, ~1,900 years). A fixed protocol shape.
pub const GGM_DEPTH: usize = 24;

/// The two child domains: a level's child `b` is `comp(node, D_b)`.
#[must_use]
pub fn child_domain(bit: bool) -> Lanes {
    let mut d = [Fa4::ZERO; RATE];
    d[0] = Fa4::from_u32(0x4747_4D30 + u32::from(bit)); // "GGM0" / "GGM1"
    d[7] = Fa4::ONE;
    d
}

/// The prefix key after `bits` levels of `e` (high bit first) from `seed`; at `bits = GGM_DEPTH` it is the tag `τ_e`.
#[must_use]
pub fn ggm_prefix(seed: &Lanes, e: u64, bits: usize) -> Lanes {
    (0..bits).fold(*seed, |node, l| comp_native(&node, &child_domain((e >> (GGM_DEPTH - 1 - l)) & 1 == 1)))
}

/// The tag of epoch `e`: the GGM leaf at path `e`.
#[must_use]
pub fn ggm_tag(seed: &Lanes, e: u64) -> Lanes {
    ggm_prefix(seed, e, GGM_DEPTH)
}

/// ⭐ IN CIRCUIT: the walk from a key at `from` levels down to the leaf at path `e`, each level's bit a boolean the path
/// fixes, the child domain selected lane by lane (`D_b = D₀ + b·(D₁ − D₀)`), and the level one sponge permutation over the
/// node and the domain. Returns the leaf's lanes. At most [`GGM_DEPTH`] levels: a fixed shape.
pub fn emit_ggm_walk(b: &mut Builder, key: [Addr; RATE], e: u64, from: usize) -> [Addr; RATE] {
    let (d0, d1) = (child_domain(false), child_domain(true));
    let mut cur = key;
    for l in from..GGM_DEPTH {
        let bit = (e >> (GGM_DEPTH - 1 - l)) & 1 == 1;
        let ba = base(b.load(&[if bit { Fa4::ONE } else { Fa4::ZERO }])[0]);
        let nb = b.sub(Ext::ZERO, ba);
        b.assert_mul_add_zero(ba, ba, nb); // boolean
        let mut dom = [crate::ssa::ZERO; RATE];
        for i in 0..RATE {
            let lane0 = b.load(&[d0[i]])[0];
            let df = b.load(&[d1[i] - d0[i]])[0];
            let v = b.mul_add(ba, base(df), base(lane0));
            let a = b.load(&[if bit { d1[i] } else { d0[i] }])[0];
            b.assert_eq(base(a), v);
            dom[i] = a;
        }
        // the level is ONE compression `comp(node, D_b)`, the native definition (a sponge over `node ‖ D_b` is another
        // function: MEASURED, the first lay of this walk gave another tag); index 0 keeps the node on the left
        cur = b.comp(cur, dom, crate::ssa::ZERO, crate::ssa::ONE, Fa4::ONE, None).0;
    }
    cur
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sorted_span::{emit_absence, SortedSpan, SPAN_TAGS_MAX};

    fn lanes(i: u64) -> Lanes {
        // splitmix64: a deterministic spread of test values (a fixture only, never a protocol value)
        let mix = |mut z: u64| {
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };
        core::array::from_fn(|j| Fa4::from_u32((mix(i.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(j as u64 + 1)) as u32) & 0x3FFF_FFFF))
    }

    /// Lay, execute and prove a builder's program; verify it; report `(ops, nvars, prove time, bytes)`.
    fn prove_and_time(b: &Builder) -> (usize, usize, std::time::Duration, usize) {
        assert!(b.mismatch.is_none(), "⛔ the honest program failed a constraint: {:?}", b.mismatch);
        let (rows, prog) = crate::ssa::lay(b).expect("the program lays");
        let cols = crate::ssa::execute(b, &rows, &prog).expect("the program executes");
        let t = std::time::Instant::now();
        let proof = crate::ssa_door::prove(&prog, cols).expect("the program proves");
        let d = t.elapsed();
        assert!(crate::ssa_door::verify(&proof, &prog), "⛔ the proof does not verify");
        (b.ops.len(), prog.nvars, d, proof.len())
    }

    /// ⭐ B4 MEASURE (plan §16) — a GGM walk of 24 levels in circuit derives the native tag, a prefix key walks the rest to
    /// the same tag, two epochs never share one; then one wallet's derivation proof, timed.
    #[test]
    fn b4_a_ggm_walk_in_circuit_derives_the_tag_and_is_timed() {
        let seed = lanes(1);
        let e = 0x00A5_5A3Cu64 & ((1 << GGM_DEPTH) - 1);
        let mut b = Builder::new();
        let k: [Addr; RATE] = b.load(&seed)[..].try_into().unwrap();
        let leaf = emit_ggm_walk(&mut b, k, e, 0);
        let want = ggm_tag(&seed, e);
        let got: Lanes = core::array::from_fn(|i| b.val(leaf[i]));
        assert_eq!(got, want, "⛔ the circuit's walk is not the native tag");
        assert_ne!(ggm_tag(&seed, e ^ 1), want, "⛔ two epochs share a tag");
        let pk = ggm_prefix(&seed, e, 12);
        let mut b2 = Builder::new();
        let k2: [Addr; RATE] = b2.load(&pk)[..].try_into().unwrap();
        let l2 = emit_ggm_walk(&mut b2, k2, e, 12);
        assert_eq!(core::array::from_fn::<Fa4, RATE, _>(|i| b2.val(l2[i])), want, "⛔ a prefix key does not reach the tag");
        let wa = b.load(&want);
        for l in 0..RATE {
            b.assert_eq(base(leaf[l]), base(wa[l]));
        }
        let (ops, nv, d, bytes) = prove_and_time(&b);
        eprintln!("[b4] GGM walk of {GGM_DEPTH} levels: {ops} builder ops, 2^{nv} rows, proved in {d:?}, {bytes} B");
    }

    /// ⭐ B4 MEASURE (plan §16) — a committee's batched exclusion: `n` delegated tags proven absent from one epoch's sorted
    /// root (a full production span of 4,096 tags) in ONE proof, at the plan's two committee sizes; a delegated tag that the
    /// epoch carries fails the batch.
    #[test]
    fn b4_a_committees_batched_exclusion_at_161_and_1667_carriers() {
        let tags: Vec<Lanes> = (0..SPAN_TAGS_MAX as u64).map(|i| lanes(i + 1)).collect();
        let tree = SortedSpan::build(&tags).expect("the epoch's sorted root builds");
        let root = tree.root();
        for n in [161usize, 1667] {
            let delegated: Vec<Lanes> = (0..n as u64).map(|i| ggm_tag(&lanes(1_000_000 + i), 17)).collect();
            let mut b = Builder::new();
            let ra: [Addr; RATE] = b.load(&root)[..].try_into().unwrap();
            for t in &delegated {
                let ta = b.load(t);
                let w = tree.absence(t).expect("a delegated tag is absent from the epoch");
                emit_absence(&mut b, ra, &ta, &w);
            }
            let (ops, nv, d, bytes) = prove_and_time(&b);
            eprintln!(
                "[b4] batched exclusion, {n} carriers x 1 epoch: {ops} builder ops, 2^{nv} rows, proved in {d:?}, {bytes} B ({:.1} ms a carrier)",
                d.as_secs_f64() * 1e3 / n as f64
            );
        }
        let mut b = Builder::new();
        let ra: [Addr; RATE] = b.load(&root)[..].try_into().unwrap();
        let ta = b.load(&tags[77]);
        let other = tree.absence(&lanes(9_999_999_999)).expect("a fresh value is absent");
        emit_absence(&mut b, ra, &ta, &other);
        assert!(b.mismatch.is_some(), "⛔ a tag the epoch carries passed the batch");
    }
}
