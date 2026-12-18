// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0
//
// This file is an original work of the MoneroUSD Protocol. It is NOT part of the Monero Project. Licensed under the Apache
// License, Version 2.0; see the LICENSE and NOTICE files at the repository root.
//! ⭐ SOLSTICE V1-a — THE SPAN BUILD PROOF (docs/SOLSTICE-VISA-THROUGHPUT-DESIGN-20261123.md §5 V1-a).
//!
//! Today every node computes a span's chain step from the tags and leaves it downloaded: `T_i = tags_digest`,
//! `L_i = leaves_root`, `S = SortedSpan::build(..).root()` (span_chain.rs:19, "L, T and S enter only through the chain"). So
//! every node must receive every payment's tags. This program proves those three functions instead, so a node that holds only
//! the chain end checks ONE proof for a span and never holds its tags:
//! * per record: its 256 tag slots and a real-bit per slot (monotone: the real tags first), `T_i` = the committed sponge's
//!   state after the count block and exactly the real tags (each state is computed, the one at the count is selected by a
//!   one-hot of the bits' boundary, so `T_i` is `tags_digest` exactly, with no change to the chain's definition);
//! * per record: `L_i` = the leaf tree's root over its 256 (padded) leaves;
//! * the span: its sorted tree's 8,192 leaves (the low sentinel, then 4,096 values, then high sentinels), each adjacent pair in
//!   the native order `(key, lanes)` (sorted_span.rs `build_at`), the tree's root `S`, and the 4,096 values a PERMUTATION of
//!   the 4,096 slots with every non-real slot read as the high sentinel: `Π (ρ − f(slot)) = Π (ρ − f(leaf))`, `f(t) = Σ γ^l·t_l`,
//!   `γ, ρ` drawn on the builder's own challenger after it observes `C_start`, every `T_i` and `S`;
//! * the chain: sixteen record steps and the span step, and `io = sponge(C_start ‖ C_end ‖ span_aux ‖ end_aux(16·s + r)…)`,
//!   which the verifier computes from the span number alone, so no record index is the prover's choice.
//!
//! SOUND: `T_i` and `S` are collision-resistant commitments computed IN the program before `γ, ρ` are drawn, so a multiset the
//! sort does not match passes the product with probability ≤ 2·4,096 / |Ea4| ≈ 2^−111 (Schwartz–Zippel; the challenge is a
//! hash of the commitments, so a prover re-trying witnesses pays a Poseidon2 evaluation a try). An unsorted pair fails
//! `assert_le` (each limb < 2^24, range-checked, so a wrapped difference is refused). A limb split is unique: the low limb is
//! the canonical `bits` value and the high limb the field quotient, range-checked to 7 bits.
//! What this does NOT prove (V1-b's job, said plainly): that the records' tags are the ones the canonical fold admits from the
//! ordered blocks. A consistent span over other tags is a different `C_end`; binding it to the blocks is the record proof.
//! SCALE: a constant per span — 16 × 257 sponge blocks, 16 × 255 + 8,191 compressions, 4,097 order checks of 20 limbs, 8,192
//! product factors; every loop is bounded by the span's fixed shape (16 records × 256 slots, the 8,192-leaf tree), nothing by
//! height, nodes or the bonded set. V3 widens the shape per epoch by powers of two.
//! AI RESISTANT: (a) — a proof every node checks; a lying prover meets a failed constraint or a Schwartz–Zippel bound.

use p3_field::{PrimeCharacteristicRing, PrimeField32};
use usdm_decider::hiding_decider::Fa4;

use crate::absence_ssa::{base, bit, end_aux, filler_tag, Lanes};
use crate::sorted_span::{SortedSpan, CAP, SPAN_TAGS_MAX};
use crate::span_chain::{span_aux, span_of, step_span, whole_span, SpanRecord, REC_LEAVES, SPAN_FIXED_RECORDS};
use crate::ssa::{Addr, Builder, Chal, Ext, RATE, ZERO};
use crate::tree_ssa::{sponge_addrs, sponge_words};

/// Tag slots one record holds (`canon_chain::RECORD_TAGS`; the node asserts the two are equal).
pub const REC_TAGS: usize = 256;
const _: () = assert!(SPAN_FIXED_RECORDS * REC_TAGS == SPAN_TAGS_MAX, "a span's slots are its sorted tree's values");
/// The limbs one value is ordered by: the four 24-bit key lanes, then each lane as (high 7 bits, low 24 bits).
pub(crate) const LIMBS: usize = 4 + 2 * RATE;
/// `tags_digest`'s domain word (span_chain.rs `tags_digest`).
const TAGS_DOMAIN: u32 = 0x5441_4731;

/// What the verifier states for a span: `sponge(C_start ‖ C_end ‖ span_aux(span) ‖ end_aux(16·span + r) for r in 0..16)`.
#[must_use]
pub fn span_build_io(c_start: &Lanes, c_end: &Lanes, span: u64) -> Lanes {
    let mut w: Vec<Fa4> = c_start.iter().chain(c_end).copied().chain(span_aux(span)).collect();
    for r in 0..SPAN_FIXED_RECORDS as u64 {
        w.extend(end_aux(span * SPAN_FIXED_RECORDS as u64 + r));
    }
    sponge_words(&w)
}

/// What the prover holds for one span: the chain value before it and its sixteen records.
pub struct SpanBuildVals<'a> {
    pub c_start: Lanes,
    pub recs: &'a [SpanRecord],
    /// A dishonest prover's sorted leaves (tamper pins only; `None` on every honest path).
    pub force_sorted: Option<&'a [Lanes]>,
}

fn arr(v: &[Addr]) -> [Addr; RATE] {
    v[..RATE].try_into().expect("eight lanes")
}

/// One value's order limbs: `[lo0, lo1, lo2, lo3, hi0, lo0, hi1, lo1, …, hi7, lo7]` (lo = the low 24 bits, the `key` lanes of
/// sorted_span.rs; hi = the high 7, so `(hi, lo)` orders the lane's canonical u32).
pub(crate) fn limbs(b: &mut Builder, t: &[Addr; RATE], k24: Addr) -> [Ext; LIMBS] {
    let mut lo = [Ext::ZERO; RATE];
    let mut hi = [Ext::ZERO; RATE];
    for l in 0..RATE {
        let low = b.bits(t[l], 0, 24).expect("a split is written");
        let hv = b.val(t[l]).as_canonical_u32() >> 24;
        let ha = b.load(&[Fa4::from_u32(hv)])[0];
        let h7 = b.bits(ha, 0, 7).expect("a split is written");
        b.assert_eq(base(h7), base(ha)); // hi < 2^7
        let whole = b.mul_add(base(ha), base(k24), base(low));
        b.assert_eq(whole, base(t[l])); // the lane is lo + 2^24·hi
        lo[l] = base(low);
        hi[l] = base(ha);
    }
    let mut out = [Ext::ZERO; LIMBS];
    out[..4].copy_from_slice(&lo[..4]);
    for l in 0..RATE {
        out[4 + 2 * l] = hi[l];
        out[5 + 2 * l] = lo[l];
    }
    out
}

/// ASSERT `a ≤ c` lexicographically on limbs below 2^24. The prover marks the first differing limb, or the last flag for an
/// equal pair, one-hot. SOUND: the flags are boolean and sum to 1; every limb before the marked one is forced equal (all of
/// them when the equal flag is marked); the marked limb's `c − a − 1` is range-checked to 24 bits, so `c > a` there.
pub(crate) fn assert_le(b: &mut Builder, a: &[Ext; LIMBS], c: &[Ext; LIMBS]) {
    assert_order(b, a, c, false);
}

/// ASSERT `a < c` (no equal flag: an equal pair has no first difference, so whatever limb is marked its `c − a − 1` is −1,
/// which the range check refuses).
pub(crate) fn assert_lt(b: &mut Builder, a: &[Ext; LIMBS], c: &[Ext; LIMBS]) {
    assert_order(b, a, c, true);
}

fn assert_order(b: &mut Builder, a: &[Ext; LIMBS], c: &[Ext; LIMBS], strict: bool) {
    let av: [u32; LIMBS] = core::array::from_fn(|l| b.val(a[l].0[0]).as_canonical_u32());
    let cv: [u32; LIMBS] = core::array::from_fn(|l| b.val(c[l].0[0]).as_canonical_u32());
    let top = if strict { LIMBS - 1 } else { LIMBS };
    let j_v = (0..LIMBS).find(|&l| av[l] != cv[l]).unwrap_or(top);
    let flags: Vec<Fa4> = (0..=top).map(|l| bit(l == j_v)).collect();
    let ga = b.load(&flags);
    let mut sum = Ext::ZERO;
    let mut d = Ext::ZERO;
    for l in 0..=top {
        let g = base(ga[l]);
        let ng = b.sub(Ext::ZERO, g);
        b.assert_mul_add_zero(g, g, ng); // g² − g = 0
        sum = b.add(sum, g);
        if l == LIMBS {
            break; // the equal flag (≤ only) has no limb
        }
        let dl = b.sub(c[l], a[l]);
        let e = b.sub(Ext::ONE, sum); // 1 on the limbs before the marked one
        b.assert_mul_add_zero(e, dl, Ext::ZERO);
        let dm = b.sub(dl, Ext::ONE);
        d = b.mul_add(g, dm, d);
    }
    b.assert_eq(sum, Ext::ONE);
    let low = b.bits(d.0[0], 0, 24).expect("the split is written");
    b.assert_eq(base(low), d); // the marked difference is in [0, 2^24): c > a there
}

/// `f(t) = Σ γ^l·t_l` by Horner.
pub(crate) fn fingerprint(b: &mut Builder, t: &[Addr; RATE], gamma: Ext) -> Ext {
    let mut acc = base(t[RATE - 1]);
    for l in (0..RATE - 1).rev() {
        acc = b.mul_add(acc, gamma, base(t[l]));
    }
    acc
}

/// A plain two-to-one compression on the builder (`comp_native(left, right)`): a level with direction bit 0.
pub(crate) fn compress(b: &mut Builder, left: [Addr; RATE], right: [Addr; RATE]) -> [Addr; RATE] {
    b.comp(left, right, ZERO, crate::ssa::ONE, Fa4::ONE, None).0
}

/// ⭐ V1-a — THE SPAN BUILD's program over one whole aligned span. Returns the builder, `C_end` and `S` (the values the native
/// chain computes). `None` values lay the statement-only shape (zeros), which records failed constraints and proves nothing.
#[allow(clippy::too_many_lines)]
pub fn span_build_builder(vals: Option<&SpanBuildVals<'_>>) -> Result<(Builder, Lanes, Lanes), String> {
    let z = [Fa4::ZERO; RATE];
    // the native pass: the honest values the program lays
    let (cs_v, span_recs): (Lanes, Vec<SpanRecord>) = match vals {
        Some(v) => {
            if !whole_span(v.recs) {
                return Err("a span build states one whole aligned span".into());
            }
            if v.recs.iter().any(|r| r.tags.len() > REC_TAGS || r.leaves.len() > REC_LEAVES) {
                return Err("a record holds more than its shape".into());
            }
            (v.c_start, v.recs.to_vec())
        }
        None => (z, (0..SPAN_FIXED_RECORDS as u64).map(|i| SpanRecord { index: i, tags: vec![], leaves: vec![] }).collect()),
    };
    let span = span_of(span_recs[0].index);
    let all_tags: Vec<Lanes> = span_recs.iter().flat_map(|r| r.tags.iter().copied()).collect();
    let tree = SortedSpan::build(&all_tags).ok_or("a span holds more tags than its bound")?;
    let sorted: Vec<Lanes> = match vals.and_then(|v| v.force_sorted) {
        Some(f) => f.to_vec(),
        None => tree.leaves().to_vec(),
    };
    if sorted.len() != CAP {
        return Err("the sorted leaves are not the tree's shape".into());
    }
    let ce_v = if vals.is_some() { step_span(&cs_v, &span_recs).ok_or("the span does not step")? } else { z };
    let io_v = if vals.is_some() { span_build_io(&cs_v, &ce_v, span) } else { z };

    let mut b = Builder::new();
    let io = b.public_vals(&io_v);
    let k24 = b.konst(Fa4::from_u32(1 << 24));
    let dom = b.konst(Fa4::from_u32(TAGS_DOMAIN));
    let high_v = crate::sorted_span::high_sentinel();
    let high: [Addr; RATE] = core::array::from_fn(|l| b.konst(high_v[l]));
    let cs = arr(&b.load(&cs_v));

    // ── per record (the span's fixed 16): slots, real bits, T (the selected sponge state), L ──
    let mut slots: Vec<([Addr; RATE], Ext)> = Vec::with_capacity(SPAN_TAGS_MAX);
    let mut ts: Vec<[Addr; RATE]> = Vec::with_capacity(SPAN_FIXED_RECORDS);
    let mut ls: Vec<[Addr; RATE]> = Vec::with_capacity(SPAN_FIXED_RECORDS);
    for r_i in 0..SPAN_FIXED_RECORDS {
        let rec = &span_recs[r_i];
        let n = rec.tags.len();
        let slot_vals: Vec<Fa4> = (0..REC_TAGS)
            .flat_map(|j| if j < n { rec.tags[j] } else { filler_tag((1 << 41) + j as u64) })
            .collect();
        let sa = b.load(&slot_vals);
        let ba = b.load(&(0..REC_TAGS).map(|j| bit(j < n)).collect::<Vec<_>>());
        // the bits: boolean, monotone (a real slot never follows a filler), their sum is the count
        let mut count = Ext::ZERO;
        for j in 0..REC_TAGS {
            let x = base(ba[j]);
            let nx = b.sub(Ext::ZERO, x);
            b.assert_mul_add_zero(x, x, nx);
            if j > 0 {
                let prev_off = b.sub(Ext::ONE, base(ba[j - 1]));
                b.assert_mul_add_zero(x, prev_off, Ext::ZERO); // b_j·(1 − b_{j−1}) = 0
            }
            count = b.add(count, x);
        }
        // the sponge: block 0 = [count, domain, 0…], then one block a slot; the state after each block is kept
        let mut block0 = [ZERO; 16];
        block0[0] = count.0[0];
        block0[1] = dom;
        let mut st = b.perm(block0);
        let mut states: Vec<[Addr; RATE]> = Vec::with_capacity(REC_TAGS + 1);
        states.push(arr(&st));
        for j in 0..REC_TAGS {
            let mut inp = st;
            inp[..RATE].copy_from_slice(&sa[j * RATE..(j + 1) * RATE]);
            st = b.perm(inp);
            states.push(arr(&st));
        }
        // T = Σ_k sel_k·state_k, sel_0 = 1 − b_0, sel_k = b_{k−1} − b_k, sel_256 = b_255 (one-hot by monotonicity)
        let mut t = [Ext::ZERO; RATE];
        for (k, s) in states.iter().enumerate() {
            let sel = if k == 0 {
                b.sub(Ext::ONE, base(ba[0]))
            } else if k == REC_TAGS {
                base(ba[REC_TAGS - 1])
            } else {
                b.sub(base(ba[k - 1]), base(ba[k]))
            };
            for l in 0..RATE {
                t[l] = b.mul_add(sel, base(s[l]), t[l]);
            }
        }
        ts.push(core::array::from_fn(|l| t[l].0[0]));
        for j in 0..REC_TAGS {
            slots.push((arr(&sa[j * RATE..(j + 1) * RATE]), base(ba[j])));
        }
        // L: the record's leaf tree over its padded leaves (span_chain.rs `leaf_level`'s fillers)
        let leaf_vals: Vec<Fa4> = (0..REC_LEAVES)
            .flat_map(|j| if j < rec.leaves.len() { rec.leaves[j] } else { filler_tag((1 << 40) + j as u64) })
            .collect();
        let la = b.load(&leaf_vals);
        let mut level: Vec<[Addr; RATE]> = (0..REC_LEAVES).map(|j| arr(&la[j * RATE..(j + 1) * RATE])).collect();
        while level.len() > 1 {
            level = level.chunks_exact(2).map(|p| compress(&mut b, p[0], p[1])).collect();
        }
        ls.push(level[0]);
    }

    // ── the sorted tree: its leaves, their order, their root ──
    let sl = b.load(&sorted.iter().flat_map(|x| x.iter().copied()).collect::<Vec<_>>());
    let leaves: Vec<[Addr; RATE]> = (0..CAP).map(|p| arr(&sl[p * RATE..(p + 1) * RATE])).collect();
    for l in 0..RATE {
        b.assert_eq(base(leaves[0][l]), Ext::ZERO); // the low sentinel
        for leaf in &leaves[SPAN_TAGS_MAX + 1..CAP] {
            b.assert_eq(base(leaf[l]), base(high[l])); // the high sentinels past the values
        }
    }
    let mut prev = limbs(&mut b, &leaves[0], k24);
    for p in 1..=SPAN_TAGS_MAX + 1 {
        let cur = limbs(&mut b, &leaves[p], k24);
        assert_le(&mut b, &prev, &cur);
        prev = cur;
    }
    let mut level = leaves.clone();
    while level.len() > 1 {
        level = level.chunks_exact(2).map(|p| compress(&mut b, p[0], p[1])).collect();
    }
    let s_root = level[0];

    // ── the permutation: the slots (a filler read as the high sentinel) are the sorted values ──
    let mut chal = Chal::new();
    chal.observe_all(&mut b, &cs);
    for t in &ts {
        chal.observe_all(&mut b, t);
    }
    chal.observe_all(&mut b, &s_root);
    let gamma = chal.sample_ext(&mut b);
    let rho = chal.sample_ext(&mut b);
    let f_high = fingerprint(&mut b, &high, gamma);
    let mut lhs = Ext::ONE;
    for (t, real) in &slots {
        let ft = fingerprint(&mut b, t, gamma);
        let dt = b.sub(ft, f_high);
        let fx = b.mul_add(*real, dt, f_high); // real ? f(t) : f(high)
        let fac = b.sub(rho, fx);
        lhs = b.mul(lhs, fac);
    }
    let mut rhs = Ext::ONE;
    for leaf in &leaves[1..=SPAN_TAGS_MAX] {
        let fl = fingerprint(&mut b, leaf, gamma);
        let fac = b.sub(rho, fl);
        rhs = b.mul(rhs, fac);
    }
    b.assert_eq(lhs, rhs);

    // ── the chain: sixteen record steps, the span step, the statement ──
    let mut cur = cs;
    let mut aux_addrs: Vec<Addr> = Vec::with_capacity(SPAN_FIXED_RECORDS * RATE);
    for r in 0..SPAN_FIXED_RECORDS {
        let xa = b.load(&end_aux(span_recs[r].index));
        aux_addrs.extend(&xa);
        let words: Vec<Addr> = cur.iter().chain(&ls[r]).chain(&ts[r]).chain(&xa).copied().collect();
        cur = sponge_addrs(&mut b, &words);
    }
    let ya = b.load(&span_aux(span));
    let words: Vec<Addr> = cur.iter().chain(&s_root).chain(&ya).copied().collect();
    cur = sponge_addrs(&mut b, &words);
    let words: Vec<Addr> = cs.iter().chain(&cur).chain(&ya).chain(&aux_addrs).copied().collect();
    let d = sponge_addrs(&mut b, &words);
    for l in 0..RATE {
        b.assert_eq(base(d[l]), base(io[l]));
    }
    let s_v: Lanes = core::array::from_fn(|l| b.val(s_root[l]));
    let ce: Lanes = core::array::from_fn(|l| b.val(cur[l]));
    Ok((b, ce, s_v))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::span_chain::span_root;

    fn lanes(i: u64) -> Lanes {
        // splitmix64: a deterministic spread of test values over the whole field (a fixture only, never a protocol value)
        let mix = |mut z: u64| {
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };
        core::array::from_fn(|j| Fa4::from_u32((mix(i.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(j as u64 + 1)) as u32) % 0x7F00_0001))
    }

    fn span(first: u64, per: usize) -> Vec<SpanRecord> {
        (0..SPAN_FIXED_RECORDS as u64)
            .map(|j| {
                let i = first + j;
                SpanRecord {
                    index: i,
                    tags: (0..per as u64).map(|t| lanes(i * 10_000 + t + 1)).collect(),
                    leaves: (0..(per as u64).min(REC_LEAVES as u64)).map(|t| lanes((i + 1) * 1_000_000 + t)).collect(),
                }
            })
            .collect()
    }

    /// ⭐ V1-a — an honest span (full records and part-full ones) lays with no failed constraint and states the chain's own end
    /// and sorted root; every lie fails a constraint: an unsorted pair, a sort missing a real tag (a high sentinel in its
    /// place), a sort holding a tag no record carries; and a span whose records are not the span's is refused.
    #[test]
    fn v1a_the_span_build_proves_t_l_and_s_and_refuses_every_lie() {
        let g = lanes(7);
        for per in [REC_TAGS, 100] {
            let recs = span(32, per);
            let v = SpanBuildVals { c_start: g, recs: &recs, force_sorted: None };
            let t0 = std::time::Instant::now();
            let (b, ce, s) = span_build_builder(Some(&v)).expect("the span lays");
            assert!(b.mismatch.is_none(), "⛔ the honest span build failed a constraint ({per} tags a record): {:?}", b.mismatch);
            assert_eq!(Some(ce), step_span(&g, &recs), "⛔ the build's end is not the chain's end");
            let tags: Vec<Lanes> = recs.iter().flat_map(|r| r.tags.iter().copied()).collect();
            assert_eq!(Some(s), span_root(&tags), "⛔ the build's S is not the sorted root");
            eprintln!("[v1a] span build, {per} tags a record: {} builder ops, laid in {:?}", b.ops.len(), t0.elapsed());
        }
        let recs = span(32, REC_TAGS);
        let tags: Vec<Lanes> = recs.iter().flat_map(|r| r.tags.iter().copied()).collect();
        let honest = SortedSpan::build(&tags).expect("builds").leaves().to_vec();
        let mut unsorted = honest.clone();
        unsorted.swap(10, 11);
        let mut missing = honest.clone();
        let _gone = missing.remove(5);
        missing.insert(SPAN_TAGS_MAX, crate::sorted_span::high_sentinel());
        let mut foreign = honest.clone();
        foreign[5][RATE - 1] += Fa4::ONE; // the same key, a value no record carries
        for (what, s) in [("an unsorted pair", &unsorted), ("a real tag left out of the sort", &missing), ("a tag no record carries", &foreign)] {
            let v = SpanBuildVals { c_start: g, recs: &recs, force_sorted: Some(s) };
            let (b, _, _) = span_build_builder(Some(&v)).expect("the lie lays");
            assert!(b.mismatch.is_some(), "⛔ the span build accepted {what}");
        }
        let mut shifted = recs.clone();
        shifted[3].index = 999;
        let v = SpanBuildVals { c_start: g, recs: &shifted, force_sorted: None };
        assert!(span_build_builder(Some(&v)).is_err(), "⛔ a span with a foreign record index laid");
    }
}
