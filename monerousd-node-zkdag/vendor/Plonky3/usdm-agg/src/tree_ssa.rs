// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0
//
// This file is an original work of the MoneroUSD Protocol, a post-quantum GHOSTDAG block-DAG
// zero-knowledge confidential-value protocol. It is NOT part of the Monero Project. Licensed under
// the Apache License, Version 2.0; see the LICENSE and NOTICE files at the repository root.

//! THE TREE ON THE SSA ROW (docs/LEVEL-AGGREGATE-SPEC-20261115.md §12–13): a LEAF proves one payment's three carriers,
//! a MERGE proves up to `FAN_IN` children, a peer holds the payments' statements and one root.
//!
//! STATEMENTS. A leaf states an eight-lane digest `io`; a merge states `io` and the digest of the claims it carries.
//! * a leaf's `io` is the sponge (`PaddingFreeSponge`, the committed door's hash) of its three doors' public binds and
//!   gate public values, in door order — LOADED values the program hashes, so every leaf of a class shape runs the SAME
//!   program; the root rebuilds `io` from the payment's statement (`leaf_io`);
//! * a merge's `io` is the sponge of its children's `io`s, so the root rebuilds every `io` from the statements alone.
//!
//! PROGRAM CLAIMS FOLD UPWARD (`fold_claims`): a merge verifies each child in circuit, which leaves claims about the
//! child's PROGRAM (its preprocessed columns at two points); the merge folds every claim about one kind — its children's
//! own and the ones they carry about the kinds below them — into ONE, and states the digest of what it carries beside its
//! `io`. Only the root's carried claims reach a peer: `verify_root` checks O(kinds) = O(depth) program MLEs a block,
//! whatever its payments, then the root proof under its statement.
//!
//! §9.6 (the root's door, `verify_root`): (1) PoW — the block's; (2) the root by `ssa_door::verify`, every node below it
//! in circuit (`ssa_inner`), the root's folded program claims natively; (3) value — none created: a statement is exactly what the
//! three carrier doors check; (4) replay — the nullifier set, unchanged; (5) work — one SSA verify, one program MLE a
//! KIND in the tree (O(depth)), the statements' digests; (6) parity — each carrier
//! door is the native door's transcript and checks (pins d2 and the leaf pin), each child the SSA door's (m1);
//! (7) scale — a constant root per block, statements per payment; (8) (a) a proof every node checks.

use p3_field::{BasedVectorSpace, PrimeCharacteristicRing, PrimeField32};
use serde::{Deserialize, Serialize};
use usdm_decider::air_zerocheck::AirConstraint;
use usdm_decider::committed_air::{Blinded, CarrierParams};
use usdm_decider::gate_trace::{GateInputs, GateProgram};
use usdm_decider::hiding_decider::{Ea4, Fa4};
use usdm_decider::member_path_gate::MemberTuple;
use usdm_decider::poseidon2_compress::Digest;

use crate::door_ssa::{emit_carrier_door, CarrierDoor, DoorKind};
use crate::ssa::{lay, Addr, Builder, Ext, Program, RATE, ZERO};
use crate::ssa_inner::{emit_ssa_child, ssa_gate_program, ChildShape};
use crate::verify_whir_ssa::WhirOnSsa;

/// Children a SPAN-PROOF or LEDGER tree's merge verifies (those trees stay binary; a payments tree's arity is [`arity_at`]).
pub const FAN_IN: usize = 2;

/// ⭐⭐ SOLSTICE FAN4 (lane speed5-b4, 2026-11-24) — A PAYMENTS TREE MERGES FOUR AT A TIME inside a part's quarters: its first
/// [`QUAD_LEVELS`] levels merge 4 children, every level above merges 2 (a 32-slot part is 4·4·2, parts pair above it). MEASURED
/// why (`scratchpad/scope/build/measured-logs/v8f_merge_fanin-20261124.log:492`): a two-child merge proves in 2,591 ms and a four-child
/// one in 5,515 ms, so a payment costs one 2,591 ms merge in a binary tree and a third of a 5,515 ms one (1,838 ms) in a four-way
/// tree — the aggregation every block's proving is bounded by. A node's HEIGHT keeps its binary meaning (log2 of the leaves a full
/// node covers: a four-merge of leaves is height 2, of those height 4, the part top 5 = [`PART_HEIGHT`]), so every `(height,
/// first leaf)` key, `dummy_subtree(h)` and the part split read as before. PAYOUTS: a merge of c children absorbs c − 1 one-share
/// payout openings (one when c = 1, zero), so a tree of n payments still pays exactly n − 1 shares and every binary merge's io
/// is byte for byte today's ([`merge_io_n`], [`pay_slots`]). FORMAT (the payments tree's shape, held for the one Solstice upgrade).
/// SCALE: per merge, four children at most; nothing grows with seats, items or height. AI RESISTANCE: (a) a proof every node
/// checks — the arity is the canonical tree's, recomputed by every verifier and by the span fold.
/// ⭐ FAN32 MEASURED AND DECIDED AGAINST (2026-11-24): one 32-leaf merge a part proved in 54,410 ms at one thread
/// (`v8l2_fan32_t1-20261124.log:506`; 202,873 rows, T = 2^18, ≈ 2.7 GB resident), −4.7 % on 16·2's part (57,120 ms), for twice the RAM a
/// merge, a 389,266 B top against 346,787 and a holder that waits for 32 payments to merge — a gain with three cons, so the table is 16·2.
pub const QUAD_LEVELS: usize = 2;
/// ⭐⭐ SOLSTICE FAN8 (lane speed5-b4, 2026-11-24) — THE PAYMENTS TREE'S SHAPE AS ONE TABLE: the log2 arity of each of the first
/// [`QUAD_LEVELS`] levels (8 leaves a merge, then 4 of those: a 32-slot part is 8·4), every level above binary. MEASURED why (one thread,
/// `measured-logs/v8l2_leaf_r5_cap5_pow24_t1-20261124.log:508`): a four-merge of leaves is 5,338 ms for 3 payments it absorbs and a merge of
/// merges 12,469 ms, so a 4·4·2 part costs 73,225 ms; an eight-merge of leaves, at the four-merge's ≈ 2.13× cost a doubling of children
/// (`v8f_merge_fanin-20261124.log:492`: 2,591 → 5,515 ms), would make a part 4 × m8 + mm4 ≈ 57.9 s (≈ −21 %, ARITHMETIC, NOT MEASURED: the
/// sweep's m8 stage decides it). Heights keep their binary meaning (log2 of the leaves a full node covers: 0, 3, 5 = [`PART_HEIGHT`], then
/// one a level). FORMAT (the payments tree's shape, Solstice). SCALE: per merge, eight children at most.
/// ⭐ FAN16 (2026-11-24): MEASURED at one thread, a part at [2, 2] (4·4·2) 73,225 ms and at [3, 2] (8·4) 66,939 ms (`v8l2_fan8_t1`: the
/// eight-merge 14,083 ms, 50,899 rows, T = 2^16); a doubling of the first fan-in costs ≈ 2.64× its merge for 2× its children, so 16·2
/// — sixteen leaves a merge, two of those the part — is the next point on that curve (NOT MEASURED: the sweep's m16 stage decides it).
/// ⭐ FAN32 (2026-11-24): MEASURED at one thread, a part at 8·4 66,939 ms and at 16·2 57,120 ms (`v8l2_fan16_t1`: the sixteen-merge 25,625
/// ms, 101,557 rows, T = 2^17, 1.82× the eight-merge); one merge of all 32 leaves is the curve's end (NOT MEASURED: ≈ 1.82 × 25,625 ≈ 46.6 s,
/// ≈ −18 %, a 2^18 trace — the sweep's m32 stage decides it).
pub const LEVEL_LOG_ARITY: [usize; QUAD_LEVELS] = [4, 1];
/// The most children any merge verifies.
pub const MAX_FAN_IN: usize = 1 << LEVEL_LOG_ARITY[0];

/// The log2 arity of a payments-tree merge whose children stand at `level` (0: the leaves).
#[must_use]
pub const fn log_arity_at(level: usize) -> usize {
    if level < QUAD_LEVELS { LEVEL_LOG_ARITY[level] } else { 1 }
}

/// The arity of a payments-tree merge whose children stand at `level` (0: the leaves).
#[must_use]
pub const fn arity_at(level: usize) -> usize {
    1 << log_arity_at(level)
}

/// The level whose nodes stand at height `h`, if `h` is a canonical node height.
#[must_use]
pub const fn level_of_height(h: usize) -> Option<usize> {
    let mut l = 0usize;
    while l < 64 {
        let lh = level_height(l);
        if lh == h {
            return Some(l);
        }
        if lh > h {
            return None;
        }
        l += 1;
    }
    None
}

/// The height (log2 of the leaves a full node covers) of a node at `level`: 0, 2, 4, then one a level.
#[must_use]
pub const fn level_height(level: usize) -> usize {
    let mut h = 0usize;
    let mut l = 0usize;
    while l < level {
        h += log_arity_at(l);
        l += 1;
    }
    h
}

/// The height of a merge whose tallest child stands at height `h`.
#[must_use]
pub const fn up_height(h: usize) -> usize {
    // a canonical child height steps by its level's arity; any other height (never a canonical node) steps one
    match level_of_height(h) {
        Some(l) => h + log_arity_at(l),
        None => h + 1,
    }
}

/// The height of a canonical node's children, for a node at height `h` (> 0): the inverse of [`up_height`].
#[must_use]
pub const fn child_height(h: usize) -> usize {
    match level_of_height(h) {
        Some(0) | None => h.saturating_sub(1),
        Some(l) => level_height(l - 1),
    }
}

/// The arity of the canonical merge at height `h` (> 0).
#[must_use]
pub const fn arity_of_height(h: usize) -> usize {
    1 << (h - child_height(h))
}

/// ⭐ FAN4 — how many bundles of `size` payments merge into the next canonical node (`tree_of` of their total): 4 for sizes 1, 4,
/// and below 16 at a canonical height, 2 from 16 up; `None` for a size that is no canonical node (not a power of two, or 2, 8).
#[must_use]
pub const fn arity_for_size(size: usize) -> Option<usize> {
    if size == 0 || !size.is_power_of_two() {
        return None;
    }
    // ⭐ FAN8: a bundle merges onward only at a canonical node height, by that level's arity
    match level_of_height(size.trailing_zeros() as usize) {
        Some(l) => Some(arity_at(l)),
        None => None,
    }
}

/// The height of `tree_of(n)`'s root (0 for one payment).
#[must_use]
pub const fn tree_height(n: usize) -> usize {
    let (mut m, mut h, mut l) = (n, 0usize, 0usize);
    while m > 1 {
        m = m.div_ceil(arity_at(l));
        h = up_height(h);
        l += 1;
    }
    h
}

/// The payout openings a merge of `c` children absorbs: c − 1 (one share each), or one (zero) for a one-child lift.
#[must_use]
pub const fn pay_slots(c: usize) -> usize {
    if c > 1 { c - 1 } else { 1 }
}
/// The largest root bundle a block may carry: a bound, set from the pinned root size when it is measured.
pub const ROOT_MAX_BYTES: usize = 4 << 20;

/// What a peer holds of one aggregated payment: exactly the arguments of its three carrier doors.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PaymentStatement {
    pub c0: Digest,
    pub c1: Digest,
    pub nf: Digest,
    pub lc: Digest,
    pub d: Digest,
    pub t1: Digest,
    pub fee: u64,
    pub hours: u64,
    /// The member tuple: leaf commit, binder, anchor, outputs.
    pub member: [Digest; 4],
    pub tags: Vec<Digest>,
    /// ⭐ A-F114 (B′) — the CONSTANT-NODE form (`CANON_LIVE`): the spend's absence wrapper stands in for its member leg, and
    /// this is the wrapper's statement as its own program reads it: ⭐ B4 `[leaf_commit, c_end, R]` (`absence_u::spend_io_b4`;
    /// the nullifier is in no statement; B1b's `R`, the open epoch's window root, is the NODE'S value, derived from its own
    /// window). `leaf_commit` must be `lc` ([`canon_words`] refuses any other), so a wrapper can only ever vouch for THIS
    /// spend's note. `None`: the member form, unchanged.
    #[serde(default)]
    pub absence: Option<[Digest; 3]>,
    /// ⭐ PERFECT-CHAIN B4 — the epoch the spend gate proved its public tag `nf` for (the gate's publics carry its words, so
    /// the leaf's io binds it). A block's root holds only payments of ITS ledger's one epoch ([`verify_block_root`]); before
    /// this field the leaf verified every gate at epoch 0, so a tree-form spend of any later epoch could not prove.
    #[serde(default)]
    pub epoch: u64,
    /// ⭐⭐ SOLSTICE SC9-FEE-COMMIT — the spend's FEE COMMITMENT (gate J: it commits `fee`, the flat fee, or a zero spend's 0), in
    /// place of a stated fee: the gate's publics carry it, so the leaf's io binds it and no tree form states a slot's fee.
    #[serde(default)]
    pub fee_cm: Digest,
    /// ⭐⭐ SAT-PRIV step 3 — leg B's cross-bind `lc_b'` (the fee stamp's, or the dummy's over the constant leaf K): `Some` exactly in the
    /// canon form. The payment's published `lc` is `P(lc_a, lc_b')` with `lc_a` its leg A wrapper's statement (`absence[0]`), which
    /// every holder recomputes ([`canon_words`]); the leaf verifies leg B's wrapper under `[lc_b', c_end, R, β]` beside leg A's.
    #[serde(default)]
    pub lc_b: Option<Digest>,
}

/// ⭐ SOLSTICE V8-c (a) — THE MERGE'S OWN WHIR PARAMETERS (design §9.8 w1): a merge is proven OFF the tap by an aggregator, and
/// verified inside its parent, so a lower start rate trades its own prover's LDE for fewer queries in every parent's circuit —
/// the binding bound of the reach model (3.82 s a merge). The rate is the one measurement's input (a leaf and a merge at both
/// rates); until it is measured every merge stays at the door's `PARAMS`, so this changes no byte today.
/// SOUND: the parameters are a function of the node's KIND alone ([`kind_params`]), and every prover (`prove_merge`,
/// `prove_merge_nodes`), the door (`verify_node_io`) and every parent's in-circuit child (`merge_builder`,
/// `ssa_inner::ChildShape::at`) derives them from the same kind, so no prover can choose them. A proof made under other
/// parameters is refused by the door (`ssa_door` pin `v8c_a_proof_checked_under_other_params_is_refused`).
/// ⭐ MERGE-RATE 1/2 MEASURED AND REFUSED (2026-11-24, `v8l2_mr1_t1-20261124.log:508`, one thread): the sixteen-merge fell 13.6 % (19,555
/// ms) but the two-merge that verifies merge children rose 72 % (10,680 ms, 55,607 rows) and a merge proof doubled (700,190 B against
/// 346,688): a part −3.2 % for twice the root share every payment carries and costlier merges above the parts. The merge stays LIVE.
pub const MERGE_PARAMS: usdm_decider::committed_air::CarrierParams = crate::ssa_door::PARAMS;

/// ⭐ SOLSTICE V8-L — the WHIR parameters of a payment's LEAF (`Kind::Leaf`, `Kind::LeafCanon`): its prover ([`prove_leaf`]), its
/// door (`verify_node_io` through [`kind_params`]) and every parent merge's in-circuit child (`ChildShape::at(kind_params)`) read
/// this one constant. A leaf is what a payment crosses its first link in (the push carries its tree + its leaf), and it is proven
/// off the tap (the payer's background leaf, V6c's held send), so a lower rate trades its prove time for bytes on every hop, as
/// the wrapper's did (V8-W). MEASURED (`v8l_the_leaf_is_measured_at_each_rate`, measured-logs/v8l_leaf_rates-20261124.log:491-493):
/// 1/4 334,970 B in 3.1 s · 1/8 237,114 B in 3.9 s · **1/16 191,475 B in 6.6 s** (verify 66 ms). 1/16: 143 KB (43 %) less on every
/// hop a payment crosses; cons: 2.1× the leaf's prove (off the tap: the payer's background leaf, V6c's held send). Same proven
/// bits. FORMAT: every leaf's bytes, and every merge's in-circuit child shape (the Solstice upgrade). NOT MEASURED: a merge of 1/16
/// children's prove time (it checks fewer queries; the model keeps the measured 1/4-children merge as the bound).
/// ⭐⭐ V8-L2 (lane speed5-b4, 2026-11-24) — THE LEAF IS PROVEN UNDER `JohnsonBoundWide`. MEASURED why
/// (`measured-logs/v8l2_leaf_params-20261124.log`, `tree_ssa::tests::v8l2_the_leaf_a_merge_can_verify_is_swept`): at rate 1/16 under
/// `JohnsonBound` NO merge could verify a leaf — its fold grind is 26 bits, past the in-circuit verifier's Bits row (`ssa::NLOW` 24,
/// `verify_whir_ssa.rs:70-72`), so no payment could enter a block's tree. `JohnsonBoundWide` is the SAME proven theorem ([BCSS25]
/// Thm 1.5 at m = 7, `whir` soundness.rs) with 2.43 fewer grind bits a fold: the leaf (195,132 B, 6,527 ms) and every merge above it
/// build (a four-merge of leaves 2,493 ms, of merges 6,510 ms, the two-merge top 3,237 ms; single samples). cons: 3,657 B (1.9 %)
/// more a leaf than the 1/16 Johnson leaf the merges could not verify (a few more queries at the wider slack).
/// ⭐⭐ SOUND-DKT26 (2026-11-24) — and under `JohnsonBoundDKT26`: JohnsonBound's slack (its queries, so the 1/16 leaf's bytes) scored
/// by the Dao–Kominers–Thaler count proven in Lean (ArkLib `exists_johnson_curve_exactPowerAgreement`), whose error is many bits
/// below Theorem 1.5's (`whir` soundness.rs pin `sound_dkt26_the_count_is_below_theorem_1_5_at_every_production_shape`), so the
/// fold grinds the circuit checks fall under its Bits row. NOT MEASURED: its leaf bytes, prove time and merges (the leaf sweep's
/// `r4_dkt` candidate).
/// ⭐ LEAF-RATE (2026-11-24, lane speed5-b4): rate 1/32 (start rate 5). READ (`v8l2_leaf_params-20261124.log`, measured leaves at
/// rates 1/4, 1/8, 1/16: 334,970 / 237,114 / 191,475 B): every halving of the rate buys more proven bits a query (Johnson), so fewer
/// queries in the leaf AND in every merge that verifies it; cons: the leaf's domain doubles (≈ 2× its commit on the payer's device,
/// after the tap), and a deeper tree (+1 level a query). Whether 1/32 keeps every fold grind inside the circuit's Bits row and the
/// two-adicity is NOT CONFIRMED: the sweep's r5_dkt_cap5_pow22 decides it.
/// ⭐ LEAF-RATE 1/64 TRIED AND REFUSED (2026-11-24): at start rate 6 the payer's leaf does not prove (`v8l2_r6_t1-20261124.log:505`, "stage
/// leaf: the leaf did not prove" — the two-adicity bound or a fold grind past its ceiling, NOT CONFIRMED which), so the leaf stays at 1/32.
pub const LEAF_PARAMS: usdm_decider::committed_air::CarrierParams = usdm_decider::committed_air::CarrierParams {
    start_rate: 5,
    regime: p3_whir::parameters::SecurityAssumption::JohnsonBoundDKT26,
    cap_height: LEAF_CAP_HEIGHT,
    pow_bits: LEAF_POW_BITS,
    // ⭐ LEAF-FOLD (2026-11-24): a first fold of 5 (32-value leaves, H12 path B) folds one more variable in the first round, so the leaf
    // runs one fewer WHIR round and one fewer query set — the merge's largest term (≈ 160 queries a leaf, ≈ 26 rows each). cons: the
    // first round's openings carry 2× the values (≈ +8 permutations a first-round query). NOT MEASURED: the sweep's ff5 candidate decides.
    // ⭐ 2026-11-24: fold 5 MEASURED (`v8l2_ff5_t1-20261124.log:508`): leaf 117,205 B, part 51,451 ms, the payer's leaf 14.6 s. Fold 6
    // MEASURED AND REFUSED (`v8l2_ff6_t1-20261124.log`): a smaller leaf (108,788 B) but the sixteen-merge 49,228 ms — its in-circuit fold
    // over 64 values a query took it to 161,669 rows (T = 2^18) — a part 103,839 ms, 2× fold 5's, while the aggregate binds
    first_fold: 5,
    // ⭐ LEAF-SEND 8 MEASURED AND REFUSED (2026-11-24, `v8l2_send8_t1-20261124.log:505`): the sixteen-merge over send-8 leaves is 224,213
    // rows (T = 2^18; 896,850 multiply-adds — a 256-coefficient evaluation at every final query), > 2× fold 5's 103,533: the send stays 6.
    ..crate::ssa_door::PARAMS
};

/// ⭐⭐ SOLSTICE LEAF-POW (design §9.19: a payment's leaf is both its link bytes and its merges' work) — the leaf's QUERY grinding bits.
/// READ (`whir/src/parameters/whir.rs:139-143`): the queries are sized for `security_level − pow_bits` and each round grinds the gap,
/// so every grinding bit removes query bits from every round — a smaller leaf AND fewer in-circuit queries in each merge that verifies
/// it. 22, two below the circuit's Bits ceiling (`ssa::NLOW` 24), because a round's grind rounds UP (`whir.rs` H12 note) and one past 24
/// has no program. cons: ≈ 2^22 hashes a round on the payer's device (≈ 0.25 s a round at the measured 1,012 ms for 2^24), after the
/// tap, off the spendable path. The saving is NOT MEASURED (the sweep's pow20/22/24 candidates decide it). FORMAT (Solstice).
/// ⭐ 2026-11-24: raised to the ceiling 24 at rate 1/32 — the queries are sized for 100 − 24 bits; a round's grind cannot exceed the
/// pow it was sized for (`whir.rs:281-282`: `security − min(query, combination error)`, the queries chosen so the query error covers
/// 100 − pow_bits), so no round grinds past 24. cons: ≈ 2^24 hashes a round on the payer (≈ 1 s a round, MEASURED 1,012 ms), after the tap.
pub const LEAF_POW_BITS: usize = 24;

/// ⭐⭐ SOLSTICE LEAF-CAP (design §9.18d: the leaf is a payment's link bytes, and P2(N) ≤ N × 400 KB/s / leaf bytes) — the Merkle cap
/// height of the payer's leaf. READ (the merge census, `measured-logs/v8l2_leaf_params-20261124.log` `[v8l2-census] merge of 4`): a
/// merge of four leaves walks 13,200 Merkle levels and 1,760 halvings (two a query), so a leaf is ≈ 220 queries and ≈ 3,300 siblings
/// of 32 B — 105,600 B of its 191,475 B. A cap of c saves 32 B × c a query and costs 32 B × (2^c − 1) a tree: at c = 5 and R trees,
/// 32 × (1,100 − 31 R) B ≈ 30 KB (≈ 16 %) at R = 5. R (the leaf's trees: the initial commitment and one a WHIR round) is NOT MEASURED;
/// nor is every tree's depth ≥ 5 (the MMCS refuses a cap past its tree) — the leaf sweep's build of this leaf decides both. cons: the
/// merge circuit hashes each leaf tree's cap once (2^c − 1 = 31 compressions a tree) and absorbs 8 × 31 more lanes a tree. FORMAT.
pub const LEAF_CAP_HEIGHT: usize = 5;

/// The WHIR parameters a tree node of `kind` is proven and verified under: every merge [`MERGE_PARAMS`], every other kind the
/// door's `PARAMS`. The one rule (§9.5): no site picks a node's parameters any other way.
#[must_use]
pub fn kind_params(kind: &Kind) -> usdm_decider::committed_air::CarrierParams {
    match kind {
        // ⭐ U1e-b: a span merge proves at the merge rate
        Kind::Merge(_) | Kind::SpanMerge(..) | Kind::SpanRef(_) | Kind::PartTie(_) | Kind::PartTieHeld(..) => {
            // the V8-M sweep's rate (test only: one exact-named test sets it, alone, and clears the merge programs it changes)
            #[cfg(test)]
            if let Some(p) = MERGE_PARAMS_FOR_TEST.with(std::cell::Cell::get) {
                return p;
            }
            MERGE_PARAMS
        }
        // ⭐ V8-W: the spend wrapper's one rate (its prover, its door and the canon leaf's in-circuit child read it)
        Kind::AbsenceWrap => crate::absence_u::WRAP_PARAMS,
        // ⭐ V8-L: a payment's leaf — the bytes a payment crosses its first link in (the push carries the tree + the leaf)
        Kind::Leaf(..) | Kind::LeafCanon(..) => {
            // the V8-L2 sweep's leaf parameters (test only: one exact-named test sets them, alone)
            #[cfg(test)]
            if let Some(p) = LEAF_PARAMS_FOR_TEST.with(std::cell::Cell::get) {
                return p;
            }
            LEAF_PARAMS
        }
        _ => crate::ssa_door::PARAMS,
    }
}

/// A node's PROGRAM, named by its shape: a leaf's by its class shape, a merge's by its children's. Every node of one kind
/// runs one program (statement values are loaded, never constants), so claims about it from many proofs fold into one.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Kind {
    /// (the spend gate's option shape bits, the cover arm's tags)
    Leaf(usize, usize),
    /// ⭐ A-F114 (B′): a leaf of the constant-node form (spend + absence wrapper + cover); the same key as [`Kind::Leaf`].
    LeafCanon(usize, usize),
    /// ⭐ A-F114 (B′): the admitted absence family's WRAP program (`absence_u::Family::wrap` at `ADMITTED_SPEND_SHAPE`), whose
    /// claims a canon leaf carries from its in-circuit verify of the wrapper.
    AbsenceWrap,
    /// ⭐ A-F114 (B′): the admitted family's stacked table (`absence_u::comb_program`), the kind of the wrapper's own
    /// deferred claim.
    AbsenceFamily,
    Merge(Vec<Kind>),
    /// V2: the block's LEDGER node — its tree ledger proof verified in circuit (`ledger_ssa::emit_tree_ledger_door`);
    /// (the output-notes root's lanes, the deletion-set root's lanes), the statement's shape.
    Ledger(usize, usize),
    /// ⭐ SOLSTICE V2-c: one block's fold (`span_fold_ssa::Mode::Block`) over this many payments (0 … `span_fold_ssa::PAY`),
    /// statement `block_fold_io`.
    BlockFold(usize),
    /// ⭐ SOLSTICE V3 WIDTH D5: one RECORD of a block folded as k records — (its payments, its role): role 1 a part below the
    /// last (its statement's root slot is its subtree io), role k ≥ 2 the last of k (it recombines its k − 1 siblings' carried
    /// subtree ios with its own, the ledger and the payouts above, against the header's root io).
    BlockPart(usize, usize),
    /// ⭐ SOLSTICE V2-c: a span's close (`span_fold_ssa::Mode::Close`), statement `span_close_io`.
    SpanClose,
    /// ⭐⭐ SOLSTICE SC9b: an EPOCH's last span's close, statement `span_fold_ssa::epoch_close_io` (its end state in public form, the
    /// epoch tree's root and the epoch's paying count).
    SpanCloseEpoch,
    /// ⭐ SOLSTICE SC8 R6b: a wide block part's LEDGER node that also verifies its pair lane's DA bundle in circuit
    /// (`da_ssa::emit_da_bundle_door`), its commitment bound to the statement's DA root — (onr lanes, dsr lanes, the lane's DA arity).
    LedgerDa(usize, usize, usize),
    /// ⭐⭐ SOLSTICE U1e-b: a SPAN MERGE (`span_merge`) over k shard span roots (their kinds, in shard order) and its SHAPE CODE — the
    /// span's position in its epoch, then per child per record the record's form and whether it carries a block root (the facts a
    /// node derives from the span's headers and that fix the program's rows); statement `span_merge::span_merge_statement`.
    SpanMerge(Vec<Kind>, Vec<usize>),
    /// ⭐⭐ SOLSTICE U1e-d: a span-merge SUBTREE named by its full kind's digest (`span_merge::as_ref`), so a node's kind names its
    /// children in 32 bytes each and the root's kind stays a function of the fan-in, never of k (a nested kind would carry every
    /// shard's span-root kind). Its program and its carried claims are registered under it when its parent's verifier builds it.
    SpanRef([u32; 8]),
    /// ⭐⭐ SOLSTICE SC9-PADS-TIE: a PART'S TIE (`pad_tie`) over its one child (the part's payments tree root): the body's slots
    /// bound to the tree with the selector a witness; statement `pad_tie::tie_io`.
    PartTie(Vec<Kind>),
    /// ⭐⭐ SOLSTICE OBJ-ROOM (docs/SC9-PADS-OBJECT-ROOM-DEEP-AUDIT-20261125.md): a part's tie whose last `held` slots are HELD — the
    /// dummy leaf, selector 0, effective preimage the dummy's, no pad check — so their lane cells carry the block's objects' tags.
    /// `PartTie` is the held = 0 shape (kept, so a part of no held slot proves exactly as before).
    PartTieHeld(Vec<Kind>, usize),
}

/// A claim about one program's preprocessed columns: every one of them at `y` is `v` (limbs as canonical u32).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProgClaim {
    pub kind: Kind,
    pub y: Vec<[u32; 4]>,
    pub v: Vec<[u32; 4]>,
}

/// A tree node's proof: the SSA proof, its kind, its statement digest, the program claims it carries about every kind
/// below it (folded: one a kind, in [`carried`] order) and the payments it covers.
/// ⛔⛔ THE SIMULATOR'S BOUND TREE DOUBLE (lane speed5-b4, 2026-11-29; AGENTS.md §5 SIMULATE FIRST: "if the simulator cannot show it,
/// the simulator is extended once (a prover double)"). MEASURED why (lane last20 on a join of this tree): the simulator proved every
/// Solstice block's payments root for real ("[agg] laid 1 root(s) over 31 payment(s) in 10913 ms"), so one swarm seed could not end in
/// its bound. With the double armed every tree node — leaf, ledger node, merge — is a NodeProof whose kind, io and payment count are the
/// REAL ones (computed natively: `leaf_io`, `ledger_io`, `merge_io_n`, every child's kind and io checked as the real merge checks them),
/// and whose proof bytes are a keyed hash of exactly those; [`verify_node_io_at`] keeps every comparison it makes against the header and
/// the statements and accepts only that marker in place of the WHIR proof. It PROVES NOTHING: the circuit relation is not checked.
/// Compiled only under the `sim-double` feature, which only the node crate's TEST builds enable (its dev-dependency; resolver 2), so no
/// release binary carries the switch. HONEST MESHES ONLY, as the template double (`with_template_double`): a rogue-prover simulation
/// never arms it. AI RESISTANT: (b) a test instrument; soundness is never claimed from it.
// The arm is PER THREAD, as the band double's is (`pouw::bound_pow::arm_on_this_thread`): the simulator arms its own step
// thread, so a test running beside it in the same test binary (a real-proof pin, a lying-prover pin) still proves and verifies
// for real. A double node read on a thread that is not armed meets the real verifier and is refused: the arm fails closed.
// The arm itself lives in `usdm_decider::sim_double` (2026-12-09), so the decider's Spartan double reads the same switch.

/// Arm or disarm the bound tree double on THIS thread (simulator tests only; `NetSim::with_agg_double` arms, its drop disarms).
/// Without the `sim-double` feature it does nothing, so a caller that hands the arm on to a worker thread (the simulator's step
/// threads, `budget_clock`'s off-lock jobs) needs no feature gate of its own and a release build carries no double.
pub fn arm_sim_double(on: bool) {
    usdm_decider::sim_double::arm(on);
}

/// Is the bound tree double armed on THIS thread? Always `false` without the `sim-double` feature. A thread that spawns a worker
/// reads this and arms the worker with it, so the work a simulated node hands off is judged as the double too.
#[must_use]
pub fn sim_double_armed() -> bool {
    sim_double()
}

/// Arm the double for EVERY thread of this process: a separate simulator process (the shipped wallet's `ui-harness`, started by
/// the netsim quick proofs with `USDM_SIM_DOUBLE=1`) proves on many threads of its own. Never set in a process that also runs
/// real-proof pins beside the simulator (the node's test binaries use the per-thread arm only). Without the feature: nothing.
pub fn arm_sim_double_process(on: bool) {
    usdm_decider::sim_double::arm_process(on);
}

#[inline]
fn sim_double() -> bool {
    usdm_decider::sim_double::armed()
}

/// Run `f` with this thread's tree double disarmed, then restore the arm. A cache shared by the whole process (the dummy
/// payment) is filled only with REAL proofs, whichever thread fills it first.
fn real_on_this_thread<T>(f: impl FnOnce() -> T) -> T {
    #[cfg(feature = "sim-double")]
    {
        let was = sim_double();
        arm_sim_double(false);
        let out = f();
        arm_sim_double(was);
        out
    }
    #[cfg(not(feature = "sim-double"))]
    {
        f()
    }
}

/// The double's marker: a keyed hash of the node's kind, io and payment count (a node for another kind, io or count is refused).
fn double_mark(kind: &Kind, io: &[u32; RATE], payments: usize) -> Vec<u8> {
    let mut h = blake3::Hasher::new_derive_key("MUSD sim-only tree double: a node (proves nothing)");
    h.update(&postcard::to_allocvec(kind).unwrap_or_default());
    for w in io {
        h.update(&w.to_le_bytes());
    }
    h.update(&(payments as u64).to_le_bytes());
    let mut out = b"SIMDBL-TREE".to_vec(); // never `MUSD…`: a chain object's magic
    out.extend_from_slice(h.finalize().as_bytes());
    out
}

/// Is `proof` the double's marker of a node of `kind`, `io` and `payments`? (A tie's double checks its children with it.)
pub(crate) fn is_double_mark(proof: &[u8], kind: &Kind, io: &[u32; RATE], payments: usize) -> bool {
    proof == double_mark(kind, io, payments).as_slice()
}

pub(crate) fn double_node(kind: Kind, io: [Fa4; RATE], payments: usize) -> Option<Vec<u8>> {
    let io = io.map(|x| x.as_canonical_u32());
    postcard::to_allocvec(&NodeProof { proof: double_mark(&kind, &io, payments), nvars: 0, kind, io, claims: Vec::new(), payments }).ok()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct NodeProof {
    pub proof: Vec<u8>,
    pub nvars: usize,
    pub kind: Kind,
    pub io: [u32; RATE],
    pub claims: Vec<ProgClaim>,
    pub payments: usize,
}

/// The kinds a node of `k` carries claims about: every kind strictly below it, sorted.
#[must_use]
pub fn carried(k: &Kind) -> Vec<Kind> {
    let mut set = std::collections::BTreeSet::new();
    match k {
        // ⭐ U1e-b: a span merge carries its children's claims exactly as a merge does
        Kind::Merge(ch) | Kind::SpanMerge(ch, _) | Kind::PartTie(ch) | Kind::PartTieHeld(ch, _) => {
            for c in ch {
                set.insert(c.clone());
                for d in carried(c) {
                    set.insert(d);
                }
            }
        }
        // ⭐ U1e-d: a named subtree carries what its full kind carries (registered with it)
        Kind::SpanRef(d) => {
            set.extend(crate::span_merge::ref_carried(d));
        }
        // a canon leaf verified one SSA proof in circuit and holds that proof's own deferred claim
        Kind::LeafCanon(..) => {
            set.insert(Kind::AbsenceWrap);
            set.insert(Kind::AbsenceFamily);
        }
        _ => {}
    }
    set.into_iter().collect()
}

pub(crate) fn u4(e: Ea4) -> [u32; 4] {
    let s: &[Fa4] = BasedVectorSpace::<Fa4>::as_basis_coefficients_slice(&e);
    [0, 1, 2, 3].map(|i| s[i].as_canonical_u32())
}
pub(crate) fn e4(v: &[u32; 4]) -> Ea4 {
    crate::door_ssa::ea(v.map(Fa4::from_u32))
}

/// One carrier door of a leaf: its door, its gate (permutation blocks inline), the bind and the gate's public lanes.
struct Part {
    door: CarrierDoor,
    gp: std::sync::Arc<GateProgram>,
    lay: GateInputs,
    bind: Vec<Fa4>,
    publics: Vec<Fa4>,
    /// The gate's option shape (the spend: bond, fee, claim tag, vault clock present, one bit each; 0 otherwise).
    shape_key: usize,
}

/// A carrier gate traced once per (class, shape): the trace depends on the shape alone, never on the statement's values
/// (its public values are program INPUTS), so the root check traces each class once, not once a payment.
fn traced(key: (u8, usize, usize, usize), f: impl FnOnce() -> Option<(GateProgram, GateInputs)>) -> Option<(std::sync::Arc<GateProgram>, GateInputs)> {
    type Cache = std::collections::HashMap<(u8, usize, usize, usize), (std::sync::Arc<GateProgram>, GateInputs)>;
    static C: std::sync::OnceLock<std::sync::Mutex<Cache>> = std::sync::OnceLock::new();
    let c = C.get_or_init(Default::default);
    if let Some(v) = c.lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(&key) {
        return Some(v.clone());
    }
    let (g, l) = f()?;
    let v = (std::sync::Arc::new(g), l);
    c.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(key, v.clone());
    Some(v)
}

fn base_lanes(v: &[Ea4]) -> Result<Vec<Fa4>, String> {
    v.iter()
        .map(|e| {
            let s: &[Fa4] = BasedVectorSpace::<Fa4>::as_basis_coefficients_slice(e);
            if s[1..].iter().any(|x| *x != Fa4::ZERO) {
                Err("a gate public value is not a base-field element".to_string())
            } else {
                Ok(s[0])
            }
        })
        .collect()
}

fn parts(st: &PaymentStatement) -> Result<Vec<Part>, String> {
    let params = CarrierParams::LIVE;
    let mut out = Vec::with_capacity(3);
    // the note spend (blinded committed)
    let sp = usdm_decider::gate_trace::note_spend_statement(st.c0, st.c1, st.nf, st.lc, st.d, st.t1, st.fee, st.fee_cm, st.hours, st.epoch).ok_or("the note spend's door refuses this statement")?;
    let n = sp.laid_shape.0 + 1;
    let w = sp.laid_shape.1;
    let g = &sp.gate;
    let shape_key = usize::from(g.bond_amount.is_some()) | usize::from(g.fee_amount.is_some()) << 1 | usize::from(g.tag1.is_some()) << 2 | usize::from(g.vault.is_some()) << 3 | usize::from(g.payment.is_some()) << 4;
    let (gp, lay) = traced((0, w, n, shape_key), || usdm_decider::gate_trace::spend_validity_program(&sp.gate, w, n)).ok_or("the spend gate does not trace")?;
    let round_len = Blinded { inner: sp.gate.clone() }.degree(n) + 2;
    out.push(Part { door: CarrierDoor { kind: DoorKind::Committed, blinded: true, shape: (n, w), params, round_len, next_cols: Vec::new() }, gp, lay, bind: sp.bind.clone(), publics: base_lanes(&sp.publics)?, shape_key });
    // the member leg (blinded chained) — the member form only; the canon form's input is proven by its wrapper
    if st.absence.is_none() {
    let t = MemberTuple { leaf_commit: st.member[0], binder: st.member[1], anchor: st.member[2], outs: st.member[3] };
    let mb = usdm_decider::gate_trace::member_statement(&t);
    let n = mb.laid_shape.0 + 1;
    let w = mb.laid_shape.1;
    let (gp, lay) = traced((1, w, n, 0), || usdm_decider::gate_trace::member_path_program(w, n)).ok_or("the member gate does not trace")?;
    let round_len = Blinded { inner: mb.gate.clone() }.degree(n) + 2;
    let next_cols = lay.shifted.clone();
    out.push(Part { door: CarrierDoor { kind: DoorKind::Chained, blinded: true, shape: (n, w), params, round_len, next_cols }, gp, lay, bind: mb.bind.clone(), publics: base_lanes(&mb.publics)?, shape_key: 0 });
    }
    // ⭐⭐ PRIV-1 (docs/PRIVACY-EVERY-LAYER-SPEC-20261126.md, DECIDED 1–2) — THE FIXED-ARITY PAYMENT: the canon form publishes
    // EXACTLY the spend gate's two publics, its epoch tag τ (`nf`) and its claim tag `t1`, and proves NO cover arm. READ why the
    // arm hid nothing: consensus admits one input a spend (node.rs:17782, multi-input refused), so its 6 decoy rows hid an input
    // count that is 1 by rule; a fixed shape hides the same by construction (BORROWED: Zcash Orchard's fixed actions). The two
    // tags are bound by the spend part's own bind (`SPEND_BIND_OFFSETS`), so the statement's tag list is a COPY of what the spend
    // proves and is refused when it says anything else (one source of truth). Speed: one in-circuit carrier verify less a leaf and
    // the 64,359 B cover carrier (SOLSTICE-VISA §9.10) gone from every payment. AI RESISTANT (a): the tags are the spend proof's
    // publics. FORMAT (Solstice: the canon leaf's parts and kind). The member form (before the switch) keeps its arm unchanged.
    if st.absence.is_some() {
        if st.tags.as_slice() != [st.nf, st.t1] {
            return Err("a canon payment publishes exactly its spend tag and claim tag".into());
        }
        return Ok(out);
    }
    // the cover arm (blinded chained) — the member form only
    let cv = usdm_decider::gate_trace::cover_statement(&st.tags).ok_or("the cover door refuses this tag set")?;
    let n = cv.laid_shape.0 + 1;
    let w = cv.laid_shape.1;
    let (gp, lay) = traced((2, w, n, 0), || usdm_decider::gate_trace::cover_or_spend_program(w, n)).ok_or("the cover gate does not trace")?;
    let round_len = Blinded { inner: cv.gate.clone() }.degree(n) + 2;
    let next_cols = lay.shifted.clone();
    out.push(Part { door: CarrierDoor { kind: DoorKind::Chained, blinded: true, shape: (n, w), params, round_len, next_cols }, gp, lay, bind: cv.bind.clone(), publics: base_lanes(&cv.publics)?, shape_key: 0 });
    Ok(out)
}

/// The committed door's sponge over base words (`PaddingFreeSponge<Perm16, 16, 8, 8>`), natively.
pub(crate) fn sponge_words(words: &[Fa4]) -> [Fa4; RATE] {
    use p3_symmetric::CryptographicHasher;
    // ⛔ A-F213 (lane eco, 2026-12-06): the sponge is BUILT ONCE. Every call drew the same permutation's round constants from the same
    // seed again (`new_from_rng_128` on `SmallRng(ssa::SEED)`, the constants `ssa::perm16` already keeps); MEASURED in run 49's fold
    // under the runtime lock (`span_chain::levels_of` → `sponge_words`): 11 of 44 samples were that construction. Built here exactly
    // as before, once: the same permutation, so every digest is unchanged (pinned by `sponge_words_built_once_is_the_same_sponge`).
    static H: std::sync::OnceLock<usdm_decider::hiding_decider::SpongeHash> = std::sync::OnceLock::new();
    H.get_or_init(|| {
        use rand::SeedableRng;
        let mut rng = rand::rngs::SmallRng::seed_from_u64(crate::ssa::SEED);
        usdm_decider::hiding_decider::SpongeHash::new(usdm_decider::hiding_decider::Perm16::new_from_rng_128(&mut rng))
    })
    .hash_iter(words.iter().copied())
}

/// The same sponge as SSA operations over addresses; returns the digest's lanes.
pub(crate) fn sponge_addrs(b: &mut Builder, words: &[Addr]) -> [Addr; RATE] {
    let mut st = [ZERO; 16];
    for chunk in words.chunks(RATE) {
        let mut inp = st;
        inp[..chunk.len()].copy_from_slice(chunk);
        st = b.perm(inp);
    }
    st[..RATE].try_into().expect("eight lanes")
}

fn leaf_words(ps: &[Part]) -> Vec<Fa4> {
    ps.iter().flat_map(|p| p.bind.iter().chain(&p.publics).copied()).collect()
}

/// Lanes a wrapper statement takes in the leaf (four digests of eight) and the family digests beside them (three of eight).
const CANON_STMT_WORDS: usize = 3 * RATE + 1; // ⭐ B4 layer 7: `[lc, c_end, R]` then the spent note's bucket β
/// ⭐⭐ SAT-PRIV step 3 — leg B's cross-bind `lc_b'`, after leg A's statement: B's wrapper states `[lc_b', c_end, R, β]` (A's `c_end`,
/// `R` and β: one carrier, one epoch, one key word a payment).
const CANON_B_WORDS: usize = RATE;
const CANON_DIGEST_WORDS: usize = 3 * RATE;

/// ⭐ A-F114 (B′) — the words a canon leaf binds beyond its parts: the wrapper's statement `[nf lanes, binder, lc, c_end, R]`
/// and the admitted family's three program digests (so a leaf checked against another family's digests states another io).
/// Refuses a statement whose wrapper does not speak for THIS spend: `binder` must be the spend's `nf` and `leaf_commit` its
/// `lc` (the same cross-bind the member tuple made, `member_transition::cross_binds`). `None` for the member form.
fn canon_words(st: &PaymentStatement) -> Result<Option<Vec<Fa4>>, String> {
    let Some(a) = st.absence else { return Ok(None) };
    // ⭐⭐ SAT-PRIV step 3: the payment's lc is `P(lc_a, lc_b')` — leg A's wrapper states `lc_a`, leg B's `lc_b'` — so a pair of wrappers
    // speaks for THIS spend only (both are public, random-looking for a dummy and a stamp alike)
    let Some(lc_b) = st.lc_b else { return Err("a canon payment states no leg B".into()) };
    if usdm_decider::whir_rec_block::payment_leaf_commit(&a[0], &lc_b) != st.lc {
        return Err("the wrappers' statements speak for another spend (P(lc_a, lc_b) is not its leaf commitment)".into());
    }
    let digests = canon_digests()?;
    let mut w: Vec<Fa4> = Vec::with_capacity(CANON_STMT_WORDS + CANON_B_WORDS + CANON_DIGEST_WORDS);
    for d in &a {
        for &x in d {
            let f = Fa4::from_u64(x);
            if u64::from(f.as_canonical_u32()) != x {
                return Err("a wrapper statement lane is not a canonical field element".into());
            }
            w.push(f);
        }
    }
    // ⭐ B4 layer 7: the wrapper states the spent note's bucket; the leaf states the one its published tag names (lane 0 =
    // β·2^BUCKET_SHIFT), so a wrapper proven under another bucket misses this io
    // ⭐ U1: lane 0 is the note's KEY WORD (24 bits, its bucket on top), stated as the entry's β word itself
    if st.nf[0] >= 1 << usdm_decider::whir_rec_block::KEY_WORD_BITS {
        return Err("the spend's tag is not in a key word's form".into());
    }
    w.push(Fa4::from_u64(st.nf[0]));
    // ⭐⭐ SAT-PRIV step 3: leg B's cross-bind, then the family digests
    for &x in &lc_b {
        let f = Fa4::from_u64(x);
        if u64::from(f.as_canonical_u32()) != x {
            return Err("leg B's cross-bind lane is not a canonical field element".into());
        }
        w.push(f);
    }
    w.extend(digests.iter().flat_map(|d| d.iter().copied()));
    Ok(Some(w))
}

/// ⭐ FAMILY-DIGESTS-CONST (lane speed5-tests, 2026-12-11) — the admitted absence family's three program digests, the only part of
/// the family a canon leaf's words read ([`canon_words`]). Unarmed (every release build, and every real-proof pin) they are the laid
/// family's own (`canon_family`, which also registers the family's programs for the real verifiers). Under the simulator's double (a
/// `sim-double` test build, the asking thread armed) they are [`CANON_FAMILY_DIGESTS`]: the same words, a constant of the compiled
/// circuit, held equal to the laid family's by `tests::canon_family_digests_const_is_the_laid_familys`, so the double reads them
/// without laying four programs. Nothing is stored and nothing accumulates: a constant in the binary. AI RESISTANT (b): a change to
/// the family's circuit that leaves the constant stale turns that pin red; release builds never read the constant.
/// MEASURED why (ecosystem run on 3b5eb5b2e): every quick proof's first fold spent 11.5–13.5 s (load 36) laying the family's
/// programs (`[kid-ops]` child nvars 4 ×3 and 13) through `dummy_preimage < leaf_preimage < canon_words`, for three digests.
fn canon_digests() -> Result<Vec<crate::absence_ssa::Lanes>, String> {
    #[cfg(feature = "sim-double")]
    if sim_double() {
        return Ok(CANON_FAMILY_DIGESTS.iter().map(|l| core::array::from_fn(|j| Fa4::from_u64(u64::from(l[j])))).collect());
    }
    Ok(canon_family()?.digests.clone())
}

/// The admitted family's digests as canonical words ([`canon_digests`]; held by `tests::canon_family_digests_const_is_the_laid_familys`).
#[cfg(feature = "sim-double")]
const CANON_FAMILY_DIGESTS: [[u32; RATE]; 3] = [
    [625_082_741, 1_407_550_619, 8_227_099, 1_919_826_189, 1_278_270_309, 651_797_010, 1_700_243_431, 1_866_708_821],
    [1_066_021_268, 1_789_737_486, 590_728_143, 877_424_063, 343_036_855, 55_350_783, 2_117_037_072, 1_567_339_020],
    [1_717_220_028, 1_836_523_986, 1_017_132_852, 1_065_939_322, 255_881_154, 1_214_937_152, 1_336_627_567, 1_751_907_696],
];

/// The admitted absence family, with its two programs registered under their kinds (once).
fn canon_family() -> Result<std::sync::Arc<crate::absence_u::Family>, String> {
    let fam = crate::absence_u::family(crate::absence_u::ADMITTED_SPEND_SHAPE)?;
    // ⭐ U1e-f: each checked apart (a trim may have dropped one and kept the other)
    if cached(&Kind::AbsenceWrap).is_none() {
        remember(&Kind::AbsenceWrap, fam.wrap.clone());
    }
    if cached(&Kind::AbsenceFamily).is_none() {
        remember(&Kind::AbsenceFamily, crate::absence_u::comb_program(&fam));
    }
    Ok(fam)
}

/// ⭐ SOLSTICE V2-b — a leaf's io PREIMAGE: exactly the words [`leaf_io`] absorbs (the parts' binds and publics, then the
/// canon form's words). The span fold program takes these as its witness, recomputes the io in circuit and reads each
/// payment's outputs, nullifier and claim tag at their fixed offsets in the spend bind ([`SPEND_BIND_OFFSETS`]), so an item the
/// fold admits is exactly a payment this leaf proved.
pub fn leaf_preimage(st: &PaymentStatement) -> Result<Vec<Fa4>, String> {
    let mut w = leaf_words(&parts(st)?);
    if let Some(c) = canon_words(st)? {
        w.extend(c);
    }
    Ok(w)
}

/// ⭐⭐ SOLSTICE SC9 (A-F130, docs/SOLSTICE-V3-WIDTH-DEEP-AUDIT-20261123.md "SC9 READ") — THE DUMMY PAYMENT: one fixed public canon
/// payment — a fixed public note spent against a fixed synthetic epoch, its spend carrier, cover and absence wrapper REAL proofs
/// of exactly that statement — and its leaf proof. Every part of a block is padded to `PART_PAYMENTS` leaves with it, so no
/// header or root kind states a real payment count; the fold treats an item whose leaf preimage is [`dummy_preimage`] as nothing.
/// A real payment never equals it (its tags are fresh, the dummy's tags are the dummy's). Proven ONCE a process (≈ one wrapper
/// plus one leaf, NOT MEASURED together; the leaf alone MEASURED 4.7 s) and cached; identical subtrees of it are cached too.
/// AI RESISTANT (a): every proof real; (b) the fold's skip is a public constant compare. `None` when a prover refuses (a build error).
#[must_use]
pub fn dummy_payment() -> Option<&'static (PaymentStatement, Vec<u8>)> {
    static D: std::sync::OnceLock<Option<(PaymentStatement, Vec<u8>)>> = std::sync::OnceLock::new();
    D.get_or_init(|| real_on_this_thread(build_dummy_payment)).as_ref()
}

/// The dummy payment's leaf preimage (its statement's, [`leaf_preimage`]). DUMMY-NATIVE: read from [`dummy_statement`], so a door that
/// only compares a preimage never proves the dummy.
#[must_use]
pub fn dummy_preimage() -> Option<&'static Vec<Fa4>> {
    static P: std::sync::OnceLock<Option<Vec<Fa4>>> = std::sync::OnceLock::new();
    let read = || dummy_statement().and_then(|st| leaf_preimage(st).ok());
    #[cfg(feature = "sim-double")]
    if sim_double() {
        static SIM: std::sync::OnceLock<Option<Vec<Fa4>>> = std::sync::OnceLock::new();
        return SIM.get_or_init(read).as_ref();
    }
    P.get_or_init(read).as_ref()
}

/// ⭐ WARM-OFF-LOCK (lane speed5-tests, 2026-12-09, A-F213's class) — build the process's native constants (the dummy's
/// statement and preimage: its synthetic epoch tree and the absence family's programs) ONCE, on a thread of their own, so the
/// first fold that reads them (`Node::strip_record_losers`, the template's padding) finds them built instead of building them
/// under the runtime lock. A reader that arrives first simply waits on the same `OnceLock` (never a second build). Idempotent:
/// the first call in a process spawns one thread, every later call does nothing. Nothing accumulates: one short-lived thread a
/// process. MEASURED why: a node's first fold held the lock 7,673 ms building these (cash-out quick proof, 2026-12-08), 3,048 ms
/// after BULK-IMT under a load of 54. AI RESISTANT (b): the values are the same public constants whichever thread builds them.
pub fn warm_process_constants() {
    static W: std::sync::Once = std::sync::Once::new();
    W.call_once(|| {
        // FAMILY-DIGESTS-SAVED: the warm thread takes its caller's double arm, so a simulator's warm reads the saved family digests
        // as its fold would (an unarmed warm laid the family the armed fold then waited on)
        let armed = sim_double();
        let _ = std::thread::Builder::new().name("constants-warm".into()).spawn(move || {
            arm_sim_double(armed);
            let _ = dummy_preimage();
        });
    });
}

/// ⭐⭐ DUMMY-NATIVE (lane o1, 2026-12-02) — THE DUMMY'S STATEMENT WITH NO PROOF: every public field the proven dummy states, built
/// natively from the same fixed witness by the one spelling [`dummy_parts`] (the spend's outputs read from its own row,
/// `whir_rec_block::note_spend_publics`). What every door that READS the dummy reads (its preimage, its leaf io in a tied part);
/// only a prover asks [`dummy_payment`] for the leaf proof. MEASURED why: `dummy_preimage` and the tie door reached the statement
/// through `dummy_payment`, which proves the spend, two wrappers and the leaf (the leaf alone 95 s on a loaded machine), so a
/// node's first own-block graft — under its runtime lock — proved the dummy: run 38's rigs held the lock 160-656 s and every RPC on
/// the node timed out. [`build_dummy_payment`] states exactly this statement and refuses a proof whose outputs are not its reading.
/// Work: one witness row and one synthetic epoch's hashes, once a process; no proof.
#[must_use]
pub fn dummy_statement() -> Option<&'static PaymentStatement> {
    #[cfg(feature = "sim-double")]
    if sim_double() {
        // Only the fixed public padding fixture has this close. Neither a
        // supplied epoch nor a prover can select it. Use independent cells
        // so the first simulated read cannot seed a real reader's state.
        static SIM: std::sync::OnceLock<Option<PaymentStatement>> = std::sync::OnceLock::new();
        return SIM.get_or_init(|| dummy_parts_with(|_, _| Some(((), PADDING_CLOSE))).map(|p| p.st)).as_ref();
    }
    static S: std::sync::OnceLock<Option<PaymentStatement>> = std::sync::OnceLock::new();
    S.get_or_init(|| dummy_parts().map(|p| p.st)).as_ref()
}

// The eight public words of step_g on the one fixed synthetic epoch
// below. Like CANON_FAMILY_DIGESTS, this is compiled only for simulation.
// The parity test rebuilds the epoch, checks every field of the statement
// and compares the whole preimage, including a changed-close control.
#[cfg(feature = "sim-double")]
const PADDING_CLOSE: Digest = [
    1_813_130_856, 1_909_469_908, 1_537_829_240, 1_076_697_052,
    656_883_541, 1_054_209_942, 769_512_812, 914_511_517,
];

/// The dummy's fixed public digests (the tests' digest rule at a seed range no fixture uses: 0x5C9 << 40 and up).
fn dummy_dig(i: u64) -> Digest {
    let seed = (0x5C9u64 << 40).wrapping_add(i);
    core::array::from_fn(|j| (seed.wrapping_mul(0x9E37_79B9).wrapping_add(j as u64 * 7919 + 1)) % 2_130_706_433)
}

/// The dummy's spend witness.
/// ⛔⭐ DUMMY-SEED-CONFLICT (lane speed5-b4, 2026-11-26) — THE EPOCH THE DUMMY STATES: past every epoch its own leaf checks (its
/// carrier proves the synthetic epoch 0 closed). MEASURED why: stated at 0, the dummy's own fold tag `τ₀` (which SC9 seeds into EVERY epoch tree,
/// `epoch_imt::EpochImt::new`, so a dummy loses at the fold) was the very key its epoch leaf must prove ABSENT from epoch 0's tree
/// (`[epoch-leaf] ⛔ entry 0 at slot 0: … its key IS in the slot's tag tree`). So the dummy leaf never proved, `dummy_subtree` was
/// None, and every padded block's payments root failed ("the payments root did not prove", the one-node rig, 1,181 slots).
/// Its leaf proves the key absent at EVERY one of its `LEAF_EPOCHS` slots: the active epoch 0 and the inactive ones after it
/// (`epoch_chain::native`: an inactive slot is epoch `last + 1 + …`). So the stated epoch must be one no slot checks:
/// `LEAF_EPOCHS` (MEASURED: stated at 1, slot 1 refused the same way, "entry 0 absent from slot 1's tag tree"). Its seeded tag is then
/// `τ_{LEAF_EPOCHS}` and its keys are `τ₀ … τ_{LEAF_EPOCHS−1}`. Nothing joins the dummy's epoch to a carrier: the leaf circuit does
/// not, and a dummy enters a tied part as a preimage, never as a statement a block's epoch join reads. FORMAT (Solstice: the
/// dummy's preimage).
pub const DUMMY_EPOCH: u64 = crate::epoch_chain::LEAF_EPOCHS as u64;

fn dummy_witness() -> usdm_decider::whir_rec_block::SpendValidityWitness {
    use usdm_decider::whir_rec_block::{NoteOwner, SpendValidityWitness, PROTOCOL_FEE_ATOMIC};
    let dig = dummy_dig;
    SpendValidityWitness {
        value_in: PROTOCOL_FEE_ATOMIC,
        owner: NoteOwner { ask: dig(1), nk: dig(2), seed: dig(3) },
        value_out: 0,
        fee: PROTOCOL_FEE_ATOMIC,
        lc_blind: dig(4),
        out0_value: 0,
        out0_opening: dig(5),
        out1_value: 0,
        out1_opening: dig(6),
    }
}

/// ⭐ SC9 — the dummy's SPEND CARRIER and its outputs `(proof, [c0, c1], nf, lc, t1)`, proven once a process. Needs no epoch tree
/// (so the epoch tree's seed, [`dummy_tags`], reads it with no recursion).
#[allow(clippy::type_complexity)]
fn dummy_spend() -> Option<&'static (Vec<u8>, [Digest; 2], Digest, Digest, Digest)> {
    static S: std::sync::OnceLock<Option<(Vec<u8>, [Digest; 2], Digest, Digest, Digest)>> = std::sync::OnceLock::new();
    S.get_or_init(|| {
        let w = dummy_witness();
        // ⛔ DUMMY-SEED-CONFLICT: the dummy states the epoch its carrier's end OPENS (`DUMMY_EPOCH`), as every real spend does
        let x = usdm_decider::whir_rec_block::NoteSpendExtras::plain(0).at_epoch(DUMMY_EPOCH);
        usdm_decider::whir_rec_block::prove_note_spend_bytes(&w, &x, dummy_dig(7), w.lc_blind, 0)
    })
    .as_ref()
}

/// ⭐⭐ DUMMY-NATIVE — the dummy spend's outputs `([c0, c1], nf, lc, t1)` with NO proof: the spend prover's own reading of its own row
/// (`whir_rec_block::note_spend_publics`) under exactly the inputs [`dummy_spend`] proves with. Every reader of the dummy's public
/// values reads these ([`dummy_tags`], [`dummy_parts`]); [`build_dummy_payment`] refuses a spend proof whose outputs differ.
#[allow(clippy::type_complexity)]
fn dummy_spend_publics() -> Option<&'static ([Digest; 2], Digest, Digest, Digest)> {
    static S: std::sync::OnceLock<Option<([Digest; 2], Digest, Digest, Digest)>> = std::sync::OnceLock::new();
    S.get_or_init(|| {
        let w = dummy_witness();
        let x = usdm_decider::whir_rec_block::NoteSpendExtras::plain(0).at_epoch(DUMMY_EPOCH);
        usdm_decider::whir_rec_block::note_spend_publics(&w, &x, w.lc_blind, 0)
    })
    .as_ref()
}

/// ⭐⭐ SC9 — THE DUMMY'S TWO FOLD TAGS (its spend tag `nf` and claim tag `t1`, the item `span_fold_ssa::BlockItems::from_payments`
/// makes of it): every epoch tree is SEEDED with them (`epoch_imt::EpochImt::new`), so every dummy conflicts at its first tag and
/// loses by the fold's own first-wins rule, natively and in the span proof alike — no tag, no output, no fee. `None` while the
/// dummy's spend carrier cannot be proven (a build error: the trees then stay unseeded, and no producer pads).
#[must_use]
pub fn dummy_tags() -> Option<&'static [[Fa4; RATE]; 2]> {
    static T: std::sync::OnceLock<Option<[[Fa4; RATE]; 2]>> = std::sync::OnceLock::new();
    T.get_or_init(|| {
        // DUMMY-NATIVE: the spend's own native reading, never its proof (every epoch tree a fold builds asks for these)
        let (_, nf, _, t1) = dummy_spend_publics()?;
        let ln = |x: &Digest| -> [Fa4; RATE] { core::array::from_fn(|i| Fa4::from_u64(x[i])) };
        Some([ln(nf), ln(t1)])
    })
    .as_ref()
}

/// ⭐⭐ SC9 — the ALL-DUMMY SUBTREE of `height` (2^height dummy leaves, `tree_of` over them, every merge absorbing a zero payout): a
/// constant node proof, built once a process from the one below (height 0 is the dummy's leaf). A padded part's dummy ranges, an
/// empty part and a quiet block's parts are these. `None` past `PART_HEIGHT` or when the dummy cannot be built.
#[must_use]
pub fn dummy_subtree(height: usize) -> Option<&'static Vec<u8>> {
    let double = sim_double();
    dummy_tree_cells()
        .get(height)?
        .get_or_init(|| {
            if height == 0 {
                if double {
                    // ⭐ DOUBLE-DUMMY-NATIVE (lane speed5-tests, 2026-12-09): the double's leaf states the dummy's kind and io from its
                    // NATIVE statement, exactly as `prove_leaf_at`'s double states any leaf — never from the real proof of the dummy
                    // (a spend, two wrappers and a leaf: MEASURED the whole 22 s wall of a UI quick proof, sampled 3,218 of 3,218 in
                    // `dummy_payment` under `prove_padded_parts`). Held to the real leaf by `dummy_native::
                    // the_double_dummy_leaf_is_the_real_dummy_leafs_kind_and_io`.
                    let st = dummy_statement()?;
                    return double_node(leaf_kind(st, &parts(st).ok()?), leaf_io(st).ok()?, 1);
                }
                return dummy_payment().map(|(_, leaf)| leaf.clone());
            }
            // ⭐ FAN4: built from the canonical height below (0 → 2 → 4 → 5), `arity_of_height` copies of it; a height that is no
            // canonical node's (1, 3) has none
            let ch = child_height(height);
            if up_height(ch) != height {
                return None;
            }
            let below = dummy_subtree(ch)?;
            let np: NodeProof = postcard::from_bytes(below).ok()?;
            let io = np.io.map(Fa4::from_u32);
            let c = arity_of_height(height);
            let t_m = std::time::Instant::now();
            let merged = prove_merge_nodes_n(&vec![(np.kind.clone(), io, below.clone()); c], &vec![[Fa4::ZERO; RATE]; pay_slots(c)]);
            eprintln!("[dummy] the all-dummy subtree at height {height} ({c}-way) {} in {} ms", if merged.is_some() { "proved" } else { "did not prove" }, t_m.elapsed().as_millis());
            if merged.is_none() {
                eprintln!("[dummy] ⛔ the all-dummy subtree did not merge at height {height}");
            }
            merged
        })
        .as_ref()
}

/// ⛔ A-F257 REDESIGN (lane eco, 2026-12-08, docs/AF257-ROOT-PREBUILD-DEEP-AUDIT-20261207.md "The redesign") — the all-dummy
/// subtrees' cells, one per height to `PART_HEIGHT`: real proofs, and the simulator's double nodes apart (an armed thread reads
/// only the second, so neither ever holds the other's kind of proof). [`dummy_subtree`] fills a cell by proving it;
/// [`seed_dummy_trees`] fills it from a saved file, only with a proof the root verifier accepts. A cell is filled once a process.
fn dummy_tree_cells() -> &'static [std::sync::OnceLock<Option<Vec<u8>>>] {
    static T: std::sync::OnceLock<Vec<std::sync::OnceLock<Option<Vec<u8>>>>> = std::sync::OnceLock::new();
    static TD: std::sync::OnceLock<Vec<std::sync::OnceLock<Option<Vec<u8>>>>> = std::sync::OnceLock::new();
    (if sim_double() { &TD } else { &T }).get_or_init(|| (0..=PART_HEIGHT).map(|_| std::sync::OnceLock::new()).collect())
}

/// What a saved dummy-trees file opens with: what it is and its layout's version.
pub const DUMMY_TREES_TAG: [u8; 16] = *b"MUSD-DUMMYTREES1";

/// ⛔ A-F257 REDESIGN — THE SAVED DUMMY TREES: every all-dummy subtree this process holds proven, as `(height, proof)` lowest
/// first, after [`DUMMY_TREES_TAG`]. A node writes it beside its state (`node::prebuild_root_constants`) so its next start reads
/// the proofs ([`seed_dummy_trees`]) instead of proving them again: MEASURED 177,463 ms of proving at every start (fd20 rig,
/// 2026-12-07, `[root-prebuild]`). Size: one leaf proof and the subtree proofs above it, a constant. `None` when none is proven.
#[must_use]
pub fn dummy_trees_file() -> Option<Vec<u8>> {
    let held: Vec<(u32, Vec<u8>)> = dummy_tree_cells()
        .iter()
        .enumerate()
        .filter_map(|(h, c)| Some((u32::try_from(h).ok()?, c.get()?.as_ref()?.clone())))
        .collect();
    if held.is_empty() {
        return None;
    }
    postcard::to_allocvec(&(DUMMY_TREES_TAG, held)).ok()
}

/// ⛔ A-F257 REDESIGN — WHICH PROOFS OF A SAVED DUMMY-TREES FILE HOLD, decided by the one verifier of a payments root: the proof
/// filed at height `h` is kept only when `h` is a canonical node height (one [`dummy_subtree`] builds: 0, 2, 4, 5) and
/// [`verify_root`] accepts it as the root of `2^h` copies of [`dummy_statement`] with no payouts. That is exactly what
/// [`dummy_subtree`] proves (`tree_of(2^h)` is its shape, every merge absorbing zero payouts), so a file from another build, a
/// torn write or a flipped byte is refused height by height, and a refused height is proven again as before.
/// Returns `(kept, refused heights)`; `Err` when the bytes are not such a file (its tag or its layout). Pure: writes nothing.
/// SOUND: the same verify a peer's root meets (kind, io, payment count, carried claims, the WHIR proof), never a weaker one.
/// SCALE: at most `PART_HEIGHT + 1` proofs, each bounded by `ROOT_MAX_BYTES` in the verify; a constant.
/// AI RESISTANT (a): a proof every node checks. A lying file gains nothing: what it holds is kept only if it verifies.
pub fn verified_dummy_trees(bytes: &[u8]) -> Result<(Vec<(usize, Vec<u8>)>, Vec<usize>), String> {
    let (tag, held): ([u8; 16], Vec<(u32, Vec<u8>)>) = postcard::from_bytes(bytes).map_err(|e| format!("not a dummy-trees file: {e}"))?;
    if tag != DUMMY_TREES_TAG {
        return Err("not a dummy-trees file: its tag".into());
    }
    let st = dummy_statement().ok_or("the dummy's statement did not build")?;
    let (mut kept, mut refused) = (Vec::new(), Vec::new());
    for (h, proof) in held {
        let h = h as usize;
        let canonical = h == 0 || (h <= PART_HEIGHT && up_height(child_height(h)) == h);
        if canonical && verify_root(&vec![st.clone(); 1 << h], &[], &proof) {
            kept.push((h, proof));
        } else {
            refused.push(h);
        }
    }
    Ok((kept, refused))
}

/// ⛔ A-F257 REDESIGN — fill this process's all-dummy subtree cells from a saved file: every height [`verified_dummy_trees`] keeps
/// whose cell is still empty. Returns `(seeded heights, refused heights)`. A cell already filled is left as it is.
pub fn seed_dummy_trees(bytes: &[u8]) -> Result<(Vec<usize>, Vec<usize>), String> {
    let (kept, refused) = verified_dummy_trees(bytes)?;
    let cells = dummy_tree_cells();
    let seeded = kept.into_iter().filter_map(|(h, p)| cells.get(h)?.set(Some(p)).ok().map(|()| h)).collect();
    Ok((seeded, refused))
}

/// ⭐ SC9 — the SLOT counts of a padded block of `k` parts: every part `PART_PAYMENTS` slots (its real payments, then the dummy).
#[must_use]
pub fn padded_counts(k: usize) -> Vec<usize> {
    vec![PART_PAYMENTS; k.max(1)]
}

/// ⭐⭐ DUMMY-NATIVE — everything the dummy's proofs are built over, built natively: its statement (the ONE spelling of it every
/// reader and the prover share) and the inputs its carrier and two wrappers prove from. No proof is made here.
struct DummyParts<E = crate::epoch_chain::EpochRec> {
    st: PaymentStatement,
    e: Vec<crate::absence_ssa::Entry>,
    c0: crate::absence_ssa::Lanes,
    ep: E,
    r: crate::absence_ssa::Lanes,
    nf_b: Digest,
    bl: Digest,
}

#[cfg(all(test, feature = "sim-double"))]
std::thread_local!(static DUMMY_EPOCH_BUILDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) });

fn dummy_parts() -> Option<DummyParts> {
    use crate::span_chain::{SpanRecord, EPOCH_FIXED_RECORDS, REC_LEAVES};
    dummy_parts_with(|c0, leaf| {
        // One synthetic epoch whose first record makes the dummy's note.
        #[cfg(all(test, feature = "sim-double"))]
        DUMMY_EPOCH_BUILDS.with(|n| n.set(n.get() + 1));
        let lanes = |i| dummy_dig(i).map(Fa4::from_u64);
        let rec = |i: u64| SpanRecord {
            index: i,
            tags: (0..256u64).map(|t| lanes(1_000_000 + i * 100_000 + t)).collect(),
            leaves: (0..REC_LEAVES as u64).map(|t| lanes(2_000_000 + i * 100_000 + t)).collect(),
        };
        let mut rs: Vec<SpanRecord> = (0..EPOCH_FIXED_RECORDS as u64).map(rec).collect();
        rs[0].leaves[3] = leaf;
        let ep = crate::epoch_chain::epoch_rec(&c0, &rs)?;
        let c = crate::absence_u::step_g(&c0, std::slice::from_ref(&ep))?;
        Some((ep, c.map(|x| u64::from(x.as_canonical_u32()))))
    })
}

// A proof requires a full EpochRec. An armed statement reader has no
// such record and cannot pass its result into the prover.
fn dummy_parts_with<E>(
    close: impl FnOnce(crate::absence_ssa::Lanes, crate::absence_ssa::Lanes) -> Option<(E, Digest)>,
) -> Option<DummyParts<E>> {
    // which step of the dummy did not build (fixed strings: the dummy is a public constant, so nothing secret is named)
    let named = |what: &str| -> Option<DummyParts<E>> {
        eprintln!("[dummy] ⛔ the dummy's statement did not build: {what}");
        None
    };
    use usdm_decider::whir_rec_block::{asset_note_cm, owner_opening, poseidon_pair, USDM_ASSET_TAG};
    let dig = dummy_dig;
    let w = dummy_witness();
    let d = dig(7);
    let Some((cms, nf, lc, t1)) = dummy_spend_publics().cloned() else { return named("its spend's row did not build") };
    // ⭐⭐ PRIV-1: a canon payment proves no cover arm; its tags are its spend's two
    let tags: Vec<Digest> = vec![nf, t1];
    let o =owner_opening(&poseidon_pair(w.owner.ask, w.owner.nk), &w.owner.seed);
    let leaf_d = asset_note_cm(w.value_in, USDM_ASSET_TAG, o);
    let ln = |x: &Digest| -> crate::absence_ssa::Lanes { core::array::from_fn(|i| Fa4::from_u64(x[i])) };
    let dn = |x: &crate::absence_ssa::Lanes| -> Digest { core::array::from_fn(|i| u64::from(x[i].as_canonical_u32())) };
    let nf_priv = usdm_decider::whir_rec_block::note_nullifier(&w.owner.nk, &leaf_d);
    let e = vec![(ln(&nf_priv), ln(&leaf_d), Fa4::from_u64(usdm_decider::whir_rec_block::seed_key_word(&w.owner.seed)))]; // ⭐ U1g': the seed's key word
    let c0 = ln(&dig(77));
    let (ep, c) = close(c0, ln(&leaf_d))?;
    let r = crate::span_chain::window_root(&[])?;
    // ⭐⭐ SAT-PRIV step 3: its leg B is a DUMMY (leg A pays F): the dummy's wrapper over the same carrier, epoch and key word; the
    // statement's lc is P(lc_a, lc_b')
    let lc_a = dn(&crate::absence_ssa::leaf_commit(&ln(&leaf_d), &ln(&nf_priv), &ln(&w.lc_blind)));
    let lc_b = usdm_decider::whir_rec_block::leg_b_commit(&w, None);
    if usdm_decider::whir_rec_block::payment_leaf_commit(&lc_a, &lc_b) != lc {
        return named("its spend's leaf commitment is not P(lc_a, lc_b)");
    }
    let (_seed_b, blind_b, _) = usdm_decider::whir_rec_block::leg_b(&w, None);
    let mut bl = [0u64; 8];
    bl[0] = 1;
    bl[1..].copy_from_slice(&blind_b);
    let nf_b = usdm_decider::whir_rec_block::leg_b_nullifier(&w, None);
    let st = PaymentStatement {
        c0: cms[0],
        c1: cms[1],
        nf,
        lc,
        d,
        t1,
        fee: w.fee,
        hours: 0,
        member: [[0; 8]; 4],
        tags,
        absence: Some([lc_a, c, dn(&r)]),
        epoch: DUMMY_EPOCH,
        fee_cm: usdm_decider::whir_rec_block::fee_commitment(w.fee, &w.lc_blind),
        lc_b: Some(lc_b),
    };
    Some(DummyParts { st, e, c0, ep, r, nf_b, bl })
}

/// ⭐ SC9 — THE DUMMY PAYMENT PROVEN: its spend carrier, epoch carrier, spend wrapper, dummy-leg wrapper and leaf, over exactly the
/// statement [`dummy_parts`] states (DUMMY-NATIVE: one spelling of it). A spend proof whose outputs are not that statement's native
/// reading is REFUSED here (the dummy never pads), so a door that reads the native statement and a prover that proves the dummy can
/// never disagree.
fn build_dummy_payment() -> Option<(PaymentStatement, Vec<u8>)> {
    let named = |what: &str| -> Option<(PaymentStatement, Vec<u8>)> {
        eprintln!("[dummy] ⛔ the dummy payment did not build: {what}");
        None
    };
    use crate::absence_u::{family, prove_epochs, prove_spend, Tail, ADMITTED_SPEND_SHAPE};
    let Some(p) = dummy_parts() else { return named("its statement did not build") };
    let Some((spend, cms, nf, lc, t1)) = dummy_spend().cloned() else { return named("its spend carrier did not prove") };
    if dummy_spend_publics() != Some(&(cms, nf, lc, t1)) {
        return named("its spend proof's outputs are not its native reading (DUMMY-NATIVE)");
    }
    let w = dummy_witness();
    let ln = |x: &Digest| -> crate::absence_ssa::Lanes { core::array::from_fn(|i| Fa4::from_u64(x[i])) };
    family(ADMITTED_SPEND_SHAPE).ok()?;
    let Some(carrier) = prove_epochs(&p.e, p.c0, &[false], std::slice::from_ref(&p.ep)) else { return named("its epoch carrier did not prove") };
    let held = Tail::held(p.r);
    let Some(wrapper) = prove_spend(&p.e, 0, &carrier, ln(&w.lc_blind), &held) else { return named("its spend wrapper did not prove") };
    let Some(wrapper_b) = crate::absence_u::prove_dummy_spend(&p.e, &carrier, ln(&p.nf_b), p.e[0].2, ln(&p.bl), p.r) else {
        return named("its dummy leg's wrapper did not prove");
    };
    let st = p.st;
    let t_leaf = std::time::Instant::now();
    let Some(leaf) = prove_leaf(&st, &spend, &wrapper, &wrapper_b) else { return named("its leaf did not prove") };
    eprintln!("[dummy] the dummy's leaf proved in {} ms", t_leaf.elapsed().as_millis());
    Some((st, leaf))
}

/// ⭐ SOLSTICE V2-b — where a payment's events sit in its leaf preimage: the spend part comes first and its bind is
/// `[domain, out0 (8), out1 (8), nullifier (8), leaf commit (8), clue (8), tag1 (8), clock (8), epoch (8)]`
/// (`whir_rec_block::note_spend_public_bind`): `(out0, out1, nullifier, tag1)` start at these words.
pub const SPEND_BIND_OFFSETS: (usize, usize, usize, usize) = (1, 9, 17, 41);

/// A MEMBER-form payment's constant-width tag set (`cover.rs TX_FIXED_NULLIFIER_COUNT`, before the switch; the leaf preimage's
/// length does not depend on it: the cover part's bind and publics are fixed-length, only its laid shape follows the width). A canon
/// payment publishes [`CANON_PAYMENT_TAGS`] (⭐⭐ PRIV-1).
pub const PAYMENT_COVER_TAGS: usize = 8;

/// ⭐ SOLSTICE V2-b — the length of a canon-form payment's leaf preimage (one fixed shape: fee, claim tag and clock always
/// present, no bond — `gate_trace::note_spend_statement`), read from a statement of that form, so no length is retyped.
/// `None` only if that form's doors refuse every statement (a build error, loud at first use).
#[must_use]
pub fn canon_leaf_len() -> Option<usize> {
    static L: std::sync::OnceLock<Option<usize>> = std::sync::OnceLock::new();
    *L.get_or_init(|| leaf_preimage(&canon_sample()).ok().map(|w| w.len()))
}

/// A statement of the one canon payment form (its values arbitrary, its SHAPE the chain's): what the io-only verifier
/// builds the leaf kind and program from.
fn canon_sample() -> PaymentStatement {
        let d = |i: u64| -> Digest { core::array::from_fn(|j| 1 + i * 16 + j as u64) };
        // ⭐⭐ SAT-PRIV step 3: lc is P(lc_a, lc_b') of the two legs' cross-binds
        let lc = usdm_decider::whir_rec_block::payment_leaf_commit(&d(3), &d(12));
        PaymentStatement {
            c0: d(0),
            c1: d(1),
            nf: { let mut x = d(2); x[0] = 0; x },
            lc,
            d: d(4),
            t1: d(5),
            fee: 1,
            hours: 0,
            member: [lc, d(6), d(7), d(8)],
            // ⭐⭐ PRIV-1: the canon form's two tags are the spend's own (`parts`)
            tags: vec![{ let mut x = d(2); x[0] = 0; x }, d(5)],
            absence: Some([d(3), d(9), d(10)]),
            epoch: 0,
            fee_cm: d(11),
            lc_b: Some(d(12)),
        }
}

/// ⭐⭐ PRIV-1 — the tags a canon payment publishes: its spend tag τ and its claim tag (`parts` refuses any other list), so the
/// fold's two tags a payment (`span_fold_ssa::BlockItems::from_payments`) are all it carries.
pub const CANON_PAYMENT_TAGS: usize = 2;

/// ⭐ SC3p — [`verify_block_root_io`] for a block of k PARTS with `counts[j]` payments each (`tree_of_parts`): the root's kind is the
/// parts shape's, its payments their sum. D5's consecutive counts give exactly today's check.
#[must_use]
pub fn verify_block_root_io_parts(io: &[Fa4; RATE], counts: &[usize], ledger_bind: usize, root: &[u8]) -> bool {
    let mut sizes = Vec::with_capacity(counts.len() + 2);
    sizes.push(ledger_bind);
    sizes.push(counts.len());
    sizes.extend_from_slice(counts);
    root_pass_or(root_pass_key(b"parts", io, &sizes, root), || {
        let Some(kind) = block_root_kind_parts(counts, ledger_bind) else { return false };
        verify_node_io(&kind, io, counts.iter().sum(), root)
    })
}

// ⛔⛔ A-F213 — THE FOLD'S PURE WORK IS DONE ONCE, AND OFF THE RUNTIME LOCK WHERE IT CAN BE (lane eco, 2026-12-06).
// MEASURED (run 49, candidate 0cdd49b56, macOS `sample` of rig node 0 in 8 s windows holding own-block grafts of 4,369 / 2,439 /
// 1,671 / 1,601 ms; samples kept at scratchpad/samples/n0-{9,12,15,19}.txt of that session): EVERY window's graft time was the
// canonical-record fold (`graft_mined_own_budgeted` → `fold_canonical_records`). Inside it, in every window: 213–400 samples in each
// of two or three `verify_block_root_tied` calls on the SAME block's root (`node::solstice_root_proves` from `respend_items`,
// `respend_decide_at_fold` and `applied_spend_count_at_fold`), a root the gossip pre-verifier had already verified OFF the lock
// (`Node::preverify_block` → `spend_evidence::block_spends_are_evidenced` → `solstice_root_proves`). (Window 9's other 1,335 samples
// laid a block shape's merge programs the first time this process met that shape — `[mem-attr]` program cache 11 → 13 programs,
// 9 MB of its 1 GiB bound, so never a trim — a one-time cost the program cache already memoizes; not this cache's work.)
// THE BORROWED SHAPE: Bitcoin Core's script-execution cache (`g_scriptExecutionCache`, validation.cpp `CheckInputScripts`): a check
// that passed once off the critical path is remembered under a cryptographic key over EVERY input it read, and the block connect
// under `cs_main` reads the key instead of running the check again. ONLY A PASS IS REMEMBERED: a refusal is computed afresh every
// time, so no entry can refuse anything, and nothing is admitted that did not verify in full in this process.
// SOUND (a): the key is blake3 over a domain tag, the calling thread's simulator switch (a double's pass never stands for a real
// verify: `SIM_DOUBLE` is per thread), and every value the verify reads (io, sizes length-prefixed, root bytes length-prefixed);
// `kind_params` is a function of the kind, which these inputs fix. A different root, io, count or bind is a different key.
// AI RESISTANT (a): a lying prover's root is verified in full; its bytes name a key no pass wrote. A key collision needs a blake3
// collision (pillar 2's hash).
// SCALE: constant whatever the height: at most 4,096 keys (`ROOT_PASSES`, 32 B each, 128 KiB); a full table is emptied and refills (it is
// a cache: it decides nothing). After a restart the first fold of a block verifies it once, as before.
// A YEAR OF REORGS AND RESTARTS: nothing accumulates (bounded, process-local), nothing can disagree (a pure function's value), a
// restart empties it.
// The memo itself is `crate::pass_memo::PassMemo` (A-F265, 2026-12-07: the spend wrapper's memo was this mechanism's second
// special case, so both are one type).
static ROOT_PASSES: crate::pass_memo::PassMemo = crate::pass_memo::PassMemo::new(4096);

/// Root verifies this process ran in full (A-F213's meter): the cache's misses, the pin's meter and the node's `[mem-attr]` line,
/// never a decision.
#[must_use]
pub fn root_verify_runs() -> u64 {
    ROOT_PASSES.runs()
}

fn root_pass_key(door: &[u8], io: &[Fa4; RATE], sizes: &[usize], root: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("MUSD usdm-agg root pass v1: a block root that verified in this process");
    h.update(&(door.len() as u64).to_le_bytes());
    h.update(door);
    h.update(&[u8::from(sim_double())]);
    for x in io {
        h.update(&x.as_canonical_u32().to_le_bytes());
    }
    h.update(&(sizes.len() as u64).to_le_bytes());
    for s in sizes {
        h.update(&(*s as u64).to_le_bytes());
    }
    h.update(&(root.len() as u64).to_le_bytes());
    h.update(root);
    *h.finalize().as_bytes()
}

/// `verify()`'s answer for the inputs `key` names: `true` at once when they verified before in this process; otherwise `verify()`
/// runs and only a PASS is remembered.
fn root_pass_or(key: [u8; 32], verify: impl FnOnce() -> bool) -> bool {
    ROOT_PASSES.pass_or(key, verify)
}

/// A leaf's statement digest, natively from the payment's statement.
pub fn leaf_io(st: &PaymentStatement) -> Result<[Fa4; RATE], String> {
    let mut w = leaf_words(&parts(st)?);
    if let Some(c) = canon_words(st)? {
        w.extend(c);
    }
    Ok(sponge_words(&w))
}

/// A leaf's program (`carriers = None`: the statement-only build every verifier makes). `canon`: the canon form's words
/// ([`canon_words`]); its carriers are `[spend, wrapper, cover]`, and it also returns the claims the leaf carries.
fn leaf_builder(ps: &[Part], canon: Option<&[Fa4]>, carriers: Option<[&[u8]; 3]>) -> Result<(Builder, Vec<ProgClaim>), String> {
    let mut b = Builder::new();
    let mut words = leaf_words(ps);
    if let Some(c) = canon {
        words.extend_from_slice(c);
    }
    let io_v = if carriers.is_some() { sponge_words(&words) } else { [Fa4::ZERO; RATE] };
    let io = b.public_vals(&io_v);
    let vals = if carriers.is_some() { words.clone() } else { vec![Fa4::ZERO; words.len()] };
    let wa = b.load(&vals);
    let d = sponge_addrs(&mut b, &wa);
    for l in 0..RATE {
        b.assert_eq(Ext([d[l], ZERO, ZERO, ZERO]), Ext([io[l], ZERO, ZERO, ZERO]));
    }
    let mut k = 0usize;
    for (i, p) in ps.iter().enumerate() {
        let bind = &wa[k..k + p.bind.len()];
        k += p.bind.len();
        let pubs: Vec<Ext> = wa[k..k + p.publics.len()].iter().map(|&a| Ext([a, ZERO, ZERO, ZERO])).collect();
        k += p.publics.len();
        // the member form's parts and carriers are [spend, member, cover]; the canon form's parts are [spend] (⭐⭐ PRIV-1) and
        // its carriers [spend, wrapper], the wrapper verified below
        let ci = i;
        let refused_before = b.mismatch.is_some();
        emit_carrier_door(&mut b, &p.door, bind, &p.gp, &p.lay, &pubs, carriers.map(|c| c[ci]), &mut WhirOnSsa)?;
        if !refused_before && b.mismatch.is_some() {
            // which carrier the door refused first (0 the spend, 2 the cover): public structure only
            eprintln!("[leaf] ⛔ the first carrier the door refuses is carrier {ci} (part {i})");
        }
    }
    let Some(_) = canon else { return Ok((b, Vec::new())) };
    // ⭐ A-F114 (B′) — THE WRAPPER, VERIFIED IN CIRCUIT. Its statement is `io ‖ D0 ‖ D1 ‖ D2 ‖ claim digest`, exactly what
    // `absence_u::verify_spend` states natively: `io` the sponge of the bound wrapper statement, the digests the bound family
    // digests, and the claim digest the sponge of the wrapper's own deferred claim (loaded here, carried up as
    // `Kind::AbsenceFamily`). The in-circuit verify leaves claims about the wrap program (`Kind::AbsenceWrap`). Both kinds'
    // claims fold to one each and ride to the root, which checks them natively (`verify_tree`).
    let fam = canon_family()?;
    let ab = &wa[k..k + CANON_STMT_WORDS];
    k += CANON_STMT_WORDS;
    let lcb = &wa[k..k + CANON_B_WORDS];
    k += CANON_B_WORDS;
    let ds = &wa[k..k + CANON_DIGEST_WORDS];
    // ⭐⭐ SAT-PRIV step 3 — TWO WRAPPERS, ONE LOOP: leg A's under `[lc_a, c_end, R, β]` (carrier 1) and leg B's under `[lc_b', c_end, R, β]`
    // (carrier 2: the slot the member form's cover used), so the payment's two notes are each proven made and unspent (a DUMMY leg B's
    // wrapper is exempt inside its own ZK proof, `absence_u::prove_dummy_spend`) and nothing public tells a dummy from a stamp
    let bb: Vec<Addr> = lcb.iter().chain(&ab[RATE..]).copied().collect();
    let gate = ssa_gate_program().ok_or("the universal gate does not trace")?;
    let ny = fam.nvars + 2; // the family claim's point: nvars + KBITS
    let cl_len = 4 * (ny + crate::ssa::NFIXED);
    let mut groups: std::collections::BTreeMap<Kind, Vec<crate::fold_claims::Claim>> = std::collections::BTreeMap::new();
    for (words, slot) in [(ab, 1usize), (&bb[..], 2usize)] {
        let io_w = sponge_addrs(&mut b, words);
        let us: Option<crate::absence_u::USpend> = match carriers {
            Some(c) => Some(crate::absence_u::decode_spend(c[slot]).ok_or("a wrapper does not decode at its one wire size")?),
            None => None,
        };
        if us.as_ref().is_some_and(|u| u.shape != crate::absence_u::ADMITTED_SPEND_SHAPE) {
            return Err("a wrapper of a shape the leaf does not admit".into());
        }
        let cl_v: Vec<Fa4> = us.as_ref().map_or(vec![Fa4::ZERO; cl_len], |u| u.claim.lanes());
        if cl_v.len() != cl_len {
            return Err("a wrapper's claim is not the family's shape".into());
        }
        let cla = b.load(&cl_v);
        let cd = sponge_addrs(&mut b, &cla);
        let mut stmt: Vec<Addr> = io_w.to_vec();
        stmt.extend_from_slice(ds);
        stmt.extend_from_slice(&cd);
        // ⭐ V8-W: the wrapper is checked in circuit under ITS kind's parameters (the rate its prover and door use)
        let shape = ChildShape::of(&fam.wrap, &stmt).ok_or("the wrapper's statement is not its program's")?.at(kind_params(&Kind::AbsenceWrap));
        let d = emit_ssa_child(&mut b, &shape, &gate, us.as_ref().map(|u| &u.proof[..]), &mut WhirOnSsa)?;
        let ext = |j: usize| Ext([cla[4 * j], cla[4 * j + 1], cla[4 * j + 2], cla[4 * j + 3]]);
        groups.entry(Kind::AbsenceFamily).or_default().push(crate::fold_claims::Claim {
            point: (0..ny).map(ext).collect(),
            cols: crate::fold_claims::Cols::All,
            vals: (ny..ny + crate::ssa::NFIXED).map(ext).collect(),
        });
        let g = groups.entry(Kind::AbsenceWrap).or_default();
        g.push(crate::fold_claims::Claim { point: d.x.clone(), cols: crate::fold_claims::Cols::Bus, vals: d.fx.clone() });
        g.push(crate::fold_claims::Claim { point: d.r.clone(), cols: crate::fold_claims::Cols::All, vals: d.fr.clone() });
    }
    let with_values = carriers.is_some();
    let mut out = Vec::new();
    let mut out_lanes: Vec<Addr> = Vec::new();
    for (kind, claims) in &groups {
        let prog = cached(kind).ok_or("an absence program is not registered")?;
        let f = crate::fold_claims::emit_fold(&mut b, claims, prog.nvars, with_values.then_some(crate::fold_claims::FixedSrc::Rows(&prog.table)))?;
        let ev = |e: &Ext| u4(b.ext_val(*e));
        out.push(ProgClaim { kind: kind.clone(), y: f.y.iter().map(ev).collect(), v: f.v.iter().map(ev).collect() });
        for e in f.y.iter().chain(&f.v) {
            out_lanes.extend_from_slice(&e.0);
        }
    }
    // the leaf's statement, after its io: the digest of the claims it carries (a merge's shape)
    let cd_d = sponge_addrs(&mut b, &out_lanes);
    let vals: Vec<Fa4> = cd_d.iter().map(|&a| if with_values { b.val(a) } else { Fa4::ZERO }).collect();
    let st = b.public_vals(&vals);
    for l in 0..RATE {
        b.assert_eq(Ext([cd_d[l], ZERO, ZERO, ZERO]), Ext([st[l], ZERO, ZERO, ZERO]));
    }
    Ok((b, out))
}

/// Prove one payment's leaf from its three carriers (spend, member, cover). In the canon form (`st.absence`), `member` is
/// the spend's absence WRAPPER (`absence_u::prove_spend`, blinded), never its carrier.
#[must_use]
pub fn prove_leaf(st: &PaymentStatement, spend: &[u8], member: &[u8], cover: &[u8]) -> Option<Vec<u8>> {
    prove_leaf_at(st, spend, member, cover, None)
}

/// ⭐ V8-L — [`prove_leaf`] under `params` (the sweep measures each rate with it); `None`: the leaf kind's own (`kind_params`).
#[must_use]
pub fn prove_leaf_at(
    st: &PaymentStatement,
    spend: &[u8],
    member: &[u8],
    cover: &[u8],
    params: Option<usdm_decider::committed_air::CarrierParams>,
) -> Option<Vec<u8>> {
    // a leaf that does not prove names its step (the builders' own reason strings: no witness value, key or amount)
    let say = |step: &str, why: &str| eprintln!("[leaf] ⛔ the leaf did not prove: {step}: {why}");
    let ps = parts(st).map_err(|e| say("its parts", &e)).ok()?;
    let cw = canon_words(st).map_err(|e| say("its canon words", &e)).ok()?;
    if sim_double() {
        // the double: the leaf's real kind and io, its carriers present (the node's own doors verified them at admission)
        if spend.is_empty() || member.is_empty() || cover.is_empty() {
            return None;
        }
        return double_node(leaf_kind(st, &ps), leaf_io(st).ok()?, 1);
    }
    let (b, carried_claims) = leaf_builder(&ps, cw.as_deref(), Some([spend, member, cover])).map_err(|e| say("its builder", &e)).ok()?;
    if let Some(m) = b.mismatch.as_ref() {
        say("a carrier its door refuses", m);
        return None; // a carrier the door refuses has no leaf
    }
    if std::env::var("MONEROUSD_PROVE_PROGRESS").is_ok() {
        // DIGITAL-CASH-PRIVACY-REVIEWED: op counts by kind only; no value, witness or key (SOLSTICE V8-c 6c's design input).
        eprintln!("{}", crate::ssa::chain_census(&b));
    }
    let (rows, prog) = lay(&b).map_err(|e| say("its layout", &e)).ok()?;
    let cols = crate::ssa::execute(&b, &rows, &prog).map_err(|e| say("its execution", &format!("{e:?}"))).ok()?;
    // ⭐ V8-L: a leaf is proven under ITS kind's parameters (`kind_params`), which every verifier of it derives from the kind
    let kind = leaf_kind(st, &ps);
    let proof = crate::ssa_door::prove_at(&prog, cols, params.unwrap_or_else(|| kind_params(&kind)))?;
    let io = leaf_io(st).ok()?;
    if cached(&kind).is_none() {
        let (vb, _) = leaf_builder(&ps, cw.as_deref(), None).ok()?;
        remember(&kind, lay(&vb).ok()?.1);
    }
    postcard::to_allocvec(&NodeProof { proof, nvars: prog.nvars, kind, io: io.map(|x| x.as_canonical_u32()), claims: carried_claims, payments: 1 }).ok()
}

fn leaf_kind(st: &PaymentStatement, ps: &[Part]) -> Kind {
    if st.absence.is_some() {
        Kind::LeafCanon(ps[0].shape_key, st.tags.len())
    } else {
        Kind::Leaf(ps[0].shape_key, st.tags.len())
    }
}

/// ⭐ U1e-f — the bytes the program cache may hold before a trim drops what no fold step used since the last trim. A constant.
/// A program is `NFIXED × 2^nvars` field elements (`ssa::Program::fixed`), so the bound is in bytes, never in entries.
pub const PROGRAM_CACHE_BYTES: usize = 1 << 30;

/// ⭐ U1e-f — the program cache: every kind's statement-only program, built once, in TWO GENERATIONS. A lookup or an insert marks
/// an entry fresh; [`trim_program_cache`] — called only at a safe point, the start of a fold step, never inside a verification —
/// drops, once the cache holds more than [`PROGRAM_CACHE_BYTES`], every entry not fresh, then marks the rest not fresh. So the
/// kinds a long-lived node meets (one a span shape: a span root's kind names each record's count class and form) never grow its
/// RAM past the bound, and no verification ever finds a program it built moments before gone (it was fresh). A dropped kind is
/// rebuilt on its next use (every builder checks `cached` first). SCALE: ≤ PROGRAM_CACHE_BYTES plus one fold step's programs.
pub(crate) struct ProgramCache {
    map: std::collections::HashMap<Kind, (std::sync::Arc<Program>, bool)>,
    bytes: usize,
}

fn program_bytes(p: &Program) -> usize {
    p.held_bytes()
}

impl ProgramCache {
    fn get(&mut self, k: &Kind) -> Option<std::sync::Arc<Program>> {
        self.map.get_mut(k).map(|e| {
            e.1 = true;
            e.0.clone()
        })
    }

    fn insert(&mut self, k: Kind, a: std::sync::Arc<Program>) {
        self.bytes += program_bytes(&a);
        if let Some((old, _)) = self.map.insert(k, (a, true)) {
            self.bytes = self.bytes.saturating_sub(program_bytes(&old));
        }
    }

    #[cfg(test)]
    fn retain(&mut self, f: impl Fn(&Kind) -> bool) {
        self.map.retain(|k, _| f(k));
        self.bytes = self.map.values().map(|e| program_bytes(&e.0)).sum();
    }

    #[cfg(test)]
    fn clear(&mut self) {
        self.map.clear();
        self.bytes = 0;
    }

    fn trim(&mut self, max: usize) -> usize {
        if self.bytes <= max {
            return 0;
        }
        let before = self.map.len();
        self.map.retain(|_, e| e.1);
        for e in self.map.values_mut() {
            e.1 = false;
        }
        self.bytes = self.map.values().map(|e| program_bytes(&e.0)).sum();
        before - self.map.len()
    }
}

/// The statement-only program of every kind met so far, built once (a leaf's from any statement of its kind).
fn program_cache() -> &'static std::sync::Mutex<ProgramCache> {
    static C: std::sync::OnceLock<std::sync::Mutex<ProgramCache>> = std::sync::OnceLock::new();
    C.get_or_init(|| std::sync::Mutex::new(ProgramCache { map: std::collections::HashMap::new(), bytes: 0 }))
}

/// ⭐ U1e-f — TRIM the program cache and the span-ref registry at a safe point (the start of a fold step): past
/// [`PROGRAM_CACHE_BYTES`], every program no step used since the last trim is dropped. Returns how many were dropped.
/// ⛔ SOL-RAM-1 — the program cache's (bytes, programs), for the node's per-block memory attribution line.
#[must_use]
pub fn program_cache_census() -> (usize, usize) {
    let c = program_cache().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    (c.bytes, c.map.len())
}

/// ⛔ PHONE-RAM-2 (2026-11-27, docs/PROOF-STACK-WASTE-DEEP-AUDIT-20261127.md) — the cached programs' fixed words and the runs they
/// form (a run: equal consecutive words of one column), the input that sizes a run-length store of the fixed columns.
/// ⭐ PHONE-RAM (2026-11-27): MEASURED 160,989,184 words in 69,328,820 runs (m24 rig) refuted the run-length store; the cache now
/// keeps each program's laid rows (`ssa::FixedRows`), so this reports the dense words the cached programs stand for and the
/// row entries (rows + slots) that hold them.
#[must_use]
pub fn program_cache_runs() -> (usize, usize) {
    let c = program_cache().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut words = 0usize;
    let mut entries = 0usize;
    for (p, _) in c.map.values() {
        words += crate::ssa::NFIXED << p.nvars;
        entries += p.table.rows.len() + p.table.slots.len();
    }
    (words, entries)
}

pub fn trim_program_cache() -> usize {
    let dropped = program_cache().lock().unwrap_or_else(std::sync::PoisonError::into_inner).trim(PROGRAM_CACHE_BYTES);
    if dropped > 0 {
        crate::span_merge::trim_refs();
    }
    dropped
}

#[cfg(test)]
thread_local! {
    /// ⭐ V8-M (test only) — the merge parameters the sweep measures under; `None` is [`MERGE_PARAMS`].
    static MERGE_PARAMS_FOR_TEST: std::cell::Cell<Option<usdm_decider::committed_air::CarrierParams>> = const { std::cell::Cell::new(None) };
    /// ⭐ V8-L2 (test only) — the leaf parameters the leaf sweep measures under; `None` is [`LEAF_PARAMS`].
    static LEAF_PARAMS_FOR_TEST: std::cell::Cell<Option<usdm_decider::committed_air::CarrierParams>> = const { std::cell::Cell::new(None) };
}

/// ⭐ V8-M (test only) — forget every merge program (a merge's program embeds its children's verifier at their rate).
#[cfg(test)]
fn forget_merge_programs() {
    program_cache().lock().unwrap_or_else(std::sync::PoisonError::into_inner).retain(|k| !matches!(k, Kind::Merge(_)));
}

pub(crate) fn cached(k: &Kind) -> Option<std::sync::Arc<Program>> {
    program_cache().lock().unwrap_or_else(std::sync::PoisonError::into_inner).get(k)
}

/// ⭐ PHONE-RAM SPILL — drop a cached kind whose spilled table no longer reads back (its next use lays it again).
pub(crate) fn forget_kind(k: &Kind) {
    let mut c = program_cache().lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((old, _)) = c.map.remove(k) {
        c.bytes = c.bytes.saturating_sub(program_bytes(&old));
        // DIGITAL-CASH-PRIVACY-REVIEWED: a fixed string; a program kind is a public shape.
        eprintln!("[program-spill] ⛔ a cached program's spilled table no longer reads back: dropped, laid again on its next use");
    }
}

pub(crate) fn remember(k: &Kind, p: Program) -> std::sync::Arc<Program> {
    // ⭐ PHONE-RAM: a cached program keeps its rows only (every prover lays its own program fresh before proving)
    let a = std::sync::Arc::new(p.without_dense());
    program_cache().lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(k.clone(), a.clone());
    a
}

/// ⭐ KIND-WITHOUT-LAY (lane speed5-tests, 2026-12-11) — a leaf's KIND exactly as [`leaf_program`] answers it once its kind's
/// program is in the cache (its steady state on every node: `parts`, each carrier gate's door, then `leaf_kind`), with no program
/// built: what the simulator's double reads (`kind_io_paid` under `sim_double`, which verifies a node from its kind and io alone).
/// MEASURED why (ecosystem run on 8cbfbe9cc): the first fold of every quick proof laid the leaf and ledger programs on the fold
/// thread (`[kid-ops]` child nvars 4 ×3 and 13), 5.2–6.2 s a process, for a double that reads none of them. Held by
/// `tests::kind_without_lay_is_the_programs_kind_and_refuses_what_it_refuses` (whole-tree kind and io, armed against unarmed,
/// honest and malformed).
fn leaf_kind_checked(st: &PaymentStatement) -> Result<Kind, String> {
    let ps = parts(st)?;
    Ok(leaf_kind(st, &ps))
}

/// ⭐ KIND-WITHOUT-LAY — a ledger statement's KIND exactly as [`ledger_program`] answers it once cached (`ledger_kind`), with no
/// program built (see [`leaf_kind_checked`]).
fn ledger_kind_checked(ls: &LedgerStatement) -> Result<Kind, String> {
    Ok(ledger_kind(ls))
}

/// The statement-only program of a leaf of `st`'s kind.
fn leaf_program(st: &PaymentStatement) -> Result<(Kind, std::sync::Arc<Program>), String> {
    let ps = parts(st)?;
    let k = leaf_kind(st, &ps);
    if let Some(p) = cached(&k) {
        return Ok((k, p));
    }
    let cw = canon_words(st)?;
    let (b, _) = leaf_builder(&ps, cw.as_deref(), None)?;
    let (_, prog) = lay(&b)?;
    Ok((k.clone(), remember(&k, prog)))
}

/// A claim's base lanes, as the statement digest absorbs them (y then v, limb 0 first).
fn claim_lanes(c: &ProgClaim) -> Vec<Fa4> {
    c.y.iter().chain(&c.v).flat_map(|l| l.iter().map(|&x| Fa4::from_u32(x))).collect()
}

fn claims_digest(cs: &[ProgClaim]) -> [Fa4; RATE] {
    sponge_words(&cs.iter().flat_map(claim_lanes).collect::<Vec<_>>())
}

/// A child as its merge sees it: its kind and program, its statement (io, and for a merge its claims' digest), the
/// claims it carries, its proof.
struct Kid<'a> {
    kind: Kind,
    prog: std::sync::Arc<Program>,
    io: [Fa4; RATE],
    claims: Vec<ProgClaim>,
    proof: Option<&'a [u8]>,
}

/// ⭐ U1e-b (lane speed5-b4, 2026-11-24) — ONE CHILD VERIFIED IN CIRCUIT against a statement io already in the builder (`io`: loaded
/// by a tree merge, COMPUTED by a span merge from its witness): the child's carried claims loaded and hashed to its statement's second
/// half and queued to fold, its proof verified by the SSA child door, its program claims queued. `merge_builder`'s own child step,
/// lifted unchanged (the same ops in the same order, so every tree merge's program is byte-identical) so the span merge
/// (`span_merge`) verifies a child exactly as the parts tree does.
#[allow(clippy::too_many_arguments)]
pub(crate) fn emit_kid_at(
    b: &mut Builder,
    gate: &GateProgram,
    kind: &Kind,
    prog: &std::sync::Arc<Program>,
    io: &[Addr],
    claims: &[ProgClaim],
    proof: Option<&[u8]>,
    with_values: bool,
    groups: &mut std::collections::BTreeMap<Kind, Vec<crate::fold_claims::Claim>>,
) -> Result<(), String> {
    let z = |v: Fa4| if with_values { v } else { Fa4::ZERO };
    let mut stmt = io.to_vec();
    if !carried(kind).is_empty() {
        // the child's carried claims (a merge's, or a canon leaf's): loaded, hashed to its statement's second half,
        // then folded here
        let lanes: Vec<Fa4> = claims.iter().flat_map(claim_lanes).map(z).collect();
        let la = b.load(&lanes);
        let cd = sponge_addrs(b, &la);
        stmt.extend_from_slice(&cd);
        let mut off = 0usize;
        for (ck, c) in carried(kind).iter().zip(claims) {
            if &c.kind != ck {
                return Err("a child's claims are not its kind's".into());
            }
            let n = c.y.len();
            let ext = |i: usize| Ext([la[off + 4 * i], la[off + 4 * i + 1], la[off + 4 * i + 2], la[off + 4 * i + 3]]);
            let point: Vec<Ext> = (0..n).map(ext).collect();
            let vals: Vec<Ext> = (n..n + crate::ssa::NFIXED).map(ext).collect();
            off += 4 * (n + crate::ssa::NFIXED);
            groups.entry(ck.clone()).or_default().push(crate::fold_claims::Claim { point, cols: crate::fold_claims::Cols::All, vals });
        }
        if carried(kind).len() != claims.len() {
            return Err("a child carries another number of claims than its kind".into());
        }
    }
    let shape = ChildShape::of(prog, &stmt).ok_or("a child's statement is not its program's")?.at(kind_params(kind));
    let d = emit_ssa_child(b, &shape, gate, proof, &mut WhirOnSsa)?;
    let g = groups.entry(kind.clone()).or_default();
    g.push(crate::fold_claims::Claim { point: d.x.clone(), cols: crate::fold_claims::Cols::Bus, vals: d.fx.clone() });
    g.push(crate::fold_claims::Claim { point: d.r.clone(), cols: crate::fold_claims::Cols::All, vals: d.fr.clone() });
    Ok(())
}

/// ⭐ U1e-b — each kind's queued claims folded into one (`merge_builder`'s fold, lifted unchanged): the claims a merge carries and
/// their lanes (the statement's second half hashes them).
pub(crate) fn fold_kid_groups(
    b: &mut Builder,
    groups: &std::collections::BTreeMap<Kind, Vec<crate::fold_claims::Claim>>,
    with_values: bool,
) -> Result<(Vec<ProgClaim>, Vec<Addr>), String> {
    let mut out = Vec::new();
    let mut out_lanes: Vec<Addr> = Vec::new();
    for (kind, claims) in groups {
        let prog = cached(kind).ok_or("a child kind's program is not built")?;
        let f = crate::fold_claims::emit_fold(b, claims, prog.nvars, with_values.then_some(crate::fold_claims::FixedSrc::Rows(&prog.table)))?;
        let ev = |e: &Ext| u4(b.ext_val(*e));
        out.push(ProgClaim { kind: kind.clone(), y: f.y.iter().map(ev).collect(), v: f.v.iter().map(ev).collect() });
        for e in f.y.iter().chain(&f.v) {
            out_lanes.extend_from_slice(&e.0);
        }
    }
    Ok((out, out_lanes))
}

/// A merge's program over children of the given kinds; with values (`proofs` present), also the claims it carries.
fn merge_builder(kids: &[Kid<'_>], payouts: &[[Fa4; RATE]], with_values: bool) -> Result<(Builder, Vec<ProgClaim>), String> {
    let gate = ssa_gate_program().ok_or("the universal gate does not trace")?;
    let mut b = Builder::new();
    let z = |v: Fa4| if with_values { v } else { Fa4::ZERO };
    // per kind below: the claims to fold (built in circuit)
    let mut groups: std::collections::BTreeMap<Kind, Vec<crate::fold_claims::Claim>> = std::collections::BTreeMap::new();
    let mut ios: Vec<Addr> = Vec::new();
    for k in kids {
        let ioa = b.load(&k.io.map(z));
        ios.extend_from_slice(&ioa);
        emit_kid_at(&mut b, &gate, &k.kind, &k.prog, &ioa, &k.claims, k.proof, with_values, &mut groups)?;
    }
    // fold each kind's claims into one
    let (out, out_lanes) = fold_kid_groups(&mut b, &groups, with_values)?;
    // the statement: io = sponge(children's io ‖ payout) ([`merge_io`]: ⭐ prover market piece 3 — the merge prover's payout
    // opening, loaded and absorbed, so a swapped payout is another io and every proof above it refuses), then the claims' digest
    if payouts.len() != pay_slots(kids.len()) {
        return Err("a merge's payout openings are not one a share it pays (c − 1, or one for a lift)".into());
    }
    for payout in payouts {
        let pa = b.load(&payout.map(z));
        ios.extend_from_slice(&pa);
    }
    let io_d = sponge_addrs(&mut b, &ios);
    let cd_d = sponge_addrs(&mut b, &out_lanes);
    let vals: Vec<Fa4> = io_d.iter().chain(&cd_d).map(|&a| if with_values { b.val(a) } else { Fa4::ZERO }).collect();
    let st = b.public_vals(&vals);
    for l in 0..2 * RATE {
        let d = if l < RATE { io_d[l] } else { cd_d[l - RATE] };
        b.assert_eq(Ext([d, ZERO, ZERO, ZERO]), Ext([st[l], ZERO, ZERO, ZERO]));
    }
    Ok((b, out))
}

/// The statement-only program of a merge of children of these kinds.
fn merge_program(kinds: &[Kind], st_of: &dyn Fn(&Kind) -> Option<std::sync::Arc<Program>>) -> Result<std::sync::Arc<Program>, String> {
    let k = Kind::Merge(kinds.to_vec());
    if let Some(p) = cached(&k) {
        return Ok(p);
    }
    let kids: Vec<Kid<'_>> = kinds
        .iter()
        .map(|c| {
            let prog = st_of(c).ok_or("a child kind's program is not built")?;
            let claims = carried(c).into_iter().map(|kk| {
                let n = cached(&kk).map_or(0, |p| p.nvars);
                ProgClaim { kind: kk, y: vec![[0; 4]; n], v: vec![[0; 4]; crate::ssa::NFIXED] }
            }).collect();
            Ok(Kid { kind: c.clone(), prog, io: [Fa4::ZERO; RATE], claims, proof: None })
        })
        .collect::<Result<_, String>>()?;
    let (b, _) = merge_builder(&kids, &vec![[Fa4::ZERO; RATE]; pay_slots(kids.len())], false)?;
    let (_, prog) = lay(&b)?;
    Ok(remember(&k, prog))
}

/// The program with its statement values set (a verifier's build has zeros there).
/// ⛔ PHONE-RAM-2 step 1 (2026-11-27) — the program `prog` with its statement's public values set to `vals`, AS A VIEW: it borrows
/// the program's preprocessed columns and holds only its own public list. [`stated`] cloned the whole program for every verify
/// (`NFIXED × 2^nvars` words, ~72 MB a program MEASURED by `[mem-attr]`) to change a few public values; every verifier reads the
/// program through [`crate::ssa_door::ProgramView`] only, so the view gives the same answers with no copy.
/// SCALE: the public list a verify (bounded by the program's own statement), never the columns.
pub(crate) struct StatedView<'a> {
    prog: &'a Program,
    public: Vec<(crate::ssa::Addr, Fa4, u64)>,
}

impl crate::ssa_door::ProgramView for StatedView<'_> {
    fn nvars(&self) -> usize {
        self.prog.nvars
    }
    fn fixed_at(&self, x: &[Ea4]) -> Vec<Ea4> {
        self.prog.fixed_at(x)
    }
    fn public_sum(&self, rho: Ea4, beta: Ea4) -> Option<Ea4> {
        crate::ssa::public_sum_of(&self.public, rho, beta)
    }
    fn public_values(&self) -> Vec<Fa4> {
        self.public.iter().map(|p| p.1).collect()
    }
}

/// [`stated`] as a [`StatedView`]: the same public values, set by the same rule, over a borrowed program.
pub(crate) fn stated_view<'a>(prog: &'a Program, vals: &[Fa4]) -> StatedView<'a> {
    let mut public = prog.public.clone();
    for (i, a) in prog.statement.iter().enumerate() {
        for q in &mut public {
            if q.0 == *a {
                q.1 = vals[i];
            }
        }
    }
    StatedView { prog, public }
}

pub(crate) fn stated(prog: &Program, vals: &[Fa4]) -> Program {
    let mut p = prog.clone();
    for (i, a) in prog.statement.iter().enumerate() {
        for q in &mut p.public {
            if q.0 == *a {
                q.1 = vals[i];
            }
        }
    }
    p
}

/// The canonical tree over `n` payments: leaves in carried order, merged `arity_at(level)` at a time (4, 4, then 2), level by level.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Tree {
    Leaf(usize),
    Merge(Vec<Tree>),
    /// the block's ledger node `j` (V2; ⭐ V3 WIDTH: a block of k > 1 parts has k, one slot ledger a part, under one ledger
    /// tree — `block_tree`)
    Ledger(usize),
}

/// ⭐ V2 (spec LEVEL-AGGREGATE §15.5) — what a peer holds of a block's LEDGER statement: exactly the arguments the tree
/// ledger door's statement is built from (`tree_ledger::tree_ledger_stated(..).bind`, the seed commitment, the block
/// clock) and the roots' lane counts that fix its shape.
/// cons: none on state — nothing is written to disk; the ledger node's program is cached in RAM once per ledger SHAPE
/// (`Kind::Ledger(onr_len, dsr_len)`: one shape in production), f(fixed constants), never f(blocks or history).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LedgerStatement {
    pub bind: Vec<Fa4>,
    pub seed_commit: Digest,
    pub clock_h: u64,
    /// ⭐ PERFECT-CHAIN B4 — the ONE tag epoch the block states (every spend row's gate proved its tag for it)
    pub epoch: u64,
    pub onr_len: usize,
    pub dsr_len: usize,
    /// ⭐ SOLSTICE SC8 R6b — a wide block part's pair-lane DA commitment root (its eight words) and the lane's DA arity: the ledger node
    /// then verifies the lane's DA bundle in circuit and binds its commitment to these words (so the header's part DA root is
    /// proven a real codeword's for every node, no bundle downloaded). `None`: a one-part block (no DA door here).
    pub da_root: Option<([Fa4; RATE], usize)>,
}

/// The ledger node's statement words, in the order its program loads them: the bind, the seed commitment's lanes, the
/// clock, then (⭐ B4) the stated epoch's eight words (`whir_rec_block::epoch_words`).
fn ledger_words(ls: &LedgerStatement) -> Vec<Fa4> {
    let mut w = ls.bind.clone();
    w.extend(ls.seed_commit.iter().map(|&x| Fa4::from_u64(x)));
    w.push(Fa4::from_u64(ls.clock_h));
    w.extend(usdm_decider::whir_rec_block::epoch_words(ls.epoch).iter().map(|&x| Fa4::from_u64(x)));
    if let Some((root, _)) = ls.da_root {
        w.extend_from_slice(&root); // ⭐ SC8 R6b: the part's DA root, last
    }
    w
}

/// The ledger node's statement digest, natively from the ledger statement.
#[must_use]
pub fn ledger_io(ls: &LedgerStatement) -> [Fa4; RATE] {
    sponge_words(&ledger_words(ls))
}

/// The ledger node's program (`proof = None`: the statement-only build every verifier makes). The statement words are
/// LOADED and hashed to the public `io`, so every block of one ledger shape runs the same program.
fn ledger_builder(ls: &LedgerStatement, proof: Option<&[u8]>) -> Result<Builder, String> {
    ledger_builder_da(ls, proof, None)
}

fn ledger_builder_da(ls: &LedgerStatement, proof: Option<&[u8]>, da: Option<&usdm_decider::da_whir::DaBundle>) -> Result<Builder, String> {
    let plan = usdm_decider::tree_ledger::tree_ledger_plan(ls.onr_len, ls.dsr_len).ok_or("the ledger statement has no plan")?;
    let mut b = Builder::new();
    let words = ledger_words(ls);
    let io_v = if proof.is_some() { sponge_words(&words) } else { [Fa4::ZERO; RATE] };
    let io = b.public_vals(&io_v);
    let vals = if proof.is_some() { words.clone() } else { vec![Fa4::ZERO; words.len()] };
    let wa = b.load(&vals);
    let d = sponge_addrs(&mut b, &wa);
    for l in 0..RATE {
        b.assert_eq(Ext([d[l], ZERO, ZERO, ZERO]), Ext([io[l], ZERO, ZERO, ZERO]));
    }
    let nb = ls.bind.len();
    let lift = |a: Addr| Ext([a, ZERO, ZERO, ZERO]);
    // the step gate's publics: the seed commitment, the clock, the epoch's words (`gate_trace::tree_ledger_step_publics`)
    let step_publics: Vec<Ext> = wa[nb..nb + 2 * usdm_decider::poseidon2_compress::DIGEST_LANES + 1].iter().map(|&a| lift(a)).collect();
    let chain_publics = vec![Ext::ZERO]; // the expected challenge fold: the protocol's constant zero
    crate::ledger_ssa::emit_tree_ledger_door(&mut b, &plan, &wa[..nb], &step_publics, &chain_publics, proof, &mut WhirOnSsa)?;
    // ⭐ SC8 R6b: the part's pair-lane DA bundle verified in circuit, its commitment root equal to the statement's DA root words
    if let Some((_, nvars)) = ls.da_root {
        let root = crate::da_ssa::emit_da_bundle_door(&mut b, nvars, da)?;
        let at = wa.len() - RATE;
        for l in 0..RATE {
            b.assert_eq(Ext([root[l], ZERO, ZERO, ZERO]), Ext([wa[at + l], ZERO, ZERO, ZERO]));
        }
    }
    Ok(b)
}

fn ledger_kind(ls: &LedgerStatement) -> Kind {
    match ls.da_root {
        Some((_, nvars)) => Kind::LedgerDa(ls.onr_len, ls.dsr_len, nvars),
        None => Kind::Ledger(ls.onr_len, ls.dsr_len),
    }
}

fn ledger_program(ls: &LedgerStatement) -> Result<(Kind, std::sync::Arc<Program>), String> {
    let k = ledger_kind(ls);
    if let Some(p) = cached(&k) {
        return Ok((k, p));
    }
    let b = ledger_builder(ls, None)?;
    let (_, prog) = lay(&b)?;
    Ok((k.clone(), remember(&k, prog)))
}

/// Prove the block's ledger node from its tree ledger proof (`tree_ledger::prove_tree_ledger`'s bytes). `None` when the
/// proof is not one the ledger door accepts (it has no satisfying trace).
#[must_use]
pub fn prove_ledger_node(ls: &LedgerStatement, ledger_proof: &[u8]) -> Option<Vec<u8>> {
    prove_ledger_node_da(ls, ledger_proof, None)
}

/// ⭐ SC8 R6b — [`prove_ledger_node`] for a part whose statement names a DA root: `da` its pair lane's DA bundle (`da_whir::prove`'s
/// bytes). `None` when the bundle does not decode, its commitment is not the statement's, or a proof is refused.
#[must_use]
pub fn prove_ledger_node_da(ls: &LedgerStatement, ledger_proof: &[u8], da: Option<&[u8]>) -> Option<Vec<u8>> {
    let bundle: Option<usdm_decider::da_whir::DaBundle> = match da {
        Some(bytes) => Some(postcard::from_bytes(bytes).ok()?),
        None => None,
    };
    if sim_double() {
        if ledger_proof.is_empty() {
            return None;
        }
        let _ = bundle;
        return double_node(ledger_kind(ls), ledger_io(ls), 0);
    }
    // ⛔ TEMPLATE-SILENT-EXITS (lane speed5-tests, 2026-12-10, A-F307): a refused ledger node names WHY — MEASURED: with the real
    // prover every block of 31 pads was refused at `solstice_join_ledger` with no reason on any line (canonical_record_fold_tests and
    // 38 more red on green304). The reason is the circuit's own structural words (a row, a column, a door): no amount, key or note.
    let b = match ledger_builder_da(ls, Some(ledger_proof), bundle.as_ref()) {
        Ok(b) => b,
        Err(why) => {
            eprintln!("[ledger-node] ⛔ the ledger node's statement did not build: {why}");
            return None;
        }
    };
    if let Some(why) = &b.mismatch {
        eprintln!("[ledger-node] ⛔ the ledger proof does not satisfy its node's door: {why}");
        return None;
    }
    let (rows, prog) = lay(&b).ok()?;
    let cols = crate::ssa::execute(&b, &rows, &prog).ok()?;
    let proof = crate::ssa_door::prove(&prog, cols)?;
    ledger_program(ls).ok()?;
    let io = ledger_io(ls);
    postcard::to_allocvec(&NodeProof { proof, nvars: prog.nvars, kind: ledger_kind(ls), io: io.map(|x| x.as_canonical_u32()), claims: Vec::new(), payments: 0 }).ok()
}

/// The block's tree: the payments' canonical tree and the ledger node, merged once (a block of no payments: the ledger
/// node under one merge, so a block's root is always a merge).
#[must_use]
pub fn block_tree(n: usize) -> Tree {
    let l = ledger_tree(ledger_parts(n));
    match tree_of(n) {
        Some(t) => Tree::Merge(vec![t, l]),
        None => Tree::Merge(vec![l]),
    }
}

/// ⭐ SOLSTICE V3 WIDTH D5 — how many slot ledgers a block of `n` payments carries: one a part of `PART_PAYMENTS` (each slot ledger
/// is 128 rows = 32 spends × 4, `usdm_decider::slot_ledger::SLOT_LEDGER_ROWS`, a circuit constant), one for a block of ≤ 32.
#[must_use]
pub fn ledger_parts(n: usize) -> usize {
    n.div_ceil(PART_PAYMENTS).max(1)
}

/// ⭐ V3 WIDTH D5 — THE LEDGER TREE of k slot ledgers: the ledger node itself for k = 1 (today's block byte for byte), else
/// `tree_of` over `Ledger(0) … Ledger(k − 1)` — its merges UNPAID (`paid_merges`), so a block still pays exactly one proving share
/// a payment, and the block root stays `Merge[payments, L]`: everything that reads one ledger io at the top reads L's
/// ([`ledger_tree_io`]). SCALE: k ≤ 8 ledgers a block, k − 1 merges; no new circuit.
#[must_use]
pub fn ledger_tree(k: usize) -> Tree {
    if k <= 1 {
        return Tree::Ledger(0);
    }
    let mut level: Vec<Tree> = (0..k).map(Tree::Ledger).collect();
    while level.len() > 1 {
        let mut next = Vec::new();
        let mut it = level.into_iter().peekable();
        while it.peek().is_some() {
            next.push(Tree::Merge(it.by_ref().take(FAN_IN).collect()));
        }
        level = next;
    }
    level.pop().unwrap_or(Tree::Ledger(0))
}

/// ⭐ V3 WIDTH D5 — the io a block states for its ledger: L's ([`ledger_tree`] over `ls`, unpaid), `ledger_io(ls[0])` for one.
/// `None` for no statement or one whose program does not lay.
#[must_use]
/// ⭐ SOLSTICE SC8 R3 — the ledger tree's io from its LEAVES' ios alone (each part's `ledger_io`, part order): the same unpaid merges
/// [`ledger_tree_io`] takes over the statements, so a node that holds only some parts recombines the ledger root from the header's
/// per-part ledger ios. Equal to `ledger_tree_io` over the statements whose ios they are (pin `sc8r3_…`). `None` for none.
#[must_use]
pub fn ledger_tree_io_of_ios(ios: &[[Fa4; RATE]]) -> Option<[Fa4; RATE]> {
    fn go(t: &Tree, ios: &[[Fa4; RATE]]) -> Option<[Fa4; RATE]> {
        match t {
            Tree::Ledger(j) => ios.get(*j).copied(),
            Tree::Merge(cs) => {
                let kids: Vec<[Fa4; RATE]> = cs.iter().map(|c| go(c, ios)).collect::<Option<_>>()?;
                Some(merge_io(&kids, &[Fa4::ZERO; RATE]))
            }
            Tree::Leaf(_) => None,
        }
    }
    match ios {
        [] => None,
        [one] => Some(*one),
        _ => go(&ledger_tree(ios.len()), ios),
    }
}

pub fn ledger_tree_io(ls: &[LedgerStatement]) -> Option<[Fa4; RATE]> {
    match ls {
        [] => None,
        [one] => Some(ledger_io(one)),
        _ => kind_io_paid(&ledger_tree(ls.len()), &[], ls, &PayMap::new()).map(|x| x.1),
    }
}

/// ⭐ V3 WIDTH D5 — PROVE A BLOCK'S LEDGER TREE from its slot ledgers' node proofs (`prove_ledger_node`, part order): the node
/// itself for one, else the [`ledger_tree`]'s merges, each UNPAID (a zero opening), so the block root's last merge takes it as
/// its ledger child. Returns its kind, io and proof. `None` unless there is one node a statement.
#[must_use]
pub fn prove_ledger_tree(ls: &[LedgerStatement], nodes: &[Vec<u8>]) -> Option<(Kind, [Fa4; RATE], Vec<u8>)> {
    fn go(t: &Tree, ls: &[LedgerStatement], nodes: &[Vec<u8>]) -> Option<(Kind, [Fa4; RATE], Vec<u8>)> {
        match t {
            Tree::Ledger(j) => Some((ledger_kind(ls.get(*j)?), ledger_io(ls.get(*j)?), nodes.get(*j)?.clone())),
            Tree::Merge(cs) => {
                let kids: Vec<(Kind, [Fa4; RATE], Vec<u8>)> = cs.iter().map(|c| go(c, ls, nodes)).collect::<Option<_>>()?;
                let (k, io) = kind_io_paid(t, &[], ls, &PayMap::new())?;
                Some((k, io, prove_merge_nodes(&kids, &[Fa4::ZERO; RATE])?))
            }
            Tree::Leaf(_) => None,
        }
    }
    if ls.is_empty() || ls.len() != nodes.len() {
        return None;
    }
    go(&ledger_tree(ls.len()), ls, nodes)
}

/// A tree that holds ledger nodes and nothing else (L's merges: never paid).
fn ledgers_only(t: &Tree) -> bool {
    match t {
        Tree::Ledger(_) => true,
        Tree::Leaf(_) => false,
        Tree::Merge(cs) => cs.iter().all(ledgers_only),
    }
}

/// ⭐ PROVER MARKET PIECE 3 (docs/PROVER-PAYOUT-DEEP-AUDIT-20261123.md D1) — THE ONE MERGE IO: `sponge(children's io ‖ payout)`,
/// `payout` the 8-lane public opening of the merge prover's payout note (zero: no payout — a one-child merge, a span-proof
/// tree's merge). Every native site (`kind_io_paid`, `merged_kind_io`, `prove_merge_nodes`, `prove_merge_in_with`,
/// `span_fold_ssa::block_root_io`) and the circuit (`merge_builder`) spell it once, here.
#[must_use]
pub fn merge_io(child_ios: &[[Fa4; RATE]], payout: &[Fa4; RATE]) -> [Fa4; RATE] {
    merge_io_n(child_ios, std::slice::from_ref(payout))
}

/// ⭐ FAN4 — the merge io over `pay_slots(c)` payout openings: `sponge(children's io ‖ payout_1 ‖ … )`; one opening is [`merge_io`].
#[must_use]
pub fn merge_io_n(child_ios: &[[Fa4; RATE]], payouts: &[[Fa4; RATE]]) -> [Fa4; RATE] {
    let words: Vec<Fa4> = child_ios.iter().flatten().chain(payouts.iter().flatten()).copied().collect();
    sponge_words(&words)
}

/// A payment tree's payouts, by merge: `(height, first leaf)` → its prover's payout opening.
pub type PayMap = std::collections::HashMap<(usize, usize), [Fa4; RATE]>;

/// A node's `(height, first leaf)`: a leaf 0 and its index, the ledger 0 and `usize::MAX` (it is never a merge's first).
fn node_key(t: &Tree) -> (usize, usize) {
    match t {
        Tree::Leaf(i) => (0, *i),
        Tree::Ledger(j) => (0, usize::MAX - j), // distinct for each of a block's ledgers, never a merge's first leaf
        Tree::Merge(cs) => merge_key(&cs.iter().collect::<Vec<_>>()),
    }
}

/// The key of a merge over `cs`.
fn merge_key(cs: &[&Tree]) -> (usize, usize) {
    let ks: Vec<(usize, usize)> = cs.iter().map(|c| node_key(c)).collect();
    (up_height(ks.iter().map(|k| k.0).max().unwrap_or(0)), ks.iter().map(|k| k.1).min().unwrap_or(usize::MAX))
}

/// ⭐ D2 — the PAID merges of a tree in LEVEL ORDER (by height, then first leaf; the order `span_fold_ssa::block_root_io` walks):
/// every merge with two children. `block_tree(n)` has exactly n (n − 1 in `tree_of(n)`, one over the ledger), so a block pays
/// exactly the n proving shares its n payments put in the pool. A one-child merge (an odd level's tail) is paid nothing.
#[must_use]
pub fn paid_merges(t: &Tree) -> Vec<(usize, usize)> {
    fn go(t: &Tree, out: &mut Vec<(usize, usize)>) {
        if let Tree::Merge(cs) = t {
            for c in cs {
                go(c, out);
            }
            // ⭐ V3 WIDTH D5: a merge of ledgers only (the ledger tree's) is unpaid, so a block pays exactly n
            // ⭐ FAN4: a merge of c ≥ 2 children pays c − 1 shares, keyed (height, first leaf + j): j < c − 1 stays inside
            // the merge's own leaf range, so the keys stay distinct and their sort is still the level order
            // ⭐⭐ U1h-B8c-2: a merge BETWEEN THE PARTS (its leaves span more than one part: height past `PART_HEIGHT`, no ledger
            // child) is unpaid, so every paid merge lies inside one part — its payout rides that part and its leaf is derived in
            // the part's fold (`span_fold_ssa::payout_leaf`) — or is the block's TOP (the payments beside the ledger), worth one
            // share like any merge, derived in the last part's fold. ⭐ U1h-B8c-2b: a block's live payouts are bounded by its
            // winning payments, part by part (`span_fold_ssa::live_payouts`); a share no live payout claims is burned.
            let (h, first) = node_key(t);
            let top = cs.iter().any(ledgers_only);
            if cs.len() >= 2 && !ledgers_only(t) && (h <= PART_HEIGHT || top) {
                for j in 0..cs.len() - 1 {
                    out.push((h, first + j));
                }
            }
        }
    }
    let mut out = Vec::new();
    go(t, &mut out);
    out.sort_unstable();
    out
}

/// The last payment leaf under `t` (`None` for ledgers only).
fn last_leaf(t: &Tree) -> Option<usize> {
    match t {
        Tree::Leaf(i) => Some(*i),
        Tree::Ledger(_) => None,
        Tree::Merge(cs) => cs.iter().filter_map(last_leaf).max(),
    }
}

/// ⭐⭐ U1h-B8a — EVERY PAID MERGE'S PART, in level order: the paid key `(h, first + j)` of a merge (the share between its children j
/// and j + 1) belongs to the part holding the LAST LEAF of its child j — the merge's in-order position. Inside a part that is the
/// part itself; an upper merge of the parts tree sits between two parts and goes to the left one; the block's top (the payments
/// beside the ledger) to the last part. So a block's paid merges map onto its parts one-for-one with their payments: a full part of
/// `PART_PAYMENTS` carries exactly `PART_PAYMENTS` paid merges (its 31 and one boundary), and a part's payments' proving shares
/// fund exactly its payouts (part-local conservation, U1h-B8c). `None` when a merge's child has no payment leaf (a ledger-only
/// child is never a paid merge's left child). SCALE: one entry a paid merge of this ONE block (≤ `PART_PAYMENTS` × its parts) — the
/// producer lays and proves every one of them anyway; a node holding parts reads only its parts' slices (U1h-B8b).
#[must_use]
pub fn paid_merge_parts(counts: &[usize]) -> Option<Vec<((usize, usize), usize)>> {
    let tree = block_tree_parts(counts);
    let mut starts = Vec::with_capacity(counts.len());
    let mut at = 0usize;
    for c in counts {
        starts.push(at);
        at += c;
    }
    let part_of = |leaf: usize| -> Option<usize> { starts.partition_point(|s| *s <= leaf).checked_sub(1) };
    fn go(t: &Tree, part_of: &dyn Fn(usize) -> Option<usize>, out: &mut Vec<((usize, usize), usize)>) -> Option<()> {
        if let Tree::Merge(cs) = t {
            for c in cs {
                go(c, part_of, out)?;
            }
            if cs.len() >= 2 && !ledgers_only(t) {
                let (h, first) = node_key(t);
                for (j, c) in cs.iter().enumerate().take(cs.len() - 1) {
                    out.push(((h, first + j), part_of(last_leaf(c)?)?));
                }
            }
        }
        Some(())
    }
    let mut out = Vec::new();
    go(&tree, &part_of, &mut out)?;
    out.sort_unstable_by_key(|x| x.0);
    Some(out)
}

/// ⭐ U1h-B8a — part `j`'s payouts in level order: the entries of `payouts` (the block's, in level order) whose paid merge is part
/// `j`'s ([`paid_merge_parts`]). `None` unless `payouts` names exactly the block's paid merges.
#[must_use]
pub fn part_payouts(counts: &[usize], payouts: &[[Fa4; RATE]], j: usize) -> Option<Vec<[Fa4; RATE]>> {
    let parts = paid_merge_parts(counts)?;
    if parts.len() != payouts.len() {
        return None;
    }
    Some(parts.iter().zip(payouts).filter(|(x, _)| x.1 == j).map(|(_, p)| *p).collect())
}

/// The payout map of `t` from its payouts in level order (`paid_merges`). An EMPTY list is no payouts (every merge absorbs
/// zero: a span-proof tree, a fixture); any other list must name exactly the tree's paid merges, or `None`.
#[must_use]
pub fn pay_map(t: &Tree, payouts: &[[Fa4; RATE]]) -> Option<PayMap> {
    if payouts.is_empty() {
        return Some(PayMap::new());
    }
    let keys = paid_merges(t);
    (keys.len() == payouts.len()).then(|| keys.into_iter().zip(payouts.iter().copied()).collect())
}

/// The payout a merge over `cs` absorbs under `pay` (zero when unnamed: a one-child merge, or no payouts).
fn payout_of(pay: &PayMap, cs: &[&Tree]) -> Vec<[Fa4; RATE]> {
    if cs.len() < 2 {
        return vec![[Fa4::ZERO; RATE]];
    }
    let (h, first) = merge_key(cs);
    (0..cs.len() - 1).map(|j| pay.get(&(h, first + j)).copied().unwrap_or([Fa4::ZERO; RATE])).collect()
}

/// ⭐ SOLSTICE V3 WIDTH D5 (docs/SOLSTICE-V3-WIDTH-DEEP-AUDIT-20261123.md) — payments a RECORD holds: a block of n payments folds as
/// ⌈n / 32⌉ records, record j over payments 32j.. (`tree_of`'s level-5 nodes are exactly those subtrees: it pairs level by level).
pub const PART_PAYMENTS: usize = 32;
/// The height of a part's subtree in `tree_of` (2^5 = `PART_PAYMENTS`).
pub const PART_HEIGHT: usize = 5;

/// ⭐ D5 — a block's level-order payouts (`paid_merges(block_tree(n))`) split by record: part j's (its subtree's merges, height ≤
/// `PART_HEIGHT`, first leaf in 32j..32j+31, in level order), then the merges ABOVE the parts and the ledger merge (last). `None`
/// when `payouts` is neither empty nor one a payment. An empty list splits into empty lists (no payouts anywhere).
#[must_use]
/// ⭐ SOLSTICE SC3p — [`split_payouts`] for a block by PARTS (`block_tree_parts(counts)`): each paid merge at or below `PART_HEIGHT`
/// (inside one part: a part is lifted to that height when the block has more than one) to the part holding its first leaf, the
/// rest (the merges above the parts and the ledger merge) to `upper`, both in level order. An empty part gets none.
#[must_use]
pub fn split_payouts_parts(counts: &[usize], payouts: &[[Fa4; RATE]]) -> Option<(Vec<Vec<[Fa4; RATE]>>, Vec<[Fa4; RATE]>)> {
    let parts = counts.len().max(1);
    if payouts.is_empty() {
        return Some((vec![Vec::new(); parts], Vec::new()));
    }
    let (per, upper) = split_payout_indices(counts, payouts.len())?;
    Some((per.iter().map(|is| is.iter().map(|&i| payouts[i]).collect()).collect(), upper.iter().map(|&i| payouts[i]).collect()))
}

/// ⭐⭐ U1h-B8b — THE ONE SPLIT RULE of a block's level-order payout list by parts, as INDICES into a list of `len` entries: each paid
/// merge at or below `PART_HEIGHT` (but the top) to the part holding its first leaf, and the top above (the merges between parts are
/// unpaid), so the opening bytes and the opening lanes are split by the same rule. `None` when `len` is not the paid merges' count
/// of `block_tree_parts(counts)`. SCALE: one index a paid merge of this ONE block.
#[must_use]
pub fn split_payout_indices(counts: &[usize], len: usize) -> Option<(Vec<Vec<usize>>, Vec<usize>)> {
    let parts = counts.len().max(1);
    let tree = block_tree_parts(counts);
    let keys = paid_merges(&tree);
    if keys.len() != len {
        return None;
    }
    let top = node_key(&tree);
    // the first leaf of each part (an empty part's range is empty, so no key falls in it)
    let mut starts = Vec::with_capacity(counts.len());
    let mut at = 0usize;
    for c in counts {
        starts.push((at, at + c));
        at += c;
    }
    let mut per: Vec<Vec<usize>> = vec![Vec::new(); parts];
    let mut upper = Vec::new();
    for (i, (h, first)) in keys.into_iter().enumerate() {
        if (h, first) != top && h <= PART_HEIGHT {
            let j = starts.iter().position(|(a, b)| first >= *a && first < *b)?;
            per[j].push(i);
        } else {
            upper.push(i);
        }
    }
    Some((per, upper))
}

pub fn split_payouts(n: usize, payouts: &[[Fa4; RATE]]) -> Option<(Vec<Vec<[Fa4; RATE]>>, Vec<[Fa4; RATE]>)> {
    let parts = n.div_ceil(PART_PAYMENTS).max(1);
    if payouts.is_empty() {
        return Some((vec![Vec::new(); parts], Vec::new()));
    }
    let tree = block_tree(n);
    let keys = paid_merges(&tree);
    if keys.len() != payouts.len() {
        return None;
    }
    // the ledger merge is the tree's top, whatever its height (a block of ≤ 16 payments has its top at height ≤ 5)
    let top = node_key(&tree);
    let mut per: Vec<Vec<[Fa4; RATE]>> = vec![Vec::new(); parts];
    let mut upper = Vec::new();
    for ((h, first), p) in keys.into_iter().zip(payouts.iter().copied()) {
        if (h, first) != top && h <= PART_HEIGHT {
            per.get_mut(first / PART_PAYMENTS)?.push(p);
        } else {
            upper.push(p);
        }
    }
    Some((per, upper))
}

#[must_use]
pub fn tree_of(n: usize) -> Option<Tree> {
    if n == 0 {
        return None;
    }
    let mut level: Vec<Tree> = (0..n).map(Tree::Leaf).collect();
    let mut l = 0usize;
    while level.len() > 1 {
        let mut next = Vec::new();
        let mut it = level.into_iter().peekable();
        while it.peek().is_some() {
            next.push(Tree::Merge(it.by_ref().take(arity_at(l)).collect()));
        }
        level = next;
        l += 1;
    }
    level.pop()
}

/// ⭐ SOLSTICE SC3p (docs/SOLSTICE-V3-WIDTH-DEEP-AUDIT-20261123.md "SC3p FOUND") — A BLOCK'S PAYMENTS TREE BY PARTS: part j's `counts[j]`
/// payments (carried in part order, so part j's leaves are `Σ counts[..j]` onwards) form `tree_of(counts[j])`, LIFTED to the part
/// height `PART_HEIGHT` by one-child merges (each pays zero, as `tree_of` already lifts a short tail); the non-empty parts' subtrees
/// then pair level by level. An EMPTY part has no subtree (the header's counts say which). D5's consecutive form — every part full
/// but the last — is exactly `tree_of(n)` (pin `sc3p_parts_of_32_but_the_last_are_tree_of`), so today's blocks keep their tree.
/// `None` when every part is empty or a part holds more than `PART_PAYMENTS`.
#[must_use]
pub fn tree_of_parts(counts: &[usize]) -> Option<Tree> {
    fn shifted(t: Tree, by: usize) -> Tree {
        match t {
            Tree::Leaf(i) => Tree::Leaf(i + by),
            Tree::Merge(cs) => Tree::Merge(cs.into_iter().map(|c| shifted(c, by)).collect()),
            l @ Tree::Ledger(_) => l,
        }
    }
    if counts.iter().any(|c| *c > PART_PAYMENTS) {
        return None;
    }
    let mut level: Vec<Tree> = Vec::new();
    let mut at = 0usize;
    for &c in counts {
        if c == 0 {
            continue;
        }
        let mut t = shifted(tree_of(c)?, at);
        // a lone part is the whole tree (no lift: `tree_of(n)` of a one-part block is its own root, never lifted)
        if counts.iter().filter(|x| **x > 0).count() > 1 {
            while node_key(&t).0 < PART_HEIGHT {
                t = Tree::Merge(vec![t]);
            }
        }
        level.push(t);
        at += c;
    }
    if level.is_empty() {
        return None;
    }
    while level.len() > 1 {
        let mut next = Vec::new();
        let mut it = level.into_iter().peekable();
        while it.peek().is_some() {
            next.push(Tree::Merge(it.by_ref().take(FAN_IN).collect()));
        }
        level = next;
    }
    level.pop()
}

/// ⭐ SC3p — the block's whole tree by parts: [`tree_of_parts`] then its ledger tree (one slot ledger a part, empty parts' ledgers
/// quiet), as [`block_tree`] is for `tree_of(n)`.
#[must_use]
pub fn block_tree_parts(counts: &[usize]) -> Tree {
    let l = ledger_tree(counts.len().max(1));
    match tree_of_parts(counts) {
        Some(t) => Tree::Merge(vec![t, l]),
        None => Tree::Merge(vec![l]),
    }
}

/// A subtree's kind and statement digest, natively from the statements (building every program it meets).
fn kind_io(t: &Tree, st: &[PaymentStatement]) -> Option<(Kind, [Fa4; RATE])> {
    kind_io_with(t, st, &[])
}

/// [`kind_io`] over a tree that may hold the block's ledger node (`ls`, its statement).
fn kind_io_with(t: &Tree, st: &[PaymentStatement], ls: &[LedgerStatement]) -> Option<(Kind, [Fa4; RATE])> {
    kind_io_paid(t, st, ls, &PayMap::new())
}

/// [`kind_io_with`] under the payout map `pay` (each paid merge's io absorbs its prover's opening, [`merge_io`]).
fn kind_io_paid(t: &Tree, st: &[PaymentStatement], ls: &[LedgerStatement], pay: &PayMap) -> Option<(Kind, [Fa4; RATE])> {
    match t {
        Tree::Leaf(i) => {
            let s = st.get(*i)?;
            let k = if sim_double() { leaf_kind_checked(s).ok()? } else { leaf_program(s).ok()?.0 };
            Some((k, leaf_io(s).ok()?))
        }
        Tree::Ledger(j) => {
            let l = ls.get(*j)?;
            let k = if sim_double() { ledger_kind_checked(l).ok()? } else { ledger_program(l).ok()?.0 };
            Some((k, ledger_io(l)))
        }
        Tree::Merge(cs) => {
            let kids: Vec<(Kind, [Fa4; RATE])> = cs.iter().map(|c| kind_io_paid(c, st, ls, pay)).collect::<Option<_>>()?;
            let kinds: Vec<Kind> = kids.iter().map(|k| k.0.clone()).collect();
            // the program is laid for the real prover and verifier; the simulator's double reads none (as `merged_kind_io`)
            if !sim_double() {
                merge_program(&kinds, &|k| cached(k)).ok()?;
            }
            let ios: Vec<[Fa4; RATE]> = kids.iter().map(|k| k.1).collect();
            Some((Kind::Merge(kinds), merge_io_n(&ios, &payout_of(pay, &cs.iter().collect::<Vec<_>>()))))
        }
    }
}

/// ⭐⭐ SOLSTICE SC9-PADS-TIE — a payments tree's io from its LEAF IOS (`leaf_ios[i]` the io of leaf i: a payment's
/// [`leaf_io`], or the dummy's) under the payout map `pay` — exactly [`kind_io_paid`]'s io, with each leaf's io given instead of
/// derived from its statement, so the part's tie recomputes the io of a tree whose dummies it never names. `None` for a ledger
/// node or a leaf index past `leaf_ios`.
#[must_use]
pub fn tree_io_of_leaf_ios(t: &Tree, leaf_ios: &[[Fa4; RATE]], pay: &PayMap) -> Option<[Fa4; RATE]> {
    match t {
        Tree::Leaf(i) => leaf_ios.get(*i).copied(),
        Tree::Ledger(_) => None,
        Tree::Merge(cs) => {
            let ios: Vec<[Fa4; RATE]> = cs.iter().map(|c| tree_io_of_leaf_ios(c, leaf_ios, pay)).collect::<Option<_>>()?;
            Some(merge_io_n(&ios, &payout_of(pay, &cs.iter().collect::<Vec<_>>())))
        }
    }
}

/// ⭐⭐ SC9-PADS-TIE — the key `(height, first leaf)` of a merge over `cs` ([`merge_key`], for the tie's in-circuit walk).
#[must_use]
pub fn merge_key_of(cs: &[Tree]) -> (usize, usize) {
    merge_key(&cs.iter().collect::<Vec<_>>())
}

/// ⭐⭐ SC9-PADS-TIE — the last payment leaf of the merge a paid key `(h, first + j)` belongs to (its merge's whole range ends
/// there), or `None` for a key no merge of `t` pays.
#[must_use]
pub fn last_leaf_of_key(t: &Tree, key: (usize, usize)) -> Option<usize> {
    if let Tree::Merge(cs) = t {
        if cs.len() >= 2 {
            let (h, first) = node_key(t);
            if h == key.0 && key.1 >= first && key.1 < first + cs.len() - 1 {
                return last_leaf(t);
            }
        }
        return cs.iter().find_map(|c| last_leaf_of_key(c, key));
    }
    None
}

/// ⭐⭐ SC9-PADS-TIE — whether each of `t`'s paid merges (in [`paid_merges`]' level order) is LIVE under `w` front-packed real
/// leaves: its whole range real (its last leaf below `w`), the producer's own pay rule for a padded part (a merge over any dummy
/// leaf — an all-dummy range or a boundary merge — absorbs no opening, `node::padded_merge_source`). One bit a paid key.
#[must_use]
pub fn live_paid_merges(t: &Tree, w: usize) -> Vec<((usize, usize), bool)> {
    fn go(t: &Tree, w: usize, out: &mut std::collections::BTreeMap<(usize, usize), bool>) {
        if let Tree::Merge(cs) = t {
            for c in cs {
                go(c, w, out);
            }
            if cs.len() >= 2 {
                let live = last_leaf(t).is_some_and(|l| l < w);
                let (h, first) = node_key(t);
                for j in 0..cs.len() - 1 {
                    out.insert((h, first + j), live);
                }
            }
        }
    }
    let mut all = std::collections::BTreeMap::new();
    go(t, w, &mut all);
    paid_merges(t).into_iter().map(|k| (k, all.get(&k).copied().unwrap_or(false))).collect()
}

/// ⭐⭐ SC9-PADS-TIE — the payout map the tie's tree io takes: each paid merge's listed opening where the merge is live under `w`
/// ([`live_paid_merges`]), none (zero) where it is not. `openings` is the FULL list, one a paid merge in level order (the part's
/// listed openings never shrink with `w`). `None` when its length is not the tree's paid-merge count.
#[must_use]
pub fn tie_pay_map(t: &Tree, openings: &[[Fa4; RATE]], w: usize) -> Option<PayMap> {
    let live = live_paid_merges(t, w);
    (live.len() == openings.len()).then(|| live.into_iter().zip(openings.iter().copied()).filter(|((_, l), _)| *l).map(|((k, _), o)| (k, o)).collect())
}

/// Prove a merge of the subtrees `cs` (global leaf indices into `st`) from their node proofs.
/// ⭐ SOLSTICE V2-c — register the program of a kind laid outside this module (the span fold's two programs), once.
pub fn register_kind(k: &Kind, prog: Program) {
    if cached(k).is_none() {
        remember(k, prog);
    }
}

/// ⭐ SOLSTICE V2-c — a leaf node of a kind with no carried claims from its SSA proof and its io.
#[must_use]
pub fn node_of(kind: Kind, nvars: usize, proof: Vec<u8>, io: &[Fa4; RATE]) -> Option<Vec<u8>> {
    postcard::to_allocvec(&NodeProof { proof, nvars, kind, io: io.map(|x| x.as_canonical_u32()), claims: Vec::new(), payments: 0 }).ok()
}

/// ⭐ SOLSTICE V2-c — PROVE A MERGE of nodes given by their kinds, ios and node proofs (no statements): the span proof's tree
/// over its block roots, its block folds and its close. Each child's kind and io must be its node's own.
#[must_use]
pub fn prove_merge_nodes(children: &[(Kind, [Fa4; RATE], Vec<u8>)], payout: &[Fa4; RATE]) -> Option<Vec<u8>> {
    let pays = if children.len() == 2 { vec![*payout] } else { vec![[Fa4::ZERO; RATE]; pay_slots(children.len())] };
    prove_merge_nodes_n(children, &pays)
}

/// ⭐ FAN4 — [`prove_merge_nodes`] over up to [`MAX_FAN_IN`] children and their `pay_slots(c)` payout openings.
#[must_use]
pub fn prove_merge_nodes_n(children: &[(Kind, [Fa4; RATE], Vec<u8>)], payouts: &[[Fa4; RATE]]) -> Option<Vec<u8>> {
    if children.is_empty() || children.len() > MAX_FAN_IN || payouts.len() != pay_slots(children.len()) {
        return None;
    }
    let nodes: Vec<NodeProof> = children.iter().map(|c| postcard::from_bytes(&c.2).ok()).collect::<Option<_>>()?;
    if sim_double() {
        // the double: every child's kind and io checked as below, the merge's io natively
        for ((k, io, _), n) in children.iter().zip(&nodes) {
            if *k != n.kind || io.map(|x| x.as_canonical_u32()) != n.io {
                return None;
            }
        }
        let kinds: Vec<Kind> = children.iter().map(|c| c.0.clone()).collect();
        let io = merge_io_n(&children.iter().map(|c| c.1).collect::<Vec<_>>(), payouts);
        return double_node(Kind::Merge(kinds), io, nodes.iter().map(|n| n.payments).sum());
    }
    let mut kids = Vec::new();
    for ((k, io, _), n) in children.iter().zip(&nodes) {
        if *k != n.kind || io.map(|x| x.as_canonical_u32()) != n.io {
            return None;
        }
        kids.push(Kid { kind: k.clone(), prog: cached(k)?, io: *io, claims: n.claims.clone(), proof: Some(&n.proof[..]) });
    }
    let kinds: Vec<Kind> = kids.iter().map(|k| k.kind.clone()).collect();
    merge_program(&kinds, &|k| cached(k)).ok()?;
    let (b, claims) = merge_builder(&kids, payouts, true).ok()?;
    if b.mismatch.is_some() {
        return None;
    }
    let (rows, prog) = lay(&b).ok()?;
    let cols = crate::ssa::execute(&b, &rows, &prog).ok()?;
    let proof = crate::ssa_door::prove_at(&prog, cols, kind_params(&Kind::Merge(kinds.clone())))?;
    let io = merge_io_n(&kids.iter().map(|k| k.io).collect::<Vec<_>>(), payouts);
    postcard::to_allocvec(&NodeProof { proof, nvars: prog.nvars, kind: Kind::Merge(kinds), io: io.map(|x| x.as_canonical_u32()), claims, payments: nodes.iter().map(|n| n.payments).sum() }).ok()
}

/// ⭐ SOLSTICE V2-c — the merged kind and io of a list of `(kind, io)` leaves merged `FAN_IN` at a time (the shape
/// [`prove_merge_nodes`] is applied in), registering each merge's program on the way. `None` past a refused merge.
#[must_use]
pub fn merged_kind_io(leaves: &[(Kind, [Fa4; RATE])]) -> Option<(Kind, [Fa4; RATE])> {
    let mut level: Vec<(Kind, [Fa4; RATE])> = leaves.to_vec();
    if level.is_empty() {
        return None;
    }
    while level.len() > 1 {
        let mut next = Vec::new();
        for c in level.chunks(FAN_IN) {
            let kinds: Vec<Kind> = c.iter().map(|x| x.0.clone()).collect();
            // the program is registered for the real verifier (`verify_node_io_at` reads it from the cache); the simulator's double
            // reads only the kind, io and payments, so it never builds one (MEASURED 12-09: `seat`'s sampled wall was this build,
            // `merge_builder < emit_kid_at < emit_ssa_child`, once per new combination of span part kinds)
            if !sim_double() {
                merge_program(&kinds, &|k| cached(k)).ok()?;
            }
            next.push((Kind::Merge(kinds), merge_io(&c.iter().map(|x| x.1).collect::<Vec<_>>(), &[Fa4::ZERO; RATE])));
        }
        level = next;
    }
    level.pop()
}

/// ⭐ SOLSTICE V2-c — VERIFY a merged root over `leaves` (their kinds and ios, which the verifier derives itself) and the
/// payments they cover.
#[must_use]
pub fn verify_merged(leaves: &[(Kind, [Fa4; RATE])], payments: usize, root: &[u8]) -> bool {
    let Some((kind, io)) = merged_kind_io(leaves) else { return false };
    verify_node_io(&kind, &io, payments, root)
}

/// ⭐ SOLSTICE V2-j (3) — the kind of a canon block root over `payments` payments and its ledger node (`block_tree`: the
/// payments' tree, then the ledger), its programs registered. The ledger's shape is production's one shape: the roots' eight
/// lanes each (`note_transition::roots`) and a bind of `ledger_bind` words (the header names it).
#[must_use]
pub fn block_root_kind(payments: usize, ledger_bind: usize) -> Option<Kind> {
    if payments == 0 {
        return None;
    }
    let sts = vec![canon_sample(); payments];
    let ls = LedgerStatement { bind: vec![Fa4::ZERO; ledger_bind], seed_commit: [0; 8], clock_h: 0, epoch: 0, onr_len: RATE, dsr_len: RATE, da_root: None };
    // ⭐ V3 WIDTH D5: one ledger statement of the shape a part (every part's bind is the header's one length)
    kind_io_with(&block_tree(payments), &sts, &vec![ls; ledger_parts(payments)]).map(|x| x.0)
}

#[cfg(all(test, feature = "sim-double"))]
std::thread_local! {
    static SAMPLE_PART_BUILDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// ⭐ ROOT-COST-1 (2026-11-27) — the kinds of a part tree's top-level children (the subtrees its top merge has, FAN8: 4 × 8), from
/// the canonical sample: what a tie verifies in place of the part root.
#[must_use]
pub fn part_child_kinds() -> Option<Vec<Kind>> {
    let derive = || -> Option<Vec<Kind>> {
        #[cfg(all(test, feature = "sim-double"))]
        SAMPLE_PART_BUILDS.with(|n| n.set(n.get() + 1));
        let t = tree_of(PART_PAYMENTS)?;
        let Tree::Merge(top) = &t else { return None };
        let samples = vec![canon_sample(); PART_PAYMENTS];
        top.iter().map(|c| kind_io(c, &samples).map(|(k, _)| k)).collect()
    };
    // This sample depends only on the compiled part width and canonical form. Keep one
    // simulator copy. The unarmed path must still load the real programs. Counts, held
    // slots, statements and ledger data are handled by the caller on every block.
    #[cfg(feature = "sim-double")]
    if sim_double() {
        static CHILDREN: std::sync::OnceLock<Option<Vec<Kind>>> = std::sync::OnceLock::new();
        return CHILDREN.get_or_init(derive).clone();
    }
    derive()
}

/// ⭐⭐ SOLSTICE SC9-PADS-TIE — THE KIND OF A TIED BLOCK'S ROOT over `k` padded parts: each part its TIE over a full part's tree
/// (`pad_tie::tie_kind` of `tree_of(PART_PAYMENTS)`'s canon kind: every padded part has that one kind), the ties merged `FAN_IN` at a
/// time unpaid (`span_fold_ssa::recombine_io`'s pairing), then `[that, the ledger tree]` (`block_tree_parts`' top). A function of
/// `k` and the ledger bind alone, so a verifier derives it from the header. `None` for no part or a program that does not lay.
#[must_use]
/// ⭐⭐ OBJ-ROOM: `held` is part 0's held slots (`pad_tie::TieInputs::held`, the header's `solstice_held`); every other part holds none.
pub fn block_root_kind_tied(k: usize, ledger_bind: usize, held: usize) -> Option<Kind> {
    if k == 0 {
        return None;
    }
    // ⭐ ROOT-COST-1: a tie verifies its part tree's top-level children directly (`pad_tie::TieInputs::children`)
    // the tie and merge programs are laid for the real prover and verifier; the simulator's double proves a tie
    // (`pad_tie::double_tie`) and verifies a node (`verify_node_io_at`) from kinds and ios alone, so it lays none. MEASURED 12-09
    // (`sample` of the slash quick proof): each new `held` count laid a tie program and every merge above it on the producer
    // thread, 7-8 s at the first block carrying an object (`complete_produce_job < warm_block_root < root_of_block < here`)
    let lay = !sim_double();
    let part = part_child_kinds()?;
    if lay {
        crate::pad_tie::tie_program(&part, 0).ok()?;
        crate::pad_tie::tie_program(&part, held).ok()?;
    }
    let mut level: Vec<Kind> = (0..k).map(|j| crate::pad_tie::tie_kind(&part, if j == 0 { held } else { 0 })).collect();
    while level.len() > 1 {
        level = level
            .chunks(FAN_IN)
            .map(|c| {
                if lay {
                    merge_program(c, &|kk| cached(kk)).ok()?;
                }
                Some(Kind::Merge(c.to_vec()))
            })
            .collect::<Option<_>>()?;
    }
    let ls = LedgerStatement { bind: vec![Fa4::ZERO; ledger_bind], seed_commit: [0; 8], clock_h: 0, epoch: 0, onr_len: RATE, dsr_len: RATE, da_root: None };
    let (lk, _) = kind_io_with(&ledger_tree(k), &[], &vec![ls; k])?;
    let top = vec![level.pop()?, lk];
    if lay {
        merge_program(&top, &|kk| cached(kk)).ok()?;
    }
    Some(Kind::Merge(top))
}

/// ⭐⭐ SC9-PADS-TIE — VERIFY A TIED BLOCK'S ROOT against the header's root io, at [`block_root_kind_tied`] (k parts, every one a full
/// part's slots: the root states `k · PART_PAYMENTS` slots, never a payment count).
#[must_use]
pub fn verify_block_root_tied(io: &[Fa4; RATE], k: usize, ledger_bind: usize, held: usize, root: &[u8]) -> bool {
    // ⛔ A-F213: a root that verified once in this process (the gossip pre-verifier, off the lock) is not verified again by the fold
    root_pass_or(root_pass_key(b"tied", io, &[k, ledger_bind, held], root), || {
        let Some(kind) = block_root_kind_tied(k, ledger_bind, held) else { return false };
        verify_node_io(&kind, io, k * PART_PAYMENTS, root)
    })
}

/// ⭐ SC3p — [`block_root_kind`] by parts: the kind of `block_tree_parts(counts)` (one ledger statement a part).
#[must_use]
pub fn block_root_kind_parts(counts: &[usize], ledger_bind: usize) -> Option<Kind> {
    let payments: usize = counts.iter().sum();
    if payments == 0 {
        return None;
    }
    let sts = vec![canon_sample(); payments];
    let ls = LedgerStatement { bind: vec![Fa4::ZERO; ledger_bind], seed_commit: [0; 8], clock_h: 0, epoch: 0, onr_len: RATE, dsr_len: RATE, da_root: None };
    kind_io_with(&block_tree_parts(counts), &sts, &vec![ls; counts.len().max(1)]).map(|x| x.0)
}

fn prove_merge_in(st: &[PaymentStatement], cs: &[&Tree], proofs: &[Vec<u8>], pay: &PayMap) -> Option<Vec<u8>> {
    prove_merge_in_with(st, &[], cs, proofs, pay)
}

fn prove_merge_in_with(st: &[PaymentStatement], ls: &[LedgerStatement], cs: &[&Tree], proofs: &[Vec<u8>], pay: &PayMap) -> Option<Vec<u8>> {
    if cs.is_empty() || cs.len() > MAX_FAN_IN || cs.len() != proofs.len() {
        return None;
    }
    let nodes: Vec<NodeProof> = proofs.iter().map(|b| postcard::from_bytes(b).ok()).collect::<Option<_>>()?;
    if sim_double() {
        let mut kinds = Vec::new();
        let mut ios = Vec::new();
        for (t, n) in cs.iter().zip(&nodes) {
            let (k, io) = kind_io_paid(t, st, ls, pay)?;
            if k != n.kind || io.map(|x| x.as_canonical_u32()) != n.io {
                return None;
            }
            kinds.push(k);
            ios.push(io);
        }
        let io = merge_io_n(&ios, &payout_of(pay, cs));
        return double_node(Kind::Merge(kinds), io, nodes.iter().map(|n| n.payments).sum());
    }
    let mut kids = Vec::new();
    for (t, n) in cs.iter().zip(&nodes) {
        let (k, io) = kind_io_paid(t, st, ls, pay)?;
        if k != n.kind || io.map(|x| x.as_canonical_u32()) != n.io {
            return None;
        }
        kids.push(Kid { kind: k.clone(), prog: cached(&k)?, io, claims: n.claims.clone(), proof: Some(&n.proof[..]) });
    }
    let kinds: Vec<Kind> = kids.iter().map(|k| k.kind.clone()).collect();
    merge_program(&kinds, &|k| cached(k)).ok()?;
    let payout = payout_of(pay, cs);
    let (b, claims) = merge_builder(&kids, &payout, true).ok()?;
    if b.mismatch.is_some() {
        return None;
    }
    let (rows, prog) = lay(&b).ok()?;
    if std::env::var_os("MONEROUSD_PROVE_PROGRESS").is_some() {
        let (p, c, a, bi, h, l) = crate::ssa::census(&b);
        eprintln!("[ssa-census] merge of {}: {p} permutations, {c} Merkle levels, {a} multiply-adds, {bi} Bits, {h} halvings, {l} loaded lanes; {} rows (T = 2^{})", kids.len(), prog.rows, prog.nvars);
    }
    let cols = crate::ssa::execute(&b, &rows, &prog).ok()?;
    let proof = crate::ssa_door::prove_at(&prog, cols, kind_params(&Kind::Merge(kinds.clone())))?;
    let io = merge_io_n(&kids.iter().map(|k| k.io).collect::<Vec<_>>(), &payout);
    postcard::to_allocvec(&NodeProof { proof, nvars: prog.nvars, kind: Kind::Merge(kinds), io: io.map(|x| x.as_canonical_u32()), claims, payments: nodes.iter().map(|n| n.payments).sum() }).ok()
}

/// Prove a merge of children, each a CANONICAL subtree (`tree_of` of its own payments) given by the statements it covers
/// in carried order and its node proof.
#[must_use]
pub fn prove_merge(children: &[(Vec<PaymentStatement>, Vec<u8>, Vec<[Fa4; RATE]>)], payout: &[Fa4; RATE]) -> Option<Vec<u8>> {
    prove_merge_n(children, &vec![*payout; children.len().saturating_sub(1)])
}

/// ⭐ FAN4 — [`prove_merge`] with the new merge's c − 1 payout openings (`tops`, one a share it pays).
#[must_use]
pub fn prove_merge_n(children: &[(Vec<PaymentStatement>, Vec<u8>, Vec<[Fa4; RATE]>)], tops: &[[Fa4; RATE]]) -> Option<Vec<u8>> {
    fn shifted(t: &Tree, by: usize) -> Tree {
        match t {
            Tree::Leaf(i) => Tree::Leaf(i + by),
            Tree::Merge(cs) => Tree::Merge(cs.iter().map(|c| shifted(c, by)).collect()),
            Tree::Ledger(j) => Tree::Ledger(*j),
        }
    }
    let st: Vec<PaymentStatement> = children.iter().flat_map(|c| c.0.clone()).collect();
    let mut trees = Vec::new();
    let mut off = 0usize;
    for (sts, _, _) in children {
        trees.push(shifted(&tree_of(sts.len())?, off));
        off += sts.len();
    }
    let refs: Vec<&Tree> = trees.iter().collect();
    let proofs: Vec<Vec<u8>> = children.iter().map(|c| c.1.clone()).collect();
    // ⭐ piece 3: each child's payouts (its own level order) keyed in the merged tree, and this merge's own
    let sizes: Vec<usize> = children.iter().map(|c| c.0.len()).collect();
    let lists: Vec<Vec<[Fa4; RATE]>> = children.iter().map(|c| c.2.clone()).collect();
    let pay = combined_pay_map(&sizes, &lists, tops.to_vec())?;
    prove_merge_in(&st, &refs, &proofs, &pay)
}

/// ⭐ PROVER MARKET PIECE 3 — the payout map of a merge of canonical subtrees of `sizes` payments (in carried order), each with
/// its own payouts in its own level order (empty: none), and `top` for the new merge (when it has two children). `None` when a
/// non-empty list does not name exactly its subtree's paid merges.
fn combined_pay_map<T: Clone>(sizes: &[usize], lists: &[Vec<T>], tops: Vec<T>) -> Option<std::collections::HashMap<(usize, usize), T>> {
    fn shifted(t: &Tree, by: usize) -> Tree {
        match t {
            Tree::Leaf(i) => Tree::Leaf(i + by),
            Tree::Merge(cs) => Tree::Merge(cs.iter().map(|c| shifted(c, by)).collect()),
            Tree::Ledger(j) => Tree::Ledger(*j),
        }
    }
    if sizes.len() != lists.len() {
        return None;
    }
    let mut map = std::collections::HashMap::new();
    let mut off = 0usize;
    let mut trees = Vec::with_capacity(sizes.len());
    for (n, list) in sizes.iter().zip(lists) {
        let t = shifted(&tree_of(*n)?, off);
        if !list.is_empty() {
            let keys = paid_merges(&t);
            if keys.len() != list.len() {
                return None;
            }
            map.extend(keys.into_iter().zip(list.iter().cloned()));
        }
        trees.push(t);
        off += n;
    }
    // ⭐ FAN4: the new merge pays c − 1 shares, keyed (height, first + j) as `paid_merges` keys them
    if trees.len() >= 2 {
        if tops.len() != trees.len() - 1 {
            return None;
        }
        let (h, first) = merge_key(&trees.iter().collect::<Vec<_>>());
        for (j, t) in tops.into_iter().enumerate() {
            map.insert((h, first + j), t);
        }
    }
    Some(map)
}

/// ⭐ FAN4 — [`combine_payouts`] with the new merge's c − 1 payouts.
#[must_use]
pub fn combine_payouts_n<T: Clone>(sizes: &[usize], lists: &[Vec<T>], tops: Vec<T>) -> Option<Vec<T>> {
    let mut v: Vec<((usize, usize), T)> = combined_pay_map(sizes, lists, tops)?.into_iter().collect();
    v.sort_by_key(|(k, _)| *k);
    Some(v.into_iter().map(|(_, x)| x).collect())
}

/// Prove a block's root from its leaves (one a payment, in carried order), merging along the canonical tree.
#[must_use]
pub fn prove_root(statements: &[PaymentStatement], leaves: &[Vec<u8>], payouts: &[[Fa4; RATE]]) -> Option<Vec<u8>> {
    fn go(t: &Tree, st: &[PaymentStatement], leaves: &[Vec<u8>], pay: &PayMap) -> Option<Vec<u8>> {
        match t {
            Tree::Leaf(i) => leaves.get(*i).cloned(),
            Tree::Merge(cs) => {
                let proofs: Vec<Vec<u8>> = cs.iter().map(|c| go(c, st, leaves, pay)).collect::<Option<_>>()?;
                let refs: Vec<&Tree> = cs.iter().collect();
                prove_merge_in(st, &refs, &proofs, pay)
            }
            Tree::Ledger(_) => None, // a payments-only tree holds no ledger node ([`prove_block_root`] does)
        }
    }
    if statements.len() != leaves.len() {
        return None;
    }
    let tree = tree_of(statements.len())?;
    prove_root_on(&tree, statements, leaves, payouts)
}

/// ⭐ SC3p — [`prove_root`] by PARTS: the payments tree is `tree_of_parts(counts)` (the statements in part order; the counts must sum
/// to them). The two-child merges of any such tree number one fewer than its leaves, so `payouts` has the length it has today.
#[must_use]
pub fn prove_root_parts(statements: &[PaymentStatement], leaves: &[Vec<u8>], payouts: &[[Fa4; RATE]], counts: &[usize]) -> Option<Vec<u8>> {
    if statements.len() != leaves.len() || counts.iter().sum::<usize>() != statements.len() {
        return None;
    }
    let tree = tree_of_parts(counts)?;
    prove_root_on(&tree, statements, leaves, payouts)
}

fn prove_root_on(tree: &Tree, statements: &[PaymentStatement], leaves: &[Vec<u8>], payouts: &[[Fa4; RATE]]) -> Option<Vec<u8>> {
    fn go(t: &Tree, st: &[PaymentStatement], leaves: &[Vec<u8>], pay: &PayMap) -> Option<Vec<u8>> {
        match t {
            Tree::Leaf(i) => leaves.get(*i).cloned(),
            Tree::Merge(cs) => {
                let proofs: Vec<Vec<u8>> = cs.iter().map(|c| go(c, st, leaves, pay)).collect::<Option<_>>()?;
                let refs: Vec<&Tree> = cs.iter().collect();
                prove_merge_in(st, &refs, &proofs, pay)
            }
            Tree::Ledger(_) => None,
        }
    }
    let pay = pay_map(tree, payouts)?;
    go(tree, statements, leaves, &pay)
}

/// ⭐ V2 — prove a BLOCK's ONE root: its payments' leaves merged along the canonical tree, and its ledger node
/// ([`prove_ledger_node`]), merged once ([`block_tree`]). The block then carries this root alone: every payment's carriers
/// and the block's ledger proof are verified inside it.
#[must_use]
/// ⭐ V3 WIDTH D5: `ls` and `ledger_nodes` are the block's slot ledgers in part order ([`ledger_parts`] of them).
pub fn prove_block_root(statements: &[PaymentStatement], leaves: &[Vec<u8>], ls: &[LedgerStatement], ledger_nodes: &[Vec<u8>], payouts: &[[Fa4; RATE]]) -> Option<Vec<u8>> {
    fn go(t: &Tree, st: &[PaymentStatement], ls: &[LedgerStatement], leaves: &[Vec<u8>], ledger: &[Vec<u8>], pay: &PayMap) -> Option<Vec<u8>> {
        match t {
            Tree::Leaf(i) => leaves.get(*i).cloned(),
            Tree::Ledger(j) => ledger.get(*j).cloned(),
            Tree::Merge(cs) => {
                let proofs: Vec<Vec<u8>> = cs.iter().map(|c| go(c, st, ls, leaves, ledger, pay)).collect::<Option<_>>()?;
                let refs: Vec<&Tree> = cs.iter().collect();
                prove_merge_in_with(st, ls, &refs, &proofs, pay)
            }
        }
    }
    if statements.len() != leaves.len() {
        return None;
    }
    let tree = block_tree(statements.len());
    let pay = pay_map(&tree, payouts)?;
    if ls.len() != ledger_parts(statements.len()) || ledger_nodes.len() != ls.len() {
        return None;
    }
    go(&tree, statements, ls, leaves, ledger_nodes, &pay)
}

/// ⭐ SC3p — [`prove_block_root`] by PARTS: `block_tree_parts(counts)` (one ledger a part, empty parts' ledgers included).
#[must_use]
pub fn prove_block_root_parts(statements: &[PaymentStatement], leaves: &[Vec<u8>], ls: &[LedgerStatement], ledger_nodes: &[Vec<u8>], payouts: &[[Fa4; RATE]], counts: &[usize]) -> Option<Vec<u8>> {
    fn go(t: &Tree, st: &[PaymentStatement], ls: &[LedgerStatement], leaves: &[Vec<u8>], ledger: &[Vec<u8>], pay: &PayMap) -> Option<Vec<u8>> {
        match t {
            Tree::Leaf(i) => leaves.get(*i).cloned(),
            Tree::Ledger(j) => ledger.get(*j).cloned(),
            Tree::Merge(cs) => {
                let proofs: Vec<Vec<u8>> = cs.iter().map(|c| go(c, st, ls, leaves, ledger, pay)).collect::<Option<_>>()?;
                let refs: Vec<&Tree> = cs.iter().collect();
                prove_merge_in_with(st, ls, &refs, &proofs, pay)
            }
        }
    }
    if statements.len() != leaves.len() || counts.iter().sum::<usize>() != statements.len() {
        return None;
    }
    let tree = block_tree_parts(counts);
    let pay = pay_map(&tree, payouts)?;
    if ls.len() != counts.len().max(1) || ledger_nodes.len() != ls.len() {
        return None;
    }
    go(&tree, statements, ls, leaves, ledger_nodes, &pay)
}

/// ⭐ V2 — verify a block's ONE root natively ([`verify_root`]'s checks over [`block_tree`]): every statement digest from
/// the payments' statements and the ledger statement bottom up, the root's carried claims against each kind's program, the
/// root proof by the SSA door under its statement.
#[must_use]
/// ⭐ V3 WIDTH D5: `ls` the block's slot ledgers in part order ([`ledger_parts`] of them).
pub fn verify_block_root(statements: &[PaymentStatement], ls: &[LedgerStatement], payouts: &[[Fa4; RATE]], root: &[u8]) -> bool {
    if ls.len() != ledger_parts(statements.len()) {
        return false;
    }
    // ⭐ B4 — THE EPOCH JOIN in tree form: every payment's gate proved its tag for the block's one stated epoch, the epoch
    // the ledger node's rows are held to (`tree_ledger` epoch law) and the node joins to every spend's wrapper
    if ls.iter().any(|l| statements.iter().any(|s| s.epoch != l.epoch)) {
        return false;
    }
    verify_tree(&block_tree(statements.len()), statements, ls, payouts, root)
}

/// Verify a block's root natively: the statement digests from the payments' statements bottom up, the root's carried
/// claims against the program of each kind (O(kinds) = O(depth) MLEs a block, whatever its payments), and the root
/// proof by the SSA door under its statement.
#[must_use]
pub fn verify_root(statements: &[PaymentStatement], payouts: &[[Fa4; RATE]], root: &[u8]) -> bool {
    if statements.is_empty() {
        return false;
    }
    let Some(tree) = tree_of(statements.len()) else { return false };
    verify_tree(&tree, statements, &[], payouts, root)
}

fn verify_tree(tree: &Tree, statements: &[PaymentStatement], ls: &[LedgerStatement], payouts: &[[Fa4; RATE]], root: &[u8]) -> bool {
    if root.len() > ROOT_MAX_BYTES {
        return false;
    }
    let Ok(np) = postcard::from_bytes::<NodeProof>(root) else { return false };
    if np.payments != statements.len() {
        return false;
    }
    let Some(pay) = pay_map(tree, payouts) else { return false };
    let Some((kind, io)) = kind_io_paid(tree, statements, ls, &pay) else { return false };
    verify_node_io(&kind, &io, statements.len(), root)
}

/// The root's checks under a known kind and io (shared by [`verify_tree`] and [`verify_block_root_io`]).
pub(crate) fn verify_node_io(kind: &Kind, io: &[Fa4; RATE], payments: usize, root: &[u8]) -> bool {
    verify_node_io_at(kind, io, payments, root, kind_params(kind))
}

/// [`verify_node_io`] under `params` (the sweep checks each rate's proof under its own).
fn verify_node_io_at(kind: &Kind, io: &[Fa4; RATE], payments: usize, root: &[u8], params: usdm_decider::committed_air::CarrierParams) -> bool {
    if root.len() > ROOT_MAX_BYTES {
        return false;
    }
    let Ok(np) = postcard::from_bytes::<NodeProof>(root) else { return false };
    if np.payments != payments || *kind != np.kind || io.map(|x| x.as_canonical_u32()) != np.io {
        return false;
    }
    if sim_double() {
        // the double: every comparison above kept; the marker stands in for the program claims and the WHIR proof
        let _ = params;
        return np.proof == double_mark(kind, &np.io, np.payments);
    }
    let kind = kind.clone();
    let io = *io;
    let Some(prog) = cached(&kind) else { return false };
    let want = carried(&kind);
    if np.claims.len() != want.len() {
        return false;
    }
    for (c, k) in np.claims.iter().zip(&want) {
        let Some(p) = cached(k) else { return false };
        if &c.kind != k || c.y.len() != p.nvars || c.v.len() != crate::ssa::NFIXED {
            return false;
        }
        let y: Vec<Ea4> = c.y.iter().map(e4).collect();
        let v: Vec<Ea4> = c.v.iter().map(e4).collect();
        if p.fixed_at(&y) != v {
            // ⭐ PHONE-RAM SPILL: a check that failed on a broken spill says nothing about the claim; the kind is dropped and laid
            // again on its next use (the block is refused now, as for any check that cannot be made)
            if p.spill_broken() {
                forget_kind(k);
            }
            return false; // a folded claim the program does not satisfy
        }
    }
    let mut svals: Vec<Fa4> = io.to_vec();
    if !carried(&kind).is_empty() {
        svals.extend_from_slice(&claims_digest(&np.claims));
    }
    if svals.len() != prog.statement.len() || np.nvars != prog.nvars {
        return false;
    }
    crate::ssa_door::verify_at(&np.proof, &stated_view(&prog, &svals), params)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "sim-double")]
    #[test]
    fn dummy_padding_matches_native_epoch_without_rebuilding_it_in_the_simulator() {
        // Exercise the simulator first. An unarmed comparison must never read an
        // earlier simulator result out of the same OnceLock.
        arm_sim_double(true);
        DUMMY_EPOCH_BUILDS.with(|n| n.set(0));
        let t = std::time::Instant::now();
        let sim = dummy_statement().expect("the padding statement");
        let sim_words = dummy_preimage().expect("the padding preimage");
        let elapsed = t.elapsed();
        let seen = DUMMY_EPOCH_BUILDS.with(|n| n.get());
        arm_sim_double(false);
        let t = std::time::Instant::now();
        let native = dummy_parts().expect("the full synthetic epoch").st;
        let close = native.absence.expect("padding is canonical")[1];
        eprintln!("fixed public padding epoch {close:?}, native build {:?}, simulator {elapsed:?}, full epochs on simulator thread {seen}", t.elapsed());
        assert_eq!(sim, &native);
        assert_eq!(seen, 0, "an armed reader rebuilt the synthetic epoch");
        let real = dummy_statement().expect("the unarmed padding statement");
        let real_words = dummy_preimage().expect("the unarmed padding preimage");
        assert!(!std::ptr::eq(real, sim));
        assert!(!std::ptr::eq(real_words, sim_words));
        assert_eq!(real, &native);
        assert_eq!(real_words, sim_words);
        assert_eq!(leaf_preimage(&native).as_ref().ok(), Some(real_words));
        let mut changed = native;
        changed.absence.as_mut().unwrap()[1][3] ^= 1;
        assert_ne!(leaf_preimage(&changed).as_ref().ok(), Some(sim_words), "changing the close must change the leaf");
    }

    /// ⭐ FAMILY-DIGESTS-CONST PIN — `CANON_FAMILY_DIGESTS` is the laid admitted family's digests word for word, so the armed
    /// `canon_digests` answers what the unarmed one does; and a canon payment's leaf preimage (`leaf_preimage`, which reads them)
    /// is one value armed and unarmed. RED before: the constant did not exist (it is written from this pin's own print); RED after
    /// any change to the family's circuit until the constant follows it. TWO-PARTY-REVIEWED: a constant of one build in one process;
    /// the double's two-node readers are the netsim quick proofs.
    #[cfg(feature = "sim-double")]
    #[test]
    fn canon_family_digests_const_is_the_laid_familys() {
        let laid: Vec<[u32; RATE]> = canon_family()
            .expect("the admitted family lays")
            .digests
            .iter()
            .map(|l| core::array::from_fn(|j| l[j].as_canonical_u32()))
            .collect();
        assert_eq!(laid, CANON_FAMILY_DIGESTS.to_vec(), "⛔ CANON_FAMILY_DIGESTS is not the laid family's: set it to {laid:?}");
        let st = canon_sample();
        arm_sim_double(false);
        let unarmed = leaf_preimage(&st).expect("the canon sample's preimage");
        arm_sim_double(true);
        let armed = leaf_preimage(&st).expect("the canon sample's preimage, armed");
        arm_sim_double(false);
        assert_eq!(armed, unarmed, "⛔ the armed preimage differs from the laid family's");
    }

    /// ⭐ KIND-WITHOUT-LAY PIN — `leaf_kind_checked` / `ledger_kind_checked` give the kind the laid program carries
    /// (`leaf_program`, `ledger_program`) for an honest canon payment and the production ledger statement, and refuse a third
    /// published tag as it does; and the whole block tree's kind and io (`kind_io_with` over `block_tree_parts`) armed equal unarmed,
    /// honest and with a leaf stating no leg B, a leaf with a third tag, ledger root lengths 3, an empty ledger bind. RED before: the
    /// armed `kind_io_paid` laid every leaf and ledger program (the first fold's 5–6 s), which this pin cannot see; the kinds' agreement
    /// is what makes the skip safe. TWO-PARTY-REVIEWED: kinds of one statement in one process; the double's two-node readers are the
    /// netsim quick proofs.
    #[cfg(feature = "sim-double")]
    #[test]
    fn kind_without_lay_is_the_programs_kind_and_refuses_what_it_refuses() {
        let st = canon_sample();
        assert_eq!(leaf_kind_checked(&st).ok(), leaf_program(&st).ok().map(|x| x.0), "⛔ the checked leaf kind is not the program's");
        let ls = LedgerStatement { bind: vec![Fa4::ZERO; 4 * RATE], seed_commit: [0; 8], clock_h: 0, epoch: 0, onr_len: RATE, dsr_len: RATE, da_root: None };
        assert_eq!(ledger_kind_checked(&ls).ok(), ledger_program(&ls).ok().map(|x| x.0), "⛔ the checked ledger kind is not the program's");
        let mut no_b = canon_sample();
        no_b.lc_b = None;
        let mut three = canon_sample();
        three.tags.push(three.d);
        assert!(leaf_kind_checked(&three).is_err() && leaf_program(&three).is_err(), "⛔ a third published tag: the two disagree or admit");
        let counts = [2usize, 1];
        let lss = vec![ls.clone(); counts.len()];
        let odd_ls = |l: LedgerStatement| vec![l; counts.len()];
        for (name, sts, lss) in [
            ("honest", vec![canon_sample(); 3], lss.clone()),
            ("a leaf with no leg B", vec![canon_sample(), no_b.clone(), canon_sample()], lss.clone()),
            ("a leaf with a third tag", vec![canon_sample(), canon_sample(), three.clone()], lss.clone()),
            ("ledger root lengths 3", vec![canon_sample(); 3], odd_ls(LedgerStatement { onr_len: 3, ..ls.clone() })),
            ("an empty ledger bind", vec![canon_sample(); 3], odd_ls(LedgerStatement { bind: Vec::new(), ..ls.clone() })),
        ] {
            let real = kind_io_with(&block_tree_parts(&counts), &sts, &lss);
            arm_sim_double(true);
            let armed = kind_io_with(&block_tree_parts(&counts), &sts, &lss);
            arm_sim_double(false);
            if name == "honest" {
                assert!(real.is_some(), "PRECONDITION: the honest block tree has a kind");
            }
            assert_eq!(armed, real, "⛔ {name}: the armed block tree's kind or io is not the real one's");
        }
    }

    #[cfg(feature = "sim-double")]
    #[test]
    fn sim_tied_kind_reuses_only_the_fixed_sample_shape() {
        arm_sim_double(true);
        let expected = part_child_kinds().expect("part children");
        let mut copy = part_child_kinds().expect("fresh copy");
        copy.clear();
        SAMPLE_PART_BUILDS.with(|n| n.set(0));
        assert_eq!(part_child_kinds(), Some(expected));
        let a = block_root_kind_tied(1, 4 * RATE, 0).expect("ordinary part");
        let b = block_root_kind_tied(1, 4 * RATE, 3).expect("part with held slots");
        let c = block_root_kind_tied(2, 4 * RATE, 3).expect("two parts");
        assert_ne!(a, b, "held slots must still affect the root kind");
        assert_ne!(b, c, "the part count must still affect the root kind");
        assert!(block_root_kind_tied(0, 4 * RATE, 0).is_none());
        arm_sim_double(false);
        assert_eq!(SAMPLE_PART_BUILDS.with(|n| n.get()), 0, "fixed sample recomputed");
    }

    /// SPAN-DOUBLE (lane speed5-tests, 2026-12-09) — the double lays no tie or merge program, and the KIND of a tied block's root is
    /// still exactly the real one's: at every held count tried and two part counts, `block_root_kind_tied` armed equals unarmed, and
    /// so does a merged kind over two leaves (`kind_io_paid` through `kind_io`). A skip that changed the kind would make the double's
    /// root disagree with what a real verifier derives from the header, and this pin red. The armed thread is disarmed after.
    #[cfg(feature = "sim-double")]
    #[test]
    fn span_double_lays_no_program_and_the_tied_root_kind_is_the_real_ones() {
        let bind = 4 * RATE;
        for (k, held) in [(1usize, 0usize), (2, 3), (3, 7)] {
            let real = block_root_kind_tied(k, bind, held);
            assert!(real.is_some(), "PRECONDITION: the tied kind lays for {k} part(s), {held} held");
            arm_sim_double(true);
            let double = block_root_kind_tied(k, bind, held);
            arm_sim_double(false);
            assert_eq!(double, real, "⛔ the double's tied root kind for {k} part(s), {held} held is not the real one's");
        }
        let t = tree_of(PART_PAYMENTS).expect("a part tree");
        let samples = vec![canon_sample(); PART_PAYMENTS];
        let real = kind_io(&t, &samples).map(|x| x.0);
        assert!(real.is_some(), "PRECONDITION: a full part's kind derives");
        arm_sim_double(true);
        let double = kind_io(&t, &samples).map(|x| x.0);
        arm_sim_double(false);
        assert_eq!(double, real, "⛔ the double's part kind is not the real one's");
        assert!(!sim_double_armed(), "the pin leaves its thread disarmed");
    }

    /// ⭐⭐ SC9-PADS-TIE PIN — THE TIE'S TREE IO IS THE TREE'S, AND A LIVE MERGE IS A FULLY REAL ONE: over a full part's tree of
    /// distinct payments, the io recomputed from the leaf ios alone equals `kind_io_paid`'s at every real count w under the tie's
    /// pay map; no merge is live at w = 0, every one at a full part, the live set only grows with w, and every live merge's keyed
    /// leaf is a real one; a list of openings shorter than the tree's paid merges is refused.
    /// TWO-PARTY-REVIEWED: native reference of the tie's in-circuit recomputation (row SC9-PADS-TIE); the producer's pay rule it
    /// mirrors is `node::padded_merge_source`.
    #[test]
    fn sc9_pads_tie_tree_io_from_leaf_ios_is_the_trees_and_live_merges_are_fully_real() {
        let t = tree_of(PART_PAYMENTS).expect("a part tree");
        let sts: Vec<PaymentStatement> = (0..PART_PAYMENTS)
            .map(|i| {
                let mut s = canon_sample();
                s.c0[1] += i as u64;
                s
            })
            .collect();
        let ios: Vec<[Fa4; RATE]> = sts.iter().map(|s| leaf_io(s).expect("a leaf io")).collect();
        let keys = paid_merges(&t);
        let opens: Vec<[Fa4; RATE]> = (0..keys.len()).map(|i| core::array::from_fn(|l| Fa4::from_u64(1000 + 8 * i as u64 + l as u64))).collect();
        let mut prev = 0usize;
        for w in 0..=PART_PAYMENTS {
            let pay = tie_pay_map(&t, &opens, w).expect("a pay map");
            assert_eq!(tree_io_of_leaf_ios(&t, &ios, &pay), kind_io_paid(&t, &sts, &[], &pay).map(|k| k.1), "⛔ the io from leaf ios is not the tree's at w = {w}");
            let live: Vec<(usize, usize)> = live_paid_merges(&t, w).into_iter().filter(|(_, l)| *l).map(|(k, _)| k).collect();
            assert!(live.len() >= prev, "⛔ the live set shrank as w grew to {w}");
            assert!(live.iter().all(|k| k.1 < w), "⛔ a live merge keys a dummy leaf at w = {w}");
            prev = live.len();
            if w == 0 {
                assert!(live.is_empty(), "⛔ a merge is live with no real leaf");
            }
        }
        assert_eq!(prev, keys.len(), "⛔ a full part does not pay every merge");
        assert!(tie_pay_map(&t, &opens[1..], 3).is_none(), "⛔ a short opening list was taken");
    }

    /// ⭐ U1h-B8a PIN — EVERY PAID MERGE HAS ONE PART, AND A FULL PART CARRIES EXACTLY ITS PAYMENTS' SHARES: for padded blocks of 1, 2,
    /// 4, 8 and 16 parts of `PART_PAYMENTS`, `paid_merge_parts` names exactly `paid_merges` in level order, each part owns exactly
    /// `PART_PAYMENTS` paid merges (part-local funding holds with nothing to spare or borrow), and `part_payouts` gives each part its
    /// own entries; a payout list of another length is refused.
    #[test]
    fn u1h_b8a_every_paid_merge_has_one_part_and_a_full_part_funds_its_own() {
        for k in [1usize, 2, 4, 8, 16] {
            let counts = vec![PART_PAYMENTS; k];
            let parts = paid_merge_parts(&counts).expect("an assignment");
            let tree = block_tree_parts(&counts);
            let keys = paid_merges(&tree);
            assert_eq!(parts.iter().map(|x| x.0).collect::<Vec<_>>(), keys, "⛔ the assignment is not the paid merges in level order (k = {k})");
            // ⭐ U1h-B8c-2: every part pays its in-part merges; the LAST also carries the block's top (worth one share a part)
            let own = |j: usize| if j + 1 == k { PART_PAYMENTS } else { PART_PAYMENTS - 1 };
            for j in 0..k {
                assert_eq!(parts.iter().filter(|x| x.1 == j).count(), own(j), "⛔ part {j} of {k} does not carry its in-part merges (and the last its top)");
            }
            // ⭐ U1h-B8c-2b: one share a paid merge, the top included, so a block never pays more shares than it has payments
            assert_eq!(keys.len(), k * PART_PAYMENTS - k + 1, "⛔ the paid merges are not the in-part merges and the top (k = {k})");
            assert!(keys.len() <= k * PART_PAYMENTS, "⛔ more shares than payments (k = {k})");
            let payouts: Vec<[Fa4; RATE]> = (0..keys.len()).map(|i| [Fa4::from_u32(i as u32 + 1); RATE]).collect();
            let mut seen = 0usize;
            for j in 0..k {
                let pj = part_payouts(&counts, &payouts, j).expect("a part's payouts");
                assert_eq!(pj.len(), own(j), "⛔ part {j}'s slice is not its merge count");
                seen += pj.len();
            }
            assert_eq!(seen, payouts.len(), "⛔ the parts' slices do not cover the block's payouts");
            assert!(part_payouts(&counts, &payouts[1..], 0).is_none(), "⛔ a payout list of another length was taken");
        }
    }

    /// ⭐ SC3p — the tree by parts is today's tree wherever today's blocks are: parts of 32 but the last are exactly `tree_of(n)`
    /// (every n up to 256), a one-part block is `tree_of(n)` unlifted, and an empty part leaves no subtree (a block of parts
    /// [3, 0, 5] is parts [3, 5]'s tree). A part past 32 has no tree.
    #[test]
    fn sc3p_parts_of_32_but_the_last_are_tree_of() {
        for n in 1..=256usize {
            let mut counts = vec![PART_PAYMENTS; n / PART_PAYMENTS];
            if n % PART_PAYMENTS != 0 {
                counts.push(n % PART_PAYMENTS);
            }
            assert_eq!(tree_of_parts(&counts), tree_of(n), "⛔ the parts tree is not tree_of at n = {n}");
            assert_eq!(block_tree_parts(&counts), block_tree(n), "⛔ the block tree by parts is not block_tree at n = {n}");
        }
        assert_eq!(tree_of_parts(&[3, 0, 5]), tree_of_parts(&[3, 5]), "⛔ an empty part left a subtree");
        assert!(tree_of_parts(&[0, 0]).is_none() && tree_of_parts(&[PART_PAYMENTS + 1]).is_none(), "⛔ a shapeless block has a tree");
    }
    use usdm_decider::member_path_gate::{prove_member_path_carrier, MEMBER_PATH_DEPTH};
    use usdm_decider::whir_rec_block::{NoteOwner, SpendValidityWitness, PROTOCOL_FEE_ATOMIC};

    fn dig(seed: u64) -> Digest {
        core::array::from_fn(|i| (seed.wrapping_mul(0x9E37_79B9).wrapping_add(i as u64 * 7919 + 1)) % 2_130_706_433)
    }

    /// One payment's three REAL carriers (made by the wallet's own provers) and its statement.
    pub(crate) fn payment(seed: u64) -> (PaymentStatement, [Vec<u8>; 3]) {
        let w = SpendValidityWitness {
            value_in: PROTOCOL_FEE_ATOMIC,
            owner: NoteOwner { ask: dig(seed + 1), nk: dig(seed + 2), seed: dig(seed + 3) },
            value_out: 0,
            fee: PROTOCOL_FEE_ATOMIC,
            lc_blind: dig(seed + 4),
            out0_value: 0,
            out0_opening: dig(seed + 5),
            out1_value: 0,
            out1_opening: dig(seed + 6),
        };
        let d = dig(seed + 7);
        let (spend, cms, nf, lc, t1) = usdm_decider::whir_rec_block::prove_spend_validity_carrier_claiming_bytes(&w, d, w.lc_blind, 0).expect("the wallet proves its spend");
        assert!(usdm_decider::whir_rec_block::verify_note_spend_bytes(&spend, cms[0], cms[1], nf, lc, d, t1, w.fee, usdm_decider::whir_rec_block::fee_commitment(w.fee, &w.lc_blind), 0, 0), "CALIBRATION: the native spend door accepts it");
        let sibs: Vec<Digest> = (0..MEMBER_PATH_DEPTH as u64).map(|k| dig(seed + 100 + k)).collect();
        let dirs: Vec<bool> = (0..MEMBER_PATH_DEPTH).map(|k| (k as u64 + seed) % 3 == 1).collect();
        let (member, t) = prove_member_path_carrier(dig(seed + 8), &sibs, &dirs, dig(seed + 9), dig(seed + 10), dig(seed + 11)).expect("the wallet proves its membership");
        let bound = dig(seed + 12);
        let tags: Vec<Digest> = usdm_decider::nf_sparse_air::cover_tags_in_bucket(&[], bound, 8); // ⭐ V3 piece 1b: one bucket a list
        let wit = vec![usdm_decider::nf_sparse_air::TagWitness::Decoy; 8];
        let cover = usdm_decider::nf_sparse_air::prove_spend_or_decoy_bytes(bound, &tags, &wit).expect("the wallet proves its cover");
        assert!(usdm_decider::nf_sparse_air::verify_spend_or_decoy_bytes(&cover, &tags), "CALIBRATION: the native cover door accepts it");
        let st = PaymentStatement { c0: cms[0], c1: cms[1], nf, lc, d, t1, fee: w.fee, hours: 0, member: [t.leaf_commit, t.binder, t.anchor, t.outs], tags, absence: None, epoch: 0, fee_cm: usdm_decider::whir_rec_block::fee_commitment(w.fee, &w.lc_blind), lc_b: None };
        (st, [spend, member, cover])
    }

    /// ⭐⭐ A-F114 (B′) — THE CANON LEAF: a real spend and cover carrier, and the BLINDED absence wrapper of the SAME note (its
    /// leaf an output of the first of sixteen canonical records), verified together in one leaf; the root checks the
    /// leaf's two carried claims (the wrap program's and the family's) natively. CALIBRATION first: the wrapper's
    /// `leaf_commit` IS the spend carrier's `lc` (one cross-bind, two proofs). Lies refused: a wrapper of another note, a
    /// statement whose wrapper speaks for another spend, a moved chain end, a moved family claim.
    #[test]
    fn t9_a_canon_leaf_proves_a_payment_with_its_absence_wrapper() {
        use crate::absence_u::{family, prove_spend, verify_spend, ADMITTED_SPEND_SHAPE};
        use crate::span_chain::{SpanRecord, EPOCH_FIXED_RECORDS, REC_LEAVES};
        use usdm_decider::whir_rec_block::{asset_note_cm, owner_opening, poseidon_pair, USDM_ASSET_TAG};
        let seed = 9u64;
        let w = SpendValidityWitness {
            value_in: PROTOCOL_FEE_ATOMIC,
            owner: NoteOwner { ask: dig(seed + 1), nk: dig(seed + 2), seed: dig(seed + 3) },
            value_out: 0,
            fee: PROTOCOL_FEE_ATOMIC,
            lc_blind: dig(seed + 4),
            out0_value: 0,
            out0_opening: dig(seed + 5),
            out1_value: 0,
            out1_opening: dig(seed + 6),
        };
        let d = dig(seed + 7);
        let (spend, cms, nf, lc, t1) = usdm_decider::whir_rec_block::prove_spend_validity_carrier_claiming_bytes(&w, d, w.lc_blind, 0).expect("the wallet proves its spend");
        // ⭐⭐ PRIV-1: a canon payment publishes its spend's two tags and proves no cover arm
        let tags: Vec<Digest> = vec![nf, t1];
        let cover: Vec<u8> = Vec::new();
        // the spent note's leaf, natively, exactly as the spend row lays it
        let o = owner_opening(&poseidon_pair(w.owner.ask, w.owner.nk), &w.owner.seed);
        let leaf_d = asset_note_cm(w.value_in, USDM_ASSET_TAG, o);
        let ln = |x: &Digest| -> crate::absence_ssa::Lanes { core::array::from_fn(|i| Fa4::from_u64(x[i])) };
        let dn = |x: &crate::absence_ssa::Lanes| -> Digest { core::array::from_fn(|i| u64::from(x[i].as_canonical_u32())) };
        // one production epoch (B1: 32 spans of 16 records, 256 tags and 256 leaves each); its first record makes the note
        let canon = |i: u64| -> SpanRecord {
            SpanRecord {
                index: i,
                tags: (0..256u64).map(|t| ln(&dig(i * 100_000 + t + 1))).collect(),
                leaves: (0..REC_LEAVES as u64).map(|t| ln(&dig(i * 100_000 + 50_000 + t))).collect(),
            }
        };
        let mut rs: Vec<SpanRecord> = (0..EPOCH_FIXED_RECORDS as u64).map(canon).collect();
        rs[0].leaves[3] = ln(&leaf_d);
        // ⭐ B4: the carrier holds the note by its PRIVATE nullifier (the gate's `nf` above is its published epoch tag)
        let nf_priv = usdm_decider::whir_rec_block::note_nullifier(&w.owner.nk, &leaf_d);
        assert_ne!(nf_priv, nf, "CALIBRATION: the gate publishes the tag, never the nullifier");
        let e = vec![(ln(&nf_priv), ln(&leaf_d), Fa4::from_u64(usdm_decider::whir_rec_block::seed_key_word(&w.owner.seed)))]; // ⭐ B4 layer 7 / U1g': the note's seed key word
        let c0 = ln(&dig(77));
        // ⭐ B4b: the admitted carrier is the EPOCH CHAIN's leaf over the epoch (its close is the node's end)
        let ep = crate::epoch_chain::epoch_rec(&c0, &rs).expect("the epoch reads");
        let c = crate::absence_u::step_g(&c0, std::slice::from_ref(&ep)).expect("the epoch closes");
        let _ = family(ADMITTED_SPEND_SHAPE).expect("the admitted family");
        let carrier = crate::absence_u::prove_epochs(&e, c0, &[false], &[ep]).expect("the epoch proves");
        let r = crate::span_chain::window_root(&[]).expect("an empty open epoch has a root");
        let held = crate::absence_u::Tail::held(r);
        let wrapper = prove_spend(&e, 0, &carrier, ln(&w.lc_blind), &held).expect("the note's wrapper proves");
        // ⭐⭐ SAT-PRIV step 3: leg A's wrapper states lc_a; leg B (a dummy: leg A pays F) states lc_b'; the spend's lc is their fold
        let lc_a = dn(&crate::absence_ssa::leaf_commit(&ln(&leaf_d), &ln(&nf_priv), &ln(&w.lc_blind)));
        let lc_b = usdm_decider::whir_rec_block::leg_b_commit(&w, None);
        assert_eq!(usdm_decider::whir_rec_block::payment_leaf_commit(&lc_a, &lc_b), lc, "⛔ CALIBRATION: the spend's lc is not P(lc_a, lc_b) (the gate and the native spelling disagree)");
        assert!(
            verify_spend(&wrapper, ADMITTED_SPEND_SHAPE, &ln(&lc_a), &c, &r, e[0].2),
            "⛔ CALIBRATION: the wrapper's leaf commitment is not the spend's leg A (the two proofs name two notes)"
        );
        let (_sb, blind_b, _) = usdm_decider::whir_rec_block::leg_b(&w, None);
        let mut bl = [0u64; 8];
        bl[0] = 1;
        bl[1..].copy_from_slice(&blind_b);
        let nf_b = usdm_decider::whir_rec_block::leg_b_nullifier(&w, None);
        let wrapper_b = crate::absence_u::prove_dummy_spend(&e, &carrier, ln(&nf_b), e[0].2, ln(&bl), r).expect("the dummy leg's wrapper proves");
        assert!(verify_spend(&wrapper_b, ADMITTED_SPEND_SHAPE, &ln(&lc_b), &c, &r, e[0].2), "⛔ CALIBRATION: the dummy's wrapper states lc_b");
        let _ = &cover;
        let st = PaymentStatement {
            c0: cms[0], c1: cms[1], nf, lc, d, t1, fee: w.fee, hours: 0,
            member: [[0; 8]; 4], tags, absence: Some([lc_a, dn(&c), dn(&r)]), epoch: 0,
            fee_cm: usdm_decider::whir_rec_block::fee_commitment(w.fee, &w.lc_blind),
            lc_b: Some(lc_b),
        };
        let cover = wrapper_b.clone(); // the leaf's third carrier is leg B's wrapper in the canon form
        let t0 = std::time::Instant::now();
        let leaf = prove_leaf(&st, &spend, &wrapper, &cover).expect("⛔ the canon leaf does not prove");
        let pms = t0.elapsed().as_millis();
        let t1r = std::time::Instant::now();
        assert!(verify_root(&[st.clone()], &[], &leaf), "⛔ the root refuses an honest canon leaf");
        let np: NodeProof = postcard::from_bytes(&leaf).unwrap();
        println!("[agg-t9] canon leaf: 2^{} rows, {} B, prove {pms} ms, root check {} ms, carried claims {:?}", np.nvars, leaf.len(), t1r.elapsed().as_millis(), np.claims.iter().map(|c| c.kind.clone()).collect::<Vec<_>>());
        assert!(matches!(np.kind, Kind::LeafCanon(_, CANON_PAYMENT_TAGS)), "the canon form's own kind: {:?}", np.kind);
        // LIES
        // ⭐⭐ PRIV-1 (spec DECIDED 6): a canon statement that publishes any other tag list — the old 8-tag width, a forged claim tag,
        // the two tags swapped — has no leaf and no root, so no payment can state a tag its spend did not prove
        let mut eight = st.clone();
        eight.tags = (0..8u64).map(|i| if i < 2 { [nf, t1][i as usize] } else { dig(seed + 40 + i) }).collect();
        assert!(prove_leaf(&eight, &spend, &wrapper, &cover).is_none(), "⛔ LIE: an 8-tag canon statement made a leaf");
        assert!(!verify_root(&[eight], &[], &leaf), "⛔ LIE: the leaf passed for an 8-tag statement");
        let mut forged = st.clone();
        forged.tags[1][3] ^= 1;
        assert!(prove_leaf(&forged, &spend, &wrapper, &cover).is_none(), "⛔ LIE: a forged claim tag made a leaf");
        assert!(!verify_root(&[forged], &[], &leaf), "⛔ LIE: the leaf passed for a forged claim tag");
        let mut swapped = st.clone();
        swapped.tags.swap(0, 1);
        assert!(!verify_root(&[swapped], &[], &leaf), "⛔ LIE: the leaf passed with its two tags swapped");
        let other_leaf = asset_note_cm(w.value_in + 1, USDM_ASSET_TAG, o);
        let mut rs2 = rs.clone();
        rs2[0].leaves[3] = ln(&other_leaf);
        let e2 = vec![(ln(&nf_priv), ln(&other_leaf), Fa4::ZERO)];
        let ep2 = crate::epoch_chain::epoch_rec(&c0, &rs2).expect("the other epoch reads");
        let carrier2 = crate::absence_u::prove_epochs(&e2, c0, &[false], &[ep2]).expect("another note's epoch proves");
        let wrapper2 = prove_spend(&e2, 0, &carrier2, ln(&w.lc_blind), &held).expect("another note's wrapper proves");
        assert!(prove_leaf(&st, &spend, &wrapper2, &cover).is_none(), "⛔ LIE: a leaf proved with ANOTHER note's wrapper");
        let mut moved = st.clone();
        moved.absence = Some([lc_a, dn(&c0), dn(&r)]);
        assert!(!verify_root(&[moved.clone()], &[], &leaf), "⛔ LIE: the leaf passed for another chain end");
        moved.absence = Some([lc_a, dn(&c), dn(&c0)]);
        assert!(!verify_root(&[moved], &[], &leaf), "⛔ LIE: the leaf passed for another window root");
        // ⭐⭐ SAT-PRIV step 3: leg B is proven too — leg A's wrapper in leg B's slot makes no leaf, and a moved lc_b is refused natively
        assert!(prove_leaf(&st, &spend, &wrapper, &wrapper).is_none(), "⛔ LIE: a leaf proved with leg A's wrapper in leg B's slot");
        let mut moved_b = st.clone();
        moved_b.lc_b = Some(dig(41));
        assert!(!verify_root(&[moved_b.clone()], &[], &leaf), "⛔ LIE: the leaf passed for another leg B");
        assert!(prove_leaf(&moved_b, &spend, &wrapper, &cover).is_none(), "⛔ LIE: a statement whose legs do not fold to its lc made a leaf");
        let mut other = st.clone();
        other.absence = Some([dig(5), dn(&c), dn(&r)]);
        assert!(!verify_root(&[other], &[], &leaf), "⛔ LIE: a wrapper statement for another spend passed");
        let mut np2 = np.clone();
        let fi = np2.claims.iter().position(|c| c.kind == Kind::AbsenceFamily).expect("the family claim rides");
        np2.claims[fi].v[0][0] ^= 1;
        assert!(!verify_root(&[st.clone()], &[], &postcard::to_allocvec(&np2).unwrap()), "⛔ LIE: a moved family claim passed");
    }

    /// ⭐ A-F114 — THE PRICE OF ONE WRAPPER CHECKED IN CIRCUIT (the DeFi cover design's input, audit 23:20): a program that
    /// verifies one blinded wrapper (`emit_ssa_child` against the admitted family's wrap program) and nothing else, laid and
    /// proven; its rows by kind and its prove time.
    #[test]
    fn t10_time_one_wrapper_verified_in_circuit() {
        use crate::absence_u::{family, prove_spend, ADMITTED_SPEND_SHAPE};
        use crate::span_chain::{SpanRecord, EPOCH_FIXED_RECORDS, REC_LEAVES};
        let ln = |x: &Digest| -> crate::absence_ssa::Lanes { core::array::from_fn(|i| Fa4::from_u64(x[i])) };
        let canon = |i: u64| -> SpanRecord {
            SpanRecord {
                index: i,
                tags: (0..256u64).map(|t| ln(&dig(i * 100_000 + t + 1))).collect(),
                leaves: (0..REC_LEAVES as u64).map(|t| ln(&dig(i * 100_000 + 50_000 + t))).collect(),
            }
        };
        let rs: Vec<SpanRecord> = (0..EPOCH_FIXED_RECORDS as u64).map(canon).collect();
        let e = vec![(ln(&dig(901)), rs[0].leaves[3], Fa4::ZERO)];
        let fam = family(ADMITTED_SPEND_SHAPE).expect("the admitted family");
        let ep = crate::epoch_chain::epoch_rec(&ln(&dig(77)), &rs).expect("the epoch reads"); // ⭐ B4b: the admitted leaf
        let carrier = crate::absence_u::prove_epochs(&e, ln(&dig(77)), &[false], &[ep]).expect("the epoch proves");
        let wrapper = prove_spend(&e, 0, &carrier, ln(&dig(903)), &crate::absence_u::Tail::held(crate::span_chain::window_root(&[]).expect("a root"))).expect("the wrapper proves");
        let us: crate::absence_u::USpend = crate::absence_u::decode_spend(&wrapper).unwrap();
        let mut b = Builder::new();
        // the wrapper's true statement `[nf, binder, lc, c_end]` (an in-circuit verify of another would not execute)
        let dn = |x: &crate::absence_ssa::Lanes| -> Digest { core::array::from_fn(|i| u64::from(x[i].as_canonical_u32())) };
        let c = usdm_decider::poseidon2_compress::compress;
        let lc = c(&c(&dn(&e[0].1), &dn(&e[0].0)), &dig(903)); // ⭐ B4: the binder is the entry's nullifier
        let cp: crate::absence_u::UProof = postcard::from_bytes(&carrier).unwrap();
        let end: Vec<Fa4> = cp.c_end.iter().map(|&x| Fa4::from_u32(x)).collect();
        let mut stmt_v: Vec<Fa4> = ln(&lc).to_vec(); // ⭐ B4: `[lc, c_end, R]`
        stmt_v.extend(end);
        stmt_v.extend(crate::span_chain::window_root(&[]).expect("a root")); // B1b: R, the fifth statement digest
        let ab = b.load(&stmt_v);
        let io_w = sponge_addrs(&mut b, &ab);
        let ds = b.load(&fam.digests.iter().flat_map(|d| d.iter().copied()).collect::<Vec<_>>());
        let cla = b.load(&us.claim.lanes());
        let cd = sponge_addrs(&mut b, &cla);
        let mut stmt: Vec<Addr> = io_w.to_vec();
        stmt.extend_from_slice(&ds);
        stmt.extend_from_slice(&cd);
        let gate = ssa_gate_program().expect("the gate");
        let shape = ChildShape::of(&fam.wrap, &stmt).expect("the wrap program's statement").at(kind_params(&Kind::AbsenceWrap));
        let t0 = std::time::Instant::now();
        let _ = emit_ssa_child(&mut b, &shape, &gate, Some(&us.proof[..]), &mut WhirOnSsa).expect("the child emits");
        let built = t0.elapsed();
        let count = |f: &dyn Fn(&crate::ssa::Op) -> bool| b.ops.iter().filter(|o| f(o)).count();
        let alus = count(&|o| matches!(o, crate::ssa::Op::Alu(_)));
        let hashes = count(&|o| matches!(o, crate::ssa::Op::Perm { .. } | crate::ssa::Op::Comp { .. } | crate::ssa::Op::Halve { .. } | crate::ssa::Op::Bits { .. }));
        let (rows, prog) = lay(&b).expect("lays");
        println!(
            "[agg-t10] one wrapper in circuit: {} ops ({alus} multiply-adds, {hashes} hash/walk/bit rows), {} laid rows (T = 2^{}), built in {built:?}",
            b.ops.len(),
            prog.rows,
            prog.nvars
        );
        let _ = rows;
        // proving it (statement values are not checked here: the rows and the time are the measurement)
        let cols = crate::ssa::execute(&b, &lay(&b).unwrap().0, &prog);
        if let Ok(cols) = cols {
            let t1 = std::time::Instant::now();
            let proved = crate::ssa_door::prove(&prog, cols).is_some();
            println!("[agg-t10] proved {proved} in {:?}", t1.elapsed());
        } else {
            println!("[agg-t10] execute refused: {}", cols.err().unwrap());
        }
    }

    /// ⭐⭐ A LEAF: one payment's three real carriers verified wholly on the SSA row and proven; the root check (a tree of
    /// one) accepts it against the payment's statement and refuses it against another; a carrier the door refuses
    /// has no leaf.
    #[test]
    fn t1_a_leaf_proves_a_payment_and_the_root_checks_it() {
        let (st, c) = payment(1);
        let ps = parts(&st).expect("parts");
        let t0 = std::time::Instant::now();
        let (b, _) = leaf_builder(&ps, None, Some([&c[0], &c[1], &c[2]])).expect("builds");
        assert_eq!(b.mismatch, None, "⛔ an assertion of the leaf fails on honest carriers");
        let (_, prog) = lay(&b).expect("lays");
        let alu = b.ops.iter().filter(|o| matches!(o, crate::ssa::Op::Alu(_))).count();
        let perms = b.ops.iter().filter(|o| matches!(o, crate::ssa::Op::Perm { .. } | crate::ssa::Op::Comp { .. })).count();
        println!("[agg-t1] leaf: {} ops ({alu} multiply-adds, {perms} permutations), {} rows (T = 2^{}), built in {} ms", b.ops.len(), prog.rows, prog.nvars, t0.elapsed().as_millis());
        let t1 = std::time::Instant::now();
        let leaf = prove_leaf(&st, &c[0], &c[1], &c[2]).expect("⛔ the leaf does not prove");
        let pms = t1.elapsed().as_millis();
        let t2 = std::time::Instant::now();
        assert!(verify_root(&[st.clone()], &[], &leaf), "⛔ the root check refuses an honest leaf");
        println!("[agg-t1] leaf proof {} B, prove {pms} ms, root check {} ms", leaf.len(), t2.elapsed().as_millis());
        let mut other = st.clone();
        other.fee += 1;
        assert!(!verify_root(&[other], &[], &leaf), "⛔ LIE: the leaf passed for another statement");
        let mut bad = c[2].clone();
        let k = bad.len() / 2;
        bad[k] ^= 1;
        assert!(prove_leaf(&st, &c[0], &c[1], &bad).is_none(), "⛔ LIE: a corrupted cover carrier made a leaf");
    }

    /// ⭐⭐ PROVER MARKET PIECE 3 (docs/PROVER-PAYOUT-DEEP-AUDIT-20261123.md) — A MERGE BINDS ITS PROVER'S PAYOUT, against a
    /// GREEDY PRODUCER. CALIBRATION: a merge proven naming payout `p` verifies under `[p]`. Refused: the same root under another
    /// payout `q` (a swapped payee), under no payout, and a LYING PROVER that proves the merge naming `q` and states the io of
    /// `p` (well-formed, false in one place: the circuit absorbed `q`, so the proof is not of the stated io); the honest prover
    /// lays nothing for a payout list of another length. `paid_merges` counts exactly n for `block_tree(n)`.
    #[test]
    fn market3_a_merge_binds_its_provers_payout_and_a_swap_is_refused() {
        for n in 1..=9usize {
            assert_eq!(paid_merges(&block_tree(n)).len(), n, "a block of {n} payments pays exactly {n} merges");
        }
        let (s1, c1) = payment(11);
        let (s2, c2) = payment(12);
        let l1 = prove_leaf(&s1, &c1[0], &c1[1], &c1[2]).expect("leaf 1");
        let l2 = prove_leaf(&s2, &c2[0], &c2[1], &c2[2]).expect("leaf 2");
        let (p, q) = (dig(901).map(Fa4::from_u64), dig(902).map(Fa4::from_u64));
        let sts = [s1.clone(), s2.clone()];
        let root = prove_root(&sts, &[l1.clone(), l2.clone()], &[p]).expect("⛔ the paid merge does not prove");
        assert!(verify_root(&sts, &[p], &root), "CALIBRATION: the paid merge verifies under its payout");
        assert!(!verify_root(&sts, &[q], &root), "⛔⛔ a swapped payout verified: a greedy producer took the prover's share");
        assert!(!verify_root(&sts, &[], &root), "⛔ the paid merge verified with its payout dropped");
        assert!(prove_root(&sts, &[l1.clone(), l2.clone()], &[p, q]).is_none(), "⛔ a payout list of another length was laid");
        // the lying prover: proven naming q, io stated as p's
        let lie = prove_root(&sts, &[l1, l2], &[q]).expect("the liar's merge proves");
        let mut np: NodeProof = postcard::from_bytes(&lie).expect("decodes");
        let honest: NodeProof = postcard::from_bytes(&root).expect("decodes");
        assert_ne!(np.io, honest.io, "CALIBRATION: two payouts, two ios");
        np.io = honest.io;
        let forged = postcard::to_allocvec(&np).expect("encodes");
        assert!(!verify_root(&sts, &[p], &forged), "⛔⛔⛔ a merge proven for payout q verified as payout p's");
        eprintln!("[market3] a paid merge verifies; a swapped, a dropped and a re-stated payout are refused");
    }

    /// ⭐ PROVER MARKET PIECE 3 — ONE ORDER, TWO WALKS: the recursive walk over `block_tree(n)` keyed by `paid_merges` (what
    /// `kind_io_paid` does) and the span fold's level-by-level `block_root_io` give the SAME root io for every n, with payouts
    /// (so the header's io, the root proof's and the span proof's agree), and a payout moved to another merge changes it.
    #[test]
    fn market3_the_tree_walk_and_the_span_folds_root_io_agree_on_every_block_size() {
        fn walk(t: &Tree, leaf: &[[Fa4; RATE]], ledger: &[Fa4; RATE], pay: &PayMap) -> [Fa4; RATE] {
            match t {
                Tree::Leaf(i) => leaf[*i],
                Tree::Ledger(_) => *ledger,
                Tree::Merge(_) if ledgers_only(t) => *ledger, // the ledger tree: one io at the top, as the span fold reads it
                Tree::Merge(cs) => {
                    let ios: Vec<[Fa4; RATE]> = cs.iter().map(|c| walk(c, leaf, ledger, pay)).collect();
                    merge_io_n(&ios, &payout_of(pay, &cs.iter().collect::<Vec<_>>()))
                }
            }
        }
        let lanes = |k: u64| -> [Fa4; RATE] { dig(k).map(Fa4::from_u64) };
        // ⭐ U1h-B8c-2: past one part too (33 … 100), where the merges between the parts are unpaid — the native positional walk
        // (`block_root_io`) and the prover's keyed one (`payout_of` over `pay_map`) must agree there as well
        for n in (1..=9usize).chain([33, 40, 64, 100]) {
            let pre: Vec<Vec<Fa4>> = (0..n).map(|i| lanes(100 + i as u64).to_vec()).collect();
            let leaf: Vec<[Fa4; RATE]> = pre.iter().map(|w| sponge_words(w)).collect();
            let ledger = lanes(7);
            let tree = block_tree(n);
            let payouts: Vec<[Fa4; RATE]> = (0..paid_merges(&tree).len()).map(|i| lanes(500 + i as u64)).collect();
            let pay = pay_map(&tree, &payouts).expect("one payout a paid merge");
            let want = crate::span_fold_ssa::block_root_io(&pre, &ledger, &payouts);
            assert_eq!(walk(&tree, &leaf, &ledger, &pay), want, "⛔ the two walks disagree at n = {n}");
            if n > 1 {
                let mut moved = payouts.clone();
                moved.swap(0, payouts.len() - 1);
                assert_ne!(crate::span_fold_ssa::block_root_io(&pre, &ledger, &moved), want, "⛔ a payout moved to another merge kept the io");
            }
        }
    }

    /// ⭐ SC8 R3 — the ledger tree's io from its leaves' ios is `ledger_tree_io` over the statements whose ios they are, at every
    /// width the shard rule lays (1 … 16 parts), and moving one leaf's io moves the root.
    #[test]
    fn sc8r3_the_ledger_tree_recombines_from_its_leaves_ios() {
        for k in 1..=16usize {
            let lss: Vec<LedgerStatement> = (0..k)
                .map(|j| LedgerStatement { bind: vec![Fa4::new(j as u32 + 1); 4], seed_commit: [j as u64 + 9; 8], clock_h: 3, epoch: 2, onr_len: RATE, dsr_len: RATE, da_root: None })
                .collect();
            let ios: Vec<[Fa4; RATE]> = lss.iter().map(ledger_io).collect();
            assert_eq!(ledger_tree_io_of_ios(&ios), ledger_tree_io(&lss), "⛔ the ledger tree does not recombine at k = {k}");
            let mut moved = ios.clone();
            moved[k - 1][0] += Fa4::ONE;
            assert_ne!(ledger_tree_io_of_ios(&moved), ledger_tree_io(&lss), "⛔ a moved leaf io recombined to the same root at k = {k}");
        }
        assert_eq!(ledger_tree_io_of_ios(&[]), None, "⛔ no ledger recombined to a root");
    }

    /// ⭐ SOLSTICE V8-L — the reach model's design input `leaf_bytes_r<k>` / `leaf_prove_ms_r<k>`: one payment's leaf proven at start
    /// rates 2 … 4 (1/4 … 1/16), each verified under its own parameters and REFUSED under the next rate's, its bytes and prove time
    /// printed (`none`: the rate does not fit the field).
    #[test]
    fn v8l_the_leaf_is_measured_at_each_rate() {
        let (s, c) = payment(1);
        let mut measured = 0;
        for rate in 2..=4usize {
            let params = usdm_decider::committed_air::CarrierParams { start_rate: rate, ..crate::ssa_door::PARAMS };
            let next = usdm_decider::committed_air::CarrierParams { start_rate: rate + 1, ..crate::ssa_door::PARAMS };
            let t = std::time::Instant::now();
            let Some(leaf) = prove_leaf_at(&s, &c[0], &c[1], &c[2], Some(params)) else {
                eprintln!("[v8l] rate 1/{} none", 1usize << rate);
                continue;
            };
            let ms = t.elapsed().as_millis();
            let np: NodeProof = postcard::from_bytes(&leaf).expect("the leaf decodes");
            let io = np.io.map(Fa4::new);
            let tv = std::time::Instant::now();
            assert!(verify_node_io_at(&np.kind, &io, 1, &leaf, params), "⛔ the leaf is refused under its own rate");
            let vms = tv.elapsed().as_millis();
            assert!(!verify_node_io_at(&np.kind, &io, 1, &leaf, next), "⛔⛔⛔ a leaf verified under another rate");
            eprintln!("[v8l] rate 1/{} leaf_bytes_r{rate} {} leaf_prove_ms_r{rate} {ms} verify_ms {vms}", 1usize << rate, leaf.len());
            measured += 1;
        }
        assert!(measured >= 1, "⛔ no rate proved the leaf");
    }

    /// ⭐ SOLSTICE V8-F — the reach model's design input `merge4_prove_ms` / `merge2_prove_ms`: what a merge of FOUR children costs
    /// against a merge of two, over the same real leaves (the merge program built exactly as `prove_merge_nodes` builds it; only
    /// the `FAN_IN` gate is not applied here). A binary tree pays two child verifications a payment, a four-way tree four thirds;
    /// whether a wider merge nets a gain is this ratio. Both merges are checked to lay and prove.
    #[test]
    fn v8f_a_four_child_merge_is_measured_against_a_two_child_merge() {
        // the seeds the merge pins prove (t2: 1 and 2), each twice: a merge's cost is its children's shapes, not their values
        let leaves: Vec<(PaymentStatement, Vec<u8>)> = [1u64, 2, 1, 2]
            .into_iter()
            .map(|i| {
                let (s, c) = payment(i);
                if prove_leaf(&s, &c[0], &c[1], &c[2]).is_none() {
                    // where the leaf stops, read before any number is trusted
                    let ps = parts(&s);
                    eprintln!("[v8f] leaf {i} refused: parts {:?}", ps.as_ref().err());
                    if let Ok(ps) = ps {
                        let cw = canon_words(&s);
                        eprintln!("[v8f] canon_words ok {}", cw.is_ok());
                        if let Ok(cw) = cw {
                            match leaf_builder(&ps, cw.as_deref(), Some([&c[0], &c[1], &c[2]])) {
                                Ok((b, _)) => eprintln!("[v8f] builder mismatch {:?}", b.mismatch),
                                Err(e) => eprintln!("[v8f] builder error {e}"),
                            }
                        }
                    }
                }
                let l = prove_leaf(&s, &c[0], &c[1], &c[2]).expect("a leaf proves");
                (s, l)
            })
            .collect();
        let nodes: Vec<NodeProof> = leaves.iter().map(|(_, l)| postcard::from_bytes(l).expect("a leaf node decodes")).collect();
        let time_merge = |n: usize| -> (usize, u128, usize) {
            let kids: Vec<Kid<'_>> = nodes[..n]
                .iter()
                .map(|np| Kid {
                    kind: np.kind.clone(),
                    prog: cached(&np.kind).expect("the leaf's program"),
                    io: np.io.map(Fa4::new),
                    claims: np.claims.clone(),
                    proof: Some(&np.proof[..]),
                })
                .collect();
            let kinds: Vec<Kind> = kids.iter().map(|k| k.kind.clone()).collect();
            let _ = merge_program(&kinds, &|k| cached(k));
            let (b, _) = merge_builder(&kids, &vec![[Fa4::ZERO; RATE]; pay_slots(kids.len())], true).expect("the merge builds");
            assert!(b.mismatch.is_none(), "⛔ the merge of {n} does not hold on its own values");
            let (rows, prog) = lay(&b).expect("the merge lays");
            let cols = crate::ssa::execute(&b, &rows, &prog).expect("the merge executes");
            let t = std::time::Instant::now();
            let proof = crate::ssa_door::prove_at(&prog, cols, kind_params(&Kind::Merge(kinds))).expect("the merge proves");
            (prog.nvars, t.elapsed().as_millis(), proof.len())
        };
        let (v2, ms2, b2) = time_merge(2);
        let (v4, ms4, b4) = time_merge(4);
        eprintln!("[v8f] merge2_prove_ms {ms2} nvars {v2} bytes {b2} | merge4_prove_ms {ms4} nvars {v4} bytes {b4}");
        assert!(ms2 > 0 && ms4 > 0, "⛔ a merge was not timed");
    }

    /// ⭐ SOLSTICE V8-M — the reach model's design inputs `m4_prove_ms_r{r}` / `mm4_prove_ms_r{r}` / `mm2_prove_ms_r{r}`: under FAN4 a
    /// part's 11 merges are 8 four-merges of LEAVES, 2 four-merges of MERGES and one two-merge of merges, and a merge's cost is its
    /// children's verification at THEIR rate — so the merge start rate `MERGE_PARAMS` is chosen from this sweep, never guessed. For
    /// each rate r: a four-merge of four real leaves proven at r (its bytes, its time), then a four-merge of four copies of it and a
    /// two-merge of two, both at r. Each merge is checked to lay, hold on its own values and prove. Run ALONE, by exact name (the
    /// rate is a thread-local; the merge programs are cleared at each rate).
    #[test]
    fn v8m_the_merge_rate_sweep_times_merges_of_leaves_and_of_merges() {
        use p3_whir::parameters::SecurityAssumption::{JohnsonBound, JohnsonBoundWide};
        use usdm_decider::committed_air::CarrierParams;
        let leaves: Vec<NodeProof> = [1u64, 2, 1, 2]
            .into_iter()
            .map(|i| {
                let (s, c) = payment(i);
                postcard::from_bytes(&prove_leaf(&s, &c[0], &c[1], &c[2]).expect("a leaf proves")).expect("a leaf node decodes")
            })
            .collect();
        // one merge: Err when its program cannot be built (a child's fold grind past the circuit's Bits row, …)
        let merge = |kids_np: &[NodeProof]| -> Result<(NodeProof, u128), String> {
            let kids: Vec<Kid<'_>> = kids_np
                .iter()
                .map(|np| Kid { kind: np.kind.clone(), prog: cached(&np.kind).expect("the child's program"), io: np.io.map(Fa4::new), claims: np.claims.clone(), proof: Some(&np.proof[..]) })
                .collect();
            let kinds: Vec<Kind> = kids.iter().map(|k| k.kind.clone()).collect();
            merge_program(&kinds, &|k| cached(k))?;
            let pays = vec![[Fa4::ZERO; RATE]; pay_slots(kids.len())];
            let (b, claims) = merge_builder(&kids, &pays, true)?;
            assert!(b.mismatch.is_none(), "⛔ a merge of {} does not hold on its own values", kids.len());
            let (rows, prog) = lay(&b)?;
            let cols = crate::ssa::execute(&b, &rows, &prog)?;
            let t = std::time::Instant::now();
            let proof = crate::ssa_door::prove_at(&prog, cols, kind_params(&Kind::Merge(kinds.clone()))).ok_or("the merge did not prove")?;
            let ms = t.elapsed().as_millis();
            let io = merge_io_n(&kids.iter().map(|k| k.io).collect::<Vec<_>>(), &pays);
            Ok((NodeProof { proof, nvars: prog.nvars, kind: Kind::Merge(kinds), io: io.map(|x| x.as_canonical_u32()), claims, payments: kids_np.iter().map(|n| n.payments).sum() }, ms))
        };
        // the candidates: the built MERGE_PARAMS (LIVE), the proven wider-slack Johnson regime (SPEED R10), node-side grinds up to the
        // one-word ceiling (24: no payer waits on a merge), higher rates, and a later send of the final polynomial
        let live = MERGE_PARAMS;
        let wide = CarrierParams { regime: JohnsonBoundWide, ..live };
        let g24 = |p: CarrierParams| CarrierParams { pow_bits: 24, max_fold_grind: 24, ..p };
        // ⭐ MERGE-CIRCUIT (2026-11-24, merge_profile-20261124.log): a merge of merges checks 22,323 permutations and lays 53,363 rows
        // (a 2^16 trace) because its children are merges at the 1/4 rate; merges at 1/8 or 1/16 under DKT26 (as the leaf) give parents
        // children with fewer queries, at a larger commit of their own — this sweep decides the trade
        let dkt = CarrierParams { regime: p3_whir::parameters::SecurityAssumption::JohnsonBoundDKT26, ..live };
        let candidates: Vec<(&str, CarrierParams)> = vec![
            ("live", live),
            ("mr2_dkt", dkt),
            ("mr3_dkt", CarrierParams { start_rate: 3, ..dkt }),
            ("mr4_dkt", CarrierParams { start_rate: 4, ..dkt }),
            ("mr3_jbw", CarrierParams { start_rate: 3, ..wide }),
            ("mr4_dkt_g24", g24(CarrierParams { start_rate: 4, ..dkt })),
        ];
        let _ = (JohnsonBound, &g24);
        let mut built = 0usize;
        for (c, params) in candidates {
            MERGE_PARAMS_FOR_TEST.with(|x| x.set(Some(params)));
            forget_merge_programs();
            let run = || -> Result<String, String> {
                let (m4, m4_ms) = merge(&leaves).map_err(|e| format!("stage m4 (four leaves): {e}"))?;
                eprintln!("[v8m] {c} m4 builds: m4_prove_ms_{c} {m4_ms} nvars {}", m4.nvars);
                let m4_bytes = postcard::to_allocvec(&m4).map_or(0, |v| v.len());
                let (_, mm4_ms) = merge(&[m4.clone(), m4.clone(), m4.clone(), m4.clone()]).map_err(|e| format!("stage mm4 (four merges of nvars {}): {e}", m4.nvars))?;
                let (mm2, mm2_ms) = merge(&[m4.clone(), m4.clone()]).map_err(|e| format!("stage mm2 (two merges of nvars {}): {e}", m4.nvars))?;
                let mm2_bytes = postcard::to_allocvec(&mm2).map_or(0, |v| v.len());
                Ok(format!("m4_prove_ms_{c} {m4_ms} m4_bytes_{c} {m4_bytes} mm4_prove_ms_{c} {mm4_ms} mm2_prove_ms_{c} {mm2_ms} mm2_bytes_{c} {mm2_bytes}"))
            };
            match run() {
                Ok(line) => {
                    built += 1;
                    eprintln!("[v8m] {c} builds 1 {line}");
                }
                Err(why) => eprintln!("[v8m] {c} builds 0 why {why}"),
            }
        }
        MERGE_PARAMS_FOR_TEST.with(|x| x.set(None));
        forget_merge_programs();
        assert!(built >= 1, "⛔ no merge parameter set builds a merge of four-way merges: FAN4's height-4 node has no program");
    }

    /// ⭐ SOLSTICE V8-L2 — the leaf a merge CAN verify (MEASURED why, `v8m_merge_params2-20261124.log`: at `LEAF_PARAMS`, rate 1/16, a
    /// merge of leaves has no program — "a grind of 26 bits is past a Bits row", `ssa::NLOW` 24). For each leaf candidate: two real
    /// leaves proven (bytes, time), then at the built `MERGE_PARAMS` a four-merge of them, a four-merge of that and a two-merge of
    /// it, each timed or recorded `builds 0` with the stage and why. The reach model's leaf bytes and merge costs come from the
    /// candidate the leaf is then built at. ALONE, by exact name (thread-local parameters; node programs cleared each candidate).
    #[test]
    fn v8l2_the_leaf_a_merge_can_verify_is_swept() {
        use p3_whir::parameters::SecurityAssumption::JohnsonBoundWide;
        use usdm_decider::committed_air::CarrierParams;
        let merge = |kids_np: &[NodeProof]| -> Result<(NodeProof, u128), String> {
            let kids: Vec<Kid<'_>> = kids_np
                .iter()
                .map(|np| Kid { kind: np.kind.clone(), prog: cached(&np.kind).expect("the child's program"), io: np.io.map(Fa4::new), claims: np.claims.clone(), proof: Some(&np.proof[..]) })
                .collect();
            let kinds: Vec<Kind> = kids.iter().map(|k| k.kind.clone()).collect();
            merge_program(&kinds, &|k| cached(k))?;
            let pays = vec![[Fa4::ZERO; RATE]; pay_slots(kids.len())];
            let (b, claims) = merge_builder(&kids, &pays, true)?;
            assert!(b.mismatch.is_none(), "⛔ a merge of {} does not hold on its own values", kids.len());
            let (rows, prog) = lay(&b)?;
            // ⭐ MERGE-CIRCUIT design input: where a merge's work is (the program's census) — with MONEROUSD_PROVE_PROGRESS the
            // prover prints its phases too
            let (pm, ml, ma, bi, hv, ll) = crate::ssa::census(&b);
            eprintln!("[v8l2-census] merge of {}: {pm} permutations, {ml} Merkle levels, {ma} multiply-adds, {bi} Bits, {hv} halvings, {ll} loaded lanes; {} rows (T = 2^{})", kids.len(), prog.rows, prog.nvars);
            let cols = crate::ssa::execute(&b, &rows, &prog)?;
            let t = std::time::Instant::now();
            let proof = crate::ssa_door::prove_at(&prog, cols, kind_params(&Kind::Merge(kinds.clone()))).ok_or("the merge did not prove")?;
            let ms = t.elapsed().as_millis();
            let io = merge_io_n(&kids.iter().map(|k| k.io).collect::<Vec<_>>(), &pays);
            Ok((NodeProof { proof, nvars: prog.nvars, kind: Kind::Merge(kinds), io: io.map(|x| x.as_canonical_u32()), claims, payments: kids_np.iter().map(|n| n.payments).sum() }, ms))
        };
        // the sweep's base is the UNCAPPED leaf (cap height 0: every earlier row's numbers); the cap is its own candidates below
        let built = CarrierParams { start_rate: 4, regime: p3_whir::parameters::SecurityAssumption::JohnsonBound, cap_height: 0, pow_bits: crate::ssa_door::PARAMS.pow_bits, first_fold: crate::ssa_door::PARAMS.first_fold, send_vars: crate::ssa_door::PARAMS.send_vars, ..LEAF_PARAMS };
        let candidates: Vec<(&str, CarrierParams)> = vec![
            ("r4_jb", built),
            ("r4_jbw", CarrierParams { regime: JohnsonBoundWide, ..built }),
            ("r4_dkt", CarrierParams { regime: p3_whir::parameters::SecurityAssumption::JohnsonBoundDKT26, ..built }),
            // ⭐ LEAF-CAP: the built leaf at cap heights 4, 5 (LEAF_CAP_HEIGHT) and 6 — its bytes and its merges' cost decide c
            ("r4_dkt_cap4", CarrierParams { regime: p3_whir::parameters::SecurityAssumption::JohnsonBoundDKT26, cap_height: 4, ..built }),
            ("r4_dkt_cap5", CarrierParams { regime: p3_whir::parameters::SecurityAssumption::JohnsonBoundDKT26, cap_height: 5, ..built }),
            ("r4_dkt_cap6", CarrierParams { regime: p3_whir::parameters::SecurityAssumption::JohnsonBoundDKT26, cap_height: 6, ..built }),
            // ⭐ LEAF-POW: the capped leaf at query grinds 20, 22 (LEAF_POW_BITS) and 24 — fewer queries a round, smaller leaf and merges
            ("r4_dkt_cap5_pow20", CarrierParams { regime: p3_whir::parameters::SecurityAssumption::JohnsonBoundDKT26, cap_height: 5, pow_bits: 20, ..built }),
            ("r4_dkt_cap5_pow22", CarrierParams { regime: p3_whir::parameters::SecurityAssumption::JohnsonBoundDKT26, cap_height: 5, pow_bits: 22, ..built }),
            ("r4_dkt_cap5_pow24", CarrierParams { regime: p3_whir::parameters::SecurityAssumption::JohnsonBoundDKT26, cap_height: 5, pow_bits: 24, ..built }),
            // ⭐ LEAF-RATE: the capped, ground leaf at rate 1/32
            ("r5_dkt_cap5_pow22", CarrierParams { start_rate: 5, regime: p3_whir::parameters::SecurityAssumption::JohnsonBoundDKT26, cap_height: 5, pow_bits: 22, ..built }),
            ("r5_dkt_cap5_pow24", CarrierParams { start_rate: 5, regime: p3_whir::parameters::SecurityAssumption::JohnsonBoundDKT26, cap_height: 5, pow_bits: 24, ..built }),
            ("r6_dkt_cap5_pow24", CarrierParams { start_rate: 6, regime: p3_whir::parameters::SecurityAssumption::JohnsonBoundDKT26, cap_height: 5, pow_bits: 24, ..built }),
            ("r5_dkt_cap5_pow24_ff5", CarrierParams { start_rate: 5, regime: p3_whir::parameters::SecurityAssumption::JohnsonBoundDKT26, cap_height: 5, pow_bits: 24, first_fold: 5, ..built }),
            ("r5_dkt_cap5_pow24_ff6", CarrierParams { start_rate: 5, regime: p3_whir::parameters::SecurityAssumption::JohnsonBoundDKT26, cap_height: 5, pow_bits: 24, first_fold: 6, ..built }),
            ("r5_dkt_cap5_pow24_ff5_send8", CarrierParams { start_rate: 5, regime: p3_whir::parameters::SecurityAssumption::JohnsonBoundDKT26, cap_height: 5, pow_bits: 24, first_fold: 5, send_vars: 8, ..built }),
            ("r4_jb_send8", CarrierParams { send_vars: 8, ..built }),
            ("r4_jbw_send8", CarrierParams { send_vars: 8, regime: JohnsonBoundWide, ..built }),
            ("r3_jb", CarrierParams { start_rate: 3, ..built }),
            ("r3_jbw", CarrierParams { start_rate: 3, regime: JohnsonBoundWide, ..built }),
            ("r2_jb", CarrierParams { start_rate: 2, ..built }),
        ];
        let mut built_any = 0usize;
        let only = std::env::var("LEAF_CANDIDATE").ok();
        for (c, params) in candidates {
            if only.as_deref().is_some_and(|o| o != c) {
                continue;
            }
            LEAF_PARAMS_FOR_TEST.with(|x| x.set(Some(params)));
            program_cache().lock().unwrap_or_else(std::sync::PoisonError::into_inner).clear();
            let run = || -> Result<String, String> {
                let t = std::time::Instant::now();
                let mut leaves = Vec::new();
                for i in [1u64, 2] {
                    let (s, cs) = payment(i);
                    let l = prove_leaf(&s, &cs[0], &cs[1], &cs[2]).ok_or("stage leaf: the leaf did not prove")?;
                    leaves.push(l);
                }
                let leaf_ms = t.elapsed().as_millis() / 2;
                let leaf_bytes = leaves[0].len();
                let np: Vec<NodeProof> = leaves.iter().map(|l| postcard::from_bytes(l).expect("a leaf node decodes")).collect();
                // ⭐ FAN8: the part's canonical merges — `arity_at(0)` leaves into a level-1 node, `arity_at(1)` of those into the part
                // top — under the source's shape table (4·4·2 measured m4, mm4 and the binary top; 8·4 measures m8 and mm4)
                let a0 = arity_at(0);
                let first: Vec<NodeProof> = (0..a0).map(|i| np[i % 2].clone()).collect();
                let (m1, m1_ms) = merge(&first).map_err(|e| format!("stage m{a0} ({a0} leaves): {e}"))?;
                let a1 = arity_at(1);
                // ⭐ FAN32: a first merge that is already the part (a0 = PART_PAYMENTS) has no top inside the part
                let (m2, m2_ms) = if a0 == PART_PAYMENTS { (m1.clone(), 0) } else { merge(&vec![m1.clone(); a1]).map_err(|e| format!("stage mm{a1}: {e}"))? };
                let (mm4_ms, top_ms, top) = if a0 == 4 {
                    // 4·4·2: the four-merge of merges (two a part) and the binary part top over two of the level-1 nodes
                    let (mm2, mm2_ms) = merge(&[m1.clone(), m1.clone()]).map_err(|e| format!("stage mm2: {e}"))?;
                    (m2_ms, mm2_ms, mm2)
                } else {
                    (m2_ms, 0, m2.clone())
                };
                let (m4_ms, mm2_ms) = (m1_ms, top_ms);
                let root_bytes = postcard::to_allocvec(&top).map_or(0, |v| v.len());
                // ⭐ the thread count the timings were taken on: a run under RAYON_NUM_THREADS=1 tags its rows `_t1` (the one-thread
                // cost the reach model's REF_PROVER_THREADS multiplies), any other run untagged as before
                let c = if std::env::var("RAYON_NUM_THREADS").ok().as_deref() == Some("1") { format!("{c}_t1") } else { c.to_string() };
                // ⭐ the merges' own rate rides the row when it is not the LIVE one (a merge-rate run never overwrites the leaf's rows)
                let c = if MERGE_PARAMS.start_rate != crate::ssa_door::PARAMS.start_rate { format!("{c}_mr{}", MERGE_PARAMS.start_rate) } else { c };
                if a0 == 4 {
                    Ok(format!("leaf_bytes_{c} {leaf_bytes} leaf_prove_ms_{c} {leaf_ms} m4_prove_ms_{c} {m4_ms} mm4_prove_ms_{c} {mm4_ms} mm2_prove_ms_{c} {mm2_ms} mm2_bytes_{c} {root_bytes}"))
                } else {
                    // ⭐ FAN8/FAN16 keys: the first-level merge of `a0` leaves and the merge of `a1` of those (the part top)
                    Ok(format!("leaf_bytes_{c} {leaf_bytes} leaf_prove_ms_{c} {leaf_ms} m{a0}_prove_ms_{c} {m4_ms} m{a0}top{a1}_prove_ms_{c} {mm4_ms} top_bytes_{c} {root_bytes}"))
                }
            };
            match run() {
                Ok(line) => {
                    built_any += 1;
                    eprintln!("[v8l2] {c} builds 1 {line}");
                }
                Err(why) => eprintln!("[v8l2] {c} builds 0 why {why}"),
            }
        }
        LEAF_PARAMS_FOR_TEST.with(|x| x.set(None));
        program_cache().lock().unwrap_or_else(std::sync::PoisonError::into_inner).clear();
        assert!(built_any >= 1, "⛔ no leaf parameter set lets a merge verify a leaf");
    }

    /// ⭐⭐⭐ A MERGE: two leaves merged; the root check accepts it against the two statements in order and refuses the
    /// swapped order, a moved carried claim, and a missing payment.
    #[test]
    fn t2_a_merge_of_two_leaves_is_checked_at_the_root() {
        let (s1, c1) = payment(1);
        let (s2, c2) = payment(2);
        let l1 = prove_leaf(&s1, &c1[0], &c1[1], &c1[2]).expect("leaf 1");
        let l2 = prove_leaf(&s2, &c2[0], &c2[1], &c2[2]).expect("leaf 2");
        let t0 = std::time::Instant::now();
        let root = prove_root(&[s1.clone(), s2.clone()], &[l1, l2], &[]).expect("⛔ the merge does not prove");
        let pms = t0.elapsed().as_millis();
        let t1 = std::time::Instant::now();
        assert!(verify_root(&[s1.clone(), s2.clone()], &[], &root), "⛔ the root check refuses an honest merge");
        let np: NodeProof = postcard::from_bytes(&root).expect("decodes");
        println!("[agg-t2] merge of two leaves: T = 2^{}, root {} B ({} carried claims), prove {pms} ms, root check {} ms", np.nvars, root.len(), np.claims.len(), t1.elapsed().as_millis());
        assert!(!verify_root(&[s2.clone(), s1.clone()], &[], &root), "⛔ LIE: the swapped statements passed");
        let mut np2 = np.clone();
        np2.claims[0].v[3][0] ^= 1;
        assert!(!verify_root(&[s1.clone(), s2.clone()], &[], &postcard::to_allocvec(&np2).expect("encodes")), "⛔ LIE: a moved carried claim passed");
        assert!(!verify_root(&[s1], &[], &root), "⛔ LIE: the root passed for one of its two payments");
    }

    /// ⭐⭐ V2 — A BLOCK'S ONE ROOT: one real payment's leaf and the block's LEDGER NODE (a real tree ledger proof verified in
    /// circuit) merged into one root, checked natively by `verify_block_root` from the payment's statement and the ledger
    /// statement. The ledger node proves (its program is the ledger door); a ledger proof the door refuses makes no node;
    /// and the root refuses a moved bind lane, another clock, another seed commitment, a payment statement that is not the
    /// leaf's, and the payments-only check (`verify_root`) of the same bytes.
    #[test]
    fn t5_a_block_root_carries_its_ledger_node() {
        let (proof, bind, sc, onr_len, dsr_len) = crate::ledger_ssa::tests::ledger_fixture();
        let ls = LedgerStatement { bind, seed_commit: sc, clock_h: 0, epoch: 0, onr_len, dsr_len, da_root: None };
        let t0 = std::time::Instant::now();
        let node = prove_ledger_node(&ls, &proof).expect("⛔ the ledger node does not prove");
        let np: NodeProof = postcard::from_bytes(&node).expect("decodes");
        println!("[v2-block] ledger node: T = 2^{}, {} B, prove {} ms", np.nvars, node.len(), t0.elapsed().as_millis());
        println!("[measure] ledger_node_prove_ms {}", t0.elapsed().as_millis()); // ⭐ A-F131: the reach model's input
        let mut bad = proof.clone();
        let mid = bad.len() / 2;
        bad[mid] ^= 1;
        assert!(prove_ledger_node(&ls, &bad).is_none(), "⛔ LIE: a corrupted ledger proof made a ledger node");
        let (st, c) = payment(1);
        let leaf = prove_leaf(&st, &c[0], &c[1], &c[2]).expect("the leaf proves");
        let t1 = std::time::Instant::now();
        let root = prove_block_root(&[st.clone()], &[leaf], std::slice::from_ref(&ls), std::slice::from_ref(&node), &[]).expect("⛔ the block root does not prove");
        let pms = t1.elapsed().as_millis();
        let t2 = std::time::Instant::now();
        assert!(verify_block_root(&[st.clone()], std::slice::from_ref(&ls), &[], &root), "⛔ the block root check refuses an honest block");
        let rp: NodeProof = postcard::from_bytes(&root).expect("decodes");
        println!("[v2-block] block root over 1 payment + its ledger: T = 2^{}, root {} B ({} carried claims), prove {pms} ms, check {} ms", rp.nvars, root.len(), rp.claims.len(), t2.elapsed().as_millis());
        let mut moved = ls.clone();
        moved.bind[3] += Fa4::ONE;
        assert!(!verify_block_root(&[st.clone()], std::slice::from_ref(&moved), &[], &root), "⛔ LIE: a moved ledger bind lane passed");
        assert!(!verify_block_root(&[st.clone()], &[LedgerStatement { clock_h: 1, ..ls.clone() }], &[], &root), "⛔ LIE: another block clock passed");
        // ⭐ B4 — the epoch join: another block epoch, and a payment stating an epoch its block does not, are refused
        assert!(!verify_block_root(&[st.clone()], &[LedgerStatement { epoch: 1, ..ls.clone() }], &[], &root), "⛔ LIE: another block epoch passed");
        assert!(!verify_block_root(&[PaymentStatement { epoch: 1, ..st.clone() }], std::slice::from_ref(&ls), &[], &root), "⛔ LIE: a payment of another epoch passed");
        let mut sc2 = ls.seed_commit;
        sc2[0] ^= 1;
        assert!(!verify_block_root(&[st.clone()], &[LedgerStatement { seed_commit: sc2, ..ls.clone() }], &[], &root), "⛔ LIE: another seed commitment passed");
        let (other, _) = payment(2);
        assert!(!verify_block_root(&[other], std::slice::from_ref(&ls), &[], &root), "⛔ LIE: another payment's statement passed");
        assert!(!verify_root(&[st], &[], &root), "⛔ LIE: the block root passed the payments-only check");
    }

    /// ⭐ THE TREE AT DEPTH TWO: three payments make the canonical tree Merge(Merge(L0, L1), Merge(L2)) — a merge whose
    /// children are merges, carrying the claims they fold. The root proves, every level fits a table, the root checks
    /// O(kinds) claims, and its lies are refused: a dropped payment, a swapped pair, a moved carried claim.
    #[test]
    fn t3_a_root_over_three_payments_merges_merges() {
        let ps: Vec<(PaymentStatement, [Vec<u8>; 3])> = (11..14).map(payment).collect();
        let st: Vec<PaymentStatement> = ps.iter().map(|p| p.0.clone()).collect();
        let leaves: Vec<Vec<u8>> = ps.iter().map(|(s, c)| prove_leaf(s, &c[0], &c[1], &c[2]).expect("a leaf")).collect();
        let t0 = std::time::Instant::now();
        let root = prove_root(&st, &leaves, &[]).expect("⛔ the depth-two root does not prove");
        let pms = t0.elapsed().as_millis();
        let t1 = std::time::Instant::now();
        assert!(verify_root(&st, &[], &root), "⛔ the root check refuses an honest depth-two root");
        let np: NodeProof = postcard::from_bytes(&root).expect("decodes");
        println!("[agg-t3] root over three payments: T = 2^{}, root {} B ({} carried claims), merges prove {pms} ms, root check {} ms", np.nvars, root.len(), np.claims.len(), t1.elapsed().as_millis());
        assert!(!verify_root(&st[..2], &[], &root), "⛔ LIE: the root passed for two of its three payments");
        assert!(!verify_root(&[st[1].clone(), st[0].clone(), st[2].clone()], &[], &root), "⛔ LIE: a swapped pair passed");
        let mut np2 = np.clone();
        let last = np2.claims.len() - 1;
        np2.claims[last].v[0][0] ^= 1;
        assert!(!verify_root(&st, &[], &postcard::to_allocvec(&np2).expect("encodes")), "⛔ LIE: a moved carried claim passed");
    }

    /// ⭐ THE BUNDLE MERGE (spec §14.7 piece T3, lane speed5's ask): two bundles of two, each its own canonical root, made
    /// apart, merged by `prove_merge` into a bundle of four — the perfect tree `tree_of(4)` — which `verify_root` takes
    /// unchanged. Lies refused: the bundles' statements in the other order, a member dropped, a member's statement
    /// moved, one bundle's proof standing for the other's.
    #[test]
    fn t4_two_bundles_of_two_merge_into_a_bundle_of_four() {
        let ps: Vec<(PaymentStatement, [Vec<u8>; 3])> = (21..25).map(payment).collect();
        let st: Vec<PaymentStatement> = ps.iter().map(|p| p.0.clone()).collect();
        let leaf = |i: usize| prove_leaf(&ps[i].0, &ps[i].1[0], &ps[i].1[1], &ps[i].1[2]).expect("a leaf");
        let a = prove_root(&st[0..2], &[leaf(0), leaf(1)], &[]).expect("bundle a");
        let b = prove_root(&st[2..4], &[leaf(2), leaf(3)], &[]).expect("bundle b");
        assert!(verify_root(&st[0..2], &[], &a) && verify_root(&st[2..4], &[], &b), "⛔ a bundle of two does not check");
        let t0 = std::time::Instant::now();
        let four = prove_merge(&[(st[0..2].to_vec(), a.clone(), vec![]), (st[2..4].to_vec(), b.clone(), vec![])], &[Fa4::ZERO; RATE]).expect("⛔ two bundles do not merge");
        let pms = t0.elapsed().as_millis();
        let t1 = std::time::Instant::now();
        assert!(verify_root(&st, &[], &four), "⛔ the root check refuses an honest bundle of four");
        let np: NodeProof = postcard::from_bytes(&four).expect("decodes");
        println!("[agg-t4] bundle of four from two of two: T = 2^{}, root {} B ({} carried claims), merge {pms} ms, root check {} ms", np.nvars, four.len(), np.claims.len(), t1.elapsed().as_millis());
        let swapped: Vec<PaymentStatement> = st[2..4].iter().chain(&st[0..2]).cloned().collect();
        assert!(!verify_root(&swapped, &[], &four), "⛔ LIE: the bundles' statements in the other order passed");
        assert!(!verify_root(&st[..3], &[], &four), "⛔ LIE: a member dropped passed");
        let mut moved = st.clone();
        moved[3].fee += 1;
        assert!(!verify_root(&moved, &[], &four), "⛔ LIE: a member's moved statement passed");
        assert!(prove_merge(&[(st[0..2].to_vec(), b, vec![]), (st[2..4].to_vec(), a, vec![])], &[Fa4::ZERO; RATE]).is_none(), "⛔ LIE: one bundle's proof stood for the other's");
    }
}


#[cfg(test)]
mod v3w_ledger_tree_tests {
    use super::*;

    /// ⭐ V3 WIDTH D5 — A WIDE BLOCK'S LEDGER TREE: a block of n payments still has exactly n paid merges (one proving share a
    /// payment: the ledger tree's merges are unpaid), carries `ledger_parts(n)` ledgers (one a 32-payment part), keeps today's
    /// `Merge[payments, Ledger(0)]` for n ≤ 32, and states ONE ledger io that moves when any one of its ledgers' statements moves.
    #[test]
    fn v3w_a_wide_block_pays_exactly_n_and_states_one_ledger_tree_io() {
        for &n in &[1usize, 5, 16, 32, 33, 64, 100, 128, 256] {
            let t = block_tree(n);
            // ⭐ U1h-B8c-2: a one-part block pays every merge (n); a wider one only its in-part merges (n − its parts) and its top,
            // one share each (U1h-B8c-2b) — never more shares than payments; the shares of the merges between parts are burned
            let parts = if n <= PART_PAYMENTS { 1 } else { ledger_parts(n) };
            assert_eq!(paid_merges(&t).len(), n - parts + 1, "⛔ a block of {n} payments does not pay its in-part merges and its top");
            assert!(paid_merges(&t).len() <= n, "⛔ a block of {n} payments pays more than n proving shares");
            fn ledgers(t: &Tree, out: &mut Vec<usize>) {
                match t {
                    Tree::Ledger(j) => out.push(*j),
                    Tree::Merge(cs) => cs.iter().for_each(|c| ledgers(c, out)),
                    Tree::Leaf(_) => {}
                }
            }
            let mut ls = Vec::new();
            ledgers(&t, &mut ls);
            assert_eq!(ls, (0..ledger_parts(n)).collect::<Vec<_>>(), "⛔ a block of {n} payments carries the wrong ledgers");
        }
        assert_eq!(block_tree(32), Tree::Merge(vec![tree_of(32).expect("32"), Tree::Ledger(0)]), "CALIBRATION: a 32-payment block is today's");
        let st = |c: u64| LedgerStatement { bind: vec![Fa4::from_u64(c); 4], seed_commit: [c; 8], clock_h: 7, epoch: 0, onr_len: RATE, dsr_len: RATE, da_root: None };
        let four: Vec<LedgerStatement> = (0..4).map(st).collect();
        let io = ledger_tree_io(&four).expect("four ledgers state one io");
        assert_eq!(ledger_tree_io(&four[..1]), Some(ledger_io(&four[0])), "CALIBRATION: one ledger's io is today's");
        assert_ne!(io, ledger_io(&four[0]), "⛔ a four-ledger block stated only its first ledger");
        for j in 0..4 {
            let mut moved = four.clone();
            moved[j] = st(100 + j as u64);
            assert_ne!(ledger_tree_io(&moved), Some(io), "⛔ ledger {j}'s statement moved and the block's ledger io did not");
        }
    }
}

/// ⭐⭐ DUMMY-NATIVE (lane o1, 2026-12-02) — the dummy's NATIVE statement, spend outputs and fold tags ARE the proven dummy's, so a door
/// that reads them with no proof (a node's graft under its runtime lock) and a prover that proves the dummy can never disagree. RED
/// before the split in the sense that mattered: the statement was reachable only through `dummy_payment` (a proof of the spend, two
/// wrappers and the leaf), so a reader paid for the proof (run 38: 160-656 s under the runtime lock). LONG: it proves the dummy once.
#[cfg(test)]
mod dummy_native {
    use super::*;
    #[test]
    fn dummy_native_statement_and_tags_are_the_proven_dummys() {
        let t = std::time::Instant::now();
        let native = dummy_statement().expect("the dummy's statement builds with no proof").clone();
        let native_ms = t.elapsed().as_millis();
        let publics = *dummy_spend_publics().expect("the dummy spend's outputs read from its row");
        let (_, cms, nf, lc, t1) = dummy_spend().expect("the dummy's spend carrier proves");
        assert_eq!(publics, (*cms, *nf, *lc, *t1), "⛔ DUMMY-NATIVE: the spend's native reading is not its proof's outputs");
        let (proven, _leaf) = dummy_payment().expect("the dummy proves");
        assert_eq!(&native, proven, "⛔ DUMMY-NATIVE: the native statement is not the proven dummy's");
        assert_eq!(dummy_preimage(), leaf_preimage(proven).ok().as_ref(), "⛔ the dummy's preimage is not its proven statement's");
        let tags = dummy_tags().expect("the dummy's fold tags");
        let ln = |x: &Digest| -> [Fa4; RATE] { core::array::from_fn(|i| Fa4::from_u64(x[i])) };
        assert_eq!(*tags, [ln(nf), ln(t1)], "⛔ the fold tags are not the proven spend's");
        eprintln!("[dummy-native] the statement built natively in {native_ms} ms");
    }

    /// ⭐ DOUBLE-DUMMY-NATIVE — the simulator double's all-dummy leaf (built from the native statement, no proof) states exactly the
    /// kind, io and payment count of the REAL dummy leaf, so a mesh on the double pads its parts with the same public values a real
    /// node does. LONG: it proves the real dummy once (the contract the double is held to).
    #[cfg(feature = "sim-double")]
    #[test]
    fn the_double_dummy_leaf_is_the_real_dummy_leafs_kind_and_io() {
        let (_, leaf) = dummy_payment().expect("the dummy proves");
        let real: NodeProof = postcard::from_bytes(leaf).expect("the real dummy leaf decodes");
        arm_sim_double(true);
        let double = dummy_subtree(0).expect("the double's dummy leaf builds").clone();
        arm_sim_double(false);
        let d: NodeProof = postcard::from_bytes(&double).expect("the double's dummy leaf decodes");
        assert_eq!(d.kind, real.kind, "⛔ the double's dummy leaf states another kind than the real one");
        assert_eq!(d.io, real.io, "⛔ the double's dummy leaf states another io than the real one");
        assert_eq!(d.payments, real.payments, "⛔ the double's dummy leaf states another payment count");
    }
}

/// ⭐ WALLET-EPOCH-LEAF diagnosis (lane speed5-b4, 2026-11-26): the dummy payment's epoch leaf has no absence witness because its
/// entry's key IS in the slot's tag tree (MEASURED: `[epoch-leaf] ⛔ entry 0 at slot 0: … its key IS in the slot's tag tree`). This
/// rebuilds the dummy's key and its records' tags exactly as `build_dummy_payment` does and names the matching tag, so the cause is
/// read, never guessed.
#[cfg(test)]
mod dummy_seed_conflict {
    use super::*;
    #[test]
    fn dummy_seed_conflict_the_dummys_absence_key_is_never_a_tag_its_epoch_tree_holds() {
        use usdm_decider::whir_rec_block::{asset_note_cm, owner_opening, poseidon_pair, USDM_ASSET_TAG};
        let w = dummy_witness();
        let ln = |x: &Digest| -> crate::absence_ssa::Lanes { core::array::from_fn(|i| Fa4::from_u64(x[i])) };
        let o = owner_opening(&poseidon_pair(w.owner.ask, w.owner.nk), &w.owner.seed);
        let leaf_d = asset_note_cm(w.value_in, USDM_ASSET_TAG, o);
        let nf_priv = usdm_decider::whir_rec_block::note_nullifier(&w.owner.nk, &leaf_d);
        let beta = Fa4::from_u64(usdm_decider::whir_rec_block::seed_key_word(&w.owner.seed));
        let key = crate::absence_ssa::bucketed_lanes(&crate::epoch_tag::tag_lanes(&ln(&nf_priv), 0), beta);
        let mut hits = Vec::new();
        for i in 0..crate::span_chain::EPOCH_FIXED_RECORDS as u64 {
            for t in 0..256u64 {
                if ln(&dummy_dig(1_000_000 + i * 100_000 + t)) == key {
                    hits.push((i, t));
                }
            }
        }
        let low = crate::sorted_span::low_sentinel();
        eprintln!("[dummy-key] key == low sentinel: {}; record tags equal to the key: {:?}; key lanes 1..: {:?}", key == low, hits, &key[1..].iter().map(|x| x.as_canonical_u32()).collect::<Vec<_>>());
        let tags: Vec<crate::absence_ssa::Lanes> = (0..crate::span_chain::EPOCH_FIXED_RECORDS as u64).flat_map(|i| (0..256u64).map(move |t| ln(&dummy_dig(1_000_000 + i * 100_000 + t)))).collect();
        let tree = crate::epoch_chain::epoch_tree(&tags).expect("the dummy's tags make a tree");
        eprintln!("[dummy-key] the tree holds the key: {}", tree.member(&key).is_some());
        if let Some(m) = tree.member(&key) {
            let u = |l: &crate::absence_ssa::Lanes| l.iter().map(|x| x.as_canonical_u32()).collect::<Vec<_>>();
            eprintln!("[dummy-key] member index {} leaf value {:?} next {:?}; key {:?}", m.index, u(&m.leaf.value), u(&m.leaf.next_value), u(&key));
            let by_ord: Vec<usize> = tags.iter().enumerate().filter(|(_, t)| crate::epoch_imt::ord(t) == crate::epoch_imt::ord(&key)).map(|(i, _)| i).collect();
            eprintln!("[dummy-key] tags equal to the key under ord: {:?}; leaves held {}", by_ord, tags.len());
        }
        assert!(hits.is_empty() && tree.member(&key).is_none(), "⛔ the dummy's absence key is a tag its epoch tree holds (its own seed): its leaf can never prove");
        // and at EVERY slot its leaf checks (epochs 0 .. LEAF_EPOCHS, the inactive ones included): never a seeded tag
        for x in 0..crate::epoch_chain::LEAF_EPOCHS as u64 {
            let kx = crate::absence_ssa::bucketed_lanes(&crate::epoch_tag::tag_lanes(&ln(&nf_priv), x), beta);
            assert!(crate::epoch_imt::EpochImt::new().member(&kx).is_none(), "⛔ the dummy's key at epoch {x} is a seeded tag: slot {x} can never prove");
        }
    }
}

#[cfg(test)]
mod af213_root_pass_tests {
    //! ⛔ A-F213 (lane eco, 2026-12-06): the fold's pure work done once — the sponge built once is the same sponge, and the root pass
    //! cache remembers only a PASS, under a key that holds every input.
    use super::*;

    #[test]
    fn sponge_words_built_once_is_the_same_sponge() {
        use p3_symmetric::CryptographicHasher;
        use rand::SeedableRng;
        for n in [0usize, 1, 7, 8, 9, 33] {
            let words: Vec<Fa4> = (0..n).map(|i| Fa4::from_u32(1_000 + i as u32 * 7_919)).collect();
            let mut rng = rand::rngs::SmallRng::seed_from_u64(crate::ssa::SEED);
            let fresh = usdm_decider::hiding_decider::SpongeHash::new(usdm_decider::hiding_decider::Perm16::new_from_rng_128(&mut rng));
            let want = fresh.hash_iter(words.iter().copied());
            assert_eq!(sponge_words(&words), want, "⛔ A-F213: the built-once sponge is not the sponge drawn from the seed ({n} words)");
            assert_eq!(sponge_words(&words), want, "⛔ A-F213: a second call through the built sponge differs ({n} words)");
        }
    }

    #[test]
    fn a_root_that_verified_is_not_verified_again_and_a_refusal_is_never_remembered() {
        let io = [Fa4::from_u32(7); RATE];
        let root = vec![1u8, 2, 3, 4];
        let runs = std::cell::Cell::new(0u32);
        let k_ok = root_pass_key(b"af213-pin-pass", &io, &[1, 2, 3], &root);
        assert!(root_pass_or(k_ok, || { runs.set(runs.get() + 1); true }));
        assert!(root_pass_or(k_ok, || { runs.set(runs.get() + 1); true }));
        assert_eq!(runs.get(), 1, "⛔ A-F213: a root that verified in this process was verified again");
        let k_bad = root_pass_key(b"af213-pin-refuse", &io, &[1, 2, 3], &root);
        assert!(!root_pass_or(k_bad, || { runs.set(runs.get() + 1); false }));
        assert!(!root_pass_or(k_bad, || { runs.set(runs.get() + 1); false }));
        assert_eq!(runs.get(), 3, "⛔ a refusal was remembered: the second judgement of a refused root did not run");
        // every input the verify reads is in the key: a flipped root byte, an io lane, a size, a size count, the door
        let mut root2 = root.clone();
        root2[0] ^= 1;
        let mut io2 = io;
        io2[3] = Fa4::from_u32(8);
        for (what, other) in [
            ("a root byte", root_pass_key(b"af213-pin-pass", &io, &[1, 2, 3], &root2)),
            ("an io lane", root_pass_key(b"af213-pin-pass", &io2, &[1, 2, 3], &root)),
            ("a size", root_pass_key(b"af213-pin-pass", &io, &[1, 2, 4], &root)),
            ("the number of sizes", root_pass_key(b"af213-pin-pass", &io, &[1, 2], &root)),
            ("the door", root_pass_key(b"af213-pin-pass2", &io, &[1, 2, 3], &root)),
        ] {
            assert_ne!(other, k_ok, "⛔ the pass key does not hold {what}: another input would read this root's pass");
        }
        // the doors themselves: a root that cannot verify is refused every time (the cache never admits it)
        let before = root_verify_runs();
        assert!(!verify_block_root_io_parts(&io, &[0], 1, &root), "⛔ a block of no payments verified a root");
        assert!(!verify_block_root_io_parts(&io, &[0], 1, &root), "⛔ the second judgement of a refused root admitted it");
        assert!(!verify_block_root_tied(&io, 0, 1, 0, &root), "⛔ a tied root of no parts verified");
        assert!(root_verify_runs() >= before + 3, "⛔ a refused root was not judged in full each time");
    }

    #[cfg(feature = "sim-double")]
    #[test]
    fn a_doubles_pass_never_stands_for_a_real_verify() {
        let io = [Fa4::from_u32(9); RATE];
        let real = root_pass_key(b"af213-pin-sim", &io, &[1], &[5u8]);
        arm_sim_double(true);
        let sim = root_pass_key(b"af213-pin-sim", &io, &[1], &[5u8]);
        arm_sim_double(false);
        assert_ne!(real, sim, "⛔ the simulator switch is not in the pass key: a double's pass would admit a real root");
    }

    /// ⛔ A-F257 REDESIGN PIN — A SAVED DUMMY-TREES FILE KEEPS ONLY WHAT THE ROOT VERIFIER ACCEPTS, and fills the cells the producer
    /// reads: every canonical height's proof (0, 2, 4) reads back kept and fills its cell; a flipped proof byte, a proof filed under
    /// another height, a valid root at a height no dummy subtree stands at (1), a file of another tag and a torn file are each
    /// refused, and one refused height never takes the good ones with it. RED with the verify removed; RED with the
    /// canonical-height rule removed.
    /// Under the prover double (its verify keeps every comparison of kind, io and payment count; its marker stands for the WHIR
    /// proof), so no dummy is proven here; the real verify's run is the rig's (`agg_first.py`: a restarted node's first root).
    /// TWO-PARTY-REVIEWED: a process-local cache of a public constant; what crosses nodes is the root a producer lays from it,
    /// which every peer verifies as before.
    /// CROSS-NODE-REVIEWED: no node reads another's file; each node writes and reads its own beside its state.
    #[cfg(feature = "sim-double")]
    #[test]
    fn af257_a_saved_dummy_trees_file_keeps_only_what_the_root_verifier_accepts() {
        arm_sim_double(true);
        let st = dummy_statement().expect("the dummy's statement").clone();
        // what `dummy_subtree` holds under the double at height h: the double node of `tree_of(2^h)` over the dummy, no payouts
        let double_of = |n: usize| {
            let t = tree_of(n).expect("a tree");
            let (k, io) = kind_io_paid(&t, &vec![st.clone(); n], &[], &PayMap::new()).expect("its kind and io");
            double_node(k, io, n).expect("a double node")
        };
        let heights = vec![0usize, 2, 4];
        let held: Vec<(u32, Vec<u8>)> = heights.iter().map(|&h| (h as u32, double_of(1 << h))).collect();
        let file = |held: &[(u32, Vec<u8>)]| postcard::to_allocvec(&(DUMMY_TREES_TAG, held.to_vec())).expect("encodes");
        let (kept, refused) = verified_dummy_trees(&file(&held)).expect("a file of this build reads");
        assert_eq!(kept.iter().map(|k| k.0).collect::<Vec<_>>(), heights, "⛔ A-F257: a canonical height's own proof was refused");
        assert!(refused.is_empty(), "⛔ A-F257: a good file had a refused height: {refused:?}");
        // a flipped proof byte at height 2
        let mut flipped = held.clone();
        let mut np: NodeProof = postcard::from_bytes(&flipped[1].1).expect("a node proof");
        np.proof[0] ^= 1;
        flipped[1].1 = postcard::to_allocvec(&np).expect("encodes");
        let (kept, refused) = verified_dummy_trees(&file(&flipped)).expect("reads");
        assert_eq!(refused, vec![2], "⛔ A-F257: a proof with a flipped byte was kept");
        assert_eq!(kept.iter().map(|k| k.0).collect::<Vec<_>>(), vec![0, 4], "⛔ A-F257: one bad height took the good ones with it");
        // the leaf's proof filed under height 2
        let mut moved = held.clone();
        moved[1].1 = held[0].1.clone();
        assert_eq!(verified_dummy_trees(&file(&moved)).expect("reads").1, vec![2], "⛔ A-F257: a proof of another height was kept");
        // a valid root of two dummies, filed at height 1: no dummy subtree stands at a non-canonical height
        let odd = vec![(1u32, double_of(2))];
        assert_eq!(verified_dummy_trees(&file(&odd)).expect("reads").1, vec![1], "⛔ A-F257: a non-canonical height was kept");
        // another tag, and a torn file
        let other = postcard::to_allocvec(&(*b"MUSD-DUMMYTREES0", held.clone())).expect("encodes");
        assert!(verified_dummy_trees(&other).is_err(), "⛔ A-F257: a file of another tag was read");
        assert!(verified_dummy_trees(&[0u8]).is_err(), "⛔ A-F257: a torn file was read");
        // seeded: the producer's reads are cache reads of exactly the saved proofs, and the file a node writes back holds them
        let (seeded, refused) = seed_dummy_trees(&file(&held)).expect("seeds");
        assert!(refused.is_empty() && seeded.iter().all(|h| heights.contains(h)), "⛔ A-F257: seeding refused a good height");
        let t = std::time::Instant::now();
        for (h, p) in &held {
            assert_eq!(dummy_subtree(*h as usize), Some(p), "⛔ A-F257: the producer's read at height {h} is not the saved proof");
        }
        assert!(t.elapsed().as_millis() < 1_000, "⛔ A-F257: a seeded height was proven again");
        let (back, _) = verified_dummy_trees(&dummy_trees_file().expect("the cells are saved")).expect("reads");
        assert!(heights.iter().all(|h| back.iter().any(|b| b.0 == *h)), "⛔ A-F257: the file written back lost a seeded height");
        arm_sim_double(false);
    }
}
