// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)

//! THE CHAIN'S TIMING, ONE SOURCE — the measured frame, the transport constants, and the two rates derived from them (the
//! production relay floor and the mesh's block-rate target), as PURE arithmetic with no dependency. [`crate::dag`] re-exports
//! them (their derivation and the measurements are documented there), and [`crate::sat_schedule`] lays the SAT issuance on
//! [`MESH_TARGET_SPACING_MS`] from here, so the schedule follows the chain's timing by construction: `kani-proofs` path-includes
//! this file beside `sat_schedule.rs`, and no literal copy of the target exists anywhere.
//!
//! MEASURED why (2026-11-16): `sat_schedule` held its target as a hand-copied literal (5,322 ms) so the model check could read
//! it without `dag`; c183575b re-derived the target to 3,221 ms from a re-measured frame and the literal stayed, so blocks came
//! 1.65× faster than the schedule was laid for (SAT issuing 1.65× faster per year than §BR-13 approved) while the one pin that
//! compared them sat red. One source makes that disagreement unrepresentable.
//! SCALE: compile-time constants; nothing grows. AI RESISTANCE: (b) code — every node compiles the same constants (consensus).

/// Three onion legs (announce, pull, deliver) at ~600 ms each.
pub(crate) const RELAY_ROUND_LEGS_MS: u64 = 3 * 600;
/// The post-graft apply.
pub(crate) const RELAY_APPLY_MS: u64 = 170;
/// The measured wire size of a real block (median `[wire-roundtrip]` frame on real nodes; history and the distribution in
/// `dag.rs` beside the re-export). ⭐ A-F84 (speed5, 2026-11-17): the MEASURED median of main 7d357574's real-node frames
/// (525 frames, the verifier's three-node rig, dag.rs), taken into the target once the crowd start-up stall is fixed (AIMD
/// pacing, `node_runtime::next_pace_milli`) and `pace` passes at it. FORMAT: the mesh's derived target 3,221 → 1,953 ms.
/// ⭐ PERFECT-CHAIN B6 (docs/PERFECT-CHAIN-B6-DA-WHIR-DEEP-AUDIT-20261123.md, layer 5): every block now CARRIES its data-
/// availability bundle (`Block::da_bundle`, 119,759 B MEASURED in `da_whir`), so the frame is the measured median plus it:
/// 390,544 + 119,759 = 510,303 B, and the derived target 1,953 → 2,552 ms. ARITHMETIC on two measured numbers, NOT a
/// measured frame: the one measurement of the batch re-measures the median on real nodes and this constant follows it.
/// FORMAT (the DAA's target).
/// (Written as one literal, the form `scratchpad/timing_census.py` reads: 510,303 = 390,544 measured + 119,759 the bundle.)
pub(crate) const RELAY_BLOCK_BYTES: u64 = 510_303;
/// The block lane's parts (`block_part`) and one lane's measured rate.
pub(crate) const RELAY_LANES: u64 = 4;
pub(crate) const RELAY_LANE_BYTES_PER_MS: u64 = 100;

/// Two relay rounds of a whole block: legs + bytes / lane rate + apply, twice.
pub const PRODUCTION_RELAY_FLOOR_MS: u64 =
    2 * (RELAY_ROUND_LEGS_MS + RELAY_BLOCK_BYTES / (RELAY_LANES * RELAY_LANE_BYTES_PER_MS) + RELAY_APPLY_MS);

/// The mesh's block-rate target: half of a node's reference intake spent on frames,
/// `⌈ RELAY_BLOCK_BYTES / (½ × RELAY_LANES × RELAY_LANE_BYTES_PER_MS) ⌉`.
pub const MESH_TARGET_SPACING_MS: u64 = (2 * RELAY_BLOCK_BYTES).div_ceil(RELAY_LANES * RELAY_LANE_BYTES_PER_MS);

/// ⭐ SOLSTICE V3 WIDTH (docs/SOLSTICE-V3-WIDTH-DEEP-AUDIT-20261123.md D4) — the note bytes one padded WIDTH slot carries to custody.
/// ⭐ D6′ step 4: the width's slots are PAIR-lane slots (`faucet::PAIR_NOTE_BYTES`, 97 B; pinned equal in `node::tests`, this file
/// takes no dependency); the block's whole-note CONTACT record is the fixed term [`WIDTH_CONTACT_BYTES`] beside them.
pub const WIDTH_NOTE_BYTES: u64 = 97;
/// ⭐ D6′ step 4 — the custody bytes of a block's CONTACT record (256 whole notes, `cover::BLOCK_FIXED_NOTE_COUNT × PQ_NOTE_BYTES`;
/// pinned equal in `node::tests`), paid whatever the width.
pub const WIDTH_CONTACT_BYTES: u64 = 256 * 1153;
/// The copies of every record's custody payload the mesh keeps (`Node::NF_SHARD_REPLICATION`; pinned equal likewise).
pub const WIDTH_REPLICATION: u64 = 4;
/// Today's block: 256 tag/note slots (`cover::BLOCK_FIXED_TX_COUNT`), the width's floor — a day-one chain is unchanged.
pub const WIDTH_FLOOR: u64 = 256;
/// The widest block (2,048 slots = 256 payments): the width P2growth needs (audit "Arithmetic that decides the shape").
pub const WIDTH_MAX: u64 = 2048;

/// ⭐ D4 — A BLOCK'S WIDTH AT AN EPOCH, from the CHAIN's seat count `seats` (the finality seats the fold holds at the epoch's first
/// record — never a node's own view of the mesh, which two nodes may see differently): the widest power of two in
/// [`WIDTH_FLOOR`, `WIDTH_MAX`] whose PADDED custody payload — every block carries `W` notes whatever its traffic, the cover hides
/// the count — fits the half of a node's reference intake the frame does not take, each record kept `WIDTH_REPLICATION` times
/// across `seats` nodes, one block a `MESH_TARGET_SPACING_MS`:
/// `(WIDTH_CONTACT_BYTES + W · WIDTH_NOTE_BYTES) · WIDTH_REPLICATION / seats ≤ ½ · RELAY_LANES · RELAY_LANE_BYTES_PER_MS ·
/// MESH_TARGET_SPACING_MS`.
/// ARITHMETIC (at today's constants, D6′): ½ intake × 2,552 ms = 510,400 B a block a node; W ≤ (127,600 · seats − 295,168) / 97:
/// 1-2 seats → 256 (the floor; the contact record alone fills a lone node's half), 3 seats → 512, 4+ → 2,048 (computed: fit = 0,
/// 0, 903, 2,218 pair slots at 1-4 seats). Before
/// D6′ (1,153 B a slot, no contact term) 10 seats gave 1,024 and 19 gave 2,048. SCALE: pure arithmetic on the chain's count; W
/// steps by powers of two, so the program family is ≤ 4 shapes.
/// AI RESISTANT: (b) code — one function of a chain value, the same on every node.
/// ⛔ A-F128 (docs/SOLSTICE-V3-WIDTH-DEEP-AUDIT-20261123.md) — and the FRAME every node receives must fit the half of its intake the
/// target spacing was derived for: `RELAY_BLOCK_BYTES + (W − WIDTH_FLOOR) · SLOT_FRAME_BYTES ≤ ½ · intake · MESH_TARGET_SPACING_MS`.
/// The custody budget alone let a 2,048-slot block onto a frame derived for 256 (≈ 1.8× the half-intake): a target the mesh could
/// not hold (the pace pillar's class, A-F60). ARITHMETIC at today's constants: 510,400 − 510,303 = 97 B of frame room, under one
/// slot's 225 B, so the frame fit is the floor at every seat count — the width grows when V3 piece 2 moves the slot sidecars to
/// custody and lowers [`SLOT_FRAME_BYTES`]. cons: no width gain until then (none was real: the frame could not carry it).
#[must_use]
pub const fn width_of_epoch(seats: u64) -> u64 {
    width_at(seats, SLOT_FRAME_BYTES)
}

/// ⛔ A-F128 / ⛔ A-F129 — the bytes ONE width slot adds to the frame every node receiving its part downloads: a part's frame
/// ([`PART_FRAME_BYTES`]) over its `WIDTH_FLOOR` slots, rounded up. (A-F129: this was 97 + 32 + 32 + 64 = 225 by hand, ≥ 1.32×
/// short of what a part lays.)
pub const SLOT_FRAME_BYTES: u64 = PART_FRAME_BYTES.div_ceil(WIDTH_FLOOR);

/// ⭐ SOLSTICE SC8 L1 (A-F129) — a part's ledger PROOF bytes on the wire: under the block's root the proof rides as its digest form
/// (SC8-L2, `block::AGG_DIGEST_FORM_BYTES`, pinned equal in `node::tests`); a block stating no payments carries no ledger at all
/// (MEASURED scratchpad/scope/build/measured-logs/af129_ledger_proof-20261124.log: `ledger_proof_bytes 0 (ledger rows 0)`), so it is one part and fits no wider epoch. FORMAT (the pace).
pub const LEDGER_PROOF_BYTES: u64 = 57;

/// ⭐ SOLSTICE SC1 — THE MOST PARTS A BLOCK MAY CARRY, a CONSTANT every door reads: the width the rule gives at an unbounded seat
/// count (the custody fit then never binds), in parts. The frame bound ([`SLOT_FRAME_BYTES`]) does not depend on the seats, so
/// this is the consensus ceiling of every node's width rule — 1 today (A-F128), more once V3 piece 2 lowers the slot's frame
/// cost. A producer with a smaller seat view lays a NARROWER block (legal); none may lay a wider one (the door refuses it).
pub const PARTS_MAX: u64 = width_at(u64::MAX / 2, SLOT_FRAME_BYTES) / WIDTH_FLOOR;

/// [`width_of_epoch`] for a given per-slot frame cost (the rule itself, so a pin can show the width the rule gives once the
/// sidecars leave the frame).
#[must_use]
pub const fn width_at(seats: u64, slot_frame_bytes: u64) -> u64 {
    let budget = RELAY_LANES * RELAY_LANE_BYTES_PER_MS * MESH_TARGET_SPACING_MS / 2; // bytes a node, a block
    let s = if seats == 0 { 1 } else { seats };
    // pair slots the seats' custody holds beside the contact record (each kept `WIDTH_REPLICATION` times)
    let fit = (budget.saturating_mul(s) / WIDTH_REPLICATION).saturating_sub(WIDTH_CONTACT_BYTES) / WIDTH_NOTE_BYTES;
    // ⛔ A-F128: the slots the frame's half of the intake carries past the floor's
    let frame_fit = if slot_frame_bytes == 0 { u64::MAX } else { WIDTH_FLOOR + budget.saturating_sub(RELAY_BLOCK_BYTES) / slot_frame_bytes };
    let mut w = WIDTH_FLOOR;
    while w * 2 <= WIDTH_MAX && w * 2 <= fit && w * 2 <= frame_fit {
        w *= 2;
    }
    w
}

/// ⭐ SOLSTICE SC8 (a) (docs/SOLSTICE-V3-WIDTH-DEEP-AUDIT-20261123.md "SC8 (a) READ AND DECIDED") — THE PACE OF A SHARDED CHAIN, as
/// used by the epoch ring. A node receives the fixed frame plus the sidecars of its run across all k shards
/// and shard zero if the run excludes it. Already scheduled epochs retain their recorded spacing.
/// ⛔ A-F129: the bytes one part lays on the wire, from the code's own constants (pinned equal in `node::tests`, this file takes
/// no dependency): its pair lane `cover::PAIR_LANE_BYTES` 27,010 + its spend tags 256 × 32 = 8,192 + its locator filing
/// `block::OLI_TAGS_PADDED_BYTES` 20,480 (A-F277: 256 records of `cm ‖ k ‖ h`, 80 B) + its ledger's published rows
/// `note_transition::LEDGER_LIST_WIRE_BYTES` 28,672 + its ledger's proof in its digest form under the root ([`LEDGER_PROOF_BYTES`],
/// SC8-L2). (Written as one literal, the form the reach model reads.)
pub const PART_FRAME_BYTES: u64 = 27_010 + 8_192 + 20_480 + 28_672 + 57;
/// ⭐ SOLSTICE SC8 g6 — DOES A PART TRAVEL ONLY TO ITS CUSTODIANS? ⭐ TURNED 2026-11-24 (lane speed5-b4): g3 (the stripped body
/// `Block::held_parts`, the envelope's `block::parts_off_the_wire`, every reader by part, the accumulators on `block::fold_lane`, the
/// bodies committed part by part), g5 (`node::part_fetch`: the bounded part wait whose expiry applies the block), g5b (public custody
/// by onion, part subnets, the producer's pushes), R3/R4/R5/R6a-d (the root tie by recombination, held parts at the ledger door, lane
/// roots over sidecars, per-part DA roots bound in each part's ledger node, part samples routed to their subnets) are built
/// (type-checked; the one measurement owes the run). So the pace counts a node's held parts only ([`held_parts`]). On a mesh small
/// enough that every node custodies every part (`Node::custodied_tag_shards`) nothing is stripped. FORMAT (the pace, the envelope).
pub const PARTS_TO_CUSTODIANS: bool = true;
/// The frame's part that does not depend on the width (the measured frame less part 0's slot sidecars).
pub const FRAME_BASE_BYTES: u64 = RELAY_BLOCK_BYTES - PART_FRAME_BYTES;
/// The slowest block a sharded chain may target: 4 × today's (≈ 10 s), so the fold's depth in time and finality's wait stay within
/// 4× of a one-part chain's. A STRUCTURE bound on latency (named, the one input of the width rule below that is a choice).
pub const SPACING_MAX_MS: u64 = 4 * MESH_TARGET_SPACING_MS;
/// The widest chain the width rule takes. ⭐ U1 (docs/SOLSTICE-AGGREGATE-DEEP-AUDIT-20261124.md "U1"): every tag carries a 24-bit
/// KEY WORD, so the shard rule names up to 2^24 shards (a bucket refines into 2^11 past 2^13) and the bucket tree is walked at the
/// key word. ⭐⭐ U1h (2026-11-25, lane speed5-b4): the ceiling IS the key word's 2^24, every reader read before it moved — U1g' puts
/// a device claim's note in its tag's shard at every width (no width input); the DA shard address takes 24 shard bits
/// (`Node::SHARD_ADDR_SHARD_BITS` = `KEY_WORD_BITS`); the header is constant in k (`Block::drop_part_lists`: the parts root and the
/// sidecars root commit the k-sized lists); every per-node shard store is O(held) (`ShardMap`, `CombinedEpoch::pending`,
/// `Node::reshard`); a follower adopts ONE span-merge root a span whose tree is proven by the shards' subnets (`SubnetMerge`, U1e-h)
/// and takes custody of a shard against the merged G (U1e-d3b); a wallet follows its own shard's view (U1e-i). SCALE: the width a
/// mesh reaches is the width rule's (`width_for_pace_at`: the frame, the spacing and the custody each node carries); this only stops
/// it at the key word's reach.
pub const PARTS_CEILING: u64 = 1 << 24;

/// The parts a node RECEIVES of a block of `k` parts on a chain of `seats`, as the gossip carries them today
/// ([`PARTS_TO_CUSTODIANS`]): every part until g3, then [`held_parts_at`]'s share.
#[must_use]
pub const fn held_parts(k: u64, seats: u64) -> u64 {
    held_parts_at(k, seats, PARTS_TO_CUSTODIANS)
}

/// Size of the circular draw used by both public and private tag custody.
/// Each node draws over all k shards. This is a load bound, not a coverage guarantee.
/// Recomputed at each lookup with no persistent assignments. The epoch projection uses
/// the scheduled seat count while actual custody uses the locally visible mesh.
#[must_use]
pub const fn custody_run_len(k: u64, mesh: u64) -> u64 {
    if k <= 1 || mesh <= WIDTH_REPLICATION {
        return k;
    }
    // mesh > replication, so the rounded quotient fits in u64 even at the input limit.
    (k as u128 * WIDTH_REPLICATION as u128).div_ceil(mesh as u128) as u64
}

/// Largest simultaneous holding at the given population. When one draw
/// misses zero, the node still needs zero for its mandatory chain state.
#[must_use]
pub const fn held_parts_at(k: u64, seats: u64, to_custodians: bool) -> u64 {
    if k <= 1 {
        return 1;
    }
    let run = custody_run_len(k, seats);
    if !to_custodians || run == k { k } else { run + 1 }
}

/// [`frame_node`] under either gossip ([`held_parts_at`]).
#[must_use]
pub const fn frame_node_at(k: u64, seats: u64, to_custodians: bool) -> u64 {
    FRAME_BASE_BYTES + held_parts_at(k, seats, to_custodians) * PART_FRAME_BYTES
}

/// The block spacing that frame needs: half a node's reference intake spent on frames (the derivation of `MESH_TARGET_SPACING_MS`,
/// which this equals at k = 1).
#[must_use]
pub const fn spacing_of(k: u64, seats: u64) -> u64 {
    spacing_at(k, seats, PARTS_TO_CUSTODIANS)
}

/// [`spacing_of`] under either gossip.
#[must_use]
pub const fn spacing_at(k: u64, seats: u64, to_custodians: bool) -> u64 {
    (2 * frame_node_at(k, seats, to_custodians)).div_ceil(RELAY_LANES * RELAY_LANE_BYTES_PER_MS)
}

/// The widest power-of-two k (≤ `PARTS_CEILING`) whose spacing stays within `SPACING_MAX_MS` and whose custody fits (each node keeps
/// its held parts' notes, `WIDTH_CONTACT_BYTES` + 256 · `WIDTH_NOTE_BYTES` a part, within the same budget the custody rule uses).
#[must_use]
pub const fn width_for_pace(seats: u64) -> u64 {
    if !SHARDED_SPENDS {
        return 1;
    }
    width_for_pace_at(seats, PARTS_TO_CUSTODIANS)
}

/// ⛔ SOLSTICE SC6/SC7 INTERLOCK (2026-11-24, read: the node judges a spend's absence wrapper against its TAG's shard window,
/// `Node::shard_recent(tag_shard)`, while the wallet's carrier follows one chain and its wrapper proves making and absence on that
/// one chain) — CAN A NOTE MADE ON SHARD A BE SPENT WITH ITS TAG ON SHARD B? Not until the two-chain wrapper (SC6: making on A,
/// absence on B) and the wallet carrier per shard (SC7) are built; until then a width past one part would refuse every spend whose
/// tag lands on a shard ≥ 1 (15 of 16 at k = 16): the cash layer must work, so the width stays one part (THE CASH LAYER ALWAYS
/// WORKS; FALLBACKS ARE GOOD FOR SAFETY). The reach model reads this switch. FORMAT (the pace) when it turns.
/// ⭐ TURNED 2026-11-24 (lane speed5-b4): SC6 (a′) — the combined chain over every shard's closes, the carrier's leaf and the judge
/// on it — SC7 — the keeper and the wallet carrier per shard, the open epoch's spends across shards — and SC3b — every shard
/// chain across a restart and a join — are built (type-checked; the one measurement owes the run).
pub const SHARDED_SPENDS: bool = true;

/// [`width_for_pace`] under either gossip.
#[must_use]
pub const fn width_for_pace_at(seats: u64, to_custodians: bool) -> u64 {
    // ⛔ A-F131: among the widths the frame and custody allow, the one that CARRIES the most payments a second — a width past
    // what the seats aggregate only spends the binding resource on its own per-block proofs (ties keep the narrower)
    let (mut k, mut best_k, mut best) = (1u64, 1u64, 0u64);
    loop {
        let c = pace_capacity_milli(k, seats, to_custodians);
        if c > best {
            best = c;
            best_k = k;
        }
        if !custody_fits_at(k * 2, seats, to_custodians) {
            break;
        }
        k *= 2;
    }
    best_k
}

/// ⭐ SOLSTICE SC8 (A-F131) — THE REFERENCE PROVER, protocol constants from measurement (as the relay lane's bytes are): a merge
/// (`perfect-chain.measured.tsv` producer_merge_prove_ms: RE-MEASURED 2026-11-24 at 2,591 ms on the built code,
/// `scratchpad/scope/build/measured-logs/v8f_merge_fanin-20261124.log:492`; it was 3.82 s on 11-22's code), a part's ledger proof (ledger_prove_ms, 257 ms) and its ledger
/// node (ledger_node_prove_ms, 5,850 ms; `scratchpad/scope/build/measured-logs/af131_ledger_work-20261124.log`), and the proving
/// threads a node gives the chain (4: the rig's slice — an ASSUMPTION named here and in the reach model; a faster chain keeps a
/// narrower block than it could carry until these are re-measured at a fork height). FORMAT (the pace).
pub const REF_MERGE_MS: u64 = 2_591;
/// ⭐ FAN4 — a four-child merge (`perfect-chain.measured.tsv` merge4_prove_ms: MEASURED 5,515 ms on the built code,
/// `scratchpad/scope/build/measured-logs/v8f_merge_fanin-20261124.log:492`).
pub const REF_MERGE4_MS: u64 = 5_515;
/// ⭐ FAN4 — does a payments tree merge four at a time inside a part's quarters (`usdm_agg::tree_ssa::QUAD_LEVELS` = 2, pinned in
/// `node.rs`)? FORMAT.
pub const PAYMENTS_TREE_QUAD: bool = true;
/// The proving a FULL part's own merges cost, in ms of one thread: 8 + 2 four-child merges and the binary top (32 = 4·4·2) under
/// FAN4, 31 binary merges without. Every one of them is a payment's own (paid: 31 shares).
/// ⭐ V8-L2 / SOUND-DKT26 (2026-11-24): MEASURED at the built leaf (JohnsonBoundDKT26 at 1/16) by the leaf sweep
/// (`measured-logs/v8l2_leaf_params_dkt-20261124.log:509`): 8 four-merges of leaves × 3,686 + 2 four-merges of merges × 7,112 + the
/// two-merge top 2,541 = 46,253 ms (single samples; the same sweep's runs differ by up to ~30 % at identical parameters, machine load).
/// ⭐ LEAF-CAP + LEAF-POW (2026-11-24): re-measured at the built leaf (cap 5, query grind 22) by the same sweep
/// (`measured-logs/v8l2_leaf_cap5_pow22-20261124.log:508`): 8 × 3,232 + 2 × 5,829 + 3,400 = 40,914 ms (single samples, the same spread:
/// the merges of merges, which the leaf does not touch, moved −18 % and +34 % between runs). FORMAT (the pace's width rule).
/// ⭐ LEAF-RATE (2026-11-24): the built leaf at rate 1/32 (`measured-logs/v8l2_leaf_r5_cap5_pow22-20261124.log:508`): 8 × 2,483 + 2 × 5,769
/// + 2,536 = 33,938 ms (single samples; the four-merges of leaves fell with the leaf's queries).
/// ⭐ 2026-11-24 (query grind 24 at 1/32, `v8l2_leaf_r5_cap5_pow24-20261124.log:508`): the four-merge of leaves from the built leaf's row
/// (2,889), the merges of merges — which verify merge proofs the leaf does not touch — at the LOW MEDIAN of every v8l2 sample (mm4 6,214,
/// mm2 2,600; six samples each, spread −19 % … +33 %), so one run's machine load never prices the part: 8 × 2,889 + 2 × 6,214 + 2,600.
/// ⭐⭐ NO ASSUMPTIONS (2026-11-24): every figure above was taken under the lane's slice (`RAYON_NUM_THREADS` = its cores, `slice.sh:225-230`),
/// where the decider's rayon sites ran in parallel, while the pace multiplies ONE thread's cost by `REF_PROVER_THREADS`. Measured at one
/// thread (`measured-logs/v8l2_leaf_r5_cap5_pow24_t1-20261124.log:508`, RAYON_NUM_THREADS=1): 8 × 5,338 + 2 × 12,469 + 5,583 = 73,225 ms —
/// 1.92× the slice figure (38,140). NOT CONFIRMED and owed the same reading: `REF_MERGE_MS`, `REF_MERGE4_MS`, `REF_LEDGER_NODE_MS`.
/// ⭐⭐ FAN8 (2026-11-24): a part is 8·4 — four eight-merges of leaves and one four-merge of those (`tree_ssa::LEVEL_LOG_ARITY` [3, 2]).
/// MEASURED at one thread (`measured-logs/v8l2_fan8_t1-20261124.log:507`, RAYON_NUM_THREADS=1): the eight-merge of leaves 14,083 ms
/// (50,899 rows, T = 2^16 — 2.64× the four-merge, not the 2.13× the arithmetic assumed) and the four-merge of those 10,607 ms: a part
/// 4 × 14,083 + 10,607 = 66,939 ms, −8.6 % on the 4·4·2 part's 73,225. The reach model refuses this constant against that row.
/// ⭐ FAN16: a part is 16·2 (`tree_ssa::LEVEL_LOG_ARITY` [4, 1]). MEASURED at one thread (`measured-logs/v8l2_fan16_t1-20261124.log:511`):
/// the sixteen-merge of leaves 25,625 ms (101,557 rows, T = 2^17; 1.82× the eight-merge) and the two-merge of those 5,870 ms: a part
/// 2 × 25,625 + 5,870 = 57,120 ms, −14.7 % on 8·4 (66,939), −22 % on 4·4·2 (73,225). The reach model refuses this constant against that row.
/// (FAN32 was measured at 54,410 ms a part, −4.7 % for twice the RAM a merge: decided against, `tree_ssa::QUAD_LEVELS`.)
/// ⭐ LEAF-FOLD (2026-11-24): with the leaf at first fold 5 (`measured-logs/v8l2_ff5_t1-20261124.log:508`, one thread) the sixteen-merge is
/// 22,628 ms and its two-merge top 6,195: a part 51,451 ms (−9.9 % on 57,120).
pub const PAYMENTS_TREE_FAN8: bool = true;
pub const PART_MERGES_MS: u64 = if PAYMENTS_TREE_FAN8 {
    2 * 22_628 + 6_195
} else if PAYMENTS_TREE_QUAD {
    8 * 5_338 + 2 * 12_469 + 5_583
} else {
    31 * REF_MERGE_MS
};
/// A part's ledger proof (the slot ledger the producer proves for it).
pub const REF_LEDGER_PROVE_MS: u64 = 257;
/// A part's ledger node (its ledger proof verified in circuit, `tree_ssa::prove_ledger_node`).
pub const REF_LEDGER_NODE_MS: u64 = 5_850;
/// The proving threads a seat gives the chain's aggregation.
pub const REF_PROVER_THREADS: u64 = 4;

/// ⛔ A-F131 — what a BUSY block of `k` parts costs its producer in proofs whatever its payments, in ms of one thread: k ledger
/// proofs, k ledger nodes, the k − 1 joins of its parts, the k − 1 merges of its ledger tree and the block's merge.
#[must_use]
pub const fn block_overhead_ms(k: u64) -> u64 {
    let k = if k == 0 { 1 } else { k };
    // ⭐ SC9: a padded part adds at most PAD_BOUNDARY_MERGES merges (the path from its last real slot to its root, where a real
    // subtree meets a cached all-dummy one); the all-dummy subtrees themselves are cached constants. ⭐ SC9-fill: a part laid FULL
    // (`PARTS_LAID_FULL`) has no boundary at all — every aligned range is all real — so a busy block at the pace pays none.
    let pad = if PARTS_PADDED && !PARTS_LAID_FULL { k * PAD_BOUNDARY_MERGES } else { 0 };
    (2 * k - 1 + pad) * REF_MERGE_MS + k * (REF_LEDGER_PROVE_MS + REF_LEDGER_NODE_MS)
}

/// ⭐⭐ SOLSTICE SC9 — is every part padded to its 32 slots with the dummy payment? (`block::SC9_PADDING` reads this; the flag lives
/// here because this file takes no dependency — `kani-proofs` path-includes it and has no `block` module.) FORMAT.
pub const PARTS_PADDED: bool = true;

/// ⭐⭐ SOLSTICE SC9-fill (2026-11-24, lane speed5-b4) — A PART IS LAID FULL, or once its oldest payment has waited
/// [`PART_FILL_WAIT_MS`]. MEASURED why (the reach model at 2 nodes, `perfect-chain.reach.py`, run 2026-11-24): a padded part of r
/// reals pays one boundary merge a level its last real slot straddles — 5 for every r that is not a multiple of 16 (r = 31 too) —
/// so every busy block cost (1 + 5) × 2,591 + 257 + 5,850 = 21,653 ms of one thread a 2,552 ms spacing, more than two seats' 8
/// threads give: the chain carried 0 payments a second at 2 nodes and 12.2 at 10. A FULL part (r = 32) has no boundary: its
/// overhead is the ledger node and its share of the joins, and every merge under it is a payment's own (paid). The producer's
/// rule (`Node::fill_parts`) is node-local selection policy, like Bitcoin Core's mempool policy: consensus still admits any r.
/// What protects it (AI RESISTANT): (b) code and economics — a producer that lays partial parts early pays its own boundary
/// merges; no value moves. The wait is S-WAIT-shaped: bounded by [`PART_FILL_WAIT_MS`], and its expiry LAYS the part (never drops
/// it). It never touches spendability (P8 rides the direct receive, `V6b`, not inclusion). cons: at low load a payment's
/// inclusion (settlement) waits up to [`PART_FILL_WAIT_MS`] (≈ 10.2 s, four target spacings) beside today's next block. SCALE:
/// one constant; per-part, nothing grows with seats, items or height.
pub const PARTS_LAID_FULL: bool = true;

/// The longest a held payment waits for its part to fill before the part is laid partial (four target spacings).
pub const PART_FILL_WAIT_MS: u64 = 4 * MESH_TARGET_SPACING_MS;

/// ⛔⛔ FILL-WAIT-NOTHING-COMING (lane o1, 2026-12-01; docs/UX-A-PLUS-DEEP-AUDIT-20261201.md 'P8 — the pool wait') — DOES A PART RIDE
/// THIS BLOCK? `ready` of its payments are in ready bundles this template selected, `in_flight` more are held for the part but not
/// ready yet (a leaf or a merge still proving), the oldest ready one has waited `waited_ms`, and `full` is the part's slot count.
/// It rides when it is full, when its oldest has waited [`PART_FILL_WAIT_MS`] (the expiry LAYS it), or when NOTHING IS COMING:
/// no held payment of the part is still proving, so waiting could fill no slot and would only delay the ones ready. The wait
/// exists for the proving it saves under load (a full part has no boundary merge, [`PARTS_LAID_FULL`]); with nothing in flight
/// the part is laid partial after the wait anyway, so the wait saves nothing and costs every lone payment ≈ 10.2 s of P8.
/// MEASURED why: with the payer's leaf adopted on arrival (no leaf proved by the holder) a lone payment's bundle is ready at once,
/// so this wait becomes the whole of its pool time; run 17 (44adec43) read pool waits of 12.6–60.1 s with the leaf proving first.
/// BORROWED: Bitcoin Core's block assembly never waits for a block to fill. cons: at the edge of load (one more payment proving
/// while the part is partial) the rule still waits, as before. AI RESISTANT (b): node-local selection policy; consensus admits
/// any part count, and a producer that lays early pays its own boundary merges. SCALE: per part, three integers; nothing grows.
#[must_use]
pub const fn part_lays(ready: usize, in_flight: usize, waited_ms: u64, full: usize) -> bool {
    ready > 0 && (ready >= full || waited_ms >= PART_FILL_WAIT_MS || in_flight == 0)
}

/// ⭐ SC9 — the boundary merges a padded part costs at most: one a level of its 32-slot tree (`tree_ssa::PART_HEIGHT` = 5, pinned
/// equal in `node::tests`; this file takes no dependency on the prover crate).
pub const PAD_BOUNDARY_MERGES: u64 = 5;

/// ⛔ A-F131 — the payments a second (×1000) a chain of `seats` carries at width `k`: the smaller of the block's room (32 k a
/// spacing) and the seats' aggregation (one merge a payment, the payer proving its leaf) less the busy blocks' own overhead.
#[must_use]
pub const fn pace_capacity_milli(k: u64, seats: u64, to_custodians: bool) -> u64 {
    let sp = spacing_at(k, seats, to_custodians);
    let sp = if sp == 0 { 1 } else { sp };
    let block = 32 * k * 1_000_000 / sp;
    // ⭐ SC9-fill: parts laid full, a busy block's overhead is paid once a FULL block (32 k payments), whatever the spacing: each
    // payment costs its merge plus its share of the overhead. Without it, every spacing pays the overhead (the A-F131 form).
    // ⭐ FAN4: a payment's merge cost is its share of its part's own merges (PART_MERGES_MS / 32)
    let net = if PARTS_LAID_FULL {
        seats * REF_PROVER_THREADS * 1_000_000 * 32 * k / (k * PART_MERGES_MS + block_overhead_ms(k))
    } else {
        let gross = seats * REF_PROVER_THREADS * 1_000_000 * 32 / PART_MERGES_MS; // payments a second ×1000
        let overhead = block_overhead_ms(k) * 1_000_000 * 32 / (PART_MERGES_MS * sp); // payment-equivalents a second ×1000
        gross.saturating_sub(overhead)
    };
    if block < net {
        block
    } else {
        net
    }
}

/// Per-holder payload budget at a legal pace under either gossip. A small
/// mesh retains the full payload once per holder (node/da.rs custody_rows_for
/// and custodied_tag_shards). This estimates intake, never quorum or actual
/// redundancy. The replication target and signer requirements stay unchanged.
/// The result is derived afresh from the epoch input, with no retained state.
#[must_use]
pub const fn custody_fits_at(k: u64, seats: u64, to_custodians: bool) -> bool {
    if k == 0 || k > PARTS_CEILING {
        return false;
    }
    let spacing = spacing_at(k, seats, to_custodians);
    if spacing > SPACING_MAX_MS {
        return false;
    }
    let s = if seats == 0 { 1 } else { seats };
    let copies = if s < WIDTH_REPLICATION { s } else { WIDTH_REPLICATION };
    let payload = WIDTH_CONTACT_BYTES + k * WIDTH_FLOOR * WIDTH_NOTE_BYTES;
    let custody = (payload * copies).div_ceil(s);
    custody <= RELAY_LANES * RELAY_LANE_BYTES_PER_MS * spacing / 2
}

#[cfg(test)]
mod pace_tests {
    use super::*;

    #[test]
    fn targeted_budget_includes_zero_outside_a_full_custody_run() {
        // At 1020 peers the two assigned parts can both exclude shard zero.
        assert_eq!(held_parts_at(256, 1020, true), 3);
        assert_eq!(held_parts_at(256, 1024, true), 2);
        assert_eq!(held_parts_at(256, 10, true), 104);
        for shift in 0..=24 {
            let k = 1u64 << shift;
            for mesh in [0, 1, 4, 5, 10, 16, 100, 1020, 1024, u32::MAX as u64] {
                let draw = (k * WIDTH_REPLICATION).div_ceil(mesh.max(1)).min(k);
                let worst = (draw + 1).min(k);
                assert_eq!(held_parts_at(k, mesh, true), worst);
                assert_eq!(held_parts_at(k, mesh, false), k);
                let intake = RELAY_LANES * RELAY_LANE_BYTES_PER_MS;
                let need = 2 * (FRAME_BASE_BYTES + worst * PART_FRAME_BYTES);
                let step = spacing_at(k, mesh, true);
                assert!(need <= step * intake && need > (step - 1) * intake);
            }
        }
    }

    #[test]
    fn small_mesh_counts_one_complete_copy_per_holder() {
        for seats in 0..=WIDTH_REPLICATION {
            for targeted in [false, true] {
                assert_eq!(held_parts_at(1, seats, targeted), 1);
                assert!(custody_fits_at(1, seats, targeted), "single full payload at {seats} seats");
                assert_eq!(width_for_pace_at(seats, targeted), 1);
            }
        }
        // The half-intake budget still rejects oversized custody.
        assert!(!custody_fits_at(1 << 10, 100, true));
    }

    #[test]
    fn configured_pace_keeps_growth_and_latency_bounds() {
        let carried = |s| {
            let k = width_for_pace(s);
            assert!(custody_fits_at(k, s, PARTS_TO_CUSTODIANS));
            assert!(spacing_of(k, s) <= SPACING_MAX_MS);
            pace_capacity_milli(k, s, PARTS_TO_CUSTODIANS)
        };
        assert!(carried(100) >= 5 * carried(10));
    }

    /// ⭐ SC8 (a) — THE SHARDED PACE'S ARITHMETIC: at one part it is today's target exactly; a node holds shard 0 and its share of
    /// the rest; the width the pace allows grows with the seats and stays under the latency bound; and the payments a second it
    /// gives at 100 seats are at least 5× those at 10 (P2growth's arithmetic, MEASURED inputs only).
    #[test]
    fn sc8_the_sharded_pace_grows_with_the_seats_under_its_latency_bound() {
        assert_eq!(spacing_of(1, 10), MESH_TARGET_SPACING_MS, "CALIBRATION: one part is today's target");
        assert_eq!(held_parts(1, 10), 1, "CALIBRATION: one part, shard 0 only");
        assert_eq!(held_parts_at(9, 4, true), 9, "a mesh smaller than the copies holds every part");
        assert_eq!(held_parts_at(64, 100, false), 64, "⛔ g6: with every part on every node, a node receives all k");
        for to in [false, true] {
            let rate = |s: u64| { let k = width_for_pace_at(s, to); 32.0 * k as f64 * 1000.0 / spacing_at(k, s, to) as f64 };
            let mut last = 0;
            for s in [2u64, 4, 10, 30, 100, 1_000] {
                let k = width_for_pace_at(s, to);
                assert!(k.is_power_of_two() && k <= PARTS_CEILING && spacing_at(k, s, to) <= SPACING_MAX_MS, "⛔ width {k} at {s} seats breaks its bound");
                assert!(custody_fits_at(k, s, to), "⛔ width {k} at {s} seats overruns a node's custody");
                assert!(k >= last, "⛔ the width fell as seats grew ({s})");
                // ⛔ A-F128/A-F129: the frame a node receives at that width fits the half-intake its spacing was derived for
                assert!(2 * frame_node_at(k, s, to) <= RELAY_LANES * RELAY_LANE_BYTES_PER_MS * spacing_at(k, s, to), "⛔ the frame outruns its spacing at {s} seats");
                last = k;
            }
            // ⛔ A-F131: what the chain CARRIES (block room and the seats' aggregation net of the wide block's own proofs) grows 5×
            let carried = |s: u64| pace_capacity_milli(width_for_pace_at(s, to), s, to);
            assert!(carried(100) >= 5 * carried(10), "⛔ the carried pace does not grow 5x from 10 to 100 seats: {} vs {}", carried(100), carried(10));
            // and no width the rule picks carries less than a narrower one would (a wider block only where it carries more)
            for s in [3u64, 10, 100] {
                let k = width_for_pace_at(s, to);
                assert!((0..k.trailing_zeros()).all(|b| pace_capacity_milli(1 << b, s, to) <= pace_capacity_milli(k, s, to)), "⛔ A-F131: at {s} seats a narrower block carries more than width {k}");
            }
            let _ = rate(10);
        }
    }
}

#[cfg(test)]
mod fill_tests {
    use super::*;

    /// ⛔ FILL-WAIT-NOTHING-COMING — a part rides at once when nothing else of it is proving; it still waits for an in-flight payment
    /// (up to the wait, whose expiry lays it); a full part rides at once; an empty part never rides. RED on the old rule (full or
    /// waited only): the lone ready payment with nothing in flight waited the whole 10.2 s.
    #[test]
    fn fill_wait_a_lone_ready_payment_rides_at_once_and_an_in_flight_one_is_waited_for() {
        let full = 32;
        assert!(part_lays(1, 0, 0, full), "⛔ a lone ready payment with nothing coming waited for a fill that cannot come");
        assert!(!part_lays(1, 1, 0, full), "a payment still proving for the part is waited for (the proving the wait saves under load)");
        assert!(part_lays(1, 1, PART_FILL_WAIT_MS, full), "the wait's expiry LAYS the part, partial");
        assert!(part_lays(full, 5, 0, full), "a full part rides at once");
        assert!(!part_lays(0, 0, PART_FILL_WAIT_MS, full), "an empty part never rides");
    }
}

#[cfg(test)]
mod width_tests {
    use super::*;

    /// ⭐ D4 — the width rule: the floor at a small chain, powers of two only, never past the max, monotone in the seats, and
    /// every width it names fits the custody budget at that seat count (the property the rule exists for). CALIBRATION: the
    /// day-one shape (256) at 1 seat, and 2,048 once the seats can carry it.
    #[test]
    fn v3_the_width_follows_the_chains_seats_and_always_fits_custody() {
        assert_eq!(width_of_epoch(0), WIDTH_FLOOR, "no seats: the floor");
        assert_eq!(width_of_epoch(1), WIDTH_FLOOR, "CALIBRATION: one seat keeps today's block");
        assert_eq!(width_at(1_000, 0), WIDTH_MAX, "CALIBRATION: with the slot sidecars off the frame a large chain is at the max");
        assert_eq!(width_of_epoch(1_000), WIDTH_FLOOR, "⛔ A-F128: a frame derived for 256 slots let a wider block onto it");
        assert!((1..=8).contains(&PARTS_MAX) && (1..=100_000u64).all(|s| width_of_epoch(s) / WIDTH_FLOOR <= PARTS_MAX), "⛔ SC1: a seat count gives more parts than the door's ceiling");
        let budget = RELAY_LANES * RELAY_LANE_BYTES_PER_MS * MESH_TARGET_SPACING_MS / 2;
        let mut last = 0;
        for seats in 1..=200u64 {
            let w = width_of_epoch(seats);
            assert!(RELAY_BLOCK_BYTES + (w - WIDTH_FLOOR) * SLOT_FRAME_BYTES <= budget, "⛔ A-F128: width {w} overruns the frame's half of the intake at {seats} seats");
            assert!(w.is_power_of_two() && (WIDTH_FLOOR..=WIDTH_MAX).contains(&w), "a width off the family at {seats} seats");
            assert!(w >= last, "⛔ the width fell as seats grew ({seats})");
            if w > WIDTH_FLOOR {
                assert!((WIDTH_CONTACT_BYTES + w * WIDTH_NOTE_BYTES) * WIDTH_REPLICATION <= budget * seats, "⛔ width {w} overruns custody at {seats} seats");
            }
            last = w;
        }
    }
}
