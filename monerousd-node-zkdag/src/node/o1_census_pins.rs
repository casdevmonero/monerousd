// Copyright (c) 2026, The MoneroUSD Protocol
// SPDX-License-Identifier: Apache-2.0 (see LICENSE and NOTICE at the repository root)
//! ⭐ THE O(1) CENSUS ON THE CHAIN NODES ACTUALLY RUN (A-F160, lane o1, 2026-11-29).
//!
//! READ why. The gate that stood for "no per-block growth" (`pins::the_snapshot_disk_cost_is_measured_on_both_the_block_and_the_note_axis`)
//! lays its blocks with `set_reward_recipient(None)`: a chain that mints no reward note. Every block a production node
//! makes mints one, and a record that carries a real note is held (`prune_cold_ordinal_rows`: Z1/Z2). So that gate passes
//! on a chain no node runs, and its own doc reports the per-note cost without asserting it.
//! MEASURED on the live origin the same night (`/ram_census`, height 56,702, 13 peers): `da_tags_mem` 34,850 rows 88 MB,
//! `da_mem` 41,840 rows 55 MB, `note_target_addr` 47,500, `da_ord_mem` 27,144; its sampler: `records_held` 4,816 at height
//! ~4,000 to 27,097 at ~56,000, never falling.
//!
//! What this file decides, by a run: on a REWARDED chain, at two heights that are both past the open ladder span, which
//! node stores and which snapshot fields hold more at the higher height. Two steady scales tell a constant from a slope.

use super::*;

/// One height's reading: every census store `(name, entries, bytes)` and every snapshot field `(name, bytes)`.
struct Reading {
    height: u64,
    stores: Vec<(&'static str, usize, usize)>,
    snap: Vec<(String, usize)>,
    snap_total: usize,
    tag_rows: usize,
    tags: usize,
    note_rows: usize,
    real_notes: usize,
    rows_without_ordinal: usize,
}

fn read(n: &Node, height: u64) -> Reading {
    let snap = tests::snapshot_field_sizes(n);
    Reading {
        height,
        stores: n.ram_census_named(),
        snap_total: postcard::to_stdvec(&n.export_snapshot().expect("snap")).expect("ser").len(),
        snap,
        tag_rows: n.da_tags_mem.len(),
        tags: n.da_tags_mem.values().map(Vec::len).sum(),
        note_rows: n.da_mem.len(),
        real_notes: n.da_mem.values().map(|row| row.0.len()).sum(),
        rows_without_ordinal: n.da_mem.keys().filter(|k| !n.da_ord_mem.contains_key(k)).count(),
    }
}

/// Stores a window bounds by a protocol constant larger than this pin's heights: read against that ceiling, never as a
/// slope (the DAG store first prunes at `prune_below_horizon`, ~8,028 blocks; MEASURED flat on the live origin: 8,046
/// blocks at height 56,702).
fn window_ceiling(name: &str) -> Option<usize> {
    match name {
        "dag_blocks" | "dag_record_key_index" => Some(16_384),
        "block_window" => Some(16_384),
        // the clue cache and its eviction queue are capped by their own constant (`note_clue_cache_is_bounded…` pins it)
        "note_clues" | "note_clue_fifo" => Some(Node::NOTE_CLUE_CACHE_CAP),
        _ => None,
    }
}

fn lay(n: &mut Node, from: u64, to: u64) {
    for i in from..to {
        let made = n.produce(
            5_000 + i * crate::dag::MESH_TARGET_SPACING_MS,
            Hash32::hash(&[b"o1-census-fr".as_slice(), &i.to_le_bytes()].concat()),
            Hash32::hash(b"o1-census-mc"),
        );
        assert!(made.is_some(), "CALIBRATION: block {i} must be produced — a chain that stopped measures nothing");
    }
}

/// ⛔ THE O(1) PILLAR ON A REWARDED CHAIN: nothing a node holds, in RAM or in its snapshot, may be larger at the higher of two
/// heights that are both past the open ladder span.
///
/// The heights come from the node's own retention constant (`DA_LADDER_SPAN` + 300 and + 600), never tuned. `O1_SPAN_PAST`
/// overrides the two offsets for a quick look ("300,600").
/// LONG: 4,696 blocks through the real `produce` door; one node, no proving (the band double).
///
/// ⛔ RED SINCE IT WAS WRITTEN, AND A-F160 IS OPEN WHILE IT IS. FIRST RUN (2026-11-29 22:25, main d5d8266c, fast-proof
/// o1-20261129T222024, 928 s): heights 4,396 and 4,696, a mesh of one (the node keeps every record). RAM outside the block
/// windows +6,328 B a block (267 MB a day at the target pace): `da_tags_mem` +4,335 (254.9 tags a row: the uniform filing's
/// key for all 256 slots, of which one names a real note), `da_mem` +1,153 (the sealed reward note), `note_target_addr` +40,
/// `da_macc_fwd_mem` and `da_macc_rev_mem` +40 each, `da_ord_mem`, `da_ord_rev_mem` and `da_leafstart_mem` +16 each. Snapshot
/// +1,328 B a block: `circulating_records` +1,166.7, `da_macc_steps` +72, `record_cover_keys` +40.7, `da_leaf_starts` +11.7.
/// It turns green only when a block that carries nothing but its own reward leaves no row a node keeps.
#[test]
#[ignore = "LONG: 4,696 blocks through produce (about 15 minutes beside other work); run by name. RED while A-F160 is open."]
fn o1_nothing_a_node_holds_follows_height_on_a_rewarded_chain() {
    let t0 = std::time::Instant::now();
    let mut n = Node::new_folding_at_tip_for_test(tests::genesis_block()).expect("node boots").with_band_prover_for_test();
    assert!(
        n.reward_recipient.is_some(),
        "CALIBRATION: the node pays its block reward as a production node does — without a recipient no reward note is minted and this pin would measure the chain no node runs"
    );
    let offsets: Vec<u64> = std::env::var("O1_SPAN_PAST")
        .ok()
        .map(|s| s.split(',').filter_map(|x| x.trim().parse().ok()).collect())
        .filter(|v: &Vec<u64>| v.len() == 2 && v[0] < v[1])
        .unwrap_or_else(|| vec![300, 600]);
    let s = Node::DA_LADDER_SPAN;
    let (ha, hb) = (s + offsets[0], s + offsets[1]);
    lay(&mut n, 0, ha);
    let a = read(&n, ha);
    lay(&mut n, ha, hb);
    let b = read(&n, hb);
    let d = (hb - ha) as f64;
    eprintln!(
        "[o1-census] rewarded chain, one node, mesh {} · heights {ha} and {hb} (ladder span {s}) · laid in {:.0} s",
        n.visible_mesh_size(),
        t0.elapsed().as_secs_f64()
    );
    eprintln!(
        "[o1-census] record rows: {} note rows holding {} real note(s), {} tag rows holding {} tag(s) = {:.1} tags a row, {} note row(s) with no ordinal",
        b.note_rows,
        b.real_notes,
        b.tag_rows,
        b.tags,
        b.tags as f64 / b.tag_rows.max(1) as f64,
        b.rows_without_ordinal
    );
    let mut follows: Vec<String> = Vec::new();
    eprintln!("[o1-census] {:<28} {:>9} {:>9} {:>11} {:>11} {:>12}", "store (RAM)", "rows@A", "rows@B", "bytes@A", "bytes@B", "bytes/block");
    for (name, eb, bb) in &b.stores {
        let (ea, ba) = a.stores.iter().find(|r| r.0 == *name).map(|r| (r.1, r.2)).unwrap_or((0, 0));
        let slope = (*bb as f64 - ba as f64) / d;
        if *eb > 0 || ea > 0 {
            eprintln!("[o1-census] {name:<28} {ea:>9} {eb:>9} {ba:>11} {bb:>11} {slope:>+12.1}");
        }
        match window_ceiling(name) {
            Some(ceiling) => {
                if *eb > ceiling {
                    follows.push(format!("RAM {name}: {eb} rows, over its window ceiling {ceiling}"));
                }
            }
            None => {
                if *eb > ea || *bb > ba {
                    follows.push(format!("RAM {name}: {ea} -> {eb} rows, {ba} -> {bb} B = {slope:+.1} B/block"));
                }
            }
        }
    }
    eprintln!("[o1-census] {:<40} {:>11} {:>11} {:>12}", "snapshot field (disk)", "bytes@A", "bytes@B", "bytes/block");
    for (name, bb) in &b.snap {
        let ba = a.snap.iter().find(|r| r.0 == *name).map(|r| r.1).unwrap_or(0);
        if *bb != ba {
            let slope = (*bb as f64 - ba as f64) / d;
            eprintln!("[o1-census] {name:<40} {ba:>11} {bb:>11} {slope:>+12.1}");
            if *bb > ba {
                follows.push(format!("SNAPSHOT {name}: {ba} -> {bb} B = {slope:+.1} B/block"));
            }
        }
    }
    let ram = |r: &Reading| r.stores.iter().filter(|x| window_ceiling(x.0).is_none()).map(|x| x.2).sum::<usize>();
    let (ram_a, ram_b) = (ram(&a), ram(&b));
    let ram_slope = (ram_b as f64 - ram_a as f64) / d;
    let snap_slope = (b.snap_total as f64 - a.snap_total as f64) / d;
    let per_day = |per_block: f64| per_block * crate::params::BLOCKS_PER_DAY as f64 / 1_048_576.0;
    eprintln!(
        "[o1-census] TOTAL outside the block windows: RAM {ram_a} -> {ram_b} B = {ram_slope:+.1} B/block ({:.0} MB a day at the target pace) · snapshot {} -> {} B = {snap_slope:+.1} B/block ({:.0} MB a day)",
        per_day(ram_slope),
        a.snap_total,
        b.snap_total,
        per_day(snap_slope)
    );
    assert_eq!(a.height + (hb - ha), b.height);
    assert!(
        follows.is_empty(),
        "⛔ THE NODE IS NOT O(1) ON A REWARDED CHAIN: {} store(s) or snapshot field(s) hold more at height {hb} than at {ha}, both past the ladder span {s}:\n  {}",
        follows.len(),
        follows.join("\n  ")
    );
}

/// ⛔ A-F161 — a record row that never took an ordinal leaves once its block has been outside the DAG for a whole
/// `keep_depth`; a row an outstanding want names, a row whose block the DAG still holds, and every placed row stay.
///
/// Driven through the real path only (`produce` → the fold → `drain_folded_unfolded_blocks`), so the same test is RED with
/// the sweep's one call removed: nothing else ever releases such a row (MEASURED live 2026-11-29: 29,624 of them on one node).
/// The chain's merge depth is set to 8 and the DAG's prune margin to 16 so one keep span is 92 blocks, not 7,516: the rule
/// reads `Dag::keep_depth()`, whatever it is.
#[test]
fn af161_a_record_row_with_no_ordinal_leaves_once_its_block_has_been_outside_the_dag_a_whole_keep_depth() {
    let mut p = ChainParams::default();
    p.merge_depth_cap = 8;
    let mut n = Node::with_params(tests::genesis_block(), p.clone()).expect("node boots").with_band_prover_for_test();
    let mut other = Node::with_params(tests::genesis_block(), p).expect("the other node boots").with_band_prover_for_test();
    n.relay.dag_mut().override_prune_bounds_for_test(16, 16);
    let keep = n.relay.dag().keep_depth();
    // two blocks of ANOTHER chain, never grafted here: their rows are filed on this node by the real row writers
    let foreign: Vec<Block> = (0..2u64)
        .map(|i| {
            other
                .produce(7_000 + i * crate::dag::MESH_TARGET_SPACING_MS, Hash32::hash(&[b"af161-fr".as_slice(), &i.to_le_bytes()].concat()), Hash32::hash(b"af161-mc"))
                .expect("the other node produces")
        })
        .collect();
    let orphan = Node::da_record_id_for_block(&foreign[0].id(), 0);
    let wanted = Node::da_record_id_for_block(&foreign[1].id(), 0);
    // the orphan: bytes and tags held, named by no want. The wanted one: its tags held and its BYTES owed (a want for a
    // record whose bytes are held would be retired at once, and the control would then test nothing).
    let key = n.cover_key_of(orphan);
    n.da_store(orphan, &[vec![7u8; crate::cover::PQ_NOTE_BYTES]], key);
    n.da_store_tags(orphan, &[(0u8, [9u8; crate::oli::K_BYTES])]);
    // ⛔ ROW-SIBLINGS (lane eco, 2026-12-08): a row the graft door refused units of keeps them beside it (`da_refused_mem`, "written
    // with it, removed with it"), filed here by the door's own writer; every other path that drops a `da_mem` row drops it too
    n.da_set_refused(orphan, &vec![7u8; crate::cover::PQ_NOTE_BYTES], vec![0u16]);
    assert!(n.da_refused_mem.contains_key(&orphan), "CALIBRATION: the orphan row holds a refused-units entry");
    n.da_store_tags(wanted, &[(0u8, [8u8; crate::oli::K_BYTES])]);
    // (`want_record_at_id` raises nothing for an address this node cannot place, DB-227; the held-block door is the one that
    // files a byte want by address)
    n.want_held_block_record(wanted);
    for (addr, b) in [(orphan, &foreign[0]), (wanted, &foreign[1])] {
        assert!(n.relay.dag().get(&b.id()).is_none(), "CALIBRATION: this node's DAG does not hold the foreign block");
        assert!(!n.da_ord_mem.contains_key(&addr), "CALIBRATION: the foreign row has no ordinal claim");
        assert!(n.da_tags_mem.contains_key(&addr), "CALIBRATION: the foreign row is held");
    }
    assert!(n.da_mem.contains_key(&orphan), "CALIBRATION: the orphan row holds its bytes");
    assert!(n.record_is_wanted(wanted) && !n.record_is_wanted(orphan), "CALIBRATION: one of the two rows is named by an outstanding want");
    // lay this node's own chain until the orphan row leaves, or to a ceiling several keep spans and sweeps past it
    let ceiling = 3 * keep + 6 * DEEP_FORK_SWEEP_EVERY;
    let mut left_at: Option<u64> = None;
    for i in 0..ceiling {
        lay(&mut n, i, i + 1);
        if !n.da_mem.contains_key(&orphan) && !n.da_tags_mem.contains_key(&orphan) {
            left_at = Some(i + 1);
            break;
        }
    }
    eprintln!(
        "[af161] keep_depth {keep} · the orphan row left at block {left_at:?} of at most {ceiling} · rows now: {} note rows, {} with an ordinal claim",
        n.da_mem.len(),
        n.da_ord_mem.len()
    );
    let left_at = left_at.unwrap_or_else(|| {
        panic!("⛔ A-F161: a record row with no ordinal, its block never in this node's DAG, was still held after {ceiling} blocks ({} keep spans): nothing releases it", ceiling / keep.max(1))
    });
    assert!(left_at >= keep, "the row left at block {left_at}, before a whole keep_depth ({keep}) had passed since it was first seen");
    assert!(
        !n.da_refused_mem.contains_key(&orphan),
        "⛔ ROW-SIBLINGS: the swept row's refused-units entry was left behind (A-F161's class: a row map released by nothing)"
    );
    assert!(n.record_is_wanted(wanted), "CALIBRATION: the want still stands at the end (a retired want would void the control)");
    assert!(n.da_tags_mem.contains_key(&wanted), "a row an outstanding want names is never released");
    // every placed row this short chain made is still held (the cold pruner's span, 4,096 ordinals, is far above it)
    let placed_lost = n.da_ord_mem.keys().filter(|a| !n.da_mem.contains_key(a)).count();
    assert_eq!(placed_lost, 0, "the sweep released {placed_lost} row(s) that hold an ordinal claim");
    // and the newest block's row, unplaced because it has not folded yet, is held: the DAG holds its block
    let tip = n.relay.dag().selected_tip().expect("a tip");
    let tip_row = Node::da_record_id_for_block(&tip, 0);
    assert!(!n.da_ord_mem.contains_key(&tip_row), "CALIBRATION: the tip's record has not folded yet (the fold depth is the production 32)");
    assert!(n.da_mem.contains_key(&tip_row), "a row with no ordinal whose block the DAG holds is never released");
}

/// PROBE for TAGS-REALS-ONLY (scratchpad/scope/build/o1.tsv) — WHAT IS AND IS NOT TRUE OF A TAG ROW'S COVER KEYS.
///
/// MEASURED 2026-11-29 23:36 (fast-proof o1-20261129T233622), on blocks a node produced once the ledger lays (the second
/// block on): a block carries 2 note bodies (its reward note and its cover key's seed note) and 256 filed keys; its note
/// row keeps 1 body and its tag row 255 keys.
///   TRUE, asserted below: (1) the block's bodies are rebuilt from the row alone — its reals, then
///   `cover::seed_note_for_key(row key)` sealed by `cover::seal_seed_note_front`; (2) every stored key is one the block
///   carried; (3) every carried key but the real notes' own is `note_transition::cover_filing_k(seed, commitment)` with
///   `seed = cover::header_seed(those bodies, row key)` (the PRF is spelled out here: it is private to the ledger).
///   NOT TRUE, reported and not asserted: the SLOT a cover key is stored under is the place of its commitment in the
///   payload rebuilt from those bodies (`cover::assemble_fixed_note_payload`) for 1 key of 255.
///   THE SLOT RULE, READ FROM THE PRINTED PATTERN (fast-proof o1-20261129T235555, blocks 1 and 2: `1:cell1/slot2 …
///   254:cell254/slot255`): stored slot `p` at or past the row's real notes holds the key of ledger cover cell `p − k + 1`
///   (`k` the row's real notes), numbered as if the seed note were no body; in the payload rebuilt from the block's bodies
///   that cell sits one slot later, because the seed note takes a slot. NOT ASSERTED yet, and seen only on blocks whose one
///   real note is the reward. A first reading that the keys follow from the row's reals alone was REFUTED by this probe's
///   first run (0 of 254: the seed is taken over the seed note too).
#[test]
fn o1_probe_a_rows_cover_keys_are_recomputed_from_its_reals_and_cover_key() {
    let mut n = Node::new_folding_at_tip_for_test(tests::genesis_block()).expect("node boots").with_band_prover_for_test();
    let prf = |seed: &crate::spend_frontier::Digest4, cm: &[u8; 32]| -> [u8; crate::oli::K_BYTES] {
        let mut h = blake3::Hasher::new_derive_key("MUSD/ledger/cover-filing-k/v1");
        for v in seed {
            h.update(&v.to_le_bytes());
        }
        h.update(cm);
        let mut k = [0u8; crate::oli::K_BYTES];
        h.finalize_xof().fill(&mut k);
        k
    };
    let mut ledger_rows = 0usize;
    for i in 0..4u64 {
        let b = n
            .produce(5_000 + i * crate::dag::MESH_TARGET_SPACING_MS, Hash32::hash(&[b"o1-probe-fr".as_slice(), &i.to_le_bytes()].concat()), Hash32::hash(b"o1-probe-mc"))
            .expect("produced");
        let addr = Node::da_record_id_for_block(&b.id(), 0);
        let (Some(row), Some(tags)) = (n.da_mem.get(&addr), n.da_tags_mem.get(&addr)) else { continue };
        if tags.len() <= row.0.len() {
            continue; // a block from before the ledger lays files its real notes only
        }
        ledger_rows += 1;
        let key = row.3;
        // (1) the block's bodies from the row alone
        let mut bodies = row.0.concat();
        bodies.extend_from_slice(&crate::cover::seed_note_for_key(&key));
        crate::cover::seal_seed_note_front(&mut bodies, &key);
        assert!(bodies == b.output_notes, "block {i}: the row's reals and its key's seed note are NOT the block's note bodies");
        let seed = crate::cover::header_seed(&bodies, &key);
        // the census reads each record's locator key k (A-F277's body hash h rides beside it and is not this census's question)
        let carried: std::collections::BTreeMap<[u8; 32], [u8; crate::oli::K_BYTES]> =
            crate::note_transition::filed_keys(&b.oli_tags).expect("the block's filing parses").into_iter().map(|(cm, (k, _))| (cm, k)).collect();
        // (2) every stored key is a carried key
        let stored_carried = tags.iter().filter(|(_, k)| carried.values().any(|c| c == k)).count();
        assert_eq!(stored_carried, tags.len(), "block {i}: a stored key is not one the block carried");
        // (3) every carried key but the real notes' own is the PRF of (the seed rebuilt from the row, its commitment)
        let derived = carried.iter().filter(|(cm, k)| prf(&seed, cm) == **k).count();
        assert_eq!(derived + row.0.len(), carried.len(), "block {i}: {derived} of {} carried keys are the PRF of the row's rebuilt seed", carried.len());
        // reported: where a stored cover key's commitment sits in the rebuilt payload
        let payload = crate::cover::assemble_fixed_note_payload(&bodies, addr, &key);
        let at_its_slot = tags
            .iter()
            .filter(|(slot, k)| {
                payload
                    .chunks_exact(crate::cover::PQ_NOTE_BYTES)
                    .nth(*slot as usize)
                    .is_some_and(|u| carried.iter().any(|(cm, ck)| ck == k && u[..32] == cm[..]))
            })
            .count();
        // the pattern: for the first stored entries, the stored slot against (a) the ledger cover cell number of the key's
        // commitment under the rebuilt seed, (b) that commitment's slot in the rebuilt payload, (c) its rank among the carried
        let cell_of = |cm: &[u8; 32]| (1..=crate::cover::BLOCK_FIXED_NOTE_COUNT as u64).find(|c| crate::spend_frontier::leaf_to_cm_bytes(usdm_decider::slot_ledger::cover_note_native(seed, *c)) == *cm);
        let slot_of = |cm: &[u8; 32]| payload.chunks_exact(crate::cover::PQ_NOTE_BYTES).position(|u| u[..32] == cm[..]);
        let rank_of = |cm: &[u8; 32]| carried.keys().position(|c| c == cm);
        let pattern: Vec<String> = tags
            .iter()
            .take(10)
            .chain(tags.iter().skip(tags.len().saturating_sub(4)))
            .map(|(slot, k)| {
                let cm = carried.iter().find(|(_, ck)| *ck == k).map(|(cm, _)| *cm);
                format!("{slot}:cell{:?}/slot{:?}/rank{:?}", cm.as_ref().and_then(cell_of), cm.as_ref().and_then(slot_of), cm.as_ref().and_then(rank_of))
            })
            .collect();
        eprintln!("[o1-probe] block {i} stored-slot : cover cell / payload slot / carried rank of its key's commitment — {}", pattern.join("  "));
        eprintln!(
            "[o1-probe] block {i}: {} stored key(s), all carried; {derived} of {} carried keys are the PRF of the seed rebuilt from the row; a stored key sits at its commitment's slot in the rebuilt payload for {at_its_slot} of {}",
            tags.len(),
            carried.len(),
            tags.len()
        );
    }
    assert!(ledger_rows >= 2, "CALIBRATION: at least two ledger-laid rows were read (read {ledger_rows})");
}

// TWO-PARTY-REVIEWED: this pins how ONE node's own tag row relates to the block it laid (a storage derivation inside one node);
// the second party, a peer serving the same locator index, is the follow-up pin once da_load_tags derives the cover keys.
/// ⭐ A-F160 TAGS-REALS-ONLY, its precondition (lane eco, 2026-12-08): A LEDGER-LAID ROW'S COVER KEYS ARE A PURE FUNCTION OF THE
/// ROW. Asserted, not reported: on every ledger-laid row a produced chain stores, the stored tag list equals the row's real slots'
/// own keys plus, for every slot `p` at or past the row's `k` real notes whose ledger cover cell `p − k + 1` the block carried,
/// `cover_filing_k(seed, cm(cell))` with `seed = cover::header_seed(row reals ‖ the key's sealed seed note, row key)` (the slot rule
/// the probe above read from its printed pattern). RED when any stored cover key is not that derivation or a derivable carried cell
/// is missing from the row, so a tag row may keep its real slots only and its cover keys be derived where they are served.
#[test]
fn af160_a_ledger_rows_stored_cover_keys_are_exactly_the_derivation_from_the_row() {
    let mut n = Node::new_folding_at_tip_for_test(tests::genesis_block()).expect("node boots").with_band_prover_for_test();
    let prf = |seed: &crate::spend_frontier::Digest4, cm: &[u8; 32]| -> [u8; crate::oli::K_BYTES] {
        let mut h = blake3::Hasher::new_derive_key("MUSD/ledger/cover-filing-k/v1");
        for v in seed {
            h.update(&v.to_le_bytes());
        }
        h.update(cm);
        let mut k = [0u8; crate::oli::K_BYTES];
        h.finalize_xof().fill(&mut k);
        k
    };
    let mut ledger_rows = 0usize;
    // the probe's four slots: MEASURED (fd30 green step, pin_af161_af276.out), on this bare node the sixth slot's template states
    // 31 items the bound double's ledger cannot lay and forms no block — a defect of its own (eco.open TEMPLATE-31-PADS), not this
    // claim's, which is about the rows a laid block stores (the calibration below still needs two)
    for i in 0..4u64 {
        let b = n
            .produce(5_000 + i * crate::dag::MESH_TARGET_SPACING_MS, Hash32::hash(&[b"af160-slot-fr".as_slice(), &i.to_le_bytes()].concat()), Hash32::hash(b"af160-slot-mc"))
            .expect("produced");
        let addr = Node::da_record_id_for_block(&b.id(), 0);
        let (Some(row), Some(tags)) = (n.da_mem.get(&addr), n.da_tags_mem.get(&addr)) else { continue };
        if tags.len() <= row.0.len() {
            continue; // a block from before the ledger lays files its real notes only
        }
        ledger_rows += 1;
        let key = row.3;
        let k = row.0.len();
        let mut bodies = row.0.concat();
        bodies.extend_from_slice(&crate::cover::seed_note_for_key(&key));
        crate::cover::seal_seed_note_front(&mut bodies, &key);
        let seed = crate::cover::header_seed(&bodies, &key);
        let carried = crate::note_transition::filed_keys(&b.oli_tags).expect("the block's filing parses");
        let mut derived: Vec<(u8, [u8; crate::oli::K_BYTES])> = Vec::new();
        for p in k..crate::cover::BLOCK_FIXED_NOTE_COUNT {
            let cm = crate::spend_frontier::leaf_to_cm_bytes(usdm_decider::slot_ledger::cover_note_native(seed, (p - k + 1) as u64));
            if let (true, Ok(slot)) = (carried.contains_key(&cm), u8::try_from(p)) {
                derived.push((slot, prf(&seed, &cm)));
            }
        }
        let reals: Vec<(u8, [u8; crate::oli::K_BYTES])> = tags.iter().filter(|(s, _)| (*s as usize) < k).copied().collect();
        assert_eq!(reals.len(), k, "block {i}: the row's {k} real slot(s) each hold their own key");
        derived.extend(reals);
        let derived = crate::node::da::canonical_tag_order(derived);
        let differ = tags.iter().zip(derived.iter()).filter(|(a, b)| a != b).count() + tags.len().abs_diff(derived.len());
        assert!(
            *tags == derived,
            "⛔ A-F160: block {i}: the row stores {} key(s) ({} cover) and the derivation from the row gives {}; {differ} differ",
            tags.len(),
            tags.len() - k,
            derived.len()
        );
    }
    assert!(ledger_rows >= 2, "CALIBRATION: at least two ledger-laid rows were read (read {ledger_rows})");
}
